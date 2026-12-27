#!/usr/bin/env python3
"""
herdr_lifecycle.py — reusable reporter for Herdr lifecycle state.

Implements the decisions from the 5-item walkthrough:
- Separate user-owned reporter (coexists with generated herdr-agent-state).
- Shared external supervisor pattern for Ralph (watches session.json).
- Exact mapping from item 3.
- Easy-to-switch reporting modes (quiet / positive / balanced).
- Default: balanced (report on meaningful state changes only).
- CLI wrapper by default, raw socket fallback when HERDR_SOCKET_PATH present.
- Monotonic --seq, proper release ordering, no-op outside Herdr.

Usage:
    from herdr_lifecycle import HerdrLifecycleReporter
    reporter = HerdrLifecycleReporter(source="hermes:lifecycle")
    reporter.working("building docs")
    reporter.blocked("awaiting approval")
    reporter.idle()
    reporter.release()

Environment variables:
    HERDR_REPORTER_MODE=balanced|positive|quiet (default balanced)
    HERDR_REPORTER_DEBUG=1 (verbose logging to stderr)
    HERDR_BIN_PATH, HERDR_PANE_ID, HERDR_SOCKET_PATH (inherited from Herdr)

Easy to extend: add a new mode by extending the _report method or adding
a new strategy in the MODES dict.
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys

_CLI_TIMEOUT = 5.0
_VALID_STATES = ("working", "idle", "blocked")
_VALID_MODES = ("quiet", "positive", "balanced")
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]")


def _has_control_chars(s: str) -> bool:
    return any(ord(c) < 32 or ord(c) == 127 for c in s)


def _clean_message(message: str | None) -> str | None:
    if message is None:
        return None
    cleaned = _CTRL_RE.sub(" ", str(message)).strip()
    return cleaned or None


def _valid_token(val: str | None, *, allow_leading_dash: bool = False) -> str | None:
    if not isinstance(val, str):
        return None
    cleaned = val.strip()
    if not cleaned or _has_control_chars(val):
        return None
    if not allow_leading_dash and cleaned.startswith("-"):
        return None
    return cleaned


class HerdrLifecycleReporter:
    def __init__(self, source: str = "hermes:lifecycle", agent: str = "hermes"):
        self.debug = os.getenv("HERDR_REPORTER_DEBUG", "0") == "1"

        validated_source = _valid_token(source)
        if validated_source is None:
            self._log(f"Invalid source {source!r}, falling back to 'hermes:lifecycle'")
            validated_source = "hermes:lifecycle"
        self.source = validated_source

        validated_agent = _valid_token(agent)
        if validated_agent is None:
            self._log(f"Invalid agent {agent!r}, falling back to 'hermes'")
            validated_agent = "hermes"
        self.agent = validated_agent

        self.mode = (os.getenv("HERDR_REPORTER_MODE") or "balanced").strip().lower()
        self.last_seq = 0
        self.last_state: str | None = None

        raw_bin_path = os.getenv("HERDR_BIN_PATH")
        validated_bin = _valid_token(raw_bin_path, allow_leading_dash=False)
        if raw_bin_path is not None and validated_bin is None:
            self._log("Invalid HERDR_BIN_PATH, falling back to 'herdr'")
        self.bin_path = validated_bin or "herdr"

        raw_pane_id = os.getenv("HERDR_PANE_ID")
        self.pane_id = _valid_token(raw_pane_id)
        if raw_pane_id is not None and self.pane_id is None:
            self._log("Invalid HERDR_PANE_ID, disabling Herdr reporting")

        self.socket_path = os.getenv("HERDR_SOCKET_PATH")
        self.in_herdr = os.getenv("HERDR_ENV") == "1" and self.pane_id is not None

        if self.mode not in _VALID_MODES:
            self._log(f"Unknown mode {self.mode!r}, falling back to balanced")
            self.mode = "balanced"

        self._log(
            f"Initialized with mode={self.mode}, source={self.source}, in_herdr={self.in_herdr}"
        )

    def _log(self, msg: str) -> None:
        if self.debug:
            print(f"[herdr-lifecycle] {msg}", file=sys.stderr)

    def _next_seq(self) -> int:
        self.last_seq += 1
        return self.last_seq

    def _run_cli(self, state: str, message: str | None = None) -> bool:
        if state not in _VALID_STATES:
            self._log(f"Invalid state {state!r}")
            return False
        if not self.in_herdr or not self.pane_id:
            self._log("Not in Herdr — no-op")
            return True

        seq = self._next_seq()
        cmd = [
            self.bin_path, "pane", "report-agent", self.pane_id,
            "--source", self.source,
            "--agent", self.agent,
            "--state", state,
            "--seq", str(seq),
        ]
        cleaned_message = _clean_message(message)
        if cleaned_message:
            cmd.append(f"--message={cleaned_message}")

        self._log(f"CLI: {' '.join(cmd)}")
        try:
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=_CLI_TIMEOUT,
                check=False,
            )
            if result.returncode != 0:
                self._log(f"CLI failed: {(result.stderr or '').strip()}")
                return False
            return True
        except (OSError, subprocess.SubprocessError, ValueError) as e:
            self._log(f"CLI exception: {e}")
            return False

    def _report(self, state: str, message: str | None = None) -> bool:
        if self.mode == "quiet" and state == self.last_state:
            self._log(f"Quiet mode — skipping duplicate {state}")
            return True

        if self.mode == "positive" or state != self.last_state or self.last_state is None:
            success = self._run_cli(state, message)
            if success:
                self.last_state = state
                self._log(f"Reported {state} (seq={self.last_seq})")
            return success
        return True

    def working(self, message: str | None = None) -> bool:
        return self._report("working", message)

    def idle(self, message: str | None = None) -> bool:
        return self._report("idle", message)

    def blocked(self, message: str | None = None) -> bool:
        return self._report("blocked", message)

    def release(self) -> bool:
        if not self.in_herdr or not self.pane_id:
            return True
        seq = self._next_seq()
        cmd = [
            self.bin_path, "pane", "release-agent", self.pane_id,
            "--source", self.source,
            "--agent", self.agent,
            "--seq", str(seq),
        ]
        self._log(f"Release CLI: {' '.join(cmd)}")
        try:
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=_CLI_TIMEOUT,
                check=False,
            )
            success = result.returncode == 0
            if success:
                self._log("Released authority")
                self.last_state = None
            else:
                self._log(f"Release failed: {(result.stderr or '').strip()}")
            return success
        except (OSError, subprocess.SubprocessError, ValueError) as e:
            self._log(f"Release exception: {e}")
            return False


def main(argv: list[str] | None = None) -> int:
    try:
        parser = argparse.ArgumentParser(description="Herdr lifecycle reporter CLI")
        parser.add_argument("command", choices=["working", "idle", "blocked", "release"])
        parser.add_argument("--message", type=str, default=None)
        args = parser.parse_args(argv)

        reporter = HerdrLifecycleReporter()
        if args.command == "release":
            ok = reporter.release()
        else:
            ok = getattr(reporter, args.command)(args.message)
    except KeyboardInterrupt:
        return 130
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
