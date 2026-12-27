#!/usr/bin/env python3
"""
ralph_herdr_supervisor.py — watches Ralph's .ralph-tui/session.json and reports lifecycle state to Herdr using the shared helper.

Uses the exact mapping from the 5-item walkthrough.
Runs as a long-lived supervisor (can be launched in a Herdr pane).
Defaults to balanced mode but respects HERDR_REPORTER_MODE.

Usage:
    ralph_herdr_supervisor.py [session_dir]

Default session_dir: ~/.ralph-tui or current directory's .ralph-tui
"""

from __future__ import annotations

import argparse
import json
import math
import os
import stat
import sys
import time
from pathlib import Path
from typing import Any, Dict, Optional, Sequence

# Import the shared helper from the same bin directory
_bin_dir = str(Path(__file__).resolve().parent)
if _bin_dir not in sys.path:
    sys.path.insert(0, _bin_dir)
from herdr_lifecycle import HerdrLifecycleReporter

_MAX_SESSION_BYTES = 1024 * 1024
_MAX_MESSAGE_CHARS = 500
_MAX_POLL_INTERVAL_SECONDS = 86_400.0


def _validate_poll_interval(value: Any) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"poll interval must be a positive finite number, got {value!r}")
    try:
        interval = float(value)
    except OverflowError as exc:
        raise ValueError(f"poll interval must be a positive finite number, got {value!r}") from exc
    if not math.isfinite(interval) or interval <= 0:
        raise ValueError(f"poll interval must be a positive finite number, got {value!r}")
    if interval > _MAX_POLL_INTERVAL_SECONDS:
        raise ValueError(
            f"poll interval must be <= {_MAX_POLL_INTERVAL_SECONDS} seconds, got {value!r}"
        )
    return interval


def _sanitize_message(value: Any, fallback: str = "unknown") -> str:
    if value is None:
        return fallback[:_MAX_MESSAGE_CHARS]
    text = str(value)
    scrubbed = "".join(" " if ord(ch) < 32 or ord(ch) == 127 else ch for ch in text)
    cleaned = " ".join(scrubbed.split())
    if not cleaned:
        return fallback[:_MAX_MESSAGE_CHARS]
    return cleaned[:_MAX_MESSAGE_CHARS]


class RalphHerdrSupervisor:
    def __init__(self, session_dir: Optional[Path] = None):
        self.session_dir = Path(session_dir) if session_dir else Path.home() / ".ralph-tui"
        self.session_file = self.session_dir / "session.json"
        self.reporter = HerdrLifecycleReporter(source="hermes:ralph", agent="ralph")
        self.last_state: Optional[str] = None
        self.last_mtime: float = 0
        self._last_sig: tuple[int, int] = (0, 0)
        self.running = True
        self._log("Supervisor initialized, watching " + str(self.session_file))

    def _log(self, msg: str) -> None:
        if self.reporter.debug:
            print(f"[ralph-herdr-supervisor] {msg}", file=sys.stderr)

    def _read_session(self) -> Optional[Dict[str, Any]]:
        flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0)
        try:
            fd = os.open(self.session_file, flags)
            try:
                st = os.fstat(fd)
                if not stat.S_ISREG(st.st_mode):
                    self._log(f"Ignoring non-regular session file: {self.session_file}")
                    return None
                if st.st_size > _MAX_SESSION_BYTES:
                    self._log(
                        f"Session file exceeds {_MAX_SESSION_BYTES} bytes ({st.st_size})"
                    )
                    return None
                chunks = []
                total = 0
                limit = _MAX_SESSION_BYTES + 1
                while total < limit:
                    chunk = os.read(fd, min(65536, limit - total))
                    if not chunk:
                        break
                    chunks.append(chunk)
                    total += len(chunk)
                raw_bytes = b"".join(chunks)
            finally:
                os.close(fd)
            if len(raw_bytes) > _MAX_SESSION_BYTES:
                self._log(f"Session file grew beyond {_MAX_SESSION_BYTES} bytes while reading")
                return None
            data = json.loads(raw_bytes.decode("utf-8", errors="replace"))
        except (OSError, ValueError, TypeError, RecursionError) as e:
            self._log(f"Failed to read session file: {e}")
            return None
        if not isinstance(data, dict):
            self._log(f"Session payload must be a JSON object, got {type(data).__name__}")
            return None
        return data

    def _map_state(self, session: Dict[str, Any]) -> tuple[str, Optional[str]]:
        """Map Ralph's structured state to Herdr states (exact mapping from item 3)."""
        if not isinstance(session, dict):
            return "working", "Ralph active"

        raw_status = session.get("status")
        status = raw_status.strip().lower() if isinstance(raw_status, str) else ""
        raw_iter = session.get("current_iteration")
        iteration = None if isinstance(raw_iter, bool) else raw_iter
        task = session.get("current_task")
        paused = session.get("paused", False)
        completed = session.get("completed", False)
        error = session.get("error")

        if error:
            if isinstance(error, dict):
                msg = _sanitize_message(error.get("message"))
            else:
                msg = _sanitize_message(error)
            return "blocked", f"Error: {msg}"
        if completed:
            return "idle", "Task completed"
        if paused:
            return "idle", "Paused"
        if iteration or task or status in ("running", "active", "working"):
            return "working", f"Iteration {iteration or 0}"
        if status in ("idle", "ready"):
            return "idle", None

        # Default to working for any active session
        return "working", "Ralph active"

    def run(self, poll_interval: float = 2.0) -> None:
        """Main polling loop."""
        poll_interval = _validate_poll_interval(poll_interval)
        self._log(f"Starting poll loop (interval={poll_interval}s)")
        try:
            while self.running:
                try:
                    try:
                        st = self.session_file.stat()
                        mtime = st.st_mtime
                        sig = (st.st_mtime_ns, st.st_size)
                    except OSError:
                        mtime = 0.0
                        sig = (0, 0)

                    if sig != self._last_sig:
                        if sig != (0, 0):
                            session = self._read_session()
                            if session:
                                state, message = self._map_state(session)
                                if state != self.last_state or self.reporter.mode == "positive":
                                    if state == "working":
                                        self.reporter.working(message)
                                    elif state == "idle":
                                        self.reporter.idle(message)
                                    elif state == "blocked":
                                        self.reporter.blocked(message)
                                    self.last_state = state
                        self.last_mtime = mtime
                        self._last_sig = sig
                except (OSError, ValueError, TypeError, RuntimeError) as e:
                    self._log(f"Poll error: {e}")

                if self.running:
                    time.sleep(poll_interval)
        finally:
            self.reporter.release()
            self._log("Supervisor stopped")

    def stop(self) -> None:
        self.running = False


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--session-dir", type=Path, default=None, help="Ralph session directory")
    parser.add_argument("--poll", type=float, default=2.0, help="Poll interval in seconds")
    args = parser.parse_args(argv)

    try:
        poll_interval = _validate_poll_interval(args.poll)
    except ValueError as exc:
        parser.error(str(exc))

    supervisor: Optional[RalphHerdrSupervisor] = None
    try:
        supervisor = RalphHerdrSupervisor(args.session_dir)
        supervisor.run(poll_interval)
    except KeyboardInterrupt:
        if supervisor is not None:
            supervisor.stop()
        print("Supervisor stopped by user.", file=sys.stderr)
        return 130
    except (OSError, ValueError, RuntimeError) as e:
        print(f"Supervisor crashed: {e}", file=sys.stderr)
        if supervisor is not None:
            supervisor.stop()
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
