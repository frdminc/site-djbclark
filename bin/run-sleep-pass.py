#!/usr/bin/env python3
"""Runner: a deterministic pass that notices things nobody is looking at.

The cheap half of the rumination/sleep idea, built first because the expensive half is unproven
(`projects/hiwymi/research/rumination-sleep/notes/2026-12-01-landscape.md`). No model, no network beyond
local CLIs, ~2 s.

It is **event-gated**, not a nightly job: it exists because a source found on 2026-12-01
(`Namiuti/evidence-gated-memory-consolidation`) documents a nightly proposal/critique pipeline that
applied nothing and returned silence, and requires that an autonomous review have "a measurable input
signal and a proven output consumer". So every finding here names the file it came from and the person or
mechanism that acts on it, and nothing runs that has no consumer.

Two checks, both read-only:

  A. WAKE-UNVERIFIED   a wake file no longer passes `ade-handoff-verify` (drift in the record that
                       TAB-LIFECYCLE.md §B.5 depends on). Consumer: the seat that owns the file.
  B. WAKE-STALE        a wake file's newest entry is older than --stale-hours while its repo has commits
                       inside that window: work is happening and the journal is silent, which is §B.5's
                       failure in slow motion. Consumer: djbclark.

A finding is reported when it first appears and then again every --rearm-hours while it persists
(default 24, 0 disables), because "report once then stay quiet until it clears" makes an ignored
problem indistinguishable from a fixed one.
State is kept so each finding is reported once and re-arms only after it clears:

  ~/.local/state/fleet-watch/runner.json   { "reported": { "<fingerprint>": "<iso>" }, "checked_at": ... }

Usage:
  runner.py [--state FILE] [--repos DIR ...] [--stale-hours N] [--json] [--reset-state] [--no-ping]

Exit codes: 0 nothing new (or nothing at all), 2 could not read what it needed to judge (accumulating
failures alert through fleet-watch after its threshold), 0 otherwise. Findings are reported by a single
`hermes-ping`, because a finding is a transition, not a persistent failure.
"""
from __future__ import annotations

import argparse
import calendar
import glob
import json
import math
import os
import re
import stat
import subprocess
import sys
import tempfile
import time

STATE_DEFAULT = os.path.expanduser("~/.local/state/fleet-watch/runner.json")
DEFAULT_REPOS = ("~/src/techno-euphora", "~/src/djbclark-ade")
STAMP = re.compile(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z)")
_MAX_WAKE_BYTES = 2 * 1024 * 1024
_MAX_STATE_BYTES = 1024 * 1024
_MAX_HOURS = 87_600.0  # 10 years


def _clean_text(value: str) -> str:
    return "".join(" " if ord(c) < 32 or ord(c) == 127 else c for c in value).strip()


def _read_regular_text(path: str, max_bytes: int) -> str | None:
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0)
    fd: int | None = None
    try:
        fd = os.open(path, flags)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > max_bytes:
            return None
        chunks: list[bytes] = []
        total = 0
        limit = max_bytes + 1
        while total < limit:
            chunk = os.read(fd, min(65536, limit - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        if total > max_bytes:
            return None
        return b"".join(chunks).decode("utf-8", errors="replace")
    except (OSError, ValueError):
        return None
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass


def _validate_hours(value: float, name: str, *, allow_zero: bool) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{name} must be a number")
    fval = float(value)
    if not math.isfinite(fval):
        raise ValueError(f"{name} must be finite")
    if allow_zero:
        if fval < 0:
            raise ValueError(f"{name} must be >= 0")
    elif fval <= 0:
        raise ValueError(f"{name} must be > 0")
    if fval > _MAX_HOURS:
        raise ValueError(f"{name} must be <= {_MAX_HOURS:g}")
    return 0.0 if fval == 0 else fval


def _atomic_write_json(path: str, payload: dict) -> None:
    parent_dir = os.path.dirname(path) or "."
    os.makedirs(parent_dir, exist_ok=True)
    data = json.dumps(payload, indent=1).encode("utf-8")
    fd, tmp_path = tempfile.mkstemp(prefix=".runner-state-", suffix=".tmp", dir=parent_dir)
    try:
        if hasattr(os, "fchmod"):
            os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fd = -1
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, path)
    except BaseException:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def run(cmd: list[str], timeout: int = 60) -> subprocess.CompletedProcess:
    return subprocess.run(
        cmd,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        check=False,
    )


def now() -> float:
    return time.time()


def iso(ts: float) -> str:
    if not math.isfinite(ts):
        raise ValueError("timestamp must be finite")
    try:
        return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts))
    except (OSError, OverflowError, ValueError) as exc:
        raise ValueError(f"timestamp out of range: {ts!r}") from exc


# ---------------------------------------------------------------- check A


def check_wake_verified(paths: list[str]) -> list[dict]:
    findings = []
    for path in paths:
        try:
            proc = run(["ade-handoff-verify", "--wake", path])
        except FileNotFoundError:
            findings.append({"check": "WAKE-UNVERIFIED", "source": path,
                             "detail": "ade-handoff-verify not on PATH; cannot judge",
                             "consumer": "djbclark"})
            continue
        except (OSError, ValueError) as exc:
            detail = _clean_text(f"ade-handoff-verify failed to run: {exc}")[:160]
            findings.append({"check": "WAKE-UNVERIFIED", "source": path,
                             "detail": detail, "consumer": "djbclark"})
            continue
        except subprocess.TimeoutExpired:
            findings.append({"check": "WAKE-UNVERIFIED", "source": path,
                             "detail": "ade-handoff-verify timed out", "consumer": "djbclark"})
            continue
        if proc.returncode != 0:
            first = next((l for l in (proc.stdout or proc.stderr or "").splitlines() if l.startswith("FAIL")), "")
            detail = _clean_text(first or f"exit {proc.returncode}")[:160]
            findings.append({"check": "WAKE-UNVERIFIED", "source": path,
                             "detail": detail,
                             "consumer": f"the seat that owns {os.path.basename(path)}"})
    return findings


# ---------------------------------------------------------------- check B


def newest_entry(path: str) -> float | None:
    text = _read_regular_text(path, _MAX_WAKE_BYTES)
    if text is None:
        return None
    stamps = [m.group(1) for m in (STAMP.match(line) for line in text.splitlines()) if m]
    if not stamps:
        return None
    parsed: list[int] = []
    for s in stamps:
        try:
            parsed.append(calendar.timegm(time.strptime(s, "%Y-%m-%dT%H:%M:%SZ")))
        except (ValueError, OverflowError):
            continue
    return max(parsed) if parsed else None


def repo_commits_since(repo: str, since: float) -> int:
    if not math.isfinite(since):
        return 0
    try:
        proc = run(["git", "-C", repo, "rev-list", "--count", f"--since={iso(since)}", "HEAD"], timeout=30)
    except (OSError, ValueError, OverflowError, subprocess.SubprocessError):
        return 0
    if proc.returncode != 0:
        return 0
    try:
        return int((proc.stdout or "0").strip() or 0)
    except ValueError:
        return 0


def check_wake_stale(paths: list[str], repos: list[str], stale_hours: float) -> list[dict]:
    findings = []
    cutoff = now() - stale_hours * 3600
    for path in paths:
        last = newest_entry(path)
        if last is None or last >= cutoff:
            continue
        silent_hours = (now() - last) / 3600
        commits = {repo: repo_commits_since(repo, last) for repo in repos}
        active = {r: c for r, c in commits.items() if c}
        if not active:
            continue  # quiet repo, quiet journal: nothing was happening to record
        worked = ", ".join(f"{os.path.basename(r)} +{c} commits" for r, c in active.items())
        findings.append({
            "check": "WAKE-STALE",
            "source": path,
            "detail": f"newest entry {silent_hours:.0f}h old while work continued ({worked})",
            "consumer": "djbclark",
        })
    return findings


# ---------------------------------------------------------------- check C: removed

# A third check was written and deleted the same hour: "a recently added executable that `tool-find` does
# not rank first for its own name" produced **7 findings on its first run, all false positives** (a
# wrapper beside its own .py, `py-lint` vs `registry_lint`, `ade-agent-sweep` vs `ade-pin-sweep`). The
# predicate was wrong in principle, not just in tuning: `tool-find` always returns something, so "the top
# hit is not me" carries no evidence of duplication. A check that fires on non-problems teaches its reader
# to ignore it, which is the failure we had spent two days removing elsewhere. The duplicate-tool problem
# is better served by a human asking `tool-find` at design time than by a nightly net that cannot tell.


# ---------------------------------------------------------------- main


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(add_help=True, description=__doc__.splitlines()[0])
    ap.add_argument("--state", default=STATE_DEFAULT)
    ap.add_argument("--repos", nargs="*", default=list(DEFAULT_REPOS))
    ap.add_argument("--stale-hours", type=float, default=36.0)
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--reset-state", action="store_true")
    ap.add_argument("--no-ping", action="store_true", help="report on stdout only (for a first run)")
    ap.add_argument("--rearm-hours", type=float, default=24.0,
                    help="re-alert a finding that is still present after this many hours (0 disables)")
    args = ap.parse_args(argv)

    try:
        stale_hours = _validate_hours(args.stale_hours, "--stale-hours", allow_zero=False)
        rearm_hours = _validate_hours(args.rearm_hours, "--rearm-hours", allow_zero=True)
    except ValueError as exc:
        ap.error(str(exc))

    repos = [os.path.expanduser(r) for r in args.repos if isinstance(r, str) and r.strip()]
    if not repos:
        ap.error("--repos requires at least one repository directory")
    wake_files = sorted(glob.glob(os.path.join(repos[0], "docs/handoffs/WAKE_*.md")))

    findings = []
    findings += check_wake_verified(wake_files)
    findings += check_wake_stale(wake_files, repos, stale_hours)

    previous: dict = {}
    if not args.reset_state:
        raw_state = _read_regular_text(args.state, _MAX_STATE_BYTES)
        if raw_state is not None:
            try:
                loaded = json.loads(raw_state)
            except (OSError, ValueError, TypeError, RecursionError):
                loaded = None
            if isinstance(loaded, dict):
                reported = loaded.get("reported")
                if isinstance(reported, dict):
                    previous = reported

    # Re-arm: a finding that is ignored must not go silent forever. Previous behaviour was
    # "report once, then quiet until it clears", which is right for a transient blip and wrong
    # for a real problem nobody acted on - the check would look healthy by staying quiet.
    rearm_after = rearm_hours * 3600
    fresh = []
    for f in findings:
        fingerprint = f"{f['check']}:{f['source']}:{f['detail'][:60]}"
        f["fingerprint"] = fingerprint
        seen_at = previous.get(fingerprint)
        if seen_at is None:
            fresh.append(f)
            continue
        if rearm_hours == 0:
            continue
        if not isinstance(seen_at, str):
            age = rearm_after
        else:
            try:
                age = now() - calendar.timegm(time.strptime(seen_at, "%Y-%m-%dT%H:%M:%SZ"))
            except (ValueError, TypeError, OverflowError):
                age = rearm_after
        if age >= rearm_after:
            f["rearmed"] = True
            fresh.append(f)

    payload = {"checked_at": iso(now()), "wake_files": len(wake_files),
               "findings": findings, "new": [f["fingerprint"] for f in fresh]}
    if args.json:
        print(json.dumps(payload, indent=1))
    else:
        print(f"runner: {len(wake_files)} wake file(s) checked, {len(findings)} finding(s), {len(fresh)} new")
        for f in findings:
            mark = "NEW " if f in fresh else "    "
            print(f"{mark}{f['check']} {f['source']}: {f['detail']} → {f['consumer']}")

    if fresh and not args.no_ping:
        line = _clean_text(
            "; ".join(f"{f['check']} {os.path.basename(f['source'])}: {f['detail']}" for f in fresh)
        )[:400]
        try:
            run(["hermes-ping", f"runner: {line}"], timeout=30)
        except (OSError, ValueError, subprocess.SubprocessError):
            print("runner: cannot reach hermes-ping; findings printed only", file=sys.stderr)

    # Keep only fingerprints that are still present, so a cleared finding re-arms if it returns.
    keep = {}
    for f in findings:
        if f in fresh:
            keep[f["fingerprint"]] = iso(now())
        elif f["fingerprint"] in previous:
            keep[f["fingerprint"]] = previous[f["fingerprint"]]
    try:
        _atomic_write_json(args.state, {"checked_at": payload["checked_at"], "reported": keep})
    except OSError as exc:
        print(f"runner: cannot write state {args.state}: {exc.strerror or exc}", file=sys.stderr)

    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
