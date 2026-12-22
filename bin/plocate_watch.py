#!/usr/bin/env python3
"""plocate_watch -- is the nightly plocate reindex actually happening?

Silent when healthy; prints a short numbered problem list otherwise (built for a Hermes
no-agent cron, so stdout is the alert). Checks:
  1. the database exists and is younger than --max-age-hours (default 36; the job runs 03:30 daily)
  2. the LaunchAgent com.djbclark.plocate-updatedb is loaded, and its last exit code is 0
  3. the updatedb log has no permission errors (a lapsed Full Disk Access grant shows up there
     long before results look wrong: protected folders silently vanish from the index)
  4. the Full Disk Access grant for ~/.local/bin/plocate-updatedb still satisfies its csreq
     (delegates to tcc_audit.classify)
"""
import argparse
import math
import os
import re
import subprocess
import sys
import time
from pathlib import Path

HOME = Path.home()
DB = "/opt/homebrew/var/lib/plocate/plocate.db"
LABEL = "com.djbclark.plocate-updatedb"
LOG = HOME / ".local/state/plocate/updatedb.log"
UPDATEDB = str(HOME / ".local/bin/plocate-updatedb")
LAUNCHCTL_TIMEOUT_SEC = 10
MAX_LOG_TAIL_BYTES = 256 * 1024


def _validate_max_age_hours(value: object) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"max_age_hours must be a finite non-negative number, got {value!r}")  # noqa: TRY004
    try:
        hours = float(value)
    except OverflowError as e:
        raise ValueError(f"max_age_hours must be a finite non-negative number, got {value!r}") from e
    if not math.isfinite(hours) or hours < 0:
        raise ValueError(f"max_age_hours must be a finite non-negative number, got {value!r}")
    return 0.0 if hours == 0.0 else hours


def launchd_info():
    try:
        p = subprocess.run(["launchctl", "print", f"gui/{os.getuid()}/{LABEL}"],
                           capture_output=True, text=True, encoding="utf-8", errors="replace",
                           timeout=LAUNCHCTL_TIMEOUT_SEC, check=False)
        if p.returncode != 0:
            return None
        m = re.search(r"last exit code = (\S+)", p.stdout)
        runs = re.search(r"runs = (\d+)", p.stdout)
        return dict(last_exit=m.group(1) if m else "?", runs=int(runs.group(1)) if runs else 0)
    except (OSError, subprocess.SubprocessError, ValueError):
        return None


def fda_problem():
    bin_dir = str(Path(__file__).resolve().parent)
    if bin_dir not in sys.path:
        sys.path.insert(0, bin_dir)
    import tcc_audit  # noqa: E402
    rows = [r for r in tcc_audit.read_rows(tcc_audit.SYSTEM_DB)
            if r["client"] == UPDATEDB and r["service"] == "kTCCServiceSystemPolicyAllFiles"
            and r["auth"] in tcc_audit.ALLOWED]
    if not rows:
        return "no Full Disk Access grant for plocate-updatedb"
    status, detail = tcc_audit.classify(rows[0])
    return None if status in ("ok", "unknown") else f"Full Disk Access grant is {status}"


def check(max_age_hours, now=None):
    max_age_hours = _validate_max_age_hours(max_age_hours)
    now = time.time() if now is None else now
    if isinstance(now, bool) or not isinstance(now, (int, float)):
        raise ValueError(f"now must be a finite number, got {now!r}")  # noqa: TRY004
    try:
        now = float(now)
    except OverflowError as e:
        raise ValueError(f"now must be a finite number, got {now!r}") from e
    if not math.isfinite(now):
        raise ValueError(f"now must be a finite number, got {now!r}")
    problems = []
    try:
        age_h = (now - os.stat(DB).st_mtime) / 3600
        if age_h > max_age_hours:
            problems.append(f"database is {age_h:.0f}h old (limit {max_age_hours:.0f}h): {DB}")
    except FileNotFoundError:
        problems.append(f"database missing: {DB}")
    except OSError as e:
        problems.append(f"database unreadable ({e}): {DB}")
    info = launchd_info()
    if info is None:
        problems.append(f"LaunchAgent {LABEL} is not loaded (launchctl bootstrap gui/{os.getuid()} "
                        f"~/Library/LaunchAgents/{LABEL}.plist)")
    elif info["last_exit"] not in ("0", "(never exited)"):
        problems.append(f"last reindex exited with code {info['last_exit']}; see {LOG}")
    try:
        with open(LOG, "rb") as f:
            f.seek(0, os.SEEK_END)
            size = f.tell()
            f.seek(max(0, size - MAX_LOG_TAIL_BYTES), os.SEEK_SET)
            raw = f.read(MAX_LOG_TAIL_BYTES)
        tail = raw.decode("utf-8", errors="replace").splitlines()[-40:]
        bad = [l for l in tail if re.search(r"permission denied|operation not permitted|error", l, re.I)]
        if bad:
            problems.append(f"errors in {LOG.name}: {bad[-1][:120]}")
    except FileNotFoundError:
        pass
    except OSError as e:
        problems.append(f"could not read {LOG.name}: {e}")
    try:
        fp = fda_problem()
        if fp:
            problems.append(fp + " (re-add ~/.local/bin/plocate-updatedb in System Settings)")
    except (OSError, ImportError, Exception) as e:  # unreadable TCC db etc.: not our failure
        problems.append(f"could not verify the Full Disk Access grant: {e}")
    return problems


def main(argv):
    try:
        ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
        ap.add_argument("--max-age-hours", type=float, default=36)
        try:
            args = ap.parse_args(argv)
        except SystemExit as e:
            if e.code is None:
                return 0
            return e.code if isinstance(e.code, int) else 2
        try:
            max_age_hours = _validate_max_age_hours(args.max_age_hours)
        except ValueError as e:
            print(f"error: {e}", file=sys.stderr)
            return 2
        problems = check(max_age_hours)
        if problems:
            print("plocate reindex check failed:")
            for i, p in enumerate(problems, 1):
                print(f"  {i}. {p}")
        return 0
    except KeyboardInterrupt:
        print("interrupted", file=sys.stderr)
        return 130


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except KeyboardInterrupt:
        print("interrupted", file=sys.stderr)
        sys.exit(130)
