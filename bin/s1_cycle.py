#!/usr/bin/env python3
"""One scheduled S1 ingest cycle: Claude scan, Hermes sink, search index.

The adapters are one-shot, checkpoint-resuming commands; until 2026-10-12
nothing ever scheduled them, and the store sat seven weeks stale (last event
2026-08-24) without anyone noticing. launchd now runs this every 15 minutes
(`com.<site_ns>.s1-ingest`, roles/site_agents, `site_agents_s1_ingest_enabled`),
and `fleet-watch` pages when a producer's newest event gets old.

Steps, in order, each in its own process group with its exit status checked:

    claude-scan    s1_claude.py scan --quiet
    hermes-sink    s1_hermes.py sink
    …              (producer adapters)
    search-index   s1_search.py index --limit INDEX_LIMIT

No step depends on another succeeding (the index covers whatever is in the
store), so a failed step never skips the later ones; the cycle exits 1 if any
failed. ``search-index`` is capped per cycle so a backlog cannot consume the
whole deadline; the next cycle continues. Each step appends one line with its
counts (the numbers in its closing JSON) to `cycle.log` in the data directory,
which is capped at 1 MiB with one rotated generation (`cycle.log.1`).

``STEP_MIN_INTERVAL_S`` throttles heavy steps (today ``agy-scan``, hourly): such a
step is skipped, logged ``reason=min-interval``, until its marker file
``<step>.last-ok`` in the data directory is older than the interval. Only an
``ok`` run touches the marker, so a failed step retries on the next cycle.

Lock protocol (everything that writes the store honours it):

    ingest.lock       A flock(2) on this file is held for the whole cycle; the
                      file holds the owner's "pid=<pid> started=<epoch>". The
                      kernel drops the lock when the process dies, so a crash
                      cannot wedge it; a leftover file whose pid is gone is a
                      stale lock and is simply taken over (logged as such). A
                      cycle that finds the lock held logs "skipped: locked"
                      and exits 0: launchd never overlaps the job, so the
                      other holder is a hand run or `wait-idle`.
    maintenance.lock  Present = hands off. A cycle that finds it (before
                      taking ingest.lock, after taking it, or between steps)
                      logs "skipped: maintenance" and exits 0 without touching
                      the store. Migrations and CAS packing create it (write
                      your pid and purpose into it), then run
                      `s1_cycle.py wait-idle` to wait out a cycle already
                      running, do their work, and remove it.

Wedge guard: the cycle has a 50-minute budget (--deadline). When it runs out,
the running step's process group (the cycle's own children only, never a
pattern match) gets SIGTERM, then SIGKILL 10 s later, the remaining steps are
skipped, and the cycle exits 124. SIGTERM to the cycle (launchd bootout) is
forwarded to the running step the same way.

Usage:
    s1_cycle.py [run] [--deadline SECONDS]
    s1_cycle.py wait-idle [--timeout SECONDS]   # exit 0 once no cycle runs
"""
from __future__ import annotations

import argparse
import errno
import fcntl
import json
import os
import re
import signal
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

DATA_DIR = Path.home() / ".local" / "share" / "s1-evidence"
BIN_DIR = Path(__file__).resolve().parent
DEADLINE_S = 50 * 60
KILL_GRACE_S = 10
LOG_CAP_BYTES = 1 << 20
EXIT_FAILED = 1
EXIT_DEADLINE = 124
# Cap per-cycle indexing so a backlog cannot burn the whole deadline (and so
# catch-up spreads across the 15-minute calendar slots). Remaining pending
# events wait for the next cycle; build() is resumable.
INDEX_LIMIT = 4000
# Reserve headroom before the hard wedge guard so search-index commits, prints
# closing JSON, and exits cleanly with rc=0 instead of taking SIGTERM.
INDEX_DEADLINE_MARGIN_S = 60
# Do not spawn search-index when too little budget remains for open + a batch.
INDEX_MIN_BUDGET_S = 15
# Steps that need not run every cycle: seconds that must pass since the step's
# last successful run (marker file `<name>.last-ok` in the data dir). 3000 s
# sits under the hourly spacing of a 15-minute cycle, so the step runs once an
# hour at the same clock slot. agy-scan walks ~9 GB of stores and ~100k files.
STEP_MIN_INTERVAL_S = {"agy-scan": 3000}

# Default quiet hours during which heavy indexing is paused: 7am to 11pm local time.
# Ingest adapters still run every 15 min to keep the store fresh.
QUIET_HOURS_START = 7
QUIET_HOURS_END = 23


def in_quiet_hours(
    now: datetime | None = None,
    start: int = QUIET_HOURS_START,
    end: int = QUIET_HOURS_END,
) -> bool:
    """Return True if local time is between start and end hour (7am to 11pm)."""
    if start == end:
        return False
    current = (now or datetime.now()).astimezone()
    if start < end:
        return start <= current.hour < end
    return current.hour >= start or current.hour < end

VALID_HERMES_HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")


def hermes_sink_args(
    env: dict[str, str] | None = None,
    *,
    source_mode: str | None = None,
    source_host: str | None = None,
) -> list[str]:
    """Build s1_hermes.py arguments for the scheduled cycle.

    Explicit CLI `--hermes-source-mode {local,remote}` + `--hermes-source-host <host>`
    takes precedence over `S1_HERMES_REMOTE_SSH`. Fails closed (ValueError) on invalid
    mode, missing/invalid host in remote mode, or contradictory host in local mode.
    Never falls back to local state.db when remote mode is configured.
    """
    src = os.environ if env is None else env
    env_remote = src.get("S1_HERMES_REMOTE_SSH", "").strip()
    mode = (source_mode or "").strip().lower()
    host = (source_host or "").strip()

    if not mode:
        if host:
            raise ValueError("--hermes-source-host requires --hermes-source-mode remote")
        if env_remote:
            mode = "remote"
            host = env_remote
        else:
            mode = "local"

    if mode not in ("local", "remote"):
        raise ValueError(f"invalid --hermes-source-mode {mode!r} (must be 'local' or 'remote')")
    if mode == "local":
        if host:
            raise ValueError(f"contradictory config: --hermes-source-mode local with non-empty host {host!r}")
        return ["sink"]

    # mode == "remote"
    if not host:
        host = env_remote
    if not host or not VALID_HERMES_HOST_RE.match(host):
        raise ValueError(f"remote Hermes source mode requires a valid --hermes-source-host (got {host!r})")
    args = ["sink", "--remote-ssh", host]
    remote_cmd = src.get("S1_HERMES_REMOTE_CMD", "").strip()
    if remote_cmd:
        args.extend(["--remote-cmd", remote_cmd])
    source_uri = src.get("S1_HERMES_SOURCE_URI", "").strip()
    if source_uri:
        args.extend(["--source-uri", source_uri])
    return args


def build_steps(
    env: dict[str, str] | None = None,
    *,
    source_mode: str | None = None,
    source_host: str | None = None,
) -> list[tuple[str, str, list[str]]]:
    hermes_args = hermes_sink_args(env, source_mode=source_mode, source_host=source_host)
    return [
        (name, script, hermes_args if name == "hermes-sink" else list(args))
        for name, script, args in STEPS
    ]


STEPS: list[tuple[str, str, list[str]]] = [
    ("claude-scan", "s1_claude.py", ["scan", "--quiet"]),
    ("hermes-sink", "s1_hermes.py", ["sink"]),
    ("codex-scan", "s1_codex.py", ["scan", "--quiet"]),
    ("acprun-scan", "s1_acprun.py", ["scan", "--quiet"]),
    ("copilot-scan", "s1_copilot.py", ["scan", "--quiet"]),
    ("grok-scan", "s1_grok.py", ["scan", "--quiet"]),
    ("opencode-sink", "s1_opencode.py", ["sink"]),
    ("zcode-sink", "s1_zcode.py", ["sink"]),
    ("cursor-scan", "s1_cursor_cli.py", ["scan"]),
    ("agy-scan", "s1_agy.py", ["scan"]),
    ("crush-scan", "s1_crush.py", ["scan"]),
    ("cline-scan", "s1_cline.py", ["scan"]),
    ("qwen-scan", "s1_qwen.py", ["scan"]),
    ("cursor-ide-scan", "s1_cursor_ide.py", ["scan"]),
    ("cursor-transcripts-scan", "s1_cursor_transcripts.py", ["scan"]),
    ("search-index", "s1_search.py", ["index", "--limit", str(INDEX_LIMIT)]),
]


def now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


class CycleLog:
    def __init__(self, path: Path):
        self.path = path

    def line(self, text: str) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        try:
            if self.path.stat().st_size > LOG_CAP_BYTES:
                self.path.replace(self.path.with_name(self.path.name + ".1"))
        except FileNotFoundError:
            pass
        with self.path.open("a", encoding="utf-8") as fh:
            fh.write(f"{now_iso()} pid={os.getpid()} {text}\n")


def pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except OSError as exc:
        return exc.errno == errno.EPERM
    return True


def read_owner(path: Path) -> dict[str, int]:
    """Parse "pid=<n> started=<epoch>" from a lock file; {} when unreadable."""
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return {}
    owner = {}
    for field in text.split():
        key, _, value = field.partition("=")
        if value.isdigit():
            owner[key] = int(value)
    return owner


class IngestLock:
    """flock(2) on ingest.lock, with the owner's pid written inside."""

    def __init__(self, path: Path):
        self.path = path
        self.fd: int | None = None
        self.stale_owner: dict[str, int] = {}

    def try_acquire(self) -> bool:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(self.path, os.O_RDWR | os.O_CREAT, 0o644)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            os.close(fd)
            return False
        # The lock is ours; whatever pid the file still names is a dead run's.
        previous = read_owner(self.path)
        if previous.get("pid") and previous["pid"] != os.getpid():
            self.stale_owner = previous
        os.ftruncate(fd, 0)
        os.write(fd, f"pid={os.getpid()} started={int(time.time())}\n".encode())
        self.fd = fd
        return True

    def release(self) -> None:
        if self.fd is None:
            return
        # Empty the file before unlocking so nobody reads our pid as live.
        os.ftruncate(self.fd, 0)
        fcntl.flock(self.fd, fcntl.LOCK_UN)
        os.close(self.fd)
        self.fd = None


def last_json(text: str) -> dict[str, Any]:
    """The closing JSON object an adapter prints after any progress lines."""
    lines = text.splitlines()
    for start in range(len(lines) - 1, -1, -1):
        if lines[start].startswith("{"):
            try:
                value = json.loads("\n".join(lines[start:]))
            except ValueError:
                continue
            return value if isinstance(value, dict) else {}
    return {}


_LOG_STATUS_KEYS = ("stopped", "skipped")


def counts(result: dict[str, Any]) -> str:
    parts: list[str] = []
    for k, v in result.items():
        if isinstance(v, (int, float)) and not isinstance(v, bool):
            parts.append(f"{k}={v}")
        elif k in _LOG_STATUS_KEYS and isinstance(v, str):
            sanitized = re.sub(r"[^A-Za-z0-9._-]+", "_", v).strip("_")
            if sanitized:
                parts.append(f"{k}={sanitized}")
    return " ".join(parts)


def tail(path: Path, n: int = 20) -> list[str]:
    try:
        return path.read_text(encoding="utf-8", errors="replace").splitlines()[-n:]
    except OSError:
        return []


class Cycle:
    def __init__(self, args: argparse.Namespace):
        self.data_dir = Path(args.data_dir).expanduser()
        self.bin_dir = Path(args.bin_dir).expanduser()
        self.python = args.python
        self.store_args: list[str] = []
        if args.db:
            self.store_args += ["--db", args.db]
        if args.cas:
            self.store_args += ["--cas", args.cas]
        self.deadline = time.monotonic() + args.deadline
        self.budget = args.deadline
        self.log = CycleLog(self.data_dir / "cycle.log")
        self.maintenance = self.data_dir / "maintenance.lock"
        self.lock = IngestLock(self.data_dir / "ingest.lock")
        self.child: subprocess.Popen[bytes] | None = None
        self.terminated = False
        self.quiet_hours = getattr(args, "quiet_hours", True)
        self.quiet_hours_start = getattr(args, "quiet_hours_start", QUIET_HOURS_START)
        self.quiet_hours_end = getattr(args, "quiet_hours_end", QUIET_HOURS_END)
        self.hermes_source_mode = getattr(args, "hermes_source_mode", None)
        self.hermes_source_host = getattr(args, "hermes_source_host", None)

    # -- process control --------------------------------------------------

    def _signal_child(self, signum: int) -> None:
        """Signal the running step's process group: our own child only."""
        if self.child is not None:
            try:
                os.killpg(self.child.pid, signum)
            except ProcessLookupError:
                pass

    def _on_term(self, signum: int, _frame: Any) -> None:
        # Only flag and forward here; the step loop escalates to SIGKILL. Waiting
        # on the child inside a signal handler can deadlock on Popen's lock.
        self.terminated = True
        self._signal_child(signal.SIGTERM)

    def _wait(self, child: subprocess.Popen[bytes]) -> tuple[int, bool]:
        """Poll the step to completion under the wedge guard; (rc, timed_out)."""
        timed_out, term_at = False, None
        while True:
            rc = child.poll()
            if rc is not None:
                return rc, timed_out
            now = time.monotonic()
            if now >= self.deadline and not timed_out:
                timed_out = True
                self._signal_child(signal.SIGTERM)
            if term_at is None and (timed_out or self.terminated):
                term_at = now
            if term_at is not None and now - term_at > KILL_GRACE_S:
                self._signal_child(signal.SIGKILL)
            time.sleep(0.2)

    def run_step(self, name: str, script: str, argv: list[str], workdir: Path) -> str:
        """Run one step; returns ok | failed | deadline."""
        out_path, err_path = workdir / f"{name}.out", workdir / f"{name}.err"
        cmd = [self.python, "-I", str(self.bin_dir / script), *self.store_args, *argv]
        started = time.monotonic()
        with out_path.open("wb") as out, err_path.open("wb") as err:
            try:
                self.child = subprocess.Popen(cmd, stdout=out, stderr=err,
                                              stdin=subprocess.DEVNULL, start_new_session=True)
            except OSError as exc:
                self.log.line(f"step={name} status=failed rc=127 error={exc.__class__.__name__}")
                return "failed"
            try:
                rc, timed_out = self._wait(self.child)
            finally:
                self.child = None
        fields = [f"step={name}", "", f"rc={rc}", f"secs={time.monotonic() - started:.1f}"]
        result = counts(last_json(out_path.read_text(encoding="utf-8", errors="replace")))
        if result:
            fields.append(result)
        if timed_out:
            fields[1] = "status=killed"
            self.log.line(" ".join(fields + [f"reason=deadline-{self.budget}s"]))
            return "deadline"
        if rc != 0 or self.terminated:
            fields[1] = "status=failed"
            err_tail = tail(err_path)
            fields.append(f"error={json.dumps(err_tail[-1][:200] if err_tail else '')}")
            self.log.line(" ".join(fields))
            for line in err_tail:
                print(f"{name}: {line}", file=sys.stderr)
            return "failed"
        fields[1] = "status=ok"
        self.log.line(" ".join(fields))
        return "ok"

    # -- the cycle --------------------------------------------------------

    def run(self) -> int:
        if self.maintenance.exists():
            self.log.line("skipped: maintenance")
            return 0
        if not self.lock.try_acquire():
            owner = read_owner(self.lock.path)
            self.log.line(f"skipped: locked by pid={owner.get('pid', '?')}")
            return 0
        signal.signal(signal.SIGTERM, self._on_term)
        try:
            if self.lock.stale_owner:
                self.log.line(f"recovered stale lock from pid={self.lock.stale_owner.get('pid')}"
                              f" alive={pid_alive(self.lock.stale_owner['pid'])}")
            # Re-check now that the lock is ours: a maintainer may have created
            # maintenance.lock between the first check and the flock.
            if self.maintenance.exists():
                self.log.line("skipped: maintenance")
                return 0
            return self._steps()
        finally:
            self.lock.release()

    def _steps(self) -> int:
        started = time.monotonic()
        self.log.line("cycle start")
        statuses: dict[str, str] = {}
        with tempfile.TemporaryDirectory(prefix="s1-cycle-") as tmp:
            steps = build_steps(
                source_mode=self.hermes_source_mode,
                source_host=self.hermes_source_host,
            )
            for name, script, argv in steps:
                if self.terminated:
                    statuses[name] = "skipped"
                    self.log.line(f"step={name} status=skipped reason=terminated")
                    continue
                if "deadline" in statuses.values():
                    statuses[name] = "skipped"
                    self.log.line(f"step={name} status=skipped reason=deadline")
                    continue
                if self.maintenance.exists():
                    self.log.line(f"skipped: maintenance (before step={name})")
                    return EXIT_FAILED if "failed" in statuses.values() else 0
                if (
                    name == "search-index"
                    and self.quiet_hours
                    and in_quiet_hours(
                        start=self.quiet_hours_start, end=self.quiet_hours_end
                    )
                ):
                    statuses[name] = "skipped"
                    self.log.line(
                        f"step={name} status=skipped reason=quiet-hours"
                        f" ({self.quiet_hours_start:02d}:00-{self.quiet_hours_end:02d}:00)"
                    )
                    continue
                min_gap = STEP_MIN_INTERVAL_S.get(name)
                marker = self.data_dir / f"{name}.last-ok"
                if min_gap is not None:
                    try:
                        age = time.time() - marker.stat().st_mtime
                    except OSError:
                        age = None
                    if age is not None and 0 <= age < min_gap:
                        statuses[name] = "skipped"
                        self.log.line(
                            f"step={name} status=skipped reason=min-interval"
                            f" (last ok {age:.0f}s ago, every {min_gap}s)"
                        )
                        continue
                step_argv = list(argv)
                if name == "search-index":
                    remaining = self.deadline - time.monotonic()
                    if remaining <= INDEX_DEADLINE_MARGIN_S + INDEX_MIN_BUDGET_S:
                        statuses[name] = "skipped"
                        self.log.line(
                            f"step={name} status=skipped reason=deadline-budget"
                            f" remaining={remaining:.1f}s"
                        )
                        continue
                    budget = max(1, int(remaining - INDEX_DEADLINE_MARGIN_S))
                    step_argv.extend(["--time-budget-seconds", str(budget)])
                statuses[name] = self.run_step(name, script, step_argv, Path(tmp))
                if min_gap is not None and statuses[name] == "ok":
                    marker.touch()
        failed = [n for n, s in statuses.items() if s in ("failed", "deadline")]
        secs = f"{time.monotonic() - started:.1f}"
        if "deadline" in statuses.values():
            self.log.line(f"cycle end status=deadline secs={secs} failed={','.join(failed)}")
            return EXIT_DEADLINE
        if failed or self.terminated:
            self.log.line(f"cycle end status=failed secs={secs} failed={','.join(failed) or '-'}")
            return EXIT_FAILED
        self.log.line(f"cycle end status=ok secs={secs}")
        return 0


def wait_idle(args: argparse.Namespace) -> int:
    """Block until no cycle holds ingest.lock (then let go at once)."""
    lock = IngestLock(Path(args.data_dir).expanduser() / "ingest.lock")
    end = time.monotonic() + args.timeout
    while True:
        lock.path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(lock.path, os.O_RDWR | os.O_CREAT, 0o644)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            os.close(fd)
            if time.monotonic() >= end:
                owner = read_owner(lock.path)
                print(f"still locked by pid={owner.get('pid', '?')}", file=sys.stderr)
                return EXIT_FAILED
            time.sleep(1)
            continue
        fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)
        return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="One scheduled S1 ingest cycle")
    parser.add_argument("command", nargs="?", default="run", choices=("run", "wait-idle"))
    parser.add_argument("--data-dir", default=str(DATA_DIR),
                        help="lock files and cycle.log live here")
    parser.add_argument("--bin-dir", default=str(BIN_DIR), help="where the adapters are")
    parser.add_argument("--python", default=sys.executable, help="interpreter for the steps")
    parser.add_argument("--db", default=None, help="passed to every step")
    parser.add_argument("--cas", default=None, help="passed to every step")
    parser.add_argument("--deadline", type=int, default=DEADLINE_S,
                        help="wedge guard: seconds before the running step is killed")
    parser.add_argument(
        "--quiet-hours",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="pause search-index step between 7am and 11pm local time (default: true)",
    )
    parser.add_argument(
        "--quiet-hours-start",
        type=int,
        default=QUIET_HOURS_START,
        help=f"quiet hours start hour (default: {QUIET_HOURS_START})",
    )
    parser.add_argument(
        "--quiet-hours-end",
        type=int,
        default=QUIET_HOURS_END,
        help=f"quiet hours end hour (default: {QUIET_HOURS_END})",
    )
    parser.add_argument("--timeout", type=int, default=DEADLINE_S + 60,
                        help="wait-idle: seconds to wait")
    parser.add_argument(
        "--hermes-source-mode",
        default=None,
        help="Hermes S1 source mode: local (default) or remote (requires --hermes-source-host)",
    )
    parser.add_argument(
        "--hermes-source-host",
        default=None,
        help="SSH host alias for remote Hermes S1 source (e.g. vps-hub); valid only with --hermes-source-mode remote",
    )
    args = parser.parse_args(argv)
    if args.command == "wait-idle":
        return wait_idle(args)
    try:
        hermes_sink_args(source_mode=args.hermes_source_mode, source_host=args.hermes_source_host)
    except ValueError as exc:
        print(f"s1_cycle: invalid Hermes source configuration: {exc}", file=sys.stderr)
        return 2
    return Cycle(args).run()


if __name__ == "__main__":
    raise SystemExit(main())
