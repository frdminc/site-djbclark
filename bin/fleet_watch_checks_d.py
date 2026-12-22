#!/usr/bin/env python3
"""Run caller-owned executable drop-in scripts from <state-dir>/checks.d/ on fleet-watch's schedule.
No model, stdlib only.

  fleet-watch checks-d [--state-dir D] ls
  fleet-watch checks-d [--state-dir D] run [--dry-run] [--show-output] [--timeout SECS] [--total-timeout SECS]
  fleet-watch checks-d [--state-dir D] --scheduled

Environment:
  FLEET_WATCH_STATE                   state directory (default ~/.local/state/fleet-watch)
  FLEET_WATCH_CHECKS_D_TIMEOUT        per-script timeout in seconds (default 60, 1..300)
  FLEET_WATCH_CHECKS_D_TOTAL_TIMEOUT  total pass timeout in seconds (default 180, 1..600)
  FLEET_WATCH_CHECKS_D_FAIL_AFTER        consecutive failures before Hermes alert (default 3, 1..100)
  FLEET_WATCH_CHECKS_D_UNCHECKABLE_AFTER consecutive uncheckable runs before Hermes alert (default 3, 1..100)
  HERMES_BIN / HERMES_PING_TARGET        Hermes binary and target (inherited from fleet-watch)

Security and isolation invariants:
  - <state-dir> is opened by descriptor-walking every path component from `/` using
    O_DIRECTORY|O_NOFOLLOW (validating each hop and any intermediate symlink target such as
    macOS /var -> /private/var; missing components return a quiet no-op). The resulting
    pinned `state_fd` anchors checks.d, checks.d.lock, and checks-d-state.json via `dir_fd`.
  - <state-dir>/checks.d is opened via O_DIRECTORY|O_NOFOLLOW relative to `state_fd`, owned
    by the caller, with (mode & 0o022) == 0, and stays pinned (`checks_fd`) through execution.
  - Each drop-in name must match ^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$ (dotfiles and backup/doc
    suffixes such as .tmp, .bak, .disabled, .md, .txt, .json are skipped).
  - Regular files are verified via `dir_fd=checks_fd` (O_NOFOLLOW|O_NONBLOCK); caller-owned
    symlinks have their target parent descriptor-walked from `/` (every hop validated; higher
    root-owned sticky ancestors like /tmp on Linux allowed, immediate parents never writable)
    and target file verified via `dir_fd=parent_fd`. Right before spawn, target `(st_dev, st_ino)`
    is re-checked via `dir_fd` (Python stdlib on macOS lacks `fexecve`, so non-writable trusted
    ancestors plus pinned inode re-check bind pathname execution).
  - Scripts run one at a time under an exclusive flock on checks.d.lock (0600, O_NOFOLLOW,
    dir_fd=state_fd; unsafe existing lock files are rejected without modifying metadata).
  - Live non-blocking pipe draining caps captured stdout/stderr to 32 KiB per stream in memory
    (excess bytes discarded on the fly; zero output temp files).
  - Timeout teardown sends SIGTERM to the entire process group, polls killpg(pgid, 0) until
    ESRCH across a bounded grace window, and SIGKILLs any surviving group members. Execution
    reserves teardown headroom inside the absolute pass deadline so teardown does not overrun
    --total-timeout (with a minimal execution floor when --total-timeout is very small).
  - Scheduled and default diagnostics emit generated status only (no raw script output); pass
    --show-output on manual `run` to inspect sanitized failure output.
  - Pending alerts that could not send before a pass budget expired are flushed at the start of
    the next pass within that pass's deadline, so repeated end-of-pass timeouts cannot suppress
    alerts indefinitely.
  - State persistence is bounded (MAX_TRACKED_SCRIPTS, MAX_STATE_BYTES), catches read/fstat
    OSErrors explicitly, and preserves on-disk state on transient read I/O errors.
  - Exit code 0 is ok; exit code 2 is `uncheckable` (printed and stored as `uncheckable`,
    reported in the pass summary, preserves previous failure count and recovery state, does
    not send a finding alert on its own, and escalates once after DEFAULT_UNCHECKABLE_AFTER
    consecutive passes); all other non-zero exit codes count as failures.
"""
from __future__ import annotations

import argparse
import errno
import fcntl
import json
import math
import os
import re
import select
import shutil
import signal
import stat
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")
SKIP_SUFFIXES = (".tmp", ".bak", ".disabled", ".orig", ".swp", ".md", ".txt", ".json", "~")
CTRL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]+")

DEFAULT_SCRIPT_TIMEOUT = 60.0
MIN_SCRIPT_TIMEOUT = 1.0
MAX_SCRIPT_TIMEOUT = 300.0
DEFAULT_TOTAL_TIMEOUT = 180.0
MAX_TOTAL_TIMEOUT = 600.0
DEFAULT_FAIL_AFTER = 3
DEFAULT_UNCHECKABLE_AFTER = 3
MAX_OUTPUT_BYTES = 32 * 1024
MAX_STATE_BYTES = 256 * 1024
MAX_TRACKED_SCRIPTS = 500
MAX_SYMLINK_HOPS = 16
TERM_GRACE_SECS = 1.0
KILL_REAP_SECS = 0.5
TEARDOWN_RESERVE_SECS = TERM_GRACE_SECS + KILL_REAP_SECS
DEFAULT_TARGET = "telegram:838808636:44130"


@dataclass
class CheckEntry:
    name: str
    valid: bool
    resolved: str | None = None
    is_symlink: bool = False
    reason: str = ""


def _sanitize(text: str, limit: int = 120) -> str:
    cleaned = CTRL_RE.sub(" ", text).strip()
    if len(cleaned) > limit:
        return cleaned[: limit - 1] + "…"
    return cleaned


def _env_float(name: str, default: float, lo: float, hi: float) -> float:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        val = float(raw)
    except ValueError:
        return default
    if not math.isfinite(val):
        return default
    return max(lo, min(hi, val))


def _env_int(name: str, default: int, lo: int, hi: int) -> int:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        val = int(raw)
    except ValueError:
        return default
    return max(lo, min(hi, val))


def _default_state_dir() -> Path:
    raw = os.environ.get("FLEET_WATCH_STATE", "").strip()
    if raw:
        return Path(raw)
    return Path.home() / ".local" / "state" / "fleet-watch"


def _verify_dir_mode(
    st: os.stat_result,
    path_label: str,
    *,
    uid: int,
    allow_root: bool,
    allow_root_sticky: bool,
) -> str | None:
    if not stat.S_ISDIR(st.st_mode):
        return f"not a directory: {path_label}"
    allowed = {uid, 0} if allow_root else {uid}
    if st.st_uid not in allowed:
        return f"untrusted owner uid={st.st_uid} on {path_label}"
    if (st.st_mode & 0o022) != 0:
        if not (allow_root_sticky and st.st_uid == 0 and (st.st_mode & stat.S_ISVTX) != 0):
            return f"group/world writable mode={oct(stat.S_IMODE(st.st_mode))} on {path_label}"
    return None


def _open_dir_trusted_walk(
    path: Path,
    *,
    final_allow_root: bool,
    allow_terminal_symlink: bool = False,
) -> tuple[int | None, Path | None, str | None]:
    """Walk `path` from `/` using per-hop O_DIRECTORY|O_NOFOLLOW descriptors without lexical `..` collapse.

    Preserves component order (never calling `os.path.abspath` which collapses `symlink/..` lexically)
    so every directory hop and intermediate symlink target hop is validated in true filesystem order.
    Returns (dir_fd, canonical_path, error). Missing path returns (None, None, 'missing').
    """
    uid = os.geteuid()
    raw_str = os.fspath(path)
    if raw_str.startswith("/"):
        joined = raw_str
    else:
        joined = os.getcwd().rstrip("/") + "/" + raw_str
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | os.O_NOFOLLOW | os.O_CLOEXEC

    try:
        root_fd = os.open("/", dir_flags)
    except OSError as exc:
        return None, None, f"cannot open /: {exc.strerror}"

    stack: list[tuple[int, str]] = [(root_fd, "/")]
    queue: list[str] = [p for p in joined.split("/") if p and p != "."]
    hops_left = MAX_SYMLINK_HOPS

    def _close_stack() -> None:
        while stack:
            fd_i, _ = stack.pop()
            try:
                os.close(fd_i)
            except OSError:
                pass

    try:
        root_st = os.fstat(root_fd)
        r_err = _verify_dir_mode(root_st, "/", uid=uid, allow_root=True, allow_root_sticky=False)
        if r_err is not None:
            _close_stack()
            return None, None, r_err

        while queue:
            part = queue.pop(0)
            is_last = len(queue) == 0
            cur_fd, cur_label = stack[-1]

            if part == "..":
                if len(stack) > 1:
                    old_fd, _ = stack.pop()
                    os.close(old_fd)
                continue

            next_label = f"/{part}" if cur_label == "/" else f"{cur_label}/{part}"
            try:
                lst = os.lstat(part, dir_fd=cur_fd)
            except FileNotFoundError:
                _close_stack()
                return None, None, "missing"
            except OSError as exc:
                _close_stack()
                return None, None, f"cannot lstat {next_label}: {exc.strerror}"

            if stat.S_ISLNK(lst.st_mode):
                if is_last and not allow_terminal_symlink:
                    _close_stack()
                    return None, None, f"symlink not allowed: {next_label}"
                if lst.st_uid not in (uid, 0):
                    _close_stack()
                    return None, None, f"untrusted symlink owner uid={lst.st_uid} on {next_label}"
                # Current parent of the symlink must be safe (may be root-owned sticky if higher ancestor).
                cur_st = os.fstat(cur_fd)
                p_err = _verify_dir_mode(cur_st, cur_label, uid=uid, allow_root=True, allow_root_sticky=True)
                if p_err is not None:
                    _close_stack()
                    return None, None, p_err
                hops_left -= 1
                if hops_left < 0:
                    _close_stack()
                    return None, None, f"too many symlink hops at {next_label}"
                try:
                    target = os.readlink(part, dir_fd=cur_fd)
                except OSError as exc:
                    _close_stack()
                    return None, None, f"cannot readlink {next_label}: {exc.strerror}"
                target_parts = [p for p in target.split("/") if p and p != "."]
                if target.startswith("/"):
                    while len(stack) > 1:
                        old_fd, _ = stack.pop()
                        os.close(old_fd)
                queue = target_parts + queue
                continue

            try:
                next_fd = os.open(part, dir_flags, dir_fd=cur_fd)
            except FileNotFoundError:
                _close_stack()
                return None, None, "missing"
            except OSError as exc:
                _close_stack()
                if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                    return None, None, f"not a real directory: {next_label}"
                return None, None, f"cannot open {next_label}: {exc.strerror}"

            try:
                nst = os.fstat(next_fd)
            except OSError as exc:
                os.close(next_fd)
                _close_stack()
                return None, None, f"cannot stat {next_label}: {exc.strerror}"

            if is_last:
                d_err = _verify_dir_mode(
                    nst,
                    next_label,
                    uid=uid,
                    allow_root=final_allow_root,
                    allow_root_sticky=False,
                )
            else:
                d_err = _verify_dir_mode(
                    nst,
                    next_label,
                    uid=uid,
                    allow_root=True,
                    allow_root_sticky=True,
                )
            if d_err is not None:
                os.close(next_fd)
                _close_stack()
                return None, None, d_err

            stack.append((next_fd, next_label))

        final_fd, final_label = stack.pop()
        _close_stack()
        # Re-verify final directory itself (handles path == "/").
        fst = os.fstat(final_fd)
        f_err = _verify_dir_mode(
            fst,
            final_label,
            uid=uid,
            allow_root=final_allow_root,
            allow_root_sticky=False,
        )
        if f_err is not None:
            os.close(final_fd)
            return None, None, f_err
        return final_fd, Path(final_label), None
    except OSError as exc:
        _close_stack()
        return None, None, f"directory walk failed: {exc.strerror}"


def _open_verified_file_at(parent_fd: int, name: str) -> tuple[int | None, os.stat_result | None, str | None]:
    uid = os.geteuid()
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    try:
        fd = os.open(name, flags, dir_fd=parent_fd)
    except OSError as exc:
        return None, None, f"cannot open target ({exc.strerror})"
    try:
        st = os.fstat(fd)
    except OSError as exc:
        os.close(fd)
        return None, None, f"cannot stat target ({exc.strerror})"
    if not stat.S_ISREG(st.st_mode):
        os.close(fd)
        return None, None, "not a regular file"
    if st.st_uid != uid:
        os.close(fd)
        return None, None, f"untrusted owner uid={st.st_uid}"
    if (st.st_mode & 0o022) != 0:
        os.close(fd)
        return None, None, f"group/world writable mode={oct(stat.S_IMODE(st.st_mode))}"
    if (st.st_mode & 0o100) == 0:
        os.close(fd)
        return None, None, "not owner-executable"
    return fd, st, None


def _resolve_and_verify_symlink_target(
    checks_dir: Path,
    checks_fd: int,
    name: str,
) -> tuple[int | None, int | None, str | None, Path | None, os.stat_result | None, str | None]:
    """Descriptor-walk a caller-owned symlink in checks.d to its target file, verifying every hop.

    Returns (parent_fd, target_fd, leaf_name, canonical_target_path, target_stat, error).
    Caller must close both parent_fd and target_fd when not None.
    """
    uid = os.geteuid()
    try:
        lst = os.lstat(name, dir_fd=checks_fd)
    except OSError as exc:
        return None, None, None, None, None, f"lstat failed ({exc.strerror})"
    if not stat.S_ISLNK(lst.st_mode):
        return None, None, None, None, None, "expected symlink"
    if lst.st_uid != uid:
        return None, None, None, None, None, f"symlink untrusted owner uid={lst.st_uid}"

    cur_dir = checks_dir
    cur_name = name
    hops_left = MAX_SYMLINK_HOPS
    parent_fd: int | None = None
    keep_parent = False

    try:
        while True:
            if parent_fd is None:
                raw_target = os.readlink(cur_name, dir_fd=checks_fd)
            else:
                raw_target = os.readlink(cur_name, dir_fd=parent_fd)
            hops_left -= 1
            if hops_left < 0:
                return None, None, None, None, None, "too many symlink hops"

            if raw_target.startswith("/"):
                raw_str = raw_target
            else:
                raw_str = str(cur_dir).rstrip("/") + "/" + raw_target
            # Split parent vs leaf without lexical `..` collapse.
            stripped = raw_str.rstrip("/")
            if "/" not in stripped:
                return None, None, None, None, None, "symlink target has no parent"
            parent_str, leaf = stripped.rsplit("/", 1)
            parent_str = parent_str or "/"
            if not leaf or leaf in (".", ".."):
                return None, None, None, None, None, "symlink target has no regular filename"

            if parent_fd is not None:
                os.close(parent_fd)
                parent_fd = None

            p_fd, canon_parent, p_err = _open_dir_trusted_walk(
                Path(parent_str),
                final_allow_root=True,
                allow_terminal_symlink=True,
            )
            if p_err is not None or p_fd is None or canon_parent is None:
                return None, None, None, None, None, p_err or "untrusted target parent"
            parent_fd = p_fd
            cur_dir = canon_parent
            cur_name = leaf

            try:
                leaf_lst = os.lstat(leaf, dir_fd=parent_fd)
            except OSError as exc:
                return None, None, None, None, None, f"cannot lstat target ({exc.strerror})"

            if stat.S_ISLNK(leaf_lst.st_mode):
                if leaf_lst.st_uid not in (uid, 0):
                    return None, None, None, None, None, f"untrusted chained symlink owner uid={leaf_lst.st_uid}"
                continue

            tfd, tst, f_err = _open_verified_file_at(parent_fd, leaf)
            if f_err is not None or tfd is None or tst is None:
                if tfd is not None:
                    os.close(tfd)
                return None, None, None, None, None, f_err or "invalid target"
            keep_parent = True
            return parent_fd, tfd, leaf, canon_parent / leaf, tst, None
    except OSError as exc:
        return None, None, None, None, None, f"symlink resolution failed ({exc.strerror})"
    finally:
        if parent_fd is not None and not keep_parent:
            os.close(parent_fd)


def _inspect_entry(checks_dir: Path, checks_fd: int, name: str) -> CheckEntry | None:
    if name.startswith(".") or name.endswith(SKIP_SUFFIXES):
        return None
    if not NAME_RE.match(name):
        return CheckEntry(name=_sanitize(name, 60), valid=False, reason="invalid filename")

    try:
        lst = os.lstat(name, dir_fd=checks_fd)
    except OSError as exc:
        return CheckEntry(name=name, valid=False, reason=f"lstat failed ({exc.strerror})")

    if stat.S_ISLNK(lst.st_mode):
        pfd, tfd, _, canon_target, _, err = _resolve_and_verify_symlink_target(checks_dir, checks_fd, name)
        if tfd is not None:
            os.close(tfd)
        if pfd is not None:
            os.close(pfd)
        if err is not None or canon_target is None:
            return CheckEntry(name=name, valid=False, is_symlink=True, reason=err or "invalid symlink")
        return CheckEntry(name=name, valid=True, resolved=str(canon_target), is_symlink=True)

    if not stat.S_ISREG(lst.st_mode):
        return CheckEntry(name=name, valid=False, reason="not a regular file or symlink")

    tfd, _, err = _open_verified_file_at(checks_fd, name)
    if tfd is not None:
        os.close(tfd)
    if err is not None:
        return CheckEntry(name=name, valid=False, reason=err)
    return CheckEntry(name=name, valid=True, resolved=str(checks_dir / name), is_symlink=False)


def discover_checks_anchored(
    state_dir: Path,
) -> tuple[int | None, int | None, Path | None, list[CheckEntry], str | None]:
    """Descriptor-walk state_dir and checks.d, returning pinned (state_fd, checks_fd, resolved_state, entries, fatal).

    Caller must close both fds when not None. Missing state_dir or checks.d returns (None, None, None, [], None).
    """
    state_fd, resolved_state, state_err = _open_dir_trusted_walk(
        state_dir,
        final_allow_root=False,
        allow_terminal_symlink=False,
    )
    if state_err == "missing":
        return None, None, None, [], None
    if state_err is not None or state_fd is None or resolved_state is None:
        return None, None, None, [], f"state dir {state_dir}: {state_err}"

    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | os.O_NOFOLLOW | os.O_CLOEXEC
    try:
        checks_fd = os.open("checks.d", dir_flags, dir_fd=state_fd)
    except FileNotFoundError:
        os.close(state_fd)
        return None, None, None, [], None
    except OSError as exc:
        os.close(state_fd)
        if exc.errno in (errno.ELOOP, errno.ENOTDIR):
            return None, None, None, [], f"checks.d {resolved_state / 'checks.d'}: not a real directory ({exc.strerror})"
        return None, None, None, [], f"checks.d {resolved_state / 'checks.d'}: cannot open ({exc.strerror})"

    try:
        st = os.fstat(checks_fd)
        err = _verify_dir_mode(
            st,
            str(resolved_state / "checks.d"),
            uid=os.geteuid(),
            allow_root=False,
            allow_root_sticky=False,
        )
        if err is not None:
            os.close(checks_fd)
            os.close(state_fd)
            return None, None, None, [], f"checks.d {resolved_state / 'checks.d'}: {err}"
        checks_dir = resolved_state / "checks.d"
        names = sorted(os.listdir(checks_fd))
        entries: list[CheckEntry] = []
        for name in names:
            entry = _inspect_entry(checks_dir, checks_fd, name)
            if entry is not None:
                entries.append(entry)
        return state_fd, checks_fd, resolved_state, entries, None
    except OSError as exc:
        os.close(checks_fd)
        os.close(state_fd)
        return None, None, None, [], f"checks.d scan failed: {exc.strerror}"


def _acquire_lock(state_fd: int, *, nonblocking: bool) -> tuple[int | None, str | None]:
    """Acquire exclusive flock on checks.d.lock anchored to state_fd; reject unsafe existing locks without chmod."""
    flags = os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC
    try:
        fd = os.open("checks.d.lock", flags, 0o600, dir_fd=state_fd)
    except OSError as exc:
        return None, f"cannot open checks.d.lock: {exc.strerror}"
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid():
            os.close(fd)
            return None, "unsafe checks.d.lock (non-regular or wrong owner)"
        if (st.st_mode & 0o077) != 0:
            os.close(fd)
            return None, f"unsafe checks.d.lock permissions mode={oct(stat.S_IMODE(st.st_mode))}"
        op = fcntl.LOCK_EX | (fcntl.LOCK_NB if nonblocking else 0)
        try:
            fcntl.flock(fd, op)
        except BlockingIOError:
            os.close(fd)
            return None, "locked"
        return fd, None
    except OSError as exc:
        os.close(fd)
        return None, f"lock failed: {exc.strerror}"


def _load_state(state_fd: int) -> tuple[dict[str, dict[str, Any]], str | None, bool]:
    """Load state anchored to state_fd. Returns (state_dict, warning_msg, preserve_on_io_error)."""
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    try:
        fd = os.open("checks-d-state.json", flags, dir_fd=state_fd)
    except FileNotFoundError:
        return {}, None, False
    except OSError as exc:
        return {}, f"cannot open checks-d-state.json ({exc.strerror})", True
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid():
            return {}, "unsafe checks-d-state.json (non-regular or wrong owner)", True
        if (st.st_mode & 0o077) != 0:
            return {}, f"unsafe checks-d-state.json mode={oct(stat.S_IMODE(st.st_mode))}", True
        if st.st_size > MAX_STATE_BYTES:
            return {}, f"checks-d-state.json exceeds {MAX_STATE_BYTES} byte cap", False
        with os.fdopen(fd, "rb") as f:
            fd = -1
            raw = f.read(MAX_STATE_BYTES + 1)
    except OSError as exc:
        return {}, f"cannot read checks-d-state.json ({exc.strerror})", True
    finally:
        if fd >= 0:
            os.close(fd)
    if len(raw) > MAX_STATE_BYTES:
        return {}, f"checks-d-state.json exceeds {MAX_STATE_BYTES} byte cap", False
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        return {}, f"corrupt checks-d-state.json ({exc})", False
    if not isinstance(data, dict) or not isinstance(data.get("scripts"), dict):
        return {}, "malformed checks-d-state.json structure", False
    out: dict[str, dict[str, Any]] = {}
    for k, v in data["scripts"].items():
        if isinstance(k, str) and isinstance(v, dict):
            failures = int(v.get("failures", 0)) if isinstance(v.get("failures"), int) and not isinstance(v.get("failures"), bool) else 0
            uncheckable_streak = (
                int(v.get("uncheckable_streak", 0))
                if isinstance(v.get("uncheckable_streak"), int) and not isinstance(v.get("uncheckable_streak"), bool)
                else 0
            )
            entry_state: dict[str, Any] = {
                "failures": max(0, failures),
                "alerted": bool(v.get("alerted", False)),
                "last_status": str(v.get("last_status", "failed"))[:32] if isinstance(v.get("last_status"), str) else "failed",
                "uncheckable_streak": max(0, uncheckable_streak),
                "uncheckable_alerted": bool(v.get("uncheckable_alerted", False)),
            }
            if isinstance(v.get("last_failure_status"), str) and v.get("last_failure_status"):
                entry_state["last_failure_status"] = v["last_failure_status"][:32]
            out[k] = entry_state
    return out, None, False


def _save_state(state_fd: int, scripts: dict[str, dict[str, Any]]) -> str | None:
    """Bound and atomically persist state anchored to state_fd."""
    if len(scripts) > MAX_TRACKED_SCRIPTS:
        prioritized = sorted(
            scripts.items(),
            key=lambda kv: (
                0 if (
                    kv[1].get("alerted")
                    or kv[1].get("failures", 0) > 0
                    or kv[1].get("uncheckable_alerted")
                    or kv[1].get("uncheckable_streak", 0) > 0
                ) else 1,
                kv[0],
            ),
        )[:MAX_TRACKED_SCRIPTS]
        bounded = dict(prioritized)
    else:
        bounded = dict(scripts)
    payload_bytes = (json.dumps({"version": 1, "scripts": bounded}, sort_keys=True, indent=2) + "\n").encode("utf-8")
    if len(payload_bytes) > MAX_STATE_BYTES:
        return f"serialized state ({len(payload_bytes)}B) exceeds {MAX_STATE_BYTES}B cap"

    tmp_name = f".checks-d-state.{os.getpid()}.{time.monotonic_ns()}.tmp"
    flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = -1
    try:
        fd = os.open(tmp_name, flags, 0o600, dir_fd=state_fd)
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as f:
            fd = -1
            f.write(payload_bytes)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_name, "checks-d-state.json", src_dir_fd=state_fd, dst_dir_fd=state_fd)
        return None
    except OSError as exc:
        if fd >= 0:
            os.close(fd)
        try:
            os.unlink(tmp_name, dir_fd=state_fd)
        except OSError:
            pass
        return f"cannot save checks-d-state.json ({exc.strerror})"


def _resolve_hermes(budget_s: float) -> tuple[str | None, str]:
    hermes = os.environ.get("HERMES_BIN") or os.environ.get("FLEET_WATCH_HERMES") or ""
    if not hermes:
        hermes = shutil.which("hermes") or str(Path.home() / ".local" / "bin" / "hermes")
    target = os.environ.get("HERMES_PING_TARGET") or os.environ.get("FLEET_WATCH_TO") or ""
    if not target and budget_s > 0.3:
        inbox_bin = Path(__file__).resolve().parent / "inbox-target"
        if inbox_bin.is_file() and os.access(str(inbox_bin), os.X_OK):
            try:
                r = subprocess.run(
                    [str(inbox_bin)],
                    capture_output=True,
                    text=True,
                    timeout=min(5.0, budget_s),
                )
                if r.returncode == 0 and r.stdout.strip():
                    target = r.stdout.strip().splitlines()[0].strip()
            except (OSError, subprocess.SubprocessError):
                pass
    return (hermes if hermes and os.path.isfile(hermes) and os.access(hermes, os.X_OK) else None), (target or DEFAULT_TARGET)


def _send_ping(message: str, *, deadline_mono: float) -> bool:
    rem = deadline_mono - time.monotonic()
    if rem <= 0.25:
        print(f"checks.d: pass budget exhausted; deferred ping: {_sanitize(message, 160)}", file=sys.stderr)
        return False
    hermes, target = _resolve_hermes(min(5.0, rem))
    if not hermes:
        print(f"checks.d: hermes binary unavailable; skipped ping: {_sanitize(message, 160)}", file=sys.stderr)
        return False
    rem = deadline_mono - time.monotonic()
    if rem <= 0.25:
        print(f"checks.d: pass budget exhausted; deferred ping: {_sanitize(message, 160)}", file=sys.stderr)
        return False
    try:
        r = subprocess.run(
            [hermes, "send", target, message],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
            timeout=min(20.0, rem),
        )
        return r.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def _pgrp_alive(pgid: int) -> bool:
    try:
        os.killpg(pgid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def _terminate_pgrp(proc: subprocess.Popen[bytes], *, hard_deadline: float | None = None) -> None:
    """Terminate the entire process group, strictly clamping all waits inside hard_deadline while guaranteeing SIGKILL."""
    pgid = proc.pid
    try:
        os.killpg(pgid, signal.SIGTERM)
    except OSError:
        try:
            proc.terminate()
        except OSError:
            pass

    now = time.monotonic()
    grace_cap = TERM_GRACE_SECS
    if hard_deadline is not None:
        rem_total = max(0.0, hard_deadline - now)
        grace_cap = min(grace_cap, rem_total * 0.6)
    grace_end = now + grace_cap
    while True:
        rem_w = grace_end - time.monotonic()
        if rem_w <= 0.0:
            break
        if proc.poll() is None:
            try:
                proc.wait(timeout=min(0.05, rem_w))
            except subprocess.TimeoutExpired:
                pass
        if proc.poll() is not None and not _pgrp_alive(pgid):
            return
        rem_s = grace_end - time.monotonic()
        if rem_s > 0.0:
            time.sleep(min(0.02, rem_s))

    # Unconditionally escalate to SIGKILL if leader or any group member still survives.
    if proc.poll() is not None and not _pgrp_alive(pgid):
        return
    try:
        os.killpg(pgid, signal.SIGKILL)
    except OSError:
        try:
            proc.kill()
        except OSError:
            pass

    now2 = time.monotonic()
    reap_cap = KILL_REAP_SECS
    if hard_deadline is not None:
        reap_cap = min(reap_cap, max(0.0, hard_deadline - now2))
    reap_end = now2 + reap_cap
    while True:
        rem_r = reap_end - time.monotonic()
        if rem_r <= 0.0:
            break
        if proc.poll() is None:
            try:
                proc.wait(timeout=min(0.05, rem_r))
            except subprocess.TimeoutExpired:
                pass
        if proc.poll() is not None and not _pgrp_alive(pgid):
            return
        rem_s = reap_end - time.monotonic()
        if rem_s > 0.0:
            time.sleep(min(0.02, rem_s))


def _run_one_script(
    entry: CheckEntry,
    *,
    state_dir: Path,
    checks_fd: int,
    exec_deadline: float,
    pass_deadline: float,
    scheduled: bool,
) -> tuple[str, str, str]:
    """Execute one drop-in script anchored via validated parent dir_fd with live bounded pipes and full pgrp teardown."""
    checks_dir = state_dir / "checks.d"
    owned_parent_fd: int | None = None
    if entry.is_symlink:
        pfd, tfd, leaf_name, canon_target, tst, v_err = _resolve_and_verify_symlink_target(
            checks_dir, checks_fd, entry.name
        )
        owned_parent_fd = pfd
        parent_fd = pfd
    else:
        parent_fd = checks_fd
        leaf_name = entry.name
        tfd, tst, v_err = _open_verified_file_at(checks_fd, entry.name)
        canon_target = checks_dir / entry.name

    if v_err is not None or tfd is None or tst is None or canon_target is None or parent_fd is None or not leaf_name:
        if tfd is not None:
            os.close(tfd)
        if owned_parent_fd is not None:
            os.close(owned_parent_fd)
        return "failed", "skipped", v_err or "invalid target"

    env = dict(os.environ)
    env["FLEET_WATCH_STATE_DIR"] = str(state_dir)
    env["FLEET_WATCH_CHECKS_D_DIR"] = str(checks_dir)
    env["FLEET_WATCH_DRY_RUN"] = "0"
    env["FLEET_WATCH_SCHEDULED"] = "1" if scheduled else "0"

    try:
        # Descriptor-relative inode check anchored to the validated parent dir_fd right before spawn.
        lst = os.lstat(leaf_name, dir_fd=parent_fd)
        if lst.st_dev != tst.st_dev or lst.st_ino != tst.st_ino:
            return "failed", "skipped", "target changed before exec"
        if time.monotonic() >= exec_deadline:
            return "failed", "timeout", "budget exhausted before exec"
        # Python stdlib on macOS lacks fexecve; non-writable validated ancestor chain + parent_fd check bind path.
        exec_path = str(canon_target)
        proc = subprocess.Popen(
            [exec_path],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
            start_new_session=True,
            close_fds=True,
        )
    except OSError as exc:
        return "failed", "exec-error", _sanitize(str(exc), 120)
    finally:
        os.close(tfd)
        if owned_parent_fd is not None:
            os.close(owned_parent_fd)

    assert proc.stdout is not None and proc.stderr is not None
    out_fd = proc.stdout.fileno()
    err_fd = proc.stderr.fileno()
    os.set_blocking(out_fd, False)
    os.set_blocking(err_fd, False)

    out_buf = bytearray()
    err_buf = bytearray()
    open_fds = {out_fd: out_buf, err_fd: err_buf}
    timed_out = False

    try:
        while True:
            rem = exec_deadline - time.monotonic()
            if rem <= 0:
                timed_out = True
                break
            if open_fds:
                ready, _, _ = select.select(list(open_fds.keys()), [], [], min(0.1, rem))
                for fd in ready:
                    try:
                        chunk = os.read(fd, 8192)
                    except BlockingIOError:
                        continue
                    except OSError:
                        chunk = b""
                    if not chunk:
                        open_fds.pop(fd, None)
                    else:
                        buf = open_fds[fd]
                        if len(buf) < MAX_OUTPUT_BYTES:
                            take = MAX_OUTPUT_BYTES - len(buf)
                            buf.extend(chunk[:take])
            if proc.poll() is not None and not open_fds:
                break
            if not open_fds and proc.poll() is None:
                try:
                    proc.wait(timeout=min(0.1, max(0.01, exec_deadline - time.monotonic())))
                except subprocess.TimeoutExpired:
                    pass
    finally:
        if timed_out:
            _terminate_pgrp(proc, hard_deadline=pass_deadline)
        try:
            proc.stdout.close()
        except OSError:
            pass
        try:
            proc.stderr.close()
        except OSError:
            pass

    if timed_out:
        return "failed", "timeout", "timed out"

    rc = proc.poll()
    if rc == 0:
        return "ok", "ok", ""
    err_txt = err_buf.decode("utf-8", errors="replace").strip()
    out_txt = out_buf.decode("utf-8", errors="replace").strip()
    first_line = (err_txt or out_txt).splitlines()[:1]
    detail = _sanitize(first_line[0], 120) if first_line else ""
    if rc == 2:
        return "uncheckable", "uncheckable", detail
    return "failed", f"exit {rc}", detail


def cmd_ls(state_dir: Path) -> int:
    state_fd, checks_fd, resolved, entries, fatal = discover_checks_anchored(state_dir)
    if checks_fd is not None:
        os.close(checks_fd)
    if state_fd is not None:
        os.close(state_fd)
    if fatal is not None:
        print(f"checks.d: error: {fatal}", file=sys.stderr)
        return 1
    if not entries:
        loc = (resolved / "checks.d") if resolved else (state_dir / "checks.d")
        print(f"checks.d: none in {loc}")
        return 0
    for e in entries:
        if e.valid:
            print(f"ok\t{e.name}\t{e.resolved}")
        else:
            print(f"skip\t{e.name}\t{e.reason}")
    return 0


def cmd_run(
    state_dir: Path,
    *,
    dry_run: bool,
    scheduled: bool,
    show_output: bool,
    script_timeout: float,
    total_timeout: float,
    fail_after: int,
    uncheckable_after: int = DEFAULT_UNCHECKABLE_AFTER,
) -> int:
    state_fd, checks_fd, resolved_state, entries, fatal = discover_checks_anchored(state_dir)
    if fatal is not None:
        if checks_fd is not None:
            os.close(checks_fd)
        if state_fd is not None:
            os.close(state_fd)
        print(f"checks.d: error: {fatal}", file=sys.stderr)
        return 1
    if state_fd is None or checks_fd is None or resolved_state is None or not entries:
        if checks_fd is not None:
            os.close(checks_fd)
        if state_fd is not None:
            os.close(state_fd)
        return 0

    if dry_run:
        os.close(checks_fd)
        os.close(state_fd)
        for e in entries:
            if e.valid:
                print(f"would-run\t{e.name}\t{e.resolved}\ttimeout={script_timeout:g}s")
            else:
                print(f"skip\t{e.name}\t{e.reason}", file=sys.stderr)
        return 0

    try:
        lock_fd, lock_err = _acquire_lock(state_fd, nonblocking=scheduled)
        if lock_err == "locked":
            return 0
        if lock_err is not None or lock_fd is None:
            print(f"checks.d: error: {lock_err}", file=sys.stderr)
            return 1

        try:
            state, load_err, preserve_state = _load_state(state_fd)
            if load_err is not None:
                print(f"checks.d: warning: {load_err}", file=sys.stderr)
            valid_names = {e.name for e in entries if e.valid}
            state = {k: v for k, v in state.items() if k in valid_names}

            pass_deadline = time.monotonic() + total_timeout
            had_failure = False

            # Flush any eligible deferred alerts from prior budget-exhausted passes first so
            # repeatable end-of-pass timeouts can never suppress their own alert indefinitely.
            for name in sorted(state):
                rec = state[name]
                if int(rec.get("failures", 0)) >= fail_after and not rec.get("alerted"):
                    status_lbl = str(rec.get("last_failure_status") or "")
                    if not status_lbl:
                        cur_lbl = str(rec.get("last_status") or "failed")
                        status_lbl = "failed" if cur_lbl == "uncheckable" else cur_lbl
                    msg = f"checks.d: {name} failed {rec['failures']}x ({status_lbl})"
                    if _send_ping(msg, deadline_mono=pass_deadline):
                        rec["alerted"] = True
                        rec["uncheckable_alerted"] = False
                if int(rec.get("uncheckable_streak", 0)) >= uncheckable_after and not rec.get("uncheckable_alerted"):
                    msg = f"checks.d: {name} uncheckable {rec['uncheckable_streak']}x"
                    if _send_ping(msg, deadline_mono=pass_deadline):
                        rec["uncheckable_alerted"] = True

            pending_pings: list[tuple[str, str, str]] = []
            ok_count = 0
            failed_count = 0
            skipped_count = 0
            not_run_count = 0
            uncheckable_names: list[str] = []

            for idx, e in enumerate(entries):
                if not e.valid:
                    skipped_count += 1
                    print(f"checks.d: skip {e.name}: {e.reason}", file=sys.stderr)
                    continue
                now = time.monotonic()
                rem = pass_deadline - now
                if rem <= 0.1:
                    not_run_count = sum(1 for rem_e in entries[idx:] if rem_e.valid)
                    skipped_count += sum(1 for rem_e in entries[idx:] if not rem_e.valid)
                    print(
                        f"checks.d: total pass budget ({total_timeout:g}s) exhausted before {e.name}",
                        file=sys.stderr,
                    )
                    had_failure = True
                    break
                # Always reserve proportional teardown headroom inside pass_deadline without cutting into it.
                teardown_headroom = min(TEARDOWN_RESERVE_SECS, rem * 0.4)
                exec_budget = min(script_timeout, rem - teardown_headroom)
                exec_deadline = now + exec_budget
                outcome, status_label, detail = _run_one_script(
                    e,
                    state_dir=resolved_state,
                    checks_fd=checks_fd,
                    exec_deadline=exec_deadline,
                    pass_deadline=pass_deadline,
                    scheduled=scheduled,
                )
                rec = state.setdefault(
                    e.name,
                    {
                        "failures": 0,
                        "alerted": False,
                        "last_status": "ok",
                        "uncheckable_streak": 0,
                        "uncheckable_alerted": False,
                    },
                )
                if outcome == "ok":
                    ok_count += 1
                    was_alerted = bool(rec.get("alerted"))
                    was_uncheckable_alerted = bool(rec.get("uncheckable_alerted"))
                    rec["failures"] = 0
                    rec["uncheckable_streak"] = 0
                    rec["last_status"] = "ok"
                    rec.pop("last_failure_status", None)
                    if was_alerted:
                        pending_pings.append((e.name, "recover", f"checks.d: {e.name} recovered"))
                    elif was_uncheckable_alerted:
                        pending_pings.append(
                            (e.name, "recover_uncheckable", f"checks.d: {e.name} recovered (was uncheckable)")
                        )
                    if not scheduled:
                        print(f"ok\t{e.name}")
                elif outcome == "uncheckable":
                    uncheckable_names.append(e.name)
                    prev_failures = int(rec.get("failures", 0))
                    prev_status = str(rec.get("last_status") or "")
                    if prev_failures > 0 and "last_failure_status" not in rec and prev_status and prev_status != "uncheckable":
                        rec["last_failure_status"] = prev_status
                    rec["uncheckable_streak"] = int(rec.get("uncheckable_streak", 0)) + 1
                    rec["last_status"] = "uncheckable"
                    if prev_failures > 0 or rec["uncheckable_streak"] >= uncheckable_after:
                        had_failure = True
                    if show_output and not scheduled and detail:
                        print(f"checks.d: {e.name} uncheckable: {detail}", file=sys.stderr)
                    else:
                        print(f"checks.d: {e.name} uncheckable", file=sys.stderr)
                    if rec["uncheckable_streak"] >= uncheckable_after and not rec.get("uncheckable_alerted"):
                        pending_pings.append(
                            (e.name, "uncheckable_alert", f"checks.d: {e.name} uncheckable {rec['uncheckable_streak']}x")
                        )
                else:
                    failed_count += 1
                    had_failure = True
                    rec["failures"] = int(rec.get("failures", 0)) + 1
                    rec["last_status"] = status_label
                    rec["last_failure_status"] = status_label
                    rec["uncheckable_streak"] = 0
                    if rec.get("alerted"):
                        rec["uncheckable_alerted"] = False
                    if show_output and not scheduled and detail:
                        print(f"checks.d: {e.name} {status_label}: {detail}", file=sys.stderr)
                    else:
                        print(f"checks.d: {e.name} {status_label}", file=sys.stderr)
                    if rec["failures"] >= fail_after and not rec.get("alerted"):
                        pending_pings.append(
                            (e.name, "alert", f"checks.d: {e.name} failed {rec['failures']}x ({status_label})")
                        )

            if uncheckable_names:
                preview = ", ".join(uncheckable_names[:20])
                if len(uncheckable_names) > 20:
                    preview += f", ... (+{len(uncheckable_names) - 20} more)"
                parts = [
                    f"{ok_count} ok",
                    f"{len(uncheckable_names)} uncheckable",
                    f"{failed_count} failed",
                ]
                if skipped_count:
                    parts.append(f"{skipped_count} skipped")
                if not_run_count:
                    parts.append(f"{not_run_count} not run")
                print(
                    f"checks.d: summary: {', '.join(parts)} (uncheckable: {preview})",
                    file=sys.stderr,
                )

            for script_name, kind, msg in pending_pings:
                if _send_ping(msg, deadline_mono=pass_deadline):
                    rec = state.get(script_name)
                    if rec is not None:
                        if kind == "alert":
                            rec["alerted"] = True
                            rec["uncheckable_alerted"] = False
                        elif kind == "recover":
                            rec["alerted"] = False
                            rec["uncheckable_alerted"] = False
                        elif kind == "uncheckable_alert":
                            rec["uncheckable_alerted"] = True
                        elif kind == "recover_uncheckable":
                            rec["uncheckable_alerted"] = False

            if not preserve_state:
                save_err = _save_state(state_fd, state)
                if save_err is not None:
                    print(f"checks.d: error: {save_err}", file=sys.stderr)
                    return 1
            return 1 if had_failure else 0
        finally:
            try:
                fcntl.flock(lock_fd, fcntl.LOCK_UN)
            finally:
                os.close(lock_fd)
    finally:
        os.close(checks_fd)
        os.close(state_fd)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="fleet-watch checks-d",
        description="List or run executable drop-in scripts in <state-dir>/checks.d/.",
    )
    parser.add_argument("--state-dir", default=None, help="State directory (default: $FLEET_WATCH_STATE or ~/.local/state/fleet-watch)")
    parser.add_argument("--scheduled", action="store_true", help="Scheduled run mode (non-blocking lock, quiet on success)")
    sub = parser.add_subparsers(dest="cmd")
    sub.add_parser("ls", help="List checks.d drop-in scripts and validation status")
    p_run = sub.add_parser("run", help="Run valid executable drop-in scripts")
    p_run.add_argument("--dry-run", action="store_true", help="Validate and print execution plan without running scripts")
    p_run.add_argument("--show-output", action="store_true", help="Include sanitized first line of failed script output on stderr (manual run only)")
    p_run.add_argument("--timeout", type=float, default=None, help="Per-script timeout in seconds (1..300)")
    p_run.add_argument("--total-timeout", type=float, default=None, help="Total pass timeout in seconds (1..600)")

    args = parser.parse_args(argv)
    state_dir = Path(args.state_dir) if args.state_dir else _default_state_dir()

    script_timeout = _env_float("FLEET_WATCH_CHECKS_D_TIMEOUT", DEFAULT_SCRIPT_TIMEOUT, MIN_SCRIPT_TIMEOUT, MAX_SCRIPT_TIMEOUT)
    total_timeout = _env_float("FLEET_WATCH_CHECKS_D_TOTAL_TIMEOUT", DEFAULT_TOTAL_TIMEOUT, MIN_SCRIPT_TIMEOUT, MAX_TOTAL_TIMEOUT)
    fail_after = _env_int("FLEET_WATCH_CHECKS_D_FAIL_AFTER", DEFAULT_FAIL_AFTER, 1, 100)
    uncheckable_after = _env_int("FLEET_WATCH_CHECKS_D_UNCHECKABLE_AFTER", DEFAULT_UNCHECKABLE_AFTER, 1, 100)

    if args.scheduled and args.cmd is None:
        return cmd_run(
            state_dir,
            dry_run=False,
            scheduled=True,
            show_output=False,
            script_timeout=script_timeout,
            total_timeout=total_timeout,
            fail_after=fail_after,
            uncheckable_after=uncheckable_after,
        )
    if args.cmd == "ls":
        return cmd_ls(state_dir)
    if args.cmd == "run":
        if args.timeout is not None:
            if not math.isfinite(args.timeout):
                print("checks.d: error: --timeout must be finite", file=sys.stderr)
                return 2
            script_timeout = max(MIN_SCRIPT_TIMEOUT, min(MAX_SCRIPT_TIMEOUT, args.timeout))
        if args.total_timeout is not None:
            if not math.isfinite(args.total_timeout):
                print("checks.d: error: --total-timeout must be finite", file=sys.stderr)
                return 2
            total_timeout = max(MIN_SCRIPT_TIMEOUT, min(MAX_TOTAL_TIMEOUT, args.total_timeout))
        return cmd_run(
            state_dir,
            dry_run=args.dry_run,
            scheduled=args.scheduled,
            show_output=bool(args.show_output and not args.scheduled),
            script_timeout=script_timeout,
            total_timeout=total_timeout,
            fail_after=fail_after,
            uncheckable_after=uncheckable_after,
        )
    parser.print_help()
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
