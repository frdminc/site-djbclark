#!/usr/bin/env python3
"""Report pool setup and quota visibility gaps on a Paseo host.

Run as a fleet-watch checks.d drop-in. Compare the local Paseo provider catalog
and cached aiuse routing report. Expected and previously measured pools remain
visible when they disappear. Alert once per incident, including on the first run,
and re-arm on recovery. A published quota reset and a low advisory floor are
normal consumption states. Catalog readiness alone does not prove account login.

Use --expect-provider ID and --expect-pool PROVIDER[/ACCOUNT[/POOL_ID]] for
required providers or accounts that might never have appeared. Options repeat.
Use --check-only to read and report without writing state or sending alerts.
With --ssh-host ALIAS, read the target's sources over an existing SSH setup and
keep the target's state and notification delivery on the monitoring host.

Exit 0 means the sources were read and any notification was sent. Exit 2 lets
fleet-watch report repeated source failures or retry failed alerts.
"""

from __future__ import annotations

import argparse
import errno
import json
import math
import os
import re
import secrets
import shlex
import socket
import stat
import subprocess
import sys
import time
import unicodedata
import urllib.parse
from pathlib import Path

# Every provider aiuse reports is watched (widened 2026-12-01 at djbclark's word). Pools whose account
# is not a card at all are still watched — a vanished pool is worth knowing about either way.
IGNORE_PROVIDERS: tuple[str, ...] = ()
AIUSE_TIMEOUT = 45
MAX_SSH_HOST_LEN = 253
MAX_SUBPROCESS_JSON_BYTES = 16 * 1024 * 1024
MAX_STATE_BYTES = 4 * 1024 * 1024

_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)

_UNSAFE_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})
_SSH_HOST_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9_.-]*\Z", re.ASCII)
_ANSI_CSI_RE = re.compile(r"(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]")
_ANSI_OSC_RE = re.compile(r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)")
_URL_RE = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*://[^\s\"'<>()\[\]{}]+")


def _has_unsafe_chars(text: str) -> bool:
    return any(
        ch == "\x00" or unicodedata.category(ch) in _UNSAFE_CATEGORIES for ch in text
    )


def _has_lone_surrogate(text: str) -> bool:
    return any(0xD800 <= ord(ch) <= 0xDFFF for ch in text)


def _safe_home() -> str | None:
    """Return HOME only when set, absolute, trimmed, and free of unsafe characters."""
    raw = os.environ.get("HOME")
    if not isinstance(raw, str) or not raw:
        return None
    if raw != raw.strip():
        return None
    if _has_unsafe_chars(raw):
        return None
    if not os.path.isabs(raw):
        return None
    return raw


def _expand_user_path(raw: str) -> str:
    """Expand leading `~` or `~/...` strictly using `_safe_home()` with no pwd fallback."""
    if not isinstance(raw, str) or not raw:
        raise ValueError("path must be non-empty")
    if raw != raw.strip():
        raise ValueError("path must not have leading or trailing whitespace")
    if _has_unsafe_chars(raw):
        raise ValueError("path contains unsafe characters")
    if raw == "~":
        home = _safe_home()
        if home is None:
            raise ValueError("HOME is unset or invalid")
        return home
    if raw.startswith("~"):
        if not raw.startswith("~/") or raw[2:].startswith("/"):
            raise ValueError("unsupported tilde expansion")
        home = _safe_home()
        if home is None:
            raise ValueError("HOME is unset or invalid")
        rest = raw[2:]
        return os.path.join(home, rest) if rest else home
    return raw


def _default_state_path() -> str | None:
    home = _safe_home()
    if home is None:
        return None
    return os.path.join(home, ".local", "state", "fleet-watch", "pool-health.json")


STATE_DEFAULT: str | None = _default_state_path()

AUTH_HINTS = (
    "auth",
    "unauthor",
    "forbidden",
    "payment",
    "credit",
    "billing",
    "card",
    "subscription",
    "invalid",
    "revoked",
    "expired",
)


def _strip_url_secrets(match: re.Match[str]) -> str:
    raw_url = match.group(0)
    suffix = ""
    while raw_url and raw_url[-1] in ".,;:":
        suffix = raw_url[-1] + suffix
        raw_url = raw_url[:-1]
    try:
        parts = urllib.parse.urlsplit(raw_url)
        host = parts.hostname
        if host is None:
            netloc = ""
        else:
            if ":" in host and not host.startswith("["):
                host = f"[{host}]"
            try:
                port = parts.port
            except ValueError:
                port = None
            netloc = f"{host}:{port}" if port is not None else host
        cleaned = urllib.parse.urlunsplit((parts.scheme, netloc, parts.path, "", ""))
        return cleaned + suffix
    except ValueError:
        scheme, sep, rest = raw_url.partition("://")
        if not sep:
            return raw_url + suffix
        rest = rest.split("#", 1)[0].split("?", 1)[0]
        authority, slash, path = rest.partition("/")
        if "@" in authority:
            authority = authority.rsplit("@", 1)[1]
        return f"{scheme}://{authority}{slash}{path}{suffix}"


def _sanitize_text(value: object) -> str:
    text = value if isinstance(value, str) else str(value)
    text = _ANSI_OSC_RE.sub("", text)
    text = _ANSI_CSI_RE.sub("", text)
    text = "".join(
        ch
        for ch in text
        if ch != "\x00" and unicodedata.category(ch) not in _UNSAFE_CATEGORIES
    )
    return _URL_RE.sub(_strip_url_secrets, text)


def _validate_ssh_host(ssh_host: str) -> str:
    if not isinstance(ssh_host, str):
        raise TypeError("ssh_host must be a string")
    if not ssh_host or len(ssh_host) > MAX_SSH_HOST_LEN:
        raise ValueError("ssh_host must be 1..253 characters")
    if _has_unsafe_chars(ssh_host):
        raise ValueError("ssh_host contains unsafe characters")
    if ssh_host.startswith("-") or not _SSH_HOST_RE.fullmatch(ssh_host):
        raise ValueError("ssh_host must be an SSH host alias")
    return ssh_host


def _finite_number(value: object) -> int | float | None:
    if type(value) not in (int, float):
        return None
    try:
        num = float(value)
    except (OverflowError, ValueError):
        return None
    if not math.isfinite(num):
        return None
    return value


def _reject_json_constant(token: str) -> object:
    raise ValueError(f"invalid JSON constant: {token}")


def _parse_strict_float(token: str) -> float:
    value = float(token)
    if not math.isfinite(value):
        raise ValueError("non-finite JSON number")
    return value


def _no_duplicate_object_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    obj: dict[str, object] = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON object key")
        obj[key] = value
    return obj


def _reject_lone_surrogates(value: object) -> None:
    stack: list[object] = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, str):
            if _has_lone_surrogate(item):
                raise ValueError("JSON contains lone surrogate")
        elif isinstance(item, dict):
            for key, sub in item.items():
                if isinstance(key, str) and _has_lone_surrogate(key):
                    raise ValueError("JSON contains lone surrogate")
                stack.append(sub)
        elif isinstance(item, list):
            stack.extend(item)


def _loads_strict_json(raw: str, *, max_bytes: int) -> object:
    if type(max_bytes) is not int or max_bytes < 0:
        raise ValueError("max_bytes must be a non-negative int")
    if not isinstance(raw, str):
        raise TypeError("JSON input must be text")
    if len(raw) > max_bytes:
        raise ValueError("JSON exceeds size limit")
    try:
        encoded = raw.encode("utf-8", errors="strict")
    except UnicodeEncodeError:
        raise ValueError("JSON contains lone surrogate") from None
    if len(encoded) > max_bytes:
        raise ValueError("JSON exceeds size limit")
    try:
        parsed = json.loads(
            raw,
            object_pairs_hook=_no_duplicate_object_pairs,
            parse_constant=_reject_json_constant,
            parse_float=_parse_strict_float,
        )
    except (ValueError, OverflowError, RecursionError):
        raise ValueError("invalid JSON") from None
    _reject_lone_surrogates(parsed)
    return parsed


def _close_fd_quiet(fd: int | None) -> None:
    if fd is None:
        return
    try:
        os.close(fd)
    except OSError:
        pass


def _open_parent_dir_fd(parent: Path, *, create: bool) -> int:
    """Open `parent` via per-component dir_fd traversal, refusing symlinks."""
    raw = str(parent)
    if not raw or "\x00" in raw:
        raise OSError(errno.EINVAL, "invalid state directory path")
    dir_flags = os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC
    if parent.is_absolute():
        cur_fd = os.open("/", dir_flags)
    else:
        cur_fd = os.open(".", dir_flags)
    parts = [p for p in raw.split("/") if p and p != "."]
    try:
        for part in parts:
            if part == "..":
                raise OSError(errno.EINVAL, "parent directory traversal not allowed")
            try:
                next_fd = os.open(part, dir_flags, dir_fd=cur_fd)
            except FileNotFoundError:
                if not create:
                    raise
                try:
                    os.mkdir(part, 0o700, dir_fd=cur_fd)
                except FileExistsError:
                    pass
                next_fd = os.open(part, dir_flags, dir_fd=cur_fd)
            except OSError as exc:
                if exc.errno == errno.ELOOP:
                    raise OSError(
                        errno.ELOOP, f"symlinked directory refused: {part}"
                    ) from None
                raise
            old_fd = cur_fd
            cur_fd = next_fd
            _close_fd_quiet(old_fd)
        return cur_fd
    except BaseException:
        _close_fd_quiet(cur_fd)
        raise


def _read_state_file(state_path: Path) -> dict:
    raw_path = str(state_path)
    name = state_path.name
    if (
        not name
        or name in (".", "..")
        or raw_path.endswith(os.sep)
        or (os.altsep and raw_path.endswith(os.altsep))
    ):
        return {}
    dir_fd: int | None = None
    fd: int | None = None
    try:
        dir_fd = _open_parent_dir_fd(state_path.parent, create=False)
        fd = os.open(
            name,
            os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC,
            dir_fd=dir_fd,
        )
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_STATE_BYTES:
            return {}
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_STATE_BYTES:
                return {}
            chunks.append(chunk)
        text = b"".join(chunks).decode("utf-8", errors="strict")
        loaded = _loads_strict_json(text, max_bytes=MAX_STATE_BYTES)
        return loaded if isinstance(loaded, dict) else {}
    except (OSError, ValueError, OverflowError, RecursionError):
        return {}
    finally:
        _close_fd_quiet(fd)
        _close_fd_quiet(dir_fd)


def _write_state_file(state_path: Path, state_data: dict) -> None:
    raw_path = str(state_path)
    name = state_path.name
    if (
        not name
        or name in (".", "..")
        or raw_path.endswith(os.sep)
        or (os.altsep and raw_path.endswith(os.altsep))
    ):
        raise OSError(errno.EINVAL, "invalid state filename")
    payload_bytes = json.dumps(state_data, indent=1, allow_nan=False).encode(
        "utf-8", errors="strict"
    )
    dir_fd = _open_parent_dir_fd(state_path.parent, create=True)
    fd: int | None = None
    tmp_name: str | None = None
    replaced = False
    try:
        create_flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | _O_NOFOLLOW | _O_CLOEXEC
        for _ in range(16):
            candidate = f".pool-health.{os.getpid()}.{secrets.token_hex(8)}.tmp"
            try:
                fd = os.open(candidate, create_flags, 0o600, dir_fd=dir_fd)
                tmp_name = candidate
                break
            except FileExistsError:
                continue
        if fd is None or tmp_name is None:
            raise OSError(errno.EEXIST, "could not create temporary state file")
        os.fchmod(fd, 0o600)
        view = memoryview(payload_bytes)
        written = 0
        while written < len(view):
            count = os.write(fd, view[written:])
            if count <= 0:
                raise OSError(errno.EIO, "short write to temporary state file")
            written += count
        os.fsync(fd)
        to_close = fd
        fd = None
        os.close(to_close)
        os.replace(tmp_name, name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        replaced = True
        os.fsync(dir_fd)
    except BaseException:
        _close_fd_quiet(fd)
        fd = None
        if tmp_name is not None and not replaced:
            try:
                os.unlink(tmp_name, dir_fd=dir_fd)
            except OSError:
                pass
        raise
    finally:
        _close_fd_quiet(fd)
        _close_fd_quiet(dir_fd)


def source_command(argv: list[str], ssh_host: str | None) -> list[str]:
    if not isinstance(argv, (list, tuple)) or not argv:
        raise ValueError("command argv must be a non-empty list")
    checked_argv: list[str] = []
    for item in argv:
        if not isinstance(item, str) or "\x00" in item:
            raise ValueError("command argv contains invalid argument")
        checked_argv.append(item)
    if ssh_host is None:
        return checked_argv
    host = _validate_ssh_host(ssh_host)
    remote_path = 'PATH="$HOME/.local/bin:/run/current-system/sw/bin:/opt/homebrew/bin:/usr/local/bin:$PATH"'
    return [
        "ssh",
        "-n",
        "-o",
        "BatchMode=yes",
        "-o",
        "StrictHostKeyChecking=yes",
        "-o",
        "ForwardAgent=no",
        "-o",
        "ClearAllForwardings=yes",
        "-o",
        "ConnectTimeout=5",
        "--",
        host,
        f"{remote_path} exec {shlex.join(checked_argv)}",
    ]


def read_aiuse(ssh_host: str | None = None) -> dict:
    """Run aiuse once. Raises RuntimeError with a short reason on any failure."""
    try:
        cmd = source_command(["aiuse", "--available", "--json"], ssh_host)
        proc = subprocess.run(
            cmd,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=AIUSE_TIMEOUT,
            check=False,
        )
    except OSError as exc:
        message = (
            "cannot run SSH for aiuse"
            if ssh_host is not None
            else "cannot run local aiuse"
        )
        if isinstance(exc, FileNotFoundError) and ssh_host is None:
            message = "aiuse not on PATH"
        raise RuntimeError(message) from None
    except subprocess.TimeoutExpired:
        raise RuntimeError(f"aiuse timed out after {AIUSE_TIMEOUT}s") from None
    except (
        ValueError,
        TypeError,
        OverflowError,
        RecursionError,
        subprocess.SubprocessError,
    ):
        message = (
            "cannot run SSH for aiuse"
            if ssh_host is not None
            else "cannot run local aiuse"
        )
        raise RuntimeError(message) from None
    rc = getattr(proc, "returncode", None)
    if type(rc) is not int:
        raise RuntimeError("aiuse returned invalid exit status")
    if ssh_host is not None and rc == 255:
        raise RuntimeError("SSH could not read aiuse")
    if rc not in (0, 3):
        raise RuntimeError(f"aiuse exit {rc}")
    stdout = getattr(proc, "stdout", None)
    try:
        if not isinstance(stdout, str):
            raise TypeError("stdout is not text")
        report = _loads_strict_json(stdout, max_bytes=MAX_SUBPROCESS_JSON_BYTES)
    except (ValueError, TypeError, OverflowError, RecursionError):
        raise RuntimeError("aiuse output is not JSON") from None
    if not isinstance(report, dict) or not all(
        isinstance(report.get(k), list) for k in ("available", "unavailable")
    ):
        raise RuntimeError("aiuse output has no routing lists")
    return report


def read_paseo(ssh_host: str | None = None) -> list[dict]:
    location = "remote" if ssh_host is not None else "local"
    try:
        cmd = source_command(["paseo", "provider", "ls", "--json"], ssh_host)
        proc = subprocess.run(
            cmd,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=12,
            check=True,
        )
        rc = getattr(proc, "returncode", None)
        if type(rc) is not int or rc != 0:
            raise ValueError("invalid exit status")
        stdout = getattr(proc, "stdout", None)
        if not isinstance(stdout, str):
            raise TypeError("stdout is not text")
        catalog = _loads_strict_json(stdout, max_bytes=MAX_SUBPROCESS_JSON_BYTES)
    except (
        OSError,
        ValueError,
        TypeError,
        OverflowError,
        RecursionError,
        subprocess.SubprocessError,
    ):
        raise RuntimeError(
            f"cannot read the {location} Paseo provider catalog"
        ) from None
    if not isinstance(catalog, list) or not all(
        isinstance(row, dict) and isinstance(row.get("provider"), str)
        for row in catalog
    ):
        raise RuntimeError("invalid Paseo provider catalog")
    return catalog


def provider_gaps(catalog: list[dict], expected: set[str]) -> dict[str, str]:
    """Report required or enabled providers whose catalogs are not ready."""
    by_id = {
        row["provider"]: row
        for row in catalog
        if isinstance(row, dict) and isinstance(row.get("provider"), str)
    }
    enabled = {
        key for key, row in by_id.items() if row.get("enabled") in ("Enabled", True)
    }
    gaps = {}
    for key in sorted(
        {k for k in expected if isinstance(k, str)} | enabled
    ):
        if key not in by_id:
            gaps[key] = "missing from Paseo"
        elif key not in enabled:
            gaps[key] = "disabled in Paseo"
        elif by_id[key].get("status") not in ("available", "ready"):
            status = by_id[key].get("status")
            status_key = status if isinstance(status, str) else None
            gaps[key] = "Paseo reports " + {
                "error": "an error",
                "unavailable": "unavailable",
                "loading": "loading",
            }.get(status_key, "unknown status")
    return gaps


def pool_key(pool: dict) -> str:
    return f"{pool.get('provider')}/{pool.get('account')}/{pool.get('pool_id')}"


def verdict(pool: dict, section: str) -> str:
    headroom = _finite_number(pool.get("headroom_percent"))
    floor = _finite_number(pool.get("floor_percent"))
    if section == "excluded":
        return "excluded"
    if section == "available":
        if pool.get("fresh") is False:
            return "unknown"
        return (
            "low"
            if headroom is not None and floor is not None and headroom <= floor
            else "usable"
        )
    # aiuse 5.9.0 / schema 1.9 publishes the publisher's own recovery class, which is better
    # than anything we can infer: reset = a published reset, top_up = money, operator = a
    # human decision, unknown = the collector could not tell. Prefer it when present.
    recovery = str(pool.get("recovery") or "").lower()
    if recovery == "reset":
        return "quota"
    if recovery in ("top_up", "operator"):
        return "broken"
    if recovery == "unknown":
        return "unknown"
    reason = str(pool.get("reason") or "").lower()
    if any(hint in reason for hint in AUTH_HINTS):
        return "broken"
    if pool.get("available_at"):
        return "quota"
    return "quota" if pool.get("available_at") else "unknown"


def survey(report: dict) -> dict[str, dict]:
    out: dict[str, dict] = {}
    if not isinstance(report, dict):
        return out
    for section in ("available", "unavailable", "excluded"):
        pools_list = report.get(section)
        if not isinstance(pools_list, list):
            continue
        for pool in pools_list:
            if not isinstance(pool, dict):
                continue
            out[pool_key(pool)] = {
                "pool_id": pool.get("pool_id"),
                "provider": pool.get("provider"),
                "account": pool.get("account"),
                "usable": verdict(pool, section),
                "reason": pool.get("reason"),
                "available_at": pool.get("available_at"),
                "recovery": pool.get("recovery"),
                "headroom": _finite_number(pool.get("headroom_percent")),
                "window": pool.get("binding_window"),
            }
    return out


def retain_missing(current: dict, previous: dict, expected: list[str]) -> None:
    if isinstance(previous, dict):
        for key, row in previous.items():
            if not isinstance(key, str) or not isinstance(row, dict):
                continue
            if (
                key not in current
                and row.get("usable") != "excluded"
                and not row.get("expected_only")
            ):
                current[key] = {
                    **row,
                    "usable": "missing",
                    "headroom": None,
                    "available_at": None,
                    "reason": None,
                }
    for identity in expected:
        if not isinstance(identity, str):
            continue
        parts = identity.split("/", 2)
        if any(
            isinstance(key, str) and key.split("/", 2)[: len(parts)] == parts
            for key in current
        ):
            continue
        provider, account, pool_id = (parts + [None] * 3)[:3]
        current[identity] = {
            "provider": provider,
            "account": account,
            "pool_id": pool_id,
            "usable": "missing",
            "headroom": None,
            "available_at": None,
            "reason": None,
            "expected_only": True,
        }


def degradations(current: dict, previous: dict) -> list[tuple[str, str]]:
    """Alert on unhealthy transitions, including the first observation."""
    found: list[tuple[str, str]] = []
    watched = set(providers(current))
    for key, now in current.items():
        if not isinstance(key, str) or not isinstance(now, dict):
            continue
        if now.get("provider") not in watched:
            continue
        prev_row = previous.get(key) if isinstance(previous, dict) else None
        was = prev_row.get("usable") if isinstance(prev_row, dict) else None
        usable = now.get("usable")
        if usable == "broken" and was != "broken":
            detail = _sanitize_text(now.get("reason") or "no reason")
            if not now.get("available_at"):
                detail += ", no reset time"
            found.append((key, f"stopped working ({detail})"))
        elif usable == "missing" and was != "missing":
            found.append((key, "missing from the aiuse report"))
        elif usable == "unknown" and was != "unknown":
            found.append((key, "no verified quota reading"))
    return found


def providers(current: dict) -> list[str]:
    """Every provider in the report, minus the ignore list, sorted for stable output."""
    return sorted(
        {
            v.get("provider")
            for v in current.values()
            if isinstance(v, dict)
            and isinstance(v.get("provider"), str)
            and v.get("provider")
        }
        - set(IGNORE_PROVIDERS)
    )


def summary(current: dict) -> str:
    """One line: overall counts, the lowest usable headroom, then only the pools that are broken."""
    watched = set(providers(current))
    every = [
        v
        for v in current.values()
        if isinstance(v, dict)
        and v.get("provider") in watched
        and v.get("usable") != "excluded"
    ]
    usable = [p for p in every if p.get("usable") == "usable"]
    lowest = min(
        (
            h
            for p in usable
            for h in (_finite_number(p.get("headroom")),)
            if h is not None
        ),
        default=None,
    )
    line = f"{len(usable)}/{len(every)} pools usable"
    if lowest is not None:
        line += f" (lowest {lowest:.0f}%)"
    # Name the POOL, not just the account: one account can hold several pools (codex has a
    # weekly quota that resets and an API-credit pool that does not), and calling the account
    # "broken" sent a reader looking for a payment problem that did not exist.
    broken = sorted(
        f"{_sanitize_text(p.get('provider'))}/{_sanitize_text(p.get('account'))}:"
        f"{_sanitize_text(p.get('pool_id') or '?').split(':')[-1]}"
        f"({_sanitize_text(p.get('reason') or 'no reason')}"
        f"{', ' + _sanitize_text(p['recovery']) if p.get('recovery') else ('' if p.get('available_at') else ', no reset')})"
        for p in every
        if p.get("usable") == "broken"
    )
    unknown = sorted(
        f"{_sanitize_text(p.get('provider'))}/{_sanitize_text(p.get('account'))}:"
        f"{_sanitize_text(p.get('pool_id') or '?').split(':')[-1]}"
        for p in every
        if p.get("usable") in ("unknown", "missing")
    )
    waiting = sorted(
        f"{_sanitize_text(p.get('provider'))}/{_sanitize_text(p.get('account'))}:"
        f"{_sanitize_text(p.get('pool_id') or '?').split(':')[-1]}"
        f"(resets {_sanitize_text(p.get('available_at'))[:10]})"
        for p in every
        if p.get("usable") == "quota"
    )
    if waiting:
        line += "; waiting on a reset: " + ", ".join(waiting[:4])
    if unknown:
        line += "; cannot judge: " + ", ".join(unknown[:4])
    if broken:
        shown = broken[:6]
        line += "; broken: " + ", ".join(shown)
        if len(broken) > len(shown):
            line += f" (+{len(broken) - len(shown)} more)"
    return line


def summary_by_provider(current: dict) -> str:
    parts = []
    for provider in providers(current):
        pools = [
            v
            for v in current.values()
            if isinstance(v, dict) and v.get("provider") == provider
        ]
        safe_provider = _sanitize_text(provider)
        if not pools:
            parts.append(f"{safe_provider}: none reported")
            continue
        usable = [p for p in pools if p.get("usable") == "usable"]
        lowest = min(
            (
                h
                for p in usable
                for h in (_finite_number(p.get("headroom")),)
                if h is not None
            ),
            default=None,
        )
        note = f"{safe_provider} {len(usable)}/{len(pools)} usable"
        if lowest is not None:
            note += f" (lowest {lowest:.0f}%)"
        broken = [
            _sanitize_text(p.get("account")) for p in pools if p.get("usable") == "broken"
        ]
        if broken:
            note += f"; broken: {', '.join(broken)}"
        parts.append(note)
    return "; ".join(parts)


def _run(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(add_help=True, description=__doc__.splitlines()[0])
    ap.add_argument("--state")
    ap.add_argument(
        "--ssh-host",
        metavar="ALIAS",
        help="read a known SSH host and send alerts locally",
    )
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--check-only", action="store_true")
    ap.add_argument("--expect-provider", action="append", default=[], metavar="ID")
    ap.add_argument(
        "--expect-pool",
        action="append",
        default=[],
        metavar="PROVIDER[/ACCOUNT[/POOL_ID]]",
    )
    ap.add_argument(
        "--reset-state", action="store_true", help="forget what was seen before"
    )
    args = ap.parse_args(argv)
    if args.ssh_host is not None:
        try:
            args.ssh_host = _validate_ssh_host(args.ssh_host)
        except ValueError:
            ap.error("--ssh-host must be an SSH host alias")

    raw_state = args.state if args.state is not None else STATE_DEFAULT
    if raw_state is None:
        ap.error("HOME is unset or invalid; pass --state explicitly")
    try:
        resolved_state = _expand_user_path(raw_state)
    except ValueError as exc:
        ap.error(f"--state is invalid: {_sanitize_text(exc)}")
    if (
        resolved_state.endswith(os.sep)
        or (os.altsep and resolved_state.endswith(os.altsep))
    ):
        ap.error("--state must name a file, not a directory")
    state_path = Path(resolved_state)
    if not state_path.name or state_path.name in (".", ".."):
        ap.error("--state must name a file, not a directory")
    if args.ssh_host and args.state is None:
        state_path = state_path.with_name(f"pool-health-ssh-{args.ssh_host}.json")

    state: dict = {}
    if not args.reset_state:
        state = _read_state_file(state_path)

    raw_pools = state.get("pools")
    previous: dict[str, dict] = {}
    if isinstance(raw_pools, dict):
        for key, row in raw_pools.items():
            if isinstance(key, str) and isinstance(row, dict):
                previous[key] = row

    raw_gaps = state.get("provider_gaps")
    prior_provider_gaps: dict[str, str] = {}
    if isinstance(raw_gaps, dict):
        for key, why in raw_gaps.items():
            if isinstance(key, str) and isinstance(why, str):
                prior_provider_gaps[key] = why

    raw_seen = state.get("seen_providers")
    seen_providers: set[str] = (
        {item for item in raw_seen if isinstance(item, str) and item}
        if isinstance(raw_seen, list)
        else set()
    )

    raw_source_errors = state.get("source_errors")
    previous_errors: list[str] = (
        [item for item in raw_source_errors if isinstance(item, str)]
        if isinstance(raw_source_errors, list)
        else []
    )

    errors: list[str] = []
    current: dict = previous
    report: dict = {}
    found: list[tuple[str, str]] = []
    quota_read = False
    gaps: dict[str, str] = prior_provider_gaps
    try:
        loaded_report = read_aiuse(args.ssh_host)
        if not isinstance(loaded_report, dict):
            errors.append("aiuse output has no routing lists")
        else:
            report = loaded_report
            if (
                args.ssh_host
                and report.get("fresh") is False
                and not report.get("stale_pools")
            ):
                raise RuntimeError("remote aiuse quota snapshot is stale")
            current = survey(report)
            retain_missing(current, previous, args.expect_pool)
            found = degradations(current, previous)
            quota_read = True
    except RuntimeError as exc:
        errors.append(_sanitize_text(exc))
    try:
        catalog = read_paseo(args.ssh_host)
        seen_providers.update(
            row["provider"]
            for row in catalog
            if isinstance(row, dict)
            and isinstance(row.get("provider"), str)
            and row.get("enabled") in ("Enabled", True)
        )
        gaps = provider_gaps(catalog, seen_providers | set(args.expect_provider))
        found.extend(
            (f"paseo/{key}", why)
            for key, why in gaps.items()
            if prior_provider_gaps.get(key) != why
        )
    except RuntimeError as exc:
        errors.append(_sanitize_text(exc))
    if args.ssh_host:
        # A standalone SSH timer has no fleet-watch failure supervisor.
        found.extend(
            ("source", error) for error in errors if error not in previous_errors
        )
    line = _sanitize_text(
        "quota readiness unknown"
        if args.ssh_host and not quota_read
        else summary(current)
    )

    safe_found = [(_sanitize_text(k), _sanitize_text(w)) for k, w in found]
    safe_errors = [_sanitize_text(err) for err in errors]
    safe_gaps = {
        _sanitize_text(k): _sanitize_text(v) for k, v in gaps.items()
    }
    payload = {
        **({"ssh_host": args.ssh_host} if args.ssh_host else {}),
        "checked_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "aiuse_age_seconds": _finite_number(
            report.get("age_seconds") if isinstance(report, dict) else None
        ),
        "summary": line,
        "pool_gaps": {
            _sanitize_text(key): row["usable"]
            for key, row in current.items()
            if isinstance(key, str)
            and isinstance(row, dict)
            and row.get("usable") in ("broken", "missing", "unknown")
        },
        "provider_gaps": safe_gaps,
        "errors": safe_errors,
        "degradations": [{"pool": k, "why": w} for k, w in safe_found],
    }
    if args.json:
        print(json.dumps(payload, indent=1, allow_nan=False))
    else:
        print(f"pool-health: {line}")
        for key, why in safe_found:
            print(f"pool-health: DEGRADED {key}: {why}")
        for error in safe_errors:
            print(f"pool-health: {error}", file=sys.stderr)

    if args.check_only:
        return 2 if safe_errors else 0

    # A degradation is a transition, so it is reported exactly once, here: fleet-watch's own
    # "failed N times in a row" rule would never fire for something that fails a single pass.
    # Re-arm by recovering and breaking again, which is the semantics wanted for "has this
    # account stopped working".
    if safe_found:
        if args.ssh_host:
            host = _sanitize_text(args.ssh_host)
        else:
            try:
                host = _sanitize_text(socket.gethostname())
            except OSError:
                host = "unknown"
        try:
            for offset in range(0, len(safe_found), 10):
                line_one = "; ".join(
                    f"{key}: {why}" for key, why in safe_found[offset : offset + 10]
                )
                message = _sanitize_text(f"pool-health on {host}: {line_one}")
                proc = subprocess.run(
                    ["hermes-ping", message],
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=30,
                    check=True,
                )
                # Preserve compatibility with existing stubs returning None when check=True.
                if proc is not None and (
                    type(getattr(proc, "returncode", None)) is not int
                    or proc.returncode != 0
                ):
                    raise ValueError("notification returned invalid exit status")
        except (
            OSError,
            ValueError,
            OverflowError,
            RecursionError,
            subprocess.SubprocessError,
        ):
            print(
                "pool-health: notification failed and will be retried",
                file=sys.stderr,
            )
            return 2

    try:
        _write_state_file(
            state_path,
            {
                "updated_at": payload["checked_at"],
                "pools": current,
                "provider_gaps": gaps,
                "seen_providers": sorted(seen_providers),
                **({"source_errors": safe_errors} if args.ssh_host else {}),
            },
        )
    except (OSError, ValueError) as exc:
        detail = exc.strerror if isinstance(exc, OSError) and exc.strerror else str(exc)
        print(
            f"pool-health: cannot write state {_sanitize_text(state_path)}: {_sanitize_text(detail)}",
            file=sys.stderr,
        )
        return 2

    # Source failures still need the runner's persistent-failure notification.
    return 2 if safe_errors else 0


def main(argv: list[str] | None = None) -> int:
    try:
        return _run(argv)
    except KeyboardInterrupt:
        print("pool-health: interrupted", file=sys.stderr)
        return 130
    except (OverflowError, RecursionError) as exc:
        print(
            f"pool-health: internal error: {_sanitize_text(type(exc).__name__)}",
            file=sys.stderr,
        )
        return 2


if __name__ == "__main__":
    sys.exit(main())
