#!/usr/bin/env python3
"""Native Paseo delivery and worker dispatch for fleet-watch.

Notice read queries (agent listing and inspect) use the shared zero-subprocess loopback
daemon client (`~/src/djbclark-ade/bin/ade_paseo_client.py`) by default and fail
closed on daemon or module-load errors; CLI fallback is used only when
`FLEET_WATCH_PASEO`, `PASEO_CLI`, `PASEO_HOST` (without forced daemon mode), or
`ADE_PASEO_TRANSPORT=cli` is set, or when `ade_paseo_client.py` is absent under
non-forced mode. Inspection and `paseo send --prompt-file` are always bound to
the same resolved daemon target; conflicting target configurations fail closed.
"""

import argparse
import ctypes
import datetime
import importlib.util
import json
import math
import os
import re
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import time
import urllib.parse
from pathlib import Path

TARGET = re.compile(r"(?:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[0-9a-f]{4,32})\Z")
UUID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z")
LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
BOOT_TOLERANCE_S = 5.0
MAX_JSON_BYTES = 16 * 1024 * 1024
MAX_BRIEF_BYTES = 4 * 1024 * 1024
MAX_TIMEOUT_S = 86400.0
MAX_WORKER_AGE_S = 86400.0 * 365
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
_CTRL_OR_BIDI_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]")
_ANSI_ESCAPE_RE = re.compile(
    r"(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[@-Z\\-_]"
)


class PendingDelivery(ValueError):
    """Send was accepted or its outcome is unknown; never automatically resend."""


class LaunchUnknown(ValueError):
    """The launch may have created a worker; never retry automatically."""


class QuotaUnavailable(ValueError):
    """No pool available with required headroom."""


class TargetBusy(ValueError):
    """Target seat is currently running and --idle-only was requested; nothing sent."""


class _PaseoClientLoadError(ValueError):
    """Installed ade_paseo_client.py failed to load/initialize."""


def _has_ctrl_or_bidi(text):
    return bool(_CTRL_OR_BIDI_RE.search(text))


def _sanitize_text(value, limit=2048):
    text = _ANSI_ESCAPE_RE.sub("", str(value))
    text = text.replace("\r", " ").replace("\n", " ").replace("\t", " ")
    text = _CTRL_OR_BIDI_RE.sub("", text).strip()
    if limit is not None and len(text) > limit:
        text = text[:limit] + "..."
    return text


def _validate_text_field(value, label, *, allow_empty=False):
    if not isinstance(value, str):
        raise ValueError(f"{label} must be a string")
    if _has_ctrl_or_bidi(value):
        raise ValueError(f"{label} contains forbidden control or bidirectional characters")
    if not allow_empty and not value.strip():
        raise ValueError(f"{label} must not be empty")
    return value


def _validate_path_str(raw, label="path"):
    if isinstance(raw, (str, os.PathLike)):
        try:
            text = os.fspath(raw)
        except TypeError as error:
            raise ValueError(f"{label} must be a string path") from error
    else:
        raise ValueError(f"{label} must be a string path")
    if not isinstance(text, str) or not text or not text.strip():
        raise ValueError(f"{label} must be a non-empty string path")
    if _has_ctrl_or_bidi(text):
        raise ValueError(f"{label} contains forbidden control or bidirectional characters")
    return text


def _validate_timeout(timeout, max_timeout=MAX_TIMEOUT_S):
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
        raise ValueError("timeout must be a finite positive number")
    try:
        value = float(timeout)
    except (OverflowError, ValueError) as error:
        raise ValueError("timeout must be a finite positive number") from error
    if not math.isfinite(value) or value <= 0.0 or value > max_timeout:
        raise ValueError(f"timeout must be between 0 and {max_timeout} seconds")
    return value


def _safe_home(env=None):
    mapping = os.environ if env is None else env
    raw = mapping.get("HOME")
    if not isinstance(raw, str) or not raw:
        raise ValueError("HOME is not set")
    if raw != raw.strip():
        raise ValueError("HOME must not have leading or trailing whitespace")
    if _has_ctrl_or_bidi(raw):
        raise ValueError("HOME contains forbidden control or bidirectional characters")
    if not os.path.isabs(raw):
        raise ValueError("HOME must be an absolute path")
    return Path(raw)


def _expand_user_path(raw, env=None):
    text = _validate_path_str(raw, "path")
    if text == "~":
        return str(_safe_home(env))
    if text.startswith("~/"):
        home_str = str(_safe_home(env)).rstrip("/") or "/"
        rest = text[2:]
        if rest.startswith("/"):
            raise ValueError("path must not contain empty root segment after ~")
        return f"{home_str}/{rest}" if home_str != "/" else f"/{rest}"
    if text.startswith("~"):
        raise ValueError("named-user tilde expansion is not allowed")
    return text


def _reject_json_constant(token):
    raise ValueError(f"non-finite JSON constant not allowed: {token}")


def _parse_strict_json_float(token):
    value = float(token)
    if not math.isfinite(value):
        raise ValueError("non-finite JSON number not allowed")
    return value


def _strict_object_pairs_hook(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON object key not allowed")
        obj[key] = value
    return obj


def _loads_strict_json(raw, max_bytes=MAX_JSON_BYTES):
    if type(max_bytes) is not int or max_bytes < 0:
        raise ValueError("max_bytes must be a non-negative integer")
    if isinstance(raw, (bytes, bytearray)):
        if len(raw) > max_bytes:
            raise ValueError("JSON payload exceeds size limit")
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError as error:
            raise ValueError("invalid UTF-8 in JSON payload") from error
    elif isinstance(raw, str):
        if len(raw) > max_bytes:
            raise ValueError("JSON payload exceeds size limit")
        try:
            encoded_len = len(raw.encode("utf-8"))
        except UnicodeEncodeError as error:
            raise ValueError("invalid UTF-8 in JSON payload") from error
        if encoded_len > max_bytes:
            raise ValueError("JSON payload exceeds size limit")
        text = raw
    else:
        raise ValueError("JSON payload must be text or bytes")
    if "\x00" in text:
        raise ValueError("JSON payload contains NUL byte")
    try:
        return json.loads(
            text,
            parse_constant=_reject_json_constant,
            parse_float=_parse_strict_json_float,
            object_pairs_hook=_strict_object_pairs_hook,
        )
    except (ValueError, RecursionError, OverflowError, MemoryError) as error:
        raise ValueError(f"invalid JSON: {_sanitize_text(error)}") from error


def save_receipt(path, status):
    if path is None or path == "":
        return
    path_str = _validate_path_str(path, "receipt path")
    record = Path(path_str)
    if not record.name or record.name in (".", ".."):
        raise ValueError("receipt path must name a file")
    try:
        existing = os.lstat(record)
    except FileNotFoundError:
        existing = None
    if existing is not None and (stat.S_ISLNK(existing.st_mode) or not stat.S_ISREG(existing.st_mode)):
        raise ValueError("receipt path must not be a symlink or non-regular file")
    payload = json.dumps({"status": status}, allow_nan=False).encode("utf-8")
    dir_fd = None
    fd = None
    temporary = None
    try:
        dir_fd = os.open(str(record.parent), os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC)
        fd, temporary = tempfile.mkstemp(prefix=f".{record.name}.", suffix=".tmp", dir=record.parent)
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb", closefd=False) as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        close_fd = fd
        fd = None
        os.close(close_fd)
        os.replace(temporary, record)
        temporary = None
        os.fsync(dir_fd)
    except BaseException:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
        if temporary is not None:
            try:
                os.unlink(temporary)
            except OSError:
                pass
        raise
    finally:
        if dir_fd is not None:
            try:
                os.close(dir_fd)
            except OSError:
                pass


STEER_PROVIDERS = {"claude", "codex", "opencode", "omp", "pi"}


def call(cli, *args, timeout=20, env=None):
    if not isinstance(cli, str) or not cli.strip() or _has_ctrl_or_bidi(cli):
        raise ValueError("CLI executable must be a non-empty string without control or bidirectional characters")
    for arg in args:
        if not isinstance(arg, str) or "\x00" in arg:
            raise ValueError("CLI arguments must be strings without NUL bytes")
    timeout_s = _validate_timeout(timeout)
    subcmd = _sanitize_text(args[0]) if args else "command"
    kwargs = {
        "stdin": subprocess.DEVNULL,
        "capture_output": True,
        "text": True,
        "encoding": "utf-8",
        "errors": "replace",
        "timeout": timeout_s,
    }
    if env is not None:
        kwargs["env"] = env
    try:
        result = subprocess.run([cli, *args], check=False, **kwargs)
    except (subprocess.TimeoutExpired, OSError):
        raise
    except (ValueError, OverflowError, subprocess.SubprocessError) as error:
        raise ValueError(f"Paseo {subcmd} failed: {_sanitize_text(error)}") from error
    if type(result.returncode) is not int or result.returncode != 0:
        rc_text = result.returncode if type(result.returncode) is int else type(result.returncode).__name__
        raise ValueError(f"Paseo {subcmd} exited {rc_text}")
    return _loads_strict_json(result.stdout)


def _resolve_cli_bin(env=None):
    """Choose CLI executable matching transport_mode's cli_env_vars scan.

    A literal "paseo" or whitespace value in FLEET_WATCH_PASEO must not suppress
    a custom PASEO_CLI executable that triggered CLI mode.
    """
    e = os.environ if env is None else env
    fw = (e.get("FLEET_WATCH_PASEO") or "").strip()
    pc = (e.get("PASEO_CLI") or "").strip()
    if fw and fw != "paseo":
        return fw
    if pc and pc != "paseo":
        return pc
    return fw or pc or "paseo"


def _want_daemon_transport(env=None):
    """Mirror ade_paseo_client.transport_mode() before import.

    Returns (use_daemon: bool, forced_daemon: bool).
    Explicit CLI opt-in skips importing ade_paseo_client.py so CLI remains an
    escape hatch if the installed module is broken; CLI-specific PASEO_HOST
    targets route wholly through CLI unless daemon mode is explicitly forced.
    """
    e = os.environ if env is None else env
    if (e.get("ADE_PASEO_URL") or "").strip():
        return True, True
    explicit = (e.get("ADE_PASEO_TRANSPORT") or "").strip().lower()
    if explicit in ("daemon", "http", "ws"):
        return True, True
    if explicit == "cli":
        return False, False
    for key in ("FLEET_WATCH_PASEO", "PASEO_CLI"):
        val = (e.get(key) or "").strip()
        if val and val != "paseo":
            return False, False
    if (e.get("PASEO_HOST") or "").strip():
        return False, False
    return True, False


def _load_paseo_client(*, forced=False, env=None):
    """Load ade_paseo_client from ~/src/djbclark-ade/bin; None only if absent.

    Raises _PaseoClientLoadError when the file exists on disk but fails to load,
    or when forced=True and HOME is invalid.
    """
    try:
        home = _safe_home(env)
    except ValueError as error:
        if forced:
            raise _PaseoClientLoadError(f"cannot locate ade_paseo_client: {error}") from error
        return None
    path = home / "src/djbclark-ade/bin/ade_paseo_client.py"
    if "ade_paseo_client" in sys.modules:
        existing = sys.modules["ade_paseo_client"]
        if existing is None:
            return None
        existing_file = getattr(existing, "__file__", None)
        if existing_file is None:
            return existing
        try:
            if path.is_file() and Path(existing_file).resolve() == path.resolve():
                return existing
        except OSError:
            pass
    if not path.exists():
        return None
    if not path.is_file():
        raise _PaseoClientLoadError(f"ade_paseo_client path is not a regular file: {path}")
    spec = importlib.util.spec_from_file_location("ade_paseo_client", path)
    if spec is None or spec.loader is None:
        raise _PaseoClientLoadError(f"could not load module spec for {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules["ade_paseo_client"] = module
    try:
        spec.loader.exec_module(module)
    except Exception as error:
        sys.modules.pop("ade_paseo_client", None)
        raise _PaseoClientLoadError(
            f"failed to load ade_paseo_client: {type(error).__name__}: {_sanitize_text(error)}"
        ) from error
    return module


def _parse_local_endpoint(raw):
    """Parse a local-only endpoint into (canonical_ident, cli_spelling, daemon_url); else None.

    Uses canonical identity (`realpath` for Unix sockets) for security/equality
    comparisons while preserving the verified Unix path spelling (without
    `realpath` rewriting `/tmp` -> `/private/tmp`) for CLI `--host` so Paseo's
    `readLocalCredentialForTarget` matches `paseo.pid.listen`.
    """
    if not isinstance(raw, str) or _has_ctrl_or_bidi(raw):
        return None
    text = raw.strip()
    if not text:
        return None
    if text.startswith("unix://") or text.startswith("/") or text.startswith("~"):
        sock = text[len("unix://"):].strip() if text.startswith("unix://") else text
        if not sock:
            return None
        try:
            expanded = _expand_user_path(sock)
        except ValueError:
            return None
        if not expanded.startswith("/") or ".." in Path(expanded).parts:
            return None
        resolved = os.path.realpath(expanded)
        if not resolved.startswith("/"):
            return None
        spelling = f"unix://{expanded}"
        return (("unix", resolved), spelling, spelling)
    if text.isdigit():
        port = int(text)
        if not (1 <= port <= 65535):
            return None
        return (("tcp", "127.0.0.1", port), f"127.0.0.1:{port}", f"http://127.0.0.1:{port}")
    if "://" in text:
        parsed = urllib.parse.urlsplit(text)
        if parsed.scheme not in ("tcp", "http", "ws"):
            return None
        if parsed.username is not None or parsed.password is not None or parsed.query or parsed.fragment:
            return None
        if parsed.path not in ("", "/", "/ws", "/mcp/agents"):
            return None
    else:
        if "/" in text or "?" in text or "#" in text or "@" in text:
            return None
        parsed = urllib.parse.urlsplit(f"tcp://{text}")
    host = (parsed.hostname or "").strip().lower()
    if host not in LOOPBACK_HOSTS:
        return None
    try:
        port = parsed.port
    except ValueError:
        return None
    if port is None or not (1 <= port <= 65535):
        return None
    spelling = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
    return (("tcp", host, port), spelling, f"http://{spelling}")


def _parse_local_paseo_host(raw):
    parsed = _parse_local_endpoint(raw)
    return parsed[0] if parsed is not None else None


def _target_identity(target):
    """Normalize a PaseoClient.target (or DaemonTarget) into ('tcp', host, port) or ('unix', realpath)."""
    kind = getattr(target, "kind", None)
    if kind == "unix":
        sock = getattr(target, "socket_path", "")
        if not isinstance(sock, str) or not sock.strip():
            return None
        return ("unix", os.path.realpath(sock))
    if kind == "tcp":
        host = getattr(target, "host", "")
        port = getattr(target, "port", None)
        if not isinstance(host, str) or not isinstance(port, int):
            return None
        return ("tcp", host.strip().lower(), port)
    return None


def _target_cli_spelling(target):
    """Preserve PaseoClient.target's un-canonicalized spelling for CLI `--host`."""
    kind = getattr(target, "kind", None)
    if kind == "unix":
        sock = getattr(target, "socket_path", "")
        if isinstance(sock, str) and sock.strip():
            return f"unix://{sock.strip()}"
        return None
    if kind == "tcp":
        host = getattr(target, "host", "")
        port = getattr(target, "port", None)
        if isinstance(host, str) and isinstance(port, int):
            h = host.strip().lower()
            return f"[{h}]:{port}" if ":" in h else f"{h}:{port}"
    return None


def _identity_to_paseo_host(ident):
    if ident[0] == "unix":
        return f"unix://{ident[1]}"
    _, host, port = ident
    return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


def _read_bounded_regular(path, max_bytes=65536, *, label="Paseo PID lock"):
    if type(max_bytes) is not int or max_bytes < 0:
        raise ValueError(f"invalid max_bytes for {label}")
    path_str = _validate_path_str(path, label)
    flags = os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC
    try:
        fd = os.open(path_str, flags)
    except FileNotFoundError:
        return None
    except OSError as error:
        raise ValueError(f"unreadable {label} {path_str}: {type(error).__name__}") from error
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > max_bytes:
            raise ValueError(f"invalid {label} {path_str}")
        chunks = []
        total = 0
        while True:
            chunk = os.read(fd, max_bytes + 1 - total)
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total > max_bytes:
                raise ValueError(f"oversized {label} {path_str}")
        data = b"".join(chunks)
        if b"\x00" in data:
            raise ValueError(f"invalid {label} {path_str}: contains NUL byte")
        return data
    except OSError as error:
        raise ValueError(f"unreadable {label} {path_str}: {type(error).__name__}") from error
    finally:
        try:
            os.close(fd)
        except OSError:
            pass


def _is_pid_running(pid):
    try:
        os.kill(pid, 0)
        return True
    except PermissionError:
        return True
    except ProcessLookupError:
        return False


def _current_linux_boot_id():
    try:
        text = Path("/proc/sys/kernel/random/boot_id").read_text(encoding="utf-8").strip()
        return text or None
    except OSError:
        return None


def _host_boot_epoch():
    """Return host boot time in epoch seconds (macOS kern.boottime or Linux /proc/uptime), or None."""
    if sys.platform == "darwin":
        try:
            libc = ctypes.CDLL("/usr/lib/libSystem.B.dylib")
            buf = ctypes.create_string_buffer(16)
            size = ctypes.c_size_t(16)
            if libc.sysctlbyname(b"kern.boottime", buf, ctypes.byref(size), None, 0) == 0 and size.value >= 12:
                sec, usec = struct.unpack("qi", buf.raw[:12])
                return sec + usec / 1_000_000.0
        except OSError:
            pass
    try:
        uptime_s = float(Path("/proc/uptime").read_text(encoding="utf-8").split()[0])
        return time.time() - uptime_s
    except (OSError, ValueError, IndexError):
        return None


def _parse_iso_epoch(stamp, *, assume_utc=False):
    if not isinstance(stamp, str) or _has_ctrl_or_bidi(stamp):
        return None
    text = stamp.strip()
    if not text:
        return None
    try:
        dt = datetime.datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None:
        if not assume_utc:
            return None
        dt = dt.replace(tzinfo=datetime.timezone.utc)
    else:
        try:
            if dt.tzinfo.utcoffset(dt) is None:
                if not assume_utc:
                    return None
                dt = dt.replace(tzinfo=datetime.timezone.utc)
            else:
                dt = dt.astimezone(datetime.timezone.utc)
        except (OverflowError, OSError, TypeError, ValueError):
            return None
    try:
        epoch = dt.timestamp()
    except (OverflowError, OSError, ValueError):
        return None
    return epoch if math.isfinite(epoch) else None


def _resolve_runtime_endpoint_from_pid_lock(paseo_home):
    """Read live runtime listen endpoint from <PASEO_HOME>/paseo.pid (matching Paseo CLI).

    Returns (canonical_ident, cli_spelling, daemon_url) or None when paseo.pid
    does not exist. Fails closed on malformed, stale (dead PID or predating
    current host boot), not-ready (listen=null), or non-local locks without
    echoing raw rejected listen text.
    """
    pid_path = Path(paseo_home) / "paseo.pid"
    raw = _read_bounded_regular(pid_path, label="Paseo PID lock")
    if raw is None:
        return None
    try:
        lock = _loads_strict_json(raw)
    except ValueError as error:
        raise ValueError("malformed Paseo PID lock") from error
    if not isinstance(lock, dict):
        raise ValueError("invalid Paseo PID lock")
    pid = lock.get("pid")
    if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0:
        raise ValueError("invalid PID in Paseo PID lock")
    lock_boot = lock.get("bootId")
    cur_boot = _current_linux_boot_id()
    if isinstance(lock_boot, str) and lock_boot and cur_boot:
        if lock_boot != cur_boot:
            raise ValueError(f"Paseo daemon PID lock in {paseo_home} is from a previous boot")
    else:
        started_ts = _parse_iso_epoch(lock.get("startedAt"))
        boot_epoch = _host_boot_epoch() if started_ts is not None else None
        if started_ts is not None and boot_epoch is not None and started_ts < boot_epoch - BOOT_TOLERANCE_S:
            raise ValueError(f"Paseo daemon PID lock in {paseo_home} predates current host boot")
    if not _is_pid_running(pid):
        raise ValueError(f"Paseo daemon PID lock in {paseo_home} is stale (PID {pid} not running)")
    listen = lock.get("listen")
    if not isinstance(listen, str) or not listen.strip():
        raise ValueError(f"Paseo daemon PID {pid} has not published a listen address yet")
    parsed = _parse_local_endpoint(listen)
    if parsed is None:
        raise ValueError("Paseo PID lock listen address is not a valid local loopback or unix target")
    return parsed


def _resolve_paseo_home(env):
    raw = env.get("PASEO_HOME")
    if raw is not None:
        if not isinstance(raw, str):
            raise ValueError("PASEO_HOME must be a string")
        if _has_ctrl_or_bidi(raw):
            raise ValueError("PASEO_HOME contains forbidden control or bidirectional characters")
        stripped = raw.strip()
        if stripped:
            return Path(_expand_user_path(stripped, env=env))
    return _safe_home(env) / ".paseo"


def _resolve_send_host(pc, client, env, *, preferred_host=None):
    """Return the exact CLI `--host` endpoint matching `client.target`, or fail closed.

    Preserves the verified un-canonicalized Unix path spelling (so Paseo CLI's
    `readLocalCredentialForTarget(home, host)` matches `paseo.pid.listen`) while
    using canonical identity for target-agreement checks.
    """
    ade_url = (env.get("ADE_PASEO_URL") or "").strip()
    paseo_host = (env.get("PASEO_HOST") or "").strip()
    paseo_home = (env.get("PASEO_HOME") or "").strip()

    if paseo_host and paseo_home:
        raise ValueError("PASEO_HOME and PASEO_HOST cannot both be set")

    target_obj = getattr(client, "target", None)
    ident = _target_identity(target_obj)
    if ident is None and ade_url:
        parse_url = getattr(pc, "parse_daemon_url", None)
        if callable(parse_url):
            try:
                target_obj = parse_url(ade_url)
            except pc.DaemonError as error:
                raise ValueError(f"invalid ADE_PASEO_URL: {error}") from error
            ident = _target_identity(target_obj)
    if ident is None:
        raise ValueError("unable to determine daemon endpoint to bind CLI send")

    if paseo_host:
        parsed_host = _parse_local_paseo_host(paseo_host)
        if parsed_host is None or parsed_host != ident:
            raise ValueError("PASEO_HOST disagrees with daemon target; refusing split inspect/send")

    if preferred_host:
        pref_parsed = _parse_local_endpoint(preferred_host)
        if pref_parsed is not None and pref_parsed[0] == ident:
            return pref_parsed[1]

    spelling = _target_cli_spelling(target_obj)
    if spelling is not None:
        return spelling
    return _identity_to_paseo_host(ident)


def _resolve_target_from_rows(target, rows):
    if isinstance(rows, dict):
        rows = rows.get("agents")
    if not isinstance(rows, list):
        raise ValueError("invalid Paseo agent listing")
    hits = [r for r in rows if isinstance(r, dict) and r.get("id") == target]
    if not hits:
        hits = [r for r in rows if isinstance(r, dict) and str(r.get("shortId") or "").startswith(target)]
    if len(hits) != 1 or not isinstance(hits[0].get("id"), str):
        raise ValueError("target did not resolve to exactly one agent")
    return hits[0]["id"]


def _parse_ade_url_identity(pc, ade_url):
    """Parse ADE_PASEO_URL via ade_paseo_client.parse_daemon_url so transport selectors (#ws/#mcp) strip cleanly."""
    parse_url = getattr(pc, "parse_daemon_url", None)
    if callable(parse_url):
        try:
            target_obj = parse_url(ade_url)
        except pc.DaemonError:
            return None
        return _target_identity(target_obj)
    raw = ade_url.strip()
    if raw.startswith("unix://"):
        for suffix in ("#ws", "#mcp"):
            if raw.endswith(suffix):
                raw = raw[:-len(suffix)]
                break
    return _parse_local_paseo_host(raw)


def _matching_pid_lock_spelling(paseo_home, target_ident):
    """Return <paseo_home>/paseo.pid's exact listen spelling when live and canonically matching target_ident."""
    try:
        runtime = _resolve_runtime_endpoint_from_pid_lock(paseo_home)
    except ValueError:
        return None
    if runtime is not None and runtime[0] == target_ident:
        return runtime[1]
    return None


def _resolve_and_inspect(target, cli, *, expected_host=None):
    """Resolve TARGET to (aid, inspect_dict, bound_host) via PaseoClient or CLI."""
    env = os.environ
    if (env.get("PASEO_HOME") or "").strip() and (env.get("PASEO_HOST") or "").strip():
        raise ValueError("PASEO_HOME and PASEO_HOST cannot both be set")

    expected = None
    if expected_host is not None:
        expected = _parse_local_endpoint(expected_host)
        if expected is None:
            raise ValueError("bound --host is not a valid local loopback or unix target")

    want_daemon, forced_daemon = _want_daemon_transport(env)
    pc = None
    if want_daemon:
        pc = _load_paseo_client(forced=forced_daemon, env=env)
        if pc is None and forced_daemon:
            raise ValueError("ade_paseo_client unavailable under forced daemon transport")

    use_daemon = (
        want_daemon
        and pc is not None
        and pc.transport_mode(cli_env_vars=("FLEET_WATCH_PASEO", "PASEO_CLI")) == "daemon"
    )
    if use_daemon:
        not_found_err = getattr(pc, "AgentNotFoundError", ())
        ade_url = (env.get("ADE_PASEO_URL") or "").strip()
        paseo_home = _resolve_paseo_home(env)
        client_kwargs = {"timeout": 20}
        preferred_host = None
        if not ade_url:
            runtime = _resolve_runtime_endpoint_from_pid_lock(paseo_home)
            if runtime is not None:
                runtime_ident, runtime_spelling, runtime_url = runtime
                if expected is not None and runtime_ident != expected[0]:
                    raise ValueError("bound --host disagrees with live Paseo daemon endpoint")
                client_kwargs["url"] = runtime_url
                preferred_host = runtime_spelling
            elif expected is not None:
                client_kwargs["url"] = expected[2]
                preferred_host = expected[1]
        elif expected is not None:
            ade_ident = _parse_ade_url_identity(pc, ade_url)
            if ade_ident is None or ade_ident != expected[0]:
                raise ValueError("bound --host disagrees with ADE_PASEO_URL")
            preferred_host = expected[1]
        try:
            client = pc.PaseoClient(**client_kwargs)
        except pc.DaemonError as error:
            raise ValueError(f"Paseo daemon unavailable: {error}") from error
        if ade_url:
            client_ident = _target_identity(getattr(client, "target", None)) or _parse_ade_url_identity(pc, ade_url)
            if client_ident is not None:
                lock_spelling = _matching_pid_lock_spelling(paseo_home, client_ident)
                if lock_spelling is not None:
                    preferred_host = lock_spelling
        bound_host = _resolve_send_host(pc, client, env, preferred_host=preferred_host)
        if expected is not None:
            bound_ident = _parse_local_paseo_host(bound_host)
            if bound_ident != expected[0]:
                raise ValueError("bound --host disagrees with resolved Paseo daemon target")
        if UUID_RE.fullmatch(target):
            try:
                info = client.inspect_agent(target, cli_shape=True)
            except not_found_err as error:
                raise ValueError("target did not resolve to exactly one agent") from error
            except pc.DaemonError as error:
                raise ValueError(f"Paseo daemon inspect failed: {error}") from error
            return target, info, bound_host
        if getattr(getattr(client, "target", None), "mcp_only", False) is True:
            raise ValueError("MCP-only daemon URL cannot safely resolve shortId prefixes")
        try:
            rows = client.list_agents(include_background=True, include_archived=True, cli_rows=True)
        except pc.DaemonError as error:
            raise ValueError(f"Paseo daemon ls failed: {error}") from error
        aid = _resolve_target_from_rows(target, rows)
        try:
            info = client.inspect_agent(aid, cli_shape=True)
        except not_found_err as error:
            raise ValueError("target is unavailable, archived, or awaiting permission/question") from error
        except pc.DaemonError as error:
            raise ValueError(f"Paseo daemon inspect failed: {error}") from error
        return aid, info, bound_host

    host_flags = ["--host", expected[1]] if expected is not None else []
    rows = call(cli, "ls", "-a", "-g", "--json", *host_flags)
    aid = _resolve_target_from_rows(target, rows)
    info = call(cli, "agent", "inspect", aid, "--json", *host_flags)
    return aid, info, (expected[1] if expected is not None else None)


def send(target, text, label="fleet-watch", receipt_file=None, host=None, idle_only=False):
    """Return zero only for a successful CLI call with a sent/completed receipt.

    Keep agent identity when called manually: queued agent sends require a peer
    ack and must never clear fleet-watch's pending work as delivered.
    """
    if receipt_file is not None and receipt_file != "":
        receipt_file = _validate_path_str(receipt_file, "receipt path")
        try:
            raw_receipt = _read_bounded_regular(receipt_file, label="send receipt")
        except (OSError, ValueError) as error:
            raise PendingDelivery("unreadable send receipt; reconciliation required") from error
        if raw_receipt is not None:
            try:
                previous = _loads_strict_json(raw_receipt)
            except ValueError as error:
                raise PendingDelivery("unreadable send receipt; reconciliation required") from error
            if not isinstance(previous, dict):
                raise PendingDelivery("invalid send receipt; reconciliation required")
            if previous.get("status") in {"sent", "completed"}:
                return 0
            if previous.get("status") != "failed":
                raise PendingDelivery("existing send pending; inspect receipt/peer ack before resolving")
    if not TARGET.fullmatch(target):
        raise ValueError("target must be a Paseo id or unique shortId prefix")
    cli = _resolve_cli_bin()
    aid, info, bound_host = _resolve_and_inspect(target, cli, expected_host=host)
    if (not isinstance(info, dict) or info.get("Id") != aid
            or info.get("Archived") is not False or info.get("PendingPermissions") != []
            or info.get("Status") not in {"idle", "running", "closed"}):
        raise ValueError("target is unavailable, archived, or awaiting permission/question")
    if info["Status"] == "running":
        if idle_only:
            raise TargetBusy("target is currently running (--idle-only); deferring without steering")
        caps = info.get("Capabilities")
        steer = [v for k, v in caps.items() if "steer" in str(k).lower()] if isinstance(caps, dict) else []
        provider = str(info.get("Provider") or "").split("/")[0]
        if not (steer[0] is True if steer else provider in STEER_PROVIDERS):
            raise ValueError("target's running provider cannot safely steer")
    source = os.environ.get("PASEO_AGENT_ID", "").strip()
    if source:
        text += f"\n\nPlease reply: ack {source}"
    # A file keeps notice text out of process listings and option parsing.
    with tempfile.TemporaryDirectory(prefix="fleet-watch-send-") as directory:
        prompt = Path(directory) / "notice.txt"
        prompt.write_text(f"[{label}] {text}", encoding="utf-8")
        # Write ahead before handing a prompt to Paseo. A crash leaves sending,
        # which requires manual receipt/ack reconciliation and is never replayed.
        save_receipt(receipt_file, "sending")
        try:
            send_args = ["send", aid]
            if bound_host is not None:
                send_args.extend(["--host", bound_host])
            # Under --idle-only, prefer server-enforced --behavior queue whenever a
            # source agent id is present so a turn starting between inspect and send
            # cannot be steered. Sourceless sends (e.g. launchd fleet-watch) cannot use
            # --behavior queue because Paseo's send_agent_message_request rejects it
            # (`activeTurnBehavior "queue" needs an agent sender`, session.ts:9338) and
            # defaults omitted --behavior to interrupt; steer is the safest available
            # sourceless option after the immediate pre-send inspect check above.
            behavior = "queue" if (idle_only and source) else "steer"
            send_args.extend(["--prompt-file", str(prompt), "--behavior", behavior, "--no-wait", "--json"])
            receipt = call(cli, *send_args, timeout=60)
        except (subprocess.TimeoutExpired, OSError, ValueError) as error:
            raise PendingDelivery(f"send outcome unknown: {error}") from error
    status = receipt.get("status") if isinstance(receipt, dict) else None
    if status in {"sent", "completed"}:
        try:
            save_receipt(receipt_file, status)
        except (OSError, ValueError) as error:
            raise PendingDelivery("delivery receipt could not be persisted; do not replay") from error
        return 0
    if status in {"permission", "error"}:
        save_receipt(receipt_file, "failed")
        raise ValueError(f"not delivered: Paseo receipt status {status!r}")
    try:
        save_receipt(receipt_file, "accepted" if status in {"queued", "accepted"} else "unknown")
    except (OSError, ValueError) as error:
        raise PendingDelivery("pending receipt could not be persisted; do not replay") from error
    raise PendingDelivery(f"not delivered: Paseo receipt status {status!r}; hold pending for receipt/peer ack")


AMBIENT_PASEO_ENV = ("PASEO_AGENT_ID", "PASEO_AGENT_CWD", "PASEO_WORKSPACE_ID")
FINISHED = {"idle", "closed"}
FREE = 10  # upstream-busy: no worker holds dispatch. Any other exit (also a crash) means busy.


def clean_env():
    return {k: v for k, v in os.environ.items() if k not in AMBIENT_PASEO_ENV}


def age_seconds(created):
    """Seconds since an ISO-8601 createdAt (agent inspect's CreatedAt); None when unreadable."""
    epoch = _parse_iso_epoch(created, assume_utc=True)
    if epoch is None:
        return None
    try:
        age = time.time() - epoch
    except (TypeError, ValueError, OverflowError):
        return None
    if not math.isfinite(age):
        return None
    return max(0.0, age)


def worker_age(cli, agent_id):
    """Age of a worker from `agent inspect` (ls rows carry only a relative `created` text)."""
    try:
        info = call(cli, "agent", "inspect", str(agent_id), "--json", env=clean_env())
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return None
    return age_seconds(info.get("CreatedAt")) if isinstance(info, dict) else None


def upstream_busy(task, max_age=None):
    """Exit FREE (10) when no native worker holds dispatch; anything else holds.

    The listing is non-archived (-g) with background agents (--background), so
    archiving a worker releases the gate. `ls --json` rows have no timestamps:
    a running worker's age comes from `agent inspect`. A worker past max_age
    seconds is "overdue", an `error` worker "errored"; both still hold and
    name the id to archive by hand (stopping paid work is the operator's call).
    """
    _validate_text_field(task, "task")
    max_age_s = None
    if max_age is not None:
        max_age_s = _validate_timeout(max_age, max_timeout=MAX_WORKER_AGE_S)
    cli = _resolve_cli_bin()
    try:
        rows = call(cli, "ls", "-g", "--background", "--label", f"ade.task={task}",
                    "--label", "ade.via=fleet-watch", "--json", env=clean_env())
        if isinstance(rows, dict):
            rows = rows.get("agents")
        if not isinstance(rows, list):
            raise ValueError("invalid Paseo agent listing")
        for row in rows:
            if isinstance(row, dict) and row.get("status") in FINISHED:
                continue
            ident = row.get("id") if isinstance(row, dict) else None
            safe_ident = _sanitize_text(ident) if ident else "?"
            status = row.get("status") if isinstance(row, dict) else None
            if status == "error":
                print(f"native Paseo worker errored ({safe_ident}): it holds dispatch until archived: "
                      f"paseo agent archive {safe_ident if ident else '<id>'}")
                return 0
            if ident and max_age_s is not None:
                age = worker_age(cli, ident)
                if age is not None and age > max_age_s:
                    print(f"native Paseo worker overdue ({safe_ident}, {int(age // 60)} min running, bound "
                          f"{int(max_age_s // 60)} min): archive it by hand if hung: paseo agent archive {safe_ident}")
                    return 0
            print("native Paseo worker active (or status unknown)")
            return 0
        return FREE
    except (OSError, ValueError, OverflowError, subprocess.SubprocessError) as error:
        print(f"native Paseo worker state unavailable: {_sanitize_text(error)}")
        return 0


def check_headroom(min_headroom=10.0):
    if isinstance(min_headroom, bool) or not isinstance(min_headroom, (int, float)):
        raise QuotaUnavailable("min_headroom must be a finite number")
    try:
        min_headroom_f = float(min_headroom)
    except (OverflowError, ValueError) as error:
        raise QuotaUnavailable("min_headroom must be a finite number") from error
    if not math.isfinite(min_headroom_f):
        raise QuotaUnavailable("min_headroom must be a finite number")
    raw_aiuse = os.environ.get("FLEET_WATCH_AIUSE")
    if raw_aiuse is not None:
        if not isinstance(raw_aiuse, str) or _has_ctrl_or_bidi(raw_aiuse):
            raise QuotaUnavailable("invalid FLEET_WATCH_AIUSE: forbidden characters")
        stripped = raw_aiuse.strip()
        if stripped:
            try:
                aiuse_bin = _expand_user_path(stripped)
            except ValueError as error:
                raise QuotaUnavailable(f"invalid FLEET_WATCH_AIUSE: {error}") from error
        else:
            raw_aiuse = None
    if raw_aiuse is None:
        found = shutil.which("aiuse")
        if found:
            if _has_ctrl_or_bidi(found):
                raise QuotaUnavailable("aiuse path contains forbidden characters")
            aiuse_bin = found
        else:
            try:
                aiuse_bin = str(_safe_home() / ".local/bin/aiuse")
            except ValueError as error:
                raise QuotaUnavailable(f"aiuse unavailable: {error}") from error
    try:
        res = subprocess.run(
            [aiuse_bin, "--available", "--json"],
            check=False,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=20,
        )
    except (OSError, ValueError, OverflowError, UnicodeError, subprocess.SubprocessError) as error:
        raise QuotaUnavailable(f"aiuse unavailable: {_sanitize_text(error)}") from error
    if type(res.returncode) is not int or res.returncode != 0:
        rc_text = res.returncode if type(res.returncode) is int else type(res.returncode).__name__
        raise QuotaUnavailable(f"aiuse exited {rc_text}")
    try:
        data = _loads_strict_json(res.stdout)
    except ValueError as error:
        raise QuotaUnavailable("aiuse returned invalid JSON") from error
    pools = data.get("available") if isinstance(data, dict) else None
    if not isinstance(pools, list) or not pools:
        raise QuotaUnavailable("aiuse returned no available pools")
    for pool in pools:
        if not isinstance(pool, dict):
            continue
        headroom = pool.get("headroom_percent")
        if (
            pool.get("provider") == "claude"
            and pool.get("pool_family") != "fable"
            and pool.get("usable_now") is True
            and type(headroom) in (int, float)
        ):
            try:
                headroom_f = float(headroom)
            except OverflowError:
                continue
            if math.isfinite(headroom_f) and min_headroom_f <= headroom_f:
                return
    raise QuotaUnavailable(f"no Claude pool with {min_headroom_f}% headroom left")


def resolve_workspace(cli, target_dir, explicit=None):
    """A workspace id only when its directory is the target; else None (new workspace).

    `paseo run --workspace` ignores --cwd, so an id whose directory differs would
    land the worker elsewhere. The ambient PASEO_WORKSPACE_ID is never consulted;
    an explicit id (argument or FLEET_WATCH_PASEO_WORKSPACE) must match too.
    """
    try:
        target_real = os.path.realpath(_expand_user_path(target_dir))
    except ValueError:
        return None
    ws_id = explicit or os.environ.get("FLEET_WATCH_PASEO_WORKSPACE")
    if isinstance(ws_id, str) and _has_ctrl_or_bidi(ws_id):
        ws_id = None
    try:
        rows = call(cli, "workspace", "ls", "--json", timeout=20, env=clean_env())
        if isinstance(rows, dict):
            rows = rows.get("workspaces")
        if isinstance(rows, list):
            matches = []
            for w in rows:
                if isinstance(w, dict):
                    w_cwd = w.get("cwd")
                    wid = w.get("workspaceId") or w.get("id")
                    if not (isinstance(wid, str) and wid and not _has_ctrl_or_bidi(wid)):
                        continue
                    if not isinstance(w_cwd, str):
                        continue
                    try:
                        w_real = os.path.realpath(_expand_user_path(w_cwd))
                    except ValueError:
                        continue
                    if w_real == target_real:
                        matches.append(wid)
            if ws_id and ws_id in matches:
                return ws_id
            if matches:
                return matches[0]
    except (OSError, ValueError, OverflowError, subprocess.SubprocessError):
        pass
    return None


def find_worker(cli, name):
    """Id of the worker labelled ade.name=NAME; "" when none; None when the lookup fails."""
    try:
        rows = call(cli, "ls", "-a", "-g", "--label", f"ade.name={name}", "--json", timeout=30, env=clean_env())
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return None
    if isinstance(rows, dict):
        rows = rows.get("agents")
    if not isinstance(rows, list):
        return None
    for row in rows:
        if isinstance(row, dict) and row.get("id"):
            return str(row["id"])
    return ""


def dispatch(name, brief, cwd=".", provider="claude/sonnet", mode="bypassPermissions",
             kind="judgment", task="upstream-pr", min_headroom=10.0,
             lead=None, workspace=None):
    """Launch asynchronously with standard labels; no worker runtime timeout.

    The 120-second subprocess timeout bounds launch acknowledgement only.
    Detached workers run until completion; their live status gates further dispatch.
    """
    _validate_text_field(name, "name")
    _validate_text_field(provider, "provider")
    _validate_text_field(mode, "mode")
    _validate_text_field(kind, "kind")
    _validate_text_field(task, "task")
    if lead is not None:
        _validate_text_field(lead, "lead", allow_empty=True)
    if workspace is not None:
        _validate_text_field(workspace, "workspace", allow_empty=True)
    env_lead = os.environ.get("PASEO_AGENT_ID", "")
    if not isinstance(env_lead, str) or _has_ctrl_or_bidi(env_lead):
        raise ValueError("PASEO_AGENT_ID contains forbidden control or bidirectional characters")
    lead_id = (lead.strip() if isinstance(lead, str) else "") or env_lead.strip() or "main"

    brief_path = Path(_expand_user_path(brief))
    cwd_expanded = _expand_user_path(cwd)

    check_headroom(min_headroom)
    raw_brief = _read_bounded_regular(brief_path, max_bytes=MAX_BRIEF_BYTES, label="brief file")
    if raw_brief is None:
        raise ValueError(f"brief file does not exist: {brief}")
    try:
        prompt_text = raw_brief.decode("utf-8")
    except UnicodeDecodeError as error:
        raise ValueError(f"brief file is not valid UTF-8: {brief}") from error

    cwd_path = Path(cwd_expanded).resolve()
    if not cwd_path.is_dir():
        raise ValueError(f"worker directory does not exist: {cwd_path}")

    cli = _resolve_cli_bin()
    if not isinstance(cli, str) or not cli.strip() or _has_ctrl_or_bidi(cli):
        raise ValueError("CLI executable must be a non-empty string without control or bidirectional characters")
    ws = resolve_workspace(cli, str(cwd_path), workspace)

    labels = [
        f"ade.kind={kind}",
        f"ade.name={name}",
        f"ade.task={task}",
        f"ade.lead={lead_id}",
        "ade.via=fleet-watch",
    ]

    argv = [
        cli, "run",
        "--provider", provider,
        "--mode", mode,
        "--title", name,
        "--cwd", str(cwd_path),
        "--no-wait",
        "--json",
    ]
    if ws:
        argv.extend(["--workspace", ws])
    else:
        argv.extend(["--new-workspace", "local"])
    for lb in labels:
        argv.extend(["--label", lb])
    argv.extend(["--", prompt_text])

    try:
        result = subprocess.run(
            argv,
            check=False,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=120,
            env=clean_env(),
        )
        if type(result.returncode) is not int:
            result, failure = None, f"paseo run returned invalid exit status ({type(result.returncode).__name__})"
        elif result.returncode != 0:
            detail = _sanitize_text(getattr(result, "stderr", "") or getattr(result, "stdout", ""))
            failure = f"paseo run exited {result.returncode}: {detail}" if detail else f"paseo run exited {result.returncode}"
        else:
            failure = None
    except subprocess.TimeoutExpired:
        result, failure = None, "paseo run timed out"
    except (OSError, ValueError, OverflowError, subprocess.SubprocessError) as error:
        result, failure = None, f"paseo run failed: {_sanitize_text(error)}"
    if failure:
        # The agent may already exist: never let fleet-watch dispatch it a second time.
        worker = find_worker(cli, name)
        if worker:
            print(f"detached\t{name}\tagent: {_sanitize_text(worker)} (found after: {_sanitize_text(failure)})")
            return 0
        if worker is None or result is None:
            raise LaunchUnknown(f"{failure}; worker {name} lookup "
                                f"{'failed' if worker is None else 'found nothing'}: outcome unknown")
        raise ValueError(failure)
    if not isinstance(result.stdout, str):
        raise LaunchUnknown("paseo run returned non-text stdout")
    if result.stdout.strip():
        try:
            data = _loads_strict_json(result.stdout)
        except ValueError as error:
            raise LaunchUnknown(f"paseo run returned invalid JSON: {error}") from error
    else:
        data = {}
    aid = data.get("agentId") if isinstance(data, dict) else None
    if not aid and isinstance(data, list) and len(data) > 0 and isinstance(data[0], dict):
        aid = data[0].get("agentId") or data[0].get("id")
    safe_aid = _sanitize_text(aid) if aid else "ok"
    print(f"detached\t{name}\tagent: {safe_aid}")
    return 0


def worker_main():
    if len(sys.argv) > 1 and sys.argv[1] == "dispatch":
        try:
            parser = argparse.ArgumentParser(description="Native Paseo dispatch for fleet-watch workers")
            parser.add_argument("dispatch")  # absorbs "dispatch"
            parser.add_argument("--name", required=True, help="Agent/slice name")
            parser.add_argument("--brief", required=True, help="Path to brief markdown file")
            parser.add_argument("--cwd", default=".", help="Working directory for the agent")
            parser.add_argument("--provider", default="claude/sonnet", help="Provider/model (default: claude/sonnet)")
            parser.add_argument("--mode", default="bypassPermissions", help="Provider mode (default: bypassPermissions)")
            parser.add_argument("--kind", default="judgment", help="Task kind label (default: judgment)")
            parser.add_argument("--task", default="upstream-pr", help="Task name label (default: upstream-pr)")
            parser.add_argument("--min-headroom", type=float, default=10.0, help="Minimum quota headroom percent")
            parser.add_argument("--lead", help="Lead agent id (defaults to PASEO_AGENT_ID or main)")
            parser.add_argument("--workspace", help="Explicit Paseo workspace id")
            args = parser.parse_args()
            return dispatch(
                name=args.name,
                brief=args.brief,
                cwd=args.cwd,
                provider=args.provider,
                mode=args.mode,
                kind=args.kind,
                task=args.task,
                min_headroom=args.min_headroom,
                lead=args.lead,
                workspace=args.workspace,
            )
        except QuotaUnavailable as error:
            print(f"fleet-watch Paseo dispatch no quota: {_sanitize_text(error)}", file=sys.stderr)
            return 5
        except LaunchUnknown as error:
            print(f"fleet-watch Paseo dispatch unknown: {_sanitize_text(error)}", file=sys.stderr)
            return 6
        except KeyboardInterrupt:
            print("fleet-watch Paseo dispatch interrupted", file=sys.stderr)
            return 130
        except (OSError, ValueError, OverflowError, RecursionError, subprocess.TimeoutExpired) as error:
            print(f"fleet-watch Paseo dispatch failed: {_sanitize_text(error)}", file=sys.stderr)
            return 1
    elif len(sys.argv) > 1 and sys.argv[1] == "upstream-busy":
        try:
            parser = argparse.ArgumentParser(description=upstream_busy.__doc__)
            parser.add_argument("upstream-busy")
            parser.add_argument("--task", required=True)
            parser.add_argument("--max-age", type=float, default=None, help="seconds before a running worker is reported overdue")
            opts = parser.parse_args()
            return upstream_busy(opts.task, opts.max_age)
        except KeyboardInterrupt:
            print("fleet-watch Paseo upstream-busy interrupted", file=sys.stderr)
            return 130
        except (OSError, ValueError, OverflowError, RecursionError, subprocess.TimeoutExpired) as error:
            print(f"fleet-watch Paseo upstream-busy failed: {_sanitize_text(error)}", file=sys.stderr)
            return 1
    return 2


def main():
    try:
        if len(sys.argv) > 1 and sys.argv[1] in ("dispatch", "upstream-busy"):
            return worker_main()
        parser = argparse.ArgumentParser(description=__doc__)
        if len(sys.argv) > 1 and sys.argv[1] == "send":
            parser.add_argument("send")
        parser.add_argument("target")
        parser.add_argument("text")
        parser.add_argument("--label", default="fleet-watch", choices=("fleet-watch", "fleet-watch-phantom"))
        parser.add_argument("--receipt-file", help="per-event write-ahead record; pending outcomes require manual reconciliation")
        parser.add_argument("--host", help="optional expected local daemon endpoint (fail closed if live endpoint differs)")
        parser.add_argument("--idle-only", action="store_true", help="defer (exit 6, nothing sent) if the inspected target is running")
        args = parser.parse_args()
        return send(args.target, args.text, args.label, args.receipt_file, host=args.host, idle_only=args.idle_only)
    except PendingDelivery as error:
        print(f"fleet-watch Paseo send pending: {_sanitize_text(error)}", file=sys.stderr)
        return 5
    except TargetBusy as error:
        print(f"fleet-watch Paseo send busy: {_sanitize_text(error)}", file=sys.stderr)
        return 6
    except KeyboardInterrupt:
        print("fleet-watch Paseo send interrupted", file=sys.stderr)
        return 130
    except (OSError, ValueError, OverflowError, RecursionError, subprocess.TimeoutExpired) as error:
        print(f"fleet-watch Paseo send: {_sanitize_text(error)}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
