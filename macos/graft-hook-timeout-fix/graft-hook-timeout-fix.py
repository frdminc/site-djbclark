#!/usr/bin/env python3
"""Keep graft's Claude Code hook timeouts in seconds.

graft (@nanonets/graft, upstream trailhq/Graft#283, still open at 0.20.0)
writes its hook entries into ~/.claude/settings.json with timeout
8000/10000/15000. Claude Code reads `timeout` as SECONDS, so those are 2-4 hour
hook budgets. Every `graft init` rewrites graft's entries wholesale from that
template (dist/hosts/claude-global.js -> mergeGraftHooks), so a hand fix lasts
only until the next init or upgrade. That happened on 2026-09-21 and again on
2026-09-26.

Run by launchd (com.djbclark.graft-hook-timeout-fix, WatchPaths on the settings
file): on every change, any graft hook timeout above MAX_SANE seconds is reset to
the value chosen on 2026-09-21. Nothing else in the file is touched, and the file
is rewritten only when something needed fixing. The Hermes cron "Hindsight Hook
Invariants" still alerts if a bad value ever survives.

It also keeps GRAFT_NO_REFRESH=1 on the UserPromptSubmit `prompt` hook (2026-10-18).
Since graft 0.2x a query rebuilds a drifted graph inline before answering. In a big tree
that takes minutes (25+ min and 11 GB for ~/src/hermes-worktrees, whose five children are
full hermes-agent trees). The rebuild is synchronous, so the SIGTERM from the hook's
`graft ask` child timeout is not handled until it finishes. The hook then hits Claude
Code's 60 s limit and is SIGKILLed, which leaves a stale graft/.cache/.sync.lock. Raising
the timeout (20 -> 40 -> 60) never helped. With refresh off, the prompt hook answers from
the current graph; the Stop hook's background sync and the MCP tools still refresh it.

It also routes every graft hook through graft-hook-guard.sh (2026-10-18), which skips
the hook for denied project dirs (~/src/hermes-worktrees): graft's Stop hook otherwise
runs a detached `graft build .` there that splits into five full hermes-agent trees.

`strip-project DIR...` (2026-10-18) removes graft's hooks from DIR/.claude/settings.json.
`graft init` in a repo also writes project-scope copies there, as
`node "${CLAUDE_PROJECT_DIR:-.}/.claude/helpers/graft-hooks.cjs" <event>`. Claude Code runs
project hooks on top of user hooks, so every graft hook ran twice, and the project's
UserPromptSubmit `prompt` hook bypassed the guard and put the per-prompt pack back
(djbclark-ade aef5f51, 2026-10-16). graft-hook-guard.sh calls this on `session-start`, so a
re-init is undone at the next session. Only graft-hooks.cjs entries go; other hooks and keys
stay. It does nothing unless the user settings already run graft through the guard (so the
project copies are duplicates), and never in KEEP_PROJECTS. The file is usually tracked, so
the edit shows up in `git status` and gets a log line; commit it like any other change.

It also raises the pre-bash, pre-edit and post-bash-fail timeouts to at least FLOOR (15 s,
2026-11-21): graft writes 5 s, and a PreToolUse timeout fails closed (the tool call is
refused), which happens on a loaded host.

Remove the timeout part once graft writes seconds (check its settings-merge.js), and the
refresh part once graft's prompt hook stops rebuilding inline.
"""
import contextlib
import errno
import json
import math
import os
import re
import secrets
import stat
import sys
import time
import unicodedata

MAX_SANE = 600
# Seconds per graft hook subcommand (2026-09-21 choice; graft's ms values /1000
# plus headroom). Unknown future subcommands get ceil(ms / 1000).
NO_REFRESH = "GRAFT_NO_REFRESH=1 "
GUARD = os.path.join(os.path.dirname(os.path.realpath(__file__)), "graft-hook-guard.sh")
SECONDS = {"prompt": 60, "post-edit": 15, "tool-savings": 12, "session-start": 12, "stop": 12}
# Minimum seconds for the tool-gating hooks (2026-11-21). graft writes 5 s for these, and a
# timeout on a PreToolUse hook fails closed: Claude Code refuses the Bash/Edit call. On a
# loaded host (load average in the tens) node startup alone overran 5 s and tool calls were
# refused. A value below the floor is raised; a missing one is left alone (default 60 s).
# Upstream: trailhq/Graft issue "PreToolUse hook budget of 5 s is too tight".
FLOOR = {"pre-bash": 15, "pre-edit": 15, "post-bash-fail": 15}

MAX_PATH_LEN = 4096
MAX_JSON_BYTES = 4 * 1024 * 1024
MAX_JSON_WRITE_BYTES = 16 * 1024 * 1024
MAX_JSON_DEPTH = 64
MAX_JSON_NODES = 100000
LOG_MAX_LEN = 2048
_UNSAFE_CATS = frozenset(("Cc", "Cf", "Cs", "Zl", "Zp"))
_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_MACOS_ROOT_SYMLINKS = {
    "var": "private/var",
    "etc": "private/etc",
    "tmp": "private/tmp",
}
_ANSI_RE = re.compile(
    r"(?:\x1b\]|\x9d)[^\x07\x1b\x9c]*(?:\x07|\x1b\\|\x9c)?"
    r"|(?:\x1b[PX^_]|[\x90\x98\x9e\x9f])[^\x1b\x9c]*(?:\x1b\\|\x9c)?"
    r"|(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]"
    r"|\x1b[ -/]*[@-~]"
    r"|\x1b"
)
_SUBCOMMAND_RE = re.compile(r'graft-hooks\.cjs"?\s+([\w-]+)')


def _has_unsafe_chars(value):
    return "\x00" in value or any(unicodedata.category(ch) in _UNSAFE_CATS for ch in value)


def _has_surrogate(value):
    return any(0xD800 <= ord(ch) <= 0xDFFF for ch in value)


def _close_fd(fd):
    if fd is None:
        return
    with contextlib.suppress(OSError):
        os.close(fd)


def _write_all(fd, data):
    view = memoryview(data)
    total = 0
    while total < len(view):
        written = os.write(fd, view[total:])
        if written <= 0:
            raise OSError("short write returned 0 bytes")
        total += written


def _sanitize_log_msg(msg):
    if not isinstance(msg, str):
        msg = str(msg)
    cleaned = _ANSI_RE.sub("", msg[: LOG_MAX_LEN * 4])
    cleaned = "".join(ch for ch in cleaned if ch != "\x00" and unicodedata.category(ch) not in _UNSAFE_CATS)
    return cleaned[:LOG_MAX_LEN]


def _emit_stderr(msg):
    with contextlib.suppress(OSError):
        sys.stderr.write(f"graft-hook-timeout-fix: {_sanitize_log_msg(msg)}\n")


def _safe_home():
    raw = os.environ.get("HOME")
    if (
        not isinstance(raw, str)
        or not raw
        or len(raw) > MAX_PATH_LEN
        or raw != raw.strip()
        or _has_unsafe_chars(raw)
        or not os.path.isabs(raw)
        or ".." in raw.split("/")
    ):
        raise ValueError("HOME is unset or invalid")
    return raw


def _validate_path(raw, *, allow_relative=False, require_leaf=False, label="path"):
    if not isinstance(raw, str) or not raw:
        raise ValueError(f"invalid {label}: empty or non-string")
    if len(raw) > MAX_PATH_LEN:
        raise ValueError(f"invalid {label}: exceeds length limit")
    if raw != raw.strip() or _has_unsafe_chars(raw):
        raise ValueError(f"invalid {label}: unsafe characters or outer whitespace")
    if raw.startswith("~"):
        if raw == "~":
            if require_leaf:
                raise ValueError(f"invalid {label}: path must name a file")
            expanded = _safe_home()
        elif raw.startswith("~/"):
            if raw.startswith(("~//", "~/\\")):
                raise ValueError(f"invalid {label}: malformed home-relative path")
            rest = raw[2:]
            if not rest:
                if require_leaf:
                    raise ValueError(f"invalid {label}: path must name a file")
                expanded = _safe_home()
            else:
                if ".." in rest.split("/"):
                    raise ValueError(f"invalid {label}: parent traversal not allowed")
                expanded = os.path.join(_safe_home(), rest)
        else:
            raise ValueError(f"invalid {label}: unsupported tilde expansion")
    elif os.path.isabs(raw):
        if ".." in raw.split("/"):
            raise ValueError(f"invalid {label}: parent traversal not allowed")
        expanded = raw
    elif allow_relative:
        if ".." in raw.split("/"):
            raise ValueError(f"invalid {label}: parent traversal not allowed")
        cwd = os.getcwd()
        if _has_unsafe_chars(cwd) or not os.path.isabs(cwd) or ".." in cwd.split("/"):
            raise ValueError(f"invalid {label}: unsafe working directory")
        expanded = os.path.join(cwd, raw)
    else:
        raise ValueError(f"invalid {label}: path must be absolute")
    if len(expanded) > MAX_PATH_LEN:
        raise ValueError(f"invalid {label}: expanded path exceeds length limit")
    if require_leaf:
        if expanded.endswith("/"):
            raise ValueError(f"invalid {label}: path must name a file")
        parent, name = os.path.split(expanded)
        if not parent or not name or name in (".", ".."):
            raise ValueError(f"invalid {label}: path must name a file")
    return expanded


def _init_path(raw, *, require_leaf=True, label="path"):
    try:
        return _validate_path(raw, require_leaf=require_leaf, label=label), None
    except (OSError, ValueError) as e:
        return "", str(e)


_RAW_SETTINGS = os.environ.get("CLAUDE_SETTINGS")
SETTINGS, _SETTINGS_ERROR = _init_path(
    "~/.claude/settings.json" if _RAW_SETTINGS is None else _RAW_SETTINGS,
    require_leaf=True,
    label="CLAUDE_SETTINGS",
)
LOG, _LOG_ERROR = _init_path(
    "~/.local/state/graft-hook-timeout-fix.log",
    require_leaf=True,
    label="LOG",
)
# Repos whose project graft hooks are meant to be there: graft's own source tree ships them
# (upstream trailhq/Graft), and a stripped copy there would ride into an upstream PR.
_keep_path, _KEEP_PROJECTS_ERROR = _init_path("~/src/Graft", require_leaf=False, label="KEEP_PROJECTS")
_DEFAULT_KEEP_PROJECTS = [_keep_path] if _keep_path else []
KEEP_PROJECTS = _DEFAULT_KEEP_PROJECTS


def _open_macos_root_symlink(root_fd, part, dir_flags):
    expected = _MACOS_ROOT_SYMLINKS.get(part)
    if expected is None:
        raise OSError(errno.ELOOP, "symlink refused")
    lst = os.lstat(part, dir_fd=root_fd)
    if not stat.S_ISLNK(lst.st_mode) or lst.st_uid != 0:
        raise OSError(errno.ELOOP, "untrusted root symlink")
    target = os.readlink(part, dir_fd=root_fd)
    if target not in (expected, "/" + expected):
        raise OSError(errno.ELOOP, "unexpected root symlink target")
    priv_fd = os.open("private", dir_flags, dir_fd=root_fd)
    try:
        priv_st = os.fstat(priv_fd)
        if not stat.S_ISDIR(priv_st.st_mode) or priv_st.st_uid != 0:
            raise OSError(errno.ELOOP, "untrusted private directory")
        next_fd = os.open(part, dir_flags, dir_fd=priv_fd)
        try:
            if not stat.S_ISDIR(os.fstat(next_fd).st_mode):
                raise OSError(errno.ENOTDIR, "not a directory")
            return next_fd
        except BaseException:
            _close_fd(next_fd)
            raise
    finally:
        _close_fd(priv_fd)


def _open_dir_nofollow(path, *, create=False, mode=0o700):
    if not isinstance(path, str) or not os.path.isabs(path) or _has_unsafe_chars(path):
        raise OSError("refused directory path")
    parts = path.split("/")[1:]
    if ".." in parts:
        raise OSError("refused directory path")
    dir_flags = os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC
    cur_fd = os.open("/", dir_flags)
    try:
        idx = 0
        for part in parts:
            if part in ("", "."):
                continue
            created = False
            try:
                next_fd = os.open(part, dir_flags, dir_fd=cur_fd)
            except OSError as e:
                if (
                    e.errno == errno.ELOOP
                    and idx == 0
                    and sys.platform == "darwin"
                    and part in _MACOS_ROOT_SYMLINKS
                ):
                    next_fd = _open_macos_root_symlink(cur_fd, part, dir_flags)
                elif e.errno == errno.ENOENT and create:
                    try:
                        os.mkdir(part, mode, dir_fd=cur_fd)
                        created = True
                    except FileExistsError:
                        pass
                    next_fd = os.open(part, dir_flags, dir_fd=cur_fd)
                else:
                    raise
            try:
                if not stat.S_ISDIR(os.fstat(next_fd).st_mode):
                    raise OSError(errno.ENOTDIR, "not a directory")
                if created:
                    os.fchmod(next_fd, mode)
            except BaseException:
                _close_fd(next_fd)
                raise
            _close_fd(cur_fd)
            cur_fd = next_fd
            idx += 1
        return cur_fd
    except BaseException:
        _close_fd(cur_fd)
        raise


def log(msg):
    safe_msg = _sanitize_log_msg(msg)
    line = f"{time.strftime('%Y-%m-%d %H:%M:%S')} {safe_msg}\n".encode("utf-8", errors="replace")
    try:
        validated = _validate_path(LOG, require_leaf=True, label="log path")
    except ValueError as e:
        err = _LOG_ERROR if not LOG and _LOG_ERROR else str(e)
        _emit_stderr(f"log disabled ({err}): {safe_msg}")
        return False
    parent, name = os.path.split(validated)
    dir_fd = None
    fd = None
    try:
        dir_fd = _open_dir_nofollow(parent, create=True, mode=0o700)
        flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | _O_NOFOLLOW | _O_CLOEXEC | _O_NONBLOCK
        fd = os.open(name, flags, 0o600, dir_fd=dir_fd)
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError("log target is not a regular file")
        _write_all(fd, line)
        return True
    except OSError as e:
        _emit_stderr(f"cannot write log ({e}): {safe_msg}")
        return False
    finally:
        _close_fd(fd)
        _close_fd(dir_fd)


def _reject_json_constant(token):
    raise ValueError(f"invalid JSON constant: {token}")


def _strict_parse_float(token):
    val = float(token)
    if not math.isfinite(val):
        raise ValueError("non-finite JSON number")
    return val


def _strict_object_pairs(pairs):
    obj = {}
    for key, val in pairs:
        if _has_surrogate(key):
            raise ValueError("surrogate code point in JSON key")
        if key in obj:
            raise ValueError("duplicate JSON key")
        obj[key] = val
    return obj


def _check_json_depth(text, max_depth=MAX_JSON_DEPTH):
    depth = 0
    in_str = False
    escape = False
    for ch in text:
        if in_str:
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == '"':
                in_str = False
        elif ch == '"':
            in_str = True
        elif ch in "{[":
            depth += 1
            if depth > max_depth:
                raise ValueError(f"JSON nesting exceeds max depth {max_depth}")
        elif ch in "}]" and depth > 0:
            depth -= 1


def _validate_json_value(root, max_depth=MAX_JSON_DEPTH, max_nodes=MAX_JSON_NODES):
    nodes = 1
    if nodes > max_nodes:
        raise ValueError("JSON exceeds max node count")
    root_depth = 1 if type(root) in (dict, list) else 0
    if root_depth > max_depth:
        raise ValueError(f"JSON nesting exceeds max depth {max_depth}")
    stack = [(root, root_depth)]
    while stack:
        node, depth = stack.pop()
        ntype = type(node)
        if ntype is dict:
            for key, val in node.items():
                if type(key) is not str or _has_surrogate(key):
                    raise ValueError("invalid or surrogate JSON key")
                nodes += 1
                if nodes > max_nodes:
                    raise ValueError("JSON exceeds max node count")
                is_container = type(val) in (dict, list)
                next_depth = depth + 1 if is_container else depth
                if is_container and next_depth > max_depth:
                    raise ValueError(f"JSON nesting exceeds max depth {max_depth}")
                stack.append((val, next_depth))
        elif ntype is list:
            for item in node:
                nodes += 1
                if nodes > max_nodes:
                    raise ValueError("JSON exceeds max node count")
                is_container = type(item) in (dict, list)
                next_depth = depth + 1 if is_container else depth
                if is_container and next_depth > max_depth:
                    raise ValueError(f"JSON nesting exceeds max depth {max_depth}")
                stack.append((item, next_depth))
        elif ntype is str:
            if _has_surrogate(node):
                raise ValueError("surrogate code point in JSON string")
        elif ntype is float:
            if not math.isfinite(node):
                raise ValueError("non-finite JSON number")
        elif node is None or ntype in (bool, int):
            continue
        else:
            raise ValueError("unexpected JSON value type")


def _strict_json_loads(text):
    if not isinstance(text, str):
        raise TypeError("JSON input must be text")
    _check_json_depth(text, MAX_JSON_DEPTH)
    try:
        data = json.loads(
            text,
            object_pairs_hook=_strict_object_pairs,
            parse_float=_strict_parse_float,
            parse_constant=_reject_json_constant,
        )
    except RecursionError as e:
        raise ValueError("JSON nesting too deep") from e
    _validate_json_value(data, MAX_JSON_DEPTH, MAX_JSON_NODES)
    if type(data) is not dict:
        raise ValueError("top-level JSON must be an object")
    return data


def _read_json_file(dir_fd, name, *, max_bytes=MAX_JSON_BYTES, skip_id=None):
    flags = os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC
    fd = os.open(name, flags, dir_fd=dir_fd)
    try:
        st = os.fstat(fd)
        if skip_id is not None and _stat_id(st) == skip_id:
            return None, st
        if not stat.S_ISREG(st.st_mode):
            raise OSError("not a regular file")
        if st.st_size > max_bytes:
            raise ValueError(f"file exceeds {max_bytes} byte limit")
        chunks = []
        total = 0
        while True:
            to_read = min(65536, max_bytes + 1 - total)
            chunk = os.read(fd, to_read)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError(f"file exceeds {max_bytes} byte limit")
            chunks.append(chunk)
        text = b"".join(chunks).decode("utf-8")
        return _strict_json_loads(text), st
    finally:
        _close_fd(fd)


def _stat_id(st):
    return (st.st_dev, st.st_ino)


def _create_temp_file(dir_fd):
    flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | _O_NOFOLLOW | _O_CLOEXEC
    for _ in range(16):
        tmp_name = f".settings.{secrets.token_hex(8)}.tmp"
        try:
            tmp_fd = os.open(tmp_name, flags, 0o600, dir_fd=dir_fd)
            return tmp_fd, tmp_name
        except FileExistsError:
            continue
    raise OSError(errno.EEXIST, "could not allocate unique temp file")


def subcommand(cmd):
    """The graft hook event argument, e.g. `pre-bash` from `node ".../graft-hooks.cjs" pre-bash || exit 0`."""
    if not isinstance(cmd, str):
        return ""
    m = _SUBCOMMAND_RE.search(cmd)
    if m:
        return m.group(1)
    parts = cmd.rstrip().split()
    return parts[-1] if parts else ""


def graft_hooks(d):
    if not isinstance(d, dict):
        return
    hooks = d.get("hooks")
    if not isinstance(hooks, dict):
        return
    for event, matchers in hooks.items():
        if not isinstance(event, str) or not isinstance(matchers, list):
            continue
        for m in matchers:
            if not isinstance(m, dict):
                continue
            entries = m.get("hooks")
            if not isinstance(entries, list):
                continue
            for h in entries:
                if not isinstance(h, dict):
                    continue
                cmd = h.get("command")
                if isinstance(cmd, str) and "graft-hooks.cjs" in cmd:
                    yield event, h


def fix(d):
    changes = []
    for event, h in graft_hooks(d):
        cmd = h["command"]
        t = h.get("timeout")
        sub = subcommand(cmd)
        if sub == "prompt" and "GRAFT_NO_REFRESH=" not in cmd:
            h["command"] = NO_REFRESH + cmd
            changes.append(f"{event}/{sub}: added {NO_REFRESH.strip()}")
        at = h["command"].find('node "')
        if GUARD not in h["command"] and at >= 0:
            h["command"] = h["command"][:at] + GUARD + " " + h["command"][at:]
            changes.append(f"{event}/{sub}: added guard")
        if type(t) is not int and type(t) is not float:
            continue  # a missing or non-numeric timeout means Claude Code's own default (60 s): leave it
        if type(t) is float and not math.isfinite(t):
            continue
        if t > MAX_SANE:
            new = SECONDS.get(sub, -(-int(t) // 1000))
        else:
            new = max(t, FLOOR.get(sub, 0))
        if new != t:
            h["timeout"] = new
            changes.append(f"{event}/{sub}: {t} -> {new}")
    return changes


def strip(d):
    """Drop graft-hooks.cjs entries; drop matchers, events and `hooks` left empty."""
    changes = []
    if not isinstance(d, dict):
        return changes
    hooks = d.get("hooks")
    if not isinstance(hooks, dict):
        return changes
    for event in list(hooks):
        if not isinstance(event, str):
            continue
        matchers = hooks[event]
        if not isinstance(matchers, list):
            continue
        new_matchers = []
        for m in matchers:
            if not isinstance(m, dict):
                new_matchers.append(m)
                continue
            entries = m.get("hooks")
            if not isinstance(entries, list):
                new_matchers.append(m)
                continue
            keep = []
            for h in entries:
                cmd = h.get("command") if isinstance(h, dict) else None
                if isinstance(cmd, str) and "graft-hooks.cjs" in cmd:
                    sub = subcommand(cmd) or "unknown"
                    changes.append(f"{event}/{sub}: removed")
                else:
                    keep.append(h)
            m["hooks"] = keep
            if keep:
                new_matchers.append(m)
        hooks[event] = new_matchers
        if not hooks[event]:
            del hooks[event]
    if not hooks:
        del d["hooks"]
    return changes


def _update_once(dir_fd, name, display_path, fn, label, *, skip_id=None, missing_ok=False):
    try:
        d, st = _read_json_file(dir_fd, name, skip_id=skip_id)
    except FileNotFoundError as e:
        if missing_ok:
            return True
        log(f"skip: cannot read/parse {display_path}: {e}")
        return False
    except (OSError, ValueError, RecursionError) as e:
        log(f"skip: cannot read/parse {display_path}: {e}")  # mid-write or broken: next change retriggers
        return False
    if d is None:
        return True
    try:
        changes = fn(d)
    except (OSError, ValueError, TypeError, RecursionError) as e:
        log(f"skip: cannot transform {display_path}: {e}")
        return False
    if not changes:
        return True
    try:
        payload = json.dumps(d, indent=2, ensure_ascii=False, allow_nan=False) + "\n"
        payload_bytes = payload.encode("utf-8")
        if len(payload_bytes) > MAX_JSON_WRITE_BYTES:
            raise ValueError(f"serialized output exceeds {MAX_JSON_WRITE_BYTES} byte limit")
    except (TypeError, ValueError, RecursionError) as e:
        log(f"skip: cannot serialize {display_path}: {e}")
        return False
    tmp_fd = None
    tmp_name = None
    replaced = False
    try:
        tmp_fd, tmp_name = _create_temp_file(dir_fd)
        _write_all(tmp_fd, payload_bytes)
        os.fchmod(tmp_fd, st.st_mode & 0o777)
        os.fsync(tmp_fd)
        _close_fd(tmp_fd)
        tmp_fd = None
        # Don't clobber a write or target swap that landed while we were working.
        try:
            cur_st = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
        except FileNotFoundError:
            log(f"skip: target disappeared: {display_path}")
            return False
        if not stat.S_ISREG(cur_st.st_mode):
            log(f"skip: target became non-regular: {display_path}")
            return False
        if (
            cur_st.st_dev != st.st_dev
            or cur_st.st_ino != st.st_ino
            or cur_st.st_mtime_ns != st.st_mtime_ns
            or cur_st.st_size != st.st_size
        ):
            return None
        os.replace(tmp_name, name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        replaced = True
        os.fsync(dir_fd)
        log(label + "; ".join(str(c) for c in changes))
        return True
    except OSError as e:
        log(f"skip: cannot write {display_path}: {e}")
        return False
    finally:
        _close_fd(tmp_fd)
        if tmp_name is not None and not replaced:
            with contextlib.suppress(OSError):
                os.unlink(tmp_name, dir_fd=dir_fd)


def update(path, fn, label):
    """Apply fn to the JSON file at path and replace it atomically if fn changed anything."""
    try:
        validated = _validate_path(path, require_leaf=True, label="settings path")
    except ValueError as e:
        err = _SETTINGS_ERROR if not path and _SETTINGS_ERROR else str(e)
        log(f"skip: {err}")
        return False
    parent, name = os.path.split(validated)
    for attempt in range(3):
        dir_fd = None
        try:
            dir_fd = _open_dir_nofollow(parent, create=False)
            result = _update_once(dir_fd, name, validated, fn, label)
        except OSError as e:
            log(f"skip: cannot open directory for {validated}: {e}")
            return False
        finally:
            _close_fd(dir_fd)
        if result is not None:
            return result
        if attempt < 2:
            time.sleep(0.5)
    log(f"gave up: {validated} kept changing underneath")
    return False


def _keep_project_ids():
    if KEEP_PROJECTS is _DEFAULT_KEEP_PROJECTS and _KEEP_PROJECTS_ERROR:
        raise ValueError(_KEEP_PROJECTS_ERROR)
    if not isinstance(KEEP_PROJECTS, (list, tuple)):
        raise TypeError("KEEP_PROJECTS must be a sequence")
    realpaths = set()
    ids = set()
    for raw in KEEP_PROJECTS:
        k = _validate_path(raw, require_leaf=False, label="KEEP_PROJECTS entry")
        realpaths.add(os.path.realpath(k))
        try:
            kfd = _open_dir_nofollow(k, create=False)
        except FileNotFoundError:
            continue
        try:
            ids.add(_stat_id(os.fstat(kfd)))
        finally:
            _close_fd(kfd)
    return realpaths, ids


def _strip_single_project(raw_d, keep_realpaths, keep_ids, settings_real, user_id):
    try:
        d = _validate_path(raw_d, allow_relative=True, require_leaf=False, label="project dir")
    except (OSError, ValueError) as e:
        log(f"strip-project skip: {e}")
        return False
    proj_fd = None
    claude_fd = None
    try:
        try:
            proj_fd = _open_dir_nofollow(d, create=False)
        except FileNotFoundError:
            return True
        except OSError as e:
            log(f"strip-project skip: cannot open {d}: {e}")
            return False
        d_real = os.path.realpath(d)
        if d_real in keep_realpaths or _stat_id(os.fstat(proj_fd)) in keep_ids:
            return True
        try:
            claude_fd = os.open(".claude", os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC, dir_fd=proj_fd)
        except FileNotFoundError:
            return True
        except NotADirectoryError as e:
            try:
                is_lnk = stat.S_ISLNK(os.lstat(".claude", dir_fd=proj_fd).st_mode)
            except OSError:
                is_lnk = False
            if is_lnk:
                log(f"strip-project skip: refusing symlink {d}/.claude: {e}")
                return False
            return True
        except OSError as e:
            log(f"strip-project skip: cannot open {d}/.claude: {e}")
            return False
        path = os.path.join(d, ".claude", "settings.json")
        # A session whose project dir is $HOME (~ is a working directory here, not a repo)
        # makes this path the USER settings file. Stripping that removes graft's only
        # hooks, and the GUARD precondition above then fails forever, so they never come
        # back (2026-10-18/19: it fired twice; the global wiring was off for a day).
        if os.path.realpath(path) == settings_real:
            return True
        label = f"strip-project {path}: "
        for attempt in range(3):
            result = _update_once(
                claude_fd,
                "settings.json",
                path,
                strip,
                label,
                skip_id=user_id,
                missing_ok=True,
            )
            if result is not None:
                return result
            if attempt < 2:
                time.sleep(0.5)
        log(f"gave up: {path} kept changing underneath")
        return False
    finally:
        _close_fd(claude_fd)
        _close_fd(proj_fd)


def strip_project(dirs):
    try:
        settings_path = _validate_path(SETTINGS, require_leaf=True, label="settings path")
    except ValueError as e:
        err = _SETTINGS_ERROR if not SETTINGS and _SETTINGS_ERROR else str(e)
        log(f"strip-project skip: {err}")
        return False
    parent, name = os.path.split(settings_path)
    dir_fd = None
    try:
        dir_fd = _open_dir_nofollow(parent, create=False)
        user, user_st = _read_json_file(dir_fd, name)
    except (OSError, ValueError, TypeError, RecursionError) as e:
        log(f"strip-project skip: cannot read/parse {settings_path}: {e}")
        return False
    finally:
        _close_fd(dir_fd)
    if not any(GUARD in h["command"] for _, h in graft_hooks(user)):
        return True  # the project copies may be the only graft hooks: leave them
    try:
        keep_realpaths, keep_ids = _keep_project_ids()
    except (OSError, ValueError, TypeError) as e:
        log(f"strip-project skip: {e}")
        return False
    settings_real = os.path.realpath(settings_path)
    user_id = _stat_id(user_st)
    ok = True
    for raw_d in dirs:
        if not _strip_single_project(raw_d, keep_realpaths, keep_ids, settings_real, user_id):
            ok = False
    return ok


def main():
    try:
        if sys.argv[1:2] == ["strip-project"]:
            ok = strip_project(sys.argv[2:])
        else:
            ok = update(SETTINGS, fix, "fixed ")
        return 0 if ok else 1
    except KeyboardInterrupt:
        _emit_stderr("interrupted")
        return 130
    except (OSError, ValueError, RecursionError) as e:
        _emit_stderr(f"error: {e}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
