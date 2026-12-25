#!/usr/bin/env python3
"""watchdogd: one launchd watchdog for every site service.

launchd runs this every ~60 s as com.djbclark.watchdogd (roles/watchdogd). Each
watched service is one file, watchdogd.d/<service>.toml; the role's README has
the schema. Global settings (stress thresholds, alert command) live in
watchdogd.toml beside that directory. It replaces six separate watchdogs
(roles/watchdogd/README.md lists them), after one of them caused the
2026-10-06 litellm outage (site-private memory
project_litellm_watchdog_restart_orphans_2026-10-06): it restarted a proxy
that had already healed, launchd SIGKILLed the log wrapper before it could
stop the proxy, the orphan kept :4000, cold starts under load took 10 min and
were kicked again mid-start, the budget was per finding kind and one clean run
wiped it, and a kickstart that exited 0 counted as success.

Rules every service gets (C2):
  1. Cold-start grace: never restart an instance younger than `grace_s`
     (except to kill an ORPHAN holding its port).
  2. Machine stress (load per CPU or swap over the thresholds) defers restarts.
     Strays and port orphans are still killed; launchd does the restart.
  3. Health is a real request (`probe`). A timeout is "slow", a refused or
     failed connection is "down"; each has its own consecutive threshold. A
     log-stall signature never restarts a service whose probe passes.
  4. A per-service restart budget, reset only after `healthy_reset_s` of
     unbroken health.
  5. A restart is "pending verification" until the probe passes; still failing
     after the grace period is reported once as UNVERIFIED.
  6. Strays (processes matching `strays.match`, ppid 1, not launchd's current
     instance or its descendants, not any launchd job) are killed, SIGTERM then
     SIGKILL, and each kill is reported.

Alerts go through ~/.local/bin/hermes-ping with a short timeout and fall back
to the log, so a dead Hermes never stops the watchdog; they fire on state
changes only. Stdlib only (tomllib needs Python 3.11+: launchd runs Homebrew
python3 via /usr/bin/env).

  watchdogd.py --once --dry-run   # what it would do now, acting on nothing
"""

from __future__ import annotations

import argparse
import dataclasses
import errno
import fcntl
import http.client
import ipaddress
import json
import logging
import logging.handlers
import math
import os
import plistlib
import re
import secrets
import selectors
import signal
import socket
import stat
import subprocess
import sys
import time
import unicodedata
import urllib.parse
from collections.abc import Callable, Mapping
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

try:
    import tomllib
except ModuleNotFoundError:  # Apple's /usr/bin/python3 is 3.9
    tomllib = None

try:
    import re._parser as _sre_parse
except ImportError:  # Python 3.9-3.10
    import sre_parse as _sre_parse

MAX_SANITIZE_CHARS = 65_536
MAX_CONFIG_BYTES = 262_144
MAX_JSON_BYTES = 262_144
MAX_PLIST_BYTES = 1_048_576
MAX_LOG_READ_BYTES = 4_000_000
MAX_NEST_DEPTH = 32
MAX_NODES = 10_000
MAX_INT_DIGITS = 4300
MAX_CMD_OUTPUT_BYTES = 262_144
MAX_PROBE_BODY_BYTES = 65_536
MAX_PROBE_HEADER_BYTES = 65_536
MAX_PROBE_HEADERS = 100
MAX_PROBE_EXPECT_BYTES = 4096
MAX_PROBE_REDIRECTS = 5
MAX_STALL_SCAN_CHARS = 262_144
MAX_STALL_LINE_CHARS = 4096
MAX_STALL_LINES = 2000
MAX_CMD_MATCH_CHARS = 4096
MAX_REGEX_LEN = 1024
MAX_REGEX_NODES = 512
MAX_REGEX_REPEAT = 1000
MAX_TIMEOUT_S = 3600.0
DUE_SLACK_S = 5  # launchd's StartInterval drifts; don't skip a check by a second

_DISALLOWED_UNICODE_CATS = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})
_URL_TOK_DELIMS = frozenset('<>"\'`,()')
_SCHEME_CHARS = frozenset(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+.-"
)
_ASCII_DIGITS = frozenset("0123456789")
_ASCII_HEX = frozenset("0123456789abcdefABCDEF")
_SECRET_QUERY_KEYS = frozenset(
    {
        "access_token",
        "refresh_token",
        "id_token",
        "token",
        "api_key",
        "apikey",
        "x_api_key",
        "key",
        "secret",
        "client_secret",
        "password",
        "passwd",
        "pwd",
        "auth",
        "authorization",
        "sig",
        "signature",
        "x_amz_signature",
        "x_amz_security_token",
        "x_amz_credential",
        "session",
        "session_id",
        "sessionid",
        "bearer",
        "private_token",
        "auth_token",
        "oauth_token",
        "code",
    }
)
_SERVICE_NAME_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")
_LABEL_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._-]{0,255}\Z")
_HTTP_METHOD_RE = re.compile(r"\A[A-Z]{1,16}\Z")
_STATUS_SPEC_RE = re.compile(r"\A([0-9]{3})(?:-([0-9]{3}))?\Z")
_ENV_KEY_RE = re.compile(r"\A[A-Za-z_][A-Za-z0-9_]{0,127}\Z")
_HOSTNAME_RE = re.compile(
    r"\A[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*\.?\Z"
)
_ETIME_RE = re.compile(r"\A(?:([0-9]{1,6})-)?([0-9]{1,6}):([0-9]{1,2})(?::([0-9]{1,2}))?\Z")
_EXIT_CODE_RE = re.compile(r"\A-?[0-9]{1,6}\Z")
_SWAP_TOTAL_RE = re.compile(r"total = ([0-9]{1,12}(?:\.[0-9]{1,6})?)M")
_SWAP_USED_RE = re.compile(r"used = ([0-9]{1,12}(?:\.[0-9]{1,6})?)M")
_KNOWN_AUTH_SCHEMES = frozenset(
    {
        "bearer",
        "basic",
        "token",
        "digest",
        "negotiate",
        "apikey",
        "dpop",
        "vapid",
        "hoba",
        "mutual",
        "aws4-hmac-sha256",
        "scram-sha-1",
        "scram-sha-256",
    }
)
_AUTH_HEADER_RE = re.compile(
    r"(?i)\b((?:proxy-)?authorization)([\"']?[ \t]*[:=][ \t]*[\"']?)"
    r"(?:"
    r"([A-Za-z][A-Za-z0-9._-]{0,31})[ \t]+([\"']?)([^\s\"'`,;<>()\r\n]+)"
    r"|([^\s\"'`,;<>()\r\n]+)"
    r")"
)
_SURROGATE_RE = re.compile(r"[\ud800-\udfff]")
# Partition all code points into 4 disjoint buckets:
# 0b0001 digits, 0b0010 non-digit word chars, 0b0100 whitespace, 0b1000 other.
_REGEX_CAT_MASKS: dict[str, int] = {
    "CATEGORY_DIGIT": 0b0001,
    "CATEGORY_WORD": 0b0011,
    "CATEGORY_SPACE": 0b0100,
    "CATEGORY_NOT_DIGIT": 0b1110,
    "CATEGORY_NOT_WORD": 0b1100,
    "CATEGORY_NOT_SPACE": 0b1011,
}

log = logging.getLogger("watchdogd")


# --------------------------------------------------------------------------
# Validation, sanitization, bounds & safe file I/O primitives


def _has_forbidden_chars(s: str, *, allow_newlines: bool = False) -> bool:
    for ch in s:
        o = ord(ch)
        if o == 0:
            return True
        if 0x20 <= o <= 0x7E:
            continue
        if allow_newlines and ch in ("\n", "\r", "\t"):
            continue
        if unicodedata.category(ch) in _DISALLOWED_UNICODE_CATS:
            return True
    return False


def _has_dotdot_component(path_str: str) -> bool:
    return any(part == ".." for part in path_str.split("/"))


def _validate_home_path(value: object) -> Path:
    if type(value) is not str:
        raise ValueError("HOME must be a string")
    if not value or not value.strip() or value != value.strip():
        raise ValueError("HOME must be non-empty without surrounding whitespace")
    if _has_forbidden_chars(value):
        raise ValueError("HOME contains forbidden control or format characters")
    if not value.startswith("/"):
        raise ValueError("HOME must be an absolute path")
    parts = value.split("/")
    if any(part in ("..", "~") for part in parts):
        raise ValueError("HOME must not contain '..' or '~' path components")
    return Path(value)


def _resolve_home(env: Mapping[str, Any] | None = None) -> Path:
    src = os.environ if env is None else env
    if "HOME" not in src:
        try:
            candidate = str(Path.home())
        except (RuntimeError, KeyError, OSError) as exc:
            raise ValueError(f"cannot determine HOME: {exc}") from exc
        return _validate_home_path(candidate)
    return _validate_home_path(src["HOME"])


try:
    HOME: Path | None = _resolve_home()
    DEFAULT_CONFIG_DIR: Path | None = HOME / ".config/djbclark"
    DEFAULT_STATE_DIR: Path | None = HOME / ".local/state/watchdogd"
    DEFAULT_LOG_DIR: Path | None = HOME / "Library/Logs/watchdogd"
except ValueError:
    HOME = None
    DEFAULT_CONFIG_DIR = None
    DEFAULT_STATE_DIR = None
    DEFAULT_LOG_DIR = None


def _validate_path_str(p: object, *, require_abs: bool = True) -> str:
    if type(p) is not str or not p:
        raise ValueError("path must be a non-empty string")
    if _has_forbidden_chars(p):
        raise ValueError("path contains forbidden control or format characters")
    if _has_dotdot_component(p):
        raise ValueError("path must not contain '..' components")
    if require_abs and not p.startswith("/"):
        raise ValueError("path must be absolute")
    return p


def _normalize_cli_dir(p: Path) -> Path:
    raw = os.fspath(p)
    _validate_path_str(raw, require_abs=False)
    if raw.startswith("/"):
        return Path(raw)
    cwd = _validate_path_str(os.getcwd(), require_abs=True)
    return Path(cwd) / raw


def _is_url_tok_delim(ch: str) -> bool:
    o = ord(ch)
    if o <= 0x20 or o == 0x7F:
        return True
    if ch in _URL_TOK_DELIMS:
        return True
    return bool(
        o > 0x7E
        and (ch.isspace() or unicodedata.category(ch) in _DISALLOWED_UNICODE_CATS)
    )


def _cutback_to_url_boundary(text: str, limit: int = MAX_SANITIZE_CHARS) -> str:
    n = len(text)
    if n <= limit:
        return text
    end = limit
    tok_start = end
    while tok_start > 0 and not _is_url_tok_delim(text[tok_start - 1]):
        tok_start -= 1
    fwd_limit = min(n, end + 64)
    fwd_end = end
    while fwd_end < fwd_limit and not _is_url_tok_delim(text[fwd_end]):
        fwd_end += 1
    scheme_idx = text.find("://", tok_start, fwd_end)
    if scheme_idx != -1:
        cut = scheme_idx
        while cut > tok_start and text[cut - 1] in _SCHEME_CHARS:
            cut -= 1
        end = cut
    return text[:end]


def _strip_ansi(text: str) -> str:
    n = len(text)
    if "\x1b" not in text:
        if text.isascii():
            return text
        has_c1 = False
        for ch in text:
            o = ord(ch)
            if 0x80 <= o <= 0x9F:
                has_c1 = True
                break
        if not has_c1:
            return text
    out: list[str] = []
    i = 0
    chunk_start = 0
    while i < n:
        ch = text[i]
        o = ord(ch)
        if o == 0x1B:
            if i > chunk_start:
                out.append(text[chunk_start:i])
            j = i + 1
            if j >= n:
                i = n
                chunk_start = n
                break
            nxt = text[j]
            no = ord(nxt)
            if nxt == "[":
                k = j + 1
                while k < n and 0x30 <= ord(text[k]) <= 0x3F:
                    k += 1
                while k < n and 0x20 <= ord(text[k]) <= 0x2F:
                    k += 1
                if k >= n:
                    i = n
                elif 0x40 <= ord(text[k]) <= 0x7E:
                    i = k + 1
                else:
                    i = k
            elif nxt == "]":
                i = _skip_string_control(text, j + 1, allow_bel=True)
            elif nxt in ("P", "X", "^", "_"):
                i = _skip_string_control(text, j + 1, allow_bel=False)
            elif 0x20 <= no <= 0x2E:
                k = j
                while k < n and 0x20 <= ord(text[k]) <= 0x2F:
                    k += 1
                if k >= n:
                    i = n
                elif 0x30 <= ord(text[k]) <= 0x7E:
                    i = k + 1
                else:
                    i = k
            elif 0x30 <= no <= 0x7E:
                i = j + 1
            else:
                i = j
            chunk_start = i
        elif o == 0x9B:
            if i > chunk_start:
                out.append(text[chunk_start:i])
            k = i + 1
            while k < n and 0x30 <= ord(text[k]) <= 0x3F:
                k += 1
            while k < n and 0x20 <= ord(text[k]) <= 0x2F:
                k += 1
            if k >= n:
                i = n
            elif 0x40 <= ord(text[k]) <= 0x7E:
                i = k + 1
            else:
                i = k
            chunk_start = i
        elif o == 0x9D:
            if i > chunk_start:
                out.append(text[chunk_start:i])
            i = _skip_string_control(text, i + 1, allow_bel=True)
            chunk_start = i
        elif o in (0x90, 0x98, 0x9E, 0x9F):
            if i > chunk_start:
                out.append(text[chunk_start:i])
            i = _skip_string_control(text, i + 1, allow_bel=False)
            chunk_start = i
        else:
            i += 1
    if chunk_start < n:
        out.append(text[chunk_start:n])
    return "".join(out)


def _skip_string_control(text: str, start: int, *, allow_bel: bool) -> int:
    n = len(text)
    best = n
    idx_esc = text.find("\x1b\\", start)
    if idx_esc != -1:
        best = min(best, idx_esc + 2)
    idx_c1 = text.find("\x9c", start)
    if idx_c1 != -1:
        best = min(best, idx_c1 + 1)
    if allow_bel:
        idx_bel = text.find("\x07", start)
        if idx_bel != -1:
            best = min(best, idx_bel + 1)
    return best


def _is_valid_port_str(port_str: str) -> bool:
    if not port_str or len(port_str) > 5:
        return False
    if port_str[0] == "0":
        return False
    for ch in port_str:
        if ch not in _ASCII_DIGITS:
            return False
    port = int(port_str)
    return 1 <= port <= 65535


def _is_valid_host_port(auth: str) -> bool:
    if not auth:
        return False
    if auth.startswith("["):
        close = auth.find("]")
        if close == -1:
            return False
        ip_str = auth[1:close]
        if not ip_str or "%" in ip_str:
            return False
        try:
            ipaddress.IPv6Address(ip_str)
        except ValueError:
            return False
        rest = auth[close + 1 :]
        if not rest:
            return True
        if not rest.startswith(":"):
            return False
        return _is_valid_port_str(rest[1:])
    if ":" in auth:
        host, port_str = auth.split(":", 1)
        if not host or ":" in port_str:
            return False
        if not _is_valid_port_str(port_str):
            return False
    else:
        host = auth
    if not host or len(host) > 255:
        return False
    return _HOSTNAME_RE.match(host) is not None


def _is_secret_query_key(raw_key: str) -> bool:
    key = raw_key
    for _ in range(2):
        unq = urllib.parse.unquote(key)
        if unq == key:
            break
        key = unq
    norm = key.strip().lower().replace("-", "_")
    return norm in _SECRET_QUERY_KEYS


def _find_cached(
    text: str, needle: str, start: int, end: int, cached: int, cached_end: int
) -> int:
    if cached_end == end and (cached == -1 or cached >= start):
        return cached
    return text.find(needle, start, end)


def _scrub_encoded_url_value(val: str, _depth: int = 0) -> str:
    if _depth >= 2 or "%" not in val:
        return val
    low = val.lower()
    has_url = (
        "%3a%2f%2f" in low
        or ":%2f%2f" in low
        or "%3a//" in low
        or "%253a" in low
        or "%252f" in low
    )
    has_frag = "%23" in low and ("=" in low or "%3d" in low)
    if not has_url and not has_frag:
        return val
    decoded = urllib.parse.unquote(val)
    if decoded == val:
        return val
    scrubbed = _scrub_urls(decoded, _enc_depth=_depth + 1)
    if "#" in scrubbed and "=" in scrubbed:
        scrubbed = _scrub_bare_fragments(scrubbed, _enc_depth=_depth + 1)
    if scrubbed == decoded and "%" in decoded and _depth + 1 < 2:
        rescrubbed = _scrub_encoded_url_value(decoded, _depth=_depth + 1)
        if rescrubbed != decoded:
            scrubbed = rescrubbed
    if scrubbed == decoded:
        return val
    return urllib.parse.quote(scrubbed, safe=":/@*.-_~")


def _scrub_kv_string(
    raw: str, *, in_fragment: bool = False, enc_depth: int = 0
) -> tuple[str, bool]:
    n = len(raw)
    if n == 0 or ("=" not in raw and "%" not in raw):
        return raw, False
    out: list[str] = []
    pos = 0
    changed = False
    ended_with_secret_eq = False
    c_amp = -2
    c_sem = -2
    c_h = -2
    cached_end = -1
    while pos < n:
        c_amp = _find_cached(raw, "&", pos, n, c_amp, cached_end)
        c_sem = _find_cached(raw, ";", pos, n, c_sem, cached_end)
        p_end = n
        if c_amp != -1 and c_amp < p_end:
            p_end = c_amp
        if c_sem != -1 and c_sem < p_end:
            p_end = c_sem
        if in_fragment:
            c_h = _find_cached(raw, "#", pos, n, c_h, cached_end)
            if c_h != -1 and c_h < p_end:
                p_end = c_h
        cached_end = n
        seg_start = pos
        eq = raw.find("=", seg_start, p_end)
        if in_fragment:
            qmark = raw.find("?", seg_start, eq if eq != -1 else p_end)
            if qmark != -1:
                out.append(raw[seg_start : qmark + 1])
                seg_start = qmark + 1
                eq = raw.find("=", seg_start, p_end)
        if eq != -1:
            key = raw[seg_start:eq]
            val = raw[eq + 1 : p_end]
            if _is_secret_query_key(key):
                out.append(key)
                out.append("=***")
                if val != "***":
                    changed = True
                if p_end == n and val == "":
                    ended_with_secret_eq = True
            else:
                new_val = _scrub_encoded_url_value(val, _depth=enc_depth)
                out.append(key)
                out.append("=")
                out.append(new_val)
                if new_val != val:
                    changed = True
        else:
            out.append(raw[seg_start:p_end])
        if p_end < n:
            out.append(raw[p_end])
            pos = p_end + 1
        else:
            pos = n
    return ("".join(out) if changed else raw), ended_with_secret_eq


def _scrub_bare_fragments(text: str, *, _enc_depth: int = 0) -> str:
    if "#" not in text or "=" not in text:
        return text
    n = len(text)
    out: list[str] = []
    pos = 0
    while pos < n:
        h = text.find("#", pos)
        if h == -1:
            out.append(text[pos:])
            break
        out.append(text[pos : h + 1])
        end = h + 1
        while end < n and text[end] != "#" and not _is_url_tok_delim(text[end]):
            end += 1
        frag = text[h + 1 : end]
        if "=" in frag:
            scrubbed, _ = _scrub_kv_string(frag, in_fragment=True, enc_depth=_enc_depth)
            out.append(scrubbed)
        else:
            out.append(frag)
        pos = end
    return "".join(out)


def _replace_auth_header(match: re.Match[str]) -> str:
    name, sep, scheme, tok_quote, _tok, _single = match.groups()
    if scheme is not None and scheme.lower() in _KNOWN_AUTH_SCHEMES:
        return f"{name}{sep}{scheme} {tok_quote}***"
    return f"{name}{sep}***"


def _scrub_auth_headers(text: str) -> str:
    if "authorization" not in text.lower():
        return text
    return _AUTH_HEADER_RE.sub(_replace_auth_header, text)


def _scrub_urls(text: str, *, _enc_depth: int = 0) -> str:
    if "://" not in text:
        return text
    n = len(text)
    out: list[str] = []
    pos = 0
    c_tok_end = -1
    c_slash = -2
    c_q = -2
    c_h = -2
    c_semi = -2
    c_at = -2
    c_scheme = -2
    c_cached_end = -1

    while pos < n:
        idx = text.find("://", pos)
        if idx == -1:
            out.append(text[pos:])
            break
        scheme_start = idx
        while scheme_start > pos and text[scheme_start - 1] in _SCHEME_CHARS:
            scheme_start -= 1
        scheme = text[scheme_start:idx].lower()
        auth_start = idx + 3
        out.append(text[pos:auth_start])

        if auth_start >= c_tok_end:
            c_tok_end = auth_start
            while c_tok_end < n and not _is_url_tok_delim(text[c_tok_end]):
                c_tok_end += 1
            c_cached_end = -1

        c_slash = _find_cached(text, "/", auth_start, c_tok_end, c_slash, c_cached_end)
        c_q = _find_cached(text, "?", auth_start, c_tok_end, c_q, c_cached_end)
        c_h = _find_cached(text, "#", auth_start, c_tok_end, c_h, c_cached_end)
        c_semi = _find_cached(text, ";", auth_start, c_tok_end, c_semi, c_cached_end)
        c_at = _find_cached(text, "@", auth_start, c_tok_end, c_at, c_cached_end)
        c_scheme = _find_cached(
            text, "://", auth_start, c_tok_end, c_scheme, c_cached_end
        )
        c_cached_end = c_tok_end

        seg_end = c_tok_end
        if c_scheme != -1:
            next_start = c_scheme
            while next_start > auth_start and text[next_start - 1] in _SCHEME_CHARS:
                next_start -= 1
            if next_start > auth_start or (
                c_scheme + 3 < c_tok_end and text[c_scheme + 3] not in ("/", "@")
            ):
                seg_end = next_start

        first_sep = seg_end
        for cand in (c_slash, c_q, c_h, c_semi):
            if cand != -1 and cand < first_sep:
                first_sep = cand

        auth_path_end = seg_end
        if c_q != -1 and c_q < auth_path_end:
            auth_path_end = c_q
        if c_h != -1 and c_h < auth_path_end:
            auth_path_end = c_h

        if c_at != -1 and c_at < auth_path_end:
            last_non_slash_at = -1
            if scheme != "file":
                search_end = auth_path_end
                while search_end > auth_start:
                    at_idx = text.rfind("@", auth_start, search_end)
                    if at_idx == -1:
                        break
                    if at_idx == auth_start or text[at_idx - 1] != "/":
                        last_non_slash_at = at_idx
                        break
                    search_end = at_idx - 1
            if last_non_slash_at != -1:
                out.append("***")
                out.append(text[last_non_slash_at:auth_path_end])
            elif c_at < first_sep:
                last_at = text.rfind("@", auth_start, first_sep)
                out.append("***")
                out.append(text[last_at:auth_path_end])
            elif scheme != "file" and not _is_valid_host_port(
                text[auth_start:first_sep]
            ):
                last_at = text.rfind("@", auth_start, auth_path_end)
                out.append("***")
                out.append(text[last_at:auth_path_end])
            else:
                out.append(text[auth_start:auth_path_end])
        else:
            out.append(text[auth_start:auth_path_end])

        cur = auth_path_end
        if c_q != -1 and cur <= c_q < seg_end:
            h_bound = c_h if (c_h != -1 and c_h < seg_end) else seg_end
            if c_q < h_bound:
                out.append(text[cur : c_q + 1])
                q_scrubbed, ended_secret = _scrub_kv_string(
                    text[c_q + 1 : h_bound], in_fragment=False, enc_depth=_enc_depth
                )
                out.append(q_scrubbed)
                if (
                    ended_secret
                    and h_bound == seg_end
                    and c_scheme != -1
                    and seg_end < c_tok_end
                ):
                    # Secret value itself began with a nested URL; skip that value.
                    val_end = c_h if (c_h != -1 and c_h < c_tok_end) else c_tok_end
                    n_amp = text.find("&", seg_end, val_end)
                    n_sem = text.find(";", seg_end, val_end)
                    skip_to = val_end
                    if n_amp != -1 and n_amp < skip_to:
                        skip_to = n_amp
                    if n_sem != -1 and n_sem < skip_to:
                        skip_to = n_sem
                    cur = skip_to
                else:
                    cur = h_bound
        if c_h != -1 and cur <= c_h < seg_end:
            out.append(text[cur : c_h + 1])
            f_scrubbed, ended_secret = _scrub_kv_string(
                text[c_h + 1 : seg_end], in_fragment=True, enc_depth=_enc_depth
            )
            out.append(f_scrubbed)
            if ended_secret and c_scheme != -1 and seg_end < c_tok_end:
                n_amp = text.find("&", seg_end, c_tok_end)
                n_sem = text.find(";", seg_end, c_tok_end)
                skip_to = c_tok_end
                if n_amp != -1 and n_amp < skip_to:
                    skip_to = n_amp
                if n_sem != -1 and n_sem < skip_to:
                    skip_to = n_sem
                cur = skip_to
            else:
                cur = seg_end
        if cur < seg_end:
            out.append(text[cur:seg_end])
        pos = max(seg_end, cur)

    return "".join(out)


def _strip_control_chars(text: str, *, multiline: bool) -> str:
    out: list[str] = []
    chunk_start = 0
    for i, ch in enumerate(text):
        o = ord(ch)
        if 0x20 <= o <= 0x7E:
            continue
        if multiline and ch in ("\n", "\t"):
            continue
        cat = unicodedata.category(ch) if o >= 0x7F else "Cc"
        if cat in _DISALLOWED_UNICODE_CATS or (not multiline and ch in ("\r", "\n", "\t")):
            if i > chunk_start:
                out.append(text[chunk_start:i])
            if not multiline and ch in ("\r", "\n", "\t"):
                out.append(" ")
            chunk_start = i + 1
    if chunk_start == 0:
        return text
    if chunk_start < len(text):
        out.append(text[chunk_start:])
    return "".join(out)


def _sanitize_text(text: object, *, limit: int = 600, multiline: bool = False) -> str:
    if type(text) is not str:
        text = str(text)
    capped = _cutback_to_url_boundary(text, MAX_SANITIZE_CHARS)
    cleaned = _strip_ansi(capped)
    if multiline:
        cleaned = cleaned.replace("\r\n", "\n").replace("\r", "\n")
    cleaned = _scrub_urls(cleaned)
    cleaned = _scrub_bare_fragments(cleaned)
    cleaned = _scrub_auth_headers(cleaned)
    cleaned = _strip_control_chars(cleaned, multiline=multiline)
    if limit >= 0 and len(cleaned) > limit:
        return cleaned[:limit]
    return cleaned


def _char_bucket(cp: int) -> int:
    if cp >= 0x80:
        return 0b1111
    if 0x30 <= cp <= 0x39:
        return 0b0001
    if (0x41 <= cp <= 0x5A) or (0x61 <= cp <= 0x7A) or cp == 0x5F:
        return 0b0010
    if cp in (0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x20):
        return 0b0100
    return 0b1000


def _ranges_bucket_mask(ranges: tuple[tuple[int, int], ...]) -> int:
    mask = 0
    for lo, hi in ranges:
        if hi >= 0x80 or hi - lo > 128:
            return 0b1111
        for cp in range(lo, hi + 1):
            mask |= _char_bucket(cp)
            if mask == 0b1111:
                return 0b1111
    return mask


def _literal_charset(
    cp: int, ignorecase: bool
) -> tuple[tuple[tuple[int, int], ...], int] | None:
    if ignorecase:
        if cp >= 0x80:
            return None
        if 0x61 <= cp <= 0x7A:
            return (((cp - 32, cp - 32), (cp, cp)), 0)
        if 0x41 <= cp <= 0x5A:
            return (((cp, cp), (cp + 32, cp + 32)), 0)
    return (((cp, cp),), 0)


def _charset_overlaps(
    a: tuple[tuple[tuple[int, int], ...], int] | None,
    b: tuple[tuple[tuple[int, int], ...], int] | None,
) -> bool:
    if a is None or b is None:
        return True
    ra, ca = a
    rb, cb = b
    if ca & cb:
        return True
    if ra and rb:
        for l1, h1 in ra:
            for l2, h2 in rb:
                if l1 <= h2 and l2 <= h1:
                    return True
    if ca and rb and (ca & _ranges_bucket_mask(rb)):
        return True
    return bool(cb and ra and (cb & _ranges_bucket_mask(ra)))


def _merge_charsets(
    a: tuple[tuple[tuple[int, int], ...], int] | None,
    b: tuple[tuple[tuple[int, int], ...], int] | None,
) -> tuple[tuple[tuple[int, int], ...], int] | None:
    if a is None or b is None:
        return None
    ranges = a[0] + b[0]
    if len(ranges) > 32:
        return None
    return (ranges, a[1] | b[1])


def _atom_charset(
    op_name: str, av: Any, flags: int
) -> tuple[tuple[tuple[int, int], ...], int] | None:
    ignorecase = bool(flags & re.IGNORECASE)
    if op_name == "LITERAL":
        return _literal_charset(av, ignorecase)
    if op_name == "CATEGORY":
        return ((), _REGEX_CAT_MASKS.get(str(av), 0b1111))
    if op_name == "IN":
        if not av or str(av[0][0]) == "NEGATE":
            return None
        ranges: list[tuple[int, int]] = []
        cat_mask = 0
        for iop, iav in av:
            ion = str(iop)
            if ion == "LITERAL":
                lit = _literal_charset(iav, ignorecase)
                if lit is None:
                    return None
                ranges.extend(lit[0])
            elif ion == "RANGE":
                lo, hi = iav
                if ignorecase and (hi >= 0x80 or (lo <= 0x7A and hi >= 0x41)):
                    return None
                ranges.append((lo, hi))
            elif ion == "CATEGORY":
                cat_mask |= _REGEX_CAT_MASKS.get(str(iav), 0b1111)
            else:
                return None
            if len(ranges) > 32:
                return None
        return (tuple(ranges), cat_mask)
    if op_name == "SUBPATTERN":
        return _subpattern_charset(av[3], (flags | av[1]) & ~av[2])
    if op_name == "BRANCH":
        acc: tuple[tuple[tuple[int, int], ...], int] | None = ((), 0)
        for branch in av[1]:
            acc = _merge_charsets(acc, _subpattern_charset(branch, flags))
            if acc is None:
                return None
        return acc
    if op_name in ("MAX_REPEAT", "MIN_REPEAT", "POSSESSIVE_REPEAT"):
        return _subpattern_charset(av[2], flags)
    return None


def _subpattern_charset(
    sub: Any, flags: int
) -> tuple[tuple[tuple[int, int], ...], int] | None:
    acc: tuple[tuple[tuple[int, int], ...], int] | None = ((), 0)
    for op, av in sub:
        op_name = str(op)
        if op_name in ("AT", "ASSERT", "ASSERT_NOT"):
            continue
        acc = _merge_charsets(acc, _atom_charset(op_name, av, flags))
        if acc is None:
            return None
    return acc


def _add_active_charset(
    active: list[tuple[tuple[tuple[int, int], ...], int] | None],
    cs: tuple[tuple[tuple[int, int], ...], int] | None,
) -> list[tuple[tuple[tuple[int, int], ...], int] | None]:
    if cs is None or (active and active[0] is None):
        return [None]
    if cs in active:
        return active
    nxt = active + [cs]
    return [None] if len(nxt) > 16 else nxt


def _check_safe_regex(pattern: str) -> re.Pattern[str]:
    if type(pattern) is not str:
        raise ValueError("regex pattern must be a string")
    if len(pattern) > MAX_REGEX_LEN:
        raise ValueError(f"regex pattern exceeds {MAX_REGEX_LEN} characters")
    if "\x00" in pattern:
        raise ValueError("regex pattern contains NUL")
    try:
        parsed = _sre_parse.parse(pattern)
    except re.error as exc:
        raise ValueError(f"invalid regex: {exc}") from exc

    max_repeat = _sre_parse.MAXREPEAT
    base_flags = int(getattr(getattr(parsed, "state", None), "flags", 0))
    node_count = 0

    def walk(
        sub: Any,
        quant_depth: int,
        flags: int,
        active: list[tuple[tuple[tuple[int, int], ...], int] | None],
    ) -> list[tuple[tuple[tuple[int, int], ...], int] | None]:
        nonlocal node_count
        for op, av in sub:
            node_count += 1
            if node_count > MAX_REGEX_NODES:
                raise ValueError(f"regex exceeds {MAX_REGEX_NODES} AST nodes")
            op_name = str(op)
            if op_name in ("GROUPREF", "GROUPREF_EXISTS"):
                raise ValueError("regex backreferences are not permitted")
            if op_name in ("MAX_REPEAT", "MIN_REPEAT", "POSSESSIVE_REPEAT"):
                lo, hi, inner = av
                is_unbounded = hi == max_repeat
                if not is_unbounded and (hi > MAX_REGEX_REPEAT or lo > MAX_REGEX_REPEAT):
                    raise ValueError(f"regex repeat bound exceeds {MAX_REGEX_REPEAT}")
                repeats = is_unbounded or hi > 1
                if quant_depth >= 1 and repeats:
                    raise ValueError("nested regex quantifiers are not permitted")
                if is_unbounded:
                    inner_cs = _subpattern_charset(inner, flags)
                    if any(_charset_overlaps(prev, inner_cs) for prev in active):
                        raise ValueError(
                            "overlapping unbounded regex quantifiers are not permitted"
                        )
                    walk(inner, quant_depth + 1, flags, [])
                    if lo == 0:
                        active = _add_active_charset(active, inner_cs)
                    else:
                        active = _add_active_charset(
                            [prev for prev in active if _charset_overlaps(prev, inner_cs)],
                            inner_cs,
                        )
                elif hi == 1:
                    inner_active = walk(inner, quant_depth, flags, list(active))
                    if lo == 0:
                        merged = list(active)
                        for cs in inner_active:
                            merged = _add_active_charset(merged, cs)
                        active = merged
                    else:
                        active = inner_active
                else:
                    inner_cs = _subpattern_charset(inner, flags)
                    walk(inner, quant_depth + (1 if repeats else 0), flags, [])
                    if lo > 0:
                        active = [prev for prev in active if _charset_overlaps(prev, inner_cs)]
            elif op_name == "SUBPATTERN":
                sub_flags = (flags | av[1]) & ~av[2]
                active = walk(av[3], quant_depth, sub_flags, active)
            elif op_name == "BRANCH":
                if quant_depth >= 1:
                    raise ValueError("alternation inside repeated group is not permitted")
                merged = []
                for branch in av[1]:
                    b_active = walk(branch, quant_depth, flags, list(active))
                    for cs in b_active:
                        merged = _add_active_charset(merged, cs)
                active = merged
            elif op_name in ("ASSERT", "ASSERT_NOT"):
                walk(av[1], quant_depth, flags, [])
            elif op_name == "AT":
                continue
            else:
                step_cs = _atom_charset(op_name, av, flags)
                active = [prev for prev in active if _charset_overlaps(prev, step_cs)]
        return active

    walk(parsed, 0, base_flags, [])
    try:
        return re.compile(pattern)
    except re.error as exc:
        raise ValueError(f"invalid regex: {exc}") from exc


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"non-standard JSON constant rejected: {token}")


def _reject_dup_json_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for k, v in pairs:
        if _SURROGATE_RE.search(k) is not None:
            raise ValueError("JSON object key contains lone surrogate")
        if k in obj:
            raise ValueError("JSON object contains duplicate key")
        obj[k] = v
    return obj


def _validate_json_values(root: Any) -> None:
    stack: list[Any] = [root]
    while stack:
        cur = stack.pop()
        t = type(cur)
        if t is float:
            if not math.isfinite(cur):
                raise ValueError("JSON contains non-finite float")
        elif t is str:
            if _SURROGATE_RE.search(cur) is not None:
                raise ValueError("JSON string contains lone surrogate")
        elif t is dict:
            for k, v in cur.items():
                if type(k) is str and _SURROGATE_RE.search(k) is not None:
                    raise ValueError("JSON object key contains lone surrogate")
                stack.append(v)
        elif t is list:
            stack.extend(cur)


def _check_number_digits(raw: str, start: int, *, allow_hex: bool) -> int:
    n = len(raw)
    i = start
    if i < n and raw[i] in ("+", "-"):
        i += 1
    if allow_hex and i + 1 < n and raw[i] == "0" and raw[i + 1] in ("x", "X"):
        i += 2
        digits = 0
        while i < n and (raw[i] in _ASCII_HEX or raw[i] == "_"):
            if raw[i] in _ASCII_HEX:
                digits += 1
                if digits > MAX_INT_DIGITS:
                    raise ValueError(f"integer exceeds {MAX_INT_DIGITS} digits")
            i += 1
        return i
    if allow_hex and i + 1 < n and raw[i] == "0" and raw[i + 1] in ("o", "O", "b", "B"):
        i += 2
        digits = 0
        while i < n and (raw[i] in _ASCII_DIGITS or raw[i] == "_"):
            if raw[i] in _ASCII_DIGITS:
                digits += 1
                if digits > MAX_INT_DIGITS:
                    raise ValueError(f"integer exceeds {MAX_INT_DIGITS} digits")
            i += 1
        return i
    digits = 0
    while i < n and (raw[i] in _ASCII_DIGITS or (allow_hex and raw[i] == "_")):
        if raw[i] in _ASCII_DIGITS:
            digits += 1
            if digits > MAX_INT_DIGITS:
                raise ValueError(f"number exceeds {MAX_INT_DIGITS} digits")
        i += 1
    if i < n and raw[i] == ".":
        i += 1
        fdigits = 0
        while i < n and (raw[i] in _ASCII_DIGITS or (allow_hex and raw[i] == "_")):
            if raw[i] in _ASCII_DIGITS:
                fdigits += 1
                if fdigits > MAX_INT_DIGITS:
                    raise ValueError(f"number fraction exceeds {MAX_INT_DIGITS} digits")
            i += 1
    if i < n and raw[i] in ("e", "E"):
        i += 1
        if i < n and raw[i] in ("+", "-"):
            i += 1
        edigits = 0
        while i < n and (raw[i] in _ASCII_DIGITS or (allow_hex and raw[i] == "_")):
            if raw[i] in _ASCII_DIGITS:
                edigits += 1
                if edigits > 10:
                    raise ValueError("number exponent too large")
            i += 1
    return i


def _check_json_bounds(
    raw: str,
    *,
    max_bytes: int = MAX_JSON_BYTES,
    max_depth: int = MAX_NEST_DEPTH,
    max_nodes: int = MAX_NODES,
) -> None:
    if type(raw) is not str:
        raise ValueError("JSON input must be a string")
    if len(raw) > max_bytes or len(raw.encode("utf-8")) > max_bytes:
        raise ValueError(f"JSON input exceeds {max_bytes} bytes")
    if "\x00" in raw:
        raise ValueError("JSON input contains NUL")
    n = len(raw)
    i = 0
    depth = 0
    nodes = 0
    while i < n:
        ch = raw[i]
        if ch == '"':
            nodes += 1
            if nodes > max_nodes:
                raise ValueError(f"JSON exceeds {max_nodes} nodes")
            i += 1
            while i < n:
                sc = raw[i]
                if sc == "\\":
                    i += 2
                    continue
                if sc == '"':
                    i += 1
                    break
                i += 1
            continue
        if ch in ("[", "{"):
            depth += 1
            nodes += 1
            if depth > max_depth:
                raise ValueError(f"JSON nesting exceeds {max_depth}")
            if nodes > max_nodes:
                raise ValueError(f"JSON exceeds {max_nodes} nodes")
            i += 1
        elif ch in ("]", "}"):
            depth -= 1
            if depth < 0:
                raise ValueError("JSON has unmatched closing delimiter")
            i += 1
        elif ch == ",":
            nodes += 1
            if nodes > max_nodes:
                raise ValueError(f"JSON exceeds {max_nodes} nodes")
            i += 1
        elif ch in _ASCII_DIGITS or ch == "-":
            nodes += 1
            if nodes > max_nodes:
                raise ValueError(f"JSON exceeds {max_nodes} nodes")
            i = _check_number_digits(raw, i, allow_hex=False)
        else:
            i += 1


def _check_toml_bounds(
    raw: str,
    *,
    max_bytes: int = MAX_CONFIG_BYTES,
    max_depth: int = MAX_NEST_DEPTH,
    max_nodes: int = MAX_NODES,
) -> None:
    if type(raw) is not str:
        raise ValueError("TOML input must be a string")
    if len(raw) > max_bytes or len(raw.encode("utf-8")) > max_bytes:
        raise ValueError(f"TOML input exceeds {max_bytes} bytes")
    if "\x00" in raw:
        raise ValueError("TOML input contains NUL")
    n = len(raw)
    i = 0
    depth = 0
    nodes = 0
    while i < n:
        ch = raw[i]
        if ch == "#":
            nl = raw.find("\n", i)
            i = n if nl == -1 else nl + 1
            continue
        if ch == '"':
            nodes += 1
            if nodes > max_nodes:
                raise ValueError(f"TOML exceeds {max_nodes} nodes")
            if raw.startswith('"""', i):
                i += 3
                while i < n:
                    if raw[i] == "\\":
                        i += 2
                        continue
                    if raw.startswith('"""', i):
                        i += 3
                        break
                    i += 1
            else:
                i += 1
                while i < n:
                    sc = raw[i]
                    if sc == "\\":
                        i += 2
                        continue
                    if sc == '"':
                        i += 1
                        break
                    i += 1
            continue
        if ch == "'":
            nodes += 1
            if nodes > max_nodes:
                raise ValueError(f"TOML exceeds {max_nodes} nodes")
            if raw.startswith("'''", i):
                end_q = raw.find("'''", i + 3)
                i = n if end_q == -1 else end_q + 3
            else:
                end_q = raw.find("'", i + 1)
                i = n if end_q == -1 else end_q + 1
            continue
        if ch in ("[", "{"):
            depth += 1
            nodes += 1
            if depth > max_depth:
                raise ValueError(f"TOML nesting exceeds {max_depth}")
            if nodes > max_nodes:
                raise ValueError(f"TOML exceeds {max_nodes} nodes")
            i += 1
        elif ch in ("]", "}"):
            depth -= 1
            if depth < 0:
                raise ValueError("TOML has unmatched closing delimiter")
            i += 1
        elif ch in (",", "="):
            nodes += 1
            if nodes > max_nodes:
                raise ValueError(f"TOML exceeds {max_nodes} nodes")
            i += 1
        elif ch in _ASCII_DIGITS or (ch in ("+", "-") and i + 1 < n and raw[i + 1] in _ASCII_DIGITS):
            i = _check_number_digits(raw, i, allow_hex=True)
        else:
            i += 1


def _loads_json_bounded(raw: str, *, max_bytes: int = MAX_JSON_BYTES) -> Any:
    _check_json_bounds(raw, max_bytes=max_bytes)
    data = json.loads(
        raw,
        parse_constant=_reject_json_constant,
        object_pairs_hook=_reject_dup_json_pairs,
    )
    _validate_json_values(data)
    return data


def _loads_toml_bounded(raw: str, *, max_bytes: int = MAX_CONFIG_BYTES) -> dict[str, Any]:
    if tomllib is None:
        raise RuntimeError(
            f"watchdogd needs Python 3.11+ for tomllib; this is {sys.version.split()[0]} "
            f"({sys.executable}). launchd must resolve Homebrew python3 first on PATH."
        )
    _check_toml_bounds(raw, max_bytes=max_bytes)
    data = tomllib.loads(raw)
    if type(data) is not dict:
        raise ValueError("TOML document must be a table")
    return data


def _safe_close_fd(fd: int | None) -> None:
    if fd is None:
        return
    try:
        os.close(fd)
    except OSError:
        pass


def _fsync_dir_best_effort(fd: int) -> None:
    try:
        os.fsync(fd)
    except OSError as exc:
        if exc.errno not in (
            errno.EINVAL,
            errno.EROFS,
            errno.ENOTSUP,
            getattr(errno, "EOPNOTSUPP", errno.ENOTSUP),
        ):
            raise


def _check_root_dir_stat(st: os.stat_result, label: str) -> None:
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != 0:
        raise PermissionError(f"{label} is not a root-owned directory")
    if (st.st_mode & 0o022) and not (st.st_mode & stat.S_ISVTX):
        raise PermissionError(f"{label} is writable without sticky bit")


def _open_macos_private_target(cur_fd: int, part: str) -> int:
    lst = os.lstat(part, dir_fd=cur_fd)
    if stat.S_ISLNK(lst.st_mode):
        if lst.st_uid != 0:
            raise PermissionError(f"refusing non-root symlink /{part}")
        target = os.readlink(part, dir_fd=cur_fd)
        if target not in (f"private/{part}", f"/private/{part}"):
            raise PermissionError(f"refusing unexpected symlink /{part} -> {target}")
        private_fd: int | None = None
        next_fd: int | None = None
        try:
            private_fd = os.open(
                "private",
                os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                dir_fd=cur_fd,
            )
            pst = os.fstat(private_fd)
            _check_root_dir_stat(pst, "/private")
            next_fd = os.open(
                part,
                os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                dir_fd=private_fd,
            )
            nst = os.fstat(next_fd)
            _check_root_dir_stat(nst, f"/private/{part}")
            ret = next_fd
            next_fd = None
            return ret
        finally:
            _safe_close_fd(next_fd)
            _safe_close_fd(private_fd)
    fd = os.open(
        part,
        os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
        dir_fd=cur_fd,
    )
    try:
        st = os.fstat(fd)
        if not stat.S_ISDIR(st.st_mode):
            raise NotADirectoryError(f"/{part} is not a directory")
        return fd
    except BaseException:
        _safe_close_fd(fd)
        raise


def _validate_and_open_dir(
    path: Path | str, *, create: bool = False, mode: int = 0o700
) -> int:
    raw = _validate_path_str(os.fspath(path), require_abs=True)
    parts = [p for p in raw.split("/") if p and p != "."]
    cur_fd: int | None = None
    try:
        cur_fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        for idx, part in enumerate(parts):
            if part == "..":
                raise ValueError("path must not contain '..' components")
            if sys.platform == "darwin" and idx == 0 and part in ("var", "tmp", "etc"):
                next_fd = _open_macos_private_target(cur_fd, part)
            else:
                flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
                try:
                    next_fd = os.open(part, flags, dir_fd=cur_fd)
                except FileNotFoundError:
                    if not create:
                        raise
                    created = False
                    try:
                        os.mkdir(part, mode, dir_fd=cur_fd)
                        created = True
                    except FileExistsError:
                        pass
                    if created:
                        _fsync_dir_best_effort(cur_fd)
                    next_fd = os.open(part, flags, dir_fd=cur_fd)
                try:
                    st = os.fstat(next_fd)
                    if not stat.S_ISDIR(st.st_mode):
                        raise NotADirectoryError(f"{part} is not a directory")
                    if sys.platform == "darwin" and idx == 0 and part == "private":
                        _check_root_dir_stat(st, "/private")
                    if (
                        sys.platform == "darwin"
                        and idx == 1
                        and parts[0] == "private"
                        and part in ("var", "tmp", "etc")
                    ):
                        _check_root_dir_stat(st, f"/private/{part}")
                except BaseException:
                    _safe_close_fd(next_fd)
                    raise
            old_fd = cur_fd
            cur_fd = next_fd
            _safe_close_fd(old_fd)
        ret = cur_fd
        cur_fd = None
        return ret
    finally:
        _safe_close_fd(cur_fd)


def _read_regular_fd(
    dir_fd: int, name: str, max_bytes: int, *, require_single_link: bool = False
) -> bytes:
    if not name or "/" in name or name in (".", "..") or _has_forbidden_chars(name):
        raise ValueError("invalid filename")
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | getattr(os, "O_NONBLOCK", 0)
    fd: int | None = None
    try:
        fd = os.open(name, flags, dir_fd=dir_fd)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(errno.EINVAL, f"{name} is not a regular file")
        if require_single_link and st.st_nlink != 1:
            raise OSError(errno.EINVAL, f"{name} has multiple hard links")
        if st.st_size > max_bytes:
            raise ValueError(f"{name} exceeds {max_bytes} bytes")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, min(65_536, max_bytes + 1 - total))
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError(f"{name} exceeds {max_bytes} bytes")
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        _safe_close_fd(fd)


def _read_regular_file_bounded(
    path: Path | str, max_bytes: int, *, require_single_link: bool = False
) -> bytes:
    raw = _validate_path_str(os.fspath(path), require_abs=True)
    parent, name = os.path.split(raw)
    if not name:
        raise ValueError("path has no filename component")
    dir_fd: int | None = None
    try:
        dir_fd = _validate_and_open_dir(parent or "/", create=False)
        return _read_regular_fd(
            dir_fd, name, max_bytes, require_single_link=require_single_link
        )
    finally:
        _safe_close_fd(dir_fd)


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    written = 0
    total = len(view)
    while written < total:
        n = os.write(fd, view[written:])
        if n <= 0:
            raise OSError("short write returned 0 bytes")
        written += n


def _atomic_write_bytes(
    path: Path | str,
    data: bytes,
    *,
    dir_mode: int = 0o700,
    file_mode: int = 0o600,
) -> None:
    raw = _validate_path_str(os.fspath(path), require_abs=True)
    parent, name = os.path.split(raw)
    if not name or name in (".", ".."):
        raise ValueError("invalid target filename")
    dir_fd: int | None = None
    fd: int | None = None
    tmp_name: str | None = None
    try:
        dir_fd = _validate_and_open_dir(parent or "/", create=True, mode=dir_mode)
        tmp_name = f".{name}.{os.getpid()}.{secrets.token_hex(8)}.tmp"
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
        fd = os.open(tmp_name, flags, file_mode, dir_fd=dir_fd)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
            raise OSError(errno.EINVAL, "temp file is not an unlinked regular file")
        os.fchmod(fd, file_mode)
        _write_all(fd, data)
        os.fsync(fd)
        close_fd = fd
        fd = None
        os.close(close_fd)
        os.replace(tmp_name, name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        tmp_name = None
        os.fsync(dir_fd)
    finally:
        _safe_close_fd(fd)
        if tmp_name is not None and dir_fd is not None:
            try:
                os.unlink(tmp_name, dir_fd=dir_fd)
            except OSError:
                pass
        _safe_close_fd(dir_fd)


def _append_log_line_dirfd(
    log_dir: Path | str,
    filename: str,
    line: str,
    *,
    dir_mode: int = 0o700,
    file_mode: int = 0o600,
) -> None:
    if not filename or "/" in filename or filename in (".", "..") or _has_forbidden_chars(filename):
        raise ValueError("invalid log filename")
    dir_fd: int | None = None
    fd: int | None = None
    try:
        dir_fd = _validate_and_open_dir(log_dir, create=True, mode=dir_mode)
        flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC
        fd = os.open(filename, flags, file_mode, dir_fd=dir_fd)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
            raise OSError(errno.EINVAL, f"{filename} is not a single-link regular file")
        os.fchmod(fd, file_mode)
        _write_all(fd, line.encode("utf-8", "replace"))
        os.fsync(fd)
    finally:
        _safe_close_fd(fd)
        _safe_close_fd(dir_fd)


def _unlink_dirfd(path: Path | str) -> None:
    raw = _validate_path_str(os.fspath(path), require_abs=True)
    parent, name = os.path.split(raw)
    if not name or name in (".", ".."):
        raise ValueError("invalid filename")
    dir_fd: int | None = None
    try:
        dir_fd = _validate_and_open_dir(parent or "/", create=False)
        lst = os.lstat(name, dir_fd=dir_fd)
        if stat.S_ISDIR(lst.st_mode):
            raise OSError(errno.EISDIR, f"refusing to unlink directory {name}")
        os.unlink(name, dir_fd=dir_fd)
    except FileNotFoundError:
        return
    finally:
        _safe_close_fd(dir_fd)


def _acquire_lock(state_dir: Path | str) -> int | None:
    dir_fd: int | None = None
    fd: int | None = None
    try:
        dir_fd = _validate_and_open_dir(state_dir, create=True, mode=0o700)
        flags = os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC
        fd = os.open("lock", flags, 0o600, dir_fd=dir_fd)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
            raise OSError(errno.EINVAL, "lock file is not a single-link regular file")
        if st.st_uid != os.getuid():
            raise PermissionError("lock file is not owned by current user")
        os.fchmod(fd, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return None
        ret = fd
        fd = None
        return ret
    finally:
        _safe_close_fd(fd)
        _safe_close_fd(dir_fd)


# --------------------------------------------------------------------------
# Configuration


def expand(p: str) -> str:
    if type(p) is not str:
        return p
    if _has_forbidden_chars(p):
        raise ValueError("path contains forbidden control or format characters")
    if p == "~":
        return str(_resolve_home())
    if p.startswith("~/"):
        return str(_resolve_home() / p[2:])
    if p.startswith("~"):
        return os.path.expanduser(p)
    return p


def _req_bool(val: Any, where: str) -> bool:
    if type(val) is not bool:
        raise ValueError(f"{where}: expected bool")
    return val


def _req_int(val: Any, where: str, lo: int, hi: int) -> int:
    if type(val) is not int:
        raise ValueError(f"{where}: expected int")
    if val < lo or val > hi:
        raise ValueError(f"{where}: must be in {lo}..{hi}")
    return val


def _req_num(
    val: Any, where: str, lo: float, hi: float, *, strict_lo: bool = False
) -> float:
    if type(val) not in (int, float):
        raise ValueError(f"{where}: expected finite number")
    try:
        num = float(val)
    except (OverflowError, ValueError, TypeError) as exc:
        raise ValueError(f"{where}: invalid number") from exc
    if not math.isfinite(num):
        raise ValueError(f"{where}: must be finite")
    if (num <= lo if strict_lo else num < lo) or num > hi:
        op = ">" if strict_lo else ">="
        raise ValueError(f"{where}: must be {op} {lo:g} and <= {hi:g}")
    return num


def _req_str(
    val: Any,
    where: str,
    *,
    max_len: int = 4096,
    allow_empty: bool = True,
    allow_newlines: bool = False,
) -> str:
    if type(val) is not str:
        raise ValueError(f"{where}: expected string")
    if not allow_empty and not val:
        raise ValueError(f"{where}: must not be empty")
    if len(val) > max_len:
        raise ValueError(f"{where}: exceeds {max_len} chars")
    if _has_forbidden_chars(val, allow_newlines=allow_newlines):
        raise ValueError(f"{where}: contains forbidden control or format characters")
    return val


def _req_str_list(
    val: Any,
    where: str,
    *,
    max_items: int = 128,
    max_item_len: int = 4096,
    allow_empty_item: bool = False,
) -> list[str]:
    if type(val) is not list:
        raise ValueError(f"{where}: expected list")
    if len(val) > max_items:
        raise ValueError(f"{where}: exceeds {max_items} items")
    return [
        _req_str(
            item,
            f"{where}[{idx}]",
            max_len=max_item_len,
            allow_empty=allow_empty_item,
        )
        for idx, item in enumerate(val)
    ]


def _req_int_list(
    val: Any, where: str, lo: int, hi: int, *, max_items: int = 64
) -> list[int]:
    if type(val) is not list:
        raise ValueError(f"{where}: expected list")
    if len(val) > max_items:
        raise ValueError(f"{where}: exceeds {max_items} items")
    return [_req_int(item, f"{where}[{idx}]", lo, hi) for idx, item in enumerate(val)]


def _req_str_dict(
    val: Any,
    where: str,
    *,
    max_items: int = 64,
    max_key_len: int = 256,
    max_val_len: int = 4096,
    allow_newlines: bool = False,
) -> dict[str, str]:
    if type(val) is not dict:
        raise ValueError(f"{where}: expected table")
    if len(val) > max_items:
        raise ValueError(f"{where}: exceeds {max_items} entries")
    out: dict[str, str] = {}
    for k, v in val.items():
        ks = _req_str(k, f"{where} key", max_len=max_key_len, allow_empty=False)
        vs = _req_str(
            v,
            f"{where}.{ks}",
            max_len=max_val_len,
            allow_empty=True,
            allow_newlines=allow_newlines,
        )
        out[ks] = vs
    return out


def _parse_http_url(url: str, where: str) -> tuple[str, str, int, str]:
    _req_str(url, where, max_len=4096, allow_empty=False)
    if any(ch.isspace() for ch in url):
        raise ValueError(f"{where}: URL must not contain whitespace")
    parsed = urllib.parse.urlsplit(url)
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        raise ValueError(f"{where}: URL scheme must be http or https")
    netloc = parsed.netloc
    if not netloc:
        raise ValueError(f"{where}: URL missing host")
    if "@" in netloc:
        raise ValueError(f"{where}: URL must not embed credentials")
    # Validate host and optional port strictly (no leading zeros / dotted ports).
    hostport = netloc
    if not _is_valid_host_port(hostport):
        raise ValueError(f"{where}: invalid URL host or port")
    host = parsed.hostname
    if not host:
        raise ValueError(f"{where}: URL missing host")
    if hostport.startswith("["):
        rest = hostport[hostport.find("]") + 1 :]
        port = int(rest[1:]) if rest.startswith(":") else (443 if scheme == "https" else 80)
    elif ":" in hostport:
        port = int(hostport.split(":", 1)[1])
    else:
        port = 443 if scheme == "https" else 80
    target = parsed.path or "/"
    if parsed.query:
        target = f"{target}?{parsed.query}"
    return scheme, host, port, target


def _default_alert_command() -> list[str]:
    return [str(_resolve_home() / ".local/bin/hermes-ping")]


@dataclass
class GlobalCfg:
    load_per_cpu: float = 3.0
    load_window_min: int = 1  # 1, 5 or 15 (os.getloadavg index)
    swap_percent: float = 70.0  # 0 disables the swap test
    memory_pressure_level: int = 0  # kern.memorystatus_vm_pressure_level >= N; 0 = off
    alert_command: list[str] = field(default_factory=_default_alert_command)
    alert_prefix: str = "watchdogd: "
    alert_timeout_s: float = 20.0
    log_max_bytes: int = 2_000_000
    log_backups: int = 3


@dataclass
class ProbeCfg:
    kind: str = "none"  # http | tcp | unix | command | none
    url: str = ""
    method: str = "GET"
    headers: dict[str, str] = field(default_factory=dict)
    body: str | None = None
    bearer_from_plist_env: str = ""  # read from [launchd].plist EnvironmentVariables
    ok_status: list[str] = field(default_factory=lambda: ["200-299"])
    expect_body: str = ""
    host: str = "127.0.0.1"
    port: int = 0
    path: str = ""  # unix socket; {launchd_pid} is substituted
    expect: str = ""  # unix: bytes the peer must send first
    command: list[str] = field(default_factory=list)
    skip_exit_codes: list[int] = field(default_factory=lambda: [75])
    timeout_s: float = 30.0


@dataclass
class ServiceCfg:
    name: str
    enabled: bool = True
    interval_s: float = 60.0
    label: str = ""
    plist: str = ""
    port: int = 0
    probe: ProbeCfg = field(default_factory=ProbeCfg)
    slow_before_action: int = 3
    down_before_action: int = 2
    grace_s: float = 300.0
    action: str = "kickstart"  # kickstart | command | alert
    action_command: list[str] = field(default_factory=list)
    action_timeout_s: float = 120.0
    min_action_interval_s: float = 0.0
    max_restarts: int = 3
    healthy_reset_s: float = 21600.0
    renotify_s: float = 21600.0
    # Act even while the machine is stressed (load/swap/pressure over the
    # global thresholds). For heals that post-boot load would otherwise defer
    # for several passes (neofinder-batch: Spotlight indexing IS the load).
    ignore_stress: bool = False
    stall_log: str = ""
    stall_pattern: str = ""
    stall_min_count: int = 1
    stray_match: str = ""
    stray_term_wait_s: float = 10.0
    request_file: str = ""
    request_max_age_s: float = 3600.0
    request_cooldown_s: float = 600.0
    request_cooldown_file: str = ""
    request_command: list[str] = field(default_factory=list)
    request_env: dict[str, str] = field(default_factory=dict)
    request_unset_env: list[str] = field(default_factory=list)
    notify: dict[str, str] = field(default_factory=dict)


def _fill(dc_type, data: dict, where: str):
    if type(data) is not dict:
        raise ValueError(f"{where}: expected table")
    names = {f.name for f in dataclasses.fields(dc_type)}
    unknown = set(data) - names
    if unknown:
        raise ValueError(f"{where}: unknown key(s) {sorted(unknown)}")
    return dc_type(**data)


def parse_global(data: dict, where: str = "watchdogd.toml") -> GlobalCfg:
    g = _fill(GlobalCfg, data, where)
    g.load_per_cpu = _req_num(g.load_per_cpu, f"{where}: load_per_cpu", 0.0, 10_000.0)
    g.load_window_min = _req_int(g.load_window_min, f"{where}: load_window_min", 1, 15)
    if g.load_window_min not in (1, 5, 15):
        raise ValueError(f"{where}: load_window_min must be 1, 5 or 15")
    g.swap_percent = _req_num(g.swap_percent, f"{where}: swap_percent", 0.0, 100.0)
    g.memory_pressure_level = _req_int(
        g.memory_pressure_level, f"{where}: memory_pressure_level", 0, 10
    )
    g.alert_command = _req_str_list(
        g.alert_command, f"{where}: alert_command", max_items=64
    )
    if not g.alert_command:
        raise ValueError(f"{where}: alert_command must not be empty")
    g.alert_prefix = _req_str(g.alert_prefix, f"{where}: alert_prefix", max_len=128)
    g.alert_timeout_s = _req_num(
        g.alert_timeout_s,
        f"{where}: alert_timeout_s",
        0.0,
        MAX_TIMEOUT_S,
        strict_lo=True,
    )
    g.log_max_bytes = _req_int(
        g.log_max_bytes, f"{where}: log_max_bytes", 1024, 100_000_000
    )
    g.log_backups = _req_int(g.log_backups, f"{where}: log_backups", 0, 50)
    return g


def _validate_probe(p: ProbeCfg, svc_port: int, where: str) -> None:
    p.kind = _req_str(p.kind, f"{where}.kind", max_len=32, allow_empty=False)
    if p.kind not in ("http", "tcp", "unix", "command", "none"):
        raise ValueError(f"{where}.kind must be http, tcp, unix, command or none")
    p.timeout_s = _req_num(
        p.timeout_s, f"{where}.timeout_s", 0.0, MAX_TIMEOUT_S, strict_lo=True
    )
    p.url = _req_str(p.url, f"{where}.url", max_len=4096)
    p.method = _req_str(p.method, f"{where}.method", max_len=16, allow_empty=False)
    if _HTTP_METHOD_RE.match(p.method) is None:
        raise ValueError(f"{where}.method must be uppercase ASCII letters")
    p.headers = _req_str_dict(p.headers, f"{where}.headers", max_items=64)
    if p.body is not None:
        p.body = _req_str(
            p.body, f"{where}.body", max_len=MAX_PROBE_BODY_BYTES, allow_newlines=True
        )
    p.bearer_from_plist_env = _req_str(
        p.bearer_from_plist_env, f"{where}.bearer_from_plist_env", max_len=256
    )
    p.ok_status = _req_str_list(
        p.ok_status, f"{where}.ok_status", max_items=64, max_item_len=16
    )
    for spec in p.ok_status:
        m = _STATUS_SPEC_RE.match(spec)
        if m is None:
            raise ValueError(f"{where}.ok_status: invalid status spec {spec!r}")
        lo = int(m.group(1))
        hi = int(m.group(2)) if m.group(2) is not None else lo
        if lo < 100 or hi > 599 or lo > hi:
            raise ValueError(f"{where}.ok_status: range out of 100..599: {spec!r}")
    p.expect_body = _req_str(
        p.expect_body, f"{where}.expect_body", max_len=4096, allow_newlines=True
    )
    p.host = _req_str(p.host, f"{where}.host", max_len=255, allow_empty=False)
    p.port = _req_int(p.port, f"{where}.port", 0, 65535)
    p.path = _req_str(p.path, f"{where}.path", max_len=4096)
    p.expect = _req_str(
        p.expect, f"{where}.expect", max_len=MAX_PROBE_EXPECT_BYTES, allow_newlines=True
    )
    p.command = _req_str_list(p.command, f"{where}.command", max_items=128)
    p.skip_exit_codes = _req_int_list(p.skip_exit_codes, f"{where}.skip_exit_codes", 0, 255)
    if p.kind == "http":
        _parse_http_url(p.url, f"{where}.url")
    elif p.kind == "tcp":
        eff_port = p.port or svc_port
        if eff_port < 1 or eff_port > 65535:
            raise ValueError(f"{where}.port: tcp probe requires port 1..65535")
    elif p.kind == "unix":
        if not p.path:
            raise ValueError(f"{where}.path: unix probe requires path")
    elif p.kind == "command" and not p.command:
        raise ValueError(f"{where}.command: command probe requires command")


def _pop_table(d: dict, key: str, where: str) -> dict:
    if key not in d:
        return {}
    val = d.pop(key)
    if type(val) is not dict:
        raise ValueError(f"{where}: [{key}] must be a table")
    return dict(val)


def parse_service(data: dict, name: str) -> ServiceCfg:
    """Flatten one watchdogd.d/<name>.toml into a ServiceCfg."""
    if type(data) is not dict:
        raise ValueError(f"{name}: service config must be a table")
    d = dict(data)
    flat: dict[str, Any] = {"name": d.pop("name", name)}
    for key in ("enabled", "interval_s"):
        if key in d:
            flat[key] = d.pop(key)
    launchd = _pop_table(d, "launchd", name)
    for k in ("label", "plist", "port"):
        if k in launchd:
            flat[k] = launchd.pop(k)
    if launchd:
        raise ValueError(f"{name}: unknown [launchd] key(s) {sorted(launchd)}")
    if "probe" in d:
        probe_tbl = _pop_table(d, "probe", name)
        flat["probe"] = _fill(ProbeCfg, probe_tbl, f"{name} [probe]")
    policy = _pop_table(d, "policy", name)
    rename = {"command": "action_command", "timeout_s": "action_timeout_s"}
    for k, v in policy.items():
        flat[rename.get(k, k)] = v
    for section, prefix in (
        ("stall", "stall_"),
        ("strays", "stray_"),
        ("restart_request", "request_"),
    ):
        for k, v in _pop_table(d, section, name).items():
            flat[prefix + k] = v
    if "notify" in d:
        flat["notify"] = _pop_table(d, "notify", name)
    if d:
        raise ValueError(f"{name}: unknown section(s) {sorted(d)}")
    cfg = _fill(ServiceCfg, flat, name)
    cfg.name = _req_str(cfg.name, f"{name}: name", max_len=128, allow_empty=False)
    if _SERVICE_NAME_RE.match(cfg.name) is None or ".." in cfg.name:
        raise ValueError(f"{name}: invalid service name {cfg.name!r}")
    cfg.enabled = _req_bool(cfg.enabled, f"{cfg.name}: enabled")
    cfg.interval_s = _req_num(
        cfg.interval_s, f"{cfg.name}: interval_s", 0.0, 86_400.0 * 7, strict_lo=True
    )
    cfg.label = _req_str(cfg.label, f"{cfg.name}: launchd.label", max_len=256)
    if cfg.label and _LABEL_RE.match(cfg.label) is None:
        raise ValueError(f"{cfg.name}: invalid launchd.label {cfg.label!r}")
    cfg.plist = _req_str(cfg.plist, f"{cfg.name}: launchd.plist", max_len=4096)
    cfg.port = _req_int(cfg.port, f"{cfg.name}: launchd.port", 0, 65535)
    _validate_probe(cfg.probe, cfg.port, f"{cfg.name} [probe]")
    cfg.slow_before_action = _req_int(
        cfg.slow_before_action, f"{cfg.name}: slow_before_action", 1, 10_000
    )
    cfg.down_before_action = _req_int(
        cfg.down_before_action, f"{cfg.name}: down_before_action", 1, 10_000
    )
    cfg.grace_s = _req_num(cfg.grace_s, f"{cfg.name}: grace_s", 0.0, 86_400.0 * 7)
    cfg.action = _req_str(cfg.action, f"{cfg.name}: policy.action", max_len=32)
    if cfg.action not in ("kickstart", "command", "alert"):
        raise ValueError(f"{cfg.name}: policy.action must be kickstart, command or alert")
    cfg.action_command = _req_str_list(
        cfg.action_command, f"{cfg.name}: policy.command", max_items=128
    )
    cfg.action_timeout_s = _req_num(
        cfg.action_timeout_s,
        f"{cfg.name}: policy.timeout_s",
        0.0,
        MAX_TIMEOUT_S,
        strict_lo=True,
    )
    cfg.min_action_interval_s = _req_num(
        cfg.min_action_interval_s,
        f"{cfg.name}: policy.min_action_interval_s",
        0.0,
        86_400.0 * 7,
    )
    cfg.max_restarts = _req_int(cfg.max_restarts, f"{cfg.name}: max_restarts", 0, 1000)
    cfg.healthy_reset_s = _req_num(
        cfg.healthy_reset_s, f"{cfg.name}: healthy_reset_s", 0.0, 86_400.0 * 30
    )
    cfg.renotify_s = _req_num(
        cfg.renotify_s, f"{cfg.name}: renotify_s", 0.0, 86_400.0 * 30
    )
    cfg.ignore_stress = _req_bool(cfg.ignore_stress, f"{cfg.name}: ignore_stress")
    cfg.stall_log = _req_str(cfg.stall_log, f"{cfg.name}: stall.log", max_len=4096)
    cfg.stall_pattern = _req_str(
        cfg.stall_pattern, f"{cfg.name}: stall.pattern", max_len=MAX_REGEX_LEN
    )
    cfg.stall_min_count = _req_int(
        cfg.stall_min_count, f"{cfg.name}: stall.min_count", 1, 1_000_000
    )
    cfg.stray_match = _req_str(
        cfg.stray_match, f"{cfg.name}: strays.match", max_len=MAX_REGEX_LEN
    )
    cfg.stray_term_wait_s = _req_num(
        cfg.stray_term_wait_s, f"{cfg.name}: strays.term_wait_s", 0.0, 300.0
    )
    cfg.request_file = _req_str(
        cfg.request_file, f"{cfg.name}: restart_request.file", max_len=4096
    )
    cfg.request_max_age_s = _req_num(
        cfg.request_max_age_s,
        f"{cfg.name}: restart_request.max_age_s",
        0.0,
        86_400.0 * 30,
        strict_lo=True,
    )
    cfg.request_cooldown_s = _req_num(
        cfg.request_cooldown_s,
        f"{cfg.name}: restart_request.cooldown_s",
        0.0,
        86_400.0 * 30,
    )
    cfg.request_cooldown_file = _req_str(
        cfg.request_cooldown_file,
        f"{cfg.name}: restart_request.cooldown_file",
        max_len=4096,
    )
    cfg.request_command = _req_str_list(
        cfg.request_command, f"{cfg.name}: restart_request.command", max_items=128
    )
    cfg.request_env = _req_str_dict(
        cfg.request_env, f"{cfg.name}: restart_request.env", max_items=64
    )
    for k in cfg.request_env:
        if _ENV_KEY_RE.match(k) is None:
            raise ValueError(f"{cfg.name}: invalid restart_request.env key {k!r}")
    cfg.request_unset_env = _req_str_list(
        cfg.request_unset_env,
        f"{cfg.name}: restart_request.unset_env",
        max_items=64,
        max_item_len=128,
    )
    for k in cfg.request_unset_env:
        if _ENV_KEY_RE.match(k) is None:
            raise ValueError(f"{cfg.name}: invalid restart_request.unset_env key {k!r}")
    cfg.notify = _req_str_dict(
        cfg.notify,
        f"{cfg.name}: notify",
        max_items=16,
        max_val_len=2048,
        allow_newlines=True,
    )
    if cfg.action == "kickstart" and not cfg.label:
        raise ValueError(f"{cfg.name}: action kickstart needs [launchd].label")
    if cfg.action == "command" and not cfg.action_command:
        raise ValueError(f"{cfg.name}: action command needs policy.command")
    if cfg.stall_pattern:
        _check_safe_regex(cfg.stall_pattern)
    if cfg.stray_match:
        _check_safe_regex(cfg.stray_match)
    return cfg


def load_config(config_dir: Path) -> tuple[GlobalCfg, list[ServiceCfg]]:
    if tomllib is None:
        raise RuntimeError(
            f"watchdogd needs Python 3.11+ for tomllib; this is {sys.version.split()[0]} "
            f"({sys.executable}). launchd must resolve Homebrew python3 first on PATH."
        )
    gcfg = GlobalCfg()
    services: list[ServiceCfg] = []
    cfg_fd: int | None = None
    confd_fd: int | None = None
    try:
        cfg_fd = _validate_and_open_dir(config_dir, create=False)
        try:
            gbytes = _read_regular_fd(cfg_fd, "watchdogd.toml", MAX_CONFIG_BYTES)
        except FileNotFoundError:
            gbytes = None
        if gbytes is not None:
            gdata = _loads_toml_bounded(gbytes.decode("utf-8"))
            gcfg = parse_global(gdata, str(config_dir / "watchdogd.toml"))
        try:
            confd_fd = os.open(
                "watchdogd.d",
                os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                dir_fd=cfg_fd,
            )
        except FileNotFoundError:
            return gcfg, services
        entries = sorted(
            name for name in os.listdir(confd_fd) if name.endswith(".toml")
        )
        for name in entries:
            sbytes = _read_regular_fd(confd_fd, name, MAX_CONFIG_BYTES)
            sdata = _loads_toml_bounded(sbytes.decode("utf-8"))
            services.append(parse_service(sdata, name[:-5]))
        return gcfg, services
    finally:
        _safe_close_fd(confd_fd)
        _safe_close_fd(cfg_fd)


# --------------------------------------------------------------------------
# Live state of the machine (everything a test replaces with a fake)


@dataclass
class Proc:
    pid: int
    ppid: int
    age_s: float
    command: str


def parse_etime(s: str) -> float:
    """ps etime: [[dd-]hh:]mm:ss."""
    if type(s) is not str:
        raise ValueError("etime must be a string")
    m = _ETIME_RE.match(s.strip())
    if m is None:
        raise ValueError(f"invalid etime: {s!r}")
    days = int(m.group(1)) if m.group(1) is not None else 0
    if m.group(4) is None:
        h, mins, sec = 0, int(m.group(2)), int(m.group(3))
    else:
        h, mins, sec = int(m.group(2)), int(m.group(3)), int(m.group(4))
    return float(days * 86400 + h * 3600 + mins * 60 + sec)


@dataclass
class ProbeResult:
    status: str  # ok | slow | down | bad | skip
    detail: str = ""
    output: str = ""


class System:
    """Read and act on the live machine. Tests pass a fake with the same methods."""

    def now(self) -> float:
        return time.time()

    def processes(self) -> dict[int, Proc]:
        try:
            proc = subprocess.run(
                ["ps", "-axww", "-o", "pid=,ppid=,etime=,command="],
                check=False,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                close_fds=True,
                encoding="utf-8",
                errors="replace",
                timeout=20,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            log.warning("ps failed: %s", _sanitize_text(exc, limit=200))
            return {}
        if type(proc.returncode) is not int or proc.returncode != 0:
            log.warning("ps exited %s", proc.returncode)
            return {}
        procs: dict[int, Proc] = {}
        for line in (proc.stdout or "").splitlines():
            parts = line.split(None, 3)
            if len(parts) < 4:
                continue
            p_s, pp_s, et_s, cmd = parts
            if not (p_s.isascii() and p_s.isdigit() and pp_s.isascii() and pp_s.isdigit()):
                continue
            try:
                pid = int(p_s)
                ppid = int(pp_s)
                if pid <= 0 or ppid < 0:
                    continue
                age = parse_etime(et_s)
            except (ValueError, OverflowError):
                continue
            procs[pid] = Proc(pid, ppid, age, cmd[:MAX_CMD_MATCH_CHARS])
        return procs

    def launchd_jobs(self) -> dict[str, int | None]:
        """label -> running pid (None when loaded but not running)."""
        try:
            proc = subprocess.run(
                ["launchctl", "list"],
                check=False,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                close_fds=True,
                encoding="utf-8",
                errors="replace",
                timeout=20,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            log.warning("launchctl list failed: %s", _sanitize_text(exc, limit=200))
            return {}
        if type(proc.returncode) is not int or proc.returncode != 0:
            log.warning("launchctl list exited %s", proc.returncode)
            return {}
        jobs: dict[str, int | None] = {}
        for line in (proc.stdout or "").splitlines()[1:]:
            parts = line.split("\t")
            if len(parts) == 3:
                pid_s = parts[0]
                if pid_s.isascii() and pid_s.isdigit():
                    pid = int(pid_s)
                    jobs[parts[2]] = pid if pid > 0 else None
                else:
                    jobs[parts[2]] = None
        return jobs

    def port_listeners(self, port: int) -> list[int]:
        if type(port) is not int or port < 1 or port > 65535:
            raise ValueError(f"invalid TCP port: {port!r}")
        try:
            proc = subprocess.run(
                ["lsof", "-nP", f"-iTCP:{port}", "-sTCP:LISTEN", "-t"],
                check=False,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                close_fds=True,
                encoding="utf-8",
                errors="replace",
                timeout=20,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            log.warning("lsof failed: %s", _sanitize_text(exc, limit=200))
            return []
        if type(proc.returncode) is not int or proc.returncode != 0:
            return []
        pids: set[int] = set()
        for tok in (proc.stdout or "").split():
            if tok.isascii() and tok.isdigit():
                pid = int(tok)
                if pid > 0:
                    pids.add(pid)
        return sorted(pids)

    def stress(self, g: GlobalCfg) -> dict[str, Any]:
        idx = {1: 0, 5: 1, 15: 2}.get(g.load_window_min, 0)
        load = os.getloadavg()[idx]
        ncpu = os.cpu_count() or 1
        swap_pct = 0.0
        try:
            proc = subprocess.run(
                ["sysctl", "-n", "vm.swapusage"],
                check=False,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                close_fds=True,
                encoding="utf-8",
                errors="replace",
                timeout=10,
            )
            if type(proc.returncode) is int and proc.returncode == 0:
                out = (proc.stdout or "")[:4096]
                mt = _SWAP_TOTAL_RE.search(out)
                mu = _SWAP_USED_RE.search(out)
                if mt is not None and mu is not None:
                    total = float(mt.group(1))
                    used = float(mu.group(1))
                    if math.isfinite(total) and math.isfinite(used) and total > 0:
                        cand = 100.0 * used / total
                        if math.isfinite(cand):
                            swap_pct = cand
        except (AttributeError, ValueError, OverflowError, OSError, subprocess.TimeoutExpired):
            pass
        pressure = 0
        try:
            proc = subprocess.run(
                ["sysctl", "-n", "kern.memorystatus_vm_pressure_level"],
                check=False,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                close_fds=True,
                encoding="utf-8",
                errors="replace",
                timeout=10,
            )
            if type(proc.returncode) is int and proc.returncode == 0:
                raw_p = (proc.stdout or "").strip()
                if raw_p.isascii() and raw_p.isdigit():
                    val_p = int(raw_p)
                    if 0 <= val_p <= 100:
                        pressure = val_p
        except (ValueError, OverflowError, OSError, subprocess.TimeoutExpired):
            pass
        return assess_stress(g, load / ncpu, swap_pct, pressure)

    def kill(self, pid: int, sig: int) -> bool:
        if type(pid) is not int or pid <= 1 or type(sig) is not int:
            return False
        try:
            os.kill(pid, sig)
            return True
        except ProcessLookupError:
            return False

    def alive(self, pid: int) -> bool:
        if type(pid) is not int or pid <= 1:
            return False
        try:
            os.kill(pid, 0)
            return True
        except ProcessLookupError:
            return False
        except PermissionError:
            return True

    def sleep(self, s: float) -> None:
        time.sleep(s)

    def run(
        self, cmd: list[str], timeout: float, env: dict | None = None
    ) -> tuple[int | None, str]:
        """(exit code or None on timeout, merged output). Kills the group on timeout."""
        if type(cmd) not in (list, tuple) or not cmd:
            raise ValueError("cmd must be a non-empty list of strings")
        for arg in cmd:
            if type(arg) is not str or "\x00" in arg:
                raise ValueError("cmd arguments must be strings without NUL")
        timeout_s = _req_num(timeout, "run timeout", 0.0, MAX_TIMEOUT_S, strict_lo=True)
        try:
            p = subprocess.Popen(
                list(cmd),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                close_fds=True,
                env=env,
                start_new_session=True,
            )
        except OSError as e:
            return 127, _sanitize_text(e, limit=400)
        buf = bytearray()
        timed_out = False
        deadline = time.monotonic() + timeout_s
        sel: selectors.BaseSelector | None = None
        stdout = p.stdout
        try:
            if stdout is not None:
                fd = stdout.fileno()
                os.set_blocking(fd, False)
                sel = selectors.DefaultSelector()
                sel.register(fd, selectors.EVENT_READ)
                while sel.get_map():
                    rem = deadline - time.monotonic()
                    if rem <= 0:
                        timed_out = True
                        break
                    events = sel.select(timeout=rem)
                    if not events:
                        timed_out = True
                        break
                    while True:
                        try:
                            chunk = os.read(fd, 8192)
                        except BlockingIOError:
                            break
                        except OSError:
                            sel.unregister(fd)
                            break
                        if not chunk:
                            sel.unregister(fd)
                            break
                        space = MAX_CMD_OUTPUT_BYTES - len(buf)
                        if space > 0:
                            buf.extend(chunk[:space])
            if timed_out:
                if type(p.pid) is int and p.pid > 1:
                    try:
                        os.killpg(p.pid, signal.SIGKILL)
                    except (ProcessLookupError, PermissionError, OSError):
                        pass
                try:
                    p.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    pass
                return None, buf.decode("utf-8", "replace")
            rem = max(0.05, deadline - time.monotonic())
            try:
                rc = p.wait(timeout=rem)
            except subprocess.TimeoutExpired:
                if type(p.pid) is int and p.pid > 1:
                    try:
                        os.killpg(p.pid, signal.SIGKILL)
                    except (ProcessLookupError, PermissionError, OSError):
                        pass
                try:
                    p.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    pass
                return None, buf.decode("utf-8", "replace")
            return (rc if type(rc) is int else None), buf.decode("utf-8", "replace")
        finally:
            if sel is not None:
                try:
                    sel.close()
                except OSError:
                    pass
            if stdout is not None:
                try:
                    stdout.close()
                except OSError:
                    pass

    def spawn_detached(
        self, cmd: list[str], env: dict | None, log_path: Path, exit_file: Path
    ) -> int:
        """Run cmd in its own session, outliving this run; its exit code lands in exit_file."""
        if type(cmd) not in (list, tuple) or not cmd:
            raise ValueError("cmd must be a non-empty list of strings")
        for arg in cmd:
            if type(arg) is not str or "\x00" in arg:
                raise ValueError("cmd arguments must be strings without NUL")
        _unlink_dirfd(exit_file)
        log_raw = _validate_path_str(os.fspath(log_path), require_abs=True)
        log_parent, log_name = os.path.split(log_raw)
        if not log_name or log_name in (".", ".."):
            raise ValueError("invalid detached log filename")
        exit_raw = _validate_path_str(os.fspath(exit_file), require_abs=True)
        wrapper = [
            "/bin/sh",
            "-c",
            '"$@"; _wd_rc=$?; umask 077; printf "%d\\n" "$_wd_rc" > "$WATCHDOGD_EXIT_FILE"',
            "sh",
            *cmd,
        ]
        proc_env = dict(os.environ if env is None else env)
        proc_env["WATCHDOGD_EXIT_FILE"] = exit_raw
        dir_fd: int | None = None
        log_fd: int | None = None
        try:
            dir_fd = _validate_and_open_dir(log_parent or "/", create=True, mode=0o700)
            flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC
            log_fd = os.open(log_name, flags, 0o600, dir_fd=dir_fd)
            st = os.fstat(log_fd)
            if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
                raise OSError(errno.EINVAL, "detached log is not a single-link regular file")
            os.fchmod(log_fd, 0o600)
            p = subprocess.Popen(
                wrapper,
                stdin=subprocess.DEVNULL,
                stdout=log_fd,
                stderr=subprocess.STDOUT,
                close_fds=True,
                env=proc_env,
                start_new_session=True,
            )
            return p.pid
        finally:
            _safe_close_fd(log_fd)
            _safe_close_fd(dir_fd)

    def kickstart(self, label: str) -> tuple[int | None, str]:
        if type(label) is not str or _LABEL_RE.match(label) is None:
            raise ValueError(f"invalid launchd label: {label!r}")
        return self.run(
            ["launchctl", "kickstart", "-k", f"gui/{os.getuid()}/{label}"], 60
        )

    def read_text(self, path: str) -> str | None:
        try:
            return _read_regular_file_bounded(path, MAX_JSON_BYTES).decode(
                "utf-8", "replace"
            )
        except (OSError, ValueError):
            return None

    def read_log_since(
        self, path: str, offset: int, inode: int
    ) -> tuple[str, int, int]:
        """New bytes of a log since (offset, inode); restarts at 0 after rotation."""
        if type(offset) is not int or offset < 0:
            offset = 0
        if type(inode) is not int or inode < 0:
            inode = 0
        try:
            raw = _validate_path_str(path, require_abs=True)
            parent, name = os.path.split(raw)
            if not name or name in (".", ".."):
                return "", 0, 0
        except ValueError:
            return "", 0, 0
        dir_fd: int | None = None
        fd: int | None = None
        try:
            dir_fd = _validate_and_open_dir(parent or "/", create=False)
            flags = (
                os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | getattr(os, "O_NONBLOCK", 0)
            )
            fd = os.open(name, flags, dir_fd=dir_fd)
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                return "", 0, 0
            if st.st_ino != inode or st.st_size < offset:
                offset = 0 if inode else st.st_size  # first sight: start at the end
            os.lseek(fd, offset, os.SEEK_SET)
            chunks: list[bytes] = []
            total = 0
            while total < MAX_LOG_READ_BYTES:
                chunk = os.read(fd, min(65_536, MAX_LOG_READ_BYTES - total))
                if not chunk:
                    break
                total += len(chunk)
                chunks.append(chunk)
            data = b"".join(chunks)
            return data.decode("utf-8", "replace"), offset + len(data), st.st_ino
        except OSError:
            return "", 0, 0
        finally:
            _safe_close_fd(fd)
            _safe_close_fd(dir_fd)

    def plist_env(self, plist: str, key: str) -> str | None:
        if type(key) is not str or not key or _has_forbidden_chars(key):
            return None
        try:
            raw = _read_regular_file_bounded(plist, MAX_PLIST_BYTES)
            doc = plistlib.loads(raw)
            if type(doc) is not dict:
                return None
            env_map = doc.get("EnvironmentVariables")
            if type(env_map) is not dict:
                return None
            val = env_map.get(key)
            return val if type(val) is str else None
        except (OSError, plistlib.InvalidFileException, ValueError):
            return None


def assess_stress(g: GlobalCfg, load_per_cpu: float, swap_pct: float, pressure: int):
    reasons = []
    if not math.isfinite(load_per_cpu):
        reasons.append("load/cpu non-finite")
        load_val = 0.0
    else:
        load_val = round(load_per_cpu, 2)
        if g.load_per_cpu and load_per_cpu > g.load_per_cpu:
            reasons.append(f"load/cpu {load_per_cpu:.1f} > {g.load_per_cpu:g}")
    if not math.isfinite(swap_pct):
        reasons.append("swap non-finite")
        swap_val = 0.0
    else:
        swap_val = round(swap_pct, 1)
        if g.swap_percent and swap_pct > g.swap_percent:
            reasons.append(f"swap {swap_pct:.0f}% > {g.swap_percent:g}%")
    if type(pressure) is int and g.memory_pressure_level and pressure >= g.memory_pressure_level:
        reasons.append(f"memory pressure level {pressure} >= {g.memory_pressure_level}")
    return {
        "stressed": bool(reasons),
        "why": "; ".join(reasons),
        "load_per_cpu": load_val,
        "swap_percent": swap_val,
        "memory_pressure_level": pressure if type(pressure) is int else 0,
    }


# --------------------------------------------------------------------------
# Probes


def status_ok(code: int, specs: list[str]) -> bool:
    if type(code) is not int:
        return False
    for spec in specs:
        if type(spec) is not str:
            continue
        m = _STATUS_SPEC_RE.match(spec)
        if m is None:
            continue
        lo = int(m.group(1))
        hi = int(m.group(2)) if m.group(2) is not None else lo
        if lo <= code <= hi:
            return True
    return False


def _is_timeout(e: BaseException) -> bool:
    return isinstance(e, (TimeoutError, socket.timeout)) or "timed out" in str(e)


def _is_refused(e: BaseException) -> bool:
    return isinstance(e, ConnectionRefusedError) or getattr(e, "errno", None) in (
        61,
        111,
    )


class _BoundedHeaderFP:
    def __init__(self, fp: Any, max_bytes: int) -> None:
        self._fp = fp
        self._remaining = max_bytes

    def readline(self, size: int = -1) -> bytes:
        cap = self._remaining + 1 if size < 0 else min(size, self._remaining + 1)
        data = self._fp.readline(cap)
        if len(data) > self._remaining:
            raise ValueError("HTTP headers exceed maximum size")
        self._remaining -= len(data)
        return data

    def __getattr__(self, name: str) -> Any:
        return getattr(self._fp, name)


class _SafeHTTPResponse(http.client.HTTPResponse):
    def begin(self) -> None:
        orig = self.fp
        self.fp = _BoundedHeaderFP(orig, MAX_PROBE_HEADER_BYTES)
        try:
            super().begin()
        finally:
            self.fp = orig
        if self.headers is not None and len(self.headers) > MAX_PROBE_HEADERS:
            raise ValueError("HTTP response has too many headers")


class _SafeHTTPConnection(http.client.HTTPConnection):
    response_class = _SafeHTTPResponse


class _SafeHTTPSConnection(http.client.HTTPSConnection):
    response_class = _SafeHTTPResponse


def _read_http_body_bounded(
    resp: http.client.HTTPResponse, sock: socket.socket | None, deadline: float
) -> bytes:
    chunks: list[bytes] = []
    total = 0
    while total < MAX_PROBE_BODY_BYTES:
        rem = deadline - time.monotonic()
        if rem <= 0:
            raise TimeoutError("timed out")
        if sock is not None:
            sock.settimeout(rem)
        chunk = resp.read(min(8192, MAX_PROBE_BODY_BYTES - total))
        if not chunk:
            break
        total += len(chunk)
        chunks.append(chunk)
    return b"".join(chunks)


def probe_http(p: ProbeCfg, bearer: str | None) -> ProbeResult:
    try:
        timeout_s = _req_num(p.timeout_s, "probe.timeout_s", 0.0, MAX_TIMEOUT_S, strict_lo=True)
        method = _req_str(p.method, "probe.method", max_len=16, allow_empty=False)
        if _HTTP_METHOD_RE.match(method) is None:
            raise ValueError("invalid HTTP method")
        headers = _req_str_dict(p.headers, "probe.headers", max_items=64)
        if bearer is not None:
            bearer_s = _req_str(bearer, "bearer", max_len=4096, allow_empty=False)
            headers["Authorization"] = f"Bearer {bearer_s}"
        headers.setdefault("Connection", "close")
        data = p.body.encode("utf-8") if p.body is not None else None
        url = p.url
        scheme, host, port, target = _parse_http_url(url, "probe.url")
    except (ValueError, UnicodeEncodeError) as exc:
        return ProbeResult("bad", _sanitize_text(exc, limit=200))

    t0 = time.monotonic()
    deadline = t0 + timeout_s
    cur_method = method
    cur_data = data
    cur_headers = dict(headers)
    cur_origin = (scheme, host.lower(), port)
    code = 0
    body = ""

    for hop in range(MAX_PROBE_REDIRECTS + 1):
        conn: http.client.HTTPConnection | None = None
        resp: http.client.HTTPResponse | None = None
        try:
            rem = deadline - time.monotonic()
            if rem <= 0:
                return ProbeResult("slow", f"timed out after {timeout_s:g}s")
            if scheme == "https":
                conn = _SafeHTTPSConnection(host, port, timeout=rem)
            else:
                conn = _SafeHTTPConnection(host, port, timeout=rem)
            conn.request(cur_method, target, body=cur_data, headers=cur_headers)
            resp = conn.getresponse()
            if type(resp.status) is not int:
                return ProbeResult("down", "invalid HTTP status")
            code = resp.status
            loc = resp.getheader("Location")
            if code in (301, 302, 303, 307, 308) and loc and hop < MAX_PROBE_REDIRECTS:
                next_url = urllib.parse.urljoin(url, loc)
                try:
                    n_scheme, n_host, n_port, n_target = _parse_http_url(
                        next_url, "redirect"
                    )
                except ValueError as exc:
                    return ProbeResult("bad", _sanitize_text(exc, limit=200))
                if (n_scheme, n_host.lower(), n_port) != cur_origin:
                    cur_headers = {
                        k: v
                        for k, v in cur_headers.items()
                        if k.lower() != "authorization"
                    }
                if code in (301, 302, 303) and cur_method not in ("GET", "HEAD"):
                    cur_method = "GET"
                    cur_data = None
                    cur_headers = {
                        k: v
                        for k, v in cur_headers.items()
                        if k.lower() not in ("content-length", "content-type")
                    }
                url = next_url
                scheme, host, port, target = n_scheme, n_host, n_port, n_target
                cur_origin = (scheme, host.lower(), port)
                continue
            raw_body = _read_http_body_bounded(resp, conn.sock, deadline)
            body = raw_body.decode("utf-8", "replace")
            break
        except (TimeoutError, socket.timeout):
            return ProbeResult("slow", f"timed out after {timeout_s:g}s")
        except OSError as e:
            if _is_timeout(e):
                return ProbeResult("slow", f"timed out after {timeout_s:g}s")
            if _is_refused(e):
                return ProbeResult("down", "connection refused")
            return ProbeResult("down", _sanitize_text(repr(e), limit=200))
        except (http.client.HTTPException, ValueError) as e:
            if _is_timeout(e):
                return ProbeResult("slow", f"timed out after {timeout_s:g}s")
            return ProbeResult("down", _sanitize_text(e, limit=200))
        finally:
            if resp is not None:
                try:
                    resp.close()
                except OSError:
                    pass
            if conn is not None:
                try:
                    conn.close()
                except OSError:
                    pass

    took = f"{time.monotonic() - t0:.1f}s"
    if status_ok(code, p.ok_status):
        if p.expect_body and p.expect_body not in body:
            return ProbeResult(
                "down",
                f"HTTP {code} without {_sanitize_text(p.expect_body, limit=80)!r} ({took})",
            )
        return ProbeResult("ok", f"HTTP {code} in {took}")
    snippet = _sanitize_text(body, limit=160)
    if 500 <= code <= 599:
        return ProbeResult("down", f"HTTP {code} ({took}): {snippet}")
    # A 4xx the probe did not expect: the server answered, so the process is
    # alive and the probe itself is wrong (bad key, unknown model). Never a
    # reason to restart.
    return ProbeResult("bad", f"HTTP {code} ({took}): {snippet}")


def probe_socket(family: int, address, p: ProbeCfg) -> ProbeResult:
    try:
        timeout_s = _req_num(p.timeout_s, "probe.timeout_s", 0.0, MAX_TIMEOUT_S, strict_lo=True)
        want = p.expect.encode("utf-8") if p.expect else b""
        if len(want) > MAX_PROBE_EXPECT_BYTES:
            return ProbeResult("bad", "expect exceeds maximum length")
        if family == socket.AF_INET:
            if (
                type(address) is not tuple
                or len(address) != 2
                or type(address[0]) is not str
                or not address[0]
                or _has_forbidden_chars(address[0])
                or type(address[1]) is not int
                or address[1] < 1
                or address[1] > 65535
            ):
                return ProbeResult("bad", "invalid TCP probe address")
        elif family == socket.AF_UNIX:
            _validate_path_str(address, require_abs=True)
        else:
            return ProbeResult("bad", "unsupported socket family")
    except (ValueError, UnicodeEncodeError) as exc:
        return ProbeResult("bad", _sanitize_text(exc, limit=200))

    s: socket.socket | None = None
    deadline = time.monotonic() + timeout_s
    try:
        s = socket.socket(family, socket.SOCK_STREAM)
        s.settimeout(timeout_s)
        s.connect(address)
        if want:
            got = bytearray()
            while len(got) < len(want):
                rem = deadline - time.monotonic()
                if rem <= 0:
                    raise TimeoutError("timed out")
                s.settimeout(rem)
                chunk = s.recv(len(want) - len(got))
                if not chunk:
                    break
                got.extend(chunk)
            if bytes(got) != want:
                return ProbeResult(
                    "down",
                    f"answered {_sanitize_text(bytes(got).decode('utf-8', 'replace'), limit=80)!r}, "
                    f"expected {_sanitize_text(p.expect, limit=80)!r}",
                )
        return ProbeResult("ok", "answered" if want else "connected")
    except (TimeoutError, socket.timeout):
        return ProbeResult("slow", f"timed out after {timeout_s:g}s")
    except FileNotFoundError:
        return ProbeResult("down", f"no socket at {_sanitize_text(address, limit=160)}")
    except OSError as e:
        if _is_timeout(e):
            return ProbeResult("slow", f"timed out after {timeout_s:g}s")
        if _is_refused(e):
            return ProbeResult("down", "connection refused")
        return ProbeResult("down", _sanitize_text(repr(e), limit=200))
    finally:
        if s is not None:
            try:
                s.close()
            except OSError:
                pass


def run_probe(svc: ServiceCfg, system: System, lpid: int | None) -> ProbeResult:
    p = svc.probe
    if p.kind == "http":
        bearer = None
        if p.bearer_from_plist_env:
            try:
                plist_path = expand(svc.plist)
            except ValueError as exc:
                return ProbeResult("bad", _sanitize_text(exc, limit=200))
            bearer = system.plist_env(plist_path, p.bearer_from_plist_env)
            if not bearer:
                return ProbeResult(
                    "bad",
                    f"no {_sanitize_text(p.bearer_from_plist_env, limit=80)} in "
                    f"{_sanitize_text(svc.plist, limit=160)} EnvironmentVariables",
                )
        return probe_http(p, bearer)
    if p.kind == "tcp":
        return probe_socket(socket.AF_INET, (p.host, p.port or svc.port), p)
    if p.kind == "unix":
        if "{launchd_pid}" in p.path:
            if type(lpid) is not int or lpid <= 0:
                return ProbeResult("down", "no launchd instance to probe")
            target_path = p.path.replace("{launchd_pid}", str(lpid))
        else:
            target_path = p.path
        try:
            expanded = expand(target_path)
        except ValueError as exc:
            return ProbeResult("bad", _sanitize_text(exc, limit=200))
        return probe_socket(socket.AF_UNIX, expanded, p)
    if p.kind == "command":
        try:
            cmd = [expand(a) for a in p.command]
        except ValueError as exc:
            return ProbeResult("bad", _sanitize_text(exc, limit=200))
        rc, out = system.run(cmd, p.timeout_s)
        safe_out = _sanitize_text(out, limit=MAX_SANITIZE_CHARS, multiline=True)
        first = _sanitize_text(
            next((ln for ln in safe_out.splitlines() if ln.strip()), ""), limit=200
        )
        if rc is None:
            return ProbeResult("slow", f"timed out after {p.timeout_s:g}s", safe_out)
        if type(rc) is int and rc == 0:
            return ProbeResult("ok", first or "exit 0", safe_out)
        if type(rc) is int and rc in p.skip_exit_codes:
            return ProbeResult("skip", first or f"exit {rc}", safe_out)
        return ProbeResult("down", f"exit {rc}: {first}", safe_out)
    return ProbeResult("skip", "no probe")


# --------------------------------------------------------------------------
# Decisions (pure: no I/O, so the tests can drive them with fakes)


@dataclass
class Obs:
    now: float
    stress: dict[str, Any]
    probe: ProbeResult | None = None  # None: not due this run
    loaded: bool | None = None  # None: no launchd label
    lpid: int | None = None
    instance_age: float | None = None
    port_holders: list[int] = field(default_factory=list)
    orphans: list[Proc] = field(default_factory=list)
    unknown_holders: list[int] = field(default_factory=list)
    strays: list[Proc] = field(default_factory=list)
    stray_jobs: list[Proc] = field(default_factory=list)  # match, but another job's pid
    stall_hits: list[str] = field(default_factory=list)
    request: dict | None = None
    request_problem: str = ""
    cooldown_at: float | None = None  # last_restart_at in the shared cooldown file
    detached_rc: int | None = None


@dataclass
class Action:
    kind: str  # kill | kickstart | command | request_restart | drop_request
    pid: int = 0
    note: str = ""
    alert: str = ""  # sent after the action, with its result


@dataclass
class Decision:
    verdict: str
    actions: list[Action] = field(default_factory=list)
    alerts: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


def fresh_state() -> dict[str, Any]:
    return {
        "health": "unknown",
        "consecutive_slow": 0,
        "consecutive_down": 0,
        "last_check": None,
        "last_result": None,
        "healthy_since": None,
        "restarts": [],
        "last_action_at": None,
        "pending": None,
        "budget_alerted_at": None,
        "conditions": {},
        "request_last_at": None,
        "detached": None,
    }


def descendants(procs: dict[int, Proc], root: int) -> set[int]:
    kids: dict[int, list[int]] = {}
    for p in procs.values():
        kids.setdefault(p.ppid, []).append(p.pid)
    seen, todo = set(), [root]
    while todo:
        pid = todo.pop()
        for k in kids.get(pid, []):
            if k not in seen:
                seen.add(k)
                todo.append(k)
    return seen


def classify_processes(
    svc: ServiceCfg,
    procs: dict[int, Proc],
    jobs: dict[str, int | None],
    port_holders: list[int],
    self_pid: int,
) -> tuple[list[Proc], list[Proc], list[Proc], list[int]]:
    """(strays, stray_jobs, orphans, unknown_holders) for one service.

    Stray: command matches, ppid 1, not launchd's current instance or one of
    its descendants, and not the main pid of any launchd job (another job's
    process is a conflict to report, not a stray: killing it would just make
    launchd respawn it). With no launchd instance nothing is a stray: the
    process may be an intentional manual fallback (UNSUPERVISED).
    Orphan: a port listener outside the current instance's tree.
    """
    lpid = jobs.get(svc.label) if svc.label else None
    tree = {lpid} | descendants(procs, lpid) if lpid else set()
    job_pids = {pid for pid in jobs.values() if pid}
    job_trees: set[int] = set()
    for pid in job_pids - {lpid}:
        job_trees |= {pid} | descendants(procs, pid)
    strays: list[Proc] = []
    stray_jobs: list[Proc] = []
    if svc.stray_match and lpid:
        try:
            pat = _check_safe_regex(svc.stray_match)
        except ValueError as exc:
            log.warning(
                "%s: unsafe/invalid strays.match skipped: %s",
                _sanitize_text(svc.name, limit=80),
                _sanitize_text(exc, limit=160),
            )
            pat = None
        if pat is not None:
            for p in procs.values():
                if (
                    type(p.pid) is not int
                    or p.pid <= 1
                    or p.pid in tree
                    or p.pid == self_pid
                    or p.ppid != 1
                ):
                    continue
                if not pat.search(p.command[:MAX_CMD_MATCH_CHARS]):
                    continue
                (stray_jobs if p.pid in job_trees else strays).append(p)
    orphans: list[Proc] = []
    unknown: list[int] = []
    if lpid:
        for pid in port_holders:
            if type(pid) is not int or pid <= 1:
                continue
            if pid in tree:
                continue
            if pid not in procs:
                unknown.append(pid)  # appeared after the ps snapshot
            elif pid in job_trees:
                unknown.append(pid)  # another job holds our port: report only
            else:
                orphans.append(procs[pid])
    orphan_pids = {p.pid for p in orphans}
    strays = [p for p in strays if p.pid not in orphan_pids]  # ORPHAN wins
    return strays, stray_jobs, orphans, unknown


def stall_matches(text: str, pattern: str, min_count: int) -> list[str]:
    if type(text) is not str or type(pattern) is not str or type(min_count) is not int:
        return []
    try:
        pat = _check_safe_regex(pattern)
    except ValueError:
        return []
    if len(text) > MAX_STALL_SCAN_CHARS:
        tail = text[-MAX_STALL_SCAN_CHARS:]
        nl = tail.find("\n")
        text = tail[nl + 1 :] if nl != -1 else tail
    lines = text.splitlines()
    if len(lines) > MAX_STALL_LINES:
        lines = lines[-MAX_STALL_LINES:]
    hits: list[str] = []
    for line in lines:
        bounded = line[:MAX_STALL_LINE_CHARS]
        m = pat.search(bounded)
        if not m:
            continue
        count = m.groupdict().get("count")
        if count is not None:
            if not (count.isascii() and count.isdigit()) or len(count) > 18:
                continue
            if int(count) < min_count:
                continue
        hits.append(_sanitize_text(bounded.strip(), limit=200))
    return hits


def _note(svc: ServiceCfg, key: str, default: str, **kw) -> str:
    text = svc.notify.get(key, default)
    try:
        return text.format(name=svc.name, **kw)
    except (KeyError, IndexError, ValueError):
        return text


def _condition(state: dict, key: str, active: bool) -> bool:
    """True when a condition just became active (alert once per episode)."""
    was = state["conditions"].get(key, False)
    state["conditions"][key] = active
    return active and not was


def _opt_finite_num(val: Any) -> float | None:
    if type(val) not in (int, float):
        return None
    try:
        num = float(val)
    except (OverflowError, ValueError, TypeError):
        return None
    return num if math.isfinite(num) else None


def decide(svc: ServiceCfg, state: dict, obs: Obs) -> Decision:
    now = obs.now
    d = Decision(verdict="")
    stressed = obs.stress.get("stressed", False) and not svc.ignore_stress

    # Budget decay: only an unbroken healthy stretch gives restarts back.
    if (
        state["restarts"]
        and state["healthy_since"] is not None
        and now - state["healthy_since"] >= svc.healthy_reset_s
    ):
        d.notes.append(
            f"budget reset after {svc.healthy_reset_s / 3600:g}h healthy "
            f"({len(state['restarts'])} restart(s) forgiven)"
        )
        state["restarts"] = []
        state["budget_alerted_at"] = None

    # A detached action (e.g. `hermes gateway restart`) finished since last run.
    if state.get("detached") and obs.detached_rc is not None:
        what = _sanitize_text(state["detached"].get("what", "command"), limit=80)
        if obs.detached_rc != 0:
            d.alerts.append(f"{svc.name} {what} exited {obs.detached_rc}")
        d.notes.append(f"{what} exited {obs.detached_rc}")
        state["detached"] = None

    # Strays and port orphans: killed whatever the stress or grace.
    for p in obs.strays:
        if type(p.pid) is not int or p.pid <= 1:
            continue
        d.actions.append(
            Action(
                "kill",
                p.pid,
                f"stray pid {p.pid} (ppid 1, age {p.age_s:.0f}s): "
                f"{_sanitize_text(p.command, limit=120)}",
                alert=f"{svc.name} STRAY killed pid {p.pid} (ppid 1, not launchd's instance)",
            )
        )
    if _condition(state, "stray_job", bool(obs.stray_jobs)):
        pids = ", ".join(str(p.pid) for p in obs.stray_jobs)
        d.alerts.append(
            f"{svc.name} CONFLICT: pid(s) {pids} match this service but belong to "
            f"another launchd job; not killed"
        )
    for p in obs.orphans:
        if type(p.pid) is not int or p.pid <= 1:
            continue
        d.actions.append(
            Action(
                "kill",
                p.pid,
                f"ORPHAN pid {p.pid} holds port {svc.port} outside launchd's instance "
                f"{obs.lpid}",
                alert=f"{svc.name} ORPHAN killed pid {p.pid} holding port {svc.port}; "
                f"launchd restarts the service",
            )
        )
    if _condition(state, "port_conflict", bool(obs.unknown_holders)):
        d.notes.append(
            f"port {svc.port} held by {obs.unknown_holders} (not ours; left alone)"
        )
    unsupervised = (
        bool(svc.label)
        and obs.lpid is None
        and bool(obs.port_holders)
        and obs.loaded is not None
    )
    if _condition(state, "unsupervised", unsupervised):
        d.alerts.append(
            f"{svc.name} UNSUPERVISED: port {svc.port} served by pid "
            f"{obs.port_holders[0]} but launchd has no instance of {svc.label}"
        )
    if _condition(state, "not_loaded", bool(svc.label) and obs.loaded is False):
        d.alerts.append(f"{svc.name} NOT LOADED: launchd has no job {svc.label}")
    if svc.port and obs.lpid and not obs.port_holders:
        d.notes.append(
            f"NOPORT: launchd instance {obs.lpid} runs but nothing listens on {svc.port}"
        )

    # Restart requests (e.g. the Hermes gateway-restart plugin).
    if obs.request_problem:
        d.notes.append(obs.request_problem)
        d.actions.append(Action("drop_request", note=obs.request_problem))
    elif obs.request is not None:
        # The shared cooldown file counts too, so a restart done by anyone else
        # (e.g. the old gateway-restart-watcher during cutover) is respected.
        stamps = [
            num
            for t in (state.get("request_last_at"), obs.cooldown_at)
            if (num := _opt_finite_num(t)) is not None and num > 0
        ]
        last = max(stamps) if stamps else None
        reason = _sanitize_text(obs.request.get("reason", ""), limit=160)
        if last is not None and now - last < svc.request_cooldown_s:
            msg = (
                f"restart request dropped: cooldown ({now - last:.0f}s < "
                f"{svc.request_cooldown_s:g}s since the last one); reason was: {reason}"
            )
            d.notes.append(msg)
            d.actions.append(Action("drop_request", note=msg))
        elif stressed:
            d.notes.append(f"restart request deferred: {obs.stress['why']}")
        else:
            d.actions.append(
                Action("request_restart", note=f"requested restart; reason: {reason}")
            )
            # Not "pending": a graceful gateway restart waits for in-flight runs
            # (up to ~30 min), so the next passing probe proves nothing. Its exit
            # code is reported when the detached command ends; the probe keeps
            # watching health as usual.
            state["request_last_at"] = now

    if obs.probe is None:
        d.verdict = "not due"
        return d

    r = obs.probe
    state["last_check"] = now
    state["last_result"] = f"{r.status}: {_sanitize_text(r.detail, limit=240)}"
    stall = bool(obs.stall_hits)
    if stall and r.status == "ok":
        d.notes.append(
            f"log stall signature ignored, real probe passes: {obs.stall_hits[-1]}"
        )
    if r.status == "slow" and stall:
        d.notes.append(f"slow + log stall ({obs.stall_hits[-1]}): counted as down")
        r = ProbeResult("down", f"{r.detail}; log: {obs.stall_hits[-1]}")

    if r.status == "skip":
        d.verdict = f"SKIP ({r.detail})"
        return d
    if r.status == "bad":
        if _condition(state, "probe_bad", True):
            d.alerts.append(
                f"{svc.name} PROBE BROKEN (never restarts on this): {r.detail}"
            )
        d.verdict = f"PROBE BROKEN ({r.detail}); not acting"
        return d
    _condition(state, "probe_bad", False)

    if r.status == "ok":
        was_down = state["health"] == "down"
        pending = state["pending"]
        state.update(consecutive_slow=0, consecutive_down=0, health="up")
        if state["healthy_since"] is None:
            state["healthy_since"] = now
        if pending:
            state["pending"] = None
            d.notes.append(
                f"verified: probe passes {now - pending['at']:.0f}s after {pending['why']}"
            )
        if was_down or (pending and pending.get("unverified")):
            d.alerts.append(
                _note(svc, "recovered", "{name} RECOVERED: {detail}", detail=r.detail)
            )
        d.verdict = f"OK ({r.detail})"
        return d

    # slow or down
    state["healthy_since"] = None
    if r.status == "slow":
        state["consecutive_slow"] += 1
    else:
        state["consecutive_down"] += 1
    counts = (
        f"slow {state['consecutive_slow']}/{svc.slow_before_action}, "
        f"down {state['consecutive_down']}/{svc.down_before_action}"
    )
    declared = (
        state["consecutive_slow"] >= svc.slow_before_action
        or state["consecutive_down"] >= svc.down_before_action
    )

    pending = state["pending"]
    age = obs.instance_age
    last_action_at = _opt_finite_num(state.get("last_action_at"))
    since_action = now - last_action_at if last_action_at is not None else None
    young = min(x for x in (age, since_action, float("inf")) if x is not None)
    if pending and now - pending["at"] >= svc.grace_s and not pending.get("unverified"):
        pending["unverified"] = True
        d.alerts.append(
            f"{svc.name} UNVERIFIED: still failing {now - pending['at']:.0f}s after "
            f"{pending['why']} ({r.detail})"
        )

    if not declared:
        d.verdict = f"{r.status.upper()} ({r.detail}); {counts}; waiting"
        return d

    first_down = state["health"] != "down"
    state["health"] = "down"
    used = len(state["restarts"])

    def down_alert(tail: str) -> None:
        if first_down:
            d.alerts.append(
                _note(
                    svc,
                    "down",
                    "{name} DOWN ({detail}; {counts}){tail}",
                    detail=r.detail,
                    counts=counts,
                    tail=tail,
                )
            )

    if svc.action == "alert":
        down_alert("")
        d.verdict = f"DOWN ({r.detail}; {counts}); alert only"
        return d
    if young < svc.grace_s:
        down_alert(f"; in {svc.grace_s:g}s grace, not restarting yet")
        d.verdict = (
            f"DOWN ({r.detail}; {counts}); WAIT: instance {young:.0f}s old < grace "
            f"{svc.grace_s:g}s"
        )
        return d
    if svc.label and obs.loaded is False:
        down_alert(f"; {svc.label} is not loaded, nothing to restart")
        d.verdict = f"DOWN ({r.detail}); NOT LOADED, not restarting"
        return d
    if svc.label and obs.lpid is None and obs.port_holders:
        down_alert("; port served outside launchd, not restarting")
        d.verdict = f"DOWN ({r.detail}); UNSUPERVISED, not restarting"
        return d
    if stressed:
        down_alert(f"; restart deferred ({obs.stress['why']})")
        d.verdict = f"DOWN ({r.detail}; {counts}); DEFER: {obs.stress['why']}"
        return d
    if used >= svc.max_restarts:
        last = state["budget_alerted_at"]
        if last is None or now - last >= svc.renotify_s:
            state["budget_alerted_at"] = now
            d.alerts.append(
                _note(
                    svc,
                    "exhausted",
                    "{name} BUDGET EXHAUSTED: {used} restart(s) without "
                    "{hours:g}h of health; not restarting until it recovers or "
                    "someone looks ({detail})",
                    used=used,
                    hours=svc.healthy_reset_s / 3600,
                    detail=r.detail,
                )
            )
        d.verdict = f"DOWN ({r.detail}); BUDGET EXHAUSTED ({used}/{svc.max_restarts})"
        return d
    if since_action is not None and since_action < svc.min_action_interval_s:
        d.verdict = (
            f"DOWN ({r.detail}); WAIT: last action {since_action:.0f}s ago < "
            f"{svc.min_action_interval_s:g}s"
        )
        return d

    n = used + 1
    down_alert(f"; restarting ({n}/{svc.max_restarts})")
    if not first_down:
        d.alerts.append(
            f"{svc.name} still down ({r.detail}); restart {n}/{svc.max_restarts}"
        )
    d.actions.append(
        Action(
            svc.action,
            note=f"restart {n}/{svc.max_restarts} after {r.status} ({r.detail}; {counts})",
        )
    )
    state["restarts"].append(now)
    state["last_action_at"] = now
    state["pending"] = {"at": now, "why": f"restart {n}", "unverified": False}
    state["consecutive_slow"] = 0
    state["consecutive_down"] = 0
    d.verdict = f"DOWN ({r.detail}; {counts}); RESTART {n}/{svc.max_restarts}"
    return d


# --------------------------------------------------------------------------
# Running one service


def _sanitize_state_dict(data: Any) -> dict[str, Any]:
    st = fresh_state()
    if type(data) is not dict:
        return st
    if type(data.get("health")) is str and data["health"] in ("unknown", "up", "down"):
        st["health"] = data["health"]
    for key in ("consecutive_slow", "consecutive_down"):
        v = data.get(key)
        if type(v) is int and 0 <= v <= 1_000_000:
            st[key] = v
    for key in (
        "last_check",
        "healthy_since",
        "last_action_at",
        "budget_alerted_at",
        "request_last_at",
    ):
        num = _opt_finite_num(data.get(key))
        if num is not None and num >= 0:
            st[key] = num
    if type(data.get("last_result")) is str:
        st["last_result"] = _sanitize_text(data["last_result"], limit=300)
    restarts = data.get("restarts")
    if type(restarts) is list and len(restarts) <= 1000:
        valid_r = [
            num for item in restarts if (num := _opt_finite_num(item)) is not None and num >= 0
        ]
        st["restarts"] = valid_r
    conds = data.get("conditions")
    if type(conds) is dict and len(conds) <= 64:
        st["conditions"] = {
            k: v
            for k, v in conds.items()
            if type(k) is str and len(k) <= 64 and type(v) is bool
        }
    pend = data.get("pending")
    if type(pend) is dict:
        at = _opt_finite_num(pend.get("at"))
        why = pend.get("why")
        unv = pend.get("unverified", False)
        if at is not None and at >= 0 and type(why) is str and type(unv) is bool:
            st["pending"] = {"at": at, "why": _sanitize_text(why, limit=120), "unverified": unv}
    det = data.get("detached")
    if type(det) is dict:
        ef = det.get("exit_file")
        pid = det.get("pid")
        what = det.get("what", "command")
        if (
            type(ef) is str
            and ef
            and not _has_forbidden_chars(ef)
            and not _has_dotdot_component(ef)
            and (pid is None or (type(pid) is int and pid > 0))
            and type(what) is str
        ):
            st["detached"] = {
                "pid": pid,
                "exit_file": ef,
                "what": _sanitize_text(what, limit=80),
            }
    for key in ("stall_offset", "stall_inode"):
        v = data.get(key)
        if type(v) is int and v >= 0:
            st[key] = v
    return st


class Runner:
    def __init__(
        self,
        gcfg: GlobalCfg,
        system: System,
        state_dir: Path,
        log_dir: Path,
        dry_run: bool,
        alert_fn: Callable[[str], None] | None = None,
        force_due: bool = False,
    ):
        self.g = gcfg
        self.sys = system
        self.state_dir = state_dir
        self.log_dir = log_dir
        self.dry = dry_run
        self.force_due = force_due
        self.alert_fn = alert_fn or self.alert
        self.out: dict[str, list[str]] = {}  # dry run: per-service report lines

    def say(self, svc: ServiceCfg, line: str) -> None:
        self.out.setdefault(svc.name, []).append(_sanitize_text(line, limit=1000))

    # -- state
    def state_path(self, svc: ServiceCfg) -> Path:
        if (
            type(svc.name) is not str
            or _SERVICE_NAME_RE.match(svc.name) is None
            or ".." in svc.name
        ):
            raise ValueError(f"invalid service name: {svc.name!r}")
        return self.state_dir / f"{svc.name}.json"

    def load_state(self, svc: ServiceCfg) -> dict:
        try:
            raw = _read_regular_file_bounded(
                self.state_path(svc), MAX_JSON_BYTES, require_single_link=True
            ).decode("utf-8")
            return _sanitize_state_dict(_loads_json_bounded(raw))
        except (OSError, ValueError):
            return fresh_state()

    def save_state(self, svc: ServiceCfg, state: dict) -> None:
        if self.dry:
            return
        payload = json.dumps(state, indent=1, sort_keys=True, allow_nan=False).encode(
            "utf-8"
        )
        _atomic_write_bytes(self.state_path(svc), payload, dir_mode=0o700, file_mode=0o600)

    # -- alerts
    def alert(self, text: str, svc: ServiceCfg | None = None) -> None:
        clean_text = _sanitize_text(text, limit=600)
        line = _sanitize_text(self.g.alert_prefix + clean_text, limit=600)
        if line.startswith("-"):
            line = " " + line
        if self.dry:
            if svc is not None:
                self.say(svc, f"    WOULD ALERT: {line}")
            return
        rc, out = self.sys.run([*self.g.alert_command, line], self.g.alert_timeout_s)
        if type(rc) is int and rc == 0:
            log.info("ALERT sent: %s", line)
        else:
            why = "timed out" if rc is None else f"exit {rc}"
            log.warning(
                "ALERT NOT DELIVERED (%s; %s): %s",
                why,
                _sanitize_text(out.strip(), limit=200),
                line,
            )

    # -- observation
    def observe(
        self,
        svc: ServiceCfg,
        state: dict,
        procs: dict[int, Proc],
        jobs: dict[str, int | None],
        stress: dict,
    ) -> Obs:
        now = self.sys.now()
        obs = Obs(now=now, stress=stress)
        if svc.label:
            obs.loaded = svc.label in jobs
            obs.lpid = jobs.get(svc.label)
            if obs.lpid and obs.lpid in procs:
                obs.instance_age = procs[obs.lpid].age_s
        if svc.port:
            obs.port_holders = self.sys.port_listeners(svc.port)
        obs.strays, obs.stray_jobs, obs.orphans, obs.unknown_holders = (
            classify_processes(svc, procs, jobs, obs.port_holders, os.getpid())
        )
        det = state.get("detached")
        if type(det) is dict and type(det.get("exit_file")) is str:
            txt = self.sys.read_text(det["exit_file"])
            if txt is not None:
                stripped = txt.strip()
                if _EXIT_CODE_RE.match(stripped) is not None:
                    obs.detached_rc = int(stripped)
        if svc.request_file:
            self._observe_request(svc, obs, now)
        last = _opt_finite_num(state.get("last_check"))
        due = (
            self.force_due or last is None or now - last >= svc.interval_s - DUE_SLACK_S
        )
        if due and svc.probe.kind != "none":
            obs.probe = run_probe(svc, self.sys, obs.lpid)
            if svc.stall_log and svc.stall_pattern:
                off_in = state.get("stall_offset", 0)
                ino_in = state.get("stall_inode", 0)
                text, off, ino = self.sys.read_log_since(
                    expand(svc.stall_log),
                    off_in if type(off_in) is int and off_in >= 0 else 0,
                    ino_in if type(ino_in) is int and ino_in >= 0 else 0,
                )
                obs.stall_hits = stall_matches(
                    text, svc.stall_pattern, svc.stall_min_count
                )
                state["stall_offset"], state["stall_inode"] = off, ino
        return obs

    def _observe_request(self, svc: ServiceCfg, obs: Obs, now: float) -> None:
        raw = self.sys.read_text(expand(svc.request_file))
        if raw is None:
            return
        try:
            req = _loads_json_bounded(raw)
            if type(req) is not dict:
                raise ValueError("request must be a JSON object")
            raw_at = req.get("requested_at", 0)
            if type(raw_at) not in (int, float):
                raise ValueError("requested_at must be a finite number")
            at = float(raw_at)
            if not math.isfinite(at) or not math.isfinite(now - at):
                raise ValueError("requested_at must be finite")
        except (ValueError, OverflowError, TypeError, AttributeError):
            obs.request_problem = (
                f"restart request unreadable, dropped: {_sanitize_text(raw, limit=120)!r}"
            )
            return
        if now - at > svc.request_max_age_s:
            reason_s = _sanitize_text(req.get("reason", ""), limit=120)
            obs.request_problem = (
                f"restart request {now - at:.0f}s old (> {svc.request_max_age_s:g}s), "
                f"stale; dropped. reason was: {reason_s}"
            )
            return
        obs.request = req
        if svc.request_cooldown_file:
            try:
                cd_raw = self.sys.read_text(expand(svc.request_cooldown_file))
                if cd_raw is not None:
                    cd = _loads_json_bounded(cd_raw)
                    if type(cd) is dict:
                        raw_cd = cd.get("last_restart_at")
                        num_cd = _opt_finite_num(raw_cd)
                        if num_cd is not None and num_cd > 0:
                            obs.cooldown_at = num_cd
            except (ValueError, OverflowError, TypeError, AttributeError):
                pass

    # -- actions
    def execute(self, svc: ServiceCfg, state: dict, actions: list[Action]) -> None:
        for a in actions:
            if self.dry:
                self.say(svc, f"    WOULD {a.kind.upper()}: {a.note}")
                if a.alert:
                    self.send(svc, a.alert)
                continue
            log.info(
                "%s %s: %s",
                _sanitize_text(svc.name, limit=80),
                _sanitize_text(a.kind, limit=32),
                _sanitize_text(a.note, limit=300),
            )
            if a.kind == "kill":
                if type(a.pid) is not int or a.pid <= 1:
                    log.warning("%s: refusing invalid kill pid %r", svc.name, a.pid)
                    continue
                result = self.kill(a.pid, svc.stray_term_wait_s)
                self.send(svc, f"{a.alert} ({result})")
            elif a.kind == "kickstart":
                # rc 0 only means launchd accepted it; the probe verifies (pending).
                rc, out = self.sys.kickstart(svc.label)
                safe_out = _sanitize_text(out.strip(), limit=200)
                log.info("%s kickstart rc=%s %s", svc.name, rc, safe_out)
                if type(rc) is not int or rc != 0:
                    self.send(
                        svc,
                        f"{svc.name} kickstart FAILED (rc={rc}): {safe_out[:120]}",
                    )
            elif a.kind == "command":
                cmd = [expand(x) for x in svc.action_command]
                rc, out = self.sys.run(cmd, svc.action_timeout_s)
                safe_out = _sanitize_text(out.strip(), limit=300)
                log.info("%s action rc=%s %s", svc.name, rc, safe_out)
                if type(rc) is not int or rc != 0:
                    self.send(
                        svc,
                        f"{svc.name} restart command FAILED (rc={rc}): {safe_out[:120]}",
                    )
            elif a.kind == "request_restart":
                self.request_restart(svc, state, a.note)
            elif a.kind == "drop_request":
                _unlink_dirfd(expand(svc.request_file))

    def send(self, svc: ServiceCfg, text: str) -> None:
        if self.alert_fn == self.alert:
            self.alert(text, svc)
        else:
            self.alert_fn(text)

    def kill(self, pid: int, wait_s: float) -> str:
        if type(pid) is not int or pid <= 1:
            return "refused invalid pid"
        wait_bound = _req_num(wait_s, "stray_term_wait_s", 0.0, 300.0)
        if not self.sys.kill(pid, signal.SIGTERM):
            return "already gone"
        deadline = self.sys.now() + wait_bound
        while self.sys.alive(pid) and self.sys.now() < deadline:
            self.sys.sleep(0.5)
        if not self.sys.alive(pid):
            return "exited on SIGTERM"
        self.sys.kill(pid, signal.SIGKILL)
        return f"SIGKILL after {wait_bound:g}s"

    def request_restart(self, svc: ServiceCfg, state: dict, note: str) -> None:
        req_path = Path(expand(svc.request_file))
        reason = ""
        try:
            raw = _read_regular_file_bounded(
                req_path, MAX_JSON_BYTES, require_single_link=True
            ).decode("utf-8")
            req_obj = _loads_json_bounded(raw)
            if type(req_obj) is dict and type(req_obj.get("reason")) is str:
                reason = _sanitize_text(req_obj["reason"], limit=200)
        except (OSError, ValueError, AttributeError):
            reason = ""
        _unlink_dirfd(req_path)  # never act twice on one request
        if (
            type(svc.name) is not str
            or _SERVICE_NAME_RE.match(svc.name) is None
            or ".." in svc.name
        ):
            raise ValueError(f"invalid service name: {svc.name!r}")
        env = dict(os.environ)
        for k in svc.request_unset_env:
            env.pop(k, None)
        env.update({k: expand(v) for k, v in svc.request_env.items()})
        exit_file = self.state_dir / f"{svc.name}.request.exit"
        pid = self.sys.spawn_detached(
            [expand(x) for x in svc.request_command],
            env,
            self.log_dir / f"{svc.name}-restart.log",
            exit_file,
        )
        state["detached"] = {
            "pid": pid,
            "exit_file": str(exit_file),
            "what": "requested restart",
        }
        log.info(
            "%s requested restart started (pid %s): %s",
            svc.name,
            pid,
            _sanitize_text(note, limit=300),
        )
        if svc.request_cooldown_file:
            # The Hermes gateway-restart plugin reads this to report the cooldown.
            cf = Path(expand(svc.request_cooldown_file))
            payload = json.dumps(
                {
                    "last_restart_at": self.sys.now(),
                    "reason": reason,
                    "exit_code": None,
                },
                allow_nan=False,
            ).encode("utf-8")
            _atomic_write_bytes(cf, payload, dir_mode=0o700, file_mode=0o600)

    # -- one service, end to end
    def run_service(self, svc, procs, jobs, stress) -> tuple[str, Decision]:
        state = self.load_state(svc)
        try:
            obs = self.observe(svc, state, procs, jobs, stress)
            dec = decide(svc, state, obs)
        except Exception as e:  # one broken entry must not stop the others
            log.exception("%s: check failed", _sanitize_text(svc.name, limit=80))
            return svc.name, Decision(verdict=f"ERROR {_sanitize_text(repr(e), limit=200)}")
        line = f"{svc.name}: {dec.verdict}"
        if obs.lpid or obs.loaded is not None:
            age = f"{obs.instance_age:.0f}s" if obs.instance_age is not None else "?"
            line += f" [launchd pid {obs.lpid or '-'}, age {age}"
            line += (
                f", port {svc.port} holders {obs.port_holders}]" if svc.port else "]"
            )
        safe_line = _sanitize_text(line, limit=1000)
        if self.dry:
            self.say(svc, safe_line)
            for n in dec.notes:
                self.say(svc, f"    note: {n}")
        else:
            if obs.probe is not None or dec.actions or dec.alerts:
                log.info("%s", safe_line)
            for n in dec.notes:
                log.info("%s: %s", svc.name, _sanitize_text(n, limit=400))
            if obs.probe and obs.probe.status != "ok" and obs.probe.output:
                log.info(
                    "%s probe output:\n%s",
                    svc.name,
                    _sanitize_text(obs.probe.output.strip(), limit=4000, multiline=True),
                )
        self.execute(svc, state, dec.actions)
        for a in dec.alerts:
            self.send(svc, a)
        if obs.detached_rc is not None and svc.request_cooldown_file and not self.dry:
            self._record_exit(svc, obs.detached_rc)
        self.save_state(svc, state)
        return svc.name, dec

    def _record_exit(self, svc: ServiceCfg, rc: int) -> None:
        if type(rc) is not int:
            return
        cf = Path(expand(svc.request_cooldown_file))
        try:
            raw = _read_regular_file_bounded(
                cf, MAX_JSON_BYTES, require_single_link=True
            ).decode("utf-8")
            data = _loads_json_bounded(raw)
            if type(data) is not dict:
                return
            data["exit_code"] = rc
            payload = json.dumps(data, allow_nan=False).encode("utf-8")
            _atomic_write_bytes(cf, payload, dir_mode=0o700, file_mode=0o600)
        except (OSError, ValueError, TypeError):
            pass


class _SafeRotatingFileHandler(logging.handlers.RotatingFileHandler):
    def _open(self):
        raw = _validate_path_str(os.fspath(self.baseFilename), require_abs=True)
        parent, name = os.path.split(raw)
        if not name or name in (".", ".."):
            raise ValueError("invalid log filename")
        dir_fd: int | None = None
        fd: int | None = None
        try:
            dir_fd = _validate_and_open_dir(parent or "/", create=True, mode=0o700)
            flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC
            fd = os.open(name, flags, 0o600, dir_fd=dir_fd)
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
                raise OSError(errno.EINVAL, "log file is not a single-link regular file")
            os.fchmod(fd, 0o600)
            stream = os.fdopen(fd, "a", encoding="utf-8", errors="replace")
            fd = None
            return stream
        finally:
            _safe_close_fd(fd)
            _safe_close_fd(dir_fd)


def setup_logging(log_dir: Path, g: GlobalCfg, dry: bool) -> None:
    log.setLevel(logging.INFO)
    if dry:
        h: logging.Handler = logging.StreamHandler(sys.stderr)
        h.setLevel(logging.WARNING)
    else:
        dir_fd = _validate_and_open_dir(log_dir, create=True, mode=0o700)
        _safe_close_fd(dir_fd)
        h = _SafeRotatingFileHandler(
            log_dir / "watchdogd.log",
            maxBytes=g.log_max_bytes,
            backupCount=g.log_backups,
            encoding="utf-8",
        )
    h.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
    log.addHandler(h)


def config_error_alert(a: argparse.Namespace, msg: str, home: Path) -> None:
    """Log a config error, and ping once per distinct error (nothing is watched)."""
    safe_msg = _sanitize_text(msg, limit=600)
    _append_log_line_dirfd(
        a.log_dir,
        "watchdogd.log",
        f"{time.strftime('%Y-%m-%d %H:%M:%S')} ERROR {safe_msg}\n",
        dir_mode=0o700,
        file_mode=0o600,
    )
    marker = a.state_dir / "config_error"
    try:
        prev = _read_regular_file_bounded(
            marker, MAX_CONFIG_BYTES, require_single_link=True
        ).decode("utf-8", "replace")
        if prev == safe_msg:
            return
    except (OSError, ValueError):
        pass
    _atomic_write_bytes(marker, safe_msg.encode("utf-8"), dir_mode=0o700, file_mode=0o600)
    ping_text = f"watchdogd: {safe_msg[:300]}"
    System().run([str(home / ".local/bin/hermes-ping"), ping_text], 20)


def main(argv: list[str] | None = None) -> int:
    try:
        home = _resolve_home()
    except ValueError as exc:
        print(f"watchdogd: invalid HOME: {_sanitize_text(exc, limit=200)}", file=sys.stderr)
        return 2

    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--once", action="store_true", help="one pass (what launchd runs)")
    ap.add_argument(
        "--dry-run", action="store_true", help="print decisions, act on nothing"
    )
    ap.add_argument("--config-dir", type=Path, default=None)
    ap.add_argument("--state-dir", type=Path, default=None)
    ap.add_argument("--log-dir", type=Path, default=None)
    ap.add_argument("--service", action="append", help="only these services")
    ap.add_argument("--all-due", action="store_true", help="probe every service now")
    ap.add_argument(
        "--check-config", action="store_true", help="parse the config, print it, exit"
    )
    a = ap.parse_args(argv)

    try:
        a.config_dir = (
            _normalize_cli_dir(a.config_dir)
            if a.config_dir is not None
            else home / ".config/djbclark"
        )
        a.state_dir = (
            _normalize_cli_dir(a.state_dir)
            if a.state_dir is not None
            else home / ".local/state/watchdogd"
        )
        a.log_dir = (
            _normalize_cli_dir(a.log_dir)
            if a.log_dir is not None
            else home / "Library/Logs/watchdogd"
        )
    except ValueError as exc:
        print(f"watchdogd: invalid path: {_sanitize_text(exc, limit=200)}", file=sys.stderr)
        return 2

    try:
        gcfg, services = load_config(a.config_dir)
    except Exception as e:  # noqa: BLE001 - any config error: log it, check nothing
        msg = _sanitize_text(f"config error, nothing checked: {e}", limit=600)
        print(f"watchdogd: {msg}", file=sys.stderr)
        if not (a.dry_run or a.check_config):
            try:
                config_error_alert(a, msg, home)
            except (OSError, ValueError) as alert_exc:
                print(
                    f"watchdogd: failed to record config error: "
                    f"{_sanitize_text(alert_exc, limit=200)}",
                    file=sys.stderr,
                )
        return 2
    if a.check_config:
        for svc in services:
            print(
                f"{svc.name}: {'enabled' if svc.enabled else 'disabled'}, "
                f"every {svc.interval_s:g}s, probe {svc.probe.kind}, action {svc.action}"
            )
        return 0
    if not a.dry_run:
        try:
            _unlink_dirfd(a.state_dir / "config_error")
        except (OSError, ValueError):
            pass
    try:
        setup_logging(a.log_dir, gcfg, a.dry_run)
    except (OSError, ValueError) as exc:
        print(f"watchdogd: logging setup failed: {_sanitize_text(exc, limit=200)}", file=sys.stderr)
        return 2
    services = [
        s for s in services if s.enabled and (not a.service or s.name in a.service)
    ]

    lock_fd: int | None = None
    try:
        if not a.dry_run:
            try:
                lock_fd = _acquire_lock(a.state_dir)
            except (OSError, ValueError) as exc:
                print(
                    f"watchdogd: lock failed: {_sanitize_text(exc, limit=200)}",
                    file=sys.stderr,
                )
                return 2
            if lock_fd is None:
                log.info("another watchdogd run holds the lock; skipping")
                return 0

        system = System()
        runner = Runner(
            gcfg, system, a.state_dir, a.log_dir, a.dry_run, force_due=a.all_due
        )
        procs = system.processes()
        jobs = system.launchd_jobs()
        stress = system.stress(gcfg)
        if a.dry_run:
            print(
                f"watchdogd dry run {time.strftime('%Y-%m-%d %H:%M:%S %z')}: "
                f"{len(services)} service(s); stress: "
                f"{'STRESSED (' + stress['why'] + ')' if stress['stressed'] else 'normal'} "
                f"[load/cpu {stress['load_per_cpu']}, swap {stress['swap_percent']}%, "
                f"memory pressure {stress['memory_pressure_level']}]"
            )
        # One thread per service: a slow probe (up to its timeout) never delays the others.
        with ThreadPoolExecutor(max_workers=max(1, len(services))) as pool:
            results = list(
                pool.map(lambda s: runner.run_service(s, procs, jobs, stress), services)
            )
        if a.dry_run:
            for svc in services:
                print("\n".join(runner.out.get(svc.name, [f"{svc.name}: (no output)"])))
            print("(dry run: no state written, no process signalled, no alert sent)")
        return 0 if all(not d.verdict.startswith("ERROR") for _, d in results) else 1
    finally:
        _safe_close_fd(lock_fd)


if __name__ == "__main__":
    sys.exit(main())
