#!/usr/bin/env python3
"""Pick /teach's day from the rollout checklist and print it as JSON (or ping it).

Usage: next_item.py [--file PATH] [--today YYYY-MM-DD] [--day N | --list | --ping PREFIX]

Each day is one checklist line: `- [ ] **Day N[, YYYY-MM-DD]** — <item>. **Use:** <item>`;
a ticked line carries the date it was done.

Pacing (djbclark, 2026-10-17): one day number per calendar day, advanced only by
running /teach, never by the calendar.
  * A day already ticked today comes back again ("mode": "repeat"), with any other
    days ticked today in "also" (Day 1 and Day 1b were both done on 2026-10-17).
  * Otherwise the first unticked day ("mode": "new"). Missed calendar days never
    skip a day number: four idle days later the next /teach still gets Day N+1.
  * "last" recaps the most recent day(s) completed BEFORE today by name only:
    the slash commands and plugin names in backticks on those lines.
--ping PREFIX sends "<PREFIX> Day N — <item> | Last time (...): <names>" through
hermes-ping (the 04:14 launchd job com.djbclark.mods-reminder); when every day is
ticked it says so once and boots out the launchd label in $CHECKLIST_PING_LABEL.
No model, no network beyond hermes-ping. HERMES_PING_DRY=1 prints instead of sending.
"""
from __future__ import annotations

import argparse
import datetime
import errno
import json
import math
import os
import pwd
import re
import selectors
import signal
import stat
import subprocess
import sys
import time
import unicodedata
from collections.abc import Sequence
from typing import Any

LINE = re.compile(
    r"^- \[(?P<tick>[ x])\] \*\*Day (?P<day>[0-9]+[a-z]?)"
    r"(?:, (?P<date>[0-9]{4}-[0-9]{2}-[0-9]{2})[^*]*)?\*\* — (?P<body>.*)$"
)
_USE_SPLIT_RE = re.compile(r"\*\*Use(?: only)?:\*\*\s*")
_LABEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,254}\Z")
_ISO_DATE_RE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}\Z")

KEEP_PREFIXES = ("cc-plugin-", "claude ", "anthropic-skills:", "composio ")

_MISSING = object()
_BAD_UNICODE_CATS = frozenset(("Cc", "Cf", "Cs", "Zl", "Zp"))
_MACOS_ROOT_ALIASES = frozenset(("var", "tmp", "etc"))
_FSYNC_TOLERATED_ERRNOS = frozenset(
    code
    for code in (
        errno.EINVAL,
        errno.EROFS,
        getattr(errno, "ENOTSUP", errno.EOPNOTSUPP),
        getattr(errno, "EOPNOTSUPP", errno.ENOTSUP),
    )
    if type(code) is int
)

_MAX_PATH_LEN = 4096
_MAX_CHECKLIST_BYTES = 2 * 1024 * 1024
_MAX_SUBPROCESS_BYTES = 65536
_MAX_SUBPROCESS_BYTES_CAP = 16 * 1024 * 1024
_MAX_TIMEOUT_SECONDS = 3600.0
_PING_TIMEOUT_SECONDS = 30.0
_LAUNCHCTL_TIMEOUT_SECONDS = 15.0
_KILL_GRACE_SECONDS = 0.2
_MAX_PREFIX_LEN = 256
_MAX_DAY_ARG_LEN = 64
_MAX_SCRUB_DEPTH = 2
_MAX_PCT_ROUNDS = 4

_REDACTED = "[REDACTED]"
_ASCII_LOWER_TRANS = str.maketrans(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
    "abcdefghijklmnopqrstuvwxyz",
)
_HEX_CHARS = frozenset("0123456789abcdefABCDEF")
_SCHEME_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+._-")
_ALPHA_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ")
_IDENT_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-")
_HOST_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-")
_IPV6_CHARS = frozenset("0123456789abcdefABCDEF:.")
_PEM_LABEL_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 _-")
_URL_HARD_STOP_CHARS = frozenset("\"'<>`{}|\\")
_ASCII_CTL_NL_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")
_ASCII_CTL_ALL_RE = re.compile(r"[\x00-\x1f\x7f]")
_STOP_RE = re.compile(r"[\x00-\x20\x7f\"'<>`{}|\\]")
_URL_BRACKET_RE = re.compile(r"[()\[\]]")
_KV_DELIM_RE = re.compile(r"[?#&;,]")
_TRUE_VALUES = frozenset(("1", "true", "yes", "on"))
_FALSE_VALUES = frozenset(("", "0", "false", "no", "off"))

_SECRET_PARAM_NAMES = frozenset((
    "access_key",
    "access_token",
    "api_key",
    "api_secret",
    "apikey",
    "auth",
    "auth_token",
    "authorization",
    "aws_access_key_id",
    "aws_secret_access_key",
    "aws_session_token",
    "bearer",
    "client_secret",
    "code",
    "connect_sid",
    "cookie",
    "credential",
    "credentials",
    "csrf_token",
    "hmac",
    "id_token",
    "jsessionid",
    "jwt",
    "key",
    "nonce",
    "oauth_signature",
    "oauth_token",
    "oauth_verifier",
    "otp",
    "pass",
    "passphrase",
    "passwd",
    "password",
    "pat",
    "phpsessid",
    "pin",
    "private_key",
    "proxy_authorization",
    "pw",
    "pwd",
    "refresh_token",
    "secret",
    "secret_access_key",
    "secret_key",
    "session",
    "session_id",
    "session_token",
    "sessionid",
    "sessid",
    "set_cookie",
    "sid",
    "sig",
    "signature",
    "token",
    "totp",
    "x_amz_credential",
    "x_amz_security_token",
    "x_amz_signature",
    "x_goog_credential",
    "x_goog_signature",
    "xsrf_token",
    "aspsessionid",
))
_SECRET_PARAM_SUFFIXES = (
    "_access_key",
    "_api_key",
    "_apikey",
    "_auth_token",
    "_credential",
    "_credentials",
    "_passwd",
    "_password",
    "_private_key",
    "_pw",
    "_secret",
    "_security_token",
    "_session_id",
    "_session_token",
    "_sessionid",
    "_signature",
    "_token",
)


def _has_bad_unicode(text: str) -> bool:
    for ch in text:
        if unicodedata.category(ch) in _BAD_UNICODE_CATS:
            return True
    return False


def _is_valid_iso_date(value: Any) -> bool:
    if type(value) is not str:
        return False
    if not _ISO_DATE_RE.match(value):
        return False
    try:
        datetime.date.fromisoformat(value)
    except ValueError:
        return False
    return True


def _validate_home_value(value: Any, source: str) -> str:
    if type(value) is not str:
        raise ValueError(f"invalid {source}: must be exact str")
    if value == "":
        raise ValueError(f"invalid {source}: empty")
    if len(value) > _MAX_PATH_LEN:
        raise ValueError(f"invalid {source}: too long")
    if _has_bad_unicode(value):
        raise ValueError(f"invalid {source}: contains control or format character")
    if not value.startswith("/"):
        raise ValueError(f"invalid {source}: must be absolute")
    if ".." in value.split("/"):
        raise ValueError(f"invalid {source}: contains parent traversal")
    return value


def _resolve_home() -> str:
    raw = os.environ.get("HOME", _MISSING)
    if raw is _MISSING:
        try:
            fallback = pwd.getpwuid(os.getuid()).pw_dir
        except (KeyError, OSError) as exc:
            raise ValueError("HOME absent and passwd lookup failed") from exc
        return _validate_home_value(fallback, "HOME fallback")
    return _validate_home_value(raw, "HOME")


def _expand_home_rel(*parts: str) -> str:
    home = _resolve_home()
    return os.path.join(home, *parts)


def _default_checklist_path() -> str:
    return _expand_home_rel(
        "ops",
        "site-private",
        "memory",
        "project_claude_code_mods_rollout.md",
    )


def _default_hermes_ping_path() -> str:
    return _expand_home_rel(".local", "bin", "hermes-ping")


def _try_default_checklist_path() -> str:
    try:
        return _default_checklist_path()
    except ValueError:
        return ""


DEFAULT = _try_default_checklist_path()


def _validate_hermes_ping_bin() -> str:
    raw = os.environ.get("HERMES_PING_BIN", _MISSING)
    if raw is _MISSING:
        return _default_hermes_ping_path()
    if type(raw) is not str:
        raise ValueError("invalid HERMES_PING_BIN: must be exact str")
    if raw == "":
        return _default_hermes_ping_path()
    if len(raw) > _MAX_PATH_LEN:
        raise ValueError("invalid HERMES_PING_BIN: too long")
    if _has_bad_unicode(raw):
        raise ValueError("invalid HERMES_PING_BIN: contains control or format character")
    if raw.strip() == "":
        raise ValueError("invalid HERMES_PING_BIN: blank")
    if raw.startswith("-"):
        raise ValueError("invalid HERMES_PING_BIN: must not start with '-'")
    if ".." in raw.split("/"):
        raise ValueError("invalid HERMES_PING_BIN: contains parent traversal")
    return raw


def _validate_checklist_ping_label() -> str:
    raw = os.environ.get("CHECKLIST_PING_LABEL", _MISSING)
    if raw is _MISSING or raw == "":
        return ""
    if type(raw) is not str:
        raise ValueError("invalid CHECKLIST_PING_LABEL: must be exact str")
    if _has_bad_unicode(raw):
        raise ValueError("invalid CHECKLIST_PING_LABEL: contains control or format character")
    if ".." in raw or not _LABEL_RE.match(raw):
        raise ValueError("invalid CHECKLIST_PING_LABEL: invalid launchd label")
    return raw


def _validate_hermes_ping_dry() -> bool:
    raw = os.environ.get("HERMES_PING_DRY", _MISSING)
    if raw is _MISSING:
        return False
    if type(raw) is not str:
        raise ValueError("invalid HERMES_PING_DRY: must be exact str")
    if _has_bad_unicode(raw):
        raise ValueError("invalid HERMES_PING_DRY: contains control or format character")
    low = raw.translate(_ASCII_LOWER_TRANS)
    if low in _TRUE_VALUES:
        return True
    if low in _FALSE_VALUES:
        return False
    raise ValueError("invalid HERMES_PING_DRY: unrecognized boolean value")


def _strip_ansi_and_controls(text: str, *, keep_newlines: bool = True) -> str:
    """Manual O(N) ECMA-48 ANSI/ESC/control/format stripper."""
    if type(text) is not str:
        raise ValueError("expected exact str")
    if text.isascii():
        ctl_re = _ASCII_CTL_NL_RE if keep_newlines else _ASCII_CTL_ALL_RE
        if not ctl_re.search(text):
            return text
    out: list[str] = []
    n = len(text)
    i = 0
    while i < n:
        ch = text[i]
        code = ord(ch)
        if code == 0x1B:
            if i + 1 >= n:
                i += 1
                continue
            nxt = text[i + 1]
            if nxt == "[":
                # 7-bit CSI: parameter (0x30-0x3F), intermediate (0x20-0x2F), final (0x40-0x7E)
                j = i + 2
                while j < n and 0x30 <= ord(text[j]) <= 0x3F:
                    j += 1
                while j < n and 0x20 <= ord(text[j]) <= 0x2F:
                    j += 1
                if j < n:
                    jc = ord(text[j])
                    if 0x40 <= jc <= 0x7E or jc in (0x18, 0x1A):
                        j += 1
                i = j
                continue
            if nxt == "]":
                # 7-bit OSC: terminated by BEL, ST (ESC \ or C1 0x9C), CAN/SUB, or new non-ST ESC
                j = i + 2
                while j < n:
                    jc = ord(text[j])
                    if jc in (0x07, 0x9C, 0x18, 0x1A):
                        j += 1
                        break
                    if jc == 0x1B:
                        if j + 1 < n and text[j + 1] == "\\":
                            j += 2
                        break
                    j += 1
                i = j
                continue
            if nxt in ("P", "X", "^", "_"):
                # 7-bit DCS / SOS / PM / APC: terminated by ST, CAN/SUB, or new non-ST ESC
                j = i + 2
                while j < n:
                    jc = ord(text[j])
                    if jc in (0x9C, 0x18, 0x1A):
                        j += 1
                        break
                    if jc == 0x1B:
                        if j + 1 < n and text[j + 1] == "\\":
                            j += 2
                        break
                    j += 1
                i = j
                continue
            if nxt in ("(", ")", "*", "+"):
                # Charset designation sequence (G0-G3)
                j = i + 2
                if j < n and 0x30 <= ord(text[j]) <= 0x7E:
                    j += 1
                i = j
                continue
            if nxt == "#":
                j = i + 2
                if j < n and 0x30 <= ord(text[j]) <= 0x39:
                    j += 1
                i = j
                continue
            if nxt == "%":
                if i + 2 < n and text[i + 2] in ("G", "@", "8"):
                    i += 3
                else:
                    i += 1
                continue
            if nxt in ("=", ">", "7", "8", "c", "D", "E", "H", "M", "N", "O", "Z", "\\"):
                i += 2
                continue
            # Preserve payload after ESC / (e.g. ESC /def -> /def) and other unknown introducers.
            i += 1
            continue
        if code == 0x9B:
            # 8-bit C1 CSI
            j = i + 1
            while j < n and 0x30 <= ord(text[j]) <= 0x3F:
                j += 1
            while j < n and 0x20 <= ord(text[j]) <= 0x2F:
                j += 1
            if j < n:
                jc = ord(text[j])
                if 0x40 <= jc <= 0x7E or jc in (0x18, 0x1A):
                    j += 1
            i = j
            continue
        if code == 0x9D:
            # 8-bit C1 OSC
            j = i + 1
            while j < n:
                jc = ord(text[j])
                if jc in (0x07, 0x9C, 0x18, 0x1A):
                    j += 1
                    break
                if jc == 0x1B:
                    if j + 1 < n and text[j + 1] == "\\":
                        j += 2
                    break
                j += 1
            i = j
            continue
        if code in (0x90, 0x98, 0x9E, 0x9F):
            # 8-bit C1 DCS / SOS / PM / APC
            j = i + 1
            while j < n:
                jc = ord(text[j])
                if jc in (0x9C, 0x18, 0x1A):
                    j += 1
                    break
                if jc == 0x1B:
                    if j + 1 < n and text[j + 1] == "\\":
                        j += 2
                    break
                j += 1
            i = j
            continue
        if code == 0x0A:
            out.append("\n" if keep_newlines else " ")
            i += 1
            continue
        if code == 0x0D:
            if keep_newlines and i + 1 < n and text[i + 1] == "\n":
                i += 1
                continue
            if not keep_newlines:
                out.append(" ")
            i += 1
            continue
        if code == 0x09:
            out.append("\t" if keep_newlines else " ")
            i += 1
            continue
        if code < 0x20 or code == 0x7F or (0x80 <= code <= 0x9F):
            i += 1
            continue
        if code == 0x2028 or code == 0x2029:
            out.append("\n" if keep_newlines else " ")
            i += 1
            continue
        if code > 0x9F:
            cat = unicodedata.category(ch)
            if cat in _BAD_UNICODE_CATS:
                i += 1
                continue
        out.append(ch)
        i += 1
    return "".join(out)


def _pct_unquote_bounded(text: str, max_rounds: int = _MAX_PCT_ROUNDS) -> tuple[str, int]:
    """Decode %XX escapes in at most max_rounds linear passes."""
    if "%" not in text or max_rounds <= 0:
        return text, 0
    cur = text
    rounds = 0
    for _ in range(max_rounds):
        if "%" not in cur:
            break
        n = len(cur)
        i = 0
        changed = False
        buf: list[str] = []
        raw_bytes = bytearray()
        while i < n:
            if cur[i] == "%" and i + 2 < n and cur[i + 1] in _HEX_CHARS and cur[i + 2] in _HEX_CHARS:
                raw_bytes.append(int(cur[i + 1:i + 3], 16))
                changed = True
                i += 3
            else:
                if raw_bytes:
                    buf.append(raw_bytes.decode("utf-8", errors="replace"))
                    raw_bytes.clear()
                next_pct = cur.find("%", i)
                if next_pct < 0:
                    buf.append(cur[i:])
                    i = n
                elif next_pct == i:
                    buf.append("%")
                    i += 1
                else:
                    buf.append(cur[i:next_pct])
                    i = next_pct
        if raw_bytes:
            buf.append(raw_bytes.decode("utf-8", errors="replace"))
        if not changed:
            break
        cur = "".join(buf)
        rounds += 1
    return cur, rounds


def _norm_param_name(name: str) -> str:
    decoded, _ = _pct_unquote_bounded(name, _MAX_PCT_ROUNDS)
    return decoded.strip().translate(_ASCII_LOWER_TRANS).replace("-", "_")


def _is_secret_param_name(raw_name: str) -> bool:
    norm = _norm_param_name(raw_name)
    if norm in _SECRET_PARAM_NAMES:
        return True
    for suffix in _SECRET_PARAM_SUFFIXES:
        if norm.endswith(suffix):
            return True
    return False


def _looks_sensitive_after_decode(text: str) -> bool:
    if "://" in text or "@" in text or "=" in text or "-----" in text:
        return True
    if "?" in text or "#" in text or ";" in text:
        return True
    low = text.translate(_ASCII_LOWER_TRANS)
    return "authorization:" in low or "begin " in low


def _scrub_pem_blocks(text: str) -> str:
    """Redact complete PEM blocks and bare '-----BEGIN ' lines in O(N)."""
    if "-----" not in text:
        return text
    low = text.translate(_ASCII_LOWER_TRANS)
    needle = "-----begin "
    first = low.find(needle)
    if first < 0:
        return text
    n = len(text)
    out: list[str] = []
    pos = 0
    end_search_from = 0
    no_more_end = False
    while pos < n:
        start = low.find(needle, pos)
        if start < 0:
            out.append(text[pos:])
            break
        out.append(text[pos:start])
        label_start = start + len(needle)
        label_limit = min(n, label_start + 80)
        j = label_start
        while j < label_limit and text[j:j + 5] != "-----" and text[j] in _PEM_LABEL_CHARS:
            j += 1
        has_full_header = j > label_start and text[j:j + 5] == "-----"
        if not has_full_header:
            nl = text.find("\n", start)
            if nl < 0:
                out.append(_REDACTED)
                pos = n
            else:
                out.append(_REDACTED)
                pos = nl
            continue
        label = text[label_start:j]
        hdr_end = j + 5
        if no_more_end:
            out.append(_REDACTED)
            pos = n
            continue
        end_search_from = max(end_search_from, hdr_end)
        end_marker = ("-----end " + label + "-----").translate(_ASCII_LOWER_TRANS)
        end_idx = low.find(end_marker, end_search_from)
        if end_idx >= 0:
            block_end = end_idx + len(end_marker)
            out.append(_REDACTED)
            end_search_from = block_end
            pos = block_end
            continue
        generic_end = low.find("-----end ", end_search_from)
        if generic_end >= 0:
            ge_label = generic_end + 9
            ge_limit = min(n, ge_label + 80)
            k = ge_label
            while k < ge_limit and text[k:k + 5] != "-----" and text[k] in _PEM_LABEL_CHARS:
                k += 1
            if k > ge_label and text[k:k + 5] == "-----":
                block_end = k + 5
                out.append(_REDACTED)
                end_search_from = block_end
                pos = block_end
                continue
        no_more_end = True
        out.append(_REDACTED)
        pos = n
    return "".join(out)


def _scan_quoted_end(text: str, quote_pos: int, quote_ch: str) -> int:
    """Return index right after matching unescaped closing quote, or len(text)."""
    n = len(text)
    i = quote_pos + 1
    while i < n:
        ch = text[i]
        if ch == "\\":
            i += 2
            continue
        if ch == quote_ch:
            return i + 1
        if ch == "\n":
            return i
        i += 1
    return n


def _scrub_auth_headers(text: str) -> str:
    """Redact Authorization and Proxy-Authorization header values in O(N)."""
    low = text.translate(_ASCII_LOWER_TRANS)
    needle = "authorization"
    first = low.find(needle)
    if first < 0:
        return text
    n = len(text)
    out: list[str] = []
    pos = 0
    while pos < n:
        idx = low.find(needle, pos)
        if idx < 0:
            out.append(text[pos:])
            break
        hdr_start = idx
        if idx >= 6 and low[idx - 6:idx] == "proxy-":
            hdr_start = idx - 6
        if hdr_start > 0 and text[hdr_start - 1] in _IDENT_CHARS:
            out.append(text[pos:idx + len(needle)])
            pos = idx + len(needle)
            continue
        after_name = idx + len(needle)
        quote_ch = ""
        if (
            hdr_start > 0
            and text[hdr_start - 1] in ("\"", "'")
            and after_name < n
            and text[after_name] == text[hdr_start - 1]
        ):
            quote_ch = text[hdr_start - 1]
            after_name += 1
        scan = after_name
        while scan < n and text[scan] in (" ", "\t"):
            scan += 1
        if scan >= n or text[scan] != ":":
            out.append(text[pos:after_name])
            pos = after_name
            continue
        colon_pos = scan
        val_start = colon_pos + 1
        while val_start < n and text[val_start] in (" ", "\t"):
            val_start += 1
        if quote_ch and val_start < n and text[val_start] == quote_ch:
            end_q = _scan_quoted_end(text, val_start, quote_ch)
            if end_q > val_start + 1 and text[end_q - 1] == quote_ch:
                inner = text[val_start + 1:end_q - 1]
                out.append(text[pos:val_start + 1])
                if inner == "" or inner == _REDACTED:
                    out.append(inner)
                else:
                    out.append(_REDACTED)
                out.append(quote_ch)
                pos = end_q
                continue
        if val_start >= n or text[val_start] == "\n":
            out.append(text[pos:val_start])
            pos = val_start
            continue
        val_end = text.find("\n", val_start)
        if val_end < 0:
            val_end = n
        else:
            # Consume RFC-style folded continuation lines only after trailing ',' or '\\'.
            while val_end < n:
                line_tail = text[val_start:val_end].rstrip(" \t")
                if not line_tail or line_tail[-1] not in (",", "\\"):
                    break
                cont_start = val_end + 1
                if cont_start >= n or text[cont_start] not in (" ", "\t"):
                    break
                next_nl = text.find("\n", cont_start)
                if next_nl < 0:
                    val_end = n
                    break
                if text[cont_start:next_nl].strip(" \t") == "":
                    break
                val_end = next_nl
        raw_val = text[val_start:val_end].rstrip(" \t")
        out.append(text[pos:val_start])
        if raw_val == "" or raw_val == _REDACTED:
            out.append(text[val_start:val_end])
        else:
            trailing = text[val_start + len(raw_val):val_end]
            out.append(_REDACTED)
            out.append(trailing)
        pos = val_end
    return "".join(out)


def _is_valid_host_part(host_part: str) -> bool:
    if not host_part:
        return False
    if host_part.startswith("["):
        rb = host_part.find("]")
        if rb < 2:
            return False
        inner = host_part[1:rb]
        if ":" not in inner:
            return False
        for ch in inner:
            if ch not in _IPV6_CHARS:
                return False
        rest = host_part[rb + 1:]
        if not rest:
            return True
        if not rest.startswith(":"):
            return False
        port = rest[1:]
        if not port or len(port) > 5 or not port.isascii() or not port.isdigit():
            return False
        return 1 <= int(port) <= 65535
    if ":" in host_part:
        colon = host_part.find(":")
        if host_part.find(":", colon + 1) >= 0:
            return False
        name = host_part[:colon]
        port = host_part[colon + 1:]
        if not port or len(port) > 5 or not port.isascii() or not port.isdigit():
            return False
        if not (1 <= int(port) <= 65535):
            return False
    else:
        name = host_part
    if not name or name.startswith("-") or name.endswith("-") or ".." in name:
        return False
    for ch in name:
        if ch not in _HOST_CHARS:
            return False
    return True


def _is_host_or_hostport(cand: str) -> bool:
    if not cand or cand.startswith(":") or cand.endswith(":"):
        return False
    slash = cand.find("/")
    if slash < 0:
        return _is_valid_host_part(cand)
    host_part = cand[:slash]
    rest = cand[slash:]
    if ":" in rest:
        return False
    return _is_valid_host_part(host_part)


def _find_scheme_positions(text: str) -> list[tuple[int, int]]:
    """Return sorted disjoint (scheme_start, sep_pos) pairs for '<scheme>://'."""
    out: list[tuple[int, int]] = []
    pos = 0
    min_start = 0
    while True:
        sep = text.find("://", pos)
        if sep < 0:
            break
        start = sep
        while start > min_start and text[start - 1] in _SCHEME_CHARS:
            start -= 1
        while start < sep and text[start] not in _ALPHA_CHARS:
            start += 1
        if start < sep:
            out.append((start, sep))
        min_start = sep + 3
        pos = sep + 3
    return out


def _param_before_scheme_is_secret(text: str, scheme_start: int) -> bool:
    if scheme_start <= 0 or text[scheme_start - 1] != "=":
        return False
    eq_pos = scheme_start - 1
    k = eq_pos
    while k > 0 and text[k - 1] not in ("?", "&", ";", "#", ",", " ", "\t", "\n", "\r"):
        k -= 1
    return _is_secret_param_name(text[k:eq_pos])


def _scrub_secret_value(raw_val: str, depth: int) -> str:
    if raw_val == "" or raw_val == _REDACTED:
        return raw_val
    if "%" not in raw_val:
        return raw_val
    decoded, rounds = _pct_unquote_bounded(raw_val, _MAX_PCT_ROUNDS)
    if rounds == 0 or not _looks_sensitive_after_decode(decoded):
        return raw_val
    if depth >= _MAX_SCRUB_DEPTH:
        return _REDACTED
    scrubbed = _scrub_secrets(_strip_ansi_and_controls(decoded, keep_newlines=True), depth + 1)
    if scrubbed != decoded:
        return scrubbed
    return raw_val


def _scrub_matrix_params(segment: str, depth: int) -> str:
    if ";" not in segment:
        return _scrub_secret_value(segment, depth) if "%" in segment else segment
    out: list[str] = []
    n = len(segment)
    first_semi = segment.find(";")
    prefix = segment[:first_semi]
    out.append(_scrub_secret_value(prefix, depth) if "%" in prefix else prefix)
    pos = first_semi
    while pos < n:
        out.append(";")
        val_start = pos + 1
        next_semi = segment.find(";", val_start)
        next_slash = segment.find("/", val_start)
        if next_semi < 0 and next_slash < 0:
            end = n
        elif next_semi < 0:
            end = next_slash
        elif next_slash < 0:
            end = next_semi
        else:
            end = min(next_slash, next_semi)
        part = segment[val_start:end]
        eq = part.find("=")
        if eq >= 0:
            raw_k = part[:eq]
            raw_v = part[eq + 1:]
            if _is_secret_param_name(raw_k):
                out.append(raw_k)
                out.append("=")
                out.append("" if raw_v == "" else _REDACTED)
            else:
                new_v = _scrub_secret_value(raw_v, depth)
                out.append(raw_k)
                out.append("=")
                out.append(new_v)
        else:
            out.append(_scrub_secret_value(part, depth))
        if end < n and segment[end] == "/":
            next_after_slash = segment.find(";", end + 1)
            if next_after_slash < 0:
                rest = segment[end:]
                out.append(_scrub_secret_value(rest, depth) if "%" in rest else rest)
                break
            mid = segment[end:next_after_slash]
            out.append(_scrub_secret_value(mid, depth) if "%" in mid else mid)
            pos = next_after_slash
        else:
            pos = end
    return "".join(out)


def _scrub_kv_pairs(text: str, depth: int) -> str:
    """Scrub query/fragment/bare k=v pairs delimited by '?', '#', '&', ';', ','."""
    out: list[str] = []
    n = len(text)
    pos = 0
    delim_search = _KV_DELIM_RE.search
    secret_names = _SECRET_PARAM_NAMES
    lower_trans = _ASCII_LOWER_TRANS
    while pos < n:
        m = delim_search(text, pos)
        end = m.start() if m is not None else n
        if end == pos:
            out.append(text[pos])
            pos += 1
            continue
        part = text[pos:end]
        eq = part.find("=")
        if eq >= 0:
            raw_k = part[:eq]
            raw_v = part[eq + 1:]
            if "%" not in raw_k:
                norm_k = raw_k.strip().translate(lower_trans).replace("-", "_")
                is_sec = norm_k in secret_names
                if not is_sec and "_" in norm_k:
                    for suffix in _SECRET_PARAM_SUFFIXES:
                        if norm_k.endswith(suffix):
                            is_sec = True
                            break
            else:
                is_sec = _is_secret_param_name(raw_k)
            if is_sec:
                out.append(raw_k)
                out.append("=")
                out.append("" if raw_v == "" else _REDACTED)
            else:
                if raw_v.startswith("//") and "@" in raw_v:
                    new_v = "//" + _scrub_url_head(raw_v[2:], has_scheme=True, depth=depth)
                elif "%" in raw_v:
                    new_v = _scrub_secret_value(raw_v, depth)
                else:
                    new_v = raw_v
                out.append(raw_k)
                out.append("=")
                out.append(new_v)
        else:
            out.append(_scrub_secret_value(part, depth) if "%" in part else part)
        if m is not None:
            out.append(text[end])
            pos = end + 1
        else:
            pos = n
    return "".join(out)


def _find_prev_non_slash_at(segment: str, limit: int) -> int:
    pos = limit
    while pos > 0:
        idx = segment.rfind("@", 0, pos)
        if idx < 0:
            return -1
        if idx == 0 or segment[idx - 1] != "/":
            return idx
        pos = idx
    return -1


def _scrub_url_head(head: str, *, has_scheme: bool, depth: int) -> str:
    """Scrub userinfo/authority and matrix params in the pre-'?'/'#' portion of a URL or token."""
    last_at = head.rfind("@")
    if last_at < 0:
        if has_scheme:
            return _scrub_matrix_params(head, depth)
        if ";" in head:
            first_semi = head.find(";")
            return head[:first_semi] + _scrub_matrix_params(head[first_semi:], depth)
        if "=" in head:
            return _scrub_kv_pairs(head, depth)
        return _scrub_secret_value(head, depth)

    if last_at == 0:
        if has_scheme:
            return _REDACTED + "@" + _scrub_matrix_params(head[1:], depth)
        return _scrub_matrix_params(head, depth) if ";" in head else head

    prev_ch = head[last_at - 1]
    before = head[:last_at]
    after = head[last_at + 1:]
    after_host = after.split("/", 1)[0]

    if prev_ch != "/":
        if before == _REDACTED:
            return before + "@" + _scrub_matrix_params(after, depth)
        if has_scheme:
            return _REDACTED + "@" + _scrub_matrix_params(after, depth)
        is_bare_cred = ":" in before or "/" in before or "@" in before
        if is_bare_cred:
            is_version_pin = (
                ":" not in before
                and "@" not in before
                and not before.startswith("//")
                and "=//" not in before
                and after_host != ""
                and not any(ch in _ALPHA_CHARS for ch in after_host)
            )
            if not is_version_pin:
                return _REDACTED + "@" + _scrub_matrix_params(after, depth)
        return before + "@" + _scrub_matrix_params(after, depth)

    # Slash immediately before '@': preserve host[:port]/@handle while scrubbing creds/earlier '@'.
    cand = before.rstrip("/")
    if cand == _REDACTED:
        return before + "@" + _scrub_matrix_params(after, depth)
    prev_non_slash_at = _find_prev_non_slash_at(before, len(before))
    if prev_non_slash_at >= 0:
        prefix = before[:prev_non_slash_at]
        tail_before = before[prev_non_slash_at:]
        if prefix == _REDACTED:
            return before + "@" + _scrub_matrix_params(after, depth)
        return _REDACTED + tail_before + "@" + _scrub_matrix_params(after, depth)
    if cand and not _is_host_or_hostport(cand) and ":" in cand:
        return _REDACTED + "@" + _scrub_matrix_params(after, depth)
    return before + "@" + _scrub_matrix_params(after, depth)


def _split_qh(text: str) -> int:
    q = text.find("?")
    h = text.find("#")
    if q < 0:
        return h
    if h < 0:
        return q
    return min(h, q)


def _scrub_url(text: str, scheme_start: int, sep_pos: int, url_end: int, depth: int) -> str:
    scheme = text[scheme_start:sep_pos]
    rest = text[sep_pos + 3:url_end]
    qh = _split_qh(rest)
    if qh < 0:
        head = rest
        tail = ""
    else:
        head = rest[:qh]
        tail = rest[qh:]
    if head.startswith("@"):
        return _REDACTED + "@" + _scrub_matrix_params(head[1:], depth) + _scrub_kv_pairs(tail, depth)
    scrubbed_head = _scrub_url_head(head, has_scheme=True, depth=depth)
    scrubbed_tail = _scrub_kv_pairs(tail, depth) if tail else ""
    return scheme + "://" + scrubbed_head + scrubbed_tail


def _scrub_gap_token(tok: str, depth: int) -> str:
    qh = _split_qh(tok)
    if qh < 0:
        return _scrub_url_head(tok, has_scheme=False, depth=depth)
    head = tok[:qh]
    tail = tok[qh:]
    scrubbed_head = _scrub_url_head(head, has_scheme=False, depth=depth) if head else ""
    scrubbed_tail = _scrub_kv_pairs(tail, depth)
    return scrubbed_head + scrubbed_tail


def _scrub_gap(text: str, start: int, end: int, depth: int) -> str:
    out: list[str] = []
    pos = start
    stop_search = _STOP_RE.search
    while pos < end:
        m = stop_search(text, pos, end)
        tok_end = m.start() if m is not None else end
        if tok_end > pos:
            out.append(_scrub_gap_token(text[pos:tok_end], depth))
        if m is not None:
            out.append(text[tok_end])
            pos = tok_end + 1
        else:
            pos = end
    return "".join(out)


def _find_url_end(
    text: str,
    auth_start: int,
    limit: int,
    next_stop: int,
    next_bracket: int,
) -> tuple[int, int, int]:
    """Return (url_end, cached_next_stop, cached_next_bracket) respecting () and []."""
    n = len(text)
    if next_stop < auth_start:
        m = _STOP_RE.search(text, auth_start)
        next_stop = m.start() if m is not None else n
    hard_limit = min(limit, next_stop)
    if next_bracket < auth_start:
        bm = _URL_BRACKET_RE.search(text, auth_start)
        next_bracket = bm.start() if bm is not None else n
    if next_bracket >= hard_limit:
        return hard_limit, next_stop, next_bracket
    paren_depth = 0
    bracket_depth = 0
    pos = next_bracket
    br_search = _URL_BRACKET_RE.search
    while pos < hard_limit:
        ch = text[pos]
        if ch == "(":
            paren_depth += 1
        elif ch == ")":
            if paren_depth == 0:
                return pos, next_stop, pos
            paren_depth -= 1
        elif ch == "[":
            bracket_depth += 1
        elif ch == "]":
            if bracket_depth == 0:
                return pos, next_stop, pos
            bracket_depth -= 1
        bm = br_search(text, pos + 1, hard_limit)
        if bm is None:
            next_bracket = -1
            break
        pos = bm.start()
        next_bracket = pos
    return hard_limit, next_stop, next_bracket


def _scrub_urls_and_tokens(text: str, depth: int) -> str:
    schemes = _find_scheme_positions(text)
    if not schemes:
        return _scrub_gap(text, 0, len(text), depth)
    n = len(text)
    n_schemes = len(schemes)
    out: list[str] = []
    pos = 0
    s_ptr = 0
    next_stop = -1
    next_bracket = -1
    while s_ptr < n_schemes:
        scheme_start, sep_pos = schemes[s_ptr]
        if scheme_start < pos:
            s_ptr += 1
            continue
        # Preserve secret-key=scheme://... intact for query scrubber instead of splitting.
        if _param_before_scheme_is_secret(text, scheme_start):
            s_ptr += 1
            continue
        if scheme_start > pos:
            out.append(_scrub_gap(text, pos, scheme_start, depth))
        next_s = s_ptr + 1
        limit = n
        while next_s < n_schemes:
            ns_start, ns_sep = schemes[next_s]
            if _param_before_scheme_is_secret(text, ns_start):
                next_s += 1
                continue
            prev_ch = text[ns_start - 1] if ns_start > 0 else " "
            # Keep embedded 'usr://@' inside an enclosing URL so outer URL scrubs idempotently.
            if (
                prev_ch not in (",", ";")
                and ord(prev_ch) > 0x20
                and prev_ch not in _URL_HARD_STOP_CHARS
                and text[ns_sep:ns_sep + 4] == "://@"
            ):
                next_s += 1
                continue
            limit = ns_start - 1 if prev_ch in (",", ";") else ns_start
            break
        url_end, next_stop, next_bracket = _find_url_end(
            text, sep_pos + 3, limit, next_stop, next_bracket
        )
        out.append(_scrub_url(text, scheme_start, sep_pos, url_end, depth))
        pos = url_end
        s_ptr = next_s
    if pos < n:
        out.append(_scrub_gap(text, pos, n, depth))
    return "".join(out)


def _scrub_secrets(text: str, depth: int = 0) -> str:
    if not text:
        return text
    cur = _scrub_pem_blocks(text)
    cur = _scrub_auth_headers(cur)
    cur = _scrub_urls_and_tokens(cur, depth)
    return cur


def sanitize_text(text: str) -> str:
    """Strip ANSI/controls and redact PEM blocks, auth headers, and URL/param secrets."""
    if type(text) is not str:
        text = str(text)
    stripped = _strip_ansi_and_controls(text, keep_newlines=True)
    return _scrub_secrets(stripped, 0)


def sanitize_line(text: str) -> str:
    """Single-line variant of sanitize_text suitable for ping and error output."""
    if type(text) is not str:
        text = str(text)
    stripped = _strip_ansi_and_controls(text, keep_newlines=False)
    scrubbed = _scrub_secrets(stripped, 0)
    return scrubbed.strip()


def _sanitize_json_value(value: Any) -> Any:
    vtype = type(value)
    if vtype is str:
        return sanitize_text(value)
    if vtype is list:
        return [_sanitize_json_value(item) for item in value]
    if vtype is dict:
        return {k: _sanitize_json_value(v) for k, v in value.items()}
    return value


def _validate_timeout(timeout: Any) -> float:
    if type(timeout) is not int and type(timeout) is not float:
        raise ValueError("timeout must be exact int or float")
    try:
        val = float(timeout)
    except (OverflowError, ValueError) as exc:
        raise ValueError("timeout out of float range") from exc
    if not math.isfinite(val) or val <= 0.0 or val > _MAX_TIMEOUT_SECONDS:
        raise ValueError("timeout must be finite and within (0, 3600]")
    return val


def _kill_process_group(proc: subprocess.Popen, sig: int) -> None:
    if proc.pid > 0:
        try:
            os.killpg(proc.pid, sig)
        except (ProcessLookupError, PermissionError, OSError):
            pass


def _close_stream_quietly(stream: Any) -> None:
    if stream is not None:
        try:
            stream.close()
        except OSError:
            pass


def _run_bounded(
    argv: Sequence[str],
    *,
    timeout: float = _PING_TIMEOUT_SECONDS,
    max_bytes: int = _MAX_SUBPROCESS_BYTES,
) -> dict[str, Any]:
    """Run argv in a new session with combined byte cap, deadline, killpg, and reap.

    Neither bin/hermes-ping nor launchctl bootout accepts '--' as an option terminator;
    callers validate message prefixes and launchd labels before calling this helper.
    """
    timeout_val = _validate_timeout(timeout)
    if type(max_bytes) is not int or max_bytes <= 0 or max_bytes > _MAX_SUBPROCESS_BYTES_CAP:
        raise ValueError("max_bytes must be an exact int within allowed bounds")
    if type(argv) is not list and type(argv) is not tuple:
        raise ValueError("argv must be a list or tuple")
    if not argv:
        raise ValueError("argv must not be empty")
    cmd: list[str] = []
    for item in argv:
        if type(item) is not str:
            raise ValueError("argv entries must be exact str")
        if "\x00" in item:
            raise ValueError("argv entries must not contain NUL")
        cmd.append(item)
    if cmd[0] == "" or _has_bad_unicode(cmd[0]):
        raise ValueError("executable must be non-empty without control characters")

    proc = subprocess.Popen(
        cmd,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        start_new_session=True,
        close_fds=True,
    )
    if proc.stdout is None or proc.stderr is None:
        _kill_process_group(proc, signal.SIGKILL)
        _close_stream_quietly(proc.stdout)
        _close_stream_quietly(proc.stderr)
        try:
            proc.wait(timeout=1.0)
        except subprocess.TimeoutExpired:
            pass
        raise RuntimeError("subprocess stdout/stderr pipe unavailable")

    stdout_chunks: list[bytes] = []
    stderr_chunks: list[bytes] = []
    total_bytes = 0
    truncated = False
    timed_out = False
    deadline = time.monotonic() + timeout_val
    sel = selectors.DefaultSelector()
    try:
        for stream, bucket in ((proc.stdout, stdout_chunks), (proc.stderr, stderr_chunks)):
            fd = stream.fileno()
            os.set_blocking(fd, False)
            sel.register(fd, selectors.EVENT_READ, data=bucket)
        while sel.get_map():
            remaining_time = deadline - time.monotonic()
            if remaining_time <= 0.0:
                timed_out = True
                break
            try:
                events = sel.select(timeout=remaining_time)
            except InterruptedError:
                continue
            if not events:
                timed_out = True
                break
            for key, _ in events:
                remaining_bytes = max_bytes - total_bytes
                read_size = min(8192, remaining_bytes + 1)
                try:
                    chunk = os.read(key.fd, read_size)
                except BlockingIOError:
                    continue
                except OSError:
                    sel.unregister(key.fd)
                    continue
                if not chunk:
                    sel.unregister(key.fd)
                    continue
                if len(chunk) > remaining_bytes:
                    if remaining_bytes > 0:
                        key.data.append(chunk[:remaining_bytes])
                        total_bytes += remaining_bytes
                    truncated = True
                    break
                key.data.append(chunk)
                total_bytes += len(chunk)
            if truncated:
                break
    finally:
        try:
            sel.close()
        except OSError:
            pass
        _close_stream_quietly(proc.stdout)
        _close_stream_quietly(proc.stderr)

    if timed_out or truncated:
        _kill_process_group(proc, signal.SIGTERM)
        try:
            proc.wait(timeout=_KILL_GRACE_SECONDS)
        except subprocess.TimeoutExpired:
            _kill_process_group(proc, signal.SIGKILL)
            try:
                proc.wait(timeout=1.0)
            except subprocess.TimeoutExpired:
                pass
    else:
        wait_remaining = max(0.0, deadline - time.monotonic())
        try:
            proc.wait(timeout=wait_remaining)
        except subprocess.TimeoutExpired:
            timed_out = True
            _kill_process_group(proc, signal.SIGTERM)
            try:
                proc.wait(timeout=_KILL_GRACE_SECONDS)
            except subprocess.TimeoutExpired:
                _kill_process_group(proc, signal.SIGKILL)
                try:
                    proc.wait(timeout=1.0)
                except subprocess.TimeoutExpired:
                    pass

    return {
        "returncode": proc.returncode,
        "stdout": b"".join(stdout_chunks),
        "stderr": b"".join(stderr_chunks),
        "timed_out": timed_out,
        "truncated": truncated,
    }


def _fsync_dir_tolerating(dir_fd: int) -> None:
    try:
        os.fsync(dir_fd)
    except OSError as exc:
        if exc.errno not in _FSYNC_TOLERATED_ERRNOS:
            raise


def _open_macos_root_alias(root_fd: int, part: str, dir_flags: int) -> int:
    """Safely traverse macOS root symlinks (/var, /tmp, /etc -> private/<part>)."""
    if part not in _MACOS_ROOT_ALIASES:
        raise PermissionError("disallowed macOS root alias")
    st = os.lstat(part, dir_fd=root_fd)
    if not stat.S_ISLNK(st.st_mode):
        return os.open(part, dir_flags, dir_fd=root_fd)
    if st.st_uid != 0:
        raise PermissionError(f"root alias /{part} is not owned by root")
    target = os.readlink(part, dir_fd=root_fd)
    if target not in (f"private/{part}", f"/private/{part}"):
        raise OSError(errno.ELOOP, f"unexpected root alias target for /{part}")
    private_fd = os.open("private", dir_flags, dir_fd=root_fd)
    try:
        p_st = os.fstat(private_fd)
        if not stat.S_ISDIR(p_st.st_mode) or p_st.st_uid != 0 or (p_st.st_mode & 0o022) != 0:
            raise PermissionError("unsafe /private directory metadata")
        target_fd = os.open(part, dir_flags, dir_fd=private_fd)
    finally:
        os.close(private_fd)
    try:
        t_st = os.fstat(target_fd)
        if not stat.S_ISDIR(t_st.st_mode) or t_st.st_uid != 0:
            raise PermissionError(f"unsafe /private/{part} directory metadata")
        mode_bits = t_st.st_mode & 0o7777
        if part == "tmp":
            if (mode_bits & 0o022) != 0 and mode_bits != 0o1777:
                raise PermissionError("unsafe /private/tmp mode")
        else:
            if (mode_bits & 0o022) != 0:
                raise PermissionError(f"unsafe /private/{part} mode")
    except BaseException:
        os.close(target_fd)
        raise
    return target_fd


def _read_checklist_text(path: str, max_bytes: int = _MAX_CHECKLIST_BYTES) -> str:
    """Read a regular UTF-8 checklist file via dir_fd + O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC."""
    if type(path) is not str:
        raise ValueError("checklist path must be exact str")
    if path == "" or len(path) > _MAX_PATH_LEN:
        raise ValueError("invalid checklist path length")
    if _has_bad_unicode(path):
        raise ValueError("checklist path contains control or format character")
    if path.endswith("/"):
        raise IsADirectoryError(errno.EISDIR, "checklist path must be a file")
    if type(max_bytes) is not int or max_bytes <= 0:
        raise ValueError("max_bytes must be a positive exact int")

    nofollow = getattr(os, "O_NOFOLLOW", 0)
    nonblock = getattr(os, "O_NONBLOCK", 0)
    cloexec = getattr(os, "O_CLOEXEC", 0)
    dir_flags = os.O_RDONLY | os.O_DIRECTORY | nofollow | nonblock | cloexec
    file_flags = os.O_RDONLY | nofollow | nonblock | cloexec

    is_abs = path.startswith("/")
    raw_parts = [p for p in path.split("/") if p not in ("", ".")]
    if not raw_parts:
        raise IsADirectoryError(errno.EISDIR, "checklist path must be a file")

    base = "/" if is_abs else "."
    cur_fd = os.open(base, dir_flags)
    try:
        at_root = is_abs
        for part in raw_parts[:-1]:
            if at_root and sys.platform == "darwin" and part in _MACOS_ROOT_ALIASES:
                next_fd = _open_macos_root_alias(cur_fd, part, dir_flags)
            else:
                next_fd = os.open(part, dir_flags, dir_fd=cur_fd)
            try:
                nst = os.fstat(next_fd)
                if not stat.S_ISDIR(nst.st_mode):
                    raise NotADirectoryError(errno.ENOTDIR, "path component is not a directory")
            except BaseException:
                os.close(next_fd)
                raise
            os.close(cur_fd)
            cur_fd = next_fd
            if part != "..":
                at_root = False
        _fsync_dir_tolerating(cur_fd)
        leaf = raw_parts[-1]
        if leaf == "..":
            raise IsADirectoryError(errno.EISDIR, "checklist path must be a file")
        file_fd = os.open(leaf, file_flags, dir_fd=cur_fd)
        try:
            fst = os.fstat(file_fd)
            if not stat.S_ISREG(fst.st_mode):
                raise OSError(errno.EINVAL, "checklist path is not a regular file")
            if fst.st_size > max_bytes:
                raise ValueError("checklist file exceeds size limit")
            chunks: list[bytes] = []
            total = 0
            while True:
                remaining = max_bytes - total
                chunk = os.read(file_fd, min(65536, remaining + 1))
                if not chunk:
                    break
                total += len(chunk)
                if total > max_bytes:
                    raise ValueError("checklist file exceeds size limit")
                chunks.append(chunk)
        finally:
            os.close(file_fd)
    finally:
        os.close(cur_fd)
    return b"".join(chunks).decode("utf-8", errors="strict")


def _split_use_section(body: str) -> tuple[str, str]:
    m = _USE_SPLIT_RE.search(body)
    if not m:
        return body.strip(), ""
    return body[:m.start()].strip(), body[m.end():].strip()


def names(text: str) -> list[str]:
    """Command and plugin names in backticks: `/radar`, `agent-radar@mkt` -> agent-radar."""
    if type(text) is not str:
        raise ValueError("names input must be exact str")
    out: list[str] = []
    pos = 0
    n = len(text)
    while pos < n:
        start = text.find("`", pos)
        if start < 0:
            break
        end = text.find("`", start + 1)
        if end < 0:
            break
        if end == start + 1:
            pos = end
            continue
        tok = text[start + 1:end].strip()
        pos = end + 1
        if tok.startswith("/") and len(tok) > 1 and "/" not in tok[1:]:
            name = tok
        elif "@" in tok and "/" not in tok and " " not in tok:
            name = tok.split("@", 1)[0]
        elif tok.startswith(KEEP_PREFIXES):
            name = tok
        else:
            continue
        if name not in out:
            out.append(name)
    return out


def parse(path: str) -> list[dict[str, Any]]:
    content = _read_checklist_text(path)
    days: list[dict[str, Any]] = []
    for line in content.split("\n"):
        m = LINE.match(line)
        if not m:
            continue
        raw_date = m.group("date")
        date_val = raw_date if (raw_date is not None and _is_valid_iso_date(raw_date)) else None
        body = m.group("body")
        install, use = _split_use_section(body)
        if install.translate(_ASCII_LOWER_TRANS).startswith("install "):
            install = install[len("install "):]
        if body.startswith("**Use only:**"):
            install = ""
            if use == "":
                use = body
        days.append({
            "day": m.group("day"),
            "done": m.group("tick") == "x",
            "date": date_val,
            "install": install,
            "use": use,
            "names": names(body),
            "raw": body,
        })
    return days


def last_recap(days: list[dict[str, Any]], today: str) -> dict[str, Any] | None:
    if type(days) is not list:
        raise ValueError("days must be exact list")
    if not _is_valid_iso_date(today):
        raise ValueError("today must be a valid YYYY-MM-DD date")
    before = [
        d for d in days
        if type(d) is dict and d.get("done") is True and _is_valid_iso_date(d.get("date")) and d["date"] < today
    ]
    if not before:
        return None
    date = max(d["date"] for d in before)
    group = [d for d in before if d["date"] == date]
    merged: list[str] = []
    for d in group:
        d_names = d.get("names")
        if type(d_names) is list:
            for nm in d_names:
                if type(nm) is str and nm not in merged:
                    merged.append(nm)
    return {"date": date, "days": [d["day"] for d in group], "names": merged}


def pick(days: list[dict[str, Any]], today: str) -> dict[str, Any]:
    if type(days) is not list:
        raise ValueError("days must be exact list")
    if not _is_valid_iso_date(today):
        raise ValueError("today must be a valid YYYY-MM-DD date")
    done_today = [
        d for d in days
        if type(d) is dict and d.get("done") is True and _is_valid_iso_date(d.get("date")) and d["date"] == today
    ]
    if done_today:
        first = dict(done_today[0], mode="repeat")
        first["also"] = [{"day": d["day"], "names": d["names"]} for d in done_today[1:]]
        return first
    todo = [d for d in days if type(d) is dict and d.get("done") is False]
    if todo:
        return dict(todo[0], mode="new", also=[])
    return {"mode": "done", "day": None, "message": "every day is ticked", "also": []}


def ping(prefix: str, result: dict[str, Any]) -> None:
    if type(prefix) is not str:
        raise ValueError("ping prefix must be exact str")
    if len(prefix) > _MAX_PREFIX_LEN:
        raise ValueError("ping prefix too long")
    if type(result) is not dict:
        raise ValueError("result must be exact dict")

    hp = _validate_hermes_ping_bin()
    label = _validate_checklist_ping_label()
    dry = _validate_hermes_ping_dry()
    safe_prefix = sanitize_line(prefix)
    safe_label = sanitize_line(label)

    if result.get("mode") == "done":
        msg = f"{safe_prefix} every day is ticked; reminder job {safe_label} stops now"
    else:
        day_val = result.get("day")
        also_val = result.get("also")
        also_days = [
            sanitize_line(a["day"])
            for a in (also_val if type(also_val) is list else [])
            if type(a) is dict and type(a.get("day")) is str
        ]
        days = "+".join([sanitize_line(day_val if type(day_val) is str else "")] + also_days)
        raw_item = result.get("raw")
        item = (raw_item if type(raw_item) is str else "").replace("**", "")
        item = sanitize_line(item)
        if len(item) > 300:
            item = item[:297] + "..."
        again = " (already done today; /teach repeats it)" if result.get("mode") == "repeat" else ""
        msg = f"{safe_prefix} Day {days}{again} — {item}"
        last = result.get("last")
        if type(last) is dict:
            last_names = last.get("names")
            last_days = last.get("days")
            last_date = last.get("date")
            if type(last_names) is list and last_names:
                clean_names = [sanitize_line(x) for x in last_names if type(x) is str]
                clean_days = [
                    sanitize_line(x)
                    for x in (last_days if type(last_days) is list else [])
                    if type(x) is str
                ]
                clean_date = sanitize_line(last_date if type(last_date) is str else "")
                msg += f" | Last time (Day {'+'.join(clean_days)}, {clean_date}): {', '.join(clean_names)}"

    msg = sanitize_line(msg)
    if msg == "" or msg.startswith("-"):
        raise ValueError("ping message must be non-empty and must not start with '-'")

    if dry:
        print(msg)
    else:
        res = _run_bounded([hp, msg], timeout=_PING_TIMEOUT_SECONDS, max_bytes=_MAX_SUBPROCESS_BYTES)
        if res["timed_out"] or res["truncated"] or res["returncode"] != 0:
            err_detail = res["stderr"].decode("utf-8", errors="replace")
            if err_detail:
                err_detail = f": {sanitize_line(err_detail)[:200]}"
            status = "timed out" if res["timed_out"] else ("output truncated" if res["truncated"] else f"rc={res['returncode']}")
            print(f"hermes-ping warning ({status}){err_detail}", file=sys.stderr)

    if result.get("mode") == "done" and label and not dry:
        uid = os.getuid()
        if type(uid) is not int or uid < 0:
            raise ValueError("invalid uid")
        _run_bounded(
            ["launchctl", "bootout", f"gui/{uid}/{label}"],
            timeout=_LAUNCHCTL_TIMEOUT_SECONDS,
            max_bytes=_MAX_SUBPROCESS_BYTES,
        )


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--file", default=None)
    ap.add_argument("--today", default=datetime.date.today().isoformat())
    g = ap.add_mutually_exclusive_group()
    g.add_argument("--day")
    g.add_argument("--list", action="store_true")
    g.add_argument("--ping", metavar="PREFIX")
    a = ap.parse_args()

    if not _is_valid_iso_date(a.today):
        sys.exit(f"invalid --today date: {sanitize_line(a.today)}")
    if a.day is not None and (
        type(a.day) is not str or len(a.day) > _MAX_DAY_ARG_LEN or _has_bad_unicode(a.day)
    ):
        sys.exit("invalid --day argument")
    if a.ping is not None and (type(a.ping) is not str or len(a.ping) > _MAX_PREFIX_LEN):
        sys.exit("invalid --ping prefix")

    try:
        checklist_path = _default_checklist_path() if a.file is None else a.file
    except ValueError as exc:
        sys.exit(f"invalid configuration: {sanitize_line(str(exc))}")

    try:
        days = parse(checklist_path)
    except FileNotFoundError:
        if a.ping is not None:
            try:
                ping(a.ping, {"mode": "done", "day": None, "also": []})
            except (OSError, ValueError, RuntimeError) as exc:
                sys.exit(f"ping failed: {sanitize_line(str(exc))}")
        sys.exit(f"checklist missing: {sanitize_line(checklist_path)}")
    except (OSError, ValueError, UnicodeDecodeError) as exc:
        sys.exit(f"checklist error: {sanitize_line(str(exc))}")

    if a.list:
        json.dump(_sanitize_json_value(days), sys.stdout, indent=1, ensure_ascii=False)
        print()
        return
    if a.day:
        hit = [d for d in days if d["day"] == a.day]
        if hit:
            result = dict(hit[0], mode="named", also=[])
        else:
            result = {
                "mode": "none",
                "day": None,
                "message": f"no Day {sanitize_line(a.day)}",
                "also": [],
            }
    else:
        result = pick(days, a.today)
    result["last"] = last_recap(days, a.today)
    if a.ping is not None:
        try:
            ping(a.ping, result)
        except (OSError, ValueError, RuntimeError) as exc:
            sys.exit(f"ping failed: {sanitize_line(str(exc))}")
        return
    json.dump(_sanitize_json_value(result), sys.stdout, indent=1, ensure_ascii=False)
    print()


if __name__ == "__main__":
    main()
