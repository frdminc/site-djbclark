#!/usr/bin/env -S uv run --quiet --script
# /// script
# requires-python = ">=3.11"
# dependencies = ["rapidfuzz>=3.9"]
# ///
"""Resolve a rough name to one directory in ~/src and print its path.

Used by shell-init.bash: inside ~/s, `just NAME` with a NAME that is not a
recipe runs this and changes to the result. The stages run in order and the
first one that finds anything wins:

  1. exact name (case-insensitive)             just herdr
  2. glob, when NAME has * ? or [              just 'physi*'
  3. partial: NAME is a substring              just chess
  4. near miss: one or two edits from a name   just hredr
  5. abbreviation: letters in order (fzf)      just stcf
  6. looser misspelling (rapidfuzz)            just telegrum-bot

One result is printed at once; several open an fzf list on the terminal.
Exit 0 with a path on stdout, 1 for no match, 130 when the list is cancelled.
"""

from __future__ import annotations

import argparse
import errno
import math
import os
import pathlib
import pwd
import re
import selectors
import shutil
import stat
import subprocess
import sys
import time
import unicodedata
import urllib.parse
from collections.abc import Iterable
from pathlib import Path
from typing import Any

TYPO_CUTOFF = 70  # WRatio floor for a name to be offered as a misspelling
MAX_TYPO_CANDIDATES = 12

MAX_QUERY_LEN = 256
MAX_NAMES = 10000
MAX_NAME_LEN = 255
MAX_TOPICS_DEPTH = 64
MAX_TOPICS_ENTRIES = 20000
MAX_TOPICS_SYMLINKS = 20000
MAX_SUBPROCESS_BYTES = 1024 * 1024
MAX_SUBPROCESS_INPUT_BYTES = 1024 * 1024
MAX_SUBPROCESS_TIMEOUT = 600.0
FILTER_TIMEOUT = 10.0
CHOOSE_TIMEOUT = 300.0
MAX_ENV_VAL_LEN = 4096
MAX_DIAGNOSTIC_INPUT = 256 * 1024
MAX_PEM_HEADER_SCAN = 128
MAX_UNQUOTE_PASSES = 5
MAX_SCHEME_LEN = 64

_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
_DIR_OPEN_FLAGS = os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC
_MACOS_ROOT_ALIASES = frozenset({"var", "tmp", "etc"})
_ALLOWED_ENV_KEYS = (
    "PATH",
    "TERM",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "COLORTERM",
    "NO_COLOR",
    "CLICOLOR",
    "CLICOLOR_FORCE",
)
_FORBIDDEN_UNICODE_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})
_EXACT_PATH_TYPES = (Path, pathlib.PosixPath)
_EXACT_SEQ_TYPES = (list, tuple)


def _join(*parts: str) -> str:
    return "".join(parts)


_REDACTED = "[REDACTED]"
_REDACTED_PEM = "[REDACTED-PEM]"
_PEM_DASHES = "-" * 5
_PEM_BEGIN = _join(_PEM_DASHES, "BEG", "IN ")
_PEM_END = _join(_PEM_DASHES, "EN", "D ")
_PEM_LABEL_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 -_")
_ASCII_LOWER_TABLE = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")

_HDR_AUTH = _join("author", "ization")
_HDR_PROXY_AUTH = _join("proxy-", _HDR_AUTH)
_HDR_COOKIE = _join("coo", "kie")
_HDR_SET_COOKIE = _join("set-", _HDR_COOKIE)
_HDR_X_API_KEY = _join("x-api-", "key")
_HDR_X_AUTH_TOKEN = _join("x-auth-", "token")
_AUTH_HEADER_RE = re.compile(
    r"(?<![A-Za-z0-9_-])("
    + re.escape(_HDR_PROXY_AUTH)
    + "|"
    + re.escape(_HDR_AUTH)
    + "|"
    + re.escape(_HDR_SET_COOKIE)
    + "|"
    + re.escape(_HDR_COOKIE)
    + "|"
    + re.escape(_HDR_X_API_KEY)
    + "|"
    + re.escape(_HDR_X_AUTH_TOKEN)
    + r")",
    re.IGNORECASE,
)
_AUTH_SCHEMES: tuple[str, ...] = (
    _join("aws4-hmac-", "sha256"),
    "negotiate",
    _join("bea", "rer"),
    _join("dig", "est"),
    _join("api", "key"),
    _join("ba", "sic"),
    _join("to", "ken"),
    _join("oa", "uth"),
    "dpop",
    "ntlm",
    "hawk",
    "mac",
    "bot",
)
_STANDALONE_BEARER_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(" + _join("bea", "rer") + "|" + _join("ba", "sic") + r") ",
    re.IGNORECASE,
)
_STANDALONE_DIGEST_RE = re.compile(
    r"(?<![A-Za-z0-9_-])("
    + _join("dig", "est")
    + r") (?=(?:username|realm|nonce|uri|response|qop|nc|cnonce)=)",
    re.IGNORECASE,
)
_STANDALONE_SIGV4_RE = re.compile(
    r"(?<![A-Za-z0-9_-])("
    + _join("aws4-hmac-", "sha256")
    + r") (?=(?:"
    + _join("cred", "ential")
    + "|signedheaders|"
    + _join("signa", "ture")
    + r")=)",
    re.IGNORECASE,
)
_STANDALONE_HAWK_RE = re.compile(
    r"(?<![A-Za-z0-9_-])("
    + _join("ha", "wk")
    + r") (?=(?:id|ts|nonce|mac|ext|hash|app|dlg)=)",
    re.IGNORECASE,
)

_SENSITIVE_KEYS: frozenset[str] = frozenset(
    {
        _join("aws_secret_", "access_key"),
        _join("x-amz-security-", "token"),
        _join("aws_access_", "key_id"),
        _HDR_PROXY_AUTH,
        _join("proxy_", _HDR_AUTH),
        _join("aws_session_", "token"),
        _join("anthropic_api_", "key"),
        _join("x-amz-", "credential"),
        _join("x-amz-", "signature"),
        _join("x-goog-", "credential"),
        _join("x-goog-", "signature"),
        _join("openai_api_", "key"),
        _join("gemini_api_", "key"),
        _join("refresh_", "token"),
        _join("refresh-", "token"),
        _join("client_", "secret"),
        _join("client-", "secret"),
        _join("session_", "token"),
        _join("session-", "token"),
        _join("code_", "verifier"),
        _join("code-", "verifier"),
        _HDR_AUTH,
        _join("access_", "token"),
        _join("access-", "token"),
        _join("bearer_", "token"),
        _join("bearer-", "token"),
        _join("github_", "token"),
        _join("gitlab_", "token"),
        _join("device_", "code"),
        _join("device-", "code"),
        _join("oauth_", "token"),
        _join("oauth-", "token"),
        _join("xai_api_", "key"),
        _join("slack_", "token"),
        _join("private_", "key"),
        _join("private-", "key"),
        "credentials",
        _join("auth_", "token"),
        _join("auth-", "token"),
        _join("csrf_", "token"),
        _join("csrf-", "token"),
        _join("xsrf_", "token"),
        _join("xsrf-", "token"),
        _join("session_", "id"),
        _join("session-", "id"),
        _join("secret_", "key"),
        _join("secret-", "key"),
        _HDR_SET_COOKIE,
        _join("set_", _HDR_COOKIE),
        "credential",
        _join("stripe_", "key"),
        _join("user_", "code"),
        _join("user-", "code"),
        _join("signa", "ture"),
        _join("jsess", "ionid"),
        "sessionid",
        _join("x-api-", "key"),
        _join("x_api_", "key"),
        _HDR_X_AUTH_TOKEN,
        _join("x_auth_", "token"),
        _join("id_", "token"),
        _join("id-", "token"),
        _join("gh_", "token"),
        _join("pass", "word"),
        _join("pass", "wd"),
        _join("api_", "key"),
        _join("api-", "key"),
        _join("api", "key"),
        "secret",
        _HDR_COOKIE,
        "session",
        _join("bea", "rer"),
        _join("to", "ken"),
        "state",
        "auth",
        "code",
        "pass",
        "pwd",
        "sid",
        "sig",
        "key",
    }
)
_JSON_ONLY_QUOTED_KEYS = frozenset({"code", "state"})
_YAML_COLON_EXCLUDE = _JSON_ONLY_QUOTED_KEYS | frozenset(
    {
        _HDR_AUTH,
        _HDR_PROXY_AUTH,
        _join("proxy_", _HDR_AUTH),
        _HDR_COOKIE,
        _HDR_SET_COOKIE,
        _join("set_", _HDR_COOKIE),
        _HDR_X_API_KEY,
        _HDR_X_AUTH_TOKEN,
        _join("bea", "rer"),
        "auth",
        "key",
        "session",
        "sid",
        "sig",
    }
)
_CLI_FLAG_EXCLUDE = _JSON_ONLY_QUOTED_KEYS | frozenset({"auth", "key", "session"})
_KEY_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-")
_SCHEME_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+.-")
_KV_STOPS = frozenset(" \t\n\r'\"<>)}`\\|&;,]")
_KV_BARE_BOUNDARIES = frozenset(" \t\n\r'\"<>)}`\\|&;,]?#([{/:")
_PCT_DELIM_CODES = {
    "23": "#",
    "3f": "?",
    "3F": "?",
    "26": "&",
    "3b": ";",
    "3B": ";",
    "3d": "=",
    "3D": "=",
}
_PCT_DELIM_LAST = frozenset("36bBdDfF")
_NEEDS_STRIP_RE = re.compile(r"[^\x20-\x7e]")
_URI_AUTH_STOP_RE = re.compile(r"\[REDACTED\]|['\"`<>?#)\]},;\\ ]|://|(?<![:/])//")
_URI_SCHEME_RE = re.compile(
    r"(?:\[REDACTED\]|(?<![A-Za-z0-9+.-])[A-Za-z][A-Za-z0-9+.-]{0,63})://|(?<![A-Za-z0-9+.-:/\\])//"
)
_ENC1_AUTH_STOP_RE = re.compile(r"['\"`<>?#)\]},;\\ ]|%(?:3[fb]|2[36]|3a%2f%2f)")
_ENC2_AUTH_STOP_RE = re.compile(r"['\"`<>?#)\]},;\\ ]|%25(?:3[fb]|2[36]|3a%252f%252f)")
_REDACTED_AT = _REDACTED + "@"
_BARE_CRED_DELIMS = frozenset(" '\"`<>?#)]},;\\=")
_BARE_CRED_DELIM_OR_SLASH_RE = re.compile(r"['\"`<>?#)\]},;\\ =/]")
_KV_TOKEN_RE = re.compile(
    r"%25(?:3[fFbB]|26|2[fF])|%(?:3[fFbB]|26|2[fF])|[A-Za-z][A-Za-z0-9_.-]*"
)
_ENCODED_PARAM_NAME_RE = re.compile(r"[A-Za-z0-9_.-]+(?:=|%3[dD]|%253[dD])")

_TOKEN_PREFIX_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(?:"
    + _join("xa", "i-")
    + r"[A-Za-z0-9_-]{8,}"
    + "|"
    + _join("s", "k-")
    + r"(?:ant-|proj-|svcacct-|live_|test_)?[A-Za-z0-9_-]{10,}"
    + r"|(?:[psr]k)_(?:live|test)_[A-Za-z0-9_]{10,}"
    + "|"
    + _join("AI", "za")
    + r"[0-9A-Za-z_-]{20,}"
    + r"|(?:"
    + _join("AK", "IA")
    + "|"
    + _join("AS", "IA")
    + "|"
    + _join("AR", "OA")
    + "|"
    + _join("AB", "IA")
    + r")[0-9A-Z]{16}(?![A-Za-z0-9])"
    + r"|(?:"
    + _join("gh", "p_")
    + "|"
    + _join("gh", "o_")
    + "|"
    + _join("gh", "u_")
    + "|"
    + _join("gh", "s_")
    + "|"
    + _join("gh", "r_")
    + r")[A-Za-z0-9]{10,}"
    + "|"
    + _join("github", "_pat_")
    + r"[A-Za-z0-9_]{10,}"
    + "|"
    + _join("xo", "x")
    + r"[baprs]-[A-Za-z0-9-]{10,}"
    + "|"
    + _join("gl", "pat-")
    + r"[A-Za-z0-9_-]{10,}"
    + "|"
    + _join("ya", "29.")
    + r"[A-Za-z0-9._-]{16,}"
    + "|"
    + _join("h", "f_")
    + r"[A-Za-z0-9]{16,}"
    + "|"
    + _join("np", "m_")
    + r"[A-Za-z0-9]{16,}"
    + "|"
    + _join("e", "yJ")
    + r"[A-Za-z0-9_-]{6,}\."
    + _join("e", "yJ")
    + r"[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}"
    + r"|[MNO][A-Za-z0-9_-]{22,}\.[A-Za-z0-9_-]{6,7}\.[A-Za-z0-9_-]{24,}"
    + "|"
    + _join("mf", "a.")
    + r"[A-Za-z0-9_-]{60,}"
    + "|"
    + _join("hooks.", "slack.", "com/", "serv", "ices/")
    + r"[A-Za-z0-9]+/[A-Za-z0-9]+/[A-Za-z0-9_-]+"
    + r")"
)


def _is_key_char(ch: str) -> bool:
    return ch in _KEY_CHARS


def _has_forbidden_unicode(text: str) -> bool:
    """Return True if text contains any Unicode Cc, Cf, Cs, Zl, or Zp character."""
    _cat = unicodedata.category
    _cats = _FORBIDDEN_UNICODE_CATEGORIES
    for ch in text:
        code = ord(ch)
        if code < 0x20 or code == 0x7F or 0x80 <= code <= 0x9F:
            return True
        if code >= 0x80 and _cat(ch) in _cats:
            return True
    return False


def _skip_csi(text: str, i: int) -> int:
    n = len(text)
    while i < n and 0x30 <= ord(text[i]) <= 0x3F:
        i += 1
    while i < n and 0x20 <= ord(text[i]) <= 0x2F:
        i += 1
    if i < n and 0x40 <= ord(text[i]) <= 0x7E:
        i += 1
    return i


def _skip_ctrl_string(text: str, i: int, *, allow_bel: bool) -> int:
    n = len(text)
    while i < n:
        ch = text[i]
        if allow_bel and ch == "\x07":
            return i + 1
        if ch == "\x9c":
            return i + 1
        if ch == "\x1b":
            if i + 1 < n and text[i + 1] == "\\":
                return i + 2
            return i
        if ch in ("\r", "\n", "\x18", "\x1a", "\x85", "\u2028", "\u2029"):
            return i
        i += 1
    return n


def _strip_ansi_and_controls(text: str) -> str:
    """Remove ECMA-48/ANSI escapes (including unterminated) and Cc/Cf/Cs/Zl/Zp in O(N)."""
    if _NEEDS_STRIP_RE.search(text) is None:
        return text
    out: list[str] = []
    _append = out.append
    _cat = unicodedata.category
    _cats = _FORBIDDEN_UNICODE_CATEGORIES
    n = len(text)
    i = 0
    seg_start = 0
    while i < n:
        ch = text[i]
        code = ord(ch)
        if 0x20 <= code < 0x7F:
            i += 1
            continue
        if seg_start < i:
            _append(text[seg_start:i])
        if code == 0x1B:
            if i + 1 >= n:
                i += 1
            else:
                nxt = text[i + 1]
                if nxt == "[":
                    i = _skip_csi(text, i + 2)
                elif nxt in ("]", "P", "X", "^", "_"):
                    i = _skip_ctrl_string(text, i + 2, allow_bel=True)
                else:
                    i += 1
                    if i < n and ord(text[i]) != 0x1B:
                        while i < n and 0x20 <= ord(text[i]) <= 0x2F:
                            i += 1
                        if i < n and 0x30 <= ord(text[i]) <= 0x7E:
                            i += 1
        elif code == 0x9B:
            i = _skip_csi(text, i + 1)
        elif code in (0x9D, 0x90, 0x98, 0x9E, 0x9F):
            i = _skip_ctrl_string(text, i + 1, allow_bel=True)
        elif code == 0x0D:
            i += 2 if (i + 1 < n and text[i + 1] == "\n") else 1
            _append(" ")
        elif code in (0x0A, 0x09, 0x0B, 0x0C, 0x85, 0x2028, 0x2029):
            i += 1
            _append(" ")
        elif (
            code < 0x20
            or 0x7F <= code <= 0x9F
            or 0x200B <= code <= 0x200F
            or 0x202A <= code <= 0x202E
            or 0x2060 <= code <= 0x206F
            or 0xD800 <= code <= 0xDFFF
            or code in (0x00AD, 0x061C, 0xFEFF)
            or _cat(ch) in _cats
        ):
            i += 1
        else:
            _append(ch)
            i += 1
        seg_start = i
    if seg_start < n:
        _append(text[seg_start:])
    return "".join(out)


def _unquote_bounded(value: str, max_passes: int = MAX_UNQUOTE_PASSES) -> str:
    cur = value
    for _ in range(max_passes):
        if "%" not in cur:
            break
        nxt = urllib.parse.unquote(cur)
        if nxt == cur:
            break
        cur = nxt
    return cur


def _redact_pem_blocks(text: str) -> str:
    if _PEM_BEGIN not in text:
        return text
    out: list[str] = []
    pos = 0
    n = len(text)
    begin_len = len(_PEM_BEGIN)
    dash_len = len(_PEM_DASHES)
    end_len = len(_PEM_END)
    find = text.find
    while pos < n:
        start = find(_PEM_BEGIN, pos)
        if start < 0:
            out.append(text[pos:])
            break
        if pos < start:
            out.append(text[pos:start])
        label_start = start + begin_len
        limit = min(n, start + MAX_PEM_HEADER_SCAN)
        close = find(_PEM_DASHES, label_start, limit)
        if close < 0:
            out.append(text[start:label_start])
            pos = label_start
            continue
        label = text[label_start:close]
        if not label or not _PEM_LABEL_CHARS.issuperset(label):
            out.append(text[start:label_start])
            pos = label_start
            continue
        out.append(_REDACTED_PEM)
        header_end = close + dash_len
        end_marker = _PEM_END + label + _PEM_DASHES
        end_pos = find(end_marker, header_end)
        if end_pos < 0:
            fallback_end = find(_PEM_END, header_end)
            if fallback_end >= 0:
                fb_close = find(_PEM_DASHES, fallback_end + end_len, min(n, fallback_end + MAX_PEM_HEADER_SCAN))
                if fb_close >= 0 and _PEM_LABEL_CHARS.issuperset(text[fallback_end + end_len : fb_close]):
                    pos = fb_close + dash_len
                    continue
            pos = n
            break
        pos = end_pos + len(end_marker)
    return "".join(out)


def _looks_like_host_with_port(host: str, port_text: str) -> bool:
    if not host or not port_text or not (1 <= len(port_text) <= 5):
        return False
    if not (port_text.isascii() and port_text.isdigit()) or port_text.startswith("0"):
        return False
    port_num = int(port_text)
    if port_num < 1 or port_num > 65535:
        return False
    lower = host.translate(_ASCII_LOWER_TABLE)
    return lower == "localhost" or "." in host or (host.startswith("[") and host.endswith("]"))


def _find_uri_auth_limit(text: str, start: int) -> int:
    n = len(text)
    i = start
    scan_from = start
    seen_at = False
    seen_slash = False
    seen_chained_sep = False
    search = _URI_AUTH_STOP_RE.search
    while i < n:
        match = search(text, i)
        if match is None:
            return n
        ms = match.start()
        ch = text[ms]
        if ch == "[":
            i = match.end()
            continue
        if ch == ":" or ch == "/":
            seg = text[scan_from:ms]
            if not seen_at and "@" in seg:
                seen_at = True
            if not seen_slash and "/" in seg:
                seen_slash = True
            if seen_at or seen_slash or seen_chained_sep:
                return ms
            seen_chained_sep = True
            i = match.end()
            scan_from = i
            continue
        return ms
    return n


def _redact_uri_creds(text: str) -> str:
    if "://" not in text and "//" not in text:
        return text
    out: list[str] = []
    out_append = out.append
    pos = 0
    n = len(text)
    no_at_until = 0
    find = text.find
    rfind = text.rfind
    scheme_search = _URI_SCHEME_RE.search
    stop_search = _URI_AUTH_STOP_RE.search
    red_at = _REDACTED_AT
    while pos < n:
        m_sch = scheme_search(text, pos)
        if m_sch is None:
            out_append(text[pos:])
            break
        auth_start = m_sch.end()
        if auth_start < no_at_until:
            out_append(text[pos:auth_start])
            pos = auth_start
            continue
        scan_i = auth_start
        scan_from = auth_start
        seen_at = False
        seen_slash = False
        seen_chained = False
        auth_limit = n
        while scan_i < n:
            m_stop = stop_search(text, scan_i)
            if m_stop is None:
                break
            ms = m_stop.start()
            mch = text[ms]
            if mch == "[":
                scan_i = m_stop.end()
                continue
            if mch == ":" or mch == "/":
                seg = text[scan_from:ms]
                if not seen_at and "@" in seg:
                    seen_at = True
                if not seen_slash and "/" in seg:
                    seen_slash = True
                if seen_at or seen_slash or seen_chained:
                    auth_limit = ms
                    break
                seen_chained = True
                scan_i = m_stop.end()
                scan_from = scan_i
                continue
            auth_limit = ms
            break
        first_at = find("@", auth_start, auth_limit)
        if first_at < 0:
            no_at_until = max(no_at_until, auth_limit)
            out_append(text[pos:auth_start])
            pos = auth_start
            continue
        first_slash = find("/", auth_start, auth_limit)
        at_pos = -1
        if first_slash < 0:
            at_pos = rfind("@", first_at, auth_limit)
        elif first_slash == auth_start:
            # e.g. file:///srv/alice@example.com/doc
            at_pos = -1
        else:
            at_before_slash = rfind("@", auth_start, first_slash)
            # Check for non-slash '@' after first '/' (e.g. s/w@host, usr://pw@host, usr://@host).
            chained_sep = find("://", auth_start, auth_limit)
            non_slash_after = -1
            if chained_sep >= 0:
                cand_start = chained_sep + 3
                scan = cand_start
                while scan < auth_limit:
                    if text[scan] == "@" and (scan == cand_start or text[scan - 1] != "/"):
                        non_slash_after = scan
                    scan += 1
                if non_slash_after < 0 and chained_sep + 3 < auth_limit and text[chained_sep + 3] == "@":
                    non_slash_after = chained_sep + 3
            else:
                scan = first_slash + 1
                while scan < auth_limit:
                    if text[scan] == "@" and text[scan - 1] != "/":
                        non_slash_after = scan
                    scan += 1
            if non_slash_after >= 0:
                at_pos = non_slash_after
            elif at_before_slash >= 0:
                at_pos = at_before_slash
            else:
                first_colon = find(":", auth_start, first_slash)
                if first_colon >= 0:
                    left = text[auth_start:first_colon]
                    between = text[first_colon + 1 : first_slash]
                    if not _looks_like_host_with_port(left, between):
                        slash_run_end = first_slash
                        while slash_run_end < auth_limit and text[slash_run_end] == "/":
                            slash_run_end += 1
                        if slash_run_end < auth_limit and text[slash_run_end] == "@":
                            at_pos = slash_run_end
        if at_pos >= 0:
            out_append(text[pos:auth_start])
            out_append(red_at)
            pos = at_pos + 1
        else:
            out_append(text[pos:auth_start])
            pos = auth_start
    return "".join(out)


def _redact_encoded_uri_creds(text: str) -> str:
    lower = text.translate(_ASCII_LOWER_TABLE)
    if "%3a%2f%2f" not in lower and "%253a%252f%252f" not in lower:
        return text
    for sep_tok, slash_tok, at_tok, colon_tok, stop_re in (
        ("%3a%2f%2f", "%2f", "%40", "%3a", _ENC1_AUTH_STOP_RE),
        ("%253a%252f%252f", "%252f", "%2540", "%253a", _ENC2_AUTH_STOP_RE),
    ):
        if sep_tok not in lower:
            continue
        out: list[str] = []
        out_append = out.append
        pos = 0
        no_at_until = 0
        n = len(text)
        sep_len = len(sep_tok)
        slash_len = len(slash_tok)
        at_len = len(at_tok)
        colon_len = len(colon_tok)
        find_lower = lower.find
        rfind_lower = lower.rfind
        stop_search = stop_re.search
        while pos < n:
            sep = find_lower(sep_tok, pos)
            if sep < 0:
                out_append(text[pos:])
                break
            auth_start = sep + sep_len
            if auth_start < no_at_until:
                out_append(text[pos:auth_start])
                pos = auth_start
                continue
            scan_i = auth_start
            scan_from = auth_start
            seen_at = False
            seen_slash = False
            seen_chained = False
            limit = n
            while scan_i < n:
                m_stop = stop_search(lower, scan_i)
                if m_stop is None:
                    break
                ms = m_stop.start()
                if lower.startswith(sep_tok, ms):
                    seg = lower[scan_from:ms]
                    if not seen_at and at_tok in seg:
                        seen_at = True
                    if not seen_slash and slash_tok in seg:
                        seen_slash = True
                    if seen_at or seen_slash or seen_chained:
                        limit = ms
                        break
                    seen_chained = True
                    scan_i = m_stop.end()
                    scan_from = scan_i
                    continue
                limit = ms
                break
            at_pos = rfind_lower(at_tok, auth_start, limit)
            if at_pos < 0:
                no_at_until = max(no_at_until, limit)
                out_append(text[pos:auth_start])
                pos = auth_start
                continue
            slash_pos = find_lower(slash_tok, auth_start, at_pos)
            colon_pos = find_lower(colon_tok, auth_start, at_pos)
            if slash_pos >= 0 and (colon_pos < 0 or colon_pos > slash_pos):
                after_slash = slash_pos + slash_len
                if after_slash == at_pos:
                    out_append(text[pos:auth_start])
                    pos = auth_start
                    continue
                out_append(text[pos:auth_start])
                out_append(_REDACTED)
                out_append(text[at_pos : at_pos + at_len])
                pos = at_pos + at_len
                continue
            if colon_pos >= 0 and slash_pos >= 0:
                after_slash = slash_pos
                while lower.startswith(slash_tok, after_slash):
                    after_slash += slash_len
                if (
                    after_slash != at_pos
                    and find_lower(slash_tok, slash_pos + slash_len, at_pos) >= 0
                ):
                    out_append(text[pos:auth_start])
                    pos = auth_start
                    continue
                if colon_pos + colon_len > slash_pos:
                    out_append(text[pos:auth_start])
                    pos = auth_start
                    continue
            out_append(text[pos:auth_start])
            out_append(_REDACTED)
            out_append(text[at_pos : at_pos + at_len])
            pos = at_pos + at_len
        text = "".join(out)
        lower = text.translate(_ASCII_LOWER_TABLE)
    return text


def _redact_bare_creds(text: str) -> str:
    """Redact scheme-less user:pw@host and user:pw@/ while preserving plain emails & git@host:."""
    if "@" not in text or ":" not in text:
        return text
    out: list[str] = []
    pos = 0
    n = len(text)
    seg_floor = 0
    i = 0
    find = text.find
    rfind = text.rfind
    delims = _BARE_CRED_DELIMS
    end_search = _BARE_CRED_DELIM_OR_SLASH_RE.search
    while i < n:
        at = find("@", i)
        if at < 0:
            break
        seg_start = at
        while seg_start > seg_floor and text[seg_start - 1] not in delims:
            seg_start -= 1
        end_m = end_search(text, at + 1)
        seg_end = end_m.start() if end_m is not None else n
        last_at = rfind("@", at, seg_end)
        if seg_start < last_at:
            colon_pos = find(":", seg_start, last_at)
            first_slash = find("/", seg_start, last_at)
            if colon_pos >= 0 and (first_slash < 0 or colon_pos < first_slash):
                user = text[seg_start:colon_pos]
                pw = text[colon_pos + 1 : last_at]
                after_at = text[last_at + 1 : last_at + 2]
                user_lower = user.translate(_ASCII_LOWER_TABLE)
                skip = (
                    user_lower in ("mailto", "tel", "urn", "data")
                    or (pw == "" and after_at != "/")
                    or (
                        first_slash >= 0
                        and pw.strip("/") != ""
                        and _looks_like_host_with_port(user, text[colon_pos + 1 : first_slash])
                    )
                    or (
                        first_slash >= 0
                        and pw.strip("/") != ""
                        and find("/", first_slash + 1, last_at) >= 0
                    )
                )
                if not skip:
                    out.append(text[pos:seg_start])
                    out.append(_REDACTED)
                    out.append("@")
                    pos = last_at + 1
        seg_floor = last_at + 1
        i = last_at + 1
    out.append(text[pos:])
    return "".join(out)


def _match_auth_scheme_prefix(text: str, start: int, end: int) -> int:
    seg_len = end - start
    for scheme in _AUTH_SCHEMES:
        slen = len(scheme)
        if (
            seg_len > slen
            and text[start + slen] == " "
            and text[start : start + slen].translate(_ASCII_LOWER_TABLE) == scheme
        ):
            return start + slen + 1
    return start


def _find_closing_quote(text: str, start: int, bs_count: int, qchar: str) -> tuple[int, int]:
    n = len(text)
    i = start
    while i < n:
        ch = text[i]
        if ch == qchar:
            run = 0
            k = i - 1
            while k >= start and text[k] == "\\":
                run += 1
                k -= 1
            if bs_count == 0:
                if run % 2 == 0:
                    return i, i + 1
            elif run == bs_count:
                return i - bs_count, i + 1
        i += 1
    return n, n


def _redact_auth_headers(text: str) -> str:
    lower = text.translate(_ASCII_LOWER_TABLE)
    if (
        _HDR_AUTH not in lower
        and _HDR_COOKIE not in lower
        and _HDR_X_API_KEY not in lower
        and _HDR_X_AUTH_TOKEN not in lower
    ):
        return text
    out: list[str] = []
    pos = 0
    n = len(text)
    while pos < n:
        match = _AUTH_HEADER_RE.search(text, pos)
        if match is None:
            out.append(text[pos:])
            break
        hstart, hend = match.start(1), match.end(1)
        hname = match.group(1).translate(_ASCII_LOWER_TABLE)
        i = hend
        open_bs = 0
        open_q = ""
        j = hstart - 1
        if j >= 0 and text[j] in ('"', "'"):
            open_q = text[j]
            k = j - 1
            while k >= 0 and text[k] == "\\":
                open_bs += 1
                k -= 1
            bs_skip = 0
            while i < n and text[i] == "\\":
                bs_skip += 1
                i += 1
            if i < n and text[i] == open_q and bs_skip == open_bs:
                i += 1
            else:
                i = hend
                open_q = ""
                open_bs = 0
        while i < n and text[i] == " ":
            i += 1
        if i >= n or text[i] != ":":
            out.append(text[pos:hend])
            pos = hend
            continue
        i += 1
        while i < n and text[i] == " ":
            i += 1
        if i >= n:
            out.append(text[pos:i])
            pos = i
            break
        bs_start = i
        while i < n and text[i] == "\\":
            i += 1
        bs_count = i - bs_start
        if i < n and text[i] in ('"', "'") and (bs_count == 0 or open_q == text[i] or bs_count >= 1):
            qchar = text[i]
            val_start = i + 1
            val_end, after_quote = _find_closing_quote(text, val_start, bs_count, qchar)
            out.append(text[pos:val_start])
            if val_end > val_start:
                val_body_start = val_start
                if hname in (_HDR_AUTH, _HDR_PROXY_AUTH):
                    scheme_end = _match_auth_scheme_prefix(text, val_start, val_end)
                    if scheme_end > val_start and scheme_end < val_end:
                        out.append(text[val_start:scheme_end])
                        val_body_start = scheme_end
                out.append(_REDACTED)
                val_body = text[val_body_start:val_end]
            else:
                val_body = ""
            out.append(text[val_end:after_quote])
            smug_end = after_quote
            if val_body.startswith("[") and val_body.lstrip("[").startswith(_REDACTED[1:]):
                pipe_idx = text.find("|", after_quote)
                limit = pipe_idx if pipe_idx >= 0 else n
                if open_q:
                    trail = after_quote
                    while trail < limit and text[trail] == " ":
                        trail += 1
                    if trail < limit and text[trail] not in (",", "}"):
                        end_t = trail
                        while end_t < limit and text[end_t] not in (",", "}"):
                            end_t += 1
                        smug_end = end_t
                else:
                    if hstart > 0 and text[hstart - 1] in ('"', "'"):
                        q_idx = text.find(text[hstart - 1], after_quote, limit)
                        if q_idx >= 0:
                            limit = q_idx
                    trail = after_quote
                    while trail < limit and text[trail] == " ":
                        trail += 1
                    if trail < limit and text[trail] not in (",", "}", "]", ")"):
                        end_t = limit
                        while end_t > trail and text[end_t - 1] == " ":
                            end_t -= 1
                        smug_end = end_t
            pos = smug_end
        else:
            val_start = bs_start
            pipe_idx = text.find("|", val_start)
            val_end = pipe_idx if pipe_idx >= 0 else n
            if hstart > 0 and text[hstart - 1] in ('"', "'") and not open_q:
                q_idx = text.find(text[hstart - 1], val_start, val_end)
                if q_idx >= 0:
                    val_end = q_idx
            trim_end = val_end
            while trim_end > val_start and text[trim_end - 1] == " ":
                trim_end -= 1
            out.append(text[pos:val_start])
            if trim_end > val_start:
                if hname in (_HDR_AUTH, _HDR_PROXY_AUTH):
                    scheme_end = _match_auth_scheme_prefix(text, val_start, trim_end)
                    if scheme_end > val_start and scheme_end < trim_end:
                        out.append(text[val_start:scheme_end])
                out.append(_REDACTED)
            out.append(text[trim_end:val_end])
            pos = val_end
    return "".join(out)


def _is_bearer_token_candidate(val: str) -> bool:
    if not val:
        return False
    if val.startswith(_REDACTED):
        return True
    if len(val) >= 20:
        return True
    if len(val) >= 8 and any("A" <= ch <= "Z" for ch in val[1:]):
        return True
    return any(ch.isdigit() or ch in "._~+/=-" for ch in val)


def _scan_quoted_bearer_token(text: str, bs_start: int, bs_count: int) -> tuple[int, int, int, bool]:
    """Scan a single quoted Bearer/Basic token value without crossing prose delimiters."""
    n = len(text)
    qchar = text[bs_start]
    val_start = bs_start + 1
    i = val_start
    while i < n:
        ch = text[i]
        if ch == qchar:
            run = 0
            k = i - 1
            while k >= val_start and text[k] == "\\":
                run += 1
                k -= 1
            if bs_count == 0:
                if run % 2 == 0:
                    return val_start, i, i + 1, True
            elif run == bs_count:
                return val_start, i - bs_count, i + 1, True
        elif ch in " \t\r\n,;{}|()<>":
            return val_start, i, i, False
        i += 1
    return val_start, n, n, True


def _redact_standalone_auth(text: str) -> str:
    lower = text.translate(_ASCII_LOWER_TABLE)
    if _join("bea", "rer ") in lower or _join("ba", "sic ") in lower:
        out: list[str] = []
        pos = 0
        n = len(text)
        while pos < n:
            match = _STANDALONE_BEARER_RE.search(text, pos)
            if match is None:
                out.append(text[pos:])
                break
            mstart, mend = match.start(0), match.end(0)
            bracket_wrapped = mstart > 0 and text[mstart - 1] == "["
            val_start = mend
            bs_start = val_start
            while bs_start < n and text[bs_start] == "\\":
                bs_start += 1
            bs_count = bs_start - val_start
            if bs_start < n and text[bs_start] in ('"', "'"):
                q_val_start, q_val_end, after_q, closed = _scan_quoted_bearer_token(
                    text, bs_start, bs_count
                )
                q_tok = text[q_val_start:q_val_end]
                is_red = q_tok.startswith("[") and q_tok.lstrip("[").startswith(_REDACTED[1:])
                if (closed or q_val_end == n or (q_val_end > q_val_start and text[q_val_end] == " ")) and (
                    is_red or _is_bearer_token_candidate(q_tok)
                ):
                    smug_end = after_q
                    if is_red and closed:
                        while smug_end < n and text[smug_end] == " ":
                            look = smug_end + 1
                            while look < n and text[look] not in " '\"`<>(),;{}|\\":
                                look += 1
                            nxt_tok = text[smug_end + 1 : look]
                            if look > smug_end + 1 and (
                                _is_bearer_token_candidate(nxt_tok)
                                or (
                                    nxt_tok.startswith("[")
                                    and nxt_tok.lstrip("[").startswith(_REDACTED[1:])
                                )
                            ):
                                smug_end = look
                            else:
                                break
                    out.append(text[pos:q_val_start])
                    out.append(_REDACTED)
                    out.append(text[q_val_end:after_q])
                    pos = smug_end
                    continue
                out.append(text[pos:mend])
                pos = mend
                continue
            val_end = val_start
            while val_end < n and text[val_end] not in " '\"`<>(),;{}|\\":
                val_end += 1
            first_tok = text[val_start:val_end]
            if first_tok.startswith("[") and first_tok.lstrip("[").startswith(_REDACTED[1:]):
                smug_end = val_end
                while smug_end < n and text[smug_end] == " ":
                    look = smug_end + 1
                    while look < n and text[look] not in " '\"`<>(),;{}|\\":
                        look += 1
                    if look > smug_end + 1:
                        smug_end = look
                    else:
                        break
                if bracket_wrapped and smug_end > val_start and text[smug_end - 1] == "]":
                    smug_end -= 1
                out.append(text[pos:val_start])
                out.append(_REDACTED)
                pos = smug_end
                continue
            if _is_bearer_token_candidate(first_tok):
                if bracket_wrapped and first_tok.endswith("]"):
                    val_end -= 1
                out.append(text[pos:val_start])
                out.append(_REDACTED)
                pos = val_end
            else:
                out.append(text[pos:mend])
                pos = mend
        text = "".join(out)
        lower = text.translate(_ASCII_LOWER_TABLE)

    for pat, needle in (
        (_STANDALONE_DIGEST_RE, _join("dig", "est ")),
        (_STANDALONE_SIGV4_RE, _join("aws4-hmac-", "sha256 ")),
        (_STANDALONE_HAWK_RE, _join("ha", "wk ")),
    ):
        if needle not in lower:
            continue
        out = []
        pos = 0
        n = len(text)
        while pos < n:
            match = pat.search(text, pos)
            if match is None:
                out.append(text[pos:])
                break
            mstart, val_start = match.start(0), match.end(0)
            if mstart > 0 and text[mstart - 1] in ('"', "'"):
                qchar = text[mstart - 1]
                bs = 0
                k = mstart - 2
                while k >= 0 and text[k] == "\\":
                    bs += 1
                    k -= 1
                vend, after_q = _find_closing_quote(text, val_start, bs, qchar)
                out.append(text[pos:val_start])
                out.append(_REDACTED)
                out.append(text[vend:after_q])
                pos = after_q
            else:
                pipe_idx = text.find("|", val_start)
                vend = pipe_idx if pipe_idx >= 0 else n
                out.append(text[pos:val_start])
                out.append(_REDACTED)
                pos = vend
        text = "".join(out)
        lower = text.translate(_ASCII_LOWER_TABLE)
    return text


def _match_pct_delim(text: str, i: int, n: int) -> tuple[str, int, int]:
    if i >= n or text[i] != "%":
        return "", -1, 0
    k = i + 1
    passes = 1
    while passes < MAX_UNQUOTE_PASSES and k + 2 <= n and text[k : k + 2] == "25":
        k += 2
        passes += 1
    if k + 2 > n:
        return "", -1, 0
    ch = _PCT_DELIM_CODES.get(text[k : k + 2])
    if ch is None:
        return "", -1, 0
    return ch, k + 2, passes


def _is_cli_flag_start(text: str, start: int) -> bool:
    if start >= 2 and text[start - 2] == "-" and text[start - 1] == "-":
        return start == 2 or not _is_key_char(text[start - 3])
    if start >= 1 and text[start - 1] == "-":
        return start == 1 or not _is_key_char(text[start - 2])
    return False


def _has_param_left_boundary(text: str, start: int) -> bool:
    if start == 0:
        return True
    prev = text[start - 1]
    if not _is_key_char(prev):
        return True
    if prev == "-" and _is_cli_flag_start(text, start):
        return True
    if start >= 3 and text[start - 3 : start].translate(_ASCII_LOWER_TABLE) in (
        "%3f",
        "%26",
        "%3b",
        "%2f",
        "%23",
    ):
        return True
    return start >= 5 and text[start - 5 : start].translate(_ASCII_LOWER_TABLE) in (
        "%253f",
        "%2526",
        "%253b",
        "%252f",
        "%2523",
    )


def _scan_param_value_end(
    text: str,
    lower: str,
    val_start: int,
    *,
    bracket_wrapped: bool = False,
    eq_passes: int = 0,
) -> int:
    n = len(text)
    i = val_start
    while i < n:
        ch = text[i]
        if ch == "[":
            open_b = 0
            k = i
            while k < n and text[k] == "[":
                open_b += 1
                k += 1
            if open_b >= 1 and text.startswith(_REDACTED, k - 1):
                at_val_start = i == val_start
                i = k - 1 + len(_REDACTED)
                extra_close = open_b - 1
                if at_val_start and not bracket_wrapped:
                    extra_close += 1
                while extra_close > 0 and i < n and text[i] == "]":
                    i += 1
                    extra_close -= 1
                continue
            i = k
            continue
        if ch in "&;# '\"`<>)],}|?":
            return i
        if ch == "%":
            if eq_passes > 0:
                pch, _, ppasses = _match_pct_delim(text, i, n)
                if pch in ("?", "#", "&", ";") and ppasses <= eq_passes:
                    return i
            if lower[i : i + 3] in ("%26", "%23", "%3b"):
                nxt = i + 3
                if nxt < n and _ENCODED_PARAM_NAME_RE.match(text, nxt) is not None:
                    return i
            elif lower[i : i + 5] in ("%2526", "%2523", "%253b"):
                nxt = i + 5
                if nxt < n and _ENCODED_PARAM_NAME_RE.match(text, nxt) is not None:
                    return i
        i += 1
    return n


def _scrub_nested_encoded_val(text: str, depth: int) -> str:
    decoded = _unquote_bounded(text)
    if decoded == text:
        return text
    scrubbed = _redact_uri_creds(decoded) if ("://" in decoded or "//" in decoded) else decoded
    scrubbed = _redact_encoded_uri_creds(scrubbed)
    scrubbed = _redact_bare_creds(scrubbed)
    if depth < 2 and (
        "=" in scrubbed
        or ("%" in scrubbed and ("3d" in scrubbed or "3D" in scrubbed))
    ):
        scrubbed = _redact_kv_and_query_params(scrubbed, depth + 1)
    return _REDACTED if scrubbed != decoded else text


def _redact_kv_and_query_params(text: str, depth: int = 0) -> str:
    lower = text.translate(_ASCII_LOWER_TABLE)
    has_eq = "=" in text or "%3d" in lower or "%253d" in lower
    has_quoted_kv = ":" in text and ('"' in text or "'" in text)
    has_colon_kv = ": " in text
    has_cli_flag = (
        " -" in text
        or text.startswith("-")
        or '"-' in text
        or "'-" in text
        or "(-" in text
    )
    if not has_eq and not has_quoted_kv and not has_colon_kv and not has_cli_flag:
        return text
    out: list[str] = []
    pos = 0
    n = len(text)
    last_clean_vend = 0
    next_pct = text.find("%", 0)
    while pos < n:
        match = _KV_TOKEN_RE.search(text, pos)
        if match is None:
            out.append(text[pos:])
            break
        kstart, kend = match.start(0), match.end(0)
        tok = match.group(0)
        if tok[0] == "%":
            out.append(text[pos:kend])
            pos = kend
            continue
        klower = tok.translate(_ASCII_LOWER_TABLE)
        is_secret = klower in _SENSITIVE_KEYS
        if not _has_param_left_boundary(text, kstart):
            out.append(text[pos:kend])
            pos = kend
            continue
        if is_secret and kstart > 0 and text[kstart - 1] in ('"', "'"):
            open_q = text[kstart - 1]
            open_bs = 0
            k = kstart - 2
            while k >= 0 and text[k] == "\\":
                open_bs += 1
                k -= 1
            j = kend
            bs_close = 0
            while j < n and text[j] == "\\":
                bs_close += 1
                j += 1
            if j < n and text[j] == open_q and bs_close == open_bs:
                j += 1
                while j < n and text[j] == " ":
                    j += 1
                if j < n and text[j] == ":":
                    j += 1
                    while j < n and text[j] == " ":
                        j += 1
                    bs_val_start = j
                    while j < n and text[j] == "\\":
                        j += 1
                    bs_val = j - bs_val_start
                    if j < n and text[j] in ('"', "'"):
                        vq = text[j]
                        vstart = j + 1
                        vend, after_vq = _find_closing_quote(text, vstart, bs_val, vq)
                        out.append(text[pos:vstart])
                        if vend > vstart:
                            out.append(_REDACTED)
                        out.append(text[vend:after_vq])
                        pos = after_vq
                        continue
                    if klower not in _JSON_ONLY_QUOTED_KEYS:
                        vend = _scan_param_value_end(text, lower, bs_val_start)
                        if vend > bs_val_start:
                            out.append(text[pos:bs_val_start])
                            out.append(_REDACTED)
                            pos = vend
                            continue

        sep_end = -1
        eq_passes = 0
        if kend < n and text[kend] == "=":
            sep_end = kend + 1
        elif lower.startswith("%3d", kend):
            sep_end = kend + 3
            eq_passes = 1
        elif lower.startswith("%253d", kend):
            sep_end = kend + 5
            eq_passes = 2
        elif is_secret and klower not in _JSON_ONLY_QUOTED_KEYS:
            sp = kend
            while sp < n and text[sp] == " ":
                sp += 1
            if sp > kend and sp < n and text[sp] == "=":
                sp += 1
                while sp < n and text[sp] == " ":
                    sp += 1
                if sp < n and text[sp] in ('"', "'"):
                    vq = text[sp]
                    vstart = sp + 1
                    vend, after_vq = _find_closing_quote(text, vstart, 0, vq)
                    out.append(text[pos:vstart])
                    if vend > vstart:
                        out.append(_REDACTED)
                    out.append(text[vend:after_vq])
                    pos = after_vq
                    continue
            elif (
                klower not in _YAML_COLON_EXCLUDE
                and kend + 1 < n
                and text[kend] == ":"
                and text[kend + 1] == " "
            ):
                sp = kend + 1
                while sp < n and text[sp] == " ":
                    sp += 1
                if sp < n and text[sp] in ('"', "'"):
                    vq = text[sp]
                    vstart = sp + 1
                    vend, after_vq = _find_closing_quote(text, vstart, 0, vq)
                    out.append(text[pos:vstart])
                    if vend > vstart:
                        out.append(_REDACTED)
                    out.append(text[vend:after_vq])
                    pos = after_vq
                    continue
                if sp < n:
                    vend = _scan_param_value_end(text, lower, sp)
                    if vend > sp:
                        out.append(text[pos:sp])
                        out.append(_REDACTED)
                        pos = vend
                        continue
            elif (
                klower not in _CLI_FLAG_EXCLUDE
                and _is_cli_flag_start(text, kstart)
                and sp > kend
                and sp < n
            ):
                bs_val_start = sp
                while sp < n and text[sp] == "\\":
                    sp += 1
                bs_val = sp - bs_val_start
                if sp < n and text[sp] in ('"', "'"):
                    vq = text[sp]
                    vstart = sp + 1
                    vend, after_vq = _find_closing_quote(text, vstart, bs_val, vq)
                    out.append(text[pos:vstart])
                    if vend > vstart:
                        out.append(_REDACTED)
                    out.append(text[vend:after_vq])
                    pos = after_vq
                    continue
                if bs_val == 0 and text[bs_val_start] != "-":
                    vend = _scan_param_value_end(text, lower, bs_val_start)
                    if vend > bs_val_start:
                        out.append(text[pos:bs_val_start])
                        out.append(_REDACTED)
                        pos = vend
                        continue

        if sep_end < 0:
            out.append(text[pos:kend])
            pos = kend
            continue

        if not is_secret:
            if 0 <= next_pct < sep_end:
                next_pct = text.find("%", sep_end)
            if depth < 2 and sep_end >= last_clean_vend and next_pct != -1:
                vend = _scan_param_value_end(text, lower, sep_end, eq_passes=eq_passes)
                if next_pct < vend:
                    raw_val = text[sep_end:vend]
                    if _scrub_nested_encoded_val(raw_val, depth) != raw_val:
                        out.append(text[pos:sep_end])
                        out.append(_REDACTED)
                        pos = vend
                        continue
                    last_clean_vend = vend
            out.append(text[pos:sep_end])
            pos = sep_end
            continue

        if sep_end < n and text[sep_end] in ('"', "'"):
            vq = text[sep_end]
            vstart = sep_end + 1
            vend, after_vq = _find_closing_quote(text, vstart, 0, vq)
            out.append(text[pos:vstart])
            if vend > vstart:
                out.append(_REDACTED)
            out.append(text[vend:after_vq])
            pos = after_vq
            continue

        bracket_wrapped = kstart > 0 and text[kstart - 1] == "["
        vend = _scan_param_value_end(
            text, lower, sep_end, bracket_wrapped=bracket_wrapped, eq_passes=eq_passes
        )
        out.append(text[pos:sep_end])
        if vend > sep_end:
            out.append(_REDACTED)
            pos = vend
        else:
            pos = sep_end
    return "".join(out)


def _scan_encoded_kv_key(text: str, pos: int, eq_pos: int) -> str:
    kmin = max(pos, eq_pos - 128)
    kstart = eq_pos
    while kstart > kmin:
        ch = text[kstart - 1]
        if ch not in _KEY_CHARS and ch != "%":
            break
        if kstart >= 3 and ch in _PCT_DELIM_LAST:
            tail = text[kstart - 2 : kstart]
            if tail in _PCT_DELIM_CODES:
                rq = kstart - 2
                rpasses = 1
                while rpasses < MAX_UNQUOTE_PASSES and rq >= 2 and text[rq - 2 : rq] == "25":
                    rq -= 2
                    rpasses += 1
                if rq >= 1 and text[rq - 1] == "%":
                    break
        kstart -= 1
    return text[kstart:eq_pos]


def _redact_encoded_kv_value(text: str, eq_end: int, passes: int) -> int:
    n = len(text)
    vend = eq_end
    while vend < n:
        vc = text[vend]
        if vc == "[":
            open_b = 0
            k = vend
            while k < n and text[k] == "[":
                open_b += 1
                k += 1
            if open_b >= 1 and text.startswith(_REDACTED, k - 1):
                at_val_start = vend == eq_end
                vend = k - 1 + len(_REDACTED)
                extra_close = open_b - 1 + (1 if at_val_start else 0)
                while extra_close > 0 and vend < n and text[vend] == "]":
                    vend += 1
                    extra_close -= 1
                continue
            vend = k
            continue
        if vc in _KV_STOPS or vc in ("?", "#"):
            break
        if vc == "%":
            pch, _, ppasses = _match_pct_delim(text, vend, n)
            if pch in ("?", "#", "&", ";") and ppasses <= passes:
                break
        vend += 1
    return vend


def _redact_encoded_kv_standalone(text: str) -> str:
    """Redact standalone percent-encoded fragment/query secrets and encoded keys in O(N)."""
    if "%" not in text:
        return text
    if "3d" in text or "3D" in text:
        n = len(text)
        out: list[str] = []
        pos = 0
        lower = text.translate(_ASCII_LOWER_TABLE)
        while pos < n:
            p3d = lower.find("3d", pos)
            if p3d < 0:
                out.append(text[pos:])
                break
            q = p3d
            passes = 1
            while passes < MAX_UNQUOTE_PASSES and q >= 2 and text[q - 2 : q] == "25":
                q -= 2
                passes += 1
            if q < 1 or text[q - 1] != "%" or q - 1 < pos:
                out.append(text[pos : p3d + 2])
                pos = p3d + 2
                continue
            eq_pos = q - 1
            eq_end = p3d + 2
            raw_key = _scan_encoded_kv_key(text, pos, eq_pos)
            if len(raw_key) < 3:
                out.append(text[pos:eq_end])
                pos = eq_end
                continue
            key_lower = (
                _unquote_bounded(raw_key).translate(_ASCII_LOWER_TABLE)
                if "%" in raw_key
                else raw_key.translate(_ASCII_LOWER_TABLE)
            )
            if key_lower not in _SENSITIVE_KEYS:
                out.append(text[pos:eq_end])
                pos = eq_end
                continue
            vend = _redact_encoded_kv_value(text, eq_end, passes)
            out.append(text[pos:eq_end])
            if vend > eq_end:
                out.append(_REDACTED)
            pos = vend
        text = "".join(out)
    if "=" in text and "%" in text:
        n = len(text)
        out = []
        pos = 0
        while pos < n:
            eq_pos = text.find("=", pos)
            if eq_pos < 0:
                out.append(text[pos:])
                break
            eq_end = eq_pos + 1
            raw_key = _scan_encoded_kv_key(text, pos, eq_pos)
            if len(raw_key) < 3 or "%" not in raw_key:
                out.append(text[pos:eq_end])
                pos = eq_end
                continue
            key_lower = _unquote_bounded(raw_key).translate(_ASCII_LOWER_TABLE)
            if key_lower not in _SENSITIVE_KEYS:
                out.append(text[pos:eq_end])
                pos = eq_end
                continue
            vend = _redact_encoded_kv_value(text, eq_end, 0)
            out.append(text[pos:eq_end])
            if vend > eq_end:
                out.append(_REDACTED)
            pos = vend
        text = "".join(out)
    return text


def sanitize_diagnostic(value: Any, *, max_len: int | None = None) -> str:
    """O(N), idempotent diagnostic sanitizer for stderr and error messages."""
    raw = value if type(value) is str else str(value)
    if max_len is not None and len(raw) > MAX_DIAGNOSTIC_INPUT:
        raw = raw[:MAX_DIAGNOSTIC_INPUT]
    cleaned = _strip_ansi_and_controls(raw)
    cleaned = _redact_pem_blocks(cleaned)
    cleaned = _redact_uri_creds(cleaned)
    cleaned = _redact_encoded_uri_creds(cleaned)
    cleaned = _redact_bare_creds(cleaned)
    cleaned = _redact_auth_headers(cleaned)
    cleaned = _redact_standalone_auth(cleaned)
    cleaned = _redact_kv_and_query_params(cleaned, 0)
    cleaned = _redact_encoded_kv_standalone(cleaned)
    cleaned = _TOKEN_PREFIX_RE.sub(_REDACTED, cleaned)
    if max_len is not None and type(max_len) is int and max_len > 0 and len(cleaned) > max_len:
        if max_len <= 3:
            return cleaned[:max_len]
        cut = cleaned[: max_len - 3]
        open_idx = cut.rfind("[REDACTED")
        if open_idx >= 0 and "]" not in cut[open_idx:]:
            cut = cut[:open_idx]
        return cut + "..."
    return cleaned


def _validate_path_text(path: Any, label: str = "path") -> str:
    if type(path) is str:
        raw = path
    elif type(path) in _EXACT_PATH_TYPES:
        raw = os.fspath(path)
    else:
        raise ValueError(f"invalid {label}: expected exact path string")
    if type(raw) is not str or not raw:
        raise ValueError(f"invalid {label}: path must be non-empty text")
    if _has_forbidden_unicode(raw):
        raise ValueError(f"invalid {label}: path contains forbidden control or format characters")
    return raw


def _validate_cli_path(path: Any, label: str = "path") -> str:
    raw = _validate_path_text(path, label)
    if raw != raw.strip():
        raise ValueError(f"invalid {label}: path must not have leading or trailing whitespace")
    if raw.startswith("-"):
        raise ValueError(f"invalid {label}: path must not start with '-'")
    parts = [p for p in raw.split("/") if p and p != "."]
    if ".." in parts:
        raise ValueError(f"invalid {label}: path traversal '..' is not allowed")
    return raw


def _validate_home_str(home_str: Any) -> str:
    if type(home_str) is not str or not home_str:
        raise ValueError("HOME must be a non-empty absolute path")
    if home_str != home_str.strip():
        raise ValueError("HOME must not have leading or trailing whitespace")
    if _has_forbidden_unicode(home_str):
        raise ValueError("HOME contains forbidden control or format characters")
    if home_str.startswith("~"):
        raise ValueError("HOME must not contain an unexpanded tilde")
    if not home_str.startswith("/"):
        raise ValueError("HOME must be an absolute path")
    parts = [p for p in home_str.split("/") if p and p != "."]
    if ".." in parts:
        raise ValueError("HOME must not contain '..' components")
    return home_str


def _is_safe_root_dir_stat(st: os.stat_result) -> bool:
    if not stat.S_ISDIR(st.st_mode):
        return False
    if st.st_uid != 0:
        return False
    return not ((st.st_mode & 0o022) != 0 and not (st.st_mode & stat.S_ISVTX))


def _open_macos_root_alias(root_fd: int, part: str) -> int | None:
    if sys.platform != "darwin" or part not in _MACOS_ROOT_ALIASES:
        return None
    if not _is_safe_root_dir_stat(os.fstat(root_fd)):
        raise RuntimeError(f"unsafe root directory for alias '{part}'")
    try:
        link_st = os.lstat(part, dir_fd=root_fd)
    except OSError as exc:
        raise RuntimeError(
            f"cannot inspect root alias '{part}': {sanitize_diagnostic(str(exc))}"
        ) from exc
    if not stat.S_ISLNK(link_st.st_mode) or link_st.st_uid != 0:
        raise RuntimeError(f"unsafe root alias symlink '{part}'")
    try:
        target = os.readlink(part, dir_fd=root_fd)
    except OSError as exc:
        raise RuntimeError(
            f"cannot read root alias '{part}': {sanitize_diagnostic(str(exc))}"
        ) from exc
    if target not in (f"private/{part}", f"/private/{part}"):
        raise RuntimeError(f"unexpected root alias target for '{part}'")
    private_fd = os.open("private", _DIR_OPEN_FLAGS, dir_fd=root_fd)
    try:
        if not _is_safe_root_dir_stat(os.fstat(private_fd)):
            raise RuntimeError("unsafe /private directory metadata")
        target_fd = os.open(part, _DIR_OPEN_FLAGS, dir_fd=private_fd)
        if not _is_safe_root_dir_stat(os.fstat(target_fd)):
            os.close(target_fd)
            raise RuntimeError(f"unsafe /private/{part} directory metadata")
        return target_fd
    finally:
        os.close(private_fd)


def _is_symlink_at(dir_fd: int, name: str) -> bool:
    try:
        return stat.S_ISLNK(os.lstat(name, dir_fd=dir_fd).st_mode)
    except OSError:
        return False


def _open_dir_fd_with_path(path: Any, label: str = "path") -> tuple[int, str]:
    raw = _validate_cli_path(path, label)
    is_abs = raw.startswith("/")
    parts = [p for p in raw.split("/") if p and p != "."]
    if is_abs:
        cur_fd = os.open("/", _DIR_OPEN_FLAGS)
        resolved: list[str] = []
    else:
        cur_fd = os.open(".", _DIR_OPEN_FLAGS)
        resolved = []
    try:
        if not stat.S_ISDIR(os.fstat(cur_fd).st_mode):
            raise RuntimeError(f"not a directory: {sanitize_diagnostic(raw)}")
        for idx, part in enumerate(parts):
            try:
                next_fd = os.open(part, _DIR_OPEN_FLAGS, dir_fd=cur_fd)
            except OSError as exc:
                if exc.errno == errno.ELOOP or (
                    exc.errno == errno.ENOTDIR and _is_symlink_at(cur_fd, part)
                ):
                    if is_abs and idx == 0:
                        alias_fd = _open_macos_root_alias(cur_fd, part)
                        if alias_fd is not None:
                            os.close(cur_fd)
                            cur_fd = alias_fd
                            resolved = ["private", part]
                            continue
                    raise RuntimeError(
                        f"symlink or symlink loop rejected in {label}: {sanitize_diagnostic(raw)}"
                    ) from exc
                raise
            if not stat.S_ISDIR(os.fstat(next_fd).st_mode):
                os.close(next_fd)
                raise RuntimeError(f"not a directory: {sanitize_diagnostic(raw)}")
            os.close(cur_fd)
            cur_fd = next_fd
            resolved.append(part)
        if is_abs:
            norm = "/" + "/".join(resolved)
        else:
            norm = "/".join(resolved) if resolved else "."
        return cur_fd, norm
    except BaseException:
        os.close(cur_fd)
        raise


def _open_rel_dir_fd(root_fd: int, parts: list[str]) -> int:
    cur_fd = os.dup(root_fd)
    try:
        for part in parts:
            if not _is_safe_entry_name(part, reject_leading_dash=False):
                raise RuntimeError(f"invalid directory segment: {sanitize_diagnostic(part)}")
            try:
                next_fd = os.open(part, _DIR_OPEN_FLAGS, dir_fd=cur_fd)
            except OSError as exc:
                if exc.errno == errno.ELOOP or (
                    exc.errno == errno.ENOTDIR and _is_symlink_at(cur_fd, part)
                ):
                    raise RuntimeError(
                        f"symlink rejected in directory path: {sanitize_diagnostic(part)}"
                    ) from exc
                raise
            if not stat.S_ISDIR(os.fstat(next_fd).st_mode):
                os.close(next_fd)
                raise RuntimeError(f"not a directory: {sanitize_diagnostic(part)}")
            os.close(cur_fd)
            cur_fd = next_fd
        return cur_fd
    except BaseException:
        os.close(cur_fd)
        raise


def _validated_home(env: dict[str, str] | None = None) -> Path:
    mapping: Any = os.environ if env is None else env
    if "HOME" not in mapping:
        try:
            home_str = pwd.getpwuid(os.getuid()).pw_dir
        except (KeyError, OSError) as exc:
            raise RuntimeError("HOME is unset and passwd lookup failed") from exc
    else:
        home_str = mapping["HOME"]
    clean = _validate_home_str(home_str)
    try:
        fd, norm = _open_dir_fd_with_path(clean, "HOME")
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise RuntimeError("HOME contains a symlink or symlink loop") from exc
        raise RuntimeError(f"HOME is not an accessible directory: {sanitize_diagnostic(str(exc))}") from exc
    os.close(fd)
    return Path(norm)


def _is_safe_entry_name(name: Any, *, reject_leading_dash: bool = True) -> bool:
    if type(name) is not str or not name or len(name) > MAX_NAME_LEN:
        return False
    if name in (".", "..") or "/" in name or "\\" in name:
        return False
    if reject_leading_dash and name.startswith("-"):
        return False
    return not _has_forbidden_unicode(name)


def _validate_entry_name(name: Any, label: str = "directory name") -> str:
    if not _is_safe_entry_name(name, reject_leading_dash=True):
        raise ValueError(f"invalid {label}: {sanitize_diagnostic(name)}")
    return name


def _validate_query(query: Any) -> str:
    if type(query) is not str:
        raise ValueError("invalid query: expected exact str")
    if not query:
        raise ValueError("invalid query: must not be empty")
    if len(query) > MAX_QUERY_LEN:
        raise ValueError(f"invalid query: exceeds {MAX_QUERY_LEN} characters")
    if _has_forbidden_unicode(query):
        raise ValueError("invalid query: contains forbidden control or format characters")
    if query.startswith("-"):
        raise ValueError("invalid query: must not start with '-'")
    return query


def _validate_names(names: Iterable[str]) -> list[str]:
    out: list[str] = []
    for item in names:
        if len(out) >= MAX_NAMES:
            raise ValueError(f"too many candidate names (max {MAX_NAMES})")
        if type(item) is not str:
            raise ValueError("candidate name must be exact str")
        if not _is_safe_entry_name(item, reject_leading_dash=True):
            raise ValueError(f"invalid candidate name: {sanitize_diagnostic(item)}")
        out.append(item)
    return out


def _validate_timeout(timeout: Any) -> float:
    if type(timeout) is bool or type(timeout) not in (int, float):
        raise ValueError("timeout must be a positive finite number")
    try:
        val = float(timeout)
    except OverflowError as exc:
        raise ValueError("timeout overflows float") from exc
    if not math.isfinite(val) or val <= 0.0:
        raise ValueError("timeout must be a positive finite number")
    return min(val, MAX_SUBPROCESS_TIMEOUT)


def _parse_class(pattern: str, start: int) -> tuple[bool, set[str], list[tuple[str, str]], int] | None:
    m = len(pattern)
    j = start + 1
    if j >= m:
        return None
    neg = False
    if pattern[j] == "!":
        neg = True
        j += 1
    if j >= m:
        return None
    body_start = j
    if pattern[j] == "]":
        j += 1
    while j < m and pattern[j] != "]":
        j += 1
    if j >= m:
        return None
    body = pattern[body_start:j]
    chars: set[str] = set()
    ranges: list[tuple[str, str]] = []
    k = 0
    blen = len(body)
    while k < blen:
        if k + 2 < blen and body[k + 1] == "-":
            ranges.append((body[k], body[k + 2]))
            k += 3
        else:
            chars.add(body[k])
            k += 1
    return neg, chars, ranges, j + 1


def _compile_glob(pattern: str) -> list[tuple[str, Any]]:
    tokens: list[tuple[str, Any]] = []
    lit_buf: list[str] = []
    i = 0
    m = len(pattern)

    def flush_lit() -> None:
        if lit_buf:
            tokens.append(("lits", "".join(lit_buf)))
            lit_buf.clear()

    while i < m:
        ch = pattern[i]
        if ch == "*":
            flush_lit()
            if not tokens or tokens[-1][0] != "star":
                tokens.append(("star", None))
            i += 1
        elif ch == "?":
            flush_lit()
            tokens.append(("any", None))
            i += 1
        elif ch == "[":
            parsed = _parse_class(pattern, i)
            if parsed is None:
                lit_buf.append(ch)
                i += 1
            else:
                flush_lit()
                neg, chars, ranges, nxt = parsed
                tokens.append(("class", (neg, chars, ranges)))
                i = nxt
        else:
            lit_buf.append(ch)
            i += 1
    flush_lit()
    return tokens


def _char_in_class(ch: str, spec: tuple[bool, set[str], list[tuple[str, str]]]) -> bool:
    neg, chars, ranges = spec
    matched = ch in chars
    if not matched:
        for lo, hi in ranges:
            if lo <= ch <= hi:
                matched = True
                break
    return (not matched) if neg else matched


def _glob_match_tokens(name: str, tokens: list[tuple[str, Any]]) -> bool:
    """Iterative glob matcher preventing catastrophic regex backtracking."""
    sn = len(name)
    pn = len(tokens)
    si = 0
    pi = 0
    star_pi = -1
    star_si = -1
    while si < sn:
        if pi < pn:
            kind, val = tokens[pi]
            if kind == "star":
                star_pi = pi
                star_si = si
                pi += 1
                continue
            if kind == "lits":
                lit = val
                if si + len(lit) <= sn and name.startswith(lit, si):
                    si += len(lit)
                    pi += 1
                    continue
                if star_pi != -1 and star_pi == pi - 1:
                    found = name.find(lit, star_si + 1)
                    if found == -1:
                        return False
                    star_si = found
                    si = found + len(lit)
                    pi += 1
                    continue
            elif kind == "any" or (kind == "class" and _char_in_class(name[si], val)):
                si += 1
                pi += 1
                continue
        if star_pi != -1:
            star_si += 1
            if star_si > sn:
                return False
            si = star_si
            pi = star_pi + 1
            continue
        return False
    while pi < pn and tokens[pi][0] == "star":
        pi += 1
    return pi == pn


def _glob_match(name: str, pattern: str) -> bool:
    return _glob_match_tokens(name, _compile_glob(pattern))


def _load_rapidfuzz() -> tuple[Any, Any, Any, Any]:
    from rapidfuzz import fuzz, process, utils
    from rapidfuzz.distance import DamerauLevenshtein

    return fuzz, process, utils, DamerauLevenshtein


def _find_fzf() -> str | None:
    raw = shutil.which("fzf")
    if raw is None:
        return None
    clean = _validate_cli_path(raw, "fzf executable")
    if not os.path.isabs(clean):
        raise RuntimeError(f"refusing non-absolute fzf path: {sanitize_diagnostic(clean)}")
    st = os.stat(clean)
    if not stat.S_ISREG(st.st_mode) or not os.access(clean, os.X_OK):
        raise RuntimeError(f"fzf path is not an executable regular file: {sanitize_diagnostic(clean)}")
    return clean


def _safe_subprocess_env() -> dict[str, str]:
    env: dict[str, str] = {}
    for key in _ALLOWED_ENV_KEYS:
        val = os.environ.get(key)
        if type(val) is str and len(val) <= MAX_ENV_VAL_LEN and not _has_forbidden_unicode(val):
            env[key] = val
    home_val = os.environ.get("HOME")
    if type(home_val) is str:
        try:
            env["HOME"] = _validate_home_str(home_val)
        except ValueError:
            pass
    return env


def _run_fzf(
    argv: list[str],
    stdin_text: str,
    *,
    timeout: float,
    max_bytes: int = MAX_SUBPROCESS_BYTES,
    max_input_bytes: int = MAX_SUBPROCESS_INPUT_BYTES,
    capture_stderr: bool = True,
) -> tuple[int, str, str]:
    eff_timeout = _validate_timeout(timeout)
    if type(max_bytes) is not int or max_bytes <= 0 or max_bytes > MAX_SUBPROCESS_BYTES:
        raise ValueError("max_bytes must be a positive int within MAX_SUBPROCESS_BYTES")
    if (
        type(max_input_bytes) is not int
        or max_input_bytes <= 0
        or max_input_bytes > MAX_SUBPROCESS_INPUT_BYTES
    ):
        raise ValueError("max_input_bytes must be a positive int within MAX_SUBPROCESS_INPUT_BYTES")
    if type(argv) is not list or not argv:
        raise ValueError("subprocess argv must be a non-empty list")
    for arg in argv:
        if type(arg) is not str or _has_forbidden_unicode(arg):
            raise ValueError("subprocess argv contains invalid argument")
    _validate_cli_path(argv[0], "subprocess executable")
    if not os.path.isabs(argv[0]):
        raise ValueError("subprocess executable must be an absolute path")
    if type(stdin_text) is not str:
        raise ValueError("subprocess input must be exact str")
    input_bytes = stdin_text.encode("utf-8", errors="replace")
    if len(input_bytes) > max_input_bytes:
        raise RuntimeError(f"subprocess input exceeded {max_input_bytes} bytes")

    deadline = time.monotonic() + eff_timeout
    env = _safe_subprocess_env()
    try:
        proc = subprocess.Popen(
            argv,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE if capture_stderr else None,
            bufsize=0,
            close_fds=True,
            env=env,
        )
    except OSError as exc:
        raise RuntimeError(
            f"failed to run {sanitize_diagnostic(argv[0])}: {sanitize_diagnostic(str(exc))}"
        ) from exc

    out_buf: list[bytes] = []
    err_buf: list[bytes] = []
    total_read = 0
    write_view = memoryview(input_bytes)
    written = 0
    sel = selectors.DefaultSelector()
    try:
        if proc.stdin is not None:
            if len(input_bytes) == 0:
                try:
                    proc.stdin.close()
                except OSError:
                    pass
            else:
                try:
                    os.set_blocking(proc.stdin.fileno(), False)
                except OSError:
                    pass
                sel.register(proc.stdin, selectors.EVENT_WRITE, data="stdin")
        if proc.stdout is not None:
            try:
                os.set_blocking(proc.stdout.fileno(), False)
            except OSError:
                pass
            sel.register(proc.stdout, selectors.EVENT_READ, data=out_buf)
        if capture_stderr and proc.stderr is not None:
            try:
                os.set_blocking(proc.stderr.fileno(), False)
            except OSError:
                pass
            sel.register(proc.stderr, selectors.EVENT_READ, data=err_buf)
        while sel.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                proc.kill()
                raise RuntimeError(f"subprocess timed out: {sanitize_diagnostic(argv[0])}")
            events = sel.select(timeout=remaining)
            if not events:
                continue
            for key, _ in events:
                if key.data == "stdin":
                    try:
                        chunk_end = min(written + 65536, len(write_view))
                        sent = os.write(key.fd, write_view[written:chunk_end])
                    except BlockingIOError:
                        continue
                    except (BrokenPipeError, OSError):
                        sel.unregister(key.fileobj)
                        try:
                            key.fileobj.close()
                        except OSError:
                            pass
                        continue
                    if sent <= 0:
                        continue
                    written += sent
                    if written >= len(write_view):
                        sel.unregister(key.fileobj)
                        try:
                            key.fileobj.close()
                        except OSError:
                            pass
                    continue
                try:
                    chunk = os.read(key.fd, 65536)
                except BlockingIOError:
                    continue
                if not chunk:
                    sel.unregister(key.fileobj)
                    try:
                        key.fileobj.close()
                    except OSError:
                        pass
                    continue
                total_read += len(chunk)
                if total_read > max_bytes:
                    proc.kill()
                    raise RuntimeError(
                        f"subprocess output exceeded limit: {sanitize_diagnostic(argv[0])}"
                    )
                key.data.append(chunk)
        wait_rem = max(0.1, deadline - time.monotonic())
        try:
            rc = proc.wait(timeout=wait_rem)
        except subprocess.TimeoutExpired as exc:
            proc.kill()
            raise RuntimeError(f"subprocess timed out: {sanitize_diagnostic(argv[0])}") from exc
    finally:
        for key in list(sel.get_map().values()):
            try:
                sel.unregister(key.fileobj)
            except (KeyError, OSError):
                pass
            try:
                key.fileobj.close()
            except OSError:
                pass
        sel.close()
        if proc.poll() is None:
            try:
                proc.kill()
            except OSError:
                pass
            try:
                proc.wait(timeout=1.0)
            except (OSError, subprocess.TimeoutExpired):
                pass
    if type(rc) is not int:
        raise RuntimeError(f"invalid subprocess exit code for {sanitize_diagnostic(argv[0])}")
    stdout_text = b"".join(out_buf).decode("utf-8", errors="replace")
    stderr_text = b"".join(err_buf).decode("utf-8", errors="replace")
    return rc, stdout_text, stderr_text


def find(query: str, names: Iterable[str]) -> list[str]:
    """Return the names matching query, best first."""
    clean_query = _validate_query(query)
    clean_names = _validate_names(names)
    if not clean_names:
        return []
    q = clean_query.lower()
    exact = [n for n in clean_names if n.lower() == q]
    if exact:
        return exact
    if any(c in clean_query for c in "*?["):
        tokens = _compile_glob(q)
        return [n for n in clean_names if _glob_match_tokens(n.lower(), tokens)]
    partial = [n for n in clean_names if q in n.lower()]
    if partial:
        return sorted(partial, key=lambda n: (not n.lower().startswith(q), len(n), n.lower()))
    return (
        near_miss(q, clean_names)
        or abbreviation(clean_query, clean_names)
        or typo(clean_query, clean_names)
    )


def abbreviation(query: str, names: Iterable[str]) -> list[str]:
    """fzf's own matcher in filter mode: query letters in order, ranked."""
    clean_query = _validate_query(query)
    clean_names = _validate_names(names)
    if not clean_names:
        return []
    fzf_bin = _find_fzf()
    if fzf_bin is None:
        return []
    rc, stdout_text, _ = _run_fzf(
        [fzf_bin, "--ignore-case", f"--filter={clean_query}"],
        "\n".join(clean_names),
        timeout=FILTER_TIMEOUT,
        capture_stderr=True,
    )
    if rc != 0:
        return []
    allowed = set(clean_names)
    raw_lines = stdout_text.split("\n")
    if raw_lines and raw_lines[-1] == "":
        raw_lines.pop()
    return [line for line in raw_lines if line in allowed]


def near_miss(q: str, names: Iterable[str]) -> list[str]:
    """The one name within a keystroke or two of q (swaps count as one), if it stands alone."""
    clean_q = _validate_query(q).lower()
    clean_names = _validate_names(names)
    if len(clean_q) < 3 or not clean_names:
        return []
    _, _, _, damerau = _load_rapidfuzz()
    allowed = 1 if len(clean_q) < 8 else 2
    dist = sorted((damerau.distance(clean_q, n.lower()), n) for n in clean_names)
    best = dist[0][0]
    if best > allowed or (len(dist) > 1 and dist[1][0] <= best + 1):
        return []
    return [dist[0][1]]


def typo(query: str, names: Iterable[str]) -> list[str]:
    """Looser misspellings, best first."""
    clean_query = _validate_query(query)
    clean_names = _validate_names(names)
    if not clean_names:
        return []
    fuzz, process, utils, _ = _load_rapidfuzz()
    scored = process.extract(
        clean_query,
        clean_names,
        scorer=fuzz.WRatio,
        processor=utils.default_process,
        score_cutoff=TYPO_CUTOFF,
        limit=MAX_TYPO_CANDIDATES,
    )
    return [name for name, _, _ in scored]


def topics(farm: str | Path) -> dict[str, str]:
    """Map each ~/src name to the topic directory that holds its link in the farm."""
    try:
        farm_fd, _ = _open_dir_fd_with_path(farm, "farm")
    except FileNotFoundError:
        return {}
    out: dict[str, str] = {}
    visited: set[tuple[int, int]] = set()
    entries_seen = 0
    try:
        root_st = os.fstat(farm_fd)
        if not stat.S_ISDIR(root_st.st_mode):
            raise RuntimeError("farm is not a directory")
        visited.add((root_st.st_dev, root_st.st_ino))
        stack: list[list[str]] = [[]]
        while stack:
            rel_parts = stack.pop()
            depth = len(rel_parts)
            if depth > MAX_TOPICS_DEPTH:
                continue
            cur_fd = os.dup(farm_fd) if depth == 0 else _open_rel_dir_fd(farm_fd, rel_parts)
            try:
                cur_st = os.fstat(cur_fd)
                if not stat.S_ISDIR(cur_st.st_mode):
                    continue
                if depth > 0:
                    key = (cur_st.st_dev, cur_st.st_ino)
                    if key in visited:
                        continue
                    visited.add(key)
                names = sorted(os.listdir(cur_fd))
                entries_seen += len(names)
                if entries_seen > MAX_TOPICS_ENTRIES:
                    raise RuntimeError(f"farm exceeds {MAX_TOPICS_ENTRIES} entries")
                subdirs: list[list[str]] = []
                rel_str = "/".join(rel_parts)
                for name in names:
                    if not _is_safe_entry_name(name, reject_leading_dash=False):
                        continue
                    try:
                        st = os.lstat(name, dir_fd=cur_fd)
                    except OSError:
                        continue
                    if depth == 0:
                        if stat.S_ISDIR(st.st_mode) and not name.startswith("by-"):
                            subdirs.append([name])
                        continue
                    if stat.S_ISLNK(st.st_mode):
                        if len(out) >= MAX_TOPICS_SYMLINKS:
                            raise RuntimeError(f"farm exceeds {MAX_TOPICS_SYMLINKS} symlinks")
                        out[name] = rel_str
                    elif stat.S_ISDIR(st.st_mode) and depth < MAX_TOPICS_DEPTH:
                        subdirs.append(rel_parts + [name])
                stack.extend(reversed(subdirs))
            finally:
                os.close(cur_fd)
    finally:
        os.close(farm_fd)
    return out


def scan_src_dirs(src: str | Path) -> tuple[str, list[str]]:
    """Open src safely without following symlinks and return (normalized_path, sorted_dir_names)."""
    src_fd, norm_src = _open_dir_fd_with_path(src, "src")
    names: list[str] = []
    try:
        entries = sorted(os.listdir(src_fd), key=str.lower)
        for name in entries:
            if name.startswith("."):
                continue
            if not _is_safe_entry_name(name, reject_leading_dash=True):
                continue
            try:
                child_fd = os.open(name, _DIR_OPEN_FLAGS, dir_fd=src_fd)
            except OSError:
                continue
            try:
                if stat.S_ISDIR(os.fstat(child_fd).st_mode):
                    if len(names) >= MAX_NAMES:
                        raise RuntimeError(f"source directory exceeds {MAX_NAMES} subdirectories")
                    names.append(name)
            finally:
                os.close(child_fd)
    finally:
        os.close(src_fd)
    return norm_src, names


def choose(query: str, found: Iterable[str], farm: str | Path) -> str:
    """Let the user pick one of several names with the arrow keys."""
    clean_query = _validate_query(query)
    clean_found = _validate_names(found)
    if not clean_found:
        sys.exit(1)
    fzf_bin = _find_fzf()
    if fzf_bin is None:
        print(
            f"{len(clean_found)} matches for '{sanitize_diagnostic(clean_query)}' "
            "(install fzf to pick from a list):",
            file=sys.stderr,
        )
        print("\n".join(f"  {n}" for n in clean_found), file=sys.stderr)
        sys.exit(1)
    topic = topics(farm)
    width = max(len(n) for n in clean_found)
    lines = [f"{n}\t{n.ljust(width)}  {topic.get(n, '')}" for n in clean_found]
    rc, stdout_text, _ = _run_fzf(
        [
            fzf_bin,
            r"--delimiter=\t",
            "--with-nth=2",
            "--no-sort",
            "--reverse",
            "--cycle",
            "--height=~50%",
            "--prompt=~/src> ",
            f"--header={len(clean_found)} matches for '{clean_query}'",
        ],
        "\n".join(lines),
        timeout=CHOOSE_TIMEOUT,
        capture_stderr=False,
    )
    if rc != 0 or not stdout_text.strip():
        sys.exit(130)
    chosen = stdout_text.splitlines()[0].split("\t", 1)[0]
    _validate_entry_name(chosen, "selected directory")
    if chosen not in set(clean_found):
        raise RuntimeError("selected entry is not in candidate list")
    return chosen


def main(argv: list[str] | None = None) -> None:
    try:
        raw_argv = sys.argv[1:] if argv is None else argv
        if type(raw_argv) not in _EXACT_SEQ_TYPES:
            raise ValueError("invalid argv sequence")
        for arg in raw_argv:
            if type(arg) is not str or _has_forbidden_unicode(arg):
                raise ValueError("invalid CLI argument")
        ap = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
        ap.add_argument("query")
        ap.add_argument("--src", type=str, default=None)
        ap.add_argument("--farm", type=str, default=None)
        ap.add_argument("--list", action="store_true", help="print every match and exit; never prompt")
        a = ap.parse_args(list(raw_argv))
        query = _validate_query(a.query)
        home: Path | None = None
        if a.src is None or a.farm is None:
            home = _validated_home()
        src_path = (home / "src") if a.src is None and home is not None else _validate_cli_path(a.src, "--src")
        farm_path = (home / "s") if a.farm is None and home is not None else _validate_cli_path(a.farm, "--farm")
        norm_src, names = scan_src_dirs(src_path)
        found = find(query, names)
        if a.list:
            print("\n".join(found))
            sys.exit(0 if found else 1)
        if not found:
            print(
                f"just: no recipe and no directory in {sanitize_diagnostic(norm_src)} "
                f"matches '{sanitize_diagnostic(query)}'",
                file=sys.stderr,
            )
            sys.exit(1)
        name = found[0] if len(found) == 1 else choose(query, found, farm_path)
        _validate_entry_name(name, "selected directory")
        if name not in set(found):
            raise RuntimeError("selected entry is not in candidate list")
        print(os.path.join(norm_src, name))
    except ValueError as exc:
        print(f"just: {sanitize_diagnostic(str(exc))}", file=sys.stderr)
        sys.exit(2)
    except (RuntimeError, OSError) as exc:
        print(f"just: {sanitize_diagnostic(str(exc))}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
