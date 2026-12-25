#!/usr/bin/env python3
"""Build and install SudoAskDialog.app into ~/.local/libexec/sudo-ask-dialog/SudoAskDialog.app.

    build.py [--if-stale]   build when missing or source SHA-256 differs
    build.py --force        rebuild now
    build.py --status       print missing / stale / ok
    build.py --check        `swiftc -typecheck` only (no bundle)
    build.py --self-test    compile into temp dir and run `--self-test` (headless)
    build.py --demo [KIND]  launch interactive demo (approval | root | grant | critical)
    --dest DIR              install destination (default ~/.local/libexec/sudo-ask-dialog/SudoAskDialog.app)

No shell, argv lists only, atomic swap of the installed bundle, ad-hoc codesigned.
"""

from __future__ import annotations

import argparse
import collections.abc
import contextlib
import errno
import fcntl
import hashlib
import hmac
import math
import os
import platform
import pwd
import re
import secrets
import selectors
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
import urllib.parse
from pathlib import Path

HERE = Path(__file__).resolve().parent
TARGET_OS = "macosx15"
SWIFTC_ARGS = ["-O", "-swift-version", "5", "-framework", "AppKit", "-framework", "CoreGraphics"]

_CLT_DEVELOPER_DIR = "/Library/Developer/CommandLineTools"
_EXE_NAME = "sudo-ask-dialog"
_PLIST_NAME = "Info.plist"
_STAMP_NAME = "source.sha256"
_LOCK_FILENAME = ".sudo-ask-dialog-build.lock"
_DEMO_KINDS = frozenset(("approval", "root", "grant", "critical"))

_MAX_PATH_BYTES = 4096
_MAX_PATH_PARTS = 256
_MAX_NAME_BYTES = 200
_MAX_DIR_SCAN = 4096
_MAX_SOURCE_FILES = 128
_MAX_SOURCE_FILE_BYTES = 4 * 1024 * 1024
_MAX_TOTAL_SOURCE_BYTES = 16 * 1024 * 1024
_MAX_STAMP_BYTES = 4096
_MAX_EXE_BYTES = 64 * 1024 * 1024
_MAX_DIGEST_LEN = 128
_MAX_RMTREE_DEPTH = 16
_MAX_RMTREE_ENTRIES = 4096

_MAX_TIMEOUT_INT = 3600
_MAX_TIMEOUT_SECS = 3600.0
_MAX_OUTPUT_BYTES = 2 * 1024 * 1024
_KILL_REAP_TIMEOUT = 5.0
_READ_CHUNK_BYTES = 65536

_DIR_OPEN_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
_FILE_OPEN_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
_LOCK_OPEN_FLAGS = os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC

_PEM_BEGIN = "-" * 5 + "BEGIN "
_PEM_END = "-" * 5 + "END "
_PEM_DASHES = "-" * 5
_PEM_HEADER_MAX = 512

_CTRL_OR_ESC_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")
_SCHEME_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+.-")
_AUTH_HDR_RE = re.compile(
    r"""\b((?:proxy-)?authorization)(["']?[ \t]*[:=][ \t]*)""",
    re.IGNORECASE,
)
_BEARER_RE = re.compile(
    r"""\b(bearer)([ \t]+)(?:"(?:\\.|[^"\\\r\n])*"|'(?:\\.|[^'\\\r\n])*'|[A-Za-z0-9._~+/=-]{8,})""",
    re.IGNORECASE,
)
_URL_STOP_CHARS = frozenset(" \t\r\n<>\"'`")
_PARAM_VAL_STOP = frozenset(" \t\r\n<>\"'&;#?)]},")
_PARAM_KEY_STOP = frozenset(" \t\r\n/<>\"'&;#?()[]{}=,\\")
_AUTH_TOK_STOP = frozenset(" \t\r\n,;}\"]'\\)")
_PARAM_KEY_MAX = 128

_SENSITIVE_PARAM_NAMES = frozenset(
    (
        "access_key",
        "access_key_id",
        "access_token",
        "api_key",
        "api_secret",
        "api_token",
        "apikey",
        "app_secret",
        "auth",
        "auth_token",
        "authorization",
        "basic",
        "bearer",
        "bearer_token",
        "client_secret",
        "client_token",
        "cookie",
        "credential",
        "credentials",
        "csrf_token",
        "digest",
        "encryption_key",
        "id_token",
        "jsessionid",
        "jwt",
        "master_key",
        "oauth_token",
        "otp",
        "pass",
        "passphrase",
        "passwd",
        "password",
        "personal_token",
        "phpsessid",
        "pin",
        "private_key",
        "private_token",
        "proxy_authorization",
        "pwd",
        "refresh_token",
        "secret",
        "secret_access_key",
        "secret_key",
        "session",
        "session_id",
        "session_key",
        "session_token",
        "sessionid",
        "set_cookie",
        "shared_secret",
        "sid",
        "sig",
        "signature",
        "signing_secret",
        "subscription_key",
        "token",
        "totp",
        "webhook_secret",
        "x_amz_credential",
        "x_amz_security_token",
        "x_amz_signature",
        "x_api_key",
        "x_auth_token",
        "x_goog_credential",
        "x_goog_signature",
    )
)

_SENSITIVE_PARAM_SUFFIXES = (
    "_access_key",
    "_api_key",
    "_apikey",
    "_auth_key",
    "_cookie",
    "_credential",
    "_credentials",
    "_jwt",
    "_passphrase",
    "_passwd",
    "_password",
    "_private_key",
    "_secret",
    "_secret_key",
    "_session_key",
    "_signature",
    "_token",
)

_MIN_SENSITIVE_PARAM_LEN = min(len(name) for name in _SENSITIVE_PARAM_NAMES)
_SSH_SCHEMES = frozenset(("ssh", "git+ssh", "sftp"))
_REDACTED = "[REDACTED]"


def _has_control_chars(text: str) -> bool:
    for ch in text:
        code = ord(ch)
        if code < 0x20 or code == 0x7F or 0x80 <= code <= 0x9F:
            return True
    return False


def _strip_ansi_and_controls(text: str) -> str:
    """Single-pass ECMA-48 ANSI and C0/DEL/C1 stripper (O(N), no backtracking)."""
    n = len(text)
    if n == 0:
        return text
    match = _CTRL_OR_ESC_RE.search(text)
    if match is None:
        return text
    out: list[str] = []
    pos = 0
    while pos < n:
        match = _CTRL_OR_ESC_RE.search(text, pos)
        if match is None:
            out.append(text[pos:])
            break
        mpos = match.start()
        if mpos > pos:
            out.append(text[pos:mpos])
        code = ord(text[mpos])
        if code == 0x1B:
            nxt_pos = mpos + 1
            if nxt_pos >= n:
                pos = n
                break
            nxt = ord(text[nxt_pos])
            if nxt == 0x5B:  # CSI: ESC [
                k = nxt_pos + 1
                while k < n and 0x30 <= ord(text[k]) <= 0x3F:
                    k += 1
                while k < n and 0x20 <= ord(text[k]) <= 0x2F:
                    k += 1
                if k < n and 0x40 <= ord(text[k]) <= 0x7E:
                    pos = k + 1
                else:
                    pos = k
            elif nxt == 0x5D:  # OSC: ESC ] (multiline; BEL or ST terminates)
                pos = _consume_string_cmd(text, nxt_pos + 1, allow_bel=True)
            elif nxt in (0x50, 0x58, 0x5E, 0x5F):  # DCS, SOS, PM, APC (multiline; ST terminates)
                pos = _consume_string_cmd(text, nxt_pos + 1, allow_bel=False)
            elif 0x20 <= nxt <= 0x2E:  # ECMA-48 nF (0x20..0x2E; leaves ESC /def -> '/def')
                k = nxt_pos + 1
                while k < n and 0x20 <= ord(text[k]) <= 0x2F:
                    k += 1
                if k < n and 0x30 <= ord(text[k]) <= 0x7E:
                    pos = k + 1
                else:
                    pos = k
            elif 0x30 <= nxt <= 0x7E:  # Fp / Fe / Fs two-byte escape
                pos = nxt_pos + 1
            else:
                # Drops only ESC so e.g. ESC /def preserves '/def'
                pos = nxt_pos
        elif code == 0x9B:  # C1 CSI
            k = mpos + 1
            while k < n and 0x30 <= ord(text[k]) <= 0x3F:
                k += 1
            while k < n and 0x20 <= ord(text[k]) <= 0x2F:
                k += 1
            if k < n and 0x40 <= ord(text[k]) <= 0x7E:
                pos = k + 1
            else:
                pos = k
        elif code == 0x9D:  # C1 OSC
            pos = _consume_string_cmd(text, mpos + 1, allow_bel=True)
        elif code in (0x90, 0x98, 0x9E, 0x9F):  # C1 DCS, SOS, PM, APC
            pos = _consume_string_cmd(text, mpos + 1, allow_bel=False)
        else:
            # Drop C0 (except \t and \n), \r, DEL, and remaining C1 controls
            pos = mpos + 1
    return "".join(out)


def _consume_string_cmd(text: str, start: int, *, allow_bel: bool) -> int:
    n = len(text)
    k = start
    while k < n:
        ch = text[k]
        if ch == "\x9c":
            return k + 1
        if allow_bel and ch == "\x07":
            return k + 1
        if ch == "\x1b" and k + 1 < n and text[k + 1] == "\\":
            return k + 2
        k += 1
    return n


def _redact_pem(text: str) -> str:
    if _PEM_BEGIN not in text:
        return text
    n = len(text)
    out: list[str] = []
    cur = 0
    while cur < n:
        bpos = text.find(_PEM_BEGIN, cur)
        if bpos == -1:
            out.append(text[cur:])
            break
        nl = text.find("\n", bpos)
        line_end = n if nl == -1 else nl
        label_start = bpos + len(_PEM_BEGIN)
        search_end = min(line_end, label_start + _PEM_HEADER_MAX)
        hdr_close = text.find(_PEM_DASHES, label_start, search_end)
        if hdr_close == -1 or hdr_close == label_start:
            out.append(text[cur:label_start])
            cur = label_start
            continue
        out.append(text[cur:bpos])
        body_start = hdr_close + len(_PEM_DASHES)
        epos = text.find(_PEM_END, body_start)
        if epos != -1:
            enl = text.find("\n", epos)
            eline_end = n if enl == -1 else enl
            elabel_start = epos + len(_PEM_END)
            eclose = text.find(_PEM_DASHES, elabel_start, min(eline_end, elabel_start + _PEM_HEADER_MAX))
            cur = eclose + len(_PEM_DASHES) if eclose != -1 else eline_end
        else:
            # Unterminated block: stop at the first blank line or EOF
            scan = body_start
            while scan < n:
                next_nl = text.find("\n", scan)
                if next_nl == -1:
                    scan = n
                    break
                after_nl = next_nl + 1
                next_line_nl = text.find("\n", after_nl)
                next_line_end = n if next_line_nl == -1 else next_line_nl
                if not text[after_nl:next_line_end].strip():
                    scan = after_nl
                    break
                scan = after_nl
            cur = scan
        out.append("[REDACTED-PEM]")
    return "".join(out)


def _scan_quoted(text: str, start: int, limit: int) -> int:
    quote = text[start]
    k = start + 1
    while k < limit:
        ch = text[k]
        if ch == "\\":
            k += 2
            continue
        if ch == quote:
            return k + 1
        k += 1
    return limit


def _scan_auth_value(text: str, start: int, line_end: int) -> tuple[int, str | None]:
    """Scan an Authorization/Proxy-Authorization value starting at start.

    Returns (end_index, outer_quote_or_None).
    """
    if start >= line_end:
        return start, None
    if text.startswith(_REDACTED, start):
        after = start + len(_REDACTED)
        if after >= line_end or text[after] in (" ", "\t", ",", ";", "}", '"', "'", ")"):
            return after, None
    first_ch = text[start]
    if first_ch in ('"', "'"):
        qend = _scan_quoted(text, start, line_end)
        return qend, first_ch

    k = start
    while k < line_end and text[k] not in _AUTH_TOK_STOP:
        k += 1
    first_tok = text[start:k]
    if not first_tok:
        return start, None

    ws = k
    while ws < line_end and text[ws] in (" ", "\t"):
        ws += 1
    if ws == k or ws >= line_end:
        return k, None

    # Second token exists on the same line
    second_start = ws
    if text[second_start] in ('"', "'"):
        qend = _scan_quoted(text, second_start, line_end)
        end = qend
        is_param_mode = first_tok.lower() == "digest"
    else:
        s_end = second_start
        eq_seen = False
        while s_end < line_end and text[s_end] not in _AUTH_TOK_STOP:
            ch = text[s_end]
            if ch == "=" and s_end > second_start and text[s_end - 1].isalnum():
                nxt = text[s_end + 1] if s_end + 1 < line_end else ""
                if nxt in ('"', "'"):
                    eq_seen = True
                    s_end = _scan_quoted(text, s_end + 1, line_end)
                    break
                if nxt and nxt != "=" and nxt not in _AUTH_TOK_STOP:
                    eq_seen = True
            s_end += 1
        end = s_end
        is_param_mode = first_tok.lower() == "digest" or eq_seen

    if not is_param_mode:
        return end, None

    # Continue across comma-separated k=v auth parameters (e.g. Digest, AWS4, custom)
    while end < line_end:
        cpos = end
        while cpos < line_end and text[cpos] in (" ", "\t"):
            cpos += 1
        if cpos >= line_end or text[cpos] != ",":
            break
        cpos += 1
        while cpos < line_end and text[cpos] in (" ", "\t"):
            cpos += 1
        if cpos >= line_end:
            break
        p_eq = cpos
        while p_eq < line_end and (text[p_eq].isalnum() or text[p_eq] in ("_", "-", ".")):
            p_eq += 1
        if p_eq == cpos or p_eq >= line_end or text[p_eq] != "=":
            break
        vpos = p_eq + 1
        if vpos < line_end and text[vpos] in ('"', "'"):
            end = _scan_quoted(text, vpos, line_end)
        else:
            while vpos < line_end and text[vpos] not in _AUTH_TOK_STOP:
                vpos += 1
            end = vpos
    return end, None


def _redact_auth_headers(text: str) -> str:
    lower = text.lower()
    if "authorization" not in lower and "bearer" not in lower:
        return text
    if "authorization" in lower:
        out: list[str] = []
        cur = 0
        n = len(text)
        while cur < n:
            match = _AUTH_HDR_RE.search(text, cur)
            if match is None:
                out.append(text[cur:])
                break
            val_start = match.end()
            nl = text.find("\n", val_start)
            line_end = n if nl == -1 else nl
            val_end, outer_quote = _scan_auth_value(text, val_start, line_end)
            if val_end == val_start:
                out.append(text[cur:val_start])
                cur = val_start
                continue
            out.append(text[cur:val_start])
            if outer_quote is not None:
                out.append(outer_quote + _REDACTED + outer_quote)
            else:
                out.append(_REDACTED)
            cur = val_end
        text = "".join(out)
    if "bearer" in text.lower():
        text = _BEARER_RE.sub(lambda m: m.group(1) + m.group(2) + _REDACTED, text)
    return text


_PCT_PARAM_DELIMS = frozenset(("3f", "3F", "23", "3b", "3B", "26"))
_PCT_QUERY_FRAG_DELIMS = frozenset(("3f", "3F", "23"))
_PCT_EQ_DELIMS = frozenset(("3d", "3D"))
_PARAM_DELIM_CHARS = frozenset("?#;&")
_HEX_CHARS = frozenset("0123456789abcdefABCDEF")
_PCT_SCHEME_SEP_RE = re.compile(r"(?:%(?:25)?3[aA]|:)(?:%(?:25)?2[fF]|/){2}")


def _match_pct_param_delim(text: str, pos: int, n: int, *, include_eq: bool = False) -> int:
    if pos + 2 < n:
        hx = text[pos + 1 : pos + 3]
        if hx in _PCT_PARAM_DELIMS or (include_eq and hx in _PCT_EQ_DELIMS):
            return 3
        if hx == "25" and pos + 4 < n:
            hx2 = text[pos + 3 : pos + 5]
            if hx2 in _PCT_PARAM_DELIMS or (include_eq and hx2 in _PCT_EQ_DELIMS):
                return 5
    return 0


def _match_pct_eq_delim(text: str, pos: int, n: int) -> int:
    if pos + 2 < n:
        hx = text[pos + 1 : pos + 3]
        if hx in _PCT_EQ_DELIMS:
            return 3
        if hx == "25" and pos + 4 < n and text[pos + 3 : pos + 5] in _PCT_EQ_DELIMS:
            return 5
    return 0


def _is_valid_host_port(text: str, start: int, end: int) -> bool:
    """Return True if text[start:end] is a host or host:port without a userinfo colon."""
    if start >= end:
        return False
    if text[start] == "[":
        rb = text.find("]", start + 1, end)
        if rb == -1 or rb == start + 1:
            return False
        if rb + 1 == end:
            return True
        if text[rb + 1] != ":":
            return False
        port_start = rb + 2
    else:
        colon = text.find(":", start, end)
        if colon == -1:
            pos = text.find("%", start, end)
            while pos != -1:
                if pos + 2 < end and text[pos + 1 : pos + 3] in ("3a", "3A"):
                    return False
                pos = text.find("%", pos + 1, end)
            return True
        if colon == start:
            return False
        port_start = colon + 1
    if port_start >= end or end - port_start > 5 or text[port_start] == "0":
        return False
    port_val = 0
    for idx in range(port_start, end):
        ch = text[idx]
        if not ("0" <= ch <= "9"):
            return False
        port_val = port_val * 10 + (ord(ch) - 48)
    return 1 <= port_val <= 65535


def _is_userinfo_before_slash_at(
    text: str,
    host_start: int,
    auth_end: int,
    slash_at: tuple[int, int],
    path_end: int,
    *,
    check_pct_slash: bool = False,
) -> bool:
    spos, slen = slash_at
    if spos + slen >= path_end:
        return True
    if spos >= auth_end + 2 and text[spos - 2 : spos] == "//":
        return True
    if spos >= auth_end + 3 and text[spos - 3 : spos].lower() == "%2f":
        return True
    if check_pct_slash:
        return True
    return not _is_valid_host_port(text, host_start, auth_end)


def _find_authority_end(text: str, start: int, end: int) -> int:
    k = start
    while k < end:
        ch = text[k]
        if ch in ("/", "?", "#") or ch in _URL_STOP_CHARS:
            return k
        if ch == "%" and k + 2 < end:
            hx = text[k + 1 : k + 3].lower()
            if hx in ("2f", "3f", "23"):
                return k
        k += 1
    return end


def _find_path_end(text: str, start: int, end: int) -> int:
    k = start
    while k < end:
        ch = text[k]
        if ch in ("?", "#") or ch in _URL_STOP_CHARS:
            return k
        if ch == "%" and k + 2 < end:
            hx = text[k + 1 : k + 3].lower()
            if hx in ("3f", "23"):
                return k
        k += 1
    return end


def _find_last_at(text: str, start: int, end: int) -> tuple[int, int]:
    last_pos = -1
    last_len = 0
    k = start
    while k < end:
        if text[k] == "@":
            last_pos = k
            last_len = 1
        elif text[k] == "%" and k + 2 < end and text[k + 1 : k + 3].lower() == "40":
            last_pos = k
            last_len = 3
            k += 2
        k += 1
    return last_pos, last_len


def _scan_path_at(
    text: str,
    auth_start: int,
    auth_end: int,
    path_end: int,
) -> tuple[tuple[int, int], tuple[int, int, int], tuple[int, int]]:
    """Single-pass scan of text[auth_end:path_end] for '@'/ '%40' candidates.

    Returns (last_non_slash_at, last_colon_slash_at, last_slash_at) where:
    - last_non_slash_at is (pos, len) for '@'/'%40' not preceded by '/'/'%2f'.
    - last_colon_slash_at is (pos, len, colon_pos) for ':'/'%3a' + '/'/'%2f'+ + '@'/'%40'.
    - last_slash_at is (pos, len) for '@'/'%40' preceded by '/'/'%2f'+.
    """
    last_non_slash = (-1, 0)
    last_colon_slash = (-1, 0, -1)
    last_slash = (-1, 0)
    pending_colon = -1
    if auth_end > auth_start and text[auth_end - 1] == ":":
        pending_colon = auth_end - 1
    elif (
        auth_end - 3 >= auth_start
        and text[auth_end - 3] == "%"
        and text[auth_end - 2 : auth_end].lower() == "3a"
    ):
        pending_colon = auth_end - 3
    in_slashes = False
    slash_colon = -1
    k = auth_end
    while k < path_end:
        ch = text[k]
        if ch == ":":
            pending_colon = k
            in_slashes = False
            slash_colon = -1
            k += 1
        elif ch == "/":
            if not in_slashes:
                slash_colon = pending_colon
            in_slashes = True
            pending_colon = -1
            k += 1
        elif ch == "@":
            if in_slashes:
                last_slash = (k, 1)
                if slash_colon != -1:
                    last_colon_slash = (k, 1, slash_colon)
            else:
                rlen = len(_REDACTED)
                is_nested_redacted = (
                    k - auth_end >= rlen + 3
                    and text[k - rlen : k] == _REDACTED
                    and text[k - rlen - 3 : k - rlen] == "://"
                )
                if not is_nested_redacted:
                    last_non_slash = (k, 1)
            in_slashes = False
            pending_colon = -1
            slash_colon = -1
            k += 1
        elif ch == "%" and k + 2 < path_end:
            hx = text[k + 1 : k + 3].lower()
            if hx == "3a":
                pending_colon = k
                in_slashes = False
                slash_colon = -1
                k += 3
            elif hx == "2f":
                if not in_slashes:
                    slash_colon = pending_colon
                in_slashes = True
                pending_colon = -1
                k += 3
            elif hx == "40":
                if in_slashes:
                    last_slash = (k, 3)
                    if slash_colon != -1:
                        last_colon_slash = (k, 3, slash_colon)
                else:
                    last_non_slash = (k, 3)
                in_slashes = False
                pending_colon = -1
                slash_colon = -1
                k += 3
            else:
                in_slashes = False
                pending_colon = -1
                slash_colon = -1
                k += 1
        else:
            in_slashes = False
            pending_colon = -1
            slash_colon = -1
            k += 1
    return last_non_slash, last_colon_slash, last_slash


def _redact_url_userinfo(text: str) -> str:
    if "://" not in text:
        return text
    n = len(text)
    out: list[str] = []
    cur = 0
    cached_path_end = -1
    cached_non_slash = (-1, 0)
    cached_colon_slash = (-1, 0, -1)
    cached_slash = (-1, 0)
    while cur < n:
        sep = text.find("://", cur)
        if sep == -1:
            out.append(text[cur:])
            break
        sstart = sep
        limit = max(cur, sep - 32)
        while sstart > limit and text[sstart - 1] in _SCHEME_CHARS:
            sstart -= 1
        while sstart < sep and not ("a" <= text[sstart] <= "z" or "A" <= text[sstart] <= "Z"):
            sstart += 1
        if sstart == sep:
            out.append(text[cur : sep + 3])
            cur = sep + 3
            continue
        scheme = text[sstart:sep].lower()
        auth_start = sep + 3
        auth_end = _find_authority_end(text, auth_start, n)
        best_at, best_len = _find_last_at(text, auth_start, auth_end)
        has_slash_at_after = False
        path_end = auth_end
        if auth_end < n and text[auth_end] not in ("?", "#") and text[auth_end] not in _URL_STOP_CHARS:
            if auth_end <= cached_path_end:
                path_end = cached_path_end
            else:
                path_end = _find_path_end(text, auth_end, n)
                if auth_end < path_end:
                    cached_non_slash, cached_colon_slash, cached_slash = _scan_path_at(
                        text, auth_start, auth_end, path_end
                    )
                    cached_path_end = path_end
            if auth_end < path_end:
                if cached_non_slash[0] >= auth_end and cached_non_slash[0] > best_at:
                    best_at, best_len = cached_non_slash
                if (
                    cached_colon_slash[0] >= auth_end
                    and cached_colon_slash[2] >= auth_start
                    and cached_colon_slash[0] > best_at
                ):
                    best_at, best_len = cached_colon_slash[0], cached_colon_slash[1]
                if cached_slash[0] >= auth_end:
                    has_slash_at_after = True
                    if (
                        cached_slash[0] > best_at
                        and best_at < auth_end
                        and _is_userinfo_before_slash_at(
                            text,
                            best_at + best_len if best_at != -1 else auth_start,
                            auth_end,
                            cached_slash,
                            path_end,
                            check_pct_slash=(auth_end < path_end and text[auth_end] == "%"),
                        )
                    ):
                        best_at, best_len = cached_slash
        if best_at != -1 and best_at > auth_start:
            userinfo = text[auth_start:best_at]
            has_colon = ":" in userinfo or "%3a" in userinfo.lower()
            if (
                has_colon
                or scheme not in _SSH_SCHEMES
                or "@" in userinfo
                or "%40" in userinfo.lower()
                or "/" in userinfo
                or "%2f" in userinfo.lower()
            ):
                out.append(text[cur:auth_start])
                out.append(_REDACTED + "@")
                cur = best_at + best_len
                continue
        next_cur = auth_end if has_slash_at_after else path_end
        out.append(text[cur:next_cur])
        cur = next_cur
    return "".join(out)


def _find_pct_path_end(text: str, start: int, end: int) -> int:
    k = start
    while k < end:
        ch = text[k]
        if ch in _PARAM_DELIM_CHARS or ch in _URL_STOP_CHARS:
            return k
        if ch == "%" and k + 2 < end:
            hx = text[k + 1 : k + 3]
            if hx in _PCT_QUERY_FRAG_DELIMS:
                return k
            if hx == "25" and k + 4 < end and text[k + 3 : k + 5] in _PCT_QUERY_FRAG_DELIMS:
                return k
        k += 1
    return end


def _decode_pct_with_spans(text: str, start: int, end: int) -> tuple[str, list[int], list[int]]:
    chars: list[str] = []
    r_starts: list[int] = []
    r_ends: list[int] = []
    k = start
    while k < end:
        ch = text[k]
        if ch == "%" and k + 2 < end:
            h1 = text[k + 1]
            h2 = text[k + 2]
            if h1 in _HEX_CHARS and h2 in _HEX_CHARS:
                if (
                    h1 == "2"
                    and h2 == "5"
                    and k + 4 < end
                    and text[k + 3] in _HEX_CHARS
                    and text[k + 4] in _HEX_CHARS
                ):
                    chars.append(chr(int(text[k + 3 : k + 5], 16)))
                    r_starts.append(k)
                    r_ends.append(k + 5)
                    k += 5
                    continue
                chars.append(chr(int(text[k + 1 : k + 3], 16)))
                r_starts.append(k)
                r_ends.append(k + 3)
                k += 3
                continue
        chars.append(ch)
        r_starts.append(k)
        r_ends.append(k + 1)
        k += 1
    return "".join(chars), r_starts, r_ends


def _redact_pct_url_userinfo(text: str) -> str:
    """Single-pass O(N) userinfo redactor for single/double percent-encoded URLs."""
    if "%" not in text:
        return text
    lower = text.lower()
    has_pct_sep = "%3a" in lower or "%2f" in lower or "%253a" in lower or "%252f" in lower
    has_raw_pct2 = "://" in text and ("%253a" in lower or "%252f" in lower or "%2540" in lower)
    if not has_pct_sep and not has_raw_pct2:
        return text
    n = len(text)
    out: list[str] = []
    cur = 0
    cached_path_end = -1
    cached_dec = ""
    cached_r_starts: list[int] = []
    cached_r_ends: list[int] = []
    dec_ptr = 0
    cached_scan_done = False
    cached_non_slash = (-1, 0)
    cached_colon_slash = (-1, 0, -1)
    cached_slash = (-1, 0)
    while cur < n:
        match = _PCT_SCHEME_SEP_RE.search(text, cur)
        if match is None:
            out.append(text[cur:])
            break
        sep_start = match.start()
        sep_end = match.end()
        if sep_end - sep_start == 3 and not has_raw_pct2:
            out.append(text[cur:sep_end])
            cur = sep_end
            continue
        sstart = sep_start
        limit = max(cur, sep_start - 32)
        while sstart > limit and text[sstart - 1] in _SCHEME_CHARS:
            sstart -= 1
        while sstart < sep_start and not ("a" <= text[sstart] <= "z" or "A" <= text[sstart] <= "Z"):
            sstart += 1
        if sstart == sep_start:
            out.append(text[cur:sep_end])
            cur = sep_end
            continue
        scheme = text[sstart:sep_start].lower()
        auth_start = sep_end
        if auth_start >= cached_path_end:
            path_end = _find_pct_path_end(text, auth_start, n)
            if auth_start == path_end:
                out.append(text[cur:path_end])
                cur = path_end
                cached_path_end = path_end
                continue
            cached_dec, cached_r_starts, cached_r_ends = _decode_pct_with_spans(
                text, auth_start, path_end
            )
            cached_path_end = path_end
            if "@" not in cached_dec:
                out.append(text[cur:path_end])
                cur = path_end
                continue
            dec_ptr = 0
            cached_scan_done = False
            cached_non_slash = (-1, 0)
            cached_colon_slash = (-1, 0, -1)
            cached_slash = (-1, 0)
        elif "@" not in cached_dec:
            out.append(text[cur:cached_path_end])
            cur = cached_path_end
            continue
        dlen = len(cached_dec)
        while dec_ptr < dlen and cached_r_starts[dec_ptr] < auth_start:
            dec_ptr += 1
        d_auth_start = dec_ptr
        d_auth_end = _find_authority_end(cached_dec, d_auth_start, dlen)
        best_at, best_len = _find_last_at(cached_dec, d_auth_start, d_auth_end)
        has_slash_at_after = False
        if d_auth_end < dlen and not cached_scan_done:
            cached_non_slash, cached_colon_slash, cached_slash = _scan_path_at(
                cached_dec, d_auth_start, d_auth_end, dlen
            )
            cached_scan_done = True
        if d_auth_end < dlen:
            if cached_non_slash[0] >= d_auth_end and cached_non_slash[0] > best_at:
                best_at, best_len = cached_non_slash
            if (
                cached_colon_slash[0] >= d_auth_end
                and cached_colon_slash[2] >= d_auth_start
                and cached_colon_slash[0] > best_at
            ):
                best_at, best_len = cached_colon_slash[0], cached_colon_slash[1]
            if cached_slash[0] >= d_auth_end:
                has_slash_at_after = True
                if cached_slash[0] > best_at and best_at < d_auth_end:
                    host_start = best_at + best_len if best_at != -1 else d_auth_start
                    check_pct_slash = (
                        sep_end - sep_start == 3
                        and text[cached_r_starts[d_auth_end]] == "%"
                    )
                    if _is_userinfo_before_slash_at(
                        cached_dec,
                        host_start,
                        d_auth_end,
                        cached_slash,
                        dlen,
                        check_pct_slash=check_pct_slash,
                    ):
                        best_at, best_len = cached_slash
        if best_at != -1 and best_at > d_auth_start:
            userinfo = cached_dec[d_auth_start:best_at]
            has_colon = ":" in userinfo or "%3a" in userinfo.lower()
            if (
                has_colon
                or scheme not in _SSH_SCHEMES
                or "@" in userinfo
                or "%40" in userinfo.lower()
                or "/" in userinfo
                or "%2f" in userinfo.lower()
            ):
                at_raw_start = cached_r_starts[best_at]
                at_raw_end = cached_r_ends[best_at + best_len - 1]
                raw_at_tok = text[at_raw_start:at_raw_end]
                out.append(text[cur:auth_start])
                out.append(_REDACTED + raw_at_tok)
                cur = at_raw_end
                continue
        raw_auth_end = cached_r_starts[d_auth_end] if d_auth_end < dlen else cached_path_end
        next_cur = raw_auth_end if has_slash_at_after else cached_path_end
        out.append(text[cur:next_cur])
        cur = next_cur
    return "".join(out)


def _decode_pct_twice(value: str) -> str:
    cur = value
    for _ in range(2):
        nxt = urllib.parse.unquote(cur)
        if nxt == cur:
            break
        cur = nxt
    return cur


def _is_sensitive_param(raw_key: str) -> bool:
    if not raw_key or ("%" not in raw_key and len(raw_key) > _PARAM_KEY_MAX):
        return False
    decoded = _decode_pct_twice(raw_key) if "%" in raw_key else raw_key
    norm = decoded.lower().replace("-", "_")
    if norm in _SENSITIVE_PARAM_NAMES:
        return True
    for sfx in _SENSITIVE_PARAM_SUFFIXES:
        if norm.endswith(sfx):
            return True
    return False


def _redact_delimited_params(text: str) -> str:
    if (
        "?" not in text
        and "#" not in text
        and ";" not in text
        and "&" not in text
        and "%" not in text
    ):
        return text
    n = len(text)
    out: list[str] = []
    cur = 0
    pos = 0
    while pos < n:
        ch = text[pos]
        if ch in _PARAM_DELIM_CHARS:
            dlen = 1
        elif ch == "%":
            dlen = _match_pct_param_delim(text, pos, n)
            if dlen == 0:
                pos += 1
                continue
        else:
            pos += 1
            continue

        key_start = pos + dlen
        if key_start >= n or text[key_start] in _PARAM_KEY_STOP:
            pos += dlen
            continue
        k = key_start
        key_limit = min(n, key_start + _PARAM_KEY_MAX)
        while k < key_limit:
            kc = text[k]
            if kc in _PARAM_KEY_STOP:
                break
            if kc == "%" and _match_pct_param_delim(text, k, n, include_eq=True) != 0:
                break
            k += 1

        if k < n and text[k] == "=":
            eq_len = 1
        elif k < n and text[k] == "%":
            eq_len = _match_pct_eq_delim(text, k, n)
        else:
            eq_len = 0
        if eq_len == 0 or k == key_start:
            pos = max(pos + dlen, k)
            continue
        if k - key_start < _MIN_SENSITIVE_PARAM_LEN:
            pos = k + eq_len
            continue

        raw_key = text[key_start:k]
        if not _is_sensitive_param(raw_key):
            pos = k + eq_len
            continue

        val_start = k + eq_len
        if val_start >= n:
            pos = n
            continue
        if text.startswith(_REDACTED, val_start):
            after = val_start + len(_REDACTED)
            is_bound = after >= n or text[after] in _PARAM_VAL_STOP
            if not is_bound and text[after] == "%":
                is_bound = _match_pct_param_delim(text, after, n) != 0
            if is_bound:
                pos = after
                continue
        outer_quote: str | None = None
        if text[val_start] in ('"', "'"):
            nl = text.find("\n", val_start)
            val_end = _scan_quoted(text, val_start, n if nl == -1 else nl)
            outer_quote = text[val_start]
        else:
            v = val_start
            while v < n:
                vc = text[v]
                if vc in _PARAM_VAL_STOP:
                    break
                if vc == "%" and _match_pct_param_delim(text, v, n) != 0:
                    break
                v += 1
            val_end = v

        if val_end == val_start:
            pos = val_end
            continue

        out.append(text[cur:val_start])
        if outer_quote is not None:
            out.append(outer_quote + _REDACTED + outer_quote)
        else:
            out.append(_REDACTED)
        cur = val_end
        pos = val_end

    if cur == 0:
        return text
    out.append(text[cur:])
    return "".join(out)


def _sanitize_text(raw: object) -> str:
    text = raw if type(raw) is str else str(raw)
    text = _strip_ansi_and_controls(text)
    text = _redact_pem(text)
    text = _redact_auth_headers(text)
    text = _redact_url_userinfo(text)
    text = _redact_pct_url_userinfo(text)
    text = _redact_delimited_params(text)
    return text


def _validate_entry_name(name: object, label: str = "entry") -> str:
    if type(name) is not str or not name:
        raise ValueError(f"invalid {label} name")
    if name in (".", "..") or "/" in name or _has_control_chars(name):
        raise ValueError(f"invalid {label} name")
    try:
        encoded = name.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ValueError(f"invalid {label} encoding") from exc
    if len(encoded) > 255:
        raise ValueError(f"{label} name too long")
    return name


def _validate_path(
    raw: str | os.PathLike[str],
    label: str,
    *,
    require_abs: bool = False,
    allow_root: bool = False,
) -> Path:
    try:
        text = os.fspath(raw)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"invalid {label} path") from exc
    if type(text) is not str:
        raise ValueError(f"invalid {label} path type")
    if not text or not text.strip():
        raise ValueError(f"empty {label} path")
    if _has_control_chars(text):
        raise ValueError(f"{label} path contains control characters")
    if text.startswith("~"):
        raise ValueError(f"{label} path contains unexpanded tilde")
    try:
        encoded = text.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ValueError(f"{label} path contains invalid UTF-8") from exc
    if len(encoded) > _MAX_PATH_BYTES:
        raise ValueError(f"{label} path exceeds maximum length")
    raw_parts = text.split("/")
    if len(raw_parts) > _MAX_PATH_PARTS:
        raise ValueError(f"{label} path has too many components")
    if ".." in raw_parts:
        raise ValueError(f"{label} path must not contain '..'")
    is_abs = text.startswith("/")
    if require_abs and not is_abs:
        raise ValueError(f"{label} path must be absolute")
    if is_abs:
        parts = [p for p in raw_parts if p and p != "."]
    else:
        cwd = os.getcwd()
        if not cwd.startswith("/") or _has_control_chars(cwd):
            raise ValueError("invalid current working directory")
        cwd_parts = [p for p in cwd.split("/") if p and p != "."]
        if ".." in cwd_parts:
            raise ValueError("invalid current working directory")
        rel_parts = [p for p in raw_parts if p and p != "."]
        parts = cwd_parts + rel_parts
        if len(parts) > _MAX_PATH_PARTS:
            raise ValueError(f"{label} path has too many components")
    if not parts:
        if not allow_root:
            raise ValueError(f"{label} path must not be '/'")
        return Path("/")
    normalized = "/" + "/".join(parts)
    if len(normalized.encode("utf-8")) > _MAX_PATH_BYTES:
        raise ValueError(f"{label} path exceeds maximum length")
    return Path(normalized)


def _default_dest(env: collections.abc.Mapping[str, str] | None = None) -> Path:
    environ = os.environ if env is None else env
    if "HOME" in environ:
        home_raw = environ["HOME"]
        if type(home_raw) is not str:
            raise ValueError("HOME must be str")
        home = _validate_path(home_raw, "HOME", require_abs=True)
    else:
        try:
            pw_dir = pwd.getpwuid(os.getuid()).pw_dir
        except (KeyError, OSError) as exc:
            raise ValueError("HOME unset and passwd lookup failed") from exc
        home = _validate_path(pw_dir, "passwd home", require_abs=True)
    return home / ".local" / "libexec" / "sudo-ask-dialog" / "SudoAskDialog.app"


def _try_initial_default_dest() -> Path | None:
    try:
        return _default_dest(os.environ)
    except ValueError:
        return None


_INITIAL_DEFAULT_DEST = _try_initial_default_dest()
DEFAULT_DEST: Path | None = _INITIAL_DEFAULT_DEST


def _is_trusted_root_dir(st: os.stat_result) -> bool:
    if not stat.S_ISDIR(st.st_mode):
        return False
    if st.st_uid != 0:
        return False
    return not ((st.st_mode & 0o022) != 0 and not (st.st_mode & stat.S_ISVTX))


def _follow_macos_root_symlink(cur_fd: int, part: str) -> int:
    """Resolve a root-level macOS symlink (e.g. /var -> private/var) strictly."""
    if not _is_trusted_root_dir(os.fstat(cur_fd)):
        raise ValueError(f"untrusted root directory while traversing {part}")
    lst = os.lstat(part, dir_fd=cur_fd)
    if not stat.S_ISLNK(lst.st_mode) or lst.st_uid != 0:
        raise ValueError(f"refusing untrusted root symlink: {part}")
    link_target = os.readlink(part, dir_fd=cur_fd)
    if (
        type(link_target) is not str
        or not link_target
        or _has_control_chars(link_target)
        or len(link_target.encode("utf-8")) > _MAX_PATH_BYTES
    ):
        raise ValueError(f"invalid root symlink target for {part}")
    if part not in ("var", "tmp", "etc") or link_target not in (f"private/{part}", f"/private/{part}"):
        raise ValueError(f"refusing non-allowlisted root symlink: {part}")
    raw_parts = link_target.split("/")
    if len(raw_parts) > _MAX_PATH_PARTS or ".." in raw_parts:
        raise ValueError(f"invalid root symlink target components for {part}")
    parts = [p for p in raw_parts if p and p != "."]
    if not parts or parts == [part]:
        raise ValueError(f"invalid root symlink loop for {part}")
    walk_fd = cur_fd
    owns_walk = False
    try:
        for sub in parts:
            sub_fd = os.open(sub, _DIR_OPEN_FLAGS, dir_fd=walk_fd)
            try:
                if not _is_trusted_root_dir(os.fstat(sub_fd)):
                    raise ValueError(f"untrusted root symlink target directory: {sub}")
            except BaseException:
                os.close(sub_fd)
                raise
            if owns_walk:
                os.close(walk_fd)
            walk_fd = sub_fd
            owns_walk = True
        return walk_fd
    except BaseException:
        if owns_walk:
            os.close(walk_fd)
        raise


def _fsync_dir_best_effort(dir_fd: int) -> None:
    try:
        os.fsync(dir_fd)
    except OSError as exc:
        if exc.errno not in (errno.EINVAL, errno.EROFS, errno.ENOTSUP):
            raise


def _is_symlink_at(parent_fd: int, name: str) -> bool:
    try:
        return stat.S_ISLNK(os.lstat(name, dir_fd=parent_fd).st_mode)
    except OSError:
        return False


def _open_dir_nofollow(path: Path, *, missing_ok: bool = False) -> int | None:
    parts = [p for p in path.parts if p != "/"]
    cur_fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        for idx, part in enumerate(parts):
            try:
                next_fd = os.open(part, _DIR_OPEN_FLAGS, dir_fd=cur_fd)
            except FileNotFoundError:
                if missing_ok:
                    os.close(cur_fd)
                    return None
                raise
            except OSError as exc:
                if exc.errno == errno.ELOOP:
                    if idx == 0 and sys.platform == "darwin":
                        next_fd = _follow_macos_root_symlink(cur_fd, part)
                    else:
                        raise ValueError(f"refusing symlink path component: {part}") from exc
                elif exc.errno == errno.ENOTDIR:
                    if _is_symlink_at(cur_fd, part):
                        if idx == 0 and sys.platform == "darwin":
                            next_fd = _follow_macos_root_symlink(cur_fd, part)
                        else:
                            raise ValueError(f"refusing symlink path component: {part}") from exc
                    else:
                        raise ValueError(f"path component is not a directory: {part}") from exc
                else:
                    raise
            st = os.fstat(next_fd)
            if not stat.S_ISDIR(st.st_mode):
                os.close(next_fd)
                raise ValueError(f"path component is not a directory: {part}")
            os.close(cur_fd)
            cur_fd = next_fd
        return cur_fd
    except BaseException:
        os.close(cur_fd)
        raise


def _ensure_dir_nofollow(path: Path, mode: int = 0o700) -> int:
    parts = [p for p in path.parts if p != "/"]
    cur_fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        for idx, part in enumerate(parts):
            created = False
            try:
                next_fd = os.open(part, _DIR_OPEN_FLAGS, dir_fd=cur_fd)
            except FileNotFoundError:
                try:
                    os.mkdir(part, mode, dir_fd=cur_fd)
                    created = True
                except FileExistsError:
                    created = False
                if created:
                    _fsync_dir_best_effort(cur_fd)
                try:
                    next_fd = os.open(part, _DIR_OPEN_FLAGS, dir_fd=cur_fd)
                except OSError as exc:
                    if exc.errno == errno.ELOOP or (exc.errno == errno.ENOTDIR and _is_symlink_at(cur_fd, part)):
                        raise ValueError(f"refusing symlink path component: {part}") from exc
                    if exc.errno == errno.ENOTDIR:
                        raise ValueError(f"path component is not a directory: {part}") from exc
                    raise
                if created:
                    os.fchmod(next_fd, mode)
            except OSError as exc:
                if exc.errno == errno.ELOOP:
                    if idx == 0 and sys.platform == "darwin":
                        next_fd = _follow_macos_root_symlink(cur_fd, part)
                    else:
                        raise ValueError(f"refusing symlink path component: {part}") from exc
                elif exc.errno == errno.ENOTDIR:
                    if _is_symlink_at(cur_fd, part):
                        if idx == 0 and sys.platform == "darwin":
                            next_fd = _follow_macos_root_symlink(cur_fd, part)
                        else:
                            raise ValueError(f"refusing symlink path component: {part}") from exc
                    else:
                        raise ValueError(f"path component is not a directory: {part}") from exc
                else:
                    raise
            st = os.fstat(next_fd)
            if not stat.S_ISDIR(st.st_mode):
                os.close(next_fd)
                raise ValueError(f"path component is not a directory: {part}")
            os.close(cur_fd)
            cur_fd = next_fd
        return cur_fd
    except BaseException:
        os.close(cur_fd)
        raise


def _read_file_at(
    dir_fd: int,
    name: str,
    max_bytes: int,
    *,
    missing_ok: bool = False,
) -> bytes | None:
    entry = _validate_entry_name(name, "file")
    try:
        fd = os.open(entry, _FILE_OPEN_FLAGS, dir_fd=dir_fd)
    except FileNotFoundError:
        if missing_ok:
            return None
        raise
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ValueError(f"refusing symlink file: {entry}") from exc
        raise
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"not a regular file: {entry}")
        if st.st_size > max_bytes:
            raise ValueError(f"file exceeds size limit ({max_bytes} bytes): {entry}")
        chunks: list[bytes] = []
        total = 0
        while total <= max_bytes:
            want = min(_READ_CHUNK_BYTES, max_bytes + 1 - total)
            chunk = os.read(fd, want)
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        if total > max_bytes:
            raise ValueError(f"file exceeds size limit ({max_bytes} bytes): {entry}")
        return b"".join(chunks)
    finally:
        os.close(fd)


def _atomic_write_at(dir_fd: int, name: str, data: bytes, mode: int) -> None:
    entry = _validate_entry_name(name, "file")
    tmp_name = f".{entry}.tmp-{os.getpid()}-{secrets.token_hex(8)}"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
    tmp_fd = os.open(tmp_name, flags, mode, dir_fd=dir_fd)
    replaced = False
    try:
        try:
            view = memoryview(data)
            written = 0
            total = len(data)
            while written < total:
                nbytes = os.write(tmp_fd, view[written:])
                if nbytes <= 0:
                    raise OSError("short write")
                written += nbytes
            os.fchmod(tmp_fd, mode)
            os.fsync(tmp_fd)
        finally:
            os.close(tmp_fd)
        os.replace(tmp_name, entry, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        replaced = True
        _fsync_dir_best_effort(dir_fd)
    finally:
        if not replaced:
            try:
                os.unlink(tmp_name, dir_fd=dir_fd)
            except OSError:
                pass


def _safe_rmtree_at(parent_fd: int, name: str) -> None:
    """Remove a directory tree relative to parent_fd without following symlinks."""
    entry = _validate_entry_name(name, "directory")
    try:
        lst = os.lstat(entry, dir_fd=parent_fd)
    except FileNotFoundError:
        return
    if stat.S_ISLNK(lst.st_mode) or not stat.S_ISDIR(lst.st_mode):
        return
    remaining = [_MAX_RMTREE_ENTRIES]
    _safe_rmtree_inner(parent_fd, entry, 0, remaining)
    _fsync_dir_best_effort(parent_fd)


def _safe_rmtree_inner(parent_fd: int, name: str, depth: int, remaining: list[int]) -> None:
    if depth > _MAX_RMTREE_DEPTH:
        raise ValueError("directory removal exceeded maximum depth")
    dir_fd = os.open(name, _DIR_OPEN_FLAGS, dir_fd=parent_fd)
    try:
        with os.scandir(dir_fd) as it:
            entries = []
            for ent in it:
                remaining[0] -= 1
                if remaining[0] < 0:
                    raise ValueError("directory removal exceeded entry limit")
                entries.append((ent.name, ent.stat(follow_symlinks=False)))
        for ename, est in entries:
            _validate_entry_name(ename, "entry")
            if stat.S_ISDIR(est.st_mode):
                _safe_rmtree_inner(dir_fd, ename, depth + 1, remaining)
            else:
                os.unlink(ename, dir_fd=dir_fd)
    finally:
        os.close(dir_fd)
    os.rmdir(name, dir_fd=parent_fd)


@contextlib.contextmanager
def _build_lock(parent_fd: int) -> collections.abc.Iterator[int]:
    try:
        lock_fd = os.open(_LOCK_FILENAME, _LOCK_OPEN_FLAGS, 0o600, dir_fd=parent_fd)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ValueError("refusing symlink build lockfile") from exc
        raise
    locked = False
    try:
        st = os.fstat(lock_fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("build lockfile is not a regular file")
        os.fchmod(lock_fd, 0o600)
        fcntl.flock(lock_fd, fcntl.LOCK_EX)
        locked = True
        yield lock_fd
    finally:
        try:
            if locked:
                fcntl.flock(lock_fd, fcntl.LOCK_UN)
        except OSError:
            pass
        finally:
            os.close(lock_fd)


def _is_executable_stat(st: os.stat_result) -> bool:
    uid = os.geteuid()
    if uid == 0:
        return (st.st_mode & 0o111) != 0
    if st.st_uid == uid:
        return (st.st_mode & 0o100) != 0
    if st.st_gid == os.getegid() or st.st_gid in os.getgroups():
        return (st.st_mode & 0o010) != 0
    return (st.st_mode & 0o001) != 0


def _list_swift_names(dir_fd: int) -> list[str]:
    names: list[str] = []
    scanned = 0
    with os.scandir(dir_fd) as it:
        for ent in it:
            scanned += 1
            if scanned > _MAX_DIR_SCAN:
                raise ValueError("source directory exceeds entry scan limit")
            if not ent.name.endswith(".swift"):
                continue
            ename = _validate_entry_name(ent.name, "source file")
            est = ent.stat(follow_symlinks=False)
            if stat.S_ISLNK(est.st_mode):
                raise ValueError(f"refusing symlink source file: {ename}")
            if not stat.S_ISREG(est.st_mode):
                raise ValueError(f"source entry is not a regular file: {ename}")
            names.append(ename)
            if len(names) > _MAX_SOURCE_FILES:
                raise ValueError("too many Swift source files")
    names.sort()
    return names


def _validate_argv(argv: object) -> list[str]:
    if type(argv) in (str, bytes, bytearray, memoryview, set, frozenset):
        raise TypeError("argv must be a sequence of str")
    if isinstance(argv, collections.abc.Mapping):
        raise TypeError("argv must not be a mapping")
    if not isinstance(argv, collections.abc.Sequence):
        raise TypeError("argv must be a sequence of str")
    items = list(argv)
    if not items:
        raise ValueError("argv must be non-empty")
    for idx, item in enumerate(items):
        if type(item) is not str:
            raise ValueError(f"argv[{idx}] must be str")
        if "\x00" in item:
            raise ValueError(f"argv[{idx}] contains NUL byte")
        if idx == 0 and (not item or not item.strip() or _has_control_chars(item)):
            raise ValueError("argv[0] must be a non-empty command name without control characters")
    return items


def _validate_timeout(timeout: object) -> float:
    if type(timeout) not in (int, float):
        raise ValueError("timeout must be int or float (not bool)")
    if type(timeout) is int:
        if timeout <= 0:
            raise ValueError("timeout must be > 0")
        if timeout > _MAX_TIMEOUT_INT:
            return _MAX_TIMEOUT_SECS
        return float(timeout)
    if not math.isfinite(timeout) or timeout <= 0.0:
        raise ValueError("timeout must be finite and > 0")
    if timeout > _MAX_TIMEOUT_SECS:
        return _MAX_TIMEOUT_SECS
    return timeout


def _kill_and_reap(proc: subprocess.Popen[bytes]) -> None:
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except OSError:
        try:
            proc.kill()
        except OSError:
            pass
    try:
        proc.wait(timeout=_KILL_REAP_TIMEOUT)
    except (OSError, subprocess.TimeoutExpired):
        pass


def say(msg: str) -> None:
    print(f"sudo-ask-dialog-build: {_sanitize_text(msg)}")


def have_swiftc() -> tuple[str | None, str]:
    if sys.platform != "darwin":
        return None, "not macOS (no AppKit)"
    swiftc = shutil.which("swiftc")
    if not swiftc:
        return None, "swiftc not found (install Xcode Command Line Tools)"
    try:
        validated = _validate_path(swiftc, "swiftc", require_abs=True)
    except ValueError as exc:
        return None, _sanitize_text(f"invalid swiftc path: {exc}")
    swiftc_str = str(validated)
    if not os.path.isfile(swiftc_str) or not os.access(swiftc_str, os.X_OK):
        return None, "swiftc not executable"
    return swiftc_str, ""


def target() -> str:
    return f"{'arm64' if platform.machine() == 'arm64' else 'x86_64'}-apple-{TARGET_OS}"


def source_files(src: Path) -> list[Path]:
    src_path = _validate_path(src, "src")
    dir_fd = _open_dir_nofollow(src_path)
    if dir_fd is None:
        raise FileNotFoundError(str(src_path))
    try:
        return [src_path / name for name in _list_swift_names(dir_fd)]
    finally:
        os.close(dir_fd)


def source_hash(src: Path) -> str:
    src_path = _validate_path(src, "src")
    dir_fd = _open_dir_nofollow(src_path)
    if dir_fd is None:
        raise FileNotFoundError(str(src_path))
    try:
        names = [*_list_swift_names(dir_fd), _PLIST_NAME]
        digest = hashlib.sha256()
        total_bytes = 0
        for name in names:
            data = _read_file_at(
                dir_fd,
                name,
                _MAX_SOURCE_FILE_BYTES,
                missing_ok=(name == _PLIST_NAME),
            )
            if data is None:
                continue
            total_bytes += len(data)
            if total_bytes > _MAX_TOTAL_SOURCE_BYTES:
                raise ValueError("total source size exceeds limit")
            digest.update(name.encode("utf-8"))
            digest.update(b"\0")
            digest.update(data)
            digest.update(b"\0")
        return digest.hexdigest()
    finally:
        os.close(dir_fd)


def bundle_state(dest: Path, src: Path) -> tuple[str, str]:
    dest_path = _validate_path(dest, "dest")
    src_path = _validate_path(src, "src")
    dest_fd = _open_dir_nofollow(dest_path, missing_ok=True)
    if dest_fd is None:
        return "missing", "binary absent"
    try:
        contents_fd = _open_sub_dir_nofollow(dest_fd, "Contents", missing_ok=True)
        if contents_fd is None:
            return "missing", "binary absent"
        try:
            macos_fd = _open_sub_dir_nofollow(contents_fd, "MacOS", missing_ok=True)
            if macos_fd is None:
                return "missing", "binary absent"
            try:
                try:
                    exe_fd = os.open(_EXE_NAME, _FILE_OPEN_FLAGS, dir_fd=macos_fd)
                except FileNotFoundError:
                    return "missing", "binary absent"
                except OSError as exc:
                    if exc.errno == errno.ELOOP:
                        raise ValueError("refusing symlink bundle executable") from exc
                    raise
                try:
                    exe_st = os.fstat(exe_fd)
                    if not stat.S_ISREG(exe_st.st_mode):
                        raise ValueError("bundle executable is not a regular file")
                    if not _is_executable_stat(exe_st):
                        return "missing", "binary absent"
                finally:
                    os.close(exe_fd)
            finally:
                os.close(macos_fd)

            resources_fd = _open_sub_dir_nofollow(contents_fd, "Resources", missing_ok=True)
            if resources_fd is None:
                return "stale", f"missing {_STAMP_NAME}"
            try:
                raw_stamp = _read_file_at(
                    resources_fd,
                    _STAMP_NAME,
                    _MAX_STAMP_BYTES,
                    missing_ok=True,
                )
            finally:
                os.close(resources_fd)
            if raw_stamp is None:
                return "stale", f"missing {_STAMP_NAME}"
        finally:
            os.close(contents_fd)
    finally:
        os.close(dest_fd)

    have = raw_stamp.decode("utf-8", errors="replace").strip()
    want = source_hash(src_path)
    if not hmac.compare_digest(have, want):
        return "stale", f"hash differs ({_sanitize_text(have[:10])} != {want[:10]})"
    return "ok", want[:12]


def _open_sub_dir_nofollow(parent_fd: int, name: str, *, missing_ok: bool = False) -> int | None:
    entry = _validate_entry_name(name, "directory")
    try:
        fd = os.open(entry, _DIR_OPEN_FLAGS, dir_fd=parent_fd)
    except FileNotFoundError:
        if missing_ok:
            return None
        raise
    except OSError as exc:
        if exc.errno == errno.ELOOP or (exc.errno == errno.ENOTDIR and _is_symlink_at(parent_fd, entry)):
            raise ValueError(f"refusing symlink directory: {entry}") from exc
        if exc.errno == errno.ENOTDIR:
            raise ValueError(f"not a directory: {entry}") from exc
        raise
    st = os.fstat(fd)
    if not stat.S_ISDIR(st.st_mode):
        os.close(fd)
        raise ValueError(f"not a directory: {entry}")
    return fd


def run(argv: list[str], timeout: float = 300) -> tuple[int, str]:
    cmd = _validate_argv(argv)
    limit_secs = _validate_timeout(timeout)
    env = dict(os.environ)
    # ~/.bashrc may export DEVELOPER_DIR to a removed Xcode; fall back to CLT if missing.
    dev = env.get("DEVELOPER_DIR", "")
    if type(dev) is str and "\x00" in dev:
        env.pop("DEVELOPER_DIR", None)
    elif type(dev) is str and dev and not os.path.isdir(dev) and os.path.isdir(_CLT_DEVELOPER_DIR):
        env["DEVELOPER_DIR"] = _CLT_DEVELOPER_DIR

    deadline = time.monotonic() + limit_secs
    proc = subprocess.Popen(
        cmd,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
        close_fds=True,
        start_new_session=True,
    )
    stdout_chunks: list[bytes] = []
    stderr_chunks: list[bytes] = []
    total_bytes = 0
    capped = False
    timed_out = False
    sel = selectors.DefaultSelector()
    open_pipes: list[object] = []
    rc: int | None = None
    try:
        if proc.stdout is not None:
            os.set_blocking(proc.stdout.fileno(), False)
            sel.register(proc.stdout, selectors.EVENT_READ, stdout_chunks)
            open_pipes.append(proc.stdout)
        if proc.stderr is not None:
            os.set_blocking(proc.stderr.fileno(), False)
            sel.register(proc.stderr, selectors.EVENT_READ, stderr_chunks)
            open_pipes.append(proc.stderr)

        while sel.get_map() and not capped:
            remaining = deadline - time.monotonic()
            if remaining <= 0.0:
                timed_out = True
                break
            events = sel.select(timeout=remaining)
            if not events:
                timed_out = True
                break
            for key, _mask in events:
                pipe = key.fileobj
                fd = pipe if type(pipe) is int else pipe.fileno()
                try:
                    chunk = os.read(fd, _READ_CHUNK_BYTES)
                except BlockingIOError:
                    continue
                except OSError:
                    sel.unregister(pipe)
                    if hasattr(pipe, "close"):
                        pipe.close()
                    continue
                if not chunk:
                    sel.unregister(pipe)
                    if hasattr(pipe, "close"):
                        pipe.close()
                    continue
                room = _MAX_OUTPUT_BYTES - total_bytes
                if len(chunk) > room:
                    if room > 0:
                        key.data.append(chunk[:room])
                    total_bytes = _MAX_OUTPUT_BYTES
                    capped = True
                    break
                key.data.append(chunk)
                total_bytes += len(chunk)
    except BaseException:
        _kill_and_reap(proc)
        raise
    finally:
        sel.close()
        for pipe in open_pipes:
            try:
                if hasattr(pipe, "closed") and not pipe.closed and hasattr(pipe, "close"):
                    pipe.close()
            except OSError:
                pass

    if timed_out or capped:
        _kill_and_reap(proc)
        rc = proc.returncode if type(proc.returncode) is int else -9
    else:
        remaining = max(0.0, deadline - time.monotonic())
        try:
            rc = proc.wait(timeout=remaining)
        except subprocess.TimeoutExpired:
            timed_out = True
            _kill_and_reap(proc)

    combined = (b"".join(stdout_chunks) + b"".join(stderr_chunks)).decode("utf-8", errors="replace")
    sanitized = _sanitize_text(combined).strip()
    if capped:
        sanitized = (sanitized + "\n[output truncated]").strip()
    if timed_out:
        raise subprocess.TimeoutExpired(cmd, limit_secs, output=sanitized)
    if type(rc) is not int:
        raise RuntimeError("invalid subprocess return code")
    return rc, sanitized


def compile_to(exe: Path, files: list[Path], swiftc: str) -> None:
    exe_path = _validate_path(exe, "exe")
    swiftc_path = _validate_path(swiftc, "swiftc", require_abs=True)
    if type(files) in (str, bytes, bytearray, memoryview, set, frozenset):
        raise TypeError("files must be a non-empty sequence of paths")
    if isinstance(files, collections.abc.Mapping) or not isinstance(files, collections.abc.Sequence):
        raise TypeError("files must be a non-empty sequence of paths")
    validated_files = [_validate_path(item, "source file") for item in files]
    if not validated_files:
        raise ValueError("files must be non-empty")
    cmd = [
        str(swiftc_path),
        *SWIFTC_ARGS,
        "-target",
        target(),
        "-o",
        str(exe_path),
        *[str(p) for p in validated_files],
    ]
    rc, out = run(cmd, 600)
    if type(rc) is not int or rc != 0:
        raise RuntimeError(f"swiftc failed (rc={rc}):\n{_sanitize_text(out[-3000:])}")


def assemble(app: Path, exe: Path, src: Path, digest: str) -> None:
    app_path = _validate_path(app, "app")
    exe_path = _validate_path(exe, "exe")
    src_path = _validate_path(src, "src")
    if type(digest) is not str or not digest or len(digest) > _MAX_DIGEST_LEN or _has_control_chars(digest):
        raise ValueError("invalid source digest")
    if app_path.parent == app_path or exe_path.parent == exe_path:
        raise ValueError("invalid bundle path")
    _validate_entry_name(app_path.name, "app")
    _validate_entry_name(exe_path.name, "exe")

    exe_parent_fd = _open_dir_nofollow(exe_path.parent)
    if exe_parent_fd is None:
        raise FileNotFoundError(str(exe_path.parent))
    try:
        exe_data = _read_file_at(exe_parent_fd, exe_path.name, _MAX_EXE_BYTES)
    finally:
        os.close(exe_parent_fd)
    if exe_data is None:
        raise FileNotFoundError(str(exe_path))

    src_fd = _open_dir_nofollow(src_path)
    if src_fd is None:
        raise FileNotFoundError(str(src_path))
    try:
        plist_data = _read_file_at(src_fd, _PLIST_NAME, _MAX_SOURCE_FILE_BYTES)
    finally:
        os.close(src_fd)
    if plist_data is None:
        raise FileNotFoundError(str(src_path / _PLIST_NAME))

    parent_fd = _ensure_dir_nofollow(app_path.parent, 0o700)
    created_app = False
    try:
        os.mkdir(app_path.name, 0o700, dir_fd=parent_fd)
        created_app = True
        _fsync_dir_best_effort(parent_fd)
        app_fd = _open_sub_dir_nofollow(parent_fd, app_path.name)
        if app_fd is None:
            raise FileNotFoundError(str(app_path))
        try:
            os.fchmod(app_fd, 0o700)
            os.mkdir("Contents", 0o700, dir_fd=app_fd)
            _fsync_dir_best_effort(app_fd)
            contents_fd = _open_sub_dir_nofollow(app_fd, "Contents")
            if contents_fd is None:
                raise FileNotFoundError(str(app_path / "Contents"))
            try:
                os.fchmod(contents_fd, 0o700)
                os.mkdir("MacOS", 0o700, dir_fd=contents_fd)
                os.mkdir("Resources", 0o700, dir_fd=contents_fd)
                _fsync_dir_best_effort(contents_fd)

                macos_fd = _open_sub_dir_nofollow(contents_fd, "MacOS")
                if macos_fd is None:
                    raise FileNotFoundError(str(app_path / "Contents" / "MacOS"))
                try:
                    os.fchmod(macos_fd, 0o700)
                    _atomic_write_at(macos_fd, _EXE_NAME, exe_data, 0o700)
                finally:
                    os.close(macos_fd)

                resources_fd = _open_sub_dir_nofollow(contents_fd, "Resources")
                if resources_fd is None:
                    raise FileNotFoundError(str(app_path / "Contents" / "Resources"))
                try:
                    os.fchmod(resources_fd, 0o700)
                    _atomic_write_at(resources_fd, _STAMP_NAME, (digest + "\n").encode("utf-8"), 0o600)
                finally:
                    os.close(resources_fd)

                _atomic_write_at(contents_fd, _PLIST_NAME, plist_data, 0o600)
            finally:
                os.close(contents_fd)
        finally:
            os.close(app_fd)

        rc, out = run(["codesign", "--force", "-s", "-", str(app_path)], 120)
        if type(rc) is not int or rc != 0:
            raise RuntimeError(f"codesign failed (rc={rc}): {_sanitize_text(out[-500:])}")
    except BaseException:
        if created_app:
            try:
                _safe_rmtree_at(parent_fd, app_path.name)
            except (OSError, ValueError):
                pass
        raise
    finally:
        os.close(parent_fd)


def _pick_backup_name(dst_parent_fd: int, base_name: str) -> str:
    for _ in range(16):
        candidate = f".{base_name}.old-{os.getpid()}-{secrets.token_hex(8)}"
        if len(candidate.encode("utf-8")) > 255:
            raise ValueError("destination basename too long")
        try:
            os.lstat(candidate, dir_fd=dst_parent_fd)
        except FileNotFoundError:
            return candidate
    raise RuntimeError("failed to allocate unique backup bundle name")


def install_bundle(app_tmp: Path, dest: Path) -> None:
    app_path = _validate_path(app_tmp, "app_tmp")
    dest_path = _validate_path(dest, "dest")
    if app_path == dest_path:
        raise ValueError("staging bundle and destination must differ")
    if len(dest_path.name.encode("utf-8")) > _MAX_NAME_BYTES:
        raise ValueError("destination basename too long")
    _validate_entry_name(app_path.name, "app_tmp")
    _validate_entry_name(dest_path.name, "dest")

    src_parent_fd = _open_dir_nofollow(app_path.parent)
    if src_parent_fd is None:
        raise FileNotFoundError(str(app_path.parent))
    dst_parent_fd: int | None = None
    try:
        dst_parent_fd = _open_dir_nofollow(dest_path.parent)
        if dst_parent_fd is None:
            raise FileNotFoundError(str(dest_path.parent))

        try:
            src_st = os.lstat(app_path.name, dir_fd=src_parent_fd)
        except FileNotFoundError as exc:
            raise FileNotFoundError(str(app_path)) from exc
        if stat.S_ISLNK(src_st.st_mode) or not stat.S_ISDIR(src_st.st_mode):
            raise ValueError("staging bundle must be a real directory")

        dest_exists = False
        try:
            dst_st = os.lstat(dest_path.name, dir_fd=dst_parent_fd)
            if stat.S_ISLNK(dst_st.st_mode):
                raise ValueError("refusing symlink destination")
            if not stat.S_ISDIR(dst_st.st_mode):
                raise ValueError("destination exists and is not a directory")
            dest_exists = True
        except FileNotFoundError:
            dest_exists = False

        old_name: str | None = None
        if dest_exists:
            old_name = _pick_backup_name(dst_parent_fd, dest_path.name)
            os.rename(dest_path.name, old_name, src_dir_fd=dst_parent_fd, dst_dir_fd=dst_parent_fd)

        try:
            os.rename(app_path.name, dest_path.name, src_dir_fd=src_parent_fd, dst_dir_fd=dst_parent_fd)
        except OSError:
            if old_name is not None:
                try:
                    os.rename(old_name, dest_path.name, src_dir_fd=dst_parent_fd, dst_dir_fd=dst_parent_fd)
                except OSError:
                    pass
                _fsync_dir_best_effort(dst_parent_fd)
            raise

        _fsync_dir_best_effort(dst_parent_fd)
        if app_path.parent != dest_path.parent:
            _fsync_dir_best_effort(src_parent_fd)

        if old_name is not None:
            try:
                _safe_rmtree_at(dst_parent_fd, old_name)
            except (OSError, ValueError):
                pass
    finally:
        if dst_parent_fd is not None:
            os.close(dst_parent_fd)
        os.close(src_parent_fd)


def _check_executable_in_bundle(dest: Path) -> Path:
    dest_fd = _open_dir_nofollow(dest)
    if dest_fd is None:
        raise FileNotFoundError(str(dest))
    try:
        contents_fd = _open_sub_dir_nofollow(dest_fd, "Contents")
        if contents_fd is None:
            raise FileNotFoundError(str(dest / "Contents"))
        try:
            macos_fd = _open_sub_dir_nofollow(contents_fd, "MacOS")
            if macos_fd is None:
                raise FileNotFoundError(str(dest / "Contents" / "MacOS"))
            try:
                try:
                    exe_fd = os.open(_EXE_NAME, _FILE_OPEN_FLAGS, dir_fd=macos_fd)
                except OSError as exc:
                    if exc.errno == errno.ELOOP:
                        raise ValueError("refusing symlink bundle executable") from exc
                    raise
                try:
                    st = os.fstat(exe_fd)
                    if not stat.S_ISREG(st.st_mode) or not _is_executable_stat(st):
                        raise ValueError("bundle executable is not a regular executable file")
                finally:
                    os.close(exe_fd)
            finally:
                os.close(macos_fd)
        finally:
            os.close(contents_fd)
    finally:
        os.close(dest_fd)
    return dest / "Contents" / "MacOS" / _EXE_NAME


def _has_regular_plist(src: Path) -> bool:
    dir_fd = _open_dir_nofollow(src)
    if dir_fd is None:
        return False
    try:
        try:
            fd = os.open(_PLIST_NAME, _FILE_OPEN_FLAGS, dir_fd=dir_fd)
        except FileNotFoundError:
            return False
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise ValueError("refusing symlink Info.plist") from exc
            raise
        try:
            return stat.S_ISREG(os.fstat(fd).st_mode)
        finally:
            os.close(fd)
    finally:
        os.close(dir_fd)


def _resolve_dest(arg_dest: str | None) -> Path:
    if arg_dest is not None:
        dest = _validate_path(arg_dest, "dest")
    elif DEFAULT_DEST is not None and DEFAULT_DEST != _INITIAL_DEFAULT_DEST:
        dest = _validate_path(DEFAULT_DEST, "dest")
    else:
        dest = _default_dest(os.environ)
    if dest.parent == dest or len(dest.name.encode("utf-8")) > _MAX_NAME_BYTES:
        raise ValueError("invalid destination basename")
    return dest


def main(argv: list[str] | None = None) -> int:
    try:
        ap = argparse.ArgumentParser(prog="sudo-ask-dialog/build.py")
        ap.add_argument("--if-stale", action="store_true")
        ap.add_argument("--force", action="store_true")
        ap.add_argument("--status", action="store_true")
        ap.add_argument("--check", action="store_true")
        ap.add_argument("--self-test", action="store_true")
        ap.add_argument("--demo", nargs="?", const="approval", default=None)
        ap.add_argument("--dest")
        try:
            a = ap.parse_args(argv)
        except SystemExit as exc:
            if type(exc.code) is int:
                return exc.code
            return 0 if exc.code is None else 2

        if a.demo is not None and a.demo not in _DEMO_KINDS:
            say(f"invalid demo kind: {a.demo}")
            return 2

        try:
            dest = _resolve_dest(a.dest)
        except ValueError as exc:
            say(f"invalid destination: {exc}")
            return 1

        try:
            files = source_files(HERE)
        except (OSError, ValueError) as exc:
            say(f"invalid source directory: {exc}")
            return 1

        if a.status:
            try:
                state, detail = bundle_state(dest, HERE)
            except (OSError, ValueError, RuntimeError) as exc:
                say(f"error: {exc}")
                return 1
            say(f"{state}" + (f": {detail}" if detail else "") + f" ({dest})")
            return 0 if state == "ok" else 1

        swiftc, why = have_swiftc()
        strict = a.check or a.self_test or a.force or a.demo is not None
        if not swiftc:
            say(f"skipped: {why}")
            return 3 if strict else 0
        try:
            has_plist = _has_regular_plist(HERE)
        except (OSError, ValueError) as exc:
            say(f"invalid source directory: {exc}")
            return 1
        if not files or not has_plist:
            say(f"missing Swift sources in {HERE}")
            return 1

        if a.check:
            try:
                rc, out = run(
                    [swiftc, "-typecheck", *SWIFTC_ARGS[2:], "-target", target(), *[str(p) for p in files]],
                    300,
                )
            except (RuntimeError, OSError, ValueError, subprocess.TimeoutExpired) as exc:
                say(f"typecheck failed: {exc}")
                return 1
            ok = type(rc) is int and rc == 0
            say("typecheck ok" if ok else f"typecheck FAILED:\n{_sanitize_text(out[-3000:])}")
            return 0 if ok else 1

        if a.self_test:
            with tempfile.TemporaryDirectory(prefix="sudo-ask-selftest-") as td:
                try:
                    exe = _validate_path(td, "temp dir") / _EXE_NAME
                    compile_to(exe, files, swiftc)
                    rc, out = run([str(exe), "--self-test"], 60)
                except (RuntimeError, OSError, ValueError, subprocess.TimeoutExpired) as exc:
                    say(str(exc))
                    return 1
                print(_sanitize_text(out))
                return 0 if (type(rc) is int and rc == 0) else 1

        try:
            state, _detail = bundle_state(dest, HERE)
        except (OSError, ValueError, RuntimeError) as exc:
            say(f"build failed: {exc}")
            return 1

        if state != "ok" or a.force:
            try:
                digest = source_hash(HERE)
                parent_fd = _ensure_dir_nofollow(dest.parent, 0o700)
            except (OSError, ValueError, RuntimeError) as exc:
                say(f"build failed: {exc}")
                return 1 if strict else 0
            try:
                with _build_lock(parent_fd):
                    state, _d = bundle_state(dest, HERE)
                    if state != "ok" or a.force:
                        say(f"building ({state}) -> {dest}")
                        with tempfile.TemporaryDirectory(prefix="sudo-ask-build-") as td:
                            exe = _validate_path(td, "temp dir") / _EXE_NAME
                            app_name = f".{dest.name}.new-{os.getpid()}-{secrets.token_hex(8)}"
                            if len(app_name.encode("utf-8")) > 255:
                                raise ValueError("destination basename too long")
                            app = dest.parent / app_name
                            try:
                                compile_to(exe, files, swiftc)
                                assemble(app, exe, HERE, digest)
                                install_bundle(app, dest)
                            except (RuntimeError, OSError, ValueError, subprocess.TimeoutExpired) as exc:
                                try:
                                    _safe_rmtree_at(parent_fd, app_name)
                                except (OSError, ValueError):
                                    pass
                                say(f"build failed: {exc}")
                                return 1 if strict else 0
                        say(f"built {dest}")
                    else:
                        say(f"up to date ({dest})")
            except (OSError, ValueError, RuntimeError) as exc:
                say(f"build failed: {exc}")
                return 1 if strict else 0
            finally:
                os.close(parent_fd)
        else:
            say(f"up to date ({dest})")

        if a.demo is not None:
            try:
                exe = _check_executable_in_bundle(dest)
                res = subprocess.run([str(exe), "--demo", a.demo], check=False)
            except (OSError, ValueError) as exc:
                say(f"demo failed: {exc}")
                return 1
            rc = res.returncode
            if type(rc) is not int:
                return 1
            if rc < 0:
                return min(255, 128 + abs(rc))
            return rc if rc <= 255 else 1
        return 0
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
