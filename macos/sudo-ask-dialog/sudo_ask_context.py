#!/usr/bin/env python3
"""Build rich, sanitized UI context for sudo-ask's native macOS dialog.

Takes the exact command argv and metadata flags from `bin/sudo-ask`, classifies
the request (Touch ID approval check vs approval window grant vs real root
command vs critical/sensitive command), resolves caller/Paseo/git context, and
emits a single JSON object on stdout.

Security invariants:
- Never hides or alters the verbatim shell-quoted command shown to the operator.
- Classifies a request as an `approval_check` ONLY when the effective program
  (after leading `-k` words, with no other sudo options or env assignments) is
  literally `/usr/bin/printf` or `/usr/bin/true`. Anything else — including
  `sh -c "printf ..."` — is treated as a real/sensitive root command.
- Strips ANSI escapes, control characters, lone surrogates, line/paragraph
  separators, and Unicode BiDi override/isolate code points, and redacts
  URL/header/PEM secrets in O(N) time across all human-readable UI strings so
  untrusted text cannot spoof layout/labels or leak credentials.
- Pure stdlib, safe under `/usr/bin/python3 -I` (isolated mode) and `python -O`.
"""

from __future__ import annotations

import argparse
import datetime
import errno
import ipaddress
import json
import math
import os
import re
import selectors
import stat
import subprocess
import sys
import time
import unicodedata
import urllib.parse
from collections.abc import Mapping
from pathlib import Path
from typing import Any

# Use \A...\Z (with fullmatch) so trailing newlines never match safe argv words.
_SAFE_ARG_RE = re.compile(r"\A[A-Za-z0-9_./=:,+@%-]+\Z")
_PASEO_ID_RE = re.compile(r"\A[A-Za-z0-9_-]{4,128}\Z")
_GIT_SHA_RE = re.compile(r"\A[0-9a-fA-F]{7,64}\Z")
_ASCII_INT_RE = re.compile(r"\A-?[0-9]{1,19}\Z")

_SANITIZE_MAX_INPUT = 65_536
_PEM_HEADER_SCAN_CAP = 128
_MAX_URL_NEST_DEPTH = 3
_MAX_UNQUOTE_PASSES = 4
_MAX_PASEO_JSON_BYTES = 512 * 1024
_MAX_PASEO_SCAN_ENTRIES = 256
_MAX_GIT_FILE_BYTES = 4096
_MAX_GIT_ASCENT_LEVELS = 64
_MAX_JSON_DEPTH = 32
_MAX_JSON_NODES = 10_000
_MAX_JSON_INT_DIGITS = 4300
_MAX_PS_OUTPUT_BYTES = 65_536
_PS_TIMEOUT_S = 0.5
_MAX_EPOCH_UTC = 253_402_300_799  # 9999-12-31T23:59:59Z
_MAX_TIMEOUT_S = 86_400
_MAX_PID = (1 << 31) - 1

_MACOS_ROOT_LINK_NAMES = frozenset({"var", "tmp", "etc"})
_STRIP_SPACE_CONTROLS = frozenset({"\t", "\n", "\r", "\x0b", "\x0c", "\x1c", "\x1d", "\x1e", "\x1f", "\x85"})
_STRIP_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})
_PEM_KEYWORDS = (
    "KEY", "CERTIFICATE", "REQ", "REQUEST", "PGP", "CMS", "PKCS7",
    "PKCS12", "SSH", "PARAMETERS", "SIGNATURE", "MESSAGE", "BLOCK",
    "X509", "CRL", "DH", "DSA", "RSA", "EC", "ED25519",
)
_AUTH_SCHEMES = frozenset({
    "bearer", "basic", "digest", "token", "oauth", "negotiate", "ntlm",
    "hoba", "mutual", "aws4-hmac-sha256", "apikey", "api-key", "bot",
    "mac", "vapid", "scram-sha-1", "scram-sha-256", "dpop", "gnap",
    "private-token", "ssws", "x-token",
})
_AUTH_MULTI_PARAM_SCHEMES = frozenset({"digest", "oauth", "aws4-hmac-sha256", "hoba"})
_AUTH_STOPWORDS = frozenset({
    "and", "or", "for", "in", "to", "of", "from", "with", "on", "at", "by",
    "is", "are", "was", "were", "not", "failed", "required", "missing",
    "invalid", "error", "header", "headers", "auth", "authentication",
    "scheme", "token", "tokens", "a", "an", "the", "[redacted]",
})
_SECRET_PARAM_EXACT = frozenset({
    "token", "access_token", "id_token", "refresh_token", "auth_token",
    "session_token", "csrf_token", "xsrf_token", "bearer", "bearer_token",
    "api_key", "apikey", "key", "secret", "client_secret", "shared_secret",
    "password", "passwd", "pwd", "passphrase", "auth", "authorization",
    "sig", "signature", "x_amz_signature", "x_amz_security_token",
    "x_amz_credential", "x_goog_signature", "x_goog_credential",
    "credential", "credentials", "jwt", "session", "sessionid", "session_id",
    "sid", "jsessionid", "private_key", "code", "oauth_token",
    "oauth_token_secret", "oauth_verifier", "oauth_signature", "sas",
    "signing_key", "webhook_secret", "pat", "token_value", "secret_key",
})
_SECRET_PARAM_SUFFIXES = (
    "_token", "_secret", "_password", "_passwd", "_apikey", "_api_key",
    "_access_key", "_secret_key", "_private_key", "_signature", "_auth",
    "_credential", "_credentials", "_jwt",
)
_URL_HARD_STOPS = frozenset({"\"", "'", "<", ">", "`", "{", "}", "|", "^"})
_SCHEME_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+.-")
_ALNUM_US = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_")
_HEX_CHARS = frozenset("0123456789abcdefABCDEF")
_PEM_LABEL_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 -_")

_SENSITIVE_PROGS = frozenset({
    "visudo", "csrutil", "nvram", "tccutil", "diskutil", "dscl", "dseditgroup",
    "sysadminctl", "security", "launchctl", "rm", "srm", "dd", "newfs_apfs",
    "su", "sudo", "crontab", "reboot", "shutdown", "halt",
})
_SENSITIVE_PATH_PREFIXES = (
    "/etc/sudoers", "/etc/pam.d", "/var/db/sudo-ask", "/usr/local/libexec",
    "/usr/local/sbin", "/Library/LaunchDaemons", "/Library/LaunchAgents",
    "/etc/ssh", "/var/db/dslocal", "/dev/disk",
)
_SHELL_INTERPRETERS = frozenset({
    "sh", "bash", "zsh", "dash", "ksh", "fish",
})
_CODE_INTERPRETERS = frozenset({
    "python", "python3", "perl", "ruby", "node", "osascript",
})
_READONLY_PROGS = frozenset({
    "cat", "ls", "find", "rg", "grep", "head", "tail", "stat", "shasum",
    "sha256sum", "md5", "file", "du", "wc", "diff", "readlink", "realpath",
})


def _close_fd(fd: int | None) -> None:
    if fd is not None and fd >= 0:
        try:
            os.close(fd)
        except OSError:
            pass


def _has_forbidden_path_char(text: str) -> bool:
    for ch in text:
        o = ord(ch)
        if o < 0x20 or o == 0x7F or 0x80 <= o <= 0x9F:
            return True
        if o > 0x9F and unicodedata.category(ch) in _STRIP_CATEGORIES:
            return True
    return False


def _validate_abs_path(value: Any) -> str | None:
    if type(value) is not str or not value:
        return None
    if value != value.strip() or not value.strip():
        return None
    if value.startswith("~"):
        return None
    if _has_forbidden_path_char(value):
        return None
    if not os.path.isabs(value):
        return None
    # Check raw ".." component before any normalization.
    if ".." in value.split("/"):
        return None
    return value


def _resolve_home(env: Mapping[str, Any]) -> str | None:
    if "HOME" in env:
        return _validate_abs_path(env["HOME"])
    try:
        candidate = str(Path.home())
    except (RuntimeError, OSError, ValueError):
        return None
    return _validate_abs_path(candidate)


def _validate_epoch(val: Any) -> int | None:
    try:
        if type(val) is int and 0 < val <= _MAX_EPOCH_UTC:
            return val
    except (OverflowError, ValueError, TypeError):
        return None
    return None


def _validate_timeout_s(val: Any, *, default: int = 600, max_s: int = _MAX_TIMEOUT_S) -> int:
    try:
        if type(val) is int:
            if val < 1:
                return 1
            if val > max_s:
                return max_s
            return val
        if type(val) is float:
            if not math.isfinite(val):
                return default
            iv = int(val)
            if iv < 1:
                return 1
            if iv > max_s:
                return max_s
            return iv
    except (OverflowError, ValueError, TypeError):
        return default
    return default


def _validate_pid(val: Any) -> int:
    try:
        if type(val) is int and 1 < val <= _MAX_PID:
            return val
    except (OverflowError, ValueError, TypeError):
        return 0
    return 0


def _cap_sanitize_input(text: str, cap: int = _SANITIZE_MAX_INPUT) -> str:
    n = len(text)
    if n <= cap:
        return text
    tok_start = cap
    while tok_start > 0 and not text[tok_start - 1].isspace():
        tok_start -= 1
    tok_end = cap
    scan_limit = min(n, cap + 128)
    while tok_end < scan_limit and not text[tok_end].isspace():
        tok_end += 1
    if "://" in text[tok_start:tok_end]:
        return text[:tok_start]
    return text[:cap]


def _consume_string_sequence(text: str, start: int, *, allow_bel: bool) -> int:
    """Advance past OSC/DCS/SOS/PM/APC payload until BEL (if allowed) or ST."""
    n = len(text)
    j = start
    while j < n:
        ch = text[j]
        if allow_bel and ch == "\x07":
            return j + 1
        if ch == "\x9c":
            return j + 1
        if ch == "\x1b" and j + 1 < n and text[j + 1] == "\\":
            return j + 2
        j += 1
    return n


def _consume_csi_sequence(text: str, start: int) -> int:
    """Advance past CSI params (0x30-0x3F), intermediates (0x20-0x2F), optional final (0x40-0x7E)."""
    n = len(text)
    j = start
    while j < n:
        o = ord(text[j])
        if 0x30 <= o <= 0x3F:
            j += 1
            continue
        break
    while j < n:
        o = ord(text[j])
        if 0x20 <= o <= 0x2F:
            j += 1
            continue
        break
    if j < n:
        o = ord(text[j])
        if 0x40 <= o <= 0x7E:
            return j + 1
    return j


def _strip_ansi_and_controls(text: str) -> str:
    """Manual O(N) stripper for 7-bit/C1 ANSI escapes and Cc/Cf/Cs/Zl/Zp code points."""
    n = len(text)
    out: list[str] = []
    run_start = 0
    i = 0
    while i < n:
        ch = text[i]
        o = ord(ch)
        if 0x20 <= o <= 0x7E:
            i += 1
            continue
        if run_start < i:
            out.append(text[run_start:i])
        if ch == "\x1b":
            if i + 1 < n:
                nxt = text[i + 1]
                no = ord(nxt)
                if nxt == "[":
                    i = _consume_csi_sequence(text, i + 2)
                elif nxt == "]":
                    i = _consume_string_sequence(text, i + 2, allow_bel=True)
                elif nxt in ("P", "X", "^", "_"):
                    i = _consume_string_sequence(text, i + 2, allow_bel=False)
                elif 0x20 <= no <= 0x2E:
                    # ECMA-48 nF sequence, stopping before '/' (0x2F) so '\x1b/def' -> '/def'.
                    j = i + 2
                    while j < n and 0x20 <= ord(text[j]) <= 0x2E:
                        j += 1
                    if j < n and 0x30 <= ord(text[j]) <= 0x7E:
                        i = j + 1
                    else:
                        i = j
                elif 0x30 <= no <= 0x7E:
                    i += 2
                else:
                    i += 1
            else:
                i += 1
            run_start = i
            continue
        if ch == "\x9b":
            i = _consume_csi_sequence(text, i + 1)
            run_start = i
            continue
        if ch == "\x9d":
            i = _consume_string_sequence(text, i + 1, allow_bel=True)
            run_start = i
            continue
        if ch in ("\x90", "\x98", "\x9e", "\x9f"):
            i = _consume_string_sequence(text, i + 1, allow_bel=False)
            run_start = i
            continue
        if o < 0x20 or o == 0x7F or 0x80 <= o <= 0x9F:
            if ch in _STRIP_SPACE_CONTROLS:
                out.append(" ")
            i += 1
            run_start = i
            continue
        cat = unicodedata.category(ch)
        if cat in _STRIP_CATEGORIES:
            if cat in ("Zl", "Zp"):
                out.append(" ")
            i += 1
            run_start = i
            continue
        out.append(ch)
        i += 1
        run_start = i
    if run_start < n:
        out.append(text[run_start:n])
    return "".join(out) if out else ""


def _is_valid_pem_label(label: str) -> bool:
    if not label:
        return False
    stripped = label.strip()
    if not stripped:
        return False
    for ch in stripped:
        if ch not in _PEM_LABEL_CHARS:
            return False
    words = stripped.split()
    return any(w in _PEM_KEYWORDS for w in words)


def _redact_pem_blocks(text: str) -> str:
    """Linear-time PEM block/header redactor with header scan capped at start + 128."""
    marker = "-----BEGIN "
    marker_len = len(marker)
    n = len(text)
    if marker not in text:
        return text
    out: list[str] = []
    pos = 0
    while pos < n:
        start = text.find(marker, pos)
        if start == -1:
            out.append(text[pos:])
            break
        out.append(text[pos:start])
        label_start = start + marker_len
        header_limit = min(n, start + _PEM_HEADER_SCAN_CAP)
        close = text.find("-----", label_start, header_limit)
        if close != -1:
            label = text[label_start:close]
            if _is_valid_pem_label(label):
                header_end = close + 5
                end_marker = f"-----END {label}-----"
                end_idx = text.find(end_marker, header_end)
                out.append("[REDACTED PEM]")
                if end_idx != -1:
                    pos = end_idx + len(end_marker)
                    continue
                pos = n
                break
        out.append(text[start:label_start])
        pos = label_start
    return "".join(out)


def _read_auth_token(text: str, start: int) -> tuple[str, int]:
    n = len(text)
    j = start
    bracket_depth = 0
    while j < n:
        ch = text[j]
        if ch.isspace() or ch in (",", ";", "\"", "'", ")", "}"):
            break
        if ch == "[":
            bracket_depth += 1
        elif ch == "]":
            if bracket_depth == 0:
                break
            bracket_depth -= 1
        j += 1
    return text[start:j], j


def _redact_auth_headers(text: str) -> str:
    """O(N) redactor for two-token/single-token Authorization headers and standalone Bearer tokens."""
    n = len(text)
    low = text.lower()
    if "authorization" not in low and "bearer" not in low:
        return text

    out: list[str] = []
    pos = 0
    needle = "authorization"
    nlen = len(needle)
    while pos < n:
        idx = low.find(needle, pos)
        if idx == -1:
            out.append(text[pos:])
            break
        if idx > 0 and text[idx - 1] in _ALNUM_US:
            out.append(text[pos : idx + nlen])
            pos = idx + nlen
            continue
        j = idx + nlen
        while j < n and text[j] in (" ", "\t"):
            j += 1
        # Optional closing quote in JSON-like {"Authorization": "..."}
        if j < n and text[j] in ("\"", "'"):
            j += 1
            while j < n and text[j] in (" ", "\t"):
                j += 1
        if j >= n or text[j] not in (":", "="):
            out.append(text[pos : idx + nlen])
            pos = idx + nlen
            continue
        j += 1
        while j < n and text[j] in (" ", "\t"):
            j += 1
        if j >= n:
            out.append(text[pos:j])
            pos = j
            break
        if text[j] in ("\"", "'"):
            quote = text[j]
            close = text.find(quote, j + 1)
            if close == -1:
                out.append(text[pos : j + 1])
                out.append("[REDACTED]")
                pos = n
                break
            out.append(text[pos : j + 1])
            out.append("[REDACTED]")
            out.append(quote)
            pos = close + 1
            continue
        tok1, end1 = _read_auth_token(text, j)
        if not tok1:
            out.append(text[pos:j])
            pos = j
            continue
        tok1_low = tok1.lower()
        if tok1_low == "[redacted]":
            out.append(text[pos:end1])
            pos = end1
            continue
        final_end = end1
        k = end1
        while k < n and text[k] in (" ", "\t"):
            k += 1
        if k < n and k > end1:
            tok2, end2 = _read_auth_token(text, k)
            tok2_low = tok2.lower()
            consume_second = False
            if tok2 and not tok2.endswith(":") and "://" not in tok2 and (
                tok1_low in _AUTH_SCHEMES or tok2_low not in _AUTH_STOPWORDS
            ):
                consume_second = True
            if consume_second:
                final_end = end2
                if tok1_low in _AUTH_MULTI_PARAM_SCHEMES:
                    cur = k
                    while cur < n:
                        ntok, nend = _read_auth_token(text, cur)
                        if not ntok or ntok.endswith(":") or "://" in ntok:
                            break
                        if nend < n and text[nend] in ("\"", "'"):
                            q = text[nend]
                            qclose = text.find(q, nend + 1)
                            nend = n if qclose == -1 else qclose + 1
                        final_end = nend
                        cur = nend
                        if cur < n and text[cur] == ",":
                            cur += 1
                            while cur < n and text[cur] in (" ", "\t"):
                                cur += 1
                            continue
                        nxt = cur
                        while nxt < n and text[nxt] in (" ", "\t"):
                            nxt += 1
                        if nxt > cur and nxt < n:
                            peek, _pend = _read_auth_token(text, nxt)
                            if peek and "=" in peek and not peek.endswith(":") and "://" not in peek:
                                cur = nxt
                                continue
                        break
        out.append(text[pos:j])
        out.append("[REDACTED]")
        pos = final_end

    res = "".join(out)
    low_res = res.lower()
    if "bearer" not in low_res:
        return res

    out2: list[str] = []
    pos = 0
    rn = len(res)
    while pos < rn:
        idx = low_res.find("bearer", pos)
        if idx == -1:
            out2.append(res[pos:])
            break
        if idx > 0 and res[idx - 1] in _ALNUM_US:
            out2.append(res[pos : idx + 6])
            pos = idx + 6
            continue
        j = idx + 6
        if j >= rn or res[j] not in (" ", "\t"):
            out2.append(res[pos:j])
            pos = j
            continue
        while j < rn and res[j] in (" ", "\t"):
            j += 1
        tok, end_tok = _read_auth_token(res, j)
        tok_low = tok.lower()
        looks_secret = len(tok) >= 6 or any(c.isdigit() or c in "._~+/=-" for c in tok)
        if tok and tok_low not in _AUTH_STOPWORDS and not tok.endswith(":") and looks_secret:
            out2.append(res[pos:j])
            out2.append("[REDACTED]")
            pos = end_tok
            continue
        out2.append(res[pos:j])
        pos = j
    return "".join(out2)


def _multi_unquote(value: str, max_passes: int = _MAX_UNQUOTE_PASSES) -> str:
    cur = value
    for _ in range(max_passes):
        if "%" not in cur:
            break
        nxt = urllib.parse.unquote(cur)
        if nxt == cur:
            break
        cur = nxt
    return cur


def _is_valid_port(port: str) -> bool:
    if not port or len(port) > 5:
        return False
    if port[0] == "0":
        return False
    for ch in port:
        if not ("0" <= ch <= "9"):
            return False
    try:
        num = int(port)
    except (OverflowError, ValueError, TypeError):
        return False
    return 1 <= num <= 65535


def _has_encoded_userinfo(text: str) -> bool:
    if "%" not in text:
        return False
    dec = _multi_unquote(text)
    return "@" in dec or ":" in dec


def _find_last_nonslash_at(path_part: str) -> int:
    """Return index of the rightmost '@' in path_part not immediately preceded by '/', or -1."""
    pos = len(path_part)
    while pos > 0:
        at = path_part.rfind("@", 0, pos)
        if at == -1:
            return -1
        if at > 1 and path_part[at - 1] != "/":
            return at
        pos = at
    return -1


def _find_last_nonslash_pct40(path_part: str) -> int:
    """Return index of the rightmost '%40' in path_part not immediately preceded by '/', or -1."""
    p_low = path_part.lower()
    pos = len(p_low)
    while pos > 0:
        at = p_low.rfind("%40", 0, pos)
        if at == -1:
            return -1
        if at > 1 and path_part[at - 1] != "/":
            return at
        pos = at
    return -1


def _is_valid_host_port(
    authority: str,
    *,
    path_has_at: bool,
    path_has_nonslash_at: bool = False,
) -> bool:
    """Return True iff authority is a clean host[:port] or [IPv6][:port] without userinfo."""
    if not authority or "@" in authority:
        return False
    if authority.startswith("["):
        close = authority.find("]")
        if close == -1:
            return False
        host = authority[1:close]
        if not host or len(host) > 45:
            return False
        if "%" in host:
            return False
        try:
            ipaddress.IPv6Address(host)
        except ValueError:
            return False
        after = authority[close + 1 :]
        if not after:
            return True
        if not after.startswith(":"):
            return False
        port = after[1:]
        if port == "":
            return not path_has_at
        return _is_valid_port(port)
    if ":" not in authority:
        return not path_has_nonslash_at and not _has_encoded_userinfo(authority)
    if authority.count(":") > 1:
        return False
    host, port = authority.split(":", 1)
    if not host or _has_encoded_userinfo(host):
        return False
    if port == "":
        return not path_has_at
    return _is_valid_port(port) and not path_has_nonslash_at


def _is_secret_param_name(raw_key: str) -> bool:
    norm = _multi_unquote(raw_key).strip().lower().replace("-", "_")
    if not norm:
        return False
    candidates = [norm]
    if "[" in norm:
        for piece in norm.replace("]", "").split("["):
            if piece:
                candidates.append(piece)
    if "." in norm:
        candidates.append(norm.rsplit(".", 1)[-1])
    for cand in candidates:
        if cand in _SECRET_PARAM_EXACT:
            return True
        if any(cand.endswith(suf) for suf in _SECRET_PARAM_SUFFIXES):
            return True
    return False


def _redact_param_string(seg: str, *, _depth: int = 0) -> str:
    """Redact secret key=value pairs separated by '&', ';', or ',' in O(N) time."""
    if "=" not in seg:
        return seg
    n = len(seg)
    out: list[str] = []
    start = 0
    i = 0
    while i <= n:
        if i == n or seg[i] in ("&", ";", ","):
            part = seg[start:i]
            eq = part.find("=")
            if eq == -1:
                if "://" in part and _depth < _MAX_URL_NEST_DEPTH:
                    out.append(_redact_urls(part, _depth=_depth + 1))
                elif "://" in part and _depth >= _MAX_URL_NEST_DEPTH:
                    out.append("[REDACTED]")
                else:
                    out.append(part)
            else:
                raw_key = part[:eq]
                raw_val = part[eq + 1 :]
                if "://" in raw_key:
                    if _depth < _MAX_URL_NEST_DEPTH:
                        out.append(_redact_urls(part, _depth=_depth + 1))
                    else:
                        out.append("[REDACTED]")
                elif _is_secret_param_name(raw_key):
                    if raw_val:
                        out.append(f"{raw_key}=[REDACTED]")
                    else:
                        out.append(part)
                elif raw_val and _depth < _MAX_URL_NEST_DEPTH:
                    dec_val = _multi_unquote(raw_val)
                    if "://" in dec_val:
                        redacted_nested = _redact_urls(dec_val, _depth=_depth + 1)
                        if redacted_nested != dec_val:
                            if dec_val == raw_val:
                                out.append(f"{raw_key}={redacted_nested}")
                            else:
                                out.append(f"{raw_key}=[REDACTED]")
                        else:
                            out.append(part)
                    elif "=" in dec_val and any(sep in dec_val for sep in ("&", ";", ",", "?", "#")):
                        redacted_sub = _redact_param_string(dec_val, _depth=_depth + 1)
                        if redacted_sub != dec_val:
                            out.append(f"{raw_key}=[REDACTED]")
                        else:
                            out.append(part)
                    else:
                        out.append(part)
                elif raw_val and _depth >= _MAX_URL_NEST_DEPTH:
                    dec_val = _multi_unquote(raw_val)
                    if "://" in dec_val or "=" in dec_val or "@" in dec_val:
                        out.append(f"{raw_key}=[REDACTED]")
                    else:
                        out.append(part)
                else:
                    out.append(part)
            if i < n:
                out.append(seg[i])
            start = i + 1
        i += 1
    return "".join(out)


def _find_scheme_start(text: str, colon_idx: int, min_pos: int) -> int:
    start = colon_idx
    while start > min_pos and text[start - 1] in _SCHEME_CHARS:
        start -= 1
    # Trim leading non-alpha scheme chars so e.g. 'go_https://' yields 'https://' cleanly.
    while start < colon_idx and not text[start].isalpha():
        start += 1
    return start


def _looks_like_scheme_prefix(text: str, start: int) -> bool:
    n = len(text)
    limit = min(n, start + 18)
    colon = text.find("://", start, limit)
    if colon == -1 or colon == start:
        return False
    if not text[start].isalpha():
        return False
    for k in range(start + 1, colon):
        if text[k] not in _SCHEME_CHARS:
            return False
    return True


def _find_url_end(text: str, start: int) -> int:
    n = len(text)
    paren_depth = 0
    seen_qf = False
    k = start
    while k < n:
        ch = text[k]
        if ch.isspace() or ch in _URL_HARD_STOPS:
            break
        if ch in ("?", "#"):
            seen_qf = True
        elif ch == "(":
            paren_depth += 1
        elif ch == ")":
            if paren_depth == 0:
                break
            paren_depth -= 1
        elif not seen_qf and ch in (",", ";") and _looks_like_scheme_prefix(text, k + 1):
            break
        k += 1
    return k


def _find_auth_end(text: str, auth_start: int, url_end: int) -> int:
    k = auth_start
    while k < url_end:
        if text[k] in ("/", "?", "#"):
            return k
        k += 1
    return url_end


def _redact_url_path(path_part: str, *, _depth: int) -> str:
    res = path_part
    if ";" in res and "=" in res:
        semi = res.find(";")
        res = res[: semi + 1] + _redact_param_string(res[semi + 1 :], _depth=_depth)
    if "://" in res and _depth < _MAX_URL_NEST_DEPTH:
        res = _redact_urls(res, _depth=_depth + 1)
    elif "%" in res and _depth < _MAX_URL_NEST_DEPTH:
        dec = _multi_unquote(res)
        if "://" in dec:
            red_dec = _redact_urls(dec, _depth=_depth + 1)
            if red_dec != dec:
                return "/[REDACTED]"
    return res


def _redact_urls(text: str, *, _depth: int = 0) -> str:
    """Manual O(N) str.find('://') URL redactor for authority, path, query, and fragment."""
    if "://" not in text:
        return text
    n = len(text)
    out: list[str] = []
    pos = 0
    while pos < n:
        idx = text.find("://", pos)
        if idx == -1:
            out.append(text[pos:])
            break
        scheme_start = _find_scheme_start(text, idx, pos)
        if scheme_start == idx:
            out.append(text[pos : idx + 3])
            pos = idx + 3
            continue
        auth_start = idx + 3
        url_end = _find_url_end(text, auth_start)
        auth_end = _find_auth_end(text, auth_start, url_end)
        authority = text[auth_start:auth_end]
        rest = text[auth_end:url_end]

        hash_idx = rest.find("#")
        q_idx = rest.find("?")
        if q_idx != -1 and (hash_idx == -1 or q_idx < hash_idx):
            path_part = rest[:q_idx]
            if hash_idx != -1:
                query_part: str | None = rest[q_idx + 1 : hash_idx]
                frag_part: str | None = rest[hash_idx + 1 :]
            else:
                query_part = rest[q_idx + 1 :]
                frag_part = None
        elif hash_idx != -1:
            path_part = rest[:hash_idx]
            query_part = None
            frag_part = rest[hash_idx + 1 :]
        else:
            path_part = rest
            query_part = None
            frag_part = None

        dec_path = _multi_unquote(path_part) if "%" in path_part else path_part
        ns_at = _find_last_nonslash_at(path_part)
        ns_pct40 = _find_last_nonslash_pct40(path_part) if "%" in path_part else -1
        path_has_at = "@" in dec_path
        path_has_nonslash_at = (
            ns_at != -1
            or ns_pct40 != -1
            or (
                "%" in path_part
                and path_has_at
                and _find_last_nonslash_at(dec_path) != -1
            )
        )
        if "@" in authority:
            if path_has_nonslash_at:
                new_authority = "[REDACTED]"
                if ns_at != -1 and ns_at >= ns_pct40:
                    path_part = path_part[ns_at:]
                elif ns_pct40 != -1:
                    path_part = "@" + path_part[ns_pct40 + 3 :]
                else:
                    path_part = "/[REDACTED]"
            else:
                at = authority.rfind("@")
                new_authority = "[REDACTED]" + authority[at:]
        elif not _is_valid_host_port(
            authority,
            path_has_at=path_has_at,
            path_has_nonslash_at=path_has_nonslash_at,
        ):
            new_authority = "[REDACTED]"
            if ns_at != -1 and ns_at >= ns_pct40:
                path_part = path_part[ns_at:]
            elif ns_pct40 != -1:
                path_part = "@" + path_part[ns_pct40 + 3 :]
            elif "@" in path_part:
                pat = path_part.rfind("@")
                if pat > 1:
                    path_part = path_part[pat:]
            elif "%" in path_part:
                p_low = path_part.lower()
                pat40 = p_low.rfind("%40")
                if pat40 > 1:
                    path_part = "@" + path_part[pat40 + 3 :]
                elif path_has_nonslash_at:
                    path_part = "/[REDACTED]"
        else:
            new_authority = authority

        new_path = _redact_url_path(path_part, _depth=_depth)
        new_query = (
            _redact_param_string(query_part, _depth=_depth)
            if query_part is not None
            else None
        )
        new_frag = (
            _redact_param_string(frag_part, _depth=_depth)
            if frag_part is not None
            else None
        )

        out.append(text[pos:auth_start])
        out.append(new_authority)
        out.append(new_path)
        if new_query is not None:
            out.append("?")
            out.append(new_query)
        if new_frag is not None:
            out.append("#")
            out.append(new_frag)
        pos = url_end
    return "".join(out)


def _redact_bare_query_or_fragment(text: str) -> str:
    """Catch standalone '?token=...' and bare '#id_token=...' without a URL scheme."""
    if ("?" not in text and "#" not in text) or "=" not in text:
        return text
    n = len(text)
    out: list[str] = []
    pos = 0
    while pos < n:
        q_idx = text.find("?", pos)
        h_idx = text.find("#", pos)
        if q_idx == -1 and h_idx == -1:
            out.append(text[pos:])
            break
        if q_idx != -1 and (h_idx == -1 or q_idx < h_idx):
            idx = q_idx
            is_query = True
        else:
            idx = h_idx
            is_query = False
        end = idx + 1
        bracket_depth = 0
        paren_depth = 0
        while end < n:
            ch = text[end]
            if ch.isspace() or ch in ("\"", "'", "<", ">", "`", "}"):
                break
            if is_query and ch == "#":
                break
            if ch == "[":
                bracket_depth += 1
            elif ch == "]":
                if bracket_depth == 0:
                    break
                bracket_depth -= 1
            elif ch == "(":
                paren_depth += 1
            elif ch == ")":
                if paren_depth == 0:
                    break
                paren_depth -= 1
            end += 1
        seg = text[idx + 1 : end]
        if "=" in seg:
            out.append(text[pos : idx + 1])
            out.append(_redact_param_string(seg))
            pos = end
        else:
            out.append(text[pos:end])
            pos = end
    return "".join(out)


def sanitize(text: str, *, max_len: int = 400) -> str:
    """Strip ANSI/control/BiDi chars, redact secrets in O(N), and collapse whitespace."""
    if type(text) is not str:
        return ""
    if max_len <= 0:
        return ""
    if len(text) > _SANITIZE_MAX_INPUT:
        cleaned = "diagnostic withheld: input exceeds limit"
    else:
        cleaned = _strip_ansi_and_controls(text)
        cleaned = _redact_pem_blocks(cleaned)
        cleaned = _redact_auth_headers(cleaned)
        cleaned = _redact_urls(cleaned)
        cleaned = _redact_bare_query_or_fragment(cleaned)
        cleaned = " ".join(cleaned.split())
    if len(cleaned) > max_len:
        end = max_len - 1
        for marker in ("[REDACTED]", "[REDACTED PEM]"):
            start = cleaned.rfind(marker, max(0, end - len(marker) + 1), end + len(marker) - 1)
            if 0 <= start < end < start + len(marker):
                end = start
        return cleaned[:end].rstrip() + "…"
    return cleaned


def quote_arg(arg: str) -> str:
    """Match bin/sudo-ask's unambiguous shell-quoting for the verbatim command box."""
    if not arg:
        return "''"
    if _SAFE_ARG_RE.fullmatch(arg):
        return arg
    if any(ord(c) < 32 or ord(c) == 127 for c in arg):
        # ANSI-C style $'...' so control chars/newlines are visible and unambiguous.
        out = ["$'"]
        for c in arg:
            o = ord(c)
            if c == "\\":
                out.append("\\\\")
            elif c == "'":
                out.append("\\'")
            elif c == "\n":
                out.append("\\n")
            elif c == "\r":
                out.append("\\r")
            elif c == "\t":
                out.append("\\t")
            elif o < 32 or o == 127:
                out.append(f"\\x{o:02x}")
            else:
                out.append(c)
        out.append("'")
        return "".join(out)
    return "'" + arg.replace("'", "'\\''") + "'"


def format_command(argv: list[str]) -> str:
    return " ".join(quote_arg(a) for a in argv)


def short_path(path: str, home: str | None = None) -> str:
    if type(path) is not str or not path:
        return ""
    h = _resolve_home(os.environ) if home is None else _validate_abs_path(home)
    if h:
        h_norm = h.rstrip("/")
        if h_norm and (path == h_norm or path.startswith(h_norm + "/")):
            return "~" + path[len(h_norm):]
    return path


def human_seconds(secs: int) -> str:
    try:
        if type(secs) is not int or secs < 0:
            return "0s"
        if secs < 60:
            return f"{secs}s"
        if secs % 3600 == 0:
            return f"{secs // 3600}h"
        if secs >= 3600:
            h, rem = divmod(secs, 3600)
            m = rem // 60
            return f"{h}h {m}m" if m else f"{h}h"
        m, s = divmod(secs, 60)
        return f"{m}m {s}s" if s else f"{m}m"
    except (OverflowError, ValueError, TypeError):
        return "0s"


def format_ny_time(epoch: int) -> str:
    """Format an epoch timestamp in America/New_York 12-hour AM/PM."""
    safe_epoch = _validate_epoch(epoch)
    if safe_epoch is None:
        return "unknown time"
    try:
        from zoneinfo import ZoneInfo

        dt = datetime.datetime.fromtimestamp(safe_epoch, tz=ZoneInfo("America/New_York"))
        tz_name = dt.strftime("%Z")
        return dt.strftime("%Y-%m-%d %I:%M %p ") + tz_name
    except (ImportError, KeyError, OSError, OverflowError, ValueError, TypeError):
        try:
            dt = datetime.datetime.fromtimestamp(safe_epoch, tz=datetime.timezone.utc)
            return dt.strftime("%Y-%m-%d %H:%M UTC")
        except (OSError, OverflowError, ValueError, TypeError):
            return "unknown time"


def _check_root_dir_stat(st: os.stat_result) -> bool:
    """Return True iff st is a root-owned directory not group/world-writable without sticky bit."""
    mode = st.st_mode
    if not (stat.S_ISDIR(mode) and st.st_uid == 0):
        return False
    return not ((mode & 0o022) != 0 and not (mode & stat.S_ISVTX))


def _open_macos_root_symlink(root_fd: int, part: str, flags: int) -> int | None:
    """Allow macOS root-owned /var, /tmp, /etc -> private/<part> or /private/<part>."""
    try:
        lst = os.lstat(part, dir_fd=root_fd)
    except OSError:
        return None
    if not (stat.S_ISLNK(lst.st_mode) and lst.st_uid == 0):
        return None
    try:
        target = os.readlink(part, dir_fd=root_fd)
    except OSError:
        return None
    if target not in (f"private/{part}", f"/private/{part}"):
        return None

    private_fd: int | None = None
    target_fd: int | None = None
    try:
        private_fd = os.open("private", flags, dir_fd=root_fd)
        if not _check_root_dir_stat(os.fstat(private_fd)):
            return None
        target_fd = os.open(part, flags, dir_fd=private_fd)
        if not _check_root_dir_stat(os.fstat(target_fd)):
            return None
        ret = target_fd
        target_fd = None
        return ret
    except OSError:
        return None
    finally:
        _close_fd(target_fd)
        _close_fd(private_fd)


def _open_dir_nofollow(path: str) -> int | None:
    """Open an absolute directory walking each component with O_NOFOLLOW|O_DIRECTORY|O_CLOEXEC."""
    valid = _validate_abs_path(path)
    if valid is None:
        return None
    parts = [p for p in valid.split("/") if p and p != "."]
    o_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    cur_fd: int | None = None
    try:
        cur_fd = os.open("/", o_flags)
    except OSError:
        return None
    try:
        for idx, part in enumerate(parts):
            next_fd: int | None = None
            try:
                next_fd = os.open(part, o_flags, dir_fd=cur_fd)
            except OSError as exc:
                if (
                    sys.platform == "darwin"
                    and idx == 0
                    and part in _MACOS_ROOT_LINK_NAMES
                    and exc.errno in (errno.ELOOP, errno.ENOTDIR)
                ):
                    next_fd = _open_macos_root_symlink(cur_fd, part, o_flags)
                    if next_fd is None:
                        return None
                else:
                    return None
            _close_fd(cur_fd)
            cur_fd = next_fd
        ret = cur_fd
        cur_fd = None
        return ret
    finally:
        _close_fd(cur_fd)


def _read_file_at_bounded(dir_fd: int, name: str, max_bytes: int) -> bytes | None:
    """Read a regular file relative to dir_fd without following symlinks or blocking."""
    if type(name) is not str or name in ("", ".", "..") or "/" in name or "\x00" in name:
        return None
    if type(max_bytes) is not int or max_bytes < 0:
        return None
    fd: int | None = None
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    try:
        fd = os.open(name, flags, dir_fd=dir_fd)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > max_bytes:
            return None
        chunks: list[bytes] = []
        total = 0
        while True:
            to_read = min(65_536, max_bytes + 1 - total)
            chunk = os.read(fd, to_read)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                return None
            chunks.append(chunk)
        return b"".join(chunks)
    except OSError:
        return None
    finally:
        _close_fd(fd)


def _prescan_json(
    raw: str,
    *,
    max_depth: int = _MAX_JSON_DEPTH,
    max_nodes: int = _MAX_JSON_NODES,
    max_int_digits: int = _MAX_JSON_INT_DIGITS,
) -> None:
    """Single-pass O(N) RFC 8259 JSON pre-scanner enforcing depth, node, digit, and surrogate bounds."""
    if type(raw) is not str:
        raise ValueError("json input must be str")
    n = len(raw)
    stack: list[str] = []
    nodes = 0
    i = 0
    while i < n:
        ch = raw[i]
        if ch in (" ", "\t", "\r", "\n"):
            i += 1
            continue
        if ch in ("{", "["):
            if nodes + len(stack) >= max_nodes:
                raise ValueError("json node limit exceeded")
            stack.append(ch)
            if len(stack) > max_depth:
                raise ValueError("json depth limit exceeded")
            i += 1
            continue
        if ch in ("}", "]"):
            expected = "{" if ch == "}" else "["
            if not stack or stack[-1] != expected:
                raise ValueError("mismatched json delimiter")
            stack.pop()
            nodes += 1
            i += 1
            continue
        if ch in (",", ":"):
            i += 1
            continue
        if ch == "\"":
            if nodes + len(stack) >= max_nodes:
                raise ValueError("json node limit exceeded")
            nodes += 1
            i += 1
            while i < n:
                sc = raw[i]
                so = ord(sc)
                if 0xD800 <= so <= 0xDFFF:
                    raise ValueError("lone surrogate in json string")
                if so < 0x20:
                    raise ValueError("control char in json string")
                if sc == "\"":
                    i += 1
                    break
                if sc == "\\":
                    i += 1
                    if i >= n:
                        raise ValueError("unterminated escape")
                    esc = raw[i]
                    if esc == "u":
                        hex_part = raw[i + 1 : i + 5]
                        if len(hex_part) != 4 or any(hc not in _HEX_CHARS for hc in hex_part):
                            raise ValueError("invalid unicode escape")
                        code = int(hex_part, 16)
                        if 0xD800 <= code <= 0xDBFF:
                            if raw[i + 5 : i + 7] != "\\u":
                                raise ValueError("lone high surrogate")
                            low_hex = raw[i + 7 : i + 11]
                            if len(low_hex) != 4 or any(hc not in _HEX_CHARS for hc in low_hex):
                                raise ValueError("invalid surrogate pair")
                            low_code = int(low_hex, 16)
                            if not (0xDC00 <= low_code <= 0xDFFF):
                                raise ValueError("invalid low surrogate")
                            i += 11
                            continue
                        if 0xDC00 <= code <= 0xDFFF:
                            raise ValueError("lone low surrogate")
                        i += 5
                        continue
                    if esc not in ("\"", "\\", "/", "b", "f", "n", "r", "t"):
                        raise ValueError("invalid escape char")
                    i += 1
                    continue
                i += 1
            else:
                raise ValueError("unterminated json string")
            continue
        if ch == "-" or ("0" <= ch <= "9"):
            if nodes + len(stack) >= max_nodes:
                raise ValueError("json node limit exceeded")
            nodes += 1
            if ch == "-":
                i += 1
                if i >= n or not ("0" <= raw[i] <= "9"):
                    raise ValueError("invalid json number")
            int_start = i
            if raw[i] == "0":
                i += 1
                if i < n and "0" <= raw[i] <= "9":
                    raise ValueError("leading zero in json number")
            else:
                while i < n and "0" <= raw[i] <= "9":
                    i += 1
            if i - int_start > max_int_digits:
                raise ValueError("json integer digit limit exceeded")
            if i < n and raw[i] == ".":
                i += 1
                frac_start = i
                while i < n and "0" <= raw[i] <= "9":
                    i += 1
                if i == frac_start:
                    raise ValueError("invalid json fraction")
            if i < n and raw[i] in ("e", "E"):
                i += 1
                if i < n and raw[i] in ("+", "-"):
                    i += 1
                exp_start = i
                while i < n and "0" <= raw[i] <= "9":
                    i += 1
                if i == exp_start:
                    raise ValueError("invalid json exponent")
            continue
        if raw.startswith("true", i):
            if nodes + len(stack) >= max_nodes:
                raise ValueError("json node limit exceeded")
            nodes += 1
            i += 4
            continue
        if raw.startswith("false", i):
            if nodes + len(stack) >= max_nodes:
                raise ValueError("json node limit exceeded")
            nodes += 1
            i += 5
            continue
        if raw.startswith("null", i):
            if nodes + len(stack) >= max_nodes:
                raise ValueError("json node limit exceeded")
            nodes += 1
            i += 4
            continue
        raise ValueError("invalid json token")
    if stack:
        raise ValueError("unclosed json container")


def _reject_dup_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for k, v in pairs:
        if k in obj:
            raise ValueError("duplicate json key")
        obj[k] = v
    return obj


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"disallowed json constant: {token}")


def _parse_json_float_finite(token: str) -> float:
    val = float(token)
    if not math.isfinite(val):
        raise ValueError("non-finite json float")
    return val


def _load_json_bounded(
    raw: str,
    *,
    max_bytes: int = _MAX_PASEO_JSON_BYTES,
    max_depth: int = _MAX_JSON_DEPTH,
    max_nodes: int = _MAX_JSON_NODES,
    max_int_digits: int = _MAX_JSON_INT_DIGITS,
) -> Any:
    if type(raw) is not str:
        raise ValueError("json input must be str")
    if len(raw.encode("utf-8", errors="surrogatepass")) > max_bytes:
        raise ValueError("json byte limit exceeded")
    _prescan_json(
        raw,
        max_depth=max_depth,
        max_nodes=max_nodes,
        max_int_digits=max_int_digits,
    )
    return json.loads(
        raw,
        object_pairs_hook=_reject_dup_keys,
        parse_constant=_reject_json_constant,
        parse_float=_parse_json_float_finite,
    )


def _read_git_head(git_fd: int) -> str | None:
    raw_bytes = _read_file_at_bounded(git_fd, "HEAD", _MAX_GIT_FILE_BYTES)
    if raw_bytes is None:
        return None
    head = raw_bytes.decode("utf-8", errors="replace").strip()
    if head.startswith("ref: refs/heads/"):
        return sanitize(head[len("ref: refs/heads/"):], max_len=80)
    if head.startswith("ref: "):
        return sanitize(head[len("ref: "):], max_len=80)
    if _GIT_SHA_RE.fullmatch(head):
        return f"detached {head[:8]}"
    return None


def git_branch_for_dir(cwd: str) -> str | None:
    """Read current git branch/HEAD purely from files without following symlinks."""
    valid_cwd = _validate_abs_path(cwd)
    if valid_cwd is None:
        return None
    base_fd = _open_dir_nofollow(valid_cwd)
    if base_fd is None:
        return None
    _close_fd(base_fd)

    cur = Path(os.path.normpath(valid_cwd))
    o_dir = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    for _level, parent in enumerate((cur, *cur.parents)):
        if _level >= _MAX_GIT_ASCENT_LEVELS:
            break
        parent_str = str(parent)
        dir_fd = _open_dir_nofollow(parent_str)
        if dir_fd is None:
            return None
        try:
            try:
                st = os.lstat(".git", dir_fd=dir_fd)
            except OSError:
                continue
            if stat.S_ISLNK(st.st_mode):
                return None
            if stat.S_ISDIR(st.st_mode):
                git_fd: int | None = None
                try:
                    git_fd = os.open(".git", o_dir, dir_fd=dir_fd)
                    gst = os.fstat(git_fd)
                    if not stat.S_ISDIR(gst.st_mode):
                        return None
                    return _read_git_head(git_fd)
                except OSError:
                    return None
                finally:
                    _close_fd(git_fd)
            if stat.S_ISREG(st.st_mode):
                raw_bytes = _read_file_at_bounded(dir_fd, ".git", _MAX_GIT_FILE_BYTES)
                if raw_bytes is None:
                    return None
                raw = raw_bytes.decode("utf-8", errors="replace").strip()
                if not raw.startswith("gitdir:"):
                    return None
                rel = raw[len("gitdir:"):].strip()
                if not rel or _has_forbidden_path_char(rel) or ".." in rel.split("/"):
                    return None
                git_dir_str = rel if os.path.isabs(rel) else os.path.join(parent_str, rel)
                git_fd = _open_dir_nofollow(git_dir_str)
                if git_fd is None:
                    return None
                try:
                    return _read_git_head(git_fd)
                finally:
                    _close_fd(git_fd)
            return None
        finally:
            _close_fd(dir_fd)
    return None


def _parse_paseo_metadata(raw_bytes: bytes) -> tuple[str | None, str | None] | None:
    try:
        raw_text = raw_bytes.decode("utf-8")
        data = _load_json_bounded(raw_text)
    except (UnicodeDecodeError, ValueError, TypeError, RecursionError):
        return None
    if type(data) is not dict:
        return None
    raw_provider = data.get("provider")
    raw_title = data.get("title")
    provider = sanitize(raw_provider, max_len=40) or None if type(raw_provider) is str else None
    title = sanitize(raw_title, max_len=100) or None if type(raw_title) is str else None
    return provider, title


def resolve_paseo_agent(
    env: Mapping[str, Any],
) -> tuple[str | None, str | None]:
    """Return (provider, title) from local Paseo agent metadata when available."""
    aid_raw = env.get("PASEO_AGENT_ID")
    if type(aid_raw) is not str:
        return None, None
    aid = aid_raw.strip()
    if not aid or not _PASEO_ID_RE.fullmatch(aid):
        return None, None

    if "PASEO_HOME" in env:
        paseo_home = _validate_abs_path(env["PASEO_HOME"])
        if paseo_home is None:
            return None, None
    else:
        home = _resolve_home(env)
        if home is None:
            return None, None
        paseo_home = os.path.join(home, ".paseo")

    agents_fd = _open_dir_nofollow(os.path.join(paseo_home, "agents"))
    if agents_fd is None:
        return None, None

    o_dir = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    fname = f"{aid}.json"
    try:
        agent_cwd_raw = env.get("PASEO_AGENT_CWD")
        if type(agent_cwd_raw) is str:
            agent_cwd = agent_cwd_raw.strip()
            slug = agent_cwd.lstrip("/").replace("/", "-")
            if (
                slug
                and slug not in (".", "..")
                and "/" not in slug
                and "\\" not in slug
                and not _has_forbidden_path_char(slug)
            ):
                sub_fd: int | None = None
                try:
                    sub_fd = os.open(slug, o_dir, dir_fd=agents_fd)
                    raw_bytes = _read_file_at_bounded(sub_fd, fname, _MAX_PASEO_JSON_BYTES)
                    if raw_bytes is not None:
                        parsed = _parse_paseo_metadata(raw_bytes)
                        if parsed is not None:
                            return parsed
                        return None, None
                except OSError:
                    pass
                finally:
                    _close_fd(sub_fd)

        # Bounded 1-level scan across workspace subdirectories.
        try:
            with os.scandir(agents_fd) as it:
                for count, entry in enumerate(it):
                    if count >= _MAX_PASEO_SCAN_ENTRIES:
                        break
                    name = entry.name
                    if name in ("", ".", "..") or "/" in name or _has_forbidden_path_char(name):
                        continue
                    try:
                        if entry.is_symlink() or not entry.is_dir(follow_symlinks=False):
                            continue
                    except OSError:
                        continue
                    sub_fd = None
                    try:
                        sub_fd = os.open(name, o_dir, dir_fd=agents_fd)
                        raw_bytes = _read_file_at_bounded(sub_fd, fname, _MAX_PASEO_JSON_BYTES)
                        if raw_bytes is not None:
                            parsed = _parse_paseo_metadata(raw_bytes)
                            if parsed is not None:
                                return parsed
                            return None, None
                    except OSError:
                        continue
                    finally:
                        _close_fd(sub_fd)
        except OSError:
            pass
    finally:
        _close_fd(agents_fd)
    return None, None


_KNOWN_TOOLS = (
    ("load-watch", "load-watch"),
    ("bgrun", "bgrun"),
    ("ade-merge-ready", "ade-merge-ready"),
    ("ade_window_exception", "ade-window-exception"),
    ("ade-window-exception", "ade-window-exception"),
    ("approval-gate", "approval-gate"),
    ("quiet_mac.py", "quiet-mac"),
    ("ansible-playbook", "ansible-playbook"),
    ("neofinder-spotlight-batch", "neofinder"),
    ("sudo-secretspec", "sudo-secretspec"),
    ("/bin/tired", "tired"),
)
_KNOWN_HARNESSES = (
    ("antigravity", "Antigravity"),
    ("/agy", "Antigravity"),
    ("claude", "Claude Code"),
    ("codex", "Codex"),
    ("paseo", "Paseo"),
    ("herdr", "herdr"),
    ("hermes", "Hermes"),
    ("cursor", "Cursor"),
    ("terminal.app", "Terminal"),
    ("iterm", "iTerm2"),
    ("ghostty", "Ghostty"),
    ("wezterm", "WezTerm"),
)


def _run_bounded_subprocess(
    cmd: list[str],
    *,
    timeout: float = _PS_TIMEOUT_S,
    max_bytes: int = _MAX_PS_OUTPUT_BYTES,
) -> tuple[int | None, str, str]:
    """Run subprocess with finite timeout, DEVNULL stdin, close_fds, and bounded capture."""
    if not math.isfinite(timeout) or timeout <= 0:
        return None, "", "invalid timeout"
    if type(max_bytes) is not int or max_bytes <= 0:
        return None, "", "invalid output cap"

    proc: subprocess.Popen[bytes] | None = None
    sel: selectors.BaseSelector | None = None
    out_chunks: list[bytes] = []
    err_chunks: list[bytes] = []
    out_len = 0
    err_len = 0
    overflow = False
    timed_out = False
    deadline = time.monotonic() + timeout
    minimal_env = {"LC_ALL": "C", "PATH": "/usr/bin:/bin"}
    try:
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            close_fds=True,
            env=minimal_env,
        )
        sel = selectors.DefaultSelector()
        if proc.stdout is not None:
            os.set_blocking(proc.stdout.fileno(), False)
            sel.register(proc.stdout, selectors.EVENT_READ, data="out")
        if proc.stderr is not None:
            os.set_blocking(proc.stderr.fileno(), False)
            sel.register(proc.stderr, selectors.EVENT_READ, data="err")

        while sel.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                timed_out = True
                break
            events = sel.select(timeout=remaining)
            if not events:
                timed_out = True
                break
            for key, _mask in events:
                stream = key.fileobj
                fd = key.fd
                try:
                    chunk = os.read(fd, 8192)
                except BlockingIOError:
                    continue
                except OSError:
                    return None, "", "subprocess output read failed"
                if not chunk:
                    sel.unregister(stream)
                    continue
                if key.data == "out":
                    out_len += len(chunk)
                    if out_len > max_bytes:
                        overflow = True
                        break
                    out_chunks.append(chunk)
                else:
                    err_len += len(chunk)
                    if err_len > max_bytes:
                        overflow = True
                        break
                    err_chunks.append(chunk)
            if overflow:
                break

        if timed_out or overflow:
            return None, "", "timeout" if timed_out else "output limit exceeded"

        remaining = max(0.01, deadline - time.monotonic())
        rc = proc.wait(timeout=remaining)
        stdout_text = b"".join(out_chunks).decode("utf-8", errors="replace")
        stderr_raw = b"".join(err_chunks).decode("utf-8", errors="replace")
        stderr_text = sanitize(stderr_raw, max_len=240) if stderr_raw else ""
        return rc, stdout_text, stderr_text
    except (OSError, subprocess.SubprocessError, ValueError) as exc:
        return None, "", sanitize(str(exc), max_len=240)
    finally:
        if proc is not None and proc.poll() is None:
            try:
                proc.kill()
                proc.wait(timeout=0.5)
            except (OSError, subprocess.SubprocessError):
                pass
        if sel is not None:
            try:
                sel.close()
            except OSError:
                pass
        if proc is not None:
            for stream in (proc.stdout, proc.stderr):
                if stream is not None:
                    try:
                        stream.close()
                    except OSError:
                        pass


def inspect_ancestors(start_pid: int) -> tuple[str | None, str | None]:
    """Walk up to 14 ancestor processes to find (caller_tool, harness_name)."""
    pid = _validate_pid(start_pid)
    if pid <= 1:
        return None, None
    tool_found: str | None = None
    harness_found: str | None = None
    seen: set[int] = set()
    for _ in range(14):
        if pid <= 1 or pid in seen:
            break
        seen.add(pid)
        rc, stdout_text, _stderr_text = _run_bounded_subprocess(
            ["/bin/ps", "-ww", "-o", "ppid=,args=", "-p", str(pid)],
            timeout=_PS_TIMEOUT_S,
            max_bytes=_MAX_PS_OUTPUT_BYTES,
        )
        if not (type(rc) is int and rc == 0):
            break
        line = stdout_text.strip()
        if not line:
            break
        parts = line.split(None, 1)
        if not parts or not parts[0].isascii() or not parts[0].isdigit() or len(parts[0]) > 12:
            break
        try:
            ppid = int(parts[0])
        except (OverflowError, ValueError, TypeError):
            break
        cmdline = parts[1][:_SANITIZE_MAX_INPUT] if len(parts) > 1 else ""
        low = cmdline.lower()
        if "sudo_ask_context.py" not in low and "/sudo-ask" not in low:
            if tool_found is None:
                for needle, label in _KNOWN_TOOLS:
                    if needle in low:
                        tool_found = label
                        break
            if harness_found is None:
                for needle, label in _KNOWN_HARNESSES:
                    if needle in low:
                        harness_found = label
                        break
        if tool_found and harness_found:
            break
        pid = ppid
    return tool_found, harness_found


def _strip_leading_k(argv: list[str]) -> tuple[int, list[str]]:
    i = 0
    while i < len(argv) and type(argv[i]) is str and argv[i] == "-k":
        i += 1
    return i, argv[i:]


def _render_printf_message(args: list[str]) -> str:
    """Safely render `/usr/bin/printf FMT [ARGS...]` in O(N) bounded space."""
    if not args:
        return ""
    fmt = args[0] if type(args[0]) is str else ""
    rest = [a for a in args[1:] if type(a) is str]
    if fmt in ("%s\\n", "%s\n", "%s") and len(rest) == 1:
        return rest[0]
    fmt_clean = _cap_sanitize_input(fmt, _SANITIZE_MAX_INPUT)
    fmt_clean = fmt_clean.replace("\\n", " ").replace("\\t", " ")
    chunks: list[str] = []
    total = 0
    pos = 0
    arg_idx = 0
    flen = len(fmt_clean)
    while pos < flen and total <= _SANITIZE_MAX_INPUT:
        slot = fmt_clean.find("%s", pos)
        if slot == -1 or arg_idx >= len(rest):
            tail = fmt_clean[pos:]
            chunks.append(tail)
            total += len(tail)
            break
        prefix = fmt_clean[pos:slot]
        val = rest[arg_idx]
        arg_idx += 1
        chunks.append(prefix)
        total += len(prefix)
        if total + len(val) > _SANITIZE_MAX_INPUT and "://" in val:
            break
        chunks.append(val)
        total += len(val)
        pos = slot + 2
    while arg_idx < len(rest) and total <= _SANITIZE_MAX_INPUT:
        val = rest[arg_idx]
        arg_idx += 1
        if total + 1 + len(val) > _SANITIZE_MAX_INPUT and "://" in val:
            break
        chunks.append(" ")
        chunks.append(val)
        total += 1 + len(val)
    return "".join(chunks).strip()


def _classify_approval_probe(
    prog: str, prog_args: list[str], home: str
) -> dict[str, Any]:
    """Classify a strict `/usr/bin/printf` or `/usr/bin/true` Touch ID check."""
    msg = _render_printf_message(prog_args) if prog == "/usr/bin/printf" else ""
    clean_msg = sanitize(msg, max_len=600)

    # 1. load-watch ci decide: record LOCAL (skip CI-first) for <path> because: <why>
    m = re.match(
        r"^load-watch ci decide:\s*record\s+(LOCAL|PENDING)\b.*?\bfor\s+(\S+)\s+because:\s*(.+)$",
        clean_msg,
    )
    if m:
        mode, target, why = m.group(1), m.group(2), m.group(3).strip()
        target_short = short_path(target, home)
        base = os.path.basename(target.rstrip("/")) or target_short
        if mode == "LOCAL":
            title = "Allow Local Runs (Skip CI-First)"
            explanation = (
                "Touch ID verification only — runs /usr/bin/printf and makes no root "
                "system changes. Records a LOCAL decision in load-watch so builds and "
                "tests in this directory can run locally instead of CI-first."
            )
            strip = f"Allow Local Runs — {base}"
        else:
            title = "Record Pending CI Decision"
            explanation = (
                "Touch ID verification only — runs /usr/bin/printf and makes no root "
                "system changes. Records a PENDING decision in load-watch for this directory."
            )
            strip = f"Pending CI Decision — {base}"
        return {
            "category": "approval_check",
            "badge": sanitize(f"APPROVAL CHECK · {mode} RUNS", max_len=60),
            "accent": "blue",
            "title": sanitize(title, max_len=90),
            "explanation": sanitize(explanation, max_len=360),
            "warning": "",
            "details": [
                {
                    "label": "Target",
                    "value": sanitize(target_short, max_len=400),
                    "tooltip": sanitize(target, max_len=1024),
                },
                {"label": "Reason", "value": sanitize(why, max_len=400)},
            ],
            "strip_summary": sanitize(strip, max_len=90),
        }

    # 2. bg approve-local (one run, 3600 s) in <dir>: <cmd>
    m = re.match(
        r"^bg approve-local\s*\(([^)]+)\)\s+in\s+(\S+?):\s*(.+)$",
        clean_msg,
    )
    if m:
        scope, target, run_cmd = m.group(1), m.group(2), m.group(3)
        dur_m = re.search(r"(\d+)\s*s\b", scope)
        scope_nice = scope
        if dur_m:
            try:
                scope_nice = f"one run ({human_seconds(int(dur_m.group(1)))})"
            except (OverflowError, ValueError, TypeError):
                scope_nice = scope
        target_short = short_path(target, home)
        base = os.path.basename(target.rstrip("/")) or target_short
        return {
            "category": "approval_check",
            "badge": "APPROVAL CHECK · LOCAL BUILD",
            "accent": "blue",
            "title": "Approve Local Build Command",
            "explanation": (
                "Touch ID verification only — runs /usr/bin/printf and makes no root "
                "system changes. Authorizes bgrun to run the command below locally once."
            ),
            "warning": "",
            "details": [
                {
                    "label": "Target",
                    "value": sanitize(target_short, max_len=400),
                    "tooltip": sanitize(target, max_len=1024),
                },
                {"label": "Local cmd", "value": sanitize(run_cmd, max_len=400)},
                {"label": "Scope", "value": sanitize(scope_nice, max_len=120)},
            ],
            "strip_summary": sanitize(f"Approve Local Build — {base}", max_len=90),
        }

    # 3. bgrun TICKET ...
    if "bgrun TICKET" in clean_msg:
        return {
            "category": "approval_check",
            "badge": "APPROVAL CHECK · LOCAL TICKET",
            "accent": "blue",
            "title": "Approve Local Build Ticket",
            "explanation": (
                "Touch ID verification only — runs /usr/bin/printf and makes no root "
                "system changes. Grants a time-limited bgrun ticket for local runs."
            ),
            "warning": "",
            "details": [{"label": "Ticket", "value": clean_msg}],
            "strip_summary": "Approve Local Build Ticket",
        }

    # 4. APPROVE (ade-merge-ready ...) in <repo>: PR <N> head <sha>
    m = re.match(
        r"^APPROVE\s*\(([^)]+)\)\s+in\s+(\S+?):\s*(.+)$",
        clean_msg,
    )
    if m:
        action, repo, target_desc = m.group(1), m.group(2), m.group(3)
        pr_m = re.search(r"PR\s+#?(\d+)", target_desc)
        pr_label = f"PR #{pr_m.group(1)}" if pr_m else target_desc[:40]
        return {
            "category": "approval_check",
            "badge": "APPROVAL CHECK · PR MERGE",
            "accent": "purple",
            "title": sanitize(f"Approve Merge-Ready ({pr_label})", max_len=90),
            "explanation": (
                "Touch ID verification only — runs /usr/bin/printf and makes no root "
                "system changes. Authorizes posting a merge-ready approval for this PR."
            ),
            "warning": "",
            "details": [
                {"label": "Repository", "value": sanitize(repo, max_len=200)},
                {"label": "Action", "value": sanitize(action, max_len=200)},
                {"label": "Target", "value": sanitize(target_desc, max_len=400)},
            ],
            "strip_summary": sanitize(f"Merge-Ready — {repo} {pr_label}", max_len=90),
        }

    # 5. ADE context-window exception <id>: ...
    m = re.match(r"^ADE context-window exception\s+(\S+?):\s*(.+)$", clean_msg)
    if m:
        exc_id, body = m.group(1), m.group(2)
        return {
            "category": "approval_check",
            "badge": "APPROVAL CHECK · CONTEXT WINDOW",
            "accent": "purple",
            "title": sanitize(f"Approve Context-Window Exception ({exc_id})", max_len=90),
            "explanation": (
                "Touch ID verification only — runs /usr/bin/printf and makes no root "
                "system changes. Authorizes one successor agent to use a larger context window."
            ),
            "warning": "",
            "details": [{"label": "Exception", "value": sanitize(body, max_len=400)}],
            "strip_summary": sanitize(f"Context Exception {exc_id}", max_len=90),
        }

    # 6. Generic /usr/bin/printf or /usr/bin/true Touch ID check
    details: list[dict[str, str]] = []
    if clean_msg:
        details.append({"label": "Request", "value": clean_msg})
    return {
        "category": "approval_check",
        "badge": "APPROVAL CHECK",
        "accent": "blue",
        "title": "Confirm Action with Touch ID",
        "explanation": sanitize(
            f"Touch ID verification only — runs {prog} and makes no root system changes.",
            max_len=360,
        ),
        "warning": "",
        "details": details,
        "strip_summary": sanitize(clean_msg or f"Touch ID check ({os.path.basename(prog)})", max_len=90),
    }


def _describe_root_command(
    eff_argv: list[str], home: str, window_deny_reason: str
) -> dict[str, Any]:
    """Generate a plain-English summary and severity for a real root command."""
    if not eff_argv:
        return {
            "category": "root_command",
            "badge": "RUN AS ROOT",
            "accent": "amber",
            "title": "Run Command as Root",
            "explanation": "Executes the command below with root (administrator) privileges after Touch ID.",
            "warning": "",
            "details": [],
            "strip_summary": "Run command as root",
        }

    prog_raw = eff_argv[0]
    prog_base = os.path.basename(prog_raw)
    args = eff_argv[1:]

    # Determine sensitivity
    sensitive = prog_base in _SENSITIVE_PROGS
    if prog_base in _SHELL_INTERPRETERS and any(a == "-c" for a in args):
        sensitive = True
    if any(
        a.startswith(pref)
        for a in eff_argv
        for pref in _SENSITIVE_PATH_PREFIXES
    ):
        sensitive = True
    if window_deny_reason and any(
        w in window_deny_reason.lower()
        for w in ("denylist", "protected", "persistence", "setuid", "writable")
    ):
        sensitive = True

    # Build readable title + explanation
    title = f"Run {prog_base} as Root"
    explanation = (
        "Executes the command below with root (administrator) privileges after Touch ID."
    )
    details: list[dict[str, str]] = []

    if prog_base == "install" and len(args) >= 2:
        dst = short_path(args[-1], home)
        src = os.path.basename(args[-2])
        title = f"Install {src} as Root"
        explanation = f"Installs {src} to {dst} with root permissions after Touch ID."
        details.append({
            "label": "Destination",
            "value": sanitize(dst, max_len=400),
            "tooltip": sanitize(args[-1], max_len=1024),
        })
    elif prog_base == "launchctl" and args:
        verb = args[0]
        target = " ".join(args[1:3])
        title = f"Manage System Service (launchctl {verb})"
        explanation = (
            f"Runs launchctl {verb} as root to manage a macOS LaunchDaemon/service."
        )
        if target:
            details.append({"label": "Service", "value": sanitize(target, max_len=140)})
    elif prog_base in ("rm", "srm"):
        targets = [short_path(a, home) for a in args if not a.startswith("-")]
        title = "Delete Files as Root"
        explanation = (
            "Permanently deletes the target path(s) as root after Touch ID. "
            "Verify the exact command below carefully before allowing."
        )
        if targets:
            details.append({"label": "Paths", "value": sanitize(", ".join(targets[:4]), max_len=160)})
    elif prog_base in ("cp", "mv") and len(args) >= 2:
        verb_w = "Copy" if prog_base == "cp" else "Move"
        dst = short_path(args[-1], home)
        title = f"{verb_w} Files as Root"
        explanation = f"{verb_w}s files to {dst} with root privileges after Touch ID."
        details.append({
            "label": "Destination",
            "value": sanitize(dst, max_len=400),
            "tooltip": sanitize(args[-1], max_len=1024),
        })
    elif prog_base in ("chown", "chmod", "chgrp"):
        title = f"Change File Ownership/Permissions ({prog_base})"
        explanation = f"Modifies ownership or permissions with {prog_base} as root after Touch ID."
    elif prog_base == "route":
        title = "Modify Network Routing Table"
        explanation = "Modifies the macOS kernel routing table as root after Touch ID."
    elif prog_base == "pmset":
        title = "Change macOS Power Settings (pmset)"
        explanation = "Updates system power management settings via pmset as root after Touch ID."
    elif prog_base == "sudo-secretspec":
        sub = args[0] if args else ""
        title = f"Run sudo-secretspec {sub}".strip()
        explanation = "Runs the privileged sudo-secretspec management command as root after Touch ID."
    elif prog_base == "sqlite3" and args:
        db = short_path(args[0], home)
        title = "Access SQLite Database as Root"
        explanation = f"Opens {db} with root privileges via sqlite3 after Touch ID."
        details.append({
            "label": "Database",
            "value": sanitize(db, max_len=400),
            "tooltip": sanitize(args[0], max_len=1024),
        })
    elif prog_base == "su":
        title = "Switch User (su) as Root"
        explanation = "Runs a command as another system user via su after Touch ID."
    elif prog_base in _SHELL_INTERPRETERS:
        if any(a == "-c" for a in args):
            title = f"Run Inline Shell Script ({prog_base} -c)"
            explanation = (
                f"Executes an inline {prog_base} script as root after Touch ID. "
                "Inspect the exact script below before allowing."
            )
        elif args:
            script = short_path(args[0], home)
            title = f"Run Shell Script ({os.path.basename(args[0])})"
            explanation = f"Executes {script} as root after Touch ID."
            details.append({
                "label": "Script",
                "value": sanitize(script, max_len=400),
                "tooltip": sanitize(args[0], max_len=1024),
            })
    elif prog_base in _CODE_INTERPRETERS or prog_base.startswith("python3."):
        if any(a == "-c" for a in args):
            title = f"Run Inline Code ({prog_base} -c)"
            explanation = (
                f"Executes inline {prog_base} code as root after Touch ID. "
                "Inspect the exact command below before allowing."
            )
        else:
            scripts = [a for a in args if not a.startswith("-")]
            if scripts:
                script = short_path(scripts[0], home)
                title = f"Run {os.path.basename(scripts[0])} as Root"
                explanation = f"Executes {script} under {prog_base} as root after Touch ID."
                details.append({
                    "label": "Script",
                    "value": sanitize(script, max_len=400),
                    "tooltip": sanitize(scripts[0], max_len=1024),
                })
    elif prog_base in _READONLY_PROGS:
        title = f"Inspect Protected Files ({prog_base})"
        explanation = (
            f"Runs {prog_base} as root to read/inspect root-protected files after Touch ID."
        )

    return {
        "category": "critical" if sensitive else "root_command",
        "badge": "SENSITIVE · RUN AS ROOT" if sensitive else "RUN AS ROOT",
        "accent": "red" if sensitive else "amber",
        "title": sanitize(title, max_len=90),
        "explanation": sanitize(explanation, max_len=360),
        "warning": "",
        "details": details,
        "strip_summary": sanitize(title, max_len=90),
    }


def build_payload(
    *,
    argv: list[str],
    cwd: str,
    note: str = "",
    reason: str = "",
    grant_mode: bool = False,
    grant_duration: str = "",
    grant_expires_epoch: int | None = None,
    no_window: bool = False,
    window_open: bool = False,
    window_expires_epoch: int | None = None,
    window_deny_reason: str = "",
    timeout_s: int = 600,
    queue_dir: str = "",
    jev_result_file: str = "",
    parent_pid: int | None = None,
    env: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Build the complete JSON payload for SudoAskDialog.app."""
    use_env: Mapping[str, Any] = os.environ if env is None else env
    home = _resolve_home(use_env)
    home_str = home or ""
    safe_argv = [a for a in argv if type(a) is str] if type(argv) in (list, tuple) else []
    safe_cwd = cwd if type(cwd) is str else ""
    safe_note = note if type(note) is str else ""
    safe_reason = reason if type(reason) is str else ""
    safe_grant_dur = sanitize(grant_duration, max_len=16) if type(grant_duration) is str else ""
    safe_grant_dur = safe_grant_dur or "8h"
    safe_deny_reason = window_deny_reason if type(window_deny_reason) is str else ""
    safe_grant_epoch = _validate_epoch(grant_expires_epoch)
    safe_window_epoch = _validate_epoch(window_expires_epoch)
    safe_timeout_s = _validate_timeout_s(timeout_s)
    safe_parent_pid = _validate_pid(parent_pid)
    safe_queue_dir = (
        queue_dir
        if type(queue_dir) is str and not _has_forbidden_path_char(queue_dir)
        else ""
    )
    safe_jev_file = (
        jev_result_file
        if type(jev_result_file) is str and jev_result_file and not _has_forbidden_path_char(jev_result_file)
        else ""
    )

    cmd_str = format_command(safe_argv)
    _, eff_argv = _strip_leading_k(safe_argv)

    # 1. Classify the request
    if grant_mode:
        until_str = (
            format_ny_time(safe_grant_epoch)
            if safe_grant_epoch is not None
            else f"+{safe_grant_dur}"
        )
        info: dict[str, Any] = {
            "category": "approval_window",
            "badge": "APPROVAL WINDOW",
            "accent": "amber",
            "title": sanitize(f"Open Root Approval Window ({safe_grant_dur})", max_len=90),
            "explanation": sanitize(
                f"Opens a timed approval window until {until_str}. While open, agents' "
                "non-denylisted sudo-ask commands run as root with no dialog and no "
                "Touch ID. Sensitive/denylisted commands still prompt. Touch ID follows.",
                max_len=360,
            ),
            "warning": sanitize(safe_note, max_len=360) if safe_note else sanitize(
                f"OPENS AN APPROVAL WINDOW for {safe_grant_dur}: every agent's "
                "sudo-ask then runs as root with NO dialog and NO Touch ID, except "
                "denylisted commands. Touch ID follows.",
                max_len=360,
            ),
            "details": [
                {"label": "Duration", "value": sanitize(safe_grant_dur, max_len=24)},
                {"label": "Expires", "value": sanitize(until_str, max_len=64)},
            ],
            "strip_summary": sanitize(f"Open Approval Window ({safe_grant_dur})", max_len=90),
        }
    elif safe_note and "APPROVAL-WINDOW HELPER" in safe_note:
        info = {
            "category": "critical",
            "badge": "CRITICAL · WINDOW HELPER",
            "accent": "red",
            "title": "Run Approval-Window Helper Directly",
            "explanation": (
                "This invokes the root approval-window helper directly instead of "
                "through sudo-ask --grant. Verify the exact command carefully."
            ),
            "warning": sanitize(safe_note, max_len=360),
            "details": [],
            "strip_summary": "Run Approval-Window Helper Directly",
        }
    elif (
        eff_argv
        and type(eff_argv[0]) is str
        and eff_argv[0] in ("/usr/bin/printf", "/usr/bin/true")
    ):
        info = _classify_approval_probe(eff_argv[0], eff_argv[1:], home_str)
        if safe_note:
            info["warning"] = sanitize(safe_note, max_len=360)
    else:
        info = _describe_root_command(eff_argv, home_str, safe_deny_reason)
        if safe_note:
            info["warning"] = sanitize(safe_note, max_len=360)

    # 2. Explicit caller --reason
    details: list[dict[str, str]] = list(info["details"])
    if safe_reason:
        details.insert(0, {"label": "Caller note", "value": sanitize(safe_reason, max_len=240)})

    # 3. Caller / Agent / Process context
    paseo_provider, paseo_title = resolve_paseo_agent(use_env)
    tool_name, harness_name = (
        inspect_ancestors(safe_parent_pid) if safe_parent_pid > 1 else (None, None)
    )
    who_parts: list[str] = []
    if tool_name:
        who_parts.append(tool_name)
    if paseo_provider and paseo_title:
        who_parts.append(f'{paseo_provider} · "{paseo_title}"')
    elif paseo_title:
        who_parts.append(f'"{paseo_title}"')
    elif paseo_provider:
        who_parts.append(paseo_provider)
    elif harness_name:
        who_parts.append(harness_name)
    if who_parts:
        details.append({"label": "Requested by", "value": sanitize(" · ".join(who_parts), max_len=180)})

    # 4. Working directory + git branch
    cwd_short = short_path(safe_cwd, home_str)
    branch = git_branch_for_dir(safe_cwd)
    dir_val = f"{cwd_short} ({branch})" if branch else cwd_short
    details.append({
        "label": "Directory",
        "value": sanitize(dir_val, max_len=180),
        "tooltip": sanitize(safe_cwd, max_len=1024),
    })

    # 5. Why is this prompting right now?
    if grant_mode:
        why_prompt = "Opening an approval window always requires confirmation + Touch ID"
    elif no_window:
        why_prompt = "Always prompts (--no-window) · Touch ID follows"
    elif window_open:
        until_txt = (
            f"until {format_ny_time(safe_window_epoch)}"
            if safe_window_epoch is not None
            else "open"
        )
        deny_clean = sanitize(safe_deny_reason, max_len=140)
        if deny_clean:
            why_prompt = f"Window {until_txt}, prompted: {deny_clean} · Touch ID follows"
        else:
            why_prompt = f"Window {until_txt}, command not covered · Touch ID follows"
    else:
        why_prompt = "No approval window open · Touch ID follows"
    details.append({"label": "Why prompting", "value": sanitize(why_prompt, max_len=200)})

    # Cap verbatim display at 16 KiB to avoid pathological memory use, never 700 chars!
    cmd_truncated = False
    if len(cmd_str) > 16384:
        cmd_str = cmd_str[:16384] + f" ... [truncated, {len(cmd_str)} chars]"
        cmd_truncated = True

    return {
        "category": info["category"],
        "badge": info["badge"],
        "accent": info["accent"],
        "title": info["title"],
        "explanation": info["explanation"],
        "warning": info["warning"],
        "details": details,
        "command": cmd_str,
        "command_truncated": cmd_truncated,
        "strip_summary": info["strip_summary"],
        "timeout_s": safe_timeout_s,
        "queue_dir": safe_queue_dir,
        "jev_result_file": safe_jev_file or None,
    }


def _parse_cli_int(raw: str) -> int:
    if type(raw) is not str or not _ASCII_INT_RE.fullmatch(raw):
        raise argparse.ArgumentTypeError("expected integer")
    try:
        return int(raw)
    except (OverflowError, ValueError, TypeError) as exc:
        raise argparse.ArgumentTypeError("invalid integer") from exc


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="sudo_ask_context.py")
    ap.add_argument("--cwd", default=os.getcwd())
    ap.add_argument("--note", default="")
    ap.add_argument("--reason", default="")
    ap.add_argument("--grant-mode", action="store_true")
    ap.add_argument("--grant-duration", default="")
    ap.add_argument("--grant-expires-epoch", type=_parse_cli_int, default=0)
    ap.add_argument("--no-window", action="store_true")
    ap.add_argument("--window-open", action="store_true")
    ap.add_argument("--window-expires-epoch", type=_parse_cli_int, default=0)
    ap.add_argument("--window-deny-reason", default="")
    ap.add_argument("--timeout", type=_parse_cli_int, default=600)
    ap.add_argument("--queue-dir", default="")
    ap.add_argument("--jev-result-file", default="")
    ap.add_argument("--parent-pid", type=_parse_cli_int, default=0)
    ap.add_argument("cmd", nargs=argparse.REMAINDER)
    a = ap.parse_args(argv)
    cmd = a.cmd[1:] if a.cmd and a.cmd[0] == "--" else a.cmd
    payload = build_payload(
        argv=cmd,
        cwd=a.cwd,
        note=a.note,
        reason=a.reason,
        grant_mode=a.grant_mode,
        grant_duration=a.grant_duration,
        grant_expires_epoch=a.grant_expires_epoch or None,
        no_window=a.no_window,
        window_open=a.window_open,
        window_expires_epoch=a.window_expires_epoch or None,
        window_deny_reason=a.window_deny_reason,
        timeout_s=a.timeout,
        queue_dir=a.queue_dir,
        jev_result_file=a.jev_result_file,
        parent_pid=a.parent_pid or os.getppid(),
    )
    sys.stdout.write(json.dumps(payload, ensure_ascii=False, allow_nan=False) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
