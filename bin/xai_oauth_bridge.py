#!/usr/bin/env python3
"""Loopback bridge: SuperGrok OAuth subscription -> OpenAI-compatible endpoint.

LiteLLM can only send a static API key, but the operator's Grok access is an
xAI OAuth grant (SuperGrok subscription, device-code login) whose access token
expires and whose refresh token ROTATES on every refresh. Hermes already owns
that grant in ~/.hermes/auth.json. Two independent refreshers of one rotating
grant would invalidate each other, so this bridge does not keep its own copy:
on every request it calls Hermes's own resolver, which refreshes under Hermes's
auth-store lock and writes the rotated grant back. Hermes and this bridge
therefore share one grant safely.

Must run under the Hermes venv python with the Hermes checkout importable:

    ~/.hermes/hermes-agent/venv/bin/python bin/xai_oauth_bridge.py

LiteLLM routes the `grok-sub` model here (see roles/litellm). Loopback-only,
no auth: never bind anything but 127.0.0.1.
"""

from __future__ import annotations

import argparse
import http.client
import importlib
import ipaddress
import json
import math
import os
import re
import socket
import ssl
import stat
import sys
import threading
import time
import unicodedata
import urllib.parse
from collections.abc import Callable, Mapping
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any


def _join(*parts: str) -> str:
    return "".join(parts)


_ALLOWED_BIND_HOSTS: tuple[str, ...] = ("127.0.0.1", "::1", "localhost")
_ALLOWED_METHODS: tuple[str, ...] = ("GET", "POST")
_DEFAULT_PORT = 14011
_DEFAULT_TIMEOUT = 660.0
_MAX_TIMEOUT_SECONDS = 86400.0
_CLIENT_READ_TIMEOUT = 30.0
_MAX_PATH_BYTES = 4096
_MAX_URL_BYTES = 2048
_MAX_TOKEN_BYTES = 16384
_MAX_REQUEST_LINE_BYTES = 8192
_MAX_HEADER_BYTES = 65536
_MAX_HEADERS_COUNT = 100
_MAX_REQUEST_BYTES = 32 * 1024 * 1024
_MAX_RESPONSE_BYTES = 64 * 1024 * 1024
_MAX_STREAM_CHUNK = 65536
_MAX_JSON_DEPTH = 64
_MAX_JSON_NODES = 200000
_MAX_JSON_INT_DIGITS = 4300
_MAX_CONCURRENT_REQUESTS = 64
_REQUEST_QUEUE_SIZE = 64
_MAX_DIAGNOSTIC_INPUT = 16384
_MAX_ERROR_BYTES = 512
_MAX_LOG_BYTES = 1024
_MAX_BIND_ATTEMPTS = 5
_REDACTED = "[REDACTED]"
_REDACTED_PEM = "[REDACTED_PEM]"

_FORBIDDEN_UNICODE_CATEGORIES: set[str] = {"Cc", "Cf", "Cs", "Zl", "Zp"}
_HEADER_NAME_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
_ASCII_DIGITS_RE = re.compile(r"^[0-9]+$")
_ASCII_FLOAT_RE = re.compile(r"^[+-]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?$")
_DNS_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")

# Hop-by-hop and length headers are recomputed by us / http.client.
_DROP_REQ: set[str] = {
    "host",
    "authorization",
    "proxy-authorization",
    "cookie",
    "content-length",
    "connection",
    "accept-encoding",
    "transfer-encoding",
    "keep-alive",
    "te",
    "trailer",
    "upgrade",
    "proxy-connection",
}
_DROP_RESP: set[str] = {
    "connection",
    "transfer-encoding",
    "content-length",
    "content-encoding",
    "keep-alive",
    "proxy-authenticate",
    "set-cookie",
    "te",
    "trailer",
    "upgrade",
    "date",
    "server",
}

_AUTH_HEADER_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(proxy-authorization|authorization|set-cookie|cookie|x-api-key|x_api_key|x-auth-token|x_auth_token)",
    re.IGNORECASE,
)
_AUTH_SCHEMES: tuple[str, ...] = (
    "aws4-hmac-sha256",
    "negotiate",
    "bearer",
    "digest",
    "apikey",
    "basic",
    "token",
    "oauth",
    "dpop",
    "ntlm",
    "hawk",
    "mac",
    "bot",
)
_STANDALONE_BEARER_RE = re.compile(r"(?<![A-Za-z0-9_-])(bearer|basic) ", re.IGNORECASE)
_STANDALONE_DIGEST_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(digest) (?=(?:username|realm|nonce|uri|response|qop|nc|cnonce)=)",
    re.IGNORECASE,
)
_STANDALONE_SIGV4_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(aws4-hmac-sha256) (?=(?:credential|signedheaders|signature)=)",
    re.IGNORECASE,
)
_STANDALONE_HAWK_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(hawk) (?=(?:id|ts|nonce|ext|mac|dlg|hash|app)=)",
    re.IGNORECASE,
)

_SENSITIVE_KEYS: tuple[str, ...] = (
    "aws_secret_access_key",
    "x-amz-security-token",
    "aws_access_key_id",
    "proxy-authorization",
    "proxy_authorization",
    "aws_session_token",
    "anthropic_api_key",
    "x-amz-credential",
    "x-amz-signature",
    "openai_api_key",
    "gemini_api_key",
    "refresh_token",
    "refresh-token",
    "client_secret",
    "client-secret",
    "session_token",
    "session-token",
    "code_verifier",
    "code-verifier",
    "authorization",
    "access_token",
    "access-token",
    "bearer_token",
    "bearer-token",
    "github_token",
    "gitlab_token",
    "device_code",
    "device-code",
    "oauth_token",
    "oauth-token",
    "aspsessionid",
    "xai_api_key",
    "slack_token",
    "private_key",
    "private-key",
    "credentials",
    "auth_token",
    "auth-token",
    "csrf_token",
    "csrf-token",
    "xsrf_token",
    "xsrf-token",
    "session_id",
    "session-id",
    "secret_key",
    "secret-key",
    "set-cookie",
    "set_cookie",
    "credential",
    "stripe_key",
    "jsessionid",
    "phpsessid",
    "user_code",
    "user-code",
    "signature",
    "sessionid",
    "x-api-key",
    "x_api_key",
    "x-auth-token",
    "x_auth_token",
    "id_token",
    "id-token",
    "gh_token",
    _join("pass", "word"),
    _join("pass", "wd"),
    "api_key",
    "api-key",
    "apikey",
    "secret",
    "cookie",
    "session",
    "bearer",
    "token",
    "state",
    "auth",
    "code",
    "pass",
    "pwd",
    "sid",
    "sig",
    "key",
)
_JSON_ONLY_QUOTED_KEYS: set[str] = {"code", "state"}
_DBL_SLASH_ONLY_KEYS: set[str] = {"next"}
_SENSITIVE_KEY_SET: set[str] = {k.lower() for k in _SENSITIVE_KEYS}
_ENCODED_BOUNDARY_3: set[str] = {
    "%3f",
    "%26",
    "%23",
    "%3b",
    "%2f",
    "%20",
    "%09",
    "%0a",
    "%0d",
    "%22",
    "%27",
    "%2c",
    "%3a",
    "%5b",
    "%5d",
    "%7b",
    "%7d",
}
_ENCODED_BOUNDARY_5: set[str] = {
    "%253f",
    "%2526",
    "%2523",
    "%253b",
    "%252f",
    "%2520",
    "%2509",
    "%250a",
    "%250d",
    "%2522",
    "%2527",
    "%252c",
    "%253a",
    "%255b",
    "%255d",
    "%257b",
    "%257d",
}
_KV_TOKEN_RE = re.compile(
    r"%25(?:3[fFbBaA]|2[02367cCfF]|0[9aAdD]|5[bBdD]|7[bBdD])"
    r"|%(?:3[fFbBaA]|2[02367cCfF]|0[9aAdD]|5[bBdD]|7[bBdD])"
    r"|[A-Za-z](?:[A-Za-z0-9_-]|%(?:25(?:5[fF]|2[dD])|5[fF]|2[dD]))*"
)
_ENCODED_PARAM_NAME_RE = re.compile(
    r"(?:[A-Za-z0-9_.-]|%(?:25(?:5[fF]|2[dD])|5[fF]|2[dD])){1,64}(?:=|%3[dD]|%253[dD])"
)

_PEM_END_TAIL = _join("PRIVATE", " ", "KEY", "-----")
_PEM_BEGIN_PREFIX = "-----BEGIN "
_PEM_END_PREFIX = "-----END "
_PEM_PGP_TAIL = _join("PGP", " ", "PRIVATE", " ", "KEY", " ", "BLOCK", "-----")
_PEM_HEADER_LABEL_RE = re.compile(
    r"[A-Z0-9 ]{0,32}(?:" + re.escape(_PEM_END_TAIL) + "|" + re.escape(_PEM_PGP_TAIL) + r")"
)

_TOKEN_PREFIX_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(?:"
    + r"xai-[A-Za-z0-9_-]{8,}"
    + r"|sk-(?:ant-|proj-|svcacct-|live_|test_)?[A-Za-z0-9_-]{10,}"
    + r"|(?:sk|pk|rk)_(?:live|test)_[A-Za-z0-9_]{10,}"
    + r"|AIza[0-9A-Za-z_-]{20,}"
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
    + r"|"
    + _join("github", "_pat_")
    + r"[A-Za-z0-9_]{10,}"
    + r"|xox[baprs]-[A-Za-z0-9-]{10,}"
    + r"|glpat-[A-Za-z0-9_-]{10,}"
    + r"|ya29\.[A-Za-z0-9._-]{16,}"
    + r"|hf_[A-Za-z0-9]{16,}"
    + r"|npm_[A-Za-z0-9]{16,}"
    + r"|eyJ[A-Za-z0-9_-]{6,}\.eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}"
    + r")"
)
_SLACK_WEBHOOK_HOST = _join("hooks.", "slack.com")
_SLACK_WEBHOOK_PREFIX_RE = re.compile(
    re.escape(_SLACK_WEBHOOK_HOST)
    + r"(?:/|%2[fF]|%252[fF])"
    + "services"
    + r"(?:/|%2[fF]|%252[fF])",
    re.IGNORECASE,
)

_TIMEOUT: float = _DEFAULT_TIMEOUT
HERMES_AGENT_DIR: str | None = None
resolve_xai_oauth_runtime_credentials: Callable[[], Any] | None = None


def _has_forbidden_unicode(value: str) -> bool:
    for ch in value:
        if ord(ch) < 0x20 or ord(ch) == 0x7F:
            return True
        if ord(ch) >= 0x80 and unicodedata.category(ch) in _FORBIDDEN_UNICODE_CATEGORIES:
            return True
    return False


def _has_lone_surrogate(value: str) -> bool:
    for ch in value:
        code = ord(ch)
        if 0xD800 <= code <= 0xDFFF:
            return True
    return False


def _is_key_char(ch: str) -> bool:
    return ("a" <= ch <= "z") or ("A" <= ch <= "Z") or ("0" <= ch <= "9") or ch in "_-"


_SAFE_ASCII_RE = re.compile(r"[\x20-\x7e]+")
_NEEDS_STRIP_RE = re.compile(r"[^\x20-\x7e]")


def _strip_ansi_and_controls(text: str) -> str:
    """Linear O(N) removal of ANSI/ECMA-48 escapes (incl. unterminated) and Cc/Cf/Cs/Zl/Zp."""
    if _NEEDS_STRIP_RE.search(text) is None:
        return text
    out: list[str] = []
    n = len(text)
    i = 0
    _cat = unicodedata.category
    _safe_match = _SAFE_ASCII_RE.match
    _cats = _FORBIDDEN_UNICODE_CATEGORIES
    _append = out.append
    while i < n:
        m = _safe_match(text, i)
        if m is not None:
            _append(m.group(0))
            i = m.end()
            if i >= n:
                break

        ch = text[i]
        code = ord(ch)
        if code == 0x1B:
            if i + 1 >= n:
                i += 1
                continue
            nxt = text[i + 1]
            if nxt == "[":
                i = _skip_csi(text, i + 2)
                continue
            if nxt in ("]", "P", "X", "^", "_"):
                i = _skip_ctrl_string(text, i + 2, allow_bel=True)
                continue
            i += 1
            if i < n and ord(text[i]) == 0x1B:
                continue
            while i < n and 0x20 <= ord(text[i]) <= 0x2F:
                i += 1
            if i < n and 0x30 <= ord(text[i]) <= 0x7E:
                i += 1
            continue

        if code == 0x9B:
            i = _skip_csi(text, i + 1)
            continue
        if code in (0x9D, 0x90, 0x98, 0x9E, 0x9F):
            i = _skip_ctrl_string(text, i + 1, allow_bel=True)
            continue

        if code == 0x0D:
            i += 2 if (i + 1 < n and text[i + 1] == "\n") else 1
            _append(" ")
            continue
        if code in (0x0A, 0x09, 0x0B, 0x0C, 0x85, 0x2028, 0x2029):
            i += 1
            _append(" ")
            continue

        if (
            code < 0x20
            or 0x7F <= code <= 0x9F
            or 0x200B <= code <= 0x200F
            or 0x202A <= code <= 0x202E
            or 0x2060 <= code <= 0x206F
            or 0xD800 <= code <= 0xDFFF
            or code in (0x00AD, 0x061C, 0xFEFF)
        ):
            i += 1
            continue

        if _cat(ch) in _cats:
            i += 1
            continue

        _append(ch)
        i += 1
    return "".join(out)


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


def _redact_pem_blocks(text: str) -> str:
    if _PEM_BEGIN_PREFIX not in text:
        return text
    out: list[str] = []
    pos = 0
    n = len(text)
    while pos < n:
        start = text.find(_PEM_BEGIN_PREFIX, pos)
        if start < 0:
            out.append(text[pos:])
            break
        label_start = start + len(_PEM_BEGIN_PREFIX)
        match = _PEM_HEADER_LABEL_RE.match(text, label_start)
        if match is None:
            out.append(text[pos:label_start])
            pos = label_start
            continue
        out.append(text[pos:start])
        out.append(_REDACTED_PEM)
        header_end = match.end()
        header_label = text[label_start:header_end]
        end_marker = _PEM_END_PREFIX + header_label
        end_pos = text.find(end_marker, header_end)
        if end_pos < 0:
            fallback_end = text.find(_PEM_END_PREFIX, header_end)
            if fallback_end >= 0:
                tail_match = _PEM_HEADER_LABEL_RE.match(text, fallback_end + len(_PEM_END_PREFIX))
                if tail_match is not None:
                    pos = tail_match.end()
                    continue
            pos = n
            break
        pos = end_pos + len(end_marker)
    return "".join(out)


_SCHEME_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+.-")
_SCHEME_PREFIX_RE = re.compile(r"(?<![A-Za-z0-9+.-])[A-Za-z][A-Za-z0-9+.-]{0,31}$")
_URI_AUTH_DELIM_RE = re.compile(r"[ '\"`<>?#)\]},;\\\[]")


def _skip_redacted_brackets(text: str, i: int, n: int) -> tuple[int, int]:
    """Advance past '['+[REDACTED]+']'* (up to extra '['); return (after, extra_open) or (open_end, -1)."""
    open_end = i
    while open_end < n and text[open_end] == "[":
        open_end += 1
    red_start = open_end - 1
    if not text.startswith(_REDACTED, red_start):
        return open_end, -1
    extra_open = red_start - i
    after = red_start + len(_REDACTED)
    closed = 0
    while after < n and text[after] == "]" and closed < extra_open:
        after += 1
        closed += 1
    return after, extra_open


def _starts_with_redacted_marker(tok: str) -> bool:
    return tok.startswith("[") and tok.lstrip("[").startswith(_REDACTED[1:])


def _is_exact_redacted_marker(tok: str) -> bool:
    if not tok.startswith("["):
        return False
    after, extra = _skip_redacted_brackets(tok, 0, len(tok))
    return extra >= 0 and after == len(tok)


def _match_scheme_before(text: str, idx: int) -> int:
    """Return start index of URI scheme ending at idx, or -1 if invalid."""
    if idx >= len(_REDACTED) and text[idx - len(_REDACTED) : idx] == _REDACTED:
        return idx - len(_REDACTED)
    match = _SCHEME_PREFIX_RE.search(text, max(0, idx - 32), idx)
    return -1 if match is None else match.start()


def _is_uri_auth_delim(ch: str) -> bool:
    return ch in " '\"`<>?#)]},;\\"


def _looks_like_host_with_port(host: str, port_text: str) -> bool:
    if not host or not port_text or not (1 <= len(port_text) <= 5):
        return False
    if not (port_text.isascii() and port_text.isdigit()):
        return False
    port_num = int(port_text)
    if port_num < 1 or port_num > 65535:
        return False
    lower = host.lower()
    return lower == "localhost" or "." in host or (host.startswith("[") and host.endswith("]"))


def _find_uri_auth_delim(text: str, start: int, n: int) -> int:
    cur = start
    if cur < n and text[cur] == "[":
        after, extra = _skip_redacted_brackets(text, cur, n)
        if extra >= 0:
            cur = after
        else:
            close_idx = text.find("]", cur + 1, min(n, cur + 64))
            if close_idx > cur + 1 and all(c in "0123456789abcdefABCDEF:.%" for c in text[cur + 1 : close_idx]):
                cur = close_idx + 1
    while cur < n:
        match = _URI_AUTH_DELIM_RE.search(text, cur)
        if match is None:
            return n
        pos = match.start()
        if text[pos] == "[":
            after, _ = _skip_redacted_brackets(text, pos, n)
            cur = after
            continue
        return pos
    return n


def _find_uri_auth_limit(text: str, start: int, *, delim_limit: int | None = None) -> int:
    n = len(text)
    limit = _find_uri_auth_delim(text, start, n) if delim_limit is None else delim_limit
    sep = text.find("://", start, limit)
    if sep < 0:
        return limit
    if text.find("/", start, sep) >= 0 or text.find("@", start, sep) >= 0:
        return sep
    # First `://` before any `/` or `@` may be a slash-only password (`user://@host`);
    # still stop unconditionally at the next `://` to stay strictly O(N).
    sep2 = text.find("://", sep + 3, limit)
    return sep2 if sep2 >= 0 else limit


_FAST_URI_CRED_RE = re.compile(
    r"((?:\[REDACTED\]|(?<![A-Za-z0-9+.-])[A-Za-z][A-Za-z0-9+.-]{0,31})://)([^ '\"`<>?#)\]},;\\/@]*@)"
)
_FAST_URI_REDACTED_RE = re.compile(
    r"(?:\[REDACTED\]|(?<![A-Za-z0-9+.-])[A-Za-z][A-Za-z0-9+.-]{0,31})://\[REDACTED\]@"
)
_FAST_URI_BAD_RE = re.compile(r"://[^ '\"`<>?#)\]},;\\/@]*://")


def _redact_uri_creds(text: str) -> str:
    if "://" not in text or "@" not in text:
        return text
    if _FAST_URI_BAD_RE.search(text) is None:
        fast = _FAST_URI_CRED_RE.sub(r"\1" + _REDACTED + "@", text)
        if "@" not in _FAST_URI_REDACTED_RE.sub("", fast):
            return fast
    out: list[str] = []
    pos = 0
    n = len(text)
    cached_delim = -1
    scheme_chars = _SCHEME_CHARS
    sep_find = text.find
    sep_rfind = text.rfind
    skip_brackets = _skip_redacted_brackets
    next_sep = sep_find("://", 0)
    while next_sep >= 0:
        sep = next_sep
        if sep == 0 or (text[sep - 1] != "]" and text[sep - 1] not in scheme_chars):
            pos_next = sep + 3
            out.append(text[pos:pos_next])
            pos = pos_next
            next_sep = sep_find("://", pos)
            continue
        scheme_start = _match_scheme_before(text, sep)
        if scheme_start < pos or scheme_start < 0:
            pos_next = sep + 3
            out.append(text[pos:pos_next])
            pos = pos_next
            next_sep = sep_find("://", pos)
            continue

        auth_start = sep + 3
        delim_limit = cached_delim
        if auth_start >= cached_delim:
            delim_limit = _find_uri_auth_delim(text, auth_start, n)
            cached_delim = delim_limit
        elif auth_start < n and text[auth_start] == "[":
            after_b, extra_b = skip_brackets(text, auth_start, n)
            if extra_b < 0:
                close_idx = sep_find("]", auth_start + 1, min(n, auth_start + 64))
                if (
                    close_idx > auth_start + 1
                    and close_idx >= cached_delim
                    and all(c in "0123456789abcdefABCDEF:.%" for c in text[auth_start + 1 : close_idx])
                ):
                    delim_limit = _find_uri_auth_delim(text, close_idx + 1, n)
                    cached_delim = delim_limit
            elif after_b >= cached_delim:
                delim_limit = _find_uri_auth_delim(text, after_b, n)
                cached_delim = delim_limit

        next_sep = sep_find("://", auth_start)
        first_slash = -1
        if 0 <= next_sep < delim_limit:
            slash_before = sep_find("/", auth_start, next_sep)
            if slash_before >= 0 or sep_find("@", auth_start, next_sep) >= 0:
                auth_limit = next_sep
                first_slash = slash_before
            else:
                sep2 = sep_find("://", next_sep + 3, delim_limit)
                auth_limit = sep2 if sep2 >= 0 else delim_limit
                first_slash = sep_find("/", auth_start, auth_limit)
        else:
            auth_limit = delim_limit
            first_slash = sep_find("/", auth_start, auth_limit)

        at_pos = -1
        if first_slash < 0:
            at_pos = sep_rfind("@", auth_start, auth_limit)
        else:
            at_before_slash = sep_rfind("@", auth_start, first_slash)
            if at_before_slash >= 0:
                at_pos = at_before_slash
            else:
                colon_search_start = auth_start
                if auth_start < auth_limit and text[auth_start] == "[":
                    _, extra_red = skip_brackets(text, auth_start, auth_limit)
                    if extra_red < 0:
                        close_idx = sep_find("]", auth_start + 1, auth_limit)
                        if close_idx > auth_start + 1:
                            colon_search_start = close_idx + 1
                first_colon = sep_find(":", colon_search_start, first_slash)
                if first_colon >= 0 or _starts_with_redacted_marker(text[auth_start:first_slash]):
                    skip_host_port = False
                    if first_colon >= 0:
                        left = text[auth_start:first_colon]
                        between = text[first_colon + 1 : first_slash]
                        skip_host_port = _looks_like_host_with_port(left, between)
                    if not skip_host_port:
                        slash_run_end = first_slash
                        while slash_run_end < auth_limit:
                            while slash_run_end < auth_limit and text[slash_run_end] == "/":
                                slash_run_end += 1
                            next_slash = sep_find("/", slash_run_end, auth_limit)
                            search_end = next_slash if next_slash >= 0 else auth_limit
                            cand = sep_rfind("@", slash_run_end, search_end)
                            if cand >= 0:
                                at_pos = cand
                                break
                            if next_slash >= 0 and _is_exact_redacted_marker(text[slash_run_end:next_slash]):
                                slash_run_end = next_slash
                                continue
                            break

        if at_pos >= 0:
            out.append(text[pos:auth_start])
            out.append(_REDACTED)
            out.append("@")
            pos = at_pos + 1
            if next_sep >= 0 and next_sep < pos:
                next_sep = sep_find("://", pos)
        else:
            out.append(text[pos:auth_start])
            pos = auth_start
    out.append(text[pos:])
    return "".join(out)


def _find_ci(text: str, needle_lower: str, start: int) -> int:
    # Fast case-insensitive literal search using lowered copy created once by caller.
    return text.find(needle_lower, start)


def _has_proto_rel_left_boundary(text: str, lower: str, idx: int) -> bool:
    if idx == 0:
        return True
    prev = text[idx - 1]
    if prev in " '\"`(=&?;#[{,":
        return True
    if idx >= 3 and lower[idx - 3 : idx] in ("%3d", "%3f", "%26", "%3b", "%23", "%20", "%22", "%27"):
        return True
    return idx >= 5 and lower[idx - 5 : idx] in ("%253d", "%253f", "%2526", "%253b", "%2523", "%2520", "%2522", "%2527")


def _redact_encoded_uri_creds(text: str) -> str:
    lower = text.lower()
    has_scheme = "%3a%2f%2f" in lower or "%253a%252f%252f" in lower
    has_enc_at = "%40" in lower or "%2540" in lower
    if not has_scheme and not has_enc_at:
        return text
    for sep_tok, slash_tok, at_tok, colon_tok, stop_toks in (
        ("%3a%2f%2f", "%2f", "%40", "%3a", ("%3f", "%23", "%26", "%3b")),
        ("%253a%252f%252f", "%252f", "%2540", "%253a", ("%253f", "%2523", "%2526", "%253b")),
    ):
        if sep_tok not in lower:
            continue
        out: list[str] = []
        pos = 0
        n = len(text)
        sep_len = len(sep_tok)
        slash_len = len(slash_tok)
        at_len = len(at_tok)
        colon_len = len(colon_tok)
        while pos < n:
            sep = _find_ci(lower, sep_tok, pos)
            if sep < 0:
                out.append(text[pos:])
                break
            auth_start = sep + sep_len
            limit = auth_start
            seen_slash = False
            seen_at = False
            while limit < n:
                if text[limit] == "[":
                    after_b, _ = _skip_redacted_brackets(text, limit, n)
                    limit = after_b
                    continue
                if _is_uri_auth_delim(text[limit]):
                    break
                if text[limit] == "%":
                    if (seen_slash or seen_at) and lower.startswith(sep_tok, limit):
                        break
                    if any(lower.startswith(st, limit) for st in stop_toks):
                        break
                    if lower.startswith(slash_tok, limit):
                        seen_slash = True
                    elif lower.startswith(at_tok, limit):
                        seen_at = True
                limit += 1
            slash_pos = lower.find(slash_tok, auth_start, limit)
            colon_pos = lower.find(colon_tok, auth_start, limit)
            at_pos = -1
            if slash_pos < 0:
                at_pos = lower.rfind(at_tok, auth_start, limit)
            else:
                at_before_slash = lower.rfind(at_tok, auth_start, slash_pos)
                if at_before_slash >= 0:
                    at_pos = at_before_slash
                elif (
                    (0 <= colon_pos < slash_pos)
                    or _starts_with_redacted_marker(text[auth_start:slash_pos])
                ):
                    skip_host_port = False
                    if 0 <= colon_pos < slash_pos:
                        left = text[auth_start:colon_pos]
                        between = text[colon_pos + colon_len : slash_pos]
                        skip_host_port = _looks_like_host_with_port(left, between)
                    if not skip_host_port:
                        after_slash = slash_pos
                        while after_slash < limit:
                            while lower.startswith(slash_tok, after_slash) and after_slash < limit:
                                after_slash += slash_len
                            next_slash = lower.find(slash_tok, after_slash, limit)
                            search_end = next_slash if next_slash >= 0 else limit
                            cand = lower.rfind(at_tok, after_slash, search_end)
                            if cand >= 0:
                                at_pos = cand
                                break
                            if next_slash >= 0 and _is_exact_redacted_marker(text[after_slash:next_slash]):
                                after_slash = next_slash
                                continue
                            break
            if at_pos < 0:
                out.append(text[pos:auth_start])
                pos = auth_start
                continue
            out.append(text[pos:auth_start])
            out.append(_REDACTED)
            out.append(text[at_pos : at_pos + at_len])
            pos = at_pos + at_len
        text = "".join(out)
        lower = text.lower()

    if "%40" in lower or "%2540" in lower:
        for dbl_tok, slash_tok, at_tok, stop_toks in (
            ("//", "/", "%40", ("%3f", "%23", "%26", "%3b")),
            ("%2f%2f", "%2f", "%40", ("%3f", "%23", "%26", "%3b")),
            ("%252f%252f", "%252f", "%2540", ("%253f", "%2523", "%2526", "%253b")),
        ):
            if dbl_tok not in lower or at_tok not in lower:
                continue
            out = []
            pos = 0
            n = len(text)
            dbl_len = len(dbl_tok)
            at_len = len(at_tok)
            while pos < n:
                idx = _find_ci(lower, dbl_tok, pos)
                if idx < 0:
                    out.append(text[pos:])
                    break
                if not _has_proto_rel_left_boundary(text, lower, idx):
                    out.append(text[pos : idx + dbl_len])
                    pos = idx + dbl_len
                    continue
                auth_start = idx + dbl_len
                while auth_start < n and lower.startswith(slash_tok, auth_start):
                    auth_start += len(slash_tok)
                limit = auth_start
                while limit < n:
                    if text[limit] == "[":
                        after_b, _ = _skip_redacted_brackets(text, limit, n)
                        limit = after_b
                        continue
                    if _is_uri_auth_delim(text[limit]):
                        break
                    if slash_tok == "/" and text[limit] == "/":
                        break
                    if text[limit] == "%" and (
                        (slash_tok != "/" and lower.startswith(slash_tok, limit))
                        or any(lower.startswith(st, limit) for st in stop_toks)
                    ):
                        break
                    limit += 1
                at_pos = lower.rfind(at_tok, auth_start, limit)
                if at_pos < 0 or at_pos <= auth_start:
                    out.append(text[pos:auth_start])
                    pos = auth_start
                    continue
                out.append(text[pos:auth_start])
                out.append(_REDACTED)
                out.append(text[at_pos : at_pos + at_len])
                pos = at_pos + at_len
            text = "".join(out)
            lower = text.lower()
    return text


_BARE_CRED_DELIM_RE = re.compile(r"[ '\"`<>?#)\]},;=\\]")
_BARE_CRED_SEG_END_RE = re.compile(r"[ '\"`<>?#)\]},;=\\/]")
_URI_SCHEME_RE = re.compile(r"[A-Za-z][A-Za-z0-9+.-]{0,31}")


def _skip_closing_red_or_ipv6(text: str, dpos: int, floor: int) -> int:
    red_len = len(_REDACTED)
    if dpos + 1 >= red_len and text[dpos + 1 - red_len : dpos + 1] == _REDACTED:
        open_cnt = 0
        k = dpos - red_len
        while k >= floor and text[k] == "[":
            open_cnt += 1
            k -= 1
        after = dpos + 1
        closed = 0
        n = len(text)
        while after < n and text[after] == "]" and closed < open_cnt:
            after += 1
            closed += 1
        return after
    open_br = text.rfind("[", max(floor, dpos - 64), dpos)
    if open_br >= floor and all(c in "0123456789abcdefABCDEF:.%" for c in text[open_br + 1 : dpos]):
        return dpos + 1
    return -1


def _redact_bare_creds(text: str) -> str:
    """Redact scheme-less user:pass@host, //user[:pass]@host, and user:pass@/ while keeping emails & git@host:."""
    if "@" not in text or (":" not in text and "//" not in text):
        return text
    out: list[str] = []
    pos = 0
    n = len(text)
    seg_start = 0
    scan_pos = 0
    find = text.find
    rfind = text.rfind
    delim_search = _BARE_CRED_DELIM_RE.search
    seg_end_search = _BARE_CRED_SEG_END_RE.search
    scheme_fullmatch = _URI_SCHEME_RE.fullmatch
    while scan_pos < n:
        at_idx = find("@", scan_pos)
        if at_idx < 0:
            break
        dcur = seg_start
        while dcur < at_idx:
            dm = delim_search(text, dcur, at_idx)
            if dm is None:
                break
            dpos = dm.start()
            if text[dpos] == "]":
                skip_to = _skip_closing_red_or_ipv6(text, dpos, seg_start)
                if skip_to > 0:
                    dcur = skip_to
                    continue
            seg_start = dpos + 1
            dcur = dpos + 1

        seg_end = n
        ecur = at_idx + 1
        while ecur < n:
            em = seg_end_search(text, ecur)
            if em is None:
                break
            epos = em.start()
            if text[epos] == "]":
                skip_to = _skip_closing_red_or_ipv6(text, epos, at_idx + 1)
                if skip_to > 0:
                    ecur = skip_to
                    continue
            seg_end = epos
            break

        last_at = max(rfind("@", at_idx, seg_end), at_idx)
        proto_rel = text.startswith("//", seg_start)
        eff_start = seg_start
        if proto_rel:
            eff_start = seg_start + 2
            while eff_start < last_at and text[eff_start] == "/":
                eff_start += 1
        colon_pos = find(":", eff_start, last_at)
        first_slash = find("/", eff_start, last_at)
        redact = False
        if proto_rel and colon_pos < 0 and first_slash < 0 and last_at > eff_start:
            redact = True
        elif not proto_rel and colon_pos < 0 and first_slash >= 0 and _starts_with_redacted_marker(text[eff_start:first_slash]):
            slash_run_end = first_slash
            while slash_run_end < last_at and text[slash_run_end] == "/":
                slash_run_end += 1
            if find("/", slash_run_end, last_at) < 0:
                redact = True
        elif colon_pos >= 0 and (first_slash < 0 or colon_pos < first_slash):
            user = text[eff_start:colon_pos]
            if (
                not proto_rel
                and text.startswith("://", colon_pos)
                and (user == _REDACTED or scheme_fullmatch(user) is not None)
            ):
                seg_start = last_at + 1
                scan_pos = last_at + 1
                continue
            pw = text[colon_pos + 1 : last_at]
            after_at = text[last_at + 1 : last_at + 2]
            user_lower = user.lower()
            slash_run_end = first_slash
            if first_slash >= 0:
                while slash_run_end < last_at and text[slash_run_end] == "/":
                    slash_run_end += 1
            skip = (
                user_lower in ("mailto", "tel", "urn", "data")
                or (pw == "" and after_at != "/")
                or (
                    first_slash >= 0
                    and not all(c == "/" for c in pw)
                    and _looks_like_host_with_port(user, text[colon_pos + 1 : first_slash])
                )
                or (
                    first_slash >= 0
                    and not all(c == "/" for c in pw)
                    and find("/", slash_run_end, last_at) >= 0
                )
            )
            redact = not skip
        if redact:
            out.append(text[pos:eff_start])
            out.append(_REDACTED)
            out.append("@")
            pos = last_at + 1
        seg_start = last_at + 1
        scan_pos = last_at + 1
    out.append(text[pos:])
    return "".join(out)


def _match_auth_scheme_prefix(text: str, start: int, end: int) -> int:
    """Return end index after '<Scheme> ' if present at start, else start."""
    seg_len = end - start
    for scheme in _AUTH_SCHEMES:
        slen = len(scheme)
        if (
            seg_len > slen
            and text[start + slen] == " "
            and text[start : start + slen].lower() == scheme
        ):
            return start + slen + 1
    return start


def _find_closing_quote(text: str, start: int, bs_count: int, qchar: str) -> tuple[int, int]:
    """Return (val_end, after_quote_idx) for quoted/backslash-escaped value."""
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
            else:
                if run == bs_count:
                    return i - bs_count, i + 1
        i += 1
    return n, n


def _redact_auth_headers(text: str) -> str:
    lower = text.lower()
    if (
        "authorization" not in lower
        and "cookie" not in lower
        and "x-api-key" not in lower
        and "x_api_key" not in lower
        and "x-auth-token" not in lower
        and "x_auth_token" not in lower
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
        hname = match.group(1).lower()
        i = hend
        # Check optional closing quote around JSON/dict header name.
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

        # Detect optional opening quote (plain or backslash-escaped).
        bs_start = i
        while i < n and text[i] == "\\":
            i += 1
        bs_count = i - bs_start
        if i < n and text[i] in ('"', "'") and (bs_count == 0 or open_q == text[i] or bs_count >= 1):
            qchar = text[i]
            val_start = i + 1
            val_end, after_quote = _find_closing_quote(text, val_start, bs_count, qchar)
            smug_start = after_quote
            while smug_start < n and text[smug_start] == " ":
                smug_start += 1
            if open_q:
                has_smug = smug_start < n and text[smug_start] not in (",", "}", "]", ")", ";")
            else:
                has_smug = smug_start < n
            if has_smug:
                if open_q:
                    smug_end = smug_start
                    while smug_end < n and text[smug_end] not in (",", "}", "]", ")", ";"):
                        smug_end += 1
                    out.append(text[pos:val_start])
                    if hname in ("authorization", "proxy-authorization"):
                        scheme_end = _match_auth_scheme_prefix(text, val_start, val_end)
                        if scheme_end > val_start and scheme_end < val_end:
                            out.append(text[val_start:scheme_end])
                    out.append(_REDACTED)
                    out.append(text[val_end:after_quote])
                    pos = smug_end
                else:
                    out.append(text[pos:bs_start])
                    if hname in ("authorization", "proxy-authorization"):
                        scheme_end = _match_auth_scheme_prefix(text, val_start, val_end)
                        if scheme_end > val_start and scheme_end < val_end:
                            out.append(text[val_start:scheme_end])
                    out.append(_REDACTED)
                    pos = n
            else:
                out.append(text[pos:val_start])
                if val_end > val_start:
                    if hname in ("authorization", "proxy-authorization"):
                        scheme_end = _match_auth_scheme_prefix(text, val_start, val_end)
                        if scheme_end > val_start and scheme_end < val_end:
                            out.append(text[val_start:scheme_end])
                    out.append(_REDACTED)
                out.append(text[val_end:after_quote])
                pos = after_quote
        else:
            val_start = bs_start
            val_end = n
            out.append(text[pos:val_start])
            if val_end > val_start:
                if hname in ("authorization", "proxy-authorization"):
                    scheme_end = _match_auth_scheme_prefix(text, val_start, val_end)
                    if scheme_end > val_start and scheme_end < val_end:
                        out.append(text[val_start:scheme_end])
                out.append(_REDACTED)
            pos = val_end
    return "".join(out)


def _is_bearer_token_candidate(val: str) -> bool:
    if not val:
        return False
    if _starts_with_redacted_marker(val):
        return True
    if len(val) >= 20:
        return True
    has_internal_upper = len(val) >= 8 and any("A" <= ch <= "Z" for ch in val[1:])
    if has_internal_upper:
        return True
    for ch in val:
        if ch.isdigit() or ch in "._~+/=-":
            return True
    return False


def _consume_smuggled_tokens(text: str, start: int) -> int:
    n = len(text)
    smug_end = start
    while smug_end < n and text[smug_end] == " ":
        look = smug_end + 1
        if look < n and text[look] in ('"', "'"):
            _, after_q = _find_closing_quote(text, look + 1, 0, text[look])
            smug_end = after_q
            continue
        while look < n and text[look] not in " '\"`<>(),;{}":
            look += 1
        if look > smug_end + 1:
            smug_end = look
        else:
            break
    return smug_end


def _redact_standalone_auth(text: str) -> str:
    # Standalone Bearer / Basic (including `[REDACTED] <smuggled>` and quoted `[REDACTED]`).
    lower = text.lower()
    if "bearer " in lower or "basic " in lower:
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
            if val_start < n and text[val_start] in ('"', "'"):
                qchar = text[val_start]
                qv_end, after_q = _find_closing_quote(text, val_start + 1, 0, qchar)
                inner = text[val_start + 1 : qv_end]
                if _starts_with_redacted_marker(inner) or _is_bearer_token_candidate(inner):
                    smug_end = _consume_smuggled_tokens(text, after_q) if _starts_with_redacted_marker(inner) else after_q
                    if bracket_wrapped and smug_end > val_start and text[smug_end - 1] == "]":
                        smug_end -= 1
                    out.append(text[pos:val_start])
                    out.append(_REDACTED)
                    pos = smug_end
                    continue
                out.append(text[pos:mend])
                pos = mend
                continue
            val_end = val_start
            while val_end < n and text[val_end] not in " '\"`<>(),;{}":
                val_end += 1
            if val_end < n and text[val_end] in ('"', "'"):
                while val_end > val_start and text[val_end - 1] == "\\":
                    val_end -= 1
            first_tok = text[val_start:val_end]
            if _starts_with_redacted_marker(first_tok):
                # Consume any smuggled trailing tokens on the same segment.
                smug_end = _consume_smuggled_tokens(text, val_end)
                if bracket_wrapped and smug_end > val_start and text[smug_end - 1] == "]":
                    smug_end -= 1
                out.append(text[pos:val_start])
                out.append(_REDACTED)
                pos = smug_end
                continue
            if _is_bearer_token_candidate(first_tok):
                # Trim closing `]` only when outer `[Bearer ...]` wraps it.
                if bracket_wrapped and first_tok.endswith("]"):
                    val_end -= 1
                out.append(text[pos:val_start])
                out.append(_REDACTED)
                pos = val_end
            else:
                out.append(text[pos:mend])
                pos = mend
        text = "".join(out)
        lower = text.lower()

    for pat, needle in (
        (_STANDALONE_DIGEST_RE, "digest "),
        (_STANDALONE_SIGV4_RE, "aws4-hmac-sha256 "),
        (_STANDALONE_HAWK_RE, "hawk "),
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
                out.append(text[pos:val_start])
                out.append(_REDACTED)
                pos = n
                break
        text = "".join(out)
        lower = text.lower()
    return text


def _normalize_kv_key(tok: str) -> str:
    low = tok.lower()
    if "%" not in low:
        return low
    return (
        low.replace("%255f", "_")
        .replace("%5f", "_")
        .replace("%252d", "-")
        .replace("%2d", "-")
    )


def _starts_with_dbl_slash_smug(text: str, lower: str, idx: int) -> bool:
    if (
        text.startswith("//", idx)
        or lower.startswith("%2f%2f", idx)
        or lower.startswith("%252f%252f", idx)
    ):
        return True
    if idx < len(text) and text[idx] == "[":
        after, extra = _skip_redacted_brackets(text, idx, len(text))
        if extra >= 0:
            return (
                text.startswith("//", after)
                or lower.startswith("%2f%2f", after)
                or lower.startswith("%252f%252f", after)
            )
    return False


def _has_param_left_boundary(text: str, start: int) -> bool:
    if start == 0:
        return True
    prev = text[start - 1]
    if not _is_key_char(prev):
        return True
    if start >= 3 and text[start - 3 : start].lower() in _ENCODED_BOUNDARY_3:
        return True
    return start >= 5 and text[start - 5 : start].lower() in _ENCODED_BOUNDARY_5


def _scan_param_value_end(
    text: str,
    lower: str,
    val_start: int,
    *,
    bracket_wrapped: bool = False,
    matrix_param: bool = False,
) -> int:
    n = len(text)
    i = val_start
    red_run_end = val_start
    allow_slash_stop = matrix_param and not (
        text.startswith("//", val_start)
        or lower.startswith("%2f%2f", val_start)
        or lower.startswith("%252f%252f", val_start)
    )
    while i < n:
        ch = text[i]
        if ch == "[":
            after_b, extra_b = _skip_redacted_brackets(text, i, n)
            if extra_b >= 0 and i == red_run_end:
                if not bracket_wrapped:
                    while after_b < n and text[after_b] == "]":
                        after_b += 1
                red_run_end = after_b
            i = after_b
            continue
        if ch in "&;# '\"`<>)],}":
            return i
        if matrix_param and ch == "?":
            return i
        if allow_slash_stop and ch == "/" and i > val_start:
            return i
        if ch == "%":
            if matrix_param:
                if lower.startswith("%3f", i) or lower.startswith("%253f", i):
                    return i
                if allow_slash_stop and i > val_start and (lower.startswith("%2f", i) or lower.startswith("%252f", i)):
                    return i
            for delim, dlen in (
                ("%26", 3),
                ("%23", 3),
                ("%3b", 3),
                ("%2526", 5),
                ("%2523", 5),
                ("%253b", 5),
            ):
                if lower.startswith(delim, i):
                    nxt = i + dlen
                    if nxt < n and _ENCODED_PARAM_NAME_RE.match(text, nxt) is not None:
                        return i
        i += 1
    return n


def _redact_kv_and_query_params(text: str) -> str:
    lower = text.lower()
    has_eq = "=" in text or "%3d" in lower or "%253d" in lower
    has_quoted_kv = ":" in text and ('"' in text or "'" in text)
    if not has_eq and not has_quoted_kv:
        return text
    out: list[str] = []
    pos = 0
    n = len(text)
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
        klower = _normalize_kv_key(tok)
        is_dbl_slash_key = klower in _DBL_SLASH_ONLY_KEYS
        if klower not in _SENSITIVE_KEY_SET and not is_dbl_slash_key:
            out.append(text[pos:kend])
            pos = kend
            continue
        if not _has_param_left_boundary(text, kstart):
            out.append(text[pos:kend])
            pos = kend
            continue

        # Check JSON/dict quoted key: value.
        if not is_dbl_slash_key and kstart > 0 and text[kstart - 1] in ('"', "'"):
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

        # Check raw `=` or percent-encoded `%3D` / `%253D`.
        sep_end = -1
        if kend < n and text[kend] == "=":
            sep_end = kend + 1
        elif lower.startswith("%3d", kend):
            sep_end = kend + 3
        elif lower.startswith("%253d", kend):
            sep_end = kend + 5
        elif not is_dbl_slash_key and klower not in _JSON_ONLY_QUOTED_KEYS:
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

        if sep_end < 0:
            out.append(text[pos:kend])
            pos = kend
            continue

        if is_dbl_slash_key:
            check_idx = sep_end + 1 if (sep_end < n and text[sep_end] in ('"', "'")) else sep_end
            if not _starts_with_dbl_slash_smug(text, lower, check_idx):
                out.append(text[pos:kend])
                pos = kend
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

        is_matrix_param = (
            (kstart > 0 and text[kstart - 1] == ";")
            or (kstart >= 3 and lower[kstart - 3 : kstart] == "%3b")
            or (kstart >= 5 and lower[kstart - 5 : kstart] == "%253b")
        )
        bracket_wrapped = kstart > 0 and text[kstart - 1] == "["
        vend = _scan_param_value_end(
            text,
            lower,
            sep_end,
            bracket_wrapped=bracket_wrapped,
            matrix_param=is_matrix_param,
        )
        if vend > sep_end:
            out.append(text[pos:sep_end])
            out.append(_REDACTED)
            pos = vend
        else:
            out.append(text[pos:sep_end])
            pos = sep_end
    return "".join(out)


def _has_slack_left_boundary(text: str, lower: str, start: int) -> bool:
    if start == 0:
        return True
    prev = text[start - 1]
    if not (_is_key_char(prev) or prev == "."):
        return True
    if start >= 3 and lower[start - 3 : start] in _ENCODED_BOUNDARY_3:
        return True
    return start >= 5 and lower[start - 5 : start] in _ENCODED_BOUNDARY_5


def _redact_slack_webhooks(text: str) -> str:
    lower = text.lower()
    if "slack.com" not in lower:
        return text
    out: list[str] = []
    pos = 0
    n = len(text)
    while pos < n:
        match = _SLACK_WEBHOOK_PREFIX_RE.search(text, pos)
        if match is None:
            out.append(text[pos:])
            break
        mstart, val_start = match.start(0), match.end(0)
        if not _has_slack_left_boundary(text, lower, mstart):
            out.append(text[pos:val_start])
            pos = val_start
            continue
        i = val_start
        while i < n:
            ch = text[i]
            if ch == "[":
                after_b, extra_b = _skip_redacted_brackets(text, i, n)
                if extra_b >= 0:
                    i = after_b
                    continue
                break
            if ch.isascii() and (ch.isalnum() or ch in "_/-"):
                i += 1
                continue
            if ch == "%":
                if lower.startswith("%2f", i):
                    i += 3
                    continue
                if lower.startswith("%252f", i):
                    i += 5
                    continue
            break
        if i > val_start and text[val_start:i] != _REDACTED:
            out.append(text[pos:val_start])
            out.append(_REDACTED)
            pos = i
        else:
            out.append(text[pos:i])
            pos = i
    return "".join(out)


def _redact_token_prefixes(text: str) -> str:
    return _TOKEN_PREFIX_RE.sub(_REDACTED, text)


def sanitize_diagnostic(value: Any, *, max_len: int | None = None) -> str:
    """O(N), idempotent diagnostic sanitizer for logs and HTTP error responses."""
    raw = value if type(value) is str else str(value)
    if max_len is not None and len(raw) > _MAX_DIAGNOSTIC_INPUT:
        raw = raw[:_MAX_DIAGNOSTIC_INPUT]
    cleaned = _strip_ansi_and_controls(raw)
    cleaned = _redact_pem_blocks(cleaned)
    cleaned = _redact_uri_creds(cleaned)
    cleaned = _redact_encoded_uri_creds(cleaned)
    if "@" in cleaned and ("://" not in cleaned or "@" in _FAST_URI_REDACTED_RE.sub("", cleaned)):
        cleaned = _redact_bare_creds(cleaned)
    cleaned = _redact_auth_headers(cleaned)
    cleaned = _redact_standalone_auth(cleaned)
    cleaned = _redact_kv_and_query_params(cleaned)
    cleaned = _redact_slack_webhooks(cleaned)
    cleaned = _redact_token_prefixes(cleaned)
    if max_len is not None and type(max_len) is int and max_len > 0 and len(cleaned) > max_len:
        if max_len <= 3:
            return cleaned[:max_len]
        cut = cleaned[: max_len - 3]
        # Avoid cutting inside a trailing `[REDACTED]` marker.
        open_idx = cut.rfind("[REDACTED")
        if open_idx >= 0 and "]" not in cut[open_idx:]:
            cut = cut[:open_idx]
        return cut + "..."
    return cleaned


def _validate_env_dir(name: str, raw: object) -> str:
    if type(raw) is not str:
        raise ValueError(f"invalid {name}: expected exact str")
    if not raw or raw != raw.strip():
        raise ValueError(f"invalid {name}: empty or leading/trailing whitespace")
    if _has_forbidden_unicode(raw):
        raise ValueError(f"invalid {name}: forbidden control or Unicode character")
    encoded = raw.encode("utf-8", errors="strict")
    if len(encoded) > _MAX_PATH_BYTES:
        raise ValueError(f"invalid {name}: path exceeds {_MAX_PATH_BYTES} bytes")
    if not os.path.isabs(raw):
        raise ValueError(f"invalid {name}: path must be absolute")
    if raw.startswith("//"):
        raise ValueError(f"invalid {name}: ambiguous leading double slash")
    if ".." in raw.split("/"):
        raise ValueError(f"invalid {name}: parent traversal not allowed")
    return os.path.normpath(raw)


def _resolve_home_dir(env: Mapping[str, str] | None = None) -> str:
    source: Mapping[str, str] = os.environ if env is None else env
    if "HOME" not in source:
        raise ValueError("HOME environment variable is not set")
    home = _validate_env_dir("HOME", source["HOME"])
    if home == "/":
        raise ValueError("invalid HOME: root directory is not permitted")
    return home


def _resolve_hermes_agent_dir(env: Mapping[str, str] | None = None) -> str:
    source: Mapping[str, str] = os.environ if env is None else env
    if "HERMES_AGENT_DIR" not in source:
        home = _resolve_home_dir(source)
        return os.path.normpath(os.path.join(home, ".hermes", "hermes-agent"))
    raw = source["HERMES_AGENT_DIR"]
    if type(raw) is not str:
        raise ValueError("invalid HERMES_AGENT_DIR: expected exact str")
    if not raw or raw != raw.strip():
        raise ValueError("invalid HERMES_AGENT_DIR: empty or leading/trailing whitespace")
    if _has_forbidden_unicode(raw):
        raise ValueError("invalid HERMES_AGENT_DIR: forbidden control or Unicode character")
    if raw == "~" or raw.startswith("~/"):
        home = _resolve_home_dir(source)
        expanded = home if raw == "~" else os.path.join(home, raw[2:])
        return _validate_env_dir("HERMES_AGENT_DIR", expanded)
    if raw.startswith("~"):
        raise ValueError("invalid HERMES_AGENT_DIR: tilde user expansion is not permitted")
    return _validate_env_dir("HERMES_AGENT_DIR", raw)


def _parse_timeout_env(raw: object, *, default: float = _DEFAULT_TIMEOUT) -> float:
    if raw is None:
        return default
    if type(raw) is not str:
        raise ValueError("invalid XAI_BRIDGE_TIMEOUT: expected exact str")
    if _has_forbidden_unicode(raw):
        raise ValueError("invalid XAI_BRIDGE_TIMEOUT: forbidden control or Unicode character")
    stripped = raw.strip()
    if not stripped or len(stripped) > 64 or _ASCII_FLOAT_RE.match(stripped) is None:
        raise ValueError("invalid XAI_BRIDGE_TIMEOUT: malformed number")
    val = float(stripped)
    if not math.isfinite(val) or val <= 0.0 or val > _MAX_TIMEOUT_SECONDS:
        raise ValueError(f"invalid XAI_BRIDGE_TIMEOUT: must be finite in (0, {_MAX_TIMEOUT_SECONDS}]")
    return val


def _validate_bind_host(host: object) -> str:
    if type(host) is not str:
        raise ValueError("refusing non-loopback bind: this bridge has no auth")
    if _has_forbidden_unicode(host) or host not in _ALLOWED_BIND_HOSTS:
        raise ValueError("refusing non-loopback bind: this bridge has no auth")
    return host


def _validate_port(port: object) -> int:
    if type(port) is not int:
        raise ValueError("invalid port: expected integer")
    if port < 1 or port > 65535:
        raise ValueError("invalid port: must be in 1..65535")
    return port


def _parse_port_arg(raw: str) -> int:
    if type(raw) is not str or _has_forbidden_unicode(raw) or _ASCII_DIGITS_RE.match(raw) is None:
        raise argparse.ArgumentTypeError("port must be an ASCII integer in 1..65535")
    port = int(raw)
    if port < 1 or port > 65535:
        raise argparse.ArgumentTypeError("port must be in 1..65535")
    return port


def _is_loopback_ip(addr: object) -> bool:
    if type(addr) is not str or not addr or _has_forbidden_unicode(addr):
        return False
    # Strip IPv6 zone identifier if present.
    clean = addr.split("%", 1)[0]
    try:
        ip = ipaddress.ip_address(clean)
    except ValueError:
        return False
    if ip.is_loopback:
        return True
    mapped = getattr(ip, "ipv4_mapped", None)
    return bool(mapped is not None and mapped.is_loopback)


_JSON_WS_RE = re.compile(r"[ \t\r\n]*")
_JSON_STR_CHUNK_RE = re.compile(r'[^"\\\x00-\x1f]*')
_JSON_NUM_RE = re.compile(r"-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?")
_JSON_HEX4_RE = re.compile(r"[0-9a-fA-F]{4}")
_JSON_STATE_OBJ_FIRST_KEY = 0
_JSON_STATE_OBJ_KEY = 1
_JSON_STATE_OBJ_AFTER_VAL = 2
_JSON_STATE_ARR_FIRST_VAL = 3
_JSON_STATE_ARR_VAL = 4
_JSON_STATE_ARR_AFTER_VAL = 5


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"non-finite JSON constant rejected: {token}")


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, val in pairs:
        if key in obj:
            raise ValueError("JSON payload contains duplicate object key")
        obj[key] = val
    return obj


def _scan_json_string(text: str, start: int) -> int:
    """Validate JSON string starting at opening quote; reject controls and lone surrogates."""
    n = len(text)
    i = start + 1
    while i < n:
        chunk = _JSON_STR_CHUNK_RE.match(text, i)
        if chunk is not None:
            i = chunk.end()
        if i >= n:
            raise ValueError("unterminated JSON string")
        ch = text[i]
        if ch == '"':
            return i + 1
        if ch == "\\":
            i += 1
            if i >= n:
                raise ValueError("unterminated JSON escape")
            esc = text[i]
            if esc in ('"', "\\", "/", "b", "f", "n", "r", "t"):
                i += 1
                continue
            if esc == "u":
                hex_match = _JSON_HEX4_RE.match(text, i + 1)
                if hex_match is None:
                    raise ValueError("invalid JSON unicode escape")
                code = int(hex_match.group(0), 16)
                i += 5
                if 0xD800 <= code <= 0xDBFF:
                    if i + 6 > n or text[i : i + 2] != "\\u":
                        raise ValueError("JSON string contains lone high surrogate")
                    low_match = _JSON_HEX4_RE.match(text, i + 2)
                    if low_match is None:
                        raise ValueError("invalid JSON low surrogate escape")
                    low_code = int(low_match.group(0), 16)
                    if not (0xDC00 <= low_code <= 0xDFFF):
                        raise ValueError("JSON string contains invalid surrogate pair")
                    i += 6
                elif 0xDC00 <= code <= 0xDFFF:
                    raise ValueError("JSON string contains lone low surrogate")
                continue
            raise ValueError("invalid JSON escape sequence")
        raise ValueError("unescaped control character in JSON string")
    raise ValueError("unterminated JSON string")


def _scan_json_number(text: str, start: int) -> int:
    match = _JSON_NUM_RE.match(text, start)
    if match is None:
        raise ValueError("invalid JSON number")
    tok = match.group(0)
    int_start = 1 if tok[0] == "-" else 0
    int_end = int_start
    tlen = len(tok)
    while int_end < tlen and "0" <= tok[int_end] <= "9":
        int_end += 1
    if int_end - int_start > _MAX_JSON_INT_DIGITS:
        raise ValueError("JSON integer exceeds digit limit")
    if int_end < tlen and not math.isfinite(float(tok)):
        raise ValueError("non-finite JSON float rejected")
    return match.end()


def _precheck_json_text(
    text: str,
    *,
    max_depth: int = _MAX_JSON_DEPTH,
    max_nodes: int = _MAX_JSON_NODES,
    require_object: bool = True,
) -> None:
    """Iterative RFC 8259 pre-parse gate enforcing depth, node, digit, finite, surrogate, and EOF bounds."""
    n = len(text)
    ws_match = _JSON_WS_RE.match(text, 0)
    i = ws_match.end() if ws_match is not None else 0
    if i >= n:
        raise ValueError("empty JSON payload")
    if require_object and text[i] != "{":
        raise ValueError("JSON payload must be an object")

    stack: list[int] = []
    nodes = 0
    expect_value = True
    while True:
        ws_match = _JSON_WS_RE.match(text, i)
        if ws_match is not None:
            i = ws_match.end()
        if expect_value:
            if i >= n:
                raise ValueError("unexpected end of JSON payload")
            nodes += 1
            if nodes > max_nodes:
                raise ValueError("JSON payload exceeds node limit")
            ch = text[i]
            if ch == "{":
                if len(stack) + 1 > max_depth:
                    raise ValueError("JSON payload exceeds depth limit")
                stack.append(_JSON_STATE_OBJ_FIRST_KEY)
                i += 1
                expect_value = False
            elif ch == "[":
                if len(stack) + 1 > max_depth:
                    raise ValueError("JSON payload exceeds depth limit")
                stack.append(_JSON_STATE_ARR_FIRST_VAL)
                i += 1
                expect_value = False
            elif ch == '"':
                i = _scan_json_string(text, i)
                expect_value = False
            elif ch == "t":
                if not text.startswith("true", i):
                    raise ValueError("invalid JSON literal")
                i += 4
                expect_value = False
            elif ch == "f":
                if not text.startswith("false", i):
                    raise ValueError("invalid JSON literal")
                i += 5
                expect_value = False
            elif ch == "n":
                if not text.startswith("null", i):
                    raise ValueError("invalid JSON literal")
                i += 4
                expect_value = False
            elif ch == "-" or ("0" <= ch <= "9"):
                i = _scan_json_number(text, i)
                expect_value = False
            else:
                raise ValueError("invalid JSON value")
            continue

        if not stack:
            break
        if i >= n:
            raise ValueError("unterminated JSON container")
        state = stack[-1]
        ch = text[i]
        if state == _JSON_STATE_OBJ_FIRST_KEY:
            if ch == "}":
                i += 1
                stack.pop()
            elif ch == '"':
                i = _scan_json_string(text, i)
                ws_match = _JSON_WS_RE.match(text, i)
                if ws_match is not None:
                    i = ws_match.end()
                if i >= n or text[i] != ":":
                    raise ValueError("expected colon after JSON object key")
                i += 1
                stack[-1] = _JSON_STATE_OBJ_AFTER_VAL
                expect_value = True
            else:
                raise ValueError("expected JSON object key or closing brace")
        elif state == _JSON_STATE_OBJ_KEY:
            if ch != '"':
                raise ValueError("expected JSON object key")
            i = _scan_json_string(text, i)
            ws_match = _JSON_WS_RE.match(text, i)
            if ws_match is not None:
                i = ws_match.end()
            if i >= n or text[i] != ":":
                raise ValueError("expected colon after JSON object key")
            i += 1
            stack[-1] = _JSON_STATE_OBJ_AFTER_VAL
            expect_value = True
        elif state == _JSON_STATE_OBJ_AFTER_VAL:
            if ch == ",":
                i += 1
                stack[-1] = _JSON_STATE_OBJ_KEY
            elif ch == "}":
                i += 1
                stack.pop()
            else:
                raise ValueError("expected comma or closing brace in JSON object")
        elif state == _JSON_STATE_ARR_FIRST_VAL:
            if ch == "]":
                i += 1
                stack.pop()
            else:
                stack[-1] = _JSON_STATE_ARR_AFTER_VAL
                expect_value = True
        elif state == _JSON_STATE_ARR_VAL:
            stack[-1] = _JSON_STATE_ARR_AFTER_VAL
            expect_value = True
        else:
            if ch == ",":
                i += 1
                stack[-1] = _JSON_STATE_ARR_VAL
            elif ch == "]":
                i += 1
                stack.pop()
            else:
                raise ValueError("expected comma or closing bracket in JSON array")

    ws_match = _JSON_WS_RE.match(text, i)
    if ws_match is not None:
        i = ws_match.end()
    if i != n:
        raise ValueError("trailing data after JSON value")


def _validate_json_value(
    obj: Any,
    *,
    max_depth: int = _MAX_JSON_DEPTH,
    max_nodes: int = _MAX_JSON_NODES,
) -> None:
    """Iterative validator enforcing depth, node count, finite floats, and no surrogates."""
    stack: list[tuple[Any, int]] = [(obj, 0)]
    nodes = 0
    while stack:
        cur, depth = stack.pop()
        nodes += 1
        if nodes > max_nodes:
            raise ValueError("JSON payload exceeds node limit")
        if depth > max_depth:
            raise ValueError("JSON payload exceeds depth limit")
        t = type(cur)
        if t is dict:
            for k, v in cur.items():
                if type(k) is not str or _has_lone_surrogate(k):
                    raise ValueError("JSON object key must be valid Unicode string")
                stack.append((v, depth + 1))
        elif t is list:
            for item in cur:
                stack.append((item, depth + 1))
        elif t is str:
            if _has_lone_surrogate(cur):
                raise ValueError("JSON string contains lone surrogate")
        elif t is float:
            if not math.isfinite(cur):
                raise ValueError("JSON payload contains non-finite float")
        elif t is int or t is bool or cur is None:
            continue
        else:
            raise ValueError("JSON payload contains unsupported value type")


def _parse_strict_json(
    raw: bytes | str,
    *,
    max_bytes: int = _MAX_REQUEST_BYTES,
    max_depth: int = _MAX_JSON_DEPTH,
    require_object: bool = True,
) -> Any:
    if type(raw) is bytes:
        if len(raw) > max_bytes:
            raise ValueError("JSON payload exceeds size limit")
        try:
            text = raw.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise ValueError("JSON payload is not valid UTF-8") from exc
    elif type(raw) is str:
        if _has_lone_surrogate(raw):
            raise ValueError("JSON payload contains lone surrogate")
        if len(raw.encode("utf-8", errors="strict")) > max_bytes:
            raise ValueError("JSON payload exceeds size limit")
        text = raw
    else:
        raise ValueError("JSON payload must be exact bytes or str")

    _precheck_json_text(
        text,
        max_depth=max_depth,
        max_nodes=_MAX_JSON_NODES,
        require_object=require_object,
    )

    try:
        parsed = json.loads(
            text,
            parse_constant=_reject_json_constant,
            object_pairs_hook=_reject_duplicate_json_keys,
        )
    except (RecursionError, ValueError, TypeError) as exc:
        raise ValueError("invalid JSON payload") from exc

    _validate_json_value(parsed, max_depth=max_depth)
    if require_object and type(parsed) is not dict:
        raise ValueError("JSON payload must be an object")
    return parsed


def _is_allowed_upstream_host(host: str) -> bool:
    if type(host) is not str or not host or _has_forbidden_unicode(host):
        return False
    if host.endswith(".") or len(host) > 253:
        return False
    lower = host.lower()
    if lower != "api.x.ai" and not lower.endswith(".x.ai"):
        return False
    labels = lower.split(".")
    return all(_DNS_LABEL_RE.match(label) is not None for label in labels)


def _validate_credentials(creds: object) -> tuple[str, str, int, str]:
    """Validate Hermes resolver return dict strictly; return (api_key, host, port, base_path)."""
    if type(creds) is not dict:
        raise ValueError("credential resolver returned non-dict")
    api_key = creds.get("api_key")
    if type(api_key) is not str or not api_key:
        raise ValueError("credential missing valid api_key")
    if len(api_key.encode("utf-8", errors="strict")) > _MAX_TOKEN_BYTES:
        raise ValueError("credential api_key exceeds maximum length")
    if _has_forbidden_unicode(api_key) or any(ch.isspace() for ch in api_key):
        raise ValueError("credential api_key contains invalid characters")

    base_url = creds.get("base_url")
    if type(base_url) is not str or not base_url:
        raise ValueError("credential missing valid base_url")
    if len(base_url.encode("utf-8", errors="strict")) > _MAX_URL_BYTES:
        raise ValueError("credential base_url exceeds maximum length")
    if _has_forbidden_unicode(base_url) or any(ch.isspace() for ch in base_url) or "\\" in base_url:
        raise ValueError("credential base_url contains invalid characters")

    parsed = urllib.parse.urlsplit(base_url)
    if parsed.scheme != "https":
        raise ValueError("credential base_url must use https scheme")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise ValueError("credential base_url must not contain userinfo")
    if parsed.query or parsed.fragment:
        raise ValueError("credential base_url must not contain query or fragment")

    host = parsed.hostname
    if host is None or not _is_allowed_upstream_host(host):
        raise ValueError("credential base_url host is not an allowed x.ai host")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("credential base_url has invalid port") from exc
    if port is None:
        port = 443
    elif type(port) is not int or port < 1 or port > 65535:
        raise ValueError("credential base_url port out of range")

    base_path = parsed.path.rstrip("/")
    if base_path:
        if not base_path.startswith("/") or "//" in base_path:
            raise ValueError("credential base_url path is invalid")
        dec_once = urllib.parse.unquote(base_path)
        dec_twice = urllib.parse.unquote(dec_once)
        for cand in (base_path, dec_once, dec_twice):
            if _has_forbidden_unicode(cand) or "\\" in cand:
                raise ValueError("credential base_url path contains forbidden characters")
            if ".." in cand.split("/"):
                raise ValueError("credential base_url path contains traversal")

    if "state" in creds and creds["state"] is not None:
        state_val = creds["state"]
        if (
            type(state_val) is not str
            or not state_val
            or len(state_val) > 1024
            or _has_forbidden_unicode(state_val)
        ):
            raise ValueError("credential state field is invalid")
    if "expires_at" in creds and creds["expires_at"] is not None:
        exp_val = creds["expires_at"]
        if type(exp_val) is int:
            pass
        elif type(exp_val) is float:
            if not math.isfinite(exp_val):
                raise ValueError("credential expires_at must be finite")
        else:
            raise ValueError("credential expires_at has invalid type")

    return api_key, host.lower(), port, base_path


def _validate_request_path(raw_path: object) -> tuple[int, str, str]:
    """Validate incoming request target.

    Returns (0, path, query) for valid /v1/* requests, (404, '', '') for clean
    non-/v1/ paths (preserving watchdogd GET / -> 404 probe), or (400, msg, '').
    """
    if type(raw_path) is not str or not raw_path:
        return 400, "invalid request target", ""
    if _has_forbidden_unicode(raw_path) or "\\" in raw_path:
        return 400, "invalid characters in request target", ""
    if any(ch.isspace() for ch in raw_path):
        return 400, "whitespace in request target", ""
    try:
        if len(raw_path.encode("utf-8", errors="strict")) > _MAX_REQUEST_LINE_BYTES:
            return 400, "request target too long", ""
    except UnicodeEncodeError:
        return 400, "invalid encoding in request target", ""
    if not raw_path.startswith("/") or "#" in raw_path:
        return 400, "request target must be origin-form without fragment", ""

    parts = urllib.parse.urlsplit(raw_path)
    if parts.scheme or parts.netloc or parts.fragment:
        return 400, "request target must be origin-form", ""
    if not parts.path.startswith("/v1/"):
        return 404, "only /v1/* is bridged", ""

    lower_path = parts.path.lower()
    if "%2f" in lower_path or "%5c" in lower_path or "%00" in lower_path:
        return 400, "forbidden escape sequence in request path", ""
    if "%00" in parts.query.lower():
        return 400, "forbidden escape sequence in query", ""
    if "//" in parts.path:
        return 400, "double slash in request path", ""

    dec_once = urllib.parse.unquote(parts.path)
    dec_twice = urllib.parse.unquote(dec_once)
    for cand in (parts.path, dec_once, dec_twice):
        if _has_forbidden_unicode(cand) or "\\" in cand:
            return 400, "forbidden character in decoded path", ""
        segs = cand.split("/")
        if ".." in segs or "." in segs:
            return 400, "path traversal not permitted", ""

    q_dec_once = urllib.parse.unquote(parts.query)
    if _has_forbidden_unicode(q_dec_once):
        return 400, "forbidden character in decoded query", ""

    return 0, parts.path, parts.query


def _sanitize_reason_phrase(reason: object) -> str:
    if type(reason) is not str:
        return ""
    cleaned = sanitize_diagnostic(reason, max_len=128)
    # RFC 9112 reason phrases allow printable ASCII (SP / HTAB / VCHAR).
    return "".join(ch for ch in cleaned if 0x20 <= ord(ch) <= 0x7E)


def _create_tls_context() -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    return ctx


def _open_upstream_connection(host: str, port: int, timeout: float) -> http.client.HTTPSConnection:
    return http.client.HTTPSConnection(
        host,
        port=port,
        timeout=timeout,
        context=_create_tls_context(),
    )


def _verify_directory_exists(path: str) -> None:
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise RuntimeError(f"HERMES_AGENT_DIR is not an accessible directory: {exc}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISDIR(st.st_mode):
            raise RuntimeError("HERMES_AGENT_DIR is not a directory")
    finally:
        os.close(fd)


def _get_credential_resolver() -> Callable[[], Any]:
    global HERMES_AGENT_DIR, resolve_xai_oauth_runtime_credentials
    if resolve_xai_oauth_runtime_credentials is not None:
        if not callable(resolve_xai_oauth_runtime_credentials):
            raise TypeError("configured credential resolver is not callable")
        return resolve_xai_oauth_runtime_credentials

    agent_dir = _resolve_hermes_agent_dir()
    _verify_directory_exists(agent_dir)
    if agent_dir not in sys.path:
        sys.path.insert(0, agent_dir)
    HERMES_AGENT_DIR = agent_dir

    mod = importlib.import_module("hermes_cli.auth")
    resolver = getattr(mod, "resolve_xai_oauth_runtime_credentials", None)
    if not callable(resolver):
        raise TypeError("hermes_cli.auth.resolve_xai_oauth_runtime_credentials not callable")
    resolve_xai_oauth_runtime_credentials = resolver
    return resolver


def _extract_connection_tokens(headers: Any) -> set[str]:
    tokens: set[str] = set()
    get_all = getattr(headers, "get_all", None)
    values: list[str] = list(get_all("Connection") or []) if callable(get_all) else []
    for raw in values:
        if type(raw) is not str:
            continue
        for part in raw.split(","):
            tok = part.strip().lower()
            if tok:
                tokens.add(tok)
    return tokens


def _validate_and_collect_request_headers(
    headers: Any,
) -> tuple[dict[str, str] | None, str | None]:
    if getattr(headers, "defects", None):
        return None, "malformed request headers"
    get_payload = getattr(headers, "get_payload", None)
    if callable(get_payload):
        payload_tail = get_payload()
        if payload_tail:
            return None, "malformed request header line"
    raw_items = list(headers.items())
    if len(raw_items) > _MAX_HEADERS_COUNT:
        return None, "too many request headers"

    total_bytes = 0
    cl_values: list[str] = []
    te_seen = False
    for k, v in raw_items:
        if type(k) is not str or type(v) is not str:
            return None, "invalid header type"
        if _HEADER_NAME_RE.match(k) is None or _has_forbidden_unicode(v):
            return None, "invalid header name or value"
        total_bytes += len(k.encode("latin-1", errors="ignore")) + len(v.encode("latin-1", errors="ignore")) + 4
        if total_bytes > _MAX_HEADER_BYTES:
            return None, "request headers exceed limit"
        lk = k.lower()
        if lk == "content-length":
            cl_values.append(v.strip())
        elif lk == "transfer-encoding":
            te_seen = True

    if te_seen and cl_values:
        return None, "conflicting Transfer-Encoding and Content-Length"
    if te_seen:
        return None, "unsupported Transfer-Encoding"
    if len(cl_values) > 1:
        return None, "duplicate Content-Length header"

    hop_by_hop = _extract_connection_tokens(headers)
    forwarded: dict[str, str] = {}
    for k, v in raw_items:
        lk = k.lower()
        if lk in _DROP_REQ or lk in hop_by_hop:
            continue
        forwarded[k] = v
    return forwarded, None


def _is_json_content_type(content_type: str | None) -> bool:
    if type(content_type) is not str or not content_type:
        return False
    media = content_type.split(";", 1)[0].strip().lower()
    return media == "application/json" or media.endswith("+json")


class _LoopbackHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = _REQUEST_QUEUE_SIZE

    def __init__(
        self,
        server_address: tuple[str, int],
        RequestHandlerClass: type,
        *,
        upstream_timeout: float = _DEFAULT_TIMEOUT,
        max_concurrent: int = _MAX_CONCURRENT_REQUESTS,
    ) -> None:
        host = _validate_bind_host(server_address[0])
        self.address_family = socket.AF_INET6 if host == "::1" else socket.AF_INET
        if type(upstream_timeout) is not float and type(upstream_timeout) is not int:
            raise ValueError("upstream_timeout must be a finite positive number")
        timeout_val = float(upstream_timeout)
        if not math.isfinite(timeout_val) or timeout_val <= 0.0 or timeout_val > _MAX_TIMEOUT_SECONDS:
            raise ValueError("upstream_timeout must be finite and positive")
        if type(max_concurrent) is not int or max_concurrent < 1:
            raise ValueError("max_concurrent must be a positive int")
        self.upstream_timeout = timeout_val
        self._conn_semaphore = threading.BoundedSemaphore(max_concurrent)
        super().__init__(server_address, RequestHandlerClass)
        bound_host = self.server_address[0]
        if not _is_loopback_ip(bound_host):
            self.server_close()
            raise RuntimeError("refusing non-loopback resolved bind address")


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    timeout = _CLIENT_READ_TIMEOUT

    def _get_upstream_timeout(self) -> float:
        candidate = getattr(self.server, "upstream_timeout", _TIMEOUT)
        if type(candidate) is float or type(candidate) is int:
            val = float(candidate)
            if math.isfinite(val) and 0.0 < val <= _MAX_TIMEOUT_SECONDS:
                return val
        return _DEFAULT_TIMEOUT

    def _acquire_slot(self) -> bool:
        sem = getattr(self.server, "_conn_semaphore", None)
        if sem is None:
            return True
        return bool(sem.acquire(blocking=False))

    def _release_slot(self) -> None:
        sem = getattr(self.server, "_conn_semaphore", None)
        if sem is not None:
            sem.release()

    def _read_request_body(self) -> tuple[bytes | None, tuple[int, str] | None]:
        raw_cl = self.headers.get("Content-Length")
        if raw_cl is None:
            return None, None
        stripped = raw_cl.strip()
        if not stripped or _ASCII_DIGITS_RE.match(stripped) is None:
            return None, (400, "invalid Content-Length")
        length = int(stripped)
        if length > _MAX_REQUEST_BYTES:
            return None, (413, "request body too large")
        if self.command == "GET" and length > 0:
            return None, (400, "GET requests must not include a body")
        if length == 0:
            return None, None

        chunks: list[bytes] = []
        remaining = length
        try:
            while remaining > 0:
                piece = self.rfile.read(min(remaining, _MAX_STREAM_CHUNK))
                if not piece:
                    return None, (400, "truncated request body")
                chunks.append(piece)
                remaining -= len(piece)
        except (socket.timeout, TimeoutError, OSError):
            return None, (408, "request body read failed or timed out")
        return b"".join(chunks), None

    def _proxy(self) -> None:
        peer = self.client_address[0] if self.client_address else ""
        if not _is_loopback_ip(peer):
            self._plain(403, "loopback clients only")
            return

        if not self._acquire_slot():
            self._plain(503, "bridge busy")
            return

        conn: http.client.HTTPSConnection | None = None
        headers_sent = False
        try:
            if self.command not in _ALLOWED_METHODS:
                self._plain(501, "unsupported method")
                return

            status_code, req_path, req_query = _validate_request_path(self.path)
            if status_code == 404:
                self._plain(404, "only /v1/* is bridged")
                return
            if status_code != 0:
                self._plain(status_code, req_path)
                return

            headers, hdr_err = _validate_and_collect_request_headers(self.headers)
            if hdr_err is not None or headers is None:
                code = 501 if hdr_err == "unsupported Transfer-Encoding" else 400
                self._plain(code, hdr_err or "invalid headers")
                return

            body, body_err = self._read_request_body()
            if body_err is not None:
                self._plain(body_err[0], body_err[1])
                return

            if body is not None and _is_json_content_type(self.headers.get("Content-Type")):
                try:
                    _parse_strict_json(body, max_bytes=_MAX_REQUEST_BYTES, max_depth=_MAX_JSON_DEPTH)
                except ValueError as exc:
                    self._plain(400, f"invalid JSON request body: {exc}")
                    return

            try:
                resolver = _get_credential_resolver()
                creds = resolver()
                api_key, host, port, base_path = _validate_credentials(creds)
            except Exception as exc:  # noqa: BLE001 — Hermes resolver raises arbitrary auth/lock errors
                self._plain(502, f"xai-oauth credential error: {type(exc).__name__}: {exc}")
                return

            suffix = req_path[len("/v1") :]
            upstream_path = f"{base_path}{suffix}"
            if req_query:
                upstream_path = f"{upstream_path}?{req_query}"
            if (
                not upstream_path.startswith("/")
                or _has_forbidden_unicode(upstream_path)
                or len(upstream_path.encode("utf-8", errors="strict")) > _MAX_REQUEST_LINE_BYTES
            ):
                self._plain(400, "constructed upstream path is invalid")
                return

            headers["Authorization"] = f"Bearer {api_key}"
            headers["Accept-Encoding"] = "identity"

            upstream_timeout = self._get_upstream_timeout()
            try:
                self.connection.settimeout(upstream_timeout)
            except OSError:
                pass

            try:
                conn = _open_upstream_connection(host, port, upstream_timeout)
                conn.request(self.command, upstream_path, body=body, headers=headers)
                resp = conn.getresponse()

                resp_status = resp.status
                if type(resp_status) is not int or resp_status < 100 or resp_status > 599:
                    self._plain(502, "xai upstream error: invalid status code")
                    return
                if 100 <= resp_status < 200:
                    self._plain(502, "xai upstream error: unexpected informational status")
                    return
                if 300 <= resp_status < 400:
                    self._plain(502, "xai upstream error: unexpected upstream redirect")
                    return

                raw_resp_headers = list(resp.getheaders())
                if len(raw_resp_headers) > _MAX_HEADERS_COUNT:
                    self._plain(502, "xai upstream error: too many response headers")
                    return
                resp_hop_by_hop: set[str] = set()
                resp_hdr_bytes = 0
                safe_resp_headers: list[tuple[str, str]] = []
                for rk, rv in raw_resp_headers:
                    if type(rk) is not str or type(rv) is not str:
                        self._plain(502, "xai upstream error: invalid response header type")
                        return
                    if _HEADER_NAME_RE.match(rk) is None or _has_forbidden_unicode(rv):
                        self._plain(502, "xai upstream error: invalid response header")
                        return
                    resp_hdr_bytes += len(rk.encode("latin-1", errors="ignore")) + len(rv.encode("latin-1", errors="ignore")) + 4
                    if resp_hdr_bytes > _MAX_HEADER_BYTES:
                        self._plain(502, "xai upstream error: response headers exceed limit")
                        return
                    if rk.lower() == "connection":
                        for part in rv.split(","):
                            tok = part.strip().lower()
                            if tok:
                                resp_hop_by_hop.add(tok)
                    safe_resp_headers.append((rk, rv))

                self.send_response(resp_status, _sanitize_reason_phrase(resp.reason))
                for rk, rv in safe_resp_headers:
                    lrk = rk.lower()
                    if lrk not in _DROP_RESP and lrk not in resp_hop_by_hop:
                        self.send_header(rk, rv)

                if resp_status in (HTTPStatus.NO_CONTENT, HTTPStatus.NOT_MODIFIED):
                    self.send_header("Connection", "close")
                    self.end_headers()
                    headers_sent = True
                    return

                # Stream through (SSE included) with chunked framing.
                self.send_header("Transfer-Encoding", "chunked")
                self.send_header("Connection", "close")
                self.end_headers()
                headers_sent = True

                total_sent = 0
                while True:
                    chunk = resp.read1(_MAX_STREAM_CHUNK)
                    if not chunk:
                        break
                    if type(chunk) is not bytes:
                        raise http.client.HTTPException("upstream returned non-bytes chunk")
                    total_sent += len(chunk)
                    if total_sent > _MAX_RESPONSE_BYTES:
                        # Abort without final chunk so downstream detects truncation.
                        self.log_message("upstream response exceeded %d bytes; aborting stream", _MAX_RESPONSE_BYTES)
                        return
                    self.wfile.write(b"%x\r\n%s\r\n" % (len(chunk), chunk))
                    self.wfile.flush()
                self.wfile.write(b"0\r\n\r\n")
                self.wfile.flush()
            except (http.client.HTTPException, ssl.SSLError, socket.timeout, TimeoutError, OSError, ValueError) as exc:
                if not headers_sent:
                    try:
                        self._plain(502, f"xai upstream error: {type(exc).__name__}: {exc}")
                    except OSError:
                        pass
                else:
                    self.log_message("upstream stream interrupted: %s: %s", type(exc).__name__, exc)
        finally:
            if conn is not None:
                try:
                    conn.close()
                except OSError:
                    pass
            self.close_connection = True
            self._release_slot()

    def _plain(self, status: int, msg: str) -> None:
        safe_status = status if (type(status) is int and 100 <= status <= 599) else 500
        safe_msg = sanitize_diagnostic(msg, max_len=_MAX_ERROR_BYTES)
        data = safe_msg.encode("utf-8", errors="replace")
        self.send_response(safe_status)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(data)
        self.close_connection = True

    def send_error(self, code: int, message: str | None = None, explain: str | None = None) -> None:
        msg = message if type(message) is str and message else HTTPStatus(code).phrase if code in HTTPStatus._value2member_map_ else "error"
        try:
            self._plain(int(code), msg)
        except OSError:
            self.close_connection = True

    do_GET = do_POST = _proxy

    def log_message(self, format: str, *args: Any) -> None:
        try:
            rendered = format % args if args else str(format)
        except (TypeError, ValueError):
            rendered = str(format)
        safe = sanitize_diagnostic(rendered, max_len=_MAX_LOG_BYTES)
        try:
            sys.stderr.write(f"{self.log_date_time_string()} {safe}\n")
            sys.stderr.flush()
        except OSError:
            pass


def main() -> None:
    global _TIMEOUT
    ap = argparse.ArgumentParser(description="Loopback SuperGrok OAuth bridge for LiteLLM")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=_parse_port_arg, default=_DEFAULT_PORT)
    args = ap.parse_args()
    try:
        host = _validate_bind_host(args.host)
        port = _validate_port(args.port)
    except ValueError as exc:
        sys.exit(sanitize_diagnostic(str(exc), max_len=_MAX_ERROR_BYTES))

    try:
        timeout = _parse_timeout_env(os.environ.get("XAI_BRIDGE_TIMEOUT"), default=_DEFAULT_TIMEOUT)
        _TIMEOUT = timeout
        _resolve_home_dir()
        _get_credential_resolver()
    except (OSError, RuntimeError, ValueError, TypeError, ImportError) as exc:
        sys.exit(sanitize_diagnostic(f"startup validation failed: {type(exc).__name__}: {exc}", max_len=_MAX_ERROR_BYTES))

    # 2026-09-27: a launchd-triggered restart once left this process alive for
    # 40+s without binding the socket or logging anything, right after a rapid
    # bootout/kill/bootstrap cycle on the same port — never reproduced in
    # isolation, so the exact cause (OS-level port-release race, resource
    # contention from another service also restarting) is unconfirmed. Retry
    # the bind with backoff instead of relying on launchd's ThrottleInterval
    # alone, so a transient collision self-heals in seconds.
    last_error: Exception | None = None
    server: _LoopbackHTTPServer | None = None
    for attempt in range(1, _MAX_BIND_ATTEMPTS + 1):
        try:
            server = _LoopbackHTTPServer((host, port), Handler, upstream_timeout=timeout)
            break
        except (OSError, RuntimeError, ValueError) as exc:
            last_error = exc
            sys.stderr.write(
                f"bind attempt {attempt}/{_MAX_BIND_ATTEMPTS} failed: "
                f"{sanitize_diagnostic(str(exc), max_len=_MAX_ERROR_BYTES)}; retrying in {attempt}s\n"
            )
            sys.stderr.flush()
            time.sleep(attempt)
    else:
        sys.exit(
            sanitize_diagnostic(
                f"giving up after {_MAX_BIND_ATTEMPTS} bind attempts: {last_error}",
                max_len=_MAX_ERROR_BYTES,
            )
        )

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
