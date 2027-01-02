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
_MAX_ERROR_BYTES = 512
_MAX_LOG_BYTES = 1024
_MAX_BIND_ATTEMPTS = 5
_REDACTED = "[REDACTED]"
_REDACTED_PEM = "[REDACTED_PEM]"

_FORBIDDEN_UNICODE_CATEGORIES: set[str] = {"Cc", "Cf", "Cs", "Zl", "Zp"}
_HEADER_NAME_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
_ASCII_DIGITS_RE = re.compile(r"^[0-9]+$")
_ASCII_FLOAT_RE = re.compile(
    r"^[+-]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?$"
)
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

_TIMEOUT: float = _DEFAULT_TIMEOUT
HERMES_AGENT_DIR: str | None = None
resolve_xai_oauth_runtime_credentials: Callable[[], Any] | None = None


def _has_forbidden_unicode(value: str) -> bool:
    for ch in value:
        if ord(ch) < 0x20 or ord(ch) == 0x7F:
            return True
        if (
            ord(ch) >= 0x80
            and unicodedata.category(ch) in _FORBIDDEN_UNICODE_CATEGORIES
        ):
            return True
    return False


def _has_lone_surrogate(value: str) -> bool:
    for ch in value:
        code = ord(ch)
        if 0xD800 <= code <= 0xDFFF:
            return True
    return False


_FALLBACK_RAW_CAP = 65536
_OVERSIZED_DIAGNOSTIC = "[diagnostic withheld: input exceeds limit]"
_FALLBACK_ELLIPSIS = "..."
_FALLBACK_UNPRINTABLE_ERRORS = (
    ArithmeticError,
    AttributeError,
    BufferError,
    EOFError,
    LookupError,
    OSError,
    RuntimeError,
    TypeError,
    UnicodeError,
    ValueError,
)

# Controls and invisible/bidi code points are dropped; CR/LS/PS become a line break
# that the single-line collapse then turns into one space.
_FALLBACK_TRANSLATE: dict[int, str | None] = {
    **dict.fromkeys(range(0x09), None),
    0x0B: None,
    0x0C: None,
    **dict.fromkeys(range(0x0E, 0x20), None),
    0x7F: None,
    **dict.fromkeys(range(0x80, 0xA0), None),
    **{cp: "\n" for cp in (0x0D, 0x2028, 0x2029)},
    **dict.fromkeys((*range(0x202A, 0x202F), *range(0x2066, 0x206A)), None),
    **dict.fromkeys(
        (0x061C, 0x200E, 0x200F, 0x2060, 0xFEFF, 0x00AD, 0x034F, 0x180E), None
    ),
    **dict.fromkeys(range(0x200B, 0x200E), None),
    **dict.fromkeys(range(0xD800, 0xE000), None),
}
_FALLBACK_ANSI_INTRODUCERS = ("\x1b", "\x90", "\x98", "\x9b", "\x9d", "\x9e", "\x9f")
def _strip_fallback_ansi(text: str) -> str:
    """Remove terminal sequences in one forward pass, preserving line boundaries."""
    pieces: list[str] = []
    i = 0
    while i < len(text):
        ch = text[i]
        i += 1
        if ch == "\x1b":
            if i == len(text):
                break
            nxt = text[i]
            if nxt in "]PX^_[":
                i += 1
                ch = {"]": "\x9d", "P": "\x90", "X": "\x98", "^": "\x9e",
                      "_": "\x9f", "[": "\x9b"}[nxt]
            else:
                i += int(" " <= nxt <= "~")
                continue
        if ch == "\x9b":
            while i < len(text) and "0" <= text[i] <= "?":
                i += 1
            while i < len(text) and " " <= text[i] <= "/":
                i += 1
            if i < len(text) and "@" <= text[i] <= "~":
                i += 1
        elif ch in "\x90\x98\x9d\x9e\x9f":
            end = "\x1b\x9c\r\n\x07" if ch == "\x9d" else "\x1b\x9c\r\n"
            while i < len(text) and text[i] not in end:
                i += 1
            if text.startswith("\x1b\\", i):
                i += 2
            elif i < len(text) and text[i] in "\x9c\x07":
                i += 1
        else:
            pieces.append(ch)
    return "".join(pieces)


_FALLBACK_WS_RE = re.compile(r"[ \t\n\u00a0\u1680\u2000-\u200a\u202f\u205f\u3000]+")
_FALLBACK_PEM_BEGIN_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----"
)
_FALLBACK_URL_AT_RE = re.compile(r"([A-Za-z][A-Za-z0-9+.-]{0,15}://)[^\s/@?#]*@")
# Runs after whitespace collapse, so a single [ =] avoids [ =]+ vs [^\s"':]* overlap on "====".
_FALLBACK_CLI_FLAG_RE = re.compile(
    r"(?i)((?<![A-Za-z0-9_-])(?:--user(?:name)?[ =]|-u[ =]?)[\"']?)[^\s\"':]*:[^\s\"']*"
)
_FALLBACK_SCHEME_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_-])(bearer|basic)([ ](?:\\?[\"'])?)[^\s\"',;\\]+"
)
_FALLBACK_KV_KEY_RE = re.compile(
    r"(?<![A-Za-z0-9_-])([A-Za-z0-9_-]{1,64})((?:\\?[\"'])?[ ]?[:=][ ]?)"
)
_FALLBACK_KV_VALUE_RE = re.compile(
    r'"(?:[^"\x5c]|\x5c.)*(?:"|\x5c?$)'
    r"|'(?:[^'\x5c]|\x5c.)*(?:'|\x5c?$)"
    r"|"
    r"\\?\"(?:[^\"\\]|\\(?!\"))*(?:\\?\")?"
    r"|\\?'(?:[^'\\]|\\(?!'))*(?:\\?')?"
    r"|(?:[A-Za-z]{3,10}[ ])?[^\s\"',;&\\]+"
)
_FALLBACK_MASKED_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(?:"
    r"sk-[A-Za-z0-9_-]{16,}"
    r"|gh[pousr]_[A-Za-z0-9]{16,}"
    r"|github_pat_[A-Za-z0-9_]{16,}"
    r"|xox[abprs]-[A-Za-z0-9-]{10,}"
    r"|AIza[A-Za-z0-9_-]{30,}"
    r"|hf_[A-Za-z0-9]{20,}"
    r"|npm_[A-Za-z0-9]{20,}"
    r"|eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}"
    r")"
)
_FALLBACK_SLACK_RE = re.compile(
    r"(hooks\.slack\.com(?:/|%2[fF])services(?:/|%2[fF]))[A-Za-z0-9/_%-]+"
)
_FALLBACK_MASKED_FIELD_PARTS: tuple[str, ...] = (
    "token",
    "secret",
    "passw",
    "pwd",
    "api_key",
    "api-key",
    "apikey",
    "authorization",
    "credential",
    "cookie",
    "private_key",
    "private-key",
    "session",
)
_FALLBACK_MASKED_FIELDS: frozenset[str] = frozenset(
    ("code", "state", "key", "auth", "sig", "signature", "next")
)
# Bridge-specific xAI API/OAuth prefix mask (not covered by shared bin/diag_redact.py).
_XAI_MASK_RE = re.compile(
    r"(?<![A-Za-z0-9_-])xai-(?!oauth-(?:bridge|refresher)\b)[A-Za-z0-9_-]{12,}"
)


def _fallback_scrub_pem(text: str) -> str:
    if "PRIVATE KEY" not in text:
        return text
    out: list[str] = []
    pos = 0
    while True:
        m = _FALLBACK_PEM_BEGIN_RE.search(text, pos)
        if m is None:
            out.append(text[pos:])
            break
        out.append(text[pos : m.start()])
        out.append(_REDACTED_PEM)
        end = text.find("-----END ", m.end())
        if end < 0:
            break
        close = text.find("-----", end + len("-----END "))
        if close < 0:
            break
        pos = close + len("-----")
    return "".join(out)


def _fallback_scrub_assignments(text: str) -> str:
    out: list[str] = []
    pos = 0
    n = len(text)
    while pos < n:
        km = _FALLBACK_KV_KEY_RE.search(text, pos)
        if km is None:
            break
        name = km.group(1).lower()
        flagged = name in _FALLBACK_MASKED_FIELDS or any(
            part in name for part in _FALLBACK_MASKED_FIELD_PARTS
        )
        vm = _FALLBACK_KV_VALUE_RE.match(text, km.end()) if flagged else None
        out.append(text[pos : km.end()])
        if vm is None or vm.end() == km.end():
            # Not flagged (or no value): resume right after the separator so a nested
            # assignment inside the value is still inspected.
            pos = km.end()
            continue
        out.append(_REDACTED)
        pos = vm.end()
    out.append(text[pos:])
    return "".join(out)


def _fallback_cut_atomic(text: str, cut: int) -> str:
    """Cut at ``cut`` without ever leaving half of a ``[REDACTED...]`` marker behind."""
    head = text[:cut]
    open_idx = head.rfind("[")
    if (
        open_idx >= 0
        and "]" not in head[open_idx:]
        and text.startswith((_REDACTED, _REDACTED_PEM), open_idx)
    ):
        return head[:open_idx]
    return head


def _fallback_coerce(value: object) -> str:
    if type(value) is str:
        return value
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).decode("utf-8", errors="replace")
    if isinstance(value, memoryview):
        try:
            raw_bytes = value.tobytes()
        except _FALLBACK_UNPRINTABLE_ERRORS:
            return "<unprintable>"
        return raw_bytes.decode("utf-8", errors="replace")
    try:
        coerced = str(value)
        return coerced if type(coerced) is str else str.__str__(coerced)
    except _FALLBACK_UNPRINTABLE_ERRORS:
        return "<unprintable>"


def _bounded_diagnostic_text(value: object) -> str:
    """Withhold oversized input without retaining a prefix or decoding large buffers."""
    if isinstance(value, memoryview):
        try:
            if value.nbytes > _FALLBACK_RAW_CAP:
                return _OVERSIZED_DIAGNOSTIC
        except ValueError:
            return "<unprintable>"
    elif isinstance(value, (str, bytes, bytearray)) and len(value) > _FALLBACK_RAW_CAP:
        return _OVERSIZED_DIAGNOSTIC
    raw = _fallback_coerce(value)
    return _OVERSIZED_DIAGNOSTIC if len(raw) > _FALLBACK_RAW_CAP else raw


def _fallback_sanitize_diagnostic(value: object, *, max_len: int | None = None) -> str:
    """Standalone O(N) sanitizer for when ``bin/diag_redact.py`` is not importable."""
    if value is None:
        return ""
    if isinstance(max_len, bool) or (max_len is not None and type(max_len) is not int):
        raise TypeError("max_len must be int or None")
    if max_len is not None and max_len <= 0:
        return ""
    raw = _bounded_diagnostic_text(value)
    text = raw.replace("\r\n", "\n")
    if any(c in text for c in _FALLBACK_ANSI_INTRODUCERS):
        text = _strip_fallback_ansi(text)
    text = text.translate(_FALLBACK_TRANSLATE)
    text = _FALLBACK_WS_RE.sub(" ", text).strip()
    text = _fallback_scrub_pem(text)
    if "://" in text and "@" in text:
        text = _FALLBACK_URL_AT_RE.sub(rf"\1{_REDACTED}@", text)
    lower = text.lower()
    if ":" in text and ("--user" in lower or "-u" in text):
        text = _FALLBACK_CLI_FLAG_RE.sub(rf"\1{_REDACTED}", text)
    if ":" in text or "=" in text:
        text = _fallback_scrub_assignments(text)
    if "bearer" in lower or "basic" in lower:
        text = _FALLBACK_SCHEME_RE.sub(rf"\1\2{_REDACTED}", text)
    text = _FALLBACK_MASKED_RE.sub(_REDACTED, text)
    text = _FALLBACK_SLACK_RE.sub(rf"\1{_REDACTED}", text)
    if "xai-" in text:
        text = _XAI_MASK_RE.sub(_REDACTED, text)
    if max_len is not None and len(text) > max_len:
        if max_len <= len(_FALLBACK_ELLIPSIS):
            return _fallback_cut_atomic(text, max_len)
        return (
            _fallback_cut_atomic(text, max_len - len(_FALLBACK_ELLIPSIS))
            + _FALLBACK_ELLIPSIS
        )
    return text


def _load_shared_sanitizer() -> Callable[..., str] | None:
    """Import ``bin/diag_redact.py`` from this script's own directory (symlinks resolved)."""
    try:
        bin_dir = os.path.dirname(os.path.realpath(os.path.abspath(__file__)))
    except (OSError, ValueError):
        return None
    if not os.path.isfile(os.path.join(bin_dir, "diag_redact.py")):
        return None
    if bin_dir not in sys.path:
        sys.path.insert(0, bin_dir)
    try:
        from diag_redact import sanitize_diagnostic as shared
    except ImportError:
        return None
    return shared


_shared_sanitize_diagnostic: Callable[..., str] | None = _load_shared_sanitizer()


def sanitize_diagnostic(value: Any, *, max_len: int | None = None) -> str:
    """Redact and bound diagnostic text via shared ``bin/diag_redact.py`` (standalone fallback)."""
    if value is None:
        return ""
    if isinstance(max_len, bool) or (max_len is not None and type(max_len) is not int):
        raise TypeError("max_len must be int or None")
    if max_len is not None and max_len <= 0:
        return ""
    shared = _shared_sanitize_diagnostic
    if shared is None:
        return _fallback_sanitize_diagnostic(value, max_len=max_len)
    out = shared(_bounded_diagnostic_text(value), max_len=None, single_line=True)
    out = _fallback_scrub_assignments(out)
    if "xai-" in out:
        out = _XAI_MASK_RE.sub(_REDACTED, out)
    if max_len is not None and len(out) > max_len:
        out = shared(out, max_len=max_len, single_line=True)
    return out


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
        raise ValueError(
            "invalid HERMES_AGENT_DIR: empty or leading/trailing whitespace"
        )
    if _has_forbidden_unicode(raw):
        raise ValueError(
            "invalid HERMES_AGENT_DIR: forbidden control or Unicode character"
        )
    if raw == "~" or raw.startswith("~/"):
        home = _resolve_home_dir(source)
        expanded = home if raw == "~" else os.path.join(home, raw[2:])
        return _validate_env_dir("HERMES_AGENT_DIR", expanded)
    if raw.startswith("~"):
        raise ValueError(
            "invalid HERMES_AGENT_DIR: tilde user expansion is not permitted"
        )
    return _validate_env_dir("HERMES_AGENT_DIR", raw)


def _parse_timeout_env(raw: object, *, default: float = _DEFAULT_TIMEOUT) -> float:
    if raw is None:
        return default
    if type(raw) is not str:
        raise ValueError("invalid XAI_BRIDGE_TIMEOUT: expected exact str")
    if _has_forbidden_unicode(raw):
        raise ValueError(
            "invalid XAI_BRIDGE_TIMEOUT: forbidden control or Unicode character"
        )
    stripped = raw.strip()
    if not stripped or len(stripped) > 64 or _ASCII_FLOAT_RE.match(stripped) is None:
        raise ValueError("invalid XAI_BRIDGE_TIMEOUT: malformed number")
    val = float(stripped)
    if not math.isfinite(val) or val <= 0.0 or val > _MAX_TIMEOUT_SECONDS:
        raise ValueError(
            f"invalid XAI_BRIDGE_TIMEOUT: must be finite in (0, {_MAX_TIMEOUT_SECONDS}]"
        )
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
    if (
        type(raw) is not str
        or _has_forbidden_unicode(raw)
        or _ASCII_DIGITS_RE.match(raw) is None
    ):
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


def _reject_json_constant(literal: str) -> Any:
    raise ValueError(f"non-finite JSON constant rejected: {literal}")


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
    if (
        _has_forbidden_unicode(base_url)
        or any(ch.isspace() for ch in base_url)
        or "\\" in base_url
    ):
        raise ValueError("credential base_url contains invalid characters")

    parsed = urllib.parse.urlsplit(base_url)
    if parsed.scheme != "https":
        raise ValueError("credential base_url must use https scheme")
    if (
        parsed.username is not None
        or parsed.password is not None
        or "@" in parsed.netloc
    ):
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
                raise ValueError(
                    "credential base_url path contains forbidden characters"
                )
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


def _open_upstream_connection(
    host: str, port: int, timeout: float
) -> http.client.HTTPSConnection:
    return http.client.HTTPSConnection(
        host,
        port=port,
        timeout=timeout,
        context=_create_tls_context(),
    )


def _verify_directory_exists(path: str) -> None:
    flags = (
        os.O_RDONLY
        | getattr(os, "O_DIRECTORY", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise RuntimeError(
            f"HERMES_AGENT_DIR is not an accessible directory: {exc}"
        ) from exc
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
        raise TypeError(
            "hermes_cli.auth.resolve_xai_oauth_runtime_credentials not callable"
        )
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
    content_type_seen = False
    for k, v in raw_items:
        if type(k) is not str or type(v) is not str:
            return None, "invalid header type"
        if _HEADER_NAME_RE.match(k) is None or _has_forbidden_unicode(v):
            return None, "invalid header name or value"
        total_bytes += (
            len(k.encode("latin-1", errors="ignore"))
            + len(v.encode("latin-1", errors="ignore"))
            + 4
        )
        if total_bytes > _MAX_HEADER_BYTES:
            return None, "request headers exceed limit"
        lk = k.lower()
        if lk == "content-length":
            cl_values.append(v.strip())
        elif lk == "transfer-encoding":
            te_seen = True
        elif lk == "content-type":
            if content_type_seen:
                return None, "duplicate Content-Type header"
            content_type_seen = True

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
        if (
            not math.isfinite(timeout_val)
            or timeout_val <= 0.0
            or timeout_val > _MAX_TIMEOUT_SECONDS
        ):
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

        if self.command == "GET" and self.path == "/":
            self._plain(404, "only /v1/* is bridged")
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

            if body is not None and _is_json_content_type(
                self.headers.get("Content-Type")
            ):
                try:
                    _parse_strict_json(
                        body, max_bytes=_MAX_REQUEST_BYTES, max_depth=_MAX_JSON_DEPTH
                    )
                except ValueError as exc:
                    self._plain(400, f"invalid JSON request body: {exc}")
                    return

            try:
                resolver = _get_credential_resolver()
                creds = resolver()
                api_key, host, port, base_path = _validate_credentials(creds)
            except Exception as exc:  # noqa: BLE001 — Hermes resolver raises arbitrary auth/lock errors
                self._plain(
                    502, f"xai-oauth credential error: {type(exc).__name__}: {exc}"
                )
                return

            suffix = req_path[len("/v1") :]
            upstream_path = f"{base_path}{suffix}"
            if req_query:
                upstream_path = f"{upstream_path}?{req_query}"
            if (
                not upstream_path.startswith("/")
                or _has_forbidden_unicode(upstream_path)
                or len(upstream_path.encode("utf-8", errors="strict"))
                > _MAX_REQUEST_LINE_BYTES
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
                if (
                    type(resp_status) is not int
                    or resp_status < 100
                    or resp_status > 599
                ):
                    self._plain(502, "xai upstream error: invalid status code")
                    return
                if 100 <= resp_status < 200:
                    self._plain(
                        502, "xai upstream error: unexpected informational status"
                    )
                    return
                if 300 <= resp_status < 400 and resp_status != HTTPStatus.NOT_MODIFIED:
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
                        self._plain(
                            502, "xai upstream error: invalid response header type"
                        )
                        return
                    if _HEADER_NAME_RE.match(rk) is None or _has_forbidden_unicode(rv):
                        self._plain(502, "xai upstream error: invalid response header")
                        return
                    resp_hdr_bytes += (
                        len(rk.encode("latin-1", errors="ignore"))
                        + len(rv.encode("latin-1", errors="ignore"))
                        + 4
                    )
                    if resp_hdr_bytes > _MAX_HEADER_BYTES:
                        self._plain(
                            502, "xai upstream error: response headers exceed limit"
                        )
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
                        if any(ch in rk or ch in rv for ch in ("\r", "\n")):
                            continue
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
                        raise http.client.HTTPException(
                            "upstream returned non-bytes chunk"
                        )
                    total_sent += len(chunk)
                    if total_sent > _MAX_RESPONSE_BYTES:
                        # Abort without final chunk so downstream detects truncation.
                        self.log_message(
                            "upstream response exceeded %d bytes; aborting stream",
                            _MAX_RESPONSE_BYTES,
                        )
                        return
                    self.wfile.write(b"%x\r\n%s\r\n" % (len(chunk), chunk))
                    self.wfile.flush()
                self.wfile.write(b"0\r\n\r\n")
                self.wfile.flush()
            except (
                http.client.HTTPException,
                ssl.SSLError,
                socket.timeout,
                TimeoutError,
                OSError,
                ValueError,
            ) as exc:
                if not headers_sent:
                    self.log_message(
                        "xai upstream error: %s: %s", type(exc).__name__, exc
                    )
                    try:
                        self._plain(
                            502, f"xai upstream error: {type(exc).__name__}: {exc}"
                        )
                    except OSError as write_exc:
                        self.log_message("failed to send 502 response: %s", write_exc)
                else:
                    self.log_message(
                        "upstream stream interrupted: %s: %s", type(exc).__name__, exc
                    )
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
        if self.command != "HEAD":
            self.wfile.write(data)
        self.close_connection = True

    def send_error(
        self, code: int, message: str | None = None, explain: str | None = None
    ) -> None:
        msg = (
            message
            if type(message) is str and message
            else HTTPStatus(code).phrase
            if code in HTTPStatus._value2member_map_
            else "error"
        )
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
    ap = argparse.ArgumentParser(
        description="Loopback SuperGrok OAuth bridge for LiteLLM"
    )
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=_parse_port_arg, default=_DEFAULT_PORT)
    args = ap.parse_args()
    try:
        host = _validate_bind_host(args.host)
        port = _validate_port(args.port)
    except ValueError as exc:
        sys.exit(sanitize_diagnostic(str(exc), max_len=_MAX_ERROR_BYTES))

    try:
        timeout = _parse_timeout_env(
            os.environ.get("XAI_BRIDGE_TIMEOUT"), default=_DEFAULT_TIMEOUT
        )
        _TIMEOUT = timeout
        _resolve_home_dir()
        _get_credential_resolver()
    except (OSError, RuntimeError, ValueError, TypeError, ImportError) as exc:
        sys.exit(
            sanitize_diagnostic(
                f"startup validation failed: {type(exc).__name__}: {exc}",
                max_len=_MAX_ERROR_BYTES,
            )
        )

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
            server = _LoopbackHTTPServer(
                (host, port), Handler, upstream_timeout=timeout
            )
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
