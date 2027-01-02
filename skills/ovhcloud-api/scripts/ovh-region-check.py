#!/usr/bin/env python3
"""Diagnose which OVH API region accepts this credential. READ-ONLY: only /me is called.

"The application key is invalid" on one region and not another means the key belongs to a
different region's API, not that the rights are wrong. This tries all three endpoints and
reports each status, without printing any value.

    sudo-secretspec run --reason R -- python3 -I ovh-region-check.py
"""

from __future__ import annotations

import argparse
import hashlib
import http.client
import json
import math
import os
import re
import ssl
import sys
import time
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Sequence
from pathlib import Path
from typing import Any

ENDPOINTS = {
    "ovh-us": "https://api.us.ovhcloud.com/1.0",
    "ovh-ca": "https://ca.api.ovh.com/1.0",
    "ovh-eu": "https://eu.api.ovh.com/1.0",
}

ALLOWED_OVH_HOSTS: frozenset[str] = frozenset(
    {
        "api.us.ovhcloud.com",
        "ca.api.ovh.com",
        "eu.api.ovh.com",
    }
)

DEFAULT_TIME_TIMEOUT = 20.0
DEFAULT_ME_TIMEOUT = 30.0
MAX_TIMEOUT_SECONDS = 600.0
MAX_CRED_LEN = 256
MAX_URL_LEN = 256
MAX_REGION_LEN = 64
MAX_TIME_BYTES = 64
MIN_EPOCH_TIME = 1_000_000_000
MAX_EPOCH_TIME = 4_102_444_800
MAX_RESPONSE_BYTES = 1 * 1024 * 1024
MAX_ERROR_BYTES = 64 * 1024
MAX_ERROR_MSG_CHARS = 90
MAX_DIAG_CHARS = 2048
MAX_JSON_DEPTH = 64
MAX_JSON_NODES = 50_000
MAX_INT_DIGITS = 128
MAX_FLOAT_TOKEN_LEN = 128
_READ_CHUNK_BYTES = 65536
_EXACT_SECRET_PRE_CAP = 65_536


def _join(*parts: str) -> str:
    return "".join(parts)


_FORBIDDEN_UNICODE_CATEGORIES: frozenset[str] = frozenset(
    {"Cc", "Cf", "Cs", "Zl", "Zp"}
)
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_LONE_SURROGATE_RE = re.compile(r"[\ud800-\udfff]")
_HEX4_RE = re.compile(r"\A[0-9A-Fa-f]{4}\Z")
_EPOCH_DIGITS_RE = re.compile(r"\A[0-9]{1,12}\Z")
_PORT_RE = re.compile(r"\A[1-9][0-9]{0,4}\Z")

_OVH_HDR_APP = _join("X-", "Ovh-", "Application")
_OVH_HDR_CONSUMER = _join("X-", "Ovh-", "Consumer")
_OVH_HDR_TIMESTAMP = _join("X-", "Ovh-", "Timestamp")
_OVH_HDR_SIGNATURE = _join("X-", "Ovh-", "Signature")

_FALLBACK_MAX_LEN = 512
_FALLBACK_REDACTED = "[REDACTED]"
_UNPRINTABLE_ERRORS = (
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
_RESOLVED_SCRIPT = Path(__file__).resolve()
_BIN_DIR = (
    str(_RESOLVED_SCRIPT.parents[3] / "bin")
    if len(_RESOLVED_SCRIPT.parents) >= 4
    else ""
)

__all__ = [
    "ALLOWED_OVH_HOSTS",
    "DEFAULT_MAX_LEN",
    "ENDPOINTS",
    "MAX_DIAG_CHARS",
    "REDACTED",
    "main",
    "probe",
    "sanitize_diagnostic",
]


def _candidate_bin_dirs() -> list[str]:
    dirs: list[str] = []
    if _BIN_DIR:
        dirs.append(_BIN_DIR)
    if len(_RESOLVED_SCRIPT.parents) >= 2:
        marker = _RESOLVED_SCRIPT.parents[1] / ".skill-everywhere"
        try:
            if marker.is_file() and not marker.is_symlink():
                lines = marker.read_text(encoding="utf-8", errors="ignore").splitlines()
                first_line = lines[0].strip() if lines else ""
                if first_line.startswith("source="):
                    src_raw = first_line[len("source=") :].strip()
                    if src_raw and Path(src_raw).is_absolute():
                        src_resolved = Path(src_raw).resolve()
                        if len(src_resolved.parents) >= 2:
                            dirs.append(str(src_resolved.parents[1] / "bin"))
        except OSError:
            pass
    return dirs


_FALLBACK_QUOTED_OR_RAW = (
    r'\\"(?:\\[^"\r\n]|[^"\\\r\n])*(?:\\")?'
    r'|"(?:\\[^\r\n]|[^"\\\r\n])*\\?"?'
    r"|'(?:\\[^\r\n]|[^'\\\r\n])*\\?'?"
    r"|[^\s,;\"'&}]+"
)
_FALLBACK_BEARER_VAL = (
    r'\\"(?:\\[^"\r\n]|[^"\\\r\n])*(?:\\")?'
    r'|"(?:\\[^\r\n]|[^"\\\r\n])*\\?"?'
    r"|'(?:\\[^\r\n]|[^'\\\r\n])*\\?'?"
    r"|[^\s\"'&}]+"
)
_FALLBACK_BEARER_RE = re.compile(rf"(?i)\b(Bearer[ \t]+)({_FALLBACK_BEARER_VAL})")
_FALLBACK_KV_RE = re.compile(
    rf"""(?i)((?:token|secret|password|api[-_]?key|ovh_(?:application(?:_key|_secret)?|consumer(?:_key)?|signature)|x[-_]ovh[-_](?:application|consumer|signature))(?:\\"|["'])?[ \t]*[:=][ \t]*)({_FALLBACK_QUOTED_OR_RAW})"""
)
_FALLBACK_URI_USERINFO_RE = re.compile(
    r"(?i)(?<![a-z0-9+.-])([a-z][a-z0-9+.-]{0,15}://)[^/\s?#]+@"
)
_FALLBACK_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?:gh[pousr]_[A-Za-z0-9]{16,}|sk-[A-Za-z0-9_-]{16,}|\$1\$[0-9a-fA-F]{40})"
)


def _redact_fallback_val(match: re.Match[str]) -> str:
    prefix, val = match.group(1), match.group(2)
    if val.startswith('\\"'):
        return f'{prefix}\\"{_FALLBACK_REDACTED}\\"'
    if val.startswith('"'):
        return f'{prefix}"{_FALLBACK_REDACTED}"'
    if val.startswith("'"):
        return f"{prefix}'{_FALLBACK_REDACTED}'"
    return f"{prefix}{_FALLBACK_REDACTED}"


def _fallback_sanitize_diagnostic(
    value: object,
    *,
    max_len: int | None = _FALLBACK_MAX_LEN,
    max_bytes: int | None = None,
    single_line: bool = True,
) -> str:
    """Minimal O(N) fallback sanitizer when copied outside the repository without bin/diag_redact.py."""
    if isinstance(max_len, bool) or isinstance(max_bytes, bool):
        raise TypeError("max_len and max_bytes must be int or None, not bool")
    if (max_len is not None and max_len <= 0) or (
        max_bytes is not None and max_bytes <= 0
    ):
        return ""
    if isinstance(value, (bytes, bytearray, memoryview)):
        s = bytes(value).decode("utf-8", errors="replace")
    else:
        try:
            s = str(value)
        except _UNPRINTABLE_ERRORS:
            s = "<unprintable>"
    if "\x1b" in s:
        s = re.sub(r"\x1b\[[0-?]*[ -/]*[@-~]", "", s)
    s = s.replace("\r\n", "\n").replace("\r", "\n")
    s = re.sub(
        r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069\ud800-\udfff]",
        "",
        s,
    )
    if "://" in s and "@" in s:
        s = _FALLBACK_URI_USERINFO_RE.sub(rf"\1{_FALLBACK_REDACTED}@", s)
    if "bearer" in s.lower():
        s = _FALLBACK_BEARER_RE.sub(_redact_fallback_val, s)
    if "gh" in s or "sk-" in s or "$1$" in s:
        s = _FALLBACK_TOKEN_RE.sub(_FALLBACK_REDACTED, s)
    if ":" in s or "=" in s:
        s = _FALLBACK_KV_RE.sub(_redact_fallback_val, s)
    if single_line:
        s = re.sub(r"\s+", " ", s).strip()
    if max_len is not None and len(s) > max_len:
        s = s[: max(0, max_len - 3)] + "..." if max_len >= 3 else s[:max_len]
    if max_bytes is not None:
        enc = s.encode("utf-8", errors="replace")
        if len(enc) > max_bytes:
            if max_bytes >= 3:
                s = enc[: max_bytes - 3].decode("utf-8", errors="ignore") + "..."
            else:
                s = enc[:max_bytes].decode("utf-8", errors="ignore")
    return s


if _BIN_DIR and Path(_BIN_DIR, "diag_redact.py").is_file() and _BIN_DIR not in sys.path:
    sys.path.insert(0, _BIN_DIR)

try:
    from diag_redact import (
        DEFAULT_MAX_LEN,
        REDACTED,
    )
    from diag_redact import (
        sanitize_diagnostic as _shared_sanitize_diagnostic,
    )
except ImportError:
    DEFAULT_MAX_LEN = _FALLBACK_MAX_LEN
    REDACTED = _FALLBACK_REDACTED
    _shared_sanitize_diagnostic = _fallback_sanitize_diagnostic
    for _cand in _candidate_bin_dirs():
        if _cand != _BIN_DIR and Path(_cand, "diag_redact.py").is_file():
            if _cand not in sys.path:
                sys.path.insert(0, _cand)
            try:
                from diag_redact import (
                    DEFAULT_MAX_LEN,
                    REDACTED,
                )
                from diag_redact import (
                    sanitize_diagnostic as _shared_sanitize_diagnostic,
                )

                break
            except ImportError:
                pass


def _redact_exact_secrets(text: str, secrets: Sequence[str]) -> str:
    if not secrets:
        return text
    clean = sorted(
        {s for s in secrets if type(s) is str and s != ""},
        key=len,
        reverse=True,
    )
    for sec in clean:
        if sec not in text:
            continue
        if REDACTED in text:
            parts = text.split(REDACTED)
            text = REDACTED.join(part.replace(sec, REDACTED) for part in parts)
        else:
            text = text.replace(sec, REDACTED)
    return text


def sanitize_diagnostic(
    value: object,
    *,
    secrets: Sequence[str] = (),
    max_len: int | None = DEFAULT_MAX_LEN,
    max_bytes: int | None = None,
    single_line: bool = True,
) -> str:
    """Scrub terminal escapes/controls and redact secrets via shared bin/diag_redact.py."""
    if not secrets:
        return _shared_sanitize_diagnostic(
            value,
            max_len=max_len,
            max_bytes=max_bytes,
            single_line=single_line,
        )
    if isinstance(max_len, bool) or isinstance(max_bytes, bool):
        raise TypeError("max_len and max_bytes must be int or None, not bool")
    if (max_len is not None and max_len <= 0) or (
        max_bytes is not None and max_bytes <= 0
    ):
        return ""
    pre_max_len: int | None
    if max_len is None and max_bytes is None:
        pre_max_len = None
    else:
        pre_max_len = max(max_len or 0, max_bytes or 0, _EXACT_SECRET_PRE_CAP)
    cleaned = _shared_sanitize_diagnostic(
        value,
        max_len=pre_max_len,
        max_bytes=None,
        single_line=single_line,
    )
    redacted = _redact_exact_secrets(cleaned, secrets)
    if max_len is None and max_bytes is None:
        return redacted
    return _shared_sanitize_diagnostic(
        redacted,
        max_len=max_len,
        max_bytes=max_bytes,
        single_line=single_line,
    )


def _format_diagnostic(
    value: object,
    *,
    secrets: Sequence[str] = (),
    max_chars: int = MAX_DIAG_CHARS,
) -> str:
    return sanitize_diagnostic(
        value,
        secrets=secrets,
        max_len=max_chars,
        single_line=True,
    )


# --- Validation helpers ---


def _has_forbidden_char(raw: str) -> bool:
    if _CTRL_RE.search(raw) is not None:
        return True
    if not raw.isascii():
        for ch in raw:
            code = ord(ch)
            if (
                0xD800 <= code <= 0xDFFF
                or unicodedata.category(ch) in _FORBIDDEN_UNICODE_CATEGORIES
            ):
                return True
    return False


def _require_exact_str(
    value: object,
    name: str,
    *,
    allow_empty: bool = False,
    require_trimmed: bool = True,
    max_len: int | None = None,
) -> str:
    if type(value) is not str:
        raise ValueError(f"{name} must be an exact str")
    if not allow_empty and not value:
        raise ValueError(f"{name} must not be empty")
    if require_trimmed and value != value.strip():
        raise ValueError(f"{name} must not have leading or trailing whitespace")
    if _has_forbidden_char(value):
        raise ValueError(f"{name} contains forbidden control or format characters")
    if max_len is not None and len(value) > max_len:
        raise ValueError(f"{name} exceeds maximum length ({max_len})")
    return value


def _validate_timeout(value: object, name: str) -> float:
    if type(value) is not int and type(value) is not float:
        raise ValueError(f"{name} must be an exact int or float")
    if not math.isfinite(value) or value <= 0.0 or value > MAX_TIMEOUT_SECONDS:
        raise ValueError(f"{name} must be finite and in (0, {MAX_TIMEOUT_SECONDS}]")
    return float(value)


def _validate_credential(value: object, name: str) -> str:
    raw = _require_exact_str(
        value,
        name,
        allow_empty=False,
        require_trimmed=True,
        max_len=MAX_CRED_LEN,
    )
    if not raw.isascii() or any(ch.isspace() for ch in raw):
        raise ValueError(f"{name} must contain printable non-whitespace ASCII")
    return raw


def _validate_region_name(value: object) -> str:
    raw = _require_exact_str(
        value,
        "region",
        allow_empty=False,
        require_trimmed=True,
        max_len=MAX_REGION_LEN,
    )
    if any(ch.isspace() for ch in raw):
        raise ValueError("region must not contain whitespace")
    return raw


def _validate_base_url(base: object) -> tuple[str, str]:
    raw = _require_exact_str(
        base,
        "base",
        allow_empty=False,
        require_trimmed=True,
        max_len=MAX_URL_LEN,
    )
    if not raw.isascii() or any(ch.isspace() for ch in raw):
        raise ValueError("base URL must be non-whitespace ASCII")
    if any(ch in raw for ch in ("\\", "?", "#", ";", "@", "%")):
        raise ValueError("base URL contains forbidden URI characters")
    if not raw.startswith("https://"):
        raise ValueError("base URL must use https://")
    parsed = urllib.parse.urlsplit(raw)
    if parsed.scheme != "https":
        raise ValueError("base URL must use https://")
    if (
        parsed.username is not None
        or parsed.password is not None
        or "@" in parsed.netloc
    ):
        raise ValueError("base URL must not contain userinfo")
    netloc = parsed.netloc
    if not netloc:
        raise ValueError("base URL missing host")
    if ":" in netloc:
        host, port_s = netloc.split(":", 1)
        if ":" in port_s or _PORT_RE.fullmatch(port_s) is None or int(port_s) != 443:
            raise ValueError("base URL port must be omitted or 443")
    else:
        host = netloc
    if (
        host not in ALLOWED_OVH_HOSTS
        or parsed.hostname != host
        or parsed.port not in (None, 443)
    ):
        raise ValueError("base URL host is not an allowlisted OVH endpoint")
    if parsed.query or parsed.fragment or parsed.path != "/1.0":
        raise ValueError("base URL path must be exact /1.0")
    return raw, host


def _validate_request_url(url: str, *, expected_host: str, expected_path: str) -> str:
    raw = _require_exact_str(
        url,
        "url",
        allow_empty=False,
        require_trimmed=True,
        max_len=MAX_URL_LEN + 32,
    )
    if not raw.isascii() or any(ch.isspace() for ch in raw):
        raise ValueError("request URL must be non-whitespace ASCII")
    if any(ch in raw for ch in ("\\", "?", "#", ";", "@", "%")):
        raise ValueError("request URL contains forbidden URI characters")
    if not raw.startswith("https://"):
        raise ValueError("request URL must use https://")
    parsed = urllib.parse.urlsplit(raw)
    if (
        parsed.scheme != "https"
        or parsed.username is not None
        or parsed.password is not None
        or "@" in parsed.netloc
        or parsed.hostname != expected_host
        or expected_host not in ALLOWED_OVH_HOSTS
        or parsed.port not in (None, 443)
        or parsed.query
        or parsed.fragment
        or parsed.path != expected_path
    ):
        raise ValueError("request URL failed allowlist verification")
    return raw


# --- Strict HTTPS opener and bounded reads ---


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse all 3xx redirects so OVH auth headers are never forwarded."""

    def http_error_302(
        self, req: Any, fp: Any, code: int, msg: str, headers: Any
    ) -> Any:
        raise urllib.error.HTTPError(
            req.full_url, code, "redirect refused", headers, fp
        )

    http_error_301 = http_error_302
    http_error_303 = http_error_302
    http_error_307 = http_error_302
    http_error_308 = http_error_302

    def redirect_request(
        self,
        req: Any,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> Any:
        raise urllib.error.HTTPError(
            req.full_url, code, "redirect refused", headers, fp
        )


def _build_https_opener() -> urllib.request.OpenerDirector:
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    opener = urllib.request.OpenerDirector()
    opener.add_handler(urllib.request.HTTPSHandler(context=ctx))
    opener.add_handler(urllib.request.UnknownHandler())
    opener.add_handler(urllib.request.HTTPDefaultErrorHandler())
    opener.add_handler(_NoRedirect())
    opener.add_handler(urllib.request.HTTPErrorProcessor())
    return opener


_HTTPS_OPENER = _build_https_opener()


def _read_bounded(stream: Any, max_bytes: int, label: str) -> bytes:
    chunks: list[bytes] = []
    total = 0
    while True:
        to_read = min(_READ_CHUNK_BYTES, (max_bytes - total) + 1)
        chunk = stream.read(to_read)
        if not chunk:
            break
        if type(chunk) is not bytes:
            raise ValueError(f"{label} returned non-bytes chunk")
        total += len(chunk)
        if total > max_bytes:
            raise ValueError(f"{label} exceeds size limit ({max_bytes} bytes)")
        chunks.append(chunk)
    return b"".join(chunks)


def _parse_server_time(raw_bytes: bytes) -> int:
    text = raw_bytes.decode("utf-8", errors="strict").strip()
    if _EPOCH_DIGITS_RE.fullmatch(text) is None:
        raise ValueError("invalid OVH server time response")
    server_time = int(text)
    if not (MIN_EPOCH_TIME <= server_time <= MAX_EPOCH_TIME):
        raise ValueError("OVH server time out of valid epoch range")
    return server_time


# --- Strict iterative O(N) JSON pre-parse gate ---


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"non-finite JSON constant: {_format_diagnostic(token)}")


def _parse_finite_float(token: str) -> float:
    if len(token) > MAX_FLOAT_TOKEN_LEN:
        raise ValueError("JSON float token exceeds length limit")
    val = float(token)
    if not math.isfinite(val):
        raise ValueError("non-finite float in JSON")
    return val


def _parse_bounded_int(token: str) -> int:
    digits = token.removeprefix("-")
    if len(digits) > MAX_INT_DIGITS:
        raise ValueError("JSON integer exceeds maximum digit limit")
    return int(token)


def _no_dup_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, val in pairs:
        if type(key) is not str:
            raise ValueError("JSON object key must be str")
        if key in obj:
            raise ValueError("duplicate key in JSON object")
        obj[key] = val
    return obj


def _scan_json_string(raw: str, start: int) -> int:
    length = len(raw)
    i = start + 1
    while i < length:
        ch = raw[i]
        if ord(ch) < 0x20:
            raise ValueError("control character in JSON string")
        if ch == '"':
            return i + 1
        if ch == "\\":
            i += 1
            if i >= length:
                raise ValueError("unterminated escape in JSON string")
            esc = raw[i]
            if esc in ('"', "\\", "/", "b", "f", "n", "r", "t"):
                i += 1
                continue
            if esc == "u":
                hx = raw[i + 1 : i + 5]
                if not _HEX4_RE.match(hx):
                    raise ValueError("invalid unicode escape in JSON string")
                cp = int(hx, 16)
                if 0xDC00 <= cp <= 0xDFFF:
                    raise ValueError("lone low surrogate in JSON string")
                if 0xD800 <= cp <= 0xDBFF:
                    if raw[i + 5 : i + 7] != "\\u":
                        raise ValueError("lone high surrogate in JSON string")
                    hx2 = raw[i + 7 : i + 11]
                    if not _HEX4_RE.match(hx2):
                        raise ValueError("invalid surrogate pair in JSON string")
                    cp2 = int(hx2, 16)
                    if not (0xDC00 <= cp2 <= 0xDFFF):
                        raise ValueError("lone high surrogate in JSON string")
                    i += 11
                    continue
                i += 5
                continue
            raise ValueError("invalid escape sequence in JSON string")
        i += 1
    raise ValueError("unterminated JSON string")


def _preparse_json_gate(
    raw: str,
    *,
    max_bytes: int = MAX_RESPONSE_BYTES,
    max_depth: int = MAX_JSON_DEPTH,
    max_nodes: int = MAX_JSON_NODES,
) -> None:
    if type(raw) is not str:
        raise ValueError("JSON input must be exact str")
    if len(raw) > max_bytes:
        raise ValueError("JSON input exceeds byte limit")
    if _LONE_SURROGATE_RE.search(raw) is not None:
        raise ValueError("JSON input contains lone surrogate")
    encoded = raw.encode("utf-8", errors="strict")
    if len(encoded) > max_bytes:
        raise ValueError("JSON input exceeds byte limit")

    length = len(raw)
    i = 0
    nodes = 0
    stack: list[str] = []

    while i < length:
        ch = raw[i]
        if ch in (" ", "\t", "\r", "\n"):
            i += 1
            continue
        if ch == "{":
            nodes += 1
            if nodes > max_nodes:
                raise ValueError("JSON exceeds node limit")
            stack.append("{")
            if len(stack) > max_depth:
                raise ValueError("JSON exceeds depth limit")
            i += 1
            continue
        if ch == "[":
            nodes += 1
            if nodes > max_nodes:
                raise ValueError("JSON exceeds node limit")
            stack.append("[")
            if len(stack) > max_depth:
                raise ValueError("JSON exceeds depth limit")
            i += 1
            continue
        if ch == "}":
            if not stack or stack[-1] != "{":
                raise ValueError("mismatched '}' in JSON")
            stack.pop()
            i += 1
            continue
        if ch == "]":
            if not stack or stack[-1] != "[":
                raise ValueError("mismatched ']' in JSON")
            stack.pop()
            i += 1
            continue
        if ch in (":", ","):
            i += 1
            continue
        if ch == '"':
            nodes += 1
            if nodes > max_nodes:
                raise ValueError("JSON exceeds node limit")
            i = _scan_json_string(raw, i)
            continue
        if ch == "-" or ("0" <= ch <= "9"):
            nodes += 1
            if nodes > max_nodes:
                raise ValueError("JSON exceeds node limit")
            j = i + 1 if ch == "-" else i
            int_start = j
            while j < length and "0" <= raw[j] <= "9":
                j += 1
            if j == int_start:
                raise ValueError("invalid number in JSON")
            if j - int_start > MAX_INT_DIGITS:
                raise ValueError("JSON integer exceeds maximum digit limit")
            if j - int_start > 1 and raw[int_start] == "0":
                raise ValueError("leading zero in JSON number")
            if j < length and raw[j] == ".":
                j += 1
                frac_start = j
                while j < length and "0" <= raw[j] <= "9":
                    j += 1
                if j == frac_start:
                    raise ValueError("invalid fractional number in JSON")
            if j < length and raw[j] in ("e", "E"):
                j += 1
                if j < length and raw[j] in ("+", "-"):
                    j += 1
                exp_start = j
                while j < length and "0" <= raw[j] <= "9":
                    j += 1
                if j == exp_start:
                    raise ValueError("invalid exponent in JSON")
                exp_digits = raw[exp_start:j].lstrip("0") or "0"
                if len(exp_digits) > 4:
                    raise ValueError("JSON float exponent exceeds limit")
            if j - i > MAX_FLOAT_TOKEN_LEN and (
                "." in raw[i:j] or "e" in raw[i:j] or "E" in raw[i:j]
            ):
                raise ValueError("JSON float token exceeds length limit")
            i = j
            continue
        if raw.startswith("true", i):
            nodes += 1
            if nodes > max_nodes:
                raise ValueError("JSON exceeds node limit")
            i += 4
            continue
        if raw.startswith("false", i):
            nodes += 1
            if nodes > max_nodes:
                raise ValueError("JSON exceeds node limit")
            i += 5
            continue
        if raw.startswith("null", i):
            nodes += 1
            if nodes > max_nodes:
                raise ValueError("JSON exceeds node limit")
            i += 4
            continue
        if raw.startswith(("NaN", "Infinity", "-Infinity"), i):
            raise ValueError("non-finite constant in JSON")
        raise ValueError("invalid token in JSON")
    if stack:
        raise ValueError("unclosed container in JSON")
    if nodes == 0:
        raise ValueError("empty JSON input")


def _strict_json_loads(
    raw: str,
    *,
    max_bytes: int = MAX_RESPONSE_BYTES,
    max_depth: int = MAX_JSON_DEPTH,
    max_nodes: int = MAX_JSON_NODES,
) -> Any:
    _preparse_json_gate(
        raw, max_bytes=max_bytes, max_depth=max_depth, max_nodes=max_nodes
    )
    return json.loads(
        raw,
        object_pairs_hook=_no_dup_keys,
        parse_constant=_reject_json_constant,
        parse_float=_parse_finite_float,
        parse_int=_parse_bounded_int,
    )


# --- Core probe and CLI ---


def probe(
    name: str,
    base: str,
    ak: str,
    as_: str,
    ck: str,
    *,
    time_timeout: float = DEFAULT_TIME_TIMEOUT,
    me_timeout: float = DEFAULT_ME_TIMEOUT,
) -> str:
    _validate_region_name(name)
    validated_base, host = _validate_base_url(base)
    validated_ak = _validate_credential(ak, "OVH_APPLICATION_KEY")
    validated_as = _validate_credential(as_, "OVH_APPLICATION_SECRET")
    validated_ck = _validate_credential(ck, "OVH_CONSUMER_KEY")
    t_timeout = _validate_timeout(time_timeout, "time_timeout")
    m_timeout = _validate_timeout(me_timeout, "me_timeout")

    time_url = _validate_request_url(
        f"{validated_base}/auth/time",
        expected_host=host,
        expected_path="/1.0/auth/time",
    )
    # Unauthenticated time call first: proves reachability separately from auth.
    try:
        with _HTTPS_OPENER.open(time_url, timeout=t_timeout) as r:
            raw_time = _read_bounded(r, MAX_TIME_BYTES, "auth/time response")
        delta = _parse_server_time(raw_time) - int(time.time())
    except urllib.error.HTTPError as e:
        try:
            e.close()
        except OSError:
            pass
        return f"unreachable ({type(e).__name__})"
    except (
        urllib.error.URLError,
        http.client.HTTPException,
        OSError,
        UnicodeError,
        ValueError,
    ) as e:
        return f"unreachable ({type(e).__name__})"

    now = str(int(time.time()) + delta)
    url = _validate_request_url(
        f"{validated_base}/me",
        expected_host=host,
        expected_path="/1.0/me",
    )
    sig = (
        "$1$"
        + hashlib.sha1(
            f"{validated_as}+{validated_ck}+GET+{url}++{now}".encode()
        ).hexdigest()
    )
    cred_tuple = (validated_ak, validated_as, validated_ck, sig)

    req = urllib.request.Request(url, method="GET")
    req.add_header(_OVH_HDR_APP, validated_ak)
    req.add_header(_OVH_HDR_CONSUMER, validated_ck)
    req.add_header(_OVH_HDR_TIMESTAMP, now)
    req.add_header(_OVH_HDR_SIGNATURE, sig)
    try:
        with _HTTPS_OPENER.open(req, timeout=m_timeout) as r:
            raw_body = _read_bounded(r, MAX_RESPONSE_BYTES, "/me response")
        body_text = raw_body.decode("utf-8", errors="strict")
        body = _strict_json_loads(body_text or "{}", max_bytes=MAX_RESPONSE_BYTES)
        if type(body) is not dict:
            return "failed (ValueError)"
        raw_handle = body.get("nichandle", "?")
        handle = _format_diagnostic(
            raw_handle,
            secrets=cred_tuple,
            max_chars=128,
        )
        return f"200 ACCEPTED  (account: {handle})"
    except urllib.error.HTTPError as e:
        code = e.code if type(e.code) is int else 0
        reason = e.reason if type(e.reason) is str else ""
        try:
            if 300 <= code < 400 and reason == "redirect refused":
                return f"{code} redirect refused"
            try:
                raw_detail = _read_bounded(e, MAX_ERROR_BYTES, "HTTP error body")
                detail = raw_detail.decode("utf-8", errors="replace")
            except (OSError, ValueError):
                detail = ""
        finally:
            try:
                e.close()
            except OSError:
                pass
        raw_msg: object = detail
        if detail:
            try:
                parsed_err = _strict_json_loads(detail, max_bytes=MAX_ERROR_BYTES)
                if type(parsed_err) is dict and "message" in parsed_err:
                    raw_msg = parsed_err["message"]
            except ValueError:
                raw_msg = detail
        elif reason:
            raw_msg = reason
        msg = _format_diagnostic(
            raw_msg,
            secrets=cred_tuple,
            max_chars=MAX_ERROR_MSG_CHARS,
        )
        return f"{code} {msg}"
    except (
        urllib.error.URLError,
        http.client.HTTPException,
        OSError,
        UnicodeError,
        ValueError,
    ) as e:
        return f"failed ({type(e).__name__})"


def main(argv: Sequence[str] | None = None) -> int:
    if argv is not None:
        parser = argparse.ArgumentParser(
            description="Diagnose which OVH API region accepts this credential (read-only)."
        )
        parser.parse_args(list(argv))

    try:
        ak_raw = os.environ["OVH_APPLICATION_KEY"]
        as_raw = os.environ["OVH_APPLICATION_SECRET"]
        ck_raw = os.environ["OVH_CONSUMER_KEY"]
    except KeyError as e:
        print(f"{e.args[0]} is not set", file=sys.stderr)
        return 2

    try:
        ak = _validate_credential(ak_raw, "OVH_APPLICATION_KEY")
        as_ = _validate_credential(as_raw, "OVH_APPLICATION_SECRET")
        ck = _validate_credential(ck_raw, "OVH_CONSUMER_KEY")
    except ValueError as e:
        print(_format_diagnostic(str(e)), file=sys.stderr)
        return 2

    cred_tuple = (ak, as_, ck)
    raw_endpoint = os.environ.get("OVH_ENDPOINT")
    if raw_endpoint is None:
        declared_endpoint = "(unset)"
    else:
        declared_endpoint = _format_diagnostic(
            raw_endpoint,
            secrets=cred_tuple,
            max_chars=128,
        )

    print(f"credential: AK len={len(ak)}, AS len={len(as_)}, CK len={len(ck)}")
    print(f"declared OVH_ENDPOINT={declared_endpoint}\n")
    try:
        for name, base in ENDPOINTS.items():
            print(f"  {name:8} {base:32} {probe(name, base, ak, as_, ck)}")
    except ValueError as e:
        print(_format_diagnostic(str(e), secrets=cred_tuple), file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except KeyboardInterrupt:
        sys.exit(130)
