#!/usr/bin/env python3
"""Batched GraphQL checker for third-party GitHub issues and Discussions.

Replaces the per-issue GitHub Actions matrix (which broke once tracked issues
exceeded GitHub's 256-job matrix cap and used unauthenticated curl) with a
single-job batched GraphQL sweep (~50 entries per request).

Reads `.github/tracked-issues.json` and an optional previous state JSON file,
writes the updated state JSON (preserving prior state for any entry whose fetch
failed so transient errors never poison the baseline), and optionally emits
HTML notification chunks suitable for `.github/actions/inbox-send`.
"""

from __future__ import annotations

import argparse
import html
import ipaddress
import json
import math
import os
import re
import secrets
import stat
import subprocess
import sys
import unicodedata
from pathlib import Path
from urllib.parse import unquote

REPO_RE = re.compile(r"\A[A-Za-z0-9._-]+/[A-Za-z0-9._-]+\Z")
_ASCII_DIGITS_RE = re.compile(r"\A[0-9]+\Z")
_LONE_SURROGATE_RE = re.compile(r"[\ud800-\udfff]")
_JSON_PRESCAN_RE = re.compile(r'\\.|"|[\[\]{}]|[^\s\[\]{}:,"\\]+', re.DOTALL)
_HAS_ANSI_RE = re.compile(r"[\x1b\x80-\x9f]")
_HOST_LABEL_RE = re.compile(r"\A[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\Z")
_SCHEME_CHARS = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+.-"
)
_ALPHA_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz")
_URL_STOP_CHARS = frozenset(" \t\r\n\"'`<>")
_QUERY_STOP_CHARS = frozenset(" \t\r\n\"'`<>()[]{},")
_QUERY_DELIMS = frozenset("?#&;")
_SECRET_QUERY_KEYS = frozenset(
    {
        "access_token",
        "api_key",
        "apikey",
        "auth",
        "authorization",
        "client_secret",
        "code",
        "credential",
        "credentials",
        "id_token",
        "key",
        "pass",
        "passwd",
        "password",
        "private_token",
        "refresh_token",
        "secret",
        "sig",
        "signature",
        "token",
        "x_amz_credential",
        "x_amz_security_token",
        "x_amz_signature",
        "x_api_key",
        "x_auth_token",
        "x_goog_signature",
    }
)
_DROP_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})
_DARWIN_ROOT_SYMLINKS = frozenset({"var", "tmp", "etc"})

BATCH_SIZE = 50
TELEGRAM_CHUNK_LIMIT = 3800
DEFAULT_TIMEOUT_SECONDS = 60.0
MAX_JSON_BYTES = 8 * 1024 * 1024
MAX_JSON_DEPTH = 64
MAX_JSON_NODES = 100_000
MAX_INT_DIGITS = 4300
MAX_INT_BITS = 14284
MAX_ISSUE_NUMBER = 2_147_483_647
MAX_REPO_SEGMENT_LEN = 100
MAX_STDERR_LEN = 500
MAX_ERROR_SCAN_CHARS = 65_536
MAX_SCHEME_LEN = 64
MAX_HOSTNAME_LEN = 253
MAX_HOST_PORT_LEN = 261
_READ_CHUNK_BYTES = 65536
_TEMP_CREATE_ATTEMPTS = 16


def _safe_close(fd: int) -> None:
    try:
        os.close(fd)
    except OSError:
        pass


def _validate_positive_int(value: object, name: str) -> int:
    if type(value) is not int or value <= 0:
        raise ValueError(f"{name} must be a positive non-bool int, got {value!r}")
    return value


def _validate_timeout(timeout: object) -> float:
    if type(timeout) not in (int, float):
        raise ValueError(f"timeout must be positive and finite, got {timeout!r}")
    try:
        val = float(timeout)
    except (OverflowError, ValueError, TypeError) as exc:
        raise ValueError("timeout must be positive and finite") from exc
    if not math.isfinite(val) or val <= 0:
        raise ValueError(f"timeout must be positive and finite, got {timeout!r}")
    return val


def _validate_repo(value: object) -> tuple[str, str, str]:
    if type(value) is not str or not REPO_RE.fullmatch(value):
        raise ValueError(f"invalid repo {value!r}")
    owner, name = value.split("/", 1)
    if (
        owner in ("", ".", "..")
        or name in ("", ".", "..")
        or len(owner) > MAX_REPO_SEGMENT_LEN
        or len(name) > MAX_REPO_SEGMENT_LEN
    ):
        raise ValueError(f"invalid repo {value!r}")
    return value, owner, name


def _validate_number(value: object) -> int:
    if type(value) is int:
        number = value
    elif (
        type(value) is str
        and 0 < len(value) <= 10
        and _ASCII_DIGITS_RE.fullmatch(value)
        and not value.startswith("0")
    ):
        # `.github/tracked-issues.json` (written by sync_tracked_issues.py) stores
        # issue numbers as strict ASCII decimal strings like "54".
        number = int(value)
    else:
        raise ValueError(f"invalid issue number {value!r}")
    if number <= 0 or number > MAX_ISSUE_NUMBER:
        raise ValueError(f"invalid issue number {value!r}")
    return number


def _validate_kind(entry: dict) -> str:
    raw_kind = entry.get("type")
    if raw_kind is None:
        return "issue"
    if type(raw_kind) is not str or raw_kind != raw_kind.strip():
        raise ValueError(f"invalid entry type {raw_kind!r}")
    kind = raw_kind.lower()
    if kind not in ("issue", "discussion"):
        raise ValueError(f"invalid entry type {raw_kind!r}")
    return kind


def _validate_entry(entry: object) -> tuple[str, str, str, int, str]:
    if type(entry) is not dict or not entry:
        raise ValueError("entry must be a non-empty dict")
    repo, owner, name = _validate_repo(entry.get("repo"))
    number = _validate_number(entry.get("number"))
    kind = _validate_kind(entry)
    return repo, owner, name, number, kind


def _entry_key(entry: dict) -> str:
    repo, _owner, _name, number, kind = _validate_entry(entry)
    return f"{kind}:{repo}#{number}"


def _strip_ansi(text: str) -> str:
    if not _HAS_ANSI_RE.search(text):
        return text
    out: list[str] = []
    n = len(text)
    i = 0
    while i < n:
        ch = text[i]
        code = ord(ch)
        if code == 0x1B:
            i += 1
            if i >= n:
                break
            nxt = ord(text[i])
            if nxt == 0x5B:  # CSI: ESC [
                i += 1
                while i < n and 0x30 <= ord(text[i]) <= 0x3F:
                    i += 1
                while i < n and 0x20 <= ord(text[i]) <= 0x2F:
                    i += 1
                if i < n and 0x40 <= ord(text[i]) <= 0x7E:
                    i += 1
            elif nxt == 0x5D:  # OSC: ESC ]
                i += 1
                while i < n:
                    c = ord(text[i])
                    if c in (0x07, 0x9C):
                        i += 1
                        break
                    if c in (0x0A, 0x0D):
                        break
                    if c == 0x1B and i + 1 < n and text[i + 1] == "\\":
                        i += 2
                        break
                    i += 1
            elif nxt in (0x50, 0x58, 0x5E, 0x5F):  # DCS/SOS/PM/APC
                i += 1
                while i < n:
                    c = ord(text[i])
                    if c == 0x9C:
                        i += 1
                        break
                    if c in (0x0A, 0x0D):
                        break
                    if c == 0x1B and i + 1 < n and text[i + 1] == "\\":
                        i += 2
                        break
                    i += 1
            elif 0x20 <= nxt <= 0x2E:  # Intermediate ESC (skip '/' so '/path' stays)
                i += 1
                while i < n and 0x20 <= ord(text[i]) <= 0x2F:
                    i += 1
                if i < n and 0x30 <= ord(text[i]) <= 0x7E:
                    i += 1
            elif 0x30 <= nxt <= 0x7E:  # Two-byte Fp/Fe/Fs escape (e.g. ESC 7, ESC c)
                i += 1
            continue
        if 0x80 <= code <= 0x9F:
            if code == 0x9B:  # 8-bit CSI
                i += 1
                while i < n and 0x30 <= ord(text[i]) <= 0x3F:
                    i += 1
                while i < n and 0x20 <= ord(text[i]) <= 0x2F:
                    i += 1
                if i < n and 0x40 <= ord(text[i]) <= 0x7E:
                    i += 1
            elif code == 0x9D:  # 8-bit OSC
                i += 1
                while i < n:
                    c = ord(text[i])
                    if c in (0x07, 0x9C):
                        i += 1
                        break
                    if c in (0x0A, 0x0D):
                        break
                    if c == 0x1B and i + 1 < n and text[i + 1] == "\\":
                        i += 2
                        break
                    i += 1
            elif code in (0x90, 0x98, 0x9E, 0x9F):  # 8-bit DCS/SOS/PM/APC
                i += 1
                while i < n:
                    c = ord(text[i])
                    if c == 0x9C:
                        i += 1
                        break
                    if c in (0x0A, 0x0D):
                        break
                    if c == 0x1B and i + 1 < n and text[i + 1] == "\\":
                        i += 2
                        break
                    i += 1
            else:
                i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _clean_rendered_text(value: object, *, preserve_newlines: bool = False) -> str:
    text = "" if value is None else str(value)
    text = _strip_ansi(text)
    out: list[str] = []
    for ch in text:
        if preserve_newlines and ch == "\n":
            out.append(ch)
            continue
        if ch == "\x00" or unicodedata.category(ch) in _DROP_CATEGORIES:
            continue
        out.append(ch)
    return "".join(out)


def _find_scheme_start(text: str, sep_idx: int, floor: int) -> int | None:
    start = sep_idx
    bound = max(floor, sep_idx - MAX_SCHEME_LEN)
    while start > bound and text[start - 1] in _SCHEME_CHARS:
        start -= 1
    while start < sep_idx and text[start] not in _ALPHA_CHARS:
        start += 1
    if start >= sep_idx:
        return None
    return start


def _truncate_for_scan(text: str, limit: int = MAX_ERROR_SCAN_CHARS) -> str:
    if len(text) <= limit:
        return text
    cut = limit
    if not text[cut - 1].isspace() and not text[cut].isspace():
        tok_start = cut - 1
        while tok_start > 0 and not text[tok_start - 1].isspace():
            tok_start -= 1
        first_sep = text.find("://", tok_start, cut)
        if first_sep != -1:
            scheme_start = _find_scheme_start(text, first_sep, tok_start)
            if scheme_start is not None:
                return f"{text[:first_sep + 3]}[REDACTED]"
            return text[:tok_start]
    return text[:cut]


def _split_host_port(authority: str) -> tuple[str, str | None] | None:
    if authority.startswith("["):
        close_idx = authority.find("]")
        if close_idx == -1:
            return None
        host = authority[1:close_idx]
        rest = authority[close_idx + 1 :]
        if not rest:
            return host, None
        if not rest.startswith(":"):
            return None
        return host, rest[1:]
    if authority.count(":") > 1:
        return None
    if ":" in authority:
        host, port = authority.split(":", 1)
        return host, port
    return authority, None


def _is_valid_port_text(port: str) -> bool:
    if not port or len(port) > 5 or not port.isascii() or not port.isdigit():
        return False
    if port.startswith("0"):
        return False
    return 1 <= int(port) <= 65535


def _is_valid_hostname_text(host: str) -> bool:
    if not host or len(host) > MAX_HOSTNAME_LEN:
        return False
    if host.startswith(".") or host.endswith(".") or ".." in host:
        return False
    for label in host.split("."):
        if not label or len(label) > 63 or not _HOST_LABEL_RE.fullmatch(label):
            return False
    return True


def _is_qualified_host(host_port: str) -> bool:
    if not host_port or len(host_port) > MAX_HOST_PORT_LEN:
        return False
    parsed = _split_host_port(host_port)
    if parsed is None:
        return False
    host, port = parsed
    if port is not None and not _is_valid_port_text(port):
        return False
    if host_port.startswith("["):
        if "%" in host:
            return False
        try:
            ipaddress.IPv6Address(host)
        except ValueError:
            return False
        return True
    if not _is_valid_hostname_text(host):
        return False
    return "." in host or host.lower() == "localhost"


def _find_credential_at(before_qf: str, slash_idx: int) -> int:
    start = slash_idx + 1 if slash_idx >= 0 else 0
    best_qualified = -1
    search_pos = 0
    while True:
        at_idx = before_qf.find("@", search_pos)
        if at_idx == -1:
            break
        search_pos = at_idx + 1
        seg_start = at_idx + 1
        seg_end = before_qf.find("/", seg_start, seg_start + MAX_HOST_PORT_LEN + 1)
        if seg_end == -1:
            if len(before_qf) - seg_start <= MAX_HOST_PORT_LEN:
                seg_end = len(before_qf)
            else:
                continue
        candidate = before_qf[seg_start:seg_end].rstrip(",;)`")
        if _is_qualified_host(candidate):
            best_qualified = at_idx
    if best_qualified != -1:
        after_best = before_qf.find("@", best_qualified + 1)
        if after_best == -1 or (
            slash_idx >= 0
            and after_best > slash_idx
            and before_qf[after_best - 1] == "/"
        ):
            return best_qualified
    if slash_idx >= 0:
        at_path_idx = before_qf.find("/@", slash_idx)
        if at_path_idx != -1:
            cand_at = before_qf.rfind("@", start, at_path_idx)
            if cand_at != -1:
                return cand_at
            cand_auth = before_qf.rfind("@", 0, slash_idx)
            if cand_auth != -1:
                return cand_auth
    return before_qf.rfind("@")


def _analyze_url_authority(before_qf: str) -> str:
    if "@" not in before_qf:
        return before_qf
    slash_idx = before_qf.find("/")
    if slash_idx == -1:
        last_at = before_qf.rfind("@")
        return "[REDACTED]@" + before_qf[last_at + 1 :]
    auth_part = before_qf[:slash_idx]
    path_part = before_qf[slash_idx:]
    if "@" in auth_part:
        last_at_in_auth = auth_part.rfind("@")
        host_after_auth = auth_part[last_at_in_auth + 1 :]
        if "@" not in path_part:
            return "[REDACTED]@" + before_qf[last_at_in_auth + 1 :]
        if path_part.startswith("/@") and _is_qualified_host(host_after_auth):
            next_slash = path_part.find("/", 2, 2 + MAX_HOST_PORT_LEN + 1)
            if next_slash == -1:
                if len(path_part) - 2 <= MAX_HOST_PORT_LEN:
                    next_slash = len(path_part)
                else:
                    return "[REDACTED]@" + before_qf[last_at_in_auth + 1 :]
            first_path_after_at = path_part[2:next_slash].rstrip(",;)`")
            if not _is_qualified_host(first_path_after_at):
                return "[REDACTED]@" + before_qf[last_at_in_auth + 1 :]
        at_idx = _find_credential_at(before_qf, slash_idx)
        return "[REDACTED]@" + before_qf[at_idx + 1 :]
    # No '@' before the first '/': distinguish clean host[:port]/@path from
    # non-RFC slash-containing credentials such as user:pa/ss@host/path.
    parsed = _split_host_port(auth_part)
    if parsed is None:
        at_idx = _find_credential_at(before_qf, slash_idx)
        return "[REDACTED]@" + before_qf[at_idx + 1 :]
    host, port = parsed
    is_ipv6 = auth_part.startswith("[")
    if port is not None and not _is_valid_port_text(port):
        at_idx = _find_credential_at(before_qf, slash_idx)
        return "[REDACTED]@" + before_qf[at_idx + 1 :]
    if is_ipv6:
        if "%" in host:
            at_idx = _find_credential_at(before_qf, slash_idx)
            return "[REDACTED]@" + before_qf[at_idx + 1 :]
        try:
            ipaddress.IPv6Address(host)
        except ValueError:
            at_idx = _find_credential_at(before_qf, slash_idx)
            return "[REDACTED]@" + before_qf[at_idx + 1 :]
        host_qualified = True
    else:
        if not _is_valid_hostname_text(host):
            at_idx = _find_credential_at(before_qf, slash_idx)
            return "[REDACTED]@" + before_qf[at_idx + 1 :]
        host_qualified = "." in host or host.lower() == "localhost"
    at_in_path = path_part.find("@")
    seg_start = at_in_path + 1
    next_slash = path_part.find("/", seg_start, seg_start + MAX_HOST_PORT_LEN + 1)
    if next_slash == -1:
        raw_after_at = (
            path_part[seg_start:]
            if len(path_part) - seg_start <= MAX_HOST_PORT_LEN
            else ""
        )
    else:
        raw_after_at = path_part[seg_start:next_slash]
    after_at = raw_after_at.rstrip(",;)`")
    after_at_is_host = _is_qualified_host(after_at)
    starts_seg_at = path_part[at_in_path - 1] == "/"
    if not host_qualified:
        if path_part.startswith("/@") and not after_at_is_host:
            return before_qf
        at_idx = _find_credential_at(before_qf, slash_idx)
        return "[REDACTED]@" + before_qf[at_idx + 1 :]
    if port is not None and after_at_is_host:
        at_idx = _find_credential_at(before_qf, slash_idx)
        return "[REDACTED]@" + before_qf[at_idx + 1 :]
    if not starts_seg_at and after_at_is_host:
        at_idx = _find_credential_at(before_qf, slash_idx)
        return "[REDACTED]@" + before_qf[at_idx + 1 :]
    return before_qf


def _is_secret_query_key(key: str) -> bool:
    norm = key.strip()
    if not norm:
        return False
    for _ in range(2):
        if "%" not in norm:
            break
        decoded = unquote(norm)
        if decoded == norm:
            break
        norm = decoded
    return norm.lower().replace("-", "_") in _SECRET_QUERY_KEYS


def _redact_query_pairs_in_span(text: str, *, always_active: bool) -> str:
    if "=" not in text:
        return text
    if not always_active and "?" not in text and "#" not in text and "&" not in text:
        return text
    out: list[str] = []
    n = len(text)
    i = 0
    active = always_active
    while i < n:
        ch = text[i]
        if not always_active and ch in _QUERY_STOP_CHARS:
            active = False
            out.append(ch)
            i += 1
            continue
        if ch in _QUERY_DELIMS:
            if ch in ("?", "#", "&"):
                active = True
            out.append(ch)
            i += 1
            continue
        if not active:
            out.append(ch)
            i += 1
            continue
        seg_start = i
        while i < n and text[i] not in _QUERY_DELIMS:
            if not always_active and text[i] in _QUERY_STOP_CHARS:
                break
            i += 1
        seg = text[seg_start:i]
        eq_idx = seg.find("=")
        if eq_idx != -1:
            key = seg[:eq_idx]
            if _is_secret_query_key(key):
                out.append(f"{key}=[REDACTED]")
                continue
        out.append(seg)
    return "".join(out)


def _split_before_qf(body: str) -> tuple[str, str]:
    q_idx = body.find("?")
    f_idx = body.find("#")
    if q_idx == -1 and f_idx == -1:
        return body, ""
    if q_idx == -1:
        return body[:f_idx], body[f_idx:]
    if f_idx == -1:
        return body[:q_idx], body[q_idx:]
    split_idx = min(q_idx, f_idx)
    return body[:split_idx], body[split_idx:]


def _find_url_spans(text: str) -> list[tuple[int, int]]:
    spans: list[tuple[int, int]] = []
    search_pos = 0
    floor = 0
    while True:
        sep_idx = text.find("://", search_pos)
        if sep_idx == -1:
            break
        scheme_start = _find_scheme_start(text, sep_idx, floor)
        end_idx = sep_idx + 3
        if scheme_start is not None:
            spans.append((scheme_start, end_idx))
        floor = end_idx
        search_pos = end_idx
    return spans


def _find_url_stop(text: str, start: int, end: int) -> int:
    for i in range(start, end):
        if text[i] in _URL_STOP_CHARS:
            return i
    return end


def _redact_url_creds(text: str) -> str:
    spans = _find_url_spans(text)
    if not spans:
        return _redact_query_pairs_in_span(text, always_active=False)
    out: list[str] = []
    pos = 0
    in_url_query = False
    last_idx = len(spans) - 1
    for idx, (scheme_start, scheme_end) in enumerate(spans):
        if scheme_start > pos:
            gap = text[pos:scheme_start]
            out.append(_redact_query_pairs_in_span(gap, always_active=False))
            in_url_query = False
        next_start = spans[idx + 1][0] if idx < last_idx else len(text)
        body_end = _find_url_stop(text, scheme_end, next_start)
        body = text[scheme_end:body_end]
        trailing_sep = ""
        if idx < last_idx and body_end == next_start and body and body[-1] in (",", ";"):
            trailing_sep = body[-1]
            body = body[:-1]
        before_qf, qf = _split_before_qf(body)
        redacted_before = _analyze_url_authority(before_qf)
        if in_url_query:
            redacted_body = _redact_query_pairs_in_span(
                redacted_before + qf, always_active=True
            )
        elif qf:
            redacted_body = redacted_before + _redact_query_pairs_in_span(
                qf, always_active=True
            )
        else:
            redacted_body = redacted_before
        out.append(text[scheme_start:scheme_end])
        out.append(redacted_body)
        if trailing_sep:
            out.append(trailing_sep)
        pos = body_end
        in_url_query = (
            idx < last_idx
            and body_end == next_start
            and not trailing_sep
            and (in_url_query or bool(qf))
        )
    if pos < len(text):
        out.append(_redact_query_pairs_in_span(text[pos:], always_active=False))
    return "".join(out)


def _sanitize_stderr(text: object, max_len: int = MAX_STDERR_LEN) -> str:
    if type(text) is not str or not text:
        return ""
    capped = _truncate_for_scan(text, MAX_ERROR_SCAN_CHARS)
    cleaned = _strip_ansi(capped)
    chars: list[str] = []
    for ch in cleaned:
        if ch in ("\r", "\n", "\t", "\u2028", "\u2029"):
            chars.append(" ")
            continue
        if ch == "\x00" or unicodedata.category(ch) in _DROP_CATEGORIES:
            continue
        chars.append(ch)
    collapsed = _redact_url_creds(" ".join("".join(chars).split()))
    if len(collapsed) > max_len:
        if max_len <= 3:
            return collapsed[: max(0, max_len)]
        return collapsed[: max_len - 3] + "..."
    return collapsed


def _reject_json_constant(token: str) -> object:
    raise ValueError(f"non-standard JSON constant {token!r}")


def _parse_finite_float(token: str) -> float:
    value = float(token)
    if not math.isfinite(value):
        raise ValueError(f"non-finite JSON float {token!r}")
    return value


def _parse_bounded_int(token: str) -> int:
    digits = token.removeprefix("-")
    if len(digits) > MAX_INT_DIGITS:
        raise ValueError("JSON integer exceeds digit limit")
    return int(token)


def _no_dup_object_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    obj: dict[str, object] = {}
    for key, val in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key {key!r}")
        obj[key] = val
    return obj


def _prescan_json_bounds(
    text: str,
    *,
    max_depth: int = MAX_JSON_DEPTH,
    max_nodes: int = MAX_JSON_NODES,
) -> None:
    depth = 0
    nodes = 0
    in_string = False
    for match in _JSON_PRESCAN_RE.finditer(text):
        tok = match.group(0)
        if in_string:
            if tok == '"':
                in_string = False
        elif tok == '"':
            in_string = True
            nodes += 1
            if nodes > max_nodes:
                raise ValueError(f"JSON node count exceeds {max_nodes}")
        elif tok in ("[", "{"):
            depth += 1
            if depth > max_depth:
                raise ValueError(f"JSON nesting depth exceeds {max_depth}")
            nodes += 1
            if nodes > max_nodes:
                raise ValueError(f"JSON node count exceeds {max_nodes}")
        elif tok in ("]", "}"):
            if depth > 0:
                depth -= 1
        elif not tok.startswith("\\"):
            nodes += 1
            if nodes > max_nodes:
                raise ValueError(f"JSON node count exceeds {max_nodes}")


def _validate_json_tree(
    root: object,
    *,
    max_depth: int = MAX_JSON_DEPTH,
    max_nodes: int = MAX_JSON_NODES,
    check_cycles: bool = False,
) -> None:
    nodes = 0
    pending_nodes = 1
    stack: list[tuple[object, int, bool]] = [(root, 0, False)]
    active_ids: set[int] = set()

    while stack:
        value, depth, is_exit = stack.pop()
        if is_exit:
            active_ids.discard(id(value))
            continue

        pending_nodes -= 1
        nodes += 1
        if nodes > max_nodes:
            raise ValueError(f"JSON node count exceeds {max_nodes}")

        val_type = type(value)
        if val_type is str:
            if _LONE_SURROGATE_RE.search(value):
                raise ValueError("JSON contains lone surrogate code point")
        elif val_type is float:
            if not math.isfinite(value):
                raise ValueError(f"JSON contains non-finite float {value!r}")
        elif val_type is dict:
            if depth >= max_depth:
                raise ValueError(f"JSON nesting depth exceeds {max_depth}")
            if check_cycles:
                obj_id = id(value)
                if obj_id in active_ids:
                    raise ValueError("JSON contains circular reference")
                active_ids.add(obj_id)
                stack.append((value, depth, True))
            for k, v in value.items():
                if type(k) is not str or _LONE_SURROGATE_RE.search(k):
                    raise ValueError("JSON object key must be a valid str")
                nodes += 1
                if nodes + pending_nodes > max_nodes:
                    raise ValueError(f"JSON node count exceeds {max_nodes}")
                pending_nodes += 1
                stack.append((v, depth + 1, False))
        elif val_type is list:
            if depth >= max_depth:
                raise ValueError(f"JSON nesting depth exceeds {max_depth}")
            if check_cycles:
                obj_id = id(value)
                if obj_id in active_ids:
                    raise ValueError("JSON contains circular reference")
                active_ids.add(obj_id)
                stack.append((value, depth, True))
            for item in value:
                if nodes + pending_nodes >= max_nodes:
                    raise ValueError(f"JSON node count exceeds {max_nodes}")
                pending_nodes += 1
                stack.append((item, depth + 1, False))
        elif val_type is tuple:
            if not check_cycles:
                raise ValueError("unexpected JSON tuple value")
            if depth >= max_depth:
                raise ValueError(f"JSON nesting depth exceeds {max_depth}")
            obj_id = id(value)
            if obj_id in active_ids:
                raise ValueError("JSON contains circular reference")
            active_ids.add(obj_id)
            stack.append((value, depth, True))
            for item in value:
                if nodes + pending_nodes >= max_nodes:
                    raise ValueError(f"JSON node count exceeds {max_nodes}")
                pending_nodes += 1
                stack.append((item, depth + 1, False))
        elif value is None or val_type is bool:
            continue
        elif val_type is int:
            if value.bit_length() > MAX_INT_BITS:
                raise ValueError("JSON integer exceeds digit limit")
        else:
            raise ValueError(f"unsupported JSON value type {val_type.__name__}")


def _loads_strict_json_text(
    raw_text: str,
    *,
    max_bytes: int = MAX_JSON_BYTES,
    max_depth: int = MAX_JSON_DEPTH,
    max_nodes: int = MAX_JSON_NODES,
    require_dict: bool = False,
) -> object:
    if type(raw_text) is not str or len(raw_text) > max_bytes:
        raise ValueError(f"JSON input must be text <= {max_bytes} bytes")
    try:
        encoded = raw_text.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise ValueError("JSON text contains invalid Unicode") from exc
    if len(encoded) > max_bytes:
        raise ValueError(f"JSON payload exceeds {max_bytes} bytes")
    _prescan_json_bounds(raw_text, max_depth=max_depth, max_nodes=max_nodes)
    try:
        parsed = json.loads(
            raw_text,
            object_pairs_hook=_no_dup_object_pairs,
            parse_constant=_reject_json_constant,
            parse_float=_parse_finite_float,
            parse_int=_parse_bounded_int,
        )
    except (ValueError, RecursionError) as exc:
        raise ValueError(f"invalid JSON: {exc}") from exc
    _validate_json_tree(
        parsed, max_depth=max_depth, max_nodes=max_nodes, check_cycles=False
    )
    if require_dict and type(parsed) is not dict:
        raise ValueError("JSON root must be an object")
    return parsed


def _loads_strict_json_bytes(
    raw_bytes: bytes,
    *,
    max_bytes: int = MAX_JSON_BYTES,
    max_depth: int = MAX_JSON_DEPTH,
    max_nodes: int = MAX_JSON_NODES,
    require_dict: bool = False,
) -> object:
    if type(raw_bytes) is not bytes or len(raw_bytes) > max_bytes:
        raise ValueError(f"JSON payload must be bytes <= {max_bytes} bytes")
    try:
        raw_text = raw_bytes.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise ValueError("JSON bytes are not valid UTF-8") from exc
    return _loads_strict_json_text(
        raw_text,
        max_bytes=max_bytes,
        max_depth=max_depth,
        max_nodes=max_nodes,
        require_dict=require_dict,
    )


def _dumps_strict_json_bytes(
    data: object,
    *,
    sort_keys: bool = False,
    indent: int | None = None,
    ensure_ascii: bool = True,
) -> bytes:
    _validate_json_tree(
        data,
        max_depth=MAX_JSON_DEPTH,
        max_nodes=MAX_JSON_NODES,
        check_cycles=True,
    )
    serialized = (
        json.dumps(
            data,
            sort_keys=sort_keys,
            indent=indent,
            ensure_ascii=ensure_ascii,
            allow_nan=False,
        )
        + "\n"
    )
    try:
        return serialized.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise ValueError("serialized JSON contains invalid Unicode") from exc


def _validate_file_path_str(path: str | os.PathLike[str]) -> tuple[str, str]:
    path_str = os.fspath(path)
    if type(path_str) is not str or not path_str:
        raise ValueError(f"invalid file path {path_str!r}")
    if "\x00" in path_str:
        raise ValueError("file path contains NUL byte")
    if path_str.endswith(os.sep):
        raise ValueError(f"file path must not end with separator: {path_str!r}")
    if ".." in path_str.split(os.sep):
        raise ValueError(f"file path must not contain '..' segment: {path_str!r}")
    parent_str, leaf = os.path.split(path_str)
    if leaf in ("", ".", ".."):
        raise ValueError(f"invalid file name in path {path_str!r}")
    return parent_str, leaf


def _open_parent_dir_pinned(
    path: str | os.PathLike[str], *, create: bool = False
) -> tuple[int, str]:
    parent_str, leaf = _validate_file_path_str(path)
    dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    root_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC
    is_abs = os.path.isabs(parent_str)
    start = os.sep if is_abs else "."
    parts = [p for p in parent_str.split(os.sep) if p not in ("", ".")]
    if ".." in parts:
        raise ValueError(f"file path must not contain '..' segment: {parent_str!r}")

    dir_fd = os.open(start, root_flags)
    try:
        for idx, part in enumerate(parts):
            if (
                is_abs
                and idx == 0
                and sys.platform == "darwin"
                and part in _DARWIN_ROOT_SYMLINKS
            ):
                lstat_res = os.lstat(part, dir_fd=dir_fd)
                if stat.S_ISLNK(lstat_res.st_mode):
                    expected_rel = f"private{os.sep}{part}"
                    expected_abs = f"{os.sep}{expected_rel}"
                    target = os.readlink(part, dir_fd=dir_fd)
                    if lstat_res.st_uid != 0 or target not in (
                        expected_rel,
                        expected_abs,
                    ):
                        raise OSError(f"refusing symlinked system directory {part!r}")
                    priv_fd = os.open("private", dir_flags, dir_fd=dir_fd)
                    try:
                        priv_st = os.fstat(priv_fd)
                        if not stat.S_ISDIR(priv_st.st_mode) or priv_st.st_uid != 0:
                            raise OSError(
                                "refusing untrusted system directory 'private'"
                            )
                        next_fd = os.open(part, dir_flags, dir_fd=priv_fd)
                    except BaseException:
                        _safe_close(priv_fd)
                        raise
                    old_fd = dir_fd
                    dir_fd = priv_fd
                    _safe_close(old_fd)
                    try:
                        next_st = os.fstat(next_fd)
                        if not stat.S_ISDIR(next_st.st_mode) or next_st.st_uid != 0:
                            raise OSError(
                                f"refusing untrusted system directory {part!r}"
                            )
                    except BaseException:
                        _safe_close(next_fd)
                        raise
                    old_fd = dir_fd
                    dir_fd = next_fd
                    _safe_close(old_fd)
                    continue
            try:
                next_fd = os.open(part, dir_flags, dir_fd=dir_fd)
            except FileNotFoundError:
                if not create:
                    raise
                try:
                    os.mkdir(part, 0o755, dir_fd=dir_fd)
                except FileExistsError:
                    pass
                next_fd = os.open(part, dir_flags, dir_fd=dir_fd)
            old_fd = dir_fd
            dir_fd = next_fd
            _safe_close(old_fd)
    except BaseException:
        _safe_close(dir_fd)
        raise
    return dir_fd, leaf


def _read_regular_file_bytes(
    path: str | os.PathLike[str], *, max_bytes: int = MAX_JSON_BYTES
) -> bytes:
    dir_fd = -1
    fd = -1
    try:
        dir_fd, leaf = _open_parent_dir_pinned(path, create=False)
        leaf_flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
        fd = os.open(leaf, leaf_flags, dir_fd=dir_fd)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"refusing non-regular file {os.fspath(path)!r}")
        if st.st_size > max_bytes:
            raise ValueError(
                f"file exceeds {max_bytes} bytes: {os.fspath(path)!r}"
            )
        chunks: list[bytes] = []
        total = 0
        while True:
            remaining = max_bytes - total + 1
            read_size = min(_READ_CHUNK_BYTES, remaining)
            try:
                chunk = os.read(fd, read_size)
            except InterruptedError:
                continue
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError(
                    f"file exceeds {max_bytes} bytes: {os.fspath(path)!r}"
                )
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        if fd >= 0:
            _safe_close(fd)
        if dir_fd >= 0:
            _safe_close(dir_fd)


def _atomic_write_json(
    path: str | os.PathLike[str],
    data: object,
    *,
    sort_keys: bool = False,
    indent: int | None = None,
    ensure_ascii: bool = True,
) -> None:
    payload = _dumps_strict_json_bytes(
        data, sort_keys=sort_keys, indent=indent, ensure_ascii=ensure_ascii
    )
    dir_fd = -1
    fd = -1
    tmp_name: str | None = None
    try:
        dir_fd, leaf = _open_parent_dir_pinned(path, create=True)
        try:
            existing_st = os.lstat(leaf, dir_fd=dir_fd)
        except FileNotFoundError:
            mode = 0o644
        else:
            if stat.S_ISLNK(existing_st.st_mode):
                raise ValueError(f"refusing to overwrite symlink {os.fspath(path)!r}")
            if not stat.S_ISREG(existing_st.st_mode):
                raise ValueError(
                    f"refusing to overwrite non-regular file {os.fspath(path)!r}"
                )
            mode = existing_st.st_mode & 0o644

        tmp_flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW | os.O_CLOEXEC
        prefix = leaf[:64]
        for _ in range(_TEMP_CREATE_ATTEMPTS):
            candidate = f".{prefix}.{secrets.token_hex(8)}.tmp"
            try:
                fd = os.open(candidate, tmp_flags, 0o600, dir_fd=dir_fd)
                tmp_name = candidate
                break
            except FileExistsError:
                continue
        if tmp_name is None or fd < 0:
            raise OSError(f"could not create unique temp file for {os.fspath(path)!r}")

        os.fchmod(fd, mode)
        view = memoryview(payload)
        written = 0
        while written < len(view):
            try:
                n = os.write(fd, view[written:])
            except InterruptedError:
                continue
            if n <= 0:
                raise OSError("short write made no progress")
            written += n

        os.fsync(fd)
        close_fd = fd
        fd = -1
        os.close(close_fd)
        os.replace(tmp_name, leaf, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        tmp_name = None
        os.fsync(dir_fd)
    except BaseException:
        if fd >= 0:
            _safe_close(fd)
            fd = -1
        if tmp_name is not None and dir_fd >= 0:
            try:
                os.unlink(tmp_name, dir_fd=dir_fd)
            except OSError:
                pass
        raise
    finally:
        if fd >= 0:
            _safe_close(fd)
        if dir_fd >= 0:
            _safe_close(dir_fd)


def _log_gh_failure(returncode: object, stderr: str) -> None:
    rc_text = (
        str(returncode)
        if type(returncode) is int
        else _sanitize_stderr(repr(returncode))
    )
    safe_err = _sanitize_stderr(stderr)
    if safe_err:
        print(
            f"track-issue-activity: gh api graphql exit {rc_text}: {safe_err}",
            file=sys.stderr,
        )
    else:
        print(
            f"track-issue-activity: gh api graphql exit {rc_text}",
            file=sys.stderr,
        )


def build_graphql_query(batch: list[dict]) -> tuple[str, dict[str, object]]:
    """Build one batched GraphQL query + variable map for up to BATCH_SIZE items."""
    if type(batch) not in (list, tuple) or not batch or len(batch) > BATCH_SIZE:
        raise ValueError(f"batch must be a sequence of 1..{BATCH_SIZE} entry dicts")

    var_decls: list[str] = []
    fields: list[str] = []
    variables: dict[str, object] = {}

    for idx, entry in enumerate(batch):
        _repo, owner, name, number, kind = _validate_entry(entry)

        var_decls.append(f"$o{idx}: String!, $r{idx}: String!, $n{idx}: Int!")
        variables[f"o{idx}"] = owner
        variables[f"r{idx}"] = name
        variables[f"n{idx}"] = number

        if kind == "discussion":
            fields.append(
                f"i{idx}: repository(owner: $o{idx}, name: $r{idx}) {{"
                f" item: discussion(number: $n{idx}) {{"
                f" title closed updatedAt comments {{ totalCount }} }}"
                f" }}"
            )
        else:
            fields.append(
                f"i{idx}: repository(owner: $o{idx}, name: $r{idx}) {{"
                f" item: issueOrPullRequest(number: $n{idx}) {{"
                f" ... on Issue {{ title state updatedAt comments {{ totalCount }} }}"
                f" ... on PullRequest {{"
                f" title state updatedAt comments {{ totalCount }} }}"
                f" }}"
                f" }}"
            )

    query = f"query({', '.join(var_decls)}) {{ {' '.join(fields)} }}"
    return query, variables


def fetch_batch_graphql(
    batch: list[dict], *, timeout: float = DEFAULT_TIMEOUT_SECONDS
) -> dict[str, dict]:
    """Run one `gh api graphql` call and return {entry_key: normalized_state}."""
    timeout_s = _validate_timeout(timeout)
    if type(batch) not in (list, tuple) or len(batch) > BATCH_SIZE:
        raise ValueError(f"batch must be a sequence of 0..{BATCH_SIZE} entry dicts")
    if not batch:
        return {}

    query, variables = build_graphql_query(batch)
    cmd = ["gh", "api", "graphql", "-f", f"query={query}"]
    for k, v in variables.items():
        if type(v) is int:
            cmd.extend(["-F", f"{k}={v}"])
        else:
            cmd.extend(["-f", f"{k}={v}"])

    try:
        proc = subprocess.run(
            cmd,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_s,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raw_err = exc.stderr
        if isinstance(raw_err, (bytes, bytearray)):
            err_text = raw_err.decode("utf-8", errors="replace")
        else:
            err_text = raw_err if type(raw_err) is str else ""
        detail = _sanitize_stderr(err_text)
        if detail:
            raise RuntimeError(
                f"gh api graphql timed out after {timeout_s:g}s: {detail}"
            ) from None
        raise RuntimeError(f"gh api graphql timed out after {timeout_s:g}s") from None
    except (OSError, subprocess.SubprocessError) as exc:
        detail = _sanitize_stderr(str(exc))
        if detail:
            raise RuntimeError(f"gh api graphql failed to run: {detail}") from None
        raise RuntimeError("gh api graphql failed to run") from None
    stdout = proc.stdout if type(proc.stdout) is str else ""
    stderr = proc.stderr if type(proc.stderr) is str else ""
    rc_ok = type(proc.returncode) is int and proc.returncode == 0
    if not stdout or len(stdout) > MAX_JSON_BYTES or not stdout.strip():
        if not rc_ok:
            _log_gh_failure(proc.returncode, stderr)
        return {}
    try:
        payload = _loads_strict_json_text(
            stdout, max_bytes=MAX_JSON_BYTES, require_dict=True
        )
    except ValueError:
        if not rc_ok:
            _log_gh_failure(proc.returncode, stderr)
        return {}

    if type(payload) is not dict:
        if not rc_ok:
            _log_gh_failure(proc.returncode, stderr)
        return {}
    data = payload.get("data")
    if type(data) is not dict:
        if not rc_ok:
            _log_gh_failure(proc.returncode, stderr)
        return {}

    results: dict[str, dict] = {}
    for idx, entry in enumerate(batch):
        repo_obj = data.get(f"i{idx}")
        if type(repo_obj) is not dict:
            continue
        item = repo_obj.get("item")
        if type(item) is not dict or not item:
            continue
        repo, _owner, _name, number, kind = _validate_entry(entry)
        if kind == "discussion":
            closed = item.get("closed")
            if type(closed) is bool:
                state = "closed" if closed else "open"
            else:
                state = "unknown"
        else:
            raw_state = item.get("state")
            raw_state_str = (
                raw_state.lower() if type(raw_state) is str and raw_state else "unknown"
            )
            state = "closed" if raw_state_str in ("closed", "merged") else raw_state_str
        comments_obj = item.get("comments")
        if type(comments_obj) is not dict:
            continue
        total_count = comments_obj.get("totalCount")
        if type(total_count) is not int or total_count < 0:
            continue
        raw_updated = item.get("updatedAt")
        raw_title = item.get("title")
        results[f"{kind}:{repo}#{number}"] = {
            "state": state,
            "comment_count": total_count,
            "updated_at": raw_updated if type(raw_updated) is str else "",
            "title": raw_title if type(raw_title) is str else "",
        }
    return results


def format_entry_html(
    entry: dict, current: dict, note: str, state_change_note: str
) -> str:
    repo, _owner, _name, number, kind = _validate_entry(entry)
    if type(current) is not dict:
        raise TypeError("current state must be a dict")
    seg = "discussions" if kind == "discussion" else "issues"
    url = f"https://github.com/{repo}/{seg}/{number}"
    repo_esc = html.escape(repo)
    num_esc = html.escape(str(number))
    raw_title = _clean_rendered_text(current.get("title") or "")
    if len(raw_title) > 200:
        raw_title = raw_title[:197] + "..."
    title_esc = html.escape(raw_title)
    state_esc = html.escape(_clean_rendered_text(current.get("state") or "unknown"))
    clean_note = _clean_rendered_text(note or "")
    clean_state_note = _clean_rendered_text(state_change_note or "")
    lines = [
        f"🔔 <b>{repo_esc}#{num_esc}</b>",
        f"<b>{title_esc}</b>",
        f"Status: <b>{state_esc}</b>",
    ]
    if clean_note:
        lines.append(f"Comments: {html.escape(clean_note)}")
    if clean_state_note:
        lines.append(html.escape(clean_state_note))
    lines.append(f'<a href="{html.escape(url, quote=True)}">Open on GitHub</a>')
    return "\n".join(lines)


def pack_messages(blocks: list[str], limit: int = TELEGRAM_CHUNK_LIMIT) -> list[str]:
    """Pack formatted HTML blocks into Telegram-sized messages (<= limit chars)."""
    limit_i = _validate_positive_int(limit, "limit")
    if isinstance(blocks, (str, bytes)):
        raise TypeError("blocks must be a sequence of strings")
    chunks: list[str] = []
    cur = ""
    sep = "\n\n"
    for raw_block in blocks:
        block = _clean_rendered_text(raw_block, preserve_newlines=True)
        if not cur:
            cur = block
        elif len(cur) + len(sep) + len(block) <= limit_i:
            cur = cur + sep + block
        else:
            chunks.append(cur)
            cur = block
    if cur:
        chunks.append(cur)
    return chunks


def run_sweep(
    issues: list[dict],
    prev_state: dict[str, dict],
    *,
    notify_even_if_unchanged: bool = False,
    fetcher=fetch_batch_graphql,
    batch_size: int = BATCH_SIZE,
) -> tuple[dict[str, dict], list[str], bool]:
    """Return (new_state, html_message_chunks, cache_dirty)."""
    batch_size_i = _validate_positive_int(batch_size, "batch_size")
    if type(issues) not in (list, tuple):
        raise TypeError("issues must be a sequence of entry dicts")
    if type(prev_state) is not dict:
        raise TypeError("prev_state must be a dict")
    validated_entries = [_validate_entry(entry) for entry in issues]

    fetched: dict[str, dict] = {}
    for i in range(0, len(issues), batch_size_i):
        batch = list(issues[i : i + batch_size_i])
        batch_result = fetcher(batch)
        if type(batch_result) is dict:
            fetched.update(batch_result)

    new_state: dict[str, dict] = {}
    blocks: list[str] = []
    cache_dirty = False

    for entry, (repo, _owner, _name, number, kind) in zip(issues, validated_entries):
        key = f"{kind}:{repo}#{number}"
        raw_prev = prev_state.get(key)
        prev = raw_prev if type(raw_prev) is dict else None
        raw_cur = fetched.get(key)
        cur = raw_cur if type(raw_cur) is dict else None
        if cur is not None:
            raw_count = cur.get("comment_count")
            if type(raw_count) is not int or raw_count < 0:
                cur = None
        if cur is None:
            # Preserve prior good state on transient fetch error.
            if prev is not None:
                new_state[key] = prev
            continue

        cur_state = _clean_rendered_text(cur.get("state") or "unknown")
        cur_updated_at = _clean_rendered_text(cur.get("updated_at") or "")
        cur_count = cur["comment_count"]
        new_state[key] = {
            "comment_count": cur_count,
            "state": cur_state,
            "updated_at": cur_updated_at,
        }

        has_changed = False
        note = ""
        state_change_note = ""
        if prev is None:
            # Cold start: seed baseline without alerting.
            cache_dirty = True
        else:
            old_state = _clean_rendered_text(prev.get("state") or "")
            raw_old_count = prev.get("comment_count", -1)
            if type(raw_old_count) is int and raw_old_count >= 0:
                old_count = raw_old_count
            else:
                old_count = -1
            if old_state and cur_state != old_state:
                has_changed = True
                state_change_note = f"State changed: {old_state} → {cur_state}"
            if old_count >= 0 and cur_count > old_count:
                has_changed = True
                note = f"{cur_count - old_count} new comment(s)"
            if has_changed:
                cache_dirty = True

        if has_changed or notify_even_if_unchanged:
            clean_cur = {
                "state": cur_state,
                "comment_count": cur_count,
                "updated_at": cur_updated_at,
                "title": cur.get("title") or "",
            }
            blocks.append(format_entry_html(entry, clean_cur, note, state_change_note))

    return new_state, pack_messages(blocks), cache_dirty


def main(argv: list[str]) -> int:
    try:
        parser = argparse.ArgumentParser(
            description="Check tracked third-party GitHub issues in GraphQL batches."
        )
        parser.add_argument(
            "--tracked", required=True, help="Path to tracked-issues.json"
        )
        parser.add_argument(
            "--state", required=True, help="Path to cached state JSON"
        )
        parser.add_argument(
            "--messages-out",
            required=True,
            help="Path to write JSON array of HTML notification chunks",
        )
        parser.add_argument(
            "--notify-even-if-unchanged",
            action="store_true",
            help="Emit notifications even when no state/comment change occurred",
        )
        args = parser.parse_args(argv)

        _validate_file_path_str(args.tracked)
        _validate_file_path_str(args.state)
        _validate_file_path_str(args.messages_out)

        tracked_bytes = _read_regular_file_bytes(args.tracked, max_bytes=MAX_JSON_BYTES)
        tracked_data = _loads_strict_json_bytes(
            tracked_bytes, max_bytes=MAX_JSON_BYTES, require_dict=True
        )
        if (
            type(tracked_data) is not dict
            or type(tracked_data.get("issue", [])) is not list
        ):
            raise TypeError("tracked JSON must be an object with an 'issue' list")
        issues = tracked_data.get("issue", [])

        state_path = Path(args.state)
        prev_state: dict[str, dict] = {}
        try:
            raw_state = _read_regular_file_bytes(state_path, max_bytes=MAX_JSON_BYTES)
        except FileNotFoundError:
            raw_state = None
        if raw_state is not None:
            try:
                loaded = _loads_strict_json_bytes(raw_state, max_bytes=MAX_JSON_BYTES)
                if type(loaded) is dict:
                    prev_state = loaded
            except ValueError:
                print(
                    "track-issue-activity: ignoring invalid state JSON",
                    file=sys.stderr,
                )
                prev_state = {}

        new_state, chunks, cache_dirty = run_sweep(
            issues,
            prev_state,
            notify_even_if_unchanged=args.notify_even_if_unchanged,
        )
        _atomic_write_json(state_path, new_state, sort_keys=True, indent=2)
        messages_path = Path(args.messages_out)
        _atomic_write_json(messages_path, chunks, ensure_ascii=False)
        print(
            f"track-issue-activity: checked {len(issues)} entries, "
            f"cached {len(new_state)}, notifications={len(chunks)}, dirty={cache_dirty}"
        )
        out_env = messages_path.with_suffix(".meta.json")
        _atomic_write_json(
            out_env, {"cache_dirty": cache_dirty, "message_count": len(chunks)}
        )
        return 0
    except KeyboardInterrupt:
        print("track-issue-activity: interrupted", file=sys.stderr)
        return 130


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
