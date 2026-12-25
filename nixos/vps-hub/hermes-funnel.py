#!/usr/bin/env python3
"""Manage the dedicated Hermes Funnel route and verify held Tailscale state."""

from __future__ import annotations

import argparse
import errno
import http.client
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
from collections.abc import Mapping, Sequence
from copy import deepcopy
from pathlib import Path
from typing import Any
from urllib.parse import unquote

PORT = "8443"
PATH = "/hermes-mcp"
BACKEND = "http://127.0.0.1:18791"
BACKEND_HOST = "127.0.0.1"
BACKEND_PORT = 18791
MIGRATION = Path("/var/lib/hermes-migration")

MAX_JSON_BYTES = 1_048_576
MAX_JSON_NODES = 50_000
MAX_JSON_DEPTH = 32
MAX_JSON_INT_DIGITS = 4300
MAX_SYSTEMCTL_BYTES = 4_096
MAX_SANITIZE_INPUT = 65_536
MAX_ERROR_TEXT = 1_024
MAX_CLI_ARG_LEN = 4_096
MAX_HOSTNAME_LEN = 253
MAX_URL_SCHEME_LEN = 64

TAILSCALE_TIMEOUT_S = 15
TAILSCALE_MUTATE_TIMEOUT_S = 30
SYSTEMCTL_TIMEOUT_S = 5
AUTH_LISTENER_TIMEOUT_S = 5

ALLOWED_TAILSCALE_READ_ARGS = frozenset({("status",), ("serve", "status")})
REQUIRED_PERMITS = ("staging.ready", "cutover.ready", "funnel.ready")
CLEAR_FOR_RECONCILE = ("gateway.hold", "xai-refresher.hold")
CLEAR_FOR_REMOVE = ("cutover.ready", "funnel.ready")
FUNNEL_UNITS = ("hermes-funnel.timer", "hermes-funnel.service")
SERVE_ROUTES = (
    ("443", "http://127.0.0.1:8642"),
    ("7263", "http://127.0.0.1:7263"),
)

_DISALLOWED_UNICODE_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})
_DNS_IDENTITY_RE = re.compile(
    r"vps-hub\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.ts\.net",
    flags=re.ASCII,
)
_SURROGATE_RE = re.compile(r"[\ud800-\udfff]")
_ANSI_START_RE = re.compile(r"[\x1b\x90\x98\x9b\x9c\x9d\x9e\x9f]")
_HEX_4_RE = re.compile(r"[0-9A-Fa-f]{4}")
_AUTH_HEADER_SCHEME_RE = re.compile(
    r"(?i)\b((?:proxy-)?authorization[ \t]*[:=][ \t]*"
    r"(?:bearer|basic|token|digest|negotiate|ntlm|oauth|apikey|api-key)[ \t]+)"
    r"[^\s,;\"']+"
)
_AUTH_HEADER_GENERIC_RE = re.compile(
    r"(?i)\b((?:proxy-)?authorization[ \t]*[:=][ \t]*)"
    r"(?!(?:bearer|basic|token|digest|negotiate|ntlm|oauth|apikey|api-key)[ \t]+)"
    r"[^\s,;\"']+(?:[ \t]+(?![^\s,;\"']*[=:])[^\s,;\"']+)?"
)
_AUTH_SCHEME_RE = re.compile(r"(?i)\b(bearer|basic)(\s+)[A-Za-z0-9._~+/=-]+")
_SECRET_KV_RE = re.compile(
    r"(?i)\b(password|passwd|secret|token|id[_-]?token|api[_-]?key|access[_-]?token|"
    r"refresh[_-]?token|client[_-]?secret|auth[_-]?token|cookie|set-cookie)"
    r"(\s*[:=]\s*)(?!\[REDACTED\](?:$|[\s,;\"'&#]))[^\s,;\"']+"
)
_PARAM_SEP_RE = re.compile(r"[-_\s.]+")
_HOST_LABEL_RE = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", flags=re.ASCII)
_SECRET_PARAM_NAMES = frozenset(
    {
        "access_token",
        "api_key",
        "apikey",
        "auth",
        "auth_token",
        "authorization",
        "bearer",
        "client_secret",
        "code",
        "cookie",
        "credential",
        "credentials",
        "csrf",
        "csrf_token",
        "id_token",
        "jwt",
        "key",
        "oauth_token",
        "oauth_token_secret",
        "passwd",
        "password",
        "private_key",
        "pwd",
        "refresh_token",
        "secret",
        "session",
        "session_id",
        "sessionid",
        "set_cookie",
        "sid",
        "sig",
        "signature",
        "token",
        "x_amz_credential",
        "x_amz_security_token",
        "x_amz_signature",
        "x_api_key",
        "x_goog_credential",
        "x_goog_signature",
        "xsrf_token",
    }
)
_SECRET_PARAM_COMPACT = frozenset(name.replace("_", "") for name in _SECRET_PARAM_NAMES)
_SECRET_PARAM_SUFFIXES = (
    "_token",
    "_secret",
    "_password",
    "_passwd",
    "_api_key",
    "_apikey",
    "_key",
    "_signature",
    "_credential",
    "_cookie",
)
_SCHEME_CHARS = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+.-"
)
_SCHEME_START_CHARS = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
)
_URL_TERMINATORS = frozenset(" \t\r\n\f\v\"'`<>)]},;")
_DARWIN_SYSTEM_LINKS = frozenset({"var", "tmp", "etc"})
MAX_STDERR_BYTES = MAX_SANITIZE_INPUT * 4


def _has_disallowed_chars(text: str) -> bool:
    if "\x00" in text:
        return True
    return any(unicodedata.category(ch) in _DISALLOWED_UNICODE_CATEGORIES for ch in text)


def _has_null_or_surrogate(text: str) -> bool:
    return "\x00" in text or _SURROGATE_RE.search(text) is not None


def _is_exact_int(value: Any) -> bool:
    return type(value) is int


def _is_https_true(value: Any) -> bool:
    return (
        type(value) is dict
        and len(value) == 1
        and "HTTPS" in value
        and value.get("HTTPS") is True
    )


def _strip_ansi_linear(text: str) -> str:
    """Remove ANSI/ECMA-48 escape sequences (CSI, OSC, DCS, SOS, PM, APC) in O(N)."""
    out: list[str] = []
    n = len(text)
    pos = 0
    while pos < n:
        match = _ANSI_START_RE.search(text, pos)
        if match is None:
            out.append(text[pos:])
            break
        start = match.start()
        if start > pos:
            out.append(text[pos:start])
        ch = text[start]
        if ch == "\x1b":
            if start + 1 >= n:
                pos = n
                break
            nxt = text[start + 1]
            if nxt == "[":
                pos = _skip_csi_body(text, start + 2, n)
            elif nxt == "]":
                pos = _skip_string_seq(text, start + 2, n, allow_bel=True)
            elif nxt in ("P", "X", "^", "_"):
                pos = _skip_string_seq(text, start + 2, n, allow_bel=False)
            elif nxt in ("(", ")", "*", "+", "-", "."):
                pos = min(n, start + 3)
            elif nxt == "/":
                pos = start + 1
            else:
                nxt_ord = ord(nxt)
                if 0x20 <= nxt_ord <= 0x2F:
                    j = start + 2
                    while j < n and 0x20 <= ord(text[j]) <= 0x2F:
                        j += 1
                    if j < n and 0x30 <= ord(text[j]) <= 0x7E:
                        j += 1
                    pos = j
                elif 0x30 <= nxt_ord <= 0x7E:
                    pos = start + 2
                else:
                    pos = start + 1
        elif ch == "\x9b":
            pos = _skip_csi_body(text, start + 1, n)
        elif ch == "\x9d":
            pos = _skip_string_seq(text, start + 1, n, allow_bel=True)
        elif ch in ("\x90", "\x98", "\x9e", "\x9f"):
            pos = _skip_string_seq(text, start + 1, n, allow_bel=False)
        else:
            pos = start + 1
    return "".join(out)


def _skip_csi_body(text: str, start: int, end: int) -> int:
    j = start
    while j < end and 0x30 <= ord(text[j]) <= 0x3F:
        j += 1
    while j < end and 0x20 <= ord(text[j]) <= 0x2F:
        j += 1
    if j < end and 0x40 <= ord(text[j]) <= 0x7E:
        return j + 1
    return j


def _skip_string_seq(text: str, start: int, end: int, *, allow_bel: bool) -> int:
    earliest = end
    st_esc = text.find("\x1b\\", start)
    if st_esc != -1 and st_esc + 2 <= earliest:
        earliest = st_esc + 2
    st_c1 = text.find("\x9c", start)
    if st_c1 != -1 and st_c1 + 1 <= earliest:
        earliest = st_c1 + 1
    if allow_bel:
        bel = text.find("\x07", start)
        if bel != -1 and bel + 1 <= earliest:
            earliest = bel + 1
    return earliest


def _is_valid_port(port: str) -> bool:
    if not port or len(port) > 5 or port[0] == "0":
        return False
    if not all("0" <= ch <= "9" for ch in port):
        return False
    return 1 <= int(port) <= 65_535


def _is_valid_host(host: str) -> bool:
    if not host or len(host) > MAX_HOSTNAME_LEN:
        return False
    labels = host.split(".")
    all_digits = True
    for label in labels:
        if _HOST_LABEL_RE.fullmatch(label) is None:
            return False
        if not all("0" <= ch <= "9" for ch in label):
            all_digits = False
    if all_digits and len(labels) == 4:
        return all(
            (label == "0" or not label.startswith("0")) and 0 <= int(label) <= 255
            for label in labels
        )
    return not all_digits


def _is_valid_authority(candidate: str) -> bool:
    if not candidate:
        return False
    if candidate.startswith("["):
        close = candidate.find("]")
        if close <= 1 or close - 1 > 45:
            return False
        inner = candidate[1:close]
        try:
            ipaddress.IPv6Address(inner)
        except ValueError:
            return False
        rest = candidate[close + 1 :]
        if not rest:
            return True
        if rest.startswith(":"):
            return _is_valid_port(rest[1:])
        return False
    if ":" in candidate:
        host, _sep, port = candidate.partition(":")
        if ":" in port or not _is_valid_port(port):
            return False
        return _is_valid_host(host)
    return _is_valid_host(candidate)


def _find_scheme_start(text: str, sep: int, lower_limit: int) -> int | None:
    lower_bound = max(lower_limit, sep - MAX_URL_SCHEME_LEN)
    scheme_start = sep
    while scheme_start > lower_bound and text[scheme_start - 1] in _SCHEME_CHARS:
        scheme_start -= 1
    overflow = (
        scheme_start == lower_bound
        and scheme_start > lower_limit
        and text[scheme_start - 1] in _SCHEME_CHARS
    )
    if (
        overflow
        or scheme_start == sep
        or text[scheme_start] not in _SCHEME_START_CHARS
    ):
        return None
    return scheme_start


def _scrub_url_pre_qf(pre_qf: str) -> str:
    """Redact userinfo before the real host, handling / and @ in passwords."""
    if "@" not in pre_qf:
        return pre_qf
    first_slash = pre_qf.find("/")
    if first_slash == -1:
        last_at = pre_qf.rfind("@")
        return "[REDACTED]@" + pre_qf[last_at + 1 :]
    last_at = pre_qf.rfind("@")
    if last_at < first_slash:
        return "[REDACTED]@" + pre_qf[last_at + 1 :]

    seg0 = pre_qf[:first_slash]
    best_at = -1
    best_host = ""
    if "@" in seg0:
        definitely_userinfo = True
        best_at = seg0.rfind("@")
        best_host = seg0[best_at + 1 :]
    else:
        definitely_userinfo = not _is_valid_authority(seg0)

    n = len(pre_qf)
    seg_start = first_slash + 1
    while seg_start < n:
        slash = pre_qf.find("/", seg_start)
        seg_end = n if slash == -1 else slash
        if seg_end > seg_start:
            seg = pre_qf[seg_start:seg_end]
            if "@" in seg:
                at_in_seg = seg.rfind("@")
                host = seg[at_in_seg + 1 :]
                if at_in_seg == 0:
                    has_host_shape = "." in host or ":" in host or host.startswith("[")
                    is_localhost = host.lower() == "localhost"
                    upgrade_localhost = (
                        definitely_userinfo
                        and is_localhost
                        and best_host.lower() != "localhost"
                        and "." not in best_host
                        and ":" not in best_host
                        and not best_host.startswith("[")
                    )
                    if (
                        (best_at == -1 and definitely_userinfo)
                        or (has_host_shape and _is_valid_authority(host))
                        or upgrade_localhost
                    ):
                        best_at = seg_start
                        best_host = host
                else:
                    if _is_valid_authority(host) or (
                        definitely_userinfo and best_at == -1
                    ):
                        best_at = seg_start + at_in_seg
                        best_host = host
        if slash == -1:
            break
        seg_start = slash + 1

    if best_at == -1:
        if definitely_userinfo:
            return "[REDACTED]@" + pre_qf[last_at + 1 :]
        return pre_qf
    return "[REDACTED]@" + pre_qf[best_at + 1 :]


def _decode_percent_bounded(value: str, rounds: int = 4) -> str:
    cur = value
    for _ in range(rounds):
        nxt = unquote(cur)
        if nxt == cur:
            break
        cur = nxt
    return cur


def _is_secret_param_key(raw_key: str) -> bool:
    decoded = _decode_percent_bounded(raw_key).strip().lower()
    if not decoded:
        return False
    norm = _PARAM_SEP_RE.sub("_", decoded).strip("_")
    if norm in _SECRET_PARAM_NAMES:
        return True
    if norm.replace("_", "") in _SECRET_PARAM_COMPACT:
        return True
    return any(norm.endswith(suffix) for suffix in _SECRET_PARAM_SUFFIXES)


def _scrub_kv_segment(segment: str) -> str:
    if not segment:
        return segment
    out: list[str] = []
    for idx, part in enumerate(segment.split("&")):
        if idx:
            out.append("&")
        if "=" in part:
            key, _sep, _val = part.partition("=")
            if _is_secret_param_key(key):
                out.append(f"{key}=[REDACTED]")
            else:
                out.append(part)
        elif "%" in part:
            decoded = _decode_percent_bounded(part)
            if "=" in decoded:
                d_key, _d_sep, _d_val = decoded.partition("=")
                if _is_secret_param_key(d_key):
                    out.append("[REDACTED]")
                    continue
            out.append(part)
        else:
            out.append(part)
    return "".join(out)


def _scrub_query_and_fragment(tail: str) -> str:
    q_idx = tail.find("?")
    f_idx = tail.find("#")
    if q_idx == -1 and f_idx == -1:
        return tail
    if q_idx != -1 and (f_idx == -1 or q_idx < f_idx):
        path_part = tail[:q_idx]
        if f_idx == -1:
            return path_part + "?" + _scrub_kv_segment(tail[q_idx + 1 :])
        query_part = _scrub_kv_segment(tail[q_idx + 1 : f_idx])
        frag_raw = tail[f_idx + 1 :]
    else:
        path_part = tail[:f_idx]
        query_part = None
        frag_raw = tail[f_idx + 1 :]

    frag_q = frag_raw.find("?")
    if frag_q != -1:
        frag_part = (
            _scrub_kv_segment(frag_raw[:frag_q])
            + "?"
            + _scrub_kv_segment(frag_raw[frag_q + 1 :])
        )
    else:
        frag_part = _scrub_kv_segment(frag_raw)

    if query_part is None:
        return path_part + "#" + frag_part
    return path_part + "?" + query_part + "#" + frag_part


def _has_nested_boundary(text: str, start: int, end: int) -> bool:
    for marker in ("/", "?", "#", "=", "&"):
        if text.find(marker, start, end) != -1:
            return True
    return False


def _scrub_urls_linear(text: str) -> str:
    """Redact URL userinfo and secret query/fragment params in O(N) via str.find."""
    out: list[str] = []
    n = len(text)
    pos = 0
    token_end = 0
    while pos < n:
        sep = text.find("://", pos)
        if sep == -1:
            out.append(text[pos:])
            break
        scheme_start = _find_scheme_start(text, sep, pos)
        if scheme_start is None:
            out.append(text[pos : sep + 3])
            pos = sep + 3
            continue

        after_sep = sep + 3
        if after_sep >= token_end:
            token_end = after_sep
            while (
                token_end < n
                and text[token_end] not in _URL_TERMINATORS
                and ord(text[token_end]) >= 0x20
            ):
                token_end += 1

        seg_end = token_end
        search_from = after_sep
        while search_from < token_end:
            next_sep = text.find("://", search_from, token_end)
            if next_sep == -1:
                break
            nested_start = _find_scheme_start(text, next_sep, after_sep)
            if nested_start is not None and (
                nested_start == after_sep
                or _has_nested_boundary(text, after_sep, nested_start)
            ):
                seg_end = nested_start
                break
            search_from = next_sep + 3

        rest = text[after_sep:seg_end]
        qf_idx = len(rest)
        for marker in ("?", "#"):
            idx = rest.find(marker)
            if idx != -1 and idx < qf_idx:
                qf_idx = idx
        pre_qf = rest[:qf_idx]
        tail = rest[qf_idx:]

        out.append(text[pos:after_sep])
        out.append(_scrub_url_pre_qf(pre_qf))
        if tail:
            out.append(_scrub_query_and_fragment(tail))
        pos = seg_end
    return "".join(out)


def scrub_text(value: Any, *, max_len: int = MAX_ERROR_TEXT) -> str:
    """Sanitize untrusted text (ANSI, URL credentials/queries, secrets, controls)."""
    if value is None:
        return ""
    if isinstance(value, bytes):
        text = value[:MAX_STDERR_BYTES].decode("utf-8", errors="replace")
    elif isinstance(value, str):
        text = value
    else:
        text = str(value)

    if len(text) > MAX_SANITIZE_INPUT:
        text = text[:MAX_SANITIZE_INPUT]

    text = _strip_ansi_linear(text)
    text = _scrub_urls_linear(text)
    text = _AUTH_HEADER_SCHEME_RE.sub(r"\1[REDACTED]", text)
    text = _AUTH_HEADER_GENERIC_RE.sub(r"\1[REDACTED]", text)
    text = _AUTH_SCHEME_RE.sub(r"\1\2[REDACTED]", text)
    text = _SECRET_KV_RE.sub(r"\1\2[REDACTED]", text)

    cleaned: list[str] = []
    for ch in text:
        if ch in ("\r", "\n", "\t"):
            cleaned.append(" ")
        elif unicodedata.category(ch) in _DISALLOWED_UNICODE_CATEGORIES:
            continue
        else:
            cleaned.append(ch)
    result = "".join(cleaned).strip()
    if max_len > 0 and len(result) > max_len:
        if max_len <= 3:
            return result[:max_len]
        return result[: max_len - 3] + "..."
    return result


def validated_home(env: Mapping[str, Any] | None = None) -> Path:
    """Return a validated HOME path; fall back to Path.home() only when absent."""
    source: Mapping[str, Any] = os.environ if env is None else env
    if "HOME" in source:
        raw = source["HOME"]
    else:
        try:
            raw = str(Path.home())
        except (KeyError, OSError, RuntimeError) as exc:
            raise ValueError("unable to determine a valid HOME directory") from exc
    if type(raw) is not str or not raw:
        raise ValueError("HOME must be a non-empty absolute path")
    if raw != raw.strip():
        raise ValueError("HOME must not contain leading or trailing whitespace")
    if _has_disallowed_chars(raw):
        raise ValueError("HOME contains disallowed control or format characters")
    if raw.startswith("~"):
        raise ValueError("HOME must not use tilde expansion")
    if not os.path.isabs(raw):
        raise ValueError("HOME must be an absolute path")
    if any(part == ".." for part in raw.split("/")):
        raise ValueError("HOME must not contain parent traversal components")
    return Path(raw)


def _validate_cli_path(cli: Any, label: str = "tailscale CLI") -> str:
    if type(cli) is not str or not cli:
        raise ValueError(f"{label} must be a non-empty string")
    if len(cli) > MAX_CLI_ARG_LEN:
        raise ValueError(f"{label} exceeds maximum length")
    if cli != cli.strip():
        raise ValueError(f"{label} must not have leading or trailing whitespace")
    if _has_disallowed_chars(cli):
        raise ValueError(f"{label} contains disallowed control or format characters")
    if cli.startswith("-"):
        raise ValueError(f"{label} must not start with '-'")
    if "\\" in cli:
        raise ValueError(f"{label} must not contain backslashes")
    if any(part == ".." for part in cli.split("/")):
        raise ValueError(f"{label} must not contain parent traversal components")
    if "/" in cli and not os.path.isabs(cli):
        raise ValueError(f"{label} must be an absolute path or bare executable name")
    return cli


def _open_dir_nofollow(
    path: str | os.PathLike,
    *,
    require_trusted: bool = False,
    label: str = "migration directory",
) -> int:
    raw = os.fspath(path)
    if type(raw) is not str or not raw:
        raise ValueError(f"{label} must be a non-empty absolute path")
    if len(raw) > MAX_CLI_ARG_LEN:
        raise ValueError(f"{label} exceeds maximum length")
    if _has_disallowed_chars(raw):
        raise ValueError(f"{label} contains disallowed control or format characters")
    if not os.path.isabs(raw):
        raise ValueError(f"{label} must be an absolute path")
    raw_parts = raw.split("/")
    if any(part in (".", "..") for part in raw_parts):
        raise ValueError(f"{label} must not contain dot traversal components")
    components = [part for part in raw_parts if part]

    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0)
    cur_fd = os.open("/", dir_flags)
    try:
        root_st = os.fstat(cur_fd)
        if not stat.S_ISDIR(root_st.st_mode):
            raise ValueError(f"{label} root is not a directory")
        if require_trusted and (
            root_st.st_uid != 0
            or ((root_st.st_mode & 0o022) and not (root_st.st_mode & stat.S_ISVTX))
        ):
            raise ValueError(f"{label} root must be root-owned without open writes")

        for idx, part in enumerate(components):
            try:
                next_fd = os.open(part, dir_flags | os.O_NOFOLLOW, dir_fd=cur_fd)
            except OSError as exc:
                if (
                    exc.errno in (errno.ELOOP, errno.ENOTDIR)
                    and sys.platform == "darwin"
                    and idx == 0
                    and part in _DARWIN_SYSTEM_LINKS
                ):
                    next_fd = _open_darwin_system_link(
                        cur_fd, part, dir_flags, require_trusted=require_trusted, label=label
                    )
                elif exc.errno in (errno.ELOOP, errno.ENOTDIR):
                    is_link = exc.errno == errno.ELOOP
                    if not is_link:
                        try:
                            entry_st = os.lstat(part, dir_fd=cur_fd)
                            is_link = stat.S_ISLNK(entry_st.st_mode)
                        except OSError:
                            is_link = False
                    if is_link:
                        raise ValueError(f"{label} must not traverse symlinks") from None
                    raise
                else:
                    raise
            try:
                next_st = os.fstat(next_fd)
                if not stat.S_ISDIR(next_st.st_mode):
                    raise ValueError(f"{label} component is not a directory")
                if require_trusted:
                    if next_st.st_uid != 0:
                        raise ValueError(f"{label} must be owned by root")
                    is_leaf = idx == len(components) - 1
                    if is_leaf:
                        if next_st.st_mode & 0o022:
                            raise ValueError(
                                f"{label} must not be group- or world-writable"
                            )
                    elif (next_st.st_mode & 0o022) and not (
                        next_st.st_mode & stat.S_ISVTX
                    ):
                        raise ValueError(
                            f"{label} ancestor must not be group- or world-writable"
                        )
            except BaseException:
                os.close(next_fd)
                raise
            os.close(cur_fd)
            cur_fd = next_fd
        return cur_fd
    except BaseException:
        os.close(cur_fd)
        raise


def _open_darwin_system_link(
    root_fd: int,
    part: str,
    dir_flags: int,
    *,
    require_trusted: bool,
    label: str,
) -> int:
    link_st = os.lstat(part, dir_fd=root_fd)
    if not stat.S_ISLNK(link_st.st_mode) or link_st.st_uid != 0:
        raise ValueError(f"{label} must not traverse untrusted symlinks")
    if os.readlink(part, dir_fd=root_fd) not in (f"private/{part}", f"/private/{part}"):
        raise ValueError(f"{label} must not traverse unexpected symlinks")
    priv_fd = os.open("private", dir_flags | os.O_NOFOLLOW, dir_fd=root_fd)
    try:
        priv_st = os.fstat(priv_fd)
        if not stat.S_ISDIR(priv_st.st_mode) or priv_st.st_uid != 0:
            raise ValueError(f"{label} private directory must be a root-owned directory")
        if require_trusted and (priv_st.st_mode & 0o022) and not (
            priv_st.st_mode & stat.S_ISVTX
        ):
            raise ValueError(f"{label} private directory must not be writable")
        target_fd = os.open(part, dir_flags | os.O_NOFOLLOW, dir_fd=priv_fd)
        try:
            target_st = os.fstat(target_fd)
            if not stat.S_ISDIR(target_st.st_mode) or target_st.st_uid != 0:
                raise ValueError(
                    f"{label} system target directory must be a root-owned directory"
                )
        except BaseException:
            os.close(target_fd)
            raise
        return target_fd
    finally:
        os.close(priv_fd)


def _ensure_absent_nofollow(
    directory: str | os.PathLike, names: Sequence[str], action: str
) -> None:
    try:
        dir_fd = _open_dir_nofollow(
            directory, require_trusted=True, label="migration directory"
        )
    except FileNotFoundError:
        return
    try:
        for name in names:
            try:
                os.lstat(name, dir_fd=dir_fd)
            except FileNotFoundError:
                continue
            raise ValueError(f"clear {name} before {action}")
    finally:
        os.close(dir_fd)


def _scan_json_limits(text: str) -> None:
    if _SURROGATE_RE.search(text) is not None:
        raise ValueError("Tailscale JSON output contains an invalid surrogate")
    n = len(text)
    i = 0
    depth = 0
    nodes = 0
    while i < n:
        ch = text[i]
        if ch in " \t\r\n,:":
            i += 1
        elif ch in "{[":
            depth += 1
            nodes += 1
            if depth > MAX_JSON_DEPTH:
                raise ValueError("Tailscale JSON nesting exceeds maximum depth")
            if nodes > MAX_JSON_NODES:
                raise ValueError("Tailscale JSON node count exceeds maximum limit")
            i += 1
        elif ch in "}]":
            depth -= 1
            if depth < 0:
                raise ValueError("Tailscale JSON output has unbalanced delimiters")
            i += 1
        elif ch == '"':
            nodes += 1
            if nodes > MAX_JSON_NODES:
                raise ValueError("Tailscale JSON node count exceeds maximum limit")
            i = _skip_json_string(text, i, n)
        elif ch == "-" or "0" <= ch <= "9":
            nodes += 1
            if nodes > MAX_JSON_NODES:
                raise ValueError("Tailscale JSON node count exceeds maximum limit")
            i = _skip_json_number(text, i, n)
        elif "a" <= ch <= "z" or "A" <= ch <= "Z":
            nodes += 1
            if nodes > MAX_JSON_NODES:
                raise ValueError("Tailscale JSON node count exceeds maximum limit")
            while i < n and ("a" <= text[i] <= "z" or "A" <= text[i] <= "Z"):
                i += 1
        else:
            raise ValueError("Tailscale JSON output contains an unexpected token")
    if depth != 0:
        raise ValueError("Tailscale JSON output has unbalanced delimiters")


def _skip_json_string(text: str, start: int, end: int) -> int:
    j = start + 1
    while j < end:
        quote = text.find('"', j)
        if quote == -1:
            raise ValueError("Tailscale JSON output has an unterminated string")
        backslash = text.find("\\", j, quote)
        if backslash == -1:
            return quote + 1
        if backslash + 1 >= end:
            raise ValueError("Tailscale JSON output has an unterminated escape")
        esc = text[backslash + 1]
        if esc == "u":
            if backslash + 6 > end or _HEX_4_RE.fullmatch(
                text[backslash + 2 : backslash + 6]
            ) is None:
                raise ValueError("Tailscale JSON output has an invalid unicode escape")
            code = int(text[backslash + 2 : backslash + 6], 16)
            if 0xDC00 <= code <= 0xDFFF:
                raise ValueError("Tailscale JSON output contains an unpaired surrogate")
            if 0xD800 <= code <= 0xDBFF:
                if (
                    backslash + 12 > end
                    or text[backslash + 6 : backslash + 8] != "\\u"
                    or _HEX_4_RE.fullmatch(text[backslash + 8 : backslash + 12]) is None
                ):
                    raise ValueError(
                        "Tailscale JSON output contains an unpaired surrogate"
                    )
                low = int(text[backslash + 8 : backslash + 12], 16)
                if not (0xDC00 <= low <= 0xDFFF):
                    raise ValueError(
                        "Tailscale JSON output contains an unpaired surrogate"
                    )
                j = backslash + 12
            else:
                j = backslash + 6
        else:
            j = backslash + 2
    raise ValueError("Tailscale JSON output has an unterminated string")


def _skip_json_number(text: str, start: int, end: int) -> int:
    i = start
    if text[i] == "-":
        i += 1
    if i >= end or not ("0" <= text[i] <= "9"):
        raise ValueError("Tailscale JSON output contains an invalid number")
    int_start = i
    while i < end and "0" <= text[i] <= "9":
        i += 1
    if i - int_start > MAX_JSON_INT_DIGITS:
        raise ValueError("Tailscale JSON integer exceeds maximum allowed digit count")
    if i < end and text[i] == ".":
        i += 1
        while i < end and "0" <= text[i] <= "9":
            i += 1
    if i < end and text[i] in ("e", "E"):
        i += 1
        if i < end and text[i] in ("+", "-"):
            i += 1
        while i < end and "0" <= text[i] <= "9":
            i += 1
    if i - start > MAX_JSON_INT_DIGITS:
        raise ValueError("Tailscale JSON number exceeds maximum allowed length")
    return i


def _no_dup_object_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if type(key) is not str or _has_null_or_surrogate(key):
            raise ValueError("Tailscale JSON object key is invalid")
        if key in result:
            raise ValueError("Tailscale JSON output contains duplicate object keys")
        result[key] = value
    return result


def _parse_bounded_int(token: str) -> int:
    digits = token.removeprefix("-")
    if len(digits) > MAX_JSON_INT_DIGITS:
        raise ValueError("Tailscale JSON integer exceeds maximum allowed digit count")
    try:
        return int(token)
    except (OverflowError, ValueError) as exc:
        raise ValueError("Tailscale JSON integer is invalid") from exc


def _parse_finite_float(token: str) -> float:
    if len(token) > MAX_JSON_INT_DIGITS:
        raise ValueError("Tailscale JSON number exceeds maximum allowed length")
    try:
        value = float(token)
    except (OverflowError, ValueError) as exc:
        raise ValueError("Tailscale JSON number is invalid") from exc
    if not math.isfinite(value):
        raise ValueError("Tailscale JSON number must be finite")
    return value


def _reject_json_constant(_token: str) -> Any:
    raise ValueError("Tailscale JSON output contains a non-standard numeric constant")


def _validate_json_tree(
    value: Any,
    *,
    depth: int = 0,
    budget: list[int] | None = None,
    active: set[int] | None = None,
) -> None:
    if budget is None:
        budget = [MAX_JSON_NODES]
    if active is None:
        active = set()
    budget[0] -= 1
    if budget[0] < 0:
        raise ValueError("Tailscale JSON node count exceeds maximum limit")
    if depth > MAX_JSON_DEPTH:
        raise ValueError("Tailscale JSON nesting exceeds maximum depth")

    if value is None or type(value) is bool:
        return
    if _is_exact_int(value):
        return
    if type(value) is float:
        if not math.isfinite(value):
            raise ValueError("Tailscale JSON number must be finite")
        return
    if type(value) is str:
        if _has_null_or_surrogate(value):
            raise ValueError("Tailscale JSON string contains invalid characters")
        return
    if type(value) is list:
        obj_id = id(value)
        if obj_id in active:
            raise ValueError("Tailscale configuration contains a circular reference")
        active.add(obj_id)
        try:
            for item in value:
                _validate_json_tree(
                    item, depth=depth + 1, budget=budget, active=active
                )
        finally:
            active.remove(obj_id)
        return
    if type(value) is dict:
        obj_id = id(value)
        if obj_id in active:
            raise ValueError("Tailscale configuration contains a circular reference")
        active.add(obj_id)
        try:
            for key, item in value.items():
                if type(key) is not str or _has_null_or_surrogate(key):
                    raise ValueError("Tailscale JSON object key is invalid")
                _validate_json_tree(
                    item, depth=depth + 1, budget=budget, active=active
                )
        finally:
            active.remove(obj_id)
        return
    raise ValueError("Tailscale configuration contains an unsupported value type")


def _parse_json_object(raw: Any) -> dict[str, Any]:
    if type(raw) is bytes:
        if len(raw) > MAX_JSON_BYTES:
            raise ValueError("Tailscale JSON output exceeds maximum allowed size")
        try:
            text = raw.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise ValueError("Tailscale JSON output is not valid UTF-8") from exc
    elif type(raw) is str:
        if (
            len(raw) > MAX_JSON_BYTES
            or len(raw.encode("utf-8", errors="surrogatepass")) > MAX_JSON_BYTES
        ):
            raise ValueError("Tailscale JSON output exceeds maximum allowed size")
        text = raw
    else:
        raise TypeError("Tailscale JSON output must be bytes or text")

    _scan_json_limits(text)
    try:
        parsed = json.loads(
            text,
            object_pairs_hook=_no_dup_object_pairs,
            parse_int=_parse_bounded_int,
            parse_float=_parse_finite_float,
            parse_constant=_reject_json_constant,
        )
    except (json.JSONDecodeError, OverflowError, RecursionError) as exc:
        raise ValueError(
            f"Tailscale JSON output could not be parsed: {scrub_text(exc)}"
        ) from None
    if type(parsed) is not dict:
        raise ValueError("Tailscale configuration must be a JSON object")
    _validate_json_tree(parsed)
    return parsed


def _exact_equal(
    left: Any,
    right: Any,
    _depth: int = 0,
    _budget: list[int] | None = None,
) -> bool:
    if _budget is None:
        _budget = [MAX_JSON_NODES]
    _budget[0] -= 1
    if _budget[0] < 0:
        raise ValueError("Tailscale JSON node count exceeds maximum limit")
    if _depth > MAX_JSON_DEPTH:
        raise ValueError("Tailscale configuration nesting exceeds maximum depth")
    if type(left) is not type(right):
        return False
    if type(left) is dict:
        if len(left) != len(right) or left.keys() != right.keys():
            return False
        return all(
            _exact_equal(left[k], right[k], _depth + 1, _budget) for k in left
        )
    if type(left) is list:
        if len(left) != len(right):
            return False
        return all(
            _exact_equal(a, b, _depth + 1, _budget) for a, b in zip(left, right)
        )
    return bool(left == right)


def _format_subprocess_error(action: str, exc: subprocess.SubprocessError) -> str:
    if isinstance(exc, subprocess.TimeoutExpired):
        return f"{action} timed out after {exc.timeout}s"
    if isinstance(exc, subprocess.CalledProcessError):
        detail = scrub_text(exc.stderr)
        if detail:
            return f"{action} failed (exit {exc.returncode}): {detail}"
        return f"{action} failed (exit {exc.returncode})"
    return f"{action} failed: {scrub_text(exc)}"


def _terminate_and_reap(proc: subprocess.Popen[bytes]) -> None:
    try:
        proc.kill()
    except OSError:
        pass
    try:
        proc.wait(timeout=2)
    except (OSError, subprocess.SubprocessError):
        pass


def _run_bounded_command(
    cmd: Sequence[str],
    *,
    timeout: float,
    max_stdout_bytes: int,
    max_stderr_bytes: int,
    action: str,
) -> bytes:
    """Run a command with bounded stdout/stderr capture and a monotonic deadline."""
    if type(timeout) not in (int, float):
        raise ValueError(f"{action} timeout must be a positive finite number")
    try:
        timeout_val = float(timeout)
    except (OverflowError, TypeError, ValueError) as exc:
        raise ValueError(f"{action} timeout must be a positive finite number") from exc
    if not math.isfinite(timeout_val) or timeout_val <= 0:
        raise ValueError(f"{action} timeout must be a positive finite number")
    if type(max_stdout_bytes) is not int or max_stdout_bytes < 0:
        raise ValueError(f"{action} stdout limit must be a non-negative integer")
    if type(max_stderr_bytes) is not int or max_stderr_bytes < 0:
        raise ValueError(f"{action} stderr limit must be a non-negative integer")

    deadline = time.monotonic() + timeout_val
    try:
        proc = subprocess.Popen(
            list(cmd),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            close_fds=True,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise ValueError(f"{action} failed: {scrub_text(exc)}") from None

    stdout_buf = bytearray()
    stderr_buf = bytearray()
    stderr_truncated = False
    selector = selectors.DefaultSelector()
    try:
        if proc.stdout is not None:
            os.set_blocking(proc.stdout.fileno(), False)
            selector.register(proc.stdout, selectors.EVENT_READ, "stdout")
        if proc.stderr is not None:
            os.set_blocking(proc.stderr.fileno(), False)
            selector.register(proc.stderr, selectors.EVENT_READ, "stderr")

        while selector.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                _terminate_and_reap(proc)
                raise ValueError(f"{action} timed out after {timeout}s")
            events = selector.select(timeout=min(remaining, 0.2))
            for key, _mask in events:
                stream = key.fileobj
                name = key.data
                fd = stream.fileno()
                try:
                    chunk = os.read(fd, 65_536)
                except BlockingIOError:
                    continue
                except OSError:
                    selector.unregister(stream)
                    continue
                if not chunk:
                    selector.unregister(stream)
                    continue
                if name == "stdout":
                    allowed = max_stdout_bytes - len(stdout_buf)
                    if len(chunk) > allowed:
                        _terminate_and_reap(proc)
                        raise ValueError(f"{action} output exceeds maximum allowed size")
                    stdout_buf.extend(chunk)
                else:
                    if not stderr_truncated:
                        allowed = max_stderr_bytes - len(stderr_buf)
                        if allowed > 0:
                            stderr_buf.extend(chunk[:allowed])
                        if len(chunk) > allowed:
                            stderr_truncated = True
                    # Keep draining stderr so the child cannot block on a full pipe.

        remaining = deadline - time.monotonic()
        if remaining <= 0:
            _terminate_and_reap(proc)
            raise ValueError(f"{action} timed out after {timeout}s")
        try:
            proc.wait(timeout=remaining)
        except subprocess.TimeoutExpired:
            _terminate_and_reap(proc)
            raise ValueError(f"{action} timed out after {timeout}s") from None
    except BaseException:
        if proc.poll() is None:
            _terminate_and_reap(proc)
        raise
    finally:
        selector.close()
        for pipe in (proc.stdout, proc.stderr):
            if pipe is not None:
                try:
                    pipe.close()
                except OSError:
                    pass

    rc = proc.returncode
    if type(rc) is not int or rc != 0:
        detail = scrub_text(bytes(stderr_buf))
        if detail:
            raise ValueError(f"{action} failed (exit {rc}): {detail}")
        raise ValueError(f"{action} failed (exit {rc})")
    return bytes(stdout_buf)


def tailscale_json(cli: str, *args: str) -> dict[str, Any]:
    validated_cli = _validate_cli_path(cli)
    if any(
        type(arg) is not str
        or not arg
        or arg.startswith("-")
        or _has_disallowed_chars(arg)
        for arg in args
    ):
        raise ValueError("Tailscale command arguments are invalid")
    if tuple(args) not in ALLOWED_TAILSCALE_READ_ARGS:
        raise ValueError("Tailscale read command is not allowed")
    output = _run_bounded_command(
        [validated_cli, *args, "--json"],
        timeout=TAILSCALE_TIMEOUT_S,
        max_stdout_bytes=MAX_JSON_BYTES,
        max_stderr_bytes=MAX_STDERR_BYTES,
        action="tailscale query",
    )
    return _parse_json_object(output)


def without_hermes(config: dict[str, Any], address: str) -> dict[str, Any]:
    if type(config) is not dict:
        raise TypeError("Tailscale configuration must be a JSON object")
    if type(address) is not str or not address or _has_disallowed_chars(address):
        raise ValueError("Tailscale address must be a valid string")
    _validate_json_tree(config)
    unchanged = deepcopy(config)
    for section, key in (("Web", address), ("AllowFunnel", address), ("TCP", PORT)):
        if section in unchanged:
            section_map = unchanged[section]
            if type(section_map) is not dict:
                raise ValueError(f"Tailscale {section} configuration is not an object")
            section_map.pop(key, None)
            if not section_map:
                del unchanged[section]
    return unchanged


def port_allocated(
    config: dict[str, Any],
    _depth: int = 0,
    _budget: list[int] | None = None,
) -> bool:
    """Report any 8443 listener, including transient or foreign routes."""
    if _budget is None:
        _budget = [MAX_JSON_NODES]
    _budget[0] -= 1
    if _budget[0] < 0:
        raise ValueError("Tailscale JSON node count exceeds maximum limit")
    if _depth > MAX_JSON_DEPTH:
        raise ValueError("Tailscale configuration nesting exceeds maximum depth")
    if type(config) is not dict:
        raise TypeError("Tailscale configuration must be a JSON object")
    for key in ("Web", "TCP", "AllowFunnel", "Foreground"):
        section = config.get(key, {})
        if type(section) is not dict:
            raise ValueError(f"Tailscale {key} configuration is not an object")
        for subkey in section:
            if type(subkey) is not str or _has_null_or_surrogate(subkey):
                raise ValueError(f"Tailscale {key} configuration key is invalid")
    for foreground in config.get("Foreground", {}).values():
        if type(foreground) is not dict or port_allocated(
            foreground, _depth + 1, _budget
        ):
            raise ValueError(
                "Tailscale port 8443 has an unknown or foreground allocation"
            )
    return PORT in config.get("TCP", {}) or any(
        key.endswith(f":{PORT}")
        for group in ("Web", "AllowFunnel")
        for key in config.get(group, {})
    )


def state(config: dict[str, Any], address: str) -> bool:
    """Return whether the owned route is healthy. Refuse an occupied 8443."""
    if type(address) is not str or not address or _has_disallowed_chars(address):
        raise ValueError("Tailscale address must be a valid string")
    port_allocated(config)
    web = config.get("Web", {})
    funnels = config.get("AllowFunnel", {})
    tcp_map = config.get("TCP", {})
    if any(key.endswith(f":{PORT}") and key != address for key in (*web, *funnels)):
        raise ValueError("Tailscale port 8443 is assigned to another host")
    tcp = tcp_map.get(PORT)
    if PORT in tcp_map and not _is_https_true(tcp):
        raise ValueError("Tailscale port 8443 has a different listener")
    route = web.get(address)
    if route is None:
        if tcp is not None or address in funnels or address in web:
            raise ValueError(
                "Tailscale port 8443 is allocated without a verified Hermes handler"
            )
        return False
    expected = {"Handlers": {PATH: {"Proxy": BACKEND}}}
    if not _exact_equal(route, expected):
        raise ValueError("Tailscale port 8443 has a different handler")
    return _is_https_true(tcp) and funnels.get(address) is True


def verify_auth_listener() -> None:
    connection = http.client.HTTPConnection(
        BACKEND_HOST, BACKEND_PORT, timeout=AUTH_LISTENER_TIMEOUT_S
    )
    response: http.client.HTTPResponse | None = None
    try:
        connection.request("GET", PATH, headers={"Connection": "close"})
        response = connection.getresponse()
        if response.status != 401:
            raise ValueError(
                "Hermes MCP frontend did not refuse unauthenticated access"
            )
    except http.client.HTTPException as exc:
        raise ValueError(
            f"Hermes MCP frontend returned an invalid HTTP response: {scrub_text(exc)}"
        ) from None
    finally:
        if response is not None:
            try:
                response.close()
            except OSError:
                pass
        try:
            connection.close()
        except OSError:
            pass


def host_config(cli: str) -> tuple[str, dict[str, Any]]:
    validated_cli = _validate_cli_path(cli)
    status = tailscale_json(validated_cli, "status")
    self_info = status.get("Self")
    if self_info is None:
        raise ValueError("Tailscale is not reporting the vps-hub DNS identity")
    if type(self_info) is not dict:
        raise TypeError("Tailscale is not reporting the vps-hub DNS identity")
    raw_dns = self_info.get("DNSName")
    if type(raw_dns) is not str or _has_disallowed_chars(raw_dns):
        raise ValueError("Tailscale is not reporting the vps-hub DNS identity")
    hostname = raw_dns.removesuffix(".")
    if (
        len(hostname) > MAX_HOSTNAME_LEN
        or _DNS_IDENTITY_RE.fullmatch(hostname) is None
    ):
        raise ValueError("Tailscale is not reporting the vps-hub DNS identity")
    return hostname, tailscale_json(validated_cli, "serve", "status")


def verify_serve_routes(config: dict[str, Any], hostname: str) -> None:
    if type(config) is not dict:
        raise TypeError("Tailscale configuration must be a JSON object")
    if type(hostname) is not str or not hostname or _has_disallowed_chars(hostname):
        raise ValueError("Tailscale hostname must be a valid string")
    web = config.get("Web", {})
    tcp = config.get("TCP", {})
    allow_funnel = config.get("AllowFunnel", {})
    if type(web) is not dict or type(tcp) is not dict or type(
        allow_funnel
    ) is not dict:
        raise TypeError("Tailscale Serve configuration sections must be objects")
    for port, expected in SERVE_ROUTES:
        key = f"{hostname}:{port}"
        entry = web.get(key, {})
        handlers = entry.get("Handlers", {}) if type(entry) is dict else None
        handler = handlers.get("/", {}) if type(handlers) is dict else None
        if (
            type(handler) is not dict
            or not _is_https_true(tcp.get(port))
            or handler.get("Proxy") != expected
            or allow_funnel.get(key, False) is not False
        ):
            raise ValueError(
                f"Tailscale Serve route on {port} differs from its reviewed tailnet configuration"
            )


def check_held(config: dict[str, Any], hostname: str) -> None:
    if port_allocated(config):
        raise ValueError("Tailscale port 8443 must be unallocated")
    verify_serve_routes(config, hostname)


def require_cutover_permits() -> None:
    try:
        dir_fd = _open_dir_nofollow(
            MIGRATION, require_trusted=True, label="migration directory"
        )
    except FileNotFoundError:
        raise ValueError(
            f"{REQUIRED_PERMITS[0]} is required before reconciling the Hermes route"
        ) from None
    try:
        for name in REQUIRED_PERMITS:
            try:
                permit = os.lstat(name, dir_fd=dir_fd)
            except FileNotFoundError:
                raise ValueError(
                    f"{name} is required before reconciling the Hermes route"
                ) from None
            if (
                not stat.S_ISREG(permit.st_mode)
                or permit.st_uid != 0
                or permit.st_mode & 0o022
            ):
                raise ValueError(
                    f"{name} must be a root-owned regular file without group/other writes"
                )
        for name in CLEAR_FOR_RECONCILE:
            try:
                os.lstat(name, dir_fd=dir_fd)
            except FileNotFoundError:
                continue
            raise ValueError(f"clear {name} before reconciling the Hermes route")
    finally:
        os.close(dir_fd)


def _run_tailscale_mutation(cli: str, operation: str, mode_arg: str) -> None:
    if operation not in ("funnel", "serve"):
        raise ValueError("Tailscale mutation operation is not allowed")
    try:
        subprocess.run(
            [
                cli,
                operation,
                "--bg",
                "--yes",
                f"--https={PORT}",
                f"--set-path={PATH}",
                mode_arg,
            ],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            close_fds=True,
            check=True,
            timeout=TAILSCALE_MUTATE_TIMEOUT_S,
        )
    except subprocess.SubprocessError as exc:
        raise ValueError(
            _format_subprocess_error(f"tailscale {operation} mutation", exc)
        ) from None


def reconcile(cli: str) -> None:
    validated_cli = _validate_cli_path(cli)
    require_cutover_permits()
    hostname, before = host_config(validated_cli)
    address = f"{hostname}:{PORT}"
    healthy = state(before, address)
    verify_serve_routes(before, hostname)
    verify_auth_listener()
    if healthy:
        print("Hermes Funnel route verified")
        return
    require_cutover_permits()
    _run_tailscale_mutation(validated_cli, "funnel", BACKEND)
    after = tailscale_json(validated_cli, "serve", "status")
    if not state(after, address):
        raise ValueError("Hermes Funnel route failed readback")
    if not _exact_equal(
        without_hermes(before, address), without_hermes(after, address)
    ):
        raise ValueError("an unrelated Tailscale route changed during Hermes repair")
    print("Hermes Funnel route restored and other Tailscale routes preserved")


def remove_route(cli: str) -> None:
    validated_cli = _validate_cli_path(cli)
    _ensure_absent_nofollow(MIGRATION, CLEAR_FOR_REMOVE, "removing the Hermes route")
    for unit in FUNNEL_UNITS:
        raw_bytes = _run_bounded_command(
            ["systemctl", "show", unit, "--property=ActiveState", "--value"],
            timeout=SYSTEMCTL_TIMEOUT_S,
            max_stdout_bytes=MAX_SYSTEMCTL_BYTES,
            max_stderr_bytes=MAX_STDERR_BYTES,
            action=f"systemctl show {unit}",
        )
        if type(raw_bytes) is not bytes:
            raise TypeError(f"systemctl show {unit} returned non-bytes output")
        if len(raw_bytes) > MAX_SYSTEMCTL_BYTES:
            raise ValueError(f"systemctl show {unit} output exceeds maximum allowed size")
        observed = raw_bytes.decode("utf-8", errors="replace").strip()
        if observed not in ("inactive", "failed"):
            raise ValueError(f"stop {unit} before removing the Hermes route")

    hostname, before = host_config(validated_cli)
    address = f"{hostname}:{PORT}"
    healthy = state(before, address)
    verify_serve_routes(before, hostname)
    if not port_allocated(before):
        return
    if not _is_https_true(before.get("TCP", {}).get(PORT)):
        raise ValueError("Tailscale port 8443 has an incomplete Hermes listener")
    operation = "funnel" if healthy else "serve"
    _run_tailscale_mutation(validated_cli, operation, "off")
    after = tailscale_json(validated_cli, "serve", "status")
    check_held(after, hostname)
    if not _exact_equal(
        without_hermes(before, address), without_hermes(after, address)
    ):
        raise ValueError("an unrelated Tailscale route changed during Hermes removal")
    print("Hermes Funnel route removed and other Tailscale routes preserved")


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tailscale")
    parser.add_argument("action", choices=("reconcile", "check-held", "remove"))
    args = parser.parse_args(argv)
    try:
        validated_home(os.environ)
        cli = _validate_cli_path(args.tailscale)
        if args.action == "check-held":
            hostname, config = host_config(cli)
            check_held(config, hostname)
        elif args.action == "remove":
            remove_route(cli)
        else:
            reconcile(cli)
    except (
        AttributeError,
        OSError,
        OverflowError,
        TypeError,
        ValueError,
        http.client.HTTPException,
        subprocess.SubprocessError,
    ) as error:
        sys.exit(f"hermes-funnel: {scrub_text(error)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
