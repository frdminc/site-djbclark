#!/usr/bin/env python3
"""Compare discovered issues to .github/tracked-issues.json and append new ones.

The tracked list lives in a data file, not a workflow, so the nightly job can
open a PR with GITHUB_TOKEN (which cannot push changes to workflow files).
Discovery skips repos owned by Daniel's user and orgs (owner-level, plus the
existing exact-repo exclusions).
"""

from __future__ import annotations

import argparse
import errno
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
from typing import Any, Callable
from urllib.parse import urlencode, urlsplit

DEFAULT_TRACKED = Path(".github/tracked-issues.json")
DEFAULT_DISCOVERED = Path("/tmp/discovered-issues.txt")
DEFAULT_NEW = Path("/tmp/new-issues.json")
DEFAULT_RAW = Path("/tmp/raw-issues.json")

# GitHub Search API returns at most 1,000 results (10 pages of 100).
SEARCH_PAGE_SIZE = 100
SEARCH_RESULT_CEILING = 1000
SEARCH_MAX_PAGE = 10
SEARCH_MAX_PER_PAGE = 100

GH_API_TIMEOUT_SECONDS = 60.0
MAX_FILE_BYTES = 8 * 1024 * 1024
MAX_JSON_BYTES = 8 * 1024 * 1024
MAX_JSON_DEPTH = 64
MAX_JSON_NODES = 100_000
MAX_JSON_INT_DIGITS = 4300
MAX_ERROR_TEXT_LEN = 1024
MAX_ERROR_SCAN_CHARS = 65_536
MAX_QUERY_LEN = 2048
MAX_ISSUE_NUMBER = 10**12
MAX_REPO_LEN = 256
MAX_TITLE_LEN = 4096
MAX_URL_LEN = 2048
MAX_STATE_LEN = 64
MAX_AUTHOR_LEN = 128
MAX_TYPE_LEN = 64
MAX_SLUG_LEN = 512
SAFE_FILE_MODE = 0o644
DEFAULT_DIR_MODE = 0o755
_READ_CHUNK_SIZE = 65536
_DARWIN_SYSTEM_LINKS = frozenset({"var", "tmp", "etc"})

_DISALLOWED_UNICODE_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})
_WHITESPACE_CONTROLS = frozenset({"\t", "\n", "\r", "\v", "\f", "\x85", "\u2028", "\u2029"})
_URL_CUT_SEPS = (
    " ",
    "\t",
    "\n",
    "\r",
    "\v",
    "\f",
    "\x85",
    "\u2028",
    "\u2029",
    '"',
    "'",
    "<",
    ">",
)
_SURROGATE_RE = re.compile(r"[\ud800-\udfff]")
_ANSI_ST_RE = re.compile(
    r"(?:\x1b[\]PX^_]|[\x90\x98\x9d\x9e\x9f])[^\x07\x1b\x9c]*(?:\x07|\x1b\\|\x9c|$)"
)
_ANSI_CSI_RE = re.compile(r"(?:\x1b\[|\x9b)[0-?]*[ -/]*(?:[@-~]|$)")
_ANSI_CHARSET_RE = re.compile(r"\x1b[ -/]+(?:[0-~]|\Z)")
_ANSI_ESC_RE = re.compile(r"\x1b[0-~]")
_SCHEME_START_RE = re.compile(r"(?<![A-Za-z0-9+.-])([A-Za-z][A-Za-z0-9+.-]*://)")
_URL_STOP_RE = re.compile(r"[\s\"'<>]")
_HOST_LABEL_RE = re.compile(r"\A[A-Za-z0-9_](?:[A-Za-z0-9_-]*[A-Za-z0-9_])?\Z")
_SECRET_QUERY_RE = re.compile(
    r"([?&#;](?:"
    r"access_token|refresh_token|id_token|auth_token|api_token|client_token|"
    r"private_token|oauth_token|session_token|csrf_token|xsrf_token|"
    r"token|api_key|apikey|x-api-key|access_key|secret_key|private_key|"
    r"api_secret|client_secret|secret|password|passwd|pwd|auth_code|"
    r"authorization|auth|sig|signature|credential|credentials|"
    r"x-amz-signature|x-amz-security-token|x-amz-credential|"
    r"x-goog-signature|x-goog-credential|aws_secret_access_key|aws_access_key_id"
    r")=)([^&#;\s\"'<>]*)",
    re.IGNORECASE,
)
_WHITESPACE_RUN_RE = re.compile(r" {2,}")
_REPO_OWNER_RE = re.compile(r"\A[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?\Z")
_REPO_NAME_RE = re.compile(r"\A[A-Za-z0-9._-]+\Z")
_AUTHOR_RE = re.compile(r"\A[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\[bot\])?\Z")

# Daniel's GitHub login, plus every org from `gh api user/orgs` on 2026-11-23
# (America/New_York). The workflow's GITHUB_TOKEN cannot list those orgs as
# him, so the list is maintained here rather than fetched at runtime.
DANIEL_USER = "djbclark"
DANIEL_ORGS = (
    "Bcfg2",
    "Maynard-Daycare",
    "djbcsipb",
    "frdminc",
    "pikans",
    "pkb-rocks",
)
OWNED_OWNERS = frozenset({DANIEL_USER.lower(), *(org.lower() for org in DANIEL_ORGS)})

# Existing exact-repo exclusions; kept even though the owner filter already
# covers these (they are all under djbclark).
EXCLUDED_REPOS = frozenset(
    {
        "djbclark/stayturgid",
        "djbclark/site-djbclark",
        "djbclark/site-private",
    }
)


def _has_disallowed_controls(text: str) -> bool:
    for ch in text:
        if ch == "\x00" or unicodedata.category(ch) in _DISALLOWED_UNICODE_CATEGORIES:
            return True
    return False


def _check_no_surrogate(text: str, label: str) -> None:
    if _SURROGATE_RE.search(text):
        raise ValueError(f"{label} contains lone surrogate")


def _split_before_qf(body: str) -> tuple[str, str]:
    q_idx = body.find("?")
    h_idx = body.find("#")
    if q_idx == -1 and h_idx == -1:
        return body, ""
    if q_idx == -1:
        cut = h_idx
    elif h_idx == -1:
        cut = q_idx
    else:
        cut = min(q_idx, h_idx)
    return body[:cut], body[cut:]


def _split_host_port(authority: str) -> tuple[str, str | None] | None:
    if not authority:
        return None
    if authority.startswith("["):
        close_idx = authority.find("]")
        if close_idx <= 1:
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
    if not host or len(host) > 253:
        return False
    if host.startswith(".") or host.endswith(".") or ".." in host:
        return False
    for label in host.split("."):
        if not label or len(label) > 63 or not _HOST_LABEL_RE.match(label):
            return False
    return True


def _is_qualified_host(host_port: str) -> bool:
    parsed = _split_host_port(host_port)
    if parsed is None:
        return False
    host, port = parsed
    if port is not None and not _is_valid_port_text(port):
        return False
    if host_port.startswith("["):
        try:
            ipaddress.IPv6Address(host)
        except ValueError:
            return False
        return True
    if not _is_valid_hostname_text(host):
        return False
    return "." in host or host.lower() == "localhost"


def _analyze_url_authority(before_qf: str) -> tuple[bool, str]:
    if "@" not in before_qf:
        return False, before_qf
    slash_idx = before_qf.find("/")
    if slash_idx == -1:
        last_at = before_qf.rfind("@")
        return True, "***@" + before_qf[last_at + 1 :]
    auth_part = before_qf[:slash_idx]
    path_part = before_qf[slash_idx:]
    if "@" in auth_part:
        last_at_in_auth = auth_part.rfind("@")
        host_after_auth = auth_part[last_at_in_auth + 1 :]
        if "@" not in path_part:
            return True, "***@" + before_qf[last_at_in_auth + 1 :]
        if path_part.startswith("/@") and _is_qualified_host(host_after_auth):
            return True, "***@" + before_qf[last_at_in_auth + 1 :]
        last_at = before_qf.rfind("@")
        return True, "***@" + before_qf[last_at + 1 :]
    # No '@' before the first '/': distinguish clean host[:port]/@path from
    # non-RFC slash-containing credentials such as user:pa/ss@host/path.
    parsed = _split_host_port(auth_part)
    if parsed is None:
        last_at = before_qf.rfind("@")
        return True, "***@" + before_qf[last_at + 1 :]
    host, port = parsed
    is_ipv6 = auth_part.startswith("[")
    if port is not None and not _is_valid_port_text(port):
        last_at = before_qf.rfind("@")
        return True, "***@" + before_qf[last_at + 1 :]
    if is_ipv6:
        try:
            ipaddress.IPv6Address(host)
        except ValueError:
            last_at = before_qf.rfind("@")
            return True, "***@" + before_qf[last_at + 1 :]
        host_qualified = True
    else:
        if not _is_valid_hostname_text(host):
            last_at = before_qf.rfind("@")
            return True, "***@" + before_qf[last_at + 1 :]
        host_qualified = "." in host or host.lower() == "localhost"
    at_in_path = path_part.find("@")
    next_slash = path_part.find("/", at_in_path + 1)
    raw_after_at = (
        path_part[at_in_path + 1 :] if next_slash == -1 else path_part[at_in_path + 1 : next_slash]
    )
    after_at = raw_after_at.rstrip(",;)`")
    after_at_is_host = _is_qualified_host(after_at)
    starts_seg_at = path_part[at_in_path - 1] == "/"
    if not host_qualified and port is None:
        if path_part.startswith("/@") and not after_at_is_host:
            return False, before_qf
        last_at = before_qf.rfind("@")
        return True, "***@" + before_qf[last_at + 1 :]
    if port is not None and after_at_is_host:
        last_at = before_qf.rfind("@")
        return True, "***@" + before_qf[last_at + 1 :]
    if not starts_seg_at and after_at_is_host:
        last_at = before_qf.rfind("@")
        return True, "***@" + before_qf[last_at + 1 :]
    return False, before_qf


def _redact_url_creds(text: str) -> str:
    matches = list(_SCHEME_START_RE.finditer(text))
    if not matches:
        return _SECRET_QUERY_RE.sub(r"\1***", text)
    out: list[str] = []
    pos = 0
    in_url_query = False
    last_idx = len(matches) - 1
    for idx, match in enumerate(matches):
        if match.start() > pos:
            gap = text[pos : match.start()]
            out.append(_SECRET_QUERY_RE.sub(r"\1***", gap))
            in_url_query = False
        next_start = matches[idx + 1].start() if idx < last_idx else len(text)
        stop_match = _URL_STOP_RE.search(text, match.end(), next_start)
        body_end = stop_match.start() if stop_match is not None else next_start
        body = text[match.end() : body_end]
        trailing_sep = ""
        if idx < last_idx and body_end == next_start and body and body[-1] in (",", ";"):
            trailing_sep = body[-1]
            body = body[:-1]
        before_qf, qf = _split_before_qf(body)
        _, redacted_before = _analyze_url_authority(before_qf)
        if in_url_query:
            redacted_body = _SECRET_QUERY_RE.sub(r"\1***", redacted_before + qf)
        elif qf:
            redacted_body = redacted_before + _SECRET_QUERY_RE.sub(r"\1***", qf)
        else:
            redacted_body = redacted_before
        out.append(match.group(1))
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
        out.append(_SECRET_QUERY_RE.sub(r"\1***", text[pos:]))
    return "".join(out)


def _sanitize_stderr_text(text: str, max_len: int = MAX_ERROR_TEXT_LEN) -> str:
    if len(text) > MAX_ERROR_SCAN_CHARS:
        cut = text[:MAX_ERROR_SCAN_CHARS]
        if text[MAX_ERROR_SCAN_CHARS] not in _URL_CUT_SEPS:
            # Avoid leaving a partial URL credential token split across the scan cap.
            last_sep = max(cut.rfind(sep) for sep in _URL_CUT_SEPS)
            tail = cut[last_sep + 1 :]
            last_scheme = None
            for match in _SCHEME_START_RE.finditer(tail):
                last_scheme = match
            if last_scheme is not None:
                cut = cut[: last_sep + 1 + last_scheme.start()] + last_scheme.group(1) + "***"
        text = cut
    cleaned = _ANSI_ST_RE.sub("", text)
    cleaned = _ANSI_CSI_RE.sub("", cleaned)
    cleaned = _ANSI_CHARSET_RE.sub("", cleaned)
    cleaned = _ANSI_ESC_RE.sub("", cleaned)
    chars: list[str] = []
    for ch in cleaned:
        if ch in _WHITESPACE_CONTROLS:
            chars.append(" ")
        elif ch == "\x00" or unicodedata.category(ch) in _DISALLOWED_UNICODE_CATEGORIES:
            continue
        else:
            chars.append(ch)
    sanitized = "".join(chars)
    sanitized = _redact_url_creds(sanitized)
    sanitized = _WHITESPACE_RUN_RE.sub(" ", sanitized).strip()
    if len(sanitized) > max_len:
        return sanitized[:max_len]
    return sanitized


def _validate_clean_str(
    value: Any,
    field: str,
    *,
    allow_empty: bool = False,
    max_len: int = MAX_TITLE_LEN,
) -> str:
    if not isinstance(value, str):
        raise TypeError(f"{field} must be a string")
    if len(value) > max_len:
        raise ValueError(f"{field} exceeds maximum length ({max_len})")
    if _has_disallowed_controls(value):
        raise ValueError(f"{field} contains disallowed control characters")
    if not allow_empty and not value.strip():
        raise ValueError(f"{field} must not be empty")
    return value


def _validate_repo(value: Any, field: str = "repository") -> str:
    repo = _validate_clean_str(value, field, allow_empty=False, max_len=MAX_REPO_LEN)
    if repo != repo.strip() or repo.count("/") != 1:
        raise ValueError(f"{field} must be in owner/name format")
    owner, name = repo.split("/", 1)
    if (
        not _REPO_OWNER_RE.match(owner)
        or not _REPO_NAME_RE.match(name)
        or name in (".", "..")
    ):
        raise ValueError(f"{field} is not a valid repository identifier")
    return repo


def _validate_author(value: Any) -> str:
    author = _validate_clean_str(value, "author", allow_empty=False, max_len=MAX_AUTHOR_LEN)
    if not _AUTHOR_RE.match(author):
        raise ValueError("author contains invalid characters")
    return author


def _validate_optional_author_fields(item: dict) -> None:
    if "author" in item and item["author"] is not None:
        raw_author = item["author"]
        if isinstance(raw_author, dict):
            if "login" in raw_author and raw_author["login"] is not None:
                _validate_clean_str(
                    raw_author["login"], "author.login", allow_empty=True, max_len=MAX_AUTHOR_LEN
                )
        else:
            _validate_clean_str(raw_author, "author", allow_empty=True, max_len=MAX_AUTHOR_LEN)
    if "user" in item and item["user"] is not None:
        raw_user = item["user"]
        if not isinstance(raw_user, dict):
            raise TypeError("user must be a dict or None")
        if "login" in raw_user and raw_user["login"] is not None:
            _validate_clean_str(
                raw_user["login"], "user.login", allow_empty=True, max_len=MAX_AUTHOR_LEN
            )


def _validate_issue_int(value: Any, field: str = "number") -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{field} must be an integer")
    if value < 1 or value > MAX_ISSUE_NUMBER:
        raise ValueError(f"{field} must be between 1 and {MAX_ISSUE_NUMBER}")
    return value


def _validate_issue_number_str(value: Any, field: str = "number") -> str:
    if isinstance(value, bool):
        raise TypeError(f"{field} must not be a bool")
    if isinstance(value, int):
        if value < 1 or value > MAX_ISSUE_NUMBER:
            raise ValueError(f"{field} must be between 1 and {MAX_ISSUE_NUMBER}")
        return str(value)
    if isinstance(value, str):
        text = _validate_clean_str(value, field, allow_empty=False, max_len=20)
        if not text.isascii() or not text.isdigit():
            raise ValueError(f"{field} must contain only ASCII digits")
        if text.startswith("0"):
            raise ValueError(f"{field} must not have leading zeros")
        parsed = int(text)
        if parsed < 1 or parsed > MAX_ISSUE_NUMBER:
            raise ValueError(f"{field} must be between 1 and {MAX_ISSUE_NUMBER}")
        return text
    raise TypeError(f"{field} must be an integer or numeric string")


def _validate_url(value: Any, field: str = "url", *, allow_empty: bool = False) -> str:
    url = _validate_clean_str(value, field, allow_empty=allow_empty, max_len=MAX_URL_LEN)
    if not url:
        return url
    if any(ch.isspace() for ch in url):
        raise ValueError(f"{field} must not contain whitespace")
    parts = urlsplit(url)
    if parts.scheme not in ("https", "http") or not parts.hostname:
        raise ValueError(f"{field} must be an http or https URL with a hostname")
    try:
        port = parts.port
    except ValueError as exc:
        raise ValueError(f"{field} has an invalid port") from exc
    if port is not None and not (1 <= port <= 65535):
        raise ValueError(f"{field} has an invalid port")
    if parts.username is not None or parts.password is not None or "@" in parts.netloc:
        raise ValueError(f"{field} must not contain embedded credentials")
    scheme_sep = url.find("://")
    if scheme_sep != -1:
        before_qf, _ = _split_before_qf(url[scheme_sep + 3 :])
        has_creds, _ = _analyze_url_authority(before_qf)
        if has_creds:
            raise ValueError(f"{field} must not contain embedded credentials")
    return url


def _validate_positive_int(value: Any, field: str, maximum: int | None = None) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{field} must be an integer")
    if value < 1:
        raise ValueError(f"{field} must be positive")
    if maximum is not None and value > maximum:
        raise ValueError(f"{field} must be <= {maximum}")
    return value


def _validate_search_params(query: str, page: int, per_page: int) -> tuple[str, int, int]:
    clean_query = _validate_clean_str(query, "query", allow_empty=False, max_len=MAX_QUERY_LEN)
    clean_page = _validate_positive_int(page, "page", SEARCH_MAX_PAGE)
    clean_per_page = _validate_positive_int(per_page, "per_page", SEARCH_MAX_PER_PAGE)
    return clean_query, clean_page, clean_per_page


def _validate_timeout(timeout: Any) -> float:
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
        raise TypeError("timeout must be a positive finite number")
    try:
        result = float(timeout)
    except (OverflowError, ValueError, TypeError) as exc:
        raise ValueError("timeout must be a positive finite number") from exc
    if not math.isfinite(result) or result <= 0:
        raise ValueError("timeout must be a positive finite number")
    return result


def _prescan_json_bounds(
    text: str,
    *,
    max_depth: int,
    max_nodes: int,
    label: str,
) -> None:
    depth = 0
    in_string = False
    escaped = False
    token_hint = 0
    for ch in text:
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
        elif ch == '"':
            in_string = True
        elif ch in ("{", "["):
            depth += 1
            token_hint += 1
            if depth > max_depth:
                raise ValueError(f"{label} exceeds maximum nesting depth ({max_depth})")
            if token_hint > max_nodes:
                raise ValueError(f"{label} exceeds maximum node count ({max_nodes})")
        elif ch in ("}", "]"):
            if depth > 0:
                depth -= 1
        elif ch == ",":
            token_hint += 1
            if token_hint > max_nodes:
                raise ValueError(f"{label} exceeds maximum node count ({max_nodes})")


def _strict_json_loads(
    raw_data: bytes | str,
    *,
    max_bytes: int | None = None,
    max_depth: int | None = None,
    max_nodes: int | None = None,
    max_int_digits: int | None = None,
    label: str = "JSON",
) -> Any:
    byte_limit = MAX_JSON_BYTES if max_bytes is None else max_bytes
    depth_limit = MAX_JSON_DEPTH if max_depth is None else max_depth
    node_limit = MAX_JSON_NODES if max_nodes is None else max_nodes
    int_digit_limit = MAX_JSON_INT_DIGITS if max_int_digits is None else max_int_digits
    if isinstance(raw_data, (bytes, bytearray)):
        if len(raw_data) > byte_limit:
            raise ValueError(f"{label} exceeds maximum size ({byte_limit} bytes)")
        try:
            text = raw_data.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise ValueError(f"{label} is not valid UTF-8") from exc
    elif isinstance(raw_data, str):
        if len(raw_data) > byte_limit:
            raise ValueError(f"{label} exceeds maximum size ({byte_limit} bytes)")
        try:
            encoded = raw_data.encode("utf-8", errors="strict")
        except UnicodeEncodeError as exc:
            raise ValueError(f"{label} contains lone surrogate") from exc
        if len(encoded) > byte_limit:
            raise ValueError(f"{label} exceeds maximum size ({byte_limit} bytes)")
        text = raw_data
    else:
        raise TypeError(f"{label} input must be str or bytes")

    _prescan_json_bounds(text, max_depth=depth_limit, max_nodes=node_limit, label=label)

    def _reject_constant(token: str) -> Any:
        raise ValueError(f"{label} must not contain non-finite constant {token!r}")

    def _parse_float(token: str) -> float:
        value = float(token)
        if not math.isfinite(value):
            raise ValueError(f"{label} contains non-finite float {token!r}")
        return value

    def _parse_int(token: str) -> int:
        digits = token.removeprefix("-")
        if len(digits) > int_digit_limit:
            raise ValueError(f"{label} integer exceeds {int_digit_limit} digits")
        try:
            return int(token)
        except ValueError as exc:
            raise ValueError(f"{label} contains invalid integer") from exc

    def _object_pairs_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        obj: dict[str, Any] = {}
        for key, value in pairs:
            _check_no_surrogate(key, label)
            if key in obj:
                raise ValueError(f"{label} contains duplicate object key")
            obj[key] = value
        return obj

    try:
        parsed = json.loads(
            text,
            object_pairs_hook=_object_pairs_hook,
            parse_constant=_reject_constant,
            parse_float=_parse_float,
            parse_int=_parse_int,
        )
    except RecursionError as exc:
        raise ValueError(f"{label} exceeds maximum nesting depth") from exc

    stack: list[Any] = [parsed]
    nodes = 0
    while stack:
        current = stack.pop()
        nodes += 1
        if nodes > node_limit:
            raise ValueError(f"{label} exceeds maximum node count ({node_limit})")
        if isinstance(current, str):
            _check_no_surrogate(current, label)
        elif isinstance(current, dict):
            stack.extend(current.values())
        elif isinstance(current, list):
            stack.extend(current)
    return parsed


def _reject_surrogates_in_obj(value: Any, label: str) -> None:
    stack: list[Any] = [value]
    while stack:
        current = stack.pop()
        if isinstance(current, str):
            _check_no_surrogate(current, label)
        elif isinstance(current, dict):
            for key, item in current.items():
                if isinstance(key, str):
                    _check_no_surrogate(key, label)
                stack.append(item)
        elif isinstance(current, (list, tuple)):
            stack.extend(current)


def _strict_json_dumps_bytes(value: Any, label: str = "JSON") -> bytes:
    _reject_surrogates_in_obj(value, label)
    text = json.dumps(value, indent=2, allow_nan=False) + "\n"
    try:
        return text.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise ValueError(f"{label} contains lone surrogate") from exc


def _safe_close(fd: int) -> None:
    if fd < 0:
        return
    try:
        os.close(fd)
    except OSError:
        pass


def _validate_path_arg(path: Path | str) -> tuple[Path, str]:
    raw = os.fspath(path)
    if not isinstance(raw, str):
        raise TypeError("path must be a string path")
    if not raw or _has_disallowed_controls(raw):
        raise ValueError("path must be non-empty and free of control characters")
    if raw.endswith(os.sep) or (os.altsep is not None and raw.endswith(os.altsep)):
        raise ValueError("path must refer to a file, not a directory")
    path_obj = Path(raw)
    if ".." in path_obj.parts:
        raise ValueError("path must not contain '..' traversal segments")
    name = path_obj.name
    if not name or name in (".", ".."):
        raise ValueError("path must end with a regular file name")
    return path_obj, name


def _open_darwin_system_dir(cur_fd: int, part: str, dir_flags: int, path_str: str) -> int:
    st = os.lstat(part, dir_fd=cur_fd)
    if not stat.S_ISLNK(st.st_mode):
        return os.open(part, dir_flags, dir_fd=cur_fd)
    if st.st_uid != 0:
        raise OSError(errno.ELOOP, f"refusing untrusted symlink component {part!r}", path_str)
    target = os.readlink(part, dir_fd=cur_fd)
    if target not in (f"private/{part}", f"/private/{part}"):
        raise OSError(errno.ELOOP, f"refusing unexpected symlink target for {part!r}", path_str)
    private_fd = -1
    target_fd = -1
    try:
        private_fd = os.open("private", dir_flags, dir_fd=cur_fd)
        priv_st = os.fstat(private_fd)
        if not stat.S_ISDIR(priv_st.st_mode) or priv_st.st_uid != 0:
            raise OSError(errno.ELOOP, "refusing untrusted 'private' directory", path_str)
        target_fd = os.open(part, dir_flags, dir_fd=private_fd)
        target_st = os.fstat(target_fd)
        if not stat.S_ISDIR(target_st.st_mode) or target_st.st_uid != 0:
            raise OSError(errno.ELOOP, f"refusing untrusted directory for {part!r}", path_str)
        result_fd = target_fd
        target_fd = -1
        return result_fd
    finally:
        _safe_close(target_fd)
        _safe_close(private_fd)


def _open_parent_dir_fd(path: Path | str, *, create: bool = False) -> tuple[int, str]:
    path_obj, name = _validate_path_arg(path)
    path_str = os.fspath(path_obj)
    dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    is_abs = path_obj.is_absolute()
    anchor = os.sep if is_abs else "."
    components = path_obj.parts[1:-1] if is_abs else path_obj.parts[:-1]

    cur_fd = os.open(anchor, dir_flags)
    try:
        for idx, part in enumerate(components):
            if not part or part == ".":
                continue
            if (
                is_abs
                and idx == 0
                and sys.platform == "darwin"
                and part in _DARWIN_SYSTEM_LINKS
            ):
                next_fd = _open_darwin_system_dir(cur_fd, part, dir_flags, path_str)
            else:
                try:
                    next_fd = os.open(part, dir_flags, dir_fd=cur_fd)
                except FileNotFoundError:
                    if not create:
                        raise
                    try:
                        os.mkdir(part, DEFAULT_DIR_MODE, dir_fd=cur_fd)
                    except FileExistsError:
                        pass
                    next_fd = os.open(part, dir_flags, dir_fd=cur_fd)
            old_fd = cur_fd
            cur_fd = next_fd
            _safe_close(old_fd)
    except BaseException:
        _safe_close(cur_fd)
        raise
    return cur_fd, name


def _read_regular_file_bytes(
    path: Path | str,
    *,
    max_bytes: int | None = None,
) -> bytes:
    byte_limit = MAX_FILE_BYTES if max_bytes is None else max_bytes
    dir_fd, name = _open_parent_dir_fd(path, create=False)
    fd = -1
    try:
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
        fd = os.open(name, flags, dir_fd=dir_fd)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(errno.EINVAL, "path is not a regular file", os.fspath(path))
        if st.st_size > byte_limit:
            raise ValueError(f"{path} exceeds maximum size ({byte_limit} bytes)")
        chunks: list[bytes] = []
        total = 0
        while True:
            remaining = byte_limit + 1 - total
            chunk = os.read(fd, min(_READ_CHUNK_SIZE, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total > byte_limit:
                raise ValueError(f"{path} exceeds maximum size ({byte_limit} bytes)")
        return b"".join(chunks)
    finally:
        _safe_close(fd)
        _safe_close(dir_fd)


def _read_regular_file_text(
    path: Path | str,
    *,
    max_bytes: int | None = None,
) -> str:
    data = _read_regular_file_bytes(path, max_bytes=max_bytes)
    try:
        return data.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise ValueError(f"{path} is not valid UTF-8") from exc


def _resolve_target_mode(dir_fd: int, name: str, path_str: str) -> int:
    try:
        st = os.lstat(name, dir_fd=dir_fd)
    except FileNotFoundError:
        return SAFE_FILE_MODE
    if stat.S_ISLNK(st.st_mode):
        raise OSError(errno.ELOOP, "refusing to overwrite symlink", path_str)
    if not stat.S_ISREG(st.st_mode):
        raise OSError(errno.EINVAL, "refusing to overwrite non-regular file", path_str)
    return st.st_mode & 0o777


def _make_temp_name(name: str) -> str:
    candidate = f".{name}.{os.getpid()}.{secrets.token_hex(8)}.tmp"
    if len(candidate.encode("utf-8")) > 240:
        return f".tmp.{os.getpid()}.{secrets.token_hex(8)}"
    return candidate


def _atomic_write_bytes(path: Path | str, data: bytes) -> None:
    if not isinstance(data, bytes):
        raise TypeError("data must be bytes")
    dir_fd, name = _open_parent_dir_fd(path, create=True)
    path_str = os.fspath(path)
    fd = -1
    tmp_name: str | None = None
    tmp_created = False
    try:
        mode = _resolve_target_mode(dir_fd, name, path_str)
        tmp_flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW | os.O_CLOEXEC
        for _ in range(16):
            candidate = _make_temp_name(name)
            try:
                fd = os.open(candidate, tmp_flags, 0o600, dir_fd=dir_fd)
                tmp_name = candidate
                tmp_created = True
                break
            except FileExistsError:
                continue
        if not tmp_created or tmp_name is None:
            raise OSError(errno.EEXIST, "could not allocate unique temp file", path_str)

        view = memoryview(data)
        written = 0
        while written < len(view):
            n = os.write(fd, view[written:])
            if n <= 0:
                raise OSError(errno.EIO, "short write returned no progress", path_str)
            written += n

        os.fchmod(fd, mode)
        os.fsync(fd)
        fd_to_close = fd
        fd = -1
        os.close(fd_to_close)

        os.replace(tmp_name, name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        tmp_created = False
        try:
            os.fsync(dir_fd)
        except OSError as exc:
            if exc.errno not in (errno.EINVAL, errno.EROFS):
                raise
    except BaseException:
        _safe_close(fd)
        fd = -1
        if tmp_created and tmp_name is not None:
            try:
                os.unlink(tmp_name, dir_fd=dir_fd)
            except OSError:
                pass
        raise
    finally:
        _safe_close(fd)
        _safe_close(dir_fd)


def search_qualifiers() -> list[str]:
    """GitHub search qualifiers that skip Daniel's user and orgs."""
    return [f"-user:{DANIEL_USER}", *(f"-org:{org}" for org in DANIEL_ORGS)]


def search_query(author: str = DANIEL_USER) -> str:
    """Lexical issue search matching the old `gh search issues --author` call."""
    clean_author = _validate_author(author)
    return " ".join(["is:issue", f"author:{clean_author}", *search_qualifiers()])


def normalize_search_item(item: dict) -> dict:
    """Map a Search API or `gh search` item to the discover script's raw shape."""
    if not isinstance(item, dict):
        raise TypeError("search item must be a dict")
    _validate_optional_author_fields(item)
    nwo = ""
    repo = item.get("repository")
    if repo is not None:
        if not isinstance(repo, dict):
            raise TypeError("repository must be a dict or None")
        raw_nwo = repo.get("nameWithOwner")
        if raw_nwo is not None:
            nwo = _validate_clean_str(
                raw_nwo, "repository.nameWithOwner", allow_empty=True, max_len=MAX_REPO_LEN
            )
    if not nwo:
        raw_repo_url = item.get("repository_url")
        if raw_repo_url is not None:
            repo_url = _validate_clean_str(
                raw_repo_url, "repository_url", allow_empty=True, max_len=MAX_URL_LEN
            )
            if repo_url:
                _validate_url(repo_url, "repository_url")
                marker = "/repos/"
                if marker in repo_url:
                    nwo = repo_url.split(marker, 1)[1].strip("/")
    clean_nwo = _validate_repo(nwo, "repository.nameWithOwner")
    number = _validate_issue_int(item.get("number"), "number")
    title = _validate_clean_str(
        item.get("title", ""), "title", allow_empty=True, max_len=MAX_TITLE_LEN
    )
    state = _validate_clean_str(
        item.get("state", "open"), "state", allow_empty=True, max_len=MAX_STATE_LEN
    )
    raw_url = item.get("url")
    raw_html_url = item.get("html_url")
    url_candidate = ""
    if raw_url is not None:
        url_candidate = _validate_clean_str(raw_url, "url", allow_empty=True, max_len=MAX_URL_LEN)
    if raw_html_url is not None:
        html_url = _validate_clean_str(
            raw_html_url, "html_url", allow_empty=True, max_len=MAX_URL_LEN
        )
        if not url_candidate:
            url_candidate = html_url
    if not url_candidate:
        url_candidate = f"https://github.com/{clean_nwo}/issues/{number}"
    url = _validate_url(url_candidate, "url", allow_empty=False)
    return {
        "repository": {"nameWithOwner": clean_nwo},
        "number": number,
        "title": title,
        "state": state,
        "url": url,
    }


def search_issues_path(query: str, page: int, per_page: int = SEARCH_PAGE_SIZE) -> str:
    """Build a URL-encoded /search/issues path.

    Encoding the query in the path avoids `gh api -f q=...` splitting on
    spaces or treating `-user:`/`-org:` terms as flags (that is what let
    pull requests into the Actions run on 2026-11-25).
    """
    clean_query, clean_page, clean_per_page = _validate_search_params(query, page, per_page)
    return "search/issues?" + urlencode(
        {"q": clean_query, "per_page": clean_per_page, "page": clean_page}
    )


def is_pull_request(item: dict) -> bool:
    """True when a Search API or gh-search item is a pull request."""
    if not isinstance(item, dict):
        raise TypeError("search item must be a dict")
    if item.get("pull_request"):
        return True
    for key in ("html_url", "url"):
        raw = item.get(key)
        if raw is not None:
            url = _validate_clean_str(raw, key, allow_empty=True, max_len=MAX_URL_LEN)
            if "/pull/" in url:
                return True
    return False


def fetch_search_page(
    query: str,
    page: int,
    per_page: int = SEARCH_PAGE_SIZE,
    timeout: float = GH_API_TIMEOUT_SECONDS,
) -> dict:
    """Fetch one Search API page via `gh api`. Does not print the token."""
    clean_query, clean_page, clean_per_page = _validate_search_params(query, page, per_page)
    clean_timeout = _validate_timeout(timeout)
    try:
        proc = subprocess.run(
            [
                "gh",
                "api",
                "--method",
                "GET",
                search_issues_path(clean_query, clean_page, clean_per_page),
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            stdin=subprocess.DEVNULL,
            timeout=clean_timeout,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(f"gh api search/issues timed out (page {clean_page})") from exc
    except (OSError, subprocess.SubprocessError) as exc:
        detail = _sanitize_stderr_text(str(exc))
        raise RuntimeError(
            f"gh api search/issues failed to run (page {clean_page}): {detail}"
        ) from exc
    if proc.returncode != 0:
        err = _sanitize_stderr_text(proc.stderr or proc.stdout or "")
        raise RuntimeError(f"gh api search/issues failed (page {clean_page}): {err}")
    raw_stdout = proc.stdout
    if raw_stdout is None or raw_stdout == "" or raw_stdout == b"":
        payload: bytes | str = "{}"
    elif isinstance(raw_stdout, (bytes, bytearray, str)):
        payload = raw_stdout
    else:
        raise TypeError("search/issues stdout must be str or bytes")
    data = _strict_json_loads(payload, label="search/issues response")
    if not isinstance(data, dict):
        raise ValueError("search/issues response must be an object")
    return data


def search_all_issue_pages(
    query: str,
    *,
    fetch_page: Callable[[str, int, int], dict] | None = None,
    page_size: int = SEARCH_PAGE_SIZE,
    ceiling: int = SEARCH_RESULT_CEILING,
) -> tuple[list[dict], dict]:
    """Walk every Search API page up to GitHub's 1,000-result ceiling.

    fetch_page(query, page, per_page) must return a Search API payload
    ({total_count, items, incomplete_results}). Tests inject a fake.
    """
    fetch = fetch_page or fetch_search_page
    clean_query = _validate_clean_str(query, "query", allow_empty=False, max_len=MAX_QUERY_LEN)
    if (
        isinstance(page_size, bool)
        or not isinstance(page_size, int)
        or isinstance(ceiling, bool)
        or not isinstance(ceiling, int)
        or page_size < 1
        or ceiling < 1
    ):
        raise ValueError("page_size and ceiling must be positive")
    items: list[dict] = []
    total_count = 0
    incomplete = False
    page = 1
    max_pages = (ceiling + page_size - 1) // page_size
    while page <= max_pages and len(items) < ceiling:
        payload = fetch(clean_query, page, page_size)
        if not isinstance(payload, dict):
            raise TypeError(f"search/issues page {page} payload must be a dict")
        raw_total = payload.get("total_count")
        if raw_total is None:
            total_count = 0
        elif isinstance(raw_total, bool) or not isinstance(raw_total, int) or raw_total < 0:
            raise ValueError(f"search/issues page {page} total_count must be a non-negative int")
        else:
            total_count = raw_total
        if payload.get("incomplete_results"):
            incomplete = True
        raw_items = payload.get("items")
        if raw_items is None:
            raw_items = []
        if not isinstance(raw_items, list):
            raise ValueError(f"search/issues page {page} items must be a list")
        if not raw_items:
            break
        remaining = ceiling - len(items)
        page_slice = raw_items[:remaining]
        for entry in page_slice:
            if not isinstance(entry, dict):
                raise TypeError(f"search/issues page {page} item must be a dict")
        items.extend(page_slice)
        if len(raw_items) < page_size or len(items) >= ceiling:
            break
        page += 1
    stats = {
        "total_count": total_count,
        "fetched": len(items),
        "pages": page,
        "hit_ceiling": total_count > ceiling,
        "incomplete_results": incomplete,
    }
    dropped_prs = sum(1 for item in items if is_pull_request(item))
    issues = [normalize_search_item(item) for item in items if not is_pull_request(item)]
    stats["fetched"] = len(issues)
    stats["dropped_prs"] = dropped_prs
    return issues, stats


def warn_search_limits(stats: dict, file: Any = None) -> None:
    """Log when the 1,000-result ceiling or incomplete_results was hit."""
    out = sys.stderr if file is None else file
    if stats.get("hit_ceiling"):
        print(
            "warning: GitHub issue search reported "
            f"total_count={stats['total_count']} but only the first "
            f"{SEARCH_RESULT_CEILING} results are available; later matches "
            "were skipped",
            file=out,
        )
    if stats.get("incomplete_results"):
        print(
            "warning: GitHub issue search returned incomplete_results=true; "
            "some matches may be missing",
            file=out,
        )
    dropped = stats.get("dropped_prs") or 0
    if dropped:
        print(
            f"warning: dropped {dropped} pull request(s) from search results "
            "(query should have been issues only)",
            file=out,
        )


def cmd_search(args: argparse.Namespace) -> int:
    issues, stats = search_all_issue_pages(
        search_query(), fetch_page=getattr(args, "fetch_page", None)
    )
    payload = _strict_json_dumps_bytes(issues, label=str(args.raw))
    _atomic_write_bytes(args.raw, payload)
    warn_search_limits(stats)
    print(
        f"Fetched {stats['fetched']} issues "
        f"(total_count={stats['total_count']}, pages={stats['pages']}, "
        f"dropped_prs={stats.get('dropped_prs', 0)})"
    )
    return 0


def repo_owner(name_with_owner: str) -> str:
    clean = _validate_repo(name_with_owner, "name_with_owner")
    return clean.split("/", 1)[0].lower()


def is_excluded_repo(name_with_owner: str) -> bool:
    raw = _validate_clean_str(
        name_with_owner, "name_with_owner", allow_empty=True, max_len=MAX_REPO_LEN
    )
    nwo = raw.strip()
    if not nwo or "/" not in nwo:
        return False
    clean_nwo = _validate_repo(nwo, "name_with_owner")
    if clean_nwo.lower() in EXCLUDED_REPOS:
        return True
    return repo_owner(clean_nwo) in OWNED_OWNERS


def raw_item_repo(item: dict) -> str:
    if not isinstance(item, dict):
        raise TypeError("issue item must be a dict")
    repo = item.get("repository")
    if repo is not None:
        if not isinstance(repo, dict):
            raise TypeError("repository must be a dict or None")
        raw_nwo = repo.get("nameWithOwner")
        if raw_nwo is None:
            return ""
        nwo = _validate_clean_str(
            raw_nwo, "repository.nameWithOwner", allow_empty=True, max_len=MAX_REPO_LEN
        )
        return _validate_repo(nwo, "repository.nameWithOwner") if nwo else ""
    fallback = item.get("repo")
    if fallback is None:
        return ""
    nwo = _validate_clean_str(fallback, "repo", allow_empty=True, max_len=MAX_REPO_LEN)
    return _validate_repo(nwo, "repo") if nwo else ""


def filter_raw_issues(issues: list[dict]) -> list[dict]:
    if not isinstance(issues, list):
        raise TypeError("issues must be a list")
    kept = []
    for item in issues:
        if not isinstance(item, dict):
            raise TypeError("issue item must be a dict")
        _validate_optional_author_fields(item)
        if "number" in item:
            _validate_issue_number_str(item["number"], "number")
        if "title" in item and item["title"] is not None:
            _validate_clean_str(item["title"], "title", allow_empty=True, max_len=MAX_TITLE_LEN)
        if "url" in item and item["url"] is not None:
            _validate_url(item["url"], "url", allow_empty=True)
        nwo = raw_item_repo(item)
        if nwo and not is_excluded_repo(nwo):
            kept.append(item)
    return kept


def write_discovered_outputs(issues: list[dict], json_path: Path, txt_path: Path) -> None:
    if not isinstance(issues, list):
        raise TypeError("issues must be a list")
    lines: list[str] = []
    for item in issues:
        if not isinstance(item, dict):
            raise TypeError("issue item must be a dict")
        _validate_optional_author_fields(item)
        repo = _validate_repo(raw_item_repo(item), "repo")
        num = _validate_issue_number_str(item.get("number"), "number")
        title = _validate_clean_str(
            item.get("title", ""), "title", allow_empty=True, max_len=MAX_TITLE_LEN
        )
        raw_url = item.get("url")
        if raw_url is not None and raw_url != "":
            url = _validate_url(raw_url, "url", allow_empty=False)
        else:
            url = _validate_url(f"https://github.com/{repo}/issues/{num}", "url", allow_empty=False)
        state = _validate_clean_str(
            item.get("state", "open"), "state", allow_empty=True, max_len=MAX_STATE_LEN
        )
        lines.append(f"{repo}|||{num}|||{title}|||{state}|||{url}")
    json_bytes = _strict_json_dumps_bytes(issues, label=str(json_path))
    txt_text = "\n".join(lines) + ("\n" if lines else "")
    try:
        txt_bytes = txt_text.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise ValueError(f"{txt_path} contains lone surrogate") from exc
    _atomic_write_bytes(json_path, json_bytes)
    _atomic_write_bytes(txt_path, txt_bytes)


def _validate_tracked_item(item: Any) -> dict:
    if not isinstance(item, dict):
        raise TypeError("tracked item must be a dict")
    _validate_repo(item.get("repo"), "repo")
    _validate_issue_number_str(item.get("number"), "number")
    if "slug" in item and item["slug"] is not None:
        _validate_clean_str(item["slug"], "slug", allow_empty=False, max_len=MAX_SLUG_LEN)
    if "type" in item and item["type"] is not None:
        _validate_clean_str(item["type"], "type", allow_empty=False, max_len=MAX_TYPE_LEN)
    return item


def load_tracked(path: Path = DEFAULT_TRACKED) -> list[dict]:
    data = _strict_json_loads(_read_regular_file_bytes(path), label=str(path))
    if not isinstance(data, dict):
        raise TypeError(f"{path} must contain a JSON object")
    issues = data.get("issue")
    if not isinstance(issues, list):
        raise ValueError(f"{path} must contain an 'issue' list")
    for item in issues:
        _validate_tracked_item(item)
    return issues


def tracked_keys(issues: list[dict]) -> set[str]:
    if not isinstance(issues, list):
        raise TypeError("issues must be a list")
    keys: set[str] = set()
    for item in issues:
        if not isinstance(item, dict):
            raise TypeError("tracked item must be a dict")
        repo = _validate_repo(item.get("repo"), "repo")
        num = _validate_issue_number_str(item.get("number"), "number")
        keys.add(f"{repo}#{num}")
    return keys


def parse_discovered(path: Path = DEFAULT_DISCOVERED) -> list[dict]:
    text = _read_regular_file_text(path)
    items: list[dict] = []
    for raw in text.split("\n"):
        raw = raw.removesuffix("\r")
        if _has_disallowed_controls(raw):
            raise ValueError(f"{path} contains disallowed control characters")
        line = raw.strip()
        if not line:
            continue
        parts = line.split("|||")
        if len(parts) < 3:
            continue
        repo = _validate_repo(parts[0], "repo")
        num = _validate_issue_number_str(parts[1], "number")
        title = _validate_clean_str(parts[2], "title", allow_empty=True, max_len=MAX_TITLE_LEN)
        if len(parts) > 4:
            url = _validate_url(parts[4], "url", allow_empty=False)
        else:
            url = _validate_url(f"https://github.com/{repo}/issues/{num}", "url", allow_empty=False)
        items.append({"repo": repo, "number": num, "title": title, "url": url})
    return items


def find_new(discovered: list[dict], tracked: list[dict]) -> list[dict]:
    if not isinstance(discovered, list):
        raise TypeError("discovered must be a list")
    seen = tracked_keys(tracked)
    new = []
    for item in discovered:
        if not isinstance(item, dict):
            raise TypeError("discovered item must be a dict")
        repo = _validate_repo(item.get("repo"), "repo")
        num = _validate_issue_number_str(item.get("number"), "number")
        key = f"{repo}#{num}"
        if key not in seen:
            new.append(item)
            seen.add(key)
    return new


def slug_for(repo: str, number: int | str) -> str:
    clean_repo = _validate_repo(repo, "repo")
    clean_num = _validate_issue_number_str(number, "number")
    safe = clean_repo.lower().replace("/", "-").replace(".", "-").replace("_", "-")
    slug = f"{safe}-{clean_num}"
    return _validate_clean_str(slug, "slug", allow_empty=False, max_len=MAX_SLUG_LEN)


def make_entry(item: dict) -> dict:
    if not isinstance(item, dict):
        raise TypeError("issue item must be a dict")
    _validate_optional_author_fields(item)
    repo = _validate_repo(item.get("repo"), "repo")
    number = _validate_issue_number_str(item.get("number"), "number")
    entry = {"repo": repo, "number": number, "slug": slug_for(repo, number)}
    raw_type = item.get("type")
    if raw_type is not None and raw_type != "":
        entry["type"] = _validate_clean_str(
            raw_type, "type", allow_empty=False, max_len=MAX_TYPE_LEN
        )
    return entry


def write_tracked(path: Path, issues: list[dict]) -> None:
    if not isinstance(issues, list):
        raise TypeError("issues must be a list")
    for item in issues:
        _validate_tracked_item(item)
    payload = _strict_json_dumps_bytes({"issue": issues}, label=str(path))
    _atomic_write_bytes(path, payload)


def append_new(tracked_path: Path, new_issues: list[dict]) -> list[dict]:
    if not isinstance(new_issues, list):
        raise TypeError("new_issues must be a list")
    issues = load_tracked(tracked_path)
    seen = tracked_keys(issues)
    added = []
    for item in new_issues:
        if not isinstance(item, dict):
            raise TypeError("new issue item must be a dict")
        _validate_optional_author_fields(item)
        if "title" in item and item["title"] is not None:
            _validate_clean_str(item["title"], "title", allow_empty=True, max_len=MAX_TITLE_LEN)
        if "url" in item and item["url"] is not None:
            _validate_url(item["url"], "url", allow_empty=True)
        entry = make_entry(item)
        key = f"{entry['repo']}#{entry['number']}"
        if key in seen:
            continue
        issues.append(entry)
        seen.add(key)
        added.append(item)
    write_tracked(tracked_path, issues)
    return added


def cmd_compare(args: argparse.Namespace) -> int:
    new_issues = find_new(parse_discovered(args.discovered), load_tracked(args.tracked))
    payload = _strict_json_dumps_bytes(new_issues, label=str(args.new))
    _atomic_write_bytes(args.new, payload)
    print(f"new_count={len(new_issues)}")
    for item in new_issues:
        print(f"  {item['repo']}#{item['number']} - {item['title']}")
    return 0


def cmd_update(args: argparse.Namespace) -> int:
    new_issues = _strict_json_loads(_read_regular_file_bytes(args.new), label=str(args.new))
    if not isinstance(new_issues, list):
        raise TypeError(f"{args.new} must contain a JSON list")
    added = append_new(args.tracked, new_issues)
    print(f"Added {len(added)} new issue(s) to {args.tracked}")
    print(f"Total tracked: {len(load_tracked(args.tracked))} issues")
    return 0


def cmd_discover(args: argparse.Namespace) -> int:
    try:
        raw_bytes = _read_regular_file_bytes(args.raw)
    except FileNotFoundError:
        raw_bytes = b"[]"
    issues = _strict_json_loads(raw_bytes or b"[]", label=str(args.raw))
    if not isinstance(issues, list):
        raise ValueError(f"{args.raw} must contain a JSON list")
    kept = filter_raw_issues(issues)
    write_discovered_outputs(kept, args.discovered_json, args.discovered)
    print(f"Found {len(kept)} third-party issues")
    return 0


def cmd_search_qualifiers(_args: argparse.Namespace) -> int:
    for qualifier in search_qualifiers():
        print(qualifier)
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="cmd", required=True)
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--tracked", type=Path, default=DEFAULT_TRACKED)
    common.add_argument("--new", type=Path, default=DEFAULT_NEW)
    p_cmp = sub.add_parser("compare", parents=[common])
    p_cmp.add_argument("--discovered", type=Path, default=DEFAULT_DISCOVERED)
    p_cmp.set_defaults(func=cmd_compare)
    p_upd = sub.add_parser("update", parents=[common])
    p_upd.set_defaults(func=cmd_update)
    p_disc = sub.add_parser("discover")
    p_disc.add_argument("--raw", type=Path, default=DEFAULT_RAW)
    p_disc.add_argument("--discovered", type=Path, default=DEFAULT_DISCOVERED)
    p_disc.add_argument(
        "--discovered-json", type=Path, default=Path("/tmp/discovered-issues.json")
    )
    p_disc.set_defaults(func=cmd_discover)
    p_search = sub.add_parser("search")
    p_search.add_argument("--raw", type=Path, default=DEFAULT_RAW)
    p_search.set_defaults(func=cmd_search)
    p_qual = sub.add_parser("search-qualifiers")
    p_qual.set_defaults(func=cmd_search_qualifiers)
    try:
        args = parser.parse_args(argv)
        return args.func(args)
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())
