#!/usr/bin/env python3
"""Greptile review gate for lander3 (lead 1e61c979, 2026-11-01; djbclark: free plan, 50 Base reviews/month, budgeted).
Run under `sudo-secretspec run --reason ... -- python3 -I greptile-gate.py CMD PR [REPO DEFAULT_BRANCH]`; prints one JSON line.
  trigger PR  -> {"ok": true} after trigger_code_review (consumes 1 credit when the review completes)
  status PR   -> {"status": "COMPLETED|RUNNING|...|NONE", "id": "...", "created": "...", "score": N|null}
The key comes from the environment (GREPTILE_API_KEY), is sent only as a bearer header, and is never printed."""

from __future__ import annotations

import contextlib
import json
import math
import os
import re
import socket
import ssl
import sys
import time
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

URL = "https://api.greptile.com/mcp"
_EXPECTED_SCHEME = "https"
_EXPECTED_HOST = "api.greptile.com"
_EXPECTED_PATH = "/mcp"
_ALLOWED_PORTS = (None, 443)

ALLOWED_METHODS = frozenset({"initialize", "tools/call"})
ALLOWED_TOOLS = frozenset({"trigger_code_review", "list_code_reviews", "get_code_review"})

REQUEST_TIMEOUT_SECONDS = 45.0
MAX_RESPONSE_BYTES = 8 * 1024 * 1024
READ_CHUNK_BYTES = 64 * 1024
MAX_JSON_DEPTH = 64
MAX_JSON_NODES = 100_000
MAX_NUMBER_TOKEN_LEN = 128
MAX_PR_NUMBER = 1_000_000_000
MAX_REPO_LEN = 200
MAX_BRANCH_LEN = 255
MAX_KEY_LEN = 512
MAX_ID_LEN = 128

_REJECTED_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})
_SAFE_KEY_RE = re.compile(r"^[\x21-\x7e]{1,512}$")
_SAFE_PR_RE = re.compile(r"^[1-9][0-9]*$")
_SAFE_REPO_RE = re.compile(r"^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$")
_BAD_BRANCH_RE = re.compile(r"(?:\.\.|@\{|[~^:?*\[\\\s]|//)")
_SCORE_RE = re.compile(r"Confidence Score:\s*(\d)\s*/\s*5")
_SSE_SPLIT_RE = re.compile(r"\r\n|\r|\n")
_JSON_WS = frozenset(" \t\n\r")
_JSON_DELIMS = frozenset(" \t\n\r,]}:{[\"")
_NON_ASCII_OR_CTRL_RE = re.compile(r"[^\x20-\x7e]")
_C1_RE = re.compile(r"[\x80-\x9f]")
_SURROGATE_RE = re.compile(r"[\ud800-\udfff]")
_AUTH_SCHEME_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(bearer|basic|digest|hawk|oauth|aws4-hmac-sha256)[ \t]+",
    re.IGNORECASE,
)
_CLI_FLAG_RE = re.compile(
    r"(?<![A-Za-z0-9_-])("
    r"--(?:api[-_]?key|x[-_]?api[-_]?key|access[-_]?key(?:[-_]?id)?|secret[-_]?access[-_]?key|"
    r"secret[-_]?key|encryption[-_]?key|signing[-_]?key|master[-_]?key|private[-_]?key|"
    r"(?:auth[-_]?|access[-_]?|refresh[-_]?|id[-_]?|bearer[-_]?|api[-_]?|private[-_]?|"
    r"oauth[-_]?|session[-_]?|csrf[-_]?|xsrf[-_]?|github[-_]?|gh[-_]?|x[-_]?auth[-_]?)?token|"
    r"(?:client[-_]?|api[-_]?|auth[-_]?|app[-_]?|jwt[-_]?|webhook[-_]?|signing[-_]?)?secret|"
    r"(?:db[-_]?|client[-_]?|user[-_]?)?(?:password|passwd|pwd|pass|passphrase)|"
    r"jwt|credentials?)"
    r")[ \t=]+",
    re.IGNORECASE,
)
_CLI_USER_RE = re.compile(r"(?<![A-Za-z0-9_-])(?:(--user)[ \t=]+|(-u)(?:[ \t=]+|(?![ \t=\-])))", re.IGNORECASE)
_TOKEN_PREFIX_RE = re.compile(
    r"(?<![A-Za-z0-9])(?:"
    r"gh[pousr]_[A-Za-z0-9_-]{8,}"
    r"|github_pat_[A-Za-z0-9_-]{8,}"
    r"|sk-(?:proj|ant|svcacct|admin)-[A-Za-z0-9_-]{8,}"
    r"|glpat-[A-Za-z0-9_.-]{8,}"
    r"|ya29\.[A-Za-z0-9._-]{8,}"
    r"|xox[aboprs]-[A-Za-z0-9_-]{8,}"
    r"|xapp-[A-Za-z0-9_-]{8,}"
    r"|(?:sk|rk)_(?:live|test)_[A-Za-z0-9_]{8,}"
    r"|(?:AKIA|ASIA|ABIA|ACCA)[A-Z0-9]{16}(?![A-Za-z0-9])"
    r"|eyJ[A-Za-z0-9_-]{4,}\.ey[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*=*"
    r")"
    r"|(?<![A-Za-z0-9_-])(?:"
    r"xai-[A-Za-z0-9_-]{8,}"
    r"|hf_[A-Za-z0-9_-]{8,}"
    r"|npm_[A-Za-z0-9_-]{8,}"
    r")"
)
_DBL_BRACK_RED_RE = re.compile(r"\[{2,}REDACTED\]{2,}[^\s\"',;)}&]*")
_PARAM_DELIMS = frozenset(" \t?&;#/:,([{\"'<|")
_VAL_DELIMS = frozenset(" \t&;\"')},><#")
_KV_COLON_VAL_DELIMS = frozenset(" \t,;\"')}]><")
_KV_EQ_VAL_DELIMS = frozenset(" \t&;,#\"')}]><")
_URI_DELIMS = frozenset(" \t\r\n\"'<>)]},;?#")
_BARE_STOP = frozenset(" \t\r\n\"'<>(),;{}?#/&\\`|")
_BARE_HOST_STOP = _BARE_STOP | frozenset("=")
_HEADER_KEY_CHARS = frozenset("abcdefghijklmnopqrstuvwxyz0123456789-_")
_PARAM_KEY_CHARS = frozenset("abcdefghijklmnopqrstuvwxyz0123456789._%-")
_HEX_CHARS = frozenset("0123456789abcdef")
_B64URL_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-")

_SENSITIVE_HEADERS = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "cookie",
        "set-cookie",
        "x-api-key",
        "x-auth-token",
        "x-access-token",
        "x-csrf-token",
        "x-xsrf-token",
        "x-amz-security-token",
        "private-token",
    }
)
_SENSITIVE_KV_KEYS_NORM = frozenset(
    {
        "authorization",
        "proxyauthorization",
        "cookie",
        "setcookie",
        "apikey",
        "xapikey",
        "privatekey",
        "encryptionkey",
        "secretkey",
        "accesskey",
        "accesskeyid",
        "secretaccesskey",
        "signingkey",
        "masterkey",
        "authkey",
        "clientkey",
        "servicekey",
        "token",
        "accesstoken",
        "refreshtoken",
        "idtoken",
        "authtoken",
        "apitoken",
        "bearertoken",
        "xauthtoken",
        "xaccesstoken",
        "privatetoken",
        "oauthtoken",
        "sessiontoken",
        "xamzsecuritytoken",
        "csrftoken",
        "xsrftoken",
        "githubtoken",
        "ghtoken",
        "slacktoken",
        "discordtoken",
        "hftoken",
        "npmtoken",
        "secret",
        "clientsecret",
        "apisecret",
        "authsecret",
        "appsecret",
        "jwtsecret",
        "webhooksecret",
        "signingsecret",
        "password",
        "passwd",
        "pwd",
        "pass",
        "passphrase",
        "dbpassword",
        "dbpass",
        "userpassword",
        "clientpassword",
        "jwt",
        "credential",
        "credentials",
        "session",
        "sessionid",
        "jsessionid",
        "phpsessid",
        "pat",
        "sig",
        "signature",
        "xamzsignature",
        "xamzcredential",
        "xgoogsignature",
        "xgoogcredential",
    }
)
_SENSITIVE_KV_SUFFIXES = (
    "password",
    "passwd",
    "passphrase",
    "secret",
    "apikey",
    "privatekey",
    "encryptionkey",
    "secretkey",
    "accesskey",
    "signingkey",
    "token",
    "credential",
    "credentials",
)
_SENSITIVE_KV_SKIP_VALS = frozenset({"null", "none", "true", "false"})
_AUTH_SCHEME_NAMES = frozenset({"bearer", "basic", "digest", "hawk", "oauth", "aws4-hmac-sha256"})
_CLI_SAFE_WORDS = frozenset({"flag", "option", "arg", "argument", "missing", "required"})
_BARE_SKIP_USERS = frozenset(
    {
        "mailto",
        "email",
        "from",
        "to",
        "cc",
        "bcc",
        "reply-to",
        "author",
        "owner",
        "contact",
        "sender",
        "xmpp",
        "sip",
        "sips",
        "tel",
        "urn",
    }
)
_SENSITIVE_PARAM_KEYS_NORM = frozenset(
    {
        "key",
        "apikey",
        "xapikey",
        "token",
        "accesstoken",
        "refreshtoken",
        "idtoken",
        "authtoken",
        "apitoken",
        "bearertoken",
        "xauthtoken",
        "xaccesstoken",
        "privatetoken",
        "oauthtoken",
        "sessiontoken",
        "githubtoken",
        "ghtoken",
        "slacktoken",
        "clientsecret",
        "apisecret",
        "authsecret",
        "secret",
        "secretkey",
        "accesskey",
        "accesskeyid",
        "secretaccesskey",
        "password",
        "passwd",
        "pwd",
        "pass",
        "passphrase",
        "dbpassword",
        "dbpass",
        "auth",
        "authorization",
        "bearer",
        "sig",
        "signature",
        "xamzsignature",
        "xamzcredential",
        "xamzsecuritytoken",
        "xgoogsignature",
        "xgoogcredential",
        "session",
        "sessionid",
        "jsessionid",
        "phpsessid",
        "sid",
        "csrf",
        "csrftoken",
        "xsrf",
        "xsrftoken",
        "jwt",
        "credential",
        "credentials",
        "code",
        "pat",
        "webhooksecret",
        "signingsecret",
        "encryptionkey",
        "privatekey",
    }
)
_PCT_DELIMS_3 = frozenset({"%23", "%3f", "%26", "%3b", "%2f", "%3d", "%20", "%0a", "%0d", "%09"})
_PCT_DELIMS_5 = frozenset({"%2523", "%253f", "%2526", "%253b", "%252f", "%253d", "%2520", "%250a", "%250d", "%2509"})
_ENC_URI_STOP_3 = frozenset(
    {"%3f", "%23", "%26", "%3b", "%20", "%0a", "%0d", "%09", "%22", "%27", "%3c", "%3e", "%2c", "%29", "%7d"}
)
_ENC_URI_STOP_5 = frozenset(
    {
        "%253f",
        "%2523",
        "%2526",
        "%253b",
        "%2520",
        "%250a",
        "%250d",
        "%2509",
        "%2522",
        "%2527",
        "%253c",
        "%253e",
        "%252c",
        "%2529",
        "%257d",
    }
)
_SLACK_HOST_PREFIXES = ("hooks.slack.com/", "hooks.slack-gov.com/")
_SLACK_PATHS = ("services/", "workflows/", "triggers/")
_REDACTED = "[REDACTED]"
_MAX_HDR_SCAN_LEN = 32
_MAX_PARAM_SCAN_LEN = 64
_BASIC_SAFE_WORDS = frozenset({"auth", "authentication", "authorization", "access", "check", "error", "failed", "mode", "realm", "user"})
_BEARER_SAFE_WORDS = frozenset({"auth", "authentication", "authorization", "header", "invalid", "missing", "scheme", "token", "error", "failed"})
_STRUCTURED_SCHEMES = frozenset({"digest", "hawk", "aws4-hmac-sha256"})
_TRAILING_QUOTE_STOP = frozenset(" \t,}]):")
_HEADER_PREFIX_OK = frozenset(" \t,;{([<|\"'\\")
_KV_PREFIX_OK = frozenset(" \t,;{([<|\"'\\.")
_URI_DBL_SLASH_PREFIX = frozenset(" \t=\"'([<,;?&")
_PARAM_KV_CHARS = frozenset("abcdefghijklmnopqrstuvwxyz0123456789_-")
_PRE_REDACTED_ENC_SET = frozenset({"[REDACTED]", "%5BREDACTED%5D", "%255BREDACTED%255D"})


class _JsonGuardError(ValueError):
    """Raised when JSON fails depth, node, size, duplicate-key, or finiteness guards."""


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse all HTTP redirects so the bearer token is never forwarded or downgraded."""

    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
        raise urllib.error.HTTPError(req.full_url, code, "redirects are not allowed", headers, fp)


# --------------------------------------------------------------------------- validation


def validate_text(value: object, name: str, *, max_len: int | None = None, allow_empty: bool = False) -> str:
    if type(value) is not str:
        raise ValueError(f"{name} must be an exact str")
    if not allow_empty and not value:
        raise ValueError(f"{name} must not be empty")
    if max_len is not None and len(value) > max_len:
        raise ValueError(f"{name} exceeds maximum length")
    for ch in value:
        if ch == "\x00" or ch == "\x1b" or unicodedata.category(ch) in _REJECTED_CATEGORIES:
            raise ValueError(f"{name} contains forbidden control or format characters")
    return value


def validate_home(value: object) -> str:
    home = validate_text(value, "HOME", max_len=4096, allow_empty=False)
    if not os.path.isabs(home):
        raise ValueError("HOME must be an absolute path")
    if ".." in home.replace("\\", "/").split("/"):
        raise ValueError("HOME must not contain '..' path segments")
    return home


def validate_api_key(value: object) -> str:
    key = validate_text(value, "GREPTILE_API_KEY", max_len=MAX_KEY_LEN, allow_empty=False)
    if not _SAFE_KEY_RE.match(key):
        raise ValueError("GREPTILE_API_KEY contains invalid characters")
    return key


def validate_endpoint_url(value: object) -> str:
    url = validate_text(value, "URL", max_len=256, allow_empty=False)
    parsed = urllib.parse.urlsplit(url)
    if (
        parsed.scheme != _EXPECTED_SCHEME
        or parsed.hostname != _EXPECTED_HOST
        or parsed.port not in _ALLOWED_PORTS
        or parsed.username is not None
        or parsed.password is not None
        or parsed.path != _EXPECTED_PATH
        or parsed.query
        or parsed.fragment
    ):
        raise ValueError("endpoint URL must be https://api.greptile.com/mcp")
    return url


def validate_pr(value: object) -> int:
    raw = validate_text(value, "PR", max_len=16, allow_empty=False)
    if not _SAFE_PR_RE.match(raw):
        raise ValueError("PR must be a positive decimal integer")
    pr = int(raw, 10)
    if pr < 1 or pr > MAX_PR_NUMBER:
        raise ValueError("PR out of allowed range")
    return pr


def validate_repo(value: object) -> str:
    repo = validate_text(value, "REPO", max_len=MAX_REPO_LEN, allow_empty=False)
    if not _SAFE_REPO_RE.match(repo):
        raise ValueError("REPO must be in owner/repo format")
    owner, name = repo.split("/", 1)
    if owner in (".", "..") or name in (".", ".."):
        raise ValueError("REPO segments must not be dot paths")
    return repo


def validate_branch(value: object) -> str:
    branch = validate_text(value, "DEFAULT_BRANCH", max_len=MAX_BRANCH_LEN, allow_empty=False)
    if (
        branch.startswith(("-", "/"))
        or branch.endswith(("/", ".", ".lock"))
        or _BAD_BRANCH_RE.search(branch)
        or any(seg in ("", ".", "..") for seg in branch.split("/"))
    ):
        raise ValueError("DEFAULT_BRANCH is not a valid branch name")
    return branch


def validate_review_id(value: object) -> str:
    if value is None:
        return ""
    if type(value) is int:
        if value < 0:
            return ""
        return str(value)
    if type(value) is not str:
        return ""
    if not value or len(value) > MAX_ID_LEN:
        return ""
    for ch in value:
        if ch == "\x00" or ch == "\x1b" or unicodedata.category(ch) in _REJECTED_CATEGORIES:
            return ""
    return value


# --------------------------------------------------------------------------- O(N) diagnostic sanitizer


def _strip_ansi_and_cf(text: str) -> str:
    if "\x1b" not in text:
        if text.isascii():
            return text
        if _C1_RE.search(text) is None and all(unicodedata.category(ch) != "Cf" for ch in text):
            return text
    out: list[str] = []
    n = len(text)
    i = 0
    while i < n:
        ch = text[i]
        code = ord(ch)
        if code == 0x1B:
            if i + 1 >= n:
                break
            nxt = text[i + 1]
            if nxt == "[":
                j = i + 2
                while j < n and 0x30 <= ord(text[j]) <= 0x3F:
                    j += 1
                while j < n and 0x20 <= ord(text[j]) <= 0x2F:
                    j += 1
                if j < n and 0x40 <= ord(text[j]) <= 0x7E:
                    j += 1
                i = j
                continue
            if nxt == "]":
                j = i + 2
                while j < n:
                    if text[j] == "\x07":
                        j += 1
                        break
                    if text[j] == "\x1b" and j + 1 < n and text[j + 1] == "\\":
                        j += 2
                        break
                    j += 1
                i = j
                continue
            if nxt in "PX^_":
                j = i + 2
                while j < n:
                    if text[j] == "\x1b" and j + 1 < n and text[j + 1] == "\\":
                        j += 2
                        break
                    j += 1
                i = j
                continue
            i += 2
            continue
        if 0x80 <= code <= 0x9F:
            if code == 0x9B:
                j = i + 1
                while j < n and 0x30 <= ord(text[j]) <= 0x3F:
                    j += 1
                while j < n and 0x20 <= ord(text[j]) <= 0x2F:
                    j += 1
                if j < n and 0x40 <= ord(text[j]) <= 0x7E:
                    j += 1
                i = j
                continue
            if code == 0x9D:
                j = i + 1
                while j < n:
                    if text[j] in ("\x07", "\x9c"):
                        j += 1
                        break
                    if text[j] == "\x1b" and j + 1 < n and text[j + 1] == "\\":
                        j += 2
                        break
                    j += 1
                i = j
                continue
            if code in (0x90, 0x98, 0x9E, 0x9F):
                j = i + 1
                while j < n:
                    if text[j] == "\x9c":
                        j += 1
                        break
                    if text[j] == "\x1b" and j + 1 < n and text[j + 1] == "\\":
                        j += 2
                        break
                    j += 1
                i = j
                continue
            i += 1
            continue
        if unicodedata.category(ch) == "Cf":
            i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _redact_pem(text: str) -> str:
    lower = text.lower()
    begin_needle = "-----begin "
    end_needle = "-----end "
    bpos = lower.find(begin_needle, 0)
    if bpos == -1:
        return text
    epos = lower.find(end_needle, 0)
    out: list[str] = []
    pos = 0
    n = len(text)
    while bpos != -1:
        out.append(text[pos:bpos])
        out.append(_REDACTED)
        hdr_close = text.find("-----", bpos + len(begin_needle))
        if hdr_close == -1 or hdr_close - bpos > 160:
            return "".join(out)
        body_start = hdr_close + 5
        if epos != -1 and epos < body_start:
            epos = lower.find(end_needle, body_start)
        if epos == -1:
            return "".join(out)
        end_close = text.find("-----", epos + len(end_needle))
        if end_close == -1 or end_close - epos > 160:
            return "".join(out)
        pos = end_close + 5
        bpos = lower.find(begin_needle, pos)
        if bpos != -1 and epos != -1 and epos < bpos:
            epos = lower.find(end_needle, bpos)
    if pos < n:
        out.append(text[pos:])
    return "".join(out)


def _count_backslashes_before(text: str, index: int) -> int:
    count = 0
    k = index - 1
    while k >= 0 and text[k] == "\\":
        count += 1
        k -= 1
    return count


def _consume_quoted_value(text: str, start: int, qchar: str, bs_depth: int) -> int:
    n = len(text)
    i = start + bs_depth + 1
    q = text.find(qchar, i)
    while q != -1:
        bs_count = _count_backslashes_before(text, q)
        if bs_depth == 0:
            if bs_count % 2 == 0:
                return q + 1
        else:
            if bs_count == bs_depth:
                return q + 1
        q = text.find(qchar, q + 1)
    return n


def _consume_bracketed_and_tail(text: str, start: int) -> int:
    n = len(text)
    i = start
    depth = 0
    while i < n:
        ch = text[i]
        if ch == "[":
            depth += 1
            i += 1
            continue
        if ch == "]":
            if depth > 0:
                depth -= 1
            i += 1
            if depth == 0 and (i >= n or text[i] in _VAL_DELIMS):
                return i
            continue
        if depth == 0 and ch in _VAL_DELIMS:
            return i
        i += 1
    return n


def _is_sensitive_kv_key(key: str) -> bool:
    norm = key.replace("-", "").replace("_", "") if ("-" in key or "_" in key) else key
    if norm in _SENSITIVE_KV_KEYS_NORM:
        return True
    return len(norm) >= 6 and norm[-1] in "detynls" and norm.endswith(_SENSITIVE_KV_SUFFIXES)


def _redact_headers(text: str) -> str:
    lower = text.lower()
    colon = lower.find(":", 0)
    eq = lower.find("=", 0)
    if colon == -1 and eq == -1:
        return text
    out: list[str] = []
    out_pos = 0
    scan_pos = 0
    n = len(text)
    while True:
        if colon != -1 and colon < scan_pos:
            colon = lower.find(":", scan_pos)
        if eq != -1 and eq < scan_pos:
            eq = lower.find("=", scan_pos)
        if colon == -1 and eq == -1:
            break
        if eq == -1 or (colon != -1 and colon < eq):
            sep = colon
        else:
            sep = eq
        scan_pos = sep + 1

        # Skip optional horizontal whitespace before separator (bounded O(1) per separator)
        key_end = sep
        if key_end > out_pos and text[key_end - 1] in (" ", "\t"):
            sp_lim = max(out_pos, key_end - 8)
            while key_end > sp_lim and text[key_end - 1] in (" ", "\t"):
                key_end -= 1

        # Check optional closing quote right before separator for JSON-style keys
        key_quoted = False
        qchar = ""
        key_bs_depth = 0
        if key_end > out_pos and text[key_end - 1] in ('"', "'"):
            qc = text[key_end - 1]
            bs_before_close = _count_backslashes_before(text, key_end - 1)
            if bs_before_close in (0, 1, 3):
                qchar = qc
                key_bs_depth = bs_before_close
                key_end = key_end - 1 - bs_before_close
                key_quoted = True

        # Walk backward over candidate header / KV key name
        k = key_end
        if k - out_pos < 3:
            continue
        limit = max(out_pos, key_end - _MAX_HDR_SCAN_LEN)
        while k > limit and lower[k - 1] in _HEADER_KEY_CHARS:
            k -= 1
        if key_end - k < 3:
            continue
        key = lower[k:key_end]
        is_http_header = key in _SENSITIVE_HEADERS
        if not is_http_header and not _is_sensitive_kv_key(key):
            continue

        if key_quoted:
            open_idx = k - 1
            if open_idx < out_pos or text[open_idx] != qchar:
                continue
            if _count_backslashes_before(text, open_idx) != key_bs_depth:
                continue
            prefix_idx = open_idx - key_bs_depth - 1
            if prefix_idx >= 0 and text[prefix_idx] not in _HEADER_PREFIX_OK:
                continue
        elif is_http_header:
            if k > 0 and text[k - 1] not in _HEADER_PREFIX_OK:
                continue
            if k > 0 and text[sep] == "=" and text[k - 1] in ("?", "&", ";", "/", "%"):
                continue
        else:
            if k > 0 and text[k - 1] not in _KV_PREFIX_OK:
                continue
            if k > 0 and text[sep] == "=" and text[k - 1] in ("?", "&", ";", "/", "%"):
                continue

        # Advance past separator and spaces/tabs
        vstart = sep + 1
        while vstart < n and text[vstart] in (" ", "\t"):
            vstart += 1
        if vstart >= n:
            break

        if key_quoted or not is_http_header:
            val_q = ""
            val_bs = 0
            if text[vstart] in ('"', "'"):
                val_q = text[vstart]
                val_bs = 0
            else:
                bs_cnt = 0
                while bs_cnt < 3 and vstart + bs_cnt < n and text[vstart + bs_cnt] == "\\":
                    bs_cnt += 1
                if bs_cnt in (1, 3) and vstart + bs_cnt < n and text[vstart + bs_cnt] in ('"', "'"):
                    val_q = text[vstart + bs_cnt]
                    val_bs = bs_cnt

            if val_q:
                vend = _consume_quoted_value(text, vstart, val_q, val_bs)
                if vend - vstart == 2 * (val_bs + 1) and (vend >= n or text[vend] in _TRAILING_QUOTE_STOP):
                    scan_pos = vend
                    continue
                # Catch red_smug_auth_quote / red_smug_json_auth jammed right after closing quote
                if vend < n and text[vend] not in _TRAILING_QUOTE_STOP:
                    while vend < n and text[vend] not in (" ", "\t", ",", "}", "]"):
                        vend += 1
                bs_str = "\\" * val_bs
                out.append(text[out_pos:vstart])
                out.append(f"{bs_str}{val_q}{_REDACTED}{bs_str}{val_q}")
                out_pos = vend
                scan_pos = vend
                continue

            if not is_http_header:
                if text[vstart] == "[":
                    vend = _consume_bracketed_and_tail(text, vstart)
                else:
                    vdelims = _KV_EQ_VAL_DELIMS if text[sep] == "=" else _KV_COLON_VAL_DELIMS
                    vend = vstart
                    while vend < n and text[vend] not in vdelims:
                        vend += 1
                    val_tok = text[vstart:vend]
                    if not val_tok:
                        continue
                    val_low = val_tok.lower()
                    if val_low in _SENSITIVE_KV_SKIP_VALS:
                        scan_pos = vend
                        continue
                    if val_low in _AUTH_SCHEME_NAMES and vend < n and text[vend] in (" ", "\t"):
                        p = vend
                        while p < n and text[p] in (" ", "\t"):
                            p += 1
                        if p < n and text[p] not in vdelims:
                            if text[p] == "[":
                                vend = _consume_bracketed_and_tail(text, p)
                            else:
                                vend = p
                                while vend < n and text[vend] not in vdelims:
                                    vend += 1
                if vend <= vstart:
                    continue
                out.append(text[out_pos:vstart])
                out.append(_REDACTED)
                out_pos = vend
                scan_pos = vend
                continue

        # Unquoted HTTP header: fail-closed to end of line
        # (newlines are already flattened to spaces, so this guarantees multiline/crlf/obs-fold
        # idempotency and prevents red_smug_bare_auth / red_smug_auth_quote leaks).
        out.append(text[out_pos:vstart])
        out.append(_REDACTED)
        out_pos = n
        scan_pos = n
        break

    if out_pos == 0:
        return text
    if out_pos < n:
        out.append(text[out_pos:])
    return "".join(out)


def _consume_param_list(text: str, start: int) -> int:
    """Linear scan for RFC-style `key=val, key2="val2"` parameter lists (Hawk/Digest/SigV4/OAuth)."""
    n = len(text)
    i = start
    matched = False
    while i < n:
        while i < n and text[i] in (" ", "\t"):
            i += 1
        if matched and text[i : i + 1] == ",":
            i += 1
            while i < n and text[i] in (" ", "\t"):
                i += 1
        if i >= n:
            break
        if text.startswith(_REDACTED, i):
            matched = True
            i += len(_REDACTED)
            while i < n and text[i] not in (" ", "\t", ",", ";"):
                i += 1
            continue
        kstart = i
        while i < n and text[i].lower() in _PARAM_KV_CHARS:
            i += 1
        if i == kstart or i >= n or text[i] != "=":
            if not matched:
                return start
            break
        i += 1  # skip '='
        if i < n and text[i] in ('"', "'"):
            i = _consume_quoted_value(text, i, text[i], 0)
            while i < n and text[i] not in (" ", "\t", ",", ";", "}", ")"):
                i += 1
        elif i + 1 < n and text[i] == "\\" and text[i + 1] in ('"', "'"):
            i = _consume_quoted_value(text, i, text[i + 1], 1)
            while i < n and text[i] not in (" ", "\t", ",", ";", "}", ")"):
                i += 1
        elif i < n and text[i] == "[":
            i = _consume_bracketed_and_tail(text, i)
        else:
            while i < n and text[i] not in (" ", "\t", ",", ";", "}", ")"):
                i += 1
        matched = True
        if i < n and text[i] == ",":
            continue
        if i < n and text[i] in (" ", "\t"):
            j = i
            while j < n and text[j] in (" ", "\t"):
                j += 1
            if j < n and text[j] == ",":
                i = j
                continue
        break
    return i


def _is_basic_secret_token(tok: str) -> bool:
    if not tok:
        return False
    if tok.startswith((_REDACTED, "[", '"', "'", "\\")):
        return True
    if tok.lower() in _BASIC_SAFE_WORDS:
        return False
    has_digit_or_sym = any(c.isdigit() or c in "+/=:_-" for c in tok)
    has_upper = any("A" <= c <= "Z" for c in tok)
    has_lower = any("a" <= c <= "z" for c in tok)
    return has_digit_or_sym or (has_upper and has_lower) or len(tok) >= 16


def _redact_auth_schemes(text: str) -> str:
    n = len(text)
    out: list[str] = []
    pos = 0
    while pos < n:
        m = _AUTH_SCHEME_RE.search(text, pos)
        if m is None:
            break
        scheme = m.group(1).lower()
        vstart = m.end()
        if vstart >= n:
            break

        if scheme in _STRUCTURED_SCHEMES:
            vend = _consume_param_list(text, vstart)
            if vend > vstart:
                out.append(text[pos:vstart])
                out.append(_REDACTED)
                pos = vend
                continue
            pos = vstart
            continue

        if text[vstart] in ('"', "'"):
            vend = _consume_quoted_value(text, vstart, text[vstart], 0)
            while vend < n and text[vend] not in (" ", "\t", ",", ";", "}", ")", "]"):
                vend += 1
        elif vstart + 1 < n and text[vstart] == "\\" and text[vstart + 1] in ('"', "'"):
            vend = _consume_quoted_value(text, vstart, text[vstart + 1], 1)
            while vend < n and text[vend] not in (" ", "\t", ",", ";", "}", ")", "]"):
                vend += 1
        elif text[vstart] == "[":
            vend = _consume_bracketed_and_tail(text, vstart)
        else:
            vend = vstart
            while vend < n and text[vend] not in (" ", "\t", ",", ";", "\"", "'", ")", "}", ">", "<"):
                vend += 1

        if vend <= vstart:
            pos = vstart
            continue
        tok = text[vstart:vend]
        if scheme == "basic" and not _is_basic_secret_token(tok):
            pos = vend
            continue
        if scheme == "bearer" and tok.lower() in _BEARER_SAFE_WORDS:
            pos = vend
            continue
        if scheme == "oauth":
            plist_end = _consume_param_list(text, vstart)
            if plist_end > vend:
                vend = plist_end
            elif tok.lower() in _BASIC_SAFE_WORDS or (tok.islower() and len(tok) < 12 and not any(c.isdigit() for c in tok)):
                pos = vend
                continue

        out.append(text[pos:vstart])
        out.append(_REDACTED)
        pos = vend

    if not out:
        return text
    if pos < n:
        out.append(text[pos:])
    return "".join(out)


def _redact_slack_hooks(text: str) -> str:
    lower = text.lower()
    needle = "hooks.slack"
    found = lower.find(needle, 0)
    if found == -1:
        return text
    out: list[str] = []
    pos = 0
    n = len(text)
    while found != -1:
        host_match = ""
        for hp in _SLACK_HOST_PREFIXES:
            if lower.startswith(hp, found):
                host_match = hp
                break
        if not host_match:
            found = lower.find(needle, found + 1)
            continue
        path_start = found + len(host_match)
        seg_match = ""
        for sp in _SLACK_PATHS:
            if lower.startswith(sp, path_start):
                seg_match = sp
                break
        if not seg_match:
            found = lower.find(needle, path_start)
            continue
        secret_start = path_start + len(seg_match)
        end = secret_start
        bdepth = 0
        while end < n:
            ch = text[end]
            if ch == "[":
                bdepth += 1
                end += 1
                continue
            if ch == "]":
                if bdepth > 0:
                    bdepth -= 1
                    end += 1
                    continue
                break
            if ch in (" ", "\t", "\"", "'", "<", ">", ")", "}", ",", ";"):
                break
            end += 1
        out.append(text[pos:secret_start])
        out.append(_REDACTED)
        pos = end
        found = lower.find(needle, pos)
    if not out:
        return text
    if pos < n:
        out.append(text[pos:])
    return "".join(out)


def _is_secret_after_red_sp(tok: str) -> bool:
    if not tok:
        return False
    if tok.startswith(_REDACTED):
        return True
    if "=" in tok.rstrip("="):
        return False
    if tok.endswith(":"):
        return False
    if tok.isdigit() and len(tok) <= 4:
        return False
    return _is_basic_secret_token(tok)


def _redact_uri_userinfo(text: str) -> str:
    n = len(text)
    next_cs = text.find("://", 0)
    next_ds = text.find("//", 0)
    if next_cs == -1 and next_ds == -1:
        return text
    out: list[str] = []
    out_pos = 0
    scan_pos = 0
    while True:
        if next_cs != -1 and next_cs < scan_pos:
            next_cs = text.find("://", scan_pos)
        if next_ds != -1 and next_ds < scan_pos:
            next_ds = text.find("//", scan_pos)
        if next_cs == -1 and next_ds == -1:
            break

        if next_ds == -1 or (next_cs != -1 and next_cs <= next_ds):
            start = next_cs + 3
            scan_pos = start
        else:
            d = next_ds
            scan_pos = d + 2
            if d > 0 and text[d - 1] == ":":
                continue
            if d > 0 and text[d - 1] not in _URI_DBL_SLASH_PREFIX:
                continue
            start = d + 2

        # Bound scan at the next "://" (cached with -1 sentinel) so repeated URIs are strictly O(N).
        if next_cs != -1 and next_cs < start:
            next_cs = text.find("://", start)
        stop_at = next_cs if next_cs != -1 else n

        # Handle dbl_slash_red_sp: //[REDACTED] <tok>, https://[REDACTED] <tok>@host, // [REDACTED] <tok>,
        # https://[REDACTED] // <tok>, or https://[REDACTED] /@<tok>.
        r_start = start
        while r_start < stop_at and text[r_start] in (" ", "\t"):
            r_start += 1
        if text.startswith(_REDACTED, r_start):
            after = r_start + len(_REDACTED)
            p = after
            while p < stop_at and text[p] in (" ", "\t"):
                p += 1
            if p > after and p < stop_at:
                if text.startswith("//", p):
                    q = p + 2
                    while q < stop_at and text[q] in (" ", "\t"):
                        q += 1
                    tok_end = q
                    while tok_end < stop_at and text[tok_end] not in _URI_DELIMS:
                        tok_end += 1
                    if tok_end > q:
                        rel_at = text.rfind("@", q, tok_end)
                        out.append(text[out_pos:r_start])
                        out.append(_REDACTED)
                        end_idx = rel_at if rel_at != -1 else tok_end
                        out_pos = end_idx
                        scan_pos = end_idx
                        continue
                elif text.startswith("/@", p):
                    tok_end = p + 2
                    while tok_end < stop_at and text[tok_end] not in _URI_DELIMS:
                        tok_end += 1
                    if tok_end > p + 2:
                        out.append(text[out_pos:r_start])
                        out.append(_REDACTED)
                        out_pos = tok_end
                        scan_pos = tok_end
                        continue
                else:
                    consumed_end = -1
                    cur = p
                    while cur < stop_at:
                        tok_end = cur
                        while tok_end < stop_at and text[tok_end] not in _URI_DELIMS:
                            tok_end += 1
                        if tok_end == cur:
                            break
                        tok = text[cur:tok_end]
                        if "@" in tok:
                            rel_at = text.rfind("@", cur, tok_end)
                            consumed_end = rel_at
                            break
                        if not _is_secret_after_red_sp(tok):
                            break
                        consumed_end = tok_end
                        nxt = tok_end
                        while nxt < stop_at and text[nxt] in (" ", "\t"):
                            nxt += 1
                        if nxt == tok_end:
                            break
                        cur = nxt
                    if consumed_end != -1:
                        out.append(text[out_pos:r_start])
                        out.append(_REDACTED)
                        out_pos = consumed_end
                        scan_pos = consumed_end
                        continue

        j = start
        last_at = -1
        first_slash = -1
        bdepth = 0
        while j < stop_at:
            ch = text[j]
            if ch == "[":
                bdepth += 1
                j += 1
                continue
            if ch == "]":
                if bdepth > 0:
                    bdepth -= 1
                    j += 1
                    continue
                break
            if ch in _URI_DELIMS:
                break
            if ch == "@":
                last_at = j
            elif ch == "/" and first_slash == -1:
                first_slash = j
            j += 1

        if last_at != -1:
            # Handle red_smug_at_slash: https://[REDACTED]/@secret or //[REDACTED]/@secret (no second '@')
            if (
                first_slash != -1
                and last_at == first_slash + 1
                and text[start:first_slash] == _REDACTED
                and j > last_at + 1
            ):
                out.append(text[out_pos:start])
                out.append(_REDACTED)
                out_pos = j
            elif text[start:last_at] != _REDACTED:
                out.append(text[out_pos:start])
                out.append(_REDACTED)
                out_pos = last_at
        scan_pos = j

    if out_pos == 0:
        return text
    if out_pos < n:
        out.append(text[out_pos:])
    return "".join(out)


def _redact_red_dbl_slash(text: str) -> str:
    needle = f"{_REDACTED}//"
    pos = text.find(needle, 0)
    if pos == -1:
        return text
    out: list[str] = []
    out_pos = 0
    n = len(text)
    while pos != -1:
        j = pos + len(needle)
        while j < n and text[j] == "/":
            j += 1
        while j < n and text[j] in (" ", "\t"):
            j += 1
        tok_start = j
        while j < n and text[j] not in _VAL_DELIMS and text[j] not in ("(", "["):
            j += 1
        if j > tok_start:
            rel_at = text.rfind("@", tok_start, j)
            end_idx = rel_at if rel_at != -1 else j
            out.append(text[out_pos:pos])
            out.append(_REDACTED)
            out_pos = end_idx
            pos = text.find(needle, end_idx)
        else:
            pos = text.find(needle, pos + len(needle))
    if out_pos == 0:
        return text
    if out_pos < n:
        out.append(text[out_pos:])
    return "".join(out)


def _redact_encoded_uri_userinfo(text: str) -> str:
    if "%" not in text:
        return text
    lower = text.lower()
    has_raw_at = "@" in text
    has_pct1_at = "%40" in lower
    has_pct2_at = "%2540" in lower
    if not (has_raw_at or has_pct1_at or has_pct2_at):
        return text

    m_cs = lower.find("://", 0) if (has_pct1_at or has_pct2_at) else -1
    m_e1 = lower.find("%3a%2f%2f", 0)
    m_e2 = lower.find("%253a%252f%252f", 0)
    m_d1 = lower.find("%2f%2f", 0)
    m_d2 = lower.find("%252f%252f", 0)
    if m_cs == -1 and m_e1 == -1 and m_e2 == -1 and m_d1 == -1 and m_d2 == -1:
        return text

    n = len(text)
    out: list[str] = []
    out_pos = 0
    scan_pos = 0
    while True:
        if m_cs != -1 and m_cs < scan_pos:
            m_cs = lower.find("://", scan_pos)
        if m_e1 != -1 and m_e1 < scan_pos:
            m_e1 = lower.find("%3a%2f%2f", scan_pos)
        if m_e2 != -1 and m_e2 < scan_pos:
            m_e2 = lower.find("%253a%252f%252f", scan_pos)
        if m_d1 != -1 and m_d1 < scan_pos:
            m_d1 = lower.find("%2f%2f", scan_pos)
        if m_d2 != -1 and m_d2 < scan_pos:
            m_d2 = lower.find("%252f%252f", scan_pos)

        best = -1
        best_len = 0
        best_kind = ""
        for idx, length, kind in (
            (m_cs, 3, "cs"),
            (m_e1, 9, "e1"),
            (m_e2, 15, "e2"),
            (m_d1, 6, "d1"),
            (m_d2, 10, "d2"),
        ):
            if idx != -1 and (best == -1 or idx < best):
                best = idx
                best_len = length
                best_kind = kind
        if best == -1:
            break

        scan_pos = best + best_len
        if best_kind == "d1":
            if best >= 3 and lower[best - 3 : best] == "%3a":
                continue
            if (
                best > 0
                and text[best - 1] not in _URI_DBL_SLASH_PREFIX
                and not _ends_with_pct_delim(lower, best)
            ):
                continue
        elif best_kind == "d2":
            if best >= 5 and lower[best - 5 : best] == "%253a":
                continue
            if (
                best > 0
                and text[best - 1] not in _URI_DBL_SLASH_PREFIX
                and not _ends_with_pct_delim(lower, best)
            ):
                continue

        start = best + best_len
        if m_cs != -1 and m_cs < start:
            m_cs = lower.find("://", start)
        if m_e1 != -1 and m_e1 < start:
            m_e1 = lower.find("%3a%2f%2f", start)
        if m_e2 != -1 and m_e2 < start:
            m_e2 = lower.find("%253a%252f%252f", start)
        stop_at = n
        if m_cs != -1 and m_cs < stop_at:
            stop_at = m_cs
        if m_e1 != -1 and m_e1 < stop_at:
            stop_at = m_e1
        if m_e2 != -1 and m_e2 < stop_at:
            stop_at = m_e2

        j = start
        last_at = -1
        first_slash = -1
        first_slash_len = 0
        bdepth = 0
        while j < stop_at:
            ch = lower[j]
            if ch == "[":
                bdepth += 1
                j += 1
                continue
            if ch == "]":
                if bdepth > 0:
                    bdepth -= 1
                    j += 1
                    continue
                break
            if ch == "%":
                c3 = lower[j : j + 3]
                if c3 == "%40":
                    last_at = j
                    j += 3
                    continue
                if c3 == "%2f":
                    if first_slash == -1:
                        first_slash = j
                        first_slash_len = 3
                    j += 3
                    continue
                if c3 == "%5b":
                    bdepth += 1
                    j += 3
                    continue
                if c3 == "%5d":
                    if bdepth > 0:
                        bdepth -= 1
                        j += 3
                        continue
                    break
                if c3 in _ENC_URI_STOP_3:
                    break
                if c3 == "%25":
                    c5 = lower[j : j + 5]
                    if c5 == "%2540":
                        last_at = j
                        j += 5
                        continue
                    if c5 == "%252f":
                        if first_slash == -1:
                            first_slash = j
                            first_slash_len = 5
                        j += 5
                        continue
                    if c5 == "%255b":
                        bdepth += 1
                        j += 5
                        continue
                    if c5 == "%255d":
                        if bdepth > 0:
                            bdepth -= 1
                            j += 5
                            continue
                        break
                    if c5 in _ENC_URI_STOP_5:
                        break
                j += 1
                continue
            if ch in _URI_DELIMS:
                break
            if ch == "@":
                last_at = j
            elif ch == "/" and first_slash == -1:
                first_slash = j
                first_slash_len = 1
            j += 1

        if last_at != -1:
            if (
                first_slash != -1
                and last_at == first_slash + first_slash_len
                and text[start:first_slash].upper() in _PRE_REDACTED_ENC_SET
                and j > last_at + 1
            ):
                out.append(text[out_pos:start])
                out.append(_REDACTED)
                out_pos = j
            elif text[start:last_at].upper() not in _PRE_REDACTED_ENC_SET:
                out.append(text[out_pos:start])
                out.append(_REDACTED)
                out_pos = last_at
        scan_pos = j

    if out_pos == 0:
        return text
    if out_pos < n:
        out.append(text[out_pos:])
    return "".join(out)


def _is_bare_host_like(host: str) -> bool:
    if not host:
        return False
    if host.startswith("["):
        end_b = host.find("]")
        return end_b >= 2
    h = host.split(":", 1)[0].rstrip(".").lower()
    if h == "localhost":
        return True
    if not h or "." not in h or ".." in h or not h[0].isalnum() or not h[-1].isalnum():
        return False
    return all(ch.isalnum() or ch in ".-" for ch in h)


def _redact_bare_userinfo(text: str) -> str:
    has_raw_at = "@" in text
    has_raw_colon = ":" in text
    has_pct = "%" in text
    if not has_raw_at and not has_pct:
        return text
    if not has_raw_colon and not has_pct:
        return text

    n = len(text)
    if has_raw_at and has_raw_colon:
        out: list[str] = []
        out_pos = 0
        scan_pos = 0
        while True:
            at = text.find("@", scan_pos)
            if at == -1:
                break
            tstart = at
            stop_back = max(out_pos, scan_pos)
            while tstart > stop_back and text[tstart - 1] not in _BARE_STOP and text[tstart - 1] not in "[]":
                tstart -= 1
            colon = text.find(":", tstart, at)
            if colon == -1:
                scan_pos = at + 1
                continue
            # Stop user segment at '=' so dsn=user:pass@host redacts user:pass (allowing '=' inside pass)
            eq_before = text.rfind("=", tstart, colon)
            if eq_before != -1:
                tstart = eq_before + 1
            user = text[tstart:colon]
            if not user or user.lower() in _BARE_SKIP_USERS or colon + 1 >= at:
                scan_pos = at + 1
                continue
            tend = at + 1
            last_at = at
            in_ipv6 = False
            while tend < n:
                ch = text[tend]
                if ch in _BARE_HOST_STOP:
                    break
                if ch == "[":
                    if tend == last_at + 1:
                        in_ipv6 = True
                        tend += 1
                        continue
                    break
                if ch == "]":
                    if in_ipv6:
                        in_ipv6 = False
                        tend += 1
                        continue
                    break
                if ch == "@":
                    last_at = tend
                tend += 1
            host = text[last_at + 1 : tend]
            if _is_bare_host_like(host):
                out.append(text[out_pos:tstart])
                out.append(_REDACTED)
                out_pos = last_at
            scan_pos = tend
        if out_pos:
            if out_pos < n:
                out.append(text[out_pos:])
            text = "".join(out)

    # Also handle percent-encoded bare user%3Apass%40host and double-encoded user%253Apass%2540host
    if "%" in text:
        lower = text.lower()
        p1_at = lower.find("%40", 0)
        p2_at = lower.find("%2540", 0)
        if p1_at != -1 or p2_at != -1:
            n = len(text)
            out2: list[str] = []
            out_pos = 0
            scan_pos = 0
            while True:
                if p1_at != -1 and p1_at < scan_pos:
                    p1_at = lower.find("%40", scan_pos)
                if p2_at != -1 and p2_at < scan_pos:
                    p2_at = lower.find("%2540", scan_pos)
                if p1_at == -1 and p2_at == -1:
                    break
                if p2_at == -1 or (p1_at != -1 and p1_at < p2_at):
                    at_idx = p1_at
                    at_len = 3
                    colon_needle = "%3a"
                    colon_len = 3
                else:
                    at_idx = p2_at
                    at_len = 5
                    colon_needle = "%253a"
                    colon_len = 5
                tstart = at_idx
                stop_back = max(out_pos, scan_pos)
                while tstart > stop_back and text[tstart - 1] not in _BARE_STOP and text[tstart - 1] not in "[]":
                    if _ends_with_pct_delim(lower, tstart):
                        break
                    tstart -= 1
                colon = lower.find(colon_needle, tstart, at_idx)
                if colon == -1:
                    colon = lower.find(":", tstart, at_idx)
                    colon_len = 1
                if colon == -1:
                    scan_pos = at_idx + at_len
                    continue
                eq_before = text.rfind("=", tstart, colon)
                if eq_before != -1:
                    tstart = eq_before + 1
                user = text[tstart:colon]
                if not user or user.lower() in _BARE_SKIP_USERS or colon + colon_len >= at_idx:
                    scan_pos = at_idx + at_len
                    continue
                tend = at_idx + at_len
                while tend < n and text[tend] not in _BARE_HOST_STOP:
                    if lower[tend : tend + 3] in _ENC_URI_STOP_3 or lower[tend : tend + 3] == "%2f":
                        break
                    if lower[tend : tend + 5] in _ENC_URI_STOP_5 or lower[tend : tend + 5] == "%252f":
                        break
                    tend += 1
                host_raw = text[at_idx + at_len : tend]
                host_check = host_raw.replace("%3A", ":").replace("%3a", ":").replace("%253A", ":").replace("%253a", ":")
                if _is_bare_host_like(host_check):
                    out2.append(text[out_pos:tstart])
                    out2.append(_REDACTED)
                    out_pos = at_idx
                scan_pos = tend
            if out_pos:
                if out_pos < n:
                    out2.append(text[out_pos:])
                text = "".join(out2)
    return text


def _redact_cli_flags(text: str) -> str:
    if "-" not in text:
        return text
    n = len(text)
    if "--" in text:
        out: list[str] = []
        pos = 0
        while pos < n:
            m = _CLI_FLAG_RE.search(text, pos)
            if m is None:
                break
            vstart = m.end()
            if vstart >= n:
                break
            if text[vstart] in ('"', "'"):
                vend = _consume_quoted_value(text, vstart, text[vstart], 0)
                if vend - vstart == 2:
                    pos = vend
                    continue
                q = text[vstart]
                out.append(text[pos:vstart])
                out.append(f"{q}{_REDACTED}{q}")
                pos = vend
                continue
            if vstart + 1 < n and text[vstart] == "\\" and text[vstart + 1] in ('"', "'"):
                q = text[vstart + 1]
                vend = _consume_quoted_value(text, vstart, q, 1)
                if vend - vstart == 4:
                    pos = vend
                    continue
                out.append(text[pos:vstart])
                out.append(f"\\{q}{_REDACTED}\\{q}")
                pos = vend
                continue
            if text[vstart] == "[":
                vend = _consume_bracketed_and_tail(text, vstart)
            else:
                vend = vstart
                while vend < n and text[vend] not in _VAL_DELIMS:
                    vend += 1
            tok = text[vstart:vend]
            if not tok or tok.lower() in _CLI_SAFE_WORDS or (tok.startswith("--") and len(tok) > 2 and tok[2].isalpha()):
                pos = vend
                continue
            out.append(text[pos:vstart])
            out.append(_REDACTED)
            pos = vend
        if out:
            if pos < n:
                out.append(text[pos:])
            text = "".join(out)
            n = len(text)

    if "-u" in text.lower():
        out_u: list[str] = []
        pos = 0
        while pos < n:
            m = _CLI_USER_RE.search(text, pos)
            if m is None:
                break
            vstart = m.end()
            if vstart >= n:
                break
            attached = m.group(2) is not None and m.end() == m.start() + 2
            if text[vstart] in ('"', "'"):
                q = text[vstart]
                vend = _consume_quoted_value(text, vstart, q, 0)
                inner = text[vstart + 1 : vend - 1] if vend >= vstart + 2 else ""
                cidx = inner.find(":")
                if cidx == -1 or cidx + 1 >= len(inner) or (attached and cidx == 0):
                    pos = vend
                    continue
                out_u.append(text[pos:vstart])
                out_u.append(f"{q}{_REDACTED}{q}")
                pos = vend
                continue
            vend = vstart
            while vend < n and text[vend] not in _VAL_DELIMS:
                vend += 1
            tok = text[vstart:vend]
            cidx = tok.find(":")
            if cidx == -1 or cidx + 1 >= len(tok) or (attached and cidx == 0):
                pos = vend
                continue
            out_u.append(text[pos:vstart])
            out_u.append(_REDACTED)
            pos = vend
        if out_u:
            if pos < n:
                out_u.append(text[pos:])
            text = "".join(out_u)
    return text


def _redact_discord_tokens(text: str) -> str:
    dot1 = text.find(".", 0)
    if dot1 == -1:
        return text
    n = len(text)
    out: list[str] = []
    out_pos = 0
    scan_pos = 0
    while dot1 != -1:
        dot2 = text.find(".", dot1 + 1)
        if dot2 == -1:
            break
        seg2_len = dot2 - dot1 - 1
        if seg2_len < 4 or seg2_len > 12:
            scan_pos = dot1 + 1
            dot1 = dot2
            continue
        ok2 = True
        for k in range(dot1 + 1, dot2):
            if text[k] not in _B64URL_CHARS:
                ok2 = False
                break
        if not ok2:
            scan_pos = dot1 + 1
            dot1 = dot2
            continue
        s1 = dot1
        limit1 = max(out_pos, scan_pos)
        while s1 > limit1 and text[s1 - 1] in _B64URL_CHARS:
            s1 -= 1
        seg1_len = dot1 - s1
        if seg1_len < 16:
            scan_pos = dot1 + 1
            dot1 = dot2
            continue
        s3_end = dot2 + 1
        while s3_end < n and text[s3_end] in _B64URL_CHARS:
            s3_end += 1
        seg3_len = s3_end - (dot2 + 1)
        if seg3_len < 20 or (s3_end + 1 < n and text[s3_end] == "." and text[s3_end + 1] in _B64URL_CHARS):
            scan_pos = dot2 + 1
            dot1 = text.find(".", scan_pos)
            continue
        has_upper_or_digit = False
        for k in range(s1, s3_end):
            ch = text[k]
            if ("A" <= ch <= "Z") or ("0" <= ch <= "9"):
                has_upper_or_digit = True
                break
        if not has_upper_or_digit:
            scan_pos = s3_end
            dot1 = text.find(".", scan_pos)
            continue
        out.append(text[out_pos:s1])
        out.append(_REDACTED)
        out_pos = s3_end
        scan_pos = s3_end
        dot1 = text.find(".", scan_pos)
    if out_pos == 0:
        return text
    if out_pos < n:
        out.append(text[out_pos:])
    return "".join(out)


def _redact_token_prefixes(text: str) -> str:
    if "_" in text or "-" in text or "." in text or "AKIA" in text or "ASIA" in text or "ABIA" in text or "ACCA" in text:
        text = _TOKEN_PREFIX_RE.sub(_REDACTED, text)
    if "." in text:
        text = _redact_discord_tokens(text)
    return text


def _decode_pct_once(value: str) -> str:
    if "%" not in value:
        return value
    out: list[str] = []
    i = 0
    n = len(value)
    while i < n:
        if (
            value[i] == "%"
            and i + 2 < n
            and value[i + 1] in _HEX_CHARS
            and value[i + 2] in _HEX_CHARS
        ):
            out.append(chr(int(value[i + 1 : i + 3], 16)))
            i += 3
        else:
            out.append(value[i])
            i += 1
    return "".join(out)


def _is_sensitive_param_key(raw_key: str) -> bool:
    if not raw_key:
        return False
    key = raw_key
    if "%" in key:
        for _ in range(4):
            decoded = _decode_pct_once(key)
            if decoded == key:
                break
            key = decoded.lower()
    norm = key.replace("-", "").replace("_", "")
    return norm in _SENSITIVE_PARAM_KEYS_NORM


def _ends_with_pct_delim(lower: str, idx: int) -> bool:
    return (
        (idx >= 5 and lower[idx - 5 : idx] in _PCT_DELIMS_5)
        or (idx >= 3 and lower[idx - 3 : idx] in _PCT_DELIMS_3)
    )


def _redact_query_params(text: str) -> str:
    lower = text.lower()
    has_pct = "%" in lower
    eq = lower.find("=", 0)
    pct_eq = lower.find("%3d", 0) if has_pct else -1
    dpct_eq = lower.find("%253d", 0) if has_pct else -1
    if eq == -1 and pct_eq == -1 and dpct_eq == -1:
        return text
    out: list[str] = []
    out_pos = 0
    scan_pos = 0
    n = len(text)
    while True:
        if eq != -1 and eq < scan_pos:
            eq = lower.find("=", scan_pos)
        if has_pct:
            if pct_eq != -1 and pct_eq < scan_pos:
                pct_eq = lower.find("%3d", scan_pos)
            if dpct_eq != -1 and dpct_eq < scan_pos:
                dpct_eq = lower.find("%253d", scan_pos)
        sep = eq
        sep_len = 1
        if pct_eq != -1 and (sep == -1 or pct_eq < sep):
            sep = pct_eq
            sep_len = 3
        if dpct_eq != -1 and (sep == -1 or dpct_eq < sep):
            sep = dpct_eq
            sep_len = 5
        if sep == -1:
            break
        scan_pos = sep + sep_len

        k = sep
        if k - out_pos < 3:
            continue
        limit = max(out_pos, sep - _MAX_PARAM_SCAN_LEN)
        if has_pct:
            while k > limit:
                if _ends_with_pct_delim(lower, k):
                    break
                if lower[k - 1] in _PARAM_KEY_CHARS:
                    k -= 1
                else:
                    break
        else:
            while k > limit and lower[k - 1] in _PARAM_KEY_CHARS:
                k -= 1
        if sep - k < 3:
            continue
        raw_key = lower[k:sep]
        if not _is_sensitive_param_key(raw_key):
            continue

        if k > 0 and text[k - 1] not in _PARAM_DELIMS and not (has_pct and _ends_with_pct_delim(lower, k)):
            continue

        vstart = sep + sep_len
        if vstart >= n:
            break
        if text[vstart] == "[":
            vend = _consume_bracketed_and_tail(text, vstart)
        elif text[vstart] in ('"', "'"):
            vend = _consume_quoted_value(text, vstart, text[vstart], 0)
            while vend < n and text[vend] not in _VAL_DELIMS:
                vend += 1
        else:
            vend = vstart
            while vend < n and text[vend] not in _VAL_DELIMS:
                vend += 1

        if vend <= vstart:
            continue
        out.append(text[out_pos:vstart])
        out.append(_REDACTED)
        out_pos = vend
        scan_pos = vend

    if out_pos == 0:
        return text
    if out_pos < n:
        out.append(text[out_pos:])
    return "".join(out)


def _final_control_scrub(text: str) -> str:
    if not _NON_ASCII_OR_CTRL_RE.search(text):
        return text
    out: list[str] = []
    for ch in text:
        code = ord(ch)
        if (
            code < 0x20
            or code == 0x7F
            or (0x80 <= code <= 0x9F)
            or (code > 0x7F and unicodedata.category(ch) in _REJECTED_CATEGORIES)
        ):
            out.append(" ")
        else:
            out.append(ch)
    return "".join(out)


def sanitize_diag(text: object, limit: int | None = None, secret: str | None = None) -> str:
    """Strictly O(N), idempotent diagnostic sanitizer."""
    if text is None:
        return ""
    s = text if type(text) is str else str(text)
    if secret is not None and type(secret) is str and len(secret) >= 6:
        s = s.replace(secret, _REDACTED)
        quoted_secret = urllib.parse.quote(secret, safe="")
        if quoted_secret and quoted_secret != secret:
            s = s.replace(quoted_secret, _REDACTED)
    s = _strip_ansi_and_cf(s)
    s = _redact_pem(s)
    s = s.replace("\r\n", " ").replace("\r", " ").replace("\n", " ").replace("\t", " ")
    s = _redact_red_dbl_slash(s)
    s = _redact_headers(s)
    s = _redact_auth_schemes(s)
    s = _redact_slack_hooks(s)
    s = _redact_cli_flags(s)
    s = _redact_uri_userinfo(s)
    s = _redact_encoded_uri_userinfo(s)
    s = _redact_bare_userinfo(s)
    s = _redact_query_params(s)
    s = _redact_token_prefixes(s)
    if "[[" in s or "]]" in s:
        s = _DBL_BRACK_RED_RE.sub(_REDACTED, s)
    s = _final_control_scrub(s)
    if limit is not None and limit >= 0:
        return s[:limit]
    return s


# --------------------------------------------------------------------------- iterative O(N) JSON guard


def _skip_json_string(text: str, start: int) -> int:
    n = len(text)
    i = start + 1
    q = text.find('"', i)
    bs = text.find("\\", i)
    while True:
        if q == -1:
            raise _JsonGuardError("unterminated JSON string")
        if bs == -1 or q < bs:
            return q + 1
        i = bs + 2
        if i > n:
            raise _JsonGuardError("unterminated JSON escape")
        if q < i:
            q = text.find('"', i)
        bs = text.find("\\", i)


def _preparse_json_gate(text: str, *, max_depth: int, max_nodes: int) -> None:
    n = len(text)
    i = 0
    depth = 0
    nodes = 0
    stack: list[str] = []
    while i < n:
        ch = text[i]
        if ch in _JSON_WS:
            i += 1
            continue
        if ch == "{" or ch == "[":
            nodes += 1
            if nodes > max_nodes:
                raise _JsonGuardError("JSON node count exceeds limit")
            depth += 1
            if depth > max_depth:
                raise _JsonGuardError("JSON nesting depth exceeds limit")
            stack.append("}" if ch == "{" else "]")
            i += 1
            continue
        if ch == "}" or ch == "]":
            if not stack or stack[-1] != ch:
                raise _JsonGuardError("mismatched JSON delimiter")
            stack.pop()
            depth -= 1
            i += 1
            continue
        if ch == '"':
            nodes += 1
            if nodes > max_nodes:
                raise _JsonGuardError("JSON node count exceeds limit")
            i = _skip_json_string(text, i)
            continue
        if ch == ":" or ch == ",":
            i += 1
            continue
        nodes += 1
        if nodes > max_nodes:
            raise _JsonGuardError("JSON node count exceeds limit")
        while i < n and text[i] not in _JSON_DELIMS:
            i += 1
    if stack:
        raise _JsonGuardError("unclosed JSON container")
    if nodes == 0:
        raise _JsonGuardError("empty JSON payload")


def _no_dup_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for k, v in pairs:
        if k in obj:
            raise _JsonGuardError("duplicate JSON key rejected")
        obj[k] = v
    return obj


def _reject_constant(_token: str) -> Any:
    raise _JsonGuardError("non-finite JSON constant rejected")


def _parse_finite_float(token: str) -> float:
    if len(token) > MAX_NUMBER_TOKEN_LEN:
        raise _JsonGuardError("JSON float literal exceeds maximum length")
    val = float(token)
    if not math.isfinite(val):
        raise _JsonGuardError("non-finite JSON float rejected")
    return val


def _parse_bounded_int(token: str) -> int:
    if len(token) > MAX_NUMBER_TOKEN_LEN:
        raise _JsonGuardError("JSON integer literal exceeds maximum length")
    return int(token, 10)


def _reject_lone_surrogates(root: Any) -> None:
    stack: list[Any] = [root]
    while stack:
        item = stack.pop()
        if type(item) is str:
            if not item.isascii() and _SURROGATE_RE.search(item) is not None:
                raise _JsonGuardError("lone surrogate in JSON string rejected")
        elif type(item) is dict:
            for k, v in item.items():
                if type(k) is str and not k.isascii() and _SURROGATE_RE.search(k) is not None:
                    raise _JsonGuardError("lone surrogate in JSON key rejected")
                if type(v) is str or type(v) is dict or type(v) is list:
                    stack.append(v)
        elif type(item) is list:
            for elem in item:
                if type(elem) is str or type(elem) is dict or type(elem) is list:
                    stack.append(elem)


def parse_json_strict(
    raw: bytes | str,
    *,
    max_bytes: int = MAX_RESPONSE_BYTES,
    max_depth: int = MAX_JSON_DEPTH,
    max_nodes: int = MAX_JSON_NODES,
) -> Any:
    if type(raw) is bytes:
        if len(raw) > max_bytes:
            raise _JsonGuardError("JSON payload exceeds maximum size")
        text = raw.decode("utf-8", "strict")
    elif type(raw) is str:
        if len(raw) > max_bytes:
            raise _JsonGuardError("JSON payload exceeds maximum size")
        encoded = raw.encode("utf-8", "strict")
        if len(encoded) > max_bytes:
            raise _JsonGuardError("JSON payload exceeds maximum size")
        text = raw
    else:
        raise TypeError("JSON input must be exact bytes or str")
    _preparse_json_gate(text, max_depth=max_depth, max_nodes=max_nodes)
    parsed = json.loads(
        text,
        object_pairs_hook=_no_dup_keys,
        parse_constant=_reject_constant,
        parse_float=_parse_finite_float,
        parse_int=_parse_bounded_int,
    )
    _reject_lone_surrogates(parsed)
    return parsed


# --------------------------------------------------------------------------- MCP HTTP client


def _build_opener() -> urllib.request.OpenerDirector:
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return urllib.request.build_opener(
        _NoRedirectHandler(),
        urllib.request.HTTPSHandler(context=ctx),
    )


def _set_remaining_socket_timeout(resp: Any, remaining: float) -> None:
    fp = getattr(resp, "fp", None)
    raw = getattr(fp, "raw", None)
    sock = getattr(raw, "_sock", None)
    if sock is not None and hasattr(sock, "settimeout"):
        sock.settimeout(max(0.01, remaining))


def _read_bounded_utf8(
    resp: Any,
    *,
    max_bytes: int = MAX_RESPONSE_BYTES,
    deadline: float | None = None,
) -> str:
    headers = getattr(resp, "headers", None)
    if headers is not None and hasattr(headers, "get"):
        cl_raw = headers.get("Content-Length")
        if type(cl_raw) is str and cl_raw.strip():
            cl_str = cl_raw.strip()
            if cl_str.isascii() and cl_str.isdigit() and int(cl_str, 10) > max_bytes:
                raise ValueError("response exceeds maximum allowed size")
    chunks: list[bytes] = []
    total = 0
    while True:
        if deadline is not None:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("response exceeded total deadline")
            _set_remaining_socket_timeout(resp, remaining)
        to_read = min(READ_CHUNK_BYTES, max_bytes + 1 - total)
        chunk = resp.read(to_read)
        if not chunk:
            break
        if type(chunk) is not bytes:
            raise ValueError("response stream returned non-bytes chunk")
        total += len(chunk)
        if total > max_bytes:
            raise ValueError("response exceeds maximum allowed size")
        chunks.append(chunk)
    return b"".join(chunks).decode("utf-8", "strict")


def _parse_mcp_response(raw_text: str, content_type: str, expected_id: int) -> dict[str, Any]:
    media_type = content_type.split(";", 1)[0].strip().lower()
    is_sse = media_type == "text/event-stream"
    if not is_sse and not media_type:
        stripped = raw_text.lstrip("\ufeff \t\r\n")
        if stripped.startswith(("data:", "event:", "id:", "retry:", ":")):
            is_sse = True
    if not is_sse:
        parsed = parse_json_strict(raw_text)
        if type(parsed) is not dict:
            raise ValueError("JSON-RPC response must be an object")
        return parsed

    text = raw_text.removeprefix("\ufeff")
    lines = _SSE_SPLIT_RE.split(text)
    data_lines: list[str] = []
    matched: dict[str, Any] | None = None
    null_error: dict[str, Any] | None = None

    def _flush_event() -> None:
        nonlocal matched, null_error
        if not data_lines:
            return
        payload = "\n".join(data_lines)
        data_lines.clear()
        obj = parse_json_strict(payload)
        if type(obj) is not dict:
            return
        if "method" in obj and "id" not in obj:
            return
        rid = obj.get("id")
        if type(rid) is int and rid == expected_id:
            matched = obj
        elif rid is None and "error" in obj and null_error is None:
            null_error = obj

    for line in lines:
        if line == "":
            _flush_event()
            continue
        if line.startswith(":"):
            continue
        if line.startswith("data:"):
            data_lines.append(line[6:] if line.startswith("data: ") else line[5:])
    _flush_event()

    if matched is not None:
        return matched
    if null_error is not None:
        return null_error
    raise ValueError("no matching JSON-RPC response in SSE stream")


def mcp(method: str, params: dict[str, Any] | None = None, rid: int = 1) -> dict[str, Any]:
    if type(method) is not str or method not in ALLOWED_METHODS:
        raise ValueError("disallowed MCP method")
    if type(rid) is not int or rid < 1:
        raise ValueError("MCP request id must be a positive int")
    endpoint = validate_endpoint_url(URL)
    api_key = validate_api_key(os.environ["GREPTILE_API_KEY"])
    body = {"jsonrpc": "2.0", "id": rid, "method": method, "params": params if params is not None else {}}
    payload = json.dumps(body, ensure_ascii=True).encode("utf-8")
    req = urllib.request.Request(
        endpoint,
        data=payload,
        method="POST",
        headers={
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            "Authorization": f"Bearer {api_key}",
        },
    )
    deadline = time.monotonic() + REQUEST_TIMEOUT_SECONDS
    opener = _build_opener()
    try:
        with opener.open(req, timeout=REQUEST_TIMEOUT_SECONDS) as resp:
            raw_text = _read_bounded_utf8(resp, max_bytes=MAX_RESPONSE_BYTES, deadline=deadline)
            headers = getattr(resp, "headers", None)
            content_type = headers.get("Content-Type", "") if headers is not None and hasattr(headers, "get") else ""
            if type(content_type) is not str:
                content_type = ""
    except urllib.error.HTTPError as exc:
        code = exc.code
        reason = exc.reason
        with contextlib.suppress(OSError):
            exc.close()
        detail = sanitize_diag(f"HTTP {code}: {reason}", limit=200, secret=api_key)
        raise RuntimeError(detail) from None
    except (TimeoutError, socket.timeout):
        raise TimeoutError("Greptile MCP request timed out") from None

    res = _parse_mcp_response(raw_text, content_type, rid)
    res_id = res.get("id")
    if res_id is not None and (type(res_id) is not int or res_id != rid):
        raise ValueError("JSON-RPC response id mismatch")
    if "error" in res:
        err = res["error"]
        msg = err.get("message", "error") if type(err) is dict else "error"
        raise RuntimeError(sanitize_diag(msg, limit=200, secret=api_key))
    result = res.get("result")
    if result is None:
        result = {}
    if type(result) is not dict:
        raise ValueError("JSON-RPC result must be an object")
    content = result.get("content")
    if content is None:
        content = []
    if type(content) is not list:
        raise ValueError("JSON-RPC content must be a list")
    parts: list[str] = []
    for item in content:
        if type(item) is dict:
            item_text = item.get("text", "")
            if type(item_text) is str:
                parts.append(item_text)
    txt = "".join(parts)
    if result.get("isError"):
        raise RuntimeError(sanitize_diag(txt, limit=200, secret=api_key))
    try:
        return parse_json_strict(txt)
    except _JsonGuardError:
        raise
    except ValueError:
        return {"text": txt}


def tool(name: str, args: dict[str, Any]) -> Any:
    if type(name) is not str or name not in ALLOWED_TOOLS:
        raise ValueError("disallowed MCP tool")
    return mcp("tools/call", {"name": name, "arguments": args}, rid=2)


def main() -> None:
    if "HOME" in os.environ:
        validate_home(os.environ["HOME"])
    if len(sys.argv) < 3 or len(sys.argv) > 5:
        raise ValueError("usage: greptile-gate.py CMD PR [REPO DEFAULT_BRANCH]")
    cmd = validate_text(sys.argv[1], "CMD", max_len=32, allow_empty=False)
    if cmd not in ("trigger", "status"):
        raise SystemExit(f"unknown command {sanitize_diag(cmd, limit=32)}")
    pr = validate_pr(sys.argv[2])
    repo = validate_repo(sys.argv[3]) if len(sys.argv) > 3 else "djbclark/djbclark-ade"
    branch = validate_branch(sys.argv[4]) if len(sys.argv) > 4 else "master"

    secret = os.environ.get("GREPTILE_API_KEY")
    api_key = secret if type(secret) is str else None

    mcp(
        "initialize",
        {
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": {"name": "lander3-greptile-gate", "version": "1"},
        },
    )
    target: dict[str, Any] = {"name": repo, "remote": "github", "defaultBranch": branch, "prNumber": pr}
    if cmd == "trigger":
        tool("trigger_code_review", target)
        print(json.dumps({"ok": True}))
        return

    r = tool("list_code_reviews", {**target, "limit": 5})
    items = r.get("codeReviews", []) if type(r) is dict else []
    if type(items) is not list or not items:
        print(json.dumps({"status": "NONE"}))
        return
    x = items[0]
    if type(x) is not dict:
        raise ValueError("malformed code review entry")
    raw_status = x.get("status")
    status_val = sanitize_diag(raw_status, limit=64, secret=api_key) if type(raw_status) is str else None
    raw_created = x.get("createdAt")
    created_val = sanitize_diag(raw_created, limit=64, secret=api_key) if type(raw_created) is str else None
    out: dict[str, Any] = {
        "status": status_val,
        "id": validate_review_id(x.get("id")),
        "created": created_val,
        "score": None,
    }
    if out["status"] == "COMPLETED" and out["id"]:
        detail_resp = tool("get_code_review", {"codeReviewId": out["id"]})
        cr = detail_resp.get("codeReview") if type(detail_resp) is dict else None
        body = cr.get("body") if type(cr) is dict else ""
        if type(body) is not str:
            body = ""
        m = _SCORE_RE.search(body)
        out["score"] = int(m.group(1)) if m else None
    print(json.dumps(out))


if __name__ == "__main__":
    try:
        main()
    except Exception as e:  # noqa: BLE001
        # one JSON line either way; secrets/ANSI/controls are scrubbed
        try:
            raw_detail = str(e)
        except Exception:  # noqa: BLE001
            raw_detail = ""
        raw_secret = os.environ.get("GREPTILE_API_KEY")
        detail = sanitize_diag(raw_detail, limit=200, secret=raw_secret if type(raw_secret) is str else None)
        print(json.dumps({"error": type(e).__name__, "detail": detail}))
        sys.exit(1)
