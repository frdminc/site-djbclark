"""Export CI-built paths unavailable in the hub baseline or public binary cache.

The hub copies signed public-cache paths, then imports this small custom NAR.
Neither operation builds on the deployment host. Inputs contain no credentials.
"""

from __future__ import annotations

import base64
import binascii
import gzip
import hashlib
import http.client
import json
import os
import re
import selectors
import signal
import ssl
import stat
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import zlib
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Callable

TARGET_HOST_ALLOWED = "vps-hub"
CACHE_HOST = "cache.nixos.org"
CACHE_TIMEOUT_SECONDS = 20
CACHE_MAX_ATTEMPTS = 3
CACHE_MAX_REDIRECTS = 3
CACHE_MAX_WORKERS = 12
CACHE_BACKOFF_BASE_SECONDS = 1.0
CACHE_BACKOFF_MAX_SECONDS = 4.0

GIT_TIMEOUT_SECONDS = 30
NIX_QUERY_TIMEOUT_SECONDS = 120
NIX_EXPORT_TIMEOUT_SECONDS = 600
PROCESS_TERMINATE_TIMEOUT_SECONDS = 5

MAX_STORE_PATH_LEN = 512
MAX_STORE_NAME_LEN = 211
MAX_STORE_PATHS = 200_000
MAX_PATH_LEN = 4096
MAX_URL_LEN = 512
MAX_NARINFO_BODY_BYTES = 64 * 1024
MAX_BASELINE_B64_BYTES = 16 * 1024 * 1024
MAX_BASELINE_JSON_BYTES = 32 * 1024 * 1024
MAX_JSON_DEPTH = 16
MAX_GIT_OUTPUT_BYTES = 4096
MAX_SUBPROCESS_OUTPUT_BYTES = 32 * 1024 * 1024
MAX_STDERR_BYTES = 64 * 1024
MAX_NAR_BYTES = 4 * 1024 * 1024 * 1024
MAX_SANITIZED_LEN = 512
MAX_SANITIZE_INPUT_BYTES = 1024 * 1024

_STORE_HASH_RE = re.compile(r"[a-z0-9]{32}", re.ASCII)
_STORE_PATH_RE = re.compile(
    r"/nix/store/[a-z0-9]{32}-[A-Za-z0-9+_?=][A-Za-z0-9+._?=-]{0,210}",
    re.ASCII,
)
_COMMIT_SHA_RE = re.compile(r"[0-9a-f]{40}", re.ASCII)
_CACHE_PATH_RE = re.compile(r"/[a-z0-9]{32}\.narinfo", re.ASCII)
_BASE64_ASCII_RE = re.compile(r"[A-Za-z0-9+/=]+", re.ASCII)
_CONTROL_OR_SURROGATE_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\ud800-\udfff]")

# ANSI / C1 control sequence strippers (strictly linear, disjoint classes).
_ANSI_OSC_RE = re.compile(r"(?:\x1b\]|\x9d)[^\x07\x1b\x9c\r\n]*(?:\x07|\x1b\\|\x9c)?")
_ANSI_ST_SEQ_RE = re.compile(
    r"(?:\x1b[PX^_]|\x90|\x98|\x9e|\x9f)[^\x1b\x9c\r\n]*(?:\x1b\\|\x9c)?"
)
_ANSI_CSI_RE = re.compile(r"(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]?")
_ANSI_ESC_PAIR_RE = re.compile(r"\x1b(?:[ -/]*[0-~])?")
_CTRL_STRIP_RE = re.compile(
    r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f"
    r"\u061c\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff\ud800-\udfff]"
)

_PEM_BEGIN_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]{0,48}"
    r"(?:PRIVATE KEY|PGP PRIVATE KEY BLOCK|SSH2 ENCRYPTED PRIVATE KEY)"
    r"-----"
)
_PEM_END_RE = re.compile(r"-----END [A-Z0-9 ]{0,48}-----")
_PPK_HEADER_RE = re.compile(r"^PuTTY-User-Key-File-\d+:")
_PPK_FIELD_RE = re.compile(
    r"^(?:Encryption|Comment|Public-Lines|Private-Lines|Private-MAC"
    r"|Key-Derivation|Argon2-[A-Za-z]+):"
)
_PPK_B64_RE = re.compile(r"^[A-Za-z0-9+/=_-]+$")

_WEBHOOK_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(
            r"https?://hooks\.slack(?:-[a-z0-9-]+)?\.com"
            r"/(?:services|workflows|triggers)/[A-Za-z0-9/_-]+"
        ),
        "https://hooks.slack.com/[REDACTED]",
    ),
    (
        re.compile(
            r"https?://(?:ptb\.|canary\.)?discord(?:app)?\.com"
            r"/api(?:/v\d+)?/webhooks/[0-9]+/[A-Za-z0-9._-]+"
        ),
        "https://discord.com/api/webhooks/[REDACTED]",
    ),
    (
        re.compile(r"https?://api\.telegram\.org/bot[0-9]+:[A-Za-z0-9_-]+"),
        "https://api.telegram.org/bot[REDACTED]",
    ),
    (
        re.compile(
            r"https?://[A-Za-z0-9.-]*\.webhook\.office\.com"
            r"/webhookb2/[A-Za-z0-9@/._-]+"
        ),
        "https://webhook.office.com/[REDACTED]",
    ),
    (
        re.compile(
            r"https?://chat\.googleapis\.com/v1/spaces/[A-Za-z0-9_-]+/messages"
            r"(?:\?[^\s\"'<>]*)?"
        ),
        "https://chat.googleapis.com/v1/spaces/[REDACTED]",
    ),
    (
        re.compile(r"https?://([A-Za-z0-9.-]+)/hooks/[A-Za-z0-9_-]{20,}"),
        r"https://\1/hooks/[REDACTED]",
    ),
)

_SCHEME_DELIM_RE = re.compile(
    r"(?::|%3[aA]|%253[aA])(?:/|%2[fF]|%252[fF]){2}"
)
_ENC_AT_RE = re.compile(r"@|%40|%2540")
_ENC_COLON_RE = re.compile(r":|%3[aA]|%253[aA]")
_ENC_SLASH_RE = re.compile(r"/|%2[fF]|%252[fF]")
_REDACTED_PREFIX_RE = re.compile(r"[ \t]*\[+REDACTED\]+[ \t]+")
_AUTH_STOP_CHARS = frozenset(" \t\r\n?#\"'<>(),;")
_SPACED_STOP_CHARS = frozenset("\r\n?#\"'<>(),;")
_SAFE_USERINFO_PREFIXES = frozenset(
    {
        "mailto",
        "from",
        "to",
        "cc",
        "bcc",
        "reply-to",
        "author",
        "maintainer",
        "contact",
        "email",
        "owner",
        "sender",
    }
)
_BARE_TOKEN_RE = re.compile(r"[^\s\"'<>(),;]+")
_BARE_SPACED_USERINFO_RE = re.compile(
    r"\[+REDACTED\]+[ \t]+[^\s@/?#\"'<>(),;]+(@|%40|%2540)"
    r"(?=[A-Za-z0-9.\[-]|/|%2[fF]|%252[fF])"
)
_RED_MARKER_FULL_RE = re.compile(r"\[+REDACTED\]+")
_TOKEN_PREFIX_RE = re.compile(
    r"\b(?:"
    r"gh[pousr]_[A-Za-z0-9_]{16,}"
    r"|github_pat_[A-Za-z0-9_]{16,}"
    r"|glpat-[A-Za-z0-9_-]{16,}"
    r"|xox[baprs]-[A-Za-z0-9-]{10,}"
    r"|xapp-[A-Za-z0-9-]{10,}"
    r"|sk-(?:ant-|proj-|live-|test-)?[A-Za-z0-9_-]{16,}"
    r"|(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}"
    r"|AIza[0-9A-Za-z_-]{20,}"
    r"|ya29\.[0-9A-Za-z_.-]{20,}"
    r"|(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b"
    r"|hf_[A-Za-z0-9]{16,}"
    r"|pypi-[A-Za-z0-9_-]{16,}"
    r"|npm_[A-Za-z0-9]{16,}"
    r"|SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}"
    r"|dop_v1_[a-f0-9]{32,}"
    r"|tskey-(?:auth|api|client)-[A-Za-z0-9_-]{16,}"
    r"|AGE-SECRET-KEY-1[0-9A-Z]{20,}"
    r"|eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"
    r"|MII[A-Za-z0-9+/=_-]{48,}"
    r"|MC4C" + r"AQAw[A-Za-z0-9+/=_-]{32,}"
    r"|MIGH" + r"AgEA[A-Za-z0-9+/=_-]{32,}"
    r"|MHcC" + r"AQEE[A-Za-z0-9+/=_-]{32,}"
    r")"
)

_DIGEST_START_RE = re.compile(r"(?i)\bDigest[ \t]+")
_DIGEST_ONE_PARAM = r"[A-Za-z][A-Za-z0-9_-]*=(?:\"[^\"]*\"|[^\s,;]+)"
_DIGEST_BLOCK_RE = re.compile(
    _DIGEST_ONE_PARAM + r"(?:[ \t]*,[ \t]*" + _DIGEST_ONE_PARAM + r")*"
)
_DIGEST_KEY_EXTRACT_RE = re.compile(r"(?i)(?:^|,)[ \t]*([A-Za-z][A-Za-z0-9_-]*)=")
_DIGEST_KNOWN_KEYS = frozenset(
    {
        "username",
        "realm",
        "nonce",
        "uri",
        "response",
        "opaque",
        "cnonce",
        "nc",
        "qop",
        "algorithm",
        "userhash",
    }
)

_AUTH_HEADER_RE = re.compile(
    r"(?i)\b(Proxy-Authorization|Authorization)"
    r"([\"']?[ \t]*[:=][ \t]*|[\"']?[ \t]+)"
    r"(Bearer|Basic|Token|Digest|Negotiate|ApiKey|API-Key|AWS4-HMAC-SHA256)"
    r"\b[^\r\n;,}\"']*"
)
_BEARER_PROSE_STOPWORDS = (
    r"of|is|was|were|are|be|been|being|for|to|in|the|a|an|or|and|with|from"
    r"|on|at|by|as|has|have|had|may|can|could|will|would|shall|must|should"
    r"|not|that|this|these|those|who|which"
)
_BARE_BEARER_RE = re.compile(
    r"(?i)\b(Bearer)[ \t]+"
    r"(?!(?:" + _BEARER_PROSE_STOPWORDS + r")(?![A-Za-z0-9._+/=-]))"
    r"[^\r\n;,)\"'}]+"
)
_BARE_BASIC_RE = re.compile(
    r"(?i)\b(Basic)[ \t]+"
    r"(?:\[+REDACTED\]+[^\r\n;,)\"'}]*|"
    r"(?:[A-Za-z0-9+/]{8,}={0,2}|[^\s,;)\"'}]*[0-9+/=][^\s,;)\"'}]*)"
    r"[^\r\n;,)\"'}]*)"
)
_BARE_TOKEN_SCHEME_RE = re.compile(
    r"(?i)\b(Token)[ \t]+"
    r"(?:\[+REDACTED\]+[^\r\n;,)\"'}]*|"
    r"[A-Za-z0-9+/=._-]{16,}[^\r\n;,)\"'}]*)"
)

_APIKEY_HEADER_NAMES = (
    r"x-api-key|x-apikey|x-api-token|x-auth-token|x-auth-key|x-access-token"
    r"|x-amz-security-token|x-amz-signature|x-goog-api-key|x-gitlab-token"
    r"|x-vault-token|x-secret-key|x-secret-token|x-client-secret"
    r"|x-session-token|x-csrf-token|x-xsrf-token|x-hub-signature(?:-256)?"
    r"|private-token|ocp-apim-subscription-key|api-key|apikey|api_key"
    r"|set-cookie"
)
_APIKEY_HEADER_COLON_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9-])("
    + _APIKEY_HEADER_NAMES
    + r"|cookie|authorization|proxy-authorization"
    + r")([\"']?[ \t]*[:=][ \t]*[\"']?)([^\r\n;,}\"']+)"
)
_APIKEY_HEADER_NOCOLON_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9-/])("
    + _APIKEY_HEADER_NAMES
    + r"|authorization|proxy-authorization"
    + r")([ \t]+)(?!https?://)([^\r\n;,}\"']+)"
)

_CLI_LONG_SECRET_FLAGS = (
    r"api-key|apikey|api-secret|api-token|token|access-token|refresh-token"
    r"|auth-token|bearer|password|passwd|passphrase|secret|client-secret"
    r"|private-key|authorization|proxy-pass|proxy-user|basic-auth"
)
_CLI_FLAG_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_])(--(?:"
    + _CLI_LONG_SECRET_FLAGS
    + r"))"
    r"(=[ \t]*(?://[ \t]*(?:=[ \t]*)?)?|[ \t]+)"
    r"(?:\"[^\"]*\"|'[^']*'|[^\r\n;,)\"'}]+?)"
    r"(?=[ \t]+--[A-Za-z]|[,;)\"'\r\n}]|\Z)"
)
_CLI_USER_FLAG_RE = re.compile(
    r"(?<![A-Za-z0-9_])(--user|-u)"
    r"(=[^\s,;)\"'\r\n}]+|[ \t]+[^\s:;,)\"'\r\n}]+:[^\s,;)\"'\r\n}]+)"
)

_SECRET_PARAM_NAMES = (
    r"access_token|refresh_token|id_token|auth_token|api_token|session_token"
    r"|csrf_token|xsrf_token|private_token|bearer_token|oauth_token|bot_token"
    r"|webhook_token|client_token|github_token|gh_token|gitlab_token|slack_token"
    r"|npm_token|vault_token|aws_session_token|security_token"
    r"|access-token|refresh-token|id-token|auth-token|api-token|session-token"
    r"|csrf-token|private-token|api_key|apikey|api-key|x-api-key|x_api_key"
    r"|client_secret|api_secret|secret_key|signing_secret|webhook_secret"
    r"|client-secret|api-secret|secret-key|secret|password|passwd|pwd|passphrase"
    r"|private_key|private-key|credential|credentials|authorization"
    r"|x-amz-signature|x-amz-security-token|x-amz-credential"
    r"|x-goog-signature|x-goog-credential|awsaccesskeyid|signature|sig|token"
)
_SECRET_KV_COLON_NAMES = _SECRET_PARAM_NAMES.replace("|authorization|", "|")
_PARAM_BOUNDARY = (
    r"(?:(?<=[?&;,{\s\"'/])|(?<=%3[fF])|(?<=%26)|(?<=%253[fF])|(?<=%2526)|\A)"
)
_PARAM_SEP = r"(?:=|%3[dD]|%253[dD])"
_PCT_HEX_RE = re.compile(r"%[0-9a-fA-F]{2}")
_ENC_AMP_RE = re.compile(r"(?i)%2526|%26")
_SECRET_QUERY_RE = re.compile(
    r"(?i)"
    + _PARAM_BOUNDARY
    + r"("
    + _SECRET_PARAM_NAMES
    + r")("
    + _PARAM_SEP
    + r")(?:[ \t]*//[ \t]*(?:=[ \t]*)?|[ \t]+)?(?:\"[^\"]*\"|'[^']*'|[^\r\n&;,)\"'>}]+)"
)
_NEXT_KV_RE = re.compile(r"[ \t]+[A-Za-z_][A-Za-z0-9_.-]*=(?!=)")
_SECRET_QUERY_KEY_RE = re.compile(
    r"(?i)(?:(?<=[?&])|(?<=%3[fF])|(?<=%26)|(?<=%253[fF])|(?<=%2526))"
    r"(key|auth)("
    + _PARAM_SEP
    + r")(?:[ \t]*//[ \t]*(?:=[ \t]*)?|[ \t]+)?[^\s&;,)\"'>\r\n}]+"
)
_SECRET_KV_NAME_SET = frozenset(
    name.lower() for name in _SECRET_KV_COLON_NAMES.split("|")
)
_JSON_ESC_KV_KEY_RE = re.compile(
    r"(?<!\\)(?P<esc>\\{1,8})\"(?P<name>[A-Za-z][A-Za-z0-9_-]{2,31})"
    r"(?P=esc)\"[ \t]*:[ \t]*(?P=esc)\""
)
_SECRET_KV_COLON_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_/-\\])"
    r"(?P<q>[\"']?)(?P<name>"
    + _SECRET_KV_COLON_NAMES
    + r")(?P=q)[ \t]*:(?!//)[ \t]*"
)
_URL_PARAM_NAMES = (
    r"url|redirect_uri|redirect_url|redirect|return_to|return|callback"
    r"|href|target|destination|dest|goto|continue|next"
)
_URL_PARAM_RE = re.compile(
    r"(?i)"
    + _PARAM_BOUNDARY
    + r"("
    + _URL_PARAM_NAMES
    + r")(\"?'?[ \t]*[:=][ \t]*[\"']?)[^\s&;,)\"'>\r\n}]+"
)
_URL_PARAM_SMUGGLED_RE = re.compile(
    r"(?i)"
    + _PARAM_BOUNDARY
    + r"("
    + _URL_PARAM_NAMES
    + r")(=)(?:[ \t]*//[ \t]*(?:=[ \t]*)?|[ \t]+)?(\[+REDACTED\]+[^\r\n&;,)\"'>}]*)"
)
_STANDALONE_SLASH_TAIL_RE = re.compile(
    r"(//[ \t]*(?:=[ \t]*)?)\[+REDACTED\]+(?:(?:[ \t]+|=[ \t]*)[^\s@?#&,;)\"'}\r\n]+)+"
)
_DIGITS_ONLY_RE = re.compile(r"\d+", re.ASCII)


class _HashingWriter:
    """File wrapper computing SHA-256 and byte count of written bytes."""

    def __init__(self, target) -> None:
        self._target = target
        self._hasher = hashlib.sha256()
        self.total_bytes = 0

    def write(self, data: bytes) -> int:
        view = memoryview(data)
        self._hasher.update(view)
        written = self._target.write(data)
        if written is None:
            written = len(data)
        self.total_bytes += written
        return written

    def flush(self) -> None:
        self._target.flush()

    def tell(self) -> int:
        return self.total_bytes

    def hexdigest(self) -> str:
        return self._hasher.hexdigest()


def _strip_ansi_and_controls(text: str) -> str:
    if "\x1b" in text or "\x9d" in text or "\x9b" in text or any(
        ch in text for ch in ("\x90", "\x98", "\x9e", "\x9f")
    ):
        text = _ANSI_OSC_RE.sub("", text)
        text = _ANSI_ST_SEQ_RE.sub("", text)
        text = _ANSI_CSI_RE.sub("", text)
        text = _ANSI_ESC_PAIR_RE.sub("", text)
    if "\r" in text:
        text = text.replace("\r\n", "\n").replace("\r", " ")
    if _CTRL_STRIP_RE.search(text) is not None:
        text = _CTRL_STRIP_RE.sub("", text)
    return text


def _redact_pem_and_ppk(text: str) -> str:
    if "-----BEGIN " not in text and "PuTTY-User-Key-File-" not in text:
        return text
    lines = text.splitlines(keepends=True)
    out: list[str] = []
    in_pem = False
    in_ppk = False
    for line in lines:
        ending = "\n" if line.endswith("\n") else ""
        body = line[:-1] if ending else line
        if in_pem:
            end_match = _PEM_END_RE.search(body)
            if end_match is not None:
                in_pem = False
                suffix = body[end_match.end() :]
                if suffix:
                    out.append(suffix + ending)
                elif ending:
                    out.append(ending)
            continue
        if in_ppk:
            stripped = body.strip()
            if stripped.startswith("Private-MAC:"):
                in_ppk = False
                continue
            if stripped and (
                _PPK_FIELD_RE.match(stripped) or _PPK_B64_RE.match(stripped)
            ):
                continue
            in_ppk = False
            out.append(line)
            continue
        begin_match = _PEM_BEGIN_RE.search(body)
        if begin_match is not None:
            prefix = body[: begin_match.start()]
            rest = body[begin_match.end() :]
            end_match = _PEM_END_RE.search(rest)
            if end_match is not None:
                out.append(prefix + "[REDACTED]" + rest[end_match.end() :] + ending)
            else:
                in_pem = True
                out.append(prefix + "[REDACTED]" + ending)
            continue
        if _PPK_HEADER_RE.match(body):
            in_ppk = True
            out.append("[REDACTED]" + ending)
            continue
        out.append(line)
    return "".join(out)


def _find_authority_end(text: str, start: int, stop_chars: frozenset) -> int:
    idx = start
    length = len(text)
    while idx < length:
        ch = text[idx]
        if ch in stop_chars:
            break
        if ch == "%" and idx + 2 < length:
            tri = text[idx : idx + 3].upper()
            if tri in ("%3F", "%23"):
                break
            if tri == "%25" and idx + 4 < length:
                penta = text[idx : idx + 5].upper()
                if penta in ("%253F", "%2523"):
                    break
        idx += 1
    return idx


def _skip_enc_slashes(text: str, start: int, limit: int) -> int:
    idx = start
    while idx < limit:
        match = _ENC_SLASH_RE.match(text, idx, limit)
        if match is None:
            break
        idx = match.end()
    return idx


def _skip_enc_slashes_and_ats(text: str, start: int, limit: int) -> int:
    idx = start
    while idx < limit:
        match = _ENC_SLASH_RE.match(text, idx, limit)
        if match is None:
            match = _ENC_AT_RE.match(text, idx, limit)
        if match is None:
            break
        idx = match.end()
    return idx


def _find_last_match(
    pattern: re.Pattern[str], text: str, start: int, end: int
) -> re.Match[str] | None:
    last: re.Match[str] | None = None
    for match in pattern.finditer(text, start, end):
        last = match
    return last


def _extend_at_slash_chain(
    text: str, last_at: re.Match[str], auth_limit: int
) -> re.Match[str]:
    while True:
        slash_after_at = _ENC_SLASH_RE.match(text, last_at.end(), auth_limit)
        if slash_after_at is None:
            return last_at
        after_slashes = _skip_enc_slashes_and_ats(
            text, slash_after_at.end(), auth_limit
        )
        next_slash = _ENC_SLASH_RE.search(text, after_slashes, auth_limit)
        seg_end = next_slash.start() if next_slash is not None else auth_limit
        extra_at = _find_last_match(_ENC_AT_RE, text, after_slashes, seg_end)
        if extra_at is None:
            return last_at
        last_at = extra_at


def _redact_uri_userinfo(text: str) -> str:
    lower = text.lower()
    if "@" not in lower and "%40" not in lower and "%2540" not in lower:
        return text
    if ":" not in lower and "%3a" not in lower and "%253a" not in lower:
        return text
    out: list[str] = []
    pos = 0
    length = len(text)
    next_scheme: re.Match[str] | None = None
    while pos < length:
        if next_scheme is not None and next_scheme.start() >= pos:
            match = next_scheme
        else:
            match = _SCHEME_DELIM_RE.search(text, pos)
        if match is None:
            out.append(text[pos:])
            break
        delim_end = match.end()
        out.append(text[pos:delim_end])
        next_scheme = _SCHEME_DELIM_RE.search(text, delim_end)
        next_scheme_start = next_scheme.start() if next_scheme is not None else -1

        # Check spaced "[REDACTED] <secret>@host" directly after scheme delimiter.
        spaced = _REDACTED_PREFIX_RE.match(text, delim_end)
        if spaced is not None:
            limit = _find_authority_end(text, spaced.end(), _SPACED_STOP_CHARS)
            if next_scheme_start != -1 and next_scheme_start < limit:
                limit = next_scheme_start
            after_leading = _skip_enc_slashes(text, spaced.end(), limit)
            slash_after = _ENC_SLASH_RE.search(text, after_leading, limit)
            seg_limit = slash_after.start() if slash_after is not None else limit
            last_at = _find_last_match(_ENC_AT_RE, text, after_leading, seg_limit)
            if last_at is not None:
                last_at = _extend_at_slash_chain(text, last_at, limit)
                out.append("[REDACTED]" + last_at.group(0))
                pos = last_at.end()
                continue

        # Normal authority scan up to slash or delimiter (clamped at next scheme).
        auth_limit = _find_authority_end(text, delim_end, _AUTH_STOP_CHARS)
        if next_scheme_start != -1 and next_scheme_start < auth_limit:
            auth_limit = next_scheme_start
        slash_match = _ENC_SLASH_RE.search(text, delim_end, auth_limit)
        seg_end = slash_match.start() if slash_match is not None else auth_limit
        last_at = _find_last_match(_ENC_AT_RE, text, delim_end, seg_end)
        if last_at is not None:
            last_at = _extend_at_slash_chain(text, last_at, auth_limit)
            out.append("[REDACTED]" + last_at.group(0))
            pos = last_at.end()
            continue

        # Check slash-only, slash-containing, or [REDACTED]/ smuggled userinfo.
        if slash_match is not None:
            before_slash = text[delim_end:seg_end]
            after_slashes = _skip_enc_slashes(text, slash_match.end(), auth_limit)
            colon_match = _ENC_COLON_RE.search(before_slash)
            if colon_match is not None:
                after_colon = before_slash[colon_match.end() :]
                is_port = (
                    bool(after_colon)
                    and _DIGITS_ONLY_RE.fullmatch(after_colon) is not None
                    and 1 <= int(after_colon) <= 65535
                )
                if not is_port:
                    last_at = _find_last_match(
                        _ENC_AT_RE, text, after_slashes, auth_limit
                    )
                    if last_at is not None:
                        out.append("[REDACTED]" + last_at.group(0))
                        pos = last_at.end()
                        continue
            elif (
                before_slash == ""
                or _RED_MARKER_FULL_RE.fullmatch(before_slash) is not None
            ):
                next_slash = _ENC_SLASH_RE.search(text, after_slashes, auth_limit)
                seg2_end = next_slash.start() if next_slash is not None else auth_limit
                last_at = _find_last_match(_ENC_AT_RE, text, after_slashes, seg2_end)
                if last_at is not None:
                    last_at = _extend_at_slash_chain(text, last_at, auth_limit)
                    out.append("[REDACTED]" + last_at.group(0))
                    pos = last_at.end()
                    continue

        pos = delim_end
    return "".join(out)


def _redact_bare_userinfo(text: str) -> str:
    lower = text.lower()
    if "@" not in lower and "%40" not in lower and "%2540" not in lower:
        return text
    has_red = "[redacted]" in lower
    if has_red:
        text = _BARE_SPACED_USERINFO_RE.sub(r"[REDACTED]\1", text)
        lower = text.lower()
    has_colon = ":" in lower or "%3a" in lower or "%253a" in lower
    has_at_slash = (
        "@/" in lower
        or "@%2f" in lower
        or "@%252f" in lower
        or "%40/" in lower
        or "%40%2f" in lower
        or "%2540%252f" in lower
    )
    if not has_colon and not has_at_slash:
        return text

    def _replace_token(match: re.Match[str]) -> str:
        tok = match.group(0)
        first_at: re.Match[str] | None = None
        last_at: re.Match[str] | None = None
        for at_m in _ENC_AT_RE.finditer(tok):
            if first_at is None:
                first_at = at_m
            last_at = at_m
        if first_at is None or last_at is None:
            return tok
        prefix = tok[: last_at.start()]
        suffix = tok[last_at.end() :]
        upper_suffix = suffix.upper()
        valid_suffix = (
            suffix.startswith("/")
            or bool(suffix and (suffix[0].isalnum() or suffix[0] in ".["))
            or upper_suffix.startswith(("%2F", "%252F"))
        )
        if (
            first_at.start() != last_at.start()
            and _SCHEME_DELIM_RE.search(prefix) is None
            and _ENC_SLASH_RE.match(tok, first_at.end(), last_at.start()) is not None
            and valid_suffix
        ):
            return "[REDACTED]" + last_at.group(0) + suffix
        if not prefix:
            return tok
        colon_match = _ENC_COLON_RE.search(prefix)
        if colon_match is None:
            return tok
        user = prefix[: colon_match.start()]
        password = prefix[colon_match.end() :]
        if user.lower() in _SAFE_USERINFO_PREFIXES:
            return tok
        if _SCHEME_DELIM_RE.search(prefix) is not None:
            return tok
        if "/" in user:
            return tok
        if not valid_suffix:
            return tok
        slash_in_pw = _ENC_SLASH_RE.search(password)
        if slash_in_pw is not None:
            before_pw_slash = password[: slash_in_pw.start()]
            if (
                before_pw_slash
                and _DIGITS_ONLY_RE.fullmatch(before_pw_slash) is not None
                and 1 <= int(before_pw_slash) <= 65535
            ):
                return tok
        if not user and not password:
            return tok
        return "[REDACTED]" + last_at.group(0) + suffix

    return _BARE_TOKEN_RE.sub(_replace_token, text)


def _redact_digest_auth(text: str) -> str:
    if "digest" not in text.lower():
        return text
    out: list[str] = []
    pos = 0
    length = len(text)
    while pos < length:
        match = _DIGEST_START_RE.search(text, pos)
        if match is None:
            out.append(text[pos:])
            break
        out.append(text[pos : match.end()])
        cursor = match.end()
        marker_len = _consume_redacted_marker(text, cursor, length)
        if marker_len > 0:
            after_marker = cursor + marker_len
            scan = after_marker
            while scan < length and text[scan] in " \t":
                scan += 1
            tail = _DIGEST_BLOCK_RE.match(text, scan)
            if tail is not None:
                tail_text = tail.group(0)
                tail_lower = tail_text.lower()
                if any(k + "=" in tail_lower for k in _DIGEST_KNOWN_KEYS) and any(
                    m.group(1).lower() in _DIGEST_KNOWN_KEYS
                    for m in _DIGEST_KEY_EXTRACT_RE.finditer(tail_text)
                ):
                    after_marker = tail.end()
            out.append("[REDACTED]")
            pos = after_marker
            continue
        block = _DIGEST_BLOCK_RE.match(text, cursor)
        if block is None:
            pos = cursor
            continue
        block_text = block.group(0)
        block_lower = block_text.lower()
        if any(k + "=" in block_lower for k in _DIGEST_KNOWN_KEYS) and any(
            m.group(1).lower() in _DIGEST_KNOWN_KEYS
            for m in _DIGEST_KEY_EXTRACT_RE.finditer(block_text)
        ):
            out.append("[REDACTED]")
            pos = block.end()
        else:
            pos = block.end()
            out.append(block_text)
    return "".join(out)


def _replace_auth_header(match: re.Match[str]) -> str:
    header = match.group(1)
    sep = match.group(2)
    scheme = match.group(3)
    norm_sep = ": " if ":" in sep else ("=" if "=" in sep else " ")
    return f"{header}{norm_sep}{scheme} [REDACTED]"


def _replace_secret_query_with_amp(text: str, pattern: re.Pattern[str]) -> str:
    out: list[str] = []
    pos = 0
    length = len(text)
    while pos < length:
        match = pattern.search(text, pos)
        if match is None:
            out.append(text[pos:])
            break
        out.append(text[pos : match.start()])
        full = match.group(0)
        prefix = f"{match.group(1)}{match.group(2)}"
        val = full[len(prefix) :]
        amp_match = _ENC_AMP_RE.search(val) if "%" in val else None
        if amp_match is not None:
            val_end = match.start() + len(prefix) + amp_match.start()
            out.append(f"{prefix}[REDACTED]")
            pos = val_end
            continue
        if val.startswith(('"', "'")):
            out.append(f"{prefix}[REDACTED]")
            pos = match.end()
            continue
        next_kv = _NEXT_KV_RE.search(val)
        if next_kv is not None:
            out.append(f"{prefix}[REDACTED]{val[next_kv.start():]}")
        else:
            out.append(f"{prefix}[REDACTED]")
        pos = match.end()
    return "".join(out)


def _consume_redacted_marker(text: str, start: int, limit: int) -> int:
    idx = start
    while idx < limit and text[idx] == "[":
        idx += 1
    if idx == start or not text.startswith("REDACTED", idx):
        return 0
    end = idx + len("REDACTED")
    while end < limit and text[end] == "]":
        end += 1
    if end == idx + len("REDACTED"):
        return 0
    return end - start


def _redact_json_esc_kv(text: str) -> str:
    out: list[str] = []
    pos = 0
    length = len(text)
    while pos < length:
        match = _JSON_ESC_KV_KEY_RE.search(text, pos)
        if match is None:
            out.append(text[pos:])
            break
        esc = match.group("esc")
        esc_len = len(esc)
        if match.group("name").lower() not in _SECRET_KV_NAME_SET:
            resume = match.end() - esc_len - 1
            out.append(text[pos:resume])
            pos = resume
            continue
        val_start = match.end()
        out.append(text[pos:val_start])
        idx = val_start
        bs_run = 0
        close_idx = -1
        while idx < length:
            ch = text[idx]
            if ch in "\r\n":
                break
            if ch == "\\":
                bs_run += 1
                idx += 1
                continue
            if ch == '"' and bs_run == esc_len:
                close_idx = idx - esc_len
                break
            bs_run = 0
            idx += 1
        if close_idx == -1:
            if val_start < idx:
                out.append("[REDACTED]")
            pos = idx
            continue
        if close_idx > val_start:
            out.append("[REDACTED]")
        out.append(text[close_idx : close_idx + esc_len + 1])
        pos = close_idx + esc_len + 1
    return "".join(out)


_KV_UNQUOTED_STOP_CHARS = frozenset("\r\n&,;)\"'>}")


def _redact_secret_kv_colon(text: str) -> str:
    out: list[str] = []
    pos = 0
    length = len(text)
    while pos < length:
        match = _SECRET_KV_COLON_RE.search(text, pos)
        if match is None:
            out.append(text[pos:])
            break
        val_start = match.end()
        if val_start >= length or text[val_start] in "\r\n":
            out.append(text[pos:val_start])
            pos = val_start
            continue
        first = text[val_start]
        if first in ('"', "'"):
            quote = first
            out.append(text[pos : val_start + 1])
            idx = val_start + 1
            escaped = False
            close_idx = -1
            while idx < length:
                ch = text[idx]
                if ch in "\r\n":
                    break
                if escaped:
                    escaped = False
                    idx += 1
                    continue
                if ch == "\\":
                    escaped = True
                    idx += 1
                    continue
                if ch == quote:
                    close_idx = idx
                    break
                idx += 1
            if close_idx == -1:
                if val_start + 1 < idx:
                    out.append("[REDACTED]")
                pos = idx
                continue
            if close_idx > val_start + 1:
                out.append("[REDACTED]")
            out.append(quote)
            pos = close_idx + 1
            continue
        if first in _KV_UNQUOTED_STOP_CHARS:
            out.append(text[pos:val_start])
            pos = val_start
            continue
        out.append(text[pos:val_start])
        idx = val_start
        marker_len = _consume_redacted_marker(text, idx, length)
        if marker_len > 0:
            idx += marker_len
        while idx < length and text[idx] not in _KV_UNQUOTED_STOP_CHARS:
            if text[idx] in " \t" and _NEXT_KV_RE.match(text, idx) is not None:
                break
            idx += 1
        out.append("[REDACTED]")
        pos = idx
    return "".join(out)


def _replace_cli_flag(match: re.Match[str]) -> str:
    flag = match.group(1)
    sep = match.group(2)
    norm_sep = "=" if "=" in sep else " "
    return f"{flag}{norm_sep}[REDACTED]"


def _replace_cli_user_flag(match: re.Match[str]) -> str:
    flag = match.group(1)
    val = match.group(2)
    if val.startswith("="):
        return f"{flag}=[REDACTED]"
    return f"{flag} [REDACTED]"


_TOKEN_HINT_SUBSTRINGS = (
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "ghr_",
    "github_pat_",
    "glpat-",
    "xox",
    "xapp-",
    "sk-",
    "sk_",
    "rk_",
    "aiza",
    "ya29.",
    "akia",
    "asia",
    "abia",
    "acca",
    "hf_",
    "pypi-",
    "npm_",
    "sg.",
    "dop_v1_",
    "tskey-",
    "age-secret-key-",
    "eyj",
    "mii",
    "mc4c",
    "migh",
    "mhcc",
)
_SECRET_QUERY_HINTS = (
    "token",
    "secret",
    "pass",
    "pwd",
    "key",
    "sig",
    "cred",
    "auth",
    "awsaccess",
)
_CORE_HINT_SUBSTRINGS = (
    ":",
    "@",
    "=",
    "bearer",
    "basic",
    "token",
    "digest",
    "-----",
    "putty",
    "[redacted]",
    "--",
    "-u",
    "cookie",
    "api-key",
    "apikey",
    "api_key",
    "private-token",
    "//",
) + _TOKEN_HINT_SUBSTRINGS


def _redact_core(text: str) -> str:
    if not text:
        return text
    text = _redact_pem_and_ppk(text)
    lower = text.lower()
    if "http" in lower:
        for pattern, repl in _WEBHOOK_PATTERNS:
            text = pattern.sub(repl, text)
        lower = text.lower()
    has_at = "@" in lower or "%40" in lower or "%2540" in lower
    has_colon = ":" in lower or "%3a" in lower or "%253a" in lower
    if has_at and has_colon:
        text = _redact_uri_userinfo(text)
        text = _redact_bare_userinfo(text)
        lower = text.lower()
    elif has_at and (
        "[redacted]" in lower
        or "@/" in lower
        or "@%2f" in lower
        or "@%252f" in lower
        or "%40/" in lower
        or "%40%2f" in lower
        or "%2540%252f" in lower
    ):
        text = _redact_bare_userinfo(text)
        lower = text.lower()
    if "digest" in lower:
        text = _redact_digest_auth(text)
        lower = text.lower()
    if "authorization" in lower:
        text = _AUTH_HEADER_RE.sub(_replace_auth_header, text)
        lower = text.lower()
    if "bearer" in lower:
        text = _BARE_BEARER_RE.sub(r"\1 [REDACTED]", text)
    if "basic" in lower:
        text = _BARE_BASIC_RE.sub(r"\1 [REDACTED]", text)
    if "token" in lower:
        text = _BARE_TOKEN_SCHEME_RE.sub(r"\1 [REDACTED]", text)
    if (
        "-" in lower
        or "cookie" in lower
        or "authorization" in lower
        or "apikey" in lower
        or "api_key" in lower
    ):
        text = _APIKEY_HEADER_COLON_RE.sub(r"\1\2[REDACTED]", text)
        text = _APIKEY_HEADER_NOCOLON_RE.sub(r"\1\2[REDACTED]", text)
    if "--" in text:
        text = _CLI_FLAG_RE.sub(_replace_cli_flag, text)
    if "-u" in text or "--user" in text:
        text = _CLI_USER_FLAG_RE.sub(_replace_cli_user_flag, text)
    has_secret_hint = any(hint in lower for hint in _SECRET_QUERY_HINTS)
    if ("=" in lower or "%3d" in lower or "%253d" in lower) and has_secret_hint:
        text = _replace_secret_query_with_amp(text, _SECRET_QUERY_RE)
        text = _replace_secret_query_with_amp(text, _SECRET_QUERY_KEY_RE)
        lower = text.lower()
    if '\\"' in text and ":" in lower and has_secret_hint:
        text = _redact_json_esc_kv(text)
        lower = text.lower()
    if ":" in lower and has_secret_hint:
        text = _redact_secret_kv_colon(text)
        lower = text.lower()
    if any(hint in lower for hint in _TOKEN_HINT_SUBSTRINGS):
        text = _TOKEN_PREFIX_RE.sub("[REDACTED]", text)
        lower = text.lower()
    if "//" in text and "[redacted]" in lower:
        text = _STANDALONE_SLASH_TAIL_RE.sub(r"\1[REDACTED]", text)
    return text


def _redact_url_params(text: str) -> str:
    if "=" not in text and ":" not in text:
        return text
    lower = text.lower()
    if not any(
        k in lower
        for k in (
            "url",
            "redirect",
            "return",
            "callback",
            "href",
            "target",
            "dest",
            "goto",
            "continue",
            "next",
        )
    ):
        return text
    if "[redacted]" in lower:
        text = _URL_PARAM_SMUGGLED_RE.sub(r"\1\2[REDACTED]", text)

    out: list[str] = []
    pos = 0
    length = len(text)
    while pos < length:
        match = _URL_PARAM_RE.search(text, pos)
        if match is None:
            out.append(text[pos:])
            break
        out.append(text[pos : match.start()])
        name = match.group(1)
        sep = match.group(2)
        raw_val = match.group(0)[len(name) + len(sep) :]
        end_pos = match.end()
        if "%" in raw_val:
            amp_match = _ENC_AMP_RE.search(raw_val)
            if amp_match is not None:
                raw_val = raw_val[: amp_match.start()]
                end_pos = match.start() + len(name) + len(sep) + amp_match.start()
        if raw_val == "[REDACTED]":
            out.append(match.group(0)[: len(name) + len(sep) + len(raw_val)])
            pos = end_pos
            continue
        decoded = raw_val
        if "%" in decoded and _PCT_HEX_RE.search(decoded) is not None:
            for _ in range(2):
                next_decoded = urllib.parse.unquote(decoded)
                if next_decoded == decoded:
                    break
                decoded = next_decoded
        decoded_lower = decoded.lower()
        if any(hint in decoded_lower for hint in _CORE_HINT_SUBSTRINGS) and (
            _redact_core(decoded) != decoded
        ):
            out.append(f"{name}{sep}[REDACTED]")
        else:
            out.append(f"{name}{sep}{raw_val}")
        pos = end_pos
    return "".join(out)


def sanitize_text(value: object, max_len: int | None = MAX_SANITIZED_LEN) -> str:
    """Redact credentials and strip ANSI/control characters in O(N) time."""
    text = value if isinstance(value, str) else str(value)
    if len(text) > MAX_SANITIZE_INPUT_BYTES:
        text = text[:MAX_SANITIZE_INPUT_BYTES]
    text = _strip_ansi_and_controls(text)
    text = _redact_url_params(text)
    text = _redact_core(text)
    if max_len is not None and len(text) > max_len:
        if max_len <= 3:
            return text[:max_len]
        return text[: max_len - 3] + "..."
    return text


def _reject_control_and_surrogates(value: object, label: str) -> str:
    if not isinstance(value, str) or not value:
        raise ValueError(f"invalid {label}")
    if _CONTROL_OR_SURROGATE_RE.search(value) is not None:
        raise ValueError(f"invalid {label}")
    return value


def store_path(value: object) -> str:
    """Validate a strict Nix store path without traversal or control chars."""
    if not isinstance(value, str) or len(value) > MAX_STORE_PATH_LEN:
        raise ValueError("invalid store path")
    if _CONTROL_OR_SURROGATE_RE.search(value) is not None:
        raise ValueError("invalid store path")
    if _STORE_PATH_RE.fullmatch(value) is None:
        raise ValueError("invalid store path")
    name = value.split("-", 1)[1]
    if len(name) > MAX_STORE_NAME_LEN or ".." in name:
        raise ValueError("invalid store path")
    return value


def _validate_dir_path(raw: str, label: str) -> Path:
    value = _reject_control_and_surrogates(raw, label)
    if len(value) > MAX_PATH_LEN or value.startswith("-"):
        raise ValueError(f"invalid {label}")
    path = Path(value)
    if ".." in path.parts:
        raise ValueError(f"invalid {label}")
    try:
        st = os.lstat(path)
    except OSError:
        raise ValueError(f"invalid {label}") from None
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise ValueError(f"invalid {label}")
    try:
        return path.resolve(strict=True)
    except (OSError, RuntimeError):
        raise ValueError(f"invalid {label}") from None


def _resolve_system_path(runner_temp: Path, target_host: str) -> str:
    link = runner_temp / "hub-system"
    try:
        os.lstat(link)
    except OSError:
        raise ValueError("built system path is missing") from None
    try:
        resolved = str(link.resolve(strict=False))
    except (OSError, RuntimeError):
        raise ValueError("built system path could not be resolved") from None
    system = store_path(resolved)
    if f"-nixos-system-{target_host}-" not in Path(system).name:
        raise ValueError("built system does not match deployment host")
    return system


def open_regular_nofollow_read(path: Path) -> int:
    """Open a regular file without following symlinks or blocking, rejecting hardlinks."""
    raw = _reject_control_and_surrogates(str(path), "file path")
    if len(raw) > MAX_PATH_LEN or ".." in Path(raw).parts:
        raise ValueError("invalid file path")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(raw, flags)
    except OSError:
        raise ValueError("refusing to open unsafe file path") from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
            raise ValueError("target path must be a single-link regular file")
    except Exception:
        os.close(fd)
        raise
    return fd


def _check_json_depth(text: str, max_depth: int) -> None:
    depth = 0
    in_string = False
    escape = False
    for ch in text:
        if in_string:
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == '"':
                in_string = False
            continue
        if ch == '"':
            in_string = True
        elif ch in "{[":
            depth += 1
            if depth > max_depth:
                raise ValueError("baseline JSON nesting too deep")
        elif ch in "}]":
            depth -= 1
            if depth < 0:
                raise ValueError("baseline JSON structure is invalid")


def _reject_json_constant(token: str) -> object:
    raise ValueError(f"invalid JSON constant: {sanitize_text(token, max_len=32)}")


def _decompress_gzip_bounded(compressed: bytes, max_bytes: int) -> bytes:
    decompressor = zlib.decompressobj(16 + zlib.MAX_WBITS)
    chunks: list[bytes] = []
    total = 0
    chunk_size = 65536
    try:
        for offset in range(0, len(compressed), chunk_size):
            pending = compressed[offset : offset + chunk_size]
            while pending:
                part = decompressor.decompress(pending, max_bytes - total + 1)
                total += len(part)
                if total > max_bytes:
                    raise ValueError("baseline JSON exceeds size limit")
                if part:
                    chunks.append(part)
                pending = decompressor.unconsumed_tail
        tail = decompressor.flush(max_bytes - total + 1)
    except zlib.error:
        raise ValueError("invalid baseline gzip data") from None
    total += len(tail)
    if total > max_bytes:
        raise ValueError("baseline JSON exceeds size limit")
    if tail:
        chunks.append(tail)
    if not decompressor.eof:
        raise ValueError("baseline gzip stream is truncated")
    if decompressor.unused_data:
        raise ValueError("unexpected trailing data after baseline gzip stream")
    return b"".join(chunks)


def _validate_parsed_json_strings(root: object) -> None:
    stack: list[object] = [root]
    seen = 0
    max_nodes = MAX_STORE_PATHS * 2 + 1024
    while stack:
        current = stack.pop()
        seen += 1
        if seen > max_nodes:
            raise ValueError("baseline JSON exceeds node limit")
        if isinstance(current, str):
            if _CONTROL_OR_SURROGATE_RE.search(current) is not None:
                raise ValueError("baseline JSON contains disallowed characters")
        elif isinstance(current, dict):
            for key, value in current.items():
                stack.append(key)
                stack.append(value)
        elif isinstance(current, list):
            stack.extend(current)


def _parse_baseline(raw_b64: str) -> tuple[str, set[str]]:
    if not isinstance(raw_b64, str) or not raw_b64:
        raise ValueError("baseline payload is required")
    if len(raw_b64) > MAX_BASELINE_B64_BYTES:
        raise ValueError("baseline payload exceeds size limit")
    if _BASE64_ASCII_RE.fullmatch(raw_b64) is None:
        raise ValueError("invalid baseline base64 encoding")
    try:
        compressed = base64.b64decode(raw_b64, validate=True)
    except (binascii.Error, ValueError):
        raise ValueError("invalid baseline base64 encoding") from None
    raw_json = _decompress_gzip_bounded(compressed, MAX_BASELINE_JSON_BYTES)
    try:
        text = raw_json.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        raise ValueError("baseline JSON must be valid UTF-8") from None
    if _CONTROL_OR_SURROGATE_RE.search(text) is not None:
        raise ValueError("baseline JSON contains disallowed control characters")
    _check_json_depth(text, MAX_JSON_DEPTH)
    try:
        baseline = json.loads(text, parse_constant=_reject_json_constant)
    except (json.JSONDecodeError, RecursionError, ValueError):
        raise ValueError("invalid baseline JSON") from None
    _validate_parsed_json_strings(baseline)
    if type(baseline) is not dict:
        raise ValueError("baseline JSON must be an object")
    if "system" not in baseline or "paths" not in baseline:
        raise ValueError("baseline JSON missing required fields")
    baseline_system = store_path(baseline["system"])
    raw_paths = baseline["paths"]
    if not isinstance(raw_paths, list) or len(raw_paths) > MAX_STORE_PATHS:
        raise ValueError("baseline paths must be a bounded list")
    present = {store_path(value) for value in raw_paths}
    if baseline_system not in present:
        raise ValueError("baseline does not include running system")
    return baseline_system, present


def _validate_cache_url(url: str, expected_path: str | None = None) -> str:
    if not isinstance(url, str) or not url or len(url) > MAX_URL_LEN:
        raise ValueError("invalid cache URL")
    if _CONTROL_OR_SURROGATE_RE.search(url) is not None or "\\" in url:
        raise ValueError("invalid cache URL")
    try:
        parts = urllib.parse.urlsplit(url)
    except ValueError:
        raise ValueError("invalid cache URL") from None
    if parts.scheme != "https":
        raise ValueError("cache URL must use HTTPS")
    if parts.username is not None or parts.password is not None or "@" in parts.netloc:
        raise ValueError("cache URL must not include userinfo")
    if parts.hostname != CACHE_HOST:
        raise ValueError("cache URL host is not allowed")
    try:
        port = parts.port
    except ValueError:
        raise ValueError("invalid cache URL port") from None
    if port not in (None, 443):
        raise ValueError("cache URL port is not allowed")
    if parts.netloc not in (CACHE_HOST, f"{CACHE_HOST}:443"):
        raise ValueError("cache URL authority is not allowed")
    if parts.query or parts.fragment:
        raise ValueError("cache URL must not contain query or fragment")
    if _CACHE_PATH_RE.fullmatch(parts.path) is None:
        raise ValueError("cache URL path is not allowed")
    if expected_path is not None and parts.path != expected_path:
        raise ValueError("cache redirect path is not allowed")
    return url


class _CacheRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Allow only bounded same-host HTTPS redirects for the exact narinfo path."""

    max_redirections = CACHE_MAX_REDIRECTS
    max_repeats = 1

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if code not in (301, 302, 303, 307, 308):
            raise urllib.error.HTTPError(
                req.full_url, code, "disallowed cache redirect", headers, fp
            )
        if (
            not isinstance(newurl, str)
            or not newurl
            or len(newurl) > MAX_URL_LEN
            or _CONTROL_OR_SURROGATE_RE.search(newurl) is not None
            or "\\" in newurl
        ):
            raise urllib.error.HTTPError(
                req.full_url, code, "disallowed cache redirect", headers, fp
            )
        resolved = urllib.parse.urljoin(req.full_url, newurl)
        expected_path = urllib.parse.urlsplit(req.full_url).path
        try:
            _validate_cache_url(resolved, expected_path=expected_path)
        except ValueError:
            raise urllib.error.HTTPError(
                req.full_url, code, "disallowed cache redirect", headers, fp
            ) from None
        return urllib.request.Request(resolved, method="HEAD")


def _build_cache_opener() -> urllib.request.OpenerDirector:
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    opener = urllib.request.OpenerDirector()
    opener.add_handler(urllib.request.UnknownHandler())
    opener.add_handler(urllib.request.HTTPSHandler(context=ctx))
    opener.add_handler(urllib.request.HTTPDefaultErrorHandler())
    opener.add_handler(_CacheRedirectHandler())
    opener.add_handler(urllib.request.HTTPErrorProcessor())
    return opener


def _read_bounded(stream, limit: int) -> bytes:
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = stream.read(min(65536, limit - total + 1))
        if not chunk:
            break
        total += len(chunk)
        if total > limit:
            raise ValueError("response body exceeds size limit")
        chunks.append(chunk)
    return b"".join(chunks)


def _backoff_seconds(attempt: int) -> float:
    return min(CACHE_BACKOFF_BASE_SECONDS * (2**attempt), CACHE_BACKOFF_MAX_SECONDS)


def _is_non_retryable_ssl(error: BaseException) -> bool:
    if isinstance(error, ssl.SSLCertVerificationError):
        return True
    return isinstance(error, urllib.error.URLError) and isinstance(
        error.reason, ssl.SSLCertVerificationError
    )


def public_cache(
    path: str,
    *,
    opener: urllib.request.OpenerDirector | None = None,
) -> bool:
    """Check whether a validated Nix store path exists in cache.nixos.org."""
    validated = store_path(path)
    digest = Path(validated).name.split("-", 1)[0]
    if _STORE_HASH_RE.fullmatch(digest) is None:
        raise ValueError("invalid store path digest")
    expected_path = f"/{digest}.narinfo"
    url = _validate_cache_url(f"https://{CACHE_HOST}{expected_path}", expected_path)
    active_opener = opener if opener is not None else _build_cache_opener()
    for attempt in range(CACHE_MAX_ATTEMPTS):
        request = urllib.request.Request(url, method="HEAD")
        try:
            with active_opener.open(request, timeout=CACHE_TIMEOUT_SECONDS) as response:
                final_url = response.geturl()
                _validate_cache_url(final_url, expected_path=expected_path)
                _read_bounded(response, MAX_NARINFO_BODY_BYTES)
                status = getattr(response, "status", None)
                if status == 200:
                    return True
                raise RuntimeError("unexpected cache status")
        except urllib.error.HTTPError as error:
            code = error.code
            reason = sanitize_text(str(error), max_len=256)
            error.close()
            if code == 404:
                return False
            if code == 429 or 500 <= code <= 599:
                if attempt == CACHE_MAX_ATTEMPTS - 1:
                    raise RuntimeError(f"cache check failed: {reason}") from None
            else:
                raise RuntimeError(f"cache check rejected: {reason}") from None
        except (
            http.client.HTTPException,
            urllib.error.URLError,
            OSError,
            TimeoutError,
        ) as error:
            if _is_non_retryable_ssl(error):
                raise RuntimeError(
                    f"cache TLS verification failed: {sanitize_text(str(error))}"
                ) from None
            if attempt == CACHE_MAX_ATTEMPTS - 1:
                raise RuntimeError(
                    f"cache check failed: {sanitize_text(str(error))}"
                ) from None
        except ValueError as error:
            raise RuntimeError(
                f"cache response invalid: {sanitize_text(str(error))}"
            ) from None
        time.sleep(_backoff_seconds(attempt))
    raise RuntimeError("cache inspection did not finish")


def _signal_child_group(child: subprocess.Popen, sig: int) -> None:
    if hasattr(os, "killpg") and hasattr(os, "getpgid"):
        try:
            pgid = os.getpgid(child.pid)
        except OSError:
            return
        if pgid == child.pid:
            try:
                os.killpg(pgid, sig)
            except ProcessLookupError:
                return
            except OSError:
                pass
            else:
                return
    try:
        if sig == signal.SIGTERM:
            child.terminate()
        else:
            child.kill()
    except OSError:
        return


def _terminate_child(child: subprocess.Popen) -> None:
    if child.poll() is not None:
        return
    _signal_child_group(child, signal.SIGTERM)
    try:
        child.wait(timeout=PROCESS_TERMINATE_TIMEOUT_SECONDS)
        return
    except subprocess.TimeoutExpired:
        pass
    except OSError:
        return
    _signal_child_group(child, signal.SIGKILL)
    try:
        child.wait(timeout=PROCESS_TERMINATE_TIMEOUT_SECONDS)
    except (subprocess.TimeoutExpired, OSError):
        return


def _child_env() -> dict[str, str]:
    env = dict(os.environ)
    env["GIT_TERMINAL_PROMPT"] = "0"
    return env


def _drain_stream_and_stderr(
    child: subprocess.Popen,
    *,
    timeout: float,
    on_stdout: Callable[[bytes], None],
    max_stderr: int = MAX_STDERR_BYTES,
) -> bytes:
    stdout = child.stdout
    stderr = child.stderr
    if stdout is None or stderr is None:
        raise RuntimeError("subprocess pipes were not initialized")
    os.set_blocking(stdout.fileno(), False)
    os.set_blocking(stderr.fileno(), False)
    deadline = time.monotonic() + timeout
    stderr_buf = bytearray()
    selector = selectors.DefaultSelector()
    try:
        selector.register(stdout, selectors.EVENT_READ, "stdout")
        selector.register(stderr, selectors.EVENT_READ, "stderr")
        while selector.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise RuntimeError("command timed out")
            events = selector.select(timeout=remaining)
            if not events:
                continue
            for key, _ in events:
                stream = key.fileobj
                tag = key.data
                try:
                    chunk = os.read(stream.fileno(), 65536)
                except BlockingIOError:
                    continue
                if not chunk:
                    selector.unregister(stream)
                    continue
                if tag == "stdout":
                    on_stdout(chunk)
                elif len(stderr_buf) < max_stderr:
                    keep = max_stderr - len(stderr_buf)
                    stderr_buf.extend(chunk[:keep])
        remaining = max(0.0, deadline - time.monotonic())
        child.wait(timeout=remaining)
    except subprocess.TimeoutExpired:
        _terminate_child(child)
        raise RuntimeError("command timed out") from None
    except Exception:
        _terminate_child(child)
        raise
    finally:
        selector.close()
        stdout.close()
        stderr.close()
        _terminate_child(child)
    return bytes(stderr_buf)


def _run_bounded_command(
    cmd: list[str],
    *,
    timeout: float,
    max_stdout: int,
    max_stderr: int = MAX_STDERR_BYTES,
    label: str = "command",
) -> str:
    try:
        child = subprocess.Popen(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            shell=False,
            env=_child_env(),
            start_new_session=True,
        )
    except (OSError, subprocess.SubprocessError) as error:
        raise RuntimeError(
            f"{label} failed to start: {sanitize_text(str(error))}"
        ) from None
    chunks: list[bytes] = []
    stdout_bytes = 0

    def _collect(chunk: bytes) -> None:
        nonlocal stdout_bytes
        stdout_bytes += len(chunk)
        if stdout_bytes > max_stdout:
            raise ValueError(f"{label} output exceeds size limit")
        chunks.append(chunk)

    try:
        stderr_raw = _drain_stream_and_stderr(
            child, timeout=timeout, on_stdout=_collect, max_stderr=max_stderr
        )
    except (OSError, subprocess.SubprocessError, ValueError) as error:
        raise RuntimeError(f"{label} failed: {sanitize_text(str(error))}") from None
    except RuntimeError as error:
        raise RuntimeError(f"{label} failed: {sanitize_text(str(error))}") from None
    if child.returncode != 0:
        detail = sanitize_text(stderr_raw.decode("utf-8", errors="replace"))
        if detail:
            raise RuntimeError(f"{label} exited with {child.returncode}: {detail}")
        raise RuntimeError(f"{label} exited with {child.returncode}")
    return b"".join(chunks).decode("utf-8", errors="replace")


def _open_output_dir(output: Path) -> tuple[int, os.stat_result]:
    output.mkdir(mode=0o700, exist_ok=False)
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    dir_fd = os.open(str(output), flags)
    dir_stat = os.fstat(dir_fd)
    if not stat.S_ISDIR(dir_stat.st_mode):
        os.close(dir_fd)
        raise ValueError("output path is not a directory")
    return dir_fd, dir_stat


def _verify_dir_matches(output: Path, expected: os.stat_result) -> None:
    st = os.lstat(output)
    if (
        stat.S_ISLNK(st.st_mode)
        or not stat.S_ISDIR(st.st_mode)
        or st.st_dev != expected.st_dev
        or st.st_ino != expected.st_ino
    ):
        raise ValueError("output directory changed during export")


def _atomic_write_with_callback(
    output: Path,
    dir_fd: int,
    dir_stat: os.stat_result,
    dest_name: str,
    writer_fn: Callable[[object], None],
) -> None:
    _verify_dir_matches(output, dir_stat)
    fd, tmp_path = tempfile.mkstemp(
        dir=str(output), prefix=f".{dest_name}.", suffix=".tmp"
    )
    tmp_name = os.path.basename(tmp_path)
    replaced = False
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
            raise ValueError("temporary output file is unsafe")
        dir_st = os.stat(tmp_name, dir_fd=dir_fd, follow_symlinks=False)
        if dir_st.st_dev != st.st_dev or dir_st.st_ino != st.st_ino:
            raise ValueError("temporary output file mismatch")
        with os.fdopen(fd, "wb") as handle:
            fd = -1
            os.fchmod(handle.fileno(), 0o600)
            writer_fn(handle)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, dest_name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        replaced = True
        os.fsync(dir_fd)
    finally:
        if fd != -1:
            os.close(fd)
        if not replaced:
            try:
                os.unlink(tmp_name, dir_fd=dir_fd)
            except OSError:
                pass


def _export_custom_nar(
    output: Path,
    dir_fd: int,
    dir_stat: os.stat_result,
    custom: list[str],
) -> tuple[str, int, int]:
    for path in custom:
        store_path(path)
    result = {"checksum": "", "nar_bytes": 0, "compressed_bytes": 0}

    def _write_archive(raw_handle) -> None:
        hasher = _HashingWriter(raw_handle)
        exported = 0
        try:
            child = subprocess.Popen(
                ["nix-store", "--export", *custom],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                shell=False,
                env=_child_env(),
                start_new_session=True,
            )
        except (OSError, subprocess.SubprocessError) as error:
            raise RuntimeError(
                f"NAR export failed to start: {sanitize_text(str(error))}"
            ) from None
        with gzip.GzipFile(
            filename="", mode="wb", compresslevel=6, fileobj=hasher
        ) as gz:

            def _on_chunk(chunk: bytes) -> None:
                nonlocal exported
                exported += len(chunk)
                if exported > MAX_NAR_BYTES:
                    raise ValueError("NAR export exceeded size limit")
                gz.write(chunk)

            try:
                stderr_raw = _drain_stream_and_stderr(
                    child,
                    timeout=NIX_EXPORT_TIMEOUT_SECONDS,
                    on_stdout=_on_chunk,
                    max_stderr=MAX_STDERR_BYTES,
                )
            except (OSError, subprocess.SubprocessError, ValueError) as error:
                raise RuntimeError(
                    f"NAR export failed: {sanitize_text(str(error))}"
                ) from None
            except RuntimeError as error:
                raise RuntimeError(
                    f"NAR export failed: {sanitize_text(str(error))}"
                ) from None
        if child.returncode != 0:
            detail = sanitize_text(stderr_raw.decode("utf-8", errors="replace"))
            if detail:
                raise RuntimeError(f"NAR export failed: {detail}")
            raise RuntimeError("NAR export failed")
        hasher.flush()
        raw_handle.flush()
        if os.fstat(raw_handle.fileno()).st_size != hasher.total_bytes:
            raise RuntimeError("NAR archive size mismatch")
        result["checksum"] = hasher.hexdigest()
        result["nar_bytes"] = exported
        result["compressed_bytes"] = hasher.total_bytes

    _atomic_write_with_callback(
        output, dir_fd, dir_stat, "custom.nar.gz", _write_archive
    )
    return result["checksum"], result["nar_bytes"], result["compressed_bytes"]


def main() -> None:
    target_host = os.environ.get("TARGET_HOST", TARGET_HOST_ALLOWED)
    if target_host != TARGET_HOST_ALLOWED:
        raise ValueError("unsupported deployment host")
    head = os.environ["PUBLISHED_MASTER"]
    if _COMMIT_SHA_RE.fullmatch(head) is None:
        raise ValueError("published source revision required")
    source = _validate_dir_path(os.environ["BUILD_SOURCE"], "build source path")
    actual = _run_bounded_command(
        ["git", "-C", str(source), "rev-parse", "HEAD"],
        timeout=GIT_TIMEOUT_SECONDS,
        max_stdout=MAX_GIT_OUTPUT_BYTES,
        label="git rev-parse",
    ).strip()
    if actual != head:
        raise ValueError("build source is not requested published revision")
    baseline_system, present = _parse_baseline(os.environ["BASELINE_GZIP64"])
    runner_temp = _validate_dir_path(os.environ["RUNNER_TEMP"], "RUNNER_TEMP")
    system = _resolve_system_path(runner_temp, target_host)
    closure_output = _run_bounded_command(
        ["nix-store", "--query", "--requisites", system],
        timeout=NIX_QUERY_TIMEOUT_SECONDS,
        max_stdout=MAX_SUBPROCESS_OUTPUT_BYTES,
        label="nix-store query",
    )
    closure_lines = closure_output.splitlines()
    if len(closure_lines) > MAX_STORE_PATHS:
        raise ValueError("closure exceeds maximum store path count")
    closure = {store_path(value) for value in closure_lines}
    if not closure:
        raise ValueError("closure output is empty")
    missing = sorted(closure - present)
    if missing:
        workers = min(CACHE_MAX_WORKERS, len(missing))
        with ThreadPoolExecutor(max_workers=workers) as pool:
            available = list(pool.map(public_cache, missing))
    else:
        available = []
    substitutes = [path for path, cached in zip(missing, available) if cached]
    custom = [path for path, cached in zip(missing, available) if not cached]
    output = runner_temp / "hub-closure"
    dir_fd, dir_stat = _open_output_dir(output)
    try:
        checksum, exported, compressed_bytes = _export_custom_nar(
            output, dir_fd, dir_stat, custom
        )
        manifest = {
            "schema": 1,
            "target_host": target_host,
            "source_head": head,
            "system": system,
            "baseline_system": baseline_system,
            "closure": sorted(closure),
            "substitutes": substitutes,
            "custom": custom,
            "archive_sha256": checksum,
            "nar_bytes": exported,
            "compressed_bytes": compressed_bytes,
            "authority": "build provenance only; deployment still requires reviewed published head",
        }
        manifest_bytes = json.dumps(
            manifest, sort_keys=True, allow_nan=False
        ).encode("utf-8")
        _atomic_write_with_callback(
            output,
            dir_fd,
            dir_stat,
            "manifest.json",
            lambda handle: handle.write(manifest_bytes),
        )
    finally:
        os.close(dir_fd)
    print(
        json.dumps(
            {
                "source_head": head,
                "closure_paths": len(closure),
                "substitutes": len(substitutes),
                "custom_paths": len(custom),
                "compressed_bytes": compressed_bytes,
                "system": system,
            },
            allow_nan=False,
        )
    )


if __name__ == "__main__":
    try:
        main()
    except (
        OSError,
        ValueError,
        RuntimeError,
        KeyError,
        LookupError,
        TypeError,
        subprocess.SubprocessError,
        urllib.error.URLError,
        http.client.HTTPException,
    ) as error:
        sys.stderr.write(f"export-closure error: {sanitize_text(str(error))}\n")
        sys.exit(1)
