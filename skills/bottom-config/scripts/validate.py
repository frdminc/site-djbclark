#!/usr/bin/env -S uv run --quiet --script
# /// script
# requires-python = ">=3.11"
# dependencies = ["jsonschema>=4"]
# ///
"""Check a bottom (btm) config file against bottom's JSON schema, strictly.

bottom ignores unknown keys in release builds, so a typo like
`split_comand = true` is silently dropped. The published schema does not
forbid unknown keys either, so this script adds additionalProperties=false to
every object that lists properties and suggests the nearest real key.

    validate.py [CONFIG] [--schema SCHEMA.json]

Exit 0: valid. Exit 1: problems printed. Exit 2: cannot read an input.
"""

from __future__ import annotations

import argparse
import datetime
import difflib
import json
import math
import os
import pwd
import re
import stat
import sys
import unicodedata
from collections.abc import Iterator, Sequence
from pathlib import Path
from re import Match, Pattern
from typing import Any

from jsonschema.exceptions import SchemaError
from jsonschema.validators import validator_for

try:
    import tomllib
except ImportError:  # pragma: no cover - Python < 3.11 fallback
    try:
        import tomli as tomllib
    except ImportError:
        tomllib = None

REDACTED = "[REDACTED]"

MAX_JSON_BYTES = 4 * 1024 * 1024
MAX_TOML_BYTES = 1 * 1024 * 1024
MAX_JSON_DEPTH = 32
MAX_JSON_NODES = 20000
MAX_TOML_DEPTH = 32
MAX_TOML_NODES = 10000
MAX_INT_DIGITS = 64
MAX_FLOAT_TOKEN_LEN = 128
MAX_PATH_BYTES = 4096
MAX_ERROR_DEPTH = 32
MAX_ERROR_COUNT = 256
MAX_UNKNOWN_KEYS = 64
MAX_SUGGEST_KEY_LEN = 128
MAX_SUGGEST_KNOWN = 256
MAX_DIAG_CHARS = 2048
_COPY_CHUNK = 65536

_OPEN_NOFOLLOW_RO = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
_FORBIDDEN_UNICODE_CATEGORIES: frozenset[str] = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})
_NON_ASCII_STRIP_CATEGORIES: frozenset[str] = frozenset({"Cf", "Cs", "Zl", "Zp"})
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_LONE_SURROGATE_RE = re.compile(r"[\ud800-\udfff]")
_HEX4_RE = re.compile(r"\A[0-9A-Fa-f]{4}\Z")
_HEX8_RE = re.compile(r"\A[0-9A-Fa-f]{8}\Z")

# --- Diagnostic sanitizer (O(N), idempotent, monotonic cached stops) ---

_ANSI_CTRL_RE = re.compile(
    r"\x1b(?:\][^\x07\x1b\n]*(?:\x07|\x1b\\)?|[PX^_][^\x07\x1b\n]*(?:\x07|\x1b\\)?|\[[0-?]*[ -/]*[@-~]|[@-Z\\-_])"
    r"|[\x9d\x90\x98\x9e\x9f][^\x07\x9c\x1b\n]*(?:\x07|\x9c)?"
    r"|\x9b[0-?]*[ -/]*[@-~]"
    r"|[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]"
)
_REPR_ANSI_RE = re.compile(
    r"\\x1b(?:\][^\n'\"]{0,256}?(?:\\x07|\\x1b\\\\)|\[[0-?]*[ -/]*[@-~])"
    r"|\\x9b[0-?]*[ -/]*[@-~]"
)
_LINE_SEP_RE = re.compile(r"\r\n|\r|\u2028|\u2029")

_SENSITIVE_HEADERS: tuple[str, ...] = (
    "proxy-authorization",
    "x-amz-security-token",
    "x-goog-signature",
    "x-goog-api-key",
    "x-amz-credential",
    "x-amz-signature",
    "x-session-token",
    "x-github-token",
    "x-gitlab-token",
    "x-access-token",
    "authorization",
    "private-token",
    "x-auth-token",
    "x-csrf-token",
    "x-xsrf-token",
    "x-goog-sig",
    "set-cookie",
    "x-api-key",
    "api-key",
    "api key",
    "apikey",
    "cookie",
)
_HDR_FAST_RE = re.compile(
    r"(?<![a-z0-9])"
    r"(?P<name>"
    + "|".join(re.escape(h).replace(r"\ ", r"[ \t]+") for h in _SENSITIVE_HEADERS)
    + r")"
    r'(?P<q2>\\"|["\'])?'
    r"[ \t]*:[ \t]*"
)
_HDR_START_RE = re.compile(_HDR_FAST_RE.pattern, re.IGNORECASE)
_ANY_HEADER_LINE_RE = re.compile(r"\A[A-Za-z][A-Za-z0-9_-]*:[ \t]+")

_AUTH_SCHEME_RE = re.compile(
    r"(?<![A-Za-z0-9_-])"
    r"(?P<scheme>AWS4-HMAC-SHA256|Bearer|Basic|Digest|Hawk|Token)"
    r"(?P<ws>[ \t]*(?:\n[ \t]+)|[ \t]+)",
    re.IGNORECASE,
)
_BENIGN_SCHEME_WORDS: dict[str, frozenset[str]] = {
    "basic": frozenset(
        {
            "auth",
            "authentication",
            "authorization",
            "check",
            "config",
            "configuration",
            "error",
            "failed",
            "info",
            "information",
            "mode",
            "required",
            "setup",
            "test",
            "usage",
        }
    ),
    "digest": frozenset(
        {
            "algorithm",
            "auth",
            "authentication",
            "check",
            "error",
            "failed",
            "info",
            "invalid",
            "mismatch",
            "verification",
        }
    ),
}
_TOKEN_VALUE_HINT_RE = re.compile(r"[0-9_+/=.:-]")
_CRED_TOKEN_STOP_RE = re.compile(r"""[ \t\n"'<>`,;)\]]""")
_KV_VALUE_STOP_RE = re.compile(
    r"%(?:25)?26|%(?:25)?3b|[&;\s\"'<>`,]",
    re.IGNORECASE,
)

_URI_TOKEN_RE = re.compile(r"""[^\s"'<>`,;)]+""")
_URI_SEG_SPLIT_RE = re.compile(
    r"%(?:25)?3f|%(?:25)?26|%(?:25)?23|%(?:25)?3b|[?&#;]",
    re.IGNORECASE,
)
_AT_MARKER_RE = re.compile(r"@|%(?:25)?40", re.IGNORECASE)
_COLON_MARKER_RE = re.compile(r":|%(?:25)?3a", re.IGNORECASE)
_EQ_MARKER_RE = re.compile(r"=|%(?:25)?3d", re.IGNORECASE)
_DBL_SLASH_RE = re.compile(
    r"\\\\/\\\\/|\\/\\/|//|%(?:25)?2f%(?:25)?2f",
    re.IGNORECASE,
)
_ENC_SLASH_RE = re.compile(r"%(?:25)?2f", re.IGNORECASE)
_SLASH_PREFIX_RE = re.compile(r"(?:\\{0,2}/|%(?:25)?2f)+", re.IGNORECASE)
_ENC_RED_PREFIX_RE = re.compile(r"\[*\[REDACTED\]\]*", re.IGNORECASE)
_ENC_RED_EXACT_RE = re.compile(r"\A\[REDACTED\]\Z")

_ALL_KV_KEYS: frozenset[str] = frozenset(
    {
        "access_token",
        "access-token",
        "accesstoken",
        "refresh_token",
        "refresh-token",
        "refreshtoken",
        "id_token",
        "id-token",
        "idtoken",
        "auth_token",
        "auth-token",
        "authtoken",
        "api_token",
        "api-token",
        "apitoken",
        "bearer_token",
        "bearer-token",
        "bearertoken",
        "session_token",
        "session-token",
        "sessiontoken",
        "private_token",
        "private-token",
        "privatetoken",
        "csrf_token",
        "csrf-token",
        "csrftoken",
        "xsrf_token",
        "xsrf-token",
        "xsrftoken",
        "github_token",
        "github-token",
        "githubtoken",
        "gh_token",
        "gh-token",
        "ghtoken",
        "gitlab_token",
        "gitlab-token",
        "gitlabtoken",
        "bot_token",
        "bot-token",
        "bottoken",
        "oauth_token",
        "oauth-token",
        "oauthtoken",
        "oauth_token_secret",
        "oauth-token-secret",
        "oauth_signature",
        "oauth-signature",
        "oauth_verifier",
        "oauth-verifier",
        "personal_access_token",
        "personal-access-token",
        "x-goog-api-key",
        "x_goog_api_key",
        "goog-api-key",
        "goog_api_key",
        "x-goog-signature",
        "x_goog_signature",
        "x-goog-sig",
        "x_goog_sig",
        "x-amz-security-token",
        "x_amz_security_token",
        "x-amz-signature",
        "x_amz_signature",
        "x-amz-sig",
        "x_amz_sig",
        "x-amz-credential",
        "x_amz_credential",
        "x-hub-signature",
        "x_hub_signature",
        "x-hub-signature-256",
        "x_hub_signature_256",
        "x-api-key",
        "x_api_key",
        "x-auth-token",
        "x_auth_token",
        "x-access-token",
        "x_access_token",
        "x-csrf-token",
        "x_csrf_token",
        "x-xsrf-token",
        "x_xsrf_token",
        "x-session-token",
        "x_session_token",
        "x-github-token",
        "x_github_token",
        "x-gitlab-token",
        "x_gitlab_token",
        "api_key",
        "api-key",
        "apikey",
        "secret_key",
        "secret-key",
        "secretkey",
        "private_key",
        "private-key",
        "privatekey",
        "access_key",
        "access-key",
        "accesskey",
        "aws_access_key_id",
        "aws_secret_access_key",
        "aws_session_token",
        "signing_key",
        "signing-key",
        "signingkey",
        "encryption_key",
        "encryption-key",
        "encryptionkey",
        "master_key",
        "master-key",
        "masterkey",
        "auth_key",
        "auth-key",
        "authkey",
        "app_key",
        "app-key",
        "appkey",
        "consumer_key",
        "consumer-key",
        "consumerkey",
        "ssh_key",
        "ssh-key",
        "sshkey",
        "gpg_key",
        "gpg-key",
        "gpgkey",
        "client_secret",
        "client-secret",
        "clientsecret",
        "consumer_secret",
        "consumer-secret",
        "consumersecret",
        "app_secret",
        "app-secret",
        "appsecret",
        "webhook_secret",
        "webhook-secret",
        "webhooksecret",
        "signing_secret",
        "signing-secret",
        "signingsecret",
        "shared_secret",
        "shared-secret",
        "sharedsecret",
        "jwt_secret",
        "jwt-secret",
        "jwtsecret",
        "session_secret",
        "session-secret",
        "sessionsecret",
        "auth_secret",
        "auth-secret",
        "authsecret",
        "db_password",
        "db-password",
        "dbpassword",
        "database_password",
        "database-password",
        "databasepassword",
        "redis_password",
        "redis-password",
        "redispassword",
        "smtp_password",
        "smtp-password",
        "smtppassword",
        "session_id",
        "session-id",
        "sessionid",
        "jsessionid",
        "phpsessid",
        "aspsessionid",
        "connect.sid",
        "authorization",
        "proxy-authorization",
        "set-cookie",
        "cookie",
        "password",
        "passwd",
        "pwd",
        "passphrase",
        "secret",
        "token",
        "credential",
        "credentials",
        "signature",
        "sig",
        "sid",
        "hmac",
        "hmac_sig",
        "hmac-sig",
        "hmac_signature",
        "hmac-signature",
        "jwt",
        "otp",
        "totp",
        "hotp",
        "auth_code",
        "auth-code",
        "authcode",
        "mfa_code",
        "mfa-code",
        "verification_code",
        "verification-code",
        "one_time_code",
        "one-time-code",
        "backup_code",
        "backup-code",
        "recovery_code",
        "recovery-code",
        "pass",
        "auth",
        "key",
        "code",
    }
)
_Q_ONLY_KEYS: frozenset[str] = frozenset({"key", "code"})
_EQ_ONLY_KEYS: frozenset[str] = frozenset(
    {"auth", "pass", "sig", "sid", "hmac", "jwt", "credential", "credentials", "signature"}
)
_KV_NAME_CHARS: frozenset[str] = frozenset(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-." + "%"
)
_KV_SUFFIXES: tuple[str, ...] = tuple(
    sorted({k[-2:] if ("_" in k[-3:] or "-" in k[-3:]) else k[-3:] for k in _ALL_KV_KEYS})
)
_KV_OP_FAST_RE = re.compile(
    r"(?:"
    + "|".join(re.escape(s) for s in _KV_SUFFIXES)
    + r')(?:\\"|["\'])?(?P<op>[ \t]*(?:=|:|%(?:25)?3[da])[ \t]*)'
)
_KV_OP_RE = re.compile(_KV_OP_FAST_RE.pattern, re.IGNORECASE)
_NORM_SEP_RE = re.compile(r"%(?:25)?5f|%(?:25)?2d", re.IGNORECASE)
_ENC_SPLIT_RE = re.compile(r"%(?:25)?(?:3f|26|3b|23)", re.IGNORECASE)
_ENC_Q_PREFIX_RE = re.compile(r"\A%(?:25)?(?:3f|26|3b|23)\Z", re.IGNORECASE)
_Q_PREFIX_TAIL_RE = re.compile(r"(?:[?&#;]|%(?:25)?(?:3f|26|3b|23))\Z", re.IGNORECASE)
_YAML_BLOCK_RE = re.compile(r"\A[|>][+-]?[1-9]?[ \t]*(?:\n|\Z)")
_YAML_SAFE_SCALARS: frozenset[str] = frozenset({"null", "None", "true", "false"})

_CLI_FLAG_NAMES: tuple[str, ...] = (
    "access-token",
    "access_token",
    "refresh-token",
    "refresh_token",
    "id-token",
    "id_token",
    "auth-token",
    "auth_token",
    "api-token",
    "api_token",
    "bearer-token",
    "bearer_token",
    "oauth2-bearer",
    "oauth2_bearer",
    "oauth-bearer",
    "oauth_bearer",
    "oauth2-token",
    "oauth2_token",
    "oauth-token",
    "oauth_token",
    "github-token",
    "github_token",
    "gh-token",
    "gh_token",
    "gitlab-token",
    "gitlab_token",
    "bot-token",
    "bot_token",
    "session-token",
    "session_token",
    "private-token",
    "private_token",
    "client-secret",
    "client_secret",
    "x-api-key",
    "x_api_key",
    "api-key",
    "api_key",
    "apikey",
    "bearer",
    "token",
    "secret",
    "password",
    "passwd",
    "pwd",
    "passphrase",
    "pass",
)
_CLI_FLAG_RE = re.compile(
    r"(?<![A-Za-z0-9_-])--(?:" + "|".join(_CLI_FLAG_NAMES) + r")(?P<sep>[ \t]+|=)",
    re.IGNORECASE,
)
_CLI_USER_FLAG_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(?:--(?P<long>(?:proxy-)?user)(?P<lsep>[ \t]+|=)|-(?P<short>[uU])(?P<ssep>[ \t]*))",
)
_CLI_FLAG_LIKE_RE = re.compile(r"\A--[a-z][a-z0-9-]*\Z")
_CRED_SHORT_U_CMDS: frozenset[str] = frozenset({"curl", "wget"})

_SLACK_WEBHOOK_RE = re.compile(
    r"(https?(?::\\?/\\?/|%3a%2f%2f)hooks\.slack\.com(?:\\?/|%2f)(?:services|workflows|triggers)(?:\\?/|%2f))[A-Za-z0-9_/%\\-]{10,}",
    re.IGNORECASE,
)
_DISCORD_WEBHOOK_RE = re.compile(
    r"(https?(?::\\{0,2}/\\{0,2}/|%(?:25)?3a%(?:25)?2f%(?:25)?2f)(?:(?:ptb|canary)\.)?discord(?:app)?\.com(?:\\{0,2}/|%(?:25)?2f)api(?:(?:\\{0,2}/|%(?:25)?2f)v\d+)?(?:\\{0,2}/|%(?:25)?2f)webhooks(?:\\{0,2}/|%(?:25)?2f))[0-9]{6,}(?:\\{0,2}/|%(?:25)?2f)[A-Za-z0-9_-]{10,}",
    re.IGNORECASE,
)
_PREFIXED_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9])(?:"
    r"github_pat_[A-Za-z0-9_]{10,}"
    r"|gh[pousr]_[A-Za-z0-9_]{10,}"
    r"|sk-(?:proj|ant|svcacct|admin)-[A-Za-z0-9_-]{10,}"
    r"|sk-[A-Za-z0-9_-]{16,}"
    r"|[sr]k_(?:live|test)_[A-Za-z0-9]{10,}"
    r"|pypi-[A-Za-z0-9_-]{12,}"
    r"|SG\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"
    r"|xai-[A-Za-z0-9_-]{12,}"
    r"|glpat-[A-Za-z0-9._-]{10,}"
    r"|ya29\.[A-Za-z0-9._-]{12,}"
    r"|hf_[A-Za-z0-9]{12,}"
    r"|npm_[A-Za-z0-9]{12,}"
    r"|xox[baprs]-[A-Za-z0-9-]{10,}"
    r"|xapp-1-[A-Za-z0-9-]{10,}"
    r"|AIza[0-9A-Za-z_-]{30,}"
    r"|mfa\.[A-Za-z0-9_-]{20,}"
    r"|(?:AKIA|ASIA|ABIA|ACCA|AIDA|AROA|AIPA|ANPA|ANVA)[0-9A-Z]{16}(?![A-Za-z0-9])"
    r")"
)
_DER_KEY_RE = re.compile(
    r"(?<![A-Za-z0-9+/])(?:MII[A-J][A-Za-z0-9+/=_-]{20,}|(?:MHcCAQEE|MIGHAgEA|MIG[2Tk]AgE[AB]|MC4CAQAw|MD4CAQAw)[A-Za-z0-9+/=_-]{16,})(?![A-Za-z0-9+/=])"
    r"|(?<![0-9A-Fa-f])308[12][0-9A-Fa-f]{4}02010[01][0-9A-Fa-f]{40,}(?![0-9A-Fa-f])"
)
_DOTTED_RUN_RE = re.compile(r"[A-Za-z0-9_.-]{20,}")
_JWT_PART_RE = re.compile(r"\AeyJ[A-Za-z0-9_-]{6,}\Z")
_B64U_RE = re.compile(r"\A[A-Za-z0-9_-]{6,}\Z")
_DISCORD_P1_RE = re.compile(r"\A[MNO][A-Za-z0-9_-]{17,29}\Z")
_DISCORD_P2_RE = re.compile(r"\A[A-Za-z0-9_-]{5,8}\Z")
_DISCORD_P3_RE = re.compile(r"\A[A-Za-z0-9_-]{24,}\Z")
_RED_DOUBLE_BRACKET_RE = re.compile(r"\[\[REDACTED\]\]")
_RED_REPEAT_RE = re.compile(r"(?:\[REDACTED\]){2,}")
_PEM_LABEL_PRIVATE = "PRIVATE KEY"


class _LiteralFinder:
    """Monotonic cached forward literal search for O(N) scanning."""

    def __init__(self, text: str, needle: str) -> None:
        self._text = text
        self._needle = needle
        self._idx = -1
        self._done = False

    def next_from(self, start: int) -> int:
        if self._done:
            return -1
        if self._idx >= start:
            return self._idx
        idx = self._text.find(self._needle, start)
        if idx == -1:
            self._done = True
        self._idx = idx
        return idx


class _NeedleFinder:
    """Monotonic cached forward regex search for O(N) scanning."""

    def __init__(self, text: str, pattern: Pattern[str]) -> None:
        self._text = text
        self._pattern = pattern
        self._match: Match[str] | None = None
        self._done = False

    def next_from(self, start: int) -> Match[str] | None:
        if self._done:
            return None
        if self._match is not None and self._match.start() >= start:
            return self._match
        m = self._pattern.search(self._text, start)
        if m is None:
            self._done = True
        self._match = m
        return m


class _PrevNewlineTracker:
    """Monotonic tracker for the most recent '\\n' before an advancing index."""

    def __init__(self, text: str) -> None:
        self._text = text
        self._pos = 0
        self._last_nl = -1

    def line_start(self, idx: int) -> int:
        if idx > self._pos:
            found = self._text.rfind("\n", self._pos, idx)
            if found != -1:
                self._last_nl = found
            self._pos = idx
        return self._last_nl + 1


def _strip_controls_and_ansi(text: str) -> str:
    if "\r" in text or "\u2028" in text or "\u2029" in text:
        text = _LINE_SEP_RE.sub("\n", text)
    if _CTRL_RE.search(text):
        text = _ANSI_CTRL_RE.sub("", text)
    if "\\x" in text:
        text = _REPR_ANSI_RE.sub("", text)
    if not text.isascii():
        text = "".join(
            ch for ch in text if unicodedata.category(ch) not in _NON_ASCII_STRIP_CATEGORIES
        )
    return text


def _redact_pem_and_putty(text: str) -> str:
    if "-----BEGIN " not in text and "PuTTY-User-Key-File-" not in text:
        return text
    out: list[str] = []
    pos = 0
    length = len(text)
    nl_finder = _LiteralFinder(text, "\n")
    while pos < length:
        idx_pem = text.find("-----BEGIN ", pos)
        idx_putty = text.find("PuTTY-User-Key-File-", pos)
        if idx_pem == -1 and idx_putty == -1:
            out.append(text[pos:])
            break
        if idx_putty != -1 and (idx_pem == -1 or idx_putty < idx_pem):
            out.append(text[pos:idx_putty])
            out.append(REDACTED)
            # Consume consecutive PuTTY key lines (headers + base64 body + MAC).
            scan = idx_putty
            while scan < length:
                nl = nl_finder.next_from(scan)
                if nl == -1:
                    scan = length
                    break
                nxt = nl + 1
                if nxt >= length or text[nxt] == "\n":
                    scan = nl
                    break
                scan = nxt
            pos = scan
            continue
        end_hdr = text.find("-----", idx_pem + 11)
        if end_hdr == -1 or end_hdr - idx_pem > 80:
            out.append(text[pos : idx_pem + 11])
            pos = idx_pem + 11
            continue
        label = text[idx_pem + 11 : end_hdr].upper()
        if _PEM_LABEL_PRIVATE not in label:
            out.append(text[pos : end_hdr + 5])
            pos = end_hdr + 5
            continue
        out.append(text[pos:idx_pem])
        out.append(REDACTED)
        search = end_hdr + 5
        found_end = -1
        while search < length:
            eidx = text.find("-----END ", search)
            if eidx == -1:
                break
            eend = text.find("-----", eidx + 9)
            if eend == -1 or eend - eidx > 80:
                search = eidx + 9
                continue
            if _PEM_LABEL_PRIVATE in text[eidx + 9 : eend].upper():
                found_end = eend + 5
                break
            search = eend + 5
        pos = length if found_end == -1 else found_end
    return "".join(out)


def _find_closing_quote(
    text: str,
    start: int,
    delim: str,
    finder: _LiteralFinder,
) -> int:
    """Find closing quote delim ('\"', \"'\", or '\\\\\"'), skipping escaped ones. Returns -1 if absent."""
    length = len(text)
    dlen = len(delim)
    scan = start
    while scan < length:
        idx = finder.next_from(scan)
        if idx == -1:
            return -1
        # Count contiguous backslashes immediately preceding idx.
        bs = 0
        j = idx - 1
        while j >= start and text[j] == "\\":
            bs += 1
            j -= 1
        if bs % 2 == 0:
            return idx
        scan = idx + dlen
    return -1


def _consume_token_with_brackets(text: str, start: int, stop_finder: _NeedleFinder) -> int:
    """Consume a token up to stop_finder while keeping balanced '[...]' (incl. '[REDACTED]extra')."""
    length = len(text)
    depth = 0
    pos = start
    while pos < length:
        sm = stop_finder.next_from(pos)
        raw_end = length if sm is None else sm.start()
        if (
            depth == 0
            and text.find("[", pos, raw_end) == -1
            and text.find("]", pos, raw_end) == -1
        ):
            return raw_end
        i = pos
        while i < raw_end:
            c = text[i]
            if c == "[":
                depth += 1
            elif c == "]":
                if depth == 0:
                    return i
                depth -= 1
            i += 1
        if sm is None:
            return length
        if text[raw_end] == "]" and depth > 0:
            depth -= 1
            pos = raw_end + 1
            continue
        return raw_end
    return length


def _looks_like_smuggled_token(tok: str, *, allow_colon: bool = False) -> bool:
    """Return True if a token following '[REDACTED] ' looks like a smuggled secret."""
    if not tok or tok.startswith("-"):
        return False
    if ("/" in tok or "%" in tok) and _DBL_SLASH_RE.search(tok) is not None:
        return False
    if tok[0] == "[" and _ENC_RED_PREFIX_RE.match(tok) is not None:
        return True
    if tok.endswith(":"):
        return False
    if ":" in tok:
        return allow_colon and not tok.lower().startswith(("http:", "https:"))
    eq_idx = tok.find("=")
    if eq_idx != -1 and tok[eq_idx:].strip("="):
        return False
    core = tok.rstrip(".,;:!?")
    if len(core) < 6:
        return False
    has_upper_inner = any(c.isupper() for c in core[1:]) and not core.isupper()
    if has_upper_inner or len(core) >= 20:
        return True
    if any("0" <= c <= "9" or c in "_+/=" for c in core):
        return True
    return core.isupper() and len(core) >= 16


def _has_redacted_smug_prefix(val: str, text: str = "", end: int = 0) -> bool:
    """Return True if val starts with '[REDACTED]' (optionally after slash/scheme prefixes)."""
    if not val:
        return False
    ch = val[0]
    if ch == "[":
        return _ENC_RED_PREFIX_RE.match(val) is not None
    pos = -1
    if ch in ("/", "\\", "%"):
        m = _SLASH_PREFIX_RE.match(val)
        if m is not None:
            pos = m.end()
    elif ("/" in val or "%" in val) and ("[" in val or (text and val[-1] in ("/", "f", "F"))):
        dbl = _DBL_SLASH_RE.search(val)
        if dbl is not None:
            pos = dbl.end()
            m = _SLASH_PREFIX_RE.match(val, pos)
            if m is not None:
                pos = m.end()
    if pos == -1:
        return False
    if pos < len(val):
        return val[pos] == "[" and _ENC_RED_PREFIX_RE.match(val, pos) is not None
    if text:
        length = len(text)
        nxt = end
        while nxt < length and text[nxt] in (" ", "\t"):
            nxt += 1
        return (
            nxt > end
            and nxt < length
            and text[nxt] == "["
            and _ENC_RED_PREFIX_RE.match(text, nxt) is not None
        )
    return False


def _consume_redacted_smuggled_tail(
    text: str,
    end: int,
    stop_finder: _NeedleFinder,
    *,
    allow_colon: bool = False,
) -> int:
    """Swallow '[REDACTED] <secret>' smuggling tokens on the same line in O(N)."""
    length = len(text)
    scan = end
    while scan < length and text[scan] in (" ", "\t"):
        nxt_start = scan + 1
        while nxt_start < length and text[nxt_start] in (" ", "\t"):
            nxt_start += 1
        nxt_end = _consume_token_with_brackets(text, nxt_start, stop_finder)
        if nxt_end <= nxt_start:
            break
        nxt_tok = text[nxt_start:nxt_end]
        if not _looks_like_smuggled_token(nxt_tok, allow_colon=allow_colon):
            break
        end = nxt_end
        scan = end
    return end


def _consume_kv_pair_list(text: str, start: int) -> int:
    """Linear O(N) consumer for comma-separated Auth header k=v lists (Digest/Hawk/SigV4)."""
    length = len(text)
    i = start
    seen_pair = False
    while i < length:
        key_start = i
        while i < length and (text[i].isalnum() or text[i] in "_-"):
            i += 1
        if i == key_start or i >= length or text[i] != "=":
            break
        i += 1
        if i >= length:
            seen_pair = True
            break
        if text.startswith('\\"', i):
            i += 2
            while i < length:
                if text[i] == "\\" and i + 1 < length:
                    if text[i + 1] == '"':
                        i += 2
                        break
                    i += 2
                    continue
                if text[i] == "\n":
                    if i + 1 < length and text[i + 1] in (" ", "\t"):
                        i += 1
                        continue
                    break
                i += 1
        elif text[i] in ('"', "'"):
            q = text[i]
            i += 1
            while i < length:
                if text[i] == "\\" and i + 1 < length:
                    i += 2
                    continue
                if text[i] == q:
                    i += 1
                    break
                if text[i] == "\n":
                    if i + 1 < length and text[i + 1] in (" ", "\t"):
                        i += 1
                        continue
                    break
                i += 1
        else:
            while i < length and text[i] not in ',"\'\\;\n' and not text[i].isspace():
                i += 1
        seen_pair = True
        j = i
        while j < length and text[j] in (" ", "\t"):
            j += 1
        if j < length and text[j] == ",":
            j += 1
            while j < length and text[j] in (" ", "\t"):
                j += 1
            if j < length and text[j] == "\n":
                nxt = j + 1
                if nxt < length and text[nxt] in (" ", "\t"):
                    while nxt < length and text[nxt] in (" ", "\t"):
                        nxt += 1
                    j = nxt
                else:
                    i = j
                    break
            i = j
            continue
        break
    return i if seen_pair else start


def _consume_obs_fold_value(
    text: str,
    val_start: int,
    nl_finder: _LiteralFinder,
) -> int:
    """Consume an unquoted header value including RFC 7230 obs-fold continuation lines."""
    length = len(text)
    nl = nl_finder.next_from(val_start)
    end = length if nl == -1 else nl
    while end < length and text[end] == "\n":
        nxt = end + 1
        if nxt >= length or text[nxt] not in (" ", "\t"):
            break
        # Find end of continuation line.
        nxt_nl = nl_finder.next_from(nxt)
        nxt_end = length if nxt_nl == -1 else nxt_nl
        stripped = text[nxt:nxt_end].lstrip(" \t")
        if not stripped or _ANY_HEADER_LINE_RE.match(stripped):
            break
        end = nxt_end
    return end


def _redact_headers(text: str) -> str:
    if ":" not in text:
        return text
    low = text.lower()
    hdr_re = _HDR_FAST_RE if len(low) == len(text) else _HDR_START_RE
    scan_text = low if hdr_re is _HDR_FAST_RE else text
    m = hdr_re.search(scan_text)
    if m is None:
        return text
    out: list[str] = []
    pos = 0
    length = len(text)
    nl_finder = _LiteralFinder(text, "\n")
    dq_finder = _LiteralFinder(text, '"')
    sq_finder = _LiteralFinder(text, "'")
    jeq_finder = _LiteralFinder(text, '\\"')
    while m is not None:
        nstart = m.start("name")
        q2 = m.group("q2") or ""
        q1 = ""
        if nstart >= 2 and text[nstart - 2 : nstart] == '\\"':
            q1 = '\\"'
        elif nstart >= 1 and text[nstart - 1] in ('"', "'"):
            q1 = text[nstart - 1]
        if (q2 and q1 != q2) or (q1 and not q2):
            out.append(text[pos : m.end()])
            pos = m.end()
            m = hdr_re.search(scan_text, pos)
            continue
        val_start = m.end()
        out.append(text[pos:val_start])
        if val_start >= length:
            pos = val_start
            break
        if text.startswith('\\"', val_start):
            end = _find_closing_quote(text, val_start + 2, '\\"', jeq_finder)
            if end != -1:
                if end == val_start + 2:
                    out.append('\\"\\"')
                else:
                    out.append('\\"')
                    out.append(REDACTED)
                    out.append('\\"')
                pos = end + 2
                m = hdr_re.search(scan_text, pos)
                continue
        if text[val_start] in ('"', "'"):
            q = text[val_start]
            qf = dq_finder if q == '"' else sq_finder
            end = _find_closing_quote(text, val_start + 1, q, qf)
            if end != -1:
                if end == val_start + 1:
                    out.append(q + q)
                else:
                    out.append(q)
                    out.append(REDACTED)
                    out.append(q)
                pos = end + 1
                m = hdr_re.search(scan_text, pos)
                continue
        # Handle header value starting on next line via obs-fold ("Authorization:\n  Bearer ...").
        eff_start = val_start
        if text[val_start] == "\n":
            nxt = val_start + 1
            if nxt < length and text[nxt] in (" ", "\t"):
                eff_start = nxt
            else:
                pos = val_start
                m = hdr_re.search(scan_text, pos)
                continue
        end = _consume_obs_fold_value(text, eff_start, nl_finder)
        if end == val_start:
            pos = val_start
            m = hdr_re.search(scan_text, pos)
            continue
        out.append(REDACTED)
        pos = end
        m = hdr_re.search(scan_text, pos)
    out.append(text[pos:])
    return "".join(out)


def _redact_auth_schemes(text: str) -> str:
    low = text.lower()
    if (
        "bearer" not in low
        and "basic" not in low
        and "digest" not in low
        and "hawk" not in low
        and "aws4-hmac-sha256" not in low
        and "token" not in low
    ):
        return text
    m = _AUTH_SCHEME_RE.search(text)
    if m is None:
        return text
    out: list[str] = []
    pos = 0
    length = len(text)
    dq_finder = _LiteralFinder(text, '"')
    sq_finder = _LiteralFinder(text, "'")
    jeq_finder = _LiteralFinder(text, '\\"')
    stop_finder = _NeedleFinder(text, _CRED_TOKEN_STOP_RE)
    while m is not None:
        scheme_low = m.group("scheme").lower()
        val_start = m.end()
        if val_start >= length:
            out.append(text[pos:])
            pos = length
            break
        if text.startswith('\\"', val_start):
            end = _find_closing_quote(text, val_start + 2, '\\"', jeq_finder)
            if end != -1 and end > val_start + 2:
                out.append(text[pos:val_start])
                out.append('\\"')
                out.append(REDACTED)
                out.append('\\"')
                pos = end + 2
                m = _AUTH_SCHEME_RE.search(text, pos)
                continue
        if text[val_start] in ('"', "'"):
            q = text[val_start]
            qf = dq_finder if q == '"' else sq_finder
            end = _find_closing_quote(text, val_start + 1, q, qf)
            if end != -1 and end > val_start + 1:
                out.append(text[pos:val_start])
                out.append(q)
                out.append(REDACTED)
                out.append(q)
                pos = end + 1
                m = _AUTH_SCHEME_RE.search(text, pos)
                continue
        if scheme_low in ("aws4-hmac-sha256", "digest", "hawk"):
            kv_end = _consume_kv_pair_list(text, val_start)
            if kv_end > val_start:
                out.append(text[pos:val_start])
                out.append(REDACTED)
                pos = kv_end
                m = _AUTH_SCHEME_RE.search(text, pos)
                continue
        end = _consume_token_with_brackets(text, val_start, stop_finder)
        tok = text[val_start:end]
        if not tok:
            out.append(text[pos:val_start])
            pos = val_start
            m = _AUTH_SCHEME_RE.search(text, pos)
            continue
        tok_low = tok.lower()
        if scheme_low in _BENIGN_SCHEME_WORDS and tok_low in _BENIGN_SCHEME_WORDS[scheme_low]:
            out.append(text[pos:end])
            pos = end
            m = _AUTH_SCHEME_RE.search(text, pos)
            continue
        if (
            scheme_low == "token"
            and not _has_redacted_smug_prefix(tok, text, end)
            and (
                len(tok) < 8
                or not (len(tok) >= 16 or _TOKEN_VALUE_HINT_RE.search(tok) is not None)
            )
        ):
            out.append(text[pos:end])
            pos = end
            m = _AUTH_SCHEME_RE.search(text, pos)
            continue
        # Swallow "[REDACTED] <secret>" smuggling without eating ordinary prose words.
        if _has_redacted_smug_prefix(tok, text, end):
            end = _consume_redacted_smuggled_tail(text, end, stop_finder)
        out.append(text[pos:val_start])
        out.append(REDACTED)
        pos = end
        m = _AUTH_SCHEME_RE.search(text, pos)
    out.append(text[pos:])
    return "".join(out)


def _find_last_at_in_authority(seg: str, start: int) -> tuple[int, int] | None:
    """Single-pass scan after '//' returning the last '@'/'%40'/'%2540' in the URI authority."""
    length = len(seg)
    i = start
    last_at: tuple[int, int] | None = None
    seen_colon = False
    colon_digits_only = True
    colon_empty = False
    after_at = False
    while i < length:
        ch = seg[i]
        if ch == "@":
            last_at = (i, i + 1)
            seen_colon = False
            colon_digits_only = True
            colon_empty = False
            after_at = True
            i += 1
            continue
        if ch == "%":
            am = _AT_MARKER_RE.match(seg, i)
            if am is not None:
                last_at = (i, am.end())
                seen_colon = False
                colon_digits_only = True
                colon_empty = False
                after_at = True
                i = am.end()
                continue
            cm = _COLON_MARKER_RE.match(seg, i)
            if cm is not None:
                seen_colon = True
                colon_digits_only = True
                colon_empty = True
                after_at = False
                i = cm.end()
                continue
            sm = _ENC_SLASH_RE.match(seg, i)
            if sm is not None:
                if not ((seen_colon and (colon_empty or not colon_digits_only)) or after_at or i == start):
                    break
                seen_colon = True
                colon_digits_only = False
                colon_empty = False
                after_at = False
                i = sm.end()
                continue
            if seen_colon:
                colon_digits_only = False
            colon_empty = False
            after_at = False
        elif ch == ":":
            seen_colon = True
            colon_digits_only = True
            colon_empty = True
            after_at = False
            i += 1
            continue
        elif ch == "/":
            if not ((seen_colon and (colon_empty or not colon_digits_only)) or after_at or i == start):
                break
            seen_colon = True
            colon_digits_only = False
            colon_empty = False
            after_at = False
            i += 1
            continue
        elif ch == "\\" and i + 2 < length and seg[i + 1] == "\\" and seg[i + 2] == "/":
            if not ((seen_colon and (colon_empty or not colon_digits_only)) or after_at or i == start):
                break
            seen_colon = True
            colon_digits_only = False
            colon_empty = False
            after_at = False
            i += 3
            continue
        elif ch == "\\" and i + 1 < length and seg[i + 1] == "/":
            if not ((seen_colon and (colon_empty or not colon_digits_only)) or after_at or i == start):
                break
            seen_colon = True
            colon_digits_only = False
            colon_empty = False
            after_at = False
            i += 2
            continue
        elif seen_colon and not ("0" <= ch <= "9"):
            colon_digits_only = False
            colon_empty = False
            after_at = False
        else:
            colon_empty = False
            after_at = False
        i += 1
    return last_at


def _rewrite_uri_segment(seg: str) -> str:
    if "@" not in seg and "%" not in seg:
        return seg
    at_m = _AT_MARKER_RE.search(seg)
    if at_m is None:
        return seg
    dbl = _DBL_SLASH_RE.search(seg)
    if dbl is not None:
        dbl_start = dbl.start()
        dbl_end = dbl.end()
        # Preserve key= prefix for next=https://..., eq_dbl_slash_x=//..., etc.
        prefix_out = ""
        work = seg
        eq_cut = -1
        for em in _EQ_MARKER_RE.finditer(seg, 0, dbl_start):
            eq_cut = em.end()
        if eq_cut != -1:
            prefix_out = seg[:eq_cut]
            work = seg[eq_cut:]
            dbl = _DBL_SLASH_RE.search(work)
            if dbl is None:
                return seg
            dbl_end = dbl.end()
        last_at = _find_last_at_in_authority(work, dbl_end)
        if last_at is None:
            return seg
        userinfo = work[dbl_end : last_at[0]]
        if not userinfo or _ENC_RED_EXACT_RE.match(userinfo):
            return seg
        return prefix_out + work[:dbl_end] + REDACTED + work[last_at[0] :]
    # No '//' marker: handle bare user:pass@host, enc creds, eq creds, [REDACTED] smuggling.
    last_at_pos: tuple[int, int] | None = None
    for am in _AT_MARKER_RE.finditer(seg):
        last_at_pos = (am.start(), am.end())
    if last_at_pos is None:
        return seg
    at_start = last_at_pos[0]
    prefix = seg[:at_start]
    if not prefix or prefix.lower().startswith("mailto:"):
        return seg
    cut = 0
    for sep in (",", "("):
        sidx = prefix.rfind(sep)
        if sidx != -1 and sidx + 1 > cut:
            cut = sidx + 1
    eq_cut = -1
    for em in _EQ_MARKER_RE.finditer(prefix, cut):
        eq_cut = em.end()
    if eq_cut != -1:
        cut = eq_cut
    if (
        cut < len(prefix)
        and prefix[cut] == "["
        and not prefix.startswith(REDACTED, cut)
        and not prefix.startswith("[[", cut)
    ):
        cut += 1
    cred = prefix[cut:]
    if not cred or _ENC_RED_EXACT_RE.match(cred):
        return seg
    has_colon = _COLON_MARKER_RE.search(cred) is not None
    is_red_smug = _ENC_RED_PREFIX_RE.match(cred) is not None
    if not has_colon and not is_red_smug:
        return seg
    return seg[:cut] + REDACTED + seg[at_start:]


def _rewrite_uri_token(tok: str) -> str:
    if "@" not in tok and "%" not in tok:
        return tok
    out: list[str] = []
    pos = 0
    for sm in _URI_SEG_SPLIT_RE.finditer(tok):
        out.append(_rewrite_uri_segment(tok[pos : sm.start()]))
        out.append(sm.group(0))
        pos = sm.end()
    out.append(_rewrite_uri_segment(tok[pos:]))
    return "".join(out)


def _redact_uris_and_bare_creds(text: str) -> str:
    if "@" not in text and "%40" not in text and "%2540" not in text:
        low = text.lower()
        if "%40" not in low and "%2540" not in low:
            return text
    matches = list(_URI_TOKEN_RE.finditer(text))
    n_tok = len(matches)
    out: list[str] = []
    pos = 0
    i = 0
    while i < n_tok:
        m = matches[i]
        out.append(text[pos : m.start()])
        tok = m.group(0)
        # Handle "// [REDACTED] secret@host" or "https://[REDACTED] secret@host".
        dbl = _DBL_SLASH_RE.search(tok) if ("/" in tok or "%" in tok) else None
        if dbl is not None and i + 1 < n_tok:
            after_dbl = tok[dbl.end() :]
            tok_has_at = _AT_MARKER_RE.search(tok, dbl.end()) is not None
            starts_red = (not after_dbl) or _has_redacted_smug_prefix(after_dbl)
            if not tok_has_at and starts_red:
                # Check if next token has [REDACTED] when after_dbl is empty ("// [REDACTED] ...@host").
                first_cand = matches[i + 1].group(0)
                valid_smug = bool(after_dbl) or _has_redacted_smug_prefix(first_cand)
                if valid_smug:
                    found_at_idx = -1
                    at_offset = -1
                    for j in range(i + 1, min(n_tok, i + 7)):
                        gap = text[matches[j - 1].end() : matches[j].start()]
                        if "\n" in gap:
                            break
                        cand = matches[j].group(0)
                        if ("/" in cand or "%" in cand) and _DBL_SLASH_RE.search(cand) is not None:
                            break
                        if "@" in cand or "%" in cand:
                            last_am: Match[str] | None = None
                            for am in _AT_MARKER_RE.finditer(cand):
                                last_am = am
                            if last_am is not None:
                                found_at_idx = j
                                at_offset = last_am.start()
                                break
                    if found_at_idx != -1:
                        target = matches[found_at_idx].group(0)
                        sep = " " if not after_dbl else ""
                        out.append(tok[: dbl.end()])
                        out.append(sep)
                        out.append(REDACTED)
                        out.append(target[at_offset:])
                        pos = matches[found_at_idx].end()
                        i = found_at_idx + 1
                        continue
        out.append(_rewrite_uri_token(tok))
        pos = m.end()
        i += 1
    out.append(text[pos:])
    return "".join(out)


def _normalize_kv_name(name: str) -> str:
    low = name.lower()
    if "%" not in low:
        return low
    return _NORM_SEP_RE.sub(
        lambda m: "_" if m.group(0).lower().endswith("5f") else "-",
        low,
    )


def _extract_kv_key(text: str, op_start: int) -> tuple[int, str, bool] | None:
    if op_start <= 0:
        return None
    q2 = ""
    name_end = op_start
    if op_start >= 2 and text[op_start - 2 : op_start] == '\\"':
        q2 = '\\"'
        name_end = op_start - 2
    elif text[op_start - 1] in ('"', "'"):
        q2 = text[op_start - 1]
        name_end = op_start - 1
    lo = max(0, name_end - 72)
    i = name_end
    while i > lo and text[i - 1] in _KV_NAME_CHARS:
        i -= 1
    if i == name_end:
        return None
    raw_name = text[i:name_end]
    name_start = i
    enc_q_prefix = False
    if "%" in raw_name:
        last_sep: Match[str] | None = None
        for sm in _ENC_SPLIT_RE.finditer(raw_name):
            last_sep = sm
        if last_sep is not None:
            if _ENC_Q_PREFIX_RE.match(last_sep.group(0)):
                enc_q_prefix = True
            name_start = i + last_sep.end()
            raw_name = raw_name[last_sep.end() :]
            if not raw_name:
                return None
    q1 = ""
    if not enc_q_prefix:
        if name_start >= 2 and text[name_start - 2 : name_start] == '\\"':
            q1 = '\\"'
        elif name_start >= 1 and text[name_start - 1] in ('"', "'"):
            q1 = text[name_start - 1]
    if q1 and q2 and q1 != q2:
        return None
    has_q_prefix = enc_q_prefix
    if not has_q_prefix and name_start > 0:
        check_lo = max(0, name_start - 5)
        if _Q_PREFIX_TAIL_RE.search(text, check_lo, name_start):
            has_q_prefix = True
    norm = _normalize_kv_name(raw_name)
    matched_key = ""
    if norm in _ALL_KV_KEYS:
        matched_key = norm
    elif not has_q_prefix:
        sep_idx = max(norm.rfind("_"), norm.rfind("-"))
        if sep_idx != -1:
            tail = norm[sep_idx + 1 :]
            if tail in _ALL_KV_KEYS and tail not in _Q_ONLY_KEYS:
                matched_key = tail
    if not matched_key:
        return None
    return name_start, matched_key, has_q_prefix


def _redact_kv_and_query(text: str) -> str:
    if "=" not in text and ":" not in text and "%" not in text:
        return text
    low = text.lower()
    kv_re = _KV_OP_FAST_RE if len(low) == len(text) else _KV_OP_RE
    scan_text = low if kv_re is _KV_OP_FAST_RE else text
    m = kv_re.search(scan_text)
    if m is None:
        return text
    out: list[str] = []
    pos = 0
    length = len(text)
    nl_finder = _LiteralFinder(text, "\n")
    prev_nl = _PrevNewlineTracker(text)
    stop_finder = _NeedleFinder(text, _KV_VALUE_STOP_RE)
    dq_finder = _LiteralFinder(text, '"')
    sq_finder = _LiteralFinder(text, "'")
    jeq_finder = _LiteralFinder(text, '\\"')
    while m is not None:
        info = _extract_kv_key(text, m.start("op"))
        if info is None:
            out.append(text[pos : m.end()])
            pos = m.end()
            m = kv_re.search(scan_text, pos)
            continue
        name_start, norm, has_q_prefix = info
        op_low = m.group("op").strip().lower()
        is_eq = op_low in ("=", "%3d", "%253d")
        is_enc_eq = op_low in ("%3d", "%253d")
        if norm in _Q_ONLY_KEYS and not has_q_prefix and not is_enc_eq:
            out.append(text[pos : m.end()])
            pos = m.end()
            m = kv_re.search(scan_text, pos)
            continue
        if norm in _EQ_ONLY_KEYS and not is_eq:
            out.append(text[pos : m.end()])
            pos = m.end()
            m = kv_re.search(scan_text, pos)
            continue
        val_start = m.end()
        out.append(text[pos:val_start])
        if val_start >= length:
            pos = val_start
            break
        if text.startswith('\\"', val_start):
            end = _find_closing_quote(text, val_start + 2, '\\"', jeq_finder)
            if end != -1:
                if end == val_start + 2:
                    out.append('\\"\\"')
                else:
                    out.append('\\"')
                    out.append(REDACTED)
                    out.append('\\"')
                pos = end + 2
                m = kv_re.search(scan_text, pos)
                continue
        if text[val_start] in ('"', "'"):
            q = text[val_start]
            qf = dq_finder if q == '"' else sq_finder
            end = _find_closing_quote(text, val_start + 1, q, qf)
            if end != -1:
                if end == val_start + 1:
                    out.append(q + q)
                else:
                    out.append(q)
                    out.append(REDACTED)
                    out.append(q)
                pos = end + 1
                m = kv_re.search(scan_text, pos)
                continue
        if not is_eq and not has_q_prefix:
            if text[val_start] in ("\n", "{"):
                pos = val_start
                m = kv_re.search(scan_text, pos)
                continue
            nl = nl_finder.next_from(val_start)
            end = length if nl == -1 else nl
            line_val = text[val_start:end]
            if line_val.strip() in _YAML_SAFE_SCALARS:
                out.append(line_val)
                pos = end
                m = kv_re.search(scan_text, pos)
                continue
            if _YAML_BLOCK_RE.match(line_val + ("\n" if nl != -1 else "")):
                line_start = prev_nl.line_start(name_start)
                base_indent = name_start - line_start
                scan = end
                while scan < length and text[scan] == "\n":
                    nxt = scan + 1
                    nxt_nl = nl_finder.next_from(nxt)
                    nxt_end = length if nxt_nl == -1 else nxt_nl
                    nxt_line = text[nxt:nxt_end]
                    if not nxt_line.strip():
                        scan = nxt_end
                        continue
                    indent = len(nxt_line) - len(nxt_line.lstrip(" \t"))
                    if indent > base_indent:
                        scan = nxt_end
                        continue
                    break
                end = scan
            out.append(REDACTED)
            pos = end
            m = kv_re.search(scan_text, pos)
            continue
        end = _consume_token_with_brackets(text, val_start, stop_finder)
        if end == val_start:
            pos = val_start
            m = kv_re.search(scan_text, pos)
            continue
        val = text[val_start:end]
        if val in _YAML_SAFE_SCALARS:
            out.append(val)
            pos = end
            m = kv_re.search(scan_text, pos)
            continue
        if _has_redacted_smug_prefix(val, text, end):
            end = _consume_redacted_smuggled_tail(text, end, stop_finder)
        out.append(REDACTED)
        pos = end
        m = kv_re.search(scan_text, pos)
    out.append(text[pos:])
    return "".join(out)


def _consume_flag_value(
    text: str,
    val_start: int,
    stop_finder: _NeedleFinder,
    dq_finder: _LiteralFinder,
    sq_finder: _LiteralFinder,
    jeq_finder: _LiteralFinder,
) -> tuple[str, str, int]:
    """Return (open_quote, close_quote, end_index) for a CLI flag value."""
    length = len(text)
    if text.startswith('\\"', val_start):
        end = _find_closing_quote(text, val_start + 2, '\\"', jeq_finder)
        if end != -1:
            return '\\"', '\\"', end + 2
    if val_start < length and text[val_start] in ('"', "'"):
        q = text[val_start]
        qf = dq_finder if q == '"' else sq_finder
        end = _find_closing_quote(text, val_start + 1, q, qf)
        if end != -1:
            return q, q, end + 1
    end = _consume_token_with_brackets(text, val_start, stop_finder)
    return "", "", end


def _has_cred_prev_cmd(text: str, start: int) -> bool:
    """Return True if the command word immediately preceding start is curl or wget."""
    j = start
    while j > 0 and text[j - 1] in (" ", "\t"):
        j -= 1
    if j < 4 or text[j - 1] not in ("l", "L", "t", "T"):
        return False
    i = j
    while i > 0 and (text[i - 1].isalnum() or text[i - 1] in "_.-"):
        i -= 1
    return text[i:j].lower() in _CRED_SHORT_U_CMDS


def _redact_cli_flags(text: str) -> str:
    if "-" not in text:
        return text
    has_dbl_dash = "--" in text
    m = _CLI_FLAG_RE.search(text) if has_dbl_dash else None
    length = len(text)
    stop_finder: _NeedleFinder | None = None
    dq_finder: _LiteralFinder | None = None
    sq_finder: _LiteralFinder | None = None
    jeq_finder: _LiteralFinder | None = None

    if m is not None:
        stop_finder = _NeedleFinder(text, _CRED_TOKEN_STOP_RE)
        dq_finder = _LiteralFinder(text, '"')
        sq_finder = _LiteralFinder(text, "'")
        jeq_finder = _LiteralFinder(text, '\\"')
        out: list[str] = []
        pos = 0
        while m is not None:
            val_start = m.end()
            out.append(text[pos:val_start])
            if val_start >= length:
                pos = val_start
                break
            oq, cq, end = _consume_flag_value(
                text, val_start, stop_finder, dq_finder, sq_finder, jeq_finder
            )
            if oq:
                out.append(oq)
                out.append(REDACTED)
                out.append(cq)
                pos = end
            else:
                tok = text[val_start:end]
                if not tok or (m.group("sep") != "=" and _CLI_FLAG_LIKE_RE.match(tok)):
                    out.append(tok)
                    pos = end
                else:
                    if _has_redacted_smug_prefix(tok, text, end):
                        end = _consume_redacted_smuggled_tail(text, end, stop_finder)
                    out.append(REDACTED)
                    pos = end
            m = _CLI_FLAG_RE.search(text, pos)
        out.append(text[pos:])
        text = "".join(out)
        length = len(text)
        stop_finder = None

    if has_dbl_dash or "-u" in text or "-U" in text:
        m = _CLI_USER_FLAG_RE.search(text)
    else:
        m = None
    if m is not None:
        if stop_finder is None:
            stop_finder = _NeedleFinder(text, _CRED_TOKEN_STOP_RE)
            dq_finder = _LiteralFinder(text, '"')
            sq_finder = _LiteralFinder(text, "'")
            jeq_finder = _LiteralFinder(text, '\\"')
        if dq_finder is None or sq_finder is None or jeq_finder is None:
            raise ValueError("internal finder initialization error")
        out = []
        pos = 0
        while m is not None:
            val_start = m.end()
            if val_start >= length:
                out.append(text[pos:])
                pos = length
                break
            long_name = m.group("long")
            is_short = m.group("short") is not None
            short_sep = m.group("ssep") or ""
            oq, cq, end = _consume_flag_value(
                text, val_start, stop_finder, dq_finder, sq_finder, jeq_finder
            )
            inner = text[val_start + len(oq) : end - len(cq)] if oq else text[val_start:end]
            should_redact = False
            if long_name == "proxy-user":
                should_redact = bool(inner) and (bool(oq) or not _CLI_FLAG_LIKE_RE.match(inner))
            elif ":" in inner or _has_redacted_smug_prefix(inner, "" if oq else text, end):
                should_redact = True
            elif long_name == "user":
                if bool(inner) and _has_cred_prev_cmd(text, m.start()):
                    should_redact = True
            elif (
                is_short
                and short_sep
                and bool(inner)
                and not inner.startswith("-")
                and _has_cred_prev_cmd(text, m.start())
            ):
                should_redact = True
            # Note: attached '-uuser:pass' has ':' (caught above); '-uid' / '-utf8' / 'python -u script.py' preserved.
            if not should_redact:
                out.append(text[pos:end])
                pos = end
                m = _CLI_USER_FLAG_RE.search(text, pos)
                continue
            out.append(text[pos:val_start])
            if oq:
                out.append(oq)
                out.append(REDACTED)
                out.append(cq)
                pos = end
            else:
                if _has_redacted_smug_prefix(inner, text, end):
                    end = _consume_redacted_smuggled_tail(
                        text, end, stop_finder, allow_colon=True
                    )
                out.append(REDACTED)
                pos = end
            m = _CLI_USER_FLAG_RE.search(text, pos)
        out.append(text[pos:])
        text = "".join(out)
    return text


def _redact_dotted_token(m: Match[str]) -> str:
    tok = m.group(0)
    parts = tok.split(".")
    if len(parts) == 3:
        p0, p1, p2 = parts
        if _JWT_PART_RE.match(p0) and _B64U_RE.match(p1) and _B64U_RE.match(p2):
            return REDACTED
        if _DISCORD_P1_RE.match(p0) and _DISCORD_P2_RE.match(p1) and _DISCORD_P3_RE.match(p2):
            return REDACTED
    return tok


def _redact_prefixed_and_dotted(text: str) -> str:
    low = text.lower()
    if "hooks.slack.com" in low:
        text = _SLACK_WEBHOOK_RE.sub(lambda m: m.group(1) + REDACTED, text)
    if "discord" in low and "webhooks" in low:
        text = _DISCORD_WEBHOOK_RE.sub(lambda m: m.group(1) + REDACTED, text)
    if "_" in text or "-" in text or "." in text or "AIza" in text or "A" in text:
        text = _PREFIXED_TOKEN_RE.sub(REDACTED, text)
    if (
        "MII" in text
        or "MHc" in text
        or "MIG" in text
        or "MC4" in text
        or "MD4" in text
        or "308" in text
    ):
        text = _DER_KEY_RE.sub(REDACTED, text)
    if "." in text:
        text = _DOTTED_RUN_RE.sub(_redact_dotted_token, text)
    return text


def _collapse_redacted(text: str) -> str:
    if "[[REDACTED]]" in text:
        text = _RED_DOUBLE_BRACKET_RE.sub(REDACTED, text)
    if "[REDACTED][REDACTED]" in text:
        text = _RED_REPEAT_RE.sub(REDACTED, text)
    return text


def sanitize_diagnostic(value: object) -> str:
    """Strip ANSI/controls and redact secrets in O(N), idempotently."""
    text = value if type(value) is str else str(value)
    if not text:
        return ""
    text = _strip_controls_and_ansi(text)
    text = _redact_pem_and_putty(text)
    text = _redact_headers(text)
    text = _redact_auth_schemes(text)
    text = _redact_uris_and_bare_creds(text)
    text = _redact_kv_and_query(text)
    text = _redact_cli_flags(text)
    text = _redact_prefixed_and_dotted(text)
    text = _collapse_redacted(text)
    return text


def _format_diagnostic(value: object, *, max_chars: int = MAX_DIAG_CHARS) -> str:
    cleaned = sanitize_diagnostic(value)
    if "\n" in cleaned or "\t" in cleaned:
        cleaned = sanitize_diagnostic(cleaned.replace("\n", " ").replace("\t", " "))
    if len(cleaned) <= max_chars:
        return cleaned
    # Avoid cutting through the middle of a trailing '[REDACTED]'.
    cut = max(0, max_chars - 3)
    tail = cleaned.rfind(REDACTED, max(0, cut - len(REDACTED)), cut)
    if tail != -1 and tail + len(REDACTED) > cut:
        cut = tail
    return cleaned[:cut] + "..."


# --- Validation helpers ---


def _has_forbidden_char(raw: str) -> bool:
    if _CTRL_RE.search(raw) is not None:
        return True
    if not raw.isascii():
        for ch in raw:
            if unicodedata.category(ch) in _FORBIDDEN_UNICODE_CATEGORIES:
                return True
    return False


def _require_exact_str(
    value: object,
    name: str,
    *,
    allow_empty: bool = False,
    require_trimmed: bool = True,
) -> str:
    if type(value) is not str:
        raise ValueError(f"{name} must be an exact str")
    if not allow_empty and not value:
        raise ValueError(f"{name} must not be empty")
    if require_trimmed and value != value.strip():
        raise ValueError(f"{name} must not have leading or trailing whitespace")
    if _has_forbidden_char(value):
        raise ValueError(f"{name} contains forbidden control or format characters")
    return value


def _validate_home(home: object) -> Path:
    raw = _require_exact_str(home, "HOME", allow_empty=False, require_trimmed=True)
    if not raw.startswith("/"):
        raise ValueError("HOME must be an absolute path")
    if ".." in raw.split("/"):
        raise ValueError("HOME must not contain '..' segments")
    if len(raw.encode("utf-8", errors="strict")) > MAX_PATH_BYTES:
        raise ValueError("HOME exceeds maximum path length")
    return Path(raw)


def _resolve_home() -> Path:
    if "HOME" in os.environ:
        return _validate_home(os.environ["HOME"])
    try:
        pw_dir = pwd.getpwuid(os.getuid()).pw_dir
    except KeyError as exc:
        raise ValueError("HOME is not set") from exc
    return _validate_home(pw_dir)


def _validate_path_arg(value: object, name: str) -> Path:
    raw = _require_exact_str(value, name, allow_empty=False, require_trimmed=False)
    if not raw.strip():
        raise ValueError(f"{name} must not be empty")
    if len(raw.encode("utf-8", errors="strict")) > MAX_PATH_BYTES:
        raise ValueError(f"{name} exceeds maximum path length")
    if raw.endswith("/"):
        raise ValueError(f"{name} must name a file")
    parts = raw.split("/")
    if ".." in parts:
        raise ValueError(f"{name} must not contain '..' segments")
    if parts[-1] in ("", "."):
        raise ValueError(f"{name} must name a file")
    return Path(raw)


def _safe_default_path(rel: str) -> Path | None:
    try:
        return _resolve_home() / rel
    except (OSError, ValueError):
        return None


DEFAULT_CONFIG: Path | None = _safe_default_path(".config/bottom/bottom.toml")
# The fork's schema: it knows processes.split_command, upstream's does not.
DEFAULT_SCHEMA: Path | None = _safe_default_path("src/bottom/schema/nightly/bottom.json")


# --- Safe regular-file I/O ---


def _read_regular_file_text(path: Path, *, max_bytes: int) -> str:
    validated = _validate_path_arg(os.fspath(path), "path")
    fd = os.open(str(validated), _OPEN_NOFOLLOW_RO)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"not a regular file: {_format_diagnostic(str(validated))}")
        if st.st_size > max_bytes:
            raise ValueError(f"file exceeds size limit ({max_bytes} bytes)")
        chunks: list[bytes] = []
        total = 0
        while True:
            to_read = min(_COPY_CHUNK, (max_bytes - total) + 1)
            try:
                chunk = os.read(fd, to_read)
            except InterruptedError:
                continue
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError(f"file exceeds size limit ({max_bytes} bytes)")
            chunks.append(chunk)
        raw_bytes = b"".join(chunks)
    finally:
        os.close(fd)
    return raw_bytes.decode("utf-8", errors="strict")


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
    max_bytes: int = MAX_JSON_BYTES,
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
            if j - i > MAX_FLOAT_TOKEN_LEN and ("." in raw[i:j] or "e" in raw[i:j] or "E" in raw[i:j]):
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
        if raw.startswith("NaN", i) or raw.startswith("Infinity", i) or raw.startswith("-Infinity", i):
            raise ValueError("non-finite constant in JSON")
        raise ValueError("invalid token in JSON")
    if stack:
        raise ValueError("unclosed container in JSON")
    if nodes == 0:
        raise ValueError("empty JSON input")


def _strict_json_loads(
    raw: str,
    *,
    max_bytes: int = MAX_JSON_BYTES,
    max_depth: int = MAX_JSON_DEPTH,
    max_nodes: int = MAX_JSON_NODES,
) -> Any:
    _preparse_json_gate(raw, max_bytes=max_bytes, max_depth=max_depth, max_nodes=max_nodes)
    return json.loads(
        raw,
        object_pairs_hook=_no_dup_keys,
        parse_constant=_reject_json_constant,
        parse_float=_parse_finite_float,
        parse_int=_parse_bounded_int,
    )


# --- Strict iterative O(N) TOML pre-parse gate ---


def _check_toml_unicode_escape(raw: str, i: int, width: int) -> int:
    length = len(raw)
    hx = raw[i + 1 : i + 1 + width]
    pat = _HEX4_RE if width == 4 else _HEX8_RE
    if i + 1 + width > length or not pat.match(hx):
        raise ValueError("invalid unicode escape in TOML string")
    cp = int(hx, 16)
    if 0xD800 <= cp <= 0xDFFF:
        raise ValueError("lone surrogate in TOML string")
    if cp > 0x10FFFF:
        raise ValueError("out-of-range unicode escape in TOML string")
    return i + 1 + width


def _scan_toml_basic_string(raw: str, start: int, multiline: bool) -> int:
    length = len(raw)
    i = start + (3 if multiline else 1)
    while i < length:
        ch = raw[i]
        code = ord(ch)
        if ch == "\\":
            i += 1
            if i >= length:
                raise ValueError("unterminated escape in TOML string")
            esc = raw[i]
            if esc == "u":
                i = _check_toml_unicode_escape(raw, i, 4)
                continue
            if esc == "U":
                i = _check_toml_unicode_escape(raw, i, 8)
                continue
            if multiline and esc in (" ", "\t", "\r", "\n"):
                while i < length and raw[i] in (" ", "\t"):
                    i += 1
                if i < length and raw[i] == "\r":
                    i += 1
                if i < length and raw[i] == "\n":
                    i += 1
                    while i < length and raw[i] in (" ", "\t", "\r", "\n"):
                        i += 1
                    continue
                raise ValueError("invalid line-ending backslash in TOML string")
            if esc in ("b", "t", "n", "f", "r", '"', "\\"):
                i += 1
                continue
            raise ValueError("invalid escape in TOML string")
        if ch == '"':
            if not multiline:
                return i + 1
            if raw.startswith('"""', i):
                # TOML allows up to 2 extra quotes immediately before closing """.
                qend = i
                while qend < length and raw[qend] == '"':
                    qend += 1
                if qend - i > 5:
                    raise ValueError("too many consecutive quotes in TOML multiline string")
                return qend
            i += 1
            continue
        if not multiline and ch in ("\n", "\r"):
            raise ValueError("newline in single-line TOML string")
        if code < 0x20 and ch not in ("\t", "\n", "\r") or code == 0x7F:
            raise ValueError("control character in TOML string")
        i += 1
    raise ValueError("unterminated TOML string")


def _scan_toml_literal_string(raw: str, start: int, multiline: bool) -> int:
    length = len(raw)
    i = start + (3 if multiline else 1)
    while i < length:
        ch = raw[i]
        code = ord(ch)
        if ch == "'":
            if not multiline:
                return i + 1
            if raw.startswith("'''", i):
                qend = i
                while qend < length and raw[qend] == "'":
                    qend += 1
                if qend - i > 5:
                    raise ValueError("too many consecutive quotes in TOML multiline string")
                return qend
            i += 1
            continue
        if not multiline and ch in ("\n", "\r"):
            raise ValueError("newline in single-line TOML string")
        if code < 0x20 and ch not in ("\t", "\n", "\r") or code == 0x7F:
            raise ValueError("control character in TOML string")
        i += 1
    raise ValueError("unterminated TOML string")


def _preparse_toml_gate(
    raw: str,
    *,
    max_bytes: int = MAX_TOML_BYTES,
    max_depth: int = MAX_TOML_DEPTH,
    max_nodes: int = MAX_TOML_NODES,
) -> None:
    if type(raw) is not str:
        raise ValueError("TOML input must be exact str")
    if len(raw) > max_bytes:
        raise ValueError("TOML input exceeds byte limit")
    if _LONE_SURROGATE_RE.search(raw) is not None:
        raise ValueError("TOML input contains lone surrogate")
    encoded = raw.encode("utf-8", errors="strict")
    if len(encoded) > max_bytes:
        raise ValueError("TOML input exceeds byte limit")

    length = len(raw)
    i = 0
    nodes = 0
    stack: list[str] = []
    at_line_start = True
    dotted_depth = 0
    in_key = True

    while i < length:
        ch = raw[i]
        if ch == "\n":
            at_line_start = True
            dotted_depth = 0
            in_key = not stack or stack[-1] == "{"
            i += 1
            continue
        if ch in (" ", "\t", "\r"):
            i += 1
            continue
        if ch == "#":
            nl = raw.find("\n", i + 1)
            if nl == -1:
                break
            at_line_start = True
            dotted_depth = 0
            in_key = not stack or stack[-1] == "{"
            i = nl + 1
            continue
        if ch == '"':
            nodes += 1
            if nodes > max_nodes:
                raise ValueError("TOML exceeds node limit")
            i = _scan_toml_basic_string(raw, i, raw.startswith('"""', i))
            at_line_start = False
            continue
        if ch == "'":
            nodes += 1
            if nodes > max_nodes:
                raise ValueError("TOML exceeds node limit")
            i = _scan_toml_literal_string(raw, i, raw.startswith("'''", i))
            at_line_start = False
            continue
        if at_line_start and not stack and ch == "[":
            # Table header [a.b] or array-of-tables [[a.b]].
            is_aot = raw.startswith("[[", i)
            i += 2 if is_aot else 1
            nodes += 1
            if nodes > max_nodes:
                raise ValueError("TOML exceeds node limit")
            seg_depth = 1
            while i < length:
                hc = raw[i]
                if hc == '"':
                    i = _scan_toml_basic_string(raw, i, False)
                    continue
                if hc == "'":
                    i = _scan_toml_literal_string(raw, i, False)
                    continue
                if hc == ".":
                    seg_depth += 1
                    if seg_depth > max_depth:
                        raise ValueError("TOML exceeds depth limit")
                    i += 1
                    continue
                if hc == "]":
                    if is_aot:
                        if not raw.startswith("]]", i):
                            raise ValueError("unclosed '[[' table header in TOML")
                        i += 2
                    else:
                        i += 1
                    break
                if hc == "\n":
                    raise ValueError("unclosed table header in TOML")
                i += 1
            else:
                raise ValueError("unclosed table header in TOML")
            at_line_start = False
            in_key = True
            dotted_depth = 0
            continue
        if ch == "{":
            nodes += 1
            if nodes > max_nodes:
                raise ValueError("TOML exceeds node limit")
            stack.append("{")
            if len(stack) + dotted_depth > max_depth:
                raise ValueError("TOML exceeds depth limit")
            at_line_start = False
            in_key = True
            dotted_depth = 0
            i += 1
            continue
        if ch == "[":
            nodes += 1
            if nodes > max_nodes:
                raise ValueError("TOML exceeds node limit")
            stack.append("[")
            if len(stack) + dotted_depth > max_depth:
                raise ValueError("TOML exceeds depth limit")
            at_line_start = False
            in_key = False
            i += 1
            continue
        if ch == "}":
            if not stack or stack[-1] != "{":
                raise ValueError("mismatched '}' in TOML")
            stack.pop()
            at_line_start = False
            dotted_depth = 0
            in_key = bool(stack and stack[-1] == "{")
            i += 1
            continue
        if ch == "]":
            if not stack or stack[-1] != "[":
                raise ValueError("mismatched ']' in TOML")
            stack.pop()
            at_line_start = False
            in_key = False
            i += 1
            continue
        if ch == "=":
            nodes += 1
            if nodes > max_nodes:
                raise ValueError("TOML exceeds node limit")
            at_line_start = False
            in_key = False
            dotted_depth = 0
            i += 1
            continue
        if ch == ",":
            nodes += 1
            if nodes > max_nodes:
                raise ValueError("TOML exceeds node limit")
            at_line_start = False
            dotted_depth = 0
            in_key = bool(stack and stack[-1] == "{")
            i += 1
            continue
        if ch == "." and in_key:
            dotted_depth += 1
            if len(stack) + dotted_depth > max_depth:
                raise ValueError("TOML exceeds depth limit")
            at_line_start = False
            i += 1
            continue
        if "0" <= ch <= "9":
            at_line_start = False
            j = i
            digits = 0
            # Check hex/oct/bin prefixes.
            if ch == "0" and i + 1 < length and raw[i + 1] in ("x", "o", "b"):
                j = i + 2
                while j < length and (raw[j].isalnum() or raw[j] == "_"):
                    if raw[j] != "_":
                        digits += 1
                    j += 1
                if digits > MAX_INT_DIGITS * 4:
                    raise ValueError("TOML integer exceeds maximum digit limit")
                i = j
                continue
            while j < length and (("0" <= raw[j] <= "9") or raw[j] == "_"):
                if raw[j] != "_":
                    digits += 1
                j += 1
            if digits > MAX_INT_DIGITS:
                raise ValueError("TOML integer exceeds maximum digit limit")
            if j < length and raw[j] in ("e", "E"):
                ej = j + 1
                if ej < length and raw[ej] in ("+", "-"):
                    ej += 1
                exp_start = ej
                exp_digits = 0
                while ej < length and (("0" <= raw[ej] <= "9") or raw[ej] == "_"):
                    if raw[ej] != "_":
                        exp_digits += 1
                    ej += 1
                exp_str = raw[exp_start:ej].replace("_", "").lstrip("0") or "0"
                if exp_digits > 0 and (len(exp_str) > 3 or int(exp_str) > 308):
                    raise ValueError("TOML float exponent exceeds finite limit")
                j = ej
            i = j
            continue
        at_line_start = False
        i += 1
    if stack:
        raise ValueError("unclosed container in TOML")


def _validate_parsed_toml(
    parsed: Any,
    *,
    max_depth: int = MAX_TOML_DEPTH,
    max_nodes: int = MAX_TOML_NODES,
) -> dict[str, Any]:
    if type(parsed) is not dict:
        raise ValueError("TOML root must be a table")
    stack: list[tuple[Any, int]] = [(parsed, 0)]
    nodes = 0
    while stack:
        node, depth = stack.pop()
        nodes += 1
        if nodes > max_nodes:
            raise ValueError("TOML exceeds node limit")
        if depth > max_depth:
            raise ValueError("TOML exceeds depth limit")
        t = type(node)
        if t is dict:
            for k, v in node.items():
                if type(k) is not str:
                    raise ValueError("TOML key must be exact str")
                if _LONE_SURROGATE_RE.search(k) is not None:
                    raise ValueError("TOML key contains lone surrogate")
                stack.append((v, depth + 1))
        elif t is list:
            for item in node:
                stack.append((item, depth + 1))
        elif t is float:
            if not math.isfinite(node):
                raise ValueError("non-finite float in TOML")
        elif t is int:
            if node.bit_length() > 216 or len(str(abs(node))) > MAX_INT_DIGITS:
                raise ValueError("TOML integer exceeds maximum digit limit")
        elif t is str:
            if _LONE_SURROGATE_RE.search(node) is not None:
                raise ValueError("TOML string contains lone surrogate")
        elif t is bool or t in (datetime.datetime, datetime.date, datetime.time):
            continue
        else:
            raise ValueError("unsupported value type in TOML")
    return parsed


def _strict_toml_loads(
    raw: str,
    *,
    max_bytes: int = MAX_TOML_BYTES,
    max_depth: int = MAX_TOML_DEPTH,
    max_nodes: int = MAX_TOML_NODES,
) -> dict[str, Any]:
    if tomllib is None:
        raise ValueError("TOML parser unavailable (requires Python 3.11+ tomllib or tomli)")
    _preparse_toml_gate(raw, max_bytes=max_bytes, max_depth=max_depth, max_nodes=max_nodes)
    parsed = tomllib.loads(raw)
    return _validate_parsed_toml(parsed, max_depth=max_depth, max_nodes=max_nodes)


# --- Schema strictness and error formatting ---


def make_strict(node: Any) -> None:
    """Iteratively add additionalProperties=false to every schema object with properties."""
    stack: list[tuple[Any, int]] = [(node, 0)]
    seen: set[int] = set()
    nodes = 0
    while stack:
        current, depth = stack.pop()
        if depth > MAX_JSON_DEPTH:
            raise ValueError("schema exceeds depth limit")
        nodes += 1
        if nodes > MAX_JSON_NODES:
            raise ValueError("schema exceeds node limit")
        cur_type = type(current)
        if cur_type is dict:
            cid = id(current)
            if cid in seen:
                continue
            seen.add(cid)
            if (
                "properties" in current
                and type(current["properties"]) is dict
                and "additionalProperties" not in current
            ):
                current["additionalProperties"] = False
            for value in current.values():
                if type(value) is dict or type(value) is list:
                    stack.append((value, depth + 1))
        elif cur_type is list:
            cid = id(current)
            if cid in seen:
                continue
            seen.add(cid)
            for value in current:
                if type(value) is dict or type(value) is list:
                    stack.append((value, depth + 1))


def where(error: Any) -> str:
    raw = ".".join(str(p) for p in error.absolute_path) or "(top level)"
    return _format_diagnostic(raw)


def describe(error: Any) -> str:
    if error.validator == "additionalProperties" and type(error.instance) is dict:
        schema = error.schema if type(error.schema) is dict else {}
        props = schema.get("properties")
        known_raw: list[Any] = list(props.keys()) if type(props) is dict else []
        known_set = set(known_raw)
        known_suggest: list[str] = (
            [k for k in known_raw if type(k) is str and len(k) <= MAX_SUGGEST_KEY_LEN]
            if len(known_raw) <= MAX_SUGGEST_KNOWN
            else []
        )
        unknown_all = sorted((k for k in error.instance if k not in known_set), key=str)
        lines: list[str] = []
        for key in unknown_all[:MAX_UNKNOWN_KEYS]:
            hint = ""
            if type(key) is str and len(key) <= MAX_SUGGEST_KEY_LEN and known_suggest:
                near = difflib.get_close_matches(key, known_suggest, n=1)
                if near:
                    hint = f" (did you mean '{_format_diagnostic(near[0])}'?)"
            safe_key = _format_diagnostic(key)
            lines.append(f"unknown key '{safe_key}'{hint}")
        extra = len(unknown_all) - MAX_UNKNOWN_KEYS
        if extra > 0:
            lines.append(f"... ({extra} more unknown keys)")
        return _format_diagnostic("; ".join(lines))
    msg = error.message if type(error.message) is str else str(error.message)
    return _format_diagnostic(msg)


def leaves(error: Any) -> Iterator[Any]:
    """Iteratively expand anyOf/oneOf into the errors of the branch that got furthest,
    so a bad key inside `processes` is reported as that key, not as 'not valid under
    any of the given schemas'."""
    stack: list[tuple[Any, int]] = [(error, 0)]
    seen: set[int] = set()
    yielded = 0
    while stack:
        current, depth = stack.pop()
        if yielded >= MAX_ERROR_COUNT:
            return
        cid = id(current)
        if cid in seen:
            continue
        seen.add(cid)
        ctx = getattr(current, "context", None)
        if not ctx or depth >= MAX_ERROR_DEPTH:
            yielded += 1
            yield current
            continue
        ctx_list = [sub for sub in ctx if getattr(sub, "schema_path", None)]
        if not ctx_list:
            yielded += 1
            yield current
            continue
        deepest = max(ctx_list, key=lambda e: len(e.absolute_path))
        branch = deepest.schema_path[0]
        matched = [sub for sub in ctx_list if sub.schema_path[0] == branch]
        for sub in reversed(matched):
            stack.append((sub, depth + 1))


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("config", nargs="?", type=str, default=None)
    parser.add_argument("--schema", type=str, default=None)
    args = parser.parse_args(argv)

    try:
        if args.config is None:
            config_path = _resolve_home() / ".config/bottom/bottom.toml"
        else:
            config_path = _validate_path_arg(args.config, "config")
        if args.schema is None:
            schema_path = _resolve_home() / "src/bottom/schema/nightly/bottom.json"
        else:
            schema_path = _validate_path_arg(args.schema, "--schema")

        schema_text = _read_regular_file_text(schema_path, max_bytes=MAX_JSON_BYTES)
        config_text = _read_regular_file_text(config_path, max_bytes=MAX_TOML_BYTES)
        schema = _strict_json_loads(schema_text, max_bytes=MAX_JSON_BYTES)
        if type(schema) is not dict and type(schema) is not bool:
            raise ValueError("schema must be a JSON object or boolean")
        config = _strict_toml_loads(config_text, max_bytes=MAX_TOML_BYTES)
        make_strict(schema)
        validator = validator_for(schema)(schema)
    except (OSError, ValueError, SchemaError) as exc:
        print(f"cannot read input: {_format_diagnostic(exc)}", file=sys.stderr)
        return 2

    errors: list[Any] = []
    for err in validator.iter_errors(config):
        for leaf in leaves(err):
            errors.append(leaf)
            if len(errors) >= MAX_ERROR_COUNT:
                break
        if len(errors) >= MAX_ERROR_COUNT:
            break
    errors.sort(key=lambda e: [str(p) for p in e.absolute_path])
    safe_config = _format_diagnostic(str(config_path))
    if not errors:
        print(f"ok: {safe_config}")
        return 0
    for error in errors:
        print(f"{safe_config}: {where(error)}: {describe(error)}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
