#!/usr/bin/env python3
"""Start bottom in a private tmux server with a config, print what it drew.

    preview.py [--config FILE] [--bin PATH] [--width N] [--height N]
               [--keys KEYS] [--seconds S] [-- EXTRA_BTM_ARGS...]

Defaults: the fork build ~/.local/bin/btm-mt, ~/.config/bottom/bottom.toml,
140x30, process widget expanded (`-e --default_widget_type proc`), 4 s.
--keys is sent after startup (e.g. `t` for tree mode, `P` for name/command);
letters only, no Enter.

It uses its own tmux server (own socket, no user tmux config), so the user's
tmux sessions are never touched, and kills that server when done. The config
must already exist and parse as TOML: bottom writes a default config to any
`-C` path it cannot read, so a mistyped path would create or overwrite a file.
"""

from __future__ import annotations

import argparse
import datetime
import math
import os
import re
import selectors
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
import unicodedata
from collections.abc import Mapping, Sequence
from pathlib import Path
from re import Match, Pattern
from typing import Any

try:
    import tomllib
except ImportError:  # pragma: no cover - Python < 3.11
    try:
        import tomli as tomllib
    except ImportError:
        tomllib = None

REDACTED = "[REDACTED]"

MAX_TOML_BYTES = 1 * 1024 * 1024
MAX_TOML_DEPTH = 32
MAX_TOML_NODES = 10000
MAX_INT_DIGITS = 64
MAX_FLOAT_TOKEN_LEN = 128
MAX_PATH_BYTES = 4096
MAX_ARG_BYTES = 4096
MAX_EXTRA_ARGS = 64
MAX_KEYS_LEN = 64
MAX_TERM_WIDTH = 1000
MAX_TERM_HEIGHT = 500
MAX_TIMEOUT_SECONDS = 600.0
DEFAULT_TMUX_TIMEOUT = 30.0
KILL_TMUX_TIMEOUT = 5.0
MAX_SUBPROCESS_OUTPUT_BYTES = 2 * 1024 * 1024
MAX_DIAG_CHARS = 2048
_COPY_CHUNK = 65536
_KILL_GRACE_SECONDS = 0.5
_WAIT_AFTER_KILL_SECONDS = 1.0

_OPEN_NOFOLLOW_RO = (
    os.O_RDONLY
    | getattr(os, "O_NOFOLLOW", 0)
    | getattr(os, "O_NONBLOCK", 0)
    | getattr(os, "O_CLOEXEC", 0)
)

_ENV_ALLOWLIST: tuple[str, ...] = (
    "HOME",
    "PATH",
    "TMPDIR",
    "TERM",
    "COLORTERM",
    "NO_COLOR",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TZ",
    "XDG_CONFIG_HOME",
    "XDG_CACHE_HOME",
    "XDG_STATE_HOME",
    "XDG_DATA_HOME",
)
_PATH_ENV_KEYS: frozenset[str] = frozenset(
    {
        "TMPDIR",
        "XDG_CONFIG_HOME",
        "XDG_CACHE_HOME",
        "XDG_STATE_HOME",
        "XDG_DATA_HOME",
    }
)

_CTRL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_FORBIDDEN_UNICODE_CATEGORIES: frozenset[str] = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})
_NON_ASCII_STRIP_CATEGORIES: frozenset[str] = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})
_LONE_SURROGATE_RE = re.compile(r"[\ud800-\udfff]")
_HEX4_RE = re.compile(r"\A[0-9A-Fa-f]{4}\Z")
_HEX8_RE = re.compile(r"\A[0-9A-Fa-f]{8}\Z")
_CLI_INT_RE = re.compile(r"\A[0-9]+\Z")
_CLI_FLOAT_RE = re.compile(r"\A(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]{1,3})?\Z")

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
    r"(?P<name>" + "|".join(re.escape(h) for h in _SENSITIVE_HEADERS) + r")"
    r'(?P<q2>\\"|["\'])?'
    r"[ \t]*:[ \t]*"
)
_HDR_START_RE = re.compile(_HDR_FAST_RE.pattern, re.IGNORECASE)
_ANY_HEADER_LINE_RE = re.compile(r"\A[A-Za-z][A-Za-z0-9_-]*:[ \t]+")

_AUTH_SCHEME_RE = re.compile(
    r"(?<![A-Za-z0-9_-])"
    r"(?P<scheme>AWS4-HMAC-SHA256|Bearer|Basic|Digest|Hawk|Token|X-Api-Key|Api[-_]?Key)"
    r"(?P<ws>[ \t]*(?:\n[ \t]+)|[ \t]+)",
    re.IGNORECASE,
)
_API_KEY_BENIGN_WORDS: frozenset[str] = frozenset(
    {
        "auth",
        "authentication",
        "authorization",
        "check",
        "config",
        "configuration",
        "denied",
        "error",
        "expired",
        "failed",
        "failure",
        "format",
        "found",
        "header",
        "info",
        "invalid",
        "is",
        "missing",
        "not",
        "provided",
        "rejected",
        "required",
        "set",
        "setup",
        "test",
        "usage",
        "value",
        "was",
    }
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
    "api-key": _API_KEY_BENIGN_WORDS,
    "api_key": _API_KEY_BENIGN_WORDS,
    "apikey": _API_KEY_BENIGN_WORDS,
    "x-api-key": _API_KEY_BENIGN_WORDS,
}
_SMUG_BENIGN_WORDS: frozenset[str] = frozenset(
    {
        "a",
        "an",
        "and",
        "at",
        "auth",
        "authentication",
        "authorization",
        "by",
        "call",
        "check",
        "code",
        "config",
        "denied",
        "during",
        "error",
        "expired",
        "fail",
        "failed",
        "failure",
        "for",
        "forbidden",
        "from",
        "header",
        "in",
        "info",
        "invalid",
        "is",
        "missing",
        "mode",
        "next",
        "not",
        "of",
        "ok",
        "on",
        "or",
        "rejected",
        "request",
        "required",
        "response",
        "retry",
        "server",
        "set",
        "status",
        "the",
        "timeout",
        "to",
        "unauthorized",
        "using",
        "value",
        "was",
        "when",
        "while",
        "with",
    }
)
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
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-.%"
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
_PREV_CMD_WORD_RE = re.compile(r"([A-Za-z0-9_.-]+)[ \t]+$")

_SLACK_WEBHOOK_RE = re.compile(
    r"(https?(?::\\?/\\?/|%3a%2f%2f)hooks\.slack\.com(?:\\?/|%2f)(?:services|workflows|triggers)(?:\\?/|%2f))[A-Za-z0-9_/%\\-]{10,}",
    re.IGNORECASE,
)
_DISCORD_WEBHOOK_RE = re.compile(
    r"(https?(?::\\?/\\?/|%(?:25)?3a%(?:25)?2f%(?:25)?2f)"
    r"(?:(?:ptb|canary)\.)?discord(?:app)?\.com"
    r"(?:\\?/|%(?:25)?2f)api"
    r"(?:(?:\\?/|%(?:25)?2f)v[0-9]+)?"
    r"(?:\\?/|%(?:25)?2f)webhooks"
    r"(?:\\?/|%(?:25)?2f))"
    r"[0-9]{6,22}(?:\\?/|%(?:25)?2f)[A-Za-z0-9_-]{12,}",
    re.IGNORECASE,
)
_PREFIXED_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9])(?:"
    r"github_pat_[A-Za-z0-9_]{10,}"
    r"|gh[pousr]_[A-Za-z0-9_]{10,}"
    r"|sk-(?:proj|ant|svcacct|admin)-[A-Za-z0-9_-]{10,}"
    r"|sk-[A-Za-z0-9_-]{16,}"
    r"|[sr]k_(?:live|test)_[A-Za-z0-9]{10,}"
    r"|xai-[A-Za-z0-9_-]{12,}"
    r"|glpat-[A-Za-z0-9._-]{10,}"
    r"|ya29\.[A-Za-z0-9._-]{12,}"
    r"|hf_[A-Za-z0-9]{12,}"
    r"|npm_[A-Za-z0-9]{12,}"
    r"|pypi-(?:AgE[A-Za-z0-9_-]{8,}|[A-Za-z0-9_-]{16,})"
    r"|SG\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"
    r"|xox[baprs]-[A-Za-z0-9-]{10,}"
    r"|xapp-1-[A-Za-z0-9-]{10,}"
    r"|AIza[0-9A-Za-z_-]{30,}"
    r"|mfa\.[A-Za-z0-9_-]{20,}"
    r"|(?:AKIA|ASIA|ABIA|ACCA|AIDA|AROA|AIPA|ANPA|ANVA)[0-9A-Z]{16}(?![A-Za-z0-9])"
    r")"
)
_DER_KEY_RE = re.compile(
    r"(?<![A-Za-z0-9+/])(?:MII[BCEFGJ]|MHcCAQEE)[A-Za-z0-9+/=_-]{40,}(?![A-Za-z0-9+/=])"
    r"|(?<![0-9A-Fa-f])308[12][0-9A-Fa-f]{4}02010[01][0-9A-Fa-f]{40,}(?![0-9A-Fa-f])"
)
_DOTTED_RUN_RE = re.compile(r"[A-Za-z0-9_.-]{20,}")
_JWT_PART_RE = re.compile(r"\AeyJ[A-Za-z0-9_-]{6,}\Z")
_B64U_RE = re.compile(r"\A[A-Za-z0-9_-]{6,}\Z")
_DISCORD_P1_RE = re.compile(r"\A[MNO][A-Za-z0-9_-]{18,32}\Z")
_DISCORD_P2_RE = re.compile(r"\A[A-Za-z0-9_-]{5,8}\Z")
_DISCORD_P3_RE = re.compile(r"\A[A-Za-z0-9_-]{24,}\Z")
_RED_BRACKET_RE = re.compile(r"(\[+)(REDACTED)(\]+)")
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
    begin_finder = _LiteralFinder(text, "-----BEGIN ")
    end_finder = _LiteralFinder(text, "-----END ")
    dash_finder = _LiteralFinder(text, "-----")
    putty_finder = _LiteralFinder(text, "PuTTY-User-Key-File-")
    while pos < length:
        idx_pem = begin_finder.next_from(pos)
        idx_putty = putty_finder.next_from(pos)
        if idx_pem == -1 and idx_putty == -1:
            out.append(text[pos:])
            break
        if idx_putty != -1 and (idx_pem == -1 or idx_putty < idx_pem):
            out.append(text[pos:idx_putty])
            out.append(REDACTED)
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
        end_hdr = dash_finder.next_from(idx_pem + 11)
        if end_hdr == -1:
            out.append(text[pos:])
            break
        if end_hdr - idx_pem > 80:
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
            eidx = end_finder.next_from(search)
            if eidx == -1:
                break
            eend = dash_finder.next_from(eidx + 9)
            if eend == -1:
                break
            if eend - eidx > 80:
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
    """Find closing quote delim ('\"', \"'\", or '\\\\\"'), skipping escaped ones."""
    length = len(text)
    dlen = len(delim)
    scan = start
    while scan < length:
        idx = finder.next_from(scan)
        if idx == -1:
            return -1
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
    """Consume a token up to stop_finder while keeping balanced '[...]'."""
    length = len(text)
    depth = 0
    pos = start
    while pos < length:
        sm = stop_finder.next_from(pos)
        raw_end = length if sm is None else sm.start()
        chunk = text[pos:raw_end]
        if "[" not in chunk and "]" not in chunk:
            if sm is None or text[raw_end] != "]" or depth == 0:
                return raw_end
            depth -= 1
            pos = raw_end + 1
            continue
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


def _is_smuggled_tail_token(
    nxt_tok: str,
    *,
    exact_red: bool,
    full_text: str,
    tok_start: int,
) -> bool:
    """Return True if nxt_tok following [REDACTED] looks like a smuggled secret."""
    if not nxt_tok or nxt_tok.startswith(("-", "/")):
        return False
    if ":" in nxt_tok or "//" in nxt_tok:
        return False
    if "=" in nxt_tok and nxt_tok.rstrip("=") != nxt_tok.replace("=", ""):
        return False
    if _ENC_RED_EXACT_RE.match(nxt_tok) is not None:
        return False
    if _AUTH_SCHEME_RE.match(full_text, tok_start) is not None:
        return False
    low = nxt_tok.lower()
    if low in _SMUG_BENIGN_WORDS or low.startswith("http/"):
        return False
    if not exact_red:
        return True
    if len(nxt_tok) < 6:
        return False
    has_digit = False
    has_lower = False
    has_upper_after_first = False
    has_token_sym = False
    has_alpha = False
    all_digits = True
    all_upper = True
    for idx, ch in enumerate(nxt_tok):
        if "0" <= ch <= "9":
            has_digit = True
            all_upper = False
        elif "a" <= ch <= "z":
            has_alpha = True
            has_lower = True
            all_digits = False
            all_upper = False
        elif "A" <= ch <= "Z":
            has_alpha = True
            all_digits = False
            if idx > 0:
                has_upper_after_first = True
        elif ch in ("_", "+", "/", "="):
            has_token_sym = True
            all_digits = False
            all_upper = False
        else:
            all_digits = False
            all_upper = False
    if has_alpha and has_digit:
        return True
    if has_lower and has_upper_after_first:
        return True
    if has_token_sym and (has_alpha or has_digit) and len(nxt_tok) >= 8:
        return True
    if all_digits and len(nxt_tok) >= 6:
        return True
    return all_upper and len(nxt_tok) >= 12


def _consume_kv_pair_list(text: str, start: int) -> int:
    """Linear O(N) consumer for comma-separated Auth header k=v lists."""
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
        if q2 and q1 != q2:
            out.append(text[pos : m.end()])
            pos = m.end()
            m = hdr_re.search(scan_text, pos)
            continue
        val_start = m.end()
        out.append(text[pos:val_start])
        if val_start >= length:
            pos = val_start
            break
        if q1 and not q2:
            qf = jeq_finder if q1 == '\\"' else (dq_finder if q1 == '"' else sq_finder)
            end = _find_closing_quote(text, val_start, q1, qf)
            nl = nl_finder.next_from(val_start)
            if end != -1 and (nl == -1 or end < nl):
                if end > val_start:
                    out.append(REDACTED)
                pos = end
                m = hdr_re.search(scan_text, pos)
                continue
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
        and "api-key" not in low
        and "apikey" not in low
        and "api_key" not in low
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
            and not _ENC_RED_PREFIX_RE.match(tok)
            and (
                len(tok) < 8
                or not (len(tok) >= 16 or _TOKEN_VALUE_HINT_RE.search(tok) is not None)
            )
        ):
            out.append(text[pos:end])
            pos = end
            m = _AUTH_SCHEME_RE.search(text, pos)
            continue
        if _ENC_RED_PREFIX_RE.match(tok):
            exact_red = _ENC_RED_EXACT_RE.match(tok) is not None
            scan = end
            if scan < length and text[scan] in (" ", "\t"):
                nxt_start = scan + 1
                while nxt_start < length and text[nxt_start] in (" ", "\t"):
                    nxt_start += 1
                if nxt_start < length:
                    nxt_end = _consume_token_with_brackets(text, nxt_start, stop_finder)
                    if nxt_end > nxt_start:
                        nxt_tok = text[nxt_start:nxt_end]
                        if _is_smuggled_tail_token(
                            nxt_tok,
                            exact_red=exact_red,
                            full_text=text,
                            tok_start=nxt_start,
                        ):
                            end = nxt_end
        out.append(text[pos:val_start])
        out.append(REDACTED)
        pos = end
        m = _AUTH_SCHEME_RE.search(text, pos)
    out.append(text[pos:])
    return "".join(out)


def _find_last_at_in_authority(seg: str, start: int) -> tuple[int, int] | None:
    """Single-pass scan after '//' returning the last '@'/'%40'/'%2540' in authority."""
    length = len(seg)
    i = start
    last_at: tuple[int, int] | None = None
    seen_colon = False
    colon_digit_count = 0
    colon_non_digit = False
    seg_has_non_slash = False
    seg_starts_redacted = (
        start < length
        and seg[start] == "["
        and _ENC_RED_PREFIX_RE.match(seg, start) is not None
    )
    while i < length:
        ch = seg[i]
        if ch == "@":
            last_at = (i, i + 1)
            seen_colon = False
            colon_digit_count = 0
            colon_non_digit = False
            seg_has_non_slash = False
            i += 1
            seg_starts_redacted = (
                i < length
                and seg[i] == "["
                and _ENC_RED_PREFIX_RE.match(seg, i) is not None
            )
            continue
        if ch == "%":
            am = _AT_MARKER_RE.match(seg, i)
            if am is not None:
                last_at = (i, am.end())
                seen_colon = False
                colon_digit_count = 0
                colon_non_digit = False
                seg_has_non_slash = False
                i = am.end()
                seg_starts_redacted = (
                    i < length
                    and seg[i] == "["
                    and _ENC_RED_PREFIX_RE.match(seg, i) is not None
                )
                continue
            cm = _COLON_MARKER_RE.match(seg, i)
            if cm is not None:
                seen_colon = True
                colon_digit_count = 0
                colon_non_digit = False
                seg_has_non_slash = True
                i = cm.end()
                continue
            sm = _ENC_SLASH_RE.match(seg, i)
            if sm is not None:
                can_pass = (
                    not seg_has_non_slash
                    or seg_starts_redacted
                    or (seen_colon and (colon_non_digit or colon_digit_count == 0))
                )
                if not can_pass:
                    break
                if seen_colon:
                    colon_non_digit = True
                i = sm.end()
                continue
            seg_has_non_slash = True
            if seen_colon:
                colon_non_digit = True
            i += 1
            continue
        if ch == ":":
            seen_colon = True
            colon_digit_count = 0
            colon_non_digit = False
            seg_has_non_slash = True
            i += 1
            continue
        if ch == "/":
            can_pass = (
                not seg_has_non_slash
                or seg_starts_redacted
                or (seen_colon and (colon_non_digit or colon_digit_count == 0))
            )
            if not can_pass:
                break
            if seen_colon:
                colon_non_digit = True
            i += 1
            continue
        if ch == "\\" and i + 2 < length and seg[i + 1] == "\\" and seg[i + 2] == "/":
            can_pass = (
                not seg_has_non_slash
                or seg_starts_redacted
                or (seen_colon and (colon_non_digit or colon_digit_count == 0))
            )
            if not can_pass:
                break
            if seen_colon:
                colon_non_digit = True
            i += 3
            continue
        if ch == "\\" and i + 1 < length and seg[i + 1] == "/":
            can_pass = (
                not seg_has_non_slash
                or seg_starts_redacted
                or (seen_colon and (colon_non_digit or colon_digit_count == 0))
            )
            if not can_pass:
                break
            if seen_colon:
                colon_non_digit = True
            i += 2
            continue
        seg_has_non_slash = True
        if seen_colon:
            if "0" <= ch <= "9":
                colon_digit_count += 1
            else:
                colon_non_digit = True
        i += 1
    return last_at


def _rewrite_uri_segment(seg: str) -> str:
    if "@" not in seg and "%" not in seg:
        return seg
    if _AT_MARKER_RE.search(seg) is None:
        return seg
    dbl = _DBL_SLASH_RE.search(seg)
    if dbl is not None:
        dbl_start = dbl.start()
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
    has_inner_at = _AT_MARKER_RE.search(cred) is not None
    if not has_colon and not is_red_smug and not has_inner_at:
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
    if "@" not in text:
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
        dbl = _DBL_SLASH_RE.search(tok) if ("/" in tok or "%" in tok) else None
        if dbl is not None and i + 1 < n_tok:
            after_dbl = tok[dbl.end() :]
            tok_has_at = _AT_MARKER_RE.search(tok, dbl.end()) is not None
            starts_red = (not after_dbl) or (_ENC_RED_PREFIX_RE.match(after_dbl) is not None)
            if not tok_has_at and starts_red:
                first_cand = matches[i + 1].group(0)
                valid_smug = bool(after_dbl) or (_ENC_RED_PREFIX_RE.match(first_cand) is not None)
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
        lambda m: "_" if m.group(0).endswith("5f") else "-",
        low,
    )


def _extract_kv_key(text: str, op_start: int) -> tuple[int, str, bool, str] | None:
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
        prev_ch = text[name_start - 1]
        if prev_ch in ("?", "&", "#", ";"):
            has_q_prefix = True
        elif prev_ch in "0123456789abcdefABCDEF":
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
    enclosing_q = q1 if (q1 and not q2) else ""
    return name_start, matched_key, has_q_prefix, enclosing_q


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
        name_start, norm, has_q_prefix, enclosing_q = info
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
        if text[val_start] == "\\" and text.startswith('\\"', val_start):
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
            if enclosing_q:
                qf = (
                    jeq_finder
                    if enclosing_q == '\\"'
                    else (dq_finder if enclosing_q == '"' else sq_finder)
                )
                end = _find_closing_quote(text, val_start, enclosing_q, qf)
                nl = nl_finder.next_from(val_start)
                if end != -1 and (nl == -1 or end < nl):
                    if end > val_start:
                        out.append(REDACTED)
                    pos = end
                    m = kv_re.search(scan_text, pos)
                    continue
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
            if (
                line_val
                and line_val[0] in ("|", ">")
                and _YAML_BLOCK_RE.match(line_val + ("\n" if nl != -1 else ""))
            ):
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
        if end < length and text[end] in (" ", "\t"):
            val_core = val
            has_dbl_prefix = False
            if val_core.startswith("//"):
                val_core = val_core[2:]
                has_dbl_prefix = True
            elif val_core.startswith("\\/\\/"):
                val_core = val_core[4:]
                has_dbl_prefix = True
            elif val_core.startswith("\\\\/\\\\/"):
                val_core = val_core[6:]
                has_dbl_prefix = True
            elif val_core.startswith("%"):
                dm = _DBL_SLASH_RE.match(val_core)
                if dm is not None:
                    val_core = val_core[dm.end() :]
                    has_dbl_prefix = True
            is_red_val = bool(val_core) and _ENC_RED_PREFIX_RE.match(val_core) is not None
            is_exact_red = not has_dbl_prefix and _ENC_RED_EXACT_RE.match(val) is not None
            if is_red_val or (has_dbl_prefix and not val_core):
                scan_end = end
                exact_for_tail = is_exact_red
                if has_dbl_prefix and not val_core:
                    s1 = scan_end + 1
                    while s1 < length and text[s1] in (" ", "\t"):
                        s1 += 1
                    if s1 < length:
                        sm1 = stop_finder.next_from(s1)
                        e1 = length if sm1 is None else sm1.start()
                        tok1 = text[s1:e1]
                        if _ENC_RED_PREFIX_RE.match(tok1):
                            scan_end = e1
                            exact_for_tail = False
                            is_red_val = True
                if is_red_val and scan_end < length and text[scan_end] in (" ", "\t"):
                    nxt_start = scan_end + 1
                    while nxt_start < length and text[nxt_start] in (" ", "\t"):
                        nxt_start += 1
                    if nxt_start < length:
                        sm2 = stop_finder.next_from(nxt_start)
                        nxt_end = length if sm2 is None else sm2.start()
                        while (
                            nxt_end > nxt_start
                            and text[nxt_end - 1] == ")"
                            and "(" not in text[nxt_start:nxt_end]
                        ):
                            nxt_end -= 1
                        nxt_tok = text[nxt_start:nxt_end]
                        if _is_smuggled_tail_token(
                            nxt_tok,
                            exact_red=exact_for_tail,
                            full_text=text,
                            tok_start=nxt_start,
                        ):
                            scan_end = nxt_end
                end = scan_end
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
    if val_start < len(text):
        ch = text[val_start]
        if ch == "\\" and text.startswith('\\"', val_start):
            end = _find_closing_quote(text, val_start + 2, '\\"', jeq_finder)
            if end != -1:
                return '\\"', '\\"', end + 2
        elif ch == '"' or ch == "'":
            qf = dq_finder if ch == '"' else sq_finder
            end = _find_closing_quote(text, val_start + 1, ch, qf)
            if end != -1:
                return ch, ch, end + 1
    end = _consume_token_with_brackets(text, val_start, stop_finder)
    return "", "", end


def _redact_cli_flags(text: str) -> str:
    if "-" not in text:
        return text
    stop_finder = _NeedleFinder(text, _CRED_TOKEN_STOP_RE)
    dq_finder = _LiteralFinder(text, '"')
    sq_finder = _LiteralFinder(text, "'")
    jeq_finder = _LiteralFinder(text, '\\"')
    length = len(text)

    if "--" in text and _CLI_FLAG_RE.search(text) is not None:
        out: list[str] = []
        pos = 0
        m = _CLI_FLAG_RE.search(text, pos)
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
                    if (
                        tok[0] == "["
                        and _ENC_RED_PREFIX_RE.match(tok)
                        and end < length
                        and text[end] in (" ", "\t")
                    ):
                        exact_red = _ENC_RED_EXACT_RE.match(tok) is not None
                        nxt_start = end + 1
                        while nxt_start < length and text[nxt_start] in (" ", "\t"):
                            nxt_start += 1
                        if nxt_start < length:
                            nxt_end = _consume_token_with_brackets(text, nxt_start, stop_finder)
                            nxt_tok = text[nxt_start:nxt_end]
                            if _is_smuggled_tail_token(
                                nxt_tok,
                                exact_red=exact_red,
                                full_text=text,
                                tok_start=nxt_start,
                            ):
                                end = nxt_end
                    out.append(REDACTED)
                    pos = end
            m = _CLI_FLAG_RE.search(text, pos)
        out.append(text[pos:])
        text = "".join(out)
        length = len(text)
        stop_finder = _NeedleFinder(text, _CRED_TOKEN_STOP_RE)
        dq_finder = _LiteralFinder(text, '"')
        sq_finder = _LiteralFinder(text, "'")
        jeq_finder = _LiteralFinder(text, '\\"')

    low = text.lower()
    has_cred_cmd = "curl" in low or "wget" in low
    if (
        "--proxy-user" in low
        or ":" in text
        or "redacted" in low
        or has_cred_cmd
    ) and _CLI_USER_FLAG_RE.search(text) is not None:
        out = []
        pos = 0
        m = _CLI_USER_FLAG_RE.search(text, pos)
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
            elif ":" in inner or (
                bool(inner) and inner[0] == "[" and _ENC_RED_PREFIX_RE.match(inner) is not None
            ):
                should_redact = True
            elif (
                has_cred_cmd
                and bool(inner)
                and (long_name == "user" or (is_short and short_sep and not inner.startswith("-")))
            ):
                m_start = m.start()
                if m_start > 0 and text[m_start - 1] in (" ", "\t"):
                    prev_slice = text[max(0, m_start - 32) : m_start].rstrip(" \t")
                    if len(prev_slice) >= 4 and prev_slice[-4:].lower() in _CRED_SHORT_U_CMDS:
                        prev_m = _PREV_CMD_WORD_RE.search(prev_slice + " ")
                        if prev_m is not None:
                            word = prev_m.group(1)
                            prev_cmd = word.rsplit("/", 1)[-1].lower()
                            if prev_cmd in _CRED_SHORT_U_CMDS:
                                should_redact = True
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
                if _ENC_RED_PREFIX_RE.match(inner) and end < length and text[end] in (" ", "\t"):
                    exact_red = _ENC_RED_EXACT_RE.match(inner) is not None
                    nxt_start = end + 1
                    while nxt_start < length and text[nxt_start] in (" ", "\t"):
                        nxt_start += 1
                    if nxt_start < length:
                        nxt_end = _consume_token_with_brackets(text, nxt_start, stop_finder)
                        nxt_tok = text[nxt_start:nxt_end]
                        if _is_smuggled_tail_token(
                            nxt_tok,
                            exact_red=exact_red,
                            full_text=text,
                            tok_start=nxt_start,
                        ):
                            end = nxt_end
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
    if "MII" in text or "MHcCAQEE" in text or "308" in text:
        text = _DER_KEY_RE.sub(REDACTED, text)
    if "." in text:
        text = _DOTTED_RUN_RE.sub(_redact_dotted_token, text)
    return text


def _collapse_red_brackets(m: Match[str]) -> str:
    left, word, right = m.group(1), m.group(2), m.group(3)
    trim = min(len(left), len(right)) - 1
    if trim <= 0:
        return m.group(0)
    return left[trim:] + word + right[trim:]


def _collapse_redacted(text: str) -> str:
    if "[[REDACTED]]" in text:
        text = _RED_BRACKET_RE.sub(_collapse_red_brackets, text)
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
    cut = max(0, max_chars - 3)
    tail = cleaned.rfind(REDACTED, max(0, cut - len(REDACTED)), cut)
    if tail != -1 and tail + len(REDACTED) > cut:
        cut = tail
    return cleaned[:cut] + "..."


# --- Validation and safe I/O ---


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
    max_bytes: int = MAX_ARG_BYTES,
) -> str:
    if type(value) is not str:
        raise ValueError(f"{name} must be exact str")
    if not allow_empty and not value:
        raise ValueError(f"{name} must not be empty")
    if require_trimmed and value != value.strip():
        raise ValueError(f"{name} must not have leading or trailing whitespace")
    if _has_forbidden_char(value):
        raise ValueError(f"{name} contains forbidden control or format characters")
    if len(value.encode("utf-8", errors="strict")) > max_bytes:
        raise ValueError(f"{name} exceeds byte limit")
    return value


def _validate_home(home: object) -> Path:
    raw = _require_exact_str(home, "HOME", allow_empty=False, max_bytes=MAX_PATH_BYTES)
    if not os.path.isabs(raw):
        raise ValueError("HOME must be an absolute path")
    p = Path(raw)
    if ".." in p.parts:
        raise ValueError("HOME must not contain '..' segments")
    return p


def _resolve_home(source_env: Mapping[str, str]) -> Path:
    if "HOME" not in source_env:
        raise ValueError("HOME is not set")
    return _validate_home(source_env["HOME"])


def _validate_path_arg(value: object, name: str, *, require_abs: bool = False) -> Path:
    raw = _require_exact_str(value, name, allow_empty=False, max_bytes=MAX_PATH_BYTES)
    if require_abs and not os.path.isabs(raw):
        raise ValueError(f"{name} must be an absolute path")
    p = Path(raw)
    if ".." in p.parts:
        raise ValueError(f"{name} must not contain '..' segments")
    return p


def _require_exact_timeout(value: object, *, allow_zero: bool = False) -> float:
    t = type(value)
    if t is not int and t is not float:
        raise ValueError("timeout must be exact int or float")
    if t is int and value.bit_length() > 1024:
        raise ValueError("timeout exceeds finite float range")
    try:
        val = float(value)
    except OverflowError as exc:
        raise ValueError("timeout exceeds finite float range") from exc
    if not math.isfinite(val):
        raise ValueError("timeout must be finite")
    if (allow_zero and val < 0.0) or (not allow_zero and val <= 0.0):
        msg = "timeout must be non-negative" if allow_zero else "timeout must be positive"
        raise ValueError(msg)
    if val > MAX_TIMEOUT_SECONDS:
        raise ValueError(f"timeout exceeds maximum ({MAX_TIMEOUT_SECONDS}s)")
    return val


def _parse_cli_dim(raw: object, name: str, *, minimum: int, maximum: int) -> int:
    text = _require_exact_str(raw, name, allow_empty=False, max_bytes=16)
    if _CLI_INT_RE.match(text) is None:
        raise ValueError(f"{name} must be a positive integer")
    val = int(text)
    if val < minimum or val > maximum:
        raise ValueError(f"{name} must be between {minimum} and {maximum}")
    return val


def _parse_cli_seconds(raw: object) -> float:
    text = _require_exact_str(raw, "seconds", allow_empty=False, max_bytes=64)
    if _CLI_FLOAT_RE.match(text) is None:
        raise ValueError("seconds must be a finite non-negative number")
    val = float(text)
    return _require_exact_timeout(val, allow_zero=True)


def _validate_keys(raw: object) -> str:
    text = _require_exact_str(raw, "keys", allow_empty=True, require_trimmed=False, max_bytes=MAX_KEYS_LEN * 4)
    if len(text) > MAX_KEYS_LEN:
        raise ValueError(f"keys exceeds maximum length ({MAX_KEYS_LEN})")
    return text


def _validate_extra_args(extra: object) -> list[str]:
    if type(extra) is not list:
        raise ValueError("extra args must be a list")
    if len(extra) > MAX_EXTRA_ARGS:
        raise ValueError(f"too many extra args (max {MAX_EXTRA_ARGS})")
    cleaned: list[str] = []
    for idx, item in enumerate(extra):
        cleaned.append(
            _require_exact_str(item, f"extra[{idx}]", allow_empty=True, require_trimmed=False)
        )
    return cleaned


def _validate_binary_path(bin_path: Path) -> Path:
    abs_path = Path(os.path.abspath(str(bin_path)))
    _validate_path_arg(str(abs_path), "bin", require_abs=True)
    try:
        st = os.lstat(str(abs_path))
    except OSError as exc:
        raise ValueError(f"binary not found: {abs_path} ({exc})") from exc
    if stat.S_ISLNK(st.st_mode):
        raise ValueError(f"binary must not be a symlink: {abs_path}")
    if not stat.S_ISREG(st.st_mode):
        raise ValueError(f"binary is not a regular file: {abs_path}")
    if (st.st_mode & 0o111) == 0 or not os.access(str(abs_path), os.X_OK):
        raise ValueError(f"binary is not executable: {abs_path}")
    return abs_path


def _resolve_tmux_binary(clean_env: Mapping[str, str]) -> str:
    found = shutil.which("tmux", path=clean_env.get("PATH", ""))
    if found is None:
        raise ValueError("tmux not found")
    validated = _validate_path_arg(found, "tmux", require_abs=True)
    try:
        st = os.stat(str(validated))
    except OSError as exc:
        raise ValueError(f"tmux not accessible: {exc}") from exc
    if not stat.S_ISREG(st.st_mode) or (st.st_mode & 0o111) == 0 or not os.access(str(validated), os.X_OK):
        raise ValueError("tmux is not an executable regular file")
    return str(validated)


def _read_regular_file_text(path: Path, *, max_bytes: int) -> str:
    _validate_path_arg(str(path), "config")
    fd = os.open(str(path), _OPEN_NOFOLLOW_RO)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError("not a regular file")
        if st.st_nlink != 1:
            raise ValueError("config file must not be a hardlink")
        if st.st_size > max_bytes:
            raise ValueError(f"file exceeds {max_bytes} byte limit")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, _COPY_CHUNK)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError(f"file exceeds {max_bytes} byte limit")
            chunks.append(chunk)
        return b"".join(chunks).decode("utf-8", errors="strict")
    finally:
        os.close(fd)


# --- Strict iterative O(N) TOML pre-parse gate ---


def _check_toml_unicode_escape(raw: str, i: int, width: int) -> int:
    hex_str = raw[i : i + width]
    pat = _HEX4_RE if width == 4 else _HEX8_RE
    if len(hex_str) != width or pat.match(hex_str) is None:
        raise ValueError("invalid unicode escape in TOML string")
    cp = int(hex_str, 16)
    if 0xD800 <= cp <= 0xDFFF:
        raise ValueError("lone UTF-16 surrogate escape in TOML string")
    if cp > 0x10FFFF:
        raise ValueError("out-of-range unicode escape in TOML string")
    return i + width


def _scan_toml_basic_string(raw: str, start: int, multiline: bool) -> int:
    length = len(raw)
    i = start + (3 if multiline else 1)
    while i < length:
        ch = raw[i]
        if ch == "\\":
            if i + 1 >= length:
                raise ValueError("unterminated escape in TOML string")
            nxt = raw[i + 1]
            if nxt == "u":
                i = _check_toml_unicode_escape(raw, i + 2, 4)
                continue
            if nxt == "U":
                i = _check_toml_unicode_escape(raw, i + 2, 8)
                continue
            i += 2
            continue
        if ch == '"':
            if not multiline:
                return i + 1
            if raw.startswith('"""', i):
                end = i + 3
                while end < length and raw[end] == '"' and end - (i + 3) < 2:
                    end += 1
                return end
        if not multiline and ch == "\n":
            raise ValueError("unterminated TOML basic string")
        code = ord(ch)
        if 0xD800 <= code <= 0xDFFF:
            raise ValueError("lone UTF-16 surrogate in TOML string")
        if code < 0x20 and ch not in ("\t", "\n", "\r"):
            raise ValueError("control character in TOML string")
        if code == 0x7F:
            raise ValueError("control character in TOML string")
        i += 1
    raise ValueError("unterminated TOML basic string")


def _scan_toml_literal_string(raw: str, start: int, multiline: bool) -> int:
    length = len(raw)
    i = start + (3 if multiline else 1)
    while i < length:
        ch = raw[i]
        if ch == "'":
            if not multiline:
                return i + 1
            if raw.startswith("'''", i):
                end = i + 3
                while end < length and raw[end] == "'" and end - (i + 3) < 2:
                    end += 1
                return end
        if not multiline and ch == "\n":
            raise ValueError("unterminated TOML literal string")
        code = ord(ch)
        if 0xD800 <= code <= 0xDFFF:
            raise ValueError("lone UTF-16 surrogate in TOML string")
        if code < 0x20 and ch not in ("\t", "\n", "\r"):
            raise ValueError("control character in TOML string")
        if code == 0x7F:
            raise ValueError("control character in TOML string")
        i += 1
    raise ValueError("unterminated TOML literal string")


def _preparse_toml_gate(
    raw: str,
    *,
    max_bytes: int = MAX_TOML_BYTES,
    max_depth: int = MAX_TOML_DEPTH,
    max_nodes: int = MAX_TOML_NODES,
) -> None:
    if type(raw) is not str:
        raise ValueError("TOML input must be exact str")
    if _LONE_SURROGATE_RE.search(raw) is not None:
        raise ValueError("TOML contains lone UTF-16 surrogate")
    if len(raw.encode("utf-8", errors="strict")) > max_bytes:
        raise ValueError(f"TOML exceeds {max_bytes} byte limit")

    length = len(raw)
    stack: list[str] = []
    nodes = 0
    i = 0
    at_line_start = True
    in_key = True
    dotted_depth = 0

    while i < length:
        ch = raw[i]
        if ch == "\n":
            at_line_start = True
            if not stack:
                in_key = True
                dotted_depth = 0
            i += 1
            continue
        if ch in (" ", "\t", "\r"):
            i += 1
            continue
        if ch == "#":
            nl = raw.find("\n", i + 1)
            i = length if nl == -1 else nl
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
            num_start = i
            j = i
            digits = 0
            if ch == "0" and i + 1 < length and raw[i + 1] in ("x", "o", "b"):
                base_ch = raw[i + 1]
                j = i + 2
                while j < length and (raw[j].isalnum() or raw[j] == "_"):
                    if raw[j] != "_":
                        digits += 1
                    j += 1
                if j - num_start > MAX_FLOAT_TOKEN_LEN:
                    raise ValueError("TOML numeric token exceeds maximum length")
                max_base_digits = 53 if base_ch == "x" else (70 if base_ch == "o" else 212)
                if digits > max_base_digits:
                    raise ValueError("TOML integer exceeds maximum digit limit")
                i = j
                continue
            while j < length and (("0" <= raw[j] <= "9") or raw[j] == "_"):
                if raw[j] != "_":
                    digits += 1
                j += 1
            if digits > MAX_INT_DIGITS:
                raise ValueError("TOML integer exceeds maximum digit limit")
            if not in_key and j < length and raw[j] == ".":
                j += 1
                while j < length and (("0" <= raw[j] <= "9") or raw[j] == "_"):
                    j += 1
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
            if j - num_start > MAX_FLOAT_TOKEN_LEN:
                raise ValueError("TOML numeric token exceeds maximum length")
            i = j
            continue
        code = ord(ch)
        if code < 0x20 or code == 0x7F:
            raise ValueError("control character in TOML")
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


# --- Safe subprocess execution ---


def _build_clean_env(source_env: Mapping[str, str] | None = None) -> dict[str, str]:
    base = os.environ if source_env is None else source_env
    clean: dict[str, str] = {}
    if "HOME" in base:
        clean["HOME"] = str(_validate_home(base["HOME"]))
    for key in _ENV_ALLOWLIST:
        if key == "HOME" or key not in base:
            continue
        raw_val = base[key]
        if key == "PATH":
            val = _require_exact_str(raw_val, key, allow_empty=False, max_bytes=MAX_PATH_BYTES)
            for entry in val.split(os.pathsep):
                if entry and ".." in Path(entry).parts:
                    raise ValueError("PATH must not contain '..' segments")
            clean[key] = val
        elif key in _PATH_ENV_KEYS:
            clean[key] = str(_validate_path_arg(raw_val, key))
        elif key == "NO_COLOR":
            clean[key] = _require_exact_str(raw_val, key, allow_empty=True, max_bytes=64)
        else:
            clean[key] = _require_exact_str(raw_val, key, allow_empty=False, max_bytes=256)
    return clean


def _kill_process_group(proc: Any) -> None:
    pid = getattr(proc, "pid", None)
    if type(pid) is not int or pid <= 1:
        return
    try:
        os.killpg(pid, signal.SIGTERM)
    except (ProcessLookupError, PermissionError, OSError):
        return
    deadline = time.monotonic() + _KILL_GRACE_SECONDS
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            return
        time.sleep(0.02)
    try:
        os.killpg(pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError, OSError):
        pass
    try:
        proc.wait(timeout=_WAIT_AFTER_KILL_SECONDS)
    except (subprocess.TimeoutExpired, ChildProcessError, OSError):
        pass


def _run_capture(
    cmd: Sequence[str],
    *,
    timeout: float = DEFAULT_TMUX_TIMEOUT,
    env: Mapping[str, str],
    max_output_bytes: int = MAX_SUBPROCESS_OUTPUT_BYTES,
) -> tuple[int, bytes, bytes]:
    argv = list(cmd)
    if not argv:
        raise ValueError("command must not be empty")
    for idx, arg in enumerate(argv):
        _require_exact_str(arg, f"cmd[{idx}]", allow_empty=(idx > 0), require_trimmed=False)
    timeout_f = _require_exact_timeout(timeout)
    if type(max_output_bytes) is not int or max_output_bytes < 1 or max_output_bytes > MAX_SUBPROCESS_OUTPUT_BYTES:
        raise ValueError("max_output_bytes out of range")

    proc = subprocess.Popen(
        argv,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        shell=False,
        close_fds=True,
        start_new_session=True,
        env=dict(env),
    )
    deadline = time.monotonic() + timeout_f
    stdout_chunks: list[bytes] = []
    stderr_chunks: list[bytes] = []
    stdout_len = 0
    stderr_len = 0
    sel = selectors.DefaultSelector()
    try:
        if proc.stdout is not None:
            os.set_blocking(proc.stdout.fileno(), False)
            sel.register(proc.stdout, selectors.EVENT_READ, data="stdout")
        if proc.stderr is not None:
            os.set_blocking(proc.stderr.fileno(), False)
            sel.register(proc.stderr, selectors.EVENT_READ, data="stderr")

        while sel.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0.0:
                _kill_process_group(proc)
                raise subprocess.TimeoutExpired(
                    argv,
                    timeout_f,
                    output=b"".join(stdout_chunks),
                    stderr=b"".join(stderr_chunks),
                )
            events = sel.select(timeout=min(remaining, 0.25))
            if not events:
                continue
            for key, _ in events:
                tag = key.data
                fileobj = key.fileobj
                fd = fileobj.fileno()
                try:
                    chunk = os.read(fd, _COPY_CHUNK)
                except (BlockingIOError, InterruptedError):
                    continue
                if not chunk:
                    sel.unregister(fileobj)
                    fileobj.close()
                    continue
                if tag == "stdout":
                    stdout_len += len(chunk)
                    if stdout_len > max_output_bytes:
                        _kill_process_group(proc)
                        raise ValueError(f"subprocess stdout exceeded {max_output_bytes} bytes")
                    stdout_chunks.append(chunk)
                else:
                    stderr_len += len(chunk)
                    if stderr_len > max_output_bytes:
                        _kill_process_group(proc)
                        raise ValueError(f"subprocess stderr exceeded {max_output_bytes} bytes")
                    stderr_chunks.append(chunk)

        remaining = max(0.0, deadline - time.monotonic())
        try:
            rc = proc.wait(timeout=remaining)
        except subprocess.TimeoutExpired:
            _kill_process_group(proc)
            raise subprocess.TimeoutExpired(
                argv,
                timeout_f,
                output=b"".join(stdout_chunks),
                stderr=b"".join(stderr_chunks),
            ) from None
        return rc, b"".join(stdout_chunks), b"".join(stderr_chunks)
    except BaseException:
        if proc.poll() is None:
            _kill_process_group(proc)
        raise
    finally:
        sel.close()
        for pipe in (proc.stdout, proc.stderr):
            if pipe is not None and not pipe.closed:
                try:
                    pipe.close()
                except OSError:
                    pass


def main(
    argv: Sequence[str] | None = None,
    *,
    env: Mapping[str, str] | None = None,
) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument("--config", default=None)
    parser.add_argument("--bin", default=None)
    parser.add_argument("--width", default="140")
    parser.add_argument("--height", default="30")
    parser.add_argument("--keys", default="")
    parser.add_argument("--seconds", default="4.0")
    parser.add_argument("extra", nargs="*")
    args = parser.parse_args(argv)

    source_env = os.environ if env is None else env
    try:
        clean_env = _build_clean_env(source_env)
        width = _parse_cli_dim(args.width, "width", minimum=1, maximum=MAX_TERM_WIDTH)
        height = _parse_cli_dim(args.height, "height", minimum=1, maximum=MAX_TERM_HEIGHT)
        keys = _validate_keys(args.keys)
        seconds = _parse_cli_seconds(args.seconds)
        extra = _validate_extra_args(args.extra)

        if args.config is None or args.bin is None:
            home = _resolve_home(source_env)
        else:
            home = None
        raw_config = str(home / ".config/bottom/bottom.toml") if args.config is None else args.config
        raw_bin = str(home / ".local/bin/btm-mt") if args.bin is None else args.bin

        config_path = _validate_path_arg(raw_config, "config")
        bin_path = _validate_path_arg(raw_bin, "bin")
        tmux_bin = _resolve_tmux_binary(clean_env)
    except ValueError as exc:
        print(_format_diagnostic(exc), file=sys.stderr)
        return 2

    try:
        abs_bin = _validate_binary_path(bin_path)
    except ValueError as exc:
        print(_format_diagnostic(exc), file=sys.stderr)
        return 2

    abs_config = Path(os.path.abspath(str(config_path)))
    try:
        raw_toml = _read_regular_file_text(config_path, max_bytes=MAX_TOML_BYTES)
        _strict_toml_loads(raw_toml, max_bytes=MAX_TOML_BYTES)
    except (OSError, ValueError) as exc:
        msg = f"refusing to start: {config_path} is not a readable TOML file ({exc})"
        print(_format_diagnostic(msg), file=sys.stderr)
        return 2

    try:
        sock_dir_str = tempfile.mkdtemp(prefix="btm-preview-", dir=clean_env.get("TMPDIR"))
    except OSError as exc:
        print(_format_diagnostic(exc), file=sys.stderr)
        return 2
    try:
        sock_dir = _validate_path_arg(sock_dir_str, "sock_dir", require_abs=True)
        sock_path = sock_dir / "sock"
        _validate_path_arg(str(sock_path), "sock_path", require_abs=True)
    except ValueError as exc:
        shutil.rmtree(sock_dir_str, ignore_errors=True)
        print(_format_diagnostic(exc), file=sys.stderr)
        return 2

    def tmux(*targs: str, timeout: float = DEFAULT_TMUX_TIMEOUT) -> tuple[int, bytes, bytes]:
        return _run_capture(
            [tmux_bin, "-S", str(sock_path), "-f", "/dev/null", *targs],
            timeout=timeout,
            env=clean_env,
        )

    cmd = [
        str(abs_bin),
        "-C",
        str(abs_config),
        "-e",
        "--default_widget_type",
        "proc",
        *extra,
    ]
    server_attempted = False
    try:
        server_attempted = True
        rc, _, stderr_b = tmux(
            "new-session",
            "-d",
            "-s",
            "preview",
            "-x",
            str(width),
            "-y",
            str(height),
            "--",
            *cmd,
        )
        if rc != 0:
            err_text = stderr_b.decode("utf-8", errors="replace").strip()
            print(_format_diagnostic(err_text), file=sys.stderr)
            return 2
        if seconds > 0.0:
            time.sleep(seconds)
        if keys:
            tmux("send-keys", "-t", "preview", "-l", "--", *list(keys))
            time.sleep(2)
        shot_rc, shot_stdout, _ = tmux("capture-pane", "-t", "preview", "-p")
        if shot_rc != 0:
            print(
                "btm exited before it could be captured (bad config or flag?)",
                file=sys.stderr,
            )
            return 1
        out_text = shot_stdout.decode("utf-8", errors="replace")
        if "\r" in out_text:
            out_text = out_text.replace("\r\n", "\n").replace("\r", "\n")
        print(out_text, end="")
    except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
        print(_format_diagnostic(exc), file=sys.stderr)
        return 2
    finally:
        if server_attempted:
            try:
                tmux("kill-server", timeout=KILL_TMUX_TIMEOUT)
            except (OSError, ValueError, subprocess.TimeoutExpired):
                pass
        shutil.rmtree(sock_dir_str, ignore_errors=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
