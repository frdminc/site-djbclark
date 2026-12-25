#!/usr/bin/env python3
"""Store an OVH credential from the clipboard, with shape validation.

Reads the value on stdin (pipe `pbpaste` into this), validates that it looks like
the named OVH credential, and only then stores it via sudo-secretspec. One process
does the classify and the forward, so the clipboard race in
sudo-secretspec/SKILL.md cannot store whatever arrived second.

Usage:  pbpaste | python3 ovh-store.py NAME
Prints only a length and a boolean shape verdict - never the value.
"""
from __future__ import annotations

import math
import os
import re
import selectors
import shutil
import signal
import stat
import subprocess
import sys
import time
import unicodedata
from collections.abc import Mapping, Sequence
from pathlib import Path
from re import Match, Pattern
from typing import Any

# OVH AK/AS/CK are alphanumeric; the docs' examples are 16 and 32 characters.
SHAPES: dict[str, tuple[Pattern[str], str]] = {
    "OVH_APPLICATION_KEY": (re.compile(r"\A[A-Za-z0-9]{16}\Z"), "16 alphanumeric"),
    "OVH_APPLICATION_SECRET": (re.compile(r"\A[A-Za-z0-9]{32}\Z"), "32 alphanumeric"),
    "OVH_CONSUMER_KEY": (re.compile(r"\A[A-Za-z0-9]{32}\Z"), "32 alphanumeric"),
    "OVH_ENDPOINT": (re.compile(r"\Aovh-(us|eu|ca)\Z"), "ovh-us|ovh-eu|ovh-ca"),
}

DEFAULT_REASON = "store the OVH API credential for the VPS instance"
REDACTED = "[REDACTED]"

MAX_STDIN_BYTES = 64 * 1024
MAX_SUBPROCESS_OUTPUT_BYTES = 256 * 1024
MAX_ARG_BYTES = 4096
MAX_PATH_BYTES = 4096
MAX_ENV_VAL_BYTES = 256
MAX_DIAG_CHARS = 2048
DEFAULT_TIMEOUT_SECONDS = 120.0
MAX_TIMEOUT_SECONDS = 600.0
_READ_CHUNK_BYTES = 4096
_COPY_CHUNK = 65536
_KILL_GRACE_SECONDS = 0.5
_WAIT_AFTER_KILL_SECONDS = 1.0

_ENV_ALLOWLIST: tuple[str, ...] = (
    "HOME",
    "PATH",
    "USER",
    "LOGNAME",
    "TMPDIR",
    "TERM",
    "NO_COLOR",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TZ",
    "XDG_CONFIG_HOME",
    "XDG_CACHE_HOME",
    "XDG_STATE_HOME",
    "XDG_DATA_HOME",
    "XDG_RUNTIME_DIR",
)
_PATH_ENV_KEYS: frozenset[str] = frozenset(
    {
        "TMPDIR",
        "XDG_CONFIG_HOME",
        "XDG_CACHE_HOME",
        "XDG_STATE_HOME",
        "XDG_DATA_HOME",
        "XDG_RUNTIME_DIR",
    }
)


def _join(*parts: str) -> str:
    return "".join(parts)


_FORBIDDEN_UNICODE_CATEGORIES: frozenset[str] = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})
_NON_ASCII_STRIP_CATEGORIES: frozenset[str] = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_CTRL_NON_NT_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")
_CTRL_RAW_STDIN_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")
_LONE_SURROGATE_RE = re.compile(r"[\ud800-\udfff]")

_LINE_SEP_RE = re.compile(r"\r\n|\r|\u2028|\u2029")
_REPR_ANSI_RE = re.compile(
    r"(?:\\x1[bB]|\\u001[bB])(?:\][^\n'\"]{0,256}?(?:\\x07|\\u0007|\\x9[cC]|(?:\\x1[bB]|\\u001[bB])\\\\)|\[[0-?]*[ -/]*[@-~])"
    r"|\\x9[bB][0-?]*[ -/]*[@-~]"
    r"|\\x9[dD][^\n'\"]{0,256}?(?:\\x07|\\x9[cC]|\\x1[bB]\\\\)"
)

_PEM_BEGIN = _join("-----", "BEGIN ")
_PEM_END = _join("-----", "END ")
_PEM_DASHES = "-----"
_PEM_PRIV_KEY = _join("PRI", "VATE", " KEY")
_PEM_LABEL_RE = re.compile(r"\A[A-Za-z0-9 -]{0,64}" + re.escape(_PEM_PRIV_KEY) + r"(?: BLOCK)?\Z")
_PUTTY_HDR = _join("Pu", "TTY-User-Key-File-")

_SENSITIVE_HEADERS: tuple[str, ...] = (
    "proxy-authorization",
    "x-amz-security-token",
    "x-goog-signature",
    "x-goog-api-key",
    "x-amz-credential",
    "x-amz-signature",
    _join("x-", "ovh-", "application"),
    _join("x-", "ovh-", "signature"),
    _join("x-", "ovh-", "consumer"),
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

_API_KEY_SCHEME_NAMES: frozenset[str] = frozenset(
    {
        "x-api-key",
        "x_api_key",
        "x-apikey",
        "x_apikey",
        "api-key",
        "api_key",
        "api key",
        "apikey",
        _join("x-", "ovh-", "application"),
        _join("x-", "ovh-", "consumer"),
        _join("x-", "ovh-", "signature"),
    }
)
_AUTH_SCHEME_RE = re.compile(
    r"(?<![A-Za-z0-9_-])"
    r"(?P<scheme>"
    + "|".join(
        (
            _join("AWS4-", "HMAC-SHA256"),
            _join("X-", "Ovh-", "Application"),
            _join("X-", "Ovh-", "Consumer"),
            _join("X-", "Ovh-", "Signature"),
            "X-API-Key",
            "X_API_Key",
            "X-APIKey",
            "X_APIKey",
            "API-Key",
            "API_Key",
            r"API[ \t]+Key",
            "APIKey",
            _join("Bea", "rer"),
            _join("Bas", "ic"),
            "Digest",
            "Hawk",
            "Token",
        )
    )
    + r")"
    r"(?P<ws>[ \t]*(?:\n[ \t]+)|[ \t]+)",
    re.IGNORECASE,
)
_AUTH_SCHEME_NAMES: frozenset[str] = frozenset(
    {
        _join("aws4-", "hmac-sha256"),
        _join("bea", "rer"),
        _join("bas", "ic"),
        "digest",
        "hawk",
        "token",
        *_API_KEY_SCHEME_NAMES,
    }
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
    _join("bas", "ic"): frozenset(
        {
            "auth",
            "authentication",
            "authorization",
            "check",
            "config",
            "configuration",
            "error",
            "failed",
            "failure",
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
            "failure",
            "info",
            "invalid",
            "mismatch",
            "verification",
        }
    ),
    **{name: _API_KEY_BENIGN_WORDS for name in _API_KEY_SCHEME_NAMES},
}
_TOKEN_VALUE_HINT_RE = re.compile(r"[0-9_+/=.:-]")
_CRED_TOKEN_STOP_RE = re.compile(r"""[ \t\n"'<>`,;)\]]""")
_BARE_DBL_STOP_RE = re.compile(
    r'\\"|%(?:25)?26|%(?:25)?3b|%(?:25)?23|[&;#\s"\'<>`,)\]]',
    re.IGNORECASE,
)
_KV_VALUE_STOP_RE = re.compile(
    r'\\"|%(?:25)?26|%(?:25)?3b|%(?:25)?23|[&;#\s"\'<>`,]',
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
_SLASH_ANY_RE = re.compile(r"\\\\/|\\/|/|%(?:25)?2f", re.IGNORECASE)
_ENC_RED_PREFIX_RE = re.compile(r"\[*\[REDACTED\]\]*", re.IGNORECASE)
_PCT_RED_PREFIX_RE = re.compile(r"(?:%(?:25)?5b)+redacted(?:%(?:25)?5d)+", re.IGNORECASE)
_ENC_RED_EXACT_RE = re.compile(r"\A\[REDACTED\]\Z")
_BARE_DBL_SLASH_RED_RE = re.compile(
    r"(?<![A-Za-z0-9_.:/\\-])"
    r"(?:\\\\/\\\\/|\\/\\/|//|%(?:25)?2f%(?:25)?2f)+"
    r"[ \t]*"
    r"(?=\[|%(?:25)?5b)",
    re.IGNORECASE,
)
_ASCII_LOWER_TRANS = str.maketrans(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
    "abcdefghijklmnopqrstuvwxyz",
)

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
        "x-amz-credential",
        "x_amz_credential",
        _join("x-", "ovh-", "signature"),
        _join("x_", "ovh_", "signature"),
        _join("x-", "ovh-", "consumer"),
        _join("x_", "ovh_", "consumer"),
        _join("x-", "ovh-", "application"),
        _join("x_", "ovh_", "application"),
        "ovh_application_key",
        "ovh-application-key",
        "ovh_application_secret",
        "ovh-application-secret",
        "ovh_consumer_key",
        "ovh-consumer-key",
        "application_key",
        "application-key",
        "applicationkey",
        "application_secret",
        "application-secret",
        "applicationsecret",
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
    r"(?<![A-Za-z0-9_-])"
    r"(?:--(?P<long>(?:proxy-)?user)(?P<lsep>[ \t]+|=)|-(?P<short>[uU])(?P<ssep>[ \t]*))"
    r"(?P<val>(?!-)[^ \t\n\"'<>`,;)\[\]\\]+)?",
)
_CLI_USER_SPACED_RE = re.compile(
    r"((?<![A-Za-z0-9_-])(?:--(?:proxy-)?user(?:[ \t]+|=)|-[uU][ \t]+))"
    r"(?!-)[^ \t\n\"'<>`,;)\[\]\\]+"
)
_CLI_USER_ATTACHED_COLON_RE = re.compile(
    r"((?<![A-Za-z0-9_-])-[uU])(?![ \t-])[^ \t\n\"'<>`,;)\[\]\\]*:[^ \t\n\"'<>`,;)\[\]\\]*"
)
_CLI_FLAG_LIKE_RE = re.compile(r"\A--[a-z][a-z0-9-]*\Z")
_CRED_SHORT_U_CMDS: frozenset[str] = frozenset({"curl", "wget"})
_CMD_WRAPPERS: frozenset[str] = frozenset(
    {"sudo", "env", "timeout", "command", "nohup", "time", "exec"}
)
_CMD_SEP_RE = re.compile(r"[\n;|&(`]")
_ENV_ASSIGN_RE = re.compile(r"\A[A-Za-z_][A-Za-z0-9_]*=")
_CMD_WORD_RE = re.compile(r"[ \t\n;|&(`]*([^\s;|&(`]+)")

_SLACK_HOST = _join("hooks", ".slack", ".com")
_SLACK_WEBHOOK_RE = re.compile(
    r"(https?(?::\\?/\\?/|%(?:25)?3a%(?:25)?2f%(?:25)?2f)"
    + re.escape(_SLACK_HOST)
    + r"(?:\\?/|%(?:25)?2f)(?:services|workflows|triggers)(?:\\?/|%(?:25)?2f))"
    r"[A-Za-z0-9_/%\\-]{10,}",
    re.IGNORECASE,
)
_DISCORD_WEBHOOK_RE = re.compile(
    r"(https?(?::\\{0,2}/\\{0,2}/|%(?:25)?3a%(?:25)?2f%(?:25)?2f)"
    r"(?:(?:ptb|canary)\.)?"
    + _join("dis", "cord")
    + r"(?:app)?\.com(?:\\{0,2}/|%(?:25)?2f)api(?:(?:\\{0,2}/|%(?:25)?2f)v\d+)?"
    r"(?:\\{0,2}/|%(?:25)?2f)"
    + _join("web", "hooks")
    + r"(?:\\{0,2}/|%(?:25)?2f))[0-9]{6,}(?:\\{0,2}/|%(?:25)?2f)[A-Za-z0-9_-]{10,}",
    re.IGNORECASE,
)
_PREFIXED_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9])(?:"
    + "|".join(
        (
            _join("github_", "pat_") + r"[A-Za-z0-9_]{10,}",
            _join("gh", "[pousr]_") + r"[A-Za-z0-9_]{10,}",
            _join("sk", "-(?:proj|ant|svcacct|admin)-") + r"[A-Za-z0-9_-]{10,}",
            _join("sk", "-") + r"[A-Za-z0-9_-]{16,}",
            r"[sr]k_(?:live|test)_[A-Za-z0-9]{10,}",
            _join("py", "pi-") + r"[A-Za-z0-9_-]{12,}",
            _join("S", "G\\.") + r"[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}",
            r"xai-[A-Za-z0-9_-]{12,}",
            r"glpat-[A-Za-z0-9._-]{10,}",
            r"ya29\.[A-Za-z0-9._-]{12,}",
            r"hf_[A-Za-z0-9]{12,}",
            r"npm_[A-Za-z0-9]{12,}",
            r"xox[baprs]-[A-Za-z0-9-]{10,}",
            r"xapp-1-[A-Za-z0-9-]{10,}",
            _join("AI", "za") + r"[0-9A-Za-z_-]{30,}",
            r"mfa\.[A-Za-z0-9_-]{20,}",
            r"(?:"
            + "|".join(
                (
                    _join("AK", "IA"),
                    _join("AS", "IA"),
                    "ABIA",
                    "ACCA",
                    "AIDA",
                    "AROA",
                    "AIPA",
                    "ANPA",
                    "ANVA",
                )
            )
            + r")[0-9A-Z]{16}(?![A-Za-z0-9])",
        )
    )
    + r")"
)
_PREFIX_TRIGGERS: tuple[str, ...] = (
    _join("github_", "pat_"),
    _join("gh", "p_"),
    _join("gh", "o_"),
    _join("gh", "u_"),
    _join("gh", "s_"),
    _join("gh", "r_"),
    _join("sk", "-"),
    "sk_live_",
    "sk_test_",
    "rk_live_",
    "rk_test_",
    _join("py", "pi-"),
    _join("S", "G."),
    "xai-",
    "glpat-",
    "ya29.",
    "hf_",
    "npm_",
    "xox",
    "xapp-1-",
    _join("AI", "za"),
    "mfa.",
    _join("AK", "IA"),
    _join("AS", "IA"),
    "ABIA",
    "ACCA",
    "AIDA",
    "AROA",
    "AIPA",
    "ANPA",
    "ANVA",
)
_OVH_SIG_RE = re.compile(r"(?<![A-Za-z0-9$])\$1\$[0-9a-fA-F]{40}(?![0-9a-fA-F])")
_DER_KEY_RE = re.compile(
    r"(?<![A-Za-z0-9+/])(?:"
    + _join("MI", "I")
    + r"[A-P][A-Za-z0-9+/=_-]{20,}|(?:"
    + "|".join(
        (
            _join("MI", "[EFGH][A-Za-z0-9+/]AgE[AB]"),
            _join("M[C-H][A-Za-z0-9+/]", "CAQ", "(?:Aw|EE)"),
        )
    )
    + r")[A-Za-z0-9+/=_-]{16,})(?![A-Za-z0-9+/=])"
    r"|(?<![0-9A-Fa-f])308[12][0-9A-Fa-f]{4}02010[01][0-9A-Fa-f]{40,}(?![0-9A-Fa-f])"
)
_DOTTED_RUN_RE = re.compile(r"[A-Za-z0-9_.-]{20,}")
_JWT_PART_RE = re.compile(r"\A" + _join("ey", "J") + r"[A-Za-z0-9_-]{6,}\Z")
_B64U_RE = re.compile(r"\A[A-Za-z0-9_-]{6,}\Z")
_DISCORD_P1_RE = re.compile(r"\A[MNO][A-Za-z0-9_-]{17,32}\Z")
_DISCORD_P2_RE = re.compile(r"\A[A-Za-z0-9_-]{5,8}\Z")
_DISCORD_P3_RE = re.compile(r"\A[A-Za-z0-9_-]{24,}\Z")
_RED_DOUBLE_BRACKET_RE = re.compile(r"\[+\[REDACTED\]\]+")
_RED_REPEAT_RE = re.compile(r"(?:\[REDACTED\]){2,}")


# --- Diagnostic sanitizer (O(N), idempotent, monotonic cached stops) ---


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


class _CommandHeadTracker:
    """Monotonic O(N) tracker for the active shell command head at an advancing index."""

    def __init__(self, text: str) -> None:
        self._text = text
        self._sep_finder = _NeedleFinder(text, _CMD_SEP_RE)
        self._pos = 0
        self._expect_cmd = True
        self._current_cmd = ""

    def _consume_cmd_head(self, limit: int) -> None:
        text = self._text
        pos = self._pos
        while pos < limit:
            wm = _CMD_WORD_RE.match(text, pos, limit)
            if wm is None:
                pos = limit
                break
            word = wm.group(1)
            pos = wm.end()
            if "=" in word and _ENV_ASSIGN_RE.match(word) is not None:
                continue
            if word[0] == "-":
                self._expect_cmd = False
                break
            base = word.rsplit("/", 1)[-1].strip("\"'").lower()
            if base in _CMD_WRAPPERS:
                continue
            self._current_cmd = base
            self._expect_cmd = False
            break
        self._pos = pos

    def cmd_at(self, target: int) -> str:
        while self._pos < target:
            if self._expect_cmd:
                self._consume_cmd_head(target)
                if self._expect_cmd:
                    break
            sep = self._sep_finder.next_from(self._pos)
            if sep is None or sep.start() >= target:
                self._pos = target
                break
            self._pos = sep.end()
            self._current_cmd = ""
            self._expect_cmd = True
        return self._current_cmd


def _strip_controls_and_ansi(text: str) -> str:
    """Single-pass O(N) ANSI/C1/control scrubber preserving '\\n' and '\\t'."""
    if "\r" in text or "\u2028" in text or "\u2029" in text:
        text = _LINE_SEP_RE.sub("\n", text)
    if "\\x" in text or "\\u001" in text:
        text = _REPR_ANSI_RE.sub("", text)
    if text.isascii() and _CTRL_NON_NT_RE.search(text) is None:
        return text
    length = len(text)
    out: list[str] = []
    i = 0
    while i < length:
        ch = text[i]
        code = ord(ch)
        if code == 0x1B:
            i += 1
            if i >= length:
                break
            nxt = ord(text[i])
            if nxt == 0x5B:  # CSI: ESC [
                i += 1
                while i < length and 0x20 <= ord(text[i]) <= 0x3F:
                    i += 1
                if i < length and 0x40 <= ord(text[i]) <= 0x7E:
                    i += 1
            elif nxt in (0x5D, 0x50, 0x58, 0x5E, 0x5F):  # OSC, DCS, SOS, PM, APC
                i += 1
                while i < length:
                    sc = ord(text[i])
                    if sc in (0x07, 0x9C):
                        i += 1
                        break
                    if sc == 0x1B and i + 1 < length and text[i + 1] == "\\":
                        i += 2
                        break
                    i += 1
            elif 0x20 <= nxt <= 0x2E:
                # nF intermediate range stops at 0x2E so '/' (0x2F) is preserved.
                while i < length and 0x20 <= ord(text[i]) <= 0x2E:
                    i += 1
                if i < length and 0x30 <= ord(text[i]) <= 0x7E:
                    i += 1
            elif 0x30 <= nxt <= 0x7E:
                i += 1
            continue
        if code == 0x9B:  # C1 CSI
            i += 1
            while i < length and 0x20 <= ord(text[i]) <= 0x3F:
                i += 1
            if i < length and 0x40 <= ord(text[i]) <= 0x7E:
                i += 1
            continue
        if code in (0x9D, 0x90, 0x98, 0x9E, 0x9F):  # C1 OSC, DCS, SOS, PM, APC
            i += 1
            while i < length:
                sc = ord(text[i])
                if sc in (0x07, 0x9C):
                    i += 1
                    break
                if sc == 0x1B and i + 1 < length and text[i + 1] == "\\":
                    i += 2
                    break
                i += 1
            continue
        if code in (0x09, 0x0A):
            out.append(ch)
            i += 1
            continue
        if code < 0x20 or 0x7F <= code <= 0x9F or 0xD800 <= code <= 0xDFFF:
            i += 1
            continue
        if code >= 0xA0 and unicodedata.category(ch) in _NON_ASCII_STRIP_CATEGORIES:
            i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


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


def _find_closing_quote(
    text: str,
    start: int,
    delim: str,
    finder: _LiteralFinder,
) -> int:
    """Return index of next unescaped delimiter in O(N) using a monotonic finder."""
    scan = start
    dlen = len(delim)
    while True:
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


def _redact_pem_and_putty(text: str) -> str:
    if _PEM_BEGIN not in text and _PUTTY_HDR not in text:
        return text
    out: list[str] = []
    pos = 0
    length = len(text)
    pem_finder = _LiteralFinder(text, _PEM_BEGIN)
    pem_end_finder = _LiteralFinder(text, _PEM_END)
    putty_finder = _LiteralFinder(text, _PUTTY_HDR)
    nl_finder = _LiteralFinder(text, "\n")
    dq_finder = _LiteralFinder(text, '"')
    sq_finder = _LiteralFinder(text, "'")
    jeq_finder = _LiteralFinder(text, '\\"')
    while pos < length:
        idx_pem = pem_finder.next_from(pos)
        idx_putty = putty_finder.next_from(pos)
        if idx_pem == -1 and idx_putty == -1:
            out.append(text[pos:])
            break
        if idx_putty != -1 and (idx_pem == -1 or idx_putty < idx_pem):
            out.append(text[pos:idx_putty])
            out.append(REDACTED)
            if idx_putty >= 2 and text[idx_putty - 2 : idx_putty] == '\\"':
                nl_same = nl_finder.next_from(idx_putty)
                q_end = _find_closing_quote(text, idx_putty, '\\"', jeq_finder)
                if q_end != -1 and (nl_same == -1 or q_end < nl_same):
                    pos = q_end
                    continue
            elif idx_putty > 0 and text[idx_putty - 1] in ('"', "'"):
                q = text[idx_putty - 1]
                qf = dq_finder if q == '"' else sq_finder
                nl_same = nl_finder.next_from(idx_putty)
                q_end = _find_closing_quote(text, idx_putty, q, qf)
                if q_end != -1 and (nl_same == -1 or q_end < nl_same):
                    pos = q_end
                    continue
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
        hdr_start = idx_pem + len(_PEM_BEGIN)
        end_hdr = text.find(_PEM_DASHES, hdr_start, min(length, hdr_start + 90))
        if end_hdr == -1:
            out.append(text[pos:hdr_start])
            pos = hdr_start
            continue
        label = text[hdr_start:end_hdr]
        if "\n" in label or _PEM_LABEL_RE.match(label.upper()) is None:
            out.append(text[pos : end_hdr + len(_PEM_DASHES)])
            pos = end_hdr + len(_PEM_DASHES)
            continue
        out.append(text[pos:idx_pem])
        out.append(REDACTED)
        search = end_hdr + len(_PEM_DASHES)
        found_end = -1
        while search < length:
            eidx = pem_end_finder.next_from(search)
            if eidx == -1:
                break
            eh_start = eidx + len(_PEM_END)
            eend = text.find(_PEM_DASHES, eh_start, min(length, eh_start + 90))
            if eend == -1:
                search = eh_start
                continue
            elabel = text[eh_start:eend]
            if "\n" not in elabel and _PEM_LABEL_RE.match(elabel.upper()) is not None:
                found_end = eend + len(_PEM_DASHES)
                break
            search = eend + len(_PEM_DASHES)
        pos = length if found_end == -1 else found_end
    return "".join(out)


def _collapse_redacted(text: str) -> str:
    if "[[" in text and REDACTED in text:
        text = _RED_DOUBLE_BRACKET_RE.sub(REDACTED, text)
    if "[REDACTED][REDACTED]" in text:
        text = _RED_REPEAT_RE.sub(REDACTED, text)
    return text


def _consume_token_with_brackets(text: str, start: int, stop_finder: _NeedleFinder) -> int:
    """Consume a token up to stop_finder while keeping balanced '[...]'."""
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


def _match_redacted_prefix_end(seg: str, lo: int, hi: int, has_pct: bool) -> int:
    """Return end index after raw or pct-encoded '[REDACTED]', or -1."""
    if lo >= hi:
        return -1
    ch = seg[lo]
    if ch == "[":
        m = _ENC_RED_PREFIX_RE.match(seg, lo, hi)
        return -1 if m is None else m.end()
    if has_pct and ch == "%":
        m = _PCT_RED_PREFIX_RE.match(seg, lo, hi)
        return -1 if m is None else m.end()
    return -1


def _starts_with_redacted(seg: str, lo: int, hi: int, has_pct: bool) -> bool:
    """Return True if seg[lo:hi] starts with raw or pct-encoded '[REDACTED]'."""
    return _match_redacted_prefix_end(seg, lo, hi, has_pct) != -1


def _is_redacted_or_dbl_slash_smug(tok: str) -> bool:
    """Return True if tok is '[REDACTED]...' or a '//'-prefixed smuggling token."""
    if not tok:
        return False
    off = 0
    length = len(tok)
    while off < length and tok[off] in ("/", "\\", "%"):
        dm = _DBL_SLASH_RE.match(tok, off)
        if dm is None:
            break
        off = dm.end()
    if off == length:
        return True
    return _starts_with_redacted(tok, off, length, "%" in tok)


def _looks_like_smuggled_token(tok: str, *, allow_colon: bool = False) -> bool:
    """Return True if a token following '[REDACTED] ' looks like a smuggled secret."""
    if not tok or tok.startswith("-"):
        return False
    if tok.lower() in _AUTH_SCHEME_NAMES:
        return False
    if ("/" in tok or "%" in tok) and _DBL_SLASH_RE.search(tok) is not None:
        off = 0
        length = len(tok)
        while off < length and tok[off] in ("/", "\\", "%"):
            dm = _DBL_SLASH_RE.match(tok, off)
            if dm is None:
                break
            off = dm.end()
        return off > 0 and off < length and _starts_with_redacted(tok, off, length, "%" in tok)
    if tok.endswith(":"):
        return False
    if ":" in tok:
        return allow_colon and not tok.lower().startswith(("http:", "https:", "mailto:"))
    eq_idx = tok.find("=")
    if eq_idx != -1 and tok[eq_idx:].strip("="):
        return False
    if REDACTED in tok or _starts_with_redacted(tok, 0, len(tok), "%" in tok):
        return True
    core = tok.rstrip(".,;:!?")
    if len(core) < 6:
        return False
    has_upper_inner = any(c.isupper() for c in core[1:]) and not core.isupper()
    if has_upper_inner or len(core) >= 20:
        return True
    if any("0" <= c <= "9" or c in "_+/=" for c in core):
        return True
    return core.isupper() and len(core) >= 16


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


def _redact_bare_dbl_slash_redacted(text: str) -> str:
    """Redact bare '// [REDACTED] <S>' and '//[REDACTED] <S>' smuggling in O(N)."""
    if ("/" not in text and "%" not in text) or (
        REDACTED not in text and "redacted" not in text.lower()
    ):
        return text
    m = _BARE_DBL_SLASH_RED_RE.search(text)
    if m is None:
        return text
    length = len(text)
    has_pct = "%" in text
    stop_finder = _NeedleFinder(text, _BARE_DBL_STOP_RE)
    out: list[str] = []
    pos = 0
    changed = False
    while m is not None:
        red_start = m.end()
        red_end = _match_redacted_prefix_end(text, red_start, length, has_pct)
        if red_end == -1:
            m = _BARE_DBL_SLASH_RED_RE.search(text, red_start)
            continue
        orig_end = max(_consume_token_with_brackets(text, red_start, stop_finder), red_end)
        end = _consume_redacted_smuggled_tail(text, orig_end, stop_finder)
        while end < length and text[end] in (" ", "\t"):
            nxt = end + 1
            while nxt < length and text[nxt] in (" ", "\t"):
                nxt += 1
            cm = _BARE_DBL_SLASH_RED_RE.match(text, nxt)
            if cm is None:
                break
            c_red_start = cm.end()
            c_red_end = _match_redacted_prefix_end(text, c_red_start, length, has_pct)
            if c_red_end == -1:
                break
            c_end = max(_consume_token_with_brackets(text, c_red_start, stop_finder), c_red_end)
            end = _consume_redacted_smuggled_tail(text, c_end, stop_finder)
        after = text[red_end:orig_end]
        attached_smug = (
            bool(after)
            and any(c.isalnum() for c in after)
            and "@" not in after
            and "%40" not in after.lower()
            and "%2540" not in after.lower()
        )
        if end > orig_end or attached_smug:
            out.append(text[pos : m.start()])
            out.append(REDACTED)
            pos = end
            changed = True
            m = _BARE_DBL_SLASH_RED_RE.search(text, pos)
        else:
            m = _BARE_DBL_SLASH_RED_RE.search(text, orig_end)
    if not changed:
        return text
    out.append(text[pos:])
    return "".join(out)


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
        # Quoted whole header such as -H "Name: value" or JSON-escaped header pair.
        if q1 and not q2:
            qf = jeq_finder if q1 == '\\"' else (dq_finder if q1 == '"' else sq_finder)
            end = _find_closing_quote(text, val_start, q1, qf)
            nl = nl_finder.next_from(val_start)
            if end != -1 and (nl == -1 or nl > end):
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
        _join("bea", "rer") not in low
        and _join("bas", "ic") not in low
        and "digest" not in low
        and "hawk" not in low
        and _join("aws4-", "hmac-sha256") not in low
        and "token" not in low
        and "key" not in low
        and _join("ovh-", "a") not in low
        and _join("ovh-", "c") not in low
        and _join("ovh-", "s") not in low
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
        if " " in scheme_low or "\t" in scheme_low:
            scheme_low = "api key"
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
        if scheme_low in (_join("aws4-", "hmac-sha256"), "digest", "hawk"):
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
        if tok in (":", "=") or (
            scheme_low in _API_KEY_SCHEME_NAMES and tok.startswith((":", "="))
        ):
            out.append(text[pos:end])
            pos = end
            m = _AUTH_SCHEME_RE.search(text, pos)
            continue
        tok_low = tok.lower()
        if scheme_low in _BENIGN_SCHEME_WORDS and tok_low in _BENIGN_SCHEME_WORDS[scheme_low]:
            out.append(text[pos:end])
            pos = end
            m = _AUTH_SCHEME_RE.search(text, pos)
            continue
        has_red = REDACTED in tok or (
            _is_redacted_or_dbl_slash_smug(tok)
            and not (scheme_low in ("token", "api key") and _DBL_SLASH_RE.fullmatch(tok) is not None)
        )
        if (
            scheme_low in ("token", "api key")
            and not has_red
            and (
                len(tok) < 8
                or not (
                    len(tok) >= 16
                    or _TOKEN_VALUE_HINT_RE.search(tok) is not None
                    or (any(c.isupper() for c in tok[1:]) and not tok.isupper())
                )
            )
        ):
            out.append(text[pos:end])
            pos = end
            m = _AUTH_SCHEME_RE.search(text, pos)
            continue
        if has_red:
            end = _consume_redacted_smuggled_tail(text, end, stop_finder)
        out.append(text[pos:val_start])
        out.append(REDACTED)
        pos = end
        m = _AUTH_SCHEME_RE.search(text, pos)
    out.append(text[pos:])
    return "".join(out)


def _rfind_at_marker(
    seg: str,
    low: str,
    lo: int,
    hi: int,
    has_pct: bool,
) -> tuple[int, int] | None:
    best_s = -1
    best_e = -1
    idx = seg.rfind("@", lo, hi)
    if idx != -1:
        best_s = idx
        best_e = idx + 1
    if has_pct:
        idx1 = low.rfind("%40", lo, hi)
        if idx1 > best_s:
            best_s = idx1
            best_e = idx1 + 3
        idx2 = low.rfind("%2540", lo, hi)
        if idx2 > best_s:
            best_s = idx2
            best_e = idx2 + 5
    if best_s == -1:
        return None
    return best_s, best_e


def _rfind_colon_marker(
    seg: str,
    low: str,
    lo: int,
    hi: int,
    has_pct: bool,
) -> tuple[int, int] | None:
    best_s = -1
    best_e = -1
    idx = seg.rfind(":", lo, hi)
    if idx != -1:
        best_s = idx
        best_e = idx + 1
    if has_pct:
        idx1 = low.rfind("%3a", lo, hi)
        if idx1 > best_s:
            best_s = idx1
            best_e = idx1 + 3
        idx2 = low.rfind("%253a", lo, hi)
        if idx2 > best_s:
            best_s = idx2
            best_e = idx2 + 5
    if best_s == -1:
        return None
    return best_s, best_e


def _has_non_port_colon(
    seg: str,
    low: str,
    lo: int,
    hi: int,
    has_pct: bool,
) -> bool:
    if lo >= hi:
        return False
    # IPv6 literal host such as [::1] or [::1]:8080.
    if seg[lo] == "[":
        close = seg.find("]", lo + 1, hi)
        if close != -1:
            after_br = seg[close + 1 : hi]
            if not after_br:
                return False
            if after_br.startswith(":"):
                port_s = after_br[1:]
                return not (port_s.isascii() and port_s.isdigit())
            return True
    last_c = _rfind_colon_marker(seg, low, lo, hi, has_pct)
    if last_c is None:
        return False
    prev_c = _rfind_colon_marker(seg, low, lo, last_c[0], has_pct)
    if prev_c is not None:
        return True
    after = seg[last_c[1] : hi]
    return not (bool(after) and after.isascii() and after.isdigit())


def _find_authority_at_and_end(
    seg: str,
    low: str,
    dbl_end: int,
    has_pct: bool,
    slash_finder: _NeedleFinder,
    at_finder: _NeedleFinder,
) -> tuple[tuple[int, int] | None, int]:
    """O(N) authority scanner returning (last_at_span, auth_end)."""
    length = len(seg)
    cur = dbl_end
    last_at: tuple[int, int] | None = None
    while cur < length:
        sm = slash_finder.next_from(cur)
        if sm is None:
            found = _rfind_at_marker(seg, low, cur, length, has_pct)
            if found is not None:
                last_at = found
            return last_at, length
        s_start = sm.start()
        s_end = sm.end()
        found = _rfind_at_marker(seg, low, cur, s_start, has_pct)
        if found is not None:
            last_at = found
            check_lo = found[1]
            at_before_slash = check_lo == s_start
        else:
            check_lo = cur
            at_before_slash = False
        slash_in_userinfo = (
            at_before_slash
            or (last_at is not None and last_at[1] == s_start)
            or (check_lo == s_start and cur == dbl_end)
            or _starts_with_redacted(seg, check_lo, s_start, has_pct)
            or _has_non_port_colon(seg, low, check_lo, s_start, has_pct)
        )
        if not slash_in_userinfo:
            return last_at, s_start
        nxt_at = at_finder.next_from(s_end)
        if nxt_at is None:
            return last_at, s_start
        last_at = (nxt_at.start(), nxt_at.end())
        cur = nxt_at.end()
    return last_at, length


def _rewrite_uri_segment(seg: str) -> str:
    if "@" not in seg and "%" not in seg:
        return seg
    has_pct = "%" in seg
    low = seg.translate(_ASCII_LOWER_TRANS) if has_pct else seg
    if "@" not in seg and "%40" not in low and "%2540" not in low:
        return seg
    first_dbl = _DBL_SLASH_RE.search(seg) if ("/" in seg or has_pct) else None
    if first_dbl is not None:
        length = len(seg)
        out: list[str] = []
        pos = 0
        dbl: Match[str] | None = first_dbl
        slash_finder = _NeedleFinder(seg, _SLASH_ANY_RE)
        at_finder = _NeedleFinder(seg, _AT_MARKER_RE)
        changed = False
        while dbl is not None:
            dbl_end = dbl.end()
            last_at, auth_end = _find_authority_at_and_end(
                seg, low, dbl_end, has_pct, slash_finder, at_finder
            )
            if last_at is not None:
                userinfo = seg[dbl_end : last_at[0]]
                if userinfo and _ENC_RED_EXACT_RE.match(userinfo) is None:
                    out.append(seg[pos:dbl_end])
                    out.append(REDACTED)
                    pos = last_at[0]
                    changed = True
                else:
                    out.append(seg[pos : last_at[1]])
                    pos = last_at[1]
            else:
                out.append(seg[pos:auth_end])
                pos = auth_end
            if pos >= length:
                break
            dbl = _DBL_SLASH_RE.search(seg, pos)
        if not changed:
            return seg
        out.append(seg[pos:])
        return "".join(out)

    last_at_pos = _rfind_at_marker(seg, low, 0, len(seg), has_pct)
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
    has_multi_at = _AT_MARKER_RE.search(cred) is not None
    is_red_smug = REDACTED in cred or _starts_with_redacted(cred, 0, len(cred), has_pct)
    if not has_colon and not has_multi_at and not is_red_smug:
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
            starts_red = (not after_dbl) or _starts_with_redacted(
                after_dbl, 0, len(after_dbl), "%" in after_dbl
            )
            if not tok_has_at and starts_red:
                first_cand = matches[i + 1].group(0)
                valid_smug = bool(after_dbl) or _starts_with_redacted(
                    first_cand, 0, len(first_cand), "%" in first_cand
                )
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
        if norm in ("authorization", "proxy-authorization") and val.lower() in _AUTH_SCHEME_NAMES:
            end = _consume_redacted_smuggled_tail(text, end, stop_finder, allow_colon=True)
        elif REDACTED in val or _is_redacted_or_dbl_slash_smug(val):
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
                val = text[val_start:end]
                if not val or _CLI_FLAG_LIKE_RE.match(val):
                    pos = val_start
                else:
                    if REDACTED in val or _is_redacted_or_dbl_slash_smug(val):
                        end = _consume_redacted_smuggled_tail(text, end, stop_finder)
                    out.append(REDACTED)
                    pos = end
            m = _CLI_FLAG_RE.search(text, pos)
        out.append(text[pos:])
        text = "".join(out)
        length = len(text)
        stop_finder = None

    if has_dbl_dash or "-u" in text or "-U" in text:
        low_for_u = text.lower()
        can_redact_user = (
            "--proxy-user" in low_for_u
            or ":" in text
            or "[redacted]" in low_for_u
            or "%5b" in low_for_u
            or "curl" in low_for_u
            or "wget" in low_for_u
        )
    else:
        can_redact_user = False

    if can_redact_user:
        has_cmd_sep = _CMD_SEP_RE.search(text) is not None
        cmd_tracker = _CommandHeadTracker(text) if has_cmd_sep else None
        single_cmd = "" if has_cmd_sep else _CommandHeadTracker(text).cmd_at(length)
        single_is_cred_cmd = single_cmd in _CRED_SHORT_U_CMDS
        if (
            not has_cmd_sep
            and '"' not in text
            and "'" not in text
            and "[" not in text
            and "%" not in text
            and "\\" not in text
        ):
            if single_is_cred_cmd:
                text = _CLI_USER_SPACED_RE.sub(r"\1" + REDACTED, text)
                if ":" in text:
                    text = _CLI_USER_ATTACHED_COLON_RE.sub(r"\1" + REDACTED, text)
                return text

            def _fast_user_repl(fm: Match[str]) -> str:
                fval = fm.group(5)
                if not fval:
                    return fm.group(0)
                flong = fm.group(1)
                if flong == "proxy-user":
                    redact = not _CLI_FLAG_LIKE_RE.match(fval)
                else:
                    redact = ":" in fval
                if not redact:
                    return fm.group(0)
                prefix = fm.group(0)[: fm.start(5) - fm.start()]
                return prefix + REDACTED

            text = _CLI_USER_FLAG_RE.sub(_fast_user_repl, text)
            return text

        out = []
        pos = 0
        changed = False
        for m in _CLI_USER_FLAG_RE.finditer(text):
            m_start = m.start()
            if m_start < pos:
                continue
            val_start = m.start(5)
            if val_start == -1:
                val_start = m.end()
            if val_start >= length:
                break
            long_name = m.group(1)
            is_short = m.group(3) is not None
            short_sep = m.group(4) or ""
            fast_val = m.group(5)
            end = m.end()
            next_ch = text[end] if end < length else " "
            if fast_val is not None and next_ch not in ('"', "'", "\\", "[", "]"):
                oq = ""
                cq = ""
                inner = fast_val
            elif fast_val is None and text[val_start] == "-":
                continue
            else:
                if stop_finder is None:
                    stop_finder = _NeedleFinder(text, _CRED_TOKEN_STOP_RE)
                    dq_finder = _LiteralFinder(text, '"')
                    sq_finder = _LiteralFinder(text, "'")
                    jeq_finder = _LiteralFinder(text, '\\"')
                if dq_finder is None or sq_finder is None or jeq_finder is None:
                    raise ValueError("internal finder initialization error")
                oq, cq, end = _consume_flag_value(
                    text, val_start, stop_finder, dq_finder, sq_finder, jeq_finder
                )
                inner = text[val_start + len(oq) : end - len(cq)] if oq else text[val_start:end]

            has_red_inner = bool(
                inner and (REDACTED in inner or _is_redacted_or_dbl_slash_smug(inner))
            )
            if long_name == "proxy-user":
                should_redact = bool(inner) and (bool(oq) or not _CLI_FLAG_LIKE_RE.match(inner))
            else:
                has_non_flag_val = bool(inner) and (bool(oq) or not inner.startswith("-"))
                is_cred_cmd = (
                    single_is_cred_cmd
                    if cmd_tracker is None
                    else cmd_tracker.cmd_at(m_start) in _CRED_SHORT_U_CMDS
                )
                should_redact = (
                    ":" in inner
                    or has_red_inner
                    or (
                        (long_name == "user" or (is_short and bool(short_sep)))
                        and has_non_flag_val
                        and is_cred_cmd
                    )
                )
            if not should_redact:
                continue
            changed = True
            out.append(text[pos:val_start])
            if oq:
                out.append(oq)
                out.append(REDACTED)
                out.append(cq)
                pos = end
            else:
                if has_red_inner:
                    if stop_finder is None:
                        stop_finder = _NeedleFinder(text, _CRED_TOKEN_STOP_RE)
                    end = _consume_redacted_smuggled_tail(
                        text, end, stop_finder, allow_colon=True
                    )
                out.append(REDACTED)
                pos = end
        if changed:
            out.append(text[pos:])
            text = "".join(out)
    return text


def _redact_dotted_token(m: Match[str]) -> str:
    tok = m.group(0)
    stripped = tok.rstrip(".")
    trail = tok[len(stripped) :]
    parts = stripped.split(".")
    if len(parts) == 3:
        p0, p1, p2 = parts
        if _JWT_PART_RE.match(p0) and _B64U_RE.match(p1) and _B64U_RE.match(p2):
            return REDACTED + trail
        if _DISCORD_P1_RE.match(p0) and _DISCORD_P2_RE.match(p1) and _DISCORD_P3_RE.match(p2):
            return REDACTED + trail
    return tok


def _redact_prefixed_and_dotted(text: str) -> str:
    low = text.lower()
    if _SLACK_HOST in low:
        text = _SLACK_WEBHOOK_RE.sub(lambda m: m.group(1) + REDACTED, text)
    if _join("dis", "cord") in low and _join("web", "hooks") in low:
        text = _DISCORD_WEBHOOK_RE.sub(lambda m: m.group(1) + REDACTED, text)
    if any(trig in text for trig in _PREFIX_TRIGGERS):
        text = _PREFIXED_TOKEN_RE.sub(REDACTED, text)
    if "$1$" in text:
        text = _OVH_SIG_RE.sub(REDACTED, text)
    if "MI" in text or "CAQ" in text or "308" in text:
        text = _DER_KEY_RE.sub(REDACTED, text)
    if "." in text:
        text = _DOTTED_RUN_RE.sub(_redact_dotted_token, text)
    return text


def sanitize_diagnostic(value: object, *, secrets: Sequence[str] = ()) -> str:
    """Strip ANSI/controls and redact secrets in O(N), idempotently."""
    text = value if type(value) is str else str(value)
    if not text:
        return ""
    text = _strip_controls_and_ansi(text)
    if secrets:
        text = _redact_exact_secrets(text, secrets)
    text = _redact_pem_and_putty(text)
    text = _collapse_redacted(text)
    text = _redact_headers(text)
    text = _redact_bare_dbl_slash_redacted(text)
    text = _redact_auth_schemes(text)
    text = _redact_uris_and_bare_creds(text)
    text = _redact_kv_and_query(text)
    text = _redact_cli_flags(text)
    text = _redact_prefixed_and_dotted(text)
    text = _collapse_redacted(text)
    return text


def _format_diagnostic(
    value: object,
    *,
    secrets: Sequence[str] = (),
    max_chars: int = MAX_DIAG_CHARS,
) -> str:
    cleaned = sanitize_diagnostic(value, secrets=secrets)
    if "\n" in cleaned or "\t" in cleaned:
        cleaned = sanitize_diagnostic(
            cleaned.replace("\n", " ").replace("\t", " "),
            secrets=secrets,
        )
    cleaned = cleaned.strip()
    if len(cleaned) <= max_chars:
        return cleaned
    cut = max(0, max_chars)
    tail = cleaned.rfind(REDACTED, max(0, cut - len(REDACTED)), cut)
    if tail != -1 and tail + len(REDACTED) > cut:
        cut = tail
    return cleaned[:cut]


# --- Validation helpers ---


def _has_forbidden_char(raw: str) -> bool:
    """Reject all C0/C1/DEL controls (including tab/LF/CR) and Cc/Cf/Cs/Zl/Zp."""
    if _CTRL_RE.search(raw) is not None:
        return True
    if not raw.isascii():
        for ch in raw:
            code = ord(ch)
            if 0xD800 <= code <= 0xDFFF:
                return True
            if code >= 0x80 and unicodedata.category(ch) in _FORBIDDEN_UNICODE_CATEGORIES:
                return True
    return False


def _has_forbidden_raw_stdin_char(raw: str) -> bool:
    """Reject NUL/ANSI/C1/Cc (except ASCII tab/CR/LF) and Cf/Cs/Zl/Zp on raw stdin."""
    if _CTRL_RAW_STDIN_RE.search(raw) is not None:
        return True
    if not raw.isascii():
        for ch in raw:
            code = ord(ch)
            if 0xD800 <= code <= 0xDFFF:
                return True
            if code >= 0x80 and unicodedata.category(ch) in _FORBIDDEN_UNICODE_CATEGORIES:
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


def _validate_timeout(value: object) -> float:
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
    if val <= 0.0:
        raise ValueError("timeout must be positive")
    if val > MAX_TIMEOUT_SECONDS:
        raise ValueError(f"timeout exceeds maximum ({MAX_TIMEOUT_SECONDS}s)")
    return val


def _validate_home(value: object) -> str:
    raw = _require_exact_str(value, "HOME", allow_empty=False, max_bytes=MAX_PATH_BYTES)
    if not os.path.isabs(raw):
        raise ValueError("HOME must be an absolute path")
    if ".." in Path(raw).parts:
        raise ValueError("HOME must not contain '..' segments")
    return raw


def _validate_path_env(value: object, name: str, *, require_abs: bool = True) -> str:
    raw = _require_exact_str(value, name, allow_empty=False, max_bytes=MAX_PATH_BYTES)
    if require_abs and not os.path.isabs(raw):
        raise ValueError(f"{name} must be an absolute path")
    if ".." in Path(raw).parts:
        raise ValueError(f"{name} must not contain '..' segments")
    return raw


def _validate_path_list(value: object) -> str:
    raw = _require_exact_str(value, "PATH", allow_empty=False, max_bytes=MAX_PATH_BYTES)
    for entry in raw.split(os.pathsep):
        if entry and ".." in Path(entry).parts:
            raise ValueError("PATH must not contain '..' segments")
    return raw


def _validate_credential_name(value: object) -> str:
    if type(value) is not str or _has_forbidden_char(value) or value not in SHAPES:
        raise ValueError("unknown or invalid credential name")
    return value


def _validate_credential_value(name: str, value: object) -> str:
    valid_name = _validate_credential_name(name)
    if type(value) is not str or not value or _has_forbidden_char(value):
        raise ValueError(f"{valid_name} value is empty or contains forbidden characters")
    pattern, _described = SHAPES[valid_name]
    if pattern.match(value) is None:
        raise ValueError(f"{valid_name} value does not match expected shape")
    return value


def _longest_ascii_alnum_run(text: str) -> int:
    best = 0
    cur = 0
    for ch in text:
        if ("0" <= ch <= "9") or ("A" <= ch <= "Z") or ("a" <= ch <= "z"):
            cur += 1
            best = max(best, cur)
        else:
            cur = 0
    return best


# --- Bounded stdin I/O ---


def _read_stdin_bounded(stream: Any, *, max_bytes: int = MAX_STDIN_BYTES) -> str:
    if type(max_bytes) is not int or max_bytes < 1 or max_bytes > MAX_STDIN_BYTES:
        raise ValueError("max_bytes out of range")
    if stream is None:
        raise ValueError("stdin is unavailable")

    buf = getattr(stream, "buffer", None)
    if buf is not None:
        try:
            fd = buf.fileno()
        except (AttributeError, OSError, ValueError):
            fd = -1
        if type(fd) is int and fd >= 0:
            try:
                st = os.fstat(fd)
            except OSError:
                st = None
            if st is not None and stat.S_ISREG(st.st_mode) and st.st_size > max_bytes:
                raise ValueError(f"stdin exceeds maximum allowed size ({max_bytes} bytes)")

        chunks: list[bytes] = []
        total = 0
        while True:
            to_read = min(_READ_CHUNK_BYTES, max_bytes - total + 1)
            chunk = buf.read(to_read)
            if not chunk:
                break
            if type(chunk) is not bytes:
                raise ValueError("stdin binary stream returned non-bytes")
            total += len(chunk)
            if total > max_bytes:
                raise ValueError(f"stdin exceeds maximum allowed size ({max_bytes} bytes)")
            chunks.append(chunk)
        try:
            return b"".join(chunks).decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise ValueError("stdin is not valid UTF-8") from exc

    text_chunks: list[str] = []
    total_chars = 0
    while True:
        to_read = min(_READ_CHUNK_BYTES, max_bytes - total_chars + 1)
        chunk = stream.read(to_read)
        if not chunk:
            break
        if type(chunk) is not str:
            raise ValueError("stdin text stream returned non-str")
        total_chars += len(chunk)
        if total_chars > max_bytes:
            raise ValueError(f"stdin exceeds maximum allowed size ({max_bytes} bytes)")
        text_chunks.append(chunk)
    combined = "".join(text_chunks)
    if _LONE_SURROGATE_RE.search(combined) is not None:
        raise ValueError("stdin contains lone UTF-16 surrogates")
    if len(combined.encode("utf-8", errors="strict")) > max_bytes:
        raise ValueError(f"stdin exceeds maximum allowed size ({max_bytes} bytes)")
    return combined


# --- Safe subprocess execution ---


def _build_clean_env(source_env: Mapping[str, str] | None = None) -> dict[str, str]:
    base = os.environ if source_env is None else source_env
    clean: dict[str, str] = {}
    if "HOME" in base:
        clean["HOME"] = _validate_home(base["HOME"])
    for key in _ENV_ALLOWLIST:
        if key == "HOME" or key not in base:
            continue
        raw_val = base[key]
        if key == "PATH":
            clean[key] = _validate_path_list(raw_val)
        elif key in _PATH_ENV_KEYS:
            clean[key] = _validate_path_env(raw_val, key, require_abs=True)
        elif key == "NO_COLOR":
            clean[key] = _require_exact_str(raw_val, key, allow_empty=True, max_bytes=64)
        else:
            clean[key] = _require_exact_str(
                raw_val, key, allow_empty=False, max_bytes=MAX_ENV_VAL_BYTES
            )
    return clean


def _resolve_secretspec_binary(clean_env: Mapping[str, str]) -> str:
    raw_path = clean_env.get("PATH", "")
    abs_entries = [entry for entry in raw_path.split(os.pathsep) if entry and os.path.isabs(entry)]
    if not abs_entries:
        raise ValueError("sudo-secretspec not found in PATH")
    found = shutil.which("sudo-secretspec", path=os.pathsep.join(abs_entries))
    if found is None:
        raise ValueError("sudo-secretspec not found in PATH")
    validated = _validate_path_env(found, "sudo-secretspec", require_abs=True)
    try:
        st = os.stat(validated)
    except OSError as exc:
        raise ValueError(f"sudo-secretspec not accessible: {exc}") from exc
    if (
        not stat.S_ISREG(st.st_mode)
        or (st.st_mode & 0o111) == 0
        or not os.access(validated, os.X_OK)
    ):
        raise ValueError("sudo-secretspec is not an executable regular file")
    return validated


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


def _close_quietly(stream: Any) -> None:
    if stream is not None and not getattr(stream, "closed", False):
        try:
            stream.close()
        except OSError:
            pass


def _run_secretspec_set(
    secretspec_bin: str,
    name: str,
    value: str,
    *,
    env: Mapping[str, str],
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    max_output_bytes: int = MAX_SUBPROCESS_OUTPUT_BYTES,
) -> tuple[int, bytes, bytes]:
    bin_path = _validate_path_env(secretspec_bin, "sudo-secretspec", require_abs=True)
    valid_name = _validate_credential_name(name)
    valid_value = _validate_credential_value(valid_name, value)
    timeout_f = _validate_timeout(timeout)
    if (
        type(max_output_bytes) is not int
        or max_output_bytes < 1
        or max_output_bytes > MAX_SUBPROCESS_OUTPUT_BYTES
    ):
        raise ValueError("max_output_bytes out of range")

    argv = [bin_path, "set", valid_name, "--reason", DEFAULT_REASON]
    input_bytes = valid_value.encode("utf-8", errors="strict")

    proc = subprocess.Popen(
        argv,
        stdin=subprocess.PIPE,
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
    written = 0
    sel = selectors.DefaultSelector()
    try:
        if proc.stdin is not None:
            if input_bytes:
                os.set_blocking(proc.stdin.fileno(), False)
                sel.register(proc.stdin, selectors.EVENT_WRITE, data="stdin")
            else:
                _close_quietly(proc.stdin)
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
                if tag == "stdin":
                    try:
                        n_sent = os.write(fd, input_bytes[written : written + _COPY_CHUNK])
                    except (BlockingIOError, InterruptedError):
                        continue
                    except (BrokenPipeError, OSError):
                        sel.unregister(fileobj)
                        _close_quietly(fileobj)
                        continue
                    written += n_sent
                    if written >= len(input_bytes):
                        sel.unregister(fileobj)
                        _close_quietly(fileobj)
                    continue

                try:
                    chunk = os.read(fd, _COPY_CHUNK)
                except (BlockingIOError, InterruptedError):
                    continue
                if not chunk:
                    sel.unregister(fileobj)
                    _close_quietly(fileobj)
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
        for pipe in (proc.stdin, proc.stdout, proc.stderr):
            _close_quietly(pipe)


def main(
    argv: Sequence[str] | None = None,
    *,
    stdin: Any = None,
    env: Mapping[str, str] | None = None,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
) -> int:
    args = list(sys.argv if argv is None else argv)
    raw_prog = args[0] if args and type(args[0]) is str else "ovh-store.py"
    prog = _format_diagnostic(raw_prog) or "ovh-store.py"

    if (
        len(args) != 2
        or type(args[1]) is not str
        or _has_forbidden_char(args[1])
        or args[1] not in SHAPES
    ):
        print(f"usage: pbpaste | {prog} NAME", file=sys.stderr)
        print(f"known names: {', '.join(sorted(SHAPES))}", file=sys.stderr)
        return 2

    name = args[1]
    pattern, described = SHAPES[name]
    in_stream = sys.stdin if stdin is None else stdin

    try:
        raw_text = _read_stdin_bounded(in_stream, max_bytes=MAX_STDIN_BYTES)
    except KeyboardInterrupt:
        print(f"FAILED {name}: interrupted", file=sys.stderr)
        return 130
    except (ValueError, OSError) as exc:
        print(f"REFUSED {name}: {_format_diagnostic(exc)}", file=sys.stderr)
        return 1

    if _has_forbidden_raw_stdin_char(raw_text):
        print(
            f"REFUSED {name}: value contains forbidden control or invisible characters "
            f"(len={len(raw_text)}). Re-copy from OVH and try again.",
            file=sys.stderr,
        )
        return 1

    value = raw_text.strip(" \t\r\n")
    if not value:
        print(f"REFUSED {name}: nothing on stdin (is the clipboard empty?)", file=sys.stderr)
        return 1
    if _has_forbidden_char(value) or pattern.match(value) is None:
        # Do not try to salvage it: a masked UI rendering looks like a key and is not one.
        print(
            f"REFUSED {name}: value is not the expected shape ({described}). "
            f"len={len(value)} longest-alnum-run={_longest_ascii_alnum_run(value)}. "
            "Re-copy from OVH and try again.",
            file=sys.stderr,
        )
        return 1

    try:
        timeout_f = _validate_timeout(timeout)
        clean_env = _build_clean_env(env)
        secretspec_bin = _resolve_secretspec_binary(clean_env)
        rc, stdout_bytes, stderr_bytes = _run_secretspec_set(
            secretspec_bin,
            name,
            value,
            env=clean_env,
            timeout=timeout_f,
        )
    except KeyboardInterrupt:
        print(f"FAILED {name}: interrupted", file=sys.stderr)
        return 130
    except subprocess.TimeoutExpired:
        print(
            f"FAILED {name}: sudo-secretspec timed out after {timeout_f:g}s",
            file=sys.stderr,
        )
        return 124
    except (ValueError, OSError) as exc:
        print(
            f"FAILED {name}: {_format_diagnostic(exc, secrets=(value,))}",
            file=sys.stderr,
        )
        return 1

    if rc != 0:
        raw_err = stderr_bytes.decode("utf-8", errors="replace").strip()
        if not raw_err and stdout_bytes:
            raw_err = stdout_bytes.decode("utf-8", errors="replace").strip()
        diag = _format_diagnostic(raw_err, secrets=(value,))
        if diag:
            print(f"FAILED {name}: {diag}", file=sys.stderr)
        elif rc < 0:
            print(f"FAILED {name}: terminated by signal {-rc}", file=sys.stderr)
        else:
            print(f"FAILED {name}: exited with status {rc}", file=sys.stderr)
        if 1 <= rc <= 255:
            return rc
        if -127 <= rc <= -1:
            return 128 + (-rc)
        return 1

    # Length only, never the value.
    print(f"OK {name}: stored, len={len(value)}, shape={described}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
