#!/usr/bin/env python3
"""Install the CI-built macOS arm64 btm-mt for the current head of the fork branch.

    install_btm_mt.py [--dest ~/.local/bin/btm-mt]

Never builds anything. It asks GitHub for the head commit of djbclark/bottom's
`middle-truncate-command` branch, finds the successful `fork build` run that
*a push* made for exactly that commit (a PR run could come from anyone, so it is
never used), downloads that run's `btm-macos-arm64` artifact into a fresh private
directory, checks the binary starts, and replaces the destination atomically.
Any failed step stops it; nothing is installed on error.
"""

from __future__ import annotations

import argparse
import errno
import json
import math
import os
import re
import selectors
import signal
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import unicodedata
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any

REPO = "djbclark/bottom"
BRANCH = "middle-truncate-command"
WORKFLOW = "fork-build.yml"
ARTIFACT = "btm-macos-arm64"

REDACTED = "[REDACTED]"
DEFAULT_SUBPROCESS_TIMEOUT = 120.0
VERSION_TIMEOUT = 30.0
MAX_SUBPROCESS_TIMEOUT = 600.0
MAX_SUBPROCESS_OUTPUT_BYTES = 4 * 1024 * 1024
MAX_SUBPROCESS_INPUT_BYTES = 1 * 1024 * 1024
MAX_JSON_BYTES = 1 * 1024 * 1024
MAX_JSON_DEPTH = 32
MAX_JSON_NODES = 10000
MAX_JSON_INT_DIGITS = 64
MAX_TAR_BYTES = 128 * 1024 * 1024
MAX_TAR_MEMBERS = 64
MAX_BINARY_BYTES = 128 * 1024 * 1024
MAX_DIAG_CHARS = 1024
_COPY_CHUNK = 65536
_KILL_GRACE_SECONDS = 0.2
_WAIT_AFTER_KILL_SECONDS = 2.0

_FORBIDDEN_UNICODE_CATEGORIES: frozenset[str] = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})
_IGNORED_DIR_FSYNC_ERRNOS: frozenset[int] = frozenset(
    code
    for code in (
        errno.EINVAL,
        errno.EROFS,
        errno.EBADF,
        getattr(errno, "ENOTSUP", None),
        getattr(errno, "EOPNOTSUPP", None),
    )
    if code is not None
)

_SHA_RE = re.compile(r"\A[0-9a-f]{40}\Z")
_RUN_ID_RE = re.compile(r"\A[0-9]{1,20}\Z")
_REPO_RE = re.compile(r"\A[A-Za-z0-9._-]+/[A-Za-z0-9._-]+\Z")
_SAFE_NAME_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")
_LONE_SURROGATE_STR_RE = re.compile(r"[\ud800-\udfff]")
_HEX4_RE = re.compile(r"\A[0-9A-Fa-f]{4}\Z")

_GH_ENV_ALLOWLIST: frozenset[str] = frozenset(
    {
        "PATH",
        "HOME",
        "USER",
        "LOGNAME",
        "TMPDIR",
        "LANG",
        "LC_ALL",
        "LC_CTYPE",
        "TERM",
        "TZ",
        "XDG_CONFIG_HOME",
        "XDG_CACHE_HOME",
        "XDG_STATE_HOME",
        "XDG_DATA_HOME",
        "GH_CONFIG_DIR",
        "GH_HOST",
        "GH_TOKEN",
        "GITHUB_TOKEN",
        "GH_ENTERPRISE_TOKEN",
        "GH_NO_UPDATE_NOTIFIER",
        "GH_PROMPT_DISABLED",
        "SSL_CERT_FILE",
        "SSL_CERT_DIR",
        "REQUESTS_CA_BUNDLE",
        "HTTPS_PROXY",
        "HTTP_PROXY",
        "NO_PROXY",
        "https_proxy",
        "http_proxy",
        "no_proxy",
    }
)
_MINIMAL_ENV_ALLOWLIST: frozenset[str] = frozenset(
    {"PATH", "HOME", "TMPDIR", "LANG", "LC_ALL", "LC_CTYPE", "TERM", "TZ"}
)
_ALLOWED_RUN_KWARGS: frozenset[str] = frozenset(
    {"timeout", "env", "cwd", "input", "max_output_bytes", "shell"}
)

_OPEN_NOFOLLOW_RO = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
_OPEN_EXCL_WO = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
_OPEN_DIR_RO = os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC

# --- Diagnostic sanitizer (strict O(N), idempotent, zero backtracking) ---

_ANSI_AND_CTRL_RE = re.compile(
    r"\x1b(?:\][^\x07\x1b\n]*(?:\x07|\x1b\\)?|[PX^_][^\x07\x1b\n]*(?:\x07|\x1b\\)?|\[[0-?]*[ -/]*[@-~]|[@-Z\\-_])"
    r"|[\x9d\x90\x98\x9e\x9f][^\x07\x9c\x1b\n]*(?:\x07|\x9c)?"
    r"|\x9b[0-?]*[ -/]*[@-~]"
    r"|[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]"
)
_CF_CS_RE = re.compile(
    r"[\u00ad\u0600-\u0605\u061c\u06dd\u070f\u0890\u0891\u08e2"
    r"\u180e\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff\ufff9-\ufffb"
    r"\ud800-\udfff]"
)
_LINE_SEP_RE = re.compile(r"\r\n|\r|\u2028|\u2029")

_SENSITIVE_HEADERS: tuple[str, ...] = (
    "proxy-authorization",
    "authorization",
    "set-cookie",
    "cookie",
    "x-api-key",
    "x-auth-token",
    "private-token",
    "x-amz-security-token",
    "x-amz-signature",
    "x-amz-credential",
    "x-access-token",
    "x-csrf-token",
    "x-xsrf-token",
    "x-session-token",
    "x-github-token",
    "x-gitlab-token",
    "api-key",
    "apikey",
)
_HDR_FAST_RE = re.compile(
    r"(?<![a-z0-9])"
    r"(?P<name>" + "|".join(re.escape(h) for h in _SENSITIVE_HEADERS) + r")"
    r'(?P<q2>\\"|["\'])?'
    r"[ \t]*:[ \t]*"
)
_HDR_START_RE = re.compile(_HDR_FAST_RE.pattern, re.IGNORECASE)

_AUTH_SCHEME_RE = re.compile(
    r"(?<![A-Za-z0-9_])"
    r"(?P<scheme>AWS4-HMAC-SHA256|Bearer|Basic|Digest|Hawk)"
    r"(?P<ws>[ \t]*(?:\n[ \t]*)?|[ \t]+)",
    re.IGNORECASE,
)
_BENIGN_BASIC_WORDS: frozenset[str] = frozenset(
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
)
_KV_PAIR_LIST_RE = re.compile(
    r"[A-Za-z0-9_-]+="
    r'(?:\\"(?:\\\\|\\[^"\\]|[^"\\\n])*\\"|"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])*\'|[^,\s"\'\n;]+)'
    r"(?:,[ \t]*[A-Za-z0-9_-]+="
    r'(?:\\"(?:\\\\|\\[^"\\]|[^"\\\n])*\\"|"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])*\'|[^,\s"\'\n;]+))*'
)

_PCT_AT = r"%(?:25)?40"
_PCT_SLASH = r"%(?:25)?2f"
_PCT_COLON = r"%(?:25)?3a"
_PCT_EQ = r"%(?:25)?3d"
_PCT_Q = r"%(?:25)?3f"
_PCT_AMP = r"%(?:25)?26"
_PCT_HASH = r"%(?:25)?23"
_PCT_SEMI = r"%(?:25)?3b"
_AT_MARKER_RE = re.compile(rf"@|{_PCT_AT}", re.IGNORECASE)
_DBL_SLASH_RE = re.compile(rf"//|{_PCT_SLASH}{_PCT_SLASH}", re.IGNORECASE)
_SCHEME_SEP_RE = re.compile(
    rf"(?P<scheme>[A-Za-z][A-Za-z0-9+.-]{{0,31}})(?::|{_PCT_COLON})(?://|{_PCT_SLASH}{_PCT_SLASH})",
    re.IGNORECASE,
)
_COLON_MARKER_RE = re.compile(rf":|{_PCT_COLON}", re.IGNORECASE)
_EQ_MARKER_RE = re.compile(rf"=|{_PCT_EQ}", re.IGNORECASE)
_ENC_RED_RE = re.compile(r"(?:\[|%(?:25)?5b)REDACTED(?:\]|%(?:25)?5d)", re.IGNORECASE)
_PORT_PATH_RE = re.compile(rf"\A[0-9]{{1,5}}(?:/|{_PCT_SLASH}|\?|{_PCT_Q})", re.IGNORECASE)
_DOMAIN_SLASH_AT_RE = re.compile(
    rf"\A(?:localhost|[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)(?::[0-9]{{1,5}})?(?:/|{_PCT_SLASH})\Z",
    re.IGNORECASE,
)
_TOKEN_BOUNDARY_RE = re.compile(r"""[^\s"'<>`]+""")
_SLACK_HOOK_RE = re.compile(
    rf"(hooks\.slack\.com(?:/|{_PCT_SLASH})(?:services|workflows|triggers)(?:/|{_PCT_SLASH}))"
    rf"[A-Za-z0-9_-]+(?:/|{_PCT_SLASH})[A-Za-z0-9_-]+(?:/|{_PCT_SLASH})[A-Za-z0-9_-]+",
    re.IGNORECASE,
)

_KV_NAME_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-%")
_ENC_SPLIT_RE = re.compile(rf"(?:{_PCT_Q}|{_PCT_AMP}|{_PCT_HASH}|{_PCT_SEMI}|{_PCT_SLASH})", re.IGNORECASE)
_Q_PREFIX_TAIL_RE = re.compile(rf"(?:\?|&|#|;|{_PCT_Q}|{_PCT_AMP}|{_PCT_HASH}|{_PCT_SEMI})\Z", re.IGNORECASE)
_ENC_Q_PREFIX_RE = re.compile(rf"\A(?:{_PCT_Q}|{_PCT_AMP}|{_PCT_HASH}|{_PCT_SEMI})\Z", re.IGNORECASE)
_ALL_KV_KEYS: frozenset[str] = frozenset(
    {
        "accesstoken",
        "access_token",
        "access-token",
        "refreshtoken",
        "refresh_token",
        "refresh-token",
        "idtoken",
        "id_token",
        "id-token",
        "authtoken",
        "auth_token",
        "auth-token",
        "apitoken",
        "api_token",
        "api-token",
        "bearertoken",
        "bearer_token",
        "bearer-token",
        "sessiontoken",
        "session_token",
        "session-token",
        "privatetoken",
        "private_token",
        "private-token",
        "csrftoken",
        "csrf_token",
        "csrf-token",
        "xsrftoken",
        "xsrf_token",
        "xsrf-token",
        "githubtoken",
        "github_token",
        "github-token",
        "ghtoken",
        "gh_token",
        "gh-token",
        "gitlabtoken",
        "gitlab_token",
        "gitlab-token",
        "bottoken",
        "bot_token",
        "bot-token",
        "oauthtoken",
        "oauth_token",
        "oauth-token",
        "oauth_token_secret",
        "oauth-token-secret",
        "oauth_signature",
        "oauth-signature",
        "oauth_verifier",
        "oauth-verifier",
        "personal_access_token",
        "personal-access-token",
        "x-amz-security-token",
        "x_amz_security_token",
        "x-amz-signature",
        "x_amz_signature",
        "x-amz-credential",
        "x_amz_credential",
        "x-goog-signature",
        "x_goog_signature",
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
        "apikey",
        "api_key",
        "api-key",
        "secretkey",
        "secret_key",
        "secret-key",
        "privatekey",
        "private_key",
        "private-key",
        "accesskey",
        "access_key",
        "access-key",
        "aws_access_key_id",
        "aws_secret_access_key",
        "aws_session_token",
        "signingkey",
        "signing_key",
        "signing-key",
        "encryptionkey",
        "encryption_key",
        "encryption-key",
        "masterkey",
        "master_key",
        "master-key",
        "authkey",
        "auth_key",
        "auth-key",
        "appkey",
        "app_key",
        "app-key",
        "consumerkey",
        "consumer_key",
        "consumer-key",
        "sshkey",
        "ssh_key",
        "ssh-key",
        "gpgkey",
        "gpg_key",
        "gpg-key",
        "clientsecret",
        "client_secret",
        "client-secret",
        "consumersecret",
        "consumer_secret",
        "consumer-secret",
        "appsecret",
        "app_secret",
        "app-secret",
        "webhooksecret",
        "webhook_secret",
        "webhook-secret",
        "signingsecret",
        "signing_secret",
        "signing-secret",
        "sharedsecret",
        "shared_secret",
        "shared-secret",
        "jwtsecret",
        "jwt_secret",
        "jwt-secret",
        "sessionsecret",
        "session_secret",
        "session-secret",
        "authsecret",
        "auth_secret",
        "auth-secret",
        "dbpassword",
        "db_password",
        "db-password",
        "databasepassword",
        "database_password",
        "database-password",
        "redispassword",
        "redis_password",
        "redis-password",
        "smtppassword",
        "smtp_password",
        "smtp-password",
        "sessionid",
        "session_id",
        "session-id",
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
        "signature",
        "sig",
        "sid",
        "hmac",
        "jwt",
        "pass",
        "auth",
        "key",
        "code",
    }
)
_Q_ONLY_KEYS: frozenset[str] = frozenset({"key", "code"})
_KV_SUFFIXES: tuple[str, ...] = tuple(
    sorted({k[-2:] if ("_" in k[-3:] or "-" in k[-3:]) else k[-3:] for k in _ALL_KV_KEYS})
)
_KV_OP_FAST_RE = re.compile(
    r"(?:"
    + "|".join(re.escape(s) for s in _KV_SUFFIXES)
    + r')(?:\\"|["\'])?(?P<op>[ \t]*(?:=|:|%(?:25)?3[da])[ \t]*)'
)
_KV_OP_RE = re.compile(_KV_OP_FAST_RE.pattern, re.IGNORECASE)
_EQ_ONLY_KEYS: frozenset[str] = frozenset({"auth", "pass", "sig", "sid", "hmac", "jwt", "credential", "signature"})
_NORM_SEP_RE = re.compile(r"%(?:25)?5f|%(?:25)?2d", re.IGNORECASE)
_KV_VALUE_STOP_RE = re.compile(rf"{_PCT_AMP}|{_PCT_SEMI}|[&;\s\"'<>`,]", re.IGNORECASE)
_SIMPLE_TOKEN_STOP_RE = re.compile(r"""[ \t\n\r"'<>`,;)\]]""")
_YAML_BLOCK_RE = re.compile(r"\A[|>][+-]?[1-9]?[ \t]*(?:\n|\Z)")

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
_CLI_FLAG_LIKE_RE = re.compile(r"\A--[a-z][a-z0-9-]*\Z")
_CLI_USER_FLAG_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(?:--(?:proxy-)?user(?P<lsep>[ \t]+|=)|-(?P<short>[uU])(?P<ssep>[ \t]*))",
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
    r"|xox[baprs]-[A-Za-z0-9-]{10,}"
    r"|xapp-1-[A-Za-z0-9-]{10,}"
    r"|AIza[0-9A-Za-z_-]{30,}"
    r"|(?:AKIA|ASIA|ABIA|ACCA|AIDA|AROA|AIPA|ANPA|ANVA)[0-9A-Z]{16}(?![A-Za-z0-9])"
    r")"
)
_DOTTED_RUN_RE = re.compile(r"[A-Za-z0-9_.-]{20,}")
_JWT_PART_RE = re.compile(r"\AeyJ[A-Za-z0-9_-]{6,}\Z")
_B64U_RE = re.compile(r"\A[A-Za-z0-9_-]{6,}\Z")
_DISCORD_P1_RE = re.compile(r"\A[MNO][A-Za-z0-9_-]{22,29}\Z")
_DISCORD_P2_RE = re.compile(r"\A[A-Za-z0-9_-]{5,8}\Z")
_DISCORD_P3_RE = re.compile(r"\A[A-Za-z0-9_-]{24,}\Z")
_RED_COLLAPSE_RE = re.compile(r"(?:\[REDACTED\]){2,}|\[\[REDACTED\]\]")


def _strip_controls_and_ansi(text: str) -> str:
    if "\r" in text or "\u2028" in text or "\u2029" in text:
        text = _LINE_SEP_RE.sub("\n", text)
    text = _ANSI_AND_CTRL_RE.sub("", text)
    if not text.isascii():
        text = _CF_CS_RE.sub("", text)
    return text


def _redact_pem_blocks(text: str) -> str:
    if "-----BEGIN " not in text:
        return text
    out: list[str] = []
    pos = 0
    length = len(text)
    while pos < length:
        idx = text.find("-----BEGIN ", pos)
        if idx == -1:
            out.append(text[pos:])
            break
        end_hdr = text.find("-----", idx + 11)
        if end_hdr == -1 or end_hdr - idx > 80:
            out.append(text[pos : idx + 11])
            pos = idx + 11
            continue
        label = text[idx + 11 : end_hdr]
        if "PRIVATE KEY" not in label.upper():
            out.append(text[pos : end_hdr + 5])
            pos = end_hdr + 5
            continue
        out.append(text[pos:idx])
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
            if "PRIVATE KEY" in text[eidx + 9 : eend].upper():
                found_end = eend + 5
                break
            search = eend + 5
        if found_end == -1:
            pos = length
            break
        pos = found_end
    return "".join(out)


def _find_closing_delim(text: str, start: int, delim: str, *, stop_at_newline: bool = True) -> int:
    length = len(text)
    i = start
    if delim == '\\"':
        while i < length:
            ch = text[i]
            if stop_at_newline and ch == "\n":
                return i
            if ch == "\\" and i + 1 < length:
                if text[i + 1] == '"':
                    return i
                i += 2
                continue
            i += 1
        return length
    while i < length:
        ch = text[i]
        if stop_at_newline and ch == "\n":
            return i
        if ch == "\\" and i + 1 < length:
            i += 2
            continue
        if ch == delim:
            return i
        i += 1
    return length


def _consume_obs_fold(text: str, pos: int) -> int:
    length = len(text)
    while pos < length and text[pos] == "\n":
        nxt = pos + 1
        if nxt < length and text[nxt] in (" ", "\t"):
            nl = text.find("\n", nxt)
            pos = length if nl == -1 else nl
            continue
        break
    return pos


def _leading_quote(text: str, start: int) -> str:
    if start >= 2 and text[start - 2 : start] == '\\"':
        return '\\"'
    if start >= 1 and text[start - 1] in ('"', "'"):
        return text[start - 1]
    return ""


def _redact_headers(text: str) -> str:
    if ":" not in text:
        return text
    low = text.lower()
    hdr_re = _HDR_FAST_RE if len(low) == len(text) else _HDR_START_RE
    scan_text = low if hdr_re is _HDR_FAST_RE else text
    m = hdr_re.search(scan_text)
    if not m:
        return text
    out: list[str] = []
    pos = 0
    length = len(text)
    while m is not None:
        q1 = _leading_quote(text, m.start())
        q2 = m.group("q2") or ""
        if q1 and q2 and q1 != q2:
            out.append(text[pos : m.end()])
            pos = m.end()
            m = hdr_re.search(scan_text, pos)
            continue
        out.append(text[pos : m.end()])
        val_start = m.end()
        if q1 and not q2:
            end = _find_closing_delim(text, val_start, q1)
            out.append(REDACTED)
            pos = end
            m = hdr_re.search(scan_text, pos)
            continue
        if q1 and q2 and val_start < length and text.startswith('\\"', val_start):
            end = _find_closing_delim(text, val_start + 2, '\\"')
            if end + 2 <= length and text.startswith('\\"', end):
                out.append('\\"')
                out.append(REDACTED)
                out.append('\\"')
                pos = end + 2
                m = hdr_re.search(scan_text, pos)
                continue
        if q1 and q2 and val_start < length and text[val_start] in ('"', "'"):
            q = text[val_start]
            end = _find_closing_delim(text, val_start + 1, q)
            if end < length and text[end] == q:
                out.append(q)
                out.append(REDACTED)
                out.append(q)
                pos = end + 1
                m = hdr_re.search(scan_text, pos)
                continue
        nl = text.find("\n", val_start)
        end = length if nl == -1 else nl
        val_head = text[val_start:end].strip()
        end = _consume_obs_fold(text, end)
        if (
            end < length
            and text[end] == "\n"
            and (not val_head or val_head.upper() in ("BEARER", "BASIC", "DIGEST", "HAWK", "TOKEN", "AWS4-HMAC-SHA256"))
        ):
            nxt_start = end + 1
            nxt_nl = text.find("\n", nxt_start)
            nxt_end = length if nxt_nl == -1 else nxt_nl
            nxt_line = text[nxt_start:nxt_end]
            if nxt_line.strip() and not _HDR_START_RE.match(nxt_line):
                end = _consume_obs_fold(text, nxt_end)
        out.append(REDACTED)
        pos = end
        m = hdr_re.search(scan_text, pos)
    out.append(text[pos:])
    return "".join(out)


def _consume_token_with_brackets(text: str, start: int) -> int:
    m = _SIMPLE_TOKEN_STOP_RE.search(text, start)
    end = len(text) if m is None else m.start()
    if "[" not in text[start:end]:
        return end
    length = len(text)
    i = start
    depth = 0
    while i < length:
        ch = text[i]
        if ch in " \t\n\r\"'<>`,;":
            break
        if ch == "[":
            depth += 1
        elif ch == "]":
            if depth > 0:
                depth -= 1
            elif i + 1 < length and text[i + 1] not in " \t\n\r\"'<>`,;)&":
                i += 1
                continue
            else:
                break
        elif ch == ")":
            break
        i += 1
    return i


def _looks_like_basic_cred(tok: str) -> bool:
    if not tok:
        return False
    if tok.startswith((REDACTED, "[[")):
        return True
    if tok.lower() in _BENIGN_BASIC_WORDS:
        return False
    if any(ch in "0123456789+/=_" for ch in tok):
        return True
    if any(ch.isupper() for ch in tok[1:]):
        return True
    return len(tok) >= 12


def _redact_auth_schemes(text: str) -> str:
    if not _AUTH_SCHEME_RE.search(text):
        return text
    out: list[str] = []
    pos = 0
    length = len(text)
    while pos < length:
        m = _AUTH_SCHEME_RE.search(text, pos)
        if not m:
            out.append(text[pos:])
            break
        scheme = m.group("scheme")
        scheme_low = scheme.lower()
        ws = m.group("ws")
        val_start = m.end()
        if not ws or val_start >= length:
            out.append(text[pos:val_start])
            pos = val_start
            continue
        out.append(text[pos : m.start()])
        if scheme_low in ("digest", "hawk", "aws4-hmac-sha256"):
            kv = _KV_PAIR_LIST_RE.match(text, val_start)
            if kv:
                out.append(scheme)
                out.append(" ")
                out.append(REDACTED)
                pos = kv.end()
                continue
            if text.startswith(REDACTED, val_start):
                end = _consume_token_with_brackets(text, val_start)
                out.append(scheme)
                out.append(" ")
                out.append(REDACTED)
                pos = end
                continue
            out.append(text[m.start() : val_start])
            pos = val_start
            continue
        # Bearer / Basic
        if text.startswith('\\"', val_start):
            end = _find_closing_delim(text, val_start + 2, '\\"')
            if end + 2 <= length and text.startswith('\\"', end):
                out.append(scheme)
                out.append(' \\"')
                out.append(REDACTED)
                out.append('\\"')
                pos = end + 2
                continue
        if text[val_start] in ('"', "'"):
            q = text[val_start]
            end = _find_closing_delim(text, val_start + 1, q)
            if end < length and text[end] == q:
                out.append(scheme)
                out.append(" ")
                out.append(q)
                out.append(REDACTED)
                out.append(q)
                pos = end + 1
                continue
        end = _consume_token_with_brackets(text, val_start)
        tok = text[val_start:end]
        if not tok:
            out.append(text[m.start() : val_start])
            pos = val_start
            continue
        if scheme_low == "basic" and not _looks_like_basic_cred(tok):
            out.append(text[m.start() : end])
            pos = end
            continue
        out.append(scheme)
        out.append(" ")
        out.append(REDACTED)
        pos = end
    return "".join(out)


def _find_last_at(tok: str) -> tuple[int, int] | None:
    """Return (start, end) of the last '@', '%40', or '%2540' in tok, or None."""
    best: tuple[int, int] | None = None
    low = tok.lower() if "%" in tok else tok
    i = low.rfind("@")
    if i != -1:
        best = (i, i + 1)
    if "%" in tok:
        for pat in ("%2540", "%40"):
            j = low.rfind(pat)
            if j != -1 and (best is None or j > best[0]):
                best = (j, j + len(pat))
    return best


def _rewrite_uri_token(tok: str) -> str:
    prefix_out: list[str] = []
    cur = tok
    while cur:
        first_at_m = _AT_MARKER_RE.search(cur)
        if first_at_m is None:
            prefix_out.append(cur)
            break
        last_at = _find_last_at(cur)
        if last_at is None:
            prefix_out.append(cur)
            break
        at_start = last_at[0]
        dbl = _DBL_SLASH_RE.search(cur, 0, at_start)
        if dbl is None:
            prefix_out.append(_rewrite_bare_at_segment(cur))
            break
        auth_start = dbl.end()
        scheme = ""
        sm = _SCHEME_SEP_RE.search(cur, 0, auth_start)
        if sm and sm.end() == auth_start:
            scheme = sm.group("scheme").lower()
        prefix_part = cur[:auth_start]
        if scheme in ("file",):
            prefix_out.append(cur)
            break
        # If there is an unencoded "?" or "#" before "@" and NO credential colon before it,
        # avoid eating benign query strings like "https://example.com/search?email=a@b.com",
        # while still inspecting the tail for nested URIs or bare user:pass@host.
        q_idx = -1
        for sep_ch in ("?", "#"):
            idx = cur.find(sep_ch, auth_start, at_start)
            if idx != -1 and (q_idx == -1 or idx < q_idx):
                q_idx = idx
        if q_idx != -1:
            pre_q = cur[auth_start:q_idx]
            cm = _COLON_MARKER_RE.search(pre_q)
            has_cred_colon = False
            if cm is not None:
                after_c = pre_q[cm.end() :]
                if not _PORT_PATH_RE.match(after_c):
                    has_cred_colon = True
            if not has_cred_colon:
                prefix_out.append(cur[: q_idx + 1])
                cur = cur[q_idx + 1 :]
                continue
        # Check if multiple "@" exist with a host+path before the final "@" (e.g., https://u:p@host/users/@alice).
        if first_at_m.start() < at_start:
            between = cur[first_at_m.end() : at_start]
            if "/" in between and not _COLON_MARKER_RE.search(cur[first_at_m.end() : cur.find("/", first_at_m.end())]):
                cand_slash = between.find("/")
                if cand_slash > 0 and "." in between[:cand_slash]:
                    at_start = first_at_m.start()
        userinfo = cur[auth_start:at_start]
        if not userinfo:
            prefix_out.append(cur)
            break
        has_colon = _COLON_MARKER_RE.search(userinfo) is not None
        if scheme in ("ssh", "git+ssh") and not has_colon:
            prefix_out.append(cur)
            break
        # Preserve benign path profiles like "https://example.com/@alice".
        if (
            scheme in ("http", "https")
            and not has_colon
            and not _ENC_RED_RE.match(userinfo)
            and _DOMAIN_SLASH_AT_RE.match(userinfo)
        ):
            prefix_out.append(cur)
            break
        if userinfo == REDACTED:
            prefix_out.append(cur)
            break
        prefix_out.append(prefix_part + REDACTED + cur[at_start:])
        break
    return "".join(prefix_out)


def _rewrite_bare_at_segment(tok: str) -> str:
    last_at = _find_last_at(tok)
    if last_at is None:
        return tok
    at_start = last_at[0]
    prefix = tok[:at_start]
    if not prefix:
        return tok
    low_pref = prefix.lower()
    if low_pref.startswith("mailto:"):
        return tok
    cut = 0
    for sep in (",", "("):
        sidx = prefix.rfind(sep)
        if sidx != -1 and sidx + 1 > cut:
            cut = sidx + 1
    eq_m = None
    for em in _EQ_MARKER_RE.finditer(prefix, cut):
        eq_m = em
    if eq_m is not None:
        cut = eq_m.end()
    if cut < len(prefix) and prefix[cut] == "[" and not prefix.startswith(REDACTED, cut) and not prefix.startswith("[[", cut):
        cut += 1
    cred = prefix[cut:]
    if not cred or cred == REDACTED:
        return tok
    has_colon = _COLON_MARKER_RE.search(cred) is not None
    is_red_smug = _ENC_RED_RE.match(cred) is not None
    if not has_colon and not is_red_smug:
        return tok
    return tok[:cut] + REDACTED + tok[at_start:]


def _redact_uris_and_bare_creds(text: str) -> str:
    if not _AT_MARKER_RE.search(text):
        return text
    out: list[str] = []
    pos = 0
    tok_iter = list(_TOKEN_BOUNDARY_RE.finditer(text))
    i = 0
    n_tok = len(tok_iter)
    while i < n_tok:
        m = tok_iter[i]
        out.append(text[pos : m.start()])
        tok = m.group(0)
        # Handle "dbl_slash_red_sp": "https://[REDACTED] secret@host" or "//[REDACTED] secret@host".
        if (
            _DBL_SLASH_RE.search(tok)
            and _ENC_RED_RE.search(tok)
            and not _AT_MARKER_RE.search(tok)
            and i + 1 < n_tok
        ):
            # Look ahead on the same line until "@" or a boundary ("//" / quote / newline).
            nxt_idx = i + 1
            j = nxt_idx
            found_at = -1
            while j < n_tok:
                gap = text[tok_iter[j - 1].end() : tok_iter[j].start()]
                if "\n" in gap:
                    break
                cand = tok_iter[j].group(0)
                if _DBL_SLASH_RE.search(cand):
                    break
                if _AT_MARKER_RE.search(cand):
                    found_at = j
                    break
                if j - i >= 8:
                    break
                j += 1
            if found_at != -1:
                dbl = _DBL_SLASH_RE.search(tok)
                if dbl is not None and _ENC_RED_RE.match(tok[dbl.end() :]):
                    target = tok_iter[found_at].group(0)
                    am = list(_AT_MARKER_RE.finditer(target))[-1]
                    out.append(tok[: dbl.end()])
                    out.append(REDACTED)
                    out.append(target[am.start() :])
                    pos = tok_iter[found_at].end()
                    i = found_at + 1
                    continue
        out.append(_rewrite_uri_token(tok))
        pos = m.end()
        i += 1
    out.append(text[pos:])
    return "".join(out)


def _normalize_kv_name(name: str) -> str:
    return _NORM_SEP_RE.sub(
        lambda m: "_" if m.group(0).lower().endswith("5f") else "-",
        name.lower(),
    )


def _extract_kv_key(text: str, op_start: int) -> tuple[int, str, bool] | None:
    """Inspect at most 72 chars immediately before op_start; return (name_start, norm_key, has_q_prefix) or None."""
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
        parts = list(_ENC_SPLIT_RE.finditer(raw_name))
        if parts:
            last_sep = parts[-1]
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
    if not m:
        return text
    out: list[str] = []
    pos = 0
    length = len(text)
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
            end = _find_closing_delim(text, val_start + 2, '\\"')
            if end + 2 <= length and text.startswith('\\"', end):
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
            end = _find_closing_delim(text, val_start + 1, q)
            if end < length and text[end] == q:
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
            nl = text.find("\n", val_start)
            end = length if nl == -1 else nl
            line_val = text[val_start:end]
            if line_val.strip() in ("null", "None", "true", "false"):
                out.append(line_val)
                pos = end
                m = kv_re.search(scan_text, pos)
                continue
            if _YAML_BLOCK_RE.match(line_val + ("\n" if nl != -1 else "")):
                line_start = text.rfind("\n", 0, name_start) + 1
                base_indent = name_start - line_start
                scan = end
                while scan < length and text[scan] == "\n":
                    nxt = scan + 1
                    nxt_nl = text.find("\n", nxt)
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
        sm = _KV_VALUE_STOP_RE.search(text, val_start)
        raw_end = length if sm is None else sm.start()
        if "]" in text[val_start:raw_end] or ")" in text[val_start:raw_end]:
            val_end = _consume_token_with_brackets(text, val_start)
            end = min(raw_end, val_end) if val_end >= val_start else raw_end
        else:
            end = raw_end
        if end == val_start:
            pos = val_start
            m = kv_re.search(scan_text, pos)
            continue
        val = text[val_start:end]
        if val in ("true", "false", "null", "None"):
            out.append(val)
            pos = end
            m = kv_re.search(scan_text, pos)
            continue
        out.append(REDACTED)
        pos = end
        m = kv_re.search(scan_text, pos)
    out.append(text[pos:])
    return "".join(out)


def _redact_cli_flags(text: str) -> str:
    if "-" not in text:
        return text
    if _CLI_FLAG_RE.search(text):
        out: list[str] = []
        pos = 0
        length = len(text)
        while pos < length:
            m = _CLI_FLAG_RE.search(text, pos)
            if not m:
                out.append(text[pos:])
                break
            val_start = m.end()
            out.append(text[pos:val_start])
            if val_start >= length:
                pos = val_start
                continue
            if text.startswith('\\"', val_start):
                end = _find_closing_delim(text, val_start + 2, '\\"')
                if end + 2 <= length and text.startswith('\\"', end):
                    out.append('\\"')
                    out.append(REDACTED)
                    out.append('\\"')
                    pos = end + 2
                    continue
            if text[val_start] in ('"', "'"):
                q = text[val_start]
                end = _find_closing_delim(text, val_start + 1, q)
                if end < length and text[end] == q:
                    out.append(q)
                    out.append(REDACTED)
                    out.append(q)
                    pos = end + 1
                    continue
            end = _consume_token_with_brackets(text, val_start)
            tok = text[val_start:end]
            if not tok or (m.group("sep") != "=" and _CLI_FLAG_LIKE_RE.match(tok)):
                out.append(tok)
                pos = end
                continue
            out.append(REDACTED)
            pos = end
        text = "".join(out)
    if _CLI_USER_FLAG_RE.search(text):
        out = []
        pos = 0
        length = len(text)
        while pos < length:
            m = _CLI_USER_FLAG_RE.search(text, pos)
            if not m:
                out.append(text[pos:])
                break
            val_start = m.end()
            if val_start >= length:
                out.append(text[pos:val_start])
                pos = val_start
                continue
            if text.startswith('\\"', val_start):
                end = _find_closing_delim(text, val_start + 2, '\\"')
                if end + 2 <= length and text.startswith('\\"', end) and ":" in text[val_start + 2 : end]:
                    out.append(text[pos:val_start])
                    out.append('\\"')
                    out.append(REDACTED)
                    out.append('\\"')
                    pos = end + 2
                    continue
            if text[val_start] in ('"', "'"):
                q = text[val_start]
                end = _find_closing_delim(text, val_start + 1, q)
                if end < length and text[end] == q and ":" in text[val_start + 1 : end]:
                    out.append(text[pos:val_start])
                    out.append(q)
                    out.append(REDACTED)
                    out.append(q)
                    pos = end + 1
                    continue
            end = _consume_token_with_brackets(text, val_start)
            tok = text[val_start:end]
            # Only redact -u/--user when value contains ":" (preserves "python -u script.py").
            if ":" in tok:
                out.append(text[pos:val_start])
                out.append(REDACTED)
                pos = end
                continue
            out.append(text[pos:end])
            pos = end
        text = "".join(out)
    return text


def _redact_dotted_secrets(text: str) -> str:
    if "." not in text:
        return text
    out: list[str] = []
    pos = 0
    for m in _DOTTED_RUN_RE.finditer(text):
        run_str = m.group(0)
        if "." not in run_str:
            continue
        parts = run_str.split(".")
        if len(parts) < 3:
            continue
        rebuilt: list[str] = []
        changed = False
        i = 0
        n = len(parts)
        while i < n:
            if i + 2 < n:
                p0, p1, p2 = parts[i], parts[i + 1], parts[i + 2]
                is_jwt = bool(_JWT_PART_RE.match(p0) and _JWT_PART_RE.match(p1) and _B64U_RE.match(p2))
                is_discord = bool(
                    _DISCORD_P1_RE.match(p0) and _DISCORD_P2_RE.match(p1) and _DISCORD_P3_RE.match(p2)
                )
                if is_jwt or is_discord:
                    rebuilt.append(REDACTED)
                    changed = True
                    i += 3
                    continue
            rebuilt.append(parts[i])
            i += 1
        if changed:
            out.append(text[pos : m.start()])
            out.append(".".join(rebuilt))
            pos = m.end()
    if not pos:
        return text
    out.append(text[pos:])
    return "".join(out)


def _redact_prefixed_tokens_and_jwts(text: str) -> str:
    if "hooks.slack.com" in text.lower():
        text = _SLACK_HOOK_RE.sub(lambda m: m.group(1) + REDACTED, text)
    if _PREFIXED_TOKEN_RE.search(text):
        text = _PREFIXED_TOKEN_RE.sub(REDACTED, text)
    return _redact_dotted_secrets(text)


def sanitize_text(text: str) -> str:
    """Redact ANSI/C1/controls, credentials, headers, URIs, and tokens in strict O(N) time."""
    if type(text) is not str:
        text = str(text)
    if not text:
        return text
    text = _strip_controls_and_ansi(text)
    text = _redact_pem_blocks(text)
    text = _redact_headers(text)
    text = _redact_auth_schemes(text)
    text = _redact_uris_and_bare_creds(text)
    text = _redact_kv_and_query(text)
    text = _redact_cli_flags(text)
    text = _redact_prefixed_tokens_and_jwts(text)
    if REDACTED in text:
        text = _RED_COLLAPSE_RE.sub(REDACTED, text)
    return text


def _format_diagnostic(text: str, *, max_chars: int = MAX_DIAG_CHARS) -> str:
    clean = sanitize_text(text).strip()
    if len(clean) <= max_chars:
        return clean
    truncated = clean[:max_chars]
    # Avoid cutting an uppercase "[REDACTED]" token in half.
    last_open = truncated.rfind("[")
    if last_open != -1 and "]" not in truncated[last_open:] and REDACTED.startswith(truncated[last_open:]):
        truncated = truncated[:last_open]
    return truncated.rstrip() + "..."


# --- Validation helpers ---


def _has_forbidden_unicode(value: str, *, allow_newlines: bool = False, allow_tab: bool = False) -> bool:
    for ch in value:
        if allow_newlines and ch in ("\n", "\r"):
            continue
        if allow_tab and ch == "\t":
            continue
        if unicodedata.category(ch) in _FORBIDDEN_UNICODE_CATEGORIES:
            return True
    return False


def _require_exact_str(
    value: object,
    name: str,
    *,
    allow_empty: bool = False,
    allow_newlines: bool = False,
    allow_tab: bool = False,
) -> str:
    if type(value) is not str:
        raise ValueError(f"{name} must be an exact str")
    if not allow_empty and not value:
        raise ValueError(f"{name} must not be empty")
    if _has_forbidden_unicode(value, allow_newlines=allow_newlines, allow_tab=allow_tab):
        raise ValueError(f"{name} contains forbidden control or format characters")
    return value


def _require_exact_int(
    value: object,
    name: str,
    *,
    minimum: int | None = None,
    maximum: int | None = None,
) -> int:
    if type(value) is not int:
        raise ValueError(f"{name} must be an exact int")
    if minimum is not None and value < minimum:
        raise ValueError(f"{name} must be >= {minimum}")
    if maximum is not None and value > maximum:
        raise ValueError(f"{name} must be <= {maximum}")
    return value


def _require_exact_timeout(value: object) -> float:
    if type(value) is not int and type(value) is not float:
        raise ValueError("timeout must be an exact int or float")
    out = float(value)
    if not math.isfinite(out) or out <= 0.0 or out > MAX_SUBPROCESS_TIMEOUT:
        raise ValueError(f"timeout must be finite and in (0, {MAX_SUBPROCESS_TIMEOUT}]")
    return out


def _validate_home(home: object) -> Path:
    raw = _require_exact_str(home, "HOME")
    if not raw.startswith("/"):
        raise ValueError("HOME must be an absolute path")
    if ".." in raw.split("/"):
        raise ValueError("HOME must not contain '..' segments")
    return Path(raw)


def _validate_path_arg(value: object, name: str, *, allow_relative: bool = False) -> Path:
    raw = _require_exact_str(value, name)
    if ".." in raw.split("/"):
        raise ValueError(f"{name} must not contain '..' segments")
    if not raw.startswith("/"):
        if not allow_relative:
            raise ValueError(f"{name} must be an absolute path")
        cwd = _require_exact_str(os.getcwd(), "cwd")
        if ".." in cwd.split("/") or not cwd.startswith("/"):
            raise ValueError("cwd must be an absolute control-free path without '..'")
        raw = os.path.join(cwd, raw)
    return Path(raw)


def _validate_dest(raw_dest: object) -> Path:
    raw = _require_exact_str(raw_dest, "--dest")
    if raw.endswith("/"):
        raise ValueError("--dest must not end with '/'")
    parts = raw.split("/")
    if ".." in parts:
        raise ValueError("--dest must not contain '..' segments")
    leaf = parts[-1]
    if not leaf or leaf in (".", ".."):
        raise ValueError("--dest must name a file")
    if len(leaf.encode("utf-8", errors="strict")) > 200:
        raise ValueError("--dest filename is too long")
    dest = _validate_path_arg(raw, "--dest", allow_relative=True)
    return dest


def _validate_constants() -> None:
    repo = _require_exact_str(REPO, "REPO")
    if not _REPO_RE.match(repo) or ".." in repo.split("/"):
        raise ValueError("invalid REPO constant")
    branch = _require_exact_str(BRANCH, "BRANCH")
    if branch.startswith("-") or ".." in branch or any(ch.isspace() for ch in branch):
        raise ValueError("invalid BRANCH constant")
    workflow = _require_exact_str(WORKFLOW, "WORKFLOW")
    if not _SAFE_NAME_RE.match(workflow) or ".." in workflow:
        raise ValueError("invalid WORKFLOW constant")
    artifact = _require_exact_str(ARTIFACT, "ARTIFACT")
    if not _SAFE_NAME_RE.match(artifact) or ".." in artifact:
        raise ValueError("invalid ARTIFACT constant")


def _validate_sha(sha: object) -> str:
    val = _require_exact_str(sha, "branch head sha")
    if not _SHA_RE.match(val):
        raise ValueError(f"unexpected branch head: {_format_diagnostic(val)!r}")
    return val


def _validate_run_id(value: object) -> str:
    num = _require_exact_int(value, "databaseId", minimum=1, maximum=(10**20) - 1)
    run_id = str(num)
    if not _RUN_ID_RE.match(run_id):
        raise ValueError("invalid databaseId")
    return run_id


# --- Iterative O(N) strict JSON pre-parse gate ---


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"non-finite JSON constant: {_format_diagnostic(token)}")


def _parse_finite_float(token: str) -> float:
    val = float(token)
    if not math.isfinite(val):
        raise ValueError("non-finite float in JSON")
    return val


def _parse_bounded_int(token: str) -> int:
    digits = token.removeprefix("-")
    if len(digits) > MAX_JSON_INT_DIGITS:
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
    """Validate one JSON string starting at opening quote; reject lone surrogates and raw controls."""
    length = len(raw)
    i = start + 1
    while i < length:
        ch = raw[i]
        code = ord(ch)
        if code < 0x20:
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
                    # Must be immediately followed by valid low surrogate escape \uDC00-\uDFFF.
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
    if _LONE_SURROGATE_STR_RE.search(raw):
        raise ValueError("JSON input contains lone surrogate")
    try:
        encoded = raw.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise ValueError("JSON input is not valid UTF-8") from exc
    if len(encoded) > max_bytes:
        raise ValueError("JSON input exceeds byte limit")

    length = len(raw)
    i = 0
    nodes = 0
    stack: list[str] = []

    def _bump_node() -> None:
        nonlocal nodes
        nodes += 1
        if nodes > max_nodes:
            raise ValueError("JSON exceeds node limit")

    while i < length:
        ch = raw[i]
        if ch in (" ", "\t", "\r", "\n"):
            i += 1
            continue
        if ch == "{":
            _bump_node()
            stack.append("{")
            if len(stack) > max_depth:
                raise ValueError("JSON exceeds depth limit")
            i += 1
            continue
        if ch == "[":
            _bump_node()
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
        if ch == '"':
            _bump_node()
            i = _scan_json_string(raw, i)
            continue
        if ch in (":", ","):
            i += 1
            continue
        if ch == "-" or ("0" <= ch <= "9"):
            _bump_node()
            j = i + 1 if ch == "-" else i
            int_start = j
            while j < length and "0" <= raw[j] <= "9":
                j += 1
            if j == int_start:
                raise ValueError("invalid number in JSON")
            if j - int_start > MAX_JSON_INT_DIGITS:
                raise ValueError("JSON integer exceeds maximum digit limit")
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
            i = j
            continue
        if raw.startswith("true", i):
            _bump_node()
            i += 4
            continue
        if raw.startswith("false", i):
            _bump_node()
            i += 5
            continue
        if raw.startswith("null", i):
            _bump_node()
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


# --- Safe regular-file I/O ---


def _open_regular_readonly(path: Path, *, max_bytes: int) -> tuple[int, os.stat_result]:
    fd = os.open(str(path), _OPEN_NOFOLLOW_RO)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"not a regular file: {_format_diagnostic(str(path))}")
        if st.st_size > max_bytes:
            raise ValueError(f"file exceeds size limit ({max_bytes} bytes)")
        return fd, st
    except BaseException:
        os.close(fd)
        raise


def _read_regular_file_bytes(path: Path, *, max_bytes: int) -> bytes:
    fd, _ = _open_regular_readonly(path, max_bytes=max_bytes)
    try:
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
        return b"".join(chunks)
    finally:
        os.close(fd)


def _read_regular_file_text(path: Path, *, max_bytes: int) -> str:
    data = _read_regular_file_bytes(path, max_bytes=max_bytes)
    return data.decode("utf-8", errors="strict")


def _fsync_dir(dir_path: Path) -> None:
    dir_fd = os.open(str(dir_path), _OPEN_DIR_RO)
    try:
        try:
            os.fsync(dir_fd)
        except OSError as exc:
            if exc.errno not in _IGNORED_DIR_FSYNC_ERRNOS:
                raise
    finally:
        os.close(dir_fd)


def _ensure_dest_writable_target(dest: Path) -> None:
    parent = dest.parent
    try:
        pst = os.stat(str(parent))
    except OSError as exc:
        raise ValueError(f"destination directory unavailable: {_format_diagnostic(str(parent))}") from exc
    if not stat.S_ISDIR(pst.st_mode):
        raise ValueError(f"destination parent is not a directory: {_format_diagnostic(str(parent))}")
    try:
        dst = os.lstat(str(dest))
    except FileNotFoundError:
        return
    if stat.S_ISDIR(dst.st_mode):
        raise ValueError(f"destination is a directory: {_format_diagnostic(str(dest))}")
    if stat.S_ISLNK(dst.st_mode):
        raise ValueError(f"destination is a symlink: {_format_diagnostic(str(dest))}")
    if not stat.S_ISREG(dst.st_mode):
        raise ValueError(f"destination is not a regular file: {_format_diagnostic(str(dest))}")


def _write_all_fd(fd: int, data: bytes) -> None:
    view = memoryview(data)
    written = 0
    total = len(view)
    while written < total:
        try:
            count = os.write(fd, view[written:])
        except InterruptedError:
            continue
        if count <= 0:
            raise OSError(errno.EIO, "short write")
        written += count


def _atomic_write_stream(
    dest: Path,
    writer: Callable[[int], None],
    *,
    mode: int = 0o600,
) -> None:
    _ensure_dest_writable_target(dest)
    fd, staged_name = tempfile.mkstemp(prefix=f".{dest.name}.", dir=str(dest.parent))
    staged_path = Path(staged_name)
    replaced = False
    try:
        os.fchmod(fd, 0o600)
        writer(fd)
        if mode != 0o600:
            os.fchmod(fd, mode)
        os.fsync(fd)
        os.close(fd)
        fd = -1
        _ensure_dest_writable_target(dest)
        os.replace(str(staged_path), str(dest))
        replaced = True
        _fsync_dir(dest.parent)
    finally:
        if fd >= 0:
            os.close(fd)
        if not replaced:
            try:
                os.unlink(str(staged_path))
            except FileNotFoundError:
                pass


def _atomic_write_bytes(dest: Path, data: bytes, *, mode: int = 0o600) -> None:
    if type(data) is not bytes:
        raise ValueError("data must be bytes")
    _atomic_write_stream(dest, lambda fd: _write_all_fd(fd, data), mode=mode)


# --- Safe subprocess runner ---


def _build_clean_env(
    cmd0: str,
    source_env: Mapping[str, str] | None = None,
) -> dict[str, str]:
    base = os.environ if source_env is None else source_env
    if "HOME" not in base:
        raise ValueError("HOME is required")
    home_val = _validate_home(base["HOME"])
    base_name = os.path.basename(cmd0)
    allowlist = _GH_ENV_ALLOWLIST if base_name == "gh" else _MINIMAL_ENV_ALLOWLIST
    clean: dict[str, str] = {"HOME": str(home_val)}
    for key in allowlist:
        if key == "HOME" or key not in base:
            continue
        raw_val = base[key]
        if type(key) is not str or type(raw_val) is not str:
            raise ValueError(f"environment variable {key!r} must be exact str")
        if "=" in key or "\x00" in key or "\x00" in raw_val:
            raise ValueError(f"invalid environment variable {key!r}")
        if _LONE_SURROGATE_STR_RE.search(raw_val):
            raise ValueError(f"environment variable {key!r} contains lone surrogate")
        if key in ("PATH", "TMPDIR", "XDG_CONFIG_HOME", "XDG_CACHE_HOME", "XDG_STATE_HOME", "XDG_DATA_HOME", "GH_CONFIG_DIR"):
            _require_exact_str(raw_val, key, allow_empty=False)
        clean[key] = raw_val
    if base_name == "gh":
        clean["GH_PROMPT_DISABLED"] = "1"
        clean["GH_NO_UPDATE_NOTIFIER"] = "1"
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
    timeout: float = DEFAULT_SUBPROCESS_TIMEOUT,
    env: Mapping[str, str] | None = None,
    cwd: str | None = None,
    input_data: bytes | None = None,
    max_output_bytes: int = MAX_SUBPROCESS_OUTPUT_BYTES,
) -> tuple[int, bytes, bytes]:
    argv = list(cmd)
    if not argv:
        raise ValueError("command must not be empty")
    for idx, arg in enumerate(argv):
        _require_exact_str(arg, f"cmd[{idx}]", allow_empty=(idx > 0))
    timeout_f = _require_exact_timeout(timeout)
    max_out = _require_exact_int(max_output_bytes, "max_output_bytes", minimum=1, maximum=MAX_SUBPROCESS_OUTPUT_BYTES * 4)
    clean_cwd: str | None = None
    if cwd is not None:
        clean_cwd = str(_validate_path_arg(cwd, "cwd", allow_relative=True))
    clean_env = _build_clean_env(argv[0], env)
    if input_data is not None:
        if type(input_data) is not bytes:
            raise ValueError("input must be bytes or str")
        if len(input_data) > MAX_SUBPROCESS_INPUT_BYTES:
            raise ValueError("subprocess input exceeds byte limit")

    stdin_mode = subprocess.PIPE if input_data is not None else subprocess.DEVNULL
    proc = subprocess.Popen(
        argv,
        stdin=stdin_mode,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        shell=False,
        close_fds=True,
        start_new_session=True,
        env=clean_env,
        cwd=clean_cwd,
    )
    deadline = time.monotonic() + timeout_f
    stdout_chunks: list[bytes] = []
    stderr_chunks: list[bytes] = []
    stdout_len = 0
    stderr_len = 0
    stdin_offset = 0
    sel = selectors.DefaultSelector()
    try:
        if proc.stdout is not None:
            os.set_blocking(proc.stdout.fileno(), False)
            sel.register(proc.stdout, selectors.EVENT_READ, data="stdout")
        if proc.stderr is not None:
            os.set_blocking(proc.stderr.fileno(), False)
            sel.register(proc.stderr, selectors.EVENT_READ, data="stderr")
        if input_data is not None and proc.stdin is not None:
            if not input_data:
                proc.stdin.close()
            else:
                os.set_blocking(proc.stdin.fileno(), False)
                sel.register(proc.stdin, selectors.EVENT_WRITE, data="stdin")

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
                        payload = input_data if input_data is not None else b""
                        written = os.write(fd, payload[stdin_offset : stdin_offset + _COPY_CHUNK])
                    except (BlockingIOError, InterruptedError):
                        continue
                    except BrokenPipeError:
                        sel.unregister(fileobj)
                        fileobj.close()
                        continue
                    stdin_offset += written
                    if input_data is None or stdin_offset >= len(input_data):
                        sel.unregister(fileobj)
                        fileobj.close()
                    continue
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
                    if stdout_len > max_out:
                        _kill_process_group(proc)
                        raise ValueError(f"subprocess stdout exceeded {max_out} bytes")
                    stdout_chunks.append(chunk)
                else:
                    stderr_len += len(chunk)
                    if stderr_len > max_out:
                        _kill_process_group(proc)
                        raise ValueError(f"subprocess stderr exceeded {max_out} bytes")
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
            if pipe is not None and not pipe.closed:
                try:
                    pipe.close()
                except OSError:
                    pass


def run(*cmd: str, **kw: Any) -> str:
    """Run a command without a shell with bounded streaming capture and sanitized errors."""
    for key in kw:
        if key not in _ALLOWED_RUN_KWARGS:
            raise TypeError(f"unexpected keyword argument {key!r}")
    if "shell" in kw and kw["shell"] is not False:
        raise ValueError("shell=True is forbidden")
    timeout = kw.get("timeout", DEFAULT_SUBPROCESS_TIMEOUT)
    env = kw.get("env")
    cwd = kw.get("cwd")
    raw_input = kw.get("input")
    input_bytes: bytes | None = None
    if raw_input is not None:
        if type(raw_input) is str:
            if _LONE_SURROGATE_STR_RE.search(raw_input):
                raise ValueError("input contains lone surrogate")
            input_bytes = raw_input.encode("utf-8", errors="strict")
        elif type(raw_input) is bytes:
            input_bytes = raw_input
        else:
            raise ValueError("input must be exact str or bytes")
    max_output_bytes = kw.get("max_output_bytes", MAX_SUBPROCESS_OUTPUT_BYTES)

    rc, out_b, err_b = _run_capture(
        cmd,
        timeout=timeout,
        env=env,
        cwd=cwd,
        input_data=input_bytes,
        max_output_bytes=max_output_bytes,
    )
    if rc != 0:
        detail_b = err_b.strip() or out_b.strip()
        try:
            detail_s = detail_b.decode("utf-8", errors="strict")
        except UnicodeDecodeError:
            detail_s = "<non-utf8 output>"
        cmd_label = _format_diagnostic(" ".join(cmd[:3]), max_chars=256)
        sys.exit(f"failed: {cmd_label}...: {_format_diagnostic(detail_s)}")
    try:
        return out_b.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        cmd_label = _format_diagnostic(" ".join(cmd[:3]), max_chars=256)
        sys.exit(f"failed: {cmd_label}...: invalid UTF-8 output")


# --- Safe tarball extraction ---


def _extract_btm_binary(tar_path: Path, dest_path: Path) -> tuple[int, int, int]:
    """Extract only the regular-file member named 'btm' without relying on tarfile filter=data."""
    tar_fd, tar_st = _open_regular_readonly(tar_path, max_bytes=MAX_TAR_BYTES)
    if tar_st.st_size <= 0:
        os.close(tar_fd)
        raise ValueError("artifact archive is empty")
    try:
        with os.fdopen(tar_fd, "rb") as fobj:
            tar_fd = -1
            with tarfile.open(fileobj=fobj, mode="r:gz") as tar:
                member_count = 0
                btm_member: tarfile.TarInfo | None = None
                while True:
                    member = tar.next()
                    if member is None:
                        break
                    member_count += 1
                    if member_count > MAX_TAR_MEMBERS:
                        raise ValueError("artifact archive exceeds member limit")
                    mname = _require_exact_str(member.name, "archive member name")
                    if mname.startswith("/") or ".." in mname.split("/"):
                        raise ValueError("artifact archive contains unsafe path")
                    if mname == "btm":
                        if btm_member is not None:
                            raise ValueError("artifact archive contains duplicate 'btm' member")
                        if not member.isreg():
                            raise ValueError("archive member 'btm' is not a regular file")
                        if type(member.size) is not int or member.size <= 0 or member.size > MAX_BINARY_BYTES:
                            raise ValueError("archive member 'btm' has invalid size")
                        btm_member = member
                if btm_member is None:
                    raise ValueError("artifact archive does not contain regular file 'btm'")
                extracted = tar.extractfile(btm_member)
                if extracted is None:
                    raise ValueError("could not extract 'btm' from artifact archive")
                with extracted:
                    out_fd = os.open(str(dest_path), _OPEN_EXCL_WO, 0o600)
                    try:
                        os.fchmod(out_fd, 0o600)
                        total = 0
                        while True:
                            chunk = extracted.read(_COPY_CHUNK)
                            if not chunk:
                                break
                            total += len(chunk)
                            if total > MAX_BINARY_BYTES or total > btm_member.size:
                                raise ValueError("extracted 'btm' exceeds declared size limit")
                            _write_all_fd(out_fd, chunk)
                        if total != btm_member.size or total <= 0:
                            raise ValueError("extracted 'btm' size mismatch")
                        os.fchmod(out_fd, 0o755)
                        os.fsync(out_fd)
                        fst = os.fstat(out_fd)
                        return fst.st_dev, fst.st_ino, fst.st_size
                    except BaseException:
                        os.close(out_fd)
                        out_fd = -1
                        try:
                            os.unlink(str(dest_path))
                        except FileNotFoundError:
                            pass
                        raise
                    finally:
                        if out_fd >= 0:
                            os.close(out_fd)
    finally:
        if tar_fd >= 0:
            os.close(tar_fd)


def _install_binary_atomic(
    binary: Path,
    dest: Path,
    expected_identity: tuple[int, int, int],
) -> None:
    bin_fd, bin_st = _open_regular_readonly(binary, max_bytes=MAX_BINARY_BYTES)
    try:
        identity = (bin_st.st_dev, bin_st.st_ino, bin_st.st_size)
        if identity != expected_identity or bin_st.st_size <= 0:
            raise ValueError("downloaded binary changed during verification")

        def _copy_from_bin(out_fd: int) -> None:
            total = 0
            while True:
                to_read = min(_COPY_CHUNK, (MAX_BINARY_BYTES - total) + 1)
                try:
                    chunk = os.read(bin_fd, to_read)
                except InterruptedError:
                    continue
                if not chunk:
                    break
                total += len(chunk)
                if total > MAX_BINARY_BYTES or total > bin_st.st_size:
                    raise ValueError("downloaded binary exceeds size limit")
                _write_all_fd(out_fd, chunk)
            if total != bin_st.st_size or total <= 0:
                raise ValueError("downloaded binary size mismatch")

        _atomic_write_stream(dest, _copy_from_bin, mode=0o755)
    finally:
        os.close(bin_fd)


def main(argv: Sequence[str] | None = None) -> int:
    try:
        _validate_constants()
        if "HOME" not in os.environ:
            raise ValueError("HOME is required")
        home = _validate_home(os.environ["HOME"])

        parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
        parser.add_argument("--dest", type=str, default=None)
        args = parser.parse_args(argv)

        if args.dest is None:
            dest = home / ".local" / "bin" / "btm-mt"
        else:
            dest = _validate_dest(args.dest)
        _ensure_dest_writable_target(dest)

        sha = _validate_sha(
            run("gh", "api", f"repos/{REPO}/branches/{BRANCH}", "-q", ".commit.sha").strip()
        )
        raw_runs = run(
            "gh",
            "run",
            "list",
            "-R",
            REPO,
            "--workflow",
            WORKFLOW,
            "--event",
            "push",
            "--branch",
            BRANCH,
            "--commit",
            sha,
            "--status",
            "success",
            "--limit",
            "1",
            "--json",
            "databaseId",
        )
        runs = _strict_json_loads(raw_runs)
        if type(runs) is not list:
            raise ValueError("unexpected workflow run list payload")
        if not runs:
            sys.exit(f"no successful push run of {WORKFLOW} for {sha}; wait for CI or push first")
        first = runs[0]
        if type(first) is not dict or "databaseId" not in first:
            raise ValueError("workflow run entry missing databaseId")
        run_id = _validate_run_id(first["databaseId"])

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = _validate_path_arg(tmp, "temp directory", allow_relative=False)
            run("gh", "run", "download", run_id, "-R", REPO, "-n", ARTIFACT, "-D", str(tmp_path))
            tar_path = tmp_path / f"{ARTIFACT}.tar.gz"
            binary = tmp_path / "btm"
            expected_id = _extract_btm_binary(tar_path, binary)
            run("xattr", "-c", str(binary))
            try:
                version = _format_diagnostic(
                    run(str(binary), "--version", timeout=VERSION_TIMEOUT),
                    max_chars=256,
                )
            except subprocess.TimeoutExpired:
                sys.exit("the downloaded binary did not answer --version within 30 s; nothing installed")
            _install_binary_atomic(binary, dest, expected_id)
        print(f"installed {_format_diagnostic(str(dest), max_chars=512)}: {version}, commit {sha}, run {run_id}")
        return 0
    except (ValueError, OSError, tarfile.TarError, json.JSONDecodeError) as exc:
        sys.exit(f"failed: {_format_diagnostic(str(exc))}")


if __name__ == "__main__":
    sys.exit(main())
