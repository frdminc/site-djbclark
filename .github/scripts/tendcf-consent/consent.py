#!/usr/bin/env python3
"""Helpers for .github/workflows/tendcf-consent.yml (stdlib only).

  decide        does a change touch tendcf?  (first step of the required job, and per commit
                in push-check)
  authority     the AUTHORITY block of the consent artifact
  assemble      the whole consent artifact: AUTHORITY, SUMMARY, EFFECT, then the question
  push-check    the push-time check for direct pushes to the default branch
  nix-changed   did the pushed range change anything under nixos/ or the gate's files (the push
                job then runs the hard checks)

The Nix side (SUMMARY, EFFECT, hard checks) is run.sh. Design: docs/tendcf-consent.md.
"""

from __future__ import annotations

import argparse
import base64
import difflib
import ipaddress
import json
import math
import os
import re
import secrets
import selectors
import stat
import subprocess
import sys
import tempfile
import time
import unicodedata
import urllib.parse
from collections.abc import Sequence
from typing import Any

# ---- what counts as "touching tendcf" ------------------------------------------------------

# Whole files and trees: any change to them touches tendcf. The consent workflow and these
# scripts are in the list so that weakening the gate itself goes through the gate.
TENDCF_FILES = frozenset(
    {
        "nixos/modules/cfengine-tendcf.nix",
        "nixos/pkgs/cfengine-tendcf.nix",
        ".github/workflows/nixos-cfengine-build.yml",
        ".github/workflows/tendcf-consent.yml",
    }
)
TENDCF_PREFIXES = (".github/scripts/tendcf-consent/",)
# Rest of nixos/: touches tendcf when an added or removed line mentions it. This is how
# "any vps-hub line that sets services.cfengine-tendcf.*" and the flake lines that import
# the module or package are caught, without flagging unrelated host edits.
LINE_RE = re.compile(r"cfengine|tendcf|cf-execd|cf-agent", re.IGNORECASE)
# Flake wiring decides which code the host imports. On a PR it counts whole (the consent
# artifact is exactly the place to see an input move); on a push it does not, because the weekly
# nixos-lock-update workflow pushes flake.lock to master directly by design.
FLAKE_WIRING = frozenset({"nixos/flake.nix", "nixos/flake.lock"})

# What the AUTHORITY block shows of the host-flake repository (the host's imported paths).
HOST_PATHSPECS = [
    "nixos",
    ".github/workflows/nixos-cfengine-build.yml",
    ".github/workflows/tendcf-consent.yml",
    ".github/scripts/tendcf-consent",
]
LOCK_PATH = "nixos/flake.lock"
MAX_PATCH_LINES = 2500
GIT_INPUT_TYPES = ("git", "github", "gitlab")
EMPTY_TREE = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"

# ---- hardening bounds & validators ---------------------------------------------------------

MAX_SUBPROCESS_STDOUT = 16 * 1024 * 1024
MAX_DIFF_STDOUT = 32 * 1024 * 1024
MAX_SUBPROCESS_STDERR = 1 * 1024 * 1024
MAX_LOCK_BYTES = 16 * 1024 * 1024
MAX_ARTIFACT_FILE_BYTES = 16 * 1024 * 1024
MAX_REV_LEN = 256
MAX_URL_LEN = 2048
MAX_PATH_LEN = 4096
MAX_HOST_LEN = 253
MAX_TIMEOUT_S = 600
MAX_GH_ATTEMPTS = 20
MAX_GH_DELAY_S = 300
FALLBACK_COMMITS = 20

_DISALLOWED_UNICODE_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})
_WS_CTRL_RE = re.compile(r"[\r\n\t\v\f\x85\u2028\u2029]+")
_CTRL_STRIP_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]+")
_ANSI_START_RE = re.compile(r"\x1b|[\x90\x98\x9b\x9d\x9e\x9f]")
_OSC_END_RE = re.compile(r"\x07|\x18|\x1a|\x1b\\|\x9c")
_ST_END_RE = re.compile(r"\x18|\x1a|\x1b\\|\x9c")
_C1_STR_INTRODUCERS = frozenset({"\x90", "\x98", "\x9e", "\x9f"})

_REV_HEX_RE = re.compile(r"[0-9a-f]{40}", re.ASCII)
_SHORT_HEX_RE = re.compile(r"[0-9a-fA-F]{3,40}", re.ASCII)
_REF_SAFE_RE = re.compile(r"[A-Za-z0-9._/\-+]+", re.ASCII)
_SLUG_PART_RE = re.compile(r"[A-Za-z0-9_.-]+", re.ASCII)
_HOST_LABEL_RE = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", re.ASCII)
_SSH_USER_RE = re.compile(r"[A-Za-z0-9._-]+", re.ASCII)
_SCHEME_PREFIX_RE = re.compile(r"[a-zA-Z][a-zA-Z0-9+.-]{1,31}$", re.ASCII)
_HOST_ARG_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*", re.ASCII)
_BACKTICK_RUN_RE = re.compile(r"`+")
_CHECK1_PASS_RE = re.compile(r"^check 1(?: \([^)\r\n]*\))?: PASS(?:\s|$)")
_CHECK2_PASS_RE = re.compile(r"^check 2(?: \([^)\r\n]*\))?: PASS(?:\s|$)")
_CHECK_ANY_RE = re.compile(r"^check [12](?: \([^)\r\n]*\))?:")

_GIT_SAFE_CONFIG = (
    "-c",
    "core.fsmonitor=false",
    "-c",
    "core.hooksPath=/dev/null",
    "-c",
    "core.pager=cat",
    "-c",
    "core.attributesFile=/dev/null",
    "-c",
    "protocol.ext.allow=never",
    "-c",
    "protocol.file.allow=never",
    "-c",
    "protocol.http.allow=never",
    "-c",
    "diff.external=",
    "-c",
    "gc.auto=0",
)

_GIT_ENV_ALLOWLIST = (
    "PATH",
    "HOME",
    "TMPDIR",
    "TMP",
    "TEMP",
    "USER",
    "LOGNAME",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "REQUESTS_CA_BUNDLE",
    "CURL_CA_BUNDLE",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "NO_PROXY",
    "http_proxy",
    "https_proxy",
    "no_proxy",
)

_GH_ENV_ALLOWLIST = _GIT_ENV_ALLOWLIST + (
    "GH_TOKEN",
    "GITHUB_TOKEN",
    "GH_HOST",
    "GH_CONFIG_DIR",
    "XDG_CONFIG_HOME",
)

_SENSITIVE_PARAM_NAMES = frozenset(
    {
        "token",
        "access_token",
        "access-token",
        "id_token",
        "id-token",
        "refresh_token",
        "refresh-token",
        "auth_token",
        "auth-token",
        "api_key",
        "api-key",
        "apikey",
        "x-api-key",
        "x_api_key",
        "x-auth-token",
        "x-access-token",
        "x-gitlab-token",
        "x-github-token",
        "secret",
        "client_secret",
        "client-secret",
        "password",
        "passwd",
        "pwd",
        "pass",
        "passphrase",
        "sig",
        "signature",
        "x-amz-signature",
        "x-amz-credential",
        "x-amz-security-token",
        "x-goog-signature",
        "x-goog-credential",
        "auth",
        "authorization",
        "proxy-authorization",
        "session",
        "sessionid",
        "session_id",
        "session_token",
        "jsessionid",
        "phpsessid",
        "aspsessionid",
        "private_key",
        "private-key",
        "signing_key",
        "encryption_key",
        "master_key",
        "credential",
        "credentials",
        "sas",
        "cookie",
        "set-cookie",
        "jwt",
        "bearer",
        "aws_secret_access_key",
        "aws_session_token",
        "aws_access_key_id",
        "github_token",
        "gh_token",
        "gitlab_token",
        "slack_token",
        "bot_token",
        "openai_api_key",
        "anthropic_api_key",
        "google_api_key",
        "stripe_api_key",
        "hf_token",
        "npm_token",
        "pypi_token",
    }
)

_ASSIGN_KEY_RE = re.compile(
    r"(?i)\b("
    r"password|passwd|pwd|passphrase|secret|client[_-]secret|"
    r"api[_-]?key|x[_-]api[_-]key|x[_-]auth[_-]token|x[_-]access[_-]token|"
    r"x[_-]gitlab[_-]token|x[_-]github[_-]token|"
    r"access[_-]token|refresh[_-]token|id[_-]token|auth[_-]token|"
    r"bot[_-]token|session[_-]token|session[_-]?id|jsessionid|phpsessid|aspsessionid|"
    r"private[_-]key|signing[_-]key|encryption[_-]key|master[_-]key|"
    r"x[_-]amz[_-]security[_-]token|x[_-]amz[_-]signature|x[_-]amz[_-]credential|"
    r"x[_-]goog[_-]signature|x[_-]goog[_-]credential|"
    r"aws[_-]secret[_-]access[_-]key|aws[_-]session[_-]token|aws[_-]access[_-]key[_-]id|"
    r"github[_-]token|gh[_-]token|gitlab[_-]token|slack[_-]token|"
    r"openai[_-]api[_-]key|anthropic[_-]api[_-]key|google[_-]api[_-]key|"
    r"stripe[_-]api[_-]key|hf[_-]token|npm[_-]token|pypi[_-]token|"
    r"cookie|set[_-]cookie|token"
    r")(\"?'?\s*[:=]\s*)"
    r"("
    r'"(?:[^"\\]|\\.)*"'
    r"|'(?:[^'\\]|\\.)*'"
    r"|[^\s,;\"'&)}]+"
    r")"
)

_KNOWN_AUTH_SCHEMES = frozenset(
    {
        "bearer",
        "basic",
        "token",
        "negotiate",
        "ntlm",
        "oauth",
        "apikey",
        "bot",
        "sapisidhash",
        "digest",
        "aws4-hmac-sha256",
        "hawk",
    }
)
_PARAM_AUTH_SCHEMES = frozenset({"digest", "aws4-hmac-sha256", "hawk"})
_AUTH_HEADER_START_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_-])"
    r"((?:(?:proxy|x)-)?authorization)"
    r"((?:\\*[\"'])?[ \t]*[:=][ \t]*)"
)
_SCHEME_WORD_RE = re.compile(r"[A-Za-z][A-Za-z0-9+._-]{0,31}")
_KV_START_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_-]*=")
_HEADER_NAME_COLON_RE = re.compile(r"[A-Za-z][A-Za-z0-9-]*:")
_HWS_RE = re.compile(r"[ \t]*")
_UNQUOTED_AUTH_TOK_RE = re.compile(r"[^\s,;\"'\\)}\]>]+")
_FAST_AUTH_SPAN_RE = re.compile(r"(?:[ \t]+[^\s,;\"'\\)}\]>\[=:]+(?=[ \t]|$))+")

_RED_SMUG_TAIL = (
    r"(?:[ \t]+(?![A-Za-z][A-Za-z0-9-]*:(?:[ \t]|$))[^\s,;\"'\\)}]+)*"
)
_STANDALONE_BEARER_RE = re.compile(
    r"(?i)\b(bearer)[ \t]+"
    r"((?:\"+(\[+REDACTED\]+)\"+" + _RED_SMUG_TAIL
    + r"|'+(\[+REDACTED\]+)'+" + _RED_SMUG_TAIL
    + r"|\[+REDACTED\]+[^\s,;\"'\\)}]*" + _RED_SMUG_TAIL
    + r"|[A-Za-z0-9._~+/=-]{8,}" + _RED_SMUG_TAIL
    + r"|[^\s,;\"'\\)}]*\[+REDACTED\]+[^\s,;\"'\\)}]*" + _RED_SMUG_TAIL + r"))"
)
_STANDALONE_BASIC_RE = re.compile(
    r"(?i)\b(basic)[ \t]+"
    r"((?:\"+(\[+REDACTED\]+)\"+" + _RED_SMUG_TAIL
    + r"|'+(\[+REDACTED\]+)'+" + _RED_SMUG_TAIL
    + r"|\[+REDACTED\]+[^\s,;\"'\\)}]*" + _RED_SMUG_TAIL
    + r"|[A-Za-z0-9+/=_-]{8,}" + _RED_SMUG_TAIL
    + r"|[^\s,;\"'\\)}]*\[+REDACTED\]+[^\s,;\"'\\)}]*" + _RED_SMUG_TAIL + r"))"
)
_STANDALONE_DIGEST_RE = re.compile(
    r"(?i)\b(digest)[ \t]+(?:\[+REDACTED\]+[^\s,;\"'\\)}]*[ \t]+)*"
    r"([A-Za-z_][A-Za-z0-9_-]*=(?:\"[^\"]*\"|[^\s,;\\}]+)"
    r"(?:\s*,\s*[A-Za-z_][A-Za-z0-9_-]*=(?:\"[^\"]*\"|[^\s,;\\}]+))*)"
)
_STANDALONE_SIGV4_RE = re.compile(
    r"(?i)\b(aws4-hmac-sha256)[ \t]+(?:\[+REDACTED\]+[^\s,;\"'\\)}]*[ \t]+)*"
    r"([A-Za-z_][A-Za-z0-9_-]*=[^\s,;\\}]+(?:\s*,\s*[A-Za-z_][A-Za-z0-9_-]*=[^\s,;\\}]+)*)"
)
_STANDALONE_HAWK_RE = re.compile(
    r"(?i)\b(hawk)[ \t]+(?:\[+REDACTED\]+[^\s,;\"'\\)}]*[ \t]+)*"
    r"([A-Za-z_][A-Za-z0-9_-]*=(?:\"[^\"]*\"|[^\s,;\\}]+)"
    r"(?:\s*,\s*[A-Za-z_][A-Za-z0-9_-]*=(?:\"[^\"]*\"|[^\s,;\\}]+))*)"
)
_SIGV4_CRED_RE = re.compile(
    r"(?i)\b(credential=)([^\s,;\"'&]+/aws4_request)"
)
_SIGV4_SIG_RE = re.compile(
    r"(?i)\b(signature=)([0-9a-f]{16,}|\[REDACTED\][^\s,;\"'&]+|[^\s,;\"'&]+\[REDACTED\][^\s,;\"'&]*)"
)
_SIGV4_REQ_RE = re.compile(
    r"(?i)\b[A-Z0-9]{16,24}/[0-9]{8}/[a-z0-9-]+/[a-z0-9-]+/aws4_request\b"
)
_CURL_USER_RE = re.compile(
    r"(?i)(?:(?<=\s)|^)(-(?:u|-user|-proxy-user))(?:\s+|=)(?:\"[^\"]*\"|'[^']*'|[^\s]+)"
)
_X_ACCESS_TOKEN_RE = re.compile(r"(?i)\b(x-access-token:)([^\s@,;\"']+)")
_NETRC_PW_RE = re.compile(r"(?i)\b(login\s+\S+\s+password\s+)(\S+)")

_PEM_BEGIN_PREFIX = "-----BEGIN "
_PEM_END_PREFIX = "-----END "
_PEM_CLOSE_MARKER = "-----"
_PEM_LABEL_CHARS_RE = re.compile(r"[A-Z0-9 -]*")
# "PRIVATE KEY" also matches ENCRYPTED / SSH2 ENCRYPTED / PGP PRIVATE KEY BLOCK.
_PEM_KEYWORDS = ("PRIVATE KEY", "SECRET KEY")
_PUTTY_KEY_RE = re.compile(r"PuTTY-User-Key-File-[23]:[^\r\n]*")

_API_KEY_RULES: tuple[tuple[tuple[str, ...], re.Pattern[str]], ...] = (
    (("ghp_", "gho_", "ghu_", "ghs_", "ghr_"), re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{16,}")),
    (("github_pat_",), re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}")),
    (("glpat-", "gldt-", "glrt-", "glft-", "glsoat-", "glcbt-"), re.compile(r"\bgl(?:pat|dt|rt|ft|soat|cbt)-[A-Za-z0-9_-]{16,}")),
    (("AKIA", "ASIA", "AGPA", "AIDA", "AROA", "AIPA", "ANPA", "ANVA", "ABIA", "ACCA"), re.compile(r"\b(?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ABIA|ACCA)[0-9A-Z]{16}\b")),
    (("sk-",), re.compile(r"\bsk-(?:ant-|proj-|svcacct-|org-|live-|test-)?[A-Za-z0-9_-]{16,}")),
    (("_live_", "_test_"), re.compile(r"\b[srp]k_(?:live|test)_[A-Za-z0-9]{16,}")),
    (("xoxb-", "xoxa-", "xoxp-", "xoxr-", "xoxs-"), re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}")),
    (("xapp-",), re.compile(r"\bxapp-[A-Za-z0-9-]{16,}")),
    (("hooks.slack.com/services/",), re.compile(r"https://hooks\.slack\.com/services/[A-Za-z0-9/_-]+")),
    (("discord",), re.compile(r"https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/[0-9]+/[A-Za-z0-9_-]+")),
    (("AIza",), re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    (("ya29.",), re.compile(r"\bya29\.[0-9A-Za-z_-]{20,}")),
    (("GOCSPX-",), re.compile(r"\bGOCSPX-[A-Za-z0-9_-]{20,}")),
    (("hf_",), re.compile(r"\bhf_[A-Za-z0-9]{20,}")),
    (("pypi-",), re.compile(r"\bpypi-[A-Za-z0-9_-]{20,}")),
    (("npm_",), re.compile(r"\bnpm_[A-Za-z0-9]{20,}")),
    (("SG.",), re.compile(r"\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}")),
    (("AC", "SK"), re.compile(r"\b(?:AC|SK)[0-9a-fA-F]{32}\b")),
    (("key-",), re.compile(r"\bkey-[0-9a-fA-F]{32}\b")),
    (("dop_v1_", "doo_v1_", "dor_v1_"), re.compile(r"\bdo[por]_v1_[0-9a-f]{32,}\b")),
    (("shpat_", "shpca_", "shppa_", "shpss_"), re.compile(r"\bshp(?:at|ca|pa|ss)_[0-9a-fA-F]{24,}\b")),
    (("hvs.", "hvb."), re.compile(r"\bhv[sb]\.[A-Za-z0-9_-]{20,}")),
    (("glsa_",), re.compile(r"\bglsa_[A-Za-z0-9_]{20,}")),
    ((":AA",), re.compile(r"\b[0-9]{8,10}:AA[A-Za-z0-9_-]{30,}\b")),
    (("AGE-SECRET-KEY-1",), re.compile(r"\bAGE-SECRET-KEY-1[0-9A-Z]{20,}\b")),
    (("eyJ",), re.compile(r"\beyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*")),
)

_ASSIGN_HINT_RE = re.compile(r"pass|pwd|secret|key|tok|sess|sig|cred|cookie")
_URI_OR_PROTO_REL_RE = re.compile(r"://|(?<=[\s=?&;,\"'`<])//|\A//")
_TOKEN_DELIMS = frozenset(" \t\r\n\"'`<>")
_TOKEN_DELIM_RE = re.compile(r"[ \t\r\n\"'`<>]")
_PCT_TRIGGER_RE = re.compile(
    r"(?i)%(?:25){0,2}(?:3a%(?:25){0,2}2f%(?:25){0,2}2f|2f%(?:25){0,2}2f|3d|40)"
)


def _has_disallowed_unicode(text: str) -> bool:
    for ch in text:
        if unicodedata.category(ch) in _DISALLOWED_UNICODE_CATEGORIES:
            return True
    return False


def _validate_path_str(path: Any, label: str = "path") -> str:
    if type(path) is not str:
        raise ValueError(f"invalid {label}: expected string")
    if not path or len(path) > MAX_PATH_LEN:
        raise ValueError(f"invalid {label}: empty or too long")
    if "\x00" in path or _has_disallowed_unicode(path):
        raise ValueError(f"invalid {label}: contains disallowed control character")
    return path


def _validate_rev(rev: Any, label: str = "rev") -> str:
    if type(rev) is not str:
        raise ValueError(f"invalid {label}: expected string")
    if not rev or len(rev) > MAX_REV_LEN:
        raise ValueError(f"invalid {label}: empty or too long")
    if rev.startswith("-") or "\x00" in rev or _has_disallowed_unicode(rev):
        raise ValueError(f"invalid {label}: disallowed character or option prefix")
    if _REV_HEX_RE.fullmatch(rev):
        return rev
    if (
        not _REF_SAFE_RE.fullmatch(rev)
        or ".." in rev
        or "@{" in rev
        or rev.startswith("/")
        or rev.endswith(("/", ".lock"))
        or "//" in rev
        or "/." in rev
    ):
        raise ValueError(f"invalid {label}: malformed revision or ref")
    return rev


def _validate_host(host: Any) -> str:
    if type(host) is not str:
        raise ValueError("invalid host: expected string")
    if (
        not host
        or len(host) > MAX_HOST_LEN
        or _has_disallowed_unicode(host)
        or not _HOST_ARG_RE.fullmatch(host)
    ):
        raise ValueError("invalid host name")
    return host


def _validate_slug(repo_slug: Any) -> str:
    if type(repo_slug) is not str:
        raise ValueError("invalid slug: expected string")
    if _has_disallowed_unicode(repo_slug):
        raise ValueError("invalid slug: disallowed character")
    parts = repo_slug.split("/")
    if len(parts) != 2:
        raise ValueError("invalid slug: expected OWNER/REPO")
    for part in parts:
        if (
            not part
            or part in (".", "..")
            or part.startswith("-")
            or not _SLUG_PART_RE.fullmatch(part)
        ):
            raise ValueError("invalid slug: malformed owner or repository name")
    return repo_slug


def _validate_default_branch(branch: Any) -> str:
    if type(branch) is not str:
        raise ValueError("invalid default branch: expected string")
    if (
        not branch
        or len(branch) > MAX_REV_LEN
        or branch.startswith(("-", "/"))
        or _has_disallowed_unicode(branch)
        or not _REF_SAFE_RE.fullmatch(branch)
        or ".." in branch
        or "@{" in branch
        or branch.endswith(("/", ".lock"))
        or "//" in branch
        or "/." in branch
    ):
        raise ValueError("invalid default branch")
    return branch


def _validate_env_vars(env: dict[str, str]) -> None:
    home = env.get("HOME")
    if home is not None and (
        not home
        or _has_disallowed_unicode(home)
        or not os.path.isabs(home)
        or len(home) > MAX_PATH_LEN
    ):
        raise ValueError("invalid HOME environment variable")
    for key in ("PATH", "TMPDIR", "TMP", "TEMP", "GH_CONFIG_DIR", "XDG_CONFIG_HOME"):
        val = env.get(key)
        if val is not None:
            if _has_disallowed_unicode(val) or "\x00" in val:
                raise ValueError(f"invalid {key} environment variable")
            if key in ("TMPDIR", "TMP", "TEMP") and val and not os.path.isabs(val):
                raise ValueError(f"invalid {key} environment variable: must be absolute")


def _strip_ansi_and_controls(text: str) -> str:
    if "\x1b" in text or any(c in text for c in ("\x90", "\x98", "\x9b", "\x9d", "\x9e", "\x9f")):
        out: list[str] = []
        n = len(text)
        pos = 0
        while pos < n:
            m = _ANSI_START_RE.search(text, pos)
            if m is None:
                out.append(text[pos:])
                break
            idx = m.start()
            if idx > pos:
                out.append(text[pos:idx])
            ch = text[idx]
            if ch == "\x1b":
                if idx + 1 >= n:
                    pos = n
                    break
                nxt = text[idx + 1]
                if nxt == "]":
                    end_m = _OSC_END_RE.search(text, idx + 2)
                    pos = end_m.end() if end_m is not None else n
                elif nxt in ("P", "X", "^", "_"):
                    end_m = _ST_END_RE.search(text, idx + 2)
                    pos = end_m.end() if end_m is not None else n
                elif nxt == "[":
                    j = idx + 2
                    while j < n and 0x30 <= ord(text[j]) <= 0x3F:
                        j += 1
                    while j < n and 0x20 <= ord(text[j]) <= 0x2F:
                        j += 1
                    if j < n and 0x40 <= ord(text[j]) <= 0x7E:
                        j += 1
                    pos = j
                elif 0x20 <= ord(nxt) <= 0x2F:
                    j = idx + 2
                    while j < n and 0x20 <= ord(text[j]) <= 0x2F:
                        j += 1
                    if j < n and 0x30 <= ord(text[j]) <= 0x7E:
                        j += 1
                    pos = j
                elif 0x30 <= ord(nxt) <= 0x7E:
                    pos = idx + 2
                else:
                    pos = idx + 1
            elif ch == "\x9d":
                end_m = _OSC_END_RE.search(text, idx + 1)
                pos = end_m.end() if end_m is not None else n
            elif ch in _C1_STR_INTRODUCERS:
                end_m = _ST_END_RE.search(text, idx + 1)
                pos = end_m.end() if end_m is not None else n
            else:
                # 8-bit CSI (\x9b)
                j = idx + 1
                while j < n and 0x30 <= ord(text[j]) <= 0x3F:
                    j += 1
                while j < n and 0x20 <= ord(text[j]) <= 0x2F:
                    j += 1
                if j < n and 0x40 <= ord(text[j]) <= 0x7E:
                    j += 1
                pos = j
        text = "".join(out)

    text = _WS_CTRL_RE.sub(" ", text)
    text = _CTRL_STRIP_RE.sub("", text)
    if not text.isascii():
        text = "".join(
            ch for ch in text if unicodedata.category(ch) not in _DISALLOWED_UNICODE_CATEGORIES
        )
    return text


def _unquote_layers(value: str, max_layers: int = 3) -> list[str]:
    layers = [value]
    cur = value
    for _ in range(max_layers):
        if "%" not in cur:
            break
        nxt = urllib.parse.unquote(cur)
        if nxt == cur:
            break
        layers.append(nxt)
        cur = nxt
    return layers


def _normalize_param_key(key: str) -> str:
    if "%" in key:
        key = _unquote_layers(key, 3)[-1]
    for sep in ("?", "#", ";"):
        if sep in key:
            key = key.rsplit(sep, 1)[-1]
    return key.strip().lower()


def _is_bracketed_ipv6_head(head: str) -> bool:
    if not head.startswith("["):
        return False
    rb = head.find("]")
    if rb == -1:
        return False
    tail = head[rb + 1 :]
    if tail and not (tail.startswith(":") and tail[1:].isdigit() and 1 <= int(tail[1:]) <= 65535):
        return False
    try:
        ipaddress.ip_address(head[1:rb])
        return True
    except ValueError:
        return False


def _looks_like_host_port_prefix(prefix: str) -> bool:
    if ":" not in prefix or "@" in prefix:
        return True
    slash = prefix.find("/")
    head = prefix[:slash] if slash != -1 else prefix
    if ":" not in head:
        return True
    if head.startswith("["):
        return _is_bracketed_ipv6_head(head)
    host_part, port_part = head.rsplit(":", 1)
    return (
        port_part.isdigit()
        and 1 <= int(port_part) <= 65535
        and ("." in host_part or host_part.lower() == "localhost")
    )


def _is_bare_cred_authority(segment: str) -> bool:
    if not segment or "@" not in segment:
        return False
    lower = segment.lower()
    if lower.startswith("mailto:"):
        return False
    at = segment.rfind("@")
    if at <= 0:
        return False
    if at + 1 < len(segment) and segment[at + 1] in (" ", "\t", "\r", "\n"):
        return False
    ws = max(segment.rfind(" ", 0, at), segment.rfind("\t", 0, at))
    colon = segment.find(":", ws + 1, at)
    return colon > ws


def _redact_bare_cred_in_token(tok: str) -> str:
    if not tok or ":" not in tok or "@" not in tok:
        return tok
    if tok.lower().startswith("mailto:"):
        return tok
    at = tok.rfind("@")
    if at <= 0:
        return tok
    if at + 1 < len(tok) and tok[at + 1] in (" ", "\t", "\r", "\n"):
        return tok
    colon = tok.find(":", 0, at)
    if colon < 0:
        return tok
    if tok[:at] == "[REDACTED]":
        return tok
    return "[REDACTED]" + tok[at:]


def _redact_authority_part(scheme: str, auth_and_path: str) -> tuple[str, bool]:
    if not auth_and_path:
        return auth_and_path, False
    slash_idx = auth_and_path.find("/")
    q_idx = auth_and_path.find("?")
    h_idx = auth_and_path.find("#")

    if q_idx != -1 and (slash_idx == -1 or q_idx < slash_idx) and (h_idx == -1 or q_idx < h_idx):
        before_q = auth_and_path[:q_idx]
        after_q = auth_and_path[q_idx + 1 :]
        if ":" in before_q and "@" in after_q:
            at_in_q = after_q.rfind("@")
            if "=" not in after_q[:at_in_q]:
                return "[REDACTED]" + after_q[at_in_q:], True

    if h_idx != -1 and (slash_idx == -1 or h_idx < slash_idx) and (q_idx == -1 or h_idx < q_idx):
        before_h = auth_and_path[:h_idx]
        after_h = auth_and_path[h_idx + 1 :]
        if ":" in before_h and "@" in after_h:
            at_in_h = after_h.rfind("@")
            return "[REDACTED]" + after_h[at_in_h:], True

    limit = len(auth_and_path)
    for sep_idx in (q_idx, h_idx):
        if sep_idx != -1 and sep_idx < limit:
            limit = sep_idx
    pre_query = auth_and_path[:limit]
    rest = auth_and_path[limit:]

    at_idx = pre_query.rfind("@")
    if at_idx == -1:
        return auth_and_path, False

    if slash_idx != -1 and slash_idx < limit and at_idx > slash_idx:
        head = pre_query[:slash_idx]
        if ":" in head and not _is_bracketed_ipv6_head(head):
            return "[REDACTED]" + pre_query[at_idx:] + rest, True
        return auth_and_path, False

    userinfo = pre_query[:at_idx]
    if not userinfo:
        return auth_and_path, False
    if scheme == "ssh" and userinfo == "git":
        return auth_and_path, False
    if userinfo == "[REDACTED]":
        return auth_and_path, False
    return "[REDACTED]" + pre_query[at_idx:] + rest, True


def _value_contains_secret(val: str) -> bool:
    if not val or val == "[REDACTED]":
        return False
    for layer in _unquote_layers(val, 3):
        if "://" in layer:
            idx = layer.find("://")
            while idx != -1:
                sch_start = idx
                while sch_start > 0 and idx - sch_start < 32:
                    c = layer[sch_start - 1]
                    if c.isalnum() or c in "+.-":
                        sch_start -= 1
                    else:
                        break
                scheme = layer[sch_start:idx].lower()
                eff_scheme = scheme if (scheme and _SCHEME_PREFIX_RE.fullmatch(scheme)) else ""
                _, changed = _redact_authority_part(eff_scheme, layer[idx + 3 :])
                if changed:
                    return True
                qpos = layer.find("?", idx + 3)
                if qpos != -1 and _query_has_secret(layer[qpos + 1 :]):
                    return True
                idx = layer.find("://", idx + 3)
        if layer.startswith("//"):
            _, changed = _redact_authority_part("", layer[2:])
            if changed:
                return True
        if _query_has_secret(layer):
            return True
        if "://" not in layer and _is_bare_cred_authority(layer):
            return True
        if "://" not in layer and not layer.startswith("//"):
            # Handle embedded "://" / "//" after delimiters
            for marker in ("=//", "?//", "&//", ";//"):
                mpos = layer.find(marker)
                if mpos != -1:
                    _, changed = _redact_authority_part("", layer[mpos + 3 :])
                    if changed:
                        return True
    return False


def _query_has_secret(query: str) -> bool:
    if not query:
        return False
    if "=" not in query:
        return "://" not in query and _is_bare_cred_authority(query)
    for part in query.split("&"):
        subparts = part.split(";") if ";" in part else (part,)
        for sp in subparts:
            if "=" not in sp:
                if "://" not in sp and _is_bare_cred_authority(sp):
                    return True
                continue
            k, v = sp.split("=", 1)
            k_norm = _normalize_param_key(k)
            if v and v != "[REDACTED]" and (
                k_norm in _SENSITIVE_PARAM_NAMES or (k_norm == "code" and len(v) >= 12)
            ):
                return True
    return False


def _redact_query_string(query: str) -> str:
    if not query:
        return query
    if "=" not in query:
        if "%" in query or "://" in query or "//" in query or ("@" in query and ":" in query):
            return _redact_standalone_kv_and_pct(query)
        return query
    out_parts: list[str] = []
    # Preserve fragment if present
    frag = ""
    hpos = query.find("#")
    if hpos != -1:
        frag = query[hpos:]
        query = query[:hpos]
    for part in query.split("&"):
        if "=" not in part:
            if "%" in part or "://" in part or "//" in part or ("@" in part and ":" in part):
                out_parts.append(_redact_kv_piece(part))
            else:
                out_parts.append(part)
            continue
        k, v = part.split("=", 1)
        k_norm = _normalize_param_key(k)
        if (
            v
            and v != "[REDACTED]"
            and (
                k_norm in _SENSITIVE_PARAM_NAMES
                or (k_norm == "code" and len(v) >= 12)
                or _value_contains_secret(v)
            )
        ):
            out_parts.append(f"{k}=[REDACTED]")
        elif ":" in k and "@" in k:
            out_parts.append(f"{_redact_bare_cred_in_token(k)}={v}")
        else:
            out_parts.append(part)
    result = "&".join(out_parts)
    if frag:
        result += _redact_uris_and_queries(frag)
    return result


def _redact_path_and_rest(tok: str) -> str:
    if not tok:
        return tok
    qpos = tok.find("?")
    hpos = tok.find("#")
    if qpos != -1 and (hpos == -1 or qpos < hpos):
        path_part = tok[:qpos]
        rest = "?" + _redact_query_string(tok[qpos + 1 :])
    elif hpos != -1:
        path_part = tok[:hpos]
        rest = "#" + _redact_query_string(tok[hpos + 1 :])
    else:
        path_part = tok
        rest = ""
    if path_part:
        slash = path_part.find("/")
        if slash != -1:
            head = path_part[:slash]
            sub = path_part[slash:]
            if ";" in sub and ("=" in sub or "%" in sub):
                semi_parts = sub.split(";")
                rebuilt = [semi_parts[0]]
                for sp in semi_parts[1:]:
                    rebuilt.append(_redact_kv_piece(sp))
                sub = ";".join(rebuilt)
            if "%" in sub and _PCT_TRIGGER_RE.search(sub):
                segs = sub.split("/")
                sub = "/".join(
                    "[REDACTED]"
                    if ("%" in seg and _PCT_TRIGGER_RE.search(seg) and _value_contains_secret(seg))
                    else seg
                    for seg in segs
                )
            if ":" in sub and "@" in sub:
                at = sub.rfind("@")
                colon = sub.find(":", 0, at)
                if colon >= 0:
                    rslash = sub.rfind("/", 0, colon)
                    if rslash >= 0:
                        sub = sub[: rslash + 1] + _redact_bare_cred_in_token(sub[rslash + 1 :])
                    else:
                        sub = _redact_bare_cred_in_token(sub)
            path_part = head + sub
    return path_part + rest


def _find_token_end(text: str, start: int) -> int:
    m = _TOKEN_DELIM_RE.search(text, start)
    return m.start() if m is not None else len(text)


def _redact_standalone_kv_and_pct(text: str) -> str:
    if not text or ("=" not in text and "%" not in text and ("@" not in text or ":" not in text)):
        return text
    if (
        "=" not in text
        and ("@" not in text or ":" not in text)
        and "%" in text
        and not _PCT_TRIGGER_RE.search(text)
    ):
        return text
    parts_out: list[str] = []
    pos = 0
    ln = len(text)
    while pos < ln:
        dm = _TOKEN_DELIM_RE.search(text, pos)
        end = dm.start() if dm is not None else ln
        if end > pos:
            tok = text[pos:end]
            if "=" in tok:
                buf: list[str] = []
                seg_start = 0
                for j, ch in enumerate(tok):
                    if ch in ("?", "&", ";"):
                        buf.append(_redact_kv_piece(tok[seg_start:j]))
                        buf.append(ch)
                        seg_start = j + 1
                buf.append(_redact_kv_piece(tok[seg_start:]))
                parts_out.append("".join(buf))
            elif "%" in tok and _PCT_TRIGGER_RE.search(tok) and _value_contains_secret(tok):
                parts_out.append("[REDACTED]")
            elif ":" in tok and "@" in tok:
                parts_out.append(_redact_bare_cred_in_token(tok))
            else:
                parts_out.append(tok)
        if dm is None:
            break
        parts_out.append(text[end : end + 1])
        pos = end + 1
    return "".join(parts_out)


def _redact_uris_and_queries(text: str) -> str:
    if (
        "://" not in text
        and "//" not in text
        and "=" not in text
        and "%" not in text
        and ("@" not in text or ":" not in text)
    ):
        return text
    if "://" not in text and "//" not in text:
        return _redact_standalone_kv_and_pct(text)
    matches = list(_URI_OR_PROTO_REL_RE.finditer(text))
    if not matches:
        return _redact_standalone_kv_and_pct(text)
    out: list[str] = []
    n = len(text)
    pos = 0
    mi = 0
    num_m = len(matches)
    delim_pos = -1
    while mi < num_m:
        m = matches[mi]
        m_start = m.start()
        m_end = m.end()
        if m_start < pos:
            mi += 1
            continue
        mi += 1
        if m.group(0) == "://":
            sch_start = m_start
            while sch_start > pos and m_start - sch_start < 32:
                c = text[sch_start - 1]
                if c.isalnum() or c in "+.-":
                    sch_start -= 1
                else:
                    break
            raw_scheme = text[sch_start:m_start].lower()
            valid_scheme = bool(raw_scheme and _SCHEME_PREFIX_RE.fullmatch(raw_scheme))
            scheme = raw_scheme if valid_scheme else ""
            gap_end = sch_start if valid_scheme else m_start
            gap = text[pos:gap_end]
            if gap:
                out.append(
                    _redact_standalone_kv_and_pct(gap)
                    if ("=" in gap or "%" in gap or ("@" in gap and ":" in gap))
                    else gap
                )
            out.append(text[gap_end:m_end])
            if delim_pos < m_end:
                delim_pos = _find_token_end(text, m_end)
            tok_end = _find_next_url_split(text, m_end, delim_pos, matches[mi]) if mi < num_m else delim_pos
            tok = text[m_end:tok_end]
            redacted_tok = _redact_authority_part(scheme, tok)[0] if "@" in tok else tok
            if "?" in redacted_tok or "#" in redacted_tok or "/" in redacted_tok:
                redacted_tok = _redact_path_and_rest(redacted_tok)
            out.append(redacted_tok)
            pos = tok_end
        else:
            gap = text[pos:m_start]
            if gap:
                out.append(
                    _redact_standalone_kv_and_pct(gap)
                    if ("=" in gap or "%" in gap or ("@" in gap and ":" in gap))
                    else gap
                )
            out.append("//")
            if delim_pos < m_end:
                delim_pos = _find_token_end(text, m_end)
            tok_end = _find_next_url_split(text, m_end, delim_pos, matches[mi]) if mi < num_m else delim_pos
            tok = text[m_end:tok_end]
            redacted_tok = _redact_authority_part("", tok)[0] if "@" in tok else tok
            if "?" in redacted_tok or "#" in redacted_tok or "/" in redacted_tok:
                redacted_tok = _redact_path_and_rest(redacted_tok)
            out.append(redacted_tok)
            pos = tok_end
    if pos < n:
        tail = text[pos:]
        out.append(
            _redact_standalone_kv_and_pct(tail)
            if ("=" in tail or "%" in tail or ("@" in tail and ":" in tail))
            else tail
        )
    return "".join(out)


def _find_next_url_split(text: str, m_end: int, tok_end: int, nxt_m: re.Match[str]) -> int:
    nxt_start = nxt_m.start()
    if nxt_start >= tok_end or text.find("?", m_end, nxt_start) != -1:
        return tok_end
    if nxt_m.group(0) == "://":
        ns = nxt_start
        while ns > m_end and nxt_start - ns < 32:
            c = text[ns - 1]
            if c.isalnum() or c in "+.-":
                ns -= 1
            else:
                break
        nraw = text[ns:nxt_start].lower()
        split_at = ns if (nraw and _SCHEME_PREFIX_RE.fullmatch(nraw)) else nxt_start
    else:
        split_at = nxt_start
    if split_at > m_end:
        sep_pos = max(text.rfind(",", m_end, split_at), text.rfind(";", m_end, split_at))
        if sep_pos != -1 and (
            ":" not in text[m_end:sep_pos] or _looks_like_host_port_prefix(text[m_end:sep_pos])
        ):
            return sep_pos
        if text[split_at - 1] in "/,;|([{}])#=" and (
            ":" not in text[m_end:split_at] or _looks_like_host_port_prefix(text[m_end:split_at])
        ):
            return split_at
    return tok_end


def _redact_kv_piece(piece: str) -> str:
    if "=" not in piece:
        if "%" in piece and _PCT_TRIGGER_RE.search(piece) and _value_contains_secret(piece):
            return "[REDACTED]"
        if ":" in piece and "@" in piece:
            return _redact_bare_cred_in_token(piece)
        return piece
    k, v = piece.split("=", 1)
    if not v or v == "[REDACTED]":
        return f"{_redact_bare_cred_in_token(k)}={v}" if (":" in k and "@" in k) else piece
    k_norm = _normalize_param_key(k)
    if (
        k_norm in _SENSITIVE_PARAM_NAMES
        or (k_norm == "code" and len(v) >= 12)
        or _value_contains_secret(v)
    ):
        return f"{k}=[REDACTED]"
    if ":" in k and "@" in k:
        return f"{_redact_bare_cred_in_token(k)}={v}"
    return piece


def _find_pem_marker(text: str, prefix: str, pos: int) -> tuple[int, int] | None:
    prefix_len = len(prefix)
    close_len = len(_PEM_CLOSE_MARKER)
    search_pos = pos
    while True:
        idx = text.find(prefix, search_pos)
        if idx == -1:
            return None
        label_start = idx + prefix_len
        close = text.find(_PEM_CLOSE_MARKER, label_start)
        if close == -1:
            return None
        label = text[label_start:close]
        if any(kw in label for kw in _PEM_KEYWORDS) and _PEM_LABEL_CHARS_RE.fullmatch(label):
            return (idx, close + close_len)
        search_pos = close


def _redact_pem_blocks(text: str) -> str:
    if _PEM_BEGIN_PREFIX not in text:
        return text
    out: list[str] = []
    pos = 0
    n = len(text)
    while pos < n:
        bm = _find_pem_marker(text, _PEM_BEGIN_PREFIX, pos)
        if bm is None:
            out.append(text[pos:])
            break
        out.append(text[pos : bm[0]])
        em = _find_pem_marker(text, _PEM_END_PREFIX, bm[1])
        out.append("[REDACTED]")
        if em is None:
            break
        pos = em[1]
    return "".join(out)


def _redact_quoted_or_bare(val: str) -> str:
    if len(val) >= 2 and val[0] == val[-1] and val[0] in ('"', "'"):
        inner = val[1:-1]
        if inner == "[REDACTED]":
            return val
        return f"{val[0]}[REDACTED]{val[0]}"
    if val == "[REDACTED]":
        return val
    return "[REDACTED]"


def _redact_assign(m: re.Match[str]) -> str:
    key, sep, val = m.group(1), m.group(2), m.group(3)
    return f"{key}{sep}{_redact_quoted_or_bare(val)}"


def _count_leading_backslashes(text: str, pos: int) -> int:
    end = pos
    n = len(text)
    while end < n and text[end] == "\\":
        end += 1
    return end - pos


def _count_preceding_backslashes(text: str, pos: int) -> int:
    i = pos - 1
    while i >= 0 and text[i] == "\\":
        i -= 1
    return pos - 1 - i


def _scan_quoted_end(text: str, start: int, bs: int, quote: str) -> tuple[int, int, bool]:
    n = len(text)
    i = start + bs + 1
    while i < n:
        qpos = text.find(quote, i)
        if qpos == -1:
            return n, n, False
        run = _count_preceding_backslashes(text, qpos)
        if bs == 0:
            if run % 2 == 0:
                return qpos, qpos + 1, True
            i = qpos + 1
        else:
            if run == bs:
                return qpos - bs, qpos + 1, True
            if run < bs:
                return qpos - run, qpos - run, False
            i = qpos + 1
    return n, n, False


def _skip_hws(text: str, pos: int) -> int:
    n = len(text)
    while pos < n and text[pos] in (" ", "\t"):
        pos += 1
    return pos


def _next_is_header_name(text: str, pos: int) -> bool:
    m = _HEADER_NAME_COLON_RE.match(text, pos)
    if m is None:
        return False
    end = m.end()
    return end < len(text) and text[end] in (" ", "\t")


def _next_is_quoted_key(text: str, pos: int) -> bool:
    n = len(text)
    if pos >= n:
        return False
    bs = _count_leading_backslashes(text, pos)
    if pos + bs >= n or text[pos + bs] not in ('"', "'"):
        return False
    _, after_q, terminated = _scan_quoted_end(text, pos, bs, text[pos + bs])
    if not terminated:
        return False
    after_ws = _skip_hws(text, after_q)
    return after_ws < n and text[after_ws] in (":", "=")


def _consume_redacted_atom(text: str, pos: int) -> int | None:
    n = len(text)
    if pos >= n or text[pos] != "[":
        return None
    k = 0
    while pos + k < n and text[pos + k] == "[":
        k += 1
    marker_start = pos + k
    if not text.startswith("REDACTED", marker_start):
        return None
    j = marker_start + 8
    r = 0
    while r < k and j < n and text[j] == "]":
        j += 1
        r += 1
    if r == 0:
        return None
    while j < n and text[j] not in " \t\r\n,;\"'\\)}]>":
        j += 1
    return j


def _consume_auth_token(text: str, pos: int) -> tuple[int, bool, bool]:
    n = len(text)
    if pos >= n:
        return pos, False, False
    ch = text[pos]
    if ch in ('"', "'", "\\"):
        bs = _count_leading_backslashes(text, pos)
        if pos + bs < n and text[pos + bs] in ('"', "'"):
            c_end, after_q, _ = _scan_quoted_end(text, pos, bs, text[pos + bs])
            inner = text[pos + bs + 1 : c_end]
            return after_q, ("REDACTED]" in inner and "[" in inner), False
    elif ch == "[":
        red_end = _consume_redacted_atom(text, pos)
        if red_end is not None:
            return red_end, True, ("=" in text[pos:red_end])
    tm = _UNQUOTED_AUTH_TOK_RE.match(text, pos)
    if tm is None:
        return pos, False, False
    end = tm.end()
    tok = tm.group(0)
    has_eq = "=" in tok
    if has_eq and end < n and text[end] in ('"', "'", "\\"):
        eq_pos = text.find("=", pos, end)
        if eq_pos == end - 1:
            vbs = _count_leading_backslashes(text, end)
            if end + vbs < n and text[end + vbs] in ('"', "'"):
                _, after_q, _ = _scan_quoted_end(text, end, vbs, text[end + vbs])
                return after_q, ("REDACTED]" in text[end:after_q] and "[" in text[end:after_q]), True
    return end, ("REDACTED]" in tok and "[" in tok), has_eq


def _consume_smuggled_tail(
    text: str,
    pos: int,
    *,
    smug_mode: bool,
    in_params: bool,
    need_custom_arg: bool,
) -> int:
    n = len(text)
    if smug_mode and not in_params:
        # Fast non-backtracking C scan across plain tokens until delimiter, colon, equals, quote, or bracket.
        while pos < n:
            fm = _FAST_AUTH_SPAN_RE.match(text, pos)
            if fm is not None:
                pos = fm.end()
                if pos >= n:
                    return pos
            ws_end = _HWS_RE.match(text, pos).end()
            if ws_end == pos:
                ch = text[ws_end]
                if ch in ('"', "'"):
                    probe = _HWS_RE.match(text, ws_end + 1).end()
                    if (
                        probe > ws_end + 1
                        and probe < n
                        and text[probe] not in ",;)}]>"
                        and not _next_is_header_name(text, probe)
                        and (text[probe] not in ('"', "'", "\\") or not _next_is_quoted_key(text, probe))
                    ):
                        pos = probe
                        next_pos, _tok_red, tok_eq = _consume_auth_token(text, pos)
                        if next_pos == pos:
                            break
                        pos = next_pos
                        if tok_eq:
                            in_params = True
                            break
                        continue
                break
            ch = text[ws_end] if ws_end < n else ""
            if not ch or ch in ",;)}]>":
                break
            if ch in ('"', "'", "\\"):
                if _next_is_quoted_key(text, ws_end):
                    break
                next_pos, _tok_red, tok_eq = _consume_auth_token(text, ws_end)
                if next_pos == ws_end:
                    break
                pos = next_pos
                if tok_eq:
                    in_params = True
                    break
                continue
            if ch == "[":
                red_end = _consume_redacted_atom(text, ws_end)
                if red_end is not None:
                    pos = red_end
                    if "=" in text[ws_end:red_end]:
                        in_params = True
                        break
                    continue
            tm = _UNQUOTED_AUTH_TOK_RE.match(text, ws_end)
            if tm is None:
                break
            tok = tm.group(0)
            if tok.endswith(":") and _next_is_header_name(text, ws_end):
                break
            end = tm.end()
            if "=" in tok:
                if end < n and text[end] in ('"', "'", "\\") and tok.endswith("="):
                    vbs = _count_leading_backslashes(text, end)
                    if end + vbs < n and text[end + vbs] in ('"', "'"):
                        _, end, _ = _scan_quoted_end(text, end, vbs, text[end + vbs])
                pos = end
                in_params = True
                break
            pos = end
        if not in_params:
            return pos

    while pos < n:
        ws_end = _HWS_RE.match(text, pos).end()
        if ws_end < n and text[ws_end] == ",":
            after_comma = _HWS_RE.match(text, ws_end + 1).end()
            if (
                after_comma < n
                and in_params
                and not _next_is_header_name(text, after_comma)
                and _KV_START_RE.match(text, after_comma)
            ):
                pos = after_comma
                next_pos, tok_red, tok_eq = _consume_auth_token(text, pos)
                if next_pos == pos:
                    break
                pos = next_pos
                smug_mode = smug_mode or tok_red
                in_params = in_params or tok_eq
                need_custom_arg = False
                continue
            break
        if ws_end == pos:
            if smug_mode and ws_end < n and text[ws_end] in ('"', "'"):
                probe = _HWS_RE.match(text, ws_end + 1).end()
                if (
                    probe > ws_end + 1
                    and probe < n
                    and text[probe] not in ",;)}]>"
                    and not _next_is_header_name(text, probe)
                    and (text[probe] not in ('"', "'", "\\") or not _next_is_quoted_key(text, probe))
                ):
                    pos = probe
                    next_pos, tok_red, tok_eq = _consume_auth_token(text, pos)
                    if next_pos == pos:
                        break
                    pos = next_pos
                    smug_mode = smug_mode or tok_red
                    in_params = in_params or tok_eq
                    need_custom_arg = False
                    continue
            break
        if (
            ws_end >= n
            or text[ws_end] in ",;)}]>"
            or _next_is_header_name(text, ws_end)
            or (text[ws_end] in ('"', "'", "\\") and _next_is_quoted_key(text, ws_end))
        ):
            break
        if smug_mode or need_custom_arg or (in_params and _KV_START_RE.match(text, ws_end)):
            next_pos, tok_red, tok_eq = _consume_auth_token(text, ws_end)
            if next_pos == ws_end:
                break
            pos = next_pos
            smug_mode = smug_mode or tok_red
            in_params = in_params or tok_eq
            need_custom_arg = False
            continue
        break
    return pos


def _extract_known_scheme(inner: str) -> str | None:
    stripped = inner.lstrip(" \t")
    m = _SCHEME_WORD_RE.match(stripped)
    if m is None:
        return None
    word = m.group(0)
    if word.lower() not in _KNOWN_AUTH_SCHEMES:
        return None
    after = _skip_hws(stripped, m.end())
    if after == m.end() or after >= len(stripped):
        return None
    return word


def _redact_auth_headers(text: str) -> str:
    n = len(text)
    out: list[str] = []
    pos = 0
    while pos < n:
        m = _AUTH_HEADER_START_RE.search(text, pos)
        if m is None:
            out.append(text[pos:])
            break
        vstart = m.end()
        if vstart >= n or text[vstart] in ",;)}]>":
            out.append(text[pos:vstart])
            pos = vstart
            continue
        bs = _count_leading_backslashes(text, vstart)
        if vstart + bs < n and text[vstart + bs] in ('"', "'"):
            quote = text[vstart + bs]
            open_q = text[vstart : vstart + bs + 1]
            c_end, after_q, terminated = _scan_quoted_end(text, vstart, bs, quote)
            inner = text[vstart + bs + 1 : c_end]
            if not inner.strip():
                out.append(text[pos:after_q])
                pos = after_q
                continue
            scheme = _extract_known_scheme(inner)
            if terminated and "REDACTED]" in inner and "[" in inner:
                ws_end = _skip_hws(text, after_q)
                if (
                    ws_end > after_q
                    and ws_end < n
                    and text[ws_end] not in ",;)}]>"
                    and not _next_is_header_name(text, ws_end)
                    and not _next_is_quoted_key(text, ws_end)
                ):
                    tail_end = _consume_smuggled_tail(
                        text,
                        after_q,
                        smug_mode=True,
                        in_params=(scheme is not None and scheme.lower() in _PARAM_AUTH_SCHEMES),
                        need_custom_arg=False,
                    )
                    out.append(text[pos:vstart])
                    out.append(f"{scheme} [REDACTED]" if scheme else "[REDACTED]")
                    pos = tail_end
                    continue
            close_q = open_q if terminated else ""
            out.append(text[pos:vstart])
            out.append(
                f"{open_q}{scheme} [REDACTED]{close_q}" if scheme else f"{open_q}[REDACTED]{close_q}"
            )
            pos = after_q
            continue

        scheme: str | None = None
        is_param_scheme = False
        cur = vstart
        sm = _SCHEME_WORD_RE.match(text, vstart)
        if sm is not None and sm.group(0).lower() in _KNOWN_AUTH_SCHEMES:
            after_ws = _skip_hws(text, sm.end())
            if (
                after_ws > sm.end()
                and after_ws < n
                and text[after_ws] not in ",;)}]>"
                and not _next_is_header_name(text, after_ws)
            ):
                scheme = sm.group(0)
                is_param_scheme = scheme.lower() in _PARAM_AUTH_SCHEMES
                cur = after_ws
        tok_end, _saw_red, has_eq = _consume_auth_token(text, cur)
        if tok_end == cur:
            out.append(text[pos:vstart])
            pos = vstart
            continue
        end_pos = _consume_smuggled_tail(
            text,
            tok_end,
            smug_mode=True,
            in_params=(is_param_scheme or has_eq),
            need_custom_arg=False,
        )
        out.append(text[pos:vstart])
        out.append(f"{scheme} [REDACTED]" if scheme else "[REDACTED]")
        pos = end_pos
    return "".join(out)


def _redact_basic(m: re.Match[str]) -> str:
    scheme, val = m.group(1), m.group(2)
    if val == "[REDACTED]":
        return m.group(0)
    first = val.split(None, 1)[0]
    # Avoid redacting plain lowercase words such as "basic settings" or "basic usage"
    if (
        "[REDACTED]" not in val
        and first.isalpha()
        and first.islower()
        and len(first) < 16
    ):
        return m.group(0)
    return f"{scheme} [REDACTED]"


def _redact_bearer(m: re.Match[str]) -> str:
    scheme, val = m.group(1), m.group(2)
    if val == "[REDACTED]":
        return m.group(0)
    first = val.split(None, 1)[0]
    if (
        "[REDACTED]" not in val
        and first.isalpha()
        and first.islower()
        and len(first) < 16
    ):
        return m.group(0)
    return f"{scheme} [REDACTED]"


def sanitize_diagnostic(text: Any, max_len: int | None = None) -> str:
    """Strip ANSI/control/BiDi/Unicode-line-separators and redact secrets in O(N) time."""
    if type(text) is not str:
        s = "" if text is None else str(text)
    else:
        s = text
    s = _strip_ansi_and_controls(s)
    if "-----BEGIN " in s:
        s = _redact_pem_blocks(s)
    if "PuTTY-User-Key-File-" in s:
        s = _PUTTY_KEY_RE.sub("[REDACTED]", s)
    s_lower = s.lower()
    if "authorization" in s_lower:
        s = _redact_auth_headers(s)
    if "digest" in s_lower:
        s = _STANDALONE_DIGEST_RE.sub(lambda m: f"{m.group(1)} [REDACTED]", s)
    if "aws4-hmac-sha256" in s_lower:
        s = _STANDALONE_SIGV4_RE.sub(lambda m: f"{m.group(1)} [REDACTED]", s)
    if "hawk" in s_lower:
        s = _STANDALONE_HAWK_RE.sub(lambda m: f"{m.group(1)} [REDACTED]", s)
    if "bearer" in s_lower:
        s = _STANDALONE_BEARER_RE.sub(_redact_bearer, s)
    if "basic" in s_lower:
        s = _STANDALONE_BASIC_RE.sub(_redact_basic, s)
    if "credential=" in s_lower and "aws4_request" in s_lower:
        s = _SIGV4_CRED_RE.sub(lambda m: f"{m.group(1)}[REDACTED]", s)
    if "signature=" in s_lower:
        s = _SIGV4_SIG_RE.sub(lambda m: f"{m.group(1)}[REDACTED]", s)
    if "aws4_request" in s_lower:
        s = _SIGV4_REQ_RE.sub("[REDACTED]", s)
    if "-u" in s_lower or "--user" in s_lower or "--proxy-user" in s_lower:
        s = _CURL_USER_RE.sub(lambda m: f"{m.group(1)} [REDACTED]", s)
    if "x-access-token:" in s_lower:
        s = _X_ACCESS_TOKEN_RE.sub(lambda m: f"{m.group(1)}[REDACTED]", s)
    if "login" in s_lower and "password" in s_lower:
        s = _NETRC_PW_RE.sub(lambda m: f"{m.group(1)}[REDACTED]", s)
    s = _redact_uris_and_queries(s)
    if ("=" in s or ":" in s) and _ASSIGN_HINT_RE.search(s_lower):
        s = _ASSIGN_KEY_RE.sub(_redact_assign, s)
    for hints, pat in _API_KEY_RULES:
        if any(h in s for h in hints):
            s = pat.sub("[REDACTED]", s)
    if max_len is not None and type(max_len) is int and max_len >= 0 and len(s) > max_len:
        s = s[:max_len] + "..."
    return s


def _md_cell(value: Any) -> str:
    return sanitize_diagnostic(value).replace("|", "\\|")


# ---- safe file I/O helpers -----------------------------------------------------------------


def _split_parent_leaf(path: str) -> tuple[str, str]:
    _validate_path_str(path)
    if path.endswith("/"):
        raise ValueError("invalid path: must not end with '/'")
    parent, leaf = os.path.split(path)
    if not leaf or leaf in (".", ".."):
        raise ValueError("invalid path: bad filename component")
    return (parent or "."), leaf


def _open_dir_nofollow(path: str) -> int:
    _validate_path_str(path)
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    return os.open(path, flags)


def _read_in_dir(
    dir_fd: int, name: str, default: str = "(not produced)", max_bytes: int = MAX_ARTIFACT_FILE_BYTES
) -> str:
    if not name or "/" in name or name in (".", "..") or _has_disallowed_unicode(name):
        return default
    fd: int | None = None
    try:
        fd = os.open(
            name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=dir_fd
        )
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return default
        if st.st_size > max_bytes:
            return default
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                return default
            chunks.append(chunk)
        return b"".join(chunks).decode("utf-8")
    except (OSError, UnicodeDecodeError):
        return default
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    written = 0
    total = len(view)
    while written < total:
        n = os.write(fd, view[written:])
        if n <= 0:
            raise OSError("short write returned 0 bytes")
        written += n


def _atomic_write_text(path: str, text: str) -> None:
    parent, leaf = _split_parent_leaf(path)
    data = text.encode("utf-8")
    dfd = _open_dir_nofollow(parent)
    tmp_name: str | None = None
    fd: int | None = None
    try:
        try:
            existing = os.lstat(leaf, dir_fd=dfd)
        except FileNotFoundError:
            existing = None
        if existing is not None and not stat.S_ISREG(existing.st_mode):
            raise OSError(f"refusing to overwrite non-regular file: {sanitize_diagnostic(path)}")
        for _ in range(16):
            candidate = f".{leaf}.{os.getpid()}.{secrets.token_hex(8)}.tmp"
            try:
                fd = os.open(
                    candidate,
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                    0o600,
                    dir_fd=dfd,
                )
                tmp_name = candidate
                break
            except FileExistsError:
                continue
        if fd is None or tmp_name is None:
            raise OSError("could not create unique temporary file")
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError("temporary file is not a regular file")
        _write_all(fd, data)
        os.fsync(fd)
        os.close(fd)
        fd = None
        os.replace(tmp_name, leaf, src_dir_fd=dfd, dst_dir_fd=dfd)
        tmp_name = None
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
        if tmp_name is not None:
            try:
                os.unlink(tmp_name, dir_fd=dfd)
            except OSError:
                pass
        try:
            os.close(dfd)
        except OSError:
            pass


def _safe_append_text(path: str, text: str) -> None:
    parent, leaf = _split_parent_leaf(path)
    data = text.encode("utf-8")
    dfd = _open_dir_nofollow(parent)
    fd: int | None = None
    try:
        fd = os.open(
            leaf,
            os.O_WRONLY
            | os.O_CREAT
            | os.O_APPEND
            | os.O_NOFOLLOW
            | os.O_NONBLOCK
            | os.O_CLOEXEC,
            0o600,
            dir_fd=dfd,
        )
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(f"refusing to append to non-regular file: {sanitize_diagnostic(path)}")
        _write_all(fd, data)
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            os.close(dfd)
        except OSError:
            pass


# ---- bounded subprocess helpers ------------------------------------------------------------


def _base_env(allowlist: Sequence[str], extra: dict[str, str] | None = None) -> dict[str, str]:
    env: dict[str, str] = {}
    for key in allowlist:
        val = os.environ.get(key)
        if val is not None:
            env[key] = val
    env["LC_ALL"] = "C"
    if extra:
        for k, v in extra.items():
            if type(k) is not str or type(v) is not str:
                raise ValueError("environment keys and values must be strings")
            if _has_disallowed_unicode(k) or _has_disallowed_unicode(v):
                raise ValueError(f"invalid environment entry: {sanitize_diagnostic(k)}")
            env[k] = v
    _validate_env_vars(env)
    return env


def _terminate_proc(proc: subprocess.Popen) -> None:
    try:
        os.killpg(proc.pid, 9)
    except (ProcessLookupError, PermissionError, OSError):
        try:
            proc.kill()
        except OSError:
            pass
    try:
        proc.wait(timeout=5)
    except (subprocess.TimeoutExpired, OSError):
        pass


def _run_bounded(
    argv: Sequence[str],
    *,
    env: dict[str, str],
    timeout: float,
    max_stdout: int = MAX_SUBPROCESS_STDOUT,
    max_stderr: int = MAX_SUBPROCESS_STDERR,
) -> subprocess.CompletedProcess:
    if (
        type(timeout) not in (int, float)
        or not math.isfinite(timeout)
        or timeout <= 0
    ):
        raise ValueError("invalid subprocess timeout")
    timeout_s = min(float(timeout), float(MAX_TIMEOUT_S))
    for arg in argv:
        if type(arg) is not str or "\x00" in arg:
            raise ValueError("invalid subprocess argument")
    proc = subprocess.Popen(
        list(argv),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
        start_new_session=True,
    )
    assert_stdout = proc.stdout
    assert_stderr = proc.stderr
    if assert_stdout is None or assert_stderr is None:
        _terminate_proc(proc)
        raise RuntimeError("subprocess pipes unavailable")

    sel = selectors.DefaultSelector()
    out_chunks: list[bytes] = []
    err_chunks: list[bytes] = []
    out_size = 0
    err_size = 0
    deadline = time.monotonic() + timeout_s
    try:
        os.set_blocking(assert_stdout.fileno(), False)
        os.set_blocking(assert_stderr.fileno(), False)
        sel.register(assert_stdout, selectors.EVENT_READ, data="stdout")
        sel.register(assert_stderr, selectors.EVENT_READ, data="stderr")
        while sel.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                _terminate_proc(proc)
                raise subprocess.TimeoutExpired(list(argv), timeout_s)
            events = sel.select(timeout=min(remaining, 1.0))
            for key, _ in events:
                stream = key.fileobj
                tag = key.data
                try:
                    chunk = os.read(stream.fileno(), 65536)
                except BlockingIOError:
                    continue
                if not chunk:
                    sel.unregister(stream)
                    continue
                if tag == "stdout":
                    out_size += len(chunk)
                    if out_size > max_stdout:
                        _terminate_proc(proc)
                        raise RuntimeError(
                            f"subprocess stdout exceeded {max_stdout} bytes: {sanitize_diagnostic(argv[0])}"
                        )
                    out_chunks.append(chunk)
                else:
                    err_size += len(chunk)
                    if err_size > max_stderr:
                        _terminate_proc(proc)
                        raise RuntimeError(
                            f"subprocess stderr exceeded {max_stderr} bytes: {sanitize_diagnostic(argv[0])}"
                        )
                    err_chunks.append(chunk)
        remaining = max(0.01, deadline - time.monotonic())
        try:
            rc = proc.wait(timeout=remaining)
        except subprocess.TimeoutExpired:
            _terminate_proc(proc)
            raise
    except BaseException:
        if proc.poll() is None:
            _terminate_proc(proc)
        raise
    finally:
        sel.close()
        for pipe in (assert_stdout, assert_stderr):
            try:
                pipe.close()
            except OSError:
                pass
    stdout_text = b"".join(out_chunks).decode("utf-8", errors="replace")
    stderr_text = b"".join(err_chunks).decode("utf-8", errors="replace")
    return subprocess.CompletedProcess(list(argv), rc, stdout=stdout_text, stderr=stderr_text)


def git(
    repo: str,
    *args: str,
    check: bool = True,
    timeout: float = 600,
    env_extra: dict[str, str] | None = None,
    max_stdout: int = MAX_SUBPROCESS_STDOUT,
) -> subprocess.CompletedProcess:
    _validate_path_str(repo, "repo")
    repo_abs = os.path.abspath(repo)
    extra: dict[str, str] = {"GIT_TERMINAL_PROMPT": "0", "GIT_CONFIG_NOSYSTEM": "1", "GIT_NO_REPLACE_OBJECTS": "1"}
    if env_extra:
        extra.update(env_extra)
    env = _base_env(_GIT_ENV_ALLOWLIST, extra)
    r = _run_bounded(
        ["git", *_GIT_SAFE_CONFIG, "-C", repo_abs, *args],
        env=env,
        timeout=timeout,
        max_stdout=max_stdout,
    )
    if check and r.returncode != 0:
        cmd_desc = sanitize_diagnostic(" ".join(args[:3]), max_len=120)
        err_desc = sanitize_diagnostic(r.stderr.strip(), max_len=500)
        raise RuntimeError(f"git {cmd_desc} failed ({r.returncode}): {err_desc}")
    return r


# ---- decide --------------------------------------------------------------------------------


def touches(repo: str, base: str, head: str, mode: str) -> list[str]:
    """Reasons this change touches tendcf (empty list: it does not)."""
    if mode not in ("pr", "push"):
        raise ValueError("invalid mode: expected 'pr' or 'push'")
    _validate_rev(base, "base")
    _validate_rev(head, "head")
    names = git(
        repo,
        "diff",
        "--name-only",
        "--no-renames",
        "--no-ext-diff",
        "--no-textconv",
        "-z",
        base,
        head,
    ).stdout
    reasons: list[str] = []
    for path in filter(None, names.split("\0")):
        if path in TENDCF_FILES or path.startswith(TENDCF_PREFIXES):
            reasons.append(f"{sanitize_diagnostic(path)}: tendcf file")
        elif mode == "pr" and path in FLAKE_WIRING:
            reasons.append(
                f"{sanitize_diagnostic(path)}: flake wiring (pull requests only)"
            )
        elif path.startswith("nixos/") and path != LOCK_PATH:
            patch = git(
                repo,
                "diff",
                "-U0",
                "--no-color",
                "--no-renames",
                "--no-ext-diff",
                "--no-textconv",
                base,
                head,
                "--",
                path,
                env_extra={"GIT_LITERAL_PATHSPECS": "1"},
                max_stdout=MAX_DIFF_STDOUT,
            ).stdout
            for line in patch.splitlines():
                if (
                    line[:1] in "+-"
                    and line[:3] not in ("+++", "---")
                    and (
                        LINE_RE.search(line)
                        or LINE_RE.search(_strip_ansi_and_controls(line))
                    )
                ):
                    excerpt = sanitize_diagnostic(line[:100].strip())
                    reasons.append(
                        f"{sanitize_diagnostic(path)}: changed line mentions cfengine: {excerpt}"
                    )
                    break
    return reasons


def nix_changed(repo: str, base: str, head: str) -> bool:
    """True when the change moves anything the hard checks evaluate: all of nixos/ (lock
    included) and the gate's own files. The hard checks are cheap, eval-only, and run on
    every such change, whatever the text of the diff says."""
    _validate_rev(base, "base")
    _validate_rev(head, "head")
    names = git(
        repo,
        "diff",
        "--name-only",
        "--no-renames",
        "--no-ext-diff",
        "--no-textconv",
        "-z",
        base,
        head,
    ).stdout
    return any(
        p.startswith("nixos/") or p in TENDCF_FILES or p.startswith(TENDCF_PREFIXES)
        for p in filter(None, names.split("\0"))
    )


def cmd_decide(a: argparse.Namespace) -> int:
    reasons = touches(a.repo, a.base, a.head, a.mode)
    verdict = "true" if reasons else "false"
    nix = "true" if nix_changed(a.repo, a.base, a.head) else "false"
    if reasons:
        print(f"tendcf-touching change ({len(reasons)} reason(s)):")
        for r in reasons:
            print(f"  - {sanitize_diagnostic(r)}")
    else:
        print("no tendcf-touching change")
    print(f"nixos or gate files changed (hard checks run): {nix}")
    out = os.environ.get("GITHUB_OUTPUT")
    if out:
        _safe_append_text(out, f"touches={verdict}\nnix_changed={nix}\n")
    return 0


# ---- authority -----------------------------------------------------------------------------


def lock_at(repo: str, rev: str) -> dict[str, Any]:
    _validate_rev(rev, "rev")
    if git(repo, "cat-file", "-e", f"{rev}^{{commit}}", check=False).returncode != 0:
        raise RuntimeError(f"commit not found: {sanitize_diagnostic(rev[:12])}")
    r = git(
        repo,
        "show",
        "--no-textconv",
        f"{rev}:{LOCK_PATH}",
        check=False,
        max_stdout=MAX_LOCK_BYTES,
    )
    if r.returncode != 0:
        err = r.stderr
        if (
            "does not exist in" in err
            or "exists on disk, but not in" in err
            or "path '" + LOCK_PATH + "' does not exist" in err
        ):
            return {"nodes": {}}
        raise RuntimeError(
            f"git show {sanitize_diagnostic(rev[:12])}:{LOCK_PATH} failed ({r.returncode}): "
            f"{sanitize_diagnostic(err.strip(), max_len=300)}"
        )
    try:
        data = json.loads(r.stdout)
    except ValueError as e:
        raise RuntimeError(
            f"invalid JSON in {LOCK_PATH} at {sanitize_diagnostic(rev[:12])}: "
            f"{sanitize_diagnostic(str(e), max_len=200)}"
        ) from e
    if type(data) is not dict:
        raise RuntimeError(f"invalid {LOCK_PATH}: root must be an object")
    nodes = data.get("nodes", {})
    if type(nodes) is not dict:
        raise RuntimeError(f"invalid {LOCK_PATH}: nodes must be an object")
    return data


def _opt_str(d: dict[str, Any], key: str, default: str = "") -> str:
    val = d.get(key)
    if val is None:
        return default
    if type(val) is not str:
        raise RuntimeError(f"invalid {LOCK_PATH}: field '{key}' must be a string")
    return val


def reduce_lock(lock: dict[str, Any]) -> dict[str, tuple[str, str, str, str]]:
    """{input: (type, rev, narHash, source)} for every non-root node of a flake.lock."""
    if type(lock) is not dict:
        raise RuntimeError(f"invalid {LOCK_PATH}: root must be an object")
    nodes = lock.get("nodes", {})
    if type(nodes) is not dict:
        raise RuntimeError(f"invalid {LOCK_PATH}: nodes must be an object")
    out: dict[str, tuple[str, str, str, str]] = {}
    for name, node in nodes.items():
        if type(name) is not str:
            raise RuntimeError(f"invalid {LOCK_PATH}: node key must be a string")
        if name == "root":
            continue
        if type(node) is not dict:
            raise RuntimeError(f"invalid {LOCK_PATH}: node entry must be an object")
        locked = node.get("locked", {})
        if type(locked) is not dict:
            raise RuntimeError(f"invalid {LOCK_PATH}: locked entry must be an object")
        kind = _opt_str(locked, "type", "?")
        if kind in ("github", "gitlab"):
            owner = _opt_str(locked, "owner", "")
            repo_name = _opt_str(locked, "repo", "")
            source = f"{owner}/{repo_name}"
        else:
            source = _opt_str(locked, "url") or _opt_str(locked, "path") or "?"
        out[name] = (
            kind,
            _opt_str(locked, "rev", "-"),
            _opt_str(locked, "narHash", "-"),
            source,
        )
    return out


def edges(lock: dict[str, Any]) -> dict[str, str]:
    if type(lock) is not dict:
        raise RuntimeError(f"invalid {LOCK_PATH}: root must be an object")
    nodes = lock.get("nodes", {})
    if type(nodes) is not dict:
        raise RuntimeError(f"invalid {LOCK_PATH}: nodes must be an object")
    out: dict[str, str] = {}
    for n, v in nodes.items():
        if type(n) is not str or type(v) is not dict:
            raise RuntimeError(f"invalid {LOCK_PATH}: malformed node edge")
        out[n] = json.dumps(v.get("inputs", {}), sort_keys=True)
    return out


def repo_url(kind: str, source: str) -> str:
    if type(kind) is not str or type(source) is not str:
        return ""
    if kind == "github":
        return f"https://github.com/{source}.git"
    if kind == "gitlab":
        return f"https://gitlab.com/{source}.git"
    return source


def is_nixpkgs(kind: str, source: str) -> bool:
    return (
        type(kind) is str
        and type(source) is str
        and kind in ("github", "gitlab")
        and source.lower() == "nixos/nixpkgs"
    )


REV_RE = re.compile(r"[0-9a-f]{40}", re.ASCII)


def _valid_hostname(host: str) -> bool:
    if not host or len(host) > MAX_HOST_LEN or host.startswith("-"):
        return False
    if ":" in host:
        try:
            ipaddress.ip_address(host)
            return True
        except ValueError:
            return False
    labels = host.rstrip(".").split(".")
    return bool(labels) and all(_HOST_LABEL_RE.fullmatch(lbl) for lbl in labels)


def _valid_remote_url(url: Any) -> bool:
    if type(url) is not str or not url or len(url) > MAX_URL_LEN:
        return False
    if url.startswith("-") or not url.startswith(("https://", "ssh://")):
        return False
    if _has_disallowed_unicode(url) or "\\" in url or any(ch.isspace() for ch in url):
        return False
    if "?" in url or "#" in url:
        return False
    try:
        parsed = urllib.parse.urlsplit(url)
        port = parsed.port
    except ValueError:
        return False
    if parsed.scheme not in ("https", "ssh"):
        return False
    if parsed.password is not None:
        return False
    if parsed.scheme == "https" and parsed.username is not None:
        return False
    if (
        parsed.scheme == "ssh"
        and parsed.username is not None
        and (
            parsed.username.startswith("-")
            or not _SSH_USER_RE.fullmatch(parsed.username)
        )
    ):
        return False
    if port is not None and not (1 <= port <= 65535):
        return False
    if not parsed.hostname or not _valid_hostname(parsed.hostname):
        return False
    path = parsed.path
    if not path.startswith("/") or path.startswith("//"):
        return False
    segs = path.split("/")[1:]
    if any(seg in ("..", ".") for seg in segs):
        return False
    return not (
        parsed.hostname.lower() in ("github.com", "gitlab.com")
        and parsed.scheme == "https"
        and (
            len(segs) != 2
            or not all(
                s and not s.startswith("-") and _SLUG_PART_RE.fullmatch(s)
                for s in segs
            )
        )
    )


def _is_github_https_url(url: str) -> bool:
    if not _valid_remote_url(url) or not url.startswith("https://github.com/"):
        return False
    try:
        parsed = urllib.parse.urlsplit(url)
        port = parsed.port
    except ValueError:
        return False
    return (
        parsed.scheme == "https"
        and parsed.hostname is not None
        and parsed.hostname.lower() == "github.com"
        and parsed.username is None
        and parsed.password is None
        and port is None
    )


def valid_input(url: Any, old: Any, new: Any) -> bool:
    """Lock-derived strings are PR-controlled: only full revs and https/ssh URLs reach git."""
    if type(url) is not str or type(old) is not str or type(new) is not str:
        return False
    if not REV_RE.fullmatch(old) or not REV_RE.fullmatch(new):
        return False
    if set(old) == {"0"} or set(new) == {"0"}:
        return False
    return _valid_remote_url(url)


def git_env(url: str, token: str | None) -> dict[str, str]:
    """Environment for git against `url`. The GitHub token goes in GIT_CONFIG_* (not argv,
    so it never shows in `ps`) and only for github.com."""
    env = _base_env(
        _GIT_ENV_ALLOWLIST,
        {
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_NO_REPLACE_OBJECTS": "1",
            "GIT_ALLOW_PROTOCOL": "https:ssh",
        },
    )
    if type(token) is str and token and type(url) is str and _is_github_https_url(url):
        if _has_disallowed_unicode(token) or any(ch.isspace() for ch in token):
            raise ValueError("invalid GitHub token format")
        basic = base64.b64encode(f"x-access-token:{token}".encode()).decode("ascii")
        env.update(
            GIT_CONFIG_COUNT="1",
            GIT_CONFIG_KEY_0="http.https://github.com/.extraheader",
            GIT_CONFIG_VALUE_0=f"AUTHORIZATION: basic {basic}",
        )
    return env


def clone_diff(url: str, old: str, new: str, token: str | None) -> tuple[str, str]:
    """(stat, patch) for old..new of a remote git repository; blobless, fetched on demand."""
    if not valid_input(url, old, new):
        raise RuntimeError("unexpected rev or url in flake.lock")
    env = git_env(url, token)
    with tempfile.TemporaryDirectory(prefix="tendcf-input-") as d:
        git(d, "init", "-q")
        git(d, "remote", "add", "o", "--", url)

        def fetch(*refspecs: str) -> bool:
            r = _run_bounded(
                [
                    "git",
                    *_GIT_SAFE_CONFIG,
                    "-C",
                    d,
                    "fetch",
                    "-q",
                    "--no-tags",
                    "--no-recurse-submodules",
                    "--filter=blob:none",
                    "o",
                    "--",
                    *refspecs,
                ],
                env=env,
                timeout=600,
                max_stdout=MAX_SUBPROCESS_STDOUT,
            )
            return r.returncode == 0

        def have() -> bool:
            return all(
                git(d, "cat-file", "-e", f"{x}^{{commit}}", check=False).returncode == 0
                for x in (old, new)
            )

        fetch(old, new)
        if not have():
            fetch("+refs/heads/*:refs/remotes/o/*")
        if not have():
            raise RuntimeError(
                f"cannot fetch {old[:12]}..{new[:12]} from {sanitize_diagnostic(url)}"
            )

        # The diff needs the blobs; the promisor remote needs the same credentials (env).
        def run(*args: str) -> str:
            r = _run_bounded(
                ["git", *_GIT_SAFE_CONFIG, "-C", d, *args],
                env=env,
                timeout=600,
                max_stdout=MAX_DIFF_STDOUT,
            )
            if r.returncode != 0:
                raise RuntimeError(
                    f"git {sanitize_diagnostic(args[0])} failed: "
                    f"{sanitize_diagnostic(r.stderr.strip(), max_len=500)}"
                )
            return r.stdout

        stat_out = run("diff", "--stat=120", "--no-color", "--no-ext-diff", "--no-textconv", old, new)
        patch = run("diff", "--no-color", "--no-ext-diff", "--no-textconv", old, new)
        return stat_out, patch


def fenced(text: str, lang: str = "") -> str:
    longest = max((len(m.group(0)) for m in _BACKTICK_RUN_RE.finditer(text)), default=0)
    fence = "`" * max(4, longest + 1)
    safe_lang = sanitize_diagnostic(lang)
    return f"{fence}{safe_lang}\n{text.rstrip()}\n{fence}\n"


def cap(text: str, limit: int = MAX_PATCH_LINES) -> tuple[str, bool]:
    lines = text.splitlines()
    if len(lines) <= limit:
        return text, False
    return "\n".join(
        lines[:limit]
    ) + f"\n... truncated: {len(lines) - limit} more lines", True


def build_authority(
    repo: str,
    base: str,
    head: str,
    token: str | None = None,
    fetch: Any = clone_diff,
) -> tuple[str, str, bool]:
    """(markdown, one-line summary, complete)."""
    _validate_rev(base, "base")
    _validate_rev(head, "head")
    out: list[str] = []
    problems: list[str] = []
    notes: list[str] = []

    # 1. The PR's own diff of the host-flake repository, flake.lock reduced.
    out.append(
        "### Host-flake repository diff (`nixos/` and the tendcf workflow files)\n"
    )
    stat_out = git(
        repo,
        "diff",
        "--stat=120",
        "--no-color",
        "--no-renames",
        "--no-ext-diff",
        "--no-textconv",
        base,
        head,
        "--",
        *HOST_PATHSPECS,
        f":(exclude){LOCK_PATH}",
        max_stdout=MAX_DIFF_STDOUT,
    ).stdout
    patch = git(
        repo,
        "diff",
        "--no-color",
        "--no-ext-diff",
        "--no-textconv",
        "--no-renames",
        base,
        head,
        "--",
        *HOST_PATHSPECS,
        f":(exclude){LOCK_PATH}",
        max_stdout=MAX_DIFF_STDOUT,
    ).stdout
    shortstat = git(
        repo,
        "diff",
        "--shortstat",
        "--no-renames",
        "--no-ext-diff",
        "--no-textconv",
        base,
        head,
        "--",
        *HOST_PATHSPECS,
        f":(exclude){LOCK_PATH}",
    ).stdout.strip()
    others = [
        p
        for p in git(
            repo,
            "diff",
            "--name-only",
            "--no-renames",
            "--no-ext-diff",
            "--no-textconv",
            base,
            head,
        ).stdout.splitlines()
        if p != LOCK_PATH
        and not (
            p.startswith(("nixos/", HOST_PATHSPECS[3] + "/"))
            or p in HOST_PATHSPECS
        )
    ]
    if patch.strip():
        text, truncated = cap(patch)
        out.append(fenced(stat_out, "text"))
        out.append(fenced(text, "diff"))
        if truncated:
            notes.append(
                f"host-flake diff shown to {MAX_PATCH_LINES} lines; the PR has the rest"
            )
    else:
        out.append(
            "No change under the host's imported paths (excluding `flake.lock`, below).\n"
        )
    if others:
        out.append(
            f"Not shown, outside the host's imported paths: {len(others)} file(s).\n"
        )

    # 2. flake.lock, each changed node reduced to (input, type, rev, narHash).
    old_lock: dict[str, Any] = {"nodes": {}}
    new_lock: dict[str, Any] = {"nodes": {}}
    old: dict[str, tuple[str, str, str, str]] = {}
    new: dict[str, tuple[str, str, str, str]] = {}
    try:
        old_lock, new_lock = lock_at(repo, base), lock_at(repo, head)
        old, new = reduce_lock(old_lock), reduce_lock(new_lock)
        old_edges, new_edges = edges(old_lock), edges(new_lock)
    except RuntimeError as e:
        msg = sanitize_diagnostic(str(e), max_len=500)
        problems.append(f"flake.lock: {msg}")
        old_edges, new_edges = {}, {}
    rows: list[str] = []
    moved: list[tuple[str, tuple[str, str, str, str], tuple[str, str, str, str]]] = []
    changed_names: list[str] = []
    for name in sorted(set(old) | set(new)):
        o, n = old.get(name), new.get(name)
        if o == n:
            continue
        safe_name = _md_cell(name)
        changed_names.append(sanitize_diagnostic(name))
        if o is None and n is not None:
            rows.append(
                f"| {safe_name} | added | {_md_cell(n[0])} | - -> {_md_cell(n[1])} | - -> {_md_cell(n[2])} |"
            )
        elif n is None and o is not None:
            rows.append(
                f"| {safe_name} | removed | {_md_cell(o[0])} | {_md_cell(o[1])} -> - | {_md_cell(o[2])} -> - |"
            )
        elif o is not None and n is not None:
            rows.append(
                f"| {safe_name} | moved | {_md_cell(n[0])} | {_md_cell(o[1])} -> {_md_cell(n[1])} | {_md_cell(o[2])} -> {_md_cell(n[2])} |"
            )
            moved.append((name, o, n))
    out.append(f"### `{LOCK_PATH}`, changed nodes only\n")
    if rows:
        out.append(
            "| input | change | type | rev | narHash |\n|---|---|---|---|---|\n"
            + "\n".join(rows)
            + "\n"
        )
    else:
        out.append("No lock node changed.\n")
    changed_edges = [
        n
        for n in sorted(set(old_edges) | set(new_edges))
        if old_edges.get(n) != new_edges.get(n)
    ]
    if changed_edges:
        out.append(
            "Input wiring (`inputs`/`follows`) changed for: "
            + ", ".join(f"`{sanitize_diagnostic(n)}`" for n in changed_edges)
            + "\n"
        )

    # 3. For each moved git input: the source diff, old rev to new rev.
    shown: list[str] = []
    out.append("### Moved git inputs, `git diff <oldrev>..<newrev>`\n")
    if not moved:
        out.append("No git input moved.\n")
    for name, o, n in moved:
        safe_name = sanitize_diagnostic(name)
        if o[0] not in GIT_INPUT_TYPES or n[0] not in GIT_INPUT_TYPES:
            out.append(
                f"**{safe_name}** ({sanitize_diagnostic(n[0])}): not a git input; the lock row above is its whole authority.\n"
            )
            continue
        url = repo_url(n[0], n[3])
        if is_nixpkgs(n[0], n[3]):
            if not valid_input(url, o[1], n[1]):
                problems.append(f"{safe_name}: unexpected rev or url in flake.lock")
                out.append("**UNAVAILABLE: unexpected rev or url in flake.lock**\n")
                continue
            out.append(
                f"**{safe_name}**: nixpkgs is not diffed here (too large to read); the EFFECT block shows what the bump changes "
                f"in this host. Compare: https://github.com/NixOS/nixpkgs/compare/{o[1][:12]}...{n[1][:12]}\n"
            )
            continue
        safe_url = sanitize_diagnostic(url)
        out.append(
            f"**{safe_name}** `{sanitize_diagnostic(o[1][:12])}..{sanitize_diagnostic(n[1][:12])}` from `{safe_url}`\n"
        )
        if not valid_input(url, o[1], n[1]):
            problems.append(f"{safe_name}: unexpected rev or url in flake.lock")
            out.append("**UNAVAILABLE: unexpected rev or url in flake.lock**\n")
            continue
        try:
            s, p = fetch(url, o[1], n[1], token)
        except Exception as e:  # noqa: BLE001 - any failure makes the authority incomplete
            err_msg = sanitize_diagnostic(str(e), max_len=500)
            problems.append(f"{safe_name}: {err_msg}")
            out.append(f"**UNAVAILABLE: {err_msg}**\n")
            continue
        text, truncated = cap(p)
        out.append(fenced(s or "(empty)", "text"))
        out.append(fenced(text or "(no content change)", "diff"))
        if truncated:
            notes.append(f"{safe_name}: source diff shown to {MAX_PATCH_LINES} lines")
        shown.append(safe_name)
    for name in sorted(set(new) - set(old)):
        n = new[name]
        out.append(
            f"**{sanitize_diagnostic(name)}** is a new input ({sanitize_diagnostic(n[0])} `{sanitize_diagnostic(n[3])}` at `{sanitize_diagnostic(n[1][:12])}`): there is no old rev to diff against.\n"
        )

    parts: list[str] = []
    parts.append(shortstat or "no host-path file change")
    parts.append("lock moved: " + (", ".join(changed_names) or "nothing"))
    parts.append("source diffs shown for: " + (", ".join(shown) or "none"))
    summary = "; ".join(parts)
    if problems:
        out.append(
            "**AUTHORITY INCOMPLETE** - do not approve:\n"
            + "\n".join(f"- {sanitize_diagnostic(p)}" for p in problems)
            + "\n"
        )
    if notes:
        out.append("Notes: " + "; ".join(notes) + "\n")
    return "\n".join(out), summary, not problems


def cmd_authority(a: argparse.Namespace) -> int:
    text, summary, complete = build_authority(
        a.repo,
        a.base,
        a.head,
        os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN"),
    )
    _atomic_write_text(a.out, text)
    _atomic_write_text(a.out + ".summary", summary + "\n")
    print(sanitize_diagnostic(summary))
    if not complete:
        print("::error::the AUTHORITY block is incomplete; see the artifact")
        return 3
    return 0


# ---- assemble ------------------------------------------------------------------------------


def read(path: str, default: str = "(not produced)") -> str:
    try:
        parent, leaf = _split_parent_leaf(path)
        dfd = _open_dir_nofollow(parent)
    except (OSError, ValueError):
        return default
    try:
        return _read_in_dir(dfd, leaf, default=default)
    finally:
        try:
            os.close(dfd)
        except OSError:
            pass


def _is_json_object(text: str) -> bool:
    try:
        obj = json.loads(text)
    except ValueError:
        return False
    return type(obj) is dict


def pretty(compact: str) -> str:
    try:
        return json.dumps(json.loads(compact), indent=2, sort_keys=True) + "\n"
    except ValueError:
        return compact


def question(host: str, head_summary: str, authority_summary: str) -> str:
    try:
        parsed = json.loads(head_summary)
        s = parsed if type(parsed) is dict else {}
    except ValueError:
        s = {}
    execd = s.get("execd")
    execd_on = type(execd) is dict and execd.get("enable") is True
    if execd_on:
        state = "CFEngine scheduler (execd) is reported ENABLED (do not approve without reviewing hard checks)"
    elif s.get("enable") is True:
        state = "CFEngine stays installed and its scheduler stays off"
    else:
        state = "the tendcf module stays off, so it installs nothing, and its scheduler stays off"
    return (
        f"This changes {sanitize_diagnostic(host)}'s NixOS configuration: "
        f"{sanitize_diagnostic(authority_summary)}. {state}; "
        "tendcf will still change nothing on this host. Approve?"
    )


def _checks_passed(checks: str) -> bool:
    if not checks or "(not produced)" in checks or "FAIL" in checks:
        return False
    has_c1 = False
    has_c2 = False
    for raw_line in checks.splitlines():
        line = raw_line.strip()
        if _CHECK1_PASS_RE.match(line):
            has_c1 = True
        elif _CHECK2_PASS_RE.match(line):
            has_c2 = True
        elif _CHECK_ANY_RE.match(line):
            return False
    return has_c1 and has_c2


def build_artifact(work: str, host: str, base: str, head: str) -> tuple[str, bool]:
    _validate_host(host)
    _validate_rev(base, "base")
    _validate_rev(head, "head")
    work_fd: int | None = None
    try:
        work_fd = _open_dir_nofollow(work)
        authority = _read_in_dir(work_fd, "authority.md")
        authority_summary = _read_in_dir(
            work_fd, "authority.md.summary", "authority summary not produced"
        ).strip()
        sb = _read_in_dir(work_fd, "summary-base.json").strip()
        sh = _read_in_dir(work_fd, "summary-head.json").strip()
        checks = _read_in_dir(work_fd, "checks.txt")
        effect = _read_in_dir(work_fd, "effect.txt", "(not produced)")
    except (OSError, ValueError):
        authority = "(not produced)"
        authority_summary = "authority summary not produced"
        sb = "(not produced)"
        sh = "(not produced)"
        checks = "(not produced)"
        effect = "(not produced)"
    finally:
        if work_fd is not None:
            try:
                os.close(work_fd)
            except OSError:
                pass
    diff = "".join(
        difflib.unified_diff(
            pretty(sb).splitlines(True), pretty(sh).splitlines(True), "base", "head"
        )
    )
    failed = (
        not _checks_passed(checks)
        or "(not produced)" in (authority, sb, sh, effect)
        or "INCOMPLETE" in authority
        or not _is_json_object(sb)
        or not _is_json_object(sh)
    )
    lines = [
        f"# tendcf consent: {host}",
        "",
        f"base `{base[:12]}` -> head `{head[:12]}`",
        "",
    ]
    if failed:
        lines += [
            "> **A check failed or a block is missing: do not approve. Details below.**",
            "",
        ]
    lines += [
        "## AUTHORITY",
        "",
        authority,
        "",
        "## SUMMARY",
        "",
        (
            "`nix eval --json` of `services.cfengine-tendcf` as `{enable, execd.enable, version, package}`, "
            "keys sorted, no whitespace (`jq -cS`, equal to JCS for these booleans and ASCII strings). "
            "`version` stays readable when `package` changes with every rebuild."
        ),
        "",
        "base: `" + sb + "`",
        "",
        "head: `" + sh + "`",
        "",
        fenced(diff, "diff") if diff else "No change in the summary.\n",
        "Hard checks, on the head configuration:",
        "",
        fenced(checks, "text"),
        "## EFFECT",
        "",
        "`nix store diff-closures` of the base toplevel against the head toplevel (empty means no package changed):",
        "",
        fenced(effect or "(no closure difference)", "text"),
        "## Question",
        "",
        question(host, sh, authority_summary),
        "",
    ]
    return "\n".join(lines), not failed


def cmd_assemble(a: argparse.Namespace) -> int:
    text, _ok = build_artifact(a.work, a.host, a.base, a.head)
    _atomic_write_text(a.out, text)
    print(text)
    summary_file = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_file:
        _safe_append_text(summary_file, text)
    return 0


# ---- push-check ----------------------------------------------------------------------------


def merged_prs(
    repo_slug: str,
    sha: str,
    default_branch: str = "master",
    attempts: int = 4,
    delay: float = 10,
    run: Any = subprocess.run,
    sleep: Any = time.sleep,
) -> list[str]:
    """PRs merged into the default branch that introduced `sha`, from GitHub. A PR merged
    elsewhere (another base) did not get this gate's artifact against this branch. The
    association can lag the push a little."""
    _validate_slug(repo_slug)
    if type(sha) is not str or not _SHORT_HEX_RE.fullmatch(sha):
        raise ValueError("invalid commit sha")
    _validate_default_branch(default_branch)
    if type(attempts) is not int or not (1 <= attempts <= MAX_GH_ATTEMPTS):
        raise ValueError("invalid attempts count")
    if (
        type(delay) not in (int, float)
        or not math.isfinite(delay)
        or not (0 <= delay <= MAX_GH_DELAY_S)
    ):
        raise ValueError("invalid retry delay")

    argv = ["gh", "api", f"repos/{repo_slug}/commits/{sha}/pulls"]
    for i in range(attempts):
        if run is subprocess.run:
            env = _base_env(_GH_ENV_ALLOWLIST)
            r = _run_bounded(argv, env=env, timeout=120, max_stdout=MAX_SUBPROCESS_STDOUT)
        else:
            r = run(argv, capture_output=True, text=True, timeout=120, errors="replace")
        if r.returncode != 0:
            raise RuntimeError(
                f"gh api commits/{sha[:12]}/pulls failed: "
                f"{sanitize_diagnostic(r.stderr.strip(), max_len=500)}"
            )
        try:
            data = json.loads(r.stdout)
        except ValueError as e:
            raise RuntimeError(
                f"gh api commits/{sha[:12]}/pulls returned invalid JSON: "
                f"{sanitize_diagnostic(str(e), max_len=200)}"
            ) from e
        if type(data) is not list:
            raise RuntimeError(
                f"gh api commits/{sha[:12]}/pulls returned non-list JSON"
            )
        prs: list[str] = []
        for p in data:
            if type(p) is not dict:
                raise RuntimeError("gh api returned malformed PR entry")
            merged_at = p.get("merged_at")
            base_obj = p.get("base")
            if (
                type(merged_at) is str
                and merged_at
                and type(base_obj) is dict
                and base_obj.get("ref") == default_branch
            ):
                html_url = p.get("html_url")
                if type(html_url) is not str or not html_url:
                    raise RuntimeError("gh api returned PR without valid html_url")
                prs.append(html_url)
        if prs:
            return prs
        if i + 1 < attempts:
            sleep(delay)
    return []


def pushed_commits(repo: str, before: str, sha: str) -> list[str]:
    """First-parent commits of the pushed range, oldest first. When `before` is zeros or no
    longer in history (a force-push), the last FALLBACK_COMMITS first-parent commits."""
    _validate_rev(sha, "sha")
    have_before = known_before(repo, before)
    args = ["rev-list", "--first-parent", "--reverse"] + (
        [f"{before}..{sha}"] if have_before else ["-n", str(FALLBACK_COMMITS), sha]
    )
    return git(repo, *args).stdout.split()


def known_before(repo: str, before: str) -> bool:
    if before is None or before == "":
        return False
    if type(before) is not str:
        raise ValueError("invalid before: expected string")
    if set(before) == {"0"}:
        return False
    _validate_rev(before, "before")
    return git(repo, "cat-file", "-e", f"{before}^{{commit}}", check=False).returncode == 0


def parent_of(repo: str, c: str) -> str:
    _validate_rev(c, "commit")
    return (
        git(repo, "rev-parse", "--verify", "-q", f"{c}^1", check=False).stdout.strip()
        or EMPTY_TREE
    )


def push_base(repo: str, before: str, sha: str) -> str:
    """The revision a pushed range is compared against: `before`, or, when it is unknown,
    the parent of the oldest commit pushed_commits examines."""
    _validate_rev(sha, "sha")
    if known_before(repo, before):
        return before
    commits = pushed_commits(repo, before, sha)
    return parent_of(repo, commits[0]) if commits else sha


def push_nix_changed(repo: str, before: str, sha: str) -> bool:
    """True when the pushed range changed anything the hard checks evaluate (nix_changed):
    any file under nixos/, the lock included, or the gate's own files."""
    return nix_changed(repo, push_base(repo, before, sha), sha)


def cmd_nix_changed(a: argparse.Namespace) -> int:
    changed = push_nix_changed(a.repo, a.before, a.sha)
    print(
        f"nixos or gate files changed in the pushed range (hard checks run): {changed}"
    )
    out = os.environ.get("GITHUB_OUTPUT")
    if out:
        _safe_append_text(out, f"nix_changed={'true' if changed else 'false'}\n")
    return 0


def push_offenders(
    repo: str,
    repo_slug: str,
    before: str,
    sha: str,
    find_prs: Any = merged_prs,
    default_branch: str = "master",
) -> tuple[list[str], list[tuple[str, list[str]]]]:
    """First-parent commits of the pushed range that touch tendcf and came from no merged PR."""
    _validate_slug(repo_slug)
    _validate_default_branch(default_branch)
    commits = pushed_commits(repo, before, sha)
    offenders: list[tuple[str, list[str]]] = []
    for c in commits:
        reasons = touches(repo, parent_of(repo, c), c, "push")
        if not reasons:
            continue
        prs = find_prs(repo_slug, c, default_branch)
        safe_reason = sanitize_diagnostic(reasons[0])
        safe_pr = sanitize_diagnostic(prs[0]) if prs else "none"
        print(f"{c[:12]} touches tendcf ({safe_reason}); merged PR: {safe_pr}")
        if not prs:
            offenders.append((c, reasons))
    return commits, offenders


def cmd_push_check(a: argparse.Namespace) -> int:
    commits, offenders = push_offenders(
        a.repo, a.slug, a.before, a.sha, default_branch=a.default_branch
    )
    if not offenders:
        print(
            f"ok: {len(commits)} pushed commit(s); none touches tendcf outside a merged pull request"
        )
        return 0
    for c, reasons in offenders:
        safe_reasons = "; ".join(sanitize_diagnostic(r) for r in reasons[:3])
        print(
            f"::error::{c[:12]} changed tendcf directly on the default branch ({safe_reasons})"
        )
    print(
        "::error::Changes that touch tendcf go through a pull request with the required 'tendcf consent' job "
        "(rule R-S3-1, docs/tendcf-consent.md). This check never reverts anything: open a PR for the next "
        "change, and ask the operator whether to review this one after the fact."
    )
    return 1


def main(argv: Sequence[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    sub = p.add_subparsers(dest="cmd", required=True)
    d = sub.add_parser("decide")
    d.add_argument("--mode", choices=("pr", "push"), required=True)
    d.add_argument("--base", required=True)
    d.add_argument("--head", required=True)
    d.add_argument("--repo", default=".")
    d.set_defaults(fn=cmd_decide)
    u = sub.add_parser("authority")
    u.add_argument("--base", required=True)
    u.add_argument("--head", required=True)
    u.add_argument("--repo", default=".")
    u.add_argument("--out", required=True)
    u.set_defaults(fn=cmd_authority)
    s = sub.add_parser("assemble")
    s.add_argument("--work", required=True)
    s.add_argument("--host", required=True)
    s.add_argument("--base", required=True)
    s.add_argument("--head", required=True)
    s.add_argument("--out", required=True)
    s.set_defaults(fn=cmd_assemble)
    k = sub.add_parser("push-check")
    k.add_argument("--repo", default=".")
    k.add_argument("--slug", required=True, help="OWNER/REPO")
    k.add_argument("--before", default="")
    k.add_argument("--sha", required=True)
    k.add_argument("--default-branch", default="master")
    k.set_defaults(fn=cmd_push_check)
    nc = sub.add_parser("nix-changed")
    nc.add_argument("--repo", default=".")
    nc.add_argument("--before", default="")
    nc.add_argument("--sha", required=True)
    nc.set_defaults(fn=cmd_nix_changed)
    a = p.parse_args(argv)
    return a.fn(a)


if __name__ == "__main__":
    sys.exit(main())
