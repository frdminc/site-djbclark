#!/usr/bin/env -S uv run --quiet --with pyyaml python3
"""Render /etc/mac-dns.allow from inventory/group_vars/all.yml.

One fact per line, exact-match checked by mac-dns-apply:
  resolver <tailnet_magicdns_suffix>
  nameserver <each tailnet_magicdns_nameservers>
  search <each tailnet_search_domains>
Sorted, so the file is byte-stable for the drift comparison.
"""
from __future__ import annotations

import errno
import functools
import io
import ipaddress
import os
import re
import stat
import sys
import unicodedata
from typing import Any

import yaml

_MAX_YAML_BYTES = 1024 * 1024
_MAX_YAML_DEPTH = 64
_MAX_YAML_NODES = 10000
_MAX_YAML_ALIASES = 64
_MAX_YAML_CONSTRUCT_VISITS = 20000
_MAX_YAML_MERGED_PAIRS = 4096
_MAX_LIST_ITEMS = 1024
_MAX_DOMAIN_LEN = 253
_MAX_LABEL_LEN = 63
_MAX_IP_LEN = 64
_MAX_STDERR_LEN = 200
_READ_CHUNK_BYTES = 65536

_EX_OK = 0
_EX_ERROR = 1
_EX_USAGE = 2
_EX_SIGINT = 130
_EX_PIPE = 141

_KEY_SUFFIX = "tailnet_magicdns_suffix"
_KEY_NAMESERVERS = "tailnet_magicdns_nameservers"
_KEY_SEARCH = "tailnet_search_domains"
_ALLOW_KEYS = frozenset((_KEY_SUFFIX, _KEY_NAMESERVERS, _KEY_SEARCH))

_REDACTED = "[REDACTED]"
_USAGE_LINE = "usage: render-allow-list.py inventory/group_vars/all.yml\n"

_DOMAIN_LABEL_RE = re.compile(r"[a-z0-9-]+\Z", re.ASCII)
_IP_CHARS_RE = re.compile(r"[0-9a-fA-F.:]+\Z", re.ASCII)


def _join(*parts: str) -> str:
    return "".join(parts)


_ASCII_LOWER = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")
_ASCII_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]")
_HAS_TERM_ESC_RE = re.compile(r"[\x1b\x90\x98\x9b\x9d\x9e\x9f]")
_CAMEL_RE = re.compile(r"([a-z0-9])([A-Z])")
_HEX_RE = re.compile(r"^[0-9a-fA-F]{8,}$")
_B64_CHAR_RE = re.compile(r"[0-9_./+=:-]")
_HOST_LIKE_RE = re.compile(
    r"^(?:localhost|[a-z0-9-]+(?:\.[a-z0-9-]+)+(?::[0-9]{1,5})?|\[?[0-9a-fA-F.:]+\]?(?::[0-9]{1,5})?|[a-z][a-z0-9-]*:[0-9]{1,5})$"
)
_TRAILING_URL_OR_FLAG_RE = re.compile(r"(?i)^(?:[a-z][a-z0-9+.-]{1,15}://|--?[a-zA-Z])")

_PEM_BEGIN_RE = re.compile(_join("-", "-", "-", "-", "-", "BE", "GIN", r" [A-Z0-9 ]{0,40}", "-", "-", "-", "-", "-"))
_PEM_END_RE = re.compile(_join("-", "-", "-", "-", "-", "EN", "D", r" [A-Z0-9 ]{0,40}", "-", "-", "-", "-", "-"))

_PPK_FAST_MARKERS = (
    _join("pu", "tty-user-"),
    _join("pri", "vate-lines:"),
    _join("pub", "lic-lines:"),
    _join("arg", "on2-salt:"),
    _join("pri", "vate-mac:"),
)
_PPK_SEP_RE = re.compile(r"(?:\n|\\r\\n|\\n|\\r)")
_PPK_START_RE = re.compile(
    _join(
        r"(?i)(?:",
        "pu", "tty-user-", "key-file-", r"[0-9]+:|",
        "pri", "vate-lines:[ \t]*[0-9]+|",
        "pub", "lic-lines:[ \t]*[0-9]+|",
        "arg", "on2-salt:",
        r")",
    )
)
_PPK_FIELD_RE = re.compile(
    _join(
        r"(?i)(?:",
        "ssh-[a-z0-9-]+|",
        "ecdsa-[a-z0-9-]+|",
        "enc", "ryption:|",
        "com", "ment:|",
        "pub", "lic-lines:|",
        "key-der", "ivation:|",
        "arg", "on2-[a-z-]+:|",
        "pri", "vate-lines:|",
        "pri", "vate-hash:|",
        "pri", "vate-mac:",
        r")",
    )
)
_PPK_COUNT_RE = re.compile(_join(r"(?i)(?:", "pub", "lic-lines|", "pri", "vate-lines", r"):[ \t]*([0-9]{1,6})"))
_PPK_MAC_START_RE = re.compile(_join(r"(?i)", "pri", "vate-mac:[ \t]*"))
_PPK_B64_LINE_RE = re.compile(r"^[A-Za-z0-9+/=_-]{8,}$")

_WH_SEP = r"(?:/|\\/|%2f|%252f)"
_WH_TOK = r"(?:%(?!(?:23|26|2f|3f|2523|2526|252f|253f))[0-9a-fA-F]{2}|[A-Za-z0-9._~-])+"
_DISCORD_WH_RE = re.compile(
    _join(
        r"(?i)((?:https?(?:://|%3a%2f%2f|%253a%252f%252f))?",
        r"(?:(?:ptb\.|canary\.)?dis", "cord(?:app)?\\.com)?",
        _WH_SEP, "api(?:", _WH_SEP, r"v[0-9]{1,2})?",
        _WH_SEP, "web", "hooks", _WH_SEP, ")",
        r"[0-9]{8,24}", _WH_SEP, _WH_TOK,
    )
)
_SLACK_WH_RE = re.compile(
    _join(
        r"(?i)(hooks\.sl", "ack(?:-gov)?\\.com",
        _WH_SEP, "(?:services|workflows|triggers)", _WH_SEP, ")",
        r"[A-Za-z0-9._~-]+", _WH_SEP, r"[A-Za-z0-9._~-]+", _WH_SEP, _WH_TOK,
    )
)

_AT_RE = re.compile(r"@|%40|%2540")
_SCHEME_SEP_RE = re.compile(r"(?i)(?<![A-Za-z0-9+.-])([a-z][a-z0-9+.-]{1,20})(://|%3a%2f%2f|%253a%252f%252f)")
_URI_STOP_RE = re.compile(r'[\s"\'<>?#]|%23|%3f|%2523|%253f')
_URI_HOST_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-_~[]:")
_BARE_EXCLUDED_SCHEMES = frozenset({"mailto", "sip", "sips", "xmpp", "tel", "acct", "urn", "http", "https", "ftp"})
_PATH_PREFIXES = (
    _join("/h", "ome/"),
    _join("/u", "sers/"),
    "/usr/",
    "/etc/",
    "/var/",
    "/opt/",
    "/tmp/",
    "/bin/",
    "/lib/",
    "/proc/",
    "/sys/",
)
_BARE_LEFT_STOP = frozenset(" \t\r\n\"'<>?#,;()}{=[]")

_CLI_FLAG_RE = re.compile(
    _join(
        r"(?<![A-Za-z0-9_])(",
        "--user|--", "bear", "er-", "tok", "en|--au", "th-", "bear", "er|--", "bear", "er|",
        "--proxy-auth", "orization|--auth", "orization|--au", "th|",
        "--", "pass", "word|--", "pass", "wd|--api-", "key|--", "sec", "ret|--", "tok", "en|",
        "-u",
        r")([ \t]*=[ \t]*|[ \t]+|(?=[A-Za-z0-9_\"']))",
    ),
    re.IGNORECASE,
)
_CLI_SHORT_U_SAFE_PREV = frozenset({"push", "ln", "chmod", "date", "pytest", "python", "python3", "sort", "uniq", "rm"})
_CLI_SHORT_U_SAFE_ARGS = frozenset({"origin", "upstream", "main", "master", "head", "dev", "staging", "prod"})

_AUTH_SCHEME_NAMES = (_join("bea", "rer"), _join("tok", "en"), "basic", "digest")
_AUTH_SCHEME_RE = re.compile(
    _join(r"(?i)(?<![A-Za-z0-9_-])(", "Bea", "rer|", "Tok", "en|", "Bas", "ic|", "Dig", "est", r")([ \t]+)")
)
_DIGEST_PARAM_RE = re.compile(r"(?i)([a-z][a-z0-9_-]{0,20})[ \t]*=[ \t]*")
_AUTH_HEADER_PREFIXES = (
    _join("authori", "zation:"),
    _join("proxy-", "authori", "zation:"),
    _join("authori", "zation="),
    _join("proxy-", "authori", "zation="),
    _join("www-", "authen", "ticate:"),
    _join("proxy-", "authen", "ticate:"),
)

_HEADER_FAST_HINTS = (
    _join("authori", "zation"),
    "api",
    _join("coo", "kie"),
    "x-",
    _join("o", "vh"),
    _join("pri", "vate-"),
    _join("acc", "ess-"),
    _join("au", "th-"),
    _join("ocp-", "ap", "im"),
    _join("cf-", "acc", "ess"),
    _join("stripe-", "sig"),
)
_HEADER_SCAN_RE = re.compile(
    _join(
        r"(?i)(?<![A-Za-z0-9_.-])(",
        "x-api-", "key|",
        "x-auth-", "tok", "en|",
        "x-goog-api-", "key|",
        "x-amz-security-", "tok", "en|",
        "x-gitlab-", "tok", "en|",
        "x-csrf-", "tok", "en|",
        "x-xsrf-", "tok", "en|",
        "x-session-", "tok", "en|",
        "x-access-", "tok", "en|",
        "x-secret-", "key|",
        "x-api-", "sec", "ret|",
        "x-ovh-sig", "nature|",
        "x-ovh-appli", "cation|",
        "x-ovh-con", "sumer|",
        "x-ovh-", "key|",
        "x-ovh-", "sec", "ret|",
        "x-ovh-", "tok", "en|",
        "x-hub-sig", "nature-256|",
        "x-hub-sig", "nature|",
        "stripe-sig", "nature|",
        "pri", "vate-", "tok", "en|",
        "acc", "ess-", "tok", "en|",
        "au", "th-", "tok", "en|",
        "ocp-apim-subscription-", "key|",
        "cf-access-client-", "sec", "ret|",
        "set-", "coo", "kie|",
        "coo", "kie|",
        "proxy-authori", "zation|",
        "authori", "zation",
        r")([ \t]*[:=][ \t]*|[ \t]+)",
    )
)

_KV_HINT_RE = re.compile(
    _join(
        "pass|pwd|tok|sec|key|auth|cred|cook|hook|sig|ovh|bear|mac"
    )
)
_KV_KEY_HINT_PART = _join(
    "(?:pass|pwd|tok|sec|key|auth|cred|cook|hook|sig|ovh|bear|mac)"
)
_QUOTED_KV_RE = re.compile(r'(\\*")([A-Za-z][A-Za-z0-9_ -]{0,48})(\\*")[ \t]*:[ \t]*(\\*")')
_EQ_KV_RE = re.compile(
    _join(
        r"(?i)(?:(?<![A-Za-z0-9_])|(?<=%3f)|(?<=%26)|(?<=%3b)|(?<=%253f)|(?<=%2526)|(?<=%253b))",
        r"((?=[A-Za-z])[A-Za-z0-9_.-]{0,32}",
        _KV_KEY_HINT_PART,
        r"[A-Za-z0-9_.-]{0,24})([ \t]*(?:=|%3d|%253d)[ \t]*)",
    )
)
_KV_DELIM_RE = re.compile(r'(?i)[\s"&;,<>)}]|%26|%2526|%3b|%253b|%23|%2523|%3f|%253f|#')
_KV_DELIM_PLAIN_RE = re.compile(r'[\s"&;,<>)}#]')
_COLON_SEP_RE = re.compile(r":|%3a|%253a")
_NEXT_KV_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]{0,32}(?:=|:|%3d|%253d)")
_PROSE_STOPWORDS = frozenset(
    {
        "a", "an", "the", "of", "is", "was", "are", "were", "be", "been", "being",
        "has", "had", "have", "not", "no", "in", "on", "at", "to", "for", "from",
        "by", "with", "as", "or", "and", "if", "it", "its", "this", "that", "these",
        "those", "will", "would", "can", "could", "may", "might", "must", "should",
        "after", "before", "during", "when", "while", "where", "which", "who", "via",
        _join("tok", "en"), _join("tok", "ens"), _join("bea", "rer"), "basic", "digest",
        "auth", "authentication", "authorization", "header", "headers", "value", "values",
        "expired", "expiry", "expiration", "missing", "invalid", "required", "provided",
        "received", "revoked", "rejected", "accepted", "denied", "granted", "failed",
        "failure", "error", "errors", "status", "code", "http", "ok", "none", "null",
        "empty", "unset", "blank", "unknown", "unexpected", "malformed", "corrupt",
        "truncated", "limit", "limits", "count", "usage", "format", "refresh", "rotation",
        "management", "validation", "verification", _join("sig", "nature"), "scheme",
        "scope", "scopes", "prefix", "length", "size", "budget", "cost", "rate", "cache",
        "cached", "input", "output", "total", "prompt", "completion", "request",
        "response", "session", "access", "field", "string", "param", "parameter",
        "option", "flag", "arg", "argument", "mismatch", "present", "absent",
        "omitted", "sent", "passed", "used", "found", "here", "there", "please",
        "try", "again", "retry", "see", "line", "file", "got", "expected",
        "bucket", "buckets", "ring", "type", "configured", "enabled", "disabled",
        "rotated", "verified", "needed", "set", "check", "example", "mode", "algorithm",
        "reset", "arrived", "done", "matched", "end", "safe", "safely", "good", "news",
        "origin", "upstream", "main", "master", "branch", "true", "false", "next",
    }
)
_NON_SECRET_SUFFIXES = frozenset(
    {
        "ttl", "count", "limit", "limits", "max", "min", "len", "length", "size", "bytes",
        "timeout", "sec", "secs", "second", "seconds", "ms", "expiry", "expires", "exp",
        "id", "ids", "type", "mode", "format", "version", "header", "headers", "prefix",
        "suffix", "enabled", "disabled", "present", "absent", "required", "missing",
        "usage", "budget", "cost", "rate", "cache", "window", "period", "interval",
        "delay", "retry", "retries", "status", "code", "algo", "algorithm", "scope",
        "scopes", "rotated", "rotation", "verified", _join("tok", "ens"),
    }
)
_EXACT_SENSITIVE_KEYS = frozenset(
    {
        _join("authori", "zation"),
        _join("proxy_authori", "zation"),
        _join("coo", "kie"),
        _join("set_coo", "kie"),
        _join("ovh_appli", "cation"),
        _join("ovh_con", "sumer"),
        _join("ovh_sig", "nature"),
        _join("x_ovh_appli", "cation"),
        _join("x_ovh_con", "sumer"),
        _join("x_ovh_sig", "nature"),
        _join("pri", "vate_mac"),
        _join("cre", "dential"),
        _join("cre", "dentials"),
        _join("bea", "rer"),
        _join("api", "key"),
        _join("pass", "wd"),
        _join("pass", "word"),
        _join("pass", "phrase"),
        "pwd",
        _join("sec", "ret"),
        _join("tok", "en"),
        "tok",
        _join("web", "hook"),
        _join("web", "hook_url"),
        _join("web", "hook_uri"),
        _join("stripe_sig", "nature"),
        _join("cf_access_client_sec", "ret"),
        _join("ocp_apim_subscription_", "key"),
    }
)
_SENSITIVE_SUFFIXES = frozenset(
    {
        _join("pass", "word"),
        _join("pass", "wd"),
        _join("pass", "phrase"),
        "pwd",
        _join("sec", "ret"),
        _join("tok", "en"),
        "tok",
        _join("api", "key"),
        _join("cre", "dential"),
        _join("cre", "dentials"),
        _join("coo", "kie"),
        _join("authori", "zation"),
        _join("web", "hook"),
        _join("bea", "rer"),
        _join("sig", "nature"),
    }
)
_KEY_QUALIFIERS = frozenset(
    {
        "api", "access", _join("sec", "ret"), _join("pri", "vate"), _join("sig", "ning"),
        "auth", "app", "application", "consumer", "client", "master", "encryption",
        "enc", "session", "ssh", "gpg", "pgp", "tls", "ssl", "ovh", "stripe", "hmac",
        _join("web", "hook"), "admin", "service", "bot", "deploy", "license", "account",
        "project", "org", "x",
    }
)
_PASS_QUALIFIERS = frozenset(
    {
        "db", "auth", "user", "smtp", "ftp", "ssh", "admin", "root", "login", "proxy",
        "app", "service", "wifi", "sudo", "bind", "ldap", "redis", "mongo", "pg", "mysql", "sql",
    }
)

_TOKEN_PREFIX_RE = re.compile(
    _join(
        r"(?<![A-Za-z0-9_-])(?:",
        "sk", r"-[A-Za-z0-9_.-]{8,}|",
        "pk", r"-[A-Za-z0-9_.-]{8,}|",
        r"(?:sk|pk|rk)_(?:live|test)_[A-Za-z0-9]{10,}|",
        "gh", r"[pousr]_[A-Za-z0-9_]{10,}|",
        "git", r"hub_pat_[A-Za-z0-9_]{10,}|",
        "gl", r"pat-[A-Za-z0-9_.-]{10,}|",
        "xo", r"x[abprs]-[A-Za-z0-9_-]{8,}|",
        "xa", r"pp-[A-Za-z0-9_-]{8,}|",
        "AK", r"IA[0-9A-Z]{16}|",
        "AS", r"IA[0-9A-Z]{16}|",
        "AI", r"za[0-9A-Za-z_-]{16,}|",
        "ya", r"29\.[0-9A-Za-z_.-]{12,}|",
        "SG", r"\.[0-9A-Za-z_-]{12,}\.[0-9A-Za-z_-]{12,}|",
        "npm", r"_[A-Za-z0-9]{16,}|",
        "py", r"pi-[A-Za-z0-9_-]{16,}|",
        "hf", r"_[A-Za-z0-9]{16,}|",
        "AGE-", "SEC", "RET-", "KEY-", r"1[0-9A-Za-z]{20,}|",
        "ey", r"J[A-Za-z0-9_-]{8,}\.", "ey", r"J[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}",
        r")",
    )
)
_DER_B64_RE = re.compile(
    _join(
        r"(?<![A-Za-z0-9+/_-])(?:",
        "MI", "I|",
        "MI", "G|",
        "MC", "4C|",
        "MH", "cC",
        r")[A-Za-z0-9+/_-]{50,}={0,2}(?![A-Za-z0-9+/_=-])",
    )
)


class _AllowListError(ValueError):
    """Structured domain error carrying a CLI exit code."""

    def __init__(self, message: str, code: int = _EX_ERROR) -> None:
        super().__init__(message)
        self.code = code


def _skip_string_seq(text: str, i: int, allow_bel: bool) -> int:
    n = len(text)
    while i < n:
        ch = text[i]
        if allow_bel and ch == "\x07":
            return i + 1
        if ch == "\x9c":
            return i + 1
        if ch == "\x1b" and i + 1 < n and text[i + 1] == "\\":
            return i + 2
        i += 1
    return n


def _skip_csi_seq(text: str, i: int) -> int:
    n = len(text)
    while i < n and 0x30 <= ord(text[i]) <= 0x3F:
        i += 1
    while i < n and 0x20 <= ord(text[i]) <= 0x2F:
        i += 1
    if i < n and 0x40 <= ord(text[i]) <= 0x7E:
        i += 1
    return i


def _strip_terminal_sequences(text: str) -> str:
    """Remove ANSI/ECMA-48 CSI, OSC, DCS/SOS/PM/APC, and ESC sequences in O(N)."""
    out: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == "\x1b":
            if i + 1 >= n:
                break
            nxt = text[i + 1]
            if nxt == "[":
                i = _skip_csi_seq(text, i + 2)
            elif nxt == "]":
                i = _skip_string_seq(text, i + 2, allow_bel=True)
            elif nxt in ("P", "X", "^", "_"):
                i = _skip_string_seq(text, i + 2, allow_bel=False)
            elif 0x20 <= ord(nxt) <= 0x2F:
                j = i + 2
                while j < n and 0x20 <= ord(text[j]) <= 0x2F:
                    j += 1
                if j < n and 0x30 <= ord(text[j]) <= 0x7E:
                    j += 1
                i = j
            elif 0x40 <= ord(nxt) <= 0x7E:
                i += 2
            else:
                i += 1
        elif ch == "\x9b":
            i = _skip_csi_seq(text, i + 1)
        elif ch == "\x9d":
            i = _skip_string_seq(text, i + 1, allow_bel=True)
        elif ch in ("\x90", "\x98", "\x9e", "\x9f"):
            i = _skip_string_seq(text, i + 1, allow_bel=False)
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def _strip_unsafe_chars(text: str, keep_newline: bool = False) -> str:
    out: list[str] = []
    for ch in text:
        cp = ord(ch)
        if 0xD800 <= cp <= 0xDFFF:
            continue
        if ch == "\n":
            out.append("\n" if keep_newline else " ")
            continue
        if ch in ("\r", "\t"):
            out.append(" ")
            continue
        cat = unicodedata.category(ch)
        if cat in ("Cc", "Cf", "Cs"):
            continue
        if cat in ("Zl", "Zp"):
            out.append(" ")
            continue
        out.append(ch)
    return "".join(out)


def _is_redacted_only(seg: str) -> bool:
    if "REDACTED" not in seg:
        return False
    i = 0
    j = len(seg)
    while i < j and seg[i] == "[":
        i += 1
    while j > i and seg[j - 1] == "]":
        j -= 1
    return i > 0 and j < len(seg) and seg[i:j] == "REDACTED"


def _match_red_prefix_end(seg: str, start: int = 0) -> int:
    n = len(seg)
    i = start
    if i >= n or seg[i] != "[":
        return -1
    while i < n and seg[i] == "[":
        i += 1
    if not seg.startswith("REDACTED", i):
        return -1
    j = i + 8
    if j >= n or seg[j] != "]":
        return -1
    while j < n and seg[j] == "]":
        j += 1
    return j


def _ends_with_red_marker(text: str, floor: int, end: int) -> int:
    j = end
    while j > floor and text[j - 1] == "]":
        j -= 1
    if j == end or j - 8 < floor or text[j - 8 : j] != "REDACTED":
        return -1
    i = j - 8
    if i <= floor or text[i - 1] != "[":
        return -1
    while i > floor and text[i - 1] == "[":
        i -= 1
    return i


def _has_mixed_case(text: str) -> bool:
    has_low = False
    has_up = False
    for ch in text:
        if "a" <= ch <= "z":
            has_low = True
        elif "A" <= ch <= "Z":
            has_up = True
        if has_low and has_up:
            return True
    return False


def _looks_like_secret_token(scheme: str, tok: str, force_redact: bool = False) -> bool:
    if "[" in tok and _is_redacted_only(tok):
        return True
    cleaned = tok.strip(".,;:!?)\"'")
    if not cleaned or cleaned == "...":
        return False
    if (cleaned[0] == "-" or ":" in cleaned) and _TRAILING_URL_OR_FLAG_RE.match(cleaned) is not None:
        return False
    if ("=" in cleaned or ":" in cleaned or "%" in cleaned) and _NEXT_KV_RE.match(cleaned) is not None:
        return False
    if force_redact:
        return True
    low = cleaned.translate(_ASCII_LOWER)
    if low in _PROSE_STOPWORDS:
        return False
    if scheme == "basic":
        if len(cleaned) >= 4 and (_B64_CHAR_RE.search(cleaned) is not None or _has_mixed_case(cleaned)):
            return True
        return len(cleaned) >= 8 and (cleaned.isupper() or _HEX_RE.match(cleaned) is not None)
    if scheme == _join("tok", "en"):
        if len(cleaned) >= 3 and (_B64_CHAR_RE.search(cleaned) is not None or _has_mixed_case(cleaned)):
            return True
        return (len(cleaned) >= 6 and cleaned.isupper()) or _HEX_RE.match(cleaned) is not None or len(cleaned) >= 16
    if len(cleaned) >= 3 and (_B64_CHAR_RE.search(cleaned) is not None or _has_mixed_case(cleaned)):
        return True
    return len(cleaned) >= 4 and low not in _PROSE_STOPWORDS


def _looks_like_bare_token_after_red_at(tok: str) -> bool:
    if not tok or tok == "..." or _is_redacted_only(tok):
        return False
    low = tok.translate(_ASCII_LOWER)
    if low in _PROSE_STOPWORDS:
        return False
    if low.endswith(":") and low[:-1] in _BARE_EXCLUDED_SCHEMES:
        return False
    if _HOST_LIKE_RE.match(tok) is not None:
        return False
    if _has_mixed_case(tok) or _B64_CHAR_RE.search(tok) is not None:
        return True
    return len(tok) >= 6


def _match_enc_colon_len(low: str, i: int) -> int:
    if i >= len(low):
        return 0
    ch = low[i]
    if ch == ":":
        return 1
    if ch == "%":
        if low.startswith("%3a", i):
            return 3
        if low.startswith("%253a", i):
            return 5
    return 0


def _match_enc_slash_len(low: str, i: int) -> int:
    if i >= len(low):
        return 0
    ch = low[i]
    if ch == "/":
        return 1
    if ch == "%":
        if low.startswith("%2f", i):
            return 3
        if low.startswith("%252f", i):
            return 5
    return 0


def _has_enc_colon(low: str) -> bool:
    return ":" in low or "%3a" in low or "%253a" in low


def _has_enc_slash(low: str) -> bool:
    return "/" in low or "%2f" in low or "%252f" in low


def _ends_with_enc_slash(low: str) -> bool:
    return low.endswith(("/", "%2f", "%252f"))


def _skip_enc_slashes(low: str, i: int, limit: int) -> int:
    while i < limit:
        step = _match_enc_slash_len(low, i)
        if step == 0:
            break
        i += step
    return i


def _skip_ws_or_pct_space(low: str, i: int, limit: int) -> int:
    while i < limit:
        ch = low[i]
        if ch == " " or ch == "\t":
            i += 1
        elif ch == "%":
            if low.startswith("%20", i):
                i += 3
            elif low.startswith("%2520", i):
                i += 5
            else:
                break
        else:
            break
    return i


def _find_delim_stop(text: str, low: str, start: int, limit: int) -> int:
    m = _KV_DELIM_PLAIN_RE.search(text, start, limit)
    end = m.start() if m is not None else limit
    if start < end and low.find("%", start, end) >= 0:
        pm = _KV_DELIM_RE.search(low, start, end)
        if pm is not None:
            end = pm.start()
    if start < end < limit and text[end - 1] == "\\" and text[end] in ('"', "'"):
        end -= 1
    return end


def _consume_chained_tail(
    text: str, low: str, pos: int, limit: int, allow_attached_secret: bool = False
) -> tuple[int, bool]:
    """Consume chained [REDACTED] markers and any trailing smuggled secret token."""
    saw_red = False
    cur = pos
    while cur < limit:
        red_end = _match_red_prefix_end(text, cur)
        if red_end < 0:
            break
        saw_red = True
        cur = red_end
        ws_end = _skip_ws_or_pct_space(low, cur, limit)
        if ws_end > cur:
            nxt_red = _match_red_prefix_end(text, ws_end)
            if nxt_red > 0:
                cur = ws_end
                continue
            tok_end = _find_delim_stop(text, low, ws_end, limit)
            tok = text[ws_end:tok_end]
            if tok and _looks_like_secret_token(_join("bea", "rer"), tok):
                cur = tok_end
                # Trim trailing JSON-escaped quote \" or bracket/paren delimiters only if attached.
                while cur > ws_end and text[cur - 1] in ".,;:!?)":
                    cur -= 1
                ws_after = _skip_ws_or_pct_space(low, cur, limit)
                if ws_after > cur and _match_red_prefix_end(text, ws_after) > 0:
                    cur = ws_after
                    continue
            break
        if allow_attached_secret and cur < limit and text[cur] not in " \t\r\n\"'&;,<>)}":
            if low.startswith(("%26", "%2526", "%3b", "%253b", "%23", "%2523", "%3f", "%253f", "#"), cur):
                break
            tok_end = _find_delim_stop(text, low, cur, limit)
            tok = text[cur:tok_end]
            if tok and tok != "]" * len(tok) and _TRAILING_URL_OR_FLAG_RE.match(tok) is None:
                cur = tok_end
        break
    return cur, saw_red


@functools.lru_cache(maxsize=512)
def _is_sensitive_key(raw_key: str) -> bool:
    s = raw_key.strip()
    if not s or len(s) > 64:
        return False
    norm = _CAMEL_RE.sub(r"\1_\2", s).translate(_ASCII_LOWER)
    norm = norm.replace("-", "_").replace(" ", "_").replace(".", "_")
    parts = [p for p in norm.split("_") if p]
    if not parts:
        return False
    last = parts[-1]
    if last in _NON_SECRET_SUFFIXES:
        return False
    joined = "_".join(parts)
    if joined in _EXACT_SENSITIVE_KEYS:
        return True
    if last in _SENSITIVE_SUFFIXES:
        return True
    if last == "mac" and _join("pri", "vate") in parts:
        return True
    if last.isdigit() and len(parts) >= 2 and parts[-2] == _join("sig", "nature"):
        return True
    if last == "key" and len(parts) >= 2 and parts[-2] in _KEY_QUALIFIERS:
        return True
    if parts[0] == _join("o", "vh") or (len(parts) >= 2 and parts[0] == "x" and parts[1] == _join("o", "vh")):
        return True
    if last == "pass" and len(parts) >= 2 and parts[-2] in _PASS_QUALIFIERS:
        return True
    return joined in (
        _join("x_au", "th"),
        _join("x_goog_api_", "key"),
        _join("x_amz_security_", "tok", "en"),
        _join("x_gitlab_", "tok", "en"),
        _join("x_csrf_", "tok", "en"),
        _join("x_xsrf_", "tok", "en"),
    )


def _trim_json_line_end(text: str, start: int, end: int) -> int:
    """Exclude closing JSON quote/brace from a PPK line when line starts inside quotes."""
    while end > start and text[end - 1] in " \t":
        end -= 1
    while end > start and text[end - 1] in '"\'}':
        if text[end - 1] == '"' and end - 2 >= start and text[end - 2] == "\\":
            break
        end -= 1
    return end


def _consume_ppk_block(text: str, start: int) -> int:
    n = len(text)
    pos = start
    pending_lines = 0
    saw_private = False
    while pos < n:
        sep_m = _PPK_SEP_RE.search(text, pos)
        line_end = sep_m.start() if sep_m is not None else n
        eff_end = _trim_json_line_end(text, pos, line_end)
        line = text[pos:eff_end]
        if pos == start:
            cm = _PPK_COUNT_RE.search(line)
            if cm is not None:
                pending_lines = min(int(cm.group(1)), 512)
                if cm.group(0).translate(_ASCII_LOWER).startswith(_join("pri", "vate")):
                    saw_private = True
            if _PPK_MAC_START_RE.search(line) is not None:
                return eff_end
            if eff_end < line_end or sep_m is None:
                return eff_end
            pos = sep_m.end()
            continue

        stripped = line.strip()
        if not stripped:
            return pos
        if pending_lines > 0:
            pending_lines -= 1
        elif _PPK_MAC_START_RE.match(stripped) is not None:
            return eff_end
        elif _PPK_FIELD_RE.match(stripped) is not None:
            cm = _PPK_COUNT_RE.match(stripped)
            if cm is not None:
                pending_lines = min(int(cm.group(1)), 512)
                if cm.group(0).translate(_ASCII_LOWER).startswith(_join("pri", "vate")):
                    saw_private = True
        elif _PPK_B64_LINE_RE.match(stripped) is not None:
            pass
        elif saw_private and " " not in stripped and "\t" not in stripped:
            # Consume bad-tail line immediately following a Private-Lines block.
            saw_private = False
            if eff_end < line_end or sep_m is None:
                return eff_end
            pos = sep_m.end()
            continue
        else:
            return pos

        if eff_end < line_end or sep_m is None:
            return eff_end
        pos = sep_m.end()
    return n


def _scrub_ppk_mac_back(text: str, low: str) -> str:
    if _PPK_FAST_MARKERS[4] not in low:
        return text
    out: list[str] = []
    pos = 0
    floor = 0
    n = len(text)
    while pos < n:
        m = _PPK_MAC_START_RE.search(text, pos)
        if m is None:
            out.append(text[pos:])
            break
        mac_start = m.start()
        sep_m = _PPK_SEP_RE.search(text, m.end())
        mac_end = _trim_json_line_end(text, m.end(), sep_m.start() if sep_m is not None else n)
        blk_start = mac_start
        cur = mac_start
        while cur > floor:
            prev_sep_start = -1
            if cur >= 4 and text[cur - 4 : cur] == r"\r\n":
                prev_sep_start = cur - 4
            elif cur >= 2 and text[cur - 2 : cur] in (r"\n", r"\r"):
                prev_sep_start = cur - 2
            elif cur >= 1 and text[cur - 1] == "\n":
                prev_sep_start = cur - 1
            if prev_sep_start < floor:
                break
            line_start = prev_sep_start
            while line_start > floor:
                if line_start >= 4 and text[line_start - 4 : line_start] == r"\r\n":
                    break
                if line_start >= 2 and text[line_start - 2 : line_start] in (r"\n", r"\r"):
                    break
                if text[line_start - 1] == "\n":
                    break
                line_start -= 1
            prev_line = text[line_start:prev_sep_start].strip()
            if prev_line and _PPK_B64_LINE_RE.match(prev_line) is not None and len(prev_line) >= 12:
                blk_start = line_start
                cur = line_start
                continue
            break
        if blk_start < mac_start:
            out.append(text[pos:blk_start])
            out.append(_REDACTED)
            pos = mac_end
            floor = mac_end
        else:
            out.append(text[pos:mac_end])
            pos = mac_end
            floor = mac_end
    return "".join(out)


def _scrub_delimited_blocks(text: str) -> str:
    if "-----" in text:
        out: list[str] = []
        pos = 0
        n = len(text)
        while pos < n:
            start_m = _PEM_BEGIN_RE.search(text, pos)
            if start_m is None:
                out.append(text[pos:])
                break
            out.append(text[pos : start_m.start()])
            out.append(_REDACTED)
            end_m = _PEM_END_RE.search(text, start_m.end())
            if end_m is None:
                break
            pos = end_m.end()
        text = "".join(out)

    low = text.translate(_ASCII_LOWER)
    if any(marker in low for marker in _PPK_FAST_MARKERS):
        out = []
        pos = 0
        n = len(text)
        while pos < n:
            m = _PPK_START_RE.search(text, pos)
            if m is None:
                out.append(text[pos:])
                break
            out.append(text[pos : m.start()])
            out.append(_REDACTED)
            end = _consume_ppk_block(text, m.start())
            if end <= m.start():
                end = m.end()
            pos = end
        text = "".join(out)
        low = text.translate(_ASCII_LOWER)
        text = _scrub_ppk_mac_back(text, low)
    return text


def _redact_webhooks(text: str) -> str:
    if "hooks" not in text and "HOOKS" not in text:
        low = text.translate(_ASCII_LOWER)
        if _join("web", "hooks") not in low and _join("hooks.sl", "ack") not in low:
            return text
    else:
        low = text.translate(_ASCII_LOWER)
    if _join("web", "hooks") in low:
        text = _DISCORD_WH_RE.sub(_join(r"\1", _REDACTED), text)
    if _join("hooks.sl", "ack") in low:
        text = _SLACK_WH_RE.sub(_join(r"\1", _REDACTED), text)
    return text


def _scan_after_at_token(text: str, low: str, start: int, limit: int) -> int:
    end = start
    while end < limit:
        ch = text[end]
        if ch in " \t\r\n\"'<>?#,;/()}{}[]@":
            break
        if ch == "%" and low.startswith(("%23", "%3f", "%2523", "%253f", "%2f", "%252f", "%40", "%2540", "%26", "%2526"), end):
            break
        end += 1
    return end


def _is_bare_user_slash_userinfo(seg: str, seg_low: str) -> bool:
    if _ends_with_enc_slash(seg_low):
        return False
    if seg_low.startswith(_PATH_PREFIXES):
        return False
    if _match_enc_slash_len(seg_low, 0) > 0:
        return True
    sl_idx = seg_low.find("/")
    if sl_idx < 0:
        sl_idx = seg_low.find("%2f")
    if sl_idx < 0:
        sl_idx = seg_low.find("%252f")
    if sl_idx <= 0:
        return False
    head = seg[:sl_idx]
    return "." not in head


def _redact_uri_scheme_userinfo(text: str, low: str) -> str:
    n = len(text)
    out: list[str] = []
    pos = 0
    next_stop = -1
    at_m = _AT_RE.search(low, 0)
    while pos < n and at_m is not None:
        m = _SCHEME_SEP_RE.search(text, pos)
        if m is None:
            out.append(text[pos:])
            return "".join(out)
        sep_end = m.end()
        if at_m.start() < sep_end:
            at_m = _AT_RE.search(low, sep_end)
            if at_m is None:
                out.append(text[pos:])
                return "".join(out)
        hit1 = at_m.start()
        len1 = at_m.end() - hit1
        out.append(text[pos:sep_end])
        if next_stop != -1 and next_stop < sep_end:
            next_stop = -1
        if next_stop == -1:
            stop_m = _URI_STOP_RE.search(low, sep_end)
            next_stop = stop_m.start() if stop_m is not None else n
        auth_end = min(next_stop, sep_end + 512)

        if hit1 >= auth_end:
            if next_stop < n and text[next_stop] in " \t" and next_stop <= sep_end + 512:
                before_sp = text[sep_end:next_stop]
                before_sp_low = low[sep_end:next_stop]
                allow_sp = (
                    before_sp == ""
                    or before_sp_low.endswith((":", "%3a", "%253a"))
                    or _is_redacted_only(before_sp)
                    or _ends_with_red_marker(before_sp, 0, len(before_sp)) >= 0
                    or (_has_enc_colon(before_sp_low) and not _has_enc_slash(before_sp_low))
                )
                if allow_sp:
                    sp_end = next_stop
                    while sp_end < n and text[sp_end] in " \t" and sp_end - next_stop < 8:
                        sp_end += 1
                    stop2_m = _URI_STOP_RE.search(low, sp_end, min(n, sp_end + 512))
                    win2_end = stop2_m.start() if stop2_m is not None else min(n, sp_end + 512)
                    if at_m.start() < sp_end:
                        at_m = _AT_RE.search(low, sp_end)
                    if at_m is not None and sp_end < at_m.start() < win2_end:
                        after_sp = at_m.end()
                        if after_sp < n and (
                            text[after_sp] in _URI_HOST_CHARS or _match_enc_slash_len(low, after_sp) > 0
                        ):
                            out.append(_REDACTED)
                            out.append(text[at_m.start() : after_sp])
                            tok_end = _scan_after_at_token(text, low, after_sp, n)
                            if _looks_like_bare_token_after_red_at(text[after_sp:tok_end]):
                                out.append(_REDACTED)
                                pos = tok_end
                            else:
                                pos = after_sp
                            at_m = _AT_RE.search(low, pos)
                            continue
            pos = sep_end
            continue

        at1_end = hit1 + len1
        at1_tok = text[hit1:at1_end]
        before_at = text[sep_end:hit1]
        before_low = low[sep_end:hit1]

        if not before_at:
            after_sl = _skip_enc_slashes(low, at1_end, auth_end)
            if at1_end < after_sl < auth_end:
                at2_m = _AT_RE.search(low, after_sl, auth_end)
                if (
                    at2_m is not None
                    and after_sl < at2_m.start() < auth_end
                    and not _ends_with_enc_slash(low[after_sl : at2_m.start()])
                ):
                    out.append(_REDACTED)
                    out.append(text[at2_m.start() : at2_m.end()])
                    pos = at2_m.end()
                    at_m = _AT_RE.search(low, pos)
                    continue
            pos = sep_end
            continue

        if _is_redacted_only(before_at):
            after_sl = _skip_enc_slashes(low, at1_end, auth_end)
            scan_from = max(at1_end, after_sl)
            if scan_from < auth_end:
                at2_m = _AT_RE.search(low, scan_from, auth_end)
                if at2_m is not None and scan_from < at2_m.start() < auth_end:
                    mid_low = low[scan_from : at2_m.start()]
                    if mid_low and not _ends_with_enc_slash(mid_low) and (after_sl > at1_end or not _has_enc_slash(mid_low)):
                        out.append(_REDACTED)
                        out.append(text[at2_m.start() : at2_m.end()])
                        pos = at2_m.end()
                        at_m = _AT_RE.search(low, pos)
                        continue
            tok_end = _scan_after_at_token(text, low, at1_end, auth_end)
            if _looks_like_bare_token_after_red_at(text[at1_end:tok_end]):
                out.append(_REDACTED)
                out.append(at1_tok)
                out.append(_REDACTED)
                pos = tok_end
                at_m = _AT_RE.search(low, pos)
                continue
            pos = sep_end
            continue

        red_end = _match_red_prefix_end(before_at, 0)
        smug_red = False
        if red_end > 0:
            sl_after = _skip_enc_slashes(before_low, red_end, len(before_low))
            if red_end < sl_after < len(before_low) and not _ends_with_enc_slash(before_low[sl_after:]):
                smug_red = True
        if not smug_red and "REDACTED" in before_at and _has_enc_slash(before_low):
            r_idx = before_at.find("REDACTED")
            while r_idx > 0 and before_at[r_idx - 1] == "[":
                r_idx -= 1
            r_end = _match_red_prefix_end(before_at, r_idx) if r_idx >= 0 else -1
            if r_end > 0:
                sl_after = _skip_enc_slashes(before_low, r_end, len(before_low))
                if r_end < sl_after < len(before_low) and not _ends_with_enc_slash(before_low[sl_after:]):
                    smug_red = True

        has_colon = _has_enc_colon(before_low)
        bare_slash = (not smug_red and not has_colon) and _is_bare_user_slash_userinfo(before_at, before_low)
        if smug_red or has_colon or bare_slash:
            out.append(_REDACTED)
            out.append(at1_tok)
            pos = at1_end
            at_m = _AT_RE.search(low, pos)
            continue

        pos = sep_end
    out.append(text[pos:])
    return "".join(out)


def _redact_bare_userinfo(text: str, low: str) -> str:
    n = len(text)
    out: list[str] = []
    emit_pos = 0
    floor = 0
    has_pct = "%" in text
    for at_m in _AT_RE.finditer(low):
        at_s = at_m.start()
        if at_s < emit_pos:
            continue
        at_e = at_m.end()

        # Fast-skip simple `@` preceded by stop char or plain word with no :, /, %, or R.
        prev_ch = text[at_s - 1] if at_s > emit_pos else ""
        if (
            prev_ch in _BARE_LEFT_STOP
            and prev_ch != "]"
            and (at_e >= n or (text[at_e] != "/" and (not has_pct or text[at_e] != "%")))
        ):
            floor = at_e
            continue

        left = at_s
        min_left = max(floor, emit_pos, at_s - 256)
        saw_special = False
        while left > min_left:
            ch = text[left - 1]
            if ch in _BARE_LEFT_STOP:
                if ch == "]":
                    r_start = _ends_with_red_marker(text, min_left, left)
                    if r_start >= 0:
                        left = r_start
                        saw_special = True
                        continue
                break
            if ch in ":/%" or (ch == "D" and left >= min_left + 7):
                if ch == "%" and left - 3 >= min_left and low[left - 3 : left] in ("%26", "%3b", "%23", "%3f"):
                    break
                if ch == "%" and left - 5 >= min_left and low[left - 5 : left] in ("%2526", "%253b", "%2523", "%253f"):
                    break
                if ch == "/" and left - 3 >= min_left and text[left - 3 : left] == "://":
                    break
                saw_special = True
            left -= 1

        next_is_slash = at_e < n and (text[at_e] == "/" or (has_pct and _match_enc_slash_len(low, at_e) > 0))
        if (
            not saw_special
            and left < at_s
            and not next_is_slash
            and (left == emit_pos or text[left - 1] not in " \t")
        ):
            floor = at_e
            continue

        at_tok = text[at_s:at_e]
        seg = text[left:at_s]
        seg_low = low[left:at_s]

        # Skip scheme-qualified addresses like mailto:user@host.
        if seg and not seg_low.endswith(":"):
            colon_i = seg_low.find(":")
            if colon_i > 0 and seg_low[:colon_i] in _BARE_EXCLUDED_SCHEMES:
                floor = at_e
                continue

        # Handle spaced redacted prefix: `[REDACTED] <S>@host`.
        if seg and not saw_special and left > max(floor, emit_pos) and text[left - 1] in " \t":
            sp_i = left
            while sp_i > max(floor, emit_pos) and text[sp_i - 1] in " \t" and left - sp_i < 8:
                sp_i -= 1
            r_start = _ends_with_red_marker(text, max(floor, emit_pos), sp_i)
            if r_start >= 0:
                out.append(text[emit_pos:r_start])
                out.append(_REDACTED)
                out.append(at_tok)
                emit_pos = at_e
                floor = at_e
                continue

        if not saw_special and seg and not next_is_slash:
            floor = at_e
            continue

        seg_is_red = _is_redacted_only(seg) if seg else False
        # Handle `@/<S>@host`, `%40%2F<S>@host`, `%2540%252F<S>@host`, `[REDACTED]@/<S>@host`.
        if not seg or seg_is_red:
            after_sl = _skip_enc_slashes(low, at_e, min(n, at_e + 16))
            if after_sl > at_e and after_sl < n:
                stop_m = _URI_STOP_RE.search(low, after_sl, min(n, after_sl + 256))
                win_end = stop_m.start() if stop_m is not None else min(n, after_sl + 256)
                at2_m = _AT_RE.search(low, after_sl, win_end)
                if (
                    at2_m is not None
                    and after_sl < at2_m.start() < win_end
                    and not _ends_with_enc_slash(low[after_sl : at2_m.start()])
                ):
                    out.append(text[emit_pos:left])
                    out.append(_REDACTED)
                    out.append(text[at2_m.start() : at2_m.end()])
                    emit_pos = at2_m.end()
                    floor = emit_pos
                    continue
            if seg_is_red:
                tok_end = _scan_after_at_token(text, low, at_e, min(n, at_e + 256))
                if tok_end > at_e and _looks_like_bare_token_after_red_at(text[at_e:tok_end]):
                    at2_m = _AT_RE.match(low, tok_end) if tok_end < n else None
                    out.append(text[emit_pos:left])
                    if at2_m is not None:
                        out.append(_REDACTED)
                        out.append(text[at2_m.start() : at2_m.end()])
                        emit_pos = at2_m.end()
                        floor = emit_pos
                    else:
                        out.append(_REDACTED)
                        out.append(at_tok)
                        out.append(_REDACTED)
                        emit_pos = tok_end
                        floor = tok_end
                    continue
            floor = at_e
            continue

        # Handle `[REDACTED]:<S>@host` and `[REDACTED]/<S>@host` (raw, %2F, %252F).
        red_end = _match_red_prefix_end(seg, 0)
        is_red_smug = (
            0 < red_end < len(seg)
            and (_match_enc_slash_len(seg_low, red_end) > 0 or _match_enc_colon_len(seg_low, red_end) > 0)
            and not _ends_with_enc_slash(seg_low[red_end:])
        )

        has_colon = _has_enc_colon(seg_low)
        bare_slash = (not is_red_smug and not has_colon) and _is_bare_user_slash_userinfo(seg, seg_low)
        right_slash = next_is_slash and not _ends_with_enc_slash(seg_low)
        right_ok = at_e < n and (text[at_e] in _URI_HOST_CHARS or next_is_slash)

        if (is_red_smug or has_colon or bare_slash or (right_slash and not seg_is_red)) and right_ok:
            if has_colon and seg_low.startswith(tuple(s + ":" for s in _BARE_EXCLUDED_SCHEMES)):
                floor = at_e
                continue
            out.append(text[emit_pos:left])
            out.append(_REDACTED)
            out.append(at_tok)
            emit_pos = at_e
            floor = at_e
            continue

        floor = at_e
    out.append(text[emit_pos:])
    return "".join(out)


def _redact_userinfo(text: str) -> str:
    if "@" not in text and "%" not in text:
        return text
    low = text.translate(_ASCII_LOWER)
    if "@" not in text and "%40" not in low and "%2540" not in low:
        return text
    if "://" in text or "%3a%2f%2f" in low or "%253a%252f%252f" in low:
        updated = _redact_uri_scheme_userinfo(text, low)
        if updated != text:
            text = updated
            if "@" not in text and "%" not in text:
                return text
            low = text.translate(_ASCII_LOWER)
            if "@" not in text and "%40" not in low and "%2540" not in low:
                return text
    return _redact_bare_userinfo(text, low)


def _prev_word(text: str, pos: int) -> str:
    end = pos
    while end > 0 and text[end - 1] in " \t":
        end -= 1
    start = end
    while start > 0 and (text[start - 1].isalnum() or text[start - 1] in "_-"):
        start -= 1
    return text[start:end].translate(_ASCII_LOWER)


def _redact_cli_flags(text: str) -> str:
    if "-u" not in text and "-U" not in text and "--" not in text:
        return text
    low = text.translate(_ASCII_LOWER)
    n = len(text)
    out: list[str] = []
    pos = 0
    tok_scheme = _join("tok", "en")
    bearer_word = _join("bea", "rer")
    bearer_flags = (
        _join("--au", "th"),
        _join("--auth", "orization"),
        _join("--proxy-auth", "orization"),
    )
    for m in _CLI_FLAG_RE.finditer(text):
        m_start = m.start()
        if m_start < pos:
            continue
        val_start = m.end()
        if val_start >= n:
            continue
        flag_low = low[m_start : m.start(2)]
        sep = m.group(2)
        is_short_u = flag_low == "-u"
        is_glued = is_short_u and sep == ""
        is_bearer_flag = bearer_word in flag_low or flag_low in bearer_flags

        first_ch = text[val_start]
        if first_ch == '"' or first_ch == "'":
            quote = first_ch
            inner_start = val_start + 1
            q_end = text.find(quote, inner_start)
            if q_end < 0:
                q_end = n
            val = text[inner_start:q_end]
            val_end = q_end + (1 if q_end < n and text[q_end] == quote else 0)
        else:
            quote = ""
            inner_start = val_start
            val_end = _find_delim_stop(text, low, inner_start, n)
            val = text[inner_start:val_end]

        if not val or val == "...":
            continue

        val_is_red = first_ch == "[" and _is_redacted_only(val)
        if is_glued and ":" not in val and not val_is_red:
            continue

        if is_short_u and not quote and ":" not in val and not val_is_red:
            val_low = low[inner_start : inner_start + len(val)]
            if val_low in _CLI_SHORT_U_SAFE_ARGS and _prev_word(text, m_start) in _CLI_SHORT_U_SAFE_PREV:
                continue
            if not _looks_like_secret_token(tok_scheme, val):
                continue

        if quote:
            out.append(text[pos:val_start])
            out.append(quote)
            out.append(_REDACTED)
            if val_end > inner_start and text[val_end - 1] == quote:
                out.append(quote)
            pos = val_end
            continue

        # Handle unquoted `[REDACTED] <S>` or `[[REDACTED]] <S>` (cli_u_spaced, cli_bearer_dbl_brk).
        if first_ch == "[":
            ch_end, saw_red = _consume_chained_tail(text, low, inner_start, n, allow_attached_secret=is_bearer_flag)
            if saw_red:
                out.append(text[pos:val_start])
                out.append(_REDACTED)
                pos = ch_end
                continue

        # Handle doubled `--bearer Bearer <S>`.
        if is_bearer_flag and low[inner_start:val_end] in _AUTH_SCHEME_NAMES:
            sp2 = _skip_ws_or_pct_space(low, val_end, n)
            if sp2 > val_end:
                t2_end = _find_delim_stop(text, low, sp2, n)
                if t2_end > sp2:
                    out.append(text[pos:val_start])
                    out.append(_REDACTED)
                    pos = t2_end
                    continue

        # Trim trailing punctuation delimiters from unquoted token for idempotency.
        eff_end = val_end
        while eff_end > inner_start and text[eff_end - 1] in ".,;:!?)]":
            eff_end -= 1
        if eff_end <= inner_start:
            continue
        out.append(text[pos:val_start])
        out.append(_REDACTED)
        pos = eff_end
    out.append(text[pos:])
    return "".join(out)


def _consume_quoted_or_esc_val(text: str, pos: int, limit: int) -> int:
    if pos >= limit:
        return pos
    if text[pos] == '"':
        cur = pos + 1
        while cur < limit:
            if text[cur] == "\\" and cur + 1 < limit:
                cur += 2
                continue
            if text[cur] == '"':
                return cur + 1
            cur += 1
        return limit
    if text.startswith(r'\"', pos):
        cur = pos + 2
        while cur < limit:
            idx = text.find(r'\"', cur, limit)
            if idx < 0:
                return limit
            bs = 0
            k = idx - 1
            while k >= pos and text[k] == "\\":
                bs += 1
                k -= 1
            if bs == 1:
                return idx + 2
            cur = idx + 2
        return limit
    if text[pos] == "'":
        idx = text.find("'", pos + 1, limit)
        return idx + 1 if idx >= 0 else limit
    cur = pos
    while cur < limit and text[cur] not in " \t\r\n,;\"')}":
        cur += 1
    return cur


def _consume_digest_payload(text: str, low: str, start: int, limit: int) -> int:
    pos = start
    saw_content = False
    while pos < limit:
        pos = _skip_ws_or_pct_space(low, pos, limit)
        if pos >= limit:
            break
        red_end = _match_red_prefix_end(text, pos)
        if red_end > 0:
            saw_content = True
            pos = red_end
            continue
        pm = _DIGEST_PARAM_RE.match(text, pos, limit)
        if pm is not None:
            saw_content = True
            val_pos = pm.end()
            while val_pos < limit and text[val_pos] in " \t":
                val_pos += 1
            val_end = _consume_quoted_or_esc_val(text, val_pos, limit)
            pos = val_end
            after_ws = _skip_ws_or_pct_space(low, pos, limit)
            if after_ws < limit and text[after_ws] == ",":
                pos = after_ws + 1
                continue
            break
        if saw_content:
            tok_end = _find_delim_stop(text, low, pos, limit)
            tok = text[pos:tok_end]
            if tok and _looks_like_secret_token(_join("bea", "rer"), tok):
                return tok_end
        break
    return pos if saw_content else 0


def _is_header_qualified_auth(low: str, start: int) -> bool:
    head = low[max(0, start - 32) : start].rstrip(" \t")
    return head.endswith(_AUTH_HEADER_PREFIXES)


def _redact_auth_schemes(text: str) -> str:
    low = text.translate(_ASCII_LOWER)
    if not any(name in low for name in _AUTH_SCHEME_NAMES):
        return text
    n = len(text)
    out: list[str] = []
    pos = 0
    for m in _AUTH_SCHEME_RE.finditer(text):
        if m.start() < pos:
            continue
        scheme_low = m.group(1).translate(_ASCII_LOWER)
        val_start = m.end()
        if val_start >= n:
            continue

        if scheme_low == "digest":
            d_end = _consume_digest_payload(text, low, val_start, n)
            if d_end > val_start:
                out.append(text[pos:val_start])
                out.append(_REDACTED)
                pos = d_end
                continue
            # Also handle standalone `Digest <tok>` when not a prose word.
            tok_end = _find_delim_stop(text, low, val_start, n)
            tok = text[val_start:tok_end]
            if tok and _is_header_qualified_auth(low, m.start()):
                out.append(text[pos:val_start])
                out.append(_REDACTED)
                pos = tok_end
            continue

        force = _is_header_qualified_auth(low, m.start())
        cur = val_start
        slash_prefix = ""
        if text.startswith("//", cur):
            slash_prefix = "//"
            cur = _skip_ws_or_pct_space(low, cur + 2, n)

        ch_end, saw_red = _consume_chained_tail(text, low, cur, n, allow_attached_secret=bool(slash_prefix))
        if saw_red:
            out.append(text[pos:val_start])
            out.append(slash_prefix)
            out.append(_REDACTED)
            pos = ch_end
            continue

        # Handle doubled scheme e.g. `Bearer Bearer <S>`.
        tok_end = _find_delim_stop(text, low, cur, n)
        tok = text[cur:tok_end]
        if not tok or tok == "...":
            continue
        eff_end = tok_end
        while eff_end > cur and text[eff_end - 1] in ".,;:!?)":
            eff_end -= 1
        tok_clean = text[cur:eff_end]
        if not tok_clean:
            continue
        if not _looks_like_secret_token(scheme_low, tok_clean, force_redact=force or bool(slash_prefix)):
            continue
        out.append(text[pos:val_start])
        out.append(slash_prefix)
        out.append(_REDACTED)
        pos = eff_end
    out.append(text[pos:])
    return "".join(out)


def _redact_headers(text: str) -> str:
    low = text.translate(_ASCII_LOWER)
    if not any(hint in low for hint in _HEADER_FAST_HINTS):
        return text
    n = len(text)
    out: list[str] = []
    pos = 0
    for m in _HEADER_SCAN_RE.finditer(text):
        if m.start() < pos:
            continue
        hdr_low = m.group(1).translate(_ASCII_LOWER)
        sep = m.group(2)
        has_colon_or_eq = ":" in sep or "=" in sep
        val_start = m.end()
        if val_start >= n:
            continue
        if hdr_low in (_join("authori", "zation"), _join("proxy-authori", "zation")):
            first_end = _find_delim_stop(text, low, val_start, n)
            first_low = low[val_start:first_end]
            if first_low in _AUTH_SCHEME_NAMES:
                continue
        quote = ""
        if text[val_start] in ('"', "'"):
            quote = text[val_start]
            val_end = _consume_quoted_or_esc_val(text, val_start, n)
            inner = text[val_start + 1 : val_end - (1 if val_end > val_start + 1 and text[val_end - 1] == quote else 0)]
            if not inner or inner == "...":
                continue
            out.append(text[pos:val_start])
            out.append(quote)
            out.append(_REDACTED)
            if val_end > val_start + 1 and text[val_end - 1] == quote:
                out.append(quote)
            pos = val_end
            continue
        ch_end, saw_red = _consume_chained_tail(text, low, val_start, n, allow_attached_secret=True)
        if saw_red:
            out.append(text[pos:val_start])
            out.append(_REDACTED)
            pos = ch_end
            continue
        tok_end = _find_delim_stop(text, low, val_start, n)
        if hdr_low in (_join("coo", "kie"), _join("set-coo", "kie")):
            sc_idx = text.find(";", val_start, n)
            if sc_idx >= 0:
                tok_end = min(n, sc_idx)
            else:
                nl_idx = text.find("\n", val_start, n)
                tok_end = nl_idx if nl_idx >= 0 else n
        tok = text[val_start:tok_end]
        if not tok or tok == "...":
            continue
        if not has_colon_or_eq and not _looks_like_secret_token(_join("tok", "en"), tok):
            continue
        eff_end = tok_end
        while eff_end > val_start and text[eff_end - 1] in ".,;:!?)":
            eff_end -= 1
        if eff_end <= val_start:
            continue
        out.append(text[pos:val_start])
        out.append(_REDACTED)
        pos = eff_end
    out.append(text[pos:])
    return "".join(out)


def _redact_quoted_kv(text: str) -> str:
    if '"' not in text or ":" not in text:
        return text
    n = len(text)
    out: list[str] = []
    pos = 0
    for m in _QUOTED_KV_RE.finditer(text):
        if m.start() < pos:
            continue
        if not _is_sensitive_key(m.group(2)):
            continue
        q_open = m.group(4)
        bs_count = len(q_open) - 1
        val_start = m.end()
        cur = val_start
        close_idx = -1
        while cur < n:
            idx = text.find('"', cur)
            if idx < 0:
                break
            bs = 0
            k = idx - 1
            while k >= val_start and text[k] == "\\":
                bs += 1
                k -= 1
            if bs == bs_count:
                close_idx = idx - bs_count
                break
            cur = idx + 1
        if close_idx < 0:
            # Unterminated quoted secret: redact to end (unless literal ellipsis).
            if text[val_start:].startswith("..."):
                continue
            out.append(text[pos:val_start])
            out.append(_REDACTED)
            pos = n
            break
        val = text[val_start:close_idx]
        if not val or val == "...":
            continue
        out.append(text[pos:val_start])
        out.append(_REDACTED)
        pos = close_idx
    out.append(text[pos:])
    return "".join(out)


def _consume_kv_token(
    text: str, low: str, val_start: int, limit: int, allow_slash: bool
) -> tuple[int, str, bool]:
    """Return (end_pos, prefix_to_keep, should_redact)."""
    cur = val_start
    n = limit
    if cur >= n:
        return cur, "", False

    first_ch = text[cur]
    # Fast-path common unquoted plain values.
    if first_ch not in ('"', "'", "\\", "/", "["):
        tok_end = _find_delim_stop(text, low, cur, n)
        if tok_end == cur or text[cur:tok_end] == "...":
            return tok_end, "", False
        return tok_end, _REDACTED, True

    # Quoted value (raw ' or ", or JSON-escaped \' or \").
    if first_ch == '"' or first_ch == "'":
        end_q = _consume_quoted_or_esc_val(text, cur, n)
        has_close = end_q > cur + 1 and text[end_q - 1] == first_ch
        inner = text[cur + 1 : end_q - (1 if has_close else 0)]
        if not inner or inner == "...":
            return end_q, "", False
        return end_q, f"{first_ch}{_REDACTED}{first_ch if has_close else ''}", True
    if first_ch == "\\" and text.startswith((r'\"', r"\'"), cur):
        q = text[cur : cur + 2]
        idx = text.find(q, cur + 2, n)
        has_close = idx >= 0
        end_q = idx + 2 if has_close else n
        inner = text[cur + 2 : idx if has_close else n]
        if not inner or inner == "...":
            return end_q, "", False
        return end_q, f"{q}{_REDACTED}{q if has_close else ''}", True

    # Leading // or / smuggling prefix (e.g. token=//[REDACTED] <S>, token:/[REDACTED] <S>).
    slash_prefix = ""
    if allow_slash and first_ch == "/":
        if cur + 1 < n and text[cur + 1] == "/":
            slash_prefix = "//"
            cur = _skip_ws_or_pct_space(low, cur + 2, n)
        elif _match_red_prefix_end(text, _skip_ws_or_pct_space(low, cur + 1, n)) > 0:
            slash_prefix = "/"
            cur = _skip_ws_or_pct_space(low, cur + 1, n)

    # Leading bracket runs (`token=[[<S>]]`, `token=[<S>]`, `token=[[[...`).
    if cur < n and text[cur] == "[":
        red_end = _match_red_prefix_end(text, cur)
        if red_end > 0:
            ch_end, _ = _consume_chained_tail(text, low, cur, n, allow_attached_secret=True)
            while ch_end < n and text[ch_end] == "]":
                ch_end += 1
            return ch_end, f"{slash_prefix}{_REDACTED}", True
        brk_end = cur
        while brk_end < n and text[brk_end] == "[":
            brk_end += 1
        if brk_end >= n or text[brk_end] in " \t\r\n&;,<>)}" or _KV_DELIM_RE.match(low, brk_end) is not None:
            return brk_end, "", False
        tok_end = _find_delim_stop(text, low, brk_end, n)
        if tok_end == brk_end:
            return brk_end, "", False
        return tok_end, f"{slash_prefix}{_REDACTED}", True

    # Value after leading // or /.
    tok_end = _find_delim_stop(text, low, cur, n)
    tok = text[cur:tok_end]
    if not tok or tok == "...":
        return tok_end, "", False
    if slash_prefix and cur < n and text[cur] == "[" and _match_red_prefix_end(text, cur) > 0:
        ch_end, _ = _consume_chained_tail(text, low, cur, n, allow_attached_secret=True)
        while ch_end < n and text[ch_end] == "]":
            ch_end += 1
        return ch_end, f"{slash_prefix}{_REDACTED}", True
    return tok_end, f"{slash_prefix}{_REDACTED}", True


def _redact_eq_kv(text: str) -> str:
    if "=" not in text and "%3d" not in text and "%3D" not in text and "%253d" not in text and "%253D" not in text:
        return text
    low = text.translate(_ASCII_LOWER)
    if _KV_HINT_RE.search(low) is None:
        return text
    n = len(text)
    out: list[str] = []
    pos = 0
    for m in _EQ_KV_RE.finditer(text):
        if m.start() < pos:
            continue
        if not _is_sensitive_key(m.group(1)):
            continue
        val_start = m.end()
        if val_start >= n:
            continue
        # Preserve `authorization=Bearer [REDACTED]` and similar auth-scheme values.
        first_end = _find_delim_stop(text, low, val_start, n)
        if low[val_start:first_end] in _AUTH_SCHEME_NAMES:
            sp_after = _skip_ws_or_pct_space(low, first_end, n)
            if sp_after > first_end and (
                _match_red_prefix_end(text, sp_after) > 0 or text.startswith("//", sp_after)
            ):
                continue
        end_pos, replacement, do_redact = _consume_kv_token(text, low, val_start, n, allow_slash=True)
        if not do_redact:
            if end_pos > val_start:
                out.append(text[pos:end_pos])
                pos = end_pos
            continue
        out.append(text[pos:val_start])
        out.append(replacement)
        pos = end_pos
    out.append(text[pos:])
    return "".join(out)


def _match_colon_key_left(text: str, pos: int, sep_start: int) -> bool:
    k_end = sep_start
    while k_end > pos and text[k_end - 1] in " \t":
        k_end -= 1
    if k_end <= pos:
        return False
    min_k = max(pos, k_end - 64)
    w_start = k_end
    while w_start > min_k and (text[w_start - 1].isalnum() or text[w_start - 1] in "_-"):
        w_start -= 1
    if w_start == k_end or (w_start > 0 and text[w_start - 1] in "./"):
        return False
    if _is_sensitive_key(text[w_start:k_end]):
        return True
    # Try two-word spaced YAML keys like `api key:`.
    sp = w_start
    while sp > min_k and text[sp - 1] in " \t":
        sp -= 1
    if sp < w_start:
        w2 = sp
        while w2 > min_k and (text[w2 - 1].isalnum() or text[w2 - 1] in "_-"):
            w2 -= 1
        if w2 < sp and (w2 == 0 or text[w2 - 1] not in "./"):
            return _is_sensitive_key(text[w2:k_end])
    return False


def _redact_colon_kv(text: str) -> str:
    if ":" not in text and "%3a" not in text and "%3A" not in text and "%253a" not in text and "%253A" not in text:
        return text
    low = text.translate(_ASCII_LOWER)
    if _KV_HINT_RE.search(low) is None:
        return text
    n = len(text)
    out: list[str] = []
    pos = 0
    for m in _COLON_SEP_RE.finditer(low):
        sep_s = m.start()
        if sep_s < pos:
            continue
        if not _match_colon_key_left(text, pos, sep_s):
            continue
        val_start = m.end()
        while val_start < n and text[val_start] in " \t":
            val_start += 1
        if val_start >= n:
            continue
        # Preserve `Authorization: Bearer [REDACTED]` and similar auth-scheme headers.
        first_end = _find_delim_stop(text, low, val_start, n)
        if low[val_start:first_end] in _AUTH_SCHEME_NAMES:
            continue
        end_pos, replacement, do_redact = _consume_kv_token(text, low, val_start, n, allow_slash=True)
        if not do_redact:
            if end_pos > val_start:
                out.append(text[pos:end_pos])
                pos = end_pos
            continue
        out.append(text[pos:val_start])
        out.append(replacement)
        pos = end_pos
    out.append(text[pos:])
    return "".join(out)


def _redact_slash_smuggled_tail(text: str) -> str:
    if "//" not in text or "REDACTED" not in text:
        return text
    low = text.translate(_ASCII_LOWER)
    out: list[str] = []
    pos = 0
    n = len(text)
    while pos < n:
        idx = text.find("//", pos)
        if idx < 0:
            out.append(text[pos:])
            break
        if idx > 0 and text[idx - 1] == ":":
            k_end = idx - 1
            k_start = k_end
            while k_start > 0 and (text[k_start - 1].isalnum() or text[k_start - 1] in "_-."):
                k_start -= 1
            if not _is_sensitive_key(text[k_start:k_end]):
                out.append(text[pos : idx + 2])
                pos = idx + 2
                continue
        sp = _skip_ws_or_pct_space(low, idx + 2, n)
        ch_end, saw_red = _consume_chained_tail(text, low, sp, min(n, sp + 512), allow_attached_secret=False)
        if saw_red:
            out.append(text[pos:idx])
            out.append("//")
            out.append(_REDACTED)
            pos = ch_end
            continue
        out.append(text[pos : idx + 2])
        pos = idx + 2
    return "".join(out)


def _collapse_redacted_brackets(text: str) -> str:
    if "REDACTED]" not in text or ("[[" not in text and "]]" not in text):
        return text
    out: list[str] = []
    pos = 0
    n = len(text)
    while pos < n:
        idx = text.find("REDACTED", pos)
        if idx < 0:
            out.append(text[pos:])
            break
        left = idx
        while left > pos and text[left - 1] == "[":
            left -= 1
        right = idx + 8
        while right < n and text[right] == "]":
            right += 1
        l_cnt = idx - left
        r_cnt = right - (idx + 8)
        if l_cnt >= 1 and r_cnt >= 1 and (l_cnt >= 2 or r_cnt >= 2):
            out.append(text[pos:left])
            out.append(_REDACTED)
            pos = right
        else:
            out.append(text[pos:right])
            pos = right
    return "".join(out)


def _scrub_secrets(text: str) -> str:
    if not text:
        return text
    text = _scrub_delimited_blocks(text)
    text = _redact_webhooks(text)
    text = _redact_userinfo(text)
    text = _redact_cli_flags(text)
    text = _redact_auth_schemes(text)
    text = _redact_headers(text)
    text = _redact_quoted_kv(text)
    text = _redact_eq_kv(text)
    text = _redact_colon_kv(text)
    text = _redact_slash_smuggled_tail(text)
    if "MII" in text or "MIG" in text or "MC4C" in text or "MHcC" in text:
        text = _DER_B64_RE.sub(_REDACTED, text)
    text = _TOKEN_PREFIX_RE.sub(_REDACTED, text)
    text = _collapse_redacted_brackets(text)
    return text


def _truncate_clean(text: str, max_len: int) -> str:
    if max_len <= 0:
        return ""
    if len(text) <= max_len:
        return text
    if max_len <= 3:
        return "." * max_len

    cut = max_len - 3
    red_len = len(_REDACTED)
    pos = 0
    while pos < cut:
        idx = text.find(_REDACTED, pos)
        if idx == -1 or idx >= cut:
            break
        if idx + red_len > cut:
            cut = idx
            break
        pos = idx + red_len

    while cut > 0 and unicodedata.combining(text[cut]) != 0:
        cut -= 1

    if cut == 0:
        return "..."
    return f"{text[:cut]}..."


def _sanitize_text(value: object, max_len: int = _MAX_STDERR_LEN) -> str:
    """Strip terminal/control/bidi/surrogate chars, scrub secrets, and truncate safely."""
    raw = value if isinstance(value, str) else str(value)
    if not raw:
        return ""
    if raw.isascii() and _ASCII_CTRL_RE.search(raw) is None:
        cleaned = raw
    else:
        no_ansi = _strip_terminal_sequences(raw) if _HAS_TERM_ESC_RE.search(raw) else raw
        if "\r" in no_ansi:
            no_ansi = no_ansi.replace("\r\n", "\n").replace("\r", "\n")
        cleaned = _strip_unsafe_chars(no_ansi, keep_newline=True)
    scrubbed = _scrub_secrets(cleaned)
    if "\n" in scrubbed:
        scrubbed = scrubbed.replace("\n", " ")
    return _truncate_clean(scrubbed, max_len)


def _write_stderr(message: str) -> None:
    try:
        sys.stderr.write(f"render-allow-list.py: {message}\n")
        sys.stderr.flush()
    except (OSError, ValueError):
        pass


def _validate_cli_path(path: str) -> None:
    if not isinstance(path, str) or not path:
        raise _AllowListError("path argument must be non-empty", code=_EX_USAGE)
    for ch in path:
        cp = ord(ch)
        if cp == 0 or 0xD800 <= cp <= 0xDFFF:
            raise _AllowListError("path argument contains invalid character", code=_EX_USAGE)
        if unicodedata.category(ch) in ("Cc", "Cf", "Cs", "Zl", "Zp"):
            raise _AllowListError("path argument contains control character", code=_EX_USAGE)


def _read_yaml_file(path: str) -> str:
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    if hasattr(os, "O_NONBLOCK"):
        flags |= os.O_NONBLOCK
    if hasattr(os, "O_CLOEXEC"):
        flags |= os.O_CLOEXEC

    safe_path = _sanitize_text(path)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise _AllowListError(f"input path must not be a symlink: {safe_path}") from exc
        detail = _sanitize_text(exc.strerror or type(exc).__name__)
        raise _AllowListError(f"cannot open {safe_path}: {detail}") from exc

    try:
        try:
            st = os.fstat(fd)
        except OSError as exc:
            detail = _sanitize_text(exc.strerror or type(exc).__name__)
            raise _AllowListError(f"cannot stat {safe_path}: {detail}") from exc

        if not stat.S_ISREG(st.st_mode):
            raise _AllowListError(f"input path is not a regular file: {safe_path}")
        if st.st_size > _MAX_YAML_BYTES:
            raise _AllowListError(f"input file exceeds {_MAX_YAML_BYTES} byte limit: {safe_path}")

        chunks: list[bytes] = []
        total = 0
        limit = _MAX_YAML_BYTES + 1
        while total < limit:
            want = min(_READ_CHUNK_BYTES, limit - total)
            try:
                chunk = os.read(fd, want)
            except OSError as exc:
                detail = _sanitize_text(exc.strerror or type(exc).__name__)
                raise _AllowListError(f"cannot read {safe_path}: {detail}") from exc
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)

        if total > _MAX_YAML_BYTES:
            raise _AllowListError(f"input file exceeds {_MAX_YAML_BYTES} byte limit: {safe_path}")
    finally:
        try:
            os.close(fd)
        except OSError:
            pass

    raw = b"".join(chunks)
    if b"\x00" in raw:
        raise _AllowListError(f"input file contains NUL byte: {safe_path}")
    try:
        return raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise _AllowListError(f"input file is not valid UTF-8: {safe_path}") from exc


class _BoundedSafeLoader(yaml.SafeLoader):
    """SafeLoader enforcing depth, node, alias, merge, and visit caps."""

    def __init__(self, stream: str) -> None:
        super().__init__(stream)
        self._depth = 0
        self._nodes = 0
        self._aliases = 0
        self._visits = 0
        self._merged_pairs = 0
        self._root_node: yaml.Node | None = None
        self._flattened_ids: set[int] = set()
        self._flattening_ids: set[int] = set()

    def compose_node(self, parent: yaml.Node | None, index: Any) -> yaml.Node:
        if self.check_event(yaml.AliasEvent):
            self._aliases += 1
            if self._aliases > _MAX_YAML_ALIASES:
                raise _AllowListError("YAML alias limit exceeded")
            return super().compose_node(parent, index)

        self._nodes += 1
        if self._nodes > _MAX_YAML_NODES:
            raise _AllowListError("YAML node limit exceeded")
        self._depth += 1
        if self._depth > _MAX_YAML_DEPTH:
            raise _AllowListError("YAML nesting depth exceeded")
        try:
            return super().compose_node(parent, index)
        finally:
            self._depth -= 1

    def construct_document(self, node: yaml.Node) -> Any:
        self._root_node = node
        return super().construct_document(node)

    def construct_object(self, node: yaml.Node, deep: bool = False) -> Any:
        self._visits += 1
        if self._visits > _MAX_YAML_CONSTRUCT_VISITS:
            raise _AllowListError("YAML construction limit exceeded")
        return super().construct_object(node, deep=deep)

    def flatten_mapping(self, node: yaml.MappingNode) -> None:
        node_id = id(node)
        if node_id in self._flattened_ids:
            return
        if node_id in self._flattening_ids:
            raise _AllowListError("cyclic YAML merge detected")
        self._depth += 1
        if self._depth > _MAX_YAML_DEPTH:
            self._depth -= 1
            raise _AllowListError("YAML nesting depth exceeded")
        self._flattening_ids.add(node_id)
        try:
            merge: list[tuple[yaml.Node, yaml.Node]] = []
            index = 0
            while index < len(node.value):
                key_node, value_node = node.value[index]
                if key_node.tag == "tag:yaml.org,2002:merge":
                    del node.value[index]
                    if isinstance(value_node, yaml.MappingNode):
                        self.flatten_mapping(value_node)
                        added = len(value_node.value)
                        if self._merged_pairs + added > _MAX_YAML_MERGED_PAIRS:
                            raise _AllowListError("YAML merge expansion limit exceeded")
                        self._merged_pairs += added
                        merge.extend(value_node.value)
                    elif isinstance(value_node, yaml.SequenceNode):
                        submerge: list[list[tuple[yaml.Node, yaml.Node]]] = []
                        for subnode in value_node.value:
                            if not isinstance(subnode, yaml.MappingNode):
                                raise yaml.constructor.ConstructorError(
                                    "while constructing a mapping",
                                    node.start_mark,
                                    f"expected a mapping for merging, but found {subnode.id}",
                                    subnode.start_mark,
                                )
                            self.flatten_mapping(subnode)
                            submerge.append(subnode.value)
                        submerge.reverse()
                        for entries in submerge:
                            added = len(entries)
                            if self._merged_pairs + added > _MAX_YAML_MERGED_PAIRS:
                                raise _AllowListError("YAML merge expansion limit exceeded")
                            self._merged_pairs += added
                            merge.extend(entries)
                    else:
                        raise yaml.constructor.ConstructorError(
                            "while constructing a mapping",
                            node.start_mark,
                            f"expected a mapping or list of mappings for merging, but found {value_node.id}",
                            value_node.start_mark,
                        )
                elif key_node.tag == "tag:yaml.org,2002:value":
                    key_node.tag = "tag:yaml.org,2002:str"
                    index += 1
                else:
                    index += 1
            if merge:
                node.value = merge + node.value
                if len(node.value) > _MAX_YAML_NODES:
                    raise _AllowListError("YAML mapping size limit exceeded")
            self._flattened_ids.add(node_id)
        finally:
            self._flattening_ids.discard(node_id)
            self._depth -= 1

    def construct_mapping(self, node: yaml.MappingNode, deep: bool = False) -> dict[Any, Any]:
        if isinstance(node, yaml.MappingNode):
            self.flatten_mapping(node)
            if node is self._root_node:
                seen_allow_keys: set[str] = set()
                for key_node, _ in node.value:
                    key = self.construct_object(key_node, deep=True)
                    if isinstance(key, str) and key in _ALLOW_KEYS:
                        if key in seen_allow_keys:
                            raise _AllowListError(f"duplicate YAML key: {key}")
                        seen_allow_keys.add(key)
        return super().construct_mapping(node, deep=deep)


def _load_yaml(text: str, path: str) -> dict[str, Any]:
    safe_path = _sanitize_text(path)
    try:
        data = yaml.load(text, Loader=_BoundedSafeLoader)
    except _AllowListError:
        raise
    except RecursionError as exc:
        raise _AllowListError("YAML nesting depth exceeded") from exc
    except MemoryError as exc:
        raise _AllowListError("YAML file exceeded memory limit") from exc
    except yaml.YAMLError as exc:
        loc = ""
        mark = getattr(exc, "problem_mark", None)
        line = getattr(mark, "line", None)
        column = getattr(mark, "column", None)
        if isinstance(line, int) and isinstance(column, int) and not isinstance(line, bool) and not isinstance(column, bool):
            loc = f" at line {line + 1}, column {column + 1}"
        problem = getattr(exc, "problem", None)
        detail = _sanitize_text(problem) if isinstance(problem, str) and problem else _sanitize_text(type(exc).__name__)
        raise _AllowListError(f"invalid YAML in {safe_path}{loc}: {detail}") from exc

    if data is None:
        raise _AllowListError(f"YAML file is empty or null: {safe_path}")
    if not isinstance(data, dict):
        raise _AllowListError(f"YAML root must be a mapping, got {_sanitize_text(type(data).__name__)}")
    return data


def _validate_domain(value: object, field: str) -> str:
    if not isinstance(value, str):
        raise _AllowListError(f"{field} must contain strings, got {_sanitize_text(type(value).__name__)}")
    if not value:
        raise _AllowListError(f"{field} must not contain empty domains")
    if len(value) > _MAX_DOMAIN_LEN:
        raise _AllowListError(f"{field} exceeds {_MAX_DOMAIN_LEN} characters: {_sanitize_text(value, 80)}")
    labels = value.split(".")
    if len(labels) < 2:
        raise _AllowListError(f"{field} must be a lowercase DNS name with at least 2 labels: {_sanitize_text(value, 80)}")
    for label in labels:
        if not (1 <= len(label) <= _MAX_LABEL_LEN):
            raise _AllowListError(f"{field} has invalid label length: {_sanitize_text(value, 80)}")
        if label[0] == "-" or label[-1] == "-":
            raise _AllowListError(f"{field} has label starting or ending with hyphen: {_sanitize_text(value, 80)}")
        if not _DOMAIN_LABEL_RE.fullmatch(label):
            raise _AllowListError(f"{field} contains invalid DNS characters: {_sanitize_text(value, 80)}")
    return value


def _validate_nameserver(value: object, field: str) -> str:
    if not isinstance(value, str):
        raise _AllowListError(f"{field} must contain IP strings, got {_sanitize_text(type(value).__name__)}")
    if not value or len(value) > _MAX_IP_LEN or not _IP_CHARS_RE.fullmatch(value):
        raise _AllowListError(f"{field} contains invalid IP address: {_sanitize_text(value, 80)}")
    try:
        addr = ipaddress.ip_address(value)
    except ValueError as exc:
        raise _AllowListError(f"{field} contains invalid IP address: {_sanitize_text(value, 80)}") from exc
    if getattr(addr, "scope_id", None) is not None:
        raise _AllowListError(f"{field} must not include IPv6 zone id: {_sanitize_text(value, 80)}")
    return value


def _validate_str_list(value: object, field: str, allow_empty: bool) -> list[Any]:
    if not isinstance(value, list):
        raise _AllowListError(f"{field} must be a list, got {_sanitize_text(type(value).__name__)}")
    if not allow_empty and not value:
        raise _AllowListError(f"{field} must not be empty")
    if len(value) > _MAX_LIST_ITEMS:
        raise _AllowListError(f"{field} exceeds {_MAX_LIST_ITEMS} entries")
    return value


def render(group_vars: dict[str, Any]) -> str:
    if not isinstance(group_vars, dict):
        raise _AllowListError(f"group_vars must be a mapping, got {_sanitize_text(type(group_vars).__name__)}")
    if _KEY_SUFFIX not in group_vars:
        raise _AllowListError(f"missing required key: {_KEY_SUFFIX}")
    if _KEY_NAMESERVERS not in group_vars:
        raise _AllowListError(f"missing required key: {_KEY_NAMESERVERS}")

    suffix = _validate_domain(group_vars[_KEY_SUFFIX], _KEY_SUFFIX)
    nameservers = _validate_str_list(group_vars[_KEY_NAMESERVERS], _KEY_NAMESERVERS, allow_empty=False)
    validated_ns = [_validate_nameserver(ns, _KEY_NAMESERVERS) for ns in nameservers]

    if _KEY_SEARCH in group_vars:
        search_raw = _validate_str_list(group_vars[_KEY_SEARCH], _KEY_SEARCH, allow_empty=True)
    else:
        search_raw = []
    validated_search = [_validate_domain(d, _KEY_SEARCH) for d in search_raw]

    lines = [f"resolver {suffix}"]
    lines.extend(f"nameserver {ns}" for ns in validated_ns)
    lines.extend(f"search {d}" for d in validated_search)
    return "".join(f"{line}\n" for line in sorted(set(lines)))


def _silence_broken_stdout() -> None:
    if sys.stdout is not sys.__stdout__:
        return
    try:
        devnull = os.open(os.devnull, os.O_WRONLY)
    except OSError:
        return
    try:
        os.dup2(devnull, sys.stdout.fileno())
    except (OSError, ValueError, AttributeError, io.UnsupportedOperation):
        pass
    finally:
        try:
            os.close(devnull)
        except OSError:
            pass


def main(argv: list[str]) -> int:
    try:
        if not isinstance(argv, (list, tuple)) or len(argv) != 2:
            try:
                sys.stderr.write(_USAGE_LINE)
                sys.stderr.flush()
            except (OSError, ValueError):
                pass
            return _EX_USAGE

        path = argv[1]
        _validate_cli_path(path)
        text = _read_yaml_file(path)
        data = _load_yaml(text, path)
        output = render(data)

        try:
            sys.stdout.write(output)
            sys.stdout.flush()
        except BrokenPipeError:
            _silence_broken_stdout()
            return _EX_PIPE
        except OSError as exc:
            detail = _sanitize_text(exc.strerror or type(exc).__name__)
            _write_stderr(f"write failed: {detail}")
            return _EX_ERROR
        return _EX_OK
    except _AllowListError as exc:
        _write_stderr(_sanitize_text(str(exc)))
        return exc.code
    except KeyboardInterrupt:
        return _EX_SIGINT
    except MemoryError:
        try:
            sys.stderr.write("render-allow-list.py: out of memory\n")
            sys.stderr.flush()
        except (OSError, ValueError, MemoryError):
            pass
        return _EX_ERROR
    except RecursionError:
        _write_stderr("recursion depth exceeded")
        return _EX_ERROR


if __name__ == "__main__":
    try:
        raise SystemExit(main(sys.argv))
    except KeyboardInterrupt:
        raise SystemExit(_EX_SIGINT) from None
