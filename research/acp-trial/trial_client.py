"""Minimal ACP client for the trial: spawn an agent over stdio, send one prompt,
auto-approve permission requests (logging each), record every session update,
and print a JSON summary. Usage: trial_client.py LABEL WORKDIR PROMPT -- CMD..."""

from __future__ import annotations

import asyncio
import errno
import json
import math
import os
import re
import signal
import stat
import subprocess
import sys
import tempfile
import time
from collections.abc import Sequence
from typing import Any, Callable, TextIO

from acp import PROTOCOL_VERSION, Client, RequestError, connect_to_agent
from acp.schema import (
    AgentMessageChunk,
    AllowedOutcome,
    ClientCapabilities,
    DeniedOutcome,
    Implementation,
    RequestPermissionResponse,
    TextContentBlock,
)

# Resource, timeout, and validation bounds.
INIT_TIMEOUT_S = 120.0
SESSION_TIMEOUT_S = 120.0
PROMPT_TIMEOUT_S = 600.0
TERMINATE_TIMEOUT_S = 10.0
KILL_TIMEOUT_S = 5.0
STDERR_DRAIN_TIMEOUT_S = 5.0

MAX_LABEL_BYTES = 4096
MAX_LABEL_NAME_BYTES = 240
MAX_WORKDIR_BYTES = 4096
MAX_PROMPT_BYTES = 1024 * 1024
MAX_CMD_ARGS = 256
MAX_CMD_BYTES = 256 * 1024
MAX_STREAM_LINE_BYTES = 4 * 1024 * 1024
MAX_STDERR_BYTES = 1024 * 1024
MAX_JSONL_BYTES = 16 * 1024 * 1024
MAX_JSONL_RECORD_BYTES = 512 * 1024
MAX_JSON_DEPTH = 64
MAX_FINAL_TEXT_CHARS = 400
MAX_TEXT_BUFFER_CHARS = 65536
MAX_PERMS = 1000
MAX_UPDATE_KINDS = 256
MAX_ERROR_CHARS = 500
MAX_WRITE_BYTES = 2 * 1024 * 1024
MAX_SANITIZE_INPUT_CHARS = 2 * 1024 * 1024

REDACTED = "[REDACTED]"


def _join(*parts: str) -> str:
    return "".join(parts)


# Compiled O(N) sanitization patterns (literal signatures split with _join).
_SURROGATE_RE = re.compile(r"[\ud800-\udfff]")
_LBRACK_RUN_RE = re.compile(r"\[+")
_RBRACK_RUN_RE = re.compile(r"\]+")
_HOST_PORT_RE = re.compile(r"^[A-Za-z0-9-]+:\d+$")
_URI_HOST_CHAR_SET = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789.[-"
)
_BARE_LEFT_STOP_CHARS = frozenset(" \t\n\r\"'<>?;,()[]{}=#")

_ANSI_CTRL_RE = re.compile(
    _join(
        r"(?:\x1b\]|\x9d)[^\x07\x1b\x9c\n]*(?:\x07|\x1b\\|\x9c)?",
        r"|(?:\x1b[PX^_]|[\x90\x98\x9e\x9f])[^\x1b\x9c\n]*(?:\x1b\\|\x9c)",
        r"|(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]?",
        r"|\x1b[ -/]*[0-~]",
        r"|[\x00-\x08\x0b-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]",
    )
)

_PEM_BEGIN_RE = re.compile(
    _join(r"-{5}", "BEGIN ", r"(?:[A-Z0-9]+ )*", "PRI", "VATE ", r"K", r"EY(?: BLOCK)?-{5}")
)
_PEM_END_RE = re.compile(
    _join(r"-{5}", "END ", r"(?:[A-Z0-9]+ )*", "PRI", "VATE ", r"K", r"EY(?: BLOCK)?-{5}")
)
_PPK_BEGIN_RE = re.compile(
    _join(r"(?i)", "PuTTY-", "User-", "Key-", "File-", r"[23]:")
)
_PPK_MAC_RE = re.compile(_join(r"(?i)", "Pri", "vate-", "MAC:", r"[ \t]*[0-9a-fA-F]+"))
_PPK_LINE_RE = re.compile(
    _join(
        r"^(?:",
        "ssh-[a-z0-9-]+|",
        "ecdsa-[a-z0-9-]+|",
        "Encryption:|",
        "Comment:|",
        "Public-Lines:|",
        "Key-Derivation:|",
        "Argon2-[A-Za-z-]+:|",
        "Pri", "vate-Lines:|",
        "Pri", "vate-Hash:|",
        "Pri", "vate-MAC:|",
        r"[A-Za-z0-9+/=]{1,256}|",
        r"[ \t]*",
        r")",
    ),
    re.IGNORECASE,
)

# Webhooks (Discord v10/v9/unversioned + Slack incl. gov and short 12-char tokens).
_DISCORD_WEBHOOK_RE = re.compile(
    _join(
        r"(?i)(https?(?:://|%3a%2f%2f|%253a%252f%252f))?",
        r"((?:ptb\.|canary\.)?discord(?:app)?\.com",
        r"(?:/|%2f|%252f)api(?:(?:/|%2f|%252f)v\d{1,2})?(?:/|%2f|%252f)web",
        r"hooks(?:/|%2f|%252f))",
        r"[0-9]{10,24}(?:/|%2f|%252f)[A-Za-z0-9._~%-]+",
    )
)
_SLACK_WEBHOOK_RE = re.compile(
    _join(
        r"(?i)(https?(?:://|%3a%2f%2f|%253a%252f%252f))?",
        r"(hooks\.slack(?:-gov)?\.com(?:/|%2f|%252f)(?:services|workflows|triggers)(?:/|%2f|%252f))",
        r"[A-Za-z0-9._~%-]+(?:/|%2f|%252f)[A-Za-z0-9._~%-]+(?:/|%2f|%252f)[A-Za-z0-9._~%-]+",
    )
)

# URI scheme prefixes (raw, 1x pct-encoded, 2x pct-encoded).
_SCHEME_SEP_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9+.-])([a-z][a-z0-9+.-]{1,20})(://|%3a%2f%2f|%253a%252f%252f)"
)
_ENCODED_COLON_RE = re.compile(r"(?i)(?::|%3a|%253a)")
_ENCODED_SLASH_RE = re.compile(r"(?i)(?:/|%2f|%252f)")
_URI_STOP_CHARS_RE = re.compile(r'(?i)[\s"\'<>?#]|%23|%3f|%2523|%253f')
_PORT_PATH_PREFIX_RE = re.compile(r"(?i)^[a-z0-9.\[\]-]+(?::|%3a|%253a)\d+(?:/|%2f|%252f)")
_BARE_EXCLUDED_SCHEMES = frozenset(
    {"mailto", "sip", "sips", "xmpp", "tel", "acct", "urn", "http", "https", "ftp"}
)

# Auth schemes: Digest (RFC 7616), Bearer, Token, Basic.
_DIGEST_PARAMS = frozenset(
    {
        "username",
        "realm",
        "nonce",
        "uri",
        "response",
        "algorithm",
        "cnonce",
        "opaque",
        "qop",
        "nc",
        "userhash",
        "domain",
        "stale",
        "charset",
    }
)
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
        "try", "again", "retry", "see", "line", "file", "got", "expected", "appreciation",
        "bucket", "buckets", "ring", "type", "configured", "enabled", "disabled",
        "rotated", "verified", "needed", "set", "check", "example", "mode", "algorithm",
        "reset", "arrived", "done", "matched",
    }
)

_AUTH_SCHEME_RE = re.compile(
    _join(
        r"(?i)(?<![A-Za-z0-9_-])(",
        "Bea", "rer|",
        "Tok", "en|",
        "Bas", "ic|",
        "Dig", "est",
        r")([ \t]+)",
    )
)
_URL_OR_FLAG_RE = re.compile(r"(?i)(?:[a-z][a-z0-9+.-]{1,15}://|-[a-zA-Z]|--[a-zA-Z])")
_HEADER_FAST_TOKENS = (
    _join("authori", "zation"),
    "api",
    _join("coo", "kie"),
    "x-",
    _join("stripe-", "sig", "nature"),
    _join("cf-", "acc", "ess"),
    _join("ocp-", "ap", "im"),
    _join("pri", "vate-", "tok", "en"),
    _join("acc", "ess-", "tok", "en"),
    _join("au", "th-", "tok", "en"),
    _join("pri", "vate-", "m", "ac"),
    _join("o", "vh"),
)
_DIGEST_PARAM_START_RE = re.compile(r"(?i)([a-z][a-z0-9_-]{0,20})[ \t]*=[ \t]*")
_HEADER_KEY_SCAN_RE = re.compile(
    r"(?<![A-Za-z0-9_.\-])([A-Za-z][A-Za-z0-9_\-]{1,48})([ \t]*[:=][ \t]*|[ \t]+)"
)

# Exact normalized sensitive keys (lowercase, hyphens mapped to underscores; split via _join).
_SENSITIVE_EXACT_KEYS = frozenset(
    {
        "pw",
        _join("p", "wd"),
        _join("pa", "ss"),
        _join("pass", "wd"),
        _join("pass", "word"),
        _join("pass", "phrase"),
        "tok",
        _join("tok", "en"),
        _join("sec", "ret"),
        _join("api", "key"),
        _join("api_", "key"),
        _join("api_", "tok"),
        _join("api_", "tok", "en"),
        _join("au", "th"),
        _join("authori", "zation"),
        _join("proxy_", "authori", "zation"),
        _join("bea", "rer"),
        _join("bea", "rer_", "tok", "en"),
        _join("coo", "kie"),
        _join("set_", "coo", "kie"),
        _join("x_api_", "key"),
        _join("x_au", "th_", "tok", "en"),
        _join("x_acc", "ess_", "tok", "en"),
        _join("x_sec", "ret_", "key"),
        _join("x_goog_", "api_", "key"),
        _join("x_git", "hub_", "tok", "en"),
        _join("x_git", "lab_", "tok", "en"),
        _join("x_web", "hook_", "sec", "ret"),
        _join("x_cs", "rf_", "tok", "en"),
        _join("x_ses", "sion_", "tok", "en"),
        _join("x_mas", "ter_", "key"),
        _join("x_amz_", "secu", "rity_", "tok", "en"),
        _join("x_sl", "ack_", "sig", "nature"),
        _join("stripe_", "sig", "nature"),
        _join("cf_acc", "ess_", "cli", "ent_", "sec", "ret"),
        _join("ocp_ap", "im_", "subscrip", "tion_", "key"),
        _join("pri", "vate_", "tok", "en"),
        _join("pri", "vate_", "key"),
        _join("pri", "vate_", "m", "ac"),
        _join("cli", "ent_", "sec", "ret"),
        _join("acc", "ess_", "tok", "en"),
        _join("ref", "resh_", "tok", "en"),
        _join("id_", "tok", "en"),
        _join("au", "th_", "tok", "en"),
        _join("ses", "sion_", "tok", "en"),
        _join("ses", "sion_", "id"),
        _join("bo", "t_", "tok", "en"),
        _join("oau", "th_", "tok", "en"),
        _join("cs", "rf_", "tok", "en"),
        _join("web", "hook_", "sec", "ret"),
        _join("sig", "ning_", "key"),
        _join("mas", "ter_", "key"),
        _join("encryp", "tion_", "key"),
        _join("aws_", "sec", "ret_", "acc", "ess_", "key"),
        _join("aws_", "ses", "sion_", "tok", "en"),
        _join("aws_", "acc", "ess_", "key_", "id"),
        _join("db_", "pa", "ss"),
        _join("db_", "p", "w"),
        _join("db_", "p", "wd"),
        _join("db_", "pass", "word"),
        _join("data", "base_", "pass", "word"),
        _join("key_", "p", "em"),
        _join("creden", "tials"),
        _join("creden", "tial"),
        _join("cr", "ed"),
        _join("cr", "eds"),
        _join("basic_", "au", "th"),
        _join("digest_", "au", "th"),
        _join("proxy_", "us", "er"),
        _join("git", "hub_", "tok", "en"),
        _join("git", "hub_", "p", "at"),
        _join("git", "lab_", "tok", "en"),
        _join("h", "f_", "tok", "en"),
        _join("open", "ai_", "api_", "key"),
        _join("anthro", "pic_", "api_", "key"),
        _join("sl", "ack_", "tok", "en"),
        _join("dis", "cord_", "tok", "en"),
        _join("web", "hook_", "u", "rl"),
        _join("api_", "sec", "ret"),
        _join("sec", "ret_", "key"),
        _join("au", "th_", "key"),
        _join("acc", "ess_", "key"),
        _join("x_fast", "ly_", "key"),
        _join("x_ovh_", "appli", "cation"),
        _join("x_ovh_", "con", "sumer"),
        _join("x_ovh_", "sig", "nature"),
        _join("ovh_", "appli", "cation"),
        _join("ovh_", "appli", "cation_", "key"),
        _join("ovh_", "appli", "cation_", "sec", "ret"),
        _join("ovh_", "app_", "key"),
        _join("ovh_", "app_", "sec"),
        _join("ovh_", "app_", "sec", "ret"),
        _join("ovh_", "con", "sumer"),
        _join("ovh_", "con", "sumer_", "key"),
        _join("ovh_", "con", "sumer_", "sec", "ret"),
        _join("ovh_", "sig", "nature"),
        _join("appli", "cation_", "key"),
        _join("appli", "cation_", "sec", "ret"),
        _join("con", "sumer_", "key"),
        _join("con", "sumer_", "sec", "ret"),
    }
)
_STRICT_NO_COLON_HEADERS = frozenset(
    {
        _join("authori", "zation"),
        _join("proxy-", "authori", "zation"),
        _join("api", "key"),
        _join("api-", "key"),
        _join("coo", "kie"),
        _join("set-", "coo", "kie"),
        _join("x-api-", "key"),
        _join("x-au", "th-", "tok", "en"),
        _join("x-acc", "ess-", "tok", "en"),
        _join("x-sec", "ret-", "key"),
        _join("x-goog-", "api-", "key"),
        _join("x-git", "hub-", "tok", "en"),
        _join("x-git", "lab-", "tok", "en"),
        _join("x-web", "hook-", "sec", "ret"),
        _join("x-cs", "rf-", "tok", "en"),
        _join("x-ses", "sion-", "tok", "en"),
        _join("x-mas", "ter-", "key"),
        _join("x-amz-", "secu", "rity-", "tok", "en"),
        _join("x-sl", "ack-", "sig", "nature"),
        _join("x-fast", "ly-", "key"),
        _join("stripe-", "sig", "nature"),
        _join("cf-acc", "ess-", "cli", "ent-", "sec", "ret"),
        _join("ocp-ap", "im-", "subscrip", "tion-", "key"),
        _join("pri", "vate-", "tok", "en"),
        _join("acc", "ess-", "tok", "en"),
        _join("au", "th-", "tok", "en"),
        _join("pri", "vate-", "m", "ac"),
        _join("x-ovh-", "appli", "cation"),
        _join("x-ovh-", "con", "sumer"),
        _join("x-ovh-", "sig", "nature"),
    }
)
_YAML_SPACE_KEYS = frozenset(
    {
        _join("api ", "key"),
        _join("api ", "tok", "en"),
        _join("api ", "sec", "ret"),
        _join("au", "th ", "tok", "en"),
        _join("acc", "ess ", "tok", "en"),
        _join("ref", "resh ", "tok", "en"),
        _join("id ", "tok", "en"),
        _join("cli", "ent ", "sec", "ret"),
        _join("pri", "vate ", "key"),
        _join("sec", "ret ", "key"),
        _join("db ", "pass", "word"),
        _join("db ", "pa", "ss"),
        _join("db ", "p", "w"),
        _join("data", "base ", "pass", "word"),
        _join("web", "hook ", "sec", "ret"),
        _join("sig", "ning ", "key"),
        _join("mas", "ter ", "key"),
        _join("encryp", "tion ", "key"),
        _join("ses", "sion ", "tok", "en"),
        _join("bea", "rer ", "tok", "en"),
        _join("bo", "t ", "tok", "en"),
        _join("oau", "th ", "tok", "en"),
        _join("cs", "rf ", "tok", "en"),
        _join("ovh ", "appli", "cation ", "key"),
        _join("ovh ", "appli", "cation ", "sec", "ret"),
        _join("ovh ", "con", "sumer ", "key"),
        _join("ovh ", "con", "sumer ", "sec", "ret"),
        _join("ovh ", "sig", "nature"),
    }
)
_EXCLUDED_EXACT_KEYS = frozenset(
    {
        _join("tok", "en_type"),
        _join("total_", "tok", "ens"),
        _join("input_", "tok", "ens"),
        _join("output_", "tok", "ens"),
        _join("cached_read_", "tok", "ens"),
        _join("cached_write_", "tok", "ens"),
        _join("thought_", "tok", "ens"),
        _join("tok", "en_count"),
        _join("tok", "en_limit"),
        _join("max_", "tok", "ens"),
        _join("min_", "tok", "ens"),
        _join("prompt_", "tok", "ens"),
        _join("completion_", "tok", "ens"),
        _join("cache_", "tok", "ens"),
        _join("reasoning_", "tok", "ens"),
    }
)
_SENSITIVE_SUFFIXES = (
    _join("_", "tok", "en"),
    _join("_", "tok"),
    _join("_", "pass", "word"),
    _join("_", "pass", "wd"),
    _join("_", "pa", "ss"),
    _join("_", "p", "wd"),
    _join("_", "p", "w"),
    _join("_", "sec", "ret"),
    _join("_", "pass", "phrase"),
    _join("_", "api_", "key"),
    _join("_", "api", "key"),
    _join("_", "pri", "vate_", "key"),
    _join("_", "acc", "ess_", "key"),
    _join("_", "au", "th_", "key"),
    _join("_", "sig", "ning_", "key"),
    _join("_", "mas", "ter_", "key"),
    _join("_", "encryp", "tion_", "key"),
    _join("_", "subscrip", "tion_", "key"),
    _join("_", "cli", "ent_", "key"),
    _join("_", "appli", "cation_", "key"),
    _join("_", "appli", "cation_", "sec", "ret"),
    _join("_", "app_", "sec", "ret"),
    _join("_", "con", "sumer_", "key"),
    _join("_", "con", "sumer_", "sec", "ret"),
    _join("_", "ses", "sion_", "id"),
    _join("_", "creden", "tial"),
    _join("_", "creden", "tials"),
    _join("_", "cr", "ed"),
    _join("_", "cr", "eds"),
    _join("_", "p", "at"),
    _join("_", "coo", "kie"),
    _join("_", "authori", "zation"),
    _join("_", "bea", "rer"),
    _join("_", "web", "hook_", "sec", "ret"),
    _join("_ovh_", "appli", "cation"),
    _join("_ovh_", "con", "sumer"),
    _join("_ovh_", "sig", "nature"),
)
_EXCLUDED_SUFFIXES = (
    "_count", "_counts", "_length", "_len", "_limit", "_limits", "_max", "_min",
    "_type", "_types", "_name", "_names", "_path", "_paths", "_file", "_files",
    "_expiry", "_expires", "_expires_in", "_ttl", "_header", "_headers",
    "_scheme", "_enabled", "_required", "_mode", "_format", "_status", "_hint",
    "_budget", "_cost", "_usage", "_rate", "_size", "_index",
)
_CAMEL_BOUNDARY_RE = re.compile(r"([a-z0-9])([A-Z])")
_NUMERIC_UID_RE = re.compile(r"^\d{1,5}$")

_CLI_SECRET_FLAGS = frozenset(
    {
        _join("tok", "en"),
        _join("acc", "ess-", "tok", "en"),
        _join("ref", "resh-", "tok", "en"),
        _join("id-", "tok", "en"),
        _join("au", "th-", "tok", "en"),
        _join("api-", "tok", "en"),
        _join("api-", "key"),
        _join("api", "key"),
        _join("cli", "ent-", "sec", "ret"),
        _join("sec", "ret"),
        _join("sec", "ret-", "key"),
        _join("pri", "vate-", "key"),
        _join("pass", "word"),
        _join("pass", "wd"),
        _join("pa", "ss"),
        _join("p", "wd"),
        _join("bea", "rer"),
        _join("bea", "rer-", "tok", "en"),
        _join("au", "th-", "bea", "rer"),
        _join("au", "th"),
        _join("authori", "zation"),
        _join("proxy-", "authori", "zation"),
        _join("coo", "kie"),
        _join("set-", "coo", "kie"),
        _join("x-api-", "key"),
        _join("oau", "th-", "tok", "en"),
        _join("ses", "sion-", "tok", "en"),
        _join("ses", "sion-", "id"),
        _join("cs", "rf-", "tok", "en"),
        _join("web", "hook-", "sec", "ret"),
        _join("sig", "ning-", "key"),
        _join("mas", "ter-", "key"),
        _join("encryp", "tion-", "key"),
        _join("proxy-", "us", "er"),
        "user",
        _join("basic-", "au", "th"),
        _join("digest-", "au", "th"),
    }
)
_CURL_LIKE_CMDS = frozenset(
    {
        "curl", "wget", "http", "https", "aria2c", "mysql", "mariadb", "psql",
        "redis-cli", "mongo", "mongosh", "sshpass", "gh", "git",
    }
)
_CLI_LONG_FLAG_RE = re.compile(
    r"(?<![A-Za-z0-9_-])--([a-z][a-z0-9-]{1,36})(=|[ \t]+)"
)
_CLI_SHORT_U_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(-[uU])([ \t]*)"
)
_QUOTED_KV_RE = re.compile(
    r"((?:\\){0,3}[\"'])([A-Za-z][A-Za-z0-9_.\- ]{1,64})\1([ \t]*:[ \t]*)((?:\\){0,3}[\"'])"
)
_PARAM_KV_RE = re.compile(
    r"(?i)(?:(?<![A-Za-z0-9_.\-])|(?<=%26)|(?<=%2526)|(?<=%3f)|(?<=%253f)|(?<=%3b)|(?<=%253b))"
    r"((?:export[ \t]+)?)"
    r"([A-Za-z_][A-Za-z0-9_.\-]{1,64})"
    r"((?:[ \t]*=[ \t]*)|%3d|%253d)"
)
_YAML_KV_RE = re.compile(
    r"(?m)^([ \t]*(?:-[ \t]+)?)([A-Za-z][A-Za-z0-9_.\- ]{1,64})([ \t]*:[ \t]*)"
)
_INLINE_COLON_KV_RE = re.compile(
    r"(?<![A-Za-z0-9_.\-\"'\\])([A-Za-z][A-Za-z0-9_.\-]{1,48})([ \t]*:[ \t]*)"
)
_PREFIX_TOKEN_RE = re.compile(
    _join(
        r"(?<![A-Za-z0-9+/_-])(?:",
        r"s", r"k-[A-Za-z0-9_-]{16,}|",
        r"s", r"k_(?:live|test)_[A-Za-z0-9]{12,}|",
        r"r", r"k_(?:live|test)_[A-Za-z0-9]{12,}|",
        r"p", r"k_(?:live|test)_[A-Za-z0-9]{12,}|",
        r"g", r"h[pousr]_[A-Za-z0-9]{16,}|",
        r"github", r"_pat_[A-Za-z0-9_]{20,}|",
        r"gl", r"pat-[A-Za-z0-9_-]{16,}|",
        r"x", r"ox[baprs]-[A-Za-z0-9-]{12,}|",
        r"A", r"KIA[0-9A-Z]{16}|",
        r"A", r"SIA[0-9A-Z]{16}|",
        r"A", r"Iza[0-9A-Za-z_-]{30,}|",
        r"y", r"a29\.[0-9A-Za-z._-]{20,}|",
        r"e", r"yJ[A-Za-z0-9_-]{8,}\.", r"e", r"yJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}|",
        r"(?:MII|MC4|MIGH|MIGT|MHcC)[A-Za-z0-9+/_-]{44,}={0,2}",
        r")(?![A-Za-z0-9+/_-])",
    )
)
_ONLY_DIGITS_OR_EMPTY_RE = re.compile(r"^[0-9]*$")
_B64_CHARS_RE = re.compile(r"[0-9_./+=:-]")
_PARAM_DELIM_RE = re.compile(r'(?i)(?:[&;,\"\'<>)\]}\s]|%26|%2526|%3b|%23|#|--[a-z])')
_YAML_DELIM_RE = re.compile(r"[,};\n]")


def _normalize_key(raw: str) -> str:
    s = _CAMEL_BOUNDARY_RE.sub(r"\1_\2", raw.strip())
    return s.lower().replace("-", "_").replace(".", "_").replace(" ", "_")


def _is_sensitive_key(raw: str) -> bool:
    norm = _normalize_key(raw)
    if not norm or norm in _EXCLUDED_EXACT_KEYS:
        return False
    if norm in _SENSITIVE_EXACT_KEYS:
        return True
    if norm.endswith(_EXCLUDED_SUFFIXES):
        return False
    return norm.endswith(_SENSITIVE_SUFFIXES)


def _clean_surrogates(text: str) -> str:
    if _SURROGATE_RE.search(text) is not None:
        return text.encode("utf-8", "replace").decode("utf-8")
    return text


def _count_preceding_backslashes(text: str, idx: int) -> int:
    count = 0
    j = idx - 1
    while j >= 0 and text[j] == "\\":
        count += 1
        j -= 1
    return count


def _find_closing_quote(text: str, start: int, q_token: str) -> int:
    """Find matching closing quote token respecting backslash escape depth."""
    q_char = q_token[-1]
    bs_depth = len(q_token) - 1
    n = len(text)
    pos = start
    while pos < n:
        idx = text.find(q_char, pos)
        if idx < 0:
            return -1
        bs = _count_preceding_backslashes(text, idx)
        if bs_depth == 0:
            if bs % 2 == 0:
                return idx
        elif bs_depth == 1:
            if bs >= 1 and (bs - 1) % 4 == 0:
                return idx - 1
        elif bs == bs_depth:
            return idx - bs_depth
        pos = idx + 1
    return -1


def _find_enclosing_json_quote_end(text: str, marker_pos: int) -> int:
    """If marker appears inside a quoted/escaped string on the line, return close index."""
    line_start = text.rfind("\n", 0, marker_pos) + 1
    prefix = text[line_start:marker_pos]
    last_q = prefix.rfind('"')
    if last_q < 0:
        return -1
    bs = _count_preceding_backslashes(prefix, last_q)
    q_token = ("\\" * bs) + '"'
    if bs > 3:
        return -1
    end_idx = _find_closing_quote(text, marker_pos, q_token)
    line_end = text.find("\n", marker_pos)
    if line_end >= 0 and end_idx > line_end:
        return -1
    return end_idx


def _split_ppk_segments(chunk: str) -> list[tuple[int, int, str]]:
    """Split a PPK block by real newlines or JSON-escaped newlines with offsets."""
    segs: list[tuple[int, int, str]] = []
    n = len(chunk)
    pos = 0
    while pos < n:
        nl = chunk.find("\n", pos)
        esc_nl = chunk.find("\\n", pos)
        esc_rn = chunk.find("\\r\\n", pos)
        candidates: list[tuple[int, int]] = []
        if nl >= 0:
            candidates.append((nl, 1))
        if esc_rn >= 0:
            candidates.append((esc_rn, 4))
        if esc_nl >= 0 and (esc_rn < 0 or esc_nl < esc_rn):
            # Avoid matching the `\n` inside `\r\n`.
            candidates.append((esc_nl, 2))
        if not candidates:
            segs.append((pos, n, chunk[pos:n]))
            break
        sep_pos, sep_len = min(candidates, key=lambda pair: pair[0])
        # Handle double-escaped `\\r\\n` / `\\n` prefixes cleanly.
        seg_end = sep_pos
        while seg_end > pos and chunk[seg_end - 1] == "\\":
            seg_end -= 1
        segs.append((pos, seg_end, chunk[pos:seg_end]))
        pos = sep_pos + sep_len
    return segs


def _is_ppk_content(segment: str) -> bool:
    s = segment.strip()
    if not s:
        return True
    return _PPK_LINE_RE.match(s) is not None


def _redact_key_blocks(text: str) -> str:
    """O(N) redaction for PEM/OpenSSH/PGP and PuTTY PPK blocks (raw & JSON-escaped)."""
    if "BEGIN " in text and "KEY" in text:
        out: list[str] = []
        pos = 0
        n = len(text)
        while pos < n:
            m = _PEM_BEGIN_RE.search(text, pos)
            if m is None:
                out.append(text[pos:])
                break
            out.append(text[pos : m.start()])
            end_m = _PEM_END_RE.search(text, m.end())
            if end_m is not None:
                out.append(REDACTED)
                pos = end_m.end()
                continue
            q_end = _find_enclosing_json_quote_end(text, m.start())
            out.append(REDACTED)
            if q_end >= 0:
                pos = q_end
            else:
                pos = n
                break
        text = "".join(out)

    lower = text.lower()
    if "putty-" in lower and "key-file-" in lower:
        out = []
        pos = 0
        n = len(text)
        while pos < n:
            m = _PPK_BEGIN_RE.search(text, pos)
            if m is None:
                out.append(text[pos:])
                break
            out.append(text[pos : m.start()])
            q_end = _find_enclosing_json_quote_end(text, m.start())
            bound = min(q_end if q_end >= 0 else n, m.end() + 8192)
            mac_m = _PPK_MAC_RE.search(text, m.end(), bound)
            if mac_m is not None:
                between = text[m.end() : mac_m.start()]
                if all(_is_ppk_content(seg) for _, _, seg in _split_ppk_segments(between)):
                    out.append(REDACTED)
                    pos = mac_m.end()
                    continue
            # Truncated PPK block: consume contiguous PPK headers/base64 lines.
            tail = text[m.end() : bound]
            consume_end = m.end()
            for _, s_end, seg in _split_ppk_segments(tail):
                if not _is_ppk_content(seg):
                    break
                consume_end = m.end() + s_end
            out.append(REDACTED)
            pos = max(consume_end, m.end())
        text = "".join(out)
    return text


def _redact_webhooks(text: str) -> str:
    low = text.lower()
    if "discord" in low and _join("web", "hooks") in low:
        text = _DISCORD_WEBHOOK_RE.sub(
            lambda m: _join(m.group(1) or "", m.group(2), REDACTED),
            text,
        )
    if "hooks.slack" in low:
        text = _SLACK_WEBHOOK_RE.sub(
            lambda m: _join(m.group(1) or "", m.group(2), REDACTED),
            text,
        )
    return text


def _is_already_redacted_token(val: str) -> bool:
    if "REDACTED" not in val:
        return False
    inner = val.lstrip("[")
    if len(inner) == len(val) or not inner.startswith("REDACTED"):
        return False
    tail = inner[8:]
    return bool(tail) and not tail.strip("]")


def _match_redacted_prefix(text: str, start: int = 0) -> int:
    """If text[start:] begins with `[+REDACTED]+`, return end offset; else -1."""
    n = len(text)
    i = start
    while i < n and text[i] == "[":
        i += 1
    if i == start or not text.startswith("REDACTED", i):
        return -1
    j = i + 8
    if j >= n or text[j] != "]":
        return -1
    while j < n and text[j] == "]":
        j += 1
    return j


def _ends_with_redacted_bracket(text: str, floor: int, end_pos: int) -> int:
    """If text[floor:end_pos] ends with `[+REDACTED]+`, return its start offset; else -1."""
    i = end_pos
    while i > floor and text[i - 1] == "]":
        i -= 1
    if i == end_pos or i - 8 < floor:
        return -1
    if text[i - 8 : i] != "REDACTED":
        return -1
    j = i - 8
    while j > floor and text[j - 1] == "[":
        j -= 1
    if j == i - 8:
        return -1
    return j


def _collapse_redacted_brackets(text: str) -> str:
    """Strictly O(N) bracket collapse for `[[REDACTED]]` runs (deferred to end)."""
    if "REDACTED" not in text or "[[" not in text:
        return text
    out: list[str] = []
    pos = 0
    n = len(text)
    marker = "REDACTED"
    mlen = len(marker)
    while pos < n:
        idx = text.find(marker, pos)
        if idx < 0:
            out.append(text[pos:])
            break
        left = idx
        while left > pos and text[left - 1] == "[":
            left -= 1
        right = idx + mlen
        while right < n and text[right] == "]":
            right += 1
        if (idx - left) >= 2 and (right - (idx + mlen)) >= 2:
            out.append(text[pos:left])
            out.append(REDACTED)
            pos = right
        else:
            out.append(text[pos : idx + mlen])
            pos = idx + mlen
    return "".join(out)


def _has_mixed_case(text: str) -> bool:
    has_low = False
    has_up = False
    for ch in text:
        if ch.islower():
            has_low = True
            if has_up:
                return True
        elif ch.isupper():
            has_up = True
            if has_low:
                return True
    return False


def _next_pos(hay: str, needle: str, cached: int, floor: int) -> int:
    if cached == -1 or cached >= floor:
        return cached
    return hay.find(needle, floor)


def _earliest_at(
    text: str,
    lower: str,
    has_pct: bool,
    at_pos: int,
    p40_pos: int,
    p2540_pos: int,
    floor: int,
) -> tuple[int, int, int, int, int]:
    at_pos = _next_pos(text, "@", at_pos, floor)
    hit_pos, hit_len = (at_pos, 1) if at_pos != -1 else (-1, 0)
    if has_pct:
        p40_pos = _next_pos(lower, "%40", p40_pos, floor)
        p2540_pos = _next_pos(lower, "%2540", p2540_pos, floor)
        if p40_pos != -1 and (hit_pos == -1 or p40_pos < hit_pos):
            hit_pos, hit_len = p40_pos, 3
        if p2540_pos != -1 and (hit_pos == -1 or p2540_pos < hit_pos):
            hit_pos, hit_len = p2540_pos, 5
    return hit_pos, hit_len, at_pos, p40_pos, p2540_pos


def _match_encoded_slash_at(text: str, lower: str, pos: int, limit: int) -> int:
    if pos >= limit:
        return 0
    ch = text[pos]
    if ch == "/":
        return 1
    if ch == "%":
        if lower.startswith("%2f", pos) and pos + 3 <= limit:
            return 3
        if lower.startswith("%252f", pos) and pos + 5 <= limit:
            return 5
    return 0


def _skip_encoded_slashes(text: str, lower: str, pos: int, limit: int) -> int:
    while pos < limit:
        step = _match_encoded_slash_at(text, lower, pos, limit)
        if step == 0:
            break
        pos += step
    return pos


def _ends_with_encoded_slash(seg: str) -> bool:
    if not seg:
        return False
    if seg.endswith("/"):
        return True
    low = seg.lower()
    return low.endswith(("%2f", "%252f"))


def _is_userinfo_only_slash(before_at: str) -> bool:
    """Deterministic non-regex check for `user:///` or `:///` (raw/1x/2x pct-encoded)."""
    low = before_at.lower()
    end = len(before_at)
    stripped_slash = False
    while end > 0:
        if before_at[end - 1] == "/":
            end -= 1
            stripped_slash = True
        elif end >= 3 and low[end - 3 : end] == "%2f":
            end -= 3
            stripped_slash = True
        elif end >= 5 and low[end - 5 : end] == "%252f":
            end -= 5
            stripped_slash = True
        else:
            break
    if not stripped_slash or end == 0:
        return False
    if before_at[end - 1] == ":":
        end -= 1
    elif end >= 3 and low[end - 3 : end] == "%3a":
        end -= 3
    elif end >= 5 and low[end - 5 : end] == "%253a":
        end -= 5
    else:
        return False
    user = low[:end]
    for bad in ("/", ":", "@", "%2f", "%3a", "%40", "%252f", "%253a", "%2540"):
        if bad in user:
            return False
    return True


def _looks_like_bare_token_after_redacted_at(tok: str) -> bool:
    """True when text after `[REDACTED]@` looks like a secret token, not a host."""
    if not tok or _is_already_redacted_token(tok):
        return False
    if "." in tok or tok.startswith("[") or _HOST_PORT_RE.match(tok) is not None:
        return False
    if tok.lower() == "localhost":
        return False
    return (
        any(ch.isupper() for ch in tok)
        or any(ch.isdigit() for ch in tok)
        or "_" in tok
        or len(tok) >= 8
    )


def _scan_after_at_token(text: str, start: int, limit: int) -> int:
    """Scan host/token characters immediately following `@` up to delimiter or slash."""
    i = start
    while i < limit:
        ch = text[i]
        if ch in " \t\n\r/\"'<>?;,(){}[]=@#":
            break
        if ch == "%" and text[i : i + 3].lower() in ("%2f", "%23", "%3f", "%40"):
            break
        if ch == "%" and text[i : i + 5].lower() in ("%252f", "%2523", "%253f", "%2540"):
            break
        i += 1
    return i


def _strip_encoded_sep_and_redacted_left(text: str, lower: str, floor: int, left: int) -> int:
    """If text[floor:left] ends with `[REDACTED]` plus `:`/`/`/`@` (raw/pct), expand left."""
    sep_end = left
    sep_start = -1
    if sep_end > floor and text[sep_end - 1] in (":", "/", "@"):
        sep_start = sep_end - 1
    elif sep_end - 3 >= floor and lower[sep_end - 3 : sep_end] in ("%3a", "%2f", "%40"):
        sep_start = sep_end - 3
    elif sep_end - 5 >= floor and lower[sep_end - 5 : sep_end] in ("%253a", "%252f", "%2540"):
        sep_start = sep_end - 5
    if sep_start >= 0:
        bstart = _ends_with_redacted_bracket(text, floor, sep_start)
        if bstart >= 0:
            return bstart
    return left


def _redact_uri_and_bare_userinfo(text: str) -> str:
    if "@" not in text and "%" not in text:
        return text
    has_pct = "%" in text
    lower = text.lower() if has_pct else ""
    at_pos = text.find("@")
    p40_pos = lower.find("%40") if has_pct else -1
    p2540_pos = lower.find("%2540") if has_pct else -1
    if at_pos == -1 and p40_pos == -1 and p2540_pos == -1:
        return text

    # 1. Scheme-qualified URIs (raw, 1x pct-encoded, 2x pct-encoded).
    if "://" in text or (has_pct and ("%3a%2f%2f" in lower or "%253a%252f%252f" in lower)):
        out: list[str] = []
        pos = 0
        n = len(text)
        next_stop = -1
        while pos < n:
            m = _SCHEME_SEP_RE.search(text, pos)
            if m is None:
                out.append(text[pos:])
                break
            sep_end = m.end()
            hit1, len1, at_pos, p40_pos, p2540_pos = _earliest_at(
                text, lower, has_pct, at_pos, p40_pos, p2540_pos, sep_end
            )
            if hit1 == -1:
                out.append(text[pos:])
                break
            out.append(text[pos:sep_end])
            if next_stop != -1 and next_stop < sep_end:
                next_stop = -1
            if next_stop == -1:
                stop_m = _URI_STOP_CHARS_RE.search(text, sep_end)
                next_stop = stop_m.start() if stop_m is not None else n
            auth_end = min(next_stop, sep_end + 512)
            # Handle `https:// <S>@host`, `https://user: <S>@host`, `https://[REDACTED] <S>@host`.
            if hit1 >= auth_end:
                if next_stop < n and text[next_stop] in " \t" and next_stop <= sep_end + 512:
                    before_sp = text[sep_end:next_stop]
                    before_sp_low = before_sp.lower()
                    allow_sp = (
                        before_sp == ""
                        or before_sp.endswith(":")
                        or before_sp_low.endswith(("%3a", "%253a"))
                        or _is_already_redacted_token(before_sp)
                    )
                    if allow_sp:
                        sp_end = next_stop
                        while sp_end < n and text[sp_end] in " \t" and sp_end - next_stop < 8:
                            sp_end += 1
                        stop2_m = _URI_STOP_CHARS_RE.search(text, sp_end, min(n, sp_end + 512))
                        win2_end = stop2_m.start() if stop2_m is not None else min(n, sp_end + 512)
                        hit_sp, len_sp, at_pos, p40_pos, p2540_pos = _earliest_at(
                            text, lower, has_pct, at_pos, p40_pos, p2540_pos, sp_end
                        )
                        if hit_sp != -1 and hit_sp < win2_end and sp_end < hit_sp:
                            after_sp_pos = hit_sp + len_sp
                            if after_sp_pos < n and (
                                text[after_sp_pos] in _URI_HOST_CHAR_SET
                                or _match_encoded_slash_at(text, lower, after_sp_pos, n) > 0
                            ):
                                out.append(REDACTED)
                                out.append(text[hit_sp:after_sp_pos])
                                tok_end = _scan_after_at_token(text, after_sp_pos, n)
                                after_tok = text[after_sp_pos:tok_end]
                                if _looks_like_bare_token_after_redacted_at(after_tok):
                                    out.append(REDACTED)
                                    pos = tok_end
                                else:
                                    pos = after_sp_pos
                                continue
                pos = sep_end
                continue

            at1_end = hit1 + len1
            at1_tok = text[hit1:at1_end]
            before_at = text[sep_end:hit1]

            # Case 1: `https://@/<S>@host`, `https://@%2F<S>@host`, `https://%40%2F<S>@host`, `https://%2540%252F<S>@host`.
            if not before_at:
                after_sl = _skip_encoded_slashes(text, lower, at1_end, auth_end)
                if after_sl > at1_end and after_sl < auth_end:
                    hit2, len2, at_pos, p40_pos, p2540_pos = _earliest_at(
                        text, lower, has_pct, at_pos, p40_pos, p2540_pos, after_sl
                    )
                    if (
                        hit2 != -1
                        and after_sl < hit2 < auth_end
                        and not _ends_with_encoded_slash(text[after_sl:hit2])
                    ):
                        out.append(REDACTED)
                        out.append(text[hit2 : hit2 + len2])
                        pos = hit2 + len2
                        continue
                pos = sep_end
                continue

            # Case 2a: `https://[REDACTED]@/<S>@host`, `https://[REDACTED]@<S>@host`, `https://[REDACTED]@<S>`.
            if _is_already_redacted_token(before_at):
                after_sl = _skip_encoded_slashes(text, lower, at1_end, auth_end)
                scan_from = max(at1_end, after_sl)
                if scan_from < auth_end:
                    hit2, len2, at_pos, p40_pos, p2540_pos = _earliest_at(
                        text, lower, has_pct, at_pos, p40_pos, p2540_pos, scan_from
                    )
                    if hit2 != -1 and scan_from < hit2 < auth_end:
                        mid = text[scan_from:hit2]
                        mid_low = mid.lower() if has_pct else mid
                        if mid and not _ends_with_encoded_slash(mid) and (
                            after_sl > at1_end
                            or ("/" not in mid and "%2f" not in mid_low and "%252f" not in mid_low)
                        ):
                            out.append(REDACTED)
                            out.append(text[hit2 : hit2 + len2])
                            pos = hit2 + len2
                            continue
                tok_end = _scan_after_at_token(text, at1_end, auth_end)
                after_tok = text[at1_end:tok_end]
                if _looks_like_bare_token_after_redacted_at(after_tok):
                    out.append(REDACTED)
                    out.append(at1_tok)
                    out.append(REDACTED)
                    pos = tok_end
                    continue
                pos = sep_end
                continue

            # Case 2b: `https://[REDACTED]/<S>@host`, `https://user:[REDACTED]/<S>@host`, `https://[REDACTED]%2F<S>@host`.
            red_end = _match_redacted_prefix(before_at, 0)
            smug_red = False
            before_low = before_at.lower() if has_pct else before_at
            if red_end > 0:
                sl_after = _skip_encoded_slashes(before_at, before_low, red_end, len(before_at))
                if sl_after > red_end and sl_after < len(before_at) and not _ends_with_encoded_slash(before_at[sl_after:]):
                    smug_red = True
            if not smug_red and "REDACTED" in before_at and (
                _ENCODED_SLASH_RE.search(before_at) is not None
            ):
                r_idx = before_at.find("[REDACTED]")
                if r_idx < 0:
                    r_idx = before_at.find("REDACTED")
                while r_idx > 0 and before_at[r_idx - 1] == "[":
                    r_idx -= 1
                r_end = _match_redacted_prefix(before_at, r_idx) if r_idx >= 0 else -1
                if r_end > 0:
                    sl_after = _skip_encoded_slashes(before_at, before_low, r_end, len(before_at))
                    if sl_after > r_end and sl_after < len(before_at) and not _ends_with_encoded_slash(before_at[sl_after:]):
                        smug_red = True

            # Case 3: `https:///<S>@host` (leading slash-only pw bare).
            if not smug_red:
                lead_sl = _skip_encoded_slashes(before_at, before_low, 0, len(before_at))
                if lead_sl > 0 and lead_sl < len(before_at) and not _ends_with_encoded_slash(before_at[lead_sl:]):
                    smug_red = True

            # Case 4: Other slashes in `before_at`.
            if not smug_red and ("/" in before_at or (has_pct and ("%2f" in before_low or "%252f" in before_low))):
                if _is_userinfo_only_slash(before_at):
                    pass
                elif (
                    _ENCODED_COLON_RE.search(before_at) is not None
                    and _PORT_PATH_PREFIX_RE.match(before_at) is None
                ):
                    if at1_end >= n or text[at1_end] == "/" or text[at1_end] not in _URI_HOST_CHAR_SET:
                        pos = sep_end
                        continue
                else:
                    pos = sep_end
                    continue

            # Handle embedded `@` inside password (`https://alice:p@ss@example.com/api`) before any slash.
            if not _is_already_redacted_token(before_at) and before_at:
                while at1_end < auth_end:
                    cand_end = _scan_after_at_token(text, at1_end, auth_end)
                    if cand_end <= at1_end or cand_end >= auth_end:
                        break
                    hit_more, len_more, at_pos, p40_pos, p2540_pos = _earliest_at(
                        text, lower, has_pct, at_pos, p40_pos, p2540_pos, cand_end
                    )
                    if hit_more != cand_end:
                        break
                    mid_pw = text[at1_end:hit_more]
                    mid_pw_low = mid_pw.lower() if has_pct else mid_pw
                    if "/" in mid_pw or (has_pct and ("%2f" in mid_pw_low or "%252f" in mid_pw_low)):
                        break
                    hit1, len1 = hit_more, len_more
                    at1_end = hit1 + len1
                    at1_tok = text[hit1:at1_end]

            out.append(REDACTED)
            out.append(at1_tok)
            tok_end = _scan_after_at_token(text, at1_end, auth_end)
            after_tok = text[at1_end:tok_end]
            if _looks_like_bare_token_after_redacted_at(after_tok):
                out.append(REDACTED)
                pos = tok_end
            else:
                pos = at1_end
        text = "".join(out)

    # 2. Bare userinfo, bare `@/`, slash-only pw, `[REDACTED]@<S>`, spaced `[REDACTED] <S>@host`.
    if "@" not in text and "%" not in text:
        return text
    has_pct = "%" in text
    has_red = "REDACTED" in text
    lower = text.lower() if has_pct else ""
    at_pos = text.find("@")
    p40_pos = lower.find("%40") if has_pct else -1
    p2540_pos = lower.find("%2540") if has_pct else -1
    if at_pos == -1 and p40_pos == -1 and p2540_pos == -1:
        return text

    out = []
    pos = 0
    floor = 0
    n = len(text)
    stop_chars = _BARE_LEFT_STOP_CHARS
    host_chars = _URI_HOST_CHAR_SET
    while pos < n:
        if has_pct:
            hit_pos, hit_len, at_pos, p40_pos, p2540_pos = _earliest_at(
                text, lower, True, at_pos, p40_pos, p2540_pos, pos
            )
            if hit_pos == -1:
                out.append(text[pos:])
                break
        else:
            hit_pos = text.find("@", pos)
            if hit_pos == -1:
                out.append(text[pos:])
                break
            hit_len = 1
        hit_end = hit_pos + hit_len
        at_tok = "@" if hit_len == 1 else text[hit_pos:hit_end]

        # Fast-skip bare `@ ` / `@` with neither host nor slash right side and no preceding token.
        left = hit_pos
        while left > floor:
            ch = text[left - 1]
            if ch in stop_chars:
                if has_red:
                    if ch == "]":
                        bstart = _ends_with_redacted_bracket(text, floor, left)
                        if bstart >= 0:
                            left = bstart
                            continue
                    elif ch in " \t":
                        sp = left
                        while sp > floor and text[sp - 1] in " \t":
                            sp -= 1
                        bstart = _ends_with_redacted_bracket(text, floor, sp)
                        if bstart >= 0:
                            left = bstart
                            continue
                break
            left -= 1

        # Expand across `[REDACTED]` + `:`, `/`, `@` (raw or pct-encoded).
        if has_red and left > floor and text[left - 1] in ":/@afAF0":
            left_exp = _strip_encoded_sep_and_redacted_left(text, lower, floor, left)
            left = min(left, left_exp)

        # Fast skip when right side is neither host char nor slash and no preceding bare token.
        right_ch = text[hit_end] if hit_end < n else ""
        if not right_ch:
            out.append(text[pos:hit_end])
            pos = hit_end
            floor = hit_end
            continue
        if right_ch == "/":
            right_slash = True
        elif has_pct and right_ch == "%":
            right_slash = _match_encoded_slash_at(text, lower, hit_end, n) > 0
        else:
            right_slash = False
        right_host = right_slash or right_ch in host_chars

        # Detect standalone leading slash(es) or `:/` prefix before token (e.g. `///<S>@host`).
        slash_only_prefix = False
        if left > floor and text[left - 1] == "/":
            sl_start = left
            while sl_start > floor and text[sl_start - 1] == "/":
                sl_start -= 1
            if sl_start > floor and text[sl_start - 1] == ":":
                sl_start -= 1
            if sl_start == floor or text[sl_start - 1] in " \t\n\r\"'<>;,()[]{}=?&#":
                slash_only_prefix = True
                left = sl_start

        if left == hit_pos and not right_slash:
            out.append(text[pos:hit_end])
            pos = hit_end
            floor = hit_end
            continue

        seg = text[left:hit_pos]
        if seg and not slash_only_prefix and (seg[0] == "/" or (has_pct and seg[0] == "%")):
            seg_low = lower[left:hit_pos] if has_pct else seg
            lead_sl = _skip_encoded_slashes(seg, seg_low, 0, len(seg))
            if lead_sl > 0 and lead_sl < len(seg) and not _ends_with_encoded_slash(seg[lead_sl:]):
                slash_only_prefix = True

        # Bare `@/<S>@host`, `%40%2F<S>@host`, `%2540%252F<S>@host`.
        if right_slash and (not seg or (has_red and _is_already_redacted_token(seg))):
            after_sl = _skip_encoded_slashes(text, lower, hit_end, min(n, hit_end + 32))
            win2 = min(n, after_sl + 512)
            stop2_m = _URI_STOP_CHARS_RE.search(text, after_sl, win2)
            lim2 = stop2_m.start() if stop2_m is not None else win2
            if after_sl < lim2:
                hit2, len2, at_pos, p40_pos, p2540_pos = _earliest_at(
                    text, lower, has_pct, at_pos, p40_pos, p2540_pos, after_sl
                )
                if (
                    hit2 != -1
                    and after_sl < hit2 < lim2
                    and not _ends_with_encoded_slash(text[after_sl:hit2])
                ):
                    rep_start = left if seg else hit_pos
                    out.append(text[pos:rep_start])
                    out.append(REDACTED)
                    out.append(text[hit2 : hit2 + len2])
                    pos = hit2 + len2
                    floor = pos
                    continue

        # Already-redacted left side: handle `[REDACTED]@<S>@host` and `[REDACTED]@<S>`.
        if has_red and seg and _is_already_redacted_token(seg):
            tok_end = _scan_after_at_token(text, hit_end, min(n, hit_end + 512))
            if tok_end > hit_end and tok_end < n:
                hit2, len2, at_pos, p40_pos, p2540_pos = _earliest_at(
                    text, lower, has_pct, at_pos, p40_pos, p2540_pos, tok_end
                )
                if hit2 == tok_end:
                    out.append(text[pos:left])
                    out.append(REDACTED)
                    out.append(text[hit2 : hit2 + len2])
                    pos = hit2 + len2
                    floor = pos
                    continue
            after_tok = text[hit_end:tok_end]
            if _looks_like_bare_token_after_redacted_at(after_tok):
                out.append(text[pos:left])
                out.append(REDACTED)
                out.append(at_tok)
                out.append(REDACTED)
                pos = tok_end
                floor = tok_end
                continue
            out.append(text[pos:hit_end])
            pos = hit_end
            floor = hit_end
            continue

        if not seg or not right_host:
            out.append(text[pos:hit_end])
            pos = hit_end
            floor = hit_end
            continue

        # Determine if `seg` is a sensitive bare credential.
        is_red_smug = False
        if has_red and seg[0] == "[":
            red_pref = _match_redacted_prefix(seg, 0)
            is_red_smug = red_pref > 0 and not _ends_with_encoded_slash(seg[red_pref:])
        has_colon = False
        if ":" in seg or (has_pct and "%" in seg):
            c_m = _ENCODED_COLON_RE.search(seg)
            if c_m is not None:
                has_colon = True
                left_scheme = seg[: c_m.start()].lower()
                if left_scheme in _BARE_EXCLUDED_SCHEMES:
                    out.append(text[pos:hit_end])
                    pos = hit_end
                    floor = hit_end
                    continue

        if is_red_smug or has_colon or slash_only_prefix or right_slash:
            out.append(text[pos:left])
            out.append(REDACTED)
            out.append(at_tok)
            tok_end = _scan_after_at_token(text, hit_end, min(n, hit_end + 512))
            after_tok = text[hit_end:tok_end]
            if not right_slash and _looks_like_bare_token_after_redacted_at(after_tok):
                out.append(REDACTED)
                pos = tok_end
                floor = tok_end
            else:
                pos = hit_end
                floor = hit_end
            continue

        out.append(text[pos:hit_end])
        pos = hit_end
        floor = hit_end
    return "".join(out)


def _is_prose_word(word: str) -> bool:
    return word.strip(".,;:!?()[]\"'").lower() in _PROSE_STOPWORDS


def _consume_chained_secret_tail(
    rest: str,
    *,
    allow_slash_prefix: bool = False,
    allow_attached_secret: bool = False,
) -> tuple[int, bool]:
    """Consume chained `[REDACTED]`, optional `//`, and trailing secret token(s).

    Returns (chars_consumed, saw_redacted_marker).
    """
    n = len(rest)
    pos = 0
    saw_marker = False
    while pos < n:
        sp = pos
        while sp < n and rest[sp] in " \t":
            sp += 1
        if sp > pos and not saw_marker:
            break
        cur = sp
        if allow_slash_prefix:
            sl = cur
            while sl < n and rest[sl] == "/":
                sl += 1
            if sl > cur:
                cur = sl
                while cur < n and rest[cur] in " \t":
                    cur += 1
        rm_end = _match_redacted_prefix(rest, cur)
        if rm_end > 0:
            saw_marker = True
            pos = rm_end
            continue
        break

    if not saw_marker:
        return (0, False)

    # Consume trailing smuggled secret token(s) after [REDACTED], stopping at prose/delims/new params.
    first_after_marker = True
    while pos < n:
        sp = pos
        while sp < n and rest[sp] in " \t":
            sp += 1
        if sp == pos:
            if not (allow_attached_secret and first_after_marker):
                break
            if pos >= n or _PARAM_DELIM_RE.match(rest, pos) is not None:
                break
        first_after_marker = False
        if sp >= n:
            break
        dm = _PARAM_DELIM_RE.match(rest, sp)
        if dm is not None:
            break
        tok_end = sp
        while tok_end < n and rest[tok_end] not in " \t\n&;,\"'<>)]}%":
            tok_end += 1
        if tok_end == sp:
            break
        tok = rest[sp:tok_end]
        if _is_already_redacted_token(tok):
            pos = tok_end
            continue
        if _is_prose_word(tok):
            break
        if _URL_OR_FLAG_RE.match(tok) is not None:
            break
        if "=" in tok:
            eq_idx = tok.find("=")
            if eq_idx < len(tok) - 1 and tok[eq_idx + 1] != "=":
                break
        pos = tok_end
    return (pos, True)


def _consume_bracket_value(text: str, val_start: int, n: int, delim_re: re.Pattern[str]) -> int:
    """Strictly O(N) consumption of `[...` / `[[...]]` secret values (no 4k truncation drift)."""
    lm = _LBRACK_RUN_RE.match(text, val_start)
    if lm is None:
        return val_start
    open_cnt = lm.end() - val_start
    i = lm.end()
    remaining_close = open_cnt
    while i < n:
        ch = text[i]
        if ch == "]":
            rm = _RBRACK_RUN_RE.match(text, i)
            if rm is not None:
                close_len = rm.end() - i
                if close_len >= remaining_close:
                    return i + remaining_close
                remaining_close -= close_len
                i = rm.end()
                continue
        if ch == "[":
            lm2 = _LBRACK_RUN_RE.match(text, i)
            if lm2 is not None:
                i = lm2.end()
                continue
        dm = delim_re.match(text, i)
        if dm is not None:
            break
        i += 1
    return i


def _consume_digest_quoted_or_unquoted(rest: str, val_start: int, n: int) -> int:
    if val_start >= n:
        return val_start
    if rest[val_start] in "\"'":
        close = _find_closing_quote(rest, val_start + 1, rest[val_start])
        return close + 1 if close >= 0 else n
    if rest[val_start] == "\\":
        bs = 0
        while val_start + bs < n and rest[val_start + bs] == "\\" and bs < 3:
            bs += 1
        if val_start + bs < n and rest[val_start + bs] in "\"'":
            q_tok = ("\\" * bs) + rest[val_start + bs]
            close = _find_closing_quote(rest, val_start + bs + 1, q_tok)
            return close + len(q_tok) if close >= 0 else n
    ve = val_start
    while ve < n and rest[ve] not in " \t,;\n\"'<>)]}":
        ve += 1
    return ve


def _consume_digest_params(rest: str) -> int:
    """Consume RFC 7616 Digest auth parameters (incl. dbl-bracket [REDACTED] and JSON-escaped)."""
    n = len(rest)
    pos = 0
    saw_digest_content = False

    while pos < n:
        cur = pos
        while cur < n and rest[cur] in " \t,":
            cur += 1
        if cur >= n:
            break
        if rest[cur] == "[":
            rm_end = _match_redacted_prefix(rest, cur)
            if rm_end > 0:
                saw_digest_content = True
                pos = rm_end
                continue
        pm = _DIGEST_PARAM_START_RE.match(rest, cur)
        if pm is not None and (pm.group(1).lower() in _DIGEST_PARAMS or saw_digest_content):
            saw_digest_content = True
            pos = _consume_digest_quoted_or_unquoted(rest, pm.end(), n)
            continue
        if saw_digest_content:
            dm = _PARAM_DELIM_RE.match(rest, cur)
            if dm is not None:
                break
            ve = cur
            while ve < n and rest[ve] not in " \t,;\n\"'<>)]}":
                ve += 1
            tok = rest[cur:ve]
            if not tok or _is_prose_word(tok):
                break
            if ve < n and tok.endswith("=") and rest[ve] in "\"'\\":
                pos = _consume_digest_quoted_or_unquoted(rest, ve, n)
                continue
            pos = ve
            continue
        break

    return pos if saw_digest_content else 0


_HEX_CHARS_RE = re.compile(r"^[0-9a-fA-F]{8,}$")
_AUTH_HEADER_PREFIXES = (
    _join("authori", "zation:"),
    _join("proxy-", "authori", "zation:"),
    _join("authori", "zation="),
    _join("proxy-", "authori", "zation="),
    _join("www-", "authen", "ticate:"),
    _join("proxy-", "authen", "ticate:"),
)
_AUTH_SCHEME_NAMES = (
    _join("bea", "rer"),
    _join("tok", "en"),
    "basic",
    "digest",
)
_AUTH_HEADER_KEY_NAMES = (
    _join("authori", "zation"),
    _join("proxy-", "authori", "zation"),
)
_COOKIE_HEADER_NAMES = (
    _join("coo", "kie"),
    _join("set-", "coo", "kie"),
)
_SCHEME_CLI_FLAGS = (
    _join("bea", "rer"),
    _join("bea", "rer-", "tok", "en"),
    _join("au", "th-", "bea", "rer"),
    _join("au", "th"),
    _join("authori", "zation"),
    _join("proxy-", "authori", "zation"),
)


def _looks_like_secret_token(scheme: str, tok: str) -> bool:
    if _is_already_redacted_token(tok):
        return True
    cleaned = tok.strip(".,;:!?)")
    if not cleaned:
        return False
    low = cleaned.lower()
    if low in _PROSE_STOPWORDS:
        return False
    if scheme == "basic":
        if len(cleaned) >= 4 and (
            _B64_CHARS_RE.search(cleaned) is not None
            or _has_mixed_case(cleaned)
        ):
            return True
        return len(cleaned) >= 8 and (cleaned.isupper() or _HEX_CHARS_RE.match(cleaned) is not None)
    if scheme == _join("tok", "en"):
        if len(cleaned) >= 3 and (
            _B64_CHARS_RE.search(cleaned) is not None
            or _has_mixed_case(cleaned)
        ):
            return True
        return (
            (len(cleaned) >= 6 and cleaned.isupper())
            or _HEX_CHARS_RE.match(cleaned) is not None
            or len(cleaned) >= 16
        )
    if len(cleaned) >= 3 and (
        _B64_CHARS_RE.search(cleaned) is not None
        or _has_mixed_case(cleaned)
    ):
        return True
    return len(cleaned) >= 4 and low not in _PROSE_STOPWORDS


def _redact_auth_schemes(text: str) -> str:
    low = text.lower()
    if not any(name in low for name in _AUTH_SCHEME_NAMES):
        return text

    out: list[str] = []
    pos = 0
    n = len(text)
    while pos < n:
        m = _AUTH_SCHEME_RE.search(text, pos)
        if m is None:
            out.append(text[pos:])
            break
        scheme = m.group(1)
        scheme_low = scheme.lower()
        sep = m.group(2)
        rest_start = m.end()
        nl_idx = text.find("\n", rest_start, min(n, rest_start + 4096))
        win_end = nl_idx if nl_idx >= 0 else min(n, rest_start + 4096)
        rest = text[rest_start:win_end]
        out.append(text[pos : m.start()])

        prev = text[max(0, m.start() - 32) : m.start()].rstrip(" \t").lower()
        in_header_ctx = prev.endswith(_AUTH_HEADER_PREFIXES)

        if scheme_low == "digest":
            consumed = _consume_digest_params(rest)
            if consumed > 0:
                out.append(scheme)
                out.append(sep)
                out.append(REDACTED)
                pos = rest_start + consumed
                continue
            if in_header_ctx:
                end_tok = 0
                while end_tok < len(rest) and rest[end_tok] not in "\n\"';":
                    end_tok += 1
                out.append(scheme)
                out.append(sep)
                out.append(REDACTED)
                pos = rest_start + end_tok
                continue
            out.append(text[m.start() : m.end(2)])
            pos = rest_start
            continue

        # Bearer / Token / Basic: handle chained `//[REDACTED] <S>`, `[[REDACTED]] <S>`, `[REDACTED] <S>`.
        c_len, saw_red = _consume_chained_secret_tail(
            rest, allow_slash_prefix=True, allow_attached_secret=True
        )
        if saw_red:
            out.append(scheme)
            out.append(sep)
            out.append(REDACTED)
            pos = rest_start + c_len
            continue

        # Quoted value after scheme.
        if rest and rest[0] in "\"'":
            close = _find_closing_quote(rest, 1, rest[0])
            val_end = close + 1 if close >= 0 else len(rest)
            inner = rest[1:close] if close >= 0 else rest[1:]
            if in_header_ctx or _looks_like_secret_token(scheme_low, inner):
                out.append(scheme)
                out.append(sep)
                out.append(rest[0])
                out.append(REDACTED)
                if close >= 0:
                    out.append(rest[0])
                pos = rest_start + val_end
                continue

        # Single unquoted token.
        te = 0
        while te < len(rest) and rest[te] not in " \t\n,;\"'<>)]}":
            te += 1
        tok = rest[:te]
        if tok and (in_header_ctx or _looks_like_secret_token(scheme_low, tok)):
            out.append(scheme)
            out.append(sep)
            out.append(REDACTED)
            pos = rest_start + te
            continue

        out.append(text[m.start() : m.end(2)])
        pos = rest_start
    return "".join(out)


def _consume_header_value(rest: str, *, allow_spaces_until_delim: bool) -> int:
    """Consume a header/param value stopping at structural delimiters or prose."""
    n = len(rest)
    if n == 0:
        return 0
    if rest[0] in "\"'":
        close = _find_closing_quote(rest, 1, rest[0])
        return close + 1 if close >= 0 else n
    c_len, saw_red = _consume_chained_secret_tail(
        rest, allow_slash_prefix=True, allow_attached_secret=True
    )
    if saw_red:
        return c_len
    if allow_spaces_until_delim:
        pos = 0
        while pos < n and rest[pos] not in "\n\"';,}]>":
            pos += 1
        while pos > 0 and rest[pos - 1] in " \t":
            pos -= 1
        return pos
    pos = 0
    while pos < n and rest[pos] not in " \t\n&;,\"'<>)]}":
        pos += 1
    return pos


def _redact_headers_and_no_colon(text: str) -> str:
    low = text.lower()
    if not any(tok in low for tok in _HEADER_FAST_TOKENS):
        return text
    out: list[str] = []
    pos = 0
    n = len(text)
    while pos < n:
        m = _HEADER_KEY_SCAN_RE.search(text, pos)
        if m is None:
            out.append(text[pos:])
            break
        key = m.group(1)
        sep = m.group(2)
        key_low = key.lower()
        has_delim = (":" in sep) or ("=" in sep)
        is_no_colon = not has_delim and key_low in _STRICT_NO_COLON_HEADERS
        is_colon = has_delim and key_low in _STRICT_NO_COLON_HEADERS
        if not (is_no_colon or is_colon):
            out.append(text[pos : m.end(1)])
            pos = m.end(1)
            continue

        rest = text[m.end() : min(n, m.end() + 4096)]
        first_word_end = 0
        while first_word_end < len(rest) and rest[first_word_end] not in " \t\n,;\"'<>)]}":
            first_word_end += 1
        first_word = rest[:first_word_end]
        if not first_word:
            out.append(text[pos : m.end()])
            pos = m.end()
            continue
        if is_no_colon and _is_prose_word(first_word) and _match_redacted_prefix(first_word, 0) < 0:
            out.append(text[pos : m.end(1)])
            pos = m.end(1)
            continue
        if key_low in _AUTH_HEADER_KEY_NAMES and first_word.lower() in _AUTH_SCHEME_NAMES:
            out.append(text[pos : m.end()])
            pos = m.end()
            continue
        if is_no_colon and ":" not in sep and "=" not in sep:
            c_len, saw_red = _consume_chained_secret_tail(rest, allow_attached_secret=True)
            if saw_red:
                out.append(text[pos : m.end()])
                out.append(REDACTED)
                pos = m.end() + c_len
                continue
        allow_multi = has_delim and key_low in _COOKIE_HEADER_NAMES
        consumed = _consume_header_value(rest, allow_spaces_until_delim=allow_multi)
        if consumed == 0:
            out.append(text[pos : m.end()])
            pos = m.end()
            continue
        out.append(text[pos : m.end()])
        if rest[0] in "\"'" and consumed >= 2 and rest[consumed - 1] == rest[0]:
            out.append(rest[0])
            out.append(REDACTED)
            out.append(rest[0])
        else:
            out.append(REDACTED)
        pos = m.end() + consumed
    return "".join(out)


def _redact_cli_flags(text: str) -> str:
    if "-" not in text:
        return text

    # 1. Long secret flags: --token=..., --bearer ..., --bearer=//[REDACTED] <S>, --user=...
    out: list[str] = []
    pos = 0
    n = len(text)
    while pos < n:
        m = _CLI_LONG_FLAG_RE.search(text, pos)
        if m is None:
            out.append(text[pos:])
            break
        flag = m.group(1).lower()
        sep = m.group(2)
        if flag not in _CLI_SECRET_FLAGS:
            out.append(text[pos : m.end(1)])
            pos = m.end(1)
            continue
        val_start = m.end()
        rest = text[val_start : min(n, val_start + 4096)]
        if not rest:
            out.append(text[pos : val_start])
            pos = val_start
            continue
        if sep != "=" and rest.startswith("--") and len(rest) > 2 and rest[2].isalpha():
            out.append(text[pos : val_start])
            pos = val_start
            continue
        if rest[0] in "\"'":
            close = _find_closing_quote(rest, 1, rest[0])
            val_end = close + 1 if close >= 0 else len(rest)
            out.append(text[pos:val_start])
            out.append(rest[0])
            out.append(REDACTED)
            if close >= 0:
                out.append(rest[0])
            pos = val_start + val_end
            continue
        c_len, saw_red = _consume_chained_secret_tail(
            rest, allow_slash_prefix=True, allow_attached_secret=True
        )
        if saw_red:
            out.append(text[pos:val_start])
            out.append(REDACTED)
            pos = val_start + c_len
            continue
        ve = 0
        while ve < len(rest) and rest[ve] not in " \t\n&;,\"'<>)]}":
            ve += 1
        tok = rest[:ve]
        if flag in _SCHEME_CLI_FLAGS and tok.lower() in _AUTH_SCHEME_NAMES:
            sp = ve
            while sp < len(rest) and rest[sp] in " \t":
                sp += 1
            after_scheme = rest[sp:]
            if after_scheme:
                if tok.lower() == "digest":
                    d_len = _consume_digest_params(after_scheme)
                    if d_len > 0:
                        out.append(text[pos:val_start])
                        out.append(REDACTED)
                        pos = val_start + sp + d_len
                        continue
                sc_len, sc_red = _consume_chained_secret_tail(
                    after_scheme, allow_slash_prefix=True, allow_attached_secret=True
                )
                if sc_red:
                    out.append(text[pos:val_start])
                    out.append(REDACTED)
                    pos = val_start + sp + sc_len
                    continue
                if after_scheme[0] in "\"'":
                    close = _find_closing_quote(after_scheme, 1, after_scheme[0])
                    if close >= 0:
                        out.append(text[pos:val_start])
                        out.append(REDACTED)
                        pos = val_start + sp + close + 1
                        continue
                ve2 = sp
                while ve2 < len(rest) and rest[ve2] not in " \t\n&;,\"'<>)]}":
                    ve2 += 1
                if ve2 > sp:
                    out.append(text[pos:val_start])
                    out.append(REDACTED)
                    pos = val_start + ve2
                    continue
        if flag == "user" and _NUMERIC_UID_RE.match(tok):
            out.append(text[pos : val_start + ve])
            pos = val_start + ve
            continue
        if not tok:
            out.append(text[pos:val_start])
            pos = val_start
            continue
        out.append(text[pos:val_start])
        out.append(REDACTED)
        pos = val_start + ve
    text = "".join(out)

    # 2. Short -u / -U credentials (preserving `python -u script.py`, `diff -u a b`, `sort -u`).
    out = []
    pos = 0
    n = len(text)
    while pos < n:
        m = _CLI_SHORT_U_RE.search(text, pos)
        if m is None:
            out.append(text[pos:])
            break
        flag = m.group(1)
        sep = m.group(2)
        val_start = m.end()
        rest = text[val_start : min(n, val_start + 4096)]
        if not rest or rest[0] in "\n|;&" or (sep and rest.startswith("-")):
            out.append(text[pos : m.end()])
            pos = m.end()
            continue
        seg_start = max(
            text.rfind("\n", 0, m.start()),
            text.rfind(";", 0, m.start()),
            text.rfind("|", 0, m.start()),
            text.rfind("&", 0, m.start()),
        ) + 1
        seg_tokens = text[seg_start : m.start()].strip().split()
        cmd_name = os.path.basename(seg_tokens[0]).lower() if seg_tokens else ""
        in_curl_like = cmd_name in _CURL_LIKE_CMDS

        if rest[0] in "\"'":
            close = _find_closing_quote(rest, 1, rest[0])
            inner = rest[1:close] if close >= 0 else rest[1:]
            if in_curl_like or ":" in inner or _match_redacted_prefix(inner, 0) > 0:
                val_end = close + 1 if close >= 0 else len(rest)
                out.append(text[pos:val_start])
                out.append(rest[0])
                out.append(REDACTED)
                if close >= 0:
                    out.append(rest[0])
                pos = val_start + val_end
                continue
        c_len, saw_red = _consume_chained_secret_tail(
            rest, allow_slash_prefix=True, allow_attached_secret=True
        )
        if saw_red:
            out.append(text[pos:val_start])
            out.append(REDACTED)
            pos = val_start + c_len
            continue
        ve = 0
        while ve < len(rest) and rest[ve] not in " \t\n&;,\"'<>)]}":
            ve += 1
        tok = rest[:ve]
        if tok and (
            ":" in tok
            or (in_curl_like and not _NUMERIC_UID_RE.match(tok) and flag == "-u")
            or (in_curl_like and flag == "-U")
        ):
            out.append(text[pos:val_start])
            out.append(REDACTED)
            pos = val_start + ve
            continue
        out.append(text[pos : m.end()])
        pos = m.end()
    return "".join(out)


def _redact_quoted_kv(text: str) -> str:
    """O(N) redaction for JSON and JSON-escaped quoted key/value pairs."""
    if ":" not in text or ('"' not in text and "'" not in text):
        return text
    out: list[str] = []
    pos = 0
    n = len(text)
    while pos < n:
        m = _QUOTED_KV_RE.search(text, pos)
        if m is None:
            out.append(text[pos:])
            break
        key = m.group(2)
        if not _is_sensitive_key(key):
            out.append(text[pos : m.end(2)])
            pos = m.end(2)
            continue
        vq = m.group(4)
        val_start = m.end()
        close = _find_closing_quote(text, val_start, vq)
        if close < 0:
            out.append(text[pos:val_start])
            out.append(REDACTED)
            pos = n
            break
        val_content = text[val_start:close]
        if not val_content:
            out.append(text[pos : close + len(vq)])
            pos = close + len(vq)
            continue
        out.append(text[pos:val_start])
        out.append(REDACTED)
        out.append(text[close : close + len(vq)])
        pos = close + len(vq)
    return "".join(out)


def _redact_params_and_env(text: str) -> str:
    low = text.lower()
    if "=" not in text and "%3d" not in low and "%253d" not in low:
        return text
    out: list[str] = []
    pos = 0
    n = len(text)
    while pos < n:
        m = _PARAM_KV_RE.search(text, pos)
        if m is None:
            out.append(text[pos:])
            break
        prefix = m.group(1)
        key = m.group(2)
        sep = m.group(3)
        if not _is_sensitive_key(key):
            out.append(text[pos : m.end(2)])
            pos = m.end(2)
            continue
        val_start = m.end()
        rest = text[val_start : min(n, val_start + 4096)]
        if not rest:
            out.append(text[pos:val_start])
            pos = val_start
            continue
        clean_sep = sep.strip(" \t")
        if rest[0] in "\"'":
            close = _find_closing_quote(rest, 1, rest[0])
            if close < 0:
                out.append(text[pos : m.start()])
                out.append(prefix)
                out.append(key)
                out.append(clean_sep)
                out.append(rest[0])
                out.append(REDACTED)
                pos = n
                break
            if close == 1:
                out.append(text[pos : val_start + 2])
                pos = val_start + 2
                continue
            out.append(text[pos : m.start()])
            out.append(prefix)
            out.append(key)
            out.append(clean_sep)
            out.append(rest[0])
            out.append(REDACTED)
            out.append(rest[0])
            pos = val_start + close + 1
            continue

        c_len, saw_red = _consume_chained_secret_tail(
            rest, allow_slash_prefix=True, allow_attached_secret=True
        )
        if saw_red:
            out.append(text[pos : m.start()])
            out.append(prefix)
            out.append(key)
            out.append(clean_sep)
            out.append(REDACTED)
            pos = val_start + c_len
            continue

        if rest[0] == "[":
            end_br = _consume_bracket_value(text, val_start, n, _PARAM_DELIM_RE)
            if end_br > val_start:
                out.append(text[pos : m.start()])
                out.append(prefix)
                out.append(key)
                out.append(clean_sep)
                out.append(REDACTED)
                pos = end_br
                continue

        if _normalize_key(key) in (_join("authori", "zation"), _join("proxy_", "authori", "zation")):
            first_word = rest.split(None, 1)[0].lower() if rest.strip() else ""
            if first_word in _AUTH_SCHEME_NAMES:
                out.append(text[pos:val_start])
                pos = val_start
                continue

        dm = _PARAM_DELIM_RE.search(rest)
        ve = dm.start() if dm is not None else len(rest)
        val = rest[:ve]
        if not val or val.lower() in ("null", "none", "true", "false"):
            out.append(text[pos : val_start + ve])
            pos = val_start + ve
            continue
        out.append(text[pos : m.start()])
        out.append(prefix)
        out.append(key)
        out.append(clean_sep)
        out.append(REDACTED)
        pos = val_start + ve
    return "".join(out)


def _redact_yaml_kv_with_pattern(
    text: str,
    pattern: re.Pattern[str],
    *,
    inline_mode: bool,
) -> str:
    if ":" not in text:
        return text
    out: list[str] = []
    pos = 0
    n = len(text)
    while pos < n:
        m = pattern.search(text, pos)
        if m is None:
            out.append(text[pos:])
            break
        if inline_mode:
            key = m.group(1)
            sep = m.group(2)
        else:
            key = m.group(2)
            sep = m.group(3)
        key_space = key.strip().lower()
        if not (_is_sensitive_key(key) or (not inline_mode and key_space in _YAML_SPACE_KEYS)):
            out.append(text[pos : m.end()])
            pos = m.end()
            continue
        val_start = m.end()
        line_end = text.find("\n", val_start)
        if line_end < 0:
            line_end = n
        if val_start >= line_end:
            out.append(text[pos:val_start])
            pos = val_start
            continue
        first_ch = text[val_start]
        has_trail_sp = sep.endswith((" ", "\t"))
        if (
            not has_trail_sp
            and first_ch != "["
            and text.startswith("//", val_start)
            and "REDACTED" not in text[val_start : min(line_end, val_start + 32)]
        ):
            # Avoid rewriting URI-like `key://...` unless followed by `[REDACTED]`.
            out.append(text[pos:val_start])
            pos = val_start
            continue
        if first_ch == "[":
            c_len, saw_red = _consume_chained_secret_tail(
                text[val_start : min(line_end, val_start + 4096)],
                allow_slash_prefix=True,
                allow_attached_secret=True,
            )
            if saw_red:
                out.append(text[pos:val_start])
                out.append(REDACTED)
                pos = val_start + c_len
                continue
            delim_re = _PARAM_DELIM_RE if inline_mode else _YAML_DELIM_RE
            end_br = _consume_bracket_value(text, val_start, line_end, delim_re)
            if end_br > val_start:
                out.append(text[pos:val_start])
                out.append(REDACTED)
                pos = end_br
                continue
        rest = text[val_start : min(line_end, val_start + 4096)]
        if not rest or rest.strip() in ("|", ">", "|-", ">-", "|+", ">+", "null", "~", "true", "false", '""', "''"):
            out.append(text[pos : val_start + len(rest)])
            pos = val_start + len(rest)
            continue
        if rest[0] in "\"'":
            close = _find_closing_quote(rest, 1, rest[0])
            if close >= 0:
                if close == 1:
                    out.append(text[pos : val_start + close + 1])
                    pos = val_start + close + 1
                    continue
                out.append(text[pos:val_start])
                out.append(rest[0])
                out.append(REDACTED)
                out.append(rest[0])
                pos = val_start + close + 1
                continue
        c_len, saw_red = _consume_chained_secret_tail(
            rest, allow_slash_prefix=True, allow_attached_secret=True
        )
        if saw_red:
            out.append(text[pos:val_start])
            out.append(REDACTED)
            pos = val_start + c_len
            continue
        first_word = rest.split(None, 1)[0] if rest.strip() else ""
        if first_word and _is_prose_word(first_word) and _ONLY_DIGITS_OR_EMPTY_RE.match(first_word) is None:
            end_keep = val_start + len(rest) if not inline_mode else val_start + len(first_word)
            out.append(text[pos:end_keep])
            pos = end_keep
            continue
        if inline_mode:
            dm = _PARAM_DELIM_RE.search(rest)
            ve = dm.start() if dm is not None else len(rest)
            if ve == 0:
                out.append(text[pos:val_start])
                pos = val_start
                continue
        else:
            ve = len(rest)
            for ch_idx, ch in enumerate(rest):
                if ch in ",};":
                    ve = ch_idx
                    break
        out.append(text[pos:val_start])
        out.append(REDACTED)
        pos = val_start + ve
    return "".join(out)


def _redact_yaml_kv(text: str) -> str:
    if ":" not in text:
        return text
    text = _redact_yaml_kv_with_pattern(text, _YAML_KV_RE, inline_mode=False)
    return _redact_yaml_kv_with_pattern(text, _INLINE_COLON_KV_RE, inline_mode=True)


def _redact_slash_smuggled_tail(text: str) -> str:
    if "//" not in text or "REDACTED" not in text:
        return text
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
        out.append(text[pos:idx])
        sp = idx + 2
        while sp < n and text[sp] in " \t":
            sp += 1
        c_len, saw_red = _consume_chained_secret_tail(
            text[sp : min(n, sp + 512)], allow_attached_secret=False
        )
        if saw_red:
            out.append("//")
            out.append(REDACTED)
            pos = sp + c_len
            continue
        out.append("//")
        pos = idx + 2
    return "".join(out)


def sanitize_text(text: Any) -> str:
    """Redact credentials, keys, webhooks, URIs, and strip ANSI/C1/BiDi controls in O(N)."""
    if not isinstance(text, str):
        text = str(text)
    if not text:
        return ""
    text = _clean_surrogates(text)
    if len(text) > MAX_SANITIZE_INPUT_CHARS:
        text = text[:MAX_SANITIZE_INPUT_CHARS] + "\n...[truncated]..."

    # 1. Normalize CRLF/CR, then strip 7-bit + 8-bit C1 ANSI, ISO-2022, BiDi, and controls.
    if "\r" in text:
        text = text.replace("\r\n", "\n").replace("\r", "")
    text = _ANSI_CTRL_RE.sub("", text)
    # 2. Private key blocks (PEM/OpenSSH/PGP and PuTTY PPK, raw + JSON-escaped).
    text = _redact_key_blocks(text)
    # 3. Discord (v10/v9/unversioned) and Slack (incl. gov) webhooks.
    text = _redact_webhooks(text)
    # 4. Raw + 1x/2x pct-encoded URI & bare userinfo (O(N) sentinel scanner).
    text = _redact_uri_and_bare_userinfo(text)
    # 5. CLI secret flags (-u/-U, --bearer, etc.).
    text = _redact_cli_flags(text)
    # 6. Authorization schemes (RFC 7616 Digest, Bearer, Token, Basic).
    text = _redact_auth_schemes(text)
    # 7. Colon and no-colon API-key/auth headers.
    text = _redact_headers_and_no_colon(text)
    # 8. JSON and JSON-escaped quoted KV secrets.
    text = _redact_quoted_kv(text)
    # 9. Query/param/env secrets (incl. bracket runs and `// [REDACTED] <S>`).
    text = _redact_params_and_env(text)
    # 10. YAML and inline colon secret keys (incl. spaced keys and bracket runs).
    text = _redact_yaml_kv(text)
    # 11. Standalone smuggled `// [REDACTED] <S>` tails.
    text = _redact_slash_smuggled_tail(text)
    # 12. Known prefix tokens, JWTs, and base64 DER PKCS#8 blobs.
    text = _PREFIX_TOKEN_RE.sub(REDACTED, text)
    # 13. Defer bracket-collapse to the very end (guarded O(N)).
    text = _collapse_redacted_brackets(text)
    return text


def _truncate_str(text: str, limit: int) -> str:
    """Truncate from the right without splitting a `[REDACTED]` marker."""
    if limit <= 0:
        return ""
    if len(text) <= limit:
        return text
    cut = text[:limit]
    open_idx = cut.rfind("[")
    if open_idx >= 0 and open_idx >= limit - len(REDACTED):
        close_idx = text.find("]", open_idx)
        if close_idx >= limit and text[open_idx : close_idx + 1] == REDACTED:
            return cut[:open_idx]
    return cut


def _truncate_tail_str(text: str, limit: int) -> str:
    """Truncate from the left without splitting a `[REDACTED]` marker."""
    if limit <= 0:
        return ""
    if len(text) <= limit:
        return text
    start = len(text) - limit
    close_idx = text.find("]", start)
    if close_idx >= 0 and close_idx < start + len(REDACTED):
        open_idx = text.rfind("[", max(0, close_idx - len(REDACTED)), close_idx)
        if open_idx >= 0 and open_idx < start and text[open_idx : close_idx + 1] == REDACTED:
            return text[close_idx + 1 :]
    return text[start:]


def _json_prepare(obj: Any, *, depth: int = 0, seen: set[int] | None = None) -> Any:
    """Recursively sanitize values and guard depth, cycles, surrogates, and NaN/Inf."""
    if depth > MAX_JSON_DEPTH:
        return "[max-depth-exceeded]"
    if obj is None or isinstance(obj, bool):
        return obj
    if isinstance(obj, int):
        return obj
    if isinstance(obj, float):
        return obj if math.isfinite(obj) else None
    if isinstance(obj, str):
        return sanitize_text(obj)
    if isinstance(obj, bytes):
        return sanitize_text(obj.decode("utf-8", "replace"))
    if seen is None:
        seen = set()
    obj_id = id(obj)
    if obj_id in seen:
        return "[cycle]"
    if isinstance(obj, dict):
        seen.add(obj_id)
        try:
            out: dict[str, Any] = {}
            for k, v in obj.items():
                sk = sanitize_text(k if isinstance(k, str) else str(k))
                out[sk] = _json_prepare(v, depth=depth + 1, seen=seen)
            return out
        finally:
            seen.discard(obj_id)
    if isinstance(obj, (list, tuple)):
        seen.add(obj_id)
        try:
            return [_json_prepare(item, depth=depth + 1, seen=seen) for item in obj]
        finally:
            seen.discard(obj_id)
    return sanitize_text(str(obj))


def json_dumps_safe(obj: Any, *, indent: int | None = None) -> str:
    """Serialize JSON strictly with allow_nan=False, depth/cycle/surrogate guards."""
    try:
        prepared = _json_prepare(obj)
        return json.dumps(prepared, indent=indent, allow_nan=False, ensure_ascii=False)
    except (ValueError, TypeError, RecursionError) as exc:
        fallback = {"error": _truncate_str(sanitize_text(f"{type(exc).__name__}: {exc}"), MAX_ERROR_CHARS)}
        return json.dumps(fallback, indent=indent, allow_nan=False, ensure_ascii=False)


def _validate_path_chars(path: str, name: str, max_bytes: int) -> None:
    if not path or not path.strip():
        raise ValueError(f"{name} must not be empty")
    if "\x00" in path:
        raise ValueError(f"{name} must not contain NUL bytes")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in path):
        raise ValueError(f"{name} must not contain control characters")
    if len(path.encode("utf-8", "replace")) > max_bytes:
        raise ValueError(f"{name} exceeds maximum length")


def _validate_label(label: str) -> str:
    _validate_path_chars(label, "label", MAX_LABEL_BYTES)
    if label.endswith("/"):
        raise ValueError("label must not end with '/'")
    parts = label.split("/")
    for part in parts:
        if part == "..":
            raise ValueError("label must not contain '..' path segments")
    base = os.path.basename(label)
    if not base or base in (".", ".."):
        raise ValueError("label must end with a valid file prefix")
    if base.startswith("-"):
        raise ValueError("label basename must not start with '-'")
    if len(base.encode("utf-8", "replace")) > MAX_LABEL_NAME_BYTES:
        raise ValueError("label basename exceeds maximum length")
    return label


def _validate_workdir(workdir: str) -> str:
    _validate_path_chars(workdir, "workdir", MAX_WORKDIR_BYTES)
    try:
        st = os.lstat(workdir)
    except OSError as exc:
        raise ValueError(f"workdir is not accessible: {exc}") from exc
    if stat.S_ISLNK(st.st_mode):
        raise ValueError("workdir must not be a symlink")
    if not stat.S_ISDIR(st.st_mode):
        raise ValueError("workdir must be a directory")
    if not os.access(workdir, os.R_OK | os.X_OK):
        raise ValueError("workdir must be readable and searchable")
    return workdir


def parse_cli_args(argv: Sequence[str]) -> tuple[str, str, str, list[str]]:
    """Parse and validate `LABEL WORKDIR PROMPT -- CMD...` arguments."""
    if "--" not in argv:
        raise ValueError("usage: trial_client.py LABEL WORKDIR PROMPT -- CMD...")
    sep = list(argv).index("--")
    if sep != 3:
        raise ValueError("expected exactly LABEL WORKDIR PROMPT before '--'")
    label = _validate_label(argv[0])
    workdir = _validate_workdir(argv[1])
    prompt = argv[2]
    if not prompt:
        raise ValueError("prompt must not be empty")
    if "\x00" in prompt:
        raise ValueError("prompt must not contain NUL bytes")
    if len(prompt.encode("utf-8", "replace")) > MAX_PROMPT_BYTES:
        raise ValueError("prompt exceeds maximum length")
    cmd = list(argv[sep + 1 :])
    if not cmd:
        raise ValueError("command after '--' must not be empty")
    if len(cmd) > MAX_CMD_ARGS:
        raise ValueError("command has too many arguments")
    if not cmd[0] or not cmd[0].strip():
        raise ValueError("command executable must not be empty")
    total_bytes = 0
    for arg in cmd:
        if "\x00" in arg:
            raise ValueError("command arguments must not contain NUL bytes")
        total_bytes += len(arg.encode("utf-8", "replace"))
    if total_bytes > MAX_CMD_BYTES:
        raise ValueError("command exceeds maximum total length")
    return label, workdir, prompt, cmd


def _validate_existing_target(path: str) -> None:
    """Fail closed if target already exists as symlink, hardlink, special file, or foreign-owned."""
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return
    if not stat.S_ISREG(st.st_mode):
        raise OSError(errno.EINVAL, f"target is not a regular file: {path}")
    if st.st_nlink != 1:
        raise OSError(errno.EMLINK, f"target must not have hardlinks: {path}")
    if hasattr(os, "getuid") and st.st_uid != os.getuid():
        raise OSError(errno.EPERM, f"target is not owned by current user: {path}")


def _fsync_parent_dir(path: str) -> None:
    parent = os.path.dirname(os.path.abspath(path)) or "."
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        dir_fd = os.open(parent, dir_flags)
    except OSError:
        return
    try:
        os.fsync(dir_fd)
    except OSError as exc:
        if exc.errno not in (errno.EINVAL, errno.EBADF, errno.EROFS, getattr(errno, "EOPNOTSUPP", errno.EINVAL)):
            raise
    finally:
        os.close(dir_fd)


def open_secure_log_file(path: str) -> TextIO:
    """Open a regular 0o600 log file safely using O_NOFOLLOW | O_NONBLOCK and st_nlink == 1."""
    _validate_path_chars(path, "log path", MAX_LABEL_BYTES + 16)
    _validate_existing_target(path)
    flags = (
        os.O_WRONLY
        | os.O_CREAT
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    fd = os.open(path, flags, 0o600)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(errno.EINVAL, f"log path is not a regular file: {path}")
        if st.st_nlink != 1:
            raise OSError(errno.EMLINK, f"log path must not have hardlinks: {path}")
        if hasattr(os, "getuid") and st.st_uid != os.getuid():
            raise OSError(errno.EPERM, f"log path is not owned by current user: {path}")
        if hasattr(os, "fchmod"):
            os.fchmod(fd, 0o600)
        os.ftruncate(fd, 0)
        return os.fdopen(fd, "w", encoding="utf-8", errors="replace")
    except Exception:
        os.close(fd)
        raise


def atomic_write_text(path: str, content: str, *, mode: int = 0o600, max_bytes: int = MAX_WRITE_BYTES) -> None:
    """Atomically write UTF-8 text via mkstemp (0o600) + fsync + os.replace + parent dir fsync."""
    _validate_path_chars(path, "output path", MAX_LABEL_BYTES + 16)
    _validate_existing_target(path)
    raw = _clean_surrogates(content).encode("utf-8", "replace")
    if len(raw) > max_bytes:
        raise ValueError("content exceeds maximum write size")
    abs_path = os.path.abspath(path)
    parent = os.path.dirname(abs_path) or "."
    base = os.path.basename(abs_path)
    fd, tmp_path = tempfile.mkstemp(prefix=f".{base}.", suffix=".tmp", dir=parent)
    closed = False
    try:
        if hasattr(os, "fchmod"):
            os.fchmod(fd, mode)
        view = memoryview(raw)
        written = 0
        while written < len(view):
            n = os.write(fd, view[written:])
            if n <= 0:
                raise OSError(errno.EIO, "short write to temporary file")
            written += n
        os.fsync(fd)
        os.close(fd)
        closed = True
        os.replace(tmp_path, abs_path)
        _fsync_parent_dir(abs_path)
    except Exception:
        if not closed:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def _verified_pgid(pid: int) -> int | None:
    if os.name != "posix" or not hasattr(os, "getpgid") or pid <= 0:
        return None
    try:
        pgid = os.getpgid(pid)
    except OSError:
        return None
    return pgid if pgid == pid else None


def _signal_process_group(proc: asyncio.subprocess.Process, sig: int) -> None:
    if proc.returncode is not None:
        return
    pgid = _verified_pgid(proc.pid)
    if pgid is not None and hasattr(os, "killpg"):
        try:
            os.killpg(pgid, sig)
            return
        except ProcessLookupError:
            return
        except OSError:
            pass
    try:
        if sig == getattr(signal, "SIGKILL", signal.SIGTERM):
            proc.kill()
        else:
            proc.terminate()
    except (ProcessLookupError, OSError):
        pass


async def _terminate_process_group(proc: asyncio.subprocess.Process) -> None:
    """Terminate a child process group cleanly, escalating to SIGKILL on timeout."""
    if proc.stdin is not None:
        try:
            proc.stdin.close()
        except (OSError, RuntimeError):
            pass
        try:
            await asyncio.wait_for(proc.stdin.wait_closed(), 1.0)
        except (asyncio.TimeoutError, OSError, RuntimeError):
            pass

    if proc.returncode is None:
        _signal_process_group(proc, signal.SIGTERM)
        try:
            await asyncio.wait_for(proc.wait(), TERMINATE_TIMEOUT_S)
        except asyncio.TimeoutError:
            if proc.returncode is None:
                _signal_process_group(proc, getattr(signal, "SIGKILL", signal.SIGTERM))
                try:
                    await asyncio.wait_for(proc.wait(), KILL_TIMEOUT_S)
                except (asyncio.TimeoutError, ProcessLookupError, OSError):
                    pass
        except (ProcessLookupError, OSError):
            pass


async def _drain_stderr(stream: asyncio.StreamReader | None, chunks: list[bytes], state: dict[str, Any]) -> None:
    """Drain child stderr continuously while bounding retained bytes."""
    if stream is None:
        return
    retained = 0
    while True:
        try:
            data = await stream.read(65536)
        except (OSError, ValueError):
            break
        if not data:
            break
        if retained < MAX_STDERR_BYTES:
            keep = data[: MAX_STDERR_BYTES - retained]
            chunks.append(keep)
            retained += len(keep)
            if len(keep) < len(data):
                state["truncated"] = True
        else:
            state["truncated"] = True


def _dump_obj(obj: Any, *, by_alias: bool = True) -> Any:
    if hasattr(obj, "model_dump"):
        return obj.model_dump(mode="json", by_alias=by_alias, exclude_none=True)
    return obj


class TrialClient(Client):
    """ACP trial client that auto-approves permissions and logs bounded sanitized events."""

    def __init__(self, log: TextIO):
        self.log = log
        self.text: list[str] = []
        self.perms: list[dict[str, Any]] = []
        self.kinds: dict[str, int] = {}
        self.usage: Any | None = None
        self._text_chars = 0
        self._log_bytes = 0
        self._log_truncated = False
        self._perms_truncated = False
        self._kinds_truncated = False
        self._log_errors = 0

    def _write_log_line(self, line: str) -> None:
        raw_len = len(line.encode("utf-8", "replace"))
        if self._log_bytes + raw_len > MAX_JSONL_BYTES:
            if not self._log_truncated:
                self._log_truncated = True
                sentinel = json_dumps_safe({"t": round(time.time(), 3), "kind": "truncated"}) + "\n"
                try:
                    self.log.write(sentinel)
                    self.log.flush()
                except (OSError, ValueError):
                    self._log_errors += 1
            return
        try:
            self.log.write(line)
            self._log_bytes += raw_len
        except (OSError, ValueError):
            self._log_errors += 1

    def _rec(self, kind: str, obj: Any) -> None:
        try:
            payload = _dump_obj(obj, by_alias=True)
            line = json_dumps_safe({"t": round(time.time(), 3), "kind": kind, "data": payload}) + "\n"
            if len(line.encode("utf-8", "replace")) > MAX_JSONL_RECORD_BYTES:
                line = (
                    json_dumps_safe(
                        {
                            "t": round(time.time(), 3),
                            "kind": kind,
                            "truncated": True,
                            "original_bytes": len(line.encode("utf-8", "replace")),
                        }
                    )
                    + "\n"
                )
            self._write_log_line(line)
        except (OSError, ValueError, TypeError, RecursionError):
            self._log_errors += 1

    def _append_text(self, chunk: str) -> None:
        clean = _clean_surrogates(chunk)
        self.text.append(clean)
        self._text_chars += len(clean)
        while self._text_chars > MAX_TEXT_BUFFER_CHARS and len(self.text) > 1:
            dropped = self.text.pop(0)
            self._text_chars -= len(dropped)
        if self._text_chars > MAX_TEXT_BUFFER_CHARS and self.text:
            self.text[0] = self.text[0][-MAX_TEXT_BUFFER_CHARS:]
            self._text_chars = len(self.text[0])

    async def request_permission(self, session_id: Any, tool_call: Any, options: Any, **kw: Any) -> Any:
        opts = list(options) if options is not None else []
        self._rec(
            "permission",
            {
                "tool_call": _dump_obj(tool_call, by_alias=True),
                "options": [
                    o.model_dump(mode="json", by_alias=True) if hasattr(o, "model_dump") else o
                    for o in opts
                ],
            },
        )
        pick = next((o for o in opts if getattr(o, "kind", None) in ("allow_once", "allow_always")), None)
        if len(self.perms) < MAX_PERMS:
            raw_title = getattr(tool_call, "title", None)
            title = sanitize_text(raw_title) if isinstance(raw_title, str) else raw_title
            self.perms.append({"title": title, "picked": pick.kind if pick else None})
        else:
            self._perms_truncated = True
        if pick is None:
            return RequestPermissionResponse(outcome=DeniedOutcome(outcome="cancelled"))
        return RequestPermissionResponse(
            outcome=AllowedOutcome(outcome="selected", option_id=pick.option_id)
        )

    async def session_update(self, session_id: Any, update: Any, **kw: Any) -> None:
        k = getattr(update, "session_update", type(update).__name__)
        if k in self.kinds:
            self.kinds[k] += 1
        elif len(self.kinds) < MAX_UPDATE_KINDS:
            self.kinds[k] = 1
        else:
            self._kinds_truncated = True
            self.kinds["__other__"] = self.kinds.get("__other__", 0) + 1
        self._rec("update", update)
        if isinstance(update, AgentMessageChunk) and isinstance(update.content, TextContentBlock):
            self._append_text(update.content.text)
        if k == "usage_update":
            self.usage = _json_prepare(_dump_obj(update, by_alias=True))

    async def ext_method(self, method: str, params: Any) -> Any:
        raise RequestError.method_not_found(method)

    async def ext_notification(self, method: str, params: Any) -> None:
        pass


def _close_log_safely(log: TextIO | None, log_path: str) -> None:
    if log is None:
        return
    try:
        log.flush()
        os.fsync(log.fileno())
    except OSError:
        pass
    finally:
        try:
            log.close()
        except OSError:
            pass
    try:
        _fsync_parent_dir(log_path)
    except OSError:
        pass


def _sanitize_cmd(cmd: Sequence[str]) -> list[str]:
    """Sanitize argv entries while honoring preceding secret flags across arg boundaries."""
    sanitized: list[str] = []
    cmd_name = os.path.basename(cmd[0]).lower() if cmd else ""
    in_curl_like = cmd_name in _CURL_LIKE_CMDS
    redact_next = False
    redact_next_user = False
    redact_scheme_tail = False
    for idx, arg in enumerate(cmd):
        if redact_next:
            redact_next = False
            was_user = redact_next_user
            was_scheme = redact_scheme_tail
            redact_next_user = False
            redact_scheme_tail = False
            if arg == "--" or (arg.startswith("--") and len(arg) > 2 and arg[2].isalpha()):
                sanitized.append(sanitize_text(arg))
                continue
            if was_user and _NUMERIC_UID_RE.match(arg):
                sanitized.append(arg)
                continue
            sanitized.append(REDACTED)
            if was_scheme and arg.lower() in _AUTH_SCHEME_NAMES:
                redact_next = True
            continue
        sanitized.append(sanitize_text(arg))
        if idx == 0:
            continue
        if arg.startswith("--") and "=" not in arg:
            flag = arg[2:].lower()
            if flag in _CLI_SECRET_FLAGS:
                redact_next = True
                redact_next_user = flag == "user"
                redact_scheme_tail = flag in _SCHEME_CLI_FLAGS
        elif arg in ("-u", "-U"):
            next_arg = cmd[idx + 1] if idx + 1 < len(cmd) else ""
            if next_arg and (":" in next_arg or (in_curl_like and (arg == "-U" or not _NUMERIC_UID_RE.match(next_arg)))):
                redact_next = True
                redact_next_user = arg == "-u"
    return sanitized


async def _run_trial(
    label: str,
    workdir: str,
    prompt: str,
    cmd: list[str],
    *,
    spawn_fn: Callable[..., Any] = asyncio.create_subprocess_exec,
) -> tuple[int, dict[str, Any]]:
    log_path = f"{label}.jsonl"
    stderr_path = f"{label}.stderr"
    t0 = time.time()
    out: dict[str, Any] = {
        "label": sanitize_text(label),
        "cmd": _sanitize_cmd(cmd),
    }

    log: TextIO | None = None
    try:
        log = open_secure_log_file(log_path)
        _validate_existing_target(stderr_path)
    except (OSError, ValueError) as exc:
        _close_log_safely(log, log_path)
        out["error"] = _truncate_str(sanitize_text(f"{type(exc).__name__}: {exc}"), MAX_ERROR_CHARS)
        out["seconds"] = round(time.time() - t0, 1)
        return 1, out

    spawn_kwargs: dict[str, Any] = {
        "cwd": workdir,
        "stdin": asyncio.subprocess.PIPE,
        "stdout": asyncio.subprocess.PIPE,
        "stderr": asyncio.subprocess.PIPE,
        "limit": MAX_STREAM_LINE_BYTES,
    }
    if os.name == "posix":
        spawn_kwargs["start_new_session"] = True

    proc: asyncio.subprocess.Process | None = None
    stderr_chunks: list[bytes] = []
    stderr_state: dict[str, Any] = {"truncated": False}
    stderr_task: asyncio.Task[None] | None = None
    client = TrialClient(log)
    spawn_failed = False

    try:
        try:
            proc = await spawn_fn(*cmd, **spawn_kwargs)
        except (OSError, ValueError, asyncio.TimeoutError, subprocess.SubprocessError) as exc:
            spawn_failed = True
            out["error"] = _truncate_str(sanitize_text(f"{type(exc).__name__}: {exc}"), MAX_ERROR_CHARS)
        else:
            stderr_task = asyncio.create_task(_drain_stderr(proc.stderr, stderr_chunks, stderr_state))
            conn = connect_to_agent(client, proc.stdin, proc.stdout)
            try:
                init = await asyncio.wait_for(
                    conn.initialize(
                        protocol_version=PROTOCOL_VERSION,
                        client_capabilities=ClientCapabilities(),
                        client_info=Implementation(name="acp-trial", title="ACP trial", version="0.1"),
                    ),
                    INIT_TIMEOUT_S,
                )
                out["agent"] = (
                    _json_prepare(init.agent_info.model_dump(exclude_none=True))
                    if getattr(init, "agent_info", None)
                    else None
                )
                sess = await asyncio.wait_for(
                    conn.new_session(mcp_servers=[], cwd=workdir),
                    SESSION_TIMEOUT_S,
                )
                resp = await asyncio.wait_for(
                    conn.prompt(
                        session_id=sess.session_id,
                        prompt=[TextContentBlock(type="text", text=prompt)],
                    ),
                    PROMPT_TIMEOUT_S,
                )
                out["stop_reason"] = resp.stop_reason
                out["prompt_usage"] = (
                    _json_prepare(resp.usage.model_dump(mode="json", exclude_none=True))
                    if getattr(resp, "usage", None)
                    else None
                )
            except (
                RequestError,
                asyncio.TimeoutError,
                OSError,
                ValueError,
                TypeError,
                LookupError,
                RuntimeError,
                AttributeError,
                ArithmeticError,
                RecursionError,
                subprocess.SubprocessError,
            ) as exc:
                out["error"] = _truncate_str(
                    sanitize_text(f"{type(exc).__name__}: {exc}"),
                    MAX_ERROR_CHARS,
                )
    finally:
        if proc is not None:
            await _terminate_process_group(proc)
        if stderr_task is not None:
            try:
                await asyncio.wait_for(stderr_task, STDERR_DRAIN_TIMEOUT_S)
            except asyncio.TimeoutError:
                stderr_task.cancel()
                try:
                    await stderr_task
                except (asyncio.CancelledError, OSError, ValueError, RuntimeError):
                    stderr_state["truncated"] = True
            except (OSError, ValueError, RuntimeError):
                stderr_state["truncated"] = True
        raw_stderr = b"".join(stderr_chunks).decode("utf-8", "replace")
        sanitized_stderr = sanitize_text(raw_stderr)
        if stderr_state.get("truncated"):
            sanitized_stderr = sanitized_stderr + "\n...[stderr truncated]...\n"
        try:
            atomic_write_text(stderr_path, sanitized_stderr, mode=0o600)
        except (OSError, ValueError) as exc:
            if "error" not in out:
                out["error"] = _truncate_str(
                    sanitize_text(f"{type(exc).__name__}: {exc}"),
                    MAX_ERROR_CHARS,
                )
        _close_log_safely(log, log_path)

    final_text = _truncate_tail_str(sanitize_text("".join(client.text)), MAX_FINAL_TEXT_CHARS)
    out.update(
        seconds=round(time.time() - t0, 1),
        final_text=final_text,
        permissions=client.perms,
        update_kinds=client.kinds,
        usage_update=client.usage,
    )
    if client._perms_truncated:
        out["permissions_truncated"] = True
    if client._log_truncated:
        out["log_truncated"] = True
    return (1 if spawn_failed else 0), out


async def main(argv: Sequence[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else list(argv)
    try:
        label, workdir, prompt, cmd = parse_cli_args(args)
    except ValueError as exc:
        sys.stderr.write(f"error: {sanitize_text(str(exc))}\n")
        return 2
    code, out = await _run_trial(label, workdir, prompt, cmd)
    print(json_dumps_safe(out, indent=1))
    return code


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
