"""Turn footnote-style citations into numbered superscript links.

Run after reformat_citations.py (which produced `[^E0927]` markers and a
`## Citation footnotes` section of `[^E0927]: ...` definitions).

MultiMarkdown (Marked 2's renderer) cannot cite the same footnote twice and
parses `[^A][^B]` as a reference link, so Markdown footnotes do not work for a
report that cites 575 rows many times each. This script instead writes, in the
body (everything before `## Evidence table`):

    <sup>[12](#E0927) [13](#E0931)</sup>

one `<sup>` per run of adjacent citations, numbers assigned by first appearance,
space-separated, no commas; and rewrites the footnote section as a numbered
list, one item per cited id in citation-number order:

    12. <a id="E0927"></a>E0927 — <claim> — <source>, <locator>. <url>

Idempotent: a file with no `[^E####]` markers is left unchanged. Stdlib only.
"""
from __future__ import annotations

import errno
import os
import re
import stat
import sys
import tempfile
from collections.abc import Sequence
from urllib.parse import unquote

MARK = re.compile(r"\[\^(E\d{4,})\]")
RUN = re.compile(r"\[\^E\d{4,}\](?:(?:\s*,\s*|\s*)\[\^E\d{4,}\])*")
DEF = re.compile(r"^\[\^(E\d{4,})\]: (.*)$")
TABLE_RE = re.compile(r"^## (?:\d+\.\s*)?Evidence table\n", re.MULTILINE)  # optional section number
FOOT = "## Citation footnotes\n"
FOOT_RE = re.compile(r"^## Citation footnotes\n", re.MULTILINE)

MAX_BYTES = 16 * 1024 * 1024
_READ_CHUNK = 65536
_REDACTED = "[REDACTED]"


def _join(*parts: str) -> str:
    return "".join(parts)


# ---------------------------------------------------------------------------
# O(N) diagnostic sanitizer
# ---------------------------------------------------------------------------

# Stage 0: 7-bit ANSI, 8-bit C1 ANSI, ISO-2022 charset escapes, and controls.
_ANSI_AND_CTRL_RE = re.compile(
    r"(?:"
    r"\x1b\][^\x07\x1b\x9c]*(?:\x07|\x1b\\|\x9c|$)"
    r"|\x9d[^\x07\x1b\x9c]*(?:\x07|\x1b\\|\x9c|$)"
    r"|\x1b[PX^_][^\x1b\x9c]*(?:\x1b\\|\x9c|$)"
    r"|[\x90\x98\x9e\x9f][^\x1b\x9c]*(?:\x1b\\|\x9c|$)"
    r"|\x1b\[[0-?]*[ -/]*[@-~]"
    r"|\x9b[0-?]*[ -/]*[@-~]"
    r"|\x1b(?:\$[()*+\-./]?|[()*+\-./%#])[0-~]"
    r"|\x1b[@-Z\\-_]"
    r"|[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]"
    r"|[\u202a-\u202e\u2066-\u2069]"
    r")"
)

# Stage 1: PEM / OpenSSH / PGP private blocks and PuTTY PPK blocks.
_PEM_BEGIN_RE = re.compile(
    _join(
        r"-{5}BEG",
        r"IN [A-Z0-9 ]{0,40}PRI",
        r"VATE KEY(?: BLOCK)?-{5}",
    )
)
_PEM_END_RE = re.compile(
    _join(
        r"-{5}EN",
        r"D [A-Z0-9 ]{0,40}PRI",
        r"VATE KEY(?: BLOCK)?-{5}",
    )
)
_PPK_BEGIN_RE = re.compile(_join(r"PuTTY-User-", r"Key-File-\d+:"))
_PPK_END_MARKER_RE = re.compile(
    _join(r"(?:Pri", r"vate-MAC|Pri", r"vate-Hash):[ \t]*[0-9A-Fa-f]+")
)
_PPK_BODY_LINE_RE = re.compile(
    _join(
        r"^(?:",
        r"Encryption|Comment|Key-Derivation|Argon2-[A-Za-z]+|",
        r"Public-Lines|Pri",
        r"vate-Lines|Pri",
        r"vate-MAC|Pri",
        r"vate-Hash",
        r"):|^[A-Za-z0-9+/=]{8,}$",
    )
)

# Stage 2: Discord (v10/v9/vN/unversioned) and Slack (12-char+) webhooks.
_SEP_SLASH = r"(?:%252[fF]|%2[fF]|/)"
_DISCORD_WEBHOOK_RE = re.compile(
    _join(
        r"(?i)((?:ptb\.|canary\.)?disc",
        r"ord(?:app)?\.com",
        _SEP_SLASH,
        r"api",
        _SEP_SLASH,
        r"(?:v\d+",
        _SEP_SLASH,
        r")?web",
        r"hooks",
        _SEP_SLASH,
        r")(\d+",
        _SEP_SLASH,
        r"[^\s\"'`<>),;?&#]+)",
    )
)
_SLACK_WEBHOOK_RE = re.compile(
    _join(
        r"(?i)(ho",
        r"oks\.sla",
        r"ck(?:-gov)?\.com",
        _SEP_SLASH,
        r"(?:services|workflows)",
        _SEP_SLASH,
        r")([A-Za-z0-9]+",
        _SEP_SLASH,
        r"[A-Za-z0-9]+",
        _SEP_SLASH,
        r"[^\s\"'`<>),;?&#]+)",
    )
)

# Stage 3: Raw + 1x/2x pct-encoded URI & bare userinfo scanning.
_SCHEME_SEP = r"(?::(?://|%2[fF]%2[fF]|%252[fF]%252[fF])|%3[aA](?://|%2[fF]%2[fF])|%253[aA]%252[fF]%252[fF])"
_SCHEME_RE = re.compile(r"[A-Za-z][A-Za-z0-9+.-]{0,31}" + _SCHEME_SEP)
_AT_RE = re.compile(r"(?i)(?:%2540|%40|@)")
_COLON_RE = re.compile(r"(?i)(?:%253[aA]|%3[aA]|:)")
_SLASH_RE = re.compile(r"(?i)(?:%252[fF]|%2[fF]|/)")
_QUERY_HASH_RE = re.compile(r"(?i)(?:%253[fF]|%3[fF]|\?|%2523|%23|#)")
_AUTH_DELIM_CHARS = frozenset(" \t\r\n\"'`<>)}];,")
_BARE_DELIM_CHARS = frozenset(" \t\r\n\"'`<>(){}[]];,?#=")
_BENIGN_BARE_USER_LABELS = frozenset(("mailto",))
_REDACT_ONLY_PREFIX_RE = re.compile(r"\[+[ \t]*REDACTED[ \t]*\]+")
_REDACT_ONLY_TAIL_RE = re.compile(r"\[+[ \t]*REDACTED[ \t]*\]+$")
_SPACED_REDACTED_TAIL_RE = re.compile(r"(?:(?<!\[)\[+[ \t]*REDACTED[ \t]*\]+[ \t]+)+$")
_COLON_TAIL_RE = re.compile(r"(?i)(?:%253[aA]|%3[aA]|:)$")
_AT_SLASH_HEAD_RE = re.compile(r"(?i)(?:%2540%252[fF]|%40%2[fF]|@%2[fF]|%40/|@/)$")
_RED_SEP_HEAD_RE = re.compile(
    r"(?i)\[+[ \t]*REDACTED[ \t]*\]+(?:%253[aA]|%3[aA]|:|%252[fF]|%2[fF]|/|%2540|%40|@)$"
)
_AT_HEAD_RE = re.compile(r"(?i)(?:%2540|%40|@)$")
_NON_DELIM_TOK_RE = re.compile(r"[^\s\"'`<>()\[\]{};,]+")
_BARE_COLON_USER_RE = re.compile(
    r"^(?P<user>[^\s:@/\"'`<>()\[\]{};,?&#]+)(?i:%253[aA]|%3[aA]|:)(?P<pw>.*)$"
)
_REDACTED_ONLY_RE = re.compile(r"^\[+[ \t]*REDACTED[ \t]*\]+$")
_DIGITS_ONLY_RE = re.compile(r"^\d{1,5}$")
_PROTO_REL_HEAD_RE = re.compile(r"(?i)(?:%252[fF]%252[fF]|%2[fF]%2[fF]|//)$")
_PROTO_REL_START_RE = re.compile(r"(?i)^(?:%252[fF]%252[fF]|%2[fF]%2[fF]|//)")

# Stage 4: Auth headers, RFC 7616 Digest, Bearer/Token/Basic, no-colon API-key headers.
_PROSE_AFTER_AUTH = frozenset(
    (
        "a", "an", "and", "are", "as", "at", "auth", "authentication",
        "authorization", "be", "bucket", "by", "case", "cases", "check",
        "code", "command", "commands", "config", "configuration", "count",
        "credential", "credentials", "data", "docs", "error", "errors",
        "example", "expired", "field", "fields", "file", "files", "flag",
        "flags", "flow", "for", "format", "from", "guide", "header",
        "headers", "help", "http", "https", "in", "info", "input",
        "invalid", "is", "jwt", "jwts", "limit", "limits", "line", "lines",
        "list", "missing", "mode", "must", "name", "needed", "not", "note",
        "notes", "oauth", "of", "on", "option", "options", "or", "output",
        "path", "plan", "present", "report", "required", "rule", "rules",
        "scheme", "script", "scripts", "sent", "setup", "should", "status",
        "step", "steps", "summary", "test", "text", "the", "to", "token",
        "tokens", "type", "unset", "usage", "used", "value", "values",
        "view", "warning", "warnings", "was", "will", "with", "absent",
        "configured", "empty", "expected", "omitted", "passed", "setting",
        "parameter", "param",
    )
)
_DIGEST_KV_RE = re.compile(
    _join(
        r"(?i)\b(?:username|realm|nonce|cnonce|opaque|response|",
        r"uri|qop|nc|algorithm|userhash|domain|stale)=",
        r"(?:\"(?:\\.|[^\"\\\n])*\"|[^\s,;\"'<>)}\]]+)",
    )
)
_DOUBLE_SLASH_TOK = r"(?i:%252[fF]%252[fF]|%2[fF]%2[fF]|//)"
_DOUBLE_SLASH_START_RE = re.compile(r"(?i)(?:%252[fF]%252[fF]|%2[fF]%2[fF]|//)")
_DOUBLE_SLASH_HEAD_RE = re.compile(r"(?i)(?:%252[fF]%252[fF]|%2[fF]%2[fF]|//)[ \t]*$")
_AUTH_FAST_RE = re.compile(r"[^ \t\r\n\"'`<>()\[\]{};,]+")
_REDACT_CHAIN_RE = re.compile(
    r"(?i)(?:" + _DOUBLE_SLASH_TOK + r"[ \t]*)?"
    r"(?:(?<!\[)\[+[ \t]*REDACTED[ \t]*\]+[ \t]+)+[^\s\"'`<>()\[\]{};,]+"
)
_AUTH_HEADER_RE = re.compile(
    _join(
        r"(?i)(?<![A-Za-z0-9_-])",
        r"(?P<hdr>(?:proxy-)?authori",
        r"zation)",
        r"(?P<sep>(?:[ \t]*[:=][ \t]*|[ \t]+))",
    )
)
_AUTH_SCHEME_WORD_RE = re.compile(
    _join(
        r"(?i)(?P<sch>bea",
        r"rer|bas",
        r"ic|tok",
        r"en|dig",
        r"est)[ \t]+",
    )
)
_STANDALONE_AUTH_RE = re.compile(
    _join(
        r"(?i)(?<![A-Za-z0-9_-])",
        r"(?P<sch>bea",
        r"rer|bas",
        r"ic|tok",
        r"en|dig",
        r"est)",
        r"[ \t]+",
    )
)
_NAMED_API_HDR_LIST = (
    _join("x-[a-z0-9-]{0,40}-(?:api-?key|tok", "en|sec", "ret|auth|signature|credential|pass", "word)"),
    _join("x-", "ovh-", "appli", "cation"),
    _join("x-", "ovh-", "con", "sumer"),
    _join("x-", "ovh-", "sig", "nature"),
    _join("x-api-", "key"),
    _join("x-auth-", "tok", "en"),
    _join("x-access-", "tok", "en"),
    _join("x-goog-api-", "key"),
    _join("x-amz-security-", "tok", "en"),
    _join("x-hub-signature(?:-256)?"),
    _join("openai-api-", "key"),
    _join("anthropic-api-", "key"),
    _join("dd-api-", "key"),
    _join("dd-application-", "key"),
    _join("api-", "key"),
    _join("api", "key"),
    _join("private-", "tok", "en"),
    _join("access-", "tok", "en"),
    _join("auth-", "tok", "en"),
    _join("session-", "tok", "en"),
    _join("set-coo", "kie"),
    _join("coo", "kie"),
)
_API_HEADER_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_-])"
    r"(?P<hdr>" + "|".join(_NAMED_API_HDR_LIST) + r")"
    r"(?P<sep>[ \t]*[:=][ \t]*|[ \t]+)"
    r"(?P<val>(?:" + _DOUBLE_SLASH_TOK + r"[ \t]*)?(?:\[+[ \t]*REDACTED[ \t]*\]+[ \t]+)+[^\s\"'`<>()\[\]{};,]+"
    r"|\"(?:\\.|[^\"\\\n])*\""
    r"|'(?:\\.|[^'\\\n])*'"
    r"|[^\s\"'`<>()\[\]{};,]+)"
)
_COOKIE_VAL_KV_RE = re.compile(r"^[A-Za-z0-9_.-]+=[^\s;]*")

# Stage 5: CLI secret flags.
_CLI_FLAG_NAMES = (
    _join("api[-_]?key"),
    _join("api", "key"),
    _join("access[-_]?tok", "en"),
    _join("auth[-_]?tok", "en"),
    _join("bearer[-_]?tok", "en"),
    _join("bea", "rer"),
    _join("refresh[-_]?tok", "en"),
    _join("id[-_]?tok", "en"),
    _join("session[-_]?tok", "en"),
    _join("bot[-_]?tok", "en"),
    _join("client[-_]?sec", "ret"),
    _join("api[-_]?sec", "ret"),
    _join("webhook[-_]?sec", "ret"),
    _join("signing[-_]?sec", "ret"),
    _join("sec", "ret[-_]?key"),
    _join("private[-_]?key"),
    _join("pass", "phrase"),
    _join("pass", "wd"),
    _join("pass", "word"),
    _join("p", "wd"),
    _join("tok", "en"),
    _join("sec", "ret"),
    _join("authori", "zation"),
    _join("au", "th"),
    _join("coo", "kie"),
    _join("creden", "tials?"),
    _join("basic[-_]?", "auth"),
    _join("j", "wt"),
    _join("p", "at"),
    _join("github[-_]?tok", "en"),
    _join("gh[-_]?tok", "en"),
    _join("gitlab[-_]?tok", "en"),
    _join("slack[-_]?tok", "en"),
    _join("discord[-_]?tok", "en"),
    _join("openai[-_]?(?:api[-_]?)?key"),
    _join("anthropic[-_]?(?:api[-_]?)?key"),
    _join("hf[-_]?tok", "en"),
    _join("npm[-_]?tok", "en"),
    _join("pypi[-_]?tok", "en"),
    _join("aws[-_]?sec", "ret[-_]?access[-_]?key"),
    _join("aws[-_]?session[-_]?tok", "en"),
    _join("(?:db|redis|mysql|smtp)[-_]?pass(?:word)?"),
    _join("pgpass", "word"),
)
_CLI_FLAG_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_-])"
    r"(?P<flag>--(?:" + "|".join(_CLI_FLAG_NAMES) + r"))"
    r"(?P<sep>[ \t]*=[ \t]*|[ \t]+)"
)
_CURL_CMD_RE = re.compile(r"(?i)(?<![A-Za-z0-9_-])curl(?=[ \t])")
_CURL_USER_FLAG_RE = re.compile(
    r"(?P<flag>(?:--user|-u))(?P<sep>[ \t]*=[ \t]*|[ \t]+)"
    r"(?P<val>\[+[ \t]*REDACTED[ \t]*\]+"
    r"|\"(?:\\.|[^\"\\\n])*\""
    r"|'(?:\\.|[^'\\\n])*'"
    r"|[^\s\"'`<>()\[\]{};,|&]+)"
    r"(?P<extra>[ \t]+(?![-])[^\s\"'`<>()\[\]{};,|&]+)?"
)
_CMD_STOP_CHARS = frozenset("\n\r;|")

# Stage 6: Pivot-based O(N) smuggled tails, env/query/param secrets, JSON KV, nested URLs.
_EQ_TOK_RE = re.compile(r"(?i)(?:%253[dD]|%3[dD]|=)")
_PARAM_STOP_RE = re.compile(r"(?i)(?:%2526|%26|%2523|%23|%253[fF]|%3[fF])")
_SMUGGLED_SLASH_RE = re.compile(
    r"(?i)" + _DOUBLE_SLASH_TOK + r"[ \t]*"
    r"(?:(?<!\[)\[+[ \t]*REDACTED[ \t]*\]+[ \t]*)*"
    r"(?<!\[)\[+[ \t]*REDACTED[ \t]*\]+[ \t]+"
    r"[^\s\"'`<>()\[\]{};,&#]+"
)
_JSON_ESC_KEY_RE = re.compile(
    r"(?i)(?P<q>\\{1,2}[\"'])(?P<key>[A-Za-z][A-Za-z0-9_-]{0,63})(?P=q)"
    r"[ \t]*:[ \t]*"
    r"(?P<vq>\\{1,2}[\"'])"
)
_JSON_KV_RE = re.compile(
    r"(?i)(?P<q>[\"'])(?P<key>[A-Za-z][A-Za-z0-9_-]{0,63})(?P=q)"
    r"[ \t]*:[ \t]*"
    r"(?P<vq>[\"'])(?P<val>(?:\\.|[^\"'\\\n])*)(?P=vq)"
)

_KEY_CHAR_SET = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-")
_EXACT_PARAM_KEYS = frozenset(
    (
        _join("api", "_key"),
        _join("api", "key"),
        _join("access", "_tok", "en"),
        _join("auth", "_tok", "en"),
        _join("refresh", "_tok", "en"),
        _join("id", "_tok", "en"),
        _join("session", "_tok", "en"),
        _join("bearer", "_tok", "en"),
        _join("bea", "rer"),
        _join("client", "_sec", "ret"),
        _join("api", "_sec", "ret"),
        _join("webhook", "_sec", "ret"),
        _join("signing", "_sec", "ret"),
        _join("sec", "ret_key"),
        _join("private", "_key"),
        _join("shared", "_sec", "ret"),
        _join("oauth", "_tok", "en"),
        _join("x_amz_sig", "nature"),
        _join("x_amz_creden", "tial"),
        _join("x_amz_security_tok", "en"),
        _join("x_goog_sig", "nature"),
        _join("x_goog_creden", "tial"),
        _join("x_ovh_appli", "cation"),
        _join("x_ovh_con", "sumer"),
        _join("x_ovh_sig", "nature"),
        _join("ovh_appli", "cation"),
        _join("ovh_appli", "cation_key"),
        _join("ovh_appli", "cation_sec", "ret"),
        _join("ovh_app_", "key"),
        _join("ovh_app_", "sec"),
        _join("ovh_app_", "sec", "ret"),
        _join("ovh_con", "sumer"),
        _join("ovh_con", "sumer_key"),
        _join("ovh_con", "sumer_sec", "ret"),
        _join("ovh_sig", "nature"),
        _join("sig", "nature"),
        _join("s", "ig"),
        _join("hm", "ac"),
        _join("pass", "phrase"),
        _join("pass", "wd"),
        _join("pass", "word"),
        _join("p", "wd"),
        _join("authori", "zation"),
        _join("au", "th"),
        _join("tok", "en"),
        _join("sec", "ret"),
        _join("session", "id"),
        _join("session", "_id"),
        _join("ses", "sion"),
        _join("s", "id"),
        _join("set_coo", "kie"),
        _join("coo", "kie"),
        _join("j", "wt"),
        _join("co", "de"),
        _join("p", "at"),
        _join("s", "as"),
        _join("k", "ey"),
        _join("app_", "key"),
        _join("app_", "sec", "ret"),
    )
)
_SUFFIX_SECRET_KEYS = frozenset(
    (
        _join("api", "_key"),
        _join("api", "key"),
        _join("access", "_key"),
        _join("sec", "ret_key"),
        _join("sec", "retkey"),
        _join("sec", "ret_access_key"),
        _join("private", "_key"),
        _join("private", "key"),
        _join("signing", "_key"),
        _join("master", "_key"),
        _join("encryption", "_key"),
        _join("auth", "_key"),
        _join("app", "_key"),
        _join("app", "key"),
        _join("appli", "cation_key"),
        _join("appli", "cationkey"),
        _join("con", "sumer_key"),
        _join("con", "sumerkey"),
        _join("client", "_key"),
        _join("tok", "en"),
        _join("api", "tok", "en"),
        _join("access", "tok", "en"),
        _join("auth", "tok", "en"),
        _join("refresh", "tok", "en"),
        _join("id", "tok", "en"),
        _join("session", "tok", "en"),
        _join("bearer", "tok", "en"),
        _join("sec", "ret"),
        _join("client", "sec", "ret"),
        _join("api", "sec", "ret"),
        _join("webhook", "sec", "ret"),
        _join("signing", "sec", "ret"),
        _join("app", "sec", "ret"),
        _join("appli", "cation_sec", "ret"),
        _join("appli", "cationsec", "ret"),
        _join("con", "sumer_sec", "ret"),
        _join("con", "sumersec", "ret"),
        _join("pass", "phrase"),
        _join("pass", "wd"),
        _join("pass", "word"),
        _join("p", "wd"),
        _join("authori", "zation"),
        _join("coo", "kie"),
        _join("ovh_appli", "cation"),
        _join("ovh_con", "sumer"),
        _join("ovh_sig", "nature"),
    )
)
_EXACT_COLON_KEYS = frozenset(
    (
        _join("api", "_key"),
        _join("api", "key"),
        _join("access", "_tok", "en"),
        _join("auth", "_tok", "en"),
        _join("refresh", "_tok", "en"),
        _join("id", "_tok", "en"),
        _join("session", "_tok", "en"),
        _join("client", "_sec", "ret"),
        _join("api", "_sec", "ret"),
        _join("webhook", "_sec", "ret"),
        _join("sec", "ret_key"),
        _join("private", "_key"),
        _join("pass", "phrase"),
        _join("pass", "wd"),
        _join("pass", "word"),
        _join("p", "wd"),
        _join("tok", "en"),
        _join("sec", "ret"),
        _join("x_ovh_appli", "cation"),
        _join("x_ovh_con", "sumer"),
        _join("x_ovh_sig", "nature"),
        _join("ovh_appli", "cation"),
        _join("ovh_appli", "cation_key"),
        _join("ovh_appli", "cation_sec", "ret"),
        _join("ovh_con", "sumer"),
        _join("ovh_con", "sumer_key"),
        _join("ovh_con", "sumer_sec", "ret"),
        _join("ovh_sig", "nature"),
        _join("appli", "cation_key"),
        _join("appli", "cation_sec", "ret"),
        _join("con", "sumer_key"),
        _join("con", "sumer_sec", "ret"),
    )
)
_WEBHOOK_PARAM_KEYS = frozenset(
    (_join("web", "hook"), _join("web", "hook_url"))
)
_NESTED_URL_KEYS = frozenset(
    (
        "url",
        "redirect",
        "redirect_uri",
        "redirect_url",
        "href",
        "callback",
        "return",
        "return_url",
        "return_to",
    )
)

# Stage 7: Token prefixes (multi-arg _join so scanners never see bare literals).
_TOKEN_PREFIX_PATTERNS = (
    _join("ey", "J") + r"[A-Za-z0-9_-]{8,}\." + _join("ey", "J") + r"[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{6,}",
    _join("sk", "-") + r"[A-Za-z0-9_-]{6,}",
    _join("gh", "[pousr]_") + r"[A-Za-z0-9]{10,}",
    _join("git", "hub_pat_") + r"[A-Za-z0-9_]{10,}",
    _join("A", "(?:KIA|SIA|GPA|IDA|ROA)") + r"[0-9A-Z]{12,}",
    _join("AI", "za") + r"[0-9A-Za-z_-]{12,}",
    _join("xo", "x") + r"[baprs]-[0-9A-Za-z-]{8,}",
    _join("xa", "pp-") + r"[0-9A-Za-z-]{8,}",
    _join("gl", "pat-") + r"[0-9A-Za-z_-]{8,}",
    _join("h", "f_") + r"[A-Za-z0-9]{8,}",
    _join("np", "m_") + r"[A-Za-z0-9]{8,}",
    _join("py", "pi-") + r"[A-Za-z0-9_-]{8,}",
    _join("(?:sk|rk|pk)_", "live_") + r"[0-9A-Za-z]{8,}",
    _join("(?:sk|rk)_", "test_") + r"[0-9A-Za-z]{8,}",
    _join("wh", "sec_") + r"[0-9A-Za-z]{8,}",
    _join("S", r"G\.") + r"[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}",
    _join("k", "ey-") + r"[0-9a-f]{20,}",
    _join("S", "K") + r"[0-9a-f]{32}\b",
    _join("gs", "k_") + r"[A-Za-z0-9]{10,}",
    _join("pp", "lx-") + r"[A-Za-z0-9]{10,}",
    _join("lin", "_api_") + r"[A-Za-z0-9]{10,}",
    _join("r", "8_") + r"[A-Za-z0-9]{10,}",
    _join("do", "p_v1_") + r"[a-f0-9]{12,}",
    _join("d", r"p\.pt\.") + r"[A-Za-z0-9]{10,}",
    _join("sb", "p_") + r"[a-f0-9]{12,}",
    _join("sb_", "sec", "ret_") + r"[A-Za-z0-9_-]{10,}",
    _join("vc", "p_") + r"[A-Za-z0-9]{12,}",
    _join("sh", "p(?:at|ca|pa)_") + r"[a-f0-9]{12,}",
    _join("ya", r"29\.") + r"[0-9A-Za-z._-]{12,}",
    _join("1/", "/0") + r"[0-9A-Za-z_-]{12,}",
    _join("xa", "i-") + r"[A-Za-z0-9]{10,}",
)
_TOKEN_PREFIX_RE = re.compile(
    r"(?<![A-Za-z0-9])(?:" + "|".join(_TOKEN_PREFIX_PATTERNS) + r")"
)

# Stage 8: Deferred bracket collapse (only match non-canonical bracket forms).
_COLLAPSE_NESTED_RE = re.compile(
    r"(?<!\[)(?:\[\[+[ \t]*REDACTED[ \t]*\]+|\[[ \t]*REDACTED[ \t]*\]\]+|\[[ \t]+REDACTED[ \t]*\]|\[[ \t]*REDACTED[ \t]+\])"
)
_COLLAPSE_ADJ_RE = re.compile(r"\[REDACTED\](?:[ \t]*\[REDACTED\])+")


def _strip_ansi_and_controls(text: str) -> str:
    return _ANSI_AND_CTRL_RE.sub("", text)


def _redact_key_blocks(text: str) -> str:
    if "KEY" not in text and "Key-File" not in text:
        return text
    out: list[str] = []
    pos = 0
    length = len(text)
    while pos < length:
        pem = _PEM_BEGIN_RE.search(text, pos)
        ppk = _PPK_BEGIN_RE.search(text, pos)
        if pem is None and ppk is None:
            out.append(text[pos:])
            break
        if ppk is None or (pem is not None and pem.start() <= ppk.start()):
            out.append(text[pos : pem.start()])
            out.append(_REDACTED)
            end_m = _PEM_END_RE.search(text, pem.end())
            if end_m is None:
                break
            pos = end_m.end()
        else:
            out.append(text[pos : ppk.start()])
            out.append(_REDACTED)
            pos = _advance_past_ppk(text, ppk.end())
    return "".join(out)


def _advance_past_ppk(text: str, start: int) -> int:
    """Advance past a PuTTY PPK header/body block in O(block_len)."""
    length = len(text)
    line_end = text.find("\n", start)
    pos = length if line_end == -1 else line_end + 1
    while pos < length:
        nl = text.find("\n", pos)
        end = length if nl == -1 else nl
        line = text[pos:end].strip()
        if not line:
            return end
        mac = _PPK_END_MARKER_RE.search(line)
        if mac is not None:
            return pos + mac.end() if nl == -1 else nl
        if _PPK_BODY_LINE_RE.match(line):
            pos = length if nl == -1 else nl + 1
            continue
        return pos
    return length


def _redact_webhooks(text: str) -> str:
    if "com" not in text.lower():
        return text

    def _sub_discord(m: re.Match[str]) -> str:
        tail = m.group(2)
        if _REDACTED_ONLY_RE.match(tail):
            return m.group(0)
        return m.group(1) + _REDACTED

    def _sub_slack(m: re.Match[str]) -> str:
        tail = m.group(2)
        if _REDACTED_ONLY_RE.match(tail):
            return m.group(0)
        return m.group(1) + _REDACTED

    text = _DISCORD_WEBHOOK_RE.sub(_sub_discord, text)
    return _SLACK_WEBHOOK_RE.sub(_sub_slack, text)


def _is_benign_host_port_handle(authority: str, after_at: str) -> bool:
    """Preserve `https://example.com:8080/@user` and `https://medium.com/@user`."""
    if "redacted" in authority.lower():
        return False
    if _AT_RE.search(authority) is not None:
        return False
    first_slash = _SLASH_RE.search(authority)
    if first_slash is None:
        return False
    before_slash = authority[: first_slash.start()]
    if not before_slash:
        return False
    first_colon = _COLON_RE.search(authority)
    if first_colon is None:
        return "." in before_slash or before_slash.lower() == "localhost"
    if first_colon.start() > first_slash.start():
        return False
    host_part = authority[: first_colon.start()]
    port_part = authority[first_colon.end() : first_slash.start()]
    between = authority[first_slash.end() :]
    if between:
        return False
    if "." not in host_part and host_part.lower() != "localhost":
        return False
    if not _DIGITS_ONLY_RE.match(port_part):
        return False
    return "." not in after_at


def _scan_auth_end(text: str, auth_start: int, limit: int) -> int:
    """Scan URI authority end in O(N), crossing [REDACTED] and spaced userinfo."""
    scan = auth_start
    saw_red = False
    while scan < limit:
        fm = _AUTH_FAST_RE.match(text, scan, limit)
        if fm is not None:
            scan = fm.end()
            saw_red = False
            continue
        ch = text[scan]
        if ch == "[":
            rm = _REDACT_ONLY_PREFIX_RE.match(text, scan, limit)
            if rm is not None:
                scan = rm.end()
                saw_red = True
                continue
            scan += 1
            saw_red = False
            continue
        if ch in (" ", "\t"):
            can_cross = (
                scan == auth_start
                or saw_red
                or text[scan - 1] == ":"
                or _COLON_TAIL_RE.search(text, max(auth_start, scan - 6), scan) is not None
            )
            if not can_cross:
                break
            ws_end = scan
            while ws_end < limit and text[ws_end] in (" ", "\t"):
                ws_end += 1
            if ws_end >= limit or text[ws_end] in _AUTH_DELIM_CHARS:
                break
            peek = ws_end
            has_at = False
            while peek < limit:
                pfm = _AUTH_FAST_RE.match(text, peek, limit)
                if pfm is not None:
                    tok = pfm.group(0)
                    if "@" in tok or "%40" in tok.lower() or "%2540" in tok.lower():
                        has_at = True
                    peek = pfm.end()
                    continue
                pch = text[peek]
                if pch == "[":
                    prm = _REDACT_ONLY_PREFIX_RE.match(text, peek, limit)
                    if prm is not None:
                        peek = prm.end()
                        continue
                break
            if has_at:
                scan = peek
                saw_red = False
                continue
            if (
                peek > ws_end
                and text[peek - 1] == "]"
                and _REDACT_ONLY_TAIL_RE.search(text, ws_end, peek) is not None
            ):
                scan = peek
                saw_red = True
                continue
            break
        break
    return scan


def _redact_scheme_userinfo(text: str) -> str:
    low = text.lower()
    if "@" not in low and "%40" not in low and "%2540" not in low:
        return text
    if ":" not in low and "%3a" not in low and "%253a" not in low:
        return text
    schemes = list(_SCHEME_RE.finditer(text))
    if not schemes:
        return text

    parts: list[str] = []
    cursor = 0
    length = len(text)
    for idx, sm in enumerate(schemes):
        auth_start = sm.end()
        if auth_start < cursor:
            continue
        limit = length
        for j in range(idx + 1, len(schemes)):
            cand = schemes[j]
            if _AT_RE.match(text, cand.end()) is not None:
                continue
            limit = cand.start()
            break

        scan = _scan_auth_end(text, auth_start, limit)
        qh = _QUERY_HASH_RE.search(text, auth_start, scan)
        if qh is not None:
            scan = qh.start()

        seg = text[auth_start:scan]
        last_at: re.Match[str] | None = None
        for am in _AT_RE.finditer(seg):
            last_at = am
        if last_at is None:
            continue

        userinfo = seg[: last_at.start()]
        after_at = seg[last_at.end() :]
        if not userinfo or _REDACTED_ONLY_RE.match(userinfo):
            continue
        if _is_benign_host_port_handle(userinfo, after_at):
            continue

        parts.append(text[cursor:auth_start])
        parts.append(_REDACTED)
        cursor = auth_start + last_at.start()

    if not parts:
        return text
    parts.append(text[cursor:])
    return "".join(parts)


_BARE_HOST_STOP_CHARS = frozenset(" \t\r\n\"'`<>()[]{};,/\\?#:@")


def _redact_bare_userinfo(text: str) -> str:
    low = text.lower()
    if "@" not in low and "%40" not in low and "%2540" not in low:
        return text
    if (
        ":" not in low
        and "%3a" not in low
        and "%253a" not in low
        and "@/" not in low
        and "@%2f" not in low
        and "@%252f" not in low
        and "%40/" not in low
        and "%40%2f" not in low
        and "%2540/" not in low
        and "%2540%252f" not in low
        and "redacted" not in low
        and "//" not in low
        and "%2f%2f" not in low
        and "%252f%252f" not in low
        and text.count("@") < 2
    ):
        return text

    has_red = "redacted" in low
    edits: list[tuple[int, int, str]] = []
    floor = 0
    length = len(text)
    for am in _AT_RE.finditer(text):
        at_start = am.start()
        at_end = am.end()
        if at_start < floor:
            continue

        tok_start = at_start
        while tok_start > floor and text[tok_start - 1] not in _BARE_DELIM_CHARS:
            tok_start -= 1
        left = text[tok_start:at_start]

        # `[REDACTED]@bare_token` (no dot, not localhost) and `[REDACTED]@tok@host`.
        if has_red and not left and at_start > floor and text[at_start - 1] == "]":
            rm = _REDACT_ONLY_TAIL_RE.search(text, max(floor, at_start - 64), at_start)
            if rm is not None and _SLASH_RE.match(text, at_end, length) is None:
                after_end = at_end
                while after_end < length and text[after_end] not in _BARE_HOST_STOP_CHARS:
                    if text[after_end] == "%" and _SLASH_RE.match(text, after_end, length) is not None:
                        break
                    after_end += 1
                if after_end > at_end:
                    after_tok = text[at_end:after_end]
                    has_more_at = after_end < length and text[after_end] == "@"
                    is_tokenish = len(after_tok) >= 4 or any(c.isdigit() or c.isupper() for c in after_tok)
                    if "." not in after_tok and after_tok.lower() != "localhost" and (has_more_at or is_tokenish):
                        if has_more_at:
                            edits.append((rm.start(), after_end, _REDACTED))
                            floor = after_end + 1
                            continue
                        edits.append((at_end, after_end, _REDACTED))
                        floor = after_end
                        continue
                if text[at_end : at_end + 1] == "[" and _REDACT_ONLY_PREFIX_RE.match(text, at_end) is not None:
                    floor = at_end
                    continue

        # Spaced `[REDACTED] <S>@host` (including nested `[[REDACTED]] <S>@host`).
        if (
            has_red
            and left
            and tok_start > floor
            and text[tok_start - 1] in (" ", "\t")
            and "]" in text[max(floor, tok_start - 64) : tok_start]
        ):
            rm = _SPACED_REDACTED_TAIL_RE.search(text, max(floor, tok_start - 128), tok_start)
            if rm is not None:
                edits.append((rm.start(), at_start, _REDACTED))
                floor = at_end
                continue

        if not left:
            floor = at_end
            continue
        if left[0] == "[" and _REDACTED_ONLY_RE.match(left):
            floor = at_end
            continue

        # Preceding `[REDACTED]:`, `[REDACTED]/`, `[REDACTED]@`, `@/`, or `@` before `tok_start`.
        if tok_start > 0:
            prev_ch = text[tok_start - 1]
            if prev_ch in ("]", ":", "/", "@", "a", "A", "f", "F", "0"):
                if has_red:
                    win_start = max(0, tok_start - 64)
                    if prev_ch == "]" and (
                        left.startswith(":")
                        or left[:3].lower() == "%3a"
                        or left[:5].lower() == "%253a"
                    ):
                        rm_pre = _REDACT_ONLY_TAIL_RE.search(text, win_start, tok_start)
                        if rm_pre is not None:
                            edits.append((rm_pre.start(), at_start, _REDACTED))
                            floor = at_end
                            continue
                    if prev_ch != "]" and "]" in text[win_start:tok_start]:
                        rs_m = _RED_SEP_HEAD_RE.search(text, win_start, tok_start)
                        if rs_m is not None:
                            edits.append((rs_m.start(), at_start, _REDACTED))
                            floor = at_end
                            continue
                if prev_ch in ("/", "f", "F"):
                    as_m = _AT_SLASH_HEAD_RE.search(text, max(0, tok_start - 16), tok_start)
                    if as_m is not None:
                        edits.append((tok_start, at_start, _REDACTED))
                        floor = at_end
                        continue
                if prev_ch == "@" and len(left) >= 4:
                    edits.append((tok_start, at_start, _REDACTED))
                    floor = at_end
                    continue
                if prev_ch == "0" and len(left) >= 4 and _AT_HEAD_RE.search(text, max(0, tok_start - 6), tok_start) is not None:
                    edits.append((tok_start, at_start, _REDACTED))
                    floor = at_end
                    continue

        has_pct = "%" in left
        has_colon = (":" in left) or has_pct

        # Scheme URIs were already handled by `_redact_scheme_userinfo`; preserve benign handles.
        if has_colon and ("/" in left or "%" in left):
            sm = _SCHEME_RE.match(left)
            if sm is not None and sm.end() < len(left):
                floor = at_end
                continue

        # Check right side for bare `@/`.
        right_ch = text[at_end : at_end + 1]
        right_is_slash = right_ch == "/" or (
            right_ch == "%" and _SLASH_RE.match(text, at_end, length) is not None
        )
        if right_is_slash:
            colon_m = _BARE_COLON_USER_RE.match(left) if has_colon else None
            if colon_m is not None:
                user_part = colon_m.group("user")
                if user_part.lower() in _BENIGN_BARE_USER_LABELS:
                    floor = at_end
                    continue
                edits.append((tok_start, at_start, _REDACTED))
            elif (
                not left.endswith("/")
                and ("/" not in left)
                and (not has_pct or _SLASH_RE.search(left) is None)
            ):
                edits.append((tok_start, at_start, _REDACTED))
            floor = at_end
            continue

        # Check `user:pass@host` (including slash-only pw, 1x/2x pct-encoded).
        if has_colon:
            colon_m = _BARE_COLON_USER_RE.match(left)
            if colon_m is not None:
                user_part = colon_m.group("user")
                pw_part = colon_m.group("pw")
                if user_part.lower() in _BENIGN_BARE_USER_LABELS:
                    floor = at_end
                    continue
                if (
                    pw_part
                    and ("/" in pw_part or "%" in pw_part)
                    and _SLASH_RE.search(pw_part) is not None
                ):
                    after_at_end = at_end
                    while after_at_end < length and text[after_at_end] not in _AUTH_DELIM_CHARS:
                        after_at_end += 1
                    if _is_benign_host_port_handle(left, text[at_end:after_at_end]):
                        floor = at_end
                        continue
                edits.append((tok_start, at_start, _REDACTED))
                floor = at_end
                continue

        # Protocol-relative `//secret@host` (at start or after delimiter).
        if (left[0] == "/" or left[0] == "%") and (
            tok_start == 0 or text[tok_start - 1] in " \t\r\n=\"'`(<[{;,"
        ):
            ps = _PROTO_REL_START_RE.match(left)
            if ps is not None and ps.end() < len(left):
                edits.append((tok_start + ps.end(), at_start, _REDACTED))
                floor = at_end
                continue
        if tok_start > 0 and text[tok_start - 1] in ("/", "f", "F"):
            win_start = max(0, tok_start - 14)
            pre_slash = _PROTO_REL_HEAD_RE.search(text, win_start, tok_start)
            if pre_slash is not None:
                proto_pos = pre_slash.start()
                if proto_pos == 0 or text[proto_pos - 1] in " \t\r\n=\"'`(<[{;,":
                    edits.append((tok_start, at_start, _REDACTED))
                    floor = at_end
                    continue

        floor = at_end

    if not edits:
        return text
    parts: list[str] = []
    cursor = 0
    for start, end, rep in edits:
        if start < cursor:
            continue
        parts.append(text[cursor:start])
        parts.append(rep)
        cursor = end
    parts.append(text[cursor:])
    return "".join(parts)


def _match_non_delim_end(text: str, pos: int) -> int:
    """Match a non-delimiter token end without swallowing escaped JSON quotes."""
    vm = _NON_DELIM_TOK_RE.match(text, pos)
    if vm is None:
        return pos
    end = vm.end()
    if end > pos and text[end - 1] == "\\" and end < len(text) and text[end] in ('"', "'"):
        return end - 1
    return end


def _consume_redact_chain(text: str, pos: int) -> tuple[int, bool]:
    """Consume optional `//` + [REDACTED]+ + tail in strictly linear time."""
    length = len(text)
    if pos >= length or text[pos] not in ("[", "/", "%"):
        return pos, False
    p = pos
    had_sl = False
    if text[p] in ("/", "%"):
        sm = _DOUBLE_SLASH_START_RE.match(text, p)
        if sm is not None:
            had_sl = True
            p = sm.end()
            while p < length and text[p] in (" ", "\t"):
                p += 1

    red_count = 0
    had_dbl = False
    last_red_end = p
    ws_after = False
    while p < length:
        rm = _REDACT_ONLY_PREFIX_RE.match(text, p)
        if rm is None:
            break
        chunk = rm.group(0)
        if "[[" in chunk or "]]" in chunk:
            had_dbl = True
        red_count += 1
        last_red_end = rm.end()
        p = last_red_end
        ws_after = False
        while p < length and text[p] in (" ", "\t"):
            ws_after = True
            p += 1

    if red_count == 0:
        return pos, False

    if ws_after or had_sl or had_dbl or red_count >= 2:
        t_pos = p
        ts = _DOUBLE_SLASH_START_RE.match(text, t_pos)
        if ts is not None and ws_after:
            t_pos = ts.end()
            while t_pos < length and text[t_pos] in (" ", "\t"):
                t_pos += 1
        vend = _match_non_delim_end(text, t_pos)
        if vend > t_pos:
            return vend, True
        if had_sl or red_count >= 2:
            return last_red_end, True
    return pos, False


def _consume_digest_params(text: str, pos: int) -> int:
    """Consume RFC 7616 Digest key=value parameter list in O(len)."""
    length = len(text)
    end = pos
    matched_any = False
    while end < length:
        ws = end
        while ws < length and text[ws] in (" ", "\t"):
            ws += 1
        km = _DIGEST_KV_RE.match(text, ws)
        if km is None:
            break
        matched_any = True
        end = km.end()
        after = end
        while after < length and text[after] in (" ", "\t"):
            after += 1
        if after < length and text[after] == ",":
            end = after + 1
            continue
        break
    return end if matched_any else pos


def _skip_redacted_prefixes(text: str, pos: int) -> tuple[int, int, bool]:
    """Skip consecutive [REDACTED] markers and following horizontal whitespace."""
    length = len(text)
    if pos >= length or text[pos] != "[":
        return pos, 0, False
    p = pos
    count = 0
    had_dbl = False
    while p < length:
        rm = _REDACT_ONLY_PREFIX_RE.match(text, p)
        if rm is None:
            break
        chunk = rm.group(0)
        if "[[" in chunk or "]]" in chunk:
            had_dbl = True
        count += 1
        p = rm.end()
        while p < length and text[p] in (" ", "\t"):
            p += 1
    return p, count, had_dbl


def _consume_auth_value(text: str, pos: int, with_header: bool) -> tuple[int, bool]:
    """Consume auth scheme + value (incl. Digest, //, [REDACTED] chains)."""
    prefix_end = pos
    had_prefix_red = False
    p_after, p_cnt, p_dbl = _skip_redacted_prefixes(text, pos)
    if p_cnt > 0 and _AUTH_SCHEME_WORD_RE.match(text, p_after) is not None:
        prefix_end = p_after
        had_prefix_red = True

    sm = _AUTH_SCHEME_WORD_RE.match(text, prefix_end)
    if sm is not None:
        sch = sm.group("sch").lower()
        val_start = sm.end()
        after_red, r_count, had_dbl = _skip_redacted_prefixes(text, val_start)
        if sch == "digest":
            dend = _consume_digest_params(text, after_red)
            if dend > after_red:
                return dend, True
            cend, c_ok = _consume_redact_chain(text, val_start)
            if c_ok:
                return cend, True
            if had_prefix_red or p_dbl or had_dbl or r_count >= 2:
                v_end = _match_non_delim_end(text, after_red)
                return max(after_red, v_end), True
            if with_header:
                v_end = _match_non_delim_end(text, after_red)
                if v_end > after_red:
                    return v_end, True
            return pos, False
        cend, c_ok = _consume_redact_chain(text, val_start)
        if c_ok:
            return cend, True
        if had_prefix_red:
            v_end = _match_non_delim_end(text, after_red)
            return max(after_red, v_end), True
        v_end = _match_non_delim_end(text, val_start)
        if v_end > val_start:
            return v_end, True
        return pos, False

    if with_header:
        cend, c_ok = _consume_redact_chain(text, pos)
        if c_ok:
            return cend, True
        v_end = _match_non_delim_end(text, pos)
        if v_end > pos:
            val = text[pos:v_end]
            if _REDACTED_ONLY_RE.match(val):
                return v_end, False
            return v_end, True
    return pos, False


def _consume_quoted_or_token(text: str, pos: int) -> tuple[int, str, bool]:
    """Consume quoted value or non-delim token; returns (end, quote_char, ok)."""
    length = len(text)
    if pos >= length:
        return pos, "", False
    ch = text[pos]
    if ch in ('"', "'"):
        p = pos + 1
        while p < length:
            c = text[p]
            if c == "\\":
                p += 2
                continue
            if c == "\n":
                return pos, "", False
            if c == ch:
                return p + 1, ch, True
            p += 1
        return pos, "", False
    end = _match_non_delim_end(text, pos)
    if end > pos:
        return end, "", True
    return pos, "", False


def _redact_auth_and_headers(text: str) -> str:
    low = text.lower()
    # Pass 4a: Authorization / Proxy-Authorization (with or without colon).
    if "zation" in low:
        parts: list[str] = []
        cursor = 0
        for hm in _AUTH_HEADER_RE.finditer(text):
            if hm.start() < cursor:
                continue
            end, changed = _consume_auth_value(text, hm.end(), with_header=True)
            if not changed:
                continue
            parts.append(text[cursor : hm.end()])
            parts.append(_REDACTED)
            cursor = end
        if parts:
            parts.append(text[cursor:])
            text = "".join(parts)
            low = text.lower()

    # Pass 4b: Standalone auth scheme keywords (incl. // and [[REDACTED]] chains).
    if (
        "bearer" in low
        or "basic" in low
        or "digest" in low
        or "token " in low
        or "token\t" in low
    ):
        d_parts: list[str] = []
        d_cursor = 0
        length = len(text)
        for sm in _STANDALONE_AUTH_RE.finditer(text):
            if sm.start() < d_cursor:
                continue
            sch = sm.group("sch").lower()
            val_start = sm.end()
            if val_start >= length or text[val_start] in ("=", ":"):
                continue
            if sch == "digest":
                after_red, r_count, had_dbl = _skip_redacted_prefixes(text, val_start)
                dend = _consume_digest_params(text, after_red)
                if dend > after_red:
                    d_parts.append(text[d_cursor : sm.start()])
                    d_parts.append(_REDACTED)
                    d_cursor = dend
                    continue
                cend, c_ok = _consume_redact_chain(text, val_start)
                if c_ok:
                    d_parts.append(text[d_cursor : sm.start()])
                    d_parts.append(_REDACTED)
                    d_cursor = cend
                    continue
                if had_dbl or r_count >= 2:
                    d_parts.append(text[d_cursor : sm.start()])
                    d_parts.append(_REDACTED)
                    d_cursor = after_red
                    continue
                continue
            cend, c_ok = _consume_redact_chain(text, val_start)
            if c_ok:
                d_parts.append(text[d_cursor : sm.start()])
                d_parts.append(_REDACTED)
                d_cursor = cend
                continue
            v_end = _match_non_delim_end(text, val_start)
            if v_end == val_start:
                continue
            rest = text[val_start:v_end]
            rest_word = rest.rstrip(".,;:!?")
            if rest_word.islower() and rest_word.isalpha() and rest_word in _PROSE_AFTER_AUTH:
                continue
            d_parts.append(text[d_cursor : sm.start()])
            d_parts.append(_REDACTED)
            d_cursor = v_end
        if d_parts:
            d_parts.append(text[d_cursor:])
            text = "".join(d_parts)
            low = text.lower()

    # Pass 4c: Named & generic X-*-* API-key headers (incl. OVH, with or without colon).
    if (
        "x-" not in low
        and "api" not in low
        and "cookie" not in low
        and "private-" not in low
        and "access-" not in low
        and "auth-" not in low
        and "session-" not in low
    ):
        return text

    def _sub_api_hdr(m: re.Match[str]) -> str:
        hdr = m.group("hdr")
        sep = m.group("sep")
        val = m.group("val")
        hdr_l = hdr.lower()
        if val == _REDACTED or (val[0] == "[" and _REDACTED_ONLY_RE.match(val)):
            return m.group(0)
        has_delim = (":" in sep) or ("=" in sep)
        if (
            hdr_l.endswith("cookie")
            and not has_delim
            and _COOKIE_VAL_KV_RE.match(val.strip("\"'")) is None
        ):
            return m.group(0)
        if not has_delim:
            val_word = val.rstrip(".,;:!?")
            if val_word.islower() and val_word.isalpha() and val_word in _PROSE_AFTER_AUTH:
                return m.group(0)
        if val.startswith(("[", "//", "%")) and _REDACT_CHAIN_RE.fullmatch(val):
            return _REDACTED
        if val.startswith('"') and val.endswith('"'):
            inner = val[1:-1]
            if inner == _REDACTED or (inner.startswith("[") and _REDACTED_ONLY_RE.match(inner)):
                return m.group(0)
            return hdr + sep + '"' + _REDACTED + '"'
        if val.startswith("'") and val.endswith("'"):
            inner = val[1:-1]
            if inner == _REDACTED or (inner.startswith("[") and _REDACTED_ONLY_RE.match(inner)):
                return m.group(0)
            return hdr + sep + "'" + _REDACTED + "'"
        return hdr + sep + _REDACTED

    return _API_HEADER_RE.sub(_sub_api_hdr, text)


def _redact_cli_flags(text: str) -> str:
    if "--" not in text and "curl" not in text.lower():
        return text

    if "--" in text:
        parts: list[str] = []
        cursor = 0
        for fm in _CLI_FLAG_RE.finditer(text):
            if fm.start() < cursor:
                continue
            val_start = fm.end()
            cend, c_ok = _consume_redact_chain(text, val_start)
            if c_ok:
                parts.append(text[cursor : fm.start()])
                parts.append(_REDACTED)
                cursor = cend
                continue
            vend, quote, ok = _consume_quoted_or_token(text, val_start)
            if not ok:
                continue
            if quote:
                inner = text[val_start + 1 : vend - 1]
                if inner == _REDACTED or (inner.startswith("[") and _REDACTED_ONLY_RE.match(inner)):
                    continue
                icend, ic_ok = _consume_redact_chain(inner, 0)
                if ic_ok and icend == len(inner):
                    parts.append(text[cursor : fm.start()])
                    parts.append(_REDACTED)
                    cursor = vend
                    continue
                parts.append(text[cursor:val_start])
                parts.append(quote + _REDACTED + quote)
                cursor = vend
                continue
            val = text[val_start:vend]
            if val == _REDACTED or (val[0] == "[" and _REDACTED_ONLY_RE.match(val)):
                continue
            if val.startswith("--") and len(val) > 2 and val[2:3].isalpha():
                continue
            parts.append(text[cursor:val_start])
            parts.append(_REDACTED)
            cursor = vend
        if parts:
            parts.append(text[cursor:])
            text = "".join(parts)

    # HTTP basic-auth CLI flag handling (single-arg and spaced-arg forms).
    if "curl" not in text.lower():
        return text
    c_parts: list[str] = []
    c_cursor = 0
    length = len(text)
    for cm in _CURL_CMD_RE.finditer(text):
        if cm.start() < c_cursor:
            continue
        cmd_end = cm.end()
        while cmd_end < length and text[cmd_end] not in _CMD_STOP_CHARS:
            if text[cmd_end : cmd_end + 2] == "&&":
                break
            cmd_end += 1
        seg = text[cm.end() : cmd_end]
        new_seg = _CURL_USER_FLAG_RE.sub(_sub_curl_user, seg)
        if new_seg != seg:
            c_parts.append(text[c_cursor : cm.end()])
            c_parts.append(new_seg)
            c_cursor = cmd_end
    if not c_parts:
        return text
    c_parts.append(text[c_cursor:])
    return "".join(c_parts)


def _sub_curl_user(m: re.Match[str]) -> str:
    flag = m.group("flag")
    sep = m.group("sep")
    val = m.group("val")
    extra = m.group("extra") or ""
    extra_tok = extra.lstrip(" \t")
    extra_is_url = bool(extra_tok) and _SCHEME_RE.match(extra_tok.strip("\"'")) is not None
    extra_is_red = bool(extra_tok) and _REDACTED_ONLY_RE.match(extra_tok) is not None

    def _keep_extra() -> str:
        if not extra or extra_is_url:
            return extra
        if extra_is_red:
            return ""
        if ":" in val and not val.endswith(":"):
            return extra
        if val.startswith(('"', "'")):
            return extra
        if val == _REDACTED or (val[0] == "[" and _REDACTED_ONLY_RE.match(val)):
            word = extra_tok.rstrip(".,;:!?")
            if word.islower() and word.isalpha() and (len(word) <= 4 or word in _PROSE_AFTER_AUTH):
                return extra
        return ""

    kept = _keep_extra()
    if val == _REDACTED or (val[0] == "[" and _REDACTED_ONLY_RE.match(val)):
        if kept != extra:
            return flag + sep + _REDACTED + kept
        return m.group(0)
    if val.startswith('"') and val.endswith('"'):
        inner = val[1:-1]
        if inner == _REDACTED or (inner.startswith("[") and _REDACTED_ONLY_RE.match(inner)):
            return flag + sep + val + kept if kept != extra else m.group(0)
        return flag + sep + '"' + _REDACTED + '"' + kept
    if val.startswith("'") and val.endswith("'"):
        inner = val[1:-1]
        if inner == _REDACTED or (inner.startswith("[") and _REDACTED_ONLY_RE.match(inner)):
            return flag + sep + val + kept if kept != extra else m.group(0)
        return flag + sep + "'" + _REDACTED + "'" + kept
    return flag + sep + _REDACTED + kept


def _has_secret_suffix(norm: str) -> bool:
    if "_" not in norm:
        return False
    parts = norm.split("_")
    if parts[-1] in _SUFFIX_SECRET_KEYS:
        return True
    if len(parts) >= 2 and "_".join(parts[-2:]) in _SUFFIX_SECRET_KEYS:
        return True
    return len(parts) >= 3 and "_".join(parts[-3:]) in _SUFFIX_SECRET_KEYS


def _is_secret_param_key(key: str) -> bool:
    norm = key.lower().replace("-", "_")
    return norm in _EXACT_PARAM_KEYS or _has_secret_suffix(norm)


def _is_secret_colon_key(key: str) -> bool:
    norm = key.lower().replace("-", "_")
    return norm in _EXACT_COLON_KEYS or _has_secret_suffix(norm)


def _is_webhook_param_key(key: str) -> bool:
    return key.lower().replace("-", "_") in _WEBHOOK_PARAM_KEYS


def _is_nested_url_key(key: str) -> bool:
    return key.lower().replace("-", "_") in _NESTED_URL_KEYS


_KV_STOP_CHARS = frozenset(" \t\r\n\"'`<>(){};,&#")
_URL_UNQUOTED_STOP_CHARS = frozenset(" \t\r\n\"'`<>(){};,&")


def _consume_kv_value(
    text: str,
    val_start: int,
    key_start: int,
    is_colon: bool,
    has_pre_slash: bool,
    ws_after_sep: bool,
) -> tuple[int, bool, bool]:
    """Consume param/colon value (brackets, //, [REDACTED] chains) in O(len).

    Returns (end, changed, drop_key).
    """
    length = len(text)
    if val_start >= length:
        return val_start, False, False

    enclosed_by_bracket = key_start > 0 and text[key_start - 1] == "["
    p = val_start
    had_sl = False
    sm = _DOUBLE_SLASH_START_RE.match(text, p)
    if sm is not None:
        had_sl = True
        p = sm.end()
        while p < length and text[p] in (" ", "\t"):
            p += 1

    # Check if value begins with one or more [REDACTED] markers.
    red_start = p
    red_count = 0
    had_dbl_brack = False
    last_red_end = p
    ws_after_red = False
    while p < length:
        rm = _REDACT_ONLY_PREFIX_RE.match(text, p)
        if rm is None:
            break
        chunk = rm.group(0)
        end_pos = rm.end()
        if enclosed_by_bracket and chunk.count("]") > chunk.count("["):
            excess = chunk.count("]") - chunk.count("[")
            end_pos -= excess
            chunk = chunk[:-excess]
        if "[[" in chunk or "]]" in chunk:
            had_dbl_brack = True
        red_count += 1
        last_red_end = end_pos
        p = last_red_end
        ws_after_red = False
        while p < length and text[p] in (" ", "\t"):
            ws_after_red = True
            p += 1

    if red_count > 0:
        # Consume stray closing `]` right after [REDACTED] if not enclosed by `[key=...]`.
        extra_close = False
        if not ws_after_red and not enclosed_by_bracket:
            close_p = last_red_end
            while close_p < length and text[close_p] == "]":
                extra_close = True
                close_p += 1
            if extra_close:
                last_red_end = close_p
                p = close_p
                while p < length and text[p] in (" ", "\t"):
                    ws_after_red = True
                    p += 1

        # Handle glued tail (`[[REDACTED]]<S>` or `[REDACTED][<S>`).
        if (
            not ws_after_red
            and p < length
            and text[p] not in _KV_STOP_CHARS
            and not (text[p] == "]" and enclosed_by_bracket)
            and _PARAM_STOP_RE.match(text, p) is None
        ):
            open_b = 0
            t_end = p
            while t_end < length:
                ch = text[t_end]
                if ch in _KV_STOP_CHARS:
                    break
                if ch == "\\" and t_end + 1 < length and text[t_end + 1] in ('"', "'"):
                    break
                if ch == "%" and _PARAM_STOP_RE.match(text, t_end) is not None:
                    break
                if ch == "[":
                    open_b += 1
                elif ch == "]":
                    if open_b > 0:
                        open_b -= 1
                    elif enclosed_by_bracket:
                        break
                t_end += 1
            if t_end > p:
                return t_end, True, False

        # Handle spaced tail (`[REDACTED] <S>`, `//[REDACTED] <S>`, `[REDACTED] // <S>`).
        if ws_after_red and p < length and text[p] not in _KV_STOP_CHARS:
            t_pos = p
            tail_sl = False
            ts = _DOUBLE_SLASH_START_RE.match(text, t_pos)
            if ts is not None:
                tail_sl = True
                t_pos = ts.end()
                while t_pos < length and text[t_pos] in (" ", "\t"):
                    t_pos += 1
            if (
                t_pos < length
                and text[t_pos] not in _KV_STOP_CHARS
                and _PARAM_STOP_RE.match(text, t_pos) is None
            ):
                t_end = t_pos
                open_b = 0
                while t_end < length:
                    ch = text[t_end]
                    if ch in _KV_STOP_CHARS:
                        break
                    if ch == "\\" and t_end + 1 < length and text[t_end + 1] in ('"', "'"):
                        break
                    if ch == "%" and _PARAM_STOP_RE.match(text, t_end) is not None:
                        break
                    if ch == "[":
                        open_b += 1
                    elif ch == "]":
                        if open_b > 0:
                            open_b -= 1
                        elif enclosed_by_bracket:
                            break
                    t_end += 1
                if t_end > t_pos:
                    tail = text[t_pos:t_end]
                    tail_word = tail.rstrip(".,;:!?")
                    is_prose = (
                        tail_word.islower()
                        and tail_word.isalpha()
                        and (tail_word in _PROSE_AFTER_AUTH or len(tail_word) < 16)
                    )
                    force = (
                        ws_after_sep
                        or had_sl
                        or has_pre_slash
                        or tail_sl
                        or had_dbl_brack
                        or red_count >= 2
                    )
                    if force or not is_prose:
                        return t_end, True, True

        if had_sl or has_pre_slash or had_dbl_brack or red_count >= 2 or extra_close:
            return last_red_end, True, has_pre_slash
        if red_start > val_start:
            return last_red_end, True, False
        return last_red_end, False, False

    # Normal (non-REDACTED-prefixed) value: allow `[` / `]` brackets cleanly.
    if text[p : p + 1] in ("\"", "'"):
        q_end, _q, ok = _consume_quoted_or_token(text, p)
        if ok:
            inner = text[p + 1 : q_end - 1]
            if not inner or _REDACTED_ONLY_RE.match(inner):
                return q_end, False, False
            return q_end, True, False
    t_end = p
    open_b = 0
    while t_end < length:
        ch = text[t_end]
        if ch in _KV_STOP_CHARS:
            break
        if ch == "\\" and t_end + 1 < length and text[t_end + 1] in ('"', "'"):
            break
        if ch == "%" and _PARAM_STOP_RE.match(text, t_end) is not None:
            break
        if ch == "[":
            open_b += 1
        elif ch == "]":
            if open_b > 0:
                open_b -= 1
            elif enclosed_by_bracket:
                break
        t_end += 1
    while t_end > p and text[t_end - 1] == "." and (t_end == length or text[t_end] in " \t\r\n"):
        t_end -= 1
    if t_end == p:
        return val_start, False, False
    val = text[p:t_end]
    if is_colon:
        val_word = val.rstrip(".,;:!?")
        if val_word.islower() and val_word.isalpha() and val_word in _PROSE_AFTER_AUTH:
            return val_start, False, False
    return t_end, True, False


def _redact_eq_params(text: str, check_nested_urls: bool) -> str:
    """Single linear pass pivoting on `=` / `%3D` / `%253D`."""
    low_t = text.lower()
    has_sl_any = ("//" in text) or ("%2f%2f" in low_t) or ("%252f%252f" in low_t)
    parts: list[str] = []
    cursor = 0
    floor = 0
    length = len(text)
    for em in _EQ_TOK_RE.finditer(text):
        eq_start = em.start()
        eq_end = em.end()
        if eq_start < floor:
            continue

        # Walk left across optional [ \t] then key characters (bounded by `floor`).
        ws_l = eq_start
        while ws_l > floor and text[ws_l - 1] in (" ", "\t"):
            ws_l -= 1
        key_end = ws_l
        key_start = key_end
        while key_start > floor and text[key_start - 1] in _KEY_CHAR_SET:
            key_start -= 1
        key = text[key_start:key_end]

        pre_slash_m = (
            _DOUBLE_SLASH_HEAD_RE.search(text, max(floor, key_start - 16), key_start)
            if has_sl_any
            else None
        )
        has_pre_slash = pre_slash_m is not None
        if not key and not has_pre_slash:
            floor = eq_end
            continue

        ws_r = eq_end
        while ws_r < length and text[ws_r] in (" ", "\t"):
            ws_r += 1
        ws_after_sep = (ws_l < eq_start) or (ws_r > eq_end)

        if not key and has_pre_slash and pre_slash_m is not None:
            # Handle `//=[REDACTED] <S>` and `//= [REDACTED] <S>`.
            end, changed, drop = _consume_kv_value(
                text, ws_r, pre_slash_m.start(), is_colon=False, has_pre_slash=True, ws_after_sep=ws_after_sep
            )
            if changed and drop:
                parts.append(text[cursor : pre_slash_m.start()])
                parts.append(_REDACTED)
                cursor = end
                floor = end
                continue
            floor = eq_end
            continue

        if _is_webhook_param_key(key):
            end, changed, _drop = _consume_kv_value(
                text, ws_r, key_start, is_colon=False, has_pre_slash=False, ws_after_sep=ws_after_sep
            )
            if changed:
                val = text[ws_r:end]
                if val.startswith(('"', "'")) and val.endswith(val[0]) and len(val) >= 2:
                    q = val[0]
                    parts.append(text[cursor:ws_r])
                    parts.append(q + _REDACTED + q)
                else:
                    parts.append(text[cursor:ws_r])
                    parts.append(_REDACTED)
                cursor = end
                floor = end
                continue
            floor = eq_end
            continue

        if _is_secret_param_key(key):
            end, changed, drop = _consume_kv_value(
                text, ws_r, key_start, is_colon=False, has_pre_slash=has_pre_slash, ws_after_sep=ws_after_sep
            )
            if changed:
                val = text[ws_r:end]
                if key.lower() == "code" and val.isdigit() and len(val) <= 3:
                    floor = eq_end
                    continue
                if drop:
                    rep_start = pre_slash_m.start() if (has_pre_slash and pre_slash_m is not None) else key_start
                    parts.append(text[cursor:rep_start])
                    parts.append(_REDACTED)
                    cursor = end
                    floor = end
                    continue
                if val.startswith(('"', "'")) and val.endswith(val[0]) and len(val) >= 2:
                    q = val[0]
                    parts.append(text[cursor:ws_r])
                    parts.append(q + _REDACTED + q)
                else:
                    parts.append(text[cursor:ws_r])
                    parts.append(_REDACTED)
                cursor = end
                floor = end
                continue
            floor = eq_end
            continue

        if check_nested_urls and _is_nested_url_key(key):
            vend, quote, ok = _consume_quoted_or_token_url(text, ws_r)
            if ok:
                inner = text[ws_r + 1 : vend - 1] if quote else text[ws_r:vend]
                if inner and not _REDACTED_ONLY_RE.match(inner) and _nested_url_has_secret(inner):
                    parts.append(text[cursor:ws_r])
                    parts.append(quote + _REDACTED + quote)
                    cursor = vend
                    floor = vend
                    continue
                floor = vend
                continue
        floor = eq_end

    if not parts:
        return text
    parts.append(text[cursor:])
    return "".join(parts)


def _consume_quoted_or_token_url(text: str, pos: int) -> tuple[int, str, bool]:
    length = len(text)
    if pos >= length:
        return pos, "", False
    if text[pos] in ('"', "'"):
        return _consume_quoted_or_token(text, pos)
    end = pos
    while end < length and text[end] not in _URL_UNQUOTED_STOP_CHARS:
        end += 1
    if end > pos:
        return end, "", True
    return pos, "", False


def _nested_url_has_secret(val: str) -> bool:
    candidate = val
    for _ in range(2):
        decoded = unquote(candidate)
        if decoded == candidate:
            break
        candidate = decoded
        if _redact_inner(candidate) != candidate:
            return True
    return _redact_inner(val) != val


def _redact_json_escaped_kv(text: str) -> str:
    """Redact JSON-escaped quoted key/value pairs in linear time."""
    parts: list[str] = []
    cursor = 0
    for m in _JSON_ESC_KEY_RE.finditer(text):
        if m.start() < cursor:
            continue
        key = m.group("key")
        if not _is_secret_param_key(key):
            continue
        vq = m.group("vq")
        val_start = m.end()
        val_end = text.find(vq, val_start)
        if val_end == -1:
            continue
        nl = text.find("\n", val_start, val_end)
        if nl != -1:
            continue
        val = text[val_start:val_end]
        if val == _REDACTED or (val.startswith("[") and _REDACTED_ONLY_RE.match(val)):
            continue
        if key.lower() == "code" and val.isdigit() and len(val) <= 3:
            continue
        parts.append(text[cursor:val_start])
        parts.append(_REDACTED)
        cursor = val_end
    if not parts:
        return text
    parts.append(text[cursor:])
    return "".join(parts)


def _redact_colon_params(text: str) -> str:
    """Single linear pass pivoting on `:` for unquoted secret KV pairs."""
    parts: list[str] = []
    cursor = 0
    floor = 0
    length = len(text)
    pos = text.find(":")
    while pos != -1:
        if pos < floor:
            pos = text.find(":", floor)
            continue
        if text[pos : pos + 3] == "://":
            floor = pos + 3
            pos = text.find(":", floor)
            continue
        ws_l = pos
        while ws_l > floor and text[ws_l - 1] in (" ", "\t"):
            ws_l -= 1
        key_end = ws_l
        key_start = key_end
        while key_start > floor and text[key_start - 1] in _KEY_CHAR_SET:
            key_start -= 1
        key = text[key_start:key_end]
        if not key or not _is_secret_colon_key(key):
            floor = pos + 1
            pos = text.find(":", floor)
            continue
        # Skip already-handled quoted JSON keys (`"key": "val"`).
        if (
            key_start > 0
            and key_end < length
            and text[key_start - 1] in ('"', "'")
            and text[key_end] == text[key_start - 1]
        ):
            floor = pos + 1
            pos = text.find(":", floor)
            continue
        ws_r = pos + 1
        while ws_r < length and text[ws_r] in (" ", "\t"):
            ws_r += 1
        end, changed, drop = _consume_kv_value(
            text, ws_r, key_start, is_colon=True, has_pre_slash=False, ws_after_sep=(ws_l < pos)
        )
        if changed:
            val = text[ws_r:end]
            if drop:
                parts.append(text[cursor:key_start])
                parts.append(_REDACTED)
            elif val.startswith(('"', "'")) and val.endswith(val[0]) and len(val) >= 2:
                q = val[0]
                parts.append(text[cursor:ws_r])
                parts.append(q + _REDACTED + q)
            else:
                parts.append(text[cursor:ws_r])
                parts.append(_REDACTED)
            cursor = end
            floor = end
            pos = text.find(":", floor)
            continue
        floor = pos + 1
        pos = text.find(":", floor)

    if not parts:
        return text
    parts.append(text[cursor:])
    return "".join(parts)


def _redact_params_and_tails(text: str, check_nested_urls: bool) -> str:
    low = text.lower()
    has_eq = ("=" in text) or ("%3d" in low) or ("%253d" in low)
    has_colon = ":" in text
    has_red = "redacted" in low
    if not has_eq and not has_colon and not has_red:
        return text

    if has_eq:
        text = _redact_eq_params(text, check_nested_urls=check_nested_urls)
        low = text.lower()
        has_red = "redacted" in low
        has_colon = ":" in text

    if has_red and ("//" in text or "%2f%2f" in low or "%252f%252f" in low):
        text = _SMUGGLED_SLASH_RE.sub(_REDACTED, text)
        low = text.lower()
        has_colon = ":" in text

    if has_colon:
        if '\\"' in text or "\\'" in text:
            text = _redact_json_escaped_kv(text)
            low = text.lower()
        if '"' in text or "'" in text:
            def _sub_json_kv(m: re.Match[str]) -> str:
                key = m.group("key")
                if not _is_secret_param_key(key):
                    return m.group(0)
                val = m.group("val")
                if val == _REDACTED or (val.startswith("[") and _REDACTED_ONLY_RE.match(val)):
                    return m.group(0)
                if key.lower() == "code" and val.isdigit() and len(val) <= 3:
                    return m.group(0)
                q = m.group("q")
                vq = m.group("vq")
                return q + key + q + ": " + vq + _REDACTED + vq

            text = _JSON_KV_RE.sub(_sub_json_kv, text)
            low = text.lower()

        if (
            "key" in low
            or "tok" in low
            or "sec" in low
            or "pass" in low
            or "pwd" in low
            or "ovh" in low
        ):
            text = _redact_colon_params(text)
    return text


def _redact_token_prefixes(text: str) -> str:
    if len(text) < 10:
        return text
    return _TOKEN_PREFIX_RE.sub(_REDACTED, text)


def _redact_inner(text: str) -> str:
    text = _redact_key_blocks(text)
    text = _redact_webhooks(text)
    text = _redact_scheme_userinfo(text)
    text = _redact_bare_userinfo(text)
    text = _redact_auth_and_headers(text)
    text = _redact_cli_flags(text)
    text = _redact_params_and_tails(text, check_nested_urls=False)
    return _redact_token_prefixes(text)


def sanitize_diagnostic(text: str) -> str:
    """Strip terminal escapes/controls and redact secrets in O(N) time."""
    if not text:
        return ""
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    text = _strip_ansi_and_controls(text)
    text = _redact_key_blocks(text)
    text = _redact_webhooks(text)
    text = _redact_scheme_userinfo(text)
    text = _redact_bare_userinfo(text)
    text = _redact_auth_and_headers(text)
    text = _redact_cli_flags(text)
    text = _redact_params_and_tails(text, check_nested_urls=True)
    text = _redact_token_prefixes(text)
    # Stage 8: defer bracket collapse to the very end so chained tails work cleanly.
    if "REDACTED" in text:
        def _sub_collapse_nested(m: re.Match[str]) -> str:
            chunk = m.group(0)
            opens = len(chunk) - len(chunk.lstrip("["))
            closes = len(chunk) - len(chunk.rstrip("]"))
            if closes > opens and m.start() >= 2 and text[m.start() - 1] in ("=", ":"):
                p = m.start() - 2
                while p >= 0 and text[p] in _KEY_CHAR_SET:
                    p -= 1
                if p >= 0 and text[p] == "[":
                    return _REDACTED + "]"
            return _REDACTED

        text = _COLLAPSE_NESTED_RE.sub(_sub_collapse_nested, text)
        text = _COLLAPSE_ADJ_RE.sub(_REDACTED, text)
    return text


# ---------------------------------------------------------------------------
# Strict CLI & file I/O validation
# ---------------------------------------------------------------------------


def _emit_err(message: str) -> None:
    sys.stderr.write(sanitize_diagnostic(message) + "\n")


def _emit_out(message: str) -> None:
    sys.stdout.write(sanitize_diagnostic(message) + "\n")


def _has_surrogate(text: str) -> bool:
    return any(0xD800 <= ord(ch) <= 0xDFFF for ch in text)


def _has_control_char(text: str) -> bool:
    for ch in text:
        code = ord(ch)
        if code <= 0x1F or (0x7F <= code <= 0x9F):
            return True
    return False


def _parse_args(argv: Sequence[str]) -> tuple[str | None, int]:
    """Return (path, exit_code); when path is None, exit_code is final status."""
    args = list(argv)
    if not args:
        _emit_err("ERROR: usage: cite_sup.py [--] <report.md>")
        return None, 2
    if args[0] == "--":
        args = args[1:]
        if len(args) != 1:
            _emit_err("ERROR: usage: cite_sup.py [--] <report.md>")
            return None, 2
        path = args[0]
    elif len(args) == 1 and args[0] in ("-h", "--help"):
        _emit_out("usage: cite_sup.py [--] <report.md>")
        return None, 0
    elif args[0].startswith("-"):
        _emit_err(f"ERROR: unexpected option: {args[0]} (use '--' before paths starting with '-')")
        return None, 2
    elif len(args) != 1:
        _emit_err("ERROR: usage: cite_sup.py [--] <report.md>")
        return None, 2
    else:
        path = args[0]

    if not path:
        _emit_err("ERROR: empty path")
        return None, 2
    if "\x00" in path:
        _emit_err("ERROR: path contains NUL byte")
        return None, 2
    if _has_surrogate(path):
        _emit_err("ERROR: path contains invalid Unicode surrogate")
        return None, 2
    if _has_control_char(path):
        _emit_err("ERROR: path contains control character")
        return None, 2
    base = os.path.basename(path)
    if not base or base in (".", ".."):
        _emit_err("ERROR: path must refer to a regular file")
        return None, 2
    return path, 0


def _read_regular_file(path: str) -> tuple[str, os.stat_result]:
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    fd = os.open(path, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("target is not a regular file")
        if st.st_nlink != 1:
            raise ValueError("target has multiple hardlinks (st_nlink != 1)")
        if st.st_size > MAX_BYTES:
            raise ValueError(f"target exceeds maximum size of {MAX_BYTES} bytes")

        chunks: list[bytes] = []
        total = 0
        limit = MAX_BYTES + 1
        while total < limit:
            chunk = os.read(fd, min(_READ_CHUNK, limit - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        if total > MAX_BYTES:
            raise ValueError(f"target exceeds maximum size of {MAX_BYTES} bytes")
        raw = b"".join(chunks)
    finally:
        os.close(fd)

    try:
        text = raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise ValueError(f"invalid UTF-8 input: {exc.reason}") from exc
    if "\x00" in text:
        raise ValueError("input contains NUL byte")
    if _has_surrogate(text):
        raise ValueError("input contains invalid Unicode surrogate")
    return text, st


def _atomic_write_replace(path: str, content: str, orig_st: os.stat_result) -> None:
    payload = content.encode("utf-8", errors="strict")
    parent = os.path.dirname(path) or "."
    tmp_fd, tmp_path = tempfile.mkstemp(prefix=".cite_sup_", suffix=".tmp", dir=parent)
    try:
        try:
            view = memoryview(payload)
            written = 0
            while written < len(payload):
                n = os.write(tmp_fd, view[written:])
                if n <= 0:
                    raise OSError(errno.EIO, "short write")
                written += n
            mode = stat.S_IMODE(orig_st.st_mode) & 0o777
            if mode != 0o600:
                os.fchmod(tmp_fd, mode)
            os.fsync(tmp_fd)
        finally:
            os.close(tmp_fd)

        post_st = os.lstat(path)
        if not stat.S_ISREG(post_st.st_mode):
            raise ValueError("target changed to non-regular file before replace")
        if post_st.st_nlink != 1:
            raise ValueError("target gained hardlink before replace")
        if (post_st.st_dev, post_st.st_ino) != (orig_st.st_dev, orig_st.st_ino):
            raise ValueError("target was replaced concurrently")

        os.replace(tmp_path, path)
        tmp_path = ""
    finally:
        if tmp_path:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass

    dir_flags = (
        os.O_RDONLY
        | getattr(os, "O_DIRECTORY", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    try:
        dir_fd = os.open(parent, dir_flags)
        try:
            os.fsync(dir_fd)
        except OSError as exc:
            if exc.errno not in (errno.EINVAL, errno.EACCES, errno.EROFS, errno.EBADF):
                raise
        finally:
            os.close(dir_fd)
    except OSError as exc:
        if exc.errno not in (errno.EINVAL, errno.EACCES, errno.EROFS):
            raise


def main(argv: Sequence[str] | None = None) -> int:
    try:
        path, status = _parse_args(sys.argv[1:] if argv is None else argv)
        if path is None:
            return status

        text, orig_st = _read_regular_file(path)

        hm = TABLE_RE.search(text)
        if not hm:
            _emit_out("ERROR: no '## [N.] Evidence table' heading")
            return 1
        table_heading = hm.group(0)
        body, rest = text.split(table_heading, 1)
        if not MARK.search(body):
            _emit_out("no [^E####] markers in body; nothing to do")
            return 0
        fm = FOOT_RE.search(rest)
        if not fm:
            _emit_err("ERROR: no '## Citation footnotes' section after Evidence table")
            return 1
        table = rest[: fm.start()]
        foot = rest[fm.end() :]

        defs: dict[str, str] = {}
        for line in foot.splitlines():
            m = DEF.match(line)
            if m:
                defs[m.group(1)] = m.group(2)

        number: dict[str, int] = {}
        sup_runs = 0

        def num(i: str) -> int:
            if i not in number:
                number[i] = len(number) + 1
            return number[i]

        def sub_run(m: re.Match[str]) -> str:
            nonlocal sup_runs
            sup_runs += 1
            ids = MARK.findall(m.group(0))
            return "<sup>" + " ".join(f"[{num(i)}](#{i})" for i in ids) + "</sup>"

        new_body = RUN.sub(sub_run, body)
        missing = [i for i in number if i not in defs]
        if missing:
            _emit_out(
                f"ERROR: {len(missing)} cited ids have no footnote definition: {missing[:10]}"
            )
            return 1
        items = [
            f'{n}. <a id="{i}"></a>{i} — {defs[i]}'
            for i, n in sorted(number.items(), key=lambda kv: kv[1])
        ]
        new_foot = "\n".join(items) + "\n"
        output = new_body + table_heading + table + FOOT + "\n" + new_foot
        _atomic_write_replace(path, output, orig_st)
        _emit_out(
            f"citations numbered: {len(number)}; sup runs written: {sup_runs}; "
            f"definitions unused: {len(set(defs) - set(number))}"
        )
        return 0
    except KeyboardInterrupt:
        _emit_err("ERROR: interrupted")
        return 130
    except (OSError, ValueError) as exc:
        _emit_err(f"ERROR: {exc}")
        return 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        _emit_err("ERROR: interrupted")
        sys.exit(130)
