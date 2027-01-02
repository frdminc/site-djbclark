"""Shared linear-time diagnostic redactor and terminal/secret sanitizer.

Applies strictly linear O(N) stdlib-only passes:
1. Safe coercion (bytes/bytearray/memoryview/hostile __str__) and raw input cap.
2. ANSI/OSC/DCS/ESC/C1 stripping and Unicode/control normalization.
3. PEM/SSH/PPK private key redaction (preserving public keys).
4. High-signal token prefixes and webhook secret path segments (plain and JSON-escaped).
5. URL userinfo redaction (preserving emails, plain URLs, and IPv6 hosts).
6. Sensitive headers, CLI auth/header flags, KV/JSON secret assignments, and
   standalone Bearer/Basic (preserving placeholders for idempotency).
7. Optional single-line collapse and UTF-8 / ``[REDACTED]``-safe truncation.
"""

from __future__ import annotations

import base64
import re

DEFAULT_MAX_LEN = 512
REDACTED = "[REDACTED]"
_MAX_RAW_CHARS = 65_536
_RAW_TAIL_LOOKAHEAD = 4_096
_ELLIPSIS = "..."

__all__ = ["DEFAULT_MAX_LEN", "REDACTED", "sanitize_diagnostic"]

_HWS = r"[ \t\u00a0\u1680\u2000-\u200a\u202f\u205f\u3000]"
_SLASH = r"(?:\\{0,2}/)"

# Keep OSC/DCS before CSI (so unterminated OSC stops before \x1b[) and 2-byte ESC last.
_ANSI_RES: tuple[re.Pattern[str], ...] = (
    re.compile(r"\x1b\][^\x07\x9c\x1b\r\n]*(?:\x07|\x9c|\x1b\\|(?=\x1b|\r|\n|$))"),
    re.compile(r"\x1b[PX^_][^\x1b\x9c\r\n]*(?:\x1b\\|\x9c|(?=\x1b|\r|\n|$))"),
    re.compile(r"\x9d[^\x07\x9c\x1b\r\n]*(?:\x9c|\x07|\x1b\\|(?=\x1b|\r|\n|$))"),
    re.compile(r"[\x90\x98\x9e\x9f][^\x9c\x1b\r\n]*(?:\x9c|\x1b\\|(?=\x1b|\r|\n|$))"),
    re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]"),
    re.compile(r"\x9b[0-?]*[ -/]*[@-~]"),
    re.compile(r"\x1b\$[()*+][ -~]"),
    re.compile(r"\x1b\$[@AB]"),
    re.compile(r"\x1b[()*+\-./][ -~]"),
    re.compile(r"\x1b[@-Z\\-_]"),
)
_C1_ANSI_CHARS = ("\x1b", "\x90", "\x98", "\x9b", "\x9d", "\x9e", "\x9f")
_PRE_ANSI_TRANSLATE: dict[int, str | None] = {
    **{cp: "\n" for cp in (0x0D, 0x2028, 0x2029)},
    **dict.fromkeys(
        (*range(0x202A, 0x202F), *range(0x2066, 0x206A), 0x200E, 0x200F, 0x061C)
    ),
    **dict.fromkeys((*range(0x200B, 0x200E), 0x2060, 0xFEFF, 0x00AD, 0x034F, 0x180E)),
    **dict.fromkeys(range(0xD800, 0xE000)),
}
_CONTROL_TRANSLATE: dict[int, str | None] = dict.fromkeys(
    (*range(0x09), 0x0B, 0x0C, *range(0x0E, 0x20), 0x7F, *range(0x80, 0xA0))
)
_UNPRINTABLE_ERRORS = (
    ArithmeticError,
    AttributeError,
    BufferError,
    EOFError,
    LookupError,
    OSError,
    RuntimeError,
    TypeError,
    UnicodeError,
    ValueError,
)

# (literal substring guard, compiled regex, replacement)
_TOKEN_RULES: tuple[tuple[str, re.Pattern[str], str], ...] = (
    (
        "sk-",
        re.compile(
            r"(?<![A-Za-z0-9])sk-(?:proj|svcacct|admin|ant|or-v1|live|test)-[A-Za-z0-9_-]{12,}"
        ),
        REDACTED,
    ),
    (
        "sk-",
        re.compile(r"(?<![A-Za-z0-9])sk-(?!redacted\b)[A-Za-z0-9_-]{20,}"),
        REDACTED,
    ),
    ("gh", re.compile(r"(?<![A-Za-z0-9])gh[pousr]_[A-Za-z0-9_]{20,}"), REDACTED),
    (
        "github_pat_",
        re.compile(r"(?<![A-Za-z0-9])github_pat_[A-Za-z0-9_]{20,}"),
        REDACTED,
    ),
    ("AIza", re.compile(r"(?<![A-Za-z0-9])AIza[0-9A-Za-z_-]{20,}"), REDACTED),
    ("ya29.", re.compile(r"(?<![A-Za-z0-9])ya29\.[0-9A-Za-z._-]{20,}"), REDACTED),
    ("GOCSPX-", re.compile(r"(?<![A-Za-z0-9])GOCSPX-[0-9A-Za-z_-]{20,}"), REDACTED),
    (
        "IA",
        re.compile(r"(?<![A-Za-z0-9])(?:AKIA|ASIA)[0-9A-Z]{16}(?![0-9A-Z])"),
        REDACTED,
    ),
    ("xox", re.compile(r"(?<![A-Za-z0-9])xox[baprs]-[0-9A-Za-z-]{10,}"), REDACTED),
    (
        "_",
        re.compile(r"(?<![A-Za-z0-9])(?:rk|pk|sk)_(?:live|test)_[0-9A-Za-z]{16,}"),
        REDACTED,
    ),
    ("npm_", re.compile(r"(?<![A-Za-z0-9])npm_[A-Za-z0-9]{20,}"), REDACTED),
    ("pypi-", re.compile(r"(?<![A-Za-z0-9])pypi-[A-Za-z0-9_-]{20,}"), REDACTED),
    ("hf_", re.compile(r"(?<![A-Za-z0-9])hf_[A-Za-z0-9]{20,}"), REDACTED),
    (":AA", re.compile(r"(?<![0-9])[0-9]{8,11}:AA[A-Za-z0-9_-]{30,}"), REDACTED),
    (
        "services",
        re.compile(
            rf"(?P<p>{_SLASH}services{_SLASH})T[A-Z0-9]+{_SLASH}B[A-Z0-9]+{_SLASH}[A-Za-z0-9]+"
        ),
        rf"\g<p>{REDACTED}",
    ),
    (
        "webhooks",
        re.compile(
            rf"(?P<p>{_SLASH}(?:api{_SLASH}(?:v[0-9]+{_SLASH})?)?webhooks{_SLASH})[0-9]+{_SLASH}[A-Za-z0-9._-]+"
        ),
        rf"\g<p>{REDACTED}",
    ),
    (
        "hooks",
        re.compile(
            rf"(?P<p>{_SLASH}hooks{_SLASH}catch{_SLASH})[0-9]+{_SLASH}[A-Za-z0-9._-]+"
        ),
        rf"\g<p>{REDACTED}",
    ),
)
_B64URL_RE = re.compile(r"[A-Za-z0-9_-]+")
_B64URL_CHARS = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-"
)
_ASCII_ALNUM = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
)
_TRUNCATED_TOKEN_PREFIX_RE = re.compile(
    r"(?<![A-Za-z0-9])(?:sk-(?!redacted\b)|gh[pousr]_|github_pat_|AIza|ya29\.|GOCSPX-|AKIA|ASIA|xox[baprs]-|(?:rk|pk|sk)_(?:live|test)_|eyJ|npm_|pypi-|hf_)"
    r"|(?<![0-9])[0-9]{8,11}:AA"
    rf"|{_SLASH}services{_SLASH}T|{_SLASH}webhooks{_SLASH}|{_SLASH}hooks{_SLASH}catch{_SLASH}"
)
_URL_SCHEME_RE = re.compile(r"[A-Za-z][A-Za-z0-9+.-]{0,15}:(?://|\\/\\/|\\\\/\\\\/)")
_URL_AUTH_START_RE = re.compile(
    _URL_SCHEME_RE.pattern + r"""|(?:^|(?<=[\s="'(\[,]))//"""
)
_URL_AUTH_HARD_STOP = frozenset(" \t\r\n/?#\"'<>")
_URL_AUTH_SOFT_STOP = frozenset(",;)")
_PLACEHOLDERS = frozenset(
    {
        "",
        "[redacted]",
        "[redacted]...",
        "<redacted>",
        "***",
        "none",
        "null",
        "true",
        "false",
    }
)
_BEARER_PROSE = frozenset(
    {
        "token",
        "header",
        "auth",
        "authentication",
        "value",
        "required",
        "missing",
        "invalid",
        "expired",
    }
)
_ENV_PLACEHOLDER_RE = re.compile(r"\$\{[A-Za-z_][A-Za-z0-9_.-]*\}")
_AUTH_SCHEMES = frozenset(
    {
        "bearer",
        "basic",
        "token",
        "digest",
        "oauth",
        "apikey",
        "bot",
        "negotiate",
        "ntlm",
        "mac",
        "hoba",
        "mutual",
        "vapid",
        "aws4-hmac-sha256",
        "scram-sha-256",
        "scram-sha-1",
    }
)
_MULTI_TOKEN_AUTH_SCHEMES = frozenset({"digest", "oauth", "aws4-hmac-sha256"})
_MULTI_TOKEN_AUTH_STOP = frozenset("\n&")
_HEADER_NAMES = frozenset(
    {
        "proxy-authorization",
        "authorization",
        "set-cookie",
        "cookie",
        "x-api-key",
        "x-auth-token",
        "x-access-token",
        "private-token",
        "x-csrf-token",
        "x-session-token",
        "http.extraheader",
    }
)
_HEADER_RE = re.compile(
    r"(?P<name>proxy-authorization|authorization|set-cookie|cookie|x-api-key|x-auth-token|"
    r"x-access-token|private-token|x-csrf-token|x-session-token|http\.extraheader)"
    rf"""(?P<trail>\\"|["']?)(?P<sep>{_HWS}*[:=]{_HWS}*)""",
    re.IGNORECASE,
)
_CURL_SHORT_FLAGS = r"[sSLfkivgGNqI046]"
_CURL_USER_ATTACHED_FLAGS = r"[sSLfkiv046]"
_CLI_FLAG_RE = re.compile(
    rf"""(?<![A-Za-z0-9_-])(?P<flag>--oauth2-bearer|--token|--api-key|--api_key|--password|--secret|--auth|--bearer|--header|--user|(?-i:-{_CURL_SHORT_FLAGS}*u)|(?-i:-{_CURL_SHORT_FLAGS}*H))(?P<sep>\\",{_HWS}*|["'],{_HWS}*|{_HWS}*={_HWS}*|{_HWS}+)"""
    rf"""|(?<![A-Za-z0-9_-])(?P<short_h>(?-i:-{_CURL_SHORT_FLAGS}*H))(?=(?:\\?["']|[A-Za-z0-9_][A-Za-z0-9_-]*:))"""
    rf"""|(?<![A-Za-z0-9_'"-])(?P<short_uq>(?-i:-{_CURL_SHORT_FLAGS}*u))(?=\\?["'])"""
    rf"""|(?<![A-Za-z0-9_-])(?P<short_u>(?-i:-{_CURL_USER_ATTACHED_FLAGS}*u))(?![ \t\u00a0\u1680\u2000-\u200a\u202f\u205f\u3000\r\n="'-])(?!\\["'])""",
    re.IGNORECASE,
)
_BEARER_PREFIX_RE = re.compile(
    rf"(?<![A-Za-z0-9_-])(?P<prefix>Bearer(?:{_HWS}+token)?){_HWS}+", re.IGNORECASE
)
_BASIC_RE = re.compile(
    rf"(?<![A-Za-z0-9_-])(Basic){_HWS}+([A-Za-z0-9+/=_-]{{4,}})", re.IGNORECASE
)
_KV_SECRET_RE = re.compile(
    r"(?<![A-Za-z0-9])(?P<key>client_secret|clientsecret|private_key|privatekey|auth_token|authtoken|"
    r"refresh_token|refreshtoken|session_id|session_token|sessiontoken|signing_key|signingkey|"
    r"webhook_secret|webhooksecret|webhook_url|access_key|accesskey|secret_key|consumer_key|consumerkey|"
    r"dbpassword|api_key|api-key|x-api-key|ovh_application_key|ovh_application_secret|ovh_app_key|"
    r"ovh_consumer_key|ovh_consumer|ovh_application|ovh_signature|"
    rf"""passphrase|password|passwd|pwd|secret|token|apikey|cookie|credentials|credential|bearer)(?P<trail>\\"|["']?)(?P<sep>{_HWS}*[:=]{_HWS}*)""",
    re.IGNORECASE,
)
_WS_RE = re.compile(r"[ \t\r\n]+")
_UNQUOTED_STOP = frozenset(" \t\n&;,}])\"'")
_BEARER_STOP = _UNQUOTED_STOP | {"\\"}
_CLI_STOP = frozenset(" \t\n;)\"'")
_SHELL_WRAPPER_STOP = frozenset(" \t\n&;,}])")
_HEADER_CLI_STOP = frozenset(",\"'\r\n")
_NL_STOP = frozenset("\n")
_PPK_WS_STOP = frozenset(" \t\r\n\"',;}]")
_PPK_LINE_SPLIT_RE = re.compile(r"(\n|\\r\\n|\\n)")
_PPK_MARKER_RE = re.compile(r"Private-(?:Lines|MAC|Hash):", re.IGNORECASE)
_PPK_TRAILER_RE = re.compile(r"Private-(?:MAC|Hash):", re.IGNORECASE)
_PPK_LINES_TAG_RE = re.compile(r"Private-Lines:", re.IGNORECASE)


def _is_hws(ch: str) -> bool:
    return ch != "\n" and ch.isspace()


def _is_placeholder(raw: str) -> bool:
    s = raw.strip()
    return s.lower() in _PLACEHOLDERS or bool(_ENV_PLACEHOLDER_RE.fullmatch(s))


def _is_scheme_redacted(raw: str) -> bool:
    parts = raw.strip().split(None, 1)
    return (
        len(parts) == 2
        and parts[0].lower() in _AUTH_SCHEMES
        and _is_placeholder(parts[1])
    )


def _skip_hws(text: str, pos: int) -> int:
    n = len(text)
    while pos < n and _is_hws(text[pos]):
        pos += 1
    return pos


def _last_non_ws(text: str) -> int:
    i = len(text)
    while i > 0 and text[i - 1].isspace():
        i -= 1
    return i


def _ends_before_newline_content(text: str, val_end: int, last_non_ws: int) -> bool:
    nl = _skip_hws(text, val_end)
    return nl < len(text) and text[nl] == "\n" and nl < last_non_ws


def _coerce_and_cap(
    value: object, max_len: int | None, max_bytes: int | None
) -> tuple[str, bool]:
    if value is None:
        return "", False
    capped = max_len is not None or max_bytes is not None
    char_limit = _MAX_RAW_CHARS + _RAW_TAIL_LOOKAHEAD
    raw_limit = char_limit * 4
    raw_truncated = False
    if type(value) is str:
        text = value
    elif isinstance(value, (bytes, bytearray)):
        if capped and len(value) > raw_limit:
            raw = bytes(value[:raw_limit])
            raw_truncated = True
        else:
            raw = bytes(value)
        text = raw.decode("utf-8", errors="replace")
    elif isinstance(value, memoryview):
        try:
            if capped:
                if value.c_contiguous:
                    bview = value.cast("B")
                    if len(bview) > raw_limit:
                        raw = bview[:raw_limit].tobytes()
                        raw_truncated = True
                    else:
                        raw = bview.tobytes()
                elif value.ndim == 1 and value.itemsize > 0:
                    limit = (raw_limit + value.itemsize - 1) // value.itemsize
                    if len(value) > limit:
                        raw = value[:limit].tobytes()[:raw_limit]
                        raw_truncated = True
                    else:
                        raw = value.tobytes()[:raw_limit]
                        raw_truncated = value.nbytes > raw_limit
                elif value.nbytes > raw_limit:
                    return "<unprintable>", False
                else:
                    raw = value.tobytes()
            else:
                raw = value.tobytes()
        except _UNPRINTABLE_ERRORS:
            return "<unprintable>", False
        text = raw.decode("utf-8", errors="replace")
    else:
        try:
            coerced = str(value)
            text = coerced if type(coerced) is str else str.__str__(coerced)
        except Exception:  # noqa: BLE001 - hostile __str__ must never crash sanitization
            return "<unprintable>", False
    if capped and len(text) > char_limit:
        return text[:char_limit], True
    return text, raw_truncated


def _leading_quote(text: str, start: int) -> str:
    if start >= 2 and text[start - 2 : start] == r"\"":
        return r"\""
    if start > 0 and text[start - 1] in "\"'":
        return text[start - 1]
    return ""


def _match_open_quote(text: str, pos: int) -> tuple[str, int]:
    if pos < len(text) and text[pos] in "\"'":
        return text[pos], pos + 1
    if pos + 1 < len(text) and text[pos : pos + 2] == r"\"":
        return r"\"", pos + 2
    return "", pos


def _scan_quoted_end(text: str, start: int, quote: str) -> tuple[int, bool]:
    i, n = start, len(text)
    first_nl = -1
    if quote == r"\"":
        while i < n:
            if text[i] == "\n":
                if first_nl == -1:
                    first_nl = i
                i += 1
                continue
            if text[i] == "\\":
                j = i
                while j < n and text[j] == "\\":
                    j += 1
                if j < n and text[j] == '"':
                    bs = j - i
                    if bs % 4 == 1:
                        return j - 1, True
                    if bs % 2 == 0:
                        return j, False
                    i = j + 1
                    continue
                i = j
                continue
            if text[i] == '"':
                return i, False
            i += 1
        return (first_nl if first_nl != -1 else i), False
    while i < n:
        if text[i] == "\n":
            if first_nl == -1:
                first_nl = i
            i += 1
            continue
        if text[i] == "\\" and i + 1 < n:
            i += 2
            continue
        if text[i] == quote:
            return i, True
        i += 1
    return (first_nl if first_nl != -1 else i), False


def _scan_unquoted_end(
    text: str,
    start: int,
    stop: frozenset[str],
    *,
    allow_inner_quotes: bool = False,
) -> int:
    rlen, i, n = len(REDACTED), start, len(text)
    stop_hws = " " in stop
    bracket_depth = 0
    brace_depth = 0
    while i < n:
        ch = text[i]
        if ch == "[" and text[i : i + rlen].lower() == "[redacted]":
            i += rlen
            continue
        if ch == "$" and i + 1 < n and text[i + 1] == "{":
            m_env = _ENV_PLACEHOLDER_RE.match(text, i)
            if m_env is not None:
                i = m_env.end()
                continue
        if ch == "\n" and "\n" in stop:
            break
        if ch == "\\" and stop_hws and "\\" not in stop:
            j = i + 1
            while j < n and text[j] == "\\":
                j += 1
            if j < n and (j - i) % 2 == 1 and _is_hws(text[j]):
                i = j + 1
            else:
                i = j
            continue
        if ch == "[":
            bracket_depth += 1
        elif ch == "]":
            if bracket_depth > 0:
                bracket_depth -= 1
            elif "]" in stop:
                break
        elif ch == "{":
            brace_depth += 1
        elif ch == "}":
            if brace_depth > 0:
                brace_depth -= 1
            elif "}" in stop:
                break
        elif (
            bracket_depth == 0
            and brace_depth == 0
            and (ch in stop or (stop_hws and _is_hws(ch)))
        ):
            if allow_inner_quotes and ch in "\"'" and i + 1 < n:
                nxt = text[i + 1]
                nxt_stops = nxt in stop or (stop_hws and _is_hws(nxt))
                if not nxt_stops or nxt in "\"'":
                    i += 1
                    continue
            break
        i += 1
    return i


def _starts_shell_quote(
    text: str, pos: int, stop: frozenset[str], prev_quote: str = ""
) -> tuple[str, int]:
    if pos >= len(text) or text[pos] not in "\"'":
        return "", pos
    q = text[pos]
    if pos + 1 >= len(text):
        return "", pos
    nxt = text[pos + 1]
    if q != prev_quote and (
        nxt in _SHELL_WRAPPER_STOP or _is_hws(nxt) or nxt in stop - {"'", '"'}
    ):
        return "", pos
    return q, pos + 1


def _scan_shell_word(
    text: str, start: int, stop: frozenset[str]
) -> tuple[int, str, str, bool]:
    n = len(text)
    cur = start
    quote, q_start = _match_open_quote(text, cur)
    if quote:
        val_end, closed = _scan_quoted_end(text, q_start, quote)
        first_raw = text[q_start:val_end]
        cur = val_end + (len(quote) if closed else 0)
        if not closed or quote == r"\"" or cur >= n:
            return cur, quote, first_raw, False
        parts = [first_raw]
        prev_quote = quote
    else:
        seg_end = _scan_unquoted_end(text, cur, stop)
        first_raw = text[cur:seg_end]
        cur = seg_end
        if cur >= n:
            return cur, "", first_raw, False
        parts = [first_raw]
        prev_quote = ""

    multi = False
    while cur < n:
        nxt_q, nxt_q_start = _starts_shell_quote(text, cur, stop, prev_quote)
        if nxt_q:
            val_end, closed = _scan_quoted_end(text, nxt_q_start, nxt_q)
            parts.append(text[nxt_q_start:val_end])
            cur = val_end + (len(nxt_q) if closed else 0)
            multi = True
            prev_quote = nxt_q
            if not closed:
                break
            continue
        ch = text[cur]
        if ch in stop or ch in _SHELL_WRAPPER_STOP or _is_hws(ch) or ch in "\"'":
            break
        seg_end = _scan_unquoted_end(text, cur, stop)
        if seg_end <= cur:
            break
        parts.append(text[cur:seg_end])
        cur = seg_end
        multi = True
        prev_quote = ""

    if not multi:
        return cur, quote, first_raw, False
    return cur, "", "".join(parts), True


def _redact_jwts(text: str) -> str:
    if ".eyJ" not in text:
        return text
    n = len(text)
    out: list[str] = []
    emit_pos = 0
    search_pos = 0
    while (dot := text.find(".eyJ", search_pos)) != -1:
        seg1_start = dot
        while seg1_start > emit_pos and text[seg1_start - 1] in _B64URL_CHARS:
            seg1_start -= 1
        hdr_start = -1
        find_pos = seg1_start
        while (idx := text.find("eyJ", find_pos, dot)) != -1:
            if dot - idx < 11:
                break
            if idx == 0 or text[idx - 1] not in _ASCII_ALNUM:
                hdr_start = idx
                break
            find_pos = idx + 3
        if hdr_start == -1:
            search_pos = dot + 1
            continue
        m_pay = _B64URL_RE.match(text, dot + 1)
        if m_pay is None or m_pay.end() - (dot + 1) < 11:
            search_pos = dot + 1
            continue
        dot2 = m_pay.end()
        if dot2 >= n or text[dot2] != ".":
            search_pos = dot + 1
            continue
        m_sig = _B64URL_RE.match(text, dot2 + 1)
        if m_sig is None or m_sig.end() - (dot2 + 1) < 8:
            search_pos = dot + 1
            continue
        out.extend((text[emit_pos:hdr_start], REDACTED))
        emit_pos = m_sig.end()
        search_pos = emit_pos
    if emit_pos == 0:
        return text
    out.append(text[emit_pos:])
    return "".join(out)


def _scan_unquoted_header(text: str, start: int, *, stop_at_quotes: bool = True) -> int:
    i, n = start, len(text)
    stops = _HEADER_CLI_STOP if stop_at_quotes else _NL_STOP
    while i < n:
        ch = text[i]
        if ch in stops:
            break
        if _is_hws(ch):
            j = _skip_hws(text, i)
            if (
                j + 1 < n
                and text[j] == "-"
                and (text[j + 1].isalpha() or text[j + 1] == "-")
            ):
                break
            i = j
            continue
        i += 1
    while i > start and _is_hws(text[i - 1]):
        i -= 1
    return i


def _is_priv_pem_label(label: str) -> bool:
    return (
        bool(label)
        and label.endswith(("PRIVATE KEY", "PRIVATE KEY BLOCK"))
        and all(
            (ch.isascii() and (ch.isupper() or ch.isdigit())) or ch == " "
            for ch in label
        )
    )


def _index_pem_ends(text: str) -> dict[str, list[int]]:
    end_prefix = "-----END "
    ep = text.find(end_prefix)
    if ep == -1:
        return {}
    end_positions: dict[str, list[int]] = {}
    while ep != -1:
        el_start = ep + len(end_prefix)
        el_end = text.find("-----", el_start, el_start + 64)
        if el_end == -1:
            ep = text.find(end_prefix, el_start)
            continue
        elabel = text[el_start:el_end]
        if _is_priv_pem_label(elabel):
            end_positions.setdefault(elabel, []).append(ep)
            ep = text.find(end_prefix, el_end + 5)
        else:
            ep = text.find(end_prefix, el_start)
    return end_positions


def _redact_pem_blocks(text: str) -> str:
    begin = "-----BEGIN "
    pos = text.find(begin)
    if pos == -1:
        return text
    end_positions = _index_pem_ends(text)
    end_cursors: dict[str, int] = {}
    out: list[str] = []
    cursor = 0
    while pos != -1:
        label_start = pos + len(begin)
        label_end = text.find("-----", label_start, label_start + 64)
        if label_end == -1:
            pos = text.find(begin, label_start)
            continue
        label, header_end = text[label_start:label_end], label_end + 5
        if not _is_priv_pem_label(label):
            pos = text.find(begin, label_start)
            continue
        out.extend((text[cursor:pos], REDACTED))
        end_list = end_positions.get(label)
        end_pos = -1
        if end_list is not None:
            idx = end_cursors.get(label, 0)
            while idx < len(end_list) and end_list[idx] < header_end:
                idx += 1
            end_cursors[label] = idx
            if idx < len(end_list):
                end_pos = end_list[idx]
        if end_pos != -1:
            cursor = end_pos + len(label) + 14
            pos = text.find(begin, cursor)
        else:
            next_begin = text.find(begin, header_end)
            if next_begin == -1:
                cursor = len(text)
                break
            cursor = (
                next_begin - 1
                if next_begin > header_end and text[next_begin - 1] == "\n"
                else next_begin
            )
            pos = next_begin
    out.append(text[cursor:])
    return "".join(out)


def _ppk_token_span(line: str, start: int) -> tuple[int, int]:
    j = _skip_hws(line, start)
    return j, _scan_unquoted_end(line, j, _PPK_WS_STOP)


def _consume_ppk_trailers_at(line: str, pos: int) -> int:
    while True:
        j = _skip_hws(line, pos)
        m = _PPK_TRAILER_RE.match(line, j)
        if m is None:
            return pos
        _, pos = _ppk_token_span(line, m.end())


def _scan_ppk_line(line: str, max_inline: int) -> tuple[str, int, bool]:
    first = _PPK_MARKER_RE.search(line)
    if first is None:
        return line, 0, False

    n = len(line)
    out: list[str] = []
    pos = 0
    rem = 0
    expect_trailers = False
    m: re.Match[str] | None = first
    while m is not None:
        best_idx = m.start()
        tag_end = m.end()
        if m.group(0).lower() != "private-lines:":
            j, k = _ppk_token_span(line, tag_end)
            out.append(line[pos:best_idx])
            out.append(line[best_idx:k] if _is_placeholder(line[j:k]) else REDACTED)
            pos = k
            m = _PPK_MARKER_RE.search(line, pos)
            continue

        j_cnt, k_cnt = _ppk_token_span(line, tag_end)
        count_tok = line[j_cnt:k_cnt]
        if not (count_tok.isascii() and count_tok.isdigit()):
            out.append(line[pos:k_cnt])
            pos = k_cnt
            m = _PPK_MARKER_RE.search(line, pos)
            continue

        stripped_cnt = count_tok.lstrip("0")
        if not stripped_cnt:
            raw_target = 0
        elif len(stripped_cnt) > 7:
            raw_target = n + max_inline
        else:
            raw_target = int(stripped_cnt)
        inline_target = min(raw_target, n)
        cur, skipped = k_cnt, 0
        saw_marker = False
        saw_trailer = False
        while skipped < inline_target:
            tj = _skip_hws(line, cur)
            if tj >= n:
                break
            if _PPK_MARKER_RE.match(line, tj) is not None:
                saw_marker = True
                break
            _, cur = _ppk_token_span(line, tj)
            skipped += 1

        after_tok = _skip_hws(line, cur)
        if after_tok < n and _PPK_TRAILER_RE.match(line, after_tok) is not None:
            cur = _consume_ppk_trailers_at(line, after_tok)
            saw_marker = True
            saw_trailer = True

        out.append(line[pos:best_idx])
        out.append(REDACTED)
        pos = after_tok if (not saw_marker and after_tok >= n) else cur
        if saw_trailer:
            rem = 0
            expect_trailers = True
        elif saw_marker:
            rem = 0
            expect_trailers = False
        elif skipped >= raw_target:
            rem = 0
            expect_trailers = True
        else:
            rem = min(raw_target - skipped, max_inline)
            expect_trailers = True
        m = _PPK_MARKER_RE.search(line, pos)

    out.append(line[pos:])
    return "".join(out), rem, expect_trailers


def _redact_ppk_blocks(text: str) -> str:
    lower = text.lower()
    if (
        "private-lines:" not in lower
        and "private-mac:" not in lower
        and "private-hash:" not in lower
    ):
        return text
    parts = _PPK_LINE_SPLIT_RE.split(text)
    if len(parts) % 2 == 1:
        parts.append("")
    out: list[str] = []
    n_lines = len(parts) // 2
    i = 0
    rem = 0
    expect_trailers = False
    while i < n_lines:
        line, sep = parts[2 * i], parts[2 * i + 1]
        if rem > 0:
            stripped = line.lstrip()
            if (
                _PPK_TRAILER_RE.match(stripped) is None
                and _PPK_LINES_TAG_RE.search(line) is None
            ):
                if stripped:
                    rem -= 1
                i += 1
                continue
            rem = 0
        if expect_trailers and _PPK_TRAILER_RE.match(line.lstrip()) is not None:
            rest_pos = _consume_ppk_trailers_at(line, 0)
            if _skip_hws(line, rest_pos) >= len(line):
                i += 1
                continue
            line = line[rest_pos:]
        redacted_line, rem, expect_trailers = _scan_ppk_line(line, n_lines - (i + 1))
        out.append(redacted_line + sep)
        i += 1
    return "".join(out)


def _scan_url_auth_end(text: str, auth_start: int) -> int:
    rlen, i, n = len(REDACTED), auth_start, len(text)
    bracket_depth = 0
    brace_depth = 0
    saw_colon = False
    while i < n:
        ch = text[i]
        if ch == "[" and text[i : i + rlen].lower() == "[redacted]":
            i += rlen
            continue
        if ch == "$" and i + 1 < n and text[i + 1] == "{":
            m_env = _ENV_PLACEHOLDER_RE.match(text, i)
            if m_env is not None:
                i = m_env.end()
                continue
        if ch == "[":
            bracket_depth += 1
        elif ch == "]":
            if bracket_depth > 0:
                bracket_depth -= 1
        elif ch == "{":
            brace_depth += 1
        elif ch == "}":
            if brace_depth > 0:
                brace_depth -= 1
        elif bracket_depth == 0 and brace_depth == 0:
            if ch in _URL_AUTH_HARD_STOP or _is_hws(ch):
                break
            if ch == "\\" and (
                text[i + 1 : i + 2] == "/" or text[i + 1 : i + 3] == r"\/"
            ):
                break
            if ch in _URL_AUTH_SOFT_STOP:
                j = i + 1
                while j < n and text[j] in _URL_AUTH_SOFT_STOP:
                    j += 1
                if j < n and _URL_SCHEME_RE.match(text, j) is not None:
                    break
                if not saw_colon:
                    break
                i = j
                continue
            if ch == ":":
                saw_colon = True
        i += 1
    return i


def _redact_url_userinfo(text: str, *, raw_truncated: bool = False) -> str:
    out: list[str] = []
    pos = 0
    while (m := _URL_AUTH_START_RE.search(text, pos)) is not None:
        auth_start = m.end()
        auth_end = _scan_url_auth_end(text, auth_start)
        at = text.rfind("@", auth_start, auth_end)
        if at <= auth_start:
            if (
                raw_truncated
                and auth_end == len(text)
                and auth_end > auth_start
                and not _is_placeholder(text[auth_start:auth_end])
            ):
                out.extend((text[pos:auth_start], REDACTED))
                pos = auth_end
                continue
            out.append(text[pos:auth_end])
            pos = auth_end
            continue
        out.extend((text[pos:auth_start], REDACTED))
        pos = at
    out.append(text[pos:])
    return "".join(out)


def _redact_auth_value(raw: str) -> str:
    if _is_placeholder(raw) or _is_scheme_redacted(raw):
        return raw
    parts = raw.strip().split(None, 1)
    return (
        f"{parts[0]} {REDACTED}"
        if len(parts) == 2 and parts[0].lower() in _AUTH_SCHEMES
        else REDACTED
    )


def _scan_auth_scheme_tail(
    text: str, scheme: str, val_end: int, stop: frozenset[str]
) -> tuple[str, int]:
    after_ws = _skip_hws(text, val_end)
    if after_ws >= len(text) or text[after_ws] == "\n":
        return _redact_auth_value(scheme), val_end
    if scheme.lower() in _MULTI_TOKEN_AUTH_SCHEMES:
        tok_end = _scan_unquoted_end(text, after_ws, _MULTI_TOKEN_AUTH_STOP)
        tok = text[after_ws:tok_end]
        return (
            f"{scheme} {tok}" if _is_placeholder(tok) else f"{scheme} {REDACTED}"
        ), tok_end
    quote, q_start = _match_open_quote(text, after_ws)
    if quote:
        tok_end, closed = _scan_quoted_end(text, q_start, quote)
        tok = text[q_start:tok_end]
        inner = tok if _is_placeholder(tok) else REDACTED
        return f"{scheme} {quote}{inner}{quote}", tok_end + (
            len(quote) if closed else 0
        )
    tok_end = _scan_unquoted_end(
        text, after_ws, stop, allow_inner_quotes=stop is _UNQUOTED_STOP
    )
    if tok_end > after_ws:
        tok = text[after_ws:tok_end]
        return (
            f"{scheme} {tok}" if _is_placeholder(tok) else f"{scheme} {REDACTED}"
        ), tok_end
    return _redact_auth_value(scheme), val_end


def _is_complete_quoted_cookie(text: str, closed: bool, after: int, val: str) -> bool:
    if not closed:
        return True
    n = len(text)
    if _is_placeholder(val) and (
        after == n or text[after] in "\r\n}]" or _is_hws(text[after])
    ):
        return True
    nxt = _skip_hws(text, after)
    if nxt == n or text[nxt] in "\n}]":
        return True
    if text[nxt] != ",":
        return False
    k = _skip_hws(text, nxt + 1)
    if k == n or text[k] in "\n}]":
        return True
    q, q_start = _match_open_quote(text, k)
    if not q:
        return False
    kend, kclosed = _scan_quoted_end(text, q_start, q)
    if not kclosed:
        return False
    m = _skip_hws(text, kend + len(q))
    return m < n and text[m] == ":"


def _redact_headers(text: str, *, single_line: bool) -> str:
    out: list[str] = []
    emit_pos = 0
    search_pos = 0
    last_non_ws = _last_non_ws(text) if single_line else 0
    while (m := _HEADER_RE.search(text, search_pos)) is not None:
        start, val_start = m.start(), m.end()
        lead = _leading_quote(text, start)
        trail, name, sep = m.group("trail"), m.group("name").lower(), m.group("sep")
        bad_left = (
            not lead
            and start > 0
            and (text[start - 1].isalnum() or text[start - 1] in "_-")
        )
        if bad_left or (trail and lead != trail):
            search_pos = val_start
            continue
        val_end_ws = _skip_hws(text, val_start)
        if val_end_ws >= len(text):
            break
        out.append(text[emit_pos:val_end_ws])
        enclosing = lead if lead and not trail else ""
        is_auth = "authorization" in name
        is_cookie = name in ("cookie", "set-cookie")
        if not enclosing:
            quote, q_start = _match_open_quote(text, val_end_ws)
            if quote:
                val_end, closed = _scan_quoted_end(text, q_start, quote)
                raw = text[q_start:val_end]
                after = val_end + (len(quote) if closed else 0)
                if not is_cookie or _is_complete_quoted_cookie(
                    text, closed, after, raw
                ):
                    repl = (
                        _redact_auth_value(raw)
                        if is_auth
                        else (raw if _is_placeholder(raw) else REDACTED)
                    )
                    out.append(quote + repl + quote)
                    emit_pos = after
                    search_pos = emit_pos
                    continue
        if enclosing:
            val_end, closed = _scan_quoted_end(text, val_end_ws, enclosing)
            raw = text[val_end_ws:val_end]
            repl = (
                _redact_auth_value(raw)
                if is_auth
                else (raw if _is_placeholder(raw) else REDACTED)
            )
            out.append(repl + ("" if closed else enclosing))
            emit_pos = val_end
            search_pos = emit_pos
            continue
        if name == "http.extraheader":
            val_end = _scan_unquoted_header(text, val_end_ws)
            raw = text[val_end_ws:val_end]
            repl = raw if _is_placeholder(raw) else REDACTED
            if single_line and _ends_before_newline_content(text, val_end, last_non_ws):
                out.append(f'"{repl.strip()}"')
            else:
                out.append(repl)
            emit_pos = val_end
            search_pos = emit_pos
            continue
        if is_cookie and ":" in sep:
            stop = _NL_STOP
        elif trail or "=" in sep:
            stop = _UNQUOTED_STOP
        else:
            stop = _NL_STOP
        inner_q = stop is _UNQUOTED_STOP
        val_end = _scan_unquoted_end(text, val_end_ws, stop, allow_inner_quotes=inner_q)
        raw = text[val_end_ws:val_end]
        if (
            is_auth
            and inner_q
            and raw.lower() in _AUTH_SCHEMES
            and val_end < len(text)
            and _is_hws(text[val_end])
        ):
            repl, val_end = _scan_auth_scheme_tail(text, raw, val_end, stop)
            out.append(repl)
            emit_pos = val_end
            search_pos = emit_pos
            continue
        repl = (
            _redact_auth_value(raw)
            if is_auth
            else (raw if _is_placeholder(raw) else REDACTED)
        )
        if (
            single_line
            and stop is _NL_STOP
            and _ends_before_newline_content(text, val_end, last_non_ws)
        ):
            out.append(f'"{repl.strip()}"')
        else:
            out.append(repl)
        emit_pos = val_end
        search_pos = emit_pos
    out.append(text[emit_pos:])
    return "".join(out)


def _is_already_redacted_header(raw: str) -> bool:
    stripped = raw.strip()
    if ";" in stripped or "\n" in stripped or (colon := stripped.find(":")) <= 0:
        return False
    header, value = stripped[:colon].strip().lower(), stripped[colon + 1 :].strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        value = value[1:-1]
    return header in _HEADER_NAMES and (
        _is_placeholder(value)
        or ("authorization" in header and _is_scheme_redacted(value))
    )


def _looks_like_header(raw: str) -> bool:
    stripped = raw.lstrip()
    colon = stripped.find(":")
    if colon <= 0 or any(ch.isspace() for ch in stripped[:colon]):
        return False
    return not stripped[colon:].startswith(("://", r":\/", r":\\/"))


def _is_short_header_flag(flag: str) -> bool:
    return not flag.startswith("--") and flag.endswith("h")


def _is_user_flag(flag: str) -> bool:
    return flag == "--user" or (not flag.startswith("--") and flag.endswith("u"))


def _redact_cli_flags(text: str, *, single_line: bool) -> str:
    out: list[str] = []
    emit_pos = 0
    search_pos = 0
    last_non_ws = _last_non_ws(text) if single_line else 0
    while (m := _CLI_FLAG_RE.search(text, search_pos)) is not None:
        val_start = m.end()
        if val_start >= len(text):
            break
        raw_flag = (
            m.group("flag")
            or m.group("short_h")
            or m.group("short_uq")
            or m.group("short_u")
            or ""
        )
        sep = m.group("sep") or ""
        is_argv = sep.startswith((r"\"", '"', "'"))
        if is_argv:
            lead_q = r"\"" if sep.startswith(r"\"") else sep[0]
            start = m.start()
            if start < len(lead_q) or text[start - len(lead_q) : start] != lead_q:
                search_pos = val_start
                continue
        quote, q_start = _match_open_quote(text, val_start)
        if is_argv and not quote:
            search_pos = val_start
            continue
        lead_flag_q = _leading_quote(text, m.start())
        if m.group("short_h") is not None and quote and lead_flag_q:
            search_pos = val_start
            continue
        flag = raw_flag.lower()
        is_header = flag == "--header" or _is_short_header_flag(flag)
        is_user = _is_user_flag(flag)
        out.append(text[emit_pos:val_start])
        multi_seg = False
        if not is_argv and not lead_flag_q and (not is_header or quote):
            next_pos, quote, raw, multi_seg = _scan_shell_word(
                text, val_start, _CLI_STOP
            )
            val_end = next_pos
        elif quote:
            val_end, closed = _scan_quoted_end(text, q_start, quote)
            raw, next_pos = (
                text[q_start:val_end],
                val_end + (len(quote) if closed else 0),
            )
        else:
            if is_header:
                val_end = _scan_unquoted_header(
                    text, val_start, stop_at_quotes=bool(lead_flag_q)
                )
            else:
                val_end = _scan_unquoted_end(text, val_start, _CLI_STOP)
            raw, next_pos = text[val_start:val_end], val_end

        if not quote and not multi_seg and "=" not in sep and raw.startswith("--"):
            out.append(raw)
            emit_pos = next_pos
            search_pos = emit_pos
            continue

        wrap = (
            single_line
            and not quote
            and is_header
            and _ends_before_newline_content(text, val_end, last_non_ws)
        )
        preserved = text[val_start:next_pos] if multi_seg else raw
        if is_user:
            colon = raw.find(":")
            if colon == -1 or _is_placeholder(raw[colon + 1 :]):
                repl = preserved
            elif multi_seg and any(ch.isspace() or ch in "\"'" for ch in raw[:colon]):
                repl = REDACTED
            else:
                repl = raw[: colon + 1] + REDACTED
        elif is_header:
            is_short_h = _is_short_header_flag(flag)
            if (
                _is_placeholder(raw)
                or _is_already_redacted_header(raw)
                or (is_short_h and not _looks_like_header(raw))
            ):
                repl = preserved
                if (
                    is_short_h
                    and not _looks_like_header(raw)
                    and not _is_placeholder(raw)
                ):
                    wrap = False
            else:
                repl = REDACTED
        else:
            repl = preserved if _is_placeholder(raw) else REDACTED

        if quote:
            out.append(quote + repl + quote)
        elif wrap:
            safe_repl = REDACTED if '"' in repl else repl.strip()
            out.append(f'"{safe_repl}"')
        else:
            out.append(repl)
        emit_pos = next_pos
        search_pos = emit_pos
    out.append(text[emit_pos:])
    return "".join(out)


def _is_basic_b64_credential(tok: str) -> bool:
    stripped = tok.rstrip("=")
    rem = len(stripped) % 4
    if rem == 1:
        return False
    padded = stripped + ("=" * ((4 - rem) % 4))
    try:
        raw = base64.b64decode(padded, validate=True)
    except ValueError:
        return False
    if base64.b64encode(raw).decode("ascii").rstrip("=") != stripped:
        return False
    try:
        decoded = raw.decode("utf-8")
    except UnicodeDecodeError:
        return False
    user, sep, pwd = decoded.partition(":")
    return bool(sep) and (bool(user) or len(pwd) >= 3) and decoded.isprintable()


def _redact_bearer_basic(text: str) -> str:
    lower = text.lower()
    if "bearer" in lower:
        out: list[str] = []
        emit_pos = 0
        search_pos = 0
        while (m := _BEARER_PREFIX_RE.search(text, search_pos)) is not None:
            start, val_start = m.start(), m.end()
            if val_start >= len(text):
                break
            prefix = m.group("prefix")
            min_len = 4 if len(prefix) > 6 else 6
            quote, q_start = _match_open_quote(text, val_start)
            if quote:
                if quote == _leading_quote(text, start):
                    search_pos = val_start
                    continue
                val_end, closed = _scan_quoted_end(text, q_start, quote)
                raw = text[q_start:val_end]
                if _is_placeholder(raw) or len(raw.rstrip(".:!?")) < min_len:
                    search_pos = val_start
                    continue
                out.extend((text[emit_pos:val_start], quote, REDACTED, quote))
                emit_pos = val_end + (len(quote) if closed else 0)
                search_pos = emit_pos
                continue
            val_end = _scan_unquoted_end(
                text, val_start, _BEARER_STOP, allow_inner_quotes=True
            )
            raw = text[val_start:val_end]
            trimmed = raw.rstrip(".:!?")
            if (
                not raw
                or raw[0] in "(<"
                or _is_placeholder(raw)
                or len(trimmed) < min_len
                or trimmed.lower() in _BEARER_PROSE
            ):
                search_pos = val_start
                continue
            out.extend((text[emit_pos:start], prefix, " ", REDACTED))
            emit_pos = val_end
            search_pos = emit_pos
        out.append(text[emit_pos:])
        text = "".join(out)
    if "basic" in lower:

        def _sub_basic(m: re.Match[str]) -> str:
            tok = m.group(2)
            if _is_placeholder(tok):
                return m.group(0)
            is_word = tok.isalpha() and (
                tok.islower() or tok.isupper() or tok.istitle()
            )
            if is_word and not _is_basic_b64_credential(tok):
                return m.group(0)
            return f"{m.group(1)} {REDACTED}"

        text = _BASIC_RE.sub(_sub_basic, text)
    return text


def _redact_kv_secrets(text: str) -> str:
    out: list[str] = []
    emit_pos = 0
    search_pos = 0
    while (m := _KV_SECRET_RE.search(text, search_pos)) is not None:
        trail, val_start = m.group("trail"), m.end()
        if val_start >= len(text):
            break
        if trail:
            j = m.start()
            while j > emit_pos and (text[j - 1].isalnum() or text[j - 1] in "_-"):
                j -= 1
            tlen = len(trail)
            if j - tlen < emit_pos or text[j - tlen : j] != trail:
                search_pos = val_start
                continue
        val_end_ws = _skip_hws(text, val_start)
        if val_end_ws >= len(text):
            break
        out.append(text[emit_pos:val_end_ws])
        if not trail:
            next_pos, quote, raw, multi_seg = _scan_shell_word(
                text, val_end_ws, _UNQUOTED_STOP
            )
            if quote:
                repl = (
                    raw
                    if (_is_placeholder(raw) or _is_scheme_redacted(raw))
                    else REDACTED
                )
                out.append(quote + repl + quote)
                emit_pos = next_pos
                search_pos = emit_pos
                continue
            if (
                not multi_seg
                and raw.lower() in ("bearer", "basic")
                and next_pos < len(text)
                and _is_hws(text[next_pos])
            ):
                repl, next_pos = _scan_auth_scheme_tail(
                    text, raw, next_pos, _UNQUOTED_STOP
                )
                out.append(repl)
                emit_pos = next_pos
                search_pos = emit_pos
                continue
            preserved = text[val_end_ws:next_pos] if multi_seg else raw
            out.append(
                preserved
                if (_is_placeholder(raw) or (multi_seg and _is_scheme_redacted(raw)))
                else REDACTED
            )
            emit_pos = next_pos
            search_pos = emit_pos
            continue
        quote, q_start = _match_open_quote(text, val_end_ws)
        if quote:
            val_end, closed = _scan_quoted_end(text, q_start, quote)
            raw = text[q_start:val_end]
            repl = (
                raw if (_is_placeholder(raw) or _is_scheme_redacted(raw)) else REDACTED
            )
            out.append(quote + repl + quote)
            emit_pos = val_end + (len(quote) if closed else 0)
            search_pos = emit_pos
            continue
        val_end = _scan_unquoted_end(
            text, val_end_ws, _UNQUOTED_STOP, allow_inner_quotes=True
        )
        raw = text[val_end_ws:val_end]
        if (
            raw.lower() in ("bearer", "basic")
            and val_end < len(text)
            and _is_hws(text[val_end])
        ):
            repl, val_end = _scan_auth_scheme_tail(text, raw, val_end, _UNQUOTED_STOP)
            out.append(repl)
            emit_pos = val_end
            search_pos = emit_pos
            continue
        out.append(raw if _is_placeholder(raw) else REDACTED)
        emit_pos = val_end
        search_pos = emit_pos
    out.append(text[emit_pos:])
    return "".join(out)


def _redact_truncated_token_tail(text: str) -> str:
    i = len(text)
    while i > 0 and text[i - 1] not in " \t\n\"'<>" and not _is_hws(text[i - 1]):
        i -= 1
    m = _TRUNCATED_TOKEN_PREFIX_RE.search(text, i)
    if m is None:
        return text
    return text[: m.start()] + REDACTED


def _cut_atomic_redacted(text: str, cut: int) -> str:
    rlen = len(REDACTED)
    idx = text.find(REDACTED, max(0, cut - rlen + 1), cut + rlen - 1)
    return text[: idx if idx != -1 and idx < cut < idx + rlen else cut]


def _apply_limits(text: str, max_len: int | None, max_bytes: int | None) -> str:
    raw_bytes = text.encode("utf-8") if max_bytes is not None else b""
    if not (max_len is not None and len(text) > max_len) and not (
        max_bytes is not None and len(raw_bytes) > max_bytes
    ):
        return text
    suffix = (
        _ELLIPSIS
        if (max_len is None or max_len >= 3) and (max_bytes is None or max_bytes >= 3)
        else ""
    )
    cut = len(text)
    if max_len is not None:
        cut = min(cut, max_len - len(suffix))
    if max_bytes is not None:
        cut = min(
            cut,
            len(raw_bytes[: max_bytes - len(suffix)].decode("utf-8", errors="ignore")),
        )
    return _cut_atomic_redacted(text, cut) + suffix


def sanitize_diagnostic(
    value: object,
    *,
    max_len: int | None = DEFAULT_MAX_LEN,
    max_bytes: int | None = None,
    single_line: bool = True,
) -> str:
    """Scrub control characters, redact secrets, and truncate diagnostic text."""
    if isinstance(max_len, bool) or isinstance(max_bytes, bool):
        raise TypeError("max_len and max_bytes must be int or None, not bool")
    if (max_len is not None and max_len <= 0) or (
        max_bytes is not None and max_bytes <= 0
    ):
        return ""
    capped = max_len is not None or max_bytes is not None
    text, raw_truncated = _coerce_and_cap(value, max_len, max_bytes)
    if not text:
        return ""
    text = text.replace("\r\n", "\n").translate(_PRE_ANSI_TRANSLATE)
    if any(ch in text for ch in _C1_ANSI_CHARS):
        for pattern in _ANSI_RES:
            text = pattern.sub("", text)
    text = _redact_ppk_blocks(_redact_pem_blocks(text.translate(_CONTROL_TRANSLATE)))
    for hint, pattern, repl in _TOKEN_RULES:
        if hint in text:
            text = pattern.sub(repl, text)
    if ".eyJ" in text:
        text = _redact_jwts(text)
    if raw_truncated:
        text = _redact_truncated_token_tail(text)
    if "//" in text or r":\/" in text or r":\\/" in text:
        text = _redact_url_userinfo(text, raw_truncated=raw_truncated)
    if ":" in text or "=" in text:
        text = _redact_headers(text, single_line=single_line)
    if "-" in text:
        text = _redact_cli_flags(text, single_line=single_line)
    if ":" in text or "=" in text:
        text = _redact_kv_secrets(text)
    text = _redact_bearer_basic(text)
    if capped and len(text) > _MAX_RAW_CHARS:
        text = _cut_atomic_redacted(text, _MAX_RAW_CHARS)
    if single_line:
        text = _WS_RE.sub(" ", text).strip()
    return _apply_limits(text, max_len, max_bytes)
