#!/usr/bin/env python3
"""Sign and make one OVHcloud API call, with the read-only-plus-frozen rule enforced.

Reads OVH_APPLICATION_KEY / OVH_APPLICATION_SECRET / OVH_CONSUMER_KEY / OVH_ENDPOINT
from the environment (run it under `sudo-secretspec run`), signs the request the way
OVH documents, and prints the JSON response.

Usage:
    sudo-secretspec run --reason R -- python3 ovh-api.py GET /me
    sudo-secretspec run --reason R -- python3 ovh-api.py GET /vps
    sudo-secretspec run --reason R -- python3 ovh-api.py --allow-write POST /vps/x/reboot

Safety, in code rather than in memory:
  * a non-GET method is refused unless --allow-write is given;
  * a billable path (/order, /cart, /billing, /payment, /refund, /credit) is refused
    unless --allow-billable is given as well.
Exit 0 on HTTP 2xx, 1 on an HTTP error, 2 on a usage/guard refusal.
"""
from __future__ import annotations

import argparse
import hashlib
import http.client
import json
import math
import os
import re
import sys
import time
import unicodedata
import urllib.error
import urllib.parse
import urllib.request

# From ovh/client.py ENDPOINTS. A key is region-locked, so this must match the
# page the credential was created on.
ENDPOINTS = {
    "ovh-us": "https://api.us.ovhcloud.com/1.0",
    "ovh-eu": "https://eu.api.ovh.com/1.0",
    "ovh-ca": "https://ca.api.ovh.com/1.0",
}

BILLABLE = ("/order", "/cart", "/billing", "/payment", "/refund", "/credit")

# Actions that destroy, interrupt or rebuild the host. These are NOT covered by --allow-write:
# a discovery probe must never be able to reboot a box. They need their own flag, so passing
# one broad "yes" cannot reach them.
#
# This list exists because of a real incident (2026-10-25): probing which VPS endpoints exist with
# `POST /vps/{s}/reboot --allow-write` expected a 404 (the usual "no such path" answer) and instead
# got a 202 and a queued reboot — the box rebooted. Nothing was lost (it was unconfigured), but the
# lesson is that a POST probe is a *mutation*, not a question, and a single broad write flag is not
# a sufficient gate for it.
DESTRUCTIVE = (
    "reboot", "reinstall", "rescue", "restore", "terminate", "delete", "vnc", "console",
    "snapshot", "rescuemode", "reset", "stop", "halt", "shutdown",
)
# Note: "console" is here, so an access-granting call like /getConsoleUrl is treated as sensitive
# too — it hands out a way in, which is worth a deliberate yes even though it destroys nothing.

_CRED_VARS = ("OVH_APPLICATION_KEY", "OVH_APPLICATION_SECRET", "OVH_CONSUMER_KEY")
_LOOPBACK_HOSTS = ("127.0.0.1", "::1", "localhost")
_METHOD_RE = re.compile(r"\A[A-Z]{1,16}\Z")
_DIGITS_RE = re.compile(r"\A[0-9]{1,12}\Z")
_HEX4_RE = re.compile(r"\A[0-9a-fA-F]{4}\Z")
_AUTH_KEY_RE = re.compile(r"(?i)\b((?:proxy-)?authorization)(['\"]?[ \t]*[:=][ \t]*)(['\"]?)")
_HEADER_NAME_RE = re.compile(r"[A-Za-z][A-Za-z0-9_-]*['\"]?[ \t]*:(?:[ \t'\"]|$)")
_AUTH_PARAM_KEY_RE = re.compile(r"[A-Za-z][A-Za-z0-9_.-]*[ \t]*=")
_BARE_FRAG_RE = re.compile(r"#([A-Za-z0-9_.-]+)=[^\s\"'<>`{}|^]*")
_BARE_FRAG_PROMOTED_RE = re.compile(r"#([A-Za-z0-9_.-]+)=[\s\S]*")
_MATRIX_PARAM_RE = re.compile(r";([A-Za-z0-9_.-]+)=([^;/?#]*)")
_QUERY_KV_RE = re.compile(r"([?&;])([A-Za-z0-9_.%-]+)=([^&#;]*)")
_TOKEN_SPLIT_RE = re.compile(r"([\s\"'<>`{}|^]+)")
_IPV6_CHARS = frozenset("0123456789abcdefABCDEF:.")
_HOST_LABEL_RE = re.compile(r"\A[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\Z")
_PORT_RE = re.compile(r"\A[1-9][0-9]{0,4}\Z")
_SECRET_PARAM_NAMES = frozenset({
    "accesstoken",
    "accesskey",
    "apikey",
    "appkey",
    "applicationkey",
    "applicationsecret",
    "appsecret",
    "auth",
    "authorization",
    "authtoken",
    "bearer",
    "clientsecret",
    "code",
    "consumerkey",
    "cookie",
    "credential",
    "credentials",
    "csrftoken",
    "idtoken",
    "jsessionid",
    "jwt",
    "key",
    "oauthconsumerkey",
    "oauthsignature",
    "oauthtoken",
    "oauthverifier",
    "pass",
    "passwd",
    "password",
    "pat",
    "phpsessid",
    "privatekey",
    "pwd",
    "refreshtoken",
    "sas",
    "secret",
    "sess",
    "sessid",
    "session",
    "sessionid",
    "sid",
    "sig",
    "signature",
    "tok",
    "token",
    "xamzcredential",
    "xamzsecuritytoken",
    "xamzsignature",
    "xgoogcredential",
    "xgoogsignature",
    "xovhapplication",
    "xovhconsumer",
    "xovhsignature",
    "xsrftoken",
})
_SECRET_PARAM_SUFFIXES = (
    "apikey",
    "authkey",
    "authtoken",
    "jsessionid",
    "passwd",
    "password",
    "secret",
    "sessionid",
    "signature",
    "token",
)
_BILLABLE_PREFIXES = ("/v1", "/v2", "/1.0", "/v1.0")

_PEM_BEGIN = "-----BEGIN "
_PEM_END = "-----END "
_PEM_DASHES = "-----"
_PEM_SCAN_LIMIT = 128

MAX_PATH_LEN = 4096
MAX_UNQUOTE_PASSES = 8
MAX_CRED_LEN = 256
MAX_TIME_BYTES = 64
MIN_EPOCH_TIME = 1_000_000_000
MAX_EPOCH_TIME = 4_102_444_800
MAX_REQUEST_BODY_BYTES = 1 * 1024 * 1024
MAX_RESPONSE_BYTES = 16 * 1024 * 1024
MAX_ERROR_BYTES = 64 * 1024
MAX_JSON_DEPTH = 128
MAX_JSON_NODES = 200_000
MAX_JSON_INT_DIGITS = 4300


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse all 3xx redirects so OVH auth headers are never forwarded."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, "redirect refused", headers, fp)

    http_error_308 = urllib.request.HTTPRedirectHandler.http_error_302


_NO_REDIRECT_OPENER = urllib.request.build_opener(_NoRedirect())


def _is_forbidden_char(ch: str, *, allow_ascii_space: bool = False) -> bool:
    code = ord(ch)
    if code <= 0x1F or 0x7F <= code <= 0x9F or 0xD800 <= code <= 0xDFFF:
        return True
    if ch == " ":
        return not allow_ascii_space
    if ch.isspace():
        return True
    return unicodedata.category(ch) in ("Cc", "Cf", "Cs", "Zl", "Zp")


def _has_forbidden_char(text: str, *, allow_ascii_space: bool = False) -> bool:
    return any(_is_forbidden_char(ch, allow_ascii_space=allow_ascii_space) for ch in text)


def _strip_ansi_and_controls(text: str, *, allow_newlines: bool = True) -> str:
    """Single-pass O(N) ANSI escape and control-character scrubber."""
    if text.isascii() and text.isprintable():
        return text
    n = len(text)
    out: list[str] = []
    i = 0
    while i < n:
        ch = text[i]
        code = ord(ch)
        if code == 0x1B:
            # 7-bit ESC escape sequence
            i += 1
            if i >= n:
                break
            nxt = ord(text[i])
            if nxt == 0x5B:  # CSI: ESC [
                i += 1
                while i < n and 0x20 <= ord(text[i]) <= 0x3F:
                    i += 1
                if i < n and 0x40 <= ord(text[i]) <= 0x7E:
                    i += 1
            elif nxt in (0x5D, 0x50, 0x58, 0x5E, 0x5F):  # OSC, DCS, SOS, PM, APC
                i += 1
                while i < n:
                    sc = ord(text[i])
                    if sc in (0x07, 0x9C):
                        i += 1
                        break
                    if sc == 0x1B and i + 1 < n and text[i + 1] == "\\":
                        i += 2
                        break
                    i += 1
            elif 0x20 <= nxt <= 0x2E:
                # nF intermediate range intentionally stops at 0x2E so '/' (0x2F) is preserved.
                while i < n and 0x20 <= ord(text[i]) <= 0x2E:
                    i += 1
                if i < n and 0x30 <= ord(text[i]) <= 0x7E:
                    i += 1
            elif 0x30 <= nxt <= 0x7E:
                i += 1
            continue
        if code == 0x9B:  # C1 CSI
            i += 1
            while i < n and 0x20 <= ord(text[i]) <= 0x3F:
                i += 1
            if i < n and 0x40 <= ord(text[i]) <= 0x7E:
                i += 1
            continue
        if code in (0x9D, 0x90, 0x98, 0x9E, 0x9F):  # C1 OSC, DCS, SOS, PM, APC
            i += 1
            while i < n:
                sc = ord(text[i])
                if sc in (0x07, 0x9C):
                    i += 1
                    break
                if sc == 0x1B and i + 1 < n and text[i + 1] == "\\":
                    i += 2
                    break
                i += 1
            continue
        if code == 0x0A:  # LF
            if allow_newlines:
                out.append("\n")
            else:
                out.append(" ")
            i += 1
            continue
        if code == 0x09:  # HTAB: preserve word boundaries for header redaction.
            out.append(" ")
            i += 1
            continue
        if code < 0x20 or 0x7F <= code <= 0x9F or 0xD800 <= code <= 0xDFFF:
            i += 1
            continue
        if unicodedata.category(ch) in ("Zl", "Zp", "Cf"):
            if not allow_newlines and ch in ("\u2028", "\u2029"):
                out.append(" ")
            i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _redact_exact_secrets(text: str, secrets: tuple[str, ...]) -> str:
    clean = sorted(
        {s for s in secrets if type(s) is str and s != ""},
        key=len,
        reverse=True,
    )
    for sec in clean:
        if sec in text:
            text = text.replace(sec, "[REDACTED]")
    return text


def _redact_pem_blocks(text: str) -> str:
    """O(N) PEM scanner with header lookahead capped at min(n, start + 128)."""
    if _PEM_BEGIN not in text:
        return text
    n = len(text)
    out: list[str] = []
    pos = 0
    while pos < n:
        start = text.find(_PEM_BEGIN, pos)
        if start == -1:
            out.append(text[pos:])
            break
        out.append(text[pos:start])
        label_start = start + len(_PEM_BEGIN)
        hdr_limit = min(n, start + _PEM_SCAN_LIMIT)
        hdr_end = text.find(_PEM_DASHES, label_start, hdr_limit)
        if hdr_end == -1:
            out.append(_PEM_BEGIN)
            pos = label_start
            continue
        label = text[label_start:hdr_end]
        if not label or not all(
            ("A" <= c <= "Z") or ("0" <= c <= "9") or c in " -_" for c in label
        ):
            out.append(_PEM_BEGIN)
            pos = label_start
            continue
        end_marker = f"{_PEM_END}{label}{_PEM_DASHES}"
        end_idx = text.find(end_marker, hdr_end + len(_PEM_DASHES))
        out.append("[REDACTED_PEM]")
        if end_idx == -1:
            pos = n
            break
        pos = end_idx + len(end_marker)
    return "".join(out)


def _skip_hws(text: str, i: int, n: int) -> int:
    while i < n and text[i] in (" ", "\t"):
        i += 1
    return i


def _consume_quoted(text: str, start: int, quote_ch: str, n: int) -> int:
    i = start + 1
    while i < n:
        ch = text[i]
        if ch in ("\r", "\n"):
            return i
        if ch == "\\":
            i += 2 if i + 1 < n and text[i + 1] not in ("\r", "\n") else 1
            continue
        if ch == quote_ch:
            return i + 1
        i += 1
    return n


def _consume_auth_param_value(text: str, i: int, n: int) -> int:
    i = _skip_hws(text, i, n)
    if i < n and text[i] in ('"', "'"):
        return _consume_quoted(text, i, text[i], n)
    while i < n and text[i] not in " \t\r\n,\"'<>":
        i += 1
    return i


def _redact_auth_headers(text: str) -> str:
    if "author" not in text.lower():
        return text
    n = len(text)
    out: list[str] = []
    pos = 0
    while pos < n:
        m = _AUTH_KEY_RE.search(text, pos)
        if m is None:
            out.append(text[pos:])
            break
        out.append(text[pos:m.end()])
        i = m.end()
        open_q = m.group(3)
        if open_q:
            end_q = _consume_quoted(text, i - 1, open_q, n)
            out.append("[REDACTED]")
            if end_q > i and text[end_q - 1] == open_q:
                out.append(open_q)
            pos = end_q
            continue
        if i < n and text[i] in ("\r", "\n"):
            pos = i
            continue
        pm = _AUTH_PARAM_KEY_RE.match(text, i)
        if pm is not None:
            i = _consume_auth_param_value(text, pm.end(), n)
        else:
            while i < n and text[i] not in " \t\r\n,;\"'<>()":
                i += 1
        if i == m.end():
            pos = i
            continue
        j = _skip_hws(text, i, n)
        if (
            j > i
            and j < n
            and text[j] not in ("\r", "\n", ",", ";")
            and _AUTH_KEY_RE.match(text, j) is None
            and _HEADER_NAME_RE.match(text, j) is None
        ):
            if text[j] in ('"', "'"):
                i = _consume_quoted(text, j, text[j], n)
            else:
                pm2 = _AUTH_PARAM_KEY_RE.match(text, j)
                if pm2 is not None:
                    i = _consume_auth_param_value(text, pm2.end(), n)
                else:
                    k = j
                    while k < n and text[k] not in " \t\r\n,;\"'<>()":
                        k += 1
                    if k > j:
                        i = k
        while i < n:
            j = _skip_hws(text, i, n)
            if j < n and text[j] in (",", ";"):
                j = _skip_hws(text, j + 1, n)
            elif j == i:
                break
            if j >= n or text[j] in ("\r", "\n"):
                break
            if _AUTH_KEY_RE.match(text, j) is not None or _HEADER_NAME_RE.match(text, j) is not None:
                break
            pm = _AUTH_PARAM_KEY_RE.match(text, j)
            if pm is None:
                break
            i = _consume_auth_param_value(text, pm.end(), n)
        out.append("[REDACTED]")
        pos = i
    return "".join(out)


def _bounded_unquote_replace(text: str, max_passes: int = MAX_UNQUOTE_PASSES) -> str:
    cur = text
    for _ in range(max_passes):
        nxt = urllib.parse.unquote(cur, encoding="utf-8", errors="replace")
        if nxt == cur:
            break
        cur = nxt
    return cur


def _is_secret_key(raw_key: str) -> bool:
    if "%" in raw_key:
        raw_key = _bounded_unquote_replace(raw_key)
    norm = raw_key.lower().replace("_", "").replace("-", "").replace(".", "")
    if not norm:
        return False
    return norm in _SECRET_PARAM_NAMES or norm.endswith(_SECRET_PARAM_SUFFIXES)


def _has_matrix_secret(text: str) -> bool:
    if ";" not in text or "=" not in text:
        return False
    return any(_is_secret_key(m.group(1)) for m in _MATRIX_PARAM_RE.finditer(text))


def _redact_matrix_secrets(text: str) -> str:
    if ";" not in text or "=" not in text:
        return text
    return _MATRIX_PARAM_RE.sub(
        lambda m: f";{m.group(1)}=[REDACTED]" if _is_secret_key(m.group(1)) else m.group(0),
        text,
    )


def _has_bare_secret_query(text: str) -> bool:
    if "?" not in text or "=" not in text:
        return False
    q_start = text.find("?")
    return any(_is_secret_key(m.group(2)) for m in _QUERY_KV_RE.finditer(text, q_start))


def _redact_bare_query_secrets(text: str) -> str:
    if "?" not in text or "=" not in text:
        return text
    q_start = text.find("?")
    prefix = text[:q_start]
    q_and_rest = text[q_start:]
    f_idx = q_and_rest.find("#")
    if f_idx != -1:
        q_part = q_and_rest[:f_idx]
        f_part = q_and_rest[f_idx:]
    else:
        q_part = q_and_rest
        f_part = ""
    q_part = _QUERY_KV_RE.sub(
        lambda m: f"{m.group(1)}{m.group(2)}=[REDACTED]" if _is_secret_key(m.group(2)) else m.group(0),
        q_part,
    )
    return prefix + q_part + f_part


def _split_valid_host_port(candidate: str) -> tuple[str, bool] | None:
    """Return (host, is_split_safe) for a valid host[:port], or None."""
    if not candidate:
        return None
    if candidate.startswith("["):
        close = candidate.find("]")
        if close == -1:
            return None
        inner = candidate[1:close]
        if ":" not in inner or not all(c in _IPV6_CHARS for c in inner):
            return None
        rest = candidate[close + 1:]
        if rest:
            if not rest.startswith(":"):
                return None
            port_s = rest[1:]
            if _PORT_RE.fullmatch(port_s) is None or int(port_s) > 65535:
                return None
        return inner, True
    host = candidate
    if ":" in candidate:
        host, port_s = candidate.rsplit(":", 1)
        if ":" in host or _PORT_RE.fullmatch(port_s) is None or int(port_s) > 65535:
            return None
    if not host or len(host) > 253 or host.startswith(".") or host.endswith("."):
        return None
    labels = host.split(".")
    if not all(_HOST_LABEL_RE.fullmatch(lbl) is not None for lbl in labels):
        return None
    is_split_safe = len(labels) > 1 or host.lower() == "localhost"
    return host, is_split_safe


def _find_scheme_start(tok: str, sep: int, min_pos: int) -> int | None:
    low = max(min_pos, sep - 32)
    k = sep
    while k > low and (
        ("A" <= tok[k - 1] <= "Z")
        or ("a" <= tok[k - 1] <= "z")
        or ("0" <= tok[k - 1] <= "9")
        or tok[k - 1] in "+.-"
    ):
        k -= 1
    while k < sep and not (("A" <= tok[k] <= "Z") or ("a" <= tok[k] <= "z")):
        k += 1
    if k >= sep:
        return None
    return k


def _is_valid_url_split(
    tok: str,
    auth_start: int,
    scheme_start: int,
    next_sep: int,
    first_delim: int,
    first_delim_ch: str,
) -> bool:
    if scheme_start <= auth_start:
        return False
    # Treat `scheme://@host` as userinfo (e.g. `usr://@example.test`), not a nested URL.
    if next_sep + 3 < len(tok) and tok[next_sep + 3] == "@":
        return False
    prev_ch = tok[scheme_start - 1]
    if first_delim != -1 and first_delim < scheme_start and first_delim_ch in ("?", "#"):
        return prev_ch in (",", ";")
    if prev_ch in (",", ";"):
        delim_end = (
            first_delim
            if first_delim != -1 and first_delim < scheme_start - 1
            else scheme_start - 1
        )
        before_delim = tok[auth_start:delim_end]
        at_pos = before_delim.rfind("@")
        host_cand = before_delim[at_pos + 1:] if at_pos != -1 else before_delim
        hp = _split_valid_host_port(host_cand)
        return hp is not None and hp[1]
    if first_delim != -1 and first_delim < scheme_start and first_delim_ch == "/":
        before_slash = tok[auth_start:first_delim]
        at_pos = before_slash.rfind("@")
        host_cand = before_slash[at_pos + 1:] if at_pos != -1 else before_slash
        hp = _split_valid_host_port(host_cand)
        return hp is not None and hp[1]
    return False


def _find_last_nonslash_at(tok: str, lo: int, hi: int) -> int:
    end = hi
    while end > lo:
        idx = tok.rfind("@", lo, end)
        if idx == -1:
            return -1
        if idx == lo or tok[idx - 1] != "/":
            return idx
        end = idx
    return -1


def _redact_urls_in_token(tok: str) -> str:
    n = len(tok)
    out: list[str] = []
    pos = 0
    while pos < n:
        sep = tok.find("://", pos)
        if sep == -1:
            out.append(tok[pos:])
            break
        auth_start = sep + 3
        out.append(tok[pos:auth_start])

        first_slash = tok.find("/", auth_start)
        first_q = tok.find("?", auth_start)
        first_f = tok.find("#", auth_start)
        first_delim = -1
        first_delim_ch = ""
        for idx, ch in ((first_slash, "/"), (first_q, "?"), (first_f, "#")):
            if idx != -1 and (first_delim == -1 or idx < first_delim):
                first_delim = idx
                first_delim_ch = ch

        url_end = n
        search_pos = auth_start
        while search_pos < n:
            next_sep = tok.find("://", search_pos)
            if next_sep == -1:
                break
            scheme_start = _find_scheme_start(tok, next_sep, auth_start)
            if scheme_start is not None and _is_valid_url_split(
                tok, auth_start, scheme_start, next_sep, first_delim, first_delim_ch
            ):
                url_end = scheme_start
                break
            search_pos = next_sep + 3

        q_idx = first_q if (first_q != -1 and first_q < url_end) else -1
        f_idx = first_f if (first_f != -1 and first_f < url_end) else -1
        trailing_sep = ""
        if q_idx != -1 and (f_idx == -1 or q_idx < f_idx):
            pre_qf_end = q_idx
            suffix = "?[REDACTED]"
            if url_end < n and tok[url_end - 1] in (",", ";"):
                trailing_sep = tok[url_end - 1]
        elif f_idx != -1:
            pre_qf_end = f_idx
            suffix = "#[REDACTED]"
            if url_end < n and tok[url_end - 1] in (",", ";"):
                trailing_sep = tok[url_end - 1]
        else:
            pre_qf_end = url_end
            suffix = ""
            if (
                url_end < n
                and tok[url_end - 1] in (",", ";")
                and (first_delim == -1 or first_delim >= url_end)
            ):
                pre_qf_end = url_end - 1
                trailing_sep = tok[url_end - 1]

        before_slash_end = (
            first_slash if (first_slash != -1 and first_slash < pre_qf_end) else pre_qf_end
        )
        before_slash_s = tok[auth_start:before_slash_end]
        at_in_before = before_slash_s.rfind("@")
        host_before = before_slash_s[at_in_before + 1:] if at_in_before != -1 else before_slash_s
        if _split_valid_host_port(host_before) is not None:
            at_idx = _find_last_nonslash_at(tok, auth_start, pre_qf_end)
        else:
            at_idx = tok.rfind("@", auth_start, pre_qf_end)
        if at_idx != -1:
            out.append("[REDACTED]@")
            out.append(_redact_matrix_secrets(tok[at_idx + 1:pre_qf_end]))
        else:
            out.append(_redact_matrix_secrets(tok[auth_start:pre_qf_end]))
        if suffix:
            out.append(suffix)
        if trailing_sep:
            out.append(trailing_sep)
        pos = url_end
    return "".join(out)


def _redact_urls_and_fragments(
    text: str,
    secrets: tuple[str, ...],
    *,
    allow_newlines: bool,
) -> str:
    parts = _TOKEN_SPLIT_RE.split(text)
    clean_secrets = tuple(s for s in secrets if type(s) is str and s != "")
    for idx in range(0, len(parts), 2):
        tok = parts[idx]
        if not tok:
            continue
        cand = tok
        promoted = False
        if "%" in tok:
            dec = _bounded_unquote_replace(tok)
            if (
                "://" in dec
                or _BARE_FRAG_RE.search(dec) is not None
                or (dec.startswith("/") and "?" in dec and "=" in dec)
                or _has_bare_secret_query(dec)
                or _has_matrix_secret(dec)
                or any(s in dec for s in clean_secrets)
            ):
                cand = dec
                promoted = True
        if "://" in cand:
            cand = _redact_urls_in_token(cand)
        if "#" in cand:
            frag_re = _BARE_FRAG_PROMOTED_RE if promoted else _BARE_FRAG_RE
            cand = frag_re.sub(r"#\1=[REDACTED]", cand)
        if cand.startswith("/") and "?" in cand and "=" in cand:
            q_idx = cand.find("?")
            cand = cand[:q_idx] + "?[REDACTED]"
        elif "?" in cand and "=" in cand:
            cand = _redact_bare_query_secrets(cand)
        if ";" in cand and "=" in cand:
            cand = _redact_matrix_secrets(cand)
        if promoted:
            cand = _strip_ansi_and_controls(cand, allow_newlines=allow_newlines)
            cand = _redact_pem_blocks(cand)
            cand = _redact_auth_headers(cand)
        parts[idx] = cand
    return "".join(parts)


def _sanitize_output(
    text: object,
    *,
    secrets: tuple[str, ...] = (),
    allow_newlines: bool = True,
) -> str:
    if type(text) is bytes:
        s = text.decode("utf-8", errors="replace")
    elif type(text) is str:
        s = text
    else:
        s = str(text)
    s = _strip_ansi_and_controls(s, allow_newlines=allow_newlines)
    s = _redact_exact_secrets(s, secrets)
    s = _redact_pem_blocks(s)
    s = _redact_auth_headers(s)
    s = _redact_urls_and_fragments(s, secrets, allow_newlines=allow_newlines)
    s = _redact_exact_secrets(s, secrets)
    return s


def _env_secrets() -> tuple[str, ...]:
    vals: list[str] = []
    for name in _CRED_VARS:
        val = os.environ.get(name)
        if type(val) is str and val != "":
            vals.append(val)
    return tuple(vals)


def _write_stderr(
    msg: str,
    *,
    secrets: tuple[str, ...] = (),
    allow_newlines: bool = True,
) -> None:
    print(_sanitize_output(msg, secrets=secrets, allow_newlines=allow_newlines), file=sys.stderr)


def _validate_method(raw: object) -> str:
    if type(raw) is not str or _METHOD_RE.fullmatch(raw) is None:
        raise ValueError("HTTP method must be 1 to 16 ASCII uppercase letters")
    return raw


def _unquote_strict_all_passes(text: str) -> tuple[str, ...]:
    """Return raw plus iteratively percent-decoded forms (strict UTF-8, bounded passes)."""
    passes: list[str] = [text]
    cur = text
    for _ in range(MAX_UNQUOTE_PASSES):
        try:
            nxt = urllib.parse.unquote(cur, encoding="utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise ValueError("path contains malformed UTF-8 percent-encoding") from exc
        if nxt == cur:
            return tuple(passes)
        passes.append(nxt)
        cur = nxt
    raise ValueError("path exceeds maximum percent-encoding nesting depth")


def _normalize_and_validate_path(path: object) -> tuple[str, str, str]:
    """Validate path and return (raw_path_only, unquoted_path_only, query)."""
    if type(path) is not str or path == "":
        raise ValueError("path must be a non-empty string starting with a single '/'")
    if len(path) > MAX_PATH_LEN:
        raise ValueError(f"path exceeds {MAX_PATH_LEN} characters")
    if not path.startswith("/") or path.startswith("//"):
        raise ValueError("path must start with a single '/'")
    if "\\" in path or "#" in path:
        raise ValueError("path must not contain backslashes or fragments")
    if _has_forbidden_char(path, allow_ascii_space=False):
        raise ValueError("path must not contain whitespace, control characters, or surrogates")

    path_only, _sep, query = path.partition("?")
    if "//" in path_only:
        raise ValueError("path must not contain '//'")

    raw_slash_count = path_only.count("/")
    path_passes = _unquote_strict_all_passes(path_only)
    for variant in path_passes:
        if _has_forbidden_char(variant, allow_ascii_space=False):
            raise ValueError("path decodes to forbidden whitespace, control, or surrogate characters")
        if "\\" in variant or "#" in variant or "?" in variant or "//" in variant:
            raise ValueError("path decodes to forbidden delimiter characters")
        if variant.count("/") != raw_slash_count:
            raise ValueError("path must not contain percent-encoded '/'")
        for seg in variant.split("/")[1:]:
            if seg in (".", ".."):
                raise ValueError("path must not contain '.' or '..' segments")

    if query:
        query_passes = _unquote_strict_all_passes(query)
        for q_variant in query_passes:
            if _has_forbidden_char(q_variant, allow_ascii_space=True):
                raise ValueError("query decodes to forbidden control or whitespace characters")
            if "#" in q_variant:
                raise ValueError("query must not contain fragment markers")

    return path_only, path_passes[-1], query


def _strip_matrix_segments(path_only: str) -> str:
    if ";" not in path_only:
        return path_only
    return "/".join(seg.split(";", 1)[0] for seg in path_only.split("/"))


def _is_billable(unquoted_path_only: str) -> bool:
    if type(unquoted_path_only) is not str:
        return False
    path_only = unquoted_path_only.partition("?")[0]
    variants = [path_only]
    cur = path_only
    for _ in range(MAX_UNQUOTE_PASSES):
        nxt = urllib.parse.unquote(cur, encoding="utf-8", errors="replace")
        if nxt == cur:
            break
        variants.append(nxt)
        cur = nxt
    candidates: list[str] = []
    for variant in variants:
        low = _strip_matrix_segments(variant).lower()
        candidates.append(low)
        for prefix in _BILLABLE_PREFIXES:
            if low.startswith(prefix + "/"):
                candidates.append(low[len(prefix):])
    return any(c == b or c.startswith(b + "/") for c in candidates for b in BILLABLE)


def is_destructive(path: str) -> str | None:
    """Return the matched destructive path segment, or None.

    Matches on path SEGMENTS, case-insensitively, not substrings: `/vps/x/getConsoleUrl` is one
    segment ("getconsoleurl") and matches nothing, while `/vps/x/reboot` matches "reboot". Substring
    matching would be both too loose (`/snapshot` inside an unrelated word) and too fragile.
    """
    if type(path) is not str:
        return None
    path_only = path.partition("?")[0]
    variants = [path_only]
    cur = path_only
    for _ in range(MAX_UNQUOTE_PASSES):
        nxt = urllib.parse.unquote(cur, encoding="utf-8", errors="replace")
        if nxt == cur:
            break
        variants.append(nxt)
        cur = nxt
    for variant in variants:
        for seg in variant.strip("/").split("/"):
            base_seg = seg.lower().split(";", 1)[0]
            if base_seg in DESTRUCTIVE:
                return seg
            # `/snapshot/create`, `/reboot:now`, `/reboot;v=1:now` and similar forms.
            if base_seg.split(":", 1)[0] in DESTRUCTIVE:
                return seg
    return None


def _validate_credential(name: str, val: object) -> str:
    if type(val) is not str or val == "":
        raise ValueError(f"{name} must be a non-empty string")
    if len(val) > MAX_CRED_LEN:
        raise ValueError(f"{name} exceeds {MAX_CRED_LEN} characters")
    if val != val.strip() or _has_forbidden_char(val, allow_ascii_space=False):
        raise ValueError(f"{name} must not contain whitespace, control characters, or surrogates")
    return val


def _validate_endpoint_url(endpoint: object) -> urllib.parse.SplitResult:
    if type(endpoint) is not str or endpoint == "":
        raise ValueError("endpoint URL must be a non-empty string")
    if _has_forbidden_char(endpoint, allow_ascii_space=False):
        raise ValueError("endpoint URL contains forbidden characters")
    parts = urllib.parse.urlsplit(endpoint)
    try:
        _ = parts.port
    except ValueError as exc:
        raise ValueError("endpoint URL has an invalid port") from exc
    if parts.username is not None or parts.password is not None:
        raise ValueError("endpoint URL must not contain userinfo")
    if parts.query != "" or parts.fragment != "":
        raise ValueError("endpoint URL must not contain query or fragment")
    host = (parts.hostname or "").lower()
    if not host:
        raise ValueError("endpoint URL must include a host")
    if not (parts.scheme == "https" or (parts.scheme == "http" and host in _LOOPBACK_HOSTS)):
        raise ValueError("endpoint URL must use https (or http on loopback only)")
    if not parts.path.endswith("/1.0"):
        raise ValueError("endpoint URL path must end with '/1.0'")
    return parts


def _validate_url_origin(url: str, expected_parts: urllib.parse.SplitResult) -> None:
    if _has_forbidden_char(url, allow_ascii_space=False):
        raise ValueError("constructed URL contains forbidden characters")
    parts = urllib.parse.urlsplit(url)
    try:
        _ = parts.port
    except ValueError as exc:
        raise ValueError("constructed URL has an invalid port") from exc
    if (
        parts.scheme != expected_parts.scheme
        or parts.netloc != expected_parts.netloc
        or parts.username is not None
        or parts.password is not None
        or parts.fragment != ""
    ):
        raise ValueError("constructed URL origin did not match expected endpoint")


def _read_bounded(resp, limit: int) -> bytes:
    data = resp.read(limit + 1)
    if type(data) is not bytes:
        raise ValueError("unexpected response body type")
    if len(data) > limit:
        raise ValueError(f"response exceeded {limit} byte limit")
    return data


def _parse_auth_time(raw: bytes) -> int:
    try:
        text = raw.decode("ascii", errors="strict").strip()
    except UnicodeDecodeError as exc:
        raise ValueError("API time response was not valid ASCII") from exc
    if _DIGITS_RE.fullmatch(text) is None:
        raise ValueError("API time response was not a positive integer")
    ts = int(text)
    if ts < MIN_EPOCH_TIME or ts > MAX_EPOCH_TIME:
        raise ValueError("API time response was out of allowed range")
    return ts


def _precheck_json(
    text: str,
    *,
    max_bytes: int,
    max_depth: int = MAX_JSON_DEPTH,
    max_nodes: int = MAX_JSON_NODES,
    max_int_digits: int = MAX_JSON_INT_DIGITS,
) -> None:
    if type(text) is not str:
        raise ValueError("JSON input must be a string")
    if len(text) > max_bytes:
        raise ValueError(f"JSON exceeds {max_bytes} byte limit")
    try:
        byte_len = len(text.encode("utf-8", errors="strict"))
    except UnicodeEncodeError as exc:
        raise ValueError("JSON contains lone surrogate") from exc
    if byte_len > max_bytes:
        raise ValueError(f"JSON exceeds {max_bytes} byte limit")

    n = len(text)
    i = 0
    depth = 0
    nodes = 0
    while i < n:
        ch = text[i]
        if ch in (" ", "\t", "\r", "\n", ",", ":"):
            i += 1
            continue
        if ch in ("{", "["):
            depth += 1
            if depth > max_depth:
                raise ValueError(f"JSON exceeds maximum nesting depth of {max_depth}")
            nodes += 1
            if nodes > max_nodes:
                raise ValueError(f"JSON exceeds maximum node count of {max_nodes}")
            i += 1
            continue
        if ch in ("}", "]"):
            depth -= 1
            if depth < 0:
                raise ValueError("unbalanced JSON closing bracket")
            i += 1
            continue
        if ch == '"':
            nodes += 1
            if nodes > max_nodes:
                raise ValueError(f"JSON exceeds maximum node count of {max_nodes}")
            i += 1
            closed = False
            while i < n:
                sc = text[i]
                if sc == "\\":
                    if i + 1 >= n:
                        raise ValueError("unterminated JSON escape sequence")
                    esc = text[i + 1]
                    if esc == "u":
                        hex_part = text[i + 2:i + 6]
                        if _HEX4_RE.fullmatch(hex_part) is None:
                            raise ValueError("invalid JSON unicode escape")
                        code = int(hex_part, 16)
                        if 0xDC00 <= code <= 0xDFFF:
                            raise ValueError("JSON contains lone surrogate")
                        if 0xD800 <= code <= 0xDBFF:
                            if text[i + 6:i + 8] != "\\u":
                                raise ValueError("JSON contains lone surrogate")
                            low_hex = text[i + 8:i + 12]
                            if _HEX4_RE.fullmatch(low_hex) is None:
                                raise ValueError("JSON contains invalid surrogate pair")
                            low_code = int(low_hex, 16)
                            if not (0xDC00 <= low_code <= 0xDFFF):
                                raise ValueError("JSON contains lone surrogate")
                            i += 12
                            continue
                        i += 6
                        continue
                    i += 2
                    continue
                if sc == '"':
                    closed = True
                    i += 1
                    break
                if ord(sc) < 0x20:
                    raise ValueError("unescaped control character in JSON string")
                i += 1
            if not closed:
                raise ValueError("unterminated JSON string")
            continue
        if ch == "-" or ("0" <= ch <= "9"):
            if text.startswith("-Infinity", i):
                raise ValueError("JSON contains non-finite value")
            nodes += 1
            if nodes > max_nodes:
                raise ValueError(f"JSON exceeds maximum node count of {max_nodes}")
            if ch == "-":
                i += 1
            digits = 0
            while i < n and "0" <= text[i] <= "9":
                digits += 1
                if digits > max_int_digits:
                    raise ValueError(f"JSON integer exceeds {max_int_digits} digits")
                i += 1
            if i < n and text[i] == ".":
                i += 1
                while i < n and "0" <= text[i] <= "9":
                    i += 1
            if i < n and text[i] in ("e", "E"):
                i += 1
                if i < n and text[i] in ("+", "-"):
                    i += 1
                while i < n and "0" <= text[i] <= "9":
                    i += 1
            continue
        if ch == "t" and text.startswith("true", i):
            nodes += 1
            if nodes > max_nodes:
                raise ValueError(f"JSON exceeds maximum node count of {max_nodes}")
            i += 4
            continue
        if ch == "f" and text.startswith("false", i):
            nodes += 1
            if nodes > max_nodes:
                raise ValueError(f"JSON exceeds maximum node count of {max_nodes}")
            i += 5
            continue
        if ch == "n" and text.startswith("null", i):
            nodes += 1
            if nodes > max_nodes:
                raise ValueError(f"JSON exceeds maximum node count of {max_nodes}")
            i += 4
            continue
        if text.startswith("NaN", i) or text.startswith("Infinity", i):
            raise ValueError("JSON contains non-finite value")
        raise ValueError("unexpected character in JSON")


def _reject_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    obj: dict[str, object] = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("JSON contains duplicate object key")
        obj[key] = value
    return obj


def _parse_finite_float(raw: str) -> float:
    val = float(raw)
    if not math.isfinite(val):
        raise ValueError("JSON contains non-finite float")
    return val


def _parse_bounded_int(raw: str) -> int:
    digits = raw.removeprefix("-")
    if len(digits) > MAX_JSON_INT_DIGITS:
        raise ValueError(f"JSON integer exceeds {MAX_JSON_INT_DIGITS} digits")
    return int(raw)


def _reject_json_constant(token: str) -> object:
    raise ValueError(f"JSON contains non-finite constant {token}")


def _strict_json_loads(text: str, *, max_bytes: int) -> object:
    _precheck_json(text, max_bytes=max_bytes)
    try:
        return json.loads(
            text,
            object_pairs_hook=_reject_duplicate_keys,
            parse_float=_parse_finite_float,
            parse_int=_parse_bounded_int,
            parse_constant=_reject_json_constant,
        )
    except RecursionError as exc:
        raise ValueError("JSON nesting depth exceeded parser limit") from exc


def fail(msg: str, *, secrets: tuple[str, ...] = ()) -> int:
    clean = _sanitize_output(msg, secrets=secrets or _env_secrets(), allow_newlines=False)
    print(f"ovh-api: {clean}", file=sys.stderr)
    return 2


def _probe_region(base: str, ak: str, ck: str, as_: str) -> str:
    """Ask one region whether it accepts this credential, via /me (read-only).

    Returns '200 ACCEPTED' or 'NNN <message>'. Never raises: a failure here is itself the answer.
    """
    secrets = (ak, ck, as_)
    try:
        expected_parts = _validate_endpoint_url(base)
        time_url = f"{base}/auth/time"
        _validate_url_origin(time_url, expected_parts)
        with _NO_REDIRECT_OPENER.open(time_url, timeout=20) as r:
            delta = _parse_auth_time(_read_bounded(r, MAX_TIME_BYTES)) - int(time.time())
    except urllib.error.HTTPError as e:
        try:
            return f"unreachable (HTTP {e.code})"
        finally:
            e.close()
    except Exception as e:  # noqa: BLE001
        return f"unreachable ({type(e).__name__})"
    now = str(int(time.time()) + delta)
    url = base + "/me"
    try:
        _validate_url_origin(url, expected_parts)
    except ValueError:
        return "failed (invalid URL)"
    sig = "$1$" + hashlib.sha1(f"{as_}+{ck}+GET+{url}++{now}".encode()).hexdigest()
    req = urllib.request.Request(url)
    req.add_header("X-Ovh-Application", ak)
    req.add_header("X-Ovh-Consumer", ck)
    req.add_header("X-Ovh-Timestamp", now)
    req.add_header("X-Ovh-Signature", sig)
    try:
        with _NO_REDIRECT_OPENER.open(req, timeout=30) as r:
            _read_bounded(r, MAX_RESPONSE_BYTES)
            return "200 ACCEPTED"
    except urllib.error.HTTPError as e:
        try:
            try:
                raw_err = _read_bounded(e, MAX_ERROR_BYTES)
                parsed = _strict_json_loads(raw_err.decode("utf-8", errors="strict"), max_bytes=MAX_ERROR_BYTES)
                msg = parsed.get("message", "") if type(parsed) is dict else ""
                if type(msg) is not str:
                    msg = ""
                clean_msg = _sanitize_output(msg[:60], secrets=secrets, allow_newlines=False)
                return f"{e.code} {clean_msg}"
            except Exception:  # noqa: BLE001
                clean_reason = _sanitize_output(e.reason, secrets=secrets, allow_newlines=False)
                return f"{e.code} {clean_reason}"
        finally:
            e.close()
    except Exception as e:  # noqa: BLE001
        return f"failed ({type(e).__name__})"


def main(argv: list[str] | None = None) -> int:
    try:
        return _run(argv)
    except KeyboardInterrupt:
        return 130


def _run(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="One signed OVHcloud API call.")
    p.add_argument("method", help="HTTP method, e.g. GET")
    p.add_argument("path", help="API path, e.g. /vps or /me")
    p.add_argument("body", nargs="?", help="JSON body for POST/PUT")
    p.add_argument("--allow-write", action="store_true",
                   help="permit a non-GET method (the read-only default is deliberate)")
    p.add_argument("--allow-billable", action="store_true",
                   help="permit a billable path; needs a fresh explicit yes per action")
    p.add_argument("--allow-destructive", action="store_true",
                   help="permit a reboot/reinstall/rescue/delete path; NOT implied by --allow-write, "
                        "and needs a fresh explicit yes per action")
    a = p.parse_args(argv)

    try:
        method = _validate_method(a.method)
    except ValueError as exc:
        return fail(str(exc))

    try:
        path_only, unquoted_path_only, _query = _normalize_and_validate_path(a.path)
    except ValueError as exc:
        return fail(f"invalid path: {exc}")

    if method != "GET" and not a.allow_write:
        return fail(f"{method} refused: only GET is allowed by default "
                    "(pass --allow-write once the operator has said yes)")
    if _is_billable(unquoted_path_only) and not a.allow_billable:
        return fail(f"{a.path} refused: billable path. This token can order and bill, so it needs "
                    "a fresh explicit yes per action (pass --allow-billable only after that yes)")
    # Destructive is checked AFTER the write gate and needs its own flag, so `--allow-write` alone
    # can never reboot a box. See the DESTRUCTIVE comment for the incident that produced this.
    if (hit := is_destructive(path_only)) and not a.allow_destructive:
        return fail(f"{a.path} refused: looks destructive (matched {hit!r}). --allow-write does NOT "
                    "cover this. A probe that only wants to know whether a path exists must not be "
                    "able to run it. Pass --allow-destructive only after a fresh explicit yes for "
                    "this specific action.")

    try:
        raw_ak = os.environ["OVH_APPLICATION_KEY"]
        raw_as = os.environ["OVH_APPLICATION_SECRET"]
        raw_ck = os.environ["OVH_CONSUMER_KEY"]
        endpoint_name = os.environ.get("OVH_ENDPOINT", "ovh-us")
    except KeyError as e:
        return fail(f"{e.args[0]} is not set; run this under `sudo-secretspec run`")

    try:
        ak = _validate_credential("OVH_APPLICATION_KEY", raw_ak)
        as_ = _validate_credential("OVH_APPLICATION_SECRET", raw_as)
        ck = _validate_credential("OVH_CONSUMER_KEY", raw_ck)
    except ValueError as exc:
        return fail(str(exc))

    secrets = (ak, as_, ck)

    if type(endpoint_name) is not str or endpoint_name not in ENDPOINTS:
        return fail(
            f"unknown OVH_ENDPOINT {endpoint_name!r}; known: {', '.join(ENDPOINTS)}",
            secrets=secrets,
        )
    endpoint = ENDPOINTS[endpoint_name]
    try:
        expected_parts = _validate_endpoint_url(endpoint)
    except ValueError as exc:
        return fail(f"invalid configured endpoint {endpoint_name!r}: {exc}", secrets=secrets)

    # /v1 and /v2 drop the /1.0, and the signature must cover the final URL.
    use_unversioned = path_only in ("/v1", "/v2") or path_only.startswith(("/v1/", "/v2/"))
    base = endpoint[:-4] if use_unversioned else endpoint
    url = base + a.path
    time_url = f"{base}/auth/time"
    try:
        _validate_url_origin(time_url, expected_parts)
        _validate_url_origin(url, expected_parts)
    except ValueError as exc:
        return fail(str(exc), secrets=secrets)

    body = ""
    if a.body:
        try:
            parsed_body = _strict_json_loads(a.body, max_bytes=MAX_REQUEST_BODY_BYTES)
            body = json.dumps(parsed_body, separators=(",", ":"), allow_nan=False)
        except (ValueError, TypeError) as exc:
            return fail(f"invalid JSON request body: {exc}", secrets=secrets)

    # OVH's clock may differ from ours; ask for the delta first (this call needs no auth).
    try:
        with _NO_REDIRECT_OPENER.open(time_url, timeout=30) as r:
            delta = _parse_auth_time(_read_bounded(r, MAX_TIME_BYTES)) - int(time.time())
    except urllib.error.HTTPError as e:
        try:
            return fail(f"could not read the API time (HTTP {e.code} {e.reason})", secrets=secrets)
        finally:
            e.close()
    except (urllib.error.URLError, http.client.HTTPException, OSError, TimeoutError, UnicodeError, ValueError) as e:
        return fail(f"could not read the API time (is the endpoint reachable?): {e}", secrets=secrets)

    now = str(int(time.time()) + delta)
    signature = "$1$" + hashlib.sha1(
        f"{as_}+{ck}+{method}+{url}+{body}+{now}".encode()
    ).hexdigest()

    req = urllib.request.Request(url, method=method, data=body.encode("utf-8") or None)
    req.add_header("X-Ovh-Application", ak)
    req.add_header("X-Ovh-Consumer", ck)
    req.add_header("X-Ovh-Timestamp", now)
    req.add_header("X-Ovh-Signature", signature)
    if body:
        req.add_header("Content-Type", "application/json")

    try:
        with _NO_REDIRECT_OPENER.open(req, timeout=60) as r:
            raw_resp = _read_bounded(r, MAX_RESPONSE_BYTES)
            resp_text = raw_resp.decode("utf-8", errors="strict") or "null"
            parsed_resp = _strict_json_loads(resp_text, max_bytes=MAX_RESPONSE_BYTES)
            print(json.dumps(parsed_resp, indent=2, allow_nan=False))
            return 0
    except urllib.error.HTTPError as e:
        raw_detail = ""
        try:
            try:
                raw_detail = _read_bounded(e, MAX_ERROR_BYTES).decode("utf-8", errors="replace")
            except (http.client.HTTPException, OSError, TimeoutError, ValueError) as read_exc:
                raw_detail = f"(could not read error body: {read_exc})"
            reason_clean = _sanitize_output(e.reason, secrets=secrets, allow_newlines=False)
            detail_clean = _sanitize_output(raw_detail, secrets=secrets, allow_newlines=True)
            print(f"HTTP {e.code} {reason_clean}\n{detail_clean}", file=sys.stderr)
            # Name the two failures people misread as network problems.
            if e.code == 403 and "NOT_GRANTED_CALL" in raw_detail:
                _write_stderr(
                    "hint: the credential's rights do not cover this call "
                    "(a missing Rights row; `*` does not include the parent path)",
                    secrets=secrets,
                )
            elif e.code == 401 or "application key is invalid" in raw_detail.lower():
                # A wrong OVH_ENDPOINT produces exactly this, and it reads like a rights failure.
                # Test the credential against all three regions so the answer is evidence, not a guess.
                _write_stderr(
                    "hint: this usually means OVH_ENDPOINT names the wrong region for this credential.\n"
                    "      Testing all three regions with /me (read-only):",
                    secrets=secrets,
                )
                for name, base_url in ENDPOINTS.items():
                    if name == endpoint_name:
                        continue
                    status = _probe_region(base_url, ak, ck, as_)
                    mark = "  <-- try this one" if status.startswith("200") else ""
                    _write_stderr(f"        {name:8} {status}{mark}", secrets=secrets)
                _write_stderr(
                    f"      Your OVH_ENDPOINT is {endpoint_name!r}. Fix it with:\n"
                    f"        printf '<region>' | sudo-secretspec set OVH_ENDPOINT --reason '...'",
                    secrets=secrets,
                )
            return 1
        finally:
            e.close()
    except (urllib.error.URLError, http.client.HTTPException, OSError, TimeoutError, UnicodeError, ValueError) as e:
        _write_stderr(f"ovh-api: request failed: {e}", secrets=secrets, allow_newlines=False)
        return 1


if __name__ == "__main__":
    sys.exit(main())
