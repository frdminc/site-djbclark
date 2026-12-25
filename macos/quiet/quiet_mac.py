#!/usr/bin/env python3
"""Keep a Mac from spending RAM and CPU on Apple background daemons.

SIGSTOP does not free RAM a process already holds. It stops that process
from allocating more, and launchd will not start a second copy while the
job has not exited. The memory win is freezing them early, TERMing the
one-shots, keeping Spotlight indexing off, and emptying the CoreSpotlight
semantic caches. A stopped process cannot answer launchd's shutdown
SIGTERM, so install also loads a thaw agent.

People without the rest of ~/ops run this via the justfile in macos/.
This machine's site watchdog (bin/apple_daemon_ban.sh) calls `empty-stores`
and otherwise keeps its own freeze loop; tests/test_quiet_mac.py checks
that both sides name the same daemons.
"""

from __future__ import annotations

import datetime as dt
import errno
import fcntl
import grp
import math
import os
import platform
import plistlib
import secrets
import selectors
import shutil
import signal
import stat
import subprocess
import sys
import time
import unicodedata
from dataclasses import dataclass
from pathlib import Path
from xml.parsers import expat

# Bump when the installed behavior changes. `just upgrade` re-runs install
# when the copy under ~/.local/libexec/quiet-mac is older than this.
VERSION = "1.1.0"
LABEL_ENFORCE = "com.quiet-mac.enforce"
LABEL_THAW = "com.quiet-mac.thaw"
SITE_THAW = "com.djbclark.shutdown-thaw"
ROOT_LIB = Path("/usr/local/libexec/quiet-mac")
SUDOERS = Path("/etc/sudoers.d/quiet-mac")
HELPER = ROOT_LIB / "quiet-mac-root"
HELPER_REVERT = ROOT_LIB / "quiet-mac-root-revert"
INTERVAL_S = 60
UNFROZEN_LIMIT_S = 120
STORE_CAP_BYTES = 50 * 1024 * 1024
PLOCATE_DB_MAX_AGE_H = 36
PLOCATE_NIGHTLY_LABELS = (
    "com.djbclark.plocate-updatedb",
    "sh.brew.plocate",
    "homebrew.mxcl.plocate",
)
PROFILE_ID = "com.djbclark.no-apple-intelligence"
PROFILE_DISPLAY = "No Apple Intelligence (djbclark)"
PROFILE_SETTINGS_URL = "x-apple.systempreferences:com.apple.Profiles-Settings.extension"
PROFILE_WAIT_S = 8 * 60
NAG_INTERVAL_S = 6 * 3600
SUDO_NAG = (
    "NAG: the system-domain half has not been applied. It needs one\n"
    "administrator click (Touch ID works; Enter and Esc do not decide).\n"
    "  just install        # user half, root helper, system flags, plocate, profile\n"
    "  just system-flags   # only the root helper, after install wrote it\n"
    "doctor and status keep reporting this until those flags are set."
)
PROFILE_NAG = (
    "NAG: the Apple Intelligence profile is not installed. macOS will not\n"
    "install a configuration profile from the command line. just install\n"
    "opens it and prints the System Settings steps. doctor and status keep\n"
    "reporting this until the profile is installed."
)
SEMANTIC_STORES = (
    "Library/Metadata/CoreSpotlight/DocumentProcessing",
    "Library/Metadata/CoreSpotlight/SpotlightKnowledgeEvents",
    "Library/Metadata/CoreSpotlight/SpotlightKnowledge",
)
NIGHTLY_NAMES = (
    "neofinder-stub-export.py",
    "neofinder-spotlight-batch.sh",
    "neofinder-catalog-update",
)
ACTIONS = frozenset({"freeze", "term", "flag"})
DOMAINS = frozenset({"gui", "user", "system"})

HELP = (
    """\
quiet-mac — freeze the Apple daemons that grow in the background

  status                 desired state, then errors and warnings
  doctor                 errors, warnings, and the sudo nag; exit 1 on errors
  check                  exit 0 and no output when the daemon policy holds
  enforce                one fix pass (the 60s agent runs this)
  install                idempotent: flags, fixer, thaw, root helper, plocate, profile
  profile                open the Apple Intelligence profile and print the steps
  upgrade                install this checkout when it is newer
  system-flags           system-domain disable flags (the step that needs sudo)
  empty-stores           empty CoreSpotlight semantic caches over 50 MiB
  recovery               how to open Recovery on this Mac; does not reboot
  snapshot               write status and doctor to ~/.local/state/quiet-mac
  revert                 turn the daemons back on and remove quiet-mac
  factory                Apple's shipping behavior: flags, Spotlight, profile
  uninstall              remove quiet-mac and continue anything it froze
  thaw-wait              stay running; on SIGTERM, thaw stopped processes

Needs python3.9+ and Homebrew. `just install` from macos/ is the entry.
Version """
    + VERSION
    + """.
"""
)

# --- Hardening constants & exact-type guards -------------------------------

_DEFAULT_SUBPROCESS_TIMEOUT_S = 20.0
_MAX_SUBPROCESS_TIMEOUT_S = 86400.0
_INTERACTIVE_SUBPROCESS_TIMEOUT_S = 300.0
_DEFAULT_SUBPROCESS_MAX_BYTES = 4 * 1024 * 1024
_KILL_GRACE_S = 1.0

_MAX_READ_BYTES = 4 * 1024 * 1024
_MAX_POLICY_BYTES = 1024 * 1024
_MAX_PLIST_BYTES = 1024 * 1024
_MAX_PLIST_DEPTH = 32
_MAX_PLIST_NODES = 10_000
_MAX_LOG_TAIL_BYTES = 256 * 1024
_MAX_WALK_DEPTH = 64

_FSYNC_IGNORED_ERRNOS = frozenset(
    code
    for code in (
        errno.EINVAL,
        errno.EROFS,
        getattr(errno, "ENOTSUP", errno.EINVAL),
        getattr(errno, "EOPNOTSUPP", errno.EINVAL),
    )
)

_DIR_OPEN_FLAGS = (
    os.O_RDONLY
    | getattr(os, "O_DIRECTORY", 0)
    | getattr(os, "O_NOFOLLOW", 0)
    | getattr(os, "O_NONBLOCK", 0)
    | getattr(os, "O_CLOEXEC", 0)
)
_FILE_READ_FLAGS = (
    os.O_RDONLY
    | getattr(os, "O_NOFOLLOW", 0)
    | getattr(os, "O_NONBLOCK", 0)
    | getattr(os, "O_CLOEXEC", 0)
)
_TMP_WRITE_FLAGS = (
    os.O_WRONLY
    | os.O_CREAT
    | os.O_EXCL
    | getattr(os, "O_NOFOLLOW", 0)
    | getattr(os, "O_NONBLOCK", 0)
    | getattr(os, "O_CLOEXEC", 0)
)
_APPEND_WRITE_FLAGS = (
    os.O_WRONLY
    | os.O_CREAT
    | os.O_APPEND
    | getattr(os, "O_NOFOLLOW", 0)
    | getattr(os, "O_NONBLOCK", 0)
    | getattr(os, "O_CLOEXEC", 0)
)
_LOCK_OPEN_FLAGS = (
    os.O_RDWR
    | os.O_CREAT
    | getattr(os, "O_NOFOLLOW", 0)
    | getattr(os, "O_NONBLOCK", 0)
    | getattr(os, "O_CLOEXEC", 0)
)

_REDACTED = "[REDACTED]"
_PEM_BEGIN = "-----" + "BEGIN "
_PEM_END = "-----" + "END "
_HDR_AUTH = "author" + "ization"
_HDR_PROXY_AUTH = "proxy-" + "authorization"
_STANDARD_URL_SCHEMES = frozenset(
    {"http", "https", "ftp", "ftps", "ssh", "git", "ws", "wss"}
)
_SCHEME_CHARS = frozenset(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+._-"
)
_IPV6_HOST_CHARS = frozenset("0123456789abcdefABCDEF:.")
_HOST_CHARS = frozenset(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-_"
)
_PEM_LABEL_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-")
_B64_LINE_CHARS = frozenset(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/= \t"
)
_PEM_META_PREFIXES = (
    "proc-type:",
    "dek-info:",
    "version:",
    "comment:",
    "hash:",
    "charset:",
)
_CHUNK_STOP_CHARS = frozenset(" \t\n\r\"'<>(){}|")
_SENSITIVE_KEYS = frozenset(
    {
        "token",
        "access_token",
        "id_token",
        "refresh_token",
        "auth_token",
        "api_token",
        "bearer_token",
        "csrf_token",
        "xsrf_token",
        "session_token",
        "reset_token",
        "invite_token",
        "oauth_token",
        "device_token",
        "sas_token",
        "cf_access_token",
        "pat",
        "jwt",
        "key",
        "api_key",
        "apikey",
        "access_key",
        "secret_key",
        "private_key",
        "client_key",
        "signing_key",
        "auth_key",
        "master_key",
        "encryption_key",
        "x_api_key",
        "keyid",
        "subscription_key",
        "awsaccesskeyid",
        "secret",
        "client_secret",
        "app_secret",
        "webhook_secret",
        "shared_secret",
        "api_secret",
        "password",
        "passwd",
        "pass",
        "pwd",
        "pw",
        "passphrase",
        "cred",
        "credential",
        "credentials",
        "auth",
        "authorization",
        "proxy_authorization",
        "authcode",
        "auth_code",
        "oauth_code",
        "verification_code",
        "session",
        "sessionid",
        "session_id",
        "sessid",
        "sid",
        "jsessionid",
        "phpsessid",
        "phpsessionid",
        "aspsessionid",
        "cfid",
        "cftoken",
        "csrf",
        "xsrf",
        "cookie",
        "set_cookie",
        "sig",
        "signature",
        "sharedaccesssignature",
        "hmac",
        "x_amz_signature",
        "x_amz_security_token",
        "x_amz_credential",
        "x_goog_signature",
        "x_goog_credential",
        "x_goog_security_token",
    }
)
_SENSITIVE_SUFFIXES = (
    "_token",
    "_secret",
    "_password",
    "_passwd",
    "_pwd",
    "_passphrase",
    "_api_key",
    "_apikey",
    "_access_key",
    "_private_key",
    "_signing_key",
    "_signature",
    "_credential",
    "_credentials",
    "_session",
    "_sessionid",
    "_sessid",
    "_auth",
    "_cookie",
    "_jwt",
)
_MAX_SCRUB_DEPTH = 4
_MAX_UNQUOTE_ROUNDS = 4
_MACOS_ROOT_ALIASES = ("var", "tmp", "etc")
_SAFE_LABEL_CHARS = frozenset(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-"
)
_SAFE_USER_CHARS = frozenset(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-"
)
_TRUE_FLAGS = frozenset({"1", "true", "True", "TRUE", "yes", "Yes", "YES"})
_FALSE_FLAGS = frozenset({"0", "false", "False", "FALSE", "no", "No", "NO"})
_ALLOWED_PLIST_PRIMS = (str, int, float, bool, bytes)


_FORBIDDEN_UNICODE_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})


def _has_control_chars(text: str, *, allow_newline: bool = False) -> bool:
    for ch in text:
        if allow_newline and ch == "\n":
            continue
        if unicodedata.category(ch) in _FORBIDDEN_UNICODE_CATEGORIES:
            return True
    return False


def _split_lines(text: str) -> list[str]:
    """Split strictly on '\\n', ignoring CR-only and Unicode line breaks."""
    if type(text) is not str:
        raise TypeError("text must be str")
    if not text:
        return []
    parts = text.split("\n")
    if parts and parts[-1] == "":
        parts.pop()
    return [part.removesuffix("\r") for part in parts]


def _split_lines_keepends(text: str) -> list[str]:
    """Split strictly on '\\n' while keeping '\\n' line endings."""
    if type(text) is not str:
        raise TypeError("text must be str")
    if not text:
        return []
    parts = text.split("\n")
    out: list[str] = []
    last = len(parts) - 1
    for idx, part in enumerate(parts):
        if idx < last:
            out.append(part + "\n")
        elif part:
            out.append(part)
    return out


def _validate_abs_path_str(raw: object, label: str = "path") -> str:
    if type(raw) is not str:
        raise ValueError(f"{label} must be str")
    if not raw or not raw.startswith("/"):
        raise ValueError(f"{label} must be an absolute path")
    if _has_control_chars(raw):
        raise ValueError(f"{label} contains control characters")
    if ".." in raw.split("/"):
        raise ValueError(f"{label} must not contain '..'")
    return raw


def _validate_single_name(name: object, label: str = "name") -> str:
    if type(name) is not str:
        raise ValueError(f"{label} must be str")
    if not name or name in (".", "..") or "/" in name:
        raise ValueError(f"{label} must be a single path component")
    if _has_control_chars(name):
        raise ValueError(f"{label} contains control characters")
    return name


def _validate_launchctl_token(token: object, label: str) -> str:
    if type(token) is not str or not token or token.startswith("-"):
        raise ValueError(f"invalid {label}")
    if _has_control_chars(token) or any(ch in token for ch in " \t"):
        raise ValueError(f"invalid {label}")
    return token


def _validate_timeout(timeout: object) -> float:
    if type(timeout) is bool or (type(timeout) is not int and type(timeout) is not float):
        raise ValueError("timeout must be a real int or float")
    try:
        value = float(timeout)
    except OverflowError as exc:
        raise ValueError("timeout overflow") from exc
    if not math.isfinite(value) or value <= 0.0:
        raise ValueError("timeout must be finite and positive")
    if value > _MAX_SUBPROCESS_TIMEOUT_S:
        raise ValueError(f"timeout exceeds {_MAX_SUBPROCESS_TIMEOUT_S}s")
    return value


def _env_path_or_none(name: str) -> Path | None:
    if name not in os.environ:
        return None
    return Path(_validate_abs_path_str(os.environ[name], name))


def _env_flag(name: str) -> bool:
    if name not in os.environ:
        return False
    raw = os.environ[name]
    if type(raw) is not str or not raw or _has_control_chars(raw):
        raise ValueError(f"invalid {name}")
    if raw in _TRUE_FLAGS:
        return True
    if raw in _FALSE_FLAGS:
        return False
    raise ValueError(f"invalid {name}")


# --- O(N) ECMA-48 ANSI/control stripper and secret scrubber ----------------


def _is_csi_param(code: int) -> bool:
    return 0x30 <= code <= 0x3F


def _is_csi_inter(code: int) -> bool:
    return 0x20 <= code <= 0x2F


def _is_csi_final(code: int) -> bool:
    return 0x40 <= code <= 0x7E


def _skip_csi(text: str, pos: int, length: int) -> int:
    in_inter = False
    while pos < length:
        code = ord(text[pos])
        if _is_csi_final(code):
            return pos + 1
        if _is_csi_param(code):
            if in_inter:
                return pos
            pos += 1
            continue
        if _is_csi_inter(code):
            in_inter = True
            pos += 1
            continue
        if code in (0x18, 0x1A):
            return pos + 1
        return pos
    return pos


def _skip_string_seq(text: str, pos: int, length: int, *, allow_bel: bool) -> int:
    while pos < length:
        code = ord(text[pos])
        if allow_bel and code == 0x07:
            return pos + 1
        if code == 0x9C:
            return pos + 1
        if code in (0x18, 0x1A):
            return pos + 1
        if code == 0x1B:
            if pos + 1 < length and text[pos + 1] == "\\":
                return pos + 2
            return pos
        pos += 1
    return pos


def _strip_ansi_and_controls(text: str, *, keep_newlines: bool = True) -> str:
    """Manual O(N) ECMA-48 ANSI/control stripper (no regex)."""
    length = len(text)
    if length == 0:
        return text
    if text.isascii():
        if text.isprintable():
            return text
        if keep_newlines and "\n" in text and all(
            line.isprintable() for line in text.split("\n")
        ):
            return text
    out: list[str] | None = None
    clean_start = 0
    pos = 0
    while pos < length:
        code = ord(text[pos])
        if (0x20 <= code < 0x7F) or code > 0x9F or (keep_newlines and code == 0x0A):
            pos += 1
            continue
        if out is None:
            out = []
        if pos > clean_start:
            out.append(text[clean_start:pos])
        if code == 0x1B:
            if pos + 1 >= length:
                pos += 1
            else:
                nxt = text[pos + 1]
                nxt_code = ord(nxt)
                if nxt == "[":
                    pos = _skip_csi(text, pos + 2, length)
                elif nxt == "]":
                    pos = _skip_string_seq(text, pos + 2, length, allow_bel=True)
                elif nxt in ("P", "X", "^", "_"):
                    pos = _skip_string_seq(text, pos + 2, length, allow_bel=False)
                elif nxt == "/":
                    # Preserve literal paths after bare ESC (e.g. ESC + /def -> /def).
                    pos += 1
                elif nxt in ("#", "%", "(", ")", "*", "+"):
                    if pos + 2 < length and 0x30 <= ord(text[pos + 2]) <= 0x7E:
                        pos += 3
                    else:
                        pos += 1
                elif 0x30 <= nxt_code <= 0x7E:
                    pos += 2
                else:
                    pos += 1
        elif code == 0x9B:
            pos = _skip_csi(text, pos + 1, length)
        elif code == 0x9D:
            pos = _skip_string_seq(text, pos + 1, length, allow_bel=True)
        elif code in (0x90, 0x98, 0x9E, 0x9F):
            pos = _skip_string_seq(text, pos + 1, length, allow_bel=False)
        else:
            pos += 1
        clean_start = pos
    if out is None:
        return text
    if clean_start < length:
        out.append(text[clean_start:length])
    return "".join(out)


_HEX_PAIR_TO_CHR = {
    f"{hi}{lo}": chr(int(hi + lo, 16))
    for hi in "01234567"
    for lo in "0123456789abcdefABCDEF"
}


def _unquote_once(text: str) -> str:
    if "%" not in text:
        return text
    parts = text.split("%")
    out: list[str] = [parts[0]]
    changed = False
    lut = _HEX_PAIR_TO_CHR
    for part in parts[1:]:
        if len(part) >= 2:
            mapped = lut.get(part[:2])
            if mapped is not None:
                out.append(mapped)
                out.append(part[2:])
                changed = True
                continue
        out.append("%")
        out.append(part)
    if not changed:
        return text
    return "".join(out)


def _unquote_bounded(text: str, rounds: int = _MAX_UNQUOTE_ROUNDS) -> str:
    cur = text
    for _ in range(rounds):
        if "%" not in cur:
            break
        nxt = _unquote_once(cur)
        if nxt == cur:
            break
        cur = nxt
    return cur


def _is_sensitive_key(key: str, *, allow_pct: bool = True) -> bool:
    if len(key) < 2:
        return False
    if allow_pct and "%" in key:
        key = _unquote_bounded(key)
    lowered = key.lower()
    if "-" in lowered:
        lowered = lowered.replace("-", "_")
    if lowered in _SENSITIVE_KEYS:
        return True
    if "_" in lowered:
        for suffix in _SENSITIVE_SUFFIXES:
            if lowered.endswith(suffix):
                return True
    return False


def _is_pem_meta_or_b64_line(line: str) -> bool:
    stripped = line.strip()
    if not stripped:
        return False
    low = stripped.lower()
    for prefix in _PEM_META_PREFIXES:
        if low.startswith(prefix):
            return True
    if all(ch in _B64_LINE_CHARS for ch in stripped):
        return True
    return len(stripped) >= 8 and " " not in stripped and "\t" not in stripped and all(
        ch.isascii() and (ch.isalnum() or ch in "_+/=-") for ch in stripped
    )


def _scrub_pem_blocks(text: str) -> str:
    first = text.find(_PEM_BEGIN)
    if first == -1:
        return text
    length = len(text)
    begin_len = len(_PEM_BEGIN)
    end_len = len(_PEM_END)
    out: list[str] = [text[:first]]
    pos = first
    cached_end = -2
    cached_begin = first
    cached_dash5 = -2
    cached_nl = -2
    last_bare_redacted = False

    while pos < length:
        if cached_begin != -1 and cached_begin < pos:
            cached_begin = text.find(_PEM_BEGIN, pos)
        if cached_begin == -1:
            out.append(text[pos:])
            break
        if cached_begin > pos:
            gap = text[pos:cached_begin]
            if not (last_bare_redacted and not gap.strip(" \t")):
                out.append(gap)
                last_bare_redacted = False
        i = cached_begin
        if cached_nl != -1 and cached_nl < i:
            cached_nl = text.find("\n", i)
        line_end = length if cached_nl == -1 else cached_nl
        after_begin = i + begin_len
        next_begin = text.find(_PEM_BEGIN, after_begin)
        cached_begin = next_begin
        if cached_dash5 != -1 and cached_dash5 < after_begin:
            cached_dash5 = text.find("-----", after_begin)
        has_hdr_close = (
            cached_dash5 != -1
            and cached_dash5 < line_end
            and (next_begin == -1 or cached_dash5 < next_begin)
            and (cached_dash5 - after_begin) <= 80
        )
        if has_hdr_close:
            hdr_close = cached_dash5 + 5
            if cached_end == -2 or (cached_end != -1 and cached_end < hdr_close):
                cached_end = text.find(_PEM_END, hdr_close)
            if cached_end != -1:
                after_end = cached_end + end_len
                if cached_nl != -1 and cached_nl < cached_end:
                    cached_nl = text.find("\n", cached_end)
                end_line_end = length if cached_nl == -1 else cached_nl
                if cached_dash5 != -1 and cached_dash5 < after_end:
                    cached_dash5 = text.find("-----", after_end)
                if (
                    cached_dash5 != -1
                    and cached_dash5 < end_line_end
                    and (cached_dash5 - after_end) <= 80
                ):
                    pos = cached_dash5 + 5
                else:
                    pos = end_line_end
                out.append(_REDACTED)
                last_bare_redacted = False
                continue
            # Truncated PEM block with header and no matching END marker.
            pos = line_end
            while pos < length and text[pos] == "\n":
                nxt_nl = text.find("\n", pos + 1)
                nxt_end = length if nxt_nl == -1 else nxt_nl
                if _is_pem_meta_or_b64_line(text[pos + 1 : nxt_end]):
                    pos = nxt_end
                else:
                    break
            out.append(_REDACTED)
            last_bare_redacted = False
            continue
        # Bare BEGIN marker without closing dashes.
        stop = line_end if next_begin == -1 or next_begin > line_end else next_begin
        j = after_begin
        while j < stop and (text[j] in _PEM_LABEL_CHARS or text[j] == " "):
            if text[j] == " " and (j + 1 >= stop or text[j + 1] not in _PEM_LABEL_CHARS):
                break
            j += 1
        if not last_bare_redacted:
            out.append(_REDACTED)
        last_bare_redacted = True
        pos = j
    return "".join(out)


def _is_header_name_char(ch: str) -> bool:
    return ch.isascii() and (ch.isalnum() or ch in ("_", "-"))


_AUTH_CLOSERS = ("}", "]", ")")
_AUTH_BRACE_CLOSERS = ("}", ")")
_BARE_AUTH_SCHEMES = frozenset(
    {
        "bea" + "rer",
        "ba" + "sic",
        "to" + "ken",
        "di" + "gest",
        "ha" + "wk",
        "oa" + "uth",
        "nego" + "tiate",
        "nt" + "lm",
        "aws4-hmac-sha256",
    }
)


def _skip_escaped_quote(text: str, pos: int, limit: int) -> tuple[int, int, str]:
    """Skip optional \\* before ' or \"; return (end_pos, bs_count, quote)."""
    p = pos
    while p < limit and text[p] == "\\":
        p += 1
    if p < limit and text[p] in ('"', "'"):
        return p + 1, p - pos, text[p]
    return pos, 0, ""


def _is_closing_bs_run(run_len: int, bs_count: int) -> bool:
    if run_len == bs_count:
        return True
    if bs_count > 0 and (bs_count & (bs_count + 1)) == 0:
        step = 2 * (bs_count + 1)
        return run_len >= bs_count and (run_len - bs_count) % step == 0
    return False


def _consume_quoted(text: str, pos: int, limit: int, quote: str = '"') -> int:
    # Assumes text[pos] == quote.
    pos += 1
    while pos < limit:
        ch = text[pos]
        if ch == "\\":
            pos += 2 if pos + 1 < limit else 1
            continue
        if ch == quote:
            return pos + 1
        pos += 1
    return limit


def _consume_esc_quoted(
    text: str, pos: int, limit: int, bs_count: int, quote: str
) -> int:
    # Assumes text[pos : pos + bs_count] == "\\" * bs_count and text[pos + bs_count] == quote.
    if bs_count == 0:
        return _consume_quoted(text, pos, limit, quote)
    is_pow2_m1 = (bs_count & (bs_count + 1)) == 0
    p = pos + bs_count + 1
    while p < limit:
        ch = text[p]
        if ch == "\\":
            run_start = p
            while p < limit and text[p] == "\\":
                p += 1
            if p < limit and text[p] == quote:
                run_len = p - run_start
                if _is_closing_bs_run(run_len, bs_count):
                    return p + 1
                if run_len < bs_count or (is_pow2_m1 and run_len % 2 == 0):
                    return p
                p += 1
            continue
        if ch == quote:
            return p
        p += 1
    return limit


def _starts_with_header_key_at(text: str, pos: int, limit: int) -> bool:
    if pos >= limit:
        return False
    q_end, bs_count, quote = _skip_escaped_quote(text, pos, limit)
    if quote:
        p = q_end
        while p < limit and _is_header_name_char(text[p]):
            p += 1
        if p == q_end:
            return False
        c_end, c_bs, c_q = _skip_escaped_quote(text, p, limit)
        if c_q != quote or c_bs != bs_count:
            return False
        p = c_end
        while p < limit and text[p] in (" ", "\t"):
            p += 1
        return p < limit and text[p] == ":"
    p = pos
    while p < limit and _is_header_name_char(text[p]):
        p += 1
    return p > pos and p < limit and text[p] == ":"


def _is_boundary_after_delim(text: str, pos: int, limit: int) -> bool:
    scan = pos
    while scan < limit and text[scan] in (" ", "\t", ",", ";"):
        scan += 1
    if (
        scan >= limit
        or text[scan] in ("|", "\r")
        or text[scan] in _AUTH_BRACE_CLOSERS
    ):
        return True
    return _starts_with_header_key_at(text, scan, limit)


def _is_auth_closer_at(
    text: str, pos: int, limit: int, open_brackets: int = 0
) -> bool:
    if pos >= limit or text[pos] not in _AUTH_CLOSERS:
        return False
    ch0 = text[pos]
    nxt = pos + 1
    if ch0 == "]":
        if open_brackets <= 0:
            return False
        if nxt < limit and text[nxt] == "]":
            return False
        while nxt < limit:
            ch = text[nxt]
            if ch in ("|", "\r") or ch in _AUTH_BRACE_CLOSERS:
                return True
            if ch in ('"', "'"):
                nxt += 1
                continue
            if ch == "\\":
                q_end, _bs, quote = _skip_escaped_quote(text, nxt, limit)
                if quote:
                    nxt = q_end
                    continue
                return False
            if ch in (" ", "\t", ",", ";"):
                return _is_boundary_after_delim(text, nxt, limit)
            return False
        return True
    saw_quote = False
    while nxt < limit:
        ch = text[nxt]
        if ch in _AUTH_CLOSERS:
            return True
        if ch in ("|", "\r"):
            return True
        if ch in (" ", "\t", ",", ";"):
            if not saw_quote:
                return True
            return _is_boundary_after_delim(text, nxt, limit)
        if ch in ('"', "'"):
            saw_quote = True
            nxt += 1
            continue
        if ch == "\\":
            q_end, _bs, quote = _skip_escaped_quote(text, nxt, limit)
            if quote:
                saw_quote = True
                nxt = q_end
                continue
        return False
    return True


def _match_closing_quote_at(
    text: str,
    pos: int,
    limit: int,
    bs_count: int,
    quote: str,
    open_brackets: int = 0,
) -> int:
    """Return index after closing quote if pos starts a valid boundary, else -1."""
    if not quote or pos >= limit:
        return -1
    if bs_count == 0:
        if text[pos] != quote:
            return -1
        after = pos + 1
    else:
        if text[pos] != "\\":
            return -1
        q_end, run_len, found_q = _skip_escaped_quote(text, pos, limit)
        if found_q != quote or not _is_closing_bs_run(run_len, bs_count):
            return -1
        after = q_end
    if (
        after >= limit
        or text[after] in ("|", "\r")
        or _is_auth_closer_at(text, after, limit, open_brackets)
    ):
        return after
    scan = after
    while scan < limit and text[scan] in (" ", "\t", ",", ";"):
        scan += 1
    if (
        scan >= limit
        or text[scan] in ("|", "\r")
        or _is_auth_closer_at(text, scan, limit, open_brackets)
    ):
        return after
    if scan > after and _starts_with_header_key_at(text, scan, limit):
        return after
    return -1


def _consume_auth_token(
    text: str,
    pos: int,
    limit: int,
    open_brackets: int = 0,
    close_bs: int = 0,
    close_quote: str = "",
) -> int:
    start = pos
    if pos < limit and text[pos] in ('"', "'"):
        if (
            close_quote == text[pos]
            and close_bs == 0
            and _match_closing_quote_at(
                text, pos, limit, 0, close_quote, open_brackets
            )
            != -1
        ):
            return pos
        return _consume_quoted(text, pos, limit, text[pos])
    if pos < limit and text[pos] == "\\":
        q_end, bs_count, quote = _skip_escaped_quote(text, pos, limit)
        if quote:
            if (
                close_quote == quote
                and _is_closing_bs_run(bs_count, close_bs)
                and _match_closing_quote_at(
                    text, pos, limit, close_bs, close_quote, open_brackets
                )
                != -1
            ):
                return pos
            return _consume_esc_quoted(text, pos, limit, bs_count, quote)
    while pos < limit:
        ch = text[pos]
        if ch in (" ", "\t", "|", "\r"):
            break
        if (
            pos > start
            and ch in _AUTH_BRACE_CLOSERS
            and _is_auth_closer_at(text, pos, limit, open_brackets)
        ):
            break
        if (
            close_quote
            and close_bs == 0
            and ch == close_quote
            and _match_closing_quote_at(
                text, pos, limit, 0, close_quote, open_brackets
            )
            != -1
        ):
            break
        if ch == "\\":
            if close_quote and close_bs > 0:
                q_end, run_len, found_q = _skip_escaped_quote(text, pos, limit)
                if (
                    found_q == close_quote
                    and _is_closing_bs_run(run_len, close_bs)
                    and _match_closing_quote_at(
                        text, pos, limit, close_bs, close_quote, open_brackets
                    )
                    != -1
                ):
                    break
                if q_end > pos:
                    pos = q_end
                    continue
                p = pos
                while p < limit and text[p] == "\\":
                    p += 1
                pos = p
                continue
            pos += 2 if pos + 1 < limit else 1
            continue
        if ch == '"' or (ch == "'" and pos > start and text[pos - 1] == "="):
            pos = _consume_quoted(text, pos, limit, ch)
            break
        pos += 1
    return pos


def _looks_like_header_key(token: str) -> bool:
    if not token.endswith(":") or len(token) < 2:
        return False
    stem = token[:-1]
    if not stem.isascii():
        return False
    return stem.replace("-", "").replace("_", "").isalnum()


def _looks_like_header_key_at(text: str, start: int, end: int, limit: int) -> bool:
    token = text[start:end]
    if _looks_like_header_key(token):
        return True
    q_end, bs_count, quote = _skip_escaped_quote(text, start, end)
    if quote:
        close_len = bs_count + 1
        if (
            end - q_end >= close_len + 1
            and text[end - 1] == quote
            and all(ch == "\\" for ch in text[end - close_len : end - 1])
        ):
            inner = text[q_end : end - close_len]
            if (
                inner
                and inner.isascii()
                and inner.replace("-", "").replace("_", "").isalnum()
            ):
                p = end
                while p < limit and text[p] in (" ", "\t"):
                    p += 1
                if p < limit and text[p] == ":":
                    return True
    return False


def _consume_auth_tail(
    text: str,
    cur: int,
    limit: int,
    trim_floor: int | None = None,
    open_brackets: int = 0,
    close_bs: int = 0,
    close_quote: str = "",
) -> int:
    floor = cur if trim_floor is None else trim_floor
    while cur < limit:
        if text[cur] in ("|", "\r") or _is_auth_closer_at(
            text, cur, limit, open_brackets
        ):
            while cur > floor and text[cur - 1] in (",", ";"):
                cur -= 1
            break
        if (
            close_quote
            and _match_closing_quote_at(
                text, cur, limit, close_bs, close_quote, open_brackets
            )
            != -1
        ):
            while cur > floor and text[cur - 1] in (",", ";"):
                cur -= 1
            break
        if text[cur] == "]":
            cur += 1
            continue
        scan = cur
        while scan < limit and text[scan] in (" ", "\t", ",", ";"):
            scan += 1
        if (
            scan >= limit
            or text[scan] in ("|", "\r")
            or _is_auth_closer_at(text, scan, limit, open_brackets)
        ):
            while cur > floor and text[cur - 1] in (",", ";"):
                cur -= 1
            break
        if (
            close_quote
            and _match_closing_quote_at(
                text, scan, limit, close_bs, close_quote, open_brackets
            )
            != -1
        ):
            while cur > floor and text[cur - 1] in (",", ";"):
                cur -= 1
            break
        if text[scan] == "]":
            cur = scan + 1
            continue
        nxt_end = _consume_auth_token(
            text, scan, limit, open_brackets, close_bs, close_quote
        )
        if nxt_end <= scan:
            break
        if scan > cur and _looks_like_header_key_at(text, scan, nxt_end, limit):
            while cur > floor and text[cur - 1] in (",", ";"):
                cur -= 1
            break
        cur = nxt_end
    return cur


def _consume_auth_value(
    text: str, pos: int, limit: int, open_brackets: int = 0
) -> int:
    first_end = _consume_auth_token(text, pos, limit, open_brackets)
    if first_end <= pos:
        return pos
    return _consume_auth_tail(
        text, first_end, limit, trim_floor=pos + 1, open_brackets=open_brackets
    )


def _advance_open_brackets(
    text: str,
    bracket_pos: int,
    target: int,
    open_brackets: int,
    next_lb: int,
    next_rb: int,
) -> tuple[int, int, int, int]:
    if bracket_pos >= target:
        return bracket_pos, open_brackets, next_lb, next_rb
    nl_before = text.rfind("\n", bracket_pos, target)
    if nl_before != -1:
        bracket_pos = nl_before + 1
        open_brackets = 0
        next_lb = -2
        next_rb = -2
    if next_lb == -2 or (next_lb != -1 and next_lb < bracket_pos):
        next_lb = text.find("[", bracket_pos)
    if next_rb == -2 or (next_rb != -1 and next_rb < bracket_pos):
        next_rb = text.find("]", bracket_pos)
    while (next_lb != -1 and next_lb < target) or (
        next_rb != -1 and next_rb < target
    ):
        if next_lb != -1 and (next_rb == -1 or next_lb < next_rb):
            open_brackets += 1
            next_lb = text.find("[", next_lb + 1)
        else:
            if open_brackets > 0:
                open_brackets -= 1
            next_rb = text.find("]", next_rb + 1)
    return target, open_brackets, next_lb, next_rb


def _opening_quote_before(text: str, pos: int, floor: int) -> tuple[int, str]:
    """Return (bs_count, quote) if text[floor:pos] ends with optional \\* + quote."""
    if pos <= floor or text[pos - 1] not in ('"', "'"):
        return 0, ""
    quote = text[pos - 1]
    p = pos - 1
    while p > floor and text[p - 1] == "\\":
        p -= 1
    return (pos - 1) - p, quote


def _scrub_bare_redacted_auth(text: str) -> str:
    """Scrub bare auth-scheme [REDACTED]/[[REDACTED]] smuggling in O(N) time."""
    first = text.find(_REDACTED, 0)
    if first == -1:
        return text
    length = len(text)
    red_len = len(_REDACTED)
    out: list[str] = []
    pos = 0
    changed = False
    has_lbrack = "[" in text
    bracket_pos = 0
    open_brackets = 0
    next_lb = -2
    next_rb = -2
    cached_nl = -2
    red_idx = first

    while red_idx != -1:
        if red_idx < pos:
            red_idx = text.find(_REDACTED, pos)
            continue
        extra_lb = 0
        scan_back = red_idx
        while scan_back > pos and text[scan_back - 1] == "[":
            extra_lb += 1
            scan_back -= 1
        rep_start = scan_back
        quote_bs = 0
        quote_ch = ""
        if scan_back > pos and text[scan_back - 1] in ('"', "'"):
            quote_bs, quote_ch = _opening_quote_before(text, scan_back, pos)
            scan_back -= quote_bs + 1
            rep_start = scan_back
        ws_start = scan_back
        while ws_start > pos and text[ws_start - 1] in (" ", "\t"):
            ws_start -= 1
        scheme_end = ws_start
        scheme_start = scheme_end
        if ws_start < scan_back:
            while scheme_start > pos and _is_header_name_char(text[scheme_start - 1]):
                scheme_start -= 1
        if (
            scheme_start < scheme_end
            and text[scheme_start:scheme_end].lower() in _BARE_AUTH_SCHEMES
        ):
            if cached_nl == -2 or (cached_nl != -1 and cached_nl < red_idx):
                cached_nl = text.find("\n", red_idx)
            line_end = length if cached_nl == -1 else cached_nl
            if has_lbrack:
                bracket_pos, open_brackets, next_lb, next_rb = _advance_open_brackets(
                    text, bracket_pos, scheme_start, open_brackets, next_lb, next_rb
                )
            close_bs = 0
            close_quote = ""
            if not quote_ch:
                close_bs, close_quote = _opening_quote_before(text, scheme_start, pos)
            after = red_idx + red_len
            if quote_ch:
                if quote_bs == 0:
                    val_end = _consume_quoted(text, rep_start, line_end, quote_ch)
                else:
                    val_end = _consume_esc_quoted(
                        text, rep_start, line_end, quote_bs, quote_ch
                    )
                val_end = _consume_auth_tail(
                    text,
                    val_end,
                    line_end,
                    trim_floor=val_end,
                    open_brackets=open_brackets,
                    close_bs=close_bs,
                    close_quote=close_quote,
                )
            else:
                tail_start = after
                skipped_rb = 0
                while skipped_rb < extra_lb and tail_start < line_end and text[tail_start] == "]":
                    tail_start += 1
                    skipped_rb += 1
                tail_ob = open_brackets if skipped_rb == extra_lb else 0
                val_end = _consume_auth_tail(
                    text,
                    tail_start,
                    line_end,
                    trim_floor=after,
                    open_brackets=tail_ob,
                    close_bs=close_bs,
                    close_quote=close_quote,
                )
                if tail_start > after and val_end == tail_start:
                    # Collapse [[REDACTED]] / [REDACTED]] even without a trailing token.
                    val_end = tail_start
            if rep_start < red_idx or val_end != after:
                out.append(text[pos:rep_start])
                out.append(_REDACTED)
                pos = val_end
                bracket_pos = val_end
                changed = True
                red_idx = text.find(_REDACTED, pos)
                continue
        red_idx = text.find(_REDACTED, red_idx + red_len)
    if not changed:
        return text
    out.append(text[pos:])
    return "".join(out)


def _scrub_auth_headers(text: str) -> str:
    lower = text.lower()
    if _HDR_AUTH not in lower:
        return _scrub_bare_redacted_auth(text)
    length = len(text)
    out: list[str] = []
    pos = 0
    changed = False
    has_lbrack = "[" in text
    bracket_pos = 0
    open_brackets = 0
    next_lb = -2
    next_rb = -2
    next_proxy = lower.find(_HDR_PROXY_AUTH, 0)
    next_auth = lower.find(_HDR_AUTH, 0)
    cached_nl = -2

    while pos < length:
        if next_proxy != -1 and next_proxy < pos:
            next_proxy = lower.find(_HDR_PROXY_AUTH, pos)
        if next_auth != -1 and next_auth < pos:
            next_auth = lower.find(_HDR_AUTH, pos)
        if next_proxy == -1 and next_auth == -1:
            break
        if next_proxy != -1 and (next_auth == -1 or next_proxy <= next_auth):
            idx = next_proxy
            hdr_len = len(_HDR_PROXY_AUTH)
            next_proxy = lower.find(_HDR_PROXY_AUTH, idx + hdr_len)
        else:
            idx = next_auth
            hdr_len = len(_HDR_AUTH)
            next_auth = lower.find(_HDR_AUTH, idx + hdr_len)
        if idx > 0 and _is_header_name_char(text[idx - 1]):
            continue
        colon = idx + hdr_len
        q_end, _key_bs, _key_q = _skip_escaped_quote(text, colon, length)
        colon = max(colon, q_end)
        while colon < length and text[colon] in (" ", "\t"):
            colon += 1
        if colon >= length or text[colon] != ":":
            continue
        val_start = colon + 1
        while val_start < length and text[val_start] in (" ", "\t"):
            val_start += 1
        if cached_nl == -2 or (cached_nl != -1 and cached_nl < val_start):
            cached_nl = text.find("\n", val_start)
        line_end = length if cached_nl == -1 else cached_nl
        if val_start >= line_end:
            continue
        if has_lbrack:
            bracket_pos, open_brackets, next_lb, next_rb = _advance_open_brackets(
                text, bracket_pos, idx, open_brackets, next_lb, next_rb
            )
        if text.startswith(_REDACTED, val_start):
            after = val_start + len(_REDACTED)
            val_end = _consume_auth_tail(
                text, after, line_end, open_brackets=open_brackets
            )
            if val_end == after:
                continue
        else:
            val_end = _consume_auth_value(
                text, val_start, line_end, open_brackets=open_brackets
            )
            if val_end <= val_start:
                continue
        out.append(text[pos:val_start])
        out.append(_REDACTED)
        pos = val_end
        bracket_pos = val_end
        changed = True
    if not changed:
        return _scrub_bare_redacted_auth(text)
    out.append(text[pos:])
    return _scrub_bare_redacted_auth("".join(out))


def _scrub_matrix_params(text: str) -> str:
    if ";" not in text:
        return text
    if "/" not in text:
        parts = text.split(";")
        out = [parts[0]]
        changed = False
        for seg in parts[1:]:
            eq = seg.find("=")
            if eq > 0 and _is_sensitive_key(seg[:eq]):
                val = seg[eq + 1 :]
                if val != _REDACTED:
                    out.append(seg[: eq + 1] + _REDACTED)
                    changed = True
                    continue
            out.append(seg)
        return ";".join(out) if changed else text
    idx = text.find(";")
    length = len(text)
    out = []
    pos = 0
    changed = False
    cached_slash = -2
    cached_eq = -2
    while idx != -1:
        key_start = idx + 1
        next_semi = text.find(";", key_start)
        if cached_slash == -2 or (cached_slash != -1 and cached_slash < key_start):
            cached_slash = text.find("/", key_start)
        if cached_eq == -2 or (cached_eq != -1 and cached_eq < key_start):
            cached_eq = text.find("=", key_start)
        stop = length
        if next_semi != -1 and next_semi < stop:
            stop = next_semi
        if cached_slash != -1 and cached_slash < stop:
            stop = cached_slash
        if cached_eq != -1 and cached_eq > key_start and cached_eq < stop:
            key = text[key_start:cached_eq]
            val_start = cached_eq + 1
            val_end = stop
            if _is_sensitive_key(key) and text[val_start:val_end] != _REDACTED:
                out.append(text[pos:val_start])
                out.append(_REDACTED)
                pos = val_end
                changed = True
            idx = next_semi
            continue
        idx = next_semi
    if not changed:
        return text
    out.append(text[pos:])
    return "".join(out)


def _next_qf_delim(text: str, pos: int, next_q: int, next_h: int, next_a: int) -> tuple[int, int, int, int]:
    length = len(text)
    if next_q != -1 and next_q < pos:
        next_q = text.find("?", pos)
    if next_h != -1 and next_h < pos:
        next_h = text.find("#", pos)
    if next_a != -1 and next_a < pos:
        next_a = text.find("&", pos)
    best = length
    if next_q != -1 and next_q < best:
        best = next_q
    if next_h != -1 and next_h < best:
        best = next_h
    if next_a != -1 and next_a < best:
        best = next_a
    return best, next_q, next_h, next_a


def _scrub_qf_simple_amp(text: str) -> str:
    parts = text.split("&")
    changed = False
    sens = _SENSITIVE_KEYS
    for idx in range(1, len(parts)):
        seg = parts[idx]
        eq = seg.find("=")
        if eq <= 0:
            continue
        key = seg[:eq]
        low = key.lower()
        if "-" in low:
            low = low.replace("-", "_")
        is_sens = low in sens
        if not is_sens and "_" in low:
            for suffix in _SENSITIVE_SUFFIXES:
                if low.endswith(suffix):
                    is_sens = True
                    break
        if is_sens:
            val_start = eq + 1
            val = seg[val_start:]
            trailing = ""
            if (
                len(val) > 0
                and val[-1] == "]"
                and val != _REDACTED
                and (val == _REDACTED + "]" or "[" not in val)
            ):
                trailing = "]"
                val = val[:-1]
            if val != _REDACTED:
                parts[idx] = seg[:val_start] + _REDACTED + trailing
                changed = True
    return "&".join(parts) if changed else text


def _has_scrub_trigger(text: str) -> bool:
    return (
        ":" in text
        or "@" in text
        or ";" in text
        or "?" in text
        or "#" in text
        or "&" in text
        or "=" in text
    )


def _scrub_decoded_segment(dec: str, delim: str, depth: int) -> str:
    clean_dec = _strip_ansi_and_controls(dec, keep_newlines=True)
    scrubbed = _scrub_urls_and_secrets(clean_dec, depth)
    if delim and "=" in scrubbed and not scrubbed.startswith(("?", "#", "&")):
        qf_scrubbed = _scrub_qf(delim + scrubbed, depth)[1:]
        if qf_scrubbed != scrubbed:
            scrubbed = qf_scrubbed
    return scrubbed


def _is_host_port(text: str) -> bool:
    """Return True if text is a bare IPv6 literal or host:port (1..65535)."""
    if not text:
        return False
    if text[0] == "[":
        rb = text.find("]")
        if rb < 2:
            return False
        if not all(ch in _IPV6_HOST_CHARS for ch in text[1:rb]):
            return False
        if rb == len(text) - 1:
            return True
        if text[rb + 1] != ":":
            return False
        port = text[rb + 2 :]
    else:
        colon = text.find(":")
        if colon <= 0 or text.find(":", colon + 1) != -1:
            return False
        if not all(ch in _HOST_CHARS for ch in text[:colon]):
            return False
        port = text[colon + 1 :]
    if not port or len(port) > 5 or port[0] == "0" or not port.isascii() or not port.isdigit():
        return False
    return 1 <= int(port) <= 65535


def _scrub_qf(qf: str, depth: int) -> str:
    length = len(qf)
    if length == 0:
        return qf
    has_pct = "%" in qf
    has_semi = ";" in qf
    has_h = "#" in qf
    has_at = "@" in qf
    if not has_pct and not has_semi and not has_h and not has_at:
        if qf[0] == "&" and "?" not in qf:
            return _scrub_qf_simple_amp(qf)
        if qf[0] == "?" and "?" not in qf[1:]:
            return "?" + _scrub_qf_simple_amp("&" + qf[1:])[1:]
    out: list[str] = []
    pos = 0
    changed = False
    next_q = qf.find("?", 0)
    next_h = qf.find("#", 0) if has_h else -1
    next_a = qf.find("&", 0)
    next_eq = qf.find("=", 0)
    i, next_q, next_h, next_a = _next_qf_delim(qf, 0, next_q, next_h, next_a)
    while i < length:
        delim_end = i + 1
        seg_end, next_q, next_h, next_a = _next_qf_delim(
            qf, delim_end, next_q, next_h, next_a
        )
        if next_eq != -1 and next_eq < delim_end:
            next_eq = qf.find("=", delim_end)
        eq_pos = next_eq if next_eq != -1 and next_eq < seg_end else -1
        if eq_pos != -1:
            val_start = eq_pos + 1
            val_end = seg_end
            trailing_bracket = ""
            raw_val = qf[val_start:val_end]
            if (
                val_end > val_start
                and raw_val[-1] == "]"
                and raw_val != _REDACTED
                and (raw_val == _REDACTED + "]" or "[" not in raw_val)
            ):
                trailing_bracket = "]"
                val_end -= 1
            key = qf[delim_end:eq_pos]
            val = qf[val_start:val_end]
            if _is_sensitive_key(key, allow_pct=has_pct):
                if val != _REDACTED:
                    out.append(qf[pos:val_start])
                    out.append(_REDACTED)
                    if trailing_bracket:
                        out.append(trailing_bracket)
                    pos = seg_end
                    changed = True
            elif has_semi or has_pct or has_at:
                new_val = val
                if has_semi and ";" in new_val:
                    new_val = _scrub_matrix_params(new_val)
                if has_at and "@" in new_val and depth < _MAX_SCRUB_DEPTH:
                    new_val = _scrub_urls_and_secrets(new_val, depth + 1)
                if has_pct and "%" in key and depth < _MAX_SCRUB_DEPTH:
                    dec_key = _unquote_bounded(key)
                    if "=" in dec_key:
                        raw_seg = qf[delim_end:seg_end]
                        dec_seg = _unquote_bounded(raw_seg)
                        if dec_seg != raw_seg:
                            scrubbed_seg = _scrub_decoded_segment(
                                dec_seg, qf[i], depth + 1
                            )
                            if scrubbed_seg != dec_seg:
                                out.append(qf[pos:delim_end])
                                out.append(scrubbed_seg)
                                pos = seg_end
                                changed = True
                                i = seg_end
                                continue
                if has_pct and "%" in new_val and depth < _MAX_SCRUB_DEPTH:
                    dec = _unquote_bounded(new_val)
                    if dec != new_val and (
                        ":" in dec
                        or "@" in dec
                        or ";" in dec
                        or "?" in dec
                        or "#" in dec
                        or "&" in dec
                        or "=//" in dec
                    ):
                        scrubbed = _scrub_urls_and_secrets(
                            _strip_ansi_and_controls(dec, keep_newlines=True),
                            depth + 1,
                        )
                        if scrubbed != dec:
                            new_val = scrubbed
                if new_val != val:
                    out.append(qf[pos:val_start])
                    out.append(new_val)
                    if trailing_bracket:
                        out.append(trailing_bracket)
                    pos = seg_end
                    changed = True
        elif has_pct and depth < _MAX_SCRUB_DEPTH:
            seg = qf[delim_end:seg_end]
            if "%" in seg:
                dec = _unquote_bounded(seg)
                if dec != seg and _has_scrub_trigger(dec):
                    scrubbed = _scrub_decoded_segment(dec, qf[i], depth + 1)
                    if scrubbed != dec:
                        out.append(qf[pos:delim_end])
                        out.append(scrubbed)
                        pos = seg_end
                        changed = True
        i = seg_end
    if not changed:
        return qf
    out.append(qf[pos:])
    return "".join(out)


def _find_last_trigger_at(ap: str, auth_start: int) -> int:
    """Return index of last authority-style '@' in ap[auth_start:], or -1."""
    last_at = -1
    at_idx = ap.find("@", auth_start)
    length = len(ap)
    last_slash = -1
    prev_pos = auth_start
    first_slash = -2
    prev_seg_base = -1
    while at_idx != -1:
        if at_idx > auth_start:
            if (
                ap[at_idx - 1] != "/"
                or (at_idx >= auth_start + 2 and ap[at_idx - 2 : at_idx] == ":/")
                or (at_idx >= auth_start + 3 and ap[at_idx - 3 : at_idx] == "://")
            ):
                last_at = at_idx
            else:
                seg_base = last_at + 1 if last_at != -1 else auth_start
                if seg_base != prev_seg_base or first_slash == -2 or first_slash >= at_idx:
                    first_slash = ap.find("/", seg_base, at_idx)
                    prev_seg_base = seg_base
                if (
                    at_idx == length - 1
                    and at_idx > seg_base + 1
                    and ":" in ap[seg_base:at_idx]
                ):
                    last_at = at_idx
                elif first_slash >= seg_base:
                    triggered = False
                    if first_slash > seg_base:
                        first = ap[seg_base:first_slash]
                        if ":" in first and not _is_host_port(first):
                            last_at = at_idx
                            triggered = True
                    if not triggered:
                        end = at_idx - 1
                        while end > seg_base and ap[end - 1] == "/":
                            end -= 1
                        if prev_pos < seg_base:
                            prev_pos = seg_base
                            last_slash = -1
                        if end > prev_pos:
                            found = ap.rfind("/", prev_pos, end)
                            if found != -1:
                                last_slash = found
                        seg_start = last_slash + 1 if last_slash >= seg_base else seg_base
                        if end > seg_start:
                            last_seg = ap[seg_start:end]
                            if ":" in last_seg and not _is_host_port(last_seg):
                                last_at = at_idx
                        prev_pos = at_idx
        at_idx = ap.find("@", at_idx + 1)
    return last_at


def _scrub_bare_eq_double_slash(text: str) -> str:
    """Scrub sensitive bare key=//... values in O(len(text))."""
    idx = text.find("=//")
    if idx == -1:
        return text
    length = len(text)
    out: list[str] = []
    pos = 0
    changed = False
    search_from = 0
    next_c = -2
    next_s = -2
    next_a = -2
    while idx != -1:
        key_start = idx
        while key_start > search_from and _is_header_name_char(text[key_start - 1]):
            key_start -= 1
        key = text[key_start:idx]
        if _is_sensitive_key(key, allow_pct=False):
            val_start = idx + 1
            if next_c != -1 and (next_c == -2 or next_c < val_start):
                next_c = text.find(",", val_start)
            if next_s != -1 and (next_s == -2 or next_s < val_start):
                next_s = text.find(";", val_start)
            if next_a != -1 and (next_a == -2 or next_a < val_start):
                next_a = text.find("&", val_start)
            seg_end = length
            if next_c != -1 and next_c < seg_end:
                seg_end = next_c
            if next_s != -1 and next_s < seg_end:
                seg_end = next_s
            if next_a != -1 and next_a < seg_end:
                seg_end = next_a
            val_end = seg_end
            trailing_bracket = ""
            raw_val = text[val_start:val_end]
            if (
                val_end > val_start
                and raw_val[-1] == "]"
                and "[" not in raw_val[:-1]
            ):
                trailing_bracket = "]"
                val_end -= 1
            out.append(text[pos:val_start])
            out.append(_REDACTED)
            if trailing_bracket:
                out.append(trailing_bracket)
            pos = seg_end
            changed = True
            search_from = seg_end
        else:
            search_from = idx + 3
        idx = text.find("=//", search_from)
    if not changed:
        return text
    out.append(text[pos:])
    return "".join(out)


def _scrub_subspan(
    sub: str,
    has_scheme: bool,
    scheme_name: str,
    colon_pos: int,
    depth: int,
) -> str:
    if not sub:
        return sub
    has_at = "@" in sub
    has_semi = ";" in sub
    has_q = "?" in sub
    has_h = "#" in sub
    has_pct = "%" in sub
    has_amp = "&" in sub
    has_eq_ds = "=//" in sub
    if not (has_at or has_semi or has_q or has_h or has_pct or has_amp or has_eq_ds):
        return sub
    auth_start = colon_pos + 3 if has_scheme else 0
    # Handle bare non-standard <scheme>://@host (e.g. usr://@example.test).
    if (
        has_scheme
        and auth_start < len(sub)
        and sub[auth_start] == "@"
        and scheme_name.lower() not in _STANDARD_URL_SCHEMES
    ):
        rest = sub[auth_start:]
        q_pos = rest.find("?") if has_q else -1
        h_pos = rest.find("#") if has_h else -1
        if q_pos == -1 or (h_pos != -1 and h_pos < q_pos):
            qf_pos = h_pos
        else:
            qf_pos = q_pos
        if qf_pos == -1:
            ap_tail = _scrub_bare_eq_double_slash(rest) if has_eq_ds else rest
            ap_tail = (
                _scrub_matrix_params(ap_tail)
                if has_semi and ";" in ap_tail
                else ap_tail
            )
            return _REDACTED + ap_tail
        ap_tail = rest[:qf_pos]
        if has_eq_ds and "=//" in ap_tail:
            ap_tail = _scrub_bare_eq_double_slash(ap_tail)
        ap_tail = (
            _scrub_matrix_params(ap_tail) if has_semi and ";" in ap_tail else ap_tail
        )
        qf_tail = _scrub_qf(rest[qf_pos:], depth)
        return _REDACTED + ap_tail + qf_tail

    q_pos = sub.find("?", auth_start) if has_q else -1
    h_pos = sub.find("#", auth_start) if has_h else -1
    if q_pos == -1 or (h_pos != -1 and h_pos < q_pos):
        qf_pos = h_pos
    else:
        qf_pos = q_pos

    if qf_pos == -1:
        ap = sub
        qf = ""
    else:
        ap = sub[:qf_pos]
        qf = sub[qf_pos:]

    prefix = ap[:auth_start]
    last_at = _find_last_trigger_at(ap, auth_start) if has_at else -1
    if last_at != -1:
        userinfo = ap[auth_start:last_at]
        tail = ap[last_at:]
        tail_out = (
            _scrub_bare_eq_double_slash(tail) if has_eq_ds and "=//" in tail else tail
        )
        tail_out = (
            _scrub_matrix_params(tail_out)
            if has_semi and ";" in tail_out
            else tail_out
        )
        if userinfo == _REDACTED:
            ap_out = prefix + userinfo + tail_out
        else:
            ap_out = prefix + _REDACTED + tail_out
    else:
        ap_rest = ap[auth_start:]
        if has_eq_ds and "=//" in ap_rest:
            ap_rest = _scrub_bare_eq_double_slash(ap_rest)
        if has_pct and "%" in ap_rest and depth < _MAX_SCRUB_DEPTH:
            dec = _unquote_bounded(ap_rest)
            if dec != ap_rest and _has_scrub_trigger(dec):
                scrubbed = _scrub_decoded_segment(dec, "&", depth + 1)
                if scrubbed != dec:
                    ap_out = prefix + scrubbed
                else:
                    ap_out = prefix + (
                        _scrub_matrix_params(ap_rest) if has_semi and ";" in ap_rest else ap_rest
                    )
            else:
                ap_out = prefix + (
                    _scrub_matrix_params(ap_rest) if has_semi and ";" in ap_rest else ap_rest
                )
        else:
            ap_out = prefix + (
                _scrub_matrix_params(ap_rest) if has_semi and ";" in ap_rest else ap_rest
            )

    qf_out = _scrub_qf(qf, depth) if qf else ""
    # Handle bare '&name=val' when no '?' or '#' appeared in sub.
    if not qf and has_amp and "&" in ap_out and "=" in ap_out:
        amp_idx = ap_out.find("&")
        if amp_idx != -1:
            ap_out = ap_out[:amp_idx] + _scrub_qf(ap_out[amp_idx:], depth)
    return ap_out + qf_out


def _extract_scheme_spans(chunk: str) -> list[tuple[int, int]]:
    """Find all <scheme>:// spans in O(len(chunk)), allowing '_' in schemes."""
    spans: list[tuple[int, int]] = []
    spos = chunk.find("://")
    prev_limit = 0
    while spos != -1:
        start = spos
        while start > prev_limit and chunk[start - 1] in _SCHEME_CHARS:
            start -= 1
        while start < spos and not (chunk[start].isascii() and chunk[start].isalpha()):
            start += 1
        if start < spos:
            # Keep non-standard <word>://@ merged unless separated from an outer '@' by ',' or ';'.
            if (
                spos + 3 < len(chunk)
                and chunk[spos + 3] == "@"
                and chunk[start:spos].lower() not in _STANDARD_URL_SCHEMES
                and (
                    not spans
                    or start == 0
                    or chunk[start - 1] not in (",", ";")
                    or "@" not in chunk[spans[-1][1] + 3 : start]
                )
            ):
                pass
            else:
                spans.append((start, spos))
        prev_limit = spos + 3
        spos = chunk.find("://", prev_limit)
    return spans


def _scrub_redacted_splits(
    sub: str,
    has_scheme: bool,
    scheme_name: str,
    colon_pos: int,
    depth: int,
) -> str:
    """Keep idempotence on comma/semicolon-separated already-redacted URLs."""
    marker = _REDACTED + "@"
    if "," not in sub and ";" not in sub:
        return _scrub_subspan(sub, has_scheme, scheme_name, colon_pos, depth)
    out: list[str] = []
    pos = 0
    changed = False
    first = True
    while pos < len(sub):
        c_pos = sub.find("," + marker, pos)
        s_pos = sub.find(";" + marker, pos)
        if c_pos == -1 and s_pos == -1:
            break
        split_at = c_pos if s_pos == -1 or (c_pos != -1 and c_pos < s_pos) else s_pos
        head = sub[pos:split_at]
        if "@" not in head:
            break
        delim = sub[split_at]
        if first:
            head_out = _scrub_subspan(head, has_scheme, scheme_name, colon_pos, depth)
            first = False
        else:
            head_out = _scrub_subspan(head, False, "", 0, depth)
        if head_out != head:
            changed = True
        out.append(head_out)
        out.append(delim)
        pos = split_at + 1
    if not out:
        return _scrub_subspan(sub, has_scheme, scheme_name, colon_pos, depth)
    tail = sub[pos:]
    tail_out = _scrub_subspan(tail, False, "", 0, depth)
    if tail_out != tail:
        changed = True
    out.append(tail_out)
    if not changed:
        return sub
    return "".join(out)


def _scrub_url_chunk(chunk: str, depth: int) -> str:
    has_at = "@" in chunk
    has_semi = ";" in chunk
    has_q = "?" in chunk
    has_h = "#" in chunk
    has_pct = "%" in chunk
    has_amp = "&" in chunk
    has_eq_ds = "=//" in chunk
    if not (has_at or has_semi or has_q or has_h or has_pct or has_amp or has_eq_ds):
        return chunk
    has_rmarker = has_at and (_REDACTED + "@") in chunk and ("," in chunk or has_semi)
    handler = _scrub_redacted_splits if has_rmarker else _scrub_subspan
    if "://" not in chunk:
        return handler(chunk, False, "", 0, depth)
    spans = _extract_scheme_spans(chunk)
    if not spans:
        return handler(chunk, False, "", 0, depth)
    out: list[str] = []
    prev_end = 0
    changed = False
    for idx, (s_start, _c_pos) in enumerate(spans):
        if s_start > prev_end:
            lead = chunk[prev_end:s_start]
            if lead and lead[-1] in (",", ";"):
                head = lead[:-1]
                delim = lead[-1]
                if idx == 0:
                    head_out = handler(head, False, "", 0, depth)
                else:
                    p_start, p_colon = spans[idx - 1]
                    head_out = handler(
                        head, True, chunk[p_start:p_colon], p_colon - p_start, depth
                    )
                if head_out != head:
                    changed = True
                out.append(head_out)
                out.append(delim)
            elif idx == 0:
                lead_out = handler(lead, False, "", 0, depth)
                if lead_out != lead:
                    changed = True
                out.append(lead_out)
            else:
                p_start, p_colon = spans[idx - 1]
                lead_out = handler(
                    lead, True, chunk[p_start:p_colon], p_colon - p_start, depth
                )
                if lead_out != lead:
                    changed = True
                out.append(lead_out)
        prev_end = s_start
    last_start, last_colon = spans[-1]
    tail = chunk[last_start:]
    tail_out = handler(
        tail, True, chunk[last_start:last_colon], last_colon - last_start, depth
    )
    if tail_out != tail:
        changed = True
    out.append(tail_out)
    if not changed:
        return chunk
    return "".join(out)


def _scrub_urls_and_secrets(text: str, depth: int = 0) -> str:
    if not text:
        return text
    if (
        "@" not in text
        and ";" not in text
        and "?" not in text
        and "#" not in text
        and "%" not in text
        and "&" not in text
        and "=//" not in text
    ):
        return text
    if not any(ch in text for ch in _CHUNK_STOP_CHARS):
        return _scrub_url_chunk(text, depth)
    length = len(text)
    out: list[str] = []
    pos = 0
    changed = False
    while pos < length:
        if text[pos] in _CHUNK_STOP_CHARS:
            start = pos
            while pos < length and text[pos] in _CHUNK_STOP_CHARS:
                pos += 1
            out.append(text[start:pos])
            continue
        start = pos
        while pos < length and text[pos] not in _CHUNK_STOP_CHARS:
            pos += 1
        chunk = text[start:pos]
        scrubbed = _scrub_url_chunk(chunk, depth)
        if scrubbed != chunk:
            changed = True
        out.append(scrubbed)
    if not changed:
        return text
    return "".join(out)


def _sanitize_text(text: str) -> str:
    if type(text) is not str:
        text = str(text)
    clean = _strip_ansi_and_controls(text, keep_newlines=True)
    clean = _scrub_pem_blocks(clean)
    clean = _scrub_auth_headers(clean)
    clean = _scrub_urls_and_secrets(clean, depth=0)
    return clean


def _sanitize_log_message(text: str) -> str:
    clean = _sanitize_text(text)
    if "\n" in clean:
        clean = clean.replace("\n", " ")
    return clean


# --- dir_fd, macOS root alias, atomic writes, and symlink-safe I/O ---------


def _fsync_dir_fd(dir_fd: int) -> None:
    try:
        os.fsync(dir_fd)
    except OSError as exc:
        if exc.errno not in _FSYNC_IGNORED_ERRNOS:
            raise


def _open_macos_root_alias(root_fd: int, part: str, dir_flags: int) -> int:
    """Safely traverse macOS root symlinks (/var, /tmp, /etc -> private/*)."""
    if sys.platform != "darwin" or part not in _MACOS_ROOT_ALIASES:
        raise OSError(errno.ELOOP, f"refusing symlink /{part}")
    lst = os.lstat(part, dir_fd=root_fd)
    if not stat.S_ISLNK(lst.st_mode) or lst.st_uid != 0:
        raise PermissionError(f"unsafe root alias /{part}")
    target = os.readlink(part, dir_fd=root_fd)
    if target not in (f"private/{part}", f"/private/{part}"):
        raise OSError(errno.ELOOP, f"unexpected macOS alias target for /{part}")
    # Never clear O_NOFOLLOW; open private then <part> sequentially.
    priv_fd = os.open("private", dir_flags, dir_fd=root_fd)
    try:
        pst = os.fstat(priv_fd)
        if not stat.S_ISDIR(pst.st_mode) or pst.st_uid != 0 or (pst.st_mode & 0o022) != 0:
            raise PermissionError("unsafe /private directory")
        part_fd = os.open(part, dir_flags, dir_fd=priv_fd)
    finally:
        os.close(priv_fd)
    try:
        tst = os.fstat(part_fd)
        if not stat.S_ISDIR(tst.st_mode) or tst.st_uid != 0:
            raise PermissionError(f"unsafe /private/{part} directory")
        if part == "tmp":
            if stat.S_IMODE(tst.st_mode) != 0o1777:
                raise PermissionError("unsafe /private/tmp permissions")
        elif (tst.st_mode & 0o022) != 0:
            raise PermissionError(f"unsafe /private/{part} permissions")
    except BaseException:
        os.close(part_fd)
        raise
    return part_fd


def _open_dir_walk(path: Path, *, create: bool = False, mode: int = 0o700) -> int:
    path_s = _validate_abs_path_str(str(path), "directory")
    parts = [part for part in path_s.split("/") if part and part != "."]
    cur_fd = os.open("/", _DIR_OPEN_FLAGS)
    at_root = True
    try:
        for part in parts:
            try:
                next_fd = os.open(part, _DIR_OPEN_FLAGS, dir_fd=cur_fd)
            except OSError as exc:
                if (
                    at_root
                    and sys.platform == "darwin"
                    and part in _MACOS_ROOT_ALIASES
                    and exc.errno in (errno.ELOOP, errno.ENOTDIR)
                ):
                    next_fd = _open_macos_root_alias(cur_fd, part, _DIR_OPEN_FLAGS)
                elif create and exc.errno == errno.ENOENT:
                    try:
                        os.mkdir(part, mode, dir_fd=cur_fd)
                    except FileExistsError:
                        pass
                    _fsync_dir_fd(cur_fd)
                    next_fd = os.open(part, _DIR_OPEN_FLAGS, dir_fd=cur_fd)
                else:
                    raise
            try:
                if not stat.S_ISDIR(os.fstat(next_fd).st_mode):
                    raise NotADirectoryError(part)
            except BaseException:
                os.close(next_fd)
                raise
            os.close(cur_fd)
            cur_fd = next_fd
            at_root = False
    except BaseException:
        os.close(cur_fd)
        raise
    return cur_fd


def _mkdir_pinned(path: Path, mode: int = 0o700) -> None:
    dir_fd = _open_dir_walk(path, create=True, mode=mode)
    os.close(dir_fd)


def _write_all_fd(fd: int, data: bytes) -> None:
    view = memoryview(data)
    written = 0
    total = len(data)
    while written < total:
        count = os.write(fd, view[written:])
        if count <= 0:
            raise OSError(errno.EIO, "short write")
        written += count


def _create_staged_temp(
    dir_fd: int,
    name: str,
    data: bytes,
    *,
    mode: int = 0o600,
    owner_uid: int | None = None,
    owner_gid: int | None = None,
) -> tuple[str, int, int]:
    _validate_single_name(name, "filename")
    if type(data) is not bytes:
        raise TypeError("data must be bytes")
    tmp_name = ""
    fd = -1
    for _ in range(16):
        candidate = f".{name}.{secrets.token_hex(8)}.tmp"
        try:
            fd = os.open(candidate, _TMP_WRITE_FLAGS, 0o600, dir_fd=dir_fd)
            tmp_name = candidate
            break
        except FileExistsError:
            continue
    if fd == -1:
        raise OSError(errno.EEXIST, f"could not allocate temp file for {name}")
    try:
        st_fd = os.fstat(fd)
        if not stat.S_ISREG(st_fd.st_mode) or st_fd.st_nlink != 1:
            raise OSError(errno.ELOOP, f"temp file is not a unique regular file: {tmp_name}")
        st_link = os.lstat(tmp_name, dir_fd=dir_fd)
        if (
            not stat.S_ISREG(st_link.st_mode)
            or st_link.st_dev != st_fd.st_dev
            or st_link.st_ino != st_fd.st_ino
        ):
            raise OSError(errno.ELOOP, f"temp file identity mismatch: {tmp_name}")
        _write_all_fd(fd, data)
        os.fchmod(fd, 0o600)
        if owner_uid is not None and owner_gid is not None:
            os.fchown(fd, owner_uid, owner_gid)
        if mode != 0o600:
            os.fchmod(fd, mode)
        os.fsync(fd)
    except BaseException:
        os.close(fd)
        fd = -1
        try:
            os.unlink(tmp_name, dir_fd=dir_fd)
        except OSError:
            pass
        raise
    os.close(fd)
    return tmp_name, st_fd.st_dev, st_fd.st_ino


def _commit_staged_temp(
    dir_fd: int,
    tmp_name: str,
    target_name: str,
    expected_dev: int,
    expected_ino: int,
) -> None:
    st_link = os.lstat(tmp_name, dir_fd=dir_fd)
    if (
        not stat.S_ISREG(st_link.st_mode)
        or st_link.st_dev != expected_dev
        or st_link.st_ino != expected_ino
    ):
        raise OSError(errno.ELOOP, f"staged temp changed before replace: {tmp_name}")
    os.replace(tmp_name, target_name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
    _fsync_dir_fd(dir_fd)


def _atomic_write_bytes(
    path: Path,
    data: bytes,
    *,
    mode: int = 0o600,
    dir_mode: int = 0o700,
    owner_uid: int | None = None,
    owner_gid: int | None = None,
) -> None:
    path_s = _validate_abs_path_str(str(path), "path")
    target = Path(path_s)
    name = _validate_single_name(target.name, "filename")
    dir_fd = _open_dir_walk(target.parent, create=True, mode=dir_mode)
    tmp_name = ""
    try:
        tmp_name, dev, ino = _create_staged_temp(
            dir_fd,
            name,
            data,
            mode=mode,
            owner_uid=owner_uid,
            owner_gid=owner_gid,
        )
        _commit_staged_temp(dir_fd, tmp_name, name, dev, ino)
        tmp_name = ""
    finally:
        if tmp_name:
            try:
                os.unlink(tmp_name, dir_fd=dir_fd)
            except OSError:
                pass
        os.close(dir_fd)


def _read_regular_bytes(
    path: Path,
    *,
    max_bytes: int = _MAX_READ_BYTES,
    tail_bytes: int | None = None,
) -> bytes:
    if type(max_bytes) is not int or max_bytes <= 0:
        raise ValueError("max_bytes must be a positive int")
    path_s = _validate_abs_path_str(str(path), "path")
    target = Path(path_s)
    name = _validate_single_name(target.name, "filename")
    dir_fd = _open_dir_walk(target.parent, create=False)
    fd = -1
    try:
        fd = os.open(name, _FILE_READ_FLAGS, dir_fd=dir_fd)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"not a regular file: {path}")
        if tail_bytes is not None and st.st_size > tail_bytes:
            os.lseek(fd, st.st_size - tail_bytes, os.SEEK_SET)
            cap = tail_bytes
        else:
            if st.st_size > max_bytes:
                raise ValueError(f"file exceeds {max_bytes} bytes: {path}")
            cap = max_bytes
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, min(65536, cap - total + 1))
            if not chunk:
                break
            total += len(chunk)
            if total > cap:
                raise ValueError(f"file exceeds {cap} bytes: {path}")
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        if fd != -1:
            os.close(fd)
        os.close(dir_fd)


def _read_regular_text(
    path: Path,
    *,
    max_bytes: int = _MAX_READ_BYTES,
    errors: str = "strict",
) -> str:
    return _read_regular_bytes(path, max_bytes=max_bytes).decode("utf-8", errors=errors)


def _unlink_safe(path: Path, *, missing_ok: bool = True) -> bool:
    path_s = _validate_abs_path_str(str(path), "path")
    target = Path(path_s)
    name = _validate_single_name(target.name, "filename")
    try:
        dir_fd = _open_dir_walk(target.parent, create=False)
    except FileNotFoundError:
        if missing_ok:
            return False
        raise
    try:
        try:
            st = os.lstat(name, dir_fd=dir_fd)
        except FileNotFoundError:
            if missing_ok:
                return False
            raise
        if stat.S_ISDIR(st.st_mode):
            raise IsADirectoryError(f"refusing to unlink directory: {path}")
        os.unlink(name, dir_fd=dir_fd)
        _fsync_dir_fd(dir_fd)
        return True
    finally:
        os.close(dir_fd)


def _rmtree_fd(parent_fd: int, name: str, max_depth: int = _MAX_WALK_DEPTH) -> None:
    """Recursively remove a directory anchored by parent_fd without following symlinks."""
    _validate_single_name(name, "directory")
    root_fd = os.open(name, _DIR_OPEN_FLAGS, dir_fd=parent_fd)
    open_fds: list[int] = [root_fd]
    dir_stack: list[list] = [[root_fd, parent_fd, name, None]]
    try:
        while dir_stack:
            frame = dir_stack[-1]
            cur_fd, p_fd, d_name, subdirs = frame
            if subdirs is None:
                found_dirs: list[str] = []
                with os.scandir(cur_fd) as it:
                    for entry in it:
                        try:
                            est = os.lstat(entry.name, dir_fd=cur_fd)
                        except FileNotFoundError:
                            continue
                        if stat.S_ISDIR(est.st_mode) and not stat.S_ISLNK(est.st_mode):
                            found_dirs.append(entry.name)
                        else:
                            try:
                                os.unlink(entry.name, dir_fd=cur_fd)
                            except FileNotFoundError:
                                pass
                frame[3] = found_dirs
                subdirs = found_dirs
            if subdirs:
                if len(dir_stack) >= max_depth:
                    raise ValueError(f"directory nesting exceeded {max_depth}")
                child_name = subdirs.pop()
                child_fd = os.open(child_name, _DIR_OPEN_FLAGS, dir_fd=cur_fd)
                open_fds.append(child_fd)
                dir_stack.append([child_fd, cur_fd, child_name, None])
            else:
                dir_stack.pop()
                os.close(cur_fd)
                open_fds.remove(cur_fd)
                os.rmdir(d_name, dir_fd=p_fd)
        _fsync_dir_fd(parent_fd)
    except BaseException:
        for fd in open_fds:
            try:
                os.close(fd)
            except OSError:
                pass
        raise


def _rmtree_pinned(path: Path) -> None:
    path_s = _validate_abs_path_str(str(path), "directory")
    target = Path(path_s)
    name = _validate_single_name(target.name, "directory")
    parent_fd = _open_dir_walk(target.parent, create=False)
    try:
        st = os.lstat(name, dir_fd=parent_fd)
        if stat.S_ISLNK(st.st_mode):
            os.unlink(name, dir_fd=parent_fd)
            _fsync_dir_fd(parent_fd)
            return
        if not stat.S_ISDIR(st.st_mode):
            raise NotADirectoryError(f"not a directory: {path}")
        _rmtree_fd(parent_fd, name)
    finally:
        os.close(parent_fd)


def _store_size_fd(root_fd: int, max_depth: int = _MAX_WALK_DEPTH) -> int:
    total = 0
    open_fds: list[int] = [root_fd]
    stack: list[list] = [[root_fd, None]]
    try:
        while stack:
            frame = stack[-1]
            cur_fd, subdirs = frame
            if subdirs is None:
                found_dirs: list[str] = []
                with os.scandir(cur_fd) as it:
                    for entry in it:
                        try:
                            est = os.lstat(entry.name, dir_fd=cur_fd)
                        except OSError:
                            continue
                        if stat.S_ISLNK(est.st_mode):
                            continue
                        if stat.S_ISDIR(est.st_mode):
                            found_dirs.append(entry.name)
                        elif stat.S_ISREG(est.st_mode):
                            total += est.st_size
                frame[1] = found_dirs
                subdirs = found_dirs
            if subdirs:
                if len(stack) >= max_depth:
                    raise ValueError(f"directory nesting exceeded {max_depth}")
                child_name = subdirs.pop()
                try:
                    child_fd = os.open(child_name, _DIR_OPEN_FLAGS, dir_fd=cur_fd)
                except OSError:
                    continue
                open_fds.append(child_fd)
                stack.append([child_fd, None])
            else:
                stack.pop()
                os.close(cur_fd)
                open_fds.remove(cur_fd)
    except BaseException:
        for fd in open_fds:
            try:
                os.close(fd)
            except OSError:
                pass
        raise
    return total


# --- Plist validation and bounded I/O --------------------------------------


def _check_xml_plist_safety(raw: bytes, max_depth: int = _MAX_PLIST_DEPTH) -> None:
    if len(raw) > _MAX_PLIST_BYTES:
        raise ValueError(f"plist exceeds {_MAX_PLIST_BYTES} bytes")
    low = raw.lower()
    if b"<!entity" in low:
        raise ValueError("plist entity declarations are forbidden")
    if not low.lstrip().startswith((b"<?xml", b"<plist", b"<!doctype")):
        return
    depth = 0
    pos = 0
    length = len(raw)
    while pos < length:
        lt = raw.find(b"<", pos)
        if lt == -1:
            break
        gt = raw.find(b">", lt + 1)
        if gt == -1:
            break
        tag = raw[lt + 1 : gt].strip()
        is_dict = tag.startswith(b"dict") and (
            len(tag) == 4 or tag[4:5] in (b" ", b"\t", b"\n", b"\r")
        )
        is_array = tag.startswith(b"array") and (
            len(tag) == 5 or tag[5:6] in (b" ", b"\t", b"\n", b"\r")
        )
        if is_dict or is_array:
            if not tag.endswith(b"/"):
                depth += 1
                if depth > max_depth:
                    raise ValueError("plist nesting depth exceeded")
        elif tag.startswith((b"/dict", b"/array")):
            depth -= 1
            if depth < 0:
                raise ValueError("malformed plist nesting")
        pos = gt + 1


def _validate_plist_value(
    value: object,
    *,
    max_depth: int = _MAX_PLIST_DEPTH,
    max_nodes: int = _MAX_PLIST_NODES,
) -> None:
    stack: list[tuple[object, int]] = [(value, 0)]
    nodes = 0
    while stack:
        item, depth = stack.pop()
        nodes += 1
        if nodes > max_nodes:
            raise ValueError(f"plist exceeds {max_nodes} nodes")
        item_type = type(item)
        if item_type is dict:
            if depth >= max_depth:
                raise ValueError("plist nesting depth exceeded")
            for key, val in item.items():
                if type(key) is not str or "\x00" in key:
                    raise ValueError("plist dict keys must be NUL-free str")
                stack.append((val, depth + 1))
        elif item_type is list:
            if depth >= max_depth:
                raise ValueError("plist nesting depth exceeded")
            for val in item:
                stack.append((val, depth + 1))
        elif item_type is float:
            if not math.isfinite(item):
                raise ValueError("plist floats must be finite")
        elif item_type in _ALLOWED_PLIST_PRIMS or item_type is dt.datetime:
            continue
        else:
            raise ValueError(f"unsupported plist type: {item_type.__name__}")


def _dump_plist_bytes(payload: dict) -> bytes:
    if type(payload) is not dict:
        raise ValueError("plist payload must be a dict")
    _validate_plist_value(payload)
    try:
        data = plistlib.dumps(payload, fmt=plistlib.FMT_XML)
    except (TypeError, ValueError, OverflowError, plistlib.InvalidFileException) as exc:
        raise ValueError(f"invalid plist payload: {exc}") from exc
    if len(data) > _MAX_PLIST_BYTES:
        raise ValueError(f"plist exceeds {_MAX_PLIST_BYTES} bytes")
    return data


def _load_plist_file(path: Path, max_bytes: int = _MAX_PLIST_BYTES) -> dict:
    raw = _read_regular_bytes(path, max_bytes=max_bytes)
    _check_xml_plist_safety(raw)
    try:
        obj = plistlib.loads(raw)
    except (
        plistlib.InvalidFileException,
        expat.ExpatError,
        ValueError,
        TypeError,
        OverflowError,
        RecursionError,
    ) as exc:
        raise ValueError(f"invalid plist {path}: {exc}") from exc
    if type(obj) is not dict:
        raise ValueError(f"plist root must be dict: {path}")
    _validate_plist_value(obj)
    return obj


# --- Unified bounded Popen subprocess helper -------------------------------


def _terminate_and_reap(proc: subprocess.Popen[bytes]) -> None:
    try:
        os.killpg(proc.pid, signal.SIGTERM)
    except OSError:
        pass
    try:
        proc.wait(timeout=_KILL_GRACE_S)
    except (subprocess.TimeoutExpired, OSError):
        pass
    # Always signal the process group with SIGKILL to clear lingering children.
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except OSError:
        pass
    try:
        proc.wait(timeout=2.0)
    except (subprocess.TimeoutExpired, OSError):
        pass


def _run_bounded(
    argv: list[str] | tuple[str, ...],
    timeout: float = _DEFAULT_SUBPROCESS_TIMEOUT_S,
    max_bytes: int = _DEFAULT_SUBPROCESS_MAX_BYTES,
    env: dict[str, str] | None = None,
    *,
    inherit_stdin: bool = False,
) -> subprocess.CompletedProcess[str]:
    timeout_s = _validate_timeout(timeout)
    if type(max_bytes) is not int or max_bytes <= 0:
        raise ValueError("max_bytes must be a positive int")
    if type(argv) not in (list, tuple) or not argv:
        raise ValueError("argv must be a non-empty list or tuple")
    cmd: list[str] = []
    for idx, item in enumerate(argv):
        if type(item) is not str or "\x00" in item:
            raise ValueError("argv elements must be NUL-free str")
        if idx == 0 and not item:
            raise ValueError("argv[0] must be non-empty")
        cmd.append(item)

    stdin_opt = None if inherit_stdin else subprocess.DEVNULL
    proc = subprocess.Popen(
        cmd,
        stdin=stdin_opt,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        start_new_session=True,
        close_fds=True,
        env=env,
    )
    stdout_pipe = proc.stdout
    stderr_pipe = proc.stderr
    if stdout_pipe is None or stderr_pipe is None:
        _terminate_and_reap(proc)
        if stdout_pipe is not None:
            stdout_pipe.close()
        if stderr_pipe is not None:
            stderr_pipe.close()
        raise RuntimeError("subprocess pipes unavailable")

    deadline = time.monotonic() + timeout_s
    out_chunks: list[bytes] = []
    err_chunks: list[bytes] = []
    total_bytes = 0
    selector = selectors.DefaultSelector()
    reaped = False
    try:
        for pipe, tag in ((stdout_pipe, "out"), (stderr_pipe, "err")):
            fd = pipe.fileno()
            os.set_blocking(fd, False)
            selector.register(pipe, selectors.EVENT_READ, tag)
        while selector.get_map():
            remaining_s = deadline - time.monotonic()
            if remaining_s <= 0.0:
                _terminate_and_reap(proc)
                reaped = True
                raise subprocess.TimeoutExpired(
                    cmd,
                    timeout_s,
                    output=_sanitize_text(b"".join(out_chunks).decode("utf-8", errors="replace")),
                    stderr=_sanitize_text(b"".join(err_chunks).decode("utf-8", errors="replace")),
                )
            events = selector.select(timeout=remaining_s)
            if not events:
                continue
            for key, _mask in events:
                fileobj = key.fileobj
                fd = fileobj.fileno()
                remaining_bytes = max_bytes - total_bytes
                try:
                    chunk = os.read(fd, min(65536, remaining_bytes + 1))
                except BlockingIOError:
                    continue
                except InterruptedError:
                    continue
                if not chunk:
                    selector.unregister(fileobj)
                    continue
                total_bytes += len(chunk)
                if total_bytes > max_bytes:
                    _terminate_and_reap(proc)
                    reaped = True
                    raise OSError(errno.EFBIG, f"subprocess output exceeded {max_bytes} bytes")
                if key.data == "out":
                    out_chunks.append(chunk)
                else:
                    err_chunks.append(chunk)
        remaining_s = deadline - time.monotonic()
        if remaining_s <= 0.0:
            _terminate_and_reap(proc)
            reaped = True
            raise subprocess.TimeoutExpired(
                cmd,
                timeout_s,
                output=_sanitize_text(b"".join(out_chunks).decode("utf-8", errors="replace")),
                stderr=_sanitize_text(b"".join(err_chunks).decode("utf-8", errors="replace")),
            )
        try:
            rc = proc.wait(timeout=remaining_s)
        except subprocess.TimeoutExpired as exc:
            _terminate_and_reap(proc)
            reaped = True
            raise subprocess.TimeoutExpired(
                cmd,
                timeout_s,
                output=_sanitize_text(b"".join(out_chunks).decode("utf-8", errors="replace")),
                stderr=_sanitize_text(b"".join(err_chunks).decode("utf-8", errors="replace")),
            ) from exc
        reaped = True
    finally:
        selector.close()
        if not reaped and proc.poll() is None:
            _terminate_and_reap(proc)
        try:
            stdout_pipe.close()
        except OSError:
            pass
        try:
            stderr_pipe.close()
        except OSError:
            pass

    return subprocess.CompletedProcess(
        cmd,
        rc,
        stdout=b"".join(out_chunks).decode("utf-8", errors="replace"),
        stderr=b"".join(err_chunks).decode("utf-8", errors="replace"),
    )


def _echo_bounded_output(result: subprocess.CompletedProcess[str]) -> None:
    if result.stdout:
        sys.stdout.write(_sanitize_text(result.stdout))
        sys.stdout.flush()
    if result.stderr:
        sys.stderr.write(_sanitize_text(result.stderr))
        sys.stderr.flush()


@dataclass(frozen=True)
class Job:
    action: str
    domain: str
    label: str
    why: str


@dataclass(frozen=True)
class Live:
    disabled: bool
    pid: int | None
    frozen: bool
    age_s: int | None
    rss_kb: int | None


@dataclass(frozen=True)
class Action:
    kind: str  # disable, stop, term
    domain: str
    label: str
    pid: int | None = None


@dataclass(frozen=True)
class Finding:
    level: str  # error, warning, info
    code: str
    message: str


def policy_path() -> Path:
    override = _env_path_or_none("QUIET_MAC_POLICY")
    if override is not None:
        return override
    return Path(__file__).resolve().parent / "daemons.tsv"


def load_policy(path: Path | None = None) -> list[Job]:
    path = path or policy_path()
    jobs: list[Job] = []
    seen: set[tuple[str, str]] = set()
    text = _read_regular_text(path, max_bytes=_MAX_POLICY_BYTES)
    for lineno, raw in enumerate(_split_lines(text), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = raw.split("\t")
        if len(parts) < 4:
            raise ValueError(f"{path}:{lineno}: need action, domain, label, why")
        action, domain, label, why = parts[0], parts[1], parts[2], parts[3]
        if any(_has_control_chars(field) for field in (action, domain, label, why)):
            raise ValueError(f"{path}:{lineno}: control characters not allowed")
        if action not in ACTIONS or domain not in DOMAINS:
            raise ValueError(f"{path}:{lineno}: bad action or domain")
        if not label.startswith("com.apple.") or not all(
            ch in _SAFE_LABEL_CHARS for ch in label
        ):
            raise ValueError(f"{path}:{lineno}: label must start with com.apple.")
        if action == "freeze" and domain == "system":
            raise ValueError(f"{path}:{lineno}: refusing to freeze a root daemon")
        key = (domain, label)
        if key in seen:
            raise ValueError(f"{path}:{lineno}: duplicate {domain}/{label}")
        seen.add(key)
        jobs.append(Job(action, domain, label, why))
    if not jobs:
        raise ValueError(f"{path}: no daemons")
    return jobs


def actions_for(job: Job, live: Live) -> list[Action]:
    """What the user-level pass should do. System jobs are the root helper's."""
    if job.domain == "system":
        return []
    out: list[Action] = []
    if not live.disabled:
        out.append(Action("disable", job.domain, job.label))
    if job.action == "flag" or live.pid is None:
        return out
    # A frozen process is already the steady state, including one-shots.
    # TERMing a stopped process does not deliver, and the KILL that follows
    # would respawn it.
    if live.frozen:
        return out
    if job.action == "freeze":
        out.append(Action("stop", job.domain, job.label, live.pid))
    elif job.action == "term":
        out.append(Action("term", job.domain, job.label, live.pid))
    return out


def desired(job: Job, live: Live) -> bool:
    if not live.disabled:
        return False
    if job.action == "flag":
        return True
    if job.domain == "system":
        return live.pid is None
    return live.pid is None or live.frozen


def problem(job: Job, live: Live, now_age_limit: int = UNFROZEN_LIMIT_S) -> str | None:
    if not live.disabled:
        return f"flag not set: {job.domain}/{job.label}"
    if job.action == "flag":
        return None
    if live.pid is None:
        return None
    # A frozen gui/user job is the steady state. A frozen root job is not:
    # nothing in this kit stops root processes, and the thaw agent cannot
    # continue them, so a stopped root process stalls shutdown.
    if job.domain != "system" and live.frozen:
        return None
    if job.domain == "system" and live.frozen:
        return f"frozen root process: {job.domain}/{job.label}"
    if (live.age_s or 0) > now_age_limit:
        return f"running unfrozen: {job.domain}/{job.label}"
    return None


def in_nightly_window(when: dt.datetime) -> bool:
    minutes = when.hour * 60 + when.minute
    return 60 <= minutes <= 345


def neofinder_present(home: Path, command_lines: list[str]) -> bool:
    if (home / "Library/Application Support/neofinder-stub-export").is_dir():
        return True
    if (home / "nfbatch.sparseimage").exists():
        return True
    blob = "\n".join(command_lines)
    return any(name in blob for name in NIGHTLY_NAMES)


def skip_indexing_off(
    home: Path,
    when: dt.datetime,
    lock_held: bool,
    command_lines: list[str],
) -> bool:
    """Leave Spotlight indexing alone during a NeoFinder batch window."""
    if not neofinder_present(home, command_lines):
        return False
    if lock_held or in_nightly_window(when):
        return True
    blob = "\n".join(command_lines)
    return any(name in blob for name in NIGHTLY_NAMES)


def stopped_from_ps(text: str) -> list[tuple[int, str, str]]:
    """Parse `ps -axo pid=,stat=,comm=` and return stopped rows."""
    rows: list[tuple[int, str, str]] = []
    for line in _split_lines(text):
        parts = line.split(None, 2)
        if len(parts) < 3:
            continue
        pid_s, proc_stat, comm = parts
        if not pid_s.isdigit() or not proc_stat.startswith("T"):
            continue
        rows.append((int(pid_s), proc_stat, comm))
    return rows


def store_size(root: Path) -> int:
    try:
        root_fd = _open_dir_walk(root, create=False)
    except (OSError, ValueError):
        return 0
    return _store_size_fd(root_fd)


def _empty_store_dir(root_fd: int, only_over: int | None) -> int:
    if only_over is not None:
        size = _store_size_fd(os.dup(root_fd))
        if size <= only_over:
            return 0
    removed = 0
    with os.scandir(root_fd) as it:
        entries = [entry.name for entry in it]
    for name in entries:
        try:
            st = os.lstat(name, dir_fd=root_fd)
        except FileNotFoundError:
            continue
        # Unlink a symlink as a symlink without ever resolving its target.
        if stat.S_ISLNK(st.st_mode):
            os.unlink(name, dir_fd=root_fd)
            removed += 1
            continue
        if stat.S_ISDIR(st.st_mode):
            _rmtree_fd(root_fd, name)
        else:
            os.unlink(name, dir_fd=root_fd)
        removed += 1
    _fsync_dir_fd(root_fd)
    return removed


def empty_store(home: Path, rel: str, only_over: int | None) -> int:
    """Delete children of one semantic store. Returns how many names removed."""
    if rel not in SEMANTIC_STORES:
        raise ValueError(rel)
    if ".." in Path(rel).parts or rel.startswith("/"):
        raise ValueError(rel)
    home_s = _validate_abs_path_str(str(home), "home")
    if not home_s.startswith("/Users/") or home_s == "/Users":
        raise ValueError(f"refusing home {home}")
    root = home / rel
    try:
        cur_fd = _open_dir_walk(home, create=False)
    except FileNotFoundError:
        return 0
    try:
        for part in rel.split("/"):
            try:
                next_fd = os.open(part, _DIR_OPEN_FLAGS, dir_fd=cur_fd)
            except FileNotFoundError:
                return 0
            except OSError as exc:
                if exc.errno == errno.ELOOP:
                    raise ValueError(f"refusing symlink {root}") from exc
                if exc.errno == errno.ENOTDIR:
                    raise ValueError(f"not a directory: {root}") from exc
                raise
            os.close(cur_fd)
            cur_fd = next_fd
        if not stat.S_ISDIR(os.fstat(cur_fd).st_mode):
            raise ValueError(f"not a directory: {root}")
        return _empty_store_dir(cur_fd, only_over)
    finally:
        os.close(cur_fd)


def sudoers_text(user: str) -> str:
    if (
        type(user) is not str
        or not user
        or user.startswith("-")
        or user in ("ALL", "Defaults")
        or not all(ch in _SAFE_USER_CHARS for ch in user)
    ):
        raise ValueError(f"refusing sudoers user {user!r}")
    return (
        "# quiet-mac: system-domain half. Exactly these commands, no others.\n"
        f"{user} ALL=(root) NOPASSWD: {HELPER}\n"
        f"{user} ALL=(root) NOPASSWD: {HELPER_REVERT}\n"
        f"{user} ALL=(root) NOPASSWD: /usr/bin/mdutil -a -i off\n"
        f"{user} ALL=(root) NOPASSWD: /usr/bin/profiles list\n"
    )


def version_tuple(text: str) -> tuple[int, ...]:
    pieces = text.strip().split(".")
    if not pieces or not all(piece.isdigit() for piece in pieces):
        raise ValueError(f"bad version {text!r}")
    return tuple(int(piece) for piece in pieces)


def version_relation(installed: str | None, repo: str = VERSION) -> str:
    """missing, invalid, same, older, or newer. older means the install is behind."""
    if not installed:
        return "missing"
    try:
        left = version_tuple(installed)
        right = version_tuple(repo)
    except ValueError:
        return "invalid"
    if left == right:
        return "same"
    if left < right:
        return "older"
    return "newer"


def silicon_kind(machine: str) -> str:
    """apple or intel, from uname -m / platform.machine()."""
    return "apple" if machine == "arm64" else "intel"


def recovery_text(kind: str) -> str:
    """How to open Recovery. The diet itself does not need this."""
    common = (
        "The normal quiet-mac install does not boot into Recovery and does not\n"
        "turn SIP off. While SIP is on, launchctl bootout of Apple's own jobs is\n"
        "refused. The diet does not need that. It sets disable flags, SIGSTOPs\n"
        "this user's jobs, and SIGTERMs the short system jobs. The 60-second\n"
        "watchdog, com.quiet-mac.enforce, is what holds that. just install loads\n"
        "it. A Mac does not need roles/watchdogd or sip-doit-with-sudo.sh.\n"
        "\n"
        "Turning SIP off does not make the flags hold. bootout then unloads the\n"
        "jobs for this login only. They come back at the next login, flags or\n"
        "not. That path is sip-doit-with-sudo.sh --sip-disable, one boot, then\n"
        "--sip-enable. It is not a stronger version of the diet.\n"
    )
    if kind == "apple":
        steps = (
            "This Mac is Apple silicon. To open Recovery:\n"
            "1. Shut the Mac down.\n"
            "2. Press and hold the power button until Loading startup options appears.\n"
            "3. Click Options, then Continue.\n"
            "4. Choose a user and enter its password.\n"
            "5. Menu bar: Utilities, then Terminal.\n"
        )
    else:
        steps = (
            "This Mac is Intel. To open Recovery:\n"
            "1. Restart the Mac.\n"
            "2. Immediately hold Command-R until the Apple logo or a spinning globe.\n"
            "3. Menu bar: Utilities, then Terminal.\n"
            "If Command-R does not find a local Recovery, hold Option-Command-R\n"
            "instead. That starts internet Recovery and needs a network.\n"
        )
    return common + "\n" + steps


def macos_version() -> str:
    version = platform.mac_ver()[0]
    if version:
        return version
    try:
        result = _run(["sw_vers", "-productVersion"], timeout=5)
    except (OSError, subprocess.TimeoutExpired):
        return "0"
    return (result.stdout or "").strip() or "0"


def macos_major(version: str) -> int:
    piece = version.split(".")[0]
    return int(piece) if piece.isdigit() else 0


def profiles_settings_location(version: str) -> str:
    """The System Settings path for a downloaded configuration profile."""
    major = macos_major(version)
    if major >= 15:
        return "General → Device Management"
    if major >= 13:
        return "Privacy & Security → Profiles"
    return "System Preferences → Profiles"


def profile_install_steps(location: str) -> str:
    """What the person clicks. macOS 11 and later refuse `profiles install`."""
    return (
        f'Apple Intelligence is stopped by the profile "{PROFILE_DISPLAY}"\n'
        f"({PROFILE_ID}). Since macOS 11, the profiles command cannot install a\n"
        "configuration profile. System Settings has to. Do these steps now.\n"
        "macOS drops a downloaded profile after about 8 minutes. If it is gone,\n"
        "run just install again.\n"
        "1. System Settings opens to the profile pane. If it does not, choose\n"
        f"   Apple menu → System Settings → {location}.\n"
        "2. In the Downloaded section, double-click\n"
        f"   {PROFILE_DISPLAY}.\n"
        "3. Review the list, then click Continue or Install.\n"
        "4. Click Install on the confirmation sheet.\n"
        "5. Approve with Touch ID or the administrator password.\n"
        "   Enter and Esc do not install it.\n"
        "quiet-mac waits here until that profile is installed."
    )


def profile_mobileconfig_path() -> Path:
    here = Path(__file__).resolve().parent
    candidates = (
        here / "no-apple-intelligence.mobileconfig",
        here.parent / "no-apple-intelligence" / "no-apple-intelligence.mobileconfig",
    )
    for path in candidates:
        if path.is_file():
            return path
    return candidates[-1]


def disable_toml_service(text: str, name: str) -> tuple[str, str]:
    """Set enabled = false in a watchdogd service file. Idempotent.

    The second value is already, disabled, or inserted.
    """
    lines = _split_lines_keepends(text)
    for index, line in enumerate(lines):
        stripped = line.strip()
        if stripped == "enabled = false":
            return text, "already"
        if stripped == "enabled = true":
            newline = "\n" if line.endswith("\n") else ""
            lines[index] = f"enabled = false{newline}"
            return "".join(lines), "disabled"
    needle = f'name = "{name}"'
    for index, line in enumerate(lines):
        if line.strip() == needle:
            lines.insert(index + 1, "enabled = false\n")
            return "".join(lines), "inserted"
    return "enabled = false\n" + text, "inserted"


def plocate_plan(binary: bool, nightly: str | None, brew: bool) -> str:
    """What install should do. keep means a nightly is already loaded."""
    if not brew:
        return "need-brew"
    if not binary and nightly:
        return "install-only"
    if not binary:
        return "install-and-start"
    if nightly:
        return "keep"
    return "start-nightly"


def render_findings(findings: list[Finding]) -> str:
    lines: list[str] = []
    for level, title in (
        ("error", "errors"),
        ("warning", "warnings"),
        ("info", "notes"),
    ):
        rows = [item for item in findings if item.level == level]
        if not rows:
            if level != "info":
                lines.append(f"{title}: none")
            continue
        lines.append(f"{title} ({len(rows)}):")
        for item in rows:
            lines.append(f"  {item.message}")
    if any(item.code == "sudo" and item.level == "error" for item in findings):
        lines.append(SUDO_NAG)
    if any(item.code == "profile" and item.level == "error" for item in findings):
        lines.append(PROFILE_NAG)
    return "\n".join(lines)


def agent_python() -> str:
    override = _env_path_or_none("QUIET_MAC_PYTHON")
    candidates = [
        str(override) if override is not None else "",
        "/opt/homebrew/bin/python3",
        "/usr/local/bin/python3",
        sys.executable,
        "/usr/bin/python3",
    ]
    for path in candidates:
        if path and _python_works(path):
            return path
    raise SystemExit("quiet-mac: no working python3 found")


def _python_works(path: str) -> bool:
    if not os.path.isfile(path) or not os.access(path, os.X_OK):
        return False
    try:
        result = _run_bounded(
            [
                path,
                "-c",
                "import sys; raise SystemExit(0 if sys.version_info>=(3,9) else 1)",
            ],
            timeout=15,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    return result.returncode == 0


def enforce_plist(python: str, script: str, home: Path, logs: Path) -> dict:
    return {
        "Label": LABEL_ENFORCE,
        "ProgramArguments": [python, script, "enforce"],
        "RunAtLoad": True,
        "StartInterval": INTERVAL_S,
        "ExitTimeOut": 30,
        "StandardOutPath": str(logs / "enforce.launchd.log"),
        "StandardErrorPath": str(logs / "enforce.launchd.log"),
        "EnvironmentVariables": {
            "HOME": str(home),
            "PATH": "/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin",
        },
    }


def thaw_plist(python: str, script: str, home: Path, logs: Path) -> dict:
    return {
        "Label": LABEL_THAW,
        "ProgramArguments": [python, script, "thaw-wait"],
        "RunAtLoad": True,
        "KeepAlive": True,
        "ExitTimeOut": 10,
        "StandardOutPath": str(logs / "thaw.launchd.log"),
        "StandardErrorPath": str(logs / "thaw.launchd.log"),
        "EnvironmentVariables": {
            "HOME": str(home),
            "PATH": "/usr/bin:/bin:/usr/sbin:/sbin",
        },
    }


def home_dir() -> Path:
    override = _env_path_or_none("QUIET_MAC_HOME")
    if override is not None:
        return override
    env_home = _env_path_or_none("HOME")
    if env_home is not None:
        return env_home
    import pwd

    return Path(_validate_abs_path_str(pwd.getpwuid(os.getuid()).pw_dir, "HOME"))


def libexec_dir() -> Path:
    return home_dir() / ".local/libexec/quiet-mac"


def logs_dir() -> Path:
    return home_dir() / "Library/Logs/quiet-mac"


def state_dir() -> Path:
    return home_dir() / ".local/state/quiet-mac"


def agents_dir() -> Path:
    return home_dir() / "Library/LaunchAgents"


def console_uid() -> int | None:
    try:
        st = os.lstat("/dev/console")
    except OSError:
        return None
    if not stat.S_ISCHR(st.st_mode):
        return None
    uid = st.st_uid
    if type(uid) is not int or uid == 0:
        return None
    return uid


def _run(argv: list[str], timeout: float = 20) -> subprocess.CompletedProcess[str]:
    return _run_bounded(argv, timeout=timeout)


def job_pid(domain: str, label: str) -> int | None:
    domain = _validate_launchctl_token(domain, "domain")
    label = _validate_launchctl_token(label, "label")
    try:
        result = _run(["launchctl", "print", f"{domain}/{label}"])
    except (OSError, subprocess.TimeoutExpired):
        return None
    for line in _split_lines(result.stdout):
        if line.startswith("\tpid = "):
            value = line.split("=", 1)[1].strip()
            if value.isdigit() and int(value) > 0:
                return int(value)
            return None
    return None


_disabled_cache: dict[str, str] = {}


def clear_probe_cache() -> None:
    _disabled_cache.clear()


def is_disabled(domain: str, label: str) -> bool:
    domain = _validate_launchctl_token(domain, "domain")
    label = _validate_launchctl_token(label, "label")
    blob = _disabled_cache.get(domain)
    if blob is None:
        try:
            result = _run(["launchctl", "print-disabled", domain])
            blob = result.stdout
        except (OSError, subprocess.TimeoutExpired):
            blob = ""
        _disabled_cache[domain] = blob
    needle_disabled = f'"{label}" => disabled'
    needle_true = f'"{label}" => true'
    return needle_disabled in blob or needle_true in blob


def proc_info(pid: int) -> tuple[bool, int | None, int | None]:
    """Return frozen, age_s, rss_kb. age is None when ps cannot say."""
    if type(pid) is not int or pid <= 0:
        return False, None, None
    try:
        result = _run(["ps", "-o", "stat=,etime=,rss=", "-p", str(pid)])
    except (OSError, subprocess.TimeoutExpired):
        return False, None, None
    line = result.stdout.strip()
    if not line:
        return False, None, None
    parts = line.split()
    proc_stat = parts[0] if parts else ""
    etime = parts[1] if len(parts) > 1 else ""
    rss = parts[2] if len(parts) > 2 else ""
    frozen = proc_stat.startswith("T")
    rss_kb = int(rss) if rss.isdigit() else None
    return frozen, _etime_seconds(etime), rss_kb


def _etime_seconds(etime: str) -> int | None:
    # ps etime: [[dd-]hh:]mm:ss
    if not etime:
        return None
    days = 0
    clock = etime
    if "-" in etime:
        day_s, clock = etime.split("-", 1)
        if not day_s.isdigit():
            return None
        days = int(day_s)
    pieces = clock.split(":")
    if not all(piece.isdigit() for piece in pieces):
        return None
    nums = [int(piece) for piece in pieces]
    if len(nums) == 1:
        seconds = nums[0]
    elif len(nums) == 2:
        seconds = nums[0] * 60 + nums[1]
    elif len(nums) == 3:
        seconds = nums[0] * 3600 + nums[1] * 60 + nums[2]
    else:
        return None
    return days * 86400 + seconds


def probe(domain: str, label: str) -> Live:
    pid = job_pid(domain, label)
    frozen, age, rss = (False, None, None)
    if pid is not None:
        frozen, age, rss = proc_info(pid)
    return Live(is_disabled(domain, label), pid, frozen, age, rss)


def domain_name(job: Job, uid: int) -> str:
    if job.domain == "system":
        return "system"
    return f"{job.domain}/{uid}"


def log_line(name: str, message: str) -> None:
    _validate_single_name(name, "log name")
    clean_message = _sanitize_log_message(message)
    dir_fd = _open_dir_walk(logs_dir(), create=True, mode=0o700)
    fd = -1
    try:
        try:
            st = os.lstat(name, dir_fd=dir_fd)
            if stat.S_ISREG(st.st_mode) and st.st_size > 1_000_000:
                os.replace(name, name + ".1", src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
                _fsync_dir_fd(dir_fd)
        except OSError:
            pass
        stamp = dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        payload = f"{stamp} {clean_message}\n".encode()
        fd = os.open(name, _APPEND_WRITE_FLAGS, 0o600, dir_fd=dir_fd)
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            raise ValueError(f"log target is not a regular file: {name}")
        if fst.st_uid == os.geteuid():
            os.fchmod(fd, 0o600)
        _write_all_fd(fd, payload)
    finally:
        if fd != -1:
            os.close(fd)
        os.close(dir_fd)


def _signal(pid: int, sig: int) -> bool:
    try:
        os.kill(pid, sig)
    except OSError:
        return False
    return True


def apply_user_action(action: Action, uid: int) -> None:
    domain = _validate_launchctl_token(f"{action.domain}/{uid}", "domain")
    label = _validate_launchctl_token(action.label, "label")
    target = f"{domain}/{label}"
    if action.kind == "disable":
        _run(["launchctl", "disable", target])
        log_line("enforce.log", f"disable {target}")
        return
    if action.pid is None:
        return
    if action.kind == "stop":
        if _signal(action.pid, signal.SIGSTOP):
            log_line("enforce.log", f"STOP {target} pid {action.pid}")
        return
    if action.kind == "term":
        if not _signal(action.pid, signal.SIGTERM):
            return
        time.sleep(1)
        if job_pid(domain, label) == action.pid:
            _signal(action.pid, signal.SIGKILL)
            log_line("enforce.log", f"KILL {target} pid {action.pid}")
        else:
            log_line("enforce.log", f"TERM {target} pid {action.pid}")


def agent_loaded(label: str, uid: int | None = None) -> bool:
    label = _validate_launchctl_token(label, "label")
    uid = os.getuid() if uid is None else uid
    if type(uid) is not int or uid < 0:
        return False
    try:
        result = _run(["launchctl", "print", f"gui/{uid}/{label}"])
    except (OSError, subprocess.TimeoutExpired):
        return False
    return result.returncode == 0


def thaw_available(uid: int) -> bool:
    return agent_loaded(LABEL_THAW, uid) or agent_loaded(SITE_THAW, uid)


def command_lines() -> list[str]:
    try:
        result = _run(["ps", "-axo", "command="], timeout=30)
    except (OSError, subprocess.TimeoutExpired):
        return []
    return _split_lines(result.stdout)


def lock_held(path: Path) -> bool:
    if not path.exists():
        return False
    path_s = _validate_abs_path_str(str(path), "lock path")
    try:
        result = _run(["lsof", "-t", "--", path_s])
    except (OSError, subprocess.TimeoutExpired):
        return False
    me = str(os.getpid())
    return any(token.isdigit() and token != me for token in result.stdout.split())


def indexing_enabled() -> bool:
    for volume in ("/", "/System/Volumes/Data"):
        try:
            result = _run(["mdutil", "-s", volume])
        except (OSError, subprocess.TimeoutExpired):
            continue
        if "Indexing enabled" in result.stdout:
            return True
    return False


def indexing_off() -> bool:
    result = _run(["sudo", "-n", "/usr/bin/mdutil", "-a", "-i", "off"], timeout=60)
    if result.returncode != 0:
        log_line(
            "enforce.log",
            f"mdutil off failed: {result.stderr.strip() or result.stdout.strip()}",
        )
        return False
    log_line("enforce.log", "mdutil -a -i off")
    return True


def run_root_helper(revert: bool = False) -> tuple[int, str]:
    path = HELPER_REVERT if revert else HELPER
    if not path.is_file():
        return 1, f"missing {path}"
    try:
        result = _run(["sudo", "-n", str(path)], timeout=60)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return 1, _sanitize_log_message(str(exc))
    text = _sanitize_text((result.stdout or "") + (result.stderr or ""))
    return result.returncode, text.strip()


def with_lock(name: str):
    _validate_single_name(name, "lock name")
    dir_fd = _open_dir_walk(state_dir(), create=True, mode=0o700)
    fd = -1
    try:
        fd = os.open(name, _LOCK_OPEN_FLAGS, 0o600, dir_fd=dir_fd)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"lock target is not a regular file: {name}")
        if st.st_uid == os.geteuid():
            os.fchmod(fd, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            os.close(fd)
            fd = -1
            return None
        lst = os.lstat(name, dir_fd=dir_fd)
        if (
            not stat.S_ISREG(lst.st_mode)
            or lst.st_dev != st.st_dev
            or lst.st_ino != st.st_ino
        ):
            os.close(fd)
            fd = -1
            return None
        handle = os.fdopen(fd, "r+", encoding="utf-8")
        fd = -1
        return handle
    finally:
        if fd != -1:
            os.close(fd)
        os.close(dir_fd)


def cmd_enforce() -> int:
    uid = console_uid()
    if uid is None or uid != os.getuid():
        print("skip: no console user")
        return 75
    lock = with_lock("enforce.lock")
    if lock is None:
        print("skip: another enforce is running")
        return 0
    try:
        return _enforce(uid)
    finally:
        lock.close()


def _enforce(uid: int) -> int:
    policy = load_policy()
    home = home_dir()
    thaw_ok = thaw_available(uid)
    stopped = 0
    termed = 0
    disabled = 0
    skipped_freeze = 0
    for job in policy:
        if job.domain == "system":
            continue
        live = probe(domain_name(job, uid), job.label)
        for action in actions_for(job, live):
            if action.kind == "stop" and not thaw_ok:
                skipped_freeze += 1
                continue
            apply_user_action(action, uid)
            if action.kind == "stop":
                stopped += 1
            elif action.kind == "term":
                termed += 1
            elif action.kind == "disable":
                disabled += 1
    root_rc, root_out = run_root_helper(revert=False)
    if root_out:
        log_line("enforce.log", root_out.replace("\n", " | "))
    index_note = ""
    when = dt.datetime.now()
    commands = command_lines()
    lock_path = home / "Library/Application Support/neofinder-stub-export/nightly.lock"
    if indexing_enabled() and not skip_indexing_off(
        home, when, lock_held(lock_path), commands
    ):
        index_note = " indexing:off" if indexing_off() else " indexing:FAILED"
    removed = cmd_empty_stores(only_over=STORE_CAP_BYTES, quiet_ok=True)
    parts = [f"stopped:{stopped}", f"termed:{termed}", f"disabled:{disabled}"]
    if removed:
        parts.append(f"stores:{removed}")
    if skipped_freeze:
        parts.append(f"freeze-skipped:{skipped_freeze}")
    line = " ".join(parts) + index_note
    print(line)
    if skipped_freeze:
        print(
            "not freezing: no shutdown thaw is loaded. Run: just install",
            file=sys.stderr,
        )
        return 2
    if root_rc != 0:
        print(f"root helper: {root_out or 'failed'}", file=sys.stderr)
        print(SUDO_NAG, file=sys.stderr)
        maybe_notify_sudo()
        return 1
    return 0


def cmd_empty_stores(
    only_over: int | None = STORE_CAP_BYTES, quiet_ok: bool = False
) -> int:
    home = home_dir()
    removed = 0
    for rel in SEMANTIC_STORES:
        try:
            count = empty_store(home, rel, only_over)
        except (OSError, ValueError) as exc:
            detail = _sanitize_log_message(str(exc))
            log_line("enforce.log", f"empty {rel} failed: {detail}")
            print(f"empty {rel} failed: {detail}", file=sys.stderr)
            continue
        if count:
            removed += count
            message = f"emptied {count} names from ~/{rel}"
            log_line("enforce.log", message)
            print(message)
        elif not quiet_ok:
            print(f"~/{rel}: under cap or absent")
    return removed


def _write_if_changed(path: Path, data: bytes, mode: int | None = None) -> bool:
    """Write data only when the bytes differ. Returns True when the file changed."""
    target_mode = 0o600 if mode is None else mode
    try:
        existing = _read_regular_bytes(path, max_bytes=max(_MAX_READ_BYTES, len(data) + 1))
        changed = existing != data
    except (OSError, ValueError):
        changed = True
    if changed:
        _atomic_write_bytes(path, data, mode=target_mode, dir_mode=0o700)
        return True
    if mode is not None:
        path_s = _validate_abs_path_str(str(path), "path")
        target = Path(path_s)
        dir_fd = _open_dir_walk(target.parent, create=False)
        fd = -1
        try:
            fd = os.open(target.name, _FILE_READ_FLAGS, dir_fd=dir_fd)
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                _atomic_write_bytes(path, data, mode=target_mode, dir_mode=0o700)
                return True
            if stat.S_IMODE(st.st_mode) != mode:
                os.fchmod(fd, mode)
                os.fsync(fd)
                return True
        finally:
            if fd != -1:
                os.close(fd)
            os.close(dir_fd)
    return False


def installed_version() -> str | None:
    path = libexec_dir() / "VERSION"
    try:
        text = _read_regular_text(path, max_bytes=4096).strip()
    except (OSError, ValueError):
        return None
    return text or None


def brew_exe() -> str | None:
    for candidate in ("/opt/homebrew/bin/brew", "/usr/local/bin/brew"):
        if os.access(candidate, os.X_OK):
            return candidate
    found = shutil.which("brew")
    return found or None


def plocate_db_path() -> Path:
    brew = brew_exe() or ""
    if brew.startswith("/usr/local/"):
        return Path("/usr/local/var/lib/plocate/plocate.db")
    return Path("/opt/homebrew/var/lib/plocate/plocate.db")


def loaded_plocate_nightly() -> str | None:
    """A nightly that already rebuilds the plocate db. Do not add a second one."""
    uid = os.getuid()
    domains = [f"gui/{uid}", f"user/{uid}", "system"]
    for label in PLOCATE_NIGHTLY_LABELS:
        for domain in domains:
            try:
                result = _run(["launchctl", "print", f"{domain}/{label}"])
            except (OSError, subprocess.TimeoutExpired):
                continue
            if result.returncode == 0:
                return f"{domain}/{label}"
    return None


def neofinder_app_installed() -> bool:
    home = home_dir()
    return (
        Path("/Applications/NeoFinder.app").is_dir()
        or (home / "Applications/NeoFinder.app").is_dir()
    )


def _profiles_list_blob(argv: list[str]) -> tuple[int, str] | None:
    try:
        result = _run(argv, timeout=8)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return result.returncode, (result.stdout or "") + (result.stderr or "")


def intelligence_profile_installed() -> bool | None:
    """True, False, or None when the computer-level list cannot be read.

    An unprivileged `profiles list` does not show a System-scope profile.
    The sudoers file allows exactly `/usr/bin/profiles list` with no password.
    A failed `sudo -n` means we cannot say, so doctor does not treat that as
    a missing profile.
    """
    user = _profiles_list_blob(["/usr/bin/profiles", "list"])
    if user is not None and user[0] == 0 and PROFILE_ID in user[1]:
        return True
    if os.geteuid() == 0:
        if user is None or user[0] != 0:
            return None
        return PROFILE_ID in user[1]
    root = _profiles_list_blob(["sudo", "-n", "/usr/bin/profiles", "list"])
    if root is None or root[0] != 0:
        return None
    return PROFILE_ID in root[1]


def ensure_intelligence_profile() -> int:
    """Open the profile and wait while the person installs it in System Settings.

    QUIET_MAC_HOME is the test redirect. It must not open System Settings.
    QUIET_MAC_NO_WAIT prints the steps and returns without waiting.
    """
    if _env_path_or_none("QUIET_MAC_HOME") is not None:
        return 0
    state = intelligence_profile_installed()
    if state is True:
        print("Apple Intelligence profile: already installed")
        return 0
    path = profile_mobileconfig_path()
    if not path.is_file():
        print(f"profile file missing: {path}", file=sys.stderr)
        return 1
    location = profiles_settings_location(macos_version())
    print(profile_install_steps(location))
    _run(["open", "--", str(path)])
    _run(["open", "--", PROFILE_SETTINGS_URL])
    if state is None:
        print(
            "profile: this run cannot confirm the install yet. `sudo -n profiles list`\n"
            "starts working once the root helper's sudoers file includes it.\n"
            "Finish the System Settings steps, then run just install again.",
            file=sys.stderr,
        )
        return 1
    if _env_flag("QUIET_MAC_NO_WAIT"):
        print(
            "profile: not installed yet. Finish the steps, then run just install again.",
            file=sys.stderr,
        )
        return 1
    print("profile: waiting until it shows up in `profiles list` (about 8 minutes).")
    deadline = time.time() + PROFILE_WAIT_S
    next_note = time.time() + 30
    while time.time() < deadline:
        if intelligence_profile_installed() is True:
            print("Apple Intelligence profile: installed")
            return 0
        if time.time() >= next_note:
            print(f"profile: still waiting. System Settings → {location}, Downloaded.")
            next_note = time.time() + 30
        time.sleep(2)
    print(
        "profile: still not installed. The downloaded profile expires after about\n"
        "8 minutes. Run just install again and finish the steps.",
        file=sys.stderr,
    )
    return 1


def recent_log_hits(limit: int = 5) -> list[str]:
    hits: list[str] = []
    for name in ("enforce.log", "thaw.log"):
        path = logs_dir() / name
        try:
            raw = _read_regular_bytes(
                path, max_bytes=_MAX_READ_BYTES, tail_bytes=_MAX_LOG_TAIL_BYTES
            )
            lines = _split_lines(raw.decode("utf-8", errors="replace"))
        except (OSError, ValueError):
            continue
        for line in lines[-80:]:
            if "failed" in line.lower():
                clean = _sanitize_log_message(line)
                hits.append(f"{name}: {clean[-180:]}")
    return hits[-limit:]


def _should_notify_and_stamp(name: str) -> bool:
    if _env_flag("QUIET_MAC_NO_NOTIFY") or _env_path_or_none("QUIET_MAC_HOME") is not None:
        return False
    _validate_single_name(name, "stamp")
    path = state_dir() / name
    now = time.time()
    try:
        dir_fd = _open_dir_walk(state_dir(), create=True, mode=0o700)
        try:
            try:
                st = os.lstat(name, dir_fd=dir_fd)
            except FileNotFoundError:
                st = None
            if st is not None and stat.S_ISREG(st.st_mode) and now - st.st_mtime < NAG_INTERVAL_S:
                return False
        finally:
            os.close(dir_fd)
        _atomic_write_bytes(path, str(int(now)).encode("utf-8"), mode=0o600)
    except (OSError, ValueError):
        return False
    return True


def maybe_notify_sudo() -> None:
    """One notification per six hours. Tests and snapshots set QUIET_MAC_HOME."""
    if not _should_notify_and_stamp("sudo-nag"):
        return
    _run(
        [
            "osascript",
            "-e",
            (
                "display notification "
                '"System flags still need an admin click. Run: just doctor" '
                'with title "quiet-mac"'
            ),
        ]
    )


def maybe_notify_profile() -> None:
    """One notification per six hours until the Apple Intelligence profile is in."""
    if not _should_notify_and_stamp("profile-nag"):
        return
    _run(
        [
            "osascript",
            "-e",
            (
                "display notification "
                '"Apple Intelligence profile still needs a click in System Settings. '
                'Run: just install" with title "quiet-mac"'
            ),
        ]
    )


def policy_findings(uid: int | None) -> list[Finding]:
    clear_probe_cache()
    if uid is None:
        return [Finding("error", "console", "no console user")]
    if uid != os.getuid():
        return [Finding("error", "console", "not the console user")]
    out: list[Finding] = []
    for job in load_policy():
        live = probe(domain_name(job, uid), job.label)
        found = problem(job, live)
        if not found:
            continue
        code = "regression"
        if job.domain == "system" and (
            not live.disabled or found.startswith("running unfrozen")
        ):
            code = "sudo"
        out.append(Finding("error", code, found))
    home = home_dir()
    when = dt.datetime.now()
    commands = command_lines()
    lock_path = home / "Library/Application Support/neofinder-stub-export/nightly.lock"
    if indexing_enabled() and not skip_indexing_off(
        home, when, lock_held(lock_path), commands
    ):
        out.append(Finding("error", "spotlight", "Spotlight indexing is enabled"))
    for rel in SEMANTIC_STORES:
        root = home / rel
        try:
            size = store_size(root)
        except OSError:
            continue
        if size > STORE_CAP_BYTES:
            mib = size // (1024 * 1024)
            out.append(
                Finding(
                    "error",
                    "stores",
                    f"semantic store {mib} MiB: ~/{rel} (just empty-stores)",
                )
            )
    return out


def infra_findings() -> list[Finding]:
    out: list[Finding] = []
    installed = installed_version()
    relation = version_relation(installed)
    if relation == "missing":
        out.append(
            Finding(
                "warning",
                "version",
                f"quiet-mac {VERSION} is not installed (just install)",
            )
        )
    elif relation == "older":
        out.append(
            Finding(
                "warning",
                "version",
                f"installed {installed} is older than {VERSION} (just upgrade)",
            )
        )
    elif relation == "newer":
        out.append(
            Finding(
                "warning",
                "version",
                f"installed {installed} is newer than this checkout {VERSION}",
            )
        )
    elif relation == "invalid":
        out.append(
            Finding(
                "warning", "version", f"installed version {installed!r} is unreadable"
            )
        )
    else:
        out.append(Finding("info", "version", f"version {VERSION}"))

    brew = brew_exe()
    if not brew:
        out.append(
            Finding(
                "error",
                "brew",
                "Homebrew is required and was not found. Install it from https://brew.sh",
            )
        )
    else:
        out.append(Finding("info", "brew", f"Homebrew: {brew}"))

    binary = shutil.which("plocate")
    nightly = loaded_plocate_nightly()
    if not binary:
        out.append(
            Finding(
                "error",
                "plocate",
                "plocate is required and is not on PATH (just install)",
            )
        )
    else:
        out.append(
            Finding(
                "info",
                "plocate",
                f"plocate: {binary}  (filename search: plocate -i NAME)",
            )
        )
    if nightly:
        out.append(Finding("info", "plocate-nightly", f"plocate nightly: {nightly}"))
    else:
        out.append(
            Finding(
                "error",
                "plocate-nightly",
                "plocate has no nightly service (just install starts the brew one)",
            )
        )
    database = plocate_db_path()
    if binary and not database.exists():
        out.append(
            Finding("error", "plocate-db", f"plocate database missing: {database}")
        )
    elif binary:
        age_h = (time.time() - database.stat().st_mtime) / 3600
        message = f"plocate database is {age_h:.0f}h old: {database}"
        if age_h > PLOCATE_DB_MAX_AGE_H:
            out.append(Finding("warning", "plocate-db", message))
        else:
            out.append(Finding("info", "plocate-db", message))

    uid = console_uid()
    if uid == os.getuid():
        if not thaw_available(uid):
            out.append(
                Finding("error", "thaw", "no shutdown thaw is loaded (just install)")
            )
        else:
            which = LABEL_THAW if agent_loaded(LABEL_THAW, uid) else SITE_THAW
            out.append(Finding("info", "thaw", f"thaw: {which}"))
        if agent_loaded(LABEL_ENFORCE, uid):
            out.append(
                Finding(
                    "info", "watchdog", "60s watchdog is loaded (com.quiet-mac.enforce)"
                )
            )
        else:
            out.append(
                Finding(
                    "error",
                    "watchdog",
                    "60s watchdog is not loaded (just install)",
                )
            )
    if HELPER.is_file():
        out.append(Finding("info", "root", f"root helper: {HELPER}"))
    else:
        out.append(
            Finding(
                "error",
                "sudo",
                f"root helper missing: {HELPER} (just install)",
            )
        )

    profile = intelligence_profile_installed()
    if profile is True:
        out.append(
            Finding("info", "profile", "Apple Intelligence profile is installed")
        )
    elif profile is False:
        out.append(
            Finding(
                "error",
                "profile",
                "Apple Intelligence profile is not installed (just install)",
            )
        )
    else:
        # sudo -n profiles list is what can see a System-scope profile. Until the
        # sudoers file allows that command, absence is not evidence.
        out.append(
            Finding(
                "info",
                "profile",
                "computer-level profiles are not visible yet. just install allows "
                "`profiles list` with no password, then opens the Apple Intelligence profile.",
            )
        )

    if neofinder_app_installed():
        out.append(
            Finding(
                "info",
                "neofinder",
                "NeoFinder.app is installed. Catalogue search: just neofinder-status",
            )
        )
    else:
        out.append(
            Finding(
                "info",
                "neofinder",
                "NeoFinder is not installed (optional). Filename search: plocate -i NAME",
            )
        )
    for hit in recent_log_hits():
        out.append(Finding("warning", "log", hit))
    try:
        result = _run(["csrutil", "status"], timeout=10)
        text = _sanitize_text((result.stdout or "") + (result.stderr or "")).strip()
        lines = _split_lines(text)
        line = lines[0] if lines else "csrutil status unknown"
    except (OSError, subprocess.TimeoutExpired):
        line = "csrutil status failed"
    out.append(Finding("info", "sip", line))
    return out


def ensure_plocate() -> int:
    """Install plocate and a nightly brew service, unless a nightly already runs."""
    brew = brew_exe()
    nightly = loaded_plocate_nightly()
    plan = plocate_plan(bool(shutil.which("plocate")), nightly, bool(brew))
    if plan == "need-brew":
        print(
            "plocate: Homebrew is required and was not found.",
            file=sys.stderr,
        )
        return 1
    if plan == "keep":
        print(f"plocate: already installed; nightly already loaded ({nightly})")
        return 0
    if plan in ("install-and-start", "install-only"):
        print("plocate: installing with Homebrew")
        if not brew:
            return 1
        brew_path = _validate_abs_path_str(brew, "brew")
        try:
            result = _run_bounded([brew_path, "install", "--", "plocate"], timeout=900)
            _echo_bounded_output(result)
        except (OSError, subprocess.TimeoutExpired) as exc:
            print(
                f"plocate: brew install failed: {_sanitize_log_message(str(exc))}",
                file=sys.stderr,
            )
            return 1
        if result.returncode != 0:
            print(
                "plocate: brew install plocate failed; tapping ylluminate/utilities",
                file=sys.stderr,
            )
            try:
                tap = _run_bounded(
                    [brew_path, "tap", "ylluminate/utilities"],
                    timeout=180,
                )
                _echo_bounded_output(tap)
            except (OSError, subprocess.TimeoutExpired) as exc:
                print(
                    f"plocate: brew tap failed: {_sanitize_log_message(str(exc))}",
                    file=sys.stderr,
                )
                return 1
            if tap.returncode != 0:
                return tap.returncode or 1
            try:
                result = _run_bounded(
                    [brew_path, "install", "--", "ylluminate/utilities/plocate"],
                    timeout=900,
                )
                _echo_bounded_output(result)
            except (OSError, subprocess.TimeoutExpired) as exc:
                print(
                    f"plocate: brew install failed: {_sanitize_log_message(str(exc))}",
                    file=sys.stderr,
                )
                return 1
            if result.returncode != 0:
                return result.returncode or 1
    if plan == "install-only":
        print(f"plocate: binary installed; leaving the existing nightly ({nightly})")
        return 0
    print(
        "plocate: starting the Homebrew nightly (an administrator dialog).\n"
        "It rebuilds the filename index about once a day. Search: plocate -i NAME"
    )
    if not brew:
        return 1
    brew_path = _validate_abs_path_str(brew, "brew")
    try:
        result = _run_bounded(
            [*_sudo_prefix(), brew_path, "services", "start", "plocate"],
            timeout=_INTERACTIVE_SUBPROCESS_TIMEOUT_S,
            inherit_stdin=True,
        )
        _echo_bounded_output(result)
    except (OSError, subprocess.TimeoutExpired) as exc:
        print(
            f"plocate: brew services start plocate failed: {_sanitize_log_message(str(exc))}",
            file=sys.stderr,
        )
        return 1
    if result.returncode != 0:
        print("plocate: brew services start plocate failed", file=sys.stderr)
        return result.returncode or 1
    print("plocate: brew service started")
    return 0


def sudoers_is_current(text: str | None, profiles_allowed: bool, user: str) -> bool:
    """True when sudoers matches this tree.

    text is None when the file cannot be read (mode 0440). An unreadable file
    is current only when `sudo -n /usr/bin/profiles list` is already allowed.
    Treating "unreadable" as "current" hid the new profiles command.
    """
    if text is None:
        return profiles_allowed
    try:
        return text == sudoers_text(user)
    except ValueError:
        return False


def _sudo_profiles_list_allowed() -> bool:
    try:
        result = _run(["sudo", "-n", "/usr/bin/profiles", "list"], timeout=8)
    except (OSError, subprocess.TimeoutExpired):
        return False
    return result.returncode == 0


def root_kit_current(user: str) -> bool:
    """True when the root helper, its policy, and the sudoers file match this tree."""
    source = Path(__file__).resolve().parent
    try:
        script = _read_regular_bytes(
            source / "quiet-mac-root.sh", max_bytes=_MAX_POLICY_BYTES
        )
        policy = _read_regular_bytes(source / "daemons.tsv", max_bytes=_MAX_POLICY_BYTES)
    except (OSError, ValueError):
        return False
    for path in (HELPER, HELPER_REVERT):
        try:
            if _read_regular_bytes(path, max_bytes=_MAX_POLICY_BYTES) != script:
                return False
        except (OSError, ValueError):
            return False
    policy_dest = ROOT_LIB / "daemons.tsv"
    try:
        if _read_regular_bytes(policy_dest, max_bytes=_MAX_POLICY_BYTES) != policy:
            return False
    except (OSError, ValueError):
        return False
    if not SUDOERS.exists():
        return False
    try:
        current: str | None = _read_regular_text(SUDOERS, max_bytes=65536)
    except (OSError, ValueError):
        current = None
    return sudoers_is_current(current, _sudo_profiles_list_allowed(), user)


def cmd_check() -> int:
    uid = console_uid()
    if uid is None:
        return 0
    findings = [item for item in policy_findings(uid) if item.level == "error"]
    if not findings:
        return 0
    print(f"quiet-mac: {len(findings)} problem(s)")
    for item in findings:
        print(f"  {item.message}")
    if any(item.code == "sudo" for item in findings):
        print(SUDO_NAG)
        maybe_notify_sudo()
    else:
        print("Fix: just enforce")
    return 1


def cmd_status(full: bool = False) -> int:
    uid = console_uid()
    if uid is None:
        print("no console user")
        return 0
    policy = load_policy()
    bad: list[str] = []
    good = 0
    frozen_rss = 0
    frozen_n = 0
    for job in policy:
        if uid != os.getuid() and job.domain != "system":
            continue
        live = probe(domain_name(job, uid), job.label)
        if live.frozen and live.rss_kb:
            frozen_rss += live.rss_kb
            frozen_n += 1
        line = _status_line(job, live)
        if desired(job, live):
            good += 1
            if full:
                print(line)
        else:
            bad.append(line)
    print(f"quiet-mac: {good} in the desired state, {len(bad)} not")
    for line in bad:
        print(line)
    if frozen_n:
        print(f"frozen now: {frozen_n} processes, {frozen_rss / 1024:.1f} MiB RSS")
    home = home_dir()
    index = "enabled" if indexing_enabled() else "disabled"
    print(f"Spotlight indexing: {index}")
    for rel in SEMANTIC_STORES:
        size = store_size(home / rel)
        print(f"store ~/{rel}: {size / (1024 * 1024):.1f} MiB")
    if uid == os.getuid():
        thaw = "loaded" if thaw_available(uid) else "MISSING"
        fixer = "loaded" if agent_loaded(LABEL_ENFORCE, uid) else "not loaded"
        print(f"agents: enforce {fixer}, thaw {thaw}")
    helper = "installed" if HELPER.is_file() else "not installed"
    print(f"root helper: {helper}")
    findings = [
        item
        for item in policy_findings(uid) + infra_findings()
        if item.level in ("error", "warning")
    ]
    print(render_findings(findings))
    if any(item.code == "sudo" for item in findings):
        maybe_notify_sudo()
    if any(item.code == "profile" for item in findings):
        maybe_notify_profile()
    return 1 if any(item.level == "error" for item in findings) else 0


def _status_line(job: Job, live: Live) -> str:
    flag = "disabled" if live.disabled else "ENABLED"
    if live.pid is None:
        state = "not running"
    elif live.frozen:
        rss = f" {live.rss_kb}KB" if live.rss_kb is not None else ""
        state = f"frozen pid {live.pid}{rss}"
    else:
        state = f"RUNNING pid {live.pid}"
    return f"  {job.action:6} {job.domain:6} {job.label}: {flag}, {state}"


def _write_plist(path: Path, payload: dict) -> None:
    data = _dump_plist_bytes(payload)
    _atomic_write_bytes(path, data, mode=0o600, dir_mode=0o700)


def prepare_user_files(python: str) -> tuple[Path, Path, bool, bool]:
    """Copy the kit into ~/.local. The bools say whether each agent must reload.

    A second call with the same bytes changes nothing, including mtime.
    """
    source = Path(__file__).resolve().parent
    dest = libexec_dir()
    _mkdir_pinned(dest, mode=0o700)
    kit_changed = _write_if_changed(
        dest / "VERSION", (VERSION + "\n").encode("utf-8"), 0o644
    )
    modes = {
        "quiet_mac.py": 0o755,
        "daemons.tsv": 0o644,
        "quiet-mac-root.sh": 0o755,
    }
    for name, mode in modes.items():
        if _write_if_changed(
            dest / name,
            _read_regular_bytes(source / name, max_bytes=_MAX_READ_BYTES),
            mode,
        ):
            kit_changed = True
    profile_src = (
        source.parent / "no-apple-intelligence" / "no-apple-intelligence.mobileconfig"
    )
    if profile_src.is_file():
        _write_if_changed(
            dest / "no-apple-intelligence.mobileconfig",
            _read_regular_bytes(profile_src, max_bytes=_MAX_PLIST_BYTES),
            0o644,
        )
    logs = logs_dir()
    _mkdir_pinned(logs, mode=0o700)
    home = home_dir()
    script = str(dest / "quiet_mac.py")
    enforce = agents_dir() / f"{LABEL_ENFORCE}.plist"
    thaw = agents_dir() / f"{LABEL_THAW}.plist"
    enforce_changed = _write_if_changed(
        enforce,
        _dump_plist_bytes(enforce_plist(python, script, home, logs)),
        0o600,
    )
    thaw_changed = _write_if_changed(
        thaw,
        _dump_plist_bytes(thaw_plist(python, script, home, logs)),
        0o600,
    )
    return (
        enforce,
        thaw,
        enforce_changed or kit_changed,
        thaw_changed or kit_changed,
    )


def ensure_agent(label: str, plist: Path, changed: bool) -> str:
    """Bootstrap only when the plist changed or the agent is not loaded."""
    if not changed and agent_loaded(label):
        return "unchanged"
    reload_agent(label, plist)
    return "loaded"


def reload_agent(label: str, plist: Path) -> None:
    """Boot out and bootstrap one agent.

    A KeepAlive job often answers the immediate bootstrap with
    "Bootstrap failed: 5: Input/output error" because launchd has not
    finished the bootout. Retry; if it is already loaded, that is success.
    """
    label = _validate_launchctl_token(label, "label")
    plist_s = _validate_abs_path_str(str(plist), "plist")
    uid = os.getuid()
    target = f"gui/{uid}/{label}"
    domain = f"gui/{uid}"
    _run(["launchctl", "bootout", target])
    _run(["launchctl", "enable", target])
    last = ""
    for attempt in range(6):
        if attempt:
            time.sleep(0.5)
        result = _run(["launchctl", "bootstrap", domain, plist_s])
        if result.returncode == 0 or agent_loaded(label, uid):
            _run(["launchctl", "enable", target])
            return
        last = _sanitize_log_message((result.stderr or result.stdout).strip())
    raise SystemExit(f"launchctl bootstrap {label} failed: {last}")


def bootout_agent(label: str) -> None:
    label = _validate_launchctl_token(label, "label")
    uid = os.getuid()
    _run(["launchctl", "bootout", f"gui/{uid}/{label}"])
    plist = agents_dir() / f"{label}.plist"
    _unlink_safe(plist, missing_ok=True)


def _sudo_prefix(fresh: bool = False) -> list[str]:
    if shutil.which("sudo-ask"):
        return ["sudo-ask", "--no-window", "-k"] if fresh else ["sudo-ask"]
    return ["sudo", "-k"] if fresh else ["sudo"]


def install_root_as_root(user: str) -> int:
    if os.geteuid() != 0:
        print("quiet-mac: --install-root must run as root", file=sys.stderr)
        return 1
    if not user:
        print("quiet-mac: --install-root needs --user", file=sys.stderr)
        return 1
    if root_kit_current(user):
        print(f"root helper already matches this tree for {user}")
        return 0
    source = Path(__file__).resolve().parent
    _mkdir_pinned(ROOT_LIB, mode=0o755)
    script = _read_regular_bytes(source / "quiet-mac-root.sh", max_bytes=_MAX_POLICY_BYTES)
    policy = _read_regular_bytes(source / "daemons.tsv", max_bytes=_MAX_POLICY_BYTES)
    wheel = grp.getgrnam("wheel").gr_gid
    for path in (HELPER, HELPER_REVERT):
        _atomic_write_bytes(
            path,
            script,
            mode=0o755,
            dir_mode=0o755,
            owner_uid=0,
            owner_gid=wheel,
        )
    policy_dest = ROOT_LIB / "daemons.tsv"
    _atomic_write_bytes(
        policy_dest,
        policy,
        mode=0o444,
        dir_mode=0o755,
        owner_uid=0,
        owner_gid=wheel,
    )
    os.chown(ROOT_LIB, 0, wheel)
    text = sudoers_text(user)
    sdir_fd = _open_dir_walk(SUDOERS.parent, create=False)
    tmp_name = ""
    try:
        tmp_name, dev, ino = _create_staged_temp(
            sdir_fd,
            SUDOERS.name,
            text.encode("utf-8"),
            mode=0o440,
            owner_uid=0,
            owner_gid=wheel,
        )
        tmp_path = str(SUDOERS.parent / tmp_name)
        check = _run_bounded(["visudo", "-cf", tmp_path], timeout=30)
        if check.returncode != 0:
            os.unlink(tmp_name, dir_fd=sdir_fd)
            tmp_name = ""
            _fsync_dir_fd(sdir_fd)
            print(_sanitize_text(check.stderr or check.stdout), file=sys.stderr)
            return 1
        _commit_staged_temp(sdir_fd, tmp_name, SUDOERS.name, dev, ino)
        tmp_name = ""
        full = _run_bounded(["visudo", "-c"], timeout=30)
        if full.returncode != 0:
            try:
                os.unlink(SUDOERS.name, dir_fd=sdir_fd)
                _fsync_dir_fd(sdir_fd)
            except FileNotFoundError:
                pass
            print(_sanitize_text(full.stderr or full.stdout), file=sys.stderr)
            return 1
    finally:
        if tmp_name:
            try:
                os.unlink(tmp_name, dir_fd=sdir_fd)
            except OSError:
                pass
        os.close(sdir_fd)
    print(f"installed {HELPER} and {SUDOERS} for {user}")
    return 0


def cmd_install() -> int:
    uid = console_uid()
    if uid is None or uid != os.getuid():
        print(
            "install: log in at the console and run this as that user", file=sys.stderr
        )
        return 1
    if not brew_exe():
        print(
            "install: Homebrew is required. Install it from https://brew.sh "
            "and run this again.",
            file=sys.stderr,
        )
        return 1
    print("snapshot before install:")
    cmd_snapshot()
    print(
        "quiet-mac disables iCloud (cloudd), Photos analysis, Spotlight semantic\n"
        "search, Siri, Shortcuts, widgets, Weather, Screen Time, AirDrop, Handoff\n"
        "and Contacts. BiomeAgent is left running so sudo can still prompt.\n"
        "A shutdown thaw is installed with the freezer; without it, reboot stalls.\n"
        "CoreSpotlight semantic caches are emptied on install, even under 50 MiB.\n"
        "The on-disk file index is not touched.\n"
        "The Apple Intelligence profile is opened at the end. macOS makes you\n"
        "approve that one in System Settings."
    )
    if agent_loaded(SITE_THAW, uid):
        print(
            "This Mac already has the site shutdown thaw. quiet-mac adds its own\n"
            "60s fixer beside it. Both are safe to run; the site one is enough if\n"
            "you only wanted the thaw."
        )
    failed = ensure_plocate() != 0
    python = agent_python()
    enforce_plist_path, thaw_plist_path, enforce_changed, thaw_changed = (
        prepare_user_files(python)
    )
    print(f"thaw: {ensure_agent(LABEL_THAW, thaw_plist_path, thaw_changed)}")
    user = _current_user()
    root_rc = 0
    if root_kit_current(user):
        print("root helper: already installed")
    else:
        print(
            "root helper: a dialog will ask to install it. Click Allow.\n"
            "Touch ID works. Enter and Esc do not decide."
        )
        root = _run_bounded(
            [
                *_sudo_prefix(fresh=True),
                python,
                str(Path(__file__).resolve()),
                "--install-root",
                "--user",
                user,
            ],
            timeout=_INTERACTIVE_SUBPROCESS_TIMEOUT_S,
            inherit_stdin=True,
        )
        _echo_bounded_output(root)
        root_rc = root.returncode
        if root_rc != 0:
            print(
                "root install did not finish. The user half stays installed.",
                file=sys.stderr,
            )
            failed = True
    # B5: system-domain flags. sudo -n works after the sudoers file is in place.
    if HELPER.is_file():
        flag_rc, flag_out = run_root_helper(revert=False)
        if flag_out:
            print(flag_out)
        if flag_rc != 0:
            print(f"system flags: {flag_out or 'root helper failed'}", file=sys.stderr)
            failed = True
    else:
        failed = True
    when = dt.datetime.now()
    commands = command_lines()
    lock_path = (
        home_dir() / "Library/Application Support/neofinder-stub-export/nightly.lock"
    )
    indexing_blocked = indexing_enabled() and not skip_indexing_off(
        home_dir(), when, lock_held(lock_path), commands
    )
    if indexing_blocked and not indexing_off():
        print("Spotlight indexing is still enabled", file=sys.stderr)
        failed = True
    print(
        f"enforce: {ensure_agent(LABEL_ENFORCE, enforce_plist_path, enforce_changed)}"
    )
    # B2: empty the semantic caches on every install, even under the cap.
    # A second install deletes nothing when the directories are already empty.
    cmd_empty_stores(only_over=None, quiet_ok=True)
    if failed:
        print(SUDO_NAG, file=sys.stderr)
        maybe_notify_sudo()
    profile_rc = ensure_intelligence_profile()
    if profile_rc != 0:
        print(PROFILE_NAG, file=sys.stderr)
        maybe_notify_profile()
        failed = True
    if failed:
        print("install: finished with errors. just doctor lists them.", file=sys.stderr)
        return 1
    print(
        f"install: quiet-mac {VERSION}. A second run changes nothing already applied."
    )
    return 0


def cmd_upgrade() -> int:
    installed = installed_version()
    relation = version_relation(installed)
    if relation == "newer":
        print(
            f"installed {installed} is newer than this checkout ({VERSION}). "
            "Refusing to downgrade."
        )
        return 1
    if relation == "older":
        print(f"upgrading {installed} -> {VERSION}")
    elif relation == "missing":
        print(f"nothing installed; installing {VERSION}")
    else:
        print(f"quiet-mac {VERSION} is current; install will only repair drift")
    return cmd_install()


def cmd_system_flags() -> int:
    """Set the system-domain disable flags. This is the step that needs root."""
    if not HELPER.is_file():
        print(SUDO_NAG)
        maybe_notify_sudo()
        return 1
    rc, out = run_root_helper(False)
    if rc != 0:
        print(out or "sudo -n failed; asking with a dialog")
        asked = _run_bounded(
            [*_sudo_prefix(), str(HELPER)],
            timeout=_INTERACTIVE_SUBPROCESS_TIMEOUT_S,
            inherit_stdin=True,
        )
        rc = asked.returncode
        if asked.stdout:
            print(_sanitize_text(asked.stdout).strip())
        if asked.stderr:
            print(_sanitize_text(asked.stderr).strip(), file=sys.stderr)
    elif out:
        print(out)
    clear_probe_cache()
    missing = [
        job.label
        for job in load_policy()
        if job.domain == "system" and not is_disabled("system", job.label)
    ]
    if missing or rc != 0:
        print(f"system flags still unset: {len(missing)}")
        for label in missing:
            print(f"  {label}")
        print(SUDO_NAG)
        maybe_notify_sudo()
        return 1
    count = sum(1 for job in load_policy() if job.domain == "system")
    print(f"system flags: set ({count} labels)")
    return 0


def cmd_doctor(notify: bool = True) -> int:
    print(f"quiet-mac {VERSION}")
    findings = policy_findings(console_uid()) + infra_findings()
    print(render_findings(findings))
    if notify:
        if any(item.code == "sudo" and item.level == "error" for item in findings):
            maybe_notify_sudo()
        if any(item.code == "profile" and item.level == "error" for item in findings):
            maybe_notify_profile()
    return 1 if any(item.level == "error" for item in findings) else 0


def cmd_recovery() -> int:
    print(recovery_text(silicon_kind(platform.machine())))
    return 0


def cmd_profile() -> int:
    """Print the System Settings steps and open the profile. install waits."""
    path = profile_mobileconfig_path()
    if not path.is_file():
        print(f"profile file missing: {path}", file=sys.stderr)
        return 1
    print(profile_install_steps(profiles_settings_location(macos_version())))
    if _env_path_or_none("QUIET_MAC_HOME") is not None:
        return 0
    _run(["open", "--", str(path)])
    _run(["open", "--", PROFILE_SETTINGS_URL])
    return 0


def cmd_snapshot() -> int:
    """Record status and doctor. Does not change the Mac, and does not notify."""
    directory = state_dir() / "snapshots"
    _mkdir_pinned(directory, mode=0o700)
    stamp = dt.datetime.now().strftime("%Y%m%d-%H%M%S")
    path = directory / f"{stamp}.txt"
    import io

    buf = io.StringIO()
    old_out, old_err = sys.stdout, sys.stderr
    previous = os.environ.get("QUIET_MAC_NO_NOTIFY")
    os.environ["QUIET_MAC_NO_NOTIFY"] = "1"
    sys.stdout = buf
    sys.stderr = buf
    try:
        cmd_status()
        buf.write("\n# doctor\n")
        cmd_doctor(notify=False)
    finally:
        sys.stdout = old_out
        sys.stderr = old_err
        if previous is None:
            os.environ.pop("QUIET_MAC_NO_NOTIFY", None)
        else:
            os.environ["QUIET_MAC_NO_NOTIFY"] = previous
    _atomic_write_bytes(path, _sanitize_text(buf.getvalue()).encode("utf-8"), mode=0o600)
    print(path)
    return 0


def _current_user() -> str:
    import pwd

    return pwd.getpwuid(os.getuid()).pw_name


def _continue_policy(uid: int) -> None:
    for job in load_policy():
        if job.domain == "system":
            continue
        domain = domain_name(job, uid)
        pid = job_pid(domain, job.label)
        if pid is None:
            continue
        frozen, _, _ = proc_info(pid)
        if frozen and _signal(pid, signal.SIGCONT):
            print(f"continued {job.label} pid {pid}")


def _enable_user(uid: int) -> None:
    for job in load_policy():
        if job.domain == "system":
            continue
        target = _validate_launchctl_token(f"{domain_name(job, uid)}/{job.label}", "target")
        _run(["launchctl", "enable", target])


def remove_root_files() -> None:
    if not HELPER.exists() and not SUDOERS.exists():
        return
    _run_bounded(
        [
            *_sudo_prefix(fresh=True),
            "/bin/rm",
            "-f",
            "--",
            str(SUDOERS),
            str(HELPER),
            str(HELPER_REVERT),
            str(ROOT_LIB / "daemons.tsv"),
        ],
        timeout=_INTERACTIVE_SUBPROCESS_TIMEOUT_S,
        inherit_stdin=True,
    )


def cmd_uninstall(continue_jobs: bool = True) -> int:
    uid = console_uid() or os.getuid()
    bootout_agent(LABEL_ENFORCE)
    if continue_jobs and uid == os.getuid():
        _continue_policy(uid)
    bootout_agent(LABEL_THAW)
    remove_root_files()
    dest = libexec_dir()
    if dest.exists() or dest.is_symlink():
        _rmtree_pinned(dest)
    print("uninstall: agents removed. Disable flags were left set.")
    print("Without the fixer, launchd will start those daemons again on demand.")
    return 0


def pause_site_apple_daemons() -> str:
    """Stop the site watchdog re-freezing Apple daemons on its next pass.

    The file is machine-local, under ~/.config, not this repo. A later
    site deploy can write enabled = true again.
    """
    path = home_dir() / ".config/djbclark/watchdogd.d/apple-daemons.toml"
    try:
        text = _read_regular_text(path, max_bytes=256 * 1024)
    except FileNotFoundError:
        return "no site apple-daemons rule"
    new, note = disable_toml_service(text, "apple-daemons")
    if note == "already":
        return f"site apple-daemons already disabled ({path})"
    _atomic_write_bytes(path, new.encode("utf-8"), mode=0o600)
    return (
        f"site apple-daemons disabled ({path}). "
        "watchdogd reads that on its next pass. A later site deploy can turn it back on."
    )


def continue_stopped_user() -> int:
    """SIGCONT every stopped process of this user. Does not terminate them."""
    try:
        result = _run(
            ["ps", "-axo", "pid=,stat=,comm=", "-U", str(os.getuid())], timeout=30
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        print(f"ps failed: {_sanitize_log_message(str(exc))}", file=sys.stderr)
        return 0
    continued = 0
    for pid, _proc_stat, comm in stopped_from_ps(result.stdout):
        if pid == os.getpid():
            continue
        if _signal(pid, signal.SIGCONT):
            print(f"continued pid {pid} {_sanitize_log_message(comm)}")
            continued += 1
    return continued


def factory_as_root() -> int:
    """Enable system flags, turn Spotlight indexing on, remove our profile."""
    if os.geteuid() != 0:
        print("quiet-mac: --factory-root must run as root", file=sys.stderr)
        return 1
    for job in load_policy():
        if job.domain != "system":
            continue
        target = _validate_launchctl_token(f"system/{job.label}", "target")
        _run(["launchctl", "enable", target])
        print(f"enable {target}")
    indexing = _run_bounded(["/usr/bin/mdutil", "-a", "-i", "on"], timeout=120)
    detail = _sanitize_text((indexing.stdout or indexing.stderr).strip())
    if detail:
        print(detail)
    if indexing.returncode != 0:
        print("Spotlight indexing could not be turned on", file=sys.stderr)
        return indexing.returncode or 1
    print("Spotlight indexing: on")
    removed = _run_bounded(
        [
            "profiles",
            "remove",
            "-type",
            "configuration",
            "-identifier",
            PROFILE_ID,
        ],
        timeout=30,
    )
    blob = _sanitize_text((removed.stdout or "") + (removed.stderr or ""))
    if removed.returncode == 0:
        print(f"profile: removed {PROFILE_ID}")
    else:
        print(
            "profile: not removed by the command"
            + (f" ({blob.strip()})" if blob.strip() else "")
        )
        location = profiles_settings_location(macos_version())
        print(
            "If it is still installed, delete it in System Settings → "
            f"{location}. The payload id is {PROFILE_ID}."
        )
    return 0


def cmd_factory() -> int:
    """Restore Apple's shipping daemon and Spotlight behavior.

    plocate, NeoFinder, and Homebrew stay installed. Emptied semantic
    caches are left for Apple to rebuild.
    """
    uid = console_uid()
    if uid is None or uid != os.getuid():
        print(
            "factory: log in at the console and run this as that user",
            file=sys.stderr,
        )
        return 1
    print(
        "factory restores Apple's shipping daemons and Spotlight indexing.\n"
        "plocate, NeoFinder, and Homebrew stay installed.\n"
        "Emptied CoreSpotlight caches are not put back; Apple rebuilds them.\n"
        "The site shutdown thaw stays, so a leftover stopped process cannot\n"
        "stall the next reboot."
    )
    print(pause_site_apple_daemons())
    bootout_agent(LABEL_ENFORCE)
    _enable_user(uid)
    continued = continue_stopped_user()
    print(f"continued {continued} stopped process(es)")
    print(
        "factory: a dialog will ask to enable the system daemons, turn\n"
        "Spotlight indexing on, and remove the Apple Intelligence profile.\n"
        "Click Allow. Touch ID works. Enter and Esc do not decide."
    )
    root = _run_bounded(
        [
            *_sudo_prefix(),
            agent_python(),
            str(Path(__file__).resolve()),
            "--factory-root",
        ],
        timeout=_INTERACTIVE_SUBPROCESS_TIMEOUT_S,
        inherit_stdin=True,
    )
    _echo_bounded_output(root)
    bootout_agent(LABEL_THAW)
    remove_root_files()
    print(
        "factory: quiet-mac agents removed. Disable flags were enabled.\n"
        "File name search is still: plocate -i NAME"
    )
    return 0 if root.returncode == 0 else root.returncode


def cmd_revert() -> int:
    uid = console_uid()
    if uid is None or uid != os.getuid():
        print(
            "revert: log in at the console and run this as that user", file=sys.stderr
        )
        return 1
    bootout_agent(LABEL_ENFORCE)
    _enable_user(uid)
    _continue_policy(uid)
    root_rc, root_out = run_root_helper(revert=True)
    if root_rc != 0:
        print(f"root revert: {root_out or 'failed'}", file=sys.stderr)
        print("system-domain flags may still be disabled", file=sys.stderr)
    elif root_out:
        print(root_out)
    bootout_agent(LABEL_THAW)
    remove_root_files()
    print("revert: flags enabled, frozen jobs continued, quiet-mac removed.")
    return 0 if root_rc == 0 else 1


def thaw_once() -> int:
    """CONT, TERM, then KILL every stopped process of this user.

    Any stopped process stalls a Mac shutdown, not only the ones quiet-mac
    froze. This matches bin/shutdown-thaw.sh.
    """
    try:
        result = _run(
            ["ps", "-axo", "pid=,stat=,comm=", "-U", str(os.getuid())], timeout=30
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        log_line("thaw.log", f"ps failed: {exc}")
        return 0
    rows = [
        (pid, proc_stat, comm)
        for pid, proc_stat, comm in stopped_from_ps(result.stdout)
        if pid != os.getpid()
    ]
    for pid, proc_stat, comm in rows:
        _signal(pid, signal.SIGCONT)
        _signal(pid, signal.SIGTERM)
        log_line("thaw.log", f"CONT+TERM {pid} {comm} (was {proc_stat})")
    if rows:
        time.sleep(3)
        for pid, _stat, comm in rows:
            try:
                os.kill(pid, 0)
            except OSError:
                continue
            if _signal(pid, signal.SIGKILL):
                log_line("thaw.log", f"KILL {pid} {comm}")
    log_line("thaw.log", f"thawed {len(rows)} stopped process(es)")
    return len(rows)


def cmd_thaw_wait() -> int:
    stop = False

    def _mark(_signum, _frame):
        nonlocal stop
        stop = True

    signal.signal(signal.SIGTERM, _mark)
    signal.signal(signal.SIGHUP, _mark)
    signal.signal(signal.SIGINT, _mark)
    log_line("thaw.log", f"started pid {os.getpid()}")
    while not stop:
        try:
            time.sleep(86400)
        except InterruptedError:
            break
    thaw_once()
    return 0


def main(argv: list[str]) -> int:
    if len(argv) >= 2 and argv[1] == "--install-root":
        user = ""
        if "--user" in argv:
            user_idx = argv.index("--user")
            if user_idx + 1 >= len(argv):
                print("quiet-mac: --user requires a value", file=sys.stderr)
                return 1
            user = argv[user_idx + 1]
        return install_root_as_root(user)
    if len(argv) >= 2 and argv[1] == "--factory-root":
        return factory_as_root()
    cmd = argv[1] if len(argv) > 1 else "status"
    if cmd in ("-h", "--help", "help"):
        print(HELP)
        return 0
    if cmd == "status":
        return cmd_status(full="--full" in argv)
    if cmd == "check":
        return cmd_check()
    if cmd == "enforce":
        return cmd_enforce()
    if cmd == "install":
        return cmd_install()
    if cmd == "upgrade":
        return cmd_upgrade()
    if cmd == "doctor":
        return cmd_doctor()
    if cmd == "system-flags":
        return cmd_system_flags()
    if cmd == "recovery":
        return cmd_recovery()
    if cmd == "profile":
        return cmd_profile()
    if cmd == "snapshot":
        return cmd_snapshot()
    if cmd == "revert":
        return cmd_revert()
    if cmd == "factory":
        return cmd_factory()
    if cmd == "uninstall":
        return cmd_uninstall()
    if cmd == "empty-stores":
        cmd_empty_stores(only_over=STORE_CAP_BYTES, quiet_ok=True)
        return 0
    if cmd == "thaw-wait":
        return cmd_thaw_wait()
    if cmd == "thaw-once":
        print(f"thawed {thaw_once()}")
        return 0
    print(HELP, file=sys.stderr)
    return 2


if __name__ == "__main__":
    try:
        raise SystemExit(main(sys.argv))
    except BrokenPipeError:
        raise SystemExit(0) from None
