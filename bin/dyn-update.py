#!/usr/bin/env python3
"""Point a Dyn (dyndns2) hostname at an IP. Reports the documented return code; changes nothing else.

WHY THIS IS CAREFUL:
  * The key is a client-updater key: it can UPDATE an existing hostname's IP but cannot CREATE one
    (`nohost` = "the hostname does not exist in this account"). Verified 2026-10-25.
  * `nochg` means the IP already matches. Dyn treats REPEATED nochg as abuse and can block the
    hostname, so this refuses to send an update whose IP already matches — it checks DNS first.
  * It never prints the key.

    sudo-secretspec run --reason R -- python3 -I dyn-update.py set host.example.org 203.0.113.10
    # an INTERNAL-ONLY name needs the explicit override (it is a DNS-rebinding hazard otherwise):
    sudo-secretspec run --reason R -- python3 -I dyn-update.py set internal.example.org 192.168.1.10 --allow-private
    sudo-secretspec run --reason R -- python3 -I dyn-update.py check host.example.org

The key comes from the environment (DYNDNS_UPDATE_KEY). The account name comes from DYNDNS_USER,
else the local login name; set DYNDNS_USER when they differ.
"""
from __future__ import annotations

import base64
import getpass
import http.client
import ipaddress
import json
import os
import re
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request

_MAX_RESPONSE_BYTES = 65536
_DIG_TIMEOUT = 20.0
_HTTP_TIMEOUT = 30.0
_HOSTNAME_RE = re.compile(
    r"\A[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*\Z"
)


def _resolve_user() -> str:
    env_user = os.environ.get("DYNDNS_USER")
    if env_user:
        return env_user
    try:
        return getpass.getuser()
    except (OSError, KeyError, ImportError):
        return ""


def _has_control_chars(s: str) -> bool:
    return any(ord(c) < 32 or ord(c) == 127 for c in s)


def is_valid_hostname(hostname: str) -> bool:
    if not isinstance(hostname, str) or not (1 <= len(hostname) <= 253):
        return False
    trimmed = hostname.removesuffix(".")
    return _HOSTNAME_RE.fullmatch(trimmed) is not None


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse HTTP redirects so Basic Auth credentials are never forwarded."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _redact_secret(text: str, *secrets: str) -> str:
    for secret in secrets:
        if secret:
            text = text.replace(secret, "[REDACTED]")
    return text


USER = _resolve_user()
UA = "dann-keeper - dyn-update - 1.0"          # Dyn requires: company - model - version
ENDPOINT = "https://members.dyndns.org/v3/update"


def current_ips(hostname: str) -> list[str]:
    """What the public resolvers currently say. Used to avoid a pointless `nochg`."""
    if not is_valid_hostname(hostname):
        return []
    try:
        out = subprocess.run(
            ["dig", "+short", "A", hostname, "@1.1.1.1"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=_DIG_TIMEOUT,
            check=False,
        ).stdout
    except (OSError, subprocess.SubprocessError):
        return []
    if out is None:
        return []
    ips: list[str] = []
    for line in out.splitlines():
        candidate = line.strip()
        if not candidate:
            continue
        try:
            addr = ipaddress.IPv4Address(candidate)
        except ValueError:
            continue
        ips.append(str(addr))
    return ips


def call(hostname: str, ip: str) -> tuple[int, str]:
    if not is_valid_hostname(hostname):
        return 0, "ValueError: invalid hostname or IP"
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return 0, "ValueError: invalid hostname or IP"
    raw_key = os.environ.get("DYNDNS_UPDATE_KEY", "")
    if _has_control_chars(raw_key):
        return 0, "ValueError: invalid credentials"
    key = raw_key.strip()
    if not key:
        return 0, "DYNDNS_UPDATE_KEY not set (run under sudo-secretspec run)"
    user = USER or _resolve_user()
    if not user or _has_control_chars(user):
        return 0, "ValueError: invalid credentials"
    query = urllib.parse.urlencode({"hostname": hostname, "myip": str(addr)})
    url = f"{ENDPOINT}?{query}"
    auth = base64.b64encode(f"{user}:{key}".encode()).decode("ascii")
    req = urllib.request.Request(url)
    req.add_header("Authorization", f"Basic {auth}")
    req.add_header("User-Agent", UA)
    opener = urllib.request.build_opener(_NoRedirect())
    http_timeout = _HTTP_TIMEOUT
    try:
        with opener.open(req, timeout=http_timeout) as r:
            return r.status, r.read(_MAX_RESPONSE_BYTES).decode("utf-8", errors="replace").strip()
    except urllib.error.HTTPError as e:
        with e:
            try:
                raw = e.read(_MAX_RESPONSE_BYTES)
            except (OSError, http.client.HTTPException):
                raw = b""
        body = raw.decode("utf-8", errors="replace").strip()
        return e.code, _redact_secret(body, key, auth)
    except (
        urllib.error.URLError,
        http.client.HTTPException,
        OSError,
        TimeoutError,
        ValueError,
    ) as e:
        return 0, _redact_secret(f"{type(e).__name__}: {e}", key, auth)


EXPLAIN = {
    "good": "updated",
    "nochg": "already correct (no change sent)",
    "nohost": "hostname does not exist in this account - create it in the Dyn panel first",
    "notfqdn": "not a fully qualified domain name",
    "badauth": "bad username or key",
    "abuse": "hostname is BLOCKED for update abuse",
    "numhost": "too many/ambiguous hostnames",
    "911": "Dyn-side temporary problem - retry later, do not hammer",
    "dnserr": "Dyn DNS-side failure - contact support if it persists",
}


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    try:
        if len(args) < 2:
            print(__doc__, file=sys.stderr)
            return 2
        verb, hostname = args[0], args[1]

        if verb not in ("check", "set"):
            print(f"unknown verb {verb!r}; use set|check", file=sys.stderr)
            return 2
        if not is_valid_hostname(hostname):
            print(f"{hostname!r} is not a valid hostname", file=sys.stderr)
            return 2

        if verb == "check":
            if len(args) != 2:
                print(f"unexpected arguments for check: {args[2:]!r}", file=sys.stderr)
                return 2
            print(json.dumps({"hostname": hostname, "public_a": current_ips(hostname)}, indent=1))
            return 0

        if len(args) < 3:
            print("set needs an IP", file=sys.stderr)
            return 2
        extra = args[3:]
        if extra not in ([], ["--allow-private"]):
            print(f"unexpected arguments for set: {extra!r}", file=sys.stderr)
            return 2
        allow_private = extra == ["--allow-private"]
        raw_ip = args[2]
        try:
            addr = ipaddress.ip_address(raw_ip)
        except ValueError:
            print(f"{raw_ip!r} is not an IP address", file=sys.stderr)
            return 2
        ip = str(addr)
        if addr.is_private or not addr.is_global:
            # The guard exists because a private address was once published in public DNS by accident.
            # An INTERNAL-ONLY name is a legitimate deliberate choice though (a name pointing at a
            # router-pinned LAN address on purpose), so the override is explicit and loud
            # rather than the guard being removed.
            if not allow_private:
                print(
                    f"REFUSED: {ip} is not a publicly routable address "
                    f"(is_private={addr.is_private}, is_global={addr.is_global}). "
                    f"Publishing a private address in public DNS is a DNS-rebinding hazard. "
                    f"If this is a DELIBERATE internal-only name, re-run with --allow-private.",
                    file=sys.stderr,
                )
                return 2
            print(
                f"WARNING: publishing the private address {ip} for {hostname} because "
                f"--allow-private was given. This name is reachable only from the network that owns "
                f"that address, and it is a DNS-rebinding hazard for anyone else who resolves it.",
                file=sys.stderr,
            )

        now = current_ips(hostname)
        if ip in now:
            print(
                f"{hostname}: already {ip} (public DNS agrees) - sending nothing, to avoid an "
                f"unnecessary nochg (repeated nochg is treated as abuse by Dyn)"
            )
            return 0

        status, body = call(hostname, ip)
        first = body.split()[0] if body else ""
        print(f"{hostname} -> {ip}: HTTP {status} {body!r}  [{EXPLAIN.get(first, 'unrecognised')}]")
        print(f"  was: {now or 'no public A record'}")
        return 0 if first in ("good", "nochg") else 1
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())
