"""Verify the host captures consumed by the Hermes external inventory gate."""

from __future__ import annotations

import datetime as dt
import re
from pathlib import PurePosixPath
from typing import Any


HOSTS = {"bigmac", "mac", "vps-hub"}
COMMANDS = {
    "hermes",
    "hermes-ping",
    "change-hermes",
    "mcp-proxy",
    "basic-memory",
    "arxiv-mcp-server",
    "paper-search-mcp",
    "firecrawl-router",
    "signal-cli",
    "graft",
    "plocate",
    "psql",
    "sqlite3",
    "bl",
    "chromium",
    "agent-browser",
    "Xvnc",
}
_MAX_AGE_MINUTES = 525_600 * 10
_TZ_OFFSET_SUFFIX_RE = re.compile(r"[+-]\d{2}(?::?\d{2})?$")


def _has_control_chars(value: str) -> bool:
    return any(ord(c) < 32 or ord(c) == 127 for c in value)


def _require_aware_dt(value: Any, name: str) -> dt.datetime:
    if (
        not isinstance(value, dt.datetime)
        or value.tzinfo is None
        or value.utcoffset() is None
    ):
        raise ValueError(f"{name} must be a timezone-aware datetime")
    return value


def _utc(value: Any) -> dt.datetime:
    if (
        not isinstance(value, str)
        or not value
        or value != value.strip()
        or _has_control_chars(value)
    ):
        raise ValueError("missing external inventory capture time")
    sep = "T" if "T" in value else (" " if " " in value else None)
    if sep is None or not value.split(sep, 1)[1]:
        raise ValueError("invalid external inventory capture time")
    if value.endswith("Z"):
        base = value[:-1]
        if _TZ_OFFSET_SUFFIX_RE.search(base):
            raise ValueError("invalid external inventory capture time")
        normalized = base + "+00:00"
    else:
        normalized = value
    try:
        parsed = dt.datetime.fromisoformat(normalized)
    except (ValueError, OverflowError) as exc:
        raise ValueError("invalid external inventory capture time") from exc
    if parsed.tzinfo is None or parsed.utcoffset() != dt.timedelta(0):
        raise ValueError("external inventory capture time must be UTC")
    return parsed


def _valid_command_path(path: Any) -> bool:
    if path is None:
        return True
    if not isinstance(path, str) or not path or _has_control_chars(path):
        return False
    parsed = PurePosixPath(path)
    return (
        parsed.is_absolute()
        and ".." not in parsed.parts
        and parsed != PurePosixPath("/")
    )


def validate_hosts(
    hosts: Any,
    *,
    now: dt.datetime,
    max_age_minutes: int,
    after: dt.datetime | None = None,
) -> str:
    """Validate all three collector records and return the newest observed timestamp."""
    now = _require_aware_dt(now, "now")
    if after is not None:
        after = _require_aware_dt(after, "after")
    if (
        not isinstance(max_age_minutes, int)
        or isinstance(max_age_minutes, bool)
        or not (0 <= max_age_minutes <= _MAX_AGE_MINUTES)
    ):
        raise ValueError("max_age_minutes must be a bounded non-negative integer")
    try:
        future_limit = now + dt.timedelta(seconds=60)
        stale_limit = now - dt.timedelta(minutes=max_age_minutes)
    except (OverflowError, ValueError) as exc:
        raise ValueError("invalid timestamp window") from exc

    if not isinstance(hosts, dict) or set(hosts) != HOSTS:
        raise ValueError("external inventory needs exactly bigmac, mac, and vps-hub")
    times: dict[dt.datetime, str] = {}
    for host in sorted(HOSTS):
        record = hosts[host]
        if (
            not isinstance(record, dict)
            or type(record.get("schema_version")) is not int
            or record.get("schema_version") != 2
            or record.get("hostname") != host
        ):
            raise ValueError(
                f"{host} inventory has an invalid collector schema or hostname"
            )
        observed = record.get("captured_at_utc")
        captured = _utc(observed)
        if captured > future_limit or captured < stale_limit:
            raise ValueError(f"{host} inventory is stale or future-dated")
        if after is not None and captured < after:
            raise ValueError(f"{host} inventory predates the final source capture")
        commands = record.get("commands")
        if (
            not isinstance(commands, dict)
            or not COMMANDS <= commands.keys()
            or not any(commands[name] is not None for name in COMMANDS)
            or any(not _valid_command_path(path) for path in commands.values())
        ):
            raise ValueError(f"{host} inventory lacks the collector's command surface")
        symlinks = record.get("hermes_absolute_mac_symlinks")
        if not isinstance(symlinks, list) or any(
            not isinstance(entry, str) or not entry or _has_control_chars(entry)
            for entry in symlinks
        ):
            raise ValueError(f"{host} inventory lacks a symlink scan")
        times[captured] = observed
    return times[max(times)]
