"""Verify the host captures consumed by the Hermes external inventory gate."""

import datetime as dt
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


def _utc(value: Any) -> dt.datetime:
    if not isinstance(value, str):
        raise ValueError("missing external inventory capture time")
    parsed = dt.datetime.fromisoformat(
        value.removesuffix("Z") + "+00:00" if value.endswith("Z") else value
    )
    if parsed.utcoffset() != dt.timedelta(0):
        raise ValueError("external inventory capture time must be UTC")
    return parsed


def validate_hosts(
    hosts: Any,
    *,
    now: dt.datetime,
    max_age_minutes: int,
    after: dt.datetime | None = None,
) -> str:
    """Validate all three collector records and return the newest observed timestamp."""
    if not isinstance(hosts, dict) or set(hosts) != HOSTS:
        raise ValueError("external inventory needs exactly bigmac, mac, and vps-hub")
    times: dict[dt.datetime, str] = {}
    for host, record in hosts.items():
        if (
            not isinstance(record, dict)
            or record.get("schema_version") != 2
            or record.get("hostname") != host
        ):
            raise ValueError(
                f"{host} inventory has an invalid collector schema or hostname"
            )
        observed = record.get("captured_at_utc")
        captured = _utc(observed)
        if captured > now + dt.timedelta(seconds=60) or captured < now - dt.timedelta(
            minutes=max_age_minutes
        ):
            raise ValueError(f"{host} inventory is stale or future-dated")
        if after is not None and captured < after:
            raise ValueError(f"{host} inventory predates the final source capture")
        commands = record.get("commands")
        if (
            not isinstance(commands, dict)
            or not COMMANDS <= commands.keys()
            or not any(commands[name] is not None for name in COMMANDS)
            or any(
                path is not None
                and (not isinstance(path, str) or not PurePosixPath(path).is_absolute())
                for path in commands.values()
            )
        ):
            raise ValueError(f"{host} inventory lacks the collector's command surface")
        if not isinstance(record.get("hermes_absolute_mac_symlinks"), list):
            raise ValueError(f"{host} inventory lacks a symlink scan")
        times[captured] = observed
    return times[max(times)]
