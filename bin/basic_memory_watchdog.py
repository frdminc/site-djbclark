#!/usr/bin/env python3
"""Watchdog for the basic-memory-mcp launchd service (port 18796).

SUPERSEDED (2026-10-06) by bin/watchdogd.py, entry watchdogd.d/basic-memory-mcp.toml
(roles/watchdogd), which keeps these thresholds. Delete this file and its test
once com.djbclark.basic-memory-watchdog is booted out (roles/watchdogd/README.md).

Runs periodically (via launchd StartInterval). Each run:
  1. Health-checks the MCP endpoint with a real POST (not a bare GET -- the
     streamable-http transport only replies to a session-initiated POST).
  2. On failure: restarts the launchd job (`launchctl kickstart -k`).
  3. Tracks failure state in a small JSON file so that a restart only
     happens if the state actually changed from healthy, and a repeated
     string of failures (crash-loop) past a threshold stops auto-restarting
     and instead escalates once via Telegram, backing off further checks.

This gives three Telegram outcomes, not an endless stream:
  - "went down, restarting" (first failure after being healthy)
  - "restart worked" (recovered after a failure)
  - "still down after N attempts, giving up -- needs manual look" (escalation,
    sent once, then watchdog goes quiet on this incident until it recovers
    or state file is cleared)
"""

import errno
import json
import math
import os
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

STATE_FILE = "/Users/djbclark/.hermes/cache/basic_memory_watchdog_state.json"
LOG_FILE = "/Users/djbclark/Library/Logs/basic-memory-mcp/watchdog.log"
LABEL = "com.djbclark.basic-memory-mcp"
URL = "http://127.0.0.1:18796/mcp"
HERMES_BIN = "/Users/djbclark/.local/bin/hermes"


def _inbox_route(key, default):
    """INBOX_ROUTE_<key> from the generated registry/telegram-inbox.env
    (bin/inbox-target export); default if the file is missing or the key
    isn't in it."""
    env_path = Path(__file__).resolve().parent.parent / "registry" / "telegram-inbox.env"
    try:
        for line in env_path.read_text().splitlines():
            if line.startswith(f"INBOX_ROUTE_{key}="):
                return line.split("=", 1)[1]
    except OSError:
        pass
    return default


NOTIFY_TARGET = os.environ.get("NOTIFY_TARGET") or _inbox_route(
    "BASIC_MEMORY_WATCHDOG", "telegram:838808636:44132"  # Watch topic
)

MAX_RESTART_ATTEMPTS = 3  # consecutive failed-then-restarted cycles before giving up
# Don't re-escalate more than once per 6h while still down.
ESCALATION_COOLDOWN_S = 3600 * 6
# Basic Memory can take several minutes to load its embedding model.
STARTUP_GRACE_S = 300
# Under heavy machine load (load average 100-300) a live server can take tens of
# seconds to answer. A timeout means "slow", not "dead": restarting then makes it
# worse (a cold start under load takes minutes, and every client loses its session),
# so only a run of consecutive slow checks (~10 min at StartInterval 120) restarts it.
HEALTH_TIMEOUT_S = 30
RESTART_TIMEOUT_S = 30
SLOW_CHECKS_BEFORE_RESTART = 5
_VALID_STATUSES = ("healthy", "down", "escalated")


def log(msg):
    ts = time.strftime("%Y-%m-%d %H:%M:%S")
    line = f"[{ts}] {msg}\n"
    try:
        with open(LOG_FILE, "a") as f:
            f.write(line)
    except OSError as exc:
        print(f"watchdog log write failed: {exc}", file=sys.stderr)
    print(line, end="")


def _default_state() -> dict:
    return {
        "status": "healthy",
        "consecutive_failures": 0,
        "consecutive_slow": 0,
        "last_escalation": 0,
        "attempts_since_healthy": 0,
    }


def _safe_count(value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        return 0
    return max(0, value)


def _safe_timestamp(value: object) -> int | float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    try:
        if not math.isfinite(value):
            return None
    except OverflowError:
        return None
    return value


def _normalize_state(raw: object) -> dict:
    if not isinstance(raw, dict):
        return _default_state()
    status = raw.get("status")
    last_escalation = _safe_timestamp(raw.get("last_escalation"))
    state = {
        "status": status if status in _VALID_STATUSES else "healthy",
        "consecutive_failures": _safe_count(raw.get("consecutive_failures")),
        "consecutive_slow": _safe_count(raw.get("consecutive_slow")),
        "last_escalation": last_escalation if last_escalation is not None else 0,
        "attempts_since_healthy": _safe_count(raw.get("attempts_since_healthy")),
    }
    last_restart_at = _safe_timestamp(raw.get("last_restart_at"))
    if last_restart_at is not None:
        state["last_restart_at"] = last_restart_at
    return state


def load_state() -> dict:
    try:
        with open(STATE_FILE, encoding="utf-8") as f:
            data = json.load(f)
    except FileNotFoundError:
        return _default_state()
    except (OSError, ValueError, OverflowError, RecursionError) as e:
        log(f"state load failed, using default: {e!r}")
        return _default_state()
    if not isinstance(data, dict):
        log(f"state invalid (expected dict, got {type(data).__name__}), using default")
        return _default_state()
    return _normalize_state(data)


def save_state(state):
    path = Path(STATE_FILE)
    tmp = None
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(
            prefix=".basic_memory_watchdog_state.",
            suffix=".tmp",
            dir=path.parent,
        )
        tmp = Path(tmp_name)
        try:
            f = os.fdopen(fd, "w", encoding="utf-8")
        except Exception:
            os.close(fd)
            raise
        with f:
            json.dump(state, f)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
        tmp = None
    except OSError as exc:
        print(f"watchdog state save failed: {exc}", file=sys.stderr)
    finally:
        if tmp is not None:
            try:
                tmp.unlink(missing_ok=True)
            except OSError:
                pass


def health_check():
    """Real MCP initialize handshake, not a bare GET.

    Returns "ok", "slow" (timed out waiting for a reply) or "down".
    """
    payload = json.dumps(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "watchdog", "version": "1.0"},
            },
        }
    ).encode()
    req = urllib.request.Request(
        URL,
        data=payload,
        method="POST",
        headers={
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=HEALTH_TIMEOUT_S) as resp:
            return "ok" if 200 <= resp.status < 300 else "down"
    except urllib.error.HTTPError as e:
        # Some MCP servers return 4xx for a handshake without a session but
        # still prove the ASGI stack is alive and responsive.
        return "ok" if e.code < 500 else "down"
    except (TimeoutError, socket.timeout) as e:
        log(f"health_check slow: {e!r}")
        return "slow"
    except urllib.error.URLError as e:
        reason = e.reason
        if (
            isinstance(reason, ConnectionRefusedError)
            or (
                isinstance(reason, OSError)
                and reason.errno in (errno.ECONNREFUSED, 61, 111)
            )
            or "Connection refused" in str(reason)
        ):
            log(f"health_check failed: {e!r} (Connection refused — process likely dead)")
            return "down"
        if isinstance(reason, (TimeoutError, socket.timeout)):
            log(f"health_check slow: {e!r}")
            return "slow"
        log(f"health_check failed: {e!r}")
        return "down"
    except OSError as e:
        if e.errno in (errno.ECONNREFUSED, 61, 111):  # Connection refused
            log(f"health_check failed: {e!r} (Connection refused — process likely dead)")
            return "down"
        log(f"health_check failed: {e!r}")
        return "down"


def notify(text):
    try:
        subprocess.run(
            [HERMES_BIN, "send", "--to", NOTIFY_TARGET, text],
            timeout=30,
            check=False,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    except (OSError, subprocess.SubprocessError) as e:
        log(f"notify failed: {e!r}")


def restart_service():
    try:
        subprocess.run(
            ["launchctl", "kickstart", "-k", f"gui/{os.getuid()}/{LABEL}"],
            timeout=RESTART_TIMEOUT_S,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as e:
        log(f"restart_service failed: {e!r}")


def main():
    raw_state = load_state()
    normalized = _normalize_state(raw_state)
    if isinstance(raw_state, dict):
        if "last_restart_at" in raw_state and "last_restart_at" not in normalized:
            raw_state.pop("last_restart_at")
        raw_state.update(normalized)
        state = raw_state
    else:
        state = normalized

    result = health_check()
    now = time.time()
    status = state.get("status", "healthy")

    if result == "ok":
        if status != "healthy":
            log("recovered")
            # MCP clients connect once at session start and do not retry, so a session that
            # started during the outage stays without basic-memory until it reconnects.
            notify(
                "✅ Basic Memory MCP recovered and is responding again. Agent sessions "
                "started while it was down need /mcp -> reconnect basic-memory."
            )
        state["status"] = "healthy"
        state["consecutive_failures"] = 0
        state["consecutive_slow"] = 0
        state["attempts_since_healthy"] = 0
        save_state(state)
        return

    if result == "slow":
        state["consecutive_slow"] = _safe_count(state.get("consecutive_slow", 0)) + 1
        if state["consecutive_slow"] < SLOW_CHECKS_BEFORE_RESTART:
            log(
                f"slow, not restarting ({state['consecutive_slow']}/{SLOW_CHECKS_BEFORE_RESTART})"
            )
            save_state(state)
            return

    last_restart_at = _safe_timestamp(state.get("last_restart_at"))
    if status == "down" and last_restart_at is not None:
        elapsed = now - last_restart_at
        if 0 <= elapsed < STARTUP_GRACE_S:
            log(
                f"startup grace active ({STARTUP_GRACE_S - elapsed:.0f}s remaining); not restarting"
            )
            return

    # unhealthy
    state["consecutive_failures"] = _safe_count(state.get("consecutive_failures", 0)) + 1
    log(f"unhealthy (consecutive_failures={state['consecutive_failures']})")

    if status == "escalated":
        # already gave up this incident; only re-notify on a cooldown, no restarts
        last_escalation = _safe_timestamp(state.get("last_escalation"))
        if now - (last_escalation if last_escalation is not None else 0) > ESCALATION_COOLDOWN_S:
            notify(
                "⚠️ Basic Memory MCP is still down. Watchdog has stopped auto-restarting "
                "this incident (hit the retry limit) -- needs a manual look."
            )
            state["last_escalation"] = now
        save_state(state)
        return

    attempts = _safe_count(state.get("attempts_since_healthy", 0))
    if attempts >= MAX_RESTART_ATTEMPTS:
        log("giving up -- escalating, will not auto-restart further")
        notify(
            f"🛑 Basic Memory MCP failed to come back after {attempts} restart attempts. "
            "Giving up auto-restart to avoid a crash loop -- needs manual investigation. "
            f"(label: {LABEL}, port 18796)"
        )
        state["status"] = "escalated"
        state["last_escalation"] = now
        save_state(state)
        return

    if status == "healthy":
        notify(
            "🔻 Basic Memory MCP went down (health check failed). Restarting it now..."
        )

    log(f"restarting (attempt {attempts + 1}/{MAX_RESTART_ATTEMPTS})")
    restart_service()
    state["status"] = "down"
    state["consecutive_slow"] = 0
    state["attempts_since_healthy"] = attempts + 1
    state["last_restart_at"] = time.time()
    save_state(state)


if __name__ == "__main__":
    sys.exit(main())
