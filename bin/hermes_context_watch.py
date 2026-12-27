#!/usr/bin/env python3
"""Warn when a Hermes session's context is big enough to be expensive.

Why (2026-09-29 credit attribution): one never-ended Telegram session re-sent a
~100k+ token context on every turn for 975 API calls (105M cache-read tokens)
and was the single biggest spender of the xAI extra credits. Compaction fires
automatically (config: compression.threshold_tokens), but nobody was told a
session was getting heavy, or that /new is often better than /compress.

Reads ~/.hermes/state.db read-only (no tokens, no model). Context size is
estimated as chars/4 over the session's *active, non-compacted* messages plus a
fixed allowance for the system prompt and tool schemas, because
messages.token_count is not populated.

Silent unless a session crosses a level it has not already been warned about;
re-arms when the session shrinks (i.e. after a /compress). Output goes to
stdout for the Hermes no-agent cron to deliver.

Usage:
    hermes_context_watch.py check        # for the scheduler (silent when quiet)
    hermes_context_watch.py list         # every recent session with its estimate
"""
from __future__ import annotations

import argparse
import json
import math
import os
import re
import sqlite3
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

DB = Path.home() / ".hermes/state.db"
STATE = Path.home() / ".local/state/hermes-context-watch/alerted.json"

OVERHEAD_TOKENS = 25_000      # system prompt + tool schemas + memory injection
WARN_TOKENS = 80_000          # level 1: suggest /compress
HEAVY_TOKENS = 150_000        # level 2: /compress now, or /new
STALE_TOKENS = 40_000         # level 3 floor: idle + this big = start fresh
ACTIVE_WINDOW_H = 6           # levels 1-2 only for sessions touched this recently
STALE_AFTER_H = 12            # level 3: idle this long
LOOKBACK_H = 72

_ANSI_CSI_RE = re.compile(r"(?:\x1b\[[0-?]*[ -/]*[@-~]|\x9b[0-?]*[ -/]*[@-~])")
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029\ud800-\udfff]")


def _as_text(value: Any, default: str = "") -> str:
    if value is None:
        return default
    if isinstance(value, str):
        return value
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value).decode("utf-8", errors="replace")
    return str(value)


def _clean_field(value: Any, default: str = "") -> str:
    text = _ANSI_CSI_RE.sub("", _as_text(value, ""))
    text = _CONTROL_RE.sub(" ", text)
    text = " ".join(text.split())
    return text or default


def _as_timestamp(value: Any, fallback: float) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return fallback
    try:
        ts = float(value)
    except OverflowError:
        return fallback
    if not math.isfinite(ts):
        return fallback
    return ts


def _as_nonneg_int(value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return 0
    if isinstance(value, float) and not math.isfinite(value):
        return 0
    if value < 0:
        return 0
    return int(value)


def scan() -> list[dict[str, Any]]:
    if not DB.exists():
        return []
    con = sqlite3.connect(f"{DB.resolve().as_uri()}?mode=ro", uri=True, timeout=5)
    try:
        rows = con.execute(
            """
            select s.id, s.source, coalesce(s.title, ''), s.last_activity_at,
                   cast(sum(length(coalesce(m.content, ''))
                          + length(coalesce(m.tool_calls, ''))
                          + length(coalesce(m.reasoning, ''))) / 4 as int)
            from sessions s
            join messages m on m.session_id = s.id and m.active = 1
                           and coalesce(m.compacted, 0) = 0
            where s.last_activity_at > strftime('%s', 'now', ?)
              and s.source != 'cron'
            group by s.id
            """,
            (f"-{LOOKBACK_H} hours",),
        ).fetchall()
    finally:
        con.close()
    now = time.time()
    out: list[dict[str, Any]] = []
    for sid, source, title, last, est in rows:
        last_ts = _as_timestamp(last, now)
        idle_h = (now - last_ts) / 3600.0
        if not math.isfinite(idle_h) or idle_h < 0.0:
            idle_h = 0.0
        out.append({
            "id": _as_text(sid),
            "source": _as_text(source, "unknown") or "unknown",
            "title": _as_text(title) or "(untitled)",
            "idle_h": idle_h,
            "tokens": _as_nonneg_int(est) + OVERHEAD_TOKENS,
        })
    return sorted(out, key=lambda r: -r["tokens"])


def level(r: dict[str, Any]) -> int:
    if r["idle_h"] <= ACTIVE_WINDOW_H:
        if r["tokens"] >= HEAVY_TOKENS:
            return 2
        if r["tokens"] >= WARN_TOKENS:
            return 1
    if r["idle_h"] >= STALE_AFTER_H and r["tokens"] >= STALE_TOKENS:
        return 3
    return 0


def load_state() -> dict[str, int]:
    try:
        raw = json.loads(STATE.read_text(encoding="utf-8", errors="replace"))
    except (OSError, ValueError, RecursionError):
        return {}
    if not isinstance(raw, dict):
        return {}
    return {
        k: v
        for k, v in raw.items()
        if isinstance(k, str)
        and isinstance(v, int)
        and not isinstance(v, bool)
        and v >= 0
    }


def save_state(state: dict[str, int]) -> None:
    STATE.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(state, ensure_ascii=True)
    fd, tmp_name = tempfile.mkstemp(
        prefix=f"{STATE.name}.", suffix=".tmp", dir=STATE.parent
    )
    tmp = Path(tmp_name)
    try:
        try:
            os.fchmod(fd, 0o600)
            f = os.fdopen(fd, "w", encoding="utf-8")
        except BaseException:
            try:
                os.close(fd)
            except OSError:
                pass
            raise
        with f:
            f.write(payload)
            f.flush()
        os.replace(tmp, STATE)
    except BaseException:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def message(r: dict[str, Any], lvl: int) -> str:
    k = f"{int(r['tokens']) // 1000}k"
    title = _clean_field(r.get("title"), "(untitled)")[:60]
    source = _clean_field(r.get("source"), "unknown")
    sid = _clean_field(r.get("id"))[-6:]
    head = f"{title} ({source}, {sid})"
    if lvl == 1:
        return (f"⚠ Context ~{k} tokens: {head}\n"
                f"  Every turn re-sends all of it. Send /compress to shrink it now.")
    if lvl == 2:
        return (f"⚠⚠ Context is heavy, ~{k} tokens: {head}\n"
                f"  /compress now — or /new if the topic has changed (Basic Memory keeps "
                f"long-term memory across sessions, so nothing important is lost).")
    return (f"💤 Idle {r['idle_h']:.0f}h at ~{k} tokens: {head}\n"
            f"  Resuming pays to re-read all of it. Prefer /new (memory carries over), "
            f"or /compress before your next message.")


def check() -> list[str]:
    state = load_state()
    msgs: list[str] = []
    seen = set()
    for r in scan():
        seen.add(r["id"])
        lvl = level(r)
        prior = state.get(r["id"], 0)
        if lvl == 0:
            state.pop(r["id"], None)        # shrank or went quiet: re-arm
        elif lvl > prior:
            msgs.append(message(r, lvl))
            state[r["id"]] = lvl
    for sid in [s for s in state if s not in seen]:
        state.pop(sid)                      # aged out of the lookback window
    save_state(state)
    return msgs


def main(argv: list[str] | None = None) -> int:
    try:
        ap = argparse.ArgumentParser(description="Warn about heavy Hermes session contexts")
        sub = ap.add_subparsers(dest="cmd", required=True)
        sub.add_parser("check")
        sub.add_parser("list")
        args = ap.parse_args(argv)
        if args.cmd == "list":
            for r in scan():
                title = _clean_field(r.get("title"), "(untitled)")[:50]
                source = _clean_field(r.get("source"), "unknown")
                sid = _clean_field(r.get("id"))[-6:]
                print(f"{r['tokens']:>8} tok  level={level(r)}  idle={r['idle_h']:5.1f}h  "
                      f"{source:<9} {sid}  {title}")
            return 0
        out = check()
        if out:
            print("\n\n".join(out))
        return 0
    except KeyboardInterrupt:
        return 130
    except (sqlite3.Error, OSError) as exc:
        print(f"hermes_context_watch: {type(exc).__name__}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
