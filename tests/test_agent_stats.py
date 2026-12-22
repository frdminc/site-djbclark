"""Offline unit and integration tests for Better-Paseo turn-usage ingestion in bin/agent_stats.py."""
from __future__ import annotations

import importlib.util
import json
import os
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

SCRIPT = Path(__file__).resolve().parent.parent / "bin" / "agent_stats.py"


def _load_module():
    spec = importlib.util.spec_from_file_location("agent_stats", SCRIPT)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


agent_stats = _load_module()


def _write_json(path: Path, payload: Any) -> Path:
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


def _by_agent(rows: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    return {r["agent_id"]: r for r in rows}


def test_spec_fixtures_and_rollup(tmp_path: Path) -> None:
    turn_dir = tmp_path / "turn-usage"
    turn_dir.mkdir()

    # 1. Complete snapshot
    _write_json(turn_dir / "agent-full.json", [
        {
            "turnId": "t-1",
            "startedAt": 1761750000000,
            "endedAt": 1761750012000,
            "usage": {
                "inputTokens": 12000,
                "cachedInputTokens": 8000,
                "outputTokens": 450,
                "totalCostUsd": 0.08,
                "contextWindowMaxTokens": 200000,
                "contextWindowUsedTokens": 12450,
            },
            "model": "claude-sonnet-4-5",
            "thinkingOptionId": "medium",
        },
        {
            "turnId": "t-2",
            "startedAt": 1761750060000,
            "endedAt": 1761750085000,
            "usage": {
                "inputTokens": 26500,
                "cachedInputTokens": 19200,
                "outputTokens": 910,
                "totalCostUsd": 0.19,
                "contextWindowMaxTokens": 200000,
                "contextWindowUsedTokens": 27410,
            },
            "model": "claude-sonnet-4-5",
            "thinkingOptionId": "high",
        },
    ])

    # 2. Later missing cost preserves older totalCostUsd and cost_as_of
    _write_json(turn_dir / "agent-missing-cost.json", [
        {
            "turnId": "t-1",
            "startedAt": 1761751000000,
            "endedAt": 1761751015000,
            "usage": {
                "inputTokens": 15000,
                "cachedInputTokens": 10000,
                "outputTokens": 600,
                "totalCostUsd": 0.14,
                "contextWindowMaxTokens": 200000,
                "contextWindowUsedTokens": 15600,
            },
            "model": "claude-sonnet-4-5",
        },
        {
            "turnId": "t-2",
            "startedAt": 1761751100000,
            "endedAt": 1761751120000,
            "usage": {
                "inputTokens": 31000,
                "cachedInputTokens": 24000,
                "outputTokens": 1100,
                "contextWindowMaxTokens": 200000,
                "contextWindowUsedTokens": 32100,
            },
            "model": "claude-sonnet-4-5",
        },
    ])

    # 3. Downward reset replaces earlier larger values and preserves explicit 0
    _write_json(turn_dir / "agent-reset.json", [
        {
            "turnId": "t-1",
            "startedAt": 1761752000000,
            "endedAt": 1761752010000,
            "usage": {
                "inputTokens": 90000,
                "cachedInputTokens": 70000,
                "outputTokens": 2400,
                "totalCostUsd": 1.85,
                "contextWindowMaxTokens": 200000,
                "contextWindowUsedTokens": 92400,
            },
            "model": "claude-opus-4-5",
        },
        {
            "turnId": "t-2",
            "startedAt": 1761752100000,
            "endedAt": 1761752115000,
            "usage": {
                "inputTokens": 8000,
                "cachedInputTokens": 0,
                "outputTokens": 300,
                "totalCostUsd": 0.12,
                "contextWindowMaxTokens": 200000,
                "contextWindowUsedTokens": 8300,
            },
            "model": "claude-opus-4-5",
        },
    ])

    # 4. Timing-only file skipped
    _write_json(turn_dir / "agent-no-usage.json", [
        {"turnId": "t-1", "startedAt": 1761753000000, "endedAt": 1761753009000, "model": "claude-sonnet-4-5"},
        {"turnId": "t-2", "endedAt": 1761753050000, "error": "You've hit your session limit"},
    ])

    # 5. Out-of-order late write
    _write_json(turn_dir / "agent-out-of-order.json", [
        {"turnId": "t-newer", "endedAt": 1761754050000, "usage": {"inputTokens": 5000, "outputTokens": 200, "totalCostUsd": 0.42}},
        {"turnId": "t-older-late", "endedAt": 1761754010000, "usage": {"inputTokens": 2000, "outputTokens": 100, "totalCostUsd": 0.11}},
    ])

    # 6. Overlapping Claude agent
    _write_json(turn_dir / "agent-overlap-claude.json", [
        {
            "turnId": "t-1",
            "startedAt": 1761755000000,
            "endedAt": 1761755018000,
            "usage": {
                "inputTokens": 14000,
                "cachedInputTokens": 9000,
                "outputTokens": 500,
                "totalCostUsd": 0.27,
                "contextWindowMaxTokens": 200000,
                "contextWindowUsedTokens": 14500,
            },
            "model": "claude-sonnet-4-5",
        },
    ])

    # 7. Malformed JSON skipped
    (turn_dir / "agent-malformed.json").write_text('{"turnId":"t-1","endedAt":1761756000000\n', encoding="utf-8")

    rows = _by_agent(agent_stats.read_paseo_turns(turn_dir=turn_dir))
    assert set(rows) == {
        "agent-full",
        "agent-missing-cost",
        "agent-reset",
        "agent-out-of-order",
        "agent-overlap-claude",
    }

    assert rows["agent-full"] == {
        "agent_id": "agent-full",
        "day": "2025-10-29",
        "cwd": None,
        "turns_total": 2,
        "turns_with_usage": 2,
        "model": "claude-sonnet-4-5",
        "input_tokens": 26500,
        "cached_input_tokens": 19200,
        "output_tokens": 910,
        "total_cost_usd": 0.19,
        "context_window_max_tokens": 200000,
        "context_window_used_tokens": 27410,
        "cost_as_of": "2025-10-29T15:01:25Z",
        "last_seen": "2025-10-29T15:01:25Z",
    }

    assert rows["agent-missing-cost"] == {
        "agent_id": "agent-missing-cost",
        "day": "2025-10-29",
        "cwd": None,
        "turns_total": 2,
        "turns_with_usage": 2,
        "model": "claude-sonnet-4-5",
        "input_tokens": 31000,
        "cached_input_tokens": 24000,
        "output_tokens": 1100,
        "total_cost_usd": 0.14,
        "context_window_max_tokens": 200000,
        "context_window_used_tokens": 32100,
        "cost_as_of": "2025-10-29T15:16:55Z",
        "last_seen": "2025-10-29T15:18:40Z",
    }

    assert rows["agent-reset"] == {
        "agent_id": "agent-reset",
        "day": "2025-10-29",
        "cwd": None,
        "turns_total": 2,
        "turns_with_usage": 2,
        "model": "claude-opus-4-5",
        "input_tokens": 8000,
        "cached_input_tokens": 0,
        "output_tokens": 300,
        "total_cost_usd": 0.12,
        "context_window_max_tokens": 200000,
        "context_window_used_tokens": 8300,
        "cost_as_of": "2025-10-29T15:35:15Z",
        "last_seen": "2025-10-29T15:35:15Z",
    }

    assert rows["agent-out-of-order"] == {
        "agent_id": "agent-out-of-order",
        "day": "2025-10-29",
        "cwd": None,
        "turns_total": 2,
        "turns_with_usage": 2,
        "model": None,
        "input_tokens": 5000,
        "cached_input_tokens": None,
        "output_tokens": 200,
        "total_cost_usd": 0.42,
        "context_window_max_tokens": None,
        "context_window_used_tokens": None,
        "cost_as_of": "2025-10-29T16:07:30Z",
        "last_seen": "2025-10-29T16:07:30Z",
    }

    assert rows["agent-overlap-claude"]["total_cost_usd"] == 0.27
    assert rows["agent-overlap-claude"]["last_seen"] == "2025-10-29T16:23:38Z"

    # Rollup check matching spec §3.3
    assert sum(r["input_tokens"] for r in rows.values() if r["input_tokens"] is not None) == 84500
    assert sum(r["cached_input_tokens"] for r in rows.values() if r["cached_input_tokens"] is not None) == 52200
    assert sum(r["output_tokens"] for r in rows.values() if r["output_tokens"] is not None) == 3010
    assert sum(r["total_cost_usd"] for r in rows.values() if r["total_cost_usd"] is not None) == pytest.approx(1.14)


def test_tie_breaking_and_duplicate_turn_id(tmp_path: Path) -> None:
    turn_dir = tmp_path / "turn-usage"
    turn_dir.mkdir()

    # Equal endedAt: later array index wins for usage fields and model
    _write_json(turn_dir / "agent-tie.json", [
        {
            "turnId": "t-1",
            "endedAt": 1761750000000,
            "model": "model-first",
            "usage": {"inputTokens": 100, "outputTokens": 10, "totalCostUsd": 0.50},
        },
        {
            "turnId": "t-2",
            "endedAt": 1761750000000,
            "model": "model-second",
            "usage": {"inputTokens": 200, "totalCostUsd": 0.25},
        },
    ])

    # Duplicate turnId with different endedAt: highest (endedAt, idx) kept
    _write_json(turn_dir / "agent-dup.json", [
        {
            "turnId": "t-same",
            "endedAt": 1761750050000,
            "model": "model-newer",
            "usage": {"inputTokens": 999, "totalCostUsd": 0.09},
        },
        {
            "turnId": "t-same",
            "endedAt": 1761750010000,
            "model": "model-older",
            "usage": {"inputTokens": 111, "cachedInputTokens": 50, "totalCostUsd": 0.99},
        },
    ])

    # Duplicate turnId with equal endedAt: later index wins
    _write_json(turn_dir / "agent-dup-tie.json", [
        {
            "turnId": "t-same",
            "endedAt": 1761750050000,
            "usage": {"inputTokens": 100, "totalCostUsd": 0.50},
        },
        {
            "turnId": "t-same",
            "endedAt": 1761750050000,
            "usage": {"inputTokens": 250, "totalCostUsd": 0.05},
        },
    ])

    rows = _by_agent(agent_stats.read_paseo_turns(turn_dir=turn_dir))
    assert rows["agent-tie"]["input_tokens"] == 200
    assert rows["agent-tie"]["output_tokens"] == 10
    assert rows["agent-tie"]["total_cost_usd"] == 0.25
    assert rows["agent-tie"]["model"] == "model-second"
    assert rows["agent-tie"]["turns_total"] == 2

    assert rows["agent-dup"]["turns_total"] == 1
    assert rows["agent-dup"]["turns_with_usage"] == 1
    assert rows["agent-dup"]["input_tokens"] == 999
    assert rows["agent-dup"]["cached_input_tokens"] is None
    assert rows["agent-dup"]["total_cost_usd"] == 0.09
    assert rows["agent-dup"]["model"] == "model-newer"

    assert rows["agent-dup-tie"]["turns_total"] == 1
    assert rows["agent-dup-tie"]["input_tokens"] == 250
    assert rows["agent-dup-tie"]["total_cost_usd"] == 0.05


def test_explicit_zeros_preserved_vs_missing_none(tmp_path: Path) -> None:
    turn_dir = tmp_path / "turn-usage"
    turn_dir.mkdir()

    _write_json(turn_dir / "agent-zero.json", [
        {
            "turnId": "t-1",
            "endedAt": 1761750012000,
            "usage": {
                "inputTokens": 0,
                "cachedInputTokens": 0,
                "outputTokens": 0,
                "totalCostUsd": 0.0,
                "contextWindowMaxTokens": 200000,
                "contextWindowUsedTokens": 0,
            },
        },
    ])
    _write_json(turn_dir / "agent-sparse.json", [
        {
            "turnId": "t-1",
            "endedAt": 1761750012000,
            "usage": {"totalCostUsd": 0.0},
        },
    ])

    rows = _by_agent(agent_stats.read_paseo_turns(turn_dir=turn_dir))
    z = rows["agent-zero"]
    assert z["input_tokens"] == 0 and z["input_tokens"] is not None
    assert z["cached_input_tokens"] == 0 and z["cached_input_tokens"] is not None
    assert z["output_tokens"] == 0 and z["output_tokens"] is not None
    assert z["total_cost_usd"] == 0.0 and z["total_cost_usd"] is not None
    assert z["context_window_used_tokens"] == 0 and z["context_window_used_tokens"] is not None
    assert z["cost_as_of"] == "2025-10-29T15:00:12Z"

    sp = rows["agent-sparse"]
    assert sp["input_tokens"] is None
    assert sp["cached_input_tokens"] is None
    assert sp["output_tokens"] is None
    assert sp["context_window_max_tokens"] is None
    assert sp["context_window_used_tokens"] is None
    assert sp["total_cost_usd"] == 0.0
    assert sp["cost_as_of"] == "2025-10-29T15:00:12Z"


def test_invalid_inputs_skipped_safely(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # Missing directory
    assert agent_stats.read_paseo_turns(turn_dir=tmp_path / "does-not-exist") == []

    # Non-directory path
    not_a_dir = tmp_path / "file.txt"
    not_a_dir.write_text("hi", encoding="utf-8")
    assert agent_stats.read_paseo_turns(turn_dir=not_a_dir) == []

    turn_dir = tmp_path / "turn-usage"
    turn_dir.mkdir()

    # Non-JSON extension ignored
    _write_json(turn_dir / "ignored.txt", [
        {"turnId": "t-1", "endedAt": 1761750000000, "usage": {"inputTokens": 1}},
    ])

    # Malformed UTF-8
    (turn_dir / "bad-utf8.json").write_bytes(b"\xff\xfe\x00")

    # Non-list roots
    _write_json(turn_dir / "root-dict.json", {"turnId": "t-1", "endedAt": 1761750000000})
    _write_json(turn_dir / "root-str.json", "hello")
    _write_json(turn_dir / "root-num.json", 42)

    # Symlink to valid file
    outside = _write_json(tmp_path / "outside.json", [
        {"turnId": "t-1", "endedAt": 1761750000000, "usage": {"inputTokens": 100}},
    ])
    os.symlink(outside, turn_dir / "symlink-agent.json")

    # Non-regular file (FIFO) must be skipped without blocking
    if hasattr(os, "mkfifo"):
        os.mkfifo(turn_dir / "fifo-agent.json")

    # Invalid agent_id filenames
    for bad_name in (".hidden.json", "has space.json", "-dash.json"):
        _write_json(turn_dir / bad_name, [
            {"turnId": "t-1", "endedAt": 1761750000000, "usage": {"inputTokens": 1}},
        ])
    # Trailing newline filename (Python `$` matches before `\n`; guard explicitly handles it)
    _write_json(turn_dir / "newline\n.json", [
        {"turnId": "t-1", "endedAt": 1761750000000, "usage": {"inputTokens": 1}},
    ])
    assert agent_stats.AGENT_ID_RE.fullmatch("../evil") is None
    assert agent_stats.AGENT_ID_RE.fullmatch("a" * 257) is None

    # Stale mtime skipped
    stale = _write_json(turn_dir / "stale-agent.json", [
        {"turnId": "t-1", "endedAt": 1761750000000, "usage": {"inputTokens": 10}},
    ])
    old_ts = time.time() - (10 * 86400)
    os.utime(stale, (old_ts, old_ts))

    # bool / NaN / Infinity / -Infinity / huge int / non-numeric usage values
    (turn_dir / "bad-values-only.json").write_text(
        '[{"turnId":"t-1","endedAt":1761750000000,"usage":{'
        '"inputTokens":true,'
        '"cachedInputTokens":false,'
        '"outputTokens":NaN,'
        '"totalCostUsd":Infinity,'
        '"contextWindowMaxTokens":-Infinity,'
        '"contextWindowUsedTokens":"123"'
        '}}]',
        encoding="utf-8",
    )

    # Absurd endedAt overflow, negative endedAt, bool/NaN/Infinity endedAt, bad turnId
    (turn_dir / "bad-turns-only.json").write_text(
        '['
        '"not-a-dict",'
        '{"turnId":"","endedAt":1761750000000,"usage":{"inputTokens":1}},'
        '{"turnId":"   ","endedAt":1761750000000,"usage":{"inputTokens":1}},'
        '{"turnId":123,"endedAt":1761750000000,"usage":{"inputTokens":1}},'
        '{"turnId":"t-neg","endedAt":-1,"usage":{"inputTokens":1}},'
        '{"turnId":"t-bool","endedAt":true,"usage":{"inputTokens":1}},'
        '{"turnId":"t-nan","endedAt":NaN,"usage":{"inputTokens":1}},'
        '{"turnId":"t-inf","endedAt":Infinity,"usage":{"inputTokens":1}},'
        '{"turnId":"t-ovf","endedAt":1e25,"usage":{"inputTokens":1}},'
        f'{{"turnId":"t-huge","endedAt":{10**400},"usage":{{"inputTokens":1}}}}'
        ']',
        encoding="utf-8",
    )

    # Mixed valid turn + invalid numeric values in a later turn (valid value kept)
    (turn_dir / "mixed-valid.json").write_text(
        '['
        '{"turnId":"t-1","endedAt":1761750000000,"usage":{"inputTokens":500,"totalCostUsd":0.25}},'
        '{"turnId":"t-2","endedAt":1761750010000,"usage":{"inputTokens":NaN,"outputTokens":true,"totalCostUsd":Infinity,"contextWindowMaxTokens":' + str(10**400) + '}},'
        '{"turnId":"t-ovf","endedAt":1e25,"usage":{"inputTokens":99999}}'
        ']',
        encoding="utf-8",
    )

    # File size guard
    oversize_dir = tmp_path / "oversize"
    oversize_dir.mkdir()
    _write_json(oversize_dir / "big-agent.json", [
        {"turnId": "t-1", "endedAt": 1761750000000, "usage": {"inputTokens": 123456}},
    ])

    rows = _by_agent(agent_stats.read_paseo_turns(turn_dir=turn_dir))
    assert list(rows) == ["mixed-valid"]
    assert rows["mixed-valid"]["turns_total"] == 2
    assert rows["mixed-valid"]["turns_with_usage"] == 1
    assert rows["mixed-valid"]["input_tokens"] == 500
    assert rows["mixed-valid"]["output_tokens"] is None
    assert rows["mixed-valid"]["total_cost_usd"] == 0.25
    assert rows["mixed-valid"]["context_window_max_tokens"] is None
    assert rows["mixed-valid"]["last_seen"] == "2025-10-29T15:00:10Z"
    assert rows["mixed-valid"]["cost_as_of"] == "2025-10-29T15:00:00Z"

    monkeypatch.setattr(agent_stats, "PASEO_TURN_USAGE_MAX_BYTES", 32)
    assert agent_stats.read_paseo_turns(turn_dir=oversize_dir) == []


def test_env_dir_override(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    custom = tmp_path / "custom-paseo"
    custom.mkdir()
    monkeypatch.setenv("PASEO_TURN_USAGE_DIR", str(custom))
    assert agent_stats._paseo_turn_usage_dir() == custom

    monkeypatch.delenv("PASEO_TURN_USAGE_DIR", raising=False)
    expected = Path.home() / ".paseo" / "plugin-data" / "better-paseo" / "turn-usage"
    assert agent_stats._paseo_turn_usage_dir() == expected


def test_collect_and_report_integration(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db_path = tmp_path / "stats.sqlite3"
    projects_dir = tmp_path / "projects"
    claude_proj = projects_dir / "proj-a"
    claude_proj.mkdir(parents=True)
    turn_dir = tmp_path / "turn-usage"
    turn_dir.mkdir()

    now_dt = datetime.now(UTC).replace(microsecond=0)
    recent_ms_1 = int((now_dt - timedelta(hours=2)).timestamp() * 1000)
    recent_ms_2 = int((now_dt - timedelta(hours=1)).timestamp() * 1000)
    stale_cost_ms = int((now_dt - timedelta(hours=30)).timestamp() * 1000)
    old_agent_ms = int((now_dt - timedelta(hours=48)).timestamp() * 1000)
    recent_iso = (now_dt - timedelta(hours=1)).isoformat().replace("+00:00", "Z")
    stale_cost_iso = (now_dt - timedelta(hours=30)).isoformat().replace("+00:00", "Z")

    # Claude JSONL transcript (overlapping values with agent-overlap)
    (claude_proj / "9f001122-session.jsonl").write_text(
        json.dumps({
            "cwd": "/repo/a",
            "timestamp": recent_iso,
            "message": {
                "usage": {
                    "input_tokens": 14000,
                    "cache_creation_input_tokens": 1000,
                    "cache_read_input_tokens": 9000,
                    "output_tokens": 500,
                }
            },
        }) + "\n",
        encoding="utf-8",
    )

    _write_json(turn_dir / "agent-overlap.json", [
        {
            "turnId": "t-1",
            "endedAt": recent_ms_2,
            "model": "claude-sonnet-4-5",
            "usage": {
                "inputTokens": 14000,
                "cachedInputTokens": 9000,
                "outputTokens": 500,
                "totalCostUsd": 1.25,
                "contextWindowMaxTokens": 200000,
                "contextWindowUsedTokens": 14500,
            },
        },
    ])
    _write_json(turn_dir / "agent-stale-cost.json", [
        {
            "turnId": "t-1",
            "endedAt": stale_cost_ms,
            "usage": {"totalCostUsd": 0.40},
        },
        {
            "turnId": "t-2",
            "endedAt": recent_ms_1,
            "usage": {
                "inputTokens": 8000,
                "contextWindowMaxTokens": 128000,
                "contextWindowUsedTokens": 8200,
            },
        },
    ])
    _write_json(turn_dir / "agent-zero-cost.json", [
        {
            "turnId": "t-1",
            "endedAt": recent_ms_1,
            "usage": {"totalCostUsd": 0.0},
        },
    ])
    _write_json(turn_dir / "agent-old.json", [
        {
            "turnId": "t-1",
            "endedAt": old_agent_ms,
            "usage": {"inputTokens": 5000, "totalCostUsd": 9.99},
        },
    ])

    monkeypatch.setattr(agent_stats, "DB", db_path)
    monkeypatch.setattr(agent_stats, "AIUSE_SNAPSHOT", tmp_path / "missing-aiuse.json")
    monkeypatch.setattr(agent_stats, "PROJECTS", projects_dir)
    monkeypatch.setattr(agent_stats, "WATCHED_FILES", [])
    monkeypatch.setattr(agent_stats, "read_cron", list)
    monkeypatch.setattr(agent_stats, "read_insights", list)
    monkeypatch.setattr(agent_stats, "read_config", list)
    monkeypatch.setenv("PASEO_TURN_USAGE_DIR", str(turn_dir))

    res1 = agent_stats.collect()
    assert res1["sessions"] == 1
    assert res1["paseo_agents"] == 4

    # Idempotent upsert + downward reset on re-collect
    _write_json(turn_dir / "agent-overlap.json", [
        {
            "turnId": "t-1",
            "endedAt": recent_ms_2,
            "usage": {
                "inputTokens": 14000,
                "cachedInputTokens": 9000,
                "outputTokens": 500,
                "totalCostUsd": 1.25,
                "contextWindowMaxTokens": 200000,
                "contextWindowUsedTokens": 14500,
            },
        },
        {
            "turnId": "t-2",
            "endedAt": recent_ms_2 + 1000,
            "usage": {
                "inputTokens": 3000,
                "cachedInputTokens": 0,
                "outputTokens": 150,
                "totalCostUsd": 0.15,
                "contextWindowMaxTokens": 200000,
                "contextWindowUsedTokens": 12000,
            },
        },
    ])

    res2 = agent_stats.collect()
    assert res2["paseo_agents"] == 4

    db = agent_stats.connect()
    sess_rows = db.execute("SELECT * FROM session_usage").fetchall()
    paseo_rows = db.execute("SELECT * FROM paseo_turn_usage ORDER BY agent_id").fetchall()
    indexes = [r["name"] for r in db.execute("PRAGMA index_list('paseo_turn_usage')").fetchall()]
    db.close()

    assert "paseo_usage_day" in indexes
    assert len(sess_rows) == 1
    assert sess_rows[0]["session_id"] == "9f001122-session"
    assert sess_rows[0]["input_tokens"] == 14000
    assert len(paseo_rows) == 4
    overlap = {r["agent_id"]: r for r in paseo_rows}["agent-overlap"]
    assert overlap["total_cost_usd"] == 0.15
    assert overlap["cached_input_tokens"] == 0
    assert overlap["turns_with_usage"] == 2

    text, actionable = agent_stats.report(hours=24)
    assert actionable is False
    # Separate sections with zero double-counting
    assert "🧮 USAGE last 24h — 1 sessions, 1 messages" in text
    assert "🤖 PASEO TURN USAGE last 24h — 3 agents, 5 turns with usage  latest cost $0.55 (3/3 agents)" in text
    assert "agent-overlap: ctx 12000/200000, $0.15, 2 turns" in text
    assert f"agent-stale-cost: ctx 8200/128000, $0.40 (as of {stale_cost_iso}), 2 turns" in text
    assert "agent-zero-cost: ctx n/a, $0.00, 1 turns" in text
    assert "agent-old" not in text
    # Window fill must never be summed across agents (12000 + 8200 = 20200)
    assert "20200" not in text


def test_report_omits_paseo_when_empty(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(agent_stats, "DB", tmp_path / "empty.sqlite3")
    text, actionable = agent_stats.report(hours=24)
    assert actionable is False
    assert "PASEO TURN USAGE" not in text
    assert "Nothing notable" in text


def test_legacy_db_migration_preserves_session_usage(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import sqlite3

    db_path = tmp_path / "legacy.sqlite3"
    conn = sqlite3.connect(db_path)
    conn.executescript("""
    CREATE TABLE sample (
      id INTEGER PRIMARY KEY, collected_at TEXT NOT NULL, host TEXT);
    CREATE TABLE session_usage (
      session_id TEXT NOT NULL, day TEXT NOT NULL, cwd TEXT,
      messages INTEGER, input_tokens INTEGER, cache_write INTEGER,
      cache_read INTEGER, output_tokens INTEGER, thinking_tokens INTEGER,
      last_seen TEXT, PRIMARY KEY (session_id));
    INSERT INTO session_usage
      (session_id, day, cwd, messages, input_tokens, cache_write,
       cache_read, output_tokens, thinking_tokens, last_seen)
      VALUES ('legacy-sess', '2026-12-19', '/repo/legacy', 3, 1200, 200,
              800, 150, 20, '2026-12-19T12:00:00Z');
    """)
    conn.commit()
    conn.close()

    monkeypatch.setattr(agent_stats, "DB", db_path)
    db = agent_stats.connect()
    try:
        tables = {
            r["name"]
            for r in db.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            ).fetchall()
        }
        assert "paseo_turn_usage" in tables
        indexes = {
            r["name"]
            for r in db.execute("PRAGMA index_list('paseo_turn_usage')").fetchall()
        }
        assert "paseo_usage_day" in indexes
        sess_rows = db.execute("SELECT * FROM session_usage").fetchall()
        assert len(sess_rows) == 1
        assert sess_rows[0]["session_id"] == "legacy-sess"
        assert sess_rows[0]["cwd"] == "/repo/legacy"
        assert sess_rows[0]["input_tokens"] == 1200
        assert sess_rows[0]["cache_read"] == 800
    finally:
        db.close()


def test_huge_ints_negative_and_float_tokens_rejected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path = tmp_path / "stats.sqlite3"
    turn_dir = tmp_path / "turn-usage"
    turn_dir.mkdir()
    now_ms = int(datetime.now(UTC).replace(microsecond=0).timestamp() * 1000)
    two_pow_63 = 1 << 63
    max_sqlite_int = (1 << 63) - 1

    # Only invalid values: >= 2**63, 10**20, 10**400, negatives, non-int floats
    _write_json(turn_dir / "agent-overflow-only.json", [
        {
            "turnId": "t-1",
            "endedAt": now_ms,
            "usage": {
                "inputTokens": two_pow_63,
                "cachedInputTokens": 10**20,
                "outputTokens": 10**400,
                "totalCostUsd": two_pow_63,
                "contextWindowMaxTokens": two_pow_63,
                "contextWindowUsedTokens": 10**20,
            },
        },
        {
            "turnId": "t-2",
            "endedAt": now_ms + 1000,
            "usage": {"inputTokens": 10**20, "totalCostUsd": 10**20},
        },
    ])
    _write_json(turn_dir / "agent-negative-only.json", [
        {
            "turnId": "t-1",
            "endedAt": now_ms,
            "usage": {
                "inputTokens": -100,
                "cachedInputTokens": -1,
                "outputTokens": -50,
                "totalCostUsd": -5.0,
                "contextWindowMaxTokens": -1,
                "contextWindowUsedTokens": -50,
            },
        },
    ])
    _write_json(turn_dir / "agent-float-token-only.json", [
        {
            "turnId": "t-1",
            "endedAt": now_ms,
            "usage": {
                "inputTokens": 12.75,
                "cachedInputTokens": 10.0,
                "outputTokens": 1.5,
                "contextWindowMaxTokens": 200000.0,
                "contextWindowUsedTokens": 1234.5,
            },
        },
    ])
    # Mixed valid + later invalid fields must preserve valid values and not crash collect()
    _write_json(turn_dir / "agent-mixed-bounds.json", [
        {
            "turnId": "t-1",
            "endedAt": now_ms,
            "usage": {
                "inputTokens": max_sqlite_int,
                "cachedInputTokens": 500,
                "outputTokens": 50,
                "totalCostUsd": 5,
                "contextWindowMaxTokens": 200000,
                "contextWindowUsedTokens": 1000,
            },
        },
        {
            "turnId": "t-2",
            "endedAt": now_ms + 1000,
            "usage": {
                "inputTokens": two_pow_63,
                "cachedInputTokens": 12.75,
                "outputTokens": -50,
                "totalCostUsd": 10**20,
                "contextWindowMaxTokens": -1,
                "contextWindowUsedTokens": 10**20,
            },
        },
        {
            "turnId": "t-3",
            "endedAt": now_ms + 2000,
            "usage": {
                "inputTokens": -100,
                "totalCostUsd": -5.0,
            },
        },
    ])
    # Negative zero cost normalizes to +0.0; cost above MAX_COST_USD rejected
    _write_json(turn_dir / "agent-cost-edges.json", [
        {"turnId": "t-1", "endedAt": now_ms, "usage": {"totalCostUsd": -0.0}},
        {"turnId": "t-2", "endedAt": now_ms + 1000, "usage": {"totalCostUsd": 1e12 + 1}},
        {"turnId": "t-3", "endedAt": now_ms + 2000, "usage": {"totalCostUsd": 10**400}},
    ])

    monkeypatch.setattr(agent_stats, "DB", db_path)
    monkeypatch.setattr(agent_stats, "AIUSE_SNAPSHOT", tmp_path / "missing-aiuse.json")
    monkeypatch.setattr(agent_stats, "PROJECTS", tmp_path / "missing-projects")
    monkeypatch.setattr(agent_stats, "WATCHED_FILES", [])
    monkeypatch.setattr(agent_stats, "read_cron", list)
    monkeypatch.setattr(agent_stats, "read_insights", list)
    monkeypatch.setattr(agent_stats, "read_config", list)
    monkeypatch.setenv("PASEO_TURN_USAGE_DIR", str(turn_dir))

    res = agent_stats.collect()
    assert res["paseo_agents"] == 2

    db = agent_stats.connect()
    try:
        rows = {
            r["agent_id"]: r
            for r in db.execute("SELECT * FROM paseo_turn_usage").fetchall()
        }
    finally:
        db.close()

    assert set(rows) == {"agent-mixed-bounds", "agent-cost-edges"}
    mixed = rows["agent-mixed-bounds"]
    assert mixed["turns_total"] == 3
    assert mixed["turns_with_usage"] == 1
    assert mixed["input_tokens"] == max_sqlite_int
    assert mixed["cached_input_tokens"] == 500
    assert mixed["output_tokens"] == 50
    assert mixed["total_cost_usd"] == 5.0
    assert isinstance(mixed["total_cost_usd"], float)
    assert mixed["context_window_max_tokens"] == 200000
    assert mixed["context_window_used_tokens"] == 1000

    import math

    edge = rows["agent-cost-edges"]
    assert edge["turns_with_usage"] == 1
    assert edge["total_cost_usd"] == 0.0
    assert math.copysign(1.0, edge["total_cost_usd"]) == 1.0


def test_collect_closes_db_on_exception(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path = tmp_path / "stats.sqlite3"
    real_connect = agent_stats.connect
    tracker: dict[str, Any] = {}

    class _TrackingConn:
        def __init__(self, conn: Any) -> None:
            self._conn = conn
            self.closed = False

        def close(self) -> Any:
            self.closed = True
            return self._conn.close()

        def __getattr__(self, name: str) -> Any:
            return getattr(self._conn, name)

    def _wrapped_connect() -> Any:
        wrapped = _TrackingConn(real_connect())
        tracker["conn"] = wrapped
        return wrapped

    monkeypatch.setattr(agent_stats, "DB", db_path)
    monkeypatch.setattr(agent_stats, "connect", _wrapped_connect)
    monkeypatch.setattr(agent_stats, "AIUSE_SNAPSHOT", tmp_path / "missing-aiuse.json")
    monkeypatch.setattr(agent_stats, "PROJECTS", tmp_path / "missing-projects")
    monkeypatch.setattr(agent_stats, "WATCHED_FILES", [])
    monkeypatch.setattr(agent_stats, "read_config", list)

    def _boom() -> list[dict[str, Any]]:
        raise RuntimeError("simulated collector failure")

    monkeypatch.setattr(agent_stats, "read_paseo_turns", _boom)

    with pytest.raises(RuntimeError, match="simulated collector failure"):
        agent_stats.collect()

    assert tracker["conn"].closed is True


def test_report_guards_cost_overflow_null_costs_and_partial_ctx(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    recent_iso = datetime.now(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    day = recent_iso[:10]

    # Case 1: Pre-existing huge rows summing to +inf must not emit $inf
    overflow_db = tmp_path / "overflow.sqlite3"
    monkeypatch.setattr(agent_stats, "DB", overflow_db)
    db = agent_stats.connect()
    try:
        db.executemany(
            """INSERT INTO paseo_turn_usage
               (agent_id, day, turns_total, turns_with_usage, total_cost_usd,
                context_window_used_tokens, context_window_max_tokens, last_seen)
               VALUES (?, ?, 1, 1, ?, NULL, NULL, ?)""",
            [
                ("agent-huge-1", day, 1e308, recent_iso),
                ("agent-huge-2", day, 1e308, recent_iso),
            ],
        )
        db.commit()
    finally:
        db.close()

    overflow_text, _ = agent_stats.report(hours=24)
    assert "$inf" not in overflow_text
    assert "latest cost" not in overflow_text
    assert "agent-huge-1:" in overflow_text
    assert "agent-huge-2:" in overflow_text

    # Case 2: All-NULL costs + partial context window formatting
    null_db = tmp_path / "null_cost.sqlite3"
    monkeypatch.setattr(agent_stats, "DB", null_db)
    db = agent_stats.connect()
    try:
        db.executemany(
            """INSERT INTO paseo_turn_usage
               (agent_id, day, turns_total, turns_with_usage, total_cost_usd,
                context_window_used_tokens, context_window_max_tokens, last_seen)
               VALUES (?, ?, 2, 2, NULL, ?, ?, ?)""",
            [
                ("agent-used-only", day, 4096, None, recent_iso),
                ("agent-cap-only", day, None, 200000, recent_iso),
            ],
        )
        db.commit()
    finally:
        db.close()

    null_text, actionable = agent_stats.report(hours=24)
    assert actionable is False
    header = next(line for line in null_text.splitlines() if "PASEO TURN USAGE" in line)
    assert header == "🤖 PASEO TURN USAGE last 24h — 2 agents, 4 turns with usage"
    assert "$" not in header
    assert "agent-used-only: ctx 4096/?, cost n/a, 2 turns" in null_text
    assert "agent-cap-only: ctx ?/200000, cost n/a, 2 turns" in null_text
