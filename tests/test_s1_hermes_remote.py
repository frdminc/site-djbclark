"""Boundary, identity, and fail-closed stream tests for S1 Hermes remote export/ingest."""
from __future__ import annotations

import json
import sqlite3
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "bin"))

import s1_evidence  # noqa: E402
import s1_hermes  # noqa: E402


def _make_hermes_state_db(path: Path, rows: list[tuple[int, str, str, str, float]]) -> None:
    con = sqlite3.connect(path)
    cols = ", ".join(
        [
            "id INTEGER PRIMARY KEY",
            "session_id TEXT",
            "role TEXT",
            "content TEXT",
            "tool_call_id TEXT",
            "tool_calls TEXT",
            "tool_name TEXT",
            "timestamp REAL",
            "token_count INTEGER",
            "finish_reason TEXT",
            "reasoning TEXT",
            "reasoning_content TEXT",
            "reasoning_details TEXT",
            "codex_reasoning_items TEXT",
            "codex_message_items TEXT",
            "platform_message_id TEXT",
            "api_content TEXT",
            "observed INTEGER DEFAULT 0",
            "active INTEGER DEFAULT 1",
        ]
    )
    con.execute(f"CREATE TABLE messages ({cols})")
    for rid, sid, role, content, ts in rows:
        con.execute(
            "INSERT INTO messages (id, session_id, role, content, timestamp) VALUES (?, ?, ?, ?, ?)",
            (rid, sid, role, content, ts),
        )
    con.commit()
    con.close()


@pytest.mark.parametrize(
    ("field", "value"),
    [("id", True), ("session_id", None), ("role", []), ("tool_name", {}), ("timestamp", [])],
)
def test_s1_stream_payload_rejects_fields_that_cannot_be_ingested(field, value):
    payload = {
        "id": 1,
        "session_id": "test",
        "role": "user",
        "tool_name": None,
        "tool_call_id": None,
        "timestamp": 1.0,
    }
    assert s1_hermes._validate_stream_payload(payload) == 1
    with pytest.raises(s1_hermes.StreamProtocolError, match=field):
        s1_hermes._validate_stream_payload({**payload, field: value})
    del payload["tool_name"]
    with pytest.raises(s1_hermes.StreamProtocolError, match="tool_name"):
        s1_hermes._validate_stream_payload(payload)


def test_s1_remote_preserves_legacy_uri_replays_boundary_and_ingests_once(tmp_path: Path):
    """S1 remote export/sink continuity:
    - Preserves literal logical source_uri file:///Users/djbclark/.hermes/state.db
    - Resumes from committed locator messages:296825
    - Replay of ID 296825 -> created=False, exact same raw hash (no SourceMutated)
    - Ingests post-cutover ID 296826 exactly once and advances the SAME checkpoint
    - Zero second producer='hermes' checkpoint/source_uri and zero duplicate corpus.
    """
    bigmac_db = tmp_path / "bigmac-state.db"
    vps_db = tmp_path / "vps-state.db"
    _make_hermes_state_db(
        bigmac_db,
        [
            (296824, "sess-1", "user", "before cutover", 1766000000.0),
            (296825, "sess-1", "assistant", "exact cutover boundary", 1766000010.0),
        ],
    )
    _make_hermes_state_db(
        vps_db,
        [
            (296824, "sess-1", "user", "before cutover", 1766000000.0),
            (296825, "sess-1", "assistant", "exact cutover boundary", 1766000010.0),
            (296826, "sess-2", "user", "first post-cutover vps message", 1766000100.0),
        ],
    )

    store = s1_evidence.EvidenceStore(db_path=tmp_path / "s1.sqlite3", cas_root=tmp_path / "cas")
    try:
        # 1. Seed initial bigmac ingest under literal LEGACY_SOURCE_URI
        r0 = s1_hermes.sink(store, bigmac_db, source_uri=s1_hermes.LEGACY_SOURCE_URI)
        assert r0["created"] == 2 and r0["to_id"] == 296825
        cp0 = store.checkpoint(s1_hermes.PRODUCER, s1_hermes.LEGACY_SOURCE_URI)
        assert cp0 is not None and cp0["committed_locator"] == "messages:296825"

        # Record canonical hash of boundary row 296825
        row_before = store.db.execute(
            "SELECT raw_sha256 FROM event WHERE producer=? AND source_uri=? AND source_locator=?",
            (s1_hermes.PRODUCER, s1_hermes.LEGACY_SOURCE_URI, "messages:296825"),
        ).fetchone()
        assert row_before is not None

        # 2. Export from vps_db INCLUDING boundary 296825 and post-cutover 296826
        stream = s1_hermes.export_rows(vps_db, after_id=296825, include_boundary=True)
        r1 = s1_hermes.sink_stream(store, stream, source_uri=s1_hermes.LEGACY_SOURCE_URI)
        assert r1["read"] == 2
        # Boundary 296825 replayed with created=False; 296826 created=True!
        assert r1["created"] == 1
        assert r1["skipped"] == 0
        assert r1["from_id"] == 296825 and r1["to_id"] == 296826

        # Same raw hash on 296825
        row_after = store.db.execute(
            "SELECT raw_sha256 FROM event WHERE producer=? AND source_uri=? AND source_locator=?",
            (s1_hermes.PRODUCER, s1_hermes.LEGACY_SOURCE_URI, "messages:296825"),
        ).fetchone()
        assert row_after["raw_sha256"] == row_before["raw_sha256"]

        # Exact-once: only ONE producer='hermes' checkpoint & URI, and exactly 3 total events (no duplicates!)
        cps = store.db.execute("SELECT source_uri, committed_locator FROM ingest_checkpoint WHERE producer=?", (s1_hermes.PRODUCER,)).fetchall()
        assert len(cps) == 1
        assert cps[0]["source_uri"] == s1_hermes.LEGACY_SOURCE_URI
        assert cps[0]["committed_locator"] == "messages:296826"

        uris = store.db.execute("SELECT DISTINCT source_uri FROM event WHERE producer=?", (s1_hermes.PRODUCER,)).fetchall()
        assert [u["source_uri"] for u in uris] == [s1_hermes.LEGACY_SOURCE_URI]
        total = store.db.execute("SELECT COUNT(*) FROM event WHERE producer=?", (s1_hermes.PRODUCER,)).fetchone()[0]
        assert total == 3
    finally:
        store.close()


def test_s1_remote_fails_closed_on_truncated_or_corrupted_stream(tmp_path: Path):
    """Failed/truncated/invalid stream preserves checkpoint unchanged."""
    vps_db = tmp_path / "vps-state.db"
    _make_hermes_state_db(
        vps_db,
        [
            (296825, "sess-1", "assistant", "boundary", 1766000010.0),
            (296826, "sess-2", "user", "new row", 1766000100.0),
        ],
    )
    store = s1_evidence.EvidenceStore(db_path=tmp_path / "s1.sqlite3", cas_root=tmp_path / "cas")
    try:
        # Seed checkpoint at 296825
        stream0 = s1_hermes.export_rows(vps_db, after_id=0, limit=1)
        s1_hermes.sink_stream(store, stream0, source_uri=s1_hermes.LEGACY_SOURCE_URI)
        assert store.checkpoint(s1_hermes.PRODUCER, s1_hermes.LEGACY_SOURCE_URI)["committed_locator"] == "messages:296825"

        full_stream = s1_hermes.export_rows(vps_db, after_id=296825)
        # 1. Truncated stream (missing end trailer) -> raises & leaves checkpoint at 296825
        with pytest.raises(s1_hermes.StreamProtocolError, match="truncated"):
            s1_hermes.sink_stream(store, full_stream[:-1], source_uri=s1_hermes.LEGACY_SOURCE_URI)
        assert store.checkpoint(s1_hermes.PRODUCER, s1_hermes.LEGACY_SOURCE_URI)["committed_locator"] == "messages:296825"

        # 2. Tampered digest -> raises & leaves checkpoint at 296825
        bad_trailer = json.loads(full_stream[-1])
        bad_trailer["sha256"] = "0" * 64
        with pytest.raises(s1_hermes.StreamProtocolError, match="sha256"):
            s1_hermes.sink_stream(store, [*full_stream[:-1], json.dumps(bad_trailer)], source_uri=s1_hermes.LEGACY_SOURCE_URI)
        assert store.checkpoint(s1_hermes.PRODUCER, s1_hermes.LEGACY_SOURCE_URI)["committed_locator"] == "messages:296825"

        # 3. Invalid JSON -> raises & leaves checkpoint at 296825
        with pytest.raises(s1_hermes.StreamProtocolError, match="invalid JSON"):
            s1_hermes.sink_stream(store, ["{not-json"], source_uri=s1_hermes.LEGACY_SOURCE_URI)
        assert store.checkpoint(s1_hermes.PRODUCER, s1_hermes.LEGACY_SOURCE_URI)["committed_locator"] == "messages:296825"

        # Zero post-cutover events committed by any failed stream!
        total = store.db.execute("SELECT COUNT(*) FROM event WHERE producer=?", (s1_hermes.PRODUCER,)).fetchone()[0]
        assert total == 1
    finally:
        store.close()


def test_s1_remote_mutated_boundary_and_malformed_checkpoint_and_cycle_wiring(tmp_path: Path):
    """Proves:
    1. Mutated boundary row 296825 raises StreamProtocolError, preserves checkpoint 296825, writes 0 events for 296826.
    2. Arbitrary non-legacy remote source_uri refused by default.
    3. Malformed checkpoint locator raises StreamProtocolError (never falls back to 0).
    4. bin/s1_cycle.py switches ONLY hermes-sink to --remote-ssh vps-hub when S1_HERMES_REMOTE_SSH=vps-hub,
       and restores local `sink` on rollback (env unset).
    """
    import s1_cycle  # noqa: E402

    src_db = tmp_path / "src.db"
    tgt_db = tmp_path / "tgt.db"
    _make_hermes_state_db(src_db, [(296825, "s", "assistant", "ORIGINAL", 1.0)])
    _make_hermes_state_db(tgt_db, [(296825, "s", "assistant", "MUTATED", 1.0), (296826, "s2", "user", "NEW", 2.0)])
    store = s1_evidence.EvidenceStore(db_path=tmp_path / "s1.sqlite3", cas_root=tmp_path / "cas")
    try:
        s1_hermes.sink(store, src_db, source_uri=s1_hermes.LEGACY_SOURCE_URI)
        stream = s1_hermes.export_rows(tgt_db, after_id=296825, include_boundary=True)
        with pytest.raises(s1_hermes.StreamProtocolError, match="raw hash mismatch"):
            s1_hermes.sink_stream(store, stream, source_uri=s1_hermes.LEGACY_SOURCE_URI)
        assert store.checkpoint(s1_hermes.PRODUCER, s1_hermes.LEGACY_SOURCE_URI)["committed_locator"] == "messages:296825"
        assert store.db.execute("SELECT COUNT(*) FROM event WHERE producer=? AND source_locator='messages:296826'", (s1_hermes.PRODUCER,)).fetchone()[0] == 0

        # Non-legacy remote source_uri refused
        with pytest.raises(s1_hermes.StreamProtocolError, match="refusing second corpus"):
            s1_hermes.sink_stream(store, stream, source_uri="file:///home/djbclark/.hermes/state.db")

        # Malformed checkpoint raises instead of falling back to 0
        store.set_checkpoint(s1_hermes.PRODUCER, s1_hermes.LEGACY_SOURCE_URI, source_fingerprint="bad", committed_locator="corrupt-locator", adapter_version="v1")
        with pytest.raises(s1_hermes.StreamProtocolError, match="malformed committed_locator"):
            s1_hermes.sink_stream(store, stream, source_uri=s1_hermes.LEGACY_SOURCE_URI)
    finally:
        store.close()

    # Cycle-level wiring test
    local_steps = dict((n, a) for n, _, a in s1_cycle.build_steps({}))
    assert local_steps["hermes-sink"] == ["sink"]
    assert local_steps["claude-scan"] == ["scan", "--quiet"]

    remote_steps = dict((n, a) for n, _, a in s1_cycle.build_steps({"S1_HERMES_REMOTE_SSH": "vps-hub"}))
    assert remote_steps["hermes-sink"] == ["sink", "--remote-ssh", "vps-hub"]
    assert remote_steps["claude-scan"] == ["scan", "--quiet"]

def test_s1_cli_emit_receipt_rejects_missing_boundary_and_foreign_corpus(tmp_path: Path):
    """N1 regression: --include-boundary --emit-receipt MUST reject missing boundary and foreign corpus."""
    import hashlib
    import os
    import subprocess

    fake_bin = tmp_path / "fakebin"
    fake_bin.mkdir()
    fake_ssh = fake_bin / "ssh"
    fake_ssh.write_text("#!/usr/bin/env bash\nshift $(($# - 1))\nexec bash -c \"$1\"\n", encoding="utf-8")
    os.chmod(fake_ssh, 0o755)
    env = dict(os.environ, PATH=f"{fake_bin}:{os.environ.get('PATH', '')}")
    script = str(Path(__file__).resolve().parent.parent / "bin" / "s1_hermes.py")

    for case, vrows, expect_rc in (
        ("honest", [(296824, "s", "user", "before", 1.0), (296825, "s", "assistant", "boundary", 2.0), (296826, "s2", "user", "post", 3.0)], 0),
        ("missing_boundary", [(296826, "s2", "user", "post", 3.0), (296827, "s2", "user", "post2", 4.0)], 2),
        ("foreign_corpus", [(400000, "x", "user", "other", 9.0)], 2),
    ):
        d = tmp_path / f"cli-{case}"
        d.mkdir()
        bdb, vdb = d / "bigmac.db", d / "vps.db"
        _make_hermes_state_db(bdb, [(296824, "s", "user", "before", 1.0), (296825, "s", "assistant", "boundary", 2.0)])
        _make_hermes_state_db(vdb, vrows)
        st = s1_evidence.EvidenceStore(db_path=d / "s1.sqlite3", cas_root=d / "cas")
        s1_hermes.sink(st, bdb, source_uri=s1_hermes.LEGACY_SOURCE_URI)
        st.close()

        rec_path = d / "receipt.json"
        proc = subprocess.run(
            [
                sys.executable, script, "--db", str(d / "s1.sqlite3"), "--cas", str(d / "cas"),
                "sink", "--remote-ssh", "vps-hub",
                "--remote-cmd", f"{sys.executable} {script}",
                "--remote-state-db", str(vdb),
                "--include-boundary", "--emit-receipt", str(rec_path),
                "--run-id", "RUN-N1", "--receipt-host", "bigmac",
                "--drained-checkpoint-id", "296825",
                "--cutover-started-at-utc", "1970-01-01T00:00:02Z",
            ],
            env=env, capture_output=True, text=True, timeout=30, check=False,
        )
        assert proc.returncode == expect_rc, f"{case}: rc={proc.returncode} stderr={proc.stderr}"
        if expect_rc == 0:
            rec = json.loads(rec_path.read_text(encoding="utf-8"))
            assert rec["replay_created"] is False
            assert rec["replay_hash_match"] is True
            assert rec["bad_stream_preserved"] is True
            assert rec["run_id"] == "RUN-N1"
            assert rec["host"] == "bigmac"
            assert rec["pre_checkpoint_id"] == rec["boundary_id"] == 296825
            assert rec["post_checkpoint_id"] == 296826
            assert rec["created_events"] == 1
            assert rec["post_activation_event_at_utc"] == "1970-01-01T00:00:03Z"
            assert rec["hermes_uri_count"] == 1
            seal = rec.pop("receipt_sha256")
            canonical = json.dumps(rec, sort_keys=True, separators=(",", ":")).encode()
            assert seal == hashlib.sha256(canonical).hexdigest()
        else:
            assert not rec_path.exists(), f"{case} must not emit a receipt"
            st_chk = s1_evidence.EvidenceStore(db_path=d / "s1.sqlite3", cas_root=d / "cas")
            try:
                assert st_chk.checkpoint(s1_hermes.PRODUCER, s1_hermes.LEGACY_SOURCE_URI)["committed_locator"] == "messages:296825"
            finally:
                st_chk.close()
