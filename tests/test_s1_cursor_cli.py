#!/usr/bin/env python3
"""Synthetic tests for the Cursor CLI S1 adapter; no real transcript text."""

from __future__ import annotations

import hashlib
import json
import os
import select
import signal
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
import uuid
from contextlib import contextmanager, redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "bin"))

import s1_cursor_cli as adapter
import s1_evidence as s1


class CursorCliTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.store = s1.EvidenceStore(self.root / "s1.sqlite3", self.root / "cas")
        self.chats = self.root / "chats"
        self.acp = self.root / "acp-sessions"
        self.config = self.root / "config-chats"
        self.chats.mkdir()
        self.acp.mkdir()
        self.config.mkdir()
        self.session_id = str(uuid.uuid4())
        self.session = self.make_session(self.chats, self.session_id, "chats")

    def tearDown(self) -> None:
        self.store.close()
        self._tmp.cleanup()

    def make_session(self, root: Path, session_id: str, layout: str) -> adapter.Session:
        if layout in ("chats", "config-chats"):
            bucket = hashlib.md5(
                b"/workspace/project", usedforsecurity=False
            ).hexdigest()
            directory = root / bucket / session_id
        else:
            directory = root / session_id
        directory.mkdir(parents=True, exist_ok=True)
        return adapter.Session(session_id, directory, layout)

    def create_db(self, session: adapter.Session, *, meta: str = "hex") -> None:
        con = sqlite3.connect(session.store)
        con.executescript(
            "CREATE TABLE blobs(id TEXT PRIMARY KEY, data BLOB); CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT);"
        )
        value = json.dumps(
            {"agentId": "fixture", "latestRootBlobId": "root"}, separators=(",", ":")
        )
        if meta == "hex":
            value = value.encode().hex()
        con.execute("INSERT INTO meta(key,value) VALUES('0',?)", (value,))
        con.commit()
        con.close()
        (session.directory / "meta.json").write_text(
            '{"schemaVersion":1}', encoding="utf-8"
        )
        (session.directory / "prompt_history.json").write_text(
            '["synthetic prompt"]', encoding="utf-8"
        )

    def add_blob(self, session: adapter.Session, payload: bytes) -> str:
        digest = hashlib.sha256(payload).hexdigest()
        con = sqlite3.connect(session.store)
        con.execute("INSERT INTO blobs(id,data) VALUES(?,?)", (digest, payload))
        con.commit()
        con.close()
        return digest

    def run_scan(self, **kw):
        return adapter.scan(
            self.store,
            chats=self.chats,
            acp_sessions=self.acp,
            config_chats=self.config,
            batch="test",
            **kw,
        )


class TestCursorIngest(CursorCliTestCase):
    def test_json_tool_call_result_protobuf_and_unparsed_are_preserved(self) -> None:
        self.create_db(self.session)
        user = json.dumps(
            {"role": "user", "content": "fixture", "createdAt": 1787500000000}
        ).encode()
        call = json.dumps(
            {
                "role": "assistant",
                "content": [{"type": "tool-call", "toolName": "FakeTool", "args": {}}],
            }
        ).encode()
        result = json.dumps(
            {
                "role": "tool",
                "content": [
                    {
                        "type": "tool-result",
                        "toolCallId": "call-1",
                        "toolName": "FakeTool",
                        "result": "ok",
                        "isError": False,
                    }
                ],
            }
        ).encode()
        proto = b"\x22\x03abc"  # valid generic protobuf field 4, length-delimited
        malformed = b"\xff\xff"
        ids = [
            self.add_blob(self.session, raw)
            for raw in (user, call, result, proto, malformed)
        ]
        totals = self.run_scan()
        self.assertEqual(
            (
                totals["blobs_read"],
                totals["json_parsed"],
                totals["graph_raw"],
                totals["unparsed"],
            ),
            (5, 3, 1, 1),
        )
        self.assertEqual(
            self.store.stats()["events"], 8
        )  # five blobs + three metadata values
        call_row = self.store.db.execute(
            "SELECT * FROM event WHERE tool_name='FakeTool' AND event_type='tool_call'"
        ).fetchone()
        self.assertEqual(call_row["tool_call_id"], f"{self.session_id}:2:0:FakeTool")
        result_row = self.store.db.execute(
            "SELECT * FROM event WHERE event_type='tool_result'"
        ).fetchone()
        self.assertEqual(result_row["tool_call_id"], "call-1")
        self.assertEqual(result_row["source_seq"], 3)
        for digest in ids:
            row = self.store.db.execute(
                "SELECT event_id FROM event WHERE raw_sha256=?", (digest,)
            ).fetchone()
            self.assertIsNotNone(row)
            self.assertEqual(
                hashlib.sha256(self.store.raw_for(row["event_id"])).hexdigest(), digest
            )
        self.assertEqual(
            self.store.db.execute(
                "SELECT COUNT(*) FROM event WHERE event_type='unknown'"
            ).fetchone()[0],
            2,
        )
        self.assertEqual(
            self.store.db.execute(
                "SELECT COUNT(*) FROM event WHERE sensitivity='sensitive'"
            ).fetchone()[0],
            8,
        )

    def test_plain_json_meta_row_is_ingested(self) -> None:
        self.create_db(self.session, meta="plain")
        self.add_blob(self.session, b'{"role":"user","content":"fixture"}')
        self.run_scan()
        raw = json.dumps(
            {"agentId": "fixture", "latestRootBlobId": "root"}, separators=(",", ":")
        ).encode()
        self.assertIsNotNone(
            self.store.db.execute(
                "SELECT 1 FROM event WHERE raw_sha256=?",
                (hashlib.sha256(raw).hexdigest(),),
            ).fetchone()
        )

    def test_json_object_without_message_role_is_preserved_as_unknown(self) -> None:
        self.create_db(self.session)
        self.add_blob(self.session, b'{"fixtureField":"synthetic"}')
        result = self.run_scan()
        row = self.store.db.execute(
            "SELECT role,event_type FROM event WHERE event_type='unknown'"
        ).fetchone()
        self.assertEqual((row["role"], row["event_type"]), ("unknown", "unknown"))
        self.assertEqual(result["json_parsed"], 1)

    def test_rerun_is_idempotent(self) -> None:
        self.create_db(self.session)
        self.add_blob(self.session, b'{"role":"user","content":"fixture"}')
        first = self.run_scan()
        count = self.store.stats()["events"]
        second = self.run_scan()
        self.assertEqual(first["created"], 4)
        self.assertEqual(second["created"], 0)
        self.assertEqual(second["blobs_read"], 0)
        self.assertEqual(self.store.stats()["events"], count)

    def test_resume_after_appended_blob_reads_only_new_row(self) -> None:
        self.create_db(self.session)
        self.add_blob(self.session, b'{"role":"user","content":"one"}')
        self.run_scan()
        self.add_blob(self.session, b'{"role":"assistant","content":"two"}')
        result = self.run_scan()
        self.assertEqual(result["blobs_read"], 1)
        self.assertEqual(result["created"], 1)

    def test_hex_and_plain_json_meta_rows_both_ingest(self) -> None:
        self.create_db(self.session, meta="hex")
        other_id = str(uuid.uuid4())
        other = self.make_session(self.acp, other_id, "acp-sessions")
        self.create_db(other, meta="plain")
        self.run_scan()
        values = list(
            self.store.db.execute(
                "SELECT raw_sha256 FROM event WHERE event_type='session_meta_row'"
            )
        )
        self.assertEqual(len(values), 2)

    def test_corrupt_store_records_gap_and_does_not_crash(self) -> None:
        (self.session.directory / "store.db").write_bytes(b"not sqlite")
        result = self.run_scan()
        self.assertGreaterEqual(result["gaps"], 1)
        self.assertTrue(result["failed"])
        self.assertGreaterEqual(self.store.stats()["gaps"], 1)

    def test_empty_session_directory_is_not_a_missing_source(self) -> None:
        result = self.run_scan()
        self.assertEqual(result["sessions"], 0)
        self.assertEqual(result["gaps"], 0)

    def test_wal_is_read_without_immutable_mode(self) -> None:
        con = sqlite3.connect(self.session.store)
        con.execute("PRAGMA journal_mode=WAL")
        con.execute("PRAGMA wal_autocheckpoint=0")
        con.executescript(
            "CREATE TABLE blobs(id TEXT PRIMARY KEY, data BLOB); CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT);"
        )
        con.execute("INSERT INTO meta(key,value) VALUES('0','{}')")
        raw = b'{"role":"user","content":"wal fixture"}'
        con.execute(
            "INSERT INTO blobs(id,data) VALUES(?,?)",
            (hashlib.sha256(raw).hexdigest(), raw),
        )
        con.commit()
        self.assertTrue(self.session.store.with_name("store.db-wal").exists())
        with adapter.open_store_readonly(self.session) as reader:
            self.assertEqual(
                reader.execute("SELECT COUNT(*) FROM blobs").fetchone()[0], 1
            )
        con.close()
        result = adapter.scan_session(self.store, self.session, batch="wal-test")
        self.assertEqual(result["blobs_read"], 1)

    def test_allow_list_refuses_auth_and_token_siblings(self) -> None:
        self.create_db(self.session)
        for name in ("auth.json", "token.txt", "credentials.toml"):
            (self.session.directory / name).write_text(
                "fixture-only-sentinel", encoding="utf-8"
            )
            with self.assertRaises(PermissionError):
                adapter.read_allowed_file(self.session, name)
        self.add_blob(self.session, b'{"role":"user","content":"fixture"}')
        result = self.run_scan()
        self.assertEqual(self.store.stats()["events"], 4)
        self.assertEqual(result["created"], 4)

    def test_symlinked_store_is_refused(self) -> None:
        self.create_db(self.session)
        alternate = self.root / "outside.db"
        alternate.write_bytes(self.session.store.read_bytes())
        self.session.store.unlink()
        self.session.store.symlink_to(alternate)
        with (
            self.assertRaises(PermissionError),
            adapter.open_store_readonly(self.session),
        ):
            pass

    def test_missing_previously_checkpointed_source_records_gap(self) -> None:
        self.create_db(self.session)
        self.add_blob(self.session, b'{"role":"user","content":"fixture"}')
        self.run_scan()
        self.session.store.unlink()
        result = self.run_scan()
        self.assertGreaterEqual(result["gaps"], 1)
        self.assertGreaterEqual(self.store.stats()["gaps"], 1)

    def test_duplicate_session_copies_do_not_fight_or_fail(self) -> None:
        """One UUID in several buckets: each real store keeps its own checkpoint,
        and an emptied leftover copy is not a missing store."""
        other = self.chats / hashlib.md5(b"/workspace/other", usedforsecurity=False).hexdigest()
        copy = adapter.Session(self.session_id, other / self.session_id, "chats")
        copy.directory.mkdir(parents=True)
        empty_bucket = self.chats / hashlib.md5(b"/workspace/gone", usedforsecurity=False).hexdigest()
        leftover = empty_bucket / self.session_id
        leftover.mkdir(parents=True)
        (leftover / "prompt_history.json").write_text('["old"]', encoding="utf-8")
        self.create_db(self.session)
        self.create_db(copy)
        self.add_blob(self.session, b'{"role":"user","content":"first copy"}')
        self.add_blob(copy, b'{"role":"user","content":"second copy"}')
        self.add_blob(copy, b'{"role":"assistant","content":"second copy more"}')
        first = self.run_scan()
        self.assertFalse(first["failed"])
        second = self.run_scan()
        self.assertFalse(second["failed"])
        self.assertEqual(second["created"], 0)
        self.assertEqual(second["gaps"], 0)
        uris = {
            row[0]
            for row in self.store.db.execute(
                "SELECT DISTINCT source_uri FROM event WHERE producer='cursor-cli'"
            )
        }
        self.assertGreaterEqual(len(uris), 2)

    def test_store_shrink_records_gap_and_rescans(self) -> None:
        self.create_db(self.session)
        self.add_blob(self.session, b'{"role":"user","content":"one"}')
        self.add_blob(self.session, b'{"role":"assistant","content":"two"}')
        self.run_scan()
        con = sqlite3.connect(self.session.store)
        con.execute("DELETE FROM blobs WHERE rowid=2")
        con.commit()
        con.execute("VACUUM")
        con.close()
        result = self.run_scan()
        self.assertGreaterEqual(result["gaps"], 1)
        self.assertEqual(result["blobs_read"], 1)


class TestCursorCliPeriodicCheckpoint(CursorCliTestCase):
    def _add_blobs(
        self, session: adapter.Session, count: int, *, start: int = 1
    ) -> list[str]:
        return [
            self.add_blob(
                session,
                json.dumps(
                    {"role": "user", "content": f"synthetic blob {idx}"},
                    separators=(",", ":"),
                ).encode(),
            )
            for idx in range(start, start + count)
        ]

    def _session_checkpoint(self, session: adapter.Session | None = None):
        target = self.session if session is None else session
        return self.store.checkpoint(
            adapter.PRODUCER, adapter.source_uri(target.key)
        )

    def _assert_checkpoint_matches(
        self,
        ckpt,
        expected_rowid: int,
        expected_blob_id: str,
        *,
        db_size: int | None = None,
    ) -> None:
        self.assertIsNotNone(ckpt)
        self.assertEqual(ckpt["committed_locator"], f"rowid={expected_rowid}")
        parts = ckpt["source_fingerprint"].split(";", 3)
        self.assertEqual(len(parts), 4)
        self.assertTrue(parts[0].startswith("size="))
        if db_size is not None:
            self.assertEqual(int(parts[0].removeprefix("size=")), db_size)
        self.assertEqual(parts[1], f"max_rowid={expected_rowid}")
        self.assertEqual(parts[2], expected_blob_id)
        self.assertEqual(parts[3], f"sha256={expected_blob_id}")

    def _checkpoint_calls(self, spy, session: adapter.Session | None = None):
        target = self.session if session is None else session
        uri = adapter.source_uri(target.key)
        return [
            (call.kwargs["committed_locator"], call.kwargs["source_fingerprint"])
            for call in spy.call_args_list
            if call.args[1] == uri
        ]

    def test_periodic_checkpoint_exact_multiple_and_remainder_resume(self) -> None:
        self.create_db(self.session)
        blob_ids = self._add_blobs(self.session, 4)
        db_size = self.session.store.stat().st_size

        with mock.patch.object(
            self.store, "set_checkpoint", wraps=self.store.set_checkpoint
        ) as spy:
            first = self.run_scan(checkpoint_every=2)

        self.assertNotIn("interrupted", first)
        self.assertFalse(first["failed"])
        self.assertEqual(first["sessions"], 1)
        self.assertEqual(first["blobs_read"], 4)
        self.assertEqual(first["created"], 7)  # 3 metadata + 4 blobs
        self.assertEqual(first["gaps"], 0)
        calls = self._checkpoint_calls(spy)
        self.assertEqual(
            calls,
            [
                (
                    "rowid=2",
                    f"size={db_size};max_rowid=2;{blob_ids[1]};sha256={blob_ids[1]}",
                ),
                (
                    "rowid=4",
                    f"size={db_size};max_rowid=4;{blob_ids[3]};sha256={blob_ids[3]}",
                ),
            ],
        )
        self._assert_checkpoint_matches(
            self._session_checkpoint(), 4, blob_ids[3], db_size=db_size
        )

        # Append 3 more rows (remainder after periodic flush) and resume cleanly.
        more_ids = self._add_blobs(self.session, 3, start=5)
        new_size = self.session.store.stat().st_size
        with mock.patch.object(
            self.store, "set_checkpoint", wraps=self.store.set_checkpoint
        ) as spy2:
            second = self.run_scan(checkpoint_every=2)
        self.assertNotIn("interrupted", second)
        self.assertFalse(second["failed"])
        self.assertEqual(second["blobs_read"], 3)
        self.assertEqual(second["created"], 3)
        self.assertEqual(second["gaps"], 0)
        calls2 = self._checkpoint_calls(spy2)
        self.assertEqual(
            [loc for loc, _ in calls2],
            ["rowid=6", "rowid=7"],
        )
        self.assertEqual(
            calls2[0][1],
            f"size={new_size};max_rowid=6;{more_ids[1]};sha256={more_ids[1]}",
        )
        self._assert_checkpoint_matches(
            self._session_checkpoint(), 7, more_ids[2], db_size=new_size
        )
        distinct = self.store.db.execute(
            "SELECT COUNT(DISTINCT source_uri || ':' || source_locator) FROM event"
        ).fetchone()[0]
        self.assertEqual(distinct, 10)
        self.assertEqual(self.store.stats()["events"], 10)
        self.assertEqual(self.store.stats()["gaps"], 0)

    def test_limit_checkpoint_matches_last_committed_row_and_resumes(self) -> None:
        self.create_db(self.session)
        blob_ids = self._add_blobs(self.session, 5)
        db_size = self.session.store.stat().st_size

        with mock.patch.object(
            self.store, "set_checkpoint", wraps=self.store.set_checkpoint
        ) as spy:
            partial = adapter.scan_session(
                self.store,
                self.session,
                batch="limit-test",
                limit=3,
                checkpoint_every=2,
            )
        self.assertNotIn("interrupted", partial)
        self.assertFalse(partial["failed"])
        self.assertEqual(partial["blobs_read"], 3)
        self.assertEqual(
            [loc for loc, _ in self._checkpoint_calls(spy)],
            ["rowid=2", "rowid=3"],
        )
        self._assert_checkpoint_matches(
            self._session_checkpoint(), 3, blob_ids[2], db_size=db_size
        )

        resumed = self.run_scan(checkpoint_every=2)
        self.assertFalse(resumed["failed"])
        self.assertEqual(resumed["blobs_read"], 2)
        self.assertEqual(resumed["created"], 2)
        self.assertEqual(resumed["gaps"], 0)
        self._assert_checkpoint_matches(
            self._session_checkpoint(), 5, blob_ids[4], db_size=db_size
        )
        self.assertEqual(self.store.stats()["events"], 8)

    def test_row_one_source_mutated_writes_no_bogus_checkpoint(self) -> None:
        self.create_db(self.session)
        self._add_blobs(self.session, 3)
        real_put_event = self.store.put_event

        def mutate_first_blob(*args, **kwargs):
            if kwargs.get("source_locator", "").startswith("blob:"):
                raise s1.SourceMutated("collision")
            return real_put_event(*args, **kwargs)

        with (
            mock.patch.object(self.store, "put_event", side_effect=mutate_first_blob),
            mock.patch.object(
                self.store, "set_checkpoint", wraps=self.store.set_checkpoint
            ) as spy,
        ):
            result = adapter.scan_session(
                self.store, self.session, batch="mutate-1", checkpoint_every=1
            )
        self.assertTrue(result["failed"])
        self.assertGreaterEqual(result["gaps"], 1)
        self.assertNotIn("interrupted", result)
        self.assertEqual(spy.call_count, 0)
        self.assertIsNone(self._session_checkpoint())

    def test_mid_scan_source_mutated_preserves_earlier_checkpoint(self) -> None:
        self.create_db(self.session)
        blob_ids = self._add_blobs(self.session, 5)
        db_size = self.session.store.stat().st_size
        real_put_event = self.store.put_event

        def mutate_blob_3(*args, **kwargs):
            if kwargs.get("source_seq") == 3:
                raise s1.SourceMutated("collision")
            return real_put_event(*args, **kwargs)

        with (
            mock.patch.object(self.store, "put_event", side_effect=mutate_blob_3),
            mock.patch.object(
                self.store, "set_checkpoint", wraps=self.store.set_checkpoint
            ) as spy,
        ):
            result = adapter.scan_session(
                self.store, self.session, batch="mutate-3", checkpoint_every=2
            )
        self.assertTrue(result["failed"])
        self.assertGreaterEqual(result["gaps"], 1)
        self.assertNotIn("interrupted", result)
        self.assertEqual(
            [loc for loc, _ in self._checkpoint_calls(spy)],
            ["rowid=2"],
        )
        self._assert_checkpoint_matches(
            self._session_checkpoint(), 2, blob_ids[1], db_size=db_size
        )

    def test_sqlite_error_after_periodic_checkpoint_preserves_earlier(self) -> None:
        self.create_db(self.session)
        blob_ids = self._add_blobs(self.session, 5)
        db_size = self.session.store.stat().st_size
        real_put_event = self.store.put_event

        def fail_blob_4(*args, **kwargs):
            if kwargs.get("source_seq") == 4:
                raise sqlite3.OperationalError("simulated read error")
            return real_put_event(*args, **kwargs)

        with (
            mock.patch.object(self.store, "put_event", side_effect=fail_blob_4),
            mock.patch.object(
                self.store, "set_checkpoint", wraps=self.store.set_checkpoint
            ) as spy,
        ):
            result = adapter.scan_session(
                self.store, self.session, batch="err-4", checkpoint_every=2
            )
        self.assertTrue(result["failed"])
        self.assertGreaterEqual(result["gaps"], 1)
        self.assertNotIn("interrupted", result)
        self.assertEqual(
            [loc for loc, _ in self._checkpoint_calls(spy)],
            ["rowid=2"],
        )
        self._assert_checkpoint_matches(
            self._session_checkpoint(), 2, blob_ids[1], db_size=db_size
        )

    def test_should_stop_before_discover_metadata_open_and_final_checkpoint(
        self,
    ) -> None:
        self.create_db(self.session)
        blob_ids = self._add_blobs(self.session, 2)

        with mock.patch.object(
            adapter, "discover_sessions", wraps=adapter.discover_sessions
        ) as disc_spy:
            stopped = self.run_scan(should_stop=lambda: True)
        self.assertEqual(disc_spy.call_count, 0)
        self.assertTrue(stopped["interrupted"])
        self.assertEqual(stopped["sessions"], 0)
        self.assertEqual(stopped["blobs_read"], 0)
        self.assertEqual(stopped["gaps"], 0)

        # Start of scan_session stops before counting sessions or calling _metadata_events.
        with mock.patch.object(
            adapter, "_metadata_events", wraps=adapter._metadata_events
        ) as meta_spy:
            stopped_sess = adapter.scan_session(
                self.store, self.session, batch="stop-start", should_stop=lambda: True
            )
        self.assertEqual(meta_spy.call_count, 0)
        self.assertTrue(stopped_sess["interrupted"])
        self.assertEqual(stopped_sess["sessions"], 0)
        self.assertEqual(stopped_sess["created"], 0)

        # Stopping right after _metadata_events skips opening store.db for blobs.
        stop_after_meta = False
        calls_after_meta = 0
        real_meta = adapter._metadata_events

        def meta_then_stop(*args, **kwargs):
            nonlocal stop_after_meta, calls_after_meta
            out = real_meta(*args, **kwargs)
            calls_after_meta = open_spy.call_count
            stop_after_meta = True
            return out

        with (
            mock.patch.object(
                adapter, "open_store_readonly", wraps=adapter.open_store_readonly
            ) as open_spy,
            mock.patch.object(adapter, "_metadata_events", side_effect=meta_then_stop),
        ):
            stopped_before_open = adapter.scan_session(
                self.store,
                self.session,
                batch="stop-meta",
                should_stop=lambda: stop_after_meta,
            )
        self.assertEqual(open_spy.call_count, calls_after_meta)
        self.assertTrue(stopped_before_open["interrupted"])
        self.assertEqual(stopped_before_open["sessions"], 1)
        self.assertEqual(stopped_before_open["blobs_read"], 0)
        self.assertIsNone(self._session_checkpoint())

        # Stopping on last row before final checkpoint flushes unsaved rows exactly once.
        stop_after_last = False
        real_put_event = self.store.put_event

        def put_then_stop_on_2(*args, **kwargs):
            nonlocal stop_after_last
            out = real_put_event(*args, **kwargs)
            if kwargs.get("source_seq") == 2:
                stop_after_last = True
            return out

        with (
            mock.patch.object(self.store, "put_event", side_effect=put_then_stop_on_2),
            mock.patch.object(
                self.store, "set_checkpoint", wraps=self.store.set_checkpoint
            ) as spy,
        ):
            stopped_final = adapter.scan_session(
                self.store,
                self.session,
                batch="stop-final",
                checkpoint_every=10,
                should_stop=lambda: stop_after_last,
            )
        self.assertTrue(stopped_final["interrupted"])
        self.assertFalse(stopped_final["failed"])
        self.assertEqual([loc for loc, _ in self._checkpoint_calls(spy)], ["rowid=2"])
        self._assert_checkpoint_matches(self._session_checkpoint(), 2, blob_ids[1])

    def test_should_stop_mid_session_flushes_skips_gap_sweep_and_resumes(self) -> None:
        self.create_db(self.session)
        blob_ids = self._add_blobs(self.session, 6)
        db_size = self.session.store.stat().st_size
        second_id = str(uuid.uuid4())
        second = self.make_session(self.acp, second_id, "acp-sessions")
        self.create_db(second)
        second_ids = self._add_blobs(second, 2)

        ghost_uri = adapter.source_uri(str(uuid.uuid4()))
        self.store.set_checkpoint(
            adapter.PRODUCER,
            ghost_uri,
            source_fingerprint="size=10;max_rowid=1;abc;sha256=abc",
            committed_locator="rowid=1",
            adapter_version=adapter.ADAPTER_VERSION,
        )

        def stop_after_three_blobs() -> bool:
            return (
                self.store.db.execute(
                    "SELECT COUNT(*) FROM event WHERE source_uri=? AND source_seq IS NOT NULL",
                    (adapter.source_uri(self.session.key),),
                ).fetchone()[0]
                >= 3
            )

        interrupted = self.run_scan(
            checkpoint_every=10, should_stop=stop_after_three_blobs
        )
        self.assertTrue(interrupted["interrupted"])
        self.assertFalse(interrupted["failed"])
        self.assertEqual(interrupted["sessions"], 1)
        self.assertEqual(interrupted["blobs_read"], 3)
        self.assertEqual(interrupted["created"], 6)  # 3 meta + 3 blobs
        self.assertEqual(interrupted["gaps"], 0)
        self.assertEqual(self.store.stats()["gaps"], 0)
        self._assert_checkpoint_matches(
            self._session_checkpoint(), 3, blob_ids[2], db_size=db_size
        )
        self.assertIsNone(self._session_checkpoint(second))

        # Remove ghost checkpoint and resume to verify duplicate-free, gap-free finish.
        self.store.db.execute(
            "DELETE FROM ingest_checkpoint WHERE source_uri=?", (ghost_uri,)
        )
        self.store.db.commit()
        resumed = self.run_scan(checkpoint_every=10)
        self.assertNotIn("interrupted", resumed)
        self.assertFalse(resumed["failed"])
        self.assertEqual(resumed["sessions"], 2)
        self.assertEqual(resumed["blobs_read"], 5)  # 3 left in session 1 + 2 in session 2
        self.assertEqual(resumed["created"], 8)  # 3 blobs + (3 meta + 2 blobs)
        self.assertEqual(resumed["gaps"], 0)
        self._assert_checkpoint_matches(
            self._session_checkpoint(), 6, blob_ids[5], db_size=db_size
        )
        self._assert_checkpoint_matches(
            self._session_checkpoint(second), 2, second_ids[1]
        )
        self.assertEqual(self.store.stats()["events"], 14)

    def test_should_stop_between_sessions_and_exact_multiple_no_duplicate(self) -> None:
        self.create_db(self.session)
        blob_ids = self._add_blobs(self.session, 4)
        second = self.make_session(self.acp, str(uuid.uuid4()), "acp-sessions")
        self.create_db(second)
        self._add_blobs(second, 2)
        ghost_uri = adapter.source_uri(str(uuid.uuid4()))
        self.store.set_checkpoint(
            adapter.PRODUCER,
            ghost_uri,
            source_fingerprint="size=10;max_rowid=1;abc;sha256=abc",
            committed_locator="rowid=1",
            adapter_version=adapter.ADAPTER_VERSION,
        )

        # Stopping right after blob 2 with checkpoint_every=2 emits only one rowid=2 flush.
        def stop_at_two() -> bool:
            return (
                self.store.db.execute(
                    "SELECT COUNT(*) FROM event WHERE source_uri=? AND source_seq IS NOT NULL",
                    (adapter.source_uri(self.session.key),),
                ).fetchone()[0]
                >= 2
            )

        with mock.patch.object(
            self.store, "set_checkpoint", wraps=self.store.set_checkpoint
        ) as spy:
            stopped = self.run_scan(checkpoint_every=2, should_stop=stop_at_two)
        self.assertTrue(stopped["interrupted"])
        self.assertEqual([loc for loc, _ in self._checkpoint_calls(spy)], ["rowid=2"])
        self._assert_checkpoint_matches(self._session_checkpoint(), 2, blob_ids[1])

        # Stopping between sessions skips second session and ghost gap sweep.
        stop_after_first = False
        real_scan_session = adapter.scan_session

        def one_session_then_stop(*args, **kwargs):
            nonlocal stop_after_first
            out = real_scan_session(*args, **kwargs)
            stop_after_first = True
            return out

        with mock.patch.object(
            adapter, "scan_session", side_effect=one_session_then_stop
        ):
            between = self.run_scan(should_stop=lambda: stop_after_first)
        self.assertTrue(between["interrupted"])
        self.assertFalse(between["failed"])
        self.assertEqual(between["sessions"], 1)
        self.assertEqual(between["gaps"], 0)
        self.assertIsNone(self._session_checkpoint(second))

    def test_dry_run_writes_zero_checkpoints(self) -> None:
        self.create_db(self.session)
        self._add_blobs(self.session, 4)
        with mock.patch.object(
            self.store, "set_checkpoint", wraps=self.store.set_checkpoint
        ) as spy:
            result = self.run_scan(dry_run=True, checkpoint_every=1)
        self.assertNotIn("interrupted", result)
        self.assertFalse(result["failed"])
        self.assertEqual(result["blobs_read"], 4)
        self.assertEqual(result["created"], 0)
        self.assertEqual(spy.call_count, 0)
        self.assertEqual(self.store.stats()["events"], 0)
        self.assertIsNone(self._session_checkpoint())

    def test_invalid_checkpoint_every_rejected_in_api_and_cli(self) -> None:
        self.create_db(self.session)
        for bad in (0, -1, True, False):
            with (
                self.subTest(func="scan", checkpoint_every=bad),
                self.assertRaises(ValueError),
            ):
                self.run_scan(checkpoint_every=bad)
            with (
                self.subTest(func="scan_session", checkpoint_every=bad),
                self.assertRaises(ValueError),
            ):
                adapter.scan_session(
                    self.store,
                    self.session,
                    batch="bad",
                    checkpoint_every=bad,
                )

        never_db = self.root / "never.sqlite3"
        never_cas = self.root / "never-cas"
        prev_handler = signal.getsignal(signal.SIGTERM)
        for bad in ("0", "-1", "abc", "True"):
            stderr = StringIO()
            with redirect_stderr(stderr), self.assertRaises(SystemExit) as ctx:
                adapter.main(
                    [
                        "--db",
                        str(never_db),
                        "--cas",
                        str(never_cas),
                        "--chats",
                        str(self.chats),
                        "--acp-sessions",
                        str(self.acp),
                        "--config-chats",
                        str(self.config),
                        "scan",
                        "--checkpoint-every",
                        bad,
                    ]
                )
            self.assertEqual(ctx.exception.code, 2)
            self.assertIn("--checkpoint-every", stderr.getvalue())
        self.assertFalse(never_db.exists())
        self.assertFalse(never_cas.exists())
        self.assertIs(signal.getsignal(signal.SIGTERM), prev_handler)

    def test_main_sigterm_before_store_open_returns_143_and_restores_handler(
        self,
    ) -> None:
        self.create_db(self.session)
        self._add_blobs(self.session, 2)
        args = [
            "--db",
            str(self.root / "sig.sqlite3"),
            "--cas",
            str(self.root / "sig-cas"),
            "--chats",
            str(self.chats),
            "--acp-sessions",
            str(self.acp),
            "--config-chats",
            str(self.config),
            "scan",
            "--checkpoint-every",
            "1",
        ]
        prev_handler = signal.getsignal(signal.SIGTERM)
        real_store = adapter.EvidenceStore

        def store_after_sigterm(*s_args, **s_kwargs):
            os.kill(os.getpid(), signal.SIGTERM)
            return real_store(*s_args, **s_kwargs)

        stdout = StringIO()
        with (
            mock.patch.object(
                adapter, "EvidenceStore", side_effect=store_after_sigterm
            ),
            redirect_stdout(stdout),
        ):
            rc = adapter.main(args)
        self.assertEqual(rc, adapter.SIGTERM_EXIT_CODE)
        self.assertEqual(rc, 143)
        payload = json.loads(stdout.getvalue())
        self.assertTrue(payload["interrupted"])
        self.assertEqual(payload["sessions"], 0)
        self.assertEqual(payload["blobs_read"], 0)
        self.assertEqual(payload["gaps"], 0)
        self.assertIs(signal.getsignal(signal.SIGTERM), prev_handler)

        def store_fails_after_sigterm(*_s_args, **_s_kwargs):
            os.kill(os.getpid(), signal.SIGTERM)
            raise sqlite3.OperationalError("store open failed")

        with (
            mock.patch.object(
                adapter, "EvidenceStore", side_effect=store_fails_after_sigterm
            ),
            self.assertRaises(sqlite3.OperationalError),
        ):
            adapter.main(args)
        self.assertIs(signal.getsignal(signal.SIGTERM), prev_handler)

        # Normal run omits interrupted key and returns 0.
        stdout_ok = StringIO()
        with redirect_stdout(stdout_ok):
            rc_ok = adapter.main(args)
        self.assertEqual(rc_ok, 0)
        ok_payload = json.loads(stdout_ok.getvalue())
        self.assertNotIn("interrupted", ok_payload)
        self.assertEqual(ok_payload["blobs_read"], 2)
        self.assertIs(signal.getsignal(signal.SIGTERM), prev_handler)

    def test_live_subprocess_sigterm_flushes_progress_and_resumes(self) -> None:
        self.create_db(self.session)
        blob_ids = self._add_blobs(self.session, 6)
        db_size = self.session.store.stat().st_size
        second = self.make_session(self.acp, str(uuid.uuid4()), "acp-sessions")
        self.create_db(second)
        second_ids = self._add_blobs(second, 2)

        ghost_uri = adapter.source_uri(str(uuid.uuid4()))
        self.store.set_checkpoint(
            adapter.PRODUCER,
            ghost_uri,
            source_fingerprint="size=10;max_rowid=1;abc;sha256=abc",
            committed_locator="rowid=1",
            adapter_version=adapter.ADAPTER_VERSION,
        )

        ready_fifo = self.root / "ready.fifo"
        gate_fifo = self.root / "gate.fifo"
        after_gate = self.root / "after-gate"
        os.mkfifo(ready_fifo)
        os.mkfifo(gate_fifo)

        harness = self.root / "sigterm_harness.py"
        harness.write_text(
            "import os\n"
            "import subprocess\n"
            "import sys\n"
            "\n"
            "sys.path.insert(0, sys.argv[1])\n"
            "import s1_cursor_cli\n"
            "\n"
            "ready_fifo = os.environ['READY_FIFO']\n"
            "gate_fifo = os.environ['GATE_FIFO']\n"
            "after_gate = os.environ['AFTER_GATE_FILE']\n"
            "gate_seq = int(os.environ['GATE_SEQ'])\n"
            "base_store = s1_cursor_cli.EvidenceStore\n"
            "\n"
            "class GatedStore(base_store):\n"
            "    def __init__(self, *args, **kwargs):\n"
            "        self._gate_event_id = None\n"
            "        super().__init__(*args, **kwargs)\n"
            "\n"
            "    def put_event(self, *args, **kwargs):\n"
            "        event_id, created = super().put_event(*args, **kwargs)\n"
            "        if kwargs.get('source_seq') == gate_seq:\n"
            "            self._gate_event_id = event_id\n"
            "        return event_id, created\n"
            "\n"
            "    def assign_conversation(self, event_id, *args, **kwargs):\n"
            "        super().assign_conversation(event_id, *args, **kwargs)\n"
            "        if event_id == self._gate_event_id:\n"
            "            subprocess.run(\n"
            "                [\n"
            "                    '/bin/sh',\n"
            "                    '-c',\n"
            "                    'printf \"R\" > \"$1\"; IFS= read -r _ < \"$2\"; "
            "printf \"after\\n\" > \"$3\"',\n"
            "                    '_',\n"
            "                    ready_fifo,\n"
            "                    gate_fifo,\n"
            "                    after_gate,\n"
            "                ],\n"
            "                check=False,\n"
            "            )\n"
            "\n"
            "s1_cursor_cli.EvidenceStore = GatedStore\n"
            "raise SystemExit(s1_cursor_cli.main(sys.argv[2:]))\n",
            encoding="utf-8",
        )

        bin_dir = Path(__file__).resolve().parent.parent / "bin"
        script = bin_dir / "s1_cursor_cli.py"
        scan_args = [
            "--db",
            str(self.root / "s1.sqlite3"),
            "--cas",
            str(self.root / "cas"),
            "--chats",
            str(self.chats),
            "--acp-sessions",
            str(self.acp),
            "--config-chats",
            str(self.config),
            "scan",
            "--checkpoint-every",
            "2",
        ]
        cmd = [sys.executable, "-I", str(harness), str(bin_dir), *scan_args]
        env = dict(
            os.environ,
            READY_FIFO=str(ready_fifo),
            GATE_FIFO=str(gate_fifo),
            AFTER_GATE_FILE=str(after_gate),
            GATE_SEQ="5",
        )

        ready_fd: int | None = None
        gate_fd: int | None = None
        proc: subprocess.Popen[str] | None = None
        try:
            ready_fd = os.open(ready_fifo, os.O_RDWR | os.O_NONBLOCK)
            gate_fd = os.open(gate_fifo, os.O_RDWR | os.O_NONBLOCK)
            proc = subprocess.Popen(
                cmd,
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                start_new_session=True,
            )
            deadline = time.monotonic() + 20
            ready = False
            while time.monotonic() < deadline:
                readable, _, _ = select.select([ready_fd], [], [], 0.5)
                if readable:
                    self.assertEqual(os.read(ready_fd, 1), b"R")
                    ready = True
                    break
                if proc.poll() is not None:
                    _, stderr = proc.communicate()
                    self.fail(
                        f"s1_cursor_cli harness exited early rc={proc.returncode}: {stderr}"
                    )
            self.assertTrue(ready, "gate never reached blob 5")
            proc.send_signal(signal.SIGTERM)
            os.write(gate_fd, b"G\n")
            stdout, stderr = proc.communicate(timeout=20)
        finally:
            try:
                if proc is not None and proc.returncode is None:
                    try:
                        os.killpg(proc.pid, signal.SIGKILL)
                    except (ProcessLookupError, PermissionError):
                        pass
                    proc.communicate(timeout=5)
            finally:
                if ready_fd is not None:
                    os.close(ready_fd)
                if gate_fd is not None:
                    os.close(gate_fd)

        self.assertEqual(proc.returncode, 143, stderr)
        self.assertEqual(stderr, "")
        self.assertTrue(after_gate.exists())
        payload = json.loads(stdout)
        self.assertTrue(payload["interrupted"])
        self.assertEqual(payload["sessions"], 1)
        self.assertEqual(payload["blobs_read"], 5)
        self.assertEqual(payload["created"], 8)  # 3 meta + 5 blobs
        self.assertEqual(payload["gaps"], 0)
        self._assert_checkpoint_matches(
            self._session_checkpoint(), 5, blob_ids[4], db_size=db_size
        )
        self.assertIsNone(self._session_checkpoint(second))
        self.assertEqual(self.store.stats()["events"], 8)
        self.assertEqual(self.store.stats()["gaps"], 0)

        resume = subprocess.run(
            [sys.executable, "-I", str(script), *scan_args],
            capture_output=True,
            text=True,
            check=False,
            timeout=20,
        )
        self.assertEqual(resume.returncode, 1, resume.stderr)
        resumed_payload = json.loads(resume.stdout)
        self.assertNotIn("interrupted", resumed_payload)
        self.assertEqual(resumed_payload["sessions"], 2)
        self.assertEqual(resumed_payload["blobs_read"], 3)  # 1 left in s1 + 2 in s2
        self.assertEqual(resumed_payload["created"], 6)  # 1 blob + (3 meta + 2 blobs)
        self.assertEqual(resumed_payload["gaps"], 1)  # ghost checkpoint now swept
        self._assert_checkpoint_matches(
            self._session_checkpoint(), 6, blob_ids[5], db_size=db_size
        )
        self._assert_checkpoint_matches(
            self._session_checkpoint(second), 2, second_ids[1]
        )
        self.assertEqual(self.store.stats()["events"], 14)
        distinct = self.store.db.execute(
            "SELECT COUNT(DISTINCT source_uri || ':' || source_locator) FROM event"
        ).fetchone()[0]
        self.assertEqual(distinct, 14)

    def test_concurrent_append_final_checkpoint_matches_last_read_blob(self) -> None:
        real_open = adapter.open_store_readonly

        def _run_case(checkpoint_every: int) -> None:
            target = self.make_session(self.acp, str(uuid.uuid4()), "acp-sessions")
            self.create_db(target)
            initial_ids = self._add_blobs(target, 2)
            initial_size = target.store.stat().st_size
            saw_max_query = False
            appended_id: str | None = None

            class _AppendingConnection:
                def __init__(self, real_con: sqlite3.Connection) -> None:
                    self._real_con = real_con

                def execute(self, sql: str, *args, **kwargs):
                    nonlocal saw_max_query, appended_id
                    if "MAX(rowid)" in sql:
                        saw_max_query = True
                    elif (
                        appended_id is None
                        and sql.startswith("SELECT rowid,id,data FROM blobs")
                    ):
                        appended_id = self._append_row()
                    return self._real_con.execute(sql, *args, **kwargs)

                def _append_row(self) -> str:
                    return outer._add_blobs(target, 1, start=3)[0]

            outer = self

            @contextmanager
            def _open_with_concurrent_append(sess: adapter.Session):
                with real_open(sess) as con:
                    yield _AppendingConnection(con) if sess == target else con

            with (
                mock.patch.object(
                    adapter,
                    "open_store_readonly",
                    side_effect=_open_with_concurrent_append,
                ),
                mock.patch.object(
                    self.store, "set_checkpoint", wraps=self.store.set_checkpoint
                ) as spy,
            ):
                first = adapter.scan_session(
                    self.store,
                    target,
                    batch=f"concurrent-{checkpoint_every}",
                    checkpoint_every=checkpoint_every,
                )

            self.assertTrue(saw_max_query)
            self.assertIsNotNone(appended_id)
            assert appended_id is not None
            self.assertNotEqual(appended_id, initial_ids[1])
            self.assertNotIn("interrupted", first)
            self.assertFalse(first["failed"])
            self.assertEqual(first["blobs_read"], 3)
            self.assertEqual(first["created"], 6)
            self.assertEqual(first["gaps"], 0)
            expected_fp = (
                f"size={initial_size};max_rowid=3;{appended_id};sha256={appended_id}"
            )
            self.assertEqual(
                self._checkpoint_calls(spy, target),
                [("rowid=3", expected_fp)],
            )
            self._assert_checkpoint_matches(
                self._session_checkpoint(target),
                3,
                appended_id,
                db_size=initial_size,
            )

            resumed = adapter.scan_session(
                self.store,
                target,
                batch=f"concurrent-resume-{checkpoint_every}",
                checkpoint_every=checkpoint_every,
            )
            self.assertNotIn("interrupted", resumed)
            self.assertFalse(resumed["failed"])
            self.assertEqual(resumed["gaps"], 0)
            self.assertEqual(resumed["blobs_read"], 0)
            self.assertEqual(resumed["created"], 0)
            self.assertEqual(self.store.stats()["gaps"], 0)
            self._assert_checkpoint_matches(
                self._session_checkpoint(target), 3, appended_id
            )

        for checkpoint_every in (10, 3):
            with self.subTest(checkpoint_every=checkpoint_every):
                _run_case(checkpoint_every)


if __name__ == "__main__":
    unittest.main()
