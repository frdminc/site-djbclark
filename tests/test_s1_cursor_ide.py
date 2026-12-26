"""Synthetic Cursor IDE state.vscdb adapter tests; no real transcript text."""

from __future__ import annotations

import contextlib
import io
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
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "bin"))

import s1_cursor_ide as adapter
import s1_evidence as s1
import s1_search

TABLE_SCHEMA = (
    "CREATE TABLE cursorDiskKV (key TEXT UNIQUE ON CONFLICT REPLACE, value BLOB)",
    "CREATE TABLE ItemTable (key TEXT UNIQUE ON CONFLICT REPLACE, value BLOB)",
    "CREATE TABLE composerHeaders (key TEXT UNIQUE ON CONFLICT REPLACE, value BLOB)",
)


class CursorIdeTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.store = s1.EvidenceStore(self.root / "s1.sqlite3", self.root / "cas")
        self.profile_root = self.root / "profiles"
        self.workspace_root = self.root / "workspaceStorage"
        self.profile_root.mkdir()
        self.workspace_root.mkdir()
        self.workspace_id = "workspace-fixture"
        self.workspace_dir = self.workspace_root / self.workspace_id
        self.workspace_dir.mkdir()
        self.db_path = self.workspace_dir / "state.vscdb"
        self.workspace_json = self.workspace_dir / "workspace.json"
        self.workspace_json.write_text(
            '{"folder":"/synthetic/project"}', encoding="utf-8"
        )
        self.create_db(self.db_path)
        self.source = adapter.DatabaseSource(
            "workspace", self.workspace_id, self.db_path, self.workspace_json
        )
        self.roots = {
            "global": self.root / "global" / "state.vscdb",
            "profile": self.profile_root,
            "workspace": self.workspace_root,
        }

    def tearDown(self) -> None:
        writer = getattr(self, "_wal_writer", None)
        if writer is not None:
            writer.close()
        self.store.close()
        self.temporary.cleanup()

    def create_db(self, path: Path, *, wal: bool = False) -> None:
        con = sqlite3.connect(path)
        if wal:
            con.execute("PRAGMA journal_mode=WAL")
            con.execute("PRAGMA wal_autocheckpoint=0")
        for statement in TABLE_SCHEMA:
            con.execute(statement)
        con.executemany(
            "INSERT INTO cursorDiskKV(key,value) VALUES(?,?)",
            [
                ("agentKv:blob:fixture", b"\x0a\x1dsynthetic binary response"),
                (
                    "bubbleId:fixture",
                    json.dumps(
                        {
                            "bubble": {
                                "text": "synthetic assistant response",
                                "tool": {"args": "synthetic command arguments"},
                            }
                        }
                    ),
                ),
                ("composerData:fixture", '{"prompt":"synthetic composer prompt"}'),
                ("checkpointId:fixture", b'{"result":"synthetic checkpoint result"}'),
                ("composer.content.fixture", "PLANTED_UNVERIFIED_COMPOSER_CONTENT"),
                ("composerDraft:fixture", '{"text":"synthetic draft prompt"}'),
                ("bubbleId:null-fixture", None),
                ("cursorAuth/accessToken", "PLANTED_CURSOR_AUTH_ACCESS_TOKEN"),
                ("some-secret-marker", "PLANTED_SECRET_VALUE"),
                ("unknownPrefix:fixture", "PLANTED_UNKNOWN_PREFIX_VALUE"),
            ],
        )
        con.executemany(
            "INSERT INTO ItemTable(key,value) VALUES(?,?)",
            [
                ("aiService.prompts", '[{"text":"synthetic recent prompt"}]'),
                (
                    "aiService.generations",
                    '[{"textDescription":"synthetic generated result"}]',
                ),
                ("cursorAuth/refreshToken", "PLANTED_ITEM_AUTH_REFRESH"),
                ("extension.secret.value", "PLANTED_ITEM_SECRET_VALUE"),
                ("unknownChatLikeKey", "PLANTED_ITEM_UNKNOWN_VALUE"),
            ],
        )
        con.commit()
        if wal:
            self._wal_writer = con
        else:
            con.close()

    def scan(self, **kwargs):
        return adapter.scan_source(
            self.store,
            self.source,
            batch="synthetic-cursor-test",
            **kwargs,
        )


class TestCursorIdeIngest(CursorIdeTestCase):
    def test_typed_round_trip_search_projection_and_allow_lists(self) -> None:
        result = self.scan()
        self.assertEqual(result["created"], 9)  # eight rows plus workspace.json
        events = self.store.db.execute(
            "SELECT event_id, source_locator FROM event WHERE producer=? ORDER BY ingest_lsn",
            (adapter.PRODUCER,),
        ).fetchall()
        self.assertEqual(len(events), 9)
        decoded_by_key = {}
        for event in events:
            raw = self.store.raw_for(event["event_id"])
            if event["source_locator"].startswith("file:"):
                self.assertEqual(raw, self.workspace_json.read_bytes())
                continue
            db_kind, table, key, value = adapter.decode_row(raw)
            self.assertEqual(db_kind, "workspace:workspace-fixture")
            decoded_by_key[key] = (table, value, raw)
        self.assertEqual(
            decoded_by_key["bubbleId:fixture"][1],
            '{"bubble": {"text": "synthetic assistant response", "tool": {"args": "synthetic command arguments"}}}',
        )
        self.assertEqual(
            decoded_by_key["agentKv:blob:fixture"][1],
            b"\x0a\x1dsynthetic binary response",
        )
        self.assertIsNone(decoded_by_key["bubbleId:null-fixture"][1])
        self.assertIn(
            "synthetic assistant response",
            s1_search.project(decoded_by_key["bubbleId:fixture"][2]),
        )
        self.assertIn(
            "synthetic generated result",
            s1_search.project(decoded_by_key["aiService.generations"][2]),
        )
        self.assertFalse(
            any(
                "PLANTED" in self.store.raw_for(row[0]).decode("utf-8", "ignore")
                for row in self.store.db.execute(
                    "SELECT event_id FROM event WHERE producer=?",
                    (adapter.PRODUCER,),
                )
            )
        )

    def test_unchanged_rescan_is_noop_and_mutation_keeps_old_event(self) -> None:
        first = self.scan()
        event_count = self.store.stats()["events"]
        second = self.scan()
        self.assertGreater(first["created"], 0)
        self.assertEqual(second["created"], 0)
        self.assertEqual(self.store.stats()["events"], event_count)
        con = sqlite3.connect(self.db_path)
        try:
            con.execute(
                "UPDATE cursorDiskKV SET value=? WHERE key=?",
                ('{"text":"synthetic revised bubble"}', "bubbleId:fixture"),
            )
            con.commit()
        finally:
            con.close()
        changed = self.scan()
        self.assertEqual(changed["created"], 1)
        rows = []
        for row in self.store.db.execute(
            "SELECT event_id, event_type FROM event WHERE producer=? ORDER BY ingest_lsn",
            (adapter.PRODUCER,),
        ):
            if (
                row[1] == "cursorDiskKV.row"
                and adapter.decode_row(self.store.raw_for(row[0]))[2]
                == "bubbleId:fixture"
            ):
                rows.append(row)
        self.assertEqual(len(rows), 2)
        values = [adapter.decode_row(self.store.raw_for(row[0]))[3] for row in rows]
        self.assertIn("synthetic assistant response", values[0])
        self.assertEqual(values[1], '{"text":"synthetic revised bubble"}')

    def test_wal_resident_rows_are_visible(self) -> None:
        wal_path = self.root / "wal" / "state.vscdb"
        wal_path.parent.mkdir()
        self.create_db(wal_path, wal=True)
        source = adapter.DatabaseSource("workspace", "wal-fixture", wal_path)
        self.assertTrue(wal_path.with_name("state.vscdb-wal").exists())
        with adapter.open_database_readonly(source) as reader:
            count = reader.execute("SELECT COUNT(*) FROM cursorDiskKV").fetchone()[0]
        self.assertEqual(count, 10)
        result = adapter.scan_source(self.store, source, batch="wal-test")
        self.assertGreater(result["created"], 0)

    def test_aged_unchanged_database_skips_sqlite_and_checks_workspace_json(
        self,
    ) -> None:
        old = time.time_ns() - adapter.agy.RACY_WINDOW_NS - 1_000_000_000
        os.utime(self.db_path, ns=(old, old))
        self.assertGreater(self.scan()["created"], 0)
        self.workspace_json.write_text('{"folder":"/synthetic/changed"}')
        with mock.patch.object(
            sqlite3, "connect", side_effect=AssertionError("SQLite opened")
        ):
            result = self.scan()
        self.assertEqual(result["rows_read"], 0)
        self.assertEqual(result["created"], 1)
        self.assertEqual(result["failed"], 0)

    def test_missing_checkpointed_database_only_fails_when_gap_is_new(self) -> None:
        self.scan()
        self.db_path.unlink()
        first = adapter.scan(self.store, roots=self.roots)
        second = adapter.scan(self.store, roots=self.roots)
        self.assertEqual((first["failed"], first["gaps"]), (1, 1))
        self.assertEqual((second["failed"], second["gaps"]), (0, 0))

    def test_dry_run_writes_no_events_gaps_or_checkpoints(self) -> None:
        before = (
            self.store.stats()["events"],
            self.store.stats()["gaps"],
            self.store.db.execute("SELECT COUNT(*) FROM ingest_checkpoint").fetchone()[
                0
            ],
        )
        result = self.scan(dry_run=True)
        after = (
            self.store.stats()["events"],
            self.store.stats()["gaps"],
            self.store.db.execute("SELECT COUNT(*) FROM ingest_checkpoint").fetchone()[
                0
            ],
        )
        self.assertEqual(result["created"], 0)
        self.assertEqual(after, before)

    def test_corrupt_database_records_gap(self) -> None:
        self.db_path.write_bytes(b"synthetic corrupt sqlite")
        result = self.scan()
        self.assertEqual(result["failed"], 1)
        self.assertGreaterEqual(result["gaps"], 1)
        self.assertGreaterEqual(self.store.stats()["gaps"], 1)

    def test_shrink_records_gap_without_deleting_old_evidence(self) -> None:
        self.scan()
        before = self.store.stats()["events"]
        con = sqlite3.connect(self.db_path)
        try:
            con.execute("DELETE FROM cursorDiskKV WHERE key=?", ("bubbleId:fixture",))
            con.commit()
        finally:
            con.close()
        result = self.scan()
        self.assertGreaterEqual(result["gaps"], 1)
        self.assertEqual(self.store.stats()["events"], before)

    def test_deleting_an_excluded_key_name_is_still_a_source_shrink_gap(self) -> None:
        self.scan()
        before = self.store.stats()["events"]
        con = sqlite3.connect(self.db_path)
        try:
            con.execute(
                "DELETE FROM cursorDiskKV WHERE key=?", ("unknownPrefix:fixture",)
            )
            con.commit()
        finally:
            con.close()
        result = self.scan()
        self.assertGreaterEqual(result["gaps"], 1)
        self.assertEqual(result["created"], 0)
        self.assertEqual(self.store.stats()["events"], before)

    def test_value_selects_never_include_blocked_key_names(self) -> None:
        statements: list[str] = []
        original = adapter._readonly_connection

        def traced(path: Path) -> sqlite3.Connection:
            con = original(path)
            con.set_trace_callback(statements.append)
            return con

        with mock.patch.object(adapter, "_readonly_connection", traced):
            self.scan()
        value_selects = [
            statement for statement in statements if "CAST(value AS BLOB)" in statement
        ]
        self.assertTrue(value_selects)
        text = "\n".join(value_selects)
        for blocked in (
            "cursorAuth/accessToken",
            "some-secret-marker",
            "unknownPrefix:fixture",
            "cursorAuth/refreshToken",
            "extension.secret.value",
            "unknownChatLikeKey",
            "composer.content.fixture",
        ):
            self.assertNotIn(blocked, text)

    def test_allowed_value_queries_are_chunked_under_sqlite_bind_limits(self) -> None:
        with mock.patch.object(adapter, "KEY_QUERY_BATCH", 2):
            result = self.scan()
        self.assertEqual(result["created"], 9)
        self.assertEqual(result["rows_read"], 8)

    def test_large_blob_round_trips_and_stays_out_of_search_projection(self) -> None:
        payload = b"L" * (2 * 1024 * 1024)
        con = sqlite3.connect(":memory:")
        con.execute("CREATE TABLE sample(key TEXT, value BLOB)")
        con.execute("INSERT INTO sample VALUES(?,?)", ("agentKv:blob:large", payload))
        con.row_factory = sqlite3.Row
        row = con.execute(
            "SELECT CAST(key AS BLOB) key_bytes,typeof(value) value_type,CAST(value AS BLOB) value_bytes FROM sample"
        ).fetchone()
        encoded = adapter.encode_row(
            "workspace:large",
            "cursorDiskKV",
            row["key_bytes"],
            row["value_type"],
            row["value_bytes"],
            "",
        )
        con.close()
        self.assertEqual(adapter.decode_row(encoded)[3], payload)
        self.assertEqual(s1_search.project(encoded), "")
        self.assertGreater(len(encoded), len(payload))


class TestCursorIdeProjectionAndDiscovery(unittest.TestCase):
    def test_json_walk_extracts_chat_tool_and_code_text_without_hash_noise(
        self,
    ) -> None:
        value = {
            "prompt": "synthetic user prompt",
            "response": "synthetic assistant response",
            "toolCall": {
                "args": "synthetic tool arguments",
                "result": "synthetic tool result",
            },
            "codeBlock": "print('synthetic code block')",
            "contentHash": "a" * 64,
            "binary": "A" * 80 + "9",
        }
        projection, kind = adapter.extract_search_text(
            "text", json.dumps(value).encode("utf-8")
        )
        self.assertEqual(kind, "json")
        for text in (
            "synthetic user prompt",
            "synthetic assistant response",
            "synthetic tool arguments",
            "synthetic tool result",
            "synthetic code block",
        ):
            self.assertIn(text, projection)
        self.assertNotIn("a" * 64, projection)
        self.assertNotIn("A" * 80, projection)

    def test_prefix_and_item_key_allow_lists_are_explicit(self) -> None:
        for prefix in adapter.CURSOR_KV_PREFIXES:
            self.assertTrue(adapter._allowed_key("cursorDiskKV", prefix + "fixture"))
        for key in (
            "cursorAuth/accessToken",
            "sample.secret",
            "unknownPrefix:chat",
            "composer.content.unverified",
        ):
            self.assertFalse(adapter._allowed_key("cursorDiskKV", key))
        self.assertTrue(adapter._allowed_key("ItemTable", "aiService.prompts"))
        self.assertTrue(adapter._allowed_key("ItemTable", "aiService.generations"))
        for key in (
            "cursorAuth/accessToken",
            "composer.secret",
            "some.chat.history",
            "unknownPrefix",
        ):
            self.assertFalse(adapter._allowed_key("ItemTable", key))

    def test_discovery_only_finds_three_documented_store_shapes(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            global_db = root / "global" / "state.vscdb"
            global_db.parent.mkdir()
            global_db.touch()
            profiles = root / "profiles"
            profile_dir = profiles / "profile-1"
            (profile_dir / "globalStorage").mkdir(parents=True)
            profile_db = profile_dir / "globalStorage" / "state.vscdb"
            profile_db.touch()
            workspaces = root / "workspaces"
            workspace_dir = workspaces / "abc123"
            workspace_dir.mkdir(parents=True)
            workspace_db = workspace_dir / "state.vscdb"
            workspace_db.touch()
            (workspace_dir / "workspace.json").write_text("{}", encoding="utf-8")
            (workspace_dir / "state.vscdb.backup").touch()
            roots = {"global": global_db, "profile": profiles, "workspace": workspaces}
            sources = adapter.discover_sources(roots)
            self.assertEqual(
                [s.kind for s in sources], ["global", "profile", "workspace"]
            )
            self.assertEqual(
                sources[-1].workspace_json, workspace_dir / "workspace.json"
            )


class TestCursorIdeCheckpointingAndSigterm(CursorIdeTestCase):
    def _table_checkpoint(self, table: str = "cursorDiskKV", source=None):
        target = self.source if source is None else source
        return self.store.checkpoint(
            adapter.PRODUCER, adapter._table_checkpoint_uri(target, table)
        )

    def _stat_checkpoint(self, source=None):
        target = self.source if source is None else source
        return self.store.checkpoint(adapter.PRODUCER, target.source_uri + "#db")

    def _add_workspace(self, workspace_id: str) -> adapter.DatabaseSource:
        workspace_dir = self.workspace_root / workspace_id
        workspace_dir.mkdir()
        db_path = workspace_dir / "state.vscdb"
        workspace_json = workspace_dir / "workspace.json"
        workspace_json.write_text(
            json.dumps({"folder": f"/synthetic/{workspace_id}"}), encoding="utf-8"
        )
        self.create_db(db_path)
        return adapter.DatabaseSource(
            "workspace", workspace_id, db_path, workspace_json
        )

    def test_periodic_partial_checkpoint_flush_and_resume(self) -> None:
        recorded: list[tuple[str, dict, str]] = []
        original_set = self.store.set_checkpoint

        def spy(producer, source_uri, *, source_fingerprint, committed_locator, adapter_version):
            if source_uri.endswith("#table=cursorDiskKV"):
                recorded.append(
                    (source_uri, json.loads(source_fingerprint), str(committed_locator))
                )
            return original_set(
                producer,
                source_uri,
                source_fingerprint=source_fingerprint,
                committed_locator=committed_locator,
                adapter_version=adapter_version,
            )

        with mock.patch.object(self.store, "set_checkpoint", side_effect=spy):
            result = self.scan(checkpoint_every=2)

        self.assertNotIn("interrupted", result)
        self.assertEqual(result["created"], 9)
        self.assertEqual(len(recorded), 4)
        for index, (_, fp, locator) in enumerate(recorded[:3], start=1):
            expected_count = index * 2
            self.assertTrue(fp["partial"])
            self.assertEqual(fp["count"], expected_count)
            self.assertEqual(fp["key_count"], 10)
            self.assertIn("row_sha256", fp)
            self.assertNotIn("sha256", fp)
            self.assertNotIn("key_sha256", fp)
            self.assertTrue(locator.startswith(f"partial={expected_count}/6;max="))

        complete_fp = recorded[3][1]
        complete_locator = recorded[3][2]
        self.assertNotIn("partial", complete_fp)
        self.assertEqual(complete_fp["count"], 6)
        self.assertEqual(complete_fp["key_count"], 10)
        self.assertIn("sha256", complete_fp)
        self.assertIn("key_sha256", complete_fp)
        self.assertTrue(complete_locator.startswith("count=6;max="))
        self.assertIsNotNone(self._stat_checkpoint())

    def test_row_one_source_mutated_writes_no_checkpoint(self) -> None:
        original_put = self.store.put_event
        calls = 0

        def fail_row_one(**kwargs):
            nonlocal calls
            calls += 1
            if calls == 1:
                raise s1.SourceMutated("row-1 collision")
            return original_put(**kwargs)

        with mock.patch.object(self.store, "put_event", side_effect=fail_row_one):
            result = self.scan(checkpoint_every=1)
        self.assertEqual(result["failed"], 1)
        self.assertGreaterEqual(result["gaps"], 1)
        self.assertNotIn("interrupted", result)
        self.assertIsNone(self._table_checkpoint("cursorDiskKV"))
        self.assertIsNone(self._stat_checkpoint())

    def test_mid_scan_source_mutated_preserves_earlier_partial_checkpoint(self) -> None:
        original_put = self.store.put_event
        calls = 0

        def flaky_put(**kwargs):
            nonlocal calls
            calls += 1
            if calls == 3:
                raise s1.SourceMutated("mid-table collision")
            return original_put(**kwargs)

        with mock.patch.object(self.store, "put_event", side_effect=flaky_put):
            result = self.scan(checkpoint_every=2)
        self.assertEqual(result["failed"], 1)
        self.assertNotIn("interrupted", result)
        cp = self._table_checkpoint("cursorDiskKV")
        self.assertIsNotNone(cp)
        fp = json.loads(cp["source_fingerprint"])
        self.assertTrue(fp["partial"])
        self.assertEqual(fp["count"], 2)
        self.assertEqual(fp["key_count"], 10)
        self.assertTrue(cp["committed_locator"].startswith("partial=2/6;max="))
        self.assertIsNone(self._stat_checkpoint())

    def test_sqlite_error_preserves_earlier_partial_checkpoint(self) -> None:
        original_put = self.store.put_event
        calls = 0

        def failing_put(**kwargs):
            nonlocal calls
            calls += 1
            if calls == 4:
                raise sqlite3.OperationalError("synthetic read failure")
            return original_put(**kwargs)

        with mock.patch.object(self.store, "put_event", side_effect=failing_put):
            result = self.scan(checkpoint_every=2)
        self.assertEqual(result["failed"], 1)
        self.assertGreaterEqual(result["gaps"], 1)
        cp = self._table_checkpoint("cursorDiskKV")
        self.assertIsNotNone(cp)
        fp = json.loads(cp["source_fingerprint"])
        self.assertTrue(fp["partial"])
        self.assertEqual(fp["count"], 2)
        self.assertEqual(fp["key_count"], 10)
        self.assertTrue(cp["committed_locator"].startswith("partial=2/6;max="))
        self.assertIsNone(self._stat_checkpoint())

    def test_source_mutated_before_interrupt_does_not_flush_unsaved_row(self) -> None:
        original_put = self.store.put_event
        calls = 0
        stop = False

        def flaky_put(**kwargs):
            nonlocal calls, stop
            calls += 1
            if calls == 4:
                raise s1.SourceMutated("collision after unsaved row")
            out = original_put(**kwargs)
            if calls == 5:
                stop = True
            return out

        with mock.patch.object(self.store, "put_event", side_effect=flaky_put):
            result = self.scan(checkpoint_every=2, should_stop=lambda: stop)
        self.assertEqual(result["failed"], 1)
        self.assertTrue(result["interrupted"])
        cp = self._table_checkpoint("cursorDiskKV")
        self.assertIsNotNone(cp)
        fp = json.loads(cp["source_fingerprint"])
        self.assertTrue(fp["partial"])
        self.assertEqual(fp["count"], 2)
        self.assertTrue(cp["committed_locator"].startswith("partial=2/6;max="))
        self.assertIsNone(self._stat_checkpoint())

    def test_non_dict_previous_checkpoint_json_handled_safely(self) -> None:
        self.store.set_checkpoint(
            adapter.PRODUCER,
            adapter._table_checkpoint_uri(self.source, "cursorDiskKV"),
            source_fingerprint="[1, 2, 3]",
            committed_locator="corrupt",
            adapter_version=adapter.ADAPTER_VERSION,
        )
        result = self.scan()
        self.assertEqual(result["failed"], 0)
        self.assertEqual(result["created"], 9)
        fp = json.loads(self._table_checkpoint("cursorDiskKV")["source_fingerprint"])
        self.assertNotIn("partial", fp)
        self.assertEqual(fp["count"], 6)

        with (
            mock.patch.object(adapter, "_get_previous", return_value=["bad"]),
            adapter.open_database_readonly(self.source) as con,
        ):
            scan_result = {
                "rows_read": 0,
                "created": 0,
                "skipped": 0,
                "json_parsed": 0,
                "protobuf_parsed": 0,
                "unparsed": 0,
                "gaps": 0,
                "failed": 0,
            }
            interrupted = adapter._scan_table(
                self.store,
                self.source,
                con,
                "cursorDiskKV",
                batch="non-dict-mock",
                dry_run=False,
                result=scan_result,
            )
        self.assertFalse(interrupted)
        self.assertEqual(scan_result["failed"], 0)

    def test_should_stop_before_discover_and_scan_source_and_db_open(self) -> None:
        self.store.set_checkpoint(
            adapter.PRODUCER,
            "cursor-ide://workspace:gone#table=cursorDiskKV",
            source_fingerprint='{"count":1,"key_count":1}',
            committed_locator="count=1;max=a",
            adapter_version=adapter.ADAPTER_VERSION,
        )
        with mock.patch.object(
            adapter, "discover_sources", side_effect=AssertionError("should not run")
        ):
            scan_res = adapter.scan(
                self.store, roots=self.roots, should_stop=lambda: True
            )
        self.assertTrue(scan_res["interrupted"])
        self.assertEqual(scan_res["sessions"], 0)
        self.assertEqual(scan_res["gaps"], 0)

        with mock.patch.object(
            adapter, "open_database_readonly", side_effect=AssertionError("db opened")
        ):
            src_res = self.scan(should_stop=lambda: True)
        self.assertTrue(src_res["interrupted"])
        self.assertEqual(src_res["sessions"], 0)
        self.assertEqual(src_res["files_read"], 0)

        calls = 0

        def stop_at_db() -> bool:
            nonlocal calls
            calls += 1
            return calls >= 2

        with mock.patch.object(
            adapter, "open_database_readonly", side_effect=AssertionError("db opened")
        ):
            db_res = self.scan(should_stop=stop_at_db)
        self.assertTrue(db_res["interrupted"])
        self.assertEqual(db_res["sessions"], 1)
        self.assertEqual(db_res["files_read"], 0)
        self.assertIsNone(self._stat_checkpoint())

    def test_should_stop_mid_table_flushes_partial_skips_shrink_and_resumes(
        self,
    ) -> None:
        # Seed a huge key_count so key-shrink gap would fire if not skipped on interrupt.
        self.store.set_checkpoint(
            adapter.PRODUCER,
            adapter._table_checkpoint_uri(self.source, "cursorDiskKV"),
            source_fingerprint='{"count":999,"key_count":999}',
            committed_locator="count=999;max=z",
            adapter_version=adapter.ADAPTER_VERSION,
        )
        original_put = self.store.put_event
        calls = 0
        stop = False

        def stop_after_three(**kwargs):
            nonlocal calls, stop
            calls += 1
            out = original_put(**kwargs)
            if calls == 3:
                stop = True
            return out

        with mock.patch.object(self.store, "put_event", side_effect=stop_after_three):
            first = self.scan(checkpoint_every=100, should_stop=lambda: stop)

        self.assertTrue(first["interrupted"])
        self.assertEqual(first["created"], 3)
        self.assertEqual(first["files_read"], 0)
        self.assertEqual(first["gaps"], 0)
        self.assertEqual(first["failed"], 0)
        self.assertIsNone(self._stat_checkpoint())
        cp = self._table_checkpoint("cursorDiskKV")
        fp = json.loads(cp["source_fingerprint"])
        self.assertTrue(fp["partial"])
        self.assertEqual(fp["count"], 3)
        self.assertEqual(fp["key_count"], 10)
        self.assertTrue(cp["committed_locator"].startswith("partial=3/6;max="))

        # Resume completes cleanly with 0 duplicates and saves #db stat checkpoint.
        resumed = self.scan(checkpoint_every=2)
        self.assertNotIn("interrupted", resumed)
        self.assertEqual(resumed["created"], 6)
        self.assertEqual(resumed["skipped"], 3)
        self.assertEqual(self.store.stats()["events"], 9)
        final_fp = json.loads(self._table_checkpoint("cursorDiskKV")["source_fingerprint"])
        self.assertNotIn("partial", final_fp)
        self.assertEqual(final_fp["count"], 6)
        self.assertIsNotNone(self._table_checkpoint("ItemTable"))
        self.assertIsNotNone(self._stat_checkpoint())

    def test_should_stop_mid_table_skips_vanished_db_error(self) -> None:
        original_put = self.store.put_event
        calls = 0
        stop = False

        def unlink_and_stop(**kwargs):
            nonlocal calls, stop
            calls += 1
            out = original_put(**kwargs)
            if calls == 2:
                self.db_path.unlink()
                stop = True
            return out

        with mock.patch.object(self.store, "put_event", side_effect=unlink_and_stop):
            res = self.scan(checkpoint_every=10, should_stop=lambda: stop)
        self.assertTrue(res["interrupted"])
        self.assertEqual(res["failed"], 0)
        self.assertEqual(res["gaps"], 0)

    def test_should_stop_between_tables_and_before_workspace_json(self) -> None:
        original_scan_table = adapter._scan_table
        stop = False

        def stop_after_first_table(store, source, con, table, **kwargs):
            nonlocal stop
            out = original_scan_table(store, source, con, table, **kwargs)
            if table == "cursorDiskKV":
                stop = True
            return out

        with mock.patch.object(
            adapter, "_scan_table", side_effect=stop_after_first_table
        ):
            res = self.scan(should_stop=lambda: stop)
        self.assertTrue(res["interrupted"])
        self.assertEqual(res["created"], 6)
        self.assertEqual(res["files_read"], 0)
        self.assertIsNotNone(self._table_checkpoint("cursorDiskKV"))
        self.assertIsNone(self._table_checkpoint("ItemTable"))
        self.assertIsNone(self._stat_checkpoint())

        resumed = self.scan()
        self.assertNotIn("interrupted", resumed)
        self.assertEqual(resumed["created"], 3)
        self.assertEqual(self.store.stats()["events"], 9)
        self.assertIsNotNone(self._stat_checkpoint())

        # Stop right before _scan_workspace_json on a second workspace.
        second_src = self._add_workspace("workspace-second")
        stop_ws = False
        original_db = adapter._scan_database

        def stop_after_db(*args, **kwargs):
            nonlocal stop_ws
            original_db(*args, **kwargs)
            stop_ws = True

        with mock.patch.object(adapter, "_scan_database", side_effect=stop_after_db):
            ws_res = adapter.scan_source(
                self.store,
                second_src,
                batch="ws-stop",
                should_stop=lambda: stop_ws,
            )
        self.assertTrue(ws_res["interrupted"])
        self.assertEqual(ws_res["files_read"], 0)

    def test_should_stop_between_sources_and_before_gap_sweep(self) -> None:
        self._add_workspace("workspace-second")
        self.store.set_checkpoint(
            adapter.PRODUCER,
            "cursor-ide://workspace:gone#table=cursorDiskKV",
            source_fingerprint='{"count":1,"key_count":1}',
            committed_locator="count=1;max=a",
            adapter_version=adapter.ADAPTER_VERSION,
        )
        original_scan_source = adapter.scan_source
        stop = False

        def stop_after_first(store, source, **kwargs):
            nonlocal stop
            out = original_scan_source(store, source, **kwargs)
            stop = True
            return out

        with mock.patch.object(adapter, "scan_source", side_effect=stop_after_first):
            between = adapter.scan(
                self.store, roots=self.roots, should_stop=lambda: stop
            )
        self.assertTrue(between["interrupted"])
        self.assertEqual(between["sessions"], 1)
        self.assertEqual(between["gaps"], 0)
        self.assertEqual(between["failed"], 0)

        # Now let all sources finish, then trigger stop right before gap sweep.
        stop_before_sweep = False
        seen_sources = 0

        def stop_after_all(store, source, **kwargs):
            nonlocal seen_sources, stop_before_sweep
            seen_sources += 1
            out = original_scan_source(store, source, **kwargs)
            if seen_sources == 2:
                stop_before_sweep = True
            return out

        with mock.patch.object(adapter, "scan_source", side_effect=stop_after_all):
            sweep_res = adapter.scan(
                self.store, roots=self.roots, should_stop=lambda: stop_before_sweep
            )
        self.assertTrue(sweep_res["interrupted"])
        self.assertEqual(sweep_res["sessions"], 2)
        self.assertEqual(sweep_res["gaps"], 0)
        self.assertEqual(sweep_res["failed"], 0)

    def test_dry_run_writes_zero_checkpoints_even_with_checkpoint_every_one(
        self,
    ) -> None:
        stop = False
        result = self.scan(dry_run=True, checkpoint_every=1, should_stop=lambda: stop)
        self.assertEqual(result["created"], 0)
        count = self.store.db.execute(
            "SELECT COUNT(*) FROM ingest_checkpoint"
        ).fetchone()[0]
        self.assertEqual(count, 0)

        # Interrupted dry-run also writes zero checkpoints.
        calls = 0

        def stop_mid() -> bool:
            nonlocal calls
            calls += 1
            return calls >= 4

        interrupted = self.scan(dry_run=True, checkpoint_every=1, should_stop=stop_mid)
        self.assertTrue(interrupted["interrupted"])
        count_after = self.store.db.execute(
            "SELECT COUNT(*) FROM ingest_checkpoint"
        ).fetchone()[0]
        self.assertEqual(count_after, 0)

    def test_invalid_checkpoint_every_rejected(self) -> None:
        for bad in (0, -1, True, False):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    adapter.scan(self.store, roots=self.roots, checkpoint_every=bad)
                with self.assertRaises(ValueError):
                    adapter.scan_source(
                        self.store,
                        self.source,
                        batch="invalid",
                        checkpoint_every=bad,
                    )
                with self.assertRaises(ValueError):
                    adapter._scan_database(
                        self.store,
                        self.source,
                        batch="invalid",
                        dry_run=False,
                        scan_started_ns=time.time_ns(),
                        result={"failed": 0, "gaps": 0},
                        checkpoint_every=bad,
                    )
                with (
                    adapter.open_database_readonly(self.source) as con,
                    self.assertRaises(ValueError),
                ):
                    adapter._scan_table(
                        self.store,
                        self.source,
                        con,
                        "cursorDiskKV",
                        batch="invalid",
                        dry_run=False,
                        result={},
                        checkpoint_every=bad,
                    )
        for bad_cli in ("0", "-1", "abc", "1.5"):
            with self.subTest(cli=bad_cli):
                with (
                    contextlib.redirect_stderr(io.StringIO()),
                    self.assertRaises(SystemExit) as ctx,
                ):
                    adapter.main(["scan", "--checkpoint-every", bad_cli])
                self.assertEqual(ctx.exception.code, 2)

    def test_sigterm_before_evidence_store_open_restores_handler_and_returns_143(
        self,
    ) -> None:
        sentinel = lambda _s, _f: None
        previous = signal.signal(signal.SIGTERM, sentinel)
        fake_store = mock.Mock()
        try:
            def open_with_sigterm(**_kwargs):
                os.kill(os.getpid(), signal.SIGTERM)
                return fake_store

            stdout = io.StringIO()
            with (
                mock.patch.object(
                    adapter, "EvidenceStore", side_effect=open_with_sigterm
                ),
                contextlib.redirect_stdout(stdout),
            ):
                rc = adapter.main(
                    [
                        "--db",
                        str(self.root / "s1.sqlite3"),
                        "--cas",
                        str(self.root / "cas"),
                        "scan",
                    ]
                )
            self.assertEqual(rc, 143)
            self.assertIs(signal.getsignal(signal.SIGTERM), sentinel)
            fake_store.close.assert_called_once_with()
            payload = json.loads(stdout.getvalue())
            self.assertTrue(payload["interrupted"])
            self.assertEqual(payload["sessions"], 0)

            with (
                mock.patch.object(
                    adapter, "EvidenceStore", side_effect=RuntimeError("boom")
                ),
                self.assertRaises(RuntimeError),
            ):
                adapter.main(["scan"])
            self.assertIs(signal.getsignal(signal.SIGTERM), sentinel)
        finally:
            signal.signal(signal.SIGTERM, previous)

    def test_live_fifo_gated_subprocess_sigterm_returns_143(self) -> None:
        ready_fifo = self.root / "ready.fifo"
        gate_fifo = self.root / "gate.fifo"
        os.mkfifo(ready_fifo)
        os.mkfifo(gate_fifo)
        db_file = self.root / "sub.sqlite3"
        cas_dir = self.root / "sub-cas"
        script_path = Path(adapter.__file__).resolve()
        child_code = """
import json, os, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import s1_cursor_ide as adapter
roots_raw = json.loads(sys.argv[2])
adapter.DEFAULT_ROOTS = {k: Path(v) for k, v in roots_raw.items()}
ready_fifo, gate_fifo = sys.argv[3], sys.argv[4]
orig_put = adapter.EvidenceStore.put_event
calls = 0
def gated_put(self, *args, **kwargs):
    global calls
    calls += 1
    out = orig_put(self, *args, **kwargs)
    if calls == 3:
        fd = os.open(ready_fifo, os.O_WRONLY)
        try:
            os.write(fd, b"ready")
        finally:
            os.close(fd)
        gfd = os.open(gate_fifo, os.O_RDONLY)
        try:
            os.read(gfd, 1)
        finally:
            os.close(gfd)
    return out
adapter.EvidenceStore.put_event = gated_put
raise SystemExit(adapter.main(sys.argv[5:]))
"""
        roots_json = json.dumps({k: str(v) for k, v in self.roots.items()})
        proc = subprocess.Popen(
            [
                sys.executable,
                "-c",
                child_code,
                str(script_path.parent),
                roots_json,
                str(ready_fifo),
                str(gate_fifo),
                "--db",
                str(db_file),
                "--cas",
                str(cas_dir),
                "scan",
                "--checkpoint-every",
                "2",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        ready_fd = -1
        gate_fd = -1
        try:
            ready_fd = os.open(ready_fifo, os.O_RDONLY | os.O_NONBLOCK)
            deadline = time.monotonic() + 10.0
            data = b""
            while b"ready" not in data:
                remaining = deadline - time.monotonic()
                self.assertGreater(remaining, 0, "timed out waiting for ready FIFO")
                readable, _, _ = select.select([ready_fd], [], [], remaining)
                if readable:
                    chunk = os.read(ready_fd, 64)
                    if chunk:
                        data += chunk
                    else:
                        time.sleep(0.01)
            proc.send_signal(signal.SIGTERM)
            time.sleep(0.15)
            deadline = time.monotonic() + 5.0
            while True:
                try:
                    gate_fd = os.open(gate_fifo, os.O_WRONLY | os.O_NONBLOCK)
                    break
                except OSError:
                    self.assertLess(time.monotonic(), deadline, "gate FIFO not opened")
                    self.assertIsNone(proc.poll(), "child exited before gate open")
                    time.sleep(0.01)
            os.write(gate_fd, b"g")
            os.close(gate_fd)
            gate_fd = -1
            stdout, stderr = proc.communicate(timeout=10)
        finally:
            if ready_fd >= 0:
                os.close(ready_fd)
            if gate_fd >= 0:
                os.close(gate_fd)
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)

        self.assertEqual(proc.returncode, 143, stderr)
        payload = json.loads(stdout.strip())
        self.assertTrue(payload["interrupted"])
        self.assertEqual(payload["created"], 3)
        self.assertEqual(payload["files_read"], 0)
        self.assertEqual(payload["failed"], 0)

        sub_store = s1.EvidenceStore(db_file, cas_dir)
        try:
            cp = sub_store.checkpoint(
                adapter.PRODUCER,
                adapter._table_checkpoint_uri(self.source, "cursorDiskKV"),
            )
            self.assertIsNotNone(cp)
            fp = json.loads(cp["source_fingerprint"])
            self.assertTrue(fp["partial"])
            self.assertEqual(fp["count"], 3)
            self.assertEqual(fp["key_count"], 10)
            self.assertTrue(cp["committed_locator"].startswith("partial=3/6;max="))
            self.assertIsNone(
                sub_store.checkpoint(adapter.PRODUCER, self.source.source_uri + "#db")
            )
            resumed = adapter.scan(sub_store, roots=self.roots, checkpoint_every=2)
            self.assertNotIn("interrupted", resumed)
            self.assertEqual(resumed["created"], 6)
            self.assertEqual(resumed["skipped"], 3)
            self.assertEqual(sub_store.stats()["events"], 9)
        finally:
            sub_store.close()


if __name__ == "__main__":
    unittest.main()
