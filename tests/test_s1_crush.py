"""Synthetic Crush S1 adapter tests; no real transcript text or stores."""

from __future__ import annotations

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
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "bin"))

import s1_crush as adapter
import s1_evidence as s1
import s1_search

SCHEMA = """
CREATE TABLE sessions (
  id TEXT PRIMARY KEY, parent_session_id TEXT, title TEXT, message_count INTEGER,
  prompt_tokens INTEGER, completion_tokens INTEGER, cost REAL, updated_at INTEGER,
  created_at INTEGER, summary_message_id TEXT, todos TEXT, channel TEXT
);
CREATE TABLE messages (
  id TEXT PRIMARY KEY, session_id TEXT, role TEXT, parts TEXT, model TEXT,
  created_at INTEGER, updated_at INTEGER, finished_at INTEGER, provider TEXT,
  is_summary_message INTEGER, prism_model_id TEXT, prism_model_name TEXT,
  prism_hypercredit_savings REAL, prism_dollar_savings REAL
);
CREATE TABLE files (
  id TEXT PRIMARY KEY, session_id TEXT, path TEXT, content TEXT, version INTEGER,
  created_at INTEGER, updated_at INTEGER
);
CREATE TABLE read_files (
  session_id TEXT, path TEXT, read_at INTEGER, PRIMARY KEY(session_id, path)
);
CREATE TABLE goose_db_version (
  id INTEGER PRIMARY KEY, version_id INTEGER, is_applied INTEGER, tstamp TIMESTAMP
);
CREATE TABLE mcp_enabled_servers(name TEXT PRIMARY KEY);
CREATE TABLE mcp_disabled_servers(name TEXT PRIMARY KEY);
CREATE TABLE provider_tokens(name TEXT PRIMARY KEY, access_token TEXT);
"""


class CrushTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.store = s1.EvidenceStore(self.root / "s1.sqlite3", self.root / "cas")
        self.projects = self.root / "projects"
        self.projects.mkdir()
        self.project = self.projects / "synthetic-project"
        self.project.mkdir()
        self.database = self.make_db(self.project)
        self.registry = self.root / "crush" / "projects.json"
        self.registry.parent.mkdir()
        self.write_registry([str(self.project)])

    def tearDown(self) -> None:
        writer = getattr(self, "_wal_writer", None)
        if writer is not None:
            writer.close()
        self.store.close()
        self.temporary.cleanup()

    def write_registry(self, project_paths: list[str]) -> None:
        self.registry.write_text(
            json.dumps(
                {
                    "projects": [
                        {"path": path, "data_dir": "ignored"} for path in project_paths
                    ]
                }
            ),
            encoding="utf-8",
        )

    def make_db(self, project: Path, *, wal: bool = False) -> Path:
        crush_dir = project / ".crush"
        crush_dir.mkdir(parents=True, exist_ok=True)
        path = crush_dir / "crush.db"
        connection = sqlite3.connect(path)
        if wal:
            connection.execute("PRAGMA journal_mode=WAL")
            connection.execute("PRAGMA wal_autocheckpoint=0")
            self._wal_writer = connection
        connection.executescript(SCHEMA)
        connection.execute(
            "INSERT INTO sessions VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                "session-1",
                None,
                "synthetic session title",
                1,
                2,
                3,
                0.5,
                4,
                3,
                None,
                "[]",
                "chat",
            ),
        )
        connection.execute(
            "INSERT INTO messages VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                "message-1",
                "session-1",
                "user",
                json.dumps([{"type": "text", "text": "synthetic searchable phrase"}]),
                "fixture-model",
                10,
                11,
                12,
                "fixture-provider",
                0,
                None,
                None,
                0.0,
                0.0,
            ),
        )
        connection.execute(
            "INSERT INTO files VALUES (?,?,?,?,?,?,?)",
            (
                "file-1",
                "session-1",
                "src/fixture.py",
                "synthetic file content",
                1,
                9,
                10,
            ),
        )
        connection.execute(
            "INSERT INTO read_files VALUES (?,?,?)", ("session-1", "src/fixture.py", 10)
        )
        connection.execute("INSERT INTO goose_db_version VALUES (1,2,1,'synthetic')")
        connection.execute(
            "INSERT INTO provider_tokens VALUES (?,?)", ("fixture", "MUST_NOT_CAPTURE")
        )
        connection.commit()
        if not wal:
            connection.close()
        return path

    def scan(self, **kwargs):
        return adapter.scan(
            self.store,
            registry_paths=[self.registry],
            global_db=None,
            batch="synthetic-crush-test",
            **kwargs,
        )

    def events(self):
        return list(
            self.store.db.execute(
                "SELECT event_id, source_uri, source_locator, event_type FROM event "
                "WHERE producer=? ORDER BY ingest_lsn",
                (adapter.PRODUCER,),
            )
        )


class TestCrushIngest(CrushTestCase):
    def test_typed_rows_round_trip_exactly_and_credentials_table_is_skipped(
        self,
    ) -> None:
        result = self.scan()
        self.assertEqual(result["created"], 5)
        self.assertEqual(result["skipped_table_names"], ["provider_tokens"])
        self.assertEqual(result["tables_skipped"], 1)
        event = self.store.db.execute(
            "SELECT event_id, source_locator FROM event WHERE producer=? AND event_type='message.user'",
            (adapter.PRODUCER,),
        ).fetchone()
        table, values = adapter.decode_row(self.store.raw_for(event["event_id"]))
        self.assertEqual(table, "messages")
        source = sqlite3.connect(
            self.database.resolve().as_uri() + "?mode=ro", uri=True
        )
        source.row_factory = sqlite3.Row
        original = dict(
            source.execute("SELECT * FROM messages WHERE id='message-1'").fetchone()
        )
        source.close()
        self.assertEqual(values, original)
        self.assertIn("sha256:", event["source_locator"])
        self.assertIn("project:", event["source_locator"])
        raw_events = b"\n".join(
            self.store.raw_for(item["event_id"]) for item in self.events()
        )
        self.assertNotIn(b"MUST_NOT_CAPTURE", raw_events)
        self.assertNotIn(b"provider_tokens", raw_events)

    def test_parts_projection_indexes_text_and_tool_arguments_and_results(self) -> None:
        connection = sqlite3.connect(self.database)
        connection.execute(
            "UPDATE messages SET parts=? WHERE id='message-1'",
            (
                json.dumps(
                    [
                        {"type": "text", "text": "synthetic searchable phrase"},
                        {
                            "type": "tool_use",
                            "name": "FixtureTool",
                            "input": {"query": "argument phrase"},
                        },
                        {"type": "tool_result", "content": "result phrase"},
                    ]
                ),
            ),
        )
        connection.commit()
        connection.close()
        self.scan()
        event = self.store.db.execute(
            "SELECT event_id FROM event WHERE producer=? AND event_type='message.user' ORDER BY ingest_lsn DESC LIMIT 1",
            (adapter.PRODUCER,),
        ).fetchone()
        projection = s1_search.project(self.store.raw_for(event["event_id"]))
        self.assertIn("synthetic searchable phrase", projection)
        self.assertIn("argument phrase", projection)
        self.assertIn("result phrase", projection)

    def test_second_scan_has_zero_new_events_and_changed_row_is_new_event(self) -> None:
        first = self.scan()
        event_count = self.store.stats()["events"]
        second = self.scan()
        self.assertEqual(first["created"], 5)
        self.assertEqual(second["created"], 0)
        self.assertEqual(self.store.stats()["events"], event_count)
        connection = sqlite3.connect(self.database)
        connection.execute(
            "UPDATE sessions SET title='revised synthetic title' WHERE id='session-1'"
        )
        connection.commit()
        connection.close()
        changed = self.scan()
        self.assertEqual(changed["created"], 1)
        self.assertEqual(
            self.store.db.execute(
                "SELECT COUNT(*) FROM event WHERE producer=? AND event_type='sessions.row'",
                (adapter.PRODUCER,),
            ).fetchone()[0],
            2,
        )

    def test_table_shrink_is_gap_without_deleting_events(self) -> None:
        self.scan()
        event_count = self.store.stats()["events"]
        connection = sqlite3.connect(self.database)
        connection.execute("DELETE FROM messages WHERE id='message-1'")
        connection.commit()
        connection.close()
        result = self.scan()
        self.assertGreaterEqual(result["gaps"], 1)
        self.assertEqual(self.store.stats()["events"], event_count)

    def test_wal_rows_visible_read_only_without_immutable(self) -> None:
        self.database.unlink()
        self.database = self.make_db(self.project, wal=True)
        self.assertTrue(self.database.with_name("crush.db-wal").exists())
        sources, _ = adapter.discover_sources(
            registry_paths=[self.registry], global_db=None
        )
        connection = adapter.open_source(sources[0])
        try:
            self.assertEqual(
                connection.execute("SELECT COUNT(*) FROM messages").fetchone()[0], 1
            )
        finally:
            connection.close()
        result = self.scan()
        self.assertEqual(result["created"], 5)

    def test_dry_run_changes_no_store_state(self) -> None:
        before = (self.store.stats()["events"], self.store.stats()["gaps"])
        result = self.scan(dry_run=True)
        after = (self.store.stats()["events"], self.store.stats()["gaps"])
        self.assertEqual(result["read"], 5)
        self.assertEqual(result["created"], 0)
        self.assertEqual(after, before)
        self.assertEqual(
            self.store.db.execute("SELECT COUNT(*) FROM ingest_checkpoint").fetchone()[
                0
            ],
            0,
        )

    def test_missing_db_after_checkpoint_records_gap_once(self) -> None:
        self.scan()
        self.database.unlink()
        first = self.scan()
        second = self.scan()
        self.assertEqual(first["gaps"], 1)
        self.assertEqual(second["gaps"], 0)
        self.assertEqual(self.store.stats()["events"], 5)

    def test_vanished_registry_path_gap_is_deduplicated(self) -> None:
        absent = self.root / "already-cleaned-project"
        self.write_registry([str(absent)])
        self.assertEqual(self.scan()["gaps"], 1)
        self.assertEqual(self.scan()["gaps"], 0)

    def test_symlinked_project_is_resolved_and_duplicate_db_is_collapsed(self) -> None:
        alias = self.projects / "alias"
        alias.symlink_to(self.project, target_is_directory=True)
        self.write_registry([str(self.project), str(alias)])
        sources, _ = adapter.discover_sources(
            registry_paths=[self.registry], global_db=None
        )
        self.assertEqual(len(sources), 1)
        self.assertEqual(self.scan()["created"], 5)

    def test_global_database_alias_is_collapsed_with_registered_project(self) -> None:
        sources, _ = adapter.discover_sources(
            registry_paths=[self.registry], global_db=self.database
        )
        self.assertEqual(len(sources), 1)
        self.assertFalse(sources[0].global_store)

    def test_symlinked_db_is_refused_and_reported_as_gap(self) -> None:
        other = self.root / "outside.db"
        other.write_bytes(self.database.read_bytes())
        self.database.unlink()
        self.database.symlink_to(other)
        result = self.scan()
        self.assertEqual(result["files"], 0)
        self.assertEqual(result["gaps"], 1)
        self.assertEqual(self.store.stats()["events"], 0)

    def test_corrupt_source_is_a_gap_but_does_not_fail_other_sources(self) -> None:
        other_project = self.projects / "second"
        other_project.mkdir()
        self.make_db(other_project)
        self.write_registry([str(self.project), str(other_project)])
        self.database.write_bytes(b"synthetic invalid sqlite")
        result = self.scan()
        self.assertEqual(result["failed"], 0)
        self.assertEqual(result["files"], 1)
        self.assertEqual(result["created"], 5)
        self.assertEqual(result["gaps"], 1)

    def test_neighboring_auth_files_are_not_opened(self) -> None:
        auth = self.project / "auth.json"
        auth.write_text('{"fixture":"must not open"}', encoding="utf-8")
        original = Path.read_text
        reads: list[Path] = []

        def tracked(path: Path, *args, **kwargs):
            reads.append(path)
            return original(path, *args, **kwargs)

        with mock.patch.object(Path, "read_text", tracked):
            self.scan()
        self.assertNotIn(auth, reads)

    def test_limit_caps_database_sources(self) -> None:
        second = self.projects / "second"
        second.mkdir()
        self.make_db(second)
        self.write_registry([str(self.project), str(second)])
        result = self.scan(limit=1)
        self.assertEqual(result["files"], 1)
        self.assertEqual(result["created"], 5)


class TestCrushPeriodicCheckpoint(CrushTestCase):
    def _insert_messages(
        self, start: int, end: int, *, database: Path | None = None
    ) -> None:
        target = self.database if database is None else database
        connection = sqlite3.connect(target)
        for idx in range(start, end + 1):
            connection.execute(
                "INSERT INTO messages VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    f"message-{idx}",
                    "session-1",
                    "user",
                    json.dumps([{"type": "text", "text": f"synthetic message {idx}"}]),
                    "fixture-model",
                    10 + idx,
                    11 + idx,
                    12 + idx,
                    "fixture-provider",
                    0,
                    None,
                    None,
                    0.0,
                    0.0,
                ),
            )
        connection.commit()
        connection.close()

    def _source(self, project: Path | None = None) -> adapter.Source:
        target = self.project if project is None else project
        return adapter.Source(target, target / ".crush" / "crush.db")

    def _table_checkpoint(self, table: str, *, project: Path | None = None):
        source = self._source(project)
        return self.store.checkpoint(
            adapter.PRODUCER, adapter._checkpoint_uri(source, table)
        )

    def _checkpoint_calls(
        self, spy, table: str, *, project: Path | None = None
    ) -> list[str]:
        uri = adapter._checkpoint_uri(self._source(project), table)
        return [
            call.kwargs["committed_locator"]
            for call in spy.call_args_list
            if call.args[1] == uri
        ]

    def _encoded_message_key(self, message_id: str) -> str:
        payload = json.dumps(
            [["id", {"type": "text", "value": message_id}]],
            ensure_ascii=True,
            sort_keys=True,
            separators=(",", ":"),
        ).encode()
        import base64

        return base64.urlsafe_b64encode(payload).decode("ascii").rstrip("=")

    def test_periodic_checkpoint_exact_multiple_no_trailing_duplicate(self) -> None:
        self._insert_messages(2, 6)
        with mock.patch.object(
            self.store, "set_checkpoint", wraps=self.store.set_checkpoint
        ) as spy:
            result = self.scan(checkpoint_every=2)
        self.assertEqual(
            set(result.keys()),
            {
                "files",
                "tables",
                "read",
                "created",
                "skipped",
                "gaps",
                "unparsed",
                "tables_skipped",
                "skipped_table_names",
                "event_kinds",
                "failed",
            },
        )
        self.assertEqual(result["files"], 1)
        self.assertEqual(result["tables"], 7)
        self.assertEqual(result["read"], 10)
        self.assertEqual(result["created"], 10)
        self.assertEqual(result["skipped"], 0)
        self.assertEqual(result["gaps"], 0)
        self.assertEqual(result["failed"], 0)
        self.assertNotIn("interrupted", result)
        self.assertEqual(
            self._checkpoint_calls(spy, "messages"),
            ["partial=2/6", "partial=4/6", "count=6"],
        )
        ckpt = self._table_checkpoint("messages")
        self.assertIsNotNone(ckpt)
        self.assertEqual(ckpt["committed_locator"], "count=6")
        fp = json.loads(ckpt["source_fingerprint"])
        self.assertEqual(fp["count"], 6)
        self.assertNotIn("partial", fp)

        second = self.scan(checkpoint_every=2)
        self.assertNotIn("interrupted", second)
        self.assertEqual(second["created"], 0)
        self.assertEqual(second["skipped"], 10)

    def test_periodic_checkpoint_remainder_and_zero_end_of_table_only(self) -> None:
        self._insert_messages(2, 5)
        with mock.patch.object(
            self.store, "set_checkpoint", wraps=self.store.set_checkpoint
        ) as spy:
            result = self.scan(checkpoint_every=2)
        self.assertNotIn("interrupted", result)
        self.assertEqual(
            self._checkpoint_calls(spy, "messages"),
            ["partial=2/5", "partial=4/5", "count=5"],
        )

        fresh_store = s1.EvidenceStore(
            self.root / "s1-zero.sqlite3", self.root / "cas-zero"
        )
        try:
            with mock.patch.object(
                fresh_store, "set_checkpoint", wraps=fresh_store.set_checkpoint
            ) as spy:
                result_zero = adapter.scan(
                    fresh_store,
                    registry_paths=[self.registry],
                    global_db=None,
                    checkpoint_every=0,
                )
            self.assertNotIn("interrupted", result_zero)
            self.assertEqual(result_zero["created"], 9)
            self.assertEqual(self._checkpoint_calls(spy, "messages"), ["count=5"])
        finally:
            fresh_store.close()

    def test_dry_run_with_checkpoint_every_writes_no_checkpoints(self) -> None:
        self._insert_messages(2, 5)
        with mock.patch.object(
            self.store, "set_checkpoint", wraps=self.store.set_checkpoint
        ) as spy:
            result = self.scan(dry_run=True, checkpoint_every=1)
        self.assertEqual(result["read"], 9)
        self.assertEqual(result["created"], 0)
        self.assertEqual(result["gaps"], 0)
        self.assertNotIn("interrupted", result)
        self.assertEqual(spy.call_count, 0)
        self.assertEqual(self.store.stats()["events"], 0)
        self.assertIsNone(self._table_checkpoint("messages"))

    def test_checkpoint_every_rejects_negative_and_bool(self) -> None:
        source = self._source()
        for bad in (-1, True, False):
            with self.subTest(func="scan", checkpoint_every=bad), self.assertRaises(
                ValueError
            ):
                self.scan(checkpoint_every=bad)
            with self.subTest(
                func="_scan_database", checkpoint_every=bad
            ), self.assertRaises(ValueError):
                adapter._scan_database(
                    self.store,
                    source,
                    batch="test",
                    dry_run=False,
                    checkpoint_every=bad,
                )

    def test_cli_checkpoint_every_flag_and_rejects_invalid(self) -> None:
        self._insert_messages(2, 4)
        cli_db = self.root / "cli.sqlite3"
        cli_cas = self.root / "cli-cas"
        stdout = StringIO()
        with redirect_stdout(stdout):
            rc = adapter.main(
                [
                    "--db",
                    str(cli_db),
                    "--cas",
                    str(cli_cas),
                    "scan",
                    "--registry",
                    str(self.registry),
                    "--no-global",
                    "--checkpoint-every",
                    "2",
                ]
            )
        self.assertEqual(rc, 0)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["dry_run"], 0)
        self.assertEqual(payload["files"], 1)
        self.assertEqual(payload["tables"], 7)
        self.assertEqual(payload["read"], 8)
        self.assertEqual(payload["created"], 8)
        self.assertEqual(payload["gaps"], 0)
        self.assertEqual(payload["failed"], 0)
        self.assertNotIn("interrupted", payload)

        never_db = self.root / "never.sqlite3"
        never_cas = self.root / "never-cas"
        prev_handler = signal.getsignal(signal.SIGTERM)
        for bad in ("-1", "abc", "True"):
            stderr = StringIO()
            with redirect_stderr(stderr), self.assertRaises(SystemExit) as ctx:
                adapter.main(
                    [
                        "--db",
                        str(never_db),
                        "--cas",
                        str(never_cas),
                        "scan",
                        "--registry",
                        str(self.registry),
                        "--no-global",
                        "--checkpoint-every",
                        bad,
                    ]
                )
            self.assertEqual(ctx.exception.code, 2)
            self.assertIn("--checkpoint-every", stderr.getvalue())
        self.assertFalse(never_db.exists())
        self.assertFalse(never_cas.exists())
        self.assertIs(signal.getsignal(signal.SIGTERM), prev_handler)

    def test_should_stop_before_discover_open_and_zero_progress_table(self) -> None:
        absent = self.root / "vanished-project"
        self.write_registry([str(self.project), str(absent)])

        with mock.patch.object(
            adapter, "discover_sources", wraps=adapter.discover_sources
        ) as disc_spy:
            result = self.scan(should_stop=lambda: True)
        self.assertEqual(disc_spy.call_count, 0)
        self.assertEqual(result["files"], 0)
        self.assertEqual(result["tables"], 0)
        self.assertEqual(result["gaps"], 0)
        self.assertTrue(result["interrupted"])
        self.assertEqual(self.store.stats()["gaps"], 0)

        # Stopping right after open_source returns leaves files=0 and tables=0 and skips gap sweep.
        stop_after_open = False
        real_open = adapter.open_source

        def open_then_stop(source: adapter.Source) -> sqlite3.Connection:
            nonlocal stop_after_open
            con = real_open(source)
            stop_after_open = True
            return con

        with mock.patch.object(adapter, "open_source", side_effect=open_then_stop):
            after_open = self.scan(should_stop=lambda: stop_after_open)
        self.assertEqual(after_open["files"], 0)
        self.assertEqual(after_open["tables"], 0)
        self.assertEqual(after_open["gaps"], 0)
        self.assertTrue(after_open["interrupted"])
        self.assertEqual(self.store.stats()["gaps"], 0)

        # Stopping right after files completes skips goose_db_version and later tables cleanly.
        stop_after_files = False
        real_set_cp = self.store.set_checkpoint
        files_uri = adapter._checkpoint_uri(self._source(), "files")

        def cp_then_stop(*args, **kwargs):
            nonlocal stop_after_files
            real_set_cp(*args, **kwargs)
            if args[1] == files_uri:
                stop_after_files = True

        with mock.patch.object(self.store, "set_checkpoint", side_effect=cp_then_stop):
            between = self.scan(should_stop=lambda: stop_after_files)
        self.assertEqual(between["tables"], 1)
        self.assertEqual(between["read"], 1)
        self.assertEqual(between["created"], 1)
        self.assertEqual(between["gaps"], 0)
        self.assertTrue(between["interrupted"])
        self.assertIsNone(self._table_checkpoint("goose_db_version"))
        self.assertIsNone(self._table_checkpoint("messages"))

        # Stopping right after messages pass-1 query executes must not count messages or read rows.
        self._insert_messages(2, 5)
        stop_on_msg_query = False

        class ProxyConnection:
            def __init__(self, inner: sqlite3.Connection) -> None:
                self._inner = inner

            def execute(self, sql: str, params=()):
                nonlocal stop_on_msg_query
                cur = self._inner.execute(sql, params)
                if 'FROM "messages" ORDER BY' in sql:
                    stop_on_msg_query = True
                return cur

            def close(self) -> None:
                self._inner.close()

        with mock.patch.object(
            adapter,
            "open_source",
            side_effect=lambda src: ProxyConnection(real_open(src)),
        ):
            stopped_msg = self.scan(should_stop=lambda: stop_on_msg_query)
        self.assertEqual(stopped_msg["tables"], 4)  # files, goose_db_version, 2 mcp tables
        self.assertEqual(stopped_msg["gaps"], 0)
        self.assertTrue(stopped_msg["interrupted"])
        self.assertIsNone(self._table_checkpoint("messages"))

    def test_should_stop_during_pass_one_writes_no_checkpoint_or_events(self) -> None:
        self._insert_messages(2, 5)
        calls = 0

        def stop_in_pass_one() -> bool:
            nonlocal calls
            # Let the first 4 tables (files, goose_db_version, 2 mcp) finish and 2 message rows hash.
            calls += 1
            return self.store.stats()["events"] >= 2 and self._table_checkpoint(
                "mcp_enabled_servers"
            ) is not None and calls > 0 and self._msg_hashing_seen >= 2

        self._msg_hashing_seen = 0
        real_canon = adapter.canonical_row_bytes

        def track_canon(table: str, columns: list[str], row: sqlite3.Row) -> bytes:
            if table == "messages":
                self._msg_hashing_seen += 1
            return real_canon(table, columns, row)

        with mock.patch.object(adapter, "canonical_row_bytes", side_effect=track_canon):
            result = self.scan(should_stop=stop_in_pass_one)
        self.assertTrue(result["interrupted"])
        self.assertEqual(result["created"], 2)  # files + goose_db_version only
        self.assertEqual(result["gaps"], 0)
        self.assertIsNone(self._table_checkpoint("messages"))
        self.assertEqual(
            self.store.db.execute(
                "SELECT COUNT(*) FROM event WHERE event_type='message.user'"
            ).fetchone()[0],
            0,
        )

    def test_should_stop_mid_table_flushes_skips_sources_and_gap_sweep_and_resumes(
        self,
    ) -> None:
        self._insert_messages(2, 6)
        second = self.projects / "z-second"
        second.mkdir()
        self.make_db(second)
        absent = self.root / "missing-project"

        # Seed a previously checkpointed deleted DB to verify the gap sweep is skipped.
        ghost_uri = adapter.source_uri(self.root / "ghost" / ".crush" / "crush.db")
        self.store.set_checkpoint(
            adapter.PRODUCER,
            f"{ghost_uri}#table=messages",
            source_fingerprint='{"count":1,"sha256":"' + ("0" * 64) + '"}',
            committed_locator="count=1",
            adapter_version=adapter.ADAPTER_VERSION,
        )
        self.write_registry([str(self.project), str(second), str(absent)])

        def stop_after_three_messages() -> bool:
            return (
                self.store.db.execute(
                    "SELECT COUNT(*) FROM event WHERE event_type='message.user'"
                ).fetchone()[0]
                >= 3
            )

        interrupted = self.scan(
            checkpoint_every=10, should_stop=stop_after_three_messages
        )
        self.assertTrue(interrupted["interrupted"])
        self.assertEqual(interrupted["files"], 1)
        self.assertEqual(interrupted["tables"], 5)
        self.assertEqual(interrupted["created"], 5)  # files, goose, 3 messages
        self.assertEqual(interrupted["gaps"], 0)
        self.assertEqual(self.store.stats()["gaps"], 0)
        msg_ckpt = self._table_checkpoint("messages")
        self.assertIsNotNone(msg_ckpt)
        self.assertEqual(msg_ckpt["committed_locator"], "partial=3/6")
        fp = json.loads(msg_ckpt["source_fingerprint"])
        self.assertTrue(fp["partial"])
        self.assertEqual(fp["count"], 3)
        self.assertEqual(fp["total"], 6)
        self.assertIsNone(self._table_checkpoint("read_files"))
        self.assertIsNone(self._table_checkpoint("sessions"))
        self.assertIsNone(self._table_checkpoint("messages", project=second))

        # Resume without missing/ghost sources to verify clean duplicate-free completion.
        self.write_registry([str(self.project), str(second)])
        self.store.db.execute(
            "DELETE FROM ingest_checkpoint WHERE source_uri LIKE ?",
            (f"{ghost_uri}%",),
        )
        self.store.db.commit()
        resumed = self.scan(checkpoint_every=10)
        self.assertNotIn("interrupted", resumed)
        self.assertEqual(resumed["files"], 2)
        self.assertEqual(resumed["created"], 10)  # 3 msgs + read_files + sessions + 5 from second
        self.assertEqual(resumed["gaps"], 0)
        self.assertEqual(self.store.stats()["events"], 15)
        distinct_locators = self.store.db.execute(
            "SELECT COUNT(DISTINCT source_uri || ':' || source_locator) FROM event"
        ).fetchone()[0]
        self.assertEqual(distinct_locators, 15)
        self.assertEqual(self._table_checkpoint("messages")["committed_locator"], "count=6")
        self.assertEqual(
            self._table_checkpoint("messages", project=second)["committed_locator"],
            "count=1",
        )

    def test_should_stop_after_exact_multiple_no_duplicate_trailing_flush(self) -> None:
        self._insert_messages(2, 6)

        def stop_after_two_messages() -> bool:
            return (
                self.store.db.execute(
                    "SELECT COUNT(*) FROM event WHERE event_type='message.user'"
                ).fetchone()[0]
                >= 2
            )

        with mock.patch.object(
            self.store, "set_checkpoint", wraps=self.store.set_checkpoint
        ) as spy:
            interrupted = self.scan(
                checkpoint_every=2, should_stop=stop_after_two_messages
            )
        self.assertTrue(interrupted["interrupted"])
        self.assertEqual(self._checkpoint_calls(spy, "messages"), ["partial=2/6"])

    def test_should_stop_between_sources_skips_second_and_gap_sweep(self) -> None:
        second = self.projects / "z-second"
        second.mkdir()
        self.make_db(second)
        absent = self.root / "missing-project"
        self.write_registry([str(self.project), str(second), str(absent)])

        stop_after_first = False
        real_scan_db = adapter._scan_database

        def scan_one_then_stop(*args, **kwargs):
            nonlocal stop_after_first
            out = real_scan_db(*args, **kwargs)
            stop_after_first = True
            return out

        with mock.patch.object(adapter, "_scan_database", side_effect=scan_one_then_stop):
            result = self.scan(should_stop=lambda: stop_after_first)
        self.assertTrue(result["interrupted"])
        self.assertEqual(result["files"], 1)
        self.assertEqual(result["created"], 5)
        self.assertEqual(result["gaps"], 0)
        self.assertIsNone(self._table_checkpoint("messages", project=second))

    def test_source_mutated_record_one_writes_no_bogus_checkpoint(self) -> None:
        self.scan()
        connection = sqlite3.connect(self.database)
        connection.execute(
            "UPDATE messages SET parts=? WHERE id='message-1'",
            (json.dumps([{"type": "text", "text": "rewritten synthetic message"}]),),
        )
        connection.commit()
        connection.close()
        prior_msg = self._table_checkpoint("messages")
        self.assertIsNotNone(prior_msg)

        real_put_event = self.store.put_event

        def mutate_message(*args, **kwargs):
            if "/table:messages/" in kwargs.get("source_locator", ""):
                raise s1.SourceMutated("collision")
            return real_put_event(*args, **kwargs)

        with (
            mock.patch.object(self.store, "put_event", side_effect=mutate_message),
            mock.patch.object(
                self.store, "set_checkpoint", wraps=self.store.set_checkpoint
            ) as spy,
        ):
            result = self.scan(checkpoint_every=2)
        self.assertEqual(result["gaps"], 1)
        self.assertNotIn("interrupted", result)
        self.assertEqual(self._checkpoint_calls(spy, "messages"), [])
        after_msg = self._table_checkpoint("messages")
        self.assertEqual(after_msg["committed_locator"], prior_msg["committed_locator"])
        self.assertEqual(
            after_msg["source_fingerprint"], prior_msg["source_fingerprint"]
        )

    def test_source_mutated_after_periodic_checkpoint_preserves_earlier(self) -> None:
        self._insert_messages(2, 5)
        msg3_key = self._encoded_message_key("message-3")
        real_put_event = self.store.put_event

        def mutate_on_m3(*args, **kwargs):
            if f"/table:messages/key:{msg3_key}/" in kwargs.get("source_locator", ""):
                raise s1.SourceMutated("collision")
            return real_put_event(*args, **kwargs)

        with (
            mock.patch.object(self.store, "put_event", side_effect=mutate_on_m3),
            mock.patch.object(
                self.store, "set_checkpoint", wraps=self.store.set_checkpoint
            ) as spy,
        ):
            result = self.scan(checkpoint_every=2)
        self.assertEqual(result["gaps"], 1)
        self.assertNotIn("interrupted", result)
        self.assertEqual(self._checkpoint_calls(spy, "messages"), ["partial=2/5"])
        ckpt = self._table_checkpoint("messages")
        self.assertIsNotNone(ckpt)
        self.assertEqual(ckpt["committed_locator"], "partial=2/5")
        fp = json.loads(ckpt["source_fingerprint"])
        self.assertTrue(fp["partial"])
        self.assertEqual(fp["count"], 2)

    def test_sqlite_error_and_assign_failure_preserve_earlier_checkpoint(self) -> None:
        self._insert_messages(2, 5)
        msg4_key = self._encoded_message_key("message-4")
        real_put_event = self.store.put_event

        def fail_on_m4(*args, **kwargs):
            if f"/table:messages/key:{msg4_key}/" in kwargs.get("source_locator", ""):
                raise sqlite3.OperationalError("simulated read error")
            return real_put_event(*args, **kwargs)

        with (
            mock.patch.object(self.store, "put_event", side_effect=fail_on_m4),
            mock.patch.object(
                self.store, "set_checkpoint", wraps=self.store.set_checkpoint
            ) as spy,
        ):
            result = self.scan(checkpoint_every=2)
        self.assertEqual(result["gaps"], 1)
        self.assertNotIn("interrupted", result)
        self.assertEqual(self._checkpoint_calls(spy, "messages"), ["partial=2/5"])
        self.assertEqual(
            self._table_checkpoint("messages")["committed_locator"], "partial=2/5"
        )

        fresh_store = s1.EvidenceStore(
            self.root / "s1-assign.sqlite3", self.root / "cas-assign"
        )
        try:
            real_assign = fresh_store.assign_conversation
            seen_msg_event: str | None = None
            real_fresh_put = fresh_store.put_event

            def track_put(*args, **kwargs):
                nonlocal seen_msg_event
                event_id, created = real_fresh_put(*args, **kwargs)
                if "/table:messages/" in kwargs.get("source_locator", ""):
                    seen_msg_event = event_id
                return event_id, created

            def fail_assign(event_id, *args, **kwargs):
                if event_id == seen_msg_event:
                    raise sqlite3.OperationalError("assign failed")
                return real_assign(event_id, *args, **kwargs)

            with (
                mock.patch.object(fresh_store, "put_event", side_effect=track_put),
                mock.patch.object(
                    fresh_store, "assign_conversation", side_effect=fail_assign
                ),
            ):
                assign_result = adapter.scan(
                    fresh_store,
                    registry_paths=[self.registry],
                    global_db=None,
                    checkpoint_every=1,
                )
            self.assertEqual(assign_result["gaps"], 1)
            self.assertIsNone(
                fresh_store.checkpoint(
                    adapter.PRODUCER,
                    adapter._checkpoint_uri(self._source(), "messages"),
                )
            )
        finally:
            fresh_store.close()

    def test_main_sigterm_before_open_returns_143_and_restores_handler(self) -> None:
        args = [
            "--db",
            str(self.root / "sig.sqlite3"),
            "--cas",
            str(self.root / "sig-cas"),
            "scan",
            "--registry",
            str(self.registry),
            "--no-global",
        ]
        prev_handler = signal.getsignal(signal.SIGTERM)
        real_open = adapter.open_source

        def open_after_sigterm(source: adapter.Source) -> sqlite3.Connection:
            os.kill(os.getpid(), signal.SIGTERM)
            return real_open(source)

        stdout = StringIO()
        with (
            mock.patch.object(adapter, "open_source", side_effect=open_after_sigterm),
            redirect_stdout(stdout),
        ):
            rc = adapter.main(args)
        self.assertEqual(rc, adapter.SIGTERM_EXIT_CODE)
        self.assertEqual(rc, 143)
        payload = json.loads(stdout.getvalue())
        self.assertTrue(payload["interrupted"])
        self.assertEqual(payload["files"], 0)
        self.assertEqual(payload["tables"], 0)
        self.assertIs(signal.getsignal(signal.SIGTERM), prev_handler)

        def fail_after_sigterm(_source: adapter.Source) -> sqlite3.Connection:
            os.kill(os.getpid(), signal.SIGTERM)
            raise sqlite3.OperationalError("busy")

        stdout = StringIO()
        with (
            mock.patch.object(adapter, "open_source", side_effect=fail_after_sigterm),
            redirect_stdout(stdout),
        ):
            rc = adapter.main(args)
        self.assertEqual(rc, adapter.SIGTERM_EXIT_CODE)
        payload = json.loads(stdout.getvalue())
        self.assertTrue(payload["interrupted"])
        self.assertEqual(payload["gaps"], 1)
        self.assertIs(signal.getsignal(signal.SIGTERM), prev_handler)

    def _run_gated_sigterm_scan(self, *, signal_group: bool) -> None:
        self._insert_messages(2, 6)
        second = self.projects / "z-second"
        second.mkdir()
        self.make_db(second)
        absent = self.root / "vanished-project"
        self.write_registry([str(self.project), str(second), str(absent)])

        ready_fifo = self.root / "ready.fifo"
        gate_fifo = self.root / "gate.fifo"
        after_gate = self.root / "after-gate"
        os.mkfifo(ready_fifo)
        os.mkfifo(gate_fifo)

        gate_key = self._encoded_message_key("message-5")
        harness = self.root / "sigterm_harness.py"
        harness.write_text(
            "import os\n"
            "import subprocess\n"
            "import sys\n"
            "\n"
            "sys.path.insert(0, sys.argv[1])\n"
            "import s1_crush\n"
            "\n"
            "ready_fifo = os.environ['READY_FIFO']\n"
            "gate_fifo = os.environ['GATE_FIFO']\n"
            "after_gate = os.environ['AFTER_GATE_FILE']\n"
            "gate_locator = f\"/table:messages/key:{os.environ['GATE_KEY']}/\"\n"
            "base_store = s1_crush.EvidenceStore\n"
            "\n"
            "class GatedStore(base_store):\n"
            "    def __init__(self, *args, **kwargs):\n"
            "        self._gate_event_id = None\n"
            "        super().__init__(*args, **kwargs)\n"
            "\n"
            "    def put_event(self, *args, **kwargs):\n"
            "        event_id, created = super().put_event(*args, **kwargs)\n"
            "        if gate_locator in kwargs.get('source_locator', ''):\n"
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
            "s1_crush.EvidenceStore = GatedStore\n"
            "raise SystemExit(s1_crush.main(sys.argv[2:]))\n",
            encoding="utf-8",
        )

        bin_dir = Path(__file__).resolve().parent.parent / "bin"
        script = bin_dir / "s1_crush.py"
        scan_args = [
            "--db",
            str(self.root / "s1.sqlite3"),
            "--cas",
            str(self.root / "cas"),
            "scan",
            "--registry",
            str(self.registry),
            "--no-global",
            "--checkpoint-every",
            "2",
        ]
        cmd = [sys.executable, "-I", str(harness), str(bin_dir), *scan_args]
        env = dict(
            os.environ,
            READY_FIFO=str(ready_fifo),
            GATE_FIFO=str(gate_fifo),
            AFTER_GATE_FILE=str(after_gate),
            GATE_KEY=gate_key,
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
                        f"s1_crush harness exited early rc={proc.returncode}: {stderr}"
                    )
            self.assertTrue(ready, "gate never reached message-5")

            if signal_group:
                os.killpg(proc.pid, signal.SIGTERM)
            else:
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

        self.assertEqual(proc.returncode, adapter.SIGTERM_EXIT_CODE, stderr)
        self.assertEqual(stderr, "")
        self.assertEqual(after_gate.exists(), not signal_group)
        payload = json.loads(stdout)
        self.assertEqual(payload["dry_run"], 0)
        self.assertEqual(payload["files"], 1)
        self.assertEqual(payload["tables"], 5)
        self.assertEqual(payload["created"], 7)  # files, goose, 5 messages
        self.assertEqual(payload["gaps"], 0)
        self.assertTrue(payload["interrupted"])
        self.assertEqual(self._table_checkpoint("files")["committed_locator"], "count=1")
        msg_ckpt = self._table_checkpoint("messages")
        self.assertIsNotNone(msg_ckpt)
        self.assertEqual(msg_ckpt["committed_locator"], "partial=5/6")
        fp = json.loads(msg_ckpt["source_fingerprint"])
        self.assertTrue(fp["partial"])
        self.assertEqual(fp["count"], 5)
        self.assertEqual(fp["total"], 6)
        self.assertIsNone(self._table_checkpoint("read_files"))
        self.assertIsNone(self._table_checkpoint("sessions"))
        self.assertIsNone(self._table_checkpoint("messages", project=second))
        self.assertEqual(self.store.stats()["events"], 7)
        self.assertEqual(self.store.stats()["gaps"], 0)

        resume = subprocess.run(
            [sys.executable, "-I", str(script), *scan_args],
            capture_output=True,
            text=True,
            check=False,
            timeout=20,
        )
        self.assertEqual(resume.returncode, 0, resume.stderr)
        resumed_payload = json.loads(resume.stdout)
        self.assertNotIn("interrupted", resumed_payload)
        self.assertEqual(resumed_payload["files"], 2)
        self.assertEqual(resumed_payload["created"], 8)  # 3 left in p1 + 5 in p2
        self.assertEqual(resumed_payload["gaps"], 1)  # vanished registry path now swept
        self.assertEqual(self.store.stats()["events"], 15)
        distinct_locators = self.store.db.execute(
            "SELECT COUNT(DISTINCT source_uri || ':' || source_locator) FROM event"
        ).fetchone()[0]
        self.assertEqual(distinct_locators, 15)
        self.assertEqual(
            self._table_checkpoint("messages")["committed_locator"], "count=6"
        )
        self.assertEqual(
            self._table_checkpoint("read_files")["committed_locator"], "count=1"
        )
        self.assertEqual(
            self._table_checkpoint("sessions")["committed_locator"], "count=1"
        )
        self.assertEqual(
            self._table_checkpoint("messages", project=second)["committed_locator"],
            "count=1",
        )

    def test_subprocess_sigterm_flushes_partial_progress_and_resumes(self) -> None:
        self._run_gated_sigterm_scan(signal_group=False)

    def test_subprocess_sigterm_process_group_flushes_and_resumes(self) -> None:
        self._run_gated_sigterm_scan(signal_group=True)


if __name__ == "__main__":
    unittest.main()
