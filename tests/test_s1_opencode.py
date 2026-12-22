#!/usr/bin/env python3
"""Tests for the OpenCode-family read-only SQLite adapter."""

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
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "bin"))

import s1_evidence as s1  # noqa: E402
import s1_opencode as adapter  # noqa: E402

SCHEMA = """
CREATE TABLE session (
  id TEXT PRIMARY KEY, project_id TEXT, workspace_id TEXT, parent_id TEXT,
  slug TEXT, directory TEXT, path TEXT, title TEXT, version TEXT,
  time_created INTEGER NOT NULL, time_updated INTEGER NOT NULL,
  cost REAL DEFAULT 0, tokens_input INTEGER DEFAULT 0
);
CREATE TABLE session_v2 (
  id TEXT PRIMARY KEY, project_id TEXT, workspace_id TEXT, parent_id TEXT,
  fork_session_id TEXT, fork_boundary TEXT, slug TEXT, directory TEXT,
  path TEXT, title TEXT, version TEXT, time_created INTEGER NOT NULL,
  time_updated INTEGER NOT NULL, cost REAL DEFAULT 0
);
CREATE TABLE message (
  id TEXT PRIMARY KEY, session_id TEXT NOT NULL, time_created INTEGER NOT NULL,
  time_updated INTEGER NOT NULL, data TEXT NOT NULL
);
CREATE TABLE part (
  id TEXT PRIMARY KEY, message_id TEXT NOT NULL, session_id TEXT NOT NULL,
  time_created INTEGER NOT NULL, time_updated INTEGER NOT NULL, data TEXT NOT NULL
);
CREATE TABLE session_message (
  id TEXT PRIMARY KEY, session_id TEXT NOT NULL, type TEXT NOT NULL,
  seq INTEGER NOT NULL, time_created INTEGER NOT NULL,
  time_updated INTEGER NOT NULL, data TEXT NOT NULL
);
CREATE TABLE credential (id TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE account (id TEXT PRIMARY KEY, access_token TEXT NOT NULL);
"""


class SQLiteAdapterTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.store = s1.EvidenceStore(self.root / "s1.sqlite3", self.root / "cas")
        self.source = self.root / "opencode.db"
        con = sqlite3.connect(self.source)
        con.executescript(SCHEMA)
        con.execute(
            "INSERT INTO session VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                "s1",
                "p1",
                None,
                None,
                "slug",
                "/workspace",
                None,
                "fixture",
                "test",
                1_780_000_000_000,
                1_780_000_000_000,
                0,
                0,
            ),
        )
        con.execute(
            "INSERT INTO session_v2 VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                "s2",
                "p1",
                None,
                None,
                None,
                None,
                "slug2",
                "/workspace",
                None,
                "fixture2",
                "test",
                1_780_000_000_100,
                1_780_000_000_100,
                0,
            ),
        )
        con.execute(
            "INSERT INTO message VALUES (?,?,?,?,?)",
            (
                "m1",
                "s1",
                1_780_000_000_200,
                1_780_000_000_200,
                json.dumps({"role": "user", "content": "synthetic user fixture"}),
            ),
        )
        con.execute(
            "INSERT INTO part VALUES (?,?,?,?,?,?)",
            (
                "p1",
                "m1",
                "s1",
                1_780_000_000_300,
                1_780_000_000_300,
                json.dumps({"type": "tool", "tool": "FixtureTool", "callID": "call-1"}),
            ),
        )
        con.execute(
            "INSERT INTO session_message VALUES (?,?,?,?,?,?,?)",
            (
                "sm1",
                "s2",
                "message",
                1,
                1_780_000_000_400,
                1_780_000_000_400,
                json.dumps({"role": "assistant", "content": []}),
            ),
        )
        con.execute("INSERT INTO credential VALUES (?,?)", ("cred", "fixture-secret"))
        con.execute("INSERT INTO account VALUES (?,?)", ("account", "fixture-token"))
        con.commit()
        con.close()

    def tearDown(self) -> None:
        self.store.close()
        self._tmp.cleanup()

    def sink(self, **kwargs):
        return adapter.sink(self.store, self.source, **kwargs)

    def table_checkpoint(self, table: str):
        return self.store.checkpoint(
            adapter.PRODUCER, adapter.checkpoint_uri(adapter.PRODUCER, table)
        )


class TestSQLiteIngest(SQLiteAdapterTestCase):
    def test_ingests_v1_and_v2_content_tables(self) -> None:
        result = self.sink()
        self.assertEqual((result["read"], result["created"]), (5, 5))
        self.assertEqual(self.store.stats()["events"], 5)
        row = self.store.db.execute(
            "SELECT role,origin,tool_name,tool_call_id,sensitivity,redaction_state "
            "FROM event WHERE event_type='part.tool'"
        ).fetchone()
        self.assertEqual((row["role"], row["origin"]), ("assistant", "model"))
        self.assertEqual(
            (row["tool_name"], row["tool_call_id"]), ("FixtureTool", "call-1")
        )
        self.assertEqual(row["sensitivity"], "sensitive")
        self.assertEqual(row["redaction_state"], "none")

    def test_unchanged_rerun_is_idempotent(self) -> None:
        self.sink()
        result = self.sink()
        self.assertEqual((result["read"], result["created"]), (0, 0))
        self.assertEqual(self.store.stats()["events"], 5)

    def test_resume_after_append(self) -> None:
        self.sink()
        con = sqlite3.connect(self.source)
        con.execute(
            "INSERT INTO part VALUES (?,?,?,?,?,?)",
            (
                "p2",
                "m1",
                "s1",
                1_780_000_000_500,
                1_780_000_000_500,
                json.dumps({"type": "text", "text": "synthetic append"}),
            ),
        )
        con.commit()
        con.close()
        result = self.sink()
        self.assertEqual((result["read"], result["created"]), (1, 1))
        self.assertEqual(self.store.stats()["events"], 6)

    def test_mutable_columns_do_not_change_evidence(self) -> None:
        self.sink()
        con = sqlite3.connect(self.source)
        con.execute("UPDATE part SET time_updated=time_updated+1")
        con.execute(
            "UPDATE session SET time_updated=time_updated+1,cost=9,tokens_input=99"
        )
        con.commit()
        con.close()
        result = self.sink()
        self.assertEqual((result["read"], result["created"], result["gaps"]), (0, 0, 0))

    def test_changed_high_water_content_is_new_evidence_and_gap(self) -> None:
        self.sink()
        con = sqlite3.connect(self.source)
        con.execute(
            "UPDATE part SET data=? WHERE id='p1'",
            (json.dumps({"type": "text", "text": "revised"}),),
        )
        con.commit()
        con.close()
        result = self.sink()
        self.assertEqual(result["created"], 1)
        self.assertEqual(result["gaps"], 1)
        self.assertEqual(self.store.stats()["events"], 6)
        self.assertEqual(self.sink()["created"], 0)

    def test_allow_list_never_opens_credentials_or_secret_sibling_files(self) -> None:
        siblings = {
            "auth.json": '{"token":"SIBLING_AUTH_SENTINEL"}',
            "token.txt": "SIBLING_TOKEN_SENTINEL",
            "credentials.toml": 'key = "SIBLING_CREDENTIAL_SENTINEL"',
        }
        for name, content in siblings.items():
            (self.root / name).write_text(content)
        real_connect = sqlite3.connect
        opened = []

        def tracked_connect(database, *args, **kwargs):
            opened.append(str(database))
            return real_connect(database, *args, **kwargs)

        with patch.object(adapter.sqlite3, "connect", side_effect=tracked_connect):
            result = self.sink()
        self.assertEqual(result["failed"], 0)
        self.assertEqual(len(opened), 1)
        self.assertIn("opencode.db", opened[0])
        payloads = [
            self.store.get_bytes(row[0])
            for row in self.store.db.execute("SELECT sha256 FROM raw_object")
        ]
        combined = b"\n".join(payloads)
        for sentinel in (
            "SIBLING_AUTH_SENTINEL",
            "SIBLING_TOKEN_SENTINEL",
            "SIBLING_CREDENTIAL_SENTINEL",
            "fixture-secret",
            "fixture-token",
        ):
            self.assertNotIn(sentinel.encode(), combined)

    def test_missing_source_records_gap_and_preserves_checkpoint(self) -> None:
        self.sink()
        before = self.table_checkpoint("part")["committed_locator"]
        self.source.unlink()
        result = self.sink()
        after = self.table_checkpoint("part")["committed_locator"]
        self.assertEqual((result["failed"], result["gaps"]), (1, 1))
        self.assertEqual(before, after)

    def test_truncated_source_records_gap_without_advancing_checkpoint(self) -> None:
        self.sink()
        before = self.table_checkpoint("part")["committed_locator"]
        self.source.write_bytes(self.source.read_bytes()[:64])
        result = self.sink()
        after = self.table_checkpoint("part")["committed_locator"]
        self.assertEqual(result["failed"], 1)
        self.assertGreaterEqual(result["gaps"], 1)
        self.assertEqual(before, after)

    def test_dry_run_does_not_write_events_or_checkpoints(self) -> None:
        result = self.sink(dry_run=True)
        self.assertEqual(result["read"], 5)
        self.assertEqual(result["created"], 0)
        self.assertEqual(self.store.stats()["events"], 0)
        self.assertIsNone(self.table_checkpoint("part"))


class TestSQLitePeriodicCheckpoint(SQLiteAdapterTestCase):
    def _insert_messages(self, start: int, end: int) -> None:
        con = sqlite3.connect(self.source)
        for idx in range(start, end + 1):
            con.execute(
                "INSERT INTO message VALUES (?,?,?,?,?)",
                (
                    f"m{idx}",
                    "s1",
                    1_780_000_000_200 + idx,
                    1_780_000_000_200 + idx,
                    json.dumps({"role": "user", "content": f"synthetic msg {idx}"}),
                ),
            )
        con.commit()
        con.close()

    def _insert_parts(self, start: int, end: int) -> None:
        con = sqlite3.connect(self.source)
        for idx in range(start, end + 1):
            con.execute(
                "INSERT INTO part VALUES (?,?,?,?,?,?)",
                (
                    f"p{idx}",
                    "m1",
                    "s1",
                    1_780_000_000_300 + idx,
                    1_780_000_000_300 + idx,
                    json.dumps({"type": "text", "text": f"synthetic part {idx}"}),
                ),
            )
        con.commit()
        con.close()

    def _message_checkpoint_calls(self, spy) -> list[str]:
        msg_uri = adapter.checkpoint_uri(adapter.PRODUCER, "message")
        return [
            call.kwargs["committed_locator"]
            for call in spy.call_args_list
            if call.args[1] == msg_uri
        ]

    def test_periodic_checkpoint_exact_multiple_no_trailing_duplicate(self) -> None:
        self._insert_messages(2, 6)
        with patch.object(
            self.store, "set_checkpoint", wraps=self.store.set_checkpoint
        ) as spy:
            result = self.sink(checkpoint_every=2)
        self.assertEqual(
            result,
            {
                "files": 1,
                "tables": 5,
                "read": 10,
                "created": 10,
                "skipped": 0,
                "gaps": 0,
                "failed": 0,
            },
        )
        self.assertNotIn("interrupted", result)
        self.assertEqual(self._message_checkpoint_calls(spy), ["2", "4", "6"])
        ckpt = self.table_checkpoint("message")
        self.assertIsNotNone(ckpt)
        self.assertEqual(ckpt["committed_locator"], "6")
        self.assertTrue(ckpt["source_fingerprint"].startswith("6;m6;"))

    def test_periodic_checkpoint_remainder_and_zero_end_of_table_only(self) -> None:
        self._insert_messages(2, 5)
        with patch.object(
            self.store, "set_checkpoint", wraps=self.store.set_checkpoint
        ) as spy:
            self.sink(checkpoint_every=2)
        self.assertEqual(self._message_checkpoint_calls(spy), ["2", "4", "5"])

        # checkpoint_every=0 flushes only once at the end of each table.
        fresh_store = s1.EvidenceStore(
            self.root / "s1-zero.sqlite3", self.root / "cas-zero"
        )
        try:
            with patch.object(
                fresh_store, "set_checkpoint", wraps=fresh_store.set_checkpoint
            ) as spy:
                result = adapter.sink(fresh_store, self.source, checkpoint_every=0)
            self.assertNotIn("interrupted", result)
            self.assertEqual(result["created"], 9)
            self.assertEqual(self._message_checkpoint_calls(spy), ["5"])
        finally:
            fresh_store.close()

    def test_dry_run_with_checkpoint_every_writes_no_checkpoints(self) -> None:
        self._insert_messages(2, 5)
        with patch.object(
            self.store, "set_checkpoint", wraps=self.store.set_checkpoint
        ) as spy:
            result = self.sink(dry_run=True, checkpoint_every=1)
        self.assertEqual(result["read"], 9)
        self.assertEqual(result["created"], 0)
        self.assertNotIn("interrupted", result)
        self.assertEqual(spy.call_count, 0)
        self.assertEqual(self.store.stats()["events"], 0)
        self.assertIsNone(self.table_checkpoint("message"))

    def test_checkpoint_every_rejects_negative_and_bool(self) -> None:
        for bad in (-1, True, False):
            with self.subTest(checkpoint_every=bad), self.assertRaises(ValueError):
                self.sink(checkpoint_every=bad)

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
                    "--source-db",
                    str(self.source),
                    "sink",
                    "--checkpoint-every",
                    "2",
                ]
            )
        self.assertEqual(rc, 0)
        self.assertEqual(
            json.loads(stdout.getvalue()),
            {
                "dry_run": False,
                "files": 1,
                "tables": 5,
                "read": 8,
                "created": 8,
                "skipped": 0,
                "gaps": 0,
                "failed": 0,
            },
        )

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
                        "--source-db",
                        str(self.source),
                        "sink",
                        "--checkpoint-every",
                        bad,
                    ]
                )
            self.assertEqual(ctx.exception.code, 2)
            self.assertIn("--checkpoint-every", stderr.getvalue())
        self.assertFalse(never_db.exists())
        self.assertFalse(never_cas.exists())
        self.assertIs(signal.getsignal(signal.SIGTERM), prev_handler)

    def test_should_stop_before_open_and_zero_progress_table(self) -> None:
        with patch.object(adapter, "open_source", wraps=adapter.open_source) as open_spy:
            result = self.sink(should_stop=lambda: True)
        self.assertEqual(
            result,
            {
                "files": 0,
                "tables": 0,
                "read": 0,
                "created": 0,
                "skipped": 0,
                "gaps": 0,
                "failed": 0,
                "interrupted": True,
            },
        )
        self.assertEqual(open_spy.call_count, 0)
        self.assertEqual(self.store.stats()["gaps"], 0)
        self.assertIsNone(self.table_checkpoint("session"))

        # Stopping right after open_source returns leaves files=0 and tables=0.
        stop_after_open = False
        real_open = adapter.open_source

        def open_then_stop(path: Path) -> sqlite3.Connection:
            nonlocal stop_after_open
            con = real_open(path)
            stop_after_open = True
            return con

        with patch.object(adapter, "open_source", side_effect=open_then_stop):
            after_open = self.sink(should_stop=lambda: stop_after_open)
        self.assertEqual(after_open["files"], 0)
        self.assertEqual(after_open["tables"], 0)
        self.assertTrue(after_open["interrupted"])

        # Stopping right after session completes skips session_v2 cleanly.
        stop_after_session = False
        real_set_cp = self.store.set_checkpoint
        session_uri = adapter.checkpoint_uri(adapter.PRODUCER, "session")

        def cp_then_stop(*args, **kwargs):
            nonlocal stop_after_session
            real_set_cp(*args, **kwargs)
            if args[1] == session_uri:
                stop_after_session = True

        with patch.object(self.store, "set_checkpoint", side_effect=cp_then_stop):
            between = self.sink(should_stop=lambda: stop_after_session)
        self.assertEqual(between["tables"], 1)
        self.assertEqual(between["read"], 1)
        self.assertEqual(between["created"], 1)
        self.assertTrue(between["interrupted"])
        self.assertIsNone(self.table_checkpoint("session_v2"))

        # Stopping right after session_v2 query execute (even after reset_checkpoint)
        # must not increment tables or write a bogus 0;; checkpoint.
        self.sink()
        con = sqlite3.connect(self.source)
        con.execute("UPDATE session_v2 SET title='changed' WHERE id='s2'")
        con.commit()
        con.close()
        prior_v2 = self.table_checkpoint("session_v2")
        self.assertIsNotNone(prior_v2)

        stop_on_v2_query = False

        class ProxyConnection:
            def __init__(self, inner: sqlite3.Connection) -> None:
                self._inner = inner

            def execute(self, sql: str, params=()):
                nonlocal stop_on_v2_query
                cur = self._inner.execute(sql, params)
                if sql.startswith("SELECT rowid AS _s1_rowid") and '"session_v2"' in sql:
                    stop_on_v2_query = True
                return cur

            def close(self) -> None:
                self._inner.close()

        with patch.object(
            adapter,
            "open_source",
            side_effect=lambda p: ProxyConnection(real_open(p)),
        ):
            stopped_v2 = self.sink(should_stop=lambda: stop_on_v2_query)
        self.assertEqual(stopped_v2["tables"], 1)
        self.assertTrue(stopped_v2["interrupted"])
        after_v2 = self.table_checkpoint("session_v2")
        self.assertEqual(after_v2["source_fingerprint"], prior_v2["source_fingerprint"])
        self.assertEqual(after_v2["committed_locator"], prior_v2["committed_locator"])

    def test_should_stop_mid_table_flushes_skips_remaining_and_resumes(self) -> None:
        self._insert_messages(2, 6)
        self._insert_parts(2, 2)
        base_events = 2  # session + session_v2

        def stop_after_three_messages() -> bool:
            return self.store.stats()["events"] >= base_events + 3

        interrupted = self.sink(
            checkpoint_every=10, should_stop=stop_after_three_messages
        )
        self.assertEqual(
            interrupted,
            {
                "files": 1,
                "tables": 3,
                "read": 5,
                "created": 5,
                "skipped": 0,
                "gaps": 0,
                "failed": 0,
                "interrupted": True,
            },
        )
        self.assertEqual(self.table_checkpoint("message")["committed_locator"], "3")
        self.assertIsNone(self.table_checkpoint("part"))
        self.assertIsNone(self.table_checkpoint("session_message"))

        resumed = self.sink(checkpoint_every=10)
        self.assertEqual(
            resumed,
            {
                "files": 1,
                "tables": 5,
                "read": 6,
                "created": 6,
                "skipped": 0,
                "gaps": 0,
                "failed": 0,
            },
        )
        self.assertNotIn("interrupted", resumed)
        self.assertEqual(self.store.stats()["events"], 11)
        distinct_locators = self.store.db.execute(
            "SELECT COUNT(DISTINCT source_locator) FROM event"
        ).fetchone()[0]
        self.assertEqual(distinct_locators, 11)

    def test_source_mutated_first_record_after_reset_writes_no_bogus_checkpoint(
        self,
    ) -> None:
        self.sink()
        con = sqlite3.connect(self.source)
        con.execute(
            "UPDATE message SET data=? WHERE id='m1'",
            (json.dumps({"role": "user", "content": "rewritten"}),),
        )
        con.commit()
        con.close()
        prior_msg = self.table_checkpoint("message")
        self.assertIsNotNone(prior_msg)

        real_put_event = self.store.put_event

        def mutate_message(*args, **kwargs):
            if kwargs.get("source_locator", "").startswith("message:"):
                raise s1.SourceMutated("collision")
            return real_put_event(*args, **kwargs)

        with (
            patch.object(self.store, "put_event", side_effect=mutate_message),
            patch.object(
                self.store, "set_checkpoint", wraps=self.store.set_checkpoint
            ) as spy,
        ):
            result = self.sink(checkpoint_every=2)
        self.assertEqual(result["failed"], 1)
        self.assertEqual(result["skipped"], 1)
        self.assertEqual(result["gaps"], 2)  # high-water reset gap + collision gap
        self.assertNotIn("interrupted", result)
        self.assertEqual(self._message_checkpoint_calls(spy), [])
        after_msg = self.table_checkpoint("message")
        self.assertEqual(after_msg["committed_locator"], prior_msg["committed_locator"])
        self.assertEqual(
            after_msg["source_fingerprint"], prior_msg["source_fingerprint"]
        )

    def test_source_mutated_after_periodic_checkpoint_preserves_earlier(self) -> None:
        self._insert_messages(2, 5)
        real_put_event = self.store.put_event

        def mutate_on_m3(*args, **kwargs):
            if kwargs.get("source_locator", "").startswith("message:m3#"):
                raise s1.SourceMutated("collision")
            return real_put_event(*args, **kwargs)

        with (
            patch.object(self.store, "put_event", side_effect=mutate_on_m3),
            patch.object(
                self.store, "set_checkpoint", wraps=self.store.set_checkpoint
            ) as spy,
        ):
            result = self.sink(checkpoint_every=2)
        self.assertEqual(result["failed"], 1)
        self.assertEqual(result["skipped"], 1)
        self.assertEqual(result["gaps"], 1)
        self.assertNotIn("interrupted", result)
        self.assertEqual(self._message_checkpoint_calls(spy), ["2"])
        ckpt = self.table_checkpoint("message")
        self.assertIsNotNone(ckpt)
        self.assertEqual(ckpt["committed_locator"], "2")
        self.assertTrue(ckpt["source_fingerprint"].startswith("2;m2;"))

    def test_sqlite_error_mid_loop_preserves_earlier_checkpoint(self) -> None:
        self._insert_messages(2, 5)
        real_put_event = self.store.put_event

        def fail_on_m4(*args, **kwargs):
            if kwargs.get("source_locator", "").startswith("message:m4#"):
                raise sqlite3.OperationalError("simulated read error")
            return real_put_event(*args, **kwargs)

        with (
            patch.object(self.store, "put_event", side_effect=fail_on_m4),
            patch.object(
                self.store, "set_checkpoint", wraps=self.store.set_checkpoint
            ) as spy,
        ):
            result = self.sink(checkpoint_every=2)
        self.assertEqual(result["failed"], 1)
        self.assertEqual(result["gaps"], 1)
        self.assertNotIn("interrupted", result)
        self.assertEqual(self._message_checkpoint_calls(spy), ["2"])
        self.assertEqual(self.table_checkpoint("message")["committed_locator"], "2")

    def test_assign_conversation_failure_does_not_advance_checkpoint(self) -> None:
        real_assign = self.store.assign_conversation
        seen_msg_event: str | None = None
        real_put_event = self.store.put_event

        def track_put(*args, **kwargs):
            nonlocal seen_msg_event
            event_id, created = real_put_event(*args, **kwargs)
            if kwargs.get("source_locator", "").startswith("message:m1#"):
                seen_msg_event = event_id
            return event_id, created

        def fail_assign(event_id, *args, **kwargs):
            if event_id == seen_msg_event:
                raise sqlite3.OperationalError("assign failed")
            return real_assign(event_id, *args, **kwargs)

        with (
            patch.object(self.store, "put_event", side_effect=track_put),
            patch.object(self.store, "assign_conversation", side_effect=fail_assign),
        ):
            result = self.sink(checkpoint_every=1)
        self.assertEqual(result["failed"], 1)
        self.assertEqual(result["gaps"], 1)
        self.assertIsNone(self.table_checkpoint("message"))

    def test_reset_empty_table_uninterrupted_clears_checkpoint(self) -> None:
        self.sink()
        self.assertEqual(self.table_checkpoint("part")["committed_locator"], "1")
        con = sqlite3.connect(self.source)
        con.execute("DELETE FROM part")
        con.commit()
        con.close()
        result = self.sink()
        self.assertEqual(result["failed"], 0)
        self.assertEqual(result["gaps"], 1)
        self.assertNotIn("interrupted", result)
        ckpt = self.table_checkpoint("part")
        self.assertEqual(ckpt["committed_locator"], "0")
        self.assertEqual(ckpt["source_fingerprint"], "0;;")

    def test_main_sigterm_before_open_returns_143_and_restores_handler(self) -> None:
        args = [
            "--db",
            str(self.root / "sig.sqlite3"),
            "--cas",
            str(self.root / "sig-cas"),
            "--source-db",
            str(self.source),
            "sink",
        ]
        prev_handler = signal.getsignal(signal.SIGTERM)
        real_open = adapter.open_source

        def open_after_sigterm(path: Path) -> sqlite3.Connection:
            os.kill(os.getpid(), signal.SIGTERM)
            return real_open(path)

        stdout = StringIO()
        with (
            patch.object(adapter, "open_source", side_effect=open_after_sigterm),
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

        def fail_after_sigterm(_path: Path) -> sqlite3.Connection:
            os.kill(os.getpid(), signal.SIGTERM)
            raise sqlite3.OperationalError("busy")

        stdout = StringIO()
        with (
            patch.object(adapter, "open_source", side_effect=fail_after_sigterm),
            redirect_stdout(stdout),
        ):
            rc = adapter.main(args)
        self.assertEqual(rc, adapter.SIGTERM_EXIT_CODE)
        payload = json.loads(stdout.getvalue())
        self.assertTrue(payload["interrupted"])
        self.assertEqual(payload["failed"], 1)
        self.assertEqual(payload["gaps"], 1)
        self.assertIs(signal.getsignal(signal.SIGTERM), prev_handler)

    def _run_gated_sigterm_sink(self, *, signal_group: bool) -> None:
        self._insert_messages(2, 6)
        self._insert_parts(2, 2)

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
            "import s1_opencode\n"
            "\n"
            "ready_fifo = os.environ['READY_FIFO']\n"
            "gate_fifo = os.environ['GATE_FIFO']\n"
            "after_gate = os.environ['AFTER_GATE_FILE']\n"
            "base_store = s1_opencode.EvidenceStore\n"
            "\n"
            "class GatedStore(base_store):\n"
            "    def __init__(self, *args, **kwargs):\n"
            "        self._gate_event_id = None\n"
            "        super().__init__(*args, **kwargs)\n"
            "\n"
            "    def put_event(self, *args, **kwargs):\n"
            "        event_id, created = super().put_event(*args, **kwargs)\n"
            "        if kwargs.get('source_locator', '').startswith('message:m5#'):\n"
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
            "s1_opencode.EvidenceStore = GatedStore\n"
            "raise SystemExit(s1_opencode.main(sys.argv[2:]))\n",
            encoding="utf-8",
        )

        bin_dir = Path(__file__).resolve().parent.parent / "bin"
        script = bin_dir / "s1_opencode.py"
        sink_args = [
            "--db",
            str(self.root / "s1.sqlite3"),
            "--cas",
            str(self.root / "cas"),
            "--source-db",
            str(self.source),
            "sink",
            "--checkpoint-every",
            "2",
        ]
        cmd = [sys.executable, "-I", str(harness), str(bin_dir), *sink_args]
        env = dict(
            os.environ,
            READY_FIFO=str(ready_fifo),
            GATE_FIFO=str(gate_fifo),
            AFTER_GATE_FILE=str(after_gate),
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
                        f"s1_opencode harness exited early rc={proc.returncode}: {stderr}"
                    )
            self.assertTrue(ready, "gate never reached message m5")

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
        self.assertEqual(
            json.loads(stdout),
            {
                "dry_run": False,
                "files": 1,
                "tables": 3,
                "read": 7,
                "created": 7,
                "skipped": 0,
                "gaps": 0,
                "failed": 0,
                "interrupted": True,
            },
        )
        self.assertEqual(self.table_checkpoint("session")["committed_locator"], "1")
        self.assertEqual(self.table_checkpoint("session_v2")["committed_locator"], "1")
        msg_ckpt = self.table_checkpoint("message")
        self.assertIsNotNone(msg_ckpt)
        self.assertEqual(msg_ckpt["committed_locator"], "5")
        self.assertTrue(msg_ckpt["source_fingerprint"].startswith("5;m5;"))
        self.assertIsNone(self.table_checkpoint("part"))
        self.assertIsNone(self.table_checkpoint("session_message"))
        self.assertEqual(self.store.stats()["events"], 7)

        resume = subprocess.run(
            [sys.executable, "-I", str(script), *sink_args],
            capture_output=True,
            text=True,
            check=False,
            timeout=20,
        )
        self.assertEqual(resume.returncode, 0, resume.stderr)
        self.assertEqual(
            json.loads(resume.stdout),
            {
                "dry_run": False,
                "files": 1,
                "tables": 5,
                "read": 4,
                "created": 4,
                "skipped": 0,
                "gaps": 0,
                "failed": 0,
            },
        )
        self.assertEqual(self.store.stats()["events"], 11)
        distinct_locators = self.store.db.execute(
            "SELECT COUNT(DISTINCT source_locator) FROM event"
        ).fetchone()[0]
        self.assertEqual(distinct_locators, 11)
        self.assertEqual(self.table_checkpoint("message")["committed_locator"], "6")
        self.assertEqual(self.table_checkpoint("part")["committed_locator"], "2")
        self.assertEqual(
            self.table_checkpoint("session_message")["committed_locator"], "1"
        )

    def test_subprocess_sigterm_flushes_partial_progress_and_resumes(self) -> None:
        self._run_gated_sigterm_sink(signal_group=False)

    def test_subprocess_sigterm_process_group_flushes_and_resumes(self) -> None:
        self._run_gated_sigterm_sink(signal_group=True)


if __name__ == "__main__":
    unittest.main()
