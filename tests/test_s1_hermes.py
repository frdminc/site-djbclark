#!/usr/bin/env python3
"""Tests for the Hermes event sink.

The property that needs protecting here is that Hermes rewriting a row's
*status* (observed/active/compacted) must not look like the evidence changing,
while a change to its *content* must.
"""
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
import s1_hermes as sink  # noqa: E402

SCHEMA = """
CREATE TABLE messages (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  session_id TEXT NOT NULL,
  role TEXT NOT NULL,
  content TEXT,
  tool_call_id TEXT,
  tool_calls TEXT,
  tool_name TEXT,
  timestamp REAL NOT NULL,
  token_count INTEGER,
  finish_reason TEXT,
  reasoning TEXT,
  reasoning_content TEXT,
  reasoning_details TEXT,
  codex_reasoning_items TEXT,
  codex_message_items TEXT,
  platform_message_id TEXT,
  observed INTEGER DEFAULT 0,
  active INTEGER NOT NULL DEFAULT 1,
  compacted INTEGER NOT NULL DEFAULT 0,
  effect_disposition TEXT,
  api_content TEXT,
  display_kind TEXT,
  display_metadata TEXT
);
"""


class HermesSinkTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        root = Path(self._tmp.name)
        self.store = s1.EvidenceStore(root / "s1.sqlite3", root / "cas")
        self.state = root / "state.db"
        con = sqlite3.connect(self.state)
        con.executescript(SCHEMA)
        con.commit()
        con.close()

    def tearDown(self) -> None:
        self.store.close()
        self._tmp.cleanup()

    def add(self, role="user", content="hello", session="s1", **kw):
        con = sqlite3.connect(self.state)
        cols = dict(session_id=session, role=role, content=content,
                    timestamp=1787500000.0)
        cols.update(kw)
        keys = ",".join(cols)
        con.execute(f"INSERT INTO messages ({keys}) VALUES ({','.join('?' * len(cols))})",
                    tuple(cols.values()))
        con.commit()
        con.close()

    def run_sink(self, **kw):
        return sink.sink(self.store, self.state, **kw)


class TestBasicSink(HermesSinkTestCase):
    def test_ingests_messages(self) -> None:
        self.add(content="first")
        self.add(role="assistant", content="second")
        r = self.run_sink()
        self.assertEqual((r["read"], r["created"]), (2, 2))
        self.assertEqual(self.store.stats()["events"], 2)

    def test_resumes_and_does_not_reingest(self) -> None:
        self.add(content="first")
        self.run_sink()
        self.add(content="second")
        r = self.run_sink()
        self.assertEqual(r["read"], 1, "should read only the new row")
        self.assertEqual(self.store.stats()["events"], 2)

    def test_rerun_with_no_new_rows_is_a_noop(self) -> None:
        self.add()
        self.run_sink()
        r = self.run_sink()
        self.assertEqual((r["read"], r["created"]), (0, 0))

    def test_roles_and_tool_fields_map(self) -> None:
        self.add(role="tool", content="result", tool_name="Bash",
                 tool_call_id="call-1")
        self.run_sink()
        row = self.store.db.execute(
            "SELECT role, origin, event_type, tool_name, tool_call_id FROM event").fetchone()
        self.assertEqual(row["role"], "tool")
        self.assertEqual(row["origin"], "tool")
        self.assertEqual(row["event_type"], "message.tool")
        self.assertEqual(row["tool_name"], "Bash")
        self.assertEqual(row["tool_call_id"], "call-1")

    def test_unknown_role_still_retained(self) -> None:
        self.add(role="session_meta", content="{}")
        self.run_sink()
        self.assertEqual(self.store.stats()["events"], 1)

    def test_dry_run_writes_nothing(self) -> None:
        self.add()
        r = self.run_sink(dry_run=True)
        self.assertEqual(r["read"], 1)
        self.assertEqual(self.store.stats()["events"], 0)


class TestMutabilityHandling(HermesSinkTestCase):
    """The core correctness property of this adapter."""

    def _mutate(self, sql: str) -> None:
        con = sqlite3.connect(self.state)
        con.execute(sql)
        con.commit()
        con.close()

    def test_status_flag_changes_do_not_look_like_mutation(self) -> None:
        # Hermes marks rows observed/compacted as conversations age. That must
        # not be mistaken for the evidence changing.
        self.add(content="stable")
        self.run_sink()
        for sql in ("UPDATE messages SET observed=1",
                    "UPDATE messages SET compacted=1",
                    "UPDATE messages SET active=0",
                    "UPDATE messages SET display_kind='collapsed'"):
            self._mutate(sql)
        # force a re-read of the same row by rewinding the checkpoint
        self.store.set_checkpoint(sink.PRODUCER, self.state.resolve().as_uri(),
                                  source_fingerprint="messages:max=0",
                                  committed_locator="messages:0",
                                  adapter_version="test")
        r = self.run_sink()
        self.assertEqual(r["read"], 1)
        self.assertEqual(r["created"], 0, "same content must be recognised, not duplicated")
        self.assertEqual(r["skipped"], 0, "status change must not register as mutation")
        self.assertEqual(self.store.stats()["gaps"], 0)

    def test_content_change_is_recorded_as_a_gap(self) -> None:
        self.add(content="original")
        self.run_sink()
        self._mutate("UPDATE messages SET content='rewritten'")
        self.store.set_checkpoint(sink.PRODUCER, self.state.resolve().as_uri(),
                                  source_fingerprint="messages:max=0",
                                  committed_locator="messages:0",
                                  adapter_version="test")
        r = self.run_sink()
        self.assertEqual(r["skipped"], 1)
        self.assertEqual(self.store.stats()["gaps"], 1)

    def test_row_bytes_exclude_mutable_columns(self) -> None:
        self.add()
        con = sqlite3.connect(self.state)
        con.row_factory = sqlite3.Row
        row = con.execute("SELECT * FROM messages").fetchone()
        con.close()
        payload = json.loads(sink.row_bytes(row))
        for col in sink.MUTABLE_COLUMNS:
            self.assertNotIn(col, payload)
        for col in ("id", "session_id", "role", "content", "timestamp"):
            self.assertIn(col, payload)


class TestGroupingAndTime(HermesSinkTestCase):
    def test_conversation_grouped_by_session(self) -> None:
        self.add(session="abc")
        self.add(session="abc", role="assistant")
        self.add(session="other")
        self.run_sink()
        self.assertEqual(len(list(self.store.conversation("hermes:abc"))), 2)

    def test_epoch_timestamp_converted_to_z_suffixed_utc(self) -> None:
        self.add()
        self.run_sink()
        ts = self.store.db.execute("SELECT ts_utc, ts_source FROM event").fetchone()
        self.assertTrue(ts["ts_utc"].endswith("Z"))
        self.assertEqual(ts["ts_source"], "producer")

    def test_bad_timestamp_falls_back_honestly(self) -> None:
        self.add()
        con = sqlite3.connect(self.state)
        con.execute("UPDATE messages SET timestamp=0.0")
        con.commit(); con.close()
        # 0.0 is a valid epoch, so assert the honest-fallback path directly
        stamp, source = sink.to_utc(None)
        self.assertEqual(source, "ingest")
        self.assertTrue(stamp.endswith("Z"))

    def test_raw_payload_round_trips(self) -> None:
        self.add(content="exact ✓ payload")
        self.run_sink()
        eid = self.store.db.execute("SELECT event_id FROM event").fetchone()["event_id"]
        self.assertEqual(json.loads(self.store.raw_for(eid))["content"], "exact ✓ payload")


class TestMissingStateDb(unittest.TestCase):
    """Off the Hermes host there is no ~/.hermes/state.db: skip cleanly, never raise."""

    def test_sink_returns_empty_result_when_db_absent(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            store = s1.EvidenceStore(root / "s1.sqlite3", root / "cas")
            try:
                r = sink.sink(store, root / "nope.db")
                self.assertEqual((r["read"], r["created"]), (0, 0))
                self.assertTrue(r["state_db_missing"])
                self.assertEqual(store.stats()["events"], 0)
            finally:
                store.close()

    def test_main_prints_one_line_and_succeeds(self) -> None:
        import contextlib
        import io

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                rc = sink.main(["--db", str(root / "s1.sqlite3"), "--cas", str(root / "cas"),
                                "--state-db", str(root / "nope.db"), "sink"])
            self.assertEqual(rc, 0)
            lines = out.getvalue().strip().splitlines()
            self.assertEqual(len(lines), 1)
            self.assertIn("no state.db", lines[0])
            self.assertFalse((root / "s1.sqlite3").exists(), "must not create an S1 db for nothing")


class TestPeriodicCheckpointAndSigterm(HermesSinkTestCase):
    def _uri(self) -> str:
        return self.state.resolve().as_uri()

    def _checkpoint_calls(self, spy) -> list[str]:
        return [
            call.kwargs["committed_locator"]
            for call in spy.call_args_list
        ]

    def _add_messages(self, count: int) -> None:
        for idx in range(1, count + 1):
            self.add(content=f"msg {idx}", timestamp=1787500000.0 + idx)

    def _checkpoint(self):
        return self.store.checkpoint(sink.PRODUCER, self._uri())

    def test_periodic_checkpoint_exact_multiple_no_trailing_duplicate(self) -> None:
        self._add_messages(6)
        with patch.object(
            self.store, "set_checkpoint", wraps=self.store.set_checkpoint
        ) as spy:
            result = self.run_sink(checkpoint_every=2)
        self.assertEqual(
            result,
            {
                "read": 6,
                "created": 6,
                "skipped": 0,
                "from_id": 0,
                "to_id": 6,
                "source_uri": self._uri(),
            },
        )
        self.assertNotIn("interrupted", result)
        self.assertEqual(
            self._checkpoint_calls(spy),
            ["messages:2", "messages:4", "messages:6"],
        )
        ckpt = self._checkpoint()
        self.assertIsNotNone(ckpt)
        self.assertEqual(ckpt["committed_locator"], "messages:6")
        self.assertEqual(ckpt["source_fingerprint"], "messages:max=6")

    def test_periodic_checkpoint_remainder_and_zero_end_of_scan_only(self) -> None:
        self._add_messages(5)
        with patch.object(
            self.store, "set_checkpoint", wraps=self.store.set_checkpoint
        ) as spy:
            result = self.run_sink(checkpoint_every=2)
        self.assertNotIn("interrupted", result)
        self.assertEqual(
            self._checkpoint_calls(spy),
            ["messages:2", "messages:4", "messages:5"],
        )

        root = Path(self._tmp.name)
        fresh_store = s1.EvidenceStore(root / "s1-zero.sqlite3", root / "cas-zero")
        try:
            with patch.object(
                fresh_store, "set_checkpoint", wraps=fresh_store.set_checkpoint
            ) as spy:
                result_zero = sink.sink(fresh_store, self.state, checkpoint_every=0)
            self.assertNotIn("interrupted", result_zero)
            self.assertEqual(result_zero["created"], 5)
            self.assertEqual(self._checkpoint_calls(spy), ["messages:5"])
        finally:
            fresh_store.close()

    def test_dry_run_with_checkpoint_every_writes_no_checkpoints(self) -> None:
        self._add_messages(5)
        with patch.object(
            self.store, "set_checkpoint", wraps=self.store.set_checkpoint
        ) as spy:
            result = self.run_sink(dry_run=True, checkpoint_every=1)
        self.assertEqual(
            result,
            {
                "read": 5,
                "created": 0,
                "skipped": 0,
                "from_id": 0,
                "to_id": 5,
                "source_uri": self._uri(),
            },
        )
        self.assertNotIn("interrupted", result)
        self.assertEqual(spy.call_count, 0)
        self.assertEqual(self.store.stats()["events"], 0)
        self.assertIsNone(self._checkpoint())

    def test_checkpoint_every_rejects_negative_and_bool(self) -> None:
        for bad in (-1, True, False):
            with self.subTest(checkpoint_every=bad), self.assertRaises(ValueError):
                self.run_sink(checkpoint_every=bad)

    def test_cli_checkpoint_every_flag_and_rejects_invalid(self) -> None:
        self._add_messages(4)
        root = Path(self._tmp.name)
        cli_db = root / "cli.sqlite3"
        cli_cas = root / "cli-cas"
        stdout = StringIO()
        with redirect_stdout(stdout):
            rc = sink.main(
                [
                    "--db",
                    str(cli_db),
                    "--cas",
                    str(cli_cas),
                    "--state-db",
                    str(self.state),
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
                "read": 4,
                "created": 4,
                "skipped": 0,
                "from_id": 0,
                "to_id": 4,
                "source_uri": self._uri(),
            },
        )

        never_db = root / "never.sqlite3"
        never_cas = root / "never-cas"
        prev_handler = signal.getsignal(signal.SIGTERM)
        for bad in ("-1", "abc", "True"):
            stderr = StringIO()
            with redirect_stderr(stderr), self.assertRaises(SystemExit) as ctx:
                sink.main(
                    [
                        "--db",
                        str(never_db),
                        "--cas",
                        str(never_cas),
                        "--state-db",
                        str(self.state),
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

        stderr = StringIO()
        with redirect_stderr(stderr), self.assertRaises(SystemExit) as ctx:
            sink.main(
                [
                    "--state-db",
                    str(self.state),
                    "export",
                    "--checkpoint-every",
                    "2",
                ]
            )
        self.assertEqual(ctx.exception.code, 2)

    def test_should_stop_missing_db_and_before_open_or_query(self) -> None:
        root = Path(self._tmp.name)
        missing = sink.sink(self.store, root / "missing.db", should_stop=lambda: True)
        self.assertEqual(
            missing,
            {
                "read": 0,
                "created": 0,
                "skipped": 0,
                "from_id": 0,
                "to_id": 0,
                "state_db_missing": True,
                "interrupted": True,
            },
        )

        self._add_messages(3)
        with patch.object(
            sink.sqlite3, "connect", wraps=sqlite3.connect
        ) as connect_spy:
            before_open = self.run_sink(should_stop=lambda: True)
        self.assertEqual(
            before_open,
            {
                "read": 0,
                "created": 0,
                "skipped": 0,
                "from_id": 0,
                "to_id": 0,
                "source_uri": self._uri(),
                "interrupted": True,
            },
        )
        self.assertEqual(connect_spy.call_count, 0)
        self.assertIsNone(self._checkpoint())

        # Stopping right after sqlite3.connect returns skips querying and closes the handle.
        stop_after_open = False
        real_connect = sqlite3.connect

        def connect_then_stop(*args, **kwargs):
            nonlocal stop_after_open
            con = real_connect(*args, **kwargs)
            stop_after_open = True
            return con

        with patch.object(sink.sqlite3, "connect", side_effect=connect_then_stop):
            after_open = self.run_sink(should_stop=lambda: stop_after_open)
        self.assertEqual(after_open["read"], 0)
        self.assertEqual(after_open["created"], 0)
        self.assertTrue(after_open["interrupted"])
        self.assertIsNone(self._checkpoint())

    def test_should_stop_mid_scan_flushes_and_resumes_without_duplicates(self) -> None:
        self._add_messages(5)

        def stop_after_three() -> bool:
            return self.store.stats()["events"] >= 3

        interrupted = self.run_sink(checkpoint_every=10, should_stop=stop_after_three)
        self.assertEqual(
            interrupted,
            {
                "read": 3,
                "created": 3,
                "skipped": 0,
                "from_id": 0,
                "to_id": 3,
                "source_uri": self._uri(),
                "interrupted": True,
            },
        )
        self.assertEqual(self._checkpoint()["committed_locator"], "messages:3")

        resumed = self.run_sink(checkpoint_every=10)
        self.assertEqual(
            resumed,
            {
                "read": 2,
                "created": 2,
                "skipped": 0,
                "from_id": 3,
                "to_id": 5,
                "source_uri": self._uri(),
            },
        )
        self.assertNotIn("interrupted", resumed)
        self.assertEqual(self.store.stats()["events"], 5)
        distinct_locators = self.store.db.execute(
            "SELECT COUNT(DISTINCT source_locator) FROM event"
        ).fetchone()[0]
        self.assertEqual(distinct_locators, 5)

    def test_should_stop_after_exact_multiple_no_duplicate_trailing_flush(self) -> None:
        self._add_messages(5)

        def stop_after_two() -> bool:
            return self.store.stats()["events"] >= 2

        with patch.object(
            self.store, "set_checkpoint", wraps=self.store.set_checkpoint
        ) as spy:
            interrupted = self.run_sink(checkpoint_every=2, should_stop=stop_after_two)
        self.assertTrue(interrupted["interrupted"])
        self.assertEqual(interrupted["created"], 2)
        self.assertEqual(self._checkpoint_calls(spy), ["messages:2"])

    def test_source_mutated_record_one_writes_no_bogus_checkpoint(self) -> None:
        self._add_messages(1)

        def mutate_first(*_args, **_kwargs):
            raise s1.SourceMutated("collision")

        with (
            patch.object(self.store, "put_event", side_effect=mutate_first),
            patch.object(
                self.store, "set_checkpoint", wraps=self.store.set_checkpoint
            ) as spy,
        ):
            result = self.run_sink(checkpoint_every=1)
        self.assertEqual(result["read"], 1)
        self.assertEqual(result["created"], 0)
        self.assertEqual(result["skipped"], 1)
        self.assertNotIn("interrupted", result)
        self.assertEqual(self.store.stats()["gaps"], 1)
        self.assertEqual(self._checkpoint_calls(spy), [])
        self.assertIsNone(self._checkpoint())

    def test_source_mutated_after_periodic_checkpoint_preserves_earlier(self) -> None:
        self._add_messages(3)
        real_put_event = self.store.put_event

        def mutate_on_third(*args, **kwargs):
            if kwargs.get("source_locator") == "messages:3":
                raise s1.SourceMutated("collision")
            return real_put_event(*args, **kwargs)

        with (
            patch.object(self.store, "put_event", side_effect=mutate_on_third),
            patch.object(
                self.store, "set_checkpoint", wraps=self.store.set_checkpoint
            ) as spy,
        ):
            result = self.run_sink(checkpoint_every=2)
        self.assertEqual(result["read"], 3)
        self.assertEqual(result["created"], 2)
        self.assertEqual(result["skipped"], 1)
        self.assertNotIn("interrupted", result)
        self.assertEqual(self.store.stats()["gaps"], 1)
        self.assertEqual(self._checkpoint_calls(spy), ["messages:2"])
        ckpt = self._checkpoint()
        self.assertIsNotNone(ckpt)
        self.assertEqual(ckpt["committed_locator"], "messages:2")
        self.assertEqual(ckpt["source_fingerprint"], "messages:max=2")

    def test_error_and_assign_failure_preserve_earlier_checkpoint(self) -> None:
        self._add_messages(5)
        real_put_event = self.store.put_event

        def fail_on_four(*args, **kwargs):
            if kwargs.get("source_locator") == "messages:4":
                raise sqlite3.OperationalError("simulated read error")
            return real_put_event(*args, **kwargs)

        with (
            patch.object(self.store, "put_event", side_effect=fail_on_four),
            patch.object(
                self.store, "set_checkpoint", wraps=self.store.set_checkpoint
            ) as spy,
            self.assertRaises(sqlite3.OperationalError),
        ):
            self.run_sink(checkpoint_every=2)
        self.assertEqual(self._checkpoint_calls(spy), ["messages:2"])
        self.assertEqual(self._checkpoint()["committed_locator"], "messages:2")

        root = Path(self._tmp.name)
        fresh_store = s1.EvidenceStore(root / "s1-assign.sqlite3", root / "cas-assign")
        try:
            def fail_assign(*_args, **_kwargs):
                raise sqlite3.OperationalError("assign failed")

            with (
                patch.object(
                    fresh_store, "assign_conversation", side_effect=fail_assign
                ),
                self.assertRaises(sqlite3.OperationalError),
            ):
                sink.sink(fresh_store, self.state, checkpoint_every=1)
            self.assertIsNone(fresh_store.checkpoint(sink.PRODUCER, self._uri()))
        finally:
            fresh_store.close()

    def test_main_sigterm_before_open_returns_143_and_restores_handler(self) -> None:
        self._add_messages(2)
        root = Path(self._tmp.name)
        args = [
            "--db",
            str(root / "sig.sqlite3"),
            "--cas",
            str(root / "sig-cas"),
            "--state-db",
            str(self.state),
            "sink",
        ]
        prev_handler = signal.getsignal(signal.SIGTERM)
        real_connect = sqlite3.connect

        def connect_after_sigterm(*cargs, **ckwargs):
            os.kill(os.getpid(), signal.SIGTERM)
            return real_connect(*cargs, **ckwargs)

        stdout = StringIO()
        with (
            patch.object(sink.sqlite3, "connect", side_effect=connect_after_sigterm),
            redirect_stdout(stdout),
        ):
            rc = sink.main(args)
        self.assertEqual(rc, sink.SIGTERM_EXIT_CODE)
        self.assertEqual(rc, 143)
        payload = json.loads(stdout.getvalue())
        self.assertTrue(payload["interrupted"])
        self.assertEqual(payload["read"], 0)
        self.assertEqual(payload["created"], 0)
        self.assertIs(signal.getsignal(signal.SIGTERM), prev_handler)

    def test_main_remote_ssh_does_not_install_sigterm_handler(self) -> None:
        root = Path(self._tmp.name)
        seen_signals: list[int] = []

        def sentinel(signum: int, _frame) -> None:
            seen_signals.append(signum)

        prev_handler = signal.signal(signal.SIGTERM, sentinel)
        try:
            for emit_receipt in (False, True):
                with self.subTest(emit_receipt=emit_receipt):
                    seen_signals.clear()
                    tag = "receipt" if emit_receipt else "plain"
                    db_path = root / f"remote-{tag}.sqlite3"
                    cas_path = root / f"remote-{tag}-cas"
                    receipt_path = root / f"remote-{tag}.receipt.json"
                    args = [
                        "--db",
                        str(db_path),
                        "--cas",
                        str(cas_path),
                        "--state-db",
                        str(self.state),
                        "sink",
                        "--remote-ssh",
                        "fake-host",
                    ]
                    if emit_receipt:
                        seeded = s1.EvidenceStore(db_path, cas_path)
                        try:
                            seeded.set_checkpoint(
                                sink.PRODUCER,
                                sink.LEGACY_SOURCE_URI,
                                source_fingerprint="messages:max=1",
                                committed_locator="messages:1",
                                adapter_version=sink.ADAPTER_VERSION,
                            )
                        finally:
                            seeded.close()
                        args.extend(
                            [
                                "--include-boundary",
                                "--emit-receipt",
                                str(receipt_path),
                                "--run-id",
                                "run-1",
                                "--drained-checkpoint-id",
                                "1",
                                "--cutover-started-at-utc",
                                "2026-12-20T00:00:00Z",
                            ]
                        )

                    fake_result = {
                        "read": 1,
                        "created": 1,
                        "skipped": 0,
                        "from_id": 1 if emit_receipt else 0,
                        "to_id": 2 if emit_receipt else 1,
                        "source_uri": sink.LEGACY_SOURCE_URI,
                    }

                    def fake_remote_ssh(*_args, _result=fake_result, **_kwargs):
                        self.assertIs(signal.getsignal(signal.SIGTERM), sentinel)
                        os.kill(os.getpid(), signal.SIGTERM)
                        self.assertIs(signal.getsignal(signal.SIGTERM), sentinel)
                        return dict(_result)

                    stdout = StringIO()
                    with (
                        patch.object(
                            sink.signal, "signal", wraps=sink.signal.signal
                        ) as signal_spy,
                        patch.object(
                            sink, "sink_remote_ssh", side_effect=fake_remote_ssh
                        ),
                        patch.object(
                            sink, "verify_bad_stream_preserved", return_value=True
                        ),
                        patch.object(
                            sink,
                            "build_s1_boundary_receipt",
                            return_value={"ok": True},
                        ),
                        redirect_stdout(stdout),
                    ):
                        rc = sink.main(args)

                    self.assertEqual(rc, 0)
                    signal_spy.assert_not_called()
                    self.assertEqual(seen_signals, [signal.SIGTERM])
                    self.assertIs(signal.getsignal(signal.SIGTERM), sentinel)
                    payload = json.loads(stdout.getvalue())
                    self.assertNotIn("interrupted", payload)
                    self.assertEqual(payload, {"dry_run": False, **fake_result})
                    if emit_receipt:
                        self.assertEqual(
                            json.loads(receipt_path.read_text(encoding="utf-8")),
                            {"ok": True},
                        )
                        self.assertEqual(
                            os.stat(receipt_path).st_mode & 0o777, 0o600
                        )
        finally:
            signal.signal(signal.SIGTERM, prev_handler)

    def _run_gated_sigterm_sink(self, *, signal_group: bool) -> None:
        self._add_messages(6)
        root = Path(self._tmp.name)
        ready_fifo = root / "ready.fifo"
        gate_fifo = root / "gate.fifo"
        after_gate = root / "after-gate"
        os.mkfifo(ready_fifo)
        os.mkfifo(gate_fifo)

        harness = root / "sigterm_harness.py"
        harness.write_text(
            "import os\n"
            "import subprocess\n"
            "import sys\n"
            "\n"
            "sys.path.insert(0, sys.argv[1])\n"
            "import s1_hermes\n"
            "\n"
            "ready_fifo = os.environ['READY_FIFO']\n"
            "gate_fifo = os.environ['GATE_FIFO']\n"
            "after_gate = os.environ['AFTER_GATE_FILE']\n"
            "base_store = s1_hermes.EvidenceStore\n"
            "\n"
            "class GatedStore(base_store):\n"
            "    def __init__(self, *args, **kwargs):\n"
            "        self._gate_event_id = None\n"
            "        super().__init__(*args, **kwargs)\n"
            "\n"
            "    def put_event(self, *args, **kwargs):\n"
            "        event_id, created = super().put_event(*args, **kwargs)\n"
            "        if kwargs.get('source_locator') == 'messages:4':\n"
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
            "s1_hermes.EvidenceStore = GatedStore\n"
            "raise SystemExit(s1_hermes.main(sys.argv[2:]))\n",
            encoding="utf-8",
        )

        bin_dir = Path(__file__).resolve().parent.parent / "bin"
        script = bin_dir / "s1_hermes.py"
        sink_args = [
            "--db",
            str(root / "s1.sqlite3"),
            "--cas",
            str(root / "cas"),
            "--state-db",
            str(self.state),
            "sink",
            "--checkpoint-every",
            "3",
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
                        f"s1_hermes harness exited early rc={proc.returncode}: {stderr}"
                    )
            self.assertTrue(ready, "gate never reached message 4")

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

        self.assertEqual(proc.returncode, sink.SIGTERM_EXIT_CODE, stderr)
        self.assertEqual(stderr, "")
        self.assertEqual(after_gate.exists(), not signal_group)
        self.assertEqual(
            json.loads(stdout),
            {
                "dry_run": False,
                "read": 4,
                "created": 4,
                "skipped": 0,
                "from_id": 0,
                "to_id": 4,
                "source_uri": self._uri(),
                "interrupted": True,
            },
        )
        ckpt = self._checkpoint()
        self.assertIsNotNone(ckpt)
        self.assertEqual(ckpt["committed_locator"], "messages:4")
        self.assertEqual(ckpt["source_fingerprint"], "messages:max=4")
        self.assertEqual(self.store.stats()["events"], 4)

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
                "read": 2,
                "created": 2,
                "skipped": 0,
                "from_id": 4,
                "to_id": 6,
                "source_uri": self._uri(),
            },
        )
        self.assertEqual(self.store.stats()["events"], 6)
        distinct_locators = self.store.db.execute(
            "SELECT COUNT(DISTINCT source_locator) FROM event"
        ).fetchone()[0]
        self.assertEqual(distinct_locators, 6)
        self.assertEqual(self._checkpoint()["committed_locator"], "messages:6")

    def test_subprocess_sigterm_flushes_partial_progress_and_resumes(self) -> None:
        self._run_gated_sigterm_sink(signal_group=False)

    def test_subprocess_sigterm_process_group_flushes_and_resumes(self) -> None:
        self._run_gated_sigterm_sink(signal_group=True)


if __name__ == "__main__":
    unittest.main()
