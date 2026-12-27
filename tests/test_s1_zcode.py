#!/usr/bin/env python3
"""Tests for zcode's opencode-shaped SQLite source adapter."""

from __future__ import annotations

import importlib
import io
import json
import os
import sqlite3
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import MagicMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "bin"))

import s1_evidence as s1  # noqa: E402
import s1_opencode  # noqa: E402
import s1_zcode as adapter  # noqa: E402

SCHEMA = """
CREATE TABLE session (
  id TEXT PRIMARY KEY, project_id TEXT, workspace_id TEXT, parent_id TEXT,
  slug TEXT, directory TEXT, path TEXT, title TEXT, version TEXT,
  time_created INTEGER NOT NULL, time_updated INTEGER NOT NULL,
  task_type TEXT, status TEXT
);
CREATE TABLE message (
  id TEXT PRIMARY KEY, session_id TEXT NOT NULL, time_created INTEGER NOT NULL,
  time_updated INTEGER NOT NULL, data TEXT NOT NULL, sequence INTEGER
);
CREATE TABLE part (
  id TEXT PRIMARY KEY, message_id TEXT NOT NULL, session_id TEXT NOT NULL,
  time_created INTEGER NOT NULL, time_updated INTEGER NOT NULL,
  data TEXT NOT NULL, sequence INTEGER
);
CREATE TABLE credential (id TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE local_setting (key TEXT PRIMARY KEY, value TEXT NOT NULL);
"""


class ZcodeAdapterTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.store = s1.EvidenceStore(self.root / "s1.sqlite3", self.root / "cas")
        self.source = self.root / "db.sqlite"
        con = sqlite3.connect(self.source)
        con.executescript(SCHEMA)
        con.execute(
            "INSERT INTO session VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                "zs1",
                "zp1",
                None,
                None,
                "slug",
                "/fixture",
                None,
                "fixture",
                "test",
                1_780_000_000_000,
                1_780_000_000_000,
                "interactive",
                "active",
            ),
        )
        con.execute(
            "INSERT INTO message VALUES (?,?,?,?,?,?)",
            (
                "zm1",
                "zs1",
                1_780_000_000_100,
                1_780_000_000_100,
                json.dumps({"role": "user", "content": "synthetic prompt"}),
                1,
            ),
        )
        con.execute(
            "INSERT INTO part VALUES (?,?,?,?,?,?,?)",
            (
                "zp1",
                "zm1",
                "zs1",
                1_780_000_000_200,
                1_780_000_000_200,
                json.dumps({"type": "tool", "tool": "FixtureTool", "callID": "z-call"}),
                2,
            ),
        )
        con.execute("INSERT INTO credential VALUES (?,?)", ("cred", "fixture-secret"))
        con.execute(
            "INSERT INTO local_setting VALUES (?,?)", ("token", "fixture-token")
        )
        con.commit()
        con.close()

    def tearDown(self) -> None:
        self.store.close()
        self._tmp.cleanup()

    def sink(self, **kwargs):
        return adapter.sink(self.store, self.source, **kwargs)

    def checkpoint(self, table: str):
        return self.store.checkpoint(
            adapter.PRODUCER, s1_opencode.checkpoint_uri(adapter.PRODUCER, table)
        )


class TestZcodeSink(ZcodeAdapterTestCase):
    def test_reuses_reader_with_distinct_producer(self) -> None:
        self.assertEqual(adapter.PRODUCER, "zcode")
        first = self.sink()
        self.assertEqual((first["read"], first["created"]), (3, 3))
        self.assertEqual(
            self.store.db.execute(
                "SELECT COUNT(*) FROM event WHERE producer='zcode'"
            ).fetchone()[0],
            3,
        )
        second = self.sink()
        self.assertEqual((second["read"], second["created"]), (0, 0))

    def test_resume_after_append(self) -> None:
        self.sink()
        con = sqlite3.connect(self.source)
        con.execute(
            "INSERT INTO part VALUES (?,?,?,?,?,?,?)",
            (
                "zp2",
                "zm1",
                "zs1",
                1_780_000_000_300,
                1_780_000_000_300,
                json.dumps({"type": "text", "text": "synthetic append"}),
                3,
            ),
        )
        con.commit()
        con.close()
        result = self.sink()
        self.assertEqual((result["read"], result["created"]), (1, 1))

    def test_mutable_time_and_status_columns_are_excluded(self) -> None:
        self.sink()
        con = sqlite3.connect(self.source)
        con.execute("UPDATE part SET time_updated=time_updated+1")
        con.execute(
            "UPDATE session SET status='complete',task_type='workflow',time_updated=time_updated+1"
        )
        con.commit()
        con.close()
        result = self.sink()
        self.assertEqual((result["read"], result["created"], result["gaps"]), (0, 0, 0))

    def test_allow_list_does_not_read_credential_files_or_tables(self) -> None:
        for name, text in {
            "auth.json": '{"token":"ZCODE_AUTH_SENTINEL"}',
            "token.txt": "ZCODE_TOKEN_SENTINEL",
            "credentials.json": '{"key":"ZCODE_CREDENTIAL_SENTINEL"}',
        }.items():
            (self.root / name).write_text(text)
        real_connect = sqlite3.connect
        opened = []

        def tracked_connect(database, *args, **kwargs):
            opened.append(str(database))
            return real_connect(database, *args, **kwargs)

        with patch.object(s1_opencode.sqlite3, "connect", side_effect=tracked_connect):
            self.sink()
            rejected = adapter.sink(self.store, self.root / "credentials.json")
            rejected_opencode = s1_opencode.sink(
                self.store, self.root / "auth.json", producer="opencode"
            )
        self.assertEqual((rejected["failed"], rejected["gaps"]), (1, 1))
        self.assertEqual(
            (rejected_opencode["failed"], rejected_opencode["gaps"]), (1, 1)
        )
        self.assertEqual(len(opened), 1)
        self.assertIn("db.sqlite", opened[0])
        payloads = [
            self.store.get_bytes(row[0])
            for row in self.store.db.execute("SELECT sha256 FROM raw_object")
        ]
        combined = b"\n".join(payloads)
        for sentinel in (
            "ZCODE_AUTH_SENTINEL",
            "ZCODE_TOKEN_SENTINEL",
            "ZCODE_CREDENTIAL_SENTINEL",
            "fixture-secret",
            "fixture-token",
        ):
            self.assertNotIn(sentinel.encode(), combined)

    def test_truncated_database_records_gap_and_keeps_checkpoint(self) -> None:
        self.sink()
        before = self.checkpoint("part")["committed_locator"]
        self.source.write_bytes(self.source.read_bytes()[:64])
        result = self.sink()
        self.assertEqual(result["failed"], 1)
        self.assertGreaterEqual(result["gaps"], 1)
        self.assertEqual(self.checkpoint("part")["committed_locator"], before)

    def test_missing_source_records_gap_and_keeps_checkpoint(self) -> None:
        self.sink()
        before = self.checkpoint("part")["committed_locator"]
        self.source.unlink()
        result = self.sink()
        self.assertEqual((result["failed"], result["gaps"]), (1, 1))
        self.assertEqual(self.checkpoint("part")["committed_locator"], before)


class _BytesPath(os.PathLike):
    def __fspath__(self) -> bytes:
        return b"db.sqlite"


class _BadPathLike(os.PathLike):
    def __fspath__(self) -> int:
        return 123  # type: ignore[return-value]


class TestZcodeGuards(unittest.TestCase):
    def test_sys_path_insert_is_idempotent(self) -> None:
        bin_dir = str(Path(adapter.__file__).resolve().parent)
        self.assertIn(bin_dir, sys.path)
        before = sys.path.count(bin_dir)
        importlib.reload(adapter)
        self.assertEqual(sys.path.count(bin_dir), before)

    def test_default_source_db_handles_home_runtime_error(self) -> None:
        expected = Path(".zcode") / "cli" / "db" / "db.sqlite"
        try:
            with patch.object(Path, "home", side_effect=RuntimeError("no home")):
                self.assertEqual(adapter._default_source_db(), expected)
                importlib.reload(adapter)
                self.assertEqual(adapter.SOURCE_DB, expected)
        finally:
            importlib.reload(adapter)

    def test_default_source_db_uses_home_when_available(self) -> None:
        fake_home = Path("/example/home")
        with patch.object(Path, "home", return_value=fake_home):
            self.assertEqual(
                adapter._default_source_db(),
                fake_home / ".zcode" / "cli" / "db" / "db.sqlite",
            )

    def test_sink_rejects_invalid_source_db(self) -> None:
        invalid_paths = [
            "",
            "   ",
            "\t\n",
            b"x",
            "a\x00b",
            123,
            _BytesPath(),
            _BadPathLike(),
        ]
        store = MagicMock()
        with patch.object(adapter, "_sqlite_sink") as mock_sink:
            for value in invalid_paths:
                with self.subTest(value=value):
                    with self.assertRaises(ValueError):
                        adapter.sink(store, value)  # type: ignore[arg-type]
            mock_sink.assert_not_called()

    def test_sink_validates_limit_and_allows_none_and_zero(self) -> None:
        store = MagicMock()
        dummy = {"read": 0, "created": 0, "failed": 0}
        with patch.object(adapter, "_sqlite_sink", return_value=dummy) as mock_sink:
            for bad_limit in (True, False, -1, -100, "5", 1.5):
                with self.subTest(limit=bad_limit):
                    with self.assertRaises(ValueError):
                        adapter.sink(store, "db.sqlite", limit=bad_limit)
            mock_sink.assert_not_called()
            for good_limit in (None, 0, 5):
                with self.subTest(limit=good_limit):
                    res = adapter.sink(store, "db.sqlite", limit=good_limit)
                    self.assertEqual(res, dummy)
            self.assertEqual(mock_sink.call_count, 3)
            self.assertEqual(mock_sink.call_args_list[0].kwargs["limit"], None)
            self.assertEqual(mock_sink.call_args_list[1].kwargs["limit"], 0)
            self.assertEqual(mock_sink.call_args_list[2].kwargs["limit"], 5)

    def test_main_invalid_args_exit_2_without_opening_store(self) -> None:
        cases = [
            ["--source-db", "", "sink"],
            ["--source-db", "   ", "sink"],
            ["--source-db", "a\x00b", "sink"],
            ["--db", "", "sink"],
            ["--db", "   ", "sink"],
            ["--db", "s1\x00.sqlite3", "sink"],
            ["--cas", "", "sink"],
            ["--cas", "   ", "sink"],
            ["--cas", "cas\x00dir", "sink"],
            ["--source-db", "db.sqlite", "sink", "--limit", "-1"],
        ]
        with patch.object(adapter, "EvidenceStore") as mock_store_cls:
            for argv in cases:
                with self.subTest(argv=argv):
                    stderr = io.StringIO()
                    with redirect_stderr(stderr):
                        rc = adapter.main(argv)
                    self.assertEqual(rc, 2)
                    self.assertTrue(stderr.getvalue().startswith("s1-zcode: "))
            mock_store_cls.assert_not_called()

    def test_main_handles_limit_zero_and_missing_failed_key(self) -> None:
        store = MagicMock()
        stdout = io.StringIO()
        stderr = io.StringIO()
        with patch.object(adapter, "EvidenceStore", return_value=store) as mock_cls:
            with patch.object(
                adapter, "sink", return_value={"read": 0, "created": 0}
            ) as mock_sink:
                with redirect_stdout(stdout):
                    with redirect_stderr(stderr):
                        rc = adapter.main(
                            ["--source-db", "db.sqlite", "sink", "--limit", "0"]
                        )
        self.assertEqual(rc, 0)
        self.assertEqual(stderr.getvalue(), "")
        self.assertEqual(
            json.loads(stdout.getvalue()),
            {"dry_run": False, "read": 0, "created": 0},
        )
        mock_cls.assert_called_once_with()
        mock_sink.assert_called_once_with(
            store, Path("db.sqlite"), dry_run=False, limit=0
        )
        store.close.assert_called_once_with()

    def test_main_returns_1_on_failed_result_and_closes_store(self) -> None:
        store = MagicMock()
        stdout = io.StringIO()
        with patch.object(adapter, "EvidenceStore", return_value=store):
            with patch.object(adapter, "sink", return_value={"read": 1, "failed": 1}):
                with redirect_stdout(stdout):
                    rc = adapter.main(["--source-db", "db.sqlite", "sink"])
        self.assertEqual(rc, 1)
        self.assertEqual(json.loads(stdout.getvalue())["failed"], 1)
        store.close.assert_called_once_with()

    def test_main_handles_runtime_errors_with_sanitized_stderr(self) -> None:
        errors = [
            (OSError("disk\nfull\x1b[31m\x7fok"), "s1-zcode: disk full [31m ok"),
            (
                sqlite3.OperationalError("db\r\nlocked\x00now"),
                "s1-zcode: db locked now",
            ),
            (ValueError("bad\tval\x07here"), "s1-zcode: bad val here"),
        ]
        for exc, expected_line in errors:
            with self.subTest(phase="sink", exc=type(exc).__name__):
                store = MagicMock()
                stderr = io.StringIO()
                with patch.object(adapter, "EvidenceStore", return_value=store):
                    with patch.object(adapter, "sink", side_effect=exc):
                        with redirect_stderr(stderr):
                            rc = adapter.main(["--source-db", "db.sqlite", "sink"])
                self.assertEqual(rc, 1)
                self.assertEqual(stderr.getvalue(), expected_line + "\n")
                store.close.assert_called_once_with()
            with self.subTest(phase="open", exc=type(exc).__name__):
                stderr = io.StringIO()
                with patch.object(adapter, "EvidenceStore", side_effect=exc):
                    with redirect_stderr(stderr):
                        rc = adapter.main(["--source-db", "db.sqlite", "sink"])
                self.assertEqual(rc, 1)
                self.assertEqual(stderr.getvalue(), expected_line + "\n")

    def test_main_keyboard_interrupt_returns_130_and_closes_store(self) -> None:
        store = MagicMock()
        with patch.object(adapter, "EvidenceStore", return_value=store):
            with patch.object(adapter, "sink", side_effect=KeyboardInterrupt):
                rc = adapter.main(["--source-db", "db.sqlite", "sink"])
        self.assertEqual(rc, 130)
        store.close.assert_called_once_with()

        with patch.object(adapter, "EvidenceStore", side_effect=KeyboardInterrupt):
            rc_open = adapter.main(["--source-db", "db.sqlite", "sink"])
        self.assertEqual(rc_open, 130)

    def test_main_rejects_nan_in_json_output(self) -> None:
        store = MagicMock()
        stdout = io.StringIO()
        stderr = io.StringIO()
        with patch.object(adapter, "EvidenceStore", return_value=store):
            with patch.object(
                adapter, "sink", return_value={"read": float("nan"), "failed": 0}
            ):
                with redirect_stdout(stdout):
                    with redirect_stderr(stderr):
                        rc = adapter.main(["--source-db", "db.sqlite", "sink"])
        self.assertEqual(rc, 1)
        self.assertEqual(stdout.getvalue(), "")
        self.assertTrue(stderr.getvalue().startswith("s1-zcode: "))
        self.assertIn("JSON", stderr.getvalue())
        store.close.assert_called_once_with()


if __name__ == "__main__":
    unittest.main()
