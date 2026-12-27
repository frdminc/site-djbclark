"""Synthetic Cline S1 adapter tests; no real chat content or stores."""

from __future__ import annotations

import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "bin"))

import s1_cline as adapter
import s1_evidence as s1
import s1_search


class ClineTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name) / "data"
        default_root = mock.patch.object(adapter, "DATA_ROOT", self.root)
        default_root.start()
        self.addCleanup(default_root.stop)
        self.sessions = self.root / "sessions" / "session-fixture"
        self.sessions.mkdir(parents=True)
        self.session_file = self.sessions / "session-fixture.json"
        self.messages_file = self.sessions / "session-fixture.messages.json"
        self.db = self.root / "db" / "hub-events-hub-production.db"
        self.db.parent.mkdir(parents=True)
        self.store = s1.EvidenceStore(
            Path(self.temp.name) / "s1.db", Path(self.temp.name) / "cas"
        )
        self.create_db(
            [
                (
                    1,
                    "reasoning.delta",
                    "session-fixture",
                    '{"text":"synthetic reasoning phrase"}',
                    1000,
                ),
                (
                    2,
                    "assistant.delta",
                    "session-fixture",
                    '{"text":"synthetic assistant phrase"}',
                    1001,
                ),
            ]
        )

    def tearDown(self) -> None:
        writer = getattr(self, "writer", None)
        if writer is not None:
            writer.close()
        self.store.close()
        self.temp.cleanup()

    def create_db(self, rows, *, wal: bool = False) -> None:
        con = sqlite3.connect(self.db)
        if wal:
            con.execute("PRAGMA journal_mode=WAL")
            con.execute("PRAGMA wal_autocheckpoint=0")
        con.execute(
            "CREATE TABLE hub_events(sequence INTEGER PRIMARY KEY, event TEXT, session_id TEXT, envelope_json TEXT, created_at INTEGER)"
        )
        con.executemany("INSERT INTO hub_events VALUES(?,?,?,?,?)", rows)
        con.commit()
        if wal:
            self.writer = con
        else:
            con.close()

    def scan(self, **kwargs):
        return adapter.scan(
            self.store, data_root=self.root, batch="cline-test", **kwargs
        )

    def test_session_files_capture_exact_bytes_with_content_hash_identity(self) -> None:
        original = (
            b'{"messages":[{"role":"user","text":"synthetic original phrase"}]}\n'
        )
        messages = (
            b'{"blocks":[{"type":"thinking","text":"synthetic thinking phrase"}]}\n'
        )
        self.session_file.write_bytes(original)
        self.messages_file.write_bytes(messages)
        one = adapter.ingest_session_file(
            self.store, self.session_file, root=self.root, batch="one"
        )
        two = adapter.ingest_session_file(
            self.store, self.messages_file, root=self.root, batch="one"
        )
        self.assertEqual((one["created"], two["created"]), (1, 1))
        unchanged = adapter.ingest_session_file(
            self.store, self.session_file, root=self.root, batch="two"
        )
        self.assertEqual(unchanged["created"], 0)
        self.assertEqual(unchanged["skipped"], 1)
        row = self.store.db.execute(
            "SELECT event_id FROM event WHERE event_type='session.snapshot'"
        ).fetchone()
        stored = self.store.raw_for(row["event_id"])
        self.assertEqual(adapter.decode_source_file(stored), original)
        self.assertIn("synthetic original phrase", s1_search.project(stored))

        self.session_file.write_bytes(
            b'{"messages":[{"text":"synthetic changed phrase"}]}\n'
        )
        changed = adapter.ingest_session_file(
            self.store, self.session_file, root=self.root, batch="three"
        )
        self.assertEqual(changed["created"], 1)
        self.assertEqual(
            self.store.db.execute(
                "SELECT COUNT(*) FROM event WHERE event_type='session.snapshot'"
            ).fetchone()[0],
            2,
        )

    def test_hub_rows_round_trip_search_and_second_scan_is_empty(self) -> None:
        self.session_file.write_text('{"text":"synthetic session file"}')
        self.messages_file.write_text('{"text":"synthetic messages file"}')
        first = self.scan()
        self.assertEqual(first["rows_read"], 2)
        self.assertEqual(first["created"], 4)
        second = self.scan()
        self.assertEqual(second["rows_read"], 0)
        self.assertEqual(second["created"], 0)

        row = self.store.db.execute(
            "SELECT event_id, source_seq FROM event WHERE event_type='reasoning.delta'"
        ).fetchone()
        table, decoded = adapter.decode_row(self.store.raw_for(row["event_id"]))
        self.assertEqual(table, "hub_events")
        self.assertEqual(decoded["sequence"], row["source_seq"])
        self.assertIn(
            "synthetic reasoning phrase",
            s1_search.project(self.store.raw_for(row["event_id"])),
        )
        source = sqlite3.connect(self.db.resolve().as_uri() + "?mode=ro", uri=True)
        source.row_factory = sqlite3.Row
        actual = dict(
            source.execute("SELECT * FROM hub_events WHERE sequence=1").fetchone()
        )
        source.close()
        self.assertEqual(decoded, actual)

    def test_hub_database_reads_rows_from_live_wal(self) -> None:
        self.db.unlink()
        self.create_db(
            [
                (
                    9,
                    "tool.updated",
                    "session-fixture",
                    '{"result":"synthetic wal phrase"}',
                    1009,
                )
            ],
            wal=True,
        )
        result = adapter.ingest_hub_events(self.store, data_root=self.root, batch="wal")
        self.assertEqual(result["created"], 1)
        self.assertTrue(self.db.with_name(self.db.name + "-wal").exists())

    def test_rolling_window_gap_is_recorded_and_new_rows_are_captured(self) -> None:
        adapter.ingest_hub_events(self.store, data_root=self.root, batch="first")
        con = sqlite3.connect(self.db)
        try:
            with con:
                con.execute("DELETE FROM hub_events WHERE sequence < 3")
                con.executemany(
                    "INSERT INTO hub_events VALUES(?,?,?,?,?)",
                    [
                        (
                            5,
                            "tool.updated",
                            "session-fixture",
                            '{"text":"synthetic five"}',
                            1005,
                        ),
                        (
                            6,
                            "capability.resolved",
                            "session-fixture",
                            '{"text":"synthetic six"}',
                            1006,
                        ),
                    ],
                )
        finally:
            con.close()
        result = adapter.ingest_hub_events(
            self.store, data_root=self.root, batch="second"
        )
        self.assertGreaterEqual(result["gaps"], 1)
        self.assertEqual(result["created"], 2)
        self.assertEqual(
            self.store.db.execute(
                "SELECT COUNT(*) FROM event WHERE producer='cline'"
            ).fetchone()[0],
            4,
        )

    def remove_data_root(self) -> None:
        self.db.unlink(missing_ok=True)
        self.db.parent.rmdir()
        self.sessions.rmdir()
        self.sessions.parent.rmdir()
        self.root.rmdir()

    def test_never_present_data_root_keeps_historical_gap_without_failure(self) -> None:
        self.db.unlink()
        # The present data directory still makes the absent hub unexpected.
        self.assertEqual((self.scan()["failed"], self.store.stats()["gaps"]), (1, 1))
        self.remove_data_root()
        result = self.scan()
        self.assertEqual((result["failed"], result["gaps"]), (0, 0))
        self.assertEqual(self.store.stats()["gaps"], 1)

    def test_previously_present_empty_hub_fails_once_when_root_disappears(self) -> None:
        self.db.unlink()
        self.create_db([])
        with mock.patch.object(s1, "now_iso", return_value="2026-12-02T14:00:00Z"):
            self.assertEqual(self.scan()["failed"], 0)
            self.remove_data_root()
            dry_run = self.scan(dry_run=True)
            first = self.scan()
            repeat = self.scan()
        self.assertEqual((dry_run["failed"], dry_run["gaps"]), (1, 0))
        self.assertEqual((first["failed"], first["gaps"]), (1, 1))
        self.assertEqual((repeat["failed"], repeat["gaps"]), (0, 0))
        self.assertEqual(self.store.stats()["gaps"], 1)

    def test_newer_historical_hub_gap_is_preserved_and_acknowledges_loss(self) -> None:
        uri = "cline://hub-events/hub-production"
        with mock.patch.object(s1, "now_iso", return_value="2026-10-28T21:43:40Z"):
            self.assertEqual(self.scan()["created"], 2)
        checkpoint = dict(self.store.checkpoint(adapter.PRODUCER, uri))
        with mock.patch.object(s1, "now_iso", return_value="2026-11-07T13:37:34Z"):
            self.store.record_gap(adapter.PRODUCER, uri, adapter.HUB_UNAVAILABLE)
        self.remove_data_root()
        result = self.scan()
        self.assertEqual((result["failed"], result["gaps"]), (0, 0))
        self.assertEqual(dict(self.store.checkpoint(adapter.PRODUCER, uri)), checkpoint)
        self.assertEqual(self.store.stats()["events"], 2)
        self.assertEqual(self.store.stats()["gaps"], 1)

    def test_hub_gap_older_than_checkpoint_does_not_acknowledge_loss(self) -> None:
        uri = "cline://hub-events/hub-production"
        with mock.patch.object(s1, "now_iso", return_value="2026-11-06T13:37:34Z"):
            self.store.record_gap(adapter.PRODUCER, uri, adapter.HUB_UNAVAILABLE)
        with mock.patch.object(s1, "now_iso", return_value="2026-11-07T13:37:34Z"):
            self.assertEqual(self.scan()["failed"], 0)
        self.remove_data_root()
        result = self.scan()
        self.assertEqual((result["failed"], result["gaps"]), (1, 1))
        self.assertEqual(self.scan()["failed"], 0)

    def test_transient_hub_gap_does_not_acknowledge_removal(self) -> None:
        with mock.patch.object(s1, "now_iso", return_value="2026-12-02T01:00:00Z"):
            self.assertEqual(self.scan()["failed"], 0)
        with (
            mock.patch.object(s1, "now_iso", return_value="2026-12-02T02:00:00Z"),
            mock.patch.object(
                adapter,
                "_readonly_connection",
                side_effect=sqlite3.OperationalError("locked"),
            ),
        ):
            result = self.scan()
            self.assertEqual((result["failed"], result["gaps"]), (1, 1))
        self.assertEqual(self.scan()["failed"], 0)
        self.remove_data_root()
        result = self.scan()
        self.assertEqual((result["failed"], result["gaps"]), (1, 1))
        self.assertEqual(self.scan()["failed"], 0)

    def test_restoring_hub_rearms_disappearance_without_sequence_advance(self) -> None:
        self.db.unlink()
        self.create_db([])
        with mock.patch.object(s1, "now_iso", return_value="2026-12-02T14:00:00Z"):
            self.assertEqual(self.scan()["failed"], 0)
            self.remove_data_root()
            self.assertEqual(self.scan()["failed"], 1)
            self.assertEqual(self.scan()["failed"], 0)
            self.sessions.mkdir(parents=True)
            self.db.parent.mkdir()
            self.create_db([])
            self.assertEqual(self.scan()["failed"], 0)
            self.remove_data_root()
            result = self.scan()
            self.assertEqual((result["failed"], result["gaps"]), (1, 1))
            self.assertEqual(self.scan()["failed"], 0)

    def test_missing_explicit_or_non_default_input_fails(self) -> None:
        self.remove_data_root()
        self.assertEqual(self.scan(db_path=self.db)["failed"], 1)
        result = adapter.scan(self.store, data_root=self.root.with_name("typo"))
        self.assertEqual(result["failed"], 1)

    def test_lost_session_files_only_store_reports_failure(self) -> None:
        self.db.unlink()
        self.session_file.write_text('{"text": "synthetic session"}')
        self.assertEqual(self.scan()["created"], 1)
        self.session_file.unlink()
        self.remove_data_root()
        result = self.scan()
        self.assertEqual((result["failed"], result["gaps"]), (1, 1))

    def test_starting_at_high_sequence_after_empty_hub_has_no_gaps(self) -> None:
        self.db.unlink()
        self.create_db([])
        self.assertEqual(self.scan()["gaps"], 0)
        self.db.unlink()
        self.create_db([(500, "assistant.delta", "session-fixture", "{}", 1000)])
        result = self.scan()
        self.assertEqual((result["created"], result["gaps"]), (1, 0))

    def test_zero_limit_does_not_create_false_initial_sequence_gaps(self) -> None:
        self.db.unlink()
        self.create_db([(500, "assistant.delta", "session-fixture", "{}", 1000)])
        self.assertEqual(self.scan(limit=0)["rows_read"], 0)
        result = self.scan()
        self.assertEqual((result["created"], result["gaps"]), (1, 0))

    def test_corrupt_or_schema_incompatible_hub_continues_to_fail(self) -> None:
        self.scan()
        for contents in (b"invalid hub database", b""):
            with self.subTest(contents=contents):
                self.db.write_bytes(contents)
                self.assertEqual(self.scan()["failed"], 1)
                self.assertEqual(self.scan()["failed"], 1)

    def test_hub_io_error_continues_to_fail(self) -> None:
        self.scan()
        with mock.patch.object(
            adapter, "_readonly_connection", side_effect=OSError("I/O")
        ):
            self.assertEqual(self.scan()["failed"], 1)
            self.assertEqual(self.scan()["failed"], 1)

    def test_dry_run_writes_no_events_gaps_or_checkpoints(self) -> None:
        self.session_file.write_text('{"text":"synthetic dry run"}')
        self.messages_file.write_text('{"text":"synthetic dry run"}')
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

    def test_strict_file_allow_list_ignores_control_plane_and_symlinks(self) -> None:
        self.session_file.write_text('{"text":"synthetic allowed"}')
        (self.root / "sessions.db").write_text("synthetic control plane")
        (self.root / "logs").mkdir()
        (self.root / "logs" / "hub-daemon.log").write_text("synthetic log")
        external = Path(self.temp.name) / "external.json"
        external.write_text('{"text":"synthetic forbidden"}')
        (self.sessions / "other.json").symlink_to(external)
        self.assertEqual(adapter.session_paths(self.root), [self.session_file])

    def test_bad_json_is_still_raw_captured_and_projection_failure_is_nonfatal(
        self,
    ) -> None:
        self.session_file.write_bytes(b"{not json\n")
        result = adapter.ingest_session_file(
            self.store, self.session_file, root=self.root, batch="bad"
        )
        self.assertEqual(result["created"], 1)
        self.assertEqual(result["unparsed"], 1)
        row = self.store.db.execute(
            "SELECT event_id FROM event WHERE producer='cline'"
        ).fetchone()
        self.assertEqual(
            adapter.decode_source_file(self.store.raw_for(row["event_id"])),
            b"{not json\n",
        )

    @staticmethod
    def _hub_rows(start: int, stop: int, prefix: str):
        return [
            (
                seq,
                "assistant.delta",
                "session-fixture",
                f'{{"text":"{prefix}-{seq}"}}',
                1000 + seq,
            )
            for seq in range(start, stop + 1)
        ]

    def _replace_db(self, rows) -> None:
        self.db.unlink(missing_ok=True)
        self.create_db(rows)

    def _append_db(self, rows) -> None:
        con = sqlite3.connect(self.db)
        try:
            with con:
                con.executemany("INSERT INTO hub_events VALUES(?,?,?,?,?)", rows)
        finally:
            con.close()

    def test_hub_replacement_lower_seq_and_growth_past_checkpoint_is_detected(
        self,
    ) -> None:
        uri = "cline://hub-events/hub-production"
        self._replace_db(self._hub_rows(1, 100, "gen1"))
        first = self.scan()
        self.assertEqual((first["rows_read"], first["created"], first["failed"]), (100, 100, 0))
        checkpoint = dict(self.store.checkpoint(adapter.PRODUCER, uri))
        self.assertEqual(checkpoint["committed_locator"], "sequence:100")
        self.assertTrue(checkpoint["source_fingerprint"].startswith("100:sha256:"))
        original_events = {
            r["source_seq"]: (r["event_id"], r["raw_sha256"])
            for r in self.store.db.execute(
                "SELECT source_seq, event_id, raw_sha256 FROM event WHERE source_uri=?",
                (uri,),
            )
        }

        self._replace_db(self._hub_rows(1, 50, "gen2"))
        replaced = self.scan()
        self.assertEqual(
            (replaced["rows_read"], replaced["created"], replaced["gaps"], replaced["failed"]),
            (0, 0, 1, 1),
        )
        gap = self.store.db.execute(
            "SELECT reason, from_locator, to_locator FROM ingest_gap WHERE source_uri=?",
            (uri,),
        ).fetchone()
        self.assertEqual(gap["reason"], adapter.HUB_REPLACED)
        self.assertEqual(gap["to_locator"], "sequence:50")
        self.assertEqual(dict(self.store.checkpoint(adapter.PRODUCER, uri)), checkpoint)

        repeat = self.scan()
        self.assertEqual(
            (repeat["rows_read"], repeat["created"], repeat["gaps"], repeat["failed"]),
            (0, 0, 0, 1),
        )

        self._append_db(self._hub_rows(51, 115, "gen2"))
        grown = self.scan()
        self.assertEqual(
            (grown["rows_read"], grown["created"], grown["gaps"], grown["failed"]),
            (0, 0, 0, 1),
        )
        self.assertEqual(dict(self.store.checkpoint(adapter.PRODUCER, uri)), checkpoint)
        self.assertEqual(self.store.stats()["gaps"], 1)
        after_events = {
            r["source_seq"]: (r["event_id"], r["raw_sha256"])
            for r in self.store.db.execute(
                "SELECT source_seq, event_id, raw_sha256 FROM event WHERE source_uri=?",
                (uri,),
            )
        }
        self.assertEqual(after_events, original_events)

    def test_hub_replacement_already_above_checkpoint_detected_by_anchor_digest(
        self,
    ) -> None:
        uri = "cline://hub-events/hub-production"
        self._replace_db(self._hub_rows(1, 100, "gen1"))
        self.assertEqual(self.scan()["created"], 100)
        checkpoint = dict(self.store.checkpoint(adapter.PRODUCER, uri))

        self._replace_db(self._hub_rows(1, 110, "gen2"))
        result = self.scan()
        self.assertEqual(
            (result["rows_read"], result["created"], result["gaps"], result["failed"]),
            (0, 0, 1, 1),
        )
        gap = self.store.db.execute(
            "SELECT reason, to_locator FROM ingest_gap WHERE source_uri=?",
            (uri,),
        ).fetchone()
        self.assertEqual((gap["reason"], gap["to_locator"]), (adapter.HUB_REPLACED, "sequence:110"))
        self.assertEqual(dict(self.store.checkpoint(adapter.PRODUCER, uri)), checkpoint)
        repeat = self.scan()
        self.assertEqual((repeat["rows_read"], repeat["gaps"], repeat["failed"]), (0, 0, 1))
        self.assertEqual(self.store.stats()["events"], 100)

    def test_hub_replacement_rolled_past_checkpoint_without_anchor_stays_latched(
        self,
    ) -> None:
        uri = "cline://hub-events/hub-production"
        self._replace_db(self._hub_rows(1, 100, "gen1"))
        self.assertEqual(self.scan()["created"], 100)
        checkpoint = dict(self.store.checkpoint(adapter.PRODUCER, uri))

        self._replace_db(self._hub_rows(1, 50, "gen2"))
        first = self.scan()
        self.assertEqual((first["gaps"], first["failed"]), (1, 1))

        # Replaced DB grows past 100 and rolls off sequence <= 100 so anchor cannot be verified.
        self._replace_db(self._hub_rows(101, 110, "gen2"))
        grown = self.scan()
        self.assertEqual(
            (grown["rows_read"], grown["created"], grown["gaps"], grown["failed"]),
            (0, 0, 0, 1),
        )
        self.assertEqual(dict(self.store.checkpoint(adapter.PRODUCER, uri)), checkpoint)
        self.assertEqual(self.store.stats()["events"], 100)

    def test_hub_replacement_to_empty_table_is_detected(self) -> None:
        uri = "cline://hub-events/hub-production"
        self._replace_db(self._hub_rows(1, 10, "gen1"))
        self.assertEqual(self.scan()["created"], 10)
        checkpoint = dict(self.store.checkpoint(adapter.PRODUCER, uri))

        self._replace_db([])
        first = self.scan()
        repeat = self.scan()
        self.assertEqual((first["rows_read"], first["gaps"], first["failed"]), (0, 1, 1))
        self.assertEqual((repeat["rows_read"], repeat["gaps"], repeat["failed"]), (0, 0, 1))
        gap = self.store.db.execute(
            "SELECT reason, to_locator FROM ingest_gap WHERE source_uri=?",
            (uri,),
        ).fetchone()
        self.assertEqual((gap["reason"], gap["to_locator"]), (adapter.HUB_REPLACED, None))
        self.assertEqual(dict(self.store.checkpoint(adapter.PRODUCER, uri)), checkpoint)

    def test_hub_replacement_missing_anchor_row_inside_range_is_detected(self) -> None:
        uri = "cline://hub-events/hub-production"
        self._replace_db(self._hub_rows(1, 5, "gen1"))
        self.assertEqual(self.scan()["created"], 5)
        checkpoint = dict(self.store.checkpoint(adapter.PRODUCER, uri))

        con = sqlite3.connect(self.db)
        try:
            with con:
                con.execute("DELETE FROM hub_events WHERE sequence=5")
                con.executemany(
                    "INSERT INTO hub_events VALUES(?,?,?,?,?)",
                    self._hub_rows(6, 6, "gen1"),
                )
        finally:
            con.close()
        result = self.scan()
        self.assertEqual(
            (result["rows_read"], result["created"], result["gaps"], result["failed"]),
            (0, 0, 1, 1),
        )
        self.assertEqual(dict(self.store.checkpoint(adapter.PRODUCER, uri)), checkpoint)

    def test_hub_replacement_dry_run_writes_nothing_before_real_scan(self) -> None:
        uri = "cline://hub-events/hub-production"
        self._replace_db(self._hub_rows(1, 100, "gen1"))
        self.assertEqual(self.scan()["created"], 100)
        before = (
            self.store.stats()["events"],
            self.store.stats()["gaps"],
            dict(self.store.checkpoint(adapter.PRODUCER, uri)),
        )

        self._replace_db(self._hub_rows(1, 50, "gen2"))
        dry = self.scan(dry_run=True)
        self.assertEqual(
            (dry["rows_read"], dry["created"], dry["gaps"], dry["failed"]),
            (0, 0, 0, 1),
        )
        after_dry = (
            self.store.stats()["events"],
            self.store.stats()["gaps"],
            dict(self.store.checkpoint(adapter.PRODUCER, uri)),
        )
        self.assertEqual(after_dry, before)

        real = self.scan()
        self.assertEqual(
            (real["rows_read"], real["created"], real["gaps"], real["failed"]),
            (0, 0, 1, 1),
        )
        dry_after = self.scan(dry_run=True)
        self.assertEqual(
            (dry_after["rows_read"], dry_after["created"], dry_after["gaps"], dry_after["failed"]),
            (0, 0, 0, 1),
        )
        self.assertEqual(self.store.stats()["gaps"], 1)

    def test_normal_append_after_checkpoint_advances_anchor_fingerprint(self) -> None:
        uri = "cline://hub-events/hub-production"
        self._replace_db(self._hub_rows(1, 5, "gen1"))
        self.assertEqual(self.scan()["created"], 5)
        first_fp = self.store.checkpoint(adapter.PRODUCER, uri)["source_fingerprint"]

        self._append_db(self._hub_rows(6, 10, "gen1"))
        appended = self.scan()
        self.assertEqual(
            (appended["rows_read"], appended["created"], appended["gaps"], appended["failed"]),
            (5, 5, 0, 0),
        )
        second_cp = self.store.checkpoint(adapter.PRODUCER, uri)
        self.assertEqual(second_cp["committed_locator"], "sequence:10")
        self.assertTrue(second_cp["source_fingerprint"].startswith("10:sha256:"))
        self.assertNotEqual(second_cp["source_fingerprint"], first_fp)

        idle = self.scan()
        self.assertEqual(
            (idle["rows_read"], idle["created"], idle["gaps"], idle["failed"]),
            (0, 0, 0, 0),
        )

    def test_legacy_checkpoint_without_anchor_sha_appends_and_detects_replacement(
        self,
    ) -> None:
        uri = "cline://hub-events/hub-production"
        self._replace_db(self._hub_rows(1, 5, "gen1"))
        self.assertEqual(self.scan()["created"], 5)
        with self.store.db:
            self.store.db.execute(
                "UPDATE ingest_checkpoint SET source_fingerprint='5' WHERE producer=? AND source_uri=?",
                (adapter.PRODUCER, uri),
            )
        self._append_db(self._hub_rows(6, 7, "gen1"))
        appended = self.scan()
        self.assertEqual((appended["created"], appended["gaps"], appended["failed"]), (2, 0, 0))
        self.assertTrue(
            self.store.checkpoint(adapter.PRODUCER, uri)["source_fingerprint"].startswith(
                "7:sha256:"
            )
        )

        with self.store.db:
            self.store.db.execute(
                "UPDATE ingest_checkpoint SET source_fingerprint='7' WHERE producer=? AND source_uri=?",
                (adapter.PRODUCER, uri),
            )
        self._replace_db(self._hub_rows(1, 10, "gen2"))
        replaced = self.scan()
        self.assertEqual(
            (replaced["rows_read"], replaced["created"], replaced["gaps"], replaced["failed"]),
            (0, 0, 1, 1),
        )
        self.assertEqual(self.store.stats()["events"], 7)

    def test_hub_replacement_after_missing_hub_does_not_auto_recover(self) -> None:
        uri = "cline://hub-events/hub-production"
        self._replace_db(self._hub_rows(1, 10, "gen1"))
        with mock.patch.object(s1, "now_iso", return_value="2026-12-02T14:00:00Z"):
            self.assertEqual(self.scan()["created"], 10)
            checkpoint = dict(self.store.checkpoint(adapter.PRODUCER, uri))
            self.remove_data_root()
            self.assertEqual((self.scan()["failed"], self.scan()["failed"]), (1, 0))
            self.sessions.mkdir(parents=True)
            self.db.parent.mkdir()
            self.create_db(self._hub_rows(1, 5, "gen2"))
            result = self.scan()
        self.assertEqual(
            (result["rows_read"], result["created"], result["gaps"], result["failed"]),
            (0, 0, 1, 1),
        )
        self.assertEqual(dict(self.store.checkpoint(adapter.PRODUCER, uri)), checkpoint)

    def test_original_hub_restored_after_missing_hub_recovers_with_anchor(self) -> None:
        uri = "cline://hub-events/hub-production"
        self._replace_db(self._hub_rows(1, 5, "gen1"))
        original_bytes = self.db.read_bytes()
        with mock.patch.object(s1, "now_iso", return_value="2026-12-02T14:00:00Z"):
            self.assertEqual(self.scan()["created"], 5)
            first_fp = self.store.checkpoint(adapter.PRODUCER, uri)["source_fingerprint"]
            self.remove_data_root()
            self.assertEqual(self.scan()["failed"], 1)
            self.sessions.mkdir(parents=True)
            self.db.parent.mkdir()
            self.db.write_bytes(original_bytes)
            recovered = self.scan()
            self.assertEqual((recovered["gaps"], recovered["failed"]), (0, 0))
            second_fp = self.store.checkpoint(adapter.PRODUCER, uri)["source_fingerprint"]
            self.assertTrue(second_fp.startswith(f"{first_fp}:recovered:"))
            self.remove_data_root()
            rearmed = self.scan()
            self.assertEqual((rearmed["gaps"], rearmed["failed"]), (1, 1))

    def test_original_hub_restored_after_replacement_recovers_and_rearms(self) -> None:
        uri = "cline://hub-events/hub-production"
        self._replace_db(self._hub_rows(1, 10, "gen1"))
        original_bytes = self.db.read_bytes()
        with mock.patch.object(s1, "now_iso", return_value="2026-12-02T14:00:00Z"):
            self.assertEqual(self.scan()["created"], 10)
            first_fp = self.store.checkpoint(adapter.PRODUCER, uri)["source_fingerprint"]

            # First replacement records HUB_REPLACED once and fails on repeat scan.
            self._replace_db(self._hub_rows(1, 4, "gen2"))
            replaced1 = self.scan()
            self.assertEqual((replaced1["gaps"], replaced1["failed"]), (1, 1))
            repeat1 = self.scan()
            self.assertEqual((repeat1["gaps"], repeat1["failed"]), (0, 1))

            # Restoring the original DB (matching anchor digest at sequence 10) auto-recovers.
            self.db.write_bytes(original_bytes)
            recovered = self.scan()
            self.assertEqual(
                (recovered["rows_read"], recovered["created"], recovered["gaps"], recovered["failed"]),
                (0, 0, 0, 0),
            )
            second_fp = self.store.checkpoint(adapter.PRODUCER, uri)["source_fingerprint"]
            self.assertTrue(second_fp.startswith(f"{first_fp}:recovered:"))

            # Idle scan after recovery does not churn checkpoint fingerprint.
            idle = self.scan()
            self.assertEqual((idle["gaps"], idle["failed"]), (0, 0))
            self.assertEqual(
                self.store.checkpoint(adapter.PRODUCER, uri)["source_fingerprint"],
                second_fp,
            )

            # Second distinct replacement records a brand-new HUB_REPLACED gap.
            self._replace_db(self._hub_rows(1, 12, "gen3"))
            replaced2 = self.scan()
            self.assertEqual(
                (replaced2["rows_read"], replaced2["created"], replaced2["gaps"], replaced2["failed"]),
                (0, 0, 1, 1),
            )
            self.assertEqual(self.store.stats()["gaps"], 2)


if __name__ == "__main__":
    unittest.main()
