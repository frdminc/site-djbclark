"""Boundary tests for S1 historical-gap cutoffs, recovery, dry runs, and durability.

Covers issue #342 edges for ``bin/s1_cline.py`` and ``bin/s1_agy.py`` without
touching production adapters or real stores.
"""

from __future__ import annotations

import sqlite3
import sys
import tempfile
import unittest
import uuid
from contextlib import closing
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "bin"))

import s1_agy as agy
import s1_cline as cline
import s1_evidence as s1

CUTOFF = "2026-12-02T00:00:00Z"
BEFORE_CUTOFF = "2026-12-01T23:59:59Z"
AFTER_CUTOFF = "2026-12-02T00:00:01Z"

AGY_TABLE_SCHEMA = (
    """CREATE TABLE steps (
        idx INTEGER PRIMARY KEY,
        step_type INTEGER,
        status INTEGER,
        has_subtrajectory NUMERIC,
        metadata BLOB,
        error_details BLOB,
        permissions BLOB,
        task_details BLOB,
        render_info BLOB,
        step_payload BLOB,
        step_format INTEGER
    )""",
    "CREATE TABLE gen_metadata(idx INTEGER PRIMARY KEY, data BLOB, size INTEGER)",
    "CREATE TABLE executor_metadata(idx INTEGER PRIMARY KEY, data BLOB)",
    "CREATE TABLE parent_references(idx INTEGER PRIMARY KEY, data BLOB)",
    "CREATE TABLE trajectory_meta(trajectory_id TEXT PRIMARY KEY, cascade_id TEXT, trajectory_type INTEGER, source INTEGER)",
    "CREATE TABLE trajectory_metadata_blob(id TEXT PRIMARY KEY, data BLOB)",
    "CREATE TABLE battle_mode_infos(idx INTEGER PRIMARY KEY, data BLOB)",
)


def _store_snapshot(store: s1.EvidenceStore) -> dict[str, list[tuple]]:
    return {
        "event": [
            tuple(row)
            for row in store.db.execute("SELECT * FROM event ORDER BY ingest_lsn")
        ],
        "conversation_member": [
            tuple(row)
            for row in store.db.execute(
                "SELECT * FROM conversation_member ORDER BY event_id, conversation_id"
            )
        ],
        "raw_object": [
            tuple(row)
            for row in store.db.execute("SELECT * FROM raw_object ORDER BY sha256")
        ],
        "ingest_checkpoint": [
            tuple(row)
            for row in store.db.execute(
                "SELECT * FROM ingest_checkpoint ORDER BY producer, source_uri"
            )
        ],
        "ingest_gap": [
            tuple(row)
            for row in store.db.execute("SELECT * FROM ingest_gap ORDER BY gap_id")
        ],
        "pack_obj": [
            tuple(row)
            for row in store.pack_db.execute(
                "SELECT sha, raw_size, codec, dict_id FROM obj ORDER BY id"
            )
        ],
    }


def _gap_rows(
    store: s1.EvidenceStore, producer: str, source_uri: str
) -> list[dict[str, object]]:
    return [
        dict(row)
        for row in store.db.execute(
            "SELECT from_locator, to_locator, reason, detected_at FROM ingest_gap "
            "WHERE producer=? AND source_uri=? ORDER BY gap_id",
            (producer, source_uri),
        )
    ]


class TestClineGapBoundaries(unittest.TestCase):
    HUB_URI = "cline://hub-events/hub-production"

    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.base = Path(self.temp.name)
        self.root = self.base / "data"
        self.sessions = self.root / "sessions" / "session-boundary"
        self.db = self.root / "db" / "hub-events-hub-production.db"
        self.store_db = self.base / "s1.sqlite3"
        self.cas_root = self.base / "cas"
        self.store = s1.EvidenceStore(self.store_db, self.cas_root)
        patcher = mock.patch.object(cline, "DATA_ROOT", self.root)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.create_hub(
            [
                (
                    1,
                    "reasoning.delta",
                    "session-boundary",
                    '{"text":"synthetic one"}',
                    1000,
                ),
                (
                    2,
                    "assistant.delta",
                    "session-boundary",
                    '{"text":"synthetic two"}',
                    1001,
                ),
            ]
        )

    def tearDown(self) -> None:
        self.store.close()
        self.temp.cleanup()

    def reopen_store(self) -> None:
        self.store.close()
        self.store = s1.EvidenceStore(self.store_db, self.cas_root)

    def create_hub(self, rows: list[tuple]) -> None:
        self.sessions.mkdir(parents=True, exist_ok=True)
        self.db.parent.mkdir(parents=True, exist_ok=True)
        with closing(sqlite3.connect(self.db)) as con, con:
            con.execute(
                "CREATE TABLE hub_events("
                "sequence INTEGER PRIMARY KEY, event TEXT, session_id TEXT, "
                "envelope_json TEXT, created_at INTEGER)"
            )
            con.executemany("INSERT INTO hub_events VALUES(?,?,?,?,?)", rows)

    def remove_data_root(self) -> None:
        self.db.unlink(missing_ok=True)
        if self.db.parent.exists():
            self.db.parent.rmdir()
        if self.sessions.exists():
            self.sessions.rmdir()
        if self.sessions.parent.exists():
            self.sessions.parent.rmdir()
        if self.root.exists():
            self.root.rmdir()

    def scan(self, **kwargs) -> dict[str, int]:
        return cline.scan(
            self.store, data_root=self.root, batch="cline-boundary", **kwargs
        )

    def test_generic_gap_cutoff_boundaries_without_intervening_scan(self) -> None:
        cases = (
            (BEFORE_CUTOFF, True),
            (CUTOFF, False),
            (AFTER_CUTOFF, False),
        )
        for gap_ts, expect_ack in cases:
            with self.subTest(gap_ts=gap_ts):
                case_temp = tempfile.TemporaryDirectory()
                try:
                    base = Path(case_temp.name)
                    root = base / "data"
                    sessions = root / "sessions" / "session-boundary"
                    hub_db = root / "db" / "hub-events-hub-production.db"
                    sessions.mkdir(parents=True)
                    hub_db.parent.mkdir(parents=True)
                    with closing(sqlite3.connect(hub_db)) as con, con:
                        con.execute(
                            "CREATE TABLE hub_events("
                            "sequence INTEGER PRIMARY KEY, event TEXT, session_id TEXT, "
                            "envelope_json TEXT, created_at INTEGER)"
                        )
                        con.execute(
                            "INSERT INTO hub_events VALUES(?,?,?,?,?)",
                            (
                                1,
                                "assistant.delta",
                                "session-boundary",
                                '{"text":"synthetic"}',
                                1000,
                            ),
                        )
                    store_db = base / "s1.sqlite3"
                    cas_root = base / "cas"
                    store = s1.EvidenceStore(store_db, cas_root)
                    try:
                        with mock.patch.object(cline, "DATA_ROOT", root):
                            with mock.patch.object(
                                s1, "now_iso", return_value="2026-12-01T12:00:00Z"
                            ):
                                initial = cline.scan(
                                    store, data_root=root, batch="initial"
                                )
                            self.assertEqual(
                                (initial["created"], initial["failed"]), (1, 0)
                            )
                            checkpoint = dict(
                                store.checkpoint(cline.PRODUCER, self.HUB_URI)
                            )
                            with (
                                mock.patch.object(s1, "now_iso", return_value=gap_ts),
                                mock.patch.object(
                                    cline,
                                    "_readonly_connection",
                                    side_effect=sqlite3.OperationalError("locked"),
                                ),
                            ):
                                transient = cline.scan(
                                    store, data_root=root, batch="transient"
                                )
                            self.assertEqual(
                                (transient["failed"], transient["gaps"]), (1, 1)
                            )
                            store.close()
                            store = s1.EvidenceStore(store_db, cas_root)

                            hub_db.unlink()
                            hub_db.parent.rmdir()
                            sessions.rmdir()
                            sessions.parent.rmdir()
                            root.rmdir()

                            with mock.patch.object(
                                s1, "now_iso", return_value="2026-12-02T00:05:00Z"
                            ):
                                missing = cline.scan(
                                    store, data_root=root, batch="missing"
                                )
                            gaps = _gap_rows(store, cline.PRODUCER, self.HUB_URI)
                            if expect_ack:
                                self.assertEqual(
                                    (missing["failed"], missing["gaps"]), (0, 0)
                                )
                                self.assertEqual(
                                    gaps,
                                    [
                                        {
                                            "from_locator": None,
                                            "to_locator": None,
                                            "reason": cline.HUB_UNAVAILABLE,
                                            "detected_at": gap_ts,
                                        }
                                    ],
                                )
                            else:
                                self.assertEqual(
                                    (missing["failed"], missing["gaps"]), (1, 1)
                                )
                                self.assertEqual(
                                    gaps,
                                    [
                                        {
                                            "from_locator": None,
                                            "to_locator": None,
                                            "reason": cline.HUB_UNAVAILABLE,
                                            "detected_at": gap_ts,
                                        },
                                        {
                                            "from_locator": cline._hub_loss_locator(
                                                checkpoint
                                            ),
                                            "to_locator": None,
                                            "reason": cline.HUB_MISSING,
                                            "detected_at": "2026-12-02T00:05:00Z",
                                        },
                                    ],
                                )
                            self.assertEqual(
                                dict(store.checkpoint(cline.PRODUCER, self.HUB_URI)),
                                checkpoint,
                            )
                            settled = _store_snapshot(store)
                            with mock.patch.object(
                                s1, "now_iso", return_value="2026-12-02T00:06:00Z"
                            ):
                                repeat = cline.scan(
                                    store, data_root=root, batch="repeat"
                                )
                            self.assertEqual((repeat["failed"], repeat["gaps"]), (0, 0))
                            self.assertEqual(_store_snapshot(store), settled)

                            with mock.patch.object(
                                s1, "now_iso", return_value="2026-12-02T00:07:00Z"
                            ):
                                dry_run = cline.scan(
                                    store, data_root=root, batch="dry", dry_run=True
                                )
                            self.assertEqual(
                                (dry_run["failed"], dry_run["gaps"]), (1, 0)
                            )
                            self.assertEqual(_store_snapshot(store), settled)
                            self.assertTrue(store.verify()["healthy"])
                    finally:
                        store.close()
                finally:
                    case_temp.cleanup()

    def test_generic_gap_equality_locators_and_reason_do_not_ack(self) -> None:
        cases = (
            (
                "same_ts_as_checkpoint",
                BEFORE_CUTOFF,
                BEFORE_CUTOFF,
                cline.HUB_UNAVAILABLE,
                None,
                None,
            ),
            (
                "non_null_from_locator",
                "2026-12-01T12:00:00Z",
                BEFORE_CUTOFF,
                cline.HUB_UNAVAILABLE,
                "sequence:1",
                None,
            ),
            (
                "non_null_to_locator",
                "2026-12-01T12:00:00Z",
                BEFORE_CUTOFF,
                cline.HUB_UNAVAILABLE,
                None,
                "sequence:2",
            ),
            (
                "different_reason",
                "2026-12-01T12:00:00Z",
                BEFORE_CUTOFF,
                "other transient error",
                None,
                None,
            ),
        )
        for label, cp_ts, gap_ts, reason, from_loc, to_loc in cases:
            with self.subTest(case=label):
                case_temp = tempfile.TemporaryDirectory()
                try:
                    base = Path(case_temp.name)
                    root = base / "data"
                    sessions = root / "sessions" / "session-boundary"
                    hub_db = root / "db" / "hub-events-hub-production.db"
                    sessions.mkdir(parents=True)
                    hub_db.parent.mkdir(parents=True)
                    with closing(sqlite3.connect(hub_db)) as con, con:
                        con.execute(
                            "CREATE TABLE hub_events("
                            "sequence INTEGER PRIMARY KEY, event TEXT, session_id TEXT, "
                            "envelope_json TEXT, created_at INTEGER)"
                        )
                        con.execute(
                            "INSERT INTO hub_events VALUES(?,?,?,?,?)",
                            (1, "assistant.delta", "session-boundary", "{}", 1000),
                        )
                    store = s1.EvidenceStore(base / "s1.sqlite3", base / "cas")
                    try:
                        with mock.patch.object(cline, "DATA_ROOT", root):
                            with mock.patch.object(s1, "now_iso", return_value=cp_ts):
                                self.assertEqual(
                                    cline.scan(store, data_root=root, batch="init")[
                                        "created"
                                    ],
                                    1,
                                )
                            with mock.patch.object(s1, "now_iso", return_value=gap_ts):
                                store.record_gap(
                                    cline.PRODUCER,
                                    self.HUB_URI,
                                    reason,
                                    from_locator=from_loc,
                                    to_locator=to_loc,
                                )
                            hub_db.unlink()
                            hub_db.parent.rmdir()
                            sessions.rmdir()
                            sessions.parent.rmdir()
                            root.rmdir()
                            with mock.patch.object(
                                s1, "now_iso", return_value="2026-12-02T00:05:00Z"
                            ):
                                first = cline.scan(store, data_root=root, batch="lost")
                                repeat = cline.scan(
                                    store, data_root=root, batch="repeat"
                                )
                            self.assertEqual((first["failed"], first["gaps"]), (1, 1))
                            self.assertEqual((repeat["failed"], repeat["gaps"]), (0, 0))
                            reasons = [
                                row["reason"]
                                for row in _gap_rows(
                                    store, cline.PRODUCER, self.HUB_URI
                                )
                            ]
                            self.assertEqual(reasons, [reason, cline.HUB_MISSING])
                    finally:
                        store.close()
                finally:
                    case_temp.cleanup()

    def test_genuine_recovery_after_hub_missing_rewrites_checkpoint_and_retains_gap(
        self,
    ) -> None:
        with mock.patch.object(s1, "now_iso", return_value="2026-12-02T10:00:00Z"):
            self.assertEqual(self.scan()["created"], 2)
        cp0 = dict(self.store.checkpoint(cline.PRODUCER, self.HUB_URI))

        self.remove_data_root()
        with mock.patch.object(s1, "now_iso", return_value="2026-12-02T10:01:00Z"):
            lost1 = self.scan()
            repeat1 = self.scan()
        self.assertEqual((lost1["failed"], lost1["gaps"]), (1, 1))
        self.assertEqual((repeat1["failed"], repeat1["gaps"]), (0, 0))

        self.reopen_store()
        self.create_hub(
            [
                (
                    1,
                    "reasoning.delta",
                    "session-boundary",
                    '{"text":"synthetic one"}',
                    1000,
                ),
                (
                    2,
                    "assistant.delta",
                    "session-boundary",
                    '{"text":"synthetic two"}',
                    1001,
                ),
            ]
        )
        before_dry = _store_snapshot(self.store)
        with mock.patch.object(s1, "now_iso", return_value="2026-12-02T10:02:00Z"):
            dry_recover = self.scan(dry_run=True)
        self.assertEqual((dry_recover["failed"], dry_recover["gaps"]), (0, 0))
        self.assertEqual(_store_snapshot(self.store), before_dry)

        with mock.patch.object(s1, "now_iso", return_value="2026-12-02T10:03:00Z"):
            recovered = self.scan()
        self.assertEqual(
            (recovered["failed"], recovered["gaps"], recovered["created"]), (0, 0, 0)
        )
        cp1 = dict(self.store.checkpoint(cline.PRODUCER, self.HUB_URI))
        self.assertTrue(cp1["source_fingerprint"].startswith("2:recovered:"))
        self.assertNotEqual(cp1["source_fingerprint"], cp0["source_fingerprint"])
        self.assertEqual(cp1["committed_locator"], "sequence:2")
        self.assertEqual(cp1["updated_at"], "2026-12-02T10:03:00Z")

        self.reopen_store()
        self.remove_data_root()
        with mock.patch.object(s1, "now_iso", return_value="2026-12-02T10:04:00Z"):
            lost2 = self.scan()
            repeat2 = self.scan()
        self.assertEqual((lost2["failed"], lost2["gaps"]), (1, 1))
        self.assertEqual((repeat2["failed"], repeat2["gaps"]), (0, 0))
        gaps = _gap_rows(self.store, cline.PRODUCER, self.HUB_URI)
        self.assertEqual(
            gaps,
            [
                {
                    "from_locator": cline._hub_loss_locator(cp0),
                    "to_locator": None,
                    "reason": cline.HUB_MISSING,
                    "detected_at": "2026-12-02T10:01:00Z",
                },
                {
                    "from_locator": cline._hub_loss_locator(cp1),
                    "to_locator": None,
                    "reason": cline.HUB_MISSING,
                    "detected_at": "2026-12-02T10:04:00Z",
                },
            ],
        )
        self.assertTrue(self.store.verify()["healthy"])

    def test_genuine_recovery_after_pre_cutoff_generic_gap_rearms_loss_alert(
        self,
    ) -> None:
        with mock.patch.object(s1, "now_iso", return_value="2026-12-01T12:00:00Z"):
            self.assertEqual(self.scan()["created"], 2)
        with (
            mock.patch.object(s1, "now_iso", return_value=BEFORE_CUTOFF),
            mock.patch.object(
                cline,
                "_readonly_connection",
                side_effect=sqlite3.OperationalError("locked"),
            ),
        ):
            transient = self.scan()
            self.assertEqual((transient["failed"], transient["gaps"]), (1, 1))

        self.remove_data_root()
        with mock.patch.object(s1, "now_iso", return_value="2026-12-02T00:01:00Z"):
            acked = self.scan()
        self.assertEqual((acked["failed"], acked["gaps"]), (0, 0))

        self.create_hub(
            [
                (
                    1,
                    "reasoning.delta",
                    "session-boundary",
                    '{"text":"synthetic one"}',
                    1000,
                ),
                (
                    2,
                    "assistant.delta",
                    "session-boundary",
                    '{"text":"synthetic two"}',
                    1001,
                ),
            ]
        )
        with mock.patch.object(s1, "now_iso", return_value="2026-12-02T00:02:00Z"):
            recovered = self.scan()
        self.assertEqual((recovered["failed"], recovered["gaps"]), (0, 0))
        cp1 = dict(self.store.checkpoint(cline.PRODUCER, self.HUB_URI))
        self.assertTrue(cp1["source_fingerprint"].startswith("2:recovered:"))
        self.assertEqual(cp1["updated_at"], "2026-12-02T00:02:00Z")

        self.remove_data_root()
        with mock.patch.object(s1, "now_iso", return_value="2026-12-02T00:03:00Z"):
            lost = self.scan()
            repeat = self.scan()
        self.assertEqual((lost["failed"], lost["gaps"]), (1, 1))
        self.assertEqual((repeat["failed"], repeat["gaps"]), (0, 0))
        gaps = _gap_rows(self.store, cline.PRODUCER, self.HUB_URI)
        self.assertEqual(
            gaps,
            [
                {
                    "from_locator": None,
                    "to_locator": None,
                    "reason": cline.HUB_UNAVAILABLE,
                    "detected_at": BEFORE_CUTOFF,
                },
                {
                    "from_locator": cline._hub_loss_locator(cp1),
                    "to_locator": None,
                    "reason": cline.HUB_MISSING,
                    "detected_at": "2026-12-02T00:03:00Z",
                },
            ],
        )

    def test_restore_with_absent_or_locked_hub_fails_without_rearming(self) -> None:
        for mode in ("absent_hub", "locked_hub"):
            with self.subTest(mode=mode):
                case_temp = tempfile.TemporaryDirectory()
                try:
                    base = Path(case_temp.name)
                    root = base / "data"
                    sessions = root / "sessions" / "session-boundary"
                    hub_db = root / "db" / "hub-events-hub-production.db"
                    sessions.mkdir(parents=True)
                    hub_db.parent.mkdir(parents=True)
                    with closing(sqlite3.connect(hub_db)) as con, con:
                        con.execute(
                            "CREATE TABLE hub_events("
                            "sequence INTEGER PRIMARY KEY, event TEXT, session_id TEXT, "
                            "envelope_json TEXT, created_at INTEGER)"
                        )
                        con.execute(
                            "INSERT INTO hub_events VALUES(?,?,?,?,?)",
                            (1, "assistant.delta", "session-boundary", "{}", 1000),
                        )
                    store = s1.EvidenceStore(base / "s1.sqlite3", base / "cas")
                    try:
                        with mock.patch.object(cline, "DATA_ROOT", root):
                            with mock.patch.object(
                                s1, "now_iso", return_value="2026-12-02T10:00:00Z"
                            ):
                                self.assertEqual(
                                    cline.scan(store, data_root=root, batch="init")[
                                        "created"
                                    ],
                                    1,
                                )
                            cp0 = dict(store.checkpoint(cline.PRODUCER, self.HUB_URI))
                            hub_db.unlink()
                            hub_db.parent.rmdir()
                            sessions.rmdir()
                            sessions.parent.rmdir()
                            root.rmdir()

                            with mock.patch.object(
                                s1, "now_iso", return_value="2026-12-02T10:01:00Z"
                            ):
                                self.assertEqual(
                                    (
                                        lost := cline.scan(
                                            store, data_root=root, batch="lost"
                                        )
                                    )["failed"],
                                    1,
                                )
                                self.assertEqual(lost["gaps"], 1)
                                self.assertEqual(
                                    cline.scan(store, data_root=root, batch="repeat")[
                                        "failed"
                                    ],
                                    0,
                                )

                            sessions.mkdir(parents=True)
                            hub_db.parent.mkdir(parents=True)
                            if mode == "locked_hub":
                                with closing(sqlite3.connect(hub_db)) as con, con:
                                    con.execute(
                                        "CREATE TABLE hub_events("
                                        "sequence INTEGER PRIMARY KEY, event TEXT, session_id TEXT, "
                                        "envelope_json TEXT, created_at INTEGER)"
                                    )
                                with (
                                    mock.patch.object(
                                        s1,
                                        "now_iso",
                                        return_value="2026-12-02T10:02:00Z",
                                    ),
                                    mock.patch.object(
                                        cline,
                                        "_readonly_connection",
                                        side_effect=sqlite3.OperationalError("locked"),
                                    ),
                                ):
                                    restored_bad = cline.scan(
                                        store, data_root=root, batch="bad1"
                                    )
                                    restored_bad2 = cline.scan(
                                        store, data_root=root, batch="bad2"
                                    )
                            else:
                                with mock.patch.object(
                                    s1, "now_iso", return_value="2026-12-02T10:02:00Z"
                                ):
                                    restored_bad = cline.scan(
                                        store, data_root=root, batch="bad1"
                                    )
                                    restored_bad2 = cline.scan(
                                        store, data_root=root, batch="bad2"
                                    )

                            self.assertEqual(
                                (restored_bad["failed"], restored_bad["gaps"]), (1, 1)
                            )
                            self.assertEqual(
                                (restored_bad2["failed"], restored_bad2["gaps"]), (1, 0)
                            )
                            self.assertEqual(
                                dict(store.checkpoint(cline.PRODUCER, self.HUB_URI)),
                                cp0,
                            )

                            hub_db.unlink(missing_ok=True)
                            hub_db.parent.rmdir()
                            sessions.rmdir()
                            sessions.parent.rmdir()
                            root.rmdir()

                            with mock.patch.object(
                                s1, "now_iso", return_value="2026-12-02T10:03:00Z"
                            ):
                                lost_again = cline.scan(
                                    store, data_root=root, batch="lost-again"
                                )
                            self.assertEqual(
                                (lost_again["failed"], lost_again["gaps"]), (0, 0)
                            )
                            self.assertEqual(
                                [
                                    r["reason"]
                                    for r in _gap_rows(
                                        store, cline.PRODUCER, self.HUB_URI
                                    )
                                ],
                                [cline.HUB_MISSING, cline.HUB_UNAVAILABLE],
                            )
                    finally:
                        store.close()
                finally:
                    case_temp.cleanup()

    def test_dry_run_after_acknowledged_losses_reports_failure_without_writes(
        self,
    ) -> None:
        for ack_mode in ("hub_missing", "pre_cutoff_generic"):
            with self.subTest(ack_mode=ack_mode):
                case_temp = tempfile.TemporaryDirectory()
                try:
                    base = Path(case_temp.name)
                    root = base / "data"
                    sessions = root / "sessions" / "session-boundary"
                    hub_db = root / "db" / "hub-events-hub-production.db"
                    sessions.mkdir(parents=True)
                    hub_db.parent.mkdir(parents=True)
                    with closing(sqlite3.connect(hub_db)) as con, con:
                        con.execute(
                            "CREATE TABLE hub_events("
                            "sequence INTEGER PRIMARY KEY, event TEXT, session_id TEXT, "
                            "envelope_json TEXT, created_at INTEGER)"
                        )
                        con.execute(
                            "INSERT INTO hub_events VALUES(?,?,?,?,?)",
                            (1, "assistant.delta", "session-boundary", "{}", 1000),
                        )
                    store_db = base / "s1.sqlite3"
                    cas_root = base / "cas"
                    store = s1.EvidenceStore(store_db, cas_root)
                    try:
                        with mock.patch.object(cline, "DATA_ROOT", root):
                            with mock.patch.object(
                                s1, "now_iso", return_value="2026-12-01T12:00:00Z"
                            ):
                                self.assertEqual(
                                    cline.scan(store, data_root=root, batch="init")[
                                        "created"
                                    ],
                                    1,
                                )
                            if ack_mode == "pre_cutoff_generic":
                                with mock.patch.object(
                                    s1, "now_iso", return_value=BEFORE_CUTOFF
                                ):
                                    store.record_gap(
                                        cline.PRODUCER,
                                        self.HUB_URI,
                                        cline.HUB_UNAVAILABLE,
                                    )
                            hub_db.unlink()
                            hub_db.parent.rmdir()
                            sessions.rmdir()
                            sessions.parent.rmdir()
                            root.rmdir()
                            with mock.patch.object(
                                s1, "now_iso", return_value="2026-12-02T00:05:00Z"
                            ):
                                first = cline.scan(store, data_root=root, batch="loss")
                            expected_first = (
                                (1, 1) if ack_mode == "hub_missing" else (0, 0)
                            )
                            self.assertEqual(
                                (first["failed"], first["gaps"]), expected_first
                            )
                            store.close()
                            store = s1.EvidenceStore(store_db, cas_root)
                            snapshot = _store_snapshot(store)
                            for attempt in (1, 2):
                                result = cline.scan(
                                    store,
                                    data_root=root,
                                    batch=f"dry-{attempt}",
                                    dry_run=True,
                                )
                                self.assertEqual(
                                    (
                                        result["failed"],
                                        result["gaps"],
                                        result["created"],
                                        result["rows_read"],
                                    ),
                                    (1, 0, 0, 0),
                                )
                                self.assertEqual(_store_snapshot(store), snapshot)
                    finally:
                        store.close()
                finally:
                    case_temp.cleanup()

    def test_pre_cutoff_generic_gap_dedup_masks_later_post_cutoff_error(self) -> None:
        with mock.patch.object(s1, "now_iso", return_value="2026-12-01T12:00:00Z"):
            self.assertEqual(self.scan()["created"], 2)
        with (
            mock.patch.object(s1, "now_iso", return_value=BEFORE_CUTOFF),
            mock.patch.object(
                cline,
                "_readonly_connection",
                side_effect=sqlite3.OperationalError("locked"),
            ),
        ):
            first = self.scan()
            self.assertEqual((first["failed"], first["gaps"]), (1, 1))
        with (
            mock.patch.object(s1, "now_iso", return_value="2026-12-02T01:00:00Z"),
            mock.patch.object(
                cline,
                "_readonly_connection",
                side_effect=sqlite3.OperationalError("locked"),
            ),
        ):
            later = self.scan()
        self.assertEqual((later["failed"], later["gaps"]), (1, 0))
        self.remove_data_root()
        with mock.patch.object(s1, "now_iso", return_value="2026-12-02T02:00:00Z"):
            missing = self.scan()
        self.assertEqual((missing["failed"], missing["gaps"]), (0, 0))
        self.assertEqual(
            _gap_rows(self.store, cline.PRODUCER, self.HUB_URI),
            [
                {
                    "from_locator": None,
                    "to_locator": None,
                    "reason": cline.HUB_UNAVAILABLE,
                    "detected_at": BEFORE_CUTOFF,
                }
            ],
        )

    def test_multiple_recovery_cycles_same_timestamp_rearm_each_transition(
        self,
    ) -> None:
        rows = [(1, "assistant.delta", "session-boundary", "{}", 1000)]
        self.db.unlink()
        self.create_hub(rows)
        with mock.patch.object(s1, "now_iso", return_value="2026-12-02T12:00:00Z"):
            self.assertEqual(self.scan()["created"], 1)
            cp0 = dict(self.store.checkpoint(cline.PRODUCER, self.HUB_URI))
            self.remove_data_root()
            lost1 = self.scan()
            repeat1 = self.scan()
            self.assertEqual((lost1["failed"], lost1["gaps"]), (1, 1))
            self.assertEqual((repeat1["failed"], repeat1["gaps"]), (0, 0))
            self.create_hub(rows)
            rec1 = self.scan()
            self.assertEqual((rec1["failed"], rec1["gaps"]), (0, 0))
            cp1 = dict(self.store.checkpoint(cline.PRODUCER, self.HUB_URI))
            self.remove_data_root()
            lost2 = self.scan()
            repeat2 = self.scan()
            self.assertEqual((lost2["failed"], lost2["gaps"]), (1, 1))
            self.assertEqual((repeat2["failed"], repeat2["gaps"]), (0, 0))
            self.create_hub(rows)
            rec2 = self.scan()
            self.assertEqual((rec2["failed"], rec2["gaps"]), (0, 0))
            cp2 = dict(self.store.checkpoint(cline.PRODUCER, self.HUB_URI))

        self.assertEqual(
            len(
                {
                    cp0["source_fingerprint"],
                    cp1["source_fingerprint"],
                    cp2["source_fingerprint"],
                }
            ),
            3,
        )
        gaps = _gap_rows(self.store, cline.PRODUCER, self.HUB_URI)
        self.assertEqual(
            [g["from_locator"] for g in gaps],
            [cline._hub_loss_locator(cp0), cline._hub_loss_locator(cp1)],
        )
        self.assertTrue(self.store.verify()["healthy"])

    def test_absent_root_without_checkpoint_or_events_stays_quiet_after_post_cutoff_gap(
        self,
    ) -> None:
        self.remove_data_root()
        with mock.patch.object(s1, "now_iso", return_value=AFTER_CUTOFF):
            self.store.record_gap(cline.PRODUCER, self.HUB_URI, cline.HUB_UNAVAILABLE)
        before = _store_snapshot(self.store)
        result = self.scan()
        self.assertEqual((result["failed"], result["gaps"]), (0, 0))
        self.assertEqual(_store_snapshot(self.store), before)

    def test_evidence_store_record_gap_appends_durably_without_dedup(self) -> None:
        with mock.patch.object(s1, "now_iso", return_value=CUTOFF):
            self.store.record_gap(cline.PRODUCER, self.HUB_URI, cline.HUB_UNAVAILABLE)
        with mock.patch.object(s1, "now_iso", return_value=AFTER_CUTOFF):
            self.store.record_gap(cline.PRODUCER, self.HUB_URI, cline.HUB_UNAVAILABLE)
        self.reopen_store()
        self.assertEqual(
            _gap_rows(self.store, cline.PRODUCER, self.HUB_URI),
            [
                {
                    "from_locator": None,
                    "to_locator": None,
                    "reason": cline.HUB_UNAVAILABLE,
                    "detected_at": CUTOFF,
                },
                {
                    "from_locator": None,
                    "to_locator": None,
                    "reason": cline.HUB_UNAVAILABLE,
                    "detected_at": AFTER_CUTOFF,
                },
            ],
        )


class TestAgyGapBoundaries(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.base = Path(self.temp.name)
        self.store_db = self.base / "s1.sqlite3"
        self.cas_root = self.base / "cas"
        self.store = s1.EvidenceStore(self.store_db, self.cas_root)
        self.roots = {
            name: self.base / name / "conversations" for name in agy.STORE_ROOTS
        }
        for root in self.roots.values():
            root.mkdir(parents=True)
        self.session_id = str(uuid.uuid4())
        self.db_path = self.roots["cli"] / f"{self.session_id}.db"
        self.session = agy.Session(
            "cli", self.session_id, self.roots["cli"], self.db_path, None
        )

    def tearDown(self) -> None:
        self.store.close()
        self.temp.cleanup()

    def reopen_store(self) -> None:
        self.store.close()
        self.store = s1.EvidenceStore(self.store_db, self.cas_root)

    def create_valid_db(self, path: Path | None = None) -> None:
        target = self.db_path if path is None else path
        with closing(sqlite3.connect(target)) as con, con:
            for ddl in AGY_TABLE_SCHEMA:
                con.execute(ddl)
            con.execute(
                "INSERT INTO steps VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                (
                    1,
                    1,
                    3,
                    0,
                    b"\x0a\x05meta1",
                    None,
                    b"",
                    b"\x10\x01",
                    b"\x18\x02",
                    b"\x0a\x07payload",
                    1,
                ),
            )
            con.execute(
                "INSERT INTO gen_metadata VALUES(?,?,?)", (1, b"\x0a\x07generate", 7)
            )
            con.execute(
                "INSERT INTO executor_metadata VALUES(?,?)", (1, b"\x0a\x06execfx")
            )
            con.execute(
                "INSERT INTO parent_references VALUES(?,?)", (1, b"\x0a\x06parent")
            )
            con.execute(
                "INSERT INTO trajectory_meta VALUES(?,?,?,?)",
                ("traj-fixture", "cascade-fixture", 1, 2),
            )
            con.execute(
                "INSERT INTO trajectory_metadata_blob VALUES(?,?)",
                ("trajectory-fixture", b"\x0a\x05graph"),
            )
            con.execute(
                "INSERT INTO battle_mode_infos VALUES(?,?)", (1, b"\x0a\x06battle")
            )

    def scan(self, **kwargs) -> dict[str, int]:
        return agy.scan(self.store, roots=self.roots, batch="agy-boundary", **kwargs)

    def test_generic_gap_cutoff_boundaries_for_uncaptured_zero_byte_db(self) -> None:
        cases = (
            (BEFORE_CUTOFF, True),
            (CUTOFF, False),
            (AFTER_CUTOFF, False),
        )
        for gap_ts, expect_ack in cases:
            with self.subTest(gap_ts=gap_ts):
                case_temp = tempfile.TemporaryDirectory()
                try:
                    base = Path(case_temp.name)
                    roots = {
                        name: base / name / "conversations" for name in agy.STORE_ROOTS
                    }
                    for root in roots.values():
                        root.mkdir(parents=True)
                    sid = str(uuid.uuid4())
                    db_path = roots["cli"] / f"{sid}.db"
                    uri = agy.source_uri("cli", sid)
                    db_path.write_bytes(b"corrupt sqlite fixture")
                    store_db = base / "s1.sqlite3"
                    cas_root = base / "cas"
                    store = s1.EvidenceStore(store_db, cas_root)
                    try:
                        with mock.patch.object(s1, "now_iso", return_value=gap_ts):
                            corrupt = agy.scan(store, roots=roots, batch="corrupt")
                        self.assertEqual((corrupt["failed"], corrupt["gaps"]), (1, 1))
                        store.close()
                        store = s1.EvidenceStore(store_db, cas_root)

                        db_path.write_bytes(b"")
                        with mock.patch.object(
                            s1, "now_iso", return_value="2026-12-02T00:05:00Z"
                        ):
                            empty = agy.scan(store, roots=roots, batch="empty")
                        gaps = _gap_rows(store, agy.PRODUCER, uri)
                        if expect_ack:
                            self.assertEqual((empty["failed"], empty["gaps"]), (0, 0))
                            self.assertEqual(
                                gaps,
                                [
                                    {
                                        "from_locator": None,
                                        "to_locator": None,
                                        "reason": agy.DB_UNAVAILABLE,
                                        "detected_at": gap_ts,
                                    }
                                ],
                            )
                        else:
                            self.assertEqual((empty["failed"], empty["gaps"]), (1, 1))
                            self.assertEqual(
                                gaps,
                                [
                                    {
                                        "from_locator": None,
                                        "to_locator": None,
                                        "reason": agy.DB_UNAVAILABLE,
                                        "detected_at": gap_ts,
                                    },
                                    {
                                        "from_locator": None,
                                        "to_locator": None,
                                        "reason": agy.EMPTY_DB_SCHEMA,
                                        "detected_at": "2026-12-02T00:05:00Z",
                                    },
                                ],
                            )

                        settled = _store_snapshot(store)
                        with mock.patch.object(
                            s1, "now_iso", return_value="2026-12-02T00:06:00Z"
                        ):
                            repeat = agy.scan(store, roots=roots, batch="repeat")
                        self.assertEqual((repeat["failed"], repeat["gaps"]), (0, 0))
                        self.assertEqual(_store_snapshot(store), settled)

                        with mock.patch.object(
                            s1, "now_iso", return_value="2026-12-02T00:07:00Z"
                        ):
                            dry_run = agy.scan(
                                store, roots=roots, batch="dry", dry_run=True
                            )
                        self.assertEqual((dry_run["failed"], dry_run["gaps"]), (1, 0))
                        self.assertEqual(_store_snapshot(store), settled)
                        self.assertTrue(store.verify()["healthy"])
                    finally:
                        store.close()
                finally:
                    case_temp.cleanup()

    def test_post_cutoff_locked_generic_gap_then_zero_byte_db_fails_once(self) -> None:
        for gap_ts in (CUTOFF, AFTER_CUTOFF):
            with self.subTest(gap_ts=gap_ts):
                case_temp = tempfile.TemporaryDirectory()
                try:
                    base = Path(case_temp.name)
                    roots = {
                        name: base / name / "conversations" for name in agy.STORE_ROOTS
                    }
                    for root in roots.values():
                        root.mkdir(parents=True)
                    sid = str(uuid.uuid4())
                    db_path = roots["cli"] / f"{sid}.db"
                    uri = agy.source_uri("cli", sid)
                    self.create_valid_db(db_path)
                    store = s1.EvidenceStore(base / "s1.sqlite3", base / "cas")
                    try:
                        with (
                            mock.patch.object(s1, "now_iso", return_value=gap_ts),
                            mock.patch.object(
                                agy,
                                "open_store_readonly",
                                side_effect=sqlite3.OperationalError("locked"),
                            ),
                        ):
                            locked = agy.scan(store, roots=roots, batch="locked")
                        self.assertEqual((locked["failed"], locked["gaps"]), (1, 1))
                        db_path.write_bytes(b"")
                        with mock.patch.object(
                            s1, "now_iso", return_value="2026-12-02T00:05:00Z"
                        ):
                            first = agy.scan(store, roots=roots, batch="empty1")
                            repeat = agy.scan(store, roots=roots, batch="empty2")
                        self.assertEqual((first["failed"], first["gaps"]), (1, 1))
                        self.assertEqual((repeat["failed"], repeat["gaps"]), (0, 0))
                        self.assertEqual(
                            [r["reason"] for r in _gap_rows(store, agy.PRODUCER, uri)],
                            [agy.DB_UNAVAILABLE, agy.EMPTY_DB_SCHEMA],
                        )
                        settled = _store_snapshot(store)
                        dry = agy.scan(store, roots=roots, batch="dry", dry_run=True)
                        self.assertEqual((dry["failed"], dry["gaps"]), (1, 0))
                        self.assertEqual(_store_snapshot(store), settled)
                    finally:
                        store.close()
                finally:
                    case_temp.cleanup()

    def test_pre_cutoff_gap_with_non_null_locators_or_other_reason_does_not_ack(
        self,
    ) -> None:
        cases = (
            ("from_locator", agy.DB_UNAVAILABLE, "steps:0", None),
            ("to_locator", agy.DB_UNAVAILABLE, None, "steps:1"),
            ("other_reason", "other transient error", None, None),
        )
        for label, reason, from_loc, to_loc in cases:
            with self.subTest(case=label):
                case_temp = tempfile.TemporaryDirectory()
                try:
                    base = Path(case_temp.name)
                    roots = {
                        name: base / name / "conversations" for name in agy.STORE_ROOTS
                    }
                    for root in roots.values():
                        root.mkdir(parents=True)
                    sid = str(uuid.uuid4())
                    (roots["cli"] / f"{sid}.db").write_bytes(b"")
                    uri = agy.source_uri("cli", sid)
                    store = s1.EvidenceStore(base / "s1.sqlite3", base / "cas")
                    try:
                        with mock.patch.object(
                            s1, "now_iso", return_value=BEFORE_CUTOFF
                        ):
                            store.record_gap(
                                agy.PRODUCER,
                                uri,
                                reason,
                                from_locator=from_loc,
                                to_locator=to_loc,
                            )
                        with mock.patch.object(
                            s1, "now_iso", return_value="2026-12-02T00:05:00Z"
                        ):
                            first = agy.scan(store, roots=roots, batch="empty1")
                            repeat = agy.scan(store, roots=roots, batch="empty2")
                        self.assertEqual((first["failed"], first["gaps"]), (1, 1))
                        self.assertEqual((repeat["failed"], repeat["gaps"]), (0, 0))
                        self.assertEqual(
                            [r["reason"] for r in _gap_rows(store, agy.PRODUCER, uri)],
                            [reason, agy.EMPTY_DB_SCHEMA],
                        )
                    finally:
                        store.close()
                finally:
                    case_temp.cleanup()

    def test_prior_capture_table_checkpoint_only_blocks_empty_db_suppression(
        self,
    ) -> None:
        for reason, expected_first_gaps in (
            (agy.DB_UNAVAILABLE, 1),
            (agy.EMPTY_DB_SCHEMA, 0),
        ):
            with self.subTest(reason=reason):
                case_temp = tempfile.TemporaryDirectory()
                try:
                    base = Path(case_temp.name)
                    roots = {
                        name: base / name / "conversations" for name in agy.STORE_ROOTS
                    }
                    for root in roots.values():
                        root.mkdir(parents=True)
                    sid = str(uuid.uuid4())
                    (roots["cli"] / f"{sid}.db").write_bytes(b"")
                    uri = agy.source_uri("cli", sid)
                    store = s1.EvidenceStore(base / "s1.sqlite3", base / "cas")
                    try:
                        with mock.patch.object(
                            s1, "now_iso", return_value=BEFORE_CUTOFF
                        ):
                            store.record_gap(agy.PRODUCER, uri, reason)
                            store.set_checkpoint(
                                agy.PRODUCER,
                                f"{uri}#table=steps",
                                source_fingerprint="{}",
                                committed_locator="count=1;max=1",
                                adapter_version=agy.ADAPTER_VERSION,
                            )
                        self.assertEqual(store.stats()["events"], 0)
                        first = agy.scan(store, roots=roots, batch="one")
                        repeat = agy.scan(store, roots=roots, batch="two")
                        self.assertEqual(
                            (first["failed"], first["gaps"]), (1, expected_first_gaps)
                        )
                        self.assertEqual((repeat["failed"], repeat["gaps"]), (1, 0))
                        self.assertEqual(store.stats()["events"], 0)
                    finally:
                        store.close()
                finally:
                    case_temp.cleanup()

    def test_prior_capture_row_event_only_blocks_empty_db_suppression(self) -> None:
        for reason, expected_first_gaps in (
            (agy.DB_UNAVAILABLE, 1),
            (agy.EMPTY_DB_SCHEMA, 0),
        ):
            with self.subTest(reason=reason):
                case_temp = tempfile.TemporaryDirectory()
                try:
                    base = Path(case_temp.name)
                    roots = {
                        name: base / name / "conversations" for name in agy.STORE_ROOTS
                    }
                    for root in roots.values():
                        root.mkdir(parents=True)
                    sid = str(uuid.uuid4())
                    (roots["cli"] / f"{sid}.db").write_bytes(b"")
                    uri = agy.source_uri("cli", sid)
                    store = s1.EvidenceStore(base / "s1.sqlite3", base / "cas")
                    try:
                        with mock.patch.object(
                            s1, "now_iso", return_value=BEFORE_CUTOFF
                        ):
                            store.record_gap(agy.PRODUCER, uri, reason)
                            store.put_event(
                                producer=agy.PRODUCER,
                                source_uri=uri,
                                source_locator="steps:row:1:sha256:synthetic",
                                raw=b'{"format":"s1-agy-row-v1","table":"steps","row":[]}',
                                ts_utc=BEFORE_CUTOFF,
                                ts_source="ingest",
                                role="system",
                                event_type="steps.row",
                                origin="derived",
                                producer_session_id=sid,
                                scope=agy.PRODUCER,
                                ingest_batch="seed",
                            )
                        self.assertEqual(
                            store.db.execute(
                                "SELECT COUNT(*) FROM ingest_checkpoint"
                            ).fetchone()[0],
                            0,
                        )
                        first = agy.scan(store, roots=roots, batch="one")
                        repeat = agy.scan(store, roots=roots, batch="two")
                        self.assertEqual(
                            (first["failed"], first["gaps"]), (1, expected_first_gaps)
                        )
                        self.assertEqual((repeat["failed"], repeat["gaps"]), (1, 0))
                        self.assertEqual(store.stats()["events"], 1)
                    finally:
                        store.close()
                finally:
                    case_temp.cleanup()

    def test_non_row_events_and_non_table_checkpoints_do_not_block_suppression(
        self,
    ) -> None:
        self.db_path.write_bytes(b"")
        uri = self.session.source_uri
        with mock.patch.object(s1, "now_iso", return_value=BEFORE_CUTOFF):
            self.store.record_gap(agy.PRODUCER, uri, agy.DB_UNAVAILABLE)
            for suffix in ("#meta", "#db", "#brain"):
                self.store.set_checkpoint(
                    agy.PRODUCER,
                    uri + suffix,
                    source_fingerprint="{}",
                    committed_locator=None,
                    adapter_version=agy.ADAPTER_VERSION,
                )
            for locator, event_type in (
                ("meta:synthetic", "session_meta"),
                ("brain:notes.md:synthetic", "brain_artifact.md"),
            ):
                self.store.put_event(
                    producer=agy.PRODUCER,
                    source_uri=uri,
                    source_locator=locator,
                    raw=b"synthetic non-row event",
                    ts_utc=BEFORE_CUTOFF,
                    ts_source="ingest",
                    role="system",
                    event_type=event_type,
                    origin="derived",
                    producer_session_id=self.session_id,
                    scope=agy.PRODUCER,
                    ingest_batch="seed",
                )
        before = _store_snapshot(self.store)
        result = self.scan()
        self.assertEqual((result["failed"], result["gaps"]), (0, 0))
        self.assertEqual(_store_snapshot(self.store), before)

    def test_genuine_recovery_after_empty_db_rearms_failure_on_retruncation(
        self,
    ) -> None:
        for prior in ("empty_db_schema", "pre_cutoff_generic"):
            with self.subTest(prior=prior):
                case_temp = tempfile.TemporaryDirectory()
                try:
                    base = Path(case_temp.name)
                    roots = {
                        name: base / name / "conversations" for name in agy.STORE_ROOTS
                    }
                    for root in roots.values():
                        root.mkdir(parents=True)
                    sid = str(uuid.uuid4())
                    db_path = roots["cli"] / f"{sid}.db"
                    uri = agy.source_uri("cli", sid)
                    db_path.write_bytes(b"")
                    store_db = base / "s1.sqlite3"
                    cas_root = base / "cas"
                    store = s1.EvidenceStore(store_db, cas_root)
                    try:
                        if prior == "pre_cutoff_generic":
                            with mock.patch.object(
                                s1, "now_iso", return_value=BEFORE_CUTOFF
                            ):
                                store.record_gap(agy.PRODUCER, uri, agy.DB_UNAVAILABLE)
                            initial = agy.scan(store, roots=roots, batch="initial")
                            self.assertEqual(
                                (initial["failed"], initial["gaps"]), (0, 0)
                            )
                        else:
                            first = agy.scan(store, roots=roots, batch="first")
                            repeat = agy.scan(store, roots=roots, batch="repeat")
                            self.assertEqual((first["failed"], first["gaps"]), (1, 1))
                            self.assertEqual((repeat["failed"], repeat["gaps"]), (0, 0))

                        store.close()
                        store = s1.EvidenceStore(store_db, cas_root)
                        self.create_valid_db(db_path)
                        recovered = agy.scan(store, roots=roots, batch="recover")
                        self.assertEqual(
                            (
                                recovered["created"],
                                recovered["failed"],
                                recovered["gaps"],
                            ),
                            (7, 0, 0),
                        )

                        db_path.write_bytes(b"")
                        retruncated1 = agy.scan(store, roots=roots, batch="retrunc1")
                        retruncated2 = agy.scan(store, roots=roots, batch="retrunc2")
                        expected_new_gaps = 1 if prior == "pre_cutoff_generic" else 0
                        self.assertEqual(
                            (retruncated1["failed"], retruncated1["gaps"]),
                            (1, expected_new_gaps),
                        )
                        self.assertEqual(
                            (retruncated2["failed"], retruncated2["gaps"]), (1, 0)
                        )
                        self.assertEqual(store.stats()["events"], 7)
                        self.assertTrue(store.verify()["healthy"])
                    finally:
                        store.close()
                finally:
                    case_temp.cleanup()

    def test_dry_run_after_acknowledged_empty_db_reports_failure_without_writes(
        self,
    ) -> None:
        for ack_mode in ("empty_db_schema", "pre_cutoff_generic"):
            with self.subTest(ack_mode=ack_mode):
                case_temp = tempfile.TemporaryDirectory()
                try:
                    base = Path(case_temp.name)
                    roots = {
                        name: base / name / "conversations" for name in agy.STORE_ROOTS
                    }
                    for root in roots.values():
                        root.mkdir(parents=True)
                    sid = str(uuid.uuid4())
                    (roots["cli"] / f"{sid}.db").write_bytes(b"")
                    uri = agy.source_uri("cli", sid)
                    store_db = base / "s1.sqlite3"
                    cas_root = base / "cas"
                    store = s1.EvidenceStore(store_db, cas_root)
                    try:
                        if ack_mode == "pre_cutoff_generic":
                            with mock.patch.object(
                                s1, "now_iso", return_value=BEFORE_CUTOFF
                            ):
                                store.record_gap(agy.PRODUCER, uri, agy.DB_UNAVAILABLE)
                            initial = agy.scan(store, roots=roots, batch="ack")
                            self.assertEqual(
                                (initial["failed"], initial["gaps"]), (0, 0)
                            )
                        else:
                            first = agy.scan(store, roots=roots, batch="first")
                            self.assertEqual((first["failed"], first["gaps"]), (1, 1))
                        store.close()
                        store = s1.EvidenceStore(store_db, cas_root)
                        snapshot = _store_snapshot(store)
                        for attempt in (1, 2):
                            result = agy.scan(
                                store,
                                roots=roots,
                                batch=f"dry-{attempt}",
                                dry_run=True,
                            )
                            self.assertEqual(
                                (
                                    result["failed"],
                                    result["gaps"],
                                    result["created"],
                                    result["rows_read"],
                                ),
                                (1, 0, 0, 0),
                            )
                            self.assertEqual(_store_snapshot(store), snapshot)
                    finally:
                        store.close()
                finally:
                    case_temp.cleanup()

    def test_pre_cutoff_generic_gap_dedup_masks_later_post_cutoff_error(self) -> None:
        self.db_path.write_bytes(b"corrupt sqlite fixture")
        with mock.patch.object(s1, "now_iso", return_value=BEFORE_CUTOFF):
            first = self.scan()
            self.assertEqual((first["failed"], first["gaps"]), (1, 1))
        with mock.patch.object(s1, "now_iso", return_value="2026-12-02T01:00:00Z"):
            later = self.scan()
        self.assertEqual((later["failed"], later["gaps"]), (1, 0))
        self.db_path.write_bytes(b"")
        with mock.patch.object(s1, "now_iso", return_value="2026-12-02T02:00:00Z"):
            empty = self.scan()
        self.assertEqual((empty["failed"], empty["gaps"]), (0, 0))
        self.assertEqual(
            _gap_rows(self.store, agy.PRODUCER, self.session.source_uri),
            [
                {
                    "from_locator": None,
                    "to_locator": None,
                    "reason": agy.DB_UNAVAILABLE,
                    "detected_at": BEFORE_CUTOFF,
                }
            ],
        )


if __name__ == "__main__":
    unittest.main()
