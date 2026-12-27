"""Synthetic Antigravity S1 tests; no real transcript text or stores."""

from __future__ import annotations

import builtins
import gc
import os
import sqlite3
import sys
import tempfile
import time
import unittest
import uuid
from contextlib import closing
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "bin"))

import s1_agy as adapter
import s1_evidence as s1
import s1_search

STEPS_SCHEMA = """CREATE TABLE steps (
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
)"""
TABLE_SCHEMA = (
    STEPS_SCHEMA,
    "CREATE TABLE gen_metadata(idx INTEGER PRIMARY KEY, data BLOB, size INTEGER)",
    "CREATE TABLE executor_metadata(idx INTEGER PRIMARY KEY, data BLOB)",
    "CREATE TABLE parent_references(idx INTEGER PRIMARY KEY, data BLOB)",
    "CREATE TABLE trajectory_meta(trajectory_id TEXT PRIMARY KEY, cascade_id TEXT, trajectory_type INTEGER, source INTEGER)",
    "CREATE TABLE trajectory_metadata_blob(id TEXT PRIMARY KEY, data BLOB)",
    "CREATE TABLE battle_mode_infos(idx INTEGER PRIMARY KEY, data BLOB)",
)


def varint(value: int) -> bytes:
    out = bytearray()
    while value > 0x7F:
        out.append((value & 0x7F) | 0x80)
        value >>= 7
    out.append(value)
    return bytes(out)


def length_field(number: int, value: bytes) -> bytes:
    return varint((number << 3) | 2) + varint(len(value)) + value


def make_proto(text: bytes = b"synthetic prompt searchable") -> bytes:
    nested = length_field(1, text)
    return b"".join(
        (
            varint((1 << 3) | 0) + varint(150),  # varint
            varint((2 << 3) | 1) + b"12345678",  # fixed64
            length_field(3, nested),  # nested length-delimited message
            length_field(4, b"\xff\xfe\xfd"),  # invalid UTF-8
            varint((5 << 3) | 5) + b"abcd",  # fixed32
            length_field(6, b"synthetic tool output"),
        )
    )


class AgyTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.store = s1.EvidenceStore(self.root / "s1.sqlite3", self.root / "cas")
        self.roots = {
            name: self.root / name / "conversations" for name in adapter.STORE_ROOTS
        }
        for path in self.roots.values():
            path.mkdir(parents=True)
        self.session_id = str(uuid.uuid4())
        self.session = self.make_session("cli", self.session_id)

    def tearDown(self) -> None:
        writer = getattr(self, "_wal_writer", None)
        if writer is not None:
            writer.close()
        self.store.close()
        self.temporary.cleanup()

    def make_session(self, store_name: str, session_id: str) -> adapter.Session:
        root = self.roots[store_name]
        db_path = root / f"{session_id}.db"
        session = adapter.Session(store_name, session_id, root, db_path, None)
        self.create_db(db_path)
        return session

    def create_db(self, path: Path, *, wal: bool = False) -> None:
        con = sqlite3.connect(path)
        if wal:
            con.execute("PRAGMA journal_mode=WAL")
            con.execute("PRAGMA wal_autocheckpoint=0")
        for ddl in TABLE_SCHEMA:
            con.execute(ddl)
        raw = make_proto()
        con.execute(
            "INSERT INTO steps VALUES(?,?,?,?,?,?,?,?,?,?,?)",
            (7, 1, 3, 0, b"\x0a\x05meta1", None, b"", b"\x10\x01", b"\x18\x02", raw, 1),
        )
        con.execute(
            "INSERT INTO gen_metadata VALUES(?,?,?)", (1, b"\x0a\x07generate", 7)
        )
        con.execute("INSERT INTO executor_metadata VALUES(?,?)", (1, b"\x0a\x06execfx"))
        con.execute("INSERT INTO parent_references VALUES(?,?)", (1, b"\x0a\x06parent"))
        con.execute(
            "INSERT INTO trajectory_meta VALUES(?,?,?,?)",
            ("traj-fixture", "cascade-fixture", 1, 2),
        )
        con.execute(
            "INSERT INTO trajectory_metadata_blob VALUES(?,?)",
            ("trajectory-fixture", b"\x0a\x05graph"),
        )
        con.execute("INSERT INTO battle_mode_infos VALUES(?,?)", (1, b"\x0a\x06battle"))
        con.commit()
        if not wal:
            con.close()
        else:
            self._wal_writer = con

    def scan(self, **kwargs):
        return adapter.scan(
            self.store,
            roots=self.roots,
            batch="synthetic-test",
            **kwargs,
        )


class TestAgyEncodingAndIngest(AgyTestCase):
    def test_all_allowlisted_tables_round_trip_and_capture_every_steps_column(
        self,
    ) -> None:
        (self.session.root / f"{self.session_id}.meta").write_bytes(
            b'{"cwd":"/synthetic/project","mode_id":"fixture"}'
        )
        self.session = adapter.Session(
            "cli",
            self.session_id,
            self.session.root,
            self.session.db_path,
            self.session.root / f"{self.session_id}.meta",
        )
        result = self.scan()
        self.assertEqual(result["created"], 8)  # seven table rows and .meta
        rows = self.store.db.execute(
            "SELECT event_id, source_locator FROM event WHERE producer='agy' AND event_type='steps.row'"
        ).fetchall()
        self.assertEqual(len(rows), 1)
        table, decoded = adapter.decode_row(self.store.raw_for(rows[0]["event_id"]))
        self.assertEqual(table, "steps")
        self.assertEqual(
            list(decoded),
            [
                "idx",
                "step_type",
                "status",
                "has_subtrajectory",
                "metadata",
                "error_details",
                "permissions",
                "task_details",
                "render_info",
                "step_payload",
                "step_format",
            ],
        )
        source = sqlite3.connect(
            self.session.db_path.resolve().as_uri() + "?mode=ro", uri=True
        )
        source.row_factory = sqlite3.Row
        original = dict(source.execute("SELECT * FROM steps WHERE idx=7").fetchone())
        source.close()
        self.assertEqual(decoded, original)
        self.assertIn("sha256:", rows[0]["source_locator"])
        self.assertIn(
            "synthetic prompt searchable",
            s1_search.project(self.store.raw_for(rows[0]["event_id"])),
        )

    def test_unchanged_rescan_creates_zero_events_and_changed_row_keeps_history(
        self,
    ) -> None:
        first = self.scan()
        original_events = self.store.stats()["events"]
        second = self.scan()
        self.assertGreater(first["created"], 0)
        self.assertEqual(second["created"], 0)
        self.assertEqual(self.store.stats()["events"], original_events)

        with sqlite3.connect(self.session.db_path) as con:
            con.execute("UPDATE steps SET status=4 WHERE idx=7")
        changed = self.scan()
        self.assertEqual(changed["created"], 1)
        self.assertEqual(
            self.store.db.execute(
                "SELECT COUNT(*) FROM event WHERE event_type='steps.row'"
            ).fetchone()[0],
            2,
        )
        statuses = []
        for row in self.store.db.execute(
            "SELECT event_id FROM event WHERE event_type='steps.row' ORDER BY ingest_lsn"
        ):
            statuses.append(adapter.decode_row(self.store.raw_for(row[0]))[1]["status"])
        self.assertEqual(statuses, [3, 4])

    def test_wal_resident_rows_are_visible_without_immutable_mode(self) -> None:
        session_id = str(uuid.uuid4())
        db_path = self.roots["ide"] / f"{session_id}.db"
        self.create_db(db_path, wal=True)
        self.assertTrue(db_path.with_name(db_path.name + "-wal").exists())
        session = adapter.Session("ide", session_id, self.roots["ide"], db_path, None)
        with adapter.open_store_readonly(session) as reader:
            self.assertEqual(
                reader.execute("SELECT COUNT(*) FROM steps").fetchone()[0], 1
            )
        result = adapter.scan_session(self.store, session, batch="wal-test")
        self.assertEqual(result["created"], 7)

    def test_aged_unchanged_sources_skip_sqlite_and_brain_content(self) -> None:
        brain = self.session.brain_root
        brain.mkdir(parents=True)
        artifact = brain / "notes.md"
        artifact.write_bytes(b"unchanged artifact")
        old = time.time_ns() - adapter.RACY_WINDOW_NS - 1_000_000_000
        for path in (self.session.db_path, artifact):
            os.utime(path, ns=(old, old))
        self.assertEqual(self.scan()["created"], 8)
        with (
            mock.patch.object(
                sqlite3, "connect", side_effect=AssertionError("SQLite opened")
            ),
            mock.patch.object(
                adapter, "_read_brain_file", side_effect=AssertionError("content read")
            ),
            mock.patch.object(
                adapter, "_put_event", side_effect=AssertionError("event written")
            ),
        ):
            result = self.scan()
        self.assertEqual(result["rows_read"], 0)
        self.assertEqual(result["brain_files"], 0)
        self.assertEqual(result["created"], 0)
        self.assertEqual(result["failed"], 0)

    def _age_dormant_session(self) -> Path:
        brain = self.session.brain_root
        brain.mkdir(parents=True)
        artifact = brain / "notes.md"
        artifact.write_bytes(b"dormant artifact")
        old = time.time_ns() - adapter.RACY_WINDOW_NS - 1_000_000_000
        for path in (self.session.db_path, artifact, brain):
            os.utime(path, ns=(old, old))
        return artifact

    def test_dormant_session_skips_brain_walk_until_ttl_or_db_change(self) -> None:
        artifact = self._age_dormant_session()
        self.assertEqual(self.scan()["brain_files"], 1)
        with mock.patch.object(
            adapter, "_brain_walk", side_effect=AssertionError("walked")
        ):
            result = self.scan()
        self.assertEqual(result["brain_files"], 0)
        self.assertEqual(result["failed"], 0)
        # An in-place edit is picked up only by the periodic re-walk (the documented lag).
        artifact.write_bytes(b"edited later")
        with mock.patch.object(
            adapter, "_brain_walk", side_effect=AssertionError("walked")
        ):
            self.assertEqual(self.scan()["brain_files"], 0)
        with mock.patch.object(adapter, "BRAIN_REWALK_NS", 0):
            self.assertEqual(self.scan()["brain_files"], 1)

    def test_db_activity_reopens_the_brain_walk(self) -> None:
        self._age_dormant_session()
        self.assertEqual(self.scan()["brain_files"], 1)
        now = time.time_ns()
        os.utime(self.session.db_path, ns=(now, now))
        self.assertEqual(self.scan()["failed"], 0)
        with mock.patch.object(adapter, "_brain_walk", return_value=([], True)) as walked:
            self.scan()
        walked.assert_called()

    def test_failed_directory_listing_never_sets_the_dormant_gate(self) -> None:
        self._age_dormant_session()
        real_scandir = os.scandir

        def failing(path):
            if isinstance(path, int):
                raise PermissionError("synthetic")
            return real_scandir(path)

        with mock.patch.object(adapter.os, "scandir", side_effect=failing):
            self.assertEqual(self.scan()["brain_files"], 0)
        # Not recorded as a finished walk: the next scan walks and ingests.
        self.assertEqual(self.scan()["brain_files"], 1)

    def test_directory_swapped_for_symlink_during_walk_is_refused(self) -> None:
        brain = self.session.brain_root
        (brain / "sub").mkdir(parents=True)
        (brain / "sub" / "notes.md").write_bytes(b"inside")
        outside = self.root / "outside"
        outside.mkdir()
        (outside / "leak.md").write_bytes(b"outside")
        real_open = os.open
        swapped = []

        def swapping(path, flags, *args, **kwargs):
            if path == "sub" and not swapped:
                swapped.append(True)
                (brain / "sub").rename(brain / "sub-moved")
                (brain / "sub").symlink_to(outside, target_is_directory=True)
            return real_open(path, flags, *args, **kwargs)

        with mock.patch.object(adapter.os, "open", side_effect=swapping):
            entries, complete = adapter._brain_walk(self.session)
        self.assertTrue(swapped)
        self.assertFalse(complete)
        self.assertFalse(any("leak.md" in str(path) for path, _, _ in entries))

    def test_read_refuses_path_whose_ancestor_became_a_symlink(self) -> None:
        brain = self.session.brain_root
        brain.mkdir(parents=True)
        outside = self.root / "outside"
        outside.mkdir()
        (outside / "leak.md").write_bytes(b"outside")
        (brain / "link").symlink_to(outside, target_is_directory=True)
        entry = (brain / "link" / "leak.md", ("link", "leak.md"), (outside / "leak.md").lstat())
        with mock.patch.object(adapter, "_brain_walk", return_value=([entry], True)):
            result = self.scan()
        self.assertEqual(result["brain_files"], 0)
        self.assertGreaterEqual(result["gaps"], 1)

    def test_too_deep_tree_is_incomplete_not_a_crash(self) -> None:
        brain = self.session.brain_root
        deep = brain
        for index in range(adapter.MAX_BRAIN_DEPTH + 2):
            deep = deep / f"d{index}"
        deep.mkdir(parents=True)
        (brain / "notes.md").write_bytes(b"x")
        entries, complete = adapter._brain_walk(self.session)
        self.assertFalse(complete)
        self.assertEqual([parts for _, parts, _ in entries], [("notes.md",)])

    def _make_nested_brain_dir(self, depth: int) -> tuple[Path, tuple[str, ...]]:
        parts = tuple(f"d{index}" for index in range(depth))
        target = self.session.brain_root.joinpath(*parts)
        target.mkdir(parents=True)
        return target, parts

    def _brain_depth_gaps(self) -> list[sqlite3.Row]:
        return self.store.db.execute(
            "SELECT producer, source_uri, reason, from_locator, to_locator "
            "FROM ingest_gap WHERE producer=? AND source_uri=? AND reason=?",
            (adapter.PRODUCER, self.session.source_uri, adapter.BRAIN_DEPTH_EXCEEDED),
        ).fetchall()

    def test_brain_depth_just_below_limit_is_complete_without_gap(self) -> None:
        leaf, parts = self._make_nested_brain_dir(adapter.MAX_BRAIN_DEPTH - 1)
        artifact = leaf / "notes.md"
        artifact.write_bytes(b"below limit")
        old = time.time_ns() - adapter.RACY_WINDOW_NS - 1_000_000_000
        for path in (self.session.db_path, artifact, self.session.brain_root):
            os.utime(path, ns=(old, old))
        truncated: list[str] = []
        entries, complete = adapter._brain_walk(self.session, truncated=truncated)
        self.assertTrue(complete)
        self.assertEqual(truncated, [])
        self.assertEqual([item[1] for item in entries], [(*parts, "notes.md")])
        result = self.scan()
        self.assertEqual((result["brain_files"], result["gaps"], result["failed"]), (1, 0, 0))
        self.assertEqual(self._brain_depth_gaps(), [])
        checkpoint = adapter.load_stat_checkpoint(
            self.store,
            adapter.PRODUCER,
            self.session.source_uri + "#brain",
            adapter.ADAPTER_VERSION,
        )
        self.assertIn(adapter._BRAIN_GATE_KEY, checkpoint)

    def test_brain_depth_at_limit_stops_and_records_deduped_gap(self) -> None:
        boundary, parts = self._make_nested_brain_dir(adapter.MAX_BRAIN_DEPTH)
        boundary_rel = "/".join(parts)
        parent = boundary.parent
        (parent / "parent.md").write_bytes(b"at max minus one")
        (boundary / "notes.md").write_bytes(b"at limit")
        # Sensitive directories at the boundary remain pruned without emitting a gap.
        sensitive = parent / "auth_dir"
        sensitive.mkdir()
        (sensitive / "secret.md").write_bytes(b"must not be walked")
        old = time.time_ns() - adapter.RACY_WINDOW_NS - 1_000_000_000
        for path in (
            self.session.db_path,
            parent / "parent.md",
            boundary / "notes.md",
            self.session.brain_root,
        ):
            os.utime(path, ns=(old, old))
        truncated: list[str] = []
        entries, complete = adapter._brain_walk(self.session, truncated=truncated)
        self.assertFalse(complete)
        self.assertEqual(truncated, [boundary_rel])
        self.assertEqual([item[1] for item in entries], [(*parts[:-1], "parent.md")])

        dry = self.scan(dry_run=True)
        self.assertEqual((dry["gaps"], dry["failed"]), (0, 0))
        self.assertEqual(self._brain_depth_gaps(), [])

        first = self.scan()
        self.assertEqual((first["brain_files"], first["gaps"], first["failed"]), (1, 1, 0))
        gaps = self._brain_depth_gaps()
        self.assertEqual(len(gaps), 1)
        self.assertEqual(
            (gaps[0]["producer"], gaps[0]["source_uri"], gaps[0]["from_locator"], gaps[0]["to_locator"]),
            (adapter.PRODUCER, self.session.source_uri, boundary_rel, None),
        )
        checkpoint = adapter.load_stat_checkpoint(
            self.store,
            adapter.PRODUCER,
            self.session.source_uri + "#brain",
            adapter.ADAPTER_VERSION,
        )
        self.assertNotIn(adapter._BRAIN_GATE_KEY, checkpoint)

        repeat = self.scan()
        self.assertEqual((repeat["gaps"], repeat["failed"]), (0, 0))
        self.assertEqual(len(self._brain_depth_gaps()), 1)
        locators = {
            row[0]
            for row in self.store.db.execute(
                "SELECT source_locator FROM event WHERE producer='agy'"
            )
        }
        self.assertTrue(any("parent.md" in loc for loc in locators))
        self.assertFalse(any("notes.md" in loc or "secret.md" in loc for loc in locators))

    def test_brain_depth_above_limit_stops_at_bound_and_records_deduped_gap(self) -> None:
        deep, parts = self._make_nested_brain_dir(adapter.MAX_BRAIN_DEPTH + 2)
        boundary_rel = "/".join(parts[: adapter.MAX_BRAIN_DEPTH])
        (self.session.brain_root / "notes.md").write_bytes(b"root note")
        (deep / "deep.md").write_bytes(b"beyond limit")
        truncated: list[str] = []
        entries, complete = adapter._brain_walk(self.session, truncated=truncated)
        self.assertFalse(complete)
        self.assertEqual(truncated, [boundary_rel])
        self.assertEqual([item[1] for item in entries], [("notes.md",)])

        first = self.scan()
        self.assertEqual((first["brain_files"], first["gaps"], first["failed"]), (1, 1, 0))
        gaps = self._brain_depth_gaps()
        self.assertEqual(len(gaps), 1)
        self.assertEqual(gaps[0]["from_locator"], boundary_rel)

        repeat = self.scan()
        self.assertEqual((repeat["gaps"], repeat["failed"]), (0, 0))
        self.assertEqual(len(self._brain_depth_gaps()), 1)
        locators = {
            row[0]
            for row in self.store.db.execute(
                "SELECT source_locator FROM event WHERE producer='agy'"
            )
        }
        self.assertFalse(any("deep.md" in loc for loc in locators))

    def test_entry_type_failure_marks_walk_incomplete(self) -> None:
        brain = self.session.brain_root
        brain.mkdir(parents=True)
        (brain / "notes.md").write_bytes(b"x")
        real_scandir = os.scandir

        class Boom:
            name = "bad.md"

            def is_symlink(self):
                raise PermissionError("synthetic")

        def scandir(fd):
            real = real_scandir(fd)

            class Wrapper:
                def __enter__(self_inner):
                    self_inner.entries = [Boom()] + list(real.__enter__())
                    return iter(self_inner.entries)

                def __exit__(self_inner, *exc):
                    return real.__exit__(*exc)

            return Wrapper()

        with mock.patch.object(adapter.os, "scandir", side_effect=scandir):
            entries, complete = adapter._brain_walk(self.session)
        self.assertFalse(complete)
        self.assertEqual([parts for _, parts, _ in entries], [("notes.md",)])

    def test_brain_walk_ignores_symlinks_and_sensitive_directories(self) -> None:
        brain = self.session.brain_root
        (brain / "real").mkdir(parents=True)
        (brain / "real" / "notes.md").write_bytes(b"real note")
        (brain / "sub").mkdir()
        (brain / "sub" / "ok.json").write_bytes(b"{}")
        (brain / "auth_dir").mkdir()
        (brain / "auth_dir" / "x.md").write_bytes(b"secret")
        (brain / "linkdir").symlink_to(brain / "real", target_is_directory=True)
        (brain / "linkfile.md").symlink_to(brain / "real" / "notes.md")
        outside = self.root / "outside"
        outside.mkdir()
        (outside / "leak.md").write_bytes(b"outside")
        (brain / "escape").symlink_to(outside, target_is_directory=True)
        found = {
            "/".join(parts) for _, parts, _ in adapter._brain_entries(self.session)
        }
        self.assertEqual(found, {"real/notes.md", "sub/ok.json"})
        self.assertEqual(
            [path.name for path in adapter._brain_files(self.session)],
            ["notes.md", "ok.json"],
        )

    def test_aged_metadata_skips_content_and_event_assignment(self) -> None:
        meta = self.session.db_path.with_suffix(".meta")
        meta.write_bytes(b"old metadata")
        old = time.time_ns() - adapter.RACY_WINDOW_NS - 1_000_000_000
        for path in (self.session.db_path, meta):
            os.utime(path, ns=(old, old))
        self.assertEqual(self.scan()["files_read"], 1)
        with (
            mock.patch.object(adapter.os, "open", wraps=adapter.os.open) as open_file,
            mock.patch.object(
                adapter, "_put_event", side_effect=AssertionError("event written")
            ),
        ):
            self.assertEqual(self.scan()["files_read"], 0)
        self.assertNotIn(meta, [call.args[0] for call in open_file.call_args_list])
        self.assertEqual(self.scan(dry_run=True)["files_read"], 1)

    def test_same_millisecond_metadata_change_is_reread(self) -> None:
        meta = self.session.db_path.with_suffix(".meta")
        tick = 1_800_000_000_000_000_000
        meta.write_bytes(b"first")
        os.utime(meta, ns=(tick, tick))
        # Model coarse timestamps where even ctime cannot distinguish these writes.
        with (
            mock.patch.object(adapter.time, "time_ns", return_value=tick + 500_000),
            mock.patch.object(
                adapter,
                "file_stamp",
                side_effect=lambda info: [
                    info.st_mtime_ns,
                    info.st_size,
                    tick,
                    info.st_dev,
                    info.st_ino,
                ],
            ),
        ):
            self.assertEqual(self.scan()["files_read"], 1)
            meta.write_bytes(b"later")
            os.utime(meta, ns=(tick, tick))
            self.assertEqual(self.scan()["files_read"], 1)
        metadata = self.store.db.execute(
            "SELECT event_id FROM event WHERE event_type='session_meta' ORDER BY ingest_lsn"
        )
        self.assertEqual(
            [self.store.raw_for(row[0]) for row in metadata], [b"first", b"later"]
        )

    def test_empty_database_alerts_once_but_transient_errors_keep_failing(self) -> None:
        self.session.db_path.write_bytes(b"")
        first = self.scan()
        repeat = self.scan()
        self.assertEqual((first["failed"], first["gaps"]), (1, 1))
        self.assertEqual((repeat["failed"], repeat["gaps"]), (0, 0))
        for error, new_gap in (
            (sqlite3.OperationalError("database is locked"), 1),
            (OSError("I/O"), 0),
        ):
            with (
                self.subTest(error=error),
                mock.patch.object(adapter, "open_store_readonly", side_effect=error),
            ):
                result = self.scan()
                self.assertEqual((result["failed"], result["gaps"]), (1, new_gap))

    def test_historical_generic_gap_still_acknowledges_uncaptured_empty_db(
        self,
    ) -> None:
        self.session.db_path.write_bytes(b"")
        with mock.patch.object(s1, "now_iso", return_value="2026-11-03T05:49:45Z"):
            self.store.record_gap(
                adapter.PRODUCER, self.session.source_uri, adapter.DB_UNAVAILABLE
            )
        result = self.scan()
        self.assertEqual((result["failed"], result["gaps"]), (0, 0))
        self.assertEqual(self.store.stats()["gaps"], 1)

    def test_transient_failure_does_not_acknowledge_empty_db_after_capture(
        self,
    ) -> None:
        self.assertEqual(self.scan()["created"], 7)
        with (
            mock.patch.object(adapter, "sqlite_checkpoint_matches", return_value=False),
            mock.patch.object(
                adapter,
                "open_store_readonly",
                side_effect=sqlite3.OperationalError("locked"),
            ),
        ):
            self.assertEqual(self.scan()["failed"], 1)
        self.assertEqual(self.scan()["failed"], 0)
        self.session.db_path.write_bytes(b"")
        first, repeat = self.scan(), self.scan()
        self.assertEqual((first["failed"], first["gaps"]), (1, 1))
        self.assertEqual((repeat["failed"], repeat["gaps"]), (1, 0))

    def test_empty_db_gap_does_not_acknowledge_schema_loss_after_capture(self) -> None:
        db = self.session.db_path
        db.write_bytes(b"")
        self.assertEqual(self.scan()["failed"], 1)
        self.create_db(db)
        self.assertEqual(self.scan()["created"], 7)
        with closing(sqlite3.connect(db)) as writer, writer:
            writer.execute("DROP TABLE steps")
        first, repeat = self.scan(), self.scan()
        self.assertEqual((first["failed"], first["gaps"]), (1, 1))
        self.assertEqual((repeat["failed"], repeat["gaps"]), (1, 0))

    def test_same_millisecond_db_wal_and_brain_changes_are_ingested(self) -> None:
        wal_path = self.roots["ide"] / f"{uuid.uuid4()}.db"
        self.create_db(wal_path, wal=True)
        wal = wal_path.with_name(wal_path.name + "-wal")
        brain = self.session.brain_root
        brain.mkdir(parents=True)
        artifact = brain / "notes.md"
        artifact.write_bytes(b"first")
        # Model a filesystem that reports the same mtime for nearby writes.
        tick = 1_800_000_000_000_000_000
        db = self.session.db_path
        for path in (db, wal, artifact):
            os.utime(path, ns=(tick, tick))
        with (
            mock.patch.object(adapter.time, "time_ns", return_value=tick + 500_000),
            mock.patch.object(
                adapter,
                "file_stamp",
                side_effect=lambda info: [
                    info.st_mtime_ns,
                    info.st_size,
                    0,
                    info.st_dev,
                    info.st_ino,
                ],
            ),
        ):
            self.assertEqual(self.scan()["created"], 15)
            before = adapter.sqlite_source_stamp(db)
            with closing(sqlite3.connect(db)) as writer, writer:
                writer.execute("UPDATE steps SET status=4")
            self._wal_writer.execute("UPDATE steps SET status=5")
            self._wal_writer.commit()
            artifact.write_bytes(b"later")
            for path in (db, wal, artifact):
                os.utime(path, ns=(tick, tick))
            after = adapter.sqlite_source_stamp(db)
            self.assertEqual(before[0], after[0])
            self.assertNotEqual(before[1], after[1])
            result = self.scan()
        self.assertEqual(result["created"], 3)
        self.assertEqual(result["brain_files"], 1)
        self.assertEqual(result["rows_read"], 2)
        self.assertEqual(result["failed"], 0)

    def test_missing_checkpointed_database_only_fails_when_gap_is_new(self) -> None:
        self.scan()
        self.session.db_path.unlink()
        first = self.scan()
        second = self.scan()
        self.assertEqual((first["failed"], first["gaps"]), (1, 1))
        self.assertEqual((second["failed"], second["gaps"]), (0, 0))
        self.assertEqual(self.store.stats()["events"], 7)

    def test_database_modified_during_scan_does_not_seed_fast_checkpoint(self) -> None:
        probe = adapter.sqlite_source_stamp
        db = self.session.db_path
        probes = 0

        def change_before_final_stamp(path):
            nonlocal probes
            probes += 1
            if probes == 2:
                with closing(sqlite3.connect(db)) as writer, writer:
                    writer.execute("UPDATE steps SET status=4")
            return probe(path)

        with mock.patch.object(
            adapter, "sqlite_source_stamp", side_effect=change_before_final_stamp
        ):
            self.assertEqual(self.scan()["created"], 7)
        self.assertEqual(probes, 2)
        self.assertIsNone(self.store.checkpoint("agy", self.session.source_uri + "#db"))
        self.assertEqual(self.scan()["created"], 1)

    def test_dry_run_reports_previously_checkpointed_meta_only_session(self) -> None:
        self.scan()
        self.session.db_path.unlink()
        self.session.db_path.with_suffix(".meta").write_bytes(b"fixture metadata")
        result = self.scan(dry_run=True)
        self.assertEqual((result["failed"], result["gaps"]), (1, 0))

    def test_duplicate_uuid_across_stores_has_distinct_sources(self) -> None:
        other = self.make_session("acp", self.session_id)
        first = self.scan(store_filter="cli")
        self.assertEqual(first["created"], 7)
        result = adapter.scan_session(self.store, other, batch="duplicate-uuid")
        self.assertEqual(result["created"], 7)
        uris = {
            row[0]
            for row in self.store.db.execute(
                "SELECT DISTINCT source_uri FROM event WHERE producer='agy'"
            )
        }
        self.assertEqual(
            uris, {f"agy://cli/{self.session_id}", f"agy://acp/{self.session_id}"}
        )

    def test_dry_run_does_not_write_events_gaps_or_checkpoints(self) -> None:
        self.session.db_path.with_suffix(".meta").write_bytes(b"dry-run metadata")
        self.session.brain_root.mkdir(parents=True)
        (self.session.brain_root / "notes.md").write_bytes(b"dry-run artifact")
        before = {
            "events": self.store.stats()["events"],
            "gaps": self.store.stats()["gaps"],
            "checkpoints": self.store.db.execute(
                "SELECT COUNT(*) FROM ingest_checkpoint"
            ).fetchone()[0],
        }
        result = self.scan(dry_run=True)
        after = {
            "events": self.store.stats()["events"],
            "gaps": self.store.stats()["gaps"],
            "checkpoints": self.store.db.execute(
                "SELECT COUNT(*) FROM ingest_checkpoint"
            ).fetchone()[0],
        }
        self.assertEqual(result["created"], 0)
        self.assertEqual(after, before)
        self.scan()
        checkpoints = self.store.db.execute(
            "SELECT * FROM ingest_checkpoint ORDER BY source_uri"
        ).fetchall()
        with closing(sqlite3.connect(self.session.db_path)) as writer, writer:
            writer.execute("UPDATE steps SET status=42 WHERE idx=7")
        self.assertEqual(self.scan(dry_run=True)["created"], 0)
        self.assertEqual(
            self.store.db.execute(
                "SELECT * FROM ingest_checkpoint ORDER BY source_uri"
            ).fetchall(),
            checkpoints,
        )
        self.assertEqual(self.scan()["created"], 1)

    def test_corrupt_database_records_gap_and_failure(self) -> None:
        self.session.db_path.write_bytes(b"synthetic invalid sqlite")
        result = self.scan()
        self.assertGreaterEqual(result["gaps"], 1)
        self.assertEqual(result["failed"], 1)
        self.assertGreaterEqual(self.store.stats()["gaps"], 1)

    def test_append_only_reads_and_hashes_only_new_rows(self) -> None:
        self.assertEqual(self.scan()["rows_read"], 7)
        with closing(sqlite3.connect(self.session.db_path)) as writer, writer:
            writer.executemany(
                "INSERT INTO steps(idx, step_payload) VALUES(?, zeroblob(12000))",
                [(idx,) for idx in range(8, 24)],
            )
        with mock.patch.object(
            adapter, "canonical_row_bytes", wraps=adapter.canonical_row_bytes
        ) as canonical:
            result = self.scan()
        self.assertEqual(result["rows_read"], 16)
        self.assertEqual(result["blobs_read"], 16)
        self.assertEqual(result["created"], 16)
        self.assertEqual(canonical.call_count, 16)
        self.assertEqual((result["failed"], result["gaps"]), (0, 0))

    def test_update_to_old_overflow_page_is_captured_from_wal(self) -> None:
        db = self.roots["ide"] / f"{uuid.uuid4()}.db"
        self.create_db(db, wal=True)
        self._wal_writer.execute(
            "UPDATE steps SET step_payload=zeroblob(20000) WHERE idx=7"
        )
        self._wal_writer.commit()
        self.assertEqual(self.scan()["created"], 14)
        with self._wal_writer.blobopen("steps", "step_payload", 7) as blob:
            blob.seek(12_000)
            blob.write(b"overflow update")
        self._wal_writer.commit()
        result = self.scan()
        self.assertEqual(result["rows_read"], 1)
        self.assertEqual(result["created"], 1)
        self.assertEqual((result["failed"], result["gaps"]), (0, 0))

    def test_replacement_reads_all_rows_and_retains_existing_identity(self) -> None:
        db = self.session.db_path
        self.assertEqual(self.scan()["created"], 7)
        replacement = db.with_suffix(".replacement")
        self.create_db(replacement)
        with closing(sqlite3.connect(replacement)) as writer, writer:
            writer.execute("UPDATE steps SET status=42 WHERE idx=7")
        os.replace(replacement, db)
        result = self.scan()
        self.assertEqual((result["rows_read"], result["created"]), (7, 1))
        self.assertEqual((result["failed"], result["gaps"]), (0, 0))
        self.assertEqual(self.store.stats()["events"], 8)

    def test_truncated_checkpointed_database_fails_repeatedly(self) -> None:
        self.assertEqual(self.scan()["created"], 7)
        with self.session.db_path.open("r+b") as source:
            source.truncate(512)
        first, repeat = self.scan(), self.scan()
        self.assertEqual((first["failed"], first["gaps"]), (1, 1))
        self.assertEqual((repeat["failed"], repeat["gaps"]), (1, 0))
        self.assertEqual(self.store.stats()["events"], 7)

    def test_vacuum_rescans_and_deduplicates(self) -> None:
        self.assertEqual(self.scan()["created"], 7)
        with closing(sqlite3.connect(self.session.db_path)) as writer:
            writer.execute("VACUUM")
        result = self.scan()
        self.assertEqual((result["rows_read"], result["created"]), (7, 0))
        self.assertEqual((result["failed"], result["gaps"]), (0, 0))

    def test_source_dbstat_name_collision_uses_full_sql(self) -> None:
        self.assertEqual(self.scan()["created"], 7)
        with closing(sqlite3.connect(self.session.db_path)) as writer:
            for kind, ddl in (
                ("VIEW", "CREATE VIEW DBStat AS SELECT 1"),
                ("TABLE", "CREATE TABLE dbstat(name, pageno, ncell, pagetype)"),
            ):
                with self.subTest(kind=kind), writer:
                    writer.execute(ddl)
                    writer.execute("UPDATE steps SET status=status+1 WHERE idx=7")
                result = self.scan()
                self.assertEqual((result["rows_read"], result["created"]), (7, 1))
                self.assertEqual((result["failed"], result["gaps"]), (0, 0))
                self.assertEqual(result["proof_bytes_hashed"], 0)
                with writer:
                    writer.execute(f"DROP {kind} dbstat")

    def test_compatible_schema_change_alerts_and_continues_capture(self) -> None:
        self.assertEqual(self.scan()["created"], 7)
        with closing(sqlite3.connect(self.session.db_path)) as writer, writer:
            writer.execute("ALTER TABLE steps ADD COLUMN extra TEXT")
            writer.execute("UPDATE gen_metadata SET size=99 WHERE idx=1")
        first, repeat = self.scan(), self.scan()
        self.assertEqual((first["failed"], first["gaps"], first["created"]), (1, 1, 2))
        self.assertEqual(
            (repeat["failed"], repeat["gaps"], repeat["created"]), (0, 0, 0)
        )
        self.assertEqual(self.store.stats()["events"], 9)

    def test_unchanged_overflow_proof_bytes_are_reported_separately(self) -> None:
        with closing(sqlite3.connect(self.session.db_path)) as writer, writer:
            writer.execute(
                "UPDATE steps SET step_payload=zeroblob(1048576) WHERE idx=7"
            )
        self.assertEqual(self.scan()["created"], 7)
        with closing(sqlite3.connect(self.session.db_path)) as writer, writer:
            writer.execute("INSERT INTO gen_metadata(idx) VALUES(2)")
        result = self.scan()
        self.assertEqual((result["rows_read"], result["blobs_read"]), (1, 1))
        self.assertGreaterEqual(result["proof_bytes_hashed"], 1048576)
        self.assertEqual((result["failed"], result["gaps"]), (0, 0))

    def test_without_rowid_falls_back_to_full_sql(self) -> None:
        with closing(sqlite3.connect(self.session.db_path)) as writer, writer:
            writer.execute("DROP TABLE steps")
            writer.execute(STEPS_SCHEMA + " WITHOUT ROWID")
            writer.execute("INSERT INTO steps(idx, status) VALUES (7, 0)")
        self.assertEqual(self.scan()["created"], 7)
        with closing(sqlite3.connect(self.session.db_path)) as writer, writer:
            writer.execute("UPDATE steps SET status=42 WHERE idx=7")
        result = self.scan()
        self.assertEqual((result["rows_read"], result["created"]), (1, 1))
        self.assertEqual((result["failed"], result["gaps"]), (0, 0))

    def test_delete_with_constant_row_count_fails_once(self) -> None:
        self.assertEqual(self.scan()["created"], 7)
        with closing(sqlite3.connect(self.session.db_path)) as writer, writer:
            writer.execute("DELETE FROM steps WHERE idx=7")
            writer.execute("INSERT INTO steps(idx, status) VALUES (8, 1)")
        first, repeat = self.scan(), self.scan()
        self.assertEqual((first["failed"], first["gaps"], first["created"]), (1, 1, 1))
        self.assertEqual(
            (repeat["failed"], repeat["gaps"], repeat["created"]), (0, 0, 0)
        )
        self.assertEqual(self.store.stats()["events"], 8)

    def test_full_rescan_detects_same_count_key_removal(self) -> None:
        initial = self.scan()
        self.assertEqual(initial["created"], 7)
        with closing(sqlite3.connect(self.session.db_path)) as writer, writer:
            writer.execute("DELETE FROM steps WHERE idx=7")
            writer.execute("INSERT INTO steps(idx, status) VALUES (8, 1)")
            writer.execute("CREATE INDEX unrelated ON steps(status)")
        first = self.scan()
        self.assertEqual((first["failed"], first["gaps"], first["created"]), (1, 1, 1))
        self.assertEqual(first["rows_read"], 7)
        with closing(sqlite3.connect(self.session.db_path)) as writer, writer:
            writer.execute("DROP TABLE steps")
            writer.execute(STEPS_SCHEMA)
            writer.execute("INSERT INTO steps(idx, status) VALUES (9, 1)")
        second, repeat = self.scan(), self.scan()
        self.assertEqual(
            (second["failed"], second["gaps"], second["created"]), (1, 1, 1)
        )
        self.assertEqual(
            (repeat["failed"], repeat["gaps"], repeat["created"]), (0, 0, 0)
        )

    def test_text_key_loss_with_unchanged_hidden_rowid(self) -> None:
        self.assertEqual(self.scan()["created"], 7)
        with closing(sqlite3.connect(self.session.db_path)) as writer, writer:
            writer.execute("UPDATE trajectory_meta SET trajectory_id='different'")
        first, repeat = self.scan(), self.scan()
        self.assertEqual((first["failed"], first["gaps"], first["created"]), (1, 1, 1))
        self.assertEqual(first["rows_read"], 1)
        self.assertEqual(
            (repeat["failed"], repeat["gaps"], repeat["created"]), (0, 0, 0)
        )

    def check_nullable_key_removal(self, *, force_full: bool) -> None:
        db = self.session.db_path
        with closing(sqlite3.connect(db)) as writer, writer:
            writer.executemany(
                "INSERT INTO trajectory_meta VALUES(NULL, ?, 1, 1)",
                [("old",), ("retained",)],
            )
        self.assertEqual(self.scan()["created"], 9)
        with closing(sqlite3.connect(db)) as writer, writer:
            writer.execute("DELETE FROM trajectory_meta WHERE cascade_id='old'")
            writer.execute("INSERT INTO trajectory_meta VALUES('new', 'new', 1, 1)")
            if force_full:
                writer.execute("CREATE INDEX unrelated ON trajectory_meta(source)")
        first, repeat = self.scan(), self.scan()
        self.assertEqual(first["rows_read"], 9 if force_full else 1)
        self.assertEqual((first["failed"], first["gaps"], first["created"]), (1, 1, 1))
        self.assertEqual(
            (repeat["failed"], repeat["gaps"], repeat["created"]), (0, 0, 0)
        )
        self.assertEqual(self.store.stats()["events"], 10)

    def test_nullable_key_removal_alerts_once_incrementally(self) -> None:
        self.check_nullable_key_removal(force_full=False)

    def test_nullable_key_removal_alerts_once_on_full_scan(self) -> None:
        self.check_nullable_key_removal(force_full=True)

    def test_failed_write_closes_iterator_before_connection(self) -> None:
        self.assertEqual(self.scan()["created"], 7)
        with closing(sqlite3.connect(self.session.db_path)) as writer, writer:
            writer.execute("UPDATE steps SET status=77 WHERE idx=7")
        with mock.patch.object(sys, "unraisablehook") as unraisable:
            with mock.patch.object(
                adapter,
                "_put_event",
                side_effect=sqlite3.OperationalError("write failed"),
            ) as put_event:
                first = self.scan()
            put_event.reset_mock(side_effect=True)
            gc.collect()
            unraisable.assert_not_called()
        self.assertEqual((first["failed"], first["gaps"], first["created"]), (1, 1, 0))
        self.assertEqual(self.scan()["created"], 1)

    def test_steps_shrink_records_gap_without_deleting_events(self) -> None:
        self.scan()
        event_count = self.store.stats()["events"]
        with sqlite3.connect(self.session.db_path) as con:
            con.execute("DELETE FROM steps WHERE idx=7")
        result = self.scan()
        self.assertEqual((result["failed"], result["gaps"]), (1, 1))
        repeat = self.scan()
        self.assertEqual((repeat["failed"], repeat["gaps"]), (0, 0))
        self.assertEqual(self.store.stats()["events"], event_count)


class TestAgyAllowLists(AgyTestCase):
    def test_planted_token_file_next_to_store_is_never_opened(self) -> None:
        token_path = self.roots["acp"].parent / "acp_token.json"
        token_path.write_text('{"synthetic":"must-not-open"}', encoding="utf-8")
        original_open = Path.open
        original_builtin_open = builtins.open
        opened: list[Path] = []

        def tracked_open(path: Path, *args, **kwargs):
            opened.append(path)
            return original_open(path, *args, **kwargs)

        def tracked_builtin_open(file, *args, **kwargs):
            try:
                opened.append(Path(file))
            except TypeError:
                pass
            return original_builtin_open(file, *args, **kwargs)

        with (
            mock.patch.object(Path, "open", tracked_open),
            mock.patch.object(builtins, "open", tracked_builtin_open),
        ):
            self.scan()
        self.assertNotIn(token_path, opened)

    def test_brain_artifact_changed_to_symlink_after_discovery_is_refused(self) -> None:
        brain = self.session.brain_root
        brain.mkdir(parents=True)
        artifact = brain / "notes.md"
        artifact.write_bytes(b"allowed artifact")
        sensitive = brain / "access_token.md"
        sensitive.write_bytes(b"synthetic token must not be read")
        original_read = adapter._read_brain_file

        def replace_before_read(path):
            path.unlink()
            path.symlink_to(sensitive)
            return original_read(path)

        with mock.patch.object(
            adapter, "_read_brain_file", side_effect=replace_before_read
        ):
            result = self.scan()
        self.assertEqual(result["brain_files"], 0)
        self.assertEqual(result["gaps"], 1)

    def test_brain_extension_size_and_sensitive_name_allow_list(self) -> None:
        brain = self.session.brain_root
        brain.mkdir(parents=True)
        (brain / "notes.md").write_bytes(b"synthetic brain note")
        (brain / "data.json").write_bytes(b'{"kind":"synthetic"}')
        (brain / "skip.bin").write_bytes(b"not allowed")
        (brain / "auth-notes.yaml").write_bytes(b"must not be read")
        (brain / "large.txt").write_bytes(b"x" * (adapter.MAX_BRAIN_FILE_BYTES + 1))
        result = self.scan()
        self.assertEqual(result["brain_files"], 2)
        self.assertGreaterEqual(result["gaps"], 1)
        locators = {
            row[0]
            for row in self.store.db.execute(
                "SELECT source_locator FROM event WHERE producer='agy'"
            )
        }
        self.assertTrue(any(value.startswith("brain:notes.md:") for value in locators))
        self.assertFalse(
            any("skip.bin" in value or "auth-notes" in value for value in locators)
        )


class TestProtobufProjection(unittest.TestCase):
    def test_wire_extraction_nested_invalid_utf8_and_fixed_fields(self) -> None:
        parsed, strings = adapter.extract_protobuf_text(make_proto())
        self.assertTrue(parsed)
        self.assertIn("synthetic prompt searchable", strings)
        self.assertIn("synthetic tool output", strings)
        self.assertFalse(any("\ufffd" in text for text in strings))
        self.assertTrue(adapter.looks_like_protobuf(make_proto()))
        self.assertFalse(adapter.looks_like_protobuf(b"\xff\xff"))

    def test_indexer_uses_projection_instead_of_base64_hash_noise(self) -> None:
        proto = make_proto()
        columns = ["payload"]
        con = sqlite3.connect(":memory:")
        con.row_factory = sqlite3.Row
        con.execute("CREATE TABLE sample(payload BLOB)")
        con.execute("INSERT INTO sample VALUES(?)", (proto,))
        row = con.execute("SELECT * FROM sample").fetchone()
        raw = adapter.encode_row("sample", columns, row, "synthetic searchable phrase")
        projected = s1_search.project(raw)
        self.assertEqual(projected, "synthetic searchable phrase")
        self.assertNotIn("base64", projected)

        large_row = sqlite3.connect(":memory:")
        large_row.row_factory = sqlite3.Row
        large_row.execute("CREATE TABLE sample(payload BLOB)")
        large_row.execute("INSERT INTO sample VALUES(?)", (b"x" * 30_000,))
        large_raw = adapter.encode_row(
            "sample",
            columns,
            large_row.execute("SELECT * FROM sample").fetchone(),
            "synthetic projection beyond the search window",
        )
        self.assertGreater(len(large_raw), s1_search.PROJECTION_CHARS * 2)
        self.assertEqual(
            s1_search.project(large_raw),
            "synthetic projection beyond the search window",
        )


if __name__ == "__main__":
    unittest.main()
