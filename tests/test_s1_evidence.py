#!/usr/bin/env python3
"""Tests for the S1 evidence store.

These target the Phase B exit gate directly: exact source spans are
recoverable, repeated ingestion creates no duplicates, interrupted ingestion
resumes, and a snapshot restore passes integrity/foreign-key/hash/retrieval
checks.
"""

from __future__ import annotations

import io
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "bin"))

import s1_evidence as s1  # noqa: E402


class S1TestCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        root = Path(self._tmp.name)
        self.store = s1.EvidenceStore(root / "candidates.sqlite3", root / "cas")
        self.root = root

    def tearDown(self) -> None:
        self.store.close()
        self._tmp.cleanup()

    def ingest(self, raw: bytes = b"hello", locator: str = "0:5#0", **kw):
        params = dict(
            producer="claude-code",
            source_uri="file:///transcript.jsonl",
            source_locator=locator,
            raw=raw,
            ts_utc="2026-08-23T20:00:00Z",
            role="user",
            origin="human",
        )
        params.update(kw)
        return self.store.put_event(**params)


class TestIdentity(S1TestCase):
    def test_event_id_is_deterministic_and_coordinate_derived(self) -> None:
        a = s1.derive_event_id("p", "uri", "loc", "abc")
        b = s1.derive_event_id("p", "uri", "loc", "abc")
        self.assertEqual(a, b)
        # any coordinate change changes identity
        self.assertNotEqual(a, s1.derive_event_id("p2", "uri", "loc", "abc"))
        self.assertNotEqual(a, s1.derive_event_id("p", "uri2", "loc", "abc"))
        self.assertNotEqual(a, s1.derive_event_id("p", "uri", "loc2", "abc"))
        self.assertNotEqual(a, s1.derive_event_id("p", "uri", "loc", "abd"))

    def test_separator_prevents_concatenation_collisions(self) -> None:
        # Without a separator these two would hash the same input.
        self.assertNotEqual(
            s1.derive_event_id("ab", "c", "d", "e"),
            s1.derive_event_id("a", "bc", "d", "e"),
        )

    def test_session_id_is_evidence_not_identity(self) -> None:
        first, created = self.ingest(producer_session_id="s1")
        self.assertTrue(created)
        # same coordinates and bytes, different native session id -> same event
        second, created2 = self.ingest(producer_session_id="s2")
        self.assertEqual(first, second)
        self.assertFalse(created2)


class TestIdempotence(S1TestCase):
    def test_reingesting_identical_source_creates_no_duplicate(self) -> None:
        first, created = self.ingest()
        self.assertTrue(created)
        for _ in range(3):
            again, created_again = self.ingest()
            self.assertEqual(first, again)
            self.assertFalse(created_again)
        self.assertEqual(self.store.stats()["events"], 1)

    def test_mutated_source_is_refused_not_silently_overwritten(self) -> None:
        self.ingest(raw=b"original")
        with self.assertRaises(s1.SourceMutated):
            self.ingest(raw=b"tampered")
        # the original evidence survives intact
        self.assertEqual(self.store.stats()["events"], 1)

    def test_identical_bytes_at_different_coordinates_are_distinct_events(self) -> None:
        a, _ = self.ingest(raw=b"same", locator="0:4#0")
        b, _ = self.ingest(raw=b"same", locator="4:8#1")
        self.assertNotEqual(a, b)
        # ...but the CAS stores the bytes once
        self.assertEqual(self.store.stats()["objects"], 1)
        self.assertEqual(self.store.stats()["events"], 2)

    def test_ingest_lsn_is_unique_and_monotonic(self) -> None:
        ids = [
            self.ingest(raw=f"m{i}".encode(), locator=f"{i}#{i}")[0] for i in range(5)
        ]
        lsns = [self.store.get_event(i)["ingest_lsn"] for i in ids]
        self.assertEqual(lsns, sorted(lsns))
        self.assertEqual(len(set(lsns)), len(lsns))


class TestExactRecovery(S1TestCase):
    def test_raw_bytes_round_trip_exactly(self) -> None:
        # bytes that would not survive naive text normalization
        raw = b"line1\r\n\ttrailing spaces   \n\x00\xff binary \xe2\x9c\x93"
        event_id, _ = self.ingest(raw=raw)
        self.assertEqual(self.store.raw_for(event_id), raw)

    def test_corrupted_cas_object_is_detected_not_returned(self) -> None:
        event_id, _ = self.ingest(raw=b"trustworthy")
        digest = self.store.get_event(event_id)["raw_sha256"]
        self.store.pack_db.execute(
            "UPDATE obj SET data=? WHERE sha=?", (b"corrupted", bytes.fromhex(digest))
        )
        self.store.pack_db.commit()
        with self.assertRaises(s1.SourceMutated):
            self.store.raw_for(event_id)

    def test_exact_search_finds_stored_span(self) -> None:
        self.ingest(raw=b"the needle is in here", locator="a#0")
        self.ingest(raw=b"unrelated payload", locator="b#1")
        hits = self.store.search("needle")
        self.assertEqual(len(hits), 1)


class TestConversations(S1TestCase):
    def test_conversation_order_is_deterministic(self) -> None:
        # inserted out of chronological order on purpose
        for seq, ts in (
            (2, "2026-08-23T20:00:02Z"),
            (0, "2026-08-23T20:00:00Z"),
            (1, "2026-08-23T20:00:01Z"),
        ):
            eid, _ = self.ingest(
                raw=f"turn{seq}".encode(),
                locator=f"loc{seq}",
                source_seq=seq,
                ts_utc=ts,
            )
            self.store.assign_conversation(eid, "conv-1")
        order = [r["source_seq"] for r in self.store.conversation("conv-1")]
        self.assertEqual(order, [0, 1, 2])

    def test_reassignment_is_revisable(self) -> None:
        eid, _ = self.ingest()
        self.store.assign_conversation(eid, "conv-a", confidence=0.4)
        self.store.assign_conversation(eid, "conv-a", confidence=0.9)
        rows = list(self.store.conversation("conv-a"))
        self.assertEqual(len(rows), 1)


class TestResumeAndGaps(S1TestCase):
    def test_checkpoint_records_and_resumes_position(self) -> None:
        self.ingest(raw=b"first", locator="0#0")
        self.store.set_checkpoint(
            "claude-code",
            "file:///transcript.jsonl",
            source_fingerprint="fp1",
            committed_locator="0#0",
            adapter_version="v1",
        )
        cp = self.store.checkpoint("claude-code", "file:///transcript.jsonl")
        self.assertEqual(cp["committed_locator"], "0#0")

        # a second pass resumes from the checkpoint and does not duplicate
        self.ingest(raw=b"first", locator="0#0")
        self.ingest(raw=b"second", locator="1#1")
        self.store.set_checkpoint(
            "claude-code",
            "file:///transcript.jsonl",
            source_fingerprint="fp1",
            committed_locator="1#1",
            adapter_version="v1",
        )
        self.assertEqual(self.store.stats()["events"], 2)
        self.assertEqual(
            self.store.checkpoint("claude-code", "file:///transcript.jsonl")[
                "committed_locator"
            ],
            "1#1",
        )

    def test_gaps_are_recorded_rather_than_assumed_lossless(self) -> None:
        self.store.record_gap(
            "claude-code",
            "file:///gone.jsonl",
            "session transcript garbage-collected before ingest",
        )
        self.assertEqual(self.store.stats()["gaps"], 1)


class TestIntegrityAndRestore(S1TestCase):
    def test_verify_passes_on_healthy_store(self) -> None:
        for i in range(3):
            self.ingest(raw=f"payload{i}".encode(), locator=f"l{i}#{i}")
        report = self.store.verify()
        self.assertTrue(report["healthy"], report)
        self.assertEqual(report["hash_ok"], 3)

    def test_verify_flags_missing_cas_object(self) -> None:
        event_id, _ = self.ingest(raw=b"vanishing")
        digest = self.store.get_event(event_id)["raw_sha256"]
        self.store.pack_db.execute(
            "DELETE FROM obj WHERE sha=?", (bytes.fromhex(digest),)
        )
        self.store.pack_db.commit()
        report = self.store.verify()
        self.assertFalse(report["healthy"])
        self.assertIn(event_id, report["hash_missing"])
        self.assertIn(digest, report["pack_hash_missing"])

    def test_verify_flags_hash_mismatch(self) -> None:
        event_id, _ = self.ingest(raw=b"authentic")
        digest = self.store.get_event(event_id)["raw_sha256"]
        self.store.pack_db.execute(
            "UPDATE obj SET data=? WHERE sha=?", (b"swapped!!", bytes.fromhex(digest))
        )
        self.store.pack_db.commit()
        report = self.store.verify()
        self.assertFalse(report["healthy"])
        self.assertIn(event_id, report["hash_mismatched"])

    def test_snapshot_restore_drill(self) -> None:
        """The Phase B exit gate: snapshot, reopen, verify, retrieve."""
        payloads = [f"evidence-{i}".encode() for i in range(4)]
        ids = [
            self.ingest(raw=p, locator=f"s{i}#{i}")[0] for i, p in enumerate(payloads)
        ]
        for eid in ids:
            self.store.assign_conversation(eid, "conv-restore")

        snap = self.store.snapshot(self.root / "snap.sqlite3")
        self.assertTrue(snap.exists())

        # restore into a fresh store pointed at the same CAS
        restored = s1.EvidenceStore(
            snap, self.root / "cas", snap.with_name(f"{snap.stem}.cas-pack.sqlite3")
        )
        try:
            report = restored.verify()
            self.assertTrue(report["healthy"], report)
            self.assertEqual(report["events"], 4)
            # exact spans still recoverable after restore
            for eid, payload in zip(ids, payloads):
                self.assertEqual(restored.raw_for(eid), payload)
            # and retrieval still works
            self.assertEqual(len(list(restored.conversation("conv-restore"))), 4)
            self.assertEqual(len(restored.search("evidence-2")), 1)
        finally:
            restored.close()


class TestCasPack(S1TestCase):
    def add_loose(self, payload: bytes, *, name_digest: str | None = None) -> str:
        digest = name_digest or s1.sha256_bytes(payload)
        path = self.store.cas_path(digest)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(payload)
        return digest

    def test_new_event_writes_to_pack_not_loose_files(self) -> None:
        event_id, _ = self.ingest(raw=b"new packed evidence")
        digest = self.store.get_event(event_id)["raw_sha256"]
        packed = self.store.pack_db.execute(
            "SELECT sha FROM obj WHERE sha=?", (bytes.fromhex(digest),)
        ).fetchone()
        self.assertIsNotNone(packed)
        self.assertFalse(self.store.cas_path(digest).exists())
        self.assertEqual(self.store.raw_for(event_id), b"new packed evidence")

    def test_new_write_repairs_a_corrupt_existing_pack_row(self) -> None:
        first, _ = self.ingest(raw=b"repairable object", locator="before")
        digest = self.store.get_event(first)["raw_sha256"]
        self.store.pack_db.execute(
            "UPDATE obj SET data=? WHERE sha=?", (b"bad", bytes.fromhex(digest))
        )
        self.store.pack_db.commit()
        second, created = self.ingest(raw=b"repairable object", locator="after")
        self.assertTrue(created)
        self.assertEqual(self.store.raw_for(first), b"repairable object")
        self.assertEqual(self.store.raw_for(second), b"repairable object")

    def test_zstd_object_round_trips_exactly(self) -> None:
        payload = b'{"role":"assistant","content":"repeated evidence payload"}' * 200
        event_id, _ = self.ingest(raw=payload, locator="compressed")
        digest = self.store.get_event(event_id)["raw_sha256"]
        row = self.store.pack_db.execute(
            "SELECT codec,dict_id FROM obj WHERE sha=?", (bytes.fromhex(digest),)
        ).fetchone()
        self.assertEqual(row["codec"], 1)
        self.assertEqual(self.store.raw_for(event_id), payload)

    def test_get_bytes_prefix_matches_full_head_for_zstd(self) -> None:
        payload = b'{"role":"assistant","content":"prefix-read evidence payload"}' * 400
        event_id, _ = self.ingest(raw=payload, locator="prefix-zstd")
        digest = self.store.get_event(event_id)["raw_sha256"]
        row = self.store.pack_db.execute(
            "SELECT codec, raw_size FROM obj WHERE sha=?", (bytes.fromhex(digest),)
        ).fetchone()
        self.assertEqual(row["codec"], 1)
        self.assertGreater(row["raw_size"], 1024)
        prefix = self.store.get_bytes_prefix(digest, 1024)
        self.assertEqual(prefix, payload[:1024])
        self.assertEqual(self.store.get_bytes_prefix(digest, 0), b"")
        self.assertEqual(self.store.get_bytes_prefix(digest, row["raw_size"]), payload)

    def test_get_bytes_prefix_reads_only_head_of_loose_file(self) -> None:
        payload = b"L" * 50_000
        digest = self.add_loose(payload)
        self.store.pack_db.execute(
            "DELETE FROM obj WHERE sha=?", (bytes.fromhex(digest),)
        )
        self.store.pack_db.commit()
        self.assertEqual(self.store.get_bytes_prefix(digest, 128), payload[:128])

    def test_reads_packed_and_loose_objects_during_half_migration(self) -> None:
        packed_event, _ = self.ingest(raw=b"packed object", locator="packed")
        loose_payload = b"legacy loose object"
        loose_event, _ = self.ingest(raw=loose_payload, locator="loose")
        loose_digest = self.store.get_event(loose_event)["raw_sha256"]
        self.store.pack_db.execute(
            "DELETE FROM obj WHERE sha=?", (bytes.fromhex(loose_digest),)
        )
        self.store.pack_db.commit()
        loose_path = self.store.cas_path(loose_digest)
        loose_path.parent.mkdir(parents=True, exist_ok=True)
        loose_path.write_bytes(loose_payload)
        self.assertEqual(self.store.raw_for(packed_event), b"packed object")
        self.assertEqual(self.store.raw_for(loose_event), loose_payload)
        report = self.store.verify()
        self.assertTrue(report["healthy"], report)

    def test_cas_pack_resumes_after_a_committed_batch(self) -> None:
        for i in range(5):
            self.add_loose(f"loose-object-{i}".encode())
        original = self.store._write_pack_batch
        calls = 0

        def interrupt_after_commit(batch):
            nonlocal calls
            result = original(batch)
            calls += 1
            if calls == 1:
                raise RuntimeError("simulated process interruption after commit")
            return result

        self.store._write_pack_batch = interrupt_after_commit
        with self.assertRaisesRegex(RuntimeError, "simulated process interruption"):
            self.store.cas_pack(batch_size=2)
        self.store._write_pack_batch = original
        report = self.store.cas_pack(batch_size=2)
        self.assertEqual(report["files_seen"], 5)
        self.assertEqual(report["packed"], 3)
        self.assertEqual(report["already_packed"], 2)
        self.assertEqual(report["hash_mismatched"], [])
        self.assertEqual(
            self.store.pack_db.execute("SELECT COUNT(*) FROM obj").fetchone()[0], 5
        )

    def test_interrupted_mid_batch_rolls_back_and_can_resume(self) -> None:
        payloads = [b"loose-a", b"loose-b", b"loose-c"]
        digests = [self.add_loose(payload) for payload in payloads]
        first = (digests[0], len(payloads[0]), payloads[0], 0, 0)
        invalid = ("not-a-digest", 1, b"x", 0, 0)
        with self.assertRaises(ValueError):
            self.store._write_pack_batch([first, invalid])
        self.assertEqual(
            self.store.pack_db.execute("SELECT COUNT(*) FROM obj").fetchone()[0], 0
        )

        report = self.store.cas_pack(batch_size=3)
        self.assertEqual(report["packed"], 3)
        self.assertEqual(report["hash_mismatched"], [])
        self.assertEqual(
            self.store.pack_db.execute("SELECT COUNT(*) FROM obj").fetchone()[0], 3
        )

    def test_bad_loose_hash_is_reported_and_not_packed(self) -> None:
        digest = self.add_loose(
            b"bytes that do not match the filename", name_digest="a" * 64
        )
        report = self.store.cas_pack()
        self.assertIn(digest, report["hash_mismatched"])
        self.assertIsNone(
            self.store.pack_db.execute(
                "SELECT 1 FROM obj WHERE sha=?", (bytes.fromhex(digest),)
            ).fetchone()
        )

    def test_prune_requires_lock_and_keeps_unverified_objects(self) -> None:
        event_id, _ = self.ingest(raw=b"prune candidate")
        digest = self.store.get_event(event_id)["raw_sha256"]
        path = self.store.cas_path(digest)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b"prune candidate")
        with self.assertRaisesRegex(RuntimeError, "without .*maintenance.lock"):
            self.store.cas_prune_loose()

        self.store.maintenance_lock.touch()
        self.store.pack_db.execute(
            "UPDATE obj SET data=? WHERE sha=?", (b"corrupt", bytes.fromhex(digest))
        )
        self.store.pack_db.commit()
        report = self.store.cas_prune_loose()
        self.assertTrue(any(item.startswith(digest) for item in report["unverified"]))
        self.assertTrue(path.exists())

    def test_dry_run_and_prune_only_remove_verified_copies(self) -> None:
        event_id, _ = self.ingest(raw=b"verified prune candidate")
        digest = self.store.get_event(event_id)["raw_sha256"]
        path = self.store.cas_path(digest)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b"verified prune candidate")
        self.store.maintenance_lock.touch()
        preview = self.store.cas_prune_loose(dry_run=True)
        self.assertEqual(preview["would_prune"], 1)
        self.assertEqual(preview["pruned"], 0)
        self.assertTrue(path.exists())
        actual = self.store.cas_prune_loose()
        self.assertEqual(actual["pruned"], 1)
        self.assertFalse(path.exists())

    def test_verify_detects_corrupt_packed_row(self) -> None:
        event_id, _ = self.ingest(raw=b"packed verification")
        digest = self.store.get_event(event_id)["raw_sha256"]
        self.store.pack_db.execute(
            "UPDATE obj SET data=? WHERE sha=?",
            (b"broken payload", bytes.fromhex(digest)),
        )
        self.store.pack_db.commit()
        report = self.store.verify(sample=10)
        self.assertEqual(report["pack_integrity_check"], "ok")
        self.assertIn(digest, report["pack_hash_mismatched"])
        self.assertFalse(report["healthy"])

    def test_wal_reader_remains_available_while_writer_commits(self) -> None:
        event_id, _ = self.ingest(raw=b"stable reader object")
        digest = self.store.get_event(event_id)["raw_sha256"]
        reader = s1.EvidenceStore(
            self.store.path, self.store.cas_root, self.store.pack_path
        )
        try:
            reader.pack_db.execute("BEGIN")
            self.assertEqual(reader.get_bytes(digest), b"stable reader object")

            def write_event() -> tuple[str, bool]:
                writer_store = s1.EvidenceStore(
                    self.store.path, self.store.cas_root, self.store.pack_path
                )
                try:
                    return writer_store.put_event(
                        producer="claude-code",
                        source_uri="file:///transcript.jsonl",
                        source_locator="writer",
                        raw=b"concurrent writer payload",
                        ts_utc="2026-08-23T20:00:00Z",
                        role="user",
                        origin="human",
                    )
                finally:
                    writer_store.close()

            with ThreadPoolExecutor(max_workers=1) as pool:
                result = pool.submit(write_event).result(timeout=5)
            self.assertTrue(result[1])
            self.assertEqual(reader.get_bytes(digest), b"stable reader object")
            reader.pack_db.execute("COMMIT")
            new_digest = s1.sha256_bytes(b"concurrent writer payload")
            self.assertEqual(reader.get_bytes(new_digest), b"concurrent writer payload")
        finally:
            reader.close()


class TestValidation(S1TestCase):
    def test_rejects_out_of_vocabulary_fields(self) -> None:
        for bad in ({"role": "narrator"}, {"origin": "vibes"}, {"ts_source": "guess"}):
            with self.assertRaises(ValueError):
                self.ingest(**bad)

    def test_timestamps_use_z_suffix(self) -> None:
        self.assertTrue(s1.now_iso().endswith("Z"))


class TestFreshness(S1TestCase):
    NOW = 1_787_536_800  # 2026-08-24T02:00:00Z

    def test_newest_event_per_producer_with_age(self) -> None:
        self.ingest(b"a", "1", ts_utc="2026-08-23T20:00:00Z")
        self.ingest(b"b", "2", ts_utc="2026-08-24T01:13:00Z")
        self.ingest(b"c", "1", producer="hermes", ts_utc="2026-08-24T01:59:30.123Z")
        self.ingest(
            b"d", "1", producer="hindsight", ts_utc="2026-07-01T00:00:00.198631Z"
        )
        newest = self.store.newest_by_producer(now=self.NOW)
        self.assertEqual(sorted(newest), ["claude-code", "hermes", "hindsight"])
        self.assertEqual(
            newest["claude-code"],
            {
                "newest_ts_utc": "2026-08-24T01:13:00Z",
                "age_seconds": 2820,
                "age": "47m",
            },
        )
        self.assertEqual(newest["hermes"]["age"], "30s")
        self.assertEqual(newest["hindsight"]["age"], "54d2h")

    def test_stats_adds_ages_and_keeps_existing_keys(self) -> None:
        self.ingest()
        stats = self.store.stats()
        for key in (
            "db",
            "cas",
            "events",
            "raw_bytes",
            "producers",
            "sessions",
            "objects",
            "conversations",
            "gaps",
            "schema_version",
        ):
            self.assertIn(key, stats)
        self.assertEqual(list(stats["newest_by_producer"]), ["claude-code"])
        self.assertIsInstance(
            stats["newest_by_producer"]["claude-code"]["age_seconds"], int
        )

    def test_empty_store_has_no_producers(self) -> None:
        self.assertEqual(self.store.stats()["newest_by_producer"], {})

    def test_format_age(self) -> None:
        cases = {
            0: "0s",
            59: "59s",
            60: "1m",
            3599: "59m",
            3600: "1h0m",
            7 * 3600 + 125: "7h2m",
            86400: "1d0h",
            49 * 86400 + 3 * 3600 + 59: "49d3h",
            -5: "0s",
        }
        for seconds, want in cases.items():
            self.assertEqual(s1.format_age(seconds), want, seconds)


class TestSecurityAndCLIGuards(S1TestCase):
    def test_cas_path_rejects_traversal_and_invalid_digests(self) -> None:
        bad_digests = [
            "../../etc/passwd",
            "../" + "a" * 61,
            "a" * 63,
            "a" * 65,
            "A" * 64,
            "a" * 64 + "\n",
            "a" * 64 + "/extra",
            "g" * 64,
            "",
        ]
        for digest in bad_digests:
            with self.subTest(digest=digest):
                with self.assertRaises(ValueError):
                    self.store.cas_path(digest)
                with self.assertRaises(ValueError):
                    self.store.get_bytes(digest)
                with self.assertRaises(ValueError):
                    self.store.get_bytes_prefix(digest, 16)
        with self.assertRaises(ValueError):
            self.store.cas_path(123)  # type: ignore[arg-type]

    def test_loose_cas_refuses_symlink_and_prefix_symlink(self) -> None:
        payload = b"secret-outside-cas"
        outside = self.root / "outside.bin"
        outside.write_bytes(payload)
        digest = s1.sha256_bytes(payload)
        target_path = self.store.cas_path(digest)
        target_path.parent.mkdir(parents=True, exist_ok=True)
        os.symlink(outside, target_path)

        with self.assertRaises(OSError):
            self.store.get_bytes(digest)
        with self.assertRaises(OSError):
            self.store.get_bytes_prefix(digest, 8)

        # Symlink in raw_object inventory marks verify() unhealthy without following.
        self.store.db.execute(
            "INSERT INTO raw_object (sha256, size, media_type, stored_at, sensitivity)"
            " VALUES (?,?,?,?,?)",
            (digest, len(payload), None, s1.now_iso(), "normal"),
        )
        self.store.db.commit()
        report = self.store.verify()
        self.assertFalse(report["healthy"])
        self.assertIn(digest, report["pack_hash_mismatched"])

        # Symlinked prefix directory is also refused and skipped during pack.
        sym_digest = "b" * 64
        real_dir = self.root / "external_prefix"
        real_dir.mkdir()
        (real_dir / sym_digest).write_bytes(b"external")
        os.symlink(real_dir, self.store.cas_root / "bb")
        with self.assertRaises(OSError):
            self.store.get_bytes(sym_digest)
        self.assertEqual(self.store.cas_pack()["files_seen"], 0)

    def test_loose_cas_refuses_fifo_without_blocking(self) -> None:
        if not hasattr(os, "mkfifo"):
            self.skipTest("mkfifo unavailable")
        digest = "c" * 64
        fifo_path = self.store.cas_path(digest)
        fifo_path.parent.mkdir(parents=True, exist_ok=True)
        os.mkfifo(fifo_path)

        with self.assertRaises(OSError):
            self.store.get_bytes(digest)
        with self.assertRaises(OSError):
            self.store.get_bytes_prefix(digest, 8)
        with self.assertRaises(OSError):
            s1._read_regular_bytes(fifo_path)

    def test_read_regular_bytes_enforces_max_bytes_bound(self) -> None:
        data_file = self.root / "bounded.bin"
        data_file.write_bytes(b"0123456789")
        self.assertEqual(s1._read_regular_bytes(data_file, max_bytes=10), b"0123456789")
        with self.assertRaises(ValueError):
            s1._read_regular_bytes(data_file, max_bytes=9)
        self.assertEqual(s1._read_regular_prefix(data_file, 4), b"0123")

    def test_maintenance_lock_rejects_symlink_fifo_and_hardens_mode(self) -> None:
        lock = self.store.maintenance_lock
        # Missing lockfile raises without creating one.
        with self.assertRaisesRegex(RuntimeError, "without .*maintenance.lock"):
            self.store.cas_prune_loose()
        self.assertFalse(lock.exists())

        # Symlink lockfile (live and dangling) is refused.
        real_lock = self.root / "real.lock"
        real_lock.write_text("")
        os.symlink(real_lock, lock)
        with self.assertRaises(RuntimeError):
            self.store.cas_prune_loose()
        lock.unlink()
        os.symlink(self.root / "missing-target.lock", lock)
        with self.assertRaises(RuntimeError):
            self.store.cas_prune_loose()
        lock.unlink()

        # FIFO lockfile is refused without blocking.
        if hasattr(os, "mkfifo"):
            os.mkfifo(lock)
            with self.assertRaises(RuntimeError):
                self.store.cas_prune_loose()
            lock.unlink()

        # Symlinked lock parent directory is refused.
        sym_parent = self.root / "sym-parent"
        os.symlink(self.root, sym_parent)
        bad_store = s1.EvidenceStore(
            self.root / "other.sqlite3",
            self.root / "other-cas",
            maintenance_lock_path=sym_parent / "maintenance.lock",
        )
        try:
            with self.assertRaises(RuntimeError):
                bad_store.cas_prune_loose()
        finally:
            bad_store.close()

        # Regular lockfile with loose permissions is tightened to 0o600 and unlocked on exit.
        lock.write_text("")
        os.chmod(lock, 0o644)
        report = self.store.cas_prune_loose(dry_run=True)
        self.assertEqual(report["checked"], 0)
        self.assertEqual(stat.S_IMODE(os.lstat(lock).st_mode), 0o600)
        # Re-acquiring succeeds because LOCK_UN ran in finally.
        self.assertEqual(self.store.cas_prune_loose(dry_run=True)["checked"], 0)

    def test_sqlite_targets_refuse_symlink_and_fifo_and_close_on_init_failure(
        self,
    ) -> None:
        real_db = self.root / "real.sqlite3"
        real_db.write_bytes(b"")
        sym_db = self.root / "sym.sqlite3"
        os.symlink(real_db, sym_db)
        with self.assertRaises(ValueError):
            s1.EvidenceStore(sym_db, self.root / "cas-sym-db")

        dangling_db = self.root / "dangling.sqlite3"
        os.symlink(self.root / "never-created.sqlite3", dangling_db)
        with self.assertRaises(ValueError):
            s1.EvidenceStore(dangling_db, self.root / "cas-dangling-db")

        sym_pack = self.root / "sym-pack.sqlite3"
        os.symlink(real_db, sym_pack)
        with self.assertRaises(ValueError):
            s1.EvidenceStore(self.root / "ok.sqlite3", self.root / "cas-sym-pack", sym_pack)

        wal_db = self.root / "wal-target.sqlite3"
        os.symlink(real_db, self.root / "wal-target.sqlite3-wal")
        with self.assertRaises(ValueError):
            s1.EvidenceStore(wal_db, self.root / "cas-wal-sym")

        if hasattr(os, "mkfifo"):
            fifo_db = self.root / "fifo.sqlite3"
            os.mkfifo(fifo_db)
            with self.assertRaises(ValueError):
                s1.EvidenceStore(fifo_db, self.root / "cas-fifo-db")

        # Partial __init__ failure closes already-opened primary DB connection.
        real_connect = s1.sqlite3.connect
        opened = []

        def fail_second_connect(*args, **kwargs):
            if opened:
                raise s1.sqlite3.OperationalError("pack open failed")
            conn = real_connect(*args, **kwargs)
            opened.append(conn)
            return conn

        with mock.patch.object(
            s1.sqlite3, "connect", side_effect=fail_second_connect
        ), self.assertRaises(s1.sqlite3.OperationalError):
            s1.EvidenceStore(self.root / "partial.sqlite3", self.root / "partial-cas")
        self.assertEqual(len(opened), 1)
        with self.assertRaises(s1.sqlite3.ProgrammingError):
            opened[0].execute("SELECT 1")

    def test_snapshot_refuses_symlink_fifo_and_closes_destination_on_backup_error(
        self,
    ) -> None:
        self.ingest(raw=b"snap-data")
        victim = self.root / "victim.sqlite3"
        victim.write_bytes(b"keep-me")

        sym_dest = self.root / "snap-sym.sqlite3"
        os.symlink(victim, sym_dest)
        with self.assertRaises(ValueError):
            self.store.snapshot(sym_dest)
        self.assertEqual(victim.read_bytes(), b"keep-me")

        pack_sym = self.root / "snap-ok.cas-pack.sqlite3"
        os.symlink(victim, pack_sym)
        with self.assertRaises(ValueError):
            self.store.snapshot(self.root / "snap-ok.sqlite3")
        self.assertEqual(victim.read_bytes(), b"keep-me")
        pack_sym.unlink()

        if hasattr(os, "mkfifo"):
            fifo_dest = self.root / "snap-fifo.sqlite3"
            os.mkfifo(fifo_dest)
            with self.assertRaises(ValueError):
                self.store.snapshot(fifo_dest)

        # Simulated backup() failure must close destination_db in finally.
        dest_conns = []
        real_connect = s1.sqlite3.connect

        def capture_connect(*args, **kwargs):
            conn = real_connect(*args, **kwargs)
            dest_conns.append(conn)
            return conn

        class FakePackDB:
            def backup(self, dest):
                raise RuntimeError("backup boom")

        original_pack_db = self.store.pack_db
        self.store.pack_db = FakePackDB()  # type: ignore[assignment]
        try:
            with mock.patch.object(
                s1.sqlite3, "connect", side_effect=capture_connect
            ), self.assertRaisesRegex(RuntimeError, "backup boom"):
                self.store.snapshot(self.root / "snap-fail.sqlite3")
        finally:
            self.store.pack_db = original_pack_db
        self.assertEqual(len(dest_conns), 1)
        with self.assertRaises(s1.sqlite3.ProgrammingError):
            dest_conns[0].execute("SELECT 1")

    def test_search_limit_and_format_age_numeric_guards(self) -> None:
        self.ingest(raw=b"needle", locator="n#1")
        for bad_limit in (True, False, 0, -1, -100, 1.5, "5"):
            with self.subTest(limit=bad_limit), self.assertRaises(ValueError):
                self.store.search("needle", limit=bad_limit)  # type: ignore[arg-type]
        self.assertEqual(len(self.store.search("needle", limit=1)), 1)

        for bad_age in (
            True,
            False,
            float("nan"),
            float("inf"),
            float("-inf"),
            "30",
            None,
        ):
            with self.subTest(seconds=bad_age), self.assertRaises(ValueError):
                s1.format_age(bad_age)  # type: ignore[arg-type]
        huge_age = s1.format_age(10**400)
        self.assertTrue(huge_age.endswith("h"))
        self.assertEqual(s1.format_age(65.9), "1m")

    def test_safe_home_expand_user_and_unset_home_import_and_cli(self) -> None:
        abs_prefix = os.path.join(os.sep, "valid-home")
        bad_homes = [
            None,
            "",
            "   ",
            f" {abs_prefix}",
            f"{abs_prefix} ",
            "relative/home",
            "~",
            f"{abs_prefix}\x00bad",
            f"{abs_prefix}\nbad",
            f"{abs_prefix}\u202ebad",
            f"{abs_prefix}\ud800bad",
        ]
        for bad in bad_homes:
            with self.subTest(home=bad):
                env = {} if bad is None else {"HOME": bad}
                with mock.patch.object(s1.os, "environ", env):
                    with self.assertRaises(ValueError):
                        s1._safe_home()
                    with self.assertRaises(ValueError):
                        s1._expand_user_path("~/sub")

        bad_paths = [
            "",
            "   ",
            " lead",
            "trail ",
            "a\x00b",
            "a\x1fb",
            "a\u202eb",
            "a\ud800b",
            "~otheruser/file",
            "~//etc/passwd",
            "~/\\etc/passwd",
        ]
        for bad_path in bad_paths:
            with self.subTest(path=bad_path), self.assertRaises(ValueError):
                s1._expand_user_path(bad_path)

        # Importing with HOME unset must succeed, default CLI fails cleanly without pwd fallback,
        # and explicit --db/--cas works cleanly with HOME unset.
        bin_dir = str(Path(__file__).resolve().parent.parent / "bin")
        script_path = str(Path(__file__).resolve().parent.parent / "bin" / "s1_evidence.py")
        clean_env = dict(os.environ)
        clean_env.pop("HOME", None)
        import_code = (
            f"import sys; sys.path.insert(0, {bin_dir!r}); import s1_evidence as s1; "
            "assert s1.DEFAULT_DB is None and s1.DEFAULT_CAS is None and s1.DEFAULT_PACK is None; "
            "print('IMPORT_OK')"
        )
        import_check = subprocess.run(
            [sys.executable, "-c", import_code],
            env=clean_env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(import_check.returncode, 0, import_check.stderr)
        self.assertIn("IMPORT_OK", import_check.stdout)

        default_cli = subprocess.run(
            [sys.executable, script_path, "stats"],
            env=clean_env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(default_cli.returncode, 1)
        self.assertIn("HOME", default_cli.stderr)

        explicit_cli = subprocess.run(
            [
                sys.executable,
                script_path,
                "--db",
                str(self.root / "cli.sqlite3"),
                "--cas",
                str(self.root / "cli-cas"),
                "stats",
            ],
            env=clean_env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(explicit_cli.returncode, 0, explicit_cli.stderr)
        self.assertEqual(json.loads(explicit_cli.stdout)["events"], 0)

    def test_main_keyboard_interrupt_sanitized_stderr_allow_nan_and_close(self) -> None:
        db = self.root / "main.sqlite3"
        cas = self.root / "main-cas"
        args = ["--db", str(db), "--cas", str(cas), "stats"]

        # KeyboardInterrupt -> 130 and store.close() still runs.
        closed = []
        original_close = s1.EvidenceStore.close

        def track_close(self_store):
            closed.append(True)
            original_close(self_store)

        with mock.patch.object(
            s1.EvidenceStore, "close", track_close
        ), mock.patch.object(s1.EvidenceStore, "stats", side_effect=KeyboardInterrupt):
            rc = s1.main(args)
        self.assertEqual(rc, 130)
        self.assertTrue(closed)

        # Sanitized stderr strips Cc/Cf/Cs/Zl/Zp and URL userinfo/query/fragment.
        closed.clear()
        leaky_msg = (
            "boom\x1b\n\r\u202e\ud800\u2028\u2029 "
            "https://alice:s3cr3t@example.com:8443/api?token=xyz#frag"
        )
        err_buf = io.StringIO()
        with mock.patch.object(
            s1.EvidenceStore, "close", track_close
        ), mock.patch.object(
            s1.EvidenceStore, "stats", side_effect=RuntimeError(leaky_msg)
        ), redirect_stderr(err_buf):
            rc = s1.main(args)
        self.assertEqual(rc, 1)
        self.assertTrue(closed)
        stderr_out = err_buf.getvalue().rstrip("\n")
        self.assertNotIn("alice", stderr_out)
        self.assertNotIn("s3cr3t", stderr_out)
        self.assertNotIn("token=xyz", stderr_out)
        self.assertNotIn("#frag", stderr_out)
        self.assertNotIn("\x1b", stderr_out)
        self.assertNotIn("\u202e", stderr_out)
        self.assertNotIn("\ud800", stderr_out)
        self.assertNotIn("\u2028", stderr_out)
        self.assertNotIn("\u2029", stderr_out)
        self.assertIn("https://example.com:8443/api", stderr_out)

        # allow_nan=False rejects NaN values in JSON output and closes store.
        closed.clear()
        out_buf = io.StringIO()
        err_buf = io.StringIO()
        with mock.patch.object(
            s1.EvidenceStore, "close", track_close
        ), mock.patch.object(
            s1.EvidenceStore, "stats", return_value={"bad": float("nan")}
        ), redirect_stdout(out_buf), redirect_stderr(err_buf):
            rc = s1.main(args)
        self.assertEqual(rc, 1)
        self.assertTrue(closed)
        self.assertEqual(out_buf.getvalue(), "")
        self.assertIn("not JSON compliant", err_buf.getvalue())

        # RecursionError / OverflowError are caught cleanly.
        for exc_cls in (OverflowError, RecursionError):
            with self.subTest(exc=exc_cls.__name__):
                err_buf = io.StringIO()
                with mock.patch.object(
                    s1.EvidenceStore, "stats", side_effect=exc_cls("too deep")
                ), redirect_stderr(err_buf):
                    rc = s1.main(args)
                self.assertEqual(rc, 1)
                self.assertIn("too deep", err_buf.getvalue())

    def test_snapshot_rejects_cross_aliases_hardlinks_and_preserves_existing_on_failure(
        self,
    ) -> None:
        self.ingest(raw=b"snap-guard-data")
        pack_ino_before = os.lstat(self.store.pack_path).st_ino
        db_ino_before = os.lstat(self.store.path).st_ino

        def tables(conn) -> list[str]:
            return [
                r[0]
                for r in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table' ORDER BY name"
                )
            ]

        pack_tables_before = tables(self.store.pack_db)
        db_tables_before = tables(self.store.db)

        # Committed snapshot(self.store.path) and snapshot(self.store.pack_path) fail without touching live DBs.
        for bad_dest in (self.store.path, self.store.pack_path):
            with self.subTest(dest=bad_dest), self.assertRaises(ValueError):
                self.store.snapshot(bad_dest)
        self.assertEqual(os.lstat(self.store.pack_path).st_ino, pack_ino_before)
        self.assertEqual(tables(self.store.pack_db), pack_tables_before)
        self.assertEqual(os.lstat(self.store.path).st_ino, db_ino_before)
        self.assertEqual(tables(self.store.db), db_tables_before)

        # Uncommitted write + snapshot(st.pack_path) raises ValueError and leaves pack.sqlite3 intact.
        self.store.db.execute(
            "INSERT OR REPLACE INTO s1_meta (key, value) VALUES ('probe', 'uncommitted')"
        )
        try:
            with self.assertRaises(ValueError):
                self.store.snapshot(self.store.pack_path)
            self.assertEqual(os.lstat(self.store.pack_path).st_ino, pack_ino_before)
            self.assertEqual(tables(self.store.pack_db), pack_tables_before)
        finally:
            self.store.db.rollback()

        # Cross-aliased names: ev.cas-pack.sqlite3 + ev.sqlite3 must be rejected with both DBs untouched.
        cross_db = self.root / "ev.cas-pack.sqlite3"
        cross_pack = self.root / "ev.sqlite3"
        cross_store = s1.EvidenceStore(cross_db, self.root / "cross-cas", cross_pack)
        try:
            cross_store.put_event(
                producer="claude-code",
                source_uri="file:///cross.jsonl",
                source_locator="0#0",
                raw=b"cross-payload",
                ts_utc="2026-08-23T20:00:00Z",
                role="user",
                origin="human",
            )
            cross_db_ino = os.lstat(cross_db).st_ino
            cross_pack_ino = os.lstat(cross_pack).st_ino
            cross_db_tables = tables(cross_store.db)
            cross_pack_tables = tables(cross_store.pack_db)
            with self.assertRaises(ValueError):
                cross_store.snapshot(cross_pack)
            self.assertEqual(os.lstat(cross_db).st_ino, cross_db_ino)
            self.assertEqual(os.lstat(cross_pack).st_ino, cross_pack_ino)
            self.assertEqual(tables(cross_store.db), cross_db_tables)
            self.assertEqual(tables(cross_store.pack_db), cross_pack_tables)
        finally:
            cross_store.close()

        # pack_target colliding with self.pack_path when target itself differs.
        named_pack = self.root / "bar.cas-pack.sqlite3"
        named_store = s1.EvidenceStore(
            self.root / "bar-main.sqlite3", self.root / "bar-cas", named_pack
        )
        try:
            with self.assertRaises(ValueError):
                named_store.snapshot(self.root / "bar.sqlite3")
        finally:
            named_store.close()

        # Hardlinks to live DB and pack DB are rejected without altering either.
        hard_db = self.root / "hard-db.sqlite3"
        hard_pack = self.root / "hard-pack.sqlite3"
        os.link(self.store.path, hard_db)
        os.link(self.store.pack_path, hard_pack)
        with self.assertRaises(ValueError):
            self.store.snapshot(hard_db)
        with self.assertRaises(ValueError):
            self.store.snapshot(hard_pack)
        hard_pack_side = self.root / "hard-side.cas-pack.sqlite3"
        os.link(self.store.pack_path, hard_pack_side)
        with self.assertRaises(ValueError):
            self.store.snapshot(self.root / "hard-side.sqlite3")
        self.assertEqual(os.lstat(self.store.path).st_ino, db_ino_before)
        self.assertEqual(os.lstat(self.store.pack_path).st_ino, pack_ino_before)

        # Symlinked snapshot parent directory is rejected.
        real_dir = self.root / "real-snap-dir"
        real_dir.mkdir()
        sym_dir = self.root / "sym-snap-dir"
        os.symlink(real_dir, sym_dir)
        with self.assertRaises(ValueError):
            self.store.snapshot(sym_dir / "snap.sqlite3")
        self.assertEqual(list(real_dir.iterdir()), [])

        # Existing snapshot files are preserved on uncommitted VACUUM failure and atomically replaced on success.
        snap_dest = self.root / "existing-snap.sqlite3"
        snap_pack = self.root / "existing-snap.cas-pack.sqlite3"
        self.store.snapshot(snap_dest)
        self.assertEqual(stat.S_IMODE(os.lstat(snap_dest).st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(os.lstat(snap_pack).st_mode), 0o600)
        old_snap_ino = os.lstat(snap_dest).st_ino
        old_pack_ino = os.lstat(snap_pack).st_ino
        self.store.db.execute(
            "INSERT OR REPLACE INTO s1_meta (key, value) VALUES ('probe', 'fail-vacuum')"
        )
        try:
            with self.assertRaises(s1.sqlite3.OperationalError):
                self.store.snapshot(snap_dest)
            self.assertEqual(os.lstat(snap_dest).st_ino, old_snap_ino)
            self.assertEqual(os.lstat(snap_pack).st_ino, old_pack_ino)
        finally:
            self.store.db.rollback()

        self.ingest(raw=b"snap-second-event", locator="1:18#1")
        self.store.snapshot(snap_dest)
        self.assertEqual(stat.S_IMODE(os.lstat(snap_dest).st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(os.lstat(snap_pack).st_mode), 0o600)
        restored = s1.EvidenceStore(snap_dest, self.root / "cas", snap_pack)
        try:
            report = restored.verify()
            self.assertTrue(report["healthy"], report)
            self.assertEqual(report["events"], 2)
        finally:
            restored.close()
        self.assertEqual(
            [p.name for p in self.root.glob(".s1-snapshot-*.tmp")], []
        )

    def test_get_bytes_prefix_and_verify_sample_strict_int_guards(self) -> None:
        event_id, _ = self.ingest(raw=b"hello-prefix")
        digest = self.store.get_event(event_id)["raw_sha256"]
        for bad_max in (True, False, -1, 1.5, "1", None):
            with self.subTest(max_bytes=bad_max), self.assertRaises(ValueError):
                self.store.get_bytes_prefix(digest, bad_max)
        with self.assertRaises(ValueError):
            self.store.get_bytes_prefix("not-a-digest", 0)
        self.assertEqual(self.store.get_bytes_prefix(digest, 0), b"")
        self.assertEqual(self.store.get_bytes_prefix(digest, 5), b"hello")

        for bad_sample in (True, False, -1, 1.5, "5"):
            with self.subTest(sample=bad_sample), self.assertRaises(ValueError):
                self.store.verify(sample=bad_sample)
        self.assertTrue(self.store.verify(sample=0)["healthy"])
        self.assertTrue(self.store.verify(sample=1)["healthy"])

    def test_sanitize_error_ansi_whitespace_and_non_rfc_urls(self) -> None:
        self.assertEqual(
            s1._sanitize_error("a\nb\x1b[31mc https://u:pw@ex.com/p?t=1#f"),
            "a bc https://ex.com/p",
        )
        self.assertEqual(
            s1._sanitize_error(" \t\r\nerr\x1b]0;title\x07\x1b]8;;https://evil.test\x1b\\ok\r\n "),
            "errok",
        )
        cases = {
            "https://u:p/w@ex.com/p?t=1#f": "https://ex.com/p",
            "https://u:123/a/b@ex.com/p?t=1#f": "https://ex.com/p",
            "https://u:p@ss/w@ex.com/p?t=1#f": "https://ex.com/p",
            "https://u:p/w@ex.com:8443/p/@alice/r?t=1#f": "https://ex.com:8443/p/@alice/r",
            "https://ex.com/@alice/r?t=1#f": "https://ex.com/@alice/r",
            "https://localhost:8080/@alice/r?t=1#f": "https://localhost:8080/@alice/r",
            "https://ex.com:8443/users/bob@company.com?t=1#f": "https://ex.com:8443/users/bob@company.com",
        }
        for raw, expected in cases.items():
            with self.subTest(url=raw):
                self.assertEqual(s1._sanitize_error(raw), expected)

    def test_close_isolates_db_pack_db_and_zstd_errors(self) -> None:
        closed_calls = []

        class FailingResource:
            def __init__(self, name: str, err: BaseException | None = None) -> None:
                self.name = name
                self.err = err

            def close(self) -> None:
                closed_calls.append(self.name)
                if self.err is not None:
                    raise self.err

        store = s1.EvidenceStore(self.root / "iso.sqlite3", self.root / "iso-cas")
        real_db = store.db
        real_pack = store.pack_db
        store.db = FailingResource("db", RuntimeError("db close boom"))
        store.pack_db = FailingResource("pack_db", RuntimeError("pack close boom"))
        store._zstd = FailingResource("zstd")
        try:
            with self.assertRaisesRegex(RuntimeError, "db close boom"):
                store.close()
        finally:
            store.db = real_db
            store.pack_db = real_pack
            store._zstd = None
            store.close()
        self.assertEqual(closed_calls, ["db", "pack_db", "zstd"])


if __name__ == "__main__":
    unittest.main()
