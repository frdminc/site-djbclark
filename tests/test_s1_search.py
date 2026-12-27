#!/usr/bin/env python3
"""Tests for S1 retrieval: fts, trigram, neighbours, and incremental indexing."""

from __future__ import annotations

import argparse
import contextlib
import io
import json
import random
import signal
import sqlite3
import string
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "bin"))

import s1_evidence as s1
import s1_search as search


class SearchTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        root = Path(self._tmp.name)
        self.store = s1.EvidenceStore(root / "s1.sqlite3", root / "cas")
        self.index = search.SearchIndex(self.store)

    def tearDown(self) -> None:
        self.store.close()
        self._tmp.cleanup()

    def add(
        self,
        text: str,
        *,
        locator: str | None = None,
        seq: int | None = None,
        conversation: str | None = None,
        json_payload: bool = True,
        **kw,
    ):
        raw = json.dumps({"content": text}).encode() if json_payload else text.encode()
        n = seq if seq is not None else self.store.stats()["events"]
        params = {
            "producer": "claude-code",
            "source_uri": "file:///t.jsonl",
            "source_locator": locator or f"l{n}#{n}",
            "raw": raw,
            "ts_utc": f"2026-08-23T20:00:{n:02d}Z",
            "role": "user",
            "origin": "human",
            "source_seq": n,
        }
        params.update(kw)
        eid, _ = self.store.put_event(**params)
        if conversation:
            self.store.assign_conversation(eid, conversation)
        return eid


class TestProjection(SearchTestCase):
    def test_json_is_flattened_to_values(self) -> None:
        body = search.project(
            json.dumps({"role": "user", "content": "needle here"}).encode()
        )
        self.assertIn("needle here", body)
        self.assertNotIn("content", body, "JSON keys should not be indexed as content")

    def test_non_json_falls_back_to_text(self) -> None:
        self.assertIn("plain text", search.project(b"plain text payload"))

    def test_projection_is_bounded(self) -> None:
        body = search.project(json.dumps({"c": "x" * 50000}).encode())
        self.assertLessEqual(len(body), search.PROJECTION_CHARS)

    def test_noncharacters_become_replacement_character(self) -> None:
        body = search.project(json.dumps({"c": "a￾b￿c"}).encode())
        self.assertEqual(body, "a�b�c")

    def test_malformed_payload_does_not_raise(self) -> None:
        self.assertIsInstance(search.project(b"\xff\xfe not json"), str)


class TestIndexing(SearchTestCase):
    def test_indexes_pending_events(self) -> None:
        self.add("alpha")
        self.add("beta")
        self.assertEqual(self.index.pending(), 2)
        r = self.index.build()
        self.assertEqual(r["indexed"], 2)
        self.assertEqual(self.index.pending(), 0)

    def test_is_incremental_and_resumable(self) -> None:
        self.add("first")
        self.index.build()
        self.add("second")
        r = self.index.build()
        self.assertEqual(r["indexed"], 1, "only the new event should be indexed")

    def test_limit_leaves_remainder_pending(self) -> None:
        for i in range(5):
            self.add(f"item{i}")
        r = self.index.build(limit=2, pace_ms=0)
        self.assertEqual(r["indexed"], 2)
        self.assertEqual(r["remaining"], 3)

    def test_missing_cas_object_is_counted_not_fatal(self) -> None:
        eid = self.add("vanishing")
        digest = self.store.get_event(eid)["raw_sha256"]
        self.store.pack_db.execute(
            "DELETE FROM obj WHERE sha=?", (bytes.fromhex(digest),)
        )
        self.store.pack_db.commit()
        r = self.index.build(pace_ms=0)
        self.assertEqual(r["cas_missing"], 1)
        self.assertEqual(r["indexed"], 0)

    def test_build_streams_small_batches_and_paces(self) -> None:
        for i in range(5):
            self.add(f"batch{i}")
        sleeps: list[float] = []

        def record_sleep(seconds: float) -> None:
            sleeps.append(seconds)

        with mock.patch.object(search.time, "sleep", side_effect=record_sleep):
            r = self.index.build(
                progress=2, fetch_batch=2, pace_ms=25,
            )
        self.assertEqual(r["indexed"], 5)
        self.assertEqual(r["remaining"], 0)
        # Commits after the 2nd and 4th indexed events each sleep; the final
        # commit after the loop does not.
        self.assertEqual(sleeps, [0.025, 0.025])

    def test_missing_cas_does_not_block_later_pending(self) -> None:
        gone = self.add("gone")
        self.add("keptneedle")
        digest = self.store.get_event(gone)["raw_sha256"]
        self.store.pack_db.execute(
            "DELETE FROM obj WHERE sha=?", (bytes.fromhex(digest),)
        )
        self.store.pack_db.commit()
        r = self.index.build(fetch_batch=1, progress=1, pace_ms=0)
        self.assertEqual(r["cas_missing"], 1)
        self.assertEqual(r["indexed"], 1)
        hits = self.index.search("keptneedle", mode="fts")
        self.assertEqual(len(hits), 1)

    def test_low_resource_pragmas_shrink_cache(self) -> None:
        search._apply_low_resource_pragmas(self.store.db)
        cache = self.store.db.execute("PRAGMA cache_size").fetchone()[0]
        mmap = self.store.db.execute("PRAGMA mmap_size").fetchone()[0]
        self.assertEqual(cache, -search._LOW_CACHE_KIB)
        self.assertEqual(mmap, 0)


class TestSearchModes(SearchTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.add("the quick brown fox jumps")
        self.add("deploy_ops_release.py handles memory sync")
        self.add("completely unrelated content")
        self.index.build()

    def test_fts_finds_words(self) -> None:
        hits = self.index.search("brown", mode="fts")
        self.assertEqual(len(hits), 1)

    def test_fts_finds_phrases(self) -> None:
        self.assertEqual(len(self.index.search('"memory sync"', mode="fts")), 1)

    def test_trigram_finds_substring_inside_a_token(self) -> None:
        # 'ops_release' sits inside a filename; word tokenisers miss it
        hits = self.index.search("ops_release", mode="trigram")
        self.assertGreaterEqual(len(hits), 1)

    def test_trigram_handles_punctuation_without_syntax_error(self) -> None:
        self.index.search("deploy_ops_release.py", mode="trigram")  # must not raise

    def test_exact_mode_still_scans_bytes(self) -> None:
        self.assertEqual(len(self.index.search("brown", mode="exact")), 1)

    def test_no_match_returns_empty(self) -> None:
        self.assertEqual(self.index.search("zzzznotpresent", mode="fts"), [])

    def test_bad_mode_rejected(self) -> None:
        with self.assertRaises(ValueError):
            self.index.search("x", mode="semantic")

    def test_limit_is_honoured(self) -> None:
        for i in range(10):
            self.add(f"repeated needle {i}", locator=f"extra{i}", seq=100 + i)
        self.index.build()
        self.assertEqual(len(self.index.search("needle", mode="fts", limit=3)), 3)


class TestTrigramLiterals(SearchTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.add("deploy ops_release now")
        self.add("deploy opsXrelease now")
        self.add("save 50% today")
        self.add("save 50x today")
        self.add("au café noir")
        self.add("AU CAFÉ NOIR")
        self.add("plain cafe here")
        self.index.build()

    def bodies(self, query: str) -> set[str]:
        return {
            json.loads(self.store.raw_for(r["event_id"]))["content"]
            for r in self.index.search(query, mode="trigram")
        }

    def test_underscore_is_literal(self) -> None:
        self.assertEqual(self.bodies("ops_rel"), {"deploy ops_release now"})

    def test_percent_is_literal(self) -> None:
        self.assertEqual(self.bodies("50%"), {"save 50% today"})

    def test_non_ascii_case_folds(self) -> None:
        both = {"au café noir", "AU CAFÉ NOIR"}
        self.assertEqual(self.bodies("CAFÉ"), both)
        self.assertEqual(self.bodies("café"), both)
        self.assertEqual(self.bodies("Café N"), both)

    def test_ascii_case_folds(self) -> None:
        self.assertEqual(self.bodies("OPS_RELEASE"), {"deploy ops_release now"})

    def test_short_queries_find_nothing(self) -> None:
        for query in ("", "a", "50", "%%", "__"):
            self.assertEqual(self.index.search(query, mode="trigram"), [], query)

    def test_snippet_present(self) -> None:
        hits = self.index.search("ops_release", mode="trigram")
        self.assertIn("[", hits[0]["snip"])


class TestExternalContent(SearchTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.ids = [
            self.add("original wording alpha"),
            self.add("original wording beta"),
        ]
        self.index.build()

    def test_fresh_store_is_current_layout_and_consistent(self) -> None:
        st = self.index.stats(check=True)
        self.assertEqual(st["search_layout"], search.SEARCH_LAYOUT)
        self.assertEqual(st["text_rows"], 2)
        self.assertTrue(st["healthy"], st)

    def test_reindex_replaces_text_and_index_entries(self) -> None:
        with (
            mock.patch.object(search, "INDEX_VERSION", search.INDEX_VERSION + 1),
            mock.patch.object(
                search, "project", lambda payload: "rewritten zebra " + payload.decode()
            ),
        ):
            self.assertEqual(self.index.pending(), 2)
            self.assertEqual(self.index.build()["indexed"], 2)
            self.assertEqual(
                self.index.stats(check=True)["integrity_check"],
                {"event_fts": "ok", "event_trigram": "ok"},
            )
        self.assertEqual(self.index.stats()["text_rows"], 2)
        self.assertEqual(len(self.index.search("zebra", mode="fts")), 2)
        self.assertEqual(len(self.index.search("rewritten zeb", mode="trigram")), 2)
        # A second re-index drops every earlier word; any hit on one would be
        # a stale index entry that the 'delete' command failed to remove.
        with (
            mock.patch.object(search, "INDEX_VERSION", search.INDEX_VERSION + 2),
            mock.patch.object(search, "project", lambda payload: "only giraffe"),
        ):
            self.index.build()
            self.assertEqual(self.index.search("zebra", mode="fts"), [])
            self.assertEqual(self.index.search("wording", mode="fts"), [])
            self.assertEqual(self.index.search("ebra", mode="trigram"), [])
            self.assertEqual(len(self.index.search("giraffe", mode="fts")), 2)
            self.assertTrue(self.index.stats(check=True)["healthy"])

    def test_check_detects_text_changed_behind_the_index(self) -> None:
        self.store.db.execute(
            "UPDATE event_text SET body='something else' WHERE event_id=?",
            (self.ids[0],),
        )
        self.store.db.commit()
        st = self.index.stats(check=True)
        self.assertFalse(st["healthy"])
        self.assertNotEqual(st["integrity_check"]["event_fts"], "ok")


OLD_LAYOUT_DDL = """
CREATE VIRTUAL TABLE event_fts USING fts5(event_id UNINDEXED, body, tokenize='unicode61');
CREATE VIRTUAL TABLE event_trigram USING fts5(event_id UNINDEXED, body, tokenize='trigram');
CREATE TABLE search_indexed (
  event_id   TEXT PRIMARY KEY REFERENCES event(event_id) ON DELETE CASCADE,
  indexed_at TEXT NOT NULL,
  version    INTEGER NOT NULL
);
"""


class TestMigration(unittest.TestCase):
    """A layout-1 store, written the way the old build() wrote it."""

    TEXTS = (
        "the quick brown fox",
        "deploy_ops_release.py syncs memory",
        "AU CAFÉ NOIR",
        "unrelated words here",
        "odd￿byte",
    )

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        root = Path(self._tmp.name)
        self.db_path, self.cas = root / "s1.sqlite3", root / "cas"
        self.store = s1.EvidenceStore(self.db_path, self.cas)
        self.store.db.executescript(OLD_LAYOUT_DDL)
        self.ids = []
        for n, text in enumerate(self.TEXTS):
            eid, _ = self.store.put_event(
                producer="claude-code",
                source_uri="file:///t.jsonl",
                source_locator=f"l{n}",
                raw=json.dumps({"content": text}).encode(),
                ts_utc=f"2026-08-23T20:00:{n:02d}Z",
                role="user",
                origin="human",
                source_seq=n,
            )
            self.ids.append(eid)
            # The old project() kept U+FFFF; reproduce what it stored.
            body = search._project(self.store.raw_for(eid))
            for table in ("event_fts", "event_trigram"):
                self.store.db.execute(
                    f"INSERT INTO {table} (event_id, body) VALUES (?,?)", (eid, body)
                )
            self.store.db.execute(
                "INSERT INTO search_indexed VALUES (?,?,1)", (eid, s1.now_iso())
            )
        self.store.db.commit()

    def tearDown(self) -> None:
        self.store.close()
        self._tmp.cleanup()

    def cli(self, *args: str) -> int:
        with mock.patch("sys.stdout"), mock.patch("sys.stderr"):
            return search.main(
                ["--db", str(self.db_path), "--cas", str(self.cas), *args]
            )

    def test_old_layout_is_refused_not_mixed(self) -> None:
        self.assertEqual(search.store_layout(self.store.db), 1)
        with self.assertRaises(search.LayoutError):
            search.SearchIndex(self.store)
        self.assertIsNotNone(
            self.store.db.execute(
                "SELECT 1 FROM sqlite_master WHERE name='event_fts_content'"
            ).fetchone()
        )
        self.assertIsNone(
            self.store.db.execute(
                "SELECT 1 FROM sqlite_master WHERE name='event_text'"
            ).fetchone()
        )

    def test_migrate_keeps_results_and_is_idempotent(self) -> None:
        r = search.migrate_layout(self.store.db)
        self.assertTrue(r["migrated"])
        self.assertEqual(r["text_rows"], len(self.TEXTS))
        self.assertEqual(r["reset_indexed"], 0)
        self.assertEqual(r["noncharacters_replaced"], 1)
        self.assertEqual(
            self.store.db.execute(
                "SELECT body FROM event_text WHERE event_id=?", (self.ids[4],)
            ).fetchone()[0],
            "odd�byte",
            "migrated text must equal what project() now returns",
        )
        names = {
            row[0] for row in self.store.db.execute("SELECT name FROM sqlite_master")
        }
        self.assertNotIn("event_fts_content", names)
        self.assertNotIn("event_trigram_content", names)
        self.assertFalse(search.migrate_layout(self.store.db)["migrated"])

        index = search.SearchIndex(self.store)
        st = index.stats(check=True)
        self.assertTrue(st["healthy"], st)
        self.assertEqual((st["indexed"], st["pending"], st["text_rows"]), (5, 0, 5))
        self.assertEqual(
            [r["event_id"] for r in index.search("brown", mode="fts")], [self.ids[0]]
        )
        self.assertEqual(
            [r["event_id"] for r in index.search("ops_rel", mode="trigram")],
            [self.ids[1]],
        )
        self.assertEqual(
            [r["event_id"] for r in index.search("café", mode="trigram")], [self.ids[2]]
        )
        # New events after the migration go through the new write path.
        self.store.put_event(
            producer="claude-code",
            source_uri="file:///t.jsonl",
            source_locator="l9",
            raw=json.dumps({"content": "fresh brown bear"}).encode(),
            ts_utc="2026-08-23T20:00:09Z",
            role="user",
            origin="human",
            source_seq=9,
        )
        self.assertEqual(index.build()["indexed"], 1)
        self.assertEqual(len(index.search("brown", mode="fts")), 2)
        self.assertTrue(index.stats(check=True)["healthy"])

    def test_damaged_old_index_needs_explicit_opt_in(self) -> None:
        # Make the old trigram index disagree with its own content table.
        self.store.db.execute(
            "UPDATE event_trigram_content SET c1='tampered' WHERE id=1"
        )
        self.store.db.commit()
        with self.assertRaisesRegex(search.LayoutError, "--ignore-old-index-errors"):
            search.migrate_layout(self.store.db)
        self.assertEqual(search.store_layout(self.store.db), 1)
        r = search.migrate_layout(self.store.db, ignore_old_index_errors=True)
        self.assertEqual(len(r["ignored_old_index_errors"]), 1)
        self.assertIn("event_trigram", r["ignored_old_index_errors"][0])
        # event_text comes from event_fts_content, which was not touched.
        index = search.SearchIndex(self.store)
        self.assertTrue(index.stats(check=True)["healthy"])
        self.assertEqual(len(index.search("quick brown", mode="trigram")), 1)

    def test_only_old_index_errors_are_tolerable(self) -> None:
        ok = search._OLD_INDEX_ERROR.fullmatch
        self.assertTrue(ok('fts5: checksum mismatch for table "event_fts"'))
        self.assertTrue(ok("malformed inside FTS5 table main.event_trigram"))
        self.assertTrue(ok("malformed inverted index for FTS5 table main.event_fts"))
        self.assertFalse(ok("row 7 missing from index event_ts_idx"))
        self.assertFalse(ok('fts5: checksum mismatch for table "other_fts"'))
        self.assertFalse(ok("malformed inside FTS5 table main.event_fts_extra"))

    def test_cli_refuses_while_another_connection_is_open(self) -> None:
        self.assertTrue(search.other_writer_files(self.db_path), "WAL file expected")
        self.assertEqual(self.cli("migrate"), 2)
        self.assertEqual(search.store_layout(self.store.db), 1)

    def test_cli_migrate_then_vacuum(self) -> None:
        self.store.close()
        self.assertEqual(search.other_writer_files(self.db_path), [])
        self.assertEqual(self.cli("migrate"), 0)
        self.assertEqual(self.cli("migrate"), 0)
        self.assertEqual(self.cli("stats", "--check"), 0)
        into = Path(self._tmp.name) / "compact.sqlite3"
        self.assertEqual(self.cli("vacuum", "--into", str(into)), 0)
        self.assertEqual(self.cli("vacuum", "--into", str(into)), 2, "never overwrites")
        self.assertEqual(self.cli("vacuum"), 0)
        self.store = s1.EvidenceStore(into, self.cas)
        self.assertEqual(search.store_layout(self.store.db), search.SEARCH_LAYOUT)
        self.assertEqual(
            len(search.SearchIndex(self.store).search("quick", mode="fts")), 1
        )


class TestNeighbours(SearchTestCase):
    def test_returns_surrounding_turns_in_order(self) -> None:
        ids = [self.add(f"turn {i}", seq=i, conversation="conv-1") for i in range(7)]
        rows = self.index.neighbours(ids[3], window=2)
        self.assertEqual([r["event_id"] for r in rows], ids[1:6])

    def test_window_clamps_at_conversation_start(self) -> None:
        ids = [self.add(f"turn {i}", seq=i, conversation="conv-2") for i in range(4)]
        rows = self.index.neighbours(ids[0], window=3)
        self.assertEqual(rows[0]["event_id"], ids[0])
        self.assertLessEqual(len(rows), 4)

    def test_falls_back_to_session_when_unassigned(self) -> None:
        a = self.add("lonely one", seq=0, producer_session_id="sess-x")
        self.add("lonely two", seq=1, producer_session_id="sess-x")
        rows = self.index.neighbours(a, window=2)
        self.assertGreaterEqual(len(rows), 2, "should fall back to the session")

    def test_unknown_event_raises(self) -> None:
        with self.assertRaises(KeyError):
            self.index.neighbours("nope")

    def test_accepts_the_short_id_search_prints(self) -> None:
        ids = [self.add(f"turn {i}", seq=i, conversation="conv-3") for i in range(3)]
        rows = self.index.neighbours(ids[1][:14], window=1)
        self.assertEqual([r["event_id"] for r in rows], ids[0:3])

    def test_ambiguous_prefix_raises(self) -> None:
        self.add("one", seq=0, conversation="conv-4")
        self.add("two", seq=1, conversation="conv-4")
        with self.assertRaises(KeyError):
            self.index.neighbours("")


class TestStats(SearchTestCase):
    def test_stats_track_progress(self) -> None:
        self.add("one")
        self.add("two")
        self.index.build(limit=1)
        st = self.index.stats()
        self.assertEqual(st["events"], 2)
        self.assertEqual(st["indexed"], 1)
        self.assertEqual(st["pending"], 1)


class TestCompressedLayout(SearchTestCase):
    def add_corpus(self) -> tuple[str, str]:
        rng = random.Random(481516)
        noisy = "".join(rng.choice(string.ascii_letters + string.digits + "!?@#$%^&*()")
                        for _ in range(64))
        tiny_id = self.add("ok", locator="tiny")
        noisy_id = self.add(noisy, locator="noisy", json_payload=False)
        for i in range(140):
            self.add(
                f"common reusable phrase brown fox event {i} "
                "the migration keeps each projected body identical " * 60,
                locator=f"corpus-{i}",
                seq=100 + i,
            )
        self.index.build()
        return tiny_id, noisy_id

    def test_migrate_preserves_hits_snippets_and_dictionary_id(self) -> None:
        tiny_id, noisy_id = self.add_corpus()
        queries = [
            ("brown", "fts"), ('"brown fox"', "fts"), ("common reusable", "fts"),
            ("migration keeps", "fts"), ("usable phrase brown", "trigram"),
            ("brown fox event", "trigram"), ("identical projected", "trigram"),
        ]
        before = {
            (query, mode): [(r["event_id"], r["snip"])
                            for r in self.index.search(query, mode=mode)]
            for query, mode in queries
        }
        migrated = search.migrate_layout3(self.store.db, batch_size=19)
        self.assertTrue(migrated["migrated"], migrated)
        self.assertEqual(search.store_layout(self.store.db), 3)
        dict_id = int(self.store.db.execute(
            "SELECT value FROM s1_meta WHERE key='search_dict_id'"
        ).fetchone()[0])
        dictionary = self.store.db.execute(
            "SELECT dict FROM s1_text_dict WHERE id=?", (dict_id,)
        ).fetchone()
        self.assertIsNotNone(dictionary)
        self.assertGreater(len(dictionary[0]), 0, "fixture should train a real dictionary")
        self.assertEqual(self.store.db.execute(
            "SELECT dict_id FROM event_text_data WHERE event_id=?", (tiny_id,)
        ).fetchone()[0], 0, "short rows are stored raw")
        self.assertEqual(self.store.db.execute(
            "SELECT dict_id FROM event_text_data WHERE event_id=?", (noisy_id,)
        ).fetchone()[0], 0, "incompressible rows are stored raw")

        compressed_index = search.SearchIndex(self.store)
        after = {
            (query, mode): [(r["event_id"], r["snip"])
                            for r in compressed_index.search(query, mode=mode)]
            for query, mode in queries
        }
        self.assertEqual(after, before)
        stats = compressed_index.stats(check=True)
        self.assertTrue(stats["healthy"], stats)
        self.assertEqual(stats["text_check"]["decompression_sample_rows"], 32)

    def test_write_insert_replace_delete_and_resume(self) -> None:
        ids = [self.add(f"resumable token {i} " + "repeatable corpus words " * 5,
                        locator=f"resume-{i}", seq=200 + i) for i in range(7)]
        self.index.build()
        partial = search.migrate_layout3(self.store.db, batch_size=2, max_batches=1)
        self.assertTrue(partial["resumable"], partial)
        self.assertEqual(search.store_layout(self.store.db), 2)
        self.assertEqual(self.store.db.execute(
            "SELECT COUNT(*) FROM event_text_zstage"
        ).fetchone()[0], 2)
        resumed = search.migrate_layout3(self.store.db, batch_size=2)
        self.assertTrue(resumed["migrated"], resumed)

        index = search.SearchIndex(self.store)
        new_id = self.add("inserted zebra content", locator="inserted", seq=300)
        self.assertEqual(index.build()["indexed"], 1)
        self.assertEqual(len(index.search("zebra", mode="fts")), 1)
        with (
            mock.patch.object(search, "INDEX_VERSION", search.INDEX_VERSION + 1),
            mock.patch.object(search, "project", lambda _: "replacement giraffe words"),
        ):
            self.assertEqual(index.build()["indexed"], 8)
        self.assertEqual(index.search("token", mode="fts"), [])
        self.assertEqual(len(index.search("giraffe", mode="fts")), 8)
        self.assertTrue(index._delete_text(ids[0]))
        self.assertFalse(index._delete_text(ids[0]))
        self.assertTrue(index.stats(check=True)["healthy"])
        self.assertEqual(index.search("giraffe", mode="fts")[0]["event_id"] != ids[0], True)
        self.assertNotEqual(new_id, ids[0])

    def test_unregistered_connection_fails_on_view_content(self) -> None:
        self.add("snippet needs decompression", locator="content")
        self.index.build()
        search.migrate_layout3(self.store.db, batch_size=2)
        unregistered = sqlite3.connect(self.store.path)
        try:
            with self.assertRaisesRegex(
                sqlite3.OperationalError, "no such function: s1_unzstd"
            ):
                unregistered.execute("SELECT body FROM event_text LIMIT 1").fetchall()
            # FTS5 masks the missing-view-function detail on this SQLite build;
            # it raises SQL logic error rather than returning an empty/wrong hit.
            with self.assertRaisesRegex(sqlite3.OperationalError, "SQL logic error"):
                unregistered.execute(
                    "SELECT snippet(event_fts,1,'[',']','…',12) FROM event_fts "
                    "WHERE event_fts MATCH 'snippet'"
                ).fetchall()
        finally:
            unregistered.close()

    def test_layout2_is_still_the_automatic_default(self) -> None:
        self.add("layout two stays active")
        self.index.build()
        self.assertEqual(search.store_layout(self.store.db), 2)
        names = {r[0] for r in self.store.db.execute(
            "SELECT name FROM sqlite_master WHERE type IN ('table','view')"
        )}
        self.assertNotIn("event_text_data", names)
        self.assertNotIn("s1_text_dict", names)
        self.assertTrue(self.index.stats(check=True)["healthy"])

    def test_quiet_hours_skips_indexing(self) -> None:
        self.add("event during quiet hours")
        r = self.index.build(check_quiet_hours=True, quiet_hours_start=0, quiet_hours_end=24)
        self.assertEqual(r["indexed"], 0)
        self.assertEqual(r["skipped"], "quiet_hours")
        self.assertEqual(self.index.pending(), 1)

        r = self.index.build(check_quiet_hours=True, quiet_hours_start=1, quiet_hours_end=1)
        self.assertEqual(r["indexed"], 1)
        self.assertEqual(self.index.pending(), 0)


class TestCooperativeDeadline(SearchTestCase):
    def _committed_indexed_count(self) -> int:
        conn = sqlite3.connect(self.store.path)
        try:
            return int(conn.execute("SELECT COUNT(*) FROM search_indexed").fetchone()[0])
        finally:
            conn.close()

    def _parse_closing_json(self, stdout: str) -> dict:
        lines = stdout.splitlines()
        for start in range(len(lines) - 1, -1, -1):
            if lines[start].startswith("{"):
                return json.loads("\n".join(lines[start:]))
        raise AssertionError(f"no JSON object found in stdout: {stdout!r}")

    def test_budget_zero_or_past_skips_before_first_batch(self) -> None:
        for i in range(5):
            self.add(f"pending event {i}")
        for deadline in (10.0, 5.0):
            with (
                mock.patch.object(self.index, "_pending_batch", wraps=self.index._pending_batch) as batch_spy,
                mock.patch.object(self.index, "pending", wraps=self.index.pending) as pending_spy,
            ):
                r = self.index.build(deadline=deadline, clock=lambda: 10.0)
            self.assertEqual(
                r,
                {"indexed": 0, "cas_missing": 0, "remaining": None, "skipped": "deadline"},
            )
            self.assertEqual(batch_spy.call_count, 0)
            self.assertEqual(pending_spy.call_count, 0)
        self.assertEqual(self._committed_indexed_count(), 0)

        # CLI call with --time-budget-seconds 0 exits 0 and reports skipped="deadline".
        self.store.close()
        proc = subprocess.run(
            [
                sys.executable, "-I", str(Path(search.__file__).resolve()),
                "--db", str(self.store.path),
                "--cas", str(self.store.cas_root),
                "index", "--no-quiet-hours", "--time-budget-seconds", "0",
            ],
            capture_output=True, text=True, timeout=30, check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        payload = self._parse_closing_json(proc.stdout)
        self.assertEqual(
            payload,
            {"indexed": 0, "cas_missing": 0, "remaining": None, "skipped": "deadline"},
        )
        # Re-open so tearDown can close cleanly.
        self.store = s1.EvidenceStore(self.store.path, self.store.cas_root)
        self.index = search.SearchIndex(self.store)

    def test_budget_expires_exactly_between_batches(self) -> None:
        for i in range(6):
            self.add(f"batch event {i}")
        now = [0.0]
        sleeps: list[float] = []
        orig_put = self.index._put_text

        def ticking_put(event_id: str, body: str) -> None:
            orig_put(event_id, body)
            now[0] += 1.0

        with (
            mock.patch.object(self.index, "_put_text", side_effect=ticking_put),
            mock.patch.object(self.index, "pending", wraps=self.index.pending) as pending_spy,
        ):
            r1 = self.index.build(
                fetch_batch=2, progress=2, pace_ms=50,
                deadline=2.0, clock=lambda: now[0], sleep=sleeps.append,
            )
        self.assertEqual(
            r1,
            {"indexed": 2, "cas_missing": 0, "remaining": None, "stopped": "deadline"},
        )
        self.assertEqual(sleeps, [])
        self.assertEqual(pending_spy.call_count, 0)
        self.assertEqual(self._committed_indexed_count(), 2)

        r2 = self.index.build(fetch_batch=2, progress=2, pace_ms=0, deadline=None)
        self.assertEqual(r2["indexed"], 4)
        self.assertEqual(r2["remaining"], 0)
        self.assertTrue(self.index.stats(check=True)["healthy"])

    def test_budget_expires_mid_batch_commits_partial_and_skips_next_cas(self) -> None:
        for i in range(6):
            self.add(f"partial event {i}")
        now = [0.0]
        cas_calls = 0
        orig_put = self.index._put_text
        orig_get = self.store.get_bytes_prefix

        def counting_get(digest: str, limit: int) -> bytes:
            nonlocal cas_calls
            cas_calls += 1
            return orig_get(digest, limit)

        def ticking_put(event_id: str, body: str) -> None:
            orig_put(event_id, body)
            now[0] += 1.0

        with (
            mock.patch.object(self.store, "get_bytes_prefix", side_effect=counting_get),
            mock.patch.object(self.index, "_put_text", side_effect=ticking_put),
            mock.patch.object(self.index, "pending", wraps=self.index.pending) as pending_spy,
        ):
            r1 = self.index.build(
                fetch_batch=4, progress=4, pace_ms=0,
                deadline=2.0, clock=lambda: now[0],
            )
        self.assertEqual(
            r1,
            {"indexed": 2, "cas_missing": 0, "remaining": None, "stopped": "deadline"},
        )
        self.assertEqual(cas_calls, 2, "must break before reading event #3 CAS prefix")
        self.assertEqual(pending_spy.call_count, 0)
        self.assertEqual(self._committed_indexed_count(), 2)

        r2 = self.index.build(fetch_batch=4, progress=4, pace_ms=0, deadline=None)
        self.assertEqual(r2["indexed"], 4)
        self.assertEqual(r2["remaining"], 0)
        st = self.index.stats(check=True)
        self.assertEqual((st["indexed"], st["text_rows"]), (6, 6))
        self.assertTrue(st["healthy"])

    def test_budget_expires_before_sleep_finishes(self) -> None:
        for i in range(6):
            self.add(f"sleep guard event {i}")
        now = [0.0]
        sleeps: list[float] = []
        orig_put = self.index._put_text

        def ticking_put(event_id: str, body: str) -> None:
            orig_put(event_id, body)
            now[0] += 1.0

        with mock.patch.object(self.index, "_put_text", side_effect=ticking_put):
            r = self.index.build(
                fetch_batch=2, progress=2, pace_ms=50,
                deadline=2.02, clock=lambda: now[0], sleep=sleeps.append,
            )
        self.assertEqual(
            r,
            {"indexed": 2, "cas_missing": 0, "remaining": None, "stopped": "deadline"},
        )
        self.assertEqual(sleeps, [])

    def test_cas_missing_event_with_stop_and_resume(self) -> None:
        gone = self.add("gone")
        self.add("keep1needle")
        self.add("keep2needle")
        digest = self.store.get_event(gone)["raw_sha256"]
        self.store.pack_db.execute(
            "DELETE FROM obj WHERE sha=?", (bytes.fromhex(digest),)
        )
        self.store.pack_db.commit()

        now = [0.0]
        orig_put = self.index._put_text

        def ticking_put(event_id: str, body: str) -> None:
            orig_put(event_id, body)
            now[0] += 1.0

        with mock.patch.object(self.index, "_put_text", side_effect=ticking_put):
            r1 = self.index.build(
                progress=1, fetch_batch=3, pace_ms=0,
                deadline=1.0, clock=lambda: now[0],
            )
        self.assertEqual(
            r1,
            {"indexed": 1, "cas_missing": 1, "remaining": None, "stopped": "deadline"},
        )

        r2 = self.index.build(progress=1, fetch_batch=3, pace_ms=0, deadline=None)
        self.assertEqual(r2["cas_missing"], 1)
        self.assertEqual(r2["indexed"], 1)
        self.assertEqual(r2["remaining"], 1)
        self.assertEqual(len(self.index.search("keep1needle", mode="fts")), 1)
        self.assertEqual(len(self.index.search("keep2needle", mode="fts")), 1)
        self.assertTrue(self.index.stats(check=True)["healthy"])

    def test_quiet_hours_precedence_with_deadline(self) -> None:
        self.add("quiet one")
        self.add("quiet two")
        # Quiet hours short-circuit before deadline even when budget is 0,
        # skipping pending() when the deadline has already expired.
        with mock.patch.object(self.index, "pending", wraps=self.index.pending) as pending_spy:
            r1 = self.index.build(
                check_quiet_hours=True, quiet_hours_start=0, quiet_hours_end=24,
                deadline=0.0, clock=lambda: 100.0,
            )
        self.assertEqual(r1["indexed"], 0)
        self.assertEqual(r1["skipped"], "quiet_hours")
        self.assertIsNone(r1["remaining"])
        self.assertEqual(pending_spy.call_count, 0)

        # Quiet hours with remaining budget still reports pending().
        r_unexpired = self.index.build(
            check_quiet_hours=True, quiet_hours_start=0, quiet_hours_end=24,
            deadline=100.0, clock=lambda: 0.0,
        )
        self.assertEqual(r_unexpired["indexed"], 0)
        self.assertEqual(r_unexpired["skipped"], "quiet_hours")
        self.assertEqual(r_unexpired["remaining"], 2)

        # Quiet hours starting after commit #1 while budget remains stops as quiet_hours.
        with mock.patch.object(search, "in_quiet_hours", side_effect=[False, True]):
            r2 = self.index.build(
                progress=1, pace_ms=0,
                check_quiet_hours=True,
                deadline=100.0, clock=lambda: 0.0,
            )
        self.assertEqual(r2["indexed"], 1)
        self.assertEqual(r2["stopped"], "quiet_hours")
        self.assertEqual(r2["remaining"], 1)

    def test_quiet_hours_entry_and_stop_skip_pending_when_deadline_expired(self) -> None:
        self.add("qh expired 1")
        self.add("qh expired 2")
        with (
            mock.patch.object(self.index, "_pending_batch", wraps=self.index._pending_batch) as batch_spy,
            mock.patch.object(self.index, "pending", wraps=self.index.pending) as pending_spy,
        ):
            r_entry = self.index.build(
                check_quiet_hours=True, quiet_hours_start=0, quiet_hours_end=24,
                deadline=5.0, clock=lambda: 5.0,
            )
        self.assertEqual(
            r_entry,
            {"indexed": 0, "cas_missing": 0, "remaining": None, "skipped": "quiet_hours"},
        )
        self.assertEqual(batch_spy.call_count, 0)
        self.assertEqual(pending_spy.call_count, 0)

        now = [0.0]
        orig_put = self.index._put_text

        def ticking_put(event_id: str, body: str) -> None:
            orig_put(event_id, body)
            now[0] = 1.0

        with (
            mock.patch.object(self.index, "_put_text", side_effect=ticking_put),
            mock.patch.object(search, "in_quiet_hours", side_effect=[False, True]),
            mock.patch.object(self.index, "pending", wraps=self.index.pending) as pending_spy,
        ):
            r_stop = self.index.build(
                progress=1, pace_ms=0,
                check_quiet_hours=True,
                deadline=1.0, clock=lambda: now[0],
            )
        self.assertEqual(
            r_stop,
            {"indexed": 1, "cas_missing": 0, "remaining": None, "stopped": "quiet_hours"},
        )
        self.assertEqual(pending_spy.call_count, 0)

    def test_stop_check_commits_partial_and_skips_next_cas(self) -> None:
        for i in range(6):
            self.add(f"sigterm unit {i}")
        stop_flag = [False]
        cas_calls = 0
        orig_get = self.store.get_bytes_prefix
        orig_put = self.index._put_text

        def counting_get(digest: str, limit: int) -> bytes:
            nonlocal cas_calls
            cas_calls += 1
            return orig_get(digest, limit)

        def flipping_put(event_id: str, body: str) -> None:
            orig_put(event_id, body)
            if cas_calls == 3:
                stop_flag[0] = True

        with (
            mock.patch.object(self.store, "get_bytes_prefix", side_effect=counting_get),
            mock.patch.object(self.index, "_put_text", side_effect=flipping_put),
            mock.patch.object(self.index, "pending", wraps=self.index.pending) as pending_spy,
        ):
            r1 = self.index.build(
                fetch_batch=6, progress=10, pace_ms=0,
                stop_check=lambda: stop_flag[0],
            )
        self.assertEqual(
            r1,
            {"indexed": 3, "cas_missing": 0, "remaining": None, "stopped": "sigterm"},
        )
        self.assertEqual(cas_calls, 3, "event #4 CAS must not be read after stop_check flips")
        self.assertEqual(pending_spy.call_count, 0)
        self.assertEqual(self._committed_indexed_count(), 3)

        r2 = self.index.build(fetch_batch=6, progress=10, pace_ms=0)
        self.assertEqual(r2["indexed"], 3)
        self.assertEqual(r2["remaining"], 0)
        self.assertTrue(self.index.stats(check=True)["healthy"])

    def test_cli_sigterm_commits_cleanly_restores_handler_and_exits_143(self) -> None:
        root = Path(self._tmp.name)
        db_path = root / "sig.sqlite3"
        cas_path = root / "sig-cas"
        ready_file = root / "ready"
        setup_store = s1.EvidenceStore(db_path, cas_path)
        for i in range(6):
            setup_store.put_event(
                producer="claude-code",
                source_uri="file:///sig.jsonl",
                source_locator=f"s{i}",
                raw=json.dumps({"content": f"sigterm proc {i}"}).encode(),
                ts_utc=f"2026-08-23T21:00:{i:02d}Z",
                role="user",
                origin="human",
                source_seq=i,
            )
        setup_store.close()

        bin_dir = str(Path(search.__file__).resolve().parent)
        driver = (
            "import signal, sys, time\n"
            "from pathlib import Path\n"
            f"sys.path.insert(0, {bin_dir!r})\n"
            "import s1_search\n"
            f"ready = Path({str(ready_file)!r})\n"
            "initial_handler = signal.getsignal(signal.SIGTERM)\n"
            "orig_signal = signal.signal\n"
            "sigterm_seen = [False]\n"
            "def wrapped_signal(signum, handler):\n"
            "    if signum == signal.SIGTERM and callable(handler) and handler is not initial_handler:\n"
            "        def observe(s, f):\n"
            "            sigterm_seen[0] = True\n"
            "            handler(s, f)\n"
            "        return orig_signal(signum, observe)\n"
            "    return orig_signal(signum, handler)\n"
            "signal.signal = wrapped_signal\n"
            "count = [0]\n"
            "orig_put = s1_search.SearchIndex._put_text\n"
            "def hooked_put(self, event_id, body):\n"
            "    orig_put(self, event_id, body)\n"
            "    count[0] += 1\n"
            "    if count[0] == 3:\n"
            "        ready.write_text('ready')\n"
            "        end = time.monotonic() + 5.0\n"
            "        while not sigterm_seen[0] and time.monotonic() < end:\n"
            "            time.sleep(0.01)\n"
            "s1_search.SearchIndex._put_text = hooked_put\n"
            "rc = s1_search.main([\n"
            f"    '--db', {str(db_path)!r}, '--cas', {str(cas_path)!r},\n"
            "    'index', '--no-quiet-hours', '--commit-every', '10', '--pace-ms', '0',\n"
            "])\n"
            "assert signal.getsignal(signal.SIGTERM) is initial_handler, 'SIGTERM handler not restored'\n"
            "raise SystemExit(rc)\n"
        )
        proc = subprocess.Popen(
            [sys.executable, "-I", "-c", driver],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        wait_end = time.monotonic() + 10.0
        while not ready_file.exists() and proc.poll() is None and time.monotonic() < wait_end:
            time.sleep(0.01)
        self.assertTrue(ready_file.exists(), "subprocess did not reach event #3")
        proc.send_signal(signal.SIGTERM)
        stdout, stderr = proc.communicate(timeout=10)
        self.assertEqual(proc.returncode, 143, stderr)
        payload = self._parse_closing_json(stdout)
        self.assertEqual(
            payload,
            {"indexed": 3, "cas_missing": 0, "remaining": None, "stopped": "sigterm"},
        )

        # Verify commit durability and clean resume.
        resumed_store = s1.EvidenceStore(db_path, cas_path)
        try:
            resumed_index = search.SearchIndex(resumed_store)
            self.assertEqual(resumed_index.pending(), 3)
            r2 = resumed_index.build(pace_ms=0)
            self.assertEqual(r2["indexed"], 3)
            self.assertEqual(r2["remaining"], 0)
            self.assertTrue(resumed_index.stats(check=True)["healthy"])
        finally:
            resumed_store.close()

    def test_invalid_time_budget_seconds_fails_closed(self) -> None:
        root = Path(self._tmp.name)
        bad_cases = [
            ["--time-budget-seconds=-1"],
            ["--time-budget-seconds", "-1"],
            ["--time-budget-seconds=nan"],
            ["--time-budget-seconds=inf"],
            ["--time-budget-seconds=-inf"],
        ]
        for idx, budget_args in enumerate(bad_cases):
            db_path = root / f"bad-{idx}.sqlite3"
            cas_path = root / f"bad-cas-{idx}"
            proc = subprocess.run(
                [
                    sys.executable, "-I", str(Path(search.__file__).resolve()),
                    "--db", str(db_path), "--cas", str(cas_path),
                    "index", *budget_args,
                ],
                capture_output=True, text=True, timeout=30, check=False,
            )
            self.assertEqual(proc.returncode, 2, f"expected rc=2 for {budget_args!r}: {proc.stderr}")
            self.assertIn("--time-budget-seconds", proc.stderr)
            self.assertFalse(db_path.exists(), f"DB must not be created for {budget_args!r}")

        # Negative zero (-0.0) is accepted as 0 and exits 0 before querying.
        for idx, budget_args in enumerate((["--time-budget-seconds=-0.0"], ["--time-budget-seconds", "-0.0"])):
            db_path = root / f"negzero-{idx}.sqlite3"
            cas_path = root / f"negzero-cas-{idx}"
            proc = subprocess.run(
                [
                    sys.executable, "-I", str(Path(search.__file__).resolve()),
                    "--db", str(db_path), "--cas", str(cas_path),
                    "index", "--no-quiet-hours", *budget_args,
                ],
                capture_output=True, text=True, timeout=30, check=False,
            )
            self.assertEqual(proc.returncode, 0, f"expected rc=0 for {budget_args!r}: {proc.stderr}")
            self.assertEqual(
                self._parse_closing_json(proc.stdout),
                {"indexed": 0, "cas_missing": 0, "remaining": None, "skipped": "deadline"},
            )

    def test_pre_batch_sigterm_skips_quiet_hours_and_exits_143(self) -> None:
        self.add("pre-batch sigterm event")
        with (
            mock.patch.object(self.index, "_pending_batch", wraps=self.index._pending_batch) as batch_spy,
            mock.patch.object(self.index, "pending", wraps=self.index.pending) as pending_spy,
        ):
            r_plain = self.index.build(stop_check=lambda: True)
        self.assertEqual(
            r_plain,
            {"indexed": 0, "cas_missing": 0, "remaining": None, "skipped": "sigterm"},
        )
        self.assertEqual(batch_spy.call_count, 0)
        self.assertEqual(pending_spy.call_count, 0)

        with (
            mock.patch.object(search, "in_quiet_hours", return_value=True) as qh_spy,
            mock.patch.object(self.index, "_pending_batch", wraps=self.index._pending_batch) as batch_spy,
            mock.patch.object(self.index, "pending", wraps=self.index.pending) as pending_spy,
        ):
            r_qh = self.index.build(
                check_quiet_hours=True,
                quiet_hours_start=0,
                quiet_hours_end=24,
                stop_check=lambda: True,
            )
        self.assertEqual(
            r_qh,
            {"indexed": 0, "cas_missing": 0, "remaining": None, "skipped": "sigterm"},
        )
        self.assertEqual(qh_spy.call_count, 0)
        self.assertEqual(batch_spy.call_count, 0)
        self.assertEqual(pending_spy.call_count, 0)

        # Verify _run() returns 143 and restores the handler when SIGTERM fires pre-batch.
        args = argparse.Namespace(
            command="index",
            limit=None,
            commit_every=10,
            fetch_batch=10,
            pace_ms=0,
            fast=False,
            quiet_hours=True,
            quiet_hours_start=0,
            quiet_hours_end=24,
            force=False,
            time_budget_seconds=None,
        )
        initial_handler = signal.getsignal(signal.SIGTERM)
        orig_signal = signal.signal

        def trigger_immediately(signum: int, handler):
            prev = orig_signal(signum, handler)
            if signum == signal.SIGTERM and callable(handler) and handler is not initial_handler:
                handler(signal.SIGTERM, None)
            return prev

        stdout_buf = io.StringIO()
        with (
            mock.patch.object(signal, "signal", side_effect=trigger_immediately),
            mock.patch.object(search.SearchIndex, "_pending_batch", wraps=self.index._pending_batch) as batch_spy,
            mock.patch.object(search.SearchIndex, "pending", wraps=self.index.pending) as pending_spy,
            contextlib.redirect_stdout(stdout_buf),
        ):
            rc = search._run(args, self.store)
        self.assertEqual(rc, 143)
        self.assertIs(signal.getsignal(signal.SIGTERM), initial_handler)
        self.assertEqual(batch_spy.call_count, 0)
        self.assertEqual(pending_spy.call_count, 0)
        self.assertEqual(
            self._parse_closing_json(stdout_buf.getvalue()),
            {"indexed": 0, "cas_missing": 0, "remaining": None, "skipped": "sigterm"},
        )

    def test_invalid_deadline_in_build_raises_value_error(self) -> None:
        for bad in (True, False, float("nan"), float("inf"), float("-inf"), "10"):
            with self.assertRaises(ValueError, msg=f"expected ValueError for deadline={bad!r}"):
                self.index.build(deadline=bad)  # type: ignore[arg-type]

    def test_sig_ign_and_non_main_thread_do_not_override_or_fail(self) -> None:
        root = Path(self._tmp.name)
        # 1. Subprocess with SIGTERM set to SIG_IGN keeps SIG_IGN throughout _run().
        ign_db = root / "sigign.sqlite3"
        ign_cas = root / "sigign-cas"
        setup_ign = s1.EvidenceStore(ign_db, ign_cas)
        setup_ign.put_event(
            producer="claude-code",
            source_uri="file:///ign.jsonl",
            source_locator="i0",
            raw=json.dumps({"content": "sigign event"}).encode(),
            ts_utc="2026-08-23T21:00:00Z",
            role="user",
            origin="human",
            source_seq=0,
        )
        setup_ign.close()

        bin_dir = str(Path(search.__file__).resolve().parent)
        driver = (
            "import signal, sys\n"
            f"sys.path.insert(0, {bin_dir!r})\n"
            "import s1_search\n"
            "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
            "calls = []\n"
            "orig_signal = signal.signal\n"
            "def spy_signal(signum, handler):\n"
            "    calls.append((signum, handler))\n"
            "    return orig_signal(signum, handler)\n"
            "signal.signal = spy_signal\n"
            "orig_build = s1_search.SearchIndex.build\n"
            "def spy_build(self, **kwargs):\n"
            "    assert signal.getsignal(signal.SIGTERM) is signal.SIG_IGN, 'SIG_IGN overridden'\n"
            "    return orig_build(self, **kwargs)\n"
            "s1_search.SearchIndex.build = spy_build\n"
            "rc = s1_search.main([\n"
            f"    '--db', {str(ign_db)!r}, '--cas', {str(ign_cas)!r},\n"
            "    'index', '--no-quiet-hours', '--pace-ms', '0',\n"
            "])\n"
            "assert calls == [], f'signal.signal should not be called under SIG_IGN: {calls!r}'\n"
            "assert signal.getsignal(signal.SIGTERM) is signal.SIG_IGN\n"
            "raise SystemExit(rc)\n"
        )
        proc = subprocess.run(
            [sys.executable, "-I", "-c", driver],
            capture_output=True, text=True, timeout=30, check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        payload = self._parse_closing_json(proc.stdout)
        self.assertEqual(payload["indexed"], 1)
        self.assertEqual(payload["remaining"], 0)

        # 2. Running _run() on a worker thread skips signal registration safely.
        thr_db = root / "thread.sqlite3"
        thr_cas = root / "thread-cas"
        setup_thr = s1.EvidenceStore(thr_db, thr_cas)
        setup_thr.put_event(
            producer="claude-code",
            source_uri="file:///thr.jsonl",
            source_locator="t0",
            raw=json.dumps({"content": "thread event"}).encode(),
            ts_utc="2026-08-23T21:00:00Z",
            role="user",
            origin="human",
            source_seq=0,
        )
        setup_thr.close()

        args = argparse.Namespace(
            command="index",
            limit=None,
            commit_every=10,
            fetch_batch=10,
            pace_ms=0,
            fast=False,
            quiet_hours=False,
            quiet_hours_start=7,
            quiet_hours_end=23,
            force=False,
            time_budget_seconds=None,
        )
        initial_handler = signal.getsignal(signal.SIGTERM)
        errors: list[BaseException] = []
        rc_box: list[int] = []
        stdout_buf = io.StringIO()

        def worker() -> None:
            worker_store = s1.EvidenceStore(thr_db, thr_cas)
            try:
                with contextlib.redirect_stdout(stdout_buf):
                    rc_box.append(search._run(args, worker_store))
            except BaseException as exc:  # noqa: BLE001
                errors.append(exc)
            finally:
                worker_store.close()

        thread = threading.Thread(target=worker)
        thread.start()
        thread.join(timeout=10)
        self.assertFalse(thread.is_alive())
        self.assertEqual(errors, [])
        self.assertEqual(rc_box, [0])
        self.assertIs(signal.getsignal(signal.SIGTERM), initial_handler)
        thr_payload = self._parse_closing_json(stdout_buf.getvalue())
        self.assertEqual(thr_payload["indexed"], 1)
        self.assertEqual(thr_payload["remaining"], 0)


if __name__ == "__main__":
    unittest.main()
