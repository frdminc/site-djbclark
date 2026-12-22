#!/usr/bin/env python3
"""Tests for the Codex rollout adapter.

The risky behaviors here, beyond the shared tail semantics: event identity
must come from the `session_meta` id inside the file (a rollout that moves
between month directories must resume, not restart), and the path allow-list
must keep every non-rollout sibling — auth files, indexes, planted symlinks —
unopened.
"""
from __future__ import annotations

import json
import os
import select
import signal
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

import s1_codex as adapter  # noqa: E402
import s1_evidence as s1  # noqa: E402

SESSION_ID = "01a0fec1-638a-71e3-aa2a-fad65b0a2d3d"
SESSION_ID_2 = "01a0fec1-638a-71e3-aa2a-fad65b0a2d3e"
SESSION_ID_3 = "01a0fec1-638a-71e3-aa2a-fad65b0a2d3f"


def meta_line(**kw) -> str:
    payload = {
        "id": SESSION_ID,
        "timestamp": "2026-10-02T18:34:42.000Z",
        "cwd": "/tmp",
        "cli_version": "0.160.0",
        "originator": "codex_exec",
    }
    payload.update(kw)
    return json.dumps({"timestamp": payload["timestamp"], "type": "session_meta",
                       "payload": payload})


def record(ordinal: int, ptype: str = "message", **payload) -> str:
    body = {"type": ptype}
    body.update(payload)
    return json.dumps({
        "timestamp": f"2026-10-02T18:35:{ordinal:02d}.000Z",
        "type": "response_item", "ordinal": ordinal, "payload": body,
    })


class AdapterTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.store = s1.EvidenceStore(self.root / "db.sqlite3", self.root / "cas")
        self.sessions = self.root / "sessions"
        day = self.sessions / "2026" / "10" / "02"
        day.mkdir(parents=True)
        self.rollout = day / f"rollout-2026-10-02T18-34-42-{SESSION_ID}.jsonl"

    def tearDown(self) -> None:
        self.store.close()
        self._tmp.cleanup()

    def write(self, *lines: str, mode: str = "w") -> None:
        with self.rollout.open(mode) as handle:
            for line in lines:
                handle.write(line + "\n")

    def ingest(self, **kw):
        return adapter.ingest_file(self.store, self.rollout, batch="test", **kw)


class TestBasicIngest(AdapterTestCase):
    def test_ingests_every_record_once(self) -> None:
        self.write(meta_line(), record(1, role="user"), record(2, role="assistant"))
        result = self.ingest()
        self.assertEqual((result["read"], result["created"]), (3, 3))
        self.assertEqual(self.store.stats()["events"], 3)

    def test_rerunning_creates_nothing_new(self) -> None:
        self.write(meta_line(), record(1, role="user"))
        self.ingest()
        second = self.ingest()
        self.assertEqual(second["created"], 0)
        self.assertEqual(self.store.stats()["events"], 2)

    def test_raw_bytes_are_the_exact_source_line(self) -> None:
        line = record(1, role="user", content=[{"type": "input_text", "text": "hi"}])
        self.write(meta_line(), line)
        self.ingest()
        rows = list(self.store.db.execute(
            "SELECT event_id FROM event ORDER BY ingest_lsn"))
        raw = self.store.raw_for(rows[1]["event_id"])
        self.assertEqual(raw, (line + "\n").encode())

    def test_malformed_json_is_retained_not_dropped(self) -> None:
        self.write(meta_line(), "{not valid json")
        result = self.ingest()
        self.assertEqual(result["created"], 2)

    def test_dry_run_writes_nothing(self) -> None:
        self.write(meta_line(), record(1))
        result = self.ingest(dry_run=True)
        self.assertEqual(result["read"], 2)
        self.assertEqual(self.store.stats()["events"], 0)


class TestTailSemantics(AdapterTestCase):
    def test_resumes_from_checkpoint_and_ingests_only_new_records(self) -> None:
        self.write(meta_line(), record(1, role="user"))
        self.ingest()
        self.write(record(2, role="assistant"), mode="a")
        second = self.ingest()
        self.assertEqual(second["read"], 1, "should only read the appended record")
        self.assertEqual(self.store.stats()["events"], 3)

    def test_incomplete_final_line_is_not_ingested_until_terminated(self) -> None:
        with self.rollout.open("w") as handle:
            handle.write(meta_line() + "\n")
            handle.write('{"timestamp":"2026-10-02T18:35:10.000Z","type":"response_item"')
        first = self.ingest()
        self.assertEqual(first["created"], 1, "partial record must be skipped")
        with self.rollout.open("a") as handle:
            handle.write(',"payload":{"type":"message","role":"user"}}\n')
        second = self.ingest()
        self.assertEqual(second["created"], 1)
        self.assertEqual(self.store.stats()["events"], 2)

    def test_truncation_is_recorded_as_a_gap(self) -> None:
        self.write(meta_line(), record(1), record(2))
        self.ingest()
        self.write(meta_line(), record(9, content="totally different"))  # rewritten
        self.ingest()
        self.assertGreaterEqual(self.store.stats()["gaps"], 1)

    def test_dry_run_with_checkpoint_every_writes_nothing(self) -> None:
        self.write(meta_line(), *(record(i) for i in range(1, 5)))
        uri = f"{adapter.PRODUCER}://sessions/{SESSION_ID}"
        with patch.object(self.store, "set_checkpoint", wraps=self.store.set_checkpoint) as spy:
            result = self.ingest(dry_run=True, checkpoint_every=1)
        self.assertEqual(result["read"], 5)
        self.assertEqual(self.store.stats()["events"], 0)
        self.assertEqual(spy.call_count, 0)
        self.assertIsNone(self.store.checkpoint(adapter.PRODUCER, uri))

    def test_periodic_checkpoint_flushes_without_trailing_duplicate_write(self) -> None:
        lines = [meta_line(), *(record(i) for i in range(1, 6))]
        self.write(*lines)
        offsets = []
        total = 0
        for line in lines:
            total += len((line + "\n").encode())
            offsets.append(total)

        with patch.object(self.store, "set_checkpoint", wraps=self.store.set_checkpoint) as spy:
            result = self.ingest(checkpoint_every=2)
        self.assertEqual(result["read"], 6)
        self.assertEqual(result["created"], 6)
        self.assertNotIn("interrupted", result)
        self.assertEqual(spy.call_count, 3, "exact multiple must not write a trailing duplicate")
        flushed = [
            adapter.parse_locator(call.kwargs["committed_locator"])
            for call in spy.call_args_list
        ]
        self.assertEqual(flushed, [offsets[1], offsets[3], offsets[5]])

    def test_periodic_checkpoint_flushes_remainder_and_supports_zero(self) -> None:
        lines = [meta_line(), *(record(i) for i in range(1, 5))]
        self.write(*lines)
        offsets = []
        total = 0
        for line in lines:
            total += len((line + "\n").encode())
            offsets.append(total)

        with patch.object(self.store, "set_checkpoint", wraps=self.store.set_checkpoint) as spy:
            self.ingest(checkpoint_every=2)
        self.assertEqual(
            [adapter.parse_locator(c.kwargs["committed_locator"]) for c in spy.call_args_list],
            [offsets[1], offsets[3], offsets[4]],
        )

        # Fresh session with checkpoint_every=0 writes only once at EOF.
        self.rollout = self.rollout.parent / f"rollout-2026-10-02T18-34-43-{SESSION_ID_2}.jsonl"
        self.write(meta_line(id=SESSION_ID_2), record(1), record(2))
        with patch.object(self.store, "set_checkpoint", wraps=self.store.set_checkpoint) as spy:
            self.ingest(checkpoint_every=0)
        self.assertEqual(spy.call_count, 1)

        with self.assertRaises(ValueError):
            self.ingest(checkpoint_every=-1)

    def test_should_stop_flushes_partial_checkpoint_and_resumes_cleanly(self) -> None:
        lines = [meta_line(), *(record(i) for i in range(1, 7))]
        self.write(*lines)
        expected_offset = sum(len((line + "\n").encode()) for line in lines[:5])
        def stop_before_sixth() -> bool:
            return self.store.stats()["events"] >= 5

        first = self.ingest(checkpoint_every=2, should_stop=stop_before_sixth)
        self.assertEqual(first, {
            "file": self.rollout.name,
            "read": 5,
            "created": 5,
            "skipped": 0,
            "interrupted": True,
        })
        uri = f"{adapter.PRODUCER}://sessions/{SESSION_ID}"
        self.assertEqual(
            adapter.parse_locator(self.store.checkpoint(adapter.PRODUCER, uri)["committed_locator"]),
            expected_offset,
        )
        self.assertEqual(self.store.stats()["events"], 5)

        second = self.ingest(checkpoint_every=2)
        self.assertEqual(second["read"], 2)
        self.assertEqual(second["created"], 2)
        self.assertNotIn("interrupted", second)
        self.assertEqual(self.store.stats()["events"], 7)
        rows = self.store.db.execute("SELECT event_id FROM event ORDER BY ingest_lsn").fetchall()
        ordinals = [
            json.loads(self.store.raw_for(row["event_id"])).get("ordinal")
            for row in rows
        ]
        self.assertEqual(ordinals, [None, 1, 2, 3, 4, 5, 6])

    def test_source_mutated_on_first_record_records_gap_without_checkpoint(self) -> None:
        self.write(meta_line(), record(1))
        uri = f"{adapter.PRODUCER}://sessions/{SESSION_ID}"
        with (
            patch.object(self.store, "put_event", side_effect=s1.SourceMutated("mutated")),
            patch.object(self.store, "set_checkpoint", wraps=self.store.set_checkpoint) as ckpt_spy,
            patch.object(adapter, "parse_locator", wraps=adapter.parse_locator) as parse_spy,
        ):
            result = self.ingest()
        self.assertEqual(result["read"], 1)
        self.assertEqual(result["created"], 0)
        self.assertEqual(result["skipped"], 1)
        self.assertNotIn("interrupted", result)
        self.assertEqual(self.store.stats()["gaps"], 1)
        self.assertEqual(ckpt_spy.call_count, 0)
        self.assertIsNone(self.store.checkpoint(adapter.PRODUCER, uri))
        self.assertNotIn(None, [call.args[0] for call in parse_spy.call_args_list])

    def test_signal_killed_git_not_cached_and_sigterm_interrupts_without_commit(self) -> None:
        repo_cwd = "/work/repo/a"
        self.write(meta_line(cwd=repo_cwd), record(1))
        uri = f"{adapter.PRODUCER}://sessions/{SESSION_ID}"

        sigterm_result = subprocess.CompletedProcess(
            ["git", "-C", repo_cwd, "rev-parse", "--show-toplevel"],
            -int(signal.SIGTERM),
            stdout="",
        )
        sigkill_result = subprocess.CompletedProcess(
            ["git", "-C", repo_cwd, "rev-parse", "--show-toplevel"],
            -int(signal.SIGKILL),
            stdout="",
        )
        ok_result = subprocess.CompletedProcess(
            ["git", "-C", repo_cwd, "rev-parse", "--show-toplevel"],
            0,
            stdout="/work/repo\n",
        )

        # Public repo_scope() keeps returning a string for external importers.
        with patch.object(adapter.subprocess, "run", return_value=sigterm_result):
            self.assertEqual(adapter.repo_scope(repo_cwd), "a")

        # Negative return codes (-9 and -15) are never cached by _make_scope_cache().
        resolver = adapter._make_scope_cache()
        with patch.object(adapter.subprocess, "run", side_effect=[sigkill_result, ok_result]) as git:
            self.assertEqual(resolver(repo_cwd), "a")
            self.assertEqual(resolver(repo_cwd), "repo")
            self.assertEqual(git.call_count, 2)

        resolver_term = adapter._make_scope_cache()
        with patch.object(adapter.subprocess, "run", side_effect=[sigterm_result, ok_result]) as git:
            with self.assertRaises(adapter._ScopeInterrupted):
                resolver_term(repo_cwd)
            self.assertEqual(resolver_term(repo_cwd), "repo")
            self.assertEqual(git.call_count, 2)

        # Even if Python has not processed SIGTERM yet (should_stop=None), a -SIGTERM
        # git exit interrupts before iter_records/put_event and leaves no checkpoint.
        with (
            patch.object(adapter.subprocess, "run", return_value=sigterm_result),
            patch.object(adapter, "iter_records", wraps=adapter.iter_records) as iter_spy,
        ):
            first = self.ingest()
        self.assertEqual(first, {
            "file": self.rollout.name,
            "read": 0,
            "created": 0,
            "skipped": 0,
            "interrupted": True,
        })
        self.assertEqual(iter_spy.call_count, 0)
        self.assertEqual(self.store.stats()["events"], 0)
        self.assertIsNone(self.store.checkpoint(adapter.PRODUCER, uri))

        with patch.object(adapter.subprocess, "run", return_value=ok_result):
            second = self.ingest()
        self.assertEqual(second["read"], 2)
        self.assertEqual(second["created"], 2)
        self.assertNotIn("interrupted", second)
        scopes = {
            row["scope"]
            for row in self.store.db.execute("SELECT scope FROM event").fetchall()
        }
        self.assertEqual(scopes, {"repo"})

    def test_should_stop_after_resolve_scope_skips_iter_records(self) -> None:
        self.write(meta_line(cwd="/work/dir-1"), record(1))
        uri = f"{adapter.PRODUCER}://sessions/{SESSION_ID}"
        stopped = False

        def stop_during_scope(_cwd: str | None) -> str:
            nonlocal stopped
            stopped = True
            return "dir-1"

        with patch.object(adapter, "iter_records", wraps=adapter.iter_records) as iter_spy:
            result = self.ingest(resolve_scope=stop_during_scope, should_stop=lambda: stopped)
        self.assertEqual(result, {
            "file": self.rollout.name,
            "read": 0,
            "created": 0,
            "skipped": 0,
            "interrupted": True,
        })
        self.assertEqual(iter_spy.call_count, 0)
        self.assertEqual(self.store.stats()["events"], 0)
        self.assertIsNone(self.store.checkpoint(adapter.PRODUCER, uri))


class TestContentKeyedIdentity(AdapterTestCase):
    """The survey's lesson: the month directory is not evidence; the id is."""

    def test_moved_rollout_resumes_by_session_id(self) -> None:
        self.write(meta_line(), record(1, role="user"), record(2, role="assistant"))
        self.ingest()
        self.assertEqual(self.store.stats()["events"], 3)
        # Re-lay the file into a different month directory, bytes unchanged.
        new_day = self.sessions / "2026" / "09" / "15"
        new_day.mkdir(parents=True)
        moved = new_day / self.rollout.name
        self.rollout.rename(moved)
        self.rollout = moved
        second = self.ingest()
        self.assertEqual(second["read"], 0, "same session id + same bytes must resume")
        self.assertEqual(second["created"], 0)
        self.assertEqual(self.store.stats()["events"], 3)
        self.assertEqual(self.store.stats()["gaps"], 0)

    def test_source_uri_derives_from_session_id(self) -> None:
        self.write(meta_line(), record(1))
        self.ingest()
        row = self.store.db.execute(
            "SELECT DISTINCT source_uri, producer_session_id FROM event").fetchone()
        self.assertEqual(row["source_uri"], f"codex://sessions/{SESSION_ID}")
        self.assertEqual(row["producer_session_id"], SESSION_ID)

    def test_rollout_without_session_id_records_gap_not_path_identity(self) -> None:
        with self.rollout.open("w") as handle:
            handle.write(json.dumps({"type": "session_meta", "payload": {}}) + "\n")
            handle.write(record(1) + "\n")
        result = self.ingest()
        self.assertEqual(result["read"], 0)
        self.assertEqual(self.store.stats()["events"], 0)
        self.assertGreaterEqual(self.store.stats()["gaps"], 1)

    def test_first_line_still_being_written_is_transient_skip(self) -> None:
        with self.rollout.open("w") as handle:
            handle.write('{"type":"session_meta","payload":{"id":')  # no newline
        result = self.ingest()
        self.assertEqual(result["read"], 0)
        self.assertEqual(self.store.stats()["gaps"], 0, "a partial first line is not a gap")


class TestAllowList(AdapterTestCase):
    def test_non_rollout_siblings_are_never_listed(self) -> None:
        self.write(meta_line(), record(1))
        (self.rollout.parent / "auth.json").write_text('{"OPENAI_API_KEY":"x"}')
        (self.rollout.parent / "tokens.jsonl").write_text('{"token":"x"}\n')
        (self.rollout.parent / "notes.txt").write_text("hello")
        paths = adapter.rollout_paths(self.sessions)
        self.assertEqual(paths, [self.rollout.resolve()])

    def test_symlink_escaping_the_tree_is_refused(self) -> None:
        outside = self.root / "elsewhere.jsonl"
        outside.write_text(meta_line() + "\n")
        planted = self.rollout.parent / "rollout-2099-01-01T00-00-00-deadbeef.jsonl"
        planted.symlink_to(outside)
        self.assertFalse(adapter.is_allowed(planted, self.sessions))
        self.assertEqual(adapter.rollout_paths(self.sessions), [])

    def test_path_option_refuses_non_allowlisted_file(self) -> None:
        with self.assertRaises(SystemExit) as ctx:
            adapter.main(["scan", "--sessions", str(self.sessions),
                          "--path", str(self.root / "auth.json"),
                          "--db", str(self.root / "x.sqlite3"),
                          "--cas", str(self.root / "x-cas")])
        self.assertEqual(ctx.exception.code, 2)
        self.assertFalse((self.root / "x.sqlite3").exists())

    def test_scan_end_to_end_through_main(self) -> None:
        self.write(meta_line(), record(1, role="user"))
        rc = adapter.main(["--db", str(self.root / "m.sqlite3"),
                           "--cas", str(self.root / "m-cas"),
                           "--sessions", str(self.sessions),
                           "scan", "--quiet"])
        self.assertEqual(rc, 0)
        store = s1.EvidenceStore(self.root / "m.sqlite3", self.root / "m-cas")
        self.assertEqual(store.stats()["events"], 2)
        store.close()

    def test_missing_source_tree_scans_zero_files(self) -> None:
        rc = adapter.main(["--db", str(self.root / "n.sqlite3"),
                           "--cas", str(self.root / "n-cas"),
                           "--sessions", str(self.root / "no-such-tree"),
                           "scan", "--quiet"])
        self.assertEqual(rc, 0)


class TestScan(AdapterTestCase):
    def test_scope_cache_spans_files_and_is_fresh_per_scan(self) -> None:
        repo_cwd = "/work/repo/a"
        other_cwd = "/work/other"
        day = self.rollout.parent
        first = day / f"rollout-2026-10-02T18-34-42-{SESSION_ID}.jsonl"
        second = day / f"rollout-2026-10-02T18-34-43-{SESSION_ID_2}.jsonl"
        third = day / f"rollout-2026-10-02T18-34-44-{SESSION_ID_3}.jsonl"
        first.write_text(meta_line(id=SESSION_ID, cwd=repo_cwd) + "\n" + record(1) + "\n")
        second.write_text(meta_line(id=SESSION_ID_2, cwd=repo_cwd) + "\n" + record(1) + "\n")
        third.write_text(meta_line(id=SESSION_ID_3, cwd=other_cwd) + "\n" + record(1) + "\n")

        def lookup(command, **_kwargs):
            if command[2] == other_cwd:
                raise FileNotFoundError(other_cwd)
            self.assertEqual(command[2], repo_cwd)
            return subprocess.CompletedProcess(command, 0, stdout="/work/repo\n")

        argv = [
            "--db", str(self.root / "db.sqlite3"),
            "--cas", str(self.root / "cas"),
            "--sessions", str(self.sessions),
            "scan", "--quiet",
        ]
        with patch.object(adapter.subprocess, "run", side_effect=lookup) as git:
            rc = adapter.main(argv)
            self.assertEqual(rc, 0)
            self.assertEqual([call.args[0][2] for call in git.call_args_list],
                             [repo_cwd, other_cwd])
            scopes = self.store.db.execute(
                "SELECT scope, COUNT(*) FROM event GROUP BY scope"
            ).fetchall()
            self.assertEqual(dict(map(tuple, scopes)), {"repo": 4, "other": 2})

            git.reset_mock()
            rc = adapter.main(argv)
            self.assertEqual(rc, 0)
            self.assertEqual([call.args[0][2] for call in git.call_args_list],
                             [repo_cwd, other_cwd])

    def test_cli_rejects_negative_checkpoint_every(self) -> None:
        stderr = StringIO()
        with redirect_stderr(stderr), self.assertRaises(SystemExit) as ctx:
            adapter.main(["scan", "--checkpoint-every", "-1"])
        self.assertEqual(ctx.exception.code, 2)
        self.assertIn("--checkpoint-every", stderr.getvalue())

    def _run_gated_sigterm_scan(self, *, signal_group: bool) -> None:
        # s1_codex resolves repo_scope once per file from session_meta.cwd, so
        # fake git gates on the second file's cwd while file 1 has already
        # flushed 5 records (past the periodic flush at 4).
        day = self.rollout.parent
        first_file = day / f"rollout-2026-10-02T18-34-42-{SESSION_ID}.jsonl"
        second_file = day / f"rollout-2026-10-02T18-34-43-{SESSION_ID_2}.jsonl"
        first_lines = [
            meta_line(id=SESSION_ID, cwd="/work/dir-1"),
            *(record(i) for i in range(1, 5)),
        ]
        second_lines = [
            meta_line(id=SESSION_ID_2, cwd="/work/dir-2"),
            record(1),
            record(2),
        ]
        first_file.write_text("".join(line + "\n" for line in first_lines))
        second_file.write_text("".join(line + "\n" for line in second_lines))
        expected_offset = sum(len((line + "\n").encode()) for line in first_lines)

        bin_dir = self.root / "fake-bin"
        bin_dir.mkdir()
        ready_fifo = self.root / "ready.fifo"
        gate_fifo = self.root / "gate.fifo"
        after_gate = self.root / "after-gate"
        os.mkfifo(ready_fifo)
        os.mkfifo(gate_fifo)
        fake_git = bin_dir / "git"
        fake_git.write_text(
            "#!/bin/sh\n"
            'if [ "$GATE_ENABLED" = "1" ] && [ "$2" = "/work/dir-2" ]; then\n'
            '    printf "R" > "$READY_FIFO"\n'
            '    IFS= read -r _ < "$GATE_FIFO"\n'
            '    printf "after\\n" > "$AFTER_GATE_FILE"\n'
            "fi\n"
            'printf "/work/repo\\n"\n'
        )
        fake_git.chmod(0o755)

        script = Path(__file__).resolve().parent.parent / "bin" / "s1_codex.py"
        cmd = [
            sys.executable, "-I", str(script),
            "--db", str(self.root / "db.sqlite3"),
            "--cas", str(self.root / "cas"),
            "--sessions", str(self.sessions),
            "scan", "--quiet", "--checkpoint-every", "2",
        ]
        env = dict(
            os.environ,
            PATH=f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '')}",
            READY_FIFO=str(ready_fifo),
            GATE_FIFO=str(gate_fifo),
            AFTER_GATE_FILE=str(after_gate),
            GATE_ENABLED="1",
        )

        # Open both FIFOs O_RDWR | O_NONBLOCK before spawning so writes never
        # block if fake git exits early and select sees no spurious EOF.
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
        try:
            deadline = time.monotonic() + 20
            ready = False
            while time.monotonic() < deadline:
                readable, _, _ = select.select([ready_fd], [], [], 0.5)
                if readable:
                    self.assertEqual(os.read(ready_fd, 1), b"R")
                    ready = True
                    break
                if proc.poll() is not None:
                    _, stderr = proc.communicate(timeout=5)
                    self.fail(f"s1_codex exited early rc={proc.returncode}: {stderr}")
            self.assertTrue(ready, "fake git never reached second file")

            if signal_group:
                os.killpg(proc.pid, signal.SIGTERM)
            else:
                proc.send_signal(signal.SIGTERM)
                os.write(gate_fd, b"G\n")
            stdout, stderr = proc.communicate(timeout=20)
        finally:
            try:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except (ProcessLookupError, PermissionError):
                    pass
                if proc.poll() is None:
                    proc.communicate(timeout=5)
            finally:
                os.close(ready_fd)
                os.close(gate_fd)

        self.assertEqual(proc.returncode, 128 + int(signal.SIGTERM), stderr)
        self.assertEqual(stderr, "")
        self.assertEqual(after_gate.exists(), not signal_group)
        self.assertEqual(json.loads(stdout), {
            "dry_run": False,
            "files": 1,
            "read": 5,
            "created": 5,
            "skipped": 0,
            "interrupted": True,
        })

        self.assertEqual(self.store.stats()["events"], 5)
        scopes = {
            row["scope"]
            for row in self.store.db.execute("SELECT scope FROM event").fetchall()
        }
        self.assertNotIn("dir-2", scopes)
        self.assertEqual(scopes, {"repo"})
        first_uri = f"{adapter.PRODUCER}://sessions/{SESSION_ID}"
        second_uri = f"{adapter.PRODUCER}://sessions/{SESSION_ID_2}"
        ckpt = self.store.checkpoint(adapter.PRODUCER, first_uri)
        self.assertIsNotNone(ckpt)
        self.assertEqual(adapter.parse_locator(ckpt["committed_locator"]), expected_offset)
        self.assertIsNone(self.store.checkpoint(adapter.PRODUCER, second_uri))

        # Resume without gate: file 1 has 0 new records; file 2 ingests all 3.
        resume = subprocess.run(
            cmd,
            env=dict(env, GATE_ENABLED="0"),
            capture_output=True,
            text=True,
            check=False,
            timeout=20,
        )
        self.assertEqual(resume.returncode, 0, resume.stderr)
        self.assertEqual(json.loads(resume.stdout), {
            "dry_run": False,
            "files": 2,
            "read": 3,
            "created": 3,
            "skipped": 0,
        })
        self.assertEqual(self.store.stats()["events"], 8)
        rows = self.store.db.execute(
            "SELECT event_id, producer_session_id, scope FROM event ORDER BY ingest_lsn"
        ).fetchall()
        observed = [
            (row["producer_session_id"], json.loads(self.store.raw_for(row["event_id"])).get("ordinal"))
            for row in rows
        ]
        self.assertEqual(
            observed,
            [
                (SESSION_ID, None),
                (SESSION_ID, 1),
                (SESSION_ID, 2),
                (SESSION_ID, 3),
                (SESSION_ID, 4),
                (SESSION_ID_2, None),
                (SESSION_ID_2, 1),
                (SESSION_ID_2, 2),
            ],
        )
        self.assertEqual({row["scope"] for row in rows}, {"repo"})

    def test_subprocess_sigterm_flushes_partial_progress_and_resumes(self) -> None:
        self._run_gated_sigterm_scan(signal_group=False)

    def test_subprocess_sigterm_process_group_does_not_commit_fallback_scope(self) -> None:
        self._run_gated_sigterm_scan(signal_group=True)

    def test_main_zero_progress_interrupted_file_not_counted(self) -> None:
        self.write(meta_line(cwd="/work/repo/a"), record(1))
        args = [
            "--db", str(self.root / "db.sqlite3"),
            "--cas", str(self.root / "cas"),
            "--sessions", str(self.sessions),
            "scan", "--quiet",
        ]
        sigterm_result = subprocess.CompletedProcess(
            ["git", "-C", "/work/repo/a", "rev-parse", "--show-toplevel"],
            -int(signal.SIGTERM),
            stdout="",
        )
        stdout = StringIO()
        with (
            patch.object(adapter.subprocess, "run", return_value=sigterm_result),
            redirect_stdout(stdout),
        ):
            rc = adapter.main(args)
        self.assertEqual(rc, 128 + int(signal.SIGTERM))
        self.assertEqual(json.loads(stdout.getvalue()), {
            "dry_run": False,
            "files": 0,
            "read": 0,
            "created": 0,
            "skipped": 0,
            "interrupted": True,
        })

    def test_main_sigterm_on_empty_paths_and_last_file_oserror(self) -> None:
        args = [
            "--db", str(self.root / "db.sqlite3"),
            "--cas", str(self.root / "cas"),
            "--sessions", str(self.sessions),
            "scan", "--quiet",
        ]
        prev_handler = signal.getsignal(signal.SIGTERM)

        def empty_after_sigterm(_root: Path) -> list[Path]:
            os.kill(os.getpid(), signal.SIGTERM)
            return []

        stdout = StringIO()
        with (
            patch.object(adapter, "rollout_paths", side_effect=empty_after_sigterm),
            redirect_stdout(stdout),
        ):
            rc = adapter.main(args)
        self.assertEqual(rc, 128 + int(signal.SIGTERM))
        self.assertTrue(json.loads(stdout.getvalue())["interrupted"])
        self.assertIs(signal.getsignal(signal.SIGTERM), prev_handler)

        self.write(meta_line(), record(1))

        def oserror_after_sigterm(*_args, **_kwargs):
            os.kill(os.getpid(), signal.SIGTERM)
            raise OSError("boom")

        stdout = StringIO()
        stderr = StringIO()
        with (
            patch.object(adapter, "ingest_file", side_effect=oserror_after_sigterm),
            redirect_stdout(stdout),
            redirect_stderr(stderr),
        ):
            rc = adapter.main(args)
        self.assertEqual(rc, 128 + int(signal.SIGTERM))
        self.assertTrue(json.loads(stdout.getvalue())["interrupted"])
        self.assertIn("unreadable", stderr.getvalue())
        self.assertIs(signal.getsignal(signal.SIGTERM), prev_handler)


class TestMetadata(AdapterTestCase):
    def test_conversation_grouping_by_session(self) -> None:
        self.write(meta_line(), record(1, role="user"), record(2, role="assistant"))
        self.ingest()
        self.assertEqual(len(list(self.store.conversation(f"codex:{SESSION_ID}"))), 3)

    def test_role_and_tool_mapping(self) -> None:
        self.write(
            meta_line(),
            record(1, role="user"),
            record(2, "custom_tool_call", name="shell", call_id="call-9"),
            record(3, "custom_tool_call_output", call_id="call-9"),
        )
        self.ingest()
        rows = list(self.store.db.execute(
            "SELECT role, origin, event_type, tool_name, tool_call_id FROM event"
            " ORDER BY ingest_lsn"))
        self.assertEqual((rows[1]["role"], rows[1]["origin"]), ("user", "human"))
        self.assertEqual((rows[2]["role"], rows[2]["origin"]), ("tool", "tool"))
        self.assertEqual(rows[2]["tool_name"], "shell")
        self.assertEqual(rows[2]["tool_call_id"], "call-9")
        self.assertEqual(rows[3]["tool_call_id"], "call-9")

    def test_missing_timestamp_falls_back_to_filesystem(self) -> None:
        line = json.dumps({"type": "response_item",
                           "payload": {"type": "message", "role": "user"}})
        self.write(meta_line(), line)
        self.ingest()
        row = self.store.db.execute(
            "SELECT ts_source FROM event ORDER BY ingest_lsn DESC LIMIT 1").fetchone()
        self.assertEqual(row["ts_source"], "filesystem")


if __name__ == "__main__":
    unittest.main()
