#!/usr/bin/env python3
"""Tests for the Claude Code transcript adapter.

The risky behaviors here are the tail semantics: resuming at the right byte,
refusing to ingest a half-written record, and noticing when a file stops being
the file we were tailing.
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

import s1_evidence as s1  # noqa: E402
import s1_claude as adapter  # noqa: E402


def record(**kw) -> str:
    base = {
        "type": "user",
        "sessionId": "sess-1",
        "timestamp": "2026-08-23T20:00:00Z",
        "uuid": "u1",
        "cwd": "/tmp",
        "version": "2.0.0",
    }
    base.update(kw)
    return json.dumps(base)


class AdapterTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.store = s1.EvidenceStore(self.root / "db.sqlite3", self.root / "cas")
        self.transcript = self.root / "sess-1.jsonl"

    def tearDown(self) -> None:
        self.store.close()
        self._tmp.cleanup()

    def write(self, *lines: str, mode: str = "w") -> None:
        with self.transcript.open(mode) as handle:
            for line in lines:
                handle.write(line + "\n")

    def ingest(self, **kw):
        return adapter.ingest_file(self.store, self.transcript, batch="test", **kw)


class TestBasicIngest(AdapterTestCase):
    def test_ingests_every_record_once(self) -> None:
        self.write(record(uuid="a"), record(uuid="b", type="assistant"))
        result = self.ingest()
        self.assertEqual(result["read"], 2)
        self.assertEqual(result["created"], 2)
        self.assertEqual(self.store.stats()["events"], 2)

    def test_rerunning_creates_nothing_new(self) -> None:
        self.write(record(uuid="a"), record(uuid="b"))
        self.ingest()
        second = self.ingest()
        self.assertEqual(second["created"], 0)
        self.assertEqual(self.store.stats()["events"], 2)

    def test_raw_bytes_are_the_exact_source_line(self) -> None:
        line = record(uuid="exact")
        self.write(line)
        self.ingest()
        stored = list(self.store.db.execute("SELECT event_id FROM event"))
        raw = self.store.raw_for(stored[0]["event_id"])
        self.assertEqual(raw, (line + "\n").encode())

    def test_unknown_record_types_are_still_retained(self) -> None:
        self.write(record(type="some-future-type", uuid="x"))
        self.ingest()
        row = self.store.db.execute("SELECT role, origin, event_type FROM event").fetchone()
        self.assertEqual(row["event_type"], "some-future-type")
        self.assertEqual(row["role"], "unknown")

    def test_malformed_json_is_retained_not_dropped(self) -> None:
        with self.transcript.open("w") as handle:
            handle.write("{not valid json\n")
        result = self.ingest()
        self.assertEqual(result["created"], 1)


class TestTailSemantics(AdapterTestCase):
    def test_resumes_from_checkpoint_and_ingests_only_new_records(self) -> None:
        self.write(record(uuid="a"))
        self.ingest()
        self.write(record(uuid="b"), mode="a")
        second = self.ingest()
        self.assertEqual(second["read"], 1, "should only read the appended record")
        self.assertEqual(second["created"], 1)
        self.assertEqual(self.store.stats()["events"], 2)

    def test_incomplete_final_line_is_not_ingested_until_terminated(self) -> None:
        with self.transcript.open("w") as handle:
            handle.write(record(uuid="complete") + "\n")
            handle.write('{"type":"user","uuid":"partial"')  # no newline yet
        first = self.ingest()
        self.assertEqual(first["created"], 1, "partial record must be skipped")

        with self.transcript.open("a") as handle:
            handle.write(',"sessionId":"sess-1"}\n')  # completes the record
        second = self.ingest()
        self.assertEqual(second["created"], 1, "record ingested once complete")
        self.assertEqual(self.store.stats()["events"], 2)

    def test_truncation_is_recorded_as_a_gap(self) -> None:
        self.write(record(uuid="a"), record(uuid="b"))
        self.ingest()
        # rewritten from scratch with different opening bytes
        self.write(record(uuid="totally-different-opening-record"))
        self.ingest()
        self.assertGreaterEqual(self.store.stats()["gaps"], 1)

    def test_checkpoint_advances(self) -> None:
        self.write(record(uuid="a"))
        self.ingest()
        uri = self.transcript.resolve().as_uri()
        first = self.store.checkpoint(adapter.PRODUCER, uri)["committed_locator"]
        self.write(record(uuid="b"), mode="a")
        self.ingest()
        second = self.store.checkpoint(adapter.PRODUCER, uri)["committed_locator"]
        self.assertNotEqual(first, second)
        self.assertGreater(adapter.parse_locator(second), adapter.parse_locator(first))

    def test_dry_run_writes_nothing(self) -> None:
        self.write(record(uuid="a"))
        result = self.ingest(dry_run=True)
        self.assertEqual(result["read"], 1)
        self.assertEqual(self.store.stats()["events"], 0)
        self.assertIsNone(self.store.checkpoint(
            adapter.PRODUCER, self.transcript.resolve().as_uri()))

    def test_dry_run_with_checkpoint_every_writes_nothing(self) -> None:
        self.write(*(record(uuid=f"d{i}") for i in range(4)))
        with patch.object(self.store, "set_checkpoint", wraps=self.store.set_checkpoint) as spy:
            result = self.ingest(dry_run=True, checkpoint_every=1)
        self.assertEqual(result["read"], 4)
        self.assertEqual(self.store.stats()["events"], 0)
        self.assertEqual(spy.call_count, 0)
        self.assertIsNone(self.store.checkpoint(
            adapter.PRODUCER, self.transcript.resolve().as_uri()))

    def test_periodic_checkpoint_flushes_without_trailing_duplicate_write(self) -> None:
        lines = [record(uuid=f"p{i}") for i in range(6)]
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
        lines = [record(uuid=f"r{i}") for i in range(5)]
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

        # Fresh transcript with checkpoint_every=0 writes only once at EOF.
        self.transcript = self.root / "sess-eof.jsonl"
        self.write(*(record(uuid=f"z{i}") for i in range(3)))
        with patch.object(self.store, "set_checkpoint", wraps=self.store.set_checkpoint) as spy:
            self.ingest(checkpoint_every=0)
        self.assertEqual(spy.call_count, 1)

        with self.assertRaises(ValueError):
            self.ingest(checkpoint_every=-1)

    def test_should_stop_flushes_partial_checkpoint_and_resumes_cleanly(self) -> None:
        lines = [record(uuid=f"s{i}") for i in range(5)]
        self.write(*lines)
        expected_offset = sum(len((line + "\n").encode()) for line in lines[:3])
        def stop_before_fourth() -> bool:
            return self.store.stats()["events"] >= 3

        first = self.ingest(checkpoint_every=10, should_stop=stop_before_fourth)
        self.assertEqual(first, {
            "file": self.transcript.name,
            "read": 3,
            "created": 3,
            "skipped": 0,
            "interrupted": True,
        })
        uri = self.transcript.resolve().as_uri()
        self.assertEqual(
            adapter.parse_locator(self.store.checkpoint(adapter.PRODUCER, uri)["committed_locator"]),
            expected_offset,
        )
        self.assertEqual(self.store.stats()["events"], 3)

        second = self.ingest(checkpoint_every=10)
        self.assertEqual(second["read"], 2)
        self.assertEqual(second["created"], 2)
        self.assertNotIn("interrupted", second)
        self.assertEqual(self.store.stats()["events"], 5)
        rows = self.store.db.execute("SELECT event_id FROM event ORDER BY ingest_lsn").fetchall()
        uuids = [json.loads(self.store.raw_for(row["event_id"]))["uuid"] for row in rows]
        self.assertEqual(uuids, [f"s{i}" for i in range(5)])

    def test_source_mutated_on_first_record_records_gap_without_checkpoint(self) -> None:
        self.write(record(uuid="m0"), record(uuid="m1"))
        uri = self.transcript.resolve().as_uri()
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

    def test_default_resolve_scope_caches_per_call(self) -> None:
        repo_cwd = "/work/repo/a"
        other_cwd = "/work/other"
        self.write(
            record(uuid="c0", cwd=repo_cwd),
            record(uuid="c1", cwd=repo_cwd),
            record(uuid="c2", cwd=other_cwd),
            record(uuid="c3", cwd=other_cwd),
        )

        def lookup(command, **_kwargs):
            if command[2] == other_cwd:
                raise FileNotFoundError(other_cwd)
            self.assertEqual(command[2], repo_cwd)
            return subprocess.CompletedProcess(command, 0, stdout="/work/repo\n")

        with patch.object(adapter.subprocess, "run", side_effect=lookup) as git:
            self.ingest()
            self.assertEqual([call.args[0][2] for call in git.call_args_list],
                             [repo_cwd, other_cwd])
            scopes = self.store.db.execute(
                "SELECT scope, COUNT(*) FROM event GROUP BY scope"
            ).fetchall()
            self.assertEqual(dict(map(tuple, scopes)), {"repo": 2, "other": 2})

            git.reset_mock()
            self.write(
                record(uuid="c4", cwd=repo_cwd),
                record(uuid="c5", cwd=other_cwd),
                mode="a",
            )
            self.ingest()
            self.assertEqual([call.args[0][2] for call in git.call_args_list],
                             [repo_cwd, other_cwd])

    def test_signal_killed_git_not_cached_and_sigterm_interrupts_without_commit(self) -> None:
        repo_cwd = "/work/repo/a"
        self.write(record(uuid="sig0", cwd=repo_cwd))
        uri = self.transcript.resolve().as_uri()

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

        # Negative return codes are never cached by _make_scope_cache().
        resolver = adapter._make_scope_cache()
        with patch.object(adapter.subprocess, "run", side_effect=[sigkill_result, ok_result]) as git:
            self.assertEqual(resolver(repo_cwd), "a")
            self.assertEqual(resolver(repo_cwd), "repo")
            self.assertEqual(git.call_count, 2)

        # Even if Python has not processed SIGTERM yet (should_stop=None), a -SIGTERM
        # git exit interrupts before put_event, leaves no checkpoint, and isn't cached.
        with patch.object(adapter.subprocess, "run", return_value=sigterm_result):
            first = self.ingest()
        self.assertEqual(first, {
            "file": self.transcript.name,
            "read": 0,
            "created": 0,
            "skipped": 0,
            "interrupted": True,
        })
        self.assertEqual(self.store.stats()["events"], 0)
        self.assertIsNone(self.store.checkpoint(adapter.PRODUCER, uri))

        with patch.object(adapter.subprocess, "run", return_value=ok_result):
            second = self.ingest()
        self.assertEqual(second["read"], 1)
        self.assertEqual(second["created"], 1)
        self.assertNotIn("interrupted", second)
        scope = self.store.db.execute("SELECT scope FROM event").fetchone()["scope"]
        self.assertEqual(scope, "repo")


class TestScan(AdapterTestCase):
    def test_scope_cache_spans_files_and_is_fresh_per_scan(self) -> None:
        projects = self.root / "projects"
        project = projects / "example"
        project.mkdir(parents=True)
        repo_cwd = "/work/repo/src"
        missing_cwd = "/work/missing"
        lines = "\n".join(record(cwd=cwd) for cwd in (repo_cwd, missing_cwd, None)) + "\n"
        (project / "first.jsonl").write_text(lines)
        (project / "second.jsonl").write_text(lines)
        args = [
            "--db", str(self.root / "db.sqlite3"),
            "--cas", str(self.root / "cas"),
            "--projects", str(projects),
            "scan", "--quiet",
        ]

        def lookup(command, **_kwargs):
            if command[2] == missing_cwd:
                raise FileNotFoundError(missing_cwd)
            self.assertEqual(command[2], repo_cwd)
            return subprocess.CompletedProcess(command, 0, stdout="/work/repo\n")

        with patch.object(adapter.subprocess, "run", side_effect=lookup) as git:
            self.assertEqual(adapter.main(args), 0)
            self.assertEqual([call.args[0][2] for call in git.call_args_list],
                             [repo_cwd, missing_cwd])
            scopes = self.store.db.execute(
                "SELECT scope, COUNT(*) FROM event GROUP BY scope"
            ).fetchall()
            self.assertEqual(dict(map(tuple, scopes)), {"repo": 2, "missing": 2, "unknown": 2})

            git.reset_mock()
            (project / "third.jsonl").write_text(lines)
            self.assertEqual(adapter.main(args), 0)
            self.assertEqual([call.args[0][2] for call in git.call_args_list],
                             [repo_cwd, missing_cwd])

    def test_cli_rejects_negative_checkpoint_every(self) -> None:
        stderr = StringIO()
        with redirect_stderr(stderr), self.assertRaises(SystemExit) as ctx:
            adapter.main(["scan", "--checkpoint-every", "-1"])
        self.assertEqual(ctx.exception.code, 2)
        self.assertIn("--checkpoint-every", stderr.getvalue())

    def _run_gated_sigterm_scan(self, *, signal_group: bool) -> None:
        projects = self.root / "projects"
        project = projects / "example"
        project.mkdir(parents=True)
        first_file = project / "01-first.jsonl"
        second_file = project / "02-second.jsonl"
        first_lines = [
            record(uuid=f"f1-{i}", cwd=f"/work/dir-{i}")
            for i in range(1, 7)
        ]
        second_lines = [
            record(uuid=f"f2-{i}", cwd=f"/work/dir-{i + 6}")
            for i in range(1, 3)
        ]
        first_file.write_text("".join(line + "\n" for line in first_lines))
        second_file.write_text("".join(line + "\n" for line in second_lines))
        expected_offset = sum(len((line + "\n").encode()) for line in first_lines[:5])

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
            'if [ "$GATE_ENABLED" = "1" ] && [ "$2" = "/work/dir-6" ]; then\n'
            '    printf "R" > "$READY_FIFO"\n'
            '    IFS= read -r _ < "$GATE_FIFO"\n'
            '    printf "after\\n" > "$AFTER_GATE_FILE"\n'
            "fi\n"
            'printf "/work/repo\\n"\n'
        )
        fake_git.chmod(0o755)

        script = Path(__file__).resolve().parent.parent / "bin" / "s1_claude.py"
        cmd = [
            sys.executable, "-I", str(script),
            "--db", str(self.root / "db.sqlite3"),
            "--cas", str(self.root / "cas"),
            "--projects", str(projects),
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
                    _, stderr = proc.communicate()
                    self.fail(f"s1_claude exited early rc={proc.returncode}: {stderr}")
            self.assertTrue(ready, "fake git never reached record 6")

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
        summary = json.loads(stdout)
        self.assertEqual(summary, {
            "dry_run": False,
            "files": 1,
            "read": 5,
            "created": 5,
            "skipped": 0,
            "interrupted": True,
        })

        # Verify record 5 (odd index, past the periodic flush at 4) was flushed,
        # record 6 was not committed (even with fallback scope "dir-6"), and the
        # second file was not started.
        self.assertEqual(self.store.stats()["events"], 5)
        scopes = {
            row["scope"]
            for row in self.store.db.execute("SELECT scope FROM event").fetchall()
        }
        self.assertNotIn("dir-6", scopes)
        self.assertEqual(scopes, {"repo"})
        first_uri = first_file.resolve().as_uri()
        second_uri = second_file.resolve().as_uri()
        ckpt = self.store.checkpoint(adapter.PRODUCER, first_uri)
        self.assertIsNotNone(ckpt)
        self.assertEqual(adapter.parse_locator(ckpt["committed_locator"]), expected_offset)
        self.assertIsNone(self.store.checkpoint(adapter.PRODUCER, second_uri))

        # Resume without gate: picks up record 6 of first file + 2 records of second file.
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
            "SELECT event_id, scope FROM event ORDER BY ingest_lsn"
        ).fetchall()
        uuids = [json.loads(self.store.raw_for(row["event_id"]))["uuid"] for row in rows]
        self.assertEqual(uuids, [f"f1-{i}" for i in range(1, 7)] + ["f2-1", "f2-2"])
        self.assertEqual({row["scope"] for row in rows}, {"repo"})

    def test_subprocess_sigterm_flushes_partial_progress_and_resumes(self) -> None:
        self._run_gated_sigterm_scan(signal_group=False)

    def test_subprocess_sigterm_process_group_does_not_commit_fallback_scope(self) -> None:
        self._run_gated_sigterm_scan(signal_group=True)

    def test_main_sigterm_on_empty_paths_and_last_file_oserror(self) -> None:
        projects = self.root / "projects"
        project = projects / "example"
        project.mkdir(parents=True)
        args = [
            "--db", str(self.root / "db.sqlite3"),
            "--cas", str(self.root / "cas"),
            "--projects", str(projects),
            "scan", "--quiet",
        ]
        prev_handler = signal.getsignal(signal.SIGTERM)

        def empty_after_sigterm(_root: Path) -> list[Path]:
            os.kill(os.getpid(), signal.SIGTERM)
            return []

        stdout = StringIO()
        with (
            patch.object(adapter, "transcript_paths", side_effect=empty_after_sigterm),
            redirect_stdout(stdout),
        ):
            rc = adapter.main(args)
        self.assertEqual(rc, 128 + int(signal.SIGTERM))
        self.assertTrue(json.loads(stdout.getvalue())["interrupted"])
        self.assertIs(signal.getsignal(signal.SIGTERM), prev_handler)

        (project / "only.jsonl").write_text(record(uuid="o1") + "\n")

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
        self.write(record(uuid="a", sessionId="s9"), record(uuid="b", sessionId="s9"))
        self.ingest()
        rows = list(self.store.conversation("claude-code:s9"))
        self.assertEqual(len(rows), 2)

    def test_scope_records_repo_attribution_at_ingest(self) -> None:
        # cwd inside this checkout resolves to the git toplevel's name
        repo = str(Path(__file__).resolve().parent)
        self.write(record(uuid="a", cwd=repo))
        self.ingest()
        scope = self.store.db.execute("SELECT scope FROM event").fetchone()["scope"]
        self.assertNotEqual(scope, "unknown")

    def test_missing_timestamp_falls_back_to_filesystem(self) -> None:
        self.write(json.dumps({"type": "user", "sessionId": "s1", "uuid": "n"}))
        self.ingest()
        row = self.store.db.execute("SELECT ts_source FROM event").fetchone()
        self.assertEqual(row["ts_source"], "filesystem")

    def test_tool_fields_extracted(self) -> None:
        self.write(record(
            type="assistant", uuid="t",
            message={"content": [{"type": "tool_use", "name": "Bash", "id": "call-7"}]},
        ))
        self.ingest()
        row = self.store.db.execute("SELECT tool_name, tool_call_id FROM event").fetchone()
        self.assertEqual(row["tool_name"], "Bash")
        self.assertEqual(row["tool_call_id"], "call-7")

    def test_locator_parsing_round_trip(self) -> None:
        self.assertEqual(adapter.parse_locator("100:250#3"), 250)
        self.assertEqual(adapter.parse_locator(None), 0)
        self.assertEqual(adapter.parse_locator("garbage"), 0)


if __name__ == "__main__":
    unittest.main()
