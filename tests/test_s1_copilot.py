#!/usr/bin/env python3
"""Tests for the Copilot CLI adapter.

Beyond the shared tail semantics: only `<session-state>/<uuid>/events.jsonl`
is ever opened (workspace.yaml, checkpoints/, the summary db stay out), and
the session id comes from `session.start` with the directory uuid as fallback.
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
import s1_copilot as adapter  # noqa: E402

SESSION_ID = "0198a9ed-b61c-4a95-948e-e9ab4d469a42"


def record(rtype: str, data: dict | None = None, n: int = 0, **kw) -> str:
    body = {
        "id": f"ev-{n}",
        "parentId": None,
        "timestamp": f"2026-10-03T18:32:{48 + n:02d}.000Z",
        "type": rtype,
        "data": data or {},
    }
    body.update(kw)
    return json.dumps(body)


SESSION_START = record("session.start", {
    "sessionId": SESSION_ID,
    "producer": "copilot-agent",
    "copilotVersion": "0.0.0",
    "context": {"cwd": "/tmp"},
})


def session_start(cwd: str, n: int = 0, session_id: str = SESSION_ID, **kw) -> str:
    return record(
        "session.start",
        {
            "sessionId": session_id,
            "producer": "copilot-agent",
            "copilotVersion": "0.0.0",
            "context": {"cwd": cwd},
        },
        n=n,
        **kw,
    )


class AdapterTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.store = s1.EvidenceStore(self.root / "db.sqlite3", self.root / "cas")
        self.state = self.root / "session-state"
        session_dir = self.state / SESSION_ID
        session_dir.mkdir(parents=True)
        self.events = session_dir / "events.jsonl"

    def tearDown(self) -> None:
        self.store.close()
        self._tmp.cleanup()

    def write(self, *lines: str, mode: str = "w") -> None:
        with self.events.open(mode) as handle:
            for line in lines:
                handle.write(line + "\n")

    def ingest(self, **kw):
        return adapter.ingest_file(self.store, self.events, batch="test", **kw)


class TestBasicIngest(AdapterTestCase):
    def test_ingests_every_record_once(self) -> None:
        self.write(SESSION_START, record("user.message", n=1),
                   record("assistant.message", {"model": "test-model"}, n=2))
        result = self.ingest()
        self.assertEqual((result["read"], result["created"]), (3, 3))
        self.assertEqual(self.store.stats()["events"], 3)

    def test_rerunning_creates_nothing_new(self) -> None:
        self.write(SESSION_START, record("user.message", n=1))
        self.ingest()
        second = self.ingest()
        self.assertEqual(second["created"], 0)
        self.assertEqual(self.store.stats()["events"], 2)

    def test_resumes_after_append(self) -> None:
        self.write(SESSION_START)
        self.ingest()
        self.write(record("user.message", n=1), mode="a")
        second = self.ingest()
        self.assertEqual(second["read"], 1)
        self.assertEqual(self.store.stats()["events"], 2)

    def test_incomplete_final_line_is_not_ingested_until_terminated(self) -> None:
        with self.events.open("w") as handle:
            handle.write(SESSION_START + "\n")
            handle.write('{"id":"ev-9","type":"user.message"')  # no newline yet
        first = self.ingest()
        self.assertEqual(first["created"], 1)
        with self.events.open("a") as handle:
            handle.write(',"data":{}}\n')
        second = self.ingest()
        self.assertEqual(second["created"], 1)
        self.assertEqual(self.store.stats()["events"], 2)

    def test_truncation_is_recorded_as_a_gap(self) -> None:
        self.write(SESSION_START, record("user.message", n=1))
        self.ingest()
        self.write(record("session.shutdown"))  # rewritten from scratch
        self.ingest()
        self.assertGreaterEqual(self.store.stats()["gaps"], 1)

    def test_dry_run_writes_nothing(self) -> None:
        self.write(SESSION_START)
        result = self.ingest(dry_run=True)
        self.assertEqual(result["read"], 1)
        self.assertEqual(self.store.stats()["events"], 0)

    def test_dry_run_with_checkpoint_every_writes_nothing(self) -> None:
        self.write(SESSION_START, *(record("user.message", n=i) for i in range(1, 4)))
        with patch.object(self.store, "set_checkpoint", wraps=self.store.set_checkpoint) as spy:
            result = self.ingest(dry_run=True, checkpoint_every=1)
        self.assertEqual(result["read"], 4)
        self.assertEqual(self.store.stats()["events"], 0)
        self.assertEqual(spy.call_count, 0)
        self.assertIsNone(self.store.checkpoint(
            adapter.PRODUCER, self.events.resolve().as_uri()))

    def test_periodic_checkpoint_flushes_without_trailing_duplicate_write(self) -> None:
        lines = [SESSION_START, *(record("user.message", n=i) for i in range(1, 6))]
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
        lines = [SESSION_START, *(record("user.message", n=i) for i in range(1, 5))]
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
        fresh_dir = self.state / "0198a9ed-b61c-4a95-948e-e9ab4d469a43"
        fresh_dir.mkdir(parents=True)
        self.events = fresh_dir / "events.jsonl"
        self.write(SESSION_START, *(record("user.message", n=i) for i in range(1, 3)))
        with patch.object(self.store, "set_checkpoint", wraps=self.store.set_checkpoint) as spy:
            self.ingest(checkpoint_every=0)
        self.assertEqual(spy.call_count, 1)

        with self.assertRaises(ValueError):
            self.ingest(checkpoint_every=-1)

    def test_should_stop_flushes_partial_checkpoint_and_resumes_cleanly(self) -> None:
        lines = [SESSION_START, *(record("user.message", n=i) for i in range(1, 5))]
        self.write(*lines)
        expected_offset = sum(len((line + "\n").encode()) for line in lines[:3])

        def stop_before_fourth() -> bool:
            return self.store.stats()["events"] >= 3

        first = self.ingest(checkpoint_every=10, should_stop=stop_before_fourth)
        self.assertEqual(first, {
            "file": self.events.name,
            "read": 3,
            "created": 3,
            "skipped": 0,
            "interrupted": True,
        })
        uri = self.events.resolve().as_uri()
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
        ids = [json.loads(self.store.raw_for(row["event_id"]))["id"] for row in rows]
        self.assertEqual(ids, [f"ev-{i}" for i in range(5)])

    def test_source_mutated_on_first_record_records_gap_without_checkpoint(self) -> None:
        self.write(SESSION_START, record("user.message", n=1))
        uri = self.events.resolve().as_uri()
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
            session_start(repo_cwd, n=0),
            session_start(repo_cwd, n=1),
            session_start(other_cwd, n=2),
            session_start(other_cwd, n=3),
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
                session_start(repo_cwd, n=4),
                session_start(other_cwd, n=5),
                mode="a",
            )
            self.ingest()
            self.assertEqual([call.args[0][2] for call in git.call_args_list],
                             [repo_cwd, other_cwd])

    def test_signal_killed_git_not_cached_and_sigterm_interrupts_without_commit(self) -> None:
        repo_cwd = "/work/repo/a"
        self.write(session_start(repo_cwd, n=0))
        uri = self.events.resolve().as_uri()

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
            "file": self.events.name,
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


class TestAllowList(AdapterTestCase):
    def test_siblings_are_never_listed(self) -> None:
        self.write(SESSION_START)
        (self.events.parent / "workspace.yaml").write_text("cwd: /tmp")
        (self.events.parent / "checkpoints").mkdir()
        (self.events.parent / "checkpoints" / "events.jsonl").write_text("{}\n")
        (self.state / "session-store.db").write_bytes(b"SQLite format 3\x00")
        paths = adapter.events_paths(self.state)
        self.assertEqual(paths, [self.events.resolve()])

    def test_symlink_escaping_the_tree_is_refused(self) -> None:
        outside = self.root / "elsewhere" / "events.jsonl"
        outside.parent.mkdir()
        outside.write_text(SESSION_START + "\n")
        planted = self.state / "deadbeef-dead" / "events.jsonl"
        planted.parent.mkdir()
        planted.symlink_to(outside)
        self.assertFalse(adapter.is_allowed(planted, self.state))
        self.assertEqual(adapter.events_paths(self.state), [])

    def test_path_option_refuses_non_allowlisted_file(self) -> None:
        with self.assertRaises(SystemExit) as ctx:
            adapter.main(["scan", "--session-state", str(self.state),
                          "--path", str(self.state / "session-store.db"),
                          "--db", str(self.root / "x.sqlite3"),
                          "--cas", str(self.root / "x-cas")])
        self.assertEqual(ctx.exception.code, 2)

    def test_missing_source_tree_scans_zero_files(self) -> None:
        rc = adapter.main(["--db", str(self.root / "n.sqlite3"),
                           "--cas", str(self.root / "n-cas"),
                           "--session-state", str(self.root / "no-such-tree"),
                           "scan", "--quiet"])
        self.assertEqual(rc, 0)

    def test_scan_end_to_end_through_main(self) -> None:
        self.write(SESSION_START, record("user.message", n=1))
        rc = adapter.main(["--db", str(self.root / "m.sqlite3"),
                           "--cas", str(self.root / "m-cas"),
                           "--session-state", str(self.state),
                           "scan", "--quiet"])
        self.assertEqual(rc, 0)
        store = s1.EvidenceStore(self.root / "m.sqlite3", self.root / "m-cas")
        self.assertEqual(store.stats()["events"], 2)
        store.close()


class TestScan(AdapterTestCase):
    def test_scope_cache_spans_files_and_is_fresh_per_scan(self) -> None:
        repo_cwd = "/work/repo/a"
        missing_cwd = "/work/missing"
        sess1_id = "00000000-0000-0000-0000-000000000001"
        sess2_id = "00000000-0000-0000-0000-000000000002"
        sess1_dir = self.state / sess1_id
        sess2_dir = self.state / sess2_id
        sess1_dir.mkdir(parents=True)
        sess2_dir.mkdir(parents=True)
        first = sess1_dir / "events.jsonl"
        second = sess2_dir / "events.jsonl"
        first.write_text(
            session_start(repo_cwd, n=0, session_id=sess1_id) + "\n"
            + session_start(repo_cwd, n=1, session_id=sess1_id) + "\n"
            + session_start(missing_cwd, n=2, session_id=sess1_id) + "\n"
        )
        second.write_text(
            session_start(repo_cwd, n=0, session_id=sess2_id) + "\n"
            + session_start(missing_cwd, n=1, session_id=sess2_id) + "\n"
        )

        def lookup(command, **_kwargs):
            if command[2] == missing_cwd:
                raise FileNotFoundError(missing_cwd)
            self.assertEqual(command[2], repo_cwd)
            return subprocess.CompletedProcess(command, 0, stdout="/work/repo\n")

        args = [
            "--db", str(self.root / "db.sqlite3"),
            "--cas", str(self.root / "cas"),
            "--session-state", str(self.state),
            "scan", "--quiet",
        ]
        with patch.object(adapter.subprocess, "run", side_effect=lookup) as git:
            rc = adapter.main(args)
            self.assertEqual(rc, 0)
            self.assertEqual([call.args[0][2] for call in git.call_args_list],
                             [repo_cwd, missing_cwd])
            scopes = self.store.db.execute(
                "SELECT scope, COUNT(*) FROM event GROUP BY scope"
            ).fetchall()
            self.assertEqual(dict(map(tuple, scopes)), {"repo": 3, "missing": 2})

            git.reset_mock()
            with second.open("a") as handle:
                handle.write(session_start(repo_cwd, n=2, session_id=sess2_id) + "\n")
                handle.write(session_start(missing_cwd, n=3, session_id=sess2_id) + "\n")
            rc = adapter.main(args)
            self.assertEqual(rc, 0)
            self.assertEqual([call.args[0][2] for call in git.call_args_list],
                             [repo_cwd, missing_cwd])

    def test_cli_rejects_negative_checkpoint_every(self) -> None:
        stderr = StringIO()
        with redirect_stderr(stderr), self.assertRaises(SystemExit) as ctx:
            adapter.main(["scan", "--checkpoint-every", "-1"])
        self.assertEqual(ctx.exception.code, 2)
        self.assertIn("--checkpoint-every", stderr.getvalue())

    def _run_gated_sigterm_scan(self, *, signal_group: bool) -> None:
        sess1_id = "00000000-0000-0000-0000-000000000001"
        sess2_id = "00000000-0000-0000-0000-000000000002"
        sess1_dir = self.state / sess1_id
        sess2_dir = self.state / sess2_id
        sess1_dir.mkdir(parents=True)
        sess2_dir.mkdir(parents=True)
        first_file = sess1_dir / "events.jsonl"
        second_file = sess2_dir / "events.jsonl"
        first_lines = [
            session_start(f"/work/dir-{i}", n=i, session_id=sess1_id, id=f"f1-{i}")
            for i in range(1, 7)
        ]
        second_lines = [
            session_start(f"/work/dir-{i + 6}", n=i, session_id=sess2_id, id=f"f2-{i}")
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

        script = Path(__file__).resolve().parent.parent / "bin" / "s1_copilot.py"
        cmd = [
            sys.executable, "-I", str(script),
            "--db", str(self.root / "db.sqlite3"),
            "--cas", str(self.root / "cas"),
            "--session-state", str(self.state),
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
                    self.fail(f"s1_copilot exited early rc={proc.returncode}: {stderr}")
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
        ids = [json.loads(self.store.raw_for(row["event_id"]))["id"] for row in rows]
        self.assertEqual(ids, [f"f1-{i}" for i in range(1, 7)] + ["f2-1", "f2-2"])
        self.assertEqual({row["scope"] for row in rows}, {"repo"})

    def test_subprocess_sigterm_flushes_partial_progress_and_resumes(self) -> None:
        self._run_gated_sigterm_scan(signal_group=False)

    def test_subprocess_sigterm_process_group_does_not_commit_fallback_scope(self) -> None:
        self._run_gated_sigterm_scan(signal_group=True)

    def test_main_zero_progress_interrupted_file_not_counted(self) -> None:
        self.write(session_start("/work/repo/a", n=0))
        args = [
            "--db", str(self.root / "db.sqlite3"),
            "--cas", str(self.root / "cas"),
            "--session-state", str(self.state),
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
            "--session-state", str(self.state),
            "scan", "--quiet",
        ]
        prev_handler = signal.getsignal(signal.SIGTERM)

        def empty_after_sigterm(_root: Path) -> list[Path]:
            os.kill(os.getpid(), signal.SIGTERM)
            return []

        stdout = StringIO()
        with (
            patch.object(adapter, "events_paths", side_effect=empty_after_sigterm),
            redirect_stdout(stdout),
        ):
            rc = adapter.main(args)
        self.assertEqual(rc, 128 + int(signal.SIGTERM))
        self.assertTrue(json.loads(stdout.getvalue())["interrupted"])
        self.assertIs(signal.getsignal(signal.SIGTERM), prev_handler)

        self.write(record("user.message", n=1))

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
    def test_session_id_from_record_groups_conversation(self) -> None:
        self.write(SESSION_START, record("user.message", n=1))
        self.ingest()
        rows = list(self.store.conversation(f"copilot:{SESSION_ID}"))
        self.assertEqual(len(rows), 2)

    def test_session_id_falls_back_to_directory_name(self) -> None:
        # No session.start: the directory uuid is the source-layout fallback.
        self.write(record("user.message", n=1))
        self.ingest()
        row = self.store.db.execute(
            "SELECT producer_session_id FROM event").fetchone()
        self.assertEqual(row["producer_session_id"], SESSION_ID)

    def test_role_and_tool_mapping(self) -> None:
        self.write(
            SESSION_START,
            record("user.message", n=1),
            record("tool.execution_start",
                   {"toolName": "bash", "toolCallId": "tc-7"}, n=2),
            record("assistant.message", {"model": "m"}, n=3),
        )
        self.ingest()
        rows = list(self.store.db.execute(
            "SELECT role, origin, event_type, tool_name, tool_call_id FROM event"
            " ORDER BY ingest_lsn"))
        self.assertEqual((rows[1]["role"], rows[1]["origin"]), ("user", "human"))
        self.assertEqual((rows[2]["role"], rows[2]["origin"]), ("tool", "tool"))
        self.assertEqual(rows[2]["tool_name"], "bash")
        self.assertEqual(rows[2]["tool_call_id"], "tc-7")
        self.assertEqual((rows[3]["role"], rows[3]["origin"]), ("assistant", "model"))

    def test_unknown_types_are_retained_as_system(self) -> None:
        self.write(SESSION_START, record("some.future.type", n=1))
        self.ingest()
        row = self.store.db.execute(
            "SELECT role, event_type FROM event ORDER BY ingest_lsn DESC LIMIT 1"
        ).fetchone()
        self.assertEqual(row["role"], "system")
        self.assertEqual(row["event_type"], "some.future.type")

    def test_missing_timestamp_falls_back_to_filesystem(self) -> None:
        line = json.dumps({"id": "ev-x", "type": "user.message", "data": {}})
        self.write(SESSION_START, line)
        self.ingest()
        row = self.store.db.execute(
            "SELECT ts_source FROM event ORDER BY ingest_lsn DESC LIMIT 1").fetchone()
        self.assertEqual(row["ts_source"], "filesystem")


if __name__ == "__main__":
    unittest.main()
