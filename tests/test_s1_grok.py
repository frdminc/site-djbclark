#!/usr/bin/env python3
"""Tests for the grok updates.jsonl adapter.

Beyond the shared tail semantics: only `<sessions>/<cwd>/<uuid>/updates.jsonl`
is ever opened (auth.json, chat_history.jsonl, system_prompt.txt, the .lock
siblings all stay out), and the session id comes from `params.sessionId` with
the directory uuid as fallback.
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
import s1_grok as adapter  # noqa: E402

SESSION_ID = "01a029e7-8756-76b1-9be1-b59674ae6d09"


def update(subtype: str, n: int = 0, **fields) -> str:
    body = {"sessionUpdate": subtype}
    body.update(fields)
    return json.dumps({
        "method": "_x.ai/session/update",
        "timestamp": 1789979008 + n,
        "params": {"sessionId": SESSION_ID, "update": body,
                   "_meta": {"eventId": f"{SESSION_ID}-{n}"}},
    })


def session_update(
    subtype: str,
    n: int = 0,
    *,
    session_id: str = SESSION_ID,
    event_id: str | None = None,
    **fields,
) -> str:
    body = {"sessionUpdate": subtype}
    body.update(fields)
    return json.dumps({
        "method": "_x.ai/session/update",
        "timestamp": 1789979008 + n,
        "params": {
            "sessionId": session_id,
            "update": body,
            "_meta": {"eventId": event_id or f"{session_id}-{n}"},
        },
    })


class AdapterTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.store = s1.EvidenceStore(self.root / "db.sqlite3", self.root / "cas")
        self.sessions = self.root / "sessions"
        session_dir = self.sessions / "%2FUsers%2Ftest" / SESSION_ID
        session_dir.mkdir(parents=True)
        self.updates = session_dir / "updates.jsonl"

    def tearDown(self) -> None:
        self.store.close()
        self._tmp.cleanup()

    def write(self, *lines: str, mode: str = "w") -> None:
        with self.updates.open(mode) as handle:
            for line in lines:
                handle.write(line + "\n")

    def ingest(self, **kw):
        return adapter.ingest_file(self.store, self.updates, batch="test", **kw)


class TestBasicIngest(AdapterTestCase):
    def test_ingests_every_record_once(self) -> None:
        self.write(update("user_message_chunk"), update("agent_message_chunk", n=1))
        result = self.ingest()
        self.assertEqual((result["read"], result["created"]), (2, 2))
        self.assertEqual(self.store.stats()["events"], 2)

    def test_rerunning_creates_nothing_new(self) -> None:
        self.write(update("user_message_chunk"))
        self.ingest()
        second = self.ingest()
        self.assertEqual(second["created"], 0)
        self.assertEqual(self.store.stats()["events"], 1)

    def test_resumes_after_append(self) -> None:
        self.write(update("user_message_chunk"))
        self.ingest()
        self.write(update("agent_message_chunk", n=1), mode="a")
        second = self.ingest()
        self.assertEqual(second["read"], 1)
        self.assertEqual(self.store.stats()["events"], 2)

    def test_incomplete_final_line_is_not_ingested_until_terminated(self) -> None:
        with self.updates.open("w") as handle:
            handle.write(update("user_message_chunk") + "\n")
            handle.write('{"method":"_x.ai/session/update","timestamp":1789979009')
        first = self.ingest()
        self.assertEqual(first["created"], 1)
        with self.updates.open("a") as handle:
            handle.write(',"params":{"sessionId":"%s","update":{"sessionUpdate":"agent_message_chunk"}}}\n' % SESSION_ID)
        second = self.ingest()
        self.assertEqual(second["created"], 1)
        self.assertEqual(self.store.stats()["events"], 2)

    def test_truncation_is_recorded_as_a_gap(self) -> None:
        self.write(update("user_message_chunk"), update("agent_message_chunk", n=1))
        self.ingest()
        self.write(update("task_completed", n=9))  # rewritten from scratch
        self.ingest()
        self.assertGreaterEqual(self.store.stats()["gaps"], 1)

    def test_dry_run_writes_nothing(self) -> None:
        self.write(update("user_message_chunk"))
        result = self.ingest(dry_run=True)
        self.assertEqual(result["read"], 1)
        self.assertEqual(self.store.stats()["events"], 0)

    def test_dry_run_with_checkpoint_every_writes_nothing(self) -> None:
        self.write(*(update("user_message_chunk", n=i) for i in range(4)))
        with patch.object(self.store, "set_checkpoint", wraps=self.store.set_checkpoint) as spy:
            result = self.ingest(dry_run=True, checkpoint_every=1)
        self.assertEqual(result["read"], 4)
        self.assertEqual(self.store.stats()["events"], 0)
        self.assertEqual(spy.call_count, 0)
        self.assertIsNone(self.store.checkpoint(
            adapter.PRODUCER, self.updates.resolve().as_uri()))

    def test_periodic_checkpoint_flushes_without_trailing_duplicate_write(self) -> None:
        lines = [update("user_message_chunk", n=i) for i in range(6)]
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
        lines = [update("user_message_chunk", n=i) for i in range(5)]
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
        fresh_dir = self.sessions / "%2FUsers%2Ftest" / "01a029e7-8756-76b1-9be1-b59674ae6d10"
        fresh_dir.mkdir(parents=True)
        self.updates = fresh_dir / "updates.jsonl"
        self.write(*(update("user_message_chunk", n=i) for i in range(3)))
        with patch.object(self.store, "set_checkpoint", wraps=self.store.set_checkpoint) as spy:
            self.ingest(checkpoint_every=0)
        self.assertEqual(spy.call_count, 1)

        with self.assertRaises(ValueError):
            self.ingest(checkpoint_every=-1)

    def test_should_stop_flushes_partial_checkpoint_and_resumes_cleanly(self) -> None:
        lines = [
            session_update("user_message_chunk", n=i, event_id=f"ev-{i}")
            for i in range(5)
        ]
        self.write(*lines)
        expected_offset = sum(len((line + "\n").encode()) for line in lines[:3])

        def stop_before_fourth() -> bool:
            return self.store.stats()["events"] >= 3

        first = self.ingest(checkpoint_every=10, should_stop=stop_before_fourth)
        self.assertEqual(first, {
            "file": self.updates.name,
            "read": 3,
            "created": 3,
            "skipped": 0,
            "interrupted": True,
        })
        uri = self.updates.resolve().as_uri()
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
        ids = [
            json.loads(self.store.raw_for(row["event_id"]))["params"]["_meta"]["eventId"]
            for row in rows
        ]
        self.assertEqual(ids, [f"ev-{i}" for i in range(5)])

    def test_source_mutated_on_first_record_records_gap_without_checkpoint(self) -> None:
        self.write(update("user_message_chunk"), update("agent_message_chunk", n=1))
        uri = self.updates.resolve().as_uri()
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

    def test_source_mutated_mid_file_flushes_prior_committed_records(self) -> None:
        lines = [update("user_message_chunk", n=i) for i in range(4)]
        self.write(*lines)
        expected_offset = sum(len((line + "\n").encode()) for line in lines[:2])
        uri = self.updates.resolve().as_uri()
        real_put_event = self.store.put_event
        calls = 0

        def mutate_on_third(*args, **kwargs):
            nonlocal calls
            calls += 1
            if calls == 3:
                raise s1.SourceMutated("mutated")
            return real_put_event(*args, **kwargs)

        with (
            patch.object(self.store, "put_event", side_effect=mutate_on_third),
            patch.object(self.store, "set_checkpoint", wraps=self.store.set_checkpoint) as ckpt_spy,
        ):
            result = self.ingest(checkpoint_every=10)
        self.assertEqual(result, {
            "file": self.updates.name,
            "read": 3,
            "created": 2,
            "skipped": 1,
        })
        self.assertEqual(self.store.stats()["events"], 2)
        self.assertEqual(self.store.stats()["gaps"], 1)
        self.assertEqual(ckpt_spy.call_count, 1)
        ckpt = self.store.checkpoint(adapter.PRODUCER, uri)
        self.assertIsNotNone(ckpt)
        self.assertEqual(adapter.parse_locator(ckpt["committed_locator"]), expected_offset)

        # A resumed pass hitting SourceMutated on its first new record leaves the
        # existing checkpoint untouched without rewriting it.
        with (
            patch.object(self.store, "put_event", side_effect=s1.SourceMutated("mutated")),
            patch.object(self.store, "set_checkpoint", wraps=self.store.set_checkpoint) as ckpt_spy,
        ):
            resumed = self.ingest(checkpoint_every=10)
        self.assertEqual(resumed, {
            "file": self.updates.name,
            "read": 1,
            "created": 0,
            "skipped": 1,
        })
        self.assertEqual(ckpt_spy.call_count, 0)
        self.assertEqual(self.store.stats()["gaps"], 2)
        self.assertEqual(
            adapter.parse_locator(self.store.checkpoint(adapter.PRODUCER, uri)["committed_locator"]),
            expected_offset,
        )


class TestAllowList(AdapterTestCase):
    def test_siblings_are_never_listed(self) -> None:
        self.write(update("user_message_chunk"))
        d = self.updates.parent
        (d / "chat_history.jsonl").write_text("{}\n")
        (d / "updates.jsonl.lock").write_text("")
        (d / "system_prompt.txt").write_text("you are grok")
        (d / "summary.json").write_text("{}")
        (self.sessions / "auth.json").write_text('{"token":"x"}')
        (self.sessions / "%2FUsers%2Ftest" / "auth.json").write_text('{"token":"x"}')
        paths = adapter.updates_paths(self.sessions)
        self.assertEqual(paths, [self.updates.resolve()])

    def test_wrong_depth_is_refused(self) -> None:
        shallow = self.sessions / "%2FUsers%2Ftest" / "updates.jsonl"
        shallow.write_text(update("user_message_chunk") + "\n")
        deep = self.updates.parent / "nested" / "updates.jsonl"
        deep.parent.mkdir()
        deep.write_text(update("user_message_chunk") + "\n")
        self.assertFalse(adapter.is_allowed(shallow, self.sessions))
        self.assertFalse(adapter.is_allowed(deep, self.sessions))

    def test_symlink_escaping_the_tree_is_refused(self) -> None:
        outside_dir = self.root / "elsewhere" / "sub"
        outside_dir.mkdir(parents=True)
        outside = outside_dir / "updates.jsonl"
        outside.write_text(update("user_message_chunk") + "\n")
        planted = self.sessions / "%2Fevil" / "deadbeef" / "updates.jsonl"
        planted.parent.mkdir(parents=True)
        planted.symlink_to(outside)
        self.assertFalse(adapter.is_allowed(planted, self.sessions))
        self.assertEqual(adapter.updates_paths(self.sessions), [])

    def test_path_option_refuses_non_allowlisted_file(self) -> None:
        auth = self.sessions / "%2FUsers%2Ftest" / "auth.json"
        auth.write_text('{"token":"x"}')
        with self.assertRaises(SystemExit) as ctx:
            adapter.main(["scan", "--sessions", str(self.sessions),
                          "--path", str(auth),
                          "--db", str(self.root / "x.sqlite3"),
                          "--cas", str(self.root / "x-cas")])
        self.assertEqual(ctx.exception.code, 2)

    def test_missing_source_tree_scans_zero_files(self) -> None:
        rc = adapter.main(["--db", str(self.root / "n.sqlite3"),
                           "--cas", str(self.root / "n-cas"),
                           "--sessions", str(self.root / "no-such-tree"),
                           "scan", "--quiet"])
        self.assertEqual(rc, 0)

    def test_scan_end_to_end_through_main(self) -> None:
        self.write(update("user_message_chunk"), update("tool_call", n=1, title="Bash",
                                                        toolCallId="tc-1"))
        rc = adapter.main(["--db", str(self.root / "m.sqlite3"),
                           "--cas", str(self.root / "m-cas"),
                           "--sessions", str(self.sessions),
                           "scan", "--quiet"])
        self.assertEqual(rc, 0)
        store = s1.EvidenceStore(self.root / "m.sqlite3", self.root / "m-cas")
        self.assertEqual(store.stats()["events"], 2)
        store.close()


class TestScan(AdapterTestCase):
    def test_invalid_path_exits_before_creating_store(self) -> None:
        auth = self.sessions / "%2FUsers%2Ftest" / "auth.json"
        auth.write_text('{"token":"x"}')
        db_path = self.root / "never-created.sqlite3"
        cas_path = self.root / "never-created-cas"
        prev_handler = signal.getsignal(signal.SIGTERM)
        stderr = StringIO()
        with redirect_stderr(stderr), self.assertRaises(SystemExit) as ctx:
            adapter.main([
                "scan",
                "--sessions", str(self.sessions),
                "--path", str(auth),
                "--db", str(db_path),
                "--cas", str(cas_path),
            ])
        self.assertEqual(ctx.exception.code, 2)
        self.assertFalse(db_path.exists())
        self.assertFalse(cas_path.exists())
        self.assertIs(signal.getsignal(signal.SIGTERM), prev_handler)

    def test_cli_rejects_negative_and_non_int_checkpoint_every(self) -> None:
        for bad in ("-1", "abc"):
            stderr = StringIO()
            with redirect_stderr(stderr), self.assertRaises(SystemExit) as ctx:
                adapter.main(["scan", "--checkpoint-every", bad])
            self.assertEqual(ctx.exception.code, 2)
            self.assertIn("--checkpoint-every", stderr.getvalue())

    def test_main_zero_progress_interrupted_file_not_counted(self) -> None:
        self.write(update("user_message_chunk"))
        args = [
            "--db", str(self.root / "db.sqlite3"),
            "--cas", str(self.root / "cas"),
            "--sessions", str(self.sessions),
            "scan", "--quiet",
        ]
        stdout = StringIO()
        with (
            patch.object(
                adapter,
                "ingest_file",
                return_value={
                    "file": self.updates.name,
                    "read": 0,
                    "created": 0,
                    "skipped": 0,
                    "interrupted": True,
                },
            ),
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
            patch.object(adapter, "updates_paths", side_effect=empty_after_sigterm),
            redirect_stdout(stdout),
        ):
            rc = adapter.main(args)
        self.assertEqual(rc, 128 + int(signal.SIGTERM))
        self.assertTrue(json.loads(stdout.getvalue())["interrupted"])
        self.assertIs(signal.getsignal(signal.SIGTERM), prev_handler)

        self.write(update("user_message_chunk"))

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

    def _run_gated_sigterm_scan(self, *, signal_group: bool) -> None:
        sess1_id = "00000000-0000-0000-0000-000000000001"
        sess2_id = "00000000-0000-0000-0000-000000000002"
        sess1_dir = self.sessions / "%2FUsers%2Ftest" / sess1_id
        sess2_dir = self.sessions / "%2FUsers%2Ftest" / sess2_id
        sess1_dir.mkdir(parents=True)
        sess2_dir.mkdir(parents=True)
        first_file = sess1_dir / "updates.jsonl"
        second_file = sess2_dir / "updates.jsonl"
        first_lines = [
            session_update("user_message_chunk", n=i, session_id=sess1_id, event_id=f"f1-{i}")
            for i in range(1, 7)
        ]
        second_lines = [
            session_update("user_message_chunk", n=i, session_id=sess2_id, event_id=f"f2-{i}")
            for i in range(1, 3)
        ]
        first_file.write_text("".join(line + "\n" for line in first_lines))
        second_file.write_text("".join(line + "\n" for line in second_lines))
        expected_offset = sum(len((line + "\n").encode()) for line in first_lines[:5])

        ready_fifo = self.root / "ready.fifo"
        gate_fifo = self.root / "gate.fifo"
        after_gate = self.root / "after-gate"
        os.mkfifo(ready_fifo)
        os.mkfifo(gate_fifo)

        harness = self.root / "sigterm_harness.py"
        harness.write_text(
            "import os\n"
            "import subprocess\n"
            "import sys\n"
            "from pathlib import Path\n"
            "\n"
            "sys.path.insert(0, sys.argv[1])\n"
            "import s1_grok\n"
            "\n"
            "real_iter = s1_grok.iter_records\n"
            "target = Path(os.environ['GATE_FILE']).resolve()\n"
            "ready_fifo = os.environ['READY_FIFO']\n"
            "gate_fifo = os.environ['GATE_FIFO']\n"
            "after_gate = os.environ['AFTER_GATE_FILE']\n"
            "\n"
            "def gated_iter(path: Path, start: int):\n"
            "    for idx, item in enumerate(real_iter(path, start), 1):\n"
            "        if path.resolve() == target and idx == 6:\n"
            "            proc = subprocess.run(\n"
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
            "            if proc.returncode != 0:\n"
            "                return\n"
            "        yield item\n"
            "\n"
            "s1_grok.iter_records = gated_iter\n"
            "raise SystemExit(s1_grok.main(sys.argv[2:]))\n"
        )

        bin_dir = Path(__file__).resolve().parent.parent / "bin"
        script = bin_dir / "s1_grok.py"
        scan_args = [
            "--db", str(self.root / "db.sqlite3"),
            "--cas", str(self.root / "cas"),
            "--sessions", str(self.sessions),
            "scan", "--quiet", "--checkpoint-every", "2",
        ]
        cmd = [sys.executable, "-I", str(harness), str(bin_dir), *scan_args]
        env = dict(
            os.environ,
            GATE_FILE=str(first_file),
            READY_FIFO=str(ready_fifo),
            GATE_FIFO=str(gate_fifo),
            AFTER_GATE_FILE=str(after_gate),
        )

        # Open both FIFOs O_RDWR | O_NONBLOCK before spawning so writes never
        # block if the gate child exits early and select sees no spurious EOF.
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
                    self.fail(f"s1_grok harness exited early rc={proc.returncode}: {stderr}")
            self.assertTrue(ready, "gate never reached record 6")

            if signal_group:
                os.killpg(proc.pid, signal.SIGTERM)
            else:
                proc.send_signal(signal.SIGTERM)
                os.write(gate_fd, b"G\n")
            stdout, stderr = proc.communicate(timeout=20)
        finally:
            try:
                # Only signal/reap while proc.returncode is None (leader unreaped,
                # so its PID/PGID cannot be reused yet). This still fires on
                # TimeoutExpired (including if the leader is a zombie whose
                # grandchild still holds stdout/stderr open).
                if proc.returncode is None:
                    try:
                        os.killpg(proc.pid, signal.SIGKILL)
                    except (ProcessLookupError, PermissionError):
                        pass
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
        # record 6 was not committed, and the second file was not started.
        self.assertEqual(self.store.stats()["events"], 5)
        first_uri = first_file.resolve().as_uri()
        second_uri = second_file.resolve().as_uri()
        ckpt = self.store.checkpoint(adapter.PRODUCER, first_uri)
        self.assertIsNotNone(ckpt)
        self.assertEqual(adapter.parse_locator(ckpt["committed_locator"]), expected_offset)
        self.assertIsNone(self.store.checkpoint(adapter.PRODUCER, second_uri))

        # Resume using the real script directly: picks up record 6 of first file
        # + 2 records of second file with zero duplicates.
        resume = subprocess.run(
            [sys.executable, "-I", str(script), *scan_args],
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
            "SELECT event_id FROM event ORDER BY ingest_lsn"
        ).fetchall()
        ids = [
            json.loads(self.store.raw_for(row["event_id"]))["params"]["_meta"]["eventId"]
            for row in rows
        ]
        self.assertEqual(ids, [f"f1-{i}" for i in range(1, 7)] + ["f2-1", "f2-2"])

    def test_subprocess_sigterm_flushes_partial_progress_and_resumes(self) -> None:
        self._run_gated_sigterm_scan(signal_group=False)

    def test_subprocess_sigterm_process_group_flushes_and_resumes(self) -> None:
        self._run_gated_sigterm_scan(signal_group=True)


class TestMetadata(AdapterTestCase):
    def test_conversation_grouped_by_session(self) -> None:
        self.write(update("user_message_chunk"), update("agent_message_chunk", n=1))
        self.ingest()
        self.assertEqual(
            len(list(self.store.conversation(f"grok:{SESSION_ID}"))), 2)

    def test_session_id_falls_back_to_directory_name(self) -> None:
        line = json.dumps({"method": "_x.ai/session/update", "timestamp": 1789979008,
                           "params": {"update": {"sessionUpdate": "background_tasks"}}})
        self.write(line)
        self.ingest()
        row = self.store.db.execute(
            "SELECT producer_session_id FROM event").fetchone()
        self.assertEqual(row["producer_session_id"], SESSION_ID)

    def test_role_and_tool_mapping(self) -> None:
        self.write(
            update("user_message_chunk"),
            update("tool_call", n=1, title="Bash", toolCallId="tc-9"),
            update("agent_thought_chunk", n=2),
            update("hook_execution", n=3, event_name="pre"),
        )
        self.ingest()
        rows = list(self.store.db.execute(
            "SELECT role, origin, event_type, tool_name, tool_call_id FROM event"
            " ORDER BY ingest_lsn"))
        self.assertEqual((rows[0]["role"], rows[0]["origin"]), ("user", "human"))
        self.assertEqual((rows[1]["role"], rows[1]["origin"]), ("tool", "tool"))
        self.assertEqual(rows[1]["tool_name"], "Bash")
        self.assertEqual(rows[1]["tool_call_id"], "tc-9")
        self.assertEqual((rows[2]["role"], rows[2]["origin"]), ("assistant", "model"))
        self.assertEqual((rows[3]["role"], rows[3]["origin"]), ("system", "system"))
        self.assertEqual(rows[3]["event_type"], "_x.ai/session/update.hook_execution")

    def test_epoch_timestamp_is_producer_time(self) -> None:
        self.write(update("user_message_chunk"))
        self.ingest()
        row = self.store.db.execute(
            "SELECT ts_utc, ts_source FROM event").fetchone()
        self.assertEqual(row["ts_source"], "producer")
        self.assertTrue(row["ts_utc"].endswith("Z"))


if __name__ == "__main__":
    unittest.main()
