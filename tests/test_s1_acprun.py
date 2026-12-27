#!/usr/bin/env python3
"""Tests for the acp-run capture adapter.

Beyond the shared tail semantics, the properties that matter here: agent and
model identity come from the records (never the file name), and only `*.jsonl`
directly under the log dir is ever opened — the `.stderr` siblings stay out.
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
import s1_acprun as adapter  # noqa: E402


def record(kind: str, data: dict | None = None, t: float = 1791052338.0) -> str:
    return json.dumps({"t": t, "kind": kind, "data": data or {}})


def user_update(event_id: str, n: int = 0) -> str:
    return record(
        "update",
        {
            "sessionUpdate": "user_message_chunk",
            "eventId": event_id,
            "content": {"type": "text", "text": event_id},
        },
        t=1791052338.0 + n,
    )


INITIALIZE = record("initialize", {
    "protocolVersion": 1,
    "agentInfo": {"name": "OpenCode", "version": "2.0.22"},
    "agentCapabilities": {},
})
NEW_SESSION = record("new_session", {
    "sessionId": "sess-abc",
    "configOptions": [
        {"id": "model", "category": "model", "currentValue": "opencode/test-model",
         "options": []},
        {"id": "mode", "currentValue": "build", "options": []},
    ],
})


class AdapterTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.store = s1.EvidenceStore(self.root / "db.sqlite3", self.root / "cas")
        self.log_dir = self.root / "acp-run"
        self.log_dir.mkdir()
        # The file name deliberately names the WRONG agent: identity must come
        # from the records, not the name.
        self.log = self.log_dir / "20261003-143217-wrongagent-14336.jsonl"

    def tearDown(self) -> None:
        self.store.close()
        self._tmp.cleanup()

    def write(self, *lines: str, mode: str = "w") -> None:
        with self.log.open(mode) as handle:
            for line in lines:
                handle.write(line + "\n")

    def ingest(self, **kw):
        return adapter.ingest_file(self.store, self.log, batch="test", **kw)


class TestBasicIngest(AdapterTestCase):
    def test_ingests_every_record_once(self) -> None:
        self.write(INITIALIZE, NEW_SESSION,
                   record("update", {"sessionUpdate": "user_message_chunk",
                                     "content": {"type": "text", "text": "hi"}}))
        result = self.ingest()
        self.assertEqual((result["read"], result["created"]), (3, 3))
        self.assertEqual(self.store.stats()["events"], 3)

    def test_rerunning_creates_nothing_new(self) -> None:
        self.write(INITIALIZE, NEW_SESSION)
        self.ingest()
        second = self.ingest()
        self.assertEqual(second["created"], 0)
        self.assertEqual(self.store.stats()["events"], 2)

    def test_resumes_after_append(self) -> None:
        self.write(INITIALIZE)
        self.ingest()
        self.write(NEW_SESSION, mode="a")
        second = self.ingest()
        self.assertEqual(second["read"], 1)
        self.assertEqual(self.store.stats()["events"], 2)

    def test_incomplete_final_line_is_not_ingested_until_terminated(self) -> None:
        with self.log.open("w") as handle:
            handle.write(INITIALIZE + "\n")
            handle.write('{"t":1791052339.0,"kind":"new_session"')  # no newline yet
        first = self.ingest()
        self.assertEqual(first["created"], 1)
        with self.log.open("a") as handle:
            handle.write(',"data":{"sessionId":"sess-abc"}}\n')
        second = self.ingest()
        self.assertEqual(second["created"], 1)
        self.assertEqual(self.store.stats()["events"], 2)

    def test_truncation_is_recorded_as_a_gap(self) -> None:
        self.write(INITIALIZE, NEW_SESSION)
        self.ingest()
        self.write(record("result", {"exit": 0}))  # rewritten from scratch
        self.ingest()
        self.assertGreaterEqual(self.store.stats()["gaps"], 1)

    def test_dry_run_writes_nothing(self) -> None:
        self.write(INITIALIZE)
        result = self.ingest(dry_run=True)
        self.assertEqual(result["read"], 1)
        self.assertEqual(self.store.stats()["events"], 0)

    def test_dry_run_with_checkpoint_every_writes_nothing(self) -> None:
        self.write(*(user_update(f"dry-{i}", n=i) for i in range(4)))
        with patch.object(self.store, "set_checkpoint", wraps=self.store.set_checkpoint) as spy:
            result = self.ingest(dry_run=True, checkpoint_every=1)
        self.assertEqual(result["read"], 4)
        self.assertEqual(self.store.stats()["events"], 0)
        self.assertEqual(spy.call_count, 0)
        self.assertIsNone(self.store.checkpoint(
            adapter.PRODUCER, self.log.resolve().as_uri()))

    def test_periodic_checkpoint_flushes_without_trailing_duplicate_write(self) -> None:
        lines = [user_update(f"ev-{i}", n=i) for i in range(6)]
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
        lines = [user_update(f"rem-{i}", n=i) for i in range(5)]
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

        # Fresh log with checkpoint_every=0 writes only once at EOF.
        self.log = self.log_dir / "20261003-143218-fresh-14337.jsonl"
        self.write(*(user_update(f"eof-{i}", n=i) for i in range(3)))
        with patch.object(self.store, "set_checkpoint", wraps=self.store.set_checkpoint) as spy:
            self.ingest(checkpoint_every=0)
        self.assertEqual(spy.call_count, 1)

        with self.assertRaises(ValueError):
            self.ingest(checkpoint_every=-1)

    def test_should_stop_flushes_partial_checkpoint_and_resumes_cleanly(self) -> None:
        lines = [user_update(f"ev-{i}", n=i) for i in range(5)]
        self.write(*lines)
        expected_offset = sum(len((line + "\n").encode()) for line in lines[:3])

        def stop_before_fourth() -> bool:
            return self.store.stats()["events"] >= 3

        first = self.ingest(checkpoint_every=10, should_stop=stop_before_fourth)
        self.assertEqual(first, {
            "file": self.log.name,
            "read": 3,
            "created": 3,
            "skipped": 0,
            "interrupted": True,
        })
        uri = self.log.resolve().as_uri()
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
            json.loads(self.store.raw_for(row["event_id"]))["data"]["eventId"]
            for row in rows
        ]
        self.assertEqual(ids, [f"ev-{i}" for i in range(5)])

    def test_source_mutated_on_first_record_records_gap_without_checkpoint(self) -> None:
        self.write(user_update("m-0", n=0), user_update("m-1", n=1))
        uri = self.log.resolve().as_uri()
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
        lines = [user_update(f"m-{i}", n=i) for i in range(4)]
        self.write(*lines)
        expected_offset = sum(len((line + "\n").encode()) for line in lines[:2])
        uri = self.log.resolve().as_uri()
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
            "file": self.log.name,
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
            "file": self.log.name,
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


class TestContentIdentity(AdapterTestCase):
    def test_agent_and_model_come_from_records_not_filename(self) -> None:
        self.write(INITIALIZE, NEW_SESSION,
                   record("update", {"sessionUpdate": "agent_message_chunk",
                                     "content": {"type": "text", "text": "ok"}}))
        self.ingest()
        rows = list(self.store.db.execute(
            "SELECT scope, producer_version FROM event ORDER BY ingest_lsn"))
        self.assertEqual(rows[0]["producer_version"], "2.0.22")
        # File name says "wrongagent"; records say OpenCode + its model.
        self.assertEqual(rows[0]["scope"], "opencode")
        self.assertEqual(rows[2]["scope"], "opencode/opencode/test-model")

    def test_session_id_groups_conversation(self) -> None:
        self.write(INITIALIZE, NEW_SESSION,
                   record("update", {"sessionUpdate": "user_message_chunk"}))
        self.ingest()
        # initialize precedes the new_session announcement, so it is ingested
        # before the session id exists; everything from new_session on groups.
        self.assertEqual(
            len(list(self.store.conversation("acp-run:sess-abc"))), 2)

    def test_epoch_timestamp_is_producer_time(self) -> None:
        self.write(INITIALIZE)
        self.ingest()
        row = self.store.db.execute(
            "SELECT ts_utc, ts_source FROM event").fetchone()
        self.assertEqual(row["ts_source"], "producer")
        self.assertTrue(row["ts_utc"].endswith("Z"))

    def test_role_and_tool_mapping(self) -> None:
        self.write(
            INITIALIZE,
            record("update", {"sessionUpdate": "user_message_chunk"}),
            record("update", {"sessionUpdate": "tool_call", "title": "Bash",
                              "toolCallId": "call-3"}),
            record("prompt_response", {"stopReason": "end_turn"}),
        )
        self.ingest()
        rows = list(self.store.db.execute(
            "SELECT role, origin, event_type, tool_name, tool_call_id FROM event"
            " ORDER BY ingest_lsn"))
        self.assertEqual((rows[1]["role"], rows[1]["origin"]), ("user", "human"))
        self.assertEqual((rows[2]["role"], rows[2]["origin"]), ("tool", "tool"))
        self.assertEqual(rows[2]["tool_name"], "Bash")
        self.assertEqual(rows[2]["tool_call_id"], "call-3")
        self.assertEqual((rows[3]["role"], rows[3]["event_type"]),
                         ("assistant", "prompt_response"))

    def test_handshake_failure_records_are_retained(self) -> None:
        self.write(record("handshake_timeout", {"attempt": 1, "secs": 5}))
        result = self.ingest()
        self.assertEqual(result["created"], 1)
        row = self.store.db.execute("SELECT scope, role FROM event").fetchone()
        self.assertEqual(row["scope"], "acp-run")  # no initialize: safe default
        self.assertEqual(row["role"], "system")


class TestAllowList(AdapterTestCase):
    def test_stderr_and_non_jsonl_siblings_are_never_listed(self) -> None:
        self.write(INITIALIZE)
        (self.log_dir / "20261003-143217-wrongagent-14336.stderr").write_text("err")
        (self.log_dir / "notes.txt").write_text("hello")
        (self.log_dir / "subdir").mkdir()
        (self.log_dir / "subdir" / "nested.jsonl").write_text(INITIALIZE + "\n")
        paths = adapter.log_paths(self.log_dir)
        self.assertEqual(paths, [self.log.resolve()])

    def test_path_option_refuses_non_allowlisted_file(self) -> None:
        stderr = self.log_dir / "x.stderr"
        stderr.write_text("secret-ish")
        with self.assertRaises(SystemExit) as ctx:
            adapter.main(["scan", "--log-dir", str(self.log_dir),
                          "--path", str(stderr),
                          "--db", str(self.root / "x.sqlite3"),
                          "--cas", str(self.root / "x-cas")])
        self.assertEqual(ctx.exception.code, 2)

    def test_missing_log_dir_scans_zero_files(self) -> None:
        rc = adapter.main(["--db", str(self.root / "n.sqlite3"),
                           "--cas", str(self.root / "n-cas"),
                           "--log-dir", str(self.root / "no-such-dir"),
                           "scan", "--quiet"])
        self.assertEqual(rc, 0)

    def test_scan_end_to_end_through_main(self) -> None:
        self.write(INITIALIZE, NEW_SESSION)
        rc = adapter.main(["--db", str(self.root / "m.sqlite3"),
                           "--cas", str(self.root / "m-cas"),
                           "--log-dir", str(self.log_dir),
                           "scan", "--quiet"])
        self.assertEqual(rc, 0)
        store = s1.EvidenceStore(self.root / "m.sqlite3", self.root / "m-cas")
        self.assertEqual(store.stats()["events"], 2)
        store.close()


class TestScan(AdapterTestCase):
    def test_invalid_path_exits_before_creating_store(self) -> None:
        stderr_file = self.log_dir / "auth.stderr"
        stderr_file.write_text('{"token":"x"}')
        db_path = self.root / "never-created.sqlite3"
        cas_path = self.root / "never-created-cas"
        prev_handler = signal.getsignal(signal.SIGTERM)
        stderr = StringIO()
        with redirect_stderr(stderr), self.assertRaises(SystemExit) as ctx:
            adapter.main([
                "--log-dir", str(self.log_dir),
                "--db", str(db_path),
                "--cas", str(cas_path),
                "scan",
                "--path", str(stderr_file),
            ])
        self.assertEqual(ctx.exception.code, 2)
        self.assertIn("not an allow-listed", stderr.getvalue())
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
        self.write(user_update("u-0"))
        args = [
            "--db", str(self.root / "db.sqlite3"),
            "--cas", str(self.root / "cas"),
            "--log-dir", str(self.log_dir),
            "scan", "--quiet",
        ]
        stdout = StringIO()
        with (
            patch.object(
                adapter,
                "ingest_file",
                return_value={
                    "file": self.log.name,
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
            "--log-dir", str(self.log_dir),
            "scan", "--quiet",
        ]
        prev_handler = signal.getsignal(signal.SIGTERM)

        def empty_after_sigterm(_root: Path) -> list[Path]:
            os.kill(os.getpid(), signal.SIGTERM)
            return []

        stdout = StringIO()
        with (
            patch.object(adapter, "log_paths", side_effect=empty_after_sigterm),
            redirect_stdout(stdout),
        ):
            rc = adapter.main(args)
        self.assertEqual(rc, 128 + int(signal.SIGTERM))
        self.assertTrue(json.loads(stdout.getvalue())["interrupted"])
        self.assertIs(signal.getsignal(signal.SIGTERM), prev_handler)

        self.write(user_update("u-0"))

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
        first_file = self.log_dir / "20261003-000001-agent-1.jsonl"
        second_file = self.log_dir / "20261003-000002-agent-2.jsonl"
        first_lines = [user_update(f"f1-{i}", n=i) for i in range(1, 7)]
        second_lines = [user_update(f"f2-{i}", n=i) for i in range(1, 3)]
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
            "import s1_acprun\n"
            "\n"
            "real_iter = s1_acprun.iter_records\n"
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
            "s1_acprun.iter_records = gated_iter\n"
            "raise SystemExit(s1_acprun.main(sys.argv[2:]))\n"
        )

        bin_dir = Path(__file__).resolve().parent.parent / "bin"
        script = bin_dir / "s1_acprun.py"
        scan_args = [
            "--db", str(self.root / "db.sqlite3"),
            "--cas", str(self.root / "cas"),
            "--log-dir", str(self.log_dir),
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
                    self.fail(f"s1_acprun harness exited early rc={proc.returncode}: {stderr}")
            self.assertTrue(ready, "gate never reached record 6")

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
            json.loads(self.store.raw_for(row["event_id"]))["data"]["eventId"]
            for row in rows
        ]
        self.assertEqual(ids, [f"f1-{i}" for i in range(1, 7)] + ["f2-1", "f2-2"])

    def test_subprocess_sigterm_flushes_partial_progress_and_resumes(self) -> None:
        self._run_gated_sigterm_scan(signal_group=False)

    def test_subprocess_sigterm_process_group_flushes_and_resumes(self) -> None:
        self._run_gated_sigterm_scan(signal_group=True)


if __name__ == "__main__":
    unittest.main()
