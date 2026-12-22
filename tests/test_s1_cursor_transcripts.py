"""Synthetic Cursor project transcript tests; no real transcript text."""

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
import uuid
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "bin"))

import s1_cursor_transcripts as adapter
import s1_evidence as s1


class CursorTranscriptTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name) / "projects"
        self.root.mkdir()
        self.store = s1.EvidenceStore(
            Path(self.temp.name) / "s1.db", Path(self.temp.name) / "cas"
        )
        self.session_id = str(uuid.uuid4())
        self.path = self.make_transcript("project-fixture", self.session_id)

    def tearDown(self) -> None:
        self.store.close()
        self.temp.cleanup()

    def make_transcript(self, project: str, session_id: str) -> Path:
        directory = self.root / project / "agent-transcripts" / session_id
        directory.mkdir(parents=True)
        return directory / f"{session_id}.jsonl"

    @staticmethod
    def line(role: str, text: str) -> bytes:
        return (json.dumps({"role": role, "message": {"content": text}}) + "\n").encode(
            "utf-8"
        )

    def scan(self, **kwargs):
        return adapter.scan(
            self.store, root=self.root, batch="cursor-transcript-test", **kwargs
        )

    def test_exact_bytes_idempotency_and_sensitivity(self) -> None:
        first_line = self.line("user", "synthetic user text")
        second_line = self.line("assistant", "synthetic assistant text")
        self.path.write_bytes(first_line + second_line)

        first = self.scan()
        second = self.scan()

        self.assertEqual((first["read"], first["created"]), (2, 2))
        self.assertEqual(second["created"], 0)
        self.assertEqual(second["read"], 0)
        rows = list(
            self.store.db.execute(
                "SELECT event_id,role,sensitivity FROM event WHERE producer=? ORDER BY source_seq",
                (adapter.PRODUCER,),
            )
        )
        self.assertEqual([row["role"] for row in rows], ["user", "assistant"])
        self.assertEqual({row["sensitivity"] for row in rows}, {"sensitive"})
        self.assertEqual(
            [self.store.raw_for(row["event_id"]) for row in rows],
            [first_line, second_line],
        )

    def test_partial_tail_is_deferred_then_resumed(self) -> None:
        complete = self.line("user", "synthetic complete")
        partial = b'{"role":"assistant","message":{"content":"synthetic partial"}'
        self.path.write_bytes(complete + partial)

        first = adapter.ingest_file(
            self.store, self.path, root=self.root, batch="first"
        )
        self.assertEqual((first["read"], first["created"]), (1, 1))
        self.path.write_bytes(
            complete + partial + b"}\n" + self.line("assistant", "synthetic next")
        )
        second = adapter.ingest_file(
            self.store, self.path, root=self.root, batch="second"
        )
        self.assertEqual((second["read"], second["created"]), (2, 2))
        self.assertEqual(self.store.stats()["events"], 3)

    def test_shrunk_source_records_gap_and_keeps_prior_events(self) -> None:
        self.path.write_bytes(
            self.line("user", "synthetic original one")
            + self.line("assistant", "synthetic original two")
        )
        self.scan()
        prior_events = self.store.stats()["events"]
        self.path.write_bytes(self.line("user", "synthetic replacement"))

        result = self.scan()

        self.assertEqual(result["created"], 1)
        self.assertGreaterEqual(result["gaps"], 1)
        self.assertEqual(self.store.stats()["events"], prior_events + 1)

    def test_dry_run_does_not_write_events_gaps_or_checkpoints(self) -> None:
        self.path.write_bytes(self.line("user", "synthetic dry run"))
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

    def test_dry_run_with_checkpoint_every_writes_nothing(self) -> None:
        self.path.write_bytes(
            b"".join(self.line("user", f"synthetic dry {i}") for i in range(4))
        )
        with patch.object(
            self.store, "set_checkpoint", wraps=self.store.set_checkpoint
        ) as spy:
            result = adapter.ingest_file(
                self.store,
                self.path,
                root=self.root,
                batch="dry",
                dry_run=True,
                checkpoint_every=1,
            )
        self.assertEqual(result["read"], 4)
        self.assertNotIn("interrupted", result)
        self.assertEqual(self.store.stats()["events"], 0)
        self.assertEqual(self.store.stats()["gaps"], 0)
        self.assertEqual(spy.call_count, 0)
        uri = adapter.source_uri(self.path, self.root)
        self.assertIsNone(self.store.checkpoint(adapter.PRODUCER, uri))

    def test_allow_list_excludes_neighboring_project_state_and_symlinks(self) -> None:
        self.path.write_bytes(self.line("user", "synthetic allowed"))
        project = self.root / "project-fixture"
        (project / "worker.log").write_text("sentinel", encoding="utf-8")
        (project / "mcp-auth.json").write_text("sentinel", encoding="utf-8")
        outside = Path(self.temp.name) / "outside.jsonl"
        outside.write_bytes(self.line("user", "synthetic outside"))
        linked_session = str(uuid.uuid4())
        linked = project / "agent-transcripts" / linked_session
        linked.mkdir()
        (linked / f"{linked_session}.jsonl").symlink_to(outside)

        self.assertEqual(adapter.transcript_paths(self.root), [self.path])
        result = self.scan()
        self.assertEqual(result["created"], 1)

    def test_malformed_complete_line_is_preserved_and_counted(self) -> None:
        raw = b"{synthetic-invalid-json\n"
        self.path.write_bytes(raw)

        result = self.scan()

        self.assertEqual((result["created"], result["unparsed"]), (1, 1))
        row = self.store.db.execute("SELECT event_id FROM event").fetchone()
        self.assertEqual(self.store.raw_for(row["event_id"]), raw)

    def test_same_uuid_in_another_project_has_distinct_source_identity(self) -> None:
        duplicate = self.make_transcript("other-project", self.session_id)
        self.path.write_bytes(self.line("user", "synthetic first project"))
        duplicate.write_bytes(self.line("user", "synthetic other project"))

        result = self.scan()

        self.assertEqual(result["created"], 2)
        uris = {
            row[0]
            for row in self.store.db.execute(
                "SELECT DISTINCT source_uri FROM event WHERE producer=?",
                (adapter.PRODUCER,),
            )
        }
        self.assertEqual(len(uris), 2)

    def test_vanished_previously_captured_transcript_records_gap(self) -> None:
        self.path.write_bytes(self.line("user", "synthetic retained"))
        self.scan()
        self.path.unlink()

        result = self.scan()

        self.assertGreaterEqual(result["gaps"], 1)
        self.assertEqual(self.store.stats()["events"], 1)

    def test_periodic_checkpoint_flushes_every_n_without_trailing_duplicate(
        self,
    ) -> None:
        lines = [self.line("user", f"synthetic rec {i}") for i in range(6)]
        self.path.write_bytes(b"".join(lines))
        offsets = []
        total = 0
        for raw in lines:
            total += len(raw)
            offsets.append(total)

        with patch.object(
            self.store, "set_checkpoint", wraps=self.store.set_checkpoint
        ) as spy:
            result = adapter.ingest_file(
                self.store,
                self.path,
                root=self.root,
                batch="periodic",
                checkpoint_every=2,
            )

        self.assertEqual(
            result,
            {
                "read": 6,
                "created": 6,
                "skipped": 0,
                "gaps": 0,
                "unparsed": 0,
                "failed": 0,
            },
        )
        self.assertEqual(
            spy.call_count, 3, "exact multiple must not write a trailing duplicate"
        )
        flushed = [
            adapter.parse_locator(call.kwargs["committed_locator"])
            for call in spy.call_args_list
        ]
        self.assertEqual(flushed, [offsets[1], offsets[3], offsets[5]])

    def test_periodic_checkpoint_remainder_zero_and_negative(self) -> None:
        lines = [self.line("user", f"synthetic rem {i}") for i in range(5)]
        self.path.write_bytes(b"".join(lines))
        offsets = []
        total = 0
        for raw in lines:
            total += len(raw)
            offsets.append(total)

        with patch.object(
            self.store, "set_checkpoint", wraps=self.store.set_checkpoint
        ) as spy:
            adapter.ingest_file(
                self.store,
                self.path,
                root=self.root,
                batch="remainder",
                checkpoint_every=2,
            )
        self.assertEqual(
            [
                adapter.parse_locator(c.kwargs["committed_locator"])
                for c in spy.call_args_list
            ],
            [offsets[1], offsets[3], offsets[4]],
        )

        # checkpoint_every=0 flushes once at end of file.
        fresh = self.make_transcript("project-eof", str(uuid.uuid4()))
        fresh_lines = [self.line("user", f"synthetic eof {i}") for i in range(3)]
        fresh.write_bytes(b"".join(fresh_lines))
        with patch.object(
            self.store, "set_checkpoint", wraps=self.store.set_checkpoint
        ) as spy:
            result = adapter.ingest_file(
                self.store,
                fresh,
                root=self.root,
                batch="eof-only",
                checkpoint_every=0,
            )
        self.assertEqual(result["created"], 3)
        self.assertEqual(spy.call_count, 1)
        self.assertEqual(
            adapter.parse_locator(spy.call_args.kwargs["committed_locator"]),
            sum(len(raw) for raw in fresh_lines),
        )

        with self.assertRaises(ValueError):
            adapter.ingest_file(
                self.store,
                self.path,
                root=self.root,
                batch="bad",
                checkpoint_every=-1,
            )
        with self.assertRaises(ValueError):
            self.scan(checkpoint_every=-1)

    def test_cli_checkpoint_every_flag_and_rejects_invalid(self) -> None:
        lines = [self.line("user", f"synthetic cli {i}") for i in range(4)]
        self.path.write_bytes(b"".join(lines))
        db_path = Path(self.temp.name) / "cli.db"
        cas_path = Path(self.temp.name) / "cli-cas"
        stdout = StringIO()
        with redirect_stdout(stdout):
            rc = adapter.main(
                [
                    "--db",
                    str(db_path),
                    "--cas",
                    str(cas_path),
                    "--projects",
                    str(self.root),
                    "scan",
                    "--checkpoint-every",
                    "2",
                ]
            )
        self.assertEqual(rc, 0)
        self.assertEqual(
            json.loads(stdout.getvalue()),
            {
                "dry_run": 0,
                "files": 1,
                "read": 4,
                "created": 4,
                "skipped": 0,
                "gaps": 0,
                "failed": 0,
                "unparsed": 0,
            },
        )

        never_db = Path(self.temp.name) / "never.db"
        never_cas = Path(self.temp.name) / "never-cas"
        prev_handler = signal.getsignal(signal.SIGTERM)
        for bad in ("-1", "abc"):
            stderr = StringIO()
            with redirect_stderr(stderr), self.assertRaises(SystemExit) as ctx:
                adapter.main(
                    [
                        "--db",
                        str(never_db),
                        "--cas",
                        str(never_cas),
                        "scan",
                        "--checkpoint-every",
                        bad,
                    ]
                )
            self.assertEqual(ctx.exception.code, 2)
            self.assertIn("--checkpoint-every", stderr.getvalue())
        self.assertFalse(never_db.exists())
        self.assertFalse(never_cas.exists())
        self.assertIs(signal.getsignal(signal.SIGTERM), prev_handler)

    def test_should_stop_flushes_partial_progress_and_skips_missing_sweep(
        self,
    ) -> None:
        vanished = self.make_transcript("project-vanished", str(uuid.uuid4()))
        vanished.write_bytes(self.line("user", "synthetic vanished"))
        self.scan()
        vanished.unlink()

        lines = [self.line("user", f"synthetic stop {i}") for i in range(5)]
        self.path.write_bytes(b"".join(lines))
        expected_offset = sum(len(raw) for raw in lines[:3])
        uri = adapter.source_uri(self.path, self.root)

        def stop_after_three() -> bool:
            return self.store.stats()["events"] >= 4

        first = self.scan(checkpoint_every=10, should_stop=stop_after_three)
        self.assertEqual(
            first,
            {
                "files": 1,
                "read": 3,
                "created": 3,
                "skipped": 0,
                "gaps": 0,
                "failed": 0,
                "unparsed": 0,
                "interrupted": True,
            },
        )
        self.assertEqual(self.store.stats()["gaps"], 0)
        ckpt = self.store.checkpoint(adapter.PRODUCER, uri)
        self.assertIsNotNone(ckpt)
        self.assertEqual(
            adapter.parse_locator(ckpt["committed_locator"]), expected_offset
        )

        # Resume completes the remaining 2 records and runs the missing-source sweep.
        second = self.scan(checkpoint_every=10)
        self.assertEqual(
            second,
            {
                "files": 1,
                "read": 2,
                "created": 2,
                "skipped": 0,
                "gaps": 1,
                "failed": 0,
                "unparsed": 0,
            },
        )
        self.assertEqual(self.store.stats()["events"], 6)
        rows = self.store.db.execute(
            "SELECT event_id FROM event WHERE source_uri=? ORDER BY source_seq",
            (uri,),
        ).fetchall()
        self.assertEqual([self.store.raw_for(row["event_id"]) for row in rows], lines)

    def test_should_stop_before_first_record_skips_sweep_and_writes_nothing(
        self,
    ) -> None:
        vanished = self.make_transcript("project-vanished", str(uuid.uuid4()))
        vanished.write_bytes(self.line("user", "synthetic vanished"))
        self.scan()
        vanished.unlink()

        self.path.write_bytes(self.line("user", "synthetic untouched"))
        with patch.object(
            self.store, "set_checkpoint", wraps=self.store.set_checkpoint
        ) as spy:
            result = self.scan(should_stop=lambda: True)
        self.assertEqual(
            result,
            {
                "files": 0,
                "read": 0,
                "created": 0,
                "skipped": 0,
                "gaps": 0,
                "failed": 0,
                "unparsed": 0,
                "interrupted": True,
            },
        )
        self.assertEqual(spy.call_count, 0)
        self.assertEqual(self.store.stats()["gaps"], 0)
        self.assertIsNone(
            self.store.checkpoint(
                adapter.PRODUCER, adapter.source_uri(self.path, self.root)
            )
        )

    def test_source_mutated_on_first_record_writes_no_checkpoint(self) -> None:
        self.path.write_bytes(
            self.line("user", "synthetic m0") + self.line("user", "synthetic m1")
        )
        uri = adapter.source_uri(self.path, self.root)
        with (
            patch.object(
                self.store, "put_event", side_effect=s1.SourceMutated("collision")
            ),
            patch.object(
                self.store, "set_checkpoint", wraps=self.store.set_checkpoint
            ) as spy,
        ):
            result = adapter.ingest_file(
                self.store, self.path, root=self.root, batch="mut-first"
            )
        self.assertEqual(result["read"], 2)
        self.assertEqual(result["created"], 0)
        self.assertEqual(result["failed"], 1)
        self.assertEqual(result["gaps"], 2)
        self.assertNotIn("interrupted", result)
        self.assertEqual(spy.call_count, 0)
        self.assertIsNone(self.store.checkpoint(adapter.PRODUCER, uri))

        # Resuming into a SourceMutated on the first new record leaves an
        # existing checkpoint untouched without rewriting it.
        first_line = self.line("user", "synthetic base")
        second_line = self.line("user", "synthetic collide")
        fresh = self.make_transcript("project-existing", str(uuid.uuid4()))
        fresh_uri = adapter.source_uri(fresh, self.root)
        fresh.write_bytes(first_line)
        adapter.ingest_file(self.store, fresh, root=self.root, batch="base")
        prior_ckpt = self.store.checkpoint(adapter.PRODUCER, fresh_uri)
        self.assertIsNotNone(prior_ckpt)

        fresh.write_bytes(first_line + second_line)
        with (
            patch.object(
                self.store, "put_event", side_effect=s1.SourceMutated("collision")
            ),
            patch.object(
                self.store, "set_checkpoint", wraps=self.store.set_checkpoint
            ) as spy,
        ):
            resumed = adapter.ingest_file(
                self.store, fresh, root=self.root, batch="resume-collide"
            )
        self.assertEqual(resumed["failed"], 1)
        self.assertEqual(resumed["gaps"], 1)
        self.assertEqual(spy.call_count, 0)
        self.assertEqual(
            self.store.checkpoint(adapter.PRODUCER, fresh_uri)["committed_locator"],
            prior_ckpt["committed_locator"],
        )

    def test_source_mutated_after_periodic_checkpoint_keeps_earlier_checkpoint(
        self,
    ) -> None:
        lines = [self.line("user", f"synthetic pm {i}") for i in range(5)]
        self.path.write_bytes(b"".join(lines))
        expected_offset = sum(len(raw) for raw in lines[:2])
        uri = adapter.source_uri(self.path, self.root)
        real_put_event = self.store.put_event
        calls = 0

        def mutate_on_fourth(*args, **kwargs):
            nonlocal calls
            calls += 1
            if calls == 4:
                raise s1.SourceMutated("collision")
            return real_put_event(*args, **kwargs)

        with (
            patch.object(self.store, "put_event", side_effect=mutate_on_fourth),
            patch.object(
                self.store, "set_checkpoint", wraps=self.store.set_checkpoint
            ) as spy,
        ):
            result = adapter.ingest_file(
                self.store,
                self.path,
                root=self.root,
                batch="mut-after-periodic",
                checkpoint_every=2,
            )

        self.assertEqual(result["read"], 5)
        self.assertEqual(result["created"], 4)
        self.assertEqual(result["gaps"], 1)
        self.assertEqual(result["failed"], 1)
        self.assertNotIn("interrupted", result)
        self.assertEqual(spy.call_count, 1)
        ckpt = self.store.checkpoint(adapter.PRODUCER, uri)
        self.assertIsNotNone(ckpt)
        self.assertEqual(
            adapter.parse_locator(ckpt["committed_locator"]), expected_offset
        )

    def test_mid_loop_oserror_does_not_advance_checkpoint(self) -> None:
        lines = [self.line("user", f"synthetic os {i}") for i in range(3)]
        self.path.write_bytes(b"".join(lines))
        uri = adapter.source_uri(self.path, self.root)
        real_iter = adapter.iter_records

        def failing_iter(path: Path, start: int):
            for idx, item in enumerate(real_iter(path, start), 1):
                if idx == 2:
                    raise OSError("disk read error")
                yield item

        with (
            patch.object(adapter, "iter_records", side_effect=failing_iter),
            patch.object(
                self.store, "set_checkpoint", wraps=self.store.set_checkpoint
            ) as spy,
        ):
            result = adapter.ingest_file(
                self.store,
                self.path,
                root=self.root,
                batch="oserror-mid-loop",
                checkpoint_every=10,
            )
        self.assertEqual(result["read"], 1)
        self.assertEqual(result["created"], 1)
        self.assertEqual(result["gaps"], 1)
        self.assertEqual(result["failed"], 1)
        self.assertNotIn("interrupted", result)
        self.assertEqual(spy.call_count, 0)
        self.assertIsNone(self.store.checkpoint(adapter.PRODUCER, uri))

    def test_main_sigterm_on_empty_paths_returns_143_and_restores_handler(
        self,
    ) -> None:
        args = [
            "--db",
            str(Path(self.temp.name) / "empty.db"),
            "--cas",
            str(Path(self.temp.name) / "empty-cas"),
            "--projects",
            str(self.root),
            "scan",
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
        self.assertEqual(rc, adapter.SIGTERM_EXIT_CODE)
        self.assertTrue(json.loads(stdout.getvalue())["interrupted"])
        self.assertIs(signal.getsignal(signal.SIGTERM), prev_handler)

    def _run_gated_sigterm_scan(self, *, signal_group: bool) -> None:
        vanished = self.make_transcript("proj-0-vanished", str(uuid.uuid4()))
        vanished.write_bytes(self.line("user", "synthetic vanished"))
        db_path = Path(self.temp.name) / "s1.db"
        cas_path = Path(self.temp.name) / "cas"
        self.scan()
        vanished.unlink()

        first_file = self.make_transcript(
            "proj-a", "00000000-0000-0000-0000-000000000001"
        )
        second_file = self.make_transcript(
            "proj-b", "00000000-0000-0000-0000-000000000002"
        )
        first_lines = [self.line("user", f"f1-{i}") for i in range(1, 7)]
        second_lines = [self.line("user", f"f2-{i}") for i in range(1, 3)]
        first_file.write_bytes(b"".join(first_lines))
        second_file.write_bytes(b"".join(second_lines))
        expected_offset = sum(len(raw) for raw in first_lines[:5])

        ready_fifo = Path(self.temp.name) / "ready.fifo"
        gate_fifo = Path(self.temp.name) / "gate.fifo"
        after_gate = Path(self.temp.name) / "after-gate"
        os.mkfifo(ready_fifo)
        os.mkfifo(gate_fifo)

        harness = Path(self.temp.name) / "sigterm_harness.py"
        harness.write_text(
            "import os\n"
            "import subprocess\n"
            "import sys\n"
            "from pathlib import Path\n"
            "\n"
            "sys.path.insert(0, sys.argv[1])\n"
            "import s1_cursor_transcripts\n"
            "\n"
            "real_iter = s1_cursor_transcripts.iter_records\n"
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
            "s1_cursor_transcripts.iter_records = gated_iter\n"
            "raise SystemExit(s1_cursor_transcripts.main(sys.argv[2:]))\n",
            encoding="utf-8",
        )

        bin_dir = Path(__file__).resolve().parent.parent / "bin"
        script = bin_dir / "s1_cursor_transcripts.py"
        scan_args = [
            "--db",
            str(db_path),
            "--cas",
            str(cas_path),
            "--projects",
            str(self.root),
            "scan",
            "--checkpoint-every",
            "2",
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
                    self.fail(
                        f"s1_cursor_transcripts harness exited early "
                        f"rc={proc.returncode}: {stderr}"
                    )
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
                # so its PID/PGID cannot be reused yet).
                if proc.returncode is None:
                    try:
                        os.killpg(proc.pid, signal.SIGKILL)
                    except (ProcessLookupError, PermissionError):
                        pass
                    proc.communicate(timeout=5)
            finally:
                os.close(ready_fd)
                os.close(gate_fd)

        self.assertEqual(proc.returncode, adapter.SIGTERM_EXIT_CODE, stderr)
        self.assertEqual(stderr, "")
        self.assertEqual(after_gate.exists(), not signal_group)
        self.assertEqual(
            json.loads(stdout),
            {
                "dry_run": 0,
                "files": 1,
                "read": 5,
                "created": 5,
                "skipped": 0,
                "gaps": 0,
                "failed": 0,
                "unparsed": 0,
                "interrupted": True,
            },
        )

        first_uri = adapter.source_uri(first_file, self.root)
        second_uri = adapter.source_uri(second_file, self.root)
        ckpt = self.store.checkpoint(adapter.PRODUCER, first_uri)
        self.assertIsNotNone(ckpt)
        self.assertEqual(
            adapter.parse_locator(ckpt["committed_locator"]), expected_offset
        )
        self.assertIsNone(self.store.checkpoint(adapter.PRODUCER, second_uri))
        self.assertEqual(self.store.stats()["gaps"], 0)
        self.assertEqual(self.store.stats()["events"], 6)

        # Resume with the real script: picks up record 6 of first file,
        # both records of second file, and records the vanished-source gap.
        resume = subprocess.run(
            [sys.executable, "-I", str(script), *scan_args],
            capture_output=True,
            text=True,
            check=False,
            timeout=20,
        )
        self.assertEqual(resume.returncode, 0, resume.stderr)
        self.assertEqual(
            json.loads(resume.stdout),
            {
                "dry_run": 0,
                "files": 2,
                "read": 3,
                "created": 3,
                "skipped": 0,
                "gaps": 1,
                "failed": 0,
                "unparsed": 0,
            },
        )
        self.assertEqual(self.store.stats()["events"], 9)
        self.assertEqual(self.store.stats()["gaps"], 1)
        first_rows = self.store.db.execute(
            "SELECT event_id FROM event WHERE source_uri=? ORDER BY source_seq",
            (first_uri,),
        ).fetchall()
        second_rows = self.store.db.execute(
            "SELECT event_id FROM event WHERE source_uri=? ORDER BY source_seq",
            (second_uri,),
        ).fetchall()
        self.assertEqual(
            [self.store.raw_for(row["event_id"]) for row in first_rows], first_lines
        )
        self.assertEqual(
            [self.store.raw_for(row["event_id"]) for row in second_rows], second_lines
        )

    def test_subprocess_sigterm_flushes_partial_progress_and_resumes(self) -> None:
        self._run_gated_sigterm_scan(signal_group=False)

    def test_subprocess_sigterm_process_group_flushes_and_resumes(self) -> None:
        self._run_gated_sigterm_scan(signal_group=True)


if __name__ == "__main__":
    unittest.main()
