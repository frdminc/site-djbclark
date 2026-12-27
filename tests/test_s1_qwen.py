"""Synthetic Qwen S1 adapter tests; no real chat content or stores."""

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

import s1_evidence as s1
import s1_qwen as adapter


class QwenTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name) / "projects"
        self.chats = self.root / "project-fixture" / "chats"
        self.chats.mkdir(parents=True)
        self.path = self.chats / "chat-fixture.jsonl"
        self.runtime = self.chats / "chat-fixture.runtime.json"
        self.store = s1.EvidenceStore(
            Path(self.temp.name) / "s1.db", Path(self.temp.name) / "cas"
        )

    def tearDown(self) -> None:
        self.store.close()
        self.temp.cleanup()

    def scan(self, **kwargs):
        return adapter.scan(self.store, root=self.root, batch="qwen-test", **kwargs)

    @staticmethod
    def line(kind: str, text: str) -> bytes:
        return (
            json.dumps({"type": kind, "session_id": "session-fixture", "text": text})
            + "\n"
        ).encode()

    def test_exact_jsonl_and_runtime_bytes_and_idempotent_scan(self) -> None:
        lines = self.line("user", "synthetic qwen prompt") + self.line(
            "assistant", "synthetic qwen answer"
        )
        runtime = b'{"state":"synthetic runtime"}\n'
        self.path.write_bytes(lines)
        self.runtime.write_bytes(runtime)

        first = self.scan()
        self.assertEqual(first["created"], 3)
        second = self.scan()
        self.assertEqual(second["created"], 0)
        events = list(
            self.store.db.execute(
                "SELECT event_id, event_type FROM event WHERE producer='qwen'"
            )
        )
        chat_raw = [
            self.store.raw_for(row["event_id"])
            for row in events
            if row["event_type"] in {"user", "assistant"}
        ]
        self.assertEqual(
            chat_raw,
            [lines.splitlines(keepends=True)[0], lines.splitlines(keepends=True)[1]],
        )
        runtime_row = next(
            row for row in events if row["event_type"] == "runtime_snapshot"
        )
        self.assertEqual(self.store.raw_for(runtime_row["event_id"]), runtime)

    def test_partial_tail_then_append_and_checkpoint_resume(self) -> None:
        complete = self.line("user", "synthetic first")
        partial = b'{"type":"assistant","text":"synthetic partial"'
        self.path.write_bytes(complete + partial)
        first = adapter.ingest_chat(self.store, self.path, root=self.root, batch="one")
        self.assertEqual((first["read"], first["created"]), (1, 1))
        self.path.write_bytes(
            complete + partial + b"}\n" + self.line("assistant", "synthetic next")
        )
        second = adapter.ingest_chat(self.store, self.path, root=self.root, batch="two")
        self.assertEqual((second["read"], second["created"]), (2, 2))
        self.assertEqual(self.store.stats()["events"], 3)

    def test_shrink_records_gap_and_rescues_rewritten_content_without_deleting_old(
        self,
    ) -> None:
        self.path.write_bytes(
            self.line("user", "synthetic original one")
            + self.line("assistant", "synthetic original two")
        )
        self.scan()
        old_events = self.store.stats()["events"]
        self.path.write_bytes(self.line("user", "synthetic replacement"))
        result = self.scan()
        self.assertEqual(result["created"], 1)
        self.assertGreaterEqual(result["gaps"], 1)
        self.assertEqual(self.store.stats()["events"], old_events + 1)

    def test_runtime_rewrite_is_a_new_hash_addressed_event(self) -> None:
        self.path.write_bytes(self.line("user", "synthetic content"))
        self.runtime.write_bytes(b'{"state":"first synthetic"}')
        self.scan()
        self.runtime.write_bytes(b'{"state":"second synthetic"}')
        result = self.scan()
        self.assertEqual(result["created"], 1)
        rows = list(
            self.store.db.execute(
                "SELECT event_id FROM event WHERE event_type='runtime_snapshot'"
            )
        )
        self.assertEqual(len(rows), 2)

    def test_missing_previously_captured_runtime_records_gap(self) -> None:
        self.path.write_bytes(self.line("user", "synthetic content"))
        self.runtime.write_bytes(b'{"state":"synthetic runtime"}')
        self.scan()
        self.runtime.unlink()
        result = self.scan()
        self.assertGreaterEqual(result["gaps"], 1)

    def test_dry_run_changes_no_store_state(self) -> None:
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

    def test_strict_allow_list_ignores_settings_and_symlinked_chat(self) -> None:
        self.path.write_bytes(self.line("user", "synthetic allowed"))
        (self.root / "settings.json").write_text('{"synthetic":"not an input"}')
        outside = Path(self.temp.name) / "outside.jsonl"
        outside.write_bytes(self.line("user", "synthetic forbidden"))
        link = self.chats / "linked.jsonl"
        link.symlink_to(outside)
        self.assertEqual(adapter.chat_paths(self.root), [self.path])
        self.assertEqual(self.scan()["created"], 1)

    def test_malformed_complete_json_is_preserved_and_counted(self) -> None:
        self.path.write_bytes(b"{not valid json\n")
        result = self.scan()
        self.assertEqual(result["created"], 1)
        self.assertEqual(result["unparsed"], 1)
        row = self.store.db.execute("SELECT event_id FROM event").fetchone()
        self.assertEqual(self.store.raw_for(row["event_id"]), b"{not valid json\n")

    def _offsets(self, lines: list[bytes]) -> list[int]:
        offsets = []
        total = 0
        for line in lines:
            total += len(line)
            offsets.append(total)
        return offsets

    def test_dry_run_with_checkpoint_every_writes_nothing(self) -> None:
        self.path.write_bytes(b"".join(self.line("user", f"dry-{i}") for i in range(4)))
        with patch.object(
            self.store, "set_checkpoint", wraps=self.store.set_checkpoint
        ) as spy:
            result = adapter.ingest_chat(
                self.store,
                self.path,
                root=self.root,
                batch="dry",
                dry_run=True,
                checkpoint_every=1,
            )
        self.assertEqual(
            result,
            {"read": 4, "created": 0, "skipped": 0, "gaps": 0, "unparsed": 0},
        )
        self.assertEqual(spy.call_count, 0)
        self.assertEqual(self.store.stats()["events"], 0)
        self.assertEqual(self.store.stats()["gaps"], 0)
        uri = adapter.source_uri(self.path, self.root)
        self.assertIsNone(self.store.checkpoint(adapter.PRODUCER, uri))

    def test_periodic_checkpoint_flushes_without_trailing_duplicate_write(self) -> None:
        lines = [self.line("user", f"ev-{i}") for i in range(6)]
        self.path.write_bytes(b"".join(lines))
        offsets = self._offsets(lines)

        with patch.object(
            self.store, "set_checkpoint", wraps=self.store.set_checkpoint
        ) as spy:
            result = adapter.ingest_chat(
                self.store,
                self.path,
                root=self.root,
                batch="periodic",
                checkpoint_every=2,
            )
        self.assertEqual(
            result,
            {"read": 6, "created": 6, "skipped": 0, "gaps": 0, "unparsed": 0},
        )
        self.assertNotIn("interrupted", result)
        self.assertEqual(spy.call_count, 3)
        flushed = [
            adapter.parse_locator(call.kwargs["committed_locator"])
            for call in spy.call_args_list
        ]
        self.assertEqual(flushed, [offsets[1], offsets[3], offsets[5]])

    def test_periodic_checkpoint_flushes_remainder_and_supports_zero(self) -> None:
        lines = [self.line("user", f"rem-{i}") for i in range(5)]
        self.path.write_bytes(b"".join(lines))
        offsets = self._offsets(lines)

        with patch.object(
            self.store, "set_checkpoint", wraps=self.store.set_checkpoint
        ) as spy:
            adapter.ingest_chat(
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

        # Fresh chat file with checkpoint_every=0 writes only once at EOF.
        fresh = self.chats / "chat-fresh.jsonl"
        fresh_lines = [self.line("user", f"eof-{i}") for i in range(3)]
        fresh.write_bytes(b"".join(fresh_lines))
        fresh_offsets = self._offsets(fresh_lines)
        with patch.object(
            self.store, "set_checkpoint", wraps=self.store.set_checkpoint
        ) as spy:
            result = adapter.ingest_chat(
                self.store,
                fresh,
                root=self.root,
                batch="eof-only",
                checkpoint_every=0,
            )
        self.assertNotIn("interrupted", result)
        self.assertEqual(spy.call_count, 1)
        self.assertEqual(
            adapter.parse_locator(spy.call_args.kwargs["committed_locator"]),
            fresh_offsets[2],
        )

        with self.assertRaises(ValueError):
            adapter.ingest_chat(
                self.store,
                fresh,
                root=self.root,
                batch="bad",
                checkpoint_every=-1,
            )
        with self.assertRaises(ValueError):
            self.scan(checkpoint_every=-1)

    def test_cli_rejects_negative_and_non_int_checkpoint_every(self) -> None:
        db_path = self.root / "never-created.sqlite3"
        cas_path = self.root / "never-created-cas"
        prev_handler = signal.getsignal(signal.SIGTERM)
        for bad in ("-1", "abc"):
            stderr = StringIO()
            with redirect_stderr(stderr), self.assertRaises(SystemExit) as ctx:
                adapter.main(
                    [
                        "--db",
                        str(db_path),
                        "--cas",
                        str(cas_path),
                        "--projects",
                        str(self.root),
                        "scan",
                        "--checkpoint-every",
                        bad,
                    ]
                )
            self.assertEqual(ctx.exception.code, 2)
            self.assertIn("--checkpoint-every", stderr.getvalue())
        self.assertFalse(db_path.exists())
        self.assertFalse(cas_path.exists())
        self.assertIs(signal.getsignal(signal.SIGTERM), prev_handler)

    def test_should_stop_flushes_partial_skips_runtime_and_gap_sweeps_then_resumes(
        self,
    ) -> None:
        other_chats = self.root / "project-other" / "chats"
        other_chats.mkdir(parents=True)
        other_path = other_chats / "chat-other.jsonl"
        other_runtime = other_chats / "chat-other.runtime.json"

        initial = self.line("user", "init")
        self.path.write_bytes(initial)
        self.runtime.write_bytes(b'{"state":"rt-v1"}\n')
        other_path.write_bytes(self.line("user", "other"))
        other_runtime.write_bytes(b'{"state":"other-rt"}\n')
        first_scan = self.scan()
        self.assertNotIn("interrupted", first_scan)
        self.assertEqual(first_scan["created"], 4)

        # Remove the second source so an uninterrupted scan would emit both
        # missing-source gaps, modify runtime-1, and append 5 lines to chat-1.
        other_path.unlink()
        other_runtime.unlink()
        extra = [self.line("user", f"extra-{i}") for i in range(5)]
        self.path.write_bytes(initial + b"".join(extra))
        self.runtime.write_bytes(b'{"state":"rt-v2"}\n')
        expected_offset = len(initial) + sum(len(line) for line in extra[:3])
        base_events = self.store.stats()["events"]

        def stop_after_three() -> bool:
            return self.store.stats()["events"] >= base_events + 3

        interrupted = self.scan(checkpoint_every=10, should_stop=stop_after_three)
        self.assertEqual(
            interrupted,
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
        uri = adapter.source_uri(self.path, self.root)
        ckpt = self.store.checkpoint(adapter.PRODUCER, uri)
        self.assertIsNotNone(ckpt)
        self.assertEqual(
            adapter.parse_locator(ckpt["committed_locator"]), expected_offset
        )
        self.assertEqual(self.store.stats()["gaps"], 0)
        # runtime-1 v2 must not have been ingested while interrupted.
        rt_count = self.store.db.execute(
            "SELECT COUNT(*) FROM event WHERE source_uri=? AND event_type='runtime_snapshot'",
            (uri,),
        ).fetchone()[0]
        self.assertEqual(rt_count, 1)

        resumed = self.scan(checkpoint_every=10)
        self.assertNotIn("interrupted", resumed)
        self.assertEqual(resumed["created"], 3)  # 2 chat lines + 1 runtime snapshot
        self.assertEqual(resumed["gaps"], 2)
        reasons = {
            row["reason"]
            for row in self.store.db.execute("SELECT reason FROM ingest_gap")
        }
        self.assertEqual(
            reasons,
            {
                "previously checkpointed chat source is no longer present",
                "previously captured runtime snapshot is no longer present",
            },
        )

    def test_should_stop_before_chat_and_before_runtime(self) -> None:
        self.path.write_bytes(self.line("user", "only"))
        self.runtime.write_bytes(b'{"state":"rt"}\n')

        with patch.object(adapter, "_record_gap", wraps=adapter._record_gap) as gap_spy:
            direct = adapter.ingest_chat(
                self.store,
                self.path,
                root=self.root,
                batch="pre-stop",
                should_stop=lambda: True,
            )
        self.assertEqual(
            direct,
            {
                "read": 0,
                "created": 0,
                "skipped": 0,
                "gaps": 0,
                "unparsed": 0,
                "interrupted": True,
            },
        )
        self.assertEqual(gap_spy.call_count, 0)

        stopped_before_chat = self.scan(should_stop=lambda: True)
        self.assertEqual(
            stopped_before_chat,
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

        # Flip stop flag right after ingest_chat finishes; ingest_runtime must be skipped.
        stop_flag = False
        real_ingest_chat = adapter.ingest_chat

        def ingest_then_stop(*args, **kwargs):
            nonlocal stop_flag
            out = real_ingest_chat(*args, **kwargs)
            stop_flag = True
            return out

        with (
            patch.object(adapter, "ingest_chat", side_effect=ingest_then_stop),
            patch.object(
                adapter, "ingest_runtime", wraps=adapter.ingest_runtime
            ) as rt_spy,
        ):
            res = self.scan(should_stop=lambda: stop_flag)
        self.assertTrue(res["interrupted"])
        self.assertEqual(res["files"], 1)
        self.assertEqual(res["created"], 1)
        self.assertEqual(rt_spy.call_count, 0)

        # Zero-progress interrupted dict from ingest_chat must not count toward files.
        with patch.object(
            adapter,
            "ingest_chat",
            return_value={
                "read": 0,
                "created": 0,
                "skipped": 0,
                "gaps": 0,
                "unparsed": 0,
                "interrupted": True,
            },
        ):
            zero_res = self.scan()
        self.assertTrue(zero_res["interrupted"])
        self.assertEqual(zero_res["files"], 0)

    def test_source_mutated_on_first_record_writes_no_checkpoint(self) -> None:
        self.path.write_bytes(
            self.line("user", "m-0") + self.line("assistant", "m-1")
        )
        uri = adapter.source_uri(self.path, self.root)
        with (
            patch.object(
                self.store, "put_event", side_effect=s1.SourceMutated("mutated")
            ),
            patch.object(
                self.store, "set_checkpoint", wraps=self.store.set_checkpoint
            ) as ckpt_spy,
            patch.object(
                adapter, "parse_locator", wraps=adapter.parse_locator
            ) as parse_spy,
        ):
            result = adapter.ingest_chat(
                self.store, self.path, root=self.root, batch="mut-first"
            )
        self.assertEqual(
            result,
            {"read": 2, "created": 0, "skipped": 0, "gaps": 2, "unparsed": 0},
        )
        self.assertNotIn("interrupted", result)
        self.assertEqual(ckpt_spy.call_count, 0)
        self.assertIsNone(self.store.checkpoint(adapter.PRODUCER, uri))
        self.assertEqual(self.store.stats()["gaps"], 2)
        self.assertNotIn(None, [call.args[0] for call in parse_spy.call_args_list])

    def test_source_mutated_after_periodic_and_before_flush_does_not_advance(
        self,
    ) -> None:
        lines = [self.line("user", f"m-{i}") for i in range(4)]
        self.path.write_bytes(b"".join(lines))
        expected_offset = sum(len(line) for line in lines[:2])
        uri = adapter.source_uri(self.path, self.root)
        real_put_event = self.store.put_event
        calls = 0

        def mutate_after_two(*args, **kwargs):
            nonlocal calls
            calls += 1
            if calls >= 3:
                raise s1.SourceMutated("mutated")
            return real_put_event(*args, **kwargs)

        with (
            patch.object(self.store, "put_event", side_effect=mutate_after_two),
            patch.object(
                self.store, "set_checkpoint", wraps=self.store.set_checkpoint
            ) as ckpt_spy,
        ):
            result = adapter.ingest_chat(
                self.store,
                self.path,
                root=self.root,
                batch="mut-periodic",
                checkpoint_every=2,
            )
        self.assertEqual(
            result,
            {"read": 4, "created": 2, "skipped": 0, "gaps": 2, "unparsed": 0},
        )
        self.assertEqual(ckpt_spy.call_count, 1)
        ckpt = self.store.checkpoint(adapter.PRODUCER, uri)
        self.assertIsNotNone(ckpt)
        self.assertEqual(
            adapter.parse_locator(ckpt["committed_locator"]), expected_offset
        )

        # Resuming and hitting SourceMutated on the first new record must leave
        # the prior checkpoint untouched without rewriting it.
        with (
            patch.object(
                self.store, "put_event", side_effect=s1.SourceMutated("mutated")
            ),
            patch.object(
                self.store, "set_checkpoint", wraps=self.store.set_checkpoint
            ) as ckpt_spy,
        ):
            resumed = adapter.ingest_chat(
                self.store,
                self.path,
                root=self.root,
                batch="mut-resume",
                checkpoint_every=2,
            )
        self.assertEqual(
            resumed,
            {"read": 2, "created": 0, "skipped": 0, "gaps": 2, "unparsed": 0},
        )
        self.assertEqual(ckpt_spy.call_count, 0)
        self.assertEqual(
            adapter.parse_locator(
                self.store.checkpoint(adapter.PRODUCER, uri)["committed_locator"]
            ),
            expected_offset,
        )

        # Also verify mid-file SourceMutated before checkpoint_every threshold
        # flushes prior committed records without advancing past them.
        other = self.chats / "chat-mid.jsonl"
        other_lines = [self.line("user", f"mid-{i}") for i in range(4)]
        other.write_bytes(b"".join(other_lines))
        other_expected = sum(len(line) for line in other_lines[:2])
        other_uri = adapter.source_uri(other, self.root)
        calls = 0
        with (
            patch.object(self.store, "put_event", side_effect=mutate_after_two),
            patch.object(
                self.store, "set_checkpoint", wraps=self.store.set_checkpoint
            ) as ckpt_spy,
        ):
            mid = adapter.ingest_chat(
                self.store,
                other,
                root=self.root,
                batch="mut-mid",
                checkpoint_every=10,
            )
        self.assertEqual(
            mid,
            {"read": 4, "created": 2, "skipped": 0, "gaps": 2, "unparsed": 0},
        )
        self.assertEqual(ckpt_spy.call_count, 1)
        self.assertEqual(
            adapter.parse_locator(
                self.store.checkpoint(adapter.PRODUCER, other_uri)["committed_locator"]
            ),
            other_expected,
        )

    def test_main_sigterm_on_empty_paths_and_last_file_oserror(self) -> None:
        args = [
            "--db",
            str(Path(self.temp.name) / "s1.db"),
            "--cas",
            str(Path(self.temp.name) / "cas"),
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
            patch.object(adapter, "chat_paths", side_effect=empty_after_sigterm),
            redirect_stdout(stdout),
        ):
            rc = adapter.main(args)
        self.assertEqual(rc, adapter.SIGTERM_EXIT_CODE)
        self.assertEqual(rc, 143)
        self.assertTrue(json.loads(stdout.getvalue())["interrupted"])
        self.assertIs(signal.getsignal(signal.SIGTERM), prev_handler)

        self.path.write_bytes(self.line("user", "boom"))

        def oserror_after_sigterm(*_args, **_kwargs):
            os.kill(os.getpid(), signal.SIGTERM)
            raise OSError("boom")

        stdout = StringIO()
        with (
            patch.object(adapter, "ingest_chat", side_effect=oserror_after_sigterm),
            redirect_stdout(stdout),
        ):
            rc = adapter.main(args)
        self.assertEqual(rc, adapter.SIGTERM_EXIT_CODE)
        payload = json.loads(stdout.getvalue())
        self.assertTrue(payload["interrupted"])
        self.assertEqual(payload["gaps"], 1)
        self.assertIs(signal.getsignal(signal.SIGTERM), prev_handler)

    def _run_gated_sigterm_scan(self, *, signal_group: bool) -> None:
        proj_a = self.root / "project-a" / "chats"
        proj_b = self.root / "project-b" / "chats"
        proj_a.mkdir(parents=True)
        proj_b.mkdir(parents=True)
        first_file = proj_a / "chat-1.jsonl"
        first_runtime = proj_a / "chat-1.runtime.json"
        second_file = proj_b / "chat-2.jsonl"

        first_lines = [self.line("user", f"f1-{i}") for i in range(1, 7)]
        second_lines = [self.line("user", f"f2-{i}") for i in range(1, 3)]
        first_file.write_bytes(b"".join(first_lines))
        first_runtime.write_bytes(b'{"state":"first-rt"}\n')
        second_file.write_bytes(b"".join(second_lines))
        expected_offset = sum(len(line) for line in first_lines[:5])

        # Seed a stale missing chat checkpoint and runtime snapshot so we prove
        # both gap sweeps are skipped on SIGTERM and run on the clean resume.
        gone_uri = "qwen://project-gone/chats/chat-gone.jsonl"
        self.store.set_checkpoint(
            adapter.PRODUCER,
            gone_uri,
            source_fingerprint="0" * 64,
            committed_locator="0:1#1:sha256:" + "0" * 64,
            adapter_version=adapter.ADAPTER_VERSION,
        )
        self.store.put_event(
            producer=adapter.PRODUCER,
            source_uri=gone_uri,
            source_locator="runtime:sha256:" + "1" * 64,
            raw=b'{"state":"gone"}\n',
            ts_utc=s1.now_iso(),
            ts_source="ingest",
            role="system",
            origin="derived",
            event_type="runtime_snapshot",
            producer_session_id="chat-gone",
            scope=adapter.PRODUCER,
            ingest_batch="seed",
            content_encoding="utf-8",
            media_type="application/json",
            sensitivity="sensitive",
        )

        work = Path(self.temp.name)
        ready_fifo = work / "ready.fifo"
        gate_fifo = work / "gate.fifo"
        after_gate = work / "after-gate"
        os.mkfifo(ready_fifo)
        os.mkfifo(gate_fifo)

        harness = work / "sigterm_harness.py"
        harness.write_text(
            "import os\n"
            "import subprocess\n"
            "import sys\n"
            "from pathlib import Path\n"
            "\n"
            "sys.path.insert(0, sys.argv[1])\n"
            "import s1_qwen\n"
            "\n"
            "real_iter = s1_qwen.iter_records\n"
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
            "s1_qwen.iter_records = gated_iter\n"
            "raise SystemExit(s1_qwen.main(sys.argv[2:]))\n"
        )

        bin_dir = Path(__file__).resolve().parent.parent / "bin"
        script = bin_dir / "s1_qwen.py"
        scan_args = [
            "--db",
            str(work / "s1.db"),
            "--cas",
            str(work / "cas"),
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
                        f"s1_qwen harness exited early rc={proc.returncode}: {stderr}"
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
        summary = json.loads(stdout)
        self.assertEqual(
            summary,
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

        # Record 5 (odd index past periodic flush at 4) was flushed, record 6,
        # chat-1.runtime.json, chat-2.jsonl, and both missing-source sweeps were skipped.
        self.assertEqual(self.store.stats()["events"], 6)  # 1 seeded + 5 chat-1
        self.assertEqual(self.store.stats()["gaps"], 0)
        first_uri = adapter.source_uri(first_file, self.root)
        second_uri = adapter.source_uri(second_file, self.root)
        ckpt = self.store.checkpoint(adapter.PRODUCER, first_uri)
        self.assertIsNotNone(ckpt)
        self.assertEqual(
            adapter.parse_locator(ckpt["committed_locator"]), expected_offset
        )
        self.assertIsNone(self.store.checkpoint(adapter.PRODUCER, second_uri))
        rt_count = self.store.db.execute(
            "SELECT COUNT(*) FROM event WHERE source_uri=? AND event_type='runtime_snapshot'",
            (first_uri,),
        ).fetchone()[0]
        self.assertEqual(rt_count, 0)

        # Clean resume finishes chat-1 (record 6 + runtime), chat-2 (2 records),
        # and emits both missing-source gaps with zero duplicates.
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
                "files": 3,
                "read": 4,
                "created": 4,
                "skipped": 0,
                "gaps": 2,
                "failed": 0,
                "unparsed": 0,
            },
        )
        self.assertEqual(self.store.stats()["events"], 10)  # 1 seeded + 6 + 1 + 2
        self.assertEqual(self.store.stats()["gaps"], 2)
        rows = self.store.db.execute(
            "SELECT event_id FROM event WHERE event_type='user' ORDER BY ingest_lsn"
        ).fetchall()
        texts = [
            json.loads(self.store.raw_for(row["event_id"]))["text"] for row in rows
        ]
        self.assertEqual(texts, [f"f1-{i}" for i in range(1, 7)] + ["f2-1", "f2-2"])

    def test_subprocess_sigterm_flushes_partial_progress_and_resumes(self) -> None:
        self._run_gated_sigterm_scan(signal_group=False)

    def test_subprocess_sigterm_process_group_flushes_and_resumes(self) -> None:
        self._run_gated_sigterm_scan(signal_group=True)


if __name__ == "__main__":
    unittest.main()
