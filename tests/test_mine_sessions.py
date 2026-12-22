#!/usr/bin/env python3
"""Tests for bin/mine_sessions.py hardening and core behavior."""
from __future__ import annotations

import argparse
import errno
import io
import json
import os
import sqlite3
import stat
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

_BIN_DIR = str(Path(__file__).resolve().parent.parent / "bin")
if _BIN_DIR not in sys.path:
    sys.path.insert(0, _BIN_DIR)

import mine_sessions as ms  # noqa: E402


class _BytesPath:
    def __fspath__(self) -> bytes:
        return b"example.json"


class _RaisingTypeErrorPath:
    def __fspath__(self) -> str:
        raise TypeError("bad fspath type")


class _RaisingValueErrorPath:
    def __fspath__(self) -> str:
        raise ValueError("bad fspath value")


class _StrPath:
    def __init__(self, value: str) -> None:
        self._value = value

    def __fspath__(self) -> str:
        return self._value


class HelpersTest(unittest.TestCase):
    def test_has_control_chars(self) -> None:
        self.assertFalse(ms._has_control_chars("plain text 123 ~!"))
        for ch in ("\x00", "\x07", "\x0a", "\x1b", "\x1f", "\x7f", "\x80", "\x85", "\x9f"):
            self.assertTrue(ms._has_control_chars(f"a{ch}b"), f"missed {ch!r}")

    def test_clean_text(self) -> None:
        self.assertEqual(ms._clean_text("  hello\n\t  world  "), "hello world")
        self.assertEqual(ms._clean_text("a\x00b\x07c\x7fd\x80e\x9ff"), "abcdef")
        self.assertEqual(ms._clean_text("err\x1b[31m\n\x85boom\x00"), "err[31m boom")

    def test_validate_path_arg(self) -> None:
        self.assertEqual(ms._validate_path_arg("data/cands.json", "--input"), Path("data/cands.json"))
        self.assertEqual(ms._validate_path_arg(_StrPath("ok.json"), "--input"), Path("ok.json"))
        self.assertEqual(ms._validate_path_arg("foo~bar.json", "--input"), Path("foo~bar.json"))
        bad_values = (
            b"cands.json",
            _BytesPath(),
            _RaisingTypeErrorPath(),
            _RaisingValueErrorPath(),
            123,
            None,
            "",
            "   ",
            "bad\x00.json",
            "~",
            "~/",
            "~/cands.json",
            "~nosuchuser/cands.json",
            "~root",
            "  ~/cands.json",
            "\t~",
            "  ~nosuchuser/cands.json",
            Path("~/cands.json"),
            Path("~nosuchuser/cands.json"),
            Path("  ~/cands.json"),
        )
        for bad in bad_values:
            with self.assertRaises(ValueError, msg=f"accepted {bad!r}"):
                ms._validate_path_arg(bad, "--input")
        for env in ({}, {"HOME": ""}, {"HOME": "   "}):
            with mock.patch.dict(os.environ, env, clear=True):
                for tilde in ("~", "~/", "~/cands.json", "~nosuchuser/cands.json", "  ~/cands.json", "\t~"):
                    with self.assertRaises(ValueError, msg=f"accepted {tilde!r} with env={env!r}"):
                        ms._validate_path_arg(tilde, "--input")

    def test_validate_model(self) -> None:
        self.assertEqual(ms._validate_model("gemini-3.1-pro-high"), "gemini-3.1-pro-high")
        for bad in ("", " ", "model ", " model", "bad model", "bad\tmodel", "bad\x00", "-flag", "--exec", 42):
            with self.assertRaises(ValueError, msg=f"accepted {bad!r}"):
                ms._validate_model(bad)

    def test_validate_timeout(self) -> None:
        self.assertIs(type(ms._validate_timeout(30)), int)
        self.assertEqual(ms._validate_timeout(30), 30)
        self.assertEqual(ms._validate_timeout(ms._MAX_TIMEOUT_S), ms._MAX_TIMEOUT_S)
        self.assertIs(type(ms._validate_timeout(1.5)), float)
        self.assertEqual(ms._validate_timeout(1.5), 1.5)
        bad_values = (
            True,
            False,
            0,
            0.0,
            -1,
            -0.5,
            ms._MAX_TIMEOUT_S + 1,
            float(ms._MAX_TIMEOUT_S) + 0.1,
            float("nan"),
            float("inf"),
            float("-inf"),
            "30",
            None,
            10**400,
        )
        for bad in bad_values:
            with self.assertRaises(ValueError, msg=f"accepted {bad!r}"):
                ms._validate_timeout(bad)

    def test_write_text_atomic_mode_and_cleanup(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "out.json"
            ms._write_text_atomic(target, "[]")
            self.assertEqual(target.read_text(encoding="utf-8"), "[]")
            mode = stat.S_IMODE(target.stat().st_mode)
            self.assertEqual(mode, 0o600)
            self.assertEqual(sorted(p.name for p in Path(tmp).iterdir()), ["out.json"])

            with self.assertRaises(OSError):
                ms._write_text_atomic(Path(tmp), "nope")
            self.assertEqual(sorted(p.name for p in Path(tmp).iterdir()), ["out.json"])


class ReadableTest(unittest.TestCase):
    def test_json_flattening_and_short_string_drop(self) -> None:
        long_msg = "this is a durable technical observation about sqlite"
        raw = json.dumps({"short": "too small", "nested": [{"text": long_msg}]}).encode("utf-8")
        self.assertEqual(ms._readable(raw), long_msg)

    def test_deep_nesting_cap(self) -> None:
        deep_text = "this deeply nested string must be skipped beyond depth cap"
        node: object = deep_text
        for _ in range(ms._MAX_JSON_DEPTH + 2):
            node = [node]
        raw = json.dumps(node).encode("utf-8")
        self.assertEqual(ms._readable(raw), "")

        edge_text = "this string sits right inside the depth cap boundary"
        edge: object = edge_text
        for _ in range(ms._MAX_JSON_DEPTH):
            edge = [edge]
        self.assertEqual(ms._readable(json.dumps(edge).encode("utf-8")), edge_text)

    def test_json_recursion_error_fallback(self) -> None:
        deep = (("[" * 2000) + ("]" * 2000)).encode("utf-8")
        self.assertEqual(ms._readable(deep), "")
        with mock.patch.object(ms.json, "loads", side_effect=RecursionError("deep")):
            result = ms._readable(b"[nested\x00value]")
        self.assertEqual(result, "[nestedvalue]")

    def test_oversized_truncation(self) -> None:
        raw = b"a" * (ms._MAX_PAYLOAD_BYTES + 100)
        self.assertEqual(len(ms._readable(raw)), ms._MAX_PAYLOAD_BYTES)

    def test_control_chars_stripped_and_whitespace_collapsed(self) -> None:
        raw = json.dumps({"body": "alpha\x00beta\x1b[31m\n\t  gamma\x7fdelta\x80\x9f"}).encode("utf-8")
        self.assertEqual(ms._readable(raw), "alphabeta[31m gammadelta")

    def test_invalid_utf8_and_non_json(self) -> None:
        result = ms._readable(b"raw\xff\xfe\x00text\nline")
        self.assertNotIn("\x00", result)
        self.assertNotIn("\n", result)
        self.assertIn("raw", result)
        self.assertIn("text line", result)

    def test_non_bytes_and_byte_views(self) -> None:
        for bad in (None, "hello", 123, {"a": "b"}, ["x"]):
            self.assertEqual(ms._readable(bad), "")  # type: ignore[arg-type]
        msg = "bytearray and memoryview payloads should still decode cleanly"
        payload = json.dumps({"msg": msg}).encode("utf-8")
        self.assertEqual(ms._readable(bytearray(payload)), msg)
        self.assertEqual(ms._readable(memoryview(payload)), msg)


class AttributeTest(unittest.TestCase):
    def setUp(self) -> None:
        self.batch = [
            {"event_id": "e1", "passage": "first passage mentions /etc/hosts and --strict"},
            {"event_id": "e2", "passage": "second passage mentions /var/log/app.log and --retry"},
        ]

    def test_bool_source_not_treated_as_int(self) -> None:
        fact_true = {"fact": "Check /var/log/app.log with --retry.", "source": True}
        res_true = ms.attribute(fact_true, self.batch)
        self.assertIsNone(res_true["source_stated"])
        self.assertEqual(res_true["source"], "e2")
        self.assertEqual(res_true["source_method"], "literal-matched")

        fact_false = {"fact": "General timeless observation without literals.", "source": False}
        res_false = ms.attribute(fact_false, self.batch)
        self.assertIsNone(res_false["source_stated"])
        self.assertIsNone(res_false["source"])
        self.assertEqual(res_false["source_method"], "unattributed")

        fact_true_no_lit = {"fact": "General timeless observation without literals.", "source": True}
        res_true_no_lit = ms.attribute(fact_true_no_lit, self.batch)
        self.assertIsNone(res_true_no_lit["source_stated"])
        self.assertIsNone(res_true_no_lit["source"])
        self.assertEqual(res_true_no_lit["source_method"], "unattributed")

    def test_out_of_range_source(self) -> None:
        res_high = ms.attribute(
            {"fact": "Check /var/log/app.log with --retry.", "source": 99},
            self.batch,
        )
        self.assertEqual(res_high["source_stated"], 99)
        self.assertEqual(res_high["source"], "e2")
        self.assertEqual(res_high["source_method"], "literal-matched")

        res_zero = ms.attribute(
            {"fact": "Abstract rule with no concrete tokens.", "source": 0},
            self.batch,
        )
        self.assertEqual(res_zero["source_stated"], 0)
        self.assertIsNone(res_zero["source"])
        self.assertEqual(res_zero["source_method"], "unattributed")

    def test_corroboration_correction_unverifiable_and_unattributed(self) -> None:
        corroborated = ms.attribute(
            {"fact": "Use --strict with /etc/hosts.", "source": 1},
            self.batch,
        )
        self.assertEqual(corroborated["source"], "e1")
        self.assertEqual(corroborated["source_method"], "model-stated")

        corrected = ms.attribute(
            {"fact": "Use --retry with /var/log/app.log.", "source": 1},
            self.batch,
        )
        self.assertEqual(corrected["source"], "e2")
        self.assertEqual(corrected["source_method"], "literal-corrected")

        unverifiable = ms.attribute(
            {"fact": "Always prefer simple designs.", "source": 2},
            self.batch,
        )
        self.assertEqual(unverifiable["source"], "e2")
        self.assertEqual(unverifiable["source_method"], "model-stated-unverifiable")

        unattributed = ms.attribute(
            {"fact": "Use --nonexistent with /no/such/file.txt.", "source": 1},
            self.batch,
        )
        self.assertIsNone(unattributed["source"])
        self.assertEqual(unattributed["source_method"], "unattributed")

    def test_non_str_fact_and_input_guards(self) -> None:
        res = ms.attribute({"fact": 12345, "source": 1}, self.batch)
        self.assertEqual(res["fact"], "")
        self.assertEqual(res["source_method"], "model-stated-unverifiable")

        with self.assertRaises(ValueError):
            ms.attribute("not-a-mapping", self.batch)  # type: ignore[arg-type]

        for bad_batch in ("abc", b"abc", {"event_id": "e1", "passage": "x"}, 42):
            with self.assertRaises(ValueError, msg=f"accepted {bad_batch!r}"):
                ms.attribute({"fact": "x"}, bad_batch)  # type: ignore[arg-type]

        gen = (
            item
            for item in (
                "ignore",
                {"event_id": 123, "passage": "skip"},
                {"event_id": "e-ok"},
                {"event_id": "e-bad-p", "passage": 99},
            )
        )
        out = ms.attribute({"fact": "Plain fact", "source": 1}, gen)  # type: ignore[arg-type]
        self.assertEqual(out["batch"], ["e-ok"])
        self.assertEqual(out["source"], "e-ok")


class DistilTest(unittest.TestCase):
    def setUp(self) -> None:
        self.batch = [{"event_id": "e1", "passage": "always pass --strict to /etc/tool.conf"}]

    def test_validation_rejects_bad_model_timeout_and_batch(self) -> None:
        with self.assertRaises(ValueError):
            ms.distil(self.batch, model="-bad", timeout=10)
        with self.assertRaises(ValueError):
            ms.distil(self.batch, model="ok", timeout=0)
        with self.assertRaises(ValueError):
            ms.distil("bad", model="ok", timeout=10)  # type: ignore[arg-type]

    def test_empty_batch_skips_subprocess(self) -> None:
        with mock.patch.object(ms.subprocess, "run") as run_mock:
            self.assertEqual(ms.distil([], model="ok-model", timeout=10), [])
            run_mock.assert_not_called()

    def test_subprocess_failures_and_bad_outputs_return_empty(self) -> None:
        cases = [
            subprocess.TimeoutExpired(cmd=["agy"], timeout=5),
            OSError("no binary"),
            subprocess.CompletedProcess(["agy"], 1, stdout='[{"fact": "x"}]', stderr="boom"),
            subprocess.CompletedProcess(["agy"], 0, stdout=None, stderr=""),
            subprocess.CompletedProcess(["agy"], 0, stdout="x" * (ms._MAX_STDOUT_BYTES + 1), stderr=""),
            subprocess.CompletedProcess(["agy"], 0, stdout="\u2603" * ((ms._MAX_STDOUT_BYTES // 3) + 10), stderr=""),
            subprocess.CompletedProcess(["agy"], 0, stdout="[not valid json]", stderr=""),
            subprocess.CompletedProcess(["agy"], 0, stdout='[{"fact": "Use x.", "confidence": NaN, "source": 1}]', stderr=""),
            subprocess.CompletedProcess(["agy"], 0, stdout='[{"fact": "Use x.", "why_durable": Infinity, "source": 1}]', stderr=""),
            subprocess.CompletedProcess(["agy"], 0, stdout='[{"fact": "Use x.", "confidence": -Infinity, "source": 1}]', stderr=""),
            subprocess.CompletedProcess(["agy"], 0, stdout='[{"fact": "Use x.", "confidence": 1e400, "source": 1}]', stderr=""),
            subprocess.CompletedProcess(["agy"], 0, stdout='{"fact": "not a list"}', stderr=""),
            subprocess.CompletedProcess(["agy"], 0, stdout="no brackets here", stderr=""),
        ]
        for effect in cases:
            with mock.patch.object(
                ms.subprocess,
                "run",
                side_effect=effect if isinstance(effect, BaseException) else None,
                return_value=None if isinstance(effect, BaseException) else effect,
            ):
                self.assertEqual(ms.distil(self.batch, model="ok-model", timeout=5), [])

    def test_happy_path_sets_safe_subprocess_kwargs(self) -> None:
        reply = json.dumps([
            {"fact": "Use --strict with /etc/tool.conf.", "source": 1},
            {"fact": 99, "source": 1},
        ])
        proc = subprocess.CompletedProcess(["agy"], 0, stdout=f"Sure:\n{reply}", stderr="")
        with mock.patch.object(ms.subprocess, "run", return_value=proc) as run_mock:
            got = ms.distil((item for item in self.batch), model="safe-model", timeout=15)  # type: ignore[arg-type]
        self.assertEqual(len(got), 1)
        self.assertEqual(got[0]["source"], "e1")
        self.assertEqual(got[0]["source_method"], "model-stated")
        args, kwargs = run_mock.call_args
        self.assertEqual(args[0][0], "agy")
        self.assertEqual(args[0][-2:], ["--model", "safe-model"])
        self.assertIs(kwargs["stdin"], subprocess.DEVNULL)
        self.assertTrue(kwargs["capture_output"])
        self.assertTrue(kwargs["text"])
        self.assertEqual(kwargs["encoding"], "utf-8")
        self.assertEqual(kwargs["errors"], "replace")
        self.assertEqual(kwargs["timeout"], 15)
        self.assertFalse(kwargs["check"])


class _FakeStore:
    def __init__(self, raws: dict[str, object]) -> None:
        self._raws = raws
        self.closed = False

    def raw_for(self, event_id: str) -> bytes:
        val = self._raws[event_id]
        if isinstance(val, BaseException):
            raise val
        return val  # type: ignore[return-value]

    def close(self) -> None:
        self.closed = True


class _FakeIndex:
    def __init__(
        self,
        hits_by_signal: dict[str, object],
        neighbours_by_id: dict[str, object],
    ) -> None:
        self._hits = hits_by_signal
        self._neighbours = neighbours_by_id

    def search(self, signal: str, *, mode: str = "trigram", limit: int = 20) -> list[dict[str, str]]:
        del mode
        val = self._hits.get(signal, [])
        if isinstance(val, BaseException):
            raise val
        return list(val)[:limit]  # type: ignore[arg-type]

    def neighbours(self, event_id: str, *, window: int = 3) -> list[dict[str, str]]:
        del window
        val = self._neighbours[event_id]
        if isinstance(val, BaseException):
            raise val
        return list(val)  # type: ignore[arg-type]


class GatherTest(unittest.TestCase):
    def test_validation_rejects_invalid_and_bool_ints(self) -> None:
        store = _FakeStore({})
        index = _FakeIndex({}, {})
        for kwargs in (
            {"limit": -1, "per_signal": 1, "window": 0},
            {"limit": True, "per_signal": 1, "window": 0},
            {"limit": 1, "per_signal": 0, "window": 0},
            {"limit": 1, "per_signal": False, "window": 0},
            {"limit": 1, "per_signal": 1, "window": -1},
            {"limit": 1, "per_signal": 1, "window": True},
            {"limit": "1", "per_signal": 1, "window": 0},
        ):
            with self.assertRaises(ValueError, msg=f"accepted {kwargs!r}"):
                ms.gather(store, index, producer=None, **kwargs)  # type: ignore[arg-type]
        self.assertEqual(ms.gather(store, index, limit=0, per_signal=1, window=0, producer=None), [])  # type: ignore[arg-type]

    def test_limit_per_signal_producer_and_narrowed_exceptions(self) -> None:
        def _hit(eid: str, prod: str) -> dict[str, str]:
            return {"event_id": eid, "producer": prod, "scope": "s", "ts_utc": "2026-01-01T00:00:00Z"}

        long_a = json.dumps({"msg": "alpha turn has enough characters to be kept"}).encode("utf-8")
        long_b = json.dumps({"msg": "bravo turn has enough characters to be kept"}).encode("utf-8")
        store = _FakeStore({
            "a1": long_a,
            "a2": long_b,
            "b1": long_a,
            "b2": long_b,
            "bad_os": FileNotFoundError("gone"),
            "bad_sql": sqlite3.OperationalError("locked"),
            "bad_val": ValueError("bad hash"),
            "bad_key": KeyError("missing"),
            "bad_idx": IndexError("oom"),
        })
        index = _FakeIndex(
            {
                ms.SIGNALS[0]: sqlite3.OperationalError("fts error"),
                ms.SIGNALS[1]: OSError("io error"),
                ms.SIGNALS[2]: ValueError("bad query"),
                ms.SIGNALS[3]: LookupError("lookup"),
                ms.SIGNALS[4]: [_hit("e_other", "other"), _hit("e_a", "claude"), _hit("e_b", "claude")],
                ms.SIGNALS[5]: [_hit("e_c", "claude")],
            },
            {
                "e_a": [
                    {"event_id": "a1", "role": "user"},
                    {"event_id": "bad_os", "role": "tool"},
                    {"event_id": "bad_sql", "role": "tool"},
                    {"event_id": "bad_val", "role": "tool"},
                    {"event_id": "bad_key", "role": "tool"},
                    {"event_id": "bad_idx", "role": "tool"},
                    {"event_id": "a2", "role": "assistant"},
                ],
                "e_b": [
                    {"event_id": "b1", "role": "user"},
                    {"event_id": "b2", "role": "assistant"},
                ],
                "e_c": [
                    {"event_id": "b1", "role": "user"},
                    {"event_id": "b2", "role": "assistant"},
                ],
            },
        )
        found = ms.gather(store, index, limit=2, per_signal=2, window=1, producer="claude")  # type: ignore[arg-type]
        self.assertEqual([item["event_id"] for item in found], ["e_a", "e_c"])
        self.assertIn("[user] alpha turn", found[0]["passage"])
        self.assertIn("[assistant] bravo turn", found[0]["passage"])

        all_two = ms.gather(store, index, limit=2, per_signal=3, window=1, producer="claude")  # type: ignore[arg-type]
        self.assertEqual([item["event_id"] for item in all_two], ["e_a", "e_b"])

    def test_unexpected_runtime_error_not_swallowed(self) -> None:
        store = _FakeStore({"a1": RuntimeError("source mutated")})
        index = _FakeIndex(
            {ms.SIGNALS[0]: [{"event_id": "e1", "producer": "p", "scope": "s", "ts_utc": "t"}]},
            {"e1": [{"event_id": "a1", "role": "user"}, {"event_id": "a2", "role": "assistant"}]},
        )
        with self.assertRaises(RuntimeError):
            ms.gather(store, index, limit=5, per_signal=5, window=1, producer=None)  # type: ignore[arg-type]

    def test_neighbours_narrowed_exceptions_skipped(self) -> None:
        def _hit(eid: str) -> dict[str, str]:
            return {"event_id": eid, "producer": "p", "scope": "s", "ts_utc": "t"}

        long_a = json.dumps({"msg": "alpha turn has enough characters to be kept"}).encode("utf-8")
        long_b = json.dumps({"msg": "bravo turn has enough characters to be kept"}).encode("utf-8")
        store = _FakeStore({"a1": long_a, "a2": long_b})
        index = _FakeIndex(
            {
                ms.SIGNALS[0]: [
                    _hit("n_os"),
                    _hit("n_sql"),
                    _hit("n_val"),
                    _hit("n_key"),
                    _hit("n_idx"),
                    _hit("n_ok"),
                ],
            },
            {
                "n_os": OSError("io error"),
                "n_sql": sqlite3.OperationalError("locked"),
                "n_val": ValueError("bad eid"),
                "n_key": KeyError("missing"),
                "n_idx": IndexError("bad index"),
                "n_ok": [
                    {"event_id": "a1", "role": "user"},
                    {"event_id": "a2", "role": "assistant"},
                ],
            },
        )
        found = ms.gather(store, index, limit=5, per_signal=10, window=1, producer=None)  # type: ignore[arg-type]
        self.assertEqual([item["event_id"] for item in found], ["n_ok"])

        boom_index = _FakeIndex(
            {ms.SIGNALS[0]: [_hit("n_boom")]},
            {"n_boom": RuntimeError("unexpected neighbour failure")},
        )
        with self.assertRaises(RuntimeError):
            ms.gather(store, boom_index, limit=5, per_signal=5, window=1, producer=None)  # type: ignore[arg-type]


class MainTest(unittest.TestCase):
    def _run_main(self, argv: list[str]) -> tuple[int, str, str]:
        stdout = io.StringIO()
        stderr = io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            code = ms.main(argv)
        return code, stdout.getvalue(), stderr.getvalue()

    def test_distil_dry_run_skips_evidence_store_and_handles_max_batches_zero(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            inp = Path(tmp) / "cands.json"
            inp.write_text(json.dumps([{"event_id": "e1", "passage": "p1"}]), encoding="utf-8")
            with mock.patch.object(ms, "EvidenceStore", side_effect=AssertionError("must not open")):
                code, out, err = self._run_main(["distil", "--input", str(inp), "--dry-run"])
                self.assertEqual(code, 0, err)
                data = json.loads(out)
                self.assertEqual(data, {"passages": 1, "batches": 1, "model": ms.MODEL})

                code_zero, out_zero, err_zero = self._run_main(
                    ["distil", "--input", str(inp), "--dry-run", "--max-batches", "0"]
                )
                self.assertEqual(code_zero, 0, err_zero)
                self.assertEqual(json.loads(out_zero)["batches"], 0)

    def test_distil_invalid_cli_options_exit_2_without_store_or_read(self) -> None:
        bad_argvs = [
            ["distil", "--input", "/nonexistent/x.json", "--batch", "0"],
            ["distil", "--input", "/nonexistent/x.json", "--max-batches", "-1"],
            ["distil", "--input", "/nonexistent/x.json", "--timeout", "0"],
            ["distil", "--input", "/nonexistent/x.json", "--timeout", "3601"],
            ["distil", "--input", "/nonexistent/x.json", "--model=-bad"],
            ["distil", "--input", "", "--dry-run"],
            ["distil", "--input", "~/cands.json", "--dry-run"],
            ["distil", "--input", "  ~/cands.json", "--dry-run"],
            ["distil", "--input", "~nosuchuser/cands.json", "--dry-run"],
            ["distil", "--input", "\t~", "--dry-run"],
            ["distil", "--input", "/nonexistent/x.json", "--out", ""],
            ["distil", "--input", "/nonexistent/x.json", "--out", "~/facts.json"],
        ]
        with mock.patch.object(ms, "EvidenceStore", side_effect=AssertionError("must not open")):
            for argv in bad_argvs:
                code, _, err = self._run_main(argv)
                self.assertEqual(code, 2, f"{argv} -> {code}: {err}")
                self.assertTrue(err.strip())
            with self.assertRaises(SystemExit) as ctx:
                self._run_main(["distil", "--input", "/nonexistent/x.json", "--model", "-bad"])
            self.assertEqual(ctx.exception.code, 2)

    def test_candidates_invalid_cli_options_exit_2_without_store(self) -> None:
        with mock.patch.object(ms, "EvidenceStore", side_effect=AssertionError("must not open")):
            for argv in (
                ["candidates", "--limit", "-1"],
                ["candidates", "--per-signal", "0"],
                ["candidates", "--window", "-1"],
            ):
                code, _, err = self._run_main(argv)
                self.assertEqual(code, 2, f"{argv} -> {code}: {err}")
                self.assertTrue(err.strip())

    def test_candidates_closes_store_and_sanitizes_errors(self) -> None:
        fake_store = _FakeStore({})
        with mock.patch.object(ms, "EvidenceStore", return_value=fake_store):
            with mock.patch.object(ms, "SearchIndex", return_value=object()):
                with mock.patch.object(ms, "gather", return_value=[{"event_id": "e1"}]):
                    code, out, _ = self._run_main(["candidates", "--limit", "1"])
        self.assertEqual(code, 0)
        self.assertTrue(fake_store.closed)
        self.assertEqual(json.loads(out), [{"event_id": "e1"}])

        err_store = _FakeStore({})
        with mock.patch.object(ms, "EvidenceStore", return_value=err_store):
            with mock.patch.object(ms, "SearchIndex", return_value=object()):
                with mock.patch.object(ms, "gather", side_effect=sqlite3.OperationalError("boom\x1b[31m")):
                    code, _, err = self._run_main(["candidates", "--limit", "1"])
        self.assertEqual(code, 1)
        self.assertTrue(err_store.closed)
        self.assertNotIn("\x1b", err)

        nan_store = _FakeStore({})
        with mock.patch.object(ms, "EvidenceStore", return_value=nan_store):
            with mock.patch.object(ms, "SearchIndex", return_value=object()):
                with mock.patch.object(ms, "gather", return_value=[{"score": float("nan")}]):
                    code, _, err = self._run_main(["candidates", "--limit", "1"])
        self.assertEqual(code, 1)
        self.assertTrue(nan_store.closed)
        self.assertTrue(err.strip())

    def test_distil_input_fifo_oversized_and_malformed_exit_2(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            if hasattr(os, "mkfifo"):
                fifo = root / "pipe.json"
                os.mkfifo(fifo)
                code, _, err = self._run_main(["distil", "--input", str(fifo), "--dry-run"])
                self.assertEqual(code, 2, err)

            oversized = root / "big.json"
            oversized.write_text("[]", encoding="utf-8")
            with mock.patch.object(ms, "_MAX_INPUT_BYTES", 1):
                code, _, err = self._run_main(["distil", "--input", str(oversized), "--dry-run"])
                self.assertEqual(code, 2, err)

            bad_cases = {
                "bad.json": "{not json",
                "obj.json": '{"event_id": "e1", "passage": "p"}',
                "non_dict.json": '["nope"]',
                "missing_event.json": '[{"passage": "p"}]',
                "missing_passage.json": '[{"event_id": "e1"}]',
                "bad_types.json": '[{"event_id": 1, "passage": "p"}]',
            }
            for name, content in bad_cases.items():
                path = root / name
                path.write_text(content, encoding="utf-8")
                code, _, err = self._run_main(["distil", "--input", str(path), "--dry-run"])
                self.assertEqual(code, 2, f"{name}: {err}")

            bad_utf8 = root / "utf8.json"
            bad_utf8.write_bytes(b"\xff\xfe")
            code, _, err = self._run_main(["distil", "--input", str(bad_utf8), "--dry-run"])
            self.assertEqual(code, 2, err)

            missing = root / "missing.json"
            code, _, err = self._run_main(["distil", "--input", str(missing), "--dry-run"])
            self.assertEqual(code, 1, err)

    def test_distil_atomic_out_mode_0600_and_write_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            inp = root / "cands.json"
            out_path = root / "facts.json"
            inp.write_text(json.dumps([{"event_id": "e1", "passage": "p1"}]), encoding="utf-8")
            fake_fact = {
                "fact": "Use --strict.",
                "why_durable": "always",
                "confidence": "high",
                "source": "e1",
                "source_method": "model-stated",
                "source_stated": 1,
                "batch": ["e1"],
            }
            with mock.patch.object(ms, "EvidenceStore", side_effect=AssertionError("must not open")):
                with mock.patch.object(ms, "distil", return_value=[fake_fact]):
                    code, _, err = self._run_main(
                        ["distil", "--input", str(inp), "--out", str(out_path)]
                    )
            self.assertEqual(code, 0, err)
            self.assertEqual(stat.S_IMODE(out_path.stat().st_mode), 0o600)
            self.assertEqual(json.loads(out_path.read_text(encoding="utf-8")), [fake_fact])
            self.assertEqual(sorted(p.name for p in root.iterdir()), ["cands.json", "facts.json"])

            with mock.patch.object(ms, "distil", return_value=[fake_fact]):
                code, _, err = self._run_main(
                    ["distil", "--input", str(inp), "--out", str(root)]
                )
            self.assertEqual(code, 1, err)
            self.assertTrue(err.strip())

    def test_distil_raising_fspath_exits_2(self) -> None:
        for bad_path in (_RaisingTypeErrorPath(), _RaisingValueErrorPath()):
            ns = argparse.Namespace(
                command="distil",
                batch=1,
                max_batches=None,
                timeout=10,
                model=ms.MODEL,
                input=bad_path,
                out=None,
                dry_run=True,
            )
            with mock.patch.object(ms.argparse.ArgumentParser, "parse_args", return_value=ns):
                code, _, err = self._run_main(["distil", "--input", "ignored.json", "--dry-run"])
            self.assertEqual(code, 2, err)
            self.assertTrue(err.strip())

    def test_read_regular_text_refuses_symlink(self) -> None:
        if not (hasattr(os, "symlink") and getattr(os, "O_NOFOLLOW", 0)):
            self.skipTest("platform lacks symlink or O_NOFOLLOW support")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "real.json"
            target.write_text("[]", encoding="utf-8")
            link = root / "link.json"
            os.symlink(target, link)
            with self.assertRaises(OSError) as ctx:
                ms._read_regular_text(link, max_bytes=1024, label="--input")
            if hasattr(errno, "ELOOP"):
                self.assertEqual(ctx.exception.errno, errno.ELOOP)
            code, _, err = self._run_main(["distil", "--input", str(link), "--dry-run"])
            self.assertEqual(code, 1, err)
            self.assertTrue(err.strip())

    def test_distil_nonfinite_batch_does_not_discard_other_batches(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            inp = Path(tmp) / "cands.json"
            inp.write_text(
                json.dumps([
                    {"event_id": "e1", "passage": "first passage about /etc/one.conf"},
                    {"event_id": "e2", "passage": "second passage about /etc/two.conf"},
                ]),
                encoding="utf-8",
            )
            replies = [
                subprocess.CompletedProcess(
                    ["agy"], 0, stdout='[{"fact": "Bad.", "confidence": NaN, "source": 1}]', stderr=""
                ),
                subprocess.CompletedProcess(
                    ["agy"],
                    0,
                    stdout=json.dumps([{"fact": "Check /etc/two.conf.", "confidence": "high", "source": 1}]),
                    stderr="",
                ),
            ]
            with mock.patch.object(ms.subprocess, "run", side_effect=replies):
                code, out, err = self._run_main(
                    ["distil", "--input", str(inp), "--batch", "1"]
                )
            self.assertEqual(code, 0, err)
            facts = json.loads(out)
            self.assertEqual(len(facts), 1)
            self.assertEqual(facts[0]["fact"], "Check /etc/two.conf.")
            self.assertEqual(facts[0]["source"], "e2")

    def test_keyboard_interrupt_exits_130(self) -> None:
        with mock.patch.object(ms.argparse.ArgumentParser, "parse_args", side_effect=KeyboardInterrupt):
            code, _, _ = self._run_main(["distil", "--input", "x.json"])
        self.assertEqual(code, 130)


if __name__ == "__main__":
    unittest.main()
