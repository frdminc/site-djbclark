"""Hermetic unit tests for bin/verify_facts.py."""

from __future__ import annotations

import importlib.util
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
from types import SimpleNamespace
from unittest import mock

BIN = Path(__file__).resolve().parents[1] / "bin"
_SPEC = importlib.util.spec_from_file_location("verify_facts", BIN / "verify_facts.py")
if _SPEC is None or _SPEC.loader is None:
    raise RuntimeError("cannot load bin/verify_facts.py")
vf = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = vf
_SPEC.loader.exec_module(vf)


class _FakeIndex:
    def __init__(self, turns=None):
        self._turns = turns or []

    def neighbours(self, eid: str, window: int = 3):
        return self._turns


class _FakeStore:
    def __init__(self, event_ids=(), raw_map=None):
        self.db = sqlite3.connect(":memory:")
        self.db.row_factory = sqlite3.Row
        self.db.execute("CREATE TABLE event (event_id TEXT PRIMARY KEY)")
        self.db.executemany(
            "INSERT INTO event (event_id) VALUES (?)",
            [(eid,) for eid in event_ids],
        )
        self._raw_map = dict(raw_map or {})
        self.closed = False

    def raw_for(self, eid: str) -> bytes:
        return self._raw_map[eid]

    def close(self) -> None:
        self.closed = True
        self.db.close()


class ImportAndHomeTests(unittest.TestCase):
    def test_import_cleanly_with_unset_or_blank_home(self) -> None:
        code = (
            "import json, sys; "
            f"sys.path.insert(0, {str(BIN)!r}); "
            "import verify_facts as m; "
            "print(json.dumps({'home': str(m._HOME) if m._HOME is not None else None, "
            "'search': len(m.SEARCH_REPOS), 'just': len(m.JUST_REPOS)}))"
        )
        for home_val in (None, "", "   "):
            with self.subTest(home=home_val):
                env = {k: v for k, v in os.environ.items() if k != "HOME"}
                if home_val is not None:
                    env["HOME"] = home_val
                proc = subprocess.run(
                    [sys.executable, "-c", code],
                    env=env,
                    capture_output=True,
                    encoding="utf-8",
                    errors="replace",
                    check=False,
                )
                self.assertEqual(proc.returncode, 0, proc.stderr)
                info = json.loads(proc.stdout)
                self.assertIsNone(info["home"])
                self.assertEqual(info["search"], 0)
                self.assertEqual(info["just"], 0)

    def test_safe_home_rejects_control_chars_and_blank(self) -> None:
        for bad in ("", "   ", "\n/abc", "/abc\x00", "/abc\x1b", "/abc\x7f", "/abc\x9b"):
            with self.subTest(home=bad), mock.patch.object(vf.os, "environ", {"HOME": bad}):
                self.assertIsNone(vf._safe_home())
        with mock.patch.dict(os.environ, {"HOME": "/sample/home"}, clear=False):
            self.assertEqual(vf._safe_home(), Path("/sample/home"))


class HelperTests(unittest.TestCase):
    def test_sanitize_text_strips_controls_and_limits(self) -> None:
        raw = "a\x00b\rc\nd\te\x07\x1b[31mred\x7f\x80\x9bf\u00e9"
        cleaned = vf._sanitize_text(raw)
        self.assertEqual(cleaned, "ab c d e[31mredf\u00e9")
        self.assertEqual(vf._sanitize_text(raw, limit=5), "ab c ")
        self.assertEqual(vf._sanitize_text(None), "")
        self.assertEqual(vf._sanitize_text(123), "123")

    def test_expand_path_validation_and_tilde_guards(self) -> None:
        for bad in ("", "   ", "a\x00b", "a\nb", "x/", "/", ".", "..", "dir/.", "dir/.."):
            with self.subTest(raw=bad), self.assertRaises(ValueError):
                vf._expand_path(bad)
        with self.assertRaises(ValueError):
            vf._expand_path(123)  # type: ignore[arg-type]

        env_no_home = {k: v for k, v in os.environ.items() if k != "HOME"}
        for raw in ("~", "~/facts.json"):
            with self.subTest(raw=raw):
                with mock.patch.dict(os.environ, env_no_home, clear=True), \
                        self.assertRaises(ValueError):
                    vf._expand_path(raw)
                with mock.patch.dict(os.environ, {"HOME": "   "}, clear=False), \
                        self.assertRaises(ValueError):
                    vf._expand_path(raw)

        with mock.patch.dict(os.environ, {"HOME": "/sample/home"}, clear=False):
            self.assertEqual(vf._expand_path("~/facts.json"), Path("/sample/home/facts.json"))
            with mock.patch.object(vf.os.path, "expanduser", side_effect=RuntimeError("boom")), \
                    self.assertRaises(ValueError):
                vf._expand_path("~/facts.json")

        with mock.patch.object(
            vf.os.path, "expanduser", return_value="~still_unexpanded/facts.json"
        ), self.assertRaises(ValueError):
            vf._expand_path("~still_unexpanded/facts.json")

    def test_strict_json_loads_rejects_bad_inputs(self) -> None:
        self.assertEqual(vf._strict_json_loads('[{"a": 1.5}]'), [{"a": 1.5}])
        bad_inputs = [
            '{"a": 1, "a": 2}',
            '[{"nested": {"k": 1, "k": 2}}]',
            "[NaN]",
            "[Infinity]",
            "[-Infinity]",
            "[1e999]",
            "[-1e999]",
        ]
        for text in bad_inputs:
            with self.subTest(sample=text[:30]), self.assertRaises(ValueError):
                vf._strict_json_loads(text)
        with mock.patch.object(vf.json, "loads", side_effect=RecursionError("deep")), \
                self.assertRaises(ValueError):
            vf._strict_json_loads("[]")
        with self.assertRaises(ValueError):
            vf._strict_json_loads(123)  # type: ignore[arg-type]

    def test_valid_model_and_finite_positive_number(self) -> None:
        self.assertTrue(vf._valid_model("gemini-3.1-pro-high"))
        for bad in ("", "-bad", "a b", "a\tb", "a\nb", "a\x00b", "a\x1bb", None, 42):
            with self.subTest(model=bad):
                self.assertFalse(vf._valid_model(bad))

        self.assertEqual(vf._finite_positive_number(1), 1.0)
        self.assertEqual(vf._finite_positive_number(0.5), 0.5)
        for bad in (
            True,
            False,
            "1",
            None,
            0,
            -1,
            -0.01,
            float("nan"),
            float("inf"),
            float("-inf"),
            10**400,
        ):
            with self.subTest(num=repr(bad)[:20]):
                self.assertIsNone(vf._finite_positive_number(bad))

        self.assertEqual(vf._validate_timeout(1), 1.0)
        self.assertEqual(vf._validate_timeout(0.5), 0.5)
        self.assertEqual(vf._validate_timeout(86400), 86400.0)
        self.assertEqual(vf._validate_timeout(vf._MAX_TIMEOUT_S), 86400.0)
        for bad_timeout in (
            True,
            False,
            "1",
            None,
            0,
            -1,
            float("nan"),
            float("inf"),
            float("-inf"),
            86400.01,
            86401,
            100000,
            10**10,
            1e20,
            10**400,
        ):
            with self.subTest(timeout=repr(bad_timeout)[:20]):
                self.assertIsNone(vf._validate_timeout(bad_timeout))


class GroundingAndEvidenceTests(unittest.TestCase):
    def test_literals_handles_non_str(self) -> None:
        for bad in (None, 123, ["a"], {"a": 1}):
            with self.subTest(val=bad):
                self.assertEqual(vf.literals(bad), {})  # type: ignore[arg-type]

    def test_candidate_sources_guards(self) -> None:
        self.assertEqual(vf.candidate_sources("not-a-dict"), [])  # type: ignore[arg-type]
        self.assertEqual(vf.candidate_sources(None), [])  # type: ignore[arg-type]
        self.assertEqual(vf.candidate_sources({"sources": "abcdef"}), [])
        self.assertEqual(vf.candidate_sources({"batch": "abcdef"}), [])
        self.assertEqual(
            vf.candidate_sources({"source": "s1", "sources": ["s2"]}), ["s1"]
        )
        self.assertEqual(
            vf.candidate_sources({"source": 123, "sources": ["s2", "", 99, "s3"]}),
            ["s2", "s3"],
        )
        self.assertEqual(
            vf.candidate_sources({"sources": [], "batch": ["b1", None, "b2"]}),
            ["b1", "b2"],
        )
        self.assertEqual(
            vf.candidate_sources({"sources": "bad", "batch": ["b1"]}),
            ["b1"],
        )

    def test_passage_for_escapes_like_wildcards_and_rejects_bad_prefix(self) -> None:
        store = _FakeStore(
            event_ids=["a%b1", "axb1", "a_b2", "a\\b3"],
            raw_map={"a%b1": b"p", "a_b2": b"u", "a\\b3": b"s"},
        )
        index = _FakeIndex()
        try:
            with mock.patch.object(vf, "project", side_effect=lambda b: b.decode("utf-8")):
                self.assertEqual(vf.passage_for(store, index, "a%b"), ("a%b1", "p"))
                self.assertEqual(vf.passage_for(store, index, "a_b"), ("a_b2", "u"))
                self.assertEqual(vf.passage_for(store, index, "a\\b"), ("a\\b3", "s"))
                self.assertIsNone(vf.passage_for(store, index, "%"))
                self.assertIsNone(vf.passage_for(store, index, "_"))
                self.assertIsNone(vf.passage_for(store, index, ""))
                self.assertIsNone(vf.passage_for(store, index, "a\nb"))
                self.assertIsNone(vf.passage_for(store, index, "a\x00b"))
                self.assertIsNone(vf.passage_for(store, index, None))  # type: ignore[arg-type]
        finally:
            store.close()

    def test_passage_for_sql_contains_escape_clause(self) -> None:
        fake_db = mock.MagicMock()
        fake_db.execute.return_value.fetchall.return_value = []
        fake_store = SimpleNamespace(db=fake_db)
        self.assertIsNone(vf.passage_for(fake_store, _FakeIndex(), r"a\%_b"))
        sql, params = fake_db.execute.call_args.args
        self.assertIn("ESCAPE '\\'", sql)
        self.assertEqual(params, (r"a\\\%\_b%",))

    def test_ground_handles_non_dict_fact_and_non_str_text(self) -> None:
        store = _FakeStore()
        try:
            res1 = vf.ground("not-a-dict", store, _FakeIndex(), {})  # type: ignore[arg-type]
            self.assertEqual(res1["grounding"], "no-literals")
            res2 = vf.ground({"fact": 123}, store, _FakeIndex(), {})
            self.assertEqual(res2["grounding"], "no-literals")
        finally:
            store.close()


class ProbeAndSubprocessTests(unittest.TestCase):
    def test_just_recipes_checks_returncode_and_subprocess_kwargs(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            (repo / "justfile").write_text("alpha:\n\techo hi\n", encoding="utf-8")
            ok_proc = SimpleNamespace(
                returncode=0, stdout="Available recipes:\n    alpha # doc\n"
            )
            fail_proc = SimpleNamespace(
                returncode=1, stdout="Available recipes:\n    bogus\n"
            )
            with mock.patch.object(vf, "JUST_REPOS", (repo,)), \
                    mock.patch.object(vf.shutil, "which", return_value="/usr/bin/just"):
                with mock.patch.object(vf.subprocess, "run", return_value=ok_proc) as run_mock:
                    self.assertEqual(vf.just_recipes(), {"alpha"})
                    kwargs = run_mock.call_args.kwargs
                    self.assertIs(kwargs["stdin"], subprocess.DEVNULL)
                    self.assertEqual(kwargs["encoding"], "utf-8")
                    self.assertEqual(kwargs["errors"], "replace")
                    self.assertFalse(kwargs["check"])
                with mock.patch.object(vf.subprocess, "run", return_value=fail_proc):
                    self.assertEqual(vf.just_recipes(), set())
                bool_proc = SimpleNamespace(
                    returncode=False, stdout="Available recipes:\n    bogus\n"
                )
                with mock.patch.object(vf.subprocess, "run", return_value=bool_proc):
                    self.assertEqual(vf.just_recipes(), set())

    def test_just_recipes_ignores_exists_oserror(self) -> None:
        with mock.patch.object(vf, "JUST_REPOS", (Path("/unreadable"),)), \
                mock.patch.object(vf.shutil, "which", return_value="/usr/bin/just"), \
                mock.patch.object(Path, "exists", side_effect=OSError("perm")):
            self.assertEqual(vf.just_recipes(), set())

    def test_probe_handles_missing_home_nul_and_bad_shapes(self) -> None:
        env_no_home = {k: v for k, v in os.environ.items() if k != "HOME"}
        for env in (env_no_home, {"HOME": "   "}):
            with mock.patch.dict(os.environ, env, clear=True):
                res = vf.probe(
                    {},
                    {
                        "literals": {
                            "path": ["~/missing.conf", "~alice/x", "~/bad\x00path"],
                            "relpath": ["a/b\x00c.py"],
                            "just": ["ok", "bad\x00name"],
                            "command": ["ls", "bad\x00cmd"],
                        }
                    },
                    {"ok"},
                )
        path_checks = [c for c in res["checks"] if c["kind"] == "path"]
        self.assertEqual(
            path_checks,
            [
                {"kind": "path", "value": "~/missing.conf", "present": False},
                {"kind": "path", "value": "~alice/x", "present": False},
            ],
        )
        self.assertEqual(
            [c["value"] for c in res["checks"] if c["kind"] == "repo-path"],
            [],
        )
        self.assertEqual(
            [c["value"] for c in res["checks"] if c["kind"] == "just-recipe"],
            ["ok"],
        )
        self.assertEqual(
            [c["value"] for c in res["checks"] if c["kind"] == "command"],
            ["ls"],
        )

        # Non-dict literals / verdict do not raise.
        self.assertEqual(vf.probe({}, {"literals": "oops"}, set())["machine"], "not-probeable")
        self.assertEqual(vf.probe({}, None, set())["machine"], "not-probeable")  # type: ignore[arg-type]

        # expanduser, exists, and which errors fall back to present=False.
        with mock.patch.dict(os.environ, {"HOME": "/sample/home"}, clear=False), \
                mock.patch.object(vf.os.path, "expanduser", side_effect=RuntimeError("no pwd")), \
                mock.patch.object(Path, "exists", side_effect=OSError("io")), \
                mock.patch.object(vf.shutil, "which", side_effect=ValueError("bad")):
            err_res = vf.probe(
                {},
                {
                    "literals": {
                        "path": ["~/x", "/abs/file"],
                        "relpath": ["rel/file.py"],
                        "command": ["tool"],
                    }
                },
                set(),
            )
        self.assertTrue(all(not c["present"] for c in err_res["checks"]))

    def test_entail_validation_returncode_strict_json_and_sanitize(self) -> None:
        with mock.patch.object(vf.subprocess, "run") as run_mock:
            for bad_model in ("", "-pwn", "two words", "bad\nmodel", "bad\x00model"):
                out = vf.entail("claim", "passage", model=bad_model, timeout=10)
                self.assertIsNone(out["entailed"])
            for bad_timeout in (
                0,
                -5,
                True,
                False,
                float("nan"),
                float("inf"),
                float("-inf"),
                86400.01,
                86401,
                10**10,
                1e20,
            ):
                out = vf.entail("claim", "passage", model="m", timeout=bad_timeout)
                self.assertEqual(out, {"entailed": None, "why": "invalid timeout"})
            for bad_claim, bad_passage in (
                ("claim\x00bad", "passage"),
                ("claim", "p\x00q"),
                ("claim", ("a" * 6001) + "\x00"),
            ):
                with self.subTest(claim=bad_claim, passage_len=len(bad_passage)):
                    out = vf.entail(bad_claim, bad_passage, model="m", timeout=10)
                    self.assertEqual(out, {"entailed": None, "why": "invalid claim or passage"})
            self.assertIsNone(vf.entail(123, "p", model="m", timeout=10)["entailed"])  # type: ignore[arg-type]
            self.assertIsNone(vf.entail("c", 123, model="m", timeout=10)["entailed"])  # type: ignore[arg-type]
            run_mock.assert_not_called()

        for exc in (OverflowError("timestamp too large"), ValueError("embedded null byte")):
            with self.subTest(exc=type(exc).__name__), \
                    mock.patch.object(vf.subprocess, "run", side_effect=exc):
                out = vf.entail("c", "p", model="m", timeout=10)
                self.assertEqual(out, {"entailed": None, "why": "model call failed"})

        # Non-zero or bool returncode rejected even if stdout has valid JSON.
        for bad_rc in (1, False):
            fail_proc = SimpleNamespace(
                returncode=bad_rc, stdout='{"entailed": true, "why": "should ignore"}'
            )
            with self.subTest(returncode=bad_rc), \
                    mock.patch.object(vf.subprocess, "run", return_value=fail_proc) as run_mock:
                out = vf.entail("c", "p", model="m", timeout=10)
                self.assertEqual(out, {"entailed": None, "why": "model call failed"})
                kwargs = run_mock.call_args.kwargs
                self.assertIs(kwargs["stdin"], subprocess.DEVNULL)
                self.assertEqual(kwargs["encoding"], "utf-8")
                self.assertEqual(kwargs["errors"], "replace")

        bad_replies = [
            "no json here",
            '{"entailed": false, "entailed": true, "why": "dup"}',
            '{"entailed": true, "why": "x", "score": NaN}',
            '{"entailed": true, "why": "x", "score": 1e999}',
            '{"entailed": "true", "why": "str bool"}',
            '{"entailed": 1, "why": "int bool"}',
            '{"entailed": null, "why": "null bool"}',
            "[true, false]",
        ]
        for reply in bad_replies:
            with self.subTest(reply=reply):
                proc = SimpleNamespace(returncode=0, stdout=reply)
                with mock.patch.object(vf.subprocess, "run", return_value=proc):
                    out = vf.entail("c", "p", model="m", timeout=10)
                    self.assertIsNone(out["entailed"])
                    self.assertEqual(out["why"], "unparseable model reply")

        long_why = "ok\x1b[31m\n\t" + ("x" * 250)
        ok_proc = SimpleNamespace(
            returncode=0,
            stdout=json.dumps({"entailed": True, "why": long_why}),
        )
        with mock.patch.object(vf.subprocess, "run", return_value=ok_proc):
            out = vf.entail("c", "p", model="m", timeout=10)
            self.assertIs(out["entailed"], True)
            self.assertEqual(len(out["why"]), 200)
            self.assertNotIn("\x1b", out["why"])
            self.assertNotIn("\n", out["why"])
            self.assertNotIn("\t", out["why"])

        null_why_proc = SimpleNamespace(
            returncode=0,
            stdout='{"entailed": false, "why": null}',
        )
        with mock.patch.object(vf.subprocess, "run", return_value=null_why_proc):
            self.assertEqual(
                vf.entail("c", "p", model="m", timeout=10),
                {"entailed": False, "why": ""},
            )


class RunAndReportTests(unittest.TestCase):
    def test_run_closes_store_on_exception_and_rejects_bad_facts(self) -> None:
        with self.assertRaises(ValueError):
            vf.run("not-a-list", do_entail=False, model="m", timeout=10)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            vf.run([{"fact": "ok"}, "bad"], do_entail=False, model="m", timeout=10)  # type: ignore[list-item]

        fake_store = _FakeStore()
        with mock.patch.object(vf, "EvidenceStore", return_value=fake_store), \
                mock.patch.object(vf, "SearchIndex", return_value=_FakeIndex()), \
                mock.patch.object(vf, "just_recipes", return_value=set()), \
                mock.patch.object(vf, "ground", side_effect=RuntimeError("boom")), \
                self.assertRaises(RuntimeError):
            vf.run([{"fact": "x"}], do_entail=False, model="m", timeout=10)
        self.assertTrue(fake_store.closed)

        fake_store2 = _FakeStore()
        with mock.patch.object(vf, "EvidenceStore", return_value=fake_store2), \
                mock.patch.object(vf, "SearchIndex", side_effect=RuntimeError("idx")), \
                self.assertRaises(RuntimeError):
            vf.run([{"fact": "x"}], do_entail=False, model="m", timeout=10)
        self.assertTrue(fake_store2.closed)

    def test_report_sanitizes_control_chars_and_handles_none_entailment(self) -> None:
        results = [
            {
                "grounding": "ungrounded",
                "machine": "contradicted",
                "match_rate": 0.1,
                "fact": "bad\x1b[31m\nline\tfact",
                "checks": [
                    {"kind": "path", "value": "/x\x1b[0m\ny", "present": False},
                    "ignored-non-dict",
                ],
                "entailment": None,
            },
            {
                "grounding": "grounded",
                "machine": "confirmed",
                "match_rate": 1.0,
                "fact": "grounded\x07fact",
                "checks": [],
                "entailment": {"entailed": False, "why": "nope\x1b[32m\r\nreason"},
            },
        ]
        buf = io.StringIO()
        with redirect_stdout(buf):
            vf.report(results)
        out = buf.getvalue()
        self.assertNotIn("\x1b", out)
        self.assertNotIn("\x07", out)
        self.assertNotIn("\r", out)
        self.assertIn("bad[31m line fact", out)
        self.assertIn("/x[0m y", out)
        self.assertIn("nope[32m  reason", out)


class FileAndMainTests(unittest.TestCase):
    def _run_main(self, argv: list[str]) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            rc = vf.main(argv)
        return rc, out.getvalue(), err.getvalue()

    def test_main_rejects_bad_facts_files(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            real = root / "real.json"
            real.write_text('[{"fact": "ok"}]', encoding="utf-8")

            link = root / "link.json"
            link.symlink_to(real)
            rc, _, err = self._run_main(["check", str(link)])
            self.assertEqual(rc, 2)
            self.assertIn("error:", err)

            subdir = root / "adir"
            subdir.mkdir()
            rc, _, _ = self._run_main(["check", str(subdir)])
            self.assertEqual(rc, 2)

            if hasattr(os, "mkfifo"):
                fifo = root / "facts.fifo"
                os.mkfifo(fifo)
                rc, _, _ = self._run_main(["check", str(fifo)])
                self.assertEqual(rc, 2)

            bad_utf8 = root / "bad.json"
            bad_utf8.write_bytes(b"\xff\xfe")
            rc, _, _ = self._run_main(["check", str(bad_utf8)])
            self.assertEqual(rc, 2)

            big = root / "big.json"
            big.write_text('[{"fact": "too large"}]', encoding="utf-8")
            with mock.patch.object(vf, "_MAX_FACTS_BYTES", 8):
                rc, _, _ = self._run_main(["check", str(big)])
            self.assertEqual(rc, 2)

            bad_payloads = [
                '{"not": "list"}',
                '[{"fact": "ok"}, "bad"]',
                '[{"fact": "a", "fact": "b"}]',
                '[{"score": NaN}]',
                '[{"score": Infinity}]',
                '[{"score": 1e999}]',
            ]
            for idx, payload in enumerate(bad_payloads):
                with self.subTest(payload=payload):
                    p = root / f"bad_{idx}.json"
                    p.write_text(payload, encoding="utf-8")
                    rc, _, _ = self._run_main(["check", str(p)])
                    self.assertEqual(rc, 2)

    def test_main_rejects_bad_cli_flags_and_paths(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            facts = Path(td) / "facts.json"
            facts.write_text('[{"fact": "ok"}]', encoding="utf-8")
            for extra in (
                ["--limit", "0"],
                ["--limit", "-1"],
                ["--timeout", "0"],
                ["--timeout", "-3"],
                ["--timeout", "86401"],
                ["--timeout", "100000"],
                ["--timeout", str(10**10)],
                ["--model=-bad"],
                ["--model", "bad model"],
                ["--out", ""],
                ["--out", "   "],
                ["--out", "x/"],
                ["--out", "."],
                ["--out", ".."],
            ):
                with self.subTest(extra=extra):
                    rc, _, _ = self._run_main(["check", str(facts), *extra])
                    self.assertEqual(rc, 2)
            with mock.patch.object(vf, "run", return_value=[]):
                rc, _, _ = self._run_main(["check", str(facts), "--timeout", "86400"])
                self.assertEqual(rc, 0)
            with self.assertRaises(SystemExit) as cm:
                self._run_main(["check", str(facts), "--model", "-bad"])
            self.assertEqual(cm.exception.code, 2)
            for bad_facts in ("", "   ", "x/", ".", ".."):
                with self.subTest(facts=bad_facts):
                    rc, _, _ = self._run_main(["check", bad_facts])
                    self.assertEqual(rc, 2)

    def test_main_atomic_out_mode_0600_symlink_refusal_and_json(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            facts = root / "facts.json"
            facts.write_text(
                json.dumps([{"fact": "one"}, {"fact": "two"}]),
                encoding="utf-8",
            )
            out_file = root / "out.json"
            sample = [{"grounding": "no-literals", "machine": "not-probeable", "fact": "one"}]

            with mock.patch.object(vf, "run", return_value=sample) as run_mock:
                rc, stdout, _ = self._run_main(
                    ["check", str(facts), "--limit", "1", "--json", "-o", str(out_file)]
                )
            self.assertEqual(rc, 0)
            self.assertEqual(len(run_mock.call_args.args[0]), 1)
            self.assertEqual(json.loads(stdout), sample)
            self.assertEqual(json.loads(out_file.read_text(encoding="utf-8")), sample)
            self.assertEqual(stat.S_IMODE(os.lstat(out_file).st_mode), 0o600)
            self.assertEqual(list(root.glob(".verify-facts.*.tmp")), [])

            target = root / "target.json"
            target.write_text("keep", encoding="utf-8")
            sym_out = root / "sym.json"
            sym_out.symlink_to(target)
            with mock.patch.object(vf, "run", return_value=sample):
                rc, _, _ = self._run_main(["check", str(facts), "-o", str(sym_out)])
            self.assertEqual(rc, 2)
            self.assertEqual(target.read_text(encoding="utf-8"), "keep")

            with mock.patch.object(vf, "run", return_value=[{"bad": float("nan")}]):
                rc, _, _ = self._run_main(["check", str(facts), "--json"])
            self.assertEqual(rc, 2)

            with mock.patch.object(vf, "run", return_value=[{"bad": float("nan")}]):
                rc, _, _ = self._run_main(["check", str(facts), "-o", str(root / "nan.json")])
            self.assertEqual(rc, 2)
            self.assertFalse((root / "nan.json").exists())
            self.assertEqual(list(root.glob(".verify-facts.*.tmp")), [])

    def test_write_json_atomic_cleans_temp_on_replace_failure(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            out_file = root / "out.json"
            with mock.patch.object(vf.os, "replace", side_effect=OSError("disk full")), \
                    self.assertRaises(OSError):
                vf._write_json_atomic(out_file, [{"ok": True}])
            self.assertFalse(out_file.exists())
            self.assertEqual(list(root.glob(".verify-facts.*.tmp")), [])

            with self.assertRaises(OSError):
                vf._write_json_atomic(root / "missing-dir" / "out.json", [])

    def test_main_keyboard_interrupt_returns_130(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            facts = Path(td) / "facts.json"
            facts.write_text('[{"fact": "ok"}]', encoding="utf-8")
            with mock.patch.object(vf, "run", side_effect=KeyboardInterrupt):
                rc, _, _ = self._run_main(["check", str(facts)])
            self.assertEqual(rc, 130)


if __name__ == "__main__":
    unittest.main()
