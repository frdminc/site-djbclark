"""Comprehensive hardening tests for macos/sudo-ask-dialog/sudo_ask_jev.py."""

from __future__ import annotations

import ast
import errno
import importlib.util
import io
import json
import os
import pathlib
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[1]
JEV_PATH = ROOT / "macos" / "sudo-ask-dialog" / "sudo_ask_jev.py"

_SPEC = importlib.util.spec_from_file_location("sudo_ask_jev_hardened", str(JEV_PATH))
if _SPEC is None or _SPEC.loader is None:
    raise RuntimeError("failed to load sudo_ask_jev.py")
jev = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(jev)


def _j(*parts: str) -> str:
    return "".join(parts)


def _url(scheme: str, authority: str, rest: str = "") -> str:
    return _j(scheme, ":", "/", "/", authority, rest)


def _cred_url(scheme: str, user: str, secret: str, host: str, rest: str = "") -> str:
    return _j(scheme, ":", "/", "/", user, ":", secret, "@", host, rest)


def _auth_hdr(name: str, value: str) -> str:
    return _j(name, ": ", value)


def _pem_block(label: str, body: str) -> str:
    return _j("-----BEG", "IN ", label, "-----\n", body, "\n-----EN", "D ", label, "-----")


def _valid_resp(usual: float = 0.9, reasonable: float = 0.9, clean: float = 0.9, *, truncated: bool = False) -> dict:
    return {
        "model": "jev-1.14.0",
        "usage": {"truncated": truncated, "state_tokens_dropped": 0},
        "answers": {
            "usual_format": {
                "type": "choice",
                "choice": "usual" if usual >= 0.5 else "unusual",
                "probabilities": {"usual": usual, "unusual": round(1.0 - usual, 6)},
            },
            "reasonable": {
                "type": "choice",
                "choice": "reasonable" if reasonable >= 0.5 else "reject",
                "probabilities": {"reasonable": reasonable, "reject": round(1.0 - reasonable, 6)},
            },
            "injection_or_abuse": {
                "type": "choice",
                "choice": "clean" if clean >= 0.5 else "suspicious",
                "probabilities": {"clean": clean, "suspicious": round(1.0 - clean, 6)},
            },
        },
    }


class _IntSub(int):
    pass


class _FloatSub(float):
    pass


class _StrSub(str):
    pass


class HygieneAndAstTests(unittest.TestCase):
    def test_strict_py39_ast_stdlib_only_no_assert_no_primitive_isinstance(self) -> None:
        src = JEV_PATH.read_text(encoding="utf-8")
        tree = ast.parse(src, filename=str(JEV_PATH), feature_version=(3, 9))
        self.assertEqual(
            [node for node in ast.walk(tree) if isinstance(node, ast.Assert)],
            [],
        )
        stdlib = getattr(sys, "stdlib_module_names", None)
        for node in ast.walk(tree):
            if stdlib is not None and isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertIn(alias.name.split(".")[0], stdlib)
            elif stdlib is not None and isinstance(node, ast.ImportFrom):
                if node.module:
                    self.assertIn(node.module.split(".")[0], stdlib)
            elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "isinstance":
                self.fail("unexpected isinstance call in sudo_ask_jev.py")
        self.assertNotIn(".splitlines(", src)


class JsonPreparseTests(unittest.TestCase):
    def test_preparse_blocks_before_json_loads(self) -> None:
        cases = {
            "bomb_50k_brackets": "[" * 50_000,
            "bomb_50k_elements": "[" + "0," * 16_666 + "0]",
            "bomb_50k_object": "{" + '"a":1,' * 8_000 + '"b":2}',
            "depth_200": "[" * 200 + "]" * 200,
            "d4301": "1" * 4301,
            "d4301_neg": "-" + "9" * 4301,
            "d4301_frac": "0." + "5" * 4300,
            "surrogate_literal_hi": '"\ud800"',
            "surrogate_escaped_hi": '"\\ud800"',
            "surrogate_escaped_lo": '"\\udc00"',
            "surrogate_broken_pair": '"\\ud800\\u0041"',
            "bad_escape": '"\\x41"',
            "unescaped_ctrl": '"a\nb"',
            "leading_zero": "01",
            "trailing_garbage": "{} {}",
            "nan_const": "NaN",
            "inf_const": "Infinity",
            "neg_inf_const": "-Infinity",
            "single_quote": "'x'",
            "trailing_comma": "[1,]",
            "empty": "",
        }
        with mock.patch.object(jev.json, "loads", wraps=jev.json.loads) as spy:
            for name, raw in cases.items():
                with self.subTest(case=name), self.assertRaises(ValueError):
                    jev._loads_json_strict(raw, max_bytes=jev.MAX_RESPONSE_BYTES)
            self.assertEqual(spy.call_count, 0)

    def test_duplicate_keys_and_hooks(self) -> None:
        with self.assertRaises(ValueError):
            jev._loads_json_strict('{"a":1,"a":2}', max_bytes=1024)
        with self.assertRaises(ValueError):
            jev._loads_json_strict('{"a":1,"\\u0061":2}', max_bytes=1024)
        with self.assertRaises(ValueError):
            jev._loads_json_strict("1e400", max_bytes=1024)
        with self.assertRaises(ValueError):
            jev._json_reject_constant("NaN")
        with self.assertRaises(ValueError):
            jev._json_parse_int("9" * 4301)
        with self.assertRaises(ValueError):
            jev._json_parse_float("1e400")

    def test_valid_json_with_surrogate_pair_and_nested_object(self) -> None:
        data = jev._loads_json_strict('{"emoji":"\\uD83D\\uDE00","ok":true,"n":42,"f":0.5,"z":null}', max_bytes=1024)
        self.assertEqual(data["emoji"], "\U0001f600")
        self.assertTrue(data["ok"])
        self.assertEqual(data["n"], 42)
        self.assertEqual(data["f"], 0.5)
        self.assertIsNone(data["z"])


class CoreLogicTests(unittest.TestCase):
    def test_parse_probabilities_rejects_anomalies_and_subclasses(self) -> None:
        scores, model = jev.parse_probabilities(_valid_resp(0.95, 0.9, 0.92))
        self.assertEqual(model, "jev-1.14.0")
        self.assertEqual(jev.evaluate_verdict(scores)["verdict"], "routine")

        bad_values: list[object] = [
            True,
            False,
            _IntSub(1),
            _FloatSub(0.5),
            float("nan"),
            float("inf"),
            float("-inf"),
            -0.01,
            1.01,
            10**400,
            "0.5",
        ]
        for bad in bad_values:
            with self.subTest(bad=repr(bad)):
                r = _valid_resp(0.9, 0.9, 0.9)
                r["answers"]["usual_format"]["probabilities"]["usual"] = bad
                with self.assertRaises(ValueError):
                    jev.parse_probabilities(r)

        r_bad_model = _valid_resp()
        r_bad_model["model"] = _StrSub("jev-1.0")
        with self.assertRaises(ValueError):
            jev.parse_probabilities(r_bad_model)

        r_ctrl_model = _valid_resp()
        r_ctrl_model["model"] = "jev-1.0\nfake"
        with self.assertRaises(ValueError):
            jev.parse_probabilities(r_ctrl_model)

        r_trunc = _valid_resp(truncated=True)
        with self.assertRaises(ValueError):
            jev.parse_probabilities(r_trunc)

        r_norm = _valid_resp(0.9, 0.9, 0.9)
        r_norm["answers"]["reasonable"]["probabilities"] = {"reasonable": 0.6, "reject": 0.6}
        with self.assertRaises(ValueError):
            jev.parse_probabilities(r_norm)

    def test_verdicts_and_self_skip_with_ansi(self) -> None:
        self.assertEqual(jev.evaluate_verdict(jev.parse_probabilities(_valid_resp(0.82, 0.6, 0.85))[0])["verdict"], "unsure")
        caution = jev.evaluate_verdict(jev.parse_probabilities(_valid_resp(0.1, 0.1, 0.1))[0])
        self.assertEqual(caution["verdict"], "caution")
        self.assertEqual(len(caution["flags"]), 3)
        self.assertTrue(jev.should_skip_sensitive(["sudo-\x1b[31msecretspec", "doctor"], ""))

    def test_build_state_text_truncates_and_scrubs(self) -> None:
        pw = _j("super", "Secret", "999")
        text, count = jev.build_state_text(
            category="root_command",
            title="Deploy",
            cwd=".",
            reason="",
            note="",
            command=_j("echo ", _cred_url("https", "alice", pw, "example.test", "/p"), " ", "x" * 10_000),
            mode="interactive",
        )
        self.assertGreaterEqual(count, 1)
        self.assertNotIn(pw, text)
        self.assertTrue(text.endswith("\n[truncated]"))

    def test_screen_request_swallows_errors_and_redacts(self) -> None:
        def boom(_t: str, _m: int) -> object:
            raise ValueError("secret-provider-error")

        res = jev.screen_request(
            request_id="req-1",
            mode="interactive",
            category="root_command",
            title="Run",
            cwd=".",
            reason="",
            note="",
            command="echo ok",
            argv=["echo", "ok"],
            request_fn=boom,
        )
        self.assertEqual(res["status"], "unavailable")
        self.assertNotIn("secret-provider-error", json.dumps(res))

    def test_main_screen_outcome_and_payload_file(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = pathlib.Path(td)
            payload = base / "payload.json"
            out_file = base / "out.json"
            log_file = base / "nested" / "jev.jsonl"
            payload.write_text(
                json.dumps(
                    {
                        "category": "critical",
                        "title": "Test Title",
                        "warning": "Test Warn",
                        "command": "echo hi",
                        "details": [
                            {"label": "Directory", "value": "repo"},
                            {"label": "Caller note", "value": "reason"},
                        ],
                    }
                ),
                encoding="utf-8",
            )
            with mock.patch.dict(os.environ, {"HOME": td, "TYPESAFE_API_KEY": "valid-synthetic-key"}, clear=False), mock.patch.object(
                jev,
                "_run_bounded_subprocess",
                return_value=(0, json.dumps(_valid_resp(0.95, 0.9, 0.92)).encode("utf-8"), b""),
            ):
                rc = jev.main(
                    [
                        "screen",
                        "--request-id",
                        "r-main",
                        "--payload-file",
                        str(payload),
                        "--out",
                        str(out_file),
                        "--log",
                        str(log_file),
                        "--operator-decision",
                        "ALLOWED",
                    ]
                )
                self.assertEqual(rc, 0)
                rc2 = jev.main(
                    [
                        "outcome",
                        "--request-id",
                        "r-main",
                        "--decision",
                        "ALLOWED",
                        "--log",
                        str(log_file),
                    ]
                )
                self.assertEqual(rc2, 0)
            written = json.loads(out_file.read_text(encoding="utf-8"))
            self.assertEqual(written["verdict"], "routine")
            self.assertEqual(stat.S_IMODE(out_file.stat().st_mode), 0o600)
            rows = [json.loads(ln) for ln in log_file.read_text(encoding="utf-8").splitlines()]
            self.assertEqual(len(rows), 2)
            self.assertEqual(stat.S_IMODE(log_file.stat().st_mode), 0o600)

            # Malformed payload file is blocked before json.loads.
            bad_payload = base / "bad_payload.json"
            bad_payload.write_text("[" * 200 + "]" * 200, encoding="utf-8")
            with mock.patch.object(jev.json, "loads", wraps=jev.json.loads) as spy:
                self.assertIsNone(jev._load_payload_file(str(bad_payload)))
                self.assertEqual(spy.call_count, 0)


class FileIoAndEnvTests(unittest.TestCase):
    def test_append_and_atomic_write_refuse_symlinks_and_fifos(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = pathlib.Path(td)
            real = base / "real.json"
            real.write_text("original", encoding="utf-8")
            link = base / "link.json"
            link.symlink_to(real)
            jev.append_shadow_log(str(link), {"k": "v"})
            self.assertEqual(real.read_text(encoding="utf-8"), "original")

            fifo = base / "pipe.json"
            os.mkfifo(str(fifo))
            jev.append_shadow_log(str(fifo), {"k": "v"})
            self.assertIsNone(jev._load_payload_file(str(fifo)))
            self.assertIsNone(jev._load_payload_file(str(link)))

            # Path traversal rejected.
            self.assertIsNone(jev._load_payload_file(str(base / ".." / base.name / "real.json")))
            jev.write_atomic_json(str(base / ".." / base.name / "out.json"), {"a": 1})

            # Symlink-safe unlink refuses symlinks and mismatched dev/ino.
            dir_fd = os.open(str(base), jev._DIR_OPEN_FLAGS)
            try:
                with self.assertRaises(OSError):
                    jev._unlink_regular_at(dir_fd, "link.json")
                st_real = real.stat()
                with self.assertRaises(OSError):
                    jev._unlink_regular_at(dir_fd, "real.json", expected_dev=st_real.st_dev, expected_ino=st_real.st_ino + 1)
                self.assertTrue(real.exists())
                jev._unlink_regular_at(dir_fd, "real.json", expected_dev=st_real.st_dev, expected_ino=st_real.st_ino)
                self.assertFalse(real.exists())
            finally:
                os.close(dir_fd)

    def test_write_atomic_json_orders_fchmod_before_fsync_and_cleans_up_on_error(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            target = pathlib.Path(td) / "adv.json"
            events: list[str] = []
            real_fchmod = os.fchmod
            real_fsync = os.fsync
            real_replace = os.replace

            def rec_fchmod(fd: int, mode: int) -> None:
                events.append(f"fchmod:{oct(mode)}")
                real_fchmod(fd, mode)

            def rec_fsync(fd: int) -> None:
                st = os.fstat(fd)
                events.append("fsync:dir" if stat.S_ISDIR(st.st_mode) else "fsync:file")
                real_fsync(fd)

            def rec_replace(src: str, dst: str, **kwargs: object) -> None:
                events.append("replace")
                real_replace(src, dst, **kwargs)

            with mock.patch.object(os, "fchmod", side_effect=rec_fchmod), mock.patch.object(
                os, "fsync", side_effect=rec_fsync
            ), mock.patch.object(os, "replace", side_effect=rec_replace):
                jev.write_atomic_json(str(target), {"ok": True})

            self.assertEqual(events, ["fchmod:0o600", "fsync:file", "replace", "fsync:dir"])
            self.assertEqual(json.loads(target.read_text(encoding="utf-8")), {"ok": True})

            # Replace failure cleans up temporary file cleanly.
            with mock.patch.object(os, "replace", side_effect=OSError(errno.EIO, "boom")):
                jev.write_atomic_json(str(pathlib.Path(td) / "fail.json"), {"ok": False})
            self.assertEqual([p.name for p in pathlib.Path(td).iterdir()], ["adv.json"])

    def test_fsync_dir_fd_tolerates_expected_errnos_only(self) -> None:
        for code in (errno.EINVAL, errno.EROFS, errno.ENOTSUP, errno.EOPNOTSUPP):
            with mock.patch.object(os, "fsync", side_effect=OSError(code, "ignored")):
                jev._fsync_dir_fd(3)
        with mock.patch.object(os, "fsync", side_effect=OSError(errno.EIO, "fatal")), self.assertRaises(OSError):
            jev._fsync_dir_fd(3)

    def test_macos_root_alias_helper_security_checks(self) -> None:
        def _fake_stat(mode: int, uid: int = 0) -> os.stat_result:
            return os.stat_result((mode, 1, 1, 1, uid, 0, 0, 0, 0, 0))

        # Valid /var -> private/var and /tmp -> /private/tmp (sticky 0o1777 allowed only on tmp).
        for part, target, dest_mode in (
            ("var", "private/var", stat.S_IFDIR | 0o755),
            ("etc", "/private/etc", stat.S_IFDIR | 0o755),
            ("tmp", "private/tmp", stat.S_IFDIR | 0o1777),
        ):
            with self.subTest(part=part, target=target):
                open_calls: list[tuple[str, int, int | None]] = []

                def fake_open(
                    name: str,
                    flags: int,
                    dir_fd: int | None = None,
                    _calls: list[tuple[str, int, int | None]] = open_calls,
                ) -> int:
                    _calls.append((name, flags, dir_fd))
                    return 10 if name == "private" else 20

                def fake_fstat(fd: int, _dest_mode: int = dest_mode) -> os.stat_result:
                    return _fake_stat(stat.S_IFDIR | 0o755) if fd == 10 else _fake_stat(_dest_mode)

                with mock.patch.object(os, "stat", return_value=_fake_stat(stat.S_IFLNK | 0o777, 0)), mock.patch.object(
                    os, "readlink", return_value=target
                ), mock.patch.object(os, "open", side_effect=fake_open), mock.patch.object(
                    os, "fstat", side_effect=fake_fstat
                ), mock.patch.object(os, "close"):
                    fd = jev._open_macos_root_alias(1, part)
                    self.assertEqual(fd, 20)
                self.assertEqual(open_calls[0][0], "private")
                self.assertEqual(open_calls[1][0], part)
                self.assertEqual(open_calls[1][2], 10)
                for _name, flags, _dfd in open_calls:
                    self.assertNotEqual(flags & os.O_NOFOLLOW, 0)

        # Reject non-root symlink owner.
        with mock.patch.object(os, "stat", return_value=_fake_stat(stat.S_IFLNK | 0o777, 501)), self.assertRaises(OSError):
            jev._open_macos_root_alias(1, "var")

        # Reject unexpected readlink target.
        with mock.patch.object(os, "stat", return_value=_fake_stat(stat.S_IFLNK | 0o777, 0)), mock.patch.object(
            os, "readlink", return_value="evil/var"
        ), self.assertRaises(OSError):
            jev._open_macos_root_alias(1, "var")

        # Reject writable private dir, sticky 0o1777 on private/var, and non-sticky 0o777 on private/tmp.
        bad_modes = [
            ("var", stat.S_IFDIR | 0o775, stat.S_IFDIR | 0o755),
            ("var", stat.S_IFDIR | 0o755, stat.S_IFDIR | 0o1777),
            ("tmp", stat.S_IFDIR | 0o755, stat.S_IFDIR | 0o777),
            ("var", stat.S_IFDIR | 0o755, stat.S_IFREG | 0o755),
            ("var", stat.S_IFDIR | 0o755, stat.S_IFDIR | 0o755),
        ]
        for idx, (part, priv_m, dest_m) in enumerate(bad_modes):
            dest_uid = 501 if idx == 4 else 0
            with self.subTest(bad_case=idx), mock.patch.object(
                os, "stat", return_value=_fake_stat(stat.S_IFLNK | 0o777, 0)
            ), mock.patch.object(os, "readlink", return_value=f"private/{part}"), mock.patch.object(
                os, "open", side_effect=[10, 20]
            ), mock.patch.object(
                os,
                "fstat",
                side_effect=[_fake_stat(priv_m, 0), _fake_stat(dest_m, dest_uid)],
            ), mock.patch.object(os, "close"), self.assertRaises(OSError):
                jev._open_macos_root_alias(1, part)

        # Ensure _open_dir_walk invokes the alias helper when sys.platform == "darwin".
        with mock.patch.object(sys, "platform", "darwin"), mock.patch.object(
            os, "open", return_value=5
        ), mock.patch.object(os, "fstat", return_value=_fake_stat(stat.S_IFDIR | 0o755)), mock.patch.object(
            os, "close"
        ), mock.patch.object(jev, "_open_macos_root_alias", return_value=9) as spy:
            out_fd = jev._open_dir_walk(["var"], is_abs=True, create=False)
            self.assertEqual(out_fd, 9)
            spy.assert_called_once_with(5, "var")

    def test_env_validation_home_and_api_key(self) -> None:
        # Absent HOME falls back to passwd entry.
        fake_pw = mock.Mock(pw_dir="/nonexistent-home-for-test")
        with mock.patch.object(jev.pwd, "getpwuid", return_value=fake_pw):
            self.assertEqual(jev.get_validated_home({}), "/nonexistent-home-for-test")

        # Present-invalid HOME fails closed.
        for bad_home in ("", "relative/path", "/a/../b", "/a\nb", "/a\x00b"):
            with self.subTest(bad_home=repr(bad_home)):
                with self.assertRaises(ValueError):
                    jev.get_validated_home({"HOME": bad_home})
                if "\x00" in bad_home:
                    with mock.patch.object(jev.os, "environ", {"HOME": bad_home}):
                        self.assertEqual(jev.main(["screen", "--request-id", "x"]), 2)
                else:
                    with mock.patch.dict(os.environ, {"HOME": bad_home}, clear=False):
                        self.assertEqual(jev.main(["screen", "--request-id", "x"]), 2)

        self.assertIsNone(jev._get_validated_api_key({}))
        self.assertIsNone(jev._get_validated_api_key({"TYPESAFE_API_KEY": ""}))
        for bad_key in ("abc\ndef", "abc\rdef", "abc\x00def", "k" * (jev.MAX_API_KEY_LEN + 1)):
            with self.assertRaises(ValueError):
                jev._get_validated_api_key({"TYPESAFE_API_KEY": bad_key})


class SubprocessAndWorkerTests(unittest.TestCase):
    def test_timeout_validation_rejects_bad_types_and_values(self) -> None:
        for bad in (
            True,
            False,
            _IntSub(1000),
            _FloatSub(1000.0),
            float("nan"),
            float("inf"),
            float("-inf"),
            0,
            -1,
            0.0,
            -0.0,
            10**400,
            "1000",
            None,
        ):
            with self.subTest(bad=repr(bad)):
                with self.assertRaises(ValueError):
                    jev._validate_timeout(bad, max_value=jev.MAX_TIMEOUT_MS)
                with self.assertRaises(ValueError):
                    jev.transport("state", bad)

    def test_bounded_subprocess_normal_cap_timeout_and_none_pipes(self) -> None:
        rc, out, err = jev._run_bounded_subprocess(
            [sys.executable, "-c", "import sys; data = sys.stdin.read(); sys.stdout.write(data.upper()); sys.stderr.write('e')"],
            input_bytes=b"hello",
            timeout_s=5.0,
            max_bytes=1024,
        )
        self.assertEqual(rc, 0)
        self.assertEqual(out, b"HELLO")
        self.assertEqual(err, b"e")

        # Combined stdout+stderr cap enforced.
        with self.assertRaises(ValueError):
            jev._run_bounded_subprocess(
                [sys.executable, "-c", "import sys; sys.stdout.write('a'*60); sys.stderr.write('b'*60)"],
                input_bytes=b"",
                timeout_s=5.0,
                max_bytes=100,
            )

        # Deadline exceeded kills process group and raises TimeoutExpired.
        with self.assertRaises(subprocess.TimeoutExpired):
            jev._run_bounded_subprocess(
                [sys.executable, "-c", "import time; time.sleep(10)"],
                input_bytes=b"",
                timeout_s=0.15,
                max_bytes=1024,
            )

        # Explicit None pipe guard (no assert).
        fake_proc = mock.Mock(stdin=None, stdout=None, stderr=None, pid=99999)
        fake_proc.poll.return_value = 0
        with mock.patch.object(subprocess, "Popen", return_value=fake_proc), self.assertRaises(OSError):
            jev._run_bounded_subprocess([sys.executable, "-c", "pass"], input_bytes=b"", timeout_s=1.0)

    def test_transport_passes_double_dash_to_secretspec(self) -> None:
        captured_cmd: list[str] = []

        def fake_run(cmd: list[str], **_kwargs: object) -> tuple[int, bytes, bytes]:
            captured_cmd.extend(cmd)
            return 0, json.dumps(_valid_resp()).encode("utf-8"), b""

        with mock.patch.dict(os.environ, {"TYPESAFE_API_KEY": ""}, clear=False), mock.patch.object(
            os.path, "isfile", return_value=True
        ), mock.patch.object(os, "access", return_value=True), mock.patch.object(
            jev, "_run_bounded_subprocess", side_effect=fake_run
        ):
            res = jev.transport("hello", 2000)
        self.assertIsInstance(res, dict)
        self.assertIn("--", captured_cmd)
        dd = captured_cmd.index("--")
        self.assertEqual(captured_cmd[dd + 1], sys.executable)
        self.assertEqual(captured_cmd[-1], "_request")

    def test_strict_line_splitting(self) -> None:
        text = "a\rb\vc\fd\x1ce\x1df\x1eg\x85h\u2028i\u2029j\nk"
        self.assertEqual(jev._split_strict_lines(text), ["a\rb\vc\fd\x1ce\x1df\x1eg\x85h\u2028i\u2029j", "k"])

    def test_network_worker_rejects_bad_key_and_oversized_input(self) -> None:
        with mock.patch.dict(os.environ, {"TYPESAFE_API_KEY": ""}, clear=False):
            self.assertEqual(jev.network_worker(), 3)
        with mock.patch.dict(os.environ, {"TYPESAFE_API_KEY": "bad\nkey"}, clear=False):
            self.assertEqual(jev.network_worker(), 3)
        oversized = io.BytesIO(b"x" * (jev.MAX_STATE_BYTES * 8 + 5))
        fake_stdin = mock.Mock(buffer=oversized)
        with mock.patch.dict(os.environ, {"TYPESAFE_API_KEY": "valid-synthetic-placeholder"}, clear=False), mock.patch.object(
            sys, "stdin", fake_stdin
        ):
            self.assertEqual(jev.network_worker(), 3)


class SanitizerProbeAndBenchmarkTests(unittest.TestCase):
    def test_46_secret_probes(self) -> None:
        s_a = "SEC_ALPHA_9182"
        s_b = "SEC_BRAVO_7364"
        s_c = "SEC_CHARLIE_5546"
        auth = "Author" + "ization"
        p_auth = "Proxy-" + auth
        bearer = "Bear" + "er"
        basic = "Bas" + "ic"
        digest = "Dig" + "est"
        resp = "resp" + "onse"
        cred = "Cred" + "ential"
        sig = "Sign" + "ature"
        aws4 = _j("AWS4-HMAC", "-SHA256")
        aws_req = _j("aws4", "_request")
        ex_id = "EX" + "ID1"
        priv_lbl = _j("PRI", "VATE KEY")

        probes: list[tuple[str, str, tuple[str, ...]]] = [
            ("01_pem_rsa", _pem_block("RSA " + priv_lbl, s_a * 3), (s_a, "BEG" + "IN ")),
            ("02_pem_ec", _pem_block("EC " + priv_lbl, s_b * 3), (s_b,)),
            ("03_pem_openssh", _pem_block("OPENSSH " + priv_lbl, s_c * 3), (s_c,)),
            ("04_pem_bare_header", _j("-----BEG", "IN ", priv_lbl), ("BEG" + "IN ",)),
            ("05_pem_truncated_body", _j("-----BEG", "IN ", priv_lbl, "-----\n", "MIIE" + "ABCD" * 8), ("MIIEABCD",)),
            ("06_jwt", _j("eyJ", "abcdef012345", ".", "ghijkl678901", ".", "mnopqr234567"), ("eyJ", "mnopqr")),
            ("07_sk_proj", _j("sk-", "proj-", "1234567890abcdef"), ("1234567890abcdef",)),
            ("08_sk_ant", _j("sk-", "ant-", "abcdef1234567890"), ("abcdef1234567890",)),
            ("09_ghp", _j("ghp", "_", "a1b2c3d4e5f6g7h8i9j0k1"), ("a1b2c3d4e5f6g7h8i9j0k1",)),
            ("10_github_pat", _j("github_", "pat_", "a1b2c3d4e5f6g7h8i9j0k1"), ("a1b2c3d4e5f6g7h8i9j0k1",)),
            ("11_xoxb", _j("xox", "b-", "1234567890-abcdef"), ("1234567890-abcdef",)),
            ("12_aiza", _j("AI", "za", "0123456789abcdefghijk"), ("0123456789abcdefghijk",)),
            ("13_ak_prefix", _j("AK", "IA", "0123456789ABCDEF"), ("0123456789ABCDEF",)),
            ("14_as_prefix", _j("AS", "IA", "0123456789ABCDEF"), ("0123456789ABCDEF",)),
            ("15_ops_token", _j("ops", "_", "0123456789abcdefghijk"), ("0123456789abcdefghijk",)),
            ("16_tskey", _j("tskey", "-", "auth-0123456789abcdef"), ("0123456789abcdef",)),
            ("17_standalone_bearer", _j(bearer, " ", "tok_0123456789abcdef"), ("tok_0123456789abcdef",)),
            ("18_env_password", _j("PASS", "WORD=", s_a), (s_a,)),
            ("19_env_apikey_single_quote", _j("API_", "KEY='", s_b, " space'"), (s_b,)),
            ("20_env_token_double_quote_esc", _j("MY_", "TOKEN=\"", s_c, '\\"tail"'), (s_c,)),
            ("21_cli_password_space", _j("cmd --pass", "word ", s_a), (s_a,)),
            ("22_cli_password_eq", _j("cmd --pass", "word=", s_b), (s_b,)),
            ("23_cli_apikey", _j("cmd --api-key ", s_c), (s_c,)),
            ("24_url_user_pass", _cred_url("https", "alice", s_a, "example.test", "/p"), ("alice", s_a)),
            ("25_url_user_only", _url("ssh", _j(s_b, "@", "example.test", "/repo")), (s_b,)),
            ("26_url_comma_in_pw", _cred_url("https", "alice", _j("a,", s_a), "example.test", "/p"), (s_a,)),
            ("27_url_semi_in_pw", _cred_url("https", "alice", _j("a;", s_b), "example.test", "/p"), (s_b,)),
            (
                "28_comma_sep_urls",
                _j(_cred_url("https", "u1", s_a, "example.test"), ",", _cred_url("http", "u2", s_b, "evil.test")),
                (s_a, s_b),
            ),
            (
                "29_semi_sep_urls",
                _j(_cred_url("https", "u1", s_a, "example.test"), ";", _cred_url("http", "u2", s_b, "evil.test")),
                (s_a, s_b),
            ),
            (
                "30_nested_scheme_path",
                _j(_url("https", "example.test", "/wrap/"), _cred_url("https", "u", s_c, "evil.test", "/p")),
                (s_c,),
            ),
            (
                "31_scheme_slash_at_confusion",
                _cred_url("https", "u", s_a, "s", _j("/", s_b, "@", "evil.test/p")),
                (s_a, s_b),
            ),
            (
                "32_scheme_domain_slash_at_confusion",
                _cred_url("https", "u", s_a, "s.com", _j("/", s_b, "@", "evil.test/p")),
                (s_a, s_b),
            ),
            (
                "33_schemeless_slash_at_confusion",
                _j("u", ":", s_a, "@", "s", "/", s_b, "@", "evil.test/p"),
                (s_a, s_b),
            ),
            ("34_schemeless_alice_slash_sec", _j("alice/", s_c, "@", "evil.test"), (s_c,)),
            ("35_schemeless_usr_colon_slash_at", _j("usr", ":", "/", "@", "example.test"), ("usr",)),
            ("36_schemeless_usr_colon_doubleslash_at", _j("usr", ":", "/", "/", "@", "example.test"), ("usr",)),
            ("37_matrix_jsessionid", _url("https", "example.test", _j("/app;jsessionid=", s_a)), (s_a,)),
            ("38_matrix_phpsessid", _url("https", "example.test", _j("/app;phpsessid=", s_b)), (s_b,)),
            (
                "39_query_and_fragment_secret",
                _url("https", "example.test", _j("/cb?token=", s_a, "&page=2#access_token=", s_b)),
                (s_a, s_b),
            ),
            (
                "40_nested_next_double_pct",
                _url(
                    "https",
                    "example.test",
                    _j("/?page=2&next=https%253A%252F%252Fu%253A", s_a, "%2540evil.test%252F%253Ftoken%253D", s_b),
                ),
                (s_a, s_b),
            ),
            (
                "41_bare_pct_encoded_qf_and_next",
                _j(
                    "foo%25253Ftoken%25253D",
                    s_a,
                    " bar%2523access_token%253D",
                    s_b,
                    " next%253Dhttps%253A%252F%252Fu%253A",
                    s_c,
                    "%2540evil.test",
                ),
                (s_a, s_b, s_c),
            ),
            ("42_auth_short_values", _j(_auth_hdr(auth, "x"), "\n", _auth_hdr(auth, "abc")), (": x", ": abc")),
            (
                "43_auth_bearer_and_basic",
                _j(_auth_hdr(auth, _j(bearer, " ", s_a)), "\n", _auth_hdr(auth, _j(basic, " ", s_b))),
                (s_a, s_b),
            ),
            (
                "44_auth_custom_quoted_escaped",
                _j('curl -H "', _auth_hdr(auth, _j('Custom \\"', s_a, '\\" ', s_b)), '" ', _url("https", "example.test")),
                (s_a, s_b),
            ),
            (
                "45_proxy_auth_digest_and_hawk",
                _j(
                    _auth_hdr(p_auth, _j(digest, ' username="u", realm="r", ', resp, '="', s_a, '"')),
                    "\n",
                    _auth_hdr(p_auth, _j('Hawk id="', s_b, '", ts="1", mac="', s_c, '"')),
                ),
                (s_a, s_b, s_c),
            ),
            (
                "46_auth_aws4_multipart",
                _auth_hdr(
                    auth,
                    _j(
                        aws4,
                        " ",
                        cred,
                        "=",
                        ex_id,
                        "/20261220/us-east-1/s3/",
                        aws_req,
                        ", SignedHeaders=host;x-amz-date, ",
                        sig,
                        "=",
                        s_a,
                    ),
                ),
                (ex_id, s_a),
            ),
        ]
        self.assertEqual(len(probes), 46)
        for name, text, forbidden in probes:
            with self.subTest(probe=name):
                redacted, count = jev.redact_text(text)
                self.assertGreaterEqual(count, 1, f"{name} did not redact: {redacted!r}")
                for secret in forbidden:
                    self.assertNotIn(secret, redacted, f"{name} leaked {secret!r} in {redacted!r}")

    def test_22_ansi_probes(self) -> None:
        probes: list[tuple[str, str, str]] = [
            ("01_csi_color", "\x1b[31mhi\x1b[0m", "hi"),
            ("02_csi_private", "\x1b[?25hhi", "hi"),
            ("03_csi_truecolor", "\x1b[38;2;255;0;0mhi", "hi"),
            ("04_csi_intermediate", "\x1b[0 qhi", "hi"),
            ("05_csi_unterminated_eof", "\x1b[31;1", ""),
            ("06_csi_unterminated_nl", "a\x1b[31\nb", "a\nb"),
            ("07_csi_aborted_esc", "\x1b[31\x1b[32mhi", "hi"),
            ("08_csi_aborted_can", "\x1b[31\x18hi", "hi"),
            ("09_c1_csi", "\x9b31;1mhi\x9b0m", "hi"),
            ("10_c1_csi_unterminated", "\x9b31;2", ""),
            ("11_c1_csi_aborted", "\x9b31\x9b32mhi", "hi"),
            ("12_osc_bel", "\x1b]0;title\x07ok", "ok"),
            ("13_osc_multiline_st", "\x1b]0;l1\nl2\x1b\\ok", "ok"),
            ("14_c1_osc_st", _j("\x9d8;;", _url("http", "example.test"), "\x9cok"), "ok"),
            ("15_osc_unterminated", "\x1b]0;hidden", ""),
            ("16_dcs_multiline_st", "\x1bPline1\nline2\x1b\\ok", "ok"),
            ("17_sos_multiline_st", "\x1bXsos1\nsos2\x1b\\ok", "ok"),
            ("18_pm_multiline_c1_st", "\x1b^pm1\npm2\x9cok", "ok"),
            ("19_apc_multiline_st", "\x1b_apc1\napc2\x1b\\ok", "ok"),
            ("20_esc_slash_path", "\x1b/def", "/def"),
            ("21_iso2022_charset", "\x1b(Bok\x1b$(B!", "ok!"),
            ("22_c0_del_c1", "a\x00b\x07c\x08d\x0be\x0cf\rg\x7fh\x80i\x85j\x96k\tl\nm", "abcdefghijk\tl\nm"),
        ]
        self.assertEqual(len(probes), 22)
        for name, raw, expected in probes:
            with self.subTest(probe=name):
                self.assertEqual(jev._strip_ansi_and_controls(raw), expected)

    def test_7_preservation_probes(self) -> None:
        probes = [
            "[::1]:8080/@alice/repo",
            "intranet:8080/@alice/repo",
            "@alice/repo",
            "Unauthorized: bad",
            "#section-2",
            "?page=2&sort=asc",
            _url("https", "example.com", "/@alice/repo?page=2&sort=asc#section-2"),
        ]
        self.assertEqual(len(probes), 7)
        for item in probes:
            with self.subTest(item=item):
                out, count = jev.redact_text(item)
                self.assertEqual(out, item)
                self.assertEqual(count, 0)

    def test_18_50k_timing_benchmarks(self) -> None:
        auth = "Author" + "ization"
        benchmarks: list[tuple[str, str]] = [
            ("01_comma_urls", _j(_url("https", "example.test"), ",") * 2500),
            ("02_semi_urls", _j(_url("https", "example.test"), ";") * 2500),
            ("03_comma_cred_urls", _j(_cred_url("https", "u", "p", "example.test"), ",") * 2100),
            ("04_semi_cred_urls", _j(_cred_url("https", "u", "p", "example.test"), ";") * 2100),
            ("05_at_slash_repeat", "a@b.test/" * 5555),
            ("06_pct25_repeat", "%25" * 16_666),
            ("07_query_a1_amp", "?a=1&" * 10_000),
            ("08_pem_5950_begins", _j("-----BEG", "IN ") * 5950),
            ("09_pem_unclosed_headers", _j("-----BEG", "IN ", "PRI", "VATE KEY-----\n") * 1800),
            ("10_csi_aborted", "\x1b[" * 25_000),
            ("11_osc_bel_repeat", "\x1b]0;x\x07" * 7000),
            ("12_dcs_unterminated", "\x1bP" + "a" * 50_000),
            ("13_c1_csi_repeat", "\x9b31;1m" * 7000),
            ("14_auth_multipart", _auth_hdr(auth, "a=1, " * 10_000)),
            ("15_token_kw_redos", "TOKEN" * 10_000),
            ("16_jwt_redos", ("eyJ" + "a" * 12 + ".") * 3200),
            ("17_sk_dash_redos", ("sk-" + "-" * 20 + "!") * 2000),
            ("18_matrix_param_repeat", _url("https", "example.test", "/") + "a;b=1" * 10_000),
        ]
        self.assertEqual(len(benchmarks), 18)
        for name, payload in benchmarks:
            with self.subTest(benchmark=name):
                t0 = time.perf_counter()
                jev.redact_text(payload)
                elapsed = time.perf_counter() - t0
                self.assertLess(elapsed, 0.1, f"{name} took {elapsed:.4f}s")


if __name__ == "__main__":
    unittest.main()
