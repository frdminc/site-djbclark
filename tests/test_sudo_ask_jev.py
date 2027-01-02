"""Comprehensive hardening tests for macos/sudo-ask-dialog/sudo_ask_jev.py."""

from __future__ import annotations

import ast
import errno
import importlib.util
import io
import json
import os
import pathlib
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import types
import unittest
import urllib.error
from typing import Any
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
    return _j(
        "-----BEG", "IN ", label, "-----\n", body, "\n-----EN", "D ", label, "-----"
    )


def _valid_resp(
    usual: float = 0.9,
    reasonable: float = 0.9,
    clean: float = 0.9,
    *,
    truncated: bool = False,
) -> dict:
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
                "probabilities": {
                    "reasonable": reasonable,
                    "reject": round(1.0 - reasonable, 6),
                },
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
    def test_strict_py39_ast_stdlib_only_no_assert_no_primitive_isinstance(
        self,
    ) -> None:
        for check_path in (JEV_PATH, pathlib.Path(__file__)):
            ast.parse(
                check_path.read_text(encoding="utf-8"),
                filename=str(check_path),
                feature_version=(3, 9),
            )
        src = JEV_PATH.read_text(encoding="utf-8")
        tree = ast.parse(src, filename=str(JEV_PATH), feature_version=(3, 9))
        self.assertEqual(
            [node for node in ast.walk(tree) if isinstance(node, ast.Assert)],
            [],
        )
        stdlib = getattr(sys, "stdlib_module_names", None)
        allowed = (stdlib | {"diag_redact"}) if stdlib is not None else None
        for node in ast.walk(tree):
            if allowed is not None and isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertIn(alias.name.split(".")[0], allowed)
            elif allowed is not None and isinstance(node, ast.ImportFrom):
                if node.module:
                    self.assertIn(node.module.split(".")[0], allowed)
            elif (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Name)
                and node.func.id == "isinstance"
            ):
                self.fail("unexpected isinstance call in sudo_ask_jev.py")
            elif isinstance(node, ast.FunctionDef):
                low_name = node.name.lower()
                self.assertNotIn("secret", low_name)
                self.assertNotIn("token", low_name)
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
        data = jev._loads_json_strict(
            '{"emoji":"\\uD83D\\uDE00","ok":true,"n":42,"f":0.5,"z":null}',
            max_bytes=1024,
        )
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
        r_norm["answers"]["reasonable"]["probabilities"] = {
            "reasonable": 0.6,
            "reject": 0.6,
        }
        with self.assertRaises(ValueError):
            jev.parse_probabilities(r_norm)

    def test_verdicts_and_self_skip_with_ansi(self) -> None:
        self.assertEqual(
            jev.evaluate_verdict(
                jev.parse_probabilities(_valid_resp(0.82, 0.6, 0.85))[0]
            )["verdict"],
            "unsure",
        )
        caution = jev.evaluate_verdict(
            jev.parse_probabilities(_valid_resp(0.1, 0.1, 0.1))[0]
        )
        self.assertEqual(caution["verdict"], "caution")
        self.assertEqual(len(caution["flags"]), 3)
        self.assertTrue(
            jev.should_skip_sensitive(["sudo-\x1b[31msecretspec", "doctor"], "")
        )

    def test_build_state_text_truncates_and_scrubs(self) -> None:
        pw = _j("super", "Secret", "999")
        text, count = jev.build_state_text(
            category="root_command",
            title="Deploy",
            cwd=".",
            reason="",
            note="",
            command=_j(
                "echo ",
                _cred_url("https", "alice", pw, "example.test", "/p"),
                " ",
                "x" * 10_000,
            ),
            mode="interactive",
        )
        self.assertGreaterEqual(count, 1)
        self.assertNotIn(pw, text)
        self.assertTrue(text.endswith("\n[truncated]"))

        # A redacted marker straddling MAX_STATE_BYTES must never be sliced into a partial marker.
        header = "Mode: interactive\nCategory: root_command\nSummary: T\nDirectory: .\nExact command: "
        pad_len = jev.MAX_STATE_BYTES - len(header.encode("utf-8")) - 4
        ts_val = _j("tskey", "-", "auth-0123456789abcdef")
        bounded, b_count = jev.build_state_text(
            category="root_command",
            title="T",
            cwd=".",
            reason="",
            note="",
            command=("a" * pad_len) + " " + ts_val + " tail",
            mode="interactive",
        )
        self.assertGreaterEqual(b_count, 1)
        self.assertNotIn(ts_val, bounded)
        self.assertNotIn("tskey-", bounded)
        self.assertNotIn("[RED", bounded)
        self.assertTrue(bounded.endswith("\n[truncated]"))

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
            with (
                mock.patch.dict(
                    os.environ,
                    {"HOME": td, "TYPESAFE_API_KEY": "valid-synthetic-key"},
                    clear=False,
                ),
                mock.patch.object(
                    jev,
                    "_run_bounded_subprocess",
                    return_value=(
                        0,
                        json.dumps(_valid_resp(0.95, 0.9, 0.92)).encode("utf-8"),
                        b"",
                    ),
                ),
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
            rows = [
                json.loads(ln)
                for ln in log_file.read_text(encoding="utf-8").splitlines()
            ]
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
            self.assertIsNone(
                jev._load_payload_file(str(base / ".." / base.name / "real.json"))
            )
            jev.write_atomic_json(str(base / ".." / base.name / "out.json"), {"a": 1})

            # Symlink-safe unlink refuses symlinks and mismatched dev/ino.
            dir_fd = os.open(str(base), jev._DIR_OPEN_FLAGS)
            try:
                with self.assertRaises(OSError):
                    jev._unlink_regular_at(dir_fd, "link.json")
                st_real = real.stat()
                with self.assertRaises(OSError):
                    jev._unlink_regular_at(
                        dir_fd,
                        "real.json",
                        expected_dev=st_real.st_dev,
                        expected_ino=st_real.st_ino + 1,
                    )
                self.assertTrue(real.exists())
                jev._unlink_regular_at(
                    dir_fd,
                    "real.json",
                    expected_dev=st_real.st_dev,
                    expected_ino=st_real.st_ino,
                )
                self.assertFalse(real.exists())
            finally:
                os.close(dir_fd)

    def test_write_atomic_json_orders_fchmod_before_fsync_and_cleans_up_on_error(
        self,
    ) -> None:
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

            def rec_replace(src: str, dst: str, **kwargs: Any) -> None:
                events.append("replace")
                real_replace(src, dst, **kwargs)

            with (
                mock.patch.object(os, "fchmod", side_effect=rec_fchmod),
                mock.patch.object(os, "fsync", side_effect=rec_fsync),
                mock.patch.object(os, "replace", side_effect=rec_replace),
            ):
                jev.write_atomic_json(str(target), {"ok": True})

            self.assertEqual(
                events, ["fchmod:0o600", "fsync:file", "replace", "fsync:dir"]
            )
            self.assertEqual(
                json.loads(target.read_text(encoding="utf-8")), {"ok": True}
            )

            # Replace failure cleans up temporary file cleanly.
            with mock.patch.object(
                os, "replace", side_effect=OSError(errno.EIO, "boom")
            ):
                jev.write_atomic_json(
                    str(pathlib.Path(td) / "fail.json"), {"ok": False}
                )
            self.assertEqual([p.name for p in pathlib.Path(td).iterdir()], ["adv.json"])

    def test_fsync_dir_fd_tolerates_expected_errnos_only(self) -> None:
        for code in (errno.EINVAL, errno.EROFS, errno.ENOTSUP, errno.EOPNOTSUPP):
            with mock.patch.object(os, "fsync", side_effect=OSError(code, "ignored")):
                jev._fsync_dir_fd(3)
        with (
            mock.patch.object(os, "fsync", side_effect=OSError(errno.EIO, "fatal")),
            self.assertRaises(OSError),
        ):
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
                    return (
                        _fake_stat(stat.S_IFDIR | 0o755)
                        if fd == 10
                        else _fake_stat(_dest_mode)
                    )

                with (
                    mock.patch.object(
                        os, "stat", return_value=_fake_stat(stat.S_IFLNK | 0o777, 0)
                    ),
                    mock.patch.object(os, "readlink", return_value=target),
                    mock.patch.object(os, "open", side_effect=fake_open),
                    mock.patch.object(os, "fstat", side_effect=fake_fstat),
                    mock.patch.object(os, "close"),
                ):
                    fd = jev._open_macos_root_alias(1, part)
                    self.assertEqual(fd, 20)
                self.assertEqual(open_calls[0][0], "private")
                self.assertEqual(open_calls[1][0], part)
                self.assertEqual(open_calls[1][2], 10)
                for _name, flags, _dfd in open_calls:
                    self.assertNotEqual(flags & os.O_NOFOLLOW, 0)

        # Reject non-root symlink owner.
        with (
            mock.patch.object(
                os, "stat", return_value=_fake_stat(stat.S_IFLNK | 0o777, 501)
            ),
            self.assertRaises(OSError),
        ):
            jev._open_macos_root_alias(1, "var")

        # Reject unexpected readlink target.
        with (
            mock.patch.object(
                os, "stat", return_value=_fake_stat(stat.S_IFLNK | 0o777, 0)
            ),
            mock.patch.object(os, "readlink", return_value="evil/var"),
            self.assertRaises(OSError),
        ):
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
            with (
                self.subTest(bad_case=idx),
                mock.patch.object(
                    os, "stat", return_value=_fake_stat(stat.S_IFLNK | 0o777, 0)
                ),
                mock.patch.object(os, "readlink", return_value=f"private/{part}"),
                mock.patch.object(os, "open", side_effect=[10, 20]),
                mock.patch.object(
                    os,
                    "fstat",
                    side_effect=[_fake_stat(priv_m, 0), _fake_stat(dest_m, dest_uid)],
                ),
                mock.patch.object(os, "close"),
                self.assertRaises(OSError),
            ):
                jev._open_macos_root_alias(1, part)

        # Ensure _open_dir_walk invokes the alias helper when sys.platform == "darwin".
        with (
            mock.patch.object(sys, "platform", "darwin"),
            mock.patch.object(os, "open", return_value=5),
            mock.patch.object(
                os, "fstat", return_value=_fake_stat(stat.S_IFDIR | 0o755)
            ),
            mock.patch.object(os, "close"),
            mock.patch.object(jev, "_open_macos_root_alias", return_value=9) as spy,
        ):
            out_fd = jev._open_dir_walk(["var"], is_abs=True, create=False)
            self.assertEqual(out_fd, 9)
            spy.assert_called_once_with(5, "var")

    def test_env_validation_home_and_api_key(self) -> None:
        # Absent HOME falls back to passwd entry.
        fake_pw = mock.Mock(pw_dir="/nonexistent-home-for-test")
        with mock.patch.object(jev.pwd, "getpwuid", return_value=fake_pw):
            self.assertEqual(jev.get_validated_home({}), "/nonexistent-home-for-test")

        # Present-invalid HOME fails closed (including forbidden Unicode categories).
        for bad_home in (
            "",
            "relative/path",
            "/a/../b",
            "/a\nb",
            "/a\x00b",
            "/a\u202eb",
            "/a\u2028b",
            "/a\x85b",
        ):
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
        for bad_key in (
            "abc\ndef",
            "abc\rdef",
            "abc\x00def",
            "abc\u202edef",
            "k" * (jev.MAX_API_KEY_LEN + 1),
        ):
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
            [
                sys.executable,
                "-c",
                "import sys; data = sys.stdin.read(); sys.stdout.write(data.upper()); sys.stderr.write('e')",
            ],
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
                [
                    sys.executable,
                    "-c",
                    "import sys; sys.stdout.write('a'*60); sys.stderr.write('b'*60)",
                ],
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
        with (
            mock.patch.object(subprocess, "Popen", return_value=fake_proc),
            self.assertRaises(OSError),
        ):
            jev._run_bounded_subprocess(
                [sys.executable, "-c", "pass"], input_bytes=b"", timeout_s=1.0
            )

    def test_kill_and_reap_group_guards_own_pgrp(self) -> None:
        own_pgrp = os.getpgrp()
        self.assertFalse(jev._can_signal_process_group(own_pgrp))
        self.assertFalse(jev._can_signal_process_group(0))
        self.assertFalse(jev._can_signal_process_group(-1))
        self.assertFalse(jev._can_signal_process_group(1))
        self.assertFalse(jev._can_signal_process_group(True))

        # Child still sharing own pgrp must not be signaled via os.killpg.
        with mock.patch.object(os, "getpgid", return_value=own_pgrp):
            self.assertFalse(jev._can_signal_process_group(own_pgrp + 12345))

        fake_proc = mock.Mock(pid=own_pgrp)
        fake_proc.poll.return_value = None
        fake_proc.wait.side_effect = [subprocess.TimeoutExpired(["x"], 0.15), 0]
        with mock.patch.object(os, "killpg") as killpg_spy:
            jev._kill_and_reap_group(fake_proc)
        killpg_spy.assert_not_called()
        fake_proc.terminate.assert_called_once()
        fake_proc.kill.assert_called_once()

    def test_transport_passes_double_dash_to_secretspec(self) -> None:
        captured_cmd: list[str] = []

        def fake_run(cmd: list[str], **_kwargs: object) -> tuple[int, bytes, bytes]:
            captured_cmd.extend(cmd)
            return 0, json.dumps(_valid_resp()).encode("utf-8"), b""

        with (
            mock.patch.dict(os.environ, {"TYPESAFE_API_KEY": ""}, clear=False),
            mock.patch.object(os.path, "isfile", return_value=True),
            mock.patch.object(os, "access", return_value=True),
            mock.patch.object(jev, "_run_bounded_subprocess", side_effect=fake_run),
        ):
            res = jev.transport("hello", 2000)
        self.assertIsInstance(res, dict)
        self.assertIn("--", captured_cmd)
        dd = captured_cmd.index("--")
        self.assertEqual(captured_cmd[dd + 1], sys.executable)
        self.assertEqual(captured_cmd[-1], "_request")

    def test_strict_line_splitting(self) -> None:
        text = "a\rb\vc\fd\x1ce\x1df\x1eg\x85h\u2028i\u2029j\nk"
        self.assertEqual(
            jev._split_strict_lines(text),
            ["a\rb\vc\fd\x1ce\x1df\x1eg\x85h\u2028i\u2029j", "k"],
        )

    def test_network_worker_rejects_bad_key_oversized_input_and_closes_http_error(
        self,
    ) -> None:
        with mock.patch.dict(os.environ, {"TYPESAFE_API_KEY": ""}, clear=False):
            self.assertEqual(jev.network_worker(), 3)
        with mock.patch.dict(os.environ, {"TYPESAFE_API_KEY": "bad\nkey"}, clear=False):
            self.assertEqual(jev.network_worker(), 3)
        oversized = io.BytesIO(b"x" * (jev.MAX_STATE_BYTES * 8 + 5))
        fake_stdin = mock.Mock(buffer=oversized)
        with (
            mock.patch.dict(
                os.environ,
                {"TYPESAFE_API_KEY": "valid-synthetic-placeholder"},
                clear=False,
            ),
            mock.patch.object(sys, "stdin", fake_stdin),
        ):
            self.assertEqual(jev.network_worker(), 3)

        # HTTPError response stream must be closed before returning 3.
        err_fp = io.BytesIO(b"error body")
        http_err = urllib.error.HTTPError(
            jev.ENDPOINT, 502, "Bad Gateway", hdrs=mock.Mock(), fp=err_fp
        )
        fake_opener = mock.Mock()
        fake_opener.open.side_effect = http_err
        valid_stdin = mock.Mock(buffer=io.BytesIO(b"{}"))
        with (
            mock.patch.dict(
                os.environ,
                {"TYPESAFE_API_KEY": "valid-synthetic-placeholder"},
                clear=False,
            ),
            mock.patch.object(sys, "stdin", valid_stdin),
            mock.patch.object(
                jev.urllib.request, "build_opener", return_value=fake_opener
            ),
        ):
            self.assertEqual(jev.network_worker(), 3)
        self.assertTrue(err_fp.closed)


def _load_isolated_jev(script_path: pathlib.Path, mod_name: str) -> types.ModuleType:
    saved_path = list(sys.path)
    saved_mod = sys.modules.pop("diag_redact", None)
    bin_dir = (ROOT / "bin").resolve()
    try:
        sys.path[:] = [
            p for p in sys.path if pathlib.Path(p or ".").resolve() != bin_dir
        ]
        spec = importlib.util.spec_from_file_location(mod_name, str(script_path))
        if spec is None or spec.loader is None:
            raise RuntimeError("failed to load isolated sudo_ask_jev.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod
    finally:
        sys.path[:] = saved_path
        sys.modules.pop("diag_redact", None)
        if saved_mod is not None:
            sys.modules["diag_redact"] = saved_mod


class SanitizerDelegationAndFallbackTests(unittest.TestCase):
    def test_state_scrubs_legacy_assignment_flags_and_short_key(self) -> None:
        examples = [
            ("APP_PASSWORD_OVERRIDE=", "local-fixture-a"),
            ("PGPASSWORD=", "local-fixture-b"),
            ("--passwd ", "local-fixture-c"),
            ("--apikey ", "local-fixture-d"),
            ("", "sk" + "-" + "x" * 17),
        ]
        for label, value in examples:
            with self.subTest(label=label):
                state, count = jev.build_state_text(
                    category="fixture",
                    title="fixture",
                    cwd="/tmp",
                    reason="",
                    note="",
                    command="example " + label + value,
                    mode="fixture",
                )
                self.assertNotIn(value, state)
                self.assertIn(jev.REDACTED, state)
                self.assertGreaterEqual(count, 1)

    def test_legacy_assignment_families_and_benign_values(self) -> None:
        families = (
            "PASSWORD", "PASSWD", "SECRET", "API_KEY",
            "APIKEY", "ACCESS_KEY", "AUTH_TOKEN", "TOKEN",
        )
        fixtures = (
            ("fixture-part,another;part", "", ""),
            ("'fixture words'", "'", "'"),
            ('"fixture\nwords"', '"', '"'),
        )
        for family in families:
            # Independently exercise the local and actual shared-delegating path.
            for sanitizer in (jev._fallback_sanitize_diagnostic, jev.sanitize_diagnostic):
                for raw, left, right in fixtures:
                    name = "PREFIX_" + family.lower() + "_SUFFIX"
                    text = f"MODE=fixture {name} = {raw} PORT=5678"
                    expected = f"MODE=fixture {name} = {left}{jev.REDACTED}{right} PORT=5678"
                    with self.subTest(
                        family=family, sanitizer=sanitizer.__name__, quote=left
                    ):
                        self.assertEqual(
                            sanitizer(text, max_len=None, single_line=False), expected
                        )
                        self.assertEqual(
                            sanitizer(expected, max_len=None, single_line=False), expected
                        )

            state, count = jev.build_state_text(
                category="fixture",
                title="fixture",
                cwd="/tmp",
                reason="",
                note="",
                command="example PREFIX_" + family + "_SUFFIX=fixture-hidden-value",
                mode="fixture",
            )
            self.assertNotIn("fixture-hidden-value", state)
            self.assertGreaterEqual(count, 1)
            prefix = "PREFIX_" + family + "_SUFFIX="
            command = prefix + "fixture-hidden-value"
            # Caller limits cannot expose part of the sensitive value or marker.
            for limit in ({"max_len": len(prefix) + 6}, {"max_bytes": len(prefix) + 6}):
                self.assertEqual(jev.sanitize_diagnostic(command, **limit), prefix + "...")

        ordinary = "APP_MODE_OVERRIDE=fixture PORT=5678 LABEL='two words'"
        self.assertEqual(jev.redact_text(ordinary), (ordinary, 0))

    def test_nested_assignment_and_unclosed_value_are_scrubbed(self) -> None:
        nested = "LABEL='prefix APP_PASSWD_OVERRIDE = fixture-value suffix' MODE=demo"
        expected = nested.replace("fixture-value", jev.REDACTED)
        self.assertEqual(
            jev._fallback_sanitize_diagnostic(nested, single_line=False), expected
        )
        self.assertEqual(jev.redact_text(nested), (expected, 1))
        # Incomplete quoted input never exposes the remaining value.
        self.assertEqual(
            jev.sanitize_diagnostic("APP_ACCESS_KEY_OVERRIDE='fixture\nwords", single_line=False),
            "APP_ACCESS_KEY_OVERRIDE='" + jev.REDACTED + "'",
        )

    def test_assignment_scanning_many_ordinary_values_preserves_order(self) -> None:
        ordinary = "MODE=fixture " * 4000
        prefix = "PREFIX_ACCESS_KEY_SUFFIX="
        text = ordinary + prefix + "fixture-value"
        before = time.perf_counter()
        self.assertEqual(jev._mask_sensitive_assignments(text), ordinary + prefix + jev.REDACTED)
        self.assertLess(time.perf_counter() - before, 0.25)

    def test_service_mask_precedes_internal_and_caller_limits(self) -> None:
        prefix = "ts" + "key-"
        raw = "x " * (jev._FALLBACK_RAW_CAP // 2 - 4) + prefix + "z" * 30
        for limit in (jev._FALLBACK_RAW_CAP, jev._FALLBACK_RAW_CAP + 32):
            with self.subTest(limit=limit):
                result = jev.sanitize_diagnostic(raw, max_len=limit)
                self.assertTrue(prefix not in result)
                if limit > jev._FALLBACK_RAW_CAP:
                    self.assertTrue(jev.REDACTED in result)
                self.assertLessEqual(len(result), limit)

    def test_bounded_diagnostic_withholds_oversized_input(self) -> None:
        raw = "fixture " * jev._FALLBACK_RAW_CAP
        self.assertEqual(
            jev.sanitize_diagnostic(raw, max_len=100),
            "[diagnostic withheld: input too long]",
        )

    def test_sanitize_diagnostic_delegates_to_shared_diag_redact(self) -> None:
        expected_path = (ROOT / "bin" / "diag_redact.py").resolve()
        actual_path = pathlib.Path(
            jev._shared_sanitize_diagnostic.__code__.co_filename
        ).resolve()
        self.assertEqual(actual_path, expected_path)
        self.assertEqual(jev.REDACTED, "[REDACTED]")
        self.assertEqual(jev.sanitize_diagnostic(None), "")
        self.assertEqual(jev.sanitize_diagnostic("hello", max_len=0), "")
        self.assertEqual(jev.sanitize_diagnostic("hello", max_bytes=0), "")
        bad_bool: Any = True
        with self.assertRaises(TypeError):
            jev.sanitize_diagnostic("hello", max_len=bad_bool)
        with self.assertRaises(TypeError):
            jev.sanitize_diagnostic("hello", max_bytes=bad_bool)

        captured: list[tuple[object, int | None, int | None, bool]] = []

        def _spy(
            value: object,
            *,
            max_len: int | None = None,
            max_bytes: int | None = None,
            single_line: bool = True,
        ) -> str:
            captured.append((value, max_len, max_bytes, single_line))
            return str(value)

        with mock.patch.object(jev, "_shared_sanitize_diagnostic", side_effect=_spy):
            self.assertEqual(jev.sanitize_diagnostic("hello", max_len=32), "hello")
            self.assertEqual(jev.redact_text("line1\nline2"), ("line1\nline2", 0))
        self.assertEqual(
            captured,
            [
                ("hello", None, None, True),
                ("line1\nline2", None, None, False),
            ],
        )

    def test_service_specific_ops_and_tskey_redacted_before_truncation(self) -> None:
        ops_val = _j("ops", "_", "0123456789abcdefghijk")
        ts_val = _j("tskey", "-", "auth-0123456789abcdef")

        for label, tok in (("ops", ops_val), ("tskey", ts_val)):
            with self.subTest(prefix=label):
                red, count = jev.redact_text(_j("export K=", tok, "\nrun ", tok))
                self.assertGreaterEqual(count, 2)
                self.assertNotIn(tok, red)
                self.assertNotIn(tok[:6], red)
                self.assertIn("\n", red)
                # Idempotent on second pass.
                red2, count2 = jev.redact_text(red)
                self.assertEqual(red2, red)
                self.assertEqual(count2, 0)

                # Straddling max_len must scrub before cutting and never split [REDACTED].
                straddle = "x" * 18 + " " + tok
                cut_len = jev.sanitize_diagnostic(straddle, max_len=24)
                self.assertLessEqual(len(cut_len), 24)
                self.assertNotIn(tok[:6], cut_len)
                self.assertNotIn("[RED", cut_len)

                # Straddling max_bytes must scrub before cutting and never split [REDACTED].
                cut_bytes = jev.sanitize_diagnostic("é " + tok, max_bytes=10)
                self.assertLessEqual(len(cut_bytes.encode("utf-8")), 10)
                self.assertNotIn(tok[:6], cut_bytes)
                self.assertNotIn("[RED", cut_bytes)

    def test_redact_text_integration_smoke_and_preservation(self) -> None:
        s_a = "SEC_ALPHA_9182"
        s_b = "SEC_BRAVO_7364"
        s_c = "SEC_CHARLIE_5546"
        auth = "Author" + "ization"
        p_auth = "Proxy-" + auth
        bearer = "Bear" + "er"
        basic = "Bas" + "ic"
        priv_lbl = _j("PRI", "VATE KEY")
        jwt_val = _j(
            "eyJhbGciOiJIUzI1NiJ9",
            ".",
            "eyJzdWIiOiIxMjM0NTY3ODkwIn0",
            ".",
            "abcdef1234567890",
        )

        probes: list[tuple[str, str, tuple[str, ...]]] = [
            ("pem_rsa", _pem_block("RSA " + priv_lbl, s_a * 3), (s_a,)),
            ("pem_openssh", _pem_block("OPENSSH " + priv_lbl, s_c * 3), (s_c,)),
            ("jwt", jwt_val, ("eyJhbG", "eyJzdW", "abcdef1234567890")),
            ("sk_proj", _j("sk-", "proj-", "1234567890abcdef"), ("1234567890abcdef",)),
            (
                "ghp",
                _j("ghp", "_", "a1b2c3d4e5f6g7h8i9j0k1"),
                ("a1b2c3d4e5f6g7h8i9j0k1",),
            ),
            (
                "github_pat",
                _j("github_", "pat_", "a1b2c3d4e5f6g7h8i9j0k1"),
                ("a1b2c3d4e5f6g7h8i9j0k1",),
            ),
            ("xoxb", _j("xox", "b-", "1234567890-abcdef"), ("1234567890-abcdef",)),
            (
                "aiza",
                _j("AI", "za", "0123456789abcdefghijk"),
                ("0123456789abcdefghijk",),
            ),
            ("ak_prefix", _j("AK", "IA", "0123456789ABCDEF"), ("0123456789ABCDEF",)),
            (
                "ops_prefix",
                _j("ops", "_", "0123456789abcdefghijk"),
                ("0123456789abcdefghijk",),
            ),
            (
                "tskey_prefix",
                _j("tskey", "-", "auth-0123456789abcdef"),
                ("0123456789abcdef",),
            ),
            (
                "bearer",
                _j(bearer, " ", "tok_0123456789abcdef"),
                ("tok_0123456789abcdef",),
            ),
            (
                "env_kv",
                _j("PASS", "WORD=", s_a, " API_", "KEY='", s_b, " space'"),
                (s_a, s_b),
            ),
            (
                "cli_flags",
                _j("cmd --pass", "word ", s_a, " --api-key ", s_c),
                (s_a, s_c),
            ),
            (
                "url_creds",
                _cred_url("https", "alice", s_a, "example.test", "/p"),
                ("alice", s_a),
            ),
            (
                "query_frag",
                _url(
                    "https",
                    "example.test",
                    _j("/cb?token=", s_a, "&page=2#access_token=", s_b),
                ),
                (s_a, s_b),
            ),
            (
                "auth_headers",
                _j(
                    _auth_hdr(auth, _j(bearer, " ", s_a)),
                    "\n",
                    _auth_hdr(p_auth, _j(basic, " ", s_b)),
                ),
                (s_a, s_b),
            ),
            (
                "ansi_wrapped",
                _j("\x1b[31m", bearer, " ", s_a, "\x1b[0m\x1b]0;t\x07\u202e"),
                (s_a, "\x1b", "\u202e"),
            ),
        ]
        for name, text, forbidden in probes:
            with self.subTest(probe=name):
                redacted, count = jev.redact_text(text)
                self.assertGreaterEqual(
                    count, 1, f"{name} did not redact: {redacted!r}"
                )
                for needle in forbidden:
                    self.assertNotIn(
                        needle, redacted, f"{name} leaked {needle!r} in {redacted!r}"
                    )
                redacted2, count2 = jev.redact_text(redacted)
                self.assertEqual(redacted2, redacted)
                self.assertEqual(count2, 0)

        # Benign preservation probes.
        for item in (
            "[::1]:8080/@alice/repo",
            "intranet:8080/@alice/repo",
            "@alice/repo",
            "Unauthorized: bad",
            "#section-2",
            "?page=2&sort=asc",
            _url("https", "example.com", "/@alice/repo?page=2&sort=asc#section-2"),
        ):
            with self.subTest(preserve=item):
                out, count = jev.redact_text(item)
                self.assertEqual(out, item)
                self.assertEqual(count, 0)

    def test_isolated_fallback_sanitizer_and_linear_bounds(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            copied_script = pathlib.Path(td) / "standalone" / "sudo_ask_jev.py"
            copied_script.parent.mkdir(parents=True)
            shutil.copy2(JEV_PATH, copied_script)

            iso = _load_isolated_jev(copied_script, "sudo_ask_jev_isolated_fallback")
            self.assertIs(
                iso._shared_sanitize_diagnostic, iso._fallback_sanitize_diagnostic
            )

            class _HostileStr:
                def __str__(self) -> str:
                    raise RuntimeError("boom")

            self.assertEqual(iso.sanitize_diagnostic(None), "")
            self.assertEqual(iso.sanitize_diagnostic(_HostileStr()), "<unprintable>")
            self.assertEqual(iso.sanitize_diagnostic(b"hello\nworld"), "hello world")
            self.assertEqual(iso.sanitize_diagnostic(bytearray(b"a\x00b")), "ab")
            self.assertEqual(iso.sanitize_diagnostic(memoryview(b"c\x1b[31md")), "cd")
            self.assertEqual(iso.sanitize_diagnostic("hello", max_len=0), "")
            self.assertEqual(iso.sanitize_diagnostic("hello", max_bytes=0), "")
            bad_bool: Any = True
            with self.assertRaises(TypeError):
                iso.sanitize_diagnostic("hello", max_len=bad_bool)
            with self.assertRaises(TypeError):
                iso.sanitize_diagnostic("hello", max_bytes=bad_bool)

            sec_val = _j("demo", "val", "0000")
            gh_tok = _j("gh", "p_", "0" * 24)
            sk_tok = _j("sk", "-", "a" * 24)
            ops_tok = _j("ops", "_", "0123456789abcdefghijk")
            ts_tok = _j("tskey", "-", "auth-0123456789abcdef")
            user_pw = _j("alice", ":", sec_val)
            cli_short_u = _j("cur", "l ", "-", "u ", user_pw, " https://example.com")
            cli_long_user = _j("--", "us", "er ", user_pw)
            cli_eq_user = _j("--", "us", "er=", '"', user_pw, '"')
            cli_tok = _j("tool ", "--", "tok", "en ", sec_val)
            cli_tok_eq = _j("tool ", "--", "tok", "en=", "'", sec_val, "'")
            cli_pw = _j("tool ", "--", "pass", "word ", sec_val)
            cli_pw_esc = _j("tool ", "--", "pass", "word ", '\\"', sec_val, '\\"')
            pem_sample = _pem_block(_j("RSA PRI", "VATE KEY"), sec_val * 3)

            cases = [
                (_j("Bea", "rer ", '"', sec_val, '"'), sec_val),
                (_j("Bea", "rer ", "'", sec_val, "'"), sec_val),
                (_j("Bea", "rer ", '\\"', sec_val, '\\"'), sec_val),
                (_j("Bea", "rer ", '"', sec_val), sec_val),
                (_j("Bea", "rer ", "'", sec_val), sec_val),
                (_j("Bea", "rer ", '\\"', sec_val), sec_val),
                (_j("Bea", "rer\n  ", sec_val), sec_val),
                (_j("Bea", "rer\r\n\t", sec_val), sec_val),
                (_j("tok", "en=", '"', sec_val, '"'), sec_val),
                (_j("tok", "en=", "'", sec_val, "'"), sec_val),
                (_j("tok", "en=", '"', sec_val), sec_val),
                (_j("tok", "en=", "'", sec_val), sec_val),
                (_j("tok", "en=\n  ", sec_val), sec_val),
                (_j("tok", "en:\r\n\t", sec_val), sec_val),
                (_j('{\\"', "tok", "en", '\\": \\"', sec_val, '\\"}'), sec_val),
                (_j('{\\"', "tok", "en", '\\": \\"', sec_val), sec_val),
                (_j('{"', "api_key", '": "', sec_val, '"}'), sec_val),
                (_j("https://", "alice:", sec_val, "@example.com/path"), sec_val),
                (cli_short_u, sec_val),
                (cli_long_user, sec_val),
                (cli_eq_user, sec_val),
                (cli_tok, sec_val),
                (cli_tok_eq, sec_val),
                (cli_pw, sec_val),
                (cli_pw_esc, sec_val),
                (_j("\x1b[31m", gh_tok, "\x1b[0m"), gh_tok),
                (_j("\x1bP1$q\x1b\\", sk_tok), sk_tok),
                (ops_tok, ops_tok),
                (ts_tok, ts_tok),
                (pem_sample, sec_val),
            ]
            for raw, needle in cases:
                cleaned = iso.sanitize_diagnostic(raw)
                self.assertNotIn(
                    needle, cleaned, f"fallback leaked {needle!r} in {cleaned!r}"
                )
                self.assertIn("[REDACTED]", cleaned)
                self.assertEqual(iso.sanitize_diagnostic(cleaned), cleaned)

            # single_line=False preserves newlines and unicode control stripping uses unicodedata.
            for raw in (_j("Bea", "rer\n  ", sec_val), _j("tok", "en=\n  ", sec_val)):
                ml1 = iso.sanitize_diagnostic(raw, single_line=False)
                self.assertNotIn(sec_val, ml1)
                self.assertIn("\n", ml1)
                self.assertEqual(iso.sanitize_diagnostic(ml1, single_line=False), ml1)
            self.assertEqual(
                iso.sanitize_diagnostic("a\u202eb\u2028c\ud800d", single_line=False),
                "ab\ncd",
            )

            # Benign CLI/URL preservation.
            self.assertIn("alice:[REDACTED]", iso.sanitize_diagnostic(cli_short_u))
            self.assertIn("alice:[REDACTED]", iso.sanitize_diagnostic(cli_long_user))
            self.assertIn('"alice:[REDACTED]"', iso.sanitize_diagnostic(cli_eq_user))
            self.assertEqual(
                iso.sanitize_diagnostic("https://example.com/@alice/post"),
                "https://example.com/@alice/post",
            )
            self.assertEqual(
                iso.sanitize_diagnostic("python -u script.py"), "python -u script.py"
            )
            self.assertEqual(iso.sanitize_diagnostic("adb --user 0"), "adb --user 0")
            self.assertEqual(
                iso.sanitize_diagnostic("cmd -U alice:pw"), "cmd -U alice:pw"
            )
            empty_pw_cmd = _j("cur", "l ", "-", "u alice: https://example.com")
            self.assertEqual(iso.sanitize_diagnostic(empty_pw_cmd), empty_pw_cmd)

            # Atomic [REDACTED] truncation (max_len and max_bytes) and ops_/tskey- before cut.
            trunc_len = iso.sanitize_diagnostic("hello " + gh_tok, max_len=13)
            self.assertEqual(trunc_len, "hello ...")
            trunc_bytes = iso.sanitize_diagnostic("é " + ts_tok, max_bytes=10)
            self.assertLessEqual(len(trunc_bytes.encode("utf-8")), 10)
            self.assertNotIn("tskey-", trunc_bytes)
            self.assertNotIn("[RED", trunc_bytes)
            trunc_ops = iso.sanitize_diagnostic("x" * 16 + " " + ops_tok, max_len=24)
            self.assertLessEqual(len(trunc_ops), 24)
            self.assertNotIn("ops_", trunc_ops)
            self.assertNotIn("[RED", trunc_ops)

            # O(N) timing bounds on 50k adversarial inputs in standalone fallback.
            for payload in (
                "a" * 50_000 + "://x",
                "https://" * 4_000 + "@",
                "Bearer " + "x" * 50_000,
                "Bearer" + "\n" * 50_000,
                "token=" + "\n" * 50_000,
                _j("-", "u ") * 20_000,
                _j("--", "us", "er ") * 20_000,
                _j("--", "tok", "en ") + "x" * 50_000,
                _j("--", "pass", "word=") + "x" * 50_000,
                "\x1bP" * 10_000,
                _j("-----BEG", "IN ") * 5950,
                _j("-----BEG", "IN ", "PRI", "VATE KEY-----\n") * 1800,
                "ops_" + "-" * 50_000,
                "tskey-" + "-" * 50_000,
            ):
                t0 = time.perf_counter()
                out = iso.sanitize_diagnostic(payload, max_len=128)
                self.assertLess(time.perf_counter() - t0, 0.25)
                self.assertLessEqual(len(out), 128)


class SelectorSetupCleanupTests(unittest.TestCase):
    def test_reaps_group_after_leader_exits(self):
        proc = mock.Mock()
        proc.pid = 2**28
        proc.poll.return_value = 0
        with mock.patch.object(jev.os, "killpg") as killpg:
            jev._kill_and_reap_group(proc)
        self.assertEqual(
            killpg.call_args_list,
            [
                mock.call(proc.pid, jev.signal.SIGTERM),
                mock.call(proc.pid, jev.signal.SIGKILL),
            ],
        )

    def test_selector_failure_reaps_group_and_closes_pipes(self):
        proc = mock.Mock()
        with (
            mock.patch.object(jev.subprocess, "Popen", return_value=proc),
            mock.patch.object(jev.selectors, "DefaultSelector", side_effect=OSError),
            mock.patch.object(jev, "_kill_and_reap_group") as reap,
            self.assertRaises(OSError),
        ):
            jev._run_bounded_subprocess(["/bin/true"], input_bytes=b"", timeout_s=1)
        reap.assert_called_once_with(proc)
        proc.stdin.close.assert_called_once()
        proc.stdout.close.assert_called_once()
        proc.stderr.close.assert_called_once()


if __name__ == "__main__":
    unittest.main()
