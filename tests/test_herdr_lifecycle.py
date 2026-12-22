from __future__ import annotations

import importlib.util
import io
import os
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

SCRIPT = Path(__file__).resolve().parents[1] / "bin" / "herdr_lifecycle.py"
SPEC = importlib.util.spec_from_file_location("herdr_lifecycle", SCRIPT)
if SPEC is None or SPEC.loader is None:
    raise RuntimeError(f"Could not load module spec for {SCRIPT}")
hl = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = hl
SPEC.loader.exec_module(hl)


def _herdr_env(**overrides: str) -> dict[str, str]:
    env = {
        "HERDR_ENV": "1",
        "HERDR_PANE_ID": "pane-42",
        "HERDR_BIN_PATH": "herdr",
        "HERDR_REPORTER_MODE": "balanced",
        "HERDR_REPORTER_DEBUG": "0",
    }
    env.update(overrides)
    return env


class HelperTests(unittest.TestCase):
    def test_clean_message_strips_control_chars_and_nul(self) -> None:
        self.assertIsNone(hl._clean_message(None))
        self.assertIsNone(hl._clean_message(""))
        self.assertIsNone(hl._clean_message("   "))
        self.assertIsNone(hl._clean_message("\x00\n\r\t\x1b\x7f"))
        self.assertEqual(hl._clean_message("  hello\x00world\nline2\x1f!  "), "hello world line2 !")

    def test_valid_token_checks(self) -> None:
        self.assertEqual(hl._valid_token("  pane-1  "), "pane-1")
        self.assertIsNone(hl._valid_token(None))
        self.assertIsNone(hl._valid_token(""))
        self.assertIsNone(hl._valid_token("   "))
        self.assertIsNone(hl._valid_token("-flag"))
        self.assertEqual(hl._valid_token("-flag", allow_leading_dash=True), "-flag")
        self.assertIsNone(hl._valid_token("bad\ntoken"))
        self.assertIsNone(hl._valid_token("bad\x00token"))
        self.assertIsNone(hl._valid_token("bad\x7ftoken"))
        self.assertIsNone(hl._valid_token(123))  # type: ignore[arg-type]


class InitValidationTests(unittest.TestCase):
    def test_mode_normalization_and_fallback(self) -> None:
        cases = [
            ("  POSITIVE  ", "positive"),
            ("Quiet", "quiet"),
            ("BALANCED", "balanced"),
            ("", "balanced"),
            ("   ", "balanced"),
            ("unknown-mode", "balanced"),
        ]
        for raw_mode, expected in cases:
            with self.subTest(raw_mode=raw_mode):
                with mock.patch.dict(os.environ, _herdr_env(HERDR_REPORTER_MODE=raw_mode), clear=True):
                    reporter = hl.HerdrLifecycleReporter()
                self.assertEqual(reporter.mode, expected)

    def test_mode_unset_defaults_to_balanced(self) -> None:
        env = _herdr_env()
        del env["HERDR_REPORTER_MODE"]
        with mock.patch.dict(os.environ, env, clear=True):
            reporter = hl.HerdrLifecycleReporter()
        self.assertEqual(reporter.mode, "balanced")

    def test_invalid_pane_id_disables_in_herdr(self) -> None:
        bad_ids = ["", "   ", "pane\n1", "pane\x001", "pane\x1b1", "pane\x7f", "-pane"]
        for bad_id in bad_ids:
            with self.subTest(bad_id=bad_id):
                env = _herdr_env(HERDR_PANE_ID=bad_id)
                with mock.patch.object(hl.os, "getenv", side_effect=env.get):
                    reporter = hl.HerdrLifecycleReporter()
                self.assertIsNone(reporter.pane_id)
                self.assertFalse(reporter.in_herdr)

    def test_valid_pane_id_trimmed_and_enabled(self) -> None:
        with mock.patch.dict(os.environ, _herdr_env(HERDR_PANE_ID="  pane-7  "), clear=True):
            reporter = hl.HerdrLifecycleReporter()
        self.assertEqual(reporter.pane_id, "pane-7")
        self.assertTrue(reporter.in_herdr)

    def test_invalid_bin_path_falls_back_to_herdr(self) -> None:
        bad_bins = ["", "   ", "/bin/herdr\n", "/bin/herdr\x00", "-herdr", "herdr\x7f"]
        for bad_bin in bad_bins:
            with self.subTest(bad_bin=bad_bin):
                env = _herdr_env(HERDR_BIN_PATH=bad_bin)
                with mock.patch.object(hl.os, "getenv", side_effect=env.get):
                    reporter = hl.HerdrLifecycleReporter()
                self.assertEqual(reporter.bin_path, "herdr")

    def test_valid_bin_path_preserved(self) -> None:
        with mock.patch.dict(os.environ, _herdr_env(HERDR_BIN_PATH="  /opt/bin/herdr  "), clear=True):
            reporter = hl.HerdrLifecycleReporter()
        self.assertEqual(reporter.bin_path, "/opt/bin/herdr")

    def test_invalid_source_and_agent_fall_back_to_defaults(self) -> None:
        with mock.patch.dict(os.environ, _herdr_env(), clear=True):
            reporter = hl.HerdrLifecycleReporter(source="--bad", agent="bad\nagent")
        self.assertEqual(reporter.source, "hermes:lifecycle")
        self.assertEqual(reporter.agent, "hermes")


class ModeAndSeqTests(unittest.TestCase):
    def _run_ok(self) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(args=["herdr"], returncode=0, stdout="", stderr="")

    def _seq_values(self, run_mock: mock.MagicMock) -> list[str]:
        seqs = []
        for call in run_mock.call_args_list:
            cmd = call.args[0]
            seqs.append(cmd[cmd.index("--seq") + 1])
        return seqs

    def test_quiet_mode_dedups_and_monotonic_seq(self) -> None:
        with mock.patch.dict(os.environ, _herdr_env(HERDR_REPORTER_MODE="quiet"), clear=True):
            reporter = hl.HerdrLifecycleReporter()
        with mock.patch.object(hl.subprocess, "run", return_value=self._run_ok()) as run_mock:
            self.assertTrue(reporter.working())
            self.assertTrue(reporter.working("duplicate"))
            self.assertTrue(reporter.idle())
            self.assertTrue(reporter.idle())
            self.assertTrue(reporter.release())
            self.assertTrue(reporter.idle())
        self.assertEqual(self._seq_values(run_mock), ["1", "2", "3", "4"])

    def test_balanced_mode_dedups_and_monotonic_seq(self) -> None:
        with mock.patch.dict(os.environ, _herdr_env(HERDR_REPORTER_MODE="balanced"), clear=True):
            reporter = hl.HerdrLifecycleReporter()
        with mock.patch.object(hl.subprocess, "run", return_value=self._run_ok()) as run_mock:
            self.assertTrue(reporter.working("start"))
            self.assertTrue(reporter.working("still working"))
            self.assertTrue(reporter.blocked("approval"))
            self.assertTrue(reporter.blocked("still blocked"))
            self.assertTrue(reporter.release())
            self.assertTrue(reporter.working("resumed"))
        self.assertEqual(self._seq_values(run_mock), ["1", "2", "3", "4"])

    def test_positive_mode_reports_every_call_with_monotonic_seq(self) -> None:
        with mock.patch.dict(os.environ, _herdr_env(HERDR_REPORTER_MODE="positive"), clear=True):
            reporter = hl.HerdrLifecycleReporter()
        with mock.patch.object(hl.subprocess, "run", return_value=self._run_ok()) as run_mock:
            self.assertTrue(reporter.working())
            self.assertTrue(reporter.working())
            self.assertTrue(reporter.idle())
            self.assertTrue(reporter.release())
        self.assertEqual(self._seq_values(run_mock), ["1", "2", "3", "4"])


class SubprocessGuardTests(unittest.TestCase):
    def _reporter(self, **overrides: str) -> hl.HerdrLifecycleReporter:
        with mock.patch.dict(os.environ, _herdr_env(**overrides), clear=True):
            return hl.HerdrLifecycleReporter()

    def test_run_cli_and_release_subprocess_kwargs(self) -> None:
        reporter = self._reporter()
        ok_proc = subprocess.CompletedProcess(args=["herdr"], returncode=0, stdout="", stderr="")
        with mock.patch.object(hl.subprocess, "run", return_value=ok_proc) as run_mock:
            self.assertTrue(reporter._run_cli("working", "build\x00now\nok"))
            self.assertTrue(reporter.release())

        self.assertEqual(run_mock.call_count, 2)
        first_cmd, first_kwargs = run_mock.call_args_list[0].args[0], run_mock.call_args_list[0].kwargs
        self.assertEqual(first_cmd[-1], "--message=build now ok")
        self.assertNotIn("--message", first_cmd)
        self.assertEqual(first_kwargs["encoding"], "utf-8")
        self.assertEqual(first_kwargs["errors"], "replace")
        self.assertEqual(first_kwargs["timeout"], 5.0)
        self.assertIs(first_kwargs["check"], False)
        self.assertIs(first_kwargs["capture_output"], True)
        self.assertIs(first_kwargs["text"], True)

        second_cmd, second_kwargs = run_mock.call_args_list[1].args[0], run_mock.call_args_list[1].kwargs
        self.assertEqual(second_cmd[:4], ["herdr", "pane", "release-agent", "pane-42"])
        self.assertEqual(second_kwargs["encoding"], "utf-8")
        self.assertEqual(second_kwargs["errors"], "replace")
        self.assertEqual(second_kwargs["timeout"], 5.0)
        self.assertIs(second_kwargs["check"], False)

    def test_leading_dash_message_uses_equals_form(self) -> None:
        reporter = self._reporter()
        ok_proc = subprocess.CompletedProcess(args=["herdr"], returncode=0, stdout="", stderr="")
        for msg in ("-x", "--bad"):
            with self.subTest(msg=msg):
                with mock.patch.object(hl.subprocess, "run", return_value=ok_proc) as run_mock:
                    self.assertTrue(reporter._run_cli("working", msg))
                cmd = run_mock.call_args.args[0]
                self.assertEqual(cmd[-3:], ["--seq", str(reporter.last_seq), f"--message={msg}"])
                self.assertNotIn("--message", cmd)

    def test_empty_or_control_only_message_omitted(self) -> None:
        reporter = self._reporter()
        ok_proc = subprocess.CompletedProcess(args=["herdr"], returncode=0, stdout="", stderr="")
        with mock.patch.object(hl.subprocess, "run", return_value=ok_proc) as run_mock:
            self.assertTrue(reporter._run_cli("working", "\x00\n\t  \x7f"))
        cmd = run_mock.call_args.args[0]
        self.assertFalse(any(arg == "--message" or arg.startswith("--message=") for arg in cmd))

    def test_invalid_state_returns_false_without_subprocess(self) -> None:
        for in_herdr_env in ("1", "0"):
            with self.subTest(HERDR_ENV=in_herdr_env):
                reporter = self._reporter(HERDR_ENV=in_herdr_env)
                with mock.patch.object(hl.subprocess, "run") as run_mock:
                    self.assertFalse(reporter._run_cli("invalid"))
                run_mock.assert_not_called()

    def test_run_cli_and_release_handle_exceptions_and_stderr_none(self) -> None:
        reporter = self._reporter(HERDR_REPORTER_DEBUG="1")
        exceptions: list[BaseException] = [
            subprocess.TimeoutExpired(cmd=["herdr"], timeout=5.0),
            FileNotFoundError("herdr not found"),
            ValueError("embedded null byte"),
        ]
        for exc in exceptions:
            with self.subTest(exc=type(exc).__name__):
                stderr_buf = io.StringIO()
                patch_run = mock.patch.object(hl.subprocess, "run", side_effect=exc)
                patch_err = mock.patch.object(sys, "stderr", stderr_buf)
                with patch_run, patch_err:
                    self.assertFalse(reporter._run_cli("working"))
                    self.assertFalse(reporter.release())
                self.assertIn("CLI exception:", stderr_buf.getvalue())
                self.assertIn("Release exception:", stderr_buf.getvalue())

        fail_proc = subprocess.CompletedProcess(args=["herdr"], returncode=2, stdout="", stderr=None)
        stderr_buf = io.StringIO()
        patch_run = mock.patch.object(hl.subprocess, "run", return_value=fail_proc)
        patch_err = mock.patch.object(sys, "stderr", stderr_buf)
        with patch_run, patch_err:
            self.assertFalse(reporter._run_cli("idle"))
            self.assertFalse(reporter.release())
        self.assertIn("CLI failed:", stderr_buf.getvalue())
        self.assertIn("Release failed:", stderr_buf.getvalue())

    def test_empty_pane_id_attribute_prevents_subprocess(self) -> None:
        reporter = self._reporter()
        reporter.pane_id = ""
        with mock.patch.object(hl.subprocess, "run") as run_mock:
            self.assertTrue(reporter._run_cli("working"))
            self.assertTrue(reporter.release())
        run_mock.assert_not_called()


class MainCliTests(unittest.TestCase):
    def test_main_returns_zero_on_success(self) -> None:
        ok_proc = subprocess.CompletedProcess(args=["herdr"], returncode=0, stdout="", stderr="")
        patch_env = mock.patch.dict(os.environ, _herdr_env(), clear=True)
        patch_run = mock.patch.object(hl.subprocess, "run", return_value=ok_proc)
        with patch_env, patch_run:
            self.assertEqual(hl.main(["working", "--message", "hi"]), 0)
            self.assertEqual(hl.main(["release"]), 0)

    def test_main_returns_one_on_failure(self) -> None:
        fail_proc = subprocess.CompletedProcess(args=["herdr"], returncode=1, stdout="", stderr="err")
        patch_env = mock.patch.dict(os.environ, _herdr_env(), clear=True)
        patch_run = mock.patch.object(hl.subprocess, "run", return_value=fail_proc)
        with patch_env, patch_run:
            self.assertEqual(hl.main(["blocked", "--message", "wait"]), 1)
            self.assertEqual(hl.main(["release"]), 1)

    def test_main_returns_130_on_keyboard_interrupt(self) -> None:
        patch_env = mock.patch.dict(os.environ, _herdr_env(), clear=True)
        patch_work = mock.patch.object(
            hl.HerdrLifecycleReporter, "working", side_effect=KeyboardInterrupt
        )
        with patch_env, patch_work:
            self.assertEqual(hl.main(["working"]), 130)


if __name__ == "__main__":
    unittest.main()
