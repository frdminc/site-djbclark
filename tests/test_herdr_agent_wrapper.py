from __future__ import annotations

import contextlib
import importlib.util
import io
import os
import subprocess
import sys
import threading
import unittest
from pathlib import Path
from unittest import mock

SCRIPT = Path(__file__).resolve().parents[1] / "bin" / "herdr_agent_wrapper.py"
SPEC = importlib.util.spec_from_file_location("herdr_agent_wrapper", SCRIPT)
assert SPEC and SPEC.loader
wrapper = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = wrapper
SPEC.loader.exec_module(wrapper)


class LooksBlockedTests(unittest.TestCase):
    def test_matches_aider_yes_no_prompt(self) -> None:
        # Real prompt observed live from aider 0.86.2, 2026-07-29.
        text = "Add .aider* to .gitignore (recommended)? (Y)es/(N)o [Yes]: "
        self.assertTrue(wrapper._looks_blocked(text))

    def test_matches_aider_three_way_prompt(self) -> None:
        text = "Open documentation url for more info? (Y)es/(N)o/(D)on't ask again [Yes]: "
        self.assertTrue(wrapper._looks_blocked(text))

    def test_ignores_ordinary_streaming_output(self) -> None:
        text = "agent is ready\n> Enter to send · Ctrl+J newline"
        self.assertFalse(wrapper._looks_blocked(text))

    def test_ignores_ordinary_aider_prompt(self) -> None:
        text = "Aider v0.86.2\nMain model: openrouter/anthropic/claude-sonnet-4\n>"
        self.assertFalse(wrapper._looks_blocked(text))


class ClassifyNextStateTests(unittest.TestCase):
    def test_changed_content_is_working(self) -> None:
        state, stable = wrapper.classify_next_state("new output", "old output", 0, "idle")
        self.assertEqual(state, "working")
        self.assertEqual(stable, 0)

    def test_first_unchanged_poll_does_not_flip_to_idle(self) -> None:
        state, stable = wrapper.classify_next_state("same", "same", 0, "working")
        self.assertEqual(state, "working")
        self.assertEqual(stable, 1)

    def test_second_consecutive_unchanged_poll_flips_to_idle(self) -> None:
        state, stable = wrapper.classify_next_state("same", "same", 1, "working")
        self.assertEqual(state, "idle")
        self.assertEqual(stable, 2)

    def test_blocked_pattern_wins_even_if_content_unchanged(self) -> None:
        text = "Run this command? (Y)es/(N)o"
        state, stable = wrapper.classify_next_state(text, text, 3, "idle")
        self.assertEqual(state, "blocked")
        self.assertEqual(stable, 0)


class ParsePollIntervalTests(unittest.TestCase):
    def test_invalid_values_fall_back_to_default(self) -> None:
        bad_values = [
            "",
            "abc",
            "nan",
            "inf",
            "-inf",
            "-1",
            "0",
            "1e500",
            "1e308",
            "86400.1",
            True,
            False,
            None,
            10**500,
            [],
        ]
        for raw in bad_values:
            with self.subTest(raw=raw):
                self.assertEqual(wrapper._parse_poll_interval(raw, 2.0), 2.0)

    def test_valid_values_parse(self) -> None:
        self.assertEqual(wrapper._parse_poll_interval("0.25", 2.0), 0.25)
        self.assertEqual(wrapper._parse_poll_interval(1, 2.0), 1.0)
        self.assertEqual(wrapper._parse_poll_interval(0.5, 2.0), 0.5)
        self.assertEqual(wrapper._parse_poll_interval("86400.0", 2.0), 86_400.0)

    def test_bad_env_does_not_crash_import(self) -> None:
        mod_name = "herdr_agent_wrapper_bad_env"
        spec = importlib.util.spec_from_file_location(mod_name, SCRIPT)
        assert spec and spec.loader
        mod = importlib.util.module_from_spec(spec)
        with mock.patch.dict(os.environ, {"HERDR_AGENT_POLL_INTERVAL": "nan"}):
            sys.modules[mod_name] = mod
            try:
                spec.loader.exec_module(mod)
                self.assertEqual(mod.POLL_INTERVAL_SECONDS, 2.0)
            finally:
                sys.modules.pop(mod_name, None)


class InHerdrPaneTests(unittest.TestCase):
    def _check_env(self, env: dict[str, str], herdr_bin: str | None = "herdr") -> tuple[str, str] | None:
        with mock.patch.dict(os.environ, env, clear=True):
            with mock.patch.object(wrapper, "_herdr_bin", return_value=herdr_bin):
                return wrapper._in_herdr_pane()

    def test_accepts_valid_context(self) -> None:
        env = {"HERDR_ENV": "1", "HERDR_PANE_ID": "pane1", "HERDR_SOCKET_PATH": "herdr.sock"}
        self.assertEqual(self._check_env(env, "herdr-bin"), ("pane1", "herdr-bin"))

    def test_rejects_bad_pane_id(self) -> None:
        for bad_pane in ("", "-p1", "--flag", "pane 1", "pane\t1", "pane\n1", "pane\x7f1"):
            with self.subTest(pane_id=bad_pane):
                env = {"HERDR_ENV": "1", "HERDR_PANE_ID": bad_pane, "HERDR_SOCKET_PATH": "herdr.sock"}
                self.assertIsNone(self._check_env(env))

    def test_rejects_bad_socket_path(self) -> None:
        for bad_socket in ("", "   ", "sock\npath", "sock\x01path", "sock\x7fpath"):
            with self.subTest(socket_path=bad_socket):
                env = {"HERDR_ENV": "1", "HERDR_PANE_ID": "pane1", "HERDR_SOCKET_PATH": bad_socket}
                self.assertIsNone(self._check_env(env))
        env = {"HERDR_ENV": "1", "HERDR_PANE_ID": "pane1", "HERDR_SOCKET_PATH": "sock\x00path"}
        with mock.patch.object(wrapper.os, "environ", env):
            with mock.patch.object(wrapper, "_herdr_bin", return_value="herdr"):
                self.assertIsNone(wrapper._in_herdr_pane())

    def test_rejects_empty_herdr_bin(self) -> None:
        env = {"HERDR_ENV": "1", "HERDR_PANE_ID": "pane1", "HERDR_SOCKET_PATH": "herdr.sock"}
        self.assertIsNone(self._check_env(env, ""))
        self.assertIsNone(self._check_env(env, None))


class ReportAndReleaseTests(unittest.TestCase):
    def setUp(self) -> None:
        self._orig_last_seq = wrapper._LAST_SEQ

    def tearDown(self) -> None:
        with wrapper._SEQ_LOCK:
            wrapper._LAST_SEQ = self._orig_last_seq

    def test_next_seq_is_strictly_monotonic(self) -> None:
        with wrapper._SEQ_LOCK:
            wrapper._LAST_SEQ = 0
        with mock.patch.object(wrapper.time, "time_ns", side_effect=[1000, 1000, 900, 1005]):
            vals = [int(wrapper._next_seq()) for _ in range(4)]
        self.assertEqual(vals, [1000, 1001, 1002, 1005])

    def test_report_agent_uses_single_token_message_and_sanitizes(self) -> None:
        with mock.patch.object(wrapper.subprocess, "run") as run_mock:
            wrapper._report_agent("herdr", "p1", "site:aider", "aider", "working", "-x")
        self.assertEqual(run_mock.call_count, 1)
        cmd, kwargs = run_mock.call_args.args[0], run_mock.call_args.kwargs
        self.assertIn("--message=-x", cmd)
        self.assertNotIn("--message", cmd)
        self.assertEqual(kwargs["stdin"], subprocess.DEVNULL)
        self.assertTrue(kwargs["capture_output"])
        self.assertEqual(kwargs["encoding"], "utf-8")
        self.assertEqual(kwargs["errors"], "replace")
        self.assertEqual(kwargs["timeout"], 3)
        self.assertIs(kwargs["check"], False)

    def test_report_agent_strips_control_chars_and_truncates_message(self) -> None:
        dirty = "hello\n\t\x00world\x7f" + ("a" * 220)
        with mock.patch.object(wrapper.subprocess, "run") as run_mock:
            wrapper._report_agent("herdr", "p1", "site:aider", "aider", "idle", dirty)
        cmd = run_mock.call_args.args[0]
        msg_arg = [part for part in cmd if part.startswith("--message=")][0]
        payload = msg_arg[len("--message=") :]
        self.assertTrue(payload.startswith("hello world "))
        self.assertLessEqual(len(payload), 200)
        self.assertFalse(any(ord(c) < 32 or ord(c) == 127 for c in payload))

    def test_report_agent_omits_blank_or_non_string_message(self) -> None:
        for msg in (None, "", "   \n\t\x00  ", 123):
            with self.subTest(msg=msg):
                with mock.patch.object(wrapper.subprocess, "run") as run_mock:
                    wrapper._report_agent("herdr", "p1", "site:aider", "aider", "idle", msg)  # type: ignore[arg-type]
                cmd = run_mock.call_args.args[0]
                self.assertFalse(any(part.startswith("--message") for part in cmd))

    def test_report_agent_rejects_invalid_arguments(self) -> None:
        cases = [
            ("-p1", "site:aider", "aider", "working"),
            ("p 1", "site:aider", "aider", "working"),
            ("p1", "-source", "aider", "working"),
            ("p1", "site:aider", "-aider", "working"),
            ("p1", "site:aider", "aider\n", "working"),
            ("p1", "site:aider", "aider", "paused"),
            ("p1", "site:aider", "aider", ""),
        ]
        for pane_id, source, agent, state in cases:
            with self.subTest(pane_id=pane_id, source=source, agent=agent, state=state):
                with mock.patch.object(wrapper.subprocess, "run") as run_mock:
                    wrapper._report_agent("herdr", pane_id, source, agent, state)
                run_mock.assert_not_called()

    def test_report_and_release_swallow_subprocess_errors(self) -> None:
        for exc in (OSError("boom"), ValueError("bad"), subprocess.SubprocessError("sub")):
            with self.subTest(exc=type(exc).__name__):
                with mock.patch.object(wrapper.subprocess, "run", side_effect=exc):
                    wrapper._report_agent("herdr", "p1", "site:aider", "aider", "working")
                    wrapper._release_agent("herdr", "p1", "site:aider", "aider")

    def test_release_agent_rejects_invalid_tokens_and_uses_monotonic_seq(self) -> None:
        with mock.patch.object(wrapper.subprocess, "run") as run_mock:
            wrapper._release_agent("herdr", "-p1", "site:aider", "aider")
            wrapper._release_agent("herdr", "p1", "site: aider", "aider")
            wrapper._release_agent("herdr", "p1", "site:aider", "aider\x7f")
        run_mock.assert_not_called()

        with wrapper._SEQ_LOCK:
            wrapper._LAST_SEQ = 0
        with mock.patch.object(wrapper.time, "time_ns", side_effect=[5000, 5000]):
            with mock.patch.object(wrapper.subprocess, "run") as run_mock:
                wrapper._report_agent("herdr", "p1", "site:aider", "aider", "working")
                wrapper._release_agent("herdr", "p1", "site:aider", "aider")
        report_cmd = run_mock.call_args_list[0].args[0]
        release_cmd = run_mock.call_args_list[1].args[0]
        report_seq = int(report_cmd[report_cmd.index("--seq") + 1])
        release_seq = int(release_cmd[release_cmd.index("--seq") + 1])
        self.assertGreater(release_seq, report_seq)


class ReadPaneTests(unittest.TestCase):
    def test_read_pane_passes_safe_kwargs_and_returns_stdout(self) -> None:
        completed = subprocess.CompletedProcess(["herdr"], 0, stdout="ok output", stderr="")
        with mock.patch.object(wrapper.subprocess, "run", return_value=completed) as run_mock:
            self.assertEqual(wrapper._read_pane("herdr", "p1"), "ok output")
        kwargs = run_mock.call_args.kwargs
        self.assertEqual(kwargs["stdin"], subprocess.DEVNULL)
        self.assertTrue(kwargs["capture_output"])
        self.assertTrue(kwargs["text"])
        self.assertEqual(kwargs["encoding"], "utf-8")
        self.assertEqual(kwargs["errors"], "replace")
        self.assertEqual(kwargs["timeout"], 3)
        self.assertIs(kwargs["check"], False)

    def test_read_pane_returns_empty_on_nonzero_exit_none_stdout_or_error(self) -> None:
        nonzero = subprocess.CompletedProcess(["herdr"], 1, stdout="err", stderr="")
        none_out = subprocess.CompletedProcess(["herdr"], 0, stdout=None, stderr="")
        with mock.patch.object(wrapper.subprocess, "run", return_value=nonzero):
            self.assertEqual(wrapper._read_pane("herdr", "p1"), "")
        with mock.patch.object(wrapper.subprocess, "run", return_value=none_out):
            self.assertEqual(wrapper._read_pane("herdr", "p1"), "")
        for exc in (OSError("boom"), ValueError("bad"), subprocess.SubprocessError("sub")):
            with self.subTest(exc=type(exc).__name__):
                with mock.patch.object(wrapper.subprocess, "run", side_effect=exc):
                    self.assertEqual(wrapper._read_pane("herdr", "p1"), "")


class LifecycleEntryPointTests(unittest.TestCase):
    def test_run_notify_idle_ignores_invalid_agent(self) -> None:
        with mock.patch.object(wrapper, "_in_herdr_pane") as in_pane:
            with mock.patch.object(wrapper, "_report_agent") as report:
                self.assertEqual(wrapper.run_notify_idle("-bad"), 0)
        in_pane.assert_not_called()
        report.assert_not_called()

    def test_run_wrapped_rejects_invalid_agent(self) -> None:
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            rc = wrapper.run_wrapped("-bad", ["true"])
        self.assertEqual(rc, 2)
        self.assertIn("invalid agent label", stderr.getvalue())

    def test_run_wrapped_rejects_empty_command(self) -> None:
        for bad_cmd in ([], [""]):
            with self.subTest(real_cmd=bad_cmd):
                stderr = io.StringIO()
                with contextlib.redirect_stderr(stderr):
                    rc = wrapper.run_wrapped("aider", bad_cmd)
                self.assertEqual(rc, 1)
                self.assertIn("no command given", stderr.getvalue())

    def test_run_wrapped_passthrough_handles_execvp_errors(self) -> None:
        for exc, expected_rc in ((FileNotFoundError("missing"), 127), (PermissionError("denied"), 126)):
            with self.subTest(exc=type(exc).__name__):
                stderr = io.StringIO()
                with mock.patch.object(wrapper, "_in_herdr_pane", return_value=None):
                    with mock.patch.object(wrapper.os, "execvp", side_effect=exc):
                        with contextlib.redirect_stderr(stderr):
                            rc = wrapper.run_wrapped("aider", ["missing-bin"])
                self.assertEqual(rc, expected_rc)
                self.assertTrue(stderr.getvalue())

    def _assert_popen_failure_cleans_up(self, exc: OSError, expected_rc: int) -> None:
        stop_seen = threading.Event()
        joined = threading.Event()
        released: list[tuple[str, str, str, str]] = []

        def fake_monitor(
            herdr_bin: str,
            pane_id: str,
            source: str,
            agent: str,
            stop_event: threading.Event,
        ) -> None:
            stop_event.wait(timeout=2)
            if stop_event.is_set():
                stop_seen.set()

        real_thread_cls = threading.Thread

        class TrackingThread(real_thread_cls):
            def join(self, timeout: float | None = None) -> None:
                super().join(timeout=timeout)
                joined.set()

        stderr = io.StringIO()
        with mock.patch.object(wrapper, "_in_herdr_pane", return_value=("p1", "herdr")):
            with mock.patch.object(wrapper, "_monitor", side_effect=fake_monitor):
                with mock.patch.object(wrapper, "_report_agent"):
                    with mock.patch.object(
                        wrapper,
                        "_release_agent",
                        side_effect=lambda *args: released.append(args),
                    ):
                        with mock.patch.object(wrapper.threading, "Thread", TrackingThread):
                            with mock.patch.object(wrapper.subprocess, "Popen", side_effect=exc):
                                with contextlib.redirect_stderr(stderr):
                                    rc = wrapper.run_wrapped("aider", ["missing-bin"])
        self.assertEqual(rc, expected_rc)
        self.assertTrue(stop_seen.is_set())
        self.assertTrue(joined.is_set())
        self.assertEqual(released, [("herdr", "p1", "site:aider", "aider")])
        self.assertTrue(stderr.getvalue())

    def test_run_wrapped_cleans_up_monitor_and_releases_when_popen_fails(self) -> None:
        for exc, expected_rc in ((FileNotFoundError("missing"), 127), (PermissionError("denied"), 126)):
            with self.subTest(exc=type(exc).__name__):
                self._assert_popen_failure_cleans_up(exc, expected_rc)


if __name__ == "__main__":
    unittest.main()
