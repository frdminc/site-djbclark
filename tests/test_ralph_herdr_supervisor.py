from __future__ import annotations

import importlib.util
import io
import json
import os
import stat
import sys
import tempfile
import types
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from unittest import mock

SCRIPT = Path(__file__).resolve().parents[1] / "bin" / "ralph_herdr_supervisor.py"
SPEC = importlib.util.spec_from_file_location("ralph_herdr_supervisor", SCRIPT)
assert SPEC and SPEC.loader
supervisor_mod = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = supervisor_mod
SPEC.loader.exec_module(supervisor_mod)


class FakeReporter:
    def __init__(self, source: str = "hermes:ralph", agent: str = "ralph") -> None:
        self.source = source
        self.agent = agent
        self.mode = "balanced"
        self.debug = False
        self.events: list[tuple[str, object]] = []
        self.released = 0

    def working(self, message: object = None) -> bool:
        self.events.append(("working", message))
        return True

    def idle(self, message: object = None) -> bool:
        self.events.append(("idle", message))
        return True

    def blocked(self, message: object = None) -> bool:
        self.events.append(("blocked", message))
        return True

    def release(self) -> bool:
        self.released += 1
        return True


def _make_supervisor(session_dir: Path) -> tuple[object, FakeReporter]:
    reporter = FakeReporter()
    with mock.patch.object(supervisor_mod, "HerdrLifecycleReporter", return_value=reporter):
        sup = supervisor_mod.RalphHerdrSupervisor(session_dir)
    return sup, reporter


class ReadSessionTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.session_dir = Path(self._tmp.name)
        self.session_file = self.session_dir / "session.json"
        self.sup, self.reporter = _make_supervisor(self.session_dir)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_valid_dict(self) -> None:
        payload = {"status": "running", "current_iteration": 2}
        self.session_file.write_text(json.dumps(payload), encoding="utf-8")
        self.assertEqual(self.sup._read_session(), payload)

    def test_missing_file_returns_none(self) -> None:
        self.assertIsNone(self.sup._read_session())

    def test_malformed_json_returns_none(self) -> None:
        self.session_file.write_text("{not valid json", encoding="utf-8")
        self.assertIsNone(self.sup._read_session())

    def test_non_dict_json_returns_none(self) -> None:
        for raw in ("[1, 2, 3]", "42", '"hello"', "true", "null"):
            with self.subTest(raw=raw):
                self.session_file.write_text(raw, encoding="utf-8")
                self.assertIsNone(self.sup._read_session())

    def test_oversized_file_rejected(self) -> None:
        limit = supervisor_mod._MAX_SESSION_BYTES
        self.session_file.write_bytes(b'{"pad": "' + b"a" * limit + b'"}')
        self.assertIsNone(self.sup._read_session())

    def test_file_growing_past_limit_during_read_rejected(self) -> None:
        limit = supervisor_mod._MAX_SESSION_BYTES
        fake_fd = 99
        fake_st = os.stat_result((stat.S_IFREG | 0o600, 0, 0, 1, 0, 0, 10, 0, 0, 0))
        chunks = [b"a" * (limit + 1), b""]
        with mock.patch.object(supervisor_mod.os, "open", return_value=fake_fd):
            with mock.patch.object(supervisor_mod.os, "fstat", return_value=fake_st):
                with mock.patch.object(supervisor_mod.os, "read", side_effect=chunks):
                    with mock.patch.object(supervisor_mod.os, "close") as mock_close:
                        self.assertIsNone(self.sup._read_session())
        mock_close.assert_called_once_with(fake_fd)

    def test_non_utf8_bytes_decoded_with_replacement(self) -> None:
        self.session_file.write_bytes(b'{"status": "running", "note": "\xff"}')
        result = self.sup._read_session()
        self.assertIsInstance(result, dict)
        assert isinstance(result, dict)
        self.assertEqual(result["status"], "running")
        self.assertEqual(result["note"], "\ufffd")

        self.session_file.write_bytes(b"\xff\xfe\xfd")
        self.assertIsNone(self.sup._read_session())

    def test_non_regular_fifo_rejected_and_closed(self) -> None:
        fake_fd = 77
        fifo_stat = os.stat_result((stat.S_IFIFO | 0o600, 0, 0, 1, 0, 0, 0, 0, 0, 0))
        with mock.patch.object(supervisor_mod.os, "open", return_value=fake_fd):
            with mock.patch.object(supervisor_mod.os, "fstat", return_value=fifo_stat):
                with mock.patch.object(supervisor_mod.os, "read") as mock_read:
                    with mock.patch.object(supervisor_mod.os, "close") as mock_close:
                        self.assertIsNone(self.sup._read_session())
        mock_read.assert_not_called()
        mock_close.assert_called_once_with(fake_fd)

    def test_recursion_error_returns_none(self) -> None:
        self.session_file.write_text('{"status": "running"}', encoding="utf-8")
        with mock.patch.object(supervisor_mod.json, "loads", side_effect=RecursionError("deep")):
            self.assertIsNone(self.sup._read_session())


class MapStateTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.sup, _ = _make_supervisor(Path(self._tmp.name))

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_non_dict_input_defaults_to_working(self) -> None:
        for bad in (None, [], "running", 123, True):
            with self.subTest(bad=bad):
                self.assertEqual(self.sup._map_state(bad), ("working", "Ralph active"))

    def test_state_precedence_branches(self) -> None:
        cases = [
            (
                {
                    "error": {"message": "boom"},
                    "completed": True,
                    "paused": True,
                    "current_iteration": 4,
                    "current_task": "t",
                    "status": "running",
                },
                ("blocked", "Error: boom"),
            ),
            (
                {
                    "completed": True,
                    "paused": True,
                    "current_iteration": 4,
                    "current_task": "t",
                    "status": "running",
                },
                ("idle", "Task completed"),
            ),
            (
                {
                    "paused": True,
                    "current_iteration": 4,
                    "current_task": "t",
                    "status": "running",
                },
                ("idle", "Paused"),
            ),
            ({"current_iteration": 3, "status": "idle"}, ("working", "Iteration 3")),
            ({"current_task": "build", "status": "idle"}, ("working", "Iteration 0")),
            ({"status": "running"}, ("working", "Iteration 0")),
            ({"status": "  Active  "}, ("working", "Iteration 0")),
            ({"status": "WORKING"}, ("working", "Iteration 0")),
            ({"status": "idle"}, ("idle", None)),
            ({"status": "  READY "}, ("idle", None)),
            ({}, ("working", "Ralph active")),
            ({"status": "other"}, ("working", "Ralph active")),
        ]
        for session, expected in cases:
            with self.subTest(session=session):
                self.assertEqual(self.sup._map_state(session), expected)

    def test_non_str_status_handled(self) -> None:
        for status in (None, 42, ["idle"], True, False):
            with self.subTest(status=status):
                self.assertEqual(
                    self.sup._map_state({"status": status}),
                    ("working", "Ralph active"),
                )

    def test_non_dict_error_handled(self) -> None:
        cases = [
            ("disk full", ("blocked", "Error: disk full")),
            (500, ("blocked", "Error: 500")),
            (["e1", "e2"], ("blocked", "Error: ['e1', 'e2']")),
            (True, ("blocked", "Error: True")),
        ]
        for err, expected in cases:
            with self.subTest(err=err):
                self.assertEqual(self.sup._map_state({"error": err}), expected)

    def test_error_message_sanitized_and_truncated(self) -> None:
        self.assertEqual(self.sup._map_state({"error": {"message": ""}}), ("blocked", "Error: unknown"))
        self.assertEqual(
            self.sup._map_state({"error": {"message": "  \r\n\t\x00\x7f  "}}),
            ("blocked", "Error: unknown"),
        )
        self.assertEqual(
            self.sup._map_state({"error": {"other": 1}}),
            ("blocked", "Error: unknown"),
        )
        self.assertEqual(
            self.sup._map_state({"error": {"message": "line1\nline2\r\x07\x1b[31m\x7fend"}}),
            ("blocked", "Error: line1 line2 [31m end"),
        )
        long_msg = "x" * (supervisor_mod._MAX_MESSAGE_CHARS + 50)
        state, msg = self.sup._map_state({"error": {"message": long_msg}})
        self.assertEqual(state, "blocked")
        self.assertEqual(msg, "Error: " + "x" * supervisor_mod._MAX_MESSAGE_CHARS)

    def test_falsy_error_dict_ignored(self) -> None:
        self.assertEqual(
            self.sup._map_state({"error": {}, "status": "idle"}),
            ("idle", None),
        )

    def test_bool_iteration_ignored(self) -> None:
        self.assertEqual(
            self.sup._map_state({"current_iteration": True, "status": "idle"}),
            ("idle", None),
        )
        self.assertEqual(
            self.sup._map_state({"current_iteration": False, "status": "ready"}),
            ("idle", None),
        )
        self.assertEqual(
            self.sup._map_state({"current_iteration": True, "status": "running"}),
            ("working", "Iteration 0"),
        )


class RunTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.session_dir = Path(self._tmp.name)
        self.session_file = self.session_dir / "session.json"
        self.sup, self.reporter = _make_supervisor(self.session_dir)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_invalid_poll_interval_raises_without_release(self) -> None:
        bad_values = [
            True,
            False,
            0,
            0.0,
            -1,
            -0.5,
            float("nan"),
            float("inf"),
            float("-inf"),
            "2",
            None,
            86_400.1,
            1e308,
        ]
        for bad in bad_values:
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    supervisor_mod._validate_poll_interval(bad)
                with self.assertRaises(ValueError):
                    self.sup.run(bad)
        self.assertEqual(self.reporter.released, 0)

    def test_max_poll_interval_accepted(self) -> None:
        max_poll = supervisor_mod._MAX_POLL_INTERVAL_SECONDS
        self.assertEqual(max_poll, 86_400.0)
        self.assertEqual(supervisor_mod._validate_poll_interval(max_poll), 86_400.0)

        def stop_on_sleep(interval: float) -> None:
            self.assertEqual(interval, 86_400.0)
            self.sup.stop()

        with mock.patch.object(supervisor_mod.time, "sleep", side_effect=stop_on_sleep) as mock_sleep:
            self.sup.run(86_400.0)
        mock_sleep.assert_called_once_with(86_400.0)
        self.assertEqual(self.reporter.released, 1)

    def test_state_deduplication_and_positive_mode(self) -> None:
        base_ns = 1_700_000_000_000_000_000

        def write_session(payload: dict[str, object], step: int) -> None:
            self.session_file.write_text(json.dumps(payload), encoding="utf-8")
            ts_ns = base_ns + step * 1_000_000_000
            os.utime(self.session_file, ns=(ts_ns, ts_ns))

        write_session({"status": "running", "current_iteration": 1}, 1)
        polls = [0]

        def fake_sleep(_interval: float) -> None:
            polls[0] += 1
            if polls[0] == 1:
                write_session({"status": "running", "current_iteration": 2}, 2)
            elif polls[0] == 2:
                write_session({"status": "idle"}, 3)
            else:
                self.sup.stop()

        with mock.patch.object(self.sup, "_read_session", wraps=self.sup._read_session) as read_spy:
            with mock.patch.object(supervisor_mod.time, "sleep", side_effect=fake_sleep):
                self.sup.run(0.1)

        self.assertEqual(read_spy.call_count, 3)
        self.assertEqual(
            self.reporter.events,
            [("working", "Iteration 1"), ("idle", None)],
        )
        self.assertEqual(self.reporter.released, 1)

        # Positive mode re-emits even when state is unchanged across file updates.
        self.reporter.mode = "positive"
        self.reporter.events.clear()
        self.reporter.released = 0
        self.sup.running = True
        self.sup.last_state = None
        self.sup._last_sig = (0, 0)
        write_session({"status": "running", "current_iteration": 1}, 4)
        pos_polls = [0]

        def fake_sleep_pos(_interval: float) -> None:
            pos_polls[0] += 1
            if pos_polls[0] == 1:
                write_session({"status": "running", "current_iteration": 10}, 5)
            else:
                self.sup.stop()

        with mock.patch.object(supervisor_mod.time, "sleep", side_effect=fake_sleep_pos):
            self.sup.run(0.1)

        self.assertEqual(
            self.reporter.events,
            [("working", "Iteration 1"), ("working", "Iteration 10")],
        )
        self.assertEqual(self.reporter.released, 1)

    def test_disappearing_file_between_stat_and_read(self) -> None:
        st_present = os.stat_result((stat.S_IFREG | 0o600, 0, 0, 1, 0, 0, 20, 10, 10, 10))
        stat_calls = [0]

        def fake_stat(path_self: Path) -> os.stat_result:
            stat_calls[0] += 1
            if stat_calls[0] == 1:
                return st_present
            raise FileNotFoundError(str(path_self))

        with mock.patch.object(Path, "stat", fake_stat):
            with mock.patch.object(supervisor_mod.time, "sleep", side_effect=[None, KeyboardInterrupt()]):
                with self.assertRaises(KeyboardInterrupt):
                    self.sup.run(0.1)

        self.assertEqual(self.reporter.events, [])
        self.assertEqual(self.sup._last_sig, (0, 0))
        self.assertEqual(self.sup.last_mtime, 0.0)
        self.assertEqual(self.reporter.released, 1)

    def test_same_second_size_change_detected(self) -> None:
        st_first = types.SimpleNamespace(st_mtime=100.0, st_mtime_ns=100_000_000_000, st_size=20)
        st_second = types.SimpleNamespace(st_mtime=100.0, st_mtime_ns=100_000_000_000, st_size=40)
        sessions = [
            {"status": "running", "current_iteration": 1},
            {"status": "idle"},
        ]

        def stop_after_second(_interval: float) -> None:
            if len(self.reporter.events) >= 2:
                self.sup.stop()

        with mock.patch.object(Path, "stat", side_effect=[st_first, st_second]):
            with mock.patch.object(self.sup, "_read_session", side_effect=sessions):
                with mock.patch.object(supervisor_mod.time, "sleep", side_effect=stop_after_second):
                    self.sup.run(0.1)

        self.assertEqual(
            self.reporter.events,
            [("working", "Iteration 1"), ("idle", None)],
        )
        self.assertEqual(self.reporter.released, 1)

    def test_release_called_on_keyboard_interrupt(self) -> None:
        with mock.patch.object(supervisor_mod.time, "sleep", side_effect=KeyboardInterrupt()):
            with self.assertRaises(KeyboardInterrupt):
                self.sup.run(0.1)
        self.assertEqual(self.reporter.released, 1)

    def test_no_trailing_sleep_after_stop(self) -> None:
        self.session_file.write_text(json.dumps({"status": "idle"}), encoding="utf-8")

        def stop_during_idle(_message: object = None) -> bool:
            self.sup.stop()
            return True

        with mock.patch.object(self.reporter, "idle", side_effect=stop_during_idle):
            with mock.patch.object(supervisor_mod.time, "sleep") as mock_sleep:
                self.sup.run(0.1)

        mock_sleep.assert_not_called()
        self.assertEqual(self.reporter.released, 1)


class MainTests(unittest.TestCase):
    def test_invalid_poll_exits_2(self) -> None:
        for raw_poll in ("0", "-1", "nan", "inf", "-inf", "86400.1", "1e308"):
            with self.subTest(raw_poll=raw_poll):
                stderr = io.StringIO()
                with redirect_stderr(stderr):
                    with self.assertRaises(SystemExit) as ctx:
                        supervisor_mod.main(["--poll", raw_poll])
                self.assertEqual(ctx.exception.code, 2)

    def test_keyboard_interrupt_returns_130(self) -> None:
        fake_sup = mock.Mock()
        fake_sup.run.side_effect = KeyboardInterrupt()
        stderr = io.StringIO()
        with mock.patch.object(supervisor_mod, "RalphHerdrSupervisor", return_value=fake_sup):
            with redirect_stderr(stderr):
                code = supervisor_mod.main(["--poll", "1.5"])
        self.assertEqual(code, 130)
        fake_sup.stop.assert_called_once()
        self.assertIn("Supervisor stopped by user.", stderr.getvalue())

    def test_runtime_error_returns_1(self) -> None:
        fake_sup = mock.Mock()
        fake_sup.run.side_effect = RuntimeError("boom")
        stderr = io.StringIO()
        with mock.patch.object(supervisor_mod, "RalphHerdrSupervisor", return_value=fake_sup):
            with redirect_stderr(stderr):
                code = supervisor_mod.main(["--poll", "1.5"])
        self.assertEqual(code, 1)
        fake_sup.stop.assert_called_once()
        self.assertIn("Supervisor crashed: boom", stderr.getvalue())

    def test_normal_exit_returns_0(self) -> None:
        fake_sup = mock.Mock()
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.object(supervisor_mod, "RalphHerdrSupervisor", return_value=fake_sup) as cls_mock:
                code = supervisor_mod.main(["--session-dir", tmp, "--poll", "0.5"])
        self.assertEqual(code, 0)
        cls_mock.assert_called_once_with(Path(tmp))
        fake_sup.run.assert_called_once_with(0.5)


if __name__ == "__main__":
    unittest.main()
