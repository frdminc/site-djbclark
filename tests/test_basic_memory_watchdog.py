from __future__ import annotations

import errno
import importlib.util
import io
import json
import socket
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

SCRIPT = Path(__file__).resolve().parents[1] / "bin" / "basic_memory_watchdog.py"
SPEC = importlib.util.spec_from_file_location("basic_memory_watchdog", SCRIPT)
assert SPEC and SPEC.loader
watchdog = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = watchdog
SPEC.loader.exec_module(watchdog)


class HealthCheckTests(unittest.TestCase):
    def test_socket_timeout_is_reported_as_slow_not_crash(self) -> None:
        with (
            mock.patch.object(
                watchdog.urllib.request,
                "urlopen",
                side_effect=socket.timeout("timed out"),
            ),
            mock.patch.object(watchdog, "log") as log,
        ):
            self.assertEqual(watchdog.health_check(), "slow")

        log.assert_called_once()

    def test_connection_refused_is_down(self) -> None:
        refused = watchdog.urllib.error.URLError(
            ConnectionRefusedError(61, "Connection refused")
        )
        with (
            mock.patch.object(watchdog.urllib.request, "urlopen", side_effect=refused),
            mock.patch.object(watchdog, "log"),
        ):
            self.assertEqual(watchdog.health_check(), "down")


class SlowServerTests(unittest.TestCase):
    def _run(self, state: dict) -> mock.MagicMock:
        with (
            mock.patch.object(watchdog, "load_state", return_value=state),
            mock.patch.object(watchdog, "health_check", return_value="slow"),
            mock.patch.object(watchdog.time, "time", return_value=1000),
            mock.patch.object(watchdog, "restart_service") as restart,
            mock.patch.object(watchdog, "save_state"),
            mock.patch.object(watchdog, "notify"),
            mock.patch.object(watchdog, "log"),
        ):
            watchdog.main()
        return restart

    def test_slow_check_below_threshold_does_not_restart(self) -> None:
        state = {
            "status": "healthy",
            "consecutive_failures": 0,
            "attempts_since_healthy": 0,
        }
        restart = self._run(state)
        restart.assert_not_called()
        self.assertEqual(state["consecutive_slow"], 1)
        self.assertEqual(state["status"], "healthy")

    def test_slow_checks_at_threshold_restart(self) -> None:
        state = {
            "status": "healthy",
            "consecutive_failures": 0,
            "attempts_since_healthy": 0,
            "consecutive_slow": watchdog.SLOW_CHECKS_BEFORE_RESTART - 1,
        }
        restart = self._run(state)
        restart.assert_called_once()
        self.assertEqual(state["consecutive_slow"], 0)


class StartupGraceTests(unittest.TestCase):
    def test_failed_check_during_startup_grace_does_not_restart_again(self) -> None:
        state = {
            "status": "down",
            "consecutive_failures": 1,
            "attempts_since_healthy": 1,
            "last_restart_at": 100,
        }
        with (
            mock.patch.object(watchdog, "load_state", return_value=state),
            mock.patch.object(watchdog, "health_check", return_value="down"),
            mock.patch.object(watchdog.time, "time", return_value=200),
            mock.patch.object(watchdog, "restart_service") as restart,
            mock.patch.object(watchdog, "save_state") as save_state,
            mock.patch.object(watchdog, "log"),
        ):
            watchdog.main()

        restart.assert_not_called()
        save_state.assert_not_called()
        self.assertEqual(state["attempts_since_healthy"], 1)

    def test_failed_check_after_startup_grace_restarts_and_records_time(self) -> None:
        state = {
            "status": "down",
            "consecutive_failures": 1,
            "attempts_since_healthy": 1,
            "last_restart_at": 100,
        }
        with (
            mock.patch.object(watchdog, "load_state", return_value=state),
            mock.patch.object(watchdog, "health_check", return_value="down"),
            mock.patch.object(watchdog.time, "time", return_value=401),
            mock.patch.object(watchdog, "restart_service") as restart,
            mock.patch.object(watchdog, "save_state") as save_state,
            mock.patch.object(watchdog, "log"),
        ):
            watchdog.main()

        restart.assert_called_once()
        save_state.assert_called_once_with(state)
        self.assertEqual(state["attempts_since_healthy"], 2)
        self.assertEqual(state["last_restart_at"], 401)


class LoadStateTests(unittest.TestCase):
    def test_missing_file_returns_default_without_logging(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            missing = Path(d) / "state.json"
            with (
                mock.patch.object(watchdog, "STATE_FILE", str(missing)),
                mock.patch.object(watchdog, "log") as log,
            ):
                self.assertEqual(watchdog.load_state(), watchdog._default_state())
            log.assert_not_called()

    def test_corrupt_json_returns_default_and_logs(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "state.json"
            path.write_text("{not json", encoding="utf-8")
            with (
                mock.patch.object(watchdog, "STATE_FILE", str(path)),
                mock.patch.object(watchdog, "log") as log,
            ):
                self.assertEqual(watchdog.load_state(), watchdog._default_state())
            log.assert_called_once()

    def test_invalid_utf8_returns_default_and_logs(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "state.json"
            path.write_bytes(b"\xff\xfe\x00\x01")
            with (
                mock.patch.object(watchdog, "STATE_FILE", str(path)),
                mock.patch.object(watchdog, "log") as log,
            ):
                self.assertEqual(watchdog.load_state(), watchdog._default_state())
            log.assert_called_once()

    def test_deeply_nested_json_returns_default_and_logs(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "state.json"
            depth = sys.getrecursionlimit() + 500
            path.write_text("[" * depth + "]" * depth, encoding="utf-8")
            with (
                mock.patch.object(watchdog, "STATE_FILE", str(path)),
                mock.patch.object(watchdog, "log") as log,
            ):
                self.assertEqual(watchdog.load_state(), watchdog._default_state())
            log.assert_called_once()

    def test_int_max_str_digits_returns_default_and_logs(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "state.json"
            digits = sys.get_int_max_str_digits() + 100
            path.write_text('{"consecutive_failures": ' + ("9" * digits) + "}", encoding="utf-8")
            with (
                mock.patch.object(watchdog, "STATE_FILE", str(path)),
                mock.patch.object(watchdog, "log") as log,
            ):
                self.assertEqual(watchdog.load_state(), watchdog._default_state())
            log.assert_called_once()

    def test_non_dict_json_returns_default_and_logs(self) -> None:
        for payload in ("[]", "null", '"x"'):
            with self.subTest(payload=payload), tempfile.TemporaryDirectory() as d:
                path = Path(d) / "state.json"
                path.write_text(payload, encoding="utf-8")
                with (
                    mock.patch.object(watchdog, "STATE_FILE", str(path)),
                    mock.patch.object(watchdog, "log") as log,
                ):
                    self.assertEqual(watchdog.load_state(), watchdog._default_state())
                log.assert_called_once()

    def test_partial_dict_missing_status_and_counters(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "state.json"
            path.write_text('{"last_restart_at": 123.5}', encoding="utf-8")
            with mock.patch.object(watchdog, "STATE_FILE", str(path)):
                state = watchdog.load_state()
        self.assertEqual(
            state,
            {
                "status": "healthy",
                "consecutive_failures": 0,
                "consecutive_slow": 0,
                "last_escalation": 0,
                "attempts_since_healthy": 0,
                "last_restart_at": 123.5,
            },
        )

    def test_normalize_state_filters_invalid_types_and_non_finite_values(self) -> None:
        self.assertEqual(watchdog._normalize_state([]), watchdog._default_state())
        self.assertEqual(watchdog._normalize_state(None), watchdog._default_state())
        self.assertEqual(watchdog._normalize_state("x"), watchdog._default_state())

        for bad_num in (True, False, float("nan"), float("inf"), float("-inf"), "12", None):
            with self.subTest(bad_num=bad_num):
                normalized = watchdog._normalize_state(
                    {
                        "status": "unknown",
                        "consecutive_failures": -3,
                        "consecutive_slow": bad_num,
                        "attempts_since_healthy": bad_num,
                        "last_escalation": bad_num,
                        "last_restart_at": bad_num,
                    }
                )
                self.assertEqual(normalized, watchdog._default_state())
                self.assertNotIn("last_restart_at", normalized)

    def test_safe_timestamp_rejects_overflowing_integers(self) -> None:
        self.assertIsNone(watchdog._safe_timestamp(10**400))
        self.assertIsNone(watchdog._safe_timestamp(-(10**400)))

    def test_load_state_drops_overflowing_integer_timestamps(self) -> None:
        for last_escalation, last_restart_at in (
            (10**400, 10**400),
            (-(10**400), -(10**400)),
        ):
            with (
                self.subTest(
                    last_escalation=last_escalation > 0,
                    last_restart_at=last_restart_at > 0,
                ),
                tempfile.TemporaryDirectory() as d,
            ):
                path = Path(d) / "state.json"
                path.write_text(
                    json.dumps(
                        {
                            "status": "down",
                            "last_escalation": last_escalation,
                            "last_restart_at": last_restart_at,
                        }
                    ),
                    encoding="utf-8",
                )
                with (
                    mock.patch.object(watchdog, "STATE_FILE", str(path)),
                    mock.patch.object(watchdog, "log") as log,
                ):
                    state = watchdog.load_state()
                self.assertEqual(
                    state,
                    {
                        "status": "down",
                        "consecutive_failures": 0,
                        "consecutive_slow": 0,
                        "last_escalation": 0,
                        "attempts_since_healthy": 0,
                    },
                )
                self.assertNotIn("last_restart_at", state)
                log.assert_not_called()


class SaveStateTests(unittest.TestCase):
    def test_atomic_write_creates_parent_dirs_and_leaves_no_tmp(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "nested" / "dir" / "state.json"
            payload = {"status": "down", "consecutive_failures": 2}
            with mock.patch.object(watchdog, "STATE_FILE", str(path)):
                watchdog.save_state(payload)

            self.assertEqual(json.loads(path.read_text(encoding="utf-8")), payload)
            leftovers = [p.name for p in path.parent.iterdir() if p.suffix == ".tmp"]
            self.assertEqual(leftovers, [])

    def test_cleans_up_tmp_when_replace_fails(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "state.json"
            stderr = io.StringIO()
            with (
                mock.patch.object(watchdog, "STATE_FILE", str(path)),
                mock.patch.object(watchdog.os, "replace", side_effect=OSError("boom")),
                mock.patch.object(watchdog.sys, "stderr", stderr),
            ):
                watchdog.save_state({"status": "healthy"})

            self.assertFalse(path.exists())
            self.assertEqual(list(Path(d).iterdir()), [])
            self.assertIn("watchdog state save failed", stderr.getvalue())

    def test_unwritable_path_logs_to_stderr_without_raising(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            # A regular file where a parent directory is required triggers OSError.
            blocker = Path(d) / "not_a_dir"
            blocker.write_text("x", encoding="utf-8")
            path = blocker / "state.json"
            stderr = io.StringIO()
            with (
                mock.patch.object(watchdog, "STATE_FILE", str(path)),
                mock.patch.object(watchdog.sys, "stderr", stderr),
            ):
                watchdog.save_state({"status": "healthy"})

            self.assertIn("watchdog state save failed", stderr.getvalue())


class ExtraHealthCheckTests(unittest.TestCase):
    def test_urlerror_connection_refused_without_message_is_down(self) -> None:
        refused = watchdog.urllib.error.URLError(ConnectionRefusedError())
        with (
            mock.patch.object(watchdog.urllib.request, "urlopen", side_effect=refused),
            mock.patch.object(watchdog, "log"),
        ):
            self.assertEqual(watchdog.health_check(), "down")

    def test_urlerror_oserror_econnrefused_other_message_is_down(self) -> None:
        refused = watchdog.urllib.error.URLError(
            OSError(errno.ECONNREFUSED, "other")
        )
        with (
            mock.patch.object(watchdog.urllib.request, "urlopen", side_effect=refused),
            mock.patch.object(watchdog, "log"),
        ):
            self.assertEqual(watchdog.health_check(), "down")

    def test_urlerror_timeout_is_slow(self) -> None:
        timed_out = watchdog.urllib.error.URLError(TimeoutError())
        with (
            mock.patch.object(
                watchdog.urllib.request, "urlopen", side_effect=timed_out
            ),
            mock.patch.object(watchdog, "log"),
        ):
            self.assertEqual(watchdog.health_check(), "slow")

    def test_urlerror_connection_refused_string_is_down(self) -> None:
        refused = watchdog.urllib.error.URLError("Connection refused")
        with (
            mock.patch.object(watchdog.urllib.request, "urlopen", side_effect=refused),
            mock.patch.object(watchdog, "log"),
        ):
            self.assertEqual(watchdog.health_check(), "down")

    def test_http_200_is_ok(self) -> None:
        resp = mock.MagicMock()
        resp.status = 200
        resp.__enter__.return_value = resp
        resp.__exit__.return_value = False
        with mock.patch.object(watchdog.urllib.request, "urlopen", return_value=resp):
            self.assertEqual(watchdog.health_check(), "ok")

    def test_http_400_is_ok(self) -> None:
        err = watchdog.urllib.error.HTTPError(
            watchdog.URL, 400, "Bad Request", hdrs=None, fp=io.BytesIO()
        )
        with mock.patch.object(watchdog.urllib.request, "urlopen", side_effect=err):
            self.assertEqual(watchdog.health_check(), "ok")
        err.close()

    def test_http_500_is_down(self) -> None:
        err = watchdog.urllib.error.HTTPError(
            watchdog.URL, 500, "Internal Server Error", hdrs=None, fp=io.BytesIO()
        )
        with mock.patch.object(watchdog.urllib.request, "urlopen", side_effect=err):
            self.assertEqual(watchdog.health_check(), "down")
        err.close()


class RestartServiceTests(unittest.TestCase):
    def test_passes_restart_timeout_and_expected_argv(self) -> None:
        with (
            mock.patch.object(watchdog.os, "getuid", return_value=501),
            mock.patch.object(watchdog.subprocess, "run") as run,
        ):
            watchdog.restart_service()

        run.assert_called_once_with(
            ["launchctl", "kickstart", "-k", f"gui/501/{watchdog.LABEL}"],
            timeout=watchdog.RESTART_TIMEOUT_S,
            check=False,
        )

    def test_catches_timeout_expired_and_file_not_found(self) -> None:
        for exc in (
            subprocess.TimeoutExpired(cmd=["launchctl"], timeout=watchdog.RESTART_TIMEOUT_S),
            FileNotFoundError("launchctl"),
        ):
            with (
                self.subTest(exc=type(exc).__name__),
                mock.patch.object(watchdog.subprocess, "run", side_effect=exc),
                mock.patch.object(watchdog, "log") as log,
            ):
                watchdog.restart_service()
                log.assert_called_once()


class MainHardeningTests(unittest.TestCase):
    def test_partial_and_corrupt_state_do_not_crash(self) -> None:
        partial: dict = {"status": "bad", "consecutive_failures": "oops"}
        with (
            mock.patch.object(watchdog, "load_state", return_value=partial),
            mock.patch.object(watchdog, "health_check", return_value="down"),
            mock.patch.object(watchdog.time, "time", return_value=1000),
            mock.patch.object(watchdog, "restart_service") as restart,
            mock.patch.object(watchdog, "save_state") as save_state,
            mock.patch.object(watchdog, "notify") as notify,
            mock.patch.object(watchdog, "log"),
        ):
            watchdog.main()

        restart.assert_called_once()
        notify.assert_called_once()
        save_state.assert_called_once_with(partial)
        self.assertEqual(partial["status"], "down")
        self.assertEqual(partial["consecutive_failures"], 1)
        self.assertEqual(partial["attempts_since_healthy"], 1)

    def test_non_dict_state_from_mocked_load_state_does_not_crash(self) -> None:
        with (
            mock.patch.object(watchdog, "load_state", return_value=[]),
            mock.patch.object(watchdog, "health_check", return_value="ok"),
            mock.patch.object(watchdog.time, "time", return_value=1000),
            mock.patch.object(watchdog, "save_state") as save_state,
            mock.patch.object(watchdog, "notify") as notify,
            mock.patch.object(watchdog, "log"),
        ):
            watchdog.main()

        notify.assert_not_called()
        save_state.assert_called_once_with(watchdog._default_state())

    def test_invalid_last_restart_at_does_not_block_restart(self) -> None:
        for bad in (True, float("nan"), float("inf")):
            with self.subTest(bad=bad):
                state = {
                    "status": "down",
                    "consecutive_failures": 1,
                    "attempts_since_healthy": 1,
                    "last_restart_at": bad,
                }
                with (
                    mock.patch.object(watchdog, "load_state", return_value=state),
                    mock.patch.object(watchdog, "health_check", return_value="down"),
                    mock.patch.object(watchdog.time, "time", return_value=200),
                    mock.patch.object(watchdog, "restart_service") as restart,
                    mock.patch.object(watchdog, "save_state") as save_state,
                    mock.patch.object(watchdog, "notify"),
                    mock.patch.object(watchdog, "log"),
                ):
                    watchdog.main()

                restart.assert_called_once()
                save_state.assert_called_once_with(state)
                self.assertEqual(state["attempts_since_healthy"], 2)
                self.assertEqual(state["last_restart_at"], 200)

    def test_recovery_resets_counters_and_notifies(self) -> None:
        state = {
            "status": "down",
            "consecutive_failures": 2,
            "consecutive_slow": 3,
            "attempts_since_healthy": 2,
            "last_escalation": 0,
        }
        with (
            mock.patch.object(watchdog, "load_state", return_value=state),
            mock.patch.object(watchdog, "health_check", return_value="ok"),
            mock.patch.object(watchdog.time, "time", return_value=1000),
            mock.patch.object(watchdog, "save_state") as save_state,
            mock.patch.object(watchdog, "notify") as notify,
            mock.patch.object(watchdog, "log") as log,
        ):
            watchdog.main()

        notify.assert_called_once()
        log.assert_called_once_with("recovered")
        save_state.assert_called_once_with(state)
        self.assertEqual(state["status"], "healthy")
        self.assertEqual(state["consecutive_failures"], 0)
        self.assertEqual(state["consecutive_slow"], 0)
        self.assertEqual(state["attempts_since_healthy"], 0)

    def test_escalation_and_cooldown(self) -> None:
        state = {
            "status": "down",
            "consecutive_failures": 3,
            "attempts_since_healthy": watchdog.MAX_RESTART_ATTEMPTS,
            "last_escalation": 0,
        }
        with (
            mock.patch.object(watchdog, "load_state", return_value=state),
            mock.patch.object(watchdog, "health_check", return_value="down"),
            mock.patch.object(watchdog.time, "time", return_value=50000),
            mock.patch.object(watchdog, "restart_service") as restart,
            mock.patch.object(watchdog, "save_state") as save_state,
            mock.patch.object(watchdog, "notify") as notify,
            mock.patch.object(watchdog, "log"),
        ):
            watchdog.main()

        restart.assert_not_called()
        notify.assert_called_once()
        save_state.assert_called_once_with(state)
        self.assertEqual(state["status"], "escalated")
        self.assertEqual(state["last_escalation"], 50000)

        # Within cooldown: no repeat notification.
        with (
            mock.patch.object(watchdog, "load_state", return_value=state),
            mock.patch.object(watchdog, "health_check", return_value="down"),
            mock.patch.object(
                watchdog.time,
                "time",
                return_value=50000 + watchdog.ESCALATION_COOLDOWN_S,
            ),
            mock.patch.object(watchdog, "restart_service") as restart,
            mock.patch.object(watchdog, "save_state") as save_state,
            mock.patch.object(watchdog, "notify") as notify,
            mock.patch.object(watchdog, "log"),
        ):
            watchdog.main()

        restart.assert_not_called()
        notify.assert_not_called()
        save_state.assert_called_once_with(state)

        # Past cooldown: re-notifies and updates last_escalation.
        later = 50000 + watchdog.ESCALATION_COOLDOWN_S + 1
        with (
            mock.patch.object(watchdog, "load_state", return_value=state),
            mock.patch.object(watchdog, "health_check", return_value="down"),
            mock.patch.object(watchdog.time, "time", return_value=later),
            mock.patch.object(watchdog, "restart_service") as restart,
            mock.patch.object(watchdog, "save_state") as save_state,
            mock.patch.object(watchdog, "notify") as notify,
            mock.patch.object(watchdog, "log"),
        ):
            watchdog.main()

        restart.assert_not_called()
        notify.assert_called_once()
        save_state.assert_called_once_with(state)
        self.assertEqual(state["last_escalation"], later)

    def test_invalid_last_escalation_defaults_to_zero_and_renotifies(self) -> None:
        state = {
            "status": "escalated",
            "consecutive_failures": 4,
            "attempts_since_healthy": watchdog.MAX_RESTART_ATTEMPTS,
            "last_escalation": float("nan"),
        }
        now = watchdog.ESCALATION_COOLDOWN_S + 100
        with (
            mock.patch.object(watchdog, "load_state", return_value=state),
            mock.patch.object(watchdog, "health_check", return_value="down"),
            mock.patch.object(watchdog.time, "time", return_value=now),
            mock.patch.object(watchdog, "restart_service") as restart,
            mock.patch.object(watchdog, "save_state") as save_state,
            mock.patch.object(watchdog, "notify") as notify,
            mock.patch.object(watchdog, "log"),
        ):
            watchdog.main()

        restart.assert_not_called()
        notify.assert_called_once()
        save_state.assert_called_once_with(state)
        self.assertEqual(state["last_escalation"], now)

    def test_overflowing_int_last_restart_at_does_not_block_restart(self) -> None:
        for bad in (10**400, -(10**400)):
            with self.subTest(positive=bad > 0):
                state = {
                    "status": "down",
                    "consecutive_failures": 1,
                    "attempts_since_healthy": 1,
                    "last_restart_at": bad,
                }
                with (
                    mock.patch.object(watchdog, "load_state", return_value=state),
                    mock.patch.object(watchdog, "health_check", return_value="down"),
                    mock.patch.object(watchdog.time, "time", return_value=200),
                    mock.patch.object(watchdog, "restart_service") as restart,
                    mock.patch.object(watchdog, "save_state") as save_state,
                    mock.patch.object(watchdog, "notify"),
                    mock.patch.object(watchdog, "log"),
                ):
                    watchdog.main()

                restart.assert_called_once()
                save_state.assert_called_once_with(state)
                self.assertEqual(state["attempts_since_healthy"], 2)
                self.assertEqual(state["last_restart_at"], 200)

    def test_overflowing_int_last_escalation_defaults_to_zero_and_renotifies(
        self,
    ) -> None:
        now = watchdog.ESCALATION_COOLDOWN_S + 100
        for bad in (10**400, -(10**400)):
            with self.subTest(positive=bad > 0):
                state = {
                    "status": "escalated",
                    "consecutive_failures": 4,
                    "attempts_since_healthy": watchdog.MAX_RESTART_ATTEMPTS,
                    "last_escalation": bad,
                }
                with (
                    mock.patch.object(watchdog, "load_state", return_value=state),
                    mock.patch.object(watchdog, "health_check", return_value="down"),
                    mock.patch.object(watchdog.time, "time", return_value=now),
                    mock.patch.object(watchdog, "restart_service") as restart,
                    mock.patch.object(watchdog, "save_state") as save_state,
                    mock.patch.object(watchdog, "notify") as notify,
                    mock.patch.object(watchdog, "log"),
                ):
                    watchdog.main()

                restart.assert_not_called()
                notify.assert_called_once()
                save_state.assert_called_once_with(state)
                self.assertEqual(state["last_escalation"], now)


if __name__ == "__main__":
    unittest.main()
