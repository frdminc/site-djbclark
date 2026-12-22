from __future__ import annotations

import argparse
import errno
import importlib.util
import json
import math
import os
import signal
import subprocess
import sys
import tempfile
import unittest
from datetime import UTC, datetime
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
LOCK_SCRIPT = ROOT / "bin" / "ops_release_lock.py"
DEPLOY_SCRIPT = ROOT / "bin" / "deploy_ops_release.py"


def load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


class OpsReleaseLockTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.state = Path(self._tmpdir.name)
        self.lock = self.state / "ops-release.lock"
        self.claim = self.state / "ops-release.claim.json"
        self.env = {
            **os.environ,
            "SITE_OPS_RELEASE_LOCK": str(self.lock),
            "SITE_OPS_RELEASE_CLAIM": str(self.claim),
            "SITE_OPS_RELEASE_STATE": str(self.state),
        }

    def tearDown(self) -> None:
        self._tmpdir.cleanup()

    def run_lock(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(LOCK_SCRIPT), *args],
            env=self.env,
            capture_output=True,
            text=True,
            check=False,
        )

    def test_claim_begin_end_status(self) -> None:
        begin = self.run_lock(
            "claim", "begin", "1.0.2", "--operation", "cut", "--holder", "test"
        )
        self.assertEqual(begin.returncode, 0, begin.stderr)
        status = self.run_lock("claim", "status")
        self.assertEqual(status.returncode, 0)
        self.assertIn("version=1.0.2", status.stdout)
        data = json.loads(self.claim.read_text(encoding="utf-8"))
        self.assertEqual(data["version"], "1.0.2")
        self.assertEqual(data["operation"], "cut")
        end = self.run_lock("claim", "end", "--version", "1.0.2")
        self.assertEqual(end.returncode, 0, end.stderr)
        status2 = self.run_lock("claim", "status")
        self.assertIn("claim: none", status2.stdout)

    def test_second_begin_blocked_while_live(self) -> None:
        first = self.run_lock("claim", "begin", "1.0.1", "--operation", "deploy")
        self.assertEqual(first.returncode, 0, first.stderr)
        # Same process is the holder; begin different version should still block
        # because claim is live for 1.0.1.
        second = self.run_lock("claim", "begin", "1.0.2", "--operation", "cut")
        self.assertEqual(second.returncode, 75, second.stderr + second.stdout)
        force = self.run_lock(
            "claim", "begin", "1.0.2", "--operation", "cut", "--force"
        )
        self.assertEqual(force.returncode, 0, force.stderr)
        self.run_lock("claim", "end", "--version", "1.0.2", "--force")

    def test_hold_runs_command(self) -> None:
        result = self.run_lock("hold", "--", "python3", "-c", "print('ok')")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("ok", result.stdout)

    def test_deploy_refuses_foreign_claim(self) -> None:
        deploy = load("deploy_ops_release_for_claim", DEPLOY_SCRIPT)
        self.claim.write_text(
            json.dumps(
                {
                    "schema": 1,
                    "version": "1.0.1",
                    "operation": "cut",
                    "pid": os.getpid(),
                    "hostname": "test",
                    "holder": "test",
                    "started_at": "2099-01-01T00:00:00Z",
                    "note": "",
                }
            ),
            encoding="utf-8",
        )
        os.environ["SITE_OPS_RELEASE_CLAIM"] = str(self.claim)
        try:
            with self.assertRaises(deploy.ReleaseError) as ctx:
                deploy.assert_claim_allows("1.0.2", require_claim=False)
            self.assertIn("1.0.1", str(ctx.exception))
        finally:
            os.environ.pop("SITE_OPS_RELEASE_CLAIM", None)


    def test_validate_nonneg_finite_and_acquire_flock(self) -> None:
        mod = load("ops_release_lock_validate", LOCK_SCRIPT)
        self.assertIsNone(mod._validate_nonneg_finite("timeout", None))
        zero = mod._validate_nonneg_finite("timeout", -0.0)
        self.assertEqual(zero, 0.0)
        self.assertGreater(math.copysign(1.0, zero), 0)
        for bad_type in (True, False, "1.0", object()):
            with self.assertRaises(TypeError):
                mod._validate_nonneg_finite("timeout", bad_type)
        for bad_val in (float("nan"), float("inf"), float("-inf"), -1, -0.001, 10**400):
            with self.assertRaises(ValueError):
                mod._validate_nonneg_finite("timeout", bad_val)
        with self.assertRaises(ValueError):
            mod.acquire_flock(-1, self.lock, nonblock=False, timeout=-1.0)
        with self.assertRaises(ValueError):
            mod.acquire_flock(-1, self.lock, nonblock=True, timeout=float("nan"))

    def test_read_claim_rejects_bad_inputs(self) -> None:
        mod = load("ops_release_lock_read_claim", LOCK_SCRIPT)
        cases = [
            b"{corrupt json",
            b"\xff\xfe\xfd",
            (
                '{"schema": 1, "version": "1.0.0", "operation": "cut", "pid": '
                + "9" * 5000
                + ', "started_at": "2026-01-01T00:00:00Z"}'
            ).encode(),
            ("[" * 5000 + "]" * 5000).encode(),
            json.dumps(
                {
                    "schema": True,
                    "version": "1.0.0",
                    "operation": "cut",
                    "pid": 42,
                    "started_at": "2026-01-01T00:00:00Z",
                }
            ).encode(),
            json.dumps(
                {
                    "schema": 1.0,
                    "version": "1.0.0",
                    "operation": "cut",
                    "pid": 42,
                    "started_at": "2026-01-01T00:00:00Z",
                }
            ).encode(),
            json.dumps(
                {
                    "schema": 1,
                    "version": "1.0.0",
                    "operation": "cut",
                    "pid": True,
                    "started_at": "2026-01-01T00:00:00Z",
                }
            ).encode(),
            json.dumps(
                {
                    "schema": 1,
                    "version": "1.0.0",
                    "operation": "cut",
                    "pid": 1.5,
                    "started_at": "2026-01-01T00:00:00Z",
                }
            ).encode(),
        ]
        for payload in cases:
            with self.subTest(payload=payload[:40]):
                self.claim.write_bytes(payload)
                self.assertIsNone(mod.read_claim(self.claim))

        self.claim.write_text(
            json.dumps(
                {
                    "schema": 1,
                    "version": "1.0.0",
                    "operation": "cut",
                    "pid": "42",
                    "started_at": "2026-01-01T00:00:00Z",
                }
            ),
            encoding="utf-8",
        )
        parsed = mod.read_claim(self.claim)
        self.assertIsNotNone(parsed)
        assert parsed is not None
        self.assertEqual(parsed.pid, 42)

    def test_parse_iso_and_claim_is_stale_edge_cases(self) -> None:
        mod = load("ops_release_lock_iso", LOCK_SCRIPT)
        naive = mod.parse_iso("2026-01-02T03:04:05")
        self.assertEqual(naive.tzinfo, UTC)
        _ = mod.utc_now() - naive

        future_naive = (
            datetime.now(UTC).replace(year=2099, tzinfo=None).isoformat()
        )
        future_claim = mod.Claim(
            version="1.0.0",
            operation="cut",
            pid=1,
            hostname="h",
            holder="u",
            started_at=future_naive,
        )
        stale, reason = mod.claim_is_stale(future_claim, stale_after=60.0)
        self.assertFalse(stale)
        self.assertEqual(reason, "")

        for bad_ts in ("0001-01-01T00:00:00+05:00", "not-a-timestamp"):
            with self.subTest(started_at=bad_ts):
                bad_claim = mod.Claim(
                    version="1.0.0",
                    operation="cut",
                    pid=1,
                    hostname="h",
                    holder="u",
                    started_at=bad_ts,
                )
                stale, reason = mod.claim_is_stale(bad_claim, stale_after=60.0)
                self.assertTrue(stale)
                self.assertEqual(reason, "claim started_at is unparseable")

        # Non-finite or negative stale_after falls back to DEFAULT_STALE_AFTER.
        for bad_limit in (float("nan"), float("inf"), -5.0):
            with self.subTest(stale_after=bad_limit):
                stale, _ = mod.claim_is_stale(future_claim, stale_after=bad_limit)
                self.assertFalse(stale)

    def test_write_claim_atomic_and_cleanup_on_errors(self) -> None:
        mod = load("ops_release_lock_write", LOCK_SCRIPT)
        claim = mod.Claim(
            version="1.2.3",
            operation="cut",
            pid=123,
            hostname="host",
            holder="tester",
            started_at="2026-01-01T00:00:00Z",
        )
        mod.write_claim(self.claim, claim)
        self.assertEqual(self.claim.stat().st_mode & 0o777, 0o600)
        self.assertEqual(mod.read_claim(self.claim), claim)
        self.assertEqual(list(self.state.glob("*.tmp")), [])

        with (
            mock.patch.object(os, "replace", side_effect=OSError("replace boom")),
            self.assertRaises(OSError),
        ):
            mod.write_claim(self.claim, claim)
        self.assertEqual(list(self.state.glob("*.tmp")), [])

        closed_fds: list[int] = []
        created_fds: list[int] = []
        real_mkstemp = tempfile.mkstemp
        real_close = os.close

        def tracking_mkstemp(*args, **kwargs):
            fd, name = real_mkstemp(*args, **kwargs)
            created_fds.append(fd)
            return fd, name

        def tracking_close(fd: int) -> None:
            closed_fds.append(fd)
            real_close(fd)

        with (
            mock.patch.object(tempfile, "mkstemp", side_effect=tracking_mkstemp),
            mock.patch.object(os, "fdopen", side_effect=OSError("fdopen boom")),
            mock.patch.object(os, "close", side_effect=tracking_close),
            self.assertRaises(OSError),
        ):
            mod.write_claim(self.claim, claim)
        self.assertEqual(len(created_fds), 1)
        self.assertIn(created_fds[0], closed_fds)
        self.assertEqual(list(self.state.glob("*.tmp")), [])

    def test_timeout_invalid_values_exit_2(self) -> None:
        subcommands = [
            ("hold", ["--", "true"]),
            ("claim", "begin", "1.0.0", []),
            ("claim", "end", []),
            ("claim", "wait", []),
        ]
        for case in subcommands:
            prefix = case[:-1]
            suffix = case[-1]
            for args in (
                ["--timeout", "nan"],
                ["--timeout", "inf"],
                ["--timeout=-inf"],
                ["--timeout", "-inf"],
                ["--timeout", "-1"],
            ):
                with self.subTest(cmd=prefix, args=args):
                    res = self.run_lock(*prefix, *args, *suffix)
                    self.assertEqual(res.returncode, 2, res.stderr + res.stdout)

    def test_stale_after_and_poll_invalid_values_exit_2(self) -> None:
        for args in (
            ["--stale-after", "nan"],
            ["--stale-after", "-1"],
            ["--stale-after=-inf"],
        ):
            with self.subTest(stale_after=args):
                res = self.run_lock(*args, "claim", "status")
                self.assertEqual(res.returncode, 2, res.stderr + res.stdout)

        for args in (
            ["--poll", "0"],
            ["--poll", "-1"],
            ["--poll", "nan"],
            ["--poll", "inf"],
            ["--poll=-inf"],
        ):
            with self.subTest(poll=args):
                res = self.run_lock("claim", "wait", *args)
                self.assertEqual(res.returncode, 2, res.stderr + res.stdout)

    def test_nonblock_and_timeout_rules(self) -> None:
        # Rejected in hold only.
        res = self.run_lock("hold", "--nonblock", "--timeout", "1", "--", "true")
        self.assertEqual(res.returncode, 2, res.stderr)
        self.assertIn("--nonblock", res.stderr)

        # claim begin/end default --timeout 30.0 so --nonblock must keep working.
        begin = self.run_lock("claim", "begin", "1.0.5", "--nonblock")
        self.assertEqual(begin.returncode, 0, begin.stderr)
        end = self.run_lock("claim", "end", "--version", "1.0.5", "--nonblock")
        self.assertEqual(end.returncode, 0, end.stderr)

    def test_cmd_hold_exec_errors_and_signal_exit_code(self) -> None:
        mod = load("ops_release_lock_hold", LOCK_SCRIPT)
        base_ns = argparse.Namespace(nonblock=False, timeout=None, command=["--", "prog"])
        with mock.patch.dict(os.environ, self.env):
            with mock.patch.object(
                subprocess, "run", side_effect=PermissionError("denied")
            ):
                self.assertEqual(mod.cmd_hold(base_ns), 126)
            with mock.patch.object(
                subprocess, "run", side_effect=IsADirectoryError("is a dir")
            ):
                self.assertEqual(mod.cmd_hold(base_ns), 126)
            with mock.patch.object(
                subprocess, "run", side_effect=FileNotFoundError("missing")
            ):
                self.assertEqual(mod.cmd_hold(base_ns), 127)
            with mock.patch.object(
                subprocess,
                "run",
                return_value=subprocess.CompletedProcess(["prog"], -15),
            ):
                self.assertEqual(mod.cmd_hold(base_ns), 143)

        sig_res = self.run_lock(
            "hold",
            "--",
            sys.executable,
            "-c",
            "import os, signal; os.kill(os.getpid(), signal.SIGTERM)",
        )
        self.assertEqual(sig_res.returncode, 128 + signal.SIGTERM, sig_res.stderr)

    def test_symlink_lockfile_exits_1_cleanly(self) -> None:
        target = self.state / "real.lock"
        target.write_text("", encoding="utf-8")
        self.lock.symlink_to(target)

        for cmd in (
            ("hold", "--", "true"),
            ("claim", "begin", "1.0.9"),
            ("claim", "end"),
        ):
            with self.subTest(cmd=cmd):
                res = self.run_lock(*cmd)
                self.assertEqual(res.returncode, 1, res.stderr + res.stdout)
                self.assertIn("ops_release_lock:", res.stderr)

        # Also exercise stale-clear path in claim wait.
        self.claim.write_text(
            json.dumps(
                {
                    "schema": 1,
                    "version": "1.0.9",
                    "operation": "cut",
                    "pid": 12345,
                    "hostname": "host",
                    "holder": "holder",
                    "started_at": "2000-01-01T00:00:00Z",
                    "note": "",
                }
            ),
            encoding="utf-8",
        )
        wait_res = self.run_lock("claim", "wait", "--timeout", "1")
        self.assertEqual(wait_res.returncode, 1, wait_res.stderr + wait_res.stdout)
        self.assertIn("ops_release_lock:", wait_res.stderr)

    def test_with_flock_cleanup_on_keyboard_interrupt(self) -> None:
        mod = load("ops_release_lock_guard", LOCK_SCRIPT)
        with mock.patch.dict(os.environ, self.env):
            guard = mod.with_flock(timeout=1.0)
            with (
                mock.patch.object(
                    mod, "acquire_flock", side_effect=KeyboardInterrupt
                ),
                mock.patch.object(mod.fcntl, "flock") as mock_flock,
            ):
                with self.assertRaises(KeyboardInterrupt):
                    guard.__enter__()
                mock_flock.assert_not_called()
                self.assertEqual(guard.fd, -1)
                self.assertFalse(guard.locked)

            # Manual __exit__ with an open fd but locked=False closes without LOCK_UN.
            real_fd = os.open(self.lock, os.O_RDWR | os.O_CREAT, 0o600)
            guard2 = mod.with_flock(timeout=1.0)
            guard2.fd = real_fd
            guard2.locked = False
            with mock.patch.object(mod.fcntl, "flock") as mock_flock:
                guard2.__exit__(None, None, None)
                mock_flock.assert_not_called()
            self.assertEqual(guard2.fd, -1)
            with self.assertRaises(OSError) as ctx:
                os.fstat(real_fd)
            self.assertEqual(ctx.exception.errno, errno.EBADF)

    def test_claim_from_dict_and_pid_alive_bounds(self) -> None:
        mod = load("ops_release_lock_pid_bounds", LOCK_SCRIPT)
        base = {
            "schema": 1,
            "version": "1.0.0",
            "operation": "cut",
            "started_at": "2099-01-01T00:00:00Z",
        }
        for bad_pid in (
            2**31,
            2**63,
            10**20,
            10**400,
            0,
            -5,
            "42\n",
            " 42 ",
            "١٢",
            True,
            False,
        ):
            with self.subTest(bad_pid=bad_pid):
                with self.assertRaises((TypeError, ValueError)):
                    mod.Claim.from_dict({**base, "pid": bad_pid})
                self.claim.write_text(
                    json.dumps({**base, "pid": bad_pid}), encoding="utf-8"
                )
                self.assertIsNone(mod.read_claim(self.claim))

        for good_pid, expected in (
            (1, 1),
            (12345, 12345),
            ("12345", 12345),
            (2**31 - 1, 2**31 - 1),
        ):
            with self.subTest(good_pid=good_pid):
                parsed = mod.Claim.from_dict({**base, "pid": good_pid})
                self.assertEqual(parsed.pid, expected)

        for bad_alive_pid in (2**31, 2**63, 10**20, 10**400, 0, -5, True, False, "42"):
            with self.subTest(bad_alive_pid=bad_alive_pid):
                self.assertFalse(mod.pid_alive(bad_alive_pid))

        with mock.patch.object(mod.os, "kill", side_effect=OverflowError):
            self.assertFalse(mod.pid_alive(12345))

    def test_claim_end_cli_handles_overflowing_pid(self) -> None:
        self.claim.write_text(
            json.dumps(
                {
                    "schema": 1,
                    "version": "1.0.0",
                    "operation": "cut",
                    "pid": 2147483648,
                    "hostname": "host",
                    "holder": "holder",
                    "started_at": "2099-01-01T00:00:00Z",
                    "note": "",
                }
            ),
            encoding="utf-8",
        )
        res = self.run_lock("claim", "end", "--version", "1.0.0")
        self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
        self.assertNotIn("OverflowError", res.stderr + res.stdout)
        self.assertIn("claim: none", res.stdout)

    def test_claim_wait_poll_cap_cli(self) -> None:
        for bad_poll in ("1e10", "1e308", "3601"):
            with self.subTest(poll=bad_poll):
                res = self.run_lock("claim", "wait", "--poll", bad_poll)
                self.assertEqual(res.returncode, 2, res.stderr + res.stdout)
                self.assertNotIn("OverflowError", res.stderr + res.stdout)
                self.assertIn("ops_release_lock:", res.stderr)

        ok = self.run_lock("claim", "wait", "--poll", "3600")
        self.assertEqual(ok.returncode, 0, ok.stderr + ok.stdout)
        self.assertIn("claim: none", ok.stdout)

    def test_cmd_claim_wait_clamps_sleep_to_deadline(self) -> None:
        mod = load("ops_release_lock_wait_clamp", LOCK_SCRIPT)
        self.claim.write_text(
            json.dumps(
                {
                    "schema": 1,
                    "version": "1.0.0",
                    "operation": "cut",
                    "pid": 12345,
                    "hostname": "host",
                    "holder": "holder",
                    "started_at": "2099-01-01T00:00:00Z",
                    "note": "",
                }
            ),
            encoding="utf-8",
        )
        ns = argparse.Namespace(
            version=None, timeout=5.0, stale_after=3600.0, poll=60.0
        )
        with (
            mock.patch.dict(os.environ, self.env),
            mock.patch.object(
                mod.time, "monotonic", side_effect=[100.0, 100.0, 100.5, 105.0]
            ),
            mock.patch.object(mod.time, "sleep") as mock_sleep,
        ):
            rc = mod.cmd_claim_wait(ns)
        self.assertEqual(rc, mod.EX_TIMEOUT)
        mock_sleep.assert_called_once_with(4.5)

        with (
            mock.patch.dict(os.environ, self.env),
            mock.patch.object(
                mod.time, "monotonic", side_effect=[100.0, 104.9, 105.2, 105.2]
            ),
            mock.patch.object(mod.time, "sleep") as mock_sleep,
        ):
            rc = mod.cmd_claim_wait(ns)
        self.assertEqual(rc, mod.EX_TIMEOUT)
        mock_sleep.assert_called_once_with(0.0)


if __name__ == "__main__":
    unittest.main()
