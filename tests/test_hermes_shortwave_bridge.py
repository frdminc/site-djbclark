"""Unit tests for bin/hermes_shortwave_bridge.py hardening."""

from __future__ import annotations

import datetime as dt
import fcntl
import importlib.util
import io
import json
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock


def _load_bridge():
    script = (
        Path(__file__).resolve().parents[1] / "bin" / "hermes_shortwave_bridge.py"
    )
    spec = importlib.util.spec_from_file_location("hermes_shortwave_bridge", script)
    if spec is None or spec.loader is None:
        raise RuntimeError("unable to load hermes_shortwave_bridge")
    module = importlib.util.module_from_spec(spec)
    sys.modules["hermes_shortwave_bridge"] = module
    spec.loader.exec_module(module)
    return module


bridge = _load_bridge()


class BridgeTestBase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_path = Path(self._tmp.name)
        self._old_umask = os.umask(0o022)
        os.umask(self._old_umask)

    def tearDown(self) -> None:
        os.umask(self._old_umask)
        self._tmp.cleanup()

    def _write_snapshot(
        self,
        name: str = "latest.json",
        received_at: str = "2026-12-20T12:00:00Z",
    ) -> Path:
        path = self.tmp_path / name
        path.write_text(
            json.dumps({"received_at": received_at, "todos": []}), encoding="utf-8"
        )
        return path

    def _write_activation(self, run_id: str, captured_at: str) -> Path:
        path = self.tmp_path / "ready-cutover-after.json"
        body = bridge.seal(
            {
                "ok": True,
                "mode": "gateway-ready",
                "run_id": run_id,
                "hostname": bridge.TARGET_HOST,
                "before": {
                    "platform": "systemd",
                    "target": "hermes-gateway.service",
                    "held": True,
                    "running": False,
                    "captured_at_utc": "2026-12-20T11:55:00Z",
                },
                "after": {
                    "platform": "systemd",
                    "target": "hermes-gateway.service",
                    "held": False,
                    "running": True,
                    "loop_tick_ready": True,
                    "captured_at_utc": captured_at,
                },
            }
        )
        path.write_bytes(bridge.canonical(body))
        path.chmod(0o600)
        return path


class HelperAndJsonTests(BridgeTestBase):
    def test_has_ctrl_and_sanitize(self) -> None:
        for sample in ("a\nb", "a\rb", "a\tb", "a\x00b", "a\x1bb", "a\x7fb", "a\x9bb"):
            self.assertTrue(bridge._has_ctrl(sample))
            cleaned = bridge._sanitize(sample)
            self.assertFalse(bridge._has_ctrl(cleaned))
        self.assertFalse(bridge._has_ctrl("run-2026-12-20"))
        self.assertEqual(bridge._sanitize("bad\x1b[31m\nmsg"), "bad\\x1b[31m\\x0amsg")

    def test_safe_home_and_coerce_cli_path(self) -> None:
        with mock.patch.dict(os.environ, {"HOME": "/virtual/user"}, clear=False):
            self.assertEqual(bridge._safe_home(), Path("/virtual/user"))
            self.assertEqual(
                bridge._coerce_cli_path("~/snap.json"),
                Path("/virtual/user/snap.json"),
            )
            self.assertEqual(
                bridge._coerce_cli_path("~///nested/root/", allow_trailing_slash=True),
                Path("/virtual/user/nested/root/"),
            )
            self.assertEqual(bridge._coerce_cli_path("~"), Path("/virtual/user"))
            with self.assertRaises(ValueError):
                bridge._coerce_cli_path("~other/snap.json")
            with self.assertRaises(ValueError):
                bridge._coerce_cli_path("~/snap.json/", allow_trailing_slash=False)

        for bad_home in ("", "   ", " /virtual/user", "/virtual/user\n", "rel/home"):
            with mock.patch.dict(os.environ, {"HOME": bad_home}, clear=False):
                self.assertIsNone(bridge._safe_home())
                with self.assertRaises(ValueError):
                    bridge._coerce_cli_path("~/snap.json")

        with mock.patch.dict(os.environ, {}, clear=True):
            self.assertIsNone(bridge._safe_home())
            with self.assertRaises(ValueError):
                bridge._coerce_cli_path("~")

        for bad_path in ("", "   ", " /a", "/a ", "/a\nb", "/a\x00b", "/a/"):
            with self.assertRaises(ValueError):
                bridge._coerce_cli_path(bad_path, allow_trailing_slash=False)

        self.assertEqual(
            bridge._coerce_cli_path("/a/b/", allow_trailing_slash=True),
            Path("/a/b/"),
        )
        self.assertEqual(
            bridge._coerce_cli_path("/dir with spaces/file.json"),
            Path("/dir with spaces/file.json"),
        )

    def test_canonical_rejects_nonfinite(self) -> None:
        for bad in (float("nan"), float("inf"), float("-inf")):
            with self.assertRaises(ValueError):
                bridge.canonical({"value": bad})

    def test_object_rejects_malformed_and_nonfinite_inputs(self) -> None:
        self.assertEqual(bridge._object(b'{"ok": true, "n": 1.5}'), {"ok": True, "n": 1.5})
        bad_payloads = [
            b'{"n": 1e999}',
            b'{"n": -1e999}',
            b'{"n": NaN}',
            b'{"n": Infinity}',
            b'{"n": -Infinity}',
            b'{"a": 1, "a": 2}',
            b'{"a": "\xff"}',
            b"[1, 2, 3]",
            b"null",
            b'"text"',
            b"42",
        ]
        for payload in bad_payloads:
            with self.subTest(payload=payload):
                with self.assertRaises(ValueError):
                    bridge._object(payload)
        with self.assertRaises(ValueError):
            bridge._object('{"ok": true}')  # type: ignore[arg-type]
        with mock.patch.object(
            bridge.json, "loads", side_effect=RecursionError("too deep")
        ):
            with self.assertRaises(ValueError):
                bridge._object(b"{}")

    def test_utc_and_snapshot_timestamp_reject_overflow_and_naive(self) -> None:
        for bad in (
            "0001-01-01T00:00:00+05:00",
            "2026-12-20T12:00:00",
            "9999-12-31T23:59:59-05:00",
            "not-a-timestamp",
        ):
            with self.subTest(value=bad):
                with self.assertRaises(ValueError):
                    bridge.utc(bad)
                payload = json.dumps({"received_at": bad}).encode("utf-8")
                with self.assertRaises(ValueError):
                    bridge._snapshot_timestamp(payload)

        parsed = bridge.utc("2026-12-20T12:00:00Z")
        self.assertEqual(parsed.tzinfo, dt.timezone.utc)
        self.assertEqual(
            bridge._snapshot_timestamp(
                json.dumps({"received_at": "2026-12-20T07:00:00-05:00"}).encode("utf-8")
            ),
            "2026-12-20T12:00:00Z",
        )


class FilePrimitiveTests(BridgeTestBase):
    def test_secure_read_flags_and_fd_cleanup(self) -> None:
        target = self.tmp_path / "record.json"
        target.write_bytes(b'{"a":1}')
        target.chmod(0o600)

        seen_flags = []
        real_open = os.open

        def spy_open(path, flags, *args, **kwargs):
            if Path(path) == target:
                seen_flags.append(flags)
            return real_open(path, flags, *args, **kwargs)

        with mock.patch.object(bridge.os, "open", side_effect=spy_open):
            self.assertEqual(bridge._secure_read(target), b'{"a":1}')
        self.assertEqual(len(seen_flags), 1)
        self.assertTrue(seen_flags[0] & bridge._O_NOFOLLOW)
        self.assertTrue(seen_flags[0] & bridge._O_NONBLOCK)
        self.assertTrue(seen_flags[0] & bridge._O_CLOEXEC)

        target.chmod(0o644)
        closed_fds = []
        real_close = os.close

        def spy_close(fd):
            closed_fds.append(fd)
            return real_close(fd)

        with mock.patch.object(bridge.os, "close", side_effect=spy_close):
            with self.assertRaises(ValueError):
                bridge._secure_read(target)
        self.assertEqual(len(closed_fds), 1)

        fifo = self.tmp_path / "record.fifo"
        os.mkfifo(fifo, 0o600)
        with self.assertRaises(ValueError):
            bridge._secure_read(fifo)

        link = self.tmp_path / "record.link"
        link.symlink_to(target)
        with self.assertRaises(OSError):
            bridge._secure_read(link)

    def test_sync_dir_uses_nofollow_and_cloexec(self) -> None:
        seen_flags = []
        real_open = os.open

        def spy_open(path, flags, *args, **kwargs):
            if Path(path) == self.tmp_path:
                seen_flags.append(flags)
            return real_open(path, flags, *args, **kwargs)

        with mock.patch.object(bridge.os, "open", side_effect=spy_open):
            bridge._sync_dir(self.tmp_path)
        self.assertEqual(len(seen_flags), 1)
        self.assertTrue(seen_flags[0] & bridge._O_DIRECTORY)
        self.assertTrue(seen_flags[0] & bridge._O_NOFOLLOW)
        self.assertTrue(seen_flags[0] & bridge._O_CLOEXEC)

    def test_publish_refuses_symlinks_sets_0600_and_cleans_up_on_base_exception(
        self,
    ) -> None:
        real_file = self.tmp_path / "real.json"
        real_file.write_bytes(b"old")
        symlink = self.tmp_path / "current"
        symlink.symlink_to(real_file)
        for replace in (False, True):
            with self.assertRaises(ValueError):
                bridge._publish(symlink, b"new", replace=replace)
        self.assertEqual(real_file.read_bytes(), b"old")

        link_dir = self.tmp_path / "linkdir"
        link_dir.symlink_to(self.tmp_path)
        with self.assertRaises(ValueError):
            bridge._publish(link_dir / "out.json", b"data")

        fchmod_calls = []
        real_fchmod = os.fchmod

        def spy_fchmod(fd, mode):
            fchmod_calls.append(mode)
            return real_fchmod(fd, mode)

        dest = self.tmp_path / "published.json"
        with mock.patch.object(bridge.os, "fchmod", side_effect=spy_fchmod):
            bridge._publish(dest, b"payload")
        self.assertEqual(fchmod_calls, [0o600])
        self.assertEqual(stat.S_IMODE(dest.stat().st_mode), 0o600)
        self.assertEqual(dest.read_bytes(), b"payload")

        interrupted = self.tmp_path / "interrupted.json"
        before_entries = set(self.tmp_path.iterdir())
        with mock.patch.object(
            bridge.os, "fsync", side_effect=KeyboardInterrupt("stop")
        ):
            with self.assertRaises(KeyboardInterrupt):
                bridge._publish(interrupted, b"partial")
        self.assertEqual(set(self.tmp_path.iterdir()), before_entries)


class PackageAndReceiveTests(BridgeTestBase):
    def test_package_valid_and_rejections(self) -> None:
        snap = self._write_snapshot()
        seen_flags = []
        real_open = os.open

        def spy_open(path, flags, *args, **kwargs):
            if Path(path) == snap:
                seen_flags.append(flags)
            return real_open(path, flags, *args, **kwargs)

        with mock.patch.object(bridge.os, "open", side_effect=spy_open):
            packaged = bridge.package(snap, "run-ok")
        self.assertEqual(packaged["manifest"]["run_id"], "run-ok")
        self.assertEqual(len(seen_flags), 1)
        self.assertTrue(seen_flags[0] & bridge._O_NOFOLLOW)
        self.assertTrue(seen_flags[0] & bridge._O_NONBLOCK)
        self.assertTrue(seen_flags[0] & bridge._O_CLOEXEC)

        for bad_run in ("", "   ", "run\n1", "run\x1b1", 123):
            with self.assertRaises(ValueError):
                bridge.package(snap, bad_run)  # type: ignore[arg-type]

        link = self.tmp_path / "snap.link"
        link.symlink_to(snap)
        with self.assertRaises(OSError):
            bridge.package(link, "run-ok")

        fifo = self.tmp_path / "snap.fifo"
        os.mkfifo(fifo, 0o600)
        with self.assertRaises(ValueError):
            bridge.package(fifo, "run-ok")

        oversized = self.tmp_path / "big.json"
        oversized.write_bytes(b"x" * 128)
        with mock.patch.object(bridge, "MAX_PAYLOAD", 64):
            with self.assertRaises(ValueError):
                bridge.package(oversized, "run-ok")

    def test_receive_valid_replay_lock_and_payload_bounds(self) -> None:
        root = self.tmp_path / "shortwave"
        root.mkdir(mode=0o700)
        run_id = "run-2026-12-20"
        activation_ts = "2026-12-20T12:00:00Z"
        snap = self._write_snapshot(received_at="2026-12-20T11:59:00Z")

        with mock.patch.object(bridge, "now", return_value="2026-12-20T12:00:05Z"):
            req = bridge.package(snap, run_id)

        # Reject non-str and oversized payload_base64 before b64decode.
        for bad_b64 in (
            123,
            b"YWJj",
            "",
            "A" * (((bridge.MAX_PAYLOAD + 2) // 3) * 4 + 1),
            "é" * 4,
        ):
            bad_req = {"manifest": dict(req["manifest"]), "payload_base64": bad_b64}
            with mock.patch.object(
                bridge.base64,
                "b64decode",
                side_effect=AssertionError("b64decode must not run"),
            ):
                with self.assertRaises(ValueError):
                    bridge.receive(root, run_id, activation_ts, bad_req)

        # Refuse symlink lock.
        lock_path = root / ".receiver.lock"
        lock_target = self.tmp_path / "lock-target"
        lock_target.write_bytes(b"")
        lock_path.symlink_to(lock_target)
        with self.assertRaises(OSError):
            bridge.receive(root, run_id, activation_ts, req)
        lock_path.unlink()

        # Refuse FIFO lock without blocking.
        os.mkfifo(lock_path, 0o600)
        with self.assertRaises(ValueError):
            bridge.receive(root, run_id, activation_ts, req)
        lock_path.unlink()

        seen_open_flags = []
        flock_ops = []
        real_open = os.open
        real_flock = fcntl.flock

        def spy_open(path, flags, *args, **kwargs):
            if Path(path) == lock_path:
                seen_open_flags.append(flags)
            return real_open(path, flags, *args, **kwargs)

        def spy_flock(fd, op):
            flock_ops.append(op)
            return real_flock(fd, op)

        with mock.patch.object(bridge.os, "open", side_effect=spy_open):
            with mock.patch.object(bridge.fcntl, "flock", side_effect=spy_flock):
                with mock.patch.object(
                    bridge, "now", return_value="2026-12-20T12:00:10Z"
                ):
                    receipt = bridge.receive(root, run_id, activation_ts, req)

        self.assertTrue(bridge.valid_seal(receipt))
        self.assertEqual(len(seen_open_flags), 1)
        self.assertTrue(seen_open_flags[0] & bridge._O_NONBLOCK)
        self.assertTrue(seen_open_flags[0] & bridge._O_NOFOLLOW)
        self.assertTrue(seen_open_flags[0] & bridge._O_CLOEXEC)
        self.assertEqual(flock_ops, [fcntl.LOCK_EX, fcntl.LOCK_UN])

        # Replay of the same transfer must be rejected and still unlock.
        flock_ops.clear()
        with mock.patch.object(bridge.fcntl, "flock", side_effect=spy_flock):
            with mock.patch.object(
                bridge, "now", return_value="2026-12-20T12:00:20Z"
            ):
                with self.assertRaises(ValueError):
                    bridge.receive(root, run_id, activation_ts, req)
        self.assertEqual(flock_ops, [fcntl.LOCK_EX, fcntl.LOCK_UN])


class MainCliTests(BridgeTestBase):
    def _run_main(self, argv):
        stdout = io.StringIO()
        stderr = io.StringIO()
        with mock.patch.object(sys, "stdout", stdout):
            with mock.patch.object(sys, "stderr", stderr):
                code = bridge.main(argv)
        return code, stdout.getvalue(), stderr.getvalue()

    def test_main_rejects_empty_cli_paths_and_ctrl_run_id(self) -> None:
        cases = [
            ["package", "--snapshot", "", "--run-id", "run-1"],
            ["package", "--snapshot", "snap.json/", "--run-id", "run-1"],
            ["package", "--snapshot", "snap.json", "--run-id", "   "],
            ["package", "--snapshot", "snap.json", "--run-id", "run\n1"],
            ["package", "--snapshot", "snap.json", "--run-id", "run\x1b[31m"],
            [
                "receive",
                "--root",
                "",
                "--run-id",
                "run-1",
                "--activation",
                "ready.json",
            ],
            [
                "evidence",
                "--root",
                str(self.tmp_path),
                "--run-id",
                "run-1",
                "--activation",
                "",
            ],
            [
                "evidence",
                "--root",
                str(self.tmp_path),
                "--run-id",
                "run-1",
                "--activation",
                "ready.json/",
            ],
        ]
        for argv in cases:
            with self.subTest(argv=argv):
                code, out, err = self._run_main(argv)
                self.assertEqual(code, 2)
                self.assertEqual(out, "")
                self.assertIn("hermes-shortwave-bridge:", err)

    def test_main_allows_trailing_slash_on_root_and_packages_valid_snapshot(
        self,
    ) -> None:
        snap = self._write_snapshot()
        code, out, err = self._run_main(
            ["package", "--snapshot", str(snap), "--run-id", "run-1"]
        )
        self.assertEqual(code, 0)
        self.assertEqual(err, "")
        parsed = json.loads(out)
        self.assertEqual(parsed["manifest"]["run_id"], "run-1")

        root = self.tmp_path / "shortwave"
        root.mkdir(mode=0o700)
        activation_ts = "2026-12-20T12:00:00Z"
        activation = self._write_activation("run-1", activation_ts)
        with mock.patch.object(bridge.socket, "gethostname", return_value="vps-hub"):
            code, out, err = self._run_main(
                [
                    "evidence",
                    "--root",
                    str(root) + "/",
                    "--run-id",
                    "run-1",
                    "--activation",
                    str(activation),
                ]
            )
        # Fails only because receipts dir does not exist yet, not because of trailing '/'.
        self.assertEqual(code, 2)
        self.assertNotIn("must not end with '/'", err)

    def test_main_sanitizes_stderr_and_handles_keyboard_interrupt(self) -> None:
        with mock.patch.object(
            bridge,
            "package",
            side_effect=ValueError("bad\x1b[31m\ninput\x00tail"),
        ):
            code, out, err = self._run_main(
                ["package", "--snapshot", "snap.json", "--run-id", "run-1"]
            )
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertNotIn("\x1b", err)
        self.assertNotIn("\x00", err)
        self.assertEqual(err.count("\n"), 1)
        self.assertIn("\\x1b[31m\\x0ainput\\x00tail", err)

        with mock.patch.object(bridge, "package", side_effect=KeyboardInterrupt):
            code, out, err = self._run_main(
                ["package", "--snapshot", "snap.json", "--run-id", "run-1"]
            )
        self.assertEqual(code, 130)
        self.assertEqual(out, "")
        self.assertIn("interrupted", err)


if __name__ == "__main__":
    unittest.main()
