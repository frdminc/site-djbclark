"""Unit tests for roles/tart_route/files/orchard-launch.py hardening checks."""

from __future__ import annotations

import importlib.util
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "roles" / "tart_route" / "files" / "orchard-launch.py"


def _load_module():
    spec = importlib.util.spec_from_file_location("orchard_launch", SCRIPT)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


launch = _load_module()


class _RecordingStdin:
    def __init__(self) -> None:
        self.chunks: list[str] = []
        self.closed = False

    def write(self, data: str) -> int:
        self.chunks.append(data)
        return len(data)

    def close(self) -> None:
        self.closed = True

    def value(self) -> str:
        return "".join(self.chunks)


class _FakeProc:
    def __init__(self, pid: int = 1234) -> None:
        self.pid = pid
        self.stdin = _RecordingStdin()
        self.terminated = False
        self.killed = False

    def poll(self):
        return None

    def terminate(self) -> None:
        self.terminated = True

    def kill(self) -> None:
        self.killed = True

    def wait(self, timeout=None) -> int:
        return 0


class _FakeThread:
    def __init__(self, target=None, args=(), kwargs=None, daemon=None) -> None:
        self.target = target

    def start(self) -> None:
        # Never spawn the background route watcher during unit tests.
        return None


class OrchardLaunchTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmpdir.cleanup)
        self.here = Path(self._tmpdir.name)
        self.cert = self.here / "controller" / "controller.crt"
        self.cert.parent.mkdir(parents=True)
        self.cert.write_bytes(
            b"-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----\n"
        )
        self.config = self.here / "orchard.yml"
        self.stop_event = threading.Event()
        self.failed_event = threading.Event()

    def _run_with_stubs(
        self,
        *,
        bootstrap_stdout: str = "orchard-bootstrap-token-dummy\n",
        bootstrap_rc: int = 0,
        set_stop_on_bootstrap: bool = False,
        set_failed_on_bootstrap: bool = False,
        set_stop_on_owns_listener_call: int | None = None,
        set_failed_on_owns_listener_call: int | None = None,
        stop_event_on_wait: bool = True,
    ) -> tuple[
        int, list[tuple[list[str], str]], list[tuple[str, _FakeProc]], list[int], int
    ]:
        spawned: list[tuple[list[str], str]] = []
        children: list[tuple[str, _FakeProc]] = []
        terminate_calls: list[int] = []
        owns_calls = 0

        def fake_spawn(
            argv, tag, env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL
        ):
            proc = _FakeProc(pid=1000 + len(spawned))
            spawned.append((list(argv), tag))
            children.append((tag, proc))
            return proc

        def fake_run(argv, **kwargs):
            if set_failed_on_bootstrap:
                self.failed_event.set()
            if set_stop_on_bootstrap:
                self.stop_event.set()
            return subprocess.CompletedProcess(
                argv, bootstrap_rc, stdout=bootstrap_stdout, stderr=""
            )

        def fake_owns_listener(controller) -> bool:
            nonlocal owns_calls
            owns_calls += 1
            if set_failed_on_owns_listener_call == owns_calls:
                self.failed_event.set()
            if set_stop_on_owns_listener_call == owns_calls:
                self.stop_event.set()
            return True

        def fake_terminate(rc: int) -> int:
            terminate_calls.append(rc)
            self.stop_event.set()
            return rc

        orig_wait = self.stop_event.wait

        def fake_wait(timeout=None) -> bool:
            if stop_event_on_wait and timeout is None:
                return True
            return orig_wait(timeout)

        self.stop_event.wait = fake_wait  # type: ignore[method-assign]

        with (
            mock.patch.object(launch, "HERE", self.here),
            mock.patch.object(launch, "CONFIG", self.config),
            mock.patch.object(launch, "DATA_DIR", self.cert.parent),
            mock.patch.object(launch, "CERT", self.cert),
            mock.patch.object(launch, "stop", self.stop_event),
            mock.patch.object(launch, "failed", self.failed_event),
            mock.patch.object(launch, "children", children),
            mock.patch.object(launch, "port_in_use", return_value=False),
            mock.patch.object(launch, "wait_listening", return_value=True),
            mock.patch.object(launch, "wait_controller_context", return_value=True),
            mock.patch.object(launch, "owns_listener", side_effect=fake_owns_listener),
            mock.patch.object(launch, "spawn", side_effect=fake_spawn),
            mock.patch.object(launch, "terminate", side_effect=fake_terminate),
            mock.patch.object(launch.threading, "Thread", _FakeThread),
            mock.patch.object(launch.subprocess, "run", side_effect=fake_run),
        ):
            rc = launch.run()
        return rc, spawned, children, terminate_calls, owns_calls

    def test_worker_passes_no_pki_flag(self) -> None:
        rc, spawned, children, terminate_calls, owns_calls = self._run_with_stubs()
        self.assertEqual(rc, 0)
        self.assertEqual(terminate_calls, [0])
        self.assertEqual(owns_calls, 1)
        self.assertEqual([tag for _, tag in spawned], ["controller", "worker"])

        worker_argv = spawned[1][0]
        self.assertEqual(worker_argv[1:3], ["worker", "run"])
        self.assertIn("--no-pki", worker_argv)
        self.assertLess(worker_argv.index("--no-pki"), worker_argv.index(launch.URL))
        self.assertIn("--bootstrap-token-stdin", worker_argv)
        self.assertEqual(
            children[1][1].stdin.value(), "orchard-bootstrap-token-dummy\n"
        )
        self.assertTrue(children[1][1].stdin.closed)

    def test_missing_bootstrap_token_prefix_refuses_worker(self) -> None:
        rc, spawned, _children, terminate_calls, owns_calls = self._run_with_stubs(
            bootstrap_stdout="not-a-bootstrap-token\n",
        )
        self.assertEqual(rc, 1)
        self.assertEqual(terminate_calls, [1])
        self.assertEqual(owns_calls, 0)
        self.assertEqual([tag for _, tag in spawned], ["controller"])

    def test_stop_set_before_owns_listener_skips_worker(self) -> None:
        rc, spawned, _children, terminate_calls, owns_calls = self._run_with_stubs(
            set_stop_on_bootstrap=True,
        )
        self.assertEqual(rc, 0)
        self.assertEqual(terminate_calls, [0])
        self.assertEqual(owns_calls, 0)
        self.assertEqual([tag for _, tag in spawned], ["controller"])

    def test_failed_and_stop_before_owns_listener_exits_one(self) -> None:
        rc, spawned, _children, terminate_calls, owns_calls = self._run_with_stubs(
            set_stop_on_bootstrap=True,
            set_failed_on_bootstrap=True,
        )
        self.assertEqual(rc, 1)
        self.assertEqual(terminate_calls, [1])
        self.assertEqual(owns_calls, 0)
        self.assertEqual([tag for _, tag in spawned], ["controller"])

    def test_stop_set_during_owns_listener_skips_worker(self) -> None:
        rc, spawned, _children, terminate_calls, owns_calls = self._run_with_stubs(
            set_stop_on_owns_listener_call=1,
        )
        self.assertEqual(rc, 0)
        self.assertEqual(terminate_calls, [0])
        self.assertEqual(owns_calls, 1)
        self.assertEqual([tag for _, tag in spawned], ["controller"])

    def test_failed_and_stop_during_owns_listener_exits_one(self) -> None:
        rc, spawned, _children, terminate_calls, owns_calls = self._run_with_stubs(
            set_stop_on_owns_listener_call=1,
            set_failed_on_owns_listener_call=1,
        )
        self.assertEqual(rc, 1)
        self.assertEqual(terminate_calls, [1])
        self.assertEqual(owns_calls, 1)
        self.assertEqual([tag for _, tag in spawned], ["controller"])


if __name__ == "__main__":
    unittest.main()
