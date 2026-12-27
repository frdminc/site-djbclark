"""Tests for bin/check_hostnames.py hostname auditing and subprocess guards."""

from __future__ import annotations

import importlib.util
import os
import runpy
import stat
import subprocess
import sys
from pathlib import Path
from unittest import mock

import pytest

REPO = Path(__file__).resolve().parents[1]
SCRIPT = REPO / "bin" / "check_hostnames.py"


def _load_module():
    spec = importlib.util.spec_from_file_location("check_hostnames", SCRIPT)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


ch = _load_module()


def _cp(
    args: list[str], returncode: int = 0, stdout: str = "", stderr: str = ""
) -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess(
        args=args, returncode=returncode, stdout=stdout, stderr=stderr
    )


def _write_exec(path: Path, body: str) -> None:
    path.write_text(body, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR)


class TestAuditMacHostname:
    def test_skips_on_non_darwin(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(ch, "is_darwin", lambda: False)
        with mock.patch.object(ch.subprocess, "run") as run_mock:
            assert ch.audit_mac_hostname() is True
            run_mock.assert_not_called()

    def test_all_match_returns_true_with_errors_replace(
        self, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        monkeypatch.setattr(ch, "is_darwin", lambda: True)
        seen_kwargs: list[dict[str, object]] = []

        def fake_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
            seen_kwargs.append(kwargs)
            return _cp(cmd, returncode=0, stdout=f"{ch.TARGET_MAC_NAME}\n")

        with mock.patch.object(ch.subprocess, "run", side_effect=fake_run) as run_mock:
            assert ch.audit_mac_hostname() is True
            assert run_mock.call_count == 3

        assert all(kw.get("errors") == "replace" for kw in seen_kwargs)
        assert f"macOS names match '{ch.TARGET_MAC_NAME}'" in capsys.readouterr().out

    def test_mismatch_prints_fix_commands_and_returns_false(
        self, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        monkeypatch.setattr(ch, "is_darwin", lambda: True)
        values = {
            "ComputerName": ch.TARGET_MAC_NAME,
            "LocalHostName": "wrong-local",
            "HostName": "wrong-host",
        }

        def fake_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
            assert kwargs.get("errors") == "replace"
            return _cp(cmd, returncode=0, stdout=f"{values[cmd[2]]}\n")

        with mock.patch.object(ch.subprocess, "run", side_effect=fake_run):
            assert ch.audit_mac_hostname() is False

        out = capsys.readouterr().out
        assert f"sudo scutil --set LocalHostName '{ch.TARGET_MAC_NAME}'" in out
        assert f"sudo scutil --set HostName '{ch.TARGET_MAC_NAME}'" in out
        assert "sudo scutil --set ComputerName" not in out

    @pytest.mark.parametrize(
        "outcome",
        [
            _cp(["scutil"], returncode=1, stdout=f"{ch.TARGET_MAC_NAME}\n"),
            _cp(["scutil"], returncode=0, stdout="   \n"),
            subprocess.TimeoutExpired(cmd=["scutil"], timeout=5),
            OSError("scutil missing"),
            ValueError("bad decode"),
        ],
    )
    def test_failures_yield_unknown_and_return_false(
        self,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
        outcome: object,
    ) -> None:
        monkeypatch.setattr(ch, "is_darwin", lambda: True)

        def fake_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
            assert kwargs.get("errors") == "replace"
            if isinstance(outcome, Exception):
                raise outcome
            assert isinstance(outcome, subprocess.CompletedProcess)
            return outcome

        with mock.patch.object(ch.subprocess, "run", side_effect=fake_run):
            assert ch.audit_mac_hostname() is False

        out = capsys.readouterr().out
        for key in ("ComputerName", "LocalHostName", "HostName"):
            assert f"Current {key}: unknown" in out


class TestAuditLocalLinuxHostname:
    def test_skips_on_non_linux(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(ch, "is_linux", lambda: False)
        with mock.patch.object(ch.subprocess, "run") as run_mock:
            assert ch.audit_local_linux_hostname("vps-hub") is True
            run_mock.assert_not_called()

    def test_aligned_returns_true_without_sudo(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(ch, "is_linux", lambda: True)

        def fake_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
            assert cmd == ["hostname"]
            assert kwargs.get("errors") == "replace"
            return _cp(cmd, returncode=0, stdout="vps-hub\n")

        with mock.patch.object(ch.subprocess, "run", side_effect=fake_run) as run_mock:
            assert ch.audit_local_linux_hostname("vps-hub") is True
            assert run_mock.call_count == 1

    def test_mismatch_reconciles_with_double_dash_success(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(ch, "is_linux", lambda: True)
        calls: list[list[str]] = []

        def fake_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
            assert kwargs.get("errors") == "replace"
            calls.append(cmd)
            if cmd == ["hostname"]:
                return _cp(cmd, returncode=0, stdout="old-host\n")
            return _cp(cmd, returncode=0)

        with mock.patch.object(ch.subprocess, "run", side_effect=fake_run):
            assert ch.audit_local_linux_hostname("vps-hub") is True

        assert calls == [
            ["hostname"],
            ["sudo", "-n", "hostnamectl", "set-hostname", "--", "vps-hub"],
        ]

    @pytest.mark.parametrize(
        "sudo_outcome",
        [
            _cp(["sudo"], returncode=1, stderr="password required"),
            OSError("sudo missing"),
            subprocess.TimeoutExpired(cmd=["sudo"], timeout=5),
            ValueError("decode failed"),
        ],
    )
    def test_mismatch_reconcile_failure_returns_false(
        self, monkeypatch: pytest.MonkeyPatch, sudo_outcome: object
    ) -> None:
        monkeypatch.setattr(ch, "is_linux", lambda: True)

        def fake_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
            assert kwargs.get("errors") == "replace"
            if cmd == ["hostname"]:
                return _cp(cmd, returncode=0, stdout="old-host\n")
            assert cmd == ["sudo", "-n", "hostnamectl", "set-hostname", "--", "vps-hub"]
            if isinstance(sudo_outcome, Exception):
                raise sudo_outcome
            assert isinstance(sudo_outcome, subprocess.CompletedProcess)
            return sudo_outcome

        with mock.patch.object(ch.subprocess, "run", side_effect=fake_run):
            assert ch.audit_local_linux_hostname("vps-hub") is False

    @pytest.mark.parametrize(
        "hostname_outcome",
        [
            _cp(["hostname"], returncode=1, stdout="vps-hub\n"),
            _cp(["hostname"], returncode=0, stdout="  \n"),
            OSError("hostname failed"),
            subprocess.TimeoutExpired(cmd=["hostname"], timeout=5),
            ValueError("bad bytes"),
        ],
    )
    def test_hostname_failure_treated_as_unknown(
        self,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
        hostname_outcome: object,
    ) -> None:
        monkeypatch.setattr(ch, "is_linux", lambda: True)
        calls: list[list[str]] = []

        def fake_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
            assert kwargs.get("errors") == "replace"
            calls.append(cmd)
            if cmd == ["hostname"]:
                if isinstance(hostname_outcome, Exception):
                    raise hostname_outcome
                assert isinstance(hostname_outcome, subprocess.CompletedProcess)
                return hostname_outcome
            return _cp(cmd, returncode=1)

        with mock.patch.object(ch.subprocess, "run", side_effect=fake_run):
            assert ch.audit_local_linux_hostname("vps-hub") is False

        assert "Current Linux Hostname: unknown" in capsys.readouterr().out
        assert calls[1] == ["sudo", "-n", "hostnamectl", "set-hostname", "--", "vps-hub"]

    @pytest.mark.parametrize(
        "bad_name",
        ["-bad", "--help", "a b", "bad\n", "", "a\x00b", "bad\x1b[31m", "bad\x7f"],
    )
    def test_unsafe_expected_name_rejected_without_sudo(
        self,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
        bad_name: str,
    ) -> None:
        monkeypatch.setattr(ch, "is_linux", lambda: True)
        with mock.patch.object(ch.subprocess, "run") as run_mock:
            assert ch.audit_local_linux_hostname(bad_name) is False
            run_mock.assert_not_called()
        assert "Invalid expected Linux hostname" in capsys.readouterr().out


class TestAuditRemoteLinuxHosts:
    def test_aligned_and_mismatched_and_double_dash(
        self, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        monkeypatch.setattr(
            ch, "KNOWN_LINUX_HOSTS", {"host-ok": "ok", "host-drift": "expected"}
        )
        calls: list[list[str]] = []

        def fake_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
            assert kwargs.get("errors") == "replace"
            assert cmd[:6] == [
                "ssh",
                "-o",
                "ConnectTimeout=3",
                "-o",
                "BatchMode=yes",
                "--",
            ]
            calls.append(cmd)
            if cmd[6] == "host-ok":
                return _cp(cmd, returncode=0, stdout="ok\n")
            return _cp(cmd, returncode=0, stdout="actual\n")

        with mock.patch.object(ch.subprocess, "run", side_effect=fake_run):
            ch.audit_remote_linux_hosts()

        out = capsys.readouterr().out
        assert "host-ok (ok) hostname is aligned." in out
        assert "host-drift hostname is 'actual' (expected: 'expected')!" in out
        assert len(calls) == 2

    def test_nonzero_exit_reports_unreachable(
        self, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        monkeypatch.setattr(ch, "KNOWN_LINUX_HOSTS", {"-option-like": "node"})

        def fake_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
            assert kwargs.get("errors") == "replace"
            assert cmd == [
                "ssh",
                "-o",
                "ConnectTimeout=3",
                "-o",
                "BatchMode=yes",
                "--",
                "-option-like",
                "hostname",
            ]
            return _cp(cmd, returncode=255, stderr="connection refused")

        with mock.patch.object(ch.subprocess, "run", side_effect=fake_run):
            ch.audit_remote_linux_hosts()

        assert "unreachable or offline." in capsys.readouterr().out

    @pytest.mark.parametrize(
        "exc",
        [
            subprocess.TimeoutExpired(cmd=["ssh"], timeout=5),
            OSError("ssh missing"),
            ValueError("decode error"),
        ],
    )
    def test_exceptions_report_offline(
        self,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
        exc: Exception,
    ) -> None:
        monkeypatch.setattr(ch, "KNOWN_LINUX_HOSTS", {"host-down": "node"})

        def fake_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
            assert kwargs.get("errors") == "replace"
            assert "--" in cmd
            raise exc

        with mock.patch.object(ch.subprocess, "run", side_effect=fake_run):
            ch.audit_remote_linux_hosts()

        assert "host-down (node) offline." in capsys.readouterr().out


class TestReconcileAndroidHostnames:
    def test_aligned_skips_put(
        self, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        monkeypatch.setattr(ch, "ANDROID_TARGETS", {"127.0.0.1:5555": "dev1"})
        calls: list[list[str]] = []

        def fake_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
            assert kwargs.get("errors") == "replace"
            calls.append(cmd)
            return _cp(cmd, returncode=0, stdout="dev1\n")

        with mock.patch.object(ch.subprocess, "run", side_effect=fake_run):
            ch.reconcile_android_hostnames()

        assert len(calls) == 1
        assert "get" in calls[0]
        assert "is set to 'dev1'." in capsys.readouterr().out

    @pytest.mark.parametrize("put_rc,expected_msg", [(0, "Reconciled"), (1, "Failed to reconcile")])
    def test_mismatch_triggers_put(
        self,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
        put_rc: int,
        expected_msg: str,
    ) -> None:
        monkeypatch.setattr(ch, "ANDROID_TARGETS", {"127.0.0.1:5555": "dev1"})
        calls: list[list[str]] = []

        def fake_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
            assert kwargs.get("errors") == "replace"
            calls.append(cmd)
            if "get" in cmd:
                return _cp(cmd, returncode=0, stdout="old-name\n")
            return _cp(cmd, returncode=put_rc, stderr="write failed")

        with mock.patch.object(ch.subprocess, "run", side_effect=fake_run):
            ch.reconcile_android_hostnames()

        assert len(calls) == 2
        assert "put" in calls[1]
        assert expected_msg in capsys.readouterr().out

    def test_nonzero_get_skips_put(
        self, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        monkeypatch.setattr(ch, "ANDROID_TARGETS", {"127.0.0.1:5555": "dev1"})
        calls: list[list[str]] = []

        def fake_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
            assert kwargs.get("errors") == "replace"
            calls.append(cmd)
            return _cp(cmd, returncode=1, stderr="device offline")

        with mock.patch.object(ch.subprocess, "run", side_effect=fake_run):
            ch.reconcile_android_hostnames()

        assert len(calls) == 1
        assert "Unable to read device name for 127.0.0.1:5555: device offline" in capsys.readouterr().out

    @pytest.mark.parametrize(
        "exc",
        [
            OSError("adb missing"),
            subprocess.TimeoutExpired(cmd=["adb"], timeout=5),
            ValueError("bad encoding"),
        ],
    )
    def test_get_exception_prints_error_and_does_not_invoke_put(
        self,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
        exc: Exception,
    ) -> None:
        monkeypatch.setattr(ch, "ANDROID_TARGETS", {"127.0.0.1:5555": "dev1"})
        calls: list[list[str]] = []

        def fake_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
            assert kwargs.get("errors") == "replace"
            calls.append(cmd)
            raise exc

        with mock.patch.object(ch.subprocess, "run", side_effect=fake_run):
            ch.reconcile_android_hostnames()

        assert len(calls) == 1
        assert "get" in calls[0]
        assert f"Unable to read device name for 127.0.0.1:5555: {exc}" in capsys.readouterr().out

    @pytest.mark.parametrize(
        "exc",
        [
            OSError("adb vanished"),
            subprocess.TimeoutExpired(cmd=["adb"], timeout=5),
            ValueError("bad encoding"),
        ],
    )
    def test_put_exception_is_handled(
        self,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
        exc: Exception,
    ) -> None:
        monkeypatch.setattr(ch, "ANDROID_TARGETS", {"127.0.0.1:5555": "dev1"})

        def fake_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
            assert kwargs.get("errors") == "replace"
            if "get" in cmd:
                return _cp(cmd, returncode=0, stdout="old-name\n")
            raise exc

        with mock.patch.object(ch.subprocess, "run", side_effect=fake_run):
            ch.reconcile_android_hostnames()

        assert f"Failed to reconcile 127.0.0.1:5555: {exc}" in capsys.readouterr().out


class TestRealNonUtf8Subprocess:
    def test_non_utf8_bytes_do_not_crash(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        fake_scutil = tmp_path / "scutil"
        _write_exec(
            fake_scutil,
            f"#!{sys.executable}\nimport sys\nsys.stdout.buffer.write(b'bigmac\\xff\\xfe\\n')\n",
        )
        monkeypatch.setenv("PATH", f"{tmp_path}{os.pathsep}{os.environ.get('PATH', '')}")
        monkeypatch.setattr(ch, "is_darwin", lambda: True)

        assert ch.audit_mac_hostname() is False
        out = capsys.readouterr().out
        assert "Current ComputerName: bigmac\ufffd\ufffd" in out


class TestMain:
    def test_linux_unset_env_skips_local_audit_and_returns_zero(
        self, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        monkeypatch.delenv("STAYTURGID_EXPECTED_HOST", raising=False)
        monkeypatch.setattr(ch, "is_linux", lambda: True)
        monkeypatch.setattr(ch, "audit_mac_hostname", lambda: True)
        monkeypatch.setattr(ch, "audit_remote_linux_hosts", lambda: None)
        monkeypatch.setattr(ch, "reconcile_android_hostnames", lambda: None)

        with mock.patch.object(ch, "audit_local_linux_hostname") as local_mock:
            assert ch.main() == 0
            local_mock.assert_not_called()

        assert "Linux hostname audit skipped" in capsys.readouterr().out

    def test_returns_zero_when_audits_succeed(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("STAYTURGID_EXPECTED_HOST", "vps-hub")
        monkeypatch.setattr(ch, "audit_mac_hostname", lambda: True)
        monkeypatch.setattr(ch, "audit_local_linux_hostname", lambda _name: True)
        monkeypatch.setattr(ch, "audit_remote_linux_hosts", lambda: None)
        monkeypatch.setattr(ch, "reconcile_android_hostnames", lambda: None)

        assert ch.main() == 0

    @pytest.mark.parametrize("mac_ok,linux_ok", [(False, True), (True, False), (False, False)])
    def test_returns_one_when_any_audit_fails(
        self, monkeypatch: pytest.MonkeyPatch, mac_ok: bool, linux_ok: bool
    ) -> None:
        monkeypatch.setenv("STAYTURGID_EXPECTED_HOST", "vps-hub")
        monkeypatch.setattr(ch, "audit_mac_hostname", lambda: mac_ok)
        monkeypatch.setattr(ch, "audit_local_linux_hostname", lambda _name: linux_ok)
        monkeypatch.setattr(ch, "audit_remote_linux_hosts", lambda: None)
        monkeypatch.setattr(ch, "reconcile_android_hostnames", lambda: None)

        assert ch.main() == 1

    def test_keyboard_interrupt_in_main_returns_130(
        self, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        def raise_interrupt() -> bool:
            raise KeyboardInterrupt

        monkeypatch.setattr(ch, "audit_mac_hostname", raise_interrupt)
        assert ch.main() == 130
        assert "Interrupted." in capsys.readouterr().err

    def test_keyboard_interrupt_in_entrypoint_exits_130(
        self, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        monkeypatch.delenv("STAYTURGID_EXPECTED_HOST", raising=False)
        with (
            mock.patch.object(subprocess, "run", side_effect=KeyboardInterrupt),
            pytest.raises(SystemExit) as excinfo,
        ):
            runpy.run_path(str(SCRIPT), run_name="__main__")
        assert excinfo.value.code == 130
        assert "Interrupted." in capsys.readouterr().err
