from __future__ import annotations

import fcntl
import importlib.util
import math
import os
import runpy
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "bin" / "brew_flock.py"


def load_brew_flock():
    spec = importlib.util.spec_from_file_location("brew_flock_test_module", SCRIPT)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


brew_flock = load_brew_flock()


def _clear_lock_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for var in ("SITE_BREW_LOCK", "XDG_RUNTIME_DIR", "TMPDIR", "XDG_STATE_HOME"):
        monkeypatch.delenv(var, raising=False)


def test_default_lock_path_priority(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    _clear_lock_env(monkeypatch)
    explicit = tmp_path / "explicit.lock"
    xdg_runtime = tmp_path / "runtime"
    mac_tmpdir = Path("/var/folders/aa/bb/T")
    non_mac_tmpdir = tmp_path / "other-temp"
    xdg_state = tmp_path / "state"

    # Lowest explicit env fallback: XDG_STATE_HOME
    monkeypatch.setenv("XDG_STATE_HOME", str(xdg_state))
    assert brew_flock.get_default_lock_path() == xdg_state / "site-djbclark" / "brew.lock"

    # Non-/var/folders TMPDIR is ignored in favor of XDG_STATE_HOME
    monkeypatch.setenv("TMPDIR", str(non_mac_tmpdir))
    assert brew_flock.get_default_lock_path() == xdg_state / "site-djbclark" / "brew.lock"

    # /var/folders/... TMPDIR wins over XDG_STATE_HOME
    monkeypatch.setenv("TMPDIR", str(mac_tmpdir))
    assert brew_flock.get_default_lock_path() == mac_tmpdir / "site-djbclark" / "brew.lock"

    # XDG_RUNTIME_DIR wins over TMPDIR
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(xdg_runtime))
    assert brew_flock.get_default_lock_path() == xdg_runtime / "site-djbclark" / "brew.lock"

    # SITE_BREW_LOCK wins over everything
    monkeypatch.setenv("SITE_BREW_LOCK", str(explicit))
    assert brew_flock.get_default_lock_path() == explicit


@pytest.mark.parametrize(
    "argv",
    [
        [],
        ["--"],
        ["--nonblock", "--timeout", "1", "--", sys.executable, "-c", "pass"],
        ["--timeout", "nan", "--", sys.executable, "-c", "pass"],
        ["--timeout", "inf", "--", sys.executable, "-c", "pass"],
        ["--timeout=-inf", "--", sys.executable, "-c", "pass"],
        ["--timeout", "-1", "--", sys.executable, "-c", "pass"],
    ],
)
def test_invalid_cli_args_exit_2(
    argv: list[str],
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    lock = tmp_path / "brew.lock"
    rc = brew_flock.main(["--lock-file", str(lock), *argv])
    assert rc == 2
    assert "brew_flock:" in capsys.readouterr().err


def test_timeout_space_neg_inf_exits_2(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    lock = tmp_path / "brew.lock"
    with pytest.raises(SystemExit) as exc_info:
        brew_flock.main(
            ["--lock-file", str(lock), "--timeout", "-inf", "--", sys.executable, "-c", "pass"]
        )
    assert exc_info.value.code == 2
    assert "--timeout" in capsys.readouterr().err


def test_timeout_nan_subprocess_never_hangs(tmp_path: Path) -> None:
    lock = tmp_path / "brew.lock"
    proc = subprocess.run(
        [
            sys.executable,
            str(SCRIPT),
            "--lock-file",
            str(lock),
            "--timeout",
            "nan",
            "--",
            sys.executable,
            "-c",
            "pass",
        ],
        capture_output=True,
        text=True,
        timeout=5,
        check=False,
    )
    assert proc.returncode == 2
    assert "invalid --timeout" in proc.stderr


@pytest.mark.parametrize("bad_type", [True, False, "1", object()])
def test_acquire_rejects_bad_timeout_types(bad_type: object, tmp_path: Path) -> None:
    lock = tmp_path / "brew.lock"
    fd = os.open(lock, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        with pytest.raises(TypeError):
            brew_flock.acquire(fd, lock, nonblock=False, timeout=bad_type)  # type: ignore[arg-type]
    finally:
        os.close(fd)


@pytest.mark.parametrize(
    "bad_value",
    [float("nan"), float("inf"), float("-inf"), -1, -0.001, 10**400],
)
def test_acquire_rejects_bad_timeout_values(bad_value: float, tmp_path: Path) -> None:
    lock = tmp_path / "brew.lock"
    fd = os.open(lock, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        with pytest.raises(ValueError):
            brew_flock.acquire(fd, lock, nonblock=False, timeout=bad_value)
    finally:
        os.close(fd)


def test_acquire_accepts_negative_zero_and_normalizes(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert math.copysign(1.0, brew_flock._validate_timeout(-0.0)) == 1.0

    lock = tmp_path / "brew.lock"
    held_fd = os.open(lock, os.O_RDWR | os.O_CREAT, 0o600)
    wait_fd = os.open(lock, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(held_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with pytest.raises(SystemExit) as exc_info:
            brew_flock.acquire(wait_fd, lock, nonblock=False, timeout=-0.0)
        assert exc_info.value.code == brew_flock.EX_TIMEOUT
        err = capsys.readouterr().err
        assert "after 0.0s" in err
        assert "-0.0s" not in err
    finally:
        os.close(wait_fd)
        fcntl.flock(held_fd, fcntl.LOCK_UN)
        os.close(held_fd)


def test_happy_path_runs_command_writes_holder_and_releases_lock(
    tmp_path: Path,
) -> None:
    lock = tmp_path / "state" / "brew.lock"
    marker = tmp_path / "ran.txt"
    rc = brew_flock.main(
        [
            "--lock-file",
            str(lock),
            "--",
            sys.executable,
            "-c",
            f"from pathlib import Path; Path({str(marker)!r}).write_text('ok')",
        ]
    )
    assert rc == 0
    assert marker.read_text(encoding="utf-8") == "ok"
    holder = lock.read_text(encoding="utf-8")
    assert f"pid={os.getpid()} " in holder
    assert "cmd=" in holder

    # Lock must be released so a subsequent --nonblock acquisition succeeds.
    rc2 = brew_flock.main(
        ["--lock-file", str(lock), "--nonblock", "--", sys.executable, "-c", "pass"]
    )
    assert rc2 == 0


def test_nonblock_held_returns_75_without_unlocking(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    lock = tmp_path / "brew.lock"
    held_fd = os.open(lock, os.O_RDWR | os.O_CREAT, 0o600)
    fcntl.flock(held_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    orig_flock = brew_flock.fcntl.flock
    ops: list[int] = []

    def spy_flock(fd: int, op: int) -> None:
        ops.append(op)
        orig_flock(fd, op)

    try:
        monkeypatch.setattr(brew_flock.fcntl, "flock", spy_flock)
        with pytest.raises(SystemExit) as exc_info:
            brew_flock.main(
                ["--lock-file", str(lock), "--nonblock", "--", sys.executable, "-c", "pass"]
            )
        assert exc_info.value.code == brew_flock.EX_TEMPFAIL
        assert "lock held" in capsys.readouterr().err
        assert fcntl.LOCK_UN not in ops
    finally:
        orig_flock(held_fd, fcntl.LOCK_UN)
        os.close(held_fd)


def test_nonblock_held_by_other_process_returns_75(tmp_path: Path) -> None:
    lock = tmp_path / "brew.lock"
    holder = subprocess.Popen(
        [
            sys.executable,
            "-c",
            (
                "import fcntl, os, sys, time; "
                "fd = os.open(sys.argv[1], os.O_RDWR | os.O_CREAT, 0o600); "
                "fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB); "
                "print('locked', flush=True); "
                "sys.stdin.read()"
            ),
            str(lock),
        ],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        text=True,
    )
    try:
        assert holder.stdout is not None
        assert holder.stdout.readline().strip() == "locked"
        proc = subprocess.run(
            [
                sys.executable,
                str(SCRIPT),
                "--lock-file",
                str(lock),
                "--nonblock",
                "--",
                sys.executable,
                "-c",
                "pass",
            ],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        assert proc.returncode == brew_flock.EX_TEMPFAIL
        assert "lock held" in proc.stderr
    finally:
        if holder.stdin is not None:
            holder.stdin.close()
        holder.wait(timeout=5)


@pytest.mark.parametrize("timeout_arg", ["0", "0.1"])
def test_timeout_held_returns_124_without_unlocking(
    timeout_arg: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    lock = tmp_path / "brew.lock"
    held_fd = os.open(lock, os.O_RDWR | os.O_CREAT, 0o600)
    fcntl.flock(held_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    orig_flock = brew_flock.fcntl.flock
    ops: list[int] = []

    def spy_flock(fd: int, op: int) -> None:
        ops.append(op)
        orig_flock(fd, op)

    try:
        monkeypatch.setattr(brew_flock.fcntl, "flock", spy_flock)
        with pytest.raises(SystemExit) as exc_info:
            brew_flock.main(
                [
                    "--lock-file",
                    str(lock),
                    "--timeout",
                    timeout_arg,
                    "--",
                    sys.executable,
                    "-c",
                    "pass",
                ]
            )
        assert exc_info.value.code == brew_flock.EX_TIMEOUT
        assert "timed out" in capsys.readouterr().err
        assert fcntl.LOCK_UN not in ops
    finally:
        orig_flock(held_fd, fcntl.LOCK_UN)
        os.close(held_fd)


def test_acquire_oserror_returns_1_without_unlocking(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    lock = tmp_path / "brew.lock"
    orig_flock = brew_flock.fcntl.flock
    ops: list[int] = []

    def spy_flock(fd: int, op: int) -> None:
        ops.append(op)
        orig_flock(fd, op)

    def fail_acquire(*args: object, **kwargs: object) -> None:
        raise OSError(5, "mock I/O error")

    monkeypatch.setattr(brew_flock.fcntl, "flock", spy_flock)
    monkeypatch.setattr(brew_flock, "acquire", fail_acquire)

    rc = brew_flock.main(["--lock-file", str(lock), "--", sys.executable, "-c", "pass"])
    assert rc == 1
    assert "error acquiring lock" in capsys.readouterr().err
    assert fcntl.LOCK_UN not in ops


def test_child_file_not_found_returns_127(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    lock = tmp_path / "brew.lock"
    missing = tmp_path / "does-not-exist-cmd"
    rc = brew_flock.main(["--lock-file", str(lock), "--", str(missing)])
    assert rc == 127
    assert "command not found" in capsys.readouterr().err


@pytest.mark.parametrize(
    "exc",
    [
        PermissionError(13, "Permission denied"),
        IsADirectoryError(21, "Is a directory"),
    ],
)
def test_child_exec_oserror_returns_126(
    exc: OSError,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    lock = tmp_path / "brew.lock"

    def fail_run(*args: object, **kwargs: object) -> None:
        raise exc

    monkeypatch.setattr(brew_flock.subprocess, "run", fail_run)
    rc = brew_flock.main(["--lock-file", str(lock), "--", "dummy"])
    assert rc == 126
    assert "error executing dummy" in capsys.readouterr().err


def test_child_negative_signal_returncode_mapped(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    lock = tmp_path / "brew.lock"
    monkeypatch.setattr(brew_flock.subprocess, "run", lambda *a, **kw: SimpleNamespace(returncode=-15))
    rc = brew_flock.main(["--lock-file", str(lock), "--", "dummy"])
    assert rc == 143


def test_keyboard_interrupt_during_acquire_returns_130_without_unlocking(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    lock = tmp_path / "brew.lock"
    orig_flock = brew_flock.fcntl.flock
    ops: list[int] = []

    def spy_flock(fd: int, op: int) -> None:
        ops.append(op)
        orig_flock(fd, op)

    def interrupt_acquire(*args: object, **kwargs: object) -> None:
        raise KeyboardInterrupt

    monkeypatch.setattr(brew_flock.fcntl, "flock", spy_flock)
    monkeypatch.setattr(brew_flock, "acquire", interrupt_acquire)

    rc = brew_flock.main(["--lock-file", str(lock), "--", "dummy"])
    assert rc == 130
    assert "brew_flock: interrupted" in capsys.readouterr().err
    assert fcntl.LOCK_UN not in ops


def test_keyboard_interrupt_during_child_returns_130_and_unlocks(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    lock = tmp_path / "brew.lock"
    orig_flock = brew_flock.fcntl.flock
    ops: list[int] = []

    def spy_flock(fd: int, op: int) -> None:
        ops.append(op)
        orig_flock(fd, op)

    def interrupt_run(*args: object, **kwargs: object) -> None:
        raise KeyboardInterrupt

    monkeypatch.setattr(brew_flock.fcntl, "flock", spy_flock)
    monkeypatch.setattr(brew_flock.subprocess, "run", interrupt_run)

    rc = brew_flock.main(["--lock-file", str(lock), "--", "dummy"])
    assert rc == 130
    assert "brew_flock: interrupted" in capsys.readouterr().err
    assert fcntl.LOCK_UN in ops


def test_main_guard_keyboard_interrupt_returns_130(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    def interrupt_parse(*args: object, **kwargs: object) -> None:
        raise KeyboardInterrupt

    monkeypatch.setattr("argparse.ArgumentParser.parse_args", interrupt_parse)
    with pytest.raises(SystemExit) as exc_info:
        runpy.run_path(str(SCRIPT), run_name="__main__")
    assert exc_info.value.code == 130
    assert "brew_flock: interrupted" in capsys.readouterr().err


@pytest.mark.skipif(not hasattr(os, "O_NOFOLLOW"), reason="O_NOFOLLOW unavailable")
def test_symlink_lockfile_rejected(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    target = tmp_path / "real.lock"
    target.write_text("", encoding="utf-8")
    link = tmp_path / "link.lock"
    link.symlink_to(target)

    rc = brew_flock.main(["--lock-file", str(link), "--", sys.executable, "-c", "pass"])
    assert rc == 1
    assert "error opening lock file" in capsys.readouterr().err


def test_unwritable_lock_parent_dir_returns_1(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    # A regular file where a parent directory is expected fails mkdir() even as root.
    not_a_dir = tmp_path / "parent-file"
    not_a_dir.write_text("x", encoding="utf-8")
    lock = not_a_dir / "nested" / "brew.lock"

    rc = brew_flock.main(["--lock-file", str(lock), "--", sys.executable, "-c", "pass"])
    assert rc == 1
    assert "error creating lock directory" in capsys.readouterr().err
