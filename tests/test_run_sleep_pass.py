from __future__ import annotations

import calendar
import importlib.util
import json
import os
import stat
import subprocess
import sys
import time
from pathlib import Path
from unittest import mock

import pytest

BIN = Path(__file__).resolve().parents[1] / "bin"
SPEC = importlib.util.spec_from_file_location("run_sleep_pass", BIN / "run-sleep-pass.py")
assert SPEC and SPEC.loader
rsp = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = rsp
SPEC.loader.exec_module(rsp)


def _ts(stamp: str) -> int:
    return calendar.timegm(time.strptime(stamp, "%Y-%m-%dT%H:%M:%SZ"))


def _make_repo(tmp_path: Path, name: str = "repo", *, wake: bool = True) -> tuple[Path, Path]:
    repo = tmp_path / name
    handoffs = repo / "docs" / "handoffs"
    handoffs.mkdir(parents=True)
    wake_file = handoffs / "WAKE_test.md"
    if wake:
        wake_file.write_text("2026-12-01T12:00:00Z initial entry\n", encoding="utf-8")
    return repo, wake_file


def _sample_finding(wake_file: Path, detail: str = "FAIL drifted") -> dict:
    return {
        "check": "WAKE-UNVERIFIED",
        "source": str(wake_file),
        "detail": detail,
        "consumer": f"the seat that owns {wake_file.name}",
    }


def _stat_mode(mode: int, size: int = 0) -> os.stat_result:
    return os.stat_result((mode, 0, 0, 1, 0, 0, size, 0, 0, 0))


# ---------------------------------------------------------------- helpers


def test_iso_rejects_non_finite_and_out_of_range() -> None:
    for bad in (float("nan"), float("inf"), float("-inf"), 1e308):
        with pytest.raises(ValueError):
            rsp.iso(bad)
    assert rsp.iso(0.0) == "1970-01-01T00:00:00Z"


def test_clean_text_replaces_control_chars_and_strips() -> None:
    assert rsp._clean_text("\x1b[31mFAIL\tbad\r\nline\x07\x7f  ") == "[31mFAIL bad  line"


def test_validate_hours_bounds() -> None:
    assert rsp._validate_hours(0, "--rearm-hours", allow_zero=True) == 0.0
    assert rsp._validate_hours(-0.0, "--rearm-hours", allow_zero=True) == 0.0
    assert rsp._validate_hours(24, "--stale-hours", allow_zero=False) == 24.0
    for bad in (True, False, -1, float("nan"), float("inf"), float("-inf"), 1e308, rsp._MAX_HOURS + 1):
        with pytest.raises(ValueError):
            rsp._validate_hours(bad, "--rearm-hours", allow_zero=True)
    with pytest.raises(ValueError):
        rsp._validate_hours(0, "--stale-hours", allow_zero=False)


# ---------------------------------------------------------------- newest_entry


def test_newest_entry_valid(tmp_path: Path) -> None:
    wake = tmp_path / "WAKE_a.md"
    wake.write_text(
        "2026-12-01T08:00:00Z first\n"
        "not a timestamp\n"
        "2026-12-05T15:30:45Z newest\n"
        "2026-12-03T10:00:00Z middle\n",
        encoding="utf-8",
    )
    assert rsp.newest_entry(str(wake)) == _ts("2026-12-05T15:30:45Z")


def test_newest_entry_skips_invalid_calendar_date(tmp_path: Path) -> None:
    wake_only_bad = tmp_path / "WAKE_bad.md"
    wake_only_bad.write_text("2026-13-45T99:99:99Z impossible\n", encoding="utf-8")
    assert rsp.newest_entry(str(wake_only_bad)) is None

    wake_mixed = tmp_path / "WAKE_mixed.md"
    wake_mixed.write_text(
        "2026-13-45T99:99:99Z impossible\n"
        "2026-12-02T09:15:00Z valid\n",
        encoding="utf-8",
    )
    assert rsp.newest_entry(str(wake_mixed)) == _ts("2026-12-02T09:15:00Z")


def test_newest_entry_rejects_oversized_file(tmp_path: Path) -> None:
    wake = tmp_path / "WAKE_big.md"
    line = b"2026-12-01T00:00:00Z entry\n"
    padding = b"x" * (rsp._MAX_WAKE_BYTES + 1 - len(line))
    wake.write_bytes(line + padding)
    assert rsp.newest_entry(str(wake)) is None


def test_newest_entry_rejects_growing_file_past_cap(monkeypatch: pytest.MonkeyPatch) -> None:
    fake_fd = 99
    calls = 0

    def fake_read(fd: int, size: int) -> bytes:
        nonlocal calls
        assert fd == fake_fd
        calls += 1
        return b"a" * size

    monkeypatch.setattr(os, "open", lambda path, flags: fake_fd)
    monkeypatch.setattr(os, "fstat", lambda fd: _stat_mode(stat.S_IFREG | 0o644, size=10))
    monkeypatch.setattr(os, "read", fake_read)
    monkeypatch.setattr(os, "close", lambda fd: None)

    assert rsp.newest_entry("WAKE_grow.md") is None
    assert calls > 0


def test_newest_entry_rejects_fifo(monkeypatch: pytest.MonkeyPatch) -> None:
    fake_fd = 42
    closed: list[int] = []

    def fail_read(fd: int, size: int) -> bytes:
        raise AssertionError("os.read must not be called for a FIFO")

    monkeypatch.setattr(os, "open", lambda path, flags: fake_fd)
    monkeypatch.setattr(os, "fstat", lambda fd: _stat_mode(stat.S_IFIFO | 0o644, size=0))
    monkeypatch.setattr(os, "read", fail_read)
    monkeypatch.setattr(os, "close", lambda fd: closed.append(fd))

    assert rsp.newest_entry("WAKE_fifo.md") is None
    assert closed == [fake_fd]


def test_newest_entry_handles_non_utf8_bytes(tmp_path: Path) -> None:
    wake = tmp_path / "WAKE_bin.md"
    wake.write_bytes(b"2026-12-04T06:00:00Z bad \xff\xfe bytes\n\x80\x81\n")
    assert rsp.newest_entry(str(wake)) == _ts("2026-12-04T06:00:00Z")


# ---------------------------------------------------------------- repo_commits_since


def test_repo_commits_since_nonzero_exit(monkeypatch: pytest.MonkeyPatch) -> None:
    proc = subprocess.CompletedProcess(args=["git"], returncode=128, stdout="7\n", stderr="fatal")
    monkeypatch.setattr(rsp, "run", lambda cmd, timeout=60: proc)
    assert rsp.repo_commits_since("repo", float(_ts("2026-12-01T00:00:00Z"))) == 0


def test_repo_commits_since_oserror(monkeypatch: pytest.MonkeyPatch) -> None:
    def raise_perm(cmd: list[str], timeout: int = 60) -> subprocess.CompletedProcess:
        raise PermissionError("denied")

    monkeypatch.setattr(rsp, "run", raise_perm)
    assert rsp.repo_commits_since("repo", float(_ts("2026-12-01T00:00:00Z"))) == 0


def test_repo_commits_since_non_finite_does_not_call_run(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail_run(cmd: list[str], timeout: int = 60) -> subprocess.CompletedProcess:
        raise AssertionError("run must not be called for non-finite timestamp")

    monkeypatch.setattr(rsp, "run", fail_run)
    for bad in (float("nan"), float("inf"), float("-inf")):
        assert rsp.repo_commits_since("repo", bad) == 0


# ---------------------------------------------------------------- check_wake_verified


def test_check_wake_verified_permission_error(monkeypatch: pytest.MonkeyPatch) -> None:
    def raise_perm(cmd: list[str], timeout: int = 60) -> subprocess.CompletedProcess:
        raise PermissionError("exec\x07denied\nnow")

    monkeypatch.setattr(rsp, "run", raise_perm)
    findings = rsp.check_wake_verified(["docs/handoffs/WAKE_a.md"])
    assert len(findings) == 1
    assert findings[0]["check"] == "WAKE-UNVERIFIED"
    assert "failed to run" in findings[0]["detail"]
    assert all(ord(c) >= 32 and ord(c) != 127 for c in findings[0]["detail"])


def test_check_wake_verified_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    def raise_timeout(cmd: list[str], timeout: int = 60) -> subprocess.CompletedProcess:
        raise subprocess.TimeoutExpired(cmd=cmd, timeout=timeout)

    monkeypatch.setattr(rsp, "run", raise_timeout)
    findings = rsp.check_wake_verified(["docs/handoffs/WAKE_a.md"])
    assert len(findings) == 1
    assert findings[0]["detail"] == "ade-handoff-verify timed out"


def test_check_wake_verified_fail_extraction_and_sanitization(monkeypatch: pytest.MonkeyPatch) -> None:
    proc = subprocess.CompletedProcess(
        args=["ade-handoff-verify"],
        returncode=1,
        stdout="INFO ok\nFAIL\tbad\x1b[31m\x07stamp\x7fhere\n",
        stderr="",
    )
    monkeypatch.setattr(rsp, "run", lambda cmd, timeout=60: proc)
    findings = rsp.check_wake_verified(["docs/handoffs/WAKE_a.md"])
    assert len(findings) == 1
    detail = findings[0]["detail"]
    assert detail == "FAIL bad [31m stamp here"
    assert all(ord(c) >= 32 and ord(c) != 127 for c in detail)
    assert findings[0]["consumer"] == "the seat that owns WAKE_a.md"


# ---------------------------------------------------------------- main()


def test_main_empty_repos_exits_2(tmp_path: Path) -> None:
    state = tmp_path / "runner.json"
    with pytest.raises(SystemExit) as exc_empty:
        rsp.main(["--state", str(state), "--repos"])
    assert exc_empty.value.code == 2

    with pytest.raises(SystemExit) as exc_blank:
        rsp.main(["--state", str(state), "--repos", "   ", ""])
    assert exc_blank.value.code == 2


@pytest.mark.parametrize(
    ("flag", "value"),
    [
        ("--stale-hours", "-1"),
        ("--stale-hours", "0"),
        ("--stale-hours", "nan"),
        ("--stale-hours", "inf"),
        ("--stale-hours", "-inf"),
        ("--stale-hours", "1e308"),
        ("--rearm-hours", "-1"),
        ("--rearm-hours", "nan"),
        ("--rearm-hours", "inf"),
        ("--rearm-hours", "-inf"),
        ("--rearm-hours", "1e308"),
    ],
)
def test_main_invalid_hours_exits_2(tmp_path: Path, flag: str, value: str) -> None:
    repo, _ = _make_repo(tmp_path)
    state = tmp_path / "runner.json"
    with pytest.raises(SystemExit) as exc:
        rsp.main(["--state", str(state), "--repos", str(repo), f"{flag}={value}"])
    assert exc.value.code == 2


def test_main_rearm_zero_suppresses_seen_findings(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    repo, wake = _make_repo(tmp_path)
    state = tmp_path / "runner.json"
    finding = _sample_finding(wake)
    clock = [float(_ts("2026-12-10T00:00:00Z"))]

    monkeypatch.setattr(rsp, "now", lambda: clock[0])
    monkeypatch.setattr(rsp, "check_wake_verified", lambda paths: [dict(finding)])
    monkeypatch.setattr(rsp, "check_wake_stale", lambda paths, repos, stale_hours: [])

    assert rsp.main(["--state", str(state), "--repos", str(repo), "--rearm-hours", "0", "--json", "--no-ping"]) == 0
    first = json.loads(capsys.readouterr().out)
    assert len(first["new"]) == 1
    saved_first = json.loads(state.read_text(encoding="utf-8"))
    fp = first["new"][0]
    assert saved_first["reported"][fp] == "2026-12-10T00:00:00Z"

    # Advance 10 days: with --rearm-hours 0, an already-seen finding stays suppressed.
    clock[0] += 10 * 86400
    assert rsp.main(["--state", str(state), "--repos", str(repo), "--rearm-hours", "0", "--json", "--no-ping"]) == 0
    second = json.loads(capsys.readouterr().out)
    assert second["new"] == []
    assert "rearmed" not in second["findings"][0]
    saved_second = json.loads(state.read_text(encoding="utf-8"))
    assert saved_second["reported"][fp] == "2026-12-10T00:00:00Z"


def test_main_rearm_positive_rearms_expired_findings(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    repo, wake = _make_repo(tmp_path)
    state = tmp_path / "runner.json"
    finding = _sample_finding(wake)
    clock = [float(_ts("2026-12-10T00:00:00Z"))]

    monkeypatch.setattr(rsp, "now", lambda: clock[0])
    monkeypatch.setattr(rsp, "check_wake_verified", lambda paths: [dict(finding)])
    monkeypatch.setattr(rsp, "check_wake_stale", lambda paths, repos, stale_hours: [])

    assert rsp.main(["--state", str(state), "--repos", str(repo), "--rearm-hours", "24", "--json", "--no-ping"]) == 0
    capsys.readouterr()

    # After 12h: still suppressed.
    clock[0] += 12 * 3600
    assert rsp.main(["--state", str(state), "--repos", str(repo), "--rearm-hours", "24", "--json", "--no-ping"]) == 0
    mid = json.loads(capsys.readouterr().out)
    assert mid["new"] == []

    # After 24h total: re-armed.
    clock[0] += 12 * 3600
    assert rsp.main(["--state", str(state), "--repos", str(repo), "--rearm-hours", "24", "--json", "--no-ping"]) == 0
    later = json.loads(capsys.readouterr().out)
    assert len(later["new"]) == 1
    assert later["findings"][0]["rearmed"] is True


@pytest.mark.parametrize("raw_state", ["{not json", "[]", '"hello"', '{"reported": []}', '{"reported": "bad"}'])
def test_main_handles_corrupt_or_non_dict_state(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    raw_state: str,
) -> None:
    repo, wake = _make_repo(tmp_path)
    state = tmp_path / "runner.json"
    state.write_text(raw_state, encoding="utf-8")
    finding = _sample_finding(wake)

    monkeypatch.setattr(rsp, "now", lambda: float(_ts("2026-12-10T00:00:00Z")))
    monkeypatch.setattr(rsp, "check_wake_verified", lambda paths: [dict(finding)])
    monkeypatch.setattr(rsp, "check_wake_stale", lambda paths, repos, stale_hours: [])

    assert rsp.main(["--state", str(state), "--repos", str(repo), "--json", "--no-ping"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert len(out["new"]) == 1
    saved = json.loads(state.read_text(encoding="utf-8"))
    assert isinstance(saved["reported"], dict)
    assert out["new"][0] in saved["reported"]


def test_main_handles_state_recursion_error(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    repo, wake = _make_repo(tmp_path)
    state = tmp_path / "runner.json"
    state.write_text("{}", encoding="utf-8")
    finding = _sample_finding(wake)

    monkeypatch.setattr(rsp, "now", lambda: float(_ts("2026-12-10T00:00:00Z")))
    monkeypatch.setattr(rsp, "check_wake_verified", lambda paths: [dict(finding)])
    monkeypatch.setattr(rsp, "check_wake_stale", lambda paths, repos, stale_hours: [])

    with mock.patch.object(rsp.json, "loads", side_effect=RecursionError("too deep")):
        assert rsp.main(["--state", str(state), "--repos", str(repo), "--json", "--no-ping"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert len(out["new"]) == 1
    saved = json.loads(state.read_text(encoding="utf-8"))
    assert out["new"][0] in saved["reported"]


@pytest.mark.parametrize("bad_seen", [12345, ["2026-12-10T00:00:00Z"], "2026-13-45T99:99:99Z"])
def test_main_rearm_positive_rearms_invalid_seen_at(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    bad_seen: object,
) -> None:
    repo, wake = _make_repo(tmp_path)
    state = tmp_path / "runner.json"
    finding = _sample_finding(wake)
    fp = f"{finding['check']}:{finding['source']}:{finding['detail'][:60]}"
    state.write_text(json.dumps({"checked_at": "2026-12-10T00:00:00Z", "reported": {fp: bad_seen}}), encoding="utf-8")

    monkeypatch.setattr(rsp, "now", lambda: float(_ts("2026-12-10T01:00:00Z")))
    monkeypatch.setattr(rsp, "check_wake_verified", lambda paths: [dict(finding)])
    monkeypatch.setattr(rsp, "check_wake_stale", lambda paths, repos, stale_hours: [])

    assert rsp.main(["--state", str(state), "--repos", str(repo), "--rearm-hours", "24", "--json", "--no-ping"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert len(out["new"]) == 1
    assert out["findings"][0]["rearmed"] is True


def test_main_bare_state_filename_writes_atomically_0600(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repo, wake = _make_repo(tmp_path)
    monkeypatch.chdir(tmp_path)
    finding = _sample_finding(wake)

    monkeypatch.setattr(rsp, "now", lambda: float(_ts("2026-12-10T00:00:00Z")))
    monkeypatch.setattr(rsp, "check_wake_verified", lambda paths: [dict(finding)])
    monkeypatch.setattr(rsp, "check_wake_stale", lambda paths, repos, stale_hours: [])

    assert rsp.main(["--state", "runner.json", "--repos", str(repo), "--no-ping"]) == 0
    state = tmp_path / "runner.json"
    assert state.exists()
    assert stat.S_IMODE(state.stat().st_mode) == 0o600
    assert list(tmp_path.glob(".runner-state-*.tmp")) == []
    saved = json.loads(state.read_text(encoding="utf-8"))
    assert saved["checked_at"] == "2026-12-10T00:00:00Z"
    assert len(saved["reported"]) == 1


def test_atomic_write_json_cleans_up_temp_on_replace_failure(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    target = tmp_path / "runner.json"

    def fail_replace(src: str, dst: str) -> None:
        raise OSError("replace failed")

    monkeypatch.setattr(os, "replace", fail_replace)
    with pytest.raises(OSError, match="replace failed"):
        rsp._atomic_write_json(str(target), {"checked_at": "2026-12-10T00:00:00Z", "reported": {}})
    assert not target.exists()
    assert list(tmp_path.glob(".runner-state-*.tmp")) == []


def test_main_handles_hermes_ping_permission_error_and_sanitizes(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    repo, wake = _make_repo(tmp_path)
    state = tmp_path / "runner.json"
    finding = _sample_finding(wake, detail="FAIL\x1b[31m\tboom\x07")
    seen_cmds: list[list[str]] = []

    def fake_run(cmd: list[str], timeout: int = 60) -> subprocess.CompletedProcess:
        seen_cmds.append(cmd)
        raise PermissionError("blocked")

    monkeypatch.setattr(rsp, "now", lambda: float(_ts("2026-12-10T00:00:00Z")))
    monkeypatch.setattr(rsp, "check_wake_verified", lambda paths: [dict(finding)])
    monkeypatch.setattr(rsp, "check_wake_stale", lambda paths, repos, stale_hours: [])
    monkeypatch.setattr(rsp, "run", fake_run)

    assert rsp.main(["--state", str(state), "--repos", str(repo), "--json"]) == 0
    captured = capsys.readouterr()
    assert "cannot reach hermes-ping" in captured.err
    assert len(seen_cmds) == 1
    assert seen_cmds[0][0] == "hermes-ping"
    assert all(ord(c) >= 32 and ord(c) != 127 for c in seen_cmds[0][1])
    assert state.exists()
