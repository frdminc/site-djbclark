import ast
import errno
import importlib.util
import json
import os
import pwd
import stat
import subprocess
import sys
import time
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPT_PATH = REPO_ROOT / "skills" / "teach" / "scripts" / "next_item.py"

_SPEC = importlib.util.spec_from_file_location("teach_next_item", str(SCRIPT_PATH))
assert _SPEC is not None and _SPEC.loader is not None
next_item = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(next_item)


def _join(*parts: str) -> str:
    return "".join(parts)


class StrSub(str):
    pass


class IntSub(int):
    pass


class FloatSub(float):
    pass


# --- Static AST / hygiene checks ---


def test_python39_ast_and_no_prod_assert_or_isinstance():
    src = SCRIPT_PATH.read_text(encoding="utf-8")
    tree = ast.parse(src, filename=str(SCRIPT_PATH), feature_version=(3, 9))
    asserts = [node.lineno for node in ast.walk(tree) if isinstance(node, ast.Assert)]
    isinst = [
        node.lineno
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "isinstance"
    ]
    assert asserts == []
    assert isinst == []
    test_src = Path(__file__).read_text(encoding="utf-8")
    ast.parse(test_src, filename=__file__, feature_version=(3, 9))


# --- Checklist parsing, pacing, recap, and CLI behavior ---


SAMPLE_CHECKLIST = (
    "# Rollout\n"
    "- [x] **Day 1, 2026-10-17** — Install `agent-radar@mkt`. **Use:** `/radar` — result: kept\n"
    "- [x] **Day 1b, 2026-10-17** — **Use only:** `cc-plugin-demo` and `/radar`\n"
    "- [ ] **Day 2** — Install `mod-two@local`. **Use:** `claude plugin list`\n"
    "- [ ] **Day 3** — **Use only:** `anthropic-skills:helper` and `composio status`\n"
)


def test_names_extraction_and_dedup():
    text = (
        "Run `/radar`, `/radar`, `agent-radar@mkt`, `not/a/cmd`, `cc-plugin-foo`, "
        "`claude doctor`, `anthropic-skills:bar`, `composio whoami`, ``, `plain`."
    )
    assert next_item.names(text) == [
        "/radar",
        "agent-radar",
        "cc-plugin-foo",
        "claude doctor",
        "anthropic-skills:bar",
        "composio whoami",
    ]
    assert next_item.names("``/go``") == ["/go"]
    assert next_item.names("`/a``/b`") == ["/a", "/b"]


def test_parse_pick_repeat_and_last_recap(tmp_path: Path):
    cl = tmp_path / "checklist.md"
    cl.write_text(SAMPLE_CHECKLIST, encoding="utf-8")
    days = next_item.parse(str(cl))
    assert [d["day"] for d in days] == ["1", "1b", "2", "3"]
    assert days[0]["install"] == "`agent-radar@mkt`."
    assert days[0]["use"] == "`/radar` — result: kept"
    assert days[1]["install"] == ""
    assert days[1]["use"] == "`cc-plugin-demo` and `/radar`"
    assert days[1]["names"] == ["cc-plugin-demo", "/radar"]

    rep = next_item.pick(days, "2026-10-17")
    assert rep["mode"] == "repeat"
    assert rep["day"] == "1"
    assert rep["also"] == [{"day": "1b", "names": ["cc-plugin-demo", "/radar"]}]
    assert next_item.last_recap(days, "2026-10-17") is None

    nxt = next_item.pick(days, "2026-10-22")
    assert nxt["mode"] == "new"
    assert nxt["day"] == "2"
    assert nxt["also"] == []
    recap = next_item.last_recap(days, "2026-10-22")
    assert recap == {
        "date": "2026-10-17",
        "days": ["1", "1b"],
        "names": ["agent-radar", "/radar", "cc-plugin-demo"],
    }


def test_pick_done_when_all_ticked(tmp_path: Path):
    cl = tmp_path / "done.md"
    cl.write_text(
        "- [x] **Day 1, 2026-10-17** — Install `a@b`. **Use:** `/go`\n",
        encoding="utf-8",
    )
    days = next_item.parse(str(cl))
    res = next_item.pick(days, "2026-10-18")
    assert res == {"mode": "done", "day": None, "message": "every day is ticked", "also": []}


def test_strict_lf_line_splitting_and_invalid_dates(tmp_path: Path):
    # Non-LF line terminators must not split into fake checklist rows.
    inj = "- [ ] **Day 99** — fake"
    content = (
        "- [x] **Day 1, 2026-13-45** — Use `alpha@m`"
        + "\r" + inj
        + "\x0b" + inj
        + "\x0c" + inj
        + "\x1c" + inj
        + "\x1d" + inj
        + "\x1e" + inj
        + "\x85" + inj
        + "\u2028" + inj
        + "\u2029" + inj
        + "\n- [ ] **Day 2** — Use `beta@m`\n"
    )
    cl = tmp_path / "cl.md"
    cl.write_bytes(content.encode("utf-8"))
    days = next_item.parse(str(cl))
    assert [d["day"] for d in days] == ["1", "2"]
    assert days[0]["date"] is None


def test_exact_primitive_type_guards():
    with pytest.raises(ValueError):
        next_item.names(StrSub("`a@b`"))
    with pytest.raises(ValueError):
        next_item.parse(StrSub("/tmp/x"))
    with pytest.raises(ValueError):
        next_item.pick([], StrSub("2026-10-17"))
    with pytest.raises(ValueError):
        next_item.last_recap([], StrSub("2026-10-17"))
    with pytest.raises(ValueError):
        next_item.pick([], "2026-02-30")
    with pytest.raises(ValueError):
        next_item.ping(StrSub("teach:"), {"mode": "done", "day": None, "also": []})


def test_cli_list_day_default_and_ping_dry(tmp_path: Path, monkeypatch, capsys):
    cl = tmp_path / "checklist.md"
    cl.write_text(SAMPLE_CHECKLIST, encoding="utf-8")

    monkeypatch.setattr(sys, "argv", ["next_item.py", "--file", str(cl), "--list"])
    next_item.main()
    listed = json.loads(capsys.readouterr().out)
    assert len(listed) == 4

    monkeypatch.setattr(
        sys, "argv", ["next_item.py", "--file", str(cl), "--today", "2026-10-20", "--day", "1b"]
    )
    next_item.main()
    named = json.loads(capsys.readouterr().out)
    assert named["mode"] == "named"
    assert named["day"] == "1b"
    assert named["last"] == {
        "date": "2026-10-17",
        "days": ["1", "1b"],
        "names": ["agent-radar", "/radar", "cc-plugin-demo"],
    }

    monkeypatch.setattr(
        sys, "argv", ["next_item.py", "--file", str(cl), "--today", "2026-10-20", "--day", "99"]
    )
    next_item.main()
    missing_day = json.loads(capsys.readouterr().out)
    assert missing_day["mode"] == "none"
    assert missing_day["message"] == "no Day 99"

    monkeypatch.setenv("HERMES_PING_DRY", "1")
    monkeypatch.setenv("CHECKLIST_PING_LABEL", "com.example.mods-reminder")
    monkeypatch.setattr(
        sys, "argv", ["next_item.py", "--file", str(cl), "--today", "2026-10-20", "--ping", "teach:"]
    )
    next_item.main()
    out = capsys.readouterr().out.strip()
    assert out.startswith("teach: Day 2 ")
    assert "Last time (Day 1+1b, 2026-10-17): agent-radar, /radar, cc-plugin-demo" in out

    monkeypatch.setattr(
        sys, "argv", ["next_item.py", "--file", str(cl), "--today", "2026-13-01"]
    )
    with pytest.raises(SystemExit):
        next_item.main()


# --- Bounded subprocess tests ---


@pytest.mark.parametrize(
    "bad_timeout",
    [
        True,
        False,
        IntSub(5),
        FloatSub(5.0),
        float("nan"),
        float("inf"),
        float("-inf"),
        0,
        0.0,
        -1,
        -0.5,
        10**400,
        3600.1,
        "5",
        None,
    ],
)
def test_run_bounded_rejects_bad_timeouts(bad_timeout):
    with pytest.raises(ValueError):
        next_item._run_bounded([sys.executable, "-c", "pass"], timeout=bad_timeout)


def test_run_bounded_rejects_bad_argv_and_max_bytes():
    for bad in ([], "echo", [StrSub("echo")], ["echo", "a\x00b"], ["\x1becho"]):
        with pytest.raises(ValueError):
            next_item._run_bounded(bad)
    for bad_cap in (True, IntSub(10), 0, -5, next_item._MAX_SUBPROCESS_BYTES_CAP + 1):
        with pytest.raises(ValueError):
            next_item._run_bounded([sys.executable, "-c", "pass"], max_bytes=bad_cap)


def test_run_bounded_capture_cap_and_exact_boundary():
    res = next_item._run_bounded(
        [sys.executable, "-c", "import sys; sys.stdout.write('a'*10); sys.stderr.write('b'*10)"],
        timeout=5.0,
        max_bytes=20,
    )
    assert res["returncode"] == 0
    assert res["timed_out"] is False
    assert res["truncated"] is False
    assert len(res["stdout"]) + len(res["stderr"]) == 20

    over = next_item._run_bounded(
        [sys.executable, "-c", "import sys; sys.stdout.write('x'*50000); sys.stdout.flush()"],
        timeout=5.0,
        max_bytes=1024,
    )
    assert over["truncated"] is True
    assert over["timed_out"] is False
    assert len(over["stdout"]) + len(over["stderr"]) <= 1024


def test_run_bounded_timeout_kills_process_group(tmp_path: Path):
    pid_file = tmp_path / "child.pid"
    code = (
        "import pathlib, subprocess, sys, time; "
        f"p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)']); "
        f"pathlib.Path({str(pid_file)!r}).write_text(str(p.pid)); "
        "time.sleep(30)"
    )
    start = time.monotonic()
    res = next_item._run_bounded([sys.executable, "-c", code], timeout=0.5, max_bytes=4096)
    elapsed = time.monotonic() - start
    assert res["timed_out"] is True
    assert elapsed < 5.0
    if pid_file.exists():
        child_pid = int(pid_file.read_text(encoding="utf-8").strip())
        deadline = time.monotonic() + 2.0
        alive = True
        while time.monotonic() < deadline:
            try:
                os.kill(child_pid, 0)
            except ProcessLookupError:
                alive = False
                break
            time.sleep(0.05)
        assert not alive


def test_run_bounded_none_pipes_guard(monkeypatch):
    class FakeProc:
        pid = 999999
        stdout = None
        stderr = None
        returncode = 0

        def wait(self, timeout=None):
            return 0

    killed: list[int] = []
    monkeypatch.setattr(subprocess, "Popen", lambda *a, **kw: FakeProc())
    monkeypatch.setattr(os, "killpg", lambda pid, sig: killed.append(sig))
    with pytest.raises(RuntimeError, match="pipe unavailable"):
        next_item._run_bounded([sys.executable, "-c", "pass"])
    assert killed


def test_ping_live_calls_hermes_and_launchctl_without_double_dash(monkeypatch, capsys):
    calls: list[list[str]] = []

    def fake_run(argv, *, timeout, max_bytes):
        calls.append(list(argv))
        return {
            "returncode": 1 if len(calls) == 1 else 0,
            "stdout": b"",
            "stderr": _join("err ", "ht", "tps://u:p", "w@evil.test/p").encode("utf-8"),
            "timed_out": False,
            "truncated": False,
        }

    monkeypatch.setenv("HERMES_PING_BIN", "/usr/local/bin/hermes-ping")
    monkeypatch.setenv("CHECKLIST_PING_LABEL", "com.example.mods-reminder")
    monkeypatch.setenv("HERMES_PING_DRY", "0")
    monkeypatch.setattr(next_item, "_run_bounded", fake_run)

    next_item.ping("teach:", {"mode": "done", "day": None, "also": []})
    assert len(calls) == 2
    assert calls[0][0] == "/usr/local/bin/hermes-ping"
    assert "--" not in calls[0]
    assert calls[0][1].startswith("teach: every day is ticked;")
    assert calls[1] == ["launchctl", "bootout", f"gui/{os.getuid()}/com.example.mods-reminder"]
    err_out = capsys.readouterr().err
    assert "pw@" not in err_out
    assert "[REDACTED]" in err_out


def test_ping_rejects_leading_dash_message(monkeypatch):
    monkeypatch.setenv("HERMES_PING_BIN", "/usr/local/bin/hermes-ping")
    monkeypatch.setenv("HERMES_PING_DRY", "1")
    with pytest.raises(ValueError, match="start with '-'"):
        next_item.ping("-bad:", {"mode": "done", "day": None, "also": []})


# --- File I/O, dir_fd walk, macOS root aliases, fsync ---


def test_read_checklist_text_uses_dir_fd_and_safe_flags(tmp_path: Path, monkeypatch):
    cl = tmp_path / "list.md"
    cl.write_text("- [ ] **Day 1** — `x@y`\n", encoding="utf-8")
    seen_flags: list[tuple] = []
    real_open = os.open

    def spy_open(path, flags, mode=0o777, *, dir_fd=None):
        seen_flags.append((path, flags, dir_fd))
        return real_open(path, flags, mode) if dir_fd is None else real_open(path, flags, mode, dir_fd=dir_fd)

    monkeypatch.setattr(os, "open", spy_open)
    txt = next_item._read_checklist_text(str(cl))
    assert "Day 1" in txt
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    nonblock = getattr(os, "O_NONBLOCK", 0)
    cloexec = getattr(os, "O_CLOEXEC", 0)
    assert seen_flags[0][0] == "/"
    assert seen_flags[0][2] is None
    for path, flags, dir_fd in seen_flags[1:]:
        assert dir_fd is not None
        assert (flags & nofollow) == nofollow
        assert (flags & nonblock) == nonblock
        assert (flags & cloexec) == cloexec


def test_read_checklist_text_rejects_symlinks_fifo_oversize_and_bad_utf8(tmp_path: Path):
    real_file = tmp_path / "real.md"
    real_file.write_text("- [ ] **Day 1** — ok\n", encoding="utf-8")
    link = tmp_path / "link.md"
    link.symlink_to(real_file)
    with pytest.raises(OSError) as ei:
        next_item._read_checklist_text(str(link))
    assert ei.value.errno == errno.ELOOP

    real_dir = tmp_path / "dir"
    real_dir.mkdir()
    (real_dir / "c.md").write_text("hi\n", encoding="utf-8")
    dir_link = tmp_path / "dir_link"
    dir_link.symlink_to(real_dir)
    with pytest.raises(OSError) as ei2:
        next_item._read_checklist_text(str(dir_link / "c.md"))
    assert ei2.value.errno in (errno.ELOOP, errno.ENOTDIR)

    fifo = tmp_path / "pipe.md"
    os.mkfifo(str(fifo))
    with pytest.raises(OSError):
        next_item._read_checklist_text(str(fifo))

    big = tmp_path / "big.md"
    big.write_bytes(b"a" * 100)
    with pytest.raises(ValueError, match="size limit"):
        next_item._read_checklist_text(str(big), max_bytes=50)

    bad_utf8 = tmp_path / "bad.md"
    bad_utf8.write_bytes(b"\xff\xfe")
    with pytest.raises(UnicodeDecodeError):
        next_item._read_checklist_text(str(bad_utf8))

    for bad_path in ("", str(tmp_path) + "/", "a\x00b", "a\x1bb", StrSub(str(real_file)), "a" * 5000):
        with pytest.raises((ValueError, IsADirectoryError)):
            next_item._read_checklist_text(bad_path)


def test_main_does_not_bootout_on_symlink_error(tmp_path: Path, monkeypatch):
    real_file = tmp_path / "real.md"
    real_file.write_text("- [x] **Day 1, 2026-10-17** — ok\n", encoding="utf-8")
    link = tmp_path / "link.md"
    link.symlink_to(real_file)
    ping_called: list[bool] = []
    monkeypatch.setattr(next_item, "ping", lambda *a, **kw: ping_called.append(True))
    monkeypatch.setattr(sys, "argv", ["next_item.py", "--file", str(link), "--ping", "teach:"])
    with pytest.raises(SystemExit) as ei:
        next_item.main()
    assert "checklist error" in str(ei.value)
    assert ping_called == []


def test_main_missing_file_still_pings_done(tmp_path: Path, monkeypatch):
    seen = []
    monkeypatch.setattr(next_item, "ping", lambda p, r: seen.append((p, r["mode"])))
    monkeypatch.setattr(
        sys, "argv", ["next_item.py", "--file", str(tmp_path / "absent.md"), "--ping", "teach:"]
    )
    with pytest.raises(SystemExit) as ei:
        next_item.main()
    assert "checklist missing" in str(ei.value)
    assert seen == [("teach:", "done")]


@pytest.mark.parametrize(
    "part,target,priv_mode,part_mode,expect_ok",
    [
        ("var", "private/var", 0o040755, 0o040755, True),
        ("etc", "/private/etc", 0o040755, 0o040755, True),
        ("tmp", "private/tmp", 0o040755, 0o041777, True),
        ("tmp", "/private/tmp", 0o040755, 0o040755, True),
        ("tmp", "private/tmp", 0o040755, 0o040777, False),
        ("var", "private/var", 0o040755, 0o041777, False),
        ("etc", "private/etc", 0o040755, 0o041777, False),
        ("var", "private/var", 0o040775, 0o040755, False),
        ("tmp", "private/tmp", 0o041777, 0o041777, False),
        ("var", "other/var", 0o040755, 0o040755, False),
        ("etc", "../private/etc", 0o040755, 0o040755, False),
    ],
)
def test_macos_root_alias_helper(monkeypatch, part, target, priv_mode, part_mode, expect_ok):
    monkeypatch.setattr(sys, "platform", "darwin")
    nofollow = getattr(os, "O_NOFOLLOW", 0o400000)
    dir_flags = os.O_RDONLY | os.O_DIRECTORY | nofollow

    class FakeStat:
        def __init__(self, st_mode: int, st_uid: int = 0):
            self.st_mode = st_mode
            self.st_uid = st_uid

    opened: list[tuple] = []
    closed: list[int] = []

    def fake_lstat(name, *, dir_fd=None):
        assert dir_fd == 10 and name == part
        return FakeStat(stat.S_IFLNK | 0o777, 0)

    def fake_readlink(name, *, dir_fd=None):
        assert dir_fd == 10 and name == part
        return target

    def fake_open(name, flags, dir_fd=None):
        assert (flags & nofollow) == nofollow
        opened.append((name, dir_fd))
        if name == "private" and dir_fd == 10:
            return 20
        if name == part and dir_fd == 20:
            return 30
        raise AssertionError(f"unexpected open {name} dir_fd={dir_fd}")

    real_fstat = os.fstat
    real_close = os.close

    def fake_fstat(fd):
        if fd == 20:
            return FakeStat(priv_mode, 0)
        if fd == 30:
            return FakeStat(part_mode, 0)
        return real_fstat(fd)

    def fake_close(fd):
        if fd in (20, 30):
            closed.append(fd)
            return
        real_close(fd)

    monkeypatch.setattr(os, "lstat", fake_lstat)
    monkeypatch.setattr(os, "readlink", fake_readlink)
    monkeypatch.setattr(os, "open", fake_open)
    monkeypatch.setattr(os, "fstat", fake_fstat)
    monkeypatch.setattr(os, "close", fake_close)

    if expect_ok:
        fd = next_item._open_macos_root_alias(10, part, dir_flags)
        assert fd == 30
        assert opened == [("private", 10), (part, 20)]
        assert closed == [20]
    else:
        with pytest.raises((PermissionError, OSError)):
            next_item._open_macos_root_alias(10, part, dir_flags)


def test_macos_root_alias_rejects_non_root_uid_and_disallowed_name(monkeypatch):
    monkeypatch.setattr(sys, "platform", "darwin")
    dir_flags = os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0)
    with pytest.raises(PermissionError):
        next_item._open_macos_root_alias(10, "usr", dir_flags)

    class FakeStat:
        st_mode = stat.S_IFLNK | 0o777
        st_uid = 501

    monkeypatch.setattr(os, "lstat", lambda name, dir_fd=None: FakeStat())
    with pytest.raises(PermissionError, match="not owned by root"):
        next_item._open_macos_root_alias(10, "var", dir_flags)


def test_macos_root_alias_not_invoked_on_linux(monkeypatch, tmp_path: Path):
    monkeypatch.setattr(sys, "platform", "linux")
    called = []
    monkeypatch.setattr(next_item, "_open_macos_root_alias", lambda *a: called.append(a))
    cl = tmp_path / "x.md"
    cl.write_text("- [ ] **Day 1** — ok\n", encoding="utf-8")
    next_item._read_checklist_text(str(cl))
    assert called == []


def test_fsync_tolerates_expected_errnos_and_propagates_others(monkeypatch):
    for code in (
        errno.EINVAL,
        errno.EROFS,
        getattr(errno, "ENOTSUP", errno.EOPNOTSUPP),
        getattr(errno, "EOPNOTSUPP", errno.ENOTSUP),
    ):
        def raise_ok(_fd, c=code):
            raise OSError(c, "unsupported")

        monkeypatch.setattr(os, "fsync", raise_ok)
        next_item._fsync_dir_tolerating(3)

    for bad in (errno.EBADF, errno.EIO, errno.EPERM):
        def raise_bad(_fd, c=bad):
            raise OSError(c, "fatal")

        monkeypatch.setattr(os, "fsync", raise_bad)
        with pytest.raises(OSError) as ei:
            next_item._fsync_dir_tolerating(3)
        assert ei.value.errno == bad


# --- Env validation ---


def test_home_absent_uses_validated_passwd_fallback(monkeypatch):
    monkeypatch.delenv("HOME", raising=False)
    monkeypatch.setattr(pwd, "getpwuid", lambda _uid: type("Pw", (), {"pw_dir": "/home/tester"})())
    assert next_item._resolve_home() == "/home/tester"
    assert next_item._default_checklist_path() == (
        "/home/tester/ops/site-private/memory/project_claude_code_mods_rollout.md"
    )
    monkeypatch.setattr(pwd, "getpwuid", lambda _uid: type("Pw", (), {"pw_dir": "relative"})())
    with pytest.raises(ValueError, match="fallback"):
        next_item._resolve_home()


@pytest.mark.parametrize(
    "bad_home",
    [
        StrSub("/home/user"),
        "",
        "home/user",
        "../home/user",
        "/home/a/../b",
        "/home/\x00user",
        "/home/\x07user",
        "/home/\x1buser",
        "/home/\x7fuser",
        "/home/\x85user",
        "/home/\nuser",
        "/home/\ruser",
        "/home/\u2028user",
        "/home/\u2029user",
        "/home/\u200buser",
        "/home/\u202euser",
        "/home/\ufeffuser",
        "/home/\ud800user",
        "/" + "a" * 5000,
    ],
)
def test_home_present_invalid_fails_closed(monkeypatch, bad_home):
    monkeypatch.setattr(os, "environ", {"HOME": bad_home})
    with pytest.raises(ValueError):
        next_item._resolve_home()


def test_env_vars_validation(monkeypatch):
    monkeypatch.setenv("HOME", "/home/tester")
    monkeypatch.delenv("HERMES_PING_BIN", raising=False)
    assert next_item._validate_hermes_ping_bin() == "/home/tester/.local/bin/hermes-ping"
    monkeypatch.setenv("HERMES_PING_BIN", "")
    assert next_item._validate_hermes_ping_bin() == "/home/tester/.local/bin/hermes-ping"
    monkeypatch.setenv("HERMES_PING_BIN", "hermes-ping")
    assert next_item._validate_hermes_ping_bin() == "hermes-ping"
    for bad in ("-flag", "   ", "/a/../b", "/a\x1bb", StrSub("/bin/x")):
        monkeypatch.setattr(os, "environ", {"HERMES_PING_BIN": bad, "HOME": "/home/tester"})
        with pytest.raises(ValueError):
            next_item._validate_hermes_ping_bin()

    for good in ("", "com.example.mods-reminder", "a_b.c-1"):
        monkeypatch.setenv("CHECKLIST_PING_LABEL", good)
        assert next_item._validate_checklist_ping_label() == good
    for bad in ("-bad", ".bad", "a..b", "a/b", "a b", "a\x07b", "a" * 256, StrSub("com.a.b")):
        monkeypatch.setattr(os, "environ", {"CHECKLIST_PING_LABEL": bad})
        with pytest.raises(ValueError):
            next_item._validate_checklist_ping_label()

    for truthy in ("1", "true", "TRUE", "yes", "on"):
        monkeypatch.setenv("HERMES_PING_DRY", truthy)
        assert next_item._validate_hermes_ping_dry() is True
    for falsy in ("", "0", "false", "FALSE", "no", "off"):
        monkeypatch.setenv("HERMES_PING_DRY", falsy)
        assert next_item._validate_hermes_ping_dry() is False
    for bad in ("maybe", "2", "1\n", StrSub("1")):
        monkeypatch.setattr(os, "environ", {"HERMES_PING_DRY": bad})
        with pytest.raises(ValueError):
            next_item._validate_hermes_ping_dry()


# --- Sanitizer: 22 ANSI/control probes ---


ANSI_PROBES = [
    ("7bit_csi_color", "\x1b[31mred\x1b[0m", "red"),
    ("7bit_csi_private", "\x1b[?2004hvisible\x1b[?2004l", "visible"),
    ("7bit_csi_unterminated", "ok\x1b[31;1;2", "ok"),
    ("7bit_csi_abort_can", "a\x1b[31\x18b", "ab"),
    ("7bit_csi_abort_sub", "a\x1b[31\x1ab", "ab"),
    ("7bit_csi_abort_esc", "a\x1b[31\x1b[32mb\x1b[0m", "ab"),
    ("7bit_csi_abort_nl", "a\x1b[31\nb", "a\nb"),
    ("c1_csi", "x\x9b31;1my\x9b0mz", "xyz"),
    ("c1_csi_unterminated", "x\x9b12;34", "x"),
    ("osc_bel_multiline", "p\x1b]8;;https://evil.test\nline2\x07q", "pq"),
    ("osc_st_multiline", "p\x1b]0;t1\nt2\x1b\\q", "pq"),
    ("c1_osc_c1st", "p\x9d0;t1\nt2\x9cq", "pq"),
    ("dcs_multiline", "p\x1bP1$qfoo\nbar\x1b\\q", "pq"),
    ("c1_dcs_multiline", "p\x901$qfoo\nbar\x9cq", "pq"),
    ("sos_multiline", "p\x1bXsecret\nline\x1b\\q", "pq"),
    ("pm_multiline", "p\x1b^priv\nline\x1b\\q", "pq"),
    ("apc_multiline", "p\x1b_app\nline\x1b\\q", "pq"),
    ("c1_apc_multiline", "p\x9fapp\nline\x9cq", "pq"),
    ("esc_slash_preserved", "\x1b/def", "/def"),
    ("esc_charset_g0", "\x1b(Bhello\x1b)0!", "hello!"),
    ("esc_utf8_select", "\x1b%Ghello", "hello"),
    ("c0_del_c1_cf_zl_zp", "a\x00\x07\x0b\x0c\x7f\x85\u200b\u202e\ufeffb\u2028c\u2029d", "ab\nc\nd"),
]


@pytest.mark.parametrize("name,raw,expected", ANSI_PROBES)
def test_ansi_control_probes(name, raw, expected):
    assert next_item.sanitize_text(raw) == expected, name


def test_ansi_obfuscated_secret_is_scrubbed():
    raw = _join("ht", "tps://u:\x1b[31m", "MYPW", "01\x1b[0m@evil.test/p")
    out = next_item.sanitize_text(raw)
    assert "MYPW01" not in out
    assert "[REDACTED]" in out


# --- Sanitizer: 46 secret probes + idempotency + no ]] doubling ---


def _secret_probes() -> list[tuple]:
    pem_hdr = _join("-----", "BE", "GIN ", "PRIV", "ATE KEY", "-----")
    pem_ftr = _join("-----", "E", "ND ", "PRIV", "ATE KEY", "-----")
    pem_body = _join("KEY", "BODY", "01", "SAMPLE")
    pw1 = _join("SEC", "PASS", "11")
    pw2 = _join("SEC", "PASS", "22")
    pw_comma = _join("PW", "A,B;C", "99")
    tk = _join("TOK", "VAL", "88")
    ex = _join("EX", "ID1")
    bearer_kw = _join("Bear", "er")
    basic_kw = _join("Bas", "ic")
    digest_kw = _join("Dig", "est")
    aws_kw = _join("AWS4-", "HMAC-", "SHA256")
    cred_kw = _join("Cred", "ential")
    sig_kw = _join("Sign", "ature")
    resp_kw = _join("resp", "onse")
    ak = _join("AK", "IA", "TEST", "0001")
    gh = _join("g", "hp_", "TEST", "0002")

    return [
        ("url_basic_cred", _join("ht", "tps://u:", pw1, "@example.test/p"), [pw1]),
        ("url_comma_semi_in_pw", _join("ht", "tps://u:", pw_comma, "@example.test/p"), [pw_comma, "B;C"]),
        ("url_comma_split_two_urls", _join("ht", "tps://u:", pw1, "@a.test,ht", "tps://u2:", pw2, "@b.test"), [pw1, pw2]),
        ("url_semi_split_two_urls", _join("ht", "tps://u:", pw1, "@a.test;ht", "tps://u2:", pw2, "@b.test"), [pw1, pw2]),
        ("url_pw_comma_then_next_url", _join("ht", "tps://u:", pw_comma, "@a.test,ht", "tps://v:", pw2, "@b.test"), [pw_comma, pw2]),
        ("url_nested_https", _join("ht", "tps://a.test/r?u=ht", "tps://u:", pw1, "@evil.test/x"), [pw1]),
        ("url_nested_go_scheme", _join("ht", "tps://a.test/r?u=go_app://u:", pw1, "@evil.test/x"), [pw1]),
        ("url_nested_go_scheme_standalone", _join("go_svc://u:", pw1, "@evil.test/p"), [pw1]),
        ("url_scan_past_slash_at", _join("ht", "tps://u:", pw1, "@s/w@evil.test/p"), [pw1, "s/w"]),
        ("url_scan_past_domain_slash_at", _join("ht", "tps://u:", pw1, "@s.test/w@evil.test/p"), [pw1, "s.test/w"]),
        ("bare_scan_past_slash_at", _join("u:", pw1, "@s/w@evil.test/p"), [pw1, "s/w"]),
        ("bare_scan_past_domain_slash_at", _join("u:", pw1, "@s.test/w@evil.test/p"), [pw1, "s.test/w"]),
        ("bare_slash_exid_at", _join("alice/", ex, "@evil.test"), [ex]),
        ("url_slash_exid_at", _join("ht", "tps://alice/", ex, "@evil.test/x"), [ex]),
        ("bare_user_pw_slash_at", _join("u:", pw1, "/@"), [pw1]),
        ("url_user_pw_slash_at", _join("ht", "tps://u:", pw1, "/@example.test"), [pw1]),
        ("bare_empty_user_pw_slash_at", _join(":", pw1, "/@"), [pw1]),
        ("url_empty_user_pw_slash_at", _join("ht", "tps://:", pw1, "/@example.test"), [pw1]),
        ("bare_usr_colon_slash_at", _join("u", "sr:/@example.test"), ["usr:"]),
        ("bare_usr_scheme_empty_at", _join("u", "sr://@example.test"), ["usr://"]),
        ("url_embedded_usr_scheme_at", _join("ht", "tps://example.test/u", "sr://@evil.test"), ["usr://"]),
        ("matrix_jsessionid", _join("ht", "tps://example.test/a;jsessionid=", tk, "/end"), [tk]),
        ("matrix_phpsessid", _join("ht", "tps://example.test/a;phpsessid=", tk, ";v=1"), [tk]),
        ("bare_matrix_jsessionid", _join("path;jsessionid=", tk), [tk]),
        ("query_token", _join("ht", "tps://example.test/?token=", tk), [tk]),
        ("query_double_pct_key", _join("ht", "tps://example.test/?access%255Ftoken=", tk), [tk]),
        ("bare_query_double_pct_key", _join("?access%255Ftoken=", tk), [tk]),
        ("query_next_single_pct_url", _join("ht", "tps://example.test/?next=ht", "tps%3A%2F%2Fu%3A", pw1, "%40evil.test%2F"), [pw1]),
        ("query_next_double_pct_url", _join("ht", "tps://example.test/?next=ht", "tps%253A%252F%252Fu%253A", pw1, "%2540evil.test%252F"), [pw1]),
        ("bare_next_single_pct_url", _join("next=ht", "tps%3A%2F%2Fu%3A", pw1, "%40evil.test%2F"), [pw1]),
        ("double_pct_hash_eq_token", _join("ht", "tps://example.test/a%2523token%253D", tk), [tk]),
        ("bare_double_pct_hash_eq", _join("a%2523token%253D", tk), [tk]),
        ("query_secret_nested_url", _join("ht", "tps://example.test/?token=ht", "tps://evil.test/", tk), [tk]),
        ("auth_single_char", _join("Auth", "orization: x"), [" x"]),
        ("auth_three_char", _join("Auth", "orization: abc"), ["abc"]),
        ("auth_bearer", _join("Auth", "orization: ", bearer_kw, " ", gh), [gh]),
        ("auth_basic", _join("Auth", "orization: ", basic_kw, " ", tk), [tk]),
        ("auth_custom_quoted_escaped", _join("Auth", "orization: Cust \"a\\\"b\" ", tk), [tk, "a\\\"b"]),
        ("auth_json_quoted", _join("{\"Auth", "orization\": \"", bearer_kw, " ", tk, "\", \"ok\": true}"), [tk]),
        ("auth_digest_multipart", _join("Auth", "orization: ", digest_kw, " username=\"a\", ", resp_kw, "=\"", tk, "\""), [tk]),
        ("auth_hawk_multipart", _join("Auth", "orization: Ha", "wk id=\"1\", mac=\"", tk, "\""), [tk]),
        ("auth_aws4_multipart", _join("Auth", "orization: ", aws_kw, " ", cred_kw, "=", ak, "/x, ", sig_kw, "=", tk), [ak, tk]),
        ("proxy_auth_bearer", _join("Proxy-Auth", "orization: ", bearer_kw, " ", tk), [tk]),
        ("proxy_auth_digest", _join("Proxy-Auth", "orization: ", digest_kw, " realm=\"r\", ", resp_kw, "=\"", tk, "\""), [tk]),
        ("pem_block_full", _join("pre ", pem_hdr, "\n", pem_body, "\n", pem_ftr, " post"), [pem_hdr, pem_body, pem_ftr]),
        ("pem_bare_begin", _join("oops ", "-----", "BE", "GIN ", "RAW", "KEY"), ["-----BEGIN"]),
    ]


@pytest.mark.parametrize("name,raw,forbidden", _secret_probes())
def test_secret_probes_and_idempotency(name, raw, forbidden):
    once = next_item.sanitize_text(raw)
    twice = next_item.sanitize_text(once)
    assert once == twice, f"not idempotent: {name}"
    assert "]]" not in once, f"bracket doubling: {name}: {once!r}"
    assert "[REDACTED]" in once, f"missing redaction marker: {name}: {once!r}"
    for secret in forbidden:
        assert secret not in once, f"leaked {secret!r} in {name}: {once!r}"


# --- Sanitizer: 7 preservation probes ---


PRESERVATION_PROBES = [
    "[::1]:8080/@alice/repo",
    "intranet:8080/@alice/repo",
    "@alice/repo",
    "Unauthorized: bad",
    "#section-2",
    "?page=2&sort=asc",
    "agent-radar@mkt",
]


@pytest.mark.parametrize("sample", PRESERVATION_PROBES)
def test_preservation_probes(sample):
    assert next_item.sanitize_text(sample) == sample
    assert next_item.sanitize_text(next_item.sanitize_text(sample)) == sample


def _protocol_relative_secret_probes() -> list[tuple]:
    tok = _join("TOK", "VAL", "77")
    tok2 = _join("TOK", "VAL", "88")
    user_only = _join("US", "ER", "77")
    return [
        (
            "eq_dbl_slash_url",
            _join("ht", "tps://a.example.test/r?x=//u:", tok, "@evil.example.test/p"),
            [tok],
            "https://a.example.test/r?x=//[REDACTED]@evil.example.test/p",
        ),
        (
            "eq_dbl_slash_query",
            _join("?next=//u:", tok, "@evil.example.test/p"),
            [tok],
            "?next=//[REDACTED]@evil.example.test/p",
        ),
        (
            "eq_dbl_slash_frag",
            _join("ht", "tps://a.example.test/r#x=//u:", tok, "@evil.example.test/p"),
            [tok],
            "https://a.example.test/r#x=//[REDACTED]@evil.example.test/p",
        ),
        (
            "eq_dbl_slash_bare",
            _join("x=//u:", tok, "@evil.example.test/p"),
            [tok],
            "[REDACTED]@evil.example.test/p",
        ),
        (
            "eq_dbl_slash_bare_ip_no_colon",
            _join("x=//", tok, "@127.0.0.1/p"),
            [tok],
            "[REDACTED]@127.0.0.1/p",
        ),
        (
            "eq_dbl_slash_url_ip_no_colon",
            _join("ht", "tps://a.example.test/r?x=//", tok, "@127.0.0.1/p"),
            [tok],
            "https://a.example.test/r?x=//[REDACTED]@127.0.0.1/p",
        ),
        (
            "eq_dbl_slash_url_user_only",
            _join("ht", "tps://a.example.test/r?x=//", user_only, "@evil.example.test/p"),
            [user_only],
            "https://a.example.test/r?x=//[REDACTED]@evil.example.test/p",
        ),
        (
            "eq_dbl_slash_url_empty_user",
            _join("ht", "tps://a.example.test/r?x=//", "@evil.example.test/p"),
            [],
            "https://a.example.test/r?x=//[REDACTED]@evil.example.test/p",
        ),
        (
            "eq_dbl_slash_url_user_slash_at",
            _join("ht", "tps://a.example.test/r?x=//u:", tok, "/@evil.example.test/p"),
            [tok],
            "https://a.example.test/r?x=//[REDACTED]@evil.example.test/p",
        ),
        (
            "eq_dbl_slash_url_nested_at",
            _join("ht", "tps://a.example.test/r?x=//u:", tok, "@s/w@evil.example.test/p"),
            [tok, "s/w"],
            "https://a.example.test/r?x=//[REDACTED]@evil.example.test/p",
        ),
        (
            "eq_dbl_slash_url_pct_at_ip_no_colon",
            _join("ht", "tps://a.example.test/r?x=//", tok, "%40127.0.0.1/p"),
            [tok],
            "https://a.example.test/r?x=[REDACTED]@127.0.0.1/p",
        ),
        (
            "eq_dbl_slash_url_encoded_nested_param",
            _join("ht", "tps://a.example.test/r?x=//u:", tok, "@evil.example.test/a%2523token%253D", tok2),
            [tok, tok2],
            "https://a.example.test/r?x=//[REDACTED]@evil.example.test/a#token=[REDACTED]",
        ),
        (
            "eq_dbl_slash_url_preserves_following_email",
            _join("ht", "tps://a.example.test/r?x=//u:", tok, "@a.test&y=alice@example.test"),
            [tok],
            "https://a.example.test/r?x=//[REDACTED]@a.test&y=alice@example.test",
        ),
        (
            "eq_dbl_slash_url_comma_sep_pair",
            _join("ht", "tps://a.example.test/r?x=//u:", tok, "@a.test,y=//v:", tok2, "@b.test"),
            [tok, tok2],
            "https://a.example.test/r?x=//[REDACTED]@a.test,y=//[REDACTED]@b.test",
        ),
    ]


@pytest.mark.parametrize("name,raw,forbidden,expected", _protocol_relative_secret_probes())
def test_protocol_relative_credential_probes(name, raw, forbidden, expected):
    once = next_item.sanitize_text(raw)
    twice = next_item.sanitize_text(once)
    assert once == expected, name
    assert once == twice, f"not idempotent: {name}"
    assert "]]" not in once, f"bracket doubling: {name}: {once!r}"
    assert "[REDACTED]" in once, f"missing redaction marker: {name}: {once!r}"
    for secret in forbidden:
        assert secret not in once, f"leaked {secret!r} in {name}: {once!r}"


@pytest.mark.parametrize(
    "sample",
    [
        "alice@example.test",
        "?email=alice@example.test",
        "https://a.example.test/r?email=alice@example.test",
        "file:///Users/alice/doc.md",
        "https://a.example.test/r?u=file:///Users/alice/doc.md",
        "https://a.example.test/r?x=//example.test/@alice",
        "https://a.example.test/r?x=//[::1]:8080/@alice/repo",
        "https://a.example.test/r?x=//example.test/path",
        "org/pkg@1.2.3",
    ],
)
def test_protocol_relative_and_benign_preservation(sample):
    assert next_item.sanitize_text(sample) == sample
    assert next_item.sanitize_text(next_item.sanitize_text(sample)) == sample


# --- 18 50k timing benchmarks (< 0.1s; key paths < 0.05s) ---


def _bench_cases() -> list[tuple]:
    pem_bare = _join("-----", "BE", "GIN ")
    pem_hdr = _join("-----", "BE", "GIN ", "PRIV", "ATE KEY", "-----")
    return [
        ("comma_sep_urls", _join(",ht", "tps://a.test") * 3400, 0.05),
        ("semi_sep_urls", _join(";ht", "tps://a.test") * 3400, 0.05),
        ("at_b_test_slash", "a@b.test/" * 5555, 0.05),
        ("pct25_repeat", "%25" * 16666, 0.05),
        ("query_a_eq_1_amp", "?a=1&" * 10000, 0.05),
        ("bare_pem_begin_5950", pem_bare * 5950, 0.05),
        ("pem_hdr_unclosed", (pem_hdr + "\n") * 1700, 0.1),
        ("auth_lines", _join("Auth", "orization: x\n") * 3000, 0.1),
        ("proxy_auth_lines", _join("Proxy-Auth", "orization: x\n") * 2200, 0.1),
        ("matrix_params", "a;k=v;" * 8300, 0.1),
        ("many_userinfo_ats", _join("ht", "tps://a.test/") + "u:p@" * 12000, 0.1),
        ("ansi_csi_repeat", "\x1b[31m" * 10000, 0.1),
        ("ansi_osc_repeat", "\x1b]0;abc\x07" * 5500, 0.1),
        ("ansi_csi_unterminated", "\x1b[123" * 10000, 0.1),
        ("ansi_c1_dcs", "\x90+qab\x9c" * 7000, 0.1),
        ("nested_schemes", _join("ht", "tps://a.test/") + "go_s://x/" * 5000, 0.1),
        ("line_regex_50k", "- [ ] **Day 1, 2026-01-01" + "a" * 50000, 0.1),
        ("names_backticks_50k", "`" + "a" * 50000, 0.1),
    ]


@pytest.mark.parametrize("name,payload,limit_s", _bench_cases())
def test_50k_linear_benchmarks(name, payload, limit_s):
    start = time.monotonic()
    if name == "line_regex_50k":
        next_item.LINE.match(payload)
    elif name == "names_backticks_50k":
        next_item.names(payload)
    else:
        next_item.sanitize_text(payload)
    elapsed = time.monotonic() - start
    assert elapsed < limit_s, f"{name} took {elapsed:.4f}s (limit {limit_s}s)"
