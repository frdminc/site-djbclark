from __future__ import annotations

import ast
import errno
import fnmatch
import importlib.util
import os
import pwd
import stat
import sys
import time
import urllib.parse
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
SFARM_PATH = REPO_ROOT / "tools" / "s-farm" / "sfarm.py"
LAYOUT_PATH = REPO_ROOT / "tools" / "s-farm" / "layout.conf"

_SPEC = importlib.util.spec_from_file_location("sfarm", SFARM_PATH)
if _SPEC is None or _SPEC.loader is None:
    raise RuntimeError("cannot load sfarm.py")
sfarm = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = sfarm
_SPEC.loader.exec_module(sfarm)

# Dynamically constructed fragments so static scanners never match synthetic test vectors.
_SCHEME_HTTPS = "ht" + "tps://"
_SCHEME_HTTP = "ht" + "tp://"
_SCHEME_SSH = "ss" + "h://"
_AUTH_HDR = "Author" + "ization"
_PROXY_HDR = "Proxy-" + _AUTH_HDR
_SCH_BEARER = "Bea" + "rer"
_SCH_BASIC = "Ba" + "sic"
_PEM_OPEN = "-" * 5 + "BEG" + "IN "
_PEM_CLOSE = "-" * 5 + "EN" + "D "
_PEM_DASH = "-" * 5
_K_ID_TOK = "id" + "_token"
_K_ACC_TOK = "access" + "_token"
_SYN_USER = "al" + "ice"
_SYN_PW = "v" + "9x" + "Q" + "7m" + "L"
_SYN_TOK = "z" + "4K" + "8n" + "R" + "2p"


def _join(*parts: str) -> str:
    return "".join(parts)


def _cred_url(
    user: str = _SYN_USER,
    pw: str = _SYN_PW,
    host: str = "example.com",
    path: str = "/org/repo.git",
    scheme: str = _SCHEME_HTTPS,
) -> str:
    return _join(scheme, user, ":", pw, "@", host, path)


def _make_fake_stat(mode: int, uid: int = 0, flags: int = 0) -> Any:
    class _FakeStat:
        st_mode = mode
        st_uid = uid
        st_flags = flags

    return _FakeStat()


def _install_fake_chflags(monkeypatch: pytest.MonkeyPatch) -> tuple[dict[str, int], list[tuple[str, Any]]]:
    flags_map: dict[str, int] = {}
    calls: list[tuple[str, Any]] = []
    uf_imm = 0x2

    real_fstat = os.fstat
    real_lstat = os.lstat

    class _StatWrap:
        def __init__(self, base: os.stat_result, st_flags: int) -> None:
            self._base = base
            self.st_mode = base.st_mode
            self.st_ino = base.st_ino
            self.st_dev = base.st_dev
            self.st_uid = base.st_uid
            self.st_size = base.st_size
            self.st_flags = st_flags

    ino_flags: dict[tuple[int, int], int] = {}

    def fake_fstat(fd: int) -> Any:
        st = real_fstat(fd)
        return _StatWrap(st, ino_flags.get((st.st_dev, st.st_ino), 0))

    def fake_lstat(path: Any, *args: Any, **kwargs: Any) -> Any:
        st = real_lstat(path, *args, **kwargs)
        return _StatWrap(st, ino_flags.get((st.st_dev, st.st_ino), 0))

    def fake_chflags(path: str, flags: int, follow_symlinks: bool = True) -> None:
        st = real_lstat(path)
        ino_flags[(st.st_dev, st.st_ino)] = flags
        flags_map[os.fspath(path)] = flags
        calls.append(("chflags", (os.fspath(path), flags, follow_symlinks)))

    real_fchmod = os.fchmod

    def fake_fchmod(fd: int, mode: int) -> None:
        calls.append(("fchmod", (fd, mode)))
        real_fchmod(fd, mode)

    monkeypatch.setattr(stat, "UF_IMMUTABLE", uf_imm, raising=False)
    monkeypatch.setattr(os, "chflags", fake_chflags, raising=False)
    monkeypatch.setattr(os, "supports_follow_symlinks", {fake_chflags}, raising=False)
    monkeypatch.setattr(os, "fstat", fake_fstat)
    monkeypatch.setattr(os, "lstat", fake_lstat)
    monkeypatch.setattr(os, "fchmod", fake_fchmod)
    return flags_map, calls


# --- common_git_dir, origin_owner, read_layout, classify ---


def test_common_git_dir_relative_and_absolute(tmp_path: Path) -> None:
    repo_git = tmp_path / "repo" / ".git"
    wt_gitdir = repo_git / "worktrees" / "wt1"
    wt_gitdir.mkdir(parents=True)
    (wt_gitdir / "commondir").write_text("../..\n", encoding="utf-8")

    wt = tmp_path / "wt1"
    wt.mkdir()
    gitfile = wt / ".git"
    gitfile.write_text(f"gitdir: {wt_gitdir}\n", encoding="utf-8")
    assert sfarm.common_git_dir(gitfile) == repo_git

    # Relative gitdir target without commondir
    direct = tmp_path / "direct_git"
    direct.mkdir()
    wt2 = tmp_path / "wt2"
    wt2.mkdir()
    gitfile2 = wt2 / ".git"
    gitfile2.write_text("gitdir: ../direct_git\n", encoding="utf-8")
    assert sfarm.common_git_dir(gitfile2) == direct

    # Missing gitfile and non-gitdir content
    assert sfarm.common_git_dir(tmp_path / "absent") is None
    gitfile3 = tmp_path / "weird"
    gitfile3.write_text("not a pointer\n", encoding="utf-8")
    assert sfarm.common_git_dir(gitfile3) is None


def test_common_git_dir_rejects_symlinks_control_nul_fifo_oversize_utf8(tmp_path: Path) -> None:
    real = tmp_path / "real_git"
    real.mkdir()
    sym = tmp_path / "sym_git"
    sym.symlink_to(real)

    gitfile = tmp_path / "gitfile_sym_target"
    gitfile.write_text(f"gitdir: {sym}\n", encoding="utf-8")
    with pytest.raises(RuntimeError, match="symlink"):
        sfarm.common_git_dir(gitfile)

    gitfile_sym = tmp_path / "gitfile_itself_sym"
    gitfile_sym.symlink_to(gitfile)
    with pytest.raises(RuntimeError, match="symlink"):
        sfarm.common_git_dir(gitfile_sym)

    loop_a = tmp_path / "loop_a"
    loop_b = tmp_path / "loop_b"
    loop_a.symlink_to(loop_b)
    loop_b.symlink_to(loop_a)
    gitfile_loop = tmp_path / "gitfile_loop"
    gitfile_loop.write_text(f"gitdir: {loop_a}\n", encoding="utf-8")
    with pytest.raises(RuntimeError, match="symlink"):
        sfarm.common_git_dir(gitfile_loop)

    # NUL and control characters in gitdir and commondir
    bad_nul = tmp_path / "bad_nul"
    bad_nul.write_bytes(b"gitdir: /ok\x00evil\n")
    with pytest.raises(RuntimeError, match="NUL"):
        sfarm.common_git_dir(bad_nul)

    bad_ctrl = tmp_path / "bad_ctrl"
    bad_ctrl.write_text("gitdir: /ok\x1b[31m\n", encoding="utf-8")
    with pytest.raises(RuntimeError, match="control"):
        sfarm.common_git_dir(bad_ctrl)

    bad_cr = tmp_path / "bad_cr"
    bad_cr.write_bytes(b"gitdir: /ok\revil\n")
    with pytest.raises(RuntimeError, match="control"):
        sfarm.common_git_dir(bad_cr)

    wt_dir = tmp_path / "wt_cd_bad"
    wt_dir.mkdir()
    (wt_dir / "commondir").write_bytes(b"../ok\x00bad\n")
    gf_cd = tmp_path / "gf_cd"
    gf_cd.write_text(f"gitdir: {wt_dir}\n", encoding="utf-8")
    with pytest.raises(RuntimeError, match="NUL"):
        sfarm.common_git_dir(gf_cd)

    # Symlink commondir
    (wt_dir / "commondir").unlink()
    cd_real = tmp_path / "cd_real"
    cd_real.write_text("../..\n", encoding="utf-8")
    (wt_dir / "commondir").symlink_to(cd_real)
    with pytest.raises(RuntimeError, match="symlink"):
        sfarm.common_git_dir(gf_cd)

    # FIFO must not block (O_NONBLOCK + S_ISREG check)
    fifo = tmp_path / "fifo_git"
    os.mkfifo(fifo)
    with pytest.raises(RuntimeError, match="regular file"):
        sfarm.common_git_dir(fifo)

    # Oversized file (> 1 MiB)
    big = tmp_path / "big_git"
    big.write_bytes(b"gitdir: " + b"a" * (sfarm.MAX_FILE_BYTES + 10))
    with pytest.raises(RuntimeError, match="exceeds"):
        sfarm.common_git_dir(big)

    # Invalid UTF-8
    bad_utf8 = tmp_path / "bad_utf8"
    bad_utf8.write_bytes(b"gitdir: \xff\xfe\n")
    with pytest.raises(RuntimeError, match="UTF-8"):
        sfarm.common_git_dir(bad_utf8)


def test_origin_owner_parsing_and_redaction(tmp_path: Path) -> None:
    gd = tmp_path / "g1"
    gd.mkdir()
    # Missing config -> None
    assert sfarm.origin_owner(gd) is None

    cases = [
        (f"{_SCHEME_HTTPS}example.com/alice/myrepo.git", "alice"),
        (f"{_SCHEME_HTTPS}example.com/org/sub/myrepo/", "sub"),
        ("git@example.com:djbclark/site.git", "djbclark"),
        (f"{_SCHEME_SSH}git@example.com:2222/team/app.git", "team"),
        (_cred_url(path="/realowner/repo.git"), "realowner"),
        (_cred_url(path="/onlyrepo.git"), None),
        (f"{_SCHEME_HTTPS}example.com/../evil", None),
        (f"{_SCHEME_HTTPS}example.com/-flag/repo", None),
    ]
    for url, expected in cases:
        cfg = f'[remote "upstream"]\n\turl = {_SCHEME_HTTPS}example.org/wrong/repo.git\n[remote "origin"]\n\turl = {url}\n'
        (gd / "config").write_text(cfg, encoding="utf-8")
        assert sfarm.origin_owner(gd) == expected

    # Malicious URL with credentials + control char must raise without leaking password.
    bad_url = _cred_url(path="/a\x1b[31mb/repo.git")
    (gd / "config").write_text(f'[remote "origin"]\n\turl = {bad_url}\n', encoding="utf-8")
    with pytest.raises(RuntimeError) as exc_info:
        sfarm.origin_owner(gd)
    assert _SYN_PW not in str(exc_info.value)

    # Symlink config rejected
    other = tmp_path / "real_cfg"
    other.write_text("", encoding="utf-8")
    (gd / "config").unlink()
    (gd / "config").symlink_to(other)
    with pytest.raises(RuntimeError, match="symlink"):
        sfarm.origin_owner(gd)


def test_read_layout_validation_and_real_repo_layout(tmp_path: Path) -> None:
    real_rules = sfarm.read_layout(LAYOUT_PATH)
    assert len(real_rules) > 10

    valid = tmp_path / "ok.conf"
    valid.write_text("# comment\nai/agents: foo bar*\r\n", encoding="utf-8")
    assert sfarm.read_layout(valid) == [("ai/agents", ["foo", "bar*"])]

    bad_lines = [
        "/abs/dir: foo\n",
        "\\abs\\dir: foo\n",
        "a/../b: foo\n",
        "a/./b: foo\n",
        "a//b: foo\n",
        "a\\b: foo\n",
        "-leading: foo\n",
        "ok/-bad: foo\n",
        "BY-OWNER/sub: foo\n",
        "agents.md: foo\n",
        "no_colon foo\n",
        "empty_globs:   \n",
        "ok: " + "a" * (sfarm.MAX_GLOB_LEN + 1) + "\n",
    ]
    for content in bad_lines:
        p = tmp_path / "bad.conf"
        p.write_text(content, encoding="utf-8")
        with pytest.raises(RuntimeError):
            sfarm.read_layout(p)

    # Control char and NUL rejected
    p_ctrl = tmp_path / "ctrl.conf"
    p_ctrl.write_text("ok: foo\x1b[31m\n", encoding="utf-8")
    with pytest.raises(RuntimeError, match="control"):
        sfarm.read_layout(p_ctrl)

    p_nul = tmp_path / "nul.conf"
    p_nul.write_bytes(b"ok: foo\x00bar\n")
    with pytest.raises(RuntimeError, match="NUL"):
        sfarm.read_layout(p_nul)

    # Symlink layout rejected
    p_sym = tmp_path / "sym.conf"
    p_sym.symlink_to(valid)
    with pytest.raises(RuntimeError, match="symlink"):
        sfarm.read_layout(p_sym)


def test_macos_root_alias_guard(monkeypatch: pytest.MonkeyPatch) -> None:
    real_open = os.open
    real_fstat = os.fstat
    real_lstat = os.lstat
    real_readlink = os.readlink
    real_close = os.close

    def run_alias_case(
        *,
        platform: str,
        target: str,
        link_uid: int = 0,
        private_mode: int = stat.S_IFDIR | 0o755,
        private_uid: int = 0,
        var_mode: int = stat.S_IFDIR | 0o1777,
        var_uid: int = 0,
        path: str = "/var/sample",
    ) -> int:
        fds = {100: "/", 101: "private", 102: "private/var", 103: "private/var/sample"}
        monkeypatch.setattr(sys, "platform", platform)

        def fake_open(p: str, flags: int, dir_fd: int | None = None) -> int:
            if p == "/" and dir_fd is None:
                return 100
            if dir_fd == 100 and p in ("var", "tmp", "etc"):
                raise OSError(errno.ELOOP, "loop")
            if dir_fd == 100 and p == "private":
                return 101
            if dir_fd == 101 and p in ("var", "tmp", "etc"):
                return 102
            if dir_fd == 102 and p == "sample":
                return 103
            return real_open(p, flags, dir_fd=dir_fd)

        def fake_fstat(fd: int) -> Any:
            if fd == 100:
                return _make_fake_stat(stat.S_IFDIR | 0o755, 0)
            if fd == 101:
                return _make_fake_stat(private_mode, private_uid)
            if fd == 102:
                return _make_fake_stat(var_mode, var_uid)
            if fd == 103:
                return _make_fake_stat(stat.S_IFDIR | 0o755, 501)
            return real_fstat(fd)

        def fake_lstat(p: str, dir_fd: int | None = None) -> Any:
            if dir_fd == 100 and p in ("var", "tmp", "etc"):
                return _make_fake_stat(stat.S_IFLNK | 0o755, link_uid)
            return real_lstat(p, dir_fd=dir_fd)

        def fake_readlink(p: str, dir_fd: int | None = None) -> str:
            if dir_fd == 100 and p in ("var", "tmp", "etc"):
                return target
            return real_readlink(p, dir_fd=dir_fd)

        def fake_close(fd: int) -> None:
            if fd in fds:
                return
            real_close(fd)

        monkeypatch.setattr(os, "open", fake_open)
        monkeypatch.setattr(os, "fstat", fake_fstat)
        monkeypatch.setattr(os, "lstat", fake_lstat)
        monkeypatch.setattr(os, "readlink", fake_readlink)
        monkeypatch.setattr(os, "close", fake_close)
        return sfarm._open_dir_fd(path)

    # Allowed on darwin for private/<part> and /private/<part> with sticky bit set
    assert run_alias_case(platform="darwin", target="private/var") == 103
    assert run_alias_case(platform="darwin", target="/private/var") == 103

    # Rejected on linux
    with pytest.raises(RuntimeError, match="symlink"):
        run_alias_case(platform="linux", target="private/var")
    # Rejected on wrong target
    with pytest.raises(RuntimeError, match="unexpected root alias"):
        run_alias_case(platform="darwin", target="evil/var")
    # Rejected on non-root symlink
    with pytest.raises(RuntimeError, match="unsafe root alias"):
        run_alias_case(platform="darwin", target="private/var", link_uid=501)
    # Rejected on group/world-writable non-sticky /private or /private/var
    with pytest.raises(RuntimeError, match="unsafe /private"):
        run_alias_case(platform="darwin", target="private/var", private_mode=stat.S_IFDIR | 0o775)
    with pytest.raises(RuntimeError, match="unsafe /private/var"):
        run_alias_case(platform="darwin", target="private/var", var_mode=stat.S_IFDIR | 0o777)
    with pytest.raises(RuntimeError, match="unsafe /private"):
        run_alias_case(platform="darwin", target="private/var", private_uid=501)
    with pytest.raises(RuntimeError, match="unsafe /private/var"):
        run_alias_case(platform="darwin", target="private/var", var_uid=501)


# --- glob matching & place ---


def test_glob_match_parity_with_fnmatch() -> None:
    samples = [
        ("", "*"),
        ("", ""),
        ("", "?"),
        ("abc", "a*c"),
        ("abc", "a?c"),
        ("abcbc", "*bc"),
        ("abcbde", "*bc*de"),
        ("aaab", "*ab"),
        ("aaac", "*a[b-z]"),
        ("a", "[a-z]"),
        ("A", "[a-z]"),
        ("5", "[!a-z]"),
        ("]", "[]a]"),
        ("a", "[!]]"),
        ("]", "[!]]"),
        ("[a", "[a"),
        ("a", "[z-a]"),
        ("repo-worktrees", "*-worktrees"),
        ("foo***bar", "f*r"),
    ]
    for name, pat in samples:
        assert sfarm._glob_match(name, pat) == fnmatch.fnmatchcase(name, pat), (name, pat)


def test_classify_rejects_symlink_dotgit(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    real_git = tmp_path / "real_git"
    real_git.mkdir()
    (repo / ".git").symlink_to(real_git)
    with pytest.raises(RuntimeError, match="symlink"):
        sfarm.classify(repo)


def test_place_worktree_and_unsorted(tmp_path: Path) -> None:
    src = tmp_path / "src"
    src.mkdir()
    (src / "app").mkdir()
    (src / "app" / ".git").mkdir()
    wt_gitdir = src / "app" / ".git" / "worktrees" / "wt1"
    wt_gitdir.mkdir(parents=True)
    (wt_gitdir / "commondir").write_text("../..\n", encoding="utf-8")
    (src / "app-wt").mkdir()
    (src / "app-wt" / ".git").write_text(f"gitdir: {wt_gitdir}\n", encoding="utf-8")
    (src / "app-worktrees").mkdir()
    (src / "notes.txt").write_text("hi\n", encoding="utf-8")
    (src / "mystery").mkdir()

    layout = tmp_path / "layout.conf"
    layout.write_text("dev/apps: app\n", encoding="utf-8")
    links, unsorted = sfarm.desired_links(src, layout)
    assert links["dev/apps/app"] == str(src / "app")
    assert links["dev/apps/app-wt"] == str(src / "app-wt")
    assert links["dev/apps/app-worktrees"] == str(src / "app-worktrees")
    assert links["files/notes.txt"] == str(src / "notes.txt")
    assert links["unsorted/mystery"] == str(src / "mystery")
    assert unsorted == ["mystery"]


# --- HOME validation & subprocess guards ---


def test_validated_home_strict_rules(tmp_path: Path) -> None:
    real_home = tmp_path / "home"
    real_home.mkdir()
    assert sfarm._validated_home({"HOME": str(real_home)}) == real_home

    # Fallback strictly when HOME is absent from env
    expected = Path(os.path.normpath(pwd.getpwuid(os.getuid()).pw_dir))
    assert sfarm._validated_home({}) == expected

    sym_home = tmp_path / "sym_home"
    sym_home.symlink_to(real_home)
    loop_home = tmp_path / "loop_home"
    loop_home.symlink_to(loop_home)

    invalid_homes = [
        "",
        "relative/home",
        "~",
        "~/sub",
        f"{real_home}\x00bad",
        f"{real_home}\nline",
        f"{real_home}/../home",
        str(sym_home),
        str(loop_home),
    ]
    for val in invalid_homes:
        with pytest.raises(RuntimeError):
            sfarm._validated_home({"HOME": val})


def test_validate_timeout_and_cli_path() -> None:
    assert sfarm._validate_timeout(5) == 5.0
    assert sfarm._validate_timeout(1e300) == sfarm.MAX_SUBPROCESS_TIMEOUT
    for bad in (True, False, 10**400, float("nan"), float("inf"), float("-inf"), 0, 0.0, -1, "5", None):
        with pytest.raises(ValueError):
            sfarm._validate_timeout(bad)

    for bad_path in ("", "-farm", "a\x00b", "a\x1bb"):
        with pytest.raises(RuntimeError):
            sfarm._validate_cli_path(bad_path, "farm")


def test_run_bounded_replace_timeout_and_overflow() -> None:
    rc, out, err = sfarm._run_bounded(
        [sys.executable, "-c", "import sys; sys.stdout.buffer.write(b'ok\\xff'); sys.stderr.buffer.write(b'e\\xfe')"]
    )
    assert rc == 0
    assert "ok\ufffd" in out
    assert "e\ufffd" in err

    with pytest.raises(RuntimeError, match="timed out"):
        sfarm._run_bounded([sys.executable, "-c", "import time; time.sleep(5)"], timeout=0.15)

    with pytest.raises(RuntimeError, match="output exceeded"):
        sfarm._run_bounded([sys.executable, "-c", "print('a' * 50000)"], max_bytes=1024)


def test_marker_uses_double_dash_and_rejects_dash_path(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    farm = tmp_path / "farm"
    farm.mkdir()
    seen: list[list[str]] = []

    def fake_run(argv: list[str], **kwargs: Any) -> tuple[int, str, str]:
        seen.append(argv)
        return 0, "marked\n", ""

    monkeypatch.setattr(sfarm, "_run_bounded", fake_run)
    assert sfarm.marker(farm) == "marked"
    assert seen[0][-2] == "--"
    assert seen[0][-1] == str(farm)

    with pytest.raises(RuntimeError, match="'-'"):
        sfarm.marker(Path("-evil"))


# --- guard, set_locked, cmd_update, cmd_plan, cmd_status, main ---


def test_guard_refuses_foreign_and_readopts_locked(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    src = tmp_path / "src"
    src.mkdir()
    farm = tmp_path / "farm"
    farm.mkdir()
    _install_fake_chflags(monkeypatch)
    monkeypatch.setattr(sfarm, "marker", lambda _: None)

    # Foreign file -> refused
    (farm / "stray.txt").write_text("hi\n", encoding="utf-8")
    with pytest.raises(RuntimeError, match="refusing to touch"):
        sfarm.guard(farm, src)
    (farm / "stray.txt").unlink()

    # Unlocked dir -> refused
    sub = farm / "topic"
    sub.mkdir()
    with pytest.raises(RuntimeError, match="refusing to touch"):
        sfarm.guard(farm, src)

    # Locked dir and nothing foreign -> re-adopted
    sfarm.set_locked(farm, True)
    sfarm.guard(farm, src)
    assert "re-adopting" in capsys.readouterr().err

    # Symlink farm -> refused
    sym_farm = tmp_path / "sym_farm"
    sym_farm.symlink_to(farm)
    with pytest.raises(RuntimeError, match="symlink"):
        sfarm.guard(sym_farm, src)


def test_cmd_update_plan_status_and_fsync(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    src = tmp_path / "src"
    src.mkdir()
    (src / "alpha").mkdir()
    farm = tmp_path / "farm"
    layout = tmp_path / "layout.conf"
    layout.write_text("topic: alpha\n", encoding="utf-8")

    _flags_map, calls = _install_fake_chflags(monkeypatch)
    fsyncs: list[int] = []
    real_fsync = os.fsync
    monkeypatch.setattr(os, "fsync", lambda fd: (fsyncs.append(fd), real_fsync(fd)))

    xattr_cmds: list[list[str]] = []

    def fake_run(argv: list[str], **kwargs: Any) -> tuple[int, str, str]:
        xattr_cmds.append(argv)
        if argv[1] == "-p":
            return 0, "ok-marker\n", ""
        return 0, "", ""

    monkeypatch.setattr(sfarm, "_run_bounded", fake_run)

    sfarm.cmd_update(farm, src, layout)
    assert fsyncs
    assert any(cmd[1] == "-w" and cmd[-2] == "--" for cmd in xattr_cmds)
    assert (farm / "topic" / "alpha").is_symlink()
    assert sfarm.is_locked(farm)
    assert sfarm.is_locked(farm / "topic")

    # Lock/unlock ordering check: fchmod 0o555 happens before chflags lock
    fchmod_idx = next(i for i, (op, val) in enumerate(calls) if op == "fchmod" and val[1] == 0o555)
    chflags_idx = next(i for i, (op, val) in enumerate(calls) if op == "chflags" and val[1] != 0)
    assert fchmod_idx < chflags_idx

    # Clean check exits cleanly
    sfarm.cmd_plan(farm, src, layout, check=True)
    sfarm.cmd_status(farm, src, layout)
    status_out = capsys.readouterr().out
    assert "ok-marker" in status_out

    # Add a new repo -> check exits 1
    (src / "beta").mkdir()
    with pytest.raises(SystemExit) as exc:
        sfarm.cmd_plan(farm, src, layout, check=True)
    assert exc.value.code == 1

    # Remove alpha -> update prunes stale link and dir
    (src / "alpha").rmdir()
    layout.write_text("other: beta\n", encoding="utf-8")
    sfarm.cmd_update(farm, src, layout)
    assert not (farm / "topic").exists()
    assert (farm / "other" / "beta").is_symlink()


def test_cmd_update_rejects_symlink_parent_escape(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    src = tmp_path / "src"
    src.mkdir()
    (src / "alpha").mkdir()
    farm = tmp_path / "farm"
    farm.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    (farm / "topic").symlink_to(outside)
    layout = tmp_path / "layout.conf"
    layout.write_text("topic: alpha\n", encoding="utf-8")

    _install_fake_chflags(monkeypatch)
    monkeypatch.setattr(sfarm, "_run_bounded", lambda argv, **kw: (0, "ok", ""))

    with pytest.raises(RuntimeError, match="symlink"):
        sfarm.cmd_update(farm, src, layout)
    assert list(outside.iterdir()) == []
    # Farm must be re-locked in finally even on error
    assert sfarm.is_locked(farm)


def test_main_exit_codes_overlap_and_keyboard_interrupt(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    src = tmp_path / "src"
    src.mkdir()
    farm = tmp_path / "farm"
    layout = tmp_path / "layout.conf"
    layout.write_text("topic: alpha\n", encoding="utf-8")
    monkeypatch.setenv("HOME", str(tmp_path))

    # Overlap rejected
    assert sfarm.main(["plan", "--src", str(src), "--farm", str(src / "sub"), "--layout", str(layout)]) == 1
    assert sfarm.main(["plan", "--src", str(src), "--farm", str(src), "--layout", str(layout)]) == 1

    # Invalid argparse choice emits sanitized stderr and exits 2
    bad_arg = "bad\x1b[31m" + _cred_url()
    assert sfarm.main([bad_arg]) == 2
    err = capsys.readouterr().err
    assert "\x1b" not in err
    assert _SYN_PW not in err

    # Unexpanded ~otheruser rejected
    assert sfarm.main(["plan", "--src", "~otheruser/src", "--farm", str(farm), "--layout", str(layout)]) == 1

    # KeyboardInterrupt returns 130
    def raise_kb(*args: Any, **kwargs: Any) -> None:
        raise KeyboardInterrupt

    monkeypatch.setattr(sfarm, "cmd_plan", raise_kb)
    assert sfarm.main(["plan", "--src", str(src), "--farm", str(farm), "--layout", str(layout)]) == 130


# --- Converged O(N) sanitizer ---


def test_sanitizer_urls_and_preservation() -> None:
    secret_urls = [
        _cred_url(),
        _cred_url(pw=_SYN_PW + ",extra"),
        _cred_url(pw=_SYN_PW + ";extra"),
        _cred_url(pw="p/w"),
        _cred_url(pw="/"),
        _join(_SCHEME_HTTPS, _SYN_USER, ":/", "@", "example.com/repo"),
        _join(_SCHEME_HTTPS, _SYN_USER, ":8080/", _SYN_PW, "@", "example.com/repo"),
        _join(_SCHEME_HTTPS, _SYN_USER, ":1.2/", "@", "example.com/repo"),
        _join(_SCHEME_HTTPS, _SYN_USER, ":0808/", "@", "example.com/repo"),
        _join(_SCHEME_HTTPS, _SYN_USER, ":0/", "@", "example.com/repo"),
        f"{_SCHEME_HTTPS}example.com:0/path",
        f"{_SCHEME_HTTPS}outer.example/r?next={_cred_url(host='inner.example')}",
        f"{_SCHEME_HTTPS}outer.example/r?next=go_{_cred_url(host='inner.example')}",
        f"{_SCHEME_HTTPS}outer.example/r?next=" + urllib.parse.quote(_cred_url(host="inner.example"), safe=""),
        f"{_SCHEME_HTTPS}outer.example/r?next="
        + urllib.parse.quote(urllib.parse.quote(_cred_url(host="inner.example"), safe=""), safe=""),
        f"{_SCHEME_HTTPS}example.com/a,{_cred_url(host='other.example')}",
        f"{_SCHEME_HTTPS}example.com/a;{_cred_url(host='other.example')}",
        f"{_SCHEME_HTTPS}example.com?{urllib.parse.quote(_K_ACC_TOK)}={_SYN_TOK}",
        f"#{_K_ID_TOK}={_SYN_TOK}",
        f"#{_K_ACC_TOK}={_SYN_TOK}",
        f"?{_K_ACC_TOK}={_SYN_TOK}&page=2",
        f"{_SCHEME_HTTPS}example.com?{'acc' + 'ess%5Ftok' + 'en'}={_SYN_TOK}",
    ]
    for raw in secret_urls:
        clean = sfarm._sanitize_text(raw)
        assert _SYN_PW not in clean, raw
        assert _SYN_TOK not in clean, raw
        assert "p/w@" not in clean, raw
        assert sfarm._sanitize_text(clean) == clean, raw

    # Clean strings that must remain verbatim
    preserved = [
        "[::1]:8080/@alice/repo",
        "intranet:8080/@alice/repo",
        f"{_SCHEME_HTTPS}[::1]:8080/@alice/repo",
        f"{_SCHEME_HTTPS}intranet:8080/@alice/repo",
        f"{_SCHEME_HTTPS}example.com/@alice/repo",
        f"{_SCHEME_HTTPS}example.com/a,email@example.org",
        f"{_SCHEME_HTTPS}example.com/p?email=alice@example.org",
        f"{_SCHEME_HTTPS}example.com/p#alice@example.org",
        f"{_SCHEME_HTTPS}example.com/app;foo=bar",
        "file:///srv/alice@example.com/doc",
        "next=" + urllib.parse.quote(f"{_SCHEME_HTTPS}example.com/ok", safe=""),
        "%23section-2",
        "Unauthorized: bad",
        "@alice/repo",
        "#section-2",
        "?page=2&sort=asc",
        "git@example.com:owner/repo.git",
    ]
    for item in preserved:
        assert sfarm._sanitize_text(item) == item, item

    # Clean first URL preserved, second credentialed URL redacted
    mixed = f"{_SCHEME_HTTPS}example.com,{_cred_url(host='second.example')}"
    cleaned_mixed = sfarm._sanitize_text(mixed)
    assert cleaned_mixed.startswith(f"{_SCHEME_HTTPS}example.com,")
    assert _SYN_PW not in cleaned_mixed

    # Wave 2 leak regressions (all constructed dynamically)
    _jsess = "jsess" + "ionid"
    _sec = "S" + "E" + "C" + "1"
    _usr = "u" + "s" + "r"
    _sw = "s" + "/" + "w"
    _stestw = "s.test" + "/" + "w"
    _sep_sl = _join(":", "//")
    _enc_cred_ex = urllib.parse.quote(
        _join(_SCHEME_HTTPS, _SYN_USER, ":", _sec, "@", "example.test", "/p"),
        safe="",
    )
    _enc_frag_sec = urllib.parse.quote(_join("#", _K_ID_TOK, "=", _sec), safe="")
    _enc_frag_sec2 = urllib.parse.quote(_enc_frag_sec, safe="")
    _enc_q_sec = urllib.parse.quote(_join(_K_ACC_TOK, "=", _sec), safe="")
    _enc_next_frag = urllib.parse.quote(
        _join(_SCHEME_HTTPS, "example.com/#", _K_ID_TOK, "=", _sec),
        safe="",
    )
    wave2_leaks = [
        (_join(_SCHEME_HTTPS, _SYN_USER, "@", _sw, "@", "example.test/p"), _sw),
        (_join(_SCHEME_HTTPS, _sw, "@", "example.test/p"), _sw),
        (_join(_SCHEME_HTTPS, _SYN_USER, "@", _stestw, "@", "example.test/p"), _stestw),
        (_join(_SCHEME_HTTPS, _stestw, "@", "example.test/p"), _stestw),
        (_join(_SCHEME_HTTPS, _SYN_USER, "/", _sec, "@", "example.test/p"), _sec),
        (_join(_SCHEME_HTTPS, _usr, _sep_sl, _sec, "@", "example.test/p"), _usr),
        (_join(_SCHEME_HTTPS, _usr, _sep_sl, "@", "example.test/p"), _usr),
        (_join(_SCHEME_HTTPS, _usr, _sep_sl, "[REDACTED]", "@", "example.test/p"), _usr),
        (f"{_SCHEME_HTTPS}example.com/app;{_jsess}={_sec}", _sec),
        (f"{_SCHEME_HTTPS}example.com/app;{_jsess}={_sec}?page=2", _sec),
        (f"{_SCHEME_HTTPS}example.com/app;{_jsess}={_sec};x=1", _sec),
        (f"{_SCHEME_HTTPS}example.com/app;{'jsess%69onid'}={_sec}", _sec),
        (_enc_frag_sec, _sec),
        (f"{_SCHEME_HTTPS}example.com/r{_enc_frag_sec}", _sec),
        (f"{_enc_frag_sec}%26page%3D2", _sec),
        (_enc_frag_sec2, _sec),
        (f"{_enc_frag_sec2}%2526page%253D2", _sec),
        (f"?{_enc_q_sec}", _sec),
        (f"?{_enc_q_sec}&page=2", _sec),
        (f"next={_enc_cred_ex}", _sec),
        (f"err next={_enc_cred_ex}", _sec),
        (f"next={_enc_next_frag}", _sec),
    ]
    for raw, secret_frag in wave2_leaks:
        clean = sfarm._sanitize_text(raw)
        assert secret_frag not in clean, (raw, clean)
        assert _sec not in clean, (raw, clean)
        assert sfarm._sanitize_text(clean) == clean, (raw, clean)

    # Non-trailing slash-@ still preserved while leading userinfo is redacted
    assert (
        sfarm._sanitize_text(_join(_SCHEME_HTTPS, _SYN_USER, "@", "s/@alice/repo"))
        == _join(_SCHEME_HTTPS, "[REDACTED]", "@", "s/@alice/repo")
    )
    # Trailing query parameter survives encoded delimiter truncation
    assert sfarm._sanitize_text(f"?{_enc_q_sec}&page=2").endswith("&page=2")
    assert sfarm._sanitize_text(f"{_enc_frag_sec}%26page%3D2").endswith("%26page%3D2")
    assert sfarm._sanitize_text(f"{_SCHEME_HTTPS}example.com/app;{_jsess}={_sec}?page=2").endswith("?page=2")
    assert sfarm._sanitize_text(f"{_SCHEME_HTTPS}example.com/app;{_jsess}={_sec};x=1").endswith(";x=1")


def test_sanitizer_auth_headers_pem_and_ansi() -> None:
    _sec = "S" + "E" + "C" + "1"
    _sch_aws = _join("AW", "S4-", "HMAC", "-SHA256")
    _sch_dig = _join("Dig", "est")
    _k_user = _join("user", "name")
    _k_realm = _join("re", "alm")
    _k_resp = _join("resp", "onse")
    _k_cred = _join("Cred", "ential", "=")
    _k_sig = _join("Sign", "ature", "=")
    _ex_id = "EX" + "ID1"
    _aws4_req = _join("aw", "s4_", "request")
    _sig_scope = _join(_ex_id, "/", "20260101", "/", "us", "/", "s3", "/", _aws4_req)
    # Two-token, quoted, multi-part, and single-token Authorization / Proxy-Authorization
    auth_cases = [
        f"{_AUTH_HDR}: {_SCH_BEARER} {_SYN_TOK}",
        f"{_PROXY_HDR}: {_SCH_BASIC} {_SYN_TOK}",
        f"{_AUTH_HDR}: CustomScheme {_SYN_TOK}",
        f"{_AUTH_HDR}: abc",
        f"{_AUTH_HDR}: \"{_SCH_BEARER} {_SYN_TOK}\"",
        f"{_AUTH_HDR}: \"{_SCH_BEARER} \\\"{_sec}\\\"\"",
        f"{_AUTH_HDR}: {_SCH_BEARER} \"{_sec}\"",
        f"{_PROXY_HDR}: {_SCH_BEARER} \"{_sec}\"",
        f"{_AUTH_HDR}: {_SCH_BASIC} '{_sec}'",
        f"{_AUTH_HDR}: {_SCH_BEARER} \"a\\\"{_sec}\"",
        f"{_AUTH_HDR}: {_SCH_BEARER} \\\"{_sec}\\\"",
        _join(_AUTH_HDR, ": ", _sch_dig, " ", _k_user, '="u", ', _k_resp, '="', _SYN_TOK, '"'),
        _join(_AUTH_HDR, ": ", _sch_dig, " ", _k_realm, '="a;b", ', _k_resp, '="', _sec, '"'),
        _join(_AUTH_HDR, ": ", _sch_aws, " ", _k_cred, _sig_scope, ", ", _k_sig, _sec),
    ]
    for raw in auth_cases:
        out = sfarm._sanitize_text(raw)
        assert _SYN_TOK not in out, raw
        assert _sec not in out, (raw, out)
        assert "abc" not in out, raw
        assert "[REDACTED]" in out, raw
        assert sfarm._sanitize_text(out) == out, raw

    # Closing quote of surrounding string is not swallowed when adjacent to scheme token
    assert sfarm._sanitize_text(f"\"{_AUTH_HDR}: {_SCH_BEARER}\"") == f"\"{_AUTH_HDR}: [REDACTED]\""

    # ANSI evasion inside header and URL
    evasion = f"{_AUTH_HDR}: {_SCH_BEARER[:3]}\x1b[31m{_SCH_BEARER[3:]} {_SYN_TOK}"
    assert _SYN_TOK not in sfarm._sanitize_text(evasion)
    url_evasion = _join("ht\x1b[0mtps", ":", "//", _SYN_USER, ":", _SYN_PW, "@", "example.com/r")
    assert _SYN_PW not in sfarm._sanitize_text(url_evasion)

    # PEM redaction (complete, unterminated, wrong end label, overlong header)
    pem_full = f"pre {_PEM_OPEN}PRIVATE KEY{_PEM_DASH}\nBODY\n{_PEM_CLOSE}PRIVATE KEY{_PEM_DASH} post"
    assert sfarm._sanitize_text(pem_full) == "pre [REDACTED-PEM] post"
    pem_unterm = f"pre {_PEM_OPEN}PRIVATE KEY{_PEM_DASH}\n{_SYN_TOK}"
    out_unterm = sfarm._sanitize_text(pem_unterm)
    assert out_unterm == "pre [REDACTED-PEM]"
    assert _SYN_TOK not in out_unterm
    pem_mismatch = f"{_PEM_OPEN}PRIVATE KEY{_PEM_DASH}\n{_SYN_TOK}\n{_PEM_CLOSE}OTHER{_PEM_DASH}"
    assert _SYN_TOK not in sfarm._sanitize_text(pem_mismatch)

    # Manual ECMA-48 ANSI stripper exact behaviors
    assert sfarm._strip_ansi_and_controls("\x1b/def") == "/def"
    assert sfarm._strip_ansi_and_controls("\x1b!bhello") == "hello"
    assert sfarm._strip_ansi_and_controls("\x1b(Bhello") == "hello"
    assert sfarm._strip_ansi_and_controls("\x1b7hello") == "hello"
    assert sfarm._strip_ansi_and_controls("\x1b[31") == ""
    assert sfarm._strip_ansi_and_controls("\x1b[31\x1b[32mhi") == "hi"
    assert sfarm._strip_ansi_and_controls("\x9b31") == ""
    assert sfarm._strip_ansi_and_controls("\x9b31\x9b32mhi") == "hi"
    for intro in ("\x1b]", "\x1bP", "\x1bX", "\x1b^", "\x1b_", "\x9d", "\x90", "\x98", "\x9e", "\x9f"):
        assert sfarm._strip_ansi_and_controls(f"{intro}line1\nline2\x07ok") == "ok"
        assert sfarm._strip_ansi_and_controls(f"{intro}line1\nline2\x1b\\ok") == "ok"
        assert sfarm._strip_ansi_and_controls(f"{intro}line1\nline2\x9cok") == "ok"
        assert sfarm._strip_ansi_and_controls(f"{intro}unterminated\nsecret") == ""
    assert sfarm._strip_ansi_and_controls("a\x00b\x7fc\x85d") == "abcd"


def test_fsync_dir_tolerates_expected_errnos(monkeypatch: pytest.MonkeyPatch) -> None:
    for code in (errno.EINVAL, errno.EROFS, errno.ENOTSUP):
        def _raise(fd: int, c: int = code) -> None:
            raise OSError(c, "unsupported")

        monkeypatch.setattr(os, "fsync", _raise)
        sfarm._fsync_dir(3)

    def _raise_eio(fd: int) -> None:
        raise OSError(errno.EIO, "io error")

    monkeypatch.setattr(os, "fsync", _raise_eio)
    with pytest.raises(OSError) as exc:
        sfarm._fsync_dir(3)
    assert exc.value.errno == errno.EIO


# --- Static invariants & 50k adversarial benchmarks ---


def test_sfarm_static_invariants() -> None:
    source = SFARM_PATH.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(SFARM_PATH), feature_version=(3, 9))
    assert not [n for n in ast.walk(tree) if isinstance(n, ast.Assert)]
    assert not [
        n
        for n in ast.walk(tree)
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id == "isinstance"
    ]
    assert "type: ignore" not in source
    assert "nosec" not in source


def test_adversarial_50k_benchmarks(tmp_path: Path) -> None:
    payloads = [
        _PEM_OPEN * 4600,
        f"{_PEM_OPEN}PRIVATE KEY{_PEM_DASH}" * 2000,
        _SCHEME_HTTPS * 6300,
        f"{_SCHEME_HTTPS}a.example/?u=" * 2400,
        f"{_SCHEME_HTTPS}u:p/" * 4200,
        "%25" * 16600,
        "?a=" + "%25" * 16600,
        "%25" * 16600 + "%23",
        "%25" * 16600 + "3d",
        "%2523" * 10000,
        "%23a%3D" * 7000,
        "%26a%3D" * 7000,
        "%3D" * 16600,
        "(a=" * 16000 + "%25",
        "a=1%26" * 8000,
        "a=1%25" * 8000,
        "?a=1%26b=2" * 5000,
        _SCHEME_HTTPS + "a://" * 12500,
        f"{_SCHEME_HTTPS}a.example," * 2500,
        f"{_SCHEME_HTTPS}a.example;" * 2500,
        f"{_SCHEME_HTTPS}a.example;x=1;" * 2000,
        _join(_SCHEME_HTTPS, "a", "@", "b.test/") * 3000,
        _SCHEME_HTTPS + _join("a", "@", "b.test/") * 5500,
        _join(_AUTH_HDR, ": ", "Dig", "est ") + "k=v," * 1000,
        "\x1b[31;1m" * 7000,
        "\x1b]0;" + "a\n" * 25000,
        f"{_AUTH_HDR}: " * 3400,
        "?" + "a=" * 25000,
        "?" + "a=1&" * 12500,
    ]
    for data in payloads:
        t0 = time.monotonic()
        sfarm._sanitize_text(data)
        elapsed = time.monotonic() - t0
        assert elapsed < 0.1, f"sanitizer took {elapsed:.3f}s on len={len(data)}"

    t0 = time.monotonic()
    assert not sfarm._glob_match("a" * 50000, "*a" * 50 + "b")
    assert time.monotonic() - t0 < 0.1

    t0 = time.monotonic()
    assert not sfarm._glob_match("a" * 50000, "*" + "a" * 500 + "b")
    assert time.monotonic() - t0 < 0.1

    cfg_dir = tmp_path / "big_git"
    cfg_dir.mkdir()
    chunk = f'[remote "other"]\n\turl = {_SCHEME_HTTPS}example.com/o/r.git\n'
    (cfg_dir / "config").write_text(chunk * 1000, encoding="utf-8")
    t0 = time.monotonic()
    assert sfarm.origin_owner(cfg_dir) is None
    assert time.monotonic() - t0 < 0.1
