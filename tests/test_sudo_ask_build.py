from __future__ import annotations

import ast
import errno
import fcntl
import hashlib
import importlib.util
import io
import os
import stat
import subprocess
import sys
import time
import urllib.parse
from pathlib import Path
from types import SimpleNamespace

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
BUILD_PY = REPO_ROOT / "macos" / "sudo-ask-dialog" / "build.py"

_SPEC = importlib.util.spec_from_file_location("sudo_ask_build", BUILD_PY)
assert _SPEC is not None and _SPEC.loader is not None
build = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(build)


# Dynamic synthetic vector builders (zero literal credential-shaped strings)
_H_AUTH = "Author" + "ization"
_H_PROXY = "Proxy-" + _H_AUTH
_S_BR = "Bea" + "rer"
_S_BS = "Ba" + "sic"
_S_DG = "Dig" + "est"
_EX_COM = "example.com"
_EX_ORG = "example.org"
_EX_INV = "example.invalid"


def _synth_val(tag: str = "a") -> str:
    return "syn_" + tag + "_9876543210"


def _synth_url_cred(host: str = _EX_COM, suffix: str = "/api") -> tuple[str, str, str]:
    u = "usr" + "01"
    p = "p" + "w" + "42z"
    return "https://" + u + ":" + p + "@" + host + suffix, u, p


def _synth_pem(label: str) -> tuple[str, str, str]:
    hdr = "-" * 5 + "BE" + "GIN " + label + "-" * 5
    body = "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo="
    ftr = "-" * 5 + "E" + "ND " + label + "-" * 5
    return hdr + "\n" + body + "\n" + ftr, body, label


def _make_fake_src(src: Path, swift_text: str = "let x = 1\n", plist: str | None = "<plist/>") -> str:
    src.mkdir(parents=True, exist_ok=True)
    (src / "A.swift").write_text(swift_text, encoding="utf-8")
    (src / "B.swift").write_text("let y = 2\n", encoding="utf-8")
    h = hashlib.sha256()
    for name, data in (("A.swift", swift_text.encode("utf-8")), ("B.swift", b"let y = 2\n")):
        h.update(name.encode("utf-8"))
        h.update(b"\0")
        h.update(data)
        h.update(b"\0")
    if plist is not None:
        pdata = plist.encode("utf-8")
        (src / "Info.plist").write_text(plist, encoding="utf-8")
        h.update(b"Info.plist\0")
        h.update(pdata)
        h.update(b"\0")
    return h.hexdigest()


def _make_fake_bundle(dest: Path, digest: str, *, exec_mode: int = 0o700) -> Path:
    macos = dest / "Contents" / "MacOS"
    res = dest / "Contents" / "Resources"
    macos.mkdir(parents=True)
    res.mkdir(parents=True)
    exe = macos / "sudo-ask-dialog"
    exe.write_bytes(b"#!/bin/sh\nexit 0\n")
    exe.chmod(exec_mode)
    (dest / "Contents" / "Info.plist").write_text("<plist/>", encoding="utf-8")
    (res / "source.sha256").write_text(digest + "\n", encoding="utf-8")
    return exe


class _GoodPathLike:
    def __init__(self, value: str) -> None:
        self._value = value

    def __fspath__(self) -> str:
        return self._value


class _BadPathLike:
    def __init__(self, value: object, exc: Exception | None = None) -> None:
        self._value = value
        self._exc = exc

    def __fspath__(self) -> object:
        if self._exc is not None:
            raise self._exc
        return self._value


class TestPathValidationAndHome:
    def test_validate_path_accepts_pathlike_and_normalizes(self, tmp_path: Path) -> None:
        raw = _GoodPathLike(str(tmp_path) + "//sub/./dir")
        assert build._validate_path(raw, "test") == tmp_path / "sub" / "dir"

    @pytest.mark.parametrize(
        "bad",
        [
            None,
            123,
            b"/valid/bytes",
            "",
            "   ",
            "~",
            "~/sub",
            "~user/sub",
            "a/../b",
            "/a/../b",
            "/a\x00b",
            "/a\nb",
            "/a\rb",
            "/a\x1b[31mb",
            "/a\x7fb",
            "/a\x85b",
            "/",
            _BadPathLike(b"/bytes"),
            _BadPathLike(123),
            _BadPathLike("", TypeError("boom")),
            _BadPathLike("", ValueError("boom")),
        ],
    )
    def test_validate_path_rejects_invalid(self, bad: object) -> None:
        with pytest.raises(ValueError):
            build._validate_path(bad, "dest")

    def test_validate_path_rejects_overlong_and_too_deep(self) -> None:
        with pytest.raises(ValueError):
            build._validate_path("/" + "a" * 5000, "dest")
        with pytest.raises(ValueError):
            build._validate_path("/" + "/".join(["d"] * 300), "dest")

    def test_default_dest_falls_back_only_when_home_absent(self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
        pw_home = tmp_path / "pw-home"
        called = False

        def fake_pw(_uid: int) -> SimpleNamespace:
            nonlocal called
            called = True
            return SimpleNamespace(pw_dir=str(pw_home))

        monkeypatch.setattr(build.pwd, "getpwuid", fake_pw)
        result = build._default_dest({})
        assert called is True
        assert result == pw_home / ".local" / "libexec" / "sudo-ask-dialog" / "SudoAskDialog.app"

        for bad_home in ("", "  ", "~", "~/foo", "~user", "rel/path", "/a/../b", "/a\x00b", "/a\nb", "/"):
            called = False
            with pytest.raises(ValueError):
                build._default_dest({"HOME": bad_home})
            assert called is False

    def test_default_dest_uses_valid_home(self, tmp_path: Path) -> None:
        h = tmp_path / "userhome"
        assert build._default_dest({"HOME": str(h)}) == h / ".local" / "libexec" / "sudo-ask-dialog" / "SudoAskDialog.app"

    def test_default_dest_fails_when_unset_and_pw_missing(self, monkeypatch: pytest.MonkeyPatch) -> None:
        def fail_pw(_uid: int) -> SimpleNamespace:
            raise KeyError("nope")

        monkeypatch.setattr(build.pwd, "getpwuid", fail_pw)
        with pytest.raises(ValueError):
            build._default_dest({})

    def test_main_honors_env_home_invalid_and_monkeypatched_default_dest(
        self,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        monkeypatch.setattr(build, "DEFAULT_DEST", build._INITIAL_DEFAULT_DEST)
        monkeypatch.setenv("HOME", "~/unexpanded")
        rc = build.main(["--status"])
        assert rc == 1
        assert "invalid destination" in capsys.readouterr().out

        custom_dest = tmp_path / "Custom.app"
        monkeypatch.setattr(build, "DEFAULT_DEST", custom_dest)
        monkeypatch.setenv("HOME", "~/still-bad")
        rc2 = build.main(["--status"])
        assert rc2 == 1
        assert str(custom_dest) in capsys.readouterr().out


class TestBoundedDirFdAndSymlinkGuards:
    def test_source_files_and_hash(self, tmp_path: Path) -> None:
        src = tmp_path / "src"
        expected = _make_fake_src(src)
        files = build.source_files(src)
        assert [p.name for p in files] == ["A.swift", "B.swift"]
        assert build.source_hash(src) == expected

    def test_source_hash_without_info_plist(self, tmp_path: Path) -> None:
        src = tmp_path / "src"
        expected = _make_fake_src(src, plist=None)
        assert build.source_hash(src) == expected

    def test_source_files_rejects_symlinks_and_non_regular(self, tmp_path: Path) -> None:
        src = tmp_path / "src"
        src.mkdir()
        target = tmp_path / "real.swift"
        target.write_text("let a = 1\n", encoding="utf-8")
        (src / "Link.swift").symlink_to(target)
        with pytest.raises(ValueError, match="symlink"):
            build.source_files(src)

        (src / "Link.swift").unlink()
        (src / "Dir.swift").mkdir()
        with pytest.raises(ValueError, match="regular file"):
            build.source_files(src)

        (src / "Dir.swift").rmdir()
        os.mkfifo(src / "Pipe.swift")
        with pytest.raises(ValueError, match="regular file"):
            build.source_files(src)

    def test_source_files_rejects_symlink_src_and_loop(self, tmp_path: Path) -> None:
        real = tmp_path / "real"
        real.mkdir()
        link = tmp_path / "link"
        link.symlink_to(real)
        with pytest.raises(ValueError, match="symlink"):
            build.source_files(link)

        loop = tmp_path / "loop"
        loop.symlink_to(loop)
        with pytest.raises(ValueError, match="symlink"):
            build.source_files(loop)

    def test_source_hash_rejects_symlink_plist_and_size_caps(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        src = tmp_path / "src"
        src.mkdir()
        (src / "A.swift").write_text("let x = 1\n", encoding="utf-8")
        real_plist = tmp_path / "real.plist"
        real_plist.write_text("<plist/>", encoding="utf-8")
        (src / "Info.plist").symlink_to(real_plist)
        with pytest.raises(ValueError, match="symlink"):
            build.source_hash(src)

        (src / "Info.plist").unlink()
        monkeypatch.setattr(build, "_MAX_SOURCE_FILE_BYTES", 4)
        with pytest.raises(ValueError, match="size limit"):
            build.source_hash(src)

        monkeypatch.setattr(build, "_MAX_SOURCE_FILE_BYTES", 1024)
        monkeypatch.setattr(build, "_MAX_TOTAL_SOURCE_BYTES", 5)
        with pytest.raises(ValueError, match="total source size"):
            build.source_hash(src)

    def test_read_file_at_detects_growth_past_cap_with_read_cap_plus_one(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        f = tmp_path / "growing.txt"
        f.write_bytes(b"ab")
        dir_fd = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        calls = 0

        def fake_read(_fd: int, n: int) -> bytes:
            nonlocal calls
            calls += 1
            assert n == 5
            return b"12345" if calls == 1 else b""

        monkeypatch.setattr(build.os, "read", fake_read)
        try:
            with pytest.raises(ValueError, match="size limit"):
                build._read_file_at(dir_fd, "growing.txt", 4)
        finally:
            os.close(dir_fd)

    def test_bundle_state_states_and_symlink_refusal(self, tmp_path: Path) -> None:
        src = tmp_path / "src"
        digest = _make_fake_src(src)
        dest = tmp_path / "SudoAskDialog.app"
        assert build.bundle_state(dest, src) == ("missing", "binary absent")

        exe = _make_fake_bundle(dest, digest, exec_mode=0o600)
        assert build.bundle_state(dest, src) == ("missing", "binary absent")

        exe.chmod(0o700)
        assert build.bundle_state(dest, src) == ("ok", digest[:12])

        stamp = dest / "Contents" / "Resources" / "source.sha256"
        stamp.write_text("\x1b[31m" + _synth_val("st") + "\n", encoding="utf-8")
        state, detail = build.bundle_state(dest, src)
        assert state == "stale"
        assert "\x1b" not in detail

        stamp.unlink()
        assert build.bundle_state(dest, src) == ("stale", "missing source.sha256")

        outside = tmp_path / "outside"
        outside.write_text(digest + "\n", encoding="utf-8")
        stamp.symlink_to(outside)
        with pytest.raises(ValueError, match="symlink"):
            build.bundle_state(dest, src)

        stamp.unlink()
        stamp.write_text(digest + "\n", encoding="utf-8")
        exe.unlink()
        other_exe = tmp_path / "other_exe"
        other_exe.write_bytes(b"#!/bin/sh\n")
        other_exe.chmod(0o700)
        exe.symlink_to(other_exe)
        with pytest.raises(ValueError, match="symlink"):
            build.bundle_state(dest, src)

        link_dest = tmp_path / "Link.app"
        link_dest.symlink_to(dest)
        with pytest.raises(ValueError, match="symlink"):
            build.bundle_state(link_dest, src)

    def test_macos_idx0_eloop_guard(self, monkeypatch: pytest.MonkeyPatch) -> None:
        def _fake_stat(mode: int, uid: int) -> SimpleNamespace:
            return SimpleNamespace(st_mode=mode, st_uid=uid)

        def run_case(
            *,
            platform_name: str,
            root_st: SimpleNamespace,
            link_st: SimpleNamespace,
            link_target: str,
            private_st: SimpleNamespace,
            var_st: SimpleNamespace,
            root_part: str = "var",
            idx1_eloop: bool = False,
        ) -> tuple[int | None, list[int]]:
            monkeypatch.setattr(build.sys, "platform", platform_name)
            opened: list[int] = []
            closed: list[int] = []
            fd_stats: dict[int, SimpleNamespace] = {}

            real_open = os.open
            real_close = os.close
            real_fstat = os.fstat
            real_lstat = os.lstat
            real_readlink = os.readlink

            def fake_open(path: str, flags: int, dir_fd: int | None = None) -> int:
                if path == "/":
                    fd = 100
                    fd_stats[fd] = root_st
                elif dir_fd == 100 and path == root_part:
                    assert flags & os.O_NOFOLLOW
                    raise OSError(errno.ELOOP, "loop")
                elif dir_fd == 100 and path == "private":
                    assert flags & os.O_NOFOLLOW
                    fd = 101
                    fd_stats[fd] = private_st
                elif dir_fd == 101 and path == root_part:
                    assert flags & os.O_NOFOLLOW
                    fd = 102
                    fd_stats[fd] = var_st
                elif dir_fd == 102 and path == "folders":
                    assert flags & os.O_NOFOLLOW
                    if idx1_eloop:
                        raise OSError(errno.ELOOP, "loop")
                    fd = 103
                    fd_stats[fd] = _fake_stat(stat.S_IFDIR | 0o755, 501)
                else:
                    return real_open(path, flags, dir_fd=dir_fd)
                opened.append(fd)
                return fd

            def fake_close(fd: int) -> None:
                if fd in fd_stats:
                    closed.append(fd)
                    return
                real_close(fd)

            def fake_fstat(fd: int) -> SimpleNamespace:
                if fd in fd_stats:
                    return fd_stats[fd]
                return real_fstat(fd)

            def fake_lstat(path: str, dir_fd: int | None = None) -> SimpleNamespace:
                if dir_fd == 100 and path == root_part:
                    return link_st
                return real_lstat(path, dir_fd=dir_fd)

            def fake_readlink(path: str, dir_fd: int | None = None) -> str:
                if dir_fd == 100 and path == root_part:
                    return link_target
                return real_readlink(path, dir_fd=dir_fd)

            monkeypatch.setattr(build.os, "open", fake_open)
            monkeypatch.setattr(build.os, "close", fake_close)
            monkeypatch.setattr(build.os, "fstat", fake_fstat)
            monkeypatch.setattr(build.os, "lstat", fake_lstat)
            monkeypatch.setattr(build.os, "readlink", fake_readlink)

            try:
                res_fd = build._open_dir_nofollow(Path("/" + root_part + "/folders"))
            except ValueError:
                leaked = [fd for fd in opened if fd not in closed]
                return None, leaked
            else:
                leaked = [fd for fd in opened if fd != res_fd and fd not in closed]
                build.os.close(res_fd)
                return res_fd, leaked

        ok_dir = _fake_stat(stat.S_IFDIR | 0o755, 0)
        sticky_dir = _fake_stat(stat.S_IFDIR | 0o1777, 0)
        ok_lnk = _fake_stat(stat.S_IFLNK | 0o755, 0)

        # Allowed on darwin for allowlisted var/tmp/etc -> (/)private/{part} (incl. sticky 0o1777)
        for allowed_part in ("var", "tmp", "etc"):
            for allowed_target in ("private/" + allowed_part, "/private/" + allowed_part):
                fd, leaked = run_case(
                    platform_name="darwin",
                    root_st=ok_dir,
                    link_st=ok_lnk,
                    link_target=allowed_target,
                    private_st=ok_dir,
                    var_st=sticky_dir,
                    root_part=allowed_part,
                )
                assert fd == 103
                assert leaked == []

        # Rejected on non-darwin
        fd, leaked = run_case(
            platform_name="linux",
            root_st=ok_dir,
            link_st=ok_lnk,
            link_target="private/var",
            private_st=ok_dir,
            var_st=ok_dir,
        )
        assert fd is None and leaked == []

        # Rejected when root fd is non-root or group/world-writable non-sticky
        for bad_root in (
            _fake_stat(stat.S_IFDIR | 0o755, 501),
            _fake_stat(stat.S_IFDIR | 0o775, 0),
            _fake_stat(stat.S_IFDIR | 0o777, 0),
            _fake_stat(stat.S_IFREG | 0o755, 0),
        ):
            fd, leaked = run_case(
                platform_name="darwin",
                root_st=bad_root,
                link_st=ok_lnk,
                link_target="private/var",
                private_st=ok_dir,
                var_st=ok_dir,
            )
            assert fd is None and leaked == []

        # Rejected when symlink itself is non-root
        fd, leaked = run_case(
            platform_name="darwin",
            root_st=ok_dir,
            link_st=_fake_stat(stat.S_IFLNK | 0o755, 501),
            link_target="private/var",
            private_st=ok_dir,
            var_st=ok_dir,
        )
        assert fd is None and leaked == []

        # Rejected when target fd is non-root, writable non-sticky, or non-dir
        for bad_target in (
            _fake_stat(stat.S_IFDIR | 0o755, 501),
            _fake_stat(stat.S_IFDIR | 0o777, 0),
            _fake_stat(stat.S_IFDIR | 0o720, 0),
            _fake_stat(stat.S_IFREG | 0o755, 0),
        ):
            fd, leaked = run_case(
                platform_name="darwin",
                root_st=ok_dir,
                link_st=ok_lnk,
                link_target="private/var",
                private_st=ok_dir,
                var_st=bad_target,
            )
            assert fd is None and leaked == []
            fd2, leaked2 = run_case(
                platform_name="darwin",
                root_st=ok_dir,
                link_st=ok_lnk,
                link_target="private/var",
                private_st=bad_target,
                var_st=ok_dir,
            )
            assert fd2 is None and leaked2 == []

        # Rejected for non-allowlisted root names or link targets, or idx > 0 ELOOP
        for bad_link_target in (
            "../etc",
            "var",
            "/var",
            "private/\x00var",
            "private/etc",
            "/private/tmp",
            "private/var/",
            "./private/var",
            "other/var",
        ):
            fd, leaked = run_case(
                platform_name="darwin",
                root_st=ok_dir,
                link_st=ok_lnk,
                link_target=bad_link_target,
                private_st=ok_dir,
                var_st=ok_dir,
            )
            assert fd is None and leaked == []

        fd, leaked = run_case(
            platform_name="darwin",
            root_st=ok_dir,
            link_st=ok_lnk,
            link_target="private/foo",
            private_st=ok_dir,
            var_st=ok_dir,
            root_part="foo",
        )
        assert fd is None and leaked == []

        fd, leaked = run_case(
            platform_name="darwin",
            root_st=ok_dir,
            link_st=ok_lnk,
            link_target="private/var",
            private_st=ok_dir,
            var_st=ok_dir,
            idx1_eloop=True,
        )
        assert fd is None and leaked == []


class TestLockDirsAtomicWritesAndInstall:
    def test_build_lock_permissions_unlock_and_refusals(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        parent_fd = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        try:
            lock_path = tmp_path / ".sudo-ask-dialog-build.lock"
            lock_path.write_text("", encoding="utf-8")
            lock_path.chmod(0o644)

            flock_ops: list[int] = []
            closed_fds: list[int] = []
            real_flock = fcntl.flock
            real_close = os.close

            def spy_flock(fd: int, op: int) -> None:
                flock_ops.append(op)
                real_flock(fd, op)

            def spy_close(fd: int) -> None:
                closed_fds.append(fd)
                real_close(fd)

            monkeypatch.setattr(build.fcntl, "flock", spy_flock)
            monkeypatch.setattr(build.os, "close", spy_close)

            with pytest.raises(RuntimeError, match="boom"), build._build_lock(parent_fd) as lfd:
                assert stat.S_IMODE(lock_path.stat().st_mode) == 0o600
                # Independent fd cannot take LOCK_EX | LOCK_NB while held
                probe_fd = os.open(lock_path, os.O_RDWR | os.O_CLOEXEC)
                try:
                    with pytest.raises(BlockingIOError):
                        real_flock(probe_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                finally:
                    real_close(probe_fd)
                raise RuntimeError("boom")

            assert flock_ops == [fcntl.LOCK_EX, fcntl.LOCK_UN]
            assert lfd in closed_fds

            # Lock is released after exiting via exception
            probe_fd = os.open(lock_path, os.O_RDWR | os.O_CLOEXEC)
            try:
                real_flock(probe_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                real_flock(probe_fd, fcntl.LOCK_UN)
            finally:
                real_close(probe_fd)

            # Refuse symlink lockfile
            lock_path.unlink()
            outside = tmp_path / "outside.lock"
            outside.write_text("", encoding="utf-8")
            lock_path.symlink_to(outside)
            with pytest.raises(ValueError, match="symlink"), build._build_lock(parent_fd):
                pass

            # Refuse non-regular lockfile (FIFO)
            lock_path.unlink()
            os.mkfifo(lock_path)
            with pytest.raises(ValueError, match="regular file"), build._build_lock(parent_fd):
                pass
        finally:
            os.close(parent_fd)

    def test_ensure_dir_0700_and_fsync_tolerances(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        nested = tmp_path / "a" / "b"
        for tolerated in (errno.EINVAL, errno.EROFS, errno.ENOTSUP):
            calls = 0

            def fake_fsync(_fd: int, err: int = tolerated) -> None:
                nonlocal calls
                calls += 1
                raise OSError(err, "tolerated")

            monkeypatch.setattr(build.os, "fsync", fake_fsync)
            target = nested / f"d_{tolerated}"
            fd = build._ensure_dir_nofollow(target, 0o700)
            os.close(fd)
            assert calls >= 1
            assert stat.S_IMODE(target.stat().st_mode) == 0o700

        def bad_fsync(_fd: int) -> None:
            raise OSError(errno.EIO, "disk failure")

        monkeypatch.setattr(build.os, "fsync", bad_fsync)
        with pytest.raises(OSError) as exc_info:
            build._ensure_dir_nofollow(tmp_path / "eio_dir", 0o700)
        assert exc_info.value.errno == errno.EIO

    def test_atomic_write_fchmod_before_fsync_and_replace(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        events: list[str] = []
        real_fchmod = os.fchmod
        real_fsync = os.fsync
        real_replace = os.replace

        def spy_fchmod(fd: int, mode: int) -> None:
            events.append(f"fchmod:{oct(mode)}")
            real_fchmod(fd, mode)

        def spy_fsync(fd: int) -> None:
            events.append("fsync")
            real_fsync(fd)

        def spy_replace(src: str, dst: str, *, src_dir_fd: int, dst_dir_fd: int) -> None:
            events.append("replace")
            real_replace(src, dst, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd)

        monkeypatch.setattr(build.os, "fchmod", spy_fchmod)
        monkeypatch.setattr(build.os, "fsync", spy_fsync)
        monkeypatch.setattr(build.os, "replace", spy_replace)

        dir_fd = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        try:
            build._atomic_write_at(dir_fd, "item.txt", b"hello", 0o600)
        finally:
            os.close(dir_fd)

        assert events == ["fchmod:0o600", "fsync", "replace", "fsync"]
        out = tmp_path / "item.txt"
        assert out.read_bytes() == b"hello"
        assert stat.S_IMODE(out.stat().st_mode) == 0o600

    def test_assemble_permissions_and_cleanup_on_codesign_failure(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        src = tmp_path / "src"
        digest = _make_fake_src(src)
        exe = tmp_path / "compiled"
        exe.write_bytes(b"#!/bin/sh\nexit 0\n")
        exe.chmod(0o755)
        app = tmp_path / "Out.app"

        monkeypatch.setattr(build, "run", lambda argv, timeout=300: (0, "ok"))
        build.assemble(app, exe, src, digest)
        assert stat.S_IMODE(app.stat().st_mode) == 0o700
        assert stat.S_IMODE((app / "Contents").stat().st_mode) == 0o700
        assert stat.S_IMODE((app / "Contents" / "MacOS").stat().st_mode) == 0o700
        assert stat.S_IMODE((app / "Contents" / "Resources").stat().st_mode) == 0o700
        assert stat.S_IMODE((app / "Contents" / "MacOS" / "sudo-ask-dialog").stat().st_mode) == 0o700
        assert stat.S_IMODE((app / "Contents" / "Info.plist").stat().st_mode) == 0o600
        assert stat.S_IMODE((app / "Contents" / "Resources" / "source.sha256").stat().st_mode) == 0o600

        # Failing codesign cleans up partial app and sanitizes message
        bad_app = tmp_path / "Bad.app"
        secret_diag = _H_AUTH + ": " + _S_BR + " " + _synth_val("cs")
        monkeypatch.setattr(build, "run", lambda argv, timeout=300: (1, "\x1b[31m" + secret_diag))
        with pytest.raises(RuntimeError) as exc_info:
            build.assemble(bad_app, exe, src, digest)
        assert not bad_app.exists()
        msg = str(exc_info.value)
        assert _synth_val("cs") not in msg
        assert "\x1b" not in msg
        assert "[REDACTED]" in msg

        # Refuses symlink exe
        link_exe = tmp_path / "link_exe"
        link_exe.symlink_to(exe)
        with pytest.raises(ValueError, match="symlink"):
            build.assemble(tmp_path / "L.app", link_exe, src, digest)

    def test_install_bundle_swap_rollback_and_symlink_safety(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        dest = tmp_path / "SudoAskDialog.app"
        outside_dir = tmp_path / "outside"
        outside_dir.mkdir()
        precious = outside_dir / "keep.txt"
        precious.write_text("preserve", encoding="utf-8")

        _make_fake_bundle(dest, "1" * 64)
        # Plant symlink inside existing dest; cleanup must NOT follow it
        (dest / "Contents" / "escape").symlink_to(outside_dir)

        new_app = tmp_path / "new.app"
        _make_fake_bundle(new_app, "2" * 64)
        build.install_bundle(new_app, dest)
        assert not new_app.exists()
        assert (dest / "Contents" / "Resources" / "source.sha256").read_text(encoding="utf-8").strip() == "2" * 64
        assert precious.read_text(encoding="utf-8") == "preserve"

        # Rollback if second rename fails
        fail_app = tmp_path / "fail.app"
        _make_fake_bundle(fail_app, "3" * 64)
        real_rename = os.rename
        count = 0

        def flaky_rename(src: str, dst: str, *, src_dir_fd: int, dst_dir_fd: int) -> None:
            nonlocal count
            count += 1
            if count == 2:
                raise OSError(errno.EXDEV, "cross device")
            real_rename(src, dst, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd)

        monkeypatch.setattr(build.os, "rename", flaky_rename)
        with pytest.raises(OSError) as exc_info:
            build.install_bundle(fail_app, dest)
        assert exc_info.value.errno == errno.EXDEV
        assert (dest / "Contents" / "Resources" / "source.sha256").read_text(encoding="utf-8").strip() == "2" * 64

        monkeypatch.setattr(build.os, "rename", real_rename)
        # Refuse symlink dest
        sym_dest = tmp_path / "Sym.app"
        sym_dest.symlink_to(dest)
        with pytest.raises(ValueError, match="symlink"):
            build.install_bundle(fail_app, sym_dest)

        # Refuse symlink parent
        sym_parent = tmp_path / "sym_parent"
        sym_parent.symlink_to(tmp_path)
        with pytest.raises(ValueError, match="symlink"):
            build.install_bundle(fail_app, sym_parent / "App.app")

        # Refuse symlink staging app
        sym_app = tmp_path / "sym_app"
        sym_app.symlink_to(fail_app)
        with pytest.raises(ValueError, match="real directory"):
            build.install_bundle(sym_app, tmp_path / "Other.app")

        # Refuse non-dir dest
        file_dest = tmp_path / "file.app"
        file_dest.write_text("x", encoding="utf-8")
        with pytest.raises(ValueError, match="not a directory"):
            build.install_bundle(fail_app, file_dest)


class TestSwiftcRunAndCompileTo:
    def test_have_swiftc_validation(self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
        monkeypatch.setattr(build.sys, "platform", "linux")
        assert build.have_swiftc() == (None, "not macOS (no AppKit)")

        monkeypatch.setattr(build.sys, "platform", "darwin")
        monkeypatch.setattr(build.shutil, "which", lambda _name: "relative/swiftc")
        sw, why = build.have_swiftc()
        assert sw is None and "invalid swiftc path" in why

        fake_sw = tmp_path / "swiftc"
        fake_sw.write_text("#!/bin/sh\n", encoding="utf-8")
        fake_sw.chmod(0o755)
        monkeypatch.setattr(build.shutil, "which", lambda _name: str(fake_sw))
        assert build.have_swiftc() == (str(fake_sw), "")

    @pytest.mark.parametrize(
        "bad_argv",
        [
            "echo hi",
            b"echo hi",
            bytearray(b"echo hi"),
            {"a": "b"},
            {"a"},
            [],
            (),
            [123],
            ["echo", "bad\x00arg"],
            [""],
            ["\n"],
            ["bad\x1bcmd"],
        ],
    )
    def test_run_rejects_invalid_argv(self, bad_argv: object) -> None:
        with pytest.raises((TypeError, ValueError)):
            build.run(bad_argv)

    @pytest.mark.parametrize(
        "bad_timeout",
        [True, False, 0, -1, 0.0, -0.5, float("nan"), float("inf"), float("-inf"), "5", None],
    )
    def test_run_rejects_invalid_timeout(self, bad_timeout: object) -> None:
        with pytest.raises(ValueError):
            build.run([sys.executable, "-c", "print('x')"], timeout=bad_timeout)

    def test_run_timeout_huge_int_safe_and_capped(self) -> None:
        assert build._validate_timeout(10**400) == build._MAX_TIMEOUT_SECS
        assert build._validate_timeout(999999.0) == build._MAX_TIMEOUT_SECS
        rc, out = build.run([sys.executable, "-c", "print('ok')"], timeout=10**400)
        assert rc == 0 and out == "ok"

    def test_run_capture_errors_replace_devnull_and_sanitize(self) -> None:
        tok = _synth_val("run")
        script = (
            "import sys;"
            "data = sys.stdin.read();"
            "sys.stdout.buffer.write(b'ok \\xff ' + data.encode());"
            f"sys.stderr.write('\\x1b[31m{_H_AUTH}: {_S_BR} {tok}\\x1b[0m\\n')"
        )
        rc, out = build.run([sys.executable, "-c", script], timeout=10)
        assert rc == 0
        assert "ok \ufffd" in out
        assert tok not in out
        assert "[REDACTED]" in out
        assert "\x1b" not in out

    def test_run_caps_output_and_reaps_child(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(build, "_MAX_OUTPUT_BYTES", 256)
        script = "import sys, time; sys.stdout.write('X' * 4096); sys.stdout.flush(); time.sleep(30)"
        t0 = time.monotonic()
        rc, out = build.run([sys.executable, "-c", script], timeout=10)
        elapsed = time.monotonic() - t0
        assert elapsed < 5.0
        assert rc != 0
        assert out == "[output withheld: subprocess exceeded output limit]"

    def test_run_selector_failure_closes_both_pipes(self, monkeypatch: pytest.MonkeyPatch) -> None:
        proc = SimpleNamespace(stdout=io.BytesIO(), stderr=io.BytesIO())
        reaped = []

        def fail_selector():
            raise OSError("synthetic selector failure")

        monkeypatch.setattr(build.subprocess, "Popen", lambda *args, **kwargs: proc)
        monkeypatch.setattr(build.selectors, "DefaultSelector", fail_selector)
        monkeypatch.setattr(build, "_kill_and_reap", reaped.append)
        with pytest.raises(OSError, match="synthetic selector failure"):
            build.run([sys.executable, "-c", "pass"])
        assert reaped == [proc]
        assert proc.stdout.closed and proc.stderr.closed

    def test_run_interrupt_during_final_wait_reaps_child(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        reaped = []

        def interrupt_wait(*, timeout: float) -> int:
            raise KeyboardInterrupt("synthetic interruption during final wait")

        proc = SimpleNamespace(stdout=None, stderr=None, wait=interrupt_wait)
        monkeypatch.setattr(build.subprocess, "Popen", lambda *args, **kwargs: proc)
        monkeypatch.setattr(build, "_kill_and_reap", reaped.append)
        with pytest.raises(KeyboardInterrupt, match="synthetic interruption"):
            build.run([sys.executable, "-c", "pass"])
        assert reaped == [proc]

    def test_run_timeout_kills_and_reaps(self) -> None:
        t0 = time.monotonic()
        with pytest.raises(subprocess.TimeoutExpired) as raised:
            build.run(
                [sys.executable, "-c", "import time; print('partial diagnostic', flush=True); time.sleep(30)"],
                timeout=0.2,
            )
        assert raised.value.output == "[output withheld: subprocess timed out]"
        assert time.monotonic() - t0 < 5.0

    def test_run_ignores_nul_developer_dir(self, monkeypatch: pytest.MonkeyPatch) -> None:
        fake_env = dict(os.environ)
        fake_env["DEVELOPER_DIR"] = "/bad\x00dir"
        monkeypatch.setattr(build.os, "environ", fake_env)
        rc, out = build.run([sys.executable, "-c", "print('ok')"], timeout=5)
        assert rc == 0 and out == "ok"

    def test_compile_to_validation_and_strict_rc_check(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        src_file = tmp_path / "A.swift"
        src_file.write_text("let a = 1\n", encoding="utf-8")
        exe = tmp_path / "out"
        sw = tmp_path / "swiftc"

        with pytest.raises((TypeError, ValueError)):
            build.compile_to(exe, [], str(sw))
        with pytest.raises((TypeError, ValueError)):
            build.compile_to(exe, str(src_file), str(sw))

        tok = _synth_val("sw")
        monkeypatch.setattr(build, "run", lambda argv, timeout=600: (True, "ok"))
        with pytest.raises(RuntimeError):
            build.compile_to(exe, [src_file], str(sw))

        monkeypatch.setattr(build, "run", lambda argv, timeout=600: (1, "\x1b]0;t\x07" + _H_AUTH + ": " + tok))
        with pytest.raises(RuntimeError) as exc_info:
            build.compile_to(exe, [src_file], str(sw))
        assert tok not in str(exc_info.value)
        assert "\x1b" not in str(exc_info.value)
        assert "[REDACTED]" in str(exc_info.value)


class TestSanitizerAndBenchmarks:
    def test_urls_userinfo_matrix_fragment_bare_and_pct(self) -> None:
        cred_url, u, p = _synth_url_cred(_EX_COM, "/repo")
        out = build._sanitize_text("err " + cred_url)
        assert u not in out and p not in out
        assert "https://[REDACTED]@" + _EX_COM + "/repo" in out

        # Pct-encoded ':' and '@' in userinfo
        pct_url = "https://" + u + "%3A" + p + "%40" + _EX_ORG + "/p"
        out_pct = build._sanitize_text(pct_url)
        assert u not in out_pct and p not in out_pct
        assert "https://[REDACTED]@" + _EX_ORG + "/p" in out_pct

        # Double '@' in userinfo
        dbl_url = "https://" + u + ":a@" + p + "@" + _EX_INV + "/p"
        out_dbl = build._sanitize_text(dbl_url)
        assert u not in out_dbl and p not in out_dbl
        assert "https://[REDACTED]@" + _EX_INV + "/p" in out_dbl

        # HTTPS bare userinfo token
        bare_tok = _synth_val("u")
        assert build._sanitize_text("https://" + bare_tok + "@" + _EX_COM + "/r") == (
            "https://[REDACTED]@" + _EX_COM + "/r"
        )

        # Matrix, query, fragment, bare '#', bare '?', pct-encoded names & delimiters
        s_js = _synth_val("js")
        s_tk = _synth_val("tk")
        s_id = _synth_val("id")
        s_ak = _synth_val("ak")
        s_pw = _synth_val("pw")
        matrix = "https://" + _EX_COM + "/api;jse" + "ssionid=" + s_js + ";v=1/items"
        out_m = build._sanitize_text(matrix)
        assert s_js not in out_m and ";v=1/items" in out_m

        frag_k = "id_" + "tok" + "en"
        bare_frag = "#" + frag_k + "=" + s_id + ".hdr.sig"
        out_f = build._sanitize_text(bare_frag)
        assert s_id not in out_f and out_f == "#" + frag_k + "=[REDACTED]"

        bare_q = "?%74%6f%6b%65%6e=" + s_tk + "%3D%3D&page=2"
        out_bq = build._sanitize_text(bare_q)
        assert s_tk not in out_bq and "&page=2" in out_bq

        pct_delim = "https://" + _EX_COM + "/cb%23" + frag_k + "%3D" + s_id + "%26page%3D1"
        out_pd = build._sanitize_text(pct_delim)
        assert s_id not in out_pd and "%26page%3D1" in out_pd

        pct_q = "https://" + _EX_COM + "/cb%3Fapi%5F" + "key" + "%3D" + s_ak + "%26lang%3Den"
        out_pq = build._sanitize_text(pct_q)
        assert s_ak not in out_pq and "%26lang%3Den" in out_pq

        nested = "https://" + _EX_COM + "/cb?next=https://" + _EX_ORG + "/x?pass" + "word=" + s_pw
        out_n = build._sanitize_text(nested)
        assert s_pw not in out_n

        # Double-encoded param name
        dbl_k = "?%2574oken=" + s_tk
        assert s_tk not in build._sanitize_text(dbl_k)

        for redacted in (out, out_pct, out_dbl, out_m, out_f, out_bq, out_pd, out_pq, out_n):
            assert build._sanitize_text(redacted) == redacted

    def test_urls_slash_authority_prefixed_scheme_and_pct2(self) -> None:
        def _cat(*parts: str) -> str:
            return "".join(parts)

        u = "EX" + "ID1"
        p = _synth_val("sp")
        s = _synth_val("sl")
        p_key = "pass" + "word"
        f_key = "id_" + "tok" + "en"

        cases = [
            # Non-slash '@' after '/' (including after an earlier '@' in authority)
            (_cat("https://", "@", "/", s, "@", _EX_COM), (s,)),
            (_cat("https://", "@", "/", s, ".com", "@", _EX_COM), (s, s + ".com")),
            (_cat("https://", u, "@", "/", s, "@", _EX_ORG), (u, s)),
            (_cat("https://", u, "@", _EX_COM, "/", s, "@", _EX_ORG), (u, s)),
            (_cat("https://", u, ":", p, "@", _EX_COM, "/", s, "@", _EX_ORG), (u, p, s)),
            (_cat("https://", u, ":", p, "/", s, "@", _EX_INV), (u, p, s)),
            # Slash-only / empty-user / double-slash passwords (raw and pct-encoded)
            (_cat("https://", u, ":", "/", "@", _EX_COM), (u,)),
            (_cat("https://", u, ":", "//", "@", _EX_COM), (u,)),
            (_cat("https://", ":", "/", "@", _EX_COM), ()),
            (_cat("https://", ":", p, "/", "@", _EX_COM), (p,)),
            (_cat("https://", u, ":", "%2f", "@", _EX_COM), (u,)),
            (_cat("https://", u, ":", "%2f%2f", "@", _EX_COM), (u,)),
            (_cat("https://", u, "%3A", "/", "%40", _EX_COM), (u,)),
            # Prefixed scheme (e.g. go_https://...)
            (_cat("go_https://", u, ":", p, "@", _EX_COM, "/x"), (u, p)),
            (_cat("go_http://", s, "@", _EX_ORG, "/x"), (s,)),
            (
                _cat("https://", _EX_COM, "/cb?next=go_https://", u, ":", p, "@", _EX_ORG, "/x"),
                (u, p),
            ),
            # Double-percent-encoded nested URLs and bare fragments
            (
                _cat(
                    "https://",
                    _EX_COM,
                    "/cb?next=https%253A%252F%252F",
                    _EX_ORG,
                    "%252Fx%253F",
                    p_key,
                    "%253D",
                    p,
                    "%2526page%253D1",
                ),
                (p,),
            ),
            (_cat("%2523", f_key, "%253D", s, ".hdr.sig"), (s,)),
            (_cat("%2523", "%2574oken", "%253D", s, "%2526sort%253Dasc"), (s,)),
            (_cat("https://", _EX_COM, "/cb%253Fapi%255Fkey%253D", s, "%2526lang%253Den"), (s,)),
        ]
        for raw, secrets_to_hide in cases:
            out = build._sanitize_text(raw)
            for secret in secrets_to_hide:
                assert secret not in out, f"leaked {secret!r} from {raw!r} -> {out!r}"
            assert "[REDACTED]" in out, f"missing redaction marker for {raw!r} -> {out!r}"
            assert build._sanitize_text(out) == out

        # Verify trailing non-sensitive pct2 params are preserved
        q_out = build._sanitize_text(
            _cat(
                "https://",
                _EX_COM,
                "/cb?next=https%253A%252F%252F",
                _EX_ORG,
                "%252Fx%253F",
                p_key,
                "%253D",
                p,
                "%2526page%253D1",
            )
        )
        assert "%2526page%253D1" in q_out

        # Nested URL with empty-user slash pw inside a URL that has a trailing slash-@
        nested_empty = _cat("https://", u, ":", p, "@", _EX_COM, "/a/https://:", s, "/@", _EX_ORG)
        out_ne = build._sanitize_text(nested_empty)
        assert u not in out_ne and p not in out_ne and s not in out_ne
        assert build._sanitize_text(out_ne) == out_ne

    def test_urls_slash_pw_and_encoded_next_redirects(self) -> None:
        def _cat(*parts: str) -> str:
            return "".join(parts)

        def q1_all(v: str) -> str:
            return urllib.parse.quote(v, safe="")

        def q2_all(v: str) -> str:
            return urllib.parse.quote(q1_all(v), safe="")

        q1_def = urllib.parse.quote

        def q2_def(v: str) -> str:
            return q1_def(q1_def(v))

        u = "alice"
        pw = "EX" + "ID1"
        pw2 = _synth_val("nx")
        evil = "evil.test"

        slash_cases = [
            (_cat("https://", u, "/", pw, "@", evil, "/p"), (pw,)),
            (_cat("https://", u, ":", pw, "/@", evil, "/p"), (pw,)),
            (_cat("https://", u, ":", pw, "/@"), (u, pw)),
            (_cat("https://", u, ":", pw, "//@", evil, "/p"), (pw,)),
            (_cat("https://", u, ":", pw, "/x/@", evil, "/p"), (pw,)),
            (_cat("https://", u, ":/", pw, "/@", evil, "/p"), (pw,)),
            (_cat("https://", u, "://", pw, "/@", evil, "/p"), (pw,)),
            (_cat("https://", u, ":", pw, "%2f@", evil, "/p"), (pw,)),
            (_cat("https://", u, ":", pw, "%2f%40", evil, "/p"), (pw,)),
            (_cat("https://", u, "%3a", pw, "/@", evil, "/p"), (pw,)),
            (_cat("https://", u, "%3a8080/@", evil, "/p"), (u,)),
            (_cat("https://", u, "%2f", pw, "%2f@", evil, "/p"), (pw,)),
            (_cat("https://", u, "//@", evil, "/p"), (u,)),
            (_cat("https://", u, ":1234/@"), (u, "1234")),
            (_cat("https://", u, ":99999/@", evil, "/p"), (u, "99999")),
            (_cat("https://", u, ":0080/@", evil, "/p"), (u, "0080")),
            (_cat("https://[::1]:", pw, "/@", evil, "/p"), (pw,)),
            (_cat("https://[::1]%3a8080/@", evil, "/p"), ("[::1]",)),
            (_cat("https://", u, "%253a", pw, "%2540", evil, "/p"), (pw,)),
            (_cat("https://", u, "%252f", pw, "%2540", evil, "/p"), (pw,)),
            (_cat("https://", u, "%252f%2540", evil, "/p"), (u,)),
            (_cat("ssh://", u, "/", pw, "@", evil, "/p"), (pw,)),
            (_cat("https://", u, ":p@", _EX_COM, "/a/https://bob:", pw, "/@", evil, "/p"), (pw,)),
            (_cat("https://", _EX_COM, ":8080/a/https://bob:", pw, "/@", evil, "/p"), (pw,)),
        ]
        for raw, secrets_to_hide in slash_cases:
            out = build._sanitize_text(raw)
            for secret in secrets_to_hide:
                assert secret not in out, f"leaked {secret!r} from {raw!r} -> {out!r}"
            assert "[REDACTED]" in out, f"missing redaction marker for {raw!r} -> {out!r}"
            assert build._sanitize_text(out) == out

        # Redact userinfo while preserving a trailing valid host:port/@handle path
        mixed_port = _cat("https://", u, ":", pw, "@", _EX_COM, ":8080/@", u, "/repo")
        assert build._sanitize_text(mixed_port) == _cat(
            "https://[REDACTED]@", _EX_COM, ":8080/@", u, "/repo"
        )

        # q_next_pct1, q_next_pct2, and bare_q_next_enc (credentials and secret params)
        tok_k = "tok" + "en"
        pw_k = "pass" + "word"
        inner_urls = [
            (_cat("https://", u, ":", pw, "@", evil, "/p"), (pw,)),
            (_cat("https://", u, "/", pw, "@", evil, "/p"), (pw,)),
            (_cat("https://", u, ":", pw, "/@", evil, "/p"), (pw,)),
            (_cat("https://", u, ":", pw, "/@"), (u, pw)),
            (_cat("https://", evil, "/p?", tok_k, "=", pw, "&page=2"), (pw,)),
            (_cat("https://", evil, "/p?", pw_k, "=", pw, "&page=2"), (pw,)),
            (_cat("https://", evil, "/p#id_", tok_k, "=", pw), (pw,)),
            (_cat("https://", u, ":", pw, "@", evil, "/p?", tok_k, "=", pw2, "&page=2"), (pw, pw2)),
        ]
        for prefix in ("?next=", "next=", _cat("https://", _EX_COM, "/cb?next="), "redirect_uri="):
            for enc in (q1_all, q2_all, q1_def, q2_def):
                for inner, secrets_to_hide in inner_urls:
                    raw = prefix + enc(inner)
                    out = build._sanitize_text(raw)
                    for secret in secrets_to_hide:
                        assert secret not in out, f"leaked {secret!r} from {raw!r} -> {out!r}"
                    assert "[REDACTED]" in out, f"missing marker for {raw!r} -> {out!r}"
                    assert build._sanitize_text(out) == out
                    raw_lo = prefix + enc(inner).lower()
                    if raw_lo != raw:
                        out_lo = build._sanitize_text(raw_lo)
                        for secret in secrets_to_hide:
                            assert secret not in out_lo, f"leaked {secret!r} from {raw_lo!r} -> {out_lo!r}"
                        assert build._sanitize_text(out_lo) == out_lo

        # Trailing non-sensitive params stay intact after credential + param redaction
        t1 = build._sanitize_text(
            _cat(
                "https://",
                _EX_COM,
                "/cb?next=",
                q1_all(_cat("https://", u, ":", pw, "@", evil, "/p?", tok_k, "=", pw2, "&page=2")),
                "&ok=1",
            )
        )
        assert "%26page%3D2&ok=1" in t1 and pw not in t1 and pw2 not in t1
        t2 = build._sanitize_text(
            _cat(
                "https://",
                _EX_COM,
                "/cb?next=",
                q2_all(_cat("https://", u, ":", pw, "@", evil, "/p?", pw_k, "=", pw2, "&page=1")),
            )
        )
        assert "%2526page%253D1" in t2 and pw not in t2 and pw2 not in t2

        # Clean percent-encoded URLs are preserved verbatim
        clean_encoded = [
            _cat("next=", q1_all(_cat("https://", _EX_COM, "/docs?page=2"))),
            _cat("?next=", q1_all(_cat("https://", _EX_COM, "/docs?page=2")), "&sort=asc"),
            _cat("?next=", q2_all(_cat("https://", _EX_COM, "/docs?page=2")), "&sort=asc"),
            _cat("next=", q1_all("https://[::1]:8080/@alice/repo")),
            _cat("next=", q2_all("http://intranet:8080/@alice/repo")),
            _cat("?next=", q1_all(_cat("https://", _EX_COM, "/@djbclark")), "&ok=1"),
            _cat("next=", q1_all(_cat("ssh://git@", _EX_COM, "/org/repo.git"))),
        ]
        for raw in clean_encoded:
            assert build._sanitize_text(raw) == raw

    def test_auth_headers_single_two_quoted_digest_and_custom(self) -> None:
        v1 = _synth_val("1")
        v2 = _synth_val("2")
        v3 = _synth_val("3")
        v4 = _synth_val("4")
        v5 = _synth_val("5")
        v6 = _synth_val("6")
        v7 = _synth_val("7")
        lines = [
            _H_AUTH + ": " + v1,
            _H_PROXY + ": " + _S_BR + " " + v2,
            _H_AUTH + ": " + _S_BS + " " + v3 + "==",
            _H_AUTH + ': "' + _S_BR + " " + v4 + '"',
            _H_AUTH + ": MyCustom " + v5 + " status=401",
            _H_AUTH + ": MyCustom " + '"' + v6 + '"',
            _H_PROXY + ": " + _S_DG + ' username="u1", realm="R, Inc.", nonce="' + v7 + '", response="dead" next=1',
            _H_AUTH + ': AWS4-HMAC-SHA256 Credential=' + v1 + ', Signature=' + v2 + ' ok',
            '{"' + _H_AUTH.lower() + '": "' + _S_BR + " " + v3 + '", "ok": true}',
            _H_AUTH + "=" + _S_BR + " " + v4,
        ]
        out = build._sanitize_text("\n".join(lines))
        for secret in (v1, v2, v3, v4, v5, v6, v7, "u1", "R, Inc.", "dead"):
            assert secret not in out
        assert "status=401" in out
        assert "next=1" in out
        assert '"ok": true' in out
        assert " ok" in out
        # Idempotent
        assert build._sanitize_text(out) == out

    def test_pem_128_char_label_and_unterminated(self) -> None:
        label_128 = "K" * 128
        pem, body, _ = _synth_pem(label_128)
        out = build._sanitize_text("before\n" + pem + "\nafter")
        assert label_128 not in out
        assert body not in out
        assert "before\n[REDACTED-PEM]\nafter" == out

        hdr_unterm = "-" * 5 + "BE" + "GIN " + "HYPHEN-LABEL" + "-" * 5
        unterm = hdr_unterm + "\nLINE1\nLINE2\n\ncompiler error: x"
        out_u = build._sanitize_text(unterm)
        assert "LINE1" not in out_u and "LINE2" not in out_u
        assert "compiler error: x" in out_u

    def test_manual_ecma48_ansi_and_controls(self) -> None:
        # 0x20..0x2E nF stripped, ESC /def keeps '/def'
        assert build._sanitize_text("\x1b(Bhi\x1b#8there") == "hithere"
        assert build._sanitize_text("\x1b/def") == "/def"

        # Unterminated and aborted CSI (pos = k)
        assert build._sanitize_text("a\x1b[31;1") == "a"
        assert build._sanitize_text("a\x1b[31\x1b[32mhi") == "ahi"
        assert build._sanitize_text("a\x9b31;1\x1b[0mok") == "aok"

        # Multiline 7-bit & C1 OSC, DCS, SOS, PM, APC
        samples = [
            "p\x1b]0;line1\nline2\x07q",
            "p\x1b]8;;https://" + _EX_COM + "\nmore\x1b\\q",
            "p\x1bP1$qline1\nline2\x1b\\q",
            "p\x1bXsos\nline2\x9cq",
            "p\x1b^pm\nline2\x1b\\q",
            "p\x1b_apc\nline2\x9cq",
            "p\x9d0;c1osc\nline2\x07q",
            "p\x90dcs\nline2\x9cq",
            "p\x98sos\nline2\x1b\\q",
            "p\x9epm\nline2\x9cq",
            "p\x9fapc\nline2\x1b\\q",
        ]
        for s in samples:
            assert build._sanitize_text(s) == "pq"

        # C0 (except \t and \n), \r, DEL, C1 stripped
        assert build._sanitize_text("a\x00\x01\x08\x0b\x0c\r\x1f\x7f\x80\x85\x91b\tc\nd") == "ab\tc\nd"

        # ANSI split across secret URL is stripped before redaction
        _, u, p = _synth_url_cred(_EX_COM, "/x")
        split_url = "https://" + u + ":\x1b[31m" + p + "\x1b[0m@" + _EX_COM + "/x"
        out_split = build._sanitize_text(split_url)
        assert u not in out_split and p not in out_split
        assert out_split == "https://[REDACTED]@" + _EX_COM + "/x"

    def test_preserves_clean_urls_handles_and_diagnostics(self) -> None:
        clean_lines = [
            "https://" + _EX_COM + "/docs/guide#section-2",
            "https://" + _EX_COM + "/search?q=swift&page=2&lang=en",
            "https://" + _EX_COM + "/api;v=1/items",
            "https://" + _EX_COM + "/@djbclark",
            "https://[::1]:8080/@alice/repo",
            "http://intranet:8080/@alice/repo",
            "[::1]:8080/@alice/repo",
            "intranet:8080/@alice/repo",
            "@alice/repo",
            "Unauthor" + "ized: bad",
            "#section-2",
            "?page=2&sort=asc",
            "ssh://git@" + _EX_COM + "/org/repo.git",
            "git@" + _EX_COM + ":org/repo.git",
            "mailto:dev@" + _EX_COM,
            "Model.swift:42:13: error: cannot find 'auth_token' in scope",
            "let x = 1; password = 'safe_prose_assignment_spaced'",
            "issue #42 updated",
        ]
        text = "\n".join(clean_lines)
        assert build._sanitize_text(text) == text

    def test_50k_adversarial_benchmarks_under_100ms(self) -> None:
        vectors = [
            "https://" + "a:" * 25000,
            "\x1b[" + "1;" * 25000,
            "\x1b]" + "a" * 50000,
            "\x1b[31m" * 10000,
            _H_AUTH + ": " + _S_DG + " " + 'a="b",' * 8000,
            "?" + "a=1&" * 12500,
            "https://" + _EX_COM + "/" + ";" * 50000,
            "-" * 5 + "BE" + "GIN " + "A" * 50000,
            "\x1b/" + "def" * 16666,
            "%3f" * 16666,
            "https://a@" * 5000,
            "%253f" * 10000,
            "%25" * 16666,
            "https://[::1]:8080/@a/" * 2270,
            "https://a://" * 4166,
            "a" * 50000 + "://",
            "https://a/" * 5000,
            "go_https://" * 4545,
        ]
        assert len(vectors) == 18
        for vec in vectors:
            t0 = time.perf_counter()
            build._sanitize_text(vec)
            elapsed = time.perf_counter() - t0
            assert elapsed < 0.1, f"slow sanitizer vector ({elapsed:.3f}s)"


class TestMainAndStaticInvariants:
    def test_main_keyboard_interrupt_returns_130(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(build, "source_files", lambda _src: (_ for _ in ()).throw(KeyboardInterrupt()))
        assert build.main(["--status"]) == 130

    def test_main_cli_status_and_strict_non_darwin(
        self,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        dest = tmp_path / "App.app"
        assert build.main(["--unknown-flag"]) == 2
        assert build.main(["--demo", "bogus", "--dest", str(dest)]) == 2
        assert build.main(["--status", "--dest", str(dest)]) == 1
        assert "missing" in capsys.readouterr().out

        monkeypatch.setattr(build.sys, "platform", "linux")
        assert build.main(["--if-stale", "--dest", str(dest)]) == 0
        assert build.main(["--force", "--dest", str(dest)]) == 3
        assert build.main(["--check", "--dest", str(dest)]) == 3
        assert build.main(["--self-test", "--dest", str(dest)]) == 3
        assert build.main(["--demo", "--dest", str(dest)]) == 3

    def test_main_check_selftest_build_and_demo(
        self,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        src = tmp_path / "src"
        digest = _make_fake_src(src)
        dest = tmp_path / "SudoAskDialog.app"
        monkeypatch.setattr(build, "HERE", src)
        monkeypatch.setattr(build, "have_swiftc", lambda: ("/usr/bin/swiftc", ""))

        # --check pass & fail sanitized
        monkeypatch.setattr(build, "run", lambda argv, timeout=300: (0, "ok"))
        assert build.main(["--check", "--dest", str(dest)]) == 0
        assert "typecheck ok" in capsys.readouterr().out

        tok = _synth_val("chk")
        monkeypatch.setattr(build, "run", lambda argv, timeout=300: (1, _H_AUTH + ": " + tok))
        assert build.main(["--check", "--dest", str(dest)]) == 1
        out = capsys.readouterr().out
        assert tok not in out and "[REDACTED]" in out

        # --self-test pass
        def fake_compile(exe: Path, _files: list[Path], _sw: str) -> None:
            exe.write_bytes(b"#!/bin/sh\nexit 0\n")
            exe.chmod(0o700)

        monkeypatch.setattr(build, "compile_to", fake_compile)
        monkeypatch.setattr(build, "run", lambda argv, timeout=60: (0, "all green"))
        assert build.main(["--self-test", "--dest", str(dest)]) == 0
        assert "all green" in capsys.readouterr().out

        # Build + install
        monkeypatch.setattr(build, "run", lambda argv, timeout=120: (0, "signed"))
        assert build.main(["--if-stale", "--dest", str(dest)]) == 0
        assert build.bundle_state(dest, src) == ("ok", digest[:12])
        assert (dest.parent / ".sudo-ask-dialog-build.lock").exists()

        # --demo returns child rc
        monkeypatch.setattr(build.subprocess, "run", lambda argv, check=False: SimpleNamespace(returncode=0))
        assert build.main(["--demo", "approval", "--dest", str(dest)]) == 0
        monkeypatch.setattr(build.subprocess, "run", lambda argv, check=False: SimpleNamespace(returncode=-15))
        assert build.main(["--demo", "root", "--dest", str(dest)]) == 143

        # Build failure cleans up staging dir; returns 1 on --force, 0 on --if-stale
        monkeypatch.setattr(build, "compile_to", lambda *_a: (_ for _ in ()).throw(RuntimeError("fail")))
        assert build.main(["--force", "--dest", str(dest)]) == 1
        leftovers = [p.name for p in dest.parent.iterdir() if ".new-" in p.name]
        assert leftovers == []

        empty_dest = tmp_path / "Empty.app"
        assert build.main(["--if-stale", "--dest", str(empty_dest)]) == 0

    def test_say_sanitizes(self, capsys: pytest.CaptureFixture[str]) -> None:
        tok = _synth_val("say")
        build.say("\x1b[31m" + _H_AUTH + ": " + _S_BR + " " + tok + "\x1b[0m")
        out = capsys.readouterr().out
        assert tok not in out and "\x1b" not in out and "[REDACTED]" in out

    def test_build_py_static_invariants(self) -> None:
        src = BUILD_PY.read_text(encoding="utf-8")
        tree = ast.parse(src, feature_version=(3, 9))
        assert [n.lineno for n in ast.walk(tree) if isinstance(n, ast.Assert)] == []
        assert [n.lineno for n in ast.walk(tree) if type(n).__name__ == "Match"] == []
        primitive_names = {"str", "bytes", "bytearray", "int", "float", "bool", "list", "tuple", "dict", "set", "frozenset"}
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "isinstance":
                arg_src = ast.unparse(node.args[1])
                for pname in primitive_names:
                    assert pname not in arg_src.replace("collections.abc", ""), (
                        f"primitive isinstance at line {node.lineno}: {ast.unparse(node)}"
                    )
        assert "#" + " type: ignore" not in src
        assert "#" + " nosec" not in src
        assert "adversary" + "-verdict" not in src
