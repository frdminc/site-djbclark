from __future__ import annotations

import importlib.util
import json
import os
import runpy
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "bin" / "basic_memory_readiness.py"
SPEC = importlib.util.spec_from_file_location("basic_memory_readiness", SCRIPT)
assert SPEC and SPEC.loader
readiness = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = readiness
SPEC.loader.exec_module(readiness)


class TestGitRecent:
    def test_counts_filenames_with_spaces_and_deduplicates(self, tmp_path: Path) -> None:
        stdout = (
            "docs/my notes.md\n"
            "\n"
            "   \n"
            "docs/my notes.md\r\n"
            "docs/another guide.md\n"
            "docs/not markdown.txt\n"
            "  docs/trimmed name.md  \n"
        )
        fake = SimpleNamespace(returncode=0, stdout=stdout)
        with mock.patch.object(readiness.subprocess, "run", return_value=fake) as run:
            count = readiness.git_recent(tmp_path, 14)

        assert count == 3
        args, kwargs = run.call_args
        assert args[0] == [
            "git",
            "-C",
            str(tmp_path),
            "log",
            "--since=14.days",
            "--name-only",
            "--pretty=format:",
            "--",
            ".",
        ]
        assert kwargs["capture_output"] is True
        assert kwargs["text"] is True
        assert kwargs["encoding"] == "utf-8"
        assert kwargs["errors"] == "replace"
        assert kwargs["check"] is False
        assert kwargs["timeout"] == 30

    @pytest.mark.parametrize("bad_days", [True, False, 0, -1, -30, 1.5, "14", None])
    def test_rejects_invalid_days_without_running_git(
        self, tmp_path: Path, bad_days: object
    ) -> None:
        with mock.patch.object(readiness.subprocess, "run") as run:
            assert readiness.git_recent(tmp_path, bad_days) == 0  # type: ignore[arg-type]
        run.assert_not_called()

    def test_none_stdout_returns_zero(self, tmp_path: Path) -> None:
        fake = SimpleNamespace(returncode=0, stdout=None)
        with mock.patch.object(readiness.subprocess, "run", return_value=fake):
            assert readiness.git_recent(tmp_path, 7) == 0

    def test_nonzero_exit_returns_zero(self, tmp_path: Path) -> None:
        fake = SimpleNamespace(returncode=128, stdout="docs/a.md\n")
        with mock.patch.object(readiness.subprocess, "run", return_value=fake):
            assert readiness.git_recent(tmp_path, 7) == 0

    @pytest.mark.parametrize(
        "exc",
        [
            subprocess.TimeoutExpired(cmd=["git"], timeout=30),
            OSError("git not found"),
            ValueError("embedded null byte"),
        ],
    )
    def test_subprocess_errors_return_zero(
        self, tmp_path: Path, exc: BaseException
    ) -> None:
        with mock.patch.object(readiness.subprocess, "run", side_effect=exc):
            assert readiness.git_recent(tmp_path, 7) == 0


class TestSurvey:
    def test_skips_missing_roots_and_counts_regular_markdown(
        self, tmp_path: Path
    ) -> None:
        missing = tmp_path / "does-not-exist"
        root = tmp_path / "docs"
        nested = root / "sub"
        nested.mkdir(parents=True)
        (root / "one.md").write_text("hello", encoding="utf-8")
        (nested / "two words.md").write_text("world!", encoding="utf-8")
        (root / "ignore.txt").write_text("not counted", encoding="utf-8")

        with (
            mock.patch.object(readiness, "DOC_ROOTS", [missing, root]),
            mock.patch.object(readiness, "git_recent", return_value=2) as gr,
        ):
            result = readiness.survey()

        assert result == {
            "files": 2,
            "bytes": len("hello") + len("world!"),
            "recent": 2,
            "roots": {str(root): {"files": 2, "bytes": 11, "recent": 2}},
        }
        gr.assert_called_once_with(root, readiness.RECENT_DAYS)

    def test_skips_symlinks_broken_symlinks_devices_and_fifos(
        self, tmp_path: Path
    ) -> None:
        root = tmp_path / "root"
        outside = tmp_path / "outside"
        root.mkdir()
        outside.mkdir()

        real = root / "real.md"
        real.write_text("abc", encoding="utf-8")
        ext = outside / "secret.md"
        ext.write_text("secret data", encoding="utf-8")
        ext_dir = outside / "linked-dir"
        ext_dir.mkdir()
        (ext_dir / "nested.md").write_text("nope", encoding="utf-8")

        (root / "broken.md").symlink_to(tmp_path / "missing-target.md")
        (root / "sym_to_real.md").symlink_to(real)
        (root / "sym_to_outside.md").symlink_to(ext)
        (root / "sym_to_dev.md").symlink_to(Path("/dev/null"))
        (root / "sym_to_dir").symlink_to(ext_dir)
        if hasattr(os, "mkfifo"):
            os.mkfifo(root / "pipe.md")

        with (
            mock.patch.object(readiness, "DOC_ROOTS", [root]),
            mock.patch.object(readiness, "git_recent", return_value=0),
        ):
            result = readiness.survey()

        assert result["files"] == 1
        assert result["bytes"] == 3
        assert result["roots"][str(root)] == {"files": 1, "bytes": 3, "recent": 0}

    def test_root_is_dir_oserror_is_skipped(self, tmp_path: Path) -> None:
        bad_root = tmp_path / "bad"
        good_root = tmp_path / "good"
        good_root.mkdir()
        (good_root / "ok.md").write_text("ok", encoding="utf-8")

        orig_is_dir = Path.is_dir

        def flaky_is_dir(self: Path) -> bool:
            if self == bad_root:
                raise PermissionError("denied")
            return orig_is_dir(self)

        with (
            mock.patch.object(readiness, "DOC_ROOTS", [bad_root, good_root]),
            mock.patch.object(Path, "is_dir", autospec=True, side_effect=flaky_is_dir),
            mock.patch.object(readiness, "git_recent", return_value=0),
        ):
            result = readiness.survey()

        assert result["files"] == 1
        assert result["bytes"] == 2
        assert str(bad_root) not in result["roots"]
        assert str(good_root) in result["roots"]

    def test_unreadable_subdir_is_skipped(self, tmp_path: Path) -> None:
        if hasattr(os, "geteuid") and os.geteuid() == 0:
            pytest.skip("chmod 000 is still readable by root")
        root = tmp_path / "root"
        blocked = root / "blocked"
        readable = root / "readable"
        blocked.mkdir(parents=True)
        readable.mkdir(parents=True)
        (blocked / "hidden.md").write_text("hidden", encoding="utf-8")
        (readable / "visible.md").write_text("1234", encoding="utf-8")

        blocked.chmod(0o000)
        try:
            with (
                mock.patch.object(readiness, "DOC_ROOTS", [root]),
                mock.patch.object(readiness, "git_recent", return_value=0),
            ):
                result = readiness.survey()
        finally:
            blocked.chmod(0o755)

        assert result["files"] == 1
        assert result["bytes"] == 4

    def test_walk_onerror_and_walk_oserror_do_not_crash(self, tmp_path: Path) -> None:
        root_a = tmp_path / "a"
        root_b = tmp_path / "b"
        root_a.mkdir()
        root_b.mkdir()
        (root_a / "keep.md").write_text("hi", encoding="utf-8")

        def walk_invoking_onerror(
            path: Path,
            onerror: object = None,
            followlinks: bool = False,
        ):
            assert followlinks is False
            if path == root_a:
                assert callable(onerror)
                onerror(PermissionError("unreadable subdir"))
                yield str(root_a), [], ["keep.md"]
                return
            raise OSError("walk failed")

        with (
            mock.patch.object(readiness, "DOC_ROOTS", [root_a, root_b]),
            mock.patch.object(readiness.os, "walk", side_effect=walk_invoking_onerror),
            mock.patch.object(readiness, "git_recent", return_value=0),
        ):
            result = readiness.survey()

        assert result["files"] == 1
        assert result["bytes"] == 2
        assert result["roots"][str(root_a)] == {"files": 1, "bytes": 2, "recent": 0}
        assert result["roots"][str(root_b)] == {"files": 0, "bytes": 0, "recent": 0}

    def test_vanishing_file_lstat_oserror_is_skipped(self, tmp_path: Path) -> None:
        root = tmp_path / "root"
        root.mkdir()
        vanishing = root / "vanish.md"
        stable = root / "stable.md"
        vanishing.write_text("gone soon", encoding="utf-8")
        stable.write_text("stays", encoding="utf-8")

        orig_lstat = Path.lstat

        def flaky_lstat(self: Path):
            if self == vanishing:
                raise FileNotFoundError("vanished")
            return orig_lstat(self)

        with (
            mock.patch.object(readiness, "DOC_ROOTS", [root]),
            mock.patch.object(Path, "lstat", autospec=True, side_effect=flaky_lstat),
            mock.patch.object(readiness, "git_recent", return_value=0),
        ):
            result = readiness.survey()

        assert result["files"] == 1
        assert result["bytes"] == 5


class TestVerdict:
    def test_below_all_thresholds_is_not_ready(self) -> None:
        ready, why = readiness.verdict(
            {
                "files": readiness.FILE_THRESHOLD - 1,
                "bytes": readiness.BYTES_THRESHOLD - 1,
                "recent": readiness.RECENT_THRESHOLD - 1,
            }
        )
        assert ready is False
        assert why == ""

    def test_exact_file_threshold_triggers(self) -> None:
        ready, why = readiness.verdict(
            {"files": readiness.FILE_THRESHOLD, "bytes": 0, "recent": 0}
        )
        assert ready is True
        assert f"{readiness.FILE_THRESHOLD} curated pages" in why

    def test_exact_bytes_threshold_triggers(self) -> None:
        ready, why = readiness.verdict(
            {"files": 0, "bytes": readiness.BYTES_THRESHOLD, "recent": 0}
        )
        assert ready is True
        assert f"{readiness.BYTES_THRESHOLD // 1024}KB" in why

    def test_exact_recent_threshold_triggers(self) -> None:
        ready, why = readiness.verdict(
            {"files": 0, "bytes": 0, "recent": readiness.RECENT_THRESHOLD}
        )
        assert ready is True
        assert f"{readiness.RECENT_THRESHOLD} pages changed" in why

    def test_multiple_thresholds_are_joined(self) -> None:
        ready, why = readiness.verdict(
            {
                "files": readiness.FILE_THRESHOLD,
                "bytes": readiness.BYTES_THRESHOLD,
                "recent": readiness.RECENT_THRESHOLD,
            }
        )
        assert ready is True
        parts = why.split("; ")
        assert len(parts) == 3


class TestMainCli:
    def test_json_not_ready_exits_0_with_ensure_ascii(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        sample = {
            "files": 1,
            "bytes": 100,
            "recent": 0,
            "roots": {"caf\u00e9": {"files": 1, "bytes": 100, "recent": 0}},
        }
        orig_dumps = json.dumps
        with (
            mock.patch.object(readiness, "survey", return_value=sample),
            mock.patch.object(
                readiness.json, "dumps", wraps=orig_dumps
            ) as dumps_spy,
        ):
            rc = readiness.main(["--json"])

        assert rc == 0
        out = capsys.readouterr().out
        assert out.isascii()
        assert "\\u00e9" in out
        assert dumps_spy.call_args.kwargs["ensure_ascii"] is True
        parsed = json.loads(out)
        assert parsed["ready"] is False
        assert parsed["why"] == ""
        assert "caf\u00e9" in parsed["roots"]

    def test_json_ready_exits_10(self, capsys: pytest.CaptureFixture[str]) -> None:
        sample = {
            "files": readiness.FILE_THRESHOLD,
            "bytes": 0,
            "recent": 0,
            "roots": {},
        }
        with mock.patch.object(readiness, "survey", return_value=sample):
            rc = readiness.main(["--json"])

        assert rc == 10
        parsed = json.loads(capsys.readouterr().out)
        assert parsed["ready"] is True
        assert parsed["why"]

    def test_json_with_force_notify_keeps_exit_0_when_not_ready(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        sample = {"files": 0, "bytes": 0, "recent": 0, "roots": {}}
        with mock.patch.object(readiness, "survey", return_value=sample):
            rc = readiness.main(["--json", "--force-notify"])

        assert rc == 0
        parsed = json.loads(capsys.readouterr().out)
        assert parsed["ready"] is False

    def test_text_not_ready_exits_0(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        sample = {"files": 2, "bytes": 2048, "recent": 1, "roots": {}}
        with mock.patch.object(readiness, "survey", return_value=sample):
            rc = readiness.main([])

        assert rc == 0
        out = capsys.readouterr().out
        assert "not needed yet" in out
        assert "2 pages, 2KB, 1 changed" in out

    def test_force_notify_exits_10(self, capsys: pytest.CaptureFixture[str]) -> None:
        sample = {"files": 0, "bytes": 0, "recent": 0, "roots": {}}
        with mock.patch.object(readiness, "survey", return_value=sample):
            rc = readiness.main(["--force-notify"])

        assert rc == 10
        assert "Trigger: forced." in capsys.readouterr().out

    def test_ready_text_exits_10(self, capsys: pytest.CaptureFixture[str]) -> None:
        sample = {
            "files": readiness.FILE_THRESHOLD,
            "bytes": 0,
            "recent": 0,
            "roots": {},
        }
        with mock.patch.object(readiness, "survey", return_value=sample):
            rc = readiness.main([])

        assert rc == 10
        assert f"{readiness.FILE_THRESHOLD} curated pages" in capsys.readouterr().out

    def test_main_keyboard_interrupt_returns_130(self) -> None:
        with mock.patch.object(readiness, "survey", side_effect=KeyboardInterrupt):
            assert readiness.main([]) == 130

    def test_dunder_main_keyboard_interrupt_exits_130(self) -> None:
        with (
            mock.patch.object(sys, "argv", [str(SCRIPT)]),
            mock.patch.object(os, "walk", side_effect=KeyboardInterrupt),
            mock.patch.object(Path, "is_dir", return_value=True),
            pytest.raises(SystemExit) as exc_info,
        ):
            runpy.run_path(str(SCRIPT), run_name="__main__")

        assert exc_info.value.code == 130
