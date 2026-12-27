"""Unit tests for bin/session_watch.py."""
from __future__ import annotations

import importlib.util
import json
import os
import runpy
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any
from unittest import mock

import pytest

SCRIPT = Path(__file__).resolve().parent.parent / "bin" / "session_watch.py"


def _load_module():
    spec = importlib.util.spec_from_file_location("session_watch", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


sw = _load_module()


def _usage_line(cache_read: Any = 0, cache_create: Any = 0) -> str:
    return json.dumps(
        {
            "message": {
                "usage": {
                    "cache_read_input_tokens": cache_read,
                    "cache_creation_input_tokens": cache_create,
                }
            }
        }
    )


def _write_session(
    projects_dir: Path,
    project: str,
    session_id: str,
    lines: list[str],
    mtime: float,
) -> Path:
    proj = projects_dir / project
    proj.mkdir(parents=True, exist_ok=True)
    path = proj / f"{session_id}.jsonl"
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    os.utime(path, (mtime, mtime))
    return path


class _RecordingBinaryFile:
    def __init__(self, real_file):
        self._real = real_file
        self.seeks: list[tuple[int, int]] = []
        self.reads: list[int | None] = []

    def seek(self, offset: int, whence: int = os.SEEK_SET) -> int:
        self.seeks.append((offset, whence))
        return self._real.seek(offset, whence)

    def read(self, size: int | None = -1) -> bytes:
        self.reads.append(size)
        return self._real.read(size)

    def __enter__(self):
        self._real.__enter__()
        return self

    def __exit__(self, *args):
        return self._real.__exit__(*args)


class TestLastUsageContext:
    def test_bounded_tail_seek_on_large_file(self, tmp_path: Path, monkeypatch):
        path = tmp_path / "large.jsonl"
        early = _usage_line(cache_read=999_999) + "\n"
        padding = "x" * (sw.MAX_TAIL_BYTES + 50_000) + "\n"
        late = _usage_line(cache_read=42_000, cache_create=18_000) + "\n"
        path.write_text(early + padding + late, encoding="utf-8")
        expected_size = path.stat().st_size
        assert expected_size > sw.MAX_TAIL_BYTES

        real_open = open
        recorded: list[_RecordingBinaryFile] = []

        def tracking_open(file, mode="r", *args, **kwargs):
            f = real_open(file, mode, *args, **kwargs)
            if Path(file) == path and mode == "rb":
                wrapper = _RecordingBinaryFile(f)
                recorded.append(wrapper)
                return wrapper
            return f

        monkeypatch.setattr("builtins.open", tracking_open)

        assert sw.last_usage_context(path) == 60_000
        assert len(recorded) == 1
        assert recorded[0].seeks == [
            (0, os.SEEK_END),
            (expected_size - sw.MAX_TAIL_BYTES, os.SEEK_SET),
        ]
        assert recorded[0].reads == [sw.MAX_TAIL_BYTES]

    def test_large_file_ignores_usage_before_tail_and_handles_split_utf8(self, tmp_path: Path):
        path = tmp_path / "split.jsonl"
        early = (_usage_line(cache_read=123_456) + "\n").encode("utf-8")
        # Place a multi-byte UTF-8 sequence right across the seek offset.
        tail_pad = b"a" * (sw.MAX_TAIL_BYTES - 1)
        data = early + "\u2603".encode("utf-8") + tail_pad
        path.write_bytes(data)

        assert sw.last_usage_context(path) is None

    def test_small_file_seeks_to_zero_and_uses_last_valid_block(self, tmp_path: Path, monkeypatch):
        path = tmp_path / "small.jsonl"
        path.write_text(
            "\n".join(
                [
                    _usage_line(cache_read=10_000, cache_create=5_000),
                    _usage_line(cache_read=50_000, cache_create=20_000),
                    _usage_line(cache_read=0, cache_create=0),
                ]
            ),
            encoding="utf-8",
        )
        real_open = open
        recorded: list[_RecordingBinaryFile] = []

        def tracking_open(file, mode="r", *args, **kwargs):
            f = real_open(file, mode, *args, **kwargs)
            if Path(file) == path and mode == "rb":
                wrapper = _RecordingBinaryFile(f)
                recorded.append(wrapper)
                return wrapper
            return f

        monkeypatch.setattr("builtins.open", tracking_open)

        assert sw.last_usage_context(path) == 70_000
        assert recorded[0].seeks == [(0, os.SEEK_END), (0, os.SEEK_SET)]
        assert recorded[0].reads == [sw.MAX_TAIL_BYTES]

    def test_missing_or_unreadable_file_returns_none(self, tmp_path: Path):
        assert sw.last_usage_context(tmp_path / "missing.jsonl") is None
        assert sw.last_usage_context(tmp_path) is None

    def test_malformed_jsonl_and_invalid_token_counts(self, tmp_path: Path):
        path = tmp_path / "bad.jsonl"
        lines = [
            _usage_line(cache_read=55_000, cache_create=5_000),
            '{not valid json "usage"',
            '["usage"]',
            json.dumps({"message": ["usage"]}),
            json.dumps({"message": {"usage": "bad"}}),
            json.dumps({"message": {"usage": []}}),
            json.dumps({"message": {"usage": {"cache_read_input_tokens": True, "cache_creation_input_tokens": 0}}}),
            json.dumps({"message": {"usage": {"cache_read_input_tokens": False, "cache_creation_input_tokens": 90_000}}}),
            json.dumps({"message": {"usage": {"cache_read_input_tokens": -1, "cache_creation_input_tokens": 90_000}}}),
            json.dumps({"message": {"usage": {"cache_read_input_tokens": "90000"}}}),
            json.dumps({"message": {"usage": {"cache_read_input_tokens": 90000.0}}}),
            '{"message": {"usage": {"cache_read_input_tokens": NaN}}}',
            '{"message": {"usage": {"cache_read_input_tokens": Infinity}}}',
            '{"message": {"usage": {"cache_read_input_tokens": -Infinity}}}',
        ]
        path.write_text("\n".join(lines), encoding="utf-8")

        assert sw.last_usage_context(path) == 60_000

    def test_none_token_field_treated_as_zero(self, tmp_path: Path):
        path = tmp_path / "null_field.jsonl"
        path.write_text(
            json.dumps(
                {
                    "message": {
                        "usage": {
                            "cache_read_input_tokens": None,
                            "cache_creation_input_tokens": 52_000,
                        }
                    }
                }
            ),
            encoding="utf-8",
        )
        assert sw.last_usage_context(path) == 52_000

    def test_only_invalid_tokens_returns_none(self, tmp_path: Path):
        path = tmp_path / "only_bad.jsonl"
        path.write_text(
            _usage_line(cache_read=True, cache_create=80_000),
            encoding="utf-8",
        )
        assert sw.last_usage_context(path) is None

    def test_recursion_error_in_json_loads_is_skipped(self, tmp_path: Path, monkeypatch):
        path = tmp_path / "deep.jsonl"
        path.write_text(
            "\n".join(
                [
                    _usage_line(cache_read=65_000),
                    '{"message": {"usage": {"cache_read_input_tokens": 1}}}',
                ]
            ),
            encoding="utf-8",
        )
        real_loads = json.loads
        calls = 0

        def flaky_loads(text):
            nonlocal calls
            calls += 1
            if calls == 2:
                raise RecursionError("max depth")
            return real_loads(text)

        monkeypatch.setattr(sw.json, "loads", flaky_loads)
        assert sw.last_usage_context(path) == 65_000


class TestBusy:
    def test_passes_expected_kwargs_and_returns_sorted_matches(self, monkeypatch):
        seen: dict[str, Any] = {}

        def fake_run(cmd, **kwargs):
            seen["cmd"] = cmd
            seen["kwargs"] = kwargs
            return subprocess.CompletedProcess(
                cmd, 0, stdout="python yt-dlp\npython s1_claude\npython yt-dlp\n", stderr=""
            )

        monkeypatch.setattr(sw.subprocess, "run", fake_run)
        assert sw.busy() == ["s1_claude", "yt-dlp"]
        assert seen["cmd"] == ["ps", "axo", "command"]
        assert seen["kwargs"] == {
            "capture_output": True,
            "text": True,
            "encoding": "utf-8",
            "errors": "replace",
            "timeout": 30,
            "check": False,
        }

    def test_nonzero_returncode_returns_empty(self, monkeypatch):
        monkeypatch.setattr(
            sw.subprocess,
            "run",
            lambda *a, **kw: subprocess.CompletedProcess(a[0], 1, stdout="yt-dlp", stderr="err"),
        )
        assert sw.busy() == []

    @pytest.mark.parametrize("bad_stdout", [None, b"yt-dlp", 123])
    def test_non_str_stdout_returns_empty(self, monkeypatch, bad_stdout):
        monkeypatch.setattr(
            sw.subprocess,
            "run",
            lambda *a, **kw: subprocess.CompletedProcess(a[0], 0, stdout=bad_stdout, stderr=""),
        )
        assert sw.busy() == []

    @pytest.mark.parametrize(
        "exc",
        [
            OSError("no ps"),
            subprocess.TimeoutExpired(["ps"], 30),
            ValueError("bad encoding"),
        ],
    )
    def test_subprocess_errors_return_empty(self, monkeypatch, exc):
        def boom(*a, **kw):
            raise exc

        monkeypatch.setattr(sw.subprocess, "run", boom)
        assert sw.busy() == []


class TestStatePersistence:
    def test_load_state_filters_invalid_entries(self, tmp_path: Path, monkeypatch):
        state_file = tmp_path / "alerted.json"
        monkeypatch.setattr(sw, "STATE", state_file)
        state_file.write_text(
            json.dumps(
                {
                    "good_float": {"idle_min": 52.5, "alerted_at": "2026-01-01T00:00:00Z"},
                    "good_int": {"idle_min": 0},
                    "huge_int": {"idle_min": 10**400},
                    "bool_true": {"idle_min": True},
                    "bool_false": {"idle_min": False},
                    "negative": {"idle_min": -1.0},
                    "string": {"idle_min": "55"},
                    "nan": {"idle_min": float("nan")},
                    "inf": {"idle_min": float("inf")},
                    "ninf": {"idle_min": float("-inf")},
                    "missing_idle": {"alerted_at": "2026-01-01T00:00:00Z"},
                    "not_dict": 55,
                }
            ),
            encoding="utf-8",
        )
        loaded = sw.load_state()
        assert set(loaded) == {"good_float", "good_int", "huge_int"}

    def test_load_state_filters_non_string_keys(self, tmp_path: Path, monkeypatch):
        state_file = tmp_path / "alerted.json"
        state_file.write_text("{}", encoding="utf-8")
        monkeypatch.setattr(sw, "STATE", state_file)
        monkeypatch.setattr(
            sw.json,
            "loads",
            lambda _s: {123: {"idle_min": 55}, "ok": {"idle_min": 55}},
        )
        assert sw.load_state() == {"ok": {"idle_min": 55}}

    @pytest.mark.parametrize(
        "payload",
        [
            b"\xff\xfe",
            b"not json",
            b"[]",
            b'"str"',
            b"42",
            b"null",
        ],
    )
    def test_load_state_bad_utf8_or_non_dict_returns_empty(
        self, tmp_path: Path, monkeypatch, payload: bytes
    ):
        state_file = tmp_path / "alerted.json"
        state_file.write_bytes(payload)
        monkeypatch.setattr(sw, "STATE", state_file)
        assert sw.load_state() == {}

    def test_load_state_bad_utf8_inside_json_string_replaces(self, tmp_path: Path, monkeypatch):
        state_file = tmp_path / "alerted.json"
        state_file.write_bytes(b'{"sess": {"idle_min": 52, "note": "\xff"}}')
        monkeypatch.setattr(sw, "STATE", state_file)
        loaded = sw.load_state()
        assert loaded == {"sess": {"idle_min": 52, "note": "\ufffd"}}

    def test_load_state_recursion_error_returns_empty(self, tmp_path: Path, monkeypatch):
        state_file = tmp_path / "alerted.json"
        state_file.write_text("{}", encoding="utf-8")
        monkeypatch.setattr(sw, "STATE", state_file)
        monkeypatch.setattr(
            sw.json,
            "loads",
            mock.Mock(side_effect=RecursionError("deep")),
        )
        assert sw.load_state() == {}

    def test_save_state_atomic_mode_and_ascii(self, tmp_path: Path, monkeypatch):
        state_file = tmp_path / "nested" / "alerted.json"
        monkeypatch.setattr(sw, "STATE", state_file)
        state = {"café": {"alerted_at": "2026-01-01T00:00:00Z", "idle_min": 55.0}}

        sw.save_state(state)

        raw = state_file.read_text(encoding="utf-8")
        assert "\\u00e9" in raw
        assert json.loads(raw) == state
        mode = stat.S_IMODE(state_file.stat().st_mode)
        assert mode == 0o600
        assert [p.name for p in state_file.parent.iterdir()] == ["alerted.json"]

    def test_save_state_cleans_up_on_fchmod_error(self, tmp_path: Path, monkeypatch):
        state_file = tmp_path / "alerted.json"
        monkeypatch.setattr(sw, "STATE", state_file)
        closed_fds: list[int] = []
        real_close = os.close

        def tracking_close(fd: int) -> None:
            closed_fds.append(fd)
            real_close(fd)

        monkeypatch.setattr(sw.os, "fchmod", mock.Mock(side_effect=OSError("chmod failed")))
        monkeypatch.setattr(sw.os, "close", tracking_close)

        with pytest.raises(OSError, match="chmod failed"):
            sw.save_state({"s": {"idle_min": 55.0}})

        assert len(closed_fds) == 1
        assert list(tmp_path.iterdir()) == []

    def test_save_state_cleans_up_on_fdopen_error(self, tmp_path: Path, monkeypatch):
        state_file = tmp_path / "alerted.json"
        monkeypatch.setattr(sw, "STATE", state_file)
        closed_fds: list[int] = []
        real_close = os.close

        def tracking_close(fd: int) -> None:
            closed_fds.append(fd)
            real_close(fd)

        monkeypatch.setattr(sw.os, "fdopen", mock.Mock(side_effect=OSError("fdopen failed")))
        monkeypatch.setattr(sw.os, "close", tracking_close)

        with pytest.raises(OSError, match="fdopen failed"):
            sw.save_state({"s": {"idle_min": 55.0}})

        assert len(closed_fds) == 1
        assert list(tmp_path.iterdir()) == []

    def test_save_state_cleans_up_on_replace_error(self, tmp_path: Path, monkeypatch):
        state_file = tmp_path / "alerted.json"
        state_file.write_text('{"keep": {"idle_min": 51}}', encoding="utf-8")
        monkeypatch.setattr(sw, "STATE", state_file)
        monkeypatch.setattr(sw.os, "replace", mock.Mock(side_effect=OSError("replace failed")))

        with pytest.raises(OSError, match="replace failed"):
            sw.save_state({"new": {"idle_min": 55.0}})

        assert json.loads(state_file.read_text(encoding="utf-8")) == {"keep": {"idle_min": 51}}
        assert [p.name for p in tmp_path.iterdir()] == ["alerted.json"]


class TestScanAndSanitize:
    def test_scan_missing_projects_or_file_returns_empty(self, tmp_path: Path, monkeypatch):
        monkeypatch.setattr(sw, "PROJECTS", tmp_path / "missing")
        assert sw.scan() == []

        not_dir = tmp_path / "file"
        not_dir.write_text("x", encoding="utf-8")
        monkeypatch.setattr(sw, "PROJECTS", not_dir)
        assert sw.scan() == []

    def test_scan_guards_is_dir_and_glob_oserror(self, tmp_path: Path, monkeypatch):
        class BrokenPath:
            def is_dir(self):
                raise OSError("boom")

            def glob(self, pattern):
                raise OSError("glob boom")

        monkeypatch.setattr(sw, "PROJECTS", BrokenPath())
        assert sw.scan() == []

        class BrokenGlobPath:
            def is_dir(self):
                return True

            def glob(self, pattern):
                raise OSError("glob boom")

        monkeypatch.setattr(sw, "PROJECTS", BrokenGlobPath())
        assert sw.scan() == []

    def test_scan_clamps_future_mtime_and_filters_stale(self, tmp_path: Path, monkeypatch):
        projects = tmp_path / "projects"
        now = 1_700_000_000.0
        monkeypatch.setattr(sw, "PROJECTS", projects)
        monkeypatch.setattr(sw.time, "time", lambda: now)

        _write_session(projects, "proj-future", "s-future", [_usage_line(60_000)], now + 300)
        _write_session(projects, "proj-stale", "s-stale", [_usage_line(60_000)], now - 25 * 3600)

        results = sw.scan()
        assert len(results) == 1
        assert results[0]["session_id"] == "s-future"
        assert results[0]["idle_min"] == 0.0
        assert results[0]["expires_in_min"] == 60.0

    def test_clean_field_strips_ansi_and_replaces_controls_and_surrogates(self):
        dirty = (
            "\x1b[31;1mred\x1b[0m"
            "\x9b32mgreen\x9b0m"
            "\x00\t\r\n\x1b\x7f\x85\x90\u2028\u2029\ud83d\udc00café"
        )
        cleaned = sw._clean_field(dirty)
        assert cleaned == "redgreen" + ("?" * 12) + "café"


class TestFlowsAndMain:
    def test_check_alert_suppress_reset_and_filters(self, tmp_path: Path, monkeypatch, capsys):
        projects = tmp_path / "projects"
        state_file = tmp_path / "state" / "alerted.json"
        now = 1_700_000_000.0
        monkeypatch.setattr(sw, "PROJECTS", projects)
        monkeypatch.setattr(sw, "STATE", state_file)
        monkeypatch.setattr(sw.time, "time", lambda: now)
        monkeypatch.setattr(sw, "busy", list)

        dirty_proj = os.fsdecode(b"\x1b[31mproj\nname\xe2\x80\xa8\x80")
        _write_session(projects, dirty_proj, "sess-at-risk", [_usage_line(80_000)], now - 55 * 60)
        _write_session(projects, "small-ctx", "sess-small", [_usage_line(10_000)], now - 55 * 60)
        _write_session(projects, "too-fresh", "sess-fresh", [_usage_line(80_000)], now - 20 * 60)
        _write_session(projects, "too-old", "sess-old", [_usage_line(80_000)], now - 90 * 60)

        rc = sw.main(["check"])
        assert rc == 10
        out = capsys.readouterr().out
        assert "SESSIONS ABOUT TO LOSE THEIR PROMPT CACHE" in out
        assert "proj?name??" in out
        assert "\x1b[" not in out
        assert "\u2028" not in out
        assert "\udc80" not in out
        assert "small-ctx" not in out
        assert stat.S_IMODE(state_file.stat().st_mode) == 0o600

        # Same idle window -> suppressed.
        assert sw.main(["check"]) == 0
        assert capsys.readouterr().out == ""

        # Session gets reused and then goes idle again (lower idle_min than 55m) -> alerts again.
        p = next(projects.glob("*/sess-at-risk.jsonl"))
        os.utime(p, (now - 52 * 60, now - 52 * 60))
        assert sw.main(["check"]) == 10
        assert "proj?name??" in capsys.readouterr().out

    def test_check_busy_suppression_and_json_mode(self, tmp_path: Path, monkeypatch, capsys):
        projects = tmp_path / "projects"
        state_file = tmp_path / "state" / "alerted.json"
        now = 1_700_000_000.0
        monkeypatch.setattr(sw, "PROJECTS", projects)
        monkeypatch.setattr(sw, "STATE", state_file)
        monkeypatch.setattr(sw.time, "time", lambda: now)
        monkeypatch.setattr(sw, "busy", lambda: ["yt-dlp"])

        _write_session(projects, "proj-a", "sess-1", [_usage_line(75_000)], now - 55 * 60)

        assert sw.main(["check"]) == 0
        out = capsys.readouterr().out
        assert "1 session(s) near cache expiry" in out
        assert "yt-dlp" in out

        # Reset state so JSON mode reports at_risk while still busy (exit 0).
        state_file.unlink()
        assert sw.main(["check", "--json"]) == 0
        data = json.loads(capsys.readouterr().out)
        assert len(data["at_risk"]) == 1
        assert data["busy"] == ["yt-dlp"]

        # Not busy -> JSON mode exits 10.
        state_file.unlink()
        monkeypatch.setattr(sw, "busy", list)
        assert sw.main(["check", "--json"]) == 10
        data = json.loads(capsys.readouterr().out)
        assert len(data["at_risk"]) == 1
        assert data["busy"] == []

    def test_list_sanitizes_session_id_and_project(self, tmp_path: Path, monkeypatch, capsys):
        monkeypatch.setattr(
            sw,
            "scan",
            lambda: [
                {
                    "session_id": "\x1b[33mabc\ndef\x7f123456",
                    "project": "\x9b31mmy\rproj\u2029\udc00",
                    "idle_min": 12.5,
                    "context_tokens": 64_000,
                    "size_mb": 1.2,
                    "expires_in_min": 47.5,
                },
                {
                    "session_id": "unknown-ctx",
                    "project": "empty-proj",
                    "idle_min": 20.0,
                    "context_tokens": None,
                    "size_mb": 0.0,
                    "expires_in_min": 40.0,
                },
            ],
        )
        assert sw.main(["list"]) == 0
        out = capsys.readouterr().out
        assert "abc?def?1234" in out
        assert "my?proj??" in out
        assert "64k" in out
        assert "?" in out
        assert "\x1b[" not in out
        assert "\x9b" not in out
        assert "\u2029" not in out
        assert "\udc00" not in out

    def test_main_handles_oserror_and_keyboard_interrupt(self, monkeypatch, capsys):
        monkeypatch.setattr(sw, "check", mock.Mock(side_effect=OSError("disk full")))
        assert sw.main(["check"]) == 1
        err = capsys.readouterr().err
        assert "session_watch: disk full" in err

        monkeypatch.setattr(sw, "scan", mock.Mock(side_effect=OSError("perm denied")))
        assert sw.main(["list"]) == 1
        assert "session_watch: perm denied" in capsys.readouterr().err

        monkeypatch.setattr(sw, "check", mock.Mock(side_effect=KeyboardInterrupt))
        assert sw.main(["check"]) == 130

        monkeypatch.setattr(sw, "scan", mock.Mock(side_effect=KeyboardInterrupt))
        assert sw.main(["list"]) == 130

    def test_entrypoint_handles_oserror_and_keyboard_interrupt(self, monkeypatch, capsys):
        monkeypatch.setattr(sys, "argv", [str(SCRIPT), "check"])
        with (
            mock.patch("argparse.ArgumentParser.parse_args", side_effect=OSError("bad pipe")),
            pytest.raises(SystemExit) as exc_info,
        ):
            runpy.run_path(str(SCRIPT), run_name="__main__")
        assert exc_info.value.code == 1
        assert "session_watch: bad pipe" in capsys.readouterr().err

        with (
            mock.patch("argparse.ArgumentParser.parse_args", side_effect=KeyboardInterrupt),
            pytest.raises(SystemExit) as exc_info,
        ):
            runpy.run_path(str(SCRIPT), run_name="__main__")
        assert exc_info.value.code == 130
