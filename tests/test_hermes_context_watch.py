from __future__ import annotations

import importlib.util
import json
import math
import os
import runpy
import sqlite3
import stat
import sys
import time
from pathlib import Path
from typing import Any

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "bin" / "hermes_context_watch.py"


def _load_module():
    spec = importlib.util.spec_from_file_location("hermes_context_watch", SCRIPT)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture
def mod(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    module = _load_module()
    monkeypatch.setattr(module, "DB", tmp_path / "state.db")
    monkeypatch.setattr(module, "STATE", tmp_path / "state" / "alerted.json")
    return module


def _create_db(
    db_path: Path,
    sessions: list[tuple[Any, Any, Any, Any]],
    messages: list[tuple[Any, str, str, str, int, int]],
) -> None:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(db_path)
    try:
        con.execute(
            "CREATE TABLE sessions (id, source, title, last_activity_at REAL)"
        )
        con.execute(
            "CREATE TABLE messages ("
            "session_id, content, tool_calls, reasoning, active INTEGER, compacted INTEGER"
            ")"
        )
        con.executemany("INSERT INTO sessions VALUES (?, ?, ?, ?)", sessions)
        con.executemany("INSERT INTO messages VALUES (?, ?, ?, ?, ?, ?)", messages)
        con.commit()
    finally:
        con.close()


def _chars_for_tokens(total_tokens: int, overhead: int) -> int:
    return max(0, (total_tokens - overhead) * 4)


def _assert_no_bad_chars(text: str) -> None:
    for ch in text:
        code = ord(ch)
        assert not (0x00 <= code <= 0x1F), f"C0 control U+{code:04X} in {text!r}"
        assert code != 0x7F, f"DEL in {text!r}"
        assert not (0x80 <= code <= 0x9F), f"C1 control U+{code:04X} in {text!r}"
        assert ch not in ("\u2028", "\u2029"), f"separator U+{code:04X} in {text!r}"
        assert not (0xD800 <= code <= 0xDFFF), f"surrogate U+{code:04X} in {text!r}"
    text.encode("utf-8")


@pytest.mark.parametrize("dirname", ["dir?q=1", "dir#frag", "dir%20pct", "dir?a#b%25c space"])
def test_scan_handles_special_uri_chars_in_db_path(
    mod: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, dirname: str
) -> None:
    db_path = tmp_path / dirname / "state.db"
    now = time.time()
    content = "x" * _chars_for_tokens(90_000, mod.OVERHEAD_TOKENS)
    _create_db(
        db_path,
        [("sess-123456", "telegram", "URI test", now - 600)],
        [("sess-123456", content, "", "", 1, 0)],
    )
    monkeypatch.setattr(mod, "DB", db_path)

    rows = mod.scan()
    assert len(rows) == 1
    assert rows[0]["id"] == "sess-123456"
    assert rows[0]["source"] == "telegram"
    assert rows[0]["title"] == "URI test"
    assert rows[0]["tokens"] == 90_000
    assert 0.0 <= rows[0]["idle_h"] < 1.0


def test_scan_missing_db_returns_empty(mod: Any) -> None:
    assert mod.scan() == []


def test_scan_filters_cron_inactive_compacted_and_sorts(mod: Any) -> None:
    now = time.time()
    small = "a" * _chars_for_tokens(50_000, mod.OVERHEAD_TOKENS)
    large = "b" * _chars_for_tokens(160_000, mod.OVERHEAD_TOKENS)
    _create_db(
        mod.DB,
        [
            ("s-small", "cli", "Small", now - 300),
            ("s-large", "telegram", "", now - 300),
            ("s-cron", "cron", "Cron job", now - 300),
            ("s-old", "cli", "Old", now - (mod.LOOKBACK_H + 2) * 3600),
        ],
        [
            ("s-small", small, "", "", 1, 0),
            ("s-small", "x" * 400_000, "", "", 0, 0),
            ("s-small", "x" * 400_000, "", "", 1, 1),
            ("s-large", large, "", "", 1, 0),
            ("s-cron", large, "", "", 1, 0),
            ("s-old", large, "", "", 1, 0),
        ],
    )

    rows = mod.scan()
    assert [r["id"] for r in rows] == ["s-large", "s-small"]
    assert rows[0]["title"] == "(untitled)"
    assert rows[0]["tokens"] == 160_000
    assert rows[1]["tokens"] == 50_000


def test_scan_guards_malformed_sqlite_column_types(mod: Any) -> None:
    now = time.time()
    _create_db(
        mod.DB,
        [
            (12345678, b"tg\xff", b"title\xff", "not-a-time"),
            (b"blob\xffid", 99, 42, now + 7200),
            (None, "", None, None),
        ],
        [
            (12345678, "a" * 400, "", "", 1, 0),
            (b"blob\xffid", "b" * 400, "", "", 1, 0),
        ],
    )
    # Include a row with NULL session id via direct insert to verify string coercion.
    con = sqlite3.connect(mod.DB)
    try:
        con.execute("INSERT INTO messages VALUES (NULL, 'c', '', '', 1, 0)")
        con.commit()
    finally:
        con.close()

    rows = mod.scan()
    assert all(isinstance(r["id"], str) for r in rows)
    assert all(isinstance(r["source"], str) and r["source"] for r in rows)
    assert all(isinstance(r["title"], str) and r["title"] for r in rows)
    assert all(math.isfinite(r["idle_h"]) and r["idle_h"] >= 0.0 for r in rows)
    assert all(r["tokens"] >= mod.OVERHEAD_TOKENS for r in rows)

    by_id = {r["id"]: r for r in rows}
    assert by_id["12345678"]["source"] == "tg\ufffd"
    assert by_id["12345678"]["title"] == "title\ufffd"
    assert by_id["12345678"]["idle_h"] < 0.1
    assert by_id["blob\ufffdid"]["source"] == "99"
    assert by_id["blob\ufffdid"]["title"] == "42"
    assert by_id["blob\ufffdid"]["idle_h"] == 0.0


def test_scan_guards_bool_nonfinite_overflow_and_closes_connection(
    mod: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    mod.DB.parent.mkdir(parents=True, exist_ok=True)
    mod.DB.write_bytes(b"")
    now = 1_800_000_000.0
    monkeypatch.setattr(mod.time, "time", lambda: now)

    fake_rows = [
        ("s-bool", "cli", "bool", True, True),
        ("s-false", "cli", "false", False, False),
        ("s-nan", "cli", "nan", float("nan"), float("nan")),
        ("s-inf", "cli", "inf", float("inf"), float("inf")),
        ("s-ninf", "cli", "ninf", float("-inf"), float("-inf")),
        ("s-overflow", "cli", "ovf", 10**400, -50),
        ("s-str", "cli", "str", "1799999000", "9000"),
        ("s-future", "cli", "future", now + 3600, -0.5),
        ("s-valid", "cli", "valid", now - 7200, 1234.9),
    ]
    closed = []

    class FakeCursor:
        def fetchall(self):
            return fake_rows

    class FakeConn:
        def execute(self, *_args):
            return FakeCursor()

        def close(self):
            closed.append(True)

    monkeypatch.setattr(mod.sqlite3, "connect", lambda *_a, **_kw: FakeConn())
    rows = mod.scan()
    assert closed == [True]
    by_id = {r["id"]: r for r in rows}

    for sid in ("s-bool", "s-false", "s-nan", "s-inf", "s-ninf", "s-overflow", "s-str", "s-future"):
        assert by_id[sid]["idle_h"] == 0.0
        assert by_id[sid]["tokens"] == mod.OVERHEAD_TOKENS

    assert by_id["s-valid"]["idle_h"] == pytest.approx(2.0)
    assert by_id["s-valid"]["tokens"] == mod.OVERHEAD_TOKENS + 1234


def test_scan_closes_connection_on_execute_error(
    mod: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    mod.DB.parent.mkdir(parents=True, exist_ok=True)
    mod.DB.write_bytes(b"")
    closed = []

    class FailingConn:
        def execute(self, *_args):
            raise sqlite3.OperationalError("boom")

        def close(self):
            closed.append(True)

    monkeypatch.setattr(mod.sqlite3, "connect", lambda *_a, **_kw: FailingConn())
    with pytest.raises(sqlite3.OperationalError):
        mod.scan()
    assert closed == [True]


@pytest.mark.parametrize(
    "payload",
    [
        "[1, 2, 3]",
        '"not-a-dict"',
        "true",
        "false",
        "123",
        "null",
        "{bad json",
    ],
)
def test_load_state_rejects_malformed_json_shapes(mod: Any, payload: str) -> None:
    mod.STATE.parent.mkdir(parents=True, exist_ok=True)
    mod.STATE.write_text(payload, encoding="utf-8")
    assert mod.load_state() == {}


def test_load_state_filters_invalid_keys_and_values(
    mod: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    mod.STATE.parent.mkdir(parents=True, exist_ok=True)
    mod.STATE.write_text("{}", encoding="utf-8")
    monkeypatch.setattr(
        mod.json,
        "loads",
        lambda _s: {
            "ok0": 0,
            "ok1": 1,
            "ok2": 2,
            "bool_t": True,
            "bool_f": False,
            "neg": -1,
            "flt": 1.0,
            "str_num": "1",
            "none": None,
            "lst": [1],
            "dct": {"a": 1},
            123: 1,
        },
    )
    assert mod.load_state() == {"ok0": 0, "ok1": 1, "ok2": 2}


def test_load_state_handles_invalid_utf8(mod: Any) -> None:
    mod.STATE.parent.mkdir(parents=True, exist_ok=True)
    mod.STATE.write_bytes(b"\xff\xfe{not utf8")
    assert mod.load_state() == {}

    mod.STATE.write_bytes(b'{"k\xff": 2, "bad": true}')
    assert mod.load_state() == {"k\ufffd": 2}


def test_load_state_handles_recursion_error(
    mod: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    mod.STATE.parent.mkdir(parents=True, exist_ok=True)
    mod.STATE.write_text("{}", encoding="utf-8")

    def boom(_text: str):
        raise RecursionError("too deep")

    monkeypatch.setattr(mod.json, "loads", boom)
    assert mod.load_state() == {}


def test_load_state_handles_oserror_when_state_is_directory(mod: Any) -> None:
    mod.STATE.mkdir(parents=True, exist_ok=True)
    assert mod.load_state() == {}


def test_save_state_atomic_ascii_and_0600_mode(mod: Any) -> None:
    mod.STATE.parent.mkdir(parents=True, exist_ok=True)
    mod.STATE.write_text('{"old": 1}', encoding="utf-8")
    os.chmod(mod.STATE, 0o644)

    data = {"sess-1": 2, "caf\u00e9": 1, "surr\ud800": 3}
    mod.save_state(data)

    raw_bytes = mod.STATE.read_bytes()
    raw_text = raw_bytes.decode("ascii")
    assert json.loads(raw_text) == data
    assert stat.S_IMODE(mod.STATE.stat().st_mode) == 0o600
    assert list(mod.STATE.parent.iterdir()) == [mod.STATE]


def test_save_state_closes_fd_and_unlinks_tmp_on_fdopen_failure(
    mod: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    mod.STATE.parent.mkdir(parents=True, exist_ok=True)
    mod.STATE.write_text('{"keep": 1}', encoding="utf-8")

    closed_fds: list[int] = []
    real_close = os.close

    def track_close(fd: int) -> None:
        closed_fds.append(fd)
        real_close(fd)

    def fail_fdopen(*_args, **_kwargs):
        raise OSError("fdopen failed")

    monkeypatch.setattr(mod.os, "fdopen", fail_fdopen)
    monkeypatch.setattr(mod.os, "close", track_close)

    with pytest.raises(OSError, match="fdopen failed"):
        mod.save_state({"new": 2})

    assert len(closed_fds) == 1
    assert mod.STATE.read_text(encoding="utf-8") == '{"keep": 1}'
    assert list(mod.STATE.parent.iterdir()) == [mod.STATE]


def test_save_state_unlinks_tmp_on_replace_failure(
    mod: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    mod.STATE.parent.mkdir(parents=True, exist_ok=True)
    mod.STATE.write_text('{"keep": 1}', encoding="utf-8")

    def fail_replace(_src, _dst):
        raise OSError("replace failed")

    monkeypatch.setattr(mod.os, "replace", fail_replace)

    with pytest.raises(OSError, match="replace failed"):
        mod.save_state({"new": 2})

    assert mod.STATE.read_text(encoding="utf-8") == '{"keep": 1}'
    assert list(mod.STATE.parent.iterdir()) == [mod.STATE]


def test_save_state_unlinks_tmp_on_write_failure(
    mod: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    mod.STATE.parent.mkdir(parents=True, exist_ok=True)
    mod.STATE.write_text('{"keep": 1}', encoding="utf-8")

    real_fdopen = os.fdopen

    class FailingWriter:
        def __init__(self, real_file):
            self._real = real_file

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, tb):
            self._real.close()
            return False

        def write(self, _data: str):
            raise OSError("disk full")

        def flush(self):
            pass

    monkeypatch.setattr(
        mod.os, "fdopen", lambda *a, **kw: FailingWriter(real_fdopen(*a, **kw))
    )

    with pytest.raises(OSError, match="disk full"):
        mod.save_state({"new": 2})

    assert mod.STATE.read_text(encoding="utf-8") == '{"keep": 1}'
    assert list(mod.STATE.parent.iterdir()) == [mod.STATE]


@pytest.mark.parametrize("lvl", [1, 2, 3])
def test_message_sanitizes_title_source_and_id(mod: Any, lvl: int) -> None:
    dirty = {
        "id": "ab\x1b[31mcd\n\r\t\x7f\x85\x9b31mef\u2028\u2029\ud800",
        "source": "tg\x00\x07\x1b[32m\nspoof\x9f\udfff",
        "title": "\x1b[31mFAKE\x1b[0m\nLine2\r\n\x00\x7f\x80\x85\x9b33mX\u2028Y\u2029Z\ud800\udc00",
        "idle_h": 15.0 if lvl == 3 else 1.0,
        "tokens": 160_000,
    }
    out = mod.message(dirty, lvl)
    _assert_no_bad_chars(out.replace("\n", ""))
    lines = out.splitlines()
    assert len(lines) == 2
    assert "[31m" not in lines[0]
    assert "[32m" not in lines[0]
    assert "[33m" not in lines[0]
    assert "[0m" not in lines[0]
    assert "\u2028" not in out
    assert "\u2029" not in out


def test_list_sanitizes_output_and_handles_all_control_fields(
    mod: Any, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    rows = [
        {
            "id": "id\x1b[31m\n123456\x00",
            "source": "\x1b[31m\n\x7f\x85\u2028\ud800",
            "title": "\x1b[2J\x00\n\r\t\x7f\x9f\u2029\udfff",
            "idle_h": 2.0,
            "tokens": 95_000,
        },
        {
            "id": "sess-999999",
            "source": "cli\nSPOOF",
            "title": "hello\x1b[31m\nworld\u2028end\ud800",
            "idle_h": 0.5,
            "tokens": 30_000,
        },
    ]
    monkeypatch.setattr(mod, "scan", lambda: rows)

    assert mod.main(["list"]) == 0
    captured = capsys.readouterr()
    assert captured.err == ""
    lines = captured.out.splitlines()
    assert len(lines) == 2
    for line in lines:
        _assert_no_bad_chars(line)
    assert "unknown" in lines[0]
    assert "(untitled)" in lines[0]
    assert "123456" in lines[0]
    assert "[31m" not in lines[1]
    assert "cli SPOOF" in lines[1]


def test_check_and_rearm_and_escalation_and_aging_out(
    mod: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    current: list[dict[str, Any]] = []
    monkeypatch.setattr(mod, "scan", lambda: list(current))

    # Level 1 triggers once.
    current[:] = [
        {"id": "s-1", "source": "telegram", "title": "Chat", "idle_h": 1.0, "tokens": 90_000},
        {"id": "s-stale", "source": "cli", "title": "Old", "idle_h": 15.0, "tokens": 50_000},
    ]
    msgs = mod.check()
    assert len(msgs) == 2
    assert mod.load_state() == {"s-1": 1, "s-stale": 3}

    # Silent on repeat.
    assert mod.check() == []

    # Escalation from level 1 to level 2 alerts again.
    current[0] = {"id": "s-1", "source": "telegram", "title": "Chat", "idle_h": 1.0, "tokens": 160_000}
    msgs = mod.check()
    assert len(msgs) == 1
    assert "heavy" in msgs[0]
    assert mod.load_state() == {"s-1": 2, "s-stale": 3}

    # Shrinking to level 0 re-arms; s-stale aging out is pruned.
    current[:] = [
        {"id": "s-1", "source": "telegram", "title": "Chat", "idle_h": 1.0, "tokens": 30_000},
    ]
    assert mod.check() == []
    assert mod.load_state() == {}

    # Crossing level 1 again fires because it re-armed.
    current[:] = [
        {"id": "s-1", "source": "telegram", "title": "Chat", "idle_h": 1.0, "tokens": 85_000},
    ]
    msgs = mod.check()
    assert len(msgs) == 1
    assert mod.load_state() == {"s-1": 1}


def test_main_check_prints_alerts_and_silence(
    mod: Any, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        mod,
        "scan",
        lambda: [
            {"id": "s-1", "source": "telegram", "title": "One", "idle_h": 1.0, "tokens": 90_000},
            {"id": "s-2", "source": "cli", "title": "Two", "idle_h": 14.0, "tokens": 45_000},
        ],
    )
    assert mod.main(["check"]) == 0
    out = capsys.readouterr()
    assert out.err == ""
    assert "\n\n" in out.out
    assert "One (telegram, s-1)" in out.out
    assert "Two (cli, s-2)" in out.out

    assert mod.main(["check"]) == 0
    out2 = capsys.readouterr()
    assert out2.out == ""
    assert out2.err == ""


@pytest.mark.parametrize(
    "exc",
    [
        sqlite3.OperationalError("secret_path_detail"),
        OSError("permission_denied_secret_detail"),
    ],
)
def test_main_handles_sqlite_and_os_errors_safely(
    mod: Any,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
    exc: Exception,
) -> None:
    def boom():
        raise exc

    monkeypatch.setattr(mod, "scan", boom)
    rc = mod.main(["check"])
    captured = capsys.readouterr()
    assert rc == 1
    assert captured.out == ""
    assert type(exc).__name__ in captured.err
    assert "secret_detail" not in captured.err
    assert "secret_path_detail" not in captured.err


def test_main_keyboard_interrupt_returns_130(
    mod: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    def boom():
        raise KeyboardInterrupt

    monkeypatch.setattr(mod, "scan", boom)
    assert mod.main(["list"]) == 130


def test_dunder_main_keyboard_interrupt_exits_130(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def raise_interrupt(_self, _argv=None):
        raise KeyboardInterrupt

    monkeypatch.setattr("argparse.ArgumentParser.parse_args", raise_interrupt)
    with pytest.raises(SystemExit) as excinfo:
        runpy.run_path(str(SCRIPT), run_name="__main__")
    assert excinfo.value.code == 130


def test_save_state_closes_fd_and_unlinks_tmp_on_fchmod_failure(
    mod: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    mod.STATE.parent.mkdir(parents=True, exist_ok=True)
    mod.STATE.write_text('{"keep": 1}', encoding="utf-8")

    closed_fds: list[int] = []
    real_close = os.close

    def track_close(fd: int) -> None:
        closed_fds.append(fd)
        real_close(fd)

    def fail_fchmod(_fd: int, _mode: int) -> None:
        raise OSError("fchmod failed")

    monkeypatch.setattr(mod.os, "fchmod", fail_fchmod)
    monkeypatch.setattr(mod.os, "close", track_close)

    with pytest.raises(OSError, match="fchmod failed"):
        mod.save_state({"new": 2})

    assert len(closed_fds) == 1
    assert mod.STATE.read_text(encoding="utf-8") == '{"keep": 1}'
    assert list(mod.STATE.parent.iterdir()) == [mod.STATE]
