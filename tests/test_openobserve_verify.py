"""Unit tests for bin/openobserve_verify.py."""
from __future__ import annotations

import http.client
import importlib.util
import io
import json
import math
import os
import plistlib
import stat
import subprocess
import urllib.error
from pathlib import Path

import pytest

spec = importlib.util.spec_from_file_location(
    "openobserve_verify",
    Path(__file__).resolve().parents[1] / "bin" / "openobserve_verify.py",
)
assert spec is not None and spec.loader is not None
oo = importlib.util.module_from_spec(spec)
spec.loader.exec_module(oo)


def _write_plist(path: Path, payload: object) -> Path:
    path.write_bytes(plistlib.dumps(payload))
    return path


def _valid_report(
    *,
    version: str = "1.0.0",
    default_docs: int = 10,
    meta_docs: int = 5,
    config_status: int = 200,
    config_version: str | None = "1.0.0",
) -> dict:
    return {
        "ts": "2026-12-20T00:00:00+0000",
        "base_uri": "/oo",
        "checks": {
            "process_running": True,
            "binary_version": version,
            "healthz_status": 200,
            "config_status": config_status,
            "config_version": config_version,
            "unauth_streams_status": 401,
            "auth_enforced": True,
            "streams": {
                "default": {"status": 200, "rows": {"android_logs": {"type": "logs", "docs": default_docs}}},
                "_meta": {"status": 200, "rows": {"usage": {"type": "logs", "docs": meta_docs}}},
            },
            "search": {
                "default/android_logs": {"status": 200, "hits": 1},
                "default/soft_health": {"status": 200, "hits": 1},
                "_meta/usage": {"status": 200, "hits": 1},
            },
            "prometheus_query": {"status": 200, "ok": True},
            "ingest_status": 200,
            "ingest_roundtrip_hits": 1,
            "disk": {
                "db": True,
                "stream": True,
                "wal": True,
                "remote_stream_wal": False,
                "mmdb": True,
            },
            "pending_wal_files": 0,
            "sqlite_wal_bytes": 0,
            "vector_running": True,
        },
    }


def _make_data_tree(root: Path) -> Path:
    for d in ("db", "stream", "wal", "mmdb"):
        (root / d).mkdir(parents=True, exist_ok=True)
    return root


class _FakeResponse:
    def __init__(self, status: int, body: bytes) -> None:
        self.status = status
        self._body = body
        self.read_limits: list[int | None] = []

    def __enter__(self):
        return self

    def __exit__(self, *args: object) -> None:
        return None

    def read(self, n: int | None = None) -> bytes:
        self.read_limits.append(n)
        return self._body if n is None else self._body[:n]


class _FakeHTTPError(urllib.error.HTTPError):
    def __init__(self, code: int, body: bytes = b"", *, read_exc: Exception | None = None) -> None:
        super().__init__("http://127.0.0.1:5080/test", code, "err", {}, io.BytesIO(body))
        self._read_exc = read_exc
        self.closed = False
        self.read_limits: list[int | None] = []

    def read(self, amt: int | None = None) -> bytes:
        self.read_limits.append(amt)
        if self._read_exc is not None:
            raise self._read_exc
        return self.fp.read(amt)

    def close(self) -> None:
        self.closed = True
        super().close()


# --- creds() ---


def test_creds_valid_plist(monkeypatch, tmp_path):
    plist = _write_plist(
        tmp_path / "oo.plist",
        {
            "EnvironmentVariables": {
                "ZO_ROOT_USER_EMAIL": "admin@example.com",
                "ZO_ROOT_USER_PASSWORD": "example-value-123",
                "ZO_BASE_URI": "/oo",
            }
        },
    )
    monkeypatch.setattr(oo, "PLIST", plist)
    assert oo.creds() == ("admin@example.com", "example-value-123", "/oo")


def test_creds_valid_default_base_uri(monkeypatch, tmp_path):
    plist = _write_plist(
        tmp_path / "oo.plist",
        {
            "EnvironmentVariables": {
                "ZO_ROOT_USER_EMAIL": "admin@example.com",
                "ZO_ROOT_USER_PASSWORD": "example-value-123",
            }
        },
    )
    monkeypatch.setattr(oo, "PLIST", plist)
    assert oo.creds() == ("admin@example.com", "example-value-123", "")


def test_creds_missing_or_corrupt_plist(monkeypatch, tmp_path):
    monkeypatch.setattr(oo, "PLIST", tmp_path / "missing.plist")
    with pytest.raises(RuntimeError, match="failed to load credentials plist"):
        oo.creds()

    bad = tmp_path / "corrupt.plist"
    bad.write_bytes(b"not a plist super-sensitive-marker")
    monkeypatch.setattr(oo, "PLIST", bad)
    with pytest.raises(RuntimeError) as exc:
        oo.creds()
    assert "super-sensitive-marker" not in str(exc.value)


@pytest.mark.parametrize(
    "payload",
    [
        b"<plist><dict><key>a</key>",
        b"<plist><dict><key>a</key><string>super-sensitive-marker",
    ],
)
def test_creds_malformed_xml_plist(monkeypatch, tmp_path, capsys, payload):
    bad_xml = tmp_path / "truncated.plist"
    bad_xml.write_bytes(payload)
    monkeypatch.setattr(oo, "PLIST", bad_xml)
    with pytest.raises(RuntimeError, match="ExpatError") as exc:
        oo.creds()
    msg = str(exc.value)
    assert "failed to load credentials plist" in msg
    assert "<plist>" not in msg
    assert "super-sensitive-marker" not in msg

    assert oo.main([]) == 2
    err = capsys.readouterr().err
    assert "collection failed" in err
    assert "ExpatError" in err
    assert "<plist>" not in err
    assert "super-sensitive-marker" not in err


def test_creds_non_dict_root_or_env(monkeypatch, tmp_path):
    plist = _write_plist(tmp_path / "list.plist", ["not", "a", "dict"])
    monkeypatch.setattr(oo, "PLIST", plist)
    with pytest.raises(RuntimeError, match="root must be a dict"):
        oo.creds()

    plist2 = _write_plist(tmp_path / "missing-env.plist", {})
    monkeypatch.setattr(oo, "PLIST", plist2)
    with pytest.raises(RuntimeError, match="EnvironmentVariables"):
        oo.creds()

    plist3 = _write_plist(tmp_path / "bad-env.plist", {"EnvironmentVariables": "nope"})
    monkeypatch.setattr(oo, "PLIST", plist3)
    with pytest.raises(RuntimeError, match="EnvironmentVariables"):
        oo.creds()


@pytest.mark.parametrize(
    ("env", "match"),
    [
        ({"ZO_ROOT_USER_EMAIL": "", "ZO_ROOT_USER_PASSWORD": "pw-value"}, "ZO_ROOT_USER_EMAIL"),
        ({"ZO_ROOT_USER_EMAIL": "a\nb", "ZO_ROOT_USER_PASSWORD": "pw-value"}, "ZO_ROOT_USER_EMAIL"),
        ({"ZO_ROOT_USER_EMAIL": "a@b", "ZO_ROOT_USER_PASSWORD": ""}, "ZO_ROOT_USER_PASSWORD"),
        ({"ZO_ROOT_USER_EMAIL": "a@b", "ZO_ROOT_USER_PASSWORD": "pw\x7fvalue"}, "ZO_ROOT_USER_PASSWORD"),
        ({"ZO_ROOT_USER_EMAIL": "a@b", "ZO_ROOT_USER_PASSWORD": 123}, "ZO_ROOT_USER_PASSWORD"),
        (
            {
                "ZO_ROOT_USER_EMAIL": "a@b",
                "ZO_ROOT_USER_PASSWORD": "pw-value-unique",
                "ZO_BASE_URI": "oo",
            },
            "ZO_BASE_URI",
        ),
        (
            {
                "ZO_ROOT_USER_EMAIL": "a@b",
                "ZO_ROOT_USER_PASSWORD": "pw-value-unique",
                "ZO_BASE_URI": "/oo\r\n",
            },
            "ZO_BASE_URI",
        ),
        (
            {
                "ZO_ROOT_USER_EMAIL": "a@b",
                "ZO_ROOT_USER_PASSWORD": "pw-value-unique",
                "ZO_BASE_URI": 42,
            },
            "ZO_BASE_URI",
        ),
    ],
)
def test_creds_invalid_fields_never_echo_password(monkeypatch, tmp_path, env, match):
    plist = _write_plist(tmp_path / "bad.plist", {"EnvironmentVariables": env})
    monkeypatch.setattr(oo, "PLIST", plist)
    with pytest.raises(RuntimeError, match=match) as exc:
        oo.creds()
    pw = env.get("ZO_ROOT_USER_PASSWORD")
    if isinstance(pw, str) and pw:
        assert pw not in str(exc.value)


# --- req() ---


@pytest.mark.parametrize(
    ("raw_timeout", "expected"),
    [
        (True, oo._DEFAULT_HTTP_TIMEOUT),
        (False, oo._DEFAULT_HTTP_TIMEOUT),
        (math.nan, oo._DEFAULT_HTTP_TIMEOUT),
        (math.inf, oo._DEFAULT_HTTP_TIMEOUT),
        (-math.inf, oo._DEFAULT_HTTP_TIMEOUT),
        (0, oo._DEFAULT_HTTP_TIMEOUT),
        (-5, oo._DEFAULT_HTTP_TIMEOUT),
        ("10", oo._DEFAULT_HTTP_TIMEOUT),
        (None, oo._DEFAULT_HTTP_TIMEOUT),
        (10**400, oo._DEFAULT_HTTP_TIMEOUT),
        (9999, oo._MAX_HTTP_TIMEOUT),
        (12.5, 12.5),
    ],
)
def test_req_timeout_clamping(monkeypatch, raw_timeout, expected):
    seen_timeouts: list[float] = []

    def fake_urlopen(request, timeout=None):
        seen_timeouts.append(timeout)
        return _FakeResponse(200, b"ok")

    monkeypatch.setattr(oo.urllib.request, "urlopen", fake_urlopen)
    st, body = oo.req("/healthz", "a@b", "pw", timeout=raw_timeout)
    assert (st, body) == (200, "ok")
    assert seen_timeouts == [expected]


@pytest.mark.parametrize(
    ("path", "email", "pw"),
    [
        ("healthz", "a@b", "pw"),
        ("/healthz\r\nX-Test: 1", "a@b", "pw"),
        ("/healthz\x00", "a@b", "pw"),
        (123, "a@b", "pw"),
        ("/healthz", "a\nb", "pw"),
        ("/healthz", "a@b", "p\rw"),
        ("/healthz", "a@b", "p\x7fw"),
        ("/healthz", None, "pw"),
        ("/healthz", "a@b", None),
    ],
)
def test_req_rejects_invalid_params(monkeypatch, path, email, pw):
    called = False

    def fail_urlopen(*args, **kwargs):
        nonlocal called
        called = True
        raise AssertionError("urlopen must not be called")

    monkeypatch.setattr(oo.urllib.request, "urlopen", fail_urlopen)
    st, msg = oo.req(path, email, pw)
    assert st == 0
    assert msg == "ValueError: invalid request parameters"
    assert not called


def test_req_bounds_response_read(monkeypatch):
    fake = _FakeResponse(200, b"hello")
    monkeypatch.setattr(oo.urllib.request, "urlopen", lambda r, timeout=None: fake)
    st, body = oo.req("/healthz", "a@b", "pw")
    assert (st, body) == (200, "hello")
    assert fake.read_limits == [oo._MAX_RESPONSE_BYTES]


def test_req_http_error_closed_and_bounded(monkeypatch):
    err = _FakeHTTPError(503, b"service unavailable")
    monkeypatch.setattr(oo.urllib.request, "urlopen", lambda r, timeout=None: (_ for _ in ()).throw(err))
    st, body = oo.req("/healthz", "a@b", "pw")
    assert (st, body) == (503, "service unavailable")
    assert err.read_limits == [oo._MAX_RESPONSE_BYTES]
    assert err.closed


def test_req_http_error_read_oserror(monkeypatch):
    err = _FakeHTTPError(502, read_exc=OSError("reset"))
    monkeypatch.setattr(oo.urllib.request, "urlopen", lambda r, timeout=None: (_ for _ in ()).throw(err))
    st, body = oo.req("/healthz", "a@b", "pw")
    assert (st, body) == (502, "")
    assert err.closed


def test_req_url_error_and_redaction(monkeypatch):
    def raise_url(*args, **kwargs):
        raise urllib.error.URLError("connection refused")

    monkeypatch.setattr(oo.urllib.request, "urlopen", raise_url)
    st, msg = oo.req("/healthz", "a@b", "pw-token")
    assert st == 0
    assert msg.startswith("URLError:")

    def raise_http(*args, **kwargs):
        raise http.client.HTTPException("bad pw-token header")

    monkeypatch.setattr(oo.urllib.request, "urlopen", raise_http)
    st2, msg2 = oo.req("/healthz", "a@b", "pw-token")
    assert st2 == 0
    assert "pw-token" not in msg2
    assert "[redacted]" in msg2


# --- collect() ---


def _stub_collect_env(monkeypatch, tmp_path: Path, req_fn, cmd_fn=None) -> Path:
    data_dir = _make_data_tree(tmp_path / "data")
    monkeypatch.setattr(oo, "DATA", data_dir)
    monkeypatch.setattr(oo, "creds", lambda: ("a@b", "pw", "/oo/"))
    monkeypatch.setattr(oo.time, "sleep", lambda _: None)
    monkeypatch.setattr(oo, "req", req_fn)
    if cmd_fn is None:
        cmd_fn = lambda cmd, timeout=oo._CMD_TIMEOUT: subprocess.CompletedProcess(cmd, 0, stdout="123\n", stderr="")
    monkeypatch.setattr(oo, "_run_cmd", cmd_fn)
    return data_dir


def test_collect_happy_path(monkeypatch, tmp_path):
    seen_paths: list[str] = []

    def fake_req(path, email, pw, *, data=None, auth=True, timeout=oo._DEFAULT_HTTP_TIMEOUT):
        seen_paths.append(path)
        if path == "/oo/healthz":
            return 200, "ok"
        if path == "/oo/config":
            return 200, json.dumps({"version": "1.0.0"})
        if path == "/oo/api/default/streams":
            if not auth:
                return 401, "unauth"
            return 200, json.dumps({"list": [{"name": "android_logs", "stream_type": "logs", "stats": {"doc_num": 42}}]})
        if path == "/oo/api/_meta/streams":
            return 200, json.dumps({"list": [{"name": "usage", "stream_type": "logs", "stats": {"doc_num": 7}}]})
        if path.endswith("/_search"):
            return 200, json.dumps({"hits": [{"id": 1}]})
        if "/prometheus/api/v1/query" in path:
            return 200, '{"status":"success","data":{}}'
        if path.endswith("/upgrade_probe/_json"):
            return 200, "{}"
        return 404, ""

    data_dir = _stub_collect_env(monkeypatch, tmp_path, fake_req)
    (data_dir / "wal" / "nested").mkdir(parents=True)
    (data_dir / "wal" / "nested" / "a.wal").write_bytes(b"123")
    (data_dir / "db" / "metadata.sqlite-wal").write_bytes(b"abcd")

    report = oo.collect()
    assert report["base_uri"] == "/oo/"
    assert "/oo/healthz" in seen_paths
    c = report["checks"]
    assert c["process_running"] is True
    assert c["vector_running"] is True
    assert c["config_version"] == "1.0.0"
    assert c["streams"]["default"]["rows"]["android_logs"]["docs"] == 42
    assert c["streams"]["_meta"]["rows"]["usage"]["docs"] == 7
    assert c["ingest_roundtrip_hits"] == 1
    assert c["pending_wal_files"] == 1
    assert c["sqlite_wal_bytes"] == 4
    assert oo.verdict(report) == []


def test_collect_subprocess_timeout_and_malformed_json_and_recursion_error(monkeypatch, tmp_path):
    monkeypatch.setattr(oo.subprocess, "run", lambda *a, **k: (_ for _ in ()).throw(subprocess.TimeoutExpired(a[0], 15)))
    assert oo._run_cmd(["pgrep", "-f", "/openobserve"]) is None

    monkeypatch.setattr(oo.subprocess, "run", lambda *a, **k: (_ for _ in ()).throw(FileNotFoundError("no pgrep")))
    assert oo._run_cmd(["pgrep", "-f", "/openobserve"]) is None

    def fake_req(path, email, pw, *, data=None, auth=True, timeout=oo._DEFAULT_HTTP_TIMEOUT):
        if path == "/oo/config":
            return 200, "{bad json"
        if path == "/oo/api/default/streams":
            return 200, json.dumps(
                {
                    "list": [
                        "not-a-dict",
                        {"name": 123},
                        {"name": "bool_docs", "stream_type": "logs", "stats": {"doc_num": True}},
                        {"name": "str_docs", "stream_type": "logs", "stats": {"doc_num": "9"}},
                        {"name": "bad_stats", "stream_type": "logs", "stats": "oops"},
                        {"name": "good", "stream_type": "logs", "stats": {"doc_num": 5}},
                    ]
                }
            )
        if path == "/oo/api/_meta/streams":
            return 200, json.dumps({"list": "not-a-list"})
        if path.endswith("/_search"):
            return 200, json.dumps({"hits": "not-a-list"})
        return 200, "{}"

    _stub_collect_env(monkeypatch, tmp_path, fake_req, cmd_fn=lambda *a, **k: None)
    report = oo.collect()
    c = report["checks"]
    assert c["process_running"] is False
    assert c["binary_version"] == ""
    assert c["vector_running"] is False
    assert c["config_version"] is None
    assert c["streams"]["default"]["rows"] == {
        "bool_docs": {"type": "logs", "docs": 0},
        "str_docs": {"type": "logs", "docs": 0},
        "bad_stats": {"type": "logs", "docs": 0},
        "good": {"type": "logs", "docs": 5},
    }
    assert c["streams"]["_meta"]["rows"] == {}
    assert c["search"]["default/android_logs"]["hits"] is None
    assert c["ingest_roundtrip_hits"] == 0

    def raise_recursion(_text: str):
        raise RecursionError("max recursion")

    monkeypatch.setattr(oo.json, "loads", raise_recursion)
    assert oo._parse_json_object("{}") is None


def test_collect_rejects_invalid_base_uri(monkeypatch, tmp_path):
    monkeypatch.setattr(oo, "DATA", tmp_path)
    monkeypatch.setattr(oo, "creds", lambda: ("a@b", "pw", "no-slash"))
    with pytest.raises(RuntimeError, match="ZO_BASE_URI"):
        oo.collect()


def test_collect_disk_errors_and_vanished_wal(monkeypatch, tmp_path):
    data_dir = _stub_collect_env(
        monkeypatch,
        tmp_path,
        lambda *a, **k: (200, json.dumps({"hits": []})),
    )
    a_wal = data_dir / "wal" / "a.wal"
    b_wal = data_dir / "wal" / "b.wal"
    a_wal.write_bytes(b"1")
    b_wal.write_bytes(b"2")
    sqlite_wal = data_dir / "db" / "metadata.sqlite-wal"
    orig_stat = Path.stat

    def flaky_stat(self: Path, *args, **kwargs):
        if self == b_wal:
            raise FileNotFoundError("vanished")
        if self == sqlite_wal:
            raise PermissionError("denied")
        return orig_stat(self, *args, **kwargs)

    monkeypatch.setattr(Path, "stat", flaky_stat)
    report = oo.collect()
    assert report["checks"]["pending_wal_files"] == 1
    assert report["checks"]["sqlite_wal_bytes"] is None

    def rglob_oserror(self: Path, pattern: str):
        raise OSError("unreadable")

    monkeypatch.setattr(Path, "rglob", rglob_oserror)
    monkeypatch.setattr(Path, "stat", orig_stat)
    report2 = oo.collect()
    assert report2["checks"]["pending_wal_files"] is None
    assert report2["checks"]["sqlite_wal_bytes"] == 0

    def is_dir_oserror(self: Path):
        raise OSError("stat failed")

    monkeypatch.setattr(Path, "is_dir", is_dir_oserror)
    report3 = oo.collect()
    assert all(v is False for v in report3["checks"]["disk"].values())
    assert report3["checks"]["pending_wal_files"] is None


# --- verdict() and compare() ---


def test_verdict_malformed_shapes():
    assert oo.verdict("not-a-dict") == ["invalid report structure"]
    assert oo.verdict({"checks": []}) == ["invalid report structure"]
    bad_report = _valid_report()
    bad_report["checks"]["prometheus_query"] = "not-a-dict"
    bad_report["checks"]["search"] = {"default/x": "bad", "default/y": {"status": 500}}
    bad_report["checks"]["disk"] = "not-a-dict"
    issues = oo.verdict(bad_report)
    assert any("prometheus" in x for x in issues)
    assert any("default/x invalid" in x for x in issues)
    assert any("default/y status 500" in x for x in issues)
    assert any("disk layout invalid" in x for x in issues)

    bad_search = _valid_report()
    bad_search["checks"]["search"] = []
    assert any("search results invalid" in x for x in oo.verdict(bad_search))


def test_compare_invalid_top_level(capsys):
    assert oo.compare("bad", _valid_report()) == 2
    assert oo.compare(_valid_report(), {"checks": None}) == 2
    assert "invalid report structure" in capsys.readouterr().err


def test_compare_lost_shrank_new_and_malformed_rows(capsys):
    before = _valid_report(default_docs=10, meta_docs=5)
    before["checks"]["streams"]["default"]["rows"]["dropped"] = {"type": "logs", "docs": 3}
    before["checks"]["streams"]["default"]["rows"]["bad_base"] = {"type": "logs", "docs": True}
    after = _valid_report(default_docs=8, meta_docs=5, config_version=None)
    after["checks"]["streams"]["default"]["rows"]["added"] = {"type": "logs", "docs": 2}
    after["checks"]["streams"]["default"]["rows"]["bad_new"] = {"type": "logs", "docs": "4"}
    after["checks"]["streams"]["_meta"]["rows"]["usage"] = {"type": "logs", "docs": False}

    rc = oo.compare(before, after)
    out = capsys.readouterr().out
    assert rc == 1
    assert "SHRANK default/android_logs: 10 -> 8" in out
    assert "LOST   default/dropped (had 3 docs)" in out
    assert "INVALID default/bad_base" in out
    assert "new    default/added: 2 docs" in out
    assert "INVALID default/bad_new" in out
    assert "INVALID _meta/usage" in out
    assert "/config no longer reports the version" in out


def test_compare_non_dict_streams_and_rows(capsys):
    before = _valid_report()
    before["checks"]["streams"] = []
    after = _valid_report()
    after["checks"]["streams"]["default"]["rows"] = "bad"
    rc = oo.compare(before, after)
    out = capsys.readouterr().out
    assert rc == 1
    assert "INVALID baseline streams mapping" in out
    assert "INVALID target streams[default].rows" in out


# --- main() and _atomic_write_text() ---


def test_main_compare_errors(tmp_path, capsys):
    valid = tmp_path / "valid.json"
    valid.write_text(json.dumps(_valid_report()), encoding="utf-8")
    missing = tmp_path / "missing.json"
    bad_json = tmp_path / "bad.json"
    bad_json.write_text("{", encoding="utf-8")
    non_dict = tmp_path / "list.json"
    non_dict.write_text("[]", encoding="utf-8")
    oversize = tmp_path / "big.json"
    oversize.write_bytes(b" " * (oo._MAX_JSON_FILE_BYTES + 1))

    for bad_file in (missing, bad_json, non_dict, oversize):
        rc = oo.main(["--compare", str(valid), str(bad_file)])
        assert rc == 2
        assert "failed to read comparison file" in capsys.readouterr().err


def test_main_collect_error_and_atomic_write_mode(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(oo, "collect", lambda: (_ for _ in ()).throw(RuntimeError("no creds")))
    assert oo.main([]) == 2
    assert "collection failed" in capsys.readouterr().err

    out_file = tmp_path / "report.json"
    monkeypatch.setattr(oo, "collect", _valid_report)
    assert oo.main(["--out", str(out_file)]) == 0
    assert json.loads(out_file.read_text(encoding="utf-8"))["checks"]["healthz_status"] == 200
    assert stat.S_IMODE(out_file.stat().st_mode) == 0o600
    assert list(tmp_path.glob(".*.tmp")) == []


def test_atomic_write_cleans_up_on_fchmod_or_replace_error(monkeypatch, tmp_path):
    target = tmp_path / "out.json"
    closed_fds: list[int] = []
    orig_close = os.close

    def track_close(fd: int) -> None:
        closed_fds.append(fd)
        orig_close(fd)

    monkeypatch.setattr(os, "close", track_close)
    monkeypatch.setattr(os, "fchmod", lambda fd, mode: (_ for _ in ()).throw(OSError("chmod failed")))
    with pytest.raises(OSError, match="chmod failed"):
        oo._atomic_write_text(target, "{}")
    assert len(closed_fds) == 1
    assert list(tmp_path.glob(".*.tmp")) == []
    assert not target.exists()

    monkeypatch.undo()
    monkeypatch.setattr(os, "replace", lambda src, dst: (_ for _ in ()).throw(OSError("replace failed")))
    with pytest.raises(OSError, match="replace failed"):
        oo._atomic_write_text(target, "{}")
    assert list(tmp_path.glob(".*.tmp")) == []
    assert not target.exists()


def test_main_keyboard_interrupt(monkeypatch):
    def raise_interrupt():
        raise KeyboardInterrupt()

    monkeypatch.setattr(oo, "collect", raise_interrupt)
    assert oo.main([]) == 130
