from __future__ import annotations

import ast
import http.client
import importlib.util
import io
import json
import os
import pathlib
import socket
import ssl
import subprocess
import sys
import threading
import time
import unicodedata
from typing import Any
from unittest import mock

import pytest

_REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
_SCRIPT_PATH = _REPO_ROOT / "bin" / "xai_oauth_bridge.py"


def _join(*parts: str) -> str:
    return "".join(parts)


def _load_bridge() -> Any:
    spec = importlib.util.spec_from_file_location("xai_oauth_bridge_test_mod", _SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


bridge = _load_bridge()


class _StrSub(str):
    pass


class _BytesSub(bytes):
    pass


class _IntSub(int):
    pass


class _DictSub(dict):
    pass


class _FakeHTTPResponse:
    def __init__(
        self,
        status: int = 200,
        reason: str = "OK",
        headers: list[tuple[str, str]] | None = None,
        chunks: list[Any] | None = None,
        stream_exc: BaseException | None = None,
    ) -> None:
        self.status = status
        self.reason = reason
        self._headers = list(headers or [("Content-Type", "text/event-stream")])
        self._chunks = list(chunks or [])
        self._stream_exc = stream_exc

    def getheaders(self) -> list[tuple[str, str]]:
        return list(self._headers)

    def read1(self, size: int = 65536) -> Any:
        if self._chunks:
            return self._chunks.pop(0)
        if self._stream_exc is not None:
            exc = self._stream_exc
            self._stream_exc = None
            raise exc
        return b""


class _FakeHTTPSConnection:
    def __init__(self, resp: _FakeHTTPResponse, request_exc: BaseException | None = None) -> None:
        self._resp = resp
        self._request_exc = request_exc
        self.requests: list[tuple[str, str, bytes | None, dict[str, str]]] = []
        self.closed = False

    def request(self, method: str, path: str, body: bytes | None = None, headers: dict[str, str] | None = None) -> None:
        self.requests.append((method, path, body, dict(headers or {})))
        if self._request_exc is not None:
            raise self._request_exc

    def getresponse(self) -> _FakeHTTPResponse:
        return self._resp

    def close(self) -> None:
        self.closed = True


def _start_server(
    *,
    max_concurrent: int = 16,
    upstream_timeout: float = 5.0,
) -> tuple[Any, threading.Thread, int]:
    srv = bridge._LoopbackHTTPServer(
        ("127.0.0.1", 0),
        bridge.Handler,
        upstream_timeout=upstream_timeout,
        max_concurrent=max_concurrent,
    )
    port = int(srv.server_address[1])
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, t, port


def _raw_http(port: int, payload: bytes, timeout: float = 3.0) -> bytes:
    with socket.create_connection(("127.0.0.1", port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        sock.sendall(payload)
        out: list[bytes] = []
        while True:
            try:
                data = sock.recv(65536)
            except socket.timeout:
                break
            if not data:
                break
            out.append(data)
        return b"".join(out)


def _split_http(raw: bytes) -> tuple[str, bytes]:
    head, _, body = raw.partition(b"\r\n\r\n")
    return head.decode("latin-1"), body


def _valid_creds(token: str | None = None) -> dict[str, Any]:
    tok = token or _join("xai-", "test", "0123", "4567", "89ab", "cdef")
    return {"api_key": tok, "base_url": "https://api.x.ai/v1"}


def test_python39_ast_and_no_prod_assert() -> None:
    src = _SCRIPT_PATH.read_text(encoding="utf-8")
    tree = ast.parse(src, filename=str(_SCRIPT_PATH), feature_version=(3, 9))
    asserts = [node for node in ast.walk(tree) if isinstance(node, ast.Assert)]
    assert asserts == [], f"production assert found at lines {[n.lineno for n in asserts]}"
    assert src.endswith("\n") and not src.endswith("\n\n")
    for forbidden in (_join("# ", "type: ignore"), _join("# ", "nosec"), _join("adversary-", "verdict")):
        assert forbidden not in src


def test_cli_help_and_rejects_bad_host_port_and_timeout() -> None:
    proc = subprocess.run([sys.executable, str(_SCRIPT_PATH), "--help"], check=False, capture_output=True, text=True, timeout=5)
    assert proc.returncode == 0
    assert "--host" in proc.stdout and "--port" in proc.stdout

    for bad_host in ("0.0.0.0", "::", "127.0.0.2", "192.168.1.1", "127.1"):
        p = subprocess.run(
            [sys.executable, str(_SCRIPT_PATH), "--host", bad_host],
            check=False,
            capture_output=True,
            text=True,
            timeout=5,
        )
        assert p.returncode != 0
        assert "refusing non-loopback bind" in (p.stderr + p.stdout)

    for bad_port in ("0", "-1", "65536", "abc", "1_0", "\u0661\u0660"):
        p = subprocess.run(
            [sys.executable, str(_SCRIPT_PATH), "--port", bad_port],
            check=False,
            capture_output=True,
            text=True,
            timeout=5,
        )
        assert p.returncode != 0

    env = dict(os.environ)
    env["XAI_BRIDGE_TIMEOUT"] = "nan"
    p = subprocess.run([sys.executable, str(_SCRIPT_PATH)], check=False, capture_output=True, text=True, env=env, timeout=5)
    assert p.returncode != 0
    assert "XAI_BRIDGE_TIMEOUT" in (p.stderr + p.stdout)


def test_bind_retry_backoff_and_exhaustion(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    sleeps: list[float] = []
    monkeypatch.setattr(bridge.time, "sleep", lambda s: sleeps.append(s))
    monkeypatch.setattr(bridge, "_resolve_home_dir", lambda env=None: "/tmp")
    monkeypatch.setattr(bridge, "_get_credential_resolver", lambda: _valid_creds)
    monkeypatch.setattr(sys, "argv", [str(_SCRIPT_PATH), "--host", "127.0.0.1", "--port", "14011"])
    secret = _join("xai-", "bind", "fail", "1234", "5678", "90ab")

    calls = 0

    def _always_fail(*args: Any, **kwargs: Any) -> Any:
        nonlocal calls
        calls += 1
        raise OSError(f"port busy {secret}")

    monkeypatch.setattr(bridge, "_LoopbackHTTPServer", _always_fail)
    with pytest.raises(SystemExit) as excinfo:
        bridge.main()
    assert calls == 5
    assert sleeps == [1, 2, 3, 4, 5]
    err = capsys.readouterr().err
    assert secret not in err
    assert secret not in str(excinfo.value)


def test_env_path_and_timeout_validation() -> None:
    bad_chars = ["\x00", "\x07", "\x0a", "\x0d", "\x1b", "\x7f", "\x85", "\u00ad", "\u200b", "\u202e", "\ufeff", "\u2028", "\u2029", "\ud800"]
    for ch in bad_chars:
        with pytest.raises(ValueError):
            bridge._resolve_home_dir({"HOME": f"/tmp/u{ch}x"})
        with pytest.raises(ValueError):
            bridge._resolve_hermes_agent_dir({"HOME": "/tmp/ok", "HERMES_AGENT_DIR": f"/tmp/a{ch}b"})
        with pytest.raises(ValueError):
            bridge._parse_timeout_env(f"10{ch}")

    for bad_home in (_StrSub("/tmp/u"), "", " /tmp/u", "rel/path", "//tmp/u", "/tmp/../etc", "/", "/tmp/" + "a" * 4100):
        with pytest.raises(ValueError):
            bridge._resolve_home_dir({"HOME": bad_home})

    for bad_agent in (_StrSub("/tmp/a"), "", "/tmp/../a", "~other/agent", "rel/agent"):
        with pytest.raises(ValueError):
            bridge._resolve_hermes_agent_dir({"HOME": "/tmp/ok", "HERMES_AGENT_DIR": bad_agent})

    assert bridge._resolve_hermes_agent_dir({"HOME": "/tmp/ok"}) == "/tmp/ok/.hermes/hermes-agent"
    assert bridge._resolve_hermes_agent_dir({"HOME": "/tmp/ok", "HERMES_AGENT_DIR": "~/agent"}) == "/tmp/ok/agent"

    assert bridge._parse_timeout_env(None) == 660.0
    assert bridge._parse_timeout_env("0.5") == 0.5
    assert bridge._parse_timeout_env("1e2") == 100.0
    for bad_timeout in (_StrSub("10"), 10, True, "", "nan", "inf", "-inf", "0", "-1", "1_0", "1e309", "90000", "\u0661\u0660"):
        with pytest.raises(ValueError):
            bridge._parse_timeout_env(bad_timeout)


def test_bind_port_loopback_and_tls_guards(tmp_path: pathlib.Path) -> None:
    for bad_host in (_StrSub("127.0.0.1"), "0.0.0.0", "::", "127.0.0.2", "127.1", "127.0.0.1\n"):
        with pytest.raises(ValueError):
            bridge._validate_bind_host(bad_host)

    for bad_port in (True, False, _IntSub(14011), 0, -1, 65536, "14011"):
        with pytest.raises(ValueError):
            bridge._validate_port(bad_port)

    assert bridge._is_loopback_ip("127.0.0.1") is True
    assert bridge._is_loopback_ip("::1") is True
    assert bridge._is_loopback_ip("::ffff:127.0.0.1") is True
    assert bridge._is_loopback_ip("fe80::1%lo0") is False
    assert bridge._is_loopback_ip("192.168.1.5") is False
    assert bridge._is_loopback_ip(_StrSub("127.0.0.1")) is False

    ctx = bridge._create_tls_context()
    assert ctx.minimum_version == ssl.TLSVersion.TLSv1_2
    assert ctx.check_hostname is True
    assert ctx.verify_mode == ssl.CERT_REQUIRED

    bridge._verify_directory_exists(str(tmp_path))
    f = tmp_path / "not_a_dir"
    f.write_text("x", encoding="utf-8")
    with pytest.raises(RuntimeError):
        bridge._verify_directory_exists(str(f))
    with pytest.raises(RuntimeError):
        bridge._verify_directory_exists(str(tmp_path / "missing"))


def test_server_init_rejects_bad_timeout_and_concurrency() -> None:
    for bad_t in (True, "5", 0.0, -1.0, float("nan"), float("inf"), 90000.0):
        with pytest.raises(ValueError):
            bridge._LoopbackHTTPServer(("127.0.0.1", 0), bridge.Handler, upstream_timeout=bad_t)
    for bad_c in (0, -1, True):
        with pytest.raises(ValueError):
            bridge._LoopbackHTTPServer(("127.0.0.1", 0), bridge.Handler, max_concurrent=bad_c)


def test_strict_json_parser() -> None:
    assert bridge._parse_strict_json(b'{"model":"grok-3","temp":0.5}') == {"model": "grok-3", "temp": 0.5}
    for bad in (
        _BytesSub(b"{}"),
        _StrSub("{}"),
        b"\xff\xfe",
        b"[]",
        b'{"x": NaN}',
        b'{"x": Infinity}',
        b'{"x": -Infinity}',
        b'{"a": ' + b"[" * 70 + b"1" + b"]" * 70 + b"}",
        b"[" * 1500 + b"1" + b"]" * 1500,
        '{"a": "\ud800"}',
    ):
        with pytest.raises(ValueError):
            bridge._parse_strict_json(bad)
    with pytest.raises(ValueError):
        bridge._parse_strict_json(b'{"a":1}', max_bytes=3)

    real_loads = json.loads
    preparse_rejects = [
        (b"[" * 65 + b"1" + b"]" * 65, False),
        (b'{"a":' + b"[" * 64 + b"1" + b"]" * 64 + b"}", True),
        (b"[" * 129 + b"1" + b"]" * 129, False),
        (b'{"x": 1e309}', True),
        (b'{"x": -1e309}', True),
        (b'{"x": NaN}', True),
        (b'{"x": Infinity}', True),
        (b'{"x": ' + b"1" * 4301 + b"}", True),
        (b'{"s": "\\uD800"}', True),
        (b'{"s": "\\uDC00"}', True),
        (b'{"s": "\\uD800\\u0041"}', True),
        (b'{"s": "\\uD800\\uD800"}', True),
        ('{"s": "\ud800"}', True),
        (b'{"a": 1} trailing', True),
        (b'{"a": 1,}', True),
        (b"[" + b"1," * 200000 + b"1]", False),
    ]
    for payload, req_obj in preparse_rejects:
        calls = 0

        def _spy(*args: Any, **kwargs: Any) -> Any:
            nonlocal calls
            calls += 1
            return real_loads(*args, **kwargs)

        with mock.patch.object(bridge.json, "loads", _spy), pytest.raises(ValueError):
            bridge._parse_strict_json(payload, require_object=req_obj)
        assert calls == 0, f"pre-parse gate did not block {payload[:40]!r}"

    for dup_payload in (b'{"a": 1, "a": 2}', b'{"a": 1, "\\u0061": 2}', b'{"x": [{"a": 1, "a": 2}]}'):
        calls = 0

        def _spy_dup(*args: Any, **kwargs: Any) -> Any:
            nonlocal calls
            calls += 1
            return real_loads(*args, **kwargs)

        with mock.patch.object(bridge.json, "loads", _spy_dup), pytest.raises(ValueError):
            bridge._parse_strict_json(dup_payload, require_object=True)
        assert calls == 1

    valid_pair = bridge._parse_strict_json(b'{"emoji": "\\uD83D\\uDE00", "lit": "\\\\uD800", "n": -0.5e-4}')
    assert valid_pair["emoji"] == "\U0001f600"
    assert valid_pair["lit"] == "\\uD800"
    assert bridge._parse_strict_json(b'{"x": ' + b"1" * 4300 + b"}")["x"] == int("1" * 4300)
    assert isinstance(bridge._parse_strict_json(b"[" * 64 + b"1" + b"]" * 64, require_object=False), list)


def test_credential_schema_and_url_validation() -> None:
    tok = _join("xai-", "cred", "0123", "4567", "89ab", "cdef")
    assert bridge._validate_credentials({"api_key": tok, "base_url": "https://api.x.ai/v1"}) == (
        tok,
        "api.x.ai",
        443,
        "/v1",
    )
    assert bridge._validate_credentials({"api_key": tok, "base_url": "https://us.api.x.ai/v1/", "state": "ok", "expires_at": 1700000000})[1] == "us.api.x.ai"

    bad_creds: list[Any] = [
        None,
        _DictSub({"api_key": tok, "base_url": "https://api.x.ai/v1"}),
        {"api_key": "", "base_url": "https://api.x.ai/v1"},
        {"api_key": _StrSub(tok), "base_url": "https://api.x.ai/v1"},
        {"api_key": "tok with space", "base_url": "https://api.x.ai/v1"},
        {"api_key": "tok\x00bad", "base_url": "https://api.x.ai/v1"},
        {"api_key": "a" * 17000, "base_url": "https://api.x.ai/v1"},
        {"api_key": tok, "base_url": "http://api.x.ai/v1"},
        {"api_key": tok, "base_url": "file:///etc/passwd"},
        {"api_key": tok, "base_url": "https://u:p@api.x.ai/v1"},
        {"api_key": tok, "base_url": "https://api.x.ai/v1?x=1"},
        {"api_key": tok, "base_url": "https://api.x.ai/v1#frag"},
        {"api_key": tok, "base_url": "https://evil.example/v1"},
        {"api_key": tok, "base_url": "https://127.0.0.1/v1"},
        {"api_key": tok, "base_url": "https://169.254.169.254/v1"},
        {"api_key": tok, "base_url": "https://x.ai.evil.example/v1"},
        {"api_key": tok, "base_url": "https://api.x.ai:99999/v1"},
        {"api_key": tok, "base_url": "https://api.x.ai/v1/../x"},
        {"api_key": tok, "base_url": "https://api.x.ai/v1/%2e%2e/x"},
        {"api_key": tok, "base_url": "https://api.x.ai/v1", "state": "\u202e"},
        {"api_key": tok, "base_url": "https://api.x.ai/v1", "expires_at": float("nan")},
        {"api_key": tok, "base_url": "https://api.x.ai/v1", "expires_at": True},
    ]
    for item in bad_creds:
        with pytest.raises(ValueError):
            bridge._validate_credentials(item)


def test_http_watchdog_probe_and_proxy_streaming(monkeypatch: pytest.MonkeyPatch) -> None:
    resolver_calls = 0

    def _resolver() -> dict[str, Any]:
        nonlocal resolver_calls
        resolver_calls += 1
        return _valid_creds()

    fake_resp = _FakeHTTPResponse(
        status=200,
        reason="OK",
        headers=[
            ("Content-Type", "text/event-stream"),
            ("Set-Cookie", "sid=supersecret; HttpOnly"),
            ("Connection", "keep-alive, X-Hop"),
            ("X-Hop", "drop-me"),
            ("X-Request-Id", "req-123"),
        ],
        chunks=[b"data: one\n\n", b"data: two\n\n"],
    )
    fake_conn = _FakeHTTPSConnection(fake_resp)
    monkeypatch.setattr(bridge, "resolve_xai_oauth_runtime_credentials", _resolver)
    monkeypatch.setattr(bridge, "_open_upstream_connection", lambda host, port, timeout: fake_conn)

    srv, t, port = _start_server()
    try:
        # Watchdogd contract: GET / -> 404 without calling credential resolver.
        head, body = _split_http(_raw_http(port, b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"))
        assert " 404 " in head.splitlines()[0]
        assert body == b"only /v1/* is bridged"
        assert "X-Content-Type-Options: nosniff" in head
        assert "Cache-Control: no-store" in head
        assert resolver_calls == 0

        # POST /v1/chat/completions proxies cleanly with SSE chunked framing.
        payload = json.dumps({"model": "grok-3", "stream": True}).encode("utf-8")
        req = (
            b"POST /v1/chat/completions?foo=1 HTTP/1.1\r\n"
            b"Host: 127.0.0.1\r\n"
            b"Authorization: Bearer placeholder\r\n"
            b"Proxy-Authorization: Basic abc\r\n"
            b"Cookie: a=b\r\n"
            b"Connection: X-Client-Hop\r\n"
            b"X-Client-Hop: remove\r\n"
            b"Content-Type: application/json\r\n"
            b"Content-Length: " + str(len(payload)).encode("ascii") + b"\r\n\r\n" + payload
        )
        head, body = _split_http(_raw_http(port, req))
        assert " 200 " in head.splitlines()[0]
        assert "Transfer-Encoding: chunked" in head
        assert "Set-Cookie" not in head
        assert "X-Hop" not in head
        assert "X-Request-Id: req-123" in head
        assert b"data: one\n\n" in body and b"data: two\n\n" in body and body.endswith(b"0\r\n\r\n")
        assert fake_conn.closed is True
        assert resolver_calls == 1

        method, up_path, up_body, up_hdrs = fake_conn.requests[0]
        assert method == "POST"
        assert up_path == "/v1/chat/completions?foo=1"
        assert up_body == payload
        assert up_hdrs["Authorization"] == "Bearer " + _valid_creds()["api_key"]
        assert up_hdrs["Accept-Encoding"] == "identity"
        assert "Proxy-Authorization" not in up_hdrs
        assert "Cookie" not in up_hdrs
        assert "X-Client-Hop" not in up_hdrs
    finally:
        srv.shutdown()
        srv.server_close()
        t.join(timeout=2)


def test_http_rejects_bad_paths_headers_bodies_and_json(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(bridge, "resolve_xai_oauth_runtime_credentials", _valid_creds)

    def _forbid_upstream(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("rejected request must not open upstream connection")

    monkeypatch.setattr(bridge, "_open_upstream_connection", _forbid_upstream)
    srv, t, port = _start_server()
    try:
        cases = [
            (b"GET /v1/../admin HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n", " 400 "),
            (b"GET /v1/%2e%2e/admin HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n", " 400 "),
            (b"GET /v1/%252e%252e/admin HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n", " 400 "),
            (b"GET /v1//models HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n", " 400 "),
            (b"GET /v1/%2fmodels HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n", " 400 "),
            (b"GET /v1/models%00 HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n", " 400 "),
            (b"GET http://evil.example/v1/models HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n", " 400 "),
            (b"GET /v1/models#frag HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n", " 400 "),
            (b"GET /v1/" + b"a" * 8200 + b" HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n", " 400 "),
            (b"POST /v1/chat/completions HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\nContent-Length: 0\r\n\r\n", " 400 "),
            (b"POST /v1/chat/completions HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", " 501 "),
            (b"POST /v1/chat/completions HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\n{}", " 400 "),
            (b"POST /v1/chat/completions HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: +2\r\n\r\n{}", " 400 "),
            (b"POST /v1/chat/completions HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 99999999\r\n\r\n", " 413 "),
            (b"GET /v1/models HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 2\r\n\r\n{}", " 400 "),
            (b"POST /v1/chat/completions HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: 10\r\n\r\n{\"a\": NaN}", " 400 "),
            (b"POST /v1/chat/completions HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n[]", " 400 "),
            (b"POST /v1/chat/completions HTTP/1.1\r\nHost: 127.0.0.1\r\nBad Header: x\r\nContent-Length: 0\r\n\r\n", " 400 "),
            (b"POST /v1/chat/completions HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Ctrl: ok\x00bad\r\nContent-Length: 0\r\n\r\n", " 400 "),
        ]
        for raw_req, expected in cases:
            head, _ = _split_http(_raw_http(port, raw_req))
            assert expected in head.splitlines()[0], f"for {raw_req[:80]!r}, got {head.splitlines()[0]!r}"
    finally:
        srv.shutdown()
        srv.server_close()
        t.join(timeout=2)


def test_http_upstream_errors_redirects_204_truncation_and_sanitized_502(monkeypatch: pytest.MonkeyPatch) -> None:
    secret = _join("xai-", "leak", "0123", "4567", "89ab", "cdef")

    def _boom_creds() -> dict[str, Any]:
        raise RuntimeError(f"bad grant Authorization: Bearer {secret}")

    srv, t, port = _start_server()
    try:
        # Credential error sanitizes secrets.
        monkeypatch.setattr(bridge, "resolve_xai_oauth_runtime_credentials", _boom_creds)
        head, body = _split_http(_raw_http(port, b"GET /v1/models HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"))
        assert " 502 " in head.splitlines()[0]
        assert secret.encode("utf-8") not in body
        assert b"[REDACTED]" in body

        monkeypatch.setattr(bridge, "resolve_xai_oauth_runtime_credentials", _valid_creds)

        # Redirect (302) rejected as 502.
        c_redir = _FakeHTTPSConnection(_FakeHTTPResponse(status=302, reason="Found", headers=[("Location", "https://evil.example/")]))
        monkeypatch.setattr(bridge, "_open_upstream_connection", lambda h, p, to: c_redir)
        head, body = _split_http(_raw_http(port, b"GET /v1/models HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"))
        assert " 502 " in head.splitlines()[0]
        assert b"redirect" in body

        # 204 returns no Transfer-Encoding: chunked.
        c_204 = _FakeHTTPSConnection(_FakeHTTPResponse(status=204, reason="No Content", headers=[]))
        monkeypatch.setattr(bridge, "_open_upstream_connection", lambda h, p, to: c_204)
        head, body = _split_http(_raw_http(port, b"GET /v1/models HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"))
        assert " 204 " in head.splitlines()[0]
        assert "Transfer-Encoding: chunked" not in head
        assert body == b""

        # Upstream exception before headers returns sanitized 502.
        c_err = _FakeHTTPSConnection(_FakeHTTPResponse(), request_exc=http.client.HTTPException(f"token={secret}"))
        monkeypatch.setattr(bridge, "_open_upstream_connection", lambda h, p, to: c_err)
        head, body = _split_http(_raw_http(port, b"GET /v1/models HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"))
        assert " 502 " in head.splitlines()[0]
        assert secret.encode("utf-8") not in body

        # Mid-stream exception after headers does NOT inject 502 into chunked body.
        c_mid = _FakeHTTPSConnection(_FakeHTTPResponse(status=200, chunks=[b"part1"], stream_exc=socket.timeout("boom")))
        monkeypatch.setattr(bridge, "_open_upstream_connection", lambda h, p, to: c_mid)
        head, body = _split_http(_raw_http(port, b"GET /v1/models HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"))
        assert " 200 " in head.splitlines()[0]
        assert b"part1" in body
        assert b"xai upstream error" not in body
        assert not body.endswith(b"0\r\n\r\n")

        # Oversized streamed response aborts without terminating chunk.
        monkeypatch.setattr(bridge, "_MAX_RESPONSE_BYTES", 8)
        c_big = _FakeHTTPSConnection(_FakeHTTPResponse(status=200, chunks=[b"12345", b"67890"]))
        monkeypatch.setattr(bridge, "_open_upstream_connection", lambda h, p, to: c_big)
        head, body = _split_http(_raw_http(port, b"GET /v1/models HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"))
        assert " 200 " in head.splitlines()[0]
        assert not body.endswith(b"0\r\n\r\n")
    finally:
        srv.shutdown()
        srv.server_close()
        t.join(timeout=2)


def test_http_concurrency_busy_and_log_message_safety(capsys: pytest.CaptureFixture[str]) -> None:
    srv, t, port = _start_server(max_concurrent=1)
    try:
        assert srv._conn_semaphore.acquire(blocking=False) is True
        try:
            head, _ = _split_http(_raw_http(port, b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"))
            assert " 503 " in head.splitlines()[0]
        finally:
            srv._conn_semaphore.release()
    finally:
        srv.shutdown()
        srv.server_close()
        t.join(timeout=2)

    h = bridge.Handler.__new__(bridge.Handler)
    h.log_date_time_string = lambda: "01/Jan/2026 00:00:00"
    tok = _join("xai-", "log", "secret", "1234", "5678")
    h.log_message("bad %s %s", tok)  # intentional arg mismatch
    err = capsys.readouterr().err
    assert tok not in err
    with mock.patch.object(sys, "stderr", io.StringIO()) as fake_err:
        h.log_message("Authorization: Bearer %s\x1b[31m\u202e", tok)
        logged = fake_err.getvalue()
    assert tok not in logged and "\x1b" not in logged and "\u202e" not in logged


def test_sanitizer_secret_probes_and_idempotency() -> None:
    secret = "S3cr3tVal987"
    secret2 = "OtherTok654"
    pem_hdr = _join("-----BEGIN ", "RSA ", "PRIVATE ", "KEY-----")
    pem_ftr = _join("-----END ", "RSA ", "PRIVATE ", "KEY-----")
    pem_body = _join("MI", "IE", "base", "64", "body", "XYZ")
    gen_pem_hdr = _join("-----BEGIN ", "PRIVATE ", "KEY-----")
    gen_pem_ftr = _join("-----END ", "PRIVATE ", "KEY-----")
    akid1 = _join("AK", "IA", "0123", "4567", "89AB", "CDEF")
    akid2 = _join("AS", "IA", "0123", "4567", "89AB", "CDEF")
    gh_tok = _join("gh", "p_", "AbCd", "EfGh", "1234", "5678")
    gh_pat = _join("github", "_pat_", "1234", "5678", "90ab", "cdef")
    sk_tok = _join("sk-", "proj-", "test", "0123", "4567", "89ab")
    xai_tok = _join("xai-", "test", "0123", "4567", "89ab")
    aiza_tok = _join("AI", "za", "0123", "4567", "89ab", "cdef", "GHIJ", "KLMN")
    xox_tok = _join("xox", "b-", "1234", "5678", "90ab")
    gl_tok = _join("gl", "pat-", "1234", "5678", "90ab")
    ya_tok = _join("ya", "29.", "0123", "4567", "89ab", "cdef", "1234")
    hf_tok = _join("hf", "_", "0123", "4567", "89ab", "cdef", "1234")
    npm_tok = _join("npm", "_", "0123", "4567", "89ab", "cdef", "1234")
    jwt_tok = _join("eyJ", "hbGciOi", "JIUzI1", ".eyJzdWI", "iOiIxMjM", ".SflKxw", "RJSMeKK")

    probes: list[tuple[str, str, tuple[str, ...]]] = [
        ("uri_https_creds", f"https://alice:{secret}@example.com/v1", (secret, "alice")),
        ("uri_http_creds", f"http://alice:{secret}@example.com/v1", (secret,)),
        ("uri_postgres", f"postgres://dbuser:{secret}@db.internal:5432/app", (secret,)),
        ("uri_redis", f"redis://:{secret}@redis.internal:6379/0", (secret,)),
        ("uri_user_only", f"https://{secret}@example.com/api", (secret,)),
        ("uri_empty_pw", f"https://{secret}:@example.com/api", (secret,)),
        ("uri_at_in_pw", f"https://alice:p@{secret}@example.com/v1", (secret,)),
        ("slash_only_pw_1", f"https://{secret}:/@example.com/v1", (secret,)),
        ("slash_only_pw_2", f"https://{secret}://@example.com/v1", (secret,)),
        ("slash_only_pw_3", "https://:/@example.com/v1", ()),
        ("slash_only_pw_4", f"https://alice:{secret}/pw@example.com/v1", (secret,)),
        ("slash_only_pw_5", "https://alice:/@example.com/a/@b", ("alice:",)),
        ("redacted_scheme_1", f"[REDACTED]://alice:{secret}@example.com/v1", (secret,)),
        ("redacted_scheme_2", f"[REDACTED]://{secret}@example.com/v1", (secret,)),
        ("redacted_scheme_3", "[REDACTED]://alice:/@example.com/v1", ("alice:",)),
        ("at_slash_bare_1", f"alice:{secret}@/", (secret,)),
        ("at_slash_bare_2", f"alice:{secret}@/path", (secret,)),
        ("at_slash_bare_3", f"https://alice:{secret}@/", (secret,)),
        ("at_slash_bare_4", f"https://alice:{secret}@/path", (secret,)),
        ("at_slash_bare_5", f"{secret}:/@/", (secret,)),
        ("bare_user_pw_host", f"alice:{secret}@example.com/path", (secret,)),
        ("encoded_uri_pct1", f"https%3A%2F%2Falice%3A{secret}%40example.com%2F", (secret,)),
        ("encoded_uri_pct2", f"https%253A%252F%252Falice%253A{secret}%2540example.com%252F", (secret,)),
        ("q_next_pct1", f"https://app.example/cb?next=https%3A%2F%2Fx.example%2F%3Fcode%3D{secret}%26ok%3D1", (secret,)),
        ("q_next_pct1_token", f"https://app.example/cb?token={secret}%26next=home", (secret,)),
        ("q_next_pct2", f"https://app.example/cb?next=https%253A%252F%252Fx.example%252F%253Fcode%253D{secret}%2526ok%253D1", (secret,)),
        ("bare_q_next_enc_1", f"code%3D{secret}%26state%3D{secret2}", (secret, secret2)),
        ("bare_q_next_enc_2", f"access_token%3D{secret}", (secret,)),
        ("bare_q_next_enc_3", f"token%253D{secret}%2526ok%253D1", (secret,)),
        ("eq_slash_slash_q", f"https://api.example/cb?token=//{secret}&ok=1", (secret,)),
        ("bare_token_slash_slash", f"token=//{secret}", (secret,)),
        ("bare_token_empty_slashes", "token=//", ("//",)),
        ("pct_token_slash_slash", f"token%3D//{secret}%26ok%3D1", (secret,)),
        ("pct_token_enc_slashes", f"token%3D%2F%2F{secret}%26ok%3D1", (secret,)),
        ("oauth_code", f"https://example.com/cb?code={secret}&state={secret2}", (secret, secret2)),
        ("oauth_access_token", f"access_token={secret}", (secret,)),
        ("oauth_refresh_token", f"refresh_token={secret}", (secret,)),
        ("oauth_id_token", f"id_token={secret}", (secret,)),
        ("oauth_client_secret", f"client_secret={secret}", (secret,)),
        ("oauth_device_code", f"device_code={secret}", (secret,)),
        ("oauth_code_verifier", f"code_verifier={secret}", (secret,)),
        ("kv_pw", _join("pass", "word", "=", secret), (secret,)),
        ("kv_api_key", f"api_key={secret}", (secret,)),
        ("header_bearer", f"Authorization: Bearer {secret}", (secret,)),
        ("header_basic", f"Authorization: Basic {secret}", (secret,)),
        ("header_digest", f'Authorization: Digest username="u", response="{secret}"', (secret,)),
        ("header_sigv4", f"Authorization: AWS4-HMAC-SHA256 Credential={akid1}/2026/s3/aws4_request, Signature={secret}", (akid1, secret)),
        ("header_proxy_auth", f"Proxy-Authorization: Bearer {secret}", (secret,)),
        ("header_cookie", f"Cookie: sid={secret}", (secret,)),
        ("header_set_cookie", f"Set-Cookie: sid={secret}; HttpOnly", (secret,)),
        ("standalone_bearer", f"got Bearer {secret}", (secret,)),
        ("standalone_basic", "got Basic " + _join("dXNl", "cjpw", "YXNz", "MTIz"), (_join("dXNl", "cjpw", "YXNz", "MTIz"),)),
        ("standalone_digest", f'Digest username="u", response="{secret}"', (secret,)),
        ("standalone_sigv4", f"AWS4-HMAC-SHA256 Credential={akid1}/r, Signature={secret}", (akid1, secret)),
        ("pem_rsa", f"{pem_hdr}\n{pem_body}\n{pem_ftr}", (pem_body,)),
        ("pem_generic", f"{gen_pem_hdr}\n{pem_body}\n{gen_pem_ftr}", (pem_body,)),
        ("pem_unterminated", f"{gen_pem_hdr}\n{pem_body}", (pem_body,)),
        ("prefix_xai", f"err {xai_tok}", (xai_tok,)),
        ("prefix_sk", f"err {sk_tok}", (sk_tok,)),
        ("prefix_aiza", f"err {aiza_tok}", (aiza_tok,)),
        ("prefix_akid1", f"err {akid1}", (akid1,)),
        ("prefix_akid2", f"err {akid2}", (akid2,)),
        ("prefix_ghp", f"err {gh_tok}", (gh_tok,)),
        ("prefix_gh_pat", f"err {gh_pat}", (gh_pat,)),
        ("prefix_slack", f"err {xox_tok}", (xox_tok,)),
        ("prefix_gitlab", f"err {gl_tok}", (gl_tok,)),
        ("prefix_ya29", f"err {ya_tok}", (ya_tok,)),
        ("prefix_hf", f"err {hf_tok}", (hf_tok,)),
        ("prefix_npm", f"err {npm_tok}", (npm_tok,)),
        ("prefix_jwt", f"err {jwt_tok}", (jwt_tok,)),
        ("auth_quoted_1", f'{{"Authorization": "Bearer {secret}", "ok": 1}}', (secret,)),
        ("auth_quoted_2", f"{{'Proxy-Authorization': 'Basic {secret}', 'ok': 1}}", (secret,)),
        ("auth_quoted_3", f'{{"authorization":"Digest username=\\"u\\", response=\\"{secret}\\""}}', (secret,)),
        ("auth_json_esc_1", f'{{\\"Authorization\\": \\"Bearer {secret}\\", \\"ok\\": 1}}', (secret,)),
        ("auth_json_esc_2", f'{{\\"Proxy-Authorization\\":\\"Basic {secret}\\"}}', (secret,)),
        ("auth_json_esc_3", f'\\"authorization\\":\\"Digest username=\\\\\\"u\\\\\\", response=\\\\\\"{secret}\\\\\\"\\"', (secret,)),
        ("auth_json_esc_4", f'{{\\\\\\"Authorization\\\\\\": \\\\\\"Bearer {secret}\\\\\\"}}', (secret,)),
        ("smuggle_1", f"Authorization: Bearer [REDACTED] {secret}", (secret,)),
        ("smuggle_2", f"Authorization: [REDACTED] {secret}", (secret,)),
        ("smuggle_3", f"Authorization: Basic [REDACTED] {secret}", (secret,)),
        ("smuggle_4", f"Authorization: Bearer [REDACTED] [REDACTED] {secret}", (secret,)),
        ("smuggle_5", "Authorization: Bearer [REDACTED]]", ()),
        ("smuggle_6", f'{{"Authorization": "Bearer [REDACTED] {secret}"}}', (secret,)),
        ("smuggle_7", f'{{\\"Authorization\\": \\"Bearer [REDACTED] {secret}\\"}}', (secret,)),
        ("smuggle_8", f'{{\\"Authorization\\": \\"[REDACTED] {secret}\\"}}', (secret,)),
        ("smuggle_9", f"Bearer [REDACTED] {secret}", (secret,)),
        ("smuggle_10", "Bearer [REDACTED]]", ()),
        ("smuggle_11", f"https://[REDACTED]:{secret}@example.com/v1", (secret,)),
        ("smuggle_12", f"token=[REDACTED]{secret}", (secret,)),
        ("smuggle_13", f"token=[REDACTED]//{secret}", (secret,)),
        ("q_pct5f_1", _join("https://app.example/cb?access%5ftoken=", secret, "&ok=1"), (secret,)),
        ("q_pct5f_2", _join("https://app.example/cb?access%5Ftoken=", secret, "&ok=1"), (secret,)),
        ("q_pct5f_nested", _join("https://app.example/cb?next=https%3A%2F%2Fx.example%2F%3Faccess%5Ftoken%3D", secret, "%26ok%3D1"), (secret,)),
        ("q_pct255f_1", _join("https://app.example/cb?access%255ftoken=", secret, "&ok=1"), (secret,)),
        ("q_pct255f_2", _join("https://app.example/cb?access%255Ftoken=", secret, "&ok=1"), (secret,)),
        ("q_pct255f_nested", _join("https://app.example/cb?next=https%253A%252F%252Fx.example%252F%253Faccess%255Ftoken%253D", secret, "%2526ok%253D1"), (secret,)),
        ("q_pct2d", _join("https://app.example/cb?api%2Dkey=", secret, "&ok=1"), (secret,)),
        ("q_pct252d", _join("https://app.example/cb?api%252Dkey=", secret, "&ok=1"), (secret,)),
        ("matrix_jsess_path", _join("https://app.example/api;jsessionid=", secret, "/items"), (secret,)),
        ("matrix_jsess_query", _join("https://app.example/api;JSESSIONID=", secret, "?ok=1"), (secret,)),
        ("matrix_jsess_semi", _join("https://app.example/api;jsessionid=", secret, ";v=1"), (secret,)),
        ("matrix_jsess_enc", _join("https%3A%2F%2Fapp.example%2Fapi%3Bjsessionid%3D", secret, "%2Fitems"), (secret,)),
        ("matrix_jsess_enc2", _join("https%253A%252F%252Fapp.example%252Fapi%253Bjsessionid%253D", secret, "%252Fitems"), (secret,)),
        ("matrix_phpsess", _join("https://app.example/api;phpsessid=", secret, "/items"), (secret,)),
        ("bare_pct23_id_1", _join("cb%23id_token=", secret), (secret,)),
        ("bare_pct23_id_2", _join("cb%23id_token%3D", secret, "%26ok%3D1"), (secret,)),
        ("bare_pct23_id_3", _join("%23id_token=", secret), (secret,)),
        ("bare_pct2523_id_1", _join("cb%2523id_token=", secret), (secret,)),
        ("bare_pct2523_id_2", _join("cb%2523id_token%253D", secret, "%2526ok%253D1"), (secret,)),
        ("bare_pct2523_id_3", _join("%2523id_token=", secret), (secret,)),
        ("bare_q_acc_pct_1", _join("access%5Ftoken=", secret), (secret,)),
        ("bare_q_acc_pct_2", _join("access%5Ftoken%3D", secret), (secret,)),
        ("bare_q_acc_pct_3", _join("access%255Ftoken%253D", secret), (secret,)),
        ("bare_q_acc_pct_4", _join("foo%23access_token%3D", secret), (secret,)),
        ("bare_q_acc_pct_5", _join("foo%2523access%255Ftoken%253D", secret), (secret,)),
        ("bare_q_acc_pct_6", _join("foo%20access_token=", secret), (secret,)),
        ("bare_q_acc_pct_7", _join("foo%0aaccess_token=", secret), (secret,)),
        ("eq_dbl_slash_next_1", _join("https://app.example/cb?next=//", secret), (secret,)),
        ("eq_dbl_slash_next_2", _join("next=//", secret, "&ok=1"), (secret,)),
        ("eq_dbl_slash_next_3", _join("https://app.example/cb?next=//u:", secret, "@evil.example/cb"), (secret,)),
        ("eq_dbl_slash_next_4", _join("https://app.example/cb?next=//", secret, "@evil.example/cb"), (secret,)),
        ("eq_dbl_slash_next_5", _join("https://app.example/cb?next=%2F%2Fu%3A", secret, "%40evil.example"), (secret,)),
        ("eq_dbl_slash_next_6", _join("https://app.example/cb?next=//", secret, "%40evil.example"), (secret,)),
        ("eq_dbl_slash_next_7", _join("https://app.example/cb?next=%252F%252F", secret, "%2540evil.example"), (secret,)),
        ("eq_dbl_slash_next_8", _join("https://app.example/cb?next=//u:", secret, "@/path"), (secret,)),
        ("eq_dbl_slash_next_9", _join("next=%2F%2F", secret, "%26ok%3D1"), (secret,)),
        ("red_smug_auth_quote_1", _join("Authorization", ": ", '"[REDACTED]" ', secret), (secret,)),
        ("red_smug_auth_quote_2", _join("Authorization", ": ", "'[REDACTED]' ", secret), (secret,)),
        ("red_smug_auth_quote_3", _join("Authorization", ": ", '"Bearer [REDACTED]" ', secret), (secret,)),
        ("red_smug_auth_quote_4", _join('{"Authorization": ', '"[REDACTED]" ', secret, "}"), (secret,)),
        ("red_smug_auth_quote_5", _join('{"Authorization": ', '"[REDACTED]" ', secret, ', "ok": 1}'), (secret,)),
        ("red_smug_auth_quote_6", _join('{\\"Authorization\\": ', '\\"Bearer [REDACTED]\\" ', secret, ', \\"ok\\": 1}'), (secret,)),
        ("red_smug_auth_quote_7", _join("Authorization", ": ", '"" ', secret), (secret,)),
        ("red_smug_auth_quote_8", _join("Authorization", ": ", '"[REDACTED]",', secret), (secret,)),
        ("red_smug_auth_quote_9", _join("Authorization", ": ", '"[REDACTED]]" ', secret), (secret,)),
        ("red_smug_auth_quote_10", _join("Bearer ", '"[REDACTED]" ', secret), (secret,)),
        ("red_smug_auth_quote_11", _join("Bearer ", '"[REDACTED]" "', secret, '"'), (secret,)),
        ("red_smug_dbl_slash_1", _join("https://", "[REDACTED]:[REDACTED]//", secret, "@app.example/v1"), (secret,)),
        ("red_smug_dbl_slash_2", _join("https://", "[REDACTED]://[REDACTED]//", secret, "@app.example/v1"), (secret,)),
        ("red_smug_dbl_slash_3", _join("https://", "[REDACTED]//", secret, "@app.example/v1"), (secret,)),
        ("red_smug_dbl_slash_4", _join("https://", "[REDACTED]@", secret, "@app.example/v1"), (secret,)),
        ("red_smug_dbl_slash_5", _join("http://", "u:[REDACTED]//", secret, "@app.example/"), (secret,)),
        ("red_smug_dbl_slash_6", _join("[REDACTED]:[REDACTED]//", secret, "@app.example/"), (secret,)),
        ("red_smug_dbl_slash_7", _join("https%3A%2F%2F", "[REDACTED]%3A[REDACTED]%2F%2F", secret, "%40app.example"), (secret,)),
        ("red_smug_dbl_slash_8", _join("https%3A%2F%2F", "[REDACTED]%2F%2F", secret, "%40app.example"), (secret,)),
        ("red_smug_dbl_slash_9", _join("https://app.example/cb?next=[REDACTED]//", secret), (secret,)),
        ("red_smug_dbl_slash_10", _join("https://", "[REDACTED]:[REDACTED]//[REDACTED]//", secret, "@app.example/v1"), (secret,)),
        ("slk_hook_st_1", _join("https://", "hooks.", "slack.com", "/", "services/", "T000", "00000/", "B000", "00000/", secret), (secret,)),
        ("slk_hook_st_2", _join("hooks.", "slack.com", "/", "services/", "T000", "00000/", "B000", "00000/", secret), (secret,)),
        ("slk_hook_st_3", _join("https%3A%2F%2F", "hooks.", "slack.com", "%2F", "services%2F", "T000", "00000%2F", "B000", "00000%2F", secret, "%26ok%3D1"), (secret,)),
        ("slk_hook_st_4", _join("https%253A%252F%252F", "hooks.", "slack.com", "%252F", "services%252F", "T000", "00000%252F", "B000", "00000%252F", secret), (secret,)),
        ("slk_hook_st_5", _join("https://", "hooks.", "slack.com", "/", "services/", "[[REDACTED]]/", "T000/", secret), (secret,)),
        ("x_api_key_hdr_1", _join("X-API-Key", ": ", secret), (secret,)),
        ("x_api_key_hdr_2", _join("x-api-key", ": ", secret), (secret,)),
        ("x_api_key_hdr_3", _join('{"X-API-Key": "', secret, '", "ok": 1}'), (secret,)),
        ("x_api_key_hdr_4", _join('{\\"X-API-Key\\": \\"', secret, '\\", \\"ok\\": 1}'), (secret,)),
        ("x_api_key_hdr_5", _join("X-API-Key", ": ", '"[REDACTED]" ', secret), (secret,)),
        ("x_api_key_hdr_6", _join("X-API-Key", ":\n", secret), (secret,)),
        ("x_auth_token_hdr_1", _join("X-Auth-Token", ": ", secret), (secret,)),
        ("x_auth_token_hdr_2", _join("x-auth-token", ": ", secret), (secret,)),
        ("x_auth_token_hdr_3", _join('{"X-Auth-Token": "', secret, '", "ok": 1}'), (secret,)),
        ("x_auth_token_hdr_4", _join('{\\"X-Auth-Token\\": \\"', secret, '\\", \\"ok\\": 1}'), (secret,)),
        ("x_auth_token_hdr_5", _join("X-Auth-Token", ": ", '"[REDACTED]" ', secret), (secret,)),
        ("x_auth_token_q", _join("https://api.example/cb?x-auth-token=", secret, "&ok=1"), (secret,)),
        ("dbl_brack_tok_1", _join("token=", "[[REDACTED]]", secret), (secret,)),
        ("dbl_brack_tok_2", _join("token=", "[[[REDACTED]]]", secret), (secret,)),
        ("dbl_brack_tok_3", _join("token=", "[REDACTED]]", secret), (secret,)),
        ("dbl_brack_tok_4", _join("token=", "[REDACTED][REDACTED]]", secret), (secret,)),
        ("dbl_brack_tok_5", _join("https://api.example/?token=", "[[REDACTED]]", secret, "&ok=1"), (secret,)),
        ("dbl_brack_tok_6", _join("https://api.example/?token=", "[[REDACTED]]", secret), (secret,)),
        ("dbl_brack_tok_7", _join("Bearer ", "[[REDACTED]] ", secret), (secret,)),
        ("dbl_brack_tok_8", _join("Bearer ", '"[[REDACTED]]" ', secret), (secret,)),
        ("dbl_brack_tok_9", _join("Authorization", ": ", "[[REDACTED]] ", secret), (secret,)),
        ("dbl_brack_tok_10", _join("Authorization", ": ", "[REDACTED]] ", secret), (secret,)),
        ("dbl_brack_tok_11", _join("https://", "[[REDACTED]]:", secret, "@example.com/v1"), (secret,)),
        ("dbl_brack_tok_12", _join("[[REDACTED]]:", secret, "@example.com"), (secret,)),
        ("dbl_brack_tok_13", _join("https://", "[[REDACTED]]/pw@", secret, "@example.com/v1"), (secret,)),
        ("dbl_brack_tok_14", _join("https://api.example/cb?next=", "[[REDACTED]]//", secret), (secret,)),
        ("st_sk_live_1", _join("err ", "sk_", "live_", "0123", "4567", "89ab", "cdef"), (_join("sk_", "live_", "0123", "4567", "89ab", "cdef"),)),
        ("st_sk_test_1", _join("err ", "sk_", "test_", "0123", "4567", "89ab", "cdef"), (_join("sk_", "test_", "0123", "4567", "89ab", "cdef"),)),
        ("st_hawk_1", _join("Authorization", ": ", "Hawk ", 'id="abc", mac="', secret, '"'), (secret,)),
        ("st_hawk_2", _join("Hawk ", 'id="abc", ts="1353832234", nonce="xyz", mac="', secret, '"'), (secret,)),
        ("st_hawk_3", _join('{"h": "Hawk ', 'id=\\"abc\\", mac=\\"', secret, '\\""}'), (secret,)),
        ("st_hawk_4", _join("Hawk ", "id=abc mac=", secret), (secret,)),
    ]
    assert len(probes) >= 46
    for name, raw, forbidden in probes:
        out = bridge.sanitize_diagnostic(raw)
        for frag in forbidden:
            assert frag not in out, f"{name}: leaked {frag!r} in {out!r}"
        assert "]]" not in out, f"{name}: doubled closing bracket in {out!r}"
        assert "[[REDACTED]]" not in out, f"{name}: doubled marker in {out!r}"
        assert bridge.sanitize_diagnostic(out) == out, f"{name}: not idempotent: {out!r} -> {bridge.sanitize_diagnostic(out)!r}"

    wrapped_tok = bridge.sanitize_diagnostic(_join("[token=", "[[REDACTED]]", secret, "]"))
    assert wrapped_tok == "[token=[REDACTED]]" and secret not in wrapped_tok
    assert bridge.sanitize_diagnostic(wrapped_tok) == wrapped_tok
    wrapped_slk = bridge.sanitize_diagnostic(_join("[https://", "hooks.", "slack.com", "/", "services/", "T0/", secret, "]"))
    assert wrapped_slk == _join("[https://", "hooks.", "slack.com", "/", "services/", "[REDACTED]]") and secret not in wrapped_slk
    assert bridge.sanitize_diagnostic(wrapped_slk) == wrapped_slk

    assert bridge.sanitize_diagnostic(_join("https://app.example/api;jsessionid=", secret, "/items")) == "https://app.example/api;jsessionid=[REDACTED]/items"
    assert bridge.sanitize_diagnostic(_join("https://app.example/api;jsessionid=", secret, "?ok=1")) == "https://app.example/api;jsessionid=[REDACTED]?ok=1"
    assert bridge.sanitize_diagnostic(_join("Authorization", ": ", '"[REDACTED]" ', secret)) == "Authorization: [REDACTED]"
    assert bridge.sanitize_diagnostic(_join("https://", "[REDACTED]:[REDACTED]//", secret, "@app.example/v1")) == "https://[REDACTED]@app.example/v1"


def test_sanitizer_ansi_controls_bidi_and_line_seps() -> None:
    sequences = [
        ("csi_sgr", "ok\x1b[31;1mred\x1b[0m"),
        ("csi_8bit", "ok\x9b31mred\x9b0m"),
        ("csi_unterm", "ok\x1b[31;1"),
        ("osc_bel", "ok\x1b]0;title\x07done"),
        ("osc_st", "ok\x1b]0;title\x1b\\done"),
        ("osc_8bit", "ok\x9d0;title\x9cdone"),
        ("osc_unterm", "ok\x1b]0;evil"),
        ("dcs_st", "ok\x1bPpayload\x1b\\done"),
        ("dcs_unterm", "ok\x1bPpayload"),
        ("sos_unterm", "ok\x1bXpayload"),
        ("pm_unterm", "ok\x1b^payload"),
        ("apc_unterm", "ok\x1b_payload"),
        ("esc_charset", "ok\x1b(Bdone"),
        ("esc_save", "ok\x1b7done"),
        ("esc_dangling", "ok\x1b"),
        ("c0_controls", "ok\x00\x07\x08\x0b\x0cdone"),
        ("crlf_cr", "a\r\nb\rc"),
        ("del_c1", "ok\x7f\x80\x84\x9cdone"),
        ("nel_x85", "a\x85b"),
        ("line_sep_2028", "a\u2028b"),
        ("para_sep_2029", "a\u2029b"),
        ("bidi_zw_bom_surr", "a\u202e\u200b\ufeff\ud800\u2066\u2069b"),
    ]
    assert len(sequences) == 22
    for name, raw in sequences:
        out = bridge.sanitize_diagnostic(raw)
        for ch in out:
            assert unicodedata.category(ch) not in {"Cc", "Cf", "Cs", "Zl", "Zp"}, f"{name}: kept {ch!r} in {out!r}"
        assert bridge.sanitize_diagnostic(out) == out, f"{name}: not idempotent"

    # Evasion probes combining controls/BiDi with secrets.
    evasion_secret = "EvadedTok123"
    for raw in (
        f"to\x1b[31mken={evasion_secret}",
        f"to\u200bken={evasion_secret}",
        f"Authorization: Be\u202earer {evasion_secret}",
        f"ok\u2028Authorization: Bearer {evasion_secret}",
        f"ok\x85Authorization: Bearer {evasion_secret}",
    ):
        out = bridge.sanitize_diagnostic(raw)
        assert evasion_secret not in out
        assert bridge.sanitize_diagnostic(out) == out


def test_sanitizer_benign_preservation() -> None:
    benign = [
        "GET /v1/models HTTP/1.1 200 OK",
        "xai upstream error: TimeoutError: timed out after 660.0s",
        "https://api.x.ai/v1/chat/completions",
        "http://127.0.0.1:14011/v1/models?limit=10&page=2",
        "https://example.com/@alice/post",
        "https://example.com:8443/@alice/post",
        "https://[::1]:8080/@alice/post",
        "https%3A%2F%2Fexample.com%3A8443%2F%40alice",
        "contact support@example.com for details",
        "git@github.com:org/repo.git",
        "max_tokens=4096 prompt_tokens=100 completion_tokens=20 status_code=502",
        "max%5ftokens=4096",
        '{"error": {"message": "bad request", "code": 400}}',
        "https://example.com/cb?next=/dashboard&ok=1",
        "https://example.com/cb?next=https://x.example/home&ok=1",
        "mailto:ops@example.com",
        "npm:@scope/pkg",
    ]
    for sample in benign:
        assert bridge.sanitize_diagnostic(sample) == sample


def test_sanitizer_adversarial_linear_time() -> None:
    pem_hdr = _join("-----BEGIN ", "PRIVATE ", "KEY-----")
    adv_inputs = [
        "\x1b[31;" * 15000,
        "\x1b]0;" + "a" * 60000,
        "\x1bP" + "a" * 60000,
        "\x1bX" + "a" * 60000,
        "\x1b^" + "a" * 60000,
        "\x1b_" + "a" * 60000,
        "\x1b" * 60000,
        "https://" + "a:" * 30000,
        "https://" + "a" * 60000 + "@h",
        "://" * 20000,
        "user:" * 12000 + "@/",
        "Authorization: Bearer " + "a" * 60000,
        _join('{\\"Authorization\\": \\"', "a" * 60000),
        "?token=" + "a" * 60000,
        "?next=" + "%26token%3D" * 5000,
        "?token=a&" * 6500,
        pem_hdr * 2500,
        "Bearer " + "[REDACTED] " * 5000 + "secret",
        "a" * 65000 + _join("sk-", "proj-", "0123", "4567", "89ab"),
        "\u200b\u202e\ud800\u2028\u2029\x85" * 10000,
        "token=" * 5000,
        "https://" + "[REDACTED]:" * 5000 + "@h",
        "token=a" + "%26" * 5000 + "a" * 30000,
        "//" * 25000 + "@h",
        _join("Authorization", ": ", '"a" ') * 2500,
        _join('{"Authorization": ', '"a"} ') * 2000,
        "next=//" * 7000,
        "access%5ftoken=" * 3000,
        "https://" + "[REDACTED]/" * 4500 + "@h",
        "https%3A%2F%2F" + "[REDACTED]%2F" * 3500 + "%40h",
        "https://@" * 5555,
        "https://@" * 11111,
        "https://u:p@" * 8000,
        "https%3A%2F%2F%40" * 3000,
        "https://u:p@x@h " * 3125,
        "https://u://@h" * 4000,
        "https://" + "[" * 50000 + "@h",
        "[" * 50000 + "@h",
        "[" * 50000 + "REDACTED]" + "]" * 50000 + "@h",
        "token=" + "[" * 50000 + "a",
        _join("https://", "hooks.", "slack.com", "/", "services/") + "T0/" * 20000,
    ]
    assert len(adv_inputs) >= 18
    for idx, sample in enumerate(adv_inputs):
        t0 = time.perf_counter()
        out = bridge.sanitize_diagnostic(sample)
        dt = time.perf_counter() - t0
        limit = 0.08 if idx in (30, 31, 32) else 0.1
        assert dt < limit, f"adversarial input #{idx} took {dt:.3f}s (>= {limit}s)"
        assert bridge.sanitize_diagnostic(out) == out

    bare_at_50k = "https://@" * 5555
    t0 = time.perf_counter()
    assert bridge._find_uri_auth_limit(bare_at_50k, 8) == 14
    assert time.perf_counter() - t0 < 0.05
