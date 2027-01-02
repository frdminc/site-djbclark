from __future__ import annotations

import ast
import http.client
import importlib.util
import io
import json
import os
import pathlib
import shutil
import socket
import ssl
import subprocess
import sys
import threading
import time
from typing import Any
from unittest import mock

import pytest

_REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
_SCRIPT_PATH = _REPO_ROOT / "bin" / "xai_oauth_bridge.py"


def _join(*parts: str) -> str:
    return "".join(parts)


def _load_bridge() -> Any:
    spec = importlib.util.spec_from_file_location(
        "xai_oauth_bridge_test_mod", _SCRIPT_PATH
    )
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
    def __init__(
        self, resp: _FakeHTTPResponse, request_exc: BaseException | None = None
    ) -> None:
        self._resp = resp
        self._request_exc = request_exc
        self.requests: list[tuple[str, str, bytes | None, dict[str, str]]] = []
        self.closed = False

    def request(
        self,
        method: str,
        path: str,
        body: bytes | None = None,
        headers: dict[str, str] | None = None,
    ) -> None:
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
    assert asserts == [], (
        f"production assert found at lines {[n.lineno for n in asserts]}"
    )
    assert src.endswith("\n") and not src.endswith("\n\n")
    for forbidden in (
        _join("# ", "type: ignore"),
        _join("# ", "nosec"),
        _join("adversary-", "verdict"),
    ):
        assert forbidden not in src


def test_cli_help_and_rejects_bad_host_port_and_timeout() -> None:
    proc = subprocess.run(
        [sys.executable, str(_SCRIPT_PATH), "--help"],
        check=False,
        capture_output=True,
        text=True,
        timeout=5,
    )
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
    p = subprocess.run(
        [sys.executable, str(_SCRIPT_PATH)],
        check=False,
        capture_output=True,
        text=True,
        env=env,
        timeout=5,
    )
    assert p.returncode != 0
    assert "XAI_BRIDGE_TIMEOUT" in (p.stderr + p.stdout)


def test_bind_retry_backoff_and_exhaustion(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    sleeps: list[float] = []
    monkeypatch.setattr(bridge.time, "sleep", lambda s: sleeps.append(s))
    monkeypatch.setattr(bridge, "_resolve_home_dir", lambda env=None: "/tmp")
    monkeypatch.setattr(bridge, "_get_credential_resolver", lambda: _valid_creds)
    monkeypatch.setattr(
        sys, "argv", [str(_SCRIPT_PATH), "--host", "127.0.0.1", "--port", "14011"]
    )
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
    bad_chars = [
        "\x00",
        "\x07",
        "\x0a",
        "\x0d",
        "\x1b",
        "\x7f",
        "\x85",
        "\u00ad",
        "\u200b",
        "\u202e",
        "\ufeff",
        "\u2028",
        "\u2029",
        "\ud800",
    ]
    for ch in bad_chars:
        with pytest.raises(ValueError):
            bridge._resolve_home_dir({"HOME": f"/tmp/u{ch}x"})
        with pytest.raises(ValueError):
            bridge._resolve_hermes_agent_dir(
                {"HOME": "/tmp/ok", "HERMES_AGENT_DIR": f"/tmp/a{ch}b"}
            )
        with pytest.raises(ValueError):
            bridge._parse_timeout_env(f"10{ch}")

    for bad_home in (
        _StrSub("/tmp/u"),
        "",
        " /tmp/u",
        "rel/path",
        "//tmp/u",
        "/tmp/../etc",
        "/",
        "/tmp/" + "a" * 4100,
    ):
        with pytest.raises(ValueError):
            bridge._resolve_home_dir({"HOME": bad_home})

    for bad_agent in (_StrSub("/tmp/a"), "", "/tmp/../a", "~other/agent", "rel/agent"):
        with pytest.raises(ValueError):
            bridge._resolve_hermes_agent_dir(
                {"HOME": "/tmp/ok", "HERMES_AGENT_DIR": bad_agent}
            )

    assert (
        bridge._resolve_hermes_agent_dir({"HOME": "/tmp/ok"})
        == "/tmp/ok/.hermes/hermes-agent"
    )
    assert (
        bridge._resolve_hermes_agent_dir(
            {"HOME": "/tmp/ok", "HERMES_AGENT_DIR": "~/agent"}
        )
        == "/tmp/ok/agent"
    )

    assert bridge._parse_timeout_env(None) == 660.0
    assert bridge._parse_timeout_env("0.5") == 0.5
    assert bridge._parse_timeout_env("1e2") == 100.0
    for bad_timeout in (
        _StrSub("10"),
        10,
        True,
        "",
        "nan",
        "inf",
        "-inf",
        "0",
        "-1",
        "1_0",
        "1e309",
        "90000",
        "\u0661\u0660",
    ):
        with pytest.raises(ValueError):
            bridge._parse_timeout_env(bad_timeout)


def test_bind_port_loopback_and_tls_guards(tmp_path: pathlib.Path) -> None:
    for bad_host in (
        _StrSub("127.0.0.1"),
        "0.0.0.0",
        "::",
        "127.0.0.2",
        "127.1",
        "127.0.0.1\n",
    ):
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
            bridge._LoopbackHTTPServer(
                ("127.0.0.1", 0), bridge.Handler, upstream_timeout=bad_t
            )
    for bad_c in (0, -1, True):
        with pytest.raises(ValueError):
            bridge._LoopbackHTTPServer(
                ("127.0.0.1", 0), bridge.Handler, max_concurrent=bad_c
            )


def test_strict_json_parser() -> None:
    assert bridge._parse_strict_json(b'{"model":"grok-3","temp":0.5}') == {
        "model": "grok-3",
        "temp": 0.5,
    }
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

    for dup_payload in (
        b'{"a": 1, "a": 2}',
        b'{"a": 1, "\\u0061": 2}',
        b'{"x": [{"a": 1, "a": 2}]}',
    ):
        calls = 0

        def _spy_dup(*args: Any, **kwargs: Any) -> Any:
            nonlocal calls
            calls += 1
            return real_loads(*args, **kwargs)

        with (
            mock.patch.object(bridge.json, "loads", _spy_dup),
            pytest.raises(ValueError),
        ):
            bridge._parse_strict_json(dup_payload, require_object=True)
        assert calls == 1

    valid_pair = bridge._parse_strict_json(
        b'{"emoji": "\\uD83D\\uDE00", "lit": "\\\\uD800", "n": -0.5e-4}'
    )
    assert valid_pair["emoji"] == "\U0001f600"
    assert valid_pair["lit"] == "\\uD800"
    assert bridge._parse_strict_json(b'{"x": ' + b"1" * 4300 + b"}")["x"] == int(
        "1" * 4300
    )
    assert isinstance(
        bridge._parse_strict_json(b"[" * 64 + b"1" + b"]" * 64, require_object=False),
        list,
    )


def test_credential_schema_and_url_validation() -> None:
    tok = _join("xai-", "cred", "0123", "4567", "89ab", "cdef")
    assert bridge._validate_credentials(
        {"api_key": tok, "base_url": "https://api.x.ai/v1"}
    ) == (
        tok,
        "api.x.ai",
        443,
        "/v1",
    )
    assert (
        bridge._validate_credentials(
            {
                "api_key": tok,
                "base_url": "https://us.api.x.ai/v1/",
                "state": "ok",
                "expires_at": 1700000000,
            }
        )[1]
        == "us.api.x.ai"
    )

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


def test_http_watchdog_probe_and_proxy_streaming(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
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
    monkeypatch.setattr(
        bridge, "_open_upstream_connection", lambda host, port, timeout: fake_conn
    )

    srv, t, port = _start_server()
    try:
        # Watchdogd contract: GET / -> 404 without calling credential resolver.
        head, body = _split_http(
            _raw_http(port, b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
        )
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
            b"Content-Length: "
            + str(len(payload)).encode("ascii")
            + b"\r\n\r\n"
            + payload
        )
        head, body = _split_http(_raw_http(port, req))
        assert " 200 " in head.splitlines()[0]
        assert "Transfer-Encoding: chunked" in head
        assert "Set-Cookie" not in head
        assert "X-Hop" not in head
        assert "X-Request-Id: req-123" in head
        assert (
            b"data: one\n\n" in body
            and b"data: two\n\n" in body
            and body.endswith(b"0\r\n\r\n")
        )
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


def test_http_rejects_bad_paths_headers_bodies_and_json(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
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
            (
                b"GET http://evil.example/v1/models HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
                " 400 ",
            ),
            (b"GET /v1/models#frag HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n", " 400 "),
            (
                b"GET /v1/" + b"a" * 8200 + b" HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
                " 400 ",
            ),
            (
                b"POST /v1/chat/completions HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\nContent-Length: 0\r\n\r\n",
                " 400 ",
            ),
            (
                b"POST /v1/chat/completions HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
                " 501 ",
            ),
            (
                b"POST /v1/chat/completions HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\n{}",
                " 400 ",
            ),
            (
                b"POST /v1/chat/completions HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: +2\r\n\r\n{}",
                " 400 ",
            ),
            (
                b"POST /v1/chat/completions HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 99999999\r\n\r\n",
                " 413 ",
            ),
            (
                b"GET /v1/models HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 2\r\n\r\n{}",
                " 400 ",
            ),
            (
                b'POST /v1/chat/completions HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: 10\r\n\r\n{"a": NaN}',
                " 400 ",
            ),
            (
                b"POST /v1/chat/completions HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n[]",
                " 400 ",
            ),
            (
                b"POST /v1/chat/completions HTTP/1.1\r\nHost: 127.0.0.1\r\nBad Header: x\r\nContent-Length: 0\r\n\r\n",
                " 400 ",
            ),
            (
                b"POST /v1/chat/completions HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Ctrl: ok\x00bad\r\nContent-Length: 0\r\n\r\n",
                " 400 ",
            ),
        ]
        for raw_req, expected in cases:
            head, _ = _split_http(_raw_http(port, raw_req))
            assert expected in head.splitlines()[0], (
                f"for {raw_req[:80]!r}, got {head.splitlines()[0]!r}"
            )
    finally:
        srv.shutdown()
        srv.server_close()
        t.join(timeout=2)


def test_http_upstream_errors_redirects_204_truncation_and_sanitized_502(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    secret = _join("xai-", "leak", "0123", "4567", "89ab", "cdef")

    def _boom_creds() -> dict[str, Any]:
        raise RuntimeError(f"bad grant Authorization: Bearer {secret}")

    srv, t, port = _start_server()
    try:
        # Credential error sanitizes secrets.
        monkeypatch.setattr(
            bridge, "resolve_xai_oauth_runtime_credentials", _boom_creds
        )
        head, body = _split_http(
            _raw_http(port, b"GET /v1/models HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
        )
        assert " 502 " in head.splitlines()[0]
        assert secret.encode("utf-8") not in body
        assert b"[REDACTED]" in body

        monkeypatch.setattr(
            bridge, "resolve_xai_oauth_runtime_credentials", _valid_creds
        )

        # Redirect (302) rejected as 502.
        c_redir = _FakeHTTPSConnection(
            _FakeHTTPResponse(
                status=302,
                reason="Found",
                headers=[("Location", "https://evil.example/")],
            )
        )
        monkeypatch.setattr(
            bridge, "_open_upstream_connection", lambda h, p, to: c_redir
        )
        head, body = _split_http(
            _raw_http(port, b"GET /v1/models HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
        )
        assert " 502 " in head.splitlines()[0]
        assert b"redirect" in body

        # 204 returns no Transfer-Encoding: chunked.
        c_204 = _FakeHTTPSConnection(
            _FakeHTTPResponse(status=204, reason="No Content", headers=[])
        )
        monkeypatch.setattr(bridge, "_open_upstream_connection", lambda h, p, to: c_204)
        head, body = _split_http(
            _raw_http(port, b"GET /v1/models HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
        )
        assert " 204 " in head.splitlines()[0]
        assert "Transfer-Encoding: chunked" not in head
        assert body == b""

        c_304 = _FakeHTTPSConnection(
            _FakeHTTPResponse(
                status=304, reason="Not Modified", headers=[("ETag", '"example"')]
            )
        )
        monkeypatch.setattr(bridge, "_open_upstream_connection", lambda h, p, to: c_304)
        head, body = _split_http(
            _raw_http(port, b"GET /v1/models HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
        )
        assert " 304 " in head.splitlines()[0]
        assert 'ETag: "example"' in head
        assert "Transfer-Encoding: chunked" not in head
        assert body == b""

        # Upstream exception before headers returns sanitized 502.
        c_err = _FakeHTTPSConnection(
            _FakeHTTPResponse(),
            request_exc=http.client.HTTPException(f"token={secret}"),
        )
        monkeypatch.setattr(bridge, "_open_upstream_connection", lambda h, p, to: c_err)
        head, body = _split_http(
            _raw_http(port, b"GET /v1/models HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
        )
        assert " 502 " in head.splitlines()[0]
        assert secret.encode("utf-8") not in body

        # Mid-stream exception after headers does NOT inject 502 into chunked body.
        c_mid = _FakeHTTPSConnection(
            _FakeHTTPResponse(
                status=200, chunks=[b"part1"], stream_exc=socket.timeout("boom")
            )
        )
        monkeypatch.setattr(bridge, "_open_upstream_connection", lambda h, p, to: c_mid)
        head, body = _split_http(
            _raw_http(port, b"GET /v1/models HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
        )
        assert " 200 " in head.splitlines()[0]
        assert b"part1" in body
        assert b"xai upstream error" not in body
        assert not body.endswith(b"0\r\n\r\n")

        # Oversized streamed response aborts without terminating chunk.
        monkeypatch.setattr(bridge, "_MAX_RESPONSE_BYTES", 8)
        c_big = _FakeHTTPSConnection(
            _FakeHTTPResponse(status=200, chunks=[b"12345", b"67890"])
        )
        monkeypatch.setattr(bridge, "_open_upstream_connection", lambda h, p, to: c_big)
        head, body = _split_http(
            _raw_http(port, b"GET /v1/models HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
        )
        assert " 200 " in head.splitlines()[0]
        assert not body.endswith(b"0\r\n\r\n")
    finally:
        srv.shutdown()
        srv.server_close()
        t.join(timeout=2)


def test_http_concurrency_busy_and_log_message_safety(
    capsys: pytest.CaptureFixture[str],
) -> None:
    srv, t, port = _start_server(max_concurrent=1)
    try:
        assert srv._conn_semaphore.acquire(blocking=False) is True
        try:
            head, _ = _split_http(
                _raw_http(port, b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
            )
            assert " 404 " in head.splitlines()[0]
            head, _ = _split_http(
                _raw_http(port, b"GET /v1/models HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
            )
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


def _load_bridge_without_shared(
    monkeypatch: pytest.MonkeyPatch, tmp_path: pathlib.Path
) -> Any:
    """Load a fresh bridge copy whose directory has no ``diag_redact.py`` (standalone copy)."""
    solo_dir = tmp_path / "solo"
    solo_dir.mkdir(exist_ok=True)
    solo = solo_dir / "xai_oauth_bridge.py"
    shutil.copyfile(_SCRIPT_PATH, solo)
    spec = importlib.util.spec_from_file_location("xai_oauth_bridge_solo_mod", solo)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    monkeypatch.setitem(sys.modules, spec.name, mod)
    spec.loader.exec_module(mod)
    return mod


def test_sanitize_diagnostic_delegates_to_shared_diag_redact() -> None:
    bin_dir = str(_REPO_ROOT / "bin")
    if bin_dir not in sys.path:
        sys.path.insert(0, bin_dir)
    import diag_redact

    assert bridge._shared_sanitize_diagnostic is diag_redact.sanitize_diagnostic
    with mock.patch.object(
        bridge, "_shared_sanitize_diagnostic", wraps=diag_redact.sanitize_diagnostic
    ) as spy:
        assert bridge.sanitize_diagnostic("hello", max_len=64) == "hello"
        spy.assert_called_once_with("hello", max_len=None, single_line=True)
    with mock.patch.object(
        bridge, "_shared_sanitize_diagnostic", return_value="scrubbed"
    ) as spy:
        assert bridge.sanitize_diagnostic("x", max_len=8) == "scrubbed"
        spy.assert_called_once_with("x", max_len=None, single_line=True)
    assert bridge.sanitize_diagnostic(None) == ""
    assert bridge.sanitize_diagnostic("abc", max_len=0) == ""
    with pytest.raises(TypeError):
        bridge.sanitize_diagnostic("x", max_len=True)
    # Shared engine handles general classes; bridge also masks bare xai- tokens while preserving service names.
    tok = _join("xai-", "dlg", "0123", "4567", "89ab", "cdef")
    out = bridge.sanitize_diagnostic(
        f"Authorization: Bearer {tok}\x1b[31m\u202e", max_len=128
    )
    assert tok not in out and "\x1b" not in out and "\u202e" not in out
    assert (
        bridge.sanitize_diagnostic(f"bare {tok} here", max_len=128)
        == "bare [REDACTED] here"
    )
    straddle = _join("a ", "xai-", "123456789012")
    assert "xai-123" not in bridge.sanitize_diagnostic(straddle, max_len=15)
    assert bridge.sanitize_diagnostic(straddle, max_len=15) == "a [REDACTED]"
    assert bridge.sanitize_diagnostic(straddle, max_len=8) == "a ..."
    assert (
        bridge.sanitize_diagnostic("xai-oauth-bridge started", max_len=128)
        == "xai-oauth-bridge started"
    )
    assert not hasattr(bridge, "_redact_uri_creds") and not hasattr(
        bridge, "_redact_kv_and_query_params"
    )


def test_sanitize_diagnostic_standalone_fallback(
    monkeypatch: pytest.MonkeyPatch, tmp_path: pathlib.Path
) -> None:
    solo = _load_bridge_without_shared(monkeypatch, tmp_path)
    assert solo._shared_sanitize_diagnostic is None
    san = solo.sanitize_diagnostic
    tok = _join("xai-", "solo", "0123", "4567", "89ab", "cdef")
    pw = "S3cretPw99"
    assert san(None) == "" and san("") == ""
    assert san("GET /v1/models 200 OK") == "GET /v1/models 200 OK"
    assert san("contact ops@example.com") == "contact ops@example.com"
    assert san("https://example.com/@alice") == "https://example.com/@alice"
    assert san("xai-oauth-bridge ready") == "xai-oauth-bridge ready"
    straddle = _join("a ", "xai-", "123456789012")
    assert "xai-123" not in san(straddle, max_len=15)
    assert san(straddle, max_len=15) == "a [REDACTED]"
    assert san(straddle, max_len=8) == "a ..."
    assert san("ok\x9d0;title\x9cdone") == "okdone"
    assert san(b"ok\x1b[31mdone") == "okdone"
    assert san(memoryview(b"token=abc123")) == "token=[REDACTED]"
    probes = [
        f"https://alice:{pw}@example.com/v1",
        f"curl --user alice:{pw} https://example.com",
        f"curl -u alice:{pw} https://example.com",
        f"curl -u 'alice:{pw}' https://example.com",
        f"Authorization: Bearer {pw}",
        f"Authorization:\nBearer {pw}",
        f"say Bearer\n{pw} now",
        f'{{"Authorization": "Bearer {pw}"}}',
        f'{{\\"password\\": \\"{pw}\\"}}',
        f"password={pw}&x=1",
        f"password: '{pw}'",
        f"foo=token={pw}",
        f"to\x1b[31mk\u200ben={pw}",
        f"x {tok} y",
        f"https://hooks.slack.com/services/T0/B0/{pw}",
        _join(
            "-----BEGIN ",
            "PRIVATE KEY",
            "-----\n",
            pw,
            "\n-----END ",
            "PRIVATE KEY",
            "-----",
        ),
        _join("-----BEGIN ", "PRIVATE KEY", "-----\n", pw),
    ]
    for raw in probes:
        out = san(raw, max_len=512)
        assert pw not in out and tok not in out, (raw, out)
        assert "\x1b" not in out and "\u200b" not in out and "\n" not in out
    assert san(f"token={pw}") == "token=[REDACTED]"
    assert san(f"Authorization: Bearer {pw}") == "Authorization: [REDACTED]"
    assert san("a\r\nb\u2028c\ud800d") == "a b cd"
    with pytest.raises(TypeError):
        san("x", max_len=True)
    assert san("abc", max_len=0) == ""

    class _Hostile:
        def __str__(self) -> str:
            raise RuntimeError("boom")

    assert san(_Hostile()) == "<unprintable>"

    # Atomic truncation: a cut never lands inside a [REDACTED] or [REDACTED_PEM] marker.
    for limit in range(1, 40):
        out = san(f"password={pw} trailing words here", max_len=limit)
        assert "[REDACT" not in out or "[REDACTED]" in out, (limit, out)
        assert len(out) <= limit
    pem_raw = _join(
        "k ",
        "-----BEGIN ",
        "PRIVATE KEY",
        "-----\n",
        pw,
        "\n-----END ",
        "PRIVATE KEY",
        "-----",
        " end",
    )
    for limit in range(1, 30):
        out = san(pem_raw, max_len=limit)
        assert "[REDACT" not in out or "[REDACTED_PEM]" in out, (limit, out)
        assert len(out) <= limit
    assert san("x" * 50, max_len=10) == "xxxxxxx..."
    # Oversized input is withheld in full.
    big = "a " * 40000 + _join("sk-", "proj-", "0123", "4567", "89ab", "cdef")
    assert san(big, max_len=64) == "[diagnostic withheld: input exceeds limit]"


def test_sanitize_diagnostic_standalone_fallback_is_linear(
    monkeypatch: pytest.MonkeyPatch, tmp_path: pathlib.Path
) -> None:
    solo = _load_bridge_without_shared(monkeypatch, tmp_path)
    pem = _join("-----BEGIN ", "PRIVATE KEY", "-----")
    inputs = [
        "\x1b[31;" * 15000,
        "\x1b]0;" + "a" * 60000,
        "\x1bP" + "a" * 60000,
        "\x1b" * 60000,
        "https://" + "a:" * 30000,
        "https://" + "a" * 60000 + "@h",
        "://" * 20000,
        "user:" * 12000 + "@/",
        "Authorization: Bearer " + "a" * 60000,
        "?token=" + "a" * 60000,
        "token=" * 10000,
        "a=b=" * 15000,
        '"' * 60000 + "token=",
        pem * 5000,
        "Bearer " * 8000,
        "sk-" * 20000,
        "eyJ-" * 15000,
        "-u" * 30000 + ":",
        ": --user" + "=" * 50000,
        "a" * 50000 + ":",
        "--user " * 8000 + ":",
        "x" * 100000,
    ]
    for idx, sample in enumerate(inputs):
        t0 = time.process_time()
        out = solo.sanitize_diagnostic(sample, max_len=512)
        dt = time.process_time() - t0
        assert dt < 0.5, f"fallback input #{idx} took {dt:.3f}s CPU"
        assert len(out) <= 512


def test_shared_redactor_adversarial_inputs_stay_bounded() -> None:
    # Thin smoke check only: the exhaustive engine and timing suite lives in tests/test_diag_redact.py.
    for sample in (
        "\x1b[31;" * 15000,
        "https://" + "a:" * 30000,
        "token=" * 10000,
        "x" * 100000,
    ):
        t0 = time.process_time()
        out = bridge.sanitize_diagnostic(sample, max_len=512)
        assert time.process_time() - t0 < 0.5
        assert len(out) <= 512


@pytest.mark.parametrize("factory", [str, lambda s: s.encode(), lambda s: bytearray(s.encode()),
                                     lambda s: memoryview(s.encode())])
def test_oversized_diagnostics_withhold_entire_input(
    factory, monkeypatch: pytest.MonkeyPatch, tmp_path: pathlib.Path
) -> None:
    solo = _load_bridge_without_shared(monkeypatch, tmp_path)
    sample = factory("prefix-must-not-survive " + "z" * bridge._FALLBACK_RAW_CAP)
    for module in (bridge, solo):
        assert module.sanitize_diagnostic(sample) == "[diagnostic withheld: input exceeds limit]"
        assert "prefix-must-not-survive" not in module.sanitize_diagnostic(sample, max_len=16)


def test_shared_bridge_masks_vendor_value_before_final_truncation() -> None:
    vendor_value = _join("xai-", "demo", "0123", "4567", "89ab", "cdef")
    with mock.patch.object(
        bridge, "_shared_sanitize_diagnostic", side_effect=[vendor_value, "bounded"]
    ) as spy:
        assert bridge.sanitize_diagnostic("input", max_len=8) == "bounded"
    assert spy.call_args_list == [
        mock.call("input", max_len=None, single_line=True),
        mock.call("[REDACTED]", max_len=8, single_line=True),
    ]


@pytest.mark.parametrize("standalone", [False, True])
def test_bridge_assignment_masks_in_both_modes(
    monkeypatch: pytest.MonkeyPatch, tmp_path: pathlib.Path, standalone: bool
) -> None:
    module = _load_bridge_without_shared(monkeypatch, tmp_path) if standalone else bridge
    for key in ("session", "code", "state", "password"):
        benign = r'{"' + key + r'":"example\"trailing"}'
        output = module.sanitize_diagnostic(benign)
        assert "example" not in output and "trailing" not in output
        assert "[REDACTED]" in output


def test_duplicate_content_type_is_invalid() -> None:
    from email.message import Message

    headers = Message()
    headers.add_header("Content-Type", "text/plain")
    headers.add_header("content-type", "text/plain")
    assert bridge._validate_and_collect_request_headers(headers) == (
        None,
        "duplicate Content-Type header",
    )


def test_head_error_has_no_response_body() -> None:
    srv, t, port = _start_server()
    try:
        head, body = _split_http(
            _raw_http(port, b"HEAD /v1/models HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
        )
        assert " 501 " in head.splitlines()[0]
        assert not body
    finally:
        srv.shutdown()
        srv.server_close()
        t.join(timeout=2)
