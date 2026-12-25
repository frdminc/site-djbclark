"""Hermetic tests for skills/greptile/scripts/greptile-gate.py."""

from __future__ import annotations

import ast
import importlib.util
import io
import json
import os
import stat
import subprocess
import sys
import time
import urllib.error
import urllib.request
from email.message import Message
from pathlib import Path
from typing import Any

import pytest

SCRIPT_PATH = Path(__file__).resolve().parent.parent / "skills" / "greptile" / "scripts" / "greptile-gate.py"


def _join(*parts: str) -> str:
    return "".join(parts)


class _StrSub(str):
    pass


class _BytesSub(bytes):
    pass


@pytest.fixture()
def gate():
    spec = importlib.util.spec_from_file_location("greptile_gate_under_test", str(SCRIPT_PATH))
    if spec is None or spec.loader is None:
        raise RuntimeError("failed to load greptile-gate.py spec")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def _make_fake_key() -> str:
    return _join("grp", "test", "val", "9876543210", "abcdef")


def _make_fake_token(tag: str = "one") -> str:
    return _join("tok", "Val", "Zz", tag, "012345")


class _FakeResp:
    def __init__(
        self,
        body: bytes,
        *,
        content_type: str = "application/json",
        content_length: str | None = None,
        chunk_size: int | None = None,
    ) -> None:
        self._buf = io.BytesIO(body)
        self._chunk_size = chunk_size
        self.headers = Message()
        if content_type:
            self.headers["Content-Type"] = content_type
        if content_length is not None:
            self.headers["Content-Length"] = content_length

    def read(self, amt: int = -1) -> bytes:
        if self._chunk_size is not None and (amt < 0 or amt > self._chunk_size):
            amt = self._chunk_size
        return self._buf.read(amt)

    def __enter__(self):
        return self

    def __exit__(self, *args: object) -> None:
        pass


class _FakeOpener:
    def __init__(self, responses: list[Any]) -> None:
        self._responses = list(responses)
        self.requests: list[urllib.request.Request] = []
        self.timeouts: list[float | None] = []

    def open(self, req: urllib.request.Request, timeout: float | None = None) -> Any:
        self.requests.append(req)
        self.timeouts.append(timeout)
        item = self._responses.pop(0)
        if isinstance(item, BaseException):
            raise item
        return item


def _rpc_json(rid: int, payload: Any, *, is_error: bool = False) -> bytes:
    text = payload if isinstance(payload, str) else json.dumps(payload)
    body = {
        "jsonrpc": "2.0",
        "id": rid,
        "result": {"content": [{"type": "text", "text": text}], "isError": is_error},
    }
    return json.dumps(body).encode("utf-8")


# --------------------------------------------------------------------------- CLI & MCP contract


def test_trigger_cli_contract(gate, monkeypatch, capsys):
    key = _make_fake_key()
    monkeypatch.setenv("GREPTILE_API_KEY", key)
    opener = _FakeOpener([_FakeResp(_rpc_json(1, {"ok": True})), _FakeResp(_rpc_json(2, {"triggered": True}))])
    monkeypatch.setattr(gate, "_build_opener", lambda: opener)
    monkeypatch.setattr(sys, "argv", ["greptile-gate.py", "trigger", "229", "frdminc/site-djbclark", "main"])

    gate.main()

    out = capsys.readouterr().out.strip()
    assert json.loads(out) == {"ok": True}
    assert len(opener.requests) == 2
    assert opener.requests[0].full_url == gate.URL
    assert opener.requests[0].get_header("Authorization") == _join("Bea", "rer ", key)
    sent0 = json.loads(opener.requests[0].data.decode("utf-8"))
    sent1 = json.loads(opener.requests[1].data.decode("utf-8"))
    assert sent0["method"] == "initialize"
    assert sent1["method"] == "tools/call"
    assert sent1["params"]["name"] == "trigger_code_review"
    assert sent1["params"]["arguments"] == {
        "name": "frdminc/site-djbclark",
        "remote": "github",
        "defaultBranch": "main",
        "prNumber": 229,
    }


def test_status_cli_none_running_and_completed(gate, monkeypatch, capsys):
    key = _make_fake_key()
    monkeypatch.setenv("GREPTILE_API_KEY", key)

    # NONE
    op_none = _FakeOpener([_FakeResp(_rpc_json(1, {})), _FakeResp(_rpc_json(2, {"codeReviews": []}))])
    monkeypatch.setattr(gate, "_build_opener", lambda: op_none)
    monkeypatch.setattr(sys, "argv", ["greptile-gate.py", "status", "42"])
    gate.main()
    assert json.loads(capsys.readouterr().out.strip()) == {"status": "NONE"}

    # RUNNING (does not call get_code_review)
    op_run = _FakeOpener(
        [
            _FakeResp(_rpc_json(1, {})),
            _FakeResp(_rpc_json(2, {"codeReviews": [{"status": "RUNNING", "id": "rev-1", "createdAt": "2026-11-01T12:00:00Z"}]})),
        ]
    )
    monkeypatch.setattr(gate, "_build_opener", lambda: op_run)
    gate.main()
    assert json.loads(capsys.readouterr().out.strip()) == {
        "status": "RUNNING",
        "id": "rev-1",
        "created": "2026-11-01T12:00:00Z",
        "score": None,
    }
    assert len(op_run.requests) == 2

    # COMPLETED with score
    op_done = _FakeOpener(
        [
            _FakeResp(_rpc_json(1, {})),
            _FakeResp(_rpc_json(2, {"codeReviews": [{"status": "COMPLETED", "id": 123, "createdAt": "2026-11-01T12:00:00Z"}]})),
            _FakeResp(_rpc_json(2, {"codeReview": {"body": "Summary\nConfidence Score: 4 / 5\nDone"}})),
        ]
    )
    monkeypatch.setattr(gate, "_build_opener", lambda: op_done)
    gate.main()
    assert json.loads(capsys.readouterr().out.strip()) == {
        "status": "COMPLETED",
        "id": "123",
        "created": "2026-11-01T12:00:00Z",
        "score": 4,
    }

    # COMPLETED with missing id must not call get_code_review with "None"
    op_noid = _FakeOpener(
        [
            _FakeResp(_rpc_json(1, {})),
            _FakeResp(_rpc_json(2, {"codeReviews": [{"status": "COMPLETED", "id": None, "createdAt": "2026-11-01T12:00:00Z"}]})),
        ]
    )
    monkeypatch.setattr(gate, "_build_opener", lambda: op_noid)
    gate.main()
    assert json.loads(capsys.readouterr().out.strip()) == {
        "status": "COMPLETED",
        "id": "",
        "created": "2026-11-01T12:00:00Z",
        "score": None,
    }
    assert len(op_noid.requests) == 2


def test_status_malformed_review_body_and_plain_text_tool(gate, monkeypatch, capsys):
    key = _make_fake_key()
    monkeypatch.setenv("GREPTILE_API_KEY", key)
    op = _FakeOpener(
        [
            _FakeResp(_rpc_json(1, "plain-ok")),
            _FakeResp(_rpc_json(2, {"codeReviews": [{"status": "COMPLETED", "id": "r2", "createdAt": None}]})),
            _FakeResp(_rpc_json(2, {"codeReview": {"body": 999}})),
        ]
    )
    monkeypatch.setattr(gate, "_build_opener", lambda: op)
    monkeypatch.setattr(sys, "argv", ["greptile-gate.py", "status", "7"])
    gate.main()
    assert json.loads(capsys.readouterr().out.strip()) == {"status": "COMPLETED", "id": "r2", "created": None, "score": None}

    op_txt = _FakeOpener([_FakeResp(_rpc_json(1, "OK"))])
    monkeypatch.setattr(gate, "_build_opener", lambda: op_txt)
    assert gate.mcp("initialize", {}) == {"text": "OK"}


def test_sse_matching_id_multiline_and_u2028(gate, monkeypatch):
    key = _make_fake_key()
    monkeypatch.setenv("GREPTILE_API_KEY", key)
    payload_obj = {"jsonrpc": "2.0", "id": 2, "result": {"content": [{"type": "text", "text": '{"msg":"a\u2028b"}'}]}}
    p_json = json.dumps(payload_obj, ensure_ascii=False)
    sse = (
        ": keepalive\r\n"
        "event: message\r\n"
        'data: {"jsonrpc":"2.0","method":"notifications/progress","params":{"p":1}}\r\n\r\n'
        "event: message\r\n"
        f"data: {p_json[:28]}\r\n"
        f"data:{p_json[28:]}\r\n\r\n"
        "event: message\r\n"
        'data: {"jsonrpc":"2.0","method":"notifications/progress","params":{"p":2}}\r\n\r\n'
    ).encode()
    op = _FakeOpener([_FakeResp(sse, content_type="text/event-stream; charset=utf-8")])
    monkeypatch.setattr(gate, "_build_opener", lambda: op)
    res = gate.tool("list_code_reviews", {"limit": 1})
    assert res == {"msg": "a\u2028b"}


def test_sse_no_matching_id_rejected(gate):
    sse = 'data: {"jsonrpc":"2.0","id":99,"result":{}}\n\n'
    with pytest.raises(ValueError, match="no matching"):
        gate._parse_mcp_response(sse, "text/event-stream", 2)


def test_disallowed_method_tool_and_rid(gate, monkeypatch):
    monkeypatch.setenv("GREPTILE_API_KEY", _make_fake_key())
    with pytest.raises(ValueError, match="method"):
        gate.mcp("tools/list")
    with pytest.raises(ValueError, match="tool"):
        gate.tool("delete_everything", {})
    bad_rid: Any = True
    with pytest.raises(ValueError, match="request id"):
        gate.mcp("initialize", rid=bad_rid)


def test_unknown_command_and_subprocess_isolated_errors(gate, monkeypatch):
    monkeypatch.setattr(sys, "argv", ["greptile-gate.py", "bogus", "1"])
    with pytest.raises(SystemExit) as exc:
        gate.main()
    assert str(exc.value) == "unknown command bogus"

    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": "/tmp"}
    proc = subprocess.run(
        [sys.executable, "-I", str(SCRIPT_PATH), "bogus\x1b[31m", "1"],
        env=env,
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    assert proc.returncode == 1
    assert "\x1b" not in proc.stdout
    assert "\x1b" not in proc.stderr
    err = json.loads(proc.stdout.strip())
    assert err["error"] == "ValueError"


def test_cli_error_scrubs_api_key_and_bearer(gate):
    key = _make_fake_key()
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": "relative/home", "GREPTILE_API_KEY": key}
    proc = subprocess.run(
        [sys.executable, "-I", str(SCRIPT_PATH), "status", "1"],
        env=env,
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    assert proc.returncode == 1
    err = json.loads(proc.stdout.strip())
    assert err["error"] == "ValueError"
    assert key not in proc.stdout


def test_http_error_and_rpc_error_scrub_secret(gate, monkeypatch):
    key = _make_fake_key()
    monkeypatch.setenv("GREPTILE_API_KEY", key)
    hdr = Message()
    http_err = urllib.error.HTTPError(gate.URL, 401, _join("bad ", key, " ", "Bea", "rer ", _make_fake_token("hdr")), hdr, io.BytesIO(b""))
    monkeypatch.setattr(gate, "_build_opener", lambda: _FakeOpener([http_err]))
    with pytest.raises(RuntimeError) as exc_info:
        gate.mcp("initialize", {})
    assert key not in str(exc_info.value)
    assert _make_fake_token("hdr") not in str(exc_info.value)
    assert "[REDACTED]" in str(exc_info.value)

    rpc_err = json.dumps({"jsonrpc": "2.0", "id": 1, "error": {"code": -32000, "message": _join("echo ", key)}}).encode("utf-8")
    monkeypatch.setattr(gate, "_build_opener", lambda: _FakeOpener([_FakeResp(rpc_err)]))
    with pytest.raises(RuntimeError) as exc_info2:
        gate.mcp("initialize", {})
    assert key not in str(exc_info2.value)

    is_err_resp = _rpc_json(1, _join("tool leak ", key), is_error=True)
    monkeypatch.setattr(gate, "_build_opener", lambda: _FakeOpener([_FakeResp(is_err_resp)]))
    with pytest.raises(RuntimeError) as exc_info3:
        gate.mcp("initialize", {})
    assert key not in str(exc_info3.value)


def test_no_redirect_handler_and_endpoint_validation(gate):
    handler = gate._NoRedirectHandler()
    req = urllib.request.Request(gate.URL, method="POST")
    for code in (301, 302, 307, 308):
        with pytest.raises(urllib.error.HTTPError) as exc_info:
            handler.redirect_request(req, None, code, "Moved", Message(), "https://evil.example/steal")
        assert exc_info.value.code == code
        assert "redirects are not allowed" in exc_info.value.reason

    assert gate.validate_endpoint_url("https://api.greptile.com/mcp") == "https://api.greptile.com/mcp"
    for bad in (
        "http://api.greptile.com/mcp",
        "https://evil.example/mcp",
        "https://api.greptile.com:8443/mcp",
        _join("https://", "u:p", "@api.greptile.com/mcp"),
        "https://api.greptile.com/mcp?x=1",
        "https://api.greptile.com/mcp#frag",
        "https://api.greptile.com/other",
    ):
        with pytest.raises(ValueError):
            gate.validate_endpoint_url(bad)

    opener = gate._build_opener()
    assert any(isinstance(h, gate._NoRedirectHandler) for h in opener.handlers)


def test_bounded_utf8_read_and_deadline(gate):
    assert gate._read_bounded_utf8(_FakeResp(b"hello", chunk_size=2), max_bytes=10) == "hello"

    with pytest.raises(ValueError, match="maximum allowed size"):
        gate._read_bounded_utf8(_FakeResp(b"a", content_length="100"), max_bytes=10)

    with pytest.raises(ValueError, match="maximum allowed size"):
        gate._read_bounded_utf8(_FakeResp(b"x" * 11, content_length="5", chunk_size=3), max_bytes=10)

    with pytest.raises(UnicodeDecodeError):
        gate._read_bounded_utf8(_FakeResp(b"\xff\xfe"), max_bytes=10)

    with pytest.raises(TimeoutError, match="deadline"):
        gate._read_bounded_utf8(_FakeResp(b"hello"), max_bytes=10, deadline=time.monotonic() - 1.0)

    class _BadChunkResp:
        headers = Message()

        def read(self, _amt: int) -> Any:
            return "not-bytes"

    with pytest.raises(ValueError, match="non-bytes"):
        gate._read_bounded_utf8(_BadChunkResp(), max_bytes=10)


def test_socket_timeout_maps_cleanly(gate, monkeypatch):
    import socket

    monkeypatch.setenv("GREPTILE_API_KEY", _make_fake_key())
    monkeypatch.setattr(gate, "_build_opener", lambda: _FakeOpener([socket.timeout("slow")]))
    with pytest.raises(TimeoutError, match="timed out"):
        gate.mcp("initialize", {})


# --------------------------------------------------------------------------- JSON pre-parse guard


def test_json_guard_rejects_bad_inputs(gate):
    assert gate.parse_json_strict(b'{"a": [1, true, null, "x\\u0041"]}') == {"a": [1, True, None, "xA"]}
    assert gate.parse_json_strict(r'"a\\"') == "a\\"
    assert gate.parse_json_strict(json.dumps("\\" * 500 + "end")) == "\\" * 500 + "end"

    with pytest.raises(gate._JsonGuardError, match="size"):
        gate.parse_json_strict(b"{}" + b" " * 20, max_bytes=10)
    with pytest.raises(gate._JsonGuardError, match="size"):
        gate.parse_json_strict("\u00e9" * 6, max_bytes=10)
    with pytest.raises(TypeError):
        gate.parse_json_strict(_BytesSub(b"{}"))
    with pytest.raises(TypeError):
        gate.parse_json_strict(_StrSub("{}"))
    with pytest.raises(UnicodeDecodeError):
        gate.parse_json_strict(b'"\xff"')
    with pytest.raises(UnicodeEncodeError):
        gate.parse_json_strict('"\ud800"')
    for bad_surr in (
        r'"\uD800"',
        r'"\uDC00"',
        r'"\udfff"',
        r'"\uD800\u0041"',
        r'"\uD800\uD800"',
        r'"\uDC00\uD800"',
        r'{"\uD800": 1}',
        r'{"k": ["\uD83D\uDE00\uD800"]}',
    ):
        with pytest.raises(gate._JsonGuardError, match="surrogate"):
            gate.parse_json_strict(bad_surr)
    assert gate.parse_json_strict(r'"\uD83D\uDE00"') == "\U0001f600"
    assert gate.parse_json_strict(r'{"\uD83D\uDE00": "\uD83D\uDE80"}') == {"\U0001f600": "\U0001f680"}
    assert gate.parse_json_strict(r'"\\uD800"') == r"\uD800"
    with pytest.raises(gate._JsonGuardError, match="depth"):
        gate.parse_json_strict("[" * 65 + "]" * 65, max_depth=64)
    with pytest.raises(gate._JsonGuardError, match="node count"):
        gate.parse_json_strict("[" + ",".join(["0"] * 30) + "]", max_nodes=20)
    with pytest.raises(gate._JsonGuardError, match="duplicate"):
        gate.parse_json_strict('{"a": 1, "a": 2}')
    with pytest.raises(gate._JsonGuardError, match="duplicate"):
        gate.parse_json_strict('{"a": 1, "\\u0061": 2}')
    with pytest.raises(gate._JsonGuardError, match="non-finite"):
        gate.parse_json_strict('{"x": NaN}')
    with pytest.raises(gate._JsonGuardError, match="non-finite"):
        gate.parse_json_strict('{"x": Infinity}')
    with pytest.raises(gate._JsonGuardError, match="non-finite"):
        gate.parse_json_strict('{"x": -Infinity}')
    with pytest.raises(gate._JsonGuardError, match="non-finite"):
        gate.parse_json_strict('{"x": 1e309}')
    with pytest.raises(gate._JsonGuardError, match="non-finite"):
        gate.parse_json_strict('{"x": -1e309}')
    with pytest.raises(gate._JsonGuardError, match="length"):
        gate.parse_json_strict('{"x": ' + "9" * 200 + "}")
    with pytest.raises(gate._JsonGuardError, match="unterminated"):
        gate.parse_json_strict('"abc\\')
    with pytest.raises(gate._JsonGuardError, match="unterminated"):
        gate.parse_json_strict('"abc\\"')
    with pytest.raises(gate._JsonGuardError, match="unclosed"):
        gate.parse_json_strict('{"a": [1, 2')
    with pytest.raises(gate._JsonGuardError, match="mismatched"):
        gate.parse_json_strict('{"a": [1, 2}')
    with pytest.raises(gate._JsonGuardError, match="empty"):
        gate.parse_json_strict("   \t\n  ")


def test_tool_text_json_guard_error_not_swallowed(gate, monkeypatch):
    monkeypatch.setenv("GREPTILE_API_KEY", _make_fake_key())
    bad = _rpc_json(1, '{"a":1,"a":2}')
    monkeypatch.setattr(gate, "_build_opener", lambda: _FakeOpener([_FakeResp(bad)]))
    with pytest.raises(gate._JsonGuardError, match="duplicate"):
        gate.mcp("initialize", {})


# --------------------------------------------------------------------------- validation


def test_validation_guards(gate):
    for bad in (
        "",
        "a\x00b",
        "a\x1b[31mb",
        "a\x9b31mb",
        "a\nb",
        "a\u200bb",
        "a\u202eb",
        "a\ud800b",
        "a\u2028b",
        "a\u2029b",
        _StrSub("valid"),
        123,
    ):
        with pytest.raises(ValueError):
            gate.validate_text(bad, "FIELD")

    assert gate.validate_home("/tmp/example") == "/tmp/example"
    assert gate.validate_home("/tmp/a..b") == "/tmp/a..b"
    for bad_home in (
        "",
        "relative/dir",
        "./here",
        "/tmp/../etc",
        "/tmp/..",
        "/..",
        "/a/b/../c",
        "/tmp\\..\\etc",
        "/tmp/\x00x",
        "/tmp/\x1b[0m",
        _StrSub("/tmp/ok"),
    ):
        with pytest.raises(ValueError):
            gate.validate_home(bad_home)

    for bad_pr in ("0", "-1", "+1", "1_0", " 1", "1 ", "abc", "\u0662", "1000000001"):
        with pytest.raises(ValueError):
            gate.validate_pr(bad_pr)
    assert gate.validate_pr("229") == 229

    for bad_repo in ("noslash", "a/b/c", "../repo", "owner/..", "owner/repo\n"):
        with pytest.raises(ValueError):
            gate.validate_repo(bad_repo)
    assert gate.validate_repo("frdminc/site-djbclark") == "frdminc/site-djbclark"

    for bad_branch in ("-bad", "/bad", "bad/", "bad.", "bad.lock", "a..b", "a@{1}", "a//b", "a b", "a\\b"):
        with pytest.raises(ValueError):
            gate.validate_branch(bad_branch)
    assert gate.validate_branch("feature/test-1") == "feature/test-1"

    for bad_key in ("", "bad key", "k\r\nX-Inject: 1", "k\x1b[31m", "k" * 513, _StrSub("abcdef")):
        with pytest.raises(ValueError):
            gate.validate_api_key(bad_key)

    assert gate.validate_review_id(None) == ""
    assert gate.validate_review_id(True) == ""
    assert gate.validate_review_id(-1) == ""
    assert gate.validate_review_id("bad\x1b[31mid") == ""
    assert gate.validate_review_id("rev-42") == "rev-42"
    assert gate.validate_review_id(42) == "42"


# --------------------------------------------------------------------------- Day-1 sanitizer


def _assert_sanitized_idempotent(gate, raw: str, forbidden: list[str]) -> str:
    once = gate.sanitize_diag(raw)
    twice = gate.sanitize_diag(once)
    assert once == twice, f"not idempotent:\nonce={once!r}\ntwice={twice!r}"
    for needle in forbidden:
        assert needle not in once, f"leaked {needle!r} in {once!r}"
    for ch in once:
        assert ord(ch) >= 0x20 and ord(ch) != 0x7F and not (0x80 <= ord(ch) <= 0x9F), f"control {ord(ch):#x} in {once!r}"
    return once


def test_sanitizer_preserves_benign(gate):
    for clean in ("COMPLETED", "2026-11-01T12:00:00Z", "review-123", "https://api.greptile.com/mcp?limit=5", "Basic auth failed"):
        assert gate.sanitize_diag(clean) == clean


def test_sanitizer_ansi_c1_controls_and_cf_bypass(gate):
    sec = _make_fake_token("ansi")
    raw = _join(
        "err \x1b[31mred\x1b[0m \x1b]0;title\x07 \x1bP1;dcs\x1b\\ ",
        "\x9b32mc1\x9b0m \x9d0;osc\x9c \x90dcs\x9c ",
        "Bea\u200brer ", sec, "\x00\x07\x7f\u202e\u2028\u2029\ud800",
    )
    out = _assert_sanitized_idempotent(gate, raw, [sec, "\x1b", "\x9b", "\x9d", "\x90", "\x00", "\u200b", "\u202e", "\u2028", "\u2029", "\ud800"])
    assert "red" in out
    assert "[REDACTED]" in out


def test_sanitizer_pem_blocks(gate):
    body = _join("AAAA", "BBBB", "CCCC", "secretBlockBody")
    begin = _join("-----", "BEGIN ", "TEST ", "KEY-----")
    end = _join("-----", "END ", "TEST ", "KEY-----")
    full = f"before\n{begin}\n{body}\n{end}\nafter"
    out = _assert_sanitized_idempotent(gate, full, [body, "BEGIN"])
    assert "before" in out and "after" in out

    unclosed = f"{begin}\n{body}\nextra"
    _assert_sanitized_idempotent(gate, unclosed, [body, "BEGIN"])
    _assert_sanitized_idempotent(gate, f"{begin.lower()}\n{body}", [body])


def test_sanitizer_auth_schemes_and_headers(gate):
    tok = _make_fake_token("auth")
    # Bearer, Basic, Digest, Hawk (st_hawk), OAuth, SigV4, custom
    _assert_sanitized_idempotent(gate, _join("Bea", "rer ", tok), [tok])
    _assert_sanitized_idempotent(gate, _join("Bas", "ic ", "dXNlcjp", "wYXNz"), [_join("dXNlcjp", "wYXNz")])
    _assert_sanitized_idempotent(gate, _join("Dig", "est username=\"u\", response=\"", tok, "\""), [tok])
    _assert_sanitized_idempotent(
        gate,
        _join("Ha", "wk id=\"dh37\", ts=\"1353\", nonce=\"j4h3\", mac=\"", tok, "\""),
        [tok, "dh37"],
    )
    _assert_sanitized_idempotent(
        gate,
        _join("OAu", "th oauth_consumer_key=\"ck\", oauth_signature=\"", tok, "\""),
        [tok],
    )
    _assert_sanitized_idempotent(
        gate,
        _join("AWS4-", "HMAC-", "SHA256 ", "Credential=credVal123, Signature=", tok),
        [tok, "credVal123"],
    )
    _assert_sanitized_idempotent(gate, _join("Authorization: ", "CustomScheme ", tok), [tok])

    # auth_quoted, auth_json_esc, Cookie/Set-Cookie/X-API-Key/X-Auth-Token
    _assert_sanitized_idempotent(gate, _join('Authorization: "', "Bea", "rer ", tok, '"'), [tok])
    _assert_sanitized_idempotent(gate, _join('{"Authorization": "', "Bea", "rer ", tok, '", "ok": true}'), [tok])
    esc_json = _join('{\\"Authorization\\":\\"', "Bea", "rer ", tok, '\\",\\"ok\\":true}')
    esc_out = _assert_sanitized_idempotent(gate, esc_json, [tok])
    assert '\\"ok\\":true' in esc_out
    nested_esc = _join('{\\"Authorization\\":\\"', "Bea", 'rer \\\\\\"', tok, '\\\\\\"\\",\\"ok\\":1}')
    _assert_sanitized_idempotent(gate, nested_esc, [tok])

    for hdr in ("Cookie: ", "Set-Cookie: ", "X-API-Key: ", "X-Auth-Token: "):
        _assert_sanitized_idempotent(gate, _join(hdr, "sid=", tok), [tok])
        _assert_sanitized_idempotent(gate, _join('{"', hdr[:-2], '": "', tok, '", "ok": 1}'), [tok])

    # multiline_hdr / crlf_hdr idempotency
    _assert_sanitized_idempotent(gate, _join("Authorization: ", "Bea", "rer ", tok, "\r\n continuation\r\nX-Other: val"), [tok, "continuation"])
    _assert_sanitized_idempotent(gate, _join("Cookie: a=", tok, "\n b=2\nSafe: ok"), [tok])


def test_sanitizer_uri_query_encoded_and_smuggling(gate):
    tok = _make_fake_token("uri")
    pw = _join("p", "w", "987", "xyz")

    # q_key, q_pct5f, q_pct255f, matrix_jsess, bare_pct23, bare_pct2523, bare_q_acc_pct, eq_dbl_slash_*
    _assert_sanitized_idempotent(gate, _join("https://example.com/a?key=", tok, "&ok=1"), [tok])
    _assert_sanitized_idempotent(gate, _join("https://example.com/a?api%5fkey=", tok, "&ok=1"), [tok])
    _assert_sanitized_idempotent(gate, _join("https://example.com/a?api%255fkey=", tok, "&ok=1"), [tok])
    _assert_sanitized_idempotent(gate, _join("https://example.com/app;jsessionid=", tok, ";v=1"), [tok])
    _assert_sanitized_idempotent(gate, _join("foo%23token=", tok), [tok])
    _assert_sanitized_idempotent(gate, _join("foo%2523token=", tok), [tok])
    _assert_sanitized_idempotent(gate, _join("https://example.com/p?token=", tok, "%23tail"), [tok, "tail"])
    _assert_sanitized_idempotent(gate, _join("https://example.com/p%3faccess%5ftoken%3d", tok), [tok])
    _assert_sanitized_idempotent(gate, _join("https://example.com/p%253faccess%255ftoken%253d", tok), [tok])
    _assert_sanitized_idempotent(gate, _join("url=//", "user", ":", pw, "@example.com/p"), [pw])
    _assert_sanitized_idempotent(gate, _join("token=//", tok, "@example.com"), [tok])

    # at_slash_bare, slash_only_pw, empty_user_slash_pw
    _assert_sanitized_idempotent(gate, _join("https://", tok, "/@example.com"), [tok])
    _assert_sanitized_idempotent(gate, _join("https://", "usr", ":/", pw, "@example.com"), [pw])
    _assert_sanitized_idempotent(gate, _join("https://", ":/", pw, "@example.com"), [pw])

    # red_smug_* (bare_auth, auth_quote, dbl_slash, next_at, json_auth, dbl_brack, at_slash)
    _assert_sanitized_idempotent(gate, _join("Authorization: ", "[REDACTED] ", tok), [tok])
    _assert_sanitized_idempotent(gate, _join('Authorization: "[REDACTED]"', tok), [tok])
    _assert_sanitized_idempotent(gate, _join("https://[REDACTED]//", tok, "@example.com"), [tok])
    _assert_sanitized_idempotent(gate, _join("token=[REDACTED]//", tok), [tok])
    _assert_sanitized_idempotent(gate, _join("https://[REDACTED]@", tok, "@example.com"), [tok])
    _assert_sanitized_idempotent(gate, _join('{"Authorization":"[REDACTED]"', tok, ',"ok":1}'), [tok])
    _assert_sanitized_idempotent(gate, _join('{\\"Authorization\\":\\"[REDACTED]\\"', tok, '\\",\\"ok\\":1}'), [tok])
    _assert_sanitized_idempotent(gate, _join("token=[[REDACTED]]", tok, "&ok=1"), [tok])
    _assert_sanitized_idempotent(gate, _join("[[REDACTED]]", tok), [tok])
    _assert_sanitized_idempotent(gate, _join("https://[REDACTED]/@", tok), [tok])
    _assert_sanitized_idempotent(gate, _join("url=//[REDACTED]/@", tok), [tok])

    # dbl_brack_tok
    _assert_sanitized_idempotent(gate, _join("token=[[", tok, "]]&ok=1"), [tok])
    _assert_sanitized_idempotent(gate, _join("token=[[a]", tok, "]c&ok=1"), [tok])

    # slk_hook_st (multi-arg _join)
    hook_tok = _join("FAKE", "HOOK", "99887766")
    for path_seg in ("services/", "workflows/", "triggers/"):
        for host in ("hooks.slack.com/", "hooks.slack-gov.com/"):
            url = _join("https://", host, path_seg, "T00000000/", "B00000000/", hook_tok)
            _assert_sanitized_idempotent(gate, url, [hook_tok, "T00000000", "B00000000"])


def test_sanitizer_bare_and_encoded_uri_userinfo(gate):
    tok = _make_fake_token("encuri")
    pw = _join("Pw", "Val", "7412", "xyz")

    # bare_u_p_host
    for raw in (
        _join("alice", ":", pw, "@example.com/path"),
        _join("connect dbuser", ":", pw, "@db.example.com:5432/app"),
        _join("dsn=alice", ":", pw, "@127.0.0.1:6379"),
        _join("alice", ":", pw, "@[::1]:6379"),
        _join("alice", ":", pw, "@localhost:5432"),
        _join("alice", ":", pw, "@sub.example.com."),
        _join("alice:p@ss", ":", pw, "@example.com"),
        _join("foo=alice", ":", pw, "@example.com&ok=1"),
    ):
        _assert_sanitized_idempotent(gate, raw, [pw])
    assert _assert_sanitized_idempotent(gate, _join("foo=alice", ":", pw, "@example.com&ok=1"), [pw]) == "foo=[REDACTED]@example.com&ok=1"

    # enc_uri_pct1 & enc_uri_pct2 & mixed & pre-redacted uppercase preservation
    for raw in (
        _join("https%3A%2F%2Fuser%3A", pw, "%40example.com%2Fpath"),
        _join("https%3a%2f%2fuser:", pw, "%40example.com"),
        _join("https://user%3A", pw, "%40example.com/p"),
        _join("%2F%2Fuser%3A", pw, "%40example.com/p"),
        _join("user%3A", pw, "%40example.com"),
        _join("foo=user%3A", pw, "%40example.com&ok=1"),
        _join("https%3A%2F%2F[REDACTED]%2F%40", tok),
        _join("https%3A%2F%2F[REDACTED]%2F%2F", tok, "%40example.com"),
        _join("https%253A%252F%252Fuser%253A", pw, "%2540example.com%252Fpath"),
        _join("https://user%253A", pw, "%2540example.com/p"),
        _join("%252F%252Fuser%253A", pw, "%2540example.com"),
        _join("user%253A", pw, "%2540example.com"),
        _join("https%253a%252f%252f[REDACTED]%252f%2540", tok),
        _join("https%3A%2F%2Fuser%3A", pw, "@example.com"),
        _join("https://user:", pw, "%2540example.com/p"),
    ):
        _assert_sanitized_idempotent(gate, raw, [pw, tok])

    assert gate.sanitize_diag("https%3A%2F%2F[REDACTED]%40example.com") == "https%3A%2F%2F[REDACTED]%40example.com"
    assert gate.sanitize_diag("https%253A%252F%252F[REDACTED]%2540example.com") == "https%253A%252F%252F[REDACTED]%2540example.com"


def test_sanitizer_yaml_json_prefixes_jwt_cli_and_dbl_slash_red_sp(gate):
    tok = _make_fake_token("kv")
    pw = _join("Pw", "Kv", "9630", "abc")

    # yaml_secret, yaml_pw, json_token, json_apikey, json_pw
    for raw in (
        _join("secret: ", tok),
        _join('client_secret: "', tok, '"\nother: ok'),
        _join("api_secret: '", tok, "'"),
        _join("  - secret: ", tok),
        _join("password: ", pw),
        _join('db_password: "', pw, '"'),
        _join("passwd: ", pw),
        _join("pwd: ", pw),
        _join("pass: ", pw),
        _join("app.password: ", pw),
        _join("password = ", pw),
        _join("token: ", "Bea", "rer ", tok),
        _join("token: ", "Bas", "ic myword"),
        _join('{"token": "', tok, '", "ok": true}'),
        _join('{"access_token":"', tok, '","ok":1}'),
        _join('{\\"token\\":\\"', tok, '\\",\\"ok\\":true}'),
        _join('{"token" : "', tok, '", "ok": true}'),
        _join('{\\\\\\"token\\\\\\":\\\\\\"', tok, '\\\\\\"}'),
        _join('{"api_key": "', tok, '", "ok": true}'),
        _join('{"apiKey": "', tok, '"}'),
        _join('{"api-key": "', tok, '"}'),
        _join('{"apikey":"', tok, '"}'),
        _join('{\\"api_key\\":\\"', tok, '\\"}'),
        _join('{"password": "', pw, '", "ok": true}'),
        _join('{"passwd":"', pw, '"}'),
        _join('{\\"password\\":\\"', pw, '\\"}'),
        _join('{"password": "', pw, '"smug, "ok": 1}'),
    ):
        _assert_sanitized_idempotent(gate, raw, [tok, pw, "myword", "smug"])

    # Prefix tokens & JWT (multi-arg _join so dual Gitleaks+GitGuardian stays at 0)
    pfx_cases = [
        ("pfx_ghp", _join("gh", "p_", "AbCdEf", "0123456789", "ZzYyXx")),
        ("pfx_ghpat", _join("git", "hub_pat_", "11ABCDEF", "0123456789", "abcdef")),
        ("pfx_sk_proj", _join("sk", "-proj-", "AbCdEf", "0123456789", "WwVvUu")),
        ("pfx_sk_ant", _join("sk", "-ant-", "api03-", "AbCdEf", "0123456789")),
        ("pfx_xai", _join("xa", "i-", "AbCdEf", "0123456789", "TtSsRr")),
        ("pfx_glpat", _join("gl", "pat-", "AbCdEf", "012345", ".6789Zz")),
        ("pfx_ya29", _join("ya", "29.", "AbCdEf", "0123456789", "QqPpOo")),
        ("pfx_hf", _join("h", "f_", "AbCdEf", "0123456789", "NnMmLl")),
        ("pfx_npm", _join("np", "m_", "AbCdEf", "0123456789", "KkJjHh")),
        ("pfx_discord", _join("MTIzNDU2Nzg5", "MDEyMzQ1Njc4", ".", "AbCdEf", ".", "0123456789abcdef", "ABCDEFGHIJ")),
        ("pfx_xoxb", _join("xo", "xb-", "123456-", "abcdef-", "9876543210")),
        ("pfx_akia", _join("AK", "IA", "01234567", "89ABCDEF")),
        ("pfx_asia", _join("AS", "IA", "FEDCBA98", "76543210")),
        ("st_sk_live", _join("sk", "_live_", "AbCdEf", "0123456789", "GgFfEe")),
        ("jwt_tok", _join("eyJ", "hbGciOiJ", "IUzI1NiJ9", ".", "eyJ", "zdWIiOiIx", "MjM0NTY3ODkwIn0", ".", "sigPart", "0123456789abc")),
    ]
    for _name, secret_tok in pfx_cases:
        _assert_sanitized_idempotent(gate, _join("err ", secret_tok, " end"), [secret_tok, secret_tok[:8]])

    # dbl_slash_red_sp & extra CLI flags
    for raw in (
        _join("https://[REDACTED] ", tok, "@example.com"),
        _join("//[REDACTED] ", tok, "@example.com"),
        _join("https://[REDACTED] ", tok),
        _join("url=//[REDACTED] ", tok),
        _join("token=[REDACTED]// ", tok, " ok=1"),
        _join("https://[REDACTED]// ", tok, "@example.com"),
        _join("// [REDACTED] ", tok),
        _join("https://[REDACTED] // ", tok),
        _join("https://[REDACTED] /@", tok),
        _join("cmd --token ", tok, " --ok"),
        _join("cmd --token=", tok, " --ok"),
        _join("cmd --api-key ", tok, " --ok"),
        _join("cmd --api-key=", tok, " --ok"),
        _join("cmd --password ", pw, " --ok"),
        _join('cmd --password "', pw, ' sp" --ok'),
        _join("curl -u ", "alice", ":", pw, " https://example.com"),
        _join("curl --user ", "alice", ":", pw, " https://example.com"),
        _join("curl --user=", "alice", ":", pw, " https://example.com"),
        _join('curl -u "', "alice", ":", pw, '" https://example.com'),
        _join("curl -u", "alice", ":", pw, " https://example.com"),
        _join("curl -u :", pw, " https://example.com"),
        _join("cmd -u=", "alice", ":", pw, " --ok"),
    ):
        _assert_sanitized_idempotent(gate, raw, [tok, pw])
    assert _assert_sanitized_idempotent(gate, _join("token=[REDACTED]// ", tok, " ok=1"), [tok]) == "token=[REDACTED] ok=1"

    # Preservation & obs-fold idempotency
    for clean in (
        "git@github.com:org/repo.git",
        "alice@example.com",
        "mailto:alice@example.com",
        "from:alice@example.com",
        "error: invalid input",
        "status=ok",
        "code: 404",
        "https://api.example.com/v1/items?page=2",
        "https://api.example.com/v1?from=a:b&email=alice@example.com",
        "https://[REDACTED]@api.example.com/v1",
        "https://[REDACTED] failed",
        "https://[REDACTED] error: timeout",
        "https://[REDACTED] 401 Unauthorized",
        "curl -u alice",
        "systemctl -u nginx.service",
        "cmd --username alice:info",
        '{"token": "", "ok": true}',
        '{"password": null, "ok": true}',
        "my-xai-model-2026",
        "my_npm_cache_dir",
        "max_tokens: 100",
        "some-very-long-service.staging.some-very-long-domain-name.com",
    ):
        assert gate.sanitize_diag(clean) == clean
    for folded in (
        "Authorization: Bearer [REDACTED]; X-Ok: 1",
        "Cookie: [REDACTED] session=[REDACTED]",
    ):
        _assert_sanitized_idempotent(gate, folded, [])


@pytest.mark.parametrize(
    "name",
    [
        "https_bare_at_50k",
        "https_ats_up_8k",
        "auth_red_2700",
        "token_eq_5000",
        "token_eq_a_amp_5000",
        "50k_pem_hdr",
        "50k_pem_repeat",
        "50k_query",
        "50k_auth_nl",
        "50k_cookie",
        "https_bare_at_100k",
        "100k_query",
        "enc_https_bare_at_50k",
        "enc_https_bare_at_100k",
        "enc2_https_bare_at_50k",
        "enc2_https_bare_at_100k",
        "50k_eq",
        "100k_eq",
        "50k_colon",
        "100k_colon",
        "bare_u_p_50k",
        "50k_red_sp",
        "50k_cli_tok",
        "50k_discord_bad",
    ],
)
def test_sanitizer_linear_time_under_80ms(gate, name: str):
    if name == "https_bare_at_50k":
        payload = "https://example.com/" + "@" * 50_000
    elif name == "https_ats_up_8k":
        payload = "https://" + "u:p@" * 2_000
    elif name == "auth_red_2700":
        payload = "Authorization: [REDACTED] " * 2_700
    elif name == "token_eq_5000":
        payload = "token=" * 5_000
    elif name == "token_eq_a_amp_5000":
        payload = "token=a&" * 5_000
    elif name == "50k_pem_hdr":
        payload = _join("-----", "BEGIN ", "TEST ", "KEY-----\n") + "A" * 50_000
    elif name == "50k_pem_repeat":
        payload = _join("-----", "BEGIN ") * 5_000
    elif name == "50k_query":
        payload = "https://example.com/?" + "a=1&" * 12_500
    elif name == "50k_auth_nl":
        payload = _join("Authorization: ", "Bea", "rer x\n") * 2_500
    elif name == "50k_cookie":
        payload = "Cookie: " + "a=1; " * 10_000
    elif name == "https_bare_at_100k":
        payload = "https://example.com/" + "@" * 100_000
    elif name == "100k_query":
        payload = "https://example.com/?" + "a=1&" * 25_000
    elif name == "enc_https_bare_at_50k":
        payload = "https%3A%2F%2Fexample.com%2F" + "%40" * 16_600
    elif name == "enc_https_bare_at_100k":
        payload = "https%3A%2F%2Fexample.com%2F" + "%40" * 33_300
    elif name == "enc2_https_bare_at_50k":
        payload = "https%253A%252F%252Fexample.com%252F" + "%2540" * 10_000
    elif name == "enc2_https_bare_at_100k":
        payload = "https%253A%252F%252Fexample.com%252F" + "%2540" * 20_000
    elif name == "50k_eq":
        payload = "a=1&" * 12_500
    elif name == "100k_eq":
        payload = "a=1&" * 25_000
    elif name == "50k_colon":
        payload = "a:1 " * 12_500
    elif name == "100k_colon":
        payload = "a:1 " * 25_000
    elif name == "bare_u_p_50k":
        payload = "a:b@" * 12_500 + "example.com"
    elif name == "50k_red_sp":
        payload = "https://[REDACTED] " * 2_600
    elif name == "50k_cli_tok":
        payload = "--token " * 6_250
    else:
        payload = ("a" * 20 + ".") * 2_380

    t0 = time.monotonic()
    out = gate.sanitize_diag(payload)
    elapsed = time.monotonic() - t0
    assert elapsed < 0.08, f"{name} took {elapsed:.4f}s"
    assert gate.sanitize_diag(out) == out


def test_script_mode_ast_py39_and_no_prod_assert_or_subprocess():
    mode = stat.S_IMODE(SCRIPT_PATH.stat().st_mode)
    assert mode & 0o111 == 0o111
    src = SCRIPT_PATH.read_text(encoding="utf-8")
    tree = ast.parse(src, filename=str(SCRIPT_PATH), feature_version=(3, 9))
    for node in ast.walk(tree):
        assert not isinstance(node, ast.Assert), "assert found in production script"
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert alias.name != "subprocess"
        elif isinstance(node, ast.ImportFrom):
            assert node.module != "subprocess"
    test_src = Path(__file__).read_text(encoding="utf-8")
    ast.parse(test_src, filename=__file__, feature_version=(3, 9))
