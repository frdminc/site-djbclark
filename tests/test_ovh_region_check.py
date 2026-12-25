"""Tests for skills/ovhcloud-api/scripts/ovh-region-check.py."""
from __future__ import annotations

import ast
import email.message
import hashlib
import http.client
import importlib.util
import io
import json
import os
import ssl
import time
import urllib.error
import urllib.request
import urllib.response
from pathlib import Path
from types import ModuleType
from typing import Any
from unittest import mock

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT_PATH = REPO_ROOT / "skills" / "ovhcloud-api" / "scripts" / "ovh-region-check.py"


def _join(*parts: str) -> str:
    return "".join(parts)


def _load_module() -> ModuleType:
    spec = importlib.util.spec_from_file_location("ovh_region_check", SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


MOD = _load_module()

SAMPLE_AK = _join("AppKey", "Test", "123456")
SAMPLE_AS = _join("AppSec", "Test", "987654", "abcdef", "01234567")
SAMPLE_CK = _join("ConKey", "Test", "555555", "fedcba", "76543210")


class _FakeResponse:
    def __init__(self, payload: bytes) -> None:
        self._stream = io.BytesIO(payload)
        self.closed = False

    def read(self, n: int = -1) -> bytes:
        return self._stream.read(n)

    def close(self) -> None:
        self.closed = True

    def __enter__(self) -> object:
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.close()


class _SubStr(str):
    pass


class _SubInt(int):
    pass


class _SubFloat(float):
    pass


def _make_http_error(
    url: str,
    code: int,
    reason: str,
    body: bytes,
    headers: email.message.Message | None = None,
) -> tuple[urllib.error.HTTPError, io.BytesIO]:
    fp = io.BytesIO(body)
    hdrs = headers if headers is not None else email.message.Message()
    return urllib.error.HTTPError(url, code, reason, hdrs, fp), fp


# --- Static & syntax hygiene ---


def test_script_python39_syntax_and_zero_prod_asserts() -> None:
    src = SCRIPT_PATH.read_text(encoding="utf-8")
    tree = ast.parse(src, filename=str(SCRIPT_PATH), feature_version=(3, 9))
    asserts = [n for n in ast.walk(tree) if isinstance(n, ast.Assert)]
    assert asserts == []


# --- Benign behavior, signature correctness, CLI contract ---


def test_probe_success_verifies_signature_and_headers() -> None:
    base = "https://api.us.ovhcloud.com/1.0"
    fixed_local_time = 1_750_000_000
    server_time = fixed_local_time + 42
    captured: list[tuple[Any, float]] = []

    def fake_open(req_or_url: Any, timeout: float = 0.0) -> _FakeResponse:
        captured.append((req_or_url, timeout))
        if isinstance(req_or_url, str):
            assert req_or_url == f"{base}/auth/time"
            return _FakeResponse(str(server_time).encode())
        assert isinstance(req_or_url, urllib.request.Request)
        assert req_or_url.full_url == f"{base}/me"
        assert req_or_url.get_method() == "GET"
        return _FakeResponse(json.dumps({"nichandle": "ab12345-ovh"}).encode())

    with (
        mock.patch.object(MOD._HTTPS_OPENER, "open", side_effect=fake_open),
        mock.patch.object(MOD.time, "time", return_value=float(fixed_local_time)),
    ):
        res = MOD.probe("ovh-us", base, SAMPLE_AK, SAMPLE_AS, SAMPLE_CK)

    assert res == "200 ACCEPTED  (account: ab12345-ovh)"
    assert len(captured) == 2
    assert captured[0][1] == 20.0
    req, me_timeout = captured[1]
    assert me_timeout == 30.0
    expected_now = str(server_time)
    expected_sig = "$1$" + hashlib.sha1(
        f"{SAMPLE_AS}+{SAMPLE_CK}+GET+{base}/me++{expected_now}".encode()
    ).hexdigest()
    assert req.get_header(_join("X-", "ovh-", "application")) == SAMPLE_AK
    assert req.get_header(_join("X-", "ovh-", "consumer")) == SAMPLE_CK
    assert req.get_header(_join("X-", "ovh-", "timestamp")) == expected_now
    assert req.get_header(_join("X-", "ovh-", "signature")) == expected_sig


def test_probe_empty_and_missing_nichandle_body() -> None:
    base = "https://ca.api.ovh.com/1.0"
    for payload in (b"", b"{}"):
        responses = [_FakeResponse(b"1750000000"), _FakeResponse(payload)]
        with mock.patch.object(MOD._HTTPS_OPENER, "open", side_effect=responses):
            res = MOD.probe("ovh-ca", base, SAMPLE_AK, SAMPLE_AS, SAMPLE_CK)
        assert res == "200 ACCEPTED  (account: ?)"


def test_probe_http_error_json_message_plain_text_and_empty_body() -> None:
    base = "https://eu.api.ovh.com/1.0"
    err_json, fp1 = _make_http_error(
        f"{base}/me",
        403,
        "Forbidden",
        json.dumps({"message": "The application key is invalid"}).encode(),
    )
    calls1: list[Any] = [_FakeResponse(b"1750000000"), err_json]

    def open1(*a: Any, **kw: Any) -> Any:
        item = calls1.pop(0)
        if isinstance(item, Exception):
            raise item
        return item

    with mock.patch.object(MOD._HTTPS_OPENER, "open", side_effect=open1):
        res1 = MOD.probe("ovh-eu", base, SAMPLE_AK, SAMPLE_AS, SAMPLE_CK)
    assert res1 == "403 The application key is invalid"
    assert fp1.closed

    long_plain = ("Gateway error detail " * 8).encode()
    err_plain, fp2 = _make_http_error(f"{base}/me", 502, "Bad Gateway", long_plain)
    calls2: list[Any] = [_FakeResponse(b"1750000000"), err_plain]

    def open2(*a: Any, **kw: Any) -> Any:
        item = calls2.pop(0)
        if isinstance(item, Exception):
            raise item
        return item

    with mock.patch.object(MOD._HTTPS_OPENER, "open", side_effect=open2):
        res2 = MOD.probe("ovh-eu", base, SAMPLE_AK, SAMPLE_AS, SAMPLE_CK)
    assert res2.startswith("502 ")
    assert len(res2) <= 4 + 90
    assert fp2.closed

    err_empty, fp3 = _make_http_error(f"{base}/me", 503, "Service Unavailable", b"")
    calls3: list[Any] = [_FakeResponse(b"1750000000"), err_empty]

    def open3(*a: Any, **kw: Any) -> Any:
        item = calls3.pop(0)
        if isinstance(item, Exception):
            raise item
        return item

    with mock.patch.object(MOD._HTTPS_OPENER, "open", side_effect=open3):
        res3 = MOD.probe("ovh-eu", base, SAMPLE_AK, SAMPLE_AS, SAMPLE_CK)
    assert res3 == "503 Service Unavailable"
    assert fp3.closed


def test_probe_sanitizes_reflected_secrets_and_ansi_in_responses() -> None:
    base = "https://api.us.ovhcloud.com/1.0"
    tainted_handle = f"\x1b[31macc-{SAMPLE_AK}-{SAMPLE_AS}\nnext\x1b[0m"
    calls = iter(
        [
            _FakeResponse(b"1750000000"),
            _FakeResponse(json.dumps({"nichandle": tainted_handle}).encode()),
        ]
    )
    with mock.patch.object(MOD._HTTPS_OPENER, "open", side_effect=lambda *a, **kw: next(calls)):
        res = MOD.probe("ovh-us", base, SAMPLE_AK, SAMPLE_AS, SAMPLE_CK)
    assert res.startswith("200 ACCEPTED  (account: ")
    assert SAMPLE_AK not in res
    assert SAMPLE_AS not in res
    assert "\x1b" not in res
    assert "\n" not in res
    assert "[REDACTED]" in res

    tainted_err = _join(
        "\x1b[2Jbad key ",
        SAMPLE_CK,
        " ",
        "Bea",
        "rer ",
        "secretTok123456",
    )
    err_obj, fp = _make_http_error(
        f"{base}/me",
        401,
        "Unauthorized",
        json.dumps({"message": tainted_err}).encode(),
    )
    seq: list[Any] = [_FakeResponse(b"1750000000"), err_obj]

    def open_err(*a: Any, **kw: Any) -> Any:
        item = seq.pop(0)
        if isinstance(item, Exception):
            raise item
        return item

    with mock.patch.object(MOD._HTTPS_OPENER, "open", side_effect=open_err):
        res_err = MOD.probe("ovh-us", base, SAMPLE_AK, SAMPLE_AS, SAMPLE_CK)
    assert SAMPLE_CK not in res_err
    assert "secretTok123456" not in res_err
    assert "\x1b" not in res_err
    assert "[REDACTED]" in res_err
    assert fp.closed


def test_probe_network_and_malformed_failures_do_not_crash() -> None:
    base = "https://api.us.ovhcloud.com/1.0"
    with mock.patch.object(
        MOD._HTTPS_OPENER, "open", side_effect=urllib.error.URLError("dns failure")
    ):
        assert MOD.probe("ovh-us", base, SAMPLE_AK, SAMPLE_AS, SAMPLE_CK) == "unreachable (URLError)"

    # /me network failure returns failed(...) cleanly instead of traceback.
    seq: list[Any] = [_FakeResponse(b"1750000000"), http.client.RemoteDisconnected("closed")]

    def open_me_fail(*a: Any, **kw: Any) -> Any:
        item = seq.pop(0)
        if isinstance(item, Exception):
            raise item
        return item

    with mock.patch.object(MOD._HTTPS_OPENER, "open", side_effect=open_me_fail):
        res = MOD.probe("ovh-us", base, SAMPLE_AK, SAMPLE_AS, SAMPLE_CK)
    assert res == "failed (RemoteDisconnected)"

    # /me non-dict JSON returns failed(ValueError).
    seq2 = iter([_FakeResponse(b"1750000000"), _FakeResponse(b'["not-an-object"]')])
    with mock.patch.object(MOD._HTTPS_OPENER, "open", side_effect=lambda *a, **kw: next(seq2)):
        assert MOD.probe("ovh-us", base, SAMPLE_AK, SAMPLE_AS, SAMPLE_CK) == "failed (ValueError)"


def test_main_missing_env_vars_and_output_format(capsys: pytest.CaptureFixture[str]) -> None:
    for missing in ("OVH_APPLICATION_KEY", "OVH_APPLICATION_SECRET", "OVH_CONSUMER_KEY"):
        env = {
            "OVH_APPLICATION_KEY": SAMPLE_AK,
            "OVH_APPLICATION_SECRET": SAMPLE_AS,
            "OVH_CONSUMER_KEY": SAMPLE_CK,
        }
        del env[missing]
        with mock.patch.dict(os.environ, env, clear=True):
            rc = MOD.main([])
        captured = capsys.readouterr()
        assert rc == 2
        assert captured.err.strip() == f"{missing} is not set"

    env_ok = {
        "OVH_APPLICATION_KEY": SAMPLE_AK,
        "OVH_APPLICATION_SECRET": SAMPLE_AS,
        "OVH_CONSUMER_KEY": SAMPLE_CK,
    }
    with (
        mock.patch.dict(os.environ, env_ok, clear=True),
        mock.patch.object(MOD, "probe", side_effect=["200 ACCEPTED  (account: me)", "403 bad", "403 bad"]),
    ):
        rc = MOD.main([])
    out = capsys.readouterr().out
    assert rc == 0
    assert f"credential: AK len={len(SAMPLE_AK)}, AS len={len(SAMPLE_AS)}, CK len={len(SAMPLE_CK)}" in out
    assert "declared OVH_ENDPOINT=(unset)\n\n" in out
    expected_line = f"  {'ovh-us':8} {'https://api.us.ovhcloud.com/1.0':32} 200 ACCEPTED  (account: me)"
    assert expected_line in out


def test_main_sanitizes_endpoint_and_rejects_bad_creds_without_echo(
    capsys: pytest.CaptureFixture[str],
) -> None:
    bad_secret = _join("bad\x1b[31m", "SecretVal999")
    env_bad = {
        "OVH_APPLICATION_KEY": bad_secret,
        "OVH_APPLICATION_SECRET": SAMPLE_AS,
        "OVH_CONSUMER_KEY": SAMPLE_CK,
    }
    with mock.patch.dict(os.environ, env_bad, clear=True):
        rc = MOD.main([])
    cap = capsys.readouterr()
    assert rc == 2
    assert "SecretVal999" not in cap.err
    assert "\x1b" not in cap.err
    assert "OVH_APPLICATION_KEY" in cap.err

    env_tainted_ep = {
        "OVH_APPLICATION_KEY": SAMPLE_AK,
        "OVH_APPLICATION_SECRET": SAMPLE_AS,
        "OVH_CONSUMER_KEY": SAMPLE_CK,
        "OVH_ENDPOINT": f"\x1b[31movh-us-{SAMPLE_AS}\nfake",
    }
    with (
        mock.patch.dict(os.environ, env_tainted_ep, clear=True),
        mock.patch.object(MOD, "probe", return_value="403 invalid"),
    ):
        rc2 = MOD.main([])
    out2 = capsys.readouterr().out
    assert rc2 == 0
    assert SAMPLE_AS not in out2
    assert "\x1b" not in out2
    assert "declared OVH_ENDPOINT=ovh-us-[REDACTED] fake\n\n" in out2


def test_main_cli_help_bad_arg_and_keyboard_interrupt() -> None:
    with pytest.raises(SystemExit) as exc_help:
        MOD.main(["--help"])
    assert exc_help.value.code == 0

    with pytest.raises(SystemExit) as exc_bad:
        MOD.main(["--unknown-flag"])
    assert exc_bad.value.code == 2

    env_ok = {
        "OVH_APPLICATION_KEY": SAMPLE_AK,
        "OVH_APPLICATION_SECRET": SAMPLE_AS,
        "OVH_CONSUMER_KEY": SAMPLE_CK,
    }
    with (
        mock.patch.dict(os.environ, env_ok, clear=True),
        mock.patch.object(MOD, "probe", side_effect=KeyboardInterrupt),
    ):
        assert MOD.main([]) == 130


# --- HTTPS allowlist, SSRF, redirects, bounded reads, timeouts ---


@pytest.mark.parametrize(
    "bad_base",
    [
        "http://api.us.ovhcloud.com/1.0",
        "file:///etc/passwd",
        "ftp://api.us.ovhcloud.com/1.0",
        "https://evil.example/1.0",
        "https://api.us.ovhcloud.com.evil.example/1.0",
        "https://api.us.ovhcloud.com./1.0",
        "https://127.0.0.1/1.0",
        "https://api.us.ovhcloud.com:8443/1.0",
        "https://api.us.ovhcloud.com:/1.0",
        "https://api.us.ovhcloud.com:0443/1.0",
        _join("https://user", ":", "pw", "@api.us.ovhcloud.com/1.0"),
        "https://api.us.ovhcloud.com/1.0/",
        "https://api.us.ovhcloud.com/2.0",
        "https://api.us.ovhcloud.com/1.0/../v2",
        "https://api.us.ovhcloud.com/1.0?a=1",
        "https://api.us.ovhcloud.com/1.0#frag",
        "https://api.us.ovhcloud.com/1.0\\me",
        "https://api.us.ovhcloud.com/1.0%2f",
        " https://api.us.ovhcloud.com/1.0",
        "https://api.us.ovhcloud.com/1.0\n",
        "https://api.us.ovhcloud.com/1.0\x00",
        "",
        _SubStr("https://api.us.ovhcloud.com/1.0"),
        123,
        None,
    ],
)
def test_validate_base_url_rejects_ssrf_and_malformed(bad_base: Any) -> None:
    with pytest.raises(ValueError):
        MOD.probe("ovh-us", bad_base, SAMPLE_AK, SAMPLE_AS, SAMPLE_CK)


def test_validate_base_url_accepts_allowlisted_ovh_endpoints_and_443() -> None:
    for url in (
        "https://api.us.ovhcloud.com/1.0",
        "https://ca.api.ovh.com/1.0",
        "https://eu.api.ovh.com/1.0",
        "https://api.us.ovhcloud.com:443/1.0",
    ):
        validated, host = MOD._validate_base_url(url)
        assert validated == url
        assert host in MOD.ALLOWED_OVH_HOSTS


def test_https_opener_blocks_non_https_schemes_and_enforces_tls() -> None:
    for url in (
        "http://api.us.ovhcloud.com/1.0/me",
        "file:///etc/hosts",
        "ftp://api.us.ovhcloud.com/1.0/me",
        "data:text/plain,hello",
    ):
        with pytest.raises(urllib.error.URLError):
            MOD._HTTPS_OPENER.open(url, timeout=1)

    https_handlers = [
        h for h in MOD._HTTPS_OPENER.handlers if isinstance(h, urllib.request.HTTPSHandler)
    ]
    assert len(https_handlers) == 1
    ctx = https_handlers[0]._context
    assert ctx.verify_mode == ssl.CERT_REQUIRED
    assert ctx.check_hostname is True
    assert ctx.minimum_version >= ssl.TLSVersion.TLSv1_2


@pytest.mark.parametrize("code", [301, 302, 303, 307, 308])
def test_no_redirect_refuses_all_3xx_on_auth_time_and_me(code: int) -> None:
    base = "https://api.us.ovhcloud.com/1.0"
    seen_urls: list[str] = []

    class _RedirectingHTTPS(urllib.request.BaseHandler):
        def __init__(self, mode: str) -> None:
            self._mode = mode

        def https_open(self, req: urllib.request.Request) -> Any:
            seen_urls.append(req.full_url)
            hdrs = email.message.Message()
            if self._mode == "time" or req.full_url.endswith("/me"):
                hdrs["Location"] = "https://attacker.example/steal"
                resp = urllib.response.addinfourl(
                    io.BytesIO(b"redirect body"), hdrs, req.full_url, code=code
                )
                resp.msg = "Redirect"
                return resp
            resp = urllib.response.addinfourl(
                io.BytesIO(b"1750000000"), hdrs, req.full_url, code=200
            )
            resp.msg = "OK"
            return resp

    def make_opener(mode: str) -> urllib.request.OpenerDirector:
        op = urllib.request.OpenerDirector()
        op.add_handler(_RedirectingHTTPS(mode))
        op.add_handler(urllib.request.UnknownHandler())
        op.add_handler(urllib.request.HTTPDefaultErrorHandler())
        op.add_handler(MOD._NoRedirect())
        op.add_handler(urllib.request.HTTPErrorProcessor())
        return op

    with mock.patch.object(MOD, "_HTTPS_OPENER", make_opener("me")):
        res_me = MOD.probe("ovh-us", base, SAMPLE_AK, SAMPLE_AS, SAMPLE_CK)
    assert res_me == f"{code} redirect refused"
    assert all("attacker.example" not in u for u in seen_urls)

    seen_urls.clear()
    with mock.patch.object(MOD, "_HTTPS_OPENER", make_opener("time")):
        res_time = MOD.probe("ovh-us", base, SAMPLE_AK, SAMPLE_AS, SAMPLE_CK)
    assert res_time == "unreachable (HTTPError)"
    assert seen_urls == [f"{base}/auth/time"]

    # Direct redirect_request call also refuses.
    req = urllib.request.Request(f"{base}/me")
    with pytest.raises(urllib.error.HTTPError) as exc:
        MOD._NoRedirect().redirect_request(
            req, io.BytesIO(b""), code, "Found", email.message.Message(), "https://evil.example/"
        )
    assert exc.value.code == code
    assert exc.value.reason == "redirect refused"
    exc.value.close()


def test_bounded_reads_and_server_time_validation() -> None:
    base = "https://api.us.ovhcloud.com/1.0"

    # Oversized /auth/time response rejected.
    with mock.patch.object(
        MOD._HTTPS_OPENER, "open", return_value=_FakeResponse(b"1" * (MOD.MAX_TIME_BYTES + 1))
    ):
        assert MOD.probe("ovh-us", base, SAMPLE_AK, SAMPLE_AS, SAMPLE_CK) == "unreachable (ValueError)"

    # Invalid /auth/time payloads (Arabic-Indic digits, out-of-range, non-UTF-8).
    for bad_time in (b"", b"-1750000000", b"999", b"99999999999", "١٧٥٠٠٠٠٠٠٠".encode(), b"\xff\xfe"):
        with mock.patch.object(MOD._HTTPS_OPENER, "open", return_value=_FakeResponse(bad_time)):
            res = MOD.probe("ovh-us", base, SAMPLE_AK, SAMPLE_AS, SAMPLE_CK)
        assert res.startswith("unreachable (")

    # Oversized /me response rejected cleanly.
    oversized = b'{"nichandle":"' + (b"a" * (MOD.MAX_RESPONSE_BYTES + 5)) + b'"}'
    calls = iter([_FakeResponse(b"1750000000"), _FakeResponse(oversized)])
    with mock.patch.object(MOD._HTTPS_OPENER, "open", side_effect=lambda *a, **kw: next(calls)):
        assert MOD.probe("ovh-us", base, SAMPLE_AK, SAMPLE_AS, SAMPLE_CK) == "failed (ValueError)"

    # Oversized HTTPError body handled without OOM.
    err_big, fp_big = _make_http_error(
        f"{base}/me", 500, "Server Error", b"x" * (MOD.MAX_ERROR_BYTES + 10)
    )
    seq: list[Any] = [_FakeResponse(b"1750000000"), err_big]

    def open_big(*a: Any, **kw: Any) -> Any:
        item = seq.pop(0)
        if isinstance(item, Exception):
            raise item
        return item

    with mock.patch.object(MOD._HTTPS_OPENER, "open", side_effect=open_big):
        res_big = MOD.probe("ovh-us", base, SAMPLE_AK, SAMPLE_AS, SAMPLE_CK)
    assert res_big == "500 Server Error"
    assert fp_big.closed


@pytest.mark.parametrize(
    "bad_timeout",
    [
        True,
        False,
        0,
        -1,
        0.0,
        -0.5,
        600.01,
        float("inf"),
        float("-inf"),
        float("nan"),
        "20",
        None,
        _SubInt(10),
        _SubFloat(10.0),
    ],
)
def test_validate_timeout_strict_exact_types_and_bounds(bad_timeout: Any) -> None:
    with pytest.raises(ValueError):
        MOD._validate_timeout(bad_timeout, "time_timeout")
    assert MOD._validate_timeout(1, "t") == 1.0
    assert MOD._validate_timeout(600.0, "t") == 600.0


# --- Exact type and forbidden-character validation ---


@pytest.mark.parametrize(
    "bad_val",
    [
        "",
        " leading",
        "trailing ",
        "has space",
        "has\ttab",
        "has\nnewline",
        "has\rcr",
        "has\x00nul",
        "has\x1bansi",
        "has\x7fdel",
        "has\x85c1",
        "has\x9bc1csi",
        "has\u200bzwsp",
        "has\u202ebidi",
        "has\u2028zl",
        "has\u2029zp",
        "has\ud800surr",
        "a" * (MOD.MAX_CRED_LEN + 1),
        _SubStr("valid123"),
        12345,
        True,
        None,
    ],
)
def test_validate_credential_rejects_controls_whitespace_subclasses(bad_val: Any) -> None:
    with pytest.raises(ValueError):
        MOD._validate_credential(bad_val, "OVH_APPLICATION_KEY")


def test_has_forbidden_char_rejects_all_c0_including_tab_lf_cr() -> None:
    for code in range(0x20):
        assert MOD._has_forbidden_char(chr(code)) is True
    for code in range(0x7F, 0xA0):
        assert MOD._has_forbidden_char(chr(code)) is True
    for ch in ("\u200b", "\u202e", "\u2028", "\u2029", "\ud800", "\udfff"):
        assert MOD._has_forbidden_char(ch) is True
    assert MOD._has_forbidden_char("ovh-us") is False


# --- Strict iterative O(N) JSON pre-parse gate ---


@pytest.mark.parametrize(
    "bad_json",
    [
        "",
        "   ",
        '{"a": 1, "a": 2}',
        '{"a": 1, "\\u0061": 2}',
        '{"x": NaN}',
        '{"x": Infinity}',
        '{"x": -Infinity}',
        '{"x": 1e999}',
        '{"x": -1e999}',
        '{"x": 1e309}',
        '{"x": 1e99999}',
        '{"x": ' + ("1" * (MOD.MAX_INT_DIGITS + 1)) + "}",
        '{"x": ' + ("1" * 4301) + "}",
        '{"x": 01}',
        '{"x": "\\uD800"}',
        '{"x": "\\uDFFF"}',
        '{"x": "\\uD800abc"}',
        '{"x": "\\uD800\\u0041"}',
        '{"x": "\ud800"}',
        '{"x": "\x01"}',
        ("[" * (MOD.MAX_JSON_DEPTH + 1)) + ("]" * (MOD.MAX_JSON_DEPTH + 1)),
        "[" + ",".join("1" for _ in range(MOD.MAX_JSON_NODES + 5)) + "]",
    ],
)
def test_strict_json_loads_rejects_adversarial_inputs(bad_json: str) -> None:
    with pytest.raises(ValueError):
        MOD._strict_json_loads(bad_json)


def test_strict_json_loads_accepts_valid_json_and_surrogate_pairs() -> None:
    parsed = MOD._strict_json_loads(
        '{"nichandle": "ab12345-ovh", "emoji": "\\uD83D\\uDE00", "ok": true, "n": -42.5, "empty": null}'
    )
    assert parsed == {
        "nichandle": "ab12345-ovh",
        "emoji": "\U0001f600",
        "ok": True,
        "n": -42.5,
        "empty": None,
    }


# --- Day-1 O(N) idempotent diagnostic sanitizer ---


def _assert_sanitized_idempotent(raw: str, *, must_redact: tuple[str, ...] = (), must_keep: tuple[str, ...] = ()) -> str:
    out1 = MOD.sanitize_diagnostic(raw)
    out2 = MOD.sanitize_diagnostic(out1)
    assert out2 == out1, f"not idempotent:\n  out1={out1!r}\n  out2={out2!r}"
    for sec in must_redact:
        assert sec not in out1, f"leaked {sec!r} in {out1!r}"
    for keep in must_keep:
        assert keep in out1, f"lost {keep!r} in {out1!r}"
    return out1


def test_sanitizer_preserves_benign_strings_verbatim() -> None:
    benign_cases = [
        "git@github.com:org/repo.git",
        "https://example.com/path?a=1&b=2",
        "https://example.com/@alice/post",
        "https://example.com:8080/@alice/post",
        "mailto:alice@example.com",
        "exit code=0 status=ok",
        "python -u script.py",
        "adb --user 0 shell pm list",
        _join("error using Bea", "rer [REDACTED] for call"),
        _join("got Bas", "ic [REDACTED] failure"),
        "[REDACTED]",
        "200 ACCEPTED  (account: ab12345-ovh)",
        "The application key is invalid",
    ]
    for sample in benign_cases:
        out1 = MOD.sanitize_diagnostic(sample)
        out2 = MOD.sanitize_diagnostic(out1)
        assert out1 == sample, f"corrupted benign string: {sample!r} -> {out1!r}"
        assert out2 == out1


def test_sanitizer_ansi_c1_controls_and_folding() -> None:
    raw = "\x1b[31mred\x1b[0m \x1b]0;title\nline2\x07\x9b32mok\x9d0;c1\x9c\x1b(B/path\u202e\x00\x7f"
    out = _assert_sanitized_idempotent(raw, must_keep=("red", "ok", "/path"))
    assert "\x1b" not in out
    assert "\x9b" not in out
    assert "\x00" not in out
    assert "\x7f" not in out
    assert "\u202e" not in out
    assert "title" not in out
    assert "line2" not in out

    # Preserve \n and \t during obs-fold header redaction.
    hdr = _join("Authori", "zation: ", "Bea", "rer part1\r\n\tpart2\r\nHost: api.us.ovhcloud.com")
    out_hdr = _assert_sanitized_idempotent(
        hdr,
        must_redact=("part1", "part2"),
        must_keep=("Host: api.us.ovhcloud.com", "[REDACTED]"),
    )
    assert "\r" not in out_hdr


def test_sanitizer_pem_putty_and_der() -> None:
    pem_zero_prefix = _join(
        "-----", "BEGIN ", "PRI", "VATE", " KEY", "-----\n",
        "MIIE", "bodySecretLine001", "\n",
        "-----", "END ", "PRI", "VATE", " KEY", "----- after",
    )
    out0 = _assert_sanitized_idempotent(pem_zero_prefix, must_redact=("bodySecretLine001",), must_keep=("[REDACTED]", "after"))
    assert out0 == "[REDACTED] after"

    pem_64_prefix = _join(
        "-----", "BEGIN ", "A" * 64, "PRI", "VATE", " KEY", "-----\n",
        "SecretBody64", "\n",
        "-----", "END ", "A" * 64, "PRI", "VATE", " KEY", "-----",
    )
    _assert_sanitized_idempotent(pem_64_prefix, must_redact=("SecretBody64",), must_keep=("[REDACTED]",))

    pem_unterm = _join("prefix -----", "BEGIN RSA ", "PRI", "VATE", " KEY", "-----\nUntermBody999")
    _assert_sanitized_idempotent(pem_unterm, must_redact=("UntermBody999",), must_keep=("prefix [REDACTED]",))

    pub_pem = _join("-----", "BEGIN PUBLIC KEY-----\nPubBody123\n-----", "END PUBLIC KEY-----")
    assert MOD.sanitize_diagnostic(pub_pem) == pub_pem

    putty_ppk = _join(
        "Pu", "TTY-User-Key-File-2: ssh-rsa\n",
        "Encryption: none\n",
        "Private-Lines: 1\n",
        "PuTTYSecretPayload987\n",
        "Private-MAC: deadbeef01234567\n\n",
        "trailing note",
    )
    _assert_sanitized_idempotent(
        putty_ppk,
        must_redact=("PuTTYSecretPayload987", "deadbeef01234567"),
        must_keep=("[REDACTED]", "trailing note"),
    )

    der_b64_pkcs8 = _join(
        "blob=", "MI", "IEvQ", "IBADAN", "Bgkqhk", "iG9w0B", "AQEFAA", "SCBKcw", "ggSjAg", "EAAoIB", "AQC9"
    )
    _assert_sanitized_idempotent(
        der_b64_pkcs8,
        must_redact=("Bgkqhk", "EAAoIB"),
        must_keep=("blob=[REDACTED]",),
    )

    der_ed25519 = _join("k=", "MC4", "CAQAw", "BQYDK2", "VwBCIE", "INotAR", "ealKey", "123456", "7890")
    _assert_sanitized_idempotent(
        der_ed25519,
        must_redact=("INotAR", "ealKey"),
        must_keep=("k=[REDACTED]",),
    )


def test_sanitizer_headers_auth_schemes_yaml_json_query_and_uris() -> None:
    sec1 = _join("ovh", "Sig", "Val9911")
    sec2 = _join("goog", "Api", "Key8822")
    sec3 = _join("amz", "Sig", "Val7733")
    sec4 = _join("priv", "Tok", "Val6644")
    sec5 = _join("multi", "Sp", "Key5555")

    header_cases = [
        (_join("X-", "Ovh-", "Signature: ", sec1), sec1),
        (_join("X-", "Ovh-", "Consumer: ", sec1), sec1),
        (_join("X-", "Ovh-", "Application: ", sec1), sec1),
        (_join("x-goog-api-key: ", sec2), sec2),
        (_join("x-goog-signature: ", sec2), sec2),
        (_join("x-amz-signature: ", sec3), sec3),
        (_join("private-token: ", sec4), sec4),
        (_join("api-key: ", sec4), sec4),
        (_join("API  Key: ", sec5), sec5),
        (_join('cu', 'rl -H "X-', 'Ovh-', 'Signature: ', sec1, '" https://example.com'), sec1),
        (_join("cu", "rl -H 'API  Key: ", sec5, "' https://example.com"), sec5),
        (_join('{\\"Authori', 'zation\\": \\"', 'Bea', 'rer ', sec1, '\\"}'), sec1),
        (_join("Authori", "zation:\n  ", "Bea", "rer ", sec1, "\nAccept: */*"), sec1),
    ]
    for raw, secret in header_cases:
        _assert_sanitized_idempotent(raw, must_redact=(secret,), must_keep=("[REDACTED]",))

    # Auth schemes with trailing prose preserved.
    auth_raw = _join("error using Bea", "rer ", sec1, " for call")
    assert _assert_sanitized_idempotent(auth_raw, must_redact=(sec1,)) == _join(
        "error using Bea", "rer [REDACTED] for call"
    )
    basic_raw = _join("got Bas", "ic ", sec2, " failure")
    assert _assert_sanitized_idempotent(basic_raw, must_redact=(sec2,)) == _join(
        "got Bas", "ic [REDACTED] failure"
    )
    sigv4 = _join(
        "AWS4-", "HMAC-SHA256 Credential=AKTEST/20261221/us-east-1/s3/",
        "aws4_", "request, Signature=deadbeef12345678 ok",
    )
    _assert_sanitized_idempotent(sigv4, must_redact=("deadbeef12345678",), must_keep=("ok",))

    # YAML block scalar & api_token & JSON.
    yaml_block = _join("api_token: |-\n  lineOneSecret123\n  lineTwoSecret456\npublic_name: demo\n")
    _assert_sanitized_idempotent(
        yaml_block,
        must_redact=("lineOneSecret123", "lineTwoSecret456"),
        must_keep=("api_token: [REDACTED]", "public_name: demo"),
    )

    # Query, matrix, fragment, bare params.
    param_cases = [
        ("https://example.com/a?key=KeyVal123&x=1", "KeyVal123"),
        ("https://example.com/app;jsessionid=JSessVal456;v=1", "JSessVal456"),
        ("https://example.com/cb#access_token=FragTok789&state=ok", "FragTok789"),
        ("https://example.com/cb%23key%3DEncFrag111", "EncFrag111"),
        ("otp=998877 totp=665544 auth_code=CodeVal333 hmac=HmacVal444 x_goog_sig=GsigVal555", "HmacVal444"),
        (_join("authorization=", "Bea", "rer ", sec1, " done"), sec1),
        (_join("next=https://alice", ":", "pw991", "@example.com/home"), "pw991"),
        (_join("eq_dbl_slash_x=//alice", ":", "pw992", "@example.com/p"), "pw992"),
    ]
    for raw, secret in param_cases:
        _assert_sanitized_idempotent(raw, must_redact=(secret,), must_keep=("[REDACTED]",))

    # Exact canonical outputs for edge-case slash/empty userinfo forms.
    for edge_raw in (
        _join("https://onlyuser", "@example.com/a"),
        _join("https://user", ":/", "@example.com/a"),
        _join("https://", ":/", "@example.com/a"),
        _join("https://", "/", "@example.com/a"),
        _join("https://user", ":p/w", "@example.com/a"),
    ):
        assert _assert_sanitized_idempotent(edge_raw) == "https://[REDACTED]@example.com/a"

    # Raw, pct-encoded, backslash-escaped URI userinfo + smuggling.
    uri_cases = [
        (_join("https:\\/\\/alice", ":", "secEsc1", "@example.com\\/p"), "secEsc1"),
        (_join("https%3A%2F%2Falice%3A", "secPct1", "%40example.com"), "secPct1"),
        (_join("https%253A%252F%252Falice%253A", "secPct2", "%2540example.com"), "secPct2"),
        (_join("alice", ":", "barePw99", "@example.com"), "barePw99"),
        (_join("https://[REDACTED]", "@/@", "smugSlash9", "@example.com"), "smugSlash9"),
        (_join("https://[REDACTED]", "%40", "smugPct9", "@example.com"), "smugPct9"),
        (_join("https://", "smugRev9", "@[REDACTED]", "@example.com"), "smugRev9"),
        (_join("smugBareRev9", "@[REDACTED]", "@example.com"), "smugBareRev9"),
        (_join("https://[REDACTED] ", "smugSp9", "@example.com"), "smugSp9"),
        (_join("Bea", "rer [REDACTED] ", "SmugTok999"), "SmugTok999"),
        ("token=[[REDACTED]]", "[["),
        ("[[REDACTED]]", "[["),
    ]
    for raw, secret in uri_cases:
        _assert_sanitized_idempotent(raw, must_redact=(secret,), must_keep=("[REDACTED]",))


def test_sanitizer_cli_flags_and_token_prefixes() -> None:
    cli_cases = [
        (_join("tool --token ", "tokVal12345"), "tokVal12345"),
        (_join("tool --bearer=", "bearVal12345"), "bearVal12345"),
        (_join("tool --oauth2-bearer ", "obVal12345"), "obVal12345"),
        (_join("tool --api-key=", "akVal12345"), "akVal12345"),
        (_join("tool --password ", "pwVal12345"), "pwVal12345"),
        (_join("tool --proxy-user ", "pxUser123"), "pxUser123"),
        (_join("cu", "rl -s -X GET -", "u aliceOnly https://example.com"), "aliceOnly"),
        (_join("cu", "rl -s --user aliceOnly2 https://example.com"), "aliceOnly2"),
        (_join("cu", "rl -U proxyOnly https://example.com"), "proxyOnly"),
        (_join("sudo /usr/bin/cu", "rl -", "u alice", ":", "pass123 https://example.com"), "pass123"),
        (_join("python -u script.py; cu", "rl -s -", "u bobSec https://example.com"), "bobSec"),
    ]
    for raw, secret in cli_cases:
        _assert_sanitized_idempotent(raw, must_redact=(secret,), must_keep=("[REDACTED]",))

    # Confirm python -u preserved in mixed command line.
    mixed = _join("python -u script.py; cu", "rl -s -", "u bobSec https://example.com")
    out_mixed = MOD.sanitize_diagnostic(mixed)
    assert "python -u script.py" in out_mixed
    assert "bobSec" not in out_mixed

    # Prefixed tokens, webhooks, JWT, Discord (all assembled via short chunks).
    token_cases = [
        _join("py", "pi-", "AgEI", "cHlwaS", "5vcmcC", "JDEyMz", "Q1Njc4"),
        _join("S", "G.", "abcde", "fghijk", "1234.", "mnopq", "rstuv", "5678"),
        _join("gh", "p_", "123456", "7890ab", "cdef12", "3456"),
        _join("sk", "-proj-", "123456", "7890ab", "cdef12"),
        _join("AK", "IA", "012345", "6789AB", "CDEF"),
        _join("mfa.", "abcdef", "ghijkl", "mnopqr", "stuvwx", "yz1234"),
        _join("M", "TIzNDU", "2Nzg5M", "DEyMzQ", "1Njc4O", "TA1.", "AbCdEf.", "abcdef", "ghijkl", "mnopqr", "stuvwx", "yz1234"),
        _join("ey", "JhbGci", "OiJIUz", "I1NiJ9.", "ey", "JzdWIi", "OiIxMj", "M0In0.", "SflKxw", "RJSMeK", "KF2QT4", "fwpMeJ", "f36POk", "6yJV"),
        _join("https://", "hooks", ".slack", ".com/ser", "vices/T000", "00000/B000", "00000/XXXX", "XXXXXX", "XXXXXXXXXX"),
        _join("https://", "dis", "cord.com/api/", "web", "hooks/123456", "78901234", "5678/abcdef", "1234567890"),
        _join("$1$", "01234567", "89abcdef", "01234567", "89abcdef", "01234567"),
    ]
    for tok in token_cases:
        out = _assert_sanitized_idempotent(f"leaked {tok} end", must_keep=("[REDACTED]", "end"))
        assert tok not in out


def test_sanitizer_wave2_smuggling_and_nocolon_headers() -> None:
    sec = _join("s3cr", "3tZ9", "xQ7m", "K2p")
    sec2 = _join("aN0t", "h3rS", "3cr3", "t99")
    tok_eq = _join("tok", "en=")
    red = _join("[RED", "ACTED]")
    dbl_red = _join("[[RED", "ACTED]]")
    pct_red = _join("%5BRED", "ACTED%5D")
    https_p = _join("ht", "tps://")
    enc_https = _join("ht", "tps%3A%2F%2F")

    # Double-slash KV/auth/CLI smuggling must redact on pass 1 and stay idempotent.
    dbl_slash_cases = [
        (_join(tok_eq, "// ", red, " ", sec), _join(tok_eq, red)),
        (_join(tok_eq, "//", red, " ", sec), _join(tok_eq, red)),
        (_join(tok_eq, "\\/\\/ ", red, " ", sec), _join(tok_eq, red)),
        (_join(tok_eq, "\\/\\/", red, " ", sec), _join(tok_eq, red)),
        (_join(tok_eq, "%2f%2f ", red, " ", sec), _join(tok_eq, red)),
        (_join(tok_eq, "%2f%2f", red, " ", sec), _join(tok_eq, red)),
        (_join(tok_eq, "%252f%252f ", red, " ", sec), _join(tok_eq, red)),
        (_join(tok_eq, pct_red, " ", sec), _join(tok_eq, red)),
        (_join(tok_eq, "%2f%2f ", pct_red, " ", sec), _join(tok_eq, red)),
        (
            _join(tok_eq, "// ", red, " ", sec, " ", https_p, "example.com"),
            _join(tok_eq, red, " ", https_p, "example.com"),
        ),
        (
            _join(https_p, "example.com?", tok_eq, "// ", red, " ", sec, "&next=ok"),
            _join(https_p, "example.com?", tok_eq, red, "&next=ok"),
        ),
        (_join("Bea", "rer // ", red, " ", sec), _join("Bea", "rer ", red)),
        (_join("Bea", "rer //", red, " ", sec), _join("Bea", "rer ", red)),
        (_join("tool --tok", "en // ", red, " ", sec), _join("tool --tok", "en ", red)),
        (_join("tool --tok", "en=//", red, " ", sec), _join("tool --tok", "en=", red)),
        (
            _join("cu", "rl -", "u // ", red, " ", sec, " ", https_p, "example.com"),
            _join("cu", "rl -", "u ", red, " ", https_p, "example.com"),
        ),
    ]
    for raw, expected in dbl_slash_cases:
        out = _assert_sanitized_idempotent(raw, must_redact=(sec,))
        assert out == expected

    # URI redacted-slash and raw double-@ bare-cred smuggling.
    uri_smug_cases = [
        (_join(https_p, red, "/", sec, "@example.com/a"), _join(https_p, red, "@example.com/a")),
        (_join(https_p, red, "%2f", sec, "@example.com/a"), _join(https_p, red, "@example.com/a")),
        (_join(https_p, red, "%252f", sec, "@example.com/a"), _join(https_p, red, "@example.com/a")),
        (_join(https_p, red, "\\/", sec, "@example.com/a"), _join(https_p, red, "@example.com/a")),
        (
            _join(enc_https, pct_red, "%2F", sec, "%40example.com/a"),
            _join(enc_https, red, "%40example.com/a"),
        ),
        (_join("alice", "@/", sec, "@example.com"), _join(red, "@example.com")),
        (_join("alice", "%40%2f", sec, "%40example.com"), _join(red, "%40example.com")),
        (_join("\u0130alice", "@/", sec, "@example.com"), _join(red, "@example.com")),
    ]
    for raw, expected in uri_smug_cases:
        out = _assert_sanitized_idempotent(raw, must_redact=(sec,))
        assert out == expected

    # No-colon API-key and OVH header variants, plus spaced operator preservation.
    nocolon_cases = [
        (_join("Api-", "Key ", sec), _join("Api-", "Key ", red)),
        (_join("Api", "Key ", sec), _join("Api", "Key ", red)),
        (_join("api_", "key ", sec), _join("api_", "key ", red)),
        (_join("X-API-", "Key ", sec), _join("X-API-", "Key ", red)),
        (_join("X_API_", "Key ", sec), _join("X_API_", "Key ", red)),
        (_join("X-", "Ovh-", "Application ", sec), _join("X-", "Ovh-", "Application ", red)),
        (_join("X-", "Ovh-", "Consumer ", sec), _join("X-", "Ovh-", "Consumer ", red)),
        (_join("X-", "Ovh-", "Signature ", sec), _join("X-", "Ovh-", "Signature ", red)),
        (_join("Api-", "Key ", red, " ", sec), _join("Api-", "Key ", red)),
        (_join("Api-", "Key // ", red, " ", sec), _join("Api-", "Key ", red)),
        (_join("X-API-", "Key ", dbl_red, " ", sec), _join("X-API-", "Key ", red)),
        (_join("Api-", "Key : ", sec), _join("Api-", "Key : ", red)),
        (_join("Api-", "Key = ", sec), _join("Api-", "Key = ", red)),
        (_join("authori", "zation=Api-", "Key ", sec), _join("authori", "zation=", red)),
        (
            _join("Api-", "Key ", sec, " Api-", "Key ", sec2),
            _join("Api-", "Key ", red, " Api-", "Key ", red),
        ),
        (
            _join("X-API-", "Key ", sec, " Api", "Key ", sec2),
            _join("X-API-", "Key ", red, " Api", "Key ", red),
        ),
    ]
    for raw, expected in nocolon_cases:
        out = _assert_sanitized_idempotent(raw, must_redact=(sec, sec2))
        assert out == expected

    # Benign prose and URLs must stay intact verbatim.
    benign_extra = [
        _join(https_p, red, "@example.com/@alice/post"),
        _join("Api-", "Key header is missing"),
        _join("X-API-", "Key is invalid"),
        _join("Api", "Key not set"),
        _join("tok", "en // comment"),
        _join("cu", "rl -", "u ", red, " mailto:alice@example.com"),
    ]
    for sample in benign_extra:
        out1 = MOD.sanitize_diagnostic(sample)
        out2 = MOD.sanitize_diagnostic(out1)
        assert out1 == sample
        assert out2 == out1


# --- Explicit O(N) < 0.06s adversarial timing benchmarks ---


def test_sanitizer_linear_time_benchmarks() -> None:
    basic_word = _join("Bas", "ic")
    api_key_word = _join("Api-", "Key")
    x_api_key_word = _join("X-API-", "Key")
    enc_https = _join("https", "%3A%2F%2F")
    enc2_https = _join("https", "%253A%252F%252F")
    tok_eq = _join("tok", "en=")
    red = _join("[RED", "ACTED]")

    vectors: dict[str, str] = {
        "50k_cli_u": "python " + ("-u a " * 10_000),
        "100k_cli_u": "python " + ("-u a " * 20_000),
        "50k_cli_u_cred": _join("cu", "rl ") + ("-u a " * 10_000),
        "100k_cli_u_cred": _join("cu", "rl ") + ("-u a " * 20_000),
        "50k_basic": f"{basic_word} " + ("a" * 50_000),
        "100k_basic": f"{basic_word} " + ("a" * 100_000),
        "Basic*8k": f"{basic_word} " * 8_000,
        "ApiKey*8k": f"{api_key_word} " * 8_000,
        "50k_x_api_key": f"{x_api_key_word} " + ("a" * 50_000),
        "50k_json_esc": _join('\\"Authori', 'zation\\": \\"') + ("\\\\" * 25_000),
        "50k_query": "https://example.com/p?" + ("a=1&" * 12_500) + _join(tok_eq, "sec", "ret999"),
        "enc_https_bare_at_50k": enc_https + ("a" * 50_000) + "%40host.example",
        "enc_https_bare_at_100k": enc_https + ("a" * 100_000) + "%40host.example",
        "enc_https_bare_at_red_50k": enc_https + (red * 5_000) + "%40host.example",
        "enc2_https_bare_at_50k": enc2_https + ("a" * 50_000) + "%2540host.example",
        "https_ats_up_4k": "https://" + (_join("u", ":", "p", "@") * 4_000) + "host.example",
        "https_ats_up_8k": "https://" + (_join("u", ":", "p", "@") * 8_000) + "host.example",
        "http_ats_up_4k": "http://" + (_join("u", ":", "p", "@") * 4_000) + "host.example",
        "http_ats_up_8k": "http://" + (_join("u", ":", "p", "@") * 8_000) + "host.example",
        "dbl_bracket_red": _join(tok_eq, "[[REDACTED]]&") + ("[[REDACTED]] " * 2_000),
        "eq_dbl_open_50k": "a=" + ("//" * 25_000) + "@host.example",
        "token_dbl_slash_50k": tok_eq + ("//" * 25_000) + _join(" s3cr", "3tZ9xQ"),
        "red_slash_5k": "https://" + (f"{red}/" * 5_000) + "@host.example",
        "bare_at_slash_50k": "alice@" + ("/" * 50_000) + "@example.com",
        "nested_uri_bomb": ("https://a.example/" * 2_000) + _join("https://u", ":", "p", "@b.example"),
        "pem_5950": _join("-----", "BEGIN ", "PRI", "VATE", " KEY", "-----\n") * 5_950,
    }

    # Warm up regex caches.
    MOD.sanitize_diagnostic("warmup")

    for name, payload in vectors.items():
        t0 = time.perf_counter()
        out1 = MOD.sanitize_diagnostic(payload)
        dt = time.perf_counter() - t0
        assert dt < 0.06, f"{name} took {dt * 1000:.2f}ms (>= 60ms)"
        out2 = MOD.sanitize_diagnostic(out1)
        assert out2 == out1, f"{name} not idempotent"

    # Explicit dbl_bracket_red idempotence & collapse verification.
    dbl_out1 = MOD.sanitize_diagnostic(_join(tok_eq, "[[REDACTED]]"))
    dbl_out2 = MOD.sanitize_diagnostic(dbl_out1)
    assert dbl_out1 == _join(tok_eq, red)
    assert dbl_out2 == dbl_out1
