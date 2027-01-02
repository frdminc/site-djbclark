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
import shutil
import ssl
import subprocess
import sys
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
    expected_sig = (
        "$1$"
        + hashlib.sha1(
            f"{SAMPLE_AS}+{SAMPLE_CK}+GET+{base}/me++{expected_now}".encode()
        ).hexdigest()
    )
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
    with mock.patch.object(
        MOD._HTTPS_OPENER, "open", side_effect=lambda *a, **kw: next(calls)
    ):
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
        assert (
            MOD.probe("ovh-us", base, SAMPLE_AK, SAMPLE_AS, SAMPLE_CK)
            == "unreachable (URLError)"
        )

    # /me network failure returns failed(...) cleanly instead of traceback.
    seq: list[Any] = [
        _FakeResponse(b"1750000000"),
        http.client.RemoteDisconnected("closed"),
    ]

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
    with mock.patch.object(
        MOD._HTTPS_OPENER, "open", side_effect=lambda *a, **kw: next(seq2)
    ):
        assert (
            MOD.probe("ovh-us", base, SAMPLE_AK, SAMPLE_AS, SAMPLE_CK)
            == "failed (ValueError)"
        )


def test_main_missing_env_vars_and_output_format(
    capsys: pytest.CaptureFixture[str],
) -> None:
    for missing in (
        "OVH_APPLICATION_KEY",
        "OVH_APPLICATION_SECRET",
        "OVH_CONSUMER_KEY",
    ):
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
        mock.patch.object(
            MOD,
            "probe",
            side_effect=["200 ACCEPTED  (account: me)", "403 bad", "403 bad"],
        ),
    ):
        rc = MOD.main([])
    out = capsys.readouterr().out
    assert rc == 0
    assert (
        f"credential: AK len={len(SAMPLE_AK)}, AS len={len(SAMPLE_AS)}, CK len={len(SAMPLE_CK)}"
        in out
    )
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
        h
        for h in MOD._HTTPS_OPENER.handlers
        if isinstance(h, urllib.request.HTTPSHandler)
    ]
    assert len(https_handlers) == 1
    handler: Any = https_handlers[0]
    ctx = handler._context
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
                resp: Any = urllib.response.addinfourl(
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
            req,
            io.BytesIO(b""),
            code,
            "Found",
            email.message.Message(),
            "https://evil.example/",
        )
    assert exc.value.code == code
    assert exc.value.reason == "redirect refused"
    exc.value.close()


def test_bounded_reads_and_server_time_validation() -> None:
    base = "https://api.us.ovhcloud.com/1.0"

    # Oversized /auth/time response rejected.
    with mock.patch.object(
        MOD._HTTPS_OPENER,
        "open",
        return_value=_FakeResponse(b"1" * (MOD.MAX_TIME_BYTES + 1)),
    ):
        assert (
            MOD.probe("ovh-us", base, SAMPLE_AK, SAMPLE_AS, SAMPLE_CK)
            == "unreachable (ValueError)"
        )

    # Invalid /auth/time payloads (Arabic-Indic digits, out-of-range, non-UTF-8).
    for bad_time in (
        b"",
        b"-1750000000",
        b"999",
        b"99999999999",
        "١٧٥٠٠٠٠٠٠٠".encode(),
        b"\xff\xfe",
    ):
        with mock.patch.object(
            MOD._HTTPS_OPENER, "open", return_value=_FakeResponse(bad_time)
        ):
            res = MOD.probe("ovh-us", base, SAMPLE_AK, SAMPLE_AS, SAMPLE_CK)
        assert res.startswith("unreachable (")

    # Oversized /me response rejected cleanly.
    oversized = b'{"nichandle":"' + (b"a" * (MOD.MAX_RESPONSE_BYTES + 5)) + b'"}'
    calls = iter([_FakeResponse(b"1750000000"), _FakeResponse(oversized)])
    with mock.patch.object(
        MOD._HTTPS_OPENER, "open", side_effect=lambda *a, **kw: next(calls)
    ):
        assert (
            MOD.probe("ovh-us", base, SAMPLE_AK, SAMPLE_AS, SAMPLE_CK)
            == "failed (ValueError)"
        )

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
def test_validate_credential_rejects_controls_whitespace_subclasses(
    bad_val: Any,
) -> None:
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


# --- Delegation to shared bin/diag_redact.py and standalone fallback ---


def test_sanitize_diagnostic_delegates_to_diag_redact() -> None:
    bin_dir = str(REPO_ROOT / "bin")
    if bin_dir not in sys.path:
        sys.path.insert(0, bin_dir)
    import diag_redact

    assert MOD._shared_sanitize_diagnostic is diag_redact.sanitize_diagnostic
    assert MOD.REDACTED == diag_redact.REDACTED
    assert MOD.DEFAULT_MAX_LEN == diag_redact.DEFAULT_MAX_LEN

    with mock.patch.object(
        MOD, "_shared_sanitize_diagnostic", wraps=diag_redact.sanitize_diagnostic
    ) as spy:
        out = MOD.sanitize_diagnostic(
            "hello\nworld", max_len=32, max_bytes=24, single_line=True
        )
    assert out == "hello world"
    spy.assert_called_once_with(
        "hello\nworld", max_len=32, max_bytes=24, single_line=True
    )

    # Exact-secret path redacts caller-supplied secrets without corrupting [REDACTED].
    tok = _join("aa", "11", "bb", "22")
    raw = _join("prefix ", tok, " [REDACTED] ", tok, " end")
    assert (
        MOD.sanitize_diagnostic(raw, secrets=(tok,))
        == "prefix [REDACTED] [REDACTED] [REDACTED] end"
    )

    # Rejects bool lengths and short-circuits zero/negative limits.
    with pytest.raises(TypeError):
        MOD.sanitize_diagnostic("ok", secrets=(tok,), max_len=True)
    with pytest.raises(TypeError):
        MOD.sanitize_diagnostic("ok", secrets=(tok,), max_bytes=False)
    assert MOD.sanitize_diagnostic("ok", secrets=(tok,), max_len=0) == ""
    assert MOD.sanitize_diagnostic("ok", secrets=(tok,), max_bytes=0) == ""


def test_sanitize_diagnostic_integration_ovh_and_low_entropy() -> None:
    val = _join("aa", "bb", "11", "22", "cc", "33")
    ovh_sig = _join("$1$", "01234567", "89abcdef", "01234567", "89abcdef", "01234567")
    cases = [
        (_join("ovh_", "application_key=", val), ()),
        (_join("ovh_", "consumer_key=", val), ()),
        (_join("ovh_", "signature=", ovh_sig), ()),
        (_join("X-", "Ovh-", "Application: ", val), (val,)),
        (_join("X-", "Ovh-", "Consumer: ", val), (val,)),
        (_join("X-", "Ovh-", "Signature: ", ovh_sig), (ovh_sig,)),
        (_join("cu", "rl -s -", "u ", "usr1:", val, " https://example.com"), ()),
        (_join("cu", "rl --", "us", "er ", "usr1:", val, " https://example.com"), ()),
        (_join("Bea", "rer ", val), ()),
        (_join("https://usr1", ":", val, "@example.com/a"), ()),
    ]
    for raw, secs in cases:
        out1 = MOD.sanitize_diagnostic(raw, secrets=secs)
        out2 = MOD.sanitize_diagnostic(out1, secrets=secs)
        assert out2 == out1
        for sec in secs or (ovh_sig if "$1$" in raw else val,):
            assert sec not in out1, f"leaked {sec!r} in {out1!r}"
        assert MOD.REDACTED in out1

    for benign in (
        "200 ACCEPTED (account: ab12345-ovh)",
        "The application key is invalid",
        "[REDACTED]",
    ):
        assert MOD.sanitize_diagnostic(benign) == benign
    assert (
        MOD.sanitize_diagnostic(
            "200 ACCEPTED  (account: ab12345-ovh)", single_line=False
        )
        == "200 ACCEPTED  (account: ab12345-ovh)"
    )


def test_skill_everywhere_source_marker_resolves_shared_diag_redact(
    tmp_path: Path,
) -> None:
    copied_skill = tmp_path / "copied-skill"
    copied_scripts = copied_skill / "scripts"
    copied_scripts.mkdir(parents=True)
    copied_script = copied_scripts / "ovh-region-check.py"
    shutil.copy2(SCRIPT_PATH, copied_script)
    (copied_skill / ".skill-everywhere").write_text(
        f"source={REPO_ROOT / 'skills' / 'ovhcloud-api'}\nmanaged-by=bin/skill-everywhere\n",
        encoding="utf-8",
    )

    code = (
        "import importlib.util, pathlib, sys; "
        f"p = pathlib.Path({str(copied_script)!r}); "
        "spec = importlib.util.spec_from_file_location('ovh_rc_se', p); "
        "m = importlib.util.module_from_spec(spec); "
        "spec.loader.exec_module(m); "
        "fn = m._shared_sanitize_diagnostic; "
        "assert fn is not m._fallback_sanitize_diagnostic; "
        "assert fn.__module__ == 'diag_redact'; "
        f"assert pathlib.Path(sys.modules['diag_redact'].__file__).resolve() == pathlib.Path({str(REPO_ROOT / 'bin' / 'diag_redact.py')!r}).resolve(); "
        "assert m.sanitize_diagnostic('tok' + 'en=aaaa1111') == 'tok' + 'en=[REDACTED]'"
    )
    proc = subprocess.run(
        [sys.executable, "-I", "-c", code],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"stdout={proc.stdout!r}\nstderr={proc.stderr!r}"


def test_skill_everywhere_ignores_relative_source_marker(tmp_path: Path) -> None:
    # Ensure a relative source= entry cannot hijack diag_redact import from CWD.
    evil_bin = tmp_path / "site-djbclark" / "bin"
    evil_bin.mkdir(parents=True)
    (evil_bin / "diag_redact.py").write_text(
        "DEFAULT_MAX_LEN = 1\nREDACTED = 'HIJACKED'\n"
        "def sanitize_diagnostic(*a, **kw): return 'HIJACKED'\n",
        encoding="utf-8",
    )
    copied_skill = tmp_path / "copied-rel"
    copied_scripts = copied_skill / "scripts"
    copied_scripts.mkdir(parents=True)
    copied_script = copied_scripts / "ovh-region-check.py"
    shutil.copy2(SCRIPT_PATH, copied_script)
    (copied_skill / ".skill-everywhere").write_text(
        "source=site-djbclark/skills/ovhcloud-api\n",
        encoding="utf-8",
    )

    code = (
        "import importlib.util, pathlib; "
        f"p = pathlib.Path({str(copied_script)!r}); "
        "spec = importlib.util.spec_from_file_location('ovh_rc_rel', p); "
        "m = importlib.util.module_from_spec(spec); "
        "spec.loader.exec_module(m); "
        "assert m._shared_sanitize_diagnostic is m._fallback_sanitize_diagnostic; "
        "assert m.REDACTED == '[REDACTED]'"
    )
    proc = subprocess.run(
        [sys.executable, "-I", "-c", code],
        cwd=str(tmp_path),
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"stdout={proc.stdout!r}\nstderr={proc.stderr!r}"


def test_isolated_fallback_quoted_unclosed_and_redos_bounds(tmp_path: Path) -> None:
    standalone = tmp_path / "standalone" / "ovh-region-check.py"
    standalone.parent.mkdir(parents=True)
    shutil.copy2(SCRIPT_PATH, standalone)

    code = r"""
import importlib.util, pathlib, sys, time
p = pathlib.Path(sys.argv[1])
spec = importlib.util.spec_from_file_location("ovh_rc_fb", p)
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
assert m._shared_sanitize_diagnostic is m._fallback_sanitize_diagnostic

def j(*parts):
    return "".join(parts)

s = j("aaaa", "1111", " bbbb")
sig = j("$1$", "01234567", "89abcdef", "01234567", "89abcdef", "01234567")
cases = [
    (j("Bea", "rer '", s, "'"), j("Bea", "rer '[REDACTED]'")),
    (j("Bea", 'rer "', s, '"'), j("Bea", 'rer "[REDACTED]"')),
    (j("Bea", 'rer \\"', s, '\\"'), j("Bea", 'rer \\"[REDACTED]\\"')),
    (j("Bea", 'rer "', s), j("Bea", 'rer "[REDACTED]"')),
    (j("Bea", "rer '", s), j("Bea", "rer '[REDACTED]'")),
    (j("Bea", 'rer \\"', s), j("Bea", 'rer \\"[REDACTED]\\"')),
    (j("tok", "en='", s, "'"), j("tok", "en='[REDACTED]'")),
    (j("tok", 'en="', s, '"'), j("tok", 'en="[REDACTED]"')),
    (j("tok", 'en=\\"', s, '\\"'), j("tok", 'en=\\"[REDACTED]\\"')),
    (j("tok", 'en="', s), j("tok", 'en="[REDACTED]"')),
    (j("tok", "en='", s), j("tok", "en='[REDACTED]'")),
    (j("tok", 'en=\\"', s), j("tok", 'en=\\"[REDACTED]\\"')),
    (j("ovh_", 'signature="', s, '"'), j("ovh_", 'signature="[REDACTED]"')),
    (j("X-", "Ovh-", "Consumer: '", s, "'"), j("X-", "Ovh-", "Consumer: '[REDACTED]'")),
    (j("sig=", sig), "sig=[REDACTED]"),
    (j("https://usr1", ":", "pw11", "@example.com/p"), "https://[REDACTED]@example.com/p"),
    ("https://example.com/p?e=alice@example.com", "https://example.com/p?e=alice@example.com"),
    (j("https://example.com/p?", "tok", "en=aa11&ok=1"), j("https://example.com/p?", "tok", "en=[REDACTED]&ok=1")),
]
for raw, expected in cases:
    out1 = m.sanitize_diagnostic(raw)
    out2 = m.sanitize_diagnostic(out1)
    assert out1 == expected, f"{raw!r} -> {out1!r} != {expected!r}"
    assert out2 == out1, f"not idempotent: {out1!r} -> {out2!r}"

# ReDoS bounds checks for URL scheme and unclosed quotes
for payload in (
    ("a" * 50_000) + "://@",
    "https://" + ("a" * 50_000) + " @",
    j("tok", 'en="') + ("\\a" * 10_000),
    j("Bea", 'rer \\"') + ("\\a" * 10_000),
):
    t0 = time.perf_counter()
    m.sanitize_diagnostic(payload)
    dt = time.perf_counter() - t0
    assert dt < 0.05, f"fallback took {dt:.3f}s"

# Bool/zero limit handling
for kw in ({"max_len": True}, {"max_bytes": False}):
    try:
        m.sanitize_diagnostic("ok", **kw)
    except TypeError:
        pass
    else:
        raise AssertionError(f"expected TypeError for {kw}")
assert m.sanitize_diagnostic("ok", max_len=0) == ""
assert m.sanitize_diagnostic("ok", max_bytes=0) == ""
assert m.sanitize_diagnostic("abcdef", max_len=5) == "ab..."
assert m.sanitize_diagnostic("abcdef", max_bytes=5) == "ab..."
"""
    proc = subprocess.run(
        [sys.executable, "-I", "-c", code, str(standalone)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"stdout={proc.stdout!r}\nstderr={proc.stderr!r}"
