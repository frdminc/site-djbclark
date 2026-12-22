"""Unit tests for bin/dyn-update.py (mocked; no network or live hosts)."""

from __future__ import annotations

import base64
import http.client
import importlib.util
import io
import json
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from email.message import Message
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest

REPO = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("dyn_update", REPO / "bin" / "dyn-update.py")
assert SPEC and SPEC.loader
dyn_update = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = dyn_update
SPEC.loader.exec_module(dyn_update)


class _FakeResponse:
    def __init__(self, status: int, body: bytes) -> None:
        self.status = status
        self._body = body
        self.read_sizes: list[int | None] = []
        self.closed = False

    def read(self, amt: int | None = None) -> bytes:
        self.read_sizes.append(amt)
        return self._body if amt is None else self._body[:amt]

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb) -> bool:
        self.closed = True
        return False


class _FakeOpener:
    def __init__(self, response: _FakeResponse | Exception) -> None:
        self._response = response
        self.requests: list[urllib.request.Request] = []
        self.timeouts: list[float | None] = []

    def open(self, req: urllib.request.Request, timeout: float | None = None):
        self.requests.append(req)
        self.timeouts.append(timeout)
        if isinstance(self._response, Exception):
            raise self._response
        return self._response


class _FailingReadHTTPError(urllib.error.HTTPError):
    def __init__(self, url: str, code: int, exc: Exception) -> None:
        super().__init__(url, code, "error", Message(), io.BytesIO(b""))
        self._exc = exc
        self.closed = False

    def read(self, amt: int | None = None) -> bytes:
        raise self._exc

    def close(self) -> None:
        self.closed = True
        super().close()


def _make_http_error(
    url: str,
    code: int,
    body: bytes,
    headers: dict[str, str] | None = None,
) -> urllib.error.HTTPError:
    hdrs = Message()
    for k, v in (headers or {}).items():
        hdrs[k] = v
    return urllib.error.HTTPError(url, code, "status", hdrs, io.BytesIO(body))


def _basic_auth(user: str, key: str) -> str:
    return base64.b64encode(f"{user}:{key}".encode()).decode("ascii")


class TestIsValidHostname:
    @pytest.mark.parametrize(
        "host",
        [
            "host.example.org",
            "host.example.org.",
            "a.b.c",
            "localhost",
            "a-1.b-2.example9.org",
            "a" * 63 + ".example.org",
            ("a" * 61 + ".") * 4 + "abcde",  # 253 chars total
        ],
    )
    def test_valid_hostnames(self, host: str) -> None:
        assert len(host) <= 253
        assert dyn_update.is_valid_hostname(host) is True

    @pytest.mark.parametrize(
        "host",
        [
            "",
            ".",
            "..",
            "-flag",
            "+opt",
            "@1.1.1.1",
            "host.example.org?a=b",
            "host.example.org#frag",
            "host.example.org&x=1",
            "host.example.org/path",
            "host name.example.org",
            " host.example.org",
            "host.example.org ",
            "host\r\n.example.org",
            "host.example.org\n",
            "host\x00.example.org",
            "a..b",
            "host.example.org..",
            "bad-.example.org",
            "sub.-bad.example.org",
            "a" * 64 + ".example.org",
            "a" * 60 + "." + "b" * 60 + "." + "c" * 60 + "." + "d" * 71,  # 254 chars
            None,
            b"host.example.org",
        ],
    )
    def test_invalid_hostnames(self, host: object) -> None:
        assert dyn_update.is_valid_hostname(host) is False  # type: ignore[arg-type]


class TestResolveUser:
    def test_prefers_env(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("DYNDNS_USER", "env-account")
        assert dyn_update._resolve_user() == "env-account"

    def test_falls_back_to_getpass(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.delenv("DYNDNS_USER", raising=False)
        monkeypatch.setattr(dyn_update.getpass, "getuser", lambda: "local-account")
        assert dyn_update._resolve_user() == "local-account"

    @pytest.mark.parametrize("exc", [OSError("no tty"), KeyError("uid"), ImportError("pwd")])
    def test_getpass_errors_return_empty(
        self,
        monkeypatch: pytest.MonkeyPatch,
        exc: Exception,
    ) -> None:
        monkeypatch.delenv("DYNDNS_USER", raising=False)

        def _boom() -> str:
            raise exc

        monkeypatch.setattr(dyn_update.getpass, "getuser", _boom)
        assert dyn_update._resolve_user() == ""


class TestCurrentIps:
    def test_rejects_invalid_hostname_without_running_dig(self) -> None:
        with patch.object(dyn_update.subprocess, "run") as mock_run:
            assert dyn_update.current_ips("-flag") == []
            mock_run.assert_not_called()

    def test_validates_ipv4_and_subprocess_options(self) -> None:
        stdout = (
            "target.example.org.\n"
            "999.999.999.999\n"
            "1.2.3.4.5\n"
            "01.02.03.04\n"
            "2001:4860:4860::8888\n"
            ";; connection timed out\n"
            "\n"
            "  93.184.216.34  \n"
            "1.1.1.1\n"
        )
        with patch.object(
            dyn_update.subprocess,
            "run",
            return_value=SimpleNamespace(stdout=stdout),
        ) as mock_run:
            got = dyn_update.current_ips("host.example.org")
        assert got == ["93.184.216.34", "1.1.1.1"]
        mock_run.assert_called_once_with(
            ["dig", "+short", "A", "host.example.org", "@1.1.1.1"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=dyn_update._DIG_TIMEOUT,
            check=False,
        )

    @pytest.mark.parametrize(
        "exc",
        [
            FileNotFoundError("dig missing"),
            subprocess.TimeoutExpired(cmd=["dig"], timeout=20.0),
        ],
    )
    def test_handles_subprocess_errors(self, exc: Exception) -> None:
        with patch.object(dyn_update.subprocess, "run", side_effect=exc):
            assert dyn_update.current_ips("host.example.org") == []

    def test_handles_none_stdout(self) -> None:
        with patch.object(
            dyn_update.subprocess,
            "run",
            return_value=SimpleNamespace(stdout=None),
        ):
            assert dyn_update.current_ips("host.example.org") == []


class TestCall:
    def test_missing_key(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.delenv("DYNDNS_UPDATE_KEY", raising=False)
        monkeypatch.setattr(dyn_update, "USER", "acct")
        with patch.object(dyn_update.urllib.request, "build_opener") as mock_opener:
            status, body = dyn_update.call("host.example.org", "93.184.216.34")
        assert status == 0
        assert "DYNDNS_UPDATE_KEY not set" in body
        mock_opener.assert_not_called()

    @pytest.mark.parametrize(
        ("host", "ip"),
        [
            ("-bad", "93.184.216.34"),
            ("host.example.org?evil=1", "93.184.216.34"),
            ("host.example.org", "not-an-ip"),
            ("host.example.org", "999.999.999.999"),
        ],
    )
    def test_invalid_hostname_or_ip(
        self,
        monkeypatch: pytest.MonkeyPatch,
        host: str,
        ip: str,
    ) -> None:
        monkeypatch.setenv("DYNDNS_UPDATE_KEY", "s3cr3t")
        monkeypatch.setattr(dyn_update, "USER", "acct")
        with patch.object(dyn_update.urllib.request, "build_opener") as mock_opener:
            assert dyn_update.call(host, ip) == (0, "ValueError: invalid hostname or IP")
        mock_opener.assert_not_called()

    @pytest.mark.parametrize(
        ("user", "key"),
        [
            ("bad\r\nuser", "s3cr3t"),
            ("acct", "s3cr3t\r\nX-Injected: 1"),
            ("acct", "s3cr3t\r\n"),
            ("acct", "s3c\x00ret"),
            ("", "s3cr3t"),
        ],
    )
    def test_invalid_credentials(
        self,
        monkeypatch: pytest.MonkeyPatch,
        user: str,
        key: str,
    ) -> None:
        monkeypatch.setattr(dyn_update, "USER", user)
        monkeypatch.setattr(dyn_update.getpass, "getuser", lambda: "")
        p_env = patch.object(dyn_update.os, "environ", {"DYNDNS_UPDATE_KEY": key})
        p_opener = patch.object(dyn_update.urllib.request, "build_opener")
        with p_env, p_opener as mock_opener:
            assert dyn_update.call("host.example.org", "93.184.216.34") == (
                0,
                "ValueError: invalid credentials",
            )
        mock_opener.assert_not_called()

    def test_env_user_fallback_and_urlencoded_ipv6(self, monkeypatch: pytest.MonkeyPatch) -> None:
        secret = "my-super-secret"
        monkeypatch.setenv("DYNDNS_UPDATE_KEY", secret)
        monkeypatch.setenv("DYNDNS_USER", "envuser")
        monkeypatch.setattr(dyn_update, "USER", "")
        fake_resp = _FakeResponse(200, b"good 2001:4860:4860::8888\n")
        fake_opener = _FakeOpener(fake_resp)
        with patch.object(dyn_update.urllib.request, "build_opener", return_value=fake_opener):
            status, body = dyn_update.call("host.example.org", "2001:4860:4860:0::8888")
        assert status == 200
        assert body == "good 2001:4860:4860::8888"
        assert fake_resp.read_sizes == [dyn_update._MAX_RESPONSE_BYTES]
        assert fake_resp.closed is True
        assert fake_opener.timeouts == [dyn_update._HTTP_TIMEOUT]
        req = fake_opener.requests[0]
        expected_query = urllib.parse.urlencode(
            {"hostname": "host.example.org", "myip": "2001:4860:4860::8888"}
        )
        assert req.full_url == f"{dyn_update.ENDPOINT}?{expected_query}"
        assert "%3A" in req.full_url
        assert req.get_header("Authorization") == f"Basic {_basic_auth('envuser', secret)}"
        assert req.get_header("User-agent") == dyn_update.UA

    def test_bounded_read_caps_oversized_body(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("DYNDNS_UPDATE_KEY", "k")
        monkeypatch.setattr(dyn_update, "USER", "u")
        big_body = b"x" * (dyn_update._MAX_RESPONSE_BYTES + 1000)
        fake_resp = _FakeResponse(200, big_body)
        fake_opener = _FakeOpener(fake_resp)
        with patch.object(dyn_update.urllib.request, "build_opener", return_value=fake_opener):
            status, body = dyn_update.call("host.example.org", "93.184.216.34")
        assert status == 200
        assert len(body) == dyn_update._MAX_RESPONSE_BYTES
        assert fake_resp.read_sizes == [dyn_update._MAX_RESPONSE_BYTES]

    def test_redirect_refused_without_forwarding_auth(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("DYNDNS_UPDATE_KEY", "secret-key")
        monkeypatch.setattr(dyn_update, "USER", "acct")
        calls: list[urllib.request.Request] = []

        class _RedirectingHandler(urllib.request.BaseHandler):
            handler_order = 100

            def https_open(self, req: urllib.request.Request):
                calls.append(req)
                hdrs = Message()
                hdrs["Location"] = "https://other.example.invalid/collect"
                resp = urllib.response.addinfourl(
                    io.BytesIO(b"redirecting"),
                    hdrs,
                    req.full_url,
                    code=302,
                )
                resp.msg = "Found"
                return resp

        real_build_opener = urllib.request.build_opener

        def _build_with_stub(*handlers):
            assert any(isinstance(h, dyn_update._NoRedirect) for h in handlers)
            return real_build_opener(*handlers, _RedirectingHandler())

        with patch.object(dyn_update.urllib.request, "build_opener", side_effect=_build_with_stub):
            status, body = dyn_update.call("host.example.org", "93.184.216.34")

        assert status == 302
        assert body == "redirecting"
        assert len(calls) == 1
        assert calls[0].full_url.startswith(dyn_update.ENDPOINT)
        req = calls[0]
        assert dyn_update._NoRedirect().redirect_request(
            req, io.BytesIO(b""), 302, "Found", Message(), "https://other.example.invalid/"
        ) is None

    def test_http_error_bounded_read_and_redaction(self, monkeypatch: pytest.MonkeyPatch) -> None:
        secret = "top-secret-token"
        monkeypatch.setenv("DYNDNS_UPDATE_KEY", secret)
        monkeypatch.setattr(dyn_update, "USER", "acct")
        auth = _basic_auth("acct", secret)
        err = _make_http_error(
            dyn_update.ENDPOINT,
            401,
            f"badauth key={secret} auth={auth}".encode(),
        )
        fake_opener = _FakeOpener(err)
        with patch.object(dyn_update.urllib.request, "build_opener", return_value=fake_opener):
            status, body = dyn_update.call("host.example.org", "93.184.216.34")
        assert status == 401
        assert secret not in body
        assert auth not in body
        assert body == "badauth key=[REDACTED] auth=[REDACTED]"

    @pytest.mark.parametrize("read_exc", [OSError("reset"), http.client.IncompleteRead(b"")])
    def test_http_error_read_failure_returns_empty_body(
        self,
        monkeypatch: pytest.MonkeyPatch,
        read_exc: Exception,
    ) -> None:
        monkeypatch.setenv("DYNDNS_UPDATE_KEY", "secret-key")
        monkeypatch.setattr(dyn_update, "USER", "acct")
        err = _FailingReadHTTPError(dyn_update.ENDPOINT, 502, read_exc)
        fake_opener = _FakeOpener(err)
        with patch.object(dyn_update.urllib.request, "build_opener", return_value=fake_opener):
            status, body = dyn_update.call("host.example.org", "93.184.216.34")
        assert status == 502
        assert body == ""
        assert err.closed is True

    def test_url_error_redacts_key_and_auth(self, monkeypatch: pytest.MonkeyPatch) -> None:
        secret = "super-secret-value"
        monkeypatch.setenv("DYNDNS_UPDATE_KEY", secret)
        monkeypatch.setattr(dyn_update, "USER", "acct")
        auth = _basic_auth("acct", secret)
        err = urllib.error.URLError(f"boom key={secret} auth={auth}")
        fake_opener = _FakeOpener(err)
        with patch.object(dyn_update.urllib.request, "build_opener", return_value=fake_opener):
            status, body = dyn_update.call("host.example.org", "93.184.216.34")
        assert status == 0
        assert secret not in body
        assert auth not in body
        assert body == "URLError: <urlopen error boom key=[REDACTED] auth=[REDACTED]>"


class TestMain:
    def test_check_outputs_json(self, capsys: pytest.CaptureFixture[str]) -> None:
        with patch.object(dyn_update, "current_ips", return_value=["93.184.216.34"]):
            rc = dyn_update.main(["check", "host.example.org"])
        assert rc == 0
        payload = json.loads(capsys.readouterr().out)
        assert payload == {"hostname": "host.example.org", "public_a": ["93.184.216.34"]}

    @pytest.mark.parametrize(
        "argv",
        [
            [],
            ["check"],
            ["bogus", "host.example.org"],
            ["check", "-bad"],
            ["check", "host.example.org", "extra"],
            ["set", "host.example.org"],
            ["set", "-bad", "93.184.216.34"],
            ["set", "host.example.org", "not-an-ip"],
            ["set", "host.example.org", "93.184.216.34", "--unknown"],
            ["set", "host.example.org", "192.168.1.10", "--allow-private", "--extra"],
            ["set", "host.example.org", "192.168.1.10", "--allow-private", "--allow-private"],
        ],
    )
    def test_invalid_cli_args_return_2(self, argv: list[str]) -> None:
        with patch.object(dyn_update, "call") as mock_call:
            assert dyn_update.main(argv) == 2
            mock_call.assert_not_called()

    def test_private_ip_refused_without_override(
        self,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        with patch.object(dyn_update, "call") as mock_call:
            rc = dyn_update.main(["set", "internal.example.org", "192.168.1.10"])
        assert rc == 2
        assert "REFUSED" in capsys.readouterr().err
        mock_call.assert_not_called()

    def test_private_ip_allowed_with_flag(self, capsys: pytest.CaptureFixture[str]) -> None:
        p_ips = patch.object(dyn_update, "current_ips", return_value=[])
        p_call = patch.object(dyn_update, "call", return_value=(200, "good 192.168.1.10"))
        with p_ips, p_call as mock_call:
            rc = dyn_update.main(
                ["set", "internal.example.org", "192.168.1.10", "--allow-private"]
            )
        assert rc == 0
        mock_call.assert_called_once_with("internal.example.org", "192.168.1.10")
        assert "WARNING:" in capsys.readouterr().err

    def test_nochg_precheck_skips_http_call(self, capsys: pytest.CaptureFixture[str]) -> None:
        p_ips = patch.object(dyn_update, "current_ips", return_value=["93.184.216.34"])
        p_call = patch.object(dyn_update, "call")
        with p_ips, p_call as mock_call:
            rc = dyn_update.main(["set", "host.example.org", "93.184.216.34"])
        assert rc == 0
        mock_call.assert_not_called()
        assert "sending nothing" in capsys.readouterr().out

    def test_normalizes_ipv6_before_precheck_and_call(self) -> None:
        raw_v6 = "2001:4860:4860:0000:0000:0000:0000:8888"
        canon_v6 = "2001:4860:4860::8888"
        p_ips = patch.object(dyn_update, "current_ips", return_value=[canon_v6])
        p_call = patch.object(dyn_update, "call")
        with p_ips, p_call as mock_call:
            rc = dyn_update.main(["set", "host.example.org", raw_v6])
        assert rc == 0
        mock_call.assert_not_called()

        p_ips2 = patch.object(dyn_update, "current_ips", return_value=[])
        p_call2 = patch.object(dyn_update, "call", return_value=(200, f"good {canon_v6}"))
        with p_ips2, p_call2 as mock_call2:
            rc = dyn_update.main(["set", "host.example.org", raw_v6])
        assert rc == 0
        mock_call2.assert_called_once_with("host.example.org", canon_v6)

    @pytest.mark.parametrize(
        ("response", "expected_rc"),
        [
            ((200, "good 93.184.216.34"), 0),
            ((200, "nochg 93.184.216.34"), 0),
            ((200, "badauth"), 1),
            ((500, ""), 1),
        ],
    )
    def test_set_return_codes(self, response: tuple[int, str], expected_rc: int) -> None:
        p_ips = patch.object(dyn_update, "current_ips", return_value=["1.1.1.1"])
        p_call = patch.object(dyn_update, "call", return_value=response)
        with p_ips, p_call:
            rc = dyn_update.main(["set", "host.example.org", "93.184.216.34"])
        assert rc == expected_rc

    def test_keyboard_interrupt_returns_130(self) -> None:
        with patch.object(dyn_update, "current_ips", side_effect=KeyboardInterrupt):
            assert dyn_update.main(["set", "host.example.org", "93.184.216.34"]) == 130
