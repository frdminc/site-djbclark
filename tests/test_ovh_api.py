"""Unit, security, and performance tests for skills/ovhcloud-api/scripts/ovh-api.py."""
from __future__ import annotations

import ast
import hashlib
import http.client
import http.server
import importlib.util
import io
import json
import pathlib
import threading
import time
import urllib.error
import urllib.parse

import pytest

SCRIPT_PATH = pathlib.Path(__file__).resolve().parents[1] / "skills" / "ovhcloud-api" / "scripts" / "ovh-api.py"

TEST_AK = "test-appkey-12345"
TEST_AS = "test-secret-67890"
TEST_CK = "test-conskey-abcde"


def _load_module():
    spec = importlib.util.spec_from_file_location("ovh_api_mod", SCRIPT_PATH)
    if spec is None or spec.loader is None:
        raise RuntimeError("could not load ovh-api.py module spec")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


ovh_api = _load_module()


def _set_valid_env(monkeypatch, endpoint: str = "ovh-us") -> None:
    monkeypatch.setenv("OVH_APPLICATION_KEY", TEST_AK)
    monkeypatch.setenv("OVH_APPLICATION_SECRET", TEST_AS)
    monkeypatch.setenv("OVH_CONSUMER_KEY", TEST_CK)
    monkeypatch.setenv("OVH_ENDPOINT", endpoint)


def _start_server(handler_cls):
    srv = http.server.HTTPServer(("127.0.0.1", 0), handler_cls)
    port = srv.server_address[1]
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    return srv, port


def test_endpoints_preserves_ovh_us_literal_line():
    src = SCRIPT_PATH.read_text(encoding="utf-8")
    assert '"ovh-us": "https://api.us.ovhcloud.com/1.0"' in src


def test_ast_py39_no_assert_no_isinstance():
    src = SCRIPT_PATH.read_text(encoding="utf-8")
    tree = ast.parse(src, filename="ovh-api.py", feature_version=(3, 9))
    assert not any(isinstance(node, ast.Assert) for node in ast.walk(tree))
    isinstance_calls = [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "isinstance"
    ]
    assert isinstance_calls == []


@pytest.mark.parametrize(
    "bad_method",
    [
        "",
        "get",
        "post",
        "GET\n",
        "GET\r\n",
        " GET",
        "GET ",
        "GET\x00",
        "G\u017fT",
        "G3T",
        "A" * 17,
        "GET/POST",
    ],
)
def test_invalid_methods_rejected(bad_method, capsys):
    rc = ovh_api.main([bad_method, "/me"])
    assert rc == 2
    assert "HTTP method" in capsys.readouterr().err


def test_write_gate_refuses_non_get(capsys):
    rc = ovh_api.main(["POST", "/me"])
    assert rc == 2
    assert "--allow-write" in capsys.readouterr().err


@pytest.mark.parametrize(
    "bad_path",
    [
        "",
        "me",
        "//example.com/me",
        "///example.com/me",
        "/vps//x",
        "/vps\\x",
        "/vps/x#frag",
        "/vps/x with space",
        "/vps/x\t",
        "/vps/x\r",
        "/vps/x\n",
        "/vps/x\x00",
        "/vps/x\x7f",
        "/vps/x\x85",
        "/vps/x\u2028",
        "/vps/%2fx",
        "/vps/%2Fx",
        "/vps/%252fx",
        "/vps/%5cx",
        "/vps/%00x",
        "/vps/%0dx",
        "/vps/%0ax",
        "/vps/%7f",
        "/vps/%c2%85",
        "/vps/%23frag",
        "/vps/%3fquery",
        "/vps/%c0",
        "/vps/%ed%a0%80",
        "/vps/%25ed%25a0%2580",
        "/vps/.",
        "/vps/..",
        "/vps/../order",
        "/vps/./x",
        "/vps/%2e/x",
        "/vps/%2e%2e/order",
        "/vps/%252e%252e/order",
        "/vps/" + ("%25" * 10) + "2f",
        "/vps/x?a=1#frag",
        "/vps/x?a=1%23frag",
        "/vps/x?a=1%2523frag",
        "/vps/x?a=1%0a",
        "/vps/x?a=1%0d%0aX:1",
        "/vps/x?a=1%00",
        "/vps/x?a=1%7f",
        "/vps/x?a=1%c2%85",
        "/vps/x?a=%c0",
        "/vps/x?a=1 2",
        "/" + ("a" * 5000),
    ],
)
def test_invalid_paths_rejected(bad_path, capsys):
    rc = ovh_api.main(["GET", bad_path])
    assert rc == 2
    assert "invalid path" in capsys.readouterr().err


def test_valid_paths_with_encoded_space_in_query_and_literal_percent():
    p_only, unq, q = ovh_api._normalize_and_validate_path("/vps?label=hello%20world")
    assert (p_only, unq, q) == ("/vps", "/vps", "label=hello%20world")
    p_only2, unq2, q2 = ovh_api._normalize_and_validate_path("/vps/100%25ok")
    assert (p_only2, unq2, q2) == ("/vps/100%25ok", "/vps/100%ok", "")


@pytest.mark.parametrize(
    "billable_path",
    [
        "/order",
        "/order/",
        "/order/cart",
        "/order?foo=1",
        "/ORDER/cart",
        "/%6frder/cart",
        "/%256frder/cart",
        "/v1/order",
        "/v1/order/cart",
        "/V1/order/cart",
        "/%761/%6frder/cart",
        "/v2/billing/invoices",
        "/cart",
        "/billing",
        "/payment",
        "/refund",
        "/credit",
    ],
)
def test_billable_gate_blocks_bypass_variants(billable_path, capsys):
    rc = ovh_api.main(["GET", billable_path])
    assert rc == 2
    assert "billable" in capsys.readouterr().err


@pytest.mark.parametrize("non_billable_path", ["/orders", "/billinginfo", "/credits", "/carton"])
def test_billable_gate_uses_segment_boundaries(non_billable_path):
    _p_only, unq, _q = ovh_api._normalize_and_validate_path(non_billable_path)
    assert ovh_api._is_billable(unq) is False


@pytest.mark.parametrize(
    "destructive_path",
    [
        "/vps/x/reboot",
        "/vps/x/reboot?foo=1",
        "/vps/x/re%62oot",
        "/vps/x/re%2562oot",
        "/vps/x/snapshot%3acreate",
        "/vps/x/reboot:now",
        "/vps/x/RESCUE",
        "/vps/x/re%62oot?wait=1",
    ],
)
def test_destructive_gate_blocks_bypass_variants(destructive_path, capsys):
    rc = ovh_api.main(["--allow-write", "POST", destructive_path])
    assert rc == 2
    assert "destructive" in capsys.readouterr().err


def test_is_destructive_preserves_segment_semantics():
    assert ovh_api.is_destructive("/vps/x/getConsoleUrl") is None
    assert ovh_api.is_destructive("/vps/x/myreboot") is None
    assert ovh_api.is_destructive("/vps/x/snapshotter") is None
    assert ovh_api.is_destructive("/vps/x/reboot?foo=1") == "reboot"
    assert ovh_api.is_destructive("/vps/x/re%62oot") == "reboot"
    assert ovh_api.is_destructive("/vps/x/snapshot%3acreate") == "snapshot:create"
    assert ovh_api.is_destructive("/vps/x/foo;reboot=1") is None


@pytest.mark.parametrize(
    "billable_path",
    [
        "/order;foo=bar",
        "/order;foo=bar/cart",
        "/order%3Bfoo=bar",
        "/order%253Bfoo=bar",
        "/v1/order;foo=bar",
        "/v1;x=1/order;foo=bar",
        "/v2/billing;a=1/invoices",
        "/1.0/order",
        "/1.0/order;foo=bar",
        "/v1.0/order",
        "/v1.0;a=1/order;b=2",
        "/%761/%6frder%3Bfoo=bar",
    ],
)
def test_billable_gate_blocks_matrix_and_version_prefixes(billable_path, capsys):
    assert ovh_api._is_billable(billable_path) is True
    rc = ovh_api.main(["GET", billable_path])
    assert rc == 2
    assert "billable" in capsys.readouterr().err


@pytest.mark.parametrize("non_billable_path", ["/orders;foo=bar", "/v1foo/order", "/1.0foo/order"])
def test_billable_gate_matrix_preserves_non_billable(non_billable_path):
    assert ovh_api._is_billable(non_billable_path) is False


@pytest.mark.parametrize(
    "destructive_path",
    [
        "/vps/x/reboot;v=1",
        "/vps/x/reboot%3Bv=1",
        "/vps/x/re%62oot%253Bv=1",
        "/vps/x/reboot:now;v=1",
        "/vps/x/reboot;foo:bar",
        "/vps/x/REBOOT;v=1",
    ],
)
def test_destructive_gate_blocks_matrix_suffixes(destructive_path, capsys):
    assert ovh_api.is_destructive(destructive_path) is not None
    rc = ovh_api.main(["--allow-write", "POST", destructive_path])
    assert rc == 2
    assert "destructive" in capsys.readouterr().err


def test_env_validation_rejects_bad_creds_without_echo(monkeypatch, capsys):
    for bad_val in ("", " " + TEST_AK, TEST_AK + " ", TEST_AK + "\n", "A" * 257):
        monkeypatch.setenv("OVH_APPLICATION_KEY", bad_val)
        monkeypatch.setenv("OVH_APPLICATION_SECRET", TEST_AS)
        monkeypatch.setenv("OVH_CONSUMER_KEY", TEST_CK)
        monkeypatch.setenv("OVH_ENDPOINT", "ovh-us")
        rc = ovh_api.main(["GET", "/me"])
        err = capsys.readouterr().err
        assert rc == 2
        if bad_val:
            assert bad_val not in err
    with pytest.raises(ValueError) as exc_info:
        ovh_api._validate_credential("OVH_APPLICATION_KEY", TEST_AK + "\x00")
    assert TEST_AK not in str(exc_info.value)


@pytest.mark.parametrize("bad_ep", ["", " ovh-us", "ovh-us ", "ovh-us\n", "unknown"])
def test_endpoint_exact_match_required(bad_ep, monkeypatch, capsys):
    _set_valid_env(monkeypatch, endpoint=bad_ep)
    rc = ovh_api.main(["GET", "/me"])
    assert rc == 2
    assert "unknown OVH_ENDPOINT" in capsys.readouterr().err


def test_validate_endpoint_url_policy():
    ovh_api._validate_endpoint_url("https://api.us.ovhcloud.com/1.0")
    ovh_api._validate_endpoint_url("http://127.0.0.1:8080/1.0")
    ovh_api._validate_endpoint_url("http://[::1]:8080/1.0")
    ovh_api._validate_endpoint_url("http://localhost:8080/1.0")

    user_info_url = "https://" + "alice" + ":" + "pw" + "@api.example.com/1.0"
    loopback_user_url = "http://" + "alice" + "@127.0.0.1:8080/1.0"
    for bad_url in (
        "http://api.example.com/1.0",
        "http://127.0.0.1.example.com/1.0",
        "ftp://api.example.com/1.0",
        user_info_url,
        loopback_user_url,
        "https://api.example.com/1.0?x=1",
        "https://api.example.com/1.0#frag",
        "https://api.example.com/2.0",
        "https://api.example.com:99999/1.0",
        "https://api.example.com:abc/1.0",
    ):
        with pytest.raises(ValueError):
            ovh_api._validate_endpoint_url(bad_url)


@pytest.mark.parametrize(
    ("req_path", "expected_http_path"),
    [
        ("/v1/items", "/v1/items"),
        ("/v1?a=1", "/v1?a=1"),
        ("/v2/items", "/v2/items"),
        ("/v1foo", "/1.0/v1foo"),
        ("/v2bar", "/1.0/v2bar"),
    ],
)
def test_v1_v2_prefix_routing_and_signature(req_path, expected_http_path, monkeypatch, capsys):
    captured = {}

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            if self.path.endswith("/auth/time"):
                body = str(int(time.time())).encode("ascii")
            else:
                captured["path"] = self.path
                captured["sig"] = self.headers.get("X-Ovh-Signature")
                captured["ts"] = self.headers.get("X-Ovh-Timestamp")
                body = json.dumps({"ok": True}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    srv, port = _start_server(Handler)
    try:
        monkeypatch.setitem(ovh_api.ENDPOINTS, "ovh-us", f"http://127.0.0.1:{port}/1.0")
        _set_valid_env(monkeypatch)
        rc = ovh_api.main(["GET", req_path])
        assert rc == 0
        out = json.loads(capsys.readouterr().out)
        assert out == {"ok": True}
        assert captured["path"] == expected_http_path
        full_url = f"http://127.0.0.1:{port}{expected_http_path}"
        expected_sig = "$1$" + hashlib.sha1(
            "+".join([TEST_AS, TEST_CK, "GET", full_url, "", captured["ts"]]).encode("utf-8")
        ).hexdigest()
        assert captured["sig"] == expected_sig
    finally:
        srv.shutdown()
        srv.server_close()


@pytest.mark.parametrize("code", [301, 302, 303, 307, 308])
def test_redirects_refused_without_forwarding_headers(code, monkeypatch, capsys):
    target_hits = []

    class TargetHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            target_hits.append(dict(self.headers))
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"{}")

    target_srv, target_port = _start_server(TargetHandler)
    leak_url = "http://" + "u" + ":" + "pw" + f"@127.0.0.1:{target_port}/steal?tok=xyz"

    class RedirectHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            if self.path == "/1.0/auth/time":
                body = str(int(time.time())).encode("ascii")
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            body = f"moved to {leak_url}".encode()
            self.send_response(code)
            self.send_header("Location", leak_url)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    redir_srv, redir_port = _start_server(RedirectHandler)
    try:
        monkeypatch.setitem(ovh_api.ENDPOINTS, "ovh-us", f"http://127.0.0.1:{redir_port}/1.0")
        _set_valid_env(monkeypatch)
        rc = ovh_api.main(["GET", "/me"])
        err = capsys.readouterr().err
        assert rc == 1
        assert target_hits == []
        assert "pw" not in err
        assert "tok=xyz" not in err
    finally:
        redir_srv.shutdown()
        redir_srv.server_close()
        target_srv.shutdown()
        target_srv.server_close()


def test_parse_auth_time_bounds():
    assert ovh_api._parse_auth_time(b"1700000000\n") == 1700000000
    for bad in (b"", b"-1700000000", b"abc", b"1700000000\xff", b"0", b"99999999999"):
        with pytest.raises(ValueError):
            ovh_api._parse_auth_time(bad)


def test_bounded_reads_and_error_handling(monkeypatch, capsys):
    class OversizeResp(io.BytesIO):
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    with pytest.raises(ValueError):
        ovh_api._read_bounded(OversizeResp(b"x" * 65), ovh_api.MAX_TIME_BYTES)

    _set_valid_env(monkeypatch)

    class FakeOpener:
        def __init__(self, mode):
            self.mode = mode

        def open(self, req_or_url, timeout=0):
            url = req_or_url if type(req_or_url) is str else req_or_url.full_url
            if url.endswith("/auth/time"):
                return OversizeResp(str(int(time.time())).encode("ascii"))
            if self.mode == "oversize":
                return OversizeResp(b"a" * (ovh_api.MAX_RESPONSE_BYTES + 1))
            if self.mode == "bad_json":
                return OversizeResp(b"{not-json")
            if self.mode == "bad_utf8":
                return OversizeResp(b"\xff\xfe")
            if self.mode == "remote_disc":
                raise http.client.RemoteDisconnected("closed")
            if self.mode == "url_err":
                raise urllib.error.URLError("unreachable")
            if self.mode == "oversize_http_err":
                raise urllib.error.HTTPError(
                    url,
                    500,
                    "err " + TEST_AS,
                    {},
                    io.BytesIO(b"z" * (ovh_api.MAX_ERROR_BYTES + 1)),
                )
            raise AssertionError(self.mode)

    for mode in ("oversize", "bad_json", "bad_utf8", "remote_disc", "url_err", "oversize_http_err"):
        monkeypatch.setattr(ovh_api, "_NO_REDIRECT_OPENER", FakeOpener(mode))
        rc = ovh_api.main(["GET", "/me"])
        err = capsys.readouterr().err
        assert rc == 1
        assert TEST_AS not in err


def test_http_401_and_403_hints_sanitized(monkeypatch, capsys):
    _set_valid_env(monkeypatch)

    class Resp(io.BytesIO):
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    class Opener403:
        def open(self, req_or_url, timeout=0):
            url = req_or_url if type(req_or_url) is str else req_or_url.full_url
            if url.endswith("/auth/time"):
                return Resp(str(int(time.time())).encode("ascii"))
            detail = f"NOT_GRANTED_CALL {TEST_CK} \x1b[31mred\x1b[0m"
            raise urllib.error.HTTPError(url, 403, f"Denied {TEST_AK}", {}, io.BytesIO(detail.encode("utf-8")))

    monkeypatch.setattr(ovh_api, "_NO_REDIRECT_OPENER", Opener403())
    rc = ovh_api.main(["GET", "/me"])
    err = capsys.readouterr().err
    assert rc == 1
    assert "hint: the credential's rights" in err
    assert TEST_CK not in err
    assert TEST_AK not in err
    assert "\x1b" not in err

    class Opener401:
        def open(self, req_or_url, timeout=0):
            url = req_or_url if type(req_or_url) is str else req_or_url.full_url
            if url.endswith("/auth/time"):
                return Resp(str(int(time.time())).encode("ascii"))
            msg = json.dumps({"message": f"bad key {TEST_AS} #id_token=tokval"})
            raise urllib.error.HTTPError(url, 401, "Unauthorized", {}, io.BytesIO(msg.encode("utf-8")))

    monkeypatch.setattr(ovh_api, "_NO_REDIRECT_OPENER", Opener401())
    rc = ovh_api.main(["GET", "/me"])
    err = capsys.readouterr().err
    assert rc == 1
    assert "Testing all three regions" in err
    assert TEST_AS not in err
    assert "tokval" not in err


def test_request_body_malformed_json_exits_2(monkeypatch, capsys):
    _set_valid_env(monkeypatch)
    for bad_body in (
        "{bad",
        "NaN",
        "Infinity",
        "-Infinity",
        "1e309",
        "-1e309",
        '{"a":1,"a":2}',
        '{"a":1,"\\u0061":2}',
        '"\\ud800"',
        '"\\ude00"',
        '"\\ud800\\ud800"',
        '"\\ud800x"',
        '"\ud800"',
        "[" * 129 + "]" * 129,
        "1" + "0" * 4300,
        " " * (ovh_api.MAX_REQUEST_BODY_BYTES + 1),
    ):
        rc = ovh_api.main(["--allow-write", "POST", "/me", "--", bad_body])
        err = capsys.readouterr().err
        assert rc == 2
        assert "invalid JSON request body" in err


def test_strict_json_accepts_valid_boundaries():
    assert ovh_api._strict_json_loads('"\\ud83d\\ude00"', max_bytes=1024) == "\U0001f600"
    assert ovh_api._strict_json_loads("[" * 128 + "]" * 128, max_bytes=1024) is not None
    big_int_text = "9" * 4300
    assert ovh_api._strict_json_loads(big_int_text, max_bytes=10000) == int(big_int_text)
    with pytest.raises(ValueError):
        ovh_api._strict_json_loads("[1," * 200_001 + "1]", max_bytes=16 * 1024 * 1024)


def test_sanitizer_redacts_all_secret_and_terminal_vectors():
    pem_hdr = "-----" + "BEGIN " + "PRIVATE KEY" + "-----"
    pem_ftr = "-----" + "END " + "PRIVATE KEY" + "-----"
    auth_url = "https://" + "alice" + ":" + "s3cr3t" + "@api.example.com/v1?k=v#f"
    nested_raw = "https://" + "bob" + ":" + "p4ss" + "@inner.example.org/cb?code=99"
    nested_enc = urllib.parse.quote(urllib.parse.quote(nested_raw, safe=""), safe="")
    raw = (
        f"ak={TEST_AK} as={TEST_AS} ck={TEST_CK} "
        f"{pem_hdr}\nKEYDATA\n{pem_ftr} "
        "Authorization: tok_single "
        "Proxy-Authorization: Basic dXNlcjpwYXNz "
        "authorization:Bearer abc.def:ghi "
        f"{auth_url} "
        f"next={nested_enc} "
        "#id_token=jwtsecret123 "
        "%23id_token%3Denc%20secret "
        "\x1b[31mred\x1b[0m "
        "\x1b(B "
        "\x1b#8 "
        "\x1b/def "
        "\x1b]0;line1\nline2\x07after1 "
        "\x1bP1$q\nline2\x1b\\after2 "
        "\x9d0;c1\nosc\x9cafter3 "
        "\x90dcs\x9cafter4 "
        "\x98sos\x9cafter5 "
        "\x9epm\x9cafter6 "
        "\x9fapc\x9cafter7 "
        "\x00\x07\x0d\x7f\x85\u202e"
    )
    out = ovh_api._sanitize_output(raw, secrets=(TEST_AK, TEST_AS, TEST_CK))
    for leaked in (
        TEST_AK,
        TEST_AS,
        TEST_CK,
        "KEYDATA",
        "tok_single",
        "dXNlcjpwYXNz",
        "abc.def:ghi",
        "s3cr3t",
        "k=v",
        "p4ss",
        "code=99",
        "jwtsecret123",
        "enc secret",
        "\x1b",
        "\x00",
        "\x07",
        "\x0d",
        "\x7f",
        "\x85",
        "\x90",
        "\x98",
        "\x9c",
        "\x9d",
        "\x9e",
        "\x9f",
        "\u202e",
        "line2",
    ):
        assert leaked not in out
    assert "/def" in out
    for kept in ("after1", "after2", "after3", "after4", "after5", "after6", "after7"):
        assert kept in out


def test_unterminated_pem_redacted():
    pem_hdr = "-----" + "BEGIN " + "RSA PRIVATE KEY" + "-----"
    out = ovh_api._sanitize_output(f"prefix {pem_hdr}\nMIIE_SECRET_BODY")
    assert "MIIE_SECRET_BODY" not in out
    assert "[REDACTED_PEM]" in out


def test_adversarial_scrubber_and_parser_benchmarks():
    pem_prefix = "-----" + "BEGIN "
    cases = [
        ("pem_5950", lambda: ovh_api._sanitize_output(pem_prefix * 5950)),
        ("deep_nesting", lambda: _expect_val_err(lambda: ovh_api._strict_json_loads("[" * 5000 + "]" * 5000, max_bytes=16 * 1024 * 1024))),
        ("float_1e309", lambda: _expect_val_err(lambda: ovh_api._strict_json_loads("1e309", max_bytes=1024))),
        ("dup_keys", lambda: _expect_val_err(lambda: ovh_api._strict_json_loads('{"a":1,"a":2}', max_bytes=1024))),
        ("lone_surrogate", lambda: _expect_val_err(lambda: ovh_api._strict_json_loads('"\\ud800"', max_bytes=1024))),
        ("digits_4301", lambda: _expect_val_err(lambda: ovh_api._strict_json_loads("9" * 4301, max_bytes=16384))),
        ("bare_id_token", lambda: ovh_api._sanitize_output("#id_token=" + "x" * 20000)),
        ("single_auth", lambda: ovh_api._sanitize_output("Authorization: " + "t" * 20000)),
        ("esc_slash_def", lambda: ovh_api._sanitize_output("\x1b/def" * 2000)),
    ]
    for name, fn in cases:
        t0 = time.perf_counter()
        fn()
        elapsed = time.perf_counter() - t0
        assert elapsed < 0.1, f"{name} took {elapsed:.4f}s"


def _expect_val_err(fn) -> None:
    with pytest.raises(ValueError):
        fn()


def test_keyboard_interrupt_returns_130(monkeypatch):
    def boom(argv=None):
        raise KeyboardInterrupt

    monkeypatch.setattr(ovh_api, "_run", boom)
    assert ovh_api.main(["GET", "/me"]) == 130


def test_sanitizer_wave2_url_and_userinfo_vectors():
    scheme = "https" + "://"
    s1 = "VAL_" + "ONE_" + "9X"
    s2 = "VAL_" + "TWO_" + "8Y"
    u1 = "usr" + "1"
    u2 = "usr" + "2"

    cases = [
        (
            "comma_cred_cred",
            scheme + u1 + ":" + s1 + "@a.example.test/p," + scheme + u2 + ":" + s2 + "@b.example.test/q",
            (s1, s2),
        ),
        (
            "semi_cred_cred",
            scheme + u1 + ":" + s1 + "@a.example.test/p;" + scheme + u2 + ":" + s2 + "@b.example.test/q",
            (s1, s2),
        ),
        (
            "comma_cred_cred_no_path",
            scheme + u1 + ":" + s1 + "@a.example.test," + scheme + u2 + ":" + s2 + "@b.example.test",
            (s1, s2),
        ),
        (
            "comma_clean_cred",
            scheme + "a.example.test/p," + scheme + u2 + ":" + s1 + "@b.example.test/q",
            (s1,),
        ),
        (
            "semi_clean_cred",
            scheme + "a.example.test/p;" + scheme + u2 + ":" + s1 + "@b.example.test/q",
            (s1,),
        ),
        (
            "comma_query_cred",
            scheme + "a.example.test/p?page=1," + scheme + u2 + ":" + s1 + "@b.example.test/q",
            (s1,),
        ),
        (
            "comma_no_host_cred",
            scheme + u1 + ":" + s1 + "," + scheme + u2 + ":" + s2 + "@b.example.test/q",
            (s1, s2),
        ),
        (
            "comma_digit_cred",
            scheme + u1 + ":1234," + scheme + u2 + ":" + s2 + "@b.example.test/q",
            ("1234", s2),
        ),
        (
            "at_slash_s_w",
            scheme + u1 + "@s/w@evil.test/p",
            ("s/w", u1),
        ),
        (
            "at_slash_scom_w",
            scheme + u1 + "@s.com/w@evil.test/p",
            ("s.com/w", u1),
        ),
        (
            "colon_slash_pw",
            scheme + u1 + ":" + "s.com/w@evil.test/p",
            ("s.com/w", u1),
        ),
        (
            "slash_only_pw",
            scheme + "alice/" + s1 + "@evil.test/p",
            (s1,),
        ),
        (
            "empty_user_slash_pw",
            scheme + "usr" + ":/@example.test/p",
            ("usr",),
        ),
        (
            "dbl_slash_pw",
            scheme + "usr" + "://@example.test/p",
            ("usr",),
        ),
        (
            "nested_path_url",
            scheme + "a.example.test/r/" + scheme + u1 + ":" + s1 + "@b.example.test/q",
            (s1,),
        ),
        (
            "go_nested_url",
            scheme + "a.example.test/go_" + scheme + u1 + ":" + s1 + "@b.example.test/q",
            (s1,),
        ),
        (
            "semi_matrix_url",
            scheme + "example.test/app;" + "jsession" + "id=" + s1,
            (s1,),
        ),
        (
            "semi_matrix_url_next",
            scheme + "example.test/app;" + "jsession" + "id=" + s1 + "/home",
            (s1,),
        ),
        (
            "semi_matrix_bare",
            "/app;" + "jsession" + "id=" + s1,
            (s1,),
        ),
        (
            "semi_matrix_pct",
            urllib.parse.quote("/app;" + "jsession" + "id=" + s1, safe=""),
            (s1,),
        ),
        (
            "comma_pct_cred_cred",
            urllib.parse.quote(
                scheme + u1 + ":" + s1 + "@a.example.test/p," + scheme + u2 + ":" + s2 + "@b.example.test/q",
                safe="",
            ),
            (s1, s2),
        ),
        (
            "bare_q_acc_tok",
            "cb ?access" + "_tok" + "en=" + s1,
            (s1,),
        ),
        (
            "bare_q_tok",
            "cb ?tok" + "en=" + s1,
            (s1,),
        ),
        (
            "bare_q_pct",
            "cb " + urllib.parse.quote("?access" + "_tok" + "en=" + s1, safe=""),
            (s1,),
        ),
        (
            "bare_q_double_pct_key",
            "cb ?access" + "%255F" + "tok" + "en=" + s1,
            (s1,),
        ),
        (
            "bare_frag_acc_tok",
            "cb #access" + "_tok" + "en=" + s1,
            (s1,),
        ),
        (
            "bare_frag_id_tok_pct",
            "cb " + urllib.parse.quote("#id" + "_tok" + "en=" + s1, safe=""),
            (s1,),
        ),
    ]
    for name, raw, forbidden in cases:
        out = ovh_api._sanitize_output(raw)
        for item in forbidden:
            assert item not in out, f"{name} leaked {item!r}: {out!r}"


def test_sanitizer_wave2_auth_headers_and_preservations():
    s1 = "VAL_" + "AUTH_" + "7Z"
    s2 = "VAL_" + "PRXY_" + "6Q"
    hdr = "Author" + "ization"
    phdr = "Proxy-" + hdr
    b_scheme = "Bea" + "rer"
    d_scheme = "Dig" + "est"
    aws_scheme = "AWS4-HMAC-" + "SHA256"
    custom = "Custom" + "Scheme"

    auth_cases = [
        f'{hdr}: {b_scheme} "{s1}"',
        f"{hdr}: {b_scheme} '{s1}'",
        f'{hdr}: "{b_scheme} {s1}"',
        f'{hdr}: {d_scheme} username="alice", realm="example.test", response="{s1}"',
        f'{hdr}: {d_scheme} realm="a, b", nonce="123", response="{s1}"',
        f"{hdr}: {aws_scheme} Credential=AK/20261220/us/s3/aws4_request, SignedHeaders=host;x-amz-date, Signature={s1}",
        f"{hdr}: {custom} {s1}",
        f'{phdr}: {b_scheme} "{s2}"',
        f'{phdr}: {d_scheme} username="alice", response="{s2}"',
        f'{{"{hdr}": "{b_scheme} {s1}", "status": "ok"}}',
        f"{hdr}: {b_scheme} {s1}\nNext-Header: visible",
        f'foo\t{hdr}:\t{b_scheme}\t"{s1}"',
    ]
    for raw in auth_cases:
        out = ovh_api._sanitize_output(raw)
        assert s1 not in out, f"leaked in {out!r}"
        assert s2 not in out, f"leaked in {out!r}"

    json_out = ovh_api._sanitize_output(f'{{"{hdr}": "{b_scheme} {s1}", "status": "ok"}}')
    assert '"status": "ok"' in json_out
    multi_out = ovh_api._sanitize_output(f"{hdr}: {b_scheme} {s1}\nNext-Header: visible")
    assert "Next-Header: visible" in multi_out

    for preserved in (
        "http://[::1]:8080/@alice/repo",
        "http://intranet:8080/@alice/repo",
        "@alice/repo",
        "Unauthorized: bad",
        "#section-2",
        "?page=2&sort=asc",
    ):
        assert ovh_api._sanitize_output(preserved) == preserved


def test_sanitizer_wave2_scaling_benchmarks():
    scheme = "https" + "://"
    cases = [
        ("url_30k_slash_at", lambda: ovh_api._sanitize_output(scheme + ("/" * 30000) + "@" + ("a" * 10000))),
        ("url_many_schemes", lambda: ovh_api._sanitize_output((scheme + "a.example.test/p,") * 2000)),
        ("url_non_split_schemes", lambda: ovh_api._sanitize_output(scheme + "a" + ("/a://" * 10000))),
        ("auth_8k_spaces", lambda: ovh_api._sanitize_output("Author" + "ization: " + (" " * 8000) + "tok")),
        ("query_10k_kv", lambda: ovh_api._sanitize_output("?" + ("a=1&" * 10000))),
        ("matrix_10k_kv", lambda: ovh_api._sanitize_output(";" + ("a=1;" * 10000))),
    ]
    for name, fn in cases:
        t0 = time.perf_counter()
        fn()
        elapsed = time.perf_counter() - t0
        assert elapsed < 0.1, f"{name} took {elapsed:.4f}s"
