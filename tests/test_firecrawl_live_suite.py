"""Tests for skills/firecrawl/scripts/live-suite/suite.py."""

from __future__ import annotations

import errno
import importlib.util
import json
import math
import os
import stat
import sys
import threading
import time
import types
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parent.parent
SUITE_PATH = ROOT / "skills" / "firecrawl" / "scripts" / "live-suite" / "suite.py"


def _join(*parts: str) -> str:
    return "".join(parts)


def _load_suite() -> Any:
    spec = importlib.util.spec_from_file_location("firecrawl_live_suite", str(SUITE_PATH))
    if spec is None or spec.loader is None:
        raise RuntimeError("failed to create module spec for suite.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


suite = _load_suite()


class _SubStr(str):
    pass


class _SubInt(int):
    pass


class _SubFloat(float):
    pass


class _FakeProc:
    def __init__(self, pid: int = 999999, hang_first: bool = False) -> None:
        self.pid = pid
        self.hang_first = hang_first
        self.terminated = 0
        self.killed = 0
        self.waits = 0

    def terminate(self) -> None:
        self.terminated += 1

    def kill(self) -> None:
        self.killed += 1

    def wait(self, timeout: float = 1.0) -> int:
        self.waits += 1
        if self.hang_first and self.waits == 1:
            raise TimeoutError("timed out")
        return 0


def test_split_at_recs_contract_for_secondary_script(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    fake_secret = _join("synth", "_sec_", "1234", "5678")
    fake_common = types.ModuleType("common")
    fake_common.NEED = ["TEST_URL", "TEST_KEY"]
    fake_common._pl = {"TEST_URL": "https://example.invalid", "TEST_KEY": fake_secret}
    fake_common.post = lambda *a, **k: {"status": 200, "secs": 0.1, "hdr": {}, "body": {}}
    fake_common.spawn = lambda *a, **k: _FakeProc()

    monkeypatch.setitem(sys.modules, "common", fake_common)
    src = SUITE_PATH.read_text(encoding="utf-8").split("recs = []")[0]
    out_literal = repr(str(tmp_path))
    patched = src.replace("OUT = sys.argv[1]; ", f"OUT = {out_literal}; ", 1)
    assert patched != src
    ns: dict[str, Any] = {"__name__": "__main__", "__file__": str(SUITE_PATH)}
    exec(compile(patched, str(SUITE_PATH), "exec"), ns)

    for name in ("OUT", "SECRETS", "STOP_AT", "W", "U", "Q", "J", "val", "S", "st", "it", "num", "bo", "arr", "has", "ans_has", "js_ok"):
        assert name in ns
    assert ns["OUT"] == str(tmp_path)
    assert ns["SECRETS"] == [fake_secret]
    assert ns["Q"]("hi", mode="directQuote") == [{"type": "query", "prompt": "hi", "mode": "directQuote"}]
    assert ns["J"]("p", ns["S"](a=ns["st"])) == [{"type": "json", "prompt": "p", "schema": {"type": "object", "properties": {"a": {"type": "string"}}, "required": ["a"]}}]


def test_val_and_js_ok_strict_types_and_nonfinite() -> None:
    assert suite.val(1.0, {"type": "integer"}) == []
    assert suite.val(True, {"type": "integer"})
    assert suite.val(True, {"type": "number"})
    assert suite.val(float("inf"), {"type": "integer"})
    assert suite.val(float("nan"), {"type": "integer"})
    assert suite.val(float("inf"), {"type": "number"})
    assert suite.val(_SubStr("x"), {"type": "string"})
    assert suite.val("x", {"type": "nonsense", "properties": 5}) == []
    assert suite.val({"a": "ok"}, {"type": "object", "properties": 5}) == []

    deep: dict[str, Any] = {"type": "string"}
    for _ in range(70):
        deep = {"type": "object", "properties": {"x": deep}}
    deep_val: Any = "leaf"
    for _ in range(70):
        deep_val = {"x": deep_val}
    errs = suite.val(deep_val, deep)
    assert errs and "depth" in errs[0]

    ok, note = suite.js_ok(suite.S(n=suite.num))({"json": {"n": float("nan")}})
    assert not ok and "invalid json" in note
    ok, _ = suite.js_ok(suite.S(s=suite.st))({"json": {"s": "a\ud800b"}})
    assert not ok
    ok, note = suite.js_ok(suite.S(a=suite.st), lambda j: j["a"] == "ok")({"json": {"a": "ok"}})
    assert ok and '"ok"' in note


def test_safe_io_reads_writes_and_fsync(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    target = tmp_path / "data.txt"
    suite._atomic_write_text(str(target), "hello\n")
    assert target.read_text(encoding="utf-8") == "hello\n"
    assert stat.S_IMODE(target.stat().st_mode) == 0o600
    assert suite._read_regular_text_bounded(str(target), max_bytes=32) == "hello\n"

    with pytest.raises(ValueError, match="size limit"):
        suite._read_regular_bytes_bounded(str(target), max_bytes=3)

    bad_utf8 = tmp_path / "bad.bin"
    bad_utf8.write_bytes(b"\xff\xfe")
    with pytest.raises(UnicodeDecodeError):
        suite._read_regular_text_bounded(str(bad_utf8), max_bytes=16)

    link = tmp_path / "link.txt"
    os.symlink(target, link)
    with pytest.raises(OSError):
        suite._read_regular_bytes_bounded(str(link), max_bytes=32)
    with pytest.raises(OSError):
        suite._append_secure_text(str(link), "nope\n")

    sym_dir = tmp_path / "symdir"
    real_dir = tmp_path / "realdir"
    real_dir.mkdir()
    os.symlink(real_dir, sym_dir)
    with pytest.raises(ValueError, match="real directory"):
        suite._atomic_write_text(str(sym_dir / "x.txt"), "hi")

    fifo = tmp_path / "pipe"
    os.mkfifo(fifo)
    with pytest.raises(ValueError, match="regular file"):
        suite._read_regular_bytes_bounded(str(fifo), max_bytes=16)

    # Atomic write leaves no temp files on failure
    real_replace = os.replace

    def fail_replace(src: str, dst: str) -> None:
        raise OSError(errno.EIO, "disk failure")

    monkeypatch.setattr(os, "replace", fail_replace)
    with pytest.raises(OSError):
        suite._atomic_write_text(str(tmp_path / "fail.txt"), "boom")
    monkeypatch.setattr(os, "replace", real_replace)
    assert not list(tmp_path.glob(".fail.txt.*.tmp"))

    # dir fsync ignores only EINVAL/EROFS/EBADF/ENOTSUP/EOPNOTSUPP, re-raises EIO/ENOSPC
    for name in ("EINVAL", "EROFS", "EBADF", "ENOTSUP", "EOPNOTSUPP"):
        code = getattr(errno, name, None)
        if code is None:
            continue
        monkeypatch.setattr(os, "fsync", lambda _fd, c=code: (_ for _ in ()).throw(OSError(c, "ign")))
        suite._fsync_dir(str(tmp_path))

    for name in ("EIO", "ENOSPC"):
        code = getattr(errno, name)
        monkeypatch.setattr(os, "fsync", lambda _fd, c=code: (_ for _ in ()).throw(OSError(c, "fatal")))
        with pytest.raises(OSError) as exc_info:
            suite._fsync_dir(str(tmp_path))
        assert exc_info.value.errno == code


def test_validation_guards(tmp_path: Path) -> None:
    assert suite._validate_home("/tmp/test-home") == "/tmp/test-home"
    assert suite._validate_home("/tmp/a..b") == "/tmp/a..b"
    for bad_home in (
        None,
        "",
        "relative/path",
        "~",
        "~/sub",
        _SubStr("/tmp/x"),
        "/tmp/../etc",
        "/tmp/..",
        "/..",
        "/tmp/a\x00b",
        "/tmp/a\nb",
        "/tmp/a\rb",
        "/tmp/a\tb",
        "/tmp/é\nb",
        "/tmp/a\x1b[31m",
        "/tmp/a\u202eb",
        "/tmp/a\u2028b",
        "/tmp/a\u2029b",
        "/tmp/a\ud800b",
    ):
        with pytest.raises(ValueError):
            suite._validate_home(bad_home)

    for bad_port in (True, False, "80", 0, -1, 65536, _SubInt(8080)):
        with pytest.raises(ValueError):
            suite._validate_port(bad_port)
    assert suite._validate_port(19101) == 19101

    for bad_t in (True, False, 0, -1, float("nan"), float("inf"), float("-inf"), "5", _SubFloat(1.5), 1e9, 600.1, 10**400):
        with pytest.raises(ValueError):
            suite._validate_timeout(bad_t)
    assert suite._validate_timeout(2) == 2.0
    assert suite._validate_timeout(2.5) == 2.5
    assert suite._validate_timeout(600.0) == 600.0

    assert suite._validate_url("https://example.com/a?b=1") == "https://example.com/a?b=1"
    assert suite._validate_url("http://127.0.0.1:9/api") == "http://127.0.0.1:9/api"
    bad_urls = [
        "",
        "ftp://example.com/f",
        "file:///etc/passwd",
        _join("https://", "usr", ":", "pw", "@", "example.com/"),
        "https://@example.com/",
        "https://example.com/\r\nX-Inject: 1",
        "https://example.com/a b",
        "https://example.com\\evil",
        "https://example.com:99999/",
        "https://example.com:abc/",
        "https:///no-host",
        _SubStr("https://example.com"),
    ]
    for bad in bad_urls:
        with pytest.raises(ValueError):
            suite._validate_url(bad)

    f = tmp_path / "file"
    f.write_text("x", encoding="utf-8")
    sym = tmp_path / "sym"
    os.symlink(tmp_path, sym)
    with pytest.raises(ValueError):
        suite._validate_out_dir(str(tmp_path / "missing"))
    with pytest.raises(ValueError):
        suite._validate_out_dir(str(f))
    with pytest.raises(ValueError):
        suite._validate_out_dir(str(sym))
    assert suite._validate_out_dir(str(tmp_path)) == str(tmp_path)


def test_json_preparse_guards() -> None:
    assert suite._parse_json_strict('{"ok": true, "emoji": "\\uD83D\\uDE00"}') == {"ok": True, "emoji": "\U0001f600"}
    assert suite._parse_json_strict(b'{"a": [1, 2, 3]}') == {"a": [1, 2, 3]}

    with pytest.raises(ValueError, match="duplicate"):
        suite._parse_json_strict('{"a": 1, "a": 2}')
    with pytest.raises(ValueError, match="duplicate"):
        suite._parse_json_strict('{"x": {"k": 1, "k": 2}}')
    for bad_const in ("NaN", "Infinity", "-Infinity"):
        with pytest.raises(ValueError, match="non-finite"):
            suite._parse_json_strict(f'{{"v": {bad_const}}}')
    for bad_surr in ('"\\uD800"', '"\\uDC00"', '"\\uD800\\u0041"', "a\ud800b"):
        with pytest.raises(ValueError, match="surrogate"):
            suite._parse_json_strict(bad_surr)
    with pytest.raises(ValueError, match="depth"):
        suite._parse_json_strict("[" * 5000 + "]" * 5000, max_depth=64)
    with pytest.raises(ValueError, match="node"):
        suite._parse_json_strict("[" + ",".join("1" for _ in range(200)) + "]", max_nodes=50)
    with pytest.raises(ValueError, match="size"):
        suite._parse_json_strict('{"a":"1234567890"}', max_bytes=8)
    with pytest.raises(ValueError, match="control"):
        suite._parse_json_strict('"line1\nline2"')


def test_safe_killpg_and_stop_process(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[Any] = []
    monkeypatch.setattr(os, "getpgid", lambda pid: pid)
    monkeypatch.setattr(os, "getpgrp", lambda: 111)
    monkeypatch.setattr(os, "killpg", lambda pgid, sig: calls.append((pgid, sig)))

    for bad_pid in (True, False, 0, -1, 1, "42"):
        assert suite._safe_killpg(bad_pid, 15) is False
    assert suite._safe_killpg(111, 15) is False  # never kill caller pgid
    assert calls == []
    assert suite._safe_killpg(222, 15) is True
    assert calls == [(222, 15)]

    proc = _FakeProc(pid=333, hang_first=True)
    monkeypatch.setattr(os, "getpgid", lambda pid: 111)
    suite._stop_process(proc, timeout=0.2)
    assert proc.terminated == 1 and proc.killed == 1


def _sanitizer_cases() -> list[Any]:
    sk_live = _join("sk", "_live_", "9aBcDeFgHiJkLmNo")
    xai_tok = _join("xai-", "AbCdEfGh12345678")
    glpat_tok = _join("gl", "pat-", "AbCdEfGh12345678")
    ya29_tok = _join("ya29.", "a0AbCdEfGhIjKlMnOp")
    hf_tok = _join("hf_", "AbCdEfGh12345678")
    npm_tok = _join("npm_", "AbCdEfGh12345678")
    discord_tok = _join("M", "AbCdEfGhIjKlMnOpQrStUvWx", ".", "12abCD", ".", "abcdefghijklmnopqrstuvwxyz123")
    discord_tok_o = _join("O", "AbCdEfGh", "IjKlMnOp", "QrStUvWx", ".", "12abCD", ".", "abcdefghij", "klmnopqrst", "uvwxyz1234567890")
    discord_mfa = _join("mfa", ".", "AbCdEfGh12", "34567890ab", "cdefghijkl", "mnopqrstuv")
    slk_hook = _join("https://hooks.", "slack.", "com/services/", "T00001/", "B00001/", "synthHookVal")
    pem_hdr = _join("-----BEGIN ", "RSA PRIVATE ", "KEY-----")
    pem_ftr = _join("-----END ", "RSA PRIVATE ", "KEY-----")
    pem_body = _join("QWJj", "ZGVm", "MTIz", "NDU2")
    tok_val = _join("sec", "Val", "98765")
    usr = _join("al", "ice")
    pw = _join("p4", "ss", "99")
    pw_sl = _join("p4", "/", "ss")
    b64_basic = _join("dXN", "lcjpw", "YXNz")
    hawk_mac = _join("macVal", "AbCd123")

    return [
        ("ansi_ctrl", "\x1b[31merr\x1b[0m \x1b]52;c;QUJD\x07 \x9b32m \x00\u200b\u202e\u2028\u2029\ufeff\ud800", ["\x1b", "\x9b", "\x00", "\u200b", "\u202e", "\u2028", "\u2029", "\ufeff", "\ud800"]),
        ("pem_block", f"{pem_hdr}\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00\n\n{pem_body}\n{pem_ftr}\nafter", [pem_hdr, pem_body, pem_ftr]),
        ("auth_bearer", f"Authorization: Bearer {tok_val}", [tok_val]),
        ("auth_basic", f"Authorization: Basic {b64_basic}", [b64_basic]),
        ("auth_digest", f'Authorization: Digest username="{usr}", response="{tok_val}"', [usr, tok_val]),
        ("auth_custom", f"Authorization: CustomAuth {tok_val}", [tok_val]),
        ("st_hawk", f'Hawk id="{usr}", ts="1700000", nonce="n1", mac="{hawk_mac}"', [usr, hawk_mac]),
        ("auth_quoted", f'{{"Authorization": "Bearer {tok_val}"}}', [tok_val]),
        ("auth_json_esc", _join('{\\"Authorization\\": \\"Bearer ', tok_val, '\\", \\"x-api-key\\": \\"', hf_tok, '\\"}'), [tok_val, hf_tok]),
        ("cookie_hdr", f"Cookie: sid={tok_val}; other=1", [tok_val]),
        ("set_cookie_hdr", f"Set-Cookie: session={tok_val}; HttpOnly", [tok_val]),
        ("x_api_key", f"X-API-Key: {tok_val}", [tok_val]),
        ("x_auth_token", f"X-Auth-Token: {tok_val}", [tok_val]),
        ("hdr_x_goog_key", f"X-Goog-Api-Key: {tok_val}", [tok_val]),
        ("hdr_x_goog_key_short", f"X-Goog-Key: {tok_val}", [tok_val]),
        ("hdr_x_goog_key_cli", f'curl -H "X-Goog-Api-Key: {tok_val}" https://example.com', [tok_val]),
        ("yaml_secret", f"secret: {tok_val}", [tok_val]),
        ("yaml_secret_block", f"secret: |\n  {tok_val}\nhost: example.com", [tok_val]),
        ("yaml_secret_inline", f"cfg: {{secret: {tok_val}, token: {pw}}}", [tok_val, pw]),
        ("yaml_pw", f"password: {pw}", [pw]),
        ("yaml_pw_list", f"- passwd: {pw}", [pw]),
        ("yaml_token", f"token: {tok_val}", [tok_val]),
        ("yaml_api_token", f"api_token: {tok_val}", [tok_val]),
        ("yaml_apikey", f"api_key: {tok_val}", [tok_val]),
        ("yaml_apikey_camel", f"apiKey: {tok_val}", [tok_val]),
        ("multiline_hdr", f"Authorization: Bearer {tok_val}\nX-API-Key: {hf_tok}\nCookie: sid={npm_tok}", [tok_val, hf_tok, npm_tok]),
        ("crlf_hdr", f"Authorization: Bearer {tok_val}\r\nSet-Cookie: s={npm_tok}\r\n", [tok_val, npm_tok]),
        ("bearer_dquote_tok", f'Bearer "{tok_val}"', [tok_val]),
        ("bearer_nl_folded", f"Authorization: Bearer\n   {tok_val}", [tok_val]),
        ("bearer_nl_folded_bare", f"msg Bearer\n   {tok_val}", [tok_val]),
        ("q_key", f"https://example.com/a?key={tok_val}&page=2", [tok_val]),
        ("q_code", f"https://example.com/cb?code={tok_val}&page=1", [tok_val]),
        ("q_code_amp", f"https://example.com/cb?a=1&code={tok_val}", [tok_val]),
        ("q_code_semi", f"https://example.com/cb;code={tok_val}", [tok_val]),
        ("q_code_hash", f"https://example.com/cb#code={tok_val}", [tok_val]),
        ("q_code_pct", f"example%3fcode%3d{tok_val}", [tok_val]),
        ("q_next_pct1", f"https://app.example/l?next=https%3A%2F%2Fevil.example%2F%3Ftoken%3D{tok_val}", [tok_val]),
        ("q_next_pct2", f"https://app.example/l?next=https%253A%252F%252Fevil.example%252F%253Fcode%253D{tok_val}", [tok_val]),
        ("uri_q_otp", f"https://example.com/verify?otp={tok_val}&u=1", [tok_val]),
        ("uri_q_hmac", f"https://example.com/hook?hmac={tok_val}&ts=1", [tok_val]),
        ("bare_q_enc_1", f"api_key%3D{tok_val}", [tok_val]),
        ("bare_q_acc_pct", f"access_token%3D{tok_val}", [tok_val]),
        ("slash_only_pw", _join("https://", usr, ":/", "@example.com/path"), [usr]),
        ("empty_user_slash_pw", _join("https://", ":/", pw, "@example.com/path"), [pw]),
        ("slash_in_pw", _join("https://", usr, ":", pw_sl, "@example.com/path"), [usr, pw_sl]),
        ("at_slash_bare", _join("https://", tok_val, "@/path"), [tok_val]),
        ("bare_u_p_host", _join(usr, ":", pw, "@db.example.com:5432/app"), [usr, pw]),
        ("uri_proto_rel", _join("//", usr, ":", pw, "@example.com/path"), [usr, pw]),
        ("enc_uri_pct1", _join("https%3A%2F%2F", usr, "%3A", pw, "%40example.com%2Fpath"), [usr, pw]),
        ("enc_uri_pct2", _join("https%253A%252F%252F", usr, "%253A", pw, "%2540example.com%252Fpath"), [usr, pw]),
        ("matrix_jsess", f"https://example.com/app;jsessionid={tok_val}?page=1", [tok_val]),
        ("bare_pct23", f"example.com%23access_token%3D{tok_val}", [tok_val]),
        ("bare_pct2523", f"example.com%2523token%253D{tok_val}", [tok_val]),
        ("eq_dbl_slash_cred", _join("next=//", usr, ":", pw, "@evil.example/cb"), [usr, pw]),
        ("eq_dbl_slash_triple", _join("url=///", usr, ":", pw, "@evil.example/cb"), [usr, pw]),
        ("eq_dbl_slash_tok", f"token=//{tok_val}", [tok_val]),
        ("eq_dbl_slash_enc", _join("next=%2F%2F", usr, "%3A", pw, "%40evil.example"), [usr, pw]),
        ("pfx_xai", xai_tok, [xai_tok]),
        ("pfx_glpat", glpat_tok, [glpat_tok]),
        ("pfx_ya29", ya29_tok, [ya29_tok]),
        ("pfx_hf", hf_tok, [hf_tok]),
        ("pfx_npm", npm_tok, [npm_tok]),
        ("pfx_discord", discord_tok, [discord_tok]),
        ("pfx_discord_o", discord_tok_o, [discord_tok_o]),
        ("pfx_discord_mfa", discord_mfa, [discord_mfa]),
        ("st_sk_live", sk_live, [sk_live]),
        ("slk_hook_st", slk_hook, [slk_hook]),
        ("cli_token_flag", f"cmd --token {tok_val}", [tok_val]),
        ("cli_api_key_eq", f"cmd --api-key={tok_val}", [tok_val]),
        ("cli_u_pw", _join("cu", "rl ", "-", "u ", usr, ":", pw, " https://example.com"), [usr, pw]),
        ("cli_u_attached", _join("cu", "rl ", "-", "u", usr, ":", pw, " https://example.com"), [usr, pw]),
        ("cli_u_quoted", _join("cu", "rl ", "-", 'u "', usr, ":", pw, '" https://example.com'), [usr, pw]),
        ("cli_user_pw", _join("cu", "rl ", "--", "user ", usr, ":", pw, " https://example.com"), [usr, pw]),
        ("cli_user_eq_pw", _join("cu", "rl ", "--", "user=", usr, ":", pw, " https://example.com"), [usr, pw]),
        ("cli_proxy_u_pw", _join("cu", "rl ", "-", "U ", usr, ":", pw, " https://example.com"), [usr, pw]),
        ("cli_proxy_user_pw", _join("cu", "rl ", "--", "proxy-user ", usr, ":", pw, " https://example.com"), [usr, pw]),
        ("cli_proxy_user_eq", _join("cu", "rl ", "--", "proxy-user=", usr, ":", pw, " https://example.com"), [usr, pw]),
        ("red_smug_hdr", f"Authorization: [REDACTED]{tok_val}", [tok_val]),
        ("red_smug_hdr_multi", f"Authorization: [REDACTED] X-API-Key: {tok_val}", [tok_val]),
        ("red_smug_param", f"https://example.com/?token=[REDACTED]{tok_val}", [tok_val]),
        ("red_smug_at_slash", _join("https://[REDACTED]", tok_val, "@/path"), [tok_val]),
        ("red_smug_at_slash_sep", _join("https://[REDACTED]/", tok_val, "@example.com"), [tok_val]),
        ("red_smug_at_slash_sp", _join("https://[REDACTED]/ ", tok_val, "@example.com"), [tok_val]),
        ("red_smug_dbl_slash", f"next=//[REDACTED]{tok_val}", [tok_val]),
        ("red_smug_dbl_slash_at", _join("next=//[REDACTED]/", tok_val, "@evil.example"), [tok_val]),
        ("red_smug_dbl_slash_nested", _join("https://[REDACTED]//", tok_val, "@evil.example"), [tok_val]),
        ("dbl_slash_red_sp", f"next=//[REDACTED] {tok_val}", [tok_val]),
        ("dbl_slash_red_sp_tok", f"token=//[REDACTED] {tok_val}", [tok_val]),
        ("dbl_slash_red_sp_at", _join("https://[REDACTED] ", tok_val, "@evil.example"), [tok_val]),
        ("dbl_slash_red_sp_pct", f"next=%2F%2F[REDACTED]%20{tok_val}", [tok_val]),
        ("dbl_slash_red_sp_glued", f"https://[REDACTED] [REDACTED]{tok_val}", [tok_val]),
        ("red_smug_user_at", _join("[REDACTED]", usr, "@example.com"), [usr]),
        ("red_smug_user_at_chain", _join("[REDACTED]", usr, "@", pw, "@example.com"), [usr, pw]),
        ("red_smug_user_at_after", _join("[REDACTED]@", usr, "@example.com"), [usr]),
        ("red_smug_pct_at", _join("[REDACTED]", usr, "%40example.com"), [usr]),
        ("red_smug_pct_at_uri", _join("https%3A%2F%2F[REDACTED]", usr, "%40example.com"), [usr]),
        ("red_smug_pct_at_slash", _join("https%3A%2F%2F[REDACTED]%2F", tok_val, "%40example.com"), [tok_val]),
        ("auth_eq_red_smug", f"authorization=[REDACTED]{tok_val}", [tok_val]),
        ("auth_eq_dbl_brack", f"authorization=[[{tok_val}]]", [tok_val]),
        ("dbl_brack_tok", f"Bearer [[{tok_val}]]", [tok_val]),
        ("dbl_brack_param", f"token=[[{tok_val}]]", [tok_val]),
        ("dbl_brack_red", "token=[[REDACTED]]", ["[[REDACTED]]"]),
        ("bare_hdr_seq_red", "Authorization: [REDACTED] X-API-Key: [REDACTED] Cookie: [REDACTED]", []),
        ("hdr_api_key_sp", f"API Key: {tok_val}", [tok_val]),
        ("hdr_api_key_sp_json", f'{{"API Key": "{tok_val}"}}', [tok_val]),
        ("hdr_api_key_sp_json_esc", _join('{\\"API Key\\": \\"', tok_val, '\\"}'), [tok_val]),
        ("hdr_api_key_sp_cli", _join("cu", "rl ", '-H "API Key: ', tok_val, '" https://example.com'), [tok_val]),
        ("hdr_api_key_sp_block", f"API Key: |\n  {tok_val}\nhost: example.com", [tok_val]),
        ("hdr_api_key_eq_sp", f"X-API-Key = {tok_val}", [tok_val]),
        ("hdr_api_key_eq_sp_plain", f"API-Key = {tok_val}", [tok_val]),
        ("hdr_after_non_sens", f"X-Foo: api_key: {tok_val}", [tok_val]),
        ("kv_eq_authorization", f"authorization=Bearer {tok_val}", [tok_val]),
        ("kv_eq_auth_quoted", f'authorization=Bearer "{tok_val}"', [tok_val]),
        ("kv_eq_auth_folded", f"authorization=Bearer\n  {tok_val}", [tok_val]),
        ("kv_eq_proxy_auth_basic", f"proxy-authorization=Basic {b64_basic}", [b64_basic]),
        ("kv_eq_auth_digest", f'authorization=Digest username="{usr}", response="{tok_val}"', [usr, tok_val]),
        ("kv_eq_auth_token_scheme", f"authorization=Token {tok_val}", [tok_val]),
        ("kv_eq_auth_bearer_red", "authorization=Bearer [REDACTED]", []),
        ("kv_eq_auth_bearer_next_hdr", f"authorization=Bearer X-API-Key: {tok_val}", [tok_val]),
        ("cli_user_zero_pw", _join("cu", "rl ", "--", "user 0:", pw, " https://example.com"), [pw]),
        ("cli_user_word", _join("cm", "d ", "--", "user ", tok_val), [tok_val]),
        ("cli_user_6digit", _join("cm", "d ", "--", "user ", "123", "456"), [_join("123", "456")]),
        ("cli_user_quoted_zero", _join("cm", "d ", "--", 'user "0"'), ['"0"']),
        ("cli_pw_zero", _join("cm", "d ", "--", "password 0"), [" 0"]),
        ("inline_red_then_secret", f"msg Authorization: [REDACTED], secret: {tok_val}", [tok_val]),
    ]


def test_sanitizer_redacts_and_is_idempotent() -> None:
    for name, raw, forbidden in _sanitizer_cases():
        once = suite.sanitize_diagnostic(raw)
        twice = suite.sanitize_diagnostic(once)
        assert once == twice, f"not idempotent for {name}: {once!r} vs {twice!r}"
        for needle in forbidden:
            assert needle not in once, f"{name} leaked {needle!r} in {once!r}"
        once_sl = suite.sanitize_diagnostic(raw, single_line=True)
        twice_sl = suite.sanitize_diagnostic(once_sl, single_line=True)
        assert once_sl == twice_sl, f"single_line not idempotent for {name}"
        assert "\n" not in once_sl and "\r" not in once_sl and "\t" not in once_sl
    assert (
        suite.sanitize_diagnostic(_join("msg Authorization: [REDACTED], secret: ", "myTok", "99"))
        == "msg Authorization: [REDACTED], secret: [REDACTED]"
    )


def test_sanitizer_preserves_nine_benign_strings() -> None:
    benign = {
        "git_ssh": "git@github.com:org/repo.git",
        "git_ssh_url": "ssh://git@github.com/org/repo.git",
        "https_clean": "https://example.com/path/to/page?page=2&sort=asc",
        "email": "alice@example.com",
        "mailto": "mailto:alice@example.com",
        "url_port_path_email": "https://example.com:8443/users/alice@example.com",
        "http_status": "GET /api/v1/items 200 12ms",
        "search_pct20": "https://example.com/search?q=hello%20world&lang=en",
        "timestamp_sha": "2026-12-21T04:09:40Z commit=abcdef012345",
        "exit_code": "exit code=0 status=ok",
        "python_u": "python -u script.py",
        "git_push_u": "git push -u origin main",
        "curl_ua": "curl --user-agent Mozilla/5.0 https://example.com",
        "comment_red": "// [REDACTED] harmless comment",
        "https_red_kv": "https://[REDACTED] status=ok",
        "https_red_at": "https://[REDACTED]@example.com/path",
        "https_red_path": "https://[REDACTED]/path",
        "adb_user_0": "adb --user 0 shell id",
        "adb_user_10": "adb --user 10 shell id",
        "adb_user_eq_0": "adb --user=0 shell id",
        "token_eq_sp_keep": "token= keepword",
        "token_sp_eq_keep": "token = keepword",
    }
    for name, text in benign.items():
        assert suite.sanitize_diagnostic(text) == text, f"corrupted benign {name}"


def test_sanitizer_linear_time_stress_vectors() -> None:
    pem_hdr = _join("-----BEGIN ", "RSA PRIVATE ", "KEY-----")
    stress = {
        "https_bare_at_50k": _join("https://", "a" * 50_000, "@example.com"),
        "enc_https_bare_at_50k": _join("https%3A%2F%2F", "a" * 50_000, "%40example.com"),
        "https_ats_up_8k": _join("https://", "u:p@" * 2_000, "example.com"),
        "https_ats_only_8k": _join("https://", "@" * 8_000, "u:p@example.com"),
        "auth_red_2700": "Authorization: [REDACTED] " * 2_700,
        "secret_red_2700": "secret: [REDACTED] " * 2_700,
        "token_eq_x5000": "token=" * 5_000,
        "50k_pem_hdr": f"{pem_hdr}\n" + "A" * 50_000,
        "50k_pem_begin_repeat": "-----BEGIN " * 5_000,
        "50k_query": "https://example.com/?" + "a=b&" * 12_500,
        "50k_auth_nl": "Authorization: Bearer\n" + " \n" * 25_000 + "tok",
        "50k_cookie": "Cookie: " + "a=b; " * 10_000,
        "50k_eq": "token=" + "=" * 50_000,
        "50k_bare_eq": "=" * 50_000,
        "50k_red_sp": "https://[REDACTED] " * 2_600,
        "50k_red_sp_words": "https://[REDACTED] " + "a " * 25_000,
        "50k_red_at": "[REDACTED]@" * 4_550,
        "50k_cli_u_pw": _join("-", "u ", "a:b ") * 7_142,
        "50k_discord": _join("M", "a" * 24, ".", "b" * 6, ".", "c" * 50_000),
        "50k_json_esc": '\\"' * 25_000,
        "50k_json_esc_kv": _join('{\\"', "a", '\\": \\"', "b", '\\", ') * 3_571,
        "50k_json_esc_tok": _join('{\\"', "token", '\\":\\"', "secretVal", '\\"}') * 2_000,
        "50k_json_esc_one_colon": '\\"' * 25_000 + ":",
        "50k_auth_eq_bearer": "authorization=Bearer " * 2_380,
        "50k_sp_eq_hdr": "x-api-key" + " " * 50_000 + "=",
    }
    # Warm up regex cache
    suite.sanitize_diagnostic("warm")
    for name, payload in stress.items():
        t0 = time.monotonic()
        res = suite.sanitize_diagnostic(payload)
        elapsed = time.monotonic() - t0
        assert elapsed < 0.08, f"{name} took {elapsed:.4f}s (limit 0.08s)"
        assert suite.sanitize_diagnostic(res) == res, f"{name} not idempotent"


def test_run_inst_and_leakscan_end_to_end(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    secret = _join("synth", "LIVE", "secret", "XYZ99")
    monkeypatch.setattr(suite, "OUT", str(tmp_path))
    monkeypatch.setattr(suite, "SECRETS", [secret])
    monkeypatch.setattr(suite, "recs", [])
    monkeypatch.setattr(suite, "procs", [])
    monkeypatch.setattr(suite, "lock", threading.Lock())
    monkeypatch.setattr(suite, "post", lambda *a, **k: {
        "status": 500,
        "secs": 0.2,
        "hdr": {"X-Firecrawl-LLM": f"rung\x1b[31m {secret}"},
        "body": {"error": f"Authorization: Bearer {secret}\nline2", "bad": math.nan},
    })
    monkeypatch.setattr(suite, "spawn", lambda port, logpath, **env: _FakeProc(pid=444))

    p = suite.inst(19101, FIRECRAWL_ROUTER_SIPB_BASE="http://127.0.0.1:9/api")
    assert p.pid == 444
    log_path = tmp_path / "router-19101.log"
    assert stat.S_IMODE(log_path.stat().st_mode) == 0o600

    rec = suite.run("t.case", 19101, "https://example.com", ["markdown"], lambda d: (True, "ok"))
    assert rec is not None and not rec["ok"]
    assert secret not in json.dumps(rec)
    assert "\x1b" not in json.dumps(rec)
    results_path = tmp_path / "results.jsonl"
    assert stat.S_IMODE(results_path.stat().st_mode) == 0o600

    # Secret straddling a leakscan chunk boundary is still detected
    chunk_edge = tmp_path / "router-19101.log"
    pad = b"x" * (suite._LEAKSCAN_CHUNK_BYTES - 5)
    chunk_edge.write_bytes(pad + secret.encode("utf-8"))

    # Symlink and FIFO are reported as unscanned instead of silently skipped
    os.symlink(tmp_path / "missing-target", tmp_path / "bad-link")
    os.mkfifo(tmp_path / "bad-fifo")

    leaks, unscanned = suite._leakscan_and_write(str(tmp_path), [secret], suite.recs)
    assert any("router-19101.log" in item for item in leaks)
    assert any("bad-link" in item for item in unscanned)
    assert any("bad-fifo" in item for item in unscanned)
    assert stat.S_IMODE((tmp_path / "leakscan.txt").stat().st_mode) == 0o600
    assert stat.S_IMODE((tmp_path / "summary.md").stat().st_mode) == 0o600
    summary = (tmp_path / "summary.md").read_text(encoding="utf-8")
    assert secret not in summary
