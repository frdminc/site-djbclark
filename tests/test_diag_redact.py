"""Tests for the shared linear-time diagnostic redactor (bin/diag_redact.py)."""

from __future__ import annotations

import json
import sys
import time
import unicodedata
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "bin"))

from diag_redact import DEFAULT_MAX_LEN, REDACTED, sanitize_diagnostic


def _join(*parts: str) -> str:
    return "".join(parts)


class _HostileStr:
    def __init__(self, exc: Exception) -> None:
        self._exc = exc

    def __str__(self) -> str:
        raise self._exc


class _CustomError(Exception):
    pass


class _SubStr(str):
    def __str__(self) -> str:
        raise RuntimeError("hostile str subclass")


def test_defaults_coercion_and_strict_caps() -> None:
    assert DEFAULT_MAX_LEN == 512
    assert REDACTED == "[REDACTED]"
    assert sanitize_diagnostic(None) == ""
    assert sanitize_diagnostic("") == ""
    assert sanitize_diagnostic("ok 192.0.2.1") == "ok 192.0.2.1"
    assert sanitize_diagnostic(b"ok bytes \xff") == "ok bytes \ufffd"
    assert sanitize_diagnostic(bytearray(b"ok bytearray")) == "ok bytearray"
    assert sanitize_diagnostic(memoryview(b"ok mv")) == "ok mv"

    # Non-contiguous 1D strided multi-byte memoryview and contiguous 2D memoryview.
    strided = memoryview(bytearray(b"ab" * 50_000)).cast("H")[::2]
    assert len(sanitize_diagnostic(strided, max_len=8)) == 8
    grid = memoryview(bytearray(b"abcdef" * 30_000)).cast("B", (1800, 100))
    assert sanitize_diagnostic(grid, max_len=9) == "abcdef..."
    # Huge non-contiguous 2D memoryview fails closed without full materialization.
    non_contig_2d = memoryview(bytearray(b"a" * 600_000)).cast("B", (600, 1000))[::2]
    assert sanitize_diagnostic(non_contig_2d, max_len=32) == "<unprintable>"

    assert sanitize_diagnostic(404) == "404"
    for exc in (
        ValueError("boom"),
        TypeError("bad"),
        RuntimeError("loop"),
        AttributeError("missing"),
        LookupError("idx"),
        OSError("io"),
        ArithmeticError("div0"),
        BufferError("buf"),
        EOFError("eof"),
        _CustomError("custom"),
    ):
        assert sanitize_diagnostic(_HostileStr(exc)) == "<unprintable>"
    assert sanitize_diagnostic(_SubStr("x")) == "<unprintable>"
    assert sanitize_diagnostic(_HostileStr(ValueError("boom")), max_len=5) == "<u..."

    # Strict non-positive and bool cap checks.
    assert sanitize_diagnostic("hello", max_len=0) == ""
    assert sanitize_diagnostic("hello", max_len=-3) == ""
    assert sanitize_diagnostic("hello", max_bytes=0) == ""
    assert sanitize_diagnostic("hello", max_bytes=-1) == ""
    with pytest.raises(TypeError):
        sanitize_diagnostic("hello", max_len=True)
    with pytest.raises(TypeError):
        sanitize_diagnostic("hello", max_bytes=False)

    # Raw input cap and uncapped mode.
    assert sanitize_diagnostic(b"a" * 75_000 + b"tail", max_len=10) == "aaaaaaa..."
    big = "x" * 72_000
    assert len(sanitize_diagnostic(big, max_len=None, max_bytes=None)) == 72_000

    # Raw-cap boundary must not leak a truncated high-signal token prefix.
    gh_tok = _join("ghp", "_", "a" * 24)
    for padded in (
        "a" * (65_536 - 11) + " " + gh_tok,
        "a" * (65_536 + 4_096 - 10) + " " + gh_tok,
        "\u200b" * (65_536 + 4_096 - 12) + gh_tok,
    ):
        c1 = sanitize_diagnostic(padded, max_len=70_000, single_line=True)
        c2 = sanitize_diagnostic(c1, max_len=70_000, single_line=True)
        assert _join("ghp", "_") not in c1
        assert c1 == c2

    # Raw-cap boundary must redact URL credentials even when truncation removes '@'.
    trunc_url = (
        "a" * 65_500
        + " "
        + _join("https://", "alice:aaaa1111", "b" * 5_000, "@example.invalid/repo")
    )
    u1 = sanitize_diagnostic(trunc_url, max_len=70_000, single_line=True)
    u2 = sanitize_diagnostic(u1, max_len=70_000, single_line=True)
    assert "aaaa1111" not in u1
    assert u1.endswith(f"https://{REDACTED}")
    assert u1 == u2


def test_ansi_c1_unicode_and_control_scrubbing() -> None:
    raw = _join(
        "\x1b[31;1mred\x1b[0m ",
        "\x1b\u200b[33myellow\x1b\u200c[0m",
        "\x1b]0;window title\x07",
        "\x1b]0;c1 st title\x9c",
        "\x1b]8;;https://example.invalid\x1b\\link\x1b]8;;\x1b\\",
        "\x1bP1;2qdcs\x1b\\",
        "\x1b_apc\x1b\\",
        "\x1b^pm\x1b\\",
        "\x1bXsos\x1b\\",
        "\x1bM",
        "\x1b(B\x1b)0\x1b$B\x1b$(B",
        "\x9b32mgreen\x9b0m",
        "\x9d0;c1osc\x9c",
        "\x9d0;c1bell\x07",
        "\x9d0;c1st\x1b\\",
        "\x90c1dcs\x9c\x98c1sos\x9c\x9ec1pm\x9c\x9fc1apc\x9c",
        " a\r\nb\rc\u2028d\u2029e",
        "\x00\x08\x0b\x0c\x0e\x1f\x7f\x85\x9a",
        "\u202a\u202b\u202c\u202d\u202e",
        "\u2066\u2067\u2068\u2069",
        "\u200e\u200f\u061c",
        "\u200b\u200c\u200d\u2060\ufeff\u00ad\u034f\u180e",
        "\ud800\udfff",
        "\tok",
    )
    out = sanitize_diagnostic(raw, single_line=False)
    assert out == "red yellowlinkgreen a\nb\nc\nd\ne\tok"
    for ch in out:
        assert unicodedata.category(ch) != "Cs"
    assert sanitize_diagnostic(out, single_line=False) == out
    assert (
        sanitize_diagnostic(raw, single_line=True) == "red yellowlinkgreen a b c d e ok"
    )

    # Unterminated OSC/DCS/APC stop at next ESC or newline without eating kept text.
    unterminated = _join(
        "\x1b]0;leakedTitle\n",
        "\x9d0;leakedC1Osc\n",
        "\x90leakedC1Dcs\n",
        "\x9fleakedC1Apc\n",
        "\x1b]0;beforeCsi\x1b[31mkept",
    )
    assert sanitize_diagnostic(unterminated, single_line=True) == "kept"
    assert sanitize_diagnostic("\x1b]0;eofOsc", single_line=False) == ""

    # Invisible chars or ISO-2022 inside a secret token cannot defeat redaction.
    obfuscated = _join(
        "sk-", "\x1b(B", "proj-", "\u200b", "aaaa1111", "\u202e", "bbbb2222"
    )
    assert sanitize_diagnostic(f"err {obfuscated}") == f"err {REDACTED}"

    # C1 ST inside OSC does not swallow a secret that follows it.
    osc_sec = _join("aaaa", "1111")
    osc_kv = _join("\x1b]0;title\x9c", "password", "=", osc_sec, "\x07")
    assert sanitize_diagnostic(osc_kv) == _join("password", "=", REDACTED)


def test_pem_and_ppk_private_keys_and_ascii_only_counts() -> None:
    rsa_begin = _join("-----BEGIN ", "RSA PRIVATE KEY-----")
    rsa_end = _join("-----END ", "RSA PRIVATE KEY-----")
    pem = _join("before\n", rsa_begin, "\n", "aaaa1111" * 3, "\n", rsa_end, "\nafter")
    out = sanitize_diagnostic(pem, single_line=False)
    assert out == f"before\n{REDACTED}\nafter"
    assert "aaaa1111" not in out
    assert sanitize_diagnostic(out, single_line=False) == out

    openssh_begin = _join("-----BEGIN ", "OPENSSH PRIVATE KEY-----")
    pgp_begin = _join("-----BEGIN ", "PGP PRIVATE KEY BLOCK-----")
    pgp_end = _join("-----END ", "PGP PRIVATE KEY BLOCK-----")
    pub_begin = _join("-----BEGIN ", "PUBLIC KEY-----")
    pub_end = _join("-----END ", "PUBLIC KEY-----")

    assert (
        sanitize_diagnostic(_join(pgp_begin, "\n", "bbbb1111\n", pgp_end)) == REDACTED
    )

    # Truncated private key redacts up to trailing public key without touching public key.
    truncated = _join(
        openssh_begin,
        "\naaaa1111\nbbbb1111\n",
        pub_begin,
        "\nMIIBIjANaaaa1111pub\n",
        pub_end,
    )
    trunc_out = sanitize_diagnostic(truncated, single_line=False)
    assert "bbbb1111" not in trunc_out
    assert pub_begin in trunc_out
    assert "MIIBIjANaaaa1111pub" in trunc_out
    assert sanitize_diagnostic(trunc_out, single_line=False) == trunc_out

    # Overlapping -----BEGIN markers still redact the real block.
    overlap = _join("-----BEGIN ", rsa_begin, "\naaaa1111\n", rsa_end)
    assert sanitize_diagnostic(overlap) == f"-----BEGIN {REDACTED}"

    # SSH public keys are preserved.
    ssh_ed = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIaaaaaaaaaaaa user@host.invalid"
    assert sanitize_diagnostic(ssh_ed) == ssh_ed

    # PPK multiline, escaped, inline, case-insensitive, Unicode hws, blank/nested/back-to-back.
    ppk = _join(
        "PuTTY-User-Key-File-3: ssh-ed25519\n",
        "Public-Lines: 1\n",
        "AAAAB3publicLine\n",
        "Private-",
        "Lines: 2\n",
        "aaaa1111\n",
        "bbbb1111\n",
        "Private-",
        "Hash: ",
        "cccc1111\n",
        "Private-",
        "MAC: ",
        "dddd1111\n",
        "Tail: ok",
    )
    ppk_out = sanitize_diagnostic(ppk, single_line=False)
    assert "AAAAB3publicLine" in ppk_out
    for sec in ("aaaa1111", "bbbb1111", "cccc1111", "dddd1111"):
        assert sec not in ppk_out
    assert ppk_out.endswith(f"{REDACTED}\nTail: ok")
    assert sanitize_diagnostic(ppk_out, single_line=False) == ppk_out

    # Escaped \n and case-insensitive Private-Lines / Unicode hws.
    ppk_esc = _join(
        '{"k": "PuTTY-User-Key-File-3: ssh-ed25519\\n',
        "private-",
        "lines:\u00a02\\n",
        "aaaa1111\\n",
        "bbbb1111\\n",
        "private-",
        'mac:\u00a0cccc1111"}',
    )
    esc_out = sanitize_diagnostic(ppk_esc)
    for sec in ("aaaa1111", "bbbb1111", "cccc1111"):
        assert sec not in esc_out
    assert sanitize_diagnostic(esc_out) == esc_out

    # Huge counts (>4300 digits) and 5000-zero-padded counts do not crash or swallow trailing text.
    huge = _join("Private-", "Lines: ", "9" * 5_000, "\naaaa1111\n")
    h1 = sanitize_diagnostic(huge, single_line=False)
    assert "aaaa1111" not in h1
    assert h1 == f"{REDACTED}\n"
    assert sanitize_diagnostic(h1, single_line=False) == h1

    zero_pad = _join("Private-", "Lines: ", "0" * 5_000, "1\naaaa1111\nafter")
    z1 = sanitize_diagnostic(zero_pad, single_line=False)
    assert "aaaa1111" not in z1
    assert z1 == f"{REDACTED}\nafter"
    assert sanitize_diagnostic(z1, single_line=False) == z1

    # Non-ASCII digits (superscript, subscript, Arabic-Indic, fullwidth) must not crash.
    for tok in ("²", "₂", "٢", "２"):
        sample = _join("Private-", "Lines: ", tok)
        out_u = sanitize_diagnostic(sample)
        assert out_u == sample
        assert sanitize_diagnostic(out_u) == out_u

    # Back-to-back inline PPK blocks and already-redacted placeholder are idempotent.
    b2b = _join(
        "Private-",
        "Lines: 1 ",
        "aaaa1111 ",
        "Private-",
        "MAC: bbbb1111 ",
        "Private-",
        "Lines: 1 ",
        "cccc1111",
    )
    b1 = sanitize_diagnostic(b2b)
    assert b1 == f"{REDACTED} {REDACTED}"
    assert sanitize_diagnostic(b1) == b1
    pl_red = _join("Private-", "Lines: ", REDACTED)
    assert sanitize_diagnostic(pl_red) == pl_red


@pytest.mark.parametrize(
    "token",
    [
        _join("sk-", "proj-", "a" * 16),
        _join("sk-", "svcacct-", "a" * 16),
        _join("sk-", "admin-", "a" * 16),
        _join("sk-", "ant-", "a" * 16),
        _join("sk-", "or-v1-", "a" * 16),
        _join("sk-", "live-", "a" * 16),
        _join("sk-", "test-", "a" * 16),
        _join("sk-", "a" * 22),
        _join("ghp", "_", "a" * 24),
        _join("gho", "_", "a" * 24),
        _join("ghu", "_", "a" * 24),
        _join("ghs", "_", "a" * 24),
        _join("ghr", "_", "a" * 24),
        _join("github_", "pat_", "a" * 24),
        _join("AI", "za", "a" * 24),
        _join("ya29", ".", "a" * 24),
        _join("GOC", "SPX-", "a" * 24),
        _join("AK", "IA", "A" * 16),
        _join("AS", "IA", "A" * 16),
        _join("xox", "b-", "1111-2222-aaaa"),
        _join("xox", "a-", "1111-2222-aaaa"),
        _join("xox", "p-", "1111-2222-aaaa"),
        _join("xox", "r-", "1111-2222-aaaa"),
        _join("xox", "s-", "1111-2222-aaaa"),
        _join("rk_", "live_", "a" * 18),
        _join("pk_", "test_", "a" * 18),
        _join("sk_", "live_", "a" * 18),
        _join("eyJ", "a" * 10, ".", "eyJ", "b" * 10, ".", "c" * 10),
        _join("npm", "_", "a" * 24),
        _join("pypi", "-", "a" * 24),
        _join("hf", "_", "a" * 24),
        _join("111122223", ":", "AA", "a" * 32),
    ],
)
def test_high_signal_token_prefixes_redacted_and_idempotent(token: str) -> None:
    out = sanitize_diagnostic(f"leak=({token})")
    assert token not in out
    assert out == f"leak=({REDACTED})"
    assert sanitize_diagnostic(out) == out


def test_token_boundaries_and_webhooks_plain_and_escaped() -> None:
    redacted_sk = _join("sk-", "redacted-", "a" * 12, "1" * 6)
    assert sanitize_diagnostic(redacted_sk) == redacted_sk
    task_proj = _join("ta", "sk-", "proj-", "a" * 16)
    assert sanitize_diagnostic(task_proj) == task_proj
    # 12 digits before :AA is outside Telegram's 8-11 digit bot-id range; non-ASCII digits ignored.
    tg_long = _join("111122223333", ":AA", "a" * 32)
    assert sanitize_diagnostic(tg_long) == tg_long
    tg_unicode = _join("١١١١٢٢٢٢٣", ":AA", "a" * 32)
    assert sanitize_diagnostic(tg_unicode) == tg_unicode

    # Linear JWT scanner boundary and multi-segment behavior.
    jwt = _join("eyJ", "a" * 10, ".", "eyJ", "b" * 10, ".", "c" * 10)
    assert sanitize_diagnostic(f"foo_{jwt}") == f"foo_{REDACTED}"
    assert sanitize_diagnostic(f"short.{jwt}") == f"short.{REDACTED}"
    assert sanitize_diagnostic(f"foo{jwt}") == f"foo{jwt}"
    assert sanitize_diagnostic(f"fooeyJ_{jwt}") == f"fooeyJ_{REDACTED}"
    assert sanitize_diagnostic(f"{jwt} {jwt}") == f"{REDACTED} {REDACTED}"

    # Plain and JSON-escaped (\/ and \\/) webhook paths.
    cases = [
        (
            _join("https://example.invalid", "/services/T0001/B0002/", "aaaa1111"),
            f"https://example.invalid/services/{REDACTED}",
        ),
        (
            _join(
                r"https:\/\/example.invalid", r"\/services\/T0001\/B0002\/", "aaaa1111"
            ),
            rf"https:\/\/example.invalid\/services\/{REDACTED}",
        ),
        (
            _join(
                "https://example.invalid",
                "/api/v10/webhooks/11112222/",
                "aaaa1111?wait=true",
            ),
            f"https://example.invalid/api/v10/webhooks/{REDACTED}?wait=true",
        ),
        (
            _join(
                r"https:\/\/example.invalid", r"\/api\/webhooks\/11112222\/", "aaaa1111"
            ),
            rf"https:\/\/example.invalid\/api\/webhooks\/{REDACTED}",
        ),
        (
            _join(
                r"https:\\/\\/example.invalid", r"\\/webhooks\\/11112222\\/", "aaaa1111"
            ),
            rf"https:\\/\\/example.invalid\\/webhooks\\/{REDACTED}",
        ),
        (
            _join("https://example.invalid", "/hooks/catch/11112/", "aaaa1111"),
            f"https://example.invalid/hooks/catch/{REDACTED}",
        ),
        (
            _join(r"https:\/\/example.invalid", r"\/hooks\/catch\/11112\/", "aaaa1111"),
            rf"https:\/\/example.invalid\/hooks\/catch\/{REDACTED}",
        ),
        (
            _join(
                "https://example.invalid/bot",
                "111122223",
                ":AA",
                "a" * 32,
                "/sendMessage",
            ),
            f"https://example.invalid/bot{REDACTED}/sendMessage",
        ),
    ]
    for raw, expected in cases:
        out = sanitize_diagnostic(raw)
        assert out == expected
        assert "aaaa1111" not in out
        assert sanitize_diagnostic(out) == out


def test_scheme_relative_url_authority_redacted_at_entry_point() -> None:
    raw = _join("//", "demo-user:demo-value", "@example.invalid/path")
    assert sanitize_diagnostic(raw) == f"//{REDACTED}@example.invalid/path"
    assert sanitize_diagnostic("//example.invalid/path") == "//example.invalid/path"


def test_url_userinfo_punctuation_escaped_slashes_and_exclusions() -> None:
    cases = [
        (
            _join("https://", "alice:aaaa1111", "@192.0.2.1/repo.git"),
            f"https://{REDACTED}@192.0.2.1/repo.git",
        ),
        (
            _join("https://", "alice:aa@bb@11", "@example.invalid/repo"),
            f"https://{REDACTED}@example.invalid/repo",
        ),
        (
            _join("https://", "alice:aa,bb", "@example.invalid/repo"),
            f"https://{REDACTED}@example.invalid/repo",
        ),
        (
            _join("https://", "alice:aa;bb)", "@example.invalid/repo"),
            f"https://{REDACTED}@example.invalid/repo",
        ),
        (
            _join("https://", "alice:aa@bb", "@[::1]:8080/repo"),
            f"https://{REDACTED}@[::1]:8080/repo",
        ),
        (
            _join("ssh://", "git", "@198.51.100.1/org/repo.git"),
            f"ssh://{REDACTED}@198.51.100.1/org/repo.git",
        ),
        (
            _join(r"https:\/\/", "alice:aa,bb", r"@example.invalid\/repo"),
            rf"https:\/\/{REDACTED}@example.invalid\/repo",
        ),
        (
            _join(r"https:\\/\\/", "alice:aaaa1111", r"@example.invalid\\/repo"),
            rf"https:\\/\\/{REDACTED}@example.invalid\\/repo",
        ),
        (
            _join(r"https:\/\/", "alice:aaaa1111", r"@192.0.2.1\/path@keep"),
            rf"https:\/\/{REDACTED}@192.0.2.1\/path@keep",
        ),
        (
            _join("https://a.invalid,https://", "u:aaaa1111", "@b.invalid"),
            f"https://a.invalid,https://{REDACTED}@b.invalid",
        ),
        (
            _join("https://", "alice:aaaa1111", "@192.0.2.1\u00a0next"),
            f"https://{REDACTED}@192.0.2.1\u00a0next",
        ),
        ("alice@example.invalid", "alice@example.invalid"),
        ("https://192.0.2.1/path", "https://192.0.2.1/path"),
        (
            "https://a.invalid,alice@example.invalid",
            "https://a.invalid,alice@example.invalid",
        ),
    ]
    for raw, expected in cases:
        out = sanitize_diagnostic(raw)
        assert out == expected
        assert sanitize_diagnostic(out) == out


def test_headers_unicode_hws_cookies_and_multiline_idempotency() -> None:
    sec = _join("aaaa", "1111")
    b64 = _join("YWFh", "YTExMTE=")

    # Unicode horizontal whitespace around headers and auth schemes.
    assert (
        sanitize_diagnostic(_join("Authorization", "=\u00a0Bearer ", sec))
        == f"Authorization=\u00a0Bearer {REDACTED}"
    )
    assert sanitize_diagnostic(_join("Authorization", "=\u00a0Bearer\u00a0", sec)) == (
        f"Authorization=\u00a0Bearer {REDACTED}"
    )
    assert sanitize_diagnostic(
        _join("Authorization", "=\u00a0Bearer \u2003", sec, " ok=1")
    ) == (f"Authorization=\u00a0Bearer {REDACTED} ok=1")
    assert sanitize_diagnostic(_join("Authorization", '=\u00a0"Bearer ', sec, '"')) == (
        f'Authorization=\u00a0"Bearer {REDACTED}"'
    )
    assert sanitize_diagnostic(
        _join(
            "Authorization", "=\u00a0Digest ", 'username="alice", response="', sec, '"'
        )
    ) == (f"Authorization=\u00a0Digest {REDACTED}")
    assert sanitize_diagnostic(
        _join("Authorization", "\u00a0:\u00a0Bearer\u2003", sec)
    ) == (f"Authorization\u00a0:\u00a0Bearer {REDACTED}")
    assert (
        sanitize_diagnostic(_join("token", ":\u00a0Bearer ", sec))
        == f"token:\u00a0Bearer {REDACTED}"
    )
    assert (
        sanitize_diagnostic(_join("token", "=\u3000Basic ", b64))
        == f"token=\u3000Basic {REDACTED}"
    )

    # Quoted Cookie / Set-Cookie complete JSON values vs broken cookie fragments.
    cookie_cases = [
        (
            f'{{"Cookie": "a"=1; sid={sec}}}',
            f'{{"Cookie": {REDACTED}',
            f'{{"Cookie": {REDACTED}',
        ),
        (
            f'{{"Cookie": "none"=1; sid={sec}}}',
            f'{{"Cookie": {REDACTED}',
            f'{{"Cookie": {REDACTED}',
        ),
        (
            f'{{"Cookie": "none"; sid={sec}, "ok": 1}}',
            f'{{"Cookie": {REDACTED}',
            f'{{"Cookie": {REDACTED}',
        ),
        (
            f'{{"Cookie": ""=1; sid={sec}}}',
            f'{{"Cookie": {REDACTED}',
            f'{{"Cookie": {REDACTED}',
        ),
        (
            f'{{"Cookie": "a", sid={sec}}}',
            f'{{"Cookie": {REDACTED}',
            f'{{"Cookie": {REDACTED}',
        ),
        (
            f'{{"Set-Cookie": "a"=1; sid={sec}}}',
            f'{{"Set-Cookie": {REDACTED}',
            f'{{"Set-Cookie": {REDACTED}',
        ),
        (
            f'{{"Cookie": "a=1; sid={sec}", "ok": 1}}',
            f'{{"Cookie": "{REDACTED}", "ok": 1}}',
            f'{{"Cookie": "{REDACTED}", "ok": 1}}',
        ),
        (
            f'{{"Set-Cookie": "sid={sec}; HttpOnly", "ok": 1}}',
            f'{{"Set-Cookie": "{REDACTED}", "ok": 1}}',
            f'{{"Set-Cookie": "{REDACTED}", "ok": 1}}',
        ),
        (
            '{"Cookie": "none", "ok": 1}',
            '{"Cookie": "none", "ok": 1}',
            '{"Cookie": "none", "ok": 1}',
        ),
        (
            f'{{"Cookie": "a"=1; sid={sec}\nstatus=ok',
            f'{{"Cookie": "{REDACTED}" status=ok',
            f'{{"Cookie": {REDACTED}\nstatus=ok',
        ),
    ]
    for raw, exp_single, exp_multi in cookie_cases:
        p1 = sanitize_diagnostic(raw, single_line=True)
        assert p1 == exp_single
        assert sec not in p1
        assert sanitize_diagnostic(p1, single_line=True) == p1

        m1 = sanitize_diagnostic(raw, single_line=False)
        assert m1 == exp_multi
        assert sec not in m1
        assert sanitize_diagnostic(m1, single_line=False) == m1

    # Multiline unquoted headers stay 3-pass idempotent in both single_line modes.
    multiline_cases = [
        (
            f"Cookie: sid={sec}\nstatus=ok",
            f'Cookie: "{REDACTED}" status=ok',
            f"Cookie: {REDACTED}\nstatus=ok",
        ),
        (
            "Cookie: none\nstatus=ok",
            'Cookie: "none" status=ok',
            "Cookie: none\nstatus=ok",
        ),
        ("Cookie: \nstatus=ok", 'Cookie: "" status=ok', "Cookie: \nstatus=ok"),
        (
            f"Authorization: Bearer {sec}\nstatus=ok",
            f'Authorization: "Bearer {REDACTED}" status=ok',
            f"Authorization: Bearer {REDACTED}\nstatus=ok",
        ),
        (
            f"Proxy-Authorization: Basic {b64}\nstatus=ok",
            f'Proxy-Authorization: "Basic {REDACTED}" status=ok',
            f"Proxy-Authorization: Basic {REDACTED}\nstatus=ok",
        ),
        (
            f"git -c http.extraheader=Cookie: sid={sec}\nstatus=ok",
            f'git -c http.extraheader="{REDACTED}" status=ok',
            f"git -c http.extraheader={REDACTED}\nstatus=ok",
        ),
        (
            "git -c http.extraheader=none\nstatus=ok",
            'git -c http.extraheader="none" status=ok',
            "git -c http.extraheader=none\nstatus=ok",
        ),
    ]
    for raw, exp_s, exp_m in multiline_cases:
        p1 = sanitize_diagnostic(raw, single_line=True)
        p2 = sanitize_diagnostic(p1, single_line=True)
        p3 = sanitize_diagnostic(p2, single_line=True)
        assert p1 == exp_s
        assert p1 == p2 == p3

        m1 = sanitize_diagnostic(raw, single_line=False)
        m2 = sanitize_diagnostic(m1, single_line=False)
        m3 = sanitize_diagnostic(m2, single_line=False)
        assert m1 == exp_m
        assert m1 == m2 == m3

    # Rejected candidates preserve prefix text.
    assert sanitize_diagnostic("connection failed; Not-Authorization: irrelevant") == (
        "connection failed; Not-Authorization: irrelevant"
    )
    assert sanitize_diagnostic(
        f"connection failed; Not-Authorization: Bearer {sec}"
    ) == (f"connection failed; Not-Authorization: Bearer {REDACTED}")


def test_curl_flags_attached_clustered_and_false_positive_guards() -> None:
    sec = _join("aaaa", "1111")
    pw = _join("bbbb", "1111")
    curl_h = _join("curl ", "-H")
    curl_sh = _join("curl ", "-sH")
    curl_sslh = _join("curl ", "-sSLH")
    curl_u = _join("curl ", "-u")
    curl_user = _join("curl ", "--user")
    curl_su = _join("curl ", "-su")
    curl_sslu = _join("curl ", "-sSLu")

    cases = [
        # Long auth/secret flags
        (f"cmd --oauth2-bearer={sec} --ok", f"cmd --oauth2-bearer={REDACTED} --ok"),
        (f"cmd --token = {sec} --ok", f"cmd --token = {REDACTED} --ok"),
        (f'cmd --api-key "{sec}" --ok', f'cmd --api-key "{REDACTED}" --ok'),
        (f"['tool', '--secret', '{sec}']", f"['tool', '--secret', '{REDACTED}']"),
        (
            f'[\\"tool\\", \\"--token\\", \\"{sec}\\"]',
            f'[\\"tool\\", \\"--token\\", \\"{REDACTED}\\"]',
        ),
        # curl -H (spaced, quoted, attached, argv, Unicode hws, clustered -sH / -sSLH)
        (
            f'{curl_h} "X-Custom: {sec}" https://example.invalid',
            f'{curl_h} "{REDACTED}" https://example.invalid',
        ),
        (
            f"{curl_h} 'X-Custom: {sec}' https://example.invalid",
            f"{curl_h} '{REDACTED}' https://example.invalid",
        ),
        (f'{curl_h}\u00a0"X-Custom: {sec}"', f'{curl_h}\u00a0"{REDACTED}"'),
        (
            f'{curl_h}"X-Custom: {sec}" https://example.invalid',
            f'{curl_h}"{REDACTED}" https://example.invalid',
        ),
        (f"{curl_h}X-Api-Key:{sec}", f"{curl_h}{REDACTED}"),
        (f"{curl_h}X-Api-Key:{sec} --fail", f"{curl_h}{REDACTED} --fail"),
        (f"{curl_h}X-Custom:{sec}", f"{curl_h}{REDACTED}"),
        (f"{curl_h} X-Custom: {sec} --fail", f"{curl_h} {REDACTED} --fail"),
        (f'{curl_h}="X-Custom: {sec}"', f'{curl_h}="{REDACTED}"'),
        (f'["curl", "-H", "X-Custom: {sec}"]', f'["curl", "-H", "{REDACTED}"]'),
        (f'["curl", "-HX-Api-Key:{sec}"]', f'["curl", "-H{REDACTED}"]'),
        (
            f'{curl_h} "Authorization: Bearer {sec}"',
            f'{curl_h} "Authorization: Bearer {REDACTED}"',
        ),
        (f'{curl_sh} "X-Custom: {sec}" --fail', f'{curl_sh} "{REDACTED}" --fail'),
        (f'{curl_sh}"X-Custom: {sec}" --fail', f'{curl_sh}"{REDACTED}" --fail'),
        (f"{curl_sh} X-Custom: {sec} --fail", f"{curl_sh} {REDACTED} --fail"),
        (f"{curl_sh}X-Api-Key:{sec} --fail", f"{curl_sh}{REDACTED} --fail"),
        (f"{curl_sslh}X-Api-Key:{sec}", f"{curl_sslh}{REDACTED}"),
        (f'["curl", "-sH", "X-Custom: {sec}"]', f'["curl", "-sH", "{REDACTED}"]'),
        (
            f'{curl_sh} "Authorization: Bearer {sec}"',
            f'{curl_sh} "Authorization: Bearer {REDACTED}"',
        ),
        # curl -u / --user / clustered -su / -sSLu
        (
            f"{curl_u} alice:{pw} https://example.invalid",
            f"{curl_u} alice:{REDACTED} https://example.invalid",
        ),
        (
            f"{curl_u}alice:{pw} https://example.invalid",
            f"{curl_u}alice:{REDACTED} https://example.invalid",
        ),
        (
            f'{curl_u}"alice:{pw}" https://example.invalid',
            f'{curl_u}"alice:{REDACTED}" https://example.invalid',
        ),
        (
            f"{curl_su} alice:{pw} https://example.invalid",
            f"{curl_su} alice:{REDACTED} https://example.invalid",
        ),
        (
            f"{curl_su}alice:{pw} https://example.invalid",
            f"{curl_su}alice:{REDACTED} https://example.invalid",
        ),
        (
            f'{curl_su}"alice:{pw}" https://example.invalid',
            f'{curl_su}"alice:{REDACTED}" https://example.invalid',
        ),
        (
            f"{curl_sslu} alice:{pw} https://example.invalid",
            f"{curl_sslu} alice:{REDACTED} https://example.invalid",
        ),
        (f'["curl", "-su", "alice:{pw}"]', f'["curl", "-su", "alice:{REDACTED}"]'),
        (
            f"{curl_user}=alice:{pw} https://example.invalid",
            f"{curl_user}=alice:{REDACTED} https://example.invalid",
        ),
        # False-positive guards
        (f'curl -h "X-Custom: {sec}"', f'curl -h "X-Custom: {sec}"'),
        ("grep -H pattern file", "grep -H pattern file"),
        ("df -H /tmp", "df -H /tmp"),
        ("ls -sH /tmp", "ls -sH /tmp"),
        ("grep -H http://example.invalid", "grep -H http://example.invalid"),
        ("sudo -u root id", "sudo -u root id"),
        ("sudo -uroot id", "sudo -uroot id"),
        ("sort -su file", "sort -su file"),
        ("cli --token --verbose", "cli --token --verbose"),
        ("cli --header --verbose", "cli --header --verbose"),
        ('echo "--token" is a flag', 'echo "--token" is a flag'),
        ('echo "-H" is a flag', 'echo "-H" is a flag'),
        ('echo "-u" is a:b', 'echo "-u" is a:b'),
        ("err --token', plain", "err --token', plain"),
        (
            f"err --token', plain --secret {sec}",
            f"err --token', plain --secret {REDACTED}",
        ),
    ]
    for raw, expected in cases:
        p1 = sanitize_diagnostic(raw)
        p2 = sanitize_diagnostic(p1)
        assert p1 == expected, raw
        assert p1 == p2, raw

    # Multiline unquoted header flags stay idempotent in single_line=True.
    for raw in (
        f"{curl_h} X-Custom: {sec}\nstatus=ok",
        f"{curl_h}X-Api-Key:{sec}\nstatus=ok",
        f"cli --header=X-Custom: {sec}\nstatus=ok",
        f"{curl_h} Authorization: Bearer {sec}\nstatus=ok",
    ):
        p1 = sanitize_diagnostic(raw, single_line=True)
        p2 = sanitize_diagnostic(p1, single_line=True)
        p3 = sanitize_diagnostic(p2, single_line=True)
        assert sec not in p1
        assert "status=ok" in p1
        assert p1 == p2 == p3


def test_multiline_quoted_secrets_and_unclosed_quotes() -> None:
    p1, p2 = _join("aaaa", "1111"), _join("bbbb", "1111")
    for sep in ("\n", "\r", "\r\n", "\u2028", "\u2029"):
        raw = _join("password", '="', p1, sep, p2, '"')
        assert sanitize_diagnostic(raw, single_line=False) == _join(
            "password", '="', REDACTED, '"'
        )
        assert sanitize_diagnostic(raw, single_line=True) == _join(
            "password", '="', REDACTED, '"'
        )
    assert sanitize_diagnostic(
        _join("secret", "='", p1, "\n", p2, "'"), single_line=False
    ) == _join("secret", "='", REDACTED, "'")
    assert (
        sanitize_diagnostic(f'cmd --token "{p1}\u2028{p2}" --ok')
        == f'cmd --token "{REDACTED}" --ok'
    )
    assert (
        sanitize_diagnostic(f'Authorization: "Bearer {p1}\n{p2}"')
        == f'Authorization: "Bearer {REDACTED}"'
    )
    assert (
        sanitize_diagnostic(f'"Authorization: Bearer {p1}\n{p2}"')
        == f'"Authorization: Bearer {REDACTED}"'
    )
    assert sanitize_diagnostic(
        _join('{"msg": "{\\"token\\": \\"', p1, "\n", p2, '\\"}"}')
    ) == (f'{{"msg": "{{\\"token\\": \\"{REDACTED}\\"}}"}}')
    assert sanitize_diagnostic(_join("password", '="', p1, "\\\n", p2, '"')) == _join(
        "password", '="', REDACTED, '"'
    )
    assert sanitize_diagnostic(
        _join("password", '="', p1, "\nnext line"), single_line=False
    ) == _join("password", '="', REDACTED, '"\nnext line')
    assert sanitize_diagnostic(
        _join("password", '="', p1, "\n", p2, '"\nnext'), single_line=False
    ) == _join("password", '="', REDACTED, '"\nnext')

    # Unclosed quote at EOF with escaped quote stays idempotent.
    raw_eof = _join("password", '="', p1, '\\"')
    e1 = sanitize_diagnostic(raw_eof, single_line=True)
    assert e1 == _join("password", '="', REDACTED, '"')
    assert sanitize_diagnostic(e1, single_line=True) == e1


def test_kv_json_ovh_keys_placeholders_and_standalone_auth() -> None:
    val = _join("aaaa", "1111")
    keys = (
        "password",
        "passwd",
        "passphrase",
        "pwd",
        "secret",
        "token",
        "api_key",
        "api-key",
        "apikey",
        "access_key",
        "accessKey",
        "secret_key",
        "client_secret",
        "clientSecret",
        "dbPassword",
        "private_key",
        "privateKey",
        "auth_token",
        "authToken",
        "refresh_token",
        "refreshToken",
        "session_id",
        "session_token",
        "sessionToken",
        "cookie",
        "credential",
        "credentials",
        "signing_key",
        "signingKey",
        "webhook_secret",
        "webhookSecret",
        "webhook_url",
        "consumer_key",
        "consumerKey",
        "ovh_app_key",
        "ovh_application_key",
        "ovh_application_secret",
        "ovh_consumer",
        "ovh_consumer_key",
        "ovh_application",
        "ovh_signature",
        "bearer",
        "x-api-key",
    )
    for key in keys:
        out_eq = sanitize_diagnostic(_join(key, "=", val))
        assert out_eq == f"{key}={REDACTED}"
        assert sanitize_diagnostic(out_eq) == out_eq

        out_json = sanitize_diagnostic(f'{{"{key.upper()}": "{val}", "ok": 1}}')
        assert out_json == f'{{"{key.upper()}": "{REDACTED}", "ok": 1}}'
        assert sanitize_diagnostic(out_json) == out_json

    # Nested escaped JSON with inner quotes and backslashes.
    for inner_val in (
        _join("aaaa", "1111", "\\"),
        _join("aaaa", '\\"', "1111"),
        _join("aaaa", "\\\\"),
    ):
        raw = json.dumps({"inner": json.dumps({"api_key": inner_val, "ok": 1})})
        expected = json.dumps({"inner": json.dumps({"api_key": REDACTED, "ok": 1})})
        assert sanitize_diagnostic(raw) == expected
        assert sanitize_diagnostic(expected) == expected

    # Placeholders preserved.
    for sample in (
        _join("password", "=", REDACTED),
        _join("token", "=", "<redacted>"),
        _join("secret", "=", "***"),
        _join("api_key", "=", "none"),
        _join("api_key", "=", "null"),
        _join("token", '="true"'),
        _join("passwd", "=", "false"),
        _join("secret", '=""'),
        _join("secret", "=''"),
        _join("api_key", "=${API_KEY}"),
        _join("api_key", '="${API_KEY}"'),
        '{"api_key": "${API_KEY}"}',
    ):
        assert sanitize_diagnostic(sample) == sample

    # Multi-segment unquoted values fail closed.
    for raw in (
        _join("api_key", "=${API_KEY:-", val, "}"),
        _join("api_key", "=${API_KEY}", val),
        _join("token", "=", REDACTED, val),
        _join("token", "=[abc]", val),
        _join("token", "=[a,", val, "]"),
        _join("token", '=ab"', val),
        _join("token", "=ab'", val),
    ):
        out = sanitize_diagnostic(raw)
        assert val not in out
        assert sanitize_diagnostic(out) == out

    # Escaped horizontal whitespace and adjacent shell-quoted fragments (KV & CLI).
    escaped_ws_cases = [
        (_join("password", "=", r"aaaa\ bbbb"), _join("password", "=", REDACTED)),
        (
            _join("password", "=", r"aaaa\ bbbb cccc"),
            _join("password", "=", REDACTED, " cccc"),
        ),
        (
            _join("password", "=", r"aaaa\\ bbbb"),
            _join("password", "=", REDACTED, " bbbb"),
        ),
        (_join("password", "=", r"aaaa\\\ bbbb"), _join("password", "=", REDACTED)),
        (_join("password", "=", "aaaa\\\tbbbb"), _join("password", "=", REDACTED)),
        (_join("password", "=", "aaaa\\\u00a0bbbb"), _join("password", "=", REDACTED)),
        (
            _join("password", "=", "'aaaa1111''bbbb1111'"),
            _join("password", "=", REDACTED),
        ),
        (
            _join("password", "=", "'aaaa1111'bbbb1111"),
            _join("password", "=", REDACTED),
        ),
        (
            _join("password", "=", "aaaa1111'bbbb 2222' --ok"),
            _join("password", "=", REDACTED, " --ok"),
        ),
        (
            _join("--password", " ", r"aaaa\ bbbb"),
            _join("--password", " ", REDACTED),
        ),
        (
            _join("--password", " ", r"aaaa\ bbbb --ok"),
            _join("--password", " ", REDACTED, " --ok"),
        ),
        (
            _join("--password", " ", r"aaaa\\ bbbb"),
            _join("--password", " ", REDACTED, " bbbb"),
        ),
        (
            _join("cmd --token ", r"aaaa1111\ bbbb1111"),
            f"cmd --token {REDACTED}",
        ),
        (
            _join("cmd --token ", "'aaaa1111''bbbb1111'"),
            f"cmd --token {REDACTED}",
        ),
        (
            _join("cmd --token ", '"aaaa1111""bbbb1111" --ok'),
            f"cmd --token {REDACTED} --ok",
        ),
        (
            _join("cmd --token ", "'aaaa1111'\"bbbb1111\""),
            f"cmd --token {REDACTED}",
        ),
        (
            _join("cmd --token ", "'aaaa1111'bbbb1111 --ok"),
            f"cmd --token {REDACTED} --ok",
        ),
        (
            _join("cmd --token ", "aaaa1111'bbbb1111' --ok"),
            f"cmd --token {REDACTED} --ok",
        ),
        (
            _join("cmd --token ", r"'aaaa1111'\ 'bbbb1111' --ok"),
            f"cmd --token {REDACTED} --ok",
        ),
        (
            _join('{"cmd": "tool --token ', "'aaaa1111'", '"}'),
            f'{{"cmd": "tool --token \'{REDACTED}\'"}}',
        ),
        (
            _join("cmd --token ", "'aaaa1111' 'bbbb1111'"),
            f"cmd --token '{REDACTED}' 'bbbb1111'",
        ),
        (
            _join("curl ", "-u", " alice:'bbbb1111''cccc2222' https://example.invalid"),
            _join("curl ", "-u", f" alice:{REDACTED} https://example.invalid"),
        ),
        (
            _join("curl ", "-u", " 'alice:''bbbb1111' https://example.invalid"),
            _join("curl ", "-u", f" alice:{REDACTED} https://example.invalid"),
        ),
    ]
    for raw, expected in escaped_ws_cases:
        out = sanitize_diagnostic(raw)
        assert out == expected, raw
        assert sanitize_diagnostic(out) == out
    assert sanitize_diagnostic(
        _join("password", "=", "aaaa\\\nnext"), single_line=False
    ) == _join("password", "=", REDACTED, "\nnext")

    # Standalone Bearer / Basic with Unicode hws, Base64 cred detection, and prose preservation.
    b64 = _join("YWFh", "YTExMTE=")
    alpha_b64_lower = _join("cj", "py")
    alpha_b64_title = _join("Zz", "pn")
    alpha_b64_unpadded = _join("cjpy", "cg")
    assert sanitize_diagnostic(f"Bearer {val}") == f"Bearer {REDACTED}"
    assert sanitize_diagnostic(f"Bearer\u00a0{val}") == f"Bearer {REDACTED}"
    assert sanitize_diagnostic(f"Bearer token {val}") == f"Bearer token {REDACTED}"
    assert sanitize_diagnostic(f'Bearer "{val}"') == f'Bearer "{REDACTED}"'
    assert sanitize_diagnostic(f"Basic\u00a0{b64}") == f"Basic {REDACTED}"
    for tok in (alpha_b64_lower, alpha_b64_title, alpha_b64_unpadded):
        red = sanitize_diagnostic(f"Basic {tok}")
        assert red == f"Basic {REDACTED}", tok
        assert sanitize_diagnostic(red) == red
    assert sanitize_diagnostic("Basic auth failed") == "Basic auth failed"
    assert sanitize_diagnostic("Basic setup") == "Basic setup"
    assert sanitize_diagnostic("Basic Only") == "Basic Only"
    assert sanitize_diagnostic("Basic none") == "Basic none"
    assert (
        sanitize_diagnostic("Basic authentication required")
        == "Basic authentication required"
    )
    assert sanitize_diagnostic("Basic HTTP error") == "Basic HTTP error"
    assert sanitize_diagnostic("Bearer auth required") == "Bearer auth required"
    assert (
        sanitize_diagnostic("Bearer authentication required")
        == "Bearer authentication required"
    )
    assert sanitize_diagnostic("Bearer token expired.") == "Bearer token expired."
    assert sanitize_diagnostic(f"Bearer {REDACTED}") == f"Bearer {REDACTED}"
    assert sanitize_diagnostic("Bearer ${API_KEY}") == "Bearer ${API_KEY}"
    assert sanitize_diagnostic(f"Bearer {REDACTED}{val}") == f"Bearer {REDACTED}"


def test_truncation_utf8_and_redacted_atomicity() -> None:
    assert sanitize_diagnostic("abcdefghij", max_len=10) == "abcdefghij"
    assert sanitize_diagnostic("abcdefghijk", max_len=10) == "abcdefg..."
    assert sanitize_diagnostic("abcdef", max_len=3) == "..."
    assert sanitize_diagnostic("abcdef", max_len=2) == "ab"
    assert sanitize_diagnostic(f"tok={REDACTED} end", max_len=12) == "tok=..."
    assert (
        sanitize_diagnostic(f"tok={REDACTED} end", max_len=17) == f"tok={REDACTED}..."
    )
    assert sanitize_diagnostic(f"{REDACTED}x", max_len=5) == "..."
    assert sanitize_diagnostic(REDACTED, max_len=2) == ""

    assert (
        sanitize_diagnostic("caf\u00e9\u00e9\u00e9", max_len=None, max_bytes=8)
        == "caf\u00e9..."
    )
    assert (
        sanitize_diagnostic("caf\u00e9\u00e9\u00e9", max_len=None, max_bytes=7)
        == "caf..."
    )
    assert (
        sanitize_diagnostic(f"h\u00e9llo {REDACTED} world", max_len=None, max_bytes=14)
        == "h\u00e9llo ..."
    )
    assert (
        sanitize_diagnostic("\U0001f600\U0001f600\U0001f600", max_len=None, max_bytes=3)
        == "..."
    )
    assert (
        sanitize_diagnostic("\U0001f600\U0001f600\U0001f600", max_len=None, max_bytes=2)
        == ""
    )
    both = sanitize_diagnostic("\u00e9" * 10, max_len=10, max_bytes=10)
    assert len(both.encode("utf-8")) <= 10
    assert both.endswith("...")

    # Truncated [REDACTED]... output is idempotent while arbitrary suffixes still redact.
    trunc_kv = sanitize_diagnostic(
        _join("token", "=", "aaaa1111", " trailing"), max_len=19
    )
    assert trunc_kv == f"token={REDACTED}..."
    assert sanitize_diagnostic(trunc_kv, max_len=19) == trunc_kv
    assert sanitize_diagnostic(trunc_kv) == trunc_kv
    assert (
        sanitize_diagnostic(_join("token", "=", REDACTED, "...aaaa1111"))
        == f"token={REDACTED}"
    )


def _measure_process_time(fn_input: str, *, reps: int = 5) -> float:
    best = float("inf")
    for _ in range(reps):
        t0 = time.process_time()
        sanitize_diagnostic(fn_input, max_len=None)
        best = min(best, time.process_time() - t0)
    return best


def test_linear_time_adversarial_inputs() -> None:
    unclosed_pem = _join("-----BEGIN ", "RSA PRIVATE KEY-----")
    ppk_inline = _join("Private-", "Lines: 1 a ", "Private-", "MAC: b ")
    ppk_hash = _join("Private-", "Hash: aaaa ")

    builders = [
        ("unclosed_pem", lambda n: unclosed_pem * n, 150),
        (
            "distinct_unclosed_pem",
            lambda n: "".join(
                _join("-----BEGIN ", f"K{i} PRIVATE KEY-----") for i in range(n)
            ),
            200,
        ),
        ("begin_prefix", lambda n: "-----BEGIN " * n, 200),
        ("ppk_inline_mac", lambda n: ppk_inline * n, 200),
        ("ppk_hash_sp", lambda n: ppk_hash * n, 200),
        (
            "ppk_lines",
            lambda n: _join("Private-", "Lines: 99999\n") + ("aaaa\n" * n),
            200,
        ),
        ("url_scheme", lambda n: "a://" * n, 200),
        ("url_at_chain", lambda n: "https://" + "a@" * n + "example.invalid/", 200),
        (
            "url_soft_stop_chain",
            lambda n: "https://a:b" + ",)" * n + "example.invalid/",
            200,
        ),
        ("multiline_unclosed_quote", lambda n: _join("password", '="x\n') * n, 200),
        ("esc_dcs", lambda n: "\x1bP" * n, 200),
        ("esc_osc", lambda n: "\x1b]" * n, 200),
        ("c1_osc", lambda n: "\x9d" * n, 200),
        ("c1_dcs", lambda n: "\x90" * n, 200),
        ("sk_prefix", lambda n: "sk-" * n, 200),
        ("jwt_prefix", lambda n: "eyJ_" * n, 500),
        ("jwt_dot_chain", lambda n: ".eyJ_" * n, 500),
        ("kv_prefix", lambda n: "a" * n + _join("_pass", "word=x"), 500),
        ("escaped_hws", lambda n: _join("pass", "word=") + r"\ a" * n, 200),
        ("shell_quote_chain", lambda n: "--token " + "'a'" * n, 200),
    ]
    for name, build, base_n in builders:
        t1 = _measure_process_time(build(base_n))
        t4 = _measure_process_time(build(base_n * 4))
        t16 = _measure_process_time(build(base_n * 16))
        assert t4 <= max(t1 * 12.0, 0.015), (
            f"{name} 4N ratio too high: N={t1:.5f}s 4N={t4:.5f}s"
        )
        assert t16 <= max(t1 * 48.0, 0.03), (
            f"{name} 16N ratio too high: N={t1:.5f}s 16N={t16:.5f}s"
        )
