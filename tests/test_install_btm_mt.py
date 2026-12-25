"""Tests for skills/bottom-config/scripts/install_btm_mt.py."""

from __future__ import annotations

import errno
import importlib.util
import io
import os
import stat
import subprocess
import sys
import tarfile
import time
from pathlib import Path
from typing import Any
from unittest import mock

import pytest

SCRIPT_PATH = (
    Path(__file__).resolve().parent.parent
    / "skills"
    / "bottom-config"
    / "scripts"
    / "install_btm_mt.py"
)


def _load_module() -> Any:
    spec = importlib.util.spec_from_file_location("install_btm_mt", SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules["install_btm_mt"] = mod
    spec.loader.exec_module(mod)
    return mod


MOD = _load_module()


def _j(*parts: str) -> str:
    """Assemble synthetic test strings across multiple arguments."""
    return "".join(parts)


def _make_tar_gz(path: Path, members: list[tuple[str, bytes, int]]) -> None:
    """Create a .tar.gz with (name, payload, tar_type) tuples."""
    with tarfile.open(str(path), "w:gz") as tar:
        for name, data, kind in members:
            info = tarfile.TarInfo(name=name)
            info.type = kind
            if kind == tarfile.REGTYPE:
                info.size = len(data)
                info.mode = 0o755
                tar.addfile(info, io.BytesIO(data))
            elif kind in (tarfile.SYMTYPE, tarfile.LNKTYPE):
                info.linkname = data.decode("utf-8")
                tar.addfile(info)
            else:
                tar.addfile(info)


class _SubStr(str):
    pass


class _SubInt(int):
    pass


# --- Validation tests ---


def test_exact_type_validators() -> None:
    assert MOD._require_exact_str("hello", "x") == "hello"
    for bad in (_SubStr("hello"), b"hello", 123, None, ""):
        with pytest.raises(ValueError):
            MOD._require_exact_str(bad, "x")
    for bad_ch in ("\x00", "\x1b[31m", "\x07", "\x7f", "\x9b31m", "\u200b", "\u202e", "\ufeff", "\ud800", "\u2028", "\u2029"):
        with pytest.raises(ValueError):
            MOD._require_exact_str("ok" + bad_ch + "val", "x")

    assert MOD._require_exact_int(42, "n", minimum=1, maximum=100) == 42
    for bad_i in (True, False, _SubInt(5), 5.0, "5", 0, 101):
        with pytest.raises(ValueError):
            MOD._require_exact_int(bad_i, "n", minimum=1, maximum=100)

    assert MOD._require_exact_timeout(10) == 10.0
    assert MOD._require_exact_timeout(0.5) == 0.5
    for bad_t in (True, False, 0, -1, float("nan"), float("inf"), float("-inf"), 601, "10"):
        with pytest.raises(ValueError):
            MOD._require_exact_timeout(bad_t)


def test_validate_home_and_dest(tmp_path: Path) -> None:
    valid_home = str(tmp_path / "user")
    assert MOD._validate_home(valid_home) == Path(valid_home)
    for bad_home in (
        "",
        "relative/dir",
        str(tmp_path / ".." / "evil"),
        "/a/../b",
        valid_home + "\x00",
        valid_home + "\x1b[31m",
        valid_home + "\u200b",
        valid_home + "\u2028",
        valid_home + "\ud800",
        _SubStr(valid_home),
        Path(valid_home),
    ):
        with pytest.raises(ValueError):
            MOD._validate_home(bad_home)

    dest = tmp_path / "bin" / "btm-mt"
    assert MOD._validate_dest(str(dest)) == dest
    for bad_dest in (
        "",
        str(tmp_path) + "/",
        str(tmp_path / ".." / "btm-mt"),
        str(tmp_path) + "/.",
        str(tmp_path / "a" / ("x" * 201)),
        str(dest) + "\x00",
        str(dest) + "\x1b[31m",
        str(dest) + "\u202e",
        _SubStr(str(dest)),
    ):
        with pytest.raises(ValueError):
            MOD._validate_dest(bad_dest)


def test_validate_sha_run_id_and_constants(monkeypatch: pytest.MonkeyPatch) -> None:
    good_sha = "a" * 40
    assert MOD._validate_sha(good_sha) == good_sha
    for bad_sha in ("a" * 39, "a" * 41, "A" * 40, "g" * 40, "-" + "a" * 39, good_sha + "\n"):
        with pytest.raises(ValueError):
            MOD._validate_sha(bad_sha)

    assert MOD._validate_run_id(123456) == "123456"
    for bad_id in (True, False, 0, -5, 10**20, "123456", 123.0, _SubInt(7)):
        with pytest.raises(ValueError):
            MOD._validate_run_id(bad_id)

    MOD._validate_constants()
    monkeypatch.setattr(MOD, "REPO", "../evil")
    with pytest.raises(ValueError):
        MOD._validate_constants()


# --- Strict JSON pre-parse gate tests ---


def test_strict_json_valid_and_escaped_backslash() -> None:
    data = MOD._strict_json_loads('[{"databaseId": 98765, "note": "\\\\uD800", "emoji": "\\uD83D\\uDE00"}]')
    assert data[0]["databaseId"] == 98765
    assert data[0]["note"] == "\\uD800"
    assert len(data[0]["emoji"]) == 1


@pytest.mark.parametrize(
    "payload",
    [
        "",
        "   ",
        "{",
        "[1, 2",
        '{"a": 1, "a": 2}',
        '{"a": 1, "\\u0061": 2}',
        "NaN",
        "Infinity",
        "-Infinity",
        "[1e999]",
        "[-1e999]",
        '["\\uD800"]',
        '["\\uDC00"]',
        '["\\uD800\\u0041"]',
        '["\\uD800\\uD800"]',
        '{"\\uD800": 1}',
        '["\x01"]',
        "[" + "1" * 100 + "]",
        '{"a": 1} trailing',
    ],
)
def test_strict_json_rejects_malformed_and_hazards(payload: str) -> None:
    with pytest.raises(ValueError):
        MOD._strict_json_loads(payload)


def test_strict_json_raw_lone_surrogate_and_limits() -> None:
    with pytest.raises(ValueError):
        MOD._strict_json_loads('["\ud800"]')
    with pytest.raises(ValueError):
        MOD._strict_json_loads("[" * (MOD.MAX_JSON_DEPTH + 1) + "]" * (MOD.MAX_JSON_DEPTH + 1))
    with pytest.raises(ValueError):
        MOD._strict_json_loads("[" + ",".join(["1"] * (MOD.MAX_JSON_NODES + 1)) + "]")
    with pytest.raises(ValueError):
        MOD._strict_json_loads('"' + "a" * (MOD.MAX_JSON_BYTES + 1) + '"')


# --- Safe I/O tests ---


def test_safe_regular_file_io_and_atomic_write(tmp_path: Path) -> None:
    target = tmp_path / "data.txt"
    MOD._atomic_write_bytes(target, b"hello utf8")
    assert stat.S_IMODE(os.lstat(target).st_mode) == 0o600
    assert MOD._read_regular_file_text(target, max_bytes=1024) == "hello utf8"

    # Reject oversized file.
    with pytest.raises(ValueError):
        MOD._read_regular_file_bytes(target, max_bytes=5)

    # Reject invalid UTF-8.
    bad_utf8 = tmp_path / "bad.bin"
    MOD._atomic_write_bytes(bad_utf8, b"\xff\xfe")
    with pytest.raises(UnicodeDecodeError):
        MOD._read_regular_file_text(bad_utf8, max_bytes=1024)

    # Reject symlink read and symlink write target.
    link = tmp_path / "link.txt"
    link.symlink_to(target)
    with pytest.raises(OSError):
        MOD._read_regular_file_bytes(link, max_bytes=1024)
    with pytest.raises(ValueError):
        MOD._atomic_write_bytes(link, b"nope")

    # Reject directory target.
    subdir = tmp_path / "subdir"
    subdir.mkdir()
    with pytest.raises(ValueError):
        MOD._atomic_write_bytes(subdir, b"nope")
    with pytest.raises(ValueError):
        MOD._read_regular_file_bytes(subdir, max_bytes=1024)

    # Reject FIFO without blocking.
    fifo = tmp_path / "pipe.fifo"
    os.mkfifo(fifo)
    start = time.monotonic()
    with pytest.raises(ValueError):
        MOD._read_regular_file_bytes(fifo, max_bytes=1024)
    assert time.monotonic() - start < 1.0
    with pytest.raises(ValueError):
        MOD._atomic_write_bytes(fifo, b"nope")


def test_fsync_dir_errno_handling(tmp_path: Path) -> None:
    ignored = [errno.EINVAL, errno.EROFS, errno.EBADF]
    for name in ("ENOTSUP", "EOPNOTSUPP"):
        val = getattr(errno, name, None)
        if val is not None and val not in ignored:
            ignored.append(val)
    for code in ignored:
        with mock.patch.object(MOD.os, "fsync", side_effect=OSError(code, "ignored")):
            MOD._fsync_dir(tmp_path)
    for fatal in (errno.EIO, errno.ENOSPC):
        with mock.patch.object(MOD.os, "fsync", side_effect=OSError(fatal, "fatal")):
            with pytest.raises(OSError) as exc_info:
                MOD._fsync_dir(tmp_path)
            assert exc_info.value.errno == fatal


def test_extract_btm_binary_guards(tmp_path: Path) -> None:
    good_tar = tmp_path / "good.tar.gz"
    _make_tar_gz(good_tar, [("btm", b"#!/bin/sh\necho btm 0.12.3\n", tarfile.REGTYPE)])
    out_bin = tmp_path / "btm"
    ident = MOD._extract_btm_binary(good_tar, out_bin)
    assert ident[2] > 0
    assert stat.S_IMODE(os.lstat(out_bin).st_mode) == 0o755

    # Reject symlink archive.
    link_tar = tmp_path / "link.tar.gz"
    link_tar.symlink_to(good_tar)
    with pytest.raises(OSError):
        MOD._extract_btm_binary(link_tar, tmp_path / "out1")

    # Reject missing btm member.
    miss_tar = tmp_path / "miss.tar.gz"
    _make_tar_gz(miss_tar, [("other", b"abc", tarfile.REGTYPE)])
    with pytest.raises(ValueError):
        MOD._extract_btm_binary(miss_tar, tmp_path / "out2")

    # Reject duplicate btm member.
    dup_tar = tmp_path / "dup.tar.gz"
    _make_tar_gz(dup_tar, [("btm", b"a", tarfile.REGTYPE), ("btm", b"b", tarfile.REGTYPE)])
    with pytest.raises(ValueError):
        MOD._extract_btm_binary(dup_tar, tmp_path / "out3")

    # Reject symlink btm member.
    sym_tar = tmp_path / "sym.tar.gz"
    _make_tar_gz(sym_tar, [("btm", b"/bin/sh", tarfile.SYMTYPE)])
    with pytest.raises(ValueError):
        MOD._extract_btm_binary(sym_tar, tmp_path / "out4")

    # Reject traversal path member.
    trav_tar = tmp_path / "trav.tar.gz"
    _make_tar_gz(trav_tar, [("../evil", b"x", tarfile.REGTYPE), ("btm", b"a", tarfile.REGTYPE)])
    with pytest.raises(ValueError):
        MOD._extract_btm_binary(trav_tar, tmp_path / "out5")

    # Reject too many members.
    many_tar = tmp_path / "many.tar.gz"
    _make_tar_gz(many_tar, [(f"f{i}", b"x", tarfile.REGTYPE) for i in range(MOD.MAX_TAR_MEMBERS + 1)])
    with pytest.raises(ValueError):
        MOD._extract_btm_binary(many_tar, tmp_path / "out6")


def test_install_binary_detects_toctou_swap(tmp_path: Path) -> None:
    bin_path = tmp_path / "btm"
    dest_path = tmp_path / "dest"
    MOD._atomic_write_bytes(bin_path, b"first-version", mode=0o755)
    st = os.lstat(bin_path)
    MOD._atomic_write_bytes(bin_path, b"second-version", mode=0o755)
    with pytest.raises(ValueError):
        MOD._install_binary_atomic(bin_path, dest_path, (st.st_dev, st.st_ino, st.st_size))
    assert not dest_path.exists()


# --- Subprocess tests ---


def test_env_allowlist_separation(tmp_path: Path) -> None:
    gh_tok_val = _j("val", "_", "for", "_", "gh", "_", "env", "_", "test")
    raw_env = {
        "HOME": str(tmp_path),
        "PATH": "/usr/bin:/bin",
        "GH_TOKEN": gh_tok_val,
        "GITHUB_TOKEN": gh_tok_val,
        "LD_PRELOAD": "/tmp/evil.so",
        "PYTHONPATH": "/tmp/evil",
        "CUSTOM_UNLISTED": "should_drop",
    }
    gh_env = MOD._build_clean_env("gh", raw_env)
    assert gh_env["GH_TOKEN"] == gh_tok_val
    assert gh_env["GH_PROMPT_DISABLED"] == "1"
    assert gh_env["GH_NO_UPDATE_NOTIFIER"] == "1"
    assert "LD_PRELOAD" not in gh_env
    assert "PYTHONPATH" not in gh_env
    assert "CUSTOM_UNLISTED" not in gh_env

    bin_env = MOD._build_clean_env(str(tmp_path / "btm"), raw_env)
    assert "GH_TOKEN" not in bin_env
    assert "GITHUB_TOKEN" not in bin_env
    assert "LD_PRELOAD" not in bin_env
    assert bin_env["HOME"] == str(tmp_path)


def test_kill_process_group_pid_guards() -> None:
    with mock.patch.object(MOD.os, "killpg") as mock_killpg:
        for bad_pid in (None, True, False, 0, 1, -1, -42, "123", _SubInt(500)):
            fake = mock.Mock()
            fake.pid = bad_pid
            MOD._kill_process_group(fake)
        mock_killpg.assert_not_called()

        good = mock.Mock()
        good.pid = 4321
        good.poll.return_value = 0
        MOD._kill_process_group(good)
        mock_killpg.assert_called_once_with(4321, MOD.signal.SIGTERM)


def test_run_subprocess_streaming_bounds_timeout_and_sanitization(tmp_path: Path) -> None:
    out = MOD.run(sys.executable, "-c", "print('ok')", env={"HOME": str(tmp_path), "PATH": os.environ.get("PATH", "/usr/bin:/bin")})
    assert out.strip() == "ok"

    # Reject shell=True and unknown kwargs.
    with pytest.raises(ValueError):
        MOD.run(sys.executable, "-c", "pass", shell=True)
    with pytest.raises(TypeError):
        MOD.run(sys.executable, "-c", "pass", preexec_fn=lambda: None)

    # Nonzero exit sanitizes secrets in stderr.
    secret = _j("gh", "p_", "A1b2C3d4E5f6G7h8I9j0K1l2")
    with pytest.raises(SystemExit) as exc_info:
        MOD.run(
            sys.executable,
            "-c",
            "import sys; sys.stderr.write(sys.argv[1]); sys.exit(1)",
            secret,
            env={"HOME": str(tmp_path), "PATH": os.environ.get("PATH", "/usr/bin:/bin")},
        )
    msg = str(exc_info.value)
    assert secret not in msg
    assert "[REDACTED]" in msg

    # Output cap kills child and raises ValueError.
    with pytest.raises(ValueError):
        MOD.run(
            sys.executable,
            "-c",
            "import sys; sys.stdout.write('x' * 50000)",
            max_output_bytes=1024,
            env={"HOME": str(tmp_path), "PATH": os.environ.get("PATH", "/usr/bin:/bin")},
        )

    # Invalid UTF-8 stdout fails closed.
    with pytest.raises(SystemExit):
        MOD.run(
            sys.executable,
            "-c",
            "import sys; sys.stdout.buffer.write(b'\\xff\\xfe')",
            env={"HOME": str(tmp_path), "PATH": os.environ.get("PATH", "/usr/bin:/bin")},
        )

    # Monotonic timeout triggers TimeoutExpired.
    with pytest.raises(subprocess.TimeoutExpired):
        MOD.run(
            sys.executable,
            "-c",
            "import time; time.sleep(10)",
            timeout=0.3,
            env={"HOME": str(tmp_path), "PATH": os.environ.get("PATH", "/usr/bin:/bin")},
        )

    # Bounded stdin input works cleanly.
    echoed = MOD.run(
        sys.executable,
        "-c",
        "import sys; sys.stdout.write(sys.stdin.read())",
        input="ping-pong",
        env={"HOME": str(tmp_path), "PATH": os.environ.get("PATH", "/usr/bin:/bin")},
    )
    assert echoed == "ping-pong"


# --- Diagnostic sanitizer tests (all 77 core + 30 extra classes, idem, pres, O(N)) ---


def _build_sanitizer_cases() -> list[tuple[str, str, list[str]]]:
    """Return (case_name, sample_input, secrets_that_must_disappear)."""
    tok_a = _j("Ab9", "Xy2", "Mn7", "Pq4", "Rs8")
    tok_b = _j("Zz1", "Ww2", "Vv3", "Uu4", "Tt5")
    ghp_tok = _j("gh", "p_", "1234", "abcd", "5678", "efgh", "9012")
    ghpat_tok = _j("github", "_pat_", "11AA", "22BB", "33CC", "44DD", "55EE")
    sk_proj_tok = _j("sk", "-proj-", "AbCd", "EfGh", "IjKl", "MnOp")
    sk_ant_tok = _j("sk", "-ant-", "api03-", "AbCd", "EfGh", "IjKl")
    sk_live_tok = _j("sk", "_live_", "99ZZ", "88YY", "77XX", "66WW")
    xai_tok = _j("xai", "-", "1111", "2222", "3333", "4444")
    glpat_tok = _j("gl", "pat-", "AbCd", "EfGh", "IjKl", "9999")
    ya29_tok = _j("ya", "29.", "a0_B1", "c2-D3", "e4.F5", "g6H7")
    hf_tok = _j("hf", "_", "AbCd", "EfGh", "IjKl", "MnOp")
    npm_tok = _j("npm", "_", "1234", "5678", "9012", "abcd")
    disc_p1 = _j("MTEx", "MTEx", "MTEx", "MTEx", "MTEx", "MTEx")
    disc_p2 = _j("Y2I", "xOT")
    disc_p3 = _j("a1b2c3", "d4e5f6", "g7h8i9", "j0k1l2", "m3n4o5")
    disc_tok = _j(disc_p1, ".", disc_p2, ".", disc_p3)
    xoxb_tok = _j("xox", "b-", "1111", "-2222", "-abcDEF", "12345")
    akia_tok = _j("AK", "IA", "IOSF", "ODNN", "7EXP", "9999")
    asia_tok = _j("AS", "IA", "IOSF", "ODNN", "7EXP", "8888")
    jwt_h = _j("ey", "J", "hbGci", "OiJIUz", "I1NiJ9")
    jwt_p = _j("ey", "J", "zdWIi", "OiIxMj", "M0NTYifQ")
    jwt_s = _j("SflKxw", "RJSMeK", "KF2QT4", "fwpMeJ")
    jwt_tok = _j(jwt_h, ".", jwt_p, ".", jwt_s)
    slk_tail = _j("T0001", "AAA", "/", "B0002", "BBB", "/", "SecRet", "Hook", "999")
    slk_url = _j("https://", "hooks.slack.com", "/services/", slk_tail)
    pem_hdr = _j("-----", "BEGIN ", "RSA ", "PRIVATE ", "KEY", "-----")
    pem_ftr = _j("-----", "END ", "RSA ", "PRIVATE ", "KEY", "-----")
    pem_body = _j("MIIE", "owIB", "AAKC", "AQEA", "SYNTH", "BODY")
    pem_blk = _j(pem_hdr, "\n", pem_body, "\n", pem_ftr)
    pw_val = _j("Sup", "3rS", "ecr", "3t!")
    pw_slash = _j("p1", "/", "p2", "/", "p3")
    sig_hex = _j("9f86d0", "81884c", "7d659a", "2feaa0")
    u_name = _j("usr", "99")
    host = "srv.example.test"

    return [
        # ANSI / C1 / controls
        ("ansi_csi", _j("\x1b[31merr\x1b[0m ", ghp_tok), ["\x1b", ghp_tok]),
        ("ansi_osc", _j("\x1b]0;title\x07msg ", sk_proj_tok), ["\x1b", "\x07", sk_proj_tok]),
        ("ansi_c1", _j("\x9b31m", "Be\u200barer ", tok_a), ["\x9b", "\u200b", tok_a]),
        ("ctrl_bidi", _j("to\u202eken=", tok_a), ["\u202e", tok_a]),
        # PEM
        ("pem_full", pem_blk, [pem_body, "RSA "]),
        ("pem_trunc", _j(pem_hdr, "\n", pem_body), [pem_body]),
        # Auth headers & schemes
        ("hdr_bearer", _j("Authorization: Be", "arer ", tok_a), [tok_a]),
        ("hdr_basic", _j("Authorization: Ba", "sic ", "dXNlcjp", "wYXNz"), ["dXNlcjp"]),
        ("hdr_digest", _j('Authorization: Di', 'gest username="u", response="', sig_hex, '"'), [sig_hex]),
        ("st_hawk", _j('Authorization: Ha', 'wk id="', tok_a, '", ts="1", mac="', sig_hex, '"'), [tok_a, sig_hex]),
        ("st_hawk_bare", _j('Ha', 'wk id="', tok_a, '", ts="1", mac="', sig_hex, '"'), [tok_a, sig_hex]),
        ("hdr_custom", _j("Authorization: My", "Scheme ", tok_a), [tok_a]),
        ("hdr_proxy", _j("Proxy-Authorization: Be", "arer ", tok_a), [tok_a]),
        ("auth_quoted", _j('"Authorization": "Be', 'arer ', tok_a, '"'), [tok_a]),
        ("auth_json_esc", _j('\\"Authorization\\": \\"Be', 'arer ', tok_a, '\\"'), [tok_a]),
        ("hdr_cookie", _j("Cookie: sid=", tok_a, "; other=", tok_b), [tok_a, tok_b]),
        ("hdr_set_cookie", _j("Set-Cookie: sid=", tok_a, "; HttpOnly"), [tok_a]),
        ("hdr_x_api_key", _j("X-API-Key: ", tok_a), [tok_a]),
        ("hdr_x_auth_token", _j("X-Auth-Token: ", tok_a), [tok_a]),
        ("hdr_private_token", _j("private-token: ", tok_a), [tok_a]),
        ("hdr_amz_st", _j("x-amz-security-token: ", tok_a), [tok_a]),
        ("standalone_sigv4", _j("AWS4-HMAC-SHA256 Credential=", akia_tok, "/20261221/r/s/aws4_request, Signature=", sig_hex), [akia_tok, sig_hex]),
        ("sigv4_kv", _j("Credential=", akia_tok, "/20261221/r/s/aws4_request&Signature=", sig_hex), [akia_tok, sig_hex]),
        ("bearer_dquote_tok", _j('Authorization: Be', 'arer "', tok_a, '" ', tok_b), [tok_a, tok_b]),
        ("bearer_dquote_bare", _j('Be', 'arer "', tok_a, '"'), [tok_a]),
        ("bearer_nl_folded", _j("Authorization: Be", "arer\n", tok_a), [tok_a]),
        ("bearer_nl_bare", _j("Be", "arer\n", tok_a), [tok_a]),
        ("obs_fold_auth", _j("Authorization: Be", "arer ", tok_a, "\n ", tok_b, "\n\tzz99"), [tok_a, tok_b, "zz99"]),
        ("obs_fold_cookie", _j("Cookie: a=", tok_a, "\r\n b=", tok_b), [tok_a, tok_b]),
        ("multiline_hdr", _j("X-API-Key: ", tok_a, "\n  ", tok_b, "\nX-Other: ok"), [tok_a, tok_b]),
        ("crlf_hdr", _j("Authorization: Be", "arer ", tok_a, "\r\nX-Clean: keep"), [tok_a]),
        # YAML / JSON KV
        ("yaml_secret", _j("secret: ", tok_a), [tok_a]),
        ("yaml_secret_block", _j("secret: |\n  ", tok_a, "\n  ", tok_b, "\nnext: keep"), [tok_a, tok_b]),
        ("yaml_pw", _j("pass", "word: ", pw_val), [pw_val]),
        ("json_token", _j('{"to', 'ken": "', tok_a, '", "ok": true}'), [tok_a]),
        ("json_apikey", _j('{"api_', 'key": "', tok_a, '"}'), [tok_a]),
        ("json_pw", _j('{"pass', 'word": "', pw_val, '"}'), [pw_val]),
        ("json_esc_kv", _j('{\\"to', 'ken\\": \\"', tok_a, '\\"}'), [tok_a]),
        # Query & encoded query & matrix
        ("q_key", _j("https://", host, "/api?key=", tok_a, "&page=1"), [tok_a]),
        ("q_code", _j("https://", host, "/cb?code=", tok_a, "&state=ok"), [tok_a]),
        ("uri_q_sig", _j("https://", host, "/obj?sig=", sig_hex, "&Expires=1"), [sig_hex]),
        ("uri_q_amz_sig", _j("https://", host, "/obj?X-Amz-Signature=", sig_hex), [sig_hex]),
        ("q_next_pct1", _j("https://", host, "/in?next=%2Fcb%3Fcode%3D", tok_a, "%26ok%3D1"), [tok_a]),
        ("q_next_pct2", _j("https://", host, "/in?next=%252Fcb%253Fcode%253D", tok_a, "%2526ok%253D1"), [tok_a]),
        ("q_next_uri_pct1", _j("https://", host, "/in?next=https%3A%2F%2F", u_name, "%3A", tok_a, "%40evil.test"), [u_name, tok_a]),
        ("q_next_uri_pct2", _j("https://", host, "/in?next=https%253A%252F%252F", u_name, "%253A", tok_a, "%2540evil.test"), [u_name, tok_a]),
        ("bare_q_enc_1", _j("to", "ken%3D", tok_a), [tok_a]),
        ("bare_q_acc_pct", _j("access%5F", "token%3D", tok_a), [tok_a]),
        ("bare_q_acc_pct2", _j("access%255F", "token%253D", tok_a), [tok_a]),
        ("matrix_jsess", _j("https://", host, "/app;jsessionid=", tok_a, ";v=1"), [tok_a]),
        ("matrix_jsess_pct1", _j("%3Bjsessionid%3D", tok_a, "%3Bv%3D1"), [tok_a]),
        ("bare_pct23_uri", _j(u_name, ":", tok_a, "%23tail@", host), [u_name, tok_a, "tail"]),
        ("bare_pct2523_uri", _j(u_name, ":", tok_a, "%2523tail@", host), [u_name, tok_a, "tail"]),
        ("bare_pct23_kv", _j("to", "ken=", tok_a, "%23", tok_b), [tok_a, tok_b]),
        ("bare_pct2523_kv", _j("to", "ken=", tok_a, "%2523", tok_b), [tok_a, tok_b]),
        ("bare_pct23_pfx", _j("x%23to", "ken=", tok_a), [tok_a]),
        ("bare_pct2523_pfx", _j("x%2523to", "ken=", tok_a), [tok_a]),
        # URIs
        ("uri_user_pw", _j("https://", u_name, ":", pw_val, "@", host, "/p"), [u_name, pw_val]),
        ("slash_only_pw", _j("https:///", tok_a, "@", host), [tok_a]),
        ("empty_user_slash_pw", _j("https://:/", tok_a, "@", host), [tok_a]),
        ("slash_in_pw", _j("https://", u_name, ":", pw_slash, "@", host), [u_name, "p1", "p2", "p3"]),
        ("at_slash_bare", _j("https://", u_name, ":", tok_a, "@/path"), [u_name, tok_a]),
        ("bare_u_p_host", _j(u_name, ":", tok_a, "@", host), [u_name, tok_a]),
        ("uri_proto_rel", _j("//", u_name, ":", tok_a, "@", host, "/p"), [u_name, tok_a]),
        ("enc_uri_pct1", _j("https%3A%2F%2F", u_name, "%3A", tok_a, "%40", host), [u_name, tok_a]),
        ("enc_uri_pct2", _j("https%253A%252F%252F", u_name, "%253A", tok_a, "%2540", host), [u_name, tok_a]),
        ("eq_dbl_slash_up", _j("url=//", u_name, ":", tok_a, "@", host), [u_name, tok_a]),
        ("eq_dbl_slash_red_sp", _j("url=//[REDACTED] ", tok_a, "@", host), [tok_a]),
        ("eq_dbl_slash_red_sl", _j("url=//[REDACTED]/", tok_a, "@", host), [tok_a]),
        ("eq_dbl_slash_empty", _j("url=///", tok_a, "@", host), [tok_a]),
        # Prefixed tokens / JWT / Slack
        ("pfx_ghp", ghp_tok, [ghp_tok]),
        ("pfx_ghpat", ghpat_tok, [ghpat_tok]),
        ("pfx_sk_proj", sk_proj_tok, [sk_proj_tok]),
        ("pfx_sk_ant", sk_ant_tok, [sk_ant_tok]),
        ("st_sk_live", sk_live_tok, [sk_live_tok]),
        ("pfx_xai", xai_tok, [xai_tok]),
        ("pfx_glpat", glpat_tok, [glpat_tok]),
        ("pfx_ya29", ya29_tok, [ya29_tok]),
        ("pfx_hf", hf_tok, [hf_tok]),
        ("pfx_npm", npm_tok, [npm_tok]),
        ("pfx_discord", disc_tok, [disc_p1, disc_p3]),
        ("pfx_xoxb", xoxb_tok, [xoxb_tok]),
        ("pfx_akia", akia_tok, [akia_tok]),
        ("pfx_asia", asia_tok, [asia_tok]),
        ("jwt_tok", jwt_tok, [jwt_h, jwt_p, jwt_s]),
        ("slk_hook_st", slk_url, [slk_tail]),
        # CLI flags
        ("cli_token_flag", _j("cli --to", "ken ", tok_a), [tok_a]),
        ("cli_token_eq", _j("cli --to", "ken=", tok_a), [tok_a]),
        ("cli_api_key_flag", _j("cli --api-", "key ", tok_a), [tok_a]),
        ("cli_api_key_eq", _j("cli --api-", "key=", tok_a), [tok_a]),
        ("cli_password_flag", _j("cli --pass", "word ", pw_val), [pw_val]),
        ("cli_u_pw", _j("cu", "rl", " ", "-u", " ", _j(u_name, ":", tok_a), " https://", host), [u_name, tok_a]),
        ("cli_u_compact", _j("cu", "rl", " ", "-u", _j(u_name, ":", tok_a), " https://", host), [u_name, tok_a]),
        ("cli_user_eq", _j("cu", "rl", " ", "--us", "er=", _j(u_name, ":", tok_a), " https://", host), [u_name, tok_a]),
        # Smuggling & double bracket
        ("red_smug_tok", _j("to", "ken=[REDACTED]", tok_a), [tok_a]),
        ("red_smug_slash", _j("to", "ken=[REDACTED]/", tok_a), [tok_a]),
        ("red_smug_colon", _j("to", "ken=[REDACTED]:", tok_a), [tok_a]),
        ("red_smug_hdr", _j("Authorization: Be", "arer [REDACTED] ", tok_a), [tok_a]),
        ("red_smug_at_slash", _j("https://[REDACTED]/", tok_a, "@", host), [tok_a]),
        ("red_smug_at_slash_rel", _j("//[REDACTED]/", tok_a, "@", host), [tok_a]),
        ("red_smug_at_slash_bare", _j("[REDACTED]/", tok_a, "@", host), [tok_a]),
        ("red_smug_colon_pw", _j("https://[REDACTED]:", tok_a, "@", host), [tok_a]),
        ("dbl_slash_red_sp", _j("https://[REDACTED] ", tok_a, "@", host), [tok_a]),
        ("dbl_slash_red_sp_rel", _j("//[REDACTED] ", tok_a, "@", host), [tok_a]),
        ("dbl_brack_tok_kv", _j("to", "ken=[[", tok_a, "]]"), [tok_a]),
        ("dbl_brack_tok_red", _j("to", "ken=[[REDACTED]]", tok_a), [tok_a]),
        ("dbl_brack_tok_hdr", _j("Authorization: Be", "arer [[", tok_a, "]]"), [tok_a]),
        ("dbl_brack_tok_uri", _j("https://[[", u_name, ":", tok_a, "]]@", host), [u_name, tok_a]),
        ("dbl_brack_tok_cli", _j("cli --to", "ken [[", tok_a, "]]"), [tok_a]),
        ("dbl_brack_smug_kv", _j("to", "ken=[REDACTED]]", tok_a), [tok_a]),
        ("dbl_brack_smug_hdr", _j("Be", "arer [REDACTED]]", tok_a), [tok_a]),
        ("nested_uri_q_tok", _j("https://", host, "/x?next=https://", tok_a, "@evil.test"), [tok_a]),
        ("nested_uri_q_rel", _j("https://", host, "/x?next=//", tok_a, "@evil.test"), [tok_a]),
        ("bare_q_acc_raw_pct", _j("access_", "token%3D", tok_a, "%26ok%3D1"), [tok_a]),
        ("q_next_pct2_uri_kv", _j("https%253A%252F%252F", host, "%252F%253Fto", "ken%253D", tok_a, "%2526ok%253D1"), [tok_a]),
    ]


def test_kv_suffix_invariant() -> None:
    suffixes = MOD._KV_SUFFIXES
    for key in MOD._ALL_KV_KEYS:
        assert any(key.endswith(s) for s in suffixes), f"key {key!r} missing from _KV_SUFFIXES"


def test_sanitizer_all_classes_and_idempotency() -> None:
    cases = _build_sanitizer_cases()
    assert len(cases) >= 100
    for name, raw, forbidden in cases:
        once = MOD.sanitize_text(raw)
        twice = MOD.sanitize_text(once)
        assert twice == once, f"non-idempotent on {name}: {once!r} -> {twice!r}"
        assert "[REDACTED]" in once, f"missing [REDACTED] on {name}: {once!r}"
        for needle in forbidden:
            assert needle not in once, f"leaked {needle!r} on {name}: {once!r}"


def test_sanitizer_preservations_and_uppercase_redacted() -> None:
    preserved = [
        ("git_ssh", "git@github.com:org/repo.git"),
        ("git_ssh_url", "ssh://git@github.com/org/repo.git"),
        ("git_ssh_port", "ssh://git@github.com:22/org/repo.git"),
        ("https_clean", "https://github.com/djbclark/bottom.git"),
        ("https_query_clean", "https://example.com/path?page=2&sort=asc#top"),
        ("https_at_profile", "https://example.com/@alice"),
        ("mailto_clean", "mailto:alice@example.com"),
        ("email_hdr_clean", "From: alice@example.com"),
        ("search_email_clean", "https://example.com/search?email=alice@example.com"),
        ("search_port_email", "https://example.com:443/search?email=alice@example.com"),
        ("python_dash_u", "python3 -u script.py"),
        ("basic_prose", "Basic auth failed with error code: 404"),
        ("redacted_upper", "[REDACTED]"),
    ]
    for name, sample in preserved:
        out = MOD.sanitize_text(sample)
        assert out == sample, f"altered preserved case {name}: {sample!r} -> {out!r}"
        assert MOD.sanitize_text(out) == out

    # Commit SHA preserved.
    sha = "a1b2c3d4" * 5
    msg = f"installed /opt/bin/btm-mt: bottom 0.12.3, commit {sha}, run 123456"
    assert MOD.sanitize_text(msg) == msg


def test_sanitizer_linear_time_50k_100k_probes() -> None:
    probes = [
        ("raw_uri_scheme", "https://" * 12500),
        ("raw_uri_colon", "https://a:b" * 9000),
        ("raw_uri_slash", "https://a:b/c/" * 7000),
        ("raw_uri_at", "https://a:b/c@" * 7000),
        ("raw_dbl_slash", "//" * 50000),
        ("raw_red_sp", "https://[REDACTED] " * 5000),
        ("enc_uri_pct1", "https%3A%2F%2F" * 7000),
        ("enc_uri_pct2", "http%253A%252F%252F" * 5000),
        ("enc_at_pct1", "%40" * 30000),
        ("enc_at_pct2", "%2540" * 20000),
        ("query_eq", "?a=b&" * 20000),
        ("query_tok", _j("to", "ken=") * 16000),
        ("query_tok_long", _j("to", "ken=") + "a" * 100000),
        ("query_pct1_long", _j("ke", "y%3D") + "a" * 100000),
        ("query_pct2_long", _j("ke", "y%253D") + "a" * 100000),
        ("colon_spam", "a:" * 50000),
        ("colon_pw", _j("pass", "word:") * 10000),
        ("auth_hdr", _j("Auth", "orization: ") * 6000),
        ("auth_bearer", _j("Be", "arer ") * 14000),
        ("auth_bearer_long", _j("Be", "arer ") + "a" * 100000),
        ("auth_hawk_spam", _j("Ha", 'wk id="a", ') * 4000),
        ("auth_digest_spam", _j("Di", 'gest a="b", ') * 4000),
        ("auth_sigv4_spam", _j("AWS4-", "HMAC-SHA256 ", "a=1, ") * 3000),
        ("auth_jwt_spam", _j("e", "yJ") * 33000),
        ("auth_jwt_dots", _j("e", "yJ", "aaaaaa.") * 10000),
        ("ansi_osc_unterm", "\x1b]0;" + "a" * 100000),
        ("ansi_csi_spam", "\x1b[" * 50000),
        ("pem_spam", _j("-----", "BEGIN ", "PRIVATE ", "KEY", "-----") * 3500),
    ]
    for name, payload in probes:
        t0 = time.monotonic()
        MOD.sanitize_text(payload)
        elapsed = time.monotonic() - t0
        assert elapsed < 0.06, f"probe {name} too slow: {elapsed:.4f}s"


# --- End-to-end main() tests ---


def test_main_happy_path_and_cli_contract(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    home = tmp_path / "user"
    dest = tmp_path / "bin" / "btm-mt"
    dest.parent.mkdir(parents=True)
    sha = "b" * 40
    calls: list[tuple[str, ...]] = []
    secret_ver = _j("gh", "p_", "9876", "5432", "1098", "zyxw", "vuts")

    def fake_run(*cmd: str, **kw: Any) -> str:
        calls.append(cmd)
        if cmd[:2] == ("gh", "api"):
            return sha + "\n"
        if cmd[:3] == ("gh", "run", "list"):
            return '[{"databaseId": 424242}]'
        if cmd[:3] == ("gh", "run", "download"):
            out_dir = Path(cmd[cmd.index("-D") + 1])
            _make_tar_gz(out_dir / f"{MOD.ARTIFACT}.tar.gz", [("btm", b"fake-macho-binary", tarfile.REGTYPE)])
            return ""
        if cmd[:2] == ("xattr", "-c"):
            return ""
        if len(cmd) == 2 and cmd[1] == "--version":
            assert kw.get("timeout") == 30.0
            return f"bottom 0.12.3 {secret_ver}\n"
        raise AssertionError(f"unexpected cmd: {cmd!r}")

    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setattr(MOD, "run", fake_run)
    rc = MOD.main(["--dest", str(dest)])
    assert rc == 0
    assert dest.read_bytes() == b"fake-macho-binary"
    assert stat.S_IMODE(os.lstat(dest).st_mode) == 0o755
    captured = capsys.readouterr()
    assert f"commit {sha}, run 424242" in captured.out
    assert secret_ver not in captured.out
    assert "[REDACTED]" in captured.out
    assert calls[0] == ("gh", "api", f"repos/{MOD.REPO}/branches/{MOD.BRANCH}", "-q", ".commit.sha")
    assert calls[1] == (
        "gh", "run", "list", "-R", MOD.REPO, "--workflow", MOD.WORKFLOW, "--event", "push",
        "--branch", MOD.BRANCH, "--commit", sha, "--status", "success", "--limit", "1",
        "--json", "databaseId",
    )


def test_main_failure_paths_preserve_existing_dest(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    home = tmp_path / "user"
    dest = tmp_path / "btm-mt"
    dest.write_bytes(b"old-good-binary")
    sha = "c" * 40
    monkeypatch.setenv("HOME", str(home))

    # Timeout during --version must preserve existing binary.
    def timeout_run(*cmd: str, **kw: Any) -> str:
        if cmd[:2] == ("gh", "api"):
            return sha + "\n"
        if cmd[:3] == ("gh", "run", "list"):
            return '[{"databaseId": 999}]'
        if cmd[:3] == ("gh", "run", "download"):
            out_dir = Path(cmd[cmd.index("-D") + 1])
            _make_tar_gz(out_dir / f"{MOD.ARTIFACT}.tar.gz", [("btm", b"new-bad-binary", tarfile.REGTYPE)])
            return ""
        if cmd[:2] == ("xattr", "-c"):
            return ""
        if len(cmd) == 2 and cmd[1] == "--version":
            raise subprocess.TimeoutExpired(list(cmd), 30.0)
        raise AssertionError(f"unexpected cmd: {cmd!r}")

    monkeypatch.setattr(MOD, "run", timeout_run)
    with pytest.raises(SystemExit) as exc_info:
        MOD.main(["--dest", str(dest)])
    assert str(exc_info.value) == "the downloaded binary did not answer --version within 30 s; nothing installed"
    assert dest.read_bytes() == b"old-good-binary"

    # Empty runs list exits cleanly.
    def empty_runs(*cmd: str, **kw: Any) -> str:
        if cmd[:2] == ("gh", "api"):
            return sha + "\n"
        if cmd[:3] == ("gh", "run", "list"):
            return "[]"
        raise AssertionError(f"unexpected cmd: {cmd!r}")

    monkeypatch.setattr(MOD, "run", empty_runs)
    with pytest.raises(SystemExit) as exc_info2:
        MOD.main(["--dest", str(dest)])
    assert "no successful push run" in str(exc_info2.value)

    # Boolean databaseId rejected.
    def bool_id_runs(*cmd: str, **kw: Any) -> str:
        if cmd[:2] == ("gh", "api"):
            return sha + "\n"
        if cmd[:3] == ("gh", "run", "list"):
            return '[{"databaseId": true}]'
        raise AssertionError(f"unexpected cmd: {cmd!r}")

    monkeypatch.setattr(MOD, "run", bool_id_runs)
    with pytest.raises(SystemExit):
        MOD.main(["--dest", str(dest)])

    # Missing HOME rejected.
    monkeypatch.delenv("HOME", raising=False)
    with pytest.raises(SystemExit):
        MOD.main(["--dest", str(dest)])
