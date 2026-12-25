"""Tests for skills/bottom-config/scripts/preview.py hardening."""

from __future__ import annotations

import ast
import importlib.util
import io
import os
import shutil
import stat
import subprocess
import textwrap
import time
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from types import ModuleType, SimpleNamespace
from unittest import mock

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
PREVIEW_PATH = REPO_ROOT / "skills" / "bottom-config" / "scripts" / "preview.py"


def _join(*parts: str) -> str:
    return "".join(parts)


def _load_preview() -> ModuleType:
    spec = importlib.util.spec_from_file_location("bottom_config_preview", PREVIEW_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


PREVIEW = _load_preview()


def _make_fake_bin(path: Path, body: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("#!/bin/sh\n" + textwrap.dedent(body), encoding="utf-8")
    os.chmod(path, 0o755)
    return path


def _base_env(tmp_path: Path, *, path_val: str | None = None) -> dict[str, str]:
    resolved_path = os.environ.get("PATH", "/usr/bin:/bin") if path_val is None else path_val
    return {
        "HOME": str(tmp_path),
        "PATH": resolved_path,
        "TERM": "xterm-256color",
    }


def _run_main(
    argv: list[str],
    *,
    env: dict[str, str],
) -> tuple[int, str, str]:
    out = io.StringIO()
    err = io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        rc = PREVIEW.main(argv, env=env)
    return rc, out.getvalue(), err.getvalue()


def test_python39_syntax_and_no_forbidden_constructs() -> None:
    source = PREVIEW_PATH.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(PREVIEW_PATH), feature_version=(3, 9))
    for node in ast.walk(tree):
        assert not isinstance(node, ast.Assert), "production code must not contain assert"
    assert _join("type", ": ", "ignore") not in source
    assert _join("no", "sec") not in source
    assert _join("filter", "=", '"', "data", '"') not in source
    assert _join("adversary", "-", "verdict") not in source
    assert _join("/", "ho", "me/") not in source
    assert _join("/", "Us", "ers/") not in source
    assert not any(
        isinstance(node, ast.Constant) and isinstance(node.value, str) and ".*" in node.value
        for node in ast.walk(tree)
    ), "regexes must not contain '.*'"
    mode = stat.S_IMODE(os.lstat(PREVIEW_PATH).st_mode)
    assert mode & 0o111, "preview.py must remain executable"


def test_help_works_without_home() -> None:
    out = io.StringIO()
    with redirect_stdout(out), pytest.raises(SystemExit) as exc:
        PREVIEW.main(["--help"], env={"PATH": "/usr/bin:/bin"})
    assert exc.value.code == 0
    text = out.getvalue()
    for flag in ("--config", "--bin", "--width", "--height", "--keys", "--seconds"):
        assert flag in text


@pytest.mark.skipif(shutil.which("tmux") is None, reason="tmux not installed")
def test_live_tmux_preview_happy_path_and_env_allowlist(tmp_path: Path) -> None:
    cfg = tmp_path / "a..b" / "bottom.toml"
    cfg.parent.mkdir(parents=True)
    cfg.write_text('[processes]\nsplit_command = true\n# separator ┊ ellipsis …\n', encoding="utf-8")

    fake_btm = _make_fake_bin(
        tmp_path / "a..b" / "btm-mt",
        """\
        printf 'ARGS:%s\\n' "$*"
        if [ -n "${FAKE_SECRET_ENV:-}" ]; then
          printf 'LEAKED_ENV\\n'
        else
          printf 'ENV_CLEAN\\n'
        fi
        sleep 5
        """,
    )
    env = _base_env(tmp_path)
    env["FAKE_SECRET_ENV"] = _join("top", "secret", "value")
    env[_join("AWS_SECRET_", "ACCESS_KEY")] = _join("wJalr", "XUtnFEMI")

    rc, stdout, stderr = _run_main(
        [
            "--config",
            str(cfg),
            "--bin",
            str(fake_btm),
            "--width",
            "120",
            "--height",
            "20",
            "--seconds",
            "0.4",
            "--",
            "--hide_table_gap",
            "--color",
            "nord",
        ],
        env=env,
    )
    assert rc == 0, stderr
    assert stderr == ""
    unwrapped = " ".join(part.strip() for part in stdout.splitlines())
    assert "ENV_CLEAN" in stdout
    assert "LEAKED_ENV" not in stdout
    assert "--default_widget_type proc" in unwrapped
    assert "--hide_table_gap --color nord" in unwrapped


@pytest.mark.skipif(shutil.which("tmux") is None, reason="tmux not installed")
def test_live_tmux_keys_literal_dash_and_exit_1_on_early_exit(tmp_path: Path) -> None:
    cfg = tmp_path / "bottom.toml"
    cfg.write_text('title = "ok"\n', encoding="utf-8")
    cat_bin = _make_fake_bin(tmp_path / "reader", "exec cat\n")
    env = _base_env(tmp_path)
    with mock.patch.object(PREVIEW.time, "sleep", return_value=None):
        orig_run = PREVIEW._run_capture

        def _run_with_pause(cmd, **kwargs):
            res = orig_run(cmd, **kwargs)
            if "new-session" in cmd or "send-keys" in cmd:
                time.sleep(0.2)
            return res

        with mock.patch.object(PREVIEW, "_run_capture", side_effect=_run_with_pause):
            rc, stdout, stderr = _run_main(
                ["--config", str(cfg), "--bin", str(cat_bin), "--keys=-tP", "--seconds", "0.2"],
                env=env,
            )
    assert rc == 0, stderr
    assert "-tP" in stdout

    exit_fast = _make_fake_bin(tmp_path / "exiter", "exit 0\n")
    rc2, stdout2, stderr2 = _run_main(
        ["--config", str(cfg), "--bin", str(exit_fast), "--seconds", "0.3"],
        env=env,
    )
    assert rc2 == 1
    assert stdout2 == ""
    assert "btm exited before it could be captured" in stderr2


def test_defaults_from_home_and_missing_tmux(tmp_path: Path) -> None:
    cfg = tmp_path / ".config" / "bottom" / "bottom.toml"
    cfg.parent.mkdir(parents=True)
    cfg.write_text("a = 1\n", encoding="utf-8")
    _make_fake_bin(tmp_path / ".local" / "bin" / "btm-mt", "sleep 2\n")

    empty_path = tmp_path / "empty-bin"
    empty_path.mkdir()
    rc, _, stderr = _run_main([], env=_base_env(tmp_path, path_val=str(empty_path)))
    assert rc == 2
    assert "tmux not found" in stderr

    # Explicit --config/--bin work even when HOME is unset.
    no_home_env = {"PATH": str(empty_path)}
    rc2, _, stderr2 = _run_main(["--config", str(cfg), "--bin", str(tmp_path / ".local/bin/btm-mt")], env=no_home_env)
    assert rc2 == 2
    assert "tmux not found" in stderr2

    # Missing HOME fails cleanly when defaults are needed.
    rc3, _, stderr3 = _run_main([], env={"PATH": str(empty_path)})
    assert rc3 == 2
    assert "HOME is not set" in stderr3


def test_new_session_failure_stderr_is_sanitized(tmp_path: Path) -> None:
    cfg = tmp_path / "bottom.toml"
    cfg.write_text("ok = true\n", encoding="utf-8")
    bin_file = _make_fake_bin(tmp_path / "btm-mt", "exit 0\n")
    secret = _join("ghp_", "A1b2C3d4E5f6G7h8I9j0K1")
    hdr_line = _join("Authori", "zation: ", "Bea", "rer ", secret)
    fake_tmux = _make_fake_bin(
        tmp_path / "bin" / "tmux",
        f"printf '{hdr_line}\\n' >&2\nexit 1\n",
    )
    assert fake_tmux.exists()
    env = _base_env(tmp_path, path_val=str(tmp_path / "bin"))
    rc, stdout, stderr = _run_main(
        ["--config", str(cfg), "--bin", str(bin_file), "--seconds", "0"],
        env=env,
    )
    assert rc == 2
    assert stdout == ""
    assert secret not in stderr
    assert "[REDACTED]" in stderr


def test_binary_and_config_safe_io_guards(tmp_path: Path) -> None:
    cfg = tmp_path / "bottom.toml"
    cfg.write_text("k = 1\n", encoding="utf-8")
    hardlink_src = tmp_path / "hl-src.toml"
    hardlink_src.write_text("k = 2\n", encoding="utf-8")
    hardlink_cfg = tmp_path / "hl-dst.toml"
    os.link(hardlink_src, hardlink_cfg)
    real_bin = _make_fake_bin(tmp_path / "btm-mt", "exit 0\n")
    nonexec_bin = tmp_path / "nonexec"
    nonexec_bin.write_text("#!/bin/sh\n", encoding="utf-8")
    os.chmod(nonexec_bin, 0o644)
    sym_bin = tmp_path / "sym-btm"
    sym_bin.symlink_to(real_bin)
    sym_cfg = tmp_path / "sym.toml"
    sym_cfg.symlink_to(cfg)
    fifo_cfg = tmp_path / "fifo.toml"
    os.mkfifo(fifo_cfg)
    bad_utf8 = tmp_path / "bad-utf8.toml"
    bad_utf8.write_bytes(b"\xff\xfe\x00")
    big_cfg = tmp_path / "big.toml"
    big_cfg.write_bytes(b"a = 1\n" + b"#" * (PREVIEW.MAX_TOML_BYTES + 16))
    trav_cfg = str(tmp_path / "sub" / ".." / "bottom.toml")
    (tmp_path / "sub").mkdir()

    env = _base_env(tmp_path)
    fake_tmux = _make_fake_bin(tmp_path / "bin" / "tmux", "exit 0\n")
    assert fake_tmux.exists()
    env["PATH"] = str(tmp_path / "bin")

    for bad_bin, msg in (
        (tmp_path / "missing-btm", "binary not found"),
        (sym_bin, "symlink"),
        (tmp_path / "sub", "not a regular file"),
        (nonexec_bin, "not executable"),
    ):
        rc, _, err = _run_main(["--config", str(cfg), "--bin", str(bad_bin)], env=env)
        assert rc == 2
        assert msg in err

    for bad_cfg in (sym_cfg, hardlink_cfg, fifo_cfg, tmp_path / "sub", bad_utf8, big_cfg, Path(trav_cfg)):
        rc, _, err = _run_main(["--config", str(bad_cfg), "--bin", str(real_bin)], env=env)
        assert rc == 2
        assert err.strip() != ""

    with pytest.raises(ValueError, match="hardlink"):
        PREVIEW._read_regular_file_text(hardlink_cfg, max_bytes=1024)

    # Streaming byte-cap enforcement even if fstat lies about st_size.
    fake_st = SimpleNamespace(st_mode=stat.S_IFREG | 0o600, st_size=1, st_nlink=1)
    with mock.patch.object(PREVIEW.os, "open", return_value=99), mock.patch.object(
        PREVIEW.os, "fstat", return_value=fake_st
    ), mock.patch.object(PREVIEW.os, "close"), mock.patch.object(
        PREVIEW.os, "read", side_effect=[b"a" * 64, b"b" * 64, b""]
    ), pytest.raises(ValueError, match="byte limit"):
        PREVIEW._read_regular_file_text(cfg, max_bytes=100)


def test_cli_dim_seconds_keys_extra_and_tmpdir_validation(tmp_path: Path) -> None:
    cfg = tmp_path / "bottom.toml"
    cfg.write_text("ok = true\n", encoding="utf-8")
    bin_file = _make_fake_bin(tmp_path / "btm-mt", "exit 0\n")
    _make_fake_bin(tmp_path / "bin" / "tmux", "exit 0\n")
    env = _base_env(tmp_path, path_val=str(tmp_path / "bin"))

    bad_flag_cases = [
        ["--width", "0"],
        ["--width=-1"],
        ["--width", "1001"],
        ["--width", "abc"],
        ["--height", "0"],
        ["--height", "501"],
        ["--seconds=-1"],
        ["--seconds", "nan"],
        ["--seconds", "inf"],
        ["--seconds=-inf"],
        ["--seconds", "1e9"],
        ["--seconds", "1e999"],
        ["--seconds", "10**400"],
        ["--seconds", "true"],
        ["--seconds", "600.1"],
        ["--keys", "a\nb"],
        ["--keys", "a\tb"],
        ["--keys", "a\rb"],
        ["--keys", "\x1b[A"],
        ["--keys", "x" * (PREVIEW.MAX_KEYS_LEN + 1)],
        ["--", "ok", "bad\x00arg"],
        ["--", *([f"--a{i}" for i in range(PREVIEW.MAX_EXTRA_ARGS + 1)])],
    ]
    for extra in bad_flag_cases:
        rc, _, err = _run_main(["--config", str(cfg), "--bin", str(bin_file), *extra], env=env)
        assert rc == 2, f"expected rc=2 for {extra!r}, got {rc}: {err!r}"

    bad_tmpdir_env = dict(env)
    bad_tmpdir_env["TMPDIR"] = str(tmp_path / "does-not-exist-tmp")
    rc, _, _ = _run_main(["--config", str(cfg), "--bin", str(bin_file), "--seconds", "0"], env=bad_tmpdir_env)
    assert rc == 2

    dotdot_tmpdir_env = dict(env)
    dotdot_tmpdir_env["TMPDIR"] = "/tmp/a/../b"
    rc2, _, _ = _run_main(["--config", str(cfg), "--bin", str(bin_file), "--seconds", "0"], env=dotdot_tmpdir_env)
    assert rc2 == 2


def test_exact_validation_and_home_rules() -> None:
    class StrSub(str):
        pass

    assert PREVIEW._validate_home("/tmp/a..b") == Path("/tmp/a..b")
    for bad_home in (
        StrSub("/tmp/ok"),
        b"/tmp/ok",
        "",
        "relative/path",
        " /tmp/ok",
        "/tmp/ok ",
        "/tmp/../ok",
        "/tmp/ok\t",
        "/tmp/ok\n",
        "/tmp/ok\r",
        "/tmp/ok\x00",
        "/tmp/ok\x1b[31m",
        "/tmp/ok\x7f",
        "/tmp/ok\x80",
        "/tmp/ok\u200b",
        "/tmp/ok\ud800",
        "/tmp/ok\u2028",
        "/tmp/ok\u2029",
    ):
        with pytest.raises(ValueError):
            PREVIEW._validate_home(bad_home)

    for bad_timeout in (True, False, "1", float("nan"), float("inf"), float("-inf"), 0, -1, 600.1, 1e9, 10**400):
        with pytest.raises(ValueError):
            PREVIEW._require_exact_timeout(bad_timeout)
    assert PREVIEW._require_exact_timeout(1) == 1.0
    assert PREVIEW._require_exact_timeout(600.0) == 600.0
    assert PREVIEW._require_exact_timeout(0, allow_zero=True) == 0.0


def test_toml_preparse_gate_and_py39_fallback() -> None:
    valid_samples = [
        "",
        '[processes]\nsplit_command = true\nseparator = "┊"\n',
        '[[row]]\nratio = 30\nitems = [{ type = "proc", ratio = 1 }]\n',
        'a.b.c = 1\nmax_ok = 1e+308\nhex_ok = 0xdeadbeef\noct_ok = 0o755\nbin_ok = 0b1010\n',
        'ml = """\nhello\nworld\n"""\nlit = \'\'\'a\\nb\'\'\'\nwhen = 2026-12-21T05:00:00Z\n',
        'foo.123.bar = "numeric key"\n',
    ]
    for sample in valid_samples:
        assert isinstance(PREVIEW._strict_toml_loads(sample), dict)

    invalid_samples = [
        "a = " + "9" * 65,
        "a = 0x" + "f" * 54,
        "a = 1e999",
        "a = 1.0e999",
        "a = 10e308",
        "a = 1." + "0" * 200,
        "a = nan",
        "a = inf",
        "a = -inf",
        "a = +nan",
        "a = +inf",
        "a = 1\na = 2",
        'a = 1\n"\\u0061" = 2',
        "[t]\na = 1\n[t]\nb = 2",
        'a = "\\uD800"',
        'a = "\\U0000DFFF"',
        "a = '\ud800'",
        "# comment \ud800\na = 1",
        "a = " + "[" * 40 + "1" + "]" * 40,
        "a = " + "{ a = " * 40 + "1" + " }" * 40,
        ".".join(f"k{i}" for i in range(40)) + " = 1",
        "[" + ".".join(f"k{i}" for i in range(40)) + "]",
        "a = [1, 2",
        "a = 1}",
        "a = 1]",
        "a = \x00",
    ]
    for bad in invalid_samples:
        with pytest.raises(ValueError):
            PREVIEW._strict_toml_loads(bad)

    with pytest.raises(ValueError, match="node limit"):
        PREVIEW._strict_toml_loads("a = [1, 2, 3, 4, 5, 6, 7, 8]", max_nodes=5)

    with mock.patch.object(PREVIEW, "tomllib", None), pytest.raises(
        ValueError, match="TOML parser unavailable"
    ):
        PREVIEW._strict_toml_loads("a = 1")


def test_subprocess_guards_killpg_timeout_cap_and_shell_false(tmp_path: Path) -> None:
    env = _base_env(tmp_path)
    assert "SECRET" not in PREVIEW._build_clean_env({"HOME": str(tmp_path), "SECRET": "nope", "PATH": "/usr/bin"})
    with pytest.raises(ValueError, match="PATH"):
        PREVIEW._build_clean_env({"HOME": str(tmp_path), "PATH": "/usr/bin:/tmp/../bin"})

    with mock.patch.object(PREVIEW.os, "killpg") as mock_killpg:
        for bad_pid in (None, 0, 1, -5, True, "123"):
            PREVIEW._kill_process_group(SimpleNamespace(pid=bad_pid))
        mock_killpg.assert_not_called()

    sleeper = _make_fake_bin(tmp_path / "sleeper", "sleep 10\n")
    with pytest.raises(subprocess.TimeoutExpired):
        PREVIEW._run_capture([str(sleeper)], timeout=0.2, env=env)

    noisy = _make_fake_bin(tmp_path / "noisy", "yes abcdefghij | head -c 100000\n")
    with pytest.raises(ValueError, match="exceeded"):
        PREVIEW._run_capture([str(noisy)], timeout=5.0, env=env, max_output_bytes=1024)

    echoer = _make_fake_bin(tmp_path / "echoer", "printf '%s' \"$1\"\n")
    rc, out_b, _ = PREVIEW._run_capture([str(echoer), "$(id);touch /tmp/nope"], timeout=5.0, env=env)
    assert rc == 0
    assert out_b == b"$(id);touch /tmp/nope"


def test_diagnostic_sanitizer_coverage_benign_and_idempotence() -> None:
    gh_tok = _join("ghp_", "AbCdEfGhIjKlMnOpQrStUv12")
    gh_pat = _join("github_pat_", "11AABBCCDD", "_xyz1234567890")
    sk_tok = _join("sk-", "proj-", "abcDEF1234567890xyz")
    aws_key = _join("AKIA", "IOSFODNN7EXAMPLE")
    gl_tok = _join("glpat-", "abcdef1234567890")
    pypi_tok = _join("pypi-", "AgEIcHlwaS5vcmc", "A1b2C3d4E5f6G7", "h8I9j0K1L2M3N4")
    sg_tok = _join(
        "SG.",
        "AbCdEfGhIjKl",
        "MnOpQrStUv",
        ".",
        "0123456789abcdefghij",
        "klmnopqrstuvwxyzABCDEFG",
    )
    slack_tok = _join("xoxb-", "123456-", "789012-", "abcdef")
    slack_tail = _join("XXXX", "XXXX", "XXXX")
    slack_hook = _join(
        "https://",
        "hooks.slack.com/",
        "services/",
        "T00000000/",
        "B00000000/",
        slack_tail,
    )
    disc_wh_tok = _join("AbCdEfGhIjKlMnOp", "QrStUvWxYz0123456789")
    disc_wh = _join(
        "https://",
        "discord.com/",
        "api/webhooks/",
        "123456789012345678/",
        disc_wh_tok,
    )
    disc_wh_v10 = _join(
        "https://",
        "discordapp.com/",
        "api/v10/webhooks/",
        "123456789012345678/",
        disc_wh_tok,
    )
    discord_19 = _join("M", "123456789012345678", ".", "AbCdE1", ".", "abcdefghijklmnopqrstuvwxyz")
    discord_24 = _join("N", "12345678901234567890123", ".", "AbCdEf", ".", "0123456789abcdefghijklmn")
    discord_mfa = _join("mfa.", "abcdefghijklm", "nopqrstuvwxyz012345")
    jwt_tok = _join(
        "eyJhbGci",
        "OiJIUzI1NiJ9",
        ".",
        "eyJzdWIi",
        "OiIxMjM0NTY3ODkwIn0",
        ".",
        "SflKxwRJ",
        "SMeKKF2QT4fwpMeJ",
        "f36POk6yJV_adQssw5c",
    )
    pem_body = _join("MIIEvgIB", "ADANBgkq")
    pem_block = _join(
        "-----",
        "BEGIN ",
        "PRIVATE KEY",
        "-----\n",
        pem_body,
        "\n-----",
        "END ",
        "PRIVATE KEY",
        "-----",
    )
    der_b64 = _join("MIIEvQIB", "ADANBgkqhkiG9w0B", "AQEFAASCBKcwggSj", "AgEAAoIBAQD1234567890")
    pw_val = _join("s3cr3t", "Pass")
    smug_tok = _join("s3cr3t", "Z9xQ7mK2p")
    user_pw = _join("alice", ":", pw_val)
    curl_u = _join("curl ", "-", "u ", user_pw, " https://example.com")
    curl_u_att = _join("curl ", "-", "u", user_pw, " https://example.com")
    curl_U = _join("curl ", "-", "U ", user_pw, " https://example.com")
    basic_b64 = _join("dXNlcjpw", "YXNzMTIzNDU=")
    sid_val = _join("abc", "123")
    sess_val = _join("xyz", "987")
    goog_sig = _join("deadbeef", "1234")
    amz_sig = _join("cafebabe", "5678")
    api_val = _join("superkey", "999")
    digest_resp = _join("dead", "beef")
    json_tok_val = _join("mysecret", "val")
    otp_val = _join("123", "456")
    totp_val = _join("654", "321")
    code_val = _join("code", "999")
    hmac_val = _join("sig", "888")
    gsig_val = _join("googsig", "777")
    cli_key_val = _join("k12", "345")
    cli_pw_val = _join("my", "pass")
    proxy_user_val = _join("bo", "b")
    yaml_line1 = _join("li", "ne1")
    yaml_secret_block = _join("sec", "ret", ": |\n  ", yaml_line1, "\n  ", "li", "ne2\nother: ok")
    auth_obs_fold = _join("Authori", "zation:\r\n  ", "Bea", "rer ", sk_tok, "\r\nNext: ok")
    curl_hdr_xapi = _join("curl -H ", '"', "X-API-", "Key: ", smug_tok, '" ', "https://example.com")

    cases: list[tuple[str, str]] = [
        (_join("\x1b[31mError\x1b[0m ", gh_tok), gh_tok),
        ("\x1b]0;title\x07\x9b31mhi\x9d0;t\x9c", "\x1b"),
        (pem_block, pem_body),
        (der_b64, der_b64),
        (_join("ke", "y=", der_b64), der_b64),
        (_join("Authori", "zation:   ", "Bea", "rer ", sk_tok), sk_tok),
        (auth_obs_fold, sk_tok),
        (_join('\\"', "Authori", "zation", '\\": \\"', "Bea", "rer ", sk_tok, '\\"'), sk_tok),
        (_join("Coo", "kie: ", "sid=", sid_val, "; theme=dark"), sid_val),
        (_join("Set-Coo", "kie: ", "session=", sess_val, "; HttpOnly"), sess_val),
        (_join("X-Goog-", "Api-Key: ", gh_pat), gh_pat),
        (_join("X-Goog-", "Signature: ", goog_sig), goog_sig),
        (_join("X-Amz-", "Signature: ", amz_sig), amz_sig),
        (_join("Private-", "Token: ", gl_tok), gl_tok),
        (_join("Api-", "Key: ", api_val), api_val),
        (_join("API ", "Key: ", smug_tok), smug_tok),
        (_join("Api-", "Key ", smug_tok), smug_tok),
        (_join("Api", "Key ", smug_tok), smug_tok),
        (_join("X-API-", "Key ", smug_tok), smug_tok),
        (curl_hdr_xapi, smug_tok),
        (_join("Ba", "sic ", basic_b64), basic_b64),
        (_join("Bea", "rer ", sk_tok), sk_tok),
        (_join("Di", "gest ", 'username="', proxy_user_val, '", ', 'res', 'ponse="', digest_resp, '"'), digest_resp),
        (yaml_secret_block, yaml_line1),
        (_join('{\\"', "tok", "en", '\\": \\"', json_tok_val, '\\"}'), json_tok_val),
        (_join("https://example.com/?", "ot", "p=", otp_val, "&to", "tp=", totp_val), otp_val),
        (_join("https://example.com/;", "auth_", "code=", code_val, "#hm", "ac=", hmac_val), code_val),
        (_join("x_goog_", "sig=", gsig_val), gsig_val),
        (_join("https://example.com/?next=https://", user_pw, "@evil.example/x"), pw_val),
        (_join("eq_dbl_slash_1=//", user_pw, "@evil.example"), pw_val),
        (_join("https://", user_pw, "@example.com/path"), pw_val),
        (_join("https://", "ali", "ce", "@example.com/path"), _join("ali", "ce@")),
        (_join("https%3A%2F%2F", user_pw, "%40example.com%2Fpath"), pw_val),
        (_join("https%253a%252f%252f", "alice", "%253a", pw_val, "%2540example.com"), pw_val),
        (_join("https:\\/\\/", user_pw, "@example.com"), pw_val),
        (_join("https://", "[REDACTED] ", smug_tok, "@example.com"), smug_tok),
        (_join("// ", "[REDACTED] ", smug_tok, "@example.com"), smug_tok),
        (_join("https://", "[REDACTED]/", smug_tok, "@example.com/a"), smug_tok),
        (_join("https://", "[REDACTED]@/", smug_tok, "@example.com/a"), smug_tok),
        (_join("https://", "[REDACTED]:/", smug_tok, "@example.com/a"), smug_tok),
        (_join("https://", "[REDACTED]%2f", smug_tok, "@example.com/a"), smug_tok),
        (_join("tok", "en=[REDACTED] ", smug_tok), smug_tok),
        (_join("https://example.com/?", "tok", "en=[REDACTED] ", smug_tok, "&x=1"), smug_tok),
        (_join("tok", "en=//[REDACTED] ", smug_tok), smug_tok),
        (_join("tok", "en=// [REDACTED] ", smug_tok), smug_tok),
        (_join("https://", smug_tok, ":/@example.com/a"), smug_tok),
        (_join("https://", "alice:/", smug_tok, "@example.com/a"), smug_tok),
        (_join("https://", smug_tok, ":%2f@example.com/a"), smug_tok),
        (_join("https:///", smug_tok, "@example.com/a"), smug_tok),
        (_join("https://:/", smug_tok, "@example.com/a"), smug_tok),
        (_join("https://%2f", smug_tok, "@example.com/a"), smug_tok),
        (_join("alice:/", smug_tok, "@example.com"), smug_tok),
        (_join("https://", "alice@/", smug_tok, "@example.com/a"), smug_tok),
        (_join("https://", "alice%40/", smug_tok, "@example.com/a"), smug_tok),
        (_join("alice@/", smug_tok, "@example.com"), smug_tok),
        (_join("Bea", "rer [REDACTED] ", smug_tok), smug_tok),
        (_join("Bea", "rer [[REDACTED]] ", "snea", "ky"), _join("snea", "ky")),
        ("[[REDACTED]]", "[["),
        ("[[[REDACTED]]]", "[["),
        (_join("app ", "--", "token ", sk_tok), sk_tok),
        (_join("app ", "--", "bearer=", sk_tok), sk_tok),
        (_join("curl ", "--oauth2-", "bearer ", smug_tok, " https://example.com"), smug_tok),
        (_join("curl ", "--oauth2-", "bearer=", smug_tok, " https://example.com"), smug_tok),
        (_join("app ", "--api-", "key ", cli_key_val), cli_key_val),
        (_join("app ", "--pass", "word ", cli_pw_val), cli_pw_val),
        (_join("app ", "--us", "er ", user_pw), pw_val),
        (_join("app ", "--proxy-", "user ", proxy_user_val), proxy_user_val),
        (curl_u, pw_val),
        (curl_u_att, pw_val),
        (curl_U, pw_val),
        (gh_tok, gh_tok),
        (gh_pat, gh_pat),
        (aws_key, aws_key),
        (pypi_tok, pypi_tok),
        (sg_tok, sg_tok),
        (slack_tok, slack_tok),
        (slack_hook, slack_tail),
        (disc_wh, disc_wh_tok),
        (disc_wh_v10, disc_wh_tok),
        (discord_19, discord_19),
        (discord_24, discord_24),
        (discord_mfa, discord_mfa),
        (jwt_tok, jwt_tok),
    ]
    for raw, secret_part in cases:
        cleaned = PREVIEW.sanitize_diagnostic(raw)
        assert secret_part not in cleaned, f"leaked {secret_part!r} in {cleaned!r} from {raw!r}"
        assert PREVIEW.sanitize_diagnostic(cleaned) == cleaned, f"not idempotent on {cleaned!r}"

    assert PREVIEW.sanitize_diagnostic("[[REDACTED]]") == "[REDACTED]"
    assert PREVIEW.sanitize_diagnostic("[[[REDACTED]]]") == "[REDACTED]"
    assert PREVIEW.sanitize_diagnostic("[foo=[REDACTED]]") == "[foo=[REDACTED]]"
    assert PREVIEW.sanitize_diagnostic(curl_hdr_xapi) == _join(
        "curl -H ", '"', "X-API-", "Key: [REDACTED]", '" ', "https://example.com"
    )
    assert (
        PREVIEW.sanitize_diagnostic(_join("https://", "alice:", smug_tok, "@example.com/@bob/post"))
        == "https://[REDACTED]@example.com/@bob/post"
    )
    assert "Next: ok" in PREVIEW.sanitize_diagnostic(auth_obs_fold)
    assert "other: ok" in PREVIEW.sanitize_diagnostic(yaml_secret_block)

    benign = [
        "git@github.com:owner/repo.git",
        "https://example.com/clean",
        "https://example.com/@alice/post",
        "https://example.com:8443/@alice/post",
        "https://[REDACTED]@example.com/@bob/post",
        "mailto:alice@example.com",
        "exit code=0 status=ok",
        "python -u script.py",
        "adb --user 0",
        "[REDACTED]",
        "Basic auth required",
        "Digest algorithm mismatch",
        "token expired",
        "Api-Key required",
        "error using Bearer [REDACTED] for call",
        "got Basic [REDACTED] failure",
        _join("tok", "en=[REDACTED] expired"),
        _join("app ", "--", "token [REDACTED] failed"),
    ]
    for sample in benign:
        assert PREVIEW.sanitize_diagnostic(sample) == sample, f"altered benign string {sample!r}"

    formatted = PREVIEW._format_diagnostic("x" * 2040 + f" {gh_tok}", max_chars=2048)
    assert len(formatted) <= 2048
    assert gh_tok not in formatted
    assert not formatted.endswith("[REDA...")


def test_diagnostic_sanitizer_linear_timing_bombs() -> None:
    user_pw = _join("a", ":", "b")
    tok_eq = _join("tok", "en=")
    json_tok_open = _join('{\\"', "tok", "en", '\\": \\"')
    cli_u_rep = _join("-", "u x ")
    bombs: dict[str, str] = {
        "50k_basic": "Basic " + "A" * 50000,
        "100k_basic": "Basic " + "A" * 100000,
        "Basic*8k": "Basic " * 8000,
        "50k_json_esc": json_tok_open + "x" * 50000 + '\\"}',
        "enc_https_bare_at_50k": "https%3A%2F%2F" + "a" * 50000 + "%40example.com",
        "enc_https_bare_at_100k": "https%3A%2F%2F" + "a" * 100000 + "%40example.com",
        "enc2_https_bare_at_50k": "https%253a%252f%252f" + "a" * 50000 + "%2540example.com",
        "enc_https_bare_at_red_50k": "https%3A%2F%2F" + "[REDACTED]" * 5000 + "%40example.com",
        "https_ats_up_4k": "https://" + (user_pw + "@") * 4000 + "host",
        "https_ats_up_8k": "https://" + (user_pw + "@") * 8000 + "host",
        "http_ats_up_4k": "http://" + (user_pw + "@") * 4000 + "host",
        "http_ats_up_8k": "http://" + (user_pw + "@") * 8000 + "host",
        "dbl_bracket_red": tok_eq + "[[" * 500 + "REDACTED" + "]]" * 500,
        "eq_dbl_open_50k": tok_eq + "[[" * 25000,
        "nested_uri_bomb": "https://a.example/?" + ("next=https://" + user_pw + "@b.example/&") * 2000,
        "pem_no_dashes": "-----BEGIN " * 5000 + "abc",
        "50k_cli_u": cli_u_rep * 10000,
        "50k_disc_wh": _join("https://", "discord.com/", "api/webhooks/") * 1500,
    }
    for name, payload in bombs.items():
        t0 = time.perf_counter()
        out = PREVIEW.sanitize_diagnostic(payload)
        elapsed = time.perf_counter() - t0
        assert elapsed < 0.06, f"{name} took {elapsed:.4f}s (expected < 0.06s)"
        assert PREVIEW.sanitize_diagnostic(out) == out, f"{name} not idempotent"
