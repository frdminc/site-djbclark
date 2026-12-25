"""Tests for skills/ovhcloud-api/scripts/ovh-store.py."""
from __future__ import annotations

import ast
import importlib.util
import io
import os
import re
import signal
import stat
import subprocess
import sys
import textwrap
import time
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from types import ModuleType
from typing import Any
from unittest import mock

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPT_PATH = REPO_ROOT / "skills" / "ovhcloud-api" / "scripts" / "ovh-store.py"
TEST_PATH = Path(__file__).resolve()


def _join(*parts: str) -> str:
    return "".join(parts)


def _load_module() -> ModuleType:
    spec = importlib.util.spec_from_file_location("ovh_store_under_test", SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


MOD = _load_module()


def _synth_ak() -> str:
    return _join("A1b2", "C3d4", "E5f6", "G7h8")


def _synth_as() -> str:
    return _join("H8g7", "F6e5", "D4c3", "B2a1", "J9k8", "L7m6", "N5p4", "Q3r2")


def _synth_ck() -> str:
    return _join("Z9y8", "X7w6", "V5u4", "T3s2", "R1q0", "P9n8", "M7k6", "J5h4")


def _make_fake_secretspec(bin_dir: Path, body: str) -> Path:
    bin_dir.mkdir(parents=True, exist_ok=True)
    target = bin_dir / "sudo-secretspec"
    target.write_text("#!/bin/sh\n" + textwrap.dedent(body), encoding="utf-8")
    os.chmod(target, 0o755)
    return target


def _clean_base_env(tmp_path: Path, bin_dir: Path) -> dict[str, str]:
    sys_path = os.environ.get("PATH", "/usr/bin:/bin")
    return {
        "HOME": str(tmp_path),
        "PATH": os.pathsep.join([str(bin_dir), sys_path]),
        "TERM": "xterm-256color",
    }


def _run_main(
    argv: list[str],
    *,
    stdin: Any,
    env: dict[str, str],
    timeout: float = 10.0,
) -> tuple[int, str, str]:
    out = io.StringIO()
    err = io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        rc = MOD.main(argv, stdin=stdin, env=env, timeout=timeout)
    return rc, out.getvalue(), err.getvalue()


class _StrSub(str):
    pass


class _IntSub(int):
    pass


class _FloatSub(float):
    pass


# --- Syntax, executable mode, and hygiene ---


def test_python39_syntax_no_prod_asserts_and_hygiene() -> None:
    mode = os.stat(SCRIPT_PATH).st_mode
    assert stat.S_ISREG(mode)
    assert (mode & 0o111) != 0

    src = SCRIPT_PATH.read_text(encoding="utf-8")
    tree = ast.parse(src, filename=str(SCRIPT_PATH), feature_version=(3, 9))
    for node in ast.walk(tree):
        assert not isinstance(node, ast.Assert), "production code must not contain assert"

    test_src = TEST_PATH.read_text(encoding="utf-8")
    ast.parse(test_src, filename=str(TEST_PATH), feature_version=(3, 9))

    forbidden_markers = (
        _join("# type", ": ignore"),
        _join("# no", "sec"),
        _join("adversary", "-verdict"),
        _join("/ho", "me/"),
        _join("/Us", "ers/"),
        _join("monkeypatch", ".setenv"),
        _join('filter="', 'data"'),
    )
    batch_re = re.compile(r"\b[pb][0-9]+-")
    for label, text in (("script", src), ("tests", test_src)):
        assert "\r" not in text, f"{label} must use LF only"
        assert text.endswith("\n") and not text.endswith("\n\n"), f"{label} must end with single LF"
        for marker in forbidden_markers:
            assert marker not in text, f"{label} contains forbidden marker {marker!r}"
        assert batch_re.search(text) is None, f"{label} contains batch identifier"


# --- CLI contract, exit codes, and end-to-end execution ---


def test_cli_usage_and_invalid_names(tmp_path: Path) -> None:
    env = _clean_base_env(tmp_path, tmp_path / "bin")
    for bad_argv in (
        ["ovh-store.py"],
        ["ovh-store.py", "OVH_ENDPOINT", "extra"],
        ["ovh-store.py", "UNKNOWN_NAME"],
        ["ovh-store.py", ""],
        ["ovh-store.py", "OVH_ENDPOINT\n"],
        ["ovh-store.py", _StrSub("OVH_ENDPOINT")],
    ):
        rc, out, err = _run_main(bad_argv, stdin=io.StringIO("ovh-us"), env=env)
        assert rc == 2
        assert out == ""
        assert "usage: pbpaste | ovh-store.py NAME" in err
        assert (
            "known names: OVH_APPLICATION_KEY, OVH_APPLICATION_SECRET, "
            "OVH_CONSUMER_KEY, OVH_ENDPOINT"
        ) in err

    # ANSI in argv[0] is stripped from usage output.
    rc, _out, err = _run_main(["\x1b[31movh-store.py\x1b[0m"], stdin=io.StringIO(""), env=env)
    assert rc == 2
    assert "\x1b" not in err
    assert "usage: pbpaste | ovh-store.py NAME" in err


def test_empty_and_bad_shape_refusals_never_echo_value(tmp_path: Path) -> None:
    env = _clean_base_env(tmp_path, tmp_path / "bin")
    for empty_in in ("", "   \t\r\n  "):
        rc, out, err = _run_main(
            ["ovh-store.py", "OVH_APPLICATION_KEY"],
            stdin=io.StringIO(empty_in),
            env=env,
        )
        assert rc == 1
        assert out == ""
        assert err.strip() == "REFUSED OVH_APPLICATION_KEY: nothing on stdin (is the clipboard empty?)"

    masked = "abc123••••••xyz9"
    rc, out, err = _run_main(
        ["ovh-store.py", "OVH_APPLICATION_KEY"],
        stdin=io.StringIO(masked),
        env=env,
    )
    assert rc == 1
    assert out == ""
    assert masked not in err
    assert (
        "REFUSED OVH_APPLICATION_KEY: value is not the expected shape (16 alphanumeric). "
        "len=16 longest-alnum-run=6. Re-copy from OVH and try again."
    ) in err

    # Multiline clipboard mistake keeps exact shape refusal format.
    rc, out, err = _run_main(
        ["ovh-store.py", "OVH_ENDPOINT"],
        stdin=io.StringIO("line1\nline2"),
        env=env,
    )
    assert rc == 1
    assert out == ""
    assert "line1" not in err
    assert "line2" not in err
    assert "len=11 longest-alnum-run=5." in err


@pytest.mark.parametrize(
    ("name", "value", "expected_shape"),
    [
        ("OVH_APPLICATION_KEY", _synth_ak(), "16 alphanumeric"),
        ("OVH_APPLICATION_SECRET", _synth_as(), "32 alphanumeric"),
        ("OVH_CONSUMER_KEY", _synth_ck(), "32 alphanumeric"),
        ("OVH_ENDPOINT", "ovh-us", "ovh-us|ovh-eu|ovh-ca"),
        ("OVH_ENDPOINT", "ovh-eu", "ovh-us|ovh-eu|ovh-ca"),
        ("OVH_ENDPOINT", "ovh-ca", "ovh-us|ovh-eu|ovh-ca"),
    ],
)
def test_happy_path_all_shapes_and_env_allowlist(
    tmp_path: Path, name: str, value: str, expected_shape: str
) -> None:
    capture = tmp_path / "captured.txt"
    bin_dir = tmp_path / "bin"
    _make_fake_secretspec(
        bin_dir,
        f"""
        {{
            printf 'ARGV:'
            for a in "$@"; do printf '|%s' "$a"; done
            printf '\\nSTDIN:'
            cat
            printf '\\nENV_LEAK:%s\\n' "${{LD_PRELOAD:-}}${{PYTHONPATH:-}}${{SUDO_ASKPASS:-}}${{LEAKED_SECRET:-}}"
            printf 'ENV_HOME:%s\\n' "${{HOME:-}}"
        }} > "{capture}"
        exit 0
        """,
    )
    env = _clean_base_env(tmp_path, bin_dir)
    env["LD_PRELOAD"] = "/tmp/evil.so"
    env["PYTHONPATH"] = "/tmp/evilpy"
    env["SUDO_ASKPASS"] = "/tmp/askpass"
    env["LEAKED_SECRET"] = _join("top", "Secret", "Env999")

    rc, out, err = _run_main(
        ["ovh-store.py", name],
        stdin=io.StringIO(f"  \t{value}\r\n"),
        env=env,
    )
    assert rc == 0
    assert err == ""
    assert out.strip() == f"OK {name}: stored, len={len(value)}, shape={expected_shape}"
    if name != "OVH_ENDPOINT":
        assert value not in out

    recorded = capture.read_text(encoding="utf-8")
    assert f"ARGV:|set|{name}|--reason|{MOD.DEFAULT_REASON}\n" in recorded
    assert f"STDIN:{value}\n" in recorded
    assert "ENV_LEAK:\n" in recorded
    assert f"ENV_HOME:{tmp_path}\n" in recorded


def test_cli_end_to_end_via_subprocess(tmp_path: Path) -> None:
    bin_dir = tmp_path / "bin"
    out_file = tmp_path / "stored.txt"
    _make_fake_secretspec(
        bin_dir,
        f"""
        cat > "{out_file}"
        exit 0
        """,
    )
    ak = _synth_ak()
    env = _clean_base_env(tmp_path, bin_dir)
    proc = subprocess.run(
        [sys.executable, str(SCRIPT_PATH), "OVH_APPLICATION_KEY"],
        input=f"{ak}\n",
        text=True,
        capture_output=True,
        env=env,
        timeout=15,
        check=False,
    )
    assert proc.returncode == 0
    assert proc.stderr == ""
    assert proc.stdout.strip() == "OK OVH_APPLICATION_KEY: stored, len=16, shape=16 alphanumeric"
    assert ak not in proc.stdout
    assert out_file.read_text(encoding="utf-8") == ak


# --- Bounded stdin I/O & raw stdin controls ---


def test_stdin_bounds_utf8_and_regular_file_fast_reject(tmp_path: Path) -> None:
    env = _clean_base_env(tmp_path, tmp_path / "bin")

    # Regular file > MAX_STDIN_BYTES rejected cleanly via fstat before reading.
    big_file = tmp_path / "big.txt"
    big_file.write_bytes(b"A" * (MOD.MAX_STDIN_BYTES + 1024))
    with big_file.open("r", encoding="utf-8") as fh:
        rc, out, err = _run_main(["ovh-store.py", "OVH_APPLICATION_KEY"], stdin=fh, env=env)
    assert rc == 1
    assert out == ""
    assert "exceeds maximum allowed size" in err

    # Binary pipe > MAX_STDIN_BYTES rejected cleanly.
    big_buf = io.TextIOWrapper(io.BytesIO(b"A" * (MOD.MAX_STDIN_BYTES + 1)), encoding="utf-8")
    rc, _out, err = _run_main(["ovh-store.py", "OVH_APPLICATION_KEY"], stdin=big_buf, env=env)
    assert rc == 1
    assert "exceeds maximum allowed size" in err

    # Invalid UTF-8 bytes on binary stdin rejected cleanly (no unhandled traceback).
    bad_utf8 = io.TextIOWrapper(io.BytesIO(b"\xff\xfe\xfd"), encoding="utf-8")
    rc, _out, err = _run_main(["ovh-store.py", "OVH_APPLICATION_KEY"], stdin=bad_utf8, env=env)
    assert rc == 1
    assert "not valid UTF-8" in err

    # Text stream (StringIO) oversize by bytes (multi-byte UTF-8) and lone surrogate.
    wide = io.StringIO("\u00e9" * (MOD.MAX_STDIN_BYTES // 2 + 10))
    rc, _out, err = _run_main(["ovh-store.py", "OVH_APPLICATION_KEY"], stdin=wide, env=env)
    assert rc == 1
    assert "exceeds maximum allowed size" in err

    surr = io.StringIO(_synth_ak() + "\ud800")
    rc, _out, err = _run_main(["ovh-store.py", "OVH_APPLICATION_KEY"], stdin=surr, env=env)
    assert rc == 1
    assert "lone UTF-16 surrogates" in err

    # Unavailable stdin.
    with pytest.raises(ValueError, match="unavailable"):
        MOD._read_stdin_bounded(None)


@pytest.mark.parametrize(
    "bad_raw",
    [
        "\x00" + _synth_ak(),
        _synth_ak() + "\x00",
        "\x1b[31m" + _synth_ak() + "\x1b[0m",
        "\x9b31m" + _synth_ak(),
        "\x85" + _synth_ak(),
        "\x1c" + _synth_ak(),
        _synth_ak() + "\u200b",
        _synth_ak() + "\u202e",
        _synth_ak() + "\u2028",
        _synth_ak() + "\u2029",
        "\u00a0" + _synth_ak(),
    ],
)
def test_raw_stdin_rejects_controls_ansi_invisible_and_nbsp(tmp_path: Path, bad_raw: str) -> None:
    env = _clean_base_env(tmp_path, tmp_path / "bin")
    rc, out, err = _run_main(
        ["ovh-store.py", "OVH_APPLICATION_KEY"],
        stdin=io.StringIO(bad_raw),
        env=env,
    )
    assert rc == 1
    assert out == ""
    assert _synth_ak() not in err
    assert err.startswith("REFUSED OVH_APPLICATION_KEY:")


# --- Strict type, control-char, HOME, PATH, and timeout validation ---


def test_has_forbidden_char_rejects_all_c0_including_tab_lf_cr_and_unicode() -> None:
    for code in list(range(0x20)) + list(range(0x7F, 0xA0)):
        assert MOD._has_forbidden_char(f"a{chr(code)}b") is True, f"missed U+{code:04X}"
    for ch in ("\t", "\n", "\r", "\u200b", "\ufeff", "\u202e", "\u2028", "\u2029", "\ud800", "\udfff"):
        assert MOD._has_forbidden_char(ch) is True
    assert MOD._has_forbidden_char("plain ASCII text 123") is False


def test_shapes_anchors_reject_trailing_newline() -> None:
    for name, val in (
        ("OVH_APPLICATION_KEY", _synth_ak()),
        ("OVH_APPLICATION_SECRET", _synth_as()),
        ("OVH_CONSUMER_KEY", _synth_ck()),
        ("OVH_ENDPOINT", "ovh-us"),
    ):
        pattern, _desc = MOD.SHAPES[name]
        assert pattern.match(val) is not None
        assert pattern.match(val + "\n") is None
        with pytest.raises(ValueError):
            MOD._validate_credential_value(name, val + "\n")
        with pytest.raises(ValueError):
            MOD._validate_credential_value(name, _StrSub(val))


@pytest.mark.parametrize(
    "bad_timeout",
    [
        True,
        False,
        None,
        "10",
        _IntSub(5),
        _FloatSub(5.0),
        0,
        0.0,
        -1,
        -0.1,
        600.1,
        1e9,
        10**400,
        float("nan"),
        float("inf"),
        float("-inf"),
    ],
)
def test_validate_timeout_strict_exact_types_and_bounds(bad_timeout: Any) -> None:
    with pytest.raises(ValueError):
        MOD._validate_timeout(bad_timeout)


def test_validate_timeout_accepts_valid_values() -> None:
    assert MOD._validate_timeout(1) == 1.0
    assert MOD._validate_timeout(0.5) == 0.5
    assert MOD._validate_timeout(600.0) == 600.0


def test_validate_home_and_path_rules(tmp_path: Path) -> None:
    # Accept /tmp/a..b (double dots inside filename, not a '..' segment).
    assert MOD._validate_home("/tmp/a..b") == "/tmp/a..b"
    assert MOD._validate_path_list("/tmp/a..b:/usr/bin") == "/tmp/a..b:/usr/bin"

    for bad_home in (
        "",
        "relative/dir",
        " /tmp/spaced",
        "/tmp/spaced ",
        "/tmp/../etc",
        "../etc",
        "/tmp/bad\x00home",
        "/tmp/bad\nhome",
        "/tmp/bad\thome",
        "/tmp/bad\rhome",
        "/tmp/bad\x1b[31mhome",
        "/tmp/bad\x85home",
        "/tmp/bad\u200bhome",
        _StrSub("/tmp/ok"),
        123,
        None,
    ):
        with pytest.raises(ValueError):
            MOD._validate_home(bad_home)

    with pytest.raises(ValueError, match="PATH"):
        MOD._validate_path_list("/usr/bin:/tmp/../evil")

    # Relative '.' / empty PATH entry must never execute ./sudo-secretspec.
    cwd_bin = _make_fake_secretspec(tmp_path, "exit 0\n")
    assert cwd_bin.is_file()
    with pytest.raises(ValueError, match="not found"):
        MOD._resolve_secretspec_binary({"PATH": ".:relative/bin:"})

    # Symlink to a regular executable (NixOS/Homebrew pattern) is accepted.
    real_dir = tmp_path / "store"
    link_dir = tmp_path / "swbin"
    real_bin = _make_fake_secretspec(real_dir, "exit 0\n")
    link_dir.mkdir()
    link_bin = link_dir / "sudo-secretspec"
    os.symlink(real_bin, link_bin)
    assert MOD._resolve_secretspec_binary({"PATH": str(link_dir)}) == str(link_bin)


# --- Safe subprocess execution, BrokenPipe, timeout, output cap, killpg guard ---


def test_subprocess_broken_pipe_secret_redaction_and_exit_code(tmp_path: Path) -> None:
    bin_dir = tmp_path / "bin"
    ak = _synth_ak()
    tok = _join("Tok", "Sec", "999")
    auth_echo = _join("Bea", "rer ", tok)
    _make_fake_secretspec(
        bin_dir,
        f"""
        # Exit immediately without reading stdin, echoing secret and ANSI to stderr.
        printf '\\033[31mbroker rejected {ak} with {auth_echo}\\033[0m\\n' >&2
        exit 7
        """,
    )
    env = _clean_base_env(tmp_path, bin_dir)
    rc, out, err = _run_main(
        ["ovh-store.py", "OVH_APPLICATION_KEY"],
        stdin=io.StringIO(ak),
        env=env,
    )
    assert rc == 7
    assert out == ""
    assert "\x1b" not in err
    assert ak not in err
    assert tok not in err
    assert "FAILED OVH_APPLICATION_KEY:" in err
    assert "[REDACTED]" in err


def test_subprocess_timeout_kills_process_group(tmp_path: Path) -> None:
    bin_dir = tmp_path / "bin"
    pid_file = tmp_path / "grandchild.pid"
    _make_fake_secretspec(
        bin_dir,
        f"""
        cat >/dev/null
        sleep 30 &
        echo $! > "{pid_file}"
        wait
        """,
    )
    env = _clean_base_env(tmp_path, bin_dir)
    t0 = time.monotonic()
    rc, out, err = _run_main(
        ["ovh-store.py", "OVH_ENDPOINT"],
        stdin=io.StringIO("ovh-us"),
        env=env,
        timeout=0.4,
    )
    dt = time.monotonic() - t0
    assert rc == 124
    assert out == ""
    assert "timed out" in err
    assert dt < 5.0

    if pid_file.exists():
        gc_pid = int(pid_file.read_text(encoding="utf-8").strip())
        deadline = time.monotonic() + 1.0
        alive = True
        while time.monotonic() < deadline:
            try:
                os.kill(gc_pid, 0)
            except ProcessLookupError:
                alive = False
                break
            time.sleep(0.05)
        assert not alive, "grandchild process was not killed with process group"


def test_subprocess_output_cap_kills_flooding_child(tmp_path: Path) -> None:
    bin_dir = tmp_path / "bin"
    _make_fake_secretspec(
        bin_dir,
        """
        cat >/dev/null
        dd if=/dev/zero bs=4096 count=128 2>/dev/null | tr '\\0' 'x' >&2
        exit 1
        """,
    )
    env = _clean_base_env(tmp_path, bin_dir)
    rc, out, err = _run_main(
        ["ovh-store.py", "OVH_ENDPOINT"],
        stdin=io.StringIO("ovh-us"),
        env=env,
        timeout=5.0,
    )
    assert rc == 1
    assert out == ""
    assert "exceeded" in err


def test_subprocess_signal_exit_code_mapped_to_128_plus_sig(tmp_path: Path) -> None:
    bin_dir = tmp_path / "bin"
    _make_fake_secretspec(
        bin_dir,
        """
        cat >/dev/null
        kill -TERM $$
        """,
    )
    env = _clean_base_env(tmp_path, bin_dir)
    rc, out, err = _run_main(
        ["ovh-store.py", "OVH_ENDPOINT"],
        stdin=io.StringIO("ovh-us"),
        env=env,
        timeout=5.0,
    )
    assert rc == 128 + signal.SIGTERM
    assert out == ""
    assert "FAILED OVH_ENDPOINT:" in err


def test_kill_process_group_guards_invalid_pids() -> None:
    class _FakeProc:
        def __init__(self, pid: Any) -> None:
            self.pid = pid

        def poll(self) -> int | None:
            return None

        def wait(self, timeout: float | None = None) -> int:
            return 0

    with mock.patch.object(MOD.os, "killpg") as killpg_mock:
        for bad_pid in (None, 0, 1, -1, -42, True, False, "123", _IntSub(99999)):
            MOD._kill_process_group(_FakeProc(bad_pid))
        killpg_mock.assert_not_called()


# --- Diagnostic sanitizer coverage, idempotence, and O(N) benchmarks ---


def _assert_sanitized_idempotent(
    raw: str,
    *,
    must_redact: tuple[str, ...] = (),
    must_keep: tuple[str, ...] = (),
) -> str:
    out1 = MOD.sanitize_diagnostic(raw)
    out2 = MOD.sanitize_diagnostic(out1)
    assert out2 == out1, f"not idempotent: {out1!r} -> {out2!r}"
    for secret in must_redact:
        assert secret not in out1, f"leaked {secret!r} in {out1!r}"
    for keep in must_keep:
        assert keep in out1, f"lost {keep!r} in {out1!r}"
    return out1


def test_sanitizer_preserves_benign_strings_verbatim() -> None:
    benign = (
        "git@github.com:owner/repo.git",
        "https://example.com/path?foo=bar&page=2",
        "https://example.com/@alice/post",
        "mailto:alice@example.com",
        "exit code=0 status=ok",
        "python -u script.py",
        "adb --user 0",
        _join("error using ", "Bea", "rer [REDACTED] for call"),
        _join("got ", "Bas", "ic [REDACTED] failure"),
        "[REDACTED]",
    )
    for text in benign:
        assert MOD.sanitize_diagnostic(text) == text


def test_sanitizer_22_ansi_c1_controls_including_8bit_and_index0() -> None:
    cases: list[tuple[str, str]] = [
        ("\x1b[31mred\x1b[0m", "red"),
        ("a\x1b[1;38;5;196mok\x1b[0mb", "aokb"),
        ("\x1b[?25lvis\x1b[?25h", "vis"),
        ("\x9b31mred8\x9b0m", "red8"),
        ("x\x9b?25hy", "xy"),
        ("\x1b]0;title\x07ok", "ok"),
        ("\x1b]8;;https://evil.test\x1b\\link\x1b]8;;\x1b\\", "link"),
        ("\x1b]0;title\x9cok", "ok"),
        ("\x9d0;title\x07ok", "ok"),
        ("\x9d0;title\x9cok", "ok"),
        ("\x9d0;title\x1b\\ok", "ok"),
        ("\x1bP+q544e\x1b\\ok", "ok"),
        ("\x90+q544e\x9cok", "ok"),
        ("\x1bXsecret\x1b\\ok", "ok"),
        ("\x98secret\x9cok", "ok"),
        ("\x1b^priv\x1b\\ok", "ok"),
        ("\x9epriv\x9cok", "ok"),
        ("\x1b_app\x1b\\ok", "ok"),
        ("\x9fapp\x9cok", "ok"),
        ("\x1b7\x1b8\x1bc\x1bM\x1b(Bok", "ok"),
        ("\x00\x01\x07\x08\x0b\x0c\x1f\x7f\x80\x85\x8d\x9c\u200b\ufeff\u202e\ud800ok", "ok"),
        (r"\x1b[31m\x9b32m\x1b]0;t\x07\x9d0;t\x9c\u001b[0mok", "ok"),
    ]
    assert len(cases) == 22
    for raw, expected in cases:
        out = _assert_sanitized_idempotent(raw)
        assert out == expected
    assert MOD.sanitize_diagnostic("a\r\nb\rc\u2028d\u2029e") == "a\nb\nc\nd\ne"


def test_sanitizer_pem_putty_and_der() -> None:
    pem_body = _join("b3Blbn", "NzaC1r", "ZXktdj", "EAAAAA", "BG5vbm", "U=")
    pem_priv = _join(
        "-----", "BEGIN ", "OPENSSH ", "PRI", "VATE", " KEY", "-----\n",
        pem_body, "\n",
        "-----", "END ", "OPENSSH ", "PRI", "VATE", " KEY", "-----",
    )
    _assert_sanitized_idempotent(
        f"err {pem_priv} end",
        must_redact=(pem_body,),
        must_keep=("[REDACTED]", "end"),
    )
    pem_long_label = _join(
        "-----", "BEGIN ", "A" * 60, " ", "PRI", "VATE", " KEY", "-----\n",
        "SecretBodyLine123\n",
        "-----", "END ", "A" * 60, " ", "PRI", "VATE", " KEY", "-----",
    )
    _assert_sanitized_idempotent(pem_long_label, must_redact=("SecretBodyLine123",))

    # Public certificate preserved.
    pem_pub = _join(
        "-----", "BEGIN CERTIFICATE-----\n",
        "PublicCertLine\n",
        "-----", "END CERTIFICATE-----",
    )
    assert MOD.sanitize_diagnostic(pem_pub) == pem_pub

    putty_ppk = _join(
        "Pu", "TTY-User-Key-File-3: ssh-ed25519\n",
        "Encryption: none\n",
        "Private-Lines: 1\n",
        "PuttyPrivBody999\n",
        "Private-MAC: deadbeef999\n\n",
        "after block",
    )
    _assert_sanitized_idempotent(
        putty_ppk,
        must_redact=("PuttyPrivBody999", "deadbeef999"),
        must_keep=("[REDACTED]", "after block"),
    )

    der_cases = [
        _join("key=", "MI", "I", "EvAIBA", "DANBgk", "qhkiG9", "w0BAQE", "FAASC"),
        _join("der=", "MI", "GHAgEA", "MBMGBy", "qGSM49", "AgEGCC", "qGSM49", "AwEH"),
        _join("ed=", "MC4", "CAQAw", "BQYDK2", "VwBCIE", "INotAR", "ealKey", "1234"),
        _join("ec=", "MHc", "CAQEE", "INotAR", "ealEcK", "eyBody", "123456", "7890"),
        _join("hex=", "3082", "0122", "020100", "a1b2c3d4" * 6),
    ]
    for raw in der_cases:
        _assert_sanitized_idempotent(raw, must_redact=(raw.split("=", 1)[1],), must_keep=("[REDACTED]",))


def test_sanitizer_headers_auth_yaml_json_params_uris_and_red_smug() -> None:
    s1 = _join("SecVal", "Header", "1234")
    header_cases = [
        _join("X-", "Ovh-", "Appli", "cation: ", s1),
        _join("X-", "Ovh-", "Con", "sumer: ", s1),
        _join("X-", "Ovh-", "Signa", "ture: ", s1),
        _join("x-go", "og-api-key: ", s1),
        _join("x-go", "og-signature: ", s1),
        _join("x-go", "og-sig: ", s1),
        _join("x-amz-", "security-token: ", s1),
        _join("x-amz-", "credential: ", s1),
        _join("x-amz-", "signature: ", s1),
        _join("Pri", "vate-Token: ", s1),
        _join("API  ", "Key: ", s1),
        _join('-H "API   ', "Key: ", s1, '" https://example.com'),
        _join('-H "', "Authori", "zation: ", "Bea", "rer ", s1, '" https://example.com'),
        _join("-H 'X-", "Ovh-", "Signa", "ture: ", s1, "' https://example.com"),
        _join("Authori", "zation: ", "Bea", "rer\r\n  ", s1, "\r\nHost: example.com"),
        _join('{\\"Authori', 'zation\\": \\"', "Bea", "rer ", s1, '\\"}'),
    ]
    for raw in header_cases:
        _assert_sanitized_idempotent(raw, must_redact=(s1,), must_keep=("[REDACTED]",))

    # Standalone auth schemes (no .*).
    auth_cases = [
        (_join("Bea", "rer ", "BearTok999", " ok"), "BearTok999"),
        (_join("Bas", "ic ", "dXNlcj", "pwYXNz", " ok"), _join("dXNlcj", "pwYXNz")),
        (_join("To", "ken ", "tok_1234567890", " ok"), "tok_1234567890"),
        (_join("Di", "gest ", 'username="u", response="digResp999"', " ok"), "digResp999"),
        (_join("Ha", "wk ", 'id="i", mac="hawkMac999"', " ok"), "hawkMac999"),
        (
            _join("AWS4-", "HMAC-SHA256 ", "Credential=A/B, Signature=sigHex999", " ok"),
            "sigHex999",
        ),
    ]
    for raw, sec in auth_cases:
        _assert_sanitized_idempotent(raw, must_redact=(sec,), must_keep=("[REDACTED]", "ok"))

    # YAML block scalar & JSON.
    yaml_block = _join("api_", "token: |-\n  lineOneSec123\n  lineTwoSec456\npublic: ok\n")
    _assert_sanitized_idempotent(
        yaml_block,
        must_redact=("lineOneSec123", "lineTwoSec456"),
        must_keep=("api_token: [REDACTED]", "public: ok"),
    )

    # Query, matrix, fragment, bare params, next=, =//, authorization=, url=...?otp=<S>.
    param_cases = [
        (_join("https://example.com/a?k", "ey=", "KeyVal123", "&x=1"), "KeyVal123"),
        (_join("https://example.com/app;jse", "ssionid=", "JSessVal456", ";v=1"), "JSessVal456"),
        (_join("https://example.com/cb#acc", "ess_token=", "FragTok789", "&s=1"), "FragTok789"),
        (_join("o", "tp=998877 to", "tp=665544 auth_", "code=CodeVal333 hm", "ac=HmacVal444 x_goog_", "sig=GsigVal555"), "HmacVal444"),
        (_join("authori", "zation=", "Bea", "rer ", "AuthEqSec99", " done"), "AuthEqSec99"),
        (_join("ne", "xt=https://alice", ":", "pw991", "@example.com/home"), "pw991"),
        (_join("x=//alice", ":", "pw992", "@example.com/p"), "pw992"),
        (_join("url=https://example.com/auth?o", "tp=", "OtpUrlSec777"), "OtpUrlSec777"),
        (_join("url=https%3A%2F%2Fexample.com%2Fauth%3Fo", "tp%3D", "OtpPctSec654"), "OtpPctSec654"),
        (_join("url=https%253A%252F%252Fexample.com%252Fauth%253Fo", "tp%253D", "OtpPct2Sec321"), "OtpPct2Sec321"),
        (_join('{"url": "https://example.com/auth?o', 'tp=', 'OtpJsonSec888"}'), "OtpJsonSec888"),
    ]
    for raw, sec in param_cases:
        _assert_sanitized_idempotent(raw, must_redact=(sec,), must_keep=("[REDACTED]",))

    # URI userinfo edge cases: uri_user_only_at, slash_only_pw, at_slash_bare.
    for edge_raw in (
        _join("https://only", "user", "@example.com/a"),
        _join("https://user", ":/", "@example.com/a"),
        _join("https://", ":/", "@example.com/a"),
        _join("https://", "/", "@example.com/a"),
        _join("https://user", ":p/w", "@example.com/a"),
    ):
        assert _assert_sanitized_idempotent(edge_raw) == "https://[REDACTED]@example.com/a"

    for bare_at_slash, sec in (
        (_join("alice", "@/", "@", "secAtSlash1", "@example.com"), "secAtSlash1"),
        (_join("secAtSlash2", "@/", "@example.com"), "secAtSlash2"),
        (_join("alice", ":", "pwAtSlash3", "@/host"), "pwAtSlash3"),
    ):
        _assert_sanitized_idempotent(bare_at_slash, must_redact=(sec,), must_keep=("[REDACTED]",))

    # Encoded / backslashed URIs and ALL red_smug_* + [[REDACTED]] + token=//[REDACTED] <S>.
    smug_cases = [
        (_join("https:\\/\\/alice", ":", "secEsc1", "@example.com\\/p"), "secEsc1"),
        (_join("https%3A%2F%2Falice%3A", "secPct1", "%40example.com"), "secPct1"),
        (_join("https%253A%252F%252Falice%253A", "secPct2", "%2540example.com"), "secPct2"),
        (_join("alice", ":", "barePw99", "@example.com"), "barePw99"),
        (_join("https://[REDACTED]", "@/@", "smugSlash9", "@example.com"), "smugSlash9"),
        (_join("https://[REDACTED]", "%40", "smugPct9", "@example.com"), "smugPct9"),
        (_join("https://", "smugRev9", "@[REDACTED]", "@example.com"), "smugRev9"),
        (_join("smugBareRev9", "@[REDACTED]", "@example.com"), "smugBareRev9"),
        (_join("https://[REDACTED] ", "smugSp9", "@example.com"), "smugSp9"),
        (_join("Bea", "rer [REDACTED] ", "SmugBear999"), "SmugBear999"),
        (_join("Bea", "rer //[REDACTED] ", "SmugBearSl99"), "SmugBearSl99"),
        (_join("to", "ken=//[REDACTED] ", "SmugSlashTok99"), "SmugSlashTok99"),
        (_join("to", "ken=[[REDACTED]] ", "SmugDblBr99"), "SmugDblBr99"),
        (_join("to", "ken=[[REDACTED]]"), "[["),
        ("[[REDACTED]]", "[["),
    ]
    for raw, sec in smug_cases:
        _assert_sanitized_idempotent(raw, must_redact=(sec,), must_keep=("[REDACTED]",))
    assert MOD.sanitize_diagnostic(_join("to", "ken=//[REDACTED] ", "SmugSlashTok99")) == "token=[REDACTED]"
    assert MOD.sanitize_diagnostic(_join("to", "ken=[[REDACTED]]")) == "token=[REDACTED]"


def test_sanitizer_cli_flags_and_token_prefixes() -> None:
    cli_cases = [
        (_join("tool --to", "ken ", "tokVal12345"), "tokVal12345"),
        (_join("tool --bea", "rer=", "bearVal12345"), "bearVal12345"),
        (_join("tool --oauth2-", "bearer ", "obVal12345"), "obVal12345"),
        (_join("tool --oauth2-", "bearer=", "obValEq123"), "obValEq123"),
        (_join("tool --api-", "key=", "akVal12345"), "akVal12345"),
        (_join("tool --pass", "word ", "pwVal12345"), "pwVal12345"),
        (_join("tool --proxy-", "user ", "pxUser123"), "pxUser123"),
        (_join("tool --to", "ken //[REDACTED] ", "SmugCli999"), "SmugCli999"),
        (_join("tool -", "u //[REDACTED] ", "SmugCliU99"), "SmugCliU99"),
        (_join("cu", "rl -s -X GET -", "u ", "aliceOnly https://example.com"), "aliceOnly"),
        (_join("cu", "rl -s --us", "er ", "aliceOnly2 https://example.com"), "aliceOnly2"),
        (_join("cu", "rl -", "U ", "proxyOnly https://example.com"), "proxyOnly"),
        (_join("sudo /usr/bin/cu", "rl -", "u ", "alice", ":", "pass123 https://example.com"), "pass123"),
        (_join("python -u script.py; cu", "rl -s -", "u ", "bobSec https://example.com"), "bobSec"),
    ]
    for raw, sec in cli_cases:
        _assert_sanitized_idempotent(raw, must_redact=(sec,), must_keep=("[REDACTED]",))

    mixed = _join("python -u script.py; cu", "rl -s -", "u ", "bobSec https://example.com")
    out_mixed = MOD.sanitize_diagnostic(mixed)
    assert "python -u script.py" in out_mixed
    assert "bobSec" not in out_mixed

    # Confirm pre-filter explicitly includes fine-grained GitHub PAT prefix.
    assert _join("github_", "pat_") in MOD._PREFIX_TRIGGERS

    # Prefixed tokens, Discord 4/4 {17,32}, webhooks, JWT, OVH signature.
    token_cases = [
        _join("github_", "pat_", "11AAAAAA", "01234567", "89abcdef"),
        _join("gh", "p_", "123456", "7890ab", "cdef12", "3456"),
        _join("py", "pi-", "AgEI", "cHlwaS", "5vcmcC", "JDEyMz", "Q1Njc4"),
        _join("S", "G.", "abcde", "fghijk", "1234.", "mnopq", "rstuv", "5678"),
        _join("sk", "-proj-", "123456", "7890ab", "cdef12"),
        _join("AK", "IA", "012345", "6789AB", "CDEF"),
        # Discord 4/4: M (18 chars p1 = M + 17), N (24 chars p1), O (33 chars p1 = O + 32), mfa.
        _join("M", "123456", "789012", "34567.", "AbCdEf.", "abcdef", "ghijkl", "mnopqr", "stuvwx"),
        _join("N", "TIzNDU", "2Nzg5M", "DEyMzQ", "1Njc4.", "AbCdEf.", "abcdef", "ghijkl", "mnopqr", "stuvwx", "yz1234"),
        _join("O", "12345678", "90123456", "78901234", "56789012.", "AbCdEf.", "abcdef", "ghijkl", "mnopqr", "stuvwx", "yz1234"),
        _join("mfa.", "abcdef", "ghijkl", "mnopqr", "stuvwx", "yz1234"),
        _join("ey", "JhbGci", "OiJIUz", "I1NiJ9.", "ey", "JzdWIi", "OiIxMj", "M0In0.", "SflKxw", "RJSMeK", "KF2QT4", "fwpMeJ", "f36POk", "6yJV"),
        _join("https://", "hooks", ".slack", ".com/ser", "vices/T000", "00000/B000", "00000/XXXX", "XXXXXX", "XXXXXXXXXX"),
        _join("https://", "dis", "cord.com/api/", "web", "hooks/123456", "78901234", "5678/abcdef", "1234567890"),
        _join("$1$", "01234567", "89abcdef", "01234567", "89abcdef", "01234567"),
    ]
    for tok in token_cases:
        out = _assert_sanitized_idempotent(f"leaked {tok}.", must_keep=("[REDACTED]",))
        assert tok not in out


def test_sanitizer_linear_time_benchmarks() -> None:
    basic_word = _join("Bas", "ic")
    enc_https = _join("https", "%3A%2F%2F")
    enc2_https = _join("https", "%253A%252F%252F")

    vectors: dict[str, str] = {
        "50k_cli_u": "python " + ("-u a " * 10_000),
        "100k_cli_u": "python " + ("-u a " * 20_000),
        "50k_cli_u_cred": _join("cu", "rl ") + ("-u a " * 10_000),
        "100k_cli_u_cred": _join("cu", "rl ") + ("-u a " * 20_000),
        "50k_basic": f"{basic_word} " + ("a" * 50_000),
        "100k_basic": f"{basic_word} " + ("a" * 100_000),
        "Basic*8k": f"{basic_word} " * 8_000,
        "50k_json_esc": _join('\\"Authori', 'zation\\": \\"') + ("\\\\" * 25_000),
        "50k_query": "https://example.com/p?" + ("a=1&" * 12_500) + _join("to", "ken=", "secret999"),
        "enc_https_bare_at_50k": enc_https + ("a" * 50_000) + "%40host.example",
        "enc_https_bare_at_100k": enc_https + ("a" * 100_000) + "%40host.example",
        "enc_https_bare_at_red_50k": enc_https + ("[REDACTED]" * 5_000) + "%40host.example",
        "enc2_https_bare_at_50k": enc2_https + ("a" * 50_000) + "%2540host.example",
        "https_ats_up_4k": "https://" + (_join("u", ":", "p", "@") * 4_000) + "host.example",
        "https_ats_up_8k": "https://" + (_join("u", ":", "p", "@") * 8_000) + "host.example",
        "http_ats_up_4k": "http://" + (_join("u", ":", "p", "@") * 4_000) + "host.example",
        "http_ats_up_8k": "http://" + (_join("u", ":", "p", "@") * 8_000) + "host.example",
        "dbl_bracket_red": _join("to", "ken=[[REDACTED]]&") + ("[[REDACTED]] " * 2_000),
        "eq_dbl_open_50k": "a=" + ("//" * 25_000) + "@host.example",
        "nested_uri_bomb": ("https://a.example/" * 2_000) + _join("https://u", ":", "p", "@b.example"),
        "pem_no_dashes": _join("-----", "BEGIN ") * 5_000,
        "pem_5950": _join("-----", "BEGIN ", "PRI", "VATE", " KEY", "-----\n") * 5_950,
        "token_dbl_slash_50k": _join("to", "ken=") + ("//" * 25_000) + _join(" s3cr", "3tZ9xQ"),
        "bare_dbl_slash_50k": ("// " * 16_000) + _join("[RED", "ACTED] ", "s3cr", "3tZ9xQ"),
        "bare_dbl_slash_pct_50k": ("%2f%2f" * 8_000)
        + _join(" %5BRED", "ACTED%5D ", "s3cr", "3tZ9xQ"),
        "bare_dbl_slash_open_50k": ("//" * 25_000) + _join(" [RED", "ACTED]"),
        "bare_dbl_slash_brack_50k": ("//" + "[" * 100) * 500 + _join("RED", "ACTED"),
        "bare_dbl_slash_red_rep": ("// " + _join("[RED", "ACTED] ")) * 4_000,
        "api_key_50k": _join("API-", "KEY ") + ("a" * 50_000),
        "api_key_8k": _join("API-", "KEY ") * 8_000,
        "red_slash_chain_4k": _join("ht", "tps://")
        + (_join("[RED", "ACTED]/") * 4_000)
        + _join("s3cr", "3tZ9xQ", "@example.com"),
        "https_ats_sp_4k": _join("ht", "tps://") + ("a@ " * 4_000) + "host.example",
    }

    MOD.sanitize_diagnostic("warmup")

    for name, payload in vectors.items():
        t0 = time.perf_counter()
        out1 = MOD.sanitize_diagnostic(payload)
        dt = time.perf_counter() - t0
        assert dt < 0.06, f"{name} took {dt * 1000:.2f}ms (>= 60ms)"
        out2 = MOD.sanitize_diagnostic(out1)
        assert out2 == out1, f"{name} not idempotent"


def test_sanitizer_wave2_smuggling_and_nocolon_headers() -> None:
    sec = _join("s3cr", "3tZ9", "xQ7m", "K2p")
    sec2 = _join("aN0t", "h3rS", "3cr3", "t99")
    tok_eq = _join("to", "ken=")
    red = _join("[RED", "ACTED]")
    dbl_red = _join("[[RED", "ACTED]]")
    pct_red = _join("%5BRED", "ACTED%5D")
    hp = _join("ht", "tps://")
    enc_hp = _join("ht", "tps%3A%2F%2F")
    enc2_hp = _join("ht", "tps%253A%252F%252F")

    dbl_slash_cases = [
        (_join(tok_eq, "// ", red, " ", sec), _join(tok_eq, red)),
        (_join(tok_eq, "//", red, " ", sec), _join(tok_eq, red)),
        (_join(tok_eq, "// ", red, " ", red, " ", sec), _join(tok_eq, red)),
        (_join(tok_eq, "// ", red, " ", sec, " ", red), _join(tok_eq, red)),
        (_join(tok_eq, red, " // ", red, " ", sec), _join(tok_eq, red)),
        (_join(tok_eq, red, " //", red, " ", sec), _join(tok_eq, red)),
        (_join(tok_eq, "\\/\\/ ", red, " ", sec), _join(tok_eq, red)),
        (_join(tok_eq, "%2f%2f ", red, " ", sec), _join(tok_eq, red)),
        (_join(tok_eq, "%252f%252f ", red, " ", sec), _join(tok_eq, red)),
        (_join(tok_eq, "%2f%2f ", pct_red, " ", sec), _join(tok_eq, red)),
        (
            _join(hp, "example.com?", tok_eq, "// ", red, " ", sec, "&next=ok"),
            _join(hp, "example.com?", tok_eq, red, "&next=ok"),
        ),
        (
            _join(tok_eq, "// ", red, " ", sec, " ", hp, "example.com"),
            _join(tok_eq, red, " ", hp, "example.com"),
        ),
        (_join("// ", red, " ", sec), red),
        (_join("//", red, " ", sec), red),
        (_join("//", red, sec), red),
        (_join("// ", red, " ", red, " ", sec), red),
        (_join("// ", red, " ", sec, " ", red), red),
        (_join("// ", red, " // ", red, " ", sec), red),
        (_join("// ", red, " // ", red, " comment"), _join(red, " comment")),
        (_join("// ", dbl_red, " ", sec), red),
        (_join("%2f%2f ", pct_red, " ", sec), red),
        (_join("\\/\\/ ", red, " ", sec), red),
        (_join("//// ", red, " ", sec), red),
        (_join("Bea", "rer // ", red, " ", sec), _join("Bea", "rer ", red)),
        (_join("Bea", "rer // ", red, " ", red, " ", sec), _join("Bea", "rer ", red)),
        (_join("Bea", "rer ", red, " // ", red, " ", sec), _join("Bea", "rer ", red)),
        (_join("To", "ken // ", red, " ", sec), _join("To", "ken ", red)),
        (_join("To", "ken // ", red, " // ", red, " ", sec), _join("To", "ken ", red)),
        (_join("tool --bea", "rer // ", red, " ", sec), _join("tool --bea", "rer ", red)),
        (_join("tool --bea", "rer // ", red, " ", red, " ", sec), _join("tool --bea", "rer ", red)),
        (_join("tool --bea", "rer=// ", red, " ", red, " ", sec), _join("tool --bea", "rer=", red)),
        (_join("tool --to", "ken // ", red, " ", sec), _join("tool --to", "ken ", red)),
        (
            _join("cu", "rl -", "u // ", red, " ", sec, " ", hp, "example.com"),
            _join("cu", "rl -", "u ", red, " ", hp, "example.com"),
        ),
        (
            _join("cu", "rl -", "u ", pct_red, " ", sec, " ", hp, "example.com"),
            _join("cu", "rl -", "u ", red, " ", hp, "example.com"),
        ),
        (_join("cu", "rl -", "u // ", red, " alice:", sec), _join("cu", "rl -", "u ", red)),
    ]
    for raw, expected in dbl_slash_cases:
        out = _assert_sanitized_idempotent(raw, must_redact=(sec,))
        assert out == expected

    uri_smug_cases = [
        (_join(hp, red, "/", sec, "@example.com/a"), _join(hp, red, "@example.com/a")),
        (_join(hp, red, "/@/", sec, "@example.com/a"), _join(hp, red, "@example.com/a")),
        (_join(hp, red, "%2f", sec, "@example.com/a"), _join(hp, red, "@example.com/a")),
        (_join(hp, red, "%2F%40", sec, "%40example.com/a"), _join(hp, red, "%40example.com/a")),
        (_join(hp, red, "\\/", sec, "@example.com/a"), _join(hp, red, "@example.com/a")),
        (
            _join(enc_hp, pct_red, "%2F", sec, "%40example.com/a"),
            _join(enc_hp, red, "%40example.com/a"),
        ),
        (
            _join(enc2_hp, pct_red, "%252f", sec, "%2540example.com/a"),
            _join(enc2_hp, red, "%2540example.com/a"),
        ),
        (_join("\u0130alice%40%2f", sec, "%40example.com/a"), _join(red, "%40example.com/a")),
    ]
    for raw, expected in uri_smug_cases:
        out = _assert_sanitized_idempotent(raw, must_redact=(sec,))
        assert out == expected

    nocolon_cases = [
        (_join("API-", "KEY ", sec), _join("API-", "KEY ", red)),
        (_join("API ", "KEY ", sec), _join("API ", "KEY ", red)),
        (_join("api_", "key ", sec), _join("api_", "key ", red)),
        (_join("API", "KEY ", sec), _join("API", "KEY ", red)),
        (_join("X-API-", "KEY ", sec), _join("X-API-", "KEY ", red)),
        (_join("X_API_", "KEY ", sec), _join("X_API_", "KEY ", red)),
        (_join("X-API", "KEY ", sec), _join("X-API", "KEY ", red)),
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
    ]
    for raw, expected in nocolon_cases:
        out = _assert_sanitized_idempotent(raw, must_redact=(sec, sec2))
        assert out == expected

    benign_extra = [
        _join(hp, red, "@example.com/@alice/post"),
        _join(hp, red, "/path/to/page"),
        _join("a=//", red, "@host.example"),
        _join("Api-", "Key header is missing"),
        _join("X-API-", "Key is invalid"),
        _join("Api", "Key not set"),
        _join("API ", "key rotation needed"),
        _join("to", "ken // comment"),
        _join("// ", red, " comment"),
        _join("// ", red, " // comment"),
        _join("cu", "rl -", "u ", red, " mailto:alice@example.com"),
    ]
    for sample in benign_extra:
        assert MOD.sanitize_diagnostic(sample) == sample
