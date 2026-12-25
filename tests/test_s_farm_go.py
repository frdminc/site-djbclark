from __future__ import annotations

import ast
import importlib.util
import os
import re
import stat
import sys
import time
import types
import unicodedata
import urllib.parse
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
GO_PATH = REPO_ROOT / "tools" / "s-farm" / "go.py"

_SPEC = importlib.util.spec_from_file_location("s_farm_go", GO_PATH)
assert _SPEC is not None and _SPEC.loader is not None
go = importlib.util.module_from_spec(_SPEC)
sys.modules["s_farm_go"] = go
_SPEC.loader.exec_module(go)


class StrSub(str):
    """Subclass of str used to verify exact type(x) is str guards."""


def _join(*parts: str) -> str:
    return "".join(parts)


_SCHEME_HTTPS = _join("ht", "tps", "://")
_SCHEME_HTTP = _join("ht", "tp", "://")
_SCHEME_PG = _join("post", "gres", "://")
_SCHEME_REDIS = _join("re", "dis", "://")
_HDR_AUTH = _join("Author", "ization")
_HDR_PROXY = _join("Proxy-", _HDR_AUTH)
_HDR_COOKIE = _join("Coo", "kie")
_HDR_SET_COOKIE = _join("Set-", _HDR_COOKIE)
_HDR_X_API_KEY = _join("X-API-", "Key")
_HDR_X_AUTH_TOKEN = _join("X-Auth-", "Token")
_SCH_BEARER = _join("Bea", "rer")
_SCH_BASIC = _join("Ba", "sic")
_SCH_DIGEST = _join("Dig", "est")
_SCH_HAWK = _join("Ha", "wk")
_SCH_SIGV4 = _join("AW", "S4-", "HMAC-", "SHA256")
_PEM_OPEN = _join("-" * 5, "BEG", "IN ")
_PEM_CLOSE = _join("-" * 5, "EN", "D ")
_PEM_TAIL_PK = _join("PRI", "VATE ", "KEY", "-" * 5)
_PEM_TAIL_RSA = _join("RS", "A ", _PEM_TAIL_PK)
_K_PW = _join("pass", "word")
_K_CRED = _join("Cred", "ential")
_K_SIG = _join("Signa", "ture")
_K_JSESS = _join("jsess", "ionid")
_K_ID_TOK = _join("id", "_token")
_K_ACC_TOK = _join("access", "_token")
_AWS4_REQ = _join("aw", "s4_", "request")


def _cred_url(
    scheme: str,
    user: str,
    pw: str,
    host: str = "example.com",
    path: str = "/v1",
) -> str:
    return _join(scheme, user, ":", pw, "@", host, path)


def _install_fake_rapidfuzz(monkeypatch: pytest.MonkeyPatch) -> None:
    def _damerau(a: str, b: str) -> int:
        la, lb = len(a), len(b)
        dp = [[0] * (lb + 1) for _ in range(la + 1)]
        for i in range(la + 1):
            dp[i][0] = i
        for j in range(lb + 1):
            dp[0][j] = j
        for i in range(1, la + 1):
            for j in range(1, lb + 1):
                cost = 0 if a[i - 1] == b[j - 1] else 1
                val = min(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + cost)
                if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                    val = min(val, dp[i - 2][j - 2] + 1)
                dp[i][j] = val
        return dp[la][lb]

    def _wratio(a: str, b: str) -> float:
        if not a or not b:
            return 0.0
        dist = _damerau(a, b)
        return max(0.0, 100.0 * (1.0 - dist / max(len(a), len(b))))

    def _extract(
        query: str,
        choices: list[str],
        *,
        scorer: Any,
        processor: Any,
        score_cutoff: float,
        limit: int,
    ) -> list[tuple[str, float, int]]:
        pq = processor(query)
        rows = []
        for idx, item in enumerate(choices):
            score = scorer(pq, processor(item))
            if score >= score_cutoff:
                rows.append((item, score, idx))
        rows.sort(key=lambda r: (-r[1], r[2]))
        return rows[:limit]

    rf_mod = types.ModuleType("rapidfuzz")
    rf_mod.fuzz = types.SimpleNamespace(WRatio=_wratio)
    rf_mod.process = types.SimpleNamespace(extract=_extract)
    rf_mod.utils = types.SimpleNamespace(default_process=lambda s: s.lower().replace("-", " "))
    dist_mod = types.ModuleType("rapidfuzz.distance")
    dist_mod.DamerauLevenshtein = types.SimpleNamespace(distance=_damerau)
    monkeypatch.setitem(sys.modules, "rapidfuzz", rf_mod)
    monkeypatch.setitem(sys.modules, "rapidfuzz.distance", dist_mod)


def _install_fake_fzf_script(tmp_path: Path, body: str) -> Path:
    bin_dir = tmp_path / "fakebin"
    bin_dir.mkdir(exist_ok=True)
    script = bin_dir / "fzf"
    script.write_text(f"#!{sys.executable}\n{body}\n", encoding="utf-8")
    os.chmod(script, 0o755)
    return bin_dir


# --- Matching stages ---


def test_find_exact_glob_and_partial(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(go, "_find_fzf", lambda: None)
    names = ["herdr", "physiboard", "physiboard-spec", "my-chess", "chess-api", "chess"]
    assert go.find("HERDR", names) == ["herdr"]
    assert go.find("physi*", names) == ["physiboard", "physiboard-spec"]
    assert go.find("physiboard?", names) == []
    assert go.find("ches[!x]", names) == ["chess"]
    assert go.find("chess", names) == ["chess"]
    assert go.find("ches", names) == ["chess", "chess-api", "my-chess"]
    assert go.find("x", []) == []


def test_near_miss_typo_and_abbreviation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _install_fake_rapidfuzz(monkeypatch)
    names = ["herdr", "physiboard", "telegrum-service", "site-djbclark"]

    # Empty list must not raise IndexError.
    assert go.near_miss("hredr", []) == []
    # Too short (< 3).
    assert go.near_miss("he", names) == []
    # Single transposition stands alone.
    assert go.near_miss("hredr", names) == ["herdr"]
    # Tie rejected (diff <= 1).
    assert go.near_miss("abx", ["aba", "abb"]) == []
    # Length >= 8 allows distance 2.
    assert go.near_miss("physibaord", names) == ["physiboard"]
    # Typo stage via find().
    assert go.typo("telegrum-servise", names)[0] == "telegrum-service"

    # Abbreviation via fake fzf on PATH, filtering untrusted output.
    fake_bin = _install_fake_fzf_script(
        tmp_path,
        "import sys\n"
        "args = sys.argv[1:]\n"
        "assert '--filter=sdj' in args, args\n"
        "sys.stdout.write('site-djbclark\\n../../etc/passwd\\n')\n",
    )
    monkeypatch.setenv("PATH", str(fake_bin))
    assert go.abbreviation("sdj", names) == ["site-djbclark"]

    # Non-zero exit from fzf returns [].
    fake_bin_miss = _install_fake_fzf_script(
        tmp_path,
        "import sys\nsys.exit(1)\n",
    )
    monkeypatch.setenv("PATH", str(fake_bin_miss))
    assert go.abbreviation("zzz", names) == []

    # Option injection query rejected.
    with pytest.raises(ValueError, match="'-'"):
        go.abbreviation("-exec", names)


def test_glob_linear_against_backtracking() -> None:
    t0 = time.perf_counter()
    assert go._glob_match("a" * 50000, "*a" * 50 + "b") is False
    assert (time.perf_counter() - t0) < 0.1
    t1 = time.perf_counter()
    assert go._glob_match("a" * 50000, "*" + "a" * 500 + "b") is False
    assert (time.perf_counter() - t1) < 0.1
    assert go._glob_match("physiboard", "[a-z]*[!0-9]") is True
    assert go._glob_match("unclosed[", "unclosed[") is True


# --- Validation, HOME, dir_fd, topics, scan_src_dirs ---


def test_home_and_path_validation_rejects_unicode_strsub_and_symlinks(
    tmp_path: Path,
) -> None:
    real_home = tmp_path / "real_home"
    real_home.mkdir()
    sym_home = tmp_path / "sym_home"
    sym_home.symlink_to(real_home)

    assert go._validated_home({"HOME": str(real_home)}) == real_home

    bad_chars = [
        "\x00",
        "\x07",
        "\x0a",
        "\x0d",
        "\x1b",
        "\x7f",
        "\x85",
        "\u00ad",
        "\u200b",
        "\u202e",
        "\ufeff",
        "\u2028",
        "\u2029",
        "\ud800",
        "\u2066",
        "\u2069",
    ]
    for ch in bad_chars:
        assert go._has_forbidden_unicode(ch) is True
        with pytest.raises(ValueError):
            go._validated_home({"HOME": f"{real_home}{ch}"})
        with pytest.raises(ValueError):
            go._validate_cli_path(f"{real_home}{ch}", "--src")
        with pytest.raises(ValueError):
            go._validate_query(f"abc{ch}")

    # StrSub and non-str rejected everywhere.
    with pytest.raises(ValueError):
        go._validated_home({"HOME": StrSub(str(real_home))})
    with pytest.raises(ValueError):
        go._validate_cli_path(StrSub(str(real_home)), "--src")
    with pytest.raises(ValueError):
        go._validate_query(StrSub("herdr"))
    with pytest.raises(ValueError):
        go._validate_names([StrSub("herdr")])

    # Empty, whitespace-padded, relative, tilde, traversal, leading dash, symlink.
    for bad_home in ("", f" {real_home}", f"{real_home} ", "rel/dir", "~/x", f"{real_home}/../x"):
        with pytest.raises(ValueError):
            go._validated_home({"HOME": bad_home})
    with pytest.raises(RuntimeError, match="symlink"):
        go._validated_home({"HOME": str(sym_home)})
    with pytest.raises(ValueError):
        go._validate_cli_path("-evil", "--src")
    with pytest.raises(ValueError):
        go._validate_cli_path(f"{real_home}/../escape", "--src")


def test_scan_src_dirs_and_topics_safety(tmp_path: Path) -> None:
    src = tmp_path / "src"
    src.mkdir()
    (src / "alpha").mkdir()
    (src / "Beta").mkdir()
    (src / ".hidden").mkdir()
    (src / "-flagdir").mkdir()
    (src / "plain.txt").write_text("hi\n", encoding="utf-8")
    (src / "sym_dir").symlink_to(src / "alpha")
    os.mkfifo(src / "fifo_entry")

    norm, names = go.scan_src_dirs(src)
    assert norm == str(src)
    assert names == ["alpha", "Beta"]

    sym_src = tmp_path / "sym_src"
    sym_src.symlink_to(src)
    with pytest.raises(RuntimeError, match="symlink"):
        go.scan_src_dirs(sym_src)

    # Farm topics traversal: skips by-*, skips root links, records nested links without following.
    farm = tmp_path / "farm"
    (farm / "by-owner" / "alice").mkdir(parents=True)
    (farm / "by-owner" / "alice" / "alpha").symlink_to(src / "alpha")
    (farm / "ai" / "agents").mkdir(parents=True)
    (farm / "ai" / "agents" / "alpha").symlink_to(src / "alpha")
    (farm / "ai" / "agents" / "dangling").symlink_to(tmp_path / "missing_target")
    (farm / "ai" / "agents" / "bad\tname").symlink_to(src / "alpha")
    (farm / "root_link").symlink_to(src / "alpha")
    (farm / "ai" / "loop").symlink_to(farm)

    mapping = go.topics(farm)
    assert mapping == {"alpha": "ai/agents", "dangling": "ai/agents", "loop": "ai"}
    assert go.topics(tmp_path / "absent_farm") == {}

    sym_farm = tmp_path / "sym_farm"
    sym_farm.symlink_to(farm)
    with pytest.raises(RuntimeError, match="symlink"):
        go.topics(sym_farm)

    not_dir_farm = tmp_path / "file_farm"
    not_dir_farm.write_text("x\n", encoding="utf-8")
    with pytest.raises((OSError, RuntimeError)):
        go.topics(not_dir_farm)


# --- Subprocess _run_fzf and choose ---


def test_run_fzf_bounds_replace_large_stdin_broken_pipe_and_env(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("FZF_DEFAULT_OPTS", "--bind=enter:execute(echo pwned)")
    monkeypatch.setenv("FZF_DEFAULT_COMMAND", "id")
    monkeypatch.setenv("SHELL", "/bin/sh")
    monkeypatch.setenv("LD_PRELOAD", "/tmp/evil.so")
    monkeypatch.setenv("HOME", "bad\u202evalue")
    env = go._safe_subprocess_env()
    for blocked in ("FZF_DEFAULT_OPTS", "FZF_DEFAULT_COMMAND", "SHELL", "LD_PRELOAD", "HOME"):
        assert blocked not in env

    # errors="replace" on invalid UTF-8
    rc, out, err = go._run_fzf(
        [
            sys.executable,
            "-c",
            "import sys; sys.stdout.buffer.write(b'ok\\xff'); sys.stderr.buffer.write(b'er\\xfe')",
        ],
        "",
        timeout=5.0,
    )
    assert rc == 0
    assert out == "ok\ufffd"
    assert err == "er\ufffd"

    # Large stdin (> 100 KiB) writes without deadlock.
    big = "line\n" * 25000
    rc, out, _ = go._run_fzf(
        [sys.executable, "-c", "import sys; print(len(sys.stdin.read()))"],
        big,
        timeout=5.0,
    )
    assert rc == 0 and int(out.strip()) == len(big)

    # Child exiting early before draining stdin must not crash with BrokenPipeError.
    rc, out, _ = go._run_fzf(
        [sys.executable, "-c", "print('done')"],
        big,
        timeout=5.0,
    )
    assert rc == 0 and out.strip() == "done"

    # Timeout kills child.
    with pytest.raises(RuntimeError, match="timed out"):
        go._run_fzf([sys.executable, "-c", "import time; time.sleep(5)"], "", timeout=0.15)

    # Output overflow kills child.
    with pytest.raises(RuntimeError, match="output exceeded"):
        go._run_fzf(
            [sys.executable, "-c", "print('a' * 50000)"],
            "",
            timeout=5.0,
            max_bytes=1024,
        )

    # Input overflow rejected before spawn.
    with pytest.raises(RuntimeError, match="input exceeded"):
        go._run_fzf([sys.executable, "-c", "pass"], "a" * 2048, timeout=5.0, max_input_bytes=1024)

    # Bad timeout / argv / executable checks.
    for bad_to in (True, False, 0, 0.0, -1, float("nan"), float("inf"), float("-inf"), 10**400, "5"):
        with pytest.raises(ValueError):
            go._validate_timeout(bad_to)
    with pytest.raises(ValueError):
        go._run_fzf(["relative_bin"], "", timeout=1.0)
    with pytest.raises(ValueError):
        go._run_fzf(["-flag"], "", timeout=1.0)
    with pytest.raises(ValueError):
        go._run_fzf([sys.executable, StrSub("-c"), "pass"], "", timeout=1.0)
    with pytest.raises(ValueError):
        go._run_fzf([sys.executable, "-c", "pass"], StrSub("hi"), timeout=1.0)

    # _find_fzf rejects relative or non-regular executables.
    monkeypatch.setattr(go.shutil, "which", lambda _name: "fzf")
    with pytest.raises(RuntimeError):
        go._find_fzf()
    monkeypatch.setattr(go.shutil, "which", lambda _name: "-fzf")
    with pytest.raises(ValueError):
        go._find_fzf()


def test_choose_and_main_contracts(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    src = tmp_path / "src"
    farm = tmp_path / "farm"
    (src / "chess").mkdir(parents=True)
    (src / "chess-api").mkdir(parents=True)
    (farm / "games").mkdir(parents=True)
    (farm / "games" / "chess").symlink_to(src / "chess")

    # Missing fzf -> prints candidates to stderr and exits 1.
    monkeypatch.setattr(go, "_find_fzf", lambda: None)
    with pytest.raises(SystemExit) as exc:
        go.choose("ches", ["chess", "chess-api"], farm)
    assert exc.value.code == 1
    assert "2 matches for 'ches'" in capsys.readouterr().err

    # Valid selection via fake fzf script; confirms FZF_DEFAULT_OPTS stripped.
    monkeypatch.setenv("FZF_DEFAULT_OPTS", "--bad")
    fake_bin = _install_fake_fzf_script(
        tmp_path,
        "import os, sys\n"
        "assert 'FZF_DEFAULT_OPTS' not in os.environ\n"
        "assert '--delimiter=\\\\t' in sys.argv, sys.argv\n"
        "lines = sys.stdin.read().splitlines()\n"
        "assert any('games' in ln for ln in lines), lines\n"
        "sys.stdout.write(lines[0] + '\\n')\n",
    )
    monkeypatch.setenv("PATH", str(fake_bin))
    monkeypatch.setattr(go, "_find_fzf", lambda: str(fake_bin / "fzf"))
    assert go.choose("ches", ["chess", "chess-api"], farm) == "chess"

    # Cancelled fzf -> exit 130.
    cancel_bin = _install_fake_fzf_script(tmp_path, "import sys\nsys.exit(130)\n")
    monkeypatch.setattr(go, "_find_fzf", lambda: str(cancel_bin / "fzf"))
    with pytest.raises(SystemExit) as exc2:
        go.choose("ches", ["chess", "chess-api"], farm)
    assert exc2.value.code == 130

    # Tampered stdout not in candidate list -> RuntimeError.
    tamper_bin = _install_fake_fzf_script(tmp_path, "print('evil_escape\\tfoo')\n")
    monkeypatch.setattr(go, "_find_fzf", lambda: str(tamper_bin / "fzf"))
    with pytest.raises(RuntimeError, match="candidate list"):
        go.choose("ches", ["chess", "chess-api"], farm)

    # main() exact match -> exit 0, prints path.
    go.main(["--src", str(src), "--farm", str(farm), "chess"])
    assert capsys.readouterr().out.strip() == str(src / "chess")

    # main() --list -> exit 0 with matches, exit 1 on no match.
    with pytest.raises(SystemExit) as exc3:
        go.main(["--src", str(src), "--farm", str(farm), "--list", "ches"])
    assert exc3.value.code == 0
    assert capsys.readouterr().out.splitlines() == ["chess", "chess-api"]

    monkeypatch.setattr(go, "_find_fzf", lambda: None)
    _install_fake_rapidfuzz(monkeypatch)
    with pytest.raises(SystemExit) as exc4:
        go.main(["--src", str(src), "--farm", str(farm), "--list", "zzzzzz"])
    assert exc4.value.code == 1

    with pytest.raises(SystemExit) as exc5:
        go.main(["--src", str(src), "--farm", str(farm), "zzzzzz"])
    assert exc5.value.code == 1
    assert "no recipe and no directory" in capsys.readouterr().err

    # Invalid query / option injection / StrSub -> exit 2.
    with pytest.raises(SystemExit) as exc6:
        go.main(["--src", str(src), "--farm", str(farm), "--", "-evil"])
    assert exc6.value.code == 2
    with pytest.raises(SystemExit) as exc7:
        go.main([StrSub("chess")])
    assert exc7.value.code == 2


# --- Day-1 complete diagnostic sanitizer tests ---


def test_sanitizer_core_secrets_and_extra_url_smuggling_probes() -> None:
    sec = "S3cr3tVal987"
    sec2 = "OtherTok654"
    pem_rsa_h = _join(_PEM_OPEN, _PEM_TAIL_RSA)
    pem_rsa_f = _join(_PEM_CLOSE, _PEM_TAIL_RSA)
    pem_gen_h = _join(_PEM_OPEN, _PEM_TAIL_PK)
    pem_gen_f = _join(_PEM_CLOSE, _PEM_TAIL_PK)
    pem_body = _join("MI", "IE", "base", "64", "body", "XYZ")
    akid1 = _join("AK", "IA", "0123", "4567", "89AB", "CDEF")
    akid2 = _join("AS", "IA", "0123", "4567", "89AB", "CDEF")
    gh_tok = _join("gh", "p_", "AbCd", "EfGh", "1234", "5678")
    gh_pat = _join("github", "_pat_", "1234", "5678", "90ab", "cdef")
    sk_tok = _join("s", "k-", "proj-", "test", "0123", "4567", "89ab")
    sk_live_tok = _join("s", "k_li", "ve_", "0123", "4567", "89ab", "cdef")
    sk_test_tok = _join("s", "k_te", "st_", "0123", "4567", "89ab", "cdef")
    xai_tok = _join("xa", "i-", "test", "0123", "4567", "89ab")
    aiza_tok = _join("AI", "za", "0123", "4567", "89ab", "cdef", "GHIJ", "KLMN")
    xox_tok = _join("xo", "xb-", "1234", "5678", "90ab")
    gl_tok = _join("gl", "pat-", "1234", "5678", "90ab")
    ya_tok = _join("ya", "29.", "0123", "4567", "89ab", "cdef", "1234")
    hf_tok = _join("h", "f_", "0123", "4567", "89ab", "cdef", "1234")
    npm_tok = _join("np", "m_", "0123", "4567", "89ab", "cdef", "1234")
    jwt_tok = _join("e", "yJ", "hbGciOi", "JIUzI1", ".", "e", "yJ", "zdWIiOiIxMjM", ".SflKxw", "RJSMeKK")
    slack_wh = _join("hooks.", "slack.", "com/", "serv", "ices/", "T000", "/B000/", "XYZ123abc")
    basic_b64 = _join("dXNl", "cjpw", "YXNz", "MTIz")
    sig_scope = _join(akid1, "/2026/s3/", _AWS4_REQ)

    core_probes: list[tuple[str, str, tuple[str, ...]]] = [
        ("uri_https_creds", _cred_url(_SCHEME_HTTPS, "alice", sec), (sec, "alice")),
        ("uri_http_creds", _cred_url(_SCHEME_HTTP, "alice", sec), (sec,)),
        ("uri_pg", _cred_url(_SCHEME_PG, "dbuser", sec, "db.internal:5432", "/app"), (sec,)),
        ("uri_redis", _cred_url(_SCHEME_REDIS, "", sec, "redis.internal:6379", "/0"), (sec,)),
        ("uri_user_only", _join(_SCHEME_HTTPS, sec, "@", "example.com/api"), (sec,)),
        ("uri_empty_pw", _join(_SCHEME_HTTPS, sec, ":@", "example.com/api"), (sec,)),
        ("uri_at_in_pw", _join(_SCHEME_HTTPS, "alice:p@", sec, "@", "example.com/v1"), (sec,)),
        ("slash_only_pw_1", _join(_SCHEME_HTTPS, sec, ":/@", "example.com/v1"), (sec,)),
        ("slash_only_pw_2", _join(_SCHEME_HTTPS, sec, "://@", "example.com/v1"), (sec,)),
        ("slash_only_pw_3", _join(_SCHEME_HTTPS, ":/@", "example.com/v1"), ()),
        ("slash_only_pw_4", _join(_SCHEME_HTTPS, "alice:", sec, "/pw@", "example.com/v1"), (sec,)),
        ("slash_only_pw_5", _join(_SCHEME_HTTPS, "alice:/@", "example.com/a/@b"), ("alice:",)),
        ("redacted_scheme_1", _join("[REDACTED]://", "alice:", sec, "@", "example.com/v1"), (sec,)),
        ("redacted_scheme_2", _join("[REDACTED]://", sec, "@", "example.com/v1"), (sec,)),
        ("redacted_scheme_3", _join("[REDACTED]://", "alice:/@", "example.com/v1"), ("alice:",)),
        ("at_slash_bare_1", _join("alice:", sec, "@/"), (sec,)),
        ("at_slash_bare_2", _join("alice:", sec, "@/path"), (sec,)),
        ("at_slash_bare_3", _join(_SCHEME_HTTPS, "alice:", sec, "@/"), (sec,)),
        ("at_slash_bare_4", _join(_SCHEME_HTTPS, "alice:", sec, "@/path"), (sec,)),
        ("at_slash_bare_5", _join(sec, ":/@/"), (sec,)),
        ("bare_user_pw_host", _join("alice:", sec, "@example.com/path"), (sec,)),
        ("encoded_uri_pct1", urllib.parse.quote(_cred_url(_SCHEME_HTTPS, "alice", sec), safe=""), (sec,)),
        (
            "encoded_uri_pct2",
            urllib.parse.quote(urllib.parse.quote(_cred_url(_SCHEME_HTTPS, "alice", sec), safe=""), safe=""),
            (sec,),
        ),
        (
            "q_next_pct1",
            _join(_SCHEME_HTTPS, "app.example/cb?next=", urllib.parse.quote(_join(_SCHEME_HTTPS, "x.example/?code=", sec, "&ok=1"), safe="")),
            (sec,),
        ),
        ("q_next_pct1_token", _join(_SCHEME_HTTPS, "app.example/cb?token=", sec, "%26next=home"), (sec,)),
        (
            "q_next_pct2",
            _join(_SCHEME_HTTPS, "app.example/cb?next=", urllib.parse.quote(urllib.parse.quote(_join(_SCHEME_HTTPS, "x.example/?code=", sec, "&ok=1"), safe=""), safe="")),
            (sec,),
        ),
        ("bare_q_next_enc_1", _join("code%3D", sec, "%26state%3D", sec2), (sec, sec2)),
        ("kv_pw", _join(_K_PW, "=", sec), (sec,)),
        ("kv_api_key", _join("api_key=", sec), (sec,)),
        ("header_bearer", _join(_HDR_AUTH, ": ", _SCH_BEARER, " ", sec), (sec,)),
        ("header_basic", _join(_HDR_AUTH, ": ", _SCH_BASIC, " ", sec), (sec,)),
        ("header_digest", _join(_HDR_AUTH, ": ", _SCH_DIGEST, ' username="u", response="', sec, '"'), (sec,)),
        ("header_sigv4", _join(_HDR_AUTH, ": ", _SCH_SIGV4, " ", _K_CRED, "=", sig_scope, ", ", _K_SIG, "=", sec), (akid1, sec)),
        ("header_proxy_auth", _join(_HDR_PROXY, ": ", _SCH_BEARER, " ", sec), (sec,)),
        ("header_cookie", _join(_HDR_COOKIE, ": sid=", sec), (sec,)),
        ("header_set_cookie", _join(_HDR_SET_COOKIE, ": sid=", sec, "; HttpOnly"), (sec,)),
        ("standalone_bearer", _join("got ", _SCH_BEARER, " ", sec), (sec,)),
        ("standalone_basic", _join("got ", _SCH_BASIC, " ", basic_b64), (basic_b64,)),
        ("standalone_digest", _join(_SCH_DIGEST, ' username="u", response="', sec, '"'), (sec,)),
        ("standalone_sigv4", _join(_SCH_SIGV4, " ", _K_CRED, "=", akid1, "/r, ", _K_SIG, "=", sec), (akid1, sec)),
        ("pem_rsa", f"{pem_rsa_h}\n{pem_body}\n{pem_rsa_f}", (pem_body,)),
        ("pem_generic", f"{pem_gen_h}\n{pem_body}\n{pem_gen_f}", (pem_body,)),
        ("pem_unterminated", f"{pem_gen_h}\n{pem_body}", (pem_body,)),
        ("pem_mismatch", _join(pem_gen_h, "\n", sec, "\n", _PEM_CLOSE, "OTHER", "-" * 5), (sec,)),
        ("prefix_xai", f"err {xai_tok}", (xai_tok,)),
        ("prefix_sk", f"err {sk_tok}", (sk_tok,)),
        ("prefix_aiza", f"err {aiza_tok}", (aiza_tok,)),
        ("prefix_akid1", f"err {akid1}", (akid1,)),
        ("prefix_akid2", f"err {akid2}", (akid2,)),
        ("prefix_ghp", f"err {gh_tok}", (gh_tok,)),
        ("prefix_gh_pat", f"err {gh_pat}", (gh_pat,)),
        ("prefix_slack", f"err {xox_tok}", (xox_tok,)),
        ("prefix_slack_wh", f"err {slack_wh}", ("XYZ123abc",)),
        ("prefix_gitlab", f"err {gl_tok}", (gl_tok,)),
        ("prefix_ya29", f"err {ya_tok}", (ya_tok,)),
        ("prefix_hf", f"err {hf_tok}", (hf_tok,)),
        ("prefix_npm", f"err {npm_tok}", (npm_tok,)),
        ("prefix_jwt", f"err {jwt_tok}", (jwt_tok,)),
    ]

    enc_frag = urllib.parse.quote(_join("#", _K_ID_TOK, "=", sec), safe="")
    enc_frag2 = urllib.parse.quote(enc_frag, safe="")
    enc_q = urllib.parse.quote(_join(_K_ACC_TOK, "=", sec), safe="")
    enc_cred = urllib.parse.quote(_cred_url(_SCHEME_HTTPS, "alice", sec, "example.test", "/p"), safe="")
    enc_next_frag = urllib.parse.quote(_join(_SCHEME_HTTPS, "example.com/#", _K_ID_TOK, "=", sec), safe="")
    extra_probes: list[tuple[str, str, tuple[str, ...]]] = [
        ("auth_quoted_1", _join('{"', _HDR_AUTH, '": "', _SCH_BEARER, " ", sec, '", "ok": 1}'), (sec,)),
        ("auth_quoted_2", _join("{'", _HDR_PROXY, "': '", _SCH_BASIC, " ", sec, "', 'ok': 1}"), (sec,)),
        ("auth_quoted_3", _join('{"', _HDR_AUTH.lower(), '":"', _SCH_DIGEST, ' username=\\"u\\", response=\\"', sec, '\\""}'), (sec,)),
        ("auth_json_esc_1", _join('{\\"', _HDR_AUTH, '\\": \\"', _SCH_BEARER, " ", sec, '\\", \\"ok\\": 1}'), (sec,)),
        ("auth_json_esc_2", _join('{\\"', _HDR_PROXY, '\\":\\"', _SCH_BASIC, " ", sec, '\\"}'), (sec,)),
        ("auth_json_esc_3", _join('\\"', _HDR_AUTH.lower(), '\\":\\"', _SCH_DIGEST, ' username=\\\\\\"u\\\\\\", response=\\\\\\"', sec, '\\\\\\"\\"'), (sec,)),
        ("auth_json_esc_4", _join('{\\\\\\"', _HDR_AUTH, '\\\\\\": \\\\\\"', _SCH_BEARER, " ", sec, '\\\\\\"}'), (sec,)),
        ("smuggle_1", _join(_HDR_AUTH, ": ", _SCH_BEARER, " [REDACTED] ", sec), (sec,)),
        ("smuggle_2", _join(_HDR_AUTH, ": [REDACTED] ", sec), (sec,)),
        ("smuggle_3", _join(_HDR_AUTH, ": ", _SCH_BASIC, " [REDACTED] ", sec), (sec,)),
        ("smuggle_4", _join(_HDR_AUTH, ": ", _SCH_BEARER, " [REDACTED] [REDACTED] ", sec), (sec,)),
        ("smuggle_5", _join(_HDR_AUTH, ": ", _SCH_BEARER, " [REDACTED]]"), ()),
        ("smuggle_6", _join('{"', _HDR_AUTH, '": "', _SCH_BEARER, " [REDACTED] ", sec, '"}'), (sec,)),
        ("smuggle_7", _join('{\\"', _HDR_AUTH, '\\": \\"', _SCH_BEARER, " [REDACTED] ", sec, '\\"}'), (sec,)),
        ("smuggle_8", _join('{\\"', _HDR_AUTH, '\\": \\"[REDACTED] ', sec, '\\"}'), (sec,)),
        ("smuggle_9", _join(_SCH_BEARER, " [REDACTED] ", sec), (sec,)),
        ("smuggle_10", _join(_SCH_BEARER, " [REDACTED]]"), ()),
        ("smuggle_11", _join(_SCHEME_HTTPS, "[REDACTED]:", sec, "@example.com/v1"), (sec,)),
        ("smuggle_12", _join("token=[REDACTED]", sec), (sec,)),
        ("smuggle_13", _join("token=[REDACTED]//", sec), (sec,)),
        ("smuggle_14", _join("token=[REDACTED]]"), ()),
        ("url_sw_1", _join(_SCHEME_HTTPS, "alice@s/w@example.test/p"), ("s/w",)),
        ("url_sw_2", _join(_SCHEME_HTTPS, "s/w@example.test/p"), ("s/w",)),
        ("url_sw_3", _join(_SCHEME_HTTPS, "alice@s.test/w@example.test/p"), ("s.test/w",)),
        ("url_sw_4", _join(_SCHEME_HTTPS, "s.test/w@example.test/p"), ("s.test/w",)),
        ("url_sw_5", _join(_SCHEME_HTTPS, "alice/", sec, "@example.test/p"), (sec,)),
        ("url_chained_1", _join(_SCHEME_HTTPS, "usr://", sec, "@example.test/p"), ("usr", sec)),
        ("url_chained_2", _join(_SCHEME_HTTPS, "usr://@example.test/p"), ("usr",)),
        ("url_chained_3", _join(_SCHEME_HTTPS, "usr://[REDACTED]@example.test/p"), ("usr",)),
        ("jsess_1", _join(_SCHEME_HTTPS, "example.com/app;", _K_JSESS, "=", sec), (sec,)),
        ("jsess_2", _join(_SCHEME_HTTPS, "example.com/app;", _K_JSESS, "=", sec, "?page=2"), (sec,)),
        ("jsess_3", _join(_SCHEME_HTTPS, "example.com/app;", _K_JSESS, "=", sec, ";x=1"), (sec,)),
        ("jsess_pct", _join(_SCHEME_HTTPS, "example.com/app;jsess%69onid=", sec), (sec,)),
        ("enc_frag_1", enc_frag, (sec,)),
        ("enc_frag_2", f"{enc_frag}%26page%3D2", (sec,)),
        ("enc_frag_double", enc_frag2, (sec,)),
        ("enc_q_1", f"?{enc_q}&page=2", (sec,)),
        ("enc_next_cred", f"next={enc_cred}", (sec,)),
        ("enc_next_frag", f"next={enc_next_frag}", (sec,)),
        ("x_api_key_hdr", _join(_HDR_X_API_KEY, ": ", sec), (sec,)),
        ("x_api_key_json", _join('{"', _HDR_X_API_KEY, '": "', sec, '", "ok": 1}'), (sec,)),
        ("x_api_key_json_esc", _join('{\\"', _HDR_X_API_KEY, '\\": \\"', sec, '\\"}'), (sec,)),
        ("x_api_key_lower", _join(_HDR_X_API_KEY.lower(), ": ", sec), (sec,)),
        ("x_api_key_smug_q", _join(_HDR_X_API_KEY, ': "[REDACTED]" ', sec), (sec,)),
        ("x_auth_token_hdr", _join(_HDR_X_AUTH_TOKEN, ": ", sec), (sec,)),
        ("x_auth_token_json", _join('{"', _HDR_X_AUTH_TOKEN, '": "', sec, '", "ok": 1}'), (sec,)),
        ("x_auth_token_kv", _join(_HDR_X_AUTH_TOKEN.lower(), "=", sec), (sec,)),
        ("red_smug_auth_quote", _join(_HDR_AUTH, ': "[REDACTED]" ', sec), (sec,)),
        ("red_smug_auth_squote", _join(_HDR_AUTH, ": '[REDACTED]' ", sec), (sec,)),
        ("red_smug_auth_bquote", _join(_HDR_AUTH, ': "', _SCH_BEARER, ' [REDACTED]" ', sec), (sec,)),
        ("red_smug_auth_q_json", _join('{"', _HDR_AUTH, '": "[REDACTED]" ', sec, ', "ok": 1}'), (sec,)),
        ("red_smug_auth_q_jesc", _join('{\\"', _HDR_AUTH, '\\": \\"[REDACTED]\\" ', sec, "}"), (sec,)),
        ("red_smug_auth_q_dbl", _join(_HDR_AUTH, ': "[[REDACTED]]" ', sec), (sec,)),
        ("red_smug_auth_q_pipe", _join(_HDR_AUTH, ': "[REDACTED]" ', sec, " | ok"), (sec,)),
        ("red_smug_pauth_q", _join(_HDR_PROXY, ': "[REDACTED]" ', sec), (sec,)),
        ("red_smug_bare_dbl", _join(_SCH_BEARER, " [[REDACTED]] ", sec), (sec,)),
        ("dbl_brack_tok", _join("token=[[REDACTED]]", sec), (sec,)),
        ("dbl_brack_tok_3", _join("token=[[[REDACTED]]]", sec), (sec,)),
        ("dbl_brack_tok_pct", _join("token%3D[[REDACTED]]", sec), (sec,)),
        ("dbl_brack_tok_only", "token=[[REDACTED]]", ()),
        ("dbl_brack_tok_pre", _join("token=pre[[REDACTED]]", sec), (sec,)),
        ("yaml_secret", _join("sec", "ret: ", sec), (sec,)),
        ("yaml_secret_q", _join("sec", 'ret: "', sec, '"'), (sec,)),
        ("yaml_secret_sq", _join("sec", "ret: '", sec, "'"), (sec,)),
        ("yaml_secret_multi", _join("host: ok\n", "sec", "ret: ", sec, "\nport: 80"), (sec,)),
        ("yaml_pw", _join(_K_PW, ": ", sec), (sec,)),
        ("yaml_api_key", _join("api_", "key: ", sec), (sec,)),
        ("yaml_token", _join("to", "ken: ", sec), (sec,)),
        ("yaml_secret_dbl", _join("sec", "ret: [[REDACTED]]", sec), (sec,)),
        ("st_sk_live", _join("err ", sk_live_tok), (sk_live_tok,)),
        ("st_sk_test", _join("err ", sk_test_tok), (sk_test_tok,)),
        ("st_hawk", _join(_SCH_HAWK, ' id="h123", mac="', sec, '"'), (sec,)),
        ("st_hawk_q", _join('{"m": "', _SCH_HAWK, ' id=\\"h123\\", mac=\\"', sec, '\\""}'), (sec,)),
        ("two_uris_concat", _join(_SCHEME_HTTPS, "alice:", sec, "@", _SCHEME_HTTPS, "bob:", sec2, "@example.com/p"), ("alice", sec, "bob", sec2)),
        ("bare_at_pair", _join(_SCHEME_HTTPS, "@", _SCHEME_HTTPS, "@"), ()),
        ("uri_proto_rel_1", _join("//alice:", sec, "@example.test/v1"), ("alice", sec)),
        ("uri_proto_rel_2", _join("//", sec, "@example.test/v1"), (sec,)),
        ("uri_proto_rel_3", _join("//alice:", sec, "@/path"), ("alice", sec)),
        ("uri_proto_rel_4", _join("url=//alice:", sec, "@example.test/v1"), ("alice", sec)),
        ("uri_proto_rel_5", _join("//alice:/@example.test/v1"), ("alice:",)),
        ("uri_proto_rel_enc", _join("next=", urllib.parse.quote(_join("//alice:", sec, "@example.test/v1"), safe="")), (sec,)),
        ("uri_proto_rel_pair", _join("//@", "//@"), ()),
        (
            "pfx_discord_m",
            _join(
                "err ",
                "MT",
                "IzND",
                "U2Nzg5",
                "MDEy",
                "MzQ1Njc4",
                ".",
                "AbCd",
                "Ef",
                ".",
                "0123",
                "4567",
                "89ab",
                "cdef",
                "0123",
                "4567",
                "89a",
            ),
            (
                _join(
                    "MT",
                    "IzND",
                    "U2Nzg5",
                    "MDEy",
                    "MzQ1Njc4",
                    ".",
                    "AbCd",
                    "Ef",
                    ".",
                    "0123",
                    "4567",
                    "89ab",
                    "cdef",
                    "0123",
                    "4567",
                    "89a",
                ),
            ),
        ),
        (
            "pfx_discord_o",
            _join(
                "err ",
                "OD",
                "QzMj",
                "EwOTg3",
                "NjU0",
                "MzIxMDk4",
                "AB",
                ".",
                "ZyXw",
                "12",
                ".",
                "fedc",
                "ba98",
                "7654",
                "3210",
                "fedc",
                "ba98",
                "7654",
                "3210",
                "abcdef",
            ),
            (
                _join(
                    "OD",
                    "QzMj",
                    "EwOTg3",
                    "NjU0",
                    "MzIxMDk4",
                    "AB",
                    ".",
                    "ZyXw",
                    "12",
                    ".",
                    "fedc",
                    "ba98",
                    "7654",
                    "3210",
                    "fedc",
                    "ba98",
                    "7654",
                    "3210",
                    "abcdef",
                ),
            ),
        ),
        (
            "pfx_discord_mfa",
            _join("err ", "mf", "a.", "Ab12" * 16),
            (_join("mf", "a.", "Ab12" * 16),),
        ),
        ("bearer_dquote_tok", _join("got ", _SCH_BEARER, ' "', sec, '"'), (sec,)),
        ("bearer_squote_tok", _join("got ", _SCH_BEARER, " '", sec, "'"), (sec,)),
        ("bearer_dquote_esc", _join('{"m": "', _SCH_BEARER, ' \\"', sec, '\\""}'), (sec,)),
        ("basic_dquote_tok", _join("got ", _SCH_BASIC, ' "', basic_b64, '"'), (basic_b64,)),
        ("bearer_dquote_smug", _join(_SCH_BEARER, ' "[REDACTED]" ', sec), (sec,)),
        ("bearer_dquote_unclosed", _join("got ", _SCH_BEARER, ' "', sec), (sec,)),
        ("cli_token_flag", _join("cmd --to", "ken ", sec), (sec,)),
        ("cli_token_flag_q", _join("cmd --to", 'ken "', sec, '"'), (sec,)),
        ("cli_token_flag_sq", _join("cmd --to", "ken '", sec, "'"), (sec,)),
        ("cli_token_flag_esc", _join('{"c": "cmd --to', 'ken \\"', sec, '\\""}'), (sec,)),
        ("cli_token_flag_start", _join("--to", "ken ", sec), (sec,)),
        ("cli_token_flag_dbl", _join("cmd --to", "ken [[REDACTED]]", sec), (sec,)),
        ("cli_pass_flag", _join("cmd --", _K_PW, " ", sec), (sec,)),
        ("cli_secret_flag", _join("cmd --sec", "ret ", sec), (sec,)),
        ("cli_access_token_flag", _join("cmd --access-to", "ken ", sec), (sec,)),
        ("cli_api_key_eq", _join("cmd --api-", "key=", sec), (sec,)),
        ("cli_api_key_eq_q", _join("cmd --api-", 'key="', sec, '"'), (sec,)),
        ("cli_api_key_eq_start", _join("--api-", "key=", sec), (sec,)),
        ("cli_api_key_single_dash", _join("cmd -api-", "key=", sec), (sec,)),
        ("cli_token_eq", _join("cmd --to", "ken=", sec), (sec,)),
    ]

    assert len(core_probes) >= 46
    assert len(extra_probes) >= 15
    for name, raw, forbidden in core_probes + extra_probes:
        out = go.sanitize_diagnostic(raw)
        for frag in forbidden:
            assert frag not in out, f"{name}: leaked {frag!r} in {out!r}"
        assert "]]" not in out, f"{name}: doubled closing bracket in {out!r}"
        assert "[[REDACTED]]" not in out, f"{name}: doubled marker in {out!r}"
        assert go.sanitize_diagnostic(out) == out, f"{name}: not idempotent: {out!r}"

    # Verify trailing non-secret params and slash-@ preservation.
    assert go.sanitize_diagnostic(_join(_SCHEME_HTTPS, "example.com/app;", _K_JSESS, "=", sec, "?page=2")).endswith("?page=2")
    assert go.sanitize_diagnostic(_join(_SCHEME_HTTPS, "example.com/app;", _K_JSESS, "=", sec, ";x=1")).endswith(";x=1")
    assert go.sanitize_diagnostic(f"?{enc_q}&page=2").endswith("&page=2")
    assert go.sanitize_diagnostic(f"{enc_frag}%26page%3D2").endswith("%26page%3D2")
    assert go.sanitize_diagnostic(_join(_SCHEME_HTTPS, "alice@s/@alice/repo")) == _join(_SCHEME_HTTPS, "[REDACTED]@s/@alice/repo")
    assert go.sanitize_diagnostic(_join('"', _HDR_AUTH, ": ", _SCH_BEARER, '"')) == _join('"', _HDR_AUTH, ': [REDACTED]"')
    assert go.sanitize_diagnostic("[token=[[REDACTED]]]") == "[token=[REDACTED]]"
    assert go.sanitize_diagnostic(_join('{"', _HDR_AUTH, '": "[REDACTED]", "ok": 1}')) == _join('{"', _HDR_AUTH, '": "[REDACTED]", "ok": 1}')
    assert go.sanitize_diagnostic(_join(_HDR_AUTH, ': "[REDACTED]"')) == _join(_HDR_AUTH, ': "[REDACTED]"')
    assert go.sanitize_diagnostic(_join("(", _HDR_AUTH, ': "[REDACTED]")')) == _join("(", _HDR_AUTH, ': "[REDACTED]")')
    assert '"ok\\": 1' in go.sanitize_diagnostic(_join('{\\"', _HDR_AUTH, '\\": \\"', _SCH_BEARER, " ", sec, '\\", \\"ok\\": 1}'))
    for benign_extra in (
        "a hawk flew over the ridge",
        "key: value",
        "code: 200",
        "state: ready",
        "session: expired",
        "//example.com/@alice/post",
        "//example.com:8443/@alice/post",
        "///srv/alice@example.com/doc",
        "// comment alice@example.com",
        _join(_SCHEME_HTTPS, "example.com/a//alice@example.com"),
        "cmd --state ready",
        "cmd --code 200",
        "cmd --key value",
        "cmd --token --help",
        _join('{"m": "', _SCH_BEARER, ' ", "ok": 1}'),
        _join('{"m": "', _SCH_BEARER, ' \\"[REDACTED]\\" ok"}'),
        _join("got ", _SCH_BEARER, ' "scheme"'),
        _join("cmd --to", "ken [REDACTED] ", _SCHEME_HTTPS, "example.com"),
        "MyShort.mod.name",
    ):
        assert go.sanitize_diagnostic(benign_extra) == benign_extra
    # Truncation never splits [REDACTED].
    trunc = go.sanitize_diagnostic(_join(_K_PW, "=", sec), max_len=len(_K_PW) + 7)
    assert trunc.endswith("...")
    assert "[RED" not in trunc or "[REDACTED]" in trunc


def test_sanitizer_ansi_controls_bidi_and_line_seps() -> None:
    sequences = [
        ("csi_sgr", "ok\x1b[31;1mred\x1b[0m"),
        ("csi_8bit", "ok\x9b31mred\x9b0m"),
        ("csi_unterm", "ok\x1b[31;1"),
        ("osc_bel", "ok\x1b]0;title\x07done"),
        ("osc_st", "ok\x1b]0;title\x1b\\done"),
        ("osc_8bit", "ok\x9d0;title\x9cdone"),
        ("osc_unterm", "ok\x1b]0;evil"),
        ("dcs_st", "ok\x1bPpayload\x1b\\done"),
        ("dcs_unterm", "ok\x1bPpayload"),
        ("sos_unterm", "ok\x1bXpayload"),
        ("pm_unterm", "ok\x1b^payload"),
        ("apc_unterm", "ok\x1b_payload"),
        ("esc_charset", "ok\x1b(Bdone"),
        ("esc_save", "ok\x1b7done"),
        ("esc_dangling", "ok\x1b"),
        ("c0_controls", "ok\x00\x07\x08\x0b\x0cdone"),
        ("crlf_cr", "a\r\nb\rc"),
        ("del_c1", "ok\x7f\x80\x84\x9cdone"),
        ("nel_x85", "a\x85b"),
        ("line_sep_2028", "a\u2028b"),
        ("para_sep_2029", "a\u2029b"),
        ("bidi_zw_bom_surr", "a\u202e\u200b\ufeff\ud800\u2066\u2069b"),
    ]
    assert len(sequences) == 22
    for name, raw in sequences:
        out = go.sanitize_diagnostic(raw)
        for ch in out:
            assert unicodedata.category(ch) not in {"Cc", "Cf", "Cs", "Zl", "Zp"}, f"{name}: kept {ch!r}"
        assert go.sanitize_diagnostic(out) == out, f"{name}: not idempotent"

    ev = "EvadedTok123"
    for raw in (
        f"to\x1b[31mken={ev}",
        f"to\u200bken={ev}",
        _join(_HDR_AUTH, ": Be\u202earer ", ev),
        _join("ok\u2028", _HDR_AUTH, ": ", _SCH_BEARER, " ", ev),
        _join("ok\x85", _HDR_AUTH, ": ", _SCH_BEARER, " ", ev),
        _join("ht\x1b[0mtps://", "alice:", ev, "@example.com/r"),
    ):
        out = go.sanitize_diagnostic(raw)
        assert ev not in out
        assert go.sanitize_diagnostic(out) == out


def test_sanitizer_benign_preservation() -> None:
    benign = [
        _join(_SCHEME_HTTPS, "example.com/@alice/post"),
        _join(_SCHEME_HTTPS, "example.com:8443/@alice/post"),
        _join(_SCHEME_HTTPS, "example.com/p#alice@example.org"),
        _join(_SCHEME_HTTPS, "example.com/app;foo=bar"),
        "file:///srv/alice@example.com/doc",
        "next=" + urllib.parse.quote(_join(_SCHEME_HTTPS, "example.com/ok"), safe=""),
        "contact support@example.com for details",
        "git@github.com:org/repo.git",
        "mailto:ops@example.com",
        "npm:@scope/pkg",
        "Unauthorized: bad",
        "@alice/repo",
        "#section-2",
        "?page=2&sort=asc",
        "%23section-2",
    ]
    assert len(benign) >= 9
    for sample in benign:
        assert go.sanitize_diagnostic(sample) == sample, sample


def test_sanitizer_adversarial_linear_time() -> None:
    pem_h = _join(_PEM_OPEN, _PEM_TAIL_PK)
    enc_https_at = urllib.parse.quote(_SCHEME_HTTPS + "@", safe="")
    enc2_https_at = urllib.parse.quote(enc_https_at, safe="")
    adv_inputs = [
        "\x1b[31;" * 15000,
        "\x1b]0;" + "a" * 60000,
        "\x1bP" + "a" * 60000,
        "\x1bX" + "a" * 60000,
        "\x1b^" + "a" * 60000,
        "\x1b_" + "a" * 60000,
        "\x1b" * 60000,
        _SCHEME_HTTPS + "a:" * 30000,
        _SCHEME_HTTPS + "a" * 60000 + "@h",
        "://" * 20000,
        "%3A%2F%2F" * 7000,
        "user:" * 12000 + "@/",
        _join(_HDR_AUTH, ": ", _SCH_BEARER, " ") + "a" * 60000,
        _join('{\\"', _HDR_AUTH, '\\": \\"', "a" * 60000),
        "?token=" + "a" * 60000,
        "?next=" + "%26token%3D" * 5000,
        "?token=a&" * 6500,
        "%25" * 16600,
        pem_h * 2500,
        _join(_SCH_BEARER, " ") + "[REDACTED] " * 5000 + "secret",
        "a" * 65000 + _join("s", "k-", "proj-", "0123", "4567", "89ab"),
        "\u200b\u202e\ud800\u2028\u2029\x85" * 10000,
        (_SCHEME_HTTPS + "u://@") * 4000,
        (_SCHEME_HTTPS + "a/@") * 5000,
        "a: " * 16667,
        "token=" + "[" * 50000,
        "token=[[REDACTED]]" * 2800,
        _join(_HDR_AUTH, ': "[REDACTED]" ') + "a" * 50000,
        "M" * 60000,
        _join(_SCH_BEARER, ' "x ') * 5000,
        _join("--to", "ken ") * 6250,
    ]
    assert len(adv_inputs) >= 18
    for idx, sample in enumerate(adv_inputs):
        t0 = time.perf_counter()
        out = go.sanitize_diagnostic(sample)
        dt = time.perf_counter() - t0
        assert dt < 0.1, f"adversarial input #{idx} took {dt:.3f}s (>= 0.1s)"
        assert go.sanitize_diagnostic(out) == out

    bare_at_50k = (_SCHEME_HTTPS + "@") * 5555
    bare_at_100k = (_SCHEME_HTTPS + "@") * 11111
    enc_bare_at_50k = enc_https_at * 2941
    enc_bare_at_100k = enc_https_at * 5882
    enc2_bare_at_50k = enc2_https_at * 2000
    enc2_bare_at_100k = enc2_https_at * 4000
    ats_up_8k = (_SCHEME_HTTPS + "u:p@") * 8000
    assert go._find_uri_auth_limit(bare_at_50k, len(_SCHEME_HTTPS)) == len(_SCHEME_HTTPS) + 6
    for label, sample in (
        ("https_bare_at_50k", bare_at_50k),
        ("https_bare_at_100k", bare_at_100k),
        ("enc_https_bare_at_50k", enc_bare_at_50k),
        ("enc_https_bare_at_100k", enc_bare_at_100k),
        ("enc2_https_bare_at_50k", enc2_bare_at_50k),
        ("enc2_https_bare_at_100k", enc2_bare_at_100k),
        ("https_ats_up_8k", ats_up_8k),
        ("proto_rel_bare_at_50k", "//@" * 16666),
        ("proto_rel_a_50k", "//a" * 16666),
        ("proto_rel_colon_at_50k", "//:@" * 12500),
        ("proto_rel_slashes_50k", "//" * 25000 + "@"),
        ("enc_chained_no_at_50k", "%3A%2F%2Fa" * 5000),
        ("enc_ats_up_50k", urllib.parse.quote(_SCHEME_HTTPS + "u:p@", safe="") * 2272),
    ):
        t0 = time.perf_counter()
        out = go.sanitize_diagnostic(sample)
        dt = time.perf_counter() - t0
        assert dt < 0.08, f"{label} took {dt:.3f}s (>= 0.08s)"
        assert go.sanitize_diagnostic(out) == out


# --- Static hygiene and Python 3.9 AST invariants ---


def test_static_hygiene_and_py39_ast() -> None:
    go_src = GO_PATH.read_text(encoding="utf-8")
    test_src = Path(__file__).read_text(encoding="utf-8")

    go_tree = ast.parse(go_src, filename=str(GO_PATH), feature_version=(3, 9))
    ast.parse(test_src, filename=__file__, feature_version=(3, 9))

    assert not [n for n in ast.walk(go_tree) if isinstance(n, ast.Assert)]
    assert not [
        n
        for n in ast.walk(go_tree)
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id == "isinstance"
    ]

    banned_tokens = [
        _join("# type", ": ignore"),
        _join("# no", "sec"),
        _join("adversary-", "verdict"),
        _join("/", "ho", "me/"),
        _join("/", "Us", "ers/"),
    ]
    id_re = re.compile(r"\b[pb][0-9]+-")
    for label, src in (("go.py", go_src), ("test_s_farm_go.py", test_src)):
        assert src.endswith("\n") and not src.endswith("\n\n"), f"{label}: EOF newline violation"
        for tok in banned_tokens:
            assert tok not in src, f"{label}: contains banned token {tok!r}"
        assert id_re.search(src) is None, f"{label}: contains stray tracking ID"
    assert stat.S_IMODE(os.stat(GO_PATH).st_mode) & 0o111
