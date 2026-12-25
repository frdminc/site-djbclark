"""Tests for skills/report/scripts/reformat_citations.py."""

from __future__ import annotations

import ast
import importlib.util
import json
import os
import pathlib
import stat
import subprocess
import sys
import time
import urllib.parse

import pytest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
SCRIPT_PATH = REPO_ROOT / "skills" / "report" / "scripts" / "reformat_citations.py"
CITE_SUP_PATH = REPO_ROOT / "skills" / "report" / "scripts" / "cite_sup.py"


def _join(*parts: str) -> str:
    return "".join(parts)


def _load_module():
    spec = importlib.util.spec_from_file_location("reformat_citations_mod", SCRIPT_PATH)
    if spec is None or spec.loader is None:
        raise RuntimeError("could not load reformat_citations.py module spec")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


rc_mod = _load_module()


def _sample_six_col_report() -> str:
    return (
        "# Sample Report\n\n"
        "First claim [E0001][E0002] and repeated claim [E0001].\n\n"
        "## Evidence table\n"
        "| id | claim | source | locator | url | tags |\n"
        "|---|---|---|---|---|---|\n"
        "| E0001 | Alpha claim | Alpha Source | p. 1 | https://example.com/a?id=1&ref=2 | tag1 |\n"
        "| E0002 | Beta claim | Beta Source | p. 2 | https://example.com/b | tag2 |\n"
        "| E0003 | Unused claim | Unused Source | p. 3 |  | tag3 |\n"
    )


def _sample_five_col_report() -> str:
    return (
        "# Writer Report\n\n"
        "Finding one [E0927] and two [E0928][E0927].\n\n"
        "## 12. Evidence table\n"
        "| id | claim | source | locator | tags |\n"
        "|---|---|---|---|---|\n"
        "| E0927 | Claim A | Source A | sec 1 | core |\n"
        "| E0928 | Claim B | Source B | sec 2 | aux |\n"
    )


def test_python39_ast_and_no_prod_assert():
    for path in (SCRIPT_PATH, pathlib.Path(__file__)):
        src = path.read_text(encoding="utf-8")
        tree = ast.parse(src, filename=path.name, feature_version=(3, 9))
        if path == SCRIPT_PATH:
            assert not any(isinstance(node, ast.Assert) for node in ast.walk(tree))
            assert "from __future__ import annotations" in src


def test_usage_and_extra_args(capsys):
    assert rc_mod.main([]) == 1
    assert "Usage: python reformat_citations.py <file>" in capsys.readouterr().out
    assert rc_mod.main(["a.md", "b.md"]) == 1
    assert "Usage: python reformat_citations.py <file>" in capsys.readouterr().out


def test_six_column_reformat_and_idempotency(tmp_path, capsys):
    report = tmp_path / "sample-report.md"
    report.write_text(_sample_six_col_report(), encoding="utf-8")

    assert rc_mod.main([str(report)]) == 0
    out = capsys.readouterr().out
    assert "Markers before pass in body: 3" in out
    assert "Cited ids: 2" in out
    assert "Definitions written: 2" in out
    assert "Table rows rewritten: 3" in out

    result = report.read_text(encoding="utf-8")
    assert "[^E0001],[^E0002]" in result
    assert "repeated claim [^E0001]." in result
    assert "| id | claim | source (title, kind, family) | locator | tags |" in result
    assert "| [E0001](https://example.com/a?id=1&ref=2) | Alpha claim | Alpha Source | p. 1 | tag1 |" in result
    assert "| [E0003]() | Unused claim | Unused Source | p. 3 | tag3 |" in result
    assert "## Citation footnotes\n\n\n[^E0001]: Alpha claim" in result
    assert "<https://example.com/a?id=1&ref=2>" in result
    assert "[^E0003]:" not in result

    # Idempotent second run leaves file bytes identical.
    before_bytes = report.read_bytes()
    assert rc_mod.main([str(report)]) == 0
    assert "Already reformatted" in capsys.readouterr().out
    assert report.read_bytes() == before_bytes


def test_five_column_with_evidence_jsonl_and_malformed_lines(tmp_path, capsys):
    report = tmp_path / "writer-report.md"
    report.write_text(_sample_five_col_report(), encoding="utf-8")
    ev = tmp_path / "evidence.jsonl"
    lines = [
        "",
        "{not-json",
        json.dumps(["not-a-dict"]),
        json.dumps({"id": 123, "url": "https://ignored.example"}),
        json.dumps({"id": "E0927", "url": "https://example.com/927?x=1"}),
        json.dumps({"id": "E0928", "url": ""}),
        "[" * 100 + "]" * 100,
        '{"id":"E0999","url":"https://dup1.example","url":"https://dup2.example"}',
        '{"id":"E0998","x":NaN}',
        '{"id":"E0997","n":' + ("9" * 4400) + "}",
    ]
    ev.write_text("\n".join(lines) + "\n", encoding="utf-8")

    assert rc_mod.main([str(report)]) == 0
    capsys.readouterr()
    result = report.read_text(encoding="utf-8")
    assert "## 12. Evidence table\n" in result
    assert "[^E0928],[^E0927]" in result
    assert "| [E0927](https://example.com/927?x=1) | Claim A | Source A | sec 1 | core |" in result
    assert "| [E0928]() | Claim B | Source B | sec 2 | aux |" in result
    assert "[^E0927]: Claim A \u2014 Source A, sec 1. <https://example.com/927?x=1>" in result
    assert "[^E0928]: Claim B \u2014 Source B, sec 2." in result
    assert "<>" not in result


def test_preserves_valid_url_query_params_in_output_file(tmp_path):
    report = tmp_path / "query-report.md"
    tok_val = _join("sig", "Val", "12345")
    url = _join("https://example.com/paper?doc=42&to", "ken=", tok_val)
    report.write_text(
        "# Query Report\n\n"
        "See [E0001].\n\n"
        "## Evidence table\n"
        "| id | claim | source | locator | url | tags |\n"
        "|---|---|---|---|---|---|\n"
        f"| E0001 | C | S | L | {url} | t |\n",
        encoding="utf-8",
    )
    assert rc_mod.main([str(report)]) == 0
    result = report.read_text(encoding="utf-8")
    assert url in result
    assert "[REDACTED]" not in result


def test_missing_heading_missing_id_and_crlf(tmp_path, capsys):
    no_heading = tmp_path / "no-heading.md"
    no_heading.write_text("# No table here\n\nText [E0001].\n", encoding="utf-8")
    assert rc_mod.main([str(no_heading)]) == 1
    assert "Could not find evidence table heading" in capsys.readouterr().out

    missing_id = tmp_path / "missing-id.md"
    original = (
        "# Missing\n\nText [E0001] [E0009].\n\n"
        "## Evidence table\n"
        "| id | claim | source | locator | url | tags |\n"
        "|---|---|---|---|---|---|\n"
        "| E0001 | C | S | L | https://example.com | t |\n"
    )
    missing_id.write_text(original, encoding="utf-8")
    assert rc_mod.main([str(missing_id)]) == 1
    out = capsys.readouterr().out
    assert "Error: 1 cited ids missing from table: ['E0009']" in out
    assert missing_id.read_text(encoding="utf-8") == original

    crlf_report = tmp_path / "crlf.md"
    crlf_report.write_bytes(_sample_six_col_report().replace("\n", "\r\n").encode("utf-8"))
    assert rc_mod.main([str(crlf_report)]) == 0
    assert "\r" not in crlf_report.read_text(encoding="utf-8")


def test_unicode_digits_not_matched_as_ascii_evidence_id():
    arabic_id = "E\u0660\u0661\u0662\u0663"
    content = (
        f"# Unicode\n\nText [{arabic_id}].\n\n"
        "## Evidence table\n"
        "| id | claim | source | locator | url | tags |\n"
        "|---|---|---|---|---|---|\n"
        f"| {arabic_id} | C | S | L | https://example.com | t |\n"
    )
    events = []
    out, rc = rc_mod.reformat_content(content, {}, emit=events.append)
    assert rc == 0
    assert out is not None
    assert "Markers before pass in body: 0" in events
    assert any("Unexpected data row id format:" in msg for msg in events)


def test_cli_isolated_and_cite_sup_compatibility(tmp_path):
    report = tmp_path / "combo-report.md"
    report.write_text(_sample_six_col_report(), encoding="utf-8")

    proc1 = subprocess.run(
        [sys.executable, "-I", str(SCRIPT_PATH), str(report)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc1.returncode == 0, proc1.stderr
    assert "Definitions written: 2" in proc1.stdout

    proc2 = subprocess.run(
        [sys.executable, "-I", str(CITE_SUP_PATH), str(report)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc2.returncode == 0, proc2.stderr
    final = report.read_text(encoding="utf-8")
    assert "<sup>[1](#E0001) [2](#E0002)</sup>" in final
    assert '1. <a id="E0001"></a>E0001' in final


@pytest.mark.parametrize(
    "bad_path",
    [
        "",
        "a\x00b.md",
        "a\x1b[31mb.md",
        "a\nb.md",
        "a\rb.md",
        "a\tb.md",
        "a\x7fb.md",
        "a\x85b.md",
        "a\u202eb.md",
        "a\u2028b.md",
        "a\u2029b.md",
        "a\ud800b.md",
        "x" * 4097,
        "dir/",
        ".",
        "..",
    ],
)
def test_invalid_paths_rejected(bad_path, capsys):
    assert rc_mod.main([bad_path]) == 1
    err = capsys.readouterr().err
    assert "Error:" in err
    assert "\x1b" not in err
    assert "\x00" not in err


@pytest.mark.parametrize(
    "bad_home",
    [
        "",
        "relative/home",
        ".",
        "a\x00b",
        "a\x1b[31mb",
        "a\nb",
        "a\u202eb",
        "a\ud800b",
    ],
)
def test_invalid_home_env_rejected(tmp_path, monkeypatch, bad_home, capsys):
    report = tmp_path / "r.md"
    report.write_text(_sample_six_col_report(), encoding="utf-8")
    if "\x00" in bad_home or any(0xD800 <= ord(ch) <= 0xDFFF for ch in bad_home):
        monkeypatch.setattr(os, "environ", {"HOME": bad_home})
    else:
        monkeypatch.setenv("HOME", bad_home)
    assert rc_mod.main([str(report)]) == 1
    assert "HOME" in capsys.readouterr().err


def test_validate_environment_strict_types_and_absent_allowed(tmp_path, monkeypatch):
    class _StrSub(str):
        pass

    rc_mod._validate_environment({})
    rc_mod._validate_environment({"HOME": str(tmp_path)})

    for bad_val in ("", "relative/dir", ".", _StrSub(str(tmp_path)), b"/tmp", None, 42):
        with pytest.raises(ValueError, match="HOME"):
            rc_mod._validate_environment({"HOME": bad_val})

    report = tmp_path / "r.md"
    report.write_text(_sample_six_col_report(), encoding="utf-8")
    monkeypatch.setattr(os, "environ", {})
    assert rc_mod.main([str(report)]) == 0
    monkeypatch.setattr(os, "environ", {"HOME": _StrSub(str(tmp_path))})
    assert rc_mod.main([str(report)]) == 1


def test_symlink_dir_and_fifo_rejected(tmp_path, capsys):
    real_report = tmp_path / "real.md"
    real_report.write_text(_sample_six_col_report(), encoding="utf-8")
    link = tmp_path / "link.md"
    os.symlink(real_report, link)
    assert rc_mod.main([str(link)]) == 1
    assert "symlink" in capsys.readouterr().err.lower()
    assert "## Citation footnotes" not in real_report.read_text(encoding="utf-8")

    # Symlink evidence.jsonl rejected too.
    real_ev = tmp_path / "real-evidence.jsonl"
    real_ev.write_text('{"id":"E0001","url":"https://example.com"}\n', encoding="utf-8")
    ev_link = tmp_path / "evidence.jsonl"
    os.symlink(real_ev, ev_link)
    assert rc_mod.main([str(real_report)]) == 1
    assert "evidence.jsonl" in capsys.readouterr().err
    ev_link.unlink()

    # Directory target rejected.
    subdir = tmp_path / "subdir"
    subdir.mkdir()
    assert rc_mod.main([str(subdir)]) == 1
    assert "regular file" in capsys.readouterr().err.lower()

    # FIFO target rejected without blocking.
    fifo = tmp_path / "pipe.md"
    os.mkfifo(fifo)
    assert rc_mod.main([str(fifo)]) == 1
    assert "regular file" in capsys.readouterr().err.lower()


def test_size_line_utf8_and_nul_limits(tmp_path, monkeypatch, capsys):
    report = tmp_path / "r.md"
    report.write_text(_sample_six_col_report(), encoding="utf-8")

    monkeypatch.setattr(rc_mod, "MAX_REPORT_BYTES", 32)
    assert rc_mod.main([str(report)]) == 1
    assert "maximum size" in capsys.readouterr().err
    monkeypatch.setattr(rc_mod, "MAX_REPORT_BYTES", 16 * 1024 * 1024)

    bad_utf8 = tmp_path / "bad-utf8.md"
    bad_utf8.write_bytes(b"hello \xff\xfe world")
    assert rc_mod.main([str(bad_utf8)]) == 1
    assert "UTF-8" in capsys.readouterr().err

    surr_utf8 = tmp_path / "surr.md"
    surr_utf8.write_bytes(b"hello \xed\xa0\x80 world")
    assert rc_mod.main([str(surr_utf8)]) == 1
    assert "UTF-8" in capsys.readouterr().err

    nul_file = tmp_path / "nul.md"
    nul_file.write_bytes(b"hello\x00world")
    assert rc_mod.main([str(nul_file)]) == 1
    assert "NUL" in capsys.readouterr().err

    ev = tmp_path / "evidence.jsonl"
    ev.write_bytes(b"\xff\xfe")
    assert rc_mod.main([str(report)]) == 1
    assert "UTF-8" in capsys.readouterr().err

    ev.write_text('{"id":"E0001","url":"https://example.com"}\n', encoding="utf-8")
    monkeypatch.setattr(rc_mod, "MAX_EVIDENCE_BYTES", 10)
    assert rc_mod.main([str(report)]) == 1
    assert "maximum size" in capsys.readouterr().err
    monkeypatch.setattr(rc_mod, "MAX_EVIDENCE_BYTES", 64 * 1024 * 1024)

    monkeypatch.setattr(rc_mod, "MAX_EVIDENCE_LINE_BYTES", 10)
    assert rc_mod.main([str(report)]) == 1
    assert "maximum length" in capsys.readouterr().err
    monkeypatch.setattr(rc_mod, "MAX_EVIDENCE_LINE_BYTES", 1024 * 1024)

    monkeypatch.setattr(rc_mod, "MAX_EVIDENCE_LINES", 1)
    assert rc_mod.main([str(report)]) == 1
    assert "maximum line count" in capsys.readouterr().err


def test_table_delimiter_and_control_url_rejected_without_assert(tmp_path, capsys):
    report = tmp_path / "writer.md"
    orig = _sample_five_col_report()
    report.write_text(orig, encoding="utf-8")
    ev = tmp_path / "evidence.jsonl"
    ev.write_text(
        json.dumps({"id": "E0927", "url": "https://example.com/a | injected"}) + "\n",
        encoding="utf-8",
    )
    assert rc_mod.main([str(report)]) == 1
    assert "delimiter" in capsys.readouterr().err
    assert report.read_text(encoding="utf-8") == orig

    ev.write_text(
        json.dumps({"id": "E0927", "url": "https://example.com/a\nbad"}) + "\n",
        encoding="utf-8",
    )
    assert rc_mod.main([str(report)]) == 1
    assert "control" in capsys.readouterr().err
    assert report.read_text(encoding="utf-8") == orig


def test_atomic_write_preserves_mode_and_cleans_up_on_error(tmp_path, monkeypatch, capsys):
    report = tmp_path / "perm.md"
    orig = _sample_six_col_report()
    report.write_text(orig, encoding="utf-8")
    os.chmod(report, 0o640)

    def _boom(*_args, **_kwargs):
        raise OSError("simulated replace failure")

    real_replace = os.replace
    monkeypatch.setattr(os, "replace", _boom)
    assert rc_mod.main([str(report)]) == 1
    assert "simulated replace failure" in capsys.readouterr().err
    assert report.read_text(encoding="utf-8") == orig
    leftovers = [p for p in tmp_path.iterdir() if p.name.startswith(".reformat_citations.")]
    assert leftovers == []

    monkeypatch.setattr(os, "replace", real_replace)
    assert rc_mod.main([str(report)]) == 0
    assert stat.S_IMODE(report.stat().st_mode) == 0o640
    leftovers = [p for p in tmp_path.iterdir() if p.name.startswith(".reformat_citations.")]
    assert leftovers == []


def test_atomic_write_detects_symlink_swap_before_replace(tmp_path):
    report = tmp_path / "swap.md"
    report.write_text("orig", encoding="utf-8")
    decoy = tmp_path / "decoy.md"
    decoy.write_text("decoy", encoding="utf-8")
    dir_fd = os.open(tmp_path, os.O_RDONLY)
    try:
        orig_st = os.lstat("swap.md", dir_fd=dir_fd)
        report.unlink()
        os.symlink(decoy, report)
        with pytest.raises(ValueError, match="symlink"):
            rc_mod._atomic_write_regular_file("swap.md", dir_fd, b"new", orig_st)
        assert decoy.read_text(encoding="utf-8") == "decoy"
    finally:
        os.close(dir_fd)


def test_sanitizer_redacts_day1_vectors_and_controls():
    s_bearer = _join("br", "Tok", "98765", "xyz")
    s_basic = _join("dXNlc", "jpwYX", "NzMTIz")
    s_digest = _join("dig", "Resp", "deadbeef")
    s_hawk = _join("hawk", "Mac", "11223344")
    s_custom = _join("cust", "Hdr", "val999")
    s_cookie = _join("sess", "Cook", "val777")
    s_qtok = _join("qVal", "Sec", "5555")
    s_qtok2 = _join("qVal", "Dbl", "6666")
    s_jsess = _join("JSESS", "ID", "ABCDEF99")
    s_frag1 = _join("frag", "Pct23", "secret")
    s_frag2 = _join("frag", "Pct2523", "secret")
    s_eq_pw = _join("eq", "Pass", "8888")
    s_eq_tok = _join("eq", "Tok", "9999")
    s_smug_q = _join("smug", "QVal", "4321")
    s_smug_br = _join("smug", "Brk", "8765")
    s_at_pw = _join("at", "Slash", "pw1")
    s_at_bare = _join("at", "Bare", "pw2")
    s_esc_pw = _join("esc", "Json", "pw3")
    s_aws = _join("AK", "IA", "IOSFODNN7EXAMPLE")
    s_ghp = _join("gh", "p_", "A" * 24)
    s_ghpat = _join("github", "_pat_", "B" * 24)
    s_sk = _join("sk", "-", "C" * 24)
    s_xox = _join("xox", "b-", "12345-67890-abcdef")
    s_aiza = _join("AI", "za", "D" * 35)
    s_slack_tail = _join("T000", "/B000/", "SLACKSEC")
    s_jwt = _join("eyJ", "hbGciOiJub25lIn0", ".eyJ", "zdWIiOiIxMjM0NTY3ODkwIn0", ".sigpart123")
    pem_hdr = _join("-----", "BEGIN ", "PRIVATE", " KEY", "-----")
    pem_ftr = _join("-----", "END ", "PRIVATE", " KEY", "-----")
    pem_body = _join("MI", "IE", "FAKE", "KEYBODYDATA")
    s_unclosed = _join("uncl", "Val", "2222")

    raw = "\n".join(
        [
            _join("Au", "\u200b", "thorization: ", "Bea", "\x1b[31m", "rer ", s_bearer),
            _join("Proxy-Authorization: ", "Bas", "ic ", s_basic),
            _join("WWW-Authenticate: ", "Dig", 'est username="alice", response="', s_digest, '"'),
            _join("Authorization: ", "Ha", 'wk id="id1", mac="', s_hawk, '"'),
            _join("X-Custom-Auth: ", s_custom),
            _join("Cookie: sid=", s_cookie, "; path=/"),
            _join('Authorization: "Bearer ', s_bearer, '"'),
            _join('Authorization: "Bearer" "', s_bearer, '"'),
            _join('{"Authorization": "Bearer ', s_esc_pw, '"}'),
            _join('\\"Authorization\\": \\"Bearer ', s_esc_pw, '\\"'),
            _join('{\\"Authorization\\": \\"Digest username=\\\\\\"a\\\\\\", response=\\\\\\"', s_digest, '\\\\\\"\\"}'),
            _join("Authorization: Bearer \\\"", s_esc_pw, "\\\""),
            _join("Authorization: Bearer ", '"part1\\"part2', s_smug_q, '"'),
            _join("Authorization: ", '"tok"', s_smug_q),
            _join("Authorization: Bearer [[", s_smug_br, "]]"),
            _join("to", "ken=[[", s_smug_br, "]]"),
            _join("[[to", "ken=", s_smug_br, "]]"),
            _join("[[https://u:", s_at_pw, "@host.example/p]]"),
            _join("https://u:", s_at_pw, "@[[::1]]:8080/p"),
            _join("https://u:", s_at_pw, "/@host.example/p"),
            _join("https://u:", s_at_pw, "@/path"),
            _join("u:", s_at_bare, "@/path"),
            _join("?api%5f", "key=", s_qtok),
            _join("a=1&api%255f", "key=", s_qtok2),
            _join("https://host.example/p?x%5famz%5fsignature=", s_qtok),
            _join("https://host.example/app;j", "sessionid=", s_jsess),
            _join("https://host.example/app%3Bj", "sessionid%3D", s_jsess),
            _join("https://host.example/app%253Bj", "sessionid%253D", s_jsess),
            _join("%23id_", "token=", s_frag1),
            _join("%2523access_", "token%253D", s_frag2, "%20tail"),
            _join("next=//u:", s_eq_pw, "@evil.example/cb?to", "ken=", s_eq_tok),
            _join("url=%2F%2Fu%3A", s_eq_pw, "%40evil.example%2Fp%3Fapi_key%3D", s_eq_tok),
            _join("url=%252F%252Fu%253A", s_eq_pw, "%2540evil.example%252Fp"),
            _join("https:\\/\\/u:", s_esc_pw, "@json.example\\/cb?to", "ken=", s_eq_tok),
            s_aws,
            s_ghp,
            s_ghpat,
            s_sk,
            s_xox,
            s_aiza,
            _join("https://hooks.", "slack.com/ser", "vices/", s_slack_tail),
            s_jwt,
            _join(pem_hdr, "\n", pem_body, "\n", pem_ftr),
            _join("Authorization: Bearer \"", s_unclosed),
            "\x1b[31mred\x1b[0m",
            "\x1b(B",
            "\x1b#8",
            "\x1b/def",
            "\x1b]0;title\nline2\x07ok1",
            "\x1bP1$q\nline2\x1b\\ok2",
            "\x9d0;osc\x9cok3",
            "\x90dcs\x9cok4",
            "\x98sos\x9cok5",
            "\x9epm\x9cok6",
            "\x9fapc\x9cok7",
            "\x00\x07\x0d\x7f\x85\u202e",
        ]
    )

    cleaned = rc_mod._sanitize_diagnostic(raw, max_len=100_000)
    for secret in (
        s_bearer,
        s_basic,
        s_digest,
        s_hawk,
        s_custom,
        s_cookie,
        s_qtok,
        s_qtok2,
        s_jsess,
        s_frag1,
        s_frag2,
        s_eq_pw,
        s_eq_tok,
        s_smug_q,
        s_smug_br,
        s_at_pw,
        s_at_bare,
        s_esc_pw,
        s_aws,
        s_ghp,
        s_ghpat,
        s_sk,
        s_xox,
        s_aiza,
        "SLACKSEC",
        "zdWIiOiIxMjM0NTY3ODkwIn0",
        pem_body,
        s_unclosed,
        "line2",
    ):
        assert secret not in cleaned, f"leaked {secret!r} in {cleaned!r}"
    for ctrl in ("\x1b", "\x00", "\x07", "\x7f", "\x85", "\x90", "\x98", "\x9d", "\x9e", "\x9f", "\u202e"):
        assert ctrl not in cleaned
    assert "/def" in cleaned
    assert "ok1" in cleaned and "ok7" in cleaned
    assert 'Authorization: "Bearer"' not in cleaned


def test_sanitizer_preserves_clean_diagnostics_and_handles_bad_row_output():
    clean_msgs = [
        "Usage: python reformat_citations.py <file>",
        "Error: 2 cited ids missing from table: ['E0001', 'E0002']",
        "https://api.example.com/v1/items?page=2&limit=50",
        "https://example.com/@alice/repo",
        "https://example.com/doc#section-2",
        "git@github.com:org/repo.git",
        "hello%20a=b",
        "digest this paper",
        "cache dir hf_hub_download_cache ok",
        "env npm_config_prefix=/usr/local ok",
        "tool --token-file /etc/app/tok --verbose",
        "tool --token --verbose",
        "tool --code 404",
        "Authorization: [REDACTED] Other: ok",
    ]
    for msg in clean_msgs:
        out1 = rc_mod._sanitize_diagnostic(msg)
        assert out1 == msg
        assert rc_mod._sanitize_diagnostic(out1) == out1

    # Unexpected bad row diagnostic sanitizes embedded credentials.
    pw = _join("row", "Secret", "4455")
    bad_url = _join("https://user:", pw, "@example.com/doc?to", "ken=", pw)
    content = (
        "# Bad Row\n\n\n"
        "## Evidence table\n"
        "| id | claim | source | locator | url | tags |\n"
        "|---|---|---|---|---|---|\n"
        f"| BADID | claim | src | loc | {bad_url} | tag |\n"
    )
    events = []
    out, rc = rc_mod.reformat_content(content, {}, emit=events.append)
    assert rc == 0 and out is not None
    diag = " ".join(events)
    assert pw not in diag
    assert "[REDACTED]" in diag
    # Original markdown row remains untouched in output content.
    assert bad_url in out


def test_sanitizer_closes_wave2_leaks_and_idempotency():
    s_rs_pw = _join("rs", "Pw", "1001")
    s_rs_u = _join("rs", "User", "1002")
    s_bq1 = _join("bq", "Sec", "2001")
    s_bq2 = _join("bq", "Space", "2002")
    s_bq3 = _join("bq", "Und", "2003")
    s_bq4 = _join("bq", "Cv", "2004")
    s_bq5 = _join("bq", "Sk", "2005")
    s_bq6 = _join("bq", "Url", "2006")
    s_bq7 = _join("bq", "Frag", "2007")
    s_xai = _join("xa", "i-", "A1b2C3d4", "E5f6G7h8")
    s_glpat = _join("glp", "at-", "A1b2C3d4", "E5f6G7h8", "I9j0")
    s_ya29 = _join("ya", "29.", "a0AfH6", "SMC_FAKE", "12345")
    s_hf = _join("h", "f_", "AbCdEfGh", "IjKlMnOp", "QrSt")
    s_npm = _join("np", "m_", "AbCdEfGh", "IjKlMnOp", "QrSt")
    s_disc_tail = _join("AbCdEfGh", "IjKlMnOp", "QrStUvWx", "Yz1")
    s_disc = _join("MTIzNDU2Nzg", "5MDEyMzQ1", "Njc4", ".", "AbC", "dEf", ".", s_disc_tail)
    s_mfa = _join("mf", "a.", "AbCdEfGh", "IjKlMnOp", "QrStUvWx", "Yz")
    s_stripe = _join("sk_", "live_", "FAKE1234", "567890", "abcdef")
    s_stripe_t = _join("sk_", "test_", "FAKE1234", "567890", "abcdef")
    s_rk = _join("rk_", "live_", "FAKE1234", "567890", "abcdef")
    s_whsec = _join("wh", "sec_", "FAKE1234", "567890", "abcdef")
    s_smug_b = _join("smug", "Bare", "3001")
    s_smug_q = _join("smug", "Quote", "3002")
    s_cli_t = _join("cli", "Tok", "4001")
    s_cli_k = _join("cli", "Key", "4002")
    s_fold = _join("fold", "Tok", "5001")
    s_ml = _join("ml", "Tok", "5002")
    s_crlf = _join("crlf", "Tok", "5003")

    cases = [
        (_join("[REDACTED]://alice:", s_rs_pw, "@api.example.com/v1"), s_rs_pw),
        (_join("<REDACTED>://alice:", s_rs_pw, "@api.example.com/v1"), s_rs_pw),
        (_join("REDACTED://alice:", s_rs_pw, "@api.example.com/v1"), s_rs_pw),
        (_join("https://[REDACTED]:", s_rs_pw, "@api.example.com/v1"), s_rs_pw),
        (_join("[REDACTED]://", s_rs_u, "@api.example.com/v1"), s_rs_u),
        (_join("<REDACTED>://", s_rs_u, "@api.example.com/v1"), s_rs_u),
        (_join("%3Fapi_", "key%3D", s_bq1), s_bq1),
        (_join("%3Fapi_", "key%3Da%20", s_bq2, "%26page%3D2"), s_bq2),
        (_join("to", "ken%3Da%20", s_bq2), s_bq2),
        (_join("a=1&_to", "ken%3D", s_bq3), s_bq3),
        (_join("%3Fcode_", "verifier%3D", s_bq4), s_bq4),
        (_join("%3Fsession_", "key%3D", s_bq5), s_bq5),
        (_join("https%3A%2F%2Fapi.example.com%2Fv1%3Fapi_", "key%3Da%20", s_bq6, "%26page%3D2"), s_bq6),
        (_join("https://api.example.com/v1/items?page=2&to", "ken=", s_bq1), s_bq1),
        (_join("https://api.example.com/v1/items?page=2#access_", "token=", s_bq7), s_bq7),
        (s_xai, "E5f6G7h8"),
        (s_glpat, "E5f6G7h8"),
        (s_ya29, "SMC_FAKE"),
        (s_hf, "IjKlMnOp"),
        (s_npm, "IjKlMnOp"),
        (s_disc, s_disc_tail),
        (s_mfa, "QrStUvWx"),
        (s_stripe, "567890"),
        (s_stripe_t, "567890"),
        (s_rk, "567890"),
        (s_whsec, "567890"),
        (_join("Authorization: Bot ", s_disc), s_disc_tail),
        (_join("Authorization: Bearer [REDACTED] ", s_smug_b), s_smug_b),
        (_join("Bearer [REDACTED] ", s_smug_b), s_smug_b),
        (_join("Proxy-Authorization: [REDACTED] [REDACTED] ", s_smug_b), s_smug_b),
        (_join("Authorization: Basic [REDACTED] ", s_smug_b), s_smug_b),
        (_join('Authorization: "[REDACTED]" ', s_smug_q), s_smug_q),
        (_join('Authorization: "[REDACTED]" "', s_smug_q, '"'), s_smug_q),
        (_join('Authorization: "Bearer" "[REDACTED]" "', s_smug_q, '"'), s_smug_q),
        (_join('Authorization: Bearer "[REDACTED]" "', s_smug_q, '"'), s_smug_q),
        (_join('Authorization: \\"[REDACTED]\\" \\"', s_smug_q, '\\"'), s_smug_q),
        (_join('Authorization: "Bearer [REDACTED]" "', s_smug_q, '"'), s_smug_q),
        (_join("curl --to", "ken ", s_cli_t), s_cli_t),
        (_join("curl --api-", "key ", s_cli_t), s_cli_t),
        (_join("curl --auth-", "token ", s_cli_t), s_cli_t),
        (_join("tool --to", 'ken="', s_cli_t, '"'), s_cli_t),
        (_join("tool --to", "ken='", s_cli_t, "'"), s_cli_t),
        (_join("curl --api-", "key=", s_cli_k), s_cli_k),
        (_join("curl --api_", "key=", s_cli_k), s_cli_k),
        (_join("curl --api", "key=", s_cli_k), s_cli_k),
        (_join("curl -api-", "key=", s_cli_k), s_cli_k),
        (urllib.parse.quote(_join("curl --api-", "key=", s_cli_k), safe=""), s_cli_k),
        (_join("Authorization: Bearer\n  ", s_fold), s_fold),
        (_join("Authorization: Bearer\r\n\t", s_fold), s_fold),
        (_join("Authorization: Bearer\n", s_fold), s_fold),
        (_join("Bearer\n  ", s_fold), s_fold),
        (_join("Bearer\n", s_fold), s_fold),
        (_join("Authorization:\n  Bearer ", s_ml), s_ml),
        (_join("Authorization:\nBearer ", s_ml), s_ml),
        (_join("Authorization:\r\n  Bearer ", s_crlf), s_crlf),
        (_join("Authorization:\r\n\tBasic ", s_crlf), s_crlf),
        (_join("X-Api-Key:\r\n  ", s_crlf), s_crlf),
    ]
    for raw, secret in cases:
        out1 = rc_mod._sanitize_diagnostic(raw)
        out2 = rc_mod._sanitize_diagnostic(out1)
        assert secret not in out1, f"leaked {secret!r} from {raw!r} -> {out1!r}"
        assert out1 == out2, f"not idempotent for {raw!r}: {out1!r} != {out2!r}"

    # Also verify idempotency on repeated bare header lines and allow_newlines=True.
    repeated = "Authorization:\nAuthorization: \nAuthorization:"
    rep1 = rc_mod._sanitize_diagnostic(repeated)
    assert rc_mod._sanitize_diagnostic(rep1) == rep1
    for folded in (
        _join("Authorization:\n  Bearer ", s_ml),
        _join("Authorization:\r\n  Bearer ", s_crlf),
        _join("Authorization: Bearer\n  ", s_fold),
        _join("Bearer\n  ", s_fold),
    ):
        nl1 = rc_mod._sanitize_diagnostic(folded, allow_newlines=True)
        nl2 = rc_mod._sanitize_diagnostic(nl1, allow_newlines=True)
        assert nl1 == nl2

    # Selective query redaction keeps non-secret parameters intact.
    mixed = _join("https://api.example.com/v1/items?page=2&to", "ken=", s_bq1, "&limit=50")
    mixed_out = rc_mod._sanitize_diagnostic(mixed)
    assert mixed_out == "https://api.example.com/v1/items?page=2&token=[REDACTED]&limit=50"


@pytest.mark.parametrize(
    "case_name,payload",
    [
        ("token_eq_5k", "token=" * 5000),
        ("token_eq_50k", "token=a&" * 6250),
        ("token_eq_100k", "token=a&" * 12500),
        ("pem_hdr_50k", _join("-----", "BEGIN ") + ("A" * 50_000)),
        ("pem_hdr_100k", _join("-----", "BEGIN ") + ("A" * 100_000)),
        ("pem_repeat_50k", _join("-----", "BEGIN ") * 4500),
        ("query_50k", "https://example.com/?" + ("a=1&" * 12_500)),
        ("query_100k", "https://example.com/?" + ("a=1&" * 25_000)),
        ("auth_nl_50k", "Authorization: \n" * 3500),
        ("auth_nl_100k", "Authorization: \n" * 7000),
        ("auth_sp_nl_50k", "Authorization:" + (" " * 50_000) + "\nBearer tok"),
        ("https_bare_at_50k", "https://a@" * 5000),
        ("enc_https_bare_at_50k", "https%3A%2F%2Fa%40" * 2800),
        ("https_ats_50k", "https://" + ("a@" * 25_000) + "example.com/p"),
        ("https_ats_100k", "https://" + ("a@" * 50_000) + "example.com/p"),
        ("https_ats_slash_50k", "https://" + ("a@" * 12_500) + "/" + ("b@" * 12_500)),
        ("x_auth_50k", "x-" + ("auth-" * 10_000)),
        ("x_auth_100k", "x-" + ("auth-" * 20_000)),
        ("eyj_50k", "eyJ" * 16_700),
        ("pct25_50k", "%25" * 16_700),
        ("eq_dbl_50k", "=//" * 16_700),
        ("eq_dbl_100k", "=//" * 33_400),
        ("brackets_50k", "[" * 50_000),
        ("parens_50k", "(" * 50_000),
        ("spaces_50k", " " * 50_000),
        ("backslashes_50k", "\\" * 50_000),
        ("newlines_50k", "\n" * 50_000),
        ("semicolons_50k", ";" * 50_000),
        ("hashes_50k", "#" * 50_000),
        ("dashes_50k", "-" * 50_000),
        ("cli_flags_50k", "--token a " * 5000),
        ("discord_repeat_50k", ("M" * 24 + ".") * 2000),
        ("sk_repeat_50k", "sk-" * 16_700),
        ("stripe_live_repeat_50k", _join("sk_", "live_") * 6250),
    ],
)
def test_sanitizer_linear_time_under_100ms(monkeypatch, case_name, payload):
    # Raise scan cap so even 100k payloads are scanned end-to-end.
    monkeypatch.setattr(rc_mod, "MAX_ERROR_SCAN_CHARS", 200_000)
    t0 = time.perf_counter()
    rc_mod._sanitize_diagnostic(payload, max_len=200)
    elapsed = time.perf_counter() - t0
    assert elapsed < 0.1, f"{case_name} took {elapsed:.4f}s"


@pytest.mark.parametrize(
    "case_name,payload",
    [
        ("heading_nl_50k", "## 1.\n" * 8500),
        ("heading_nl_100k", "## 1.\n" * 17_000),
        ("heading_sp_50k", "## 1." + (" " * 50_000)),
        ("heading_sp_100k", "## 1." + (" " * 100_000)),
        ("cite_unclosed_50k", "[E" + ("0" * 50_000)),
        ("cite_unclosed_100k", "[E" + ("0" * 100_000)),
        ("cite_repeat_50k", "[E0001]" * 7200),
        ("cite_repeat_100k", "[E0001]" * 14_400),
    ],
)
def test_markdown_regexes_linear_time_under_100ms(case_name, payload):
    t0 = time.perf_counter()
    rc_mod._EVIDENCE_HEADING_RE.search(payload)
    rc_mod._CITATION_MARKER_RE.sub(lambda m: m.group(0), payload)
    elapsed = time.perf_counter() - t0
    assert elapsed < 0.1, f"{case_name} took {elapsed:.4f}s"
