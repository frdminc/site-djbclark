"""Tests for skills/report/scripts/cite_sup.py."""

from __future__ import annotations

import ast
import importlib.util
import io
import os
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

SCRIPT = Path(__file__).resolve().parents[1] / "skills" / "report" / "scripts" / "cite_sup.py"


def _join(*parts: str) -> str:
    return "".join(parts)


def _load_module():
    spec = importlib.util.spec_from_file_location("cite_sup_mod", str(SCRIPT))
    if spec is None or spec.loader is None:
        raise RuntimeError("unable to load cite_sup module")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


CITE = _load_module()


def _sample_report(
    body: str = "Claim one[^E0927] and pair[^E0927][^E0931].\n",
    heading: str = "## Evidence table\n",
    table: str = "| [E0927](https://example.com) | c1 | s1 | l1 | t1 |\n\n",
    foot: str = (
        "## Citation footnotes\n\n"
        "[^E0927]: Claim 1 — Source 1, p.1. <https://example.com/1>\n\n"
        "[^E0931]: Claim 2 — Source 2, p.2. <https://example.com/2>\n\n"
        "[^E0999]: Unused — Source 3, p.3. <https://example.com/3>\n"
    ),
) -> str:
    return body + heading + table + foot


def _run_main(argv: list[str]) -> tuple[int, str, str]:
    out = io.StringIO()
    err = io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        rc = CITE.main(argv)
    return rc, out.getvalue(), err.getvalue()


class CiteSupFunctionalTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_converts_runs_and_is_idempotent(self) -> None:
        report = self.dir / "sample-report.md"
        report.write_text(
            _sample_report(
                body=(
                    "First[^E0927], comma[^E0931],[^E0927], "
                    "space comma[^E0931] , [^E0927], "
                    "newline[^E0927]\n[^E0931]. Long[^E12345].\n"
                ),
                foot=(
                    "## Citation footnotes\n\n"
                    "[^E0927]: Claim 1 — S1, p.1.\n"
                    "[^E0931]: Claim 2 — S2, p.2.\n"
                    "[^E12345]: Claim 3 — S3, p.3.\n"
                    "[^E9999]: Unused — S4, p.4.\n"
                ),
            ),
            encoding="utf-8",
        )
        rc, out, err = _run_main([str(report)])
        self.assertEqual(rc, 0)
        self.assertEqual(err, "")
        self.assertEqual(
            out.strip(),
            "citations numbered: 3; sup runs written: 5; definitions unused: 1",
        )
        result = report.read_text(encoding="utf-8")
        self.assertIn("First<sup>[1](#E0927)</sup>", result)
        self.assertIn("comma<sup>[2](#E0931) [1](#E0927)</sup>", result)
        self.assertIn("space comma<sup>[2](#E0931) [1](#E0927)</sup>", result)
        self.assertIn("newline<sup>[1](#E0927) [2](#E0931)</sup>", result)
        self.assertIn("Long<sup>[3](#E12345)</sup>", result)
        self.assertIn('1. <a id="E0927"></a>E0927 — Claim 1 — S1, p.1.\n', result)
        self.assertIn('2. <a id="E0931"></a>E0931 — Claim 2 — S2, p.2.\n', result)
        self.assertIn('3. <a id="E12345"></a>E12345 — Claim 3 — S3, p.3.\n', result)
        self.assertNotIn("E9999", result)

        rc2, out2, err2 = _run_main([str(report)])
        self.assertEqual(rc2, 0)
        self.assertEqual(err2, "")
        self.assertEqual(out2.strip(), "no [^E####] markers in body; nothing to do")
        self.assertEqual(report.read_text(encoding="utf-8"), result)

    def test_numbered_evidence_table_heading(self) -> None:
        report = self.dir / "numbered.md"
        report.write_text(_sample_report(heading="## 12. Evidence table\n"), encoding="utf-8")
        rc, out, err = _run_main([str(report)])
        self.assertEqual(rc, 0)
        self.assertEqual(err, "")
        self.assertIn("citations numbered: 2; sup runs written: 2; definitions unused: 1", out)
        self.assertIn("## 12. Evidence table\n", report.read_text(encoding="utf-8"))

    def test_missing_evidence_heading_leaves_file_unchanged(self) -> None:
        report = self.dir / "no-table.md"
        orig = "Body with [^E0927].\n"
        report.write_text(orig, encoding="utf-8")
        rc, out, err = _run_main([str(report)])
        self.assertEqual(rc, 1)
        self.assertEqual(err, "")
        self.assertEqual(out.strip(), "ERROR: no '## [N.] Evidence table' heading")
        self.assertEqual(report.read_text(encoding="utf-8"), orig)

    def test_missing_footnotes_section_returns_clean_error(self) -> None:
        report = self.dir / "no-foot.md"
        orig = "Body[^E0927].\n## Evidence table\n| a | b |\n"
        report.write_text(orig, encoding="utf-8")
        rc, out, err = _run_main([str(report)])
        self.assertEqual(rc, 1)
        self.assertEqual(out, "")
        self.assertIn("Citation footnotes", err)
        self.assertEqual(report.read_text(encoding="utf-8"), orig)

    def test_missing_footnote_definitions_leaves_file_unchanged(self) -> None:
        report = self.dir / "missing-def.md"
        orig = _sample_report(
            body="Body[^E0927][^E0931].\n",
            foot="## Citation footnotes\n\n[^E0927]: Only one.\n",
        )
        report.write_text(orig, encoding="utf-8")
        rc, out, err = _run_main([str(report)])
        self.assertEqual(rc, 1)
        self.assertEqual(err, "")
        self.assertEqual(
            out.strip(),
            "ERROR: 1 cited ids have no footnote definition: ['E0931']",
        )
        self.assertEqual(report.read_text(encoding="utf-8"), orig)

    def test_inline_heading_mention_does_not_split_table(self) -> None:
        report = self.dir / "inline-mention.md"
        report.write_text(
            _sample_report(
                table="| E0927 | mentions ## Citation footnotes\n| row | 2 |\n\n"
            ),
            encoding="utf-8",
        )
        rc, _out, err = _run_main([str(report)])
        self.assertEqual(rc, 0)
        self.assertEqual(err, "")
        content = report.read_text(encoding="utf-8")
        self.assertIn("| row | 2 |", content)

    def test_preserves_file_mode_0600_and_0644(self) -> None:
        for mode in (0o600, 0o644):
            report = self.dir / f"mode-{oct(mode)}.md"
            report.write_text(_sample_report(), encoding="utf-8")
            os.chmod(report, mode)
            rc, _out, err = _run_main([str(report)])
            self.assertEqual(rc, 0)
            self.assertEqual(err, "")
            self.assertEqual(stat.S_IMODE(os.lstat(report).st_mode), mode)

    def test_isolated_subprocess_invocation_and_double_dash_path(self) -> None:
        report = self.dir / "-leading-dash.md"
        report.write_text(_sample_report(), encoding="utf-8")
        proc = subprocess.run(
            [sys.executable, "-I", str(SCRIPT), "--", str(report)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("citations numbered: 2", proc.stdout)
        self.assertIn("<sup>[1](#E0927)</sup>", report.read_text(encoding="utf-8"))

    def test_python39_ast_parse(self) -> None:
        source = SCRIPT.read_text(encoding="utf-8")
        ast.parse(source, filename=str(SCRIPT), feature_version=(3, 9))
        test_source = Path(__file__).read_text(encoding="utf-8")
        ast.parse(test_source, filename=__file__, feature_version=(3, 9))


class CiteSupIOAndCLIGuardTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_cli_usage_help_and_flag_injection(self) -> None:
        rc, out, err = _run_main([])
        self.assertEqual(rc, 2)
        self.assertEqual(out, "")
        self.assertIn("usage:", err)

        rc, out, err = _run_main(["a.md", "b.md"])
        self.assertEqual(rc, 2)
        self.assertIn("usage:", err)

        rc, out, err = _run_main(["--help"])
        self.assertEqual(rc, 0)
        self.assertIn("usage:", out)
        self.assertEqual(err, "")

        rc, out, err = _run_main(["-h"])
        self.assertEqual(rc, 0)
        self.assertIn("usage:", out)

        bad_flag = _join("-", "\x1b[31m", "bogus")
        rc, out, err = _run_main([bad_flag])
        self.assertEqual(rc, 2)
        self.assertEqual(out, "")
        self.assertNotIn("\x1b", err)
        self.assertIn("unexpected option", err)

    def test_cli_rejects_empty_nul_surrogate_controls_and_dirs(self) -> None:
        cases = [
            "",
            "bad\x00.md",
            "bad\ud800.md",
            "bad\x1b[31m.md",
            "bad\x9b31m.md",
            "bad\n.md",
            ".",
            "..",
            str(self.dir) + "/",
        ]
        for arg in cases:
            rc, _out, err = _run_main(["--", arg])
            self.assertEqual(rc, 2, f"expected rc=2 for {arg!r}")
            self.assertNotIn("\x1b", err)
            self.assertNotIn("\x9b", err)

    def test_rejects_symlink(self) -> None:
        real = self.dir / "real.md"
        real.write_text(_sample_report(), encoding="utf-8")
        link = self.dir / "link.md"
        link.symlink_to(real)
        rc, _out, err = _run_main([str(link)])
        self.assertEqual(rc, 1)
        self.assertIn("ERROR:", err)
        self.assertIn("[^E0927]", real.read_text(encoding="utf-8"))

    def test_rejects_hardlink(self) -> None:
        first = self.dir / "first.md"
        first.write_text(_sample_report(), encoding="utf-8")
        second = self.dir / "second.md"
        os.link(first, second)
        rc, _out, err = _run_main([str(first)])
        self.assertEqual(rc, 1)
        self.assertIn("hardlink", err)
        self.assertIn("[^E0927]", first.read_text(encoding="utf-8"))
        self.assertIn("[^E0927]", second.read_text(encoding="utf-8"))

    def test_rejects_directory_and_fifo_without_blocking(self) -> None:
        rc, _out, err = _run_main([str(self.dir)])
        self.assertEqual(rc, 1)
        self.assertIn("not a regular file", err)

        fifo = self.dir / "pipe.md"
        os.mkfifo(fifo)
        start = time.monotonic()
        rc, _out, err = _run_main([str(fifo)])
        elapsed = time.monotonic() - start
        self.assertEqual(rc, 1)
        self.assertLess(elapsed, 2.0)
        self.assertIn("not a regular file", err)

    def test_bounded_read_rejects_oversized_file(self) -> None:
        report = self.dir / "big.md"
        payload = _sample_report()
        report.write_text(payload, encoding="utf-8")
        with mock.patch.object(CITE, "MAX_BYTES", len(payload.encode("utf-8")) - 1):
            rc, _out, err = _run_main([str(report)])
        self.assertEqual(rc, 1)
        self.assertIn("exceeds maximum size", err)
        self.assertEqual(report.read_text(encoding="utf-8"), payload)

    def test_rejects_invalid_utf8_and_nul_in_file(self) -> None:
        bad_utf8 = self.dir / "bad-utf8.md"
        bad_utf8.write_bytes(b"\xff\xfeinvalid")
        rc, _out, err = _run_main([str(bad_utf8)])
        self.assertEqual(rc, 1)
        self.assertIn("UTF-8", err)

        has_nul = self.dir / "has-nul.md"
        has_nul.write_bytes(b"hello\x00world")
        rc, _out, err = _run_main([str(has_nul)])
        self.assertEqual(rc, 1)
        self.assertIn("NUL", err)

    def test_rejects_surrogate_in_decoded_content(self) -> None:
        raw_surrogate = self.dir / "surrogate-bytes.md"
        raw_surrogate.write_bytes(b"hello \xed\xa0\x80 world\n")
        rc, _out, err = _run_main([str(raw_surrogate)])
        self.assertEqual(rc, 1)
        self.assertIn("UTF-8", err)

        report = self.dir / "surrogate.md"
        report.write_text(_sample_report(), encoding="utf-8")
        orig_read = CITE._read_regular_file

        def _fake_read(_path: str):
            text, st = orig_read(_path)
            return text.replace("Claim 1", "Claim\ud800 1"), st

        with mock.patch.object(CITE, "_read_regular_file", side_effect=_fake_read):
            rc2, _out2, err2 = _run_main([str(report)])
        self.assertEqual(rc2, 1)
        self.assertIn("ERROR:", err2)

    def test_temp_cleanup_on_replace_error(self) -> None:
        report = self.dir / "replace-fail.md"
        orig = _sample_report()
        report.write_text(orig, encoding="utf-8")
        with mock.patch.object(os, "replace", side_effect=OSError("disk full")):
            rc, _out, err = _run_main([str(report)])
        self.assertEqual(rc, 1)
        self.assertIn("disk full", err)
        self.assertEqual(report.read_text(encoding="utf-8"), orig)
        leftovers = [p.name for p in self.dir.iterdir() if p.name.startswith(".cite_sup_")]
        self.assertEqual(leftovers, [])

    def test_concurrent_replace_detected_and_temp_cleaned(self) -> None:
        report = self.dir / "swap.md"
        report.write_text(_sample_report(), encoding="utf-8")
        real_fchmod = os.fchmod
        real_fsync = os.fsync

        def _swap_during_fsync(fd: int) -> None:
            real_fsync(fd)
            other = self.dir / "other.md"
            other.write_text("external\n", encoding="utf-8")
            os.replace(other, report)

        with mock.patch.object(os, "fsync", side_effect=_swap_during_fsync), mock.patch.object(
            os, "fchmod", side_effect=real_fchmod
        ):
            rc, _out, err = _run_main([str(report)])
        self.assertEqual(rc, 1)
        self.assertIn("replaced concurrently", err)
        self.assertEqual(report.read_text(encoding="utf-8"), "external\n")
        leftovers = [p.name for p in self.dir.iterdir() if p.name.startswith(".cite_sup_")]
        self.assertEqual(leftovers, [])

    def test_keyboard_interrupt_exits_130_and_cleans_temp(self) -> None:
        report = self.dir / "intr.md"
        orig = _sample_report()
        report.write_text(orig, encoding="utf-8")
        with mock.patch.object(os, "fsync", side_effect=KeyboardInterrupt):
            rc, _out, err = _run_main([str(report)])
        self.assertEqual(rc, 130)
        self.assertIn("interrupted", err)
        self.assertEqual(report.read_text(encoding="utf-8"), orig)
        leftovers = [p.name for p in self.dir.iterdir() if p.name.startswith(".cite_sup_")]
        self.assertEqual(leftovers, [])

    def test_error_output_sanitizes_ansi_and_secret(self) -> None:
        secret = _join("Z9q", "X7k", "M2p", "V5n", "R8t")
        bad_err = _join(
            "\x1b[31m\x9b1m\x1b(B",
            "failed opening ",
            "ht", "tps://", "u", "ser", ":", secret, "@", "db.example/main",
        )
        with mock.patch.object(CITE, "_read_regular_file", side_effect=OSError(bad_err)):
            rc, _out, err = _run_main([str(self.dir / "x.md")])
        self.assertEqual(rc, 1)
        self.assertNotIn(secret, err)
        self.assertNotIn("\x1b", err)
        self.assertNotIn("\x9b", err)
        self.assertIn("[REDACTED]", err)

    def test_read_and_dir_open_use_cloexec(self) -> None:
        cloexec = getattr(os, "O_CLOEXEC", 0)
        if cloexec == 0:
            self.skipTest("O_CLOEXEC unavailable on this platform")
        report = self.dir / "cloexec.md"
        report.write_text(_sample_report(), encoding="utf-8")
        seen_opens: list[tuple[str, int]] = []
        real_open = os.open

        def _spy_open(path: str, flags: int, *args: int, **kwargs: int) -> int:
            if path in (str(report), str(self.dir)):
                seen_opens.append((path, flags))
            return real_open(path, flags, *args, **kwargs)

        with mock.patch.object(os, "open", side_effect=_spy_open):
            rc, _out, err = _run_main([str(report)])
        self.assertEqual(rc, 0, err)
        self.assertEqual({p for p, _f in seen_opens}, {str(report), str(self.dir)})
        for path, flags in seen_opens:
            self.assertTrue(flags & cloexec, f"missing O_CLOEXEC for {path} flags={flags:#x}")


class SanitizerTests(unittest.TestCase):
    def _check_redacted(self, sample: str, secrets: list[str]) -> str:
        once = CITE.sanitize_diagnostic(sample)
        twice = CITE.sanitize_diagnostic(once)
        self.assertEqual(once, twice, f"not idempotent:\n  once={once!r}\n  twice={twice!r}")
        for sec in secrets:
            self.assertNotIn(sec, once, f"secret leaked in {once!r}")
        self.assertIn("[REDACTED]", once, f"missing redaction marker in {once!r}")
        return once

    def test_ansi_c1_iso2022_and_controls_stripped(self) -> None:
        sec = _join("k9P", "m2Q", "r7S", "t4V")
        raw = _join(
            "\x1b[31merr\x1b[0m ",
            "\x9b32;1mC1\x9bm ",
            "\x9d0;hidden\x9c ",
            "\x1b]8;;", "ht", "tps://", "a", ":", sec, "@", "evil.example\x07link\x1b]8;;\x07 ",
            "\x1bPignored\x1b\\ ",
            "Be\x1b(Barer ", sec, " ",
            "to\x9b0mken=", sec, " ",
            "a\x00b\x07c\x7fd\x85e\u202ef",
        )
        out = self._check_redacted(raw, [sec, "\x1b", "\x9b", "\x9d", "\x9c", "\x00", "\x07", "\x7f", "\x85", "\u202e", "hidden"])
        self.assertIn("abcdef", out)
        self.assertNotIn("\x1b(B", out)

    def test_pem_openssh_and_ppk_blocks(self) -> None:
        body_a = _join("MIIE", "owIB", "AAKC", "AQEA", "z9x8", "c7v6")
        pem = _join(
            "pre ",
            "-----BEG", "IN RSA PRI", "VATE KEY-----\n",
            body_a, "\n",
            "-----EN", "D RSA PRI", "VATE KEY-----",
            " post",
        )
        self._check_redacted(pem, [body_a, "RSA PRI"])

        openssh_body = _join("b3BlbnNzaC", "1rZXktdjE", "AAAA")
        openssh = _join(
            "-----BEG", "IN OPENSSH PRI", "VATE KEY-----\n",
            openssh_body,
        )
        self._check_redacted(openssh, [openssh_body])

        ppk_secret = _join("AAAB", "3Nza", "C1yc", "2EAAA")
        ppk_mac = _join("a1b2c3d4", "e5f60718", "9a0b1c2d")
        ppk = _join(
            "PuTTY-User-", "Key-File-3: ssh-ed25519\n",
            "Encryption: none\n",
            "Comment: test\n",
            "Public-Lines: 1\n",
            ppk_secret, "\n",
            "Pri", "vate-Lines: 1\n",
            ppk_secret, "\n",
            "Pri", "vate-MAC: ", ppk_mac, "\n",
            "after prose",
        )
        out = self._check_redacted(ppk, [ppk_secret, ppk_mac])
        self.assertIn("after prose", out)

    def test_uri_and_bare_userinfo_variants(self) -> None:
        pw = _join("P4s", "sW0r", "d99")
        cases = [
            _join("ht", "tps://", "al", "ice", ":", pw, "@", "db.example/app"),
            _join("ht", "tps%3A%2F%2F", "al", "ice", "%3A", pw, "%40", "db.example%2Fapp"),
            _join("ht", "tps%253A%252F%252F", "al", "ice", "%253A", pw, "%2540", "db.example%252Fapp"),
            _join("al", "ice", ":", pw, "@", "db.example"),
            _join("al", "ice", "%3A", pw, "%40", "db.example"),
            _join("al", "ice", "%253A", pw, "%2540", "db.example"),
            _join("al", "ice", ":", pw, "@/"),
            _join(pw, "@/"),
            _join("ht", "tps://", "al", "ice", ":/@", "db.example/p"),
            _join("ht", "tps://", "al", "ice", "://@", "db.example/p"),
            _join("al", "ice", ":/@", "db.example"),
            _join("al", "ice", "://@", "db.example"),
            _join("[REDACTED] ", pw, "@db.example"),
            _join("ht", "tps://[REDACTED] ", pw, "@db.example/p"),
            _join("[[REDACTED]] ", pw, "@db.example"),
            _join("//", pw, "@db.example"),
        ]
        for case in cases:
            self._check_redacted(case, [pw])

    def test_query_params_nested_urls_and_json_kv(self) -> None:
        sec = _join("qSec", "9876", "zXyW")
        cases = [
            _join("ht", "tps://example.com/a?to", "ken=", sec, "&page=2"),
            _join("ht", "tps://example.com/a?api_", "key%3D", sec, "%26page%3D2"),
            _join("ht", "tps://example.com/a?sec", "ret%253D", sec, "%2526p%253D1"),
            _join("url=", "ht", "tps%3A%2F%2Fexample.com%2F%3Fto", "ken%3D", sec),
            _join("redirect=", "ht", "tps%253A%252F%252F", "u", "%253A", sec, "%2540evil.example"),
            _join('href="', "ht", "tps://example.com/cb?co", "de=", sec, '"'),
            _join("redirect=", "ht", "tps%3A%2F%2Fexample.com%2F%3Fbar%3D", "gh", "p_", sec, "1234"),
            _join('{"access_', 'tok', 'en": "', sec, '"}'),
            _join("api_", "key: ", sec),
            _join("web", "hook_url=", "ht", "tps://example.com/hook/", sec),
        ]
        for case in cases:
            self._check_redacted(case, [sec])

    def test_auth_digest_and_no_colon_headers(self) -> None:
        sec = _join("dAuth", "5544", "kLmN")
        cases = [
            _join("Authori", "zation: Bea", "rer ", sec),
            _join("Authori", "zation Bea", "rer ", sec),
            _join("Authori", "zation: Bas", "ic ", sec),
            _join("Authori", "zation: Tok", "en ", sec),
            _join(
                "Authori", "zation: Dig", "est ",
                'username="', sec, '", realm="r", nonce="n1", response="r1", opaque="o1"',
            ),
            _join(
                "Dig", "est ",
                'username="', sec, '", realm="r", nonce="n2", response="r2"',
            ),
            _join("Bea", "rer ", sec),
            _join("Tok", "en ", sec),
            _join("Bas", "ic ", sec),
            _join("x-api-", "key ", sec),
            _join("x-custom-api-tok", "en ", sec),
            _join("x-goog-api-", "key: ", sec),
            _join("coo", "kie sid=", sec),
        ]
        for case in cases:
            self._check_redacted(case, [sec])

    def test_cli_flags_and_chained_smuggled_tails(self) -> None:
        sec = _join("smug", "T4il", "8899")
        cases = [
            _join("--", "api-", "key", "=", sec),
            _join("--", "pass", "word", " ", '"', sec, '"'),
            _join("cu", "rl", " -", "u ", "ad", "min", ":", sec, " ht", "tps://example.com"),
            _join("to", "ken= [REDACTED] ", sec),
            _join("to", "ken= [REDACTED] ", sec, " trailing"),
            _join("// [REDACTED] ", sec),
            _join("// [REDACTED] ", sec, " trailing"),
            _join("to", "ken=//[REDACTED] ", sec),
            _join("to", "ken=//[REDACTED] ", sec, " trailing"),
            _join("to", "ken=// [REDACTED] [REDACTED] ", sec),
            _join("to", "ken=// [REDACTED] [REDACTED] ", sec, " trailing"),
            _join("Bea", "rer [[REDACTED]] ", sec),
            _join("Bea", "rer [[REDACTED]] ", sec, " trailing"),
            _join("Bea", "rer [REDACTED] ", sec),
            _join("Bea", "rer [REDACTED] ", sec, " trailing"),
            _join("Dig", "est [[REDACTED]] ", sec),
            _join("Dig", "est [[REDACTED]] ", sec, " trailing"),
            _join("--hea", 'der "Authori', "zation: Bea", "rer [[REDACTED]] ", sec, '"'),
            _join("--bea", "rer [[REDACTED]] ", sec),
            _join("--au", 'th="Bea', "rer [[REDACTED]] ", sec, '"'),
            _join("--to", "ken=[[REDACTED]] ", sec),
            _join("cli_bearer_dbl_1 --bea", "rer [[REDACTED]] ", sec),
        ]
        for case in cases:
            out = self._check_redacted(case, [sec])
            if case.endswith(" trailing"):
                self.assertTrue(out.endswith(" trailing"), f"lost trailing prose in {out!r}")

    def test_webhooks_discord_and_slack_12char(self) -> None:
        disc_tok = _join("AbCdEf", "123456", "_xyz")
        slack_12 = _join("a1B2c3", "D4e5F6")
        cases = [
            _join("ht", "tps://disc", "ord.com/api/v10/web", "hooks/123456789/", disc_tok),
            _join("ht", "tps://disc", "ord.com/api/v9/web", "hooks/123456789/", disc_tok),
            _join("ht", "tps://disc", "ordapp.com/api/web", "hooks/123456789/", disc_tok),
            _join("ht", "tps://DiSc", "OrD.cOm/api/v10/web", "hooks/123/", disc_tok),
            _join("ht", "tps://ptb.disc", "ord.com%2Fapi%2Fv10%2Fweb", "hooks%2F123%2F", disc_tok),
            _join("ht", "tps%253A%252F%252Fdisc", "ord.com%252Fapi%252Fv9%252Fweb", "hooks%252F123%252F", disc_tok),
            _join("ht", "tps://ho", "oks.sla", "ck.com/services/T00000000/B00000000/", slack_12),
            _join("ht", "tps://ho", "oks.sla", "ck-gov.com/workflows/T1/B2/", slack_12),
            _join("ht", "tps://ho", "oks.sla", "ck.com%2Fservices%2FT1%2FB2%2F", slack_12),
            _join("ht", "tps%253A%252F%252Fho", "oks.sla", "ck.com%252Fservices%252FT1%252FB2%252F", slack_12),
        ]
        for case in cases:
            out = self._check_redacted(case, [disc_tok, slack_12])
            self.assertNotIn("[[REDACTED]]", out)

    def test_spaced_equals_mixed_case_and_full_rfc7616(self) -> None:
        sec = _join("mCase", "7711", "qWxZ")
        cases = [
            (_join("to", "ken = ", sec), [sec]),
            (_join("to", "ken = [REDACTED] ", sec), [sec]),
            (_join("BE", "ARER ", sec), [sec]),
            (_join("X-ApI-", "kEy ", sec), [sec]),
            (_join("dIg", 'EsT username="', sec, '", nonce="n1", response="r1"'), [sec, "r1"]),
            (
                _join(
                    "Authori", "zation: Dig", 'est username="', sec,
                    '", qop="auth", nc=00000001, cnonce="c9", uri="/", ',
                    'response="r9", opaque="o9", userhash=true, realm="test@host"',
                ),
                [sec, "c9", "r9", "o9"],
            ),
            (_join("cu", "rl", " -", 'H "', "Authori", "zation: ", "Bea", "rer ", "[[REDACTED]] ", sec, '" ht', "tps://example.com"), [sec]),
            (_join("cu", "rl", " --", "us", "er", "=", "ad", "min", ":", sec, " ht", "tps://example.com"), [sec]),
            (_join("ht", "tps://u:", sec, "%40tail@db.example/p"), [sec]),
            (_join("ht", "tps://u:a/", sec, "@db.example/p"), [sec]),
            (_join("ht", "tps://u:", sec, "/@db.example/p"), [sec]),
            (_join("u%3A", sec, "%40%2F"), [sec]),
            (_join("u%253A", sec, "%2540%252F"), [sec]),
        ]
        for sample, secrets in cases:
            self._check_redacted(sample, secrets)

    def test_token_prefixes_and_deferred_bracket_collapse(self) -> None:
        prefixes = [
            _join("sk", "-", "ant-api03-", "abcdefgh"),
            _join("gh", "p_", "1234567890", "abcdef"),
            _join("git", "hub_pat_", "11AABBCCDD", "223344"),
            _join("AK", "IA", "ABCDEFGHIJKL1234"),
            _join("AI", "za", "SyAbCdEfGhIj1234"),
            _join("xo", "xb-", "123456789-abcd"),
            _join("xa", "pp-", "1-A12345678-xyz"),
            _join("gl", "pat-", "abcd1234efgh"),
            _join("hf", "_", "abcdefghij12"),
            _join("np", "m_", "abcdefghij12"),
            _join("py", "pi-", "abcdefghij12"),
            _join("sk", "_live_", "1234567890"),
            _join("wh", "sec_", "1234567890"),
            _join("S", "G.", "abcdefgh12.ijklmnop34"),
            _join("k", "ey-", "0123456789abcdef01234567"),
            _join("ey", "J", "abcdefghij.", "ey", "J", "klmnopqrst.", "uvwxyz12"),
            _join("ya", "29.", "a0AbCdEfGhIj1234"),
            _join("1/", "/0", "AbCdEfGhIj123456"),
            _join("xa", "i-", "AbCdEfGhIj1234"),
        ]
        for tok in prefixes:
            self._check_redacted(f"prefix={tok}", [tok])
            self._check_redacted(f"err {tok} done", [tok])

        collapsed = CITE.sanitize_diagnostic("[[[REDACTED]]] [REDACTED] [[REDACTED]]")
        self.assertEqual(collapsed, "[REDACTED]")
        self.assertEqual(CITE.sanitize_diagnostic(collapsed), collapsed)

    def test_benign_url_cli_and_prose_preservation(self) -> None:
        benign = [
            "https://example.com/docs?page=2&lang=en#section-1",
            "https://medium.com/@author/post",
            "https://example.com:8080/@author/post",
            "https://unpkg.com/pkg@1.2.3/index.js",
            "mailto:alice@example.com",
            "alice@example.com",
            "git@github.com:org/repo.git",
            'href="https://example.com/docs?page=2"',
            "redirect=https://example.com/home?tab=1",
            "python3 -I cite_sup.py report.md --max-tokens 4096 --token-count 42 --password-file p",
            "git status -u && grep -n foo bar.md",
            "curl -sS https://example.com/status",
            "Bearer tokens expire in 1 hour; Digest authentication uses RFC 7616; Basic usage.",
            "exit_code=1 status_code=404 code=200 key-management-service sk-learn disk-image re_compile",
            '12. <a id="E0927"></a>E0927 — Claim — Source, p.1.',
        ]
        for item in benign:
            self.assertEqual(CITE.sanitize_diagnostic(item), item, f"mutated benign: {item!r}")

    def test_wave2_smuggling_env_ovh_json_escaped_and_brackets(self) -> None:
        sec = _join("W2x", "9kP", "4mR", "7qT")
        cases = [
            _join("API_", "TOK", "EN=", sec),
            _join("export PASS", "WORD=", sec),
            _join("export DB_PASS", "WORD=", sec),
            _join("export TOK", "EN=", sec),
            _join("export API_TOK", "EN=", sec),
            _join("X-Ovh-Appli", "cation: ", sec),
            _join("X-Ovh-Con", "sumer: ", sec),
            _join("X-Ovh-Sig", "nature: ", sec),
            _join("OVH_APPLI", "CATION_KEY=", sec),
            _join("OVH_APPLI", "CATION_SECRET=", sec),
            _join("OVH_CON", "SUMER_KEY=", sec),
            _join("ht", "tps://[REDACTED]@/", sec, "@example.com/a"),
            _join("ht", "tps://user:[REDACTED]/", sec, "@example.com/a"),
            _join("ht", "tps://[REDACTED]/", sec, "@example.com/a"),
            _join("ht", "tps://[REDACTED]%2F", sec, "@example.com/a"),
            _join("ht", "tps://[REDACTED]%252F", sec, "@example.com/a"),
            _join("to", "ken=[REDACTED] ", sec),
            _join("ht", "tps://example.com/?to", "ken=[REDACTED] ", sec),
            _join("to", "ken=//[REDACTED] ", sec),
            _join("//to", "ken=[REDACTED] ", sec),
            _join("//=[REDACTED] ", sec),
            _join("to", "ken=[REDACTED] // ", sec),
            _join("to", "ken=//[REDACTED] [REDACTED] ", sec),
            _join("ht", "tps:///", sec, "@example.com/a"),
            _join("ht", "tps://@/", sec, "@example.com/a"),
            _join("ht", "tps://@%2F", sec, "@example.com/a"),
            _join("ht", "tps://%40%2F", sec, "@example.com/a"),
            _join("ht", "tps://%2540%252F", sec, "@example.com/a"),
            _join("@/", sec, "@example.com/a"),
            _join("%40%2F", sec, "@example.com/a"),
            _join("%2540%252F", sec, "@example.com/a"),
            _join("--hea", 'der "Authori', "zation: Bea", "rer //[REDACTED] ", sec, '"'),
            _join("--bea", "rer //[REDACTED] ", sec),
            _join("--hea", 'der "Authori', "zation: Bea", "rer //[REDACTED] [REDACTED] ", sec, '"'),
            _join("--bea", "rer //[REDACTED] [REDACTED] ", sec),
            _join("Authori", "zation: Dig", 'est [[REDACTED]] response="', sec, '"'),
            _join("Authori", "zation: [[REDACTED]] Dig", 'est response="', sec, '"'),
            _join("Authori", "zation: [[REDACTED]]Dig", 'est response="', sec, '"'),
            _join("Dig", 'est [[REDACTED]] response="', sec, '"'),
            _join("{\\", '"to', "ken\\", '": \\"', sec, '\\"}'),
            _join("{\\", '"pass', "word\\", '": \\"', sec, '\\"}'),
            _join("{\\", '"authori', "zation\\", '":\\"', "Bea", "rer ", sec, '\\"}'),
            _join("cu", "rl", " -", "u [REDACTED] ", sec, " ht", "tps://example.com"),
            _join("cu", "rl", " -", "u user: ", sec, " ht", "tps://example.com"),
            _join("cu", "rl", " -", "u user ", sec, " ht", "tps://example.com"),
            _join("to", "ken: ", sec),
            _join("to", "ken : ", sec),
            _join("to", "ken=[", sec),
            _join("to", "ken=[", sec, "]"),
            _join("to", "ken=[REDACTED][", sec),
            _join("to", "ken=[[", sec, "]]"),
            _join("to", "ken=[[REDACTED]]", sec),
            _join("to", "ken=[[REDACTED] ", sec),
            _join("to", "ken:[[", sec, "]]"),
            _join("to", "ken:[[REDACTED]]", sec),
            _join("to", "ken:[[REDACTED] ", sec),
            _join("[REDACTED]@", sec),
            _join("[REDACTED]@", sec, "/"),
            _join("ht", "tps://[REDACTED]@", sec),
            _join("[REDACTED]@", sec, "@example.com"),
            _join("[REDACTED]:", sec, "@example.com"),
            _join("ht", "tps:// ", sec, "@example.com"),
            _join("ht", "tps://user: ", sec, "@example.com"),
        ]
        for sample in cases:
            self._check_redacted(sample, [sec])

        idem_only = [
            _join("to", "ken=//[REDACTED] [REDACTED]"),
            _join("to", "ken=[REDACTED]]]"),
            _join("to", "ken:[REDACTED]]]"),
        ]
        for sample in idem_only:
            p1 = CITE.sanitize_diagnostic(sample)
            p2 = CITE.sanitize_diagnostic(p1)
            self.assertEqual(p1, p2, f"not idempotent: {sample!r} -> {p1!r} -> {p2!r}")
            self.assertNotIn("[[", p1)
            self.assertNotIn("]]", p1)

        escaped_auth = _join("{\\", '"authori', "zation\\", '":\\"', "Bea", "rer ", sec, '\\"}')
        esc_out = CITE.sanitize_diagnostic(escaped_auth)
        self.assertTrue(esc_out.endswith('\\"}'), f"lost escaped closing quote: {esc_out!r}")

        spaced_url = _join("cu", "rl", " -", "u [REDACTED] ", sec, " ht", "tps://example.com")
        self.assertEqual(
            CITE.sanitize_diagnostic(spaced_url),
            _join("cu", "rl", " -", "u [REDACTED] ht", "tps://example.com"),
        )
        dot_tok = _join("to", "ken=", sec, ". ok")
        self.assertEqual(
            CITE.sanitize_diagnostic(dot_tok),
            _join("to", "ken=[REDACTED]. ok"),
        )
        self.assertEqual(
            CITE.sanitize_diagnostic(_join("[to", "ken=[REDACTED]]")),
            _join("[to", "ken=[REDACTED]]"),
        )

    def test_linear_time_pathological_inputs(self) -> None:
        pathological = [
            "a:" * 25000 + "@x",
            "a@" * 20000,
            "a:b@" * 10000,
            "https://" * 15000 + "a",
            "\x1b[" * 25000,
            "[" * 25000,
            "[" * 25000 + "REDACTED",
            "[" * 25000 + " REDACTED]",
            _join("to", "ken=") + "[" * 50000,
            _join("to", "ken=") + "[a" * 25000,
            _join("to", "ken:") + "[" * 50000,
            _join("Bea", "rer ") + "[" * 25000,
            (_join("-----BEG", "IN PRI", "VATE KEY-----\n")) * 1000,
            (_join("Authori", "zation: Bea", "rer a\n")) * 5000,
            "[" * 20000 + "REDACTED" + "]" * 20000,
            _join("to", "ken=// ") + "[REDACTED] " * 5000 + "tail",
            "x-" + "a-" * 20000,
            "normal report prose with citations [1](#E0927) " * 2000,
        ]
        for idx, sample in enumerate(pathological):
            t0 = time.perf_counter()
            out = CITE.sanitize_diagnostic(sample)
            dt = time.perf_counter() - t0
            self.assertLess(dt, 0.06, f"case {idx} too slow: {dt:.4f}s")
            t1 = time.perf_counter()
            out2 = CITE.sanitize_diagnostic(out)
            dt2 = time.perf_counter() - t1
            self.assertLess(dt2, 0.06, f"case {idx} pass 2 too slow: {dt2:.4f}s")
            self.assertEqual(out, out2, f"case {idx} not idempotent")


if __name__ == "__main__":
    unittest.main()
