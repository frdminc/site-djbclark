"""Unit tests for roles/mac_dns/files/render-allow-list.py."""
from __future__ import annotations

import ast
import importlib.util
import io
import os
import pathlib
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from types import ModuleType
from unittest import mock

import yaml

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
SCRIPT = REPO_ROOT / "roles" / "mac_dns" / "files" / "render-allow-list.py"
GROUP_VARS = REPO_ROOT / "inventory" / "group_vars" / "all.yml"


def _join(*parts: str) -> str:
    return "".join(parts)


def _load_module() -> ModuleType:
    spec = importlib.util.spec_from_file_location("render_allow_list_mod", SCRIPT)
    if spec is None or spec.loader is None:
        raise RuntimeError("unable to load render-allow-list.py module spec")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


MOD = _load_module()


def _valid_vars(**overrides: object) -> dict[str, object]:
    data: dict[str, object] = {
        "tailnet_magicdns_suffix": "example.ts.net",
        "tailnet_magicdns_nameservers": ["100.100.100.100", "fd7a:115c:a1e0::53"],
        "tailnet_search_domains": ["example.ts.net", "example.org"],
    }
    data.update(overrides)
    return data


def _run_cli(*args: str) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        [sys.executable, str(SCRIPT), *args],
        capture_output=True,
        check=False,
    )


def _write_temp(dirpath: str, name: str, content: bytes | str) -> pathlib.Path:
    target = pathlib.Path(dirpath) / name
    if isinstance(content, bytes):
        target.write_bytes(content)
    else:
        target.write_text(content, encoding="utf-8")
    return target


class RenderAllowListMetadataTests(unittest.TestCase):
    def test_script_is_executable_and_py39_ast_valid(self) -> None:
        mode = SCRIPT.stat().st_mode
        self.assertTrue(bool(mode & stat.S_IXUSR))
        src = SCRIPT.read_text(encoding="utf-8")
        self.assertTrue(src.startswith("#!/usr/bin/env -S uv run --quiet --with pyyaml python3\n"))
        tree = ast.parse(src, filename=str(SCRIPT), feature_version=(3, 9))
        for node in ast.walk(tree):
            self.assertNotIsInstance(node, ast.Assert, "production code must not use assert")

    def test_real_group_vars_renders_sorted_allow_list(self) -> None:
        if not GROUP_VARS.is_file():
            self.skipTest("inventory/group_vars/all.yml not present")
        proc = _run_cli(str(GROUP_VARS))
        self.assertEqual(proc.returncode, 0, proc.stderr.decode("utf-8", errors="replace"))
        lines = proc.stdout.decode("utf-8").splitlines()
        self.assertIn("resolver greyhound-sidemirror.ts.net", lines)
        self.assertIn("nameserver 100.100.100.100", lines)
        self.assertIn("nameserver fd7a:115c:a1e0::53", lines)
        self.assertEqual(lines, sorted(set(lines)))


class RenderFunctionTests(unittest.TestCase):
    def test_valid_render_sorts_and_deduplicates(self) -> None:
        gv = _valid_vars(
            tailnet_magicdns_nameservers=["fd7a:115c:a1e0::53", "100.100.100.100", "100.100.100.100"],
            tailnet_search_domains=["z.example.org", "a.example.org", "z.example.org"],
        )
        expected = (
            "nameserver 100.100.100.100\n"
            "nameserver fd7a:115c:a1e0::53\n"
            "resolver example.ts.net\n"
            "search a.example.org\n"
            "search z.example.org\n"
        )
        self.assertEqual(MOD.render(gv), expected)

    def test_optional_search_domains_defaults_to_empty(self) -> None:
        gv = _valid_vars()
        del gv["tailnet_search_domains"]
        expected = (
            "nameserver 100.100.100.100\n"
            "nameserver fd7a:115c:a1e0::53\n"
            "resolver example.ts.net\n"
        )
        self.assertEqual(MOD.render(gv), expected)

    def test_empty_search_domains_list_allowed(self) -> None:
        gv = _valid_vars(tailnet_search_domains=[])
        expected = (
            "nameserver 100.100.100.100\n"
            "nameserver fd7a:115c:a1e0::53\n"
            "resolver example.ts.net\n"
        )
        self.assertEqual(MOD.render(gv), expected)

    def test_ipv4_and_ipv6_variants_accepted(self) -> None:
        gv = _valid_vars(
            tailnet_magicdns_nameservers=[
                "192.0.2.1",
                "198.51.100.53",
                "2001:db8::53",
                "::1",
                "::ffff:192.0.2.1",
            ],
            tailnet_search_domains=[],
        )
        out = MOD.render(gv)
        self.assertIn("nameserver 192.0.2.1\n", out)
        self.assertIn("nameserver 2001:db8::53\n", out)
        self.assertIn("nameserver ::ffff:192.0.2.1\n", out)

    def test_domain_boundary_lengths_accepted(self) -> None:
        label63 = "a" * 63
        # 63 + 1 + 63 + 1 + 63 + 1 + 61 = 253
        domain253 = f"{label63}.{label63}.{label63}.{'b' * 61}"
        self.assertEqual(len(domain253), 253)
        gv = _valid_vars(
            tailnet_magicdns_suffix=domain253,
            tailnet_search_domains=["a1-b2.c3.example"],
        )
        out = MOD.render(gv)
        self.assertIn(f"resolver {domain253}\n", out)
        self.assertIn("search a1-b2.c3.example\n", out)

    def test_rejects_non_mapping_root(self) -> None:
        for bad in (None, [], "str", 123, True, 1.5, ("a",)):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                MOD.render(bad)

    def test_rejects_bad_suffix(self) -> None:
        cases = [
            None,
            True,
            False,
            42,
            ["example.ts.net"],
            {"name": "example.ts.net"},
            "",
            "singlelabel",
            "Example.ts.net",
            "example.ts.net.",
            ".example.ts.net",
            "a..b.ts.net",
            "-bad.ts.net",
            "bad-.ts.net",
            "a" * 64 + ".ts.net",
            f"{'a' * 63}.{'b' * 63}.{'c' * 63}.{'d' * 62}",  # 254 chars
            "example.ts.net\nresolver evil.example",
            "example.ts.net\r\nresolver evil.example",
            "example.ts.net\r",
            "example.ts.net\t",
            "example.ts.net ",
            " example.ts.net",
            "example.ts.net\x00",
            "example.ts.net\x1b[31m",
            "example.\u202ets.net",
            "example.\ud800.net",
            "../../etc/passwd",
            "a/b.ts.net",
            "a_b.ts.net",
            "ex\u00e1mple.ts.net",
        ]
        for bad in cases:
            with self.subTest(bad=repr(bad)), self.assertRaises(ValueError):
                MOD.render(_valid_vars(tailnet_magicdns_suffix=bad))

    def test_rejects_missing_suffix(self) -> None:
        gv = _valid_vars()
        del gv["tailnet_magicdns_suffix"]
        with self.assertRaises(ValueError):
            MOD.render(gv)

    def test_rejects_missing_or_invalid_nameservers_container(self) -> None:
        gv = _valid_vars()
        del gv["tailnet_magicdns_nameservers"]
        with self.assertRaises(ValueError):
            MOD.render(gv)

        for bad in (None, [], "100.100.100.100", b"100.100.100.100", {}, ("100.100.100.100",), True, 123):
            with self.subTest(bad=repr(bad)), self.assertRaises(ValueError):
                MOD.render(_valid_vars(tailnet_magicdns_nameservers=bad))

    def test_rejects_invalid_nameserver_entries(self) -> None:
        cases = [
            None,
            True,
            False,
            12345,
            1.2,
            ["100.100.100.100"],
            "",
            "example.com",
            "1.2.3",
            "999.999.999.999",
            "100.100.100.100/32",
            "100.100.100.100:53",
            "100.100.100.100;id",
            "100.100.100.100\nnameserver 192.0.2.9",
            "100.100.100.100\r\n",
            "100.100.100.100 ",
            " 100.100.100.100",
            "100.100.100.100\x00",
            "100.100.100.100\x1b[0m",
            "fe80::1%en0",
            "::g",
            "01.02.03.04",
            "\u0661.\u0662.\u0663.\u0664",
            "\u202e100.100.100.100",
            "100.100.100.100\ud800",
            "0" * 65,
        ]
        for bad in cases:
            with self.subTest(bad=repr(bad)), self.assertRaises(ValueError):
                MOD.render(_valid_vars(tailnet_magicdns_nameservers=[bad]))

    def test_rejects_invalid_search_domains_container_and_entries(self) -> None:
        for bad_container in (None, "example.ts.net", b"example.ts.net", {}, ("example.ts.net",), True, 99):
            with self.subTest(bad_container=repr(bad_container)), self.assertRaises(ValueError):
                MOD.render(_valid_vars(tailnet_search_domains=bad_container))

        for bad_entry in (
            None,
            True,
            123,
            "",
            "singlelabel",
            "Upper.ts.net",
            "example.ts.net\nnameserver 192.0.2.99",
            "example.ts.net\r",
            "example.ts.net\x00",
            "example.\u2066ts.net",
            "example.\ud800.net",
            "bad.example.",
            "-bad.example",
        ):
            with self.subTest(bad_entry=repr(bad_entry)), self.assertRaises(ValueError):
                MOD.render(_valid_vars(tailnet_search_domains=[bad_entry]))

    def test_rejects_excessive_list_lengths(self) -> None:
        too_many_ns = ["192.0.2.1"] * (MOD._MAX_LIST_ITEMS + 1)
        with self.assertRaises(ValueError):
            MOD.render(_valid_vars(tailnet_magicdns_nameservers=too_many_ns))

        too_many_search = ["a.example"] * (MOD._MAX_LIST_ITEMS + 1)
        with self.assertRaises(ValueError):
            MOD.render(_valid_vars(tailnet_search_domains=too_many_search))


class FileAndYamlGuardsTests(unittest.TestCase):
    def test_valid_yaml_file_cli(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            yml = _write_temp(
                td,
                "all.yml",
                "tailnet_magicdns_suffix: example.ts.net\n"
                "tailnet_magicdns_nameservers:\n"
                "  - 100.100.100.100\n"
                "  - \"fd7a:115c:a1e0::53\"\n",
            )
            proc = _run_cli(str(yml))
            self.assertEqual(proc.returncode, 0, proc.stderr.decode("utf-8", errors="replace"))
            self.assertEqual(
                proc.stdout.decode("utf-8"),
                "nameserver 100.100.100.100\nnameserver fd7a:115c:a1e0::53\nresolver example.ts.net\n",
            )

    def test_rejects_symlink_directory_fifo_and_missing(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            real = _write_temp(
                td,
                "real.yml",
                "tailnet_magicdns_suffix: example.ts.net\n"
                "tailnet_magicdns_nameservers:\n  - 100.100.100.100\n",
            )
            link = pathlib.Path(td) / "link.yml"
            link.symlink_to(real)
            proc_sym = _run_cli(str(link))
            self.assertEqual(proc_sym.returncode, 1)
            self.assertIn(b"symlink", proc_sym.stderr)

            proc_dir = _run_cli(td)
            self.assertEqual(proc_dir.returncode, 1)
            self.assertIn(b"not a regular file", proc_dir.stderr)

            fifo = pathlib.Path(td) / "pipe.yml"
            os.mkfifo(fifo)
            proc_fifo = subprocess.run(
                [sys.executable, str(SCRIPT), str(fifo)],
                capture_output=True,
                timeout=3,
                check=False,
            )
            self.assertEqual(proc_fifo.returncode, 1)
            self.assertIn(b"not a regular file", proc_fifo.stderr)

            proc_missing = _run_cli(str(pathlib.Path(td) / "missing.yml"))
            self.assertEqual(proc_missing.returncode, 1)
            self.assertIn(b"cannot open", proc_missing.stderr)

    def test_rejects_oversize_file(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            big = pathlib.Path(td) / "big.yml"
            big.write_bytes(b"a: " + b"x" * MOD._MAX_YAML_BYTES)
            proc = _run_cli(str(big))
            self.assertEqual(proc.returncode, 1)
            self.assertIn(b"byte limit", proc.stderr)

    def test_rejects_non_utf8_and_nul_bytes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            bad_utf8 = _write_temp(td, "bad.yml", b"tailnet_magicdns_suffix: \xff\xfe\n")
            proc_utf8 = _run_cli(str(bad_utf8))
            self.assertEqual(proc_utf8.returncode, 1)
            self.assertIn(b"UTF-8", proc_utf8.stderr)

            nul_file = _write_temp(td, "nul.yml", b"tailnet_magicdns_suffix: example.ts.net\x00\n")
            proc_nul = _run_cli(str(nul_file))
            self.assertEqual(proc_nul.returncode, 1)
            self.assertIn(b"NUL", proc_nul.stderr)

    def test_rejects_empty_null_non_mapping_and_multi_doc_yaml(self) -> None:
        cases = {
            "empty.yml": "",
            "comment.yml": "# just a comment\n",
            "null.yml": "null\n",
            "list.yml": "- a\n- b\n",
            "scalar.yml": "hello\n",
            "bool.yml": "true\n",
            "multidoc.yml": "---\ntailnet_magicdns_suffix: a.example\n---\nb: 1\n",
        }
        with tempfile.TemporaryDirectory() as td:
            for name, content in cases.items():
                with self.subTest(name=name):
                    path = _write_temp(td, name, content)
                    proc = _run_cli(str(path))
                    self.assertEqual(proc.returncode, 1, f"{name}: {proc.stderr!r}")
                    self.assertEqual(proc.stdout, b"")

    def test_rejects_malformed_yaml_without_leaking_content(self) -> None:
        marker_val = _join("sk", "-", "9876", "5432", "10ab", "cdef")
        content = f"tailnet_magicdns_suffix: [unclosed {marker_val}\n"
        with tempfile.TemporaryDirectory() as td:
            path = _write_temp(td, "bad.yml", content)
            proc = _run_cli(str(path))
            self.assertEqual(proc.returncode, 1)
            stderr = proc.stderr.decode("utf-8", errors="replace")
            self.assertIn("invalid YAML", stderr)
            self.assertNotIn(marker_val, stderr)

    def test_rejects_duplicate_allow_list_keys(self) -> None:
        content = (
            "tailnet_magicdns_suffix: first.example\n"
            "tailnet_magicdns_suffix: second.example\n"
            "tailnet_magicdns_nameservers:\n  - 100.100.100.100\n"
        )
        with tempfile.TemporaryDirectory() as td:
            path = _write_temp(td, "dup.yml", content)
            proc = _run_cli(str(path))
            self.assertEqual(proc.returncode, 1)
            self.assertIn(b"duplicate YAML key", proc.stderr)

    def test_rejects_yaml_bool_in_suffix(self) -> None:
        content = (
            "tailnet_magicdns_suffix: yes\n"
            "tailnet_magicdns_nameservers:\n  - 100.100.100.100\n"
        )
        with tempfile.TemporaryDirectory() as td:
            path = _write_temp(td, "bool_suffix.yml", content)
            proc = _run_cli(str(path))
            self.assertEqual(proc.returncode, 1)
            self.assertIn(b"bool", proc.stderr)

    def test_rejects_deeply_nested_yaml(self) -> None:
        depth = MOD._MAX_YAML_DEPTH + 10
        content = ("[" * depth) + "1" + ("]" * depth)
        with tempfile.TemporaryDirectory() as td:
            path = _write_temp(td, "deep.yml", content)
            proc = _run_cli(str(path))
            self.assertEqual(proc.returncode, 1)
            self.assertIn(b"nesting depth", proc.stderr)

    def test_rejects_alias_and_merge_bombs_and_cyclic_merge(self) -> None:
        alias_lines = ["a: &a [x, x]"]
        prev = "a"
        for idx in range(12):
            cur = f"b{idx}"
            alias_lines.append(f"{cur}: &{cur} [*{prev}, *{prev}, *{prev}, *{prev}, *{prev}, *{prev}]")
            prev = cur
        alias_bomb = "\n".join(alias_lines) + "\n"

        # Fan-out merge bomb
        fan_lines = ["f0: &f0 {a: 1, b: 2, c: 3, d: 4}"]
        prev_f = "f0"
        for idx in range(1, 14):
            cur_f = f"f{idx}"
            fan_lines.append(f"{cur_f}: &{cur_f}\n  <<: [*{prev_f}, *{prev_f}]")
            prev_f = cur_f
        fan_bomb = "\n".join(fan_lines) + "\n"

        cyclic_merge = "a: &a\n  <<: *a\n  x: 1\n"

        with tempfile.TemporaryDirectory() as td:
            for name, body in (
                ("alias.yml", alias_bomb),
                ("fan.yml", fan_bomb),
                ("cyclic.yml", cyclic_merge),
            ):
                with self.subTest(name=name):
                    path = _write_temp(td, name, body)
                    proc = _run_cli(str(path))
                    self.assertEqual(proc.returncode, 1, proc.stderr.decode("utf-8", errors="replace"))
                    self.assertIn(b"YAML", proc.stderr)

    def test_rejects_python_tag(self) -> None:
        content = "x: !!python/object/apply:os.system ['echo hi']\n"
        with tempfile.TemporaryDirectory() as td:
            path = _write_temp(td, "tag.yml", content)
            proc = _run_cli(str(path))
            self.assertEqual(proc.returncode, 1)
            self.assertIn(b"invalid YAML", proc.stderr)

    def test_handles_recursion_and_memory_errors_cleanly(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            path = _write_temp(
                td,
                "ok.yml",
                "tailnet_magicdns_suffix: example.ts.net\n"
                "tailnet_magicdns_nameservers:\n  - 100.100.100.100\n",
            )
            for exc_cls, expected in (
                (RecursionError, "nesting depth"),
                (MemoryError, "memory limit"),
            ):
                with self.subTest(exc_cls=exc_cls.__name__):
                    err = io.StringIO()
                    with mock.patch.object(yaml, "load", side_effect=exc_cls("boom")), mock.patch.object(sys, "stderr", err):
                        rc = MOD.main(["render-allow-list.py", str(path)])
                    self.assertEqual(rc, 1)
                    self.assertIn(expected, err.getvalue())


class CliAndPipeTests(unittest.TestCase):
    def test_argv_count_and_invalid_path_args(self) -> None:
        self.assertEqual(_run_cli().returncode, 2)
        self.assertEqual(_run_cli("a.yml", "b.yml").returncode, 2)

        for bad_arg in (
            "",
            "bad\npath.yml",
            "bad\rpath.yml",
            "bad\tpath.yml",
            "bad\x1b[31mpath.yml",
            "bad\u202epath.yml",
            "bad\u2066path.yml",
        ):
            with self.subTest(bad_arg=repr(bad_arg)):
                err = io.StringIO()
                with mock.patch.object(sys, "stderr", err):
                    rc = MOD.main(["render-allow-list.py", bad_arg])
                self.assertEqual(rc, 2)
                self.assertNotIn("\x1b", err.getvalue())
                self.assertNotIn("\u202e", err.getvalue())

        # NUL and lone surrogate via direct main() call (OS exec rejects NUL)
        for bad_arg in ("bad\x00path.yml", "bad\ud800path.yml"):
            with self.subTest(bad_arg=repr(bad_arg)):
                err = io.StringIO()
                with mock.patch.object(sys, "stderr", err):
                    rc = MOD.main(["render-allow-list.py", bad_arg])
                self.assertEqual(rc, 2)

    def test_keyboard_interrupt_exits_130(self) -> None:
        err = io.StringIO()
        with mock.patch.object(MOD, "_read_yaml_file", side_effect=KeyboardInterrupt), mock.patch.object(sys, "stderr", err):
            rc = MOD.main(["render-allow-list.py", "dummy.yml"])
        self.assertEqual(rc, 130)
        self.assertEqual(err.getvalue(), "")

    def test_broken_stdout_pipe_clean_exit(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            path = _write_temp(
                td,
                "ok.yml",
                "tailnet_magicdns_suffix: example.ts.net\n"
                "tailnet_magicdns_nameservers:\n"
                "  - 100.100.100.100\n"
                "  - fd7a:115c:a1e0::53\n",
            )
            # Mocked BrokenPipeError
            bad_out = mock.Mock()
            bad_out.write.side_effect = BrokenPipeError(32, "Broken pipe")
            err = io.StringIO()
            with mock.patch.object(sys, "stdout", bad_out), mock.patch.object(sys, "stderr", err):
                rc = MOD.main(["render-allow-list.py", str(path)])
            self.assertEqual(rc, 141)
            self.assertEqual(err.getvalue(), "")

            # Real subprocess with closed read end of pipe
            r_fd, w_fd = os.pipe()
            os.close(r_fd)
            try:
                proc = subprocess.run(
                    [sys.executable, str(SCRIPT), str(path)],
                    stdout=w_fd,
                    stderr=subprocess.PIPE,
                    check=False,
                )
            finally:
                os.close(w_fd)
            self.assertEqual(proc.returncode, 141)
            self.assertEqual(proc.stderr, b"")

    def test_stdout_oserror_returns_1_with_sanitized_stderr(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            path = _write_temp(
                td,
                "ok.yml",
                "tailnet_magicdns_suffix: example.ts.net\n"
                "tailnet_magicdns_nameservers:\n  - 100.100.100.100\n",
            )
            bad_out = mock.Mock()
            bad_out.write.side_effect = OSError(28, "No space left\x1b[31m")
            err = io.StringIO()
            with mock.patch.object(sys, "stdout", bad_out), mock.patch.object(sys, "stderr", err):
                rc = MOD.main(["render-allow-list.py", str(path)])
            self.assertEqual(rc, 1)
            self.assertIn("write failed", err.getvalue())
            self.assertNotIn("\x1b", err.getvalue())


class SanitizerTests(unittest.TestCase):
    def test_strips_ansi_osc_csi_dcs_bidi_controls_surrogates(self) -> None:
        samples = [
            ("\x1b[31mred\x1b[0m", "red"),
            ("\x1b]0;title\x07ok", "ok"),
            ("\x1b]0;title\x1b\\ok", "ok"),
            ("\x1b]0;unterminated", ""),
            ("\x1bP1$q\x1b\\clean", "clean"),
            ("\x9b31mhi\x9b0m", "hi"),
            ("\x9d0;t\x9cok", "ok"),
            ("a\u202eb\u2066c\u2069d\u200fe", "abcde"),
            ("a\x00b\x7fc\x85d", "abcd"),
            ("a\rb\nc\td\u2028e\u2029f", "a b c d e f"),
            ("ok\ud800\udfff!", "ok!"),
            ("\x1b(Bhello\x1b", "hello"),
            ("sk\x1b[0m-" + "abcdefghij", "[REDACTED]"),
        ]
        for raw, expected in samples:
            with self.subTest(raw=repr(raw)):
                got = MOD._sanitize_text(raw)
                self.assertEqual(got, expected)
                self.assertEqual(MOD._sanitize_text(got), got)

    def test_scrubs_dynamically_assembled_patterns(self) -> None:
        pem_like = _join("---", "--", "BE", "GIN", " RSA ", "PRIV", "ATE KEY", "---", "--", " abc ", "---", "--", "EN", "D", " RSA ", "PRIV", "ATE KEY", "---", "--")
        ppk_like = _join("Pu", "TTY-User-", "Key-File-", "3: ssh-rsa data")
        url_like = _join("https://", "alice", ":", "hunter99", "@example.org/x")
        hdr_sample = _join("Bea", "rer", " abc", "def", "1234", "5678", "90")
        hdr_forbid = _join("abc", "def", "1234", "5678", "90")
        kv_a = _join("api", "_key", "=", "myval", "ue123")
        kv_a_forbid = _join("myval", "ue123")
        kv_b = _join("pass", "word", ": ", "myval", "ue456")
        kv_b_forbid = _join("myval", "ue456")
        pfx_a = _join("sk", "-", "1234", "5678", "90ab", "cdef")
        pfx_a_forbid = _join("1234", "5678", "90ab", "cdef")
        pfx_b = _join("gh", "p_", "1234", "5678", "90ab", "cdef")
        pfx_c = _join("AK", "IA", "0123", "4567", "89AB", "CDEF")
        pfx_c_forbid = _join("0123", "4567", "89AB", "CDEF")
        pfx_d = _join("ey", "Jabc", "defgh", ".", "ey", "Jabc", "defgh", ".", "abcd", "efgh", "123")
        pfx_d_forbid = _join("abcd", "efgh", "123")

        cases = [
            (pem_like, _join("PRIV", "ATE KEY"), ""),
            (ppk_like, _join("ssh", "-rsa"), "data"),
            (url_like, "alice", _join("hun", "ter99")),
            (hdr_sample, hdr_forbid, ""),
            (kv_a, kv_a_forbid, ""),
            (kv_b, kv_b_forbid, ""),
            (pfx_a, pfx_a_forbid, ""),
            (pfx_b, pfx_a_forbid, ""),
            (pfx_c, pfx_c_forbid, ""),
            (pfx_d, pfx_d_forbid, ""),
        ]
        for raw, forbid1, forbid2 in cases:
            with self.subTest(raw_prefix=raw[:10]):
                got = MOD._sanitize_text(raw, max_len=200)
                self.assertIn("[REDACTED]", got)
                self.assertNotIn(forbid1, got)
                if forbid2:
                    self.assertNotIn(forbid2, got)
                self.assertEqual(MOD._sanitize_text(got, max_len=200), got)

    def test_truncation_never_splits_redacted_or_combining_and_is_idempotent(self) -> None:
        # Cut lands inside [REDACTED]
        raw_sample = "a" * 14 + " " + _join("sk", "-", "1234", "5678", "90ab", "cdef")
        got = MOD._sanitize_text(raw_sample, max_len=22)
        self.assertLessEqual(len(got), 22)
        self.assertEqual(got, "a" * 14 + " ...")
        self.assertEqual(MOD._sanitize_text(got, max_len=22), got)

        # JSON-wrapped KV value stays idempotent without doubling ']'
        json_kv = '{"' + _join("api", "_key") + '":"' + _join("myval", "999") + '"}'
        got_json = MOD._sanitize_text(json_kv, max_len=200)
        self.assertIn("[REDACTED]", got_json)
        self.assertNotIn(_join("myval", "999"), got_json)
        self.assertEqual(MOD._sanitize_text(got_json, max_len=200), got_json)

        # Truncation right after auth scheme or KV delimiter stays idempotent
        for prefix in (
            _join("  ", "api", "_key", " :"),
            _join("Bea", "rer", " "),
            _join("pass", "word", ': "'),
        ):
            raw_edge = prefix + _join("abcdef", "123456", "7890")
            edge_cap = len(prefix) + 5
            got_edge = MOD._sanitize_text(raw_edge, max_len=edge_cap)
            self.assertLessEqual(len(got_edge), edge_cap)
            self.assertEqual(MOD._sanitize_text(got_edge, max_len=edge_cap), got_edge)

        # Cut lands on combining marks (10 + 1 + 2 + 3 = 16 > 15; cut=12 is inside e+\u0301+\u0302)
        raw_comb = "a" * 10 + "e\u0301\u0302zzz"
        got_comb = MOD._sanitize_text(raw_comb, max_len=15)
        self.assertLessEqual(len(got_comb), 15)
        self.assertEqual(got_comb, "a" * 10 + "...")
        self.assertEqual(MOD._sanitize_text(got_comb, max_len=15), got_comb)

        # Linear-time sanity check on adversarial unterminated sequences and repeated markers
        pem_head = _join("---", "--", "BE", "GIN", " TEST", "---", "--", " ")
        adversarial = [
            "\x1b]0;" + ("x" * 100000),
            "\x1b[31;" * 20000,
            pem_head * 5000,
        ]
        t0 = time.monotonic()
        for sample in adversarial:
            out = MOD._sanitize_text(sample, max_len=200)
            self.assertLessEqual(len(out), 200)
            self.assertEqual(MOD._sanitize_text(out, max_len=200), out)
        self.assertLess(time.monotonic() - t0, 5.0)

    def test_stderr_never_echoes_raw_control_or_secret_in_invalid_domain(self) -> None:
        marker_val = _join("sk", "-", "9999", "8888", "7777", "6666")
        with tempfile.TemporaryDirectory() as td:
            yml = _write_temp(
                td,
                "inject.yml",
                f'tailnet_magicdns_suffix: "evil.example\\n\\x1b[31m\\u202eresolver {marker_val}"\n'
                "tailnet_magicdns_nameservers:\n  - 100.100.100.100\n",
            )
            proc = _run_cli(str(yml))
            self.assertEqual(proc.returncode, 1)
            self.assertEqual(proc.stdout, b"")
            stderr = proc.stderr.decode("utf-8", errors="replace")
            self.assertNotIn("\x1b", stderr)
            self.assertNotIn("\u202e", stderr)
            self.assertNotIn(marker_val, stderr)
            self.assertEqual(len(stderr.splitlines()), 1)

    def test_scrubs_expanded_vectors_preserves_prose_and_scales_linearly(self) -> None:
        s1 = _join("Zx9", "Q7m", "K2v", "P8n", "R4w")
        hex32 = _join("0123", "4567", "89ab", "cdef", "fedc", "ba98", "7654", "3210")
        der_body = _join("MI", "IE", "owIB", "AAKCAQEA", "0123456789abcdef" * 8)

        cases = [
            ("ppk_v2_n", _join("Pu", "TTY-User-", "Key-File-2: ssh-rsa\\nEncryption: none\\nPri", "vate-Lines: 1\\nAAAA", s1, "\\nPri", "vate-MAC: deadbeef"), [s1, "deadbeef"]),
            ("ppk_v2_rn", _join("Pu", "TTY-User-", "Key-File-2: ssh-rsa\\r\\nEncryption: none\\r\\nPri", "vate-Lines: 1\\r\\nAAAA", s1, "\\r\\nPri", "vate-MAC: deadbeef"), [s1, "deadbeef"]),
            ("ppk_v2_r", _join("Pu", "TTY-User-", "Key-File-2: ssh-rsa\\rEncryption: none\\rPri", "vate-Lines: 1\\rAAAA", s1, "\\rPri", "vate-MAC: deadbeef"), [s1, "deadbeef"]),
            ("ppk_v3_r_only", _join("Pri", "vate-Lines: 1\\rAAAA", s1), [s1]),
            ("ppk_partial", _join("Pu", "TTY-User-", "Key-File-3: ssh-ed25519\\nKey-Derivation: Argon2id\\nArgon2-Salt: ", hex32), [hex32]),
            ("ppk_bad_tail_hdr", _join("Pu", "TTY-User-", "Key-File-2: ssh-rsa\\nPri", "vate-Lines: 1\\nAAAA", s1, "\\nnot-a-mac-tail"), [s1, "not-a-mac-tail"]),
            ("ppk_bad_tail_hdrless", _join("Pri", "vate-Lines: 1\\nAAAA", s1, "\\nnot-a-mac-tail"), [s1, "not-a-mac-tail"]),
            ("ppk_mac_only", _join("AAAA", s1, "\\rPri", "vate-MAC: deadbeef01234567"), [s1, "deadbeef01234567"]),
            ("der_79", _join("k", "ey=", der_body[:79]), [der_body[:30]]),
            ("der_80", _join("k", "ey=", der_body[:80]), [der_body[:30]]),
            ("der_100", _join("k", "ey=", der_body[:100]), [der_body[:30]]),
            ("age_41", _join("AGE-", "SEC", "RET-", "KEY-", "1", "Q" * 25), ["Q" * 15]),
            ("age_59", _join("AGE-", "SEC", "RET-", "KEY-", "1", "Z" * 43), ["Z" * 20]),
            ("enc1_uri", _join("https", "%3A%2F%2F", "alice", "%3A", s1, "%40example.com%2Fpath"), [s1, "alice"]),
            ("enc2_pw", _join("https", "://", "alice", "%253a", s1, "%2540example.com/p"), [s1, "alice"]),
            ("enc2_pw_upper", _join("https", "://", "alice", "%253A", s1, "%2540example.com/p"), [s1, "alice"]),
            ("digest_hdr", _join("Author", "ization: Dig", "est ", 'username="a", response="', s1, '"'), [s1]),
            ("digest_solo", _join("Dig", "est ", 'username="a", nonce="', s1, '", response="', hex32, '"'), [s1, hex32]),
            ("digest_dbl_brk", _join("Dig", "est [[REDACTED]] ", 'username="a", response="', hex32, '"'), [hex32]),
            ("env_export_pw_sq", _join("export DB_PASS", "WORD='", s1, "'"), [s1]),
            ("env_export_pw_dq", _join("export DB_PASS", 'WORD="', s1, '"'), [s1]),
            ("env_export_tok", _join("export API_", "TOK", "EN=", s1), [s1]),
            ("query_tok", _join("https", "://example.com/a?access_", "tok", "en=", s1, "&page=2"), [s1]),
            ("query_pct1", _join("https", "://example.com/a%3Fapi_", "key%3D", s1, "%26page%3D2"), [s1]),
            ("query_pct2", _join("https", "://example.com/a%253Fapi_", "key%253D", s1, "%2526page%253D2"), [s1]),
            ("cli_u", _join("cu", "rl", " -sS ", "-u ", "alice", ":", s1, " https://example.com"), [s1, "alice"]),
            ("cli_user_eq", _join("cu", "rl", " --us", "er=", "alice", ":", s1, " https://example.com"), [s1, "alice"]),
            ("cli_user_sp", _join("cu", "rl", " --us", "er ", "alice", ":", s1, " https://example.com"), [s1, "alice"]),
            ("cli_u_glued", _join("cu", "rl", " -u", "alice", ":", s1, " https://example.com"), [s1, "alice"]),
            ("cli_u_spaced", _join("cu", "rl", " -u ", "[REDACTED] ", s1, " https://example.com"), [s1]),
            ("cli_u_quoted", _join("cu", "rl", ' -u "', "alice", ":", s1, '" https://example.com'), [s1, "alice"]),
            ("cli_u_paren", _join("cu", "rl", " -u ", "alice", ":", s1, ")"), [s1, "alice"]),
            ("cli_u_brack", _join("cu", "rl", " -u ", "alice", ":", s1, "]"), [s1, "alice"]),
            ("cli_u_tab", _join("cu", "rl", " -u ", "alice", ":", s1, "\tnext"), [s1, "alice"]),
            ("wh_discord_rel", _join("/api/v9/web", "hooks/123456789012345678/", s1), [s1, "123456789012345678"]),
            ("wh_discord_short", _join("https", "://dis", "cord.com/api/v10/web", "hooks/1234567890/", s1), [s1, "1234567890"]),
            ("wh_slack_gov", _join("https", "://hooks.sl", "ack-gov.com/services/T123456789/B123456789/", s1), [s1]),
            ("wh_slack_short6", _join("https", "://hooks.sl", "ack.com/services/T12345/B12345/", s1), [s1, "T12345"]),
            ("ovh_app_key", _join("OVH_APPLI", "CATION_KEY=", s1), [s1]),
            ("ovh_app_sec", _join("OVH_APPLI", "CATION_SEC", "RET=", s1), [s1]),
            ("ovh_sig", _join("X-Ovh-Sig", "nature: ", s1), [s1]),
            ("red_smug_at_slash", _join("https", "://[REDACTED]@/", s1, "@example.com/a"), [s1]),
            ("red_smug_slash", _join("https", "://[REDACTED]/", s1, "@example.com/a"), [s1]),
            ("red_smug_pct_slash", _join("https", "://[REDACTED]%2F", s1, "@example.com/a"), [s1]),
            ("red_smug_tok_sp", _join("tok", "en= [REDACTED] ", s1), [s1]),
            ("red_smug_tok_sp_uri", _join("https", "://example.com/a?tok", "en=[REDACTED] ", s1, "&b=2"), [s1]),
            ("dbl_slash_eq_red_sp", _join("tok", "en=// [REDACTED] ", s1), [s1]),
            ("eq_dbl_slash_red_red_sp", _join("tok", "en=//[REDACTED] [REDACTED] ", s1), [s1]),
            ("slash_only_pw_colon", _join("us", "er:/", s1, "@example.com/p"), [s1]),
            ("slash_only_pw_user", _join("us", "er/", s1, "@example.com/p"), [s1]),
            ("at_slash_bare_uri", _join("https", "://@/", s1, "@example.com/a"), [s1]),
            ("at_slash_bare_pct", _join("https", "://%2540%252F", s1, "@example.com/a"), [s1]),
            ("at_slash_bare_raw", _join("@/", s1, "@example.com/a"), [s1]),
            ("cli_bearer_dbl_slash", _join('--header "Author', "ization: Bea", "rer //[REDACTED] ", s1, '"'), [s1]),
            ("cli_bearer_dbl_slash_red", _join('--header "Author', "ization: Bea", "rer //[REDACTED] [REDACTED] ", s1, '"'), [s1]),
            ("json_esc_kv", _join(r'{\"api_', r'key\": \"', s1, r'\"}'), [s1]),
            ("json_esc_pw", _join(r'{\"pass', r'word\": \"', s1, r'\"}'), [s1]),
            ("red_at_bare_tok", _join("[REDACTED]@", s1), [s1]),
            ("https_sp_at", _join("https", ":// ", s1, "@example.com"), [s1]),
            ("hdr_nocolon", _join("X-Auth-Tok", "en ", s1), [s1]),
            ("auth_eq_bearer", _join("author", "ization=Bea", "rer ", s1), [s1]),
            ("colon_dbl_open", _join("tok", "en:[[", s1, "]]"), [s1]),
            ("eq_dbl_open", _join("tok", "en=[[", s1, "]]"), [s1]),
            ("tok_basic_lit", _join("tok", "en=bas", "ic"), ["basic"]),
        ]
        for name, raw, forbids in cases:
            with self.subTest(case=name):
                p1 = MOD._sanitize_text(raw, max_len=200000)
                p2 = MOD._sanitize_text(p1, max_len=200000)
                for forbidden in forbids:
                    self.assertNotIn(forbidden, p1)
                self.assertEqual(p1, p2)

        preserved = [
            _join("the bea", "rer tok", "en arrived safely"),
            _join("rate limit tok", "en reset"),
            _join("git push ", "-u ", "origin main"),
            _join("TOK", "EN_TTL=3600 max_tok", "ens=4096"),
            "contact alice@example.com for help",
            "git@github.com:org/repo.git",
            "https://example.com/docs?page=2",
            "https://example.com/@bob/posts",
            _join("X-Auth-Tok", "en header is missing"),
        ]
        for raw in preserved:
            with self.subTest(preserve=raw):
                self.assertEqual(MOD._sanitize_text(raw, max_len=200000), raw)

        # Ensure adversarial inputs remain strictly linear under generous CI headroom.
        scaling_samples = [
            "https://%253a%2540" * 2630,
            "https://" + "%252f%2540" * 5000 + "example.com",
            "https://" + "@ " * 25000,
            "[" * 8000 + "@example.com",
            _join("tok", "en:") + "[" * 50000,
            _join("tok", "en=") + "[" * 50000,
            _join(r'{\"pass', r'word\":\"v\"}') * 2500,
        ]
        t0 = time.monotonic()
        for sample in scaling_samples:
            out = MOD._sanitize_text(sample, max_len=200000)
            self.assertEqual(MOD._sanitize_text(out, max_len=200000), out)
        self.assertLess(time.monotonic() - t0, 2.0)


if __name__ == "__main__":
    unittest.main()
