from __future__ import annotations

import contextlib
import io
import os
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

import yaml

# Add bin/ to path so we can import registry_lint
sys.path.append(str(Path(__file__).parent.parent / "bin"))
import registry_lint


class RegistryLintTest(unittest.TestCase):
    @patch('registry_lint.fail')
    @patch('registry_lint.sys.exit')
    @patch('registry_lint.REPO')
    def test_lint_generated_paths_catches_absolute_paths(self, mock_repo, mock_exit, mock_fail):
        mock_exit.side_effect = SystemExit
        # Create a mock path
        mock_path = MagicMock()
        mock_repo.__truediv__.return_value = mock_path
        
        mock_path.exists.return_value = True
        mock_path.is_file.return_value = True
        
        # Test 1: quoted path
        mock_path.read_text.return_value = '  path: "/srv/ops"'
        try:
            registry_lint.lint_generated_paths()
        except SystemExit:
            pass
        mock_fail.assert_called_with("generated/stayturgid/fragments/grafana/dashboards/provider.yaml:1 contains an absolute path (must use portable ${OPS_ROOT...} form)")
        
        # Test 2: cd with whitespace and quote
        mock_fail.reset_mock()
        mock_path.read_text.return_value = "    cd   '/srv/ops'"
        try:
            registry_lint.lint_generated_paths()
        except SystemExit:
            pass
        mock_fail.assert_called_with("generated/stayturgid/fragments/grafana/dashboards/provider.yaml:1 contains an absolute path (must use portable ${OPS_ROOT...} form)")

    @patch('registry_lint.fail')
    @patch('registry_lint.sys.exit')
    @patch('registry_lint.REPO')
    def test_lint_generated_paths_ignores_portable_paths(self, mock_repo, mock_exit, mock_fail):
        mock_exit.side_effect = SystemExit
        # Create a mock path
        mock_path = MagicMock()
        mock_repo.__truediv__.return_value = mock_path
        
        mock_path.exists.return_value = True
        mock_path.is_file.return_value = True
        
        # Portable paths should not fail
        mock_path.read_text.return_value = '  path: "${OPS_ROOT}/ops"'
        registry_lint.lint_generated_paths()
        mock_fail.assert_not_called()
        
        mock_path.read_text.return_value = "  cd ${OPS_ROOT}/ops"
        registry_lint.lint_generated_paths()
        mock_fail.assert_not_called()

class RegistryRoleDefaultPortsTest(unittest.TestCase):
    """Guards against litellm_port/open_webui_port silently drifting from
    registry/ports.yml -- previously nothing checked these two site-owned
    role defaults against the registry at all (2026-08-03)."""

    def _write_repo(self, tmp: Path, *, litellm_port: int = 4000, open_webui_port: int = 8085) -> None:
        (tmp / "roles" / "litellm" / "defaults").mkdir(parents=True)
        (tmp / "roles" / "litellm" / "defaults" / "main.yml").write_text(f"litellm_port: {litellm_port}\n")
        (tmp / "roles" / "open_webui" / "defaults").mkdir(parents=True)
        (tmp / "roles" / "open_webui" / "defaults" / "main.yml").write_text(f"open_webui_port: {open_webui_port}\n")
        (tmp / "registry").mkdir(parents=True)
        (tmp / "registry" / "ports.yml").write_text(
            textwrap.dedent(
                """\
                hosts:
                  mac:
                    ports:
                      - {port: 4000, bind: "127.0.0.1", owner: site, service: litellm-proxy, status: active}
                      - {port: 8085, bind: "127.0.0.1", owner: site, service: open-webui, status: active}
                """
            )
        )

    def test_matching_ports_pass(self):
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            self._write_repo(tmp)
            with patch("registry_lint.REPO", tmp):
                findings: list[str] = []
                registry_lint.lint_role_default_ports(findings)
            self.assertEqual(findings, [])

    def test_mismatched_port_fails(self):
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            self._write_repo(tmp, litellm_port=4001)
            with patch("registry_lint.REPO", tmp):
                findings: list[str] = []
                registry_lint.lint_role_default_ports(findings)
            self.assertEqual(len(findings), 1)
            self.assertIn("litellm_port=4001", findings[0])
            self.assertIn("port=4000", findings[0])

    def test_missing_registry_entry_fails(self):
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            self._write_repo(tmp)
            (tmp / "registry" / "ports.yml").write_text(
                textwrap.dedent(
                    """\
                    hosts:
                      mac:
                        ports:
                          - {port: 8085, bind: "127.0.0.1", owner: site, service: open-webui, status: active}
                    """
                )
            )
            with patch("registry_lint.REPO", tmp):
                findings: list[str] = []
                registry_lint.lint_role_default_ports(findings)
            self.assertEqual(len(findings), 1)
            self.assertIn("no registry/ports.yml entry found for service 'litellm-proxy'", findings[0])


class RegistryReconcileTest(unittest.TestCase):
    """site-djbclark#107: --reconcile diffs registry/ports.yml against real
    lsof listeners. subprocess.run is mocked for lsof/ps/git so these tests
    don't depend on this machine's actual live ports."""

    LSOF_OUTPUT = (
        "p100\n" "cjava\n" "f10\n" "n127.0.0.1:10001\n"
        "p200\n" "cnode\n" "f5\n" "n127.0.0.1:20000\n"
        "p300\n" "cjava\n" "f7\n" "n127.0.0.1:30000\n"
    )
    CMDLINES = {
        "100": "java -classpath ~/.maestro/lib/* maestro.cli.AppKt mcp",
        "200": "node someOtherServer.js",
        "300": "java -classpath ~/.maestro/lib/* maestro.cli.AppKt mcp",
    }

    def _write_repo(self, tmp: Path) -> None:
        (tmp / "registry").mkdir(parents=True)
        (tmp / "registry" / "ports.yml").write_text(
            textwrap.dedent(
                """\
                hosts:
                  mac:
                    ports:
                      - {port: 10001, bind: "127.0.0.1", owner: unmanaged, service: maestro-mcp, status: active}
                      - {port: 9000, bind: "127.0.0.1", owner: site, service: stale-service, status: active}
                      - {port: 9001, bind: "127.0.0.1", owner: site, service: planned-thing, status: default-claim}
                    ephemeral_processes:
                      - pattern: "maestro.cli.AppKt mcp"
                        note: "test"
                """
            )
        )

    def _mock_subprocess_run(self, cmd, **_kwargs):
        result = MagicMock()
        if cmd[0] == "lsof":
            result.stdout = self.LSOF_OUTPUT
        elif cmd[0] == "ps":
            pid = cmd[cmd.index("-p") + 1]
            result.stdout = self.CMDLINES.get(pid, "") + "\n"
        elif cmd[0] == "git":
            result.stdout = "abc123\n"
        else:
            result.stdout = ""
        return result

    def _run_reconcile(self, tmp: Path) -> str:
        buf = io.StringIO()
        with patch("registry_lint.REPO", tmp), \
             patch("registry_lint.sys.platform", "darwin"), \
             patch("registry_lint.shutil.which", return_value="/usr/sbin/lsof"), \
             patch("registry_lint.subprocess.run", side_effect=self._mock_subprocess_run), \
             contextlib.redirect_stdout(buf):
            exit_code = registry_lint.reconcile("mac")
        self.assertEqual(exit_code, 0)  # always advisory, never fails
        return buf.getvalue()

    def test_declared_and_live_port_not_flagged(self):
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            self._write_repo(tmp)
            output = self._run_reconcile(tmp)
        self.assertNotIn("10001", output)

    def test_undeclared_non_ephemeral_port_flagged(self):
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            self._write_repo(tmp)
            output = self._run_reconcile(tmp)
        self.assertIn("live but undeclared", output)
        self.assertIn("20000", output)

    def test_undeclared_ephemeral_port_not_flagged(self):
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            self._write_repo(tmp)
            output = self._run_reconcile(tmp)
        # 30000 matches the ephemeral_processes pattern via its cmdline
        self.assertNotIn("30000", output)

    def test_declared_active_but_not_listening_flagged_stale(self):
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            self._write_repo(tmp)
            output = self._run_reconcile(tmp)
        self.assertIn("stale claim", output)
        self.assertIn("9000", output)

    def test_declared_default_claim_not_listening_not_flagged(self):
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            self._write_repo(tmp)
            output = self._run_reconcile(tmp)
        # status: default-claim (not active) -- absence is expected, not stale
        self.assertNotIn("9001", output)

    def test_no_lsof_skips_cleanly(self):
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            self._write_repo(tmp)
            with patch("registry_lint.REPO", tmp), \
                 patch("registry_lint.shutil.which", return_value=None):
                exit_code = registry_lint.reconcile("mac")
            self.assertEqual(exit_code, 0)

    def test_reconcile_flag_routes_to_reconcile_not_default_lint(self):
        with patch("registry_lint.sys.argv", ["registry_lint.py", "--reconcile"]), \
             patch("registry_lint.default_reconcile_host", return_value="mac"), \
             patch("registry_lint.reconcile", return_value=0) as mock_reconcile, \
             patch("registry_lint.lint_ports") as mock_lint_ports:
            exit_code = registry_lint.main()
        mock_reconcile.assert_called_once_with("mac")
        mock_lint_ports.assert_not_called()
        self.assertEqual(exit_code, 0)

    def _default_host(self, hostname: str, ports_yml: str | None = None) -> str:
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            self._write_repo(tmp)
            if ports_yml is not None:
                (tmp / "registry" / "ports.yml").write_text(ports_yml)
            with patch("registry_lint.REPO", tmp), \
                 patch("registry_lint.socket.gethostname", return_value=hostname):
                return registry_lint.default_reconcile_host()

    def test_default_host_is_this_machines_short_hostname_when_in_registry(self):
        both = "hosts:\n  mac:\n    ports: []\n  bigmac:\n    ports: []\n"
        self.assertEqual(self._default_host("BigMac.local", both), "bigmac")
        self.assertEqual(self._default_host("mac", both), "mac")

    def test_default_host_falls_back_to_mac_without_a_section(self):
        self.assertEqual(self._default_host("some-laptop.local"), "mac")

    def test_default_host_falls_back_to_mac_on_unreadable_registry(self):
        self.assertEqual(self._default_host("bigmac", "hosts: [unclosed"), "mac")

    def test_reconcile_flag_uses_default_host_and_explicit_host_wins(self):
        for argv, expect in ((["--reconcile"], "bigmac"), (["--reconcile", "--host", "mac"], "mac")):
            with patch("registry_lint.sys.argv", ["registry_lint.py", *argv]), \
                 patch("registry_lint.default_reconcile_host", return_value="bigmac"), \
                 patch("registry_lint.reconcile", return_value=0) as mock_reconcile:
                registry_lint.main()
            mock_reconcile.assert_called_once_with(expect)

    def test_no_flag_routes_to_default_lint_not_reconcile(self):
        with patch("registry_lint.sys.argv", ["registry_lint.py"]), \
             patch("registry_lint.reconcile") as mock_reconcile, \
             patch("registry_lint.lint_ports"), \
             patch("registry_lint.lint_role_default_ports"), \
             patch("registry_lint.lint_paths"), \
             patch("registry_lint.lint_generated_paths"):
            exit_code = registry_lint.main()
        mock_reconcile.assert_not_called()
        self.assertEqual(exit_code, 0)


class TelegramInboxSchemaTest(unittest.TestCase):
    """registry/telegram-inbox.toml schema checks (lint_telegram_inbox_schema):
    every route/cron route names a real destination, thread ids are unique,
    default exists, bound has bound_to (central-register-design-report.md
    section A + E's CI-safe half)."""

    VALID_TOML = textwrap.dedent(
        """\
        schema_version = 1
        default = "pings"

        [chats.dan]
        platform = "telegram"
        chat_id = 111

        [destinations.pings]
        chat = "dan"
        thread_id = 10
        mode = "sink"

        [destinations.triage]
        chat = "dan"
        thread_id = 30
        mode = "bound"
        bound_to = "goose-scout"

        [routes]
        "hermes-ping" = "pings"

        [cron]
        routes = {"job1" = "pings"}
        """
    )

    def _write_repo(self, tmp: Path, toml_text: str) -> None:
        (tmp / "registry").mkdir(parents=True)
        (tmp / "registry" / "telegram-inbox.toml").write_text(toml_text)

    def _lint(self, tmp: Path) -> list[str]:
        with patch("registry_lint.REPO", tmp):
            findings: list[str] = []
            registry_lint.lint_telegram_inbox_schema(findings)
        return findings

    def test_valid_schema_passes(self):
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            self._write_repo(tmp, self.VALID_TOML)
            self.assertEqual(self._lint(tmp), [])

    def test_unparseable_toml_fails(self):
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            self._write_repo(tmp, "this is not [valid toml")
            findings = self._lint(tmp)
            self.assertEqual(len(findings), 1)
            self.assertIn("cannot read/parse", findings[0])

    def test_unknown_route_destination_fails(self):
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            toml_text = self.VALID_TOML.replace('"hermes-ping" = "pings"', '"hermes-ping" = "nope"')
            self._write_repo(tmp, toml_text)
            findings = self._lint(tmp)
            self.assertEqual(len(findings), 1)
            self.assertIn("'hermes-ping'", findings[0])
            self.assertIn("'nope'", findings[0])

    def test_unknown_cron_route_destination_fails(self):
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            toml_text = self.VALID_TOML.replace('routes = {"job1" = "pings"}', 'routes = {"job1" = "nope"}')
            self._write_repo(tmp, toml_text)
            findings = self._lint(tmp)
            self.assertEqual(len(findings), 1)
            self.assertIn("[cron.routes]", findings[0])
            self.assertIn("'job1'", findings[0])

    def test_duplicate_thread_id_fails(self):
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            toml_text = self.VALID_TOML.replace("thread_id = 30", "thread_id = 10")
            self._write_repo(tmp, toml_text)
            findings = self._lint(tmp)
            self.assertEqual(len(findings), 1)
            self.assertIn("thread_id 10", findings[0])

    def test_default_missing_destination_fails(self):
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            toml_text = self.VALID_TOML.replace('default = "pings"', 'default = "nope"')
            self._write_repo(tmp, toml_text)
            findings = self._lint(tmp)
            self.assertEqual(len(findings), 1)
            self.assertIn("default 'nope'", findings[0])

    def test_bound_without_bound_to_fails(self):
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            toml_text = self.VALID_TOML.replace('bound_to = "goose-scout"\n', "")
            self._write_repo(tmp, toml_text)
            findings = self._lint(tmp)
            self.assertEqual(len(findings), 1)
            self.assertIn("'triage'", findings[0])
            self.assertIn("no bound_to", findings[0])


class TelegramInboxEnvTest(unittest.TestCase):
    """lint_telegram_inbox_env: the committed .env must match what
    `bin/inbox-target export --check` says is current."""

    @patch("registry_lint.subprocess.run")
    def test_check_pass_adds_no_finding(self, mock_run):
        mock_run.return_value = MagicMock(returncode=0, stdout="", stderr="")
        findings: list[str] = []
        registry_lint.lint_telegram_inbox_env(findings)
        self.assertEqual(findings, [])

    @patch("registry_lint.subprocess.run")
    def test_check_fail_adds_finding(self, mock_run):
        mock_run.return_value = MagicMock(returncode=1, stdout="", stderr="stale")
        findings: list[str] = []
        registry_lint.lint_telegram_inbox_env(findings)
        self.assertEqual(len(findings), 1)
        self.assertIn("stale", findings[0])

    @patch("registry_lint.subprocess.run", side_effect=OSError("no such file"))
    def test_missing_script_adds_finding_not_exception(self, mock_run):
        findings: list[str] = []
        registry_lint.lint_telegram_inbox_env(findings)
        self.assertEqual(len(findings), 1)
        self.assertIn("cannot run", findings[0])


class TelegramInboxLiteralsTest(unittest.TestCase):
    """lint_telegram_inbox_literals: warn-only today
    (TELEGRAM_INBOX_LITERAL_GUARD_HARD_FAIL=False); flipping that constant is
    the only step F7 change, exercised here by patching it True."""

    @patch("registry_lint.shutil.which", return_value=None)
    def test_missing_rg_skips_cleanly(self, mock_which):
        findings: list[str] = []
        registry_lint.lint_telegram_inbox_literals(findings)
        self.assertEqual(findings, [])

    @patch("registry_lint.subprocess.run")
    @patch("registry_lint.shutil.which", return_value="/usr/bin/rg")
    def test_hits_are_warn_only_by_default(self, mock_which, mock_run):
        mock_run.return_value = MagicMock(stdout="bin/foo:1:838808636\n", stderr="")
        findings: list[str] = []
        with patch("registry_lint.TELEGRAM_INBOX_LITERAL_GUARD_HARD_FAIL", False):
            registry_lint.lint_telegram_inbox_literals(findings)
        self.assertEqual(findings, [])

    @patch("registry_lint.subprocess.run")
    @patch("registry_lint.shutil.which", return_value="/usr/bin/rg")
    def test_hits_fail_when_switch_flipped(self, mock_which, mock_run):
        mock_run.return_value = MagicMock(stdout="bin/foo:1:838808636\n", stderr="")
        findings: list[str] = []
        with patch("registry_lint.TELEGRAM_INBOX_LITERAL_GUARD_HARD_FAIL", True):
            registry_lint.lint_telegram_inbox_literals(findings)
        self.assertEqual(len(findings), 1)

    @patch("registry_lint.subprocess.run")
    @patch("registry_lint.shutil.which", return_value="/usr/bin/rg")
    def test_no_hits_adds_no_finding(self, mock_which, mock_run):
        mock_run.return_value = MagicMock(stdout="", stderr="")
        findings: list[str] = []
        registry_lint.lint_telegram_inbox_literals(findings)
        self.assertEqual(findings, [])

    @patch("registry_lint.subprocess.run")
    @patch("registry_lint.shutil.which", return_value="/usr/bin/rg")
    def test_strict_fails_on_unallowlisted_path(self, mock_which, mock_run):
        mock_run.return_value = MagicMock(stdout="bin/foo:1:838808636\n", stderr="")
        findings: list[str] = []
        registry_lint.lint_telegram_inbox_literals(findings, strict=True)
        self.assertEqual(len(findings), 1)

    @patch("registry_lint.subprocess.run")
    @patch("registry_lint.shutil.which", return_value="/usr/bin/rg")
    def test_strict_exempts_allowlisted_fallback_file(self, mock_which, mock_run):
        allowed = sorted(registry_lint.TELEGRAM_INBOX_LITERAL_STRICT_ALLOWLIST)[0]
        mock_run.return_value = MagicMock(stdout=f"{allowed}:1:838808636\n", stderr="")
        findings: list[str] = []
        registry_lint.lint_telegram_inbox_literals(findings, strict=True)
        self.assertEqual(findings, [])

    @patch("registry_lint.subprocess.run")
    @patch("registry_lint.shutil.which", return_value="/usr/bin/rg")
    def test_default_still_warn_only_for_allowlisted_file(self, mock_which, mock_run):
        allowed = sorted(registry_lint.TELEGRAM_INBOX_LITERAL_STRICT_ALLOWLIST)[0]
        mock_run.return_value = MagicMock(stdout=f"{allowed}:1:838808636\n", stderr="")
        findings: list[str] = []
        registry_lint.lint_telegram_inbox_literals(findings)
        self.assertEqual(findings, [])


class RegistryLintHardeningTest(unittest.TestCase):
    def _write(self, base: Path, rel: str, content: str | bytes) -> Path:
        target = base / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, bytes):
            target.write_bytes(content)
        else:
            target.write_text(content, encoding="utf-8")
        return target

    def test_sanitize_line_and_fail(self):
        buf = io.StringIO()
        raw = "line1\r\nline2\tval\x00\x1b[31mred\x7f\x80\x9f!"
        with contextlib.redirect_stdout(buf):
            registry_lint.fail(raw)
        self.assertEqual(buf.getvalue(), "registry-lint: FAIL: line1  line2 val[31mred!\n")

    def test_read_regular_text_rejects_symlink_fifo_dir_oversized_and_invalid_utf8(self):
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            real = self._write(tmp, "real.txt", "ok")
            self.assertEqual(registry_lint._read_regular_text(real), "ok")

            link = tmp / "link.txt"
            link.symlink_to(real)
            with self.assertRaises(OSError):
                registry_lint._read_regular_text(link)

            fifo = tmp / "pipe"
            os.mkfifo(fifo)
            with self.assertRaises(ValueError):
                registry_lint._read_regular_text(fifo)

            subdir = tmp / "dir"
            subdir.mkdir()
            with self.assertRaises(ValueError):
                registry_lint._read_regular_text(subdir)

            big = self._write(tmp, "big.txt", "abcdef")
            with self.assertRaises(ValueError):
                registry_lint._read_regular_text(big, max_bytes=5)

            bad_utf8 = self._write(tmp, "bad.txt", b"\xff\xfe")
            with self.assertRaises(UnicodeError):
                registry_lint._read_regular_text(bad_utf8)

    def test_read_regular_text_rejects_growing_file_and_closes_fd(self):
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            target = self._write(tmp, "grow.txt", "abc")
            fake_stat = MagicMock(st_mode=0o100644, st_size=2)
            real_close = os.close
            with patch("registry_lint.os.fstat", return_value=fake_stat), \
                 patch("registry_lint.os.read", return_value=b"abcdef"), \
                 patch("registry_lint.os.close", wraps=real_close) as mock_close, \
                 self.assertRaises(ValueError):
                registry_lint._read_regular_text(target, max_bytes=4)
            mock_close.assert_called_once()

    def test_load_yaml_data_recursion_error(self):
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            target = self._write(tmp, "ports.yml", "hosts: {}\n")
            with patch("registry_lint.yaml.load", side_effect=RecursionError("deep")), \
                 self.assertRaisesRegex(ValueError, "YAML nesting too deep"):
                registry_lint._load_yaml_data(target)

    def test_lint_ports_rejects_boolean_port_and_unhashable_fields(self):
        yml = textwrap.dedent(
            """\
            hosts:
              mac:
                ports:
                  - {port: true, owner: site, service: bool-true, status: active}
                  - {port: false, owner: site, service: bool-false, status: active}
                  - {port: 8080, owner: [a, b], bind: [127.0.0.1], service: svc1, status: [active]}
                  - {port: 8080, owner: [c], bind: "['127.0.0.1']", service: svc2, status: active}
            """
        )
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            self._write(tmp, "registry/ports.yml", yml)
            with patch("registry_lint.REPO", tmp):
                findings: list[str] = []
                registry_lint.lint_ports(findings)
        self.assertTrue(any("invalid port True" in f for f in findings), findings)
        self.assertTrue(any("invalid port False" in f for f in findings), findings)
        self.assertTrue(any("invalid status ['active']" in f for f in findings), findings)
        self.assertTrue(any("invalid owner ['a', 'b']" in f for f in findings), findings)
        self.assertTrue(any("invalid bind ['127.0.0.1']" in f for f in findings), findings)
        self.assertTrue(any("claimed 2x" in f for f in findings), findings)

    def test_lint_ports_non_dict_shapes_and_empty_yaml(self):
        cases = [
            ("- item\n", "root must be a mapping"),
            ("hosts: []\n", "hosts must be a mapping"),
            ("hosts:\n  mac: not-a-dict\n", "host entry must be a mapping"),
            ("hosts:\n  mac:\n    ports: not-a-list\n", "ports must be a list"),
            ("hosts:\n  mac:\n    ports:\n      - not-a-dict\n", "port entry 'not-a-dict' must be a mapping"),
        ]
        for yml, expected in cases:
            with tempfile.TemporaryDirectory() as tmp_str:
                tmp = Path(tmp_str)
                self._write(tmp, "registry/ports.yml", yml)
                with patch("registry_lint.REPO", tmp):
                    findings: list[str] = []
                    registry_lint.lint_ports(findings)
            self.assertEqual(len(findings), 1, (yml, findings))
            self.assertIn(expected, findings[0])

        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            self._write(tmp, "registry/ports.yml", "")
            with patch("registry_lint.REPO", tmp):
                findings = []
                registry_lint.lint_ports(findings)
        self.assertEqual(findings, [])

    def test_lint_role_default_ports_hardening(self):
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            self._write(tmp, "registry/ports.yml", "- bad\n")
            with patch("registry_lint.REPO", tmp):
                findings: list[str] = []
                registry_lint.lint_role_default_ports(findings)
        self.assertEqual(findings, ["registry/ports.yml: root must be a mapping"])

        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            self._write(
                tmp,
                "registry/ports.yml",
                textwrap.dedent(
                    """\
                    hosts:
                      mac:
                        ports:
                          - {port: 4000, service: litellm-proxy}
                          - {port: 1, service: open-webui}
                    """
                ),
            )
            self._write(tmp, "roles/litellm/defaults/main.yml", "litellm_port: 0\n")
            self._write(tmp, "roles/open_webui/defaults/main.yml", "open_webui_port: 70000\n")
            with patch("registry_lint.REPO", tmp):
                findings = []
                registry_lint.lint_role_default_ports(findings)
        self.assertEqual(len(findings), 2, findings)
        self.assertTrue(any("out of valid port range (0)" in f for f in findings))
        self.assertTrue(any("out of valid port range (70000)" in f for f in findings))

        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            target = self._write(tmp, "real.yml", "litellm_port: 4000\n")
            (tmp / "roles" / "litellm" / "defaults").mkdir(parents=True)
            (tmp / "roles" / "litellm" / "defaults" / "main.yml").symlink_to(target)
            self._write(tmp, "roles/open_webui/defaults/main.yml", "open_webui_port: 8085\n")
            self._write(
                tmp,
                "registry/ports.yml",
                "hosts:\n  mac:\n    ports:\n      - {port: true, service: open-webui}\n      - bad\n  badhost: 1\n",
            )
            with patch("registry_lint.REPO", tmp):
                findings = []
                registry_lint.lint_role_default_ports(findings)
        self.assertTrue(any("cannot read/parse" in f for f in findings), findings)
        self.assertTrue(any("service 'open-webui' port=True" in f for f in findings), findings)

        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            self._write(tmp, "registry/ports.yml", "hosts:\n  mac:\n    ports:\n      - {port: true, service: litellm-proxy}\n")
            self._write(tmp, "roles/litellm/defaults/main.yml", "litellm_port: 1\n")
            self._write(tmp, "roles/open_webui/defaults/main.yml", "open_webui_port: 8085\n")
            with patch("registry_lint.REPO", tmp):
                findings = []
                registry_lint.lint_role_default_ports(findings)
        self.assertTrue(any("port=True" in f for f in findings), findings)

    def test_lint_paths_rejects_bad_roots_and_non_list_prefixes(self):
        cases = [
            ("- bad\n", "root must be a mapping"),
            ("prefixes: []\n", "prefixes must be a mapping"),
            ("prefixes:\n  web: /opt/web\n", "prefixes['web'] must be a list"),
            ("prefixes:\n  num: 42\n", "prefixes['num'] must be a list"),
        ]
        for yml, expected in cases:
            with tempfile.TemporaryDirectory() as tmp_str:
                tmp = Path(tmp_str)
                self._write(tmp, "registry/paths.yml", yml)
                with patch("registry_lint.REPO", tmp):
                    findings: list[str] = []
                    registry_lint.lint_paths(findings)
            self.assertEqual(len(findings), 1, (yml, findings))
            self.assertIn(expected, findings[0])

    def test_lint_telegram_inbox_schema_hardening(self):
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            self._write(tmp, "registry/telegram-inbox.toml", "default = 'a'\n")
            bad_docs = [
                (["not-a-dict"], "root must be a table"),
                ({"destinations": []}, "[destinations] must be a table"),
                (
                    {
                        "default": ["unhashable"],
                        "destinations": {
                            "a": {"thread_id": True, "mode": "sink"},
                            "b": {"thread_id": None, "mode": "sink"},
                            "c": {"thread_id": 1, "mode": "sink"},
                            "d": "not-a-table",
                        },
                        "routes": {"r1": ["unhashable"]},
                        "cron": {"routes": {"j1": ["unhashable"]}},
                    },
                    None,
                ),
                (
                    {
                        "default": "a",
                        "destinations": {"a": {"thread_id": 1, "mode": "sink"}},
                        "routes": [],
                        "cron": [],
                    },
                    None,
                ),
                (
                    {
                        "default": "a",
                        "destinations": {"a": {"thread_id": 1, "mode": "sink"}},
                        "cron": {"routes": []},
                    },
                    "[cron.routes] must be a table",
                ),
            ]
            for doc, expected in bad_docs:
                with patch("registry_lint.REPO", tmp), \
                     patch("registry_lint.tomllib.loads", return_value=doc):
                    findings: list[str] = []
                    registry_lint.lint_telegram_inbox_schema(findings)
                if expected is not None:
                    self.assertTrue(any(expected in f for f in findings), (doc, findings))
                elif isinstance(doc, dict) and isinstance(doc.get("routes"), dict):
                    self.assertTrue(any("default ['unhashable']" in f for f in findings), findings)
                    self.assertTrue(any("[routes] 'r1'" in f for f in findings), findings)
                    self.assertTrue(any("[cron.routes] 'j1'" in f for f in findings), findings)
                    self.assertTrue(any("invalid thread_id True" in f for f in findings), findings)
                    self.assertTrue(any("invalid thread_id None" in f for f in findings), findings)
                    self.assertTrue(any("destination 'd' must be a table" in f for f in findings), findings)
                    self.assertFalse(any("claimed by both" in f for f in findings), findings)
                else:
                    self.assertTrue(any("[routes] must be a table" in f for f in findings), findings)
                    self.assertTrue(any("[cron] must be a table" in f for f in findings), findings)

        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            real = self._write(tmp, "real.toml", "default = 'a'\n")
            (tmp / "registry").mkdir(parents=True)
            (tmp / "registry" / "telegram-inbox.toml").symlink_to(real)
            with patch("registry_lint.REPO", tmp):
                findings = []
                registry_lint.lint_telegram_inbox_schema(findings)
        self.assertEqual(len(findings), 1)
        self.assertIn("cannot read/parse", findings[0])

    def test_lint_telegram_inbox_env_timeout_and_kwargs(self):
        with patch("registry_lint.subprocess.run", side_effect=subprocess.TimeoutExpired(["x"], 30)) as mock_run:
            findings: list[str] = []
            registry_lint.lint_telegram_inbox_env(findings)
        self.assertEqual(len(findings), 1)
        self.assertIn("cannot run", findings[0])
        kwargs = mock_run.call_args.kwargs
        self.assertEqual(kwargs["stdin"], subprocess.DEVNULL)
        self.assertEqual(kwargs["encoding"], "utf-8")
        self.assertEqual(kwargs["errors"], "replace")
        self.assertEqual(kwargs["timeout"], registry_lint._SUBPROCESS_TIMEOUT)

    def test_lint_telegram_inbox_literals_timeout_and_rg_exit_2(self):
        buf = io.StringIO()
        with patch("registry_lint.shutil.which", return_value="/usr/bin/rg"), \
             patch("registry_lint.subprocess.run", side_effect=subprocess.TimeoutExpired(["rg"], 30)) as mock_run, \
             contextlib.redirect_stdout(buf):
            findings: list[str] = []
            registry_lint.lint_telegram_inbox_literals(findings, strict=True)
        self.assertEqual(findings, [])
        self.assertIn("rg failed to run", buf.getvalue())
        kwargs = mock_run.call_args.kwargs
        self.assertEqual(kwargs["stdin"], subprocess.DEVNULL)
        self.assertEqual(kwargs["encoding"], "utf-8")
        self.assertEqual(kwargs["errors"], "replace")
        self.assertEqual(kwargs["timeout"], registry_lint._SUBPROCESS_TIMEOUT)

        buf = io.StringIO()
        rg_err = MagicMock(returncode=2, stdout="bin/foo:1:838808636\n", stderr="bad\x1b[31mregex\n")
        with patch("registry_lint.shutil.which", return_value="/usr/bin/rg"), \
             patch("registry_lint.subprocess.run", return_value=rg_err), \
             contextlib.redirect_stdout(buf):
            findings = []
            registry_lint.lint_telegram_inbox_literals(findings, strict=True)
        self.assertEqual(findings, [])
        self.assertIn("rg exited 2", buf.getvalue())
        self.assertNotIn("\x1b", buf.getvalue())

    def test_lint_generated_paths_real_path_rejects_symlink_fifo_oversized_and_bad_utf8(self):
        rel = "generated/stayturgid/fragments/grafana/dashboards/provider.yaml"
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            real = self._write(tmp, "target.yaml", 'path: "${OPS_ROOT}/ok"\n')
            artifact = tmp / rel
            artifact.parent.mkdir(parents=True)
            artifact.symlink_to(real)
            with patch("registry_lint.REPO", tmp), \
                 contextlib.redirect_stdout(io.StringIO()), \
                 self.assertRaises(SystemExit) as ctx:
                registry_lint.lint_generated_paths()
            self.assertEqual(ctx.exception.code, 2)

        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            artifact = tmp / rel
            artifact.parent.mkdir(parents=True)
            artifact.symlink_to(tmp / "nonexistent.yaml")
            with patch("registry_lint.REPO", tmp), \
                 contextlib.redirect_stdout(io.StringIO()), \
                 self.assertRaises(SystemExit) as ctx:
                registry_lint.lint_generated_paths()
            self.assertEqual(ctx.exception.code, 2)

        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            artifact = tmp / rel
            artifact.parent.mkdir(parents=True)
            os.mkfifo(artifact)
            with patch("registry_lint.REPO", tmp), \
                 contextlib.redirect_stdout(io.StringIO()), \
                 self.assertRaises(SystemExit) as ctx:
                registry_lint.lint_generated_paths()
            self.assertEqual(ctx.exception.code, 2)

        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            self._write(tmp, rel, b"\xff\xfe")
            with patch("registry_lint.REPO", tmp), \
                 contextlib.redirect_stdout(io.StringIO()), \
                 self.assertRaises(SystemExit) as ctx:
                registry_lint.lint_generated_paths()
            self.assertEqual(ctx.exception.code, 2)

        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            self._write(tmp, rel, "x" * 16)
            with patch("registry_lint.REPO", tmp), \
                 patch("registry_lint._MAX_TEXT_BYTES", 8), \
                 contextlib.redirect_stdout(io.StringIO()), \
                 self.assertRaises(SystemExit) as ctx:
                registry_lint.lint_generated_paths()
            self.assertEqual(ctx.exception.code, 2)

        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            self._write(tmp, rel, 'path: "${OPS_ROOT}/ok"\n')
            with patch("registry_lint.REPO", tmp):
                registry_lint.lint_generated_paths()

    def test_live_listen_ports_skips_empty_lines_and_invalid_ports(self):
        lsof_out = (
            "\n"
            "p100\n"
            "capp\n"
            "n127.0.0.1:99999999999999999999\n"
            "n127.0.0.1:0\n"
            "n127.0.0.1:65536\n"
            "n127.0.0.1:443\n"
            "\n"
        )
        with patch("registry_lint.subprocess.run", return_value=MagicMock(stdout=lsof_out)) as mock_run:
            ports = registry_lint.live_listen_ports()
        self.assertEqual(ports, {443: [("100", "app")]})
        kwargs = mock_run.call_args.kwargs
        self.assertEqual(kwargs["stdin"], subprocess.DEVNULL)
        self.assertEqual(kwargs["encoding"], "utf-8")
        self.assertEqual(kwargs["errors"], "replace")
        self.assertEqual(kwargs["timeout"], registry_lint._SUBPROCESS_TIMEOUT)

    def test_pid_cmdline_rejects_non_ascii_digits_and_handles_timeout(self):
        with patch("registry_lint.subprocess.run") as mock_run:
            for bad_pid in ("-1", "-p", "", "12a", "²"):
                self.assertEqual(registry_lint.pid_cmdline(bad_pid), "")
        mock_run.assert_not_called()

        with patch("registry_lint.subprocess.run", side_effect=subprocess.TimeoutExpired(["ps"], 10)) as mock_run:
            self.assertEqual(registry_lint.pid_cmdline("1234"), "")
        kwargs = mock_run.call_args.kwargs
        self.assertEqual(kwargs["stdin"], subprocess.DEVNULL)
        self.assertEqual(kwargs["encoding"], "utf-8")
        self.assertEqual(kwargs["errors"], "replace")
        self.assertEqual(kwargs["timeout"], registry_lint._SHORT_TIMEOUT)

    def test_reconcile_and_default_host_handle_bad_yaml_and_timeouts(self):
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            self._write(tmp, "registry/ports.yml", "- bad\n")
            with patch("registry_lint.REPO", tmp), \
                 patch("registry_lint.socket.gethostname", return_value="bigmac"):
                self.assertEqual(registry_lint.default_reconcile_host(), "mac")

            buf = io.StringIO()
            with patch("registry_lint.REPO", tmp), \
                 patch("registry_lint.sys.platform", "darwin"), \
                 patch("registry_lint.shutil.which", return_value="/usr/sbin/lsof"), \
                 contextlib.redirect_stdout(buf):
                self.assertEqual(registry_lint.reconcile("mac"), 0)
            self.assertIn("root must be a mapping", buf.getvalue())

        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            self._write(
                tmp,
                "registry/ports.yml",
                "hosts:\n  mac:\n    ports:\n      - bad\n      - {port: true, status: active}\n    ephemeral_processes: bad\n",
            )
            buf = io.StringIO()
            with patch("registry_lint.REPO", tmp), \
                 patch("registry_lint.sys.platform", "darwin"), \
                 patch("registry_lint.shutil.which", return_value="/usr/sbin/lsof"), \
                 patch("registry_lint.live_listen_ports", side_effect=subprocess.TimeoutExpired(["lsof"], 30)), \
                 contextlib.redirect_stdout(buf):
                self.assertEqual(registry_lint.reconcile("mac"), 0)
            self.assertIn("could not run lsof", buf.getvalue())

            buf = io.StringIO()
            with patch("registry_lint.REPO", tmp), \
                 patch("registry_lint.sys.platform", "darwin"), \
                 patch("registry_lint.shutil.which", return_value="/usr/sbin/lsof"), \
                 patch("registry_lint.live_listen_ports", return_value={}), \
                 patch("registry_lint.subprocess.run", side_effect=subprocess.TimeoutExpired(["git"], 10)), \
                 contextlib.redirect_stdout(buf):
                self.assertEqual(registry_lint.reconcile("mac"), 0)
            self.assertIn("declared=0 live=0", buf.getvalue())

    def test_main_argv_error_exit_and_keyboard_interrupt(self):
        with patch("registry_lint.reconcile", return_value=0) as mock_reconcile:
            self.assertEqual(registry_lint.main(["--reconcile", "--host", "mac"]), 0)
        mock_reconcile.assert_called_once_with("mac")

        for exc in (ValueError("bad"), UnicodeError("utf8"), yaml.YAMLError("yml"), RecursionError("deep")):
            buf = io.StringIO()
            with patch("registry_lint.lint_ports", side_effect=exc), contextlib.redirect_stdout(buf):
                self.assertEqual(registry_lint.main([]), 2)
            self.assertIn("registry-lint: FAIL:", buf.getvalue())

        with patch("registry_lint.lint_ports", side_effect=KeyboardInterrupt):
            self.assertEqual(registry_lint.main([]), 130)

    def test_load_yaml_data_rejects_duplicate_and_unhashable_keys(self):
        bad_docs = [
            (
                textwrap.dedent(
                    """\
                    hosts:
                      mac:
                        ports:
                          - {port: 8080, owner: a, service: s1, status: active}
                          - {port: 8080, owner: b, service: s2, status: active}
                      mac:
                        ports: []
                    """
                ),
                "duplicate key 'mac'",
            ),
            (
                "a: &a {x: 1}\nb: &b {y: 2}\nc:\n  <<: *a\n  <<: *b\n",
                "duplicate merge key '<<'",
            ),
            (
                "x: &x {k: 1}\ny: &y {m: 2}\nwrap:\n  <<: &a\n    <<: *x\n    <<: *y\n",
                "duplicate merge key '<<'",
            ),
            (
                "a: &a {k: 1}\nb: &b {k: 2}\nc:\n  <<: [*a, *b]\n",
                "duplicate key 'k'",
            ),
            (
                "1: int-key\ntrue: bool-key\n",
                "duplicate key",
            ),
            (
                "[a, b]: 1\n",
                "unhashable key",
            ),
            (
                "{a: 1}: 2\n",
                "unhashable key",
            ),
        ]
        for yml, expected in bad_docs:
            with tempfile.TemporaryDirectory() as tmp_str:
                tmp = Path(tmp_str)
                target = self._write(tmp, "ports.yml", yml)
                with self.assertRaisesRegex(yaml.constructor.ConstructorError, expected):
                    registry_lint._load_yaml_data(target)

        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            self._write(tmp, "registry/ports.yml", bad_docs[0][0])
            with patch("registry_lint.REPO", tmp), \
                 self.assertRaises(yaml.constructor.ConstructorError):
                registry_lint.lint_ports([])

    def test_lint_ports_rejects_non_str_and_blank_service(self):
        yml = textwrap.dedent(
            """\
            hosts:
              mac:
                ports:
                  - {port: 8080, owner: site, service: [bad], status: active}
                  - {port: 8081, owner: site, service: 123, status: active}
                  - {port: 8082, owner: site, service: null, status: active}
                  - {port: 8083, owner: site, service: "", status: active}
                  - {port: 8084, owner: site, service: "   ", status: active}
                  - {port: 8085, owner: site, service: valid-svc, status: active}
            """
        )
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            self._write(tmp, "registry/ports.yml", yml)
            with patch("registry_lint.REPO", tmp):
                findings: list[str] = []
                registry_lint.lint_ports(findings)
        self.assertEqual(len(findings), 5, findings)
        self.assertTrue(any("port 8080 invalid service ['bad']" in f for f in findings), findings)
        self.assertTrue(any("port 8081 invalid service 123" in f for f in findings), findings)
        self.assertTrue(any("port 8082 invalid service None" in f for f in findings), findings)
        self.assertTrue(any("port 8083 invalid service ''" in f for f in findings), findings)
        self.assertTrue(any("port 8084 invalid service '   '" in f for f in findings), findings)

    def test_reconcile_sanitizes_cmdlines_service_host_and_git_refs(self):
        bad_host = "mac\x1b[31m\nHOST"
        yml = (
            "hosts:\n"
            '  "mac\\x1b[31m\\nHOST":\n'
            "    ports:\n"
            '      - {port: 9090, owner: site, service: "svc\\x1b[31m\\nFAKE", status: active}\n'
        )

        def fake_git(cmd, **_kwargs):
            if "HEAD" in cmd:
                return MagicMock(stdout="head\x1b[31m\nREF1\n")
            return MagicMock(stdout="orig\x1b[32m\rREF2\n")

        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            self._write(tmp, "registry/ports.yml", yml)
            buf = io.StringIO()
            with patch("registry_lint.REPO", tmp), \
                 patch("registry_lint.sys.platform", "darwin"), \
                 patch("registry_lint.shutil.which", return_value="/usr/sbin/lsof"), \
                 patch("registry_lint.live_listen_ports", return_value={8080: [("42", "cmd")]}), \
                 patch("registry_lint.pid_cmdline", return_value="evil\x1b[31m\nFAKECMD"), \
                 patch("registry_lint.subprocess.run", side_effect=fake_git), \
                 contextlib.redirect_stdout(buf):
                rc = registry_lint.reconcile(bad_host)
            self.assertEqual(rc, 0)
            out = buf.getvalue()
            self.assertNotIn("\x1b", out)
            self.assertNotIn("\r", out)
            self.assertIn("mac[31m HOST", out)
            self.assertIn("head[31m REF1", out)
            self.assertIn("orig[32m REF2", out)
            self.assertIn("    - 8080 (evil[31m FAKECMD)\n", out)
            self.assertIn("    - 9090 (svc[31m FAKE)\n", out)

            buf = io.StringIO()
            with patch("registry_lint.REPO", tmp), \
                 patch("registry_lint.sys.platform", "darwin"), \
                 patch("registry_lint.shutil.which", return_value="/usr/sbin/lsof"), \
                 contextlib.redirect_stdout(buf):
                rc = registry_lint.reconcile("nope\x1b[33m\nMISS")
            self.assertEqual(rc, 0)
            missing_out = buf.getvalue()
            self.assertNotIn("\x1b", missing_out)
            self.assertIn("no host 'nope[33m MISS' in registry/ports.yml\n", missing_out)


if __name__ == '__main__':
    unittest.main()
