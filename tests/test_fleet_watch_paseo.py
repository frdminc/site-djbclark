"""Receipt, transport, target-binding, credential-home, and safety contracts for fleet-watch's native Paseo sender."""
import datetime
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

SPEC = importlib.util.spec_from_file_location("fleet_watch_paseo", Path(__file__).resolve().parents[1] / "bin/fleet_watch_paseo.py")
SENDER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(SENDER)
AID = "5e55a100-0000-0000-0000-000000000000"
CLEAN_TRANSPORT_ENV = {
    "ADE_PASEO_URL": "",
    "ADE_PASEO_TRANSPORT": "",
    "FLEET_WATCH_PASEO": "",
    "PASEO_CLI": "",
    "PASEO_HOST": "",
    "PASEO_HOME": "",
}


def _make_fake_paseo_client_module(client_cls):
    class FakeDaemonError(Exception):
        pass

    class FakeAgentNotFoundError(FakeDaemonError, LookupError):
        pass

    def transport_mode(cli_override=None, env=None, *, cli_env_vars=()):
        e = os.environ if env is None else env
        if (e.get("ADE_PASEO_URL") or "").strip():
            return "daemon"
        explicit = (e.get("ADE_PASEO_TRANSPORT") or "").strip().lower()
        if explicit in ("daemon", "http", "ws"):
            return "daemon"
        if explicit == "cli":
            return "cli"
        if cli_override and str(cli_override).strip() and str(cli_override).strip() != "paseo":
            return "cli"
        for key in cli_env_vars:
            val = (e.get(key) or "").strip()
            if val and val != "paseo":
                return "cli"
        return "daemon"

    return types.SimpleNamespace(
        DaemonError=FakeDaemonError,
        AgentNotFoundError=FakeAgentNotFoundError,
        PaseoClient=client_cls,
        transport_mode=transport_mode,
    )


def _tcp_target(host="127.0.0.1", port=7263, *, mcp_only=False):
    return types.SimpleNamespace(kind="tcp", host=host, port=port, socket_path="", mcp_only=mcp_only)


def _unix_target(socket_path, *, mcp_only=False):
    return types.SimpleNamespace(kind="unix", host="", port=0, socket_path=socket_path, mcp_only=mcp_only)


class NativeSend(unittest.TestCase):
    def setUp(self):
        self.info = {"Id": AID, "Archived": False, "PendingPermissions": [], "Status": "idle"}
        self.rows = [{"id": AID, "shortId": "5e55a1"}]

    def invoke(self, status="sent", target="5e55a1", extra_env=None):
        calls = []

        def run(argv, **kwargs):
            calls.append(argv)
            if argv[1] == "ls":
                obj = self.rows
            elif argv[1] == "agent":
                obj = self.info
            else:
                self.assertEqual(argv[1:3], ["send", AID])
                self.assertIn("--json", argv)
                self.assertIn("--no-wait", argv)
                self.assertEqual(argv[argv.index("--behavior") + 1], "steer")
                self.assertEqual(Path(argv[argv.index("--prompt-file") + 1]).read_text(), "[fleet-watch] a notice\n\nPlease reply: ack source-id")
                self.assertEqual(os.environ.get("PASEO_AGENT_ID"), "source-id")
                obj = {"status": status}
            return subprocess.CompletedProcess(argv, 0, json.dumps(obj), "")

        env = dict(CLEAN_TRANSPORT_ENV, PASEO_AGENT_ID="source-id", ADE_PASEO_TRANSPORT="cli")
        if extra_env:
            env.update(extra_env)
        with patch.dict(os.environ, env), patch.object(SENDER.subprocess, "run", side_effect=run):
            result = SENDER.send(target, "a notice")
        return result, calls

    def test_prefix_and_uuid_require_successful_receipts(self):
        for target in ("5e55a1", AID):
            for status in ("sent", "completed"):
                with self.subTest(target=target, status=status):
                    self.assertEqual(self.invoke(status, target)[0], 0)

    def test_exit_zero_is_not_delivery(self):
        for status in ("queued", "accepted", "timeout", "permission", "error", None, ""):
            with self.subTest(status=status), self.assertRaisesRegex(ValueError, "not delivered"):
                self.invoke(status)

    def test_inspect_failures_never_send(self):
        for key, value in (("Id", "wrong"), ("Archived", True), ("PendingPermissions", [{}]),
                           ("PendingPermissions", None), ("Status", "starting"), ("Status", None)):
            with self.subTest(key=key, value=value):
                original = dict(self.info)
                self.info[key] = value
                with self.assertRaises(ValueError):
                    self.invoke()
                self.info = original

    def test_running_target_requires_steer_support(self):
        self.info.update(Status="running", Provider="unknown")
        with self.assertRaisesRegex(ValueError, "safely steer"):
            self.invoke()
        self.info["Capabilities"] = {"steerActiveTurn": True}
        self.assertEqual(self.invoke()[0], 0)
        self.info.update(Provider="claude", Capabilities={"steerActiveTurn": False})
        with self.assertRaises(ValueError):
            self.invoke()

    def test_ambiguous_prefix_never_sends(self):
        self.rows.append({"id": "other", "shortId": "5e55a2"})
        with self.assertRaisesRegex(ValueError, "exactly one"):
            self.invoke(target="5e55")

    def test_transport_failure_and_invalid_json_fail_closed(self):
        env = dict(CLEAN_TRANSPORT_ENV, ADE_PASEO_TRANSPORT="cli")
        for result in (subprocess.CompletedProcess([], 1, '{"status":"sent"}', ""),
                       subprocess.CompletedProcess([], 0, "invalid json", "")):
            with self.subTest(result=result), patch.dict(os.environ, env), \
                    patch.object(SENDER.subprocess, "run", return_value=result), \
                    self.assertRaises(ValueError):
                SENDER.send(AID, "notice")


class DaemonTransportSend(unittest.TestCase):
    def setUp(self):
        self.info = {"Id": AID, "Archived": False, "PendingPermissions": [], "Status": "idle"}
        self.rows = [{"id": AID, "shortId": "5e55a1"}]

    def _new_client(self, target=None):
        client = MagicMock()
        client.target = target if target is not None else _tcp_target()
        client.inspect_agent.return_value = self.info
        client.list_agents.return_value = self.rows
        return client

    def test_uuid_target_uses_direct_inspect_and_binds_send_host_with_zero_cli_reads(self):
        client = self._new_client(target=_tcp_target("127.0.0.1", 7263))
        client_cls = MagicMock(return_value=client)
        fake_pc = _make_fake_paseo_client_module(client_cls)
        calls = []

        def run(argv, **kwargs):
            calls.append(argv)
            return subprocess.CompletedProcess(argv, 0, json.dumps({"status": "sent"}), "")

        with tempfile.TemporaryDirectory() as fake_home:
            env = dict(CLEAN_TRANSPORT_ENV, HOME=fake_home)
            with patch.dict(os.environ, env), \
                    patch.dict(sys.modules, {"ade_paseo_client": fake_pc}), \
                    patch.object(SENDER.subprocess, "run", side_effect=run):
                rc = SENDER.send(AID, "daemon notice")

        self.assertEqual(rc, 0)
        client_cls.assert_called_once_with(timeout=20)
        client.list_agents.assert_not_called()
        client.inspect_agent.assert_called_once_with(AID, cli_shape=True)
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0][:5], ["paseo", "send", AID, "--host", "127.0.0.1:7263"])

    def test_short_id_prefix_uses_daemon_list_and_inspect_with_zero_cli_reads(self):
        client = self._new_client(target=_tcp_target("127.0.0.1", 7263))
        client_cls = MagicMock(return_value=client)
        fake_pc = _make_fake_paseo_client_module(client_cls)
        calls = []

        def run(argv, **kwargs):
            calls.append(argv)
            return subprocess.CompletedProcess(argv, 0, json.dumps({"status": "completed"}), "")

        with tempfile.TemporaryDirectory() as fake_home:
            env = dict(CLEAN_TRANSPORT_ENV, HOME=fake_home)
            with patch.dict(os.environ, env), \
                    patch.dict(sys.modules, {"ade_paseo_client": fake_pc}), \
                    patch.object(SENDER.subprocess, "run", side_effect=run):
                rc = SENDER.send("5e55a1", "daemon prefix notice")

        self.assertEqual(rc, 0)
        client.list_agents.assert_called_once_with(include_background=True, include_archived=True, cli_rows=True)
        client.inspect_agent.assert_called_once_with(AID, cli_shape=True)
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0][:5], ["paseo", "send", AID, "--host", "127.0.0.1:7263"])

    def test_live_pid_lock_overrides_stale_config_and_binds_both_inspect_and_send(self):
        client = self._new_client(target=_tcp_target("127.0.0.1", 9123))
        client_cls = MagicMock(return_value=client)
        fake_pc = _make_fake_paseo_client_module(client_cls)
        calls = []

        with tempfile.TemporaryDirectory() as paseo_home:
            Path(paseo_home, "config.json").write_text(json.dumps({"daemon": {"listen": "127.0.0.1:7263"}}), encoding="utf-8")
            Path(paseo_home, "paseo.pid").write_text(
                json.dumps({"pid": os.getpid(), "listen": "127.0.0.1:9123", "startedAt": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}),
                encoding="utf-8",
            )
            token = "A" * 43
            Path(paseo_home, "local-credential").write_text(f"{token}\n", encoding="utf-8")

            def run(argv, **kwargs):
                calls.append((argv, dict(os.environ)))
                # Simulate Paseo CLI's readLocalCredentialForTarget(PASEO_HOME, --host)
                host_arg = argv[argv.index("--host") + 1]
                cur_home = os.environ.get("PASEO_HOME")
                self.assertEqual(cur_home, paseo_home)
                lock = json.loads(Path(cur_home, "paseo.pid").read_text(encoding="utf-8"))
                self.assertEqual(lock["listen"], host_arg)
                self.assertEqual(Path(cur_home, "local-credential").read_text(encoding="utf-8").strip(), token)
                return subprocess.CompletedProcess(argv, 0, json.dumps({"status": "sent"}), "")

            env = dict(CLEAN_TRANSPORT_ENV, PASEO_HOME=paseo_home)
            with patch.dict(os.environ, env), \
                    patch.dict(sys.modules, {"ade_paseo_client": fake_pc}), \
                    patch.object(SENDER.subprocess, "run", side_effect=run):
                rc = SENDER.send(AID, "live-pid notice")

        self.assertEqual(rc, 0)
        client_cls.assert_called_once_with(timeout=20, url="http://127.0.0.1:9123")
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0][0][:5], ["paseo", "send", AID, "--host", "127.0.0.1:9123"])
        self.assertEqual(calls[0][1].get("PASEO_HOME"), paseo_home)

    def test_stale_not_ready_prior_boot_or_invalid_pid_lock_fails_closed_without_leaking_listen(self):
        cases = [
            ("stale_pid", json.dumps({"pid": 99_999_999, "listen": "127.0.0.1:9123"}), "stale"),
            ("prior_boot_started_at", json.dumps({"pid": os.getpid(), "startedAt": "2020-01-01T00:00:00Z", "listen": "127.0.0.1:9123"}), "predates current host boot"),
            ("not_ready_null_listen", json.dumps({"pid": os.getpid(), "listen": None}), "not published"),
            ("malformed_json", "{not-json", "malformed"),
            ("non_loopback_listen", json.dumps({"pid": os.getpid(), "listen": "10.0.0.5:7263"}), "not a valid local loopback or unix target"),
            ("secret_bearing_listen", json.dumps({"pid": os.getpid(), "listen": "http://user:SUPERSECRET@127.0.0.1:7263/?token=LEAKME"}), "not a valid local loopback or unix target"),
        ]
        for label, body, pattern in cases:
            with self.subTest(label=label), tempfile.TemporaryDirectory() as paseo_home:
                Path(paseo_home, "paseo.pid").write_text(body, encoding="utf-8")
                client_cls = MagicMock()
                fake_pc = _make_fake_paseo_client_module(client_cls)
                env = dict(CLEAN_TRANSPORT_ENV, PASEO_HOME=paseo_home)
                with patch.dict(os.environ, env), \
                        patch.dict(sys.modules, {"ade_paseo_client": fake_pc}), \
                        patch.object(SENDER.subprocess, "run") as run_mock:
                    with self.assertRaisesRegex(ValueError, pattern) as ctx:
                        SENDER.send(AID, "notice")
                    msg = str(ctx.exception)
                    self.assertNotIn("SUPERSECRET", msg)
                    self.assertNotIn("LEAKME", msg)
                    self.assertNotIn("10.0.0.5", msg)
                    client_cls.assert_not_called()
                    run_mock.assert_not_called()

    def test_symlinked_parent_unix_socket_preserves_lock_spelling_for_cli_credential_auth(self):
        with tempfile.TemporaryDirectory() as tmp:
            real_dir = Path(tmp) / "real-sock-dir"
            real_dir.mkdir()
            alias_dir = Path(tmp) / "alias-sock-dir"
            alias_dir.symlink_to(real_dir)
            alias_sock = f"{alias_dir}/p.sock"
            expected_spelling = f"unix://{alias_sock}"
            self.assertNotEqual(os.path.realpath(alias_sock), alias_sock)

            paseo_home = Path(tmp) / "paseo-home"
            paseo_home.mkdir()
            token = "C" * 43
            (paseo_home / "paseo.pid").write_text(
                json.dumps({"pid": os.getpid(), "listen": expected_spelling}),
                encoding="utf-8",
            )
            (paseo_home / "local-credential").write_text(f"{token}\n", encoding="utf-8")

            # Verify both PID-lock resolution and ADE_PASEO_URL keep the exact symlinked spelling.
            for mode_label, extra_env in (
                ("pid_lock_path", {"PASEO_HOME": str(paseo_home)}),
                ("ade_paseo_url_path", {"PASEO_HOME": str(paseo_home), "ADE_PASEO_URL": expected_spelling}),
            ):
                with self.subTest(mode=mode_label):
                    client = self._new_client(target=_unix_target(alias_sock))
                    client_cls = MagicMock(return_value=client)
                    fake_pc = _make_fake_paseo_client_module(client_cls)
                    seen_hosts = []

                    def run(argv, recorded=seen_hosts, home_dir=str(paseo_home), expected_tok=token, **kwargs):
                        host_arg = argv[argv.index("--host") + 1]
                        recorded.append(host_arg)
                        # Exact Paseo readLocalCredentialForTarget string equality (no realpath)
                        lock = json.loads(Path(home_dir, "paseo.pid").read_text(encoding="utf-8"))
                        self.assertEqual(host_arg, lock["listen"])
                        self.assertEqual(os.environ.get("PASEO_HOME"), home_dir)
                        self.assertEqual(Path(home_dir, "local-credential").read_text(encoding="utf-8").strip(), expected_tok)
                        return subprocess.CompletedProcess(argv, 0, json.dumps({"status": "sent"}), "")

                    env = dict(CLEAN_TRANSPORT_ENV, **extra_env)
                    with patch.dict(os.environ, env), \
                            patch.dict(sys.modules, {"ade_paseo_client": fake_pc}), \
                            patch.object(SENDER.subprocess, "run", side_effect=run):
                        rc = SENDER.send(AID, "unix alias notice")
                    self.assertEqual(rc, 0)
                    self.assertEqual(seen_hosts, [expected_spelling])

    def test_explicit_ade_paseo_url_with_unix_ws_selector_and_symlink_alias_uses_lock_spelling(self):
        real_path = Path.home() / "src/djbclark-ade/bin/ade_paseo_client.py"
        if not real_path.is_file():
            self.skipTest("~/src/djbclark-ade/bin/ade_paseo_client.py not present")
        spec = importlib.util.spec_from_file_location("_real_ade_paseo_client_r5", real_path)
        real_pc = importlib.util.module_from_spec(spec)
        sys.modules["_real_ade_paseo_client_r5"] = real_pc
        spec.loader.exec_module(real_pc)
        try:
            with tempfile.TemporaryDirectory() as tmp:
                real_dir = Path(tmp) / "real-sock-dir"
                real_dir.mkdir()
                alias_dir = Path(tmp) / "alias-sock-dir"
                alias_dir.symlink_to(real_dir)
                alias_sock = f"{alias_dir}/p.sock"
                real_sock = os.path.realpath(alias_sock)
                self.assertNotEqual(real_sock, alias_sock)

                paseo_home = Path(tmp) / "paseo-home"
                paseo_home.mkdir()
                token = "D" * 43
                lock_spelling = f"unix://{alias_sock}"
                (paseo_home / "paseo.pid").write_text(
                    json.dumps({"pid": os.getpid(), "listen": lock_spelling}),
                    encoding="utf-8",
                )
                (paseo_home / "local-credential").write_text(f"{token}\n", encoding="utf-8")

                # Explicit ADE_PASEO_URL uses the canonical path + #ws transport selector, while
                # paseo.pid records the symlinked alias spelling, and phantom passes the bare
                # scan-bound host as --host. Both A1 (#ws selector) and A2 (lock spelling) must hold.
                ade_ws_url = f"unix://{real_sock}#ws"
                parsed_target = real_pc.parse_daemon_url(ade_ws_url)
                self.assertTrue(parsed_target.ws_only)
                self.assertEqual(parsed_target.socket_path, real_sock)

                client = self._new_client(target=parsed_target)
                client_cls = MagicMock(return_value=client)
                proxy_pc = types.SimpleNamespace(
                    DaemonError=real_pc.DaemonError,
                    AgentNotFoundError=real_pc.AgentNotFoundError,
                    PaseoClient=client_cls,
                    transport_mode=real_pc.transport_mode,
                    parse_daemon_url=real_pc.parse_daemon_url,
                )

                for case_label, bound_host_arg in (
                    ("relay_with_scan_bound_host_and_ws_selector", f"unix://{real_sock}"),
                    ("direct_explicit_url_alias_without_host_arg", None),
                ):
                    with self.subTest(case=case_label):
                        client_cls.reset_mock()
                        seen_hosts = []

                        def run(argv, recorded=seen_hosts, home_dir=str(paseo_home), expected_tok=token, **kwargs):
                            host_arg = argv[argv.index("--host") + 1]
                            recorded.append(host_arg)
                            lock = json.loads(Path(home_dir, "paseo.pid").read_text(encoding="utf-8"))
                            self.assertEqual(host_arg, lock["listen"])
                            self.assertEqual(os.environ.get("PASEO_HOME"), home_dir)
                            self.assertEqual(Path(home_dir, "local-credential").read_text(encoding="utf-8").strip(), expected_tok)
                            return subprocess.CompletedProcess(argv, 0, json.dumps({"status": "sent"}), "")

                        env = dict(CLEAN_TRANSPORT_ENV, PASEO_HOME=str(paseo_home), ADE_PASEO_URL=ade_ws_url)
                        with patch.dict(os.environ, env), \
                                patch.dict(sys.modules, {"ade_paseo_client": proxy_pc}), \
                                patch.object(SENDER.subprocess, "run", side_effect=run):
                            rc = SENDER.send(AID, "unix ws relay notice", host=bound_host_arg)
                        self.assertEqual(rc, 0)
                        # Client constructed without overriding ADE_PASEO_URL (preserves #ws selector)
                        client_cls.assert_called_once_with(timeout=20)
                        # CLI --host receives exact lock spelling (no #ws, no realpath mismatch)
                        self.assertEqual(seen_hosts, [lock_spelling])
        finally:
            sys.modules.pop("_real_ade_paseo_client_r5", None)

    def test_bound_host_param_matches_or_fails_closed_when_live_endpoint_changed(self):
        with tempfile.TemporaryDirectory() as paseo_home:
            Path(paseo_home, "paseo.pid").write_text(
                json.dumps({"pid": os.getpid(), "listen": "127.0.0.1:9123"}),
                encoding="utf-8",
            )
            client = self._new_client(target=_tcp_target("127.0.0.1", 9123))
            client_cls = MagicMock(return_value=client)
            fake_pc = _make_fake_paseo_client_module(client_cls)

            def run(argv, **kwargs):
                return subprocess.CompletedProcess(argv, 0, json.dumps({"status": "sent"}), "")

            env = dict(CLEAN_TRANSPORT_ENV, PASEO_HOME=paseo_home)
            with patch.dict(os.environ, env), \
                    patch.dict(sys.modules, {"ade_paseo_client": fake_pc}), \
                    patch.object(SENDER.subprocess, "run", side_effect=run):
                self.assertEqual(SENDER.send(AID, "notice", host="127.0.0.1:9123"), 0)

            # Simulate daemon restarting onto a different port between scan and relay -> fail closed.
            Path(paseo_home, "paseo.pid").write_text(
                json.dumps({"pid": os.getpid(), "listen": "127.0.0.1:9999"}),
                encoding="utf-8",
            )
            client_cls.reset_mock()
            with patch.dict(os.environ, env), \
                    patch.dict(sys.modules, {"ade_paseo_client": fake_pc}), \
                    patch.object(SENDER.subprocess, "run") as run_mock:
                with self.assertRaisesRegex(ValueError, "disagrees with live Paseo daemon endpoint"):
                    SENDER.send(AID, "notice", host="127.0.0.1:9123")
                client_cls.assert_not_called()
                run_mock.assert_not_called()

    def test_ade_paseo_url_binds_send_via_host_flag_and_retains_paseo_home_for_local_credential(self):
        cases = [
            ("tcp_with_custom_credential_home", _tcp_target("127.0.0.1", 9999), "http://127.0.0.1:9999", "127.0.0.1:9999"),
            ("ipv6", _tcp_target("::1", 9999), "http://[::1]:9999", "[::1]:9999"),
            ("unix", _unix_target("/tmp/alt-paseo.sock"), "unix:///tmp/alt-paseo.sock", "unix:///tmp/alt-paseo.sock"),
        ]
        for label, target_obj, ade_url, expected_host in cases:
            with self.subTest(label=label), tempfile.TemporaryDirectory() as custom_home:
                token = "B" * 43
                Path(custom_home, "paseo.pid").write_text(
                    json.dumps({"pid": os.getpid(), "listen": expected_host}),
                    encoding="utf-8",
                )
                Path(custom_home, "local-credential").write_text(f"{token}\n", encoding="utf-8")

                client = self._new_client(target=target_obj)
                client_cls = MagicMock(return_value=client)
                fake_pc = _make_fake_paseo_client_module(client_cls)
                seen = []

                def run(argv, recorded=seen, home_dir=custom_home, expected_tok=token, **kwargs):
                    self.assertNotIn("env", kwargs)
                    self.assertEqual(os.environ.get("PASEO_HOME"), home_dir)
                    host_arg = argv[argv.index("--host") + 1]
                    lock = json.loads(Path(home_dir, "paseo.pid").read_text(encoding="utf-8"))
                    self.assertEqual(lock["listen"], host_arg)
                    self.assertEqual(Path(home_dir, "local-credential").read_text(encoding="utf-8").strip(), expected_tok)
                    recorded.append(argv)
                    return subprocess.CompletedProcess(argv, 0, json.dumps({"status": "sent"}), "")

                env = dict(CLEAN_TRANSPORT_ENV, ADE_PASEO_URL=ade_url, PASEO_HOME=custom_home)
                with patch.dict(os.environ, env), \
                        patch.dict(sys.modules, {"ade_paseo_client": fake_pc}), \
                        patch.object(SENDER.subprocess, "run", side_effect=run):
                    rc = SENDER.send(AID, "notice")

                self.assertEqual(rc, 0)
                self.assertEqual(len(seen), 1)
                self.assertEqual(seen[0][:5], ["paseo", "send", AID, "--host", expected_host])

    def test_matching_paseo_host_and_ade_paseo_url_succeeds_with_host_flag(self):
        client = self._new_client(target=_tcp_target("127.0.0.1", 9999))
        client_cls = MagicMock(return_value=client)
        fake_pc = _make_fake_paseo_client_module(client_cls)
        seen = []

        def run(argv, **kwargs):
            seen.append(argv)
            return subprocess.CompletedProcess(argv, 0, json.dumps({"status": "sent"}), "")

        env = dict(CLEAN_TRANSPORT_ENV, ADE_PASEO_URL="http://127.0.0.1:9999", PASEO_HOST="127.0.0.1:9999")
        with patch.dict(os.environ, env), \
                patch.dict(sys.modules, {"ade_paseo_client": fake_pc}), \
                patch.object(SENDER.subprocess, "run", side_effect=run):
            rc = SENDER.send(AID, "notice")

        self.assertEqual(rc, 0)
        self.assertEqual(seen[0][:5], ["paseo", "send", AID, "--host", "127.0.0.1:9999"])

    def test_mcp_only_url_refuses_short_id_prefix_resolution(self):
        client = self._new_client(target=_tcp_target(mcp_only=True))
        client_cls = MagicMock(return_value=client)
        fake_pc = _make_fake_paseo_client_module(client_cls)
        env = dict(CLEAN_TRANSPORT_ENV, ADE_PASEO_URL="http://127.0.0.1:7263/mcp/agents")

        with patch.dict(os.environ, env), \
                patch.dict(sys.modules, {"ade_paseo_client": fake_pc}), \
                patch.object(SENDER.subprocess, "run") as run_mock:
            with self.assertRaisesRegex(ValueError, "MCP-only"):
                SENDER.send("5e55a1", "notice")
            client.list_agents.assert_not_called()
            run_mock.assert_not_called()

    def test_daemon_errors_fail_closed_without_cli_fallback(self):
        client = self._new_client()
        client_cls = MagicMock(return_value=client)
        fake_pc = _make_fake_paseo_client_module(client_cls)

        scenarios = [
            ("init", AID, lambda: setattr(client_cls, "side_effect", fake_pc.DaemonError("unreachable"))),
            ("uuid_inspect", AID, lambda: setattr(client.inspect_agent, "side_effect", fake_pc.DaemonError("ws down"))),
            ("uuid_not_found", AID, lambda: setattr(client.inspect_agent, "side_effect", fake_pc.AgentNotFoundError("missing"))),
            ("prefix_list", "5e55a1", lambda: setattr(client.list_agents, "side_effect", fake_pc.DaemonError("list failed"))),
            ("prefix_inspect", "5e55a1", lambda: (
                setattr(client.list_agents, "return_value", self.rows),
                setattr(client.inspect_agent, "side_effect", fake_pc.DaemonError("inspect failed")),
            )),
        ]
        with tempfile.TemporaryDirectory() as fake_home:
            for label, target, configure in scenarios:
                with self.subTest(label=label):
                    client.reset_mock(side_effect=True, return_value=True)
                    client.target = _tcp_target()
                    client_cls.reset_mock(side_effect=True, return_value=True)
                    client_cls.return_value = client
                    configure()
                    env = dict(CLEAN_TRANSPORT_ENV, HOME=fake_home)
                    with patch.dict(os.environ, env), \
                            patch.dict(sys.modules, {"ade_paseo_client": fake_pc}), \
                            patch.object(SENDER.subprocess, "run") as run_mock:
                        with self.assertRaises(ValueError):
                            SENDER.send(target, "notice")
                        run_mock.assert_not_called()

    def test_paseo_host_without_forced_daemon_routes_wholly_through_cli(self):
        client_cls = MagicMock()
        fake_pc = _make_fake_paseo_client_module(client_cls)
        calls = []

        def run(argv, **kwargs):
            calls.append(argv)
            if argv[1] == "ls":
                return subprocess.CompletedProcess(argv, 0, json.dumps(self.rows), "")
            if argv[1] == "agent":
                return subprocess.CompletedProcess(argv, 0, json.dumps(self.info), "")
            return subprocess.CompletedProcess(argv, 0, json.dumps({"status": "sent"}), "")

        env = dict(CLEAN_TRANSPORT_ENV, PASEO_HOST="ssh://user@remote-host")
        with patch.dict(os.environ, env), \
                patch.dict(sys.modules, {"ade_paseo_client": fake_pc}), \
                patch.object(SENDER.subprocess, "run", side_effect=run):
            rc = SENDER.send(AID, "notice")

        self.assertEqual(rc, 0)
        client_cls.assert_not_called()
        self.assertEqual([c[1] for c in calls], ["ls", "agent", "send"])

    def test_paseo_home_and_paseo_host_conflict_fails_closed(self):
        client_cls = MagicMock()
        fake_pc = _make_fake_paseo_client_module(client_cls)
        env = dict(CLEAN_TRANSPORT_ENV, PASEO_HOME="/tmp/p1", PASEO_HOST="127.0.0.1:7263")

        with patch.dict(os.environ, env), \
                patch.dict(sys.modules, {"ade_paseo_client": fake_pc}), \
                patch.object(SENDER.subprocess, "run") as run_mock:
            with self.assertRaisesRegex(ValueError, "cannot both be set"):
                SENDER.send(AID, "notice")
            client_cls.assert_not_called()
            run_mock.assert_not_called()

    def test_split_paseo_host_and_forced_daemon_fails_closed(self):
        scenarios = [
            ("url_mismatch_port", _tcp_target("127.0.0.1", 9999), {"ADE_PASEO_URL": "http://127.0.0.1:9999", "PASEO_HOST": "127.0.0.1:8888"}),
            ("url_mismatch_host", _tcp_target("127.0.0.1", 9999), {"ADE_PASEO_URL": "http://127.0.0.1:9999", "PASEO_HOST": "localhost:9999"}),
            ("remote_host_forced_daemon", _tcp_target("127.0.0.1", 7263), {"ADE_PASEO_TRANSPORT": "daemon", "PASEO_HOST": "ssh://user@remote"}),
            ("unix_mismatch", _unix_target("/tmp/a.sock"), {"ADE_PASEO_URL": "unix:///tmp/a.sock", "PASEO_HOST": "unix:///tmp/b.sock"}),
        ]
        with tempfile.TemporaryDirectory() as fake_home:
            for label, target_obj, extra_env in scenarios:
                with self.subTest(label=label):
                    client = self._new_client(target=target_obj)
                    client_cls = MagicMock(return_value=client)
                    fake_pc = _make_fake_paseo_client_module(client_cls)
                    env = dict(CLEAN_TRANSPORT_ENV, HOME=fake_home, **extra_env)
                    with patch.dict(os.environ, env), \
                            patch.dict(sys.modules, {"ade_paseo_client": fake_pc}), \
                            patch.object(SENDER.subprocess, "run") as run_mock:
                        with self.assertRaisesRegex(ValueError, "disagrees with daemon target"):
                            SENDER.send(AID, "notice")
                        run_mock.assert_not_called()

    def test_cli_overrides_and_combined_precedence(self):
        cases = [
            ("fleet_watch_paseo", {"FLEET_WATCH_PASEO": "/custom/paseo"}, "/custom/paseo"),
            ("paseo_cli", {"PASEO_CLI": "/other/paseo"}, "/other/paseo"),
            ("transport_cli", {"ADE_PASEO_TRANSPORT": "cli"}, "paseo"),
            ("whitespace_fw_does_not_shadow_paseo_cli", {"FLEET_WATCH_PASEO": "   ", "PASEO_CLI": "/other/paseo"}, "/other/paseo"),
            ("literal_paseo_fw_does_not_shadow_paseo_cli", {"FLEET_WATCH_PASEO": "paseo", "PASEO_CLI": "/other/paseo"}, "/other/paseo"),
            ("custom_fw_beats_custom_paseo_cli", {"FLEET_WATCH_PASEO": "/fw/paseo", "PASEO_CLI": "/other/paseo"}, "/fw/paseo"),
        ]
        for label, extra_env, expected_bin in cases:
            with self.subTest(label=label):
                client_cls = MagicMock()
                fake_pc = _make_fake_paseo_client_module(client_cls)
                calls = []

                def run(argv, recorded=calls, **kwargs):
                    recorded.append(argv)
                    if argv[1] == "ls":
                        return subprocess.CompletedProcess(argv, 0, json.dumps(self.rows), "")
                    if argv[1] == "agent":
                        return subprocess.CompletedProcess(argv, 0, json.dumps(self.info), "")
                    return subprocess.CompletedProcess(argv, 0, json.dumps({"status": "sent"}), "")

                env = dict(CLEAN_TRANSPORT_ENV, **extra_env)
                with patch.dict(os.environ, env), \
                        patch.dict(sys.modules, {"ade_paseo_client": fake_pc}), \
                        patch.object(SENDER.subprocess, "run", side_effect=run):
                    rc = SENDER.send(AID, "notice")

                self.assertEqual(rc, 0)
                client_cls.assert_not_called()
                self.assertEqual([c[0] for c in calls], [expected_bin, expected_bin, expected_bin])
                self.assertEqual([c[1] for c in calls], ["ls", "agent", "send"])

    def test_forced_daemon_overrides_custom_cli_for_reads_and_pins_send_host(self):
        with tempfile.TemporaryDirectory() as fake_home:
            for label, extra_env, expected_host in (
                ("ade_url_beats_custom_cli", {"ADE_PASEO_URL": "http://127.0.0.1:9999", "FLEET_WATCH_PASEO": "/custom/paseo"}, "127.0.0.1:9999"),
                ("ade_transport_daemon_beats_custom_cli", {"ADE_PASEO_TRANSPORT": "daemon", "FLEET_WATCH_PASEO": "/custom/paseo"}, "127.0.0.1:9999"),
            ):
                with self.subTest(label=label):
                    client = self._new_client(target=_tcp_target("127.0.0.1", 9999))
                    client_cls = MagicMock(return_value=client)
                    fake_pc = _make_fake_paseo_client_module(client_cls)
                    calls = []

                    def run(argv, recorded=calls, **kwargs):
                        recorded.append(argv)
                        return subprocess.CompletedProcess(argv, 0, json.dumps({"status": "sent"}), "")

                    env = dict(CLEAN_TRANSPORT_ENV, HOME=fake_home, **extra_env)
                    with patch.dict(os.environ, env), \
                            patch.dict(sys.modules, {"ade_paseo_client": fake_pc}), \
                            patch.object(SENDER.subprocess, "run", side_effect=run):
                        rc = SENDER.send(AID, "notice")

                    self.assertEqual(rc, 0)
                    client.inspect_agent.assert_called_once_with(AID, cli_shape=True)
                    self.assertEqual(len(calls), 1)
                    self.assertEqual(calls[0][:5], ["/custom/paseo", "send", AID, "--host", expected_host])

    def test_present_broken_ade_paseo_client_fails_closed_unless_cli_explicit(self):
        saved = sys.modules.pop("ade_paseo_client", None)
        try:
            for broken_src in ("def broken(:\n", "raise RuntimeError('init boom')\n"):
                with tempfile.TemporaryDirectory() as fake_home:
                    ade_bin = Path(fake_home) / "src/djbclark-ade/bin"
                    ade_bin.mkdir(parents=True)
                    (ade_bin / "ade_paseo_client.py").write_text(broken_src, encoding="utf-8")

                    for label, extra_env in (
                        ("default_daemon", {}),
                        ("forced_daemon", {"ADE_PASEO_TRANSPORT": "daemon"}),
                        ("forced_url", {"ADE_PASEO_URL": "http://127.0.0.1:7263"}),
                    ):
                        with self.subTest(src=broken_src.strip(), mode=label):
                            sys.modules.pop("ade_paseo_client", None)
                            env = dict(CLEAN_TRANSPORT_ENV, HOME=fake_home, **extra_env)
                            with patch.dict(os.environ, env), \
                                    patch.object(SENDER.subprocess, "run") as run_mock:
                                with self.assertRaisesRegex(ValueError, "failed to load ade_paseo_client"):
                                    SENDER.send(AID, "notice")
                                run_mock.assert_not_called()

                    for label, extra_env in (
                        ("explicit_cli", {"ADE_PASEO_TRANSPORT": "cli"}),
                        ("custom_cli_bin", {"FLEET_WATCH_PASEO": "/custom/paseo"}),
                    ):
                        with self.subTest(src=broken_src.strip(), escape=label):
                            sys.modules.pop("ade_paseo_client", None)
                            calls = []

                            def run(argv, recorded=calls, **kwargs):
                                recorded.append(argv)
                                if argv[1] == "ls":
                                    return subprocess.CompletedProcess(argv, 0, json.dumps(self.rows), "")
                                if argv[1] == "agent":
                                    return subprocess.CompletedProcess(argv, 0, json.dumps(self.info), "")
                                return subprocess.CompletedProcess(argv, 0, json.dumps({"status": "sent"}), "")

                            env = dict(CLEAN_TRANSPORT_ENV, HOME=fake_home, **extra_env)
                            with patch.dict(os.environ, env), \
                                    patch.object(SENDER.subprocess, "run", side_effect=run):
                                rc = SENDER.send(AID, "notice")
                            self.assertEqual(rc, 0)
                            self.assertEqual([c[1] for c in calls], ["ls", "agent", "send"])
        finally:
            sys.modules.pop("ade_paseo_client", None)
            if saved is not None:
                sys.modules["ade_paseo_client"] = saved

    def test_absent_ade_paseo_client_under_forced_daemon_fails_closed(self):
        saved = sys.modules.pop("ade_paseo_client", None)
        try:
            with tempfile.TemporaryDirectory() as empty_home:
                for extra_env in ({"ADE_PASEO_TRANSPORT": "daemon"}, {"ADE_PASEO_URL": "http://127.0.0.1:7263"}):
                    with self.subTest(extra_env=extra_env):
                        env = dict(CLEAN_TRANSPORT_ENV, HOME=empty_home, **extra_env)
                        with patch.dict(os.environ, env), patch.object(SENDER.subprocess, "run") as run_mock:
                            with self.assertRaisesRegex(ValueError, "ade_paseo_client unavailable"):
                                SENDER.send(AID, "notice")
                            run_mock.assert_not_called()
        finally:
            if saved is not None:
                sys.modules["ade_paseo_client"] = saved

    def test_missing_ade_paseo_client_falls_back_to_cli(self):
        calls = []

        def run(argv, **kwargs):
            calls.append(argv)
            if argv[1] == "ls":
                return subprocess.CompletedProcess(argv, 0, json.dumps(self.rows), "")
            if argv[1] == "agent":
                return subprocess.CompletedProcess(argv, 0, json.dumps(self.info), "")
            return subprocess.CompletedProcess(argv, 0, json.dumps({"status": "sent"}), "")

        with patch.dict(os.environ, CLEAN_TRANSPORT_ENV), \
                patch.dict(sys.modules, {"ade_paseo_client": None}), \
                patch.object(SENDER.subprocess, "run", side_effect=run):
            rc = SENDER.send(AID, "notice")

        self.assertEqual(rc, 0)
        self.assertEqual([c[1] for c in calls], ["ls", "agent", "send"])

    def test_missing_home_ade_paseo_client_file_falls_back_to_cli(self):
        calls = []

        def run(argv, **kwargs):
            calls.append(argv)
            if argv[1] == "ls":
                return subprocess.CompletedProcess(argv, 0, json.dumps(self.rows), "")
            if argv[1] == "agent":
                return subprocess.CompletedProcess(argv, 0, json.dumps(self.info), "")
            return subprocess.CompletedProcess(argv, 0, json.dumps({"status": "sent"}), "")

        saved = sys.modules.pop("ade_paseo_client", None)
        try:
            with tempfile.TemporaryDirectory() as empty_home:
                env = dict(CLEAN_TRANSPORT_ENV, HOME=empty_home)
                with patch.dict(os.environ, env), \
                        patch.object(SENDER.subprocess, "run", side_effect=run):
                    rc = SENDER.send(AID, "notice")
        finally:
            if saved is not None:
                sys.modules["ade_paseo_client"] = saved

        self.assertEqual(rc, 0)
        self.assertEqual([c[1] for c in calls], ["ls", "agent", "send"])

    def test_want_daemon_transport_matches_real_ade_paseo_client_precedence(self):
        real_path = Path.home() / "src/djbclark-ade/bin/ade_paseo_client.py"
        if not real_path.is_file():
            self.skipTest("~/src/djbclark-ade/bin/ade_paseo_client.py not present")
        spec = importlib.util.spec_from_file_location("_real_ade_paseo_client_check", real_path)
        real_pc = importlib.util.module_from_spec(spec)
        sys.modules["_real_ade_paseo_client_check"] = real_pc
        spec.loader.exec_module(real_pc)
        try:
            matrix = [
                {},
                {"FLEET_WATCH_PASEO": "paseo"},
                {"FLEET_WATCH_PASEO": "   ", "PASEO_CLI": "/custom/paseo"},
                {"FLEET_WATCH_PASEO": "paseo", "PASEO_CLI": "/custom/paseo"},
                {"ADE_PASEO_TRANSPORT": "cli"},
                {"ADE_PASEO_TRANSPORT": "daemon", "FLEET_WATCH_PASEO": "/custom/paseo"},
                {"ADE_PASEO_URL": "http://127.0.0.1:7263", "ADE_PASEO_TRANSPORT": "cli"},
                {"ADE_PASEO_URL": "http://127.0.0.1:7263", "FLEET_WATCH_PASEO": "/custom/paseo"},
            ]
            for extra in matrix:
                with self.subTest(extra=extra):
                    env = dict(CLEAN_TRANSPORT_ENV, **extra)
                    want_daemon, _ = SENDER._want_daemon_transport(env)
                    real_mode = real_pc.transport_mode(env=env, cli_env_vars=("FLEET_WATCH_PASEO", "PASEO_CLI"))
                    self.assertEqual(want_daemon, real_mode == "daemon")
        finally:
            sys.modules.pop("_real_ade_paseo_client_check", None)


class PendingSend(unittest.TestCase):
    def test_timeout_and_accepted_are_never_replayed(self):
        env = dict(CLEAN_TRANSPORT_ENV, ADE_PASEO_TRANSPORT="cli")
        for outcome in (subprocess.TimeoutExpired(["paseo", "send"], 60),
                        {"status": "queued"}, {"status": "accepted"}):
            with self.subTest(outcome=outcome), tempfile.TemporaryDirectory() as directory:
                receipt = str(Path(directory) / "receipt.json")
                info = {"Id": AID, "Archived": False, "PendingPermissions": [], "Status": "idle"}
                replies = [[{"id": AID, "shortId": "5e55a1"}], info, outcome]
                with patch.dict(os.environ, env), patch.object(SENDER, "call", side_effect=replies) as call:
                    with self.assertRaises(SENDER.PendingDelivery):
                        SENDER.send(AID, "notice", receipt_file=receipt)
                    self.assertEqual(call.call_count, 3)
                self.assertIn(json.loads(Path(receipt).read_text())["status"], ("sending", "accepted"))
                with patch.dict(os.environ, env), patch.object(SENDER, "call") as call:
                    with self.assertRaises(SENDER.PendingDelivery):
                        SENDER.send(AID, "notice", receipt_file=receipt)
                    call.assert_not_called()

    def test_phantom_pending_retains_write_ahead_state(self):
        # Execute the actual embedded monitor's send/attempt functions, without
        # opening its databases or contacting a running daemon.
        import ast
        script = (Path(__file__).resolve().parents[1] / "bin/fleet-watch").read_text()
        embedded = script.split("<<'PY' || true", 1)[1].split("\nPY\n", 1)[0]
        tree = ast.parse(embedded)
        definitions = [node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name in ("send_relay", "attempt")]
        import time
        namespace = {
            "subprocess": subprocess,
            "sys": sys,
            "relay": "helper.py",
            "clean": lambda s, n: s,
            "DEADLINE": time.monotonic() + 300,
            "time": time,
            "log": lambda s: None,
            "persist": lambda state: True,
        }
        exec(compile(ast.Module(body=definitions, type_ignores=[]), "phantom", "exec"), namespace)
        for outcome in (subprocess.CompletedProcess([], 5, "", "queued"),
                        subprocess.TimeoutExpired(["python", "helper"], 90)):
            with self.subTest(outcome=outcome), patch.object(subprocess, "run", side_effect=[outcome]):
                note = {"relay": False}
                namespace["attempt"]({}, note, "relay", lambda limit: namespace["send_relay"](AID, "notice", limit), "test")
                self.assertEqual(note["relay"], "sending")
                self.assertNotIn("relay_fails", note)

    def test_idle_only_defers_running_target_without_steering_or_receipt(self):
        env = dict(CLEAN_TRANSPORT_ENV, ADE_PASEO_TRANSPORT="cli")
        for provider in ("claude", "pi", "pi/opencode-go", "codex"):
            with self.subTest(provider=provider), tempfile.TemporaryDirectory() as directory:
                receipt = Path(directory) / "receipt.json"
                info = {
                    "Id": AID,
                    "Archived": False,
                    "PendingPermissions": [],
                    "Status": "running",
                    "Provider": provider,
                    "Capabilities": {"steerActiveTurn": True},
                }
                replies = [[{"id": AID, "shortId": "5e55a1"}], info]
                with patch.dict(os.environ, env), patch.object(SENDER, "call", side_effect=replies) as call:
                    with self.assertRaises(SENDER.TargetBusy):
                        SENDER.send(AID, "notice", receipt_file=str(receipt), idle_only=True)
                    self.assertEqual(call.call_count, 2)
                self.assertFalse(receipt.exists())

        # CLI main() exits 6 on TargetBusy, and idle_only=True still sends when idle.
        with patch.dict(os.environ, env), \
                patch.object(SENDER, "send", side_effect=SENDER.TargetBusy("running")), \
                patch.object(sys, "argv", ["fleet_watch_paseo.py", AID, "notice", "--idle-only"]):
            self.assertEqual(SENDER.main(), 6)
        idle_info = {"Id": AID, "Archived": False, "PendingPermissions": [], "Status": "idle", "Provider": "pi"}
        # Sourceless idle_only uses --behavior steer (Paseo rejects sourceless --behavior queue).
        sourceless_env = dict(env, PASEO_AGENT_ID="")
        with patch.dict(os.environ, sourceless_env, clear=False), \
                patch.object(SENDER, "call", side_effect=[[{"id": AID, "shortId": "5e55a1"}], idle_info, {"status": "sent"}]) as call:
            self.assertEqual(SENDER.send(AID, "notice", idle_only=True), 0)
            self.assertEqual(call.call_count, 3)
            send_argv = call.call_args_list[2].args[1:]
            self.assertEqual(send_argv[send_argv.index("--behavior") + 1], "steer")
        # Sourced idle_only (PASEO_AGENT_ID set) uses server-enforced --behavior queue so a
        # turn starting between inspect and send queues rather than steering.
        sourced_env = dict(env, PASEO_AGENT_ID="source-agent-id")
        with patch.dict(os.environ, sourced_env, clear=False), \
                patch.object(SENDER, "call", side_effect=[[{"id": AID, "shortId": "5e55a1"}], idle_info, {"status": "queued"}]) as call:
            with self.assertRaises(SENDER.PendingDelivery):
                SENDER.send(AID, "notice", idle_only=True)
            self.assertEqual(call.call_count, 3)
            send_argv = call.call_args_list[2].args[1:]
            self.assertEqual(send_argv[send_argv.index("--behavior") + 1], "queue")


class NativeWorkerBusy(unittest.TestCase):
    def test_active_and_unknown_statuses_hold_dispatch(self):
        for status in ("running", "starting", "waiting", None):
            for rows in ([{"status": status}], {"agents": [{"status": status}]}):
                with self.subTest(status=status, rows=rows), patch.object(SENDER, "call", return_value=rows) as call:
                    self.assertEqual(SENDER.upstream_busy("upstream-pr"), 0)
                    self.assertEqual(call.call_args.args[1:], (
                        "ls", "-g", "--background", "--label", "ade.task=upstream-pr", "--label", "ade.via=fleet-watch", "--json"))

    def test_finished_workers_release_dispatch(self):
        for rows in ([], [{"status": "idle"}, {"status": "closed"}]):
            with self.subTest(rows=rows), patch.object(SENDER, "call", return_value=rows):
                self.assertEqual(SENDER.upstream_busy("upstream-pr"), 10)

    def listing(self, rows, created=None):
        def call(cli, *args, **kwargs):
            if args[0] == "agent":
                return {"Id": args[2], "CreatedAt": created} if created else {"Id": args[2]}
            return rows
        return call

    def test_errored_and_overdue_workers_hold_and_name_the_id_to_archive(self):
        now = SENDER.datetime.datetime.now(SENDER.datetime.timezone.utc).isoformat()
        for rows, created, word in (
                ([{"id": "w1", "status": "error"}], None, "errored"),
                ([{"id": "w1", "status": "running"}], "2020-01-01T00:00:00Z", "overdue"),
                ([{"id": "w1", "status": "running"}], now, "active"),
                ([{"id": "w1", "status": "running"}], None, "active")):  # no age: still held
            with self.subTest(word=word), patch.object(SENDER, "call", side_effect=self.listing(rows, created)), \
                 patch("builtins.print") as shown:
                self.assertEqual(SENDER.upstream_busy("upstream-pr", max_age=600), 0)
                self.assertIn(word, shown.call_args.args[0])
                if word in ("errored", "overdue"):
                    self.assertIn("paseo agent archive w1", shown.call_args.args[0])

    def test_free_has_its_own_exit_code_so_a_crash_cannot_release_the_gate(self):
        self.assertEqual(SENDER.FREE, 10)
        with patch.object(SENDER, "call", return_value=[]), patch.object(SENDER.sys, "argv", ["x", "upstream-busy", "--task", "t"]):
            self.assertEqual(SENDER.main(), 10)

    def test_invalid_listing_and_transport_hold_dispatch(self):
        for rows in ({}, None, [None], {"agents": "bad"}):
            with self.subTest(rows=rows), patch.object(SENDER, "call", return_value=rows):
                self.assertEqual(SENDER.upstream_busy("upstream-pr"), 0)
        for error in (ValueError("invalid JSON"), OSError("missing CLI"), subprocess.TimeoutExpired("paseo", 20)):
            with self.subTest(error=error), patch.object(SENDER, "call", side_effect=error):
                self.assertEqual(SENDER.upstream_busy("upstream-pr"), 0)


class NativeDispatch(unittest.TestCase):
    def test_dispatch_invokes_paseo_run(self):
        with tempfile.TemporaryDirectory() as td:
            brief = Path(td) / "brief.md"
            brief.write_text("Review PR #123")
            workdir = Path(td) / "work"
            workdir.mkdir()

            calls = []

            def run_mock(argv, **kwargs):
                calls.append(argv)
                if argv[1:3] == ["workspace", "ls"]:
                    return subprocess.CompletedProcess(argv, 0, json.dumps([{"id": "ws-test", "cwd": str(workdir)}]), "")
                elif argv[1] == "run":
                    return subprocess.CompletedProcess(argv, 0, json.dumps({"agentId": "test-agent-id"}), "")
                return subprocess.CompletedProcess(argv, 0, "{}", "")

            with patch.dict(os.environ, {"PASEO_AGENT_ID": "lead-456"}), \
                 patch.object(SENDER, "check_headroom"), \
                 patch.object(SENDER.subprocess, "run", side_effect=run_mock):
                rc = SENDER.dispatch(
                    name="worker-1",
                    brief=str(brief),
                    cwd=str(workdir),
                    provider="claude/sonnet",
                    mode="bypassPermissions",
                    kind="judgment",
                    task="upstream-pr",
                    min_headroom=0,
                )
                self.assertEqual(rc, 0)

            self.assertEqual(len(calls), 2)
            run_cmd = calls[1]
            self.assertEqual(run_cmd[1], "run")
            self.assertIn("--provider", run_cmd)
            self.assertEqual(run_cmd[run_cmd.index("--provider") + 1], "claude/sonnet")
            self.assertIn("--mode", run_cmd)
            self.assertEqual(run_cmd[run_cmd.index("--mode") + 1], "bypassPermissions")
            self.assertIn("--title", run_cmd)
            self.assertEqual(run_cmd[run_cmd.index("--title") + 1], "worker-1")
            self.assertIn("--no-wait", run_cmd)
            self.assertIn("--json", run_cmd)
            self.assertIn("--workspace", run_cmd)
            self.assertEqual(run_cmd[run_cmd.index("--workspace") + 1], "ws-test")
            self.assertIn("ade.kind=judgment", run_cmd)
            self.assertIn("ade.name=worker-1", run_cmd)
            self.assertIn("ade.task=upstream-pr", run_cmd)
            self.assertIn("ade.lead=lead-456", run_cmd)
            self.assertIn("ade.via=fleet-watch", run_cmd)
            self.assertEqual(run_cmd[-1], "Review PR #123")

    def dispatch_with(self, run_mock, env=None, **kwargs):
        with tempfile.TemporaryDirectory() as td:
            brief = Path(td) / "brief.md"
            brief.write_text("brief")
            workdir = Path(td) / "work"
            workdir.mkdir()
            with patch.dict(os.environ, env or {}), patch.object(SENDER, "check_headroom"), \
                 patch.object(SENDER.subprocess, "run", side_effect=run_mock):
                return SENDER.dispatch(name="w1", brief=str(brief), cwd=str(workdir), min_headroom=0, **kwargs), workdir

    def test_ambient_workspace_id_is_ignored_and_stripped_from_the_child_env(self):
        calls = []

        def run_mock(argv, **kwargs):
            calls.append((argv, kwargs.get("env")))
            if argv[1:3] == ["workspace", "ls"]:
                return subprocess.CompletedProcess(argv, 0, json.dumps([{"id": "ws-ambient", "cwd": "/somewhere/else"}]), "")
            return subprocess.CompletedProcess(argv, 0, json.dumps({"agentId": "a1"}), "")

        env = {"PASEO_WORKSPACE_ID": "ws-ambient", "PASEO_AGENT_ID": "caller", "PASEO_AGENT_CWD": "/somewhere/else"}
        rc, _ = self.dispatch_with(run_mock, env)
        self.assertEqual(rc, 0)
        argv, child_env = calls[-1]
        self.assertNotIn("--workspace", argv)
        self.assertEqual(argv[argv.index("--new-workspace") + 1], "local")
        self.assertIn("ade.lead=caller", argv)  # the label still names the lead
        for key in ("PASEO_WORKSPACE_ID", "PASEO_AGENT_ID", "PASEO_AGENT_CWD"):
            self.assertNotIn(key, child_env)

    def test_an_explicit_workspace_must_still_be_the_target_directory(self):
        with tempfile.TemporaryDirectory() as td:
            rows = [{"id": "ws-x", "cwd": "/somewhere/else"}, {"id": "ws-t", "cwd": td}]
            with patch.object(SENDER, "call", return_value=rows):
                self.assertEqual(SENDER.resolve_workspace("paseo", td, "ws-x"), "ws-t")
                self.assertEqual(SENDER.resolve_workspace("paseo", td, "ws-t"), "ws-t")
            with patch.object(SENDER, "call", side_effect=OSError("down")):
                self.assertIsNone(SENDER.resolve_workspace("paseo", td, "ws-x"))

    def test_launch_timeout_with_a_created_worker_is_success_not_a_retry(self):
        def run_mock(argv, **kwargs):
            if argv[1] == "run":
                raise subprocess.TimeoutExpired(argv, 120)
            if argv[1] == "ls":
                self.assertIn("ade.name=w1", argv)
                return subprocess.CompletedProcess(argv, 0, json.dumps([{"id": "made-1"}]), "")
            return subprocess.CompletedProcess(argv, 0, "[]", "")

        self.assertEqual(self.dispatch_with(run_mock)[0], 0)

    def test_launch_timeout_without_a_worker_or_lookup_is_unknown(self):
        for lookup in (subprocess.CompletedProcess([], 0, "[]", ""), subprocess.CompletedProcess([], 1, "", "")):
            def run_mock(argv, **kwargs):
                if argv[1] == "run":
                    raise subprocess.TimeoutExpired(argv, 120)
                if argv[1] == "ls":
                    return lookup
                return subprocess.CompletedProcess(argv, 0, "[]", "")

            with self.subTest(lookup=lookup), self.assertRaises(SENDER.LaunchUnknown):
                self.dispatch_with(run_mock)

    def test_failed_exit_with_no_worker_found_stays_an_ordinary_retry(self):
        def run_mock(argv, **kwargs):
            if argv[1] == "run":
                return subprocess.CompletedProcess(argv, 1, "", "boom")
            return subprocess.CompletedProcess(argv, 0, "[]", "")

        with self.assertRaises(ValueError) as caught:
            self.dispatch_with(run_mock)
        self.assertNotIsInstance(caught.exception, SENDER.LaunchUnknown)

    def test_dispatch_refuses_a_missing_worker_directory(self):
        with tempfile.TemporaryDirectory() as td:
            brief = Path(td) / "brief.md"
            brief.write_text("brief")
            with patch.object(SENDER, "check_headroom"), self.assertRaisesRegex(ValueError, "does not exist"):
                SENDER.dispatch(name="w", brief=str(brief), cwd=str(Path(td) / "typo"), min_headroom=0)
            self.assertFalse((Path(td) / "typo").exists())

    def test_dispatch_missing_brief_raises(self):
        with patch.object(SENDER, "check_headroom"), self.assertRaisesRegex(ValueError, "brief file does not exist"):
            SENDER.dispatch(name="w", brief="/nonexistent/brief.md")

    def test_dispatch_failure_raises(self):
        with tempfile.TemporaryDirectory() as td:
            brief = Path(td) / "brief.md"
            brief.write_text("brief")
            fail_proc = subprocess.CompletedProcess(["paseo", "run"], 1, "", "unknown error")
            with patch.object(SENDER, "check_headroom"), \
                 patch.object(SENDER, "resolve_workspace", return_value="ws-1"), \
                 patch.object(SENDER.subprocess, "run", return_value=fail_proc):
                with self.assertRaises(ValueError):
                    SENDER.dispatch(name="w", brief=str(brief), min_headroom=0)

    def test_check_headroom_requires_usable_quota(self):
        pool = {
            "provider": "claude",
            "pool_family": "default",
            "usable_now": True,
            "headroom_percent": 10.0,
        }
        usable = json.dumps({"available": [pool]})
        for rc, stdout in (
            (1, usable),
            (3, ""),
            (0, "not json"),
            (0, '{"available": []}'),
            (0, '{"available": null}'),
            (0, json.dumps({"available": [dict(pool, headroom_percent="90")]})),
            (0, json.dumps({"available": [dict(pool, headroom_percent=5.0)]})),
        ):
            with self.subTest(rc=rc, stdout=stdout):
                result = subprocess.CompletedProcess(["aiuse"], rc, stdout, "")
                with patch.object(SENDER.subprocess, "run", return_value=result):
                    with self.assertRaises(SENDER.QuotaUnavailable):
                        SENDER.check_headroom()

        result = subprocess.CompletedProcess(["aiuse"], 0, usable, "")
        with patch.object(SENDER.subprocess, "run", return_value=result):
            SENDER.check_headroom()

    def test_check_headroom_refuses_missing_aiuse(self):
        with patch.object(SENDER.subprocess, "run", side_effect=FileNotFoundError("aiuse")):
            with self.assertRaises(SENDER.QuotaUnavailable):
                SENDER.check_headroom(min_headroom=0)


class SecurityHardeningGuards(unittest.TestCase):
    def test_save_receipt_mode_0600_nan_refusal_symlink_fifo_and_path_guards(self):
        import stat

        with tempfile.TemporaryDirectory() as td:
            receipt = Path(td) / "receipt.json"
            SENDER.save_receipt(str(receipt), "sent")
            self.assertEqual(stat.S_IMODE(os.lstat(receipt).st_mode), 0o600)
            self.assertEqual(json.loads(receipt.read_text(encoding="utf-8")), {"status": "sent"})

            for bad_status in (float("nan"), float("inf"), float("-inf")):
                with self.subTest(bad_status=bad_status), self.assertRaises(ValueError):
                    SENDER.save_receipt(str(receipt), bad_status)
            self.assertEqual(json.loads(receipt.read_text(encoding="utf-8")), {"status": "sent"})

            for bad_path in (f"{td}/a\x00b", f"{td}/a\nb", f"{td}/a\u202eb", f"{td}/a\x1bb", "   "):
                with self.subTest(bad_path=bad_path), self.assertRaises(ValueError):
                    SENDER.save_receipt(bad_path, "sent")

            target = Path(td) / "target.json"
            target.write_text('{"status":"old"}', encoding="utf-8")
            link = Path(td) / "link.json"
            link.symlink_to(target)
            with self.assertRaises(ValueError):
                SENDER.save_receipt(str(link), "sent")
            self.assertEqual(target.read_text(encoding="utf-8"), '{"status":"old"}')

            if hasattr(os, "mkfifo"):
                fifo = Path(td) / "fifo.json"
                os.mkfifo(fifo)
                with self.assertRaises(ValueError):
                    SENDER.save_receipt(str(fifo), "sent")

            subdir = Path(td) / "subdir"
            subdir.mkdir()
            with self.assertRaises(ValueError):
                SENDER.save_receipt(str(subdir), "sent")

            before_files = set(os.listdir(td))
            with patch.object(SENDER.os, "replace", side_effect=KeyboardInterrupt("stop")), \
                    self.assertRaises(KeyboardInterrupt):
                SENDER.save_receipt(str(Path(td) / "interrupted.json"), "sending")
            self.assertEqual(set(os.listdir(td)), before_files)

    def test_call_guards_cli_args_timeout_rc_and_strict_json(self):
        for bad_cli in ("", "   ", "pa\x00seo", "pa\nseo", "pa\u202eseo", 123):
            with self.subTest(bad_cli=bad_cli), self.assertRaises(ValueError):
                SENDER.call(bad_cli, "ls")

        for bad_arg in ("a\x00b", 123):
            with self.subTest(bad_arg=bad_arg), self.assertRaises(ValueError):
                SENDER.call("paseo", bad_arg)

        for bad_timeout in (True, False, 0, -1, float("nan"), float("inf"), 86400.1, 10**400, "20"):
            with self.subTest(bad_timeout=bad_timeout), self.assertRaises(ValueError):
                SENDER.call("paseo", "ls", timeout=bad_timeout)

        for bad_rc in (True, False, 0.0, None, "0", MagicMock()):
            proc = subprocess.CompletedProcess(["paseo", "ls"], bad_rc, "[]", "")
            with self.subTest(bad_rc=bad_rc), \
                    patch.object(SENDER.subprocess, "run", return_value=proc), \
                    self.assertRaises(ValueError):
                SENDER.call("paseo", "ls")

        for bad_json in ("1e999", '{"a":1,"a":2}', "NaN", "Infinity", "[]\x00"):
            proc = subprocess.CompletedProcess(["paseo", "ls"], 0, bad_json, "")
            with self.subTest(bad_json=bad_json), \
                    patch.object(SENDER.subprocess, "run", return_value=proc), \
                    self.assertRaises(ValueError):
                SENDER.call("paseo", "ls")

        ok_proc = subprocess.CompletedProcess(["paseo", "ls"], 0, "[]", "")
        with patch.object(SENDER.subprocess, "run", return_value=ok_proc) as run_mock, \
                patch.object(SENDER.json, "loads", side_effect=RecursionError("too deep")):
            with self.assertRaises(ValueError):
                SENDER.call("paseo", "ls")
            self.assertEqual(run_mock.call_args.kwargs.get("stdin"), subprocess.DEVNULL)
            self.assertEqual(run_mock.call_args.kwargs.get("encoding"), "utf-8")
            self.assertEqual(run_mock.call_args.kwargs.get("errors"), "replace")

        with self.assertRaises(ValueError):
            SENDER._loads_strict_json("[" + " " * (SENDER.MAX_JSON_BYTES + 1) + "]")

    def test_send_refuses_symlink_fifo_and_non_strict_json_receipt(self):
        env = dict(CLEAN_TRANSPORT_ENV, ADE_PASEO_TRANSPORT="cli")
        with tempfile.TemporaryDirectory() as td:
            real_receipt = Path(td) / "real.json"
            real_receipt.write_text('{"status":"sent"}', encoding="utf-8")
            link = Path(td) / "link.json"
            link.symlink_to(real_receipt)
            dangling = Path(td) / "dangling.json"
            dangling.symlink_to(Path(td) / "missing.json")
            dup_receipt = Path(td) / "dup.json"
            dup_receipt.write_text('{"status":"failed","status":"sent"}', encoding="utf-8")

            cases = [link, dangling, dup_receipt]
            if hasattr(os, "mkfifo"):
                fifo = Path(td) / "fifo.json"
                os.mkfifo(fifo)
                cases.append(fifo)

            for receipt in cases:
                with self.subTest(receipt=receipt.name), patch.dict(os.environ, env), \
                        patch.object(SENDER, "call") as call_mock:
                    with self.assertRaises(SENDER.PendingDelivery):
                        SENDER.send(AID, "notice", receipt_file=str(receipt))
                    call_mock.assert_not_called()

    def test_dispatch_refuses_symlink_fifo_oversized_brief_and_bad_fields(self):
        with tempfile.TemporaryDirectory() as td:
            workdir = Path(td) / "work"
            workdir.mkdir()
            real_brief = Path(td) / "real.md"
            real_brief.write_text("hello", encoding="utf-8")
            link_brief = Path(td) / "link.md"
            link_brief.symlink_to(real_brief)
            big_brief = Path(td) / "big.md"
            big_brief.write_bytes(b"x" * (SENDER.MAX_BRIEF_BYTES + 1))

            brief_cases = [link_brief, big_brief]
            if hasattr(os, "mkfifo"):
                fifo_brief = Path(td) / "fifo.md"
                os.mkfifo(fifo_brief)
                brief_cases.append(fifo_brief)

            for brief_path in brief_cases:
                with self.subTest(brief=brief_path.name), \
                        patch.object(SENDER, "check_headroom"), \
                        patch.object(SENDER.subprocess, "run") as run_mock:
                    with self.assertRaises(ValueError):
                        SENDER.dispatch(name="w1", brief=str(brief_path), cwd=str(workdir), min_headroom=0)
                    run_mock.assert_not_called()

            for field_name in ("name", "provider", "mode", "kind", "task", "lead"):
                for bad_val in ("bad\x00val", "bad\nval", "bad\u202eval"):
                    kwargs = {
                        "name": "w1",
                        "brief": str(real_brief),
                        "cwd": str(workdir),
                        "min_headroom": 0,
                    }
                    kwargs[field_name] = bad_val
                    with self.subTest(field=field_name, bad_val=bad_val), \
                            patch.object(SENDER, "check_headroom") as hr_mock:
                        with self.assertRaises(ValueError):
                            SENDER.dispatch(**kwargs)
                        hr_mock.assert_not_called()

            # Non-int rc and non-strict JSON stdout fail closed as LaunchUnknown.
            for run_result in (
                subprocess.CompletedProcess(["paseo", "run"], False, '{"agentId":"a1"}', ""),
                subprocess.CompletedProcess(["paseo", "run"], 0, '{"agentId":"a1","agentId":"a2"}', ""),
                subprocess.CompletedProcess(["paseo", "run"], 0, "1e999", ""),
            ):
                def run_side_effect(argv, outcome=run_result, **kwargs):
                    if argv[1:3] == ["workspace", "ls"]:
                        return subprocess.CompletedProcess(argv, 0, "[]", "")
                    if argv[1] == "run":
                        return outcome
                    return subprocess.CompletedProcess(argv, 0, "[]", "")

                with self.subTest(run_result=run_result), \
                        patch.object(SENDER, "check_headroom"), \
                        patch.object(SENDER.subprocess, "run", side_effect=run_side_effect), \
                        self.assertRaises(SENDER.LaunchUnknown):
                    SENDER.dispatch(name="w1", brief=str(real_brief), cwd=str(workdir), min_headroom=0)

    def test_check_headroom_guards_min_headroom_strict_json_and_non_int_rc(self):
        pool = {"provider": "claude", "pool_family": "default", "usable_now": True, "headroom_percent": 50.0}
        usable = json.dumps({"available": [pool]})
        for bad_min in (True, False, float("nan"), float("inf"), float("-inf"), 10**400, "10"):
            with self.subTest(bad_min=bad_min), patch.object(SENDER.subprocess, "run") as run_mock:
                with self.assertRaises(SENDER.QuotaUnavailable):
                    SENDER.check_headroom(min_headroom=bad_min)
                run_mock.assert_not_called()

        for outcome in (
            subprocess.CompletedProcess(["aiuse"], False, usable, ""),
            subprocess.CompletedProcess(["aiuse"], 0.0, usable, ""),
            subprocess.CompletedProcess(["aiuse"], 0, '{"available":[],"available":[' + json.dumps(pool) + "]}", ""),
            subprocess.CompletedProcess(["aiuse"], 0, '{"available":[{"provider":"claude","usable_now":true,"headroom_percent":1e999}]}', ""),
            subprocess.CompletedProcess(["aiuse"], 0, usable + "\x00", ""),
        ):
            with self.subTest(outcome=outcome), patch.object(SENDER.subprocess, "run", return_value=outcome) as run_mock:
                with self.assertRaises(SENDER.QuotaUnavailable):
                    SENDER.check_headroom()
                self.assertEqual(run_mock.call_args.kwargs.get("stdin"), subprocess.DEVNULL)
                self.assertEqual(run_mock.call_args.kwargs.get("encoding"), "utf-8")
                self.assertEqual(run_mock.call_args.kwargs.get("errors"), "replace")

    def test_safe_home_rejects_bad_home_without_pwd_fallback(self):
        import pwd

        bad_homes = (None, "", "   ", " /abs", "/abs ", "rel/path", "/abs\x00x", "/abs\nx", "/abs\u202ex")
        saved = sys.modules.pop("ade_paseo_client", None)
        try:
            with patch.object(pwd, "getpwuid", side_effect=AssertionError("pwd fallback used")), \
                    patch.object(pwd, "getpwnam", side_effect=AssertionError("pwd fallback used")):
                for bad_home in bad_homes:
                    env = {} if bad_home is None else {"HOME": bad_home}
                    with self.subTest(bad_home=bad_home):
                        with self.assertRaises(ValueError):
                            SENDER._safe_home(env)
                        with self.assertRaises(ValueError):
                            SENDER._expand_user_path("~/x", env=env)
                        with self.assertRaises(ValueError):
                            SENDER._resolve_paseo_home(env)
                        self.assertIsNone(SENDER._load_paseo_client(forced=False, env=env))
                        with self.assertRaises(SENDER._PaseoClientLoadError):
                            SENDER._load_paseo_client(forced=True, env=env)
                        with patch.object(SENDER.os, "environ", env):
                            self.assertIsNone(SENDER._parse_local_endpoint("unix://~/p.sock"))
                            self.assertIsNone(SENDER.resolve_workspace("paseo", "~/proj"))
                            with patch.object(SENDER.shutil, "which", return_value=None), \
                                    self.assertRaises(SENDER.QuotaUnavailable):
                                SENDER.check_headroom(min_headroom=0)
                with self.assertRaises(ValueError):
                    SENDER._expand_user_path("~other/x", env={"HOME": "/valid/home"})
        finally:
            if saved is not None:
                sys.modules["ade_paseo_client"] = saved

    def test_parse_iso_epoch_and_age_seconds_guard_types_ctrl_bidi_and_overflow(self):
        for bad_stamp in (123, None, "2020-01-01T00:00:00Z\n", "2020-01-01T00:00:00Z\u202e",
                          "0001-01-01T00:00:00+05:00", "9999-12-31T23:59:59-05:00"):
            with self.subTest(bad_stamp=bad_stamp):
                self.assertIsNone(SENDER._parse_iso_epoch(bad_stamp))
                self.assertIsNone(SENDER.age_seconds(bad_stamp))

        class BadTz(datetime.tzinfo):
            def utcoffset(self, dt):
                raise OverflowError("offset overflow")

            def dst(self, dt):
                return datetime.timedelta(0)

            def tzname(self, dt):
                return "BAD"

        bad_dt = datetime.datetime(2025, 1, 1, tzinfo=BadTz())
        fake_dt_cls = MagicMock()
        fake_dt_cls.fromisoformat.return_value = bad_dt
        with patch.object(SENDER.datetime, "datetime", fake_dt_cls):
            self.assertIsNone(SENDER._parse_iso_epoch("2025-01-01T00:00:00+00:00"))
            self.assertIsNone(SENDER.age_seconds("2025-01-01T00:00:00+00:00"))

    def test_upstream_busy_validates_max_age(self):
        for bad_age in (True, False, 0, -5, float("nan"), float("inf"), 86400.0 * 365 + 1, "60"):
            with self.subTest(bad_age=bad_age), patch.object(SENDER, "call") as call_mock:
                with self.assertRaises(ValueError):
                    SENDER.upstream_busy("upstream-pr", max_age=bad_age)
                call_mock.assert_not_called()

    def test_cli_keyboard_interrupt_recursion_overflow_and_stderr_sanitization(self):
        import io

        for argv, target_fn, err, expected_rc in (
            (["x", AID, "hi"], "send", KeyboardInterrupt(), 130),
            (["x", AID, "hi"], "send", RecursionError("\x1b[31mdeep\x1b[0m\u202e"), 1),
            (["x", AID, "hi"], "send", OverflowError("\x1b]0;t\x07boom\x00"), 1),
            (["x", "dispatch", "--name", "w", "--brief", "b"], "dispatch", KeyboardInterrupt(), 130),
            (["x", "dispatch", "--name", "w", "--brief", "b"], "dispatch", RecursionError("\x1b[31mdeep\x1b[0m"), 1),
            (["x", "dispatch", "--name", "w", "--brief", "b"], "dispatch", OverflowError("over\u202eflow"), 1),
            (["x", "upstream-busy", "--task", "t"], "upstream_busy", KeyboardInterrupt(), 130),
            (["x", "upstream-busy", "--task", "t"], "upstream_busy", OverflowError("\x1b[31mbad\x1b[0m"), 1),
        ):
            stderr_buf = io.StringIO()
            with self.subTest(argv=argv, err=type(err).__name__), \
                    patch.object(sys, "argv", argv), \
                    patch.object(sys, "stderr", stderr_buf), \
                    patch.object(SENDER, target_fn, side_effect=err):
                rc = SENDER.main()
            self.assertEqual(rc, expected_rc)
            err_text = stderr_buf.getvalue()
            self.assertNotIn("\x1b", err_text)
            self.assertNotIn("\u202e", err_text)
            self.assertNotIn("\x00", err_text)
            self.assertNotIn("\x07", err_text)
