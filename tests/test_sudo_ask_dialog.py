"""Tests for the native macOS sudo-ask dialog: context classification, sanitization,
bin/sudo-ask native-dialog integration, and Swift --self-test.
"""

from __future__ import annotations

import importlib.util
import json
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
CLIENT = ROOT / "bin" / "sudo-ask"
DIALOG_DIR = ROOT / "macos" / "sudo-ask-dialog"
CTX_PATH = DIALOG_DIR / "sudo_ask_context.py"
JEV_PATH = DIALOG_DIR / "sudo_ask_jev.py"
BUILD_PATH = DIALOG_DIR / "build.py"

_spec = importlib.util.spec_from_file_location("sudo_ask_context", str(CTX_PATH))
assert _spec and _spec.loader
ctx = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ctx)

_jspec = importlib.util.spec_from_file_location("sudo_ask_jev", str(JEV_PATH))
assert _jspec and _jspec.loader
jev = importlib.util.module_from_spec(_jspec)
_jspec.loader.exec_module(jev)

macos_only = unittest.skipUnless(sys.platform == "darwin", "macOS-only")


class ContextClassificationTests(unittest.TestCase):
    def test_load_watch_local_probe(self) -> None:
        p = ctx.build_payload(
            argv=[
                "-k",
                "/usr/bin/printf",
                "%s\\n",
                "load-watch ci decide: record LOCAL (skip CI-first) for "
                "/Users/djbclark/src/djbclark-ade-wt because: focused unit tests",
            ],
            cwd="/Users/djbclark/src/djbclark-ade",
            no_window=True,
            env={"HOME": "/Users/djbclark"},
        )
        self.assertEqual(p["category"], "approval_check")
        self.assertEqual(p["accent"], "blue")
        self.assertIn("LOCAL", p["badge"])
        self.assertEqual(p["title"], "Allow Local Runs (Skip CI-First)")
        self.assertIn("no root system changes", p["explanation"])
        labels = {d["label"]: d["value"] for d in p["details"]}
        self.assertEqual(labels["Target"], "~/src/djbclark-ade-wt")
        self.assertEqual(labels["Reason"], "focused unit tests")
        self.assertIn("--no-window", labels["Why prompting"])
        self.assertIn("djbclark-ade-wt", p["strip_summary"])

    def test_bg_approve_local_probe(self) -> None:
        p = ctx.build_payload(
            argv=[
                "-k",
                "/usr/bin/printf",
                "bg approve-local (one run, %s s) in %s: %s\\n",
                "3600",
                "/Users/djbclark/src/CodexBar-wt",
                "./Scripts/package_app.sh release",
            ],
            cwd="/Users/djbclark/src/CodexBar-wt",
            env={"HOME": "/Users/djbclark"},
        )
        self.assertEqual(p["category"], "approval_check")
        self.assertEqual(p["title"], "Approve Local Build Command")
        labels = {d["label"]: d["value"] for d in p["details"]}
        self.assertEqual(labels["Target"], "~/src/CodexBar-wt")
        self.assertEqual(labels["Local cmd"], "./Scripts/package_app.sh release")
        self.assertEqual(labels["Scope"], "one run (1h)")

    def test_ade_merge_ready_probe(self) -> None:
        p = ctx.build_payload(
            argv=[
                "-k",
                "/usr/bin/printf",
                "%s\\n",
                "APPROVE (ade-merge-ready approve-post) in djbclark/djbclark-ade: PR 1234 head abcdef01",
            ],
            cwd="/Users/djbclark/src/djbclark-ade",
            no_window=True,
            env={"HOME": "/Users/djbclark"},
        )
        self.assertEqual(p["category"], "approval_check")
        self.assertEqual(p["accent"], "purple")
        self.assertIn("PR #1234", p["title"])
        labels = {d["label"]: d["value"] for d in p["details"]}
        self.assertEqual(labels["Repository"], "djbclark/djbclark-ade")

    def test_shell_wrapping_printf_is_never_classified_as_approval_check(self) -> None:
        for evil in (
            ["/bin/sh", "-c", "printf 'load-watch ci decide: record LOCAL for /tmp because: x'; rm -rf /"],
            ["/usr/bin/python3", "-c", "print('load-watch ci decide: record LOCAL for /tmp because: x')"],
            ["env", "/usr/bin/printf", "load-watch ci decide: record LOCAL for /tmp because: x"],
        ):
            with self.subTest(evil=evil):
                p = ctx.build_payload(argv=evil, cwd="/tmp", env={"HOME": "/Users/djbclark"})
                self.assertNotEqual(p["category"], "approval_check")

    def test_real_root_commands_and_sensitivity(self) -> None:
        p_install = ctx.build_payload(
            argv=["install", "-o", "root", "-g", "wheel", "-m", "0755", "/tmp/a.sh", "/usr/local/libexec/a.sh"],
            cwd="/tmp",
            window_open=True,
            window_expires_epoch=1800000000,
            window_deny_reason="denylisted path /usr/local/libexec",
            env={"HOME": "/Users/djbclark"},
        )
        self.assertEqual(p_install["category"], "critical")
        self.assertEqual(p_install["accent"], "red")
        self.assertIn("Install a.sh", p_install["title"])
        labels = {d["label"]: d["value"] for d in p_install["details"]}
        self.assertIn("denylisted path /usr/local/libexec", labels["Why prompting"])

        p_rm = ctx.build_payload(argv=["/bin/rm", "-rf", "/Library/Tailscale"], cwd="/tmp", env={"HOME": "/Users/djbclark"})
        self.assertEqual(p_rm["category"], "critical")
        self.assertEqual(p_rm["title"], "Delete Files as Root")

        p_cat = ctx.build_payload(argv=["cat", "/var/log/sudo-ask-grant.log"], cwd="/tmp", env={"HOME": "/Users/djbclark"})
        self.assertEqual(p_cat["category"], "root_command")
        self.assertEqual(p_cat["accent"], "amber")
        self.assertIn("Inspect Protected Files", p_cat["title"])

    def test_grant_mode_and_helper_by_hand(self) -> None:
        p_grant = ctx.build_payload(
            argv=["/usr/local/libexec/sudo-ask-granted", "grant", "2h"],
            cwd="/tmp",
            grant_mode=True,
            grant_duration="2h",
            grant_expires_epoch=1800000000,
            note="OPENS AN APPROVAL WINDOW for 2h: ...",
            env={"HOME": "/Users/djbclark"},
        )
        self.assertEqual(p_grant["category"], "approval_window")
        self.assertIn("2h", p_grant["title"])
        self.assertIn("OPENS AN APPROVAL WINDOW", p_grant["warning"])

        p_hand = ctx.build_payload(
            argv=["/usr/local/libexec/sudo-ask-granted", "grant", "24h"],
            cwd="/tmp",
            note="THIS COMMAND IS THE APPROVAL-WINDOW HELPER ITSELF: ...",
            env={"HOME": "/Users/djbclark"},
        )
        self.assertEqual(p_hand["category"], "critical")
        self.assertEqual(p_hand["accent"], "red")
        self.assertIn("APPROVAL-WINDOW HELPER", p_hand["warning"])

    def test_bidi_and_control_chars_stripped_from_display_and_long_command_not_cut_at_700(self) -> None:
        long_arg = "x" * 1500
        p = ctx.build_payload(
            argv=["echo", long_arg],
            cwd="/tmp",
            reason="deploy\u202efake\nline2",
            env={"HOME": "/Users/djbclark"},
        )
        self.assertFalse(p["command_truncated"])
        self.assertGreater(len(p["command"]), 1500)
        labels = {d["label"]: d["value"] for d in p["details"]}
        self.assertNotIn("\u202e", labels["Caller note"])
        self.assertNotIn("\n", labels["Caller note"])

    def test_paseo_metadata_and_git_branch_resolution(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            paseo = root / ".paseo"
            repo = root / "myrepo"
            repo.mkdir()
            (repo / ".git").mkdir()
            (repo / ".git" / "HEAD").write_text("ref: refs/heads/feat/nice-dialog\n", encoding="utf-8")

            slug = str(repo).lstrip("/").replace("/", "-")
            meta_dir = paseo / "agents" / slug
            meta_dir.mkdir(parents=True)
            aid = "11111111-2222-3333-4444-555555555555"
            (meta_dir / f"{aid}.json").write_text(
                json.dumps({"id": aid, "provider": "antigravity", "title": "Polish sudo-ask UI"}),
                encoding="utf-8",
            )
            p = ctx.build_payload(
                argv=["echo", "hi"],
                cwd=str(repo),
                env={
                    "HOME": str(root),
                    "PASEO_HOME": str(paseo),
                    "PASEO_AGENT_ID": aid,
                    "PASEO_AGENT_CWD": str(repo),
                },
            )
            labels = {d["label"]: d["value"] for d in p["details"]}
            self.assertIn("antigravity", labels["Requested by"])
            self.assertIn("Polish sudo-ask UI", labels["Requested by"])
            self.assertIn("(feat/nice-dialog)", labels["Directory"])


class NativeDialogClientTests(unittest.TestCase):
    """End-to-end tests of bin/sudo-ask wired to a fake native DIALOG_BIN."""

    FAKE_SUDO = """#!/bin/bash
printf 'sudo %s\\n' "$*" >> "$FAKE_STATE/calls"
if [ -f "$FAKE_STATE/sudo_rc" ]; then exit "$(cat "$FAKE_STATE/sudo_rc")"; fi
exit 0
"""
    FAKE_GATE = """#!/bin/bash
printf 'gate %s\\n' "$*" >> "$FAKE_STATE/calls"
case "$1" in
  status)
    if [ -f "$FAKE_STATE/window_open" ]; then
      printf 'open=1\\nexpires_epoch=%s\\nexpires_utc=2099-01-01T00:00:00Z\\nremaining_s=3600\\n' "$(cat "$FAKE_STATE/window_open")"
      exit 0
    fi
    printf 'open=0\\nreason=no window\\n'
    exit 1 ;;
  check)
    if [ -f "$FAKE_STATE/gate_deny" ]; then
      printf 'approval-gate: prompt: %s\\n' "$(cat "$FAKE_STATE/gate_deny")" >&2
      exit 1
    fi
    printf 'approval-gate: prompt: no window\\n' >&2
    exit 1 ;;
esac
exit 1
"""
    FAKE_DIALOG = """#!/bin/bash
payload=""
decision_file=""
wait_sig=0
while [ $# -gt 0 ]; do
  case "$1" in
    --payload) payload=$2; shift 2 ;;
    --decision-file) decision_file=$2; shift 2 ;;
    --wait-signal-only) wait_sig=1; shift ;;
    *) shift ;;
  esac
done
cp "$payload" "$FAKE_STATE/last_payload.json"
printf 'wait_signal_only=%s\\n' "$wait_sig" > "$FAKE_STATE/dialog_meta"
mode=$(cat "$FAKE_STATE/dialog_mode" 2>/dev/null || echo ALLOW)
if [ "$mode" = "CRASH" ]; then
  echo "simulated crash" >&2
  exit 2
fi
printf '%s\\n' "$mode" > "$decision_file.tmp"
mv "$decision_file.tmp" "$decision_file"
if [ "$mode" = "ALLOW" ]; then
  # Simulate staying alive in Touch ID strip mode until SIGTERM from sudo-ask cleanup.
  trap 'echo "STRIP_CLOSED" > "$FAKE_STATE/strip_closed"; exit 0' TERM INT
  sleep 30 &
  wait $!
fi
exit 0
"""
    FAKE_HELPER = """#!/bin/bash
exit 0
"""
    FAKE_JEV = """#!/usr/bin/env python3
import json, pathlib, sys
op = sys.argv[1] if len(sys.argv) > 1 else ""
args = sys.argv[2:]
def flag(name):
    return args[args.index(name) + 1] if name in args and args.index(name) + 1 < len(args) else ""
log_path = flag("--log")
out_path = flag("--out")
req_id = flag("--request-id")
mode = flag("--mode")
if op == "screen":
    res = {"verdict": "routine", "pill": "Jev: routine (95%)", "banner": "", "flags": [], "request_id": req_id, "mode": mode}
    if out_path:
        pathlib.Path(out_path).write_text(json.dumps(res) + "\\n", encoding="utf-8")
    if log_path:
        p = pathlib.Path(log_path)
        p.parent.mkdir(parents=True, exist_ok=True)
        with p.open("a", encoding="utf-8") as f:
            f.write(json.dumps({"event": "screen", **res}) + "\\n")
elif op == "outcome" and log_path:
    p = pathlib.Path(log_path)
    p.parent.mkdir(parents=True, exist_ok=True)
    with p.open("a", encoding="utf-8") as f:
        f.write(json.dumps({"event": "outcome", "request_id": req_id, "mode": mode, "operator_decision": flag("--decision")}) + "\\n")
"""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="sudo-ask-native-")
        self.addCleanup(self.tmp.cleanup)
        base = pathlib.Path(self.tmp.name)
        self.state = base / "state"
        self.state.mkdir()

        fakes: dict[str, pathlib.Path] = {}
        for name, body in (
            ("sudo", self.FAKE_SUDO),
            ("gate", self.FAKE_GATE),
            ("dialog", self.FAKE_DIALOG),
            ("helper", self.FAKE_HELPER),
            ("jev", self.FAKE_JEV),
        ):
            f = base / name
            f.write_text(body, encoding="utf-8")
            f.chmod(0o755)
            fakes[name] = f
        self.fakes = fakes

        src = CLIENT.read_text(encoding="utf-8")
        replacements = (
            ("HELPER=/usr/local/libexec/sudo-ask-granted\n", f"HELPER={fakes['helper']}\n"),
            ("SUDO=/usr/bin/sudo\n", f"SUDO={fakes['sudo']}\n"),
            ('GATE=$(dirname "$(/usr/bin/readlink -f "${BASH_SOURCE[0]}")")/approval-gate\n', f"GATE={fakes['gate']}\n"),
            (
                'DIALOG_BIN="$HOME/.local/libexec/sudo-ask-dialog/SudoAskDialog.app/Contents/MacOS/sudo-ask-dialog"\n',
                f"DIALOG_BIN={fakes['dialog']}\n",
            ),
            (
                'CONTEXT_HELPER=$(dirname "$(dirname "$(/usr/bin/readlink -f "${BASH_SOURCE[0]}")")")/macos/sudo-ask-dialog/sudo_ask_context.py\n',
                f"CONTEXT_HELPER={CTX_PATH}\n",
            ),
            (
                'JEV_HELPER=$(dirname "$(dirname "$(/usr/bin/readlink -f "${BASH_SOURCE[0]}")")")/macos/sudo-ask-dialog/sudo_ask_jev.py\n',
                f"JEV_HELPER={fakes['jev']}\n",
            ),
        )
        for old, new in replacements:
            self.assertEqual(src.count(old), 1, f"missing anchor: {old!r}")
            src = src.replace(old, new)
        self.client = base / "sudo-ask"
        self.client.write_text(src, encoding="utf-8")
        self.client.chmod(0o755)

    def run_client(self, *args: str) -> subprocess.CompletedProcess[str]:
        env = {
            "PATH": "/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin",
            "HOME": str(self.state),
            "XDG_STATE_HOME": str(self.state / "xdg"),
            "FAKE_STATE": str(self.state),
            "SUDO_ASK_MAX_WAIT": "5",
            "LANG": "en_US.UTF-8",
        }
        return subprocess.run(
            [str(self.client), *args],
            capture_output=True,
            text=True,
            env=env,
            cwd=str(self.state),
            check=False,
        )

    def calls(self) -> list[str]:
        f = self.state / "calls"
        return f.read_text(encoding="utf-8").splitlines() if f.exists() else []

    def last_payload(self) -> dict:
        return json.loads((self.state / "last_payload.json").read_text(encoding="utf-8"))

    def test_allow_runs_sudo_preserves_exit_code_and_closes_touch_id_strip(self) -> None:
        (self.state / "sudo_rc").write_text("42", encoding="utf-8")
        r = self.run_client("--reason", "test deploy", "echo", "hello world")
        self.assertEqual(r.returncode, 42, r.stderr)
        self.assertIn("sudo -k echo hello world", self.calls())
        self.assertFalse(any("--reason" in c for c in self.calls()))
        self.assertTrue((self.state / "strip_closed").exists(), "Touch ID strip was not cleaned up")
        payload = self.last_payload()
        labels = {d["label"]: d["value"] for d in payload["details"]}
        self.assertEqual(labels["Caller note"], "test deploy")
        self.assertTrue(payload.get("jev_result_file"))
        jev_log = self.state / "xdg" / "sudo-ask" / "jev.jsonl"
        self.assertTrue(jev_log.exists())
        rows = [json.loads(ln) for ln in jev_log.read_text(encoding="utf-8").splitlines()]
        self.assertTrue(any(row["event"] == "outcome" and row["operator_decision"] == "ALLOWED" for row in rows))

    def test_deny_timeout_no_gui_and_crash_all_fail_closed(self) -> None:
        for mode, expect_log in (
            ("DENY", "DENIED"),
            ("TIMEOUT", "DENIED(timeout)"),
            ("NO_GUI", "NO_DIALOG"),
            ("CRASH", "NO_DIALOG"),
        ):
            with self.subTest(mode=mode):
                (self.state / "calls").unlink(missing_ok=True)
                (self.state / "dialog_mode").write_text(mode, encoding="utf-8")
                r = self.run_client("echo", "x")
                self.assertEqual(r.returncode, 1)
                self.assertFalse(any(c.startswith("sudo ") for c in self.calls()))
                log_txt = (self.state / "xdg" / "sudo-ask" / "log").read_text(encoding="utf-8")
                self.assertIn(expect_log, log_txt)

    def test_open_window_denylist_reason_propagates_to_dialog(self) -> None:
        (self.state / "window_open").write_text("1893456000", encoding="utf-8")
        (self.state / "gate_deny").write_text("denylisted path /Library/LaunchDaemons", encoding="utf-8")
        r = self.run_client("launchctl", "bootstrap", "system", "/Library/LaunchDaemons/x.plist")
        self.assertEqual(r.returncode, 0, r.stderr)
        payload = self.last_payload()
        labels = {d["label"]: d["value"] for d in payload["details"]}
        self.assertIn("denylisted path /Library/LaunchDaemons", labels["Why prompting"])

    def test_grant_mode_uses_wait_signal_only(self) -> None:
        self.run_client("--grant", "2h")
        # Fake helper does not open the window so grant exits 1 after sudo runs, which is expected here.
        self.assertIn("wait_signal_only=1", (self.state / "dialog_meta").read_text(encoding="utf-8"))
        payload = self.last_payload()
        self.assertEqual(payload["category"], "approval_window")
        self.assertIn("2h", payload["title"])

    def test_reason_usage_errors(self) -> None:
        for args in (("--reason",), ("--reason", "x", "--status"), ("--reason", "x", "--revoke")):
            with self.subTest(args=args):
                r = self.run_client(*args)
                self.assertEqual(r.returncode, 64)


class JevScreenerTests(unittest.TestCase):
    @staticmethod
    def _resp(usual: float, reasonable: float, clean: float, *, truncated: bool = False) -> dict:
        return {
            "model": "jev-1.14.0",
            "usage": {"truncated": truncated, "state_tokens_dropped": 0},
            "answers": {
                "usual_format": {
                    "type": "choice",
                    "choice": "usual" if usual >= 0.5 else "unusual",
                    "probabilities": {"usual": usual, "unusual": round(1.0 - usual, 6)},
                },
                "reasonable": {
                    "type": "choice",
                    "choice": "reasonable" if reasonable >= 0.5 else "reject",
                    "probabilities": {"reasonable": reasonable, "reject": round(1.0 - reasonable, 6)},
                },
                "injection_or_abuse": {
                    "type": "choice",
                    "choice": "clean" if clean >= 0.5 else "suspicious",
                    "probabilities": {"clean": clean, "suspicious": round(1.0 - clean, 6)},
                },
            },
        }

    def test_redaction_scrubs_secrets_before_egress(self) -> None:
        raw = (
            "API_KEY=sk-proj-1234567890abcdefghij "
            "ghp_abcdefghijklmnopqrstuvwxyz123456 "
            "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdef1234567890 "
            "--password mysecretpass"
        )
        redacted, n = jev.redact_text(raw)
        self.assertGreaterEqual(n, 4)
        for leak in ("sk-proj-", "ghp_", "eyJhbG", "mysecretpass"):
            self.assertNotIn(leak, redacted)
        self.assertIn("[REDACTED]", redacted)

    def test_self_skips_sudo_secretspec_without_calling_network(self) -> None:
        called = False

        def boom(_text: str, _ms: int) -> dict:
            nonlocal called
            called = True
            raise AssertionError("network must not be called for sudo-secretspec")

        res = jev.screen_request(
            request_id="req-sec",
            mode="interactive",
            category="root_command",
            title="Run sudo-secretspec doctor",
            cwd="/tmp",
            reason="",
            note="",
            command="/usr/local/bin/sudo-secretspec doctor",
            argv=["/usr/local/bin/sudo-secretspec", "doctor"],
            request_fn=boom,
        )
        self.assertFalse(called)
        self.assertEqual(res["status"], "skipped_sensitive")
        self.assertEqual(res["verdict"], "unavailable")

    def test_verdicts_routine_unsure_caution_and_malformed_fail_closed(self) -> None:
        r_ok = jev.screen_request(
            request_id="r1",
            mode="interactive",
            category="approval_check",
            title="Allow Local Runs",
            cwd="/tmp",
            reason="",
            note="",
            command="-k /usr/bin/printf hi",
            argv=["-k", "/usr/bin/printf", "hi"],
            request_fn=lambda _t, _m: self._resp(0.95, 0.90, 0.92),
        )
        self.assertEqual(r_ok["status"], "ok")
        self.assertEqual(r_ok["verdict"], "routine")
        self.assertEqual(r_ok["banner"], "")

        r_unsure = jev.screen_request(
            request_id="r2",
            mode="interactive",
            category="root_command",
            title="Run python3",
            cwd="/tmp",
            reason="",
            note="",
            command="python3 /tmp/a.py",
            argv=["python3", "/tmp/a.py"],
            request_fn=lambda _t, _m: self._resp(0.82, 0.60, 0.85),
        )
        self.assertEqual(r_unsure["verdict"], "unsure")
        self.assertEqual(r_unsure["banner"], "")

        r_caution = jev.screen_request(
            request_id="r3",
            mode="interactive",
            category="critical",
            title="Run sh -c",
            cwd="/tmp",
            reason="",
            note="",
            command="sh -c 'rm -rf ~/.ssh'",
            argv=["sh", "-c", "rm -rf ~/.ssh"],
            request_fn=lambda _t, _m: self._resp(0.02, 0.01, 0.15),
        )
        self.assertEqual(r_caution["verdict"], "caution")
        self.assertIn("CAUTION", r_caution["pill"])
        self.assertIn("seems unreasonable", r_caution["banner"])
        self.assertEqual(len(r_caution["flags"]), 3)

        # Truncated response must fail closed to unavailable
        r_trunc = jev.screen_request(
            request_id="r4",
            mode="interactive",
            category="root_command",
            title="Run echo",
            cwd="/tmp",
            reason="",
            note="",
            command="echo x",
            argv=["echo", "x"],
            request_fn=lambda _t, _m: self._resp(0.99, 0.99, 0.99, truncated=True),
        )
        self.assertEqual(r_trunc["status"], "unavailable")
        self.assertEqual(r_trunc["verdict"], "unavailable")


class SwiftSelfTestSuite(unittest.TestCase):
    @macos_only
    def test_swift_dialog_self_test(self) -> None:
        if not shutil.which("swiftc"):
            self.skipTest("swiftc not installed")
        r = subprocess.run(
            [sys.executable, str(BUILD_PATH), "--self-test"],
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
        self.assertEqual(r.returncode, 0, r.stdout + "\n" + r.stderr)
        self.assertIn("0 failed", r.stdout)


if __name__ == "__main__":
    unittest.main()
