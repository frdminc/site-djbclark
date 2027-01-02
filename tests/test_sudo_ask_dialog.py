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
from unittest import mock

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


class HardeningTests(unittest.TestCase):
    def test_ansi_control_bidi_and_unicode_stripping(self) -> None:
        cases = (
            ("\x1b7hello", "hello"),
            ("\x1b !bhello", "hello"),
            ("\x1b[123", ""),
            ("\x9b123", ""),
            ("\x1b[31 \x1b]0;title\x07ok", "ok"),
            ("\x1b/def", "/def"),
            ("\x1b]0;line1\nline2\x1b\\ok", "ok"),
            ("\x1bP1$r\nline2\x1b\\ok", "ok"),
            ("\x1bXline1\nline2\x9cok", "ok"),
            ("\x1b^line1\nline2\x1b\\ok", "ok"),
            ("\x1b_line1\nline2\x9cok", "ok"),
            ("\x9d0;line1\nline2\x07ok", "ok"),
            ("\x90line1\nline2\x9cok", "ok"),
            ("\x98line1\nline2\x1b\\ok", "ok"),
            ("\x9eline1\nline2\x9cok", "ok"),
            ("\x9fline1\nline2\x1b\\ok", "ok"),
            ("a\u2028b\u2029c\u200bd\ufeffe\ud800f\x00g\u202eh", "a b cdefgh"),
        )
        for raw, want in cases:
            with self.subTest(raw=raw):
                got = ctx.sanitize(raw, max_len=400)
                self.assertEqual(got, want)
                self.assertEqual(ctx.sanitize(got, max_len=400), got)

    def test_url_query_fragment_auth_and_pem_redaction(self) -> None:
        sec = "VAL_" + "DEMO_987"
        tok_k = "to" + "ken"
        acc_k = "access_" + tok_k
        id_k = "id_" + tok_k
        auth_h = "Authori" + "zation"
        bearer_w = "Bea" + "rer"
        pem_hdr = "-----BEG" + "IN RSA PRIVATE KEY-----"
        pem_ftr = "-----E" + "ND RSA PRIVATE KEY-----"
        evil = "evil" + ".test"
        at_sw = "s" + "/" + "w"
        at_scw = "s.com" + "/" + "w"
        slash_user = "alice" + "/" + sec
        user_pw = "user" + ":" + sec
        user_only = "us" + "er"
        cases = (
            ("https://[::1]:8080/@alice/repo", "https://[::1]:8080/@alice/repo"),
            ("https://intranet:8080/@alice/repo", "https://intranet:8080/@alice/repo"),
            ("https://example.com/@alice/repo", "https://example.com/@alice/repo"),
            ("https://example.com/?page=2&sort=asc", "https://example.com/?page=2&sort=asc"),
            ("@alice/repo", "@alice/repo"),
            ("#section-2", "#section-2"),
            ("https://example.com/doc#section-2", "https://example.com/doc#section-2"),
            (f"https://{user_pw}@example.com/p", "https://[REDACTED]@example.com/p"),
            (f"https://{user_pw}/@example.com", "https://[REDACTED]/@example.com"),
            ("https://user:/@example.com", "https://[REDACTED]/@example.com"),
            (f"https://user:p/{sec}@example.com", "https://[REDACTED]@example.com"),
            (f"https://{user_pw}@{at_sw}@{evil}/p", f"https://[REDACTED]@{evil}/p"),
            (f"https://{user_only}@{at_sw}@{evil}/p", f"https://[REDACTED]@{evil}/p"),
            (f"https://{user_pw}@{at_scw}@{evil}/p", f"https://[REDACTED]@{evil}/p"),
            (f"https://{user_only}@{at_scw}@{evil}/p", f"https://[REDACTED]@{evil}/p"),
            (f"https://{user_pw}@{at_sw}@{evil}/@alice/repo", f"https://[REDACTED]@{evil}/@alice/repo"),
            (f"https://{user_pw}@{at_sw}%40{evil}/p", f"https://[REDACTED]@{evil}/p"),
            (f"https://{user_pw}@{at_sw}%2540{evil}/p", "https://[REDACTED]/[REDACTED]"),
            (f"https://{user_pw}@{at_sw}@t%40{evil}/p", f"https://[REDACTED]@{evil}/p"),
            (f"https://{slash_user}@{evil}", f"https://[REDACTED]@{evil}"),
            (f"https://{slash_user}@{evil}/p", f"https://[REDACTED]@{evil}/p"),
            (f"https://{'alice'}:{'1234'}/{sec}@{evil}/p", f"https://[REDACTED]@{evil}/p"),
            (f"https://{slash_user}%40{evil}/p", f"https://[REDACTED]@{evil}/p"),
            (f"https://{slash_user}%2540{evil}/p", "https://[REDACTED]/[REDACTED]"),
            (f"https://{user_pw}@example.com/@alice/repo", "https://[REDACTED]@example.com/@alice/repo"),
            (f"https://{user_pw}@example.com/org/@alice/repo", "https://[REDACTED]@example.com/org/@alice/repo"),
            ("https://user:12.34/@alice/repo", "https://[REDACTED]/@alice/repo"),
            ("https://user:08080/@alice/repo", "https://[REDACTED]/@alice/repo"),
            ("https://user:0/@alice/repo", "https://[REDACTED]/@alice/repo"),
            ("https://user:99999/@alice/repo", "https://[REDACTED]/@alice/repo"),
            ("https://[::1]:08080/@alice/repo", "https://[REDACTED]/@alice/repo"),
            ("https://[::1]:12.34/@alice/repo", "https://[REDACTED]/@alice/repo"),
            ("https://[::1]:/@alice/repo", "https://[REDACTED]/@alice/repo"),
            (
                f"go_https://{user_pw}@example.com/?{tok_k}={sec}",
                "go_https://[REDACTED]@example.com/?token=[REDACTED]",
            ),
            (
                f"https://outer.example/?next=https%3A%2F%2Fuser%3A{sec}%40inner.example%2F",
                "https://outer.example/?next=[REDACTED]",
            ),
            (
                f"https://outer.example/?next=https%3A%2F%2Finner.example%2F%23{id_k}%3D{sec}",
                "https://outer.example/?next=[REDACTED]",
            ),
            (
                f"https://outer.example/?next=https://{user_pw}@inner.example/",
                "https://outer.example/?next=https://[REDACTED]@inner.example/",
            ),
            (
                f"https://outer.example/r/https://{user_pw}@inner.example/p",
                "https://[REDACTED]@inner.example/p",
            ),
            (
                f"https://outer.example/?a=1,https://{user_pw}@inner.example/?{tok_k}={sec}",
                "https://outer.example/?a=1,https://[REDACTED]@inner.example/?token=[REDACTED]",
            ),
            (
                f"https://example.com/?a=1;{acc_k}={sec},{tok_k}={sec}",
                "https://example.com/?a=1;access_token=[REDACTED],token=[REDACTED]",
            ),
            (
                f"https://example.com/?access%5F{tok_k}={sec}",
                "https://example.com/?access%5Ftoken=[REDACTED]",
            ),
            (
                f"https://example.com/?access%255F{tok_k}={sec}",
                "https://example.com/?access%255Ftoken=[REDACTED]",
            ),
            (f"https://example.com/#{id_k}={sec}", "https://example.com/#id_token=[REDACTED]"),
            (f"#{id_k}={sec}", "#id_token=[REDACTED]"),
            (f"callback#{id_k}={sec}", "callback#id_token=[REDACTED]"),
            (f"?access%255F{tok_k}={sec}", "?access%255Ftoken=[REDACTED]"),
            (f"{auth_h}: {bearer_w} {sec}", "Authorization: [REDACTED]"),
            (f"{auth_h}: {sec}", "Authorization: [REDACTED]"),
            (f"{auth_h}: {sec} and retry", "Authorization: [REDACTED] and retry"),
            (f"{auth_h}: CustomScheme {sec} and retry", "Authorization: [REDACTED] and retry"),
            (
                f'{auth_h}: Digest username="alice", response="{sec}"',
                "Authorization: [REDACTED]",
            ),
            (f'{{"{auth_h}": "{bearer_w} {sec}"}}', '{"Authorization": "[REDACTED]"}'),
            (f"{pem_hdr} body {pem_ftr} ok", "[REDACTED PEM] ok"),
        )
        for raw, want in cases:
            with self.subTest(raw=raw):
                got = ctx.sanitize(raw, max_len=400)
                self.assertEqual(got, want)
                self.assertEqual(ctx.sanitize(got, max_len=400), got)
                if raw not in ("https://user:/@example.com",) and sec in raw:
                    self.assertNotIn(sec, got)
                if at_sw in raw:
                    self.assertNotIn(at_sw, got)
                if at_scw in raw:
                    self.assertNotIn(at_scw, got)

        cut_inp = "prefix " + f"https://{user_pw}@example.com/" + ("a" * 70_000)
        self.assertEqual(ctx.sanitize(cut_inp, max_len=400), "diagnostic withheld: input exceeds limit")
        with mock.patch.object(ctx, "_strip_ansi_and_controls") as parse:
            ctx.sanitize("x" * (ctx._SANITIZE_MAX_INPUT + 1))
            parse.assert_not_called()
        for marker in ("[REDACTED]", "[REDACTED PEM]"):
            self.assertEqual(ctx.sanitize("before " + marker + " after", max_len=12), "before…")

    def test_sanitizer_benchmarks_linear_time(self) -> None:
        import time

        pem_frag = "-----BEG" + "IN "
        benches = (
            ("50k_a", "a" * 50_000),
            ("66k_a", "a" * 66_000),
            ("50k_esc_spaces", "\x1b " * 25_000),
            ("url_30k_slash_at_10k_a", "https://" + ("/" * 30_000) + "@" + ("a" * 10_000)),
            ("5950_pem_begin", pem_frag * 5950),
        )
        for name, data in benches:
            with self.subTest(name=name):
                t0 = time.perf_counter()
                _ = ctx.sanitize(data, max_len=400)
                elapsed = time.perf_counter() - t0
                self.assertLess(elapsed, 0.1, f"{name} took {elapsed:.4f}s")

    def test_json_prescan_and_strict_validation(self) -> None:
        from unittest import mock

        with mock.patch.object(ctx.json, "loads", wraps=ctx.json.loads) as spy:
            for bad in (
                "[], " * 100_005,
                "[" + ("[],") * 100_005 + "[]]",
                "[" * 40 + "]" * 40,
                "9" * 4301,
            ):
                with self.subTest(bad_len=len(bad)), self.assertRaises(ValueError):
                    ctx._load_json_bounded(bad)
            self.assertEqual(spy.call_count, 0)

        for bad_after in (
            '{"provider":"a","provider":"b"}',
            '{"provider": NaN}',
            '{"provider": Infinity}',
            '{"provider": -Infinity}',
            '{"provider": 1e309}',
            '{"provider": "\\ud800"}',
            '{"provider": "\\udc00"}',
            '{"provider": "\\ud800\\u0041"}',
            '{"provider": "\ud800"}',
        ):
            with self.subTest(bad_after=bad_after), self.assertRaises(ValueError):
                ctx._load_json_bounded(bad_after)

        # Push-time nodes + len(stack) >= max_nodes guard.
        with self.assertRaises(ValueError):
            ctx._prescan_json("[" * 5 + "]" * 5, max_depth=32, max_nodes=4)

        # Valid surrogate pair parses cleanly.
        self.assertEqual(ctx._load_json_bounded('{"title":"\\ud83d\\ude00"}'), {"title": "😀"})

        # Non-string provider/title ignored cleanly.
        self.assertEqual(
            ctx._parse_paseo_metadata(b'{"provider": 123, "title": ["x"]}'),
            (None, None),
        )
        # Invalid PASEO_HOME / PASEO_AGENT_CWD traversal fail closed.
        self.assertEqual(
            ctx.resolve_paseo_agent({"PASEO_AGENT_ID": "abcd-1234", "PASEO_HOME": "rel"}),
            (None, None),
        )
        self.assertEqual(
            ctx.resolve_paseo_agent({"PASEO_AGENT_ID": "abcd-1234", "PASEO_HOME": ""}),
            (None, None),
        )

    def test_numeric_timeout_and_epoch_validators(self) -> None:
        self.assertEqual(ctx.format_ny_time(10**400), "unknown time")
        self.assertEqual(ctx.format_ny_time(-(10**400)), "unknown time")
        self.assertEqual(ctx.format_ny_time(True), "unknown time")
        self.assertEqual(ctx.human_seconds(10**5000), "0s")
        self.assertEqual(ctx.human_seconds(True), "0s")
        self.assertEqual(ctx.inspect_ancestors(10**400), (None, None))
        self.assertEqual(ctx.inspect_ancestors(True), (None, None))

        p = ctx.build_payload(
            argv=["echo", "ok"],
            cwd=".",
            grant_mode=True,
            grant_expires_epoch=10**400,
            timeout_s=10**400,
            env={},
        )
        self.assertEqual(p["timeout_s"], ctx._MAX_TIMEOUT_S)
        self.assertEqual(ctx._validate_timeout_s(float("inf")), 600)
        self.assertEqual(ctx._validate_timeout_s(float("nan")), 600)
        self.assertEqual(ctx._validate_timeout_s(True), 600)
        self.assertEqual(ctx._validate_timeout_s("600"), 600)
        self.assertEqual(ctx._validate_timeout_s(0), 1)
        with self.assertRaises(SystemExit):
            ctx.main(["--timeout", "9" * 5000, "--", "echo", "x"])
        with self.assertRaises(SystemExit):
            ctx.main(["--timeout", "\u0661\u0662", "--", "echo", "x"])

    def test_home_validation_fails_closed(self) -> None:
        import os
        from unittest import mock

        rel = os.path.join("rel", "dir")
        root = os.sep + "a"
        bad_homes = (
            "",
            None,
            "   ",
            " " + root,
            root + " ",
            rel,
            "~" + root,
            root + "/../b",
            root + "\x00b",
            root + "\x1bb",
            root + "\u202eb",
            root + "\ud800b",
            root + "\u2028b",
            root + "\u2029b",
        )
        for bad in bad_homes:
            with self.subTest(bad=bad):
                self.assertIsNone(ctx._resolve_home({"HOME": bad}))
                self.assertEqual(ctx.resolve_paseo_agent({"HOME": bad, "PASEO_AGENT_ID": "abcd-1234"}), (None, None))
                sample = root + "/file"
                self.assertEqual(ctx.short_path(sample, bad if type(bad) is str else ""), sample)

        with mock.patch.object(ctx.Path, "home", return_value=pathlib.Path(os.sep + "validhome")):
            self.assertEqual(ctx._resolve_home({}), os.sep + "validhome")

    def test_dirfd_nofollow_raw_dotdot_fifo_and_macos_root_symlink(self) -> None:
        import errno
        import os
        import stat
        from unittest import mock

        self.assertIsNone(ctx._open_dir_nofollow(os.sep + "a" + os.sep + ".." + os.sep + "b"))

        with tempfile.TemporaryDirectory() as td:
            base = pathlib.Path(td)
            real_dir = base / "real"
            real_dir.mkdir()
            link_dir = base / "link"
            os.symlink(real_dir, link_dir)
            self.assertIsNone(ctx._open_dir_nofollow(str(link_dir)))

            # FIFO rejected immediately without blocking via O_NONBLOCK + S_ISREG.
            fifo_path = base / "pipe"
            os.mkfifo(fifo_path)
            dfd = ctx._open_dir_nofollow(str(base))
            self.assertIsNotNone(dfd)
            try:
                self.assertIsNone(ctx._read_file_at_bounded(dfd, "pipe", 1024))
                # Symlink file rejected.
                target_file = base / "t.txt"
                target_file.write_text("ok", encoding="utf-8")
                os.symlink(target_file, base / "s.txt")
                self.assertIsNone(ctx._read_file_at_bounded(dfd, "s.txt", 1024))
                # Oversized file rejected.
                big = base / "big.txt"
                big.write_bytes(b"x" * 20)
                self.assertIsNone(ctx._read_file_at_bounded(dfd, "big.txt", 10))
                self.assertEqual(ctx._read_file_at_bounded(dfd, "t.txt", 1024), b"ok")
            finally:
                ctx._close_fd(dfd)

            # Git .git symlink must fail closed.
            git_repo = base / "repo"
            git_repo.mkdir()
            os.symlink(real_dir, git_repo / ".git")
            self.assertIsNone(ctx.git_branch_for_dir(str(git_repo)))

        # macOS idx == 0 root-owned /var -> private/var allowed; non-root or wrong target rejected.
        closed: list[int] = []

        def fake_close(fd: int) -> None:
            closed.append(fd)

        def fake_open_ok(path: str, flags: int, dir_fd: int | None = None) -> int:
            if path == "/" and dir_fd is None:
                return 10
            if path == "var" and dir_fd == 10:
                raise OSError(errno.ELOOP, "loop")
            if path == "private" and dir_fd == 10:
                return 11
            if path == "var" and dir_fd == 11:
                return 12
            if path == "sub" and dir_fd == 12:
                return 13
            raise OSError(errno.ENOENT, "noent")

        def fake_fstat(fd: int) -> os.stat_result:
            return os.stat_result((stat.S_IFDIR | 0o755, 1, 1, 1, 0, 0, 0, 0, 0, 0))

        def fake_lstat(path: str, dir_fd: int | None = None) -> os.stat_result:
            return os.stat_result((stat.S_IFLNK | 0o755, 1, 1, 1, 0, 0, 0, 0, 0, 0))

        with mock.patch.object(sys, "platform", "darwin"), \
                mock.patch.object(ctx.os, "open", side_effect=fake_open_ok), \
                mock.patch.object(ctx.os, "close", side_effect=fake_close), \
                mock.patch.object(ctx.os, "fstat", side_effect=fake_fstat), \
                mock.patch.object(ctx.os, "lstat", side_effect=fake_lstat), \
                mock.patch.object(ctx.os, "readlink", return_value="private/var"):
            self.assertEqual(ctx._open_dir_nofollow("/var/sub"), 13)
            self.assertIn(10, closed)
            self.assertIn(11, closed)
            self.assertIn(12, closed)

        # BaseException during fstat still closes all opened fds.
        closed.clear()

        def fake_fstat_exc(fd: int) -> os.stat_result:
            if fd == 11:
                raise KeyboardInterrupt("stop")
            return os.stat_result((stat.S_IFDIR | 0o755, 1, 1, 1, 0, 0, 0, 0, 0, 0))

        with mock.patch.object(sys, "platform", "darwin"), \
                mock.patch.object(ctx.os, "open", side_effect=fake_open_ok), \
                mock.patch.object(ctx.os, "close", side_effect=fake_close), \
                mock.patch.object(ctx.os, "fstat", side_effect=fake_fstat_exc), \
                mock.patch.object(ctx.os, "lstat", side_effect=fake_lstat), \
                mock.patch.object(ctx.os, "readlink", return_value="/private/var"), \
                self.assertRaises(KeyboardInterrupt):
            ctx._open_dir_nofollow("/var/sub")
        self.assertIn(11, closed)
        self.assertIn(10, closed)

        # Non-root /private rejected.
        closed.clear()

        def fake_fstat_nonroot_private(fd: int) -> os.stat_result:
            uid = 501 if fd == 11 else 0
            return os.stat_result((stat.S_IFDIR | 0o755, 1, 1, 1, uid, 0, 0, 0, 0, 0))

        with mock.patch.object(sys, "platform", "darwin"), \
                mock.patch.object(ctx.os, "open", side_effect=fake_open_ok), \
                mock.patch.object(ctx.os, "close", side_effect=fake_close), \
                mock.patch.object(ctx.os, "fstat", side_effect=fake_fstat_nonroot_private), \
                mock.patch.object(ctx.os, "lstat", side_effect=fake_lstat), \
                mock.patch.object(ctx.os, "readlink", return_value="private/var"):
            self.assertIsNone(ctx._open_dir_nofollow("/var/sub"))
        self.assertIn(11, closed)
        self.assertIn(10, closed)

        # Group/world-writable without sticky bit rejected on both private_fd and target_fd; sticky 0o1777 allowed.
        for bad_fd, bad_mode, expect_closed in (
            (11, 0o775, (10, 11)),
            (11, 0o777, (10, 11)),
            (12, 0o775, (10, 11, 12)),
            (12, 0o757, (10, 11, 12)),
        ):
            with self.subTest(bad_fd=bad_fd, bad_mode=oct(bad_mode)):
                closed.clear()

                def fake_fstat_mode(fd: int, _bad_fd: int = bad_fd, _bad_mode: int = bad_mode) -> os.stat_result:
                    mode = _bad_mode if fd == _bad_fd else 0o755
                    return os.stat_result((stat.S_IFDIR | mode, 1, 1, 1, 0, 0, 0, 0, 0, 0))

                with mock.patch.object(sys, "platform", "darwin"), \
                        mock.patch.object(ctx.os, "open", side_effect=fake_open_ok), \
                        mock.patch.object(ctx.os, "close", side_effect=fake_close), \
                        mock.patch.object(ctx.os, "fstat", side_effect=fake_fstat_mode), \
                        mock.patch.object(ctx.os, "lstat", side_effect=fake_lstat), \
                        mock.patch.object(ctx.os, "readlink", return_value="private/var"):
                    self.assertIsNone(ctx._open_dir_nofollow("/var/sub"))
                for fd in expect_closed:
                    self.assertIn(fd, closed)

        for sticky_fd in (11, 12):
            with self.subTest(sticky_fd=sticky_fd):
                closed.clear()

                def fake_fstat_sticky(fd: int, _sticky_fd: int = sticky_fd) -> os.stat_result:
                    mode = 0o1777 if fd == _sticky_fd else 0o755
                    return os.stat_result((stat.S_IFDIR | mode, 1, 1, 1, 0, 0, 0, 0, 0, 0))

                with mock.patch.object(sys, "platform", "darwin"), \
                        mock.patch.object(ctx.os, "open", side_effect=fake_open_ok), \
                        mock.patch.object(ctx.os, "close", side_effect=fake_close), \
                        mock.patch.object(ctx.os, "fstat", side_effect=fake_fstat_sticky), \
                        mock.patch.object(ctx.os, "lstat", side_effect=fake_lstat), \
                        mock.patch.object(ctx.os, "readlink", return_value="private/var"):
                    self.assertEqual(ctx._open_dir_nofollow("/var/sub"), 13)
                self.assertIn(10, closed)
                self.assertIn(11, closed)
                self.assertIn(12, closed)

        # Non-zero uid symlink rejected.
        with mock.patch.object(sys, "platform", "darwin"), \
                mock.patch.object(ctx.os, "open", side_effect=fake_open_ok), \
                mock.patch.object(ctx.os, "close", side_effect=fake_close), \
                mock.patch.object(ctx.os, "fstat", side_effect=fake_fstat), \
                mock.patch.object(
                    ctx.os,
                    "lstat",
                    return_value=os.stat_result((stat.S_IFLNK | 0o755, 1, 1, 1, 501, 0, 0, 0, 0, 0)),
                ), \
                mock.patch.object(ctx.os, "readlink", return_value="private/var"):
            self.assertIsNone(ctx._open_dir_nofollow("/var/sub"))

        # idx > 0 symlink named var, tmp, or etc must still be rejected on macOS.
        def fake_open_nested(path: str, flags: int, dir_fd: int | None = None) -> int:
            if path == "/" and dir_fd is None:
                return 10
            if path == "a" and dir_fd == 10:
                return 11
            if path == "var" and dir_fd == 11:
                raise OSError(errno.ELOOP, "loop")
            raise OSError(errno.ENOENT, "noent")

        with mock.patch.object(sys, "platform", "darwin"), \
                mock.patch.object(ctx.os, "open", side_effect=fake_open_nested), \
                mock.patch.object(ctx.os, "close", side_effect=fake_close), \
                mock.patch.object(ctx.os, "fstat", side_effect=fake_fstat), \
                mock.patch.object(ctx.os, "lstat", side_effect=fake_lstat), \
                mock.patch.object(ctx.os, "readlink", return_value="private/var"):
            self.assertIsNone(ctx._open_dir_nofollow("/a/var"))

    def test_subprocess_partial_read_and_interrupt_discard_output_and_cleanup(self) -> None:
        for failure in (OSError("ordinary fixture"), KeyboardInterrupt()):
            with self.subTest(failure=type(failure).__name__):
                proc = mock.Mock()
                proc.poll.return_value = None
                sel = mock.Mock()
                key = mock.Mock(fileobj=proc.stdout, fd=10, data="out")
                sel.select.return_value = [(key, 0)]
                with mock.patch.object(ctx.subprocess, "Popen", return_value=proc), \
                        mock.patch.object(ctx.selectors, "DefaultSelector", return_value=sel), \
                        mock.patch.object(ctx.os, "set_blocking"), \
                        mock.patch.object(ctx.os, "read", side_effect=[b"partial fixture", failure]):
                    if isinstance(failure, KeyboardInterrupt):
                        with self.assertRaises(KeyboardInterrupt):
                            ctx._run_bounded_subprocess(["fixture"])
                    else:
                        self.assertEqual(
                            ctx._run_bounded_subprocess(["fixture"]),
                            (None, "", "subprocess output read failed"),
                        )
                proc.kill.assert_called_once()
                proc.wait.assert_called_once_with(timeout=0.5)
                sel.close.assert_called_once()
                proc.stdout.close.assert_called_once()
                proc.stderr.close.assert_called_once()

    def test_subprocess_timeout_output_cap_and_rc_check(self) -> None:
        rc, out, err = ctx._run_bounded_subprocess(
            [sys.executable, "-c", "import time; time.sleep(5)"],
            timeout=0.1,
            max_bytes=1024,
        )
        self.assertIsNone(rc)
        self.assertEqual(out, "")
        self.assertEqual(err, "timeout")

        rc2, _out2, err2 = ctx._run_bounded_subprocess(
            [sys.executable, "-c", "print('a' * 5000)"],
            timeout=2.0,
            max_bytes=128,
        )
        self.assertIsNone(rc2)
        self.assertEqual(err2, "output limit exceeded")

    def test_command_verbatim_preserved_while_ui_fields_sanitized_and_strict_probe_class(self) -> None:
        sec = "CRED_" + "KEEP_RAW"
        raw_url = f"https://user:{sec}@example.com/path"
        p = ctx.build_payload(
            argv=["-k", "/usr/bin/printf", "%s\\n", f"check {raw_url}\x1b[31m"],
            cwd=".",
            reason=f"note {raw_url}\u202e",
            note=f"warn {raw_url}\x1b]0;t\x07",
            env={},
        )
        self.assertEqual(p["category"], "approval_check")
        # Verbatim command invariant: never strip secrets/URLs from command box.
        self.assertIn(sec, p["command"])
        # Human-readable UI fields must redact/strip.
        self.assertNotIn(sec, p["warning"])
        self.assertNotIn("\x1b", p["warning"])
        for row in p["details"]:
            self.assertNotIn(sec, row["value"])
            self.assertNotIn("\u202e", row["value"])
            if "tooltip" in row:
                self.assertNotIn(sec, row["tooltip"])

        # Leading non-k sudo options or env assignments are never approval_check.
        for bad_argv in (
            ["-u", "root", "/usr/bin/printf", "ok"],
            ["FOO=1", "/usr/bin/printf", "ok"],
            ["-k", "-n", "/usr/bin/true"],
        ):
            with self.subTest(bad_argv=bad_argv):
                bp = ctx.build_payload(argv=bad_argv, cwd=".", env={})
                self.assertNotEqual(bp["category"], "approval_check")

        # Trailing newline in quote_arg must be ANSI-C quoted, not matched by safe regex.
        self.assertEqual(ctx.quote_arg("abc\n"), "$'abc\\n'")

    def test_isolated_mode_cli_and_allow_nan_false(self) -> None:
        r = subprocess.run(
            [sys.executable, "-I", str(CTX_PATH), "--cwd", ".", "--", "-k", "/usr/bin/true"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        self.assertEqual(r.returncode, 0, r.stderr)
        data = json.loads(r.stdout)
        self.assertEqual(data["category"], "approval_check")


if __name__ == "__main__":
    unittest.main()
