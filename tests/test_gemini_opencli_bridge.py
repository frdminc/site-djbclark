from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

SCRIPT = Path(__file__).resolve().parents[1] / "bin" / "gemini_opencli_bridge.py"
SPEC = importlib.util.spec_from_file_location("gemini_opencli_bridge", SCRIPT)
assert SPEC and SPEC.loader
bridge = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = bridge
SPEC.loader.exec_module(bridge)


def cp(returncode: int = 0, stdout: str = "", stderr: str = "") -> subprocess.CompletedProcess:
    return subprocess.CompletedProcess(args=["opencli"], returncode=returncode, stdout=stdout, stderr=stderr)


class SequenceRunner:
    """Fake opencli runner: returns queued CompletedProcess results in order,
    recording every (args, timeout) call for assertions."""

    def __init__(self, results: list[subprocess.CompletedProcess]) -> None:
        self._results = list(results)
        self.calls: list[tuple[list[str], float]] = []

    def __call__(self, args: list[str], *, timeout: float) -> subprocess.CompletedProcess:
        self.calls.append((args, timeout))
        if not self._results:
            raise AssertionError("SequenceRunner exhausted")
        return self._results.pop(0)


class ClassifyFailureTests(unittest.TestCase):
    def test_daemon_unavailable_wins_over_other_patterns(self) -> None:
        # "quota" happens to appear in the same message as a daemon failure;
        # daemon must win so callers don't misdiagnose an offline bridge as
        # a login/quota problem.
        text = "Error: ECONNREFUSED talking to daemon (quota check skipped)"
        self.assertEqual(bridge.classify_failure(text), bridge.ErrorType.DAEMON_UNAVAILABLE)

    def test_login_required(self) -> None:
        self.assertEqual(
            bridge.classify_failure("Please sign in to continue"), bridge.ErrorType.LOGIN_REQUIRED
        )

    def test_quota_or_challenge(self) -> None:
        self.assertEqual(
            bridge.classify_failure("Too many requests, try later"),
            bridge.ErrorType.QUOTA_OR_CHALLENGE,
        )

    def test_unrecognized_failure_is_ui_mismatch(self) -> None:
        self.assertEqual(
            bridge.classify_failure("something completely unexpected exploded"),
            bridge.ErrorType.UI_MISMATCH,
        )


class ResolveOpencliBinTests(unittest.TestCase):
    def test_daemon_unavailable_when_binary_missing(self) -> None:
        with mock.patch.dict(os.environ, {"PATH": "", "GEMINI_BRIDGE_OPENCLI_BIN": ""}, clear=False):
            del os.environ["GEMINI_BRIDGE_OPENCLI_BIN"]
            with mock.patch.object(bridge.os, "access", return_value=False):
                with self.assertRaises(bridge.BridgeError) as ctx:
                    bridge.resolve_opencli_bin()
            self.assertEqual(ctx.exception.error_type, bridge.ErrorType.DAEMON_UNAVAILABLE)

    def test_standard_homebrew_fallback_is_used(self) -> None:
        with mock.patch.dict(os.environ, {"PATH": ""}, clear=False):
            with mock.patch.object(bridge.shutil, "which", return_value=None):
                with mock.patch.object(
                    bridge.os, "access", side_effect=lambda path, mode: path == "/opt/homebrew/bin/opencli"
                ):
                    self.assertEqual(bridge.resolve_opencli_bin(), "/opt/homebrew/bin/opencli")

    def test_override_env_var_used_verbatim(self) -> None:
        with mock.patch.dict(os.environ, {"GEMINI_BRIDGE_OPENCLI_BIN": "/opt/custom/opencli"}):
            self.assertEqual(bridge.resolve_opencli_bin(), "/opt/custom/opencli")


class StatusTests(unittest.TestCase):
    def test_status_ok(self) -> None:
        runner = SequenceRunner([cp(stdout=json.dumps({"Status": "ok", "Login": True, "Url": "https://gemini.google.com/app"}))])
        result = bridge.do_status("hermes-gemini", 10, runner=runner)
        self.assertTrue(result.ok)
        self.assertEqual(result.data["Login"], True)

    def test_status_login_required(self) -> None:
        runner = SequenceRunner([cp(stdout=json.dumps({"Status": "ok", "Login": False}))])
        with self.assertRaises(bridge.BridgeError) as ctx:
            bridge.do_status("hermes-gemini", 10, runner=runner)
        self.assertEqual(ctx.exception.error_type, bridge.ErrorType.LOGIN_REQUIRED)

    def test_status_login_required_list_shape(self) -> None:
        runner = SequenceRunner([cp(stdout=json.dumps([{"Status": "Disconnected", "Login": False}]))])
        with self.assertRaises(bridge.BridgeError) as ctx:
            bridge.do_status("hermes-gemini", 10, runner=runner)
        self.assertEqual(ctx.exception.error_type, bridge.ErrorType.LOGIN_REQUIRED)

    def test_status_login_required_string_variant(self) -> None:
        runner = SequenceRunner([cp(stdout=json.dumps({"Login": "logged out"}))])
        with self.assertRaises(bridge.BridgeError) as ctx:
            bridge.do_status("hermes-gemini", 10, runner=runner)
        self.assertEqual(ctx.exception.error_type, bridge.ErrorType.LOGIN_REQUIRED)

    def test_status_daemon_unavailable(self) -> None:
        runner = SequenceRunner([cp(returncode=1, stderr="Failed to start opencli daemon")])
        with self.assertRaises(bridge.BridgeError) as ctx:
            bridge.do_status("hermes-gemini", 10, runner=runner)
        self.assertEqual(ctx.exception.error_type, bridge.ErrorType.DAEMON_UNAVAILABLE)

    def test_status_quota_or_challenge(self) -> None:
        runner = SequenceRunner([cp(returncode=1, stderr="Unusual traffic detected, please solve the captcha")])
        with self.assertRaises(bridge.BridgeError) as ctx:
            bridge.do_status("hermes-gemini", 10, runner=runner)
        self.assertEqual(ctx.exception.error_type, bridge.ErrorType.QUOTA_OR_CHALLENGE)

    def test_status_malformed_json_is_ui_mismatch(self) -> None:
        runner = SequenceRunner([cp(stdout="not json at all")])
        with self.assertRaises(bridge.BridgeError) as ctx:
            bridge.do_status("hermes-gemini", 10, runner=runner)
        self.assertEqual(ctx.exception.error_type, bridge.ErrorType.UI_MISMATCH)

    def test_status_empty_output_is_ui_mismatch(self) -> None:
        runner = SequenceRunner([cp(stdout="")])
        with self.assertRaises(bridge.BridgeError) as ctx:
            bridge.do_status("hermes-gemini", 10, runner=runner)
        self.assertEqual(ctx.exception.error_type, bridge.ErrorType.UI_MISMATCH)


class ReadTests(unittest.TestCase):
    def test_read_ok(self) -> None:
        turns = [{"Role": "user", "Text": "hi"}, {"Role": "model", "Text": "hello"}]
        runner = SequenceRunner([cp(stdout=json.dumps(turns))])
        result = bridge.do_read("hermes-gemini", 10, runner=runner)
        self.assertTrue(result.ok)
        self.assertEqual(result.data["turn_count"], 2)

    def test_read_wrapped_object_shape(self) -> None:
        runner = SequenceRunner([cp(stdout=json.dumps({"turns": [{"Role": "model", "Text": "hi"}]}))])
        result = bridge.do_read("hermes-gemini", 10, runner=runner)
        self.assertEqual(result.data["turn_count"], 1)

    def test_read_unexpected_shape_is_ui_mismatch(self) -> None:
        runner = SequenceRunner([cp(stdout=json.dumps({"unexpected": True}))])
        with self.assertRaises(bridge.BridgeError) as ctx:
            bridge.do_read("hermes-gemini", 10, runner=runner)
        self.assertEqual(ctx.exception.error_type, bridge.ErrorType.UI_MISMATCH)


class AskTests(unittest.TestCase):
    def test_ask_accepts_genuinely_new_response(self) -> None:
        baseline = [{"Role": "user", "Text": "marker one"}, {"Role": "model", "Text": "old reply"}]
        after = baseline + [
            {"Role": "user", "Text": "marker two"},
            {"Role": "model", "Text": "new reply"},
        ]
        runner = SequenceRunner(
            [
                cp(stdout=json.dumps(baseline)),  # baseline read
                cp(stdout=json.dumps({"response": "new reply"})),  # ask
                cp(stdout=json.dumps(after)),  # post-ask read
            ]
        )
        result = bridge.do_ask(
            "hermes-gemini", "marker two", ask_timeout=30, read_timeout=10, runner=runner
        )
        self.assertTrue(result.ok)
        self.assertEqual(result.data["response"], "new reply")
        self.assertEqual(result.data["turn_count"], 4)

    def test_ask_rejects_stale_response_when_no_new_turn(self) -> None:
        turns = [{"Role": "user", "Text": "marker"}, {"Role": "model", "Text": "old reply"}]
        runner = SequenceRunner(
            [
                cp(stdout=json.dumps(turns)),  # baseline read
                cp(stdout=json.dumps({"response": "old reply"})),  # ask (echoes stale text)
                *[cp(stdout=json.dumps(turns)) for _ in range(40)],  # unchanged post-ask reads
            ]
        )
        with self.assertRaises(bridge.BridgeError) as ctx:
            bridge.do_ask("hermes-gemini", "marker", ask_timeout=30, read_timeout=10, runner=runner)
        self.assertEqual(ctx.exception.error_type, bridge.ErrorType.STALE_RESPONSE)

    def test_ask_accepts_nonduplicate_response_when_opencli_read_does_not_persist(self) -> None:
        turns = [{"Role": "user", "Text": "marker"}, {"Role": "model", "Text": "old reply"}]
        runner = SequenceRunner(
            [
                cp(stdout=json.dumps(turns)),
                cp(stdout=json.dumps({"response": "new reply"})),
                *[cp(stdout=json.dumps(turns)) for _ in range(40)],
            ]
        )
        result = bridge.do_ask("hermes-gemini", "marker", ask_timeout=30, read_timeout=10, runner=runner)
        self.assertTrue(result.ok)
        self.assertEqual(result.data["ownership"], "ask_response_delta")
        self.assertEqual(result.data["response"], "new reply")

        baseline = [{"Role": "user", "Text": "marker"}]
        after = baseline + [{"Role": "user", "Text": "an echoed user turn, not a reply"}]
        runner = SequenceRunner(
            [
                cp(stdout=json.dumps(baseline)),
                cp(stdout=json.dumps({"response": "whatever"})),
                cp(stdout=json.dumps(after)),
            ]
        )
        with self.assertRaises(bridge.BridgeError) as ctx:
            bridge.do_ask("hermes-gemini", "marker", ask_timeout=30, read_timeout=10, runner=runner)
        self.assertEqual(ctx.exception.error_type, bridge.ErrorType.STALE_RESPONSE)

    def test_ask_first_conversation_turn_is_not_an_error(self) -> None:
        # A brand-new conversation reads back as a valid empty JSON list --
        # a normal successful read, not a BridgeError -- so a legitimate
        # first ask must not be blocked.
        after = [{"Role": "user", "Text": "marker"}, {"Role": "model", "Text": "first reply"}]
        runner = SequenceRunner(
            [
                cp(stdout=json.dumps([])),  # baseline read: empty conversation, success
                cp(stdout=json.dumps({"response": "first reply"})),  # ask
                cp(stdout=json.dumps(after)),  # post-ask read
            ]
        )
        result = bridge.do_ask(
            "hermes-gemini", "marker", ask_timeout=30, read_timeout=10, runner=runner
        )
        self.assertTrue(result.ok)
        self.assertEqual(result.data["response"], "first reply")

    def test_ask_propagates_baseline_read_daemon_unavailable(self) -> None:
        # OpenCLI has no documented, specific "no active conversation"
        # signal distinct from a real failure -- any baseline-read error
        # (login required, quota/challenge, daemon down, timeout, malformed
        # output, ...) must propagate rather than being swallowed into an
        # assumed-empty baseline.
        runner = SequenceRunner([cp(returncode=1, stderr="ECONNREFUSED talking to daemon")])
        with self.assertRaises(bridge.BridgeError) as ctx:
            bridge.do_ask("hermes-gemini", "marker", ask_timeout=30, read_timeout=10, runner=runner)
        self.assertEqual(ctx.exception.error_type, bridge.ErrorType.DAEMON_UNAVAILABLE)
        self.assertEqual(len(runner.calls), 1)  # ask/post-read never attempted

    def test_ask_propagates_baseline_read_login_required_style_failure(self) -> None:
        runner = SequenceRunner([cp(returncode=1, stderr="Please sign in to continue")])
        with self.assertRaises(bridge.BridgeError) as ctx:
            bridge.do_ask("hermes-gemini", "marker", ask_timeout=30, read_timeout=10, runner=runner)
        self.assertEqual(ctx.exception.error_type, bridge.ErrorType.LOGIN_REQUIRED)
        self.assertEqual(len(runner.calls), 1)

    def test_ask_propagates_baseline_read_quota_or_challenge(self) -> None:
        runner = SequenceRunner([cp(returncode=1, stderr="Too many requests, try later")])
        with self.assertRaises(bridge.BridgeError) as ctx:
            bridge.do_ask("hermes-gemini", "marker", ask_timeout=30, read_timeout=10, runner=runner)
        self.assertEqual(ctx.exception.error_type, bridge.ErrorType.QUOTA_OR_CHALLENGE)
        self.assertEqual(len(runner.calls), 1)

    def test_ask_propagates_baseline_read_timeout(self) -> None:
        def timeout_runner(args: list[str], *, timeout: float) -> subprocess.CompletedProcess:
            raise bridge.BridgeError(bridge.ErrorType.TIMEOUT, "opencli gemini read timed out after 10s")

        with self.assertRaises(bridge.BridgeError) as ctx:
            bridge.do_ask("hermes-gemini", "marker", ask_timeout=30, read_timeout=10, runner=timeout_runner)
        self.assertEqual(ctx.exception.error_type, bridge.ErrorType.TIMEOUT)

    def test_ask_propagates_baseline_read_generic_ui_mismatch(self) -> None:
        # A ui_mismatch that does NOT match the narrow no-active-conversation
        # wording (malformed JSON, unexpected shape, unrecognized error text,
        # ...) must still propagate rather than being treated as "empty".
        runner = SequenceRunner([cp(stdout="not json at all")])
        with self.assertRaises(bridge.BridgeError) as ctx:
            bridge.do_ask("hermes-gemini", "marker", ask_timeout=30, read_timeout=10, runner=runner)
        self.assertEqual(ctx.exception.error_type, bridge.ErrorType.UI_MISMATCH)
        self.assertEqual(len(runner.calls), 1)

    def test_ask_tolerates_narrowly_identified_no_active_conversation_baseline(self) -> None:
        # The one and only tolerated baseline-read failure: opencli's own
        # explicit "no active conversation" wording, which is neither a
        # daemon/login/quota condition nor a malformed-output condition --
        # it's a legitimate "nothing to read yet" signal for a brand-new
        # session.
        after = [{"Role": "user", "Text": "marker"}, {"Role": "model", "Text": "first reply"}]
        runner = SequenceRunner(
            [
                cp(returncode=1, stderr="Error: no active conversation for this session"),
                cp(stdout=json.dumps({"response": "first reply"})),  # ask
                cp(stdout=json.dumps(after)),  # post-ask read
            ]
        )
        result = bridge.do_ask(
            "hermes-gemini", "marker", ask_timeout=30, read_timeout=10, runner=runner
        )
        self.assertTrue(result.ok)
        self.assertEqual(result.data["response"], "first reply")

    def test_ask_malformed_response_json_is_ui_mismatch(self) -> None:
        runner = SequenceRunner(
            [
                cp(stdout=json.dumps([])),
                cp(stdout=json.dumps({"unexpected": "shape"})),
                cp(stdout=json.dumps([{"Role": "model", "Text": "x"}])),
            ]
        )
        with self.assertRaises(bridge.BridgeError) as ctx:
            bridge.do_ask("hermes-gemini", "marker", ask_timeout=30, read_timeout=10, runner=runner)
        self.assertEqual(ctx.exception.error_type, bridge.ErrorType.UI_MISMATCH)


class PromptArgumentSafetyTests(unittest.TestCase):
    def test_prompt_is_a_single_argv_element(self) -> None:
        dangerous = "; rm -rf / #`whoami`$(id)"
        args = bridge._build_gemini_args("hermes-gemini", ["gemini", "ask", dangerous])
        self.assertIn(dangerous, args)
        self.assertEqual(args.count(dangerous), 1)
        # No element got shell-tokenized/split.
        for element in args:
            self.assertNotIn("\n", element if isinstance(element, str) else "")

    def test_run_opencli_never_uses_shell(self) -> None:
        dangerous = "$(rm -rf /)"
        with mock.patch.object(bridge, "resolve_opencli_bin", return_value="/usr/bin/opencli"):
            with mock.patch("subprocess.run", return_value=cp(stdout="{}")) as run_mock:
                bridge.run_opencli(["gemini", "ask", dangerous], timeout=5)
        run_mock.assert_called_once()
        called_cmd = run_mock.call_args.args[0]
        self.assertIsInstance(called_cmd, list)
        self.assertIn(dangerous, called_cmd)
        self.assertFalse(run_mock.call_args.kwargs.get("shell", False))  # shell=True never passed

    def test_run_opencli_adds_homebrew_parent_to_child_path(self) -> None:
        with mock.patch.object(bridge, "resolve_opencli_bin", return_value="/opt/homebrew/bin/opencli"):
            with mock.patch.dict(os.environ, {"PATH": "/usr/bin"}, clear=False):
                with mock.patch("subprocess.run", return_value=cp(stdout="{}")) as run_mock:
                    bridge.run_opencli(["gemini", "status"], timeout=5)
        child_path = run_mock.call_args.kwargs["env"]["PATH"]
        self.assertEqual(child_path, "/opt/homebrew/bin:/usr/bin")

        with mock.patch.object(bridge, "resolve_opencli_bin", return_value="/usr/bin/opencli"):
            with mock.patch(
                "subprocess.run",
                side_effect=subprocess.TimeoutExpired(cmd=["opencli"], timeout=5),
            ):
                with self.assertRaises(bridge.BridgeError) as ctx:
                    bridge.run_opencli(["gemini", "status"], timeout=5)
        self.assertEqual(ctx.exception.error_type, bridge.ErrorType.TIMEOUT)


class SessionLockTests(unittest.TestCase):
    def test_lock_round_trips(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.dict(os.environ, {"GEMINI_BRIDGE_STATE_DIR": tmp}):
                with bridge.SessionLock("hermes-gemini", 2.0):
                    pass  # acquired and released cleanly

    def test_lock_contention_times_out_bounded(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.dict(os.environ, {"GEMINI_BRIDGE_STATE_DIR": tmp}):
                holder = bridge.SessionLock("hermes-gemini", 5.0)
                holder.__enter__()
                try:
                    started = time.monotonic()
                    with self.assertRaises(bridge.BridgeError) as ctx:
                        with bridge.SessionLock("hermes-gemini", 0.3):
                            pass
                    elapsed = time.monotonic() - started
                    self.assertEqual(ctx.exception.error_type, bridge.ErrorType.LOCK_BUSY)
                    self.assertLess(elapsed, 2.0)  # bounded, not a hang
                finally:
                    holder.__exit__(None, None, None)

    def test_concurrent_askers_serialize_not_interleave(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.dict(os.environ, {"GEMINI_BRIDGE_STATE_DIR": tmp}):
                events: list[str] = []
                lock_obj = threading.Lock()

                def worker(label: str) -> None:
                    with bridge.SessionLock("hermes-gemini", 5.0):
                        with lock_obj:
                            events.append(f"{label}-start")
                        time.sleep(0.05)
                        with lock_obj:
                            events.append(f"{label}-end")

                threads = [threading.Thread(target=worker, args=(f"t{i}",)) for i in range(3)]
                for t in threads:
                    t.start()
                for t in threads:
                    t.join(timeout=5)

                # Each thread's start must be immediately followed by its own
                # end -- no interleaving of two holders inside the lock.
                for i in range(0, len(events), 2):
                    label = events[i].rsplit("-", 1)[0]
                    self.assertEqual(events[i + 1], f"{label}-end")


class AuditEntryTests(unittest.TestCase):
    def test_audit_entry_omits_content_by_default(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.dict(os.environ, {"GEMINI_BRIDGE_STATE_DIR": tmp}, clear=False):
                os.environ.pop("GEMINI_BRIDGE_CAPTURE_CONTENT", None)
                result = bridge.BridgeResult(
                    ok=True, command="ask", data={"response": "a private reply"}, latency_ms=12
                )
                bridge._write_audit_entry("hermes-gemini", result)
                audit_path = Path(tmp) / "audit.jsonl"
                entry = json.loads(audit_path.read_text().strip().splitlines()[-1])
                self.assertNotIn("response_preview", entry)
                self.assertIn("response_sha256", entry)
                self.assertEqual(entry["response_size"], len("a private reply"))
                self.assertNotIn("a private reply", json.dumps(entry))

    def test_audit_entry_includes_bounded_preview_when_opted_in(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.dict(
                os.environ, {"GEMINI_BRIDGE_STATE_DIR": tmp, "GEMINI_BRIDGE_CAPTURE_CONTENT": "1"}
            ):
                result = bridge.BridgeResult(
                    ok=True, command="ask", data={"response": "x" * 5000}, latency_ms=1
                )
                bridge._write_audit_entry("hermes-gemini", result)
                audit_path = Path(tmp) / "audit.jsonl"
                entry = json.loads(audit_path.read_text().strip().splitlines()[-1])
                self.assertEqual(len(entry["response_preview"]), bridge.DEFAULT_CAPTURE_PREVIEW_CHARS)

    def test_audit_entry_respects_configured_preview_size(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.dict(
                os.environ,
                {
                    "GEMINI_BRIDGE_STATE_DIR": tmp,
                    "GEMINI_BRIDGE_CAPTURE_CONTENT": "1",
                    "GEMINI_BRIDGE_CAPTURE_CONTENT_MAX_CHARS": "10",
                },
            ):
                result = bridge.BridgeResult(
                    ok=True, command="ask", data={"response": "x" * 5000}, latency_ms=1
                )
                bridge._write_audit_entry("hermes-gemini", result)
                audit_path = Path(tmp) / "audit.jsonl"
                entry = json.loads(audit_path.read_text().strip().splitlines()[-1])
                self.assertEqual(len(entry["response_preview"]), 10)

    def test_audit_entry_never_captures_prompt_text(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.dict(
                os.environ, {"GEMINI_BRIDGE_STATE_DIR": tmp, "GEMINI_BRIDGE_CAPTURE_CONTENT": "1"}
            ):
                result = bridge.BridgeResult(
                    ok=True,
                    command="ask",
                    data={"response": "reply text", "prompt": "the secret prompt text"},
                    latency_ms=1,
                )
                bridge._write_audit_entry("hermes-gemini", result)
                audit_path = Path(tmp) / "audit.jsonl"
                entry = json.loads(audit_path.read_text().strip().splitlines()[-1])
                self.assertNotIn("prompt", entry)
                self.assertNotIn("the secret prompt text", json.dumps(entry))


class CaptureConfigTests(unittest.TestCase):
    def test_disabled_by_default(self) -> None:
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop(bridge.CAPTURE_CONTENT_ENV, None)
            os.environ.pop(bridge.CAPTURE_CONTENT_MAX_CHARS_ENV, None)
            self.assertIsNone(bridge._resolve_capture_max_chars())

    def test_opted_in_default_size(self) -> None:
        with mock.patch.dict(os.environ, {bridge.CAPTURE_CONTENT_ENV: "1"}, clear=False):
            os.environ.pop(bridge.CAPTURE_CONTENT_MAX_CHARS_ENV, None)
            self.assertEqual(bridge._resolve_capture_max_chars(), bridge.DEFAULT_CAPTURE_PREVIEW_CHARS)

    def test_opted_in_custom_size_within_hard_cap(self) -> None:
        with mock.patch.dict(
            os.environ,
            {bridge.CAPTURE_CONTENT_ENV: "1", bridge.CAPTURE_CONTENT_MAX_CHARS_ENV: "1024"},
        ):
            self.assertEqual(bridge._resolve_capture_max_chars(), 1024)

    def test_rejects_non_integer_value(self) -> None:
        with mock.patch.dict(
            os.environ,
            {bridge.CAPTURE_CONTENT_ENV: "1", bridge.CAPTURE_CONTENT_MAX_CHARS_ENV: "not-a-number"},
        ):
            with self.assertRaises(bridge.CaptureConfigError):
                bridge._resolve_capture_max_chars()

    def test_rejects_zero_or_negative_value(self) -> None:
        with mock.patch.dict(
            os.environ, {bridge.CAPTURE_CONTENT_ENV: "1", bridge.CAPTURE_CONTENT_MAX_CHARS_ENV: "0"}
        ):
            with self.assertRaises(bridge.CaptureConfigError):
                bridge._resolve_capture_max_chars()

    def test_rejects_value_above_hard_cap(self) -> None:
        with mock.patch.dict(
            os.environ,
            {
                bridge.CAPTURE_CONTENT_ENV: "1",
                bridge.CAPTURE_CONTENT_MAX_CHARS_ENV: str(bridge.HARD_MAX_CAPTURE_CHARS + 1),
            },
        ):
            with self.assertRaises(bridge.CaptureConfigError):
                bridge._resolve_capture_max_chars()

    def test_hard_cap_boundary_is_accepted(self) -> None:
        with mock.patch.dict(
            os.environ,
            {
                bridge.CAPTURE_CONTENT_ENV: "1",
                bridge.CAPTURE_CONTENT_MAX_CHARS_ENV: str(bridge.HARD_MAX_CAPTURE_CHARS),
            },
        ):
            self.assertEqual(bridge._resolve_capture_max_chars(), bridge.HARD_MAX_CAPTURE_CHARS)

    def test_invalid_config_falls_back_to_metadata_only_not_a_crash(self) -> None:
        # An operator misconfiguration must degrade this best-effort audit
        # log gracefully -- it must never break the primary status/read/ask
        # call, and must never fall back to unbounded/unvalidated capture.
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.dict(
                os.environ,
                {
                    "GEMINI_BRIDGE_STATE_DIR": tmp,
                    bridge.CAPTURE_CONTENT_ENV: "1",
                    bridge.CAPTURE_CONTENT_MAX_CHARS_ENV: "99999999",
                },
            ):
                result = bridge.BridgeResult(
                    ok=True, command="ask", data={"response": "x" * 100}, latency_ms=1
                )
                bridge._write_audit_entry("hermes-gemini", result)  # must not raise
                audit_path = Path(tmp) / "audit.jsonl"
                entry = json.loads(audit_path.read_text().strip().splitlines()[-1])
                self.assertNotIn("response_preview", entry)
                self.assertIn("response_sha256", entry)


class ExtractHelpersTests(unittest.TestCase):
    def test_extract_ask_response_string_shape(self) -> None:
        self.assertEqual(bridge._extract_ask_response("plain text reply"), "plain text reply")

    def test_extract_ask_response_list_shape_from_opencli_1_8_6(self) -> None:
        self.assertEqual(bridge._extract_ask_response([{"response": "PONG"}]), "PONG")

        with self.assertRaises(bridge.BridgeError) as ctx:
            bridge._extract_ask_response({"nope": "nothing useful"})
        self.assertEqual(ctx.exception.error_type, bridge.ErrorType.UI_MISMATCH)


class HardeningStateAndLockTests(unittest.TestCase):
    def test_state_dir_rejects_unset_blank_and_ctrl_home(self) -> None:
        for bad_home in (None, "", "   ", "bad\nhome", "bad\x1bhome", "bad\x00home"):
            fake_env = {"HOME": bad_home} if bad_home is not None else {}
            with mock.patch.object(bridge.os.environ, "get", side_effect=fake_env.get):
                with self.assertRaises(bridge.BridgeError) as ctx:
                    bridge._state_dir()
                self.assertEqual(ctx.exception.error_type, bridge.ErrorType.DAEMON_UNAVAILABLE)

    def test_state_dir_rejects_explicit_empty_whitespace_and_ctrl_env(self) -> None:
        for bad_dir in ("", "   ", "dir\nbad", "dir\x1bbad", "dir\x00bad"):
            fake_env = {"GEMINI_BRIDGE_STATE_DIR": bad_dir}
            with mock.patch.object(bridge.os.environ, "get", side_effect=fake_env.get):
                with self.assertRaises(bridge.BridgeError):
                    bridge._state_dir()

    def test_state_dir_rejects_tilde_without_safe_home_and_bad_xdg(self) -> None:
        env = {
            k: v
            for k, v in os.environ.items()
            if k not in ("GEMINI_BRIDGE_STATE_DIR", "XDG_STATE_HOME", "HOME")
        }
        with mock.patch.dict(os.environ, {**env, "GEMINI_BRIDGE_STATE_DIR": "~/state"}, clear=True):
            with self.assertRaises(bridge.BridgeError):
                bridge._state_dir()
        with mock.patch.dict(os.environ, {**env, "XDG_STATE_HOME": "   "}, clear=True):
            with self.assertRaises(bridge.BridgeError):
                bridge._state_dir()

    def test_coerce_dir_path_prevents_double_slash_root_override(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.dict(os.environ, {"HOME": tmp}, clear=False):
                self.assertEqual(bridge._coerce_dir_path("~//sub"), Path(tmp) / "sub")

    def test_lock_path_sanitizes_empty_and_dot_segments(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.dict(os.environ, {"GEMINI_BRIDGE_STATE_DIR": tmp}, clear=False):
                for profile in ("", ".", "..", "..."):
                    self.assertEqual(bridge._lock_path(profile), Path(tmp) / "default.lock")

    def test_session_lock_rejects_invalid_timeouts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.dict(os.environ, {"GEMINI_BRIDGE_STATE_DIR": tmp}, clear=False):
                for bad_timeout in (
                    float("nan"),
                    float("inf"),
                    float("-inf"),
                    1e100,
                    -1,
                    True,
                    False,
                    "5",
                ):
                    with self.assertRaises(ValueError):
                        bridge.SessionLock("hermes-gemini", bad_timeout)  # type: ignore[arg-type]

    def test_session_lock_refuses_symlink_parent_dir(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            real_dir = Path(tmp) / "real"
            real_dir.mkdir()
            link_dir = Path(tmp) / "link"
            link_dir.symlink_to(real_dir)
            with mock.patch.dict(os.environ, {"GEMINI_BRIDGE_STATE_DIR": str(link_dir)}, clear=False):
                with self.assertRaises(OSError):
                    with bridge.SessionLock("hermes-gemini", 0.1):
                        pass

    def test_session_lock_refuses_symlink_lockfile(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "target"
            target.write_text("keep", encoding="utf-8")
            lock_path = Path(tmp) / "hermes-gemini.lock"
            lock_path.symlink_to(target)
            with mock.patch.dict(os.environ, {"GEMINI_BRIDGE_STATE_DIR": tmp}, clear=False):
                with self.assertRaises(OSError):
                    with bridge.SessionLock("hermes-gemini", 0.1):
                        pass
            self.assertEqual(target.read_text(encoding="utf-8"), "keep")

    def test_session_lock_refuses_fifo_lockfile_without_blocking(self) -> None:
        if not hasattr(os, "mkfifo"):
            self.skipTest("mkfifo unavailable")
        with tempfile.TemporaryDirectory() as tmp:
            lock_path = Path(tmp) / "hermes-gemini.lock"
            os.mkfifo(lock_path)
            started = time.monotonic()
            with mock.patch.dict(os.environ, {"GEMINI_BRIDGE_STATE_DIR": tmp}, clear=False):
                with self.assertRaises(OSError):
                    with bridge.SessionLock("hermes-gemini", 0.5):
                        pass
            self.assertLess(time.monotonic() - started, 1.0)

    def test_session_lock_exit_closes_fd_when_unlock_raises_oserror(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.dict(os.environ, {"GEMINI_BRIDGE_STATE_DIR": tmp}, clear=False):
                lock = bridge.SessionLock("hermes-gemini", 1.0)
                lock.__enter__()
                held_fd = lock._fd
                self.assertIsNotNone(held_fd)
                real_flock = bridge.fcntl.flock

                def fail_unlock(fd: int, op: int) -> None:
                    if op == bridge.fcntl.LOCK_UN:
                        raise OSError("unlock failed")
                    real_flock(fd, op)

                with mock.patch.object(bridge.fcntl, "flock", side_effect=fail_unlock):
                    with mock.patch.object(bridge.os, "close", wraps=os.close) as close_mock:
                        lock.__exit__(None, None, None)
                        close_mock.assert_called_once_with(held_fd)
                self.assertIsNone(lock._fd)


class HardeningAuditTests(unittest.TestCase):
    def test_write_audit_entry_refuses_symlink_and_symlink_parent(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "target"
            target.write_text("keep", encoding="utf-8")
            audit_link = Path(tmp) / "audit.jsonl"
            audit_link.symlink_to(target)
            result = bridge.BridgeResult(ok=True, command="status", latency_ms=5)
            with mock.patch.dict(os.environ, {"GEMINI_BRIDGE_STATE_DIR": tmp}, clear=False):
                bridge._write_audit_entry("hermes-gemini", result)
            self.assertEqual(target.read_text(encoding="utf-8"), "keep")

            real_dir = Path(tmp) / "real"
            real_dir.mkdir()
            link_dir = Path(tmp) / "linkdir"
            link_dir.symlink_to(real_dir)
            with mock.patch.dict(os.environ, {"GEMINI_BRIDGE_STATE_DIR": str(link_dir)}, clear=False):
                bridge._write_audit_entry("hermes-gemini", result)
            self.assertFalse((real_dir / "audit.jsonl").exists())

    def test_write_audit_entry_refuses_fifo_without_blocking(self) -> None:
        if not hasattr(os, "mkfifo"):
            self.skipTest("mkfifo unavailable")
        with tempfile.TemporaryDirectory() as tmp:
            audit_path = Path(tmp) / "audit.jsonl"
            os.mkfifo(audit_path)
            result = bridge.BridgeResult(ok=True, command="status", latency_ms=5)
            started = time.monotonic()
            with mock.patch.dict(os.environ, {"GEMINI_BRIDGE_STATE_DIR": tmp}, clear=False):
                bridge._write_audit_entry("hermes-gemini", result)
            self.assertLess(time.monotonic() - started, 1.0)

    def test_write_audit_entry_enforces_0600_and_allow_nan_false(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            audit_path = Path(tmp) / "audit.jsonl"
            audit_path.write_text("", encoding="utf-8")
            os.chmod(audit_path, 0o644)
            result = bridge.BridgeResult(
                ok=True, command="status", latency_ms=float("nan")  # type: ignore[arg-type]
            )
            with mock.patch.dict(os.environ, {"GEMINI_BRIDGE_STATE_DIR": tmp}, clear=False):
                with mock.patch.object(bridge.time, "time", return_value=float("inf")):
                    with mock.patch.object(bridge.json, "dumps", wraps=json.dumps) as dumps_mock:
                        bridge._write_audit_entry("hermes-gemini", result)
            self.assertFalse(dumps_mock.call_args.kwargs.get("allow_nan", True))
            mode = os.stat(audit_path).st_mode & 0o777
            self.assertEqual(mode, 0o600)
            entry = json.loads(audit_path.read_text(encoding="utf-8").strip())
            self.assertEqual(entry["ts"], 0.0)
            self.assertEqual(entry["latency_ms"], 0)

    def test_write_audit_entry_sanitizes_capture_config_error_stderr(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            result = bridge.BridgeResult(
                ok=True, command="ask", data={"response": "hello"}, latency_ms=1
            )
            with mock.patch.dict(os.environ, {"GEMINI_BRIDGE_STATE_DIR": tmp}, clear=False):
                with mock.patch.object(
                    bridge,
                    "_resolve_capture_max_chars",
                    side_effect=bridge.CaptureConfigError("bad\x1b[31m\nconfig"),
                ):
                    with mock.patch("builtins.print") as print_mock:
                        bridge._write_audit_entry("hermes-gemini", result)
            printed = print_mock.call_args.args[0]
            self.assertFalse(bridge._has_ctrl(printed))
            self.assertIs(print_mock.call_args.kwargs.get("file"), sys.stderr)


class HardeningSubprocessAndValidationTests(unittest.TestCase):
    def test_run_opencli_passes_devnull_utf8_replace_and_catches_overflow(self) -> None:
        with mock.patch.object(bridge, "resolve_opencli_bin", return_value="opencli"):
            with mock.patch("subprocess.run", return_value=cp(stdout="{}")) as run_mock:
                bridge.run_opencli(["gemini", "status"], timeout=5)
        kwargs = run_mock.call_args.kwargs
        self.assertIs(kwargs.get("stdin"), subprocess.DEVNULL)
        self.assertEqual(kwargs.get("encoding"), "utf-8")
        self.assertEqual(kwargs.get("errors"), "replace")

        with mock.patch.object(bridge, "resolve_opencli_bin", return_value="opencli"):
            with mock.patch("subprocess.run", side_effect=OverflowError("too large")):
                with self.assertRaises(bridge.BridgeError) as ctx:
                    bridge.run_opencli(["gemini", "status"], timeout=5)
        self.assertEqual(ctx.exception.error_type, bridge.ErrorType.TIMEOUT)

        for bad_timeout in (float("nan"), float("inf"), 0, -1, True, 1e100):
            with self.assertRaises(ValueError):
                bridge.run_opencli(["gemini", "status"], timeout=bad_timeout)  # type: ignore[arg-type]

    def test_raise_if_failed_rejects_bool_and_none_returncode_and_sanitizes(self) -> None:
        for bad_rc in (False, True, None):
            fake = subprocess.CompletedProcess(
                args=["opencli"],
                returncode=bad_rc,  # type: ignore[arg-type]
                stdout="err\x1b[31m\x00line\nnext",
                stderr="more\rtext",
            )
            with self.assertRaises(bridge.BridgeError) as ctx:
                bridge._raise_if_failed(fake)
            self.assertFalse(bridge._has_ctrl(ctx.exception.message))
            self.assertNotIn("\n", ctx.exception.message)

    def test_parse_json_output_rejects_strict_json_violations(self) -> None:
        for bad_json in (
            '{"a": 1, "a": 2}',
            "NaN",
            "Infinity",
            "-Infinity",
            "1e999",
            "-1e999",
        ):
            with self.assertRaises(bridge.BridgeError) as ctx:
                bridge._parse_json_output(bad_json)
            self.assertEqual(ctx.exception.error_type, bridge.ErrorType.UI_MISMATCH)

        with mock.patch.object(bridge.json, "loads", side_effect=RecursionError("too deep")):
            with self.assertRaises(bridge.BridgeError) as ctx:
                bridge._parse_json_output("[]")
            self.assertEqual(ctx.exception.error_type, bridge.ErrorType.UI_MISMATCH)

    def test_validate_profile_rejects_invalid_values(self) -> None:
        for bad_profile in ("", "-bad", "a/b", "a\\b", "a b", ".", "..", "a\x00b", "a\nb"):
            with self.assertRaises(ValueError):
                bridge._validate_profile(bad_profile)
        self.assertEqual(bridge._validate_profile("hermes-gemini"), "hermes-gemini")

    def test_do_ask_validates_profile_and_timeout_bounds(self) -> None:
        runner = SequenceRunner([])
        with self.assertRaises(ValueError):
            bridge.do_ask("-bad", "hi", ask_timeout=10, read_timeout=10, runner=runner)
        with self.assertRaises(ValueError):
            bridge.do_ask(
                "hermes-gemini",
                "hi",
                ask_timeout=bridge._MAX_TIMEOUT_S,
                read_timeout=10,
                runner=runner,
            )
        with self.assertRaises(ValueError):
            bridge.do_ask("hermes-gemini", "hi", ask_timeout=10, read_timeout=float("nan"), runner=runner)

    def test_resolve_capture_max_chars_rejects_whitespace_and_non_ascii_digits(self) -> None:
        for bad_value in (" 10", "10 ", "10\n", "\u0661\u0660", "+10", "1_0", ""):
            with mock.patch.dict(
                os.environ,
                {
                    bridge.CAPTURE_CONTENT_ENV: "1",
                    bridge.CAPTURE_CONTENT_MAX_CHARS_ENV: bad_value,
                },
                clear=False,
            ):
                with self.assertRaises(bridge.CaptureConfigError):
                    bridge._resolve_capture_max_chars()

    def test_main_keyboard_interrupt_and_cli_validation(self) -> None:
        with mock.patch.object(bridge, "build_parser", side_effect=KeyboardInterrupt):
            self.assertEqual(bridge.main(["status"]), 130)

        for argv in (
            ["status", "--lease-state-dir", ""],
            ["status", "--lease-state-dir", "   "],
            ["status", "--profile=-bad"],
            ["status", "--profile", "a/b"],
            ["status", "--owner", "   "],
            ["status", "--owner", "bad\nowner"],
            ["status", "--lock-timeout", "nan"],
            ["ask", "hello", "--timeout", "nan"],
            ["ask", "hello", "--timeout", "0"],
            ["ask", "hello", "--timeout", str(bridge._MAX_TIMEOUT_S)],
        ):
            self.assertEqual(bridge.main(argv), 2, f"expected exit 2 for {argv!r}")

    def test_main_enforces_allow_nan_false(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad_result = bridge.BridgeResult(ok=True, command="status", data={"x": float("nan")})
            with mock.patch.dict(
                os.environ,
                {
                    "GEMINI_BRIDGE_STATE_DIR": tmp,
                    "OPENCLI_PROFILE_LEASE_STATE_DIR": tmp,
                },
                clear=False,
            ):
                with mock.patch.object(bridge, "_run_command", return_value=bad_result):
                    with mock.patch.object(bridge.json, "dumps", wraps=json.dumps) as dumps_mock:
                        with mock.patch("builtins.print") as print_mock:
                            rc = bridge.main(["status"])
            self.assertEqual(rc, bridge.EXIT_CODES[bridge.ErrorType.UI_MISMATCH])
            self.assertTrue(
                any(call.kwargs.get("allow_nan") is False for call in dumps_mock.call_args_list)
            )
            printed = print_mock.call_args.args[0]
            self.assertNotIn("NaN", printed)
            self.assertFalse(json.loads(printed)["ok"])

    def test_run_opencli_rejects_invalid_args_and_nul_bytes(self) -> None:
        with mock.patch.object(bridge, "resolve_opencli_bin", return_value="/usr/bin/opencli"):
            with mock.patch("subprocess.run", return_value=cp(stdout="{}")) as run_mock:
                for bad_args in (
                    ["gemini", "ask", "hello\x00world"],
                    [],
                    "gemini status",
                    [123],
                    [b"gemini"],
                ):
                    with self.assertRaises(bridge.BridgeError) as ctx:
                        bridge.run_opencli(bad_args, timeout=5)  # type: ignore[arg-type]
                    self.assertEqual(ctx.exception.error_type, bridge.ErrorType.UI_MISMATCH)
                    self.assertNotIn("hello", ctx.exception.message)
                    self.assertNotIn("world", ctx.exception.message)
                run_mock.assert_not_called()

                bridge.run_opencli(("gemini", "status"), timeout=5)  # type: ignore[arg-type]
                run_mock.assert_called_once()
                self.assertEqual(run_mock.call_args.args[0], ["/usr/bin/opencli", "gemini", "status"])

    def test_run_opencli_catches_subprocess_value_error(self) -> None:
        with mock.patch.object(bridge, "resolve_opencli_bin", return_value="/usr/bin/opencli"):
            with mock.patch(
                "subprocess.run",
                side_effect=ValueError("embedded null byte\x00\nline"),
            ):
                with self.assertRaises(bridge.BridgeError) as ctx:
                    bridge.run_opencli(["gemini", "status"], timeout=5)
        self.assertEqual(ctx.exception.error_type, bridge.ErrorType.UI_MISMATCH)
        self.assertIn("failed to invoke opencli", ctx.exception.message)
        self.assertFalse(bridge._has_ctrl(ctx.exception.message))
        self.assertNotIn("\n", ctx.exception.message)

    def test_do_ask_rejects_nul_and_non_string_prompt(self) -> None:
        runner = SequenceRunner([])
        for bad_prompt in ("hello\x00world", None):
            with self.assertRaises(bridge.BridgeError) as ctx:
                bridge.do_ask(
                    "hermes-gemini",
                    bad_prompt,  # type: ignore[arg-type]
                    ask_timeout=10,
                    read_timeout=10,
                    runner=runner,
                )
            self.assertEqual(ctx.exception.error_type, bridge.ErrorType.UI_MISMATCH)
            self.assertNotIn("hello", ctx.exception.message)
            self.assertNotIn("world", ctx.exception.message)
        self.assertEqual(runner.calls, [])

    def test_main_rejects_nul_prompt_with_structured_json_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.dict(
                os.environ,
                {
                    "GEMINI_BRIDGE_STATE_DIR": tmp,
                    "OPENCLI_PROFILE_LEASE_STATE_DIR": tmp,
                },
                clear=False,
            ):
                with mock.patch("subprocess.run") as run_mock:
                    with mock.patch("builtins.print") as print_mock:
                        rc = bridge.main(["ask", "hello\x00world"])
            run_mock.assert_not_called()
            self.assertEqual(rc, bridge.EXIT_CODES[bridge.ErrorType.UI_MISMATCH])
            printed = print_mock.call_args.args[0]
            payload = json.loads(printed)
            self.assertFalse(payload["ok"])
            self.assertEqual(payload["command"], "ask")
            self.assertEqual(payload["error_type"], bridge.ErrorType.UI_MISMATCH)
            self.assertIn("NUL", payload["error_message"])
            self.assertNotIn("hello", printed)
            self.assertNotIn("world", printed)


if __name__ == "__main__":
    unittest.main()
