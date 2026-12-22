#!/usr/bin/env python3
"""Tests for bin/s1_cycle.py: the scheduled S1 ingest cycle.

The three adapters are replaced by stub scripts in a temp bin dir, so no store
is touched; each stub records that it ran and behaves as its STUB_<NAME>
environment variable says (ok, fail, sleep, maintenance).
"""
from __future__ import annotations

import fcntl
import os
import plistlib
import re
import signal
import subprocess
import sys
import tempfile
import textwrap
import time
import unittest
from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parent.parent
CYCLE = REPO / "bin" / "s1_cycle.py"

STUB = textwrap.dedent(
    """\
    import json, os, sys, time
    from pathlib import Path
    name = Path(__file__).stem
    stub_dir = Path(os.environ["STUB_DIR"])
    (stub_dir / (name + ".ran")).write_text(" ".join(sys.argv[1:]))
    mode = os.environ.get("STUB_" + name.upper(), "ok")
    if mode == "fail":
        print("first stderr line", file=sys.stderr)
        print("boom: adapter failed", file=sys.stderr)
        sys.exit(3)
    if mode == "sleep":
        (stub_dir / (name + ".pid")).write_text(str(os.getpid()))
        time.sleep(60)
    if mode == "sleep_env":
        time.sleep(float(os.environ.get("STUB_SLEEP_SECONDS", "0")))
    if mode == "maintenance":
        (Path(os.environ["DATA_DIR"]) / "maintenance.lock").write_text("pid=1 purpose=test")
    print("  indexed 10/20")
    print(json.dumps({"dry_run": False, "files": 2, "created": 5, "note": "x"}, indent=2))
    """
)

NAMES = (
    "s1_claude", "s1_hermes", "s1_codex", "s1_acprun", "s1_copilot", "s1_grok",
    "s1_opencode", "s1_zcode", "s1_cursor_cli", "s1_agy", "s1_crush", "s1_cline", "s1_qwen", "s1_cursor_ide", "s1_cursor_transcripts",
    "s1_search",
)


def dead_pid() -> int:
    proc = subprocess.Popen([sys.executable, "-c", "pass"])
    proc.wait()
    return proc.pid


class CycleTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        root = Path(self._tmp.name)
        self.bin = root / "bin"
        self.data = root / "data"
        self.stubs = root / "stubs"
        for d in (self.bin, self.data, self.stubs):
            d.mkdir()
        for name in NAMES:
            (self.bin / f"{name}.py").write_text(STUB)
        self.env = dict(os.environ, STUB_DIR=str(self.stubs), DATA_DIR=str(self.data))

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def argv(self, *extra: str) -> list[str]:
        return [sys.executable, "-I", str(CYCLE), "--no-quiet-hours", *extra, "--data-dir", str(self.data),
                "--bin-dir", str(self.bin), "--db", "/nonexistent/s1.sqlite3"]

    def run_cycle(self, *extra: str, **stub_modes: str) -> subprocess.CompletedProcess[str]:
        env = dict(self.env, **{f"STUB_{k.upper()}": v for k, v in stub_modes.items()})
        return subprocess.run(self.argv(*extra), env=env, capture_output=True, text=True,
                              timeout=60)

    def ran(self, name: str) -> bool:
        return (self.stubs / f"{name}.ran").exists()

    def log(self) -> str:
        return (self.data / "cycle.log").read_text()


class TestCycle(CycleTestCase):
    def test_all_steps_ok(self) -> None:
        result = self.run_cycle()
        self.assertEqual(result.returncode, 0, result.stderr)
        log = self.log()
        for step in ("claude-scan", "hermes-sink", "codex-scan", "acprun-scan", "copilot-scan",
                     "grok-scan", "opencode-sink", "zcode-sink", "cursor-scan", "agy-scan", "crush-scan", "cline-scan", "qwen-scan", "cursor-ide-scan", "cursor-transcripts-scan",
                     "search-index"):
            self.assertRegex(log, rf"step={step} status=ok rc=0 secs=\S+ files=2 created=5\n")
        self.assertIn("cycle end status=ok", log)
        self.assertNotIn("dry_run", log)  # booleans are not counts
        # The store arguments reach every step, before its subcommand.
        self.assertEqual((self.stubs / "s1_claude.ran").read_text(),
                         "--db /nonexistent/s1.sqlite3 scan --quiet")
        self.assertEqual((self.stubs / "s1_hermes.ran").read_text(),
                         "--db /nonexistent/s1.sqlite3 sink")
        search_args = (self.stubs / "s1_search.ran").read_text()
        match = re.fullmatch(
            r"--db /nonexistent/s1\.sqlite3 index --limit 4000 --time-budget-seconds (\d+)",
            search_args,
        )
        self.assertIsNotNone(match, search_args)
        budget = int(match.group(1))
        self.assertGreaterEqual(budget, 2900)
        self.assertLessEqual(budget, 2940)
        # The lock is released and no longer names a pid.
        self.assertEqual((self.data / "ingest.lock").read_text(), "")

    def test_failed_step_does_not_skip_later_steps(self) -> None:
        result = self.run_cycle(s1_hermes="fail")
        self.assertEqual(result.returncode, 1)
        self.assertTrue(self.ran("s1_search"))
        log = self.log()
        self.assertIn('step=hermes-sink status=failed rc=3', log)
        self.assertIn('error="boom: adapter failed"', log)
        self.assertRegex(log, r"step=search-index status=ok")
        self.assertIn("cycle end status=failed", log)
        self.assertIn("failed=hermes-sink", log)
        self.assertIn("hermes-sink: boom: adapter failed", result.stderr)

    def test_first_step_failing_still_runs_the_rest(self) -> None:
        result = self.run_cycle(s1_claude="fail")
        self.assertEqual(result.returncode, 1)
        self.assertTrue(self.ran("s1_hermes"))
        self.assertTrue(self.ran("s1_search"))

    def test_maintenance_lock_skips_without_running_anything(self) -> None:
        (self.data / "maintenance.lock").write_text("pid=1 purpose=migration")
        result = self.run_cycle()
        self.assertEqual(result.returncode, 0)
        self.assertFalse(any(self.ran(n) for n in NAMES))
        self.assertIn("skipped: maintenance", self.log())
        self.assertFalse((self.data / "ingest.lock").exists())

    def test_maintenance_lock_appearing_between_steps_stops_the_cycle(self) -> None:
        result = self.run_cycle(s1_claude="maintenance")
        self.assertEqual(result.returncode, 0)
        self.assertTrue(self.ran("s1_claude"))
        self.assertFalse(self.ran("s1_hermes"))
        self.assertFalse(self.ran("s1_search"))
        self.assertIn("skipped: maintenance (before step=hermes-sink)", self.log())

    def test_held_lock_skips(self) -> None:
        lock = self.data / "ingest.lock"
        with lock.open("w") as fh:
            fh.write(f"pid={os.getpid()} started=1\n")
            fh.flush()
            fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
            result = self.run_cycle()
        self.assertEqual(result.returncode, 0)
        self.assertFalse(any(self.ran(n) for n in NAMES))
        self.assertIn(f"skipped: locked by pid={os.getpid()}", self.log())

    def test_stale_lock_from_dead_process_is_taken_over(self) -> None:
        pid = dead_pid()
        (self.data / "ingest.lock").write_text(f"pid={pid} started=1\n")
        result = self.run_cycle()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(all(self.ran(n) for n in NAMES))
        self.assertIn(f"recovered stale lock from pid={pid} alive=False", self.log())

    def test_deadline_kills_own_child_and_skips_the_rest(self) -> None:
        started = time.monotonic()
        result = self.run_cycle("--deadline", "1", s1_claude="sleep")
        self.assertLess(time.monotonic() - started, 30)
        self.assertEqual(result.returncode, 124)
        pid = int((self.stubs / "s1_claude.pid").read_text())
        with self.assertRaises(ProcessLookupError):
            os.kill(pid, 0)
        self.assertFalse(self.ran("s1_hermes"))
        log = self.log()
        self.assertIn("step=claude-scan status=killed", log)
        self.assertIn("reason=deadline-1s", log)
        self.assertIn("step=hermes-sink status=skipped reason=deadline", log)
        self.assertIn("cycle end status=deadline", log)

    def test_sigterm_is_forwarded_to_the_running_step(self) -> None:
        env = dict(self.env, STUB_S1_CLAUDE="sleep")
        proc = subprocess.Popen(self.argv(), env=env, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, text=True)
        pid_file = self.stubs / "s1_claude.pid"
        deadline = time.monotonic() + 20
        while not pid_file.exists() and time.monotonic() < deadline:
            time.sleep(0.1)
        child = int(pid_file.read_text())
        proc.send_signal(signal.SIGTERM)
        self.assertEqual(proc.wait(timeout=30), 1)
        proc.communicate()
        with self.assertRaises(ProcessLookupError):
            os.kill(child, 0)
        self.assertFalse(self.ran("s1_hermes"))
        self.assertIn("step=hermes-sink status=skipped reason=terminated", self.log())

    def test_cycle_log_is_capped(self) -> None:
        (self.data / "cycle.log").write_text("x" * ((1 << 20) + 10) + "\n")
        self.assertEqual(self.run_cycle().returncode, 0)
        self.assertTrue((self.data / "cycle.log.1").exists())
        self.assertLess((self.data / "cycle.log").stat().st_size, 4096)

    def test_agy_scan_runs_hourly_not_every_cycle(self) -> None:
        self.assertEqual(self.run_cycle().returncode, 0)
        self.assertTrue(self.ran("s1_agy"))
        self.assertTrue((self.data / "agy-scan.last-ok").exists())
        (self.stubs / "s1_agy.ran").unlink()
        self.assertEqual(self.run_cycle().returncode, 0)
        self.assertFalse(self.ran("s1_agy"))
        self.assertTrue(self.ran("s1_claude"))
        self.assertIn("step=agy-scan status=skipped reason=min-interval", self.log())
        old = time.time() - 3600
        os.utime(self.data / "agy-scan.last-ok", (old, old))
        self.assertEqual(self.run_cycle().returncode, 0)
        self.assertTrue(self.ran("s1_agy"))

    def test_quiet_hours_skips_search_index(self) -> None:
        result = self.run_cycle("--quiet-hours", "--quiet-hours-start", "0", "--quiet-hours-end", "24")
        self.assertEqual(result.returncode, 0)
        self.assertFalse(self.ran("s1_search"))
        self.assertTrue(self.ran("s1_claude"))
        log = self.log()
        self.assertIn("step=search-index status=skipped reason=quiet-hours", log)
        self.assertIn("cycle end status=ok", log)

    def test_search_index_skipped_when_deadline_budget_exhausted(self) -> None:
        # Remaining drops below margin (60s) + min budget (15s) = 75s.
        result = self.run_cycle("--deadline", "76", s1_claude="sleep_env", sleep_seconds="2")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(self.ran("s1_claude"))
        self.assertFalse(self.ran("s1_search"))
        log = self.log()
        self.assertRegex(log, r"step=search-index status=skipped reason=deadline-budget remaining=\S+s\n")
        self.assertIn("cycle end status=ok", log)

    def test_search_index_receives_remaining_budget_after_slow_step(self) -> None:
        result = self.run_cycle("--deadline", "1000", s1_claude="sleep_env", sleep_seconds="2")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(self.ran("s1_search"))
        search_args = (self.stubs / "s1_search.ran").read_text()
        match = re.fullmatch(
            r"--db /nonexistent/s1\.sqlite3 index --limit 4000 --time-budget-seconds (\d+)",
            search_args,
        )
        self.assertIsNotNone(match, search_args)
        budget = int(match.group(1))
        # 1000 - 2s sleep - 60s margin = 938s (allow small process overhead).
        self.assertGreaterEqual(budget, 925)
        self.assertLessEqual(budget, 938)
        self.assertRegex(self.log(), r"step=search-index status=ok")

    def test_cycle_steps_does_not_mutate_global_steps(self) -> None:
        import importlib.util

        spec = importlib.util.spec_from_file_location("s1_cycle_under_test", CYCLE)
        assert spec and spec.loader
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        before = [args[:] for _, _, args in mod.STEPS]

        class _Args:
            data_dir = str(self.data)
            bin_dir = str(self.bin)
            python = sys.executable
            db = "/nonexistent/s1.sqlite3"
            cas = None
            deadline = 1000
            quiet_hours = False
            quiet_hours_start = 7
            quiet_hours_end = 23
            hermes_source_mode = None
            hermes_source_host = None

        from unittest import mock

        cycle = mod.Cycle(_Args())
        with mock.patch.dict(os.environ, self.env):
            self.assertEqual(cycle._steps(), 0)
        self.assertEqual([args for _, _, args in mod.STEPS], before)
        self.assertNotIn("--time-budget-seconds", mod.STEPS[-1][2])

    def test_counts_includes_sanitized_stopped_and_skipped(self) -> None:
        import importlib.util

        spec = importlib.util.spec_from_file_location("s1_cycle_counts_test", CYCLE)
        assert spec and spec.loader
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)

        self.assertEqual(
            mod.counts(
                {
                    "dry_run": False,
                    "indexed": 12,
                    "cas_missing": 1,
                    "remaining": None,
                    "stopped": "deadline",
                    "note": "ignored",
                }
            ),
            "indexed=12 cas_missing=1 stopped=deadline",
        )
        self.assertEqual(
            mod.counts(
                {
                    "indexed": 0,
                    "skipped": "quiet hours\n\tfake=1",
                    "stopped": " \n\t ",
                }
            ),
            "indexed=0 skipped=quiet_hours_fake_1",
        )
        self.assertEqual(
            mod.counts({"indexed": 3, "stopped": True, "skipped": ["bad"], "other": "x"}),
            "indexed=3",
        )

    def test_cycle_log_includes_cooperative_stop_status(self) -> None:
        (self.bin / "s1_search.py").write_text(
            textwrap.dedent(
                """\
                import json
                print(json.dumps({"indexed": 10, "cas_missing": 0, "remaining": None, "stopped": "deadline"}))
                """
            )
        )
        result = self.run_cycle()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertRegex(
            self.log(),
            r"step=search-index status=ok rc=0 secs=\S+ indexed=10 cas_missing=0 stopped=deadline\n",
        )


class TestWaitIdle(CycleTestCase):
    def test_wait_idle_times_out_while_held_and_returns_when_free(self) -> None:
        lock = self.data / "ingest.lock"
        with lock.open("w") as fh:
            fh.write("pid=4242 started=1\n")
            fh.flush()
            fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
            held = subprocess.run(self.argv("wait-idle", "--timeout", "1"),
                                  capture_output=True, text=True, timeout=30)
        self.assertEqual(held.returncode, 1)
        self.assertIn("still locked by pid=4242", held.stderr)
        free = subprocess.run(self.argv("wait-idle", "--timeout", "1"),
                              capture_output=True, text=True, timeout=30)
        self.assertEqual(free.returncode, 0)


class TestLaunchdRenderedS1HermesRemote(CycleTestCase):
    """Prove roles/site_agents s1-ingest plist renders ProgramArguments cleanly into s1_cycle.py."""

    def _render_plist_program_args(self, mode: str, host: str) -> list[str]:
        defaults = yaml.safe_load((REPO / "roles" / "site_agents" / "defaults" / "main.yml").read_text(encoding="utf-8"))
        self.assertEqual(defaults["site_agents_s1_ingest_hermes_source_mode"], "local")
        self.assertEqual(defaults["site_agents_s1_ingest_hermes_source_host"], "")

        tmpl = (REPO / "roles" / "site_agents" / "templates" / "s1-ingest.plist.j2").read_text(encoding="utf-8")
        # Render Jinja2 template deterministically with real role variables.
        try:
            from jinja2 import Template
            rendered = Template(tmpl).render(
                site_agents_s1_ingest_label="com.djbclark.s1-ingest",
                site_agents_s1_ingest_python=sys.executable,
                site_agents_s1_ingest_bin_dir=str(REPO / "bin"),
                site_agents_s1_ingest_deadline_seconds=3000,
                site_agents_s1_ingest_hermes_source_mode=mode,
                site_agents_s1_ingest_hermes_source_host=host,
                site_agents_s1_ingest_calendar_minutes=[7, 22, 37, 52],
                site_agents_s1_ingest_log=str(self.data / "s1.log"),
                site_agents_s1_ingest_error_log=str(self.data / "s1.err.log"),
                site_agents_home=str(self.data),
                site_agents_homebrew_prefix="/opt/homebrew",
                site_agents_s1_ingest_nice=10,
            )
        except ImportError:
            rendered = (
                tmpl.replace("{{ site_agents_s1_ingest_label }}", "com.djbclark.s1-ingest")
                .replace("{{ site_agents_s1_ingest_python }}", sys.executable)
                .replace("{{ site_agents_s1_ingest_bin_dir }}", str(REPO / "bin"))
                .replace("{{ site_agents_s1_ingest_deadline_seconds }}", "3000")
                .replace("{{ site_agents_s1_ingest_hermes_source_mode }}", mode)
                .replace("{{ site_agents_s1_ingest_log }}", str(self.data / "s1.log"))
                .replace("{{ site_agents_s1_ingest_error_log }}", str(self.data / "s1.err.log"))
                .replace("{{ site_agents_home }}", str(self.data))
                .replace("{{ site_agents_homebrew_prefix }}", "/opt/homebrew")
                .replace("{{ site_agents_s1_ingest_nice }}", "10")
            )
            import re as _re
            if host.strip():
                rendered = _re.sub(
                    r"\{% if site_agents_s1_ingest_hermes_source_host.*?%\}(.*?)\{% endif %\}",
                    rf"        <string>--hermes-source-host</string>\n        <string>{host.strip()}</string>",
                    rendered,
                    flags=_re.DOTALL,
                )
            else:
                rendered = _re.sub(
                    r"\{% if site_agents_s1_ingest_hermes_source_host.*?%\}.*?\{% endif %\}",
                    "",
                    rendered,
                    flags=_re.DOTALL,
                )
            rendered = _re.sub(
                r"\{% for minute in site_agents_s1_ingest_calendar_minutes %\}.*?\{% endfor %\}",
                "<dict><key>Minute</key><integer>7</integer></dict>",
                rendered,
                flags=_re.DOTALL,
            )
        plist = plistlib.loads(rendered.encode("utf-8"))
        return list(plist["ProgramArguments"])

    def test_rendered_remote_dispatch_failure_no_fallback_and_rollback_to_local(self) -> None:
        # 1. Remote mode (vps-hub): ONLY hermes-sink gets --remote-ssh vps-hub
        remote_prog = self._render_plist_program_args("remote", "vps-hub")
        cmd = [*remote_prog, "--no-quiet-hours", "--data-dir", str(self.data), "--bin-dir", str(self.bin), "--db", "/nonexistent/s1.sqlite3"]
        res = subprocess.run(cmd, env=self.env, capture_output=True, text=True, timeout=60)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual((self.stubs / "s1_hermes.ran").read_text(), "--db /nonexistent/s1.sqlite3 sink --remote-ssh vps-hub")
        self.assertEqual((self.stubs / "s1_claude.ran").read_text(), "--db /nonexistent/s1.sqlite3 scan --quiet")

        # 2. Remote failure MUST fail cycle (rc=1), keep NO local fallback, and run other producers
        (self.stubs / "s1_hermes.ran").unlink()
        fail_env = dict(self.env, STUB_S1_HERMES="fail")
        res_fail = subprocess.run(cmd, env=fail_env, capture_output=True, text=True, timeout=60)
        self.assertEqual(res_fail.returncode, 1)
        self.assertEqual((self.stubs / "s1_hermes.ran").read_text(), "--db /nonexistent/s1.sqlite3 sink --remote-ssh vps-hub")
        self.assertTrue(self.ran("s1_search"))
        self.assertIn("step=hermes-sink status=failed rc=3", self.log())

        # 3. Rollback to local (empty host) restores local `sink`
        local_prog = self._render_plist_program_args("local", "")
        self.assertNotIn("--hermes-source-host", local_prog)
        cmd_local = [*local_prog, "--no-quiet-hours", "--data-dir", str(self.data), "--bin-dir", str(self.bin), "--db", "/nonexistent/s1.sqlite3"]
        res_local = subprocess.run(cmd_local, env=self.env, capture_output=True, text=True, timeout=60)
        self.assertEqual(res_local.returncode, 0, res_local.stderr)
        self.assertEqual((self.stubs / "s1_hermes.ran").read_text(), "--db /nonexistent/s1.sqlite3 sink")

    def test_invalid_missing_contradictory_remote_config_fails_closed(self) -> None:
        for bad_args in (
            ["--hermes-source-mode", "remote"],
            ["--hermes-source-mode", "remote", "--hermes-source-host", "-bad"],
            ["--hermes-source-mode", "local", "--hermes-source-host", "vps-hub"],
            ["--hermes-source-mode", "bogus"],
            ["--hermes-source-host", "vps-hub"],
        ):
            r = self.run_cycle(*bad_args)
            self.assertEqual(r.returncode, 2, f"expected exit 2 for {bad_args}, got {r.returncode}: {r.stderr}")


if __name__ == "__main__":
    unittest.main()
