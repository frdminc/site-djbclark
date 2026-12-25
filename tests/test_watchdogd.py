"""bin/watchdogd.py: decision logic against fakes. No live service is touched.

The HTTP and UNIX-socket probe tests run tiny local servers on ephemeral
ports; everything else drives `decide` / `Runner` with a fake System.
"""

from __future__ import annotations

import http.server
import importlib.util
import json
import os
import re
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

import tomllib

REPO = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "watchdogd", REPO / "bin" / "watchdogd.py"
)
if not (SPEC and SPEC.loader):
    raise RuntimeError("failed to load watchdogd module spec")
wd = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = wd
SPEC.loader.exec_module(wd)

NOW = 1_000_000.0
CALM = {"stressed": False, "why": ""}
STRESSED = {"stressed": True, "why": "load/cpu 9.0 > 3"}


def svc(**kw) -> wd.ServiceCfg:
    base = {
        "name": "svc",
        "label": "com.test.svc",
        "port": 4000,
        "slow_before_action": 3,
        "down_before_action": 2,
        "grace_s": 900,
        "max_restarts": 3,
        "healthy_reset_s": 21600,
        "renotify_s": 21600,
    }
    base.update(kw)
    return wd.ServiceCfg(**base)


def obs(status="ok", detail="", now=NOW, stress=CALM, age=5000.0, **kw) -> wd.Obs:
    o = wd.Obs(now=now, stress=stress, loaded=True, lpid=100, instance_age=age)
    o.port_holders = [101]
    o.probe = None if status is None else wd.ProbeResult(status, detail or status)
    for k, v in kw.items():
        setattr(o, k, v)
    return o


def kinds(d: wd.Decision) -> list[str]:
    return [a.kind for a in d.actions]


class SlowVersusDownTests(unittest.TestCase):
    """basic-memory semantics: 5 slow in a row, or 1 refused, restarts."""

    def setUp(self) -> None:
        self.cfg = svc(slow_before_action=5, down_before_action=1, grace_s=300)
        self.st = wd.fresh_state()

    def test_four_slow_wait_fifth_restarts(self) -> None:
        for i in range(4):
            d = wd.decide(self.cfg, self.st, obs("slow", now=NOW + i * 120))
            self.assertEqual(kinds(d), [], d.verdict)
            self.assertIn("waiting", d.verdict)
        d = wd.decide(self.cfg, self.st, obs("slow", now=NOW + 480))
        self.assertEqual(kinds(d), ["kickstart"], d.verdict)
        self.assertEqual(self.st["consecutive_slow"], 0)

    def test_refused_restarts_immediately(self) -> None:
        d = wd.decide(self.cfg, self.st, obs("down", "connection refused"))
        self.assertEqual(kinds(d), ["kickstart"])
        self.assertTrue(any("DOWN" in a for a in d.alerts))

    def test_ok_resets_the_slow_run(self) -> None:
        for i in range(4):
            wd.decide(self.cfg, self.st, obs("slow", now=NOW + i))
        wd.decide(self.cfg, self.st, obs("ok", now=NOW + 5))
        self.assertEqual(self.st["consecutive_slow"], 0)
        d = wd.decide(self.cfg, self.st, obs("slow", now=NOW + 6))
        self.assertEqual(kinds(d), [])

    def test_slow_does_not_count_toward_down(self) -> None:
        cfg = svc(slow_before_action=3, down_before_action=2)
        st = wd.fresh_state()
        wd.decide(cfg, st, obs("slow"))
        d = wd.decide(cfg, st, obs("down", now=NOW + 1))
        self.assertEqual(
            kinds(d), [], "1 slow + 1 down must not reach either threshold"
        )


class GraceTests(unittest.TestCase):
    def test_young_instance_is_not_restarted(self) -> None:
        cfg, st = svc(down_before_action=1), wd.fresh_state()
        d = wd.decide(cfg, st, obs("down", age=120))
        self.assertEqual(kinds(d), [])
        self.assertIn("WAIT", d.verdict)
        d = wd.decide(cfg, st, obs("down", age=901, now=NOW + 800))
        self.assertEqual(kinds(d), ["kickstart"])

    def test_grace_counts_from_our_last_action_when_launchd_has_no_pid(self) -> None:
        cfg, st = svc(down_before_action=1), wd.fresh_state()
        st["last_action_at"] = NOW - 60
        d = wd.decide(cfg, st, obs("down", age=None, lpid=None, port_holders=[]))
        self.assertEqual(kinds(d), [])
        d = wd.decide(
            cfg, st, obs("down", age=None, lpid=None, port_holders=[], now=NOW + 900)
        )
        self.assertEqual(kinds(d), ["kickstart"])

    def test_orphan_is_killed_even_in_grace_and_under_stress(self) -> None:
        cfg, st = svc(), wd.fresh_state()
        orphan = wd.Proc(555, 1, 30, "litellm --port 4000")
        d = wd.decide(cfg, st, obs("down", age=10, stress=STRESSED, orphans=[orphan]))
        self.assertEqual([(a.kind, a.pid) for a in d.actions], [("kill", 555)])
        self.assertIn("ORPHAN", d.actions[0].alert)


class StressTests(unittest.TestCase):
    def test_restart_is_deferred_under_stress_then_happens(self) -> None:
        cfg, st = svc(down_before_action=1), wd.fresh_state()
        d = wd.decide(cfg, st, obs("down", stress=STRESSED))
        self.assertEqual(kinds(d), [])
        self.assertIn("DEFER", d.verdict)
        self.assertEqual(len(d.alerts), 1, "one DOWN alert, saying it is deferred")
        self.assertIn("deferred", d.alerts[0])
        d = wd.decide(cfg, st, obs("down", stress=STRESSED, now=NOW + 60))
        self.assertEqual(
            (kinds(d), d.alerts), ([], []), "no repeat alert while deferred"
        )
        d = wd.decide(cfg, st, obs("down", now=NOW + 120))
        self.assertEqual(kinds(d), ["kickstart"])

    def test_ignore_stress_acts_under_stress(self) -> None:
        cfg, st = svc(down_before_action=1, ignore_stress=True), wd.fresh_state()
        d = wd.decide(cfg, st, obs("down", stress=STRESSED))
        self.assertEqual(kinds(d), ["kickstart"])
        self.assertNotIn("DEFER", d.verdict)

    def test_strays_are_killed_under_stress(self) -> None:
        cfg, st = svc(), wd.fresh_state()
        stray = wd.Proc(777, 1, 99, "litellm")
        d = wd.decide(cfg, st, obs("ok", stress=STRESSED, strays=[stray]))
        self.assertEqual([(a.kind, a.pid) for a in d.actions], [("kill", 777)])

    def test_assess_stress_thresholds(self) -> None:
        g = wd.GlobalCfg(load_per_cpu=3, swap_percent=70, memory_pressure_level=0)
        self.assertFalse(wd.assess_stress(g, 2.9, 69, 4)["stressed"])
        self.assertTrue(wd.assess_stress(g, 3.1, 0, 1)["stressed"])
        self.assertTrue(wd.assess_stress(g, 0.1, 71, 1)["stressed"])
        g.swap_percent = 0
        self.assertFalse(wd.assess_stress(g, 0.1, 99, 1)["stressed"], "0 disables swap")
        g.memory_pressure_level = 2
        self.assertTrue(wd.assess_stress(g, 0.1, 0, 2)["stressed"])


class BudgetTests(unittest.TestCase):
    def setUp(self) -> None:
        self.cfg = svc(down_before_action=1, grace_s=60)
        self.st = wd.fresh_state()
        self.t = NOW

    def step(self, status: str, dt: float = 120) -> wd.Decision:
        self.t += dt
        return wd.decide(self.cfg, self.st, obs(status, now=self.t))

    def test_budget_exhausts_and_alerts_once(self) -> None:
        restarts = sum(kinds(self.step("down")) == ["kickstart"] for _ in range(3))
        self.assertEqual(restarts, 3)
        d = self.step("down")
        self.assertEqual(kinds(d), [])
        self.assertIn("BUDGET EXHAUSTED", d.verdict)
        self.assertEqual(sum("BUDGET EXHAUSTED" in a for a in d.alerts), 1)
        d = self.step("down")
        self.assertEqual(d.alerts, [], "exhaustion is not re-alerted every run")
        d = self.step("down", dt=21600)
        self.assertEqual(sum("BUDGET EXHAUSTED" in a for a in d.alerts), 1, "renotify")

    def test_one_clean_run_does_not_reset_the_budget(self) -> None:
        for _ in range(3):
            self.step("down")
        self.step("ok")
        d = self.step("down")
        self.assertEqual(kinds(d), [], "one healthy probe must not give restarts back")
        self.assertIn("BUDGET EXHAUSTED", d.verdict)

    def test_budget_resets_after_a_long_healthy_stretch(self) -> None:
        for _ in range(3):
            self.step("down")
        self.step("ok")
        self.step("ok", dt=6 * 3600)
        self.assertEqual(self.st["restarts"], [])
        d = self.step("down")
        self.assertEqual(kinds(d), ["kickstart"])

    def test_a_slow_probe_breaks_the_healthy_stretch(self) -> None:
        for _ in range(3):
            self.step("down")
        self.step("ok")
        self.step("slow", dt=3 * 3600)
        self.step("ok", dt=60)
        self.step("ok", dt=3 * 3600)
        self.assertEqual(
            len(self.st["restarts"]), 3, "the stretch restarted at the slow probe"
        )


class VerificationTests(unittest.TestCase):
    def test_restart_is_pending_until_the_probe_passes(self) -> None:
        cfg, st = svc(down_before_action=1, grace_s=300), wd.fresh_state()
        d = wd.decide(cfg, st, obs("down"))
        self.assertEqual(kinds(d), ["kickstart"])
        self.assertIsNotNone(st["pending"])
        d = wd.decide(cfg, st, obs("ok", now=NOW + 120))
        self.assertIsNone(st["pending"])
        self.assertTrue(any("RECOVERED" in a for a in d.alerts))
        self.assertTrue(any("verified" in n for n in d.notes))

    def test_still_failing_after_grace_is_unverified_once(self) -> None:
        cfg, st = (
            svc(down_before_action=1, grace_s=300, max_restarts=1),
            wd.fresh_state(),
        )
        wd.decide(cfg, st, obs("down"))
        d = wd.decide(cfg, st, obs("down", now=NOW + 120, age=100))
        self.assertFalse(any("UNVERIFIED" in a for a in d.alerts), "still within grace")
        d = wd.decide(cfg, st, obs("down", now=NOW + 301, age=301))
        self.assertEqual(sum("UNVERIFIED" in a for a in d.alerts), 1)
        d = wd.decide(cfg, st, obs("down", now=NOW + 420, age=420))
        self.assertFalse(any("UNVERIFIED" in a for a in d.alerts))

    def test_kickstart_exit_zero_is_not_success(self) -> None:
        """A restart counts only when the probe passes, not when launchctl says 0."""
        cfg, st = svc(down_before_action=1, grace_s=60), wd.fresh_state()
        wd.decide(cfg, st, obs("down"))
        self.assertEqual(st["health"], "down")
        self.assertIsNotNone(st["pending"])


class StallTests(unittest.TestCase):
    def test_stall_signature_alone_never_restarts(self) -> None:
        cfg, st = svc(down_before_action=1), wd.fresh_state()
        hits = ["Prisma DB reconnect failed (5 consecutive)"]
        d = wd.decide(cfg, st, obs("ok", stall_hits=hits))
        self.assertEqual(kinds(d), [])
        self.assertTrue(any("ignored" in n for n in d.notes))

    def test_stall_with_a_slow_probe_counts_as_down(self) -> None:
        cfg, st = svc(slow_before_action=3, down_before_action=1), wd.fresh_state()
        hits = ["Prisma DB reconnect failed (3 consecutive)"]
        d = wd.decide(cfg, st, obs("slow", stall_hits=hits))
        self.assertEqual(kinds(d), ["kickstart"])

    def test_stall_matches_respects_min_count(self) -> None:
        text = (
            "x Prisma DB reconnect failed (1 consecutive)\n"
            "y Prisma DB reconnect failed (2 consecutive)\n"
            "z Prisma DB reconnect failed (12 consecutive)\n"
        )
        pat = r"Prisma DB reconnect failed \((?P<count>\d+) consecutive\)"
        self.assertEqual(len(wd.stall_matches(text, pat, 3)), 1)


class ProbeBrokenAndAlertOnlyTests(unittest.TestCase):
    def test_unexpected_4xx_never_restarts_and_alerts_once(self) -> None:
        cfg, st = svc(down_before_action=1), wd.fresh_state()
        d = wd.decide(cfg, st, obs("bad", "HTTP 400: Invalid model name"))
        self.assertEqual(kinds(d), [])
        self.assertEqual(sum("PROBE BROKEN" in a for a in d.alerts), 1)
        d = wd.decide(cfg, st, obs("bad", "HTTP 400", now=NOW + 60))
        self.assertEqual(d.alerts, [])

    def test_alert_only_service(self) -> None:
        cfg, st = svc(action="alert", down_before_action=1), wd.fresh_state()
        d = wd.decide(cfg, st, obs("down"))
        self.assertEqual(kinds(d), [])
        self.assertEqual(len(d.alerts), 1)
        d = wd.decide(cfg, st, obs("down", now=NOW + 60))
        self.assertEqual(d.alerts, [], "alert on change only")
        d = wd.decide(cfg, st, obs("ok", now=NOW + 120))
        self.assertTrue(any("RECOVERED" in a for a in d.alerts))

    def test_first_healthy_run_is_silent(self) -> None:
        d = wd.decide(svc(), wd.fresh_state(), obs("ok"))
        self.assertEqual((d.actions, d.alerts), ([], []))

    def test_skip_does_not_count(self) -> None:
        cfg, st = svc(down_before_action=1), wd.fresh_state()
        d = wd.decide(cfg, st, obs("skip", "internet unreachable"))
        self.assertEqual((kinds(d), st["consecutive_down"]), ([], 0))


class StrayDetectionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.cfg = svc(stray_match=r"litellm --config \S+ .*--port 4000\b")
        cmd = (
            "python /h/.local/bin/litellm --config /h/.litellm/config.yaml --port 4000"
        )
        self.procs = {
            1: wd.Proc(1, 0, 9e5, "/sbin/launchd"),
            100: wd.Proc(
                100, 1, 600, f"python logpipe.py --out x -- {cmd}"
            ),  # launchd's
            101: wd.Proc(101, 100, 590, cmd),  # its child
            200: wd.Proc(200, 1, 7000, cmd),  # stray
            300: wd.Proc(300, 1, 50, f"python logpipe.py -- {cmd}"),  # another job's
            400: wd.Proc(400, 77, 50, cmd),  # parent alive: not a stray
            500: wd.Proc(500, 1, 50, "unrelated"),
        }
        self.jobs = {"com.test.svc": 100, "com.other": 300}

    def test_only_unsupervised_ppid1_matches_are_strays(self) -> None:
        strays, jobs, orphans, unknown = wd.classify_processes(
            self.cfg, self.procs, self.jobs, [101], self_pid=999
        )
        self.assertEqual([p.pid for p in strays], [200])
        self.assertEqual([p.pid for p in jobs], [300])
        self.assertEqual((orphans, unknown), ([], []))

    def test_stray_holding_the_port_is_an_orphan(self) -> None:
        strays, _, orphans, _ = wd.classify_processes(
            self.cfg, self.procs, self.jobs, [200], self_pid=999
        )
        self.assertEqual([p.pid for p in orphans], [200])
        self.assertEqual(strays, [], "killed once, as the ORPHAN")

    def test_nothing_is_a_stray_without_a_launchd_instance(self) -> None:
        strays, _, orphans, _ = wd.classify_processes(
            self.cfg, self.procs, {"com.test.svc": None}, [200], self_pid=999
        )
        self.assertEqual((strays, orphans), ([], []))

    def test_another_jobs_listener_is_not_killed(self) -> None:
        _, _, orphans, unknown = wd.classify_processes(
            self.cfg, self.procs, self.jobs, [300, 4242], self_pid=999
        )
        self.assertEqual(orphans, [])
        self.assertEqual(unknown, [300, 4242])

    def test_unloaded_job_is_not_kickstarted(self) -> None:
        cfg, st = svc(down_before_action=1), wd.fresh_state()
        o = obs("down", loaded=False, lpid=None, age=None, port_holders=[])
        d = wd.decide(cfg, st, o)
        self.assertEqual(kinds(d), [])
        self.assertEqual(
            st["restarts"], [], "no budget spent on a job that is not loaded"
        )
        self.assertTrue(any("NOT LOADED" in a for a in d.alerts))

    def test_unsupervised_is_alerted_once_and_not_restarted(self) -> None:
        cfg, st = svc(down_before_action=1), wd.fresh_state()
        o = obs("down", lpid=None, age=None, port_holders=[200])
        d = wd.decide(cfg, st, o)
        self.assertEqual(kinds(d), [])
        self.assertEqual(sum("UNSUPERVISED" in a for a in d.alerts), 1)
        d = wd.decide(
            cfg, st, obs("down", lpid=None, age=None, port_holders=[200], now=NOW + 60)
        )
        self.assertFalse(any("UNSUPERVISED" in a for a in d.alerts))


class RestartRequestTests(unittest.TestCase):
    def setUp(self) -> None:
        self.cfg = svc(
            action="alert",
            request_file="/x/req.json",
            request_cooldown_s=600,
            request_command=["true"],
        )
        self.st = wd.fresh_state()

    def test_fresh_request_restarts(self) -> None:
        d = wd.decide(
            self.cfg, self.st, obs(None, request={"requested_at": NOW, "reason": "r"})
        )
        self.assertEqual(kinds(d), ["request_restart"])
        self.assertIsNone(self.st["pending"], "a graceful restart is not verifiable")
        self.assertEqual(self.st["request_last_at"], NOW)

    def test_nonzero_exit_of_the_detached_restart_is_alerted(self) -> None:
        self.st["detached"] = {"what": "requested restart", "exit_file": "/x"}
        d = wd.decide(self.cfg, self.st, obs(None, detached_rc=1))
        self.assertEqual(d.alerts, ["svc requested restart exited 1"])
        self.assertIsNone(self.st["detached"])

    def test_cooldown_drops_the_request(self) -> None:
        self.st["request_last_at"] = NOW - 100
        d = wd.decide(
            self.cfg, self.st, obs(None, request={"requested_at": NOW, "reason": "r"})
        )
        self.assertEqual(kinds(d), ["drop_request"])

    def test_shared_cooldown_file_is_respected(self) -> None:
        o = obs(
            None, request={"requested_at": NOW, "reason": "r"}, cooldown_at=NOW - 30
        )
        d = wd.decide(self.cfg, self.st, o)
        self.assertEqual(kinds(d), ["drop_request"])

    def test_stress_defers_and_keeps_the_request(self) -> None:
        o = obs(None, stress=STRESSED, request={"requested_at": NOW, "reason": "r"})
        d = wd.decide(self.cfg, self.st, o)
        self.assertEqual(kinds(d), [])

    def test_stale_request_is_dropped(self) -> None:
        d = wd.decide(self.cfg, self.st, obs(None, request_problem="stale"))
        self.assertEqual(kinds(d), ["drop_request"])


class FakeSystem(wd.System):
    def __init__(self, alert_rc=0, dies_on_term=True) -> None:
        self.t = NOW
        self.signals: list[tuple[int, int]] = []
        self.runs: list[list[str]] = []
        self.alert_rc = alert_rc
        self.dies_on_term = dies_on_term
        self.dead: set[int] = set()

    def now(self) -> float:
        return self.t

    def sleep(self, s: float) -> None:
        self.t += s

    def kill(self, pid: int, sig: int) -> bool:
        self.signals.append((pid, sig))
        if sig == signal.SIGKILL or self.dies_on_term:
            self.dead.add(pid)
        return True

    def alive(self, pid: int) -> bool:
        return pid not in self.dead

    def run(self, cmd, timeout, env=None):
        self.runs.append(cmd)
        return self.alert_rc, ""

    def kickstart(self, label):
        self.runs.append(["kickstart", label])
        return 0, ""


class RunnerTests(unittest.TestCase):
    def runner(self, system, tmp) -> wd.Runner:
        g = wd.GlobalCfg(alert_command=["ping"])
        return wd.Runner(
            g, system, Path(tmp) / "state", Path(tmp) / "logs", dry_run=False
        )

    def test_kill_escalates_to_sigkill_when_sigterm_is_ignored(self) -> None:
        fs = FakeSystem(dies_on_term=False)
        with tempfile.TemporaryDirectory() as tmp:
            result = self.runner(fs, tmp).kill(42, wait_s=10)
        self.assertEqual(fs.signals, [(42, signal.SIGTERM), (42, signal.SIGKILL)])
        self.assertIn("SIGKILL", result)

    def test_kill_stops_at_sigterm_when_it_works(self) -> None:
        fs = FakeSystem()
        with tempfile.TemporaryDirectory() as tmp:
            self.runner(fs, tmp).kill(42, wait_s=10)
        self.assertEqual(fs.signals, [(42, signal.SIGTERM)])

    def test_undelivered_alert_is_logged_not_raised(self) -> None:
        fs = FakeSystem(alert_rc=None)  # hermes-ping timed out
        with (
            tempfile.TemporaryDirectory() as tmp,
            self.assertLogs("watchdogd", "WARNING") as cm,
        ):
            self.runner(fs, tmp).alert("litellm DOWN")
        self.assertIn("ALERT NOT DELIVERED (timed out", cm.output[0])
        self.assertEqual(fs.runs, [["ping", "watchdogd: litellm DOWN"]])

    def test_stray_kill_is_reported_with_its_result(self) -> None:
        fs = FakeSystem()
        alerts: list[str] = []
        with tempfile.TemporaryDirectory() as tmp:
            r = self.runner(fs, tmp)
            r.alert_fn = alerts.append
            a = wd.Action("kill", 9, "stray", alert="svc STRAY killed pid 9")
            r.execute(svc(), wd.fresh_state(), [a])
        self.assertEqual(alerts, ["svc STRAY killed pid 9 (exited on SIGTERM)"])

    def test_state_round_trips_and_dry_run_writes_nothing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            r = self.runner(FakeSystem(), tmp)
            st = wd.fresh_state()
            st["restarts"] = [1.0]
            r.save_state(svc(), st)
            self.assertEqual(r.load_state(svc())["restarts"], [1.0])
            dry = wd.Runner(
                wd.GlobalCfg(), FakeSystem(), Path(tmp) / "d", Path(tmp), True
            )
            dry.save_state(svc(), st)
            self.assertFalse((Path(tmp) / "d").exists())


class ProbeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        class H(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path == "/sleep":
                    time.sleep(2)
                code = {"/ok": 200, "/404": 404, "/500": 500, "/sleep": 200}.get(
                    self.path, 400
                )
                body = b'{"content": "OK"}' if code == 200 else b"nope"
                self.send_response(code)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *a):
                pass

        cls.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        cls.port = cls.server.server_address[1]
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()

    def probe(self, path, **kw) -> wd.ProbeResult:
        p = wd.ProbeCfg(
            kind="http", url=f"http://127.0.0.1:{self.port}{path}", timeout_s=1, **kw
        )
        return wd.probe_http(p, None)

    def test_http_classification(self) -> None:
        self.assertEqual(self.probe("/ok", expect_body='"OK"').status, "ok")
        self.assertEqual(self.probe("/ok", expect_body="nothere").status, "down")
        self.assertEqual(self.probe("/404", ok_status=["404"]).status, "ok")
        self.assertEqual(self.probe("/404", ok_status=["200-499"]).status, "ok")
        self.assertEqual(self.probe("/400").status, "bad")
        self.assertEqual(self.probe("/500").status, "down")
        self.assertEqual(self.probe("/sleep").status, "slow")

    def test_refused_is_down(self) -> None:
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()
        p = wd.ProbeCfg(kind="http", url=f"http://127.0.0.1:{port}/", timeout_s=1)
        r = wd.probe_http(p, None)
        self.assertEqual((r.status, r.detail), ("down", "connection refused"))

    def test_unix_loop_tick_probe(self) -> None:
        with tempfile.TemporaryDirectory(dir="/tmp") as tmp:
            path = f"{tmp}/t.sock"
            srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            srv.bind(path)
            srv.listen(1)

            def answer():
                c, _ = srv.accept()
                c.sendall(b"1")
                c.close()

            threading.Thread(target=answer, daemon=True).start()
            p = wd.ProbeCfg(kind="unix", path=path, expect="1", timeout_s=1)
            self.assertEqual(wd.probe_socket(socket.AF_UNIX, path, p).status, "ok")
            srv.close()
            self.assertEqual(
                wd.probe_socket(socket.AF_UNIX, f"{tmp}/none", p).status, "down"
            )


class ConfigTests(unittest.TestCase):
    def test_parse_service_sections(self) -> None:
        cfg = wd.parse_service(
            {
                "interval_s": 120,
                "launchd": {"label": "com.x", "port": 1},
                "probe": {"kind": "tcp"},
                "policy": {"action": "command", "command": ["true"], "timeout_s": 5},
                "stall": {"log": "/l", "pattern": "x", "min_count": 3},
                "strays": {"match": "y", "term_wait_s": 2},
                "restart_request": {"file": "/r", "command": ["c"]},
            },
            "x",
        )
        self.assertEqual(
            (
                cfg.action_command,
                cfg.action_timeout_s,
                cfg.stall_min_count,
                cfg.request_file,
            ),
            (["true"], 5, 3, "/r"),
        )

    def test_unknown_keys_are_errors(self) -> None:
        with self.assertRaises(ValueError):
            wd.parse_service({"policy": {"slow_before_restart": 3}}, "x")
        with self.assertRaises(ValueError):
            wd.parse_service({"probe": {"kind": "http", "urll": "x"}}, "x")

    def test_every_role_template_renders_to_valid_config(self) -> None:
        """Substitute the Jinja variables crudely and parse every template."""
        tdir = REPO / "roles" / "watchdogd" / "templates"
        for path in sorted((tdir / "watchdogd.d").glob("*.toml.j2")):
            # Templates may hold {% if %}/{% else %}/{% endif %} blocks (funnel.toml.j2 renders a heal
            # only on the Hermes host); parse every branch, not the tags themselves.
            for branch_taken in self._jinja_if_branches(path.read_text()):
                text = re.sub(
                    r"\{\{\s*(\w+)[^}]*\}\}",
                    lambda m: (
                        "4000"
                        if m.group(1).endswith("_port")
                        else (
                            "com.test.svc"
                            if m.group(1).endswith("_label")
                            else "/tmp/x"
                        )
                    ),
                    branch_taken,
                )
                name = path.name.removesuffix(".toml.j2")
                with self.subTest(name):
                    cfg = wd.parse_service(tomllib.loads(text), name)
                    self.assertEqual(cfg.name, name)
                    if cfg.probe.body:
                        json.loads(cfg.probe.body)

    @staticmethod
    def _jinja_if_branches(text: str) -> list[str]:
        """Render a template's single-level {% if %}...{% else %}...{% endif %} blocks, once per branch."""
        if "{%" not in text:
            return [text]
        renders = []
        for take_if in (True, False):
            out, active, in_block = [], True, False
            for line in text.splitlines(keepends=True):
                tag = re.match(r"\s*\{%-?\s*(if|else|endif)\b", line)
                if tag is None:
                    if active:
                        out.append(line)
                    continue
                if tag.group(1) == "if":
                    in_block, active = True, take_if
                elif tag.group(1) == "else":
                    active = not take_if
                else:
                    in_block, active = False, True
            if in_block:
                raise AssertionError("unterminated {% if %} in a watchdogd template")
            renders.append("".join(out))
        return renders

    def test_basic_memory_entry_keeps_the_old_watchdog_semantics(self) -> None:
        text = (
            REPO / "roles/watchdogd/templates/watchdogd.d/basic-memory-mcp.toml.j2"
        ).read_text()
        text = re.sub(r"\{\{[^}]*\}\}", "4000", text)
        cfg = wd.parse_service(tomllib.loads(text), "basic-memory-mcp")
        self.assertEqual(
            (
                cfg.interval_s,
                cfg.probe.timeout_s,
                cfg.slow_before_action,
                cfg.down_before_action,
            ),
            (120, 30, 5, 1),
        )
        self.assertIn("/mcp", cfg.notify["recovered"])

    def test_parse_etime(self) -> None:
        self.assertEqual(wd.parse_etime("05:03"), 303)
        self.assertEqual(wd.parse_etime("01:00:01"), 3601)
        self.assertEqual(wd.parse_etime("2-00:00:10"), 172810)


class SanitizerTests(unittest.TestCase):
    def test_ansi_sequences_stripped(self) -> None:
        cases = [
            ("\x1b7ok", "ok"),
            ("\x1b !bok", "ok"),
            ("\x1b[123", ""),
            ("\x9b123", ""),
            ("\x1b[31 \x1b]0;title\x07ok", "ok"),
            ("\x1b/def", "/def"),
            ("\x1b]0;line1\nline2\x07ok", "ok"),
            ("\x1b]0;line1\nline2\x1b\\ok", "ok"),
            ("\x1bPline1\nline2\x1b\\ok", "ok"),
            ("\x1bXline1\nline2\x1b\\ok", "ok"),
            ("\x1b^line1\nline2\x1b\\ok", "ok"),
            ("\x1b_line1\nline2\x1b\\ok", "ok"),
            ("\x90line1\nline2\x9cok", "ok"),
            ("\x9dline1\nline2\x9cok", "ok"),
            ("\x98line1\nline2\x9cok", "ok"),
            ("\x9eline1\nline2\x9cok", "ok"),
            ("\x9fline1\nline2\x9cok", "ok"),
            ("\x1bPline1\nline2", ""),
        ]
        for raw, expected in cases:
            with self.subTest(raw=raw):
                self.assertEqual(wd._sanitize_text(raw, limit=-1), expected)

    def test_url_scrubbing_and_preservations(self) -> None:
        scheme = "https://"
        sec1 = "SEC" + "1"
        sec2 = "SEC" + "2"
        cred_a = "alice" + ":" + "s3cr3t"
        cred_b = "bob" + ":" + "p4ss"
        cases = [
            (
                scheme + cred_a + "@example.com/path",
                scheme + "***@example.com/path",
            ),
            (
                scheme + cred_a + "@example.com/a," + scheme + cred_b + "@a.test/b",
                scheme + "***@example.com/a," + scheme + "***@a.test/b",
            ),
            (
                scheme + cred_a + "@example.com/a;" + scheme + cred_b + "@a.test/b",
                scheme + "***@example.com/a;" + scheme + "***@a.test/b",
            ),
            (
                scheme + cred_a + "@example.com;ok",
                scheme + "***@example.com;ok",
            ),
            (
                scheme + "alice" + ":" + "p" + "@s/w" + "@example.test/x",
                scheme + "***@example.test/x",
            ),
            (
                scheme + "alice" + ":" + "p" + "@s.com/w" + "@example.test/x",
                scheme + "***@example.test/x",
            ),
            (
                scheme + "alice" + "/" + sec1 + "@example.test/x",
                scheme + "***@example.test/x",
            ),
            (
                scheme + "alice" + ":" + "1.2" + "/@example.com/x",
                scheme + "***@example.com/x",
            ),
            (
                scheme + "alice" + ":" + "08080" + "/@example.com/x",
                scheme + "***@example.com/x",
            ),
            (
                scheme + "alice" + ":" + "080" + "/@example.test/x",
                scheme + "***@example.test/x",
            ),
            (
                scheme + "alice" + ":" + "////@example.com/x",
                scheme + "***@example.com/x",
            ),
            (
                scheme + "alice" + ":" + "pw" + "/@example.com/x",
                scheme + "***@example.com/x",
            ),
            (
                scheme + ":///@example.com/x",
                scheme + "***@example.com/x",
            ),
            (
                scheme + cred_a + "@example.com/@bob/repo",
                scheme + "***@example.com/@bob/repo",
            ),
            (
                scheme
                + "example.com/r?next="
                + scheme
                + cred_a
                + "@a.test/x?access%5Ftoken=sec&token=top&ok=1",
                scheme
                + "example.com/r?next="
                + scheme
                + "***@a.test/x?access%5Ftoken=***&token=***&ok=1",
            ),
            (
                scheme
                + "example.com/r?access_token="
                + scheme
                + cred_a
                + "@a.test/x&ok=1",
                scheme + "example.com/r?access_token=***&ok=1",
            ),
            (
                scheme
                + "example.com/r?next=https%3A%2F%2Fu%3A"
                + sec1
                + "%40example.test%2Fp",
                scheme + "example.com/r?next=https://***@example.test/p",
            ),
            (
                scheme
                + "example.com/r?next=https%253A%252F%252Fu%253A"
                + sec1
                + "%2540example.test%252Fp",
                scheme + "example.com/r?next=https://***@example.test/p",
            ),
            (
                scheme
                + "example.com/r?next=https%3A%2F%2Fu%3A"
                + sec1
                + "%40example.test%2Fp%3Faccess_token%3D"
                + sec2
                + "%23id_token%3D"
                + sec2,
                scheme
                + "example.com/r?next=https://***@example.test/p"
                + "%3Faccess_token%3D***%23id_token%3D***",
            ),
            (
                scheme + "example.com/r?next=foo%23id_token%3D" + sec1,
                scheme + "example.com/r?next=foo%23id_token%3D***",
            ),
            (
                scheme + "example.com/r?next=https%3A%2F%2Fexample.com%2Fp",
                scheme + "example.com/r?next=https%3A%2F%2Fexample.com%2Fp",
            ),
            (
                scheme + "example.com/r?a=1;access_token=sec&b=2",
                scheme + "example.com/r?a=1;access_token=***&b=2",
            ),
            (
                scheme + "example.com/r?access%255Ftoken=sec",
                scheme + "example.com/r?access%255Ftoken=***",
            ),
            (
                scheme + "example.com/r?page=2&sort=asc",
                scheme + "example.com/r?page=2&sort=asc",
            ),
            (
                scheme + "example.com/cb#id_token=" + sec1,
                scheme + "example.com/cb#id_token=***",
            ),
            (
                scheme + "example.com/cb#access_token=" + sec1 + "&state=ok",
                scheme + "example.com/cb#access_token=***&state=ok",
            ),
            (
                scheme + "example.com/cb#/done?id_token=" + sec1 + "&ok=1",
                scheme + "example.com/cb#/done?id_token=***&ok=1",
            ),
            (
                scheme
                + "example.com/cb#access_token="
                + scheme
                + cred_a
                + "@example.test/x&ok=1",
                scheme + "example.com/cb#access_token=***&ok=1",
            ),
            (
                scheme + "example.com/doc#section-2",
                scheme + "example.com/doc#section-2",
            ),
            (
                "#id_token=" + sec1,
                "#id_token=***",
            ),
            (
                "see " + scheme + "example.com/ok (#id_token=" + sec1 + ")",
                "see " + scheme + "example.com/ok (#id_token=***)",
            ),
            (
                "#section-2",
                "#section-2",
            ),
            (
                "http://[::1]:8080/@alice/repo",
                "http://[::1]:8080/@alice/repo",
            ),
            (
                scheme + "intranet:8080/@alice/repo",
                scheme + "intranet:8080/@alice/repo",
            ),
            (
                scheme + "example.test/@alice/repo",
                scheme + "example.test/@alice/repo",
            ),
            (
                "@alice/repo",
                "@alice/repo",
            ),
            (
                "file:///opt/data/@alice/repo",
                "file:///opt/data/@alice/repo",
            ),
        ]
        for raw, expected in cases:
            with self.subTest(raw=raw):
                self.assertEqual(wd._sanitize_text(raw, limit=-1), expected)

    def test_auth_header_redaction(self) -> None:
        hdr = "Authorization"
        phdr = "Proxy-" + hdr
        tok_single = "single" + "_secret"
        tok_short = "a" + "bc"
        tok_bearer = "bearer_" + "secret_123456"
        tok_custom = "csecret" + "123"
        cases = [
            (f"{hdr}: {tok_single}", f"{hdr}: ***"),
            (f"{hdr}: {tok_short}", f"{hdr}: ***"),
            (f"{hdr}: {tok_short} failed", f"{hdr}: ***"),
            (f"{hdr}: Bearer {tok_bearer}", f"{hdr}: Bearer ***"),
            (f"{hdr}: CustomScheme {tok_custom}", f"{hdr}: ***"),
            (f"{phdr}: Bearer {tok_bearer}", f"{phdr}: Bearer ***"),
            (f"{phdr}: CustomScheme {tok_custom}", f"{phdr}: ***"),
            (f'{{"{hdr}": "Bearer {tok_bearer}"}}', f'{{"{hdr}": "Bearer ***"}}'),
            (
                f"{hdr}: Bearer {tok_bearer}\nX-Ok: 1",
                f"{hdr}: Bearer ***\nX-Ok: 1",
            ),
        ]
        for raw, expected in cases:
            with self.subTest(raw=raw):
                got = wd._sanitize_text(raw, limit=-1, multiline=("\n" in raw))
                self.assertEqual(got, expected)

    def test_url_boundary_cutback_and_control_chars(self) -> None:
        prefix = "ok "
        scheme = "https://"
        long_url = scheme + "alice" + ":" + "sec" + "@example.com/" + ("x" * 70_000)
        got = wd._sanitize_text(prefix + long_url, limit=-1)
        self.assertEqual(got, prefix)
        self.assertNotIn("sec", got)
        self.assertEqual(wd._sanitize_text("a\u200bb\u202ec\u2028d\x00e", limit=-1), "abcde")
        self.assertEqual(len(wd._sanitize_text("a" * 66_000, limit=-1)), 65_536)

    def test_sanitizer_linear_time_benchmarks(self) -> None:
        scheme = "https://"
        benches = [
            ("50k_a", "a" * 50_000),
            ("66k_a", "a" * 66_000),
            ("50k_esc_spaces", "\x1b" + " " * 50_000),
            ("url_30k_slash_at_10k_a", scheme + "/" * 30_000 + "@" + "a" * 10_000),
            ("5950_begin", "-----BEGIN " * 5950),
        ]
        for name, payload in benches:
            with self.subTest(name=name):
                t0 = time.perf_counter()
                wd._sanitize_text(payload, limit=-1)
                dt = time.perf_counter() - t0
                self.assertLess(dt, 0.1, f"{name} took {dt:.4f}s")


class RegexAndBoundsTests(unittest.TestCase):
    def test_unsafe_regex_rejected(self) -> None:
        bad_patterns = [
            "[unclosed",
            "(a+)+",
            "(a*)*",
            "(a|a)+",
            ".*.*a",
            "a+a+a+a+a+b",
            "a+a+",
            r"\w+\w+b",
            r"(a+)(a+)",
            r"a+a?a+b",
            r"a+b*a+b",
            r"[a-z]+[a-f]+b",
            r"(?i:a)+(?:A)+",
            r"(?:\S+)(?:\S+)",
            r"(a)\1",
            "a{2000}",
            "a" * 1025,
            "ok\x00bad",
        ]
        for pat in bad_patterns:
            with self.subTest(pat=pat[:20]):
                with self.assertRaises(ValueError):
                    wd._check_safe_regex(pat)
                with self.assertRaises(ValueError):
                    wd.parse_service({"policy": {"action": "alert"}, "stall": {"pattern": pat}}, "s")
                self.assertEqual(wd.stall_matches("aaa", pat, 1), [])
        good_patterns = [
            r"Prisma DB reconnect failed \((?P<count>\d+) consecutive\)",
            r"litellm --config \S+ .*--port 4000\b",
            r"\.local/bin/litellm --config \S*/\.litellm/config\.yaml .*--port 4000\b",
            r"(\S+)\s+(\S+)",
            r"\d+-\d+-\d+",
        ]
        for pat in good_patterns:
            with self.subTest(good_pat=pat[:30]):
                self.assertIsNotNone(wd._check_safe_regex(pat))

    def test_stall_matches_bounds_and_sanitizes(self) -> None:
        big = ("noise\n" * 1000) + "hit \x1b[31mcount=5\x1b[0m\n"
        hits = wd.stall_matches(big, r"count=(?P<count>\d+)", 3)
        self.assertEqual(hits, ["hit count=5"])
        self.assertEqual(
            wd.stall_matches("count=" + "9" * 30, r"count=(?P<count>\d+)", 1), []
        )

    def test_classify_processes_skips_unsafe_regex_and_low_pids(self) -> None:
        cfg = svc(stray_match="(a+)+")
        procs = {
            1: wd.Proc(1, 0, 1000, "launchd"),
            100: wd.Proc(100, 1, 500, "svc"),
            200: wd.Proc(200, 1, 500, "aaa"),
        }
        strays, _, orphans, _ = wd.classify_processes(
            cfg, procs, {"com.test.svc": 100}, [1, 0, -5], self_pid=999
        )
        self.assertEqual(strays, [])
        self.assertEqual(orphans, [])

    def test_json_and_toml_preparse_bounds(self) -> None:
        many_empty_lists = "[" + "[]," * 100_005 + "1]"
        with mock.patch.object(wd.json, "loads", wraps=wd.json.loads) as loads_spy:
            with self.assertRaises(ValueError):
                wd._loads_json_bounded(many_empty_lists, max_bytes=2_000_000)
            self.assertEqual(loads_spy.call_count, 0)
        with self.assertRaises(ValueError):
            wd._check_json_bounds(many_empty_lists, max_bytes=2_000_000)
        with self.assertRaises(ValueError):
            wd._check_toml_bounds("x = " + many_empty_lists, max_bytes=2_000_000)
        with self.assertRaises(ValueError):
            wd._loads_json_bounded('{"n": ' + "9" * 4301 + "}")
        with self.assertRaises(ValueError):
            wd._loads_toml_bounded("n = " + "9" * 4301)
        with self.assertRaises(ValueError):
            wd._loads_json_bounded("[" * 40 + "]" * 40)
        with self.assertRaises(ValueError):
            wd._loads_toml_bounded("a = " + "[" * 40 + "]" * 40)
        for const in ("NaN", "Infinity", "-Infinity"):
            with self.assertRaises(ValueError):
                wd._loads_json_bounded(f'{{"x": {const}}}')
        bad_json = [
            '{"a":1,"a":2}',
            r'{"a":1,"\u0061":2}',
            '{"x":1e309}',
            '{"x":-1e309}',
            r'{"s":"\ud800"}',
            r'{"\ud800":"v"}',
            r'["\udc00"]',
        ]
        for payload in bad_json:
            with self.subTest(payload=payload), self.assertRaises(ValueError):
                wd._loads_json_bounded(payload)
        self.assertEqual(wd._loads_json_bounded(r'{"ok":"\ud83d\ude00"}'), {"ok": "\U0001f600"})

    def test_strict_config_types_and_bounds(self) -> None:
        bad_services = [
            {"enabled": 1},
            {"interval_s": True},
            {"interval_s": 0},
            {"interval_s": float("inf")},
            {"interval_s": 10**400},
            {"launchd": {"label": "com.x", "port": 65536}},
            {"launchd": {"label": "com.x", "port": True}},
            {"launchd": {"label": "bad/label"}},
            {"launchd": "not-a-table"},
            {"probe": {"kind": "http", "url": "file:///etc/passwd"}},
            {
                "probe": {
                    "kind": "http",
                    "url": "https://" + "u" + ":" + "p" + "@example.com/",
                }
            },
            {"probe": {"kind": "http", "url": "http://example.com:08080/"}},
            {"probe": {"kind": "http", "url": "http://example.com/", "ok_status": ["99"]}},
            {"probe": {"kind": "tcp", "port": 0}},
            {"policy": {"action": "alert", "timeout_s": 0}},
            {"policy": {"action": "alert", "timeout_s": -1}},
            {"policy": {"action": "alert", "max_restarts": True}},
            {"name": "../escape", "policy": {"action": "alert"}},
        ]
        for data in bad_services:
            with self.subTest(data=repr(data)[:60]), self.assertRaises(ValueError):
                wd.parse_service(data, "s")
        with self.assertRaises(ValueError):
            wd.parse_global({"load_window_min": 2})
        with self.assertRaises(ValueError):
            wd.parse_global({"alert_timeout_s": 10**400})
        with self.assertRaises(ValueError):
            wd.parse_global({"log_backups": True})

    def test_observe_request_rejects_huge_and_non_finite_numbers(self) -> None:
        cfg = svc(action="alert", request_file="/req.json")
        for payload in (
            '{"requested_at": ' + str(10**400) + "}",
            '{"requested_at": NaN}',
            '{"requested_at": Infinity}',
            '{"requested_at": true}',
            "[]",
        ):
            class _S(FakeSystem):
                def __init__(self, text: str) -> None:
                    super().__init__()
                    self._text = text

                def read_text(self, path):
                    return self._text

            r = wd.Runner(
                wd.GlobalCfg(), _S(payload), Path("/s"), Path("/l"), dry_run=True
            )
            o = wd.Obs(now=NOW, stress=CALM)
            r._observe_request(cfg, o, NOW)
            self.assertIsNone(o.request)
            self.assertIn("unreadable", o.request_problem)


class HomeValidationTests(unittest.TestCase):
    def test_home_fallback_only_when_absent(self) -> None:
        with mock.patch.object(Path, "home", return_value=Path("/valid/home")):
            self.assertEqual(wd._resolve_home({}), Path("/valid/home"))

    def test_present_invalid_home_fails_closed(self) -> None:
        bad_values = [
            "",
            None,
            "   ",
            " /valid/home",
            "/valid/home ",
            "relative/home",
            "~",
            "~/sub",
            "/valid/../bad",
            "/valid/\x00bad",
            "/valid/\u200bbad",
            "/valid/\u2028bad",
            "/valid/\ud800bad",
        ]
        for val in bad_values:
            with self.subTest(val=repr(val)), self.assertRaises(ValueError):
                wd._resolve_home({"HOME": val})
        with mock.patch.dict(os.environ, {"HOME": ""}, clear=False):
            self.assertEqual(wd.main(["--check-config"]), 2)


class FileAndLockSafetyTests(unittest.TestCase):
    def test_dotdot_rejected_before_normpath(self) -> None:
        with self.assertRaises(ValueError):
            wd._validate_and_open_dir("/a/../b")
        with self.assertRaises(ValueError):
            wd._read_regular_file_bounded("/a/../b", 100)
        self.assertEqual(wd.main(["--check-config", "--config-dir", "/a/../b"]), 2)

    def test_symlinks_hardlinks_and_fifos_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "real.json"
            target.write_text("{}")
            sym = root / "sym.json"
            os.symlink(target, sym)
            hard = root / "hard.json"
            os.link(target, hard)
            fifo = root / "pipe"
            os.mkfifo(fifo)

            with self.assertRaises(OSError):
                wd._read_regular_file_bounded(sym, 1024)
            with self.assertRaises(OSError):
                wd._read_regular_file_bounded(hard, 1024, require_single_link=True)
            with self.assertRaises(OSError):
                wd._read_regular_file_bounded(fifo, 1024)

            state_dir = root / "state"
            state_dir.mkdir(mode=0o700)
            os.symlink(target, state_dir / "lock")
            with self.assertRaises(OSError):
                wd._acquire_lock(state_dir)
            (state_dir / "lock").unlink()
            os.link(target, state_dir / "lock")
            with self.assertRaises(OSError):
                wd._acquire_lock(state_dir)

    def test_atomic_write_modes_and_lock_exclusivity(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            state_dir = Path(tmp) / "state"
            target = state_dir / "svc.json"
            wd._atomic_write_bytes(target, b'{"ok": true}')
            self.assertEqual(stat.S_IMODE(state_dir.stat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o600)
            self.assertEqual(list(state_dir.glob("*.tmp")), [])

            fd1 = wd._acquire_lock(state_dir)
            self.assertIsNotNone(fd1)
            try:
                fd2 = wd._acquire_lock(state_dir)
                self.assertIsNone(fd2)
            finally:
                wd._safe_close_fd(fd1)

    def test_macos_root_owned_private_symlink(self) -> None:
        fake_lnk = os.stat_result((stat.S_IFLNK | 0o777, 1, 1, 1, 0, 0, 0, 0, 0, 0))
        fake_dir = os.stat_result((stat.S_IFDIR | 0o755, 2, 1, 2, 0, 0, 0, 0, 0, 0))
        fake_sticky = os.stat_result((stat.S_IFDIR | 0o1777, 2, 1, 2, 0, 0, 0, 0, 0, 0))
        fake_writable = os.stat_result((stat.S_IFDIR | 0o775, 2, 1, 2, 0, 0, 0, 0, 0, 0))
        fake_world_writable = os.stat_result((stat.S_IFDIR | 0o777, 2, 1, 2, 0, 0, 0, 0, 0, 0))
        fake_user_lnk = os.stat_result((stat.S_IFLNK | 0o777, 1, 1, 1, 501, 0, 0, 0, 0, 0))

        with (
            mock.patch.object(wd.sys, "platform", "darwin"),
            mock.patch.object(wd.os, "lstat", return_value=fake_lnk),
            mock.patch.object(wd.os, "readlink", return_value="private/var"),
            mock.patch.object(wd.os, "open", side_effect=[10, 11]),
            mock.patch.object(wd.os, "fstat", return_value=fake_dir),
            mock.patch.object(wd.os, "close") as close_mock,
        ):
            fd = wd._open_macos_private_target(9, "var")
            self.assertEqual(fd, 11)
            close_mock.assert_called_once_with(10)

        with (
            mock.patch.object(wd.sys, "platform", "darwin"),
            mock.patch.object(wd.os, "lstat", return_value=fake_lnk),
            mock.patch.object(wd.os, "readlink", return_value="private/tmp"),
            mock.patch.object(wd.os, "open", side_effect=[10, 11]),
            mock.patch.object(wd.os, "fstat", side_effect=[fake_dir, fake_sticky]),
            mock.patch.object(wd.os, "close") as close_mock,
        ):
            fd = wd._open_macos_private_target(9, "tmp")
            self.assertEqual(fd, 11)
            close_mock.assert_called_once_with(10)

        for bad_stats in (
            [fake_writable],
            [fake_dir, fake_world_writable],
        ):
            with (
                mock.patch.object(wd.sys, "platform", "darwin"),
                mock.patch.object(wd.os, "lstat", return_value=fake_lnk),
                mock.patch.object(wd.os, "readlink", return_value="private/var"),
                mock.patch.object(wd.os, "open", side_effect=[10, 11]),
                mock.patch.object(wd.os, "fstat", side_effect=bad_stats),
                mock.patch.object(wd.os, "close"),
                self.assertRaises(PermissionError),
            ):
                wd._open_macos_private_target(9, "var")

        with (
            mock.patch.object(wd.sys, "platform", "darwin"),
            mock.patch.object(wd.os, "lstat", return_value=fake_user_lnk),
            self.assertRaises(PermissionError),
        ):
            wd._open_macos_private_target(9, "var")

        with (
            mock.patch.object(wd.sys, "platform", "darwin"),
            mock.patch.object(wd.os, "lstat", return_value=fake_lnk),
            mock.patch.object(wd.os, "readlink", return_value="other/dir"),
            self.assertRaises(PermissionError),
        ):
            wd._open_macos_private_target(9, "var")

    def test_mkdir_fsyncs_parent_dir(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            child = Path(tmp) / "newdir"
            with mock.patch.object(wd.os, "fsync", wraps=wd.os.fsync) as fsync_spy:
                fd = wd._validate_and_open_dir(child, create=True, mode=0o700)
                wd._safe_close_fd(fd)
            self.assertEqual(fsync_spy.call_count, 1)
            with mock.patch.object(wd.os, "fsync", wraps=wd.os.fsync) as fsync_spy2:
                fd2 = wd._validate_and_open_dir(child, create=True, mode=0o700)
                wd._safe_close_fd(fd2)
            self.assertEqual(fsync_spy2.call_count, 0)
            child2 = Path(tmp) / "newdir2"
            with mock.patch.object(
                wd.os, "fsync", side_effect=OSError(wd.errno.EINVAL, "unsupported")
            ):
                fd3 = wd._validate_and_open_dir(child2, create=True, mode=0o700)
                wd._safe_close_fd(fd3)

    def test_dry_run_preserves_config_error_marker(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg = root / "cfg"
            cfg.mkdir()
            (cfg / "watchdogd.d").mkdir()
            state = root / "state"
            state.mkdir()
            marker = state / "config_error"
            marker.write_text("old error")
            logs = root / "logs"
            rc = wd.main(
                [
                    "--once",
                    "--dry-run",
                    "--config-dir",
                    str(cfg),
                    "--state-dir",
                    str(state),
                    "--log-dir",
                    str(logs),
                ]
            )
            self.assertEqual(rc, 0)
            self.assertTrue(marker.exists())


class SubprocessAndProbeSafetyTests(unittest.TestCase):
    def test_pid_guards_refuse_zero_one_and_negative(self) -> None:
        sys_obj = wd.System()
        for bad_pid in (0, 1, -1, -42, True):
            self.assertFalse(sys_obj.kill(bad_pid, signal.SIGTERM))
            self.assertFalse(sys_obj.alive(bad_pid))
        with tempfile.TemporaryDirectory() as tmp:
            r = wd.Runner(
                wd.GlobalCfg(), FakeSystem(), Path(tmp) / "s", Path(tmp) / "l", False
            )
            self.assertIn("refused", r.kill(1, 0))
            self.assertIn("refused", r.kill(-5, 0))

    def test_system_run_timeout_and_output_bound(self) -> None:
        sys_obj = wd.System()
        rc, out = sys_obj.run([sys.executable, "-c", "import time; time.sleep(5)"], 0.3)
        self.assertIsNone(rc)
        self.assertIsInstance(out, str)
        rc2, out2 = sys_obj.run(
            [sys.executable, "-c", "print('x' * 400000)"], 5.0
        )
        self.assertEqual(rc2, 0)
        self.assertLessEqual(len(out2), wd.MAX_CMD_OUTPUT_BYTES)
        with self.assertRaises(ValueError):
            sys_obj.run(["true"], float("nan"))
        with self.assertRaises(ValueError):
            sys_obj.port_listeners(0)
        with self.assertRaises(ValueError):
            sys_obj.kickstart("../bad")

    def test_alert_strict_rc_and_leading_dash_and_sanitize(self) -> None:
        fs = FakeSystem(alert_rc=False)
        with (
            tempfile.TemporaryDirectory() as tmp,
            self.assertLogs("watchdogd", "WARNING") as cm,
        ):
            r = wd.Runner(
                wd.GlobalCfg(alert_command=["ping"], alert_prefix=""),
                fs,
                Path(tmp) / "s",
                Path(tmp) / "l",
                False,
            )
            r.alert("-flag \x1b[31mhttps://" + "u" + ":" + "p" + "@example.com/\x1b[0m")
        self.assertIn("ALERT NOT DELIVERED", cm.output[0])
        self.assertTrue(fs.runs[0][1].startswith(" -flag"))
        self.assertNotIn("\x1b", fs.runs[0][1])
        self.assertIn("***@example.com/", fs.runs[0][1])

    def test_probe_http_rejects_bad_scheme_redirect_and_huge_headers(self) -> None:
        self.assertEqual(
            wd.probe_http(wd.ProbeCfg(kind="http", url="file:///etc/hosts"), None).status,
            "bad",
        )

        class _H(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path == "/redir-file":
                    self.send_response(302)
                    self.send_header("Location", "file:///etc/hosts")
                    self.end_headers()
                    return
                if self.path == "/big-hdr":
                    self.send_response(200)
                    self.send_header("X-Big", "a" * 70_000)
                    self.end_headers()
                    return
                if self.path == "/dirty":
                    body = (
                        "\x1b[31merr https://" + "u" + ":" + "p" + "@example.com/\x1b[0m"
                    ).encode()
                    self.send_response(500)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)

            def log_message(self, *a):
                pass

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _H)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            r1 = wd.probe_http(
                wd.ProbeCfg(kind="http", url=f"http://127.0.0.1:{port}/redir-file", timeout_s=2),
                None,
            )
            self.assertEqual(r1.status, "bad")
            r2 = wd.probe_http(
                wd.ProbeCfg(kind="http", url=f"http://127.0.0.1:{port}/big-hdr", timeout_s=2),
                None,
            )
            self.assertEqual(r2.status, "down")
            r3 = wd.probe_http(
                wd.ProbeCfg(kind="http", url=f"http://127.0.0.1:{port}/dirty", timeout_s=2),
                None,
            )
            self.assertEqual(r3.status, "down")
            self.assertNotIn("\x1b", r3.detail)
            self.assertIn("***@example.com/", r3.detail)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_probe_socket_and_state_sanitization(self) -> None:
        p = wd.ProbeCfg(kind="unix", path="/a/../b.sock", timeout_s=1)
        self.assertEqual(wd.probe_socket(socket.AF_UNIX, p.path, p).status, "bad")
        with self.assertRaises(ValueError):
            wd.parse_etime("-1:00")
        with self.assertRaises(ValueError):
            wd.parse_etime("²:00")
        tampered = wd._sanitize_state_dict(
            {
                "consecutive_down": True,
                "restarts": ["bad", float("inf"), 10.0],
                "detached": {"pid": 12, "exit_file": "/a/../b"},
                "health": "bogus",
            }
        )
        self.assertEqual(tampered["consecutive_down"], 0)
        self.assertEqual(tampered["restarts"], [10.0])
        self.assertIsNone(tampered["detached"])
        self.assertEqual(tampered["health"], "unknown")

    def test_detached_rc_and_stdin_devnull_flags(self) -> None:
        with mock.patch.object(subprocess, "run") as run_mock:
            run_mock.return_value = subprocess.CompletedProcess([], 0, "", "")
            wd.System().launchd_jobs()
            kw = run_mock.call_args.kwargs
            self.assertEqual(kw["stdin"], subprocess.DEVNULL)
            self.assertTrue(kw["close_fds"])
            self.assertEqual(kw["encoding"], "utf-8")
            self.assertEqual(kw["errors"], "replace")
            self.assertGreater(kw["timeout"], 0)


if __name__ == "__main__":
    unittest.main()
