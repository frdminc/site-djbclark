"""macos/quiet: policy decisions, store emptying, and drift against the site lists.

The live freezer on this machine is still bin/apple_daemon_ban.sh. quiet-mac
is the copy someone can install without the rest of ~/ops. These tests fail
when those lists diverge, and they never signal a real process.
"""

from __future__ import annotations

import datetime as dt
import importlib.util
import os
import pathlib
import plistlib
import re
import stat
import subprocess
import sys
import tempfile
import textwrap
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
QUIET = ROOT / "macos" / "quiet" / "quiet_mac.py"
POLICY = ROOT / "macos" / "quiet" / "daemons.tsv"
ROOT_SH = ROOT / "macos" / "quiet" / "quiet-mac-root.sh"
SIP = ROOT / "macos" / "sip-doit-with-sudo.sh"
BAN = ROOT / "bin" / "apple_daemon_ban.sh"
BAN_ROOT = ROOT / "roles" / "watchdogd" / "files" / "apple_daemon_ban_root.sh"

_spec = importlib.util.spec_from_file_location("quiet_mac", QUIET)
assert _spec and _spec.loader
qm = importlib.util.module_from_spec(_spec)
sys.modules["quiet_mac"] = qm
_spec.loader.exec_module(qm)


def _bash_array(text: str, name: str) -> set[str]:
    match = re.search(rf"^{name}=\((.*?)\n\)", text, re.DOTALL | re.MULTILINE)
    if not match:
        raise AssertionError(f"array {name} not found")
    return set(re.findall(r'"(com\.apple\.[^"]+)"', match.group(1)))


def _flag_only(text: str) -> set[str]:
    match = re.search(r'^FLAG_ONLY_DAEMONS="([^"]*)"', text, re.MULTILINE)
    if not match:
        raise AssertionError("FLAG_ONLY_DAEMONS not found")
    return set(match.group(1).split())


class PolicyTests(unittest.TestCase):
    def test_policy_loads_and_rejects_a_frozen_root_daemon(self) -> None:
        jobs = qm.load_policy(POLICY)
        self.assertGreaterEqual(len(jobs), 40)
        self.assertTrue(
            all(job.action != "freeze" or job.domain != "system" for job in jobs)
        )
        labels = {job.label for job in jobs}
        self.assertNotIn("com.apple.BiomeAgent", labels)
        flow = next(job for job in jobs if job.label == "com.apple.intelligenceflowd")
        self.assertEqual(flow.action, "flag")

    def test_bad_policy_rows_are_refused(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp) / "daemons.tsv"
            path.write_text(
                "freeze\tsystem\tcom.apple.cloudd\tno\n",
                encoding="utf-8",
            )
            with self.assertRaises(ValueError):
                qm.load_policy(path)
            path.write_text(
                "freeze\tgui\tcom.apple.suggestd\ta\nfreeze\tgui\tcom.apple.suggestd\tb\n",
                encoding="utf-8",
            )
            with self.assertRaises(ValueError):
                qm.load_policy(path)

    def test_lists_match_the_site_scripts(self) -> None:
        jobs = qm.load_policy(POLICY)
        by = lambda action, domain: {
            j.label for j in jobs if j.action == action and j.domain == domain
        }
        sip = SIP.read_text(encoding="utf-8")
        ban = BAN.read_text(encoding="utf-8")
        root = BAN_ROOT.read_text(encoding="utf-8")
        self.assertEqual(by("freeze", "gui"), _bash_array(ban, "FREEZE_LABELS"))
        self.assertEqual(by("freeze", "user"), _bash_array(ban, "USER_FREEZE_LABELS"))
        self.assertEqual(by("term", "gui"), _bash_array(ban, "TERM_LABELS"))
        self.assertEqual(by("term", "system"), _bash_array(root, "SYSTEM_LABELS"))
        gui = {j.label for j in jobs if j.domain == "gui"}
        user = {j.label for j in jobs if j.domain == "user"}
        system = {j.label for j in jobs if j.domain == "system"}
        self.assertEqual(gui, _bash_array(sip, "GUI_DAEMONS"))
        self.assertEqual(user, _bash_array(sip, "USER_DAEMONS"))
        self.assertEqual(system, _bash_array(sip, "SYSTEM_DAEMONS"))
        self.assertEqual({j.label for j in jobs if j.action == "flag"}, _flag_only(sip))
        stores = set(re.findall(r'"(Library/Metadata/CoreSpotlight/[^"]+)"', sip))
        self.assertEqual(set(qm.SEMANTIC_STORES), stores)


class RootHelperPathTests(unittest.TestCase):
    """The root helper runs through NOPASSWD sudo: no user-owned brew tools."""

    def test_root_helper_uses_only_system_tools(self) -> None:
        root = BAN_ROOT.read_text(encoding="utf-8")
        self.assertIn("\nPATH=/usr/bin:/bin:/usr/sbin:/sbin\n", root)
        code = "\n".join(
            line for line in root.splitlines() if not line.lstrip().startswith("#")
        )
        self.assertNotIn("/opt/homebrew", code)
        lines = [ln for ln in code.splitlines() if ln.strip()]
        self.assertEqual(lines[0], "PATH=/usr/bin:/bin:/usr/sbin:/sbin")
        self.assertEqual(sum("PATH=" in ln for ln in lines), 1, "PATH set twice")
        self.assertIsNone(
            re.search(r"\bg(awk|date|sed|grep|tail|head|mktemp|stat|find|xargs|sort|cut|tr|wc|readlink|realpath|timeout|ls|touch|chmod|chown|ln|cp|mv|rm|base64)\b", code),
            "a g* tool in a root-run script",
        )


class DecisionTests(unittest.TestCase):
    def job(self, action: str, domain: str = "gui") -> qm.Job:
        return qm.Job(action, domain, "com.apple.example", "because")

    def live(self, **kwargs) -> qm.Live:
        base = {
            "disabled": True,
            "pid": None,
            "frozen": False,
            "age_s": None,
            "rss_kb": None,
        }
        base.update(kwargs)
        return qm.Live(**base)

    def test_freeze_stops_a_running_job_and_leaves_a_frozen_one(self) -> None:
        job = self.job("freeze")
        running = self.live(pid=4, age_s=10)
        self.assertEqual(
            [a.kind for a in qm.actions_for(job, running)],
            ["stop"],
        )
        frozen = self.live(pid=4, frozen=True, age_s=500)
        self.assertEqual(qm.actions_for(job, frozen), [])
        self.assertIsNone(qm.problem(job, frozen))
        self.assertTrue(qm.desired(job, frozen))

    def test_young_runner_is_not_a_check_failure(self) -> None:
        job = self.job("freeze")
        young = self.live(pid=4, age_s=30)
        self.assertIsNone(qm.problem(job, young))
        old = self.live(pid=4, age_s=121)
        self.assertIn("running unfrozen", qm.problem(job, old) or "")

    def test_term_does_not_kill_a_frozen_one_shot(self) -> None:
        job = self.job("term")
        frozen = self.live(pid=9, frozen=True, age_s=1000)
        self.assertEqual(qm.actions_for(job, frozen), [])

    def test_flag_only_is_never_signalled(self) -> None:
        job = self.job("flag")
        running = self.live(disabled=False, pid=3, age_s=9999)
        kinds = [a.kind for a in qm.actions_for(job, running)]
        self.assertEqual(kinds, ["disable"])
        self.assertIsNone(qm.problem(job, self.live(pid=3, age_s=9999)))

    def test_system_jobs_are_not_signalled_by_the_user_pass(self) -> None:
        job = self.job("term", "system")
        self.assertEqual(qm.actions_for(job, self.live(pid=2, age_s=5)), [])
        self.assertIsNone(qm.problem(job, self.live(pid=2, age_s=5)))
        self.assertIn(
            "running unfrozen", qm.problem(job, self.live(pid=2, age_s=500)) or ""
        )
        self.assertIn(
            "frozen root", qm.problem(job, self.live(pid=2, frozen=True)) or ""
        )

    def test_missing_flag_is_a_problem_even_when_stopped(self) -> None:
        job = self.job("freeze")
        live = self.live(disabled=False, pid=4, frozen=True)
        self.assertEqual(qm.problem(job, live), "flag not set: gui/com.apple.example")


class IndexAndStoreTests(unittest.TestCase):
    def test_nightly_window(self) -> None:
        self.assertFalse(qm.in_nightly_window(dt.datetime(2026, 1, 1, 0, 59)))
        self.assertTrue(qm.in_nightly_window(dt.datetime(2026, 1, 1, 1, 0)))
        self.assertTrue(qm.in_nightly_window(dt.datetime(2026, 1, 1, 5, 45)))
        self.assertFalse(qm.in_nightly_window(dt.datetime(2026, 1, 1, 5, 46)))

    def test_indexing_guard_is_only_for_a_neofinder_machine(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = pathlib.Path(tmp)
            when = dt.datetime(2026, 1, 1, 2, 0)
            self.assertFalse(qm.skip_indexing_off(home, when, False, []))
            (home / "nfbatch.sparseimage").write_text("x", encoding="utf-8")
            self.assertTrue(qm.skip_indexing_off(home, when, False, []))
            self.assertFalse(
                qm.skip_indexing_off(home, dt.datetime(2026, 1, 1, 12, 0), False, [])
            )

    def test_empty_store_removes_children_and_keeps_symlink_targets(self) -> None:
        if not str(pathlib.Path.home()).startswith("/Users/"):
            self.skipTest("home is not under /Users")
        with tempfile.TemporaryDirectory(dir=pathlib.Path.home()) as tmp:
            home = pathlib.Path(tmp)
            rel = qm.SEMANTIC_STORES[0]
            store = home / rel
            store.mkdir(parents=True)
            (store / "embed").write_bytes(b"x" * 10)
            nested = store / "sub"
            nested.mkdir()
            (nested / "j").write_bytes(b"yy")
            outside = home / "outside"
            outside.write_text("keep", encoding="utf-8")
            (store / "link").symlink_to(outside)
            self.assertEqual(qm.empty_store(home, rel, only_over=100), 0)
            self.assertTrue((store / "embed").exists())
            removed = qm.empty_store(home, rel, only_over=0)
            self.assertGreaterEqual(removed, 3)
            self.assertEqual(outside.read_text(encoding="utf-8"), "keep")
            self.assertEqual(list(store.iterdir()), [])

    def test_empty_store_refuses_a_symlinked_directory(self) -> None:
        if not str(pathlib.Path.home()).startswith("/Users/"):
            self.skipTest("home is not under /Users")
        with tempfile.TemporaryDirectory(dir=pathlib.Path.home()) as tmp:
            home = pathlib.Path(tmp)
            real = home / "real-store"
            real.mkdir()
            (real / "secret").write_text("no", encoding="utf-8")
            link_parent = home / "Library/Metadata/CoreSpotlight"
            link_parent.mkdir(parents=True)
            (link_parent / "DocumentProcessing").symlink_to(real)
            with self.assertRaises(ValueError):
                qm.empty_store(home, qm.SEMANTIC_STORES[0], only_over=0)
            self.assertEqual((real / "secret").read_text(encoding="utf-8"), "no")


class RenderTests(unittest.TestCase):
    def test_sudoers_is_four_exact_commands(self) -> None:
        text = qm.sudoers_text("ada")
        self.assertIn(
            "ada ALL=(root) NOPASSWD: /usr/local/libexec/quiet-mac/quiet-mac-root\n",
            text,
        )
        self.assertIn("quiet-mac-root-revert", text)
        self.assertIn("/usr/bin/mdutil -a -i off\n", text)
        self.assertIn("/usr/bin/profiles list\n", text)
        self.assertEqual(text.count("NOPASSWD:"), 4)
        self.assertNotIn("ALL=(ALL)", text)
        with self.assertRaises(ValueError):
            qm.sudoers_text("ada bad")
        self.assertFalse(qm.sudoers_is_current(None, False, "ada"))
        self.assertTrue(qm.sudoers_is_current(None, True, "ada"))
        self.assertTrue(qm.sudoers_is_current(text, False, "ada"))
        self.assertFalse(qm.sudoers_is_current("other\n", True, "ada"))

    def test_plists_thaw_is_persistent_and_enforce_is_a_minute(self) -> None:
        home = pathlib.Path("/Users/ada")
        logs = home / "Library/Logs/quiet-mac"
        enforce = qm.enforce_plist(
            "/opt/homebrew/bin/python3", "/opt/quiet_mac.py", home, logs
        )
        thaw = qm.thaw_plist(
            "/opt/homebrew/bin/python3", "/opt/quiet_mac.py", home, logs
        )
        self.assertEqual(enforce["StartInterval"], 60)
        self.assertNotIn("KeepAlive", enforce)
        self.assertTrue(thaw["KeepAlive"])
        self.assertEqual(thaw["ProgramArguments"][-1], "thaw-wait")
        self.assertEqual(enforce["ProgramArguments"][-1], "enforce")

    def test_prepare_user_files_writes_under_the_override_home(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = pathlib.Path(tmp)
            env = os.environ.get("QUIET_MAC_HOME")
            os.environ["QUIET_MAC_HOME"] = str(home)
            try:
                enforce, thaw, _enforce_changed, _thaw_changed = qm.prepare_user_files(
                    "/opt/homebrew/bin/python3"
                )
                again = qm.prepare_user_files("/opt/homebrew/bin/python3")
            finally:
                if env is None:
                    os.environ.pop("QUIET_MAC_HOME", None)
                else:
                    os.environ["QUIET_MAC_HOME"] = env
            self.assertTrue(enforce.exists())
            loaded = plistlib.loads(thaw.read_bytes())
            self.assertEqual(loaded["Label"], qm.LABEL_THAW)
            self.assertTrue((home / ".local/libexec/quiet-mac/daemons.tsv").is_file())
            version = home / ".local/libexec/quiet-mac/VERSION"
            self.assertEqual(version.read_text(encoding="utf-8").strip(), qm.VERSION)
            self.assertFalse(again[2])
            self.assertFalse(again[3])


class RootHelperTests(unittest.TestCase):
    def test_root_helper_disables_only_system_labels(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            work = pathlib.Path(tmp)
            log = work / "launchctl.log"
            fake_bin = work / "bin"
            fake_bin.mkdir()
            launcher = fake_bin / "launchctl"
            launcher.write_text(
                textwrap.dedent(
                    f"""\
                    #!/bin/bash
                    printf '%s\\n' "$*" >> {log}
                    exit 0
                    """
                ),
                encoding="utf-8",
            )
            launcher.chmod(launcher.stat().st_mode | stat.S_IEXEC)
            policy = work / "daemons.tsv"
            policy.write_text(
                "freeze\tgui\tcom.apple.suggestd\tuser job\n"
                "term\tsystem\tcom.apple.cloudd\tsystem job\n"
                "flag\tsystem\tcom.apple.modelmanagerd\tflag only\n",
                encoding="utf-8",
            )
            helper = work / "quiet-mac-root"
            helper.write_bytes(ROOT_SH.read_bytes())
            helper.chmod(0o755)
            env = os.environ.copy()
            env["PATH"] = f"{fake_bin}:{env.get('PATH', '')}"
            env["QUIET_MAC_POLICY"] = str(policy)
            result = subprocess.run(
                [str(helper)],
                capture_output=True,
                text=True,
                env=env,
                check=False,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            recorded = log.read_text(encoding="utf-8")
            self.assertIn("disable system/com.apple.cloudd", recorded)
            self.assertIn("disable system/com.apple.modelmanagerd", recorded)
            self.assertNotIn("suggestd", recorded)
            refused = subprocess.run(
                [str(helper), "please"],
                capture_output=True,
                text=True,
                env=env,
                check=False,
            )
            self.assertEqual(refused.returncode, 2)

    def test_stopped_ps_rows(self) -> None:
        text = "  10 S+ /bin/sleep\n  11 T /usr/libexec/suggestd\n  12 R+ other\n"
        self.assertEqual(qm.stopped_from_ps(text), [(11, "T", "/usr/libexec/suggestd")])

    def test_etime(self) -> None:
        self.assertEqual(qm._etime_seconds("01:02:03"), 3723)
        self.assertEqual(qm._etime_seconds("2-00:00:01"), 2 * 86400 + 1)
        self.assertEqual(qm._etime_seconds("45"), 45)


class VersionAndGuideTests(unittest.TestCase):
    def test_version_relation(self) -> None:
        self.assertEqual(qm.version_relation(None), "missing")
        self.assertEqual(qm.version_relation("1.0.0", "1.0.0"), "same")
        self.assertEqual(qm.version_relation("0.9.0", "1.0.0"), "older")
        self.assertEqual(qm.version_relation("2.0.0", "1.0.0"), "newer")
        self.assertEqual(qm.version_relation("nope"), "invalid")

    def test_upgrade_refuses_a_downgrade_without_installing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = pathlib.Path(tmp)
            lib = home / ".local/libexec/quiet-mac"
            lib.mkdir(parents=True)
            (lib / "VERSION").write_text("9.9.9\n", encoding="utf-8")
            previous = os.environ.get("QUIET_MAC_HOME")
            os.environ["QUIET_MAC_HOME"] = str(home)
            os.environ["QUIET_MAC_NO_NOTIFY"] = "1"
            try:
                self.assertEqual(qm.cmd_upgrade(), 1)
            finally:
                if previous is None:
                    os.environ.pop("QUIET_MAC_HOME", None)
                else:
                    os.environ["QUIET_MAC_HOME"] = previous
                os.environ.pop("QUIET_MAC_NO_NOTIFY", None)

    def test_silicon_and_recovery_text(self) -> None:
        self.assertEqual(qm.silicon_kind("arm64"), "apple")
        self.assertEqual(qm.silicon_kind("x86_64"), "intel")
        apple = qm.recovery_text("apple")
        intel = qm.recovery_text("intel")
        self.assertIn("does not boot into Recovery", apple)
        self.assertIn("next login", apple)
        self.assertIn("com.quiet-mac.enforce", apple)
        self.assertIn("power button", apple)
        self.assertIn("Command-R", intel)
        self.assertIn("does not boot into Recovery", intel)
        self.assertIn("next login", intel)
        self.assertNotIn("power button", intel)

    def test_plocate_plan_keeps_an_existing_nightly(self) -> None:
        self.assertEqual(
            qm.plocate_plan(True, "gui/1/com.djbclark.plocate-updatedb", True), "keep"
        )
        self.assertEqual(qm.plocate_plan(True, None, True), "start-nightly")
        self.assertEqual(qm.plocate_plan(False, None, True), "install-and-start")
        self.assertEqual(
            qm.plocate_plan(False, "gui/1/sh.brew.plocate", True), "install-only"
        )
        self.assertEqual(qm.plocate_plan(False, None, False), "need-brew")

    def test_sudo_nag_is_printed_once(self) -> None:
        findings = [
            qm.Finding("error", "sudo", "flag not set: system/com.apple.cloudd"),
            qm.Finding("error", "sudo", "flag not set: system/com.apple.spindump"),
            qm.Finding("warning", "version", "not installed"),
        ]
        text = qm.render_findings(findings)
        self.assertEqual(text.count("NAG:"), 1)
        self.assertIn("just install", text)
        self.assertIn("just system-flags", text)

    def test_usage_tracking_agent_is_flag_only(self) -> None:
        jobs = {(job.domain, job.label): job for job in qm.load_policy()}
        job = jobs[("gui", "com.apple.UsageTrackingAgent")]
        self.assertEqual(job.action, "flag")

    def test_readme_names_every_daemon_and_the_new_commands(self) -> None:
        readme = (ROOT / "macos" / "README.md").read_text(encoding="utf-8")
        for job in qm.load_policy():
            self.assertIn(job.label, readme, job.label)
        for word in (
            "just doctor",
            "just upgrade",
            "just factory",
            "plocate -i",
            "NeoFinder",
            "corner-rescue",
            "stagger-login",
            "net-watch",
            "Device Management",
            "1.1.0",
        ):
            self.assertIn(word, readme)

    def test_profile_steps_follow_the_os(self) -> None:
        self.assertEqual(
            qm.profiles_settings_location("14.6"), "Privacy & Security → Profiles"
        )
        self.assertEqual(
            qm.profiles_settings_location("15.0"), "General → Device Management"
        )
        self.assertEqual(
            qm.profiles_settings_location("27.2"), "General → Device Management"
        )
        self.assertEqual(
            qm.profiles_settings_location("12.7"), "System Preferences → Profiles"
        )
        steps = qm.profile_install_steps("General → Device Management")
        self.assertIn("No Apple Intelligence (djbclark)", steps)
        self.assertIn("8 minutes", steps)
        self.assertIn("Enter and Esc do not install it", steps)
        self.assertIn("1. System Settings opens", steps)

    def test_profile_install_is_skipped_under_the_test_home(self) -> None:
        previous = os.environ.get("QUIET_MAC_HOME")
        os.environ["QUIET_MAC_HOME"] = "/tmp/quiet-mac-test-home"
        try:
            self.assertEqual(qm.ensure_intelligence_profile(), 0)
        finally:
            if previous is None:
                os.environ.pop("QUIET_MAC_HOME", None)
            else:
                os.environ["QUIET_MAC_HOME"] = previous

    def test_disable_toml_service_is_idempotent(self) -> None:
        text = 'name = "apple-daemons"\ninterval_s = 60\n'
        once, note = qm.disable_toml_service(text, "apple-daemons")
        self.assertEqual(note, "inserted")
        self.assertIn("enabled = false\n", once)
        twice, note_again = qm.disable_toml_service(once, "apple-daemons")
        self.assertEqual(note_again, "already")
        self.assertEqual(twice, once)
        flipped, note_true = qm.disable_toml_service(
            "enabled = true\n", "apple-daemons"
        )
        self.assertEqual(note_true, "disabled")
        self.assertNotIn("enabled = true", flipped)

    def test_sudo_prefix_passes_k_only_when_fresh_requested(self) -> None:
        from unittest import mock

        with mock.patch.object(qm.shutil, "which", return_value="/usr/local/bin/sudo-ask"):
            self.assertEqual(qm._sudo_prefix(), ["sudo-ask"])
            self.assertEqual(qm._sudo_prefix(fresh=True), ["sudo-ask", "--no-window", "-k"])
        with mock.patch.object(qm.shutil, "which", return_value=None):
            self.assertEqual(qm._sudo_prefix(), ["sudo"])
            self.assertEqual(qm._sudo_prefix(fresh=True), ["sudo", "-k"])

    def test_sudoers_operations_pass_fresh_k_while_normal_ops_do_not(self) -> None:
        from unittest import mock

        seen = []

        def fake_run(cmd, **kwargs):
            seen.append(cmd)
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        with tempfile.TemporaryDirectory() as tmp:
            fake_helper = pathlib.Path(tmp) / "quiet-mac-root"
            fake_helper.write_text("#!/bin/sh\n", encoding="utf-8")
            with mock.patch.object(qm.shutil, "which", return_value="/usr/local/bin/sudo-ask"), \
                    mock.patch.object(qm, "_run_bounded", side_effect=fake_run), \
                    mock.patch.object(qm, "HELPER", fake_helper):
                qm.remove_root_files()
        self.assertEqual(len(seen), 1)
        self.assertEqual(seen[0][:4], ["sudo-ask", "--no-window", "-k", "/bin/rm"])
        self.assertIn("--", seen[0])
        self.assertIn(str(qm.SUDOERS), seen[0])

        seen.clear()
        with tempfile.TemporaryDirectory() as tmp:
            fake_helper = pathlib.Path(tmp) / "quiet-mac-root"
            fake_helper.write_text("#!/bin/sh\n", encoding="utf-8")
            with mock.patch.object(qm.shutil, "which", return_value=None), \
                    mock.patch.object(qm, "_run_bounded", side_effect=fake_run), \
                    mock.patch.object(qm, "HELPER", fake_helper):
                qm.remove_root_files()
        self.assertEqual(len(seen), 1)
        self.assertEqual(seen[0][:3], ["sudo", "-k", "/bin/rm"])
        self.assertIn("--", seen[0])
        self.assertNotIn("--no-window", seen[0])

        # Verify source wiring: --install-root and remove_root_files use fresh=True;
        # brew services, system-flags, and --factory-root use plain _sudo_prefix().
        src = QUIET.read_text(encoding="utf-8")
        self.assertEqual(src.count("_sudo_prefix(fresh=True)"), 2)
        self.assertEqual(src.count("_sudo_prefix()"), 3)
        self.assertIn("*_sudo_prefix(fresh=True),\n                python,\n                str(Path(__file__).resolve()),\n                \"--install-root\"", src)
        self.assertIn("*_sudo_prefix(fresh=True),\n            \"/bin/rm\"", src)


def _join(*parts: str) -> str:
    return "".join(parts)


class _StrSub(str):
    pass


class _IntSub(int):
    pass


class _FloatSub(float):
    pass


class _DictSub(dict):
    pass


class BoundedSubprocessTests(unittest.TestCase):
    def test_valid_run_captures_stdout_and_stderr(self) -> None:
        res = qm._run_bounded(
            [sys.executable, "-c", "import sys; print('hi'); print('err', file=sys.stderr)"],
            timeout=5,
            max_bytes=1024,
        )
        self.assertEqual(res.returncode, 0)
        self.assertEqual(res.stdout.strip(), "hi")
        self.assertEqual(res.stderr.strip(), "err")

    def test_combined_byte_cap_kills_and_raises(self) -> None:
        import errno

        with self.assertRaises(OSError) as ctx:
            qm._run_bounded(
                [
                    sys.executable,
                    "-c",
                    "import sys; sys.stdout.write('a'*4096); sys.stderr.write('b'*4096)",
                ],
                timeout=5,
                max_bytes=512,
            )
        self.assertEqual(ctx.exception.errno, errno.EFBIG)

    def test_timeout_kills_process_group_and_grandchild(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pid_file = pathlib.Path(tmp) / "child.pid"
            code = (
                "import os, subprocess, sys, time; "
                "p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)']); "
                f"open({str(pid_file)!r}, 'w').write(str(p.pid)); "
                "time.sleep(30)"
            )
            with self.assertRaises(subprocess.TimeoutExpired):
                qm._run_bounded([sys.executable, "-c", code], timeout=0.4, max_bytes=4096)
            if pid_file.exists():
                import time as _time

                child_pid = int(pid_file.read_text(encoding="utf-8").strip())
                dead = False
                deadline = _time.monotonic() + 1.5
                while _time.monotonic() < deadline:
                    try:
                        os.kill(child_pid, 0)
                    except ProcessLookupError:
                        dead = True
                        break
                    stat_path = pathlib.Path(f"/proc/{child_pid}/stat")
                    if stat_path.exists():
                        parts = stat_path.read_text(encoding="utf-8").split()
                        if len(parts) > 2 and parts[2] == "Z":
                            dead = True
                            break
                    _time.sleep(0.05)
                self.assertTrue(dead, f"grandchild {child_pid} still alive")

    def test_none_pipes_raise_runtime_error(self) -> None:
        from unittest import mock

        class FakeProc:
            pid = 999999
            stdout = None
            stderr = None
            returncode = 0

            def wait(self, timeout=None):
                return 0

            def poll(self):
                return 0

        with mock.patch.object(qm.subprocess, "Popen", return_value=FakeProc()), \
                mock.patch.object(qm.os, "killpg"), \
                self.assertRaises(RuntimeError):
            qm._run_bounded([sys.executable, "-c", "pass"], timeout=5)

    def test_strict_timeout_validation(self) -> None:
        for bad in (
            True,
            False,
            _IntSub(5),
            _FloatSub(5.0),
            float("nan"),
            float("inf"),
            float("-inf"),
            0,
            0.0,
            -1,
            -0.5,
            10**400,
            "5",
            None,
        ):
            with self.assertRaises(ValueError, msg=repr(bad)):
                qm._validate_timeout(bad)

    def test_argv_validation(self) -> None:
        for bad in ([], (), [""], ["ok\x00bad"], [123], "echo"):
            with self.assertRaises(ValueError, msg=repr(bad)):
                qm._run_bounded(bad, timeout=5)


class PlistGuardTests(unittest.TestCase):
    def test_write_and_load_plist_atomic_0600(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp) / "agent.plist"
            payload = {"Label": "com.example.test", "RunAtLoad": True, "Count": 3}
            qm._write_plist(path, payload)
            self.assertEqual(stat.S_IMODE(path.lstat().st_mode), 0o600)
            loaded = qm._load_plist_file(path)
            self.assertEqual(loaded, payload)

    def test_load_rejects_oversized_malformed_entity_symlink_and_deep_plist(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = pathlib.Path(tmp)
            big = base / "big.plist"
            big.write_bytes(b"a" * 2048)
            with self.assertRaises(ValueError):
                qm._load_plist_file(big, max_bytes=1024)

            bad_xml = base / "bad.plist"
            bad_xml.write_bytes(b"<plist><dict><key>a</key></plist>")
            with self.assertRaises(ValueError):
                qm._load_plist_file(bad_xml)

            entity = base / "ent.plist"
            entity.write_bytes(
                b'<?xml version="1.0"?><!DOCTYPE plist [<!ENTITY x "y">]>'
                b"<plist><dict><key>a</key><string>&x;</string></dict></plist>"
            )
            with self.assertRaises(ValueError):
                qm._load_plist_file(entity)

            deep_n = qm._MAX_PLIST_DEPTH + 4
            deep = base / "deep.plist"
            deep.write_bytes(
                b'<?xml version="1.0"?><plist version="1.0">'
                + b"<array>" * deep_n
                + b"<integer>1</integer>"
                + b"</array>" * deep_n
                + b"</plist>"
            )
            with self.assertRaises(ValueError):
                qm._load_plist_file(deep)

            real = base / "real.plist"
            qm._write_plist(real, {"ok": True})
            link = base / "link.plist"
            link.symlink_to(real)
            with self.assertRaises(OSError):
                qm._load_plist_file(link)

    def test_dump_rejects_bad_types_nan_nul_and_deep_structures(self) -> None:
        for bad in (
            _DictSub({"a": 1}),
            {"a": _IntSub(1)},
            {"a": _StrSub("x")},
            {"a": float("nan")},
            {"a": float("inf")},
            {"bad\x00key": "v"},
            {123: "v"},
        ):
            with self.assertRaises(ValueError, msg=repr(bad)):
                qm._dump_plist_bytes(bad)
        nested: dict = {"v": 1}
        for _ in range(qm._MAX_PLIST_DEPTH + 2):
            nested = {"n": nested}
        with self.assertRaises(ValueError):
            qm._dump_plist_bytes(nested)


class DirFdLockAndAtomicIOTests(unittest.TestCase):
    def test_with_lock_exclusive_0600_and_rejects_symlink(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            prev = os.environ.get("QUIET_MAC_HOME")
            os.environ["QUIET_MAC_HOME"] = tmp
            try:
                first = qm.with_lock("enforce.lock")
                self.assertIsNotNone(first)
                try:
                    lock_path = pathlib.Path(tmp) / ".local/state/quiet-mac/enforce.lock"
                    self.assertEqual(stat.S_IMODE(lock_path.lstat().st_mode), 0o600)
                    second = qm.with_lock("enforce.lock")
                    self.assertIsNone(second)
                finally:
                    first.close()
                outside = pathlib.Path(tmp) / "outside"
                outside.write_text("x", encoding="utf-8")
                sym_lock = pathlib.Path(tmp) / ".local/state/quiet-mac/sym.lock"
                sym_lock.symlink_to(outside)
                with self.assertRaises(OSError):
                    qm.with_lock("sym.lock")
            finally:
                if prev is None:
                    os.environ.pop("QUIET_MAC_HOME", None)
                else:
                    os.environ["QUIET_MAC_HOME"] = prev

    def test_atomic_write_0600_replaces_symlink_without_modifying_target(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = pathlib.Path(tmp)
            target = base / "victim"
            target.write_bytes(b"keep-me")
            link = base / "dest"
            link.symlink_to(target)
            qm._atomic_write_bytes(link, b"new-data")
            self.assertFalse(link.is_symlink())
            self.assertEqual(link.read_bytes(), b"new-data")
            self.assertEqual(stat.S_IMODE(link.lstat().st_mode), 0o600)
            self.assertEqual(target.read_bytes(), b"keep-me")

    def test_fsync_dir_fd_tolerates_expected_errnos_only(self) -> None:
        import errno
        from unittest import mock

        for code in (errno.EINVAL, errno.EROFS, errno.ENOTSUP, errno.EOPNOTSUPP):
            with mock.patch.object(qm.os, "fsync", side_effect=OSError(code, "ignored")):
                qm._fsync_dir_fd(0)
        with mock.patch.object(qm.os, "fsync", side_effect=OSError(errno.EIO, "boom")), \
                self.assertRaises(OSError):
            qm._fsync_dir_fd(0)

    def test_unlink_safe_handles_symlink_regular_dir_and_missing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = pathlib.Path(tmp)
            outside = base / "keep"
            outside.write_text("safe", encoding="utf-8")
            link = base / "sym"
            link.symlink_to(outside)
            self.assertTrue(qm._unlink_safe(link))
            self.assertFalse(link.is_symlink())
            self.assertEqual(outside.read_text(encoding="utf-8"), "safe")
            self.assertFalse(qm._unlink_safe(base / "absent", missing_ok=True))
            sub = base / "sub"
            sub.mkdir()
            with self.assertRaises(IsADirectoryError):
                qm._unlink_safe(sub)

    def test_empty_store_dir_and_rmtree_pinned_preserve_symlink_target(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = pathlib.Path(tmp)
            store = base / "store"
            store.mkdir()
            (store / "a").write_bytes(b"12345")
            sub = store / "sub"
            sub.mkdir()
            (sub / "b").write_bytes(b"6789")
            outside = base / "outside"
            outside.write_text("keep", encoding="utf-8")
            (store / "link").symlink_to(outside)
            dir_fd = qm._open_dir_walk(store, create=False)
            try:
                self.assertEqual(qm._empty_store_dir(dir_fd, only_over=100), 0)
                removed = qm._empty_store_dir(dir_fd, only_over=0)
                self.assertEqual(removed, 3)
            finally:
                os.close(dir_fd)
            self.assertEqual(list(store.iterdir()), [])
            self.assertEqual(outside.read_text(encoding="utf-8"), "keep")
            nested = base / "rmtree-target"
            (nested / "child").mkdir(parents=True)
            (nested / "child" / "f").write_text("bye", encoding="utf-8")
            (nested / "sym").symlink_to(outside)
            qm._rmtree_pinned(nested)
            self.assertFalse(nested.exists())
            self.assertEqual(outside.read_text(encoding="utf-8"), "keep")

    def test_macos_root_alias_allowlist_and_modes(self) -> None:
        import errno
        import types
        from unittest import mock

        for part, target_mode in (("var", 0o755), ("etc", 0o755), ("tmp", 0o1777)):
            for tgt in (f"private/{part}", f"/private/{part}"):
                seen_flags = []

                def fake_open(name, flags, dir_fd=None, _seen=seen_flags):
                    _seen.append((name, flags))
                    return 10 if name == "private" else 11

                def fake_lstat(name, dir_fd=None):
                    return types.SimpleNamespace(
                        st_mode=stat.S_IFLNK | 0o755, st_uid=0
                    )

                def fake_fstat(fd, _tm=target_mode):
                    if fd == 10:
                        return types.SimpleNamespace(
                            st_mode=stat.S_IFDIR | 0o755, st_uid=0
                        )
                    return types.SimpleNamespace(
                        st_mode=stat.S_IFDIR | _tm, st_uid=0
                    )

                with mock.patch.object(qm.sys, "platform", "darwin"), \
                        mock.patch.object(qm.os, "lstat", side_effect=fake_lstat), \
                        mock.patch.object(qm.os, "readlink", return_value=tgt), \
                        mock.patch.object(qm.os, "open", side_effect=fake_open), \
                        mock.patch.object(qm.os, "fstat", side_effect=fake_fstat), \
                        mock.patch.object(qm.os, "close"):
                    fd = qm._open_macos_root_alias(3, part, qm._DIR_OPEN_FLAGS)
                self.assertEqual(fd, 11)
                self.assertEqual([n for n, _ in seen_flags], ["private", part])
                for _, fl in seen_flags:
                    self.assertTrue(fl & os.O_NOFOLLOW)

        # Reject non-darwin, non-allowlisted part, bad target, non-root, bad modes.
        with mock.patch.object(qm.sys, "platform", "linux"):
            with self.assertRaises(OSError) as ctx:
                qm._open_macos_root_alias(3, "var", qm._DIR_OPEN_FLAGS)
            self.assertEqual(ctx.exception.errno, errno.ELOOP)

        with mock.patch.object(qm.sys, "platform", "darwin"):
            with self.assertRaises(OSError):
                qm._open_macos_root_alias(3, "usr", qm._DIR_OPEN_FLAGS)
            with mock.patch.object(
                qm.os,
                "lstat",
                return_value=types.SimpleNamespace(st_mode=stat.S_IFLNK | 0o755, st_uid=501),
            ), self.assertRaises(PermissionError):
                qm._open_macos_root_alias(3, "var", qm._DIR_OPEN_FLAGS)
            with mock.patch.object(
                qm.os,
                "lstat",
                return_value=types.SimpleNamespace(st_mode=stat.S_IFLNK | 0o755, st_uid=0),
            ), mock.patch.object(qm.os, "readlink", return_value="evil/var"), \
                    self.assertRaises(OSError):
                qm._open_macos_root_alias(3, "var", qm._DIR_OPEN_FLAGS)
            with mock.patch.object(
                qm.os,
                "lstat",
                return_value=types.SimpleNamespace(st_mode=stat.S_IFLNK | 0o755, st_uid=0),
            ), mock.patch.object(qm.os, "readlink", return_value="private/tmp"), \
                    mock.patch.object(qm.os, "open", side_effect=[10, 11]), \
                    mock.patch.object(qm.os, "close"), \
                    mock.patch.object(
                        qm.os,
                        "fstat",
                        side_effect=[
                            types.SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_uid=0),
                            types.SimpleNamespace(st_mode=stat.S_IFDIR | 0o777, st_uid=0),
                        ],
                    ), \
                    self.assertRaises(PermissionError):
                qm._open_macos_root_alias(3, "tmp", qm._DIR_OPEN_FLAGS)
            with mock.patch.object(
                qm.os,
                "lstat",
                return_value=types.SimpleNamespace(st_mode=stat.S_IFLNK | 0o755, st_uid=0),
            ), mock.patch.object(qm.os, "readlink", return_value="private/var"), \
                    mock.patch.object(qm.os, "open", side_effect=[10, 11]), \
                    mock.patch.object(qm.os, "close"), \
                    mock.patch.object(
                        qm.os,
                        "fstat",
                        side_effect=[
                            types.SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_uid=0),
                            types.SimpleNamespace(st_mode=stat.S_IFDIR | 0o1777, st_uid=0),
                        ],
                    ), \
                    self.assertRaises(PermissionError):
                qm._open_macos_root_alias(3, "var", qm._DIR_OPEN_FLAGS)

    def test_log_line_and_recent_log_hits_sanitize_and_protect_0600(self) -> None:
        secret_val = _join("TOK", "_SECRET_42")
        with tempfile.TemporaryDirectory() as tmp:
            prev = os.environ.get("QUIET_MAC_HOME")
            os.environ["QUIET_MAC_HOME"] = tmp
            try:
                qm.log_line(
                    "enforce.log",
                    _join("failed \x1b[31mhttps://u:", secret_val, "@evil.test/p\nnext"),
                )
                log_path = pathlib.Path(tmp) / "Library/Logs/quiet-mac/enforce.log"
                self.assertEqual(stat.S_IMODE(log_path.lstat().st_mode), 0o600)
                body = log_path.read_text(encoding="utf-8")
                self.assertNotIn(secret_val, body)
                self.assertNotIn("\x1b", body)
                hits = qm.recent_log_hits()
                self.assertEqual(len(hits), 1)
                self.assertNotIn(secret_val, hits[0])
                outside = pathlib.Path(tmp) / "outside.log"
                outside.write_text("orig", encoding="utf-8")
                (log_path.parent / "sym.log").symlink_to(outside)
                with self.assertRaises(OSError):
                    qm.log_line("sym.log", "boom")
                self.assertEqual(outside.read_text(encoding="utf-8"), "orig")
            finally:
                if prev is None:
                    os.environ.pop("QUIET_MAC_HOME", None)
                else:
                    os.environ["QUIET_MAC_HOME"] = prev


class EnvAndValidationTests(unittest.TestCase):
    def test_env_absent_fallback_and_present_invalid_fail_closed(self) -> None:
        from unittest import mock

        with mock.patch.dict(os.environ, {}, clear=True):
            self.assertEqual(qm.home_dir(), pathlib.Path(qm.os.path.expanduser("~")))
            self.assertEqual(qm.policy_path().name, "daemons.tsv")
            self.assertFalse(qm._env_flag("QUIET_MAC_NO_WAIT"))

        for bad in (
            _StrSub("/good"),
            "",
            "rel/path",
            "/a/../b",
            "/a\nb",
            "/a\x00b",
            "/a\x85b",
            "/a\u200bb",
            "/a\u2028b",
            "/a\u2029b",
            "/a\u202eb",
            "/a\ufeffb",
            "/a\u2066b",
            "/a\ud800b",
            "/a\udfffb",
        ):
            with mock.patch.object(qm.os, "environ", {"QUIET_MAC_HOME": bad}), \
                    self.assertRaises(ValueError, msg=repr(bad)):
                qm.home_dir()
            with mock.patch.object(qm.os, "environ", {"HOME": bad}), \
                    self.assertRaises(ValueError, msg=repr(bad)):
                qm.home_dir()
            with mock.patch.object(qm.os, "environ", {"QUIET_MAC_POLICY": bad}), \
                    self.assertRaises(ValueError, msg=repr(bad)):
                qm.policy_path()
            with mock.patch.object(qm.os, "environ", {"QUIET_MAC_PYTHON": bad}), \
                    self.assertRaises(ValueError, msg=repr(bad)):
                qm.agent_python()

        self.assertFalse(qm._has_control_chars("a\nb", allow_newline=True))
        for ch in ("\x00", "\x85", "\u200b", "\u202e", "\ufeff", "\ud800", "\udfff", "\u2028", "\u2029"):
            self.assertTrue(qm._has_control_chars(ch), repr(ch))
            self.assertTrue(qm._has_control_chars(ch, allow_newline=True), repr(ch))

        for bad_flag in (_StrSub("1"), "", "maybe", "1\n"):
            with mock.patch.object(qm.os, "environ", {"QUIET_MAC_NO_NOTIFY": bad_flag}), \
                    self.assertRaises(ValueError, msg=repr(bad_flag)):
                qm._env_flag("QUIET_MAC_NO_NOTIFY")

    def test_strict_newline_splitting_and_policy_control_char_rejection(self) -> None:
        for sep in ("\r", "\x0b", "\x0c", "\x1c", "\x1d", "\x1e", "\x85", "\u2028", "\u2029"):
            self.assertEqual(qm._split_lines(f"a{sep}b"), [f"a{sep}b"])
            self.assertEqual(qm._split_lines_keepends(f"a{sep}b"), [f"a{sep}b"])
        self.assertEqual(qm._split_lines("a\nb\r\n"), ["a", "b"])
        with tempfile.TemporaryDirectory() as tmp:
            p = pathlib.Path(tmp) / "daemons.tsv"
            p.write_text(
                "freeze\tgui\tcom.apple.suggestd\tok\x85freeze\tgui\tcom.apple.cloudd\tbad\n",
                encoding="utf-8",
            )
            with self.assertRaises(ValueError):
                qm.load_policy(p)

    def test_exact_type_checks_on_sudoers_and_proc_info(self) -> None:
        for bad in (_StrSub("ada"), "", "-rf", "ALL", "Defaults", "ada:x", "ada\nb"):
            with self.assertRaises(ValueError, msg=repr(bad)):
                qm.sudoers_text(bad)
        self.assertEqual(qm.proc_info(True), (False, None, None))
        self.assertEqual(qm.proc_info(_IntSub(42)), (False, None, None))
        self.assertEqual(qm.proc_info(0), (False, None, None))


class SanitizerAndBenchmarkTests(unittest.TestCase):
    def test_secret_probes_idempotent_and_no_double_brackets(self) -> None:
        tok = _join("SUP", "ER_SEC", "RET_999")
        ex_id = _join("EX", "ID1")
        pem_b = _join("-----", "BEGIN ")
        pem_e = _join("-----", "END ")
        auth_h = _join("Author", "ization: ")
        pauth_h = _join("Proxy-Author", "ization: ")
        probes = [
            (_join("https://user:", tok, "@example.test/path"), tok),
            (_join("https://user:a,b;c", tok, "@example.test/path"), tok),
            (_join("https://user:p1@example.test/a,https://u2:", tok, "@evil.test/b"), tok),
            (_join("https://user:p1@example.test/a;https://u2:", tok, "@evil.test/b"), tok),
            (_join("https://example.test/r?u=go_https://u:", tok, "@evil.test/x"), tok),
            (_join("https://u:p@s/", tok, "@evil.test/p"), tok),
            (_join("https://u:p@s.test/", tok, "@evil.test/p"), tok),
            (_join("u:p@s/", tok, "@evil.test/p"), tok),
            (_join("u:p@s.test/", tok, "@evil.test/p"), tok),
            (_join("alice/", ex_id, "@evil.test"), ex_id),
            (_join("https://alice/", ex_id, "@evil.test/x"), ex_id),
            (_join(tok, ":/@example.test"), tok),
            (_join("https://", tok, ":/@example.test"), tok),
            (_join(tok, "://@example.test"), tok),
            (_join("https://", tok, "://@example.test"), tok),
            (_join("https://example.test/app;jsessionid=", tok, ";v=1"), tok),
            (_join("https://example.test/app;phpsessid=", tok, "/next"), tok),
            (_join("/app;sessionid=", tok, "?page=2"), tok),
            (_join("https://example.test/p?access%255Ftoken=", tok), tok),
            (_join("?access%255Ftoken=", tok), tok),
            (_join("?next=https%253A%252F%252Fu%253A", tok, "%2540evil.test%252Fp"), tok),
            (_join("%2523token%253D", tok), tok),
            (_join("https://example.test/p%2523access_token%253D", tok), tok),
            (_join("https://example.test/p?next=a%26token%3D", tok, "&page=2"), tok),
            (_join("https://example.test/p?token=", tok, "&page=2"), tok),
            (_join("https://example.test/p#access_token=", tok), tok),
            (_join("#token=", tok), tok),
            (_join("https://u%3A", tok, "%40evil.test/p"), tok),
            (_join("https://example.test/p?x_amz_signature=", tok), tok),
            (_join("https://example.test/p?api-key=", tok), tok),
            (_join("https://example.test/p?client_secret=", tok), tok),
            (_join("https://example.test/p?token=https://u:", tok, "@evil.test/x"), tok),
            (_join("https://u:p@example.test/a,https://u2:", tok, "@evil.test/b"), tok),
            (_join("https://u:p@a.test/x,usr://@b.test?token=", tok), tok),
            (_join(auth_h, "Z"), " Z"),
            (_join(auth_h, "abc"), "abc"),
            (_join(auth_h, "Bea", "rer ", tok), tok),
            (_join(pauth_h, "Ba", "sic ", tok), tok),
            (_join(auth_h, "CustomScheme ", tok), tok),
            (_join(auth_h, '"quoted \\"', tok, '\\""'), tok),
            (_join(auth_h, 'CustomScheme "a\\"b, ', tok, '"'), tok),
            (_join(auth_h, "Dig", 'est username="alice", realm="r@example.test", ', "resp", 'onse="', tok, '"'), tok),
            (_join(auth_h, "Ha", 'wk id="1", ts="2", mac="', tok, '=="'), tok),
            (_join(auth_h, "AWS4-HMAC-", "SHA256 ", "Cred", "ential=", ex_id, "/2026/us/s3/", "aws4_req", "uest, SignedHeaders=host;x-amz-date, ", "Sig", "nature=", tok), tok),
            (_join(pem_b, "PRI", "VATE KEY-----\n", tok, "\n", pem_e, "PRI", "VATE KEY-----"), tok),
            (_join("err ", pem_b, "RSA PRI", "VATE KEY"), pem_b),
            (_join("err ", pem_b), pem_b),
            (_join("err ", pem_b, "PRI", "VATE KEY-----\n", tok), tok),
        ]
        self.assertGreaterEqual(len(probes), 46)
        for inp, needle in probes:
            out = qm._sanitize_text(inp)
            out2 = qm._sanitize_text(out)
            self.assertNotIn(needle, out, inp)
            self.assertEqual(out, out2, inp)
            self.assertNotIn("]]", out, inp)
        self.assertEqual(qm._sanitize_text(_join(auth_h, "Z")), _join(auth_h, "[REDACTED]"))

    def test_slash_pw_and_pct_eq_regressions(self) -> None:
        tok = _join("SUP", "ER_SEC", "RET_999")
        ex_id = _join("EX", "ID1")
        probes = [
            (_join("u:", ex_id, "/@"), ex_id),
            (_join(":", ex_id, "/@"), ex_id),
            (_join("u:", ex_id, "/@example.test"), ex_id),
            (_join(":", ex_id, "/@example.test"), ex_id),
            (_join("https://u:", ex_id, "/@evil.test"), ex_id),
            (_join("https://:", ex_id, "/@evil.test"), ex_id),
            (_join("https://u:", ex_id, "//@evil.test"), ex_id),
            (_join("https://example.test/u:", ex_id, "/@evil.test"), ex_id),
            (_join("/u:", ex_id, "/@evil.test"), ex_id),
            (_join("u:1234/@"), "1234"),
            (_join(":1234/@example.test"), "1234"),
            (_join("err=:1234/@example.test"), "1234"),
            (_join("&u=:1234/@example.test"), "1234"),
            (_join("https://a.test/x,:1234/@example.test"), "1234"),
            (_join("https://example.test/p?u=alice/", ex_id, "@evil.test"), ex_id),
            (_join("https://example.test/p?u=", tok, ":/@example.test"), tok),
            (_join("https://example.test/p?u=", tok, "://@example.test"), tok),
            (_join("https://a.test/x,", tok, "://@b.test/y"), tok),
            (_join("https://a.test/x;", tok, "://@b.test/y"), tok),
            (_join("prefix/", tok, "://@example.test"), tok),
            (_join("err=", tok, "://@example.test"), tok),
            (_join("https://example.test/p?u=https%3A%2F%2Fu%3A", ex_id, "%2F%40evil.test"), ex_id),
            (_join("?access_token%3D", tok), tok),
            (_join("?access_token%3d", tok), tok),
            (_join("?access_token%253D", tok), tok),
            (_join("access_token%3D", tok), tok),
            (_join("https://example.test/p?access_token%3D", tok), tok),
            (_join("https://example.test/p?page=2&access_token%3D", tok), tok),
            (_join("https://example.test/p?access_token%3D", tok, "&page=2"), tok),
            (_join("https://example.test/p?access_token%3D", tok, "=extra"), tok),
            (_join("https://example.test/p#access_token%3D", tok), tok),
            (_join("#access_token%3D", tok), tok),
        ]
        for inp, needle in probes:
            out = qm._sanitize_text(inp)
            out2 = qm._sanitize_text(out)
            self.assertNotIn(needle, out, inp)
            self.assertEqual(out, out2, inp)
            self.assertNotIn("]]", out, inp)
        bracketed = qm._sanitize_text(_join("?access_token%3D", tok, "]"))
        self.assertEqual(bracketed, "?access_token=[REDACTED]]")
        self.assertEqual(qm._sanitize_text(bracketed), bracketed)
        self.assertEqual(
            qm._sanitize_text(_join("https://u:p@host:8080/@alice/repo")),
            "https://[REDACTED]@host:8080/@alice/repo",
        )
        self.assertEqual(
            qm._sanitize_text(_join("https://u:p/@host:8080/@alice/repo")),
            "https://[REDACTED]@host:8080/@alice/repo",
        )
        for keep in (
            "https://[::1]:8080/@alice/repo",
            "https://intranet:8080/@alice/repo",
            "https://[fe80::1]/@alice/repo",
            "https://example.test/path/@alice/repo",
            "file:///Users/alice/@repo",
            "https://example.test/p?page%3D2&sort%3Dasc",
            "page%3D2",
        ):
            self.assertEqual(qm._sanitize_text(keep), keep, keep)

    def test_bare_eq_double_slash_regressions(self) -> None:
        tok = _join("SUP", "ER_SEC", "RET_999")
        tok2 = _join("OT", "HER_SEC", "RET_777")
        ds = _join("=", "/", "/")
        tok_k = _join("to", "ken")
        api_k = _join("api_", "key")
        api_dash_k = _join("api-", "key")
        sec_k = _join("sec", "ret")
        acc_k = _join("access_", "token")
        cli_k = _join("client_", "secret")
        red = _join("[RED", "ACTED]")
        scrub_cases = [
            (_join(tok_k, ds, tok), _join(tok_k, "=", red), tok),
            (_join(api_k, ds, tok), _join(api_k, "=", red), tok),
            (_join(api_dash_k, ds, tok), _join(api_dash_k, "=", red), tok),
            (_join(sec_k, ds, tok), _join(sec_k, "=", red), tok),
            (_join(acc_k, ds, tok), _join(acc_k, "=", red), tok),
            (_join(cli_k, ds, tok), _join(cli_k, "=", red), tok),
            (_join(tok_k.upper(), ds, tok), _join(tok_k.upper(), "=", red), tok),
            (_join(tok_k, ds, tok, "/sub/path"), _join(tok_k, "=", red), tok),
            (_join(tok_k, ds, tok, ":extra"), _join(tok_k, "=", red), tok),
            (_join(tok_k, ds, tok, "=="), _join(tok_k, "=", red), tok),
            (
                _join(tok_k, ds, tok, ",", api_k, ds, tok2),
                _join(tok_k, "=", red, ",", api_k, "=", red),
                tok,
            ),
            (
                _join(tok_k, ds, tok, ";v=1"),
                _join(tok_k, "=", red, ";v=1"),
                tok,
            ),
            (
                _join(tok_k, ds, tok, "&page=2"),
                _join(tok_k, "=", red, "&page=2"),
                tok,
            ),
            (
                _join(tok_k, ds, tok, "?page=2"),
                _join(tok_k, "=", red, "?page=2"),
                tok,
            ),
            (
                _join(tok_k, ds, tok, "#frag"),
                _join(tok_k, "=", red, "#frag"),
                tok,
            ),
            (
                _join(tok_k, ds, tok, " next", ds, "example.com/ok"),
                _join(tok_k, "=", red, " next", ds, "example.com/ok"),
                tok,
            ),
            (
                _join("next", ds, "example.com/ok,", tok_k, ds, tok),
                _join("next", ds, "example.com/ok,", tok_k, "=", red),
                tok,
            ),
            (
                _join("https://example.test/p/", tok_k, ds, tok),
                _join("https://example.test/p/", tok_k, "=", red),
                tok,
            ),
            (
                _join("https://example.test/p;", tok_k, ds, tok, "/next"),
                _join("https://example.test/p;", tok_k, "=", red),
                tok,
            ),
            (
                _join("https://example.test/p?next=", tok_k, "%3D//", tok),
                _join("https://example.test/p?next=", tok_k, "=", red),
                tok,
            ),
            (
                _join('{"msg": "', tok_k, ds, tok, '"}'),
                _join('{"msg": "', tok_k, "=", red, '"}'),
                tok,
            ),
            (
                _join("https://u:p@a.test/x,", tok_k, ds, tok),
                _join("https://", red, "@a.test/x,", tok_k, "=", red),
                tok,
            ),
            (
                _join(tok_k, ds, tok, "%2Fmore"),
                _join(tok_k, "=", red),
                tok,
            ),
            (
                _join(tok_k, ds, red),
                _join(tok_k, "=", red),
                ds,
            ),
            (
                _join(tok_k, ds, red, "]]"),
                _join(tok_k, "=", red),
                ds,
            ),
            (
                _join("prefix/", tok_k, ds, tok),
                _join("prefix/", tok_k, "=", red),
                tok,
            ),
            (
                _join("err=", tok_k, ds, tok),
                _join("err=", tok_k, "=", red),
                tok,
            ),
            (
                _join("a=b%3B", tok_k, ds, tok),
                _join("a=b;", tok_k, "=", red),
                tok,
            ),
            (
                _join("usr://@a.test/", tok_k, ds, tok),
                _join(red, "@a.test/", tok_k, "=", red),
                tok,
            ),
        ]
        for inp, exp, needle in scrub_cases:
            out = qm._sanitize_text(inp)
            out2 = qm._sanitize_text(out)
            self.assertEqual(out, exp, inp)
            self.assertNotIn(needle, out, inp)
            self.assertNotIn(tok2, out, inp)
            self.assertEqual(out, out2, inp)
            self.assertNotIn("]]", out, inp)

        bracketed = qm._sanitize_text(_join(tok_k, ds, tok, "]"))
        self.assertEqual(bracketed, _join(tok_k, "=", red, "]"))
        self.assertEqual(qm._sanitize_text(bracketed), bracketed)

        for keep in (
            _join("next", ds, "example.com/ok"),
            "exit=0",
            _join("exit=0 next", ds, "example.com/ok"),
            _join("redirect", ds, "example.com/ok"),
            _join("url=https://example.com/ok"),
            _join("//example.com/ok"),
            _join("x", ds, "example.com/ok"),
        ):
            self.assertEqual(qm._sanitize_text(keep), keep, keep)

    def test_json_quoted_auth_and_redacted_smuggling_regressions(self) -> None:
        tok = _join("SUP", "ER_SEC", "RET_999")
        tok2 = _join("OT", "HER_SEC", "RET_777")
        auth_k = _join("Author", "ization")
        pauth_k = _join("Proxy-Author", "ization")
        auth_h = _join(auth_k, ": ")
        pauth_h = _join(pauth_k, ": ")
        bearer = _join("Bea", "rer")
        basic = _join("Ba", "sic")
        red = _join("[RED", "ACTED]")
        scrub_cases = [
            (
                _join('{"', auth_k, '": "', bearer, ' \\"', tok, '\\"", "ok": 1}'),
                _join('{"', auth_k, '": ', red, ', "ok": 1}'),
                tok,
            ),
            (
                _join('{"', auth_k, '": "', bearer, ' \\\\\\"', tok, '\\\\\\"", "ok": 1}'),
                _join('{"', auth_k, '": ', red, ', "ok": 1}'),
                tok,
            ),
            (
                _join('{"', auth_k, '": "', bearer, " ", tok, '\\\\", "ok": 1}'),
                _join('{"', auth_k, '": ', red, ', "ok": 1}'),
                tok,
            ),
            (
                _join('{"', auth_k, '" : "', bearer, ' \\"', tok, '\\""}'),
                _join('{"', auth_k, '" : ', red, "}"),
                tok,
            ),
            (
                _join("{'", auth_k, "': '", bearer, " \\'", tok, "\\'', 'ok': 1}"),
                _join("{'", auth_k, "': ", red, ", 'ok': 1}"),
                tok,
            ),
            (
                _join('{"', pauth_k, '": "', basic, ' \\"', tok, '\\"", "ok": 1}'),
                _join('{"', pauth_k, '": ', red, ', "ok": 1}'),
                tok,
            ),
            (
                _join('{"', auth_k, '": "', bearer, ' \\"', tok, '\\"", "', pauth_k, '": "', basic, " ", tok2, '"}'),
                _join('{"', auth_k, '": ', red, ', "', pauth_k, '": ', red, "}"),
                tok,
            ),
            (
                _join(auth_h, bearer, " \\'", tok, "\\'"),
                _join(auth_h, red),
                tok,
            ),
            (
                _join(auth_h, "to", "ken='a\\'b ", tok, "'"),
                _join(auth_h, red),
                tok,
            ),
            (
                _join(auth_h, bearer, " ", red, " ", tok),
                _join(auth_h, red),
                tok,
            ),
            (
                _join(auth_h, red, " ", tok),
                _join(auth_h, red),
                tok,
            ),
            (
                _join(auth_h, red, " ", bearer, " ", tok),
                _join(auth_h, red),
                tok,
            ),
            (
                _join(auth_h, red, " ", tok, " ", tok2, " | ok"),
                _join(auth_h, red, " | ok"),
                tok,
            ),
            (
                _join(auth_h, bearer, " ", red, " ", tok, " Host: example.test"),
                _join(auth_h, red, " Host: example.test"),
                tok,
            ),
            (
                _join(auth_h, red, ", resp", 'onse="', tok, '"'),
                _join(auth_h, red),
                tok,
            ),
            (
                _join(auth_h, red, "; sid=", tok),
                _join(auth_h, red),
                tok,
            ),
            (
                _join(auth_h, red, tok),
                _join(auth_h, red),
                tok,
            ),
            (
                _join(auth_h, red, "}", tok),
                _join(auth_h, red),
                tok,
            ),
            (
                _join(auth_h, red, " ", red, " ", tok),
                _join(auth_h, red),
                tok,
            ),
            (
                _join(auth_h, bearer, " ", red, " ", tok, ', "ok": 1'),
                _join(auth_h, red, ', "ok": 1'),
                tok,
            ),
            (
                _join(pauth_h, bearer, " ", red, " ", tok),
                _join(pauth_h, red),
                tok,
            ),
            (
                _join(pauth_h, red, " ", tok),
                _join(pauth_h, red),
                tok,
            ),
            (
                _join(auth_h, red, ', "', pauth_k, '": "', basic, " ", tok, '"'),
                _join(auth_h, red, ', "', pauth_k, '": ', red),
                tok,
            ),
            (
                _join(auth_h, bearer, " ", red),
                _join(auth_h, red),
                bearer,
            ),
            (
                _join(auth_h, bearer, " ", tok, " status=401"),
                _join(auth_h, red),
                tok,
            ),
            (
                _join(auth_h, bearer, ", ", '"ok": 1'),
                _join(auth_h, red, ', "ok": 1'),
                bearer,
            ),
            (
                _join(auth_h, bearer, " don't | ok"),
                _join(auth_h, red, " | ok"),
                "don't",
            ),
        ]
        for inp, exp, needle in scrub_cases:
            out = qm._sanitize_text(inp)
            out2 = qm._sanitize_text(out)
            self.assertEqual(out, exp, inp)
            self.assertNotIn(needle, out, inp)
            self.assertNotIn(tok2, out, inp)
            self.assertEqual(out, out2, inp)
            self.assertNotIn("]]", out, inp)

        preserve_cases = [
            _join(auth_h, red),
            _join(auth_h, red, "   "),
            _join(auth_h, red, " | status=401"),
            _join(auth_h, red, " Host: example.test"),
            _join('{"', auth_k, '": ', red, ', "ok": 1}'),
            _join('{"', auth_k, '": ', red, "}"),
            _join(auth_h, red, ", X-Other: 1"),
            _join(auth_h, red, ","),
        ]
        for inp in preserve_cases:
            self.assertEqual(qm._sanitize_text(inp), inp, inp)

        import time

        t0 = time.perf_counter()
        qm._sanitize_text(_join('{"', auth_k, '": "', bearer, " ", '\\"' * 10000, '", "ok": 1}'))
        qm._sanitize_text(_join(auth_h, red, " ", "x " * 10000))
        self.assertLess(time.perf_counter() - t0, 0.2)

    def test_escaped_json_auth_bare_and_dbl_brack_smuggling(self) -> None:
        import json
        import time

        tok = _join("SUP", "ER_SEC", "RET_999")
        tok2 = _join("OT", "HER_SEC", "RET_777")
        auth_k = _join("Author", "ization")
        pauth_k = _join("Proxy-Author", "ization")
        auth_h = _join(auth_k, ": ")
        pauth_h = _join(pauth_k, ": ")
        bearer = _join("Bea", "rer")
        basic = _join("Ba", "sic")
        token_s = _join("To", "ken")
        digest = _join("Di", "gest")
        hawk = _join("Ha", "wk")
        oauth = _join("OA", "uth")
        red = _join("[RED", "ACTED]")
        dred = _join("[", red, "]")
        tred = _join("[[", red, "]]")

        scrub_cases = [
            (
                _join('{\\"', auth_k, '\\": \\"', bearer, " ", tok, '\\"}'),
                _join('{\\"', auth_k, '\\": ', red, "}"),
                tok,
            ),
            (
                _join('{\\"', auth_k, '\\":\\"', bearer, " ", tok, '\\"}'),
                _join('{\\"', auth_k, '\\":', red, "}"),
                tok,
            ),
            (
                _join('{\\"', auth_k, '\\": \\"', bearer, " ", tok, '\\", \\"ok\\": 1}'),
                _join('{\\"', auth_k, '\\": ', red, ', \\"ok\\": 1}'),
                tok,
            ),
            (
                json.dumps(json.dumps({auth_k: _join(bearer, " ", tok)})),
                json.dumps(_join('{"', auth_k, '": ', red, "}")),
                tok,
            ),
            (
                json.dumps({"log": json.dumps({auth_k: _join(bearer, " ", tok), "ok": 1})}),
                _join('{"log": "{\\"', auth_k, '\\": ', red, ', \\"ok\\": 1}"}'),
                tok,
            ),
            (
                json.dumps({"a": json.dumps(json.dumps({auth_k: _join(bearer, " ", tok)}))}),
                None,
                tok,
            ),
            (
                json.dumps(json.dumps({auth_k: _join(bearer, ' "', tok, '"'), "ok": 1})),
                None,
                tok,
            ),
            (
                json.dumps(json.dumps({auth_k: _join(bearer, " ", tok, "\\"), "ok": 1})),
                None,
                tok,
            ),
            (
                _join("{\\'", auth_k, "\\': \\'", bearer, " ", tok, "\\'}"),
                _join("{\\'", auth_k, "\\': ", red, "}"),
                tok,
            ),
            (
                _join('{\\"', pauth_k, '\\": \\"', basic, " ", tok, '\\"}'),
                _join('{\\"', pauth_k, '\\": ', red, "}"),
                tok,
            ),
            (
                _join('{\\\\"', auth_k, '\\\\": \\\\"', bearer, " ", tok, '\\\\"}'),
                _join('{\\\\"', auth_k, '\\\\": ', red, "}"),
                tok,
            ),
            (
                _join('{\\"', auth_k, '\\": \\"', bearer, " ", tok, '\\", \\"', pauth_k, '\\": \\"', basic, " ", tok2, '\\"}'),
                _join('{\\"', auth_k, '\\": ', red, ', \\"', pauth_k, '\\": ', red, "}"),
                tok,
            ),
            (
                _join('{\\"', auth_k, '\\": \\"', bearer, " ", tok),
                _join('{\\"', auth_k, '\\": ', red),
                tok,
            ),
            (
                _join('{\\"', auth_k, '\\": \\"', red, " ", tok, '\\"}'),
                _join('{\\"', auth_k, '\\": ', red, "}"),
                tok,
            ),
            (
                _join('{\\"', auth_k, '\\": \\"', bearer, " ", red, " ", tok, '\\"}'),
                _join('{\\"', auth_k, '\\": ', red, "}"),
                tok,
            ),
            (
                _join('{\\"', auth_k, '\\": \\"', red, '\\" ', tok, "}"),
                _join('{\\"', auth_k, '\\": ', red, "}"),
                tok,
            ),
            (
                _join('{\\"', auth_k, '\\": ', red, " ", tok, "}"),
                _join('{\\"', auth_k, '\\": ', red, "}"),
                tok,
            ),
            (
                _join('{\\"', auth_k, '\\": \\"', dred, " ", tok, '\\"}'),
                _join('{\\"', auth_k, '\\": ', red, "}"),
                tok,
            ),
            (
                _join('{\\"', auth_k, '\\": ', dred, " ", tok, "}"),
                _join('{\\"', auth_k, '\\": ', red, "}"),
                tok,
            ),
            (
                _join('{\\"', pauth_k, '\\": \\"', dred, " ", tok, '\\"}'),
                _join('{\\"', pauth_k, '\\": ', red, "}"),
                tok,
            ),
            (
                _join('{\\"', auth_k, '\\": \\"', red, "] ", tok, '\\"}'),
                _join('{\\"', auth_k, '\\": ', red, "}"),
                tok,
            ),
            (
                _join('{"', auth_k, '": ', red, "] ", tok, "}"),
                _join('{"', auth_k, '": ', red, "}"),
                tok,
            ),
            (
                _join('{"', auth_k, '": ', dred, " ", tok, "}"),
                _join('{"', auth_k, '": ', red, "}"),
                tok,
            ),
            (
                _join('{"', auth_k, '": ', dred, "}"),
                _join('{"', auth_k, '": ', red, "}"),
                dred,
            ),
            (
                _join('{"', auth_k, '": ', red, "]}"),
                _join('{"', auth_k, '": ', red, "}"),
                "]]",
            ),
            (_join(bearer, " ", red, " ", tok), _join(bearer, " ", red), tok),
            (_join(basic, " ", red, " ", tok), _join(basic, " ", red), tok),
            (_join(token_s, " ", red, " ", tok), _join(token_s, " ", red), tok),
            (_join(digest, " ", red, " ", tok), _join(digest, " ", red), tok),
            (_join(hawk, " ", red, " ", tok), _join(hawk, " ", red), tok),
            (_join(oauth, " ", red, " ", tok), _join(oauth, " ", red), tok),
            (_join(bearer, " ", red, tok), _join(bearer, " ", red), tok),
            (_join(bearer, ' "', red, '" ', tok), _join(bearer, " ", red), tok),
            (_join(bearer, ' \\"', red, '\\" ', tok), _join(bearer, " ", red), tok),
            (_join(bearer, " ", dred, " ", tok), _join(bearer, " ", red), tok),
            (_join(bearer, " ", dred), _join(bearer, " ", red), dred),
            (_join(bearer, " ", red, "] ", tok), _join(bearer, " ", red), tok),
            (_join(bearer, " ", red, "]"), _join(bearer, " ", red), "]]"),
            (_join(bearer, " ", tred, " ", tok), _join(bearer, " ", red), tok),
            (
                _join('{"a": "', bearer, " ", red, " ", tok, '", "ok": 1}'),
                _join('{"a": "', bearer, " ", red, '", "ok": 1}'),
                tok,
            ),
            (
                _join('{\\"a\\": \\"', bearer, " ", red, " ", tok, '\\", \\"ok\\": 1}'),
                _join('{\\"a\\": \\"', bearer, " ", red, '\\", \\"ok\\": 1}'),
                tok,
            ),
            (
                _join('"', bearer, " ", red, '" ', tok),
                _join('"', bearer, " ", red),
                tok,
            ),
            (
                _join(bearer, " ", red, " ", tok, " | ok"),
                _join(bearer, " ", red, " | ok"),
                tok,
            ),
            (
                _join(bearer, " ", red, " ", tok, " Host: example.test"),
                _join(bearer, " ", red, " Host: example.test"),
                tok,
            ),
            (
                _join(bearer, " ", red, " ", tok, " ", bearer, " ", red, " ", tok2),
                _join(bearer, " ", red),
                tok,
            ),
            (_join(auth_h, red, "] ", tok), _join(auth_h, red), tok),
            (_join(auth_h, red, "]] ", tok), _join(auth_h, red), tok),
            (_join(auth_h, red, " ] ", tok), _join(auth_h, red), tok),
            (_join(auth_h, dred, " ", tok), _join(auth_h, red), tok),
            (_join(auth_h, tred, " ", tok), _join(auth_h, red), tok),
            (_join(auth_h, '"', red, '"] ', tok), _join(auth_h, red), tok),
            (_join(auth_h, red, "]"), _join(auth_h, red), "]]"),
            (_join(auth_h, red, "]]"), _join(auth_h, red), "]]"),
            (_join("[", auth_h, red, "] ", tok), _join("[", auth_h, red), tok),
            (_join("[", auth_h, dred, "] ", tok), _join("[", auth_h, red), tok),
            (_join(pauth_h, red, "] ", tok), _join(pauth_h, red), tok),
            (_join(auth_h, red, '], "ok": 1'), _join(auth_h, red, ', "ok": 1'), "]]"),
            (_join(auth_h, red, "] | ok"), _join(auth_h, red, " | ok"), "]]"),
            (_join(auth_h, red, "] Host: example.test"), _join(auth_h, red, " Host: example.test"), "]]"),
            (_join(auth_h, red, '}" ', tok), _join(auth_h, red), tok),
            (_join(auth_h, red, '}\\" ', tok), _join(auth_h, red), tok),
            (_join(auth_h, red, ', \\"', pauth_k, '\\": \\"', bearer, " ", tok, '\\"'), _join(auth_h, red, ', \\"', pauth_k, '\\": ', red), tok),
            (_join("[foo] ", auth_h, red, "] ", tok), _join("[foo] ", auth_h, red), tok),
        ]
        for inp, exp, needle in scrub_cases:
            out = qm._sanitize_text(inp)
            out2 = qm._sanitize_text(out)
            if exp is not None:
                self.assertEqual(out, exp, inp)
            self.assertNotIn(needle, out, inp)
            self.assertNotIn(tok2, out, inp)
            self.assertEqual(out, out2, inp)
            self.assertNotIn("]]", out, inp)

        preserve_cases = [
            _join('{\\"', auth_k, '\\": ', red, "}"),
            _join('{\\"', auth_k, '\\": ', red, ', \\"ok\\": 1}'),
            json.dumps(_join('{"', auth_k, '": ', red, "}")),
            _join('{"log": "{\\"', auth_k, '\\": ', red, '}", "ok": 1}'),
            _join(auth_h, red, '}"'),
            _join(auth_h, red, '}" "x": 1'),
            _join(bearer, " ", red),
            _join(bearer, " ", red, " | status=401"),
            _join(bearer, " ", red, " Host: example.test"),
            _join(bearer, " ", red, ', "ok": 1'),
            _join(bearer, " ", red, ', \\"ok\\": 1'),
            _join('{"a": "', bearer, " ", red, '", "ok": 1}'),
            _join('{\\"a\\": \\"', bearer, " ", red, '\\", \\"ok\\": 1}'),
            _join("headers=[", auth_h, red, "]"),
            _join("headers=[", auth_h, red, "] | ok"),
            _join("headers=[", auth_h, red, "] Host: a"),
            _join("headers=[", auth_h, red, ", Host: a]"),
            _join('[{"', auth_k, '": ', red, "}]"),
            _join("my-token ", red, " ok"),
            _join("X-Token ", red, " ok"),
        ]
        for inp in preserve_cases:
            self.assertEqual(qm._sanitize_text(inp), inp, inp)

        benches = [
            _join('{\\"', auth_k, '\\": \\"', bearer, " ", '\\"' * 10000, '\\"}'),
            _join(auth_h, red, "]] ") * 1800,
            _join(bearer, " ", red, " ") * 3500,
            _join(auth_h, red, '}" ') * 5000,
            _join(auth_h, red, "}") + '"' * 10000 + "tok",
            _join("[", auth_h, red, "]] ", "a" * 50000),
            _join(auth_h, "a", "\\" * 50000),
        ]
        for payload in benches:
            t0 = time.perf_counter()
            qm._sanitize_text(payload)
            self.assertLess(time.perf_counter() - t0, 0.1, repr(payload[:40]))

    def test_ansi_and_control_probes(self) -> None:
        cases = [
            ("\x1b[31mred\x1b[0m", "red"),
            ("\x1b[?25lhi\x1b[?25h", "hi"),
            ("\x1b[0 qok", "ok"),
            ("\x1b[31", ""),
            ("\x1b[31;1\x1b[0mok", "ok"),
            ("\x1b[31;1\x18ok", "ok"),
            ("\x1b[31;1\x1aok", "ok"),
            ("\x1b[31;1\nok", "\nok"),
            ("\x9b31mhi\x9b0m", "hi"),
            ("\x9b12", ""),
            ("\x9b12\x9b0mok", "ok"),
            ("\x1b]0;line1\nline2\x07ok", "ok"),
            ("\x1b]0;line1\nline2\x1b\\ok", "ok"),
            ("\x1b]0;line1\nline2\x9cok", "ok"),
            ("\x9d0;line1\nline2\x07ok", "ok"),
            ("\x1bPline1\nline2\x1b\\ok", "ok"),
            ("\x90dcs\x9cok", "ok"),
            ("\x1bXsos\x1b\\ok", "ok"),
            ("\x98sos\x9cok", "ok"),
            ("\x1b^pm\x1b\\ok", "ok"),
            ("\x9epm\x9cok", "ok"),
            ("\x1b_apc\x1b\\ok", "ok"),
            ("\x9fapc\x9cok", "ok"),
            ("\x1b/def", "/def"),
            ("\x1b(Bhi", "hi"),
            ("a\x00b\x07c\x08d\x0be\x0cf\rg\x7fh\x80i\x85j\x9ck", "abcdefghijk"),
        ]
        self.assertGreaterEqual(len(cases), 22)
        for inp, exp in cases:
            self.assertEqual(qm._sanitize_text(inp), exp, repr(inp))

    def test_preservation_probes(self) -> None:
        cases = [
            "[::1]:8080/@alice/repo",
            "intranet:8080/@alice/repo",
            "@alice/repo",
            "https://example.test/@alice/repo",
            "Unauthorized: bad",
            "#section-2",
            "?page=2&sort=asc",
        ]
        self.assertEqual(len(cases), 7)
        for inp in cases:
            self.assertEqual(qm._sanitize_text(inp), inp, inp)

    def test_50k_linear_time_benchmarks(self) -> None:
        import time

        pem_b = _join("-----", "BEGIN ")
        auth_h = _join("Author", "ization: ")
        benches = [
            ("comma_urls_50k", "https://a.test/x," * 3000),
            ("semi_urls_50k", "https://u:p@a.test/x;" * 2400),
            ("comma_auth_urls_50k", "https://u:p@a.test/x," * 2400),
            ("at_slash_50k", "a@b.test/" * 5556),
            ("pct25_50k", "%25" * 16667),
            ("qf_50k", "?a=1&" * 10000),
            ("pem_begin_5950", pem_b * 5950),
            ("pem_begin_space_5950", (pem_b + " ") * 5000),
            ("ansi_csi_50k", "\x1b[31m" * 10000),
            ("ansi_unterm_csi_50k", "\x1b[" + "1;" * 25000),
            ("auth_50k", auth_h * 3500),
            ("matrix_50k", ";a=1" * 12500),
            ("nested_scheme_50k", "a://" * 12500),
            ("plain_50k", "hello world " * 4200),
            ("pct_mixed_50k", "a%25b" * 10000),
            ("slash_at_50k", "/@alice/repo " * 3900),
            ("amp_kv_50k", "a=1&" * 12500),
            ("colon_50k", "k:v " * 12500),
        ]
        self.assertEqual(len(benches), 18)
        for name, payload in benches:
            t0 = time.perf_counter()
            qm._sanitize_text(payload)
            elapsed = time.perf_counter() - t0
            self.assertLess(elapsed, 0.1, f"{name} took {elapsed:.4f}s")


if __name__ == "__main__":
    unittest.main()
