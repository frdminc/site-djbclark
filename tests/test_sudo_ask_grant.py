"""roles/sudo_ask_grant: the root helper's policy and grant-file checks, the sudo-ask client's
window path, and the setup script's read-only modes.

Nothing here touches the live privileged boundary. The helper is loaded in-process and its hard-coded
paths are patched to a temp directory (the installed file has no hook for that: no env var, no
argument). The client runs as a PATCHED COPY whose sudo, osascript, helper and hermes-ping are
absolute-path fakes (never rely on PATH order: the shell startup reorders it). The setup script runs
only --print and --check, plus the --live guard's refusals and a temp-dir fake.
"""

from __future__ import annotations

import ctypes
import importlib.machinery
import importlib.util
import json
import os
import pathlib
import re
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[1]
HELPER = ROOT / "roles" / "sudo_ask_grant" / "files" / "sudo-ask-granted"
SETUP = ROOT / "roles" / "sudo_ask_grant" / "files" / "sudo-ask-grant-setup.sh"
CLIENT = ROOT / "bin" / "sudo-ask"
PATH = "/usr/bin:/bin:/usr/sbin:/sbin"

_loader = importlib.machinery.SourceFileLoader("sudo_ask_granted", str(HELPER))
_spec = importlib.util.spec_from_loader(_loader.name, _loader)
assert _spec
mod = importlib.util.module_from_spec(_spec)
_loader.exec_module(mod)
REAL_UNIFIED_LOG = mod.unified_log
REAL_AUDIT_ROOTS = mod.AUDIT_ROOTS
REAL_AUDIT_HOME_SUBDIRS = mod.AUDIT_HOME_SUBDIRS
REAL_AUDIT_VOLUMES = mod.AUDIT_VOLUMES


macos_only = unittest.skipUnless(
    sys.platform == "darwin",
    "macOS-only: needs defaults, diskutil, dscl, launchctl, libSystem or the macOS sudo listing",
)


class GrantBase(unittest.TestCase):
    """A temp 'boundary': grant dir, grant file and log under a temp prefix."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = pathlib.Path(self.tmp.name) / "state"
        self.dir.mkdir(mode=0o755)
        os.chmod(self.dir, 0o755)
        self.work = pathlib.Path(self.tmp.name) / "work"
        self.work.mkdir()
        patches = {
            "GRANT_DIR": str(self.dir),
            "GRANT_FILE": str(self.dir / "grant"),
            "LOG_FILE": str(pathlib.Path(self.tmp.name) / "grant.log"),
            "OWNER_UID": os.getuid(),
            "INVOKER_UID": os.getuid() or 501,   # the user whose writable paths prompt
            "GRANTED_EPOCH": None,
            "LAUNCH_DIRS": (str(pathlib.Path(self.tmp.name) / "launch"),),
            "AUDIT_ROOTS": (),
            "AUDIT_VOLUMES": str(pathlib.Path(self.tmp.name) / "no-volumes"),
            "AUDIT_STAMP": str(self.dir / "audit-stamp"),
            "unified_log": lambda line: None,   # never write the real unified log from a test
        }
        for k, v in patches.items():
            p = mock.patch.object(mod, k, v)
            p.start()
            self.addCleanup(p.stop)
        self.now = int(time.time())

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def put(self, expires_in=3600, granted_ago=0, dur=None, mode=0o644, **over):
        gra = self.now - granted_ago
        exp = self.now + expires_in
        d = {"expires_utc": mod.iso(exp), "granted_utc": mod.iso(gra),
             "granted_by_uid": 501, "duration_s": dur if dur is not None else exp - gra,
             "nonce": "ab" * 16}
        d.update(over)
        f = self.dir / "grant"
        f.write_text(json.dumps(d))
        os.chmod(f, mode)

    def read(self):
        return mod.read_grant(self.now)


class DurationTests(unittest.TestCase):
    def test_accepted(self) -> None:
        for text, secs in {"30m": 1800, "2h": 7200, "8h": 28800, "24h": 86400, "1d": 86400,
                           "60s": 60, "1440m": 86400, "008h": 28800}.items():
            with self.subTest(text=text):
                self.assertEqual(mod.parse_duration(text), secs)

    def test_refused(self) -> None:
        for text in ["25h", "1441m", "2d", "0m", "59s", "8", "h", "-1h", "8H", "1.5h", "", "8h ",
                     "8 h", "999999d", "0x10m", "1h30m", "∞"]:
            with self.subTest(text=text), self.assertRaises(ValueError):
                mod.parse_duration(text)


class GrantFileTests(GrantBase):
    def test_valid_window_is_open(self) -> None:
        self.put()
        ok, why, d = self.read()
        self.assertTrue(ok, why)
        self.assertEqual(d["remaining_s"], 3600)

    def test_missing_is_closed(self) -> None:
        ok, why, _ = self.read()
        self.assertFalse(ok)
        self.assertIn("no window", why)

    def test_expired_is_closed(self) -> None:
        self.put(expires_in=-5, granted_ago=3605)
        ok, why, _ = self.read()
        self.assertFalse(ok)
        self.assertIn("expired", why)

    def test_future_dated_grant_is_closed(self) -> None:
        self.put(expires_in=86400 + 3600, granted_ago=-3600)  # granted an hour from now
        self.assertFalse(self.read()[0])
        # only the future stamp is wrong: 60 s long, expires within 24 h, granted an hour from now
        self.put(expires_in=3660, granted_ago=-3600, dur=60)
        ok, why, _ = self.read()
        self.assertFalse(ok)
        self.assertIn("future", why)

    def test_expiry_more_than_24h_out_is_closed(self) -> None:
        # granted just inside the clock slack, 24h long: expires > 24h from now
        self.put(expires_in=86400 + 100, granted_ago=-100)
        ok, why, _ = self.read()
        self.assertFalse(ok)
        self.assertIn("24h", why)

    def test_impossible_duration_is_closed(self) -> None:
        self.put(expires_in=90000, granted_ago=0)  # 25 h
        self.assertFalse(self.read()[0])
        self.put(dur=7200, expires_in=3600)  # duration does not match the stamps
        self.assertFalse(self.read()[0])

    def test_wrong_owner_is_closed(self) -> None:
        self.put()
        with mock.patch.object(mod, "OWNER_UID", os.getuid() + 1):
            self.assertFalse(self.read()[0])

    def test_group_or_world_writable_file_is_closed(self) -> None:
        for m in (0o664, 0o646, 0o666):
            with self.subTest(mode=oct(m)):
                self.put(mode=m)
                self.assertFalse(self.read()[0])

    def test_writable_dir_is_closed(self) -> None:
        self.put()
        os.chmod(self.dir, 0o775)
        ok, why, _ = self.read()
        self.assertFalse(ok)
        self.assertIn("dir", why)

    def test_symlinked_grant_is_closed(self) -> None:
        self.put()
        real = self.dir / "real"
        (self.dir / "grant").rename(real)
        os.symlink(real, self.dir / "grant")
        self.assertFalse(self.read()[0])

    def test_damaged_files_are_closed(self) -> None:
        for body in ["", "not json", "[]", '{"expires_utc": 5}', "x" * 5000]:
            with self.subTest(body=body[:10]):
                f = self.dir / "grant"
                f.write_text(body)
                os.chmod(f, 0o644)
                self.assertFalse(self.read()[0])

    def test_write_grant_round_trips(self) -> None:
        d = mod.write_grant(1800, self.now, 501)
        f = self.dir / "grant"
        self.assertEqual(stat.S_IMODE(f.stat().st_mode), 0o644)
        ok, why, data = self.read()
        self.assertTrue(ok, why)
        self.assertEqual(data["duration_s"], 1800)
        self.assertEqual(data["granted_by_uid"], 501)
        self.assertEqual(d["expires_utc"], data["expires_utc"])
        self.assertEqual(list(self.dir.glob(".grant.*")), [])


class PolicyTests(GrantBase):
    def check(self, argv, cwd=None):
        return mod.evaluate(argv, str(cwd or self.work), PATH)

    def assertDenied(self, argv, cwd=None):
        self.assertIsNotNone(self.check(argv, cwd), "should be refused: %r" % (argv,))

    def assertAllowed(self, argv, cwd=None):
        self.assertIsNone(self.check(argv, cwd), "should run: %r" % (argv,))

    def test_listed_programs(self) -> None:
        for argv in (["visudo"], ["visudo", "-c"], ["csrutil", "status"], ["nvram", "-p"],
                     ["tccutil", "reset", "All"], ["fdesetup", "status"], ["systemsetup", "-getdate"]):
            with self.subTest(argv=argv):
                self.assertDenied(argv)

    @macos_only
    def test_diskutil(self) -> None:
        for v in ("eraseDisk", "eraseVolume", "erase", "eraseDisk", "secureErase", "zeroDisk",
                  "partitionDisk", "reformat"):
            with self.subTest(verb=v):
                self.assertDenied(["diskutil", v, "x", "disk9"])
        self.assertDenied(["diskutil", "apfs", "deleteVolume", "disk3s1"])
        self.assertDenied(["diskutil"])
        self.assertAllowed(["diskutil", "list"])
        self.assertAllowed(["diskutil", "apfs", "list"])

    def test_rm_class(self) -> None:
        for argv in (["rm", "-rf", "/"], ["rm", "-fr", "/usr"], ["rm", "-r", "/Users"],
                     ["rm", "-Rf", "/private/etc"], ["rm", "-rf", "--no-preserve-root", "/tmp/x"],
                     ["rm", "-rf", "/System"], ["chmod", "-R", "777", "/"], ["chown", "-R", "x", "/Users"]):
            with self.subTest(argv=argv):
                self.assertDenied(argv)
        victim = self.work / "junk"
        victim.mkdir()
        self.assertAllowed(["rm", "-rf", str(victim)])

    def test_protected_paths(self) -> None:
        for p in ("/etc/sudoers", "/etc/sudoers.d/x", "/private/etc/sudoers.d", "/etc/pam.d/sudo", "/usr/local/lib/security/pam_u2f.so", "/etc/u2f_mappings",
                  "/etc/SmartcardLogin.plist", "/Library/Preferences/com.apple.security.smartcard.plist",
                  "/ETC/Sudoers.D/x", "/etc/../etc/sudoers", "/var/db/sudo-ask/grant",
                  "/usr/local/libexec/sudo-ask-granted", "/usr/local/libexec/sudo-secretspec",
                  "/usr/local/libexec/anything", "/var/log/sudo-ask-grant.log",
                  "/Library/Application Support/com.apple.TCC/TCC.db",
                  "/Users/someone/Library/Application Support/com.apple.TCC/TCC.db",
                  "/Users/someone/Library/Keychains/login.keychain-db", "/var/db/dslocal/nodes/Default"):
            for prog in (["touch"], ["chmod", "777"], ["cp", str(self.work / "x")], ["rm"], ["tee"]):
                with self.subTest(path=p, prog=prog[0]):
                    self.assertDenied(prog + [p])

    def test_protected_paths_match_case_insensitively(self) -> None:
        # APFS is case-insensitive by default; these carry none of the tripwire words
        for p in ("/PRIVATE/ETC/SUDO.CONF", "/Usr/Local/LibExec/helper", "/USR/LIB/PAM/x"):
            with self.subTest(path=p):
                self.assertDenied(["touch", p])

    @macos_only
    def test_ancestors_of_protected_paths(self) -> None:
        for p in ("/etc", "/usr/local", "/var/db", "/"):
            with self.subTest(path=p):
                self.assertDenied(["chmod", "-R", "777", p])
        self.assertAllowed(["ls", "-la", "/usr/local"])

    def test_reading_protected_paths_is_allowed(self) -> None:
        self.assertAllowed(["ls", "/etc/sudoers.d"])
        self.assertAllowed(["cat", "/etc/pam.d/sudo"])
        self.assertAllowed(["grep", "x", "/etc/sudoers"])

    def test_relative_path_in_protected_cwd(self) -> None:
        self.assertDenied(["touch", "sudoers.d/x"], cwd="/private/etc")
        self.assertDenied(["touch", "x"], cwd="/private/etc/pam.d")

    def test_symlink_to_listed_program(self) -> None:
        link = self.work / "harmless"
        os.symlink("/usr/sbin/visudo", link)
        self.assertDenied([str(link)])
        link2 = self.work / "target"
        os.symlink("/etc/sudoers.d", link2)
        self.assertDenied(["touch", str(link2 / "x")])

    @macos_only
    def test_user_and_keychain_changes(self) -> None:
        self.assertDenied(["dscl", ".", "-create", "/Users/x"])
        self.assertDenied(["dscl", ".", "-append", "/Groups/admin", "GroupMembership", "x"])
        self.assertDenied(["dscl", "."])
        self.assertAllowed(["dscl", ".", "-read", "/Users/root", "UniqueID"])
        self.assertDenied(["dseditgroup", "-o", "edit", "-a", "x", "-t", "user", "admin"])
        self.assertDenied(["sysadminctl", "-addUser", "x"])
        self.assertDenied(["security", "delete-keychain", "x"])
        self.assertDenied(["security", "set-keychain-password"])
        self.assertAllowed(["security", "find-identity"])

    def test_date_and_dd(self) -> None:
        self.assertDenied(["date", "112212002026"])
        self.assertAllowed(["date", "+%s"])
        self.assertDenied(["dd", "if=/dev/zero", "of=/dev/disk3"])

    def test_wrappers_are_unwrapped(self) -> None:
        for argv in (["env", "visudo"], ["env", "-i", "A=1", "visudo"], ["nice", "-n", "5", "visudo"],
                     ["nohup", "visudo"], ["time", "visudo"], ["timeout", "5", "visudo"],
                     ["sudo", "-u", "root", "visudo"], ["env", "nice", "env", "visudo"],
                     ["env", "-S", "visudo -c"], ["command", "visudo"],
                     ["sh", "-c", "visudo"], ["bash", "-c", "rm -rf /etc/sudoers.d"],
                     ["bash", "-lc", "echo hi; visudo"], ["sh", "-c", "echo hi && csrutil disable"],
                     ["sh", "-c", "ls | tee /etc/sudoers.d/x"], ["sh", "-c", "echo x > /etc/sudoers.d/y"],
                     ["sh", "-c", "echo x >> /etc/pam.d/sudo"],
                     ["sh", "-c", "sh -c 'visudo'"], ["env", "sh", "-c", "bash -c 'visudo'"],
                     ["find", "/etc", "-delete"], ["find", "/tmp", "-exec", "visudo", "{}", ";"],
                     ["find", "/", "-name", "x", "-exec", "rm", "{}", "+"],
                     ["find", ".", "-fprint", "/etc/sudoers.d/x"]):
            with self.subTest(argv=argv):
                self.assertDenied(argv)

    def test_unparseable_wrappers_fall_back_to_the_prompt(self) -> None:
        for text in ("echo $(visudo)", "echo `visudo`", "rm -rf /etc/sudo*", "ls {a,b}", "cd /etc && rm x",
                     "eval visudo", "for i in 1; do visudo; done", "echo hi\nvisudo", "(visudo)",
                     "x=1; $x", "PATH=/tmp/x ls", "cat <<EOF\nx\nEOF", "echo ~/x", "source /tmp/x",
                     "echo 'unterminated", "echo x >", "sudo -s"):
            with self.subTest(text=text):
                self.assertDenied(["sh", "-c", text])
        self.assertDenied(["sh"])
        self.assertDenied(["bash", "-s"])
        self.assertDenied(["env", "-S", "echo ${HOME}"])
        self.assertDenied(["env", "-S", "echo 'x"])
        self.assertDenied(["xargs", "rm"])
        self.assertDenied(["find", ".", "-exec", "rm", "{}"])  # no terminator
        self.assertDenied(["env", "PATH=/tmp/x", "ls"])
        self.assertDenied(["env", "-P", "/tmp", "ls"])

    def test_inline_interpreters_prompt(self) -> None:
        for argv in (["python3", "-c", "print(1)"], ["perl", "-e", "1"], ["ruby", "-e", "1"],
                     ["osascript", "-e", "beep"], ["python3"]):
            with self.subTest(argv=argv):
                self.assertDenied(argv)

    @macos_only
    def test_ordinary_commands_run(self) -> None:
        f = self.work / "a"
        f.write_text("x")
        for argv in (["ls", "-la", str(self.work)], ["echo", "hi"], ["touch", str(self.work / "b")],
                     ["cp", str(f), str(self.work / "c")], ["env", "FOO=1", "echo", "hi"],
                     ["sh", "-c", "echo hi; ls -l"], ["sh", "-c", "echo hi > " + str(self.work / "out")],
                     ["bash", "-lc", "cat " + str(f) + " | wc -l"], ["find", ".", "-name", "a"],
                     ["find", str(self.work), "-name", "a", "-exec", "cat", "{}", ";"],
                     ["xargs", "-n1", "echo"], ["launchctl", "list"], ["nice", "-n", "5", "ls"],
                     ["env", "-S", "echo hi"], ["mkdir", "-p", str(self.work / "d" / "e")],
                     ["timeout", "5", "ls"], ["sudo", "-n", "ls"], ["find", "-L", ".", "-name", "a"],
                     ["dseditgroup", "-o", "read", "admin"], ["crontab", "-l"]):
            with self.subTest(argv=argv):
                self.assertAllowed(argv)

    def test_unknown_program(self) -> None:
        self.assertDenied(["no-such-program-xyz"])
        self.assertDenied(["./nothing-here"])

    # ---- ruling 1: code the invoking user can change prompts, even inside a window

    def test_agent_writable_scripts_and_programs_prompt(self) -> None:
        f = self.work / "a"
        f.write_text("print(1)\n")
        copy = self.work / "g"
        copy.write_text(HELPER.read_text())
        copy.chmod(0o755)
        mine = self.work / "echo"
        mine.write_bytes(pathlib.Path("/bin/echo").read_bytes())
        mine.chmod(0o755)
        for argv in (["python3", str(f)], ["sh", str(f)], ["bash", str(f)], ["perl", str(f)], [str(mine), "hi"],
                     ["python3", "-IS", str(copy), "grant", "24h"],       # MED-3: a copy of the helper in ~/g
                     ["python3", str(copy), "grant", "24h"], ["env", "python3", str(f)],
                     ["nice", "sh", str(f)], ["sh", "-c", "python3 " + str(f)],
                     ["python3", "/dev/stdin"], ["python3", "-"], ["python3", "-m", "http.server"],
                     ["python3", "-mhttp.server"], ["python3", "-Im", "pdb"], ["perl", "-M/tmp/x", str(f)],
                     ["sh", "/dev/stdin"], ["bash", "/dev/fd/0"]):
            with self.subTest(argv=argv):
                self.assertDenied(argv)

    def test_root_owned_scripts_and_system_tools_run(self) -> None:
        rc = pathlib.Path("/etc/rc.common")
        if not rc.is_file():
            self.skipTest("no /etc/rc.common here")
        self.assertAllowed(["sh", str(rc)])      # control: the script check is not just refusing everything
        self.assertAllowed(["ls", "/usr/bin"])
        self.assertAllowed(["perl", "-MPOSIX", str(rc)])

    def test_unknown_invoker_prompts_for_everything(self) -> None:
        for uid in (None, 0):
            with self.subTest(uid=uid), mock.patch.object(mod, "INVOKER_UID", uid):
                self.assertDenied(["ls"])
                self.assertDenied(["echo", "hi"])

    def test_agent_writable_places(self) -> None:
        for p in ("/tmp/x", "/private/tmp/x/y", "/var/folders/zz/T/x", "/private/var/tmp/x", "/TMP/X", str(self.work)):
            with self.subTest(p=p):
                self.assertTrue(mod.agent_writable(p))
        self.assertFalse(mod.agent_writable("/usr/bin/true"))
        self.assertFalse(mod.agent_writable("/bin/ls"))

    def test_agent_writable_group_and_world_bits(self) -> None:
        def fake_stat(path):
            if path == "/srv/shared":
                return os.stat_result((0o40775, 1, 1, 1, 0, 20, 0, 0, 0, 0))
            if path == "/srv/open":
                return os.stat_result((0o40777, 1, 1, 1, 0, 0, 0, 0, 0, 0))
            if path == "/srv/mine":
                return os.stat_result((0o40755, 1, 1, 1, mod.INVOKER_UID, 0, 0, 0, 0, 0))
            return os.stat_result((0o40755, 1, 1, 1, 0, 0, 0, 0, 0, 0))
        plain = mock.Mock(f_flag=0)
        with mock.patch.object(mod.os, "stat", fake_stat), mock.patch.object(mod.os, "statvfs", return_value=plain), \
                mock.patch.object(mod, "_user_groups", return_value={20, 501}):
            self.assertTrue(mod.agent_writable("/srv/shared/tool"))
            self.assertTrue(mod.agent_writable("/srv/open/tool"))
            self.assertTrue(mod.agent_writable("/srv/mine/tool"))
            self.assertFalse(mod.agent_writable("/srv/other/tool"))
        with mock.patch.object(mod.os, "stat", fake_stat), mock.patch.object(mod.os, "statvfs", return_value=plain), \
                mock.patch.object(mod, "_user_groups", return_value={501}):
            self.assertFalse(mod.agent_writable("/srv/shared/tool"))   # group-writable, but not the user's group
        with mock.patch.object(mod.os, "stat", fake_stat), mock.patch.object(mod, "_user_groups", return_value=None):
            self.assertTrue(mod.agent_writable("/srv/other/tool"))     # cannot tell: prompt

    def test_make_and_git_read_code_from_the_working_directory(self) -> None:
        self.assertDenied(["make"], cwd=self.work)
        self.assertDenied(["git", "status"], cwd=self.work)
        self.assertAllowed(["git", "--version"], cwd="/usr")

    # ---- adversary round 1, LOW findings

    def test_a_link_named_like_a_read_only_tool_is_judged_by_its_target(self) -> None:
        link = self.work / "cat"
        os.symlink("/bin/cp", link)
        with mock.patch.object(mod, "agent_writable", return_value=False):   # isolate LOW-1 from ruling 1
            self.assertDenied([str(link), str(self.work / "a"), "/etc/sudoers.d/x"])
            self.assertDenied([str(link), "x"], cwd="/private/etc/pam.d")
            self.assertAllowed(["/bin/cat", "/etc/sudoers.d"])

    def test_hash_and_dollar_in_shell_text_prompt(self) -> None:
        for text in ("echo a#b", "echo hi # visudo", "echo $HOME", "ls $X", "cat /etc/$Y", "echo ${x}", "echo $1"):
            with self.subTest(text=text):
                self.assertDenied(["sh", "-c", text])

    def test_find_f_and_follow_links(self) -> None:
        self.assertDenied(["find", "-f", "/etc/sudoers.d", "-delete"])
        self.assertDenied(["find", "-f", "/etc", "-exec", "rm", "{}", ";"])
        self.assertDenied(["find", "-L", str(self.work), "-delete"])
        self.assertDenied(["find", "-H", str(self.work), "-exec", "ls", "{}", ";"])

    def test_root_owned_files_with_other_hard_links_prompt(self) -> None:
        def lstat(nlink):
            return lambda p: os.stat_result((0o100644, 1, 1, nlink, 0, 0, 0, 0, 0, 0))
        with mock.patch.object(mod.os, "lstat", lstat(2)):
            self.assertDenied(["touch", "anything"])
        with mock.patch.object(mod.os, "lstat", lstat(1)):
            self.assertAllowed(["touch", "anything"])

    @macos_only
    def test_every_dseditgroup_operation_is_checked(self) -> None:
        self.assertDenied(["dseditgroup", "-o", "read", "-o", "edit", "-a", "x", "-t", "user", "admin"])
        self.assertDenied(["dseditgroup", "-o", "edit", "-o", "read", "-a", "x", "admin"])
        self.assertAllowed(["dseditgroup", "-o", "checkmember", "-m", "x", "admin"])

    @macos_only
    def test_persistence_paths_are_protected(self) -> None:
        for p in ("/Library/LaunchDaemons/x.plist", "/Library/LaunchAgents/x.plist", "/Library/StartupItems/x",
                  "/etc/periodic/daily/999.x", "/etc/paths", "/etc/paths.d/x", "/etc/zshenv", "/etc/zprofile",
                  "/etc/zshrc", "/etc/profile", "/etc/bashrc", "/var/root/.zshrc", "/var/root", "/etc/ssh/sshd_config",
                  "/usr/lib/cron/tabs/root", "/var/at/tabs/root", "/etc/ld.so.conf",
                  "/Library/Security/SecurityAgentPlugins/x"):
            for prog in (["touch"], ["tee"], ["cp", str(self.work / "x")], ["chmod", "777"]):
                with self.subTest(path=p, prog=prog[0]):
                    self.assertDenied(prog + [p])
        self.assertAllowed(["ls", "/etc/paths.d"])
        self.assertAllowed(["touch", str(self.work / "pathsfoo")])

    @macos_only
    def test_launchctl_and_crontab_that_run_things(self) -> None:
        for argv in (["launchctl", "bootstrap", "system", "/x.plist"], ["launchctl", "load", "-w", "/x.plist"],
                     ["launchctl", "enable", "system/x"], ["launchctl", "submit", "-l", "x", "--", "/bin/sh"],
                     ["launchctl", "kickstart", "system/x"], ["launchctl", "asuser", "501", "/bin/sh"],
                     ["crontab", "-u", "root", "/x"], ["crontab", "/x"], ["crontab", "-e"], ["crontab", "-r"]):
            with self.subTest(argv=argv):
                self.assertDenied(argv)
        self.assertAllowed(["launchctl", "list"])
        self.assertAllowed(["launchctl", "print", "system"])

    # ---- adversary round 2: MED-3 (persistence), LOWs, and the MED-2 items that hold under either choice

    def test_setuid_and_setgid_are_refused(self) -> None:
        f = self.work / "rs"
        f.write_text("x")
        for argv in (["chmod", "4755", str(f)], ["chmod", "04755", str(f)], ["chmod", "2755", str(f)], ["chmod", "6755", str(f)],
                     ["chmod", "-R", "4755", str(f)], ["chmod", "u+s", str(f)], ["chmod", "+s", str(f)],
                     ["chmod", "g+s,o+r", str(f)], ["chmod", "a=rwxs", str(f)], ["chmod", "--", "4755", str(f)],
                     ["install", "-m", "4755", str(f), str(self.work / "o")], ["install", "-m4755", str(f), str(self.work / "o")],
                     ["install", "--mode=u+s", str(f), str(self.work / "o")],
                     ["rsync", "--chmod=u+s", str(f), str(self.work / "o")],
                     ["sh", "-c", "chmod 4755 " + str(f)], ["find", str(self.work), "-exec", "chmod", "4755", "{}", ";"]):
            with self.subTest(argv=argv):
                self.assertDenied(argv)
        for argv in (["chmod", "755", str(f)], ["chmod", "0644", str(f)], ["chmod", "u+x", str(f)], ["chmod", "-R", "go-w", str(f)],
                     ["install", "-m", "755", str(f), str(self.work / "o")]):
            with self.subTest(argv=argv):
                self.assertAllowed(argv)

    @macos_only
    def test_copying_a_setuid_file_is_refused(self) -> None:
        f = self.work / "suid"
        f.write_text("x")
        os.chmod(f, 0o4755)
        plain = self.work / "plain"
        plain.write_text("x")
        for prog in ("cp", "ditto", "rsync", "mv", "install", "tar", "pax", "cpio", "scp"):
            with self.subTest(prog=prog):
                self.check([prog, str(f), str(self.work / "o")])  # program may not exist here: only the reason matters below
        for argv in (["cp", "-p", str(f), str(self.work / "o")], ["cp", str(f), str(self.work / "o")],
                     ["ditto", str(f), str(self.work / "o")], ["rsync", "-a", str(f), str(self.work / "o")],
                     ["mv", str(f), str(self.work / "o")]):
            with self.subTest(argv=argv):
                self.assertIn("setuid", self.check(argv) or "")
        self.assertAllowed(["cp", "-p", str(plain), str(self.work / "o")])

    def test_usr_local_bin_and_privileged_helper_tools_are_protected(self) -> None:
        for p in ("/usr/local/bin/determinate-nixd", "/usr/local/bin/g", "/Library/PrivilegedHelperTools/com.teamviewer.Helper",
                  "/opt/sudo-secretspec-test/x", "/Library/Preferences/com.apple.loginwindow.plist"):
            for prog in (["cp", str(self.work / "x")], ["ditto", str(self.work / "x")], ["tee"], ["touch"]):
                with self.subTest(path=p, prog=prog[0]):
                    self.assertDenied(prog + [p])
        self.assertAllowed(["ls", "/usr/local/bin"])

    @macos_only
    def test_defaults_write_to_the_login_window_is_refused(self) -> None:
        for argv in (["defaults", "write", "/Library/Preferences/com.apple.loginwindow", "LoginHook", "/x"],
                     ["defaults", "write", "com.apple.loginwindow", "LogoutHook", "/x"],
                     ["defaults", "delete", "com.apple.loginwindow"]):
            with self.subTest(argv=argv):
                self.assertDenied(argv)
        self.assertAllowed(["defaults", "read", "com.apple.loginwindow"])

    def test_launchd_program_targets_are_protected(self) -> None:
        d = pathlib.Path(mod.LAUNCH_DIRS[0])
        d.mkdir()
        target = self.work / "daemon-bin"
        target.write_text("x")
        helper_script = self.work / "daemon.sh"
        helper_script.write_text("x")
        (d / "x.plist").write_bytes(__import__("plistlib").dumps(
            {"Label": "x", "ProgramArguments": [str(target), "--flag", "relative"]}))
        (d / "y.plist").write_bytes(__import__("plistlib").dumps(
            {"Label": "y", "Program": "/bin/sh", "ProgramArguments": ["/bin/sh", str(helper_script)]}))
        (d / "broken.plist").write_text("not a plist")
        mod._LAUNCH_CACHE["key"] = None
        for p in (target, helper_script, d / "x.plist"):
            for prog in (["cp", str(self.work / "a")], ["tee"], ["touch"]):
                with self.subTest(path=str(p), prog=prog[0]):
                    self.assertDenied(prog + [str(p)])
        self.assertAllowed(["touch", str(self.work / "unrelated")])
        self.assertAllowed(["cat", str(target)])

    def test_a_link_to_a_guarded_path_is_judged_by_where_it_leads(self) -> None:   # LOW-1a
        link = self.work / "ss"
        os.symlink("/usr/local/libexec/sudo-secretspec", link)
        self.assertDenied(["cp", str(self.work / "a"), str(link)])
        self.assertDenied(["tee", str(link)])
        link2 = self.work / "ss2"
        os.symlink("/usr/local/bin/sudo-secretspec", link2)
        self.assertDenied(["cp", str(self.work / "a"), str(link2)])

    def test_a_link_into_a_tripwire_name_is_judged_by_its_target(self) -> None:   # LOW-1a, realpath side
        d = self.work / "secretspec-data"
        d.mkdir()
        (d / "f").write_text("x")
        link = self.work / "innocent"
        os.symlink(d / "f", link)
        self.assertDenied(["cp", str(self.work / "a"), str(link)])
        self.assertAllowed(["touch", str(self.work / "plain-file")])

    def test_changed_since_grant_looks_at_ctime_and_mtime_and_scripts(self) -> None:   # MED-2 B1
        import types
        f = self.work / "s.py"
        f.write_text("x")
        with mock.patch.object(mod, "agent_writable", return_value=False), mock.patch.object(mod, "GRANTED_EPOCH", 1):
            self.assertIn("changed after the window", mod.script_problem(str(f), "/"))
        old, new = 1000.0, time.time() + 1000
        for st, want in ((dict(st_ctime=new, st_mtime=old), True), (dict(st_ctime=old, st_mtime=new), True),
                         (dict(st_ctime=old, st_mtime=old), False)):
            with self.subTest(st=st), mock.patch.object(mod, "GRANTED_EPOCH", time.time()), \
                    mock.patch.object(mod.os, "stat", return_value=types.SimpleNamespace(**st)):
                self.assertEqual(mod.changed_since_grant("/x"), want)

    def test_hard_linked_files_owned_by_someone_else_prompt(self) -> None:   # LOW-1b
        def lstat(uid, nlink):
            return lambda p: os.stat_result((0o100644, 1, 1, nlink, uid, 0, 0, 0, 0, 0))
        with mock.patch.object(mod.os, "lstat", lstat(333, 2)):   # a service account's file (_sudo_secretspec)
            self.assertDenied(["touch", "anything"])
        with mock.patch.object(mod.os, "lstat", lstat(mod.INVOKER_UID, 2)):   # the user's own hard links are theirs
            self.assertAllowed(["touch", "anything"])

    def test_launchctl_bsexec_and_the_wrappers_that_run_anything(self) -> None:   # MED-2 B2
        for argv in (["launchctl", "bsexec", "1", "/bin/sh", "x"], ["taskpolicy", "-b", "ls"], ["sandbox-exec", "-n", "no-network", "ls"],
                     ["xcrun", "ls"]):
            with self.subTest(argv=argv):
                self.assertDenied(argv)

    def test_files_changed_since_the_grant_prompt(self) -> None:   # MED-2 B1
        with mock.patch.object(mod, "GRANTED_EPOCH", 4102444800):    # year 2100: nothing has changed since
            self.assertAllowed(["ls", "/usr/bin"])
        with mock.patch.object(mod, "GRANTED_EPOCH", 1):             # long ago: everything has
            self.assertDenied(["ls", "/usr/bin"])
            self.assertDenied(["sh", "/etc/rc.common"])
        with mock.patch.object(mod, "GRANTED_EPOCH", None):
            self.assertAllowed(["ls", "/usr/bin"])

    def test_a_script_is_run_by_the_realpath_that_was_judged(self) -> None:   # MED-2 B4
        real = self.work / "real.py"
        real.write_text("print(1)\n")
        link = self.work / "link.py"
        os.symlink(real, link)
        with mock.patch.object(mod, "agent_writable", return_value=False):
            self.assertAllowed(["python3", str(link)])
            self.assertEqual(mod.CHECKED_ARGS, {str(link): os.path.realpath(real)})
            mod.evaluate(["ls"], str(self.work), PATH)   # a new top-level check starts from nothing
            self.assertEqual(mod.CHECKED_ARGS, {})

    def test_nosuid_volumes_and_the_kernels_view_count_as_writable(self) -> None:   # LOW-4 / MED-2 B5
        real = "/usr/bin/true"
        with mock.patch.object(mod.os, "statvfs", return_value=mock.Mock(f_flag=mod.os.ST_NOSUID)):
            self.assertTrue(mod.agent_writable(real))
        with mock.patch.object(mod.os, "geteuid", return_value=0):
            for answer, want in ((True, True), (None, True), (False, False)):
                with self.subTest(answer=answer), mock.patch.object(mod, "_dropped_access", return_value=answer):
                    self.assertEqual(mod.agent_writable(real), want)
        self.assertFalse(mod.agent_writable(real))   # not root, as in this test run: the mode bits alone
        self.assertIsNone(mod._dropped_access(real, os.getuid()))

    # ---- MED-2 B3: programs that run code or a program named in their own arguments or input

    def test_programs_that_run_their_own_arguments_are_denied(self) -> None:
        for prog in ("awk", "nawk", "sqlite3", "vi", "vim", "ex", "view", "less", "more", "man", "m4", "zip",
                     "dtrace", "lldb", "leaks", "xctrace"):
            with self.subTest(prog=prog), mock.patch.object(mod, "resolve", return_value="/usr/bin/" + prog):
                self.assertIn("denylist", self.check([prog, "x"]) or "")

    def test_tar_rsync_scp_sftp_options_that_run_programs(self) -> None:
        deny = (["tar", "-I", "sh", "-cf", "a", "b"], ["tar", "-xIf", "a"], ["tar", "xIf", "a"], ["tar", "--use-compress-program=sh", "-c"],
                ["tar", "--use-compress-prog", "sh"], ["tar", "-cf", "a", "--to-command=sh"], ["tar", "--checkpoint-action=exec=sh", "-c"],
                ["tar", "-F", "x", "-c"], ["rsync", "-e", "sh", "a", "b"], ["rsync", "-avze", "sh", "a", "b"], ["rsync", "--rsh=sh", "a", "b"],
                ["rsync", "--rsync-path=sh", "a", "b"], ["scp", "-S", "x", "a", "b"], ["sftp", "-S", "x", "h"], ["sftp", "-D", "x"],
                ["scp", "-oProxyCommand=sh", "a", "b"], ["scp", "-o", "LocalCommand=sh", "a", "b"], ["scp", "-F", "x", "a", "b"])
        for argv in deny:
            with self.subTest(argv=argv), mock.patch.object(mod, "resolve", return_value="/usr/bin/" + argv[0]):
                self.assertNotEqual(self.check(argv), None)
        for argv in (["tar", "-tf", "a"], ["tar", "tf", "a"], ["tar", "--exclude=x", "-cf", "a", "b"], ["rsync", "-a", "a", "b"],
                     ["rsync", "--exclude", "x", "a", "b"], ["rsync", "--delete", "a", "b"], ["scp", "-P", "22", "a", "b"],
                     ["scp", "-o", "StrictHostKeyChecking=no", "a", "b"]):
            with self.subTest(argv=argv), mock.patch.object(mod, "resolve", return_value="/usr/bin/" + argv[0]):
                self.assertNotIn("runs a program", self.check(argv) or "")

    def test_git_global_options_subcommands_and_config(self) -> None:
        for argv in (["git", "-c", "core.pager=sh", "log"], ["git", "-ccore.pager=sh", "log"], ["git", "-C", "/x", "log"],
                     ["git", "--git-dir=/x", "log"], ["git", "--work-tree", "/x", "log"], ["git", "--exec-path=/x", "log"],
                     ["git", "--config-env=a=B", "log"], ["git", "difftool"], ["git", "rebase", "--exec", "sh"],
                     ["git", "submodule", "foreach", "sh"], ["git", "bisect", "run", "sh"], ["git", "filter-branch"],
                     ["git", "config", "--global", "alias.x", "!sh"], ["git", "config", "core.pager", "sh"],
                     ["git", "config", "--list", "--edit"], ["git", "clone", "--upload-pack=sh", "a"], ["git", "fetch", "--receive-pack=sh"],
                     ["git", "grep", "-O", "sh", "x"], ["git", "clone", "--config", "core.sshCommand=sh", "a"], ["git", "hook", "run", "x"]):
            with self.subTest(argv=argv):
                self.assertNotEqual(self.check(argv, cwd="/usr"), None)
        for argv in (["git", "--version"], ["git", "log", "-n", "1"], ["git", "status"], ["git", "config", "--get", "user.name"],
                     ["git", "config", "--list"], ["git", "--no-pager", "diff"]):
            with self.subTest(argv=argv):
                self.assertAllowed(argv, cwd="/usr")

    def test_library_modules_are_not_scripts(self) -> None:
        d = pathlib.Path(self.work) / "lib" / "python3.9" / "site-packages"
        d.mkdir(parents=True)
        f = d / "pdb.py"
        f.write_text("x")
        for p in (f, d.parent / "timeit.py"):
            p.write_text("x")
            with mock.patch.object(mod, "agent_writable", return_value=False):
                with self.subTest(path=str(p)):
                    self.assertIn("library module", mod.script_problem(str(p), "/"))
        other = self.work / "ordinary.py"
        other.write_text("x")
        with mock.patch.object(mod, "agent_writable", return_value=False):
            self.assertIsNone(mod.script_problem(str(other), "/"))
        for sp in ("/usr/lib/python3.9/pdb.py", "/Library/Developer/CommandLineTools/Library/Frameworks/Python3.framework/Versions/3.9/lib/python3.9/timeit.py",
                   "/System/Library/Perl/5.34/CGI.pm", "/opt/homebrew/lib/node_modules/x/y.js", "/usr/local/lib/ruby/gems/x.rb"):
            self.assertTrue(mod.LIBRARY_SCRIPT_RE.search(sp.casefold()), sp)
        for sp in ("/usr/local/bin/mytool.py", "/opt/tools/run.py", "/usr/bin/true"):
            self.assertFalse(mod.LIBRARY_SCRIPT_RE.search(sp.casefold()), sp)

    # ---- follow-up MED-2: setuid bypasses through chmod, install and extraction as root

    def test_chmod_modes_follow_the_getopt_of_bsd_chmod(self) -> None:
        # a cluster with a mode letter in it (-Rx, -fx) ENDS the options there: the next word is the mode
        self.assertEqual(mod.chmod_modes(["-R", "-H", "644", "f"]), ["644"])
        self.assertEqual(mod.chmod_modes(["-Rf", "-w,+s", "f"]), ["-w,+s", "f"])
        self.assertEqual(mod.chmod_modes(["--", "-x,u+s", "f"]), ["-x,u+s"])
        self.assertEqual(mod.chmod_modes(["-Rx", "4755", "f"]), ["-Rx", "4755"])
        self.assertEqual(mod.chmod_modes(["-fx", "u+s", "f"]), ["-fx", "u+s"])
        self.assertEqual(mod.chmod_modes(["-vvx", "4755", "f"]), ["-vvx", "4755"])
        self.assertEqual(mod.chmod_modes(["-R", "-fx", "2755", "f"]), ["-fx", "2755"])
        self.assertEqual(mod.chmod_modes(["-x", "f"]), ["-x"])             # exactly -x is itself the mode
        self.assertEqual(mod.chmod_modes(["-x,u+s", "f"]), ["-x,u+s", "f"])
        self.assertIsNone(mod.chmod_modes(["-Z", "644", "f"]))             # an unclassifiable cluster fails closed
        self.assertIsNone(mod.chmod_modes(["-R", "-Rq", "644", "f"]))
        self.assertEqual(mod.chmod_modes([]), [])
        self.assertEqual(mod.chmod_modes(["-R"]), [])
        f = self.work / "rs"
        f.write_text("x")
        for argv in (["chmod", "-x,u+s", str(f)], ["chmod", "-w,+s", str(f)], ["chmod", "-x+s", str(f)],
                     ["chmod", "-R", "-x,u+s", str(f)], ["chmod", "-Rf", "-w,+s", str(f)], ["chmod", "--", "-x,u+s", str(f)],
                     ["chmod", "-h", "-x+s", str(f)], ["chmod", "-ER", "4755", str(f)], ["chmod", "-C", "u+s", str(f)],
                     # round-2 MED-1: the mode letter ends getopt, so the NEXT word is the mode
                     ["chmod", "-Rx", "4755", str(f)], ["chmod", "-fx", "u+s", str(f)], ["chmod", "-vvx", "4755", str(f)],
                     ["chmod", "-R", "-fx", "2755", str(f)], ["chmod", "-Rw", "g+s", str(f)], ["chmod", "-Rf", "-vx", "u+s", str(f)]):
            with self.subTest(argv=argv):
                self.assertIn("setuid", self.check(argv) or "")
        for argv in (["chmod", "-Z", "644", str(f)], ["chmod", "-R", "-q", "644", str(f)], ["chmod", "-Rq", "644", str(f)]):
            with self.subTest(argv=argv):
                self.assertIn("not understood", self.check(argv) or "")
        for c in "HLPRfhvECNiI":
            with self.subTest(letter=c):
                self.assertIn("setuid", self.check(["chmod", "-" + c, "-x+s", str(f)]) or "")
        for argv in (["chmod", "-x", str(f)], ["chmod", "-w", str(f)], ["chmod", "-R", "-x", str(f)], ["chmod", "-Rf", "644", str(f)],
                     ["chmod", "--", "-x", str(f)], ["chmod", "-x,g-w", str(f)], ["chmod", "-Rx", "644", str(f)],
                     ["chmod", "-fx", "g-w", str(f)], ["chmod", "-R", "-fx", "0755", str(f)]):
            with self.subTest(argv=argv):
                self.assertAllowed(argv)

    def test_install_modes_are_read_from_getopt_clusters(self) -> None:
        self.assertEqual(mod.install_modes(["-pm", "4755", "a", "b"]), ["4755"])
        self.assertEqual(mod.install_modes(["-Sm4755", "a", "b"]), ["4755"])
        self.assertEqual(mod.install_modes(["-pm4755", "a", "b"]), ["4755"])
        self.assertEqual(mod.install_modes(["-m", "u+s", "a"]), ["u+s"])
        self.assertEqual(mod.install_modes(["-o", "root", "-g", "wheel", "-cbm", "2755", "a"]), ["2755"])
        self.assertEqual(mod.install_modes(["--mode=u+s", "a"]), ["u+s"])
        self.assertEqual(mod.install_modes(["--mode", "u+s", "a"]), ["u+s"])
        self.assertEqual(mod.install_modes(["--mo=u+s", "a"]), ["u+s"])
        self.assertEqual(mod.install_modes(["-gm4755", "a"]), [])        # g takes the rest of the cluster: a group name
        self.assertEqual(mod.install_modes(["-g", "m4755", "a"]), [])
        self.assertEqual(mod.install_modes(["-ogm4755", "a"]), [])       # o takes the rest of the cluster
        self.assertEqual(mod.install_modes(["-m", "755", "--", "-m4755"]), ["755"])   # after `--`: file names
        self.assertEqual(mod.install_modes(["-m"]), [""])
        self.assertEqual(mod.install_modes([]), [])
        f = self.work / "rs"
        f.write_text("x")
        o = str(self.work / "o")
        for argv in (["install", "-pm", "4755", str(f), o], ["install", "-Sm4755", str(f), o], ["install", "-pm4755", str(f), o],
                     ["install", "-cm", "2755", str(f), o], ["install", "-o", "root", "-m", "u+s", str(f), o],
                     ["install", "--mode", "u+s", str(f), o], ["install", "-bpm", "6755", str(f), o],
                     ["install", "-m", "755", "-pm4755", str(f), o]):
            with self.subTest(argv=argv):
                self.assertIn("setuid", self.check(argv) or "")
        for argv in (["install", "-pm", "755", str(f), o], ["install", "-Sm755", str(f), o], ["install", "-gm4755", str(f), o],
                     ["install", "-g", "m4755", str(f), o], ["install", "-pm", "0644", str(f), o]):
            with self.subTest(argv=argv):
                self.assertAllowed(argv)

    def archive(self, argv):
        """evaluate() with the program 'found' in a system place (these tools differ or are missing between machines)."""
        with mock.patch.object(mod, "resolve", side_effect=lambda name, cwd, path: "/usr/bin/" + os.path.basename(name)), \
                mock.patch.object(mod, "agent_writable", return_value=False), \
                mock.patch.object(mod, "changed_since_grant", return_value=False):
            return self.check(argv)

    def test_extracting_an_archive_as_root_is_refused(self) -> None:
        for argv in (["tar", "-xf", "a"], ["tar", "-xpf", "a"], ["tar", "xf", "a"], ["tar", "xpf", "a"], ["tar", "-zxvf", "a"],
                     ["bsdtar", "-xf", "a"], ["gtar", "--extract", "-f", "a"], ["gnutar", "--get", "-f", "a"],
                     ["tar", "--extr", "-f", "a"], ["tar", "--ge", "-f", "a"], ["tar", "-C", "/x", "-xf", "a"],
                     ["tar", "-x", "--no-same-owner", "-f", "a"], ["tar", "-x", "--no-same-permissions", "-f", "a"],
                     ["tar", "-x", "--no-same-o", "--no-same-permissions", "-f", "a"],
                     # round-2 MED-2: no flags excuse a tar extraction (bsdtar applies options in order; -P / -C / names are not judged)
                     ["tar", "-xf", "a", "--no-same-owner", "--no-same-permissions"],
                     ["gtar", "--extract", "--no-same-owner", "--no-same-permissions", "-f", "a"],
                     ["tar", "-xpf", "a", "--no-same-owner", "--no-same-permissions"],
                     ["tar", "-x", "--no-same-owner", "--no-same-permissions", "--same-permissions", "-f", "a"],
                     ["tar", "-x", "--no-same-owner", "--no-same-permissions", "--preserve-permissions", "-f", "a"],
                     ["tar", "-x", "--no-same-owner", "--no-same-permissions", "--same-owner", "-f", "a"],
                     ["tar", "-x", "--no-same-owner", "--no-same-permissions", "-p", "-f", "a"],
                     ["tar", "-xPf", "a"], ["tar", "-xf", "a", "-C", "/"], ["bsdtar", "-xf", "a", "-s", "|^|/|"],
                     ["pax", "-r", "-f", "a"], ["pax", "-rf", "a"], ["pax", "-rw", "a", "b"], ["pax", "-r", "-pe", "-f", "a"],
                     ["cpio", "-i"], ["cpio", "-idmv"], ["cpio", "-p", "d"], ["cpio", "-pdm", "d"], ["cpio", "--extract"],
                     ["cpio", "--pass-through", "d"], ["cpio", "--pas", "d"],
                     ["ditto", "-x", "a", "d"], ["ditto", "-xk", "a", "d"], ["ditto", "-k", "a.zip", "d"],
                     ["ditto", "-x", "-k", "a.zip", "d"], ["ditto", "-rsrc", "-k", "a.zip", "d"], ["ditto", "-V", "-x", "a", "d"],
                     ["unzip", "a.zip"], ["unzip", "-o", "a.zip"], ["unzip", "-d", "out", "a.zip"], ["unzip", "-dltv", "a.zip"],
                     ["unzip", "-q", "a.zip"], ["unzip", "-P", "pw", "a.zip"], ["unzip", "-Ppl", "a.zip"],
                     ["unzip", "-d", "out", "-l", "a.zip"], ["unzip", "-x", "a.zip"], ["unzip"],
                     ["sh", "-c", "tar -xf a"], ["nohup", "tar", "-xf", "a"], ["sh", "-c", "unzip a.zip"], ["env", "ditto", "-x", "a", "d"]):
            with self.subTest(argv=argv):
                self.assertIn("extracts", self.archive(argv) or "")

    def test_a_tar_extraction_message_does_not_offer_the_no_same_flags(self) -> None:   # they excuse nothing now
        self.assertNotIn("no-same", self.archive(["tar", "-xf", "a"]) or "")

    def test_mtree_update_is_refused_and_a_plain_check_runs(self) -> None:   # round-2 LOW-2
        for argv in (["mtree", "-U", "-f", "spec"], ["mtree", "-f", "spec", "-U"], ["mtree", "-Uf", "spec"], ["mtree", "-u", "-f", "spec"],
                     ["mtree", "-ceU"], ["sh", "-c", "mtree -U -f spec"]):
            with self.subTest(argv=argv):
                self.assertIn("mtree", self.archive(argv) or "")
        for argv in (["mtree", "-f", "spec"], ["mtree", "-c", "-p", "d"], ["mtree", "-e", "-f", "spec", "-p", "d"]):
            with self.subTest(argv=argv):
                self.assertIsNone(self.archive(argv))

    def test_listing_and_creating_archives_still_runs(self) -> None:
        for argv in (["tar", "-tf", "a"], ["tar", "tf", "a"], ["tar", "-tvf", "a"], ["tar", "-cf", "a", "b"], ["tar", "cf", "a", "b"],
                     ["tar", "--exclude=x", "-czf", "a", "b"], ["bsdtar", "-tvf", "a"], ["gtar", "--list", "-f", "a"],
                     ["tar", "--no-same-owner", "--no-same-permissions", "xf", "a"],   # tar reads old-style letters only as the FIRST word: no mode, no extraction
                     ["pax", "-w", "-f", "a", "b"], ["pax", "-wf", "a", "b"], ["pax", "-f", "a"],
                     ["cpio", "-o"], ["cpio", "-ov"], ["cpio", "-t"], ["cpio", "--create"],
                     ["ditto", "-c", "a", "b"], ["ditto", "-c", "-k", "--keepParent", "a", "b.zip"], ["ditto", "-ck", "a", "b.zip"],
                     ["ditto", "a", "b"], ["ditto", "-V", "a", "b"], ["ditto", "-rsrc", "a", "b"], ["ditto", "-extattr", "a", "b"],
                     ["unzip", "-l", "a.zip"], ["unzip", "-t", "a.zip"], ["unzip", "-v", "a.zip"], ["unzip", "-p", "a.zip", "f"],
                     ["unzip", "-Z", "a.zip"], ["unzip", "-Z1", "a.zip"], ["unzip", "-lq", "a.zip"], ["unzip", "-q", "-l", "a.zip"],
                     ["unzip", "-tq", "a.zip"], ["unzip", "-o", "-p", "a.zip", "f"]):
            with self.subTest(argv=argv):
                self.assertIsNone(self.archive(argv))

    def test_copying_a_setgid_only_file_is_refused(self) -> None:   # LOW-3 (mutant M6)
        f = self.work / "sgid"
        f.write_text("x")
        os.chmod(f, 0o2755)
        for prog in ("cp", "mv", "ditto", "rsync", "install"):
            with self.subTest(prog=prog):
                self.assertIn("setuid/setgid file", self.archive([prog, str(f), str(self.work / "o")]) or "")

    def test_a_stat_error_in_changed_since_grant_counts_as_changed(self) -> None:   # LOW-3 (mutant M17)
        with mock.patch.object(mod, "GRANTED_EPOCH", time.time()), mock.patch.object(mod.os, "stat", side_effect=OSError("x")):
            self.assertTrue(mod.changed_since_grant("/x"))

    # ---- follow-up MED-3: a program or script typed inside a wrapper or `sh -c` is run as typed

    def test_swappable_link_walks_the_lexical_path(self) -> None:
        work = pathlib.Path(os.path.realpath(self.work))   # /var is itself a link on macOS; a safe link is followed now
        lnk = work / "lnk"
        os.symlink("/bin/ls", lnk)
        dlink = work / "dl"
        os.symlink("/bin", dlink)
        self.assertEqual(mod.swappable_link(str(lnk), "/"), str(lnk))
        self.assertEqual(mod.swappable_link("lnk", str(work)), str(work / "lnk"))      # relative: cwd joined
        self.assertEqual(mod.swappable_link(str(dlink / "ls"), "/"), str(dlink))                 # a link in the middle
        self.assertEqual(mod.swappable_link("./lnk", str(work)), str(work / "lnk"))    # a `.` is skipped
        self.assertEqual(mod.swappable_link(str(work) + "//lnk", "/"), str(lnk))            # so are empty components
        self.assertIsNone(mod.swappable_link("/usr/bin/ls", "/"))
        self.assertIsNone(mod.swappable_link(str(work / "plain"), "/"))                     # no link, nothing to repoint
        self.assertIn("'..' component", mod.swappable_link("../x", str(work)) or "")
        self.assertIn("'..' component", mod.swappable_link("/usr/bin/../bin/ls", "/") or "")
        with mock.patch.object(mod, "agent_writable", return_value=False):
            self.assertIsNone(mod.swappable_link(str(lnk), "/"))        # the directory holding the link is out of reach
            self.assertIn("'..' component", mod.swappable_link("/usr/bin/../bin/ls", "/") or "")   # a `..` is suspect whatever the modes say

    def test_swappable_link_follows_a_safe_link_to_a_target_through_an_unsafe_one(self) -> None:   # round-2 LOW-1
        work = pathlib.Path(os.path.realpath(self.work))   # /var is itself a link on macOS; a safe link is followed now
        unsafe = work / "unsafe"
        os.symlink("/bin", unsafe)                 # a link in a directory the user can write
        safe = work / "safe"
        os.symlink(str(unsafe) + "/ls", safe)      # the "root-owned" link whose target goes through `unsafe`
        loop = work / "loop"
        os.symlink(str(loop), loop)
        with mock.patch.object(mod, "agent_writable", return_value=True):
            self.assertEqual(mod.swappable_link(str(unsafe / "ls"), "/"), str(unsafe))
        calls = []
        def agent(p):
            calls.append(p)
            return len(calls) > 1                 # the first directory (holding `safe`) is out of reach, the next one is not
        with mock.patch.object(mod, "agent_writable", side_effect=agent):
            self.assertEqual(mod.swappable_link(str(safe), "/"), str(unsafe))
        with mock.patch.object(mod, "agent_writable", return_value=False):
            self.assertIsNone(mod.swappable_link(str(safe), "/"))                      # nothing writable: fine
            self.assertIn("too many links", mod.swappable_link(str(loop), "/") or "")  # a loop is refused, not walked forever

    def test_swappable_link_asks_about_the_realpath_of_the_directory_holding_the_link(self) -> None:
        lnk = self.work / "lnk"
        os.symlink("/bin/ls", lnk)
        asked = []
        with mock.patch.object(mod, "agent_writable", lambda p: asked.append(p) or False):
            mod.swappable_link(str(lnk), "/")
        self.assertIn(os.path.realpath(self.work), asked)

    def test_a_program_run_through_a_link_the_user_can_repoint_prompts_when_nested(self) -> None:
        lnk = self.work / "lnk"
        os.symlink("/bin/ls", lnk)
        dlink = self.work / "dl"
        os.symlink("/bin", dlink)
        self.assertAllowed([str(lnk)])   # at the top level exec runs the realpath it judged, so a link is fine there
        for argv in (["sh", "-c", "sleep 2; " + str(lnk)], ["sh", "-c", "sleep 2; exec " + str(lnk) + " -l"],
                     ["nohup", str(lnk)], ["nice", str(lnk)], ["timeout", "5", str(lnk)], ["env", str(lnk)],
                     ["find", str(self.work), "-exec", str(lnk), "{}", ";"], ["xargs", str(lnk)],
                     ["nohup", str(dlink / "ls")], ["env", "FOO=1", "nice", "-n", "5", str(lnk)]):
            with self.subTest(argv=argv):
                self.assertIn("link", self.check(argv) or "")
        for argv in (["nohup", "/bin/ls"], ["sh", "-c", "sleep 1; /bin/ls"], ["env", "ls"], ["nice", "ls"],
                     ["find", str(self.work), "-exec", "/usr/bin/true", "{}", ";"]):
            with self.subTest(argv=argv):
                self.assertAllowed(argv)
        with mock.patch.object(mod, "agent_writable", return_value=False):   # a link in a place the user cannot write
            self.assertAllowed(["nohup", str(lnk)])
        self.assertIn("'..' component", self.check(["nohup", "/bin/../bin/ls"]) or "")
        cl = self.work / "cl"
        os.symlink("/usr", cl)   # the working directory is reached through a link: a bare name is found on PATH, not there
        self.assertAllowed(["nice", "ls"], cwd=cl)

    def test_a_script_reached_through_a_link_the_user_can_repoint_prompts(self) -> None:
        target = "/etc/passwd"
        if not os.path.isfile(target):
            self.skipTest("no /etc/passwd here")
        slink = self.work / "slink"
        os.symlink(target, slink)
        self.assertAllowed(["sh", target])      # control: a root-owned file reached by its own path is fine
        for argv in (["sh", str(slink)], ["sh", "-c", "sh " + str(slink)], ["nice", "sh", str(slink)],
                     ["env", "bash", str(slink)], ["sh", "-c", "sleep 2; sh " + str(slink)]):
            with self.subTest(argv=argv):
                self.assertIn("link", self.check(argv) or "")
        self.assertIn("link", mod.script_problem(str(slink), "/") or "")

    def test_the_exec_path_has_no_user_owned_directory(self) -> None:
        self.assertNotIn("/opt/homebrew", mod.EXEC_PATH)
        self.assertEqual(mod.EXEC_PATH.split(":")[:4], ["/usr/bin", "/bin", "/usr/sbin", "/sbin"])


class ModeTests(GrantBase):
    """main() with the boundary patched: no root needed, execve captured."""

    def run_main(self, *args, env=None, fresh=None, installed=True):
        """fresh: a refusal text for the fresh-authentication proof (None: proven). installed: run as the installed
        helper path (False: as some other copy)."""
        calls = []
        real = os.path.realpath(str(HELPER)) if installed else "/usr/local/libexec/sudo-ask-granted"
        with mock.patch.object(mod, "need_root"), \
                mock.patch.object(mod, "INSTALLED_PATH", real), \
                mock.patch.object(mod, "fresh_auth_problem", return_value=fresh), \
                mock.patch.object(mod.os, "execve", lambda *a: calls.append(a)), \
                mock.patch.dict(mod.os.environ, {"PATH": PATH, "SUDO_UID": "501", **(env or {})}), \
                mock.patch("os.getcwd", return_value=str(self.work)):
            try:
                rc = mod.main([real if installed else "h", *args])
            except SystemExit as e:
                rc = e.code
        return rc, calls

    def log_text(self):
        p = pathlib.Path(mod.LOG_FILE)
        return p.read_text() if p.exists() else ""

    @macos_only
    def test_exec_with_open_window_runs_the_resolved_program(self) -> None:
        self.put()
        rc, calls = self.run_main("exec", "--", "echo", "hi")
        self.assertEqual(len(calls), 1)
        target, argv, env = calls[0]
        self.assertEqual(os.path.basename(target), "echo")
        self.assertEqual(argv, ["echo", "hi"])
        self.assertEqual(env["PWD"], str(self.work))
        self.assertIn("GRANTED-EXEC", self.log_text())

    @macos_only
    def test_exec_environment_is_clean(self) -> None:
        self.put()
        _, calls = self.run_main("exec", "--", "echo", env={"BASH_ENV": "/x", "DYLD_INSERT_LIBRARIES": "/x",
                                                            "PYTHONPATH": "/x", "LANG": "C"})
        env = calls[0][2]
        for bad in ("BASH_ENV", "DYLD_INSERT_LIBRARIES", "PYTHONPATH"):
            self.assertNotIn(bad, env)
        self.assertEqual(env["LANG"], "C")
        self.assertEqual(env["PATH"], mod.EXEC_PATH)   # the caller's PATH and HOME never reach the root program
        self.assertEqual(env["HOME"], "/var/root")
        self.assertEqual(env["PWD"], str(self.work))

    def test_exec_refused_without_window(self) -> None:
        rc, calls = self.run_main("exec", "--", "echo", "hi")
        self.assertEqual(rc, mod.EX_REFUSED)
        self.assertEqual(calls, [])
        self.assertIn("REFUSED", self.log_text())

    def test_exec_refused_when_expired(self) -> None:
        self.put(expires_in=-1, granted_ago=3601)
        rc, calls = self.run_main("exec", "--", "echo")
        self.assertEqual((rc, calls), (mod.EX_REFUSED, []))

    def test_exec_rechecks_the_denylist(self) -> None:
        self.put()
        rc, calls = self.run_main("exec", "--", "visudo")
        self.assertEqual((rc, calls), (mod.EX_DENIED, []))
        self.assertIn("DENYLISTED", self.log_text())

    def test_exec_needs_the_audit_log(self) -> None:
        self.put()
        with mock.patch.object(mod, "LOG_FILE", str(self.dir / "no" / "such" / "log")):
            rc, calls = self.run_main("exec", "--", "echo")
        self.assertEqual((rc, calls), (mod.EX_NOEXEC, []))

    def test_exec_usage(self) -> None:
        self.put()
        for args in (("exec",), ("exec", "echo", "hi"), ("exec", "--"), ("exec grant", "--", "x"), ("bogus",), ()):
            with self.subTest(args=args):
                rc, calls = self.run_main(*args)
                self.assertEqual((rc, calls), (mod.EX_USAGE, []))

    def test_grant_writes_and_revoke_removes(self) -> None:
        rc, _ = self.run_main("grant", "30m")
        self.assertEqual(rc, 0)
        ok, why, d = mod.read_grant(int(time.time()))
        self.assertTrue(ok, why)
        self.assertEqual(d["duration_s"], 1800)
        self.assertEqual(d["granted_by_uid"], 501)
        rc, _ = self.run_main("revoke")
        self.assertEqual(rc, 0)
        self.assertFalse(mod.read_grant(int(time.time()))[0])
        self.assertIn("GRANT(30m", self.log_text())
        self.assertIn("REVOKE", self.log_text())

    def test_grant_refused_without_proof_of_fresh_authentication(self) -> None:
        rc, _ = self.run_main("grant", "30m", fresh="sudo was not run with -k")
        self.assertEqual(rc, mod.EX_REFUSED)
        self.assertFalse((self.dir / "grant").exists())
        self.assertIn("GRANT-REFUSED(sudo was not run with -k)", self.log_text())

    def test_grant_refused_when_started_through_a_link_to_the_helper(self) -> None:   # round 3 MED-1 (ii)
        calls = []
        with mock.patch.object(mod, "need_root"), mock.patch.object(mod, "INSTALLED_PATH", os.path.realpath(str(HELPER))), \
                mock.patch.object(mod, "fresh_auth_problem", return_value=None), \
                mock.patch.dict(mod.os.environ, {"SUDO_UID": "501"}), mock.patch("os.getcwd", return_value=str(self.work)):
            with self.assertRaises(SystemExit) as e:
                mod.main([str(self.work / "lnk"), "grant", "1h"])   # same bytes, but not the exact path
        self.assertEqual(e.exception.code, mod.EX_REFUSED)
        self.assertFalse(pathlib.Path(mod.GRANT_FILE).exists())

    def test_grant_refused_from_a_copy_of_the_helper(self) -> None:   # MED-3
        rc, _ = self.run_main("grant", "24h", installed=False)
        self.assertEqual(rc, mod.EX_REFUSED)
        self.assertFalse((self.dir / "grant").exists())

    def test_grant_uses_the_real_ancestor_check_by_default(self) -> None:
        chain = {100: P(50, 501, [SUDO, "-k", mod.INSTALLED_PATH, "grant", "1h"]), 50: P(1, 501, ["zsh"])}
        with mock.patch.object(mod, "need_root"), mock.patch.object(mod, "proc_info", lambda pid: chain.get(pid)), \
                mock.patch.object(mod.os, "getppid", return_value=100), \
                mock.patch.object(mod, "INSTALLED_PATH", os.path.realpath(str(HELPER))), \
                mock.patch.dict(mod.os.environ, {"SUDO_UID": "501"}), mock.patch("os.getcwd", return_value=str(self.work)):
            chain[100] = P(50, 501, [SUDO, "-k", mod.INSTALLED_PATH, "grant", "1h"])
            self.assertEqual(mod.main([mod.INSTALLED_PATH, "grant", "1h"]), 0)
            chain[100] = P(50, 501, [SUDO, "-n", mod.INSTALLED_PATH, "grant", "1h"])
            with self.assertRaises(SystemExit) as cm:
                mod.main(["h", "grant", "1h"])
            self.assertEqual(cm.exception.code, mod.EX_REFUSED)

    def test_revoke_needs_no_authentication_but_takes_no_arguments(self) -> None:   # ruling 3
        self.put()
        self.assertEqual(self.run_main("revoke", "x")[0], mod.EX_USAGE)
        self.assertEqual(self.run_main("revoke", "--", "x")[0], mod.EX_USAGE)
        self.assertTrue(mod.read_grant(int(time.time()))[0], "a refused revoke must not revoke")
        rc, _ = self.run_main("revoke", fresh="no proof of anything")   # no fresh-auth check on this path
        self.assertEqual(rc, 0)
        self.assertFalse(mod.read_grant(int(time.time()))[0])

    @macos_only
    def test_exec_refuses_a_program_that_changes_between_check_and_run(self) -> None:   # LOW-6
        self.put()
        real_resolve = mod.resolve
        def flipping(name, cwd, path):
            if "GRANTED-EXEC" in self.log_text() and name == "echo":
                return "/bin/ls"
            return real_resolve(name, cwd, path)
        with mock.patch.object(mod, "resolve", flipping):
            rc, calls = self.run_main("exec", "--", "echo", "hi")
        self.assertEqual((rc, calls), (mod.EX_DENIED, []))
        self.assertIn("changed during the check", self.log_text())

    def test_exec_prompts_for_agent_writable_programs(self) -> None:   # ruling 1 at exec time
        self.put()
        script = self.work / "a.py"
        script.write_text("print(1)\n")
        rc, calls = self.run_main("exec", "--", "python3", str(script))
        self.assertEqual((rc, calls), (mod.EX_DENIED, []))
        self.assertIn("DENYLISTED", self.log_text())

    def test_log_is_private_capped_and_rotates(self) -> None:   # LOW-9
        mod.log("EVENT", "x" * 10000)
        st = os.stat(mod.LOG_FILE)
        self.assertEqual(stat.S_IMODE(st.st_mode), 0o600)
        line = self.log_text()
        self.assertLess(len(line), mod.CMD_LOG_MAX + 400)
        self.assertIn("[10000 chars]", line)
        os.chmod(mod.LOG_FILE, 0o644)
        mod.log("AGAIN")
        self.assertEqual(stat.S_IMODE(os.stat(mod.LOG_FILE).st_mode), 0o600)   # tightened on every write
        with mock.patch.object(mod, "LOG_MAX_BYTES", 10):
            mod.log("AFTER-ROTATE")
        self.assertTrue(pathlib.Path(mod.LOG_FILE + ".1").exists())
        self.assertEqual(len(self.log_text().splitlines()), 1)


    def test_revoke_shows_the_expiry_the_grant_file_really_had(self) -> None:   # round 3
        import io, contextlib
        self.put(granted_ago=300)
        want = mod.read_grant(int(time.time()))[2]["expires_utc"]
        buf = io.StringIO()
        with mock.patch.object(mod, "AUDIT_ROOTS", ()), contextlib.redirect_stdout(buf):
            rc, _ = self.run_main("revoke")
        self.assertEqual(rc, 0)
        self.assertIn("revoking: the grant file said expires_utc=%s" % want, buf.getvalue())
        buf = io.StringIO()
        with mock.patch.object(mod, "AUDIT_ROOTS", ()), contextlib.redirect_stdout(buf):
            self.run_main("revoke")
        self.assertIn("revoking: no readable grant file", buf.getvalue())

    def test_exec_runs_scripts_by_the_checked_realpath(self) -> None:   # MED-2 B4
        self.put()
        real = self.work / "real.py"
        real.write_text("print(1)\n")
        link = self.work / "link.py"
        os.symlink(real, link)
        with mock.patch.object(mod, "agent_writable", return_value=False), \
                mock.patch.object(mod, "changed_since_grant", return_value=False):
            rc, calls = self.run_main("exec", "--", "python3", str(link))
        self.assertEqual(len(calls), 1, rc)
        self.assertEqual(calls[0][1][1:], [os.path.realpath(real)])

    @macos_only
    def test_exec_sets_the_grant_time_for_the_changed_since_check(self) -> None:   # MED-2 B1
        self.put(granted_ago=5)
        rc, calls = self.run_main("exec", "--", "echo", "hi")
        self.assertEqual(len(calls), 1, rc)
        self.assertEqual(mod.GRANTED_EPOCH, self.now - 5)

    @macos_only
    def test_refused_calls_log_little_and_good_records_are_mirrored(self) -> None:   # LOW-2
        seen = []
        with mock.patch.object(mod, "unified_log", seen.append):
            self.run_main("exec", "--", "echo", "x" * 5000)   # no window: refused
            self.assertEqual(seen, [])
            self.put()
            self.run_main("exec", "--", "echo", "hi")
        self.assertTrue(any("GRANTED-EXEC" in ln for ln in seen), seen)
        refused = [ln for ln in self.log_text().splitlines() if "\tREFUSED(" in ln]
        self.assertEqual(len(refused), 1)
        self.assertLess(len(refused[0]), mod.REFUSED_LOG_MAX + 200)

    def test_cap_applies_after_escaping_and_rotation_keeps_generations(self) -> None:   # LOW-2
        mod.log("EVENT", "\x01" * 2000)   # each becomes \x01: four characters wide
        self.assertLess(len(self.log_text()), mod.CMD_LOG_MAX + 400)
        with mock.patch.object(mod, "LOG_MAX_BYTES", 10):
            for i in range(8):
                mod.log("GEN%d" % i)
        gens = sorted(p.name for p in pathlib.Path(mod.LOG_FILE).parent.glob("grant.log.*"))
        self.assertEqual(gens, ["grant.log.%d" % i for i in range(1, mod.LOG_GENERATIONS + 1)])

    def test_the_log_is_mirrored_with_logger(self) -> None:
        with mock.patch.object(mod, "unified_log", REAL_UNIFIED_LOG), mock.patch.object(mod.subprocess, "run") as run:
            mod.log("GRANT(30m)")
            mod.log("REFUSED(x)")
        self.assertEqual(run.call_count, 1)
        self.assertEqual(run.call_args[0][0][0], mod.LOGGER)

    def test_audit_reports_setuid_files_and_launch_targets_changed_since(self) -> None:   # MED-3 fix 4
        since = self.now - 100
        f = self.work / "rs"
        f.write_text("x")
        os.chmod(f, 0o4755)
        ancient = self.work / "old"
        ancient.write_text("x")
        os.chmod(ancient, 0o4755)
        os.utime(ancient, (since - 1000, since - 1000))
        # ctime cannot be set back: an old setuid file is simulated by comparing against a time after it was created
        d = pathlib.Path(mod.LAUNCH_DIRS[0])
        d.mkdir()
        target = self.work / "daemon-bin"
        target.write_text("x")
        (d / "x.plist").write_bytes(__import__("plistlib").dumps({"Label": "x", "ProgramArguments": [str(target)]}))
        mod._LAUNCH_CACHE["key"] = None
        with mock.patch.object(mod, "AUDIT_ROOTS", (str(self.work),)), mock.patch.object(mod, "INVOKER_UID", None):
            found = mod.audit(since)
            later = mod.audit(int(time.time()) + 10)
        self.assertTrue(any("setuid/setgid file changed" in ln and str(f) in ln for ln in found), found)
        self.assertTrue(any(str(ancient) in ln for ln in found), found)   # old mtime, new ctime (a chmod): still found
        self.assertTrue(any("daemon-bin" in ln for ln in found), found)
        self.assertEqual(later, [])

    def test_revoke_and_status_audit_print_findings(self) -> None:
        import io, contextlib
        f = self.work / "rs"
        f.write_text("x")
        os.chmod(f, 0o4755)
        self.put(granted_ago=300)
        buf = io.StringIO()
        with mock.patch.object(mod, "AUDIT_ROOTS", (str(self.work),)), contextlib.redirect_stdout(buf):
            rc, _ = self.run_main("revoke")
        self.assertEqual(rc, 0)
        self.assertFalse(mod.read_grant(int(time.time()))[0], "revoke ends the window before it audits")
        self.assertIn("AUDIT setuid/setgid file changed: " + str(f), buf.getvalue())
        self.assertIn("finding(s) since", buf.getvalue())
        buf = io.StringIO()
        with mock.patch.object(mod, "AUDIT_ROOTS", (str(self.work),)), contextlib.redirect_stdout(buf):
            rc, _ = self.run_main("status", "--audit", str(self.now - 100))
        self.assertEqual(rc, 1)
        self.assertIn(str(f), buf.getvalue())
        self.assertEqual(self.run_main("status", "--audit", "x")[0], mod.EX_USAGE)

    def test_grant_refuses_bad_durations(self) -> None:
        for d in ("25h", "0m", "junk", "8", ""):
            with self.subTest(d=d):
                rc, _ = self.run_main("grant", d)
                self.assertEqual(rc, mod.EX_USAGE)
                self.assertFalse((self.dir / "grant").exists())
        self.assertEqual(self.run_main("grant")[0], mod.EX_USAGE)

    def test_status_output(self) -> None:
        import io, contextlib
        for opened, want in ((False, 1), (True, 0)):
            if opened:
                self.put()
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc, _ = self.run_main("status")
            self.assertEqual(rc, want)
            self.assertIn("open=%d" % opened, buf.getvalue())
        self.assertIn("expires_epoch=", buf.getvalue())
        self.assertRegex(buf.getvalue(), r"expires_utc=\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ")

    @macos_only
    def test_status_check(self) -> None:
        self.assertEqual(self.run_main("status", "--check", "--", "echo")[0], 1)
        self.put()
        self.assertEqual(self.run_main("status", "--check", "--", "echo")[0], 0)
        self.assertEqual(self.run_main("status", "--check", "--", "visudo")[0], mod.EX_DENIED)

    # ---- follow-up LOW-2 / LOW-4: what the sweep covers, and how often `status --audit` may run it

    def test_the_sweep_covers_what_the_readme_says(self) -> None:
        for r in ("/usr/local", "/opt", "/Applications", "/Library", "/private/etc", "/private/var/db", "/private/var/root",
                  "/private/tmp", "/private/var/tmp"):
            self.assertIn(r, REAL_AUDIT_ROOTS)
        for sub in ("bin", ".local/bin", ".local/libexec", ".ssh", ".gnupg", ".config",
                    ".claude", ".codex", ".paseo", "Library/LaunchAgents", "Applications"):
            self.assertIn(sub, REAL_AUDIT_HOME_SUBDIRS)
        self.assertEqual(REAL_AUDIT_VOLUMES, "/Volumes")

    def test_audit_home_sweeps_top_level_and_scoped_subdirs_only(self) -> None:
        fake_home = pathlib.Path(self.tmp.name) / "home"
        fake_home.mkdir()
        top_suid = fake_home / ".zshrc_suid"
        top_suid.write_text("x")
        os.chmod(top_suid, 0o4755)
        for rel in ("bin", ".local/bin", "Library/LaunchAgents", "src/huge", "Library/Caches"):
            (fake_home / rel).mkdir(parents=True)
        bin_suid = fake_home / "bin" / "b"
        bin_suid.write_text("x")
        os.chmod(bin_suid, 0o4755)
        lbin_suid = fake_home / ".local" / "bin" / "lb"
        lbin_suid.write_text("x")
        os.chmod(lbin_suid, 0o4755)
        la_suid = fake_home / "Library" / "LaunchAgents" / "la"
        la_suid.write_text("x")
        os.chmod(la_suid, 0o2755)
        unscoped_src = fake_home / "src" / "huge" / "u1"
        unscoped_src.write_text("x")
        os.chmod(unscoped_src, 0o4755)
        unscoped_cache = fake_home / "Library" / "Caches" / "u2"
        unscoped_cache.write_text("x")
        os.chmod(unscoped_cache, 0o4755)

        fake_pw = mock.Mock(pw_dir=str(fake_home))
        with mock.patch.object(mod, "AUDIT_ROOTS", ()), mock.patch.object(mod, "INVOKER_UID", 501), \
                mock.patch.object(mod.pwd, "getpwuid", return_value=fake_pw):
            found = mod.audit(self.now - 100)
        joined = "\n".join(found)
        for p in (top_suid, bin_suid, lbin_suid, la_suid):
            self.assertIn(str(p), joined)
        for p in (unscoped_src, unscoped_cache):
            self.assertNotIn(str(p), joined)

    def test_audit_home_skips_symlinked_subdirs_and_uses_maxdepth_on_home(self) -> None:
        fake_home = pathlib.Path(self.tmp.name) / "home2"
        outside = pathlib.Path(self.tmp.name) / "outside"
        (fake_home / "bin").mkdir(parents=True)
        (outside / "bin").mkdir(parents=True)
        os.symlink(outside, fake_home / ".ssh")       # direct symlinked subdir
        os.symlink(outside, fake_home / ".local")     # symlinked parent of .local/bin
        ran = []
        def fake_run(argv, **kw):
            ran.append((argv, kw))
            return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")
        fake_pw = mock.Mock(pw_dir=str(fake_home))
        with mock.patch.object(mod, "AUDIT_ROOTS", ()), mock.patch.object(mod, "INVOKER_UID", 501), \
                mock.patch.object(mod.pwd, "getpwuid", return_value=fake_pw), \
                mock.patch.object(mod.subprocess, "run", fake_run):
            mod.audit(0)
        self.assertEqual(len(ran), 2, ran)
        for argv, kw in ran:
            self.assertEqual(argv[:4], ["/usr/bin/find", "-P", ".", "-xdev"])
            self.assertIn("preexec_fn", kw)
            self.assertEqual(len(kw["pass_fds"]), 1)
        self.assertIn("-maxdepth", ran[0][0])
        self.assertEqual(ran[0][0][ran[0][0].index("-maxdepth") + 1], "1")
        self.assertNotIn("-maxdepth", ran[1][0])

    def test_audit_home_blocks_toctou_intermediate_symlink_swap(self) -> None:   # PR #310 LOW-1
        fake_home = pathlib.Path(self.tmp.name) / "home_toctou"
        real_local = fake_home / ".local"
        (real_local / "bin").mkdir(parents=True)
        secret_parent = pathlib.Path(self.tmp.name) / "secret_parent"
        (secret_parent / "bin").mkdir(parents=True)
        secret_suid = secret_parent / "bin" / "hidden_suid"
        secret_suid.write_text("x")
        os.chmod(secret_suid, 0o4755)
        real_run = mod.subprocess.run
        swapped = {"done": False}
        def swap_during_system_sweep(argv, **kw):
            # Simulate an unprivileged user replacing ~/.local with a symlink after AUDIT_ROOTS begins.
            if not swapped["done"] and str(self.work) in argv:
                swapped["done"] = True
                import shutil
                shutil.rmtree(real_local)
                os.symlink(secret_parent, real_local)
            return real_run(argv, **kw)
        fake_pw = mock.Mock(pw_dir=str(fake_home))
        with mock.patch.object(mod, "AUDIT_ROOTS", (str(self.work),)), mock.patch.object(mod, "INVOKER_UID", 501), \
                mock.patch.object(mod.pwd, "getpwuid", return_value=fake_pw), \
                mock.patch.object(mod.subprocess, "run", side_effect=swap_during_system_sweep):
            found = mod.audit(self.now - 100)
        self.assertTrue(swapped["done"])
        self.assertFalse(any("hidden_suid" in ln for ln in found), found)

    def test_audit_reports_unexpected_nonzero_find_stderr(self) -> None:   # PR #310 LOW-2
        def fake_run(argv, **kw):
            return subprocess.CompletedProcess(argv, 1, stdout="", stderr="find: /x: Permission denied\nsecond line\n")
        with mock.patch.object(mod, "AUDIT_ROOTS", (str(self.work),)), mock.patch.object(mod, "INVOKER_UID", None), \
                mock.patch.object(mod.subprocess, "run", fake_run):
            found = mod.audit(self.now - 100)
        self.assertTrue(any("reported error (exit 1): find: /x: Permission denied" in ln for ln in found), found)
        # Non-zero exit with empty stderr produces no spurious error finding.
        def fake_quiet_fail(argv, **kw):
            return subprocess.CompletedProcess(argv, 1, stdout="", stderr="   \n")
        with mock.patch.object(mod, "AUDIT_ROOTS", (str(self.work),)), mock.patch.object(mod, "INVOKER_UID", None), \
                mock.patch.object(mod.subprocess, "run", fake_quiet_fail):
            found_quiet = mod.audit(self.now - 100)
        self.assertEqual(found_quiet, [])

    def test_log_sanitizes_event_against_newline_and_tab_injection(self) -> None:   # PR #310 Info
        mod.log("DENYLISTED(env option -x\n2099-01-01T00:00:00Z\t0\tREVOKE\t/\t)", "env -x")
        lines = pathlib.Path(mod.LOG_FILE).read_text().splitlines()
        self.assertEqual(len(lines), 1, lines)
        cols = lines[0].split("\t")
        self.assertEqual(len(cols), 5, cols)
        self.assertIn("\\x0a", cols[2])
        self.assertIn("\\x09", cols[2])

    def test_quiet_mac_install_root_is_always_denied_even_if_root_owned(self) -> None:
        script = self.work / "quiet_mac.py"
        script.write_text("#!/usr/bin/env python3\nprint(1)\n")
        script.chmod(0o755)
        link = self.work / "quiet-mac"
        os.symlink(script, link)
        with mock.patch.object(mod, "agent_writable", return_value=False), \
                mock.patch.object(mod, "changed_since_grant", return_value=False):
            for argv in (
                ["/usr/bin/python3", str(script), "--install-root", "--user", "djbclark"],
                ["/usr/bin/python3", str(link), "--install-root", "--user", "djbclark"],
                [str(script), "--install-root", "--user", "djbclark"],
                [str(link), "--install-root", "--user", "djbclark"],
            ):
                with self.subTest(argv=argv):
                    why = mod.evaluate(argv, str(self.work), mod.EXEC_PATH)
                    self.assertIsNotNone(why)
                    self.assertIn("sudoers", why)
            # Control: non-sudoers --factory-root is not blocked by the --install-root denylist.
            self.assertIsNone(mod.evaluate([str(script), "--factory-root"], str(self.work), mod.EXEC_PATH))

    def test_interpreter_option_taking_arg_cannot_smuggle_script(self) -> None:   # PR #311 HIGH-1
        evil_py = self.work / "evil.py"
        evil_py.write_text("print('evil')\n")
        evil_pl = self.work / "evil.pl"
        evil_pl.write_text("print 1;\n")
        root_qm = self.work / "quiet_mac.py"
        root_qm.write_text("print(1)\n")
        root_ok = self.work / "ok.py"
        root_ok.write_text("print(1)\n")
        # Agent-writable scripts smuggled behind -X / -W / -I must be refused.
        for argv in (
            ["/usr/bin/python3", "-X", "/usr/bin/true", str(evil_py)],
            ["/usr/bin/python3", "-W", "ignore", str(evil_py)],
            ["/usr/bin/perl", "-I", "/usr/bin/true", str(evil_pl)],
        ):
            with self.subTest(argv=argv):
                why = mod.evaluate(argv, str(self.work), mod.EXEC_PATH)
                self.assertIsNotNone(why)
                self.assertIn("cannot be checked", why)
        # Even for root-owned quiet_mac.py, -X /usr/bin/true cannot bypass the --install-root check.
        with mock.patch.object(mod, "agent_writable", return_value=False), \
                mock.patch.object(mod, "changed_since_grant", return_value=False):
            why = mod.evaluate(["/usr/bin/python3", "-X", "/usr/bin/true", str(root_qm), "--install-root", "--user", "djbclark"],
                               str(self.work), mod.EXEC_PATH)
            self.assertIsNotNone(why)
            self.assertIn("cannot be checked", why)
            # Valid zero-argument flags still work for root-owned scripts.
            self.assertIsNone(mod.evaluate(["/usr/bin/python3", "-u", str(root_ok)], str(self.work), mod.EXEC_PATH))
            self.assertIsNone(mod.evaluate(["/usr/bin/python3", "-IS", str(root_ok)], str(self.work), mod.EXEC_PATH))

    def test_audit_catches_subprocess_error_and_continues(self) -> None:   # PR #311 LOW-1
        other = self.work / "other"
        other.mkdir()
        suid = other / "s"
        suid.write_text("x")
        os.chmod(suid, 0o4755)
        real_run = mod.subprocess.run
        def flaky_run(argv, **kw):
            if str(self.work / "bad") in argv:
                raise subprocess.SubprocessError("preexec fchdir failed")
            return real_run(argv, **kw)
        bad = self.work / "bad"
        bad.mkdir()
        with mock.patch.object(mod, "AUDIT_ROOTS", (str(bad), str(other))), mock.patch.object(mod, "INVOKER_UID", None), \
                mock.patch.object(mod.subprocess, "run", side_effect=flaky_run):
            found = mod.audit(self.now - 100)
        self.assertTrue(any("failed (preexec fchdir failed) (incomplete)" in ln for ln in found), found)
        self.assertTrue(any(str(suid) in ln for ln in found), found)

    def test_open_home_audit_dir_refuses_symlink_even_with_trailing_slash(self) -> None:   # PR #311 LOW-2
        target = pathlib.Path(self.tmp.name) / "real_target"
        target.mkdir()
        link = pathlib.Path(self.tmp.name) / "link_home"
        os.symlink(target, link)
        self.assertIsNone(mod._open_home_audit_dir(str(link), None))
        self.assertIsNone(mod._open_home_audit_dir(str(link) + "/", None))

    def test_prefix_find_path_keeps_root_and_audit_sanitizes_output(self) -> None:   # PR #311 INFO-2
        self.assertEqual(mod._prefix_find_path("/Users/x/bin", "./sub/f"), "/Users/x/bin/sub/f")
        self.assertEqual(mod._prefix_find_path("/Users/x/bin", "/spoof"), "/Users/x/bin//spoof")
        self.assertEqual(mod._prefix_find_path("/Users/x/bin", "."), "/Users/x/bin")
        def fake_run(argv, **kw):
            return subprocess.CompletedProcess(argv, 0, stdout="./ok\tbad\x07file\n", stderr="")
        fake_home = pathlib.Path(self.tmp.name) / "home_clean"
        fake_home.mkdir()
        fake_pw = mock.Mock(pw_dir=str(fake_home))
        with mock.patch.object(mod, "AUDIT_ROOTS", ()), mock.patch.object(mod, "INVOKER_UID", 501), \
                mock.patch.object(mod.pwd, "getpwuid", return_value=fake_pw), \
                mock.patch.object(mod.subprocess, "run", fake_run):
            found = mod.audit(0)
        self.assertEqual(len(found), 1)
        self.assertIn("\\x09", found[0])
        self.assertIn("\\x07", found[0])

    def test_the_sweep_adds_each_mounted_volume_but_not_links_or_files(self) -> None:
        vols = pathlib.Path(self.tmp.name) / "vols"
        (vols / "A").mkdir(parents=True)
        (vols / "B").mkdir()
        os.symlink("/", vols / "Macintosh HD")
        (vols / "file").write_text("x")
        ran = []
        def fake_run(argv, **kw):
            ran.append(argv[2])
            return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")
        with mock.patch.object(mod, "AUDIT_VOLUMES", str(vols)), mock.patch.object(mod, "INVOKER_UID", None), \
                mock.patch.object(mod, "AUDIT_ROOTS", (str(self.work),)), mock.patch.object(mod.subprocess, "run", fake_run):
            mod.audit(0)
        self.assertEqual(ran, [str(self.work), str(vols / "A"), str(vols / "B")])
        with mock.patch.object(mod, "AUDIT_VOLUMES", str(vols / "none")), mock.patch.object(mod, "INVOKER_UID", None), \
                mock.patch.object(mod, "AUDIT_ROOTS", (str(self.work),)), mock.patch.object(mod.subprocess, "run", fake_run):
            ran.clear()
            mod.audit(0)   # no volumes directory: no error
        self.assertEqual(ran, [str(self.work)])

    def test_the_sweep_has_a_total_time_limit(self) -> None:
        seen = []
        def fake_run(argv, **kw):
            seen.append(kw["timeout"])
            return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")
        with mock.patch.object(mod, "INVOKER_UID", None), mock.patch.object(mod, "AUDIT_ROOTS", (str(self.work), "/usr")), \
                mock.patch.object(mod.subprocess, "run", fake_run):
            with mock.patch.object(mod, "AUDIT_TOTAL", 7):
                mod.audit(0)
            self.assertEqual(len(seen), 2)
            self.assertTrue(all(0 < t <= 7 for t in seen), seen)
            seen.clear()
            mod.audit(0)
            self.assertEqual(seen, [mod.AUDIT_TIMEOUT, mod.AUDIT_TIMEOUT])
            seen.clear()
            with mock.patch.object(mod, "AUDIT_TOTAL", 0), mock.patch.object(mod.time, "monotonic", return_value=100.0):
                found = mod.audit(0)   # nothing left from the start: every root is reported as skipped
            self.assertEqual(seen, [])
            self.assertEqual(len([ln for ln in found if "skipped" in ln and "total time limit" in ln]), 2, found)

    def test_audit_slot_allows_one_sweep_a_minute_and_stamps_before_it_starts(self) -> None:
        stamp = pathlib.Path(mod.AUDIT_STAMP)
        old_umask = os.umask(0o077)
        try:
            fd, why = mod.audit_slot(1000)
        finally:
            os.umask(old_umask)
        self.assertIsNone(why)
        self.assertEqual(stamp.read_text().strip(), "1000")
        self.assertEqual(stat.S_IMODE(stamp.stat().st_mode), 0o644)
        fd2, why = mod.audit_slot(5000)     # long after, but the first sweep still holds the lock
        self.assertIsNone(fd2)
        self.assertIn("another sweep is running", why)
        os.close(fd)
        fd2, why = mod.audit_slot(1030)
        self.assertIsNone(fd2)
        self.assertIn("wait 30 s", why)
        self.assertEqual(stamp.read_text().strip(), "1000")   # a refusal does not move the stamp
        fd3, why = mod.audit_slot(1000 + mod.AUDIT_MIN_GAP)   # exactly a minute later runs
        self.assertIsNone(why)
        os.close(fd3)
        self.assertEqual(stamp.read_text().strip(), str(1000 + mod.AUDIT_MIN_GAP))
        fd4, why = mod.audit_slot(10)       # a clock set back does not lock the sweep out
        self.assertIsNone(why)
        os.close(fd4)
        self.assertEqual(stamp.read_text().strip(), "10")   # and a shorter number leaves no old digits behind

    def test_audit_slot_fails_closed_on_an_untrusted_stamp_or_directory(self) -> None:
        stamp = pathlib.Path(mod.AUDIT_STAMP)
        stamp.write_text("1")
        os.chmod(stamp, 0o666)
        fd, why = mod.audit_slot(100000)
        self.assertIsNone(fd)
        self.assertIn("audit not run", why)
        self.assertEqual(stamp.read_text(), "1")
        stamp.unlink()
        (self.dir / "real-stamp").write_text("1")   # a trusted file, so only the link itself can be what refuses
        os.chmod(self.dir / "real-stamp", 0o644)
        os.symlink(self.dir / "real-stamp", stamp)
        fd, why = mod.audit_slot(100000)
        self.assertIsNone(fd)
        self.assertIn("cannot open the audit stamp", why)
        stamp.unlink()
        os.chmod(self.dir, 0o775)
        fd, why = mod.audit_slot(100000)
        self.assertIsNone(fd)
        self.assertIn("grant dir", why)
        self.assertFalse(stamp.exists())

    def test_audit_slot_ignores_a_damaged_stamp(self) -> None:
        stamp = pathlib.Path(mod.AUDIT_STAMP)
        stamp.write_text("not a number")
        os.chmod(stamp, 0o644)
        fd, why = mod.audit_slot(500)
        self.assertIsNone(why)
        os.close(fd)
        self.assertEqual(stamp.read_text().strip(), "500")

    def test_status_audit_is_rate_limited_and_the_second_call_runs_no_find(self) -> None:
        import io, contextlib
        calls = []
        def fake_audit(since):
            calls.append((since, pathlib.Path(mod.AUDIT_STAMP).read_text().strip()))   # the stamp is there before the sweep
            return ["setuid/setgid file changed: /x"]
        buf = io.StringIO()
        with mock.patch.object(mod, "audit", fake_audit), contextlib.redirect_stdout(buf):
            rc1, _ = self.run_main("status", "--audit", "123")
            rc2, _ = self.run_main("status", "--audit", "123")
            rc3, _ = self.run_main("status", "--audit", "456")
        self.assertEqual(rc1, 1)
        self.assertEqual((rc2, rc3), (mod.EX_REFUSED, mod.EX_REFUSED))
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0][0], 123)
        self.assertLess(abs(int(calls[0][1]) - time.time()), 10)
        self.assertEqual(buf.getvalue().count("AUDIT setuid"), 1)
        self.assertIn("REFUSED(", self.log_text())
        self.assertIn("wait", self.log_text())
        later = int(time.time()) + 3600   # a later call (the clock moved on) runs again
        with mock.patch.object(mod, "audit", fake_audit), contextlib.redirect_stdout(io.StringIO()), \
                mock.patch.object(mod.time, "time", return_value=later):
            rc4, _ = self.run_main("status", "--audit", "123")
        self.assertEqual(rc4, 1)
        self.assertEqual(len(calls), 2)

    def test_status_audit_with_no_known_grant_time_uses_no_slot(self) -> None:
        import io, contextlib
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc, _ = self.run_main("status", "--audit")
        self.assertEqual(rc, 0)
        self.assertIn("no grant time known", buf.getvalue())
        self.assertFalse(pathlib.Path(mod.AUDIT_STAMP).exists())

    def test_status_audit_refuses_an_epoch_out_of_range_before_spending_the_slot(self) -> None:   # round-2 LOW-4
        ran = []
        with mock.patch.object(mod, "audit", lambda since: ran.append(since) or []):
            for bad in ("9" * 31, str(int(time.time()) + 10 * 86400), "99999999999999999999"):
                with self.subTest(since=bad):
                    rc, _ = self.run_main("status", "--audit", bad)
                    self.assertEqual(rc, mod.EX_USAGE)
        self.assertEqual(ran, [])
        self.assertFalse(pathlib.Path(mod.AUDIT_STAMP).exists())      # the one-a-minute slot was not spent
        with mock.patch.object(mod, "audit", lambda since: ran.append(since) or []):
            rc, _ = self.run_main("status", "--audit", "0")
        self.assertEqual((rc, ran), (0, [0]))

    def test_status_audit_does_not_run_when_the_stamp_cannot_be_kept(self) -> None:
        ran = []
        os.chmod(self.dir, 0o775)
        with mock.patch.object(mod, "audit", lambda since: ran.append(since) or []):
            rc, _ = self.run_main("status", "--audit", "5")
        self.assertEqual((rc, ran), (mod.EX_REFUSED, []))

    def write_log(self, path, *rows):
        pathlib.Path(path).write_text("".join("%s\t501\t%s\t/\tx\n" % (mod.iso(ep), ev) for ep, ev in rows))
        os.chmod(path, 0o600)

    def test_revoke_with_the_grant_file_gone_says_when_the_window_was_never_revoked(self) -> None:   # round-2 LOW-3
        import io, contextlib
        ran = []
        for name, rows, want in (
                ("granted, never revoked", ((1000000, "GRANT(3600 until x)"),), True),
                ("granted then revoked", ((1000000, "GRANT(3600 until x)"), (1000500, "REVOKE")), False),
                ("revoked, then granted again", ((1000000, "GRANT(1 until x)"), (1000500, "REVOKE"), (1001000, "GRANT(2 until x)")), True),
                ("no rows at all", ((1000000, "GRANTED-EXEC"),), False)):
            with self.subTest(name):
                self.write_log(mod.LOG_FILE, *rows)
                buf = io.StringIO()
                with mock.patch.object(mod, "audit", lambda s: ran.append(s) or []), contextlib.redirect_stdout(buf):
                    rc, _ = self.run_main("revoke")
                self.assertEqual(rc, 0)
                self.assertEqual("never revoked" in buf.getvalue(), want, buf.getvalue())
                if want:
                    self.assertIn("sudo-ask --status --audit %d" % rows[-1][0], buf.getvalue())
        self.assertEqual(ran, [])                                      # still no sweep
        # the rotated generation counts too when the current log has no grant rows
        self.write_log(mod.LOG_FILE, (1002000, "GRANTED-EXEC"))
        self.write_log(mod.LOG_FILE + ".1", (1000000, "GRANT(3600 until x)"))
        buf = io.StringIO()
        with mock.patch.object(mod, "audit", lambda s: ran.append(s) or []), contextlib.redirect_stdout(buf):
            self.run_main("revoke")
        self.assertIn("never revoked", buf.getvalue())

    def test_refused_exec_named_revoke_does_not_suppress_the_revoke_hint(self) -> None:   # PR #305 LOW-R2-1
        import io, contextlib
        # Any unprivileged agent can run `sudo -n HELPER exec -- REVOKE`, which logs REFUSED(...) with cmd column `REVOKE`.
        # Only the event column (column 2) may match REVOKE or GRANT(.
        pathlib.Path(mod.LOG_FILE).write_text(
            "%s\t501\tGRANT(3600 until x)\t/\t\n"
            "%s\t501\tREFUSED(no window is open)\t/\tREVOKE\n"
            "%s\t501\tREFUSED(no window is open)\t/\tGRANT(999 until y)\n"
            % (mod.iso(1000000), mod.iso(1000100), mod.iso(1000200)))
        os.chmod(mod.LOG_FILE, 0o600)
        self.assertEqual(mod.unrevoked_grant_epoch(), 1000000)
        self.assertEqual(mod.last_granted_epoch(), 1000000)
        buf = io.StringIO()
        with mock.patch.object(mod, "audit", lambda s: []), contextlib.redirect_stdout(buf):
            rc, _ = self.run_main("revoke")
        self.assertEqual(rc, 0)
        self.assertIn("never revoked", buf.getvalue())
        self.assertIn("sudo-ask --status --audit 1000000", buf.getvalue())

    def test_revoke_without_a_grant_file_runs_no_sweep(self) -> None:
        import io, contextlib
        f = self.work / "rs"
        f.write_text("x")
        os.chmod(f, 0o4755)
        ran = []
        buf = io.StringIO()
        with mock.patch.object(mod, "AUDIT_ROOTS", (str(self.work),)), mock.patch.object(mod, "audit", lambda s: ran.append(s) or []), \
                contextlib.redirect_stdout(buf):
            rc, _ = self.run_main("revoke")
        self.assertEqual((rc, ran), (0, []))
        self.assertIn("audit: skipped", buf.getvalue())
        self.assertNotIn("never revoked", buf.getvalue())            # no grant row in the log: the old message
        self.put()
        with mock.patch.object(mod, "audit", lambda s: ran.append(s) or []), contextlib.redirect_stdout(io.StringIO()):
            self.run_main("revoke")
        self.assertEqual(len(ran), 1)   # with a grant file it sweeps


SUDO = "/usr/bin/sudo"
HELPER_PATH = "/usr/local/libexec/sudo-ask-granted"
REAL_MACOS_USER_LINE = (
    'env_reset, env_keep+=BLOCKSIZE, env_keep+="COLORFGBG COLORTERM", env_keep+=__CF_USER_TEXT_ENCODING, '
    'env_keep+="CHARSET LANG LANGUAGE LC_ALL LC_COLLATE LC_CTYPE", env_keep+="LC_MESSAGES LC_MONETARY LC_NUMERIC LC_TIME", '
    'env_keep+="LINES COLUMNS", env_keep+=LSCOLORS, env_keep+=SSH_AUTH_SOCK, env_keep+=TZ, '
    'env_keep+="DISPLAY XAUTHORIZATION XAUTHORITY", env_keep+="EDITOR VISUAL", env_keep+="HOME MAIL", '
    'lecture_file=/etc/sudo_lecture, !log_allowed, timestamp_type=global, timestamp_timeout=5, timestamp_timeout=0')


def P(ppid, ruid, argv, exec_path=None, **kernel):
    """A fake kernel read. By default the kernel agrees with argv: a process whose argv[0] is /usr/bin/sudo is the real
    setuid-root sudo (path, name, euid 0, svuid 0); anything else is a plain process of its real user. kernel overrides:
    kernel_path, comm, euid, svuid."""
    is_sudo = argv[0] == SUDO and (exec_path or argv[0]) == SUDO
    k = dict(kernel_path=SUDO if is_sudo else (exec_path or argv[0]), comm="sudo" if is_sudo else os.path.basename(argv[0]).lstrip("-"),
             euid=0 if is_sudo else ruid, svuid=0 if is_sudo else ruid)
    k.update(kernel)
    return mod.ProcInfo(ppid, ruid, exec_path or argv[0], list(argv), k["euid"], k["svuid"], k["comm"], k["kernel_path"])


class FreshAuthTests(unittest.TestCase):
    """MED-1: grant proves fresh authentication from the EXACT argv of the sudo above it."""

    UID = 501

    def setUp(self) -> None:
        for k, v in (("INVOKER_UID", self.UID), ("INSTALLED_PATH", HELPER_PATH)):
            p = mock.patch.object(mod, k, v)
            p.start()
            self.addCleanup(p.stop)

    @staticmethod
    def table(*rows):
        """rows[0] is pid 100 (the helper's parent); each row's parent is the next row."""
        procs = {}
        for i, (ruid, argv, *rest) in enumerate(rows):
            procs[100 + i] = P(101 + i if i + 1 < len(rows) else 1, ruid, argv, *rest)
        return lambda pid: procs.get(pid)

    def problem(self, *rows, dur="1h"):
        return mod.fresh_auth_problem(dur, info=self.table(*rows), start=100)

    GOOD = [SUDO, "-k", HELPER_PATH, "grant", "1h"]

    def test_the_exact_command_by_the_invoking_user_proves_it(self) -> None:
        self.assertIsNone(self.problem((self.UID, self.GOOD), (self.UID, ["-zsh"])))

    def test_sudo_and_its_pty_monitor_are_one_chain(self) -> None:
        monitor = (0, [SUDO, "-k", HELPER_PATH, "grant", "1h"])   # the monitor forks from sudo: same argv
        self.assertIsNone(self.problem(monitor, (self.UID, self.GOOD), (self.UID, ["-zsh"])))

    def test_a_parent_that_is_not_sudo_refuses(self) -> None:   # (c) inside a window: awk -> sh -> helper
        for chain in (((0, ["/bin/sh", "/x/e.sh"]), (0, [SUDO, "-k", "-n", HELPER_PATH, "exec", "--", "/usr/bin/awk"]),
                       (self.UID, [SUDO, "-k", "-n", HELPER_PATH, "exec", "--", "/usr/bin/awk"])),
                      ((self.UID, ["/bin/sh", "-c", "x"]), (self.UID, self.GOOD))):   # a shell BETWEEN the sudo and us
            with self.subTest(chain=chain):
                self.assertIn("not /usr/bin/sudo", self.problem(*chain) or "")

    def test_nested_sudo_refuses(self) -> None:   # (a) sudo -n /usr/bin/sudo -k HELPER grant, riding a cached ticket
        inner = (0, self.GOOD)                    # the inner sudo is run by root: a password is not asked of root
        outer = (self.UID, [SUDO, "-n", SUDO, "-k", HELPER_PATH, "grant", "1h"])
        self.assertIn("not run exactly", self.problem(inner, outer, (self.UID, ["-zsh"])) or "")
        self.assertIn("not run exactly", self.problem(inner, inner, outer, (self.UID, ["-zsh"])) or "")

    def test_sudo_via_a_shell_by_root_refuses(self) -> None:   # sudo -n sh -c 'sudo -k HELPER grant'
        self.assertIsNotNone(self.problem((0, self.GOOD), (0, ["/bin/sh", "-c", "x"]),
                                          (self.UID, [SUDO, "-n", "/bin/sh", "-c", "x"])))

    def test_k_hidden_in_an_option_argument_refuses(self) -> None:   # (b) sudo -n -p 'x -k' HELPER grant
        words = [SUDO, "-n", "-p", "x -k", HELPER_PATH, "grant", "1h"]
        self.assertIn("not run exactly", self.problem((self.UID, words), (self.UID, ["-zsh"])) or "")
        self.assertIn("not run exactly", self.problem((self.UID, [SUDO, "-ukate", HELPER_PATH, "grant", "1h"])) or "")

    def test_wrong_shapes_refuse(self) -> None:
        for argv in ([SUDO, HELPER_PATH, "grant", "1h"], [SUDO, "-nk", HELPER_PATH, "grant", "1h"],
                     [SUDO, "-k", "-n", HELPER_PATH, "grant", "1h"], [SUDO, "-k", HELPER_PATH, "grant", "2h"],
                     [SUDO, "-k", "/tmp/copy", "grant", "1h"], [SUDO, "--reset-timestamp", HELPER_PATH, "grant", "1h"],
                     [SUDO, "-k", HELPER_PATH, "grant", "1h", "extra"], ["sudo", "-k", HELPER_PATH, "grant", "1h"]):
            with self.subTest(argv=argv):
                self.assertIsNotNone(self.problem((self.UID, argv), (self.UID, ["-zsh"])))

    def test_the_user_must_be_the_invoking_user_and_not_root(self) -> None:
        self.assertIn("not started by the invoking user", self.problem((0, self.GOOD)) or "")
        self.assertIn("not started by the invoking user", self.problem((777, self.GOOD)) or "")
        with mock.patch.object(mod, "INVOKER_UID", 0):
            self.assertIn("unknown", self.problem((0, self.GOOD)) or "")
        with mock.patch.object(mod, "INVOKER_UID", None):
            self.assertIn("unknown", self.problem((self.UID, self.GOOD)) or "")

    def test_a_program_that_only_claims_to_be_sudo_refuses(self) -> None:
        fake = P(1, self.UID, self.GOOD, exec_path="/tmp/sudo")          # argv says sudo, the kernel says otherwise
        self.assertIsNotNone(mod.fresh_auth_problem("1h", info=lambda pid: fake, start=100))
        fake2 = P(1, self.UID, ["/tmp/sudo", "-k", HELPER_PATH, "grant", "1h"], exec_path=SUDO)
        self.assertIsNotNone(mod.fresh_auth_problem("1h", info=lambda pid: fake2, start=100))


    # ---- round 3 MED-1: the kernel decides what a process is; argv and the exec path are the process's own words

    def test_a_user_process_with_the_right_argv_refuses(self) -> None:
        forged = P(1, self.UID, self.GOOD, kernel_path="/private/tmp/x/fs", comm="fs", euid=self.UID, svuid=self.UID)
        self.assertIn("kernel disagrees", mod.fresh_auth_problem("1h", info=lambda pid: forged, start=100) or "")
        # above a real sudo that ran with no authentication (the adversary's chain): refused, not skipped over
        real = P(101, 0, [SUDO, "-n", HELPER_PATH, "exec", "--", "/bin/sh"])
        self.assertIn("kernel disagrees", self.problem_of({100: real, 101: forged}) or "")

    def test_a_sudo_that_is_not_setuid_root_refuses(self) -> None:   # looks right in every field but the uids
        for kw in (dict(euid=self.UID), dict(svuid=self.UID), dict(euid=self.UID, svuid=self.UID), dict(euid=1, svuid=0)):
            with self.subTest(kw=kw):
                p = P(1, self.UID, self.GOOD, **kw)
                self.assertIn("kernel disagrees", mod.fresh_auth_problem("1h", info=lambda pid: p, start=100) or "")

    def test_a_sudo_at_the_wrong_path_or_with_the_wrong_name_refuses(self) -> None:
        for kw in (dict(kernel_path="/usr/local/bin/sudo"), dict(kernel_path="/private/tmp/sudo"), dict(kernel_path="/usr/bin/sudo/"),
                   dict(comm="fs"), dict(comm="sudo2"), dict(comm="")):
            with self.subTest(kw=kw):
                p = P(1, self.UID, self.GOOD, **kw)
                self.assertIn("kernel disagrees", mod.fresh_auth_problem("1h", info=lambda pid: p, start=100) or "")

    def test_a_real_sudo_by_the_kernel_with_the_wrong_argv_still_refuses(self) -> None:
        p = P(1, self.UID, [SUDO, "-n", HELPER_PATH, "grant", "1h"])
        self.assertIn("not run exactly", mod.fresh_auth_problem("1h", info=lambda pid: p, start=100) or "")

    def test_a_chain_with_a_plain_process_claiming_sudo_only_in_the_exec_path_refuses(self) -> None:
        p = P(1, self.UID, ["fs", "-k", HELPER_PATH, "grant", "1h"], exec_path=SUDO, kernel_path="/tmp/fs", comm="fs")
        self.assertIn("kernel disagrees", mod.fresh_auth_problem("1h", info=lambda pid: p, start=100) or "")

    def test_kernel_read_errors_refuse(self) -> None:
        for bad in (lambda pid: None, lambda pid: (_ for _ in ()).throw(OSError("proc_pidpath")),
                    lambda pid: (_ for _ in ()).throw(ValueError("x"))):
            self.assertIsNotNone(mod.fresh_auth_problem("1h", info=bad, start=100))

    def problem_of(self, procs):
        return mod.fresh_auth_problem("1h", info=procs.get, start=100)

    def test_unreadable_processes_refuse(self) -> None:
        self.assertIn("cannot read", mod.fresh_auth_problem("1h", info=lambda pid: None, start=100) or "")
        def boom(pid):
            raise OSError("ps")
        self.assertIsNotNone(mod.fresh_auth_problem("1h", info=boom, start=100))

    def test_deep_chain_of_sudo_is_bounded(self) -> None:
        rows = [(self.UID, self.GOOD)] * 20
        self.assertIsNone(self.problem(*rows))   # the outermost of the first eight is judged: still the exact command


class ProcInfoTests(unittest.TestCase):
    """The real kernel reads (no privilege needed for our own children)."""

    def spawn(self, *argv):
        p = subprocess.Popen(list(argv), stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.addCleanup(lambda: (p.kill(), p.wait()))
        time.sleep(0.3)
        return p

    @macos_only
    def test_a_pid_that_changes_between_the_reads_is_refused(self) -> None:   # round 2 MED-1: pid reuse
        p = self.spawn("/bin/sleep", "30")
        real = mod._bsdinfo
        calls = []

        def flip(libc, pid):
            calls.append(pid)
            r = real(libc, pid)
            return r if len(calls) == 1 else (r[0], r[1], r[2] + 1) + tuple(r[3:])   # a different process start the second time
        with mock.patch.object(mod, "_bsdinfo", flip):
            self.assertIsNone(mod.proc_info(p.pid))
        self.assertEqual(len(calls), 2)
        self.assertIsNotNone(mod.proc_info(p.pid))

    @macos_only
    def test_argv_words_are_exact(self) -> None:
        p = self.spawn("/bin/sh", "-c", "sleep 30; :", "arg0", "x -k", "-p", "")
        pi = mod.proc_info(p.pid)
        self.assertIsNotNone(pi)
        self.assertEqual(pi.argv, ["/bin/sh", "-c", "sleep 30; :", "arg0", "x -k", "-p", ""])
        self.assertIn(pi.exec_path, ("/bin/sh", "/bin/bash", "/bin/dash"))   # sh is bash on this Mac
        self.assertEqual((pi.ppid, pi.ruid), (os.getpid(), os.getuid()))

    @macos_only
    def test_the_kernel_fields_are_real(self) -> None:
        p = self.spawn("/bin/sleep", "30")
        pi = mod.proc_info(p.pid)
        self.assertEqual(pi.kernel_path, os.path.realpath("/bin/sleep"))
        self.assertEqual(pi.comm, "sleep")
        self.assertEqual((pi.euid, pi.svuid, pi.ruid), (os.getuid(), os.getuid(), os.getuid()))

    @macos_only
    def test_a_real_process_with_forged_argv_is_not_sudo(self) -> None:   # round 3 MED-1: the adversary's forgery
        p = self.spawn("/bin/bash", "-c", "exec -a /usr/bin/sudo /bin/sleep 30")
        pi = mod.proc_info(p.pid)
        self.assertIsNotNone(pi)
        self.assertEqual(pi.argv[0], "/usr/bin/sudo")                      # what it says
        self.assertEqual(pi.kernel_path, os.path.realpath("/bin/sleep"))   # what the kernel holds
        with mock.patch.object(mod, "INVOKER_UID", os.getuid()):
            self.assertIn("kernel disagrees", mod.fresh_auth_problem("1h", start=p.pid) or "")

    def test_bsdinfo_reads_each_field_at_its_documented_offset(self) -> None:   # round 4: a crafted proc_bsdinfo
        import struct as st
        raw = bytearray(136)
        st.pack_into("=I", raw, 16, 111)           # pbi_ppid
        st.pack_into("=I", raw, 20, 0)             # pbi_uid (effective)
        st.pack_into("=I", raw, 28, 501)           # pbi_ruid
        st.pack_into("=I", raw, 36, 7)             # pbi_svuid
        raw[48:52] = b"sudo"                       # pbi_comm
        raw[64:68] = b"evil"                       # pbi_name: NOT the kernel comm
        st.pack_into("=QQ", raw, 120, 1234, 5678)  # start sec, usec

        class Libc:
            def proc_pidinfo(self, pid, flavor, arg, buf, size):
                ctypes.memmove(buf, bytes(raw), 136)
                return 136
        self.assertEqual(mod._bsdinfo(Libc(), 5), (111, 501, 1234, 5678, 0, 7, "sudo"))

        class Short:
            def proc_pidinfo(self, *a):
                return 0
        self.assertIsNone(mod._bsdinfo(Short(), 5))

    @macos_only
    def test_an_unreadable_kernel_path_makes_the_process_unreadable(self) -> None:   # round 4: fail closed
        p = self.spawn("/bin/sleep", "30")
        self.assertIsNotNone(mod.proc_info(p.pid))
        with mock.patch.object(mod, "_pidpath", return_value=None):
            self.assertIsNone(mod.proc_info(p.pid))

    def test_the_real_sudo_binary_looks_like_sudo_to_the_kernel_fields(self) -> None:
        st = os.stat("/usr/bin/sudo")
        self.assertTrue(st.st_mode & 0o4000 and st.st_uid == 0, "sudo must be setuid root for the euid/svuid rule")

    @macos_only
    def test_a_gone_process_is_none(self) -> None:
        p = self.spawn("/bin/sleep", "30")
        p.kill()
        p.wait()
        self.assertIsNone(mod.proc_info(p.pid))

    @macos_only
    def test_own_parent_chain_is_readable(self) -> None:
        pi = mod.proc_info(os.getpid())
        self.assertIsNotNone(pi)
        self.assertEqual(pi.ppid, os.getppid())


class HelperSourceTests(unittest.TestCase):
    def test_paths_are_hard_coded_and_not_overridable(self) -> None:
        src = HELPER.read_text()
        self.assertEqual(src.splitlines()[0], "#!/usr/bin/python3 -IS")
        for const in ('GRANT_DIR = "/var/db/sudo-ask"', 'LOG_FILE = "/var/log/sudo-ask-grant.log"',
                      "OWNER_UID = 0"):
            self.assertIn(const, src)
        used = set(re.findall(r"environ(?:\.get)?\(?\[?[\"'](\w+)", src))
        self.assertLessEqual(used, {"SUDO_UID", "PATH"}, "the helper must not read other env vars")
        self.assertNotIn("argparse", src)
        self.assertTrue(os.access(HELPER, os.X_OK))


class SetupScriptTests(unittest.TestCase):
    def run_setup(self, *args):
        return subprocess.run([str(SETUP), *args], capture_output=True, text=True, check=False)

    def test_print_shows_a_split_sudoers_rule(self) -> None:
        p = self.run_setup("--print")
        self.assertEqual(p.returncode, 0, p.stderr)
        rule = [ln for ln in p.stdout.splitlines() if "NOPASSWD" in ln and not ln.startswith("#")]
        self.assertEqual(len(rule), 1)
        line = rule[0]
        self.assertIn("/usr/local/libexec/sudo-ask-granted exec *", line)
        self.assertIn("sudo-ask-granted status", line)
        self.assertNotRegex(line, r"\bgrant\b|NOPASSWD: ALL")
        # ruling 3: revoke needs no password, with no wildcard so sudo matches only `revoke` with no extra arguments
        self.assertRegex(line, r", /usr/local/libexec/sudo-ask-granted revoke$")
        self.assertNotIn('revoke ""', line)
        self.assertNotRegex(line, r"revoke\s+\*")
        self.assertIn("Defaults!/usr/local/libexec/sudo-ask-granted env_reset, timestamp_timeout=0", p.stdout)

    def test_revoke_rule_has_no_empty_string_arg_and_passes_visudo(self) -> None:
        # Regression: in sudoers(5), `""` is the empty-arg sentinel only as the sole argument (`cmd ""`).
        # After `revoke`, `""` is matched literally (two quote characters, not stripped), so `sudo -n cmd revoke` is refused.
        p = self.run_setup("--print")   # --print validates the rendered drop-in with `visudo -cf`
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertNotIn('revoke ""', p.stdout)
        rules = [ln for ln in p.stdout.splitlines() if "NOPASSWD" in ln and not ln.startswith("#")]
        self.assertEqual(len(rules), 1)
        self.assertTrue(rules[0].endswith("/usr/local/libexec/sudo-ask-granted revoke"), rules[0])
        self.assertNotRegex(rules[0], r"revoke\s+\*")

    def test_the_drop_in_turns_the_shared_sudo_ticket_off(self) -> None:   # MED-1 fix 3 (operator ruling)
        p = self.run_setup("--print")   # --print runs visudo -cf on the rendered drop-in: rc 0 means it parses
        self.assertEqual(p.returncode, 0, p.stderr)
        who = subprocess.run(["/usr/bin/id", "-un"], capture_output=True, text=True, check=True).stdout.strip()
        lines = [ln for ln in p.stdout.splitlines() if not ln.startswith("#")]
        self.assertIn("Defaults:%s timestamp_timeout=0" % who, lines)
        self.assertIn("10-timestamp-global", p.stdout)                       # the reason is written next to the line
        self.assertNotIn("rm -f /etc/sudoers.d/10-timestamp-global", p.stdout)   # that file is never touched
        self.assertIn("10-timestamp-global is not touched", p.stdout)
        c = self.run_setup("--check", "--diff")
        self.assertIn("ticket   Defaults:%s timestamp_timeout=0" % who, c.stdout)
        self.assertIn("10-timestamp-global", c.stdout)
        src = SETUP.read_text()
        self.assertNotRegex(src, r"(rm|mv|cp)[^\n#]*10-timestamp-global")
        self.assertIn("removed the drop-in (so the sudo ticket behaves as before)", src)

    def test_root_steps_use_system_tools_only(self) -> None:   # MED-2
        src = SETUP.read_text()
        code = "\n".join(ln for ln in src.splitlines() if not ln.lstrip().startswith("#"))
        self.assertIn("export PATH=/usr/bin:/bin:/usr/sbin:/sbin", code)
        self.assertNotIn("/opt/homebrew", code)
        self.assertNotRegex(code, r"(?m)(^|[;&|(])\s*sudo ")                  # no PATH-resolved sudo call
        self.assertIn('run_root() { "$fake" "$@"; }', code)              # root steps go through one absolute path
        self.assertNotIn('-l "$BIN"', code)                              # `-l CMD` says only that CMD is allowed at all: run it
        self.assertIn('sudo_try "$1" "$BIN" revoke extra', code)         # (a revoke with no window changes nothing)
        self.assertIn("a sudo ticket is honoured", code)                 # MED-1: verify fails on a live ticket

    def test_check_is_read_only_and_reports(self) -> None:
        p = self.run_setup("--check", "--diff")
        self.assertIn(p.returncode, (0, 3), p.stderr)
        self.assertIn("/usr/local/libexec/sudo-ask-granted", p.stdout)

    def test_unknown_flag(self) -> None:
        self.assertEqual(self.run_setup("--bogus").returncode, 64)

    # The --live guard. Every case below puts a FAKE sudo-ask (it only logs its arguments) first on a PATH set
    # inside the subprocess env, so even a broken guard could not reach the real one. PATH has no real sudo-ask.
    def guarded(self, *args, fake_dir=None, with_fake=True):
        log = pathlib.Path(tempfile.mkdtemp(prefix="sag-guard-log-")) / "calls"
        self.addCleanup(lambda: __import__("shutil").rmtree(log.parent, ignore_errors=True))
        path = PATH
        if with_fake:
            d = pathlib.Path(fake_dir or tempfile.mkdtemp(prefix="sag-guard-fake-"))
            self.addCleanup(lambda: __import__("shutil").rmtree(d, ignore_errors=True))
            fake = d / "sudo-ask"
            fake.write_text('#!/bin/bash\necho "$*" >> "$FAKE_LOG"\n')
            fake.chmod(0o755)
            path = "%s:%s" % (d, PATH)
        env = {"PATH": path, "HOME": str(log.parent), "FAKE_LOG": str(log), "TMPDIR": "/tmp"}
        p = subprocess.run([str(SETUP), *args], capture_output=True, text=True, env=env, check=False)
        return p, (log.read_text() if log.exists() else "")

    def test_live_guard_refuses_without_a_temp_fake_or_live(self) -> None:
        outside = tempfile.mkdtemp(prefix="sag-guard-out-", dir=str(ROOT / "tests"))  # a real, non-temp location
        if any(os.path.realpath(outside).startswith(os.path.realpath(t) + "/") for t in ("/tmp", "/var/folders")):
            self.skipTest("the repo itself lives in a temp dir")
        for args, kw in (((), {"with_fake": False}), (("--rollback",), {"with_fake": False}),
                         ((), {"fake_dir": outside}), (("--rollback",), {"fake_dir": outside}),
                         (("--verify",), {}), (("--verify",), {"fake_dir": outside})):
            with self.subTest(args=args, **{k: bool(v) for k, v in kw.items()}):
                p, calls = self.guarded(*args, **kw)
                self.assertEqual(p.returncode, 2, p.stderr)
                self.assertIn("refusing to run", p.stderr)
                self.assertEqual(calls, "")
        __import__("shutil").rmtree(outside, ignore_errors=True)


    def test_live_guard_ignores_tmpdir_and_the_real_sudo_ask(self) -> None:   # LOW-3
        outside = tempfile.mkdtemp(prefix="sag-guard-out-", dir=str(ROOT / "tests"))
        self.addCleanup(lambda: __import__("shutil").rmtree(outside, ignore_errors=True))
        if any(os.path.realpath(outside).startswith(os.path.realpath(t) + "/") for t in ("/tmp", "/var/folders")):
            self.skipTest("the repo itself lives in a temp dir")
        for tmpdir in (outside, "/", str(ROOT), os.path.expanduser("~")):
            with self.subTest(tmpdir=tmpdir):
                log = pathlib.Path(tempfile.mkdtemp(prefix="sag-guard-log-")) / "calls"
                self.addCleanup(lambda d=log.parent: __import__("shutil").rmtree(d, ignore_errors=True))
                fake = pathlib.Path(outside) / "sudo-ask"
                fake.write_text('#!/bin/bash\necho "$*" >> "$FAKE_LOG"\n')
                fake.chmod(0o755)
                env = {"PATH": "%s:%s" % (outside, PATH), "HOME": str(log.parent), "FAKE_LOG": str(log), "TMPDIR": tmpdir}
                p = subprocess.run([str(SETUP)], capture_output=True, text=True, env=env, check=False)
                self.assertEqual(p.returncode, 2, p.stderr)
                self.assertFalse(log.exists())
        # the operator's real sudo-ask counts as real even when it resolves into a temp dir
        home = pathlib.Path(tempfile.mkdtemp(prefix="sag-guard-home-"))
        self.addCleanup(lambda: __import__("shutil").rmtree(home, ignore_errors=True))
        (home / ".local" / "bin").mkdir(parents=True)
        fake = home / ".local" / "bin" / "sudo-ask"
        fake.write_text('#!/bin/bash\necho "$*" >> "$FAKE_LOG"\n')
        fake.chmod(0o755)
        log = home / "calls"
        env = {"PATH": "%s:%s" % (fake.parent, PATH), "HOME": str(home), "FAKE_LOG": str(log)}
        p = subprocess.run([str(SETUP)], capture_output=True, text=True, env=env, check=False)
        self.assertEqual(p.returncode, 2, p.stderr)
        self.assertFalse(log.exists())

    @macos_only
    def test_temp_fake_runs_install_and_rollback_without_verify(self) -> None:
        p, calls = self.guarded()
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("skipped --verify", p.stdout)
        self.assertEqual(len(calls.splitlines()), 1)
        self.assertIn("visudo -cf", calls)
        # MED-2 / LOW-10b: the root body pins PATH, replaces the helper by rename, re-checks the whole sudoers set
        # and removes the drop-in again if that fails
        self.assertIn("PATH=/usr/bin:/bin:/usr/sbin:/sbin;set -e", calls)
        self.assertIn("install -S -o root -g wheel -m 755", calls)
        self.assertIn("visudo -c>/dev/null||{ rm -f $S;exit 1;}", calls)
        self.assertLess(len(calls.splitlines()[0]), 700 + 200)   # the dialog text is capped at 700 by the script
        p, calls = self.guarded("--rollback")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("rm -f /etc/sudoers.d/sudo-ask-grant", calls)
        self.assertIn("PATH=/usr/bin:/bin:/usr/sbin:/sbin; rm -f", calls)
        self.assertIn("rm -rf /var/db/sudo-ask", calls)

    # ---- round 3 LOW-1: the install proves the shared ticket is off, or undoes itself

    def fake_sudo_dir(self, listing, rc=0):
        d = pathlib.Path(tempfile.mkdtemp(prefix="sag-guard-fake-"))
        self.addCleanup(lambda: __import__("shutil").rmtree(d, ignore_errors=True))
        text = "#!/bin/bash\necho \"SUDO $*\" >> \"$FAKE_LOG\"\ncat <<'LISTING'\n%s\nLISTING\nexit %d\n" % (listing, rc)
        (d / "sudo").write_text(text)
        (d / "sudo").chmod(0o755)
        return d

    ME = subprocess.run(["/usr/bin/id", "-un"], capture_output=True, text=True, check=True).stdout.strip()

    def real_listing(self, user=("env_reset, timestamp_timeout=0",), runas=(), user_header=True, helper=True,
                     runas_header=None, stray=None, second_runas=False):
        """`sudo -l` as sudo prints it (display_privs/display_bound_defaults): the user section, then the Runas/Command-specific
        section: every Defaults> entry, then every Defaults! entry, one per line EXCEPT that the first Defaults! entry is glued
        onto the end of the last Defaults> line (no newline, the next entry's 4 spaces of indent between). The drop-in's own
        `Defaults!HELPER ... timestamp_timeout=0` is the last Defaults! entry. Then the rules."""
        me = self.ME
        out = []
        if user_header:
            out += ["Matching Defaults entries for %s on h:" % me] + ["    " + u for u in user] + [""]
        gt = [r for r in runas if r.startswith("Defaults>")]
        bang = [r for r in runas if not r.startswith("Defaults>")]
        if helper:
            bang.append("Defaults!%s env_reset, timestamp_timeout=0" % HELPER_PATH)
        lines = ["    " + r for r in gt]
        if gt and bang:
            lines[-1] += "    " + bang[0]
            bang = bang[1:]
        lines += ["    " + r for r in bang]
        out += [runas_header or "Runas and Command-specific defaults for %s:" % me]
        if stray:
            out += [stray]
        out += lines
        if second_runas:
            out += ["Runas and Command-specific defaults for %s:" % me, "    Defaults!/bin/x env_reset"]
        out += ["", "User %s may run the following commands on h:" % me,
                "    (root) NOPASSWD: %s exec *, %s status" % (HELPER_PATH, HELPER_PATH)]
        return "\n".join(out)

    def test_the_fixture_is_sudos_real_layout(self) -> None:   # round-5 LOW-2: the glued line
        text = self.real_listing(runas=("Defaults>root !requiretty",))
        self.assertIn("    Defaults>root !requiretty    Defaults!%s env_reset, timestamp_timeout=0" % HELPER_PATH, text)
        self.assertEqual(len([ln for ln in text.splitlines() if "Defaults!" in ln]), 1)   # the entry is not also on its own line

    @macos_only
    def test_install_passes_when_the_listing_says_the_ticket_is_off(self) -> None:
        for name, listing in (
                ("plain", self.real_listing()),
                ("0.0 among other entries", self.real_listing(user=("env_reset, timestamp_timeout=0.0, mail_badpass",))),
                ("a later 0 beats an earlier 5", self.real_listing(user=("timestamp_timeout=5, timestamp_type=global, timestamp_timeout=0",))),
                ("a bare negation is 0", self.real_listing(user=("env_reset, timestamp_timeout=5", "!timestamp_timeout"))),
                ("another command's Defaults! of 0", self.real_listing(runas=("Defaults!/usr/bin/foo timestamp_timeout=0",))),
                ("a Defaults> entry (glued to the helper's line, as sudo prints it)", self.real_listing(runas=("Defaults>root !requiretty",))),
                ("two Defaults> entries and another Defaults!", self.real_listing(
                    runas=("Defaults>a env_keep+=X", "Defaults>root !requiretty", "Defaults!/usr/bin/foo !requiretty"))),
                ("an explicit plus sign", self.real_listing(user=("timestamp_timeout=5, timestamp_timeout=+0",))),
                ("noise before the user section", "sudo: some warning\n" + self.real_listing())):
            with self.subTest(name):
                p, calls = self.guarded(fake_dir=self.fake_sudo_dir(listing))
                self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
                self.assertIn("the sudo ticket is off", p.stdout)
                self.assertIn("SUDO -n -l", calls)
                self.assertNotIn("rm -f /etc/sudoers.d", calls)

    @macos_only
    def test_install_rolls_back_when_the_ticket_is_not_proven_off(self) -> None:
        cases = {
            "another file sets it later": (self.real_listing(user=("timestamp_timeout=0, timestamp_timeout=5",)), 0),
            "never expires": (self.real_listing(user=("timestamp_timeout=-1",)), 0),
            "user line missing (only the helper's own Defaults! says 0)": (self.real_listing(user=("env_reset",)), 0),
            "a Defaults> entry for root": (self.real_listing(runas=("Defaults>root timestamp_timeout=15",)), 0),
            "a Defaults> entry, negated": (self.real_listing(runas=("Defaults>root !timestamp_timeout",)), 0),
            "an unrecognised entry": (self.real_listing(runas=("Defaults@somehost timestamp_timeout=15",)), 0),
            "another command gets a ticket": (self.real_listing(runas=("Defaults!/usr/bin/foo timestamp_timeout=15",)), 0),
            "another command never expires": (self.real_listing(runas=("Defaults!/usr/bin/foo timestamp_timeout=-1",)), 0),
            "an unreadable value": (self.real_listing(user=("timestamp_timeout=abc",)), 0),
            "the header names another user": ("Matching Defaults entries for someone_else on h:\n    timestamp_timeout=0\n\n"
                                              "Runas and Command-specific defaults for someone_else:\n    Defaults!x timestamp_timeout=0", 0),
            "no user section at all": (self.real_listing(user_header=False), 0),
            "a negated value is not valid": (self.real_listing(user=("!timestamp_timeout=5",)), 0),
            "a Defaults> ticket, glued to the helper's line": (self.real_listing(runas=("Defaults>root timestamp_timeout=15",)), 0),
            "0_0 after a real 15": (self.real_listing(user=("timestamp_timeout=0, timestamp_timeout=15, timestamp_timeout=0_0",)), 0),
            "0e5 after a real 15": (self.real_listing(user=("timestamp_timeout=15, timestamp_timeout=0e5",)), 0),
            "a quoted list hides a zero": (self.real_listing(user=('timestamp_timeout=15, env_keep+="X ,timestamp_timeout=0, Y"',)), 0),
            "a renamed Runas header": (self.real_listing(runas=("Defaults>root timestamp_timeout=15",),
                                                         runas_header="Runas and Command-specific settings for %s:" % self.ME), 0),
            "a stray column-0 line in the Runas section": (self.real_listing(runas=("Defaults>root timestamp_timeout=15",),
                                                                             stray="sudo: unable to resolve host"), 0),
            "the helper's own Defaults! line is missing": (self.real_listing(helper=False), 0),
            "two Runas sections": (self.real_listing(second_runas=True), 0),
            "a Runas section for another user": (self.real_listing(runas_header="Runas and Command-specific defaults for someone_else:"), 0),
            "listing fails": ("sudo: a password is required", 1),
            "empty listing": ("", 0)}
        for name, (listing, rc) in cases.items():
            with self.subTest(name):
                p, calls = self.guarded(fake_dir=self.fake_sudo_dir(listing, rc))
                self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
                self.assertIn("rolling it back", p.stderr)
                self.assertNotIn("Traceback", p.stderr + p.stdout)
                for prefix, said in (("a Defaults> entry", "a Defaults> entry sets"), ("an unrecognised entry", "an unrecognised entry sets"),
                                     ("another command", "a Defaults! entry gives a ticket"),
                                     ("a Defaults> ticket, glued", "a Defaults> entry sets timestamp_timeout"),
                                     ("0_0", "is unreadable"), ("0e5", "is unreadable"), ("a quoted list", "is unreadable"),
                                     ("a renamed", "unrecognised line"), ("a stray", "unrecognised line"),
                                     ("the helper's own", "own Defaults! line is missing"), ("two Runas", "has no single"),
                                     ("a Runas section for another", "is not the one for")):
                    if name.startswith(prefix):
                        self.assertIn(said, p.stderr + p.stdout)   # for the right reason
                if name.startswith("user line missing"):
                    self.assertIn("has no timestamp_timeout", p.stderr + p.stdout)   # said so, and the helper's line did not count
                lines = calls.splitlines()
                install = [i for i, ln in enumerate(lines) if "visudo -cf" in ln]
                undone = [i for i, ln in enumerate(lines) if ln.startswith("/bin/sh -c PATH=/usr/bin:/bin:/usr/sbin:/sbin; rm -f /etc/sudoers.d/sudo-ask-grant")]
                self.assertEqual(len(install), 1, calls)
                self.assertEqual(len(undone), 1, calls)
                self.assertLess(install[0], undone[0])

    def checks_sudo_dir(self, listing, true_rc=1):
        """A fake sudo for --ticket-checks: `-n -l` prints the listing (a German header unless the C locale was asked for),
        `-n /usr/bin/true` exits true_rc, and every call is logged with the locale it saw."""
        d = pathlib.Path(tempfile.mkdtemp(prefix="sag-guard-fake-"))
        self.addCleanup(lambda: __import__("shutil").rmtree(d, ignore_errors=True))
        text = ('#!/bin/bash\necho "SUDO $* [LC_ALL=${LC_ALL-unset} LANG=${LANG-unset}]" >> "$FAKE_LOG"\n'
                'if [ "$1 $2" = "-n -l" ]; then\n  if [ "${LC_ALL-}" = C ]; then cat <<\'L\'\n%s\nL\n'
                '  else cat <<\'L\'\n%s\nL\n  fi\n  exit 0\nfi\nexit %d\n') % (
            listing, listing.replace("Matching Defaults entries for", "Passende Standardwerte fuer").replace(
                "Runas and Command-specific defaults for", "Runas- und befehlsspezifische Standardwerte fuer"), true_rc)
        (d / "sudo").write_text(text)
        (d / "sudo").chmod(0o755)
        return d

    @macos_only
    def test_ticket_checks_pass_when_listed_off_and_a_plain_sudo_is_refused(self) -> None:   # round-5 LOW-4
        p, calls = self.guarded("--ticket-checks", fake_dir=self.checks_sudo_dir(self.real_listing(), true_rc=1))
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("the sudo ticket is off", p.stdout)
        self.assertNotIn("FAIL", p.stdout)
        self.assertIn("SUDO -n /usr/bin/true", calls)

    @macos_only
    def test_ticket_checks_fail_when_a_plain_sudo_succeeds(self) -> None:   # the behavioural half, not a source-text check
        p, calls = self.guarded("--ticket-checks", fake_dir=self.checks_sudo_dir(self.real_listing(), true_rc=0))
        self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
        self.assertIn("'sudo -n /usr/bin/true' succeeded", p.stdout)
        self.assertIn("roll back", p.stdout)          # the advice: roll back, never "sudo -k and verify again"
        self.assertNotIn("sudo -k", p.stdout)

    @macos_only
    def test_ticket_checks_ask_for_the_listing_in_the_c_locale(self) -> None:   # the fake prints a German header otherwise
        p, calls = self.guarded("--ticket-checks", fake_dir=self.checks_sudo_dir(self.real_listing()))
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("SUDO -n -l [LC_ALL=C LANG=C]", calls)
        self.assertNotIn("Standardwerte", p.stdout)

    def test_ticket_checks_are_read_only_and_guarded(self) -> None:
        p, calls = self.guarded("--ticket-checks", with_fake=False)
        self.assertEqual(p.returncode, 2)             # no temp fake and no --live: refuses before any call
        self.assertEqual(calls, "")

    @macos_only
    def test_the_listing_macos_prints_passes_the_gate(self) -> None:   # the live install of 2026-11-23 rolled back on this
        listing = self.real_listing(user=(REAL_MACOS_USER_LINE,), runas=(
            "Defaults!/usr/local/bin/sudo-secretspec timestamp_timeout=0",
            "Defaults!/opt/sudo-secretspec-test/bin/sudo-secretspec timestamp_timeout=0"))
        p, calls = self.guarded("--ticket-checks", fake_dir=self.checks_sudo_dir(listing))
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("the sudo ticket is off", p.stdout)
        self.assertNotIn("unreadable", p.stdout)

    @macos_only
    def test_quoted_values_are_ignored_unless_they_mention_the_ticket(self) -> None:
        bad = {
            "a quoted list hides a zero": 'env_keep+="X ,timestamp_timeout=0, Y", timestamp_timeout=15',
            "a quoted ticket value": 'timestamp_timeout="0"',
            "a single-quoted ticket value": "timestamp_timeout=\'0\'",
            "an unterminated quote swallows the zero": 'timestamp_timeout=15, env_keep+="X, timestamp_timeout=0',
            "an escaped quote does not end it": r'timestamp_timeout=15, env_keep+="X\" , timestamp_timeout=0, Y"',
            "a backslash-escaped comma outside quotes": r"timestamp_timeout=5, lecture_file=/x\,timestamp_timeout=0",
            "an apostrophe in an unquoted value before a quoted list": "timestamp_timeout=5, lecture_file=/it's, env_keep+=\"x', timestamp_timeout=0, y z\"",
            "a backslash before an escaped quote inside quotes": r'timestamp_timeout=5, env_keep+="a\\"b, timestamp_timeout=0, c d"',
            "backslash before closing quote followed by quoted list": r'timestamp_timeout=5, env_keep+="a\\", x="b, timestamp_timeout=0, c"',
            "the real line with a later 15": REAL_MACOS_USER_LINE + ", timestamp_timeout=15",
            "the real line, last quoted": REAL_MACOS_USER_LINE + ', env_keep+="timestamp_timeout=0"',
        }
        for name, line in bad.items():
            with self.subTest(name):
                p, _ = self.guarded("--ticket-checks", fake_dir=self.checks_sudo_dir(self.real_listing(user=(line,))))
                self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
                self.assertNotIn("Traceback", p.stdout + p.stderr)
        good = {
            "quoted values with spaces and commas elsewhere": 'env_keep+="A B, C", timestamp_timeout=0',
            "a quote with a trailing 0 after it": 'env_keep+="A,B", timestamp_timeout=5, timestamp_timeout=0',
            "single quotes elsewhere": "env_keep+=\'A B\', timestamp_timeout=0",
        }
        for name, line in good.items():
            with self.subTest(name):
                p, _ = self.guarded("--ticket-checks", fake_dir=self.checks_sudo_dir(self.real_listing(user=(line,))))
                self.assertEqual(p.returncode, 0, p.stdout + p.stderr)

    # ---- the grant/revoke/status/exec checks run the commands: `sudo -n -l CMD` only asks whether CMD is allowed at all
    PW = "sudo: a password is required"

    def behaviour_sudo_dir(self, status_out=None, **over):
        """A fake sudo for --behaviour-checks. Each key is the command after `sudo -n BIN`: (rc, stderr) as an admin with a
        password on a real macOS prints them (the default scenario is a healthy install). Messages are German unless LC_ALL=C."""
        sc = {"grant": (1, self.PW), "revoke": (0, ""), "revoke extra": (1, self.PW), "status": (1, ""),
              "exec": (75, "sudo-ask-granted: no open window")}
        sc.update(over)
        if status_out is None:
            s_rc, s_err = sc["status"]
            status_out = "" if s_err else ("open=1\nreason=window open\n" if s_rc == 0 else "open=0\nreason=no window is open\n")
        d = pathlib.Path(tempfile.mkdtemp(prefix="sag-guard-fake-"))
        self.addCleanup(lambda: __import__("shutil").rmtree(d, ignore_errors=True))
        import shlex
        arms = []
        for key, pat in (("grant", "grant 60s"), ("revoke extra", "revoke extra"), ("revoke", "revoke"), ("status", "status"),
                         ("exec", "exec -- /usr/bin/true")):
            rc, err = sc[key]
            msg = '"$(tr_msg)"' if err == self.PW else shlex.quote(err)
            out = shlex.quote(status_out) if key == "status" else "''"
            arms.append("  %s) out=%s; msg=%s; code=%d ;;" % (shlex.quote("-n %s %s" % (HELPER_PATH, pat)), out, msg, rc))
        text = ('#!/bin/bash\necho "SUDO $* [LC_ALL=${LC_ALL-unset} LANG=${LANG-unset}]" >> "$FAKE_LOG"\n'
                'tr_msg() { if [ "${LC_ALL-}" = C ]; then printf "%s" "sudo: a password is required"; '
                'else printf "%s" "sudo: ein Passwort ist erforderlich"; fi; }\n'
                'case "$*" in\n' + "\n".join(arms) + '\n  *) out=""; msg="unexpected: $*"; code=99 ;;\nesac\n'
                '[ -n "$out" ] && printf "%s" "$out"\n'
                '[ -n "$msg" ] && echo "$msg" >&2\nexit $code\n')
        (d / "sudo").write_text(text)
        (d / "sudo").chmod(0o755)
        return d

    def behaviour(self, status_out=None, **over):
        p, calls = self.guarded("--behaviour-checks", fake_dir=self.behaviour_sudo_dir(status_out=status_out, **over))
        return p, calls

    @macos_only
    def test_behaviour_checks_pass_on_a_healthy_install(self) -> None:
        p, calls = self.behaviour()
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        for line in ("grant needs authentication", "revoke needs no password", "revoke with extra arguments is refused by sudo",
                     "status works without a password (exit 1)", "exec refuses with no window (75)"):
            self.assertIn("ok    " + line, p.stdout)
        self.assertNotIn("FAIL", p.stdout)
        for call in ("grant 60s", "revoke", "revoke extra", "status", "exec -- /usr/bin/true"):
            self.assertIn("SUDO -n %s %s [LC_ALL=C LANG=C]" % (HELPER_PATH, call), calls)    # run, never `-n -l`, in the C locale
        self.assertNotIn(" -l ", calls)
        # LOW-3: status must run BEFORE revoke so an open window is never revoked
        lines = calls.splitlines()
        i_status = next(i for i, ln in enumerate(lines) if " status [" in ln)
        i_revoke = next(i for i, ln in enumerate(lines) if " revoke [" in ln)
        self.assertLess(i_status, i_revoke, calls)

    @macos_only
    def test_behaviour_checks_pass_when_a_window_is_open_and_skip_revoke(self) -> None:
        p, calls = self.behaviour(status=(0, ""), exec=(0, ""))
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("a window is open; revoke check skipped", p.stdout)
        self.assertIn("a window is open; exec check skipped", p.stdout)
        self.assertNotIn("SUDO -n %s revoke [" % HELPER_PATH, calls)   # active window must not be revoked
        self.assertIn("SUDO -n %s revoke extra [" % HELPER_PATH, calls)

    @macos_only
    def test_behaviour_checks_catch_each_failure_for_the_right_reason(self) -> None:
        for name, kw, said in (
                ("grant ran without a password", {"grant": (0, "")}, "grant ran WITHOUT a password"),
                ("grant failed on its own, not sudo's refusal", {"grant": (1, "helper: fresh authentication needed")}, "not because sudo wanted a password"),
                ("grant helper text mimicking sudo refusal is rejected (anchored)", {"grant": (1, "sudo-ask-granted: a password is required")}, "not because sudo wanted a password"),
                ("grant helper text mimicking may not run sudo is rejected (anchored)", {"grant": (1, "helper: user may not run sudo")}, "not because sudo wanted a password"),
                ("revoke needs a password", {"revoke": (1, self.PW)}, "revoke needs a password"),
                ("revoke failed", {"revoke": (3, "helper: boom")}, "revoke failed (exit 3)"),
                ("revoke extra let through", {"revoke extra": (0, "")}, "revoke with extra arguments was let through"),
                ("revoke extra failed on its own", {"revoke extra": (2, "helper: usage")}, "not because sudo refused it"),
                ("status needs a password", {"status": (1, self.PW)}, "status needs a password"),
                ("status localized refusal with no open= line fails closed", {"status": (1, "sudo: ein Passwort ist notwendig"), "status_out": ""}, "status failed (exit 1)"),
                ("status exit 0 without open=1 line fails closed", {"status": (0, ""), "status_out": "something else\n"}, "status failed (exit 0)"),
                ("status crashed", {"status": (70, "helper: crash")}, "status failed (exit 70)"),
                ("exec inconclusive when status failed", {"status": (70, "helper: crash")}, "exec check inconclusive (status failed; exec exited 75)"),
                ("exec needs a password", {"exec": (1, self.PW)}, "exec needs a password"),
                ("exec ran", {"exec": (0, "")}, "exec with no window exited 0")):
            with self.subTest(name):
                p, _ = self.behaviour(**kw)
                self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
                self.assertIn("FAIL  ", p.stdout)
                self.assertIn(said, p.stdout)
                if name == "exec inconclusive when status failed":
                    self.assertNotIn("exited 75 (want 75)", p.stdout)

    @macos_only
    def test_behaviour_checks_accept_not_allowed_as_sudos_refusal(self) -> None:   # a non-admin user: no password rule at all
        na = "Sorry, user x is not allowed to execute '/usr/local/libexec/sudo-ask-granted grant 60s' as root on h."
        mn = "Sorry, user x may not run sudo on h."
        p, _ = self.behaviour(grant=(1, na), **{"revoke extra": (1, mn)})
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)

    def test_behaviour_checks_are_guarded(self) -> None:
        p, calls = self.guarded("--behaviour-checks", with_fake=False)
        self.assertEqual(p.returncode, 2)
        self.assertEqual(calls, "")

    def test_verify_runs_the_same_behaviour_checks_and_never_asks_with_dash_l(self) -> None:
        src = SETUP.read_text()
        self.assertIn("behaviour_checks /usr/bin/sudo\n", src)
        self.assertNotRegex(src, r'sudo -n -l "\$BIN"')             # `-l CMD` says only that CMD is allowed at all
        self.assertNotRegex(src, r'"\$[0-9A-Za-z_]+" -n -l "\$BIN"')

    def test_the_gate_and_the_verify_use_the_same_proof(self) -> None:
        src = SETUP.read_text()
        self.assertIn("ticket_checks /usr/bin/sudo || fail=1", src)         # --verify on the real machine: the same two checks
        self.assertIn('"$0" --verify --live || gate_failed=1', src)         # a live install runs it and undoes itself
        self.assertIn("run_root /bin/sh -c \"$rollback_body\"", src)
        self.assertNotIn("NOTE  the ticket is off", src)                     # no longer a note: a failing check

    def test_verify_never_runs_without_live(self) -> None:
        p, _ = self.guarded("--verify", with_fake=False)
        self.assertEqual(p.returncode, 2)

    def test_read_only_modes_need_no_guard(self) -> None:
        for args in (("--print",), ("--check",)):
            p, calls = self.guarded(*args, with_fake=False)
            self.assertIn(p.returncode, (0, 3), p.stderr)
            self.assertEqual(calls, "")

    def test_justfile_recipes_pass_live(self) -> None:
        jf = (ROOT / "justfile").read_text()
        for mode in ("", " --verify", " --rollback"):
            self.assertIn("sudo-ask-grant-setup.sh%s --live\n" % mode, jf)

    def test_script_syntax(self) -> None:
        for f in (SETUP, CLIENT):
            self.assertEqual(subprocess.run(["bash", "-n", str(f)], check=False).returncode, 0)


class ClientTests(unittest.TestCase):
    """bin/sudo-ask as a patched copy driven by fakes (absolute paths, one state dir)."""

    FAKE_SUDO = """#!/bin/bash
echo "sudo $*" >> "$FAKE_STATE/calls"
[ "$1" = -n ] && [ -f "$FAKE_STATE/n_needs_auth" ] && exit 1   # a sudoers line that needs authentication
[ "$1" = -k ] && shift
[ $# -eq 0 ] && exit 0
[ "$1" = -n ] && shift
exec "$@"
"""
    FAKE_OSA = """#!/bin/bash
echo "dialog: $*" >> "$FAKE_STATE/calls"
cat "$FAKE_STATE/answer" 2>/dev/null || echo "Allow|false"
"""
    FAKE_PING = """#!/bin/bash
echo "ping: $*" >> "$FAKE_STATE/calls"
"""
    # The fake approval-gate: status/check/ask driven by files in FAKE_STATE (open_until, check_rc, exec_rc).
    FAKE_GATE = """#!/bin/bash
echo "gate $*" >> "$FAKE_STATE/calls"
case $1 in
  status)
    if [ -f "$FAKE_STATE/open_until" ]; then
      e=$(cat "$FAKE_STATE/open_until")
      echo open=1; echo reason=window open; echo expires_epoch=$e
      echo expires_utc=$(TZ=UTC gdate -d @$e +%Y-%m-%dT%H:%M:%SZ); echo remaining_s=$((e - $(gdate +%s)))
      exit 0
    fi
    echo open=0; echo reason="no window is open"; exit 1 ;;
  check)
    [ -f "$FAKE_STATE/open_until" ] || exit 1
    [ "$(cat "$FAKE_STATE/check_rc" 2>/dev/null || echo 0)" = 0 ] || exit 1
    exit 0 ;;
  ask) while [ "$1" != -- ]; do shift; done; shift
       echo "ran: $*" >> "$FAKE_STATE/calls"; exit "$(cat "$FAKE_STATE/exec_rc" 2>/dev/null || echo 0)" ;;
esac
exit 0
"""
    FAKE_HELPER = """#!/bin/bash
echo "helper $*" >> "$FAKE_STATE/calls"
case $1 in
  grant) date +%s >/dev/null; echo $(( $(gdate +%s) + 28800 )) > "$FAKE_STATE/open_until" ;;
  revoke) rm -f "$FAKE_STATE/open_until" ;;
esac
exit 0
"""

    @classmethod
    def setUpClass(cls) -> None:
        cls.tmp = tempfile.TemporaryDirectory()
        base = pathlib.Path(cls.tmp.name)
        cls.fakes = {}
        for name, body in (("sudo", cls.FAKE_SUDO), ("osascript", cls.FAKE_OSA),
                           ("hermes-ping", cls.FAKE_PING), ("sudo-ask-granted", cls.FAKE_HELPER),
                           ("approval-gate", cls.FAKE_GATE)):
            f = base / name
            f.write_text(body)
            f.chmod(0o755)
            cls.fakes[name] = f
        src = CLIENT.read_text()
        for old, new in (("HELPER=/usr/local/libexec/sudo-ask-granted\n", "HELPER=%s\n" % cls.fakes["sudo-ask-granted"]),
                         ("SUDO=/usr/bin/sudo\n", "SUDO=%s\n" % cls.fakes["sudo"]),
                         ("OSASCRIPT=/usr/bin/osascript\n", "OSASCRIPT=%s\n" % cls.fakes["osascript"]),
                         ("PING=hermes-ping\n", "PING=%s\n" % cls.fakes["hermes-ping"]),
                         ('GATE=$(dirname "$(/usr/bin/readlink -f "${BASH_SOURCE[0]}")")/approval-gate\n',
                          "GATE=%s\n" % cls.fakes["approval-gate"])):
            assert src.count(old) == 1, old
            src = src.replace(old, new)
        cls.client = base / "sudo-ask"
        cls.client.write_text(src)
        cls.client.chmod(0o755)

    @classmethod
    def tearDownClass(cls) -> None:
        cls.tmp.cleanup()

    def setUp(self) -> None:
        self.state = pathlib.Path(tempfile.mkdtemp(prefix="sag-state-"))
        self.addCleanup(lambda: __import__("shutil").rmtree(self.state, ignore_errors=True))

    def run_client(self, *args, helper=True):
        env = {"PATH": PATH, "HOME": str(self.state), "XDG_STATE_HOME": str(self.state / "xdg"),
               "FAKE_STATE": str(self.state), "SUDO_ASK_MAX_WAIT": "1", "LANG": "en_US.UTF-8"}
        client = self.client
        if not helper:  # same copy, helper path that does not exist
            client = self.state / "sudo-ask"
            client.write_text(self.client.read_text().replace(str(self.fakes["sudo-ask-granted"]), "/nonexistent/helper"))
            client.chmod(0o755)
        return subprocess.run([str(client), *args], capture_output=True, text=True, env=env,
                              cwd=str(self.state), check=False)

    def calls(self):
        f = self.state / "calls"
        return f.read_text().splitlines() if f.exists() else []

    def log(self):
        f = self.state / "xdg" / "sudo-ask" / "log"
        return f.read_text() if f.exists() else ""

    def open_window(self, secs=3600):
        (self.state / "open_until").write_text(str(int(time.time()) + secs))

    def dialogs(self):
        return [c for c in self.calls() if c.startswith("dialog:")]

    def test_no_window_normal_path_unchanged(self) -> None:
        p = self.run_client("echo", "hi there")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(len(self.dialogs()), 1)
        self.assertIn("sudo -k echo hi there", self.calls())   # MED-1: -k, so no machine-wide ticket is left behind
        self.assertNotIn("sudo echo hi there", self.calls())
        self.assertIn("ALLOWED", self.log())
        self.assertNotIn("GRANTED-WINDOW", self.log())

    def test_helper_absent_normal_path(self) -> None:
        p = self.run_client("echo", "x", helper=False)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(len(self.dialogs()), 1)

    def test_gate_absent_normal_path(self) -> None:
        self.open_window()
        client = self.state / "sudo-ask"
        client.write_text(self.client.read_text().replace(str(self.fakes["approval-gate"]), "/nonexistent/gate"))
        client.chmod(0o755)
        env = {"PATH": PATH, "HOME": str(self.state), "XDG_STATE_HOME": str(self.state / "xdg"),
               "FAKE_STATE": str(self.state), "SUDO_ASK_MAX_WAIT": "1"}
        p = subprocess.run([str(client), "echo", "x"], capture_output=True, text=True, env=env, cwd=str(self.state), check=False)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(len(self.dialogs()), 1)
        self.assertNotIn("GRANTED-WINDOW", self.log())

    def test_deny_still_denies(self) -> None:
        (self.state / "answer").write_text("Deny|false")
        p = self.run_client("echo", "x")
        self.assertEqual(p.returncode, 1)
        self.assertNotIn("sudo -k echo x", self.calls())

    def test_open_window_runs_without_dialog(self) -> None:
        self.open_window()
        p = self.run_client("echo", "hi")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(self.dialogs(), [])
        self.assertIn("ran: echo hi", self.calls())
        self.assertIn("GRANTED-WINDOW", self.log())
        self.assertNotIn("sudo echo hi", self.calls())

    def test_window_exit_code_is_the_commands(self) -> None:
        self.open_window()
        (self.state / "exec_rc").write_text("7")
        self.assertEqual(self.run_client("false").returncode, 7)

    def test_denylisted_command_still_prompts_inside_a_window(self) -> None:
        self.open_window()
        (self.state / "check_rc").write_text("76")
        p = self.run_client("visudo")
        self.assertEqual(len(self.dialogs()), 1)
        self.assertNotIn("ran: visudo", self.calls())
        self.assertNotIn("GRANTED-WINDOW", self.log())

    def test_option_or_assignment_first_skips_the_window_path(self) -> None:
        self.open_window()
        for args in (("-n", "true"), ("FOO=1", "true")):
            with self.subTest(args=args):
                (self.state / "calls").unlink(missing_ok=True)
                self.run_client(*args)
                self.assertEqual(len(self.dialogs()), 1)
                self.assertFalse([c for c in self.calls() if c.startswith("ran:")])

    def test_k_probe_in_a_window_has_no_dialog_and_no_fresh_auth(self) -> None:
        self.open_window()
        for args in (("-k", "/usr/bin/printf", "x y"), ("-k", "-k", "/usr/bin/printf", "x y")):
            with self.subTest(args=args):
                (self.state / "calls").unlink(missing_ok=True)
                p = self.run_client(*args)
                self.assertEqual(p.returncode, 0, p.stderr)
                self.assertEqual(self.dialogs(), [])
                calls = self.calls()
                self.assertIn("gate check --gate sudo-ask -- /usr/bin/printf x y", calls)
                self.assertIn("gate ask --gate sudo-ask --reason sudo-ask -- /usr/bin/printf x y", calls)
                self.assertIn("ran: /usr/bin/printf x y", calls)
                self.assertFalse([c for c in calls if c.startswith("sudo")], "no sudo, so no -k and no fresh auth")
                self.assertIn("GRANTED-WINDOW", self.log())

    def test_k_probe_without_a_window_is_the_normal_dialog_with_k_kept(self) -> None:
        p = self.run_client("-k", "/usr/bin/printf", "x")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(len(self.dialogs()), 1)
        self.assertIn("sudo -k /usr/bin/printf x", self.calls())
        self.assertNotIn("GRANTED-WINDOW", self.log())

    def test_k_probe_denied_by_the_gate_inside_a_window_prompts(self) -> None:
        self.open_window()
        (self.state / "check_rc").write_text("1")
        self.run_client("-k", "visudo")
        self.assertEqual(len(self.dialogs()), 1)
        self.assertIn("sudo -k visudo", self.calls())
        self.assertFalse([c for c in self.calls() if c.startswith("ran:")])

    def test_k_alone_or_before_another_option_never_takes_the_window_path(self) -> None:
        self.open_window()
        for args in (("-k",), ("-k", "-n", "true"), ("-k", "FOO=1", "true")):
            with self.subTest(args=args):
                (self.state / "calls").unlink(missing_ok=True)
                self.run_client(*args)
                self.assertEqual(len(self.dialogs()), 1)
                self.assertFalse([c for c in self.calls() if c.startswith("ran:")])
                self.assertFalse([c for c in self.calls() if c.startswith("gate check")])

    def test_no_window_bypasses_open_window_and_never_passes_flag_to_sudo(self) -> None:
        self.open_window()
        for args, want_sudo in (
            (("--no-window", "/usr/bin/true"), "sudo -k /usr/bin/true"),
            (("--no-window", "-k", "/usr/bin/printf", "hi"), "sudo -k /usr/bin/printf hi"),
        ):
            with self.subTest(args=args):
                (self.state / "calls").unlink(missing_ok=True)
                p = self.run_client(*args)
                self.assertEqual(p.returncode, 0, p.stderr)
                self.assertEqual(len(self.dialogs()), 1)
                calls = self.calls()
                self.assertIn(want_sudo, calls)
                self.assertFalse([c for c in calls if c.startswith(("gate check", "gate ask", "ran:"))], calls)
                self.assertFalse([c for c in calls if "--no-window" in c], calls)
                self.assertNotIn("GRANTED-WINDOW", self.log())

    def test_no_window_rejects_missing_command_or_subcommands(self) -> None:
        self.open_window()
        for args in (("--no-window",), ("--no-window", "-k"), ("--no-window", "-k", "-k"),
                     ("--no-window", "--grant", "1h"), ("--no-window", "--revoke"), ("--no-window", "--status")):
            with self.subTest(args=args):
                (self.state / "calls").unlink(missing_ok=True)
                p = self.run_client(*args)
                self.assertEqual(p.returncode, 64, p.stdout + p.stderr)
                self.assertEqual(self.calls(), [])

    def test_window_is_decided_by_the_gate_not_reimplemented(self) -> None:
        src = CLIENT.read_text()
        for name in ("status --check", "read_grant", "exec --"):
            self.assertNotIn(name, src)

    @macos_only
    def test_status(self) -> None:
        p = self.run_client("--status")
        self.assertEqual(p.returncode, 1)
        self.assertIn("none", p.stdout)
        self.open_window(2 * 3600 + 120)
        p = self.run_client("--status")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertRegex(p.stdout, r"OPEN until \d{4}-\d\d-\d\d \d\d:\d\d (AM|PM) E[SD]T \(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ; 2h\d+m left\)")
        self.assertEqual(self.run_client("status").returncode, 0)  # bare word, no program named status
        self.assertEqual(self.run_client("--status", "x").returncode, 64)

    def test_grant_default_is_8h_with_dialog_note_and_ping(self) -> None:
        p = self.run_client("--grant")
        self.assertEqual(p.returncode, 0, p.stderr)
        calls = self.calls()
        self.assertIn("helper grant 8h", calls)
        self.assertTrue(any("OPENS AN APPROVAL WINDOW for 8h" in c for c in self.dialogs()))
        grant_call = next(c for c in calls if c.startswith("sudo ") and "grant" in c)
        self.assertTrue(grant_call.startswith("sudo -k "), grant_call)   # the helper proves fresh auth by this -k
        self.assertLess(calls.index("sudo -k"), calls.index(grant_call))
        self.assertTrue(any(c.startswith("ping: sudo-ask: approval window open until") for c in calls))
        self.assertIn("OPEN until", p.stdout)
        self.assertIn("WINDOW-GRANT(", self.log())

    def test_grant_with_duration_and_bare_word(self) -> None:
        for args, dur in (("--grant", "30m"), ("grant", "2h")):
            with self.subTest(args=args):
                (self.state / "calls").unlink(missing_ok=True)
                self.assertEqual(self.run_client(args, dur).returncode, 0)
                self.assertIn("helper grant " + dur, self.calls())

    def test_grant_junk_refused_before_any_dialog(self) -> None:
        for d in ("25h", "1441m", "0m", "59s", "abc", "8", "-1h", "1.5h", "999999d"):
            with self.subTest(d=d):
                (self.state / "calls").unlink(missing_ok=True)
                p = self.run_client("--grant", d)
                self.assertEqual(p.returncode, 64, p.stderr)
                self.assertEqual(self.calls(), [])
        self.assertEqual(self.run_client("--grant", "1h", "extra").returncode, 64)

    def test_grant_exactly_24h_ok(self) -> None:
        self.assertEqual(self.run_client("--grant", "24h").returncode, 0)
        self.assertIn("helper grant 24h", self.calls())

    def test_grant_denied_in_dialog_never_reaches_the_helper(self) -> None:
        (self.state / "answer").write_text("Deny|false")
        p = self.run_client("--grant", "1h")
        self.assertEqual(p.returncode, 1)
        self.assertFalse([c for c in self.calls() if c.startswith("helper grant")])

    def test_grant_without_helper(self) -> None:
        p = self.run_client("--grant", "1h", helper=False)
        self.assertEqual(p.returncode, 1)
        self.assertEqual(self.dialogs(), [])

    def test_revoke(self) -> None:
        self.open_window()
        p = self.run_client("--revoke")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("helper revoke", self.calls())
        self.assertIn("sudo -n %s revoke" % self.fakes["sudo-ask-granted"], self.calls())   # ruling 3: no auth needed
        self.assertNotIn("sudo -k", self.calls())
        self.assertEqual(self.dialogs(), [])
        self.assertFalse((self.state / "open_until").exists())
        self.assertTrue(any(c.startswith("ping: sudo-ask: approval window revoked") for c in self.calls()))
        self.assertIn("WINDOW-REVOKE", self.log())

    def test_status_warns_when_the_grant_file_expires_later_than_the_grant_said(self) -> None:   # round 3: show the file's expiry
        marker = self.state / "xdg" / "sudo-ask" / "window-expires"
        marker.parent.mkdir(parents=True)
        self.open_window(7200)
        marker.write_text(str(int(time.time()) + 7200))
        self.assertNotIn("WARNING", self.run_client("--status").stdout)        # as granted
        marker.write_text(str(int(time.time()) + 1800))                        # granted for 30 min, the file now says 2 h
        p = self.run_client("--status")
        self.assertEqual(p.returncode, 0)
        self.assertIn("OPEN until", p.stdout)
        self.assertIn("WARNING: the grant file expires", p.stdout)
        self.assertIn("extended since", p.stdout)

    def test_status_audit_runs_the_helpers_read_only_audit(self) -> None:
        p = self.run_client("--status", "--audit", "1700000000")
        self.assertIn("sudo -n %s status --audit 1700000000" % self.fakes["sudo-ask-granted"], self.calls())
        self.assertEqual(self.dialogs(), [])
        self.assertEqual(self.run_client("--status", "--audit", "1", "2").returncode, 64)
        self.assertEqual(self.run_client("--status", "x").returncode, 64)

    def test_revoke_falls_back_to_authentication_on_an_older_install(self) -> None:
        self.open_window()
        (self.state / "n_needs_auth").write_text("")
        p = self.run_client("--revoke")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("sudo -k %s revoke" % self.fakes["sudo-ask-granted"], self.calls())
        self.assertFalse((self.state / "open_until").exists())

    def test_the_helper_by_hand_gets_a_warning_in_the_dialog(self) -> None:   # LOW-10a
        helper = str(self.fakes["sudo-ask-granted"])
        link = self.state / "innocent"
        os.symlink(helper, link)
        for prog in (helper, str(link)):
            with self.subTest(prog=prog):
                (self.state / "calls").unlink(missing_ok=True)
                (self.state / "open_until").unlink(missing_ok=True)   # the fake helper's grant opened a window
                self.run_client(prog, "grant", "24h")
                self.assertTrue(any("APPROVAL-WINDOW HELPER" in c for c in self.dialogs()), self.dialogs())
        (self.state / "calls").unlink(missing_ok=True)
        self.run_client("echo", "x")
        self.assertFalse(any("APPROVAL-WINDOW HELPER" in c for c in self.dialogs()))

    def test_every_sudo_the_client_runs_is_k(self) -> None:   # MED-1: never feeds the machine-wide ticket
        self.run_client("echo", "x")
        self.run_client("-k", "echo", "y")
        self.run_client("--grant", "1h")
        self.run_client("--revoke")
        for c in self.calls():
            if c.startswith("sudo "):
                self.assertTrue(c.startswith(("sudo -k", "sudo -n %s revoke" % self.fakes["sudo-ask-granted"])), c)

    @macos_only
    def test_first_use_after_expiry_pings_once(self) -> None:
        marker = self.state / "xdg" / "sudo-ask" / "window-expires"
        marker.parent.mkdir(parents=True)
        marker.write_text(str(int(time.time()) - 60))
        self.run_client("echo", "x")
        self.assertEqual(len([c for c in self.calls() if "window expired" in c]), 1)
        self.assertFalse(marker.exists())
        self.run_client("echo", "y")
        self.assertEqual(len([c for c in self.calls() if "window expired" in c]), 1)
        self.assertIn("WINDOW-EXPIRED", self.log())

    def test_ping_failure_never_blocks(self) -> None:
        self.fakes["hermes-ping"].write_text("#!/bin/bash\nexit 9\n")
        try:
            self.assertEqual(self.run_client("--grant", "1h").returncode, 0)
        finally:
            self.fakes["hermes-ping"].write_text(self.FAKE_PING)

    def test_no_arguments(self) -> None:
        self.assertEqual(self.run_client().returncode, 64)


if __name__ == "__main__":
    unittest.main()
