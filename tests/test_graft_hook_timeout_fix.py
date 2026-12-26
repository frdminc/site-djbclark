from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "macos" / "graft-hook-timeout-fix" / "graft-hook-timeout-fix.py"
_spec = importlib.util.spec_from_file_location("graft_hook_timeout_fix", SCRIPT)
assert _spec is not None and _spec.loader is not None
fixer = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = fixer
_spec.loader.exec_module(fixer)

CMD = fixer.GUARD + ' node "/h/.claude/helpers/graft-hooks.cjs" {sub} || exit 0'


def settings(**timeouts):
    """One PreToolUse/PostToolUse entry per subcommand; a None value omits the timeout key."""
    hooks = {}
    for sub, (event, t) in timeouts.items():
        sub = sub.replace("_", "-")
        h = {"type": "command", "command": CMD.format(sub=sub)}
        if t is not None:
            h["timeout"] = t
        hooks.setdefault(event, []).append({"matcher": "X", "hooks": [h]})
    return {"hooks": hooks, "other": {"keep": 1}}


def timeouts(d):
    return {fixer.subcommand(h["command"]): h.get("timeout") for _, h in fixer.graft_hooks(d)}


class FloorTest(unittest.TestCase):
    def test_subcommand_parses_trailing_or_exit(self):
        self.assertEqual(fixer.subcommand(CMD.format(sub="pre-bash")), "pre-bash")
        self.assertEqual(fixer.subcommand('node "/x/graft-hooks.cjs" stop'), "stop")

    def test_floor_raises_low_values(self):
        d = settings(pre_bash=("PreToolUse", 5), pre_edit=("PreToolUse", 5), post_bash_fail=("PostToolUseFailure", 5))
        changes = fixer.fix(d)
        self.assertEqual(len(changes), 3)
        self.assertEqual(timeouts(d), {"pre-bash": 15, "pre-edit": 15, "post-bash-fail": 15})
        self.assertEqual(d["other"], {"keep": 1})

    def test_floor_keeps_values_at_or_above(self):
        d = settings(pre_bash=("PreToolUse", 15), pre_edit=("PreToolUse", 30))
        self.assertEqual(fixer.fix(d), [])
        self.assertEqual(timeouts(d), {"pre-bash": 15, "pre-edit": 30})

    def test_floor_applies_only_to_listed_subcommands(self):
        d = settings(session_end=("SessionEnd", 5), post_edit=("PostToolUse", 10))
        self.assertEqual(fixer.fix(d), [])
        self.assertEqual(timeouts(d), {"session-end": 5, "post-edit": 10})

    def test_missing_timeout_is_left_alone(self):
        d = settings(pre_bash=("PreToolUse", None))
        self.assertEqual(fixer.fix(d), [])
        self.assertNotIn("timeout", d["hooks"]["PreToolUse"][0]["hooks"][0])

    def test_cap_still_applies(self):
        d = settings(pre_bash=("PreToolUse", 8000), stop=("Stop", 10000), post_edit=("PostToolUse", 15000))
        fixer.fix(d)
        self.assertEqual(timeouts(d), {"pre-bash": 8, "stop": 12, "post-edit": 15})

    def test_idempotent(self):
        d = settings(pre_bash=("PreToolUse", 5))
        fixer.fix(d)
        self.assertEqual(fixer.fix(d), [])

    def test_script_rewrites_copy_named_by_env(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "settings.json"
            path.write_text(json.dumps(settings(pre_bash=("PreToolUse", 5))))
            env = dict(os.environ, CLAUDE_SETTINGS=str(path), HOME=tmp)
            r = subprocess.run([sys.executable, "-I", str(SCRIPT)], env=env, capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(timeouts(json.loads(path.read_text())), {"pre-bash": 15})


class PathAndImportHardeningTest(unittest.TestCase):
    def test_import_safe_with_unset_or_malformed_env(self):
        env_cases = [
            {},
            {"HOME": "~alice", "CLAUDE_SETTINGS": "~bob/.claude/settings.json"},
            {"HOME": "relative/home", "CLAUDE_SETTINGS": "  /bad/settings.json  "},
            {"HOME": "/valid", "CLAUDE_SETTINGS": "~//settings.json"},
            {"HOME": "/valid", "CLAUDE_SETTINGS": "~/\\settings.json"},
            {"HOME": "/valid\nline", "CLAUDE_SETTINGS": "/bad\x1bpath"},
        ]
        for env in env_cases:
            r = subprocess.run(
                [
                    sys.executable,
                    "-I",
                    "-c",
                    (
                        "import importlib.util, json, sys; "
                        f"s = importlib.util.spec_from_file_location('m', {str(SCRIPT)!r}); "
                        "m = importlib.util.module_from_spec(s); s.loader.exec_module(m); "
                        "print(json.dumps([m.SETTINGS, m.LOG, m.KEEP_PROJECTS]))"
                    ),
                ],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r.returncode, 0, r.stderr)
            got_settings, got_log, got_keep = json.loads(r.stdout)
            self.assertEqual(got_settings, "")
            if "HOME" not in env or env["HOME"] in ("~alice", "relative/home", "/valid\nline"):
                self.assertEqual(got_log, "")
                self.assertEqual(got_keep, [])
            else:
                self.assertEqual(got_keep, [os.path.join(env["HOME"], "src/Graft")])

    def test_validate_path_rejects_unsafe_inputs(self):
        orig_home = os.environ.get("HOME")
        with tempfile.TemporaryDirectory() as tmp:
            os.environ["HOME"] = tmp
            try:
                bad_paths = [
                    "",
                    None,
                    123,
                    " /a/b",
                    "/a/b ",
                    "/a/b\n",
                    "/a/\x00b",
                    "/a/\x1bb",
                    "/a/\u200bb",
                    "/a/\u202eb",
                    "/a/\ud800b",
                    "/a/\u2028b",
                    "/a/\u2029b",
                    "~other/settings.json",
                    "~//settings.json",
                    "~/\\settings.json",
                    "~/../settings.json",
                    "/a/../b",
                    "relative/settings.json",
                    "/a/b/",
                    "/a/b/.",
                    "~",
                    "~/",
                ]
                for bad in bad_paths:
                    with self.assertRaises(ValueError, msg=f"should reject {bad!r}"):
                        fixer._validate_path(bad, require_leaf=True)
                self.assertEqual(
                    fixer._validate_path("~/.claude/settings.json", require_leaf=True),
                    os.path.join(tmp, ".claude/settings.json"),
                )
                self.assertTrue(
                    fixer._validate_path("sub/dir", allow_relative=True, require_leaf=False).endswith("sub/dir")
                )
                with self.assertRaises(ValueError):
                    fixer._validate_path("x" * (fixer.MAX_PATH_LEN + 1), require_leaf=True)
            finally:
                if orig_home is None:
                    os.environ.pop("HOME", None)
                else:
                    os.environ["HOME"] = orig_home

    def test_macos_root_symlink_helper_rules(self):
        import contextlib
        import errno
        import stat as stat_mod
        from unittest import mock

        def fake_stat(mode, uid=0):
            return os.stat_result((mode, 1, 1, 1, uid, 0, 0, 0, 0, 0))

        dir_stat = fake_stat(stat_mod.S_IFDIR | 0o755, uid=0)
        lnk_root = fake_stat(stat_mod.S_IFLNK | 0o777, uid=0)
        lnk_user = fake_stat(stat_mod.S_IFLNK | 0o777, uid=501)

        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.object(sys, "platform", "darwin"))
            stack.enter_context(mock.patch.object(os, "open", side_effect=[10, OSError(errno.ELOOP, "loop"), 12, 13, 14]))
            stack.enter_context(mock.patch.object(os, "lstat", return_value=lnk_root))
            stack.enter_context(mock.patch.object(os, "readlink", return_value="private/var"))
            stack.enter_context(mock.patch.object(os, "fstat", side_effect=[dir_stat, dir_stat, dir_stat, dir_stat]))
            stack.enter_context(mock.patch.object(os, "close"))
            self.assertEqual(fixer._open_dir_nofollow("/var/folders"), 14)

        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.object(sys, "platform", "darwin"))
            stack.enter_context(mock.patch.object(os, "open", side_effect=[10, OSError(errno.ELOOP, "loop")]))
            stack.enter_context(mock.patch.object(os, "lstat", return_value=lnk_user))
            stack.enter_context(mock.patch.object(os, "close"))
            with self.assertRaises(OSError):
                fixer._open_dir_nofollow("/var/folders")

        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.object(sys, "platform", "darwin"))
            stack.enter_context(mock.patch.object(os, "open", side_effect=[10, OSError(errno.ELOOP, "loop")]))
            stack.enter_context(mock.patch.object(os, "lstat", return_value=lnk_root))
            stack.enter_context(mock.patch.object(os, "readlink", return_value="other/var"))
            stack.enter_context(mock.patch.object(os, "close"))
            with self.assertRaises(OSError):
                fixer._open_dir_nofollow("/var/folders")

        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.object(sys, "platform", "linux"))
            stack.enter_context(mock.patch.object(os, "open", side_effect=[10, OSError(errno.ELOOP, "loop")]))
            stack.enter_context(mock.patch.object(os, "close"))
            with self.assertRaises(OSError):
                fixer._open_dir_nofollow("/var/folders")


class LogHardeningTest(unittest.TestCase):
    def test_sanitize_log_strips_escapes_controls_and_bounds(self):
        raw = (
            "a\x1b[31;1mRED\x1b[0m"
            "\x1b]0;title\x07"
            "\x1b]8;;https://example.com\x1b\\"
            "\x1bP1$qpayload\x1b\\"
            "\x9b32mC1\x9d0;x\x9c"
            "b\x1b\nc\rd\te\x00f\u200bg\u202eh\ud800i\u2028j\u2029k"
        )
        cleaned = fixer._sanitize_log_msg(raw)
        self.assertEqual(cleaned, "aREDC1bcdefghijk")
        self.assertLessEqual(len(fixer._sanitize_log_msg("x" * 10000)), fixer.LOG_MAX_LEN)

    def test_log_creates_secure_modes_and_refuses_symlinks_and_fifo(self):
        import io
        from unittest import mock

        with tempfile.TemporaryDirectory() as tmp:
            state_dir = Path(tmp) / "nested" / "state"
            log_path = state_dir / "fixer.log"
            with mock.patch.object(fixer, "LOG", str(log_path)):
                self.assertTrue(fixer.log("ok\x1b[31m\nnext"))
            self.assertEqual(state_dir.stat().st_mode & 0o777, 0o700)
            self.assertEqual(log_path.stat().st_mode & 0o777, 0o600)
            content = log_path.read_text(encoding="utf-8")
            self.assertEqual(len(content.splitlines()), 1)
            self.assertTrue(content.endswith(" oknext\n"))

            victim = Path(tmp) / "victim.txt"
            victim.write_text("keep")
            sym_log = Path(tmp) / "sym.log"
            sym_log.symlink_to(victim)
            err = io.StringIO()
            with mock.patch.object(fixer, "LOG", str(sym_log)), mock.patch.object(sys, "stderr", err):
                self.assertFalse(fixer.log("should-not-write"))
            self.assertEqual(victim.read_text(), "keep")
            self.assertIn("cannot write log", err.getvalue())

            sym_dir = Path(tmp) / "symdir"
            sym_dir.symlink_to(state_dir)
            with mock.patch.object(fixer, "LOG", str(sym_dir / "x.log")), mock.patch.object(sys, "stderr", io.StringIO()):
                self.assertFalse(fixer.log("blocked"))
            self.assertFalse((state_dir / "x.log").exists())

            if hasattr(os, "mkfifo"):
                fifo = Path(tmp) / "pipe.log"
                os.mkfifo(fifo)
                with mock.patch.object(fixer, "LOG", str(fifo)), mock.patch.object(sys, "stderr", io.StringIO()):
                    self.assertFalse(fixer.log("no-block"))

            err2 = io.StringIO()
            with mock.patch.object(fixer, "LOG", ""), mock.patch.object(sys, "stderr", err2):
                self.assertFalse(fixer.log("msg"))
            self.assertIn("log disabled", err2.getvalue())


class StrictJsonAndAtomicWriteTest(unittest.TestCase):
    def test_strict_json_loads_rejects_malformed_and_dangerous_inputs(self):
        bad_payloads = [
            '{"a": NaN}',
            '{"a": Infinity}',
            '{"a": -Infinity}',
            '{"a": 1e400}',
            '{"a": -1e400}',
            '{"a": 1, "a": 2}',
            "[" * (fixer.MAX_JSON_DEPTH + 1) + "]" * (fixer.MAX_JSON_DEPTH + 1),
            "{" * 1200 + "}" * 1200,
            '"\\ud800"',
            '{"\\ud800": 1}',
            '{"a": "\\udc00"}',
            '{"a": ["\\ud83d"]}',
            "[]",
            '"scalar"',
            "123",
            "null",
            '{"a": [' + ",".join(["0"] * (fixer.MAX_JSON_NODES + 1)) + "]}",
        ]
        for payload in bad_payloads:
            with self.assertRaises(ValueError, msg=f"should reject {payload[:40]!r}"):
                fixer._strict_json_loads(payload)

        # Valid surrogate pair (emoji) must still be accepted
        parsed = fixer._strict_json_loads('{"emoji": "\\ud83d\\ude00"}')
        self.assertEqual(parsed["emoji"], "\U0001f600")

    def test_read_rejects_symlink_fifo_dir_and_oversize(self):
        from unittest import mock

        with tempfile.TemporaryDirectory() as tmp:
            log_file = Path(tmp) / "test.log"
            with mock.patch.object(fixer, "LOG", str(log_file)):
                real = Path(tmp) / "real.json"
                real.write_text(json.dumps(settings(pre_bash=("PreToolUse", 5))))
                sym = Path(tmp) / "sym.json"
                sym.symlink_to(real)
                self.assertFalse(fixer.update(str(sym), fixer.fix, "fixed "))
                self.assertEqual(timeouts(json.loads(real.read_text())), {"pre-bash": 5})

                subdir = Path(tmp) / "dir.json"
                subdir.mkdir()
                self.assertFalse(fixer.update(str(subdir), fixer.fix, "fixed "))

                if hasattr(os, "mkfifo"):
                    fifo = Path(tmp) / "fifo.json"
                    os.mkfifo(fifo)
                    self.assertFalse(fixer.update(str(fifo), fixer.fix, "fixed "))

                big = Path(tmp) / "big.json"
                big.write_bytes(b'{"a":"' + b"x" * fixer.MAX_JSON_BYTES + b'"}')
                self.assertFalse(fixer.update(str(big), fixer.fix, "fixed "))

    def test_update_preserves_safe_mode_strips_special_bits_and_cleans_tmp(self):
        from unittest import mock

        with tempfile.TemporaryDirectory() as tmp:
            log_file = Path(tmp) / "test.log"
            target = Path(tmp) / "settings.json"
            target.write_text(json.dumps(settings(pre_bash=("PreToolUse", 5))))
            os.chmod(target, 0o640)
            with mock.patch.object(fixer, "LOG", str(log_file)):
                self.assertTrue(fixer.update(str(target), fixer.fix, "fixed "))
            self.assertEqual(target.stat().st_mode & 0o777, 0o640)
            self.assertEqual(timeouts(json.loads(target.read_text())), {"pre-bash": 15})
            self.assertEqual([p.name for p in Path(tmp).glob(".settings.*.tmp")], [])

            # Special bits (sticky/setuid/setgid) stripped by & 0o777
            target2 = Path(tmp) / "settings2.json"
            target2.write_text(json.dumps(settings(pre_bash=("PreToolUse", 5))))
            os.chmod(target2, 0o1644)
            with mock.patch.object(fixer, "LOG", str(log_file)):
                self.assertTrue(fixer.update(str(target2), fixer.fix, "fixed "))
            self.assertEqual(target2.stat().st_mode & 0o7777, 0o644)

            # Serialization failure (NaN / surrogate) does not touch disk or leave tmp
            target3 = Path(tmp) / "settings3.json"
            orig_text = json.dumps({"keep": 1})
            target3.write_text(orig_text)

            def inject_nan(d):
                d["bad"] = float("nan")
                return ["bad"]

            def inject_surrogate(d):
                d["bad"] = "\ud800"
                return ["bad"]

            with mock.patch.object(fixer, "LOG", str(log_file)):
                self.assertFalse(fixer.update(str(target3), inject_nan, "fixed "))
                self.assertFalse(fixer.update(str(target3), inject_surrogate, "fixed "))
            self.assertEqual(target3.read_text(), orig_text)
            self.assertEqual([p.name for p in Path(tmp).glob(".settings.*.tmp")], [])

            # KeyboardInterrupt mid-write unlinks temp file cleanly
            target4 = Path(tmp) / "settings4.json"
            target4.write_text(orig_text)
            with mock.patch.object(fixer, "LOG", str(log_file)), mock.patch.object(
                os, "fsync", side_effect=KeyboardInterrupt
            ), self.assertRaises(KeyboardInterrupt):
                fixer.update(str(target4), lambda d: (d.__setitem__("x", 2) or ["x"]), "fixed ")
            self.assertEqual(target4.read_text(), orig_text)
            self.assertEqual([p.name for p in Path(tmp).glob(".settings.*.tmp")], [])

            # Mid-flight target swap (replaced by symlink before os.replace) is refused
            target5 = Path(tmp) / "settings5.json"
            target5.write_text(orig_text)
            other = Path(tmp) / "other.json"
            other.write_text(orig_text)
            real_fsync = os.fsync

            def swap_on_fsync(fd):
                real_fsync(fd)
                target5.unlink()
                target5.symlink_to(other)

            with mock.patch.object(fixer, "LOG", str(log_file)), mock.patch.object(
                os, "fsync", side_effect=swap_on_fsync
            ):
                self.assertFalse(fixer.update(str(target5), lambda d: (d.__setitem__("x", 3) or ["x"]), "fixed "))
            self.assertTrue(target5.is_symlink())
            self.assertEqual(other.read_text(), orig_text)
            self.assertEqual([p.name for p in Path(tmp).glob(".settings.*.tmp")], [])

    def test_strip_project_protections_and_dir_fd_hardening(self):
        import contextlib
        from unittest import mock

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            log_file = root / "test.log"
            user_settings = root / "home" / ".claude" / "settings.json"
            user_settings.parent.mkdir(parents=True)
            user_settings.write_text(json.dumps(settings(pre_bash=("PreToolUse", 15))))

            repo = root / "repo"
            repo_settings = repo / ".claude" / "settings.json"
            repo_settings.parent.mkdir(parents=True)
            repo_data = settings(pre_bash=("PreToolUse", 15))
            repo_data["hooks"]["Stop"] = [{"matcher": "Y", "hooks": [{"type": "command", "command": "echo keep"}]}]
            repo_settings.write_text(json.dumps(repo_data))

            keep_repo = root / "keep"
            keep_settings = keep_repo / ".claude" / "settings.json"
            keep_settings.parent.mkdir(parents=True)
            keep_orig = json.dumps(settings(pre_bash=("PreToolUse", 15)))
            keep_settings.write_text(keep_orig)

            hardlink_repo = root / "hardlink_repo"
            (hardlink_repo / ".claude").mkdir(parents=True)
            os.link(user_settings, hardlink_repo / ".claude" / "settings.json")

            file_claude_repo = root / "file_claude_repo"
            file_claude_repo.mkdir()
            (file_claude_repo / ".claude").write_text("not a dir")

            sym_repo = root / "sym_repo"
            sym_repo.symlink_to(repo)

            sym_claude_repo = root / "sym_claude_repo"
            sym_claude_repo.mkdir()
            (sym_claude_repo / ".claude").symlink_to(repo / ".claude")

            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch.object(fixer, "SETTINGS", str(user_settings)))
                stack.enter_context(mock.patch.object(fixer, "LOG", str(log_file)))
                stack.enter_context(mock.patch.object(fixer, "KEEP_PROJECTS", [str(keep_repo)]))
                # Keep repo, user settings, hardlink repo untouched; repo stripped; regular-file .claude ignored; symlinks refused
                ok = fixer.strip_project(
                    [str(keep_repo), str(root / "home"), str(hardlink_repo), str(file_claude_repo), str(repo)]
                )
                self.assertTrue(ok)
                self.assertEqual(keep_settings.read_text(), keep_orig)
                self.assertEqual(timeouts(json.loads(user_settings.read_text())), {"pre-bash": 15})
                stripped = json.loads(repo_settings.read_text())
                self.assertEqual(list(fixer.graft_hooks(stripped)), [])
                self.assertIn("Stop", stripped["hooks"])

                self.assertFalse(fixer.strip_project([str(sym_repo)]))
                self.assertFalse(fixer.strip_project([str(sym_claude_repo)]))

            # Fail closed when default KEEP_PROJECTS failed import-time resolution
            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch.object(fixer, "SETTINGS", str(user_settings)))
                stack.enter_context(mock.patch.object(fixer, "LOG", str(log_file)))
                stack.enter_context(mock.patch.object(fixer, "KEEP_PROJECTS", fixer._DEFAULT_KEEP_PROJECTS))
                stack.enter_context(mock.patch.object(fixer, "_KEEP_PROJECTS_ERROR", "HOME is unset or invalid"))
                self.assertFalse(fixer.strip_project([str(repo)]))


class ShapeAndTimeoutGuardTest(unittest.TestCase):
    def test_subcommand_and_shape_guards(self):
        self.assertEqual(fixer.subcommand(None), "")
        self.assertEqual(fixer.subcommand(123), "")
        self.assertEqual(fixer.subcommand(""), "")
        self.assertEqual(fixer.subcommand("   "), "")
        self.assertEqual(fixer.subcommand("node x/graft-hooks.cjs pre-edit || exit 0"), "pre-edit")

        malformed_docs = [
            None,
            [],
            "str",
            {"hooks": None},
            {"hooks": ["bad"]},
            {"hooks": {"PreToolUse": "not-a-list"}},
            {"hooks": {"PreToolUse": [None, "bad", {"hooks": "not-a-list"}, {"hooks": [None, 123, {"command": 456}]}]}},
        ]
        for doc in malformed_docs:
            self.assertEqual(list(fixer.graft_hooks(doc)), [])
            self.assertEqual(fixer.fix(doc), [])
            self.assertEqual(fixer.strip(doc), [])

    def test_fix_ignores_bool_and_non_finite_timeouts(self):
        for bad_t in (True, False, float("nan"), float("inf"), float("-inf"), "5", None):
            d = settings(pre_bash=("PreToolUse", bad_t))
            self.assertEqual(fixer.fix(d), [], msg=f"bad timeout {bad_t!r}")
            entry = d["hooks"]["PreToolUse"][0]["hooks"][0]
            if bad_t is None:
                self.assertNotIn("timeout", entry)
            else:
                self.assertIs(entry["timeout"], bad_t)

    def test_strip_handles_duplicate_nested_dicts_without_recursion_error(self):
        deep = {}
        cur = deep
        for _ in range(1100):
            nxt = {}
            cur["a"] = nxt
            cur = nxt
        d = {
            "hooks": {
                "PreToolUse": [
                    {
                        "matcher": "X",
                        "hooks": [
                            {"type": "command", "command": CMD.format(sub="pre-bash"), "meta": deep},
                            {"type": "command", "command": CMD.format(sub="pre-bash"), "meta": deep},
                            "non-dict-keep",
                        ],
                    }
                ]
            }
        }
        changes = fixer.strip(d)
        self.assertEqual(changes, ["PreToolUse/pre-bash: removed", "PreToolUse/pre-bash: removed"])
        self.assertEqual(d["hooks"]["PreToolUse"][0]["hooks"], ["non-dict-keep"])


class MainExitCodeTest(unittest.TestCase):
    def test_main_keyboard_interrupt_returns_130(self):
        import contextlib
        import io
        from unittest import mock

        err = io.StringIO()
        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.object(fixer, "update", side_effect=KeyboardInterrupt))
            stack.enter_context(mock.patch.object(sys, "stderr", err))
            stack.enter_context(mock.patch.object(sys, "argv", ["graft-hook-timeout-fix.py"]))
            self.assertEqual(fixer.main(), 130)
        self.assertIn("interrupted", err.getvalue())

    def test_subprocess_fails_closed_on_bad_json_and_symlink(self):
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "bad.json"
            bad.write_text('{"hooks": NaN}')
            env = dict(os.environ, CLAUDE_SETTINGS=str(bad), HOME=tmp)
            r = subprocess.run([sys.executable, "-I", str(SCRIPT)], env=env, capture_output=True, text=True, check=False)
            self.assertEqual(r.returncode, 1)
            self.assertNotIn("Traceback", r.stderr)

            real = Path(tmp) / "real.json"
            real.write_text(json.dumps(settings(pre_bash=("PreToolUse", 5))))
            sym = Path(tmp) / "sym.json"
            sym.symlink_to(real)
            env2 = dict(os.environ, CLAUDE_SETTINGS=str(sym), HOME=tmp)
            r2 = subprocess.run([sys.executable, "-I", str(SCRIPT)], env=env2, capture_output=True, text=True, check=False)
            self.assertEqual(r2.returncode, 1)
            self.assertNotIn("Traceback", r2.stderr)
            self.assertEqual(timeouts(json.loads(real.read_text())), {"pre-bash": 5})


if __name__ == "__main__":
    unittest.main()
