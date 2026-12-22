from __future__ import annotations

import contextlib
import importlib.util
import io
import math
import os
import runpy
import subprocess
import sys
import tempfile
import time
import types
import unittest
from pathlib import Path
from unittest import mock

BIN = Path(__file__).resolve().parents[1] / "bin"
SPEC = importlib.util.spec_from_file_location("plocate_watch", BIN / "plocate_watch.py")
assert SPEC and SPEC.loader
pw = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = pw
SPEC.loader.exec_module(pw)


class _CountingReader:
    def __init__(self, real_file):
        self._real = real_file
        self.read_sizes = []

    def __enter__(self):
        self._real.__enter__()
        return self

    def __exit__(self, exc_type, exc, tb):
        return self._real.__exit__(exc_type, exc, tb)

    def read(self, size=-1):
        self.read_sizes.append(size)
        return self._real.read(size)

    def __getattr__(self, name):
        return getattr(self._real, name)


class PlocateWatchTest(unittest.TestCase):
    def make_temp_dir(self) -> Path:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        return Path(tmp.name)

    def check(self, *, age_h=1.0, info=None, log="", fda=None, db_exists=True, max_age_hours=36, now=None):
        d = self.make_temp_dir()
        db = d / "plocate.db"
        if db_exists:
            db.write_text("x")
            t = time.time() - age_h * 3600
            os.utime(db, (t, t))
        log_path = d / "updatedb.log"
        log_path.write_text(log)
        info = {"last_exit": "0", "runs": 1} if info is None else info
        with mock.patch.object(pw, "DB", str(db)), mock.patch.object(pw, "LOG", log_path), \
             mock.patch.object(pw, "launchd_info", return_value=info or None), \
             mock.patch.object(pw, "fda_problem", return_value=fda):
            return pw.check(max_age_hours, now=now)

    def test_healthy_is_silent(self):
        self.assertEqual(self.check(), [])

    def test_never_exited_yet_is_fine(self):
        self.assertEqual(self.check(info={"last_exit": "(never exited)", "runs": 0}), [])

    def test_stale_or_missing_database(self):
        self.assertIn("50h old", self.check(age_h=50)[0])
        self.assertIn("missing", self.check(db_exists=False)[0])

    def test_job_not_loaded_and_bad_exit(self):
        with mock.patch.object(pw, "launchd_info", return_value=None):
            pass
        self.assertIn("not loaded", " ".join(self.check(info={})))  # {} -> falsy -> None
        self.assertIn("code 1", " ".join(self.check(info={"last_exit": "1", "runs": 3})))

    def test_permission_errors_and_lapsed_grant_are_reported(self):
        out = self.check(log="scanning\nplocate: /x: Operation not permitted\n", fda="Full Disk Access grant is stale")
        self.assertEqual(len(out), 2)
        self.assertIn("Operation not permitted", out[0])
        self.assertIn("stale", out[1])

    def test_launchd_info_handles_subprocess_failures(self):
        cases = [
            subprocess.TimeoutExpired(["launchctl"], pw.LAUNCHCTL_TIMEOUT_SEC),
            FileNotFoundError("launchctl"),
            ValueError("bad value"),
        ]
        for exc in cases:
            with self.subTest(exc=type(exc).__name__), mock.patch.object(pw.subprocess, "run", side_effect=exc) as run:
                self.assertIsNone(pw.launchd_info())
                self.assertEqual(run.call_args.kwargs["timeout"], pw.LAUNCHCTL_TIMEOUT_SEC)
                self.assertEqual(run.call_args.kwargs["errors"], "replace")
                self.assertIs(run.call_args.kwargs["check"], False)

        nonzero = subprocess.CompletedProcess(["launchctl"], returncode=113, stdout="last exit code = 0\n", stderr="")
        with mock.patch.object(pw.subprocess, "run", return_value=nonzero):
            self.assertIsNone(pw.launchd_info())

    def test_launchd_info_replaces_non_utf8_output(self):
        real_run = subprocess.run

        def run_fake_launchctl(cmd, **kwargs):
            self.assertEqual(cmd[0], "launchctl")
            return real_run(
                [
                    sys.executable,
                    "-c",
                    "import sys; sys.stdout.buffer.write(b'last exit code = 0\\xff\\xfe\\nruns = 2\\n')",
                ],
                **kwargs,
            )

        with mock.patch.object(pw.subprocess, "run", side_effect=run_fake_launchctl):
            info = pw.launchd_info()
        self.assertEqual(info, {"last_exit": "0\ufffd\ufffd", "runs": 2})

    def test_check_honors_now_zero(self):
        d = self.make_temp_dir()
        db = d / "plocate.db"
        db.write_text("x")
        log_path = d / "updatedb.log"
        log_path.write_text("")
        os.utime(db, (-50 * 3600, -50 * 3600))
        with mock.patch.object(pw, "DB", str(db)), mock.patch.object(pw, "LOG", log_path), \
             mock.patch.object(pw, "launchd_info", return_value={"last_exit": "0", "runs": 1}), \
             mock.patch.object(pw, "fda_problem", return_value=None):
            out = pw.check(36, now=0)
            self.assertEqual(len(out), 1)
            self.assertIn("50h old", out[0])

            os.utime(db, (0, 0))
            self.assertEqual(pw.check(0, now=0), [])

    def test_check_reports_stat_permission_error(self):
        d = self.make_temp_dir()
        db = d / "plocate.db"
        log_path = d / "updatedb.log"
        log_path.write_text("")
        with mock.patch.object(pw, "DB", str(db)), mock.patch.object(pw, "LOG", log_path), \
             mock.patch.object(pw.os, "stat", side_effect=PermissionError(13, "Permission denied")), \
             mock.patch.object(pw, "launchd_info", return_value={"last_exit": "0", "runs": 1}), \
             mock.patch.object(pw, "fda_problem", return_value=None):
            out = pw.check(36)
        self.assertEqual(len(out), 1)
        self.assertIn("database unreadable", out[0])
        self.assertIn("Permission denied", out[0])

    def test_check_reports_log_permission_and_is_a_directory_errors(self):
        d = self.make_temp_dir()
        db = d / "plocate.db"
        db.write_text("x")
        now = time.time()
        os.utime(db, (now, now))
        log_dir = d / "updatedb.log"
        log_dir.mkdir()
        with mock.patch.object(pw, "DB", str(db)), mock.patch.object(pw, "LOG", log_dir), \
             mock.patch.object(pw, "launchd_info", return_value={"last_exit": "0", "runs": 1}), \
             mock.patch.object(pw, "fda_problem", return_value=None):
            out = pw.check(36, now=now)
        self.assertEqual(len(out), 1)
        self.assertIn("could not read updatedb.log", out[0])

        log_file = d / "perm.log"
        log_file.write_text("ok\n")
        with mock.patch.object(pw, "DB", str(db)), mock.patch.object(pw, "LOG", log_file), \
             mock.patch("builtins.open", side_effect=PermissionError(13, "Permission denied")), \
             mock.patch.object(pw, "launchd_info", return_value={"last_exit": "0", "runs": 1}), \
             mock.patch.object(pw, "fda_problem", return_value=None):
            out = pw.check(36, now=now)
        self.assertEqual(len(out), 1)
        self.assertIn("could not read perm.log", out[0])
        self.assertIn("Permission denied", out[0])

    def test_check_reads_bounded_log_tail(self):
        d = self.make_temp_dir()
        db = d / "plocate.db"
        db.write_text("x")
        now = time.time()
        os.utime(db, (now, now))
        log_path = d / "updatedb.log"
        padding = b"ok line\n" * ((pw.MAX_LOG_TAIL_BYTES // 8) + 256)

        log_path.write_bytes(b"error: old entry outside tail\n" + padding)
        real_open = open
        readers = []

        def spy_open(path, mode="r", *args, **kwargs):
            f = real_open(path, mode, *args, **kwargs)
            if Path(path) == log_path:
                reader = _CountingReader(f)
                readers.append(reader)
                return reader
            return f

        with mock.patch.object(pw, "DB", str(db)), mock.patch.object(pw, "LOG", log_path), \
             mock.patch("builtins.open", side_effect=spy_open), \
             mock.patch.object(pw, "launchd_info", return_value={"last_exit": "0", "runs": 1}), \
             mock.patch.object(pw, "fda_problem", return_value=None):
            self.assertEqual(pw.check(36, now=now), [])

        self.assertEqual(len(readers), 1)
        self.assertEqual(readers[0].read_sizes, [pw.MAX_LOG_TAIL_BYTES])

        log_path.write_bytes(padding + b"plocate: /x: Permission denied\n")
        readers.clear()
        with mock.patch.object(pw, "DB", str(db)), mock.patch.object(pw, "LOG", log_path), \
             mock.patch("builtins.open", side_effect=spy_open), \
             mock.patch.object(pw, "launchd_info", return_value={"last_exit": "0", "runs": 1}), \
             mock.patch.object(pw, "fda_problem", return_value=None):
            out = pw.check(36, now=now)
        self.assertEqual(len(out), 1)
        self.assertIn("Permission denied", out[0])
        self.assertEqual(readers[0].read_sizes, [pw.MAX_LOG_TAIL_BYTES])

    def test_check_rejects_invalid_numeric_inputs(self):
        invalid_max_age = [float("nan"), float("inf"), float("-inf"), -1, -0.1, True, False, "1", 10**400]
        for value in invalid_max_age:
            with self.subTest(max_age_hours=value), self.assertRaises(ValueError):
                pw.check(value)

        invalid_now = [float("nan"), float("inf"), float("-inf"), True, False, "0", 10**400]
        for value in invalid_now:
            with self.subTest(now=value), self.assertRaises(ValueError):
                pw.check(36, now=value)

        normalized = pw._validate_max_age_hours(-0.0)
        self.assertEqual(normalized, 0.0)
        self.assertEqual(math.copysign(1.0, normalized), 1.0)

    def test_fda_problem_deduplicates_sys_path(self):
        fake_tcc = types.SimpleNamespace(
            SYSTEM_DB="fake-db",
            ALLOWED={2},
            read_rows=lambda _db: [],
        )
        bin_dir = str(BIN.resolve())
        with mock.patch.dict(sys.modules, {"tcc_audit": fake_tcc}):
            orig_path = list(sys.path)
            try:
                sys.path[:] = [p for p in sys.path if p != bin_dir]
                self.assertIn("no Full Disk Access grant", pw.fda_problem())
                self.assertIn("no Full Disk Access grant", pw.fda_problem())
                self.assertEqual(sys.path.count(bin_dir), 1)
            finally:
                sys.path[:] = orig_path

    def test_main_rejects_invalid_max_age_hours(self):
        for raw in ("nan", "inf", "-inf", "-1", "1e400"):
            for argv in (["--max-age-hours", raw], [f"--max-age-hours={raw}"]):
                err = io.StringIO()
                with self.subTest(argv=argv), contextlib.redirect_stderr(err):
                    rc = pw.main(argv)
                self.assertEqual(rc, 2)
                self.assertTrue(err.getvalue().strip())

    def test_main_accepts_negative_zero_max_age_hours(self):
        with mock.patch.object(pw, "check", return_value=[]) as mock_check:
            rc = pw.main(["--max-age-hours", "-0.0"])
        self.assertEqual(rc, 0)
        passed = mock_check.call_args.args[0]
        self.assertEqual(passed, 0.0)
        self.assertEqual(math.copysign(1.0, passed), 1.0)

    def test_main_and_script_handle_keyboard_interrupt(self):
        err = io.StringIO()
        with mock.patch.object(pw, "check", side_effect=KeyboardInterrupt), contextlib.redirect_stderr(err):
            rc = pw.main([])
        self.assertEqual(rc, 130)
        self.assertTrue(err.getvalue().strip())

        err = io.StringIO()
        with mock.patch.object(sys, "argv", [str(BIN / "plocate_watch.py")]), \
             mock.patch("argparse.ArgumentParser.parse_args", side_effect=KeyboardInterrupt), \
             contextlib.redirect_stderr(err), \
             self.assertRaises(SystemExit) as ctx:
            runpy.run_path(str(BIN / "plocate_watch.py"), run_name="__main__")
        self.assertEqual(ctx.exception.code, 130)
        self.assertTrue(err.getvalue().strip())


if __name__ == "__main__":
    unittest.main()
