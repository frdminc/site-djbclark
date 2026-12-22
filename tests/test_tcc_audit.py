from __future__ import annotations

import importlib.util
import json
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

SCRIPT = Path(__file__).resolve().parents[1] / "bin" / "tcc_audit.py"
SPEC = importlib.util.spec_from_file_location("tcc_audit", SCRIPT)
assert SPEC and SPEC.loader
tcc = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = tcc
SPEC.loader.exec_module(tcc)

SCHEMA = (
    "CREATE TABLE access (service TEXT NOT NULL, client TEXT NOT NULL, client_type INTEGER NOT NULL,"
    " auth_value INTEGER NOT NULL, csreq BLOB, last_modified INTEGER NOT NULL DEFAULT 0,"
    " indirect_object_identifier TEXT NOT NULL DEFAULT 'UNUSED',"
    " PRIMARY KEY (service, client, client_type, indirect_object_identifier))"
)
FDA = "kTCCServiceSystemPolicyAllFiles"


_MACOS_CLEANUP = unittest.skipUnless(
    sys.platform == "darwin",
    "cleanup scripts call /opt/homebrew/bin/gmktemp",
)


class TccAuditTest(unittest.TestCase):
    def make_db(self, rows):
        d = tempfile.mkdtemp()
        self.addCleanup(lambda: __import__("shutil").rmtree(d, ignore_errors=True))
        db = str(Path(d) / "TCC.db")
        con = sqlite3.connect(db)
        con.execute(SCHEMA)
        con.executemany(
            "INSERT INTO access (service, client, client_type, auth_value, csreq, last_modified,"
            " indirect_object_identifier) VALUES (?,?,?,?,?,7,?)",
            [tuple(r) + ("UNUSED",) if len(r) == 5 else tuple(r) for r in rows],
        )
        con.commit()
        con.close()
        return db

    def run_audit(self, rows, existing, satisfied):
        """existing: paths that exist; satisfied: paths whose csreq check passes."""
        db = self.make_db(rows)
        with mock.patch.object(tcc, "path_exists", lambda p: p == db or p in existing), \
             mock.patch.object(tcc, "csreq_text", lambda b: "req" if b else None), \
             mock.patch.object(tcc, "satisfies", lambda p, r: p in satisfied), \
             mock.patch.object(tcc, "bundle_paths", lambda b: [p for p in existing if p.endswith(f"/{b}.app")]), \
             mock.patch.object(tcc, "missing_expected", lambda rows: []):
            return tcc.gather([db])

    def test_classifies_ok_stale_orphan(self):
        rows = [
            (FDA, "/bin/ok", 1, 2, b"x"),
            (FDA, "/bin/resigned", 1, 2, b"x"),
            (FDA, "/opt/homebrew/Cellar/foo/1.0/bin/foo", 1, 2, b"x"),
            (FDA, "com.gone.App", 0, 2, b"x"),
            (FDA, "/bin/denied", 1, 0, b"x"),  # denied rows are ignored
        ]
        _, problems = self.run_audit(rows, {"/bin/ok", "/bin/resigned", "/bin/denied"}, {"/bin/ok"})
        kinds = {v["client"]: v["kind"] for v in problems.values()}
        self.assertEqual(kinds, {
            "/bin/resigned": "stale",
            "/opt/homebrew/Cellar/foo/1.0/bin/foo": "orphan",
            "com.gone.App": "orphan",
        })

    def test_bundle_client_satisfied_by_any_copy(self):
        rows = [(FDA, "com.x.App", 0, 2, b"x")]
        _, problems = self.run_audit(
            rows, {"/A/com.x.App.app", "/B/com.x.App.app"}, {"/B/com.x.App.app"})
        self.assertEqual(problems, {})

    def test_cleanup_script_is_conservative_by_default(self):
        rows = [
            (FDA, "/bin/resigned", 1, 2, b"x"),
            (FDA, "/old/path", 1, 2, b"x"),
            (FDA, "com.gone.App", 0, 2, b"x"),
        ]
        _, problems = self.run_audit(rows, {"/bin/resigned"}, set())
        default = tcc.cleanup_script(problems, False, False)
        self.assertIn("/old/path", default)
        self.assertNotIn("/bin/resigned", default)
        self.assertNotIn("com.gone.App", default)
        full = tcc.cleanup_script(problems, True, True)
        self.assertIn("/bin/resigned", full)
        self.assertIn("com.gone.App", full)

    @_MACOS_CLEANUP
    def test_cleanup_script_handles_apostrophes(self):
        db = self.make_db([(FDA, "/it's/gone", 1, 2, b"x")])
        with mock.patch.object(tcc, "csreq_text", lambda b: "req"), \
             mock.patch.object(tcc, "path_exists", lambda p: p == db), \
             mock.patch.object(tcc, "missing_expected", lambda rows: []):
            _, problems = tcc.gather([db])
        r = self.run_script(tcc.cleanup_script(problems, False, False))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.db_clients(db), [])

    # -- generated script behaviour: run it for real against a temp database ------------------

    def run_script(self, script):
        import subprocess as sp
        body = "\n".join(l for l in script.splitlines() if "id -u" not in l)
        return sp.run(["bash", "-c", body], capture_output=True, text=True)

    def db_clients(self, db):
        con = sqlite3.connect(db)
        try:
            return sorted(r[0] for r in con.execute("SELECT client FROM access"))
        finally:
            con.close()

    @_MACOS_CLEANUP
    def test_hostile_client_strings_cannot_run_commands(self):
        marker = Path(tempfile.mkdtemp()) / "pwned"
        evil = f"/x/$(touch {marker})/`touch {marker}`/'q\"\ntouch {marker}\n#"
        db = self.make_db([(FDA, evil, 1, 2, b"x"), (FDA, "/keep", 1, 2, b"x")])
        with mock.patch.object(tcc, "csreq_text", lambda b: "req"), \
             mock.patch.object(tcc, "satisfies", lambda p, r: p == "/keep"), \
             mock.patch.object(tcc, "path_exists", lambda p: p in (db, "/keep")), \
             mock.patch.object(tcc, "missing_expected", lambda rows: []):
            _, problems = tcc.gather([db])
        script = tcc.cleanup_script(problems, False, False)
        r = self.run_script(script)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertFalse(marker.exists(), "hostile client string executed a command")
        self.assertEqual(self.db_clients(db), ["/keep"])

    @_MACOS_CLEANUP
    def test_delete_matches_full_primary_key(self):
        db = self.make_db([(FDA, "/gone", 1, 2, b"x")])
        con = sqlite3.connect(db)
        con.execute("INSERT INTO access VALUES (?,?,?,?,?,7,?)", (FDA, "/gone", 1, 2, b"x", "com.other.app"))
        con.commit(); con.close()
        rows_before = 2
        with mock.patch.object(tcc, "csreq_text", lambda b: "req"), \
             mock.patch.object(tcc, "path_exists", lambda p: p == db), \
             mock.patch.object(tcc, "missing_expected", lambda rows: []):
            _, problems = tcc.gather([db])
        self.assertEqual(len(problems), rows_before)  # distinct keys, not collapsed
        # keep only the UNUSED row's problem: the other target must survive
        only = {k: v for k, v in problems.items() if v["ioi"] == "UNUSED"}
        self.assertEqual(self.run_script(tcc.cleanup_script(only, False, False)).returncode, 0)
        con = sqlite3.connect(db)
        left = con.execute("SELECT indirect_object_identifier FROM access").fetchall()
        con.close()
        self.assertEqual(left, [("com.other.app",)])

    @_MACOS_CLEANUP
    def test_row_changed_since_audit_is_not_deleted(self):
        db = self.make_db([(FDA, "/gone", 1, 2, b"x")])
        with mock.patch.object(tcc, "csreq_text", lambda b: "req"), \
             mock.patch.object(tcc, "path_exists", lambda p: p == db), \
             mock.patch.object(tcc, "missing_expected", lambda rows: []):
            _, problems = tcc.gather([db])
        script = tcc.cleanup_script(problems, False, False)
        con = sqlite3.connect(db)  # the user re-granted while the script sat in review
        con.execute("UPDATE access SET csreq=X'aa', last_modified=99")
        con.commit(); con.close()
        r = self.run_script(script)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.db_clients(db), ["/gone"])
        self.assertIn("deleted 0 of 1", r.stdout)

    @_MACOS_CLEANUP
    def test_failed_delete_rolls_back_everything_and_backup_is_valid(self):
        db = self.make_db([(FDA, "/gone1", 1, 2, b"x"), (FDA, "/gone2", 1, 2, b"x")])
        con = sqlite3.connect(db)
        con.execute("CREATE TRIGGER nope BEFORE DELETE ON access WHEN old.client='/gone2' "
                    "BEGIN SELECT RAISE(ABORT,'no'); END")
        con.commit(); con.close()
        with mock.patch.object(tcc, "csreq_text", lambda b: "req"), \
             mock.patch.object(tcc, "path_exists", lambda p: p == db), \
             mock.patch.object(tcc, "missing_expected", lambda rows: []):
            _, problems = tcc.gather([db])
        r = self.run_script(tcc.cleanup_script(problems, False, False))
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(self.db_clients(db), ["/gone1", "/gone2"])  # all-or-nothing
        backups = list(Path(db).parent.glob("TCC.db.bak-*"))
        self.assertEqual(len(backups), 1)
        self.assertEqual(self.db_clients(str(backups[0])), ["/gone1", "/gone2"])

    def test_uncertain_evidence_is_unknown_not_stale_or_orphan(self):
        row = dict(client="/a", client_type=1, csreq=b"x")
        with mock.patch.object(tcc, "path_exists", lambda p: True), \
             mock.patch.object(tcc, "csreq_text", lambda b: "req"):
            with mock.patch.object(tcc, "satisfies", lambda p, r: None):
                self.assertEqual(tcc.classify(row)[0], "unknown")
            with mock.patch.object(tcc, "csreq_text", lambda b: None):
                self.assertEqual(tcc.classify(row)[0], "unknown")
        # two installed copies: one conclusively fails, one cannot be judged -> not stale
        app = dict(client="com.x.App", client_type=0, csreq=b"x")
        with mock.patch.object(tcc, "bundle_paths", lambda b: ["/A.app", "/B.app"]), \
             mock.patch.object(tcc, "path_exists", lambda p: True), \
             mock.patch.object(tcc, "csreq_text", lambda b: "req"), \
             mock.patch.object(tcc, "satisfies", lambda p, r: False if p == "/A.app" else None):
            self.assertEqual(tcc.classify(app)[0], "unknown")
        # LaunchServices unreadable -> unknown, never "app not installed"
        with mock.patch.object(tcc, "bundle_paths", side_effect=RuntimeError("lsregister failed")):
            self.assertEqual(tcc.classify(app)[0], "unknown")

    def test_unsigned_script_is_unknown_but_unsigned_binary_is_stale(self):
        d = Path(tempfile.mkdtemp())
        script, binary = d / "tool", d / "bin"
        script.write_text("#!/usr/bin/env bash\necho hi\n")
        binary.write_bytes(b"\xcf\xfa\xed\xfe not really signed")
        fake = mock.Mock(returncode=1, stderr=b"code object is not signed at all")
        with mock.patch.object(tcc, "run", return_value=fake):
            self.assertIsNone(tcc.satisfies(str(script), "req"))
            self.assertIs(tcc.satisfies(str(binary), "req"), False)

    def test_acknowledged_problems_drop_out_of_cron_output(self):
        db = self.make_db([(FDA, "/old/path", 1, 2, b"x"), (FDA, "/other/gone", 1, 2, b"x")])
        d = Path(tempfile.mkdtemp())
        with mock.patch.object(tcc, "csreq_text", lambda b: "req"), \
             mock.patch.object(tcc, "path_exists", lambda p: p == db), \
             mock.patch.object(tcc, "missing_expected", lambda rows: []), \
             mock.patch.object(tcc, "IGNORE_PATH", d / "ignore.json"), \
             mock.patch.object(tcc, "STATE_PATH", d / "state.json"):
            import io, contextlib
            def run_main(*a):
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    tcc.main(["--db", db, *a])
                return buf.getvalue()
            self.assertIn("2 new problem", run_main())
            self.assertIn("acknowledged 1", run_main("--ack", "/old/path", "--note", "kept"))
            out = run_main("--all")
            self.assertIn("/other/gone", out)
            self.assertNotIn("/old/path", out)
            self.assertIn("1 acknowledged", out)
            self.assertIn("un-acknowledged 1", run_main("--unack", "/old/path"))
            self.assertIn("/old/path", run_main("--all"))

    def test_permission_denied_is_not_a_missing_path(self):
        with mock.patch.object(tcc.os, "lstat", side_effect=PermissionError("denied")):
            with self.assertRaises(PermissionError):
                tcc.path_exists("/private/other-user/bin/x")
        row = dict(client="/private/other-user/bin/x", client_type=1, csreq=b"x")
        with mock.patch.object(tcc.os, "lstat", side_effect=PermissionError("denied")):
            self.assertEqual(tcc.classify(row)[0], "unknown")

    def test_unreadable_db_is_reported_not_silent(self):
        db = self.make_db([])
        with mock.patch.object(tcc, "missing_expected", lambda rows: []):  # ignore the real expected.json
            _, problems = tcc.gather(["/nonexistent-dir/TCC.db"])  # missing db is skipped, not an error
            self.assertEqual(problems, {})
            with mock.patch.object(tcc, "read_rows", side_effect=sqlite3.OperationalError("authorization denied")):
                _, problems = tcc.gather([db])
        self.assertEqual([p["kind"] for p in problems.values()], ["health"])

    def _make_expected(self):
        d = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: __import__("shutil").rmtree(d, ignore_errors=True))
        target = d / "tool"
        target.write_text("#!/bin/sh\n")
        expected = d / "expected.json"
        expected.write_text(json.dumps([{"path": str(target), "services": ["SystemPolicyAllFiles"]}]))
        return expected, str(target)

    def test_missing_suppressed_when_system_db_unreadable(self):
        import os

        expected, _ = self._make_expected()
        user_db = self.make_db([])

        # 1. Real filesystem PermissionError on os.stat / os.lstat (no os.path.exists monkeypatch!).
        if os.geteuid() != 0:
            protected_root = Path(tempfile.mkdtemp())
            protected_dir = protected_root / "com.apple.TCC"
            protected_dir.mkdir(mode=0o700)
            sys_db = str(protected_dir / "TCC.db")
            sqlite3.connect(sys_db).close()
            protected_dir.chmod(0o000)
            self.addCleanup(lambda: (protected_dir.chmod(0o700), __import__("shutil").rmtree(protected_root, ignore_errors=True)))

            with self.assertRaises(PermissionError):
                os.stat(sys_db)
            self.assertFalse(os.path.exists(sys_db))  # proves os.path.exists would have swallowed PermissionError

            with mock.patch.object(tcc, "EXPECTED_PATH", expected):
                _, problems = tcc.gather([sys_db, user_db])
            self.assertIn(f"health|{sys_db}", problems)
            self.assertFalse(any(k.startswith("missing|") for k in problems))
            self.assertEqual([p["kind"] for p in problems.values()], ["health"])

        # 2. SQLite authorization denied when DB file exists and is stat-able.
        stat_ok_sys_db = self.make_db([])
        orig_read_rows = tcc.read_rows

        def fake_read_rows(db):
            if db == stat_ok_sys_db:
                raise sqlite3.OperationalError("authorization denied")
            return orig_read_rows(db)

        with mock.patch.object(tcc, "EXPECTED_PATH", expected), \
             mock.patch.object(tcc, "read_rows", fake_read_rows):
            _, problems = tcc.gather([stat_ok_sys_db, user_db])
        self.assertIn(f"health|{stat_ok_sys_db}", problems)
        self.assertFalse(any(k.startswith("missing|") for k in problems))
        self.assertEqual([p["kind"] for p in problems.values()], ["health"])

    def test_missing_reported_when_all_dbs_readable(self):
        expected, target = self._make_expected()
        db = self.make_db([])
        with mock.patch.object(tcc, "EXPECTED_PATH", expected):
            _, problems = tcc.gather([db])
        key = f"missing|SystemPolicyAllFiles|{target}"
        self.assertIn(key, problems)
        self.assertEqual(problems[key]["kind"], "missing")
        self.assertFalse(any(k.startswith("health|") for k in problems))

    def test_transient_unreadable_db_does_not_evict_known_missing_grants(self):
        import contextlib
        import io

        expected, target = self._make_expected()
        sys_db = self.make_db([])
        user_db = self.make_db([])
        d = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: __import__("shutil").rmtree(d, ignore_errors=True))
        state_file = d / "state.json"
        ignore_file = d / "ignore.json"
        missing_key = f"missing|SystemPolicyAllFiles|{target}"
        health_key = f"health|{sys_db}"
        orig_read_rows = tcc.read_rows
        unreadable_now = False

        def maybe_fail_read(db):
            if unreadable_now and db == sys_db:
                raise sqlite3.OperationalError("database is locked")
            return orig_read_rows(db)

        def run_cron(*extra):
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                tcc.main(["--db", sys_db, "--db", user_db, *extra])
            return buf.getvalue()

        with mock.patch.object(tcc, "EXPECTED_PATH", expected), \
             mock.patch.object(tcc, "STATE_PATH", state_file), \
             mock.patch.object(tcc, "IGNORE_PATH", ignore_file), \
             mock.patch.object(tcc, "read_rows", maybe_fail_read):
            # Tick 1: both DBs readable -> missing grant alerts once and enters state["known"].
            out1 = run_cron()
            self.assertIn("1 new problem(s)", out1)
            self.assertIn(target, out1)
            self.assertIn(missing_key, json.loads(state_file.read_text())["known"])

            # Tick 2: sys_db transiently unreadable -> health alerts, missing|* stays in state["known"].
            unreadable_now = True
            out2 = run_cron()
            self.assertIn("1 new problem(s)", out2)
            self.assertIn("TCC database unreadable", out2)
            known2 = json.loads(state_file.read_text())["known"]
            self.assertIn(health_key, known2)
            self.assertIn(missing_key, known2)

            # Even if health is acknowledged, an unreadable tick still does not evict missing|*.
            run_cron("--ack", "health")
            self.assertEqual(run_cron(), "")
            self.assertIn(missing_key, json.loads(state_file.read_text())["known"])

            # Tick 3: sys_db readable again -> no duplicate re-alert storm for pre-existing missing grant.
            unreadable_now = False
            out3 = run_cron()
            self.assertEqual(out3, "")
            known3 = json.loads(state_file.read_text())["known"]
            self.assertIn(missing_key, known3)
            self.assertNotIn(health_key, known3)

            # Tick 4: grant is actually added -> missing|* is genuinely resolved and evicted.
            con = sqlite3.connect(user_db)
            con.execute("INSERT INTO access VALUES (?,?,?,?,?,7,'UNUSED')", (FDA, target, 1, 2, None))
            con.commit()
            con.close()
            self.assertEqual(run_cron(), "")
            self.assertNotIn(missing_key, json.loads(state_file.read_text())["known"])


if __name__ == "__main__":
    unittest.main()
