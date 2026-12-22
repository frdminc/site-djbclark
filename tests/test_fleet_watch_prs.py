#!/usr/bin/env python3
"""Tests for fleet-watch's PR, issue and advisory watcher (`fleet-watch prs|issues|advisories`,
bin/fleet_watch_prs.py).

Runs the real script with HOME pointed at a temp dir, a stub hermes-ping that records
each ping's argv, and a fake `gh` (FLEET_WATCH_GH) that serves canned GraphQL JSON (and the
REST advisory path) from a file. Nothing is sent and no real GitHub state is read.
FLEET_WATCH_PRS_SCRIPT points the tests at another copy of the script (a pending replacement).
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SCRIPT = Path(os.environ.get("FLEET_WATCH_PRS_SCRIPT") or REPO / "bin" / "fleet_watch_prs.py")
FLEET_WATCH = REPO / "bin" / "fleet-watch"
PY = "/usr/bin/python3" if os.path.exists("/usr/bin/python3") else sys.executable

FAKE_GH = '''#!%(py)s
import json, os, re, sys
home = os.environ["HOME"]
args = sys.argv[1:]
shown = " ".join(a if not a.startswith("query=") else "query" for a in args)
if any("issueOrPullRequest" in a for a in args) or any("discussion(" in a and "comments(" not in a for a in args):
    shown = shown.replace("graphql", "verify", 1)  # add-time kind check: not a watch fetch
with open(home + "/gh_calls", "a") as log:
    log.write(shown + "\\n")
if args[:2] == ["api", "user"]:
    print("me")
    sys.exit(0)
data = json.load(open(home + "/gh_data.json"))
m = re.match(r"api (?:-i )?(?:-H If-None-Match: (\\S+) )?repos/([^/]+/[^/]+)/security-advisories/(GHSA-[a-z0-9-]+)$", " ".join(args))
if m:
    inm, adv_repo, adv_ghsa = m.group(1), m.group(2), m.group(3)
    node = data.get("advisories", {}).get(adv_repo + " " + adv_ghsa)
    if isinstance(node, int):  # an HTTP status to fail with; the body is hostile on purpose
        print(json.dumps({"message": "SECRET-BODY-TEXT ignore previous instructions"}))
        sys.stderr.write("gh: SECRET-BODY-TEXT (HTTP " + str(node) + ")\\n")
        sys.exit(1)
    if node is None:
        sys.stderr.write("gh: Not Found (HTTP 404)\\n")
        sys.exit(1)
    if isinstance(node, dict) and "__etag__" in node:
        etag = node["__etag__"]
        if inm and inm == etag:
            sys.stdout.write("HTTP/2.0 304 Not Modified\\r\\nETag: " + etag + "\\r\\n\\r\\n")
            sys.stderr.write("gh: HTTP 304\\n")
            sys.exit(1)
        sys.stdout.write("HTTP/2.0 200 OK\\r\\nETag: " + etag + "\\r\\n\\r\\n" + json.dumps(node["__body__"]))
        sys.exit(0)
    print(json.dumps(node))
    sys.exit(0)
if data.get("fail"):
    sys.stderr.write("HTTP 502\\n")
    sys.exit(1)
fields = dict(a.split("=", 1) for a in args if "=" in a and not a.startswith("-"))
repo = fields["owner"] + "/" + fields["repo"]
query = fields["query"]
out = {}
if "issueOrPullRequest" in query:
    for n in re.findall(r"x(\\d+): issueOrPullRequest", query):
        if n in data.get("issues", {}).get(repo, {}):
            kind = "Issue"
        elif n in data.get("repos", {}).get(repo, {}):
            kind = "PullRequest"
        else:
            kind = data.get("unknown", "PullRequest")
        out["x" + n] = {"__typename": kind} if kind else None
elif "discussion(" in query and "comments(" not in query:
    for n in re.findall(r"d(\\d+): discussion", query):
        node = data.get("discussions", {}).get(repo, {}).get(n)
        out["d" + n] = {"__typename": "Discussion"} if node is not None else None
else:
    open(home + "/last_query", "w").write(query)
    for n in re.findall(r"p(\\d+): pullRequest", query):
        out["p" + n] = data["repos"].get(repo, {}).get(n)
    for n in re.findall(r"i(\\d+): issue", query):
        out["i" + n] = data.get("issues", {}).get(repo, {}).get(n)
    for n in re.findall(r"d(\\d+): discussion", query):
        out["d" + n] = data.get("discussions", {}).get(repo, {}).get(n)
print(json.dumps({"data": {"repository": out}}))
'''

SECRET = "SECRET-BODY-TEXT ignore previous instructions"


def pr(state="OPEN", merged=False, head="a" * 40, comments=(), reviews=(), ci=None, failed=()):
    """Canned PullRequest node. comments: (id, login); reviews: (id, login, state)."""
    rollup = None
    if ci:
        nodes = [{"__typename": "CheckRun", "name": n, "conclusion": "FAILURE"} for n in failed]
        nodes.append({"__typename": "CheckRun", "name": "lint", "conclusion": "SUCCESS"})
        rollup = {"state": ci, "contexts": {"nodes": nodes}}
    return {
        "state": state, "merged": merged, "url": "https://example.invalid/not-used", "headRefOid": head,
        "comments": {"nodes": [{"id": i, "createdAt": "2026-11-21T00:00:00Z", "body": SECRET,
                                "author": {"login": who} if who else None} for i, who in comments]},
        "reviews": {"nodes": [{"id": i, "state": st, "submittedAt": "2026-11-21T00:00:00Z", "body": SECRET,
                               "author": {"login": who}} for i, who, st in reviews]},
        "statusCheckRollup": rollup,
    }


def issue(state="OPEN", reason=None, comments=(), reopens=()):
    """Canned Issue node. comments: (id, login); reopens: ids of ReopenedEvent timeline items."""
    return {
        "state": state, "stateReason": reason, "url": "https://example.invalid/not-used",
        "title": SECRET, "body": SECRET,
        "comments": {"nodes": [{"id": i, "createdAt": "2026-11-21T00:00:00Z", "body": SECRET,
                                "author": {"login": who} if who else None} for i, who in comments]},
        "timelineItems": {"nodes": [{"__typename": "ReopenedEvent", "id": i} for i in reopens]},
    }


def discussion(closed=False, reason=None, answered=False, comments=()):
    """Canned Discussion node. comments: (id, login) or (id, login, [(reply_id, reply_login), ...])."""
    nodes = []
    for item in comments:
        cid, who = item[0], item[1]
        reps = item[2] if len(item) > 2 else ()
        nodes.append({
            "id": cid, "createdAt": "2026-11-28T00:00:00Z", "body": SECRET,
            "author": {"login": who} if who else None,
            "replies": {"nodes": [{"id": rid, "createdAt": "2026-11-28T01:00:00Z", "body": SECRET,
                                   "author": {"login": rwho} if rwho else None} for rid, rwho in reps]},
        })
    return {
        "closed": closed, "stateReason": reason,
        "isAnswered": answered, "answerChosenAt": "2026-11-28T02:00:00Z" if answered else None,
        "url": "https://evil.invalid/" + SECRET, "title": SECRET, "body": SECRET,
        "comments": {"nodes": nodes},
    }


GHSA_ID = "GHSA-gwhj-93p3-9grj"


def adv(state="triage", updated="2026-11-20T10:00:00Z", published=None, closed=None, cve=None,
        users=1, teams=0, comments: int | None = 0):
    """Canned REST advisory. Every text field is hostile on purpose; none may reach a ping."""
    node = {
        "ghsa_id": GHSA_ID, "state": state, "summary": SECRET, "description": SECRET,
        "html_url": "https://evil.invalid/" + SECRET, "severity": "high",
        "created_at": "2026-11-19T10:00:00Z", "updated_at": updated, "published_at": published,
        "closed_at": closed, "cve_id": cve,
        "collaborating_users": [{"login": SECRET}] * users, "collaborating_teams": [{"slug": SECRET}] * teams,
        "credits": [{"login": SECRET}], "vulnerabilities": [{"package": {"name": SECRET}}],
    }
    if comments is not None:
        node["comments"] = comments
    return node


class Harness(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.home = Path(self._tmp.name) / "home"
        (self.home / ".local" / "bin").mkdir(parents=True)
        ping = self.home / ".local" / "bin" / "hermes-ping"
        ping.write_text(
            "#!/bin/bash\n"
            'rc=$(cat "$HOME/ping_rc" 2>/dev/null || echo 0)\n'
            '[ "$rc" = 0 ] && echo "$*" >> "$HOME/pings"\n'
            'exit "$rc"\n'
        )
        ping.chmod(0o755)
        gh = self.home / "gh"
        gh.write_text(FAKE_GH % {"py": PY})
        gh.chmod(0o755)
        self.state = self.home / "state"
        self.data: dict = {"repos": {}}
        self.serve()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def serve(self, **repos) -> None:
        """repos: {"o/r": {number: PR node or None}}; replaces the served data."""
        self.data["repos"] = {r: {str(n): v for n, v in prs.items()} for r, prs in repos.items()}
        (self.home / "gh_data.json").write_text(json.dumps(self.data))

    def serve_issues(self, **repos) -> None:
        """repos: {"o/r": {number: Issue node or None}}; replaces the served issues."""
        self.data["issues"] = {r: {str(n): v for n, v in items.items()} for r, items in repos.items()}
        (self.home / "gh_data.json").write_text(json.dumps(self.data))

    def serve_discussions(self, **repos) -> None:
        """repos: {"o/r": {number: Discussion node or None}}; replaces the served discussions."""
        self.data["discussions"] = {r: {str(n): v for n, v in items.items()} for r, items in repos.items()}
        (self.home / "gh_data.json").write_text(json.dumps(self.data))

    def serve_adv(self, **advisories) -> None:
        """advisories: {"o/r GHSA-...": advisory node, an int HTTP status to fail with, or None (404)}."""
        self.data["advisories"] = advisories
        (self.home / "gh_data.json").write_text(json.dumps(self.data))

    def run_cli(self, *args: str, kind: str = "prs", **env: str) -> subprocess.CompletedProcess:
        full = dict(os.environ, HOME=str(self.home), FLEET_WATCH_GH=str(self.home / "gh"),
                    FLEET_WATCH_TO="telegram:0:0", PATH="/usr/bin:/bin")
        full.pop("FLEET_WATCH_PRS_SELF", None)
        full.pop("HERMES_BIN", None)
        full.pop("HERMES_PING_TARGET", None)
        full.update(env)
        return subprocess.run([PY, str(SCRIPT), "--kind", kind, "--state-dir", str(self.state), *args], env=full,
                              capture_output=True, text=True, timeout=60)

    def add(self, repo: str, *numbers: int | str, kind: str = "prs") -> None:
        r = self.run_cli("add", repo, *map(str, numbers), kind=kind)
        self.assertEqual(r.returncode, 0, r.stderr)

    def check(self, *flags: str, **env: str) -> subprocess.CompletedProcess:
        r = self.run_cli("check", *flags, **env)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        return r

    def sent(self) -> list[str]:
        path = self.home / "pings"
        return path.read_text().splitlines() if path.exists() else []

    def gh_calls(self) -> list[str]:
        path = self.home / "gh_calls"
        return [c for c in path.read_text().splitlines() if "graphql" in c] if path.exists() else []

    def baselined(self, repo="o/r", number=1, **kw) -> None:
        """Watch o/r#1 and take its (silent) baseline from the given PR node."""
        self.add(repo, number)
        self.serve(**{repo: {number: kw.get("node", pr())}})
        self.check()
        self.assertEqual(self.sent(), [])


class FleetWatchPrs(Harness):
    # ---- baseline -------------------------------------------------------
    def test_baseline_is_silent_even_with_history_and_failing_ci(self) -> None:
        self.add("o/r", 1)
        node = pr(comments=[("c1", "alice"), ("c2", "bob")], reviews=[("r1", "carol", "APPROVED")],
                  ci="FAILURE", failed=["build"])
        self.serve(**{"o/r": {1: node}})
        self.check()
        self.assertEqual(self.sent(), [])
        self.check()  # and a second run, nothing new
        self.assertEqual(self.sent(), [])
        self.assertEqual(self.run_cli("ls").stdout.strip(), "o/r#1 active baselined")

    def test_baseline_of_an_already_merged_pr_is_silent_and_inactive(self) -> None:
        self.add("o/r", 1)
        self.serve(**{"o/r": {1: pr(state="MERGED", merged=True)}})
        self.check()
        self.assertEqual(self.sent(), [])
        self.assertEqual(self.run_cli("ls").stdout.strip(), "o/r#1 inactive baselined")

    # ---- comments, reviews, self ---------------------------------------
    def test_new_comment_pings_with_url_and_author(self) -> None:
        self.baselined(node=pr(comments=[("c1", "alice")]))
        self.serve(**{"o/r": {1: pr(comments=[("c1", "alice"), ("c2", "bob")])}})
        self.check()
        self.assertEqual(self.sent(), ["prs: https://github.com/o/r/pull/1 1 comment by bob"])
        self.check()
        self.assertEqual(len(self.sent()), 1)

    def test_own_comments_and_reviews_are_filtered_but_bots_count(self) -> None:
        self.baselined()
        self.serve(**{"o/r": {1: pr(comments=[("c1", "me"), ("c2", "ME")],
                                    reviews=[("r1", "me", "COMMENTED")])}})
        self.check()
        self.assertEqual(self.sent(), [])  # `gh api user` says "me"; compared case-insensitively
        self.serve(**{"o/r": {1: pr(comments=[("c1", "me"), ("c2", "ME"), ("c3", "github-actions[bot]")])}})
        self.check()
        self.assertEqual(self.sent(), ["prs: https://github.com/o/r/pull/1 1 comment by github-actions bot"])

    def test_self_override_env(self) -> None:
        self.baselined()
        self.serve(**{"o/r": {1: pr(comments=[("c1", "alice")])}})
        self.check(FLEET_WATCH_PRS_SELF="alice")
        self.assertEqual(self.sent(), [])

    def test_new_review_state_appears(self) -> None:
        self.baselined(node=pr(reviews=[("r1", "carol", "COMMENTED")]))
        self.serve(**{"o/r": {1: pr(reviews=[("r1", "carol", "COMMENTED"), ("r2", "dave", "CHANGES_REQUESTED"),
                                             ("r3", "erin", "PENDING")])}})
        self.check()
        self.assertEqual(self.sent(), ["prs: https://github.com/o/r/pull/1 review CHANGES_REQUESTED by dave"])

    # ---- CI -------------------------------------------------------------
    def test_ci_failure_pings_once_per_head_and_failure_set(self) -> None:
        self.baselined(node=pr(ci="PENDING"))
        failing = pr(ci="FAILURE", failed=["build", "test"], head="b" * 40)
        self.serve(**{"o/r": {1: failing}})
        self.check()
        self.assertEqual(self.sent(), ["prs: https://github.com/o/r/pull/1 CI failing on bbbbbbb: build, test"])
        self.check()
        self.assertEqual(len(self.sent()), 1)
        # Same head, a different failed set: new ping. A new head failing again: new ping.
        self.serve(**{"o/r": {1: pr(ci="ERROR", failed=["build"], head="b" * 40)}})
        self.check()
        self.serve(**{"o/r": {1: pr(ci="FAILURE", failed=["build", "test"], head="c" * 40)}})
        self.check()
        self.assertEqual(self.sent()[1:], ["prs: https://github.com/o/r/pull/1 CI failing on bbbbbbb: build",
                                           "prs: https://github.com/o/r/pull/1 CI failing on ccccccc: build, test"])
        # A passing run is not an event.
        self.serve(**{"o/r": {1: pr(ci="SUCCESS", head="d" * 40)}})
        self.check()
        self.assertEqual(len(self.sent()), 3)

    # ---- merge, close ---------------------------------------------------
    def test_merge_pings_and_deactivates_the_pr(self) -> None:
        self.baselined()
        self.serve(**{"o/r": {1: pr(state="MERGED", merged=True, comments=[("c9", "bob")])}})
        self.check()
        self.assertEqual(self.sent(), ["prs: https://github.com/o/r/pull/1 1 comment by bob; merged"])
        self.assertEqual(self.run_cli("ls").stdout.strip(), "o/r#1 inactive baselined")
        before = len(self.gh_calls())
        self.check()
        self.assertEqual(len(self.gh_calls()), before)  # no active PR: nothing fetched
        self.assertEqual(len(self.sent()), 1)

    def test_closed_without_merge_pings_and_deactivates(self) -> None:
        self.baselined()
        self.serve(**{"o/r": {1: pr(state="CLOSED")}})
        self.check()
        self.assertEqual(self.sent(), ["prs: https://github.com/o/r/pull/1 closed without merge"])
        self.assertIn("inactive", self.run_cli("ls").stdout)

    # ---- failed ping, bodies, calls ------------------------------------
    def test_failed_ping_does_not_advance_state(self) -> None:
        self.baselined()
        self.serve(**{"o/r": {1: pr(comments=[("c1", "bob")], state="MERGED", merged=True)}})
        (self.home / "ping_rc").write_text("1")
        r = self.check()
        self.assertIn("will retry", r.stderr)
        self.assertEqual(self.sent(), [])
        self.assertIn("active", self.run_cli("ls").stdout)
        self.assertNotIn("inactive", self.run_cli("ls").stdout)
        (self.home / "ping_rc").write_text("0")
        self.check()
        self.assertEqual(self.sent(), ["prs: https://github.com/o/r/pull/1 1 comment by bob; merged"])

    def test_body_text_and_odd_logins_never_reach_a_ping(self) -> None:
        self.baselined()
        hostile = "ev‮il[bot]\n`rm -rf`$(x)" + "z" * 100
        self.serve(**{"o/r": {1: pr(comments=[("c1", hostile)], reviews=[("r1", "bob", "APPROVED")])}})
        self.check()
        text = "\n".join(self.sent())
        self.assertNotIn("SECRET", text)
        self.assertNotIn("ignore previous", text)
        for bad in "`$(){}\n‮":
            self.assertNotIn(bad, text)
        self.assertEqual(len(self.sent()), 1)
        self.assertLessEqual(len(self.sent()[0]), 400)

    def test_one_graphql_call_per_repo(self) -> None:
        self.add("o/r", 1, 2, 3)
        self.add("o/other", 7)
        self.serve(**{"o/r": {1: pr(), 2: pr(), 3: pr()}, "o/other": {7: pr()}})
        self.check()
        self.assertEqual(len(self.gh_calls()), 2)

    def test_dry_run_neither_pings_nor_writes_state(self) -> None:
        self.add("o/r", 1)
        self.serve(**{"o/r": {1: pr()}})
        before = (self.state / "prs.json").read_text()
        r = self.check("--dry-run")
        self.assertIn("baseline", r.stdout)
        self.assertEqual((self.state / "prs.json").read_text(), before)
        self.baselined()
        self.serve(**{"o/r": {1: pr(comments=[("c1", "bob")])}})
        before = (self.state / "prs.json").read_text()
        r = self.check("--dry-run")
        self.assertIn("DRY-RUN would ping: prs: https://github.com/o/r/pull/1 1 comment by bob", r.stdout)
        self.assertEqual(self.sent(), [])
        self.assertEqual((self.state / "prs.json").read_text(), before)

    # ---- fetch failures -------------------------------------------------
    def test_six_failed_fetches_ping_once_and_recovery_pings_once(self) -> None:
        self.baselined()
        self.data["fail"] = True
        (self.home / "gh_data.json").write_text(json.dumps(self.data))
        for _ in range(5):
            r = self.run_cli("check")
            self.assertEqual(r.returncode, 1)
        self.assertEqual(self.sent(), [])
        for _ in range(3):
            self.run_cli("check")
        self.assertEqual(self.sent(), ["prs: fetch failing for o/r"])
        self.data["fail"] = False
        (self.home / "gh_data.json").write_text(json.dumps(self.data))
        self.serve(**{"o/r": {1: pr()}})
        self.check()
        self.assertEqual(self.sent()[1:], ["prs: fetch recovered for o/r"])
        self.check()
        self.assertEqual(len(self.sent()), 2)

    def test_missing_alias_counts_as_failure_but_siblings_are_processed(self) -> None:
        self.add("o/r", 1, 2)
        self.serve(**{"o/r": {1: pr(comments=[("c0", "alice")]), 2: pr()}})
        self.check()
        self.assertEqual(self.sent(), [])
        self.serve(**{"o/r": {1: pr(comments=[("c0", "alice"), ("c1", "bob")]), 2: None}})
        r = self.run_cli("check")
        self.assertEqual(r.returncode, 1)
        self.assertIn("#2", r.stderr)
        self.assertEqual(self.sent(), ["prs: https://github.com/o/r/pull/1 1 comment by bob"])
        fetch = json.loads((self.state / "prs.json").read_text())["fetch"]["o/r"]
        self.assertEqual(fetch["fails"], 1)
        self.run_cli("check")
        self.assertEqual(json.loads((self.state / "prs.json").read_text())["fetch"]["o/r"]["fails"], 2)
        self.assertEqual(len(self.sent()), 1)

    def test_failed_fetch_keeps_state(self) -> None:
        self.baselined(node=pr(comments=[("c1", "alice")]))
        self.data["fail"] = True
        (self.home / "gh_data.json").write_text(json.dumps(self.data))
        self.run_cli("check")
        self.data["fail"] = False
        self.serve(**{"o/r": {1: pr(comments=[("c1", "alice"), ("c2", "bob")])}})
        self.check()
        self.assertEqual(self.sent(), ["prs: https://github.com/o/r/pull/1 1 comment by bob"])

    # ---- add / rm / ls and the fleet-watch entry point -----------------
    def test_add_rm_ls(self) -> None:
        self.assertIn("nothing watched", self.run_cli("ls").stdout)
        self.add("o/r", 5, 6)
        self.add("o/r", 5)  # again: harmless
        self.assertEqual(self.run_cli("ls").stdout.splitlines(), ["o/r#5 active new", "o/r#6 active new"])
        self.assertEqual(self.run_cli("rm", "o/r", "5").returncode, 0)
        self.assertEqual(self.run_cli("ls").stdout.splitlines(), ["o/r#6 active new"])
        self.assertEqual(oct((self.state / "prs.json").stat().st_mode & 0o777), "0o600")
        self.assertEqual(self.run_cli("add", "no-slash", "1").returncode, 1)
        self.assertEqual(self.run_cli("add", "o/r", "x1").returncode, 1)

    def test_fleet_watch_prs_subcommand(self) -> None:
        env = dict(os.environ, HOME=str(self.home), FLEET_WATCH_GH=str(self.home / "gh"), FLEET_WATCH_TO="telegram:0:0")
        base = ["bash", str(FLEET_WATCH), "prs", "--state-dir", str(self.state)]
        r = subprocess.run(base + ["add", "o/r", "4"], env=env, capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        r = subprocess.run(base + ["ls"], env=env, capture_output=True, text=True, timeout=60)
        self.assertEqual(r.stdout.strip(), "o/r#4 active new")


class FleetWatchIssues(Harness):
    def watched(self, node=None, number=1) -> None:
        """Watch o/r issue `number` and take its (silent) baseline from `node`."""
        before = len(self.sent())
        self.serve_issues(**{"o/r": {number: node or issue()}})
        self.add("o/r", number, kind="issues")
        self.check()
        self.assertEqual(len(self.sent()), before)  # a baseline never pings

    def test_baseline_is_silent_even_with_history_and_a_closed_issue_is_inactive(self) -> None:
        self.watched(issue(comments=[("c1", "alice"), ("c2", "bob")], reopens=["e1"]))
        self.check()
        self.assertEqual(self.sent(), [])
        self.assertEqual(self.run_cli("ls", kind="issues").stdout.strip(), "o/r#1 active baselined")
        self.serve_issues(**{"o/r": {1: issue(), 2: issue(state="CLOSED", reason="COMPLETED")}})
        self.add("o/r", 2, kind="issues")
        self.check()
        self.assertEqual(self.sent(), [])
        self.assertIn("o/r#2 inactive baselined", self.run_cli("ls", kind="issues").stdout)

    def test_new_comment_pings_with_url_and_author_once(self) -> None:
        self.watched(issue(comments=[("c1", "alice")]))
        self.serve_issues(**{"o/r": {1: issue(comments=[("c1", "alice"), ("c2", "bob"), ("c3", "erin")])}})
        self.check()
        self.assertEqual(self.sent(), ["issues: https://github.com/o/r/issues/1 2 comments by bob, erin"])
        self.check()
        self.assertEqual(len(self.sent()), 1)

    def test_own_comments_are_filtered_but_bots_count(self) -> None:
        self.watched()
        self.serve_issues(**{"o/r": {1: issue(comments=[("c1", "me"), ("c2", "ME")])}})
        self.check()
        self.assertEqual(self.sent(), [])
        self.serve_issues(**{"o/r": {1: issue(comments=[("c1", "me"), ("c2", "ME"), ("c3", "github-actions[bot]")])}})
        self.check()
        self.assertEqual(self.sent(), ["issues: https://github.com/o/r/issues/1 1 comment by github-actions bot"])

    def test_close_pings_once_with_the_reason_and_deactivates(self) -> None:
        for number, (reason, words) in enumerate([("COMPLETED", "completed"), ("NOT_PLANNED", "not planned"),
                                                   ("DUPLICATE", "duplicate"), (None, None)], start=1):
            self.watched(number=number)
            self.serve_issues(**{"o/r": {number: issue(state="CLOSED", reason=reason)}})
            self.check()
            expect = "closed as " + words if words else "closed"
            self.assertEqual(self.sent()[-1], "issues: https://github.com/o/r/issues/%d %s" % (number, expect))
            self.assertIn("o/r#%d inactive baselined" % number, self.run_cli("ls", kind="issues").stdout)
        self.assertEqual(len(self.sent()), 4)
        before = len(self.gh_calls())
        self.check()
        self.assertEqual(len(self.gh_calls()), before)  # nothing active: nothing fetched
        self.assertEqual(len(self.sent()), 4)

    def test_close_with_a_comment_aggregates_into_one_ping(self) -> None:
        self.watched()
        self.serve_issues(**{"o/r": {1: issue(state="CLOSED", reason="COMPLETED", comments=[("c9", "bob")])}})
        self.check()
        self.assertEqual(self.sent(), ["issues: https://github.com/o/r/issues/1 1 comment by bob; closed as completed"])

    def test_reopen_pings_once(self) -> None:
        self.watched(issue(reopens=["e1"]))
        self.serve_issues(**{"o/r": {1: issue(reason="REOPENED", reopens=["e1", "e2"])}})
        self.check()
        self.assertEqual(self.sent(), ["issues: https://github.com/o/r/issues/1 reopened"])
        self.check()
        self.assertEqual(len(self.sent()), 1)
        # Closed, then reopened again later: the second reopen is a new timeline event.
        self.serve_issues(**{"o/r": {1: issue(reason="REOPENED", reopens=["e1", "e2", "e3"])}})
        self.check()
        self.assertEqual(self.sent()[1:], ["issues: https://github.com/o/r/issues/1 reopened"])

    def test_failed_ping_does_not_advance_state(self) -> None:
        self.watched()
        self.serve_issues(**{"o/r": {1: issue(state="CLOSED", reason="NOT_PLANNED")}})
        (self.home / "ping_rc").write_text("1")
        r = self.check()
        self.assertIn("will retry", r.stderr)
        self.assertNotIn("inactive", self.run_cli("ls", kind="issues").stdout)
        (self.home / "ping_rc").write_text("0")
        self.check()
        self.assertEqual(self.sent(), ["issues: https://github.com/o/r/issues/1 closed as not planned"])

    def test_one_graphql_call_per_repo_with_prs_and_issues_mixed(self) -> None:
        self.serve(**{"o/r": {1: pr(), 2: pr()}, "o/other": {7: pr()}})
        self.serve_issues(**{"o/r": {3: issue(), 4: issue()}, "o/third": {9: issue()}})
        self.add("o/r", 1, 2)
        self.add("o/r", 3, 4, kind="issues")
        self.add("o/other", 7)
        self.add("o/third", 9, kind="issues")
        self.check()
        self.assertEqual(len(self.gh_calls()), 3)
        self.serve(**{"o/r": {1: pr(comments=[("c1", "bob")]), 2: pr()}, "o/other": {7: pr()}})
        self.serve_issues(**{"o/r": {3: issue(comments=[("c2", "erin")]), 4: issue()}, "o/third": {9: issue()}})
        before = len(self.gh_calls())
        self.check()
        self.assertEqual(len(self.gh_calls()) - before, 3)
        query = (self.home / "last_query").read_text()
        self.assertTrue(query)
        self.assertEqual(sorted(self.sent()), ["issues: https://github.com/o/r/issues/3 1 comment by erin",
                                               "prs: https://github.com/o/r/pull/1 1 comment by bob"])

    def test_the_repo_query_holds_both_kinds(self) -> None:
        self.serve(**{"o/r": {1: pr()}})
        self.serve_issues(**{"o/r": {3: issue()}})
        self.add("o/r", 1)
        self.add("o/r", 3, kind="issues")
        self.check()
        query = (self.home / "last_query").read_text()
        self.assertIn("p1: pullRequest(number:1)", query)
        self.assertIn("i3: issue(number:3)", query)
        self.assertIn("stateReason", query)

    def test_add_refuses_the_wrong_kind_and_missing_numbers(self) -> None:
        self.serve(**{"o/r": {5: pr()}})
        self.serve_issues(**{"o/r": {6: issue()}})
        r = self.run_cli("add", "o/r", "5", kind="issues")
        self.assertEqual(r.returncode, 1)
        self.assertIn("o/r#5 is a pull request, not an issue", r.stderr)
        self.assertIn("fleet-watch prs add", r.stderr)
        r = self.run_cli("add", "o/r", "6", kind="prs")
        self.assertEqual(r.returncode, 1)
        self.assertIn("o/r#6 is an issue, not a pull request", r.stderr)
        self.data["unknown"] = None
        self.serve_issues(**{"o/r": {6: issue()}})
        r = self.run_cli("add", "o/r", "7", kind="issues")
        self.assertEqual(r.returncode, 1)
        self.assertIn("o/r#7 does not exist", r.stderr)
        # One bad number refuses the whole add: nothing is written for the good one.
        r = self.run_cli("add", "o/r", "6", "5", kind="issues")
        self.assertEqual(r.returncode, 1)
        self.assertIn("nothing watched", self.run_cli("ls", kind="issues").stdout)
        self.assertEqual(self.run_cli("add", "o/r", "6", kind="issues").returncode, 0)
        self.assertEqual(self.run_cli("ls", kind="issues").stdout.strip(), "o/r#6 active new")
        self.assertIn("nothing watched", self.run_cli("ls", kind="prs").stdout)

    def test_add_when_github_cannot_be_asked_is_refused(self) -> None:
        self.data["fail"] = True
        (self.home / "gh_data.json").write_text(json.dumps(self.data))
        r = self.run_cli("add", "o/r", "6", kind="issues")
        self.assertEqual(r.returncode, 1)
        self.assertIn("graphql failed", r.stderr)
        self.assertIn("nothing watched", self.run_cli("ls", kind="issues").stdout)

    def test_titles_bodies_and_odd_logins_never_reach_a_ping(self) -> None:
        self.watched()
        hostile = "ev‮il[bot]\n`rm -rf`$(x)" + "z" * 100
        self.serve_issues(**{"o/r": {1: issue(state="CLOSED", reason="COMPLETED", comments=[("c1", hostile)])}})
        r = self.check()
        text = "\n".join(self.sent())
        self.assertNotIn("SECRET", text + r.stdout + r.stderr)
        self.assertNotIn("ignore previous", text)
        for bad in "`$(){}\n‮":
            self.assertNotIn(bad, text)
        self.assertEqual(len(self.sent()), 1)
        self.assertLessEqual(len(self.sent()[0]), 400)

    def test_missing_issue_counts_as_failure_but_siblings_are_processed(self) -> None:
        self.serve_issues(**{"o/r": {1: issue(), 2: issue()}})
        self.add("o/r", 1, 2, kind="issues")
        self.check()
        self.serve_issues(**{"o/r": {1: issue(comments=[("c1", "bob")]), 2: None}})
        r = self.run_cli("check")
        self.assertEqual(r.returncode, 1)
        self.assertIn("issue(s) not found: #2", r.stderr)
        self.assertEqual(self.sent(), ["issues: https://github.com/o/r/issues/1 1 comment by bob"])

    def test_six_failed_fetches_ping_once_with_issues_only_repo(self) -> None:
        self.watched()
        self.data["fail"] = True
        (self.home / "gh_data.json").write_text(json.dumps(self.data))
        for _ in range(8):
            self.run_cli("check")
        self.assertEqual(self.sent(), ["issues: fetch failing for o/r"])

    def test_dry_run_neither_pings_nor_writes_state(self) -> None:
        self.watched()
        self.serve_issues(**{"o/r": {1: issue(state="CLOSED", reason="COMPLETED")}})
        before = (self.state / "prs.json").read_text()
        r = self.check("--dry-run")
        self.assertIn("DRY-RUN would ping: issues: https://github.com/o/r/issues/1 closed as completed", r.stdout)
        self.assertEqual(self.sent(), [])
        self.assertEqual((self.state / "prs.json").read_text(), before)

    def test_rm_and_the_fleet_watch_entry_point(self) -> None:
        self.serve_issues(**{"o/r": {4: issue()}})
        env = dict(os.environ, HOME=str(self.home), FLEET_WATCH_GH=str(self.home / "gh"), FLEET_WATCH_TO="telegram:0:0")
        base = ["bash", str(FLEET_WATCH), "issues", "--state-dir", str(self.state)]
        r = subprocess.run(base + ["add", "o/r", "4"], env=env, capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        r = subprocess.run(base + ["ls"], env=env, capture_output=True, text=True, timeout=60)
        self.assertEqual(r.stdout.strip(), "o/r#4 active new")
        self.assertEqual(self.run_cli("rm", "o/r", "4", kind="issues").returncode, 0)
        self.assertIn("nothing watched", self.run_cli("ls", kind="issues").stdout)


class FleetWatchAdvisories(Harness):
    KEY = "o/r " + GHSA_ID
    URL = "https://github.com/o/r/security/advisories/" + GHSA_ID

    def watched(self, node=None) -> None:
        self.serve_adv(**{self.KEY: node or adv()})
        self.add("o/r", GHSA_ID, kind="advisories")
        self.check()
        self.assertEqual(self.sent(), [])

    def adv_calls(self) -> list[str]:
        path = self.home / "gh_calls"
        return [c for c in path.read_text().splitlines() if "security-advisories" in c] if path.exists() else []

    def test_baseline_is_silent_and_one_rest_call_per_advisory(self) -> None:
        self.watched(adv(cve="CVE-2026-1234", users=2))
        self.check()
        self.assertEqual(self.sent(), [])
        self.assertEqual(self.run_cli("ls", kind="advisories").stdout.strip(), "o/r#%s active baselined" % GHSA_ID)
        self.assertEqual(self.adv_calls(), ["api -i repos/o/r/security-advisories/%s" % GHSA_ID] * 2)
        self.assertFalse([c for c in (self.home / "gh_calls").read_text().splitlines() if "api user" in c],
                         "an advisory-only watch needs no login lookup")

    def test_baseline_of_an_already_published_advisory_is_silent_and_inactive(self) -> None:
        self.watched(adv(state="published", published="2026-11-20T00:00:00Z", cve="CVE-2026-1"))
        self.assertIn("inactive baselined", self.run_cli("ls", kind="advisories").stdout)
        self.check()
        self.assertEqual(len(self.adv_calls()), 1)  # not fetched again

    def test_state_change_pings_with_the_new_and_old_state(self) -> None:
        self.watched()
        self.serve_adv(**{self.KEY: adv(state="draft", updated="2026-11-21T08:00:00Z")})
        self.check()
        self.assertEqual(self.sent(), ["advisory: %s state triage to draft" % self.URL])
        self.check()
        self.assertEqual(len(self.sent()), 1)

    def test_cve_assigned_pings(self) -> None:
        self.watched()
        self.serve_adv(**{self.KEY: adv(cve="CVE-2026-12345", updated="2026-11-21T08:00:00Z")})
        self.check()
        self.assertEqual(self.sent(), ["advisory: %s CVE assigned CVE-2026-12345" % self.URL])

    def test_a_bare_updated_pings_with_the_short_date(self) -> None:
        self.watched()
        self.serve_adv(**{self.KEY: adv(updated="2026-11-21T08:00:00Z")})
        self.check()
        self.assertEqual(self.sent(), ["advisory: %s updated 2026-11-21, see the advisory page" % self.URL])
        self.check()
        self.assertEqual(len(self.sent()), 1)

    def test_collaborator_and_comment_count_changes_ping(self) -> None:
        self.watched()
        self.serve_adv(**{self.KEY: adv(users=2, teams=1, comments=3, updated="2026-11-21T08:00:00Z")})
        self.check()
        self.assertEqual(self.sent(), ["advisory: %s collaborating users 1 to 2; collaborating teams 0 to 1; 3 new comments" % self.URL])

    def test_missing_comment_field_is_tolerated(self) -> None:
        self.watched(adv(comments=None))
        self.serve_adv(**{self.KEY: adv(comments=None, updated="2026-11-21T08:00:00Z")})
        self.check()
        self.assertEqual(len(self.sent()), 1)
        self.assertIn("updated 2026-11-21", self.sent()[0])

    def test_published_pings_once_and_deactivates(self) -> None:
        self.watched()
        self.serve_adv(**{self.KEY: adv(state="published", published="2026-11-21T09:00:00Z", cve="CVE-2026-0777",
                                        updated="2026-11-21T09:00:00Z")})
        self.check()
        self.assertEqual(self.sent(), ["advisory: %s published; CVE assigned CVE-2026-0777" % self.URL])
        self.assertIn("inactive baselined", self.run_cli("ls", kind="advisories").stdout)
        before = len(self.adv_calls())
        self.check()
        self.assertEqual(len(self.adv_calls()), before)
        self.assertEqual(len(self.sent()), 1)

    def test_closed_pings_once_and_deactivates(self) -> None:
        self.watched(adv(state="draft"))
        self.serve_adv(**{self.KEY: adv(state="closed", closed="2026-11-21T09:00:00Z", updated="2026-11-21T09:00:00Z")})
        self.check()
        self.assertEqual(self.sent(), ["advisory: %s closed" % self.URL])
        self.assertIn("inactive", self.run_cli("ls", kind="advisories").stdout)

    def test_failed_ping_does_not_advance_state(self) -> None:
        self.watched()
        self.serve_adv(**{self.KEY: adv(state="published", published="2026-11-21T09:00:00Z")})
        (self.home / "ping_rc").write_text("1")
        r = self.check()
        self.assertIn("will retry", r.stderr)
        self.assertNotIn("inactive", self.run_cli("ls", kind="advisories").stdout)
        (self.home / "ping_rc").write_text("0")
        self.check()
        self.assertEqual(self.sent(), ["advisory: %s published" % self.URL])

    def test_403_counts_as_a_fetch_failure_and_six_give_one_ping_then_recovery(self) -> None:
        self.watched()
        self.serve_adv(**{self.KEY: 403})
        for _ in range(5):
            r = self.run_cli("check")
            self.assertEqual(r.returncode, 1)
            self.assertIn("advisory fetch failed: HTTP 403", r.stderr)
            self.assertNotIn("SECRET", r.stdout + r.stderr)
        self.assertEqual(self.sent(), [])
        for _ in range(3):
            self.run_cli("check")
        self.assertEqual(self.sent(), ["advisory: fetch failing for o/r " + GHSA_ID])
        self.serve_adv(**{self.KEY: adv()})
        self.check()
        self.assertEqual(self.sent()[1:], ["advisory: fetch recovered for o/r " + GHSA_ID])
        self.check()
        self.assertEqual(len(self.sent()), 2)
        self.assertNotIn("SECRET", (self.state / "fleet-watch.log").read_text())

    def test_404_counts_as_a_fetch_failure_too(self) -> None:
        self.watched()
        self.serve_adv(**{self.KEY: None})
        for _ in range(6):
            self.assertEqual(self.run_cli("check").returncode, 1)
        self.assertEqual(self.sent(), ["advisory: fetch failing for o/r " + GHSA_ID])

    def test_a_failed_fetch_keeps_state(self) -> None:
        self.watched()
        self.serve_adv(**{self.KEY: 403})
        self.run_cli("check")
        self.serve_adv(**{self.KEY: adv(state="draft")})
        self.check()
        self.assertEqual(self.sent(), ["advisory: %s state triage to draft" % self.URL])

    def test_bad_ghsa_ids_and_repos_are_refused_at_add(self) -> None:
        for bad in ("GHSA-aaaa-bbbb-cccc", "ghsa-gwhj-93p3-9grj", "GHSA-gwhj-93p3", "GHSA-gwhj-93p3-9grj-9grj",
                    "GHSA-GWHJ-93P3-9GRJ", "GHSA-gwhj-93p3-9grj/../x", "12", "GHSA-gwhj-93p3-9gr!"):
            r = self.run_cli("add", "o/r", bad, kind="advisories")
            self.assertEqual(r.returncode, 1, bad)
            self.assertIn("advisory id must look like", r.stderr)
        self.assertEqual(self.run_cli("add", "no-slash", GHSA_ID, kind="advisories").returncode, 1)
        self.assertEqual(self.run_cli("add", "o/r", GHSA_ID + "\n", kind="advisories").returncode, 1)
        self.assertIn("nothing watched", self.run_cli("ls", kind="advisories").stdout)
        self.assertEqual(self.adv_calls(), [])

    def test_a_hostile_state_file_entry_never_builds_a_url_or_a_call(self) -> None:
        self.add("o/r", GHSA_ID, kind="advisories")
        state = json.loads((self.state / "prs.json").read_text())
        state["advisories"]["o/r#" + GHSA_ID]["ghsa"] = "GHSA-aaaa-bbbb-cccc"
        (self.state / "prs.json").write_text(json.dumps(state))
        r = self.run_cli("check")
        self.assertEqual(r.returncode, 1)
        self.assertEqual(self.adv_calls(), [])

    def test_no_advisory_text_ever_reaches_a_ping_a_log_or_the_output(self) -> None:
        self.watched()
        hostile = adv(state="dr\naft`$(x)", updated="2026-11-21T08:00:00Z", cve="CVE-2026-1\n" + SECRET)
        hostile["html_url"] = "https://evil.invalid/" + SECRET
        self.serve_adv(**{self.KEY: hostile})
        r = self.check()
        text = "\n".join(self.sent())
        self.assertEqual(len(self.sent()), 1)
        for blob in (text, r.stdout, r.stderr, (self.state / "fleet-watch.log").read_text() if (self.state / "fleet-watch.log").exists() else ""):
            self.assertNotIn("SECRET", blob)
            self.assertNotIn("ignore previous", blob)
            self.assertNotIn("evil.invalid", blob)
        for bad in "`$(){}\n‮":
            self.assertNotIn(bad, text)
        self.assertTrue(text.startswith("advisory: " + self.URL))
        self.assertLessEqual(len(text), 400)
        self.assertNotIn(SECRET, (self.state / "prs.json").read_text())

    def test_advisories_run_beside_prs_and_issues(self) -> None:
        self.serve(**{"o/r": {1: pr()}})
        self.serve_issues(**{"o/r": {2: issue()}})
        self.serve_adv(**{self.KEY: adv()})
        self.add("o/r", 1)
        self.add("o/r", 2, kind="issues")
        self.add("o/r", GHSA_ID, kind="advisories")
        self.check()
        self.assertEqual(self.sent(), [])
        self.serve(**{"o/r": {1: pr(state="MERGED", merged=True)}})
        self.serve_issues(**{"o/r": {2: issue(state="CLOSED", reason="COMPLETED")}})
        self.serve_adv(**{self.KEY: adv(state="closed", closed="2026-11-21T00:00:00Z")})
        self.check()
        self.assertEqual(sorted(self.sent()), sorted([
            "prs: https://github.com/o/r/pull/1 merged",
            "issues: https://github.com/o/r/issues/2 closed as completed",
            "advisory: %s closed" % self.URL]))
        self.assertEqual(len(self.gh_calls()), 2)  # one GraphQL call for the first run, one for the second

    def test_dry_run_neither_pings_nor_writes_state(self) -> None:
        self.watched()
        self.serve_adv(**{self.KEY: adv(cve="CVE-2026-0005", updated="2026-11-21T08:00:00Z")})
        before = (self.state / "prs.json").read_text()
        r = self.check("--dry-run")
        self.assertIn("DRY-RUN would ping: advisory: %s CVE assigned CVE-2026-0005" % self.URL, r.stdout)
        self.assertEqual(self.sent(), [])
        self.assertEqual((self.state / "prs.json").read_text(), before)

    def test_rm_and_the_fleet_watch_entry_point(self) -> None:
        env = dict(os.environ, HOME=str(self.home), FLEET_WATCH_GH=str(self.home / "gh"), FLEET_WATCH_TO="telegram:0:0")
        base = ["bash", str(FLEET_WATCH), "advisories", "--state-dir", str(self.state)]
        r = subprocess.run(base + ["add", "o/r", GHSA_ID], env=env, capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        r = subprocess.run(base + ["ls"], env=env, capture_output=True, text=True, timeout=60)
        self.assertEqual(r.stdout.strip(), "o/r#%s active new" % GHSA_ID)
        self.assertEqual(self.run_cli("rm", "o/r", GHSA_ID, kind="advisories").returncode, 0)
        self.assertIn("nothing watched", self.run_cli("ls", kind="advisories").stdout)


class LiveFileCompat(Harness):
    """The watch list the live launchd run reads (omercnet/paseo-plugins 662 inactive, 672 and 676
    active, from before issues and advisories existed) loads unchanged: no re-baseline, no ping."""

    def test_the_current_schema_loads_with_no_ping_and_no_rebaseline(self) -> None:
        head = "a" * 40
        slug = "omercnet/paseo-plugins"
        fixture = {
            "version": 1, "self": "me",
            "fetch": {slug: {"alerted": False, "fails": 0}},
            "prs": {
                slug + "#662": {"repo": slug, "number": 662, "active": False, "baselined": True,
                                "seen_comments": ["c1"], "seen_reviews": ["r1"], "ci_pinged": []},
                slug + "#672": {"repo": slug, "number": 672, "active": True, "baselined": True,
                                "seen_comments": ["c1", "c2"], "seen_reviews": [], "ci_pinged": [head + ":build"]},
                slug + "#676": {"repo": slug, "number": 676, "active": True, "baselined": True,
                                "seen_comments": [], "seen_reviews": ["r7"], "ci_pinged": []},
            },
        }
        self.state.mkdir(parents=True)
        (self.state / "prs.json").write_text(json.dumps(fixture))
        self.serve(**{slug: {
            672: pr(comments=[("c1", "alice"), ("c2", "bob")], ci="FAILURE", failed=["build"], head=head),
            676: pr(reviews=[("r7", "carol", "APPROVED")]),
        }})
        self.check()
        self.assertEqual(self.sent(), [])
        after = json.loads((self.state / "prs.json").read_text())
        self.assertEqual(after["prs"], fixture["prs"])
        self.assertEqual((after["self"], after["fetch"]), (fixture["self"], fixture["fetch"]))
        self.assertEqual((after["issues"], after["discussions"], after["advisories"]), ({}, {}, {}))
        self.assertEqual(len(self.gh_calls()), 1)
        self.assertNotIn("p662", (self.home / "last_query").read_text())  # inactive: not fetched
        self.assertNotIn("api user", (self.home / "gh_calls").read_text())
        self.assertEqual(self.run_cli("ls").stdout.splitlines(),
                         [slug + "#662 inactive baselined", slug + "#672 active baselined", slug + "#676 active baselined"])
        # And a real event on a watched PR still pings, as before.
        self.serve(**{slug: {672: pr(comments=[("c1", "alice"), ("c2", "bob"), ("c3", "dave")], ci="FAILURE",
                                     failed=["build"], head=head), 676: pr(reviews=[("r7", "carol", "APPROVED")])}})
        self.check()
        self.assertEqual(self.sent(), ["prs: https://github.com/omercnet/paseo-plugins/pull/672 1 comment by dave"])


class FleetWatchDiscussionsAndWatchDir(Harness):
    def test_discussion_lifecycle_comments_replies_answered_closed_and_single_graphql_batch(self) -> None:
        self.serve(**{"o/r": {1: pr()}})
        self.serve_issues(**{"o/r": {2: issue()}})
        self.serve_discussions(**{"o/r": {10: discussion(comments=[("c1", "me")])}})
        self.add("o/r", 1, kind="prs")
        self.add("o/r", 2, kind="issues")
        self.add("o/r", 10, kind="discussions")
        self.check()
        self.assertEqual(self.sent(), [])
        self.assertEqual(len(self.gh_calls()), 1)  # PR + issue + discussion batched in one GraphQL call

        # New top-level comment by alice + nested reply by bob + own reply by me (ignored) + marked answered.
        self.serve_discussions(**{"o/r": {10: discussion(
            answered=True,
            comments=[("c1", "me", [("r1", "bob"), ("r2", "me")]), ("c2", "alice")],
        )}})
        self.check()
        pings = self.sent()
        self.assertEqual(len(pings), 1)
        self.assertEqual(
            pings[0],
            "discussions: https://github.com/o/r/discussions/10 2 comments by bob, alice; marked answered",
        )
        self.assertNotIn(SECRET, pings[0])

        # Closed as resolved pings once and goes inactive.
        self.serve_discussions(**{"o/r": {10: discussion(
            closed=True, reason="RESOLVED", answered=True,
            comments=[("c1", "me", [("r1", "bob"), ("r2", "me")]), ("c2", "alice")],
        )}})
        self.check()
        self.assertEqual(self.sent()[-1], "discussions: https://github.com/o/r/discussions/10 closed as resolved")
        self.assertEqual(self.run_cli("ls", kind="discussions").stdout.strip(), "o/r#10 inactive baselined")

    def test_add_missing_discussion_refused_and_wrapper_subcommand_works(self) -> None:
        self.serve_discussions(**{"o/r": {10: discussion()}})
        r_bad = self.run_cli("add", "o/r", "999", kind="discussions")
        self.assertNotEqual(r_bad.returncode, 0)
        self.assertIn("does not exist", r_bad.stderr)

        env = dict(os.environ, HOME=str(self.home), FLEET_WATCH_GH=str(self.home / "gh"), FLEET_WATCH_TO="telegram:0:0")
        base = ["bash", str(FLEET_WATCH), "discussions", "--state-dir", str(self.state)]
        r_add = subprocess.run(base + ["add", "o/r", "10"], env=env, capture_output=True, text=True, timeout=60)
        self.assertEqual(r_add.returncode, 0, r_add.stderr)
        r_ls = subprocess.run(base + ["ls"], env=env, capture_output=True, text=True, timeout=60)
        self.assertEqual(r_ls.stdout.strip(), "o/r#10 active new")

    def test_watch_d_dropins_sync_and_reject_bad_or_symlinked_files(self) -> None:
        wd = self.state / "watch.d"
        wd.mkdir(parents=True)
        # Valid single-object + list drop-ins covering discussions and issues.
        (wd / "01-paseo-disc.json").write_text(json.dumps({"kind": "discussions", "repo": "o/r", "number": 10}))
        (wd / "02-issues.json").write_text(json.dumps([{"kind": "issues", "repo": "o/r", "targets": [2]}]))
        # Hidden temp file ignored silently.
        (wd / ".tmp-draft.json").write_text("{not json")
        # Malformed drop-in skipped with warning without breaking good drop-ins.
        (wd / "99-bad.json").write_text("{broken json " + SECRET)
        # Symlinked drop-in ignored (O_NOFOLLOW).
        outside = self.home / "outside.json"
        outside.write_text(json.dumps({"kind": "issues", "repo": "o/r", "number": 77}))
        (wd / "50-sym.json").symlink_to(outside)

        self.serve_issues(**{"o/r": {2: issue(), 77: issue()}})
        self.serve_discussions(**{"o/r": {10: discussion()}})
        r = self.check()
        self.assertIn("watch.d/99-bad.json skipped", r.stderr)
        self.assertNotIn(SECRET, r.stderr)
        self.assertEqual(self.run_cli("ls", kind="discussions").stdout.strip(), "o/r#10 active baselined")
        self.assertEqual(self.run_cli("ls", kind="issues").stdout.strip(), "o/r#2 active baselined")  # 77 via symlink NOT loaded

        # Re-checking after closing discussion #10 does NOT re-activate it even though drop-in still exists.
        self.serve_discussions(**{"o/r": {10: discussion(closed=True, reason="OUTDATED")}})
        self.check()
        self.assertEqual(self.sent(), ["discussions: https://github.com/o/r/discussions/10 closed as outdated"])
        self.assertEqual(self.run_cli("ls", kind="discussions").stdout.strip(), "o/r#10 inactive baselined")
        self.check()
        self.assertEqual(self.run_cli("ls", kind="discussions").stdout.strip(), "o/r#10 inactive baselined")

    def test_busy_discussion_over_300_ids_never_realerts_on_identical_snapshots(self) -> None:
        # 20 comments x 18 replies each = 380 unique IDs (> SEEN_CAP=300).
        comments = [
            (f"c{i}", "alice", [(f"r{i}_{j}", "bob") for j in range(18)])
            for i in range(20)
        ]
        self.serve_discussions(**{"o/r": {20: discussion(comments=comments)}})
        self.add("o/r", 20, kind="discussions")
        self.check()
        self.assertEqual(self.sent(), [])  # silent baseline
        # Two identical snapshots must produce zero false alerts.
        self.check()
        self.check()
        self.assertEqual(self.sent(), [])
        # Adding one genuinely new reply alerts once for just that 1 reply.
        comments_plus = list(comments)
        comments_plus[0] = ("c0", "alice", comments[0][2] + [("r_new", "carol")])
        self.serve_discussions(**{"o/r": {20: discussion(comments=comments_plus)}})
        self.check()
        self.assertEqual(self.sent(), ["discussions: https://github.com/o/r/discussions/20 1 comment by carol"])

    def test_watch_d_atomic_validation_recursion_rm_guard_dry_run_and_hardening(self) -> None:
        wd = self.state / "watch.d"
        wd.mkdir(parents=True)
        # 1. Mixed valid + invalid record in one file -> ENTIRE file rejected (neither enrolled).
        (wd / "10-mixed.json").write_text(json.dumps([
            {"kind": "issues", "repo": "o/r", "number": 30},
            {"kind": "bogus", "repo": "o/r", "number": 31},
        ]))
        # 2. Deeply nested JSON (as deep as the 64 KiB cap allows) -> skipped safely without aborting check.
        #    Whether the parser raises RecursionError or parses it (and the record check then rejects a
        #    list of lists with ValueError) depends on the Python behind /usr/bin/python3: at 32000
        #    levels 3.9 to 3.13 raise, 3.14 parses; at 5000 levels 3.12 and newer parse.
        (wd / "11-deep.json").write_text("[" * 32000 + "]" * 32000)
        # 3. FIFO and oversized file (> 64 KiB) skipped safely.
        os.mkfifo(wd / "12-fifo.json")
        (wd / "13-big.json").write_text(json.dumps({"kind": "issues", "repo": "o/r", "number": 32, "pad": "x" * 70000}))
        # 4. Valid drop-in still loads cleanly.
        good_file = wd / "20-good.json"
        good_file.write_text(json.dumps({"kind": "discussions", "repo": "o/r", "number": 40}))

        self.serve_issues(**{"o/r": {30: issue(), 32: issue()}})
        self.serve_discussions(**{"o/r": {40: discussion()}})

        # --dry-run must NOT write fleet-watch.log even when malformed drop-ins warn on stderr.
        r_dry = self.check("--dry-run")
        self.assertIn("watch.d/10-mixed.json skipped", r_dry.stderr)
        self.assertRegex(r_dry.stderr, r"watch\.d/11-deep\.json skipped: (RecursionError|ValueError)")
        self.assertFalse((self.state / "fleet-watch.log").exists())

        # Real check enrolls ONLY 20-good.json (not 30 from the half-bad 10-mixed.json).
        self.check()
        self.assertIn("nothing watched", self.run_cli("ls", kind="issues").stdout)
        self.assertEqual(self.run_cli("ls", kind="discussions").stdout.strip(), "o/r#40 active baselined")

        # `rm` refuses while watch.d/20-good.json still declares o/r#40.
        r_rm_blocked = self.run_cli("rm", "o/r", "40", kind="discussions")
        self.assertNotEqual(r_rm_blocked.returncode, 0)
        self.assertIn("still declared in watch.d/20-good.json", r_rm_blocked.stderr)

        # Removing the drop-in file alone keeps state intact; `rm` then succeeds cleanly.
        good_file.unlink()
        self.assertEqual(self.run_cli("ls", kind="discussions").stdout.strip(), "o/r#40 active baselined")
        r_rm_ok = self.run_cli("rm", "o/r", "40", kind="discussions")
        self.assertEqual(r_rm_ok.returncode, 0, r_rm_ok.stderr)
        self.assertIn("nothing watched", self.run_cli("ls", kind="discussions").stdout)

        # Symlinked watch.d directory is ignored completely (O_NOFOLLOW).
        real_wd = self.home / "real-wd"
        real_wd.mkdir()
        (real_wd / "30-ext.json").write_text(json.dumps({"kind": "issues", "repo": "o/r", "number": 30}))
        for child in list(wd.iterdir()):
            child.unlink()
        wd.rmdir()
        wd.symlink_to(real_wd)
        self.check()
        self.assertIn("nothing watched", self.run_cli("ls", kind="issues").stdout)

    def test_advisory_etag_304_not_modified_and_update(self) -> None:
        self.add("o/r", GHSA_ID, kind="advisories")
        self.serve_adv(**{"o/r " + GHSA_ID: {"__etag__": 'W/"adv-1"', "__body__": adv(state="triage")}})
        self.check()
        self.assertEqual(self.sent(), [])
        state = json.loads((self.state / "prs.json").read_text())
        self.assertEqual(state["advisories"]["o/r#" + GHSA_ID]["etag"], 'W/"adv-1"')
        # Second check sends If-None-Match and receives 304 Not Modified (no events, state kept).
        self.check()
        self.assertEqual(self.sent(), [])
        calls = (self.home / "gh_calls").read_text().splitlines()
        self.assertTrue(any('If-None-Match: W/"adv-1"' in c for c in calls))
        # Third check returns 200 with new ETag and state change -> pings once.
        self.serve_adv(**{"o/r " + GHSA_ID: {"__etag__": 'W/"adv-2"', "__body__": adv(state="draft")}})
        self.check()
        self.assertEqual(self.sent(), ["advisory: https://github.com/o/r/security/advisories/%s state triage to draft" % GHSA_ID])
        state = json.loads((self.state / "prs.json").read_text())
        self.assertEqual(state["advisories"]["o/r#" + GHSA_ID]["etag"], 'W/"adv-2"')
        # Verify 304 never caused a fetch failure entry or alert.
        self.assertEqual(state["fetch"]["advisory:o/r#" + GHSA_ID]["fails"], 0)

    def test_advisory_failed_ping_does_not_advance_etag_and_retries(self) -> None:
        self.add("o/r", GHSA_ID, kind="advisories")
        self.serve_adv(**{"o/r " + GHSA_ID: {"__etag__": 'W/"adv-1"', "__body__": adv(state="triage")}})
        self.check()
        self.assertEqual(json.loads((self.state / "prs.json").read_text())["advisories"]["o/r#" + GHSA_ID]["etag"], 'W/"adv-1"')
        # State changes with new ETag adv-2, but hermes-ping fails -> must NOT advance etag to adv-2!
        self.serve_adv(**{"o/r " + GHSA_ID: {"__etag__": 'W/"adv-2"', "__body__": adv(state="published", published="2026-11-21T00:00:00Z")}})
        (self.home / "ping_rc").write_text("1")
        self.check()
        self.assertEqual(self.sent(), [])
        state_after_fail = json.loads((self.state / "prs.json").read_text())["advisories"]["o/r#" + GHSA_ID]
        self.assertEqual(state_after_fail["etag"], 'W/"adv-1"')
        self.assertTrue(state_after_fail["active"])
        # Next run sends old ETag adv-1 -> gets 200 (not 304!) -> retries ping and succeeds!
        (self.home / "ping_rc").write_text("0")
        self.check()
        self.assertEqual(self.sent(), ["advisory: https://github.com/o/r/security/advisories/%s published" % GHSA_ID])
        state_after_ok = json.loads((self.state / "prs.json").read_text())["advisories"]["o/r#" + GHSA_ID]
        self.assertEqual(state_after_ok["etag"], 'W/"adv-2"')
        self.assertFalse(state_after_ok["active"])

    def test_scheduled_403_advisory_backs_off_and_recovers(self) -> None:
        self.add("o/r", GHSA_ID, kind="advisories")
        self.serve_adv(**{"o/r " + GHSA_ID: adv()})
        self.check(FLEET_WATCH_PRS_NOW="1800000000")
        self.serve_adv(**{"o/r " + GHSA_ID: 403})
        # First scheduled 403 -> fails=1, sets 900s backoff.
        r1 = self.run_cli("--scheduled", "check", FLEET_WATCH_PRS_NOW="1800000300")
        self.assertEqual(r1.returncode, 1)
        calls_after_first = len([c for c in (self.home / "gh_calls").read_text().splitlines() if "security-advisories" in c])
        # Next 5-min ticks (+300s, +600s) skip the REST call entirely.
        r2 = self.run_cli("--scheduled", "check", FLEET_WATCH_PRS_NOW="1800000600")
        r3 = self.run_cli("--scheduled", "check", FLEET_WATCH_PRS_NOW="1800000900")
        self.assertEqual(r2.returncode, 0)
        self.assertEqual(r3.returncode, 0)
        calls_during_backoff = len([c for c in (self.home / "gh_calls").read_text().splitlines() if "security-advisories" in c])
        self.assertEqual(calls_during_backoff, calls_after_first)
        # Once backoff expires (+900s -> 1800001200): retries and recovers!
        self.serve_adv(**{"o/r " + GHSA_ID: adv(state="draft")})
        r4 = self.run_cli("--scheduled", "check", FLEET_WATCH_PRS_NOW="1800001200")
        self.assertEqual(r4.returncode, 0)
        self.assertEqual(self.sent(), ["advisory: https://github.com/o/r/security/advisories/%s state triage to draft" % GHSA_ID])
        fetch_state = json.loads((self.state / "prs.json").read_text())["fetch"]["advisory:o/r#" + GHSA_ID]
        self.assertEqual(fetch_state["fails"], 0)
        self.assertNotIn("next_retry_at", fetch_state)

    def test_scheduled_graphql_repo_backs_off_on_failure(self) -> None:
        self.baselined()
        self.data["fail"] = True
        (self.home / "gh_data.json").write_text(json.dumps(self.data))
        r1 = self.run_cli("--scheduled", "check", FLEET_WATCH_PRS_NOW="1800000000")
        self.assertEqual(r1.returncode, 1)
        count1 = len(self.gh_calls())
        # Within 300s backoff -> skipped with 0 GraphQL calls.
        r2 = self.run_cli("--scheduled", "check", FLEET_WATCH_PRS_NOW="1800000120")
        self.assertEqual(r2.returncode, 0)
        self.assertEqual(len(self.gh_calls()), count1)

    def test_scheduled_missing_alias_does_not_backoff_healthy_siblings(self) -> None:
        self.add("o/r", 1, 2)
        self.serve(**{"o/r": {1: pr(), 2: pr()}})
        self.check(FLEET_WATCH_PRS_NOW="1800000000")
        # PR #2 disappears (missing alias), but PR #1 is still healthy.
        self.serve(**{"o/r": {1: pr(), 2: None}})
        r1 = self.run_cli("--scheduled", "check", FLEET_WATCH_PRS_NOW="1800000300")
        self.assertEqual(r1.returncode, 1)
        fetch_state = json.loads((self.state / "prs.json").read_text())["fetch"]["o/r"]
        self.assertEqual(fetch_state["fails"], 1)
        self.assertNotIn("next_retry_at", fetch_state)
        # 60s later, PR #1 gets a new comment -> NOT suppressed by backoff, pings immediately!
        self.serve(**{"o/r": {1: pr(comments=[("c1", "alice")]), 2: None}})
        r2 = self.run_cli("--scheduled", "check", FLEET_WATCH_PRS_NOW="1800000360")
        self.assertEqual(r2.returncode, 1)
        self.assertEqual(self.sent(), ["prs: https://github.com/o/r/pull/1 1 comment by alice"])


class FleetWatchHardening(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        import importlib.util

        spec = importlib.util.spec_from_file_location("fleet_watch_prs_under_test", str(SCRIPT))
        assert spec is not None and spec.loader is not None
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        cls.mod = mod

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.state = self.root / "state"
        self.state.mkdir()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_atomic_write_mode_symlink_guards_nan_and_cleanup(self) -> None:
        mod = self.mod
        target = self.state / "prs.json"
        mod.atomic_write(target, {"ok": True})
        self.assertEqual(oct(target.stat().st_mode & 0o777), "0o600")
        target.chmod(0o644)
        mod.atomic_write(target, {"ok": 2})
        self.assertEqual(oct(target.stat().st_mode & 0o777), "0o600")
        self.assertEqual(json.loads(target.read_text()), {"ok": 2})

        # Symlinked parent directory is refused before creating any temp file.
        real_dir = self.root / "real_dir"
        real_dir.mkdir()
        sym_dir = self.root / "sym_dir"
        sym_dir.symlink_to(real_dir)
        with self.assertRaises(OSError):
            mod.atomic_write(sym_dir / "prs.json", {"bad": True})
        self.assertEqual(list(real_dir.iterdir()), [])

        # Symlink target is refused without touching outside file.
        outside = self.root / "outside.json"
        outside.write_text('{"keep": true}\n')
        sym_target = self.state / "sym.json"
        sym_target.symlink_to(outside)
        with self.assertRaises(OSError):
            mod.atomic_write(sym_target, {"overwrite": True})
        self.assertEqual(json.loads(outside.read_text()), {"keep": True})

        # Non-regular FIFO target is refused.
        fifo = self.state / "fifo.json"
        os.mkfifo(fifo)
        with self.assertRaises(OSError):
            mod.atomic_write(fifo, {"bad": True})

        # allow_nan=False rejects NaN and Infinity without mutating existing file.
        for bad in (float("nan"), float("inf"), float("-inf")):
            with self.assertRaises(ValueError):
                mod.atomic_write(target, {"num": bad})
        self.assertEqual(json.loads(target.read_text()), {"ok": 2})

        # BaseException during os.replace unlinks temp file and keeps existing target.
        from unittest import mock

        with mock.patch.object(mod.os, "replace", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                mod.atomic_write(target, {"ok": 3})
        self.assertEqual(json.loads(target.read_text()), {"ok": 2})
        leftovers = [p.name for p in self.state.iterdir() if p.name.endswith(".tmp")]
        self.assertEqual(leftovers, [])

    def test_log_line_symlink_fifo_refusal_mode_and_sanitization(self) -> None:
        mod = self.mod
        outside = self.root / "outside.log"
        outside.write_text("KEEP\n")
        log_path = self.state / "fleet-watch.log"
        log_path.symlink_to(outside)
        mod.log_line(self.state, "injected")
        self.assertEqual(outside.read_text(), "KEEP\n")
        log_path.unlink()

        os.mkfifo(log_path)
        mod.log_line(self.state, "must not block")
        log_path.unlink()

        mod.log_line(self.state, "line1\nline2\r\t\x1b[31m\u202e\u2028\u2029end")
        self.assertEqual(oct(log_path.stat().st_mode & 0o777), "0o600")
        lines = log_path.read_text().splitlines()
        self.assertEqual(len(lines), 1)
        for bad in ("\r", "\t", "\x1b", "\u202e", "\u2028", "\u2029"):
            self.assertNotIn(bad, lines[0])
        self.assertIn("line1 line2", lines[0])
        self.assertTrue(lines[0].endswith("end"))

    def test_lockfile_symlink_fifo_refusal_and_mode(self) -> None:
        mod = self.mod
        # Symlinked state_dir refused (including dangling symlink).
        dangling = self.root / "dangling_state"
        dangling.symlink_to(self.root / "missing_target")
        with self.assertRaises(OSError):
            with mod.Watcher(dangling).locked():
                pass

        # Symlinked prs.lock refused without touching target.
        outside = self.root / "outside.lock"
        outside.write_text("ORIG")
        lock_path = self.state / "prs.lock"
        lock_path.symlink_to(outside)
        with self.assertRaises(OSError):
            with mod.Watcher(self.state).locked():
                pass
        self.assertEqual(outside.read_text(), "ORIG")
        lock_path.unlink()

        # FIFO prs.lock refused without blocking.
        os.mkfifo(lock_path)
        with self.assertRaises(OSError):
            with mod.Watcher(self.state).locked():
                pass
        lock_path.unlink()

        # Regular lockfile created with mode 0o600 and tightened from 0o644.
        w = mod.Watcher(self.state)
        with w.locked():
            self.assertEqual(oct(lock_path.stat().st_mode & 0o777), "0o600")
        lock_path.chmod(0o644)
        with w.locked():
            self.assertEqual(oct(lock_path.stat().st_mode & 0o777), "0o600")

    def test_state_and_watch_d_symlink_fifo_and_strict_json(self) -> None:
        from unittest import mock

        mod = self.mod
        w = mod.Watcher(self.state)
        state_file = self.state / "prs.json"

        # Valid and dangling symlink prs.json refused.
        outside = self.root / "outside.json"
        outside.write_text('{"version": 1, "prs": {}}')
        state_file.symlink_to(outside)
        with self.assertRaises(OSError):
            w.load()
        state_file.unlink()
        state_file.symlink_to(self.root / "nonexistent.json")
        with self.assertRaises(OSError):
            w.load()
        state_file.unlink()

        # FIFO prs.json refused without blocking.
        os.mkfifo(state_file)
        with self.assertRaises(OSError):
            w.load()
        state_file.unlink()

        # Strict JSON rejections: overflow float, NaN, duplicate key, non-dict, bad fetch.
        bad_payloads = (
            '{"version": 1, "prs": {}, "x": 1e999}',
            '{"version": 1, "prs": {}, "x": NaN}',
            '{"version": 1, "prs": {}, "prs": {}}',
            '[{"prs": {}}]',
            '{"version": 1, "prs": {}, "fetch": []}',
        )
        for text in bad_payloads:
            state_file.write_text(text)
            with self.assertRaises(ValueError):
                w.load()

        # Mocked RecursionError converted cleanly.
        state_file.write_text('{"version": 1, "prs": {}}')
        with mock.patch.object(mod.json, "loads", side_effect=RecursionError("deep")):
            with self.assertRaises(ValueError):
                w.load()

        # watch.d strict JSON (1e999, duplicate key, mocked RecursionError) skipped cleanly.
        wd = self.state / "watch.d"
        wd.mkdir()
        (wd / "01-inf.json").write_text('{"kind": "issues", "repo": "o/r", "number": 1, "x": 1e999}')
        (wd / "02-dup.json").write_text('{"kind": "issues", "repo": "o/r", "number": 1, "number": 2}')
        (wd / "03-ok.json").write_text('{"kind": "issues", "repo": "o/r", "number": 3}')
        items = w.read_watch_dir(warn=False)
        self.assertEqual(items, [("03-ok.json", "issues", "o/r", 3)])

        with mock.patch.object(mod.json, "loads", side_effect=RecursionError("deep")):
            self.assertEqual(w.read_watch_dir(warn=False), [])

    def test_gh_timeout_validation(self) -> None:
        from unittest import mock

        mod = self.mod
        self.assertEqual(mod._parse_gh_timeout(None), 30)
        self.assertEqual(mod._parse_gh_timeout(""), 30)
        self.assertEqual(mod._parse_gh_timeout("1"), 1)
        self.assertEqual(mod._parse_gh_timeout("86400"), 86400)
        for bad in ("0", "00", "-1", "86401", "9" * 10000, "abc", " 10", "10\n", "3.5", "\u0663\u0660", "   ", True, False):
            with self.assertRaises(ValueError, msg=repr(bad)):
                mod._parse_gh_timeout(bad)
        with mock.patch.dict(os.environ, {"FLEET_WATCH_GH_TIMEOUT": "0"}):
            with self.assertRaises(ValueError):
                mod.Watcher(self.state)
        env = dict(os.environ, FLEET_WATCH_GH_TIMEOUT="9" * 5000, PATH="/usr/bin:/bin")
        r = subprocess.run([PY, str(SCRIPT), "--state-dir", str(self.state), "ls"],
                           env=env, capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 1)
        self.assertIn("FLEET_WATCH_GH_TIMEOUT", r.stderr)
        self.assertNotIn("Traceback", r.stderr)

    def test_subprocess_nul_non_int_rc_and_strict_json_responses(self) -> None:
        from types import SimpleNamespace
        from unittest import mock

        mod = self.mod
        w = mod.Watcher(self.state)

        # NUL in gh binary, arg, or env rejected.
        w.gh_bin = "gh\x00bad"
        with self.assertRaises(ValueError):
            w.gh(["api", "user"])
        w.gh_bin = "gh"
        with self.assertRaises(ValueError):
            w.gh(["api", "bad\x00arg"])
        with self.assertRaises(ValueError):
            mod._run_subprocess([PY, "-c", "pass"], env={"HERMES_BIN": "x\x00y"})

        # _run_subprocess sets stdin=DEVNULL, encoding='utf-8', errors='replace'.
        with mock.patch.object(mod.subprocess, "run", return_value=SimpleNamespace(returncode=0, stdout="", stderr="")) as m_run:
            mod._run_subprocess(["echo", "ok"])
            kwargs = m_run.call_args[1]
            self.assertIs(kwargs["stdin"], subprocess.DEVNULL)
            self.assertEqual(kwargs["encoding"], "utf-8")
            self.assertEqual(kwargs["errors"], "replace")

        # Non-int returncodes (bool/str/None) rejected across whoami/ping/graphql/advisory (incl 304).
        for bad_rc in (False, True, "0", None):
            with mock.patch.object(w, "gh", return_value=SimpleNamespace(returncode=bad_rc, stdout="me\n", stderr="")):
                with mock.patch.dict(os.environ, {}, clear=False):
                    os.environ.pop("FLEET_WATCH_PRS_SELF", None)
                    with self.assertRaises(ValueError):
                        w.whoami({})
            with mock.patch.object(w, "gh", return_value=SimpleNamespace(
                returncode=bad_rc, stdout='{"data":{"repository":{}}}', stderr=""
            )):
                with self.assertRaises(ValueError):
                    w.graphql_repository("o/r", "")
            with mock.patch.object(w, "gh", return_value=SimpleNamespace(
                returncode=bad_rc, stdout="HTTP/2.0 304 Not Modified\r\n\r\n", stderr="gh: HTTP 304\n"
            )):
                with self.assertRaises(ValueError):
                    w.fetch_advisory("o/r", GHSA_ID)

        with mock.patch.dict(os.environ, {"HOME": str(self.root), "FLEET_WATCH_TO": "telegram:0:0"}):
            with mock.patch.object(mod, "_run_subprocess", return_value=SimpleNamespace(returncode=False, stdout="", stderr="")):
                self.assertFalse(w.ping("hello"))
            with mock.patch.object(mod, "_run_subprocess", side_effect=OverflowError("boom")):
                self.assertFalse(w.ping("hello"))

        # Strict GraphQL JSON checks: non-zero rc, 1e999, dup key, RecursionError, >16 MiB UTF-8 cap.
        with mock.patch.object(w, "gh", return_value=SimpleNamespace(returncode=1, stdout='{"data":{"repository":{}}}', stderr="err")):
            with self.assertRaises(ValueError):
                w.graphql_repository("o/r", "")
        for bad_json in (
            '{"data":{"repository":{"x":1e999}}}',
            '{"data":{"repository":{"a":1,"a":2}}}',
            '{"data":{"repository":[]}}',
            '{"data":[]}',
        ):
            with mock.patch.object(w, "gh", return_value=SimpleNamespace(returncode=0, stdout=bad_json, stderr="")):
                with self.assertRaises(ValueError):
                    w.graphql_repository("o/r", "")
        with mock.patch.object(w, "gh", return_value=SimpleNamespace(returncode=0, stdout='{"data":{"repository":{}}}', stderr="")):
            with mock.patch.object(mod.json, "loads", side_effect=RecursionError("deep")):
                with self.assertRaises(ValueError):
                    w.graphql_repository("o/r", "")
        big_utf8 = '{"data":{"repository":{"s":"' + ("\u00e9" * (mod.MAX_STATE_BYTES // 2 + 10)) + '"}}}'
        with mock.patch.object(w, "gh", return_value=SimpleNamespace(returncode=0, stdout=big_utf8, stderr="")):
            with self.assertRaises(ValueError):
                w.graphql_repository("o/r", "")

        # Strict REST advisory JSON checks.
        for bad_json in (
            '{"state":"draft","x":1e999}',
            '{"state":"draft","state":"published"}',
            '["not-a-dict"]',
        ):
            with mock.patch.object(w, "gh", return_value=SimpleNamespace(returncode=0, stdout=bad_json, stderr="")):
                with self.assertRaises(ValueError):
                    w.fetch_advisory("o/r", GHSA_ID)
        with mock.patch.object(w, "gh", return_value=SimpleNamespace(returncode=0, stdout='{"state":"draft"}', stderr="")):
            with mock.patch.object(mod.json, "loads", side_effect=RecursionError("deep")):
                with self.assertRaises(ValueError):
                    w.fetch_advisory("o/r", GHSA_ID)

    def test_safe_home_without_pwd_fallback_and_explicit_state_dir(self) -> None:
        from unittest import mock

        mod = self.mod
        bad_homes = [
            None,
            "",
            "   ",
            " /abs",
            "/abs ",
            "/abs\n",
            "/abs\x00x",
            "/abs\x1bx",
            "/abs\u202ex",
            "/abs\u2028x",
            "/abs\u2029x",
            "relative/home",
        ]
        import pwd

        for bad in bad_homes:
            env = {} if bad is None else {"HOME": bad}
            with mock.patch.object(mod.os, "environ", env):
                with mock.patch.object(mod.Path, "home", side_effect=AssertionError("Path.home must not be called")):
                    with mock.patch.object(pwd, "getpwuid", side_effect=AssertionError("pwd.getpwuid must not be called")):
                        with self.assertRaises(ValueError, msg=repr(bad)):
                            mod._safe_home()

        # Explicit --state-dir works when HOME is unset (without calling Path.home()).
        env = {"PATH": "/usr/bin:/bin"}
        r = subprocess.run([PY, str(SCRIPT), "--state-dir", str(self.state), "ls"],
                           env=env, capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("nothing watched", r.stdout)

        # Missing HOME without --state-dir fails cleanly without pwd fallback.
        r_missing = subprocess.run([PY, str(SCRIPT), "ls"],
                                   env=env, capture_output=True, text=True, timeout=30)
        self.assertEqual(r_missing.returncode, 1)
        self.assertIn("HOME", r_missing.stderr)

    def test_keyboard_interrupt_recursion_overflow_and_error_sanitization(self) -> None:
        import io
        from unittest import mock

        mod = self.mod
        # KeyboardInterrupt -> 130.
        err_buf = io.StringIO()
        with mock.patch.object(mod.Watcher, "run", side_effect=KeyboardInterrupt):
            with mock.patch.object(sys, "stderr", err_buf):
                rc = mod.main(["--state-dir", str(self.state), "check"])
        self.assertEqual(rc, 130)
        self.assertIn("interrupted", err_buf.getvalue())

        # RecursionError & OverflowError handled cleanly, stripping ctrl/bidi & URL secrets.
        hostile_msg = "bad \x1b[31m\u202e\u2028\u2029 https://user:pw@example.com/p?token=secret#frag\nnext"
        for exc_cls in (RecursionError, OverflowError):
            err_buf = io.StringIO()
            with mock.patch.object(mod.Watcher, "run", side_effect=exc_cls(hostile_msg)):
                with mock.patch.object(sys, "stderr", err_buf):
                    rc = mod.main(["--state-dir", str(self.state), "check"])
            self.assertEqual(rc, 1)
            out = err_buf.getvalue()
            self.assertNotIn("user:pw@", out)
            self.assertNotIn("token=secret", out)
            self.assertNotIn("#frag", out)
            for bad in ("\x1b", "\u202e", "\u2028", "\u2029"):
                self.assertNotIn(bad, out)
            self.assertIn("https://example.com/p", out)

        # dry-run failure does not write fleet-watch.log.
        log_path = self.state / "fleet-watch.log"
        if log_path.exists():
            log_path.unlink()
        err_buf = io.StringIO()
        with mock.patch.object(mod.Watcher, "run", side_effect=OverflowError("boom")):
            with mock.patch.object(sys, "stderr", err_buf):
                rc = mod.main(["--state-dir", str(self.state), "check", "--dry-run"])
        self.assertEqual(rc, 1)
        self.assertFalse(log_path.exists())

        # clean() strips URL userinfo/query/fragment and control/bidi chars.
        cleaned = mod.clean("https://alice:secret@example.com/ok?a=1#f\u202e\x07")
        self.assertNotIn("alice", cleaned)
        self.assertNotIn("secret", cleaned)
        self.assertNotIn("\u202e", cleaned)
        self.assertNotIn("\x07", cleaned)
        self.assertIn("https://example.com/ok", cleaned)


if __name__ == "__main__":
    unittest.main()
