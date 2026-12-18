"""Tests for .github/scripts/track_issue_activity.py and tracker workflow YAML."""

from __future__ import annotations

import importlib.util
from pathlib import Path
import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT = REPO_ROOT / ".github" / "scripts" / "track_issue_activity.py"
TRACK_WF = REPO_ROOT / ".github" / "workflows" / "track-issue-activity.yml"
SYNC_WF = REPO_ROOT / ".github" / "workflows" / "sync-tracked-issues.yml"


def _load_module():
    spec = importlib.util.spec_from_file_location("track_issue_activity", str(SCRIPT))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


tia = _load_module()


def test_build_graphql_query_supports_issues_and_discussions():
    batch = [
        {"repo": "getpaseo/paseo", "number": 100, "slug": "paseo-100"},
        {
            "repo": "getpaseo/paseo",
            "number": 200,
            "slug": "paseo-d200",
            "type": "discussion",
        },
    ]
    q, v = tia.build_graphql_query(batch)
    assert "issueOrPullRequest(number: $n0)" in q
    assert "discussion(number: $n1)" in q
    assert v == {
        "o0": "getpaseo",
        "r0": "paseo",
        "n0": 100,
        "o1": "getpaseo",
        "r1": "paseo",
        "n1": 200,
    }


def test_run_sweep_cold_start_change_detection_and_partial_error_preservation():
    issues = [
        {"repo": "a/b", "number": 1, "slug": "ab-1"},
        {"repo": "a/b", "number": 2, "slug": "ab-2"},
        {"repo": "a/b", "number": 3, "slug": "ab-3"},
        {"repo": "a/b", "number": 4, "slug": "ab-4", "type": "discussion"},
    ]
    prev = {
        "issue:a/b#1": {"state": "open", "comment_count": 2, "updated_at": "t0"},
        "issue:a/b#2": {"state": "open", "comment_count": 5, "updated_at": "t0"},
        "discussion:a/b#4": {"state": "open", "comment_count": 1, "updated_at": "t0"},
    }

    def fake_fetch(batch):
        # #1 closed+comment; #2 transient miss; #3 cold start; #4 unchanged
        return {
            "issue:a/b#1": {
                "state": "closed",
                "comment_count": 3,
                "updated_at": "t1",
                "title": "Fix <bug> & more",
            },
            "issue:a/b#3": {
                "state": "open",
                "comment_count": 0,
                "updated_at": "t1",
                "title": "Brand new",
            },
            "discussion:a/b#4": {
                "state": "open",
                "comment_count": 1,
                "updated_at": "t0",
                "title": "Unchanged disc",
            },
        }

    new_state, chunks, dirty = tia.run_sweep(issues, prev, fetcher=fake_fetch)
    assert dirty is True
    # #2 preserved prior state despite transient miss
    assert new_state["issue:a/b#2"] == prev["issue:a/b#2"]
    assert new_state["issue:a/b#1"]["state"] == "closed"
    assert new_state["issue:a/b#3"]["comment_count"] == 0
    # Only #1 generated a notification (cold start #3 seeded silently)
    assert len(chunks) == 1
    assert "a/b#1" in chunks[0]
    assert "Fix &lt;bug&gt; &amp; more" in chunks[0]
    assert "1 new comment(s)" in chunks[0]
    assert "State changed: open → closed" in chunks[0]
    assert "a/b#3" not in chunks[0]


def test_run_sweep_scales_past_256_issues_in_batches():
    issues = [
        {"repo": "org/repo", "number": i, "slug": f"s-{i}"} for i in range(1, 305)
    ]
    batch_sizes = []

    def fake_fetch(batch):
        batch_sizes.append(len(batch))
        return {
            f"issue:org/repo#{e['number']}": {
                "state": "open",
                "comment_count": 0,
                "updated_at": "t1",
                "title": f"Issue {e['number']}",
            }
            for e in batch
        }

    new_state, chunks, dirty = tia.run_sweep(issues, {}, fetcher=fake_fetch)
    assert len(new_state) == 304
    assert batch_sizes == [50, 50, 50, 50, 50, 50, 4]
    assert chunks == []
    assert dirty is True


def test_workflows_valid_yaml_and_no_matrix_or_old_repo():
    track = yaml.safe_load(TRACK_WF.read_text(encoding="utf-8"))
    assert "matrix" not in str(track["jobs"])
    assert len(track["jobs"]) == 1

    sync_text = SYNC_WF.read_text(encoding="utf-8")
    yaml.safe_load(sync_text)
    assert "djbclark/site-djbclark" not in sync_text
    assert 'branch="auto/track-new-issues"' in sync_text
