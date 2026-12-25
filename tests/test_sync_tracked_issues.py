"""Guards for Sync tracked issues and .github/tracked-issues.json."""

import io
import json
import pathlib
import re
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
WORKFLOW = ROOT / ".github/workflows/sync-tracked-issues.yml"
TRACK_WORKFLOW = ROOT / ".github/workflows/track-issue-activity.yml"
TRACKED = ROOT / ".github/tracked-issues.json"
SCRIPT = ROOT / ".github/scripts/sync_tracked_issues.py"

sys.path.insert(0, str(SCRIPT.parent))
import sync_tracked_issues as sti  # noqa: E402

# The Create pull request step used to run:
#   git commit -m "ci: auto-add ..." --file /tmp/pr-body.txt
# Git 2.55+ (GitHub-hosted runners; also this box's 2.47.3) rejects that
# combination: fatal: options '-m' and '-F' cannot be used together (exit 128).
COMMIT_LINE_RE = re.compile(r"^\s*git commit\b.*$", re.MULTILINE)
HAS_M_RE = re.compile(r"(?:^|\s)-m(?:\s|$)")
HAS_F_RE = re.compile(r"(?:^|\s)(?:-F|--file)(?:\s|$)")


def test_workflow_git_commit_does_not_combine_message_and_file():
    text = WORKFLOW.read_text()
    lines = COMMIT_LINE_RE.findall(text)
    assert lines, "expected a git commit invocation in the workflow"
    for line in lines:
        has_m = HAS_M_RE.search(line) is not None
        has_f = HAS_F_RE.search(line) is not None
        assert not (has_m and has_f), (
            "git 2.55+ rejects -m together with -F/--file; use -F only "
            f"(with subject and body in the file): {line.strip()}"
        )
        assert has_m or has_f, f"git commit has no message source: {line.strip()}"


def test_git_rejects_message_and_file_together():
    """Pin the runner failure so a future git that allows both is noticed."""
    with tempfile.TemporaryDirectory() as tmp:
        repo = pathlib.Path(tmp)
        subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
        (repo / "f").write_text("x\n")
        subprocess.run(["git", "add", "f"], cwd=repo, check=True)
        (repo / "msg").write_text("body\n")
        result = subprocess.run(
            [
                "git",
                "-c",
                "user.name=t",
                "-c",
                "user.email=t@t",
                "commit",
                "-m",
                "subject",
                "--file",
                str(repo / "msg"),
            ],
            cwd=repo,
            capture_output=True,
            text=True,
        )
        assert result.returncode == 128, result.stderr
        assert "cannot be used together" in result.stderr


def test_commit_dash_f_keeps_subject_and_body():
    with tempfile.TemporaryDirectory() as tmp:
        repo = pathlib.Path(tmp)
        subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
        (repo / "f").write_text("x\n")
        subprocess.run(["git", "add", "f"], cwd=repo, check=True)
        (repo / "commit-msg.txt").write_text(
            "ci: auto-add 2 new tracked issue(s)\n\n"
            "## New third-party issues detected\n\n"
            "Auto-added tracking for:\n"
            "- [owner/repo#1](https://example.com) - title\n"
        )
        subprocess.run(
            [
                "git",
                "-c",
                "user.name=t",
                "-c",
                "user.email=t@t",
                "commit",
                "-F",
                str(repo / "commit-msg.txt"),
            ],
            cwd=repo,
            check=True,
        )
        message = subprocess.run(
            ["git", "log", "-1", "--format=%B"],
            cwd=repo,
            check=True,
            capture_output=True,
            text=True,
        ).stdout
        assert message.startswith("ci: auto-add 2 new tracked issue(s)\n")
        assert "owner/repo#1" in message
        assert "title" in message


def test_sync_job_does_not_modify_workflow_files():
    """GITHUB_TOKEN cannot push updates to .github/workflows/*."""
    text = WORKFLOW.read_text()
    assert "git add .github/tracked-issues.json" in text
    assert "git add .github/workflows/" not in text
    assert "track-issue-activity.yml" not in text.split("Create pull request", 1)[-1]
    # The update step must edit the data file, not a workflow.
    assert "sync_tracked_issues.py update" in text
    assert "open('.github/workflows/track-issue-activity.yml', 'w')" not in text


def test_track_workflow_loads_json_matrix():
    text = TRACK_WORKFLOW.read_text()
    assert ".github/tracked-issues.json" in text
    assert "fromJson(needs.load-matrix.outputs.issue)" in text
    assert "- repo: AltanS/collie" not in text


def test_tracked_issues_json_is_valid():
    issues = json.loads(TRACKED.read_text())["issue"]
    assert issues
    slugs = [i["slug"] for i in issues]
    assert len(slugs) == len(set(slugs))
    for item in issues:
        assert item["repo"] and "/" in item["repo"]
        assert str(item["number"]).isdigit()
        assert item["slug"]
        if "type" in item:
            assert item["type"] == "discussion"


def test_compare_and_update_append_only_new_entries(tmp_path):
    tracked = tmp_path / "tracked.json"
    sti.write_tracked(
        tracked,
        [{"repo": "acme/foo", "number": "1", "slug": "acme-foo-1"}],
    )
    discovered = tmp_path / "discovered.txt"
    discovered.write_text(
        "acme/foo|||1|||already|||open|||https://example.com/1\n"
        "acme/bar|||9|||new one|||open|||https://example.com/9\n"
    )
    new_path = tmp_path / "new.json"
    assert sti.main(
        [
            "compare",
            "--tracked",
            str(tracked),
            "--discovered",
            str(discovered),
            "--new",
            str(new_path),
        ]
    ) == 0
    new_issues = json.loads(new_path.read_text())
    assert [i["repo"] + "#" + i["number"] for i in new_issues] == ["acme/bar#9"]
    assert sti.main(["update", "--tracked", str(tracked), "--new", str(new_path)]) == 0
    issues = json.loads(tracked.read_text())["issue"]
    assert [i["slug"] for i in issues] == ["acme-foo-1", "acme-bar-9"]
    # Idempotent if compare/update run again.
    assert sti.main(
        [
            "compare",
            "--tracked",
            str(tracked),
            "--discovered",
            str(discovered),
            "--new",
            str(new_path),
        ]
    ) == 0
    assert json.loads(new_path.read_text()) == []


def test_owned_owners_include_user_and_orgs_from_user_orgs():
    assert "djbclark" in sti.OWNED_OWNERS
    for org in (
        "bcfg2",
        "maynard-daycare",
        "djbcsipb",
        "frdminc",
        "pikans",
        "pkb-rocks",
    ):
        assert org in sti.OWNED_OWNERS
    # Qualifiers use -user for the login and -org for each org, not a repo list.
    qualifiers = sti.search_qualifiers()
    assert "-user:djbclark" in qualifiers
    assert "-org:frdminc" in qualifiers
    assert "-org:pkb-rocks" in qualifiers
    assert "-org:Bcfg2" in qualifiers
    assert "-org:Maynard-Daycare" in qualifiers
    assert "-org:djbcsipb" in qualifiers
    assert "-org:pikans" in qualifiers
    assert all(q.startswith("-user:") or q.startswith("-org:") for q in qualifiers)
    assert not any("/" in q for q in qualifiers)


def test_is_excluded_repo_is_owner_level_and_keeps_explicit_list():
    for nwo in (
        "djbclark/upstream-releases",
        "DJBClark/site-djbclark",
        "frdminc/tendcf",
        "pkb-rocks/plektra",
        "djbcsipb/libkrun-sipb",
        "pikans/something",
        "Bcfg2/core",
        "Maynard-Daycare/handbook",
        "djbclark/stayturgid",
        "djbclark/site-private",
    ):
        assert sti.is_excluded_repo(nwo), nwo
    for nwo in (
        "getpaseo/paseo",
        "omercnet/paseo-plugins",
        "libkrun/libkrun",
        "cachix/secretspec",
        "trailhq/Trail-Code",
    ):
        assert not sti.is_excluded_repo(nwo), nwo


def test_discover_filters_own_owners_and_keeps_third_party(tmp_path):
    raw = tmp_path / "raw.json"
    raw.write_text(
        json.dumps(
            [
                {"repository": {"nameWithOwner": "djbclark/upstream-releases"}, "number": 111, "title": "own user", "state": "open", "url": "https://example.com/111"},
                {"repository": {"nameWithOwner": "frdminc/tendcf"}, "number": 99, "title": "own org", "state": "open", "url": "https://example.com/99"},
                {"repository": {"nameWithOwner": "djbclark/site-private"}, "number": 1, "title": "explicit", "state": "open", "url": "https://example.com/1"},
                {"repository": {"nameWithOwner": "getpaseo/paseo"}, "number": 10543, "title": "third party", "state": "open", "url": "https://github.com/getpaseo/paseo/issues/10543"},
                {"repository": {"nameWithOwner": "omercnet/paseo-plugins"}, "number": 673, "title": "also third", "state": "open", "url": "https://github.com/omercnet/paseo-plugins/issues/673"},
            ]
        )
    )
    discovered = tmp_path / "discovered.txt"
    discovered_json = tmp_path / "discovered.json"
    assert (
        sti.main(
            [
                "discover",
                "--raw",
                str(raw),
                "--discovered",
                str(discovered),
                "--discovered-json",
                str(discovered_json),
            ]
        )
        == 0
    )
    kept = json.loads(discovered_json.read_text())
    assert [sti.raw_item_repo(i) + "#" + str(i["number"]) for i in kept] == [
        "getpaseo/paseo#10543",
        "omercnet/paseo-plugins#673",
    ]
    text = discovered.read_text()
    assert "getpaseo/paseo|||10543|||" in text
    assert "djbclark/" not in text
    assert "frdminc/" not in text


def test_workflow_uses_owner_qualifiers_and_discover_script():
    text = WORKFLOW.read_text()
    assert "sync_tracked_issues.py search" in text
    assert "sync_tracked_issues.py discover" in text
    assert "OWNED = ['djbclark/stayturgid'" not in text
    assert "djbclark/stayturgid" in sti.EXCLUDED_REPOS
    assert "djbclark/site-djbclark" in sti.EXCLUDED_REPOS
    assert "djbclark/site-private" in sti.EXCLUDED_REPOS


def test_workflow_paginates_search_instead_of_capping_at_100():
    text = WORKFLOW.read_text()
    assert "sync_tracked_issues.py search" in text
    assert "--limit 100" not in text
    assert "gh search issues" not in text
    assert "1,000-result" in text or "1000-result" in text


def _rest_item(nwo, number, title="t"):
    return {
        "repository_url": f"https://api.github.com/repos/{nwo}",
        "html_url": f"https://github.com/{nwo}/issues/{number}",
        "number": number,
        "title": title,
        "state": "open",
    }


def test_search_query_is_issue_author_and_owner_qualifiers():
    query = sti.search_query()
    assert query.startswith("is:issue author:djbclark ")
    for qualifier in sti.search_qualifiers():
        assert qualifier in query.split()


def test_normalize_search_item_accepts_rest_and_gh_search_shapes():
    rest = sti.normalize_search_item(_rest_item("getpaseo/paseo", 10543, "third"))
    assert rest == {
        "repository": {"nameWithOwner": "getpaseo/paseo"},
        "number": 10543,
        "title": "third",
        "state": "open",
        "url": "https://github.com/getpaseo/paseo/issues/10543",
    }
    already = sti.normalize_search_item(
        {
            "repository": {"nameWithOwner": "omercnet/paseo-plugins"},
            "number": 673,
            "title": "also",
            "state": "open",
            "url": "https://github.com/omercnet/paseo-plugins/issues/673",
        }
    )
    assert already["repository"]["nameWithOwner"] == "omercnet/paseo-plugins"
    assert already["number"] == 673


def test_search_all_issue_pages_concatenates_every_page():
    pages = {
        1: {"total_count": 5, "incomplete_results": False, "items": [_rest_item("acme/one", n) for n in (1, 2)]},
        2: {"total_count": 5, "incomplete_results": False, "items": [_rest_item("acme/one", n) for n in (3, 4)]},
        3: {"total_count": 5, "incomplete_results": False, "items": [_rest_item("acme/one", 5)]},
    }
    called = []

    def fetch(query, page, per_page):
        called.append((query, page, per_page))
        return pages[page]

    issues, stats = sti.search_all_issue_pages(
        "is:issue author:djbclark", fetch_page=fetch, page_size=2, ceiling=1000
    )
    assert [i["number"] for i in issues] == [1, 2, 3, 4, 5]
    assert all(i["repository"]["nameWithOwner"] == "acme/one" for i in issues)
    assert stats["total_count"] == 5
    assert stats["fetched"] == 5
    assert stats["pages"] == 3
    assert stats["hit_ceiling"] is False
    assert called == [
        ("is:issue author:djbclark", 1, 2),
        ("is:issue author:djbclark", 2, 2),
        ("is:issue author:djbclark", 3, 2),
    ]


def test_search_all_issue_pages_stops_and_warns_at_1000_ceiling():
    def fetch(query, page, per_page):
        assert per_page == 100
        assert 1 <= page <= 10
        start = (page - 1) * 100 + 1
        items = [_rest_item("acme/big", n) for n in range(start, start + 100)]
        return {"total_count": 1420, "incomplete_results": False, "items": items}

    issues, stats = sti.search_all_issue_pages("q", fetch_page=fetch)
    assert len(issues) == 1000
    assert issues[0]["number"] == 1
    assert issues[-1]["number"] == 1000
    assert stats["total_count"] == 1420
    assert stats["fetched"] == 1000
    assert stats["pages"] == 10
    assert stats["hit_ceiling"] is True

    # A leftover 11th page must never be requested (API will not return it).
    def fetch_too_far(query, page, per_page):
        if page > 10:
            raise AssertionError(f"requested page {page} past the 1000-result ceiling")
        return fetch(query, page, per_page)

    sti.search_all_issue_pages("q", fetch_page=fetch_too_far)

    stream = io.StringIO()
    sti.warn_search_limits(stats, file=stream)
    warning = stream.getvalue()
    assert "total_count=1420" in warning
    assert "1000" in warning
    assert "later matches were skipped" in warning


def test_search_all_issue_pages_does_not_warn_when_under_ceiling():
    def fetch(query, page, per_page):
        return {
            "total_count": 2,
            "incomplete_results": False,
            "items": [_rest_item("acme/one", 1), _rest_item("acme/two", 2)],
        }

    issues, stats = sti.search_all_issue_pages("q", fetch_page=fetch)
    assert [i["number"] for i in issues] == [1, 2]
    assert stats["hit_ceiling"] is False
    stream = io.StringIO()
    sti.warn_search_limits(stats, file=stream)
    assert stream.getvalue() == ""


def test_search_all_issue_pages_empty_and_incomplete_warning():
    def fetch_empty(query, page, per_page):
        return {"total_count": 0, "incomplete_results": False, "items": []}

    issues, stats = sti.search_all_issue_pages("q", fetch_page=fetch_empty)
    assert issues == []
    assert stats["fetched"] == 0
    assert stats["pages"] == 1
    assert stats["hit_ceiling"] is False

    def fetch_incomplete(query, page, per_page):
        return {
            "total_count": 1,
            "incomplete_results": True,
            "items": [_rest_item("acme/one", 1)],
        }

    _, stats = sti.search_all_issue_pages("q", fetch_page=fetch_incomplete)
    stream = io.StringIO()
    sti.warn_search_limits(stats, file=stream)
    assert "incomplete_results=true" in stream.getvalue()


def test_cmd_search_writes_raw_and_prints_counts(tmp_path, capsys):
    raw = tmp_path / "raw.json"

    def fetch(query, page, per_page):
        return {
            "total_count": 1,
            "incomplete_results": False,
            "items": [_rest_item("getpaseo/paseo", 10846, "discussion follow-up")],
        }

    import argparse

    original = sti.fetch_search_page
    sti.fetch_search_page = fetch
    try:
        assert sti.cmd_search(argparse.Namespace(raw=raw)) == 0
    finally:
        sti.fetch_search_page = original
    written = json.loads(raw.read_text())
    assert written[0]["repository"]["nameWithOwner"] == "getpaseo/paseo"
    assert written[0]["number"] == 10846
    out = capsys.readouterr().out
    assert "Fetched 1 issues" in out
    assert "total_count=1" in out


def test_search_issues_path_urlencodes_query():
    path = sti.search_issues_path(sti.search_query(), 2, 100)
    assert path.startswith("search/issues?")
    assert "q=is%3Aissue+author%3Adjbclark" in path
    assert "-user%3Adjbclark" in path
    assert "-org%3Afrdminc" in path
    assert "per_page=100" in path
    assert "page=2" in path


def test_search_drops_pull_requests_and_warns():
    def fetch(query, page, per_page):
        return {
            "total_count": 3,
            "incomplete_results": False,
            "items": [
                _rest_item("acme/one", 1, "issue"),
                {
                    "repository_url": "https://api.github.com/repos/acme/one",
                    "html_url": "https://github.com/acme/one/pull/2",
                    "number": 2,
                    "title": "pr",
                    "state": "open",
                    "pull_request": {
                        "url": "https://api.github.com/repos/acme/one/pulls/2"
                    },
                },
                _rest_item("acme/one", 3, "issue2"),
            ],
        }

    issues, stats = sti.search_all_issue_pages("q", fetch_page=fetch)
    assert [i["number"] for i in issues] == [1, 3]
    assert stats["fetched"] == 2
    assert stats["dropped_prs"] == 1
    stream = io.StringIO()
    sti.warn_search_limits(stats, file=stream)
    assert "dropped 1 pull request" in stream.getvalue()


def test_workflow_grants_issues_read_so_search_is_not_prs_only():
    text = WORKFLOW.read_text()
    # A permissions block with pull-requests but not issues made
    # GITHUB_TOKEN issue search return only pull requests.
    assert "issues: read" in text
    assert "pull-requests: write" in text


def test_fetch_search_page_validates_inputs(monkeypatch):
    import pytest

    def fail_run(*args, **kwargs):
        raise AssertionError("subprocess.run must not be called for invalid inputs")

    monkeypatch.setattr(subprocess, "run", fail_run)
    for bad_query in (
        "",
        "   ",
        "a" * (sti.MAX_QUERY_LEN + 1),
        "is:issue\x00author:x",
        "is:issue\x1b[31m",
        "is:issue\u202e",
        "is:issue\ud800",
        "is:issue\u2028",
        "is:issue\u2029",
        123,
    ):
        with pytest.raises((TypeError, ValueError)):
            sti.fetch_search_page(bad_query, 1, 100)
    for bad_page in (True, False, 0, -1, 11, 1.5, "1", None):
        with pytest.raises((TypeError, ValueError)):
            sti.fetch_search_page("is:issue", bad_page, 100)
    for bad_per_page in (True, False, 0, -1, 101, 10.0, "100", None):
        with pytest.raises((TypeError, ValueError)):
            sti.fetch_search_page("is:issue", 1, bad_per_page)
    for bad_timeout in (True, False, 0, -1, float("nan"), float("inf"), float("-inf"), "5", None):
        with pytest.raises((TypeError, ValueError)):
            sti.fetch_search_page("is:issue", 1, 100, timeout=bad_timeout)


def test_fetch_search_page_subprocess_flags_and_timeout(monkeypatch):
    import pytest

    captured = {}

    def fake_run(cmd, **kwargs):
        captured["cmd"] = cmd
        captured["kwargs"] = kwargs
        return subprocess.CompletedProcess(cmd, 0, '{"total_count": 0, "items": []}', "")

    monkeypatch.setattr(subprocess, "run", fake_run)
    data = sti.fetch_search_page("is:issue", 2, 50, timeout=12.5)
    assert data == {"total_count": 0, "items": []}
    assert captured["kwargs"]["stdin"] is subprocess.DEVNULL
    assert captured["kwargs"]["errors"] == "replace"
    assert captured["kwargs"]["encoding"] == "utf-8"
    assert captured["kwargs"]["timeout"] == 12.5
    assert captured["kwargs"]["check"] is False

    def timeout_run(cmd, **kwargs):
        raise subprocess.TimeoutExpired(cmd, kwargs["timeout"])

    monkeypatch.setattr(subprocess, "run", timeout_run)
    with pytest.raises(RuntimeError, match="timed out"):
        sti.fetch_search_page("is:issue", 1, 10, timeout=1.0)


def test_fetch_search_page_strict_json_guards(monkeypatch):
    import pytest

    def respond(stdout):
        def fake_run(cmd, **kwargs):
            return subprocess.CompletedProcess(cmd, 0, stdout, "")

        monkeypatch.setattr(subprocess, "run", fake_run)

    for bad_stdout in (
        '{"total_count": NaN}',
        '{"total_count": Infinity}',
        '{"total_count": -Infinity}',
        '{"score": 1e500}',
        '{"items": [], "items": []}',
        '{"nested": {"k": 1, "k": 2}}',
        "[" * 65 + "]" * 65,
        '{"s": "' + "\ud800" + '"}',
        '{"s": "\\ud800"}',
        '{"\\ud800": 1}',
        '{"big": ' + "9" * 4301 + "}",
        "[]",
        '"hello"',
        "123",
        "null",
        b"\xff\xfe",
    ):
        respond(bad_stdout)
        with pytest.raises(ValueError):
            sti.fetch_search_page("is:issue", 1, 10)

    # Valid escaped surrogate pair (emoji) is accepted.
    respond('{"emoji": "\\ud83d\\ude00"}')
    assert sti.fetch_search_page("is:issue", 1, 10) == {"emoji": "\U0001f600"}

    # Byte cap and node cap are enforced.
    with monkeypatch.context() as mp:
        mp.setattr(sti, "MAX_JSON_BYTES", 32)
        mp.setattr(
            subprocess,
            "run",
            lambda cmd, **kwargs: subprocess.CompletedProcess(
                cmd, 0, '{"padding": "' + "x" * 64 + '"}', ""
            ),
        )
        with pytest.raises(ValueError, match="maximum size"):
            sti.fetch_search_page("is:issue", 1, 10)

    with monkeypatch.context() as mp:
        mp.setattr(sti, "MAX_JSON_NODES", 5)
        mp.setattr(
            subprocess,
            "run",
            lambda cmd, **kwargs: subprocess.CompletedProcess(
                cmd, 0, '{"items": [1, 2, 3, 4, 5, 6]}', ""
            ),
        )
        with pytest.raises(ValueError, match="maximum node count"):
            sti.fetch_search_page("is:issue", 1, 10)

    # RecursionError from json.loads is normalized to ValueError.
    with monkeypatch.context() as mp:
        def raise_recursion(*args, **kwargs):
            raise RecursionError("simulated")

        mp.setattr(json, "loads", raise_recursion)
        with pytest.raises(ValueError, match="maximum nesting depth"):
            sti._strict_json_loads("{}")


def test_fetch_search_page_sanitizes_stderr(monkeypatch):
    import pytest

    noisy = (
        "\x1b[31mboom\x1b[0m "
        "\x1b]0;hidden-title\x07 "
        "\x1b]8;;https://evil.example\x1b\\link\x1b]8;;\x1b\\ "
        "\x1bP1$q\x1b\\ "
        "\x9b32mc1\x9b0m \x9d0;osc\x9c \x90dcs\x9c "
        "\x1bM\x1bXtail\x9c "
        "ctrl\x00\x7f\u200b\u202e\ud800\u2028\u2029end "
        "https://user:pa/ss/word@github.com/org/repo "
        "https://alice:p@ss@example.com/x "
        "https://tok_only@api.github.com/y "
        "https://github.com/clean/repo "
        + "z" * 2000
    )

    def fake_run(cmd, **kwargs):
        return subprocess.CompletedProcess(cmd, 1, "", noisy)

    monkeypatch.setattr(subprocess, "run", fake_run)
    with pytest.raises(RuntimeError) as exc_info:
        sti.fetch_search_page("is:issue", 1, 10)
    msg = str(exc_info.value)
    assert "boom" in msg
    assert "link" in msg
    assert "c1" in msg
    assert "https://github.com/clean/repo" in msg
    assert "https://***@github.com/org/repo" in msg
    assert "https://***@example.com/x" in msg
    assert "https://***@api.github.com/y" in msg
    for forbidden in (
        "\x1b",
        "\x9b",
        "\x9d",
        "\x90",
        "\x00",
        "\x7f",
        "\u200b",
        "\u202e",
        "\ud800",
        "\u2028",
        "\u2029",
        "hidden-title",
        "pa/ss/word",
        "p@ss",
        "tok_only",
        "osc",
        "dcs",
    ):
        assert forbidden not in msg
    detail = msg.split(": ", 1)[1]
    assert len(detail) <= sti.MAX_ERROR_TEXT_LEN


def test_bounded_regular_file_reads_reject_symlinks_fifo_and_oversize(tmp_path, monkeypatch):
    import argparse
    import errno
    import os

    import pytest

    real_tracked = tmp_path / "real-tracked.json"
    real_tracked.write_text('{"issue": []}\n')
    link_tracked = tmp_path / "link-tracked.json"
    link_tracked.symlink_to(real_tracked)
    with pytest.raises(OSError) as exc:
        sti.load_tracked(link_tracked)
    assert exc.value.errno == errno.ELOOP

    real_dir = tmp_path / "real-dir"
    real_dir.mkdir()
    (real_dir / "discovered.txt").write_text("")
    link_dir = tmp_path / "link-dir"
    link_dir.symlink_to(real_dir)
    with pytest.raises(OSError) as exc:
        sti.parse_discovered(link_dir / "discovered.txt")
    assert exc.value.errno in (errno.ELOOP, errno.ENOTDIR)

    dangling = tmp_path / "dangling-raw.json"
    dangling.symlink_to(tmp_path / "does-not-exist.json")
    with pytest.raises(OSError) as exc:
        sti.cmd_discover(
            argparse.Namespace(
                raw=dangling,
                discovered=tmp_path / "d.txt",
                discovered_json=tmp_path / "d.json",
            )
        )
    assert exc.value.errno == errno.ELOOP

    # Genuinely missing raw file still defaults to empty list.
    missing_raw = tmp_path / "missing-raw.json"
    out_txt = tmp_path / "out.txt"
    out_json = tmp_path / "out.json"
    assert (
        sti.cmd_discover(
            argparse.Namespace(raw=missing_raw, discovered=out_txt, discovered_json=out_json)
        )
        == 0
    )
    assert json.loads(out_json.read_text()) == []
    assert out_txt.read_text() == ""

    # Directory and FIFO rejected without blocking.
    with pytest.raises(OSError):
        sti.load_tracked(real_dir)

    fifo = tmp_path / "pipe.json"
    os.mkfifo(fifo)
    with pytest.raises(OSError) as exc:
        sti.cmd_update(argparse.Namespace(new=fifo, tracked=real_tracked))
    assert exc.value.errno == errno.EINVAL

    # Oversized regular file rejected.
    monkeypatch.setattr(sti, "MAX_FILE_BYTES", 10)
    with pytest.raises(ValueError, match="maximum size"):
        sti.load_tracked(real_tracked)


def test_darwin_system_link_guard(monkeypatch):
    import errno
    import os
    import stat
    import types

    import pytest

    monkeypatch.setattr(sti.sys, "platform", "darwin")
    opened = []
    closed = []

    def make_stat(mode, uid):
        return types.SimpleNamespace(st_mode=mode, st_uid=uid)

    monkeypatch.setattr(os, "lstat", lambda part, dir_fd=None: make_stat(stat.S_IFLNK | 0o777, 0))
    monkeypatch.setattr(os, "readlink", lambda part, dir_fd=None: "private/var")

    def fake_open(part, flags, dir_fd=None):
        fd = 100 + len(opened)
        opened.append((part, dir_fd, fd))
        return fd

    monkeypatch.setattr(os, "open", fake_open)
    monkeypatch.setattr(os, "close", lambda fd: closed.append(fd))
    orig_fstat = os.fstat
    fstats = {}

    def fake_fstat(fd):
        if fd in {entry[2] for entry in opened}:
            return fstats.get(fd, make_stat(stat.S_IFDIR | 0o755, 0))
        return orig_fstat(fd)

    monkeypatch.setattr(os, "fstat", fake_fstat)

    fd, name = sti._open_parent_dir_fd(pathlib.Path("/var/folders/file.json"))
    assert name == "file.json"
    assert [entry[0] for entry in opened] == ["/", "private", "var", "folders"]
    assert opened[2][1] == opened[1][2]
    assert fd == opened[-1][2]
    assert opened[1][2] in closed

    # Non-root or non-directory private/target fd is rejected and closed.
    for bad_idx, bad_stat in (
        (1, make_stat(stat.S_IFDIR | 0o755, 501)),
        (1, make_stat(stat.S_IFREG | 0o644, 0)),
        (2, make_stat(stat.S_IFDIR | 0o755, 501)),
        (2, make_stat(stat.S_IFREG | 0o644, 0)),
    ):
        opened.clear()
        closed.clear()
        fstats.clear()
        fstats[100 + bad_idx] = bad_stat
        with pytest.raises(OSError) as exc:
            sti._open_parent_dir_fd(pathlib.Path("/var/file.json"))
        assert exc.value.errno == errno.ELOOP
        assert (100 + bad_idx) in closed

    # Non-root-owned /var symlink is rejected.
    monkeypatch.setattr(os, "lstat", lambda part, dir_fd=None: make_stat(stat.S_IFLNK | 0o777, 501))
    with pytest.raises(OSError) as exc:
        sti._open_parent_dir_fd(pathlib.Path("/var/file.json"))
    assert exc.value.errno == errno.ELOOP

    # Unexpected symlink target is rejected.
    monkeypatch.setattr(os, "lstat", lambda part, dir_fd=None: make_stat(stat.S_IFLNK | 0o777, 0))
    monkeypatch.setattr(os, "readlink", lambda part, dir_fd=None: "/evil")
    with pytest.raises(OSError) as exc:
        sti._open_parent_dir_fd(pathlib.Path("/var/file.json"))
    assert exc.value.errno == errno.ELOOP


def test_atomic_writes_create_parents_preserve_mode_and_cleanup(tmp_path, monkeypatch):
    import argparse
    import errno
    import os
    import stat

    import pytest

    nested = tmp_path / "a" / "b" / "tracked.json"
    sti.write_tracked(nested, [{"repo": "acme/foo", "number": "1", "slug": "acme-foo-1"}])
    assert stat.S_IMODE(nested.stat().st_mode) == 0o644

    # Preserves restrictive existing mode.
    os.chmod(nested, 0o600)
    sti.write_tracked(nested, [{"repo": "acme/foo", "number": "2", "slug": "acme-foo-2"}])
    assert stat.S_IMODE(nested.stat().st_mode) == 0o600

    # Strips setuid/setgid/sticky bits.
    parent_fd = os.open(str(nested.parent), os.O_RDONLY)
    try:
        assert sti._resolve_target_mode(parent_fd, nested.name, str(nested)) == 0o600
    finally:
        os.close(parent_fd)
    fake_stat = type("S", (), {"st_mode": stat.S_IFREG | 0o4755})()
    orig_lstat = os.lstat
    monkeypatch.setattr(os, "lstat", lambda name, dir_fd=None: fake_stat)
    assert sti._resolve_target_mode(0, "x", "x") == 0o755
    monkeypatch.setattr(os, "lstat", orig_lstat)

    # Refuses to overwrite a symlink target.
    sym = tmp_path / "sym.json"
    sym.symlink_to(nested)
    with pytest.raises(OSError) as exc:
        sti.write_tracked(sym, [])
    assert exc.value.errno == errno.ELOOP

    # Serialization rejects NaN and lone surrogates before touching disk.
    untouched_dir = tmp_path / "never-created"
    with pytest.raises(ValueError):
        sti.write_tracked(
            untouched_dir / "t.json",
            [{"repo": "acme/foo", "number": "1", "slug": "s", "bad": float("nan")}],
        )
    assert not untouched_dir.exists()

    with pytest.raises(ValueError):
        sti.write_discovered_outputs(
            [{"repo": "acme/foo", "number": 1, "title": "ok", "bad": "\ud800"}],
            untouched_dir / "d.json",
            untouched_dir / "d.txt",
        )
    assert not untouched_dir.exists()

    # Short-write loop completes full write.
    real_write = os.write

    def short_write(fd, data):
        return real_write(fd, bytes(data)[:3])

    monkeypatch.setattr(os, "write", short_write)
    short_target = tmp_path / "short.json"
    sti.cmd_compare(
        argparse.Namespace(
            tracked=nested,
            discovered=_write_file(tmp_path / "disc.txt", "acme/new|||9|||hi|||open|||https://github.com/acme/new/issues/9\n"),
            new=short_target,
        )
    )
    assert json.loads(short_target.read_text())[0]["repo"] == "acme/new"
    monkeypatch.setattr(os, "write", real_write)

    # Temp file is unlinked on BaseException (KeyboardInterrupt).
    interrupt_target = tmp_path / "int.json"
    before_files = set(os.listdir(tmp_path))

    def boom_fsync(fd):
        raise KeyboardInterrupt()

    monkeypatch.setattr(os, "fsync", boom_fsync)
    with pytest.raises(KeyboardInterrupt):
        sti.write_tracked(interrupt_target, [{"repo": "acme/foo", "number": "1", "slug": "s"}])
    assert not interrupt_target.exists()
    assert set(os.listdir(tmp_path)) == before_files


def _write_file(path, text):
    path.write_text(text)
    return path


def test_validation_guards_across_helpers(tmp_path):
    import pytest

    # Non-dict items rejected everywhere.
    for fn in (
        sti.normalize_search_item,
        sti.raw_item_repo,
        sti.make_entry,
        sti.is_pull_request,
    ):
        with pytest.raises(TypeError):
            fn("not-a-dict")

    # Bool / non-int / invalid issue numbers rejected.
    for bad_num in (True, False, 0, -1, 1.5, "12", None):
        with pytest.raises((TypeError, ValueError)):
            sti.normalize_search_item(
                {"repository": {"nameWithOwner": "acme/foo"}, "number": bad_num, "title": "ok"}
            )
    for bad_num in (True, False, 0, -1, "0", "1a", "\u0661", "1\x00", "9" * 21, None):
        with pytest.raises((TypeError, ValueError)):
            sti.slug_for("acme/foo", bad_num)
        with pytest.raises((TypeError, ValueError)):
            sti.make_entry({"repo": "acme/foo", "number": bad_num})

    # Control chars / NUL / Cf / Cs / Zl / Zp rejected in repo, title, url, author.
    for bad_char in ("\x00", "\x1b", "\u200b", "\u202e", "\ud800", "\u2028", "\u2029", "\n", "\r"):
        with pytest.raises(ValueError):
            sti.repo_owner(f"acme{bad_char}/foo")
        with pytest.raises(ValueError):
            sti.is_excluded_repo(f"acme/foo{bad_char}")
        with pytest.raises(ValueError):
            sti.raw_item_repo({"repository": {"nameWithOwner": f"acme/foo{bad_char}"}})
        with pytest.raises(ValueError):
            sti.normalize_search_item(
                {
                    "repository": {"nameWithOwner": "acme/foo"},
                    "number": 1,
                    "title": f"t{bad_char}",
                }
            )
        with pytest.raises(ValueError):
            sti.normalize_search_item(
                {
                    "repository": {"nameWithOwner": "acme/foo"},
                    "number": 1,
                    "title": "ok",
                    "url": f"https://github.com/acme/foo/issues/1{bad_char}",
                }
            )
        with pytest.raises(ValueError):
            sti.normalize_search_item(
                {
                    "repository": {"nameWithOwner": "acme/foo"},
                    "number": 1,
                    "title": "ok",
                    "author": f"alice{bad_char}",
                }
            )
        with pytest.raises(ValueError):
            sti.search_query(f"alice{bad_char}")

    # URL credentials and non-http schemes rejected.
    for bad_url in ("javascript:alert(1)", "https://user:pass@github.com/a/b/issues/1", "file:///etc/passwd"):
        with pytest.raises(ValueError):
            sti.normalize_search_item(
                {"repository": {"nameWithOwner": "acme/foo"}, "number": 1, "url": bad_url}
            )

    # filter_raw_issues rejects non-dict item and invalid repo.
    with pytest.raises(TypeError):
        sti.filter_raw_issues(["bad"])
    with pytest.raises(ValueError):
        sti.filter_raw_issues([{"repository": {"nameWithOwner": "acme/foo\u202e"}}])

    # parse_discovered rejects embedded CR and Unicode line separator.
    bad_disc = tmp_path / "bad.txt"
    bad_disc.write_text("acme/foo|||1|||bad\u2028title|||open|||https://github.com/acme/foo/issues/1\n")
    with pytest.raises(ValueError):
        sti.parse_discovered(bad_disc)
    bad_disc.write_text("acme/foo|||1|||bad\rtitle|||open|||https://github.com/acme/foo/issues/1\n")
    with pytest.raises(ValueError):
        sti.parse_discovered(bad_disc)

    # append_new validates all items before writing tracked file.
    tracked = tmp_path / "tracked.json"
    sti.write_tracked(tracked, [{"repo": "acme/old", "number": "1", "slug": "acme-old-1"}])
    before = tracked.read_text()
    with pytest.raises((TypeError, ValueError)):
        sti.append_new(
            tracked,
            [
                {"repo": "acme/good", "number": "2"},
                {"repo": "acme/bad", "number": True},
            ],
        )
    assert tracked.read_text() == before

    # search_all_issue_pages guards bool page_size, ceiling, and total_count.
    with pytest.raises(ValueError):
        sti.search_all_issue_pages("is:issue", page_size=True)
    with pytest.raises(ValueError):
        sti.search_all_issue_pages("is:issue", ceiling=False)
    with pytest.raises(ValueError):
        sti.search_all_issue_pages(
            "is:issue", fetch_page=lambda q, p, pp: {"total_count": True, "items": []}
        )


def test_main_returns_130_on_keyboard_interrupt(monkeypatch):
    def raise_interrupt(_args):
        raise KeyboardInterrupt()

    monkeypatch.setattr(sti, "cmd_search_qualifiers", raise_interrupt)
    assert sti.main(["search-qualifiers"]) == 130


def test_sanitize_stderr_linear_time_and_scan_cap():
    import time

    for payload in (
        "a" * 50_000,
        "a" * 65_536,
        "a" * 100_000,
        "\x1b" + " " * 50_000,
        "\x1b" + " " * 65_536,
    ):
        start = time.perf_counter()
        result = sti._sanitize_stderr_text(payload)
        elapsed = time.perf_counter() - start
        assert elapsed < 0.1, f"sanitization too slow: {elapsed:.4f}s"
        assert len(result) <= sti.MAX_ERROR_TEXT_LEN

    # Mid-token URL credentials crossing MAX_ERROR_SCAN_CHARS must not leak.
    long_secret_url = "prefix https://alice:supersecret" + ("x" * 70_000) + "@evil.example/p"
    redacted = sti._sanitize_stderr_text(long_secret_url, max_len=100_000)
    assert redacted == "prefix https://***"
    assert "supersecret" not in redacted
    assert "alice" not in redacted

    # Second URL crossing scan cap leaves first complete URL redacted independently.
    two_urls = (
        "ok https://u1:s1@a.example/x,https://u2:supersecret"
        + ("y" * 70_000)
        + "@b.example/y"
    )
    redacted_two = sti._sanitize_stderr_text(two_urls, max_len=100_000)
    assert "https://***@a.example/x," in redacted_two
    assert "https://***" in redacted_two
    assert "s1" not in redacted_two
    assert "supersecret" not in redacted_two


def test_sanitize_stderr_structured_url_and_query_redaction():
    # Clean @user paths and query emails are preserved intact.
    preserved = (
        "https://github.com/@djbclark/repo",
        "https://example.com:8443/@alice/pkg",
        "https://[::1]:8080/@alice/repo",
        "https://intranet:8080/@alice/repo",
        "https://github.com/npm/@scope/pkg",
        "https://example.com/p?email=a@b.com",
    )
    for url in preserved:
        assert sti._sanitize_stderr_text(url) == url

    # Comma/semicolon-adjacent URLs, nested URLs, underscore hosts, backticks,
    # and RFC/non-RFC slash passwords are redacted independently.
    cases = (
        (
            "https://u:p@a.test/x,https://u:p@b.test/y",
            "https://***@a.test/x,https://***@b.test/y",
        ),
        (
            "https://a.test/x,https://u:p@b.test/y",
            "https://a.test/x,https://***@b.test/y",
        ),
        (
            "https://a.test/x;https://u:p@b.test/y",
            "https://a.test/x;https://***@b.test/y",
        ),
        (
            "https://example.com/proxy/https://u:p/w@evil.com/x",
            "https://example.com/proxy/https://***@evil.com/x",
        ),
        (
            "foo_https://user:pass@example.com/x",
            "foo_https://***@example.com/x",
        ),
        (
            "https://user:p`s@example.com/x",
            "https://***@example.com/x",
        ),
        (
            "https://user:pa/ss@my_host.internal/x",
            "https://***@my_host.internal/x",
        ),
        (
            "https://user:p@s/w@evil.com/x",
            "https://***@evil.com/x",
        ),
        (
            "https://alice.smith:1234/@evil.com/path",
            "https://***@evil.com/path",
        ),
        (
            "https://alice:1234/@evil.com/path",
            "https://***@evil.com/path",
        ),
        (
            "https://user:080/@evil.com/path",
            "https://***@evil.com/path",
        ),
        (
            "https://alice/secret@evil.com/path",
            "https://***@evil.com/path",
        ),
        (
            "https://alice.smith/secret@evil.com/path",
            "https://***@evil.com/path",
        ),
        (
            "https://u:p@evil.com/@alice/pkg",
            "https://***@evil.com/@alice/pkg",
        ),
        (
            "https://example.com/x?token=SECRET",
            "https://example.com/x?token=***",
        ),
        (
            "https://example.com/x?a=1&access_token=SECRET&b=2",
            "https://example.com/x?a=1&access_token=***&b=2",
        ),
        (
            "https://example.com/x?api_key=SECRET#frag",
            "https://example.com/x?api_key=***#frag",
        ),
        (
            "https://example.com/x?TOKEN=SECRET&email=a@b.com",
            "https://example.com/x?TOKEN=***&email=a@b.com",
        ),
        (
            "https://a.test/x?token=SECRET,https://b.test/y",
            "https://a.test/x?token=***,https://b.test/y",
        ),
        (
            "https://example.com/cb?url=https://clean.example/p&access_token=SECRET",
            "https://example.com/cb?url=https://clean.example/p&access_token=***",
        ),
        (
            "GET /repos/a/b?token=SECRET",
            "GET /repos/a/b?token=***",
        ),
        (
            "\x1b7ok\x1b8\x1b !b\x1b/def",
            "okef",
        ),
    )
    for raw, expected in cases:
        assert sti._sanitize_stderr_text(raw) == expected


def test_validation_edge_cases_and_subprocess_errors(monkeypatch):
    import pytest

    # Huge integer timeout raises ValueError rather than OverflowError.
    with pytest.raises(ValueError):
        sti._validate_timeout(10**400)

    # Regex anchors reject trailing newlines directly.
    assert sti._REPO_OWNER_RE.match("acme\n") is None
    assert sti._REPO_NAME_RE.match("foo\n") is None
    assert sti._AUTHOR_RE.match("alice\n") is None

    # URL validator rejects internal whitespace, invalid ports, and slash creds.
    for bad_url in (
        "https://github.com /a",
        "https://example.com/a b",
        "https://example.com:99999/path",
        "https://example.com:0/path",
        "https://user:pa/ss@example.com/x",
        "https://alice.smith:1234/@evil.com/path",
        "https://alice/secret@evil.com/path",
    ):
        with pytest.raises(ValueError):
            sti._validate_url(bad_url)

    for good_url in (
        "https://github.com/@djbclark/repo",
        "https://example.com:8443/@alice/pkg",
        "https://example.com/p?email=a@b.com",
    ):
        assert sti._validate_url(good_url) == good_url

    # Path validator rejects '..' traversal segments.
    for bad_path in (pathlib.Path("a/../b.json"), pathlib.Path("/var/../etc/passwd")):
        with pytest.raises(ValueError):
            sti._validate_path_arg(bad_path)
    assert sti._validate_path_arg(pathlib.Path("a..b.json"))[1] == "a..b.json"

    # Issue number strings reject leading zeros.
    for bad_num in ("001", "01", "00", "0123"):
        with pytest.raises(ValueError):
            sti._validate_issue_number_str(bad_num)
    assert sti._validate_issue_number_str("10") == "10"

    # fetch_search_page normalizes OSError and SubprocessError with sanitization.
    def missing_gh(cmd, **kwargs):
        raise FileNotFoundError("no gh at https://u:secret@example.com/gh")

    monkeypatch.setattr(subprocess, "run", missing_gh)
    with pytest.raises(RuntimeError) as exc_info:
        sti.fetch_search_page("is:issue", 1, 10)
    assert "failed to run" in str(exc_info.value)
    assert "secret" not in str(exc_info.value)
    assert "https://***@example.com/gh" in str(exc_info.value)

    def subproc_err(cmd, **kwargs):
        raise subprocess.SubprocessError("boom https://example.com/?token=SECRET")

    monkeypatch.setattr(subprocess, "run", subproc_err)
    with pytest.raises(RuntimeError) as exc_info:
        sti.fetch_search_page("is:issue", 1, 10)
    assert "failed to run" in str(exc_info.value)
    assert "SECRET" not in str(exc_info.value)
    assert "https://example.com/?token=***" in str(exc_info.value)
