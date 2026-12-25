"""Tests for .github/scripts/track_issue_activity.py and tracker workflow YAML."""

from __future__ import annotations

import importlib.util
import json
import os
import stat
import subprocess
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import pytest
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


def test_repo_re_and_entry_validation():
    assert tia.REPO_RE.pattern.startswith(r"\A")
    assert tia.REPO_RE.pattern.endswith(r"\Z")
    assert tia.REPO_RE.fullmatch("owner/repo")
    assert tia.REPO_RE.search("owner/repo\n") is None

    for bad_repo in (
        None,
        123,
        "",
        "owner",
        "owner/repo\n",
        " owner/repo",
        "owner/repo ",
        "a/b/c",
        "/repo",
        "owner/",
        "./repo",
        "../repo",
        "owner/.",
        "owner/..",
        "a" * 101 + "/repo",
        "owner/" + "b" * 101,
    ):
        with pytest.raises(ValueError):
            tia.build_graphql_query([{"repo": bad_repo, "number": 1}])

    # Matches real `.github/tracked-issues.json` string numbers and int numbers.
    q, v = tia.build_graphql_query(
        [{"repo": "owner/repo", "number": "54", "type": "Discussion"}]
    )
    assert "discussion(number: $n0)" in q
    assert v["n0"] == 54

    class _IntSub(int):
        pass

    class _StrSub(str):
        pass

    class _DictSub(dict):
        pass

    for bad_num in (
        True,
        False,
        0,
        -5,
        1.5,
        "abc",
        "1\n",
        "+1",
        " 1 ",
        "1_0",
        "001",
        "01",
        "054",
        "²",
        "",
        None,
        [],
        _IntSub(5),
        _StrSub("5"),
        tia.MAX_ISSUE_NUMBER + 1,
        "9" * 4301,
    ):
        with pytest.raises(ValueError):
            tia.build_graphql_query([{"repo": "owner/repo", "number": bad_num}])

    with pytest.raises(ValueError):
        tia.build_graphql_query([{"repo": _StrSub("owner/repo"), "number": 1}])
    with pytest.raises(ValueError):
        tia.build_graphql_query([_DictSub(repo="owner/repo", number=1)])

    for bad_kind in ("", "issue\n", "pr", 1, False, [], _StrSub("issue")):
        with pytest.raises(ValueError):
            tia.build_graphql_query(
                [{"repo": "owner/repo", "number": 1, "type": bad_kind}]
            )

    with pytest.raises(ValueError):
        tia.build_graphql_query([])
    with pytest.raises(ValueError):
        tia.build_graphql_query(
            [{"repo": "a/b", "number": i} for i in range(1, tia.BATCH_SIZE + 2)]
        )
    with pytest.raises(ValueError):
        tia.build_graphql_query("not-a-list")
    with pytest.raises(ValueError):
        tia.build_graphql_query(["not-a-dict"])


def test_fetch_batch_graphql_subprocess_contract_and_guards(monkeypatch, capsys):
    captured = {}

    def fake_run(cmd, **kwargs):
        captured["cmd"] = cmd
        captured["kwargs"] = kwargs
        return SimpleNamespace(
            returncode=0,
            stdout=json.dumps(
                {
                    "data": {
                        "i0": {
                            "item": {
                                "title": "Hello",
                                "state": "MERGED",
                                "updatedAt": "2026-01-01T00:00:00Z",
                                "comments": {"totalCount": 3},
                            }
                        },
                        "i1": {
                            "item": {
                                "title": 123,
                                "closed": "false",
                                "updatedAt": None,
                                "comments": {"totalCount": 0},
                            }
                        },
                        "i2": {
                            "item": {
                                "title": "Bad bool count",
                                "state": "OPEN",
                                "comments": {"totalCount": True},
                            }
                        },
                        "i3": {
                            "item": {
                                "title": "Bad neg count",
                                "state": "OPEN",
                                "comments": {"totalCount": -1},
                            }
                        },
                    }
                }
            ),
            stderr="",
        )

    monkeypatch.setattr(subprocess, "run", fake_run)
    res = tia.fetch_batch_graphql(
        [
            {"repo": "org/repo", "number": 1},
            {"repo": "org/repo", "number": 2, "type": "discussion"},
            {"repo": "org/repo", "number": 3},
            {"repo": "org/repo", "number": 4},
        ],
        timeout=12.5,
    )
    kw = captured["kwargs"]
    assert kw["stdin"] is subprocess.DEVNULL
    assert kw["encoding"] == "utf-8"
    assert kw["errors"] == "replace"
    assert kw["check"] is False
    assert kw["capture_output"] is True
    assert kw["timeout"] == 12.5
    assert "text" not in kw
    assert res == {
        "issue:org/repo#1": {
            "state": "closed",
            "comment_count": 3,
            "updated_at": "2026-01-01T00:00:00Z",
            "title": "Hello",
        },
        "discussion:org/repo#2": {
            "state": "unknown",
            "comment_count": 0,
            "updated_at": "",
            "title": "",
        },
    }

    # Empty batch does not invoke subprocess.
    called = []
    monkeypatch.setattr(subprocess, "run", lambda *a, **kw: called.append(a))
    assert tia.fetch_batch_graphql([]) == {}
    assert called == []

    class _TimeoutIntSub(int):
        pass

    class _TimeoutFloatSub(float):
        pass

    for bad_timeout in (
        True,
        False,
        0,
        -1,
        float("nan"),
        float("inf"),
        float("-inf"),
        10**400,
        10**5000,
        _TimeoutIntSub(5),
        _TimeoutFloatSub(5.0),
        "5",
    ):
        with pytest.raises(ValueError):
            tia.fetch_batch_graphql([{"repo": "a/b", "number": 1}], timeout=bad_timeout)

    with pytest.raises(ValueError):
        tia.fetch_batch_graphql(
            [{"repo": "a/b", "number": i} for i in range(1, tia.BATCH_SIZE + 2)]
        )

    # Nonzero exit with partial valid data still returns valid items.
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda *a, **kw: SimpleNamespace(
            returncode=1,
            stdout=json.dumps(
                {
                    "data": {
                        "i0": {
                            "item": {
                                "title": "Alive",
                                "state": "OPEN",
                                "updatedAt": "t1",
                                "comments": {"totalCount": 1},
                            }
                        }
                    },
                    "errors": [{"type": "NOT_FOUND"}],
                }
            ),
            stderr="partial error",
        ),
    )
    partial = tia.fetch_batch_graphql([{"repo": "org/repo", "number": 1}])
    assert "issue:org/repo#1" in partial

    # Nonzero exit with empty stdout logs sanitized stderr without leaking creds/ANSI.
    cred_stderr = (
        "\x1b[31mfail\x1b[0m https://"
        + "user"
        + ":"
        + "sec/ret"
        + "@api.example.com/graphql"
    )
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda *a, **kw: SimpleNamespace(
            returncode=1,
            stdout="",
            stderr=cred_stderr,
        ),
    )
    assert tia.fetch_batch_graphql([{"repo": "org/repo", "number": 1}]) == {}
    err_out = capsys.readouterr().err
    assert "\x1b" not in err_out
    assert "sec/ret" not in err_out
    assert "https://[REDACTED]@api.example.com/graphql" in err_out

    # Bool False and float 0.0 returncodes are not treated as success (rc 0).
    for bad_rc, bad_stdout in (
        (False, ""),
        (0.0, "not-json"),
        (False, "[]"),
        (0.0, "{}"),
    ):
        monkeypatch.setattr(
            subprocess,
            "run",
            lambda *a, rc=bad_rc, out=bad_stdout, **kw: SimpleNamespace(
                returncode=rc, stdout=out, stderr="bad rc"
            ),
        )
        assert tia.fetch_batch_graphql([{"repo": "org/repo", "number": 1}]) == {}
        rc_err = capsys.readouterr().err
        assert "bad rc" in rc_err

    # TimeoutExpired (str and bytes stderr) and OSError/SubprocessError raise scrubbed RuntimeError.
    def raise_timeout_str(*a, **kw):
        raise subprocess.TimeoutExpired(
            cmd=["gh", "api", "graphql"],
            timeout=5,
            stderr=cred_stderr,
        )

    monkeypatch.setattr(subprocess, "run", raise_timeout_str)
    with pytest.raises(RuntimeError) as exc_info:
        tia.fetch_batch_graphql([{"repo": "org/repo", "number": 1}], timeout=5)
    assert "timed out" in str(exc_info.value)
    assert "sec/ret" not in str(exc_info.value)
    assert "\x1b" not in str(exc_info.value)
    assert "https://[REDACTED]@api.example.com/graphql" in str(exc_info.value)

    def raise_timeout_bytes(*a, **kw):
        raise subprocess.TimeoutExpired(
            cmd=["gh", "api", "graphql"],
            timeout=5,
            stderr=cred_stderr.encode("utf-8"),
        )

    monkeypatch.setattr(subprocess, "run", raise_timeout_bytes)
    with pytest.raises(RuntimeError) as exc_info_b:
        tia.fetch_batch_graphql([{"repo": "org/repo", "number": 1}], timeout=5)
    assert "sec/ret" not in str(exc_info_b.value)
    assert "https://[REDACTED]@api.example.com/graphql" in str(exc_info_b.value)

    def raise_os_err(*a, **kw):
        raise FileNotFoundError(cred_stderr)

    monkeypatch.setattr(subprocess, "run", raise_os_err)
    with pytest.raises(RuntimeError) as exc_info_os:
        tia.fetch_batch_graphql([{"repo": "org/repo", "number": 1}])
    assert "failed to run" in str(exc_info_os.value)
    assert "sec/ret" not in str(exc_info_os.value)
    assert "https://[REDACTED]@api.example.com/graphql" in str(exc_info_os.value)

    def raise_sub_err(*a, **kw):
        raise subprocess.SubprocessError(cred_stderr)

    monkeypatch.setattr(subprocess, "run", raise_sub_err)
    with pytest.raises(RuntimeError) as exc_info_sub:
        tia.fetch_batch_graphql([{"repo": "org/repo", "number": 1}])
    assert "sec/ret" not in str(exc_info_sub.value)


@pytest.mark.parametrize(
    "bad_stdout",
    [
        '{"data": NaN}',
        '{"data": Infinity}',
        '{"data": -Infinity}',
        '{"data": 1e500}',
        '{"data": -1e500}',
        '{"data": {"i0": {}}, "data": {}}',
        "[" * 70 + "]" * 70,
        "\ud800",
        r'{"data":{"i0":{"item":{"title":"\ud800","state":"OPEN","comments":{"totalCount":0}}}}}',
        '{"data": ' + ("9" * 4301) + "}",
        "[]",
        '"just a string"',
        "123",
        "x" * (tia.MAX_JSON_BYTES + 1),
    ],
)
def test_fetch_batch_graphql_rejects_bad_json_stdout(monkeypatch, bad_stdout):
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda *a, **kw: SimpleNamespace(returncode=0, stdout=bad_stdout, stderr=""),
    )
    assert tia.fetch_batch_graphql([{"repo": "org/repo", "number": 1}]) == {}


def test_fetch_batch_graphql_catches_recursion_error(monkeypatch):
    def boom(*args, **kwargs):
        raise RecursionError("too deep")

    monkeypatch.setattr(json, "loads", boom)
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda *a, **kw: SimpleNamespace(
            returncode=0, stdout='{"data": {}}', stderr=""
        ),
    )
    assert tia.fetch_batch_graphql([{"repo": "org/repo", "number": 1}]) == {}


def test_sanitize_stderr_ansi_controls_and_url_creds():
    raw = (
        "\x1b[31;1mERR\x1b[0m \x1b[?25h"
        "\x1b]0;spoof\x07\x1b]8;;https://evil.example\x1b\\link\x1b]8;;\x1b\\"
        "\x1bP1$rfoo\x1b\\\x9b32mok\x9b0m\x9d0;t\x9c\x90dcs\x9c\x85\x1b(B\x1b"
        "\x00\x07\u200b\u202e\ufeff\ud800\u2028line2\u2029line3"
    )
    cleaned = tia._sanitize_stderr(raw)
    assert cleaned == "ERR linkok line2 line3"

    # ANSI fragment edge cases.
    assert tia._sanitize_stderr("\x1b7") == ""
    assert tia._sanitize_stderr("\x1b[123") == ""
    assert tia._sanitize_stderr("\x9b123") == ""
    assert tia._sanitize_stderr("\x1b[31 \x1b]0;title\x07ok") == "ok"
    assert tia._sanitize_stderr("\x1b/def") == "/def"
    assert tia._sanitize_stderr("\x1b !b") == ""
    assert tia._sanitize_stderr("\x1b 0b") == "b"
    assert tia._sanitize_stderr("\x1bPfoo\nreal") == "real"

    # RFC 2606 dynamic Basic-Auth and query-secret fixtures.
    cred_cases = [
        (
            "https://" + "user" + ":" + "secret" + "@example.com/org/repo",
            "https://[REDACTED]@example.com/org/repo",
        ),
        (
            "https://" + "token" + "@api.example.com/graphql",
            "https://[REDACTED]@api.example.com/graphql",
        ),
        (
            "https://" + "user" + ":" + "p@ss" + "@example.com/org/repo",
            "https://[REDACTED]@example.com/org/repo",
        ),
        (
            "https://" + "user" + ":" + "p/a/s/s" + "@example.com/org/repo",
            "https://[REDACTED]@example.com/org/repo",
        ),
        (
            "https://" + "user" + ":" + "p/a@b" + "@example.com/org/@alice",
            "https://[REDACTED]@example.com/org/@alice",
        ),
        # Comma/semicolon adjacent URLs (clean+cred and cred+cred).
        (
            "https://"
            + "u"
            + ":"
            + "p"
            + "@a.test/x,https://"
            + "u"
            + ":"
            + "p"
            + "@b.test/y",
            "https://[REDACTED]@a.test/x,https://[REDACTED]@b.test/y",
        ),
        (
            "https://"
            + "u"
            + ":"
            + "p"
            + "@a.test/x;https://"
            + "u"
            + ":"
            + "p"
            + "@b.test/y",
            "https://[REDACTED]@a.test/x;https://[REDACTED]@b.test/y",
        ),
        (
            "https://clean.test/x,https://" + "u" + ":" + "p" + "@b.test/y",
            "https://clean.test/x,https://[REDACTED]@b.test/y",
        ),
        (
            "https://clean.test/x;https://" + "u" + ":" + "p" + "@b.test/y",
            "https://clean.test/x;https://[REDACTED]@b.test/y",
        ),
        # Passwords containing '@' and '/'.
        (
            "https://" + "u" + ":" + "p@s/w" + "@evil.test/x",
            "https://[REDACTED]@evil.test/x",
        ),
        (
            "https://" + "u" + ":" + "p@s.com/w" + "@example.com/x",
            "https://[REDACTED]@example.com/x",
        ),
        # Dotted+port, leading-zero port, slash-only password.
        (
            "https://" + "alice.smith" + ":" + "1234" + "/@example.com/path",
            "https://[REDACTED]@example.com/path",
        ),
        (
            "https://" + "alice" + ":" + "080" + "/@example.com/path",
            "https://[REDACTED]@example.com/path",
        ),
        (
            "https://" + "alice" + "/secret" + "@example.com/x",
            "https://[REDACTED]@example.com/x",
        ),
        # Nested URLs.
        (
            "proxy/https://" + "u" + ":" + "p/w" + "@evil.test/x",
            "proxy/https://[REDACTED]@evil.test/x",
        ),
        (
            "https://"
            + "outer"
            + ":"
            + "pw"
            + "@example.com/go_https://"
            + "inner"
            + ":"
            + "pw2"
            + "@evil.test/x",
            "https://[REDACTED]@example.com/go_https://[REDACTED]@evil.test/x",
        ),
        # Query and fragment secrets, including percent-encoded keys.
        (
            "https://example.test/x?access_token=SECRET",
            "https://example.test/x?access_token=[REDACTED]",
        ),
        (
            "https://example.test/x?token=SECRET&page=2",
            "https://example.test/x?token=[REDACTED]&page=2",
        ),
        (
            "https://example.test/x?access%5Ftoken=SECRET",
            "https://example.test/x?access%5Ftoken=[REDACTED]",
        ),
        (
            "https://example.test/x?access%255Ftoken=SECRET",
            "https://example.test/x?access%255Ftoken=[REDACTED]",
        ),
        (
            "https://example.test/cb#id_token=SECRET",
            "https://example.test/cb#id_token=[REDACTED]",
        ),
        (
            "err ?access%5Ftoken=SECRET&ok=1",
            "err ?access%5Ftoken=[REDACTED]&ok=1",
        ),
        (
            "https://example.com/x?redirect=https://"
            + "u"
            + ":"
            + "p"
            + "@evil.test/y&access_token=SECRET",
            "https://example.com/x?redirect=https://[REDACTED]@evil.test/y&access_token=[REDACTED]",
        ),
    ]
    for raw_url, expected in cred_cases:
        assert tia._sanitize_stderr(raw_url) == expected

    # Preserve @user paths (including IPv6 and single-label host:port) and query emails.
    for preserved in (
        "https://github.com/@alice/repo",
        "https://example.com:8080/@alice/profile",
        "https://example.com:8080/v1/@alice",
        "https://example.com:8080/@alice@mastodon.social",
        "https://[::1]:8080/@alice/repo",
        "https://intranet:8080/@alice/repo",
        "https://github.com/org/repo?email=a@b.com",
    ):
        assert tia._sanitize_stderr(preserved) == preserved

    # Scan-cap cutback avoids leaking a URL credential split across MAX_ERROR_SCAN_CHARS.
    huge_cred = (
        "err https://" + "user" + ":" + "secretval" + "a" * 70_000 + "@example.com/x"
    )
    sanitized_huge = tia._sanitize_stderr(huge_cred)
    assert "secretval" not in sanitized_huge
    assert "https://[REDACTED]" in sanitized_huge

    # O(n) latency guards on ReDoS inputs.
    for payload in (
        "a" * 50_000,
        "\x1b " * 25_000,
        "https://" + "/" * 30_000 + "@" + "a" * 10_000,
    ):
        t0 = time.perf_counter()
        tia._sanitize_stderr(payload)
        assert (time.perf_counter() - t0) < 0.5

    assert tia._sanitize_stderr("abcdef", max_len=2) == "ab"
    assert tia._sanitize_stderr("abcdef", max_len=5) == "ab..."


def test_strict_json_helpers(monkeypatch):
    # Valid surrogate pair decodes cleanly.
    assert tia._loads_strict_json_text(r'"\ud83d\ude00"') == "\U0001f600"

    with pytest.raises(ValueError):
        tia._loads_strict_json_text("[1, 2, 3, 4]", max_nodes=3)
    with pytest.raises(ValueError):
        tia._loads_strict_json_text(r'{"\ud800": 1}')
    with pytest.raises(ValueError):
        tia._loads_strict_json_bytes(b"\xed\xa0\x80")

    class _StrSub(str):
        pass

    with pytest.raises(ValueError):
        tia._loads_strict_json_text(_StrSub("{}"))
    with pytest.raises(ValueError):
        tia._loads_strict_json_bytes(bytearray(b"{}"))

    # Pre-parse node/depth caps reject before json.loads() allocates.
    def fail_loads(*args, **kwargs):
        raise AssertionError("json.loads must not be called")

    monkeypatch.setattr(json, "loads", fail_loads)
    for over_limit in (
        "[]," * 100_005,
        "1," * 100_005,
        '"a",' * 100_005,
        "[" * 70 + "]" * 70,
    ):
        with pytest.raises(ValueError):
            tia._loads_strict_json_text(over_limit)

    with pytest.raises(ValueError):
        tia._dumps_strict_json_bytes({"x": float("nan")})
    with pytest.raises(ValueError):
        tia._dumps_strict_json_bytes({"x": float("inf")})
    with pytest.raises(ValueError):
        tia._dumps_strict_json_bytes({"x": "\ud800"})
    with pytest.raises(ValueError):
        tia._dumps_strict_json_bytes({"\ud800": "x"})
    with pytest.raises(ValueError):
        tia._dumps_strict_json_bytes({1: "non-str-key"})

    cyc = {}
    cyc["self"] = cyc
    with pytest.raises(ValueError):
        tia._dumps_strict_json_bytes(cyc)

    # Cycle-detection exit markers do not overcount against max_nodes.
    tia._validate_json_tree({"a": {"b": 1}}, max_nodes=5, check_cycles=True)


def test_bounded_regular_file_reads_and_darwin_exception(tmp_path, monkeypatch):
    good = tmp_path / "data.json"
    good.write_text('{"ok": true}\n', encoding="utf-8")
    assert tia._read_regular_file_bytes(good, max_bytes=64) == b'{"ok": true}\n'

    # Reject '..' path segments while allowing '..' inside a filename.
    for bad_rel in ("../data.json", "a/../b.json", f"{os.sep}var{os.sep}..{os.sep}etc{os.sep}passwd"):
        with pytest.raises(ValueError):
            tia._validate_file_path_str(bad_rel)
        with pytest.raises(ValueError):
            tia._open_parent_dir_pinned(bad_rel)
    dotted_name = tmp_path / "foo..bar.json"
    dotted_name.write_text("{}", encoding="utf-8")
    assert tia._read_regular_file_bytes(dotted_name) == b"{}"

    with pytest.raises(ValueError):
        tia._read_regular_file_bytes(good, max_bytes=4)

    link = tmp_path / "link.json"
    link.symlink_to(good)
    with pytest.raises(OSError):
        tia._read_regular_file_bytes(link)

    real_dir = tmp_path / "real_dir"
    real_dir.mkdir()
    (real_dir / "nested.json").write_text("{}", encoding="utf-8")
    sym_dir = tmp_path / "sym_dir"
    sym_dir.symlink_to(real_dir)
    with pytest.raises(OSError):
        tia._read_regular_file_bytes(sym_dir / "nested.json")

    with pytest.raises(ValueError):
        tia._read_regular_file_bytes(real_dir)

    if hasattr(os, "mkfifo"):
        fifo = tmp_path / "pipe.json"
        os.mkfifo(str(fifo))
        with pytest.raises(ValueError):
            tia._read_regular_file_bytes(fifo)

    # Simulate macOS root symlink exception vs untrusted symlink/fstat uid/mode.
    monkeypatch.setattr(sys, "platform", "darwin")
    fake_priv = tmp_path / "private"
    fake_tmp = fake_priv / "tmp"
    fake_tmp.mkdir(parents=True)
    target_file = fake_tmp / "state.json"
    target_file.write_text("{}", encoding="utf-8")
    root_tmp_name = "tmp"
    real_lstat = os.lstat
    real_readlink = os.readlink
    real_open = os.open
    real_fstat = os.fstat

    tracked_fds = {"priv": set(), "target": set()}

    def mock_open(path, flags, mode=0o777, *, dir_fd=None):
        if dir_fd is None and path == os.sep:
            return real_open(str(tmp_path), flags, mode)
        fd = real_open(path, flags, mode, dir_fd=dir_fd)
        if path == "private" and dir_fd is not None:
            tracked_fds["priv"].add(fd)
        elif path == root_tmp_name and dir_fd in tracked_fds["priv"]:
            tracked_fds["target"].add(fd)
        return fd

    def mock_lstat_ok(path, *, dir_fd=None):
        if path == root_tmp_name and dir_fd is not None:
            return SimpleNamespace(st_mode=stat.S_IFLNK | 0o777, st_uid=0)
        return real_lstat(path, dir_fd=dir_fd)

    def mock_readlink_ok(path, *, dir_fd=None):
        if path == root_tmp_name and dir_fd is not None:
            return f"private{os.sep}tmp"
        return real_readlink(path, dir_fd=dir_fd)

    def make_mock_fstat(*, priv_mode=stat.S_IFDIR | 0o755, priv_uid=0, target_mode=stat.S_IFDIR | 0o755, target_uid=0):
        def _mock_fstat(fd):
            if fd in tracked_fds["priv"]:
                return SimpleNamespace(st_mode=priv_mode, st_uid=priv_uid)
            if fd in tracked_fds["target"]:
                return SimpleNamespace(st_mode=target_mode, st_uid=target_uid)
            return real_fstat(fd)

        return _mock_fstat

    monkeypatch.setattr(os, "open", mock_open)
    monkeypatch.setattr(os, "lstat", mock_lstat_ok)
    monkeypatch.setattr(os, "readlink", mock_readlink_ok)
    monkeypatch.setattr(os, "fstat", make_mock_fstat())
    sim_path = f"{os.sep}tmp{os.sep}state.json"
    assert tia._read_regular_file_bytes(sim_path) == b"{}"

    # Reject non-root private or target fstat, or non-directory fstat.
    for bad_kw in (
        {"priv_uid": 501},
        {"priv_mode": stat.S_IFREG | 0o644},
        {"target_uid": 501},
        {"target_mode": stat.S_IFREG | 0o644},
    ):
        tracked_fds["priv"].clear()
        tracked_fds["target"].clear()
        monkeypatch.setattr(os, "fstat", make_mock_fstat(**bad_kw))
        with pytest.raises(OSError):
            tia._read_regular_file_bytes(sim_path)

    monkeypatch.setattr(os, "fstat", make_mock_fstat())
    monkeypatch.setattr(
        os,
        "lstat",
        lambda path, *, dir_fd=None: (
            SimpleNamespace(st_mode=stat.S_IFLNK | 0o777, st_uid=501)
            if path == root_tmp_name and dir_fd is not None
            else real_lstat(path, dir_fd=dir_fd)
        ),
    )
    with pytest.raises(OSError):
        tia._read_regular_file_bytes(sim_path)


def test_atomic_write_json_modes_cleanup_and_short_writes(tmp_path, monkeypatch):
    target = tmp_path / "nested" / "state.json"
    tia._atomic_write_json(target, {"a": 1}, sort_keys=True, indent=2)
    assert json.loads(target.read_text(encoding="utf-8")) == {"a": 1}
    assert stat.S_IMODE(target.stat().st_mode) == 0o644

    os.chmod(str(target), 0o600)
    tia._atomic_write_json(target, {"a": 2})
    assert stat.S_IMODE(target.stat().st_mode) == 0o600

    os.chmod(str(target), 0o777)
    tia._atomic_write_json(target, {"a": 3})
    assert stat.S_IMODE(target.stat().st_mode) == 0o644

    # Pre-disk failure does not alter target or leave temp files.
    with pytest.raises(ValueError):
        tia._atomic_write_json(target, {"bad": "\ud800"})
    assert json.loads(target.read_text(encoding="utf-8")) == {"a": 3}
    assert list(target.parent.glob("*.tmp")) == []

    # Refuse symlink and directory overwrites.
    link = tmp_path / "link.json"
    link.symlink_to(target)
    with pytest.raises(ValueError):
        tia._atomic_write_json(link, {"a": 4})
    with pytest.raises(ValueError):
        tia._atomic_write_json(target.parent, {"a": 4})

    # Short-write loop and fsync on both file and directory fds.
    real_write = os.write
    real_fsync = os.fsync
    write_calls = []
    fsync_calls = []

    def short_write(fd, data):
        chunk = bytes(data[:3])
        write_calls.append(len(chunk))
        return real_write(fd, chunk)

    def track_fsync(fd):
        fsync_calls.append(fd)
        return real_fsync(fd)

    monkeypatch.setattr(os, "write", short_write)
    monkeypatch.setattr(os, "fsync", track_fsync)
    tia._atomic_write_json(target, {"short": "write-payload"})
    assert len(write_calls) > 1
    assert len(fsync_calls) == 2
    assert json.loads(target.read_text(encoding="utf-8")) == {"short": "write-payload"}

    # BaseException (KeyboardInterrupt) during replace unlinks temp file cleanly.
    def interrupt_replace(*args, **kwargs):
        raise KeyboardInterrupt("stop")

    monkeypatch.setattr(os, "replace", interrupt_replace)
    with pytest.raises(KeyboardInterrupt):
        tia._atomic_write_json(target, {"new": "value"})
    assert json.loads(target.read_text(encoding="utf-8")) == {"short": "write-payload"}
    assert list(target.parent.glob("*.tmp")) == []


def test_format_pack_and_run_sweep_guards():
    rendered = tia.format_entry_html(
        {"repo": "a/b", "number": "7"},
        {
            "title": "Fix \x00\u202e\u200b\ud800\u2028<tag> & \"q\"",
            "state": "open\x07\u2029",
        },
        "\x00\u200b",
        "open\x00 -> closed\u202e",
    )
    assert "Fix &lt;tag&gt; &amp; &quot;q&quot;" in rendered
    assert "Status: <b>open</b>" in rendered
    assert "Comments:" not in rendered
    assert "open -&gt; closed" in rendered
    for bad in ("\x00", "\x07", "\u200b", "\u202e", "\ud800", "\u2028", "\u2029"):
        assert bad not in rendered

    for bad_limit in (True, False, 0, -1, 1.5, "10", None):
        with pytest.raises(ValueError):
            tia.pack_messages(["hi"], limit=bad_limit)
    packed = tia.pack_messages(["a\x00\u202eb\nc", "d"], limit=20)
    assert packed == ["ab\nc\n\nd"]

    with pytest.raises(TypeError):
        tia.format_entry_html({"repo": "a/b", "number": 1}, "not-a-dict", "", "")
    with pytest.raises(TypeError):
        tia.pack_messages("not-a-sequence")
    for bad_batch in (True, False, 0, -2, 2.5):
        with pytest.raises(ValueError):
            tia.run_sweep([], {}, batch_size=bad_batch)
    with pytest.raises(TypeError):
        tia.run_sweep("bad", {})
    with pytest.raises(TypeError):
        tia.run_sweep([], [])

    new_state, chunks, dirty = tia.run_sweep(
        [{"repo": "a/b", "number": 1}],
        {"issue:a/b#1": {"state": "open", "comment_count": "corrupt"}},
        fetcher=lambda batch: {
            "issue:a/b#1": {
                "state": "open\u200b",
                "comment_count": 2,
                "updated_at": "t1\x00",
                "title": "ok",
            }
        },
    )
    assert new_state["issue:a/b#1"] == {
        "state": "open",
        "comment_count": 2,
        "updated_at": "t1",
    }
    assert chunks == []
    assert dirty is False


def test_main_end_to_end_real_tracked_and_interrupt(tmp_path, monkeypatch):
    tracked_path = REPO_ROOT / ".github" / "tracked-issues.json"
    state_path = tmp_path / "state.json"
    messages_path = tmp_path / "messages.json"
    meta_path = tmp_path / "messages.meta.json"

    # Seed corrupt regular state file; main() should recover to empty state.
    state_path.write_text('{"bad": NaN}', encoding="utf-8")
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda *a, **kw: SimpleNamespace(returncode=0, stdout="", stderr=""),
    )
    rc = tia.main(
        [
            "--tracked",
            str(tracked_path),
            "--state",
            str(state_path),
            "--messages-out",
            str(messages_path),
        ]
    )
    assert rc == 0
    assert json.loads(state_path.read_text(encoding="utf-8")) == {}
    assert json.loads(messages_path.read_text(encoding="utf-8")) == []
    assert json.loads(meta_path.read_text(encoding="utf-8")) == {
        "cache_dirty": False,
        "message_count": 0,
    }

    # Symlink tracked or state file fails loudly.
    real_tracked = tmp_path / "tracked.json"
    real_tracked.write_text('{"issue": []}', encoding="utf-8")
    sym_tracked = tmp_path / "sym-tracked.json"
    sym_tracked.symlink_to(real_tracked)
    with pytest.raises(OSError):
        tia.main(
            [
                "--tracked",
                str(sym_tracked),
                "--state",
                str(state_path),
                "--messages-out",
                str(messages_path),
            ]
        )

    sym_state = tmp_path / "sym-state.json"
    sym_state.symlink_to(state_path)
    with pytest.raises(OSError):
        tia.main(
            [
                "--tracked",
                str(real_tracked),
                "--state",
                str(sym_state),
                "--messages-out",
                str(messages_path),
            ]
        )

    # KeyboardInterrupt maps to exit code 130.
    def raise_interrupt(*args, **kwargs):
        raise KeyboardInterrupt()

    monkeypatch.setattr(tia, "run_sweep", raise_interrupt)
    assert (
        tia.main(
            [
                "--tracked",
                str(real_tracked),
                "--state",
                str(state_path),
                "--messages-out",
                str(messages_path),
            ]
        )
        == 130
    )
