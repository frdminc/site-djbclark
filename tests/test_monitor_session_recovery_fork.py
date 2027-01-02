"""Run the monitor's actual Inspect upstream step against offline GitHub fixtures."""

import json
import os
from pathlib import Path
import shutil
import subprocess

import pytest
import yaml

WORKFLOW = Path(__file__).resolve().parents[1] / ".github/workflows/monitor-session-recovery-fork.yml"
UPSTREAM = "sm1ee/paseo-session-recovery"
FORK_BRANCH = "fix/accept-newer-prereleases"

pytestmark = pytest.mark.skipif(
    any(shutil.which(tool) is None for tool in ("bash", "jq", "openssl")),
    reason="the workflow uses bash, jq and openssl",
)


def _inspect(tmp_path, pr, behind=1, owner="frdminc", rest_pr=None, rest_failure=False):
    wf = yaml.safe_load(WORKFLOW.read_text())
    step = next(s for s in wf["jobs"]["check"]["steps"] if s.get("id") == "inspect")
    output = tmp_path / "output"
    calls = tmp_path / "calls"
    # The shell functions handle every network invocation; unexpected requests
    # fail instead of reaching the network. Execute exactly the YAML step body.
    mock_commands = r'''
gh() {
  printf '%s\n' "$*" >> "$FIXTURE_CALLS"
  case "$1 $2" in
    'pr view') printf '%s\n' "$FIXTURE_PR" ;;
    "api repos/sm1ee/paseo-session-recovery/compare/main...${FIXTURE_OWNER}:paseo-session-recovery:fix/accept-newer-prereleases")
      printf '{"behind_by":%s}\n' "$FIXTURE_BEHIND" ;;
    'api repos/sm1ee/paseo-session-recovery/commits/main') printf '%040d\n' 1 ;;
    *) echo 'unexpected gh call' >&2; return 1 ;;
  esac
}
curl() {
  printf 'curl %s\n' "$*" >> "$FIXTURE_CALLS"
  if [[ "$*" != "--disable --fail --silent --show-error --proto =https --max-time 30 --header Accept: application/vnd.github+json https://api.github.com/repos/sm1ee/paseo-session-recovery/pulls/14" ]]; then
    echo 'unexpected curl call' >&2
    return 1
  fi
  if [[ "$FIXTURE_REST_FAILURE" == 1 ]]; then
    echo 'fixture HTTP failure' >&2
    return 22
  fi
  printf '%s\n' "$FIXTURE_REST_PR"
}
'''
    env = dict(os.environ)
    env.update({k: str(v) for k, v in wf["env"].items()})
    env.update(
        FIXTURE_PR=json.dumps(pr),
        FIXTURE_REST_PR=json.dumps(_rest_open_pr(owner) if rest_pr is None else rest_pr),
        FIXTURE_REST_FAILURE="1" if rest_failure else "0",
        FIXTURE_BEHIND=str(behind),
        FIXTURE_OWNER=owner,
        FIXTURE_CALLS=str(calls),
        GITHUB_OUTPUT=str(output),
        GITHUB_REPOSITORY="fixture/repo",
        GITHUB_WORKFLOW="Fixture monitor",
        GITHUB_RUN_ID="42",
    )
    result = subprocess.run(
        ["bash", "-c", mock_commands + step["run"]],
        env=env,
        text=True,
        capture_output=True,
        timeout=20,
        check=False,
    )
    return result, output.read_text() if output.exists() else "", calls.read_text().splitlines()


def _open_pr():
    # GraphQL exposes these nullable fields, but the monitor must not depend on them.
    return {
        "state": "OPEN",
        "mergeable": "MERGEABLE",
        "headRepository": None,
        "headRepositoryOwner": None,
        "headRefName": FORK_BRANCH,
    }


def _rest_open_pr(owner="frdminc"):
    # Selected fields from the public REST response for PR #14, observed 2026-12-31.
    # Use the same schema for hypothetical future-owner and malformed identity fixtures.
    return {
        "number": 14,
        "state": "open",
        "merged": False,
        "mergeable": True,
        "head": {
            "ref": FORK_BRANCH,
            "label": f"{owner}:{FORK_BRANCH}",
            "repo": {
                "name": "paseo-session-recovery",
                "full_name": f"{owner}/paseo-session-recovery",
                "owner": {"login": owner},
                "fork": True,
            },
            "sha": "109db52766c7e170158092de0ddbd90f66d38ad5",
        },
        "base": {"ref": "main", "repo": {"full_name": UPSTREAM}},
    }


def test_open_monitor_uses_transferred_fork_in_api_link_and_guidance(tmp_path):
    result, out, calls = _inspect(tmp_path, _open_pr())
    assert result.returncode == 0, result.stderr
    assert len(calls) == 4
    assert calls[0] == f"pr view 14 --repo {UPSTREAM} --json state,mergeCommit,mergeable"
    assert calls[1].endswith(f"https://api.github.com/repos/{UPSTREAM}/pulls/14")
    assert calls[1].startswith("curl ")
    assert calls[2] == f"api repos/{UPSTREAM}/compare/main...frdminc:paseo-session-recovery:{FORK_BRANCH}"
    assert "event=behind\n" in out
    assert f"https://github.com/{UPSTREAM}/compare/main...frdminc:paseo-session-recovery:{FORK_BRANCH}" in out
    assert f"gh repo sync frdminc/paseo-session-recovery; rebase {FORK_BRANCH}" in out


def test_owner_is_derived_not_statically_replaced(tmp_path):
    result, out, calls = _inspect(
        tmp_path, _open_pr(), owner="future-owner"
    )
    assert result.returncode == 0, result.stderr
    assert calls[2] == f"api repos/{UPSTREAM}/compare/main...future-owner:paseo-session-recovery:{FORK_BRANCH}"
    assert "gh repo sync future-owner/paseo-session-recovery" in out


def test_up_to_date_fork_does_not_notify(tmp_path):
    result, out, _ = _inspect(tmp_path, _open_pr(), behind=0)
    assert result.returncode == 0, result.stderr
    assert out == "event=\nkey=\n"


@pytest.mark.parametrize(
    "path,value",
    [
        (("number",), 15),
        (("state",), "closed"),
        (("merged",), True),
        (("base", "repo", "full_name"), "other/paseo-session-recovery"),
        (("base", "ref"), "other-branch"),
        (("head", "repo", "owner"), None),
        (("head", "repo", "owner", "login"), "invalid/owner"),
        (("head", "repo", "owner", "login"), "good\nextra"),
        (("head", "repo", "owner", "login"), "good\n"),
        (("head", "repo"), None),
        (("head", "repo", "name"), "other-repo"),
        (("head", "repo", "name"), "paseo-session-recovery\n"),
        (("head", "repo", "full_name"), "other/paseo-session-recovery"),
        (("head", "repo", "fork"), False),
        (("head", "ref"), "other-branch"),
        (("head", "ref"), FORK_BRANCH + "\n"),
        (("head", "label"), f"other:{FORK_BRANCH}"),
    ],
)
def test_invalid_or_missing_rest_identity_fails_before_compare(tmp_path, path, value):
    rest_pr = _rest_open_pr()
    target = rest_pr
    for key in path[:-1]:
        target = target[key]
    target[path[-1]] = value
    result, out, calls = _inspect(tmp_path, _open_pr(), rest_pr=rest_pr)
    assert result.returncode != 0
    assert out == ""
    assert len(calls) == 2
    assert calls[0].startswith("pr view ")
    assert calls[1].endswith(f"https://api.github.com/repos/{UPSTREAM}/pulls/14")
    assert calls[1].startswith("curl ")


def test_rest_transport_failure_is_visible_and_prevents_compare(tmp_path):
    result, out, calls = _inspect(tmp_path, _open_pr(), rest_failure=True)
    assert result.returncode != 0
    assert out == ""
    assert len(calls) == 2
    assert "could not read upstream PR head from REST" in result.stdout


def test_closed_pr_with_deleted_fork_still_notifies(tmp_path):
    pr = {"state": "CLOSED", "headRepository": None, "headRepositoryOwner": None}
    result, out, calls = _inspect(tmp_path, pr)
    assert result.returncode == 0, result.stderr
    assert len(calls) == 1
    assert "event=closed\n" in out
    assert "stays pinned to its current fork" in out
