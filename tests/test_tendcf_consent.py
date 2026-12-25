"""Tests for .github/scripts/tendcf-consent/consent.py (the tendcf consent gate)."""

import importlib.util
import json
import os
import pathlib
import re
import shutil
import subprocess

import pytest

ROOT = pathlib.Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location(
    "consent", ROOT / ".github/scripts/tendcf-consent/consent.py"
)
consent = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(consent)


def run(repo, *args):
    return subprocess.run(
        ["git", "-C", str(repo), *args], check=True, capture_output=True, text=True
    ).stdout.strip()


def commit(repo, files, msg="c"):
    for rel, text in files.items():
        p = repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
    run(repo, "add", "-A")
    run(repo, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", msg)
    return run(repo, "rev-parse", "HEAD")


def rev40(short):
    return (short * 40)[:40]


def lock(**nodes):
    nodes = {k: rev40(v) for k, v in nodes.items()}
    return json.dumps(
        {
            "nodes": {
                "root": {"inputs": {k: k for k in nodes}},
                **{
                    k: {
                        "locked": {
                            "type": "github",
                            "owner": "NixOS" if k == "nixpkgs" else "o",
                            "repo": k,
                            "rev": rev,
                            "narHash": "sha256-" + rev,
                        }
                    }
                    for k, rev in nodes.items()
                },
            },
            "root": "root",
        }
    )


@pytest.fixture
def repo(tmp_path):
    run(tmp_path, "init", "-q", "-b", "master")
    commit(
        tmp_path,
        {
            "nixos/flake.nix": "{ }\n",
            "nixos/flake.lock": lock(nixpkgs="a1", other="b1"),
            "nixos/vps-primary/configuration.nix": "{ }\n",
            "nixos/modules/cfengine-tendcf.nix": "{ }\n",
            "README.md": "x\n",
        },
        "base",
    )
    return tmp_path


def touched(repo, mode, files):
    base = run(repo, "rev-parse", "HEAD")
    head = commit(repo, files)
    return consent.touches(str(repo), base, head, mode)


def test_unrelated_change_does_not_touch(repo):
    assert (
        touched(
            repo,
            "pr",
            {"README.md": "y\n", "nixos/vps-primary/configuration.nix": "{ a = 1; }\n"},
        )
        == []
    )


@pytest.mark.parametrize(
    "path",
    [
        "nixos/modules/cfengine-tendcf.nix",
        "nixos/pkgs/cfengine-tendcf.nix",
        ".github/workflows/nixos-cfengine-build.yml",
        ".github/workflows/tendcf-consent.yml",
        ".github/scripts/tendcf-consent/run.sh",
    ],
)
def test_tendcf_files_touch(repo, path):
    assert touched(repo, "push", {path: "changed\n"})


def test_host_line_setting_the_option_touches(repo):
    r = touched(
        repo,
        "push",
        {
            "nixos/vps-primary/configuration.nix": "{ services.cfengine-tendcf.enable = true; }\n"
        },
    )
    assert r and "configuration.nix" in r[0]


def test_lock_counts_in_pr_only(repo):
    new = {"nixos/flake.lock": lock(nixpkgs="a2", other="b1")}
    assert touched(repo, "pr", new)
    assert (
        touched(repo, "push", {"nixos/flake.lock": lock(nixpkgs="a3", other="b1")})
        == []
    )


def test_flake_nix_counts_in_pr_but_only_by_line_in_push(repo):
    assert touched(repo, "pr", {"nixos/flake.nix": "{ a = 1; }\n"})
    assert touched(repo, "push", {"nixos/flake.nix": "{ a = 2; }\n"}) == []
    assert touched(
        repo, "push", {"nixos/flake.nix": "{ m = ./modules/cfengine-tendcf.nix; }\n"}
    )


def test_authority_reduces_lock_and_diffs_moved_input(repo):
    base = run(repo, "rev-parse", "HEAD")
    head = commit(
        repo,
        {
            "nixos/flake.lock": lock(nixpkgs="a2", other="b2", fresh="c1"),
            "nixos/vps-primary/configuration.nix": "{ a = 1; }\n",
        },
    )
    calls = []

    def fake_fetch(url, old, new, token):
        calls.append((url, old, new))
        return " f | 1 +\n", "diff --git a/f b/f\n+x\n"

    text, summary, complete = consent.build_authority(
        str(repo), base, head, fetch=fake_fetch
    )
    assert complete
    assert calls == [
        ("https://github.com/o/other.git", rev40("b1"), rev40("b2"))
    ]  # nixpkgs is not diffed
    assert f"| other | moved | github | {rev40('b1')} -> {rev40('b2')} |" in text
    assert "| fresh | added |" in text
    assert "nixpkgs is not diffed" in text
    assert "+x" in text and "configuration.nix" in text
    assert "lock moved: fresh, nixpkgs, other" in summary


def test_authority_is_incomplete_when_a_fetch_fails(repo):
    base = run(repo, "rev-parse", "HEAD")
    head = commit(repo, {"nixos/flake.lock": lock(nixpkgs="a1", other="b2")})

    def broken(url, old, new, token):
        raise RuntimeError("no route")

    text, _, complete = consent.build_authority(str(repo), base, head, fetch=broken)
    assert not complete and "AUTHORITY INCOMPLETE" in text


def test_artifact_orders_blocks_and_ends_with_question(tmp_path):
    (tmp_path / "authority.md").write_text("auth body\n")
    (tmp_path / "authority.md.summary").write_text("1 file changed\n")
    (tmp_path / "summary-base.json").write_text(
        '{"enable":false,"execd":{"enable":false},"package":"/p1","version":"1"}\n'
    )
    (tmp_path / "summary-head.json").write_text(
        '{"enable":false,"execd":{"enable":false},"package":"/p2","version":"1"}\n'
    )
    (tmp_path / "checks.txt").write_text("check 1: PASS\ncheck 2: PASS\n")
    (tmp_path / "effect.txt").write_text("hello: 1 -> 2\n")
    text, ok = consent.build_artifact(str(tmp_path), "vps-primary", "a" * 40, "b" * 40)
    assert ok
    assert (
        text.index("## AUTHORITY")
        < text.index("## SUMMARY")
        < text.index("## EFFECT")
        < text.index("## Question")
    )
    assert text.rstrip().endswith("Approve?")
    assert '-  "package": "/p1"' in text and '+  "package": "/p2"' in text


def test_artifact_flags_failed_check(tmp_path):
    (tmp_path / "checks.txt").write_text("check 1: FAIL x\n")
    text, ok = consent.build_artifact(str(tmp_path), "vps-primary", "a" * 40, "b" * 40)
    assert not ok and "do not approve" in text


def test_push_check_flags_direct_commit_and_passes_pr_commit(repo):
    before = run(repo, "rev-parse", "HEAD")
    direct = commit(repo, {"nixos/pkgs/cfengine-tendcf.nix": "{ 1 }\n"}, "direct")
    via_pr = commit(repo, {"nixos/pkgs/cfengine-tendcf.nix": "{ 2 }\n"}, "via pr")
    other = commit(repo, {"README.md": "z\n"}, "doc")
    slugs = {via_pr: ["https://github.com/o/r/pull/9"]}
    commits, offenders = consent.push_offenders(
        str(repo),
        "o/r",
        before,
        other,
        find_prs=lambda slug, sha, branch: slugs.get(sha, []),
    )
    assert commits == [direct, via_pr, other]
    assert [c for c, _ in offenders] == [direct]


def test_merged_prs_ignores_unmerged_and_retries():
    merged = "2026-10-31T00:00:00Z"
    answers = iter(
        [
            json.dumps(
                [{"html_url": "u1", "merged_at": None, "base": {"ref": "master"}}]
            ),
            json.dumps(
                [
                    {
                        "html_url": "other",
                        "merged_at": merged,
                        "base": {"ref": "deploy"},
                    },
                    {"html_url": "u2", "merged_at": merged, "base": {"ref": "master"}},
                ]
            ),
        ]
    )

    def fake_run(argv, **kw):
        return subprocess.CompletedProcess(argv, 0, stdout=next(answers), stderr="")

    sleeps = []
    assert consent.merged_prs("o/r", "abc", run=fake_run, sleep=sleeps.append) == ["u2"]
    assert sleeps == [10]


# ---- review round 2 (Fable F1-F11) ---------------------------------------------------------


def test_line_match_includes_tendcf_rename_path(repo):
    # F1: a renamed copy of the package that drops every "cfengine" literal still says tendcf.
    assert touched(
        repo,
        "push",
        {
            "nixos/vps-primary/configuration.nix": "{ imports = [ ../pkgs/tendcf.nix ]; }\n"
        },
    )


def test_nix_changed_covers_all_of_nixos_and_gate_files(repo):
    # F1: the hard checks do not depend on the diff text.
    def nc(files):
        base = run(repo, "rev-parse", "HEAD")
        head = commit(repo, files)
        return consent.nix_changed(str(repo), base, head)

    assert not nc({"README.md": "q\n"})
    assert nc({"nixos/vps-primary/configuration.nix": "{ x = 1; }\n"})
    assert nc({"nixos/flake.lock": lock(nixpkgs="a9", other="b1")})
    assert nc({".github/scripts/tendcf-consent/run.sh": "#\n"})


def test_decide_writes_both_outputs(repo, tmp_path, monkeypatch):
    out = tmp_path / "out"
    monkeypatch.setenv("GITHUB_OUTPUT", str(out))
    base = run(repo, "rev-parse", "HEAD")
    head = commit(repo, {"nixos/vps-primary/configuration.nix": "{ x = 1; }\n"})
    rc = consent.main(
        ["decide", "--mode", "pr", "--repo", str(repo), "--base", base, "--head", head]
    )
    assert rc == 0
    assert out.read_text().split() == ["touches=false", "nix_changed=true"]


CHECK1 = ROOT / ".github/scripts/tendcf-consent/check1.nix"
RUN_SH = ROOT / ".github/scripts/tendcf-consent/run.sh"


def test_check1_nix_scans_every_channel():
    # Static guard on the Nix source: which attributes the scan reads. The behaviour of the
    # expression itself is only provable where Nix runs (CI, or the gated test below).
    nix = CHECK1.read_text()
    assert nix.lstrip().splitlines()[-1] == "}" and "\nconfig:\nlet\n" in nix
    for needle in (
        "systemd.units",  # F2 (existing) rendered units
        "systemd.packages",
        "systemd.user.services",  # F3
        "systemd.user.timers",
        "systemd.user.units",
        "services.cron.systemCronJobs",
        "config.system.activationScripts",  # F2
        "config.boot.postBootCommands",
        "systemd.tmpfiles.rules",
        "config.environment.etc",
        '"systemd/"',
        "/lib/systemd/system",  # F5: the unit text a package ships
        "builtins.readFile",
        "cf-(execd|agent)",
        "cfengine|tendcf",
    ):
        assert needle in nix, needle
    for key in ("hits", "rawHits", "packageHits", "scriptHits", "scanned"):
        assert f"{key} =" in nix, key


def test_check1_nix_is_applied_to_the_whole_config():
    sh = RUN_SH.read_text()
    assert '#nixosConfigurations.$HOST.config" \\\n' in sh
    assert "config.systemd" not in sh


def check1_condition():
    m = re.search(r"jq -e '([^']*execdUnitPresent[^']*)'", RUN_SH.read_text())
    assert m, "hard check 1 jq condition not found in run.sh"
    return m.group(1)


def check1_passes(result):
    r = subprocess.run(
        ["jq", "-e", check1_condition()],
        input=json.dumps(result),
        capture_output=True,
        text=True,
    )
    assert r.returncode in (0, 1), r.stderr
    return r.returncode == 0


CLEAN = {
    "execdUnitPresent": False,
    "hits": [],
    "rawHits": [],
    "packageHits": [],
    "scriptHits": [],
    "scanned": {
        "services": 9,
        "units": 30,
        "activationScripts": 6,
        "etc": 40,
        "packageFiles": 200,
    },
}


def require_tool(name):
    """Skip when `name` is missing, except in the CI job that sets TENDCF_REQUIRE_TOOLS: there a
    missing tool is a failure, so a skip cannot hide that the check never ran."""
    if shutil.which(name) is None:
        if os.environ.get("TENDCF_REQUIRE_TOOLS"):
            pytest.fail(f"{name} is required (TENDCF_REQUIRE_TOOLS is set) but not installed")
        pytest.skip(f"{name} not installed")


def test_check1_decision_fails_on_every_hit_channel_and_on_a_vacuous_scan():
    require_tool("jq")
    hit = [{"unit": "x", "why": "names cf-execd or cf-agent"}]
    assert check1_passes(CLEAN)
    for key in ("hits", "rawHits", "packageHits", "scriptHits"):
        assert not check1_passes({**CLEAN, key: hit}), key
    assert not check1_passes({**CLEAN, "execdUnitPresent": True})
    # F2/F5 non-vacuity: a scan that saw nothing (or a result missing a channel) cannot pass.
    for k in ("services", "units", "activationScripts", "etc"):
        assert not check1_passes({**CLEAN, "scanned": {**CLEAN["scanned"], k: 0}}), k
    assert not check1_passes({**CLEAN, "scanned": {}})
    without = {k: v for k, v in CLEAN.items() if k != "scriptHits"}
    assert not check1_passes(without)


def test_check1_decision_allows_zero_package_files():
    # B5: a host whose packages ship no unit files is valid; a read failure aborts the eval.
    require_tool("jq")
    assert check1_passes({**CLEAN, "scanned": {**CLEAN["scanned"], "packageFiles": 0}})


@pytest.mark.parametrize(
    "scanned",
    [
        {**CLEAN["scanned"], "extra": 1},
        {k: v for k, v in CLEAN["scanned"].items() if k != "packageFiles"},
        {**CLEAN["scanned"], "packageFiles": "7"},
        {**CLEAN["scanned"], "services": "9"},
        {**CLEAN["scanned"], "etc": [40]},
        {**CLEAN["scanned"], "units": None},
        {**CLEAN["scanned"], "packageFiles": -1},
        {**CLEAN["scanned"], "packageFiles": 1.5},
        {"services": 9, "units": 30, "activationScripts": 6, "etc": 40, "other": 2},
        list(CLEAN["scanned"].values()),
        "scanned",
        None,
    ],
)
def test_check1_decision_rejects_a_malformed_scanned_object(scanned):
    # B6: exact keys, non-negative integer values (jq orders arrays and strings above numbers).
    require_tool("jq")
    assert not check1_passes({**CLEAN, "scanned": scanned})


def _check1_run(root, config):
    cfg = root / "cfg.json"
    cfg.write_text(json.dumps(config))
    expr = f"(import {CHECK1}) (builtins.fromJSON (builtins.readFile {cfg}))"
    return subprocess.run(
        [
            "nix",
            "eval",
            "--impure",
            "--json",
            "--extra-experimental-features",
            "nix-command",
            "--expr",
            expr,
        ],
        capture_output=True,
        text=True,
        timeout=300,
    )


def _check1_eval(root, config):
    r = _check1_run(root, config)
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout)


def _write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return path


CLEAN_UNIT = "[Service]\nExecStart=/bin/true\n"
BAD = "/run/current-system/sw/bin/cf-agent -K"
BAD_UNIT = "[Service]\nExecStart=" + BAD + "\n"
# ok.service, its drop-in, a symlink to it, a symlink into share/, one packaged user unit.
CLEAN_PACKAGE_FILES = 5


def _fake_config(root):
    """A minimal `config` whose one systemd package is root/pkg. Each caller passes a directory
    of its own: the package is built there and nothing is shared between cases."""
    pkg = root / "pkg"
    system = pkg / "lib/systemd/system"
    _write(system / "ok.service", CLEAN_UNIT)
    _write(system / "ok.service.d/override.conf", "[Service]\nNice=1\n")
    (system / "alias.service").symlink_to("ok.service")
    _write(pkg / "share/clean.service", CLEAN_UNIT)
    (system / "linked.service").symlink_to("../../../share/clean.service")
    _write(pkg / "lib/systemd/user/u.service", CLEAN_UNIT)
    return {
        "systemd": {
            "services": {
                "a": {"script": "echo hi", "serviceConfig": {"ExecStart": "/bin/true"}}
            },
            "timers": {},
            "units": {"a.service": {"text": CLEAN_UNIT}},
            "user": {"services": {}, "timers": {}, "units": {}},
            "packages": [{"pname": "pkg", "outPath": str(pkg)}],
            "tmpfiles": {"rules": ["d /var/x 0755 root root -"]},
        },
        "system": {"activationScripts": {"users": "echo users", "script": "ignored"}},
        "boot": {"postBootCommands": ""},
        "services": {"cron": {"systemCronJobs": []}},
        "environment": {"etc": {"issue": {"target": "issue", "text": "hi"}}},
    }


def _setter(path, value):
    def apply(cfg, pkg):
        d = cfg
        for k in path[:-1]:
            d = d[k]
        d[path[-1]] = value

    return apply


def _internal_symlink(cfg, pkg):
    _write(pkg / "share/evil.service", BAD_UNIT)
    (pkg / "lib/systemd/system/evil.service").symlink_to("../../../share/evil.service")


def _external_symlink(cfg, pkg):
    target = _write(pkg.parent / "outside/evil.service", BAD_UNIT)
    (pkg / "lib/systemd/system/evil.service").symlink_to(target)


def _symlinked_drop_in(cfg, pkg):
    _write(pkg / "share/evil.conf", "[Service]\nExecStartPre=" + BAD + "\n")
    drop = pkg / "lib/systemd/system/ok.service.d"
    (drop / "evil.conf").symlink_to("../../../../share/evil.conf")


# case name -> (hit channel, mutation of (config, package directory))
POISONED = {
    "activationScripts string": (
        "scriptHits",
        _setter(["system", "activationScripts", "x"], BAD),
    ),
    "activationScripts text": (
        "scriptHits",
        _setter(["system", "activationScripts", "x"], {"text": BAD, "deps": []}),
    ),
    "postBootCommands": ("scriptHits", _setter(["boot", "postBootCommands"], BAD)),
    "tmpfiles": (
        "scriptHits",
        _setter(["systemd", "tmpfiles", "rules"], ["f /x - - - - " + BAD]),
    ),
    "cron": (
        "scriptHits",
        _setter(["services", "cron", "systemCronJobs"], ["* * * * * root " + BAD]),
    ),
    "etc systemd text": (
        "rawHits",
        _setter(
            ["environment", "etc", "u"],
            {"target": "systemd/system/u.service", "text": "ExecStart=" + BAD},
        ),
    ),
    "etc systemd target": (
        "rawHits",
        _setter(
            ["environment", "etc", "u"],
            {"target": "systemd/system/cf-execd.service", "text": ""},
        ),
    ),
    "user service": (
        "hits",
        _setter(["systemd", "user", "services", "u"], {"script": BAD}),
    ),
    "user timer": (
        "hits",
        _setter(["systemd", "user", "timers", "u"], {"serviceConfig": {"ExecStart": BAD}}),
    ),
    "user unit": (
        "rawHits",
        _setter(["systemd", "user", "units", "u.service"], {"text": BAD}),
    ),
    "shipped unit text": (
        "packageHits",
        lambda cfg, pkg: _write(pkg / "lib/systemd/system/helpers.service", BAD_UNIT),
    ),
    "shipped drop-in": (
        "packageHits",
        lambda cfg, pkg: _write(
            pkg / "lib/systemd/system/ok.service.d/evil.conf",
            "[Service]\nExecStartPre=" + BAD + "\n",
        ),
    ),
    "shipped user unit": (
        "packageHits",
        lambda cfg, pkg: _write(pkg / "lib/systemd/user/evil.service", BAD_UNIT),
    ),
    "shipped user drop-in": (
        "packageHits",
        lambda cfg, pkg: _write(
            pkg / "lib/systemd/user/u.service.d/evil.conf",
            "[Service]\nExecStartPre=" + BAD + "\n",
        ),
    ),
    "symlink into the package": ("packageHits", _internal_symlink),
    "symlink outside the package": ("packageHits", _external_symlink),
    "symlinked drop-in": ("packageHits", _symlinked_drop_in),
}


def _broken_link(cfg, pkg):
    (pkg / "lib/systemd/system/gone.service").symlink_to("nowhere.service")


def _link_cycle(cfg, pkg):
    system = pkg / "lib/systemd/system"
    (system / "a.service").symlink_to("b.service")
    (system / "b.service").symlink_to("a.service")


def _link_to_directory(cfg, pkg):
    (pkg / "lib/systemd/system/dir.service").symlink_to("ok.service.d")


def _special_file(cfg, pkg):
    os.mkfifo(pkg / "lib/systemd/system/pipe.service")


# Entries that cannot be read as text must fail the evaluation, never be skipped.
UNREADABLE = {
    "broken symlink": _broken_link,
    "symlink cycle": _link_cycle,
    "symlink to a directory": _link_to_directory,
    "special file": _special_file,
}


def test_check1_nix_clean_fixture_passes_and_counts_every_packaged_file(tmp_path):
    require_tool("nix")
    clean = _check1_eval(tmp_path, _fake_config(tmp_path))
    assert (
        clean["hits"]
        == clean["rawHits"]
        == clean["packageHits"]
        == clean["scriptHits"]
        == []
    )
    assert clean["execdUnitPresent"] is False
    assert clean["scanned"]["packageFiles"] == CLEAN_PACKAGE_FILES
    assert all(v > 0 for v in clean["scanned"].values())


@pytest.mark.parametrize("name", sorted(POISONED))
def test_check1_nix_flags_each_channel(tmp_path, name):
    # One directory per case: the package built by _fake_config is never shared, so a poisoned
    # file from one case cannot leak into another or into the clean case above.
    require_tool("nix")
    channel, mutate = POISONED[name]
    cfg = _fake_config(tmp_path)
    mutate(cfg, tmp_path / "pkg")
    assert _check1_eval(tmp_path, cfg)[channel], name


@pytest.mark.parametrize("name", sorted(UNREADABLE))
def test_check1_nix_fails_closed_on_an_unreadable_packaged_entry(tmp_path, name):
    require_tool("nix")
    cfg = _fake_config(tmp_path)
    UNREADABLE[name](cfg, tmp_path / "pkg")
    r = _check1_run(tmp_path, cfg)
    assert r.returncode != 0, f"{name}: eval succeeded with {r.stdout}"


def test_push_nix_changed_without_a_lock_or_cfengine_word(repo):
    # F1: the audit's counter-example, a non-lock nixos/ change whose text hides the binary
    # name, was green on a push because only the lock triggered the hard checks.
    before = run(repo, "rev-parse", "HEAD")
    head = commit(
        repo,
        {
            "nixos/vps-primary/configuration.nix": '{ systemd.services.r.script = "cf-" + "agent"; }\n'
        },
    )
    assert consent.touches(str(repo), before, head, "push") == []
    assert consent.push_nix_changed(str(repo), before, head)


def test_push_nix_changed_covers_nix_files_lock_and_gate_files_only(repo):
    start = run(repo, "rev-parse", "HEAD")

    def pushed(files):
        before = run(repo, "rev-parse", "HEAD")
        head = commit(repo, files)
        return consent.push_nix_changed(str(repo), before, head)

    assert not pushed({"README.md": "q\n"})
    assert pushed({"nixos/flake.lock": lock(nixpkgs="a8", other="b1")})
    assert pushed({"nixos/new.nix": "{ }\n"})
    assert pushed({".github/workflows/tendcf-consent.yml": "#\n"})
    assert pushed({".github/scripts/tendcf-consent/check1.nix": "#\n"})
    # A whole range: the nixos/ change is not in the last commit.
    commit(repo, {"nixos/vps-primary/configuration.nix": "{ y = 1; }\n"}, "nix")
    head = commit(repo, {"README.md": "later\n"}, "doc")
    assert consent.push_nix_changed(str(repo), start, head)
    assert not consent.push_nix_changed(str(repo), run(repo, "rev-parse", "HEAD"), head)


def test_push_nix_changed_force_push_uses_the_same_fallback_as_pushed_commits(repo):
    # `before` unknown (zeros, or gone from history): the last FALLBACK_COMMITS first-parent
    # commits are the range, so an earlier nixos/ change in them still triggers the checks.
    commit(repo, {"nixos/vps-primary/configuration.nix": "{ z = 1; }\n"}, "nix")
    head = commit(repo, {"README.md": "z\n"}, "doc")
    assert consent.push_nix_changed(str(repo), "0" * 40, head)
    assert consent.push_nix_changed(str(repo), "f" * 40, head)
    assert consent.push_nix_changed(str(repo), "", head)
    # Older than the fallback window and with no nixos/ change in it: nothing to run.
    for i in range(consent.FALLBACK_COMMITS):
        head = commit(repo, {"README.md": f"{i}\n"}, f"doc{i}")
    assert not consent.push_nix_changed(str(repo), "0" * 40, head)


def test_nix_changed_command_writes_output(repo, tmp_path, monkeypatch):
    out = tmp_path / "out"
    monkeypatch.setenv("GITHUB_OUTPUT", str(out))
    before = run(repo, "rev-parse", "HEAD")
    head = commit(repo, {"nixos/vps-primary/configuration.nix": "{ x = 1; }\n"})
    args = ["nix-changed", "--repo", str(repo), "--before", before, "--sha", head]
    assert consent.main(args) == 0
    assert (
        consent.main(
            ["nix-changed", "--repo", str(repo), "--before", head, "--sha", head]
        )
        == 0
    )
    assert out.read_text().split() == ["nix_changed=true", "nix_changed=false"]


def test_push_job_runs_hard_checks_when_nixos_or_gate_files_changed():
    # F1: static guard on the workflow wiring.
    wf = (ROOT / ".github/workflows/tendcf-consent.yml").read_text()
    assert 'consent.py" nix-changed' in wf
    assert "lock-changed" not in wf and "lock_changed" not in wf
    assert wf.count("steps.nix.outputs.nix_changed == 'true'") == 2
    assert 'run.sh" export-head' in wf and 'run.sh" checks' in wf


@pytest.mark.parametrize("checks", ["", "check 2: PASS\n", "check 1: PASS\n"])
def test_artifact_flags_missing_or_partial_checks(tmp_path, checks):
    # F4
    (tmp_path / "authority.md").write_text("a\n")
    (tmp_path / "summary-base.json").write_text("{}\n")
    (tmp_path / "summary-head.json").write_text("{}\n")
    (tmp_path / "effect.txt").write_text("x\n")
    (tmp_path / "checks.txt").write_text(checks)
    text, ok = consent.build_artifact(str(tmp_path), "vps-primary", "a" * 40, "b" * 40)
    assert not ok and "do not approve" in text


def test_merged_pr_must_target_the_default_branch():
    # F5
    merged = "2026-10-31T00:00:00Z"
    body = json.dumps(
        [{"html_url": "u", "merged_at": merged, "base": {"ref": "deploy-vps-primary"}}]
    )

    def fake_run(argv, **kw):
        return subprocess.CompletedProcess(argv, 0, stdout=body, stderr="")

    assert consent.merged_prs("o/r", "abc", "master", attempts=1, run=fake_run) == []
    assert consent.merged_prs(
        "o/r", "abc", "deploy-vps-primary", attempts=1, run=fake_run
    ) == ["u"]


@pytest.mark.parametrize(
    "url,old,new",
    [
        ("https://github.com/o/r.git", "--upload-pack=touch /tmp/x", rev40("b2")),
        ("https://github.com/o/r.git", rev40("b1"), "b2"),
        ("/local/path", rev40("b1"), rev40("b2")),
        ("ext::sh -c id", rev40("b1"), rev40("b2")),
    ],
)
def test_malformed_lock_strings_never_reach_git(url, old, new):
    # F6
    assert not consent.valid_input(url, old, new)
    with pytest.raises(RuntimeError):
        consent.clone_diff(url, old, new, None)


def test_authority_incomplete_on_malformed_lock_rev(repo):
    base = run(repo, "rev-parse", "HEAD")
    bad = json.loads(lock(nixpkgs="a1", other="b2"))
    bad["nodes"]["other"]["locked"]["rev"] = "--upload-pack=x"
    head = commit(repo, {"nixos/flake.lock": json.dumps(bad)})

    def never(*a):
        raise AssertionError("fetch must not be called")

    text, _, complete = consent.build_authority(str(repo), base, head, fetch=never)
    assert not complete and "unexpected rev or url" in text


def test_token_goes_to_env_not_argv():
    # F6: only github.com gets the token, and only through GIT_CONFIG_* in the environment.
    env = consent.git_env("https://github.com/o/r.git", "sekret")
    assert env["GIT_CONFIG_COUNT"] == "1"
    assert env["GIT_CONFIG_KEY_0"] == "http.https://github.com/.extraheader"
    assert "AUTHORIZATION: basic" in env["GIT_CONFIG_VALUE_0"]
    other = consent.git_env("https://forgejo.mit.edu/o/r.git", "sekret")
    assert other.get("GIT_CONFIG_KEY_0") != "http.https://github.com/.extraheader"
    src = (ROOT / ".github/scripts/tendcf-consent/consent.py").read_text()
    assert "extraheader=AUTHORIZATION" not in src


def test_force_push_falls_back_to_recent_first_parent_commits(repo):
    # F11: an unknown `before` examines more than the head commit.
    direct = commit(repo, {"nixos/pkgs/cfengine-tendcf.nix": "{ 1 }\n"}, "direct")
    head = commit(repo, {"README.md": "z\n"}, "doc")
    commits, offenders = consent.push_offenders(
        str(repo), "o/r", "0" * 40, head, find_prs=lambda *a: []
    )
    assert direct in commits and head in commits
    assert direct in [c for c, _ in offenders]
    assert consent.pushed_commits(str(repo), "f" * 40, head)[-1] == head


# ---- hardening guards ----------------------------------------------------------------------


def _join(*parts):
    return "".join(parts)


def test_read_and_artifact_fail_closed_on_symlink_fifo_oversize_and_controls(tmp_path):
    target = tmp_path / "secret.txt"
    target.write_text("leaked\n", encoding="utf-8")
    link = tmp_path / "link.txt"
    link.symlink_to(target)
    assert consent.read(str(link)) == "(not produced)"

    fifo = tmp_path / "pipe.txt"
    os.mkfifo(fifo)
    assert consent.read(str(fifo)) == "(not produced)"

    sub = tmp_path / "sub"
    sub.mkdir()
    assert consent.read(str(sub)) == "(not produced)"

    for bad_char in ("\x85", "\u2028", "\u2029", "\u202e", "\ud800", "\n"):
        assert consent.read(str(tmp_path / f"bad{bad_char}name")) == "(not produced)"

    dfd = consent._open_dir_nofollow(str(tmp_path))
    try:
        big = tmp_path / "big.txt"
        big.write_text("x" * 64, encoding="utf-8")
        assert consent._read_in_dir(dfd, "big.txt", max_bytes=32) == "(not produced)"
    finally:
        os.close(dfd)

    work = tmp_path / "work"
    work.mkdir()
    (work / "authority.md").write_text("ok\n", encoding="utf-8")
    (work / "summary-base.json").write_text("{}\n", encoding="utf-8")
    (work / "summary-head.json").write_text("{}\n", encoding="utf-8")
    (work / "checks.txt").symlink_to(target)
    (work / "effect.txt").write_text("ok\n", encoding="utf-8")
    text, ok = consent.build_artifact(str(work), "vps-hub", "a" * 40, "b" * 40)
    assert not ok and "do not approve" in text

    work_link = tmp_path / "work-link"
    work_link.symlink_to(work)
    text2, ok2 = consent.build_artifact(str(work_link), "vps-hub", "a" * 40, "b" * 40)
    assert not ok2 and "do not approve" in text2


def test_atomic_write_and_safe_append_guards(tmp_path):
    out = tmp_path / "artifact.md"
    consent._atomic_write_text(str(out), "hello\n")
    assert out.read_text(encoding="utf-8") == "hello\n"
    assert (os.stat(out).st_mode & 0o777) == 0o600

    target = tmp_path / "target.txt"
    target.write_text("orig\n", encoding="utf-8")
    link = tmp_path / "sym.md"
    link.symlink_to(target)
    with pytest.raises(OSError):
        consent._atomic_write_text(str(link), "evil\n")
    assert target.read_text(encoding="utf-8") == "orig\n"

    dir_link = tmp_path / "dir-sym"
    dir_link.symlink_to(tmp_path)
    with pytest.raises(OSError):
        consent._atomic_write_text(str(dir_link / "x.md"), "evil\n")
    with pytest.raises(OSError):
        consent._safe_append_text(str(dir_link / "x.md"), "evil\n")

    fifo = tmp_path / "out.fifo"
    os.mkfifo(fifo)
    with pytest.raises(OSError):
        consent._atomic_write_text(str(fifo), "evil\n")
    with pytest.raises(OSError):
        consent._safe_append_text(str(fifo), "evil\n")

    with pytest.raises(OSError):
        consent._safe_append_text(str(link), "evil\n")
    assert target.read_text(encoding="utf-8") == "orig\n"

    for bad_char in ("\x85", "\u2028", "\u2029", "\u202e", "\ud800", "\n"):
        with pytest.raises(ValueError):
            consent._atomic_write_text(str(tmp_path / f"a{bad_char}b"), "x")
        with pytest.raises(ValueError):
            consent._safe_append_text(str(tmp_path / f"a{bad_char}b"), "x")


def test_decide_refuses_symlink_github_output(repo, tmp_path, monkeypatch):
    target = tmp_path / "target"
    target.write_text("keep\n", encoding="utf-8")
    link = tmp_path / "gh_out"
    link.symlink_to(target)
    monkeypatch.setenv("GITHUB_OUTPUT", str(link))
    base = run(repo, "rev-parse", "HEAD")
    head = commit(repo, {"README.md": "changed\n"})
    with pytest.raises(OSError):
        consent.main(
            ["decide", "--mode", "pr", "--repo", str(repo), "--base", base, "--head", head]
        )
    assert target.read_text(encoding="utf-8") == "keep\n"


@pytest.mark.parametrize(
    "bad_rev",
    [
        "",
        None,
        True,
        123,
        "--upload-pack=x",
        "a..b",
        "HEAD@{0}",
        "HEAD:path",
        "master\n",
        "master\x85",
        "master\u2028",
        "master\u2029",
        "master\u202e",
        "master\ud800",
        "/abs",
        "foo.lock",
        "a//b",
    ],
)
def test_validate_rev_rejects_malformed_and_control_inputs(bad_rev):
    with pytest.raises(ValueError):
        consent._validate_rev(bad_rev)


@pytest.mark.parametrize(
    "url,old,new",
    [
        ("https://github.com/o/r.git", True, rev40("b2")),
        ("https://github.com/o/r.git", None, rev40("b2")),
        ("https://github.com/o/r.git", "0" * 40, rev40("b2")),
        ("https://github.com/o/r.git", rev40("b1"), "0" * 40),
        ("https://user@github.com/o/r.git", rev40("b1"), rev40("b2")),
        ("https://github.com/o/r.git?ref=main", rev40("b1"), rev40("b2")),
        ("https://github.com/o/r.git#frag", rev40("b1"), rev40("b2")),
        ("https://github.com/o/../evil", rev40("b1"), rev40("b2")),
        ("https://github.com/-bad/r.git", rev40("b1"), rev40("b2")),
        ("https://example.com:99999/r.git", rev40("b1"), rev40("b2")),
        ("https://example.com:abc/r.git", rev40("b1"), rev40("b2")),
        ("https://github.com/o/r.git\u202e", rev40("b1"), rev40("b2")),
        ("https://github.com/o/r.git\u2028", rev40("b1"), rev40("b2")),
        ("https://github.com/o/r.git\x85", rev40("b1"), rev40("b2")),
        ("https://github.com/o\\r.git", rev40("b1"), rev40("b2")),
        (_join("ssh://u:", "synthP", "@example.com/r.git"), rev40("b1"), rev40("b2")),
        (123, rev40("b1"), rev40("b2")),
    ],
)
def test_valid_input_rejects_edge_cases(url, old, new):
    assert not consent.valid_input(url, old, new)


def test_valid_input_accepts_https_and_ssh_git_urls():
    assert consent.valid_input("https://github.com/o/r.git", rev40("a1"), rev40("b2"))
    assert consent.valid_input("ssh://git@github.com/o/r.git", rev40("a1"), rev40("b2"))


def test_git_env_validates_home_strips_dangerous_vars_and_scopes_token(monkeypatch):
    monkeypatch.setenv("GIT_SSH_COMMAND", "echo evil")
    monkeypatch.setenv("GIT_EXTERNAL_DIFF", "echo evil")
    monkeypatch.setenv("GIT_CONFIG_COUNT", "9")
    monkeypatch.setenv("LD_PRELOAD", "/tmp/evil.so")
    monkeypatch.setenv("GH_TOKEN", "should-not-leak-to-git")
    tok = _join("syn", "tok", "12345")
    env = consent.git_env("https://github.com/o/r.git", tok)
    assert "GIT_SSH_COMMAND" not in env
    assert "GIT_EXTERNAL_DIFF" not in env
    assert "LD_PRELOAD" not in env
    assert "GH_TOKEN" not in env
    assert env["GIT_CONFIG_COUNT"] == "1"
    assert env["GIT_ALLOW_PROTOCOL"] == "https:ssh"
    assert env["GIT_NO_REPLACE_OBJECTS"] == "1"

    for other_url in (
        "https://github.com.evil.example/o/r.git",
        "https://user@github.com/o/r.git",
        "http://github.com/o/r.git",
    ):
        other_env = consent.git_env(other_url, tok)
        assert "GIT_CONFIG_KEY_0" not in other_env

    for bad_home in (
        "relative/home",
        "/tmp/bad\x85",
        "/tmp/bad\u2028",
        "/tmp/bad\u2029",
        "/tmp/bad\u202e",
        "/tmp/bad\n",
    ):
        monkeypatch.setenv("HOME", bad_home)
        with pytest.raises(ValueError):
            consent.git_env("https://github.com/o/r.git", None)
    with pytest.raises(ValueError):
        consent._validate_env_vars({"HOME": "/tmp/bad\ud800"})

    monkeypatch.setenv("HOME", "/tmp")
    with pytest.raises(ValueError):
        consent.git_env("https://github.com/o/r.git", "bad\ntok")


def test_authority_handles_malformed_lock_and_nixpkgs_rev_and_fences(repo):
    base = run(repo, "rev-parse", "HEAD")

    # Malformed JSON
    head_bad_json = commit(repo, {"nixos/flake.lock": "{not json"})
    text, _, complete = consent.build_authority(str(repo), base, head_bad_json)
    assert not complete and "AUTHORITY INCOMPLETE" in text

    # Non-dict root
    head_list = commit(repo, {"nixos/flake.lock": "[]"})
    text, _, complete = consent.build_authority(str(repo), base, head_list)
    assert not complete and "AUTHORITY INCOMPLETE" in text

    # Non-string field
    bad_field = json.loads(lock(nixpkgs="a1", other="b2"))
    bad_field["nodes"]["other"]["locked"]["rev"] = True
    head_bad_field = commit(repo, {"nixos/flake.lock": json.dumps(bad_field)})
    text, _, complete = consent.build_authority(str(repo), base, head_bad_field)
    assert not complete and "AUTHORITY INCOMPLETE" in text

    # Malformed nixpkgs rev
    bad_np = json.loads(lock(nixpkgs="a1", other="b1"))
    bad_np["nodes"]["nixpkgs"]["locked"]["rev"] = "--bad"
    head_bad_np = commit(repo, {"nixos/flake.lock": json.dumps(bad_np)})
    text, _, complete = consent.build_authority(str(repo), base, head_bad_np)
    assert not complete and "unexpected rev or url" in text

    # Dynamic fence prevents breakout when content contains 4+ backticks
    payload = "before\n````\ninjected\n````\nafter"
    block = consent.fenced(payload, "diff")
    assert block.startswith("`````diff\n") and block.rstrip().endswith("\n`````")


def test_artifact_checks_validation_and_execd_enabled_question(tmp_path):
    (tmp_path / "authority.md").write_text("auth\n", encoding="utf-8")
    (tmp_path / "summary-base.json").write_text("{}\n", encoding="utf-8")
    (tmp_path / "summary-head.json").write_text(
        '{"enable":true,"execd":{"enable":true}}\n', encoding="utf-8"
    )
    (tmp_path / "effect.txt").write_text("ok\n", encoding="utf-8")

    for bad_checks in (
        "check 1: PASS\ncheck 1: PASS\ncheck 2 mentioned\n",
        "check 1: PASS\ncheck 2: PASS\ncheck 1: UNKNOWN\n",
        "check 1: PASS\ncheck 2: WARN\n",
    ):
        (tmp_path / "checks.txt").write_text(bad_checks, encoding="utf-8")
        text, ok = consent.build_artifact(str(tmp_path), "vps-hub", "a" * 40, "b" * 40)
        assert not ok and "do not approve" in text

    (tmp_path / "checks.txt").write_text(
        "check 1: PASS\ncheck 2: PASS\n", encoding="utf-8"
    )
    text, ok = consent.build_artifact(str(tmp_path), "vps-hub", "a" * 40, "b" * 40)
    assert ok and "ENABLED" in text

    (tmp_path / "summary-head.json").write_text("[1, 2]\n", encoding="utf-8")
    _, ok_list = consent.build_artifact(str(tmp_path), "vps-hub", "a" * 40, "b" * 40)
    assert not ok_list


def test_merged_prs_and_known_before_strict_validation(repo):
    for slug in ("../r", "-o/r", "o/r/x", "o/\u2028r", 123):
        with pytest.raises(ValueError):
            consent.merged_prs(slug, "abc", attempts=1)
    for bad_sha in ("--arg", "../x", "a", "xyz"):
        with pytest.raises(ValueError):
            consent.merged_prs("o/r", bad_sha, attempts=1)
    for bad_branch in ("-m", "a..b", "a\u2028b", True):
        with pytest.raises(ValueError):
            consent.merged_prs("o/r", "abc", default_branch=bad_branch, attempts=1)
    with pytest.raises(ValueError):
        consent.merged_prs("o/r", "abc", attempts=True)

    # Non-list JSON and malformed PR entries raise; non-str merged_at is ignored (fail closed).
    for body in ("{}", "[1]", '[{"merged_at": "2026-01-01T00:00:00Z", "base": {"ref": "master"}}]'):
        with pytest.raises(RuntimeError):
            consent.merged_prs(
                "o/r",
                "abc",
                attempts=1,
                run=lambda argv, _body=body, **kw: subprocess.CompletedProcess(
                    argv, 0, stdout=_body, stderr=""
                ),
            )
    assert (
        consent.merged_prs(
            "o/r",
            "abc",
            attempts=1,
            run=lambda argv, **kw: subprocess.CompletedProcess(
                argv,
                0,
                stdout='[{"merged_at": true, "base": {"ref": "master"}, "html_url": "u"}]',
                stderr="",
            ),
        )
        == []
    )

    with pytest.raises(ValueError):
        consent.known_before(str(repo), "--upload-pack=x")
    with pytest.raises(ValueError):
        consent.known_before(str(repo), 123)
    assert not consent.known_before(str(repo), "")
    assert not consent.known_before(str(repo), "0" * 40)


def test_run_bounded_enforces_timeout_output_cap_and_replace_decode():
    env = consent._base_env(consent._GIT_ENV_ALLOWLIST)
    with pytest.raises(subprocess.TimeoutExpired):
        consent._run_bounded(["python3", "-c", "import time; time.sleep(5)"], env=env, timeout=0.2)
    with pytest.raises(RuntimeError, match="exceeded"):
        consent._run_bounded(
            ["python3", "-c", "print('A' * 4096)"], env=env, timeout=5, max_stdout=128
        )
    r = consent._run_bounded(
        ["python3", "-c", "import sys; sys.stdout.buffer.write(b'ok\\xffend')"],
        env=env,
        timeout=5,
    )
    assert r.returncode == 0 and "ok\ufffdend" == r.stdout


def test_touches_handles_literal_pathspec_filename(repo):
    base = run(repo, "rev-parse", "HEAD")
    head = commit(repo, {"nixos/:(literal)odd.nix": "{ x = services.cfengine-tendcf; }\n"})
    reasons = consent.touches(str(repo), base, head, "push")
    assert reasons and "odd.nix" in reasons[0]


def test_sanitize_diagnostic_secrets_ansi_preserve_and_perf():
    import time
    import urllib.parse

    s = consent.sanitize_diagnostic
    pw = _join("Synth", "Pass", "9zQ", "7xK", "2mP")
    tok = _join("tok", "Val", "88", "44", "22", "99", "zz")
    b64 = _join("ZHVt", "bXlV", "c2Vy", "OmR1", "bW15", "UGFz", "czk5")
    key_body = _join("!@#", "non-base64-", "synthetic-key-material-", "987654321")
    hex32 = "a1b2c3d4" * 4
    hex40 = "deadbeef" * 5
    sig_hex = _join("9f8e7d6c", "5b4a3928", "1706f5e4", "d3c2b1a0")
    aws_id = _join("AK", "IA", "0123456789ABCDEF")
    aws_sts = _join("AS", "IA", "FEDCBA9876543210")
    ghp = _join("gh", "p_", "a1B2c3D4e5F6g7H8i9J0k1L2m3N4")
    ghpat = _join("github_", "pat_", "11ABCDEFG_", "0123456789abcdefghijklmnop")

    secret_cases = [
        (_join("https://alice:", pw, "@example.com/r.git"), pw),
        (_join("http://alice:", pw, "@example.com/a"), pw),
        (_join("ssh://alice:", pw, "@example.com/r.git"), pw),
        (_join("postgres://dbu:", pw, "@db.internal:5432/app"), pw),
        (_join("redis://:", pw, "@cache.internal:6379/0"), pw),
        (_join("https://", tok, "@github.com/o/r.git"), tok),
        (_join("https://alice:", "/", "@example.com/p"), "alice:/@"),
        (_join("https://alice:", "//", "@example.com/p"), "alice://@"),
        (_join("https://alice:", pw, "/tail@example.com/p"), pw),
        (_join("https://alice:", pw, "@mid@example.com/p"), pw),
        (_join("https://alice:", pw, "%40mid@example.com/p"), pw),
        (_join("https://alice:", pw, "%2f@example.com/p"), pw),
        (_join("https://alice:", pw, "?x@example.com/p"), pw),
        (_join("https://alice:", pw, "#x@example.com/p"), pw),
        (_join("https://[REDACTED]:", pw, "@example.com/p"), pw),
        (_join("https://alice:[REDACTED]", pw, "@example.com/p"), pw),
        (_join("https://alice:", pw, "[REDACTED]@example.com/p"), pw),
        (_join("https://[REDACTED]", pw, "@example.com/p"), pw),
        (
            _join(
                "https://site.example/?next=",
                urllib.parse.quote(_join("https://alice:", pw, "@evil.example/"), safe=""),
            ),
            urllib.parse.quote(pw, safe=""),
        ),
        (
            _join(
                "https://site.example/?next=",
                urllib.parse.quote(
                    urllib.parse.quote(_join("https://alice:", pw, "@evil.example/"), safe=""),
                    safe="",
                ),
            ),
            urllib.parse.quote(pw, safe=""),
        ),
        (
            _join(
                "https://site.example/?next=",
                urllib.parse.quote(_join("https://alice:", pw, "/@evil.example/"), safe=""),
            ),
            urllib.parse.quote(pw, safe=""),
        ),
        (_join("?next=", urllib.parse.quote(_join("alice:", pw, "@evil.example"), safe="")), urllib.parse.quote(pw, safe="")),
        (_join("?next=", urllib.parse.quote(_join("//alice:", pw, "@evil.example"), safe="")), urllib.parse.quote(pw, safe="")),
        (
            _join(
                "?next=",
                urllib.parse.quote(
                    urllib.parse.quote(_join("//alice:", pw, "@evil.example"), safe=""), safe=""
                ),
            ),
            urllib.parse.quote(pw, safe=""),
        ),
        (_join("next=//alice:", pw, "@evil.example/x"), pw),
        (_join("=//alice:", pw, "@evil.example/x"), pw),
        (_join("href=//alice:", pw, "/@evil.example/x"), pw),
        (
            _join(
                "https://site.example/?next=",
                urllib.parse.quote(
                    urllib.parse.quote(_join("https://evil.example/?token=", tok), safe=""),
                    safe="",
                ),
            ),
            tok,
        ),
        (_join("https://api.example/v1?x=1&token=", tok, "&y=2"), tok),
        (_join("https://s3.example/obj?X-Amz-Signature=", sig_hex), sig_hex),
        (_join("Authorization: ", "Bea", "rer ", tok), tok),
        (_join("Bea", "rer [REDACTED]", tok), tok),
        (_join("Authorization: ", "Ba", "sic ", b64), b64),
        (_join("Ba", "sic [REDACTED]", b64), b64),
        (_join("Authorization: ", "Dig", 'est username="bob", ', 'response="', hex32, '"'), hex32),
        (_join("Authorization: ", "Dig", "est [REDACTED]extra"), "extra"),
        (_join("Authorization: AWS4-HMAC-SHA256 ", "Creden", "tial=", aws_id, "/20261221/us-east-1/s3/", "aws4_", "request, ", "Signa", "ture=", sig_hex), sig_hex),
        (_join("Authorization: AWS4-HMAC-SHA256 [REDACTED]extra, ", "Signa", "ture=", sig_hex), sig_hex),
        (_join("-----BEGIN ", "RSA ", "PRI", "VATE ", "KEY-----\n", key_body, "\n-----END ", "RSA ", "PRI", "VATE ", "KEY-----"), key_body),
        (_join("-----BEGIN ", "OPENSSH ", "PRI", "VATE ", "KEY-----\n", key_body), key_body),
        (_join("-----", "BE", "GIN ", "CUSTOM-2026 ", "PRI", "VATE ", "KEY-----\n", key_body, "\n-----", "E", "ND ", "CUSTOM-2026 ", "PRI", "VATE ", "KEY-----"), key_body),
        (_join("-----", "BE", "GIN ", "X-TEST-", "SEC", "RET ", "KEY-----\n", key_body, "\n-----", "E", "ND ", "CERTI", "FICATE-----\n", key_body, "2\n-----", "E", "ND ", "X-TEST-", "SEC", "RET ", "KEY-----"), key_body),
        (_join("-----", "BE", "GIN ", "FOO------", "BE", "GIN ", "PRI", "VATE ", "KEY-----\n", key_body), key_body),
        (_join(_join("-----", "BE", "GIN ") * 100, "PRI", "VATE ", "KEY-----\n", key_body, "\n-----", "E", "ND ", "PRI", "VATE ", "KEY-----"), key_body),
        (_join("pass", "word=", pw), pw),
        (_join("pass", "word=[REDACTED]", pw), pw),
        (_join("curl ", "-u ", "alice", ":", pw, " https://example.com"), pw),
        (_join("x-access-token:", tok), tok),
        (_join("err ", ghp), ghp),
        (_join("err ", ghpat), ghpat),
        (_join("err ", aws_id), aws_id),
        (_join("err ", aws_sts), aws_sts),
        (_join("err ", "gl", "pat-", "0123456789abcdefghij"), "0123456789abcdefghij"),
        (_join("err ", "sk-", "proj-", "0123456789abcdefghijklmnop"), "0123456789abcdefghijklmnop"),
        (_join("err ", "AI", "za", "0123456789abcdef0123456789abcdef012"), "0123456789abcdef012"),
        (_join("err ", "eyJ", "hbGciOiJIUzI1NiJ9.", "eyJzdWIiOiIxMjM0NTY3ODkwIn0.", "sigPart123456"), "sigPart123456"),
        (_join("gh", "\x1b[31m", "p_", "a1B2c3D4e5F6g7H8i9J0k1L2m3N4"), "a1B2c3D4e5F6"),
        (_join("Bea", "\u202e", "rer ", tok), tok),
        (_join("https://a.example/x;", "https://", "alice:", pw, "@b.example/y"), pw),
        (_join("https://", "alice:", pw, "@a.example;", "https://", "bob:", pw, "@b.example"), pw),
        (_join("alice", ":", pw, "@/"), pw),
        (_join("alice", ":", pw, "/@"), pw),
        (_join("alice", ":", pw, "/@host.example"), pw),
        (_join("?next=", "alice", ":", pw, "@/"), pw),
        (_join("?next=", urllib.parse.quote(_join("alice", ":", pw, "@/"), safe="")), urllib.parse.quote(pw, safe="")),
        (_join("https://a.example/", "alice", ":", pw, "@/"), pw),
        (_join("https://proxy.example/fetch/", "https://", "alice:", pw, "@evil.example/x"), pw),
        (_join("https://proxy.example:8080/fetch/", "https://", "alice:", pw, "@evil.example/x"), pw),
        (_join("https://", "u:", "v://", "@evil.example/p"), "u:v"),
        (_join("https://e.example/?access", "%255F", "token=", tok), tok),
        (_join("https://e.example/app;", "jsess", "ionid=", tok), tok),
        (_join("https://e.example/app;", "jsess", "ionid=", tok, "?a=1"), tok),
        (_join("/app;", "jsess", "ionid=", tok), tok),
        (_join("%23", "id_", "token%3D", tok), tok),
        (_join("%2523", "id_", "token%253D", tok), tok),
        (_join("https://e.example/%2523", "id_", "token%253D", tok), tok),
        (_join("https://e.example/?foo&%23", "id_", "token%3D", tok), tok),
        (_join("https://e.example/?foo=1;", "jsess", "ionid=", tok), tok),
        (_join('"', "Authori", 'zation": "', "Bea", "rer ", tok, '"'), tok),
        (_join("Authori", 'zation: "', "Custom", "Scheme ", tok, '"'), tok),
        (_join('{\\"', "Authori", 'zation\\":\\"', "Bea", "rer ", tok, '\\"}'), tok),
        (_join('{\\"', "Authori", 'zation\\":\\"', tok, '\\"}'), tok),
        (_join('{\\"', "proxy-", "authori", 'zation\\":\\"', "Ha", 'wk id=\\\\\\"a\\\\\\", mac=\\\\\\"', tok, '\\\\\\"\\"}'), tok),
        (_join("Authori", "zation: ", "Ha", 'wk id="abc", mac="', tok, '"'), tok),
        (_join("Authori", "zation: ", "Custom", "Scheme ", tok), tok),
        (_join("Proxy-", "Authori", "zation: ", "Ha", 'wk id="abc", mac="', tok, '"'), tok),
        (_join("Proxy-", "Authori", "zation: ", "Custom", "Scheme ", tok), tok),
        (_join("Ha", 'wk id="abc", mac="', tok, '"'), tok),
        (_join("Authori", "zation: ", "Bea", "rer [REDACTED] ", tok), tok),
        (_join("Authori", "zation: [REDACTED] ", tok), tok),
        (_join("[REDACTED]://", "alice:", pw, "@evil.example/x"), pw),
        (_join("https://[REDACTED]://", "alice:", pw, "@evil.example/x"), pw),
        (_join("Proxy-", "Authori", "zation: ", "Ba", "sic [REDACTED] ", tok), tok),
        (_join('{"', "Authori", 'zation":"', "Bea", "rer [REDACTED] ", tok, '"}'), tok),
        (_join("Authori", 'zation: "[REDACTED]" ', tok), tok),
        (_join("Authori", "zation: ", "Bea", 'rer "[REDACTED]" ', tok), tok),
        (_join("Authori", "zation: ", "Bea", 'rer [REDACTED] "', tok, '"'), tok),
        (_join("Authori", 'zation: [REDACTED]" ', tok), tok),
        (_join("Authori", "zation: [[REDACTED]] ", tok), tok),
        (_join("Authori", "zation: ", "Bea", "rer [[REDACTED]] ", tok), tok),
        (_join("Bea", "rer [REDACTED] ", tok), tok),
        (_join("Ba", "sic [REDACTED] ", b64), b64),
        (_join("Dig", 'est [REDACTED] username="a", response="', tok, '"'), tok),
        (_join("to", "ken=//", tok), tok),
        (_join("url=//", "alice:", pw, "@evil.example/x"), pw),
        (_join("?next=//", "alice:", pw, "@evil.example/x"), pw),
        (_join("=//", pw, "@evil.example/x"), pw),
    ]
    for inp, forbidden in secret_cases:
        out = s(inp)
        assert forbidden not in out, (inp, out)
        assert s(out) == out
        if inp.startswith(
            (
                _join("Authori", "zation: [[REDACTED]]"),
                _join("Authori", "zation: ", "Bea", "rer [[REDACTED]]"),
            )
        ):
            assert "]]" not in out, (inp, out)

    ansi_cases = [
        ("\x1b[31mred\x1b[0m", "red"),
        ("\x1b[2J\x1b[Hhi", "hi"),
        ("\x1b[?25lhi", "hi"),
        ("\x9b31mhi\x9b0m", "hi"),
        ("ok\x1b[31;1", "ok"),
        ("\x1b]0;evil\x07ok", "ok"),
        ("\x1b]0;evil\x1b\\ok", "ok"),
        ("\x1b]8;;https://evil.example\x07click\x1b]8;;\x07", "click"),
        ("\x9d0;evil\x9cok", "ok"),
        ("ok\x1b]0;unterminated", "ok"),
        ("\x1bP1$q\x1b\\ok", "ok"),
        ("\x90payload\x9cok", "ok"),
        ("ok\x1bP1$qunterm", "ok"),
        ("\x1bXsos\x1b\\ok", "ok"),
        ("\x1b^pm\x1b\\ok", "ok"),
        ("\x1b_apc\x1b\\ok", "ok"),
        ("ok\x1b_unterm", "ok"),
        ("\x1b(Bok", "ok"),
        ("\x1bMok\x1b7\x1bc", "ok"),
        ("ok\x1b", "ok"),
        ("a\x00\x07\x08\x18\x1a\x1f\x7fb", "ab"),
        ("a\r\nb\tc\vd\fe", "a b c d e"),
        ("a\x85b", "a b"),
        ("a\u2028b\u2029c", "a b c"),
        ("a\u202a\u202b\u202c\u202d\u202eb", "ab"),
        ("a\u2066\u2067\u2068\u2069\u200e\u200f\u061cb", "ab"),
        ("a\u200b\u200c\u200d\u2060\ufeff\u00ad\ud800\U000e0041b", "ab"),
    ]
    for inp, expected in ansi_cases:
        out = s(inp)
        assert out == expected, (inp, out)
        assert s(out) == out

    preserve_cases = [
        "https://github.com/frdminc/site-djbclark.git",
        "https://github.com/NixOS/nixpkgs/compare/a1a1a1a1a1a1...b2b2b2b2b2b2",
        "ssh://git@github.com/frdminc/site-djbclark.git",
        "sha256-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=",
        f"/nix/store/{hex32}-cfengine-tendcf-3.24",
        f"git diff failed (128): fatal: bad object {hex40}",
        "basic usage: bearer of good news, digest report ready, code=1",
        "basic settings for users",
        "https://example.com/pkg/@scope/name?ref=master&tab=readme",
        "ci@example.invalid",
        "https://example.com:8443/api/v1/status",
        "https://[::1]:8443/@scope/pkg",
        _join('{"', "Authori", 'zation": "', "Bea", 'rer [REDACTED]", "ok": true}'),
        _join("Authori", "zation: ", "Bea", "rer [REDACTED] Host: example.com"),
        _join("-----", "BE", "GIN ", "CERTI", "FICATE----- MIIB -----", "E", "ND ", "CERTI", "FICATE-----"),
    ]
    for inp in preserve_cases:
        assert s(inp) == inp

    hyph_pem = _join(
        "-----", "BE", "GIN ", "CUSTOM-2026 ", "PRI", "VATE ", "KEY-----\n",
        key_body,
        "\n-----", "E", "ND ", "CUSTOM-2026 ", "PRI", "VATE ", "KEY-----\nafter",
    )
    assert s(hyph_pem) == "[REDACTED] after"

    adv_cases = [
        "https://" + "a" * 60000,
        "a:" * 30000,
        "https://" + "a:" * 25000 + "@h",
        "https://u:" + "/" * 55000 + "@h",
        "?next=" + "%25" * 20000,
        "https://e.com/?" + "a=1&" * 15000,
        "\x1b]0;" + "x" * 55000,
        "\x1b]0;" + "\x1b" * 55000,
        "\x1bP" + "x" * 55000,
        "\x1b[" + "1;" * 28000,
        "\x1b[31m" * 12000,
        "\u202e" * 55000,
        _join("-----BEGIN ", "RSA ", "PRI", "VATE ", "KEY-----") + "A" * 55000,
        _join("-----BEGIN ", "PRI", "VATE ", "KEY-----") * 2000,
        "https:// " * 7000,
        "https://a.com," * 4500,
        "https://a.com;" * 3600,
        "https://a.com/" * 3600,
        "https://u:p@a.com," * 3500,
        "=//" * 18000,
        "[REDACTED]" * 5500,
        _join("pass", "word=") + "a" * 55000,
        _join("Authori", "zation: ") + "a\n" * 25000,
        _join("Authori", "zation: ") + "a:b\n" * 12500,
        _join("Authori", 'zation: "') + '\\"' * 25000,
    ]
    for inp in adv_cases:
        t0 = time.perf_counter()
        out = s(inp)
        dt = time.perf_counter() - t0
        assert dt < 0.1, f"len={len(inp)} took {dt:.4f}s"
        assert s(out) == out

    pem_adv_cases = [
        _join("-----", "BE", "GIN ") * 4500,
        _join("-----", "BE", "GIN ") + _join("PRI", "VATE ", "KEY ") * 4500,
        _join("-----", "BE", "GIN ", "PRI", "VATE ", "KEY-----")
        + _join("-----", "E", "ND ") * 4500,
        _join("-----", "BE", "GIN ", "PRI", "VATE ", "KEY-----\n", key_body, "\n")
        + _join("-----", "E", "ND ") * 4500
        + _join("PRI", "VATE ", "KEY-----"),
    ]
    for inp in pem_adv_cases:
        t0 = time.perf_counter()
        out = s(inp)
        dt = time.perf_counter() - t0
        assert dt < 0.05, f"pem len={len(inp)} took {dt:.4f}s"
        assert key_body not in out
        assert s(out) == out
