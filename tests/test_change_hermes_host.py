"""change-hermes runs locally only on the Hermes host (site_hermes_host), else over ssh."""

import importlib.machinery
import importlib.util
import sys
from pathlib import Path

import pytest

pytest.importorskip("ruamel.yaml")
P = Path(__file__).resolve().parents[1] / "bin" / "change-hermes"


def load():
    loader = importlib.machinery.SourceFileLoader("change_hermes_host", str(P))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    mod = importlib.util.module_from_spec(spec)
    sys.modules["change_hermes_host"] = mod
    loader.exec_module(mod)
    return mod


def test_host_read_from_inventory(monkeypatch):
    monkeypatch.delenv("HERMES_HOST", raising=False)
    ch = load()
    inv = (P.parents[1] / "inventory" / "group_vars" / "all.yml").read_text()
    want = [
        line.split(":", 1)[1].strip()
        for line in inv.splitlines()
        if line.startswith("site_hermes_host:")
    ]
    assert ch.hermes_host() == want[0].lower()


def test_missing_inventory_fails_closed_no_bigmac_fallback(monkeypatch, tmp_path):
    monkeypatch.delenv("HERMES_HOST", raising=False)
    ch = load()
    # Point __file__ to a temp tree with no inventory/group_vars/all.yml
    fake_script = tmp_path / "bin" / "change-hermes"
    fake_script.parent.mkdir(parents=True)
    fake_script.write_text("")
    monkeypatch.setattr(ch, "__file__", str(fake_script))
    with pytest.raises(RuntimeError, match="cannot read site_hermes_host"):
        ch.hermes_host()


def test_inventory_without_site_hermes_host_fails_closed(monkeypatch, tmp_path):
    monkeypatch.delenv("HERMES_HOST", raising=False)
    ch = load()
    fake_script = tmp_path / "bin" / "change-hermes"
    fake_script.parent.mkdir(parents=True)
    fake_script.write_text("")
    inv = tmp_path / "inventory" / "group_vars" / "all.yml"
    inv.parent.mkdir(parents=True)
    inv.write_text("other_key: value\n")
    monkeypatch.setattr(ch, "__file__", str(fake_script))
    with pytest.raises(RuntimeError, match="site_hermes_host not defined"):
        ch.hermes_host()


def test_env_overrides_inventory(monkeypatch):
    ch = load()
    monkeypatch.setenv("HERMES_HOST", "Other")
    assert ch.hermes_host() == "other"


@pytest.mark.parametrize(
    "configured,hostname,expect",
    [
        ("vps-hub", "vps-hub", True),
        ("vps-hub", "vps-hub.greyhound-sidemirror.ts.net", True),
        ("vps-hub", "bigmac", False),
        ("vps-hub", "mac", False),
        ("bigmac", "bigmac", True),
        ("bigmac", "BigMac.local", True),
        ("bigmac", "mac", False),
    ],
)
def test_is_hermes_host(monkeypatch, configured, hostname, expect):
    ch = load()
    monkeypatch.setenv("HERMES_HOST", configured)
    monkeypatch.setattr(ch.socket, "gethostname", lambda: hostname)
    assert ch.is_hermes_host() is expect


def run_main(ch, monkeypatch, argv, host, configured="vps-hub", platform="linux"):
    monkeypatch.setenv("HERMES_HOST", configured)
    monkeypatch.delenv("HERMES_HOME", raising=False)
    monkeypatch.setattr(ch.sys, "platform", platform)
    monkeypatch.setattr(ch.socket, "gethostname", lambda: host)
    calls = []
    monkeypatch.setattr(ch, "remote", lambda fwd: calls.append(fwd) or 0)
    monkeypatch.setattr(ch, "check", lambda args: 11)
    monkeypatch.setattr(sys, "argv", ["change-hermes", *argv])
    return ch.main(), calls


def test_vps_hub_runs_locally_on_linux(monkeypatch):
    ch = load()
    rc, calls = run_main(ch, monkeypatch, ["--check"], "vps-hub", configured="vps-hub", platform="linux")
    assert rc == 11 and calls == []


@pytest.mark.parametrize("mac_host", ["bigmac", "mac"])
def test_both_macs_go_remote_when_hermes_on_vps_hub(monkeypatch, mac_host):
    ch = load()
    rc, calls = run_main(ch, monkeypatch, ["--check"], mac_host, configured="vps-hub", platform="darwin")
    assert rc == 0 and calls == [["--check"]]


def test_explicit_config_stays_local_off_host(monkeypatch):
    ch = load()
    rc, calls = run_main(ch, monkeypatch, ["--check", "--config", "/tmp/x.yaml"], "bigmac", configured="vps-hub", platform="darwin")
    assert rc == 11 and calls == []


def test_remote_default_ssh_alias_is_vps_hub_with_option_separator(monkeypatch):
    ch = load()
    monkeypatch.setenv("HERMES_HOST", "vps-hub")
    monkeypatch.delenv("CHANGE_HERMES_SSH", raising=False)
    seen = []

    class R:
        returncode = 0

    monkeypatch.setattr(ch.subprocess, "run", lambda cmd, **kw: seen.append(cmd) or R())
    assert ch.remote(["--check"]) == 0
    assert seen[0][-4:] == ["--", "vps-hub", "--", "--check"]
