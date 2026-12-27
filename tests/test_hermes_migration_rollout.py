"""Unit & adversarial-fixture tests for the Hermes migration rollout kit (.ade/rollout.toml)."""
from __future__ import annotations

import base64
import http.server
import importlib.machinery
import importlib.util
import json
import os
import re
import sqlite3
import subprocess
import threading
import time
import tomllib
from pathlib import Path
from unittest import mock

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
BIN_DIR = REPO_ROOT / "bin"


def _load_script(name: str):
    path = BIN_DIR / name
    loader = importlib.machinery.SourceFileLoader(f"test_{name.replace('-', '_')}", str(path))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    assert spec is not None
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


def test_rollout_toml_schema_three_hosts_no_internal_ids_and_validator():
    hook = REPO_ROOT / ".ade" / "rollout.toml"
    assert hook.is_file()
    raw = hook.read_text(encoding="utf-8")
    # L6/B16: pattern-based public hygiene check (never publish literal srv_/agent IDs in tests!)
    assert not re.search(r"\bsrv_[A-Za-z0-9_-]{8,}\b", raw), "Paseo server ID leaked in public .ade/rollout.toml"
    assert not re.search(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", raw), "UUID leaked in public .ade/rollout.toml"

    data = tomllib.loads(raw)
    assert data["schema"] == 1
    assert data["repo"] == "frdminc/site-djbclark"
    assert (REPO_ROOT / data["runbook"]).is_file()
    assert (REPO_ROOT / data["lessons"]).is_file()

    # Executable ordering regression test (M-c + final-drain order):
    # cutover-stop-source < final-drain < cutover-final-copy < parity-pre-release < cutover-copy-start < parity-post-cutover
    # rollback-stop-vps < rollback-vps-drain < rollback-restart-bigmac
    check_ids = [c["id"] for c in data["checks"]]
    assert (
        check_ids.index("cutover-stop-source")
        < check_ids.index("final-drain")
        < check_ids.index("cutover-final-copy")
        < check_ids.index("parity-pre-release")
        < check_ids.index("cutover-copy-start")
        < check_ids.index("parity-post-cutover")
    )
    assert check_ids.index("rollback-stop-vps") < check_ids.index("rollback-vps-drain") < check_ids.index("rollback-restart-bigmac")
    checks_by_id = {c["id"]: c for c in data["checks"]}
    assert "--stage pre-release" in checks_by_id["parity-pre-release"]["run"]
    assert "--stage post-cutover" in checks_by_id["parity-post-cutover"]["run"]
    assert "--shortwave-delivery-receipts" not in checks_by_id["parity-post-cutover"]["run"]
    assert "--shortwave-deliveries" not in checks_by_id["parity-post-cutover"]["run"]
    assert check_ids.index("parity-post-cutover") < check_ids.index("resume-s1-ingest")
    # M-e: Basic Memory hold strictly bound to cleared 58cffb98 / 88829d69 & verification artifact SHA-256
    holds_by_id = {h["id"]: h["describe"] for h in data["hold"]["conditions"]}
    bm_hold = holds_by_id["site-private-memory-reconciled"]
    assert "58cffb982051ade6a56172d3f244b6cf49cf6d57" in bm_hold
    assert "88829d69ef5fd0b5556ab685bb181182c9e5f74a" in bm_hold
    assert "basic-memory-58cffb9-independent-verification.json" in bm_hold
    assert "610fff57ae6c23ff2fc3ba4c8010c7d4eb41652647a4dc6fc4822bba48858d06" in bm_hold
    assert "033dfd42c21dc6f85caa36ff3d435d368f808575" in bm_hold and "fb89db9" in bm_hold

    hosts = {h["name"]: h for h in data["hosts"]}
    assert list(hosts.keys()) == ["vps-hub", "bigmac", "mac"]
    vps_run = hosts["vps-hub"]["readiness"]["run"]
    assert "--mode held-staged" in vps_run
    assert "--xai-hold-file" in vps_run
    assert "--require-stopped-unit xai-oauth-bridge.service" in vps_run
    assert "--require-stopped-unit signal-cli-hermes.service" in vps_run

    for helper in (
        "hermes-wait-ready",
        "hermes-migrate-baseline",
        "hermes-migrate-drain",
        "hermes-migrate-parity",
        "hermes-migrate-endpoints",
        "litellm-gate-check",
        "xai-oauth-refresher-owner",
    ):
        p = BIN_DIR / helper
        assert p.is_file() and os.access(p, os.X_OK), f"missing/non-exec {p}"

    validator = Path.home() / "src" / "djbclark-ade" / "bin" / "ade-rollout-check"
    if not (validator.is_file() and os.access(validator, os.X_OK)):
        pytest.skip("ade-rollout-check validator not installed in this environment")
    proc = subprocess.run([str(validator), "--repo", str(REPO_ROOT), "--json"], capture_output=True, text=True, timeout=30, check=False)
    assert proc.returncode == 0, f"ade-rollout-check failed: {proc.stdout}\n{proc.stderr}"
    parsed = json.loads(proc.stdout)
    assert parsed["ok"] is True
    assert parsed["order"] == ["vps-hub", "bigmac", "mac"]


def test_drain_fails_closed_on_missing_home_wal_mtime_and_python_cli(tmp_path: Path):
    mod = _load_script("hermes-migrate-drain")
    # B10: missing hermes_home -> exit 2 (NEVER exit 0 idle!)
    assert mod.main(["--hermes-home", str(tmp_path / "does-not-exist"), "--skip-process-check"]) == 2
    assert mod.main(["--hermes-home", str(tmp_path / "does-not-exist"), "--allow-absent", "--skip-process-check"]) == 0

    h = tmp_path / ".hermes"
    h.mkdir()
    db = h / "state.db"
    conn = sqlite3.connect(db)
    conn.execute("CREATE TABLE sessions (id TEXT PRIMARY KEY, status TEXT)")
    conn.execute("INSERT INTO sessions VALUES ('s1', 'completed')")
    conn.commit()
    conn.close()
    old = time.time() - 300
    os.utime(db, (old, old))
    assert mod.main(["--hermes-home", str(h), "--recent-write-s", "60", "--skip-process-check"]) == 0

    # B10: recent write in state.db-wal MUST trigger exit 1 even when state.db mtime is old!
    wal = h / "state.db-wal"
    wal.write_bytes(b"wal")
    assert mod.main(["--hermes-home", str(h), "--recent-write-s", "60", "--skip-process-check"]) == 1
    wal.unlink()

    # B10: python-launched CLI detected, daemons ignored
    assert mod._is_active_hermes_cli_cmd("/usr/bin/python3 -m hermes_cli chat") is True
    assert mod._is_active_hermes_cli_cmd("/home/djbclark/.local/bin/hermes gateway run") is False
    assert mod._is_active_hermes_cli_cmd("/home/djbclark/.local/bin/hermes chat") is True


def test_wait_ready_loadstate_xai_hold_proc_tz_and_launchd_crash_loop(tmp_path: Path):
    mod = _load_script("hermes-wait-ready")
    gw_hold = tmp_path / "gateway.hold"
    xai_hold = tmp_path / "xai-refresher.hold"
    gw_hold.write_text("held\n")
    xai_hold.write_text("held\n")
    before = {"schema": 1, "platform": "systemd", "target": "hermes-gateway.service", "running": False, "pid": None, "start_token": None}

    # B4/B13: LoadState=not-found -> exit 2 (never pass held-staged!)
    not_found_snap = {"schema": 1, "platform": "systemd", "target": "hermes-gateway.service", "held": True, "load_state": "not-found", "running": False, "error": None}
    with mock.patch.object(mod, "capture_snapshot", return_value=not_found_snap):
        rc, _ = mod.wait_held_staged(before, "systemd", "hermes-gateway.service", tmp_path, gw_hold, xai_hold, [], [], None, 2, 1, 120)
        assert rc == 2

    # Missing xai_hold -> exit 1
    loaded_stopped = {"schema": 1, "platform": "systemd", "target": "hermes-gateway.service", "held": True, "load_state": "loaded", "running": False, "error": None}
    xai_hold.unlink()
    with mock.patch.object(mod, "capture_snapshot", return_value=loaded_stopped):
        rc, res = mod.wait_held_staged(before, "systemd", "hermes-gateway.service", tmp_path, gw_hold, xai_hold, [], [], None, 2, 1, 120)
        assert rc == 1 and "xAI refresher hold" in res["reason"]
    xai_hold.write_text("held\n")

    # Held-staged passes when loaded, both holds present, required unit running, stopped unit stopped
    def fake_unit(u):
        if u == "hermes-dashboard.service":
            return {"load_state": "loaded", "running": True, "restarts": 0}
        return {"load_state": "loaded", "running": False, "restarts": 0}

    with mock.patch.object(mod, "capture_snapshot", return_value=loaded_stopped), mock.patch.object(mod, "inspect_systemd_unit", side_effect=fake_unit):
        rc, res = mod.wait_held_staged(
            before, "systemd", "hermes-gateway.service", tmp_path, gw_hold, xai_hold,
            ["hermes-dashboard.service"], ["xai-oauth-bridge.service", "signal-cli-hermes.service"], None, 2, 1, 120
        )
        assert rc == 0 and res["ok"] is True

    # B8: gateway-ready rejects TZ not from /proc/<pid>/environ
    cfg_only_snap = {
        "schema": 1, "platform": "systemd", "target": "hermes-gateway.service", "held": False,
        "load_state": "loaded", "running": True, "pid": 999, "start_token": "mono:99", "restarts": 0,
        "tz": "America/New_York", "tz_source": "unit_config", "loop_tick_ready": True, "error": None,
    }
    with mock.patch.object(mod, "capture_snapshot", return_value=cfg_only_snap):
        rc, res = mod.wait_gateway_ready(before, "systemd", "hermes-gateway.service", tmp_path, gw_hold, [], 2, 1, 120, expect_tz="America/New_York")
        assert rc == 1 and "proc" in res["reason"]

    # B8: _read_proc_environ_last_tz takes LAST TZ= assignment
    fake_env = b"PATH=/bin\x00TZ=UTC\x00SECRET=do_not_expose\x00TZ=America/New_York\x00"
    with mock.patch.object(Path, "read_bytes", return_value=fake_env):
        assert mod._read_proc_environ_last_tz(12345) == "America/New_York"

    # B13: launchd crash-loop finished before first poll (runs incremented + non-zero last_exit_code)
    assert mod._check_launchd_crash_loop({"runs": 1}, {"runs": 2, "last_exit_code": 1, "running": False}) is not None


def test_xai_three_host_mac_502_broken_vs_post_cutover_and_loadstate():
    mod = _load_script("xai-oauth-refresher-owner")
    bm_ok = {"scan_ok": True, "service_probe_ok": True, "process_active": True, "auth_json_present": True, "models_http_status": 200, "functional": True, "broken_running": False, "xai_capable_processes": []}
    mac_502 = {"scan_ok": True, "service_probe_ok": True, "process_active": True, "auth_json_present": False, "models_http_status": 502, "functional": False, "broken_running": True, "xai_capable_processes": []}
    mac_off = {"scan_ok": True, "service_probe_ok": True, "process_active": False, "auth_json_present": False, "models_http_status": None, "functional": False, "broken_running": False, "xai_capable_processes": []}
    vps_off_loaded = {"scan_ok": True, "service_probe_ok": True, "process_active": False, "unit_load_state": "loaded", "auth_json_present": False, "models_http_status": None, "functional": False, "broken_running": False, "xai_capable_processes": []}
    vps_off_notfound = {**vps_off_loaded, "unit_load_state": "not-found"}
    vps_ok = {"scan_ok": True, "service_probe_ok": True, "process_active": True, "unit_load_state": "loaded", "auth_json_present": True, "models_http_status": 200, "functional": True, "broken_running": False, "xai_capable_processes": []}
    bm_off = {"scan_ok": True, "service_probe_ok": True, "process_active": False, "auth_json_present": True, "models_http_status": None, "functional": False, "broken_running": False, "xai_capable_processes": []}

    # Pre-cutover: bigmac functional (200) + mac broken-running (502) + vps off -> PASS with explicit warning!
    rc, res = mod.evaluate_ownership(bm_ok, mac_502, vps_off_loaded, expect="bigmac", require_vps_units_loaded=True)
    assert rc == 0 and res["owner"] == "bigmac" and "mac" in res["broken_running_hosts"] and res["warnings"]

    # Failed ps scan OR failed service probe on any host MUST return exit 2 (never collapse to clean!)
    assert mod.evaluate_ownership(bm_off, {**mac_off, "scan_ok": False, "scan_error": "ps timeout"}, vps_ok, expect="vps-hub")[0] == 2
    assert mod.evaluate_ownership({**bm_off, "service_probe_ok": False, "service_probe_error": "launchctl err"}, mac_off, vps_ok, expect="vps-hub")[0] == 2
    with mock.patch.object(mod.subprocess, "run", side_effect=OSError("ps failed")):
        ok_scan, _, err = mod._scan_xai_capable()
        assert ok_scan is False and err is not None
        local = mod.probe_local_refresher()
        assert local["probe_ok"] is False and local["scan_ok"] is False and local["service_probe_ok"] is False

    # B4: vps LoadState=not-found with require_vps_units_loaded -> exit 2!
    rc, _ = mod.evaluate_ownership(bm_ok, mac_502, vps_off_notfound, expect="bigmac", require_vps_units_loaded=True)
    assert rc == 2

    # Missing mac -> exit 2 (C4)
    rc, _ = mod.evaluate_ownership(bm_ok, None, vps_off_loaded, expect="bigmac")
    assert rc == 2

    # Active vps hermes_gateway process during staging -> exit 1!
    vps_gw = {**vps_off_loaded, "xai_capable_processes": [{"pid": 555, "kind": "hermes_gateway"}]}
    rc, _ = mod.evaluate_ownership(bm_ok, mac_502, vps_gw, expect="bigmac")
    assert rc == 1

    # Post-cutover: mac broken bridge STILL running -> MUST FAIL (exit 1)!
    rc, _ = mod.evaluate_ownership(bm_off, mac_502, vps_ok, expect="vps-hub", require_vps_units_loaded=True)
    assert rc == 1

    # Post-cutover clean: both Macs stopped + vps functional -> exit 0!
    rc, res = mod.evaluate_ownership(bm_off, mac_off, vps_ok, expect="vps-hub", require_vps_units_loaded=True)
    assert rc == 0 and res["owner"] == "vps-hub"


def _make_full_hermes_fixture(
    root: Path,
    canary: str,
    home_prefix: str,
    *,
    permissive: bool,
    vps_mode: bool,
    bailian_dir: Path,
):
    root.mkdir(parents=True, exist_ok=True)
    os.chmod(root, 0o700)
    (root / "SOUL.md").write_text("Hermes soul\n", encoding="utf-8")
    (root / "extra_unenumerated_file.txt").write_text("must not be missed\n", encoding="utf-8")
    (root / ".env").write_text(f"OPENROUTER_API_KEY={canary}\nHERMES_CLINE_API_KEY={canary}\nOMLX_API_KEY={canary}\n", encoding="utf-8")
    os.chmod(root / ".env", 0o600)

    (root / "config.yaml").write_text(
        f"model:\n  default: grok-4\n  provider: xai\n"
        f"dashboard:\n  public_url: {'http://100.82.208.87:9119' if vps_mode else 'http://100.97.8.124:9119'}\n"
        f"  basic_auth:\n    username: djbclark\n    password_hash: scrypt$32768$8$1${canary}\n"
        f"platforms:\n  signal:\n    enabled: false\n"
        f"mcp_servers:\n  arxiv: {{}}\n  basic-memory: {{}}\n",
        encoding="utf-8",
    )
    os.chmod(root / "config.yaml", 0o600)
    (root / "config.yaml.bak.20261201").write_text("api_key: secret\n", encoding="utf-8")
    os.chmod(root / "config.yaml.bak.20261201", 0o644 if permissive else 0o600)
    (root / "google_client_secret.json").write_text(json.dumps({"client_secret": canary}), encoding="utf-8")
    os.chmod(root / "google_client_secret.json", 0o644 if permissive else 0o600)

    (root / "auth.json").write_text(
        json.dumps({
            "active_provider": "xai",
            "suppressed_sources": ["legacy_env"],
            "providers": {"xai": {"oauth": {"access_token": canary, "refresh_token": canary}}},
            "credential_pool": {
                "openai_codex": [{"id": "acct-1", "label": "codex-sub", "status": "ok", "access_token": canary}],
                "alibaba_coding_plan": [{"id": "ali-1", "region": "global", "api_key": canary}],
            },
        }),
        encoding="utf-8",
    )
    os.chmod(root / "auth.json", 0o600)

    # Tracked Bailian skill symlink (G1 two-layer test!)
    (root / "skills").mkdir(exist_ok=True)
    os.symlink(f"{home_prefix}/.bailian/skills/bailian-docs-llm-wiki", root / "skills" / "bailian-docs-llm-wiki")

    (root / "cron" / "scripts").mkdir(parents=True, exist_ok=True)
    sh_hdr = "#!/usr/bin/env bash\n" if vps_mode else "#!/bin/bash\n"
    (root / "cron" / "scripts" / "portable.sh").write_text(f"{sh_hdr}echo ok\n", encoding="utf-8")
    jobs = [
        {"id": "e437ac81ee56", "name": "hermes-heartbeat", "enabled": True, "schedule": "every 5m", "script": f"{home_prefix}/.hermes/cron/scripts/portable.sh"},
        {"id": "d57379d219a6", "name": "launchd loops", "enabled": not vps_mode, "schedule": "every 360m", "cmd": "check-launchd-loops.sh"},
        {"id": "27f41da1b93a", "name": "Weekly mo", "enabled": not vps_mode, "schedule": "Sat 03:14", "cmd": "mo cleanup"},
        {"id": "9d3c911fc0c5", "name": "Shortwave Todos", "enabled": not vps_mode, "schedule": "every 30m", "cmd": "shortwave.py"},
        {"id": "ac5b83ee2df8", "name": "Gateway Fork Invariants", "enabled": not vps_mode, "schedule": "every 360m", "cmd": "check-gateway-fork-invariants.sh"},
        {"id": "062d7913eeb1", "name": "Plocate Reindex", "enabled": True, "schedule": "every 360m", "cmd": "plocate foo"},
    ]
    (root / "cron" / "jobs.json").write_text(json.dumps({"jobs": jobs}), encoding="utf-8")
    os.chmod(root / "cron" / "jobs.json", 0o600)

    for dbname in ("state.db", "projects.db", "usage.db", "gmail_index_v2.db"):
        conn = sqlite3.connect(root / dbname)
        conn.execute("CREATE TABLE items (id TEXT PRIMARY KEY)")
        conn.execute("INSERT INTO items VALUES ('r1')")
        conn.commit()
        conn.close()


def test_full_parity_blocks_every_adversary_candidate(tmp_path: Path):
    base_mod = _load_script("hermes-migrate-baseline")
    parity_mod = _load_script("hermes-migrate-parity")

    canary = "SUPER_SECRET_CANARY_987654321"
    src_h = tmp_path / "src_hermes"
    tgt_h = tmp_path / "tgt_hermes"
    src_sig, tgt_sig = tmp_path / "src_sig", tmp_path / "tgt_sig"
    src_bm, tgt_bm = tmp_path / "src_bm", tmp_path / "tgt_bm"
    src_kb, tgt_kb = tmp_path / "src_kb", tmp_path / "tgt_kb"
    src_hm, tgt_hm = tmp_path / "src_hm", tmp_path / "tgt_hm"
    src_ax, tgt_ax = tmp_path / "src_ax", tmp_path / "tgt_ax"
    src_sk, tgt_sk = tmp_path / "src_sk", tmp_path / "tgt_sk"
    src_bl, tgt_bl = tmp_path / "src_bl", tmp_path / "tgt_bl"
    src_pc, tgt_pc = tmp_path / "src_paseo.json", tmp_path / "tgt_paseo.json"

    for d in (src_sig, tgt_sig, src_bm, tgt_bm, src_kb, tgt_kb, src_hm, tgt_hm, src_ax, tgt_ax, src_sk, tgt_sk, src_bl, tgt_bl):
        d.mkdir(parents=True)
    for d in (src_sig, tgt_sig, src_bm, tgt_bm, src_bl, tgt_bl):
        os.chmod(d, 0o700)

    (src_sig / "account.json").write_text('{"n":1}\n')
    (tgt_sig / "account.json").write_text('{"n":1}\n')
    os.chmod(tgt_sig / "account.json", 0o600)

    # Basic Memory (source memory.db 0644 -> target hardened 0600)
    for bm_d, pfx, mode in ((src_bm, "/Users/djbclark", 0o644), (tgt_bm, "/home/djbclark", 0o600)):
        (bm_d / "config.json").write_text(json.dumps({"projects": {"books": f"{pfx}/kb/md"}}))
        os.chmod(bm_d / "config.json", 0o600)
        c = sqlite3.connect(bm_d / "memory.db")
        c.execute("CREATE TABLE notes (id INT)")
        c.execute("INSERT INTO notes VALUES (1)")
        c.commit()
        c.close()
        os.chmod(bm_d / "memory.db", mode)
    (src_kb / "doc1.md").write_text("hi")
    (tgt_kb / "doc1.md").write_text("hi")
    (src_hm / "m1.md").write_text("hi")
    (tgt_hm / "m1.md").write_text("hi")
    (src_ax / "paper1.pdf").write_bytes(b"pdf")
    (tgt_ax / "paper1.pdf").write_bytes(b"pdf")

    # External skills (source has 1 valid + 1 broken; target has the 1 valid)
    (src_sk / "core").mkdir()
    (src_sk / "core" / "SKILL.md").write_text("# core\n")
    os.symlink("/nonexistent/broken", src_sk / "broken-old")
    (tgt_sk / "core").mkdir()
    (tgt_sk / "core" / "SKILL.md").write_text("# core\n")

    # External Bailian
    for bl_d in (src_bl, tgt_bl):
        (bl_d / "skills" / "bailian-docs-llm-wiki").mkdir(parents=True)
        (bl_d / "config.json").write_text(json.dumps({"workspace": "ws1", "access_token": canary}))
        os.chmod(bl_d / "config.json", 0o600)

    src_pc.write_text(json.dumps({"agents": {"providers": {}}}))
    tgt_pc.write_text(json.dumps({"agents": {"providers": {"hermes": {"enabled": False}}}}))

    _make_full_hermes_fixture(src_h, canary, "/Users/djbclark", permissive=True, vps_mode=False, bailian_dir=src_bl)
    _make_full_hermes_fixture(tgt_h, canary, "/home/djbclark", permissive=False, vps_mode=True, bailian_dir=tgt_bl)

    src_git = {
        "is_git_repo": True, "head_sha": "0000000100000001000000010000000100000001", "branch": "master",
        "remote_url_sha256": "rem1", "refs_sha256": "refs1", "index_sha256": "idx1",
        "count_objects": {"count": "10", "in-pack": "100"}, "bundle_sha256": "1" * 64, "fsck_ok": True,
        "git_snapshot_tar_sha256": "2" * 64,
        "git_internal_manifest": {
            "meta_files": {"HEAD": {"type": "file", "size": 23, "sha256": "h1"}, "index": {"type": "file", "size": 128, "sha256": "idx1"}, "config": {"type": "file", "size": 64, "sha256": "cfg1"}},
            "refs_files": {"refs/heads/master": {"type": "file", "size": 41, "sha256": "ref1"}},
            "objects": {"objects/ab/cdef0123456789": {"type": "file", "size": 55, "sha256": "unreach1"}},
            "reflogs": {"logs/HEAD": {"type": "file", "size": 90, "sha256": "log1"}},
        },
        "porcelain_entries": [{"status": " M", "path": "config.yaml"}], "porcelain_total": 1,
        "porcelain_digests": {"config.yaml": {"type": "file", "sha256": "a", "canonical_sha256": "c"}},
    }
    # G1 two-layer: target adds ' M' ONLY for enumerated skills/bailian-docs-llm-wiki!
    tgt_git = {
        **src_git,
        "porcelain_entries": [
            {"status": " M", "path": "config.yaml"},
            {"status": " M", "path": "skills/bailian-docs-llm-wiki"},
        ],
        "porcelain_total": 2,
    }

    good_staged_listeners = {
        "applicable": True, "ok": True,
        "ports": {
            "9119": ["100.82.208.87"],
            "4000": ["127.0.0.1"], "5433": ["127.0.0.1"], "8890": ["127.0.0.1"],
            "18790": ["127.0.0.1"], "18791": ["127.0.0.1"], "18796": ["127.0.0.1"],
            "18800": ["127.0.0.1"], "18802": ["127.0.0.1"], "18805": ["127.0.0.1"],
        },
    }
    good_serve = {"applicable": True, "ok": True, "routes": {"443": {"/": "http://127.0.0.1:8642"}, "7263": {"/": "http://127.0.0.1:7263"}}}
    good_pg = {
        "reachable": True, "public_table_count": 102, "public_tables_sha256": "pgsha",
        "dump_sha256": "pgdump-sha-1", "selected_row_counts": {"LiteLLM_VerificationToken": 12},
        "all_table_row_counts": {"LiteLLM_VerificationToken": 12},
    }
    good_broker = {
        "ok": True,
        "present": {
            "HERMES_MCP_TOKEN": True, "HERMES_DASHBOARD_BASIC_AUTH_SECRET": True, "XAI_OAUTH_BRIDGE_TOKEN": True,
            "CLINE_PASS_KEY_2_TE": True, "CLINE_API_KEY": True, "OPENROUTER_API_KEY": True,
            "LITELLM_MASTER_KEY": True, "LITELLM_SALT_KEY": True,
        },
        "unset": [],
    }
    good_vps_svcs = {
        u: {
            "probe_ok": True, "load_state": "loaded", "user": "djbclark",
            "running": u not in parity_mod.STAGED_HELD_NIXOS_UNITS,
            "active_state": "inactive" if u in parity_mod.STAGED_HELD_NIXOS_UNITS else "active",
            "tz": "America/New_York", "tz_source": "proc_environ",
        }
        for u in parity_mod.REQUIRED_LOADED_NIXOS_UNITS
    }

    run_id = "test-run-001"
    with mock.patch.object(base_mod, "inspect_services", return_value=({}, {"active": True, "functional": True})), \
         mock.patch.object(base_mod, "inspect_hermes_git", return_value=src_git), \
         mock.patch.object(base_mod, "inspect_litellm_pg", return_value=good_pg), \
         mock.patch.object(base_mod, "inspect_paseo_and_unmanaged_runtime", return_value={"paseo_hermes_provider": {"explicit_enabled": None}, "unmanaged_runtime_jobs": []}), \
         mock.patch.object(base_mod.shutil, "which", return_value="/usr/bin/bl"):
        src_snap = base_mod.collect_baseline(
            "macos", src_h, REPO_ROOT, tmp_path, signal_dir=src_sig, bm_dir=src_bm, kb_md_dir=src_kb,
            hermes_mem_dir=src_hm, arxiv_dir=src_ax, ext_skills_dir=src_sk, bailian_dir=src_bl, paseo_config=src_pc,
            run_id=run_id, skip_broker=True,
        )
    src_snap["hostname"] = "bigmac"
    src_snap["host_timezone"] = "America/New_York"
    assert canary not in json.dumps(src_snap)

    with mock.patch.object(base_mod, "inspect_services", return_value=(good_vps_svcs, {"active": False, "functional": False})), \
         mock.patch.object(base_mod, "inspect_hermes_git", return_value=tgt_git), \
         mock.patch.object(base_mod, "inspect_listeners_linux", return_value=good_staged_listeners), \
         mock.patch.object(base_mod, "inspect_tailscale_serve_linux", return_value=good_serve), \
         mock.patch.object(base_mod, "inspect_bot_screen_linux", return_value={"applicable": True, "ok": True, "missing": []}), \
         mock.patch.object(base_mod, "inspect_litellm_pg", return_value=good_pg), \
         mock.patch.object(base_mod, "inspect_broker_keys", return_value=good_broker), \
         mock.patch.object(base_mod, "inspect_paseo_and_unmanaged_runtime", return_value={"paseo_hermes_provider": {"explicit_enabled": False}, "unmanaged_runtime_jobs": []}), \
         mock.patch.object(base_mod.shutil, "which", return_value="/usr/bin/bl"):
        tgt_snap = base_mod.collect_baseline(
            "nixos", tgt_h, REPO_ROOT, tmp_path, signal_dir=tgt_sig, bm_dir=tgt_bm, kb_md_dir=tgt_kb,
            hermes_mem_dir=tgt_hm, arxiv_dir=tgt_ax, ext_skills_dir=tgt_sk, bailian_dir=tgt_bl, paseo_config=tgt_pc,
            run_id=run_id,
        )
    tgt_snap["hostname"] = "vps-hub"
    tgt_snap["host_timezone"] = "UTC"
    assert canary not in json.dumps(tgt_snap)

    from hermes_external_inventory_evidence import COMMANDS

    def external_inventory(captured_at):
        hosts = {
            host: {
                "schema_version": 2,
                "hostname": host,
                "captured_at_utc": captured_at,
                "commands": dict.fromkeys(COMMANDS, "/usr/local/bin/fixture"),
                "hermes_absolute_mac_symlinks": [],
            }
            for host in ("bigmac", "mac", "vps-hub")
        }
        return base_mod.seal_external_inventory(
            {"schema_version": 2, "collected_at_utc": captured_at, "hosts": hosts},
            run_id=run_id,
        )

    good_ext = external_inventory(tgt_snap["collected_at_utc"])

    def _cp(b, t, tf=None, **kw):
        kw.setdefault("external_inventory", good_ext)
        kw.setdefault("post_external_inventory", good_ext)
        return parity_mod.check_parity(b, t, manifest_keys, transforms if tf is None else tf, **kw)

    manifest_keys = set(good_broker["present"].keys())
    transforms = {k: dict(v) for k, v in parity_mod.DEFAULT_PLATFORM_TRANSFORMS.items()}
    # Without cron/scripts/portable.sh in platform_transforms, changing its shebang MUST fail closed!
    unlisted_res = _cp(src_snap, tgt_snap, stage="staged", expect_cron_count=6, require_bot_screen=True)
    assert unlisted_res["ok"] is False and any("portable.sh" in g for g in unlisted_res["gaps"])
    # Path-only entry without before/after sha256 MUST STILL fail closed (repro #2)!
    transforms["cron/scripts/portable.sh"] = {"kind": "script_linux_port"}
    assert _cp(src_snap, tgt_snap, stage="staged", expect_cron_count=6, require_bot_screen=True)["ok"] is False
    # Verified before_sha256 + after_sha256 transform receipt passes!
    transforms["cron/scripts/portable.sh"] = {
        "kind": "script_linux_port",
        "before_sha256": src_snap["tree_manifest"]["cron/scripts/portable.sh"]["sha256"],
        "after_sha256": tgt_snap["tree_manifest"]["cron/scripts/portable.sh"]["sha256"],
    }
    ok_res = _cp(src_snap, tgt_snap, stage="staged", expect_cron_count=6, require_bot_screen=True)
    assert ok_res["ok"] is True, ok_res
    assert len(ok_res["cron_classifications"]) == 6

    # Omitting external-state v2 inventory during staged MUST fail closed!
    assert parity_mod.check_parity(src_snap, tgt_snap, manifest_keys, transforms, stage="staged")["ok"] is False

    # M-d: Forged receipt_sha256 OR empty host commands MUST fail closed!
    forged_ext = dict(good_ext, receipt_sha256="not-a-digest-xyz12345")
    assert _cp(src_snap, tgt_snap, external_inventory=forged_ext, post_external_inventory=forged_ext)["ok"] is False
    bad_hex_ext = dict(good_ext, receipt_sha256="a" * 64)
    assert _cp(src_snap, tgt_snap, external_inventory=bad_hex_ext, post_external_inventory=bad_hex_ext)["ok"] is False
    empty_host_ext = base_mod.seal_external_inventory(
        {
            "schema_version": 2,
            "collected_at_utc": tgt_snap["collected_at_utc"],
            "hosts": {"bigmac": {"commands": {}}, "mac": {"commands": {}}, "vps-hub": {"commands": {}, "hermes_absolute_mac_symlinks": []}},
        },
        run_id=run_id,
    )
    assert _cp(src_snap, tgt_snap, external_inventory=empty_host_ext, post_external_inventory=empty_host_ext)["ok"] is False

    # M-a: Unclassified cron job MUST be a gap at every stage even without expect_cron_count!
    unk_src = json.loads(json.dumps(src_snap))
    unk_tgt = json.loads(json.dumps(tgt_snap))
    unk_job = {"id": "unclassified-xyz", "name": "Rogue", "enabled": True, "schedule": "every 5m", "canonical_payload_sha256": "x", "script_deps": {}}
    unk_src["cron"]["jobs"]["unclassified-xyz"] = unk_job
    unk_tgt["cron"]["jobs"]["unclassified-xyz"] = unk_job
    r_unk_cron = _cp(
        base_mod.seal_receipt(dict(unk_src, phase="final-source")),
        base_mod.seal_receipt(dict(unk_tgt, phase="pre-release")),
        stage="pre-release",
    )
    assert r_unk_cron["ok"] is False and any("unclassified cron job" in g for g in r_unk_cron["gaps"])

    # M-c: Final stages reject --skip-* and --allow-* bypass flags with exit 2!
    b_path = tmp_path / "b.json"
    t_path = tmp_path / "t.json"
    b_path.write_text(json.dumps(src_snap))
    t_path.write_text(json.dumps(tgt_snap))
    for flag in ("--skip-external-parity", "--skip-pg-parity", "--skip-freshness", "--skip-external-inventory-check", "--allow-non-nixos-target"):
        assert parity_mod.main(["--baseline", str(b_path), "--target", str(t_path), "--stage", "post-cutover", flag]) == 2
        assert parity_mod.main(["--baseline", str(b_path), "--target", str(t_path), "--stage", "pre-release", flag]) == 2

    # LOW #5: Missing --git-snapshot-tar fails closed (exit 2); dirty_count=None on nested hermes-agent fails!
    assert base_mod.main(["--json", "--hermes-home", str(src_h), "--git-snapshot-tar", str(tmp_path / "missing.tar"), "--skip-broker"]) == 2
    dirty_none_src = json.loads(json.dumps(src_snap))
    dirty_none_tgt = json.loads(json.dumps(tgt_snap))
    dirty_none_src["hermes_agent_repo"] = {"present": True, "head_sha": "abc", "dirty_count": 0}
    dirty_none_tgt["hermes_agent_repo"] = {"present": True, "head_sha": "abc", "dirty_count": None}
    assert _cp(dirty_none_src, dirty_none_tgt)["ok"] is False

    # LOW #8: Staged held unit in 'activating' state fails; omitted probe_ok fails (unverifiable)!
    act_tgt = json.loads(json.dumps(tgt_snap))
    act_tgt["services"]["hermes-gateway.service"]["active_state"] = "activating"
    assert _cp(src_snap, act_tgt, stage="staged")["ok"] is False
    no_probe = json.loads(json.dumps(tgt_snap))
    no_probe["services"]["hermes-gateway.service"].pop("probe_ok", None)
    assert _cp(src_snap, no_probe, stage="staged")["unverifiable"]

    # Omitting run_id on BOTH snapshots MUST fail closed (unverifiable)!
    no_run_src = json.loads(json.dumps(src_snap))
    no_run_tgt = json.loads(json.dumps(tgt_snap))
    no_run_src.pop("run_id", None)
    no_run_tgt.pop("run_id", None)
    assert _cp(no_run_src, no_run_tgt)["unverifiable"]

    # Target host_timezone != UTC MUST fail closed!
    bad_htz = json.loads(json.dumps(tgt_snap))
    bad_htz["host_timezone"] = "America/New_York"
    assert _cp(src_snap, bad_htz)["ok"] is False

    # Staged dual-run service-state regressions: gateway OR memory-journal running during staged MUST fail!
    staged_gw = json.loads(json.dumps(tgt_snap))
    staged_gw["services"]["hermes-gateway.service"]["running"] = True
    assert _cp(src_snap, staged_gw, stage="staged")["ok"] is False
    staged_mj = json.loads(json.dumps(tgt_snap))
    staged_mj["services"]["hermes-memory-journal.timer"]["running"] = True
    assert _cp(src_snap, staged_mj, stage="staged")["ok"] is False

    # Recursive .git preservation regressions: corrupt index, removed unreachable object, missing reflog!
    corrupt_idx = json.loads(json.dumps(tgt_snap))
    corrupt_idx["git_worktree"]["git_internal_manifest"]["meta_files"]["index"]["sha256"] = "corrupt"
    assert _cp(src_snap, corrupt_idx)["ok"] is False
    lost_obj = json.loads(json.dumps(tgt_snap))
    lost_obj["git_worktree"]["git_internal_manifest"]["objects"].clear()
    assert _cp(src_snap, lost_obj)["ok"] is False
    lost_log = json.loads(json.dumps(tgt_snap))
    lost_log["git_worktree"]["git_internal_manifest"]["reflogs"].clear()
    assert _cp(src_snap, lost_log)["ok"] is False

    # Adversary A1 test: missing unenumerated file MUST fail!
    miss_file = json.loads(json.dumps(tgt_snap))
    del miss_file["tree_manifest"]["extra_unenumerated_file.txt"]
    r = _cp(src_snap, miss_file)
    assert r["ok"] is False and any("extra_unenumerated_file.txt" in g for g in r["gaps"])

    # Adversary G1 test: identical files with NO .git MUST fail!
    no_git = json.loads(json.dumps(tgt_snap))
    no_git["git_worktree"] = {"is_git_repo": False}
    r = _cp(src_snap, no_git)
    assert r["ok"] is False and any("Git worktree" in g for g in r["gaps"])

    # Adversary G1 two-layer test: unexpected new porcelain ' M' NOT in platform_transforms MUST fail!
    bad_porc = json.loads(json.dumps(tgt_snap))
    bad_porc["git_worktree"]["porcelain_entries"].append({"status": " M", "path": "SOUL.md"})
    r = _cp(src_snap, bad_porc)
    assert r["ok"] is False and any("SOUL.md" in g for g in r["gaps"])

    # Adversary C1 test: empty listeners MUST fail; ss failure -> unverifiable; non-nixos target MUST NOT skip gates!
    empty_l = json.loads(json.dumps(tgt_snap))
    empty_l["listeners_meta"]["ports"] = {}
    assert _cp(src_snap, empty_l)["ok"] is False
    ss_fail = json.loads(json.dumps(tgt_snap))
    ss_fail["listeners_probe_ok"] = False
    assert _cp(src_snap, ss_fail)["unverifiable"]
    macos_tgt = json.loads(json.dumps(tgt_snap))
    macos_tgt["platform"] = "macos"
    assert _cp(src_snap, macos_tgt)["ok"] is False

    # Adversary B5 test: key in manifest but NOT seeded in live broker MUST fail!
    unseeded = json.loads(json.dumps(tgt_snap))
    unseeded["broker_keys"]["present"]["HERMES_MCP_TOKEN"] = False
    r = _cp(src_snap, unseeded)
    assert r["ok"] is False and any("NOT seeded" in g for g in r["gaps"])

    # Auth credential_pool loss MUST fail!
    lost_pool = json.loads(json.dumps(tgt_snap))
    lost_pool["auth"]["credential_pool"] = {}
    r = _cp(src_snap, lost_pool)
    assert r["ok"] is False and any("credential_pool" in g for g in r["gaps"])

    # Signal 18765 running during staging MUST fail; Signal stopped post-cutover MUST fail!
    sig_staged = json.loads(json.dumps(tgt_snap))
    sig_staged["listeners_meta"]["ports"]["18765"] = ["127.0.0.1"]
    assert _cp(src_snap, sig_staged, stage="staged")["ok"] is False
    assert _cp(src_snap, tgt_snap, stage="post-cutover")["ok"] is False

    # Paseo Hermes provider not explicitly enabled=false during staging MUST fail!
    bad_paseo = json.loads(json.dumps(tgt_snap))
    bad_paseo["paseo_hermes_provider"]["explicit_enabled"] = None
    assert _cp(src_snap, bad_paseo, stage="staged")["ok"] is False

    # Missing source-valid external skill MUST fail!
    miss_sk = json.loads(json.dumps(tgt_snap))
    miss_sk["external_skills"]["resolving"] = {}
    r = _cp(src_snap, miss_sk)
    assert r["ok"] is False and any("external skill" in g for g in r["gaps"])

    # Basic Memory permissive 0644 memory.db on target MUST fail!
    perm_bm = json.loads(json.dumps(tgt_snap))
    perm_bm["sensitive_file_modes"]["basic-memory/memory.db"]["mode"] = "0644"
    r = _cp(src_snap, perm_bm)
    assert r["ok"] is False and any("basic-memory/memory.db" in g for g in r["gaps"])

    # R2 H1: empty tree_manifest OR vacuous all-absent source surfaces MUST return unverifiable!
    empty_tree = json.loads(json.dumps(src_snap))
    empty_tree["tree_manifest"] = {}
    assert _cp(empty_tree, tgt_snap)["unverifiable"]

    vacuous_src = json.loads(json.dumps(src_snap))
    vacuous_src["signal_state"] = {"present": False}
    vacuous_src["litellm_pg"] = {"reachable": False}
    vacuous_src["basic_memory"] = {"present": False}
    vacuous_src["arxiv_papers"] = {"present": False}
    vacuous_src["external_skills"] = {"present": False}
    vacuous_src["bailian"] = {"present": False}
    assert _cp(vacuous_src, tgt_snap)["unverifiable"]

    # R2 M2: allowlist config sanitizer redacts X-Api-Key, PASSPHRASE, args, URL queries; content scan drops free text!
    secret_cfg = tmp_path / "secret_cfg.yaml"
    secret_cfg.write_text(
        "model:\n  default: grok-4\n  X-Api-Key: LIVE_HDR_SECRET\n  PASSPHRASE: LIVE_PASS_SECRET\n"
        "mcp_servers:\n  s1:\n    url: https://user:pw@example.test/mcp?api_key=LIVE_QRY_SECRET\n"
        "    args: ['--token', 'LIVE_ARG_SECRET']\n",
        encoding="utf-8",
    )
    san = base_mod.parse_config_yaml(secret_cfg)
    san_dump = json.dumps(san)
    for leak in ("LIVE_HDR_SECRET", "LIVE_PASS_SECRET", "LIVE_QRY_SECRET", "LIVE_ARG_SECRET", "user:pw"):
        assert leak not in san_dump, f"config sanitizer leaked {leak}"
    freetext = tmp_path / "notes.txt"
    freetext.write_text("my password is hunter2-LIVE: note\nAPI_KEY=real\n", encoding="utf-8")
    keys_found = base_mod._scan_content_secret_keys(freetext)
    assert keys_found == ["API_KEY"]

    # R2 M3: top-level anchored exclusions keep skills/foo/tools/helper.py and skills/foo/uv.lock!
    sk_sub = tmp_path / "m3_hermes"
    (sk_sub / "tools").mkdir(parents=True)
    (sk_sub / "tools" / "top_bin").write_text("skip")
    (sk_sub / "skills" / "my-skill" / "tools").mkdir(parents=True)
    (sk_sub / "skills" / "my-skill" / "tools" / "helper.py").write_text("keep")
    (sk_sub / "skills" / "my-skill" / "uv.lock").write_text("keep")
    m3_manifest, _, _ = base_mod.inspect_whole_tree_manifest(sk_sub)
    assert "tools/top_bin" not in m3_manifest
    assert "skills/my-skill/tools/helper.py" in m3_manifest
    assert "skills/my-skill/uv.lock" in m3_manifest

    # 36/36 cron classification coverage (all 4 axes, boolean vps_enabled, baseline_health/cadence, exit-10 vs transport)!
    assert len(parity_mod.CRON_JOB_CLASSIFICATIONS) == 36
    for jid, spec in parity_mod.CRON_JOB_CLASSIFICATIONS.items():
        assert {"execution_hosts", "external_state_paths", "commands", "delivery_route"} <= set(spec), jid
        assert isinstance(spec.get("vps_enabled"), bool), jid
        assert spec.get("baseline_health") and spec.get("cadence"), jid
    assert parity_mod.classify_cron_run_outcome("a5a1d18b8389", 10) == "baseline_alert_preserved"
    assert parity_mod.classify_cron_run_outcome("686a1823ce6d", 10) == "baseline_alert_preserved"
    assert parity_mod.classify_cron_run_outcome("a5a1d18b8389", 127) == "gating_transport_or_interpreter_failure"
    assert parity_mod.classify_cron_run_outcome("39d3abfde579", 255) == "gating_transport_or_interpreter_failure"

    # R2 H1 / M3: exclusion_allowlist mismatch fails!
    bad_excl = json.loads(json.dumps(tgt_snap))
    bad_excl["exclusion_allowlist"] = {"/custom": "unapproved"}
    assert _cp(src_snap, bad_excl)["ok"] is False

    # Missing source-required binary fails closed; arbitrary --retire-command MUST fail!
    miss_bin = json.loads(json.dumps(tgt_snap))
    miss_bin["required_commands"]["psql"] = False
    src_with_psql = json.loads(json.dumps(src_snap))
    src_with_psql["required_commands"]["psql"] = True
    r_bin = _cp(src_with_psql, miss_bin)
    assert r_bin["ok"] is False and any("psql" in g for g in r_bin["gaps"])
    assert _cp(src_with_psql, miss_bin, retired_commands={"psql"})["ok"] is False

    # Repro #1, #3, #4, #5 + G1 index + evidence-binding host/freshness checks
    extra_tgt = json.loads(json.dumps(tgt_snap))
    extra_tgt["tree_manifest"]["unknown-extra.bin"] = {"type": "file", "sha256": "x", "mode": "0600", "owner_class": "self"}
    assert _cp(src_snap, extra_tgt)["ok"] is False

    extra_rows = json.loads(json.dumps(tgt_snap))
    extra_rows["sqlite_dbs"]["state.db"]["tables"]["items"] = 2
    assert _cp(src_snap, extra_rows, stage="staged")["ok"] is False

    zero_bm = json.loads(json.dumps(tgt_snap))
    zero_bm["basic_memory"]["memory_db"]["tables"]["notes"] = 0
    assert _cp(src_snap, zero_bm, stage="staged")["ok"] is False

    bad_idx = json.loads(json.dumps(tgt_snap))
    bad_idx["git_worktree"]["index_sha256"] = "different-index"
    assert _cp(src_snap, bad_idx)["ok"] is False

    wrong_host = json.loads(json.dumps(tgt_snap))
    wrong_host["hostname"] = "wrong-box"
    assert _cp(src_snap, wrong_host)["unverifiable"]

    stale_src = json.loads(json.dumps(src_snap))
    stale_src["collected_at_utc"] = "2020-01-01T00:00:00Z"
    assert _cp(stale_src, tgt_snap, enforce_freshness=True)["unverifiable"]

    # Leftover /Users/ absolute symlink on target MUST fail
    mac_lnk = json.loads(json.dumps(tgt_snap))
    mac_lnk["hermes_absolute_mac_symlinks"] = ["skills/bailian-docs-llm-wiki"]
    assert _cp(src_snap, mac_lnk)["ok"] is False

    # 4620fcd9c175 external alerted.json missing on target MUST fail
    src_cw = json.loads(json.dumps(src_snap))
    src_cw["cron_adjacent_state"]["hermes_context_watch"] = {"present": True, "sha256": "abc"}
    assert _cp(src_cw, tgt_snap)["ok"] is False

    # Orca/agent-stats/session-watch enabled on vps-hub MUST fail
    for mac_jid in ("a5a1d18b8389", "aba7fec8f5f8", "686a1823ce6d", "9af9aeff6a7f", "7815f71831f5"):
        assert mac_jid in parity_mod.MAC_ONLY_DISABLED_CRONS
        assert set(parity_mod.CRON_JOB_CLASSIFICATIONS[mac_jid].keys()) >= {"execution_hosts", "external_state_paths", "commands", "delivery_route"}

    # Split-brain S1 scheduler on vps-hub OR non-advancing checkpoint MUST fail
    s1_split = json.loads(json.dumps(tgt_snap))
    s1_split["s1_evidence"]["scheduler_loaded"] = True
    assert _cp(src_snap, s1_split)["ok"] is False
    assert _cp(src_snap, tgt_snap, s1_post_checkpoint_id=296825)["ok"] is False
    assert _cp(src_snap, tgt_snap, s1_post_checkpoint_id=296826)["ok"] is True

    # Duplicate memory-journal cron 1ccb235e9d50 enabled alongside timer MUST fail!
    dup_j_src = json.loads(json.dumps(src_snap))
    dup_j_tgt = json.loads(json.dumps(tgt_snap))
    dup_j_src["cron"]["jobs"]["1ccb235e9d50"] = {"id": "1ccb235e9d50", "enabled": True, "schedule": "every 5m", "canonical_payload_sha256": "x", "script_deps": {}}
    dup_j_tgt["cron"]["jobs"]["1ccb235e9d50"] = {"id": "1ccb235e9d50", "enabled": True, "schedule": "every 5m", "canonical_payload_sha256": "x", "script_deps": {}}
    r_dup = _cp(dup_j_src, dup_j_tgt)
    assert r_dup["ok"] is False and any("1ccb235e9d50" in g for g in r_dup["gaps"])

    # Staged PG row count requires EXACT match to exported dump snapshot (not lower-bound only!)
    pg_diff = json.loads(json.dumps(tgt_snap))
    pg_diff["litellm_pg"]["selected_row_counts"]["LiteLLM_VerificationToken"] = 13
    r_pg = _cp(src_snap, pg_diff, stage="staged")
    assert r_pg["ok"] is False and any("exact snapshot mismatch" in g for g in r_pg["gaps"])

    # Post-cutover requires active gateway + active timers (oneshot services may be idle), provider DISABLED,
    # doctor, MCP, Shortwave>=2, canonically sealed external-state v2, sealed S1 receipt, and phase-bound cron receipts!
    import datetime as _dt
    now_dt = _dt.datetime.now(_dt.timezone.utc).replace(microsecond=0)
    pre_ts = (now_dt - _dt.timedelta(minutes=10)).isoformat().replace("+00:00", "Z")
    cutover_ts = (now_dt - _dt.timedelta(minutes=5)).isoformat().replace("+00:00", "Z")
    item_ts = (now_dt - _dt.timedelta(minutes=3)).isoformat().replace("+00:00", "Z")
    env_ts = (now_dt - _dt.timedelta(minutes=1)).isoformat().replace("+00:00", "Z")
    post_ts = now_dt.isoformat().replace("+00:00", "Z")

    post_src = json.loads(json.dumps(src_snap))
    post_src["collected_at_utc"] = pre_ts
    post_src["phase"] = "final-source"
    tailnet_ip = sorted(parity_mod.TAILNET_ONLY_PORTS["14012"])[0]
    post_tgt = json.loads(json.dumps(tgt_snap))
    post_tgt["collected_at_utc"] = post_ts
    post_tgt["phase"] = "post-cutover"
    post_tgt["listeners_meta"]["ports"]["14011"] = ["127.0.0.1"]
    post_tgt["listeners_meta"]["ports"]["14012"] = [tailnet_ip]
    post_tgt["listeners_meta"]["ports"]["18765"] = ["127.0.0.1"]
    for u in parity_mod.POST_CUTOVER_ACTIVE_NIXOS_UNITS:
        post_tgt["services"][u]["running"] = True
        post_tgt["services"][u]["active_state"] = "active"
    # Oneshot services may be idle between timer ticks while timers are active!
    post_tgt["services"]["hermes-memory-journal.service"]["running"] = False
    post_tgt["services"]["hermes-gateway-fork-invariants.service"]["running"] = False
    post_src["s1_evidence"]["scheduler_loaded"] = False
    post_src["s1_evidence"]["hermes_checkpoint_id"] = 300000
    post_src = base_mod.seal_receipt(post_src)
    post_tgt = base_mod.seal_receipt(post_tgt)
    r_post_missing = parity_mod.check_parity(
        post_src, post_tgt, manifest_keys, transforms, stage="post-cutover",
    )
    assert r_post_missing["ok"] is False and len(r_post_missing["gaps"]) >= 6

    full_doc = {p: True for p in parity_mod.BASELINE_GREEN_PROVIDERS}
    full_mcp = dict(parity_mod.DEFAULT_MIN_MCP_TOOLS)
    full_s1 = parity_mod.seal_receipt({
        "schema_version": 2,
        "run_id": run_id,
        "host": "bigmac",
        "collected_at_utc": post_ts,
        "source_uri": parity_mod.EXPECTED_S1_LEGACY_URI,
        "replay_created": False,
        "replay_hash_match": True,
        "hermes_uri_count": 1,
        "bad_stream_preserved": True,
        "pre_checkpoint_id": 300000,
        "boundary_id": 300000,
        "post_checkpoint_id": 300001,
        "created_events": 1,
        "cutover_started_at_utc": cutover_ts,
        "post_activation_event_at_utc": item_ts,
    })
    cron_jobs_map = {}
    for jid, bjob in post_src["cron"]["jobs"].items():
        spec = parity_mod.CRON_JOB_CLASSIFICATIONS[jid]
        if spec.get("receipt_required") and (bjob.get("enabled") or spec.get("vps_enabled")):
            for host in spec["execution_hosts"]:
                cron_jobs_map[f"{jid}@{host}"] = {
                    "host": host,
                    "run_id": run_id,
                    "timestamp_utc": item_ts,
                    "exit_code": 2 if jid == "9d3c911fc0c5" else 0,
                    "stdout_sha256": "c" * 64,
                    "execution_record_sha256": "d" * 64,
                }
    full_cron_rec = base_mod.seal_cron_receipts(
        cron_jobs_map, run_id=run_id, cutover_started_at_utc=cutover_ts, collected_at_utc=env_ts,
    )

    bridge = parity_mod.shortwave_bridge
    bridge_root = tmp_path / "shortwave"
    bridge_root.mkdir(mode=0o700)
    source_snapshot = tmp_path / "shortwave-latest.json"
    source_snapshot.write_text(json.dumps({"received_at": pre_ts, "todos": []}))
    with mock.patch.object(bridge, "now", return_value=item_ts):
        bridge.receive(bridge_root, run_id, cutover_ts, bridge.package(source_snapshot, run_id))
    with mock.patch.object(bridge, "now", return_value=env_ts):
        bridge.receive(bridge_root, run_id, cutover_ts, bridge.package(source_snapshot, run_id))
    shortwave = bridge.evidence(bridge_root, run_id, cutover_ts, env_ts)
    readiness_snapshot = {"platform": "systemd", "target": "hermes-gateway.service"}
    ready = base_mod.seal_receipt({
        "ok": True, "mode": "gateway-ready", "run_id": run_id, "hostname": "vps-hub",
        "before": dict(readiness_snapshot, held=True, running=False, captured_at_utc=pre_ts),
        "after": dict(readiness_snapshot, held=False, running=True, loop_tick_ready=True, captured_at_utc=cutover_ts),
    })
    pre_target = base_mod.seal_receipt(dict(
        tgt_snap, phase="pre-release",
        collected_at_utc=(now_dt - _dt.timedelta(minutes=7)).isoformat(),
    ))
    post_inputs = dict(
        stage="post-cutover", doctor_green_map=full_doc, mcp_tool_counts=full_mcp,
        shortwave_receipts=None, shortwave_receipt_root=None,
        s1_boundary_receipt=full_s1, cron_receipts=full_cron_rec,
        cutover_started_at_utc=cutover_ts, activation_evidence=ready,
        pre_release_target=pre_target, enforce_freshness=True,
        post_external_inventory=external_inventory(env_ts),
        litellm_gate_evidence={"ok": True},
    )

    def post_check(baseline=post_src, target=post_tgt, **overrides):
        return _cp(baseline, target, **{**post_inputs, **overrides})

    r_post_ok = post_check()
    assert r_post_ok["ok"] is True, r_post_ok
    assert "9d3c911fc0c5@bigmac" not in cron_jobs_map
    sw_enabled_tgt = json.loads(json.dumps(post_tgt))
    sw_enabled_tgt["cron"]["jobs"]["9d3c911fc0c5"]["enabled"] = True
    sw_enabled_tgt = base_mod.seal_receipt(sw_enabled_tgt)
    assert any("9d3c911fc0c5" in gap for gap in post_check(target=sw_enabled_tgt)["gaps"])
    r_sw_opt = post_check(shortwave_receipts=shortwave, shortwave_receipt_root=bridge_root)
    assert r_sw_opt["ok"] is True, r_sw_opt
    assert any("source collection remains baseline red" in warning for warning in r_sw_opt["warnings"])
    latest = shortwave["receipts"][-1]
    target_payload = bridge_root / "generations" / latest["generation_id"] / "latest.json"
    target_payload.chmod(0o644)
    assert any("mode 0600" in gap for gap in post_check(shortwave_receipts=shortwave, shortwave_receipt_root=bridge_root)["gaps"])
    target_payload.chmod(0o600)
    assert post_check(shortwave_receipts=shortwave, shortwave_receipt_root=bridge_root)["ok"]
    assert any(
        "must match the verified readiness evidence" in gap
        for gap in post_check(cutover_started_at_utc=None)["gaps"]
    )
    assert any(
        "checkpoint advancement" in gap
        for gap in post_check(s1_boundary_receipt=base_mod.seal_receipt(dict(full_s1, created_events=0)))["gaps"]
    )
    assert any(
        "snapshot receipt_sha256" in gap for gap in post_check(baseline={
            key: value for key, value in post_src.items() if key != "receipt_sha256"
        })["unverifiable"]
    )

    # M-b phase-binding regressions (cases A-E + future S1/external receipts):
    future_ts = (now_dt + _dt.timedelta(days=1)).isoformat().replace("+00:00", "Z")
    # 1. Missing cron_receipts -> FAIL
    assert post_check(cron_receipts=None)["ok"] is False
    # 2. Case A: Stale envelope collected_at_utc=2020-01-01 + item equal to pre-release baseline -> FAIL!
    stale_phase_jobs = {k: dict(v, timestamp_utc=pre_ts) for k, v in cron_jobs_map.items()}
    stale_phase_rec = base_mod.seal_cron_receipts(stale_phase_jobs, run_id=run_id, collected_at_utc="2020-01-01T00:00:00Z")
    r_stale_phase = post_check(cron_receipts=stale_phase_rec)
    assert r_stale_phase["ok"] is False and len(r_stale_phase["gaps"]) >= 3
    # 3. Case B: Item timestamp equal to baseline with fresh envelope -> FAIL!
    eq_base_rec = base_mod.seal_cron_receipts(stale_phase_jobs, run_id=run_id, cutover_started_at_utc=cutover_ts, collected_at_utc=env_ts)
    assert post_check(cron_receipts=eq_base_rec)["ok"] is False
    # 4. Case C: Item timestamp +1d in the future -> FAIL!
    fut_item_jobs = {k: dict(v, timestamp_utc=future_ts) for k, v in cron_jobs_map.items()}
    fut_item_rec = base_mod.seal_cron_receipts(fut_item_jobs, run_id=run_id, cutover_started_at_utc=cutover_ts, collected_at_utc=env_ts)
    assert post_check(cron_receipts=fut_item_rec)["ok"] is False
    # 5. Case D: Envelope collected_at_utc +1d in the future -> FAIL!
    fut_env_rec = base_mod.seal_cron_receipts(cron_jobs_map, run_id=run_id, cutover_started_at_utc=cutover_ts, collected_at_utc=future_ts)
    assert post_check(cron_receipts=fut_env_rec)["ok"] is False
    # 6. Case E: Envelope collected_at_utc garbage string -> FAIL!
    garb_env_rec = base_mod.seal_cron_receipts(cron_jobs_map, run_id=run_id, cutover_started_at_utc=cutover_ts, collected_at_utc="not-a-time")
    assert post_check(cron_receipts=garb_env_rec)["ok"] is False
    # 7. Future S1 receipt AND future external inventory -> FAIL!
    fut_s1 = parity_mod.seal_receipt({**full_s1, "collected_at_utc": future_ts})
    assert post_check(s1_boundary_receipt=fut_s1)["ok"] is False
    fut_ext = parity_mod.seal_receipt({**good_ext, "collected_at_utc": future_ts})
    assert post_check(external_inventory=fut_ext, post_external_inventory=fut_ext)["ok"] is False
    # 8. Missing explicit cutover_started_at_utc -> FAIL!
    no_cutover_rec = base_mod.seal_cron_receipts(cron_jobs_map, run_id=run_id, collected_at_utc=env_ts)
    assert post_check(cron_receipts=no_cutover_rec)["ok"] is False
    # 9. Item timestamp AFTER envelope collected_at_utc capture -> FAIL!
    after_cap_jobs = {k: dict(v, timestamp_utc=post_ts) for k, v in cron_jobs_map.items()}
    after_cap_rec = base_mod.seal_cron_receipts(after_cap_jobs, run_id=run_id, cutover_started_at_utc=cutover_ts, collected_at_utc=env_ts)
    assert post_check(cron_receipts=after_cap_rec)["ok"] is False
    # 10. Missing one (job, host) -> FAIL!
    partial_cron_jobs = dict(cron_jobs_map)
    partial_cron_jobs.pop(next(iter(partial_cron_jobs)))
    partial_cron_rec = base_mod.seal_cron_receipts(partial_cron_jobs, run_id=run_id, cutover_started_at_utc=cutover_ts, collected_at_utc=env_ts)
    assert post_check(cron_receipts=partial_cron_rec)["ok"] is False

    # N3 & N7: Final stages reject --max-age-minutes 99999999 / --s1-min-checkpoint-id 0 / --retire-command; tampered baseline receipt_sha256 fails!
    assert parity_mod.main(["--baseline", str(b_path), "--target", str(t_path), "--stage", "post-cutover", "--max-age-minutes", "99999999"]) == 2
    assert parity_mod.main(["--baseline", str(b_path), "--target", str(t_path), "--stage", "post-cutover", "--s1-min-checkpoint-id", "0"]) == 2
    assert parity_mod.main(["--baseline", str(b_path), "--target", str(t_path), "--stage", "post-cutover", "--retire-command", "plocate"]) == 2
    tampered_base = dict(base_mod.seal_receipt(src_snap), hostname="tampered-after-seal")
    assert _cp(tampered_base, tgt_snap)["unverifiable"]

    # LOW #5 full closure: missing --git-bundle-path exits 2; missing bundle/tar at pre-release FAILS!
    assert base_mod.main(["--json", "--hermes-home", str(src_h), "--git-bundle-path", str(tmp_path / "missing.bundle"), "--skip-broker"]) == 2
    no_bun_src = json.loads(json.dumps(src_snap))
    no_bun_tgt = json.loads(json.dumps(tgt_snap))
    no_bun_src["git_worktree"].pop("bundle_sha256", None)
    no_bun_tgt["git_worktree"].pop("bundle_sha256", None)
    assert _cp(no_bun_src, no_bun_tgt, stage="pre-release")["ok"] is False

    # Post-cutover corruptions MUST fail: gateway stopped, journal timer stopped, fork-invariants timer stopped,
    # Paseo provider enabled (duplicate owner risk), minimal/tampered S1 receipt!
    for stopped_u in ("hermes-gateway.service", "hermes-memory-journal.timer", "hermes-gateway-fork-invariants.timer"):
        bad_p = json.loads(json.dumps(post_tgt))
        bad_p["services"][stopped_u]["running"] = False
        bad_p["services"][stopped_u]["active_state"] = "inactive"
        assert post_check(target=base_mod.seal_receipt(bad_p))["ok"] is False

    dup_owner = json.loads(json.dumps(post_tgt))
    dup_owner["paseo_hermes_provider"]["explicit_enabled"] = True
    assert post_check(target=base_mod.seal_receipt(dup_owner))["ok"] is False

    tampered_s1 = dict(full_s1, post_checkpoint_id=296827)
    assert post_check(s1_boundary_receipt=tampered_s1)["ok"] is False

    # LOW #7: VPS_ROLLBACK_STOP_UNITS includes dashboard + MCP units so rollback drain cannot deadlock!
    drain_mod_check = _load_script("hermes-migrate-drain")
    for req_u in ("hermes-dashboard.service", "hermes-mcp-bridge.service", "hermes-mcp-auth.service"):
        assert req_u in drain_mod_check.VPS_ROLLBACK_STOP_UNITS


def test_final_cutover_and_rollback_drain_and_funnel_probe(tmp_path: Path):
    drain_mod = _load_script("hermes-migrate-drain")
    # final-cutover mode MUST NOT ignore gateway/xai/signal/s1 daemons!
    assert drain_mod._is_final_writer_cmd("/home/djbclark/.local/bin/hermes gateway run") is True
    assert drain_mod._is_final_writer_cmd("python3 /opt/xai_oauth_bridge.py") is True
    assert drain_mod._is_final_writer_cmd("python3 /home/djbclark/ops/site-public-djbclark/bin/s1_hermes.py sink") is True
    assert drain_mod._is_final_writer_cmd("hermes --run-module cron.scripts.memory_journal_consumer") is True

    h = tmp_path / ".hermes"
    h.mkdir()
    paseo_cfg = tmp_path / ".paseo" / "config.json"
    paseo_cfg.parent.mkdir()
    paseo_cfg.write_text(json.dumps({"agents": {"providers": {}}}))
    # Final modes MUST reject --skip-*-check and --allow-absent with exit 2!
    assert drain_mod.main(["--mode", "final-cutover", "--hermes-home", str(h), "--skip-process-check"]) == 2
    assert drain_mod.main(["--mode", "rollback-vps", "--hermes-home", str(h), "--allow-absent"]) == 2

    # Final cutover rejects Paseo Hermes provider lacking explicit enabled=false (using mocks, no --skip flags!)
    with mock.patch.object(drain_mod.Path, "home", return_value=tmp_path), \
         mock.patch.object(drain_mod, "check_processes", return_value=([], None)), \
         mock.patch.object(drain_mod, "check_launchd_final_stopped", return_value=([], None)), \
         mock.patch.object(drain_mod, "check_ports_closed", return_value=([], None)):
        rc = drain_mod.main(["--mode", "final-cutover", "--hermes-home", str(h), "--paseo-config", str(paseo_cfg)])
        assert rc == 1

    # Loaded-idle launchd job (e.g. com.djbclark.s1-ingest waiting) MUST FAIL final-cutover!
    idle_proc = subprocess.CompletedProcess(["launchctl"], 0, stdout="state = waiting\n", stderr="")
    list_proc = subprocess.CompletedProcess(["launchctl"], 0, stdout="", stderr="")
    with mock.patch.object(drain_mod, "_run_argv", side_effect=[idle_proc] * len(drain_mod.BIGMAC_FINAL_STOP_LABELS) + [list_proc]):
        blk, err = drain_mod.check_launchd_final_stopped()
        assert err is None and any("still loaded" in b for b in blk)

    # Probe error in final-cutover returns exit 2 (hold)!
    paseo_cfg.write_text(json.dumps({"agents": {"providers": {"hermes": {"enabled": False}}}}))
    with mock.patch.object(drain_mod.Path, "home", return_value=tmp_path), \
         mock.patch.object(drain_mod, "check_processes", return_value=([], None)), \
         mock.patch.object(drain_mod, "check_launchd_final_stopped", return_value=([], "launchctl failed")):
        rc = drain_mod.main(["--mode", "final-cutover", "--hermes-home", str(h), "--paseo-config", str(paseo_cfg)])
        assert rc == 2

    # bin/funnel_probe.sh fails closed (exit 2) on unknown label or missing inventory host!
    funnel = BIN_DIR / "funnel_probe.sh"
    assert funnel.is_file() and os.access(funnel, os.X_OK)
    r_unk = subprocess.run([str(funnel), "no-such-label"], capture_output=True, text=True, timeout=10, check=False)
    assert r_unk.returncode == 2
    env = dict(os.environ, FUNNEL_INVENTORY_FILE=str(tmp_path / "missing.yml"), FUNNEL_PROBE_SKIP_INTERNET_CHECK="1")
    env.pop("HERMES_MCP_HOST", None)
    r_miss = subprocess.run([str(funnel), "hermes-mcp"], env=env, capture_output=True, text=True, timeout=10, check=False)
    assert r_miss.returncode == 2
    # Verify watchdogd funnel.toml.j2 uses watchdogd_is_mac_funnel_host (independent of site_hermes_host!)
    tmpl = (REPO_ROOT / "roles" / "watchdogd" / "templates" / "watchdogd.d" / "funnel.toml.j2").read_text(encoding="utf-8")
    assert "watchdogd_is_mac_funnel_host" in tmpl
    assert '"saner-mcp", "claude-mcp"' in tmpl

    # Healthy saner/claude + dead hermes MUST fail (no aggregate-any masking!)
    fake_bin = tmp_path / "fakebin"
    fake_bin.mkdir()
    fake_curl = fake_bin / "curl"
    fake_curl.write_text(
        "#!/usr/bin/env bash\n"
        'for a in "$@"; do\n'
        '  case "$a" in\n'
        '    *hermes-mcp*) printf "502"; exit 0 ;;\n'
        '    *saner-mcp*|*claude-mcp*) printf "401"; exit 0 ;;\n'
        '  esac\n'
        'done\n'
        'printf "200"\n',
        encoding="utf-8",
    )
    os.chmod(fake_curl, 0o755)
    fenv = dict(
        os.environ,
        PATH=f"{fake_bin}:{os.environ.get('PATH', '')}",
        FUNNEL_PROBE_SKIP_INTERNET_CHECK="1",
        HERMES_MCP_HOST="vps.example.test",
        SANER_MCP_HOST="mac.example.test",
        CLAUDE_MCP_HOST="mac.example.test",
    )
    r_masked = subprocess.run([str(funnel), "hermes-mcp", "saner-mcp", "claude-mcp"], env=fenv, capture_output=True, text=True, timeout=15, check=False)
    assert r_masked.returncode == 1, f"dead hermes masked by healthy saner/claude! stdout={r_masked.stdout}"
    r_macs_only = subprocess.run([str(funnel), "saner-mcp", "claude-mcp"], env=fenv, capture_output=True, text=True, timeout=15, check=False)
    assert r_macs_only.returncode == 0, f"healthy saner/claude should pass: {r_macs_only.stdout}"
    # Global FUNNEL_HOST=vps.example.test MUST NOT override saner-mcp/claude-mcp host!
    fenv_global = dict(fenv, FUNNEL_HOST="vps-override.example.test")
    fenv_global.pop("SANER_MCP_HOST", None)
    r_saner_global = subprocess.run([str(funnel), "saner-mcp"], env=fenv_global, capture_output=True, text=True, timeout=15, check=False)
    assert "bigmac.greyhound-sidemirror.ts.net" in r_saner_global.stdout and "vps-override.example.test" not in r_saner_global.stdout

    # Exact OAuth redirect_uri parser rejects suffix hosts, userinfo/@, fragments, unapproved paths, and multiple values
    ep_mod = _load_script("hermes-migrate-endpoints")
    exp = "http://192.0.2.10:9119"
    assert ep_mod._exact_redirect_uri_matches("http://192.0.2.10:9119/api/auth/oauth/callback", exp) is True
    assert ep_mod._exact_redirect_uri_matches("http://192.0.2.10:9119.evil/api/auth/oauth/callback", exp) is False
    assert ep_mod._exact_redirect_uri_matches("http://192.0.2.10:9119@evil.example/not-the-approved-callback", exp) is False
    assert ep_mod._exact_redirect_uri_matches("http://attacker@192.0.2.10:9119/api/auth/oauth/callback", exp) is False
    assert ep_mod._exact_redirect_uri_matches("http://192.0.2.10:9119/api/auth/oauth/callback#frag", exp) is False
    assert ep_mod._exact_redirect_uri_matches("http://192.0.2.10:9119/not-the-approved-callback", exp) is False


def test_baseline_compare_only_non_vacuous():
    mod = _load_script("hermes-migrate-baseline")
    good = {"services": {
        "com.djbclark.saner-mcp-bridge": {"probe_ok": True, "running": True, "pid": 10},
        "com.djbclark.saner-mcp-auth": {"probe_ok": True, "running": True, "pid": 11},
    }}
    rc, _ = mod.compare_baselines(good, good, ["saner-mcp"])
    assert rc == 0
    # B9: stopped label fails (1); probe_ok=False or unknown group -> exit 2!
    stopped = json.loads(json.dumps(good))
    stopped["services"]["com.djbclark.saner-mcp-auth"]["running"] = False
    assert mod.compare_baselines(good, stopped, ["saner-mcp"])[0] == 1
    probe_fail = json.loads(json.dumps(good))
    probe_fail["services"]["com.djbclark.saner-mcp-auth"]["probe_ok"] = False
    assert mod.compare_baselines(good, probe_fail, ["saner-mcp"])[0] == 2
    assert mod.compare_baselines(good, good, ["typo-group"])[0] == 2


def test_operator_recorded_litellm_and_bot_screen_waivers(tmp_path: Path):
    parity_mod = _load_script("hermes-migrate-parity")
    sha = "a" * 64
    file_entry = {"sha256": sha, "mode": "0600", "type": "file"}
    transforms = dict(parity_mod.DEFAULT_PLATFORM_TRANSFORMS)
    services = {
        u: {
            "probe_ok": True,
            "load_state": "loaded",
            "user": "djbclark",
            "running": u not in parity_mod.STAGED_HELD_NIXOS_UNITS,
            "active_state": "inactive" if u in parity_mod.STAGED_HELD_NIXOS_UNITS else "active",
            "tz": "America/New_York",
            "tz_source": "proc_environ",
        }
        for u in parity_mod.REQUIRED_LOADED_NIXOS_UNITS
    }
    listeners = {
        p: (["100.82.208.87"] if p == "9119" else ["127.0.0.1"])
        for p in ("9119", "18790", "18791", "5433", "8890", "18796", "18800", "18802", "18805")
    }

    def _snap(host: str, platform: str, pg_dump: str) -> dict:
        return {
            "schema": 4,
            "hostname": host,
            "platform": platform,
            "run_id": "waiver-test-run",
            "tree_manifest": {"only.txt": dict(file_entry)},
            "git_worktree": {"present": False, "error": None},
            "auth": {"parse_error": None},
            "config": {"parse_error": None},
            "cron": {"parse_error": None, "jobs": {}},
            "sqlite_dbs": {},
            "sensitive_file_modes": {},
            "services": dict(services),
            "listeners_probe_ok": True,
            "listeners_meta": {"ports": dict(listeners)},
            "tailscale_serve": {"ok": True, "routes": {"443": {"/": "http://127.0.0.1:8642"}, "7263": {"/": "http://127.0.0.1:7263"}}},
            "paseo_hermes_provider": {"explicit_enabled": False},
            "host_timezone": "UTC" if platform == "nixos" else "America/New_York",
            "bot_screen": {"ok": False, "missing": ["cua-driver"]},
            "litellm_pg": {
                "reachable": True,
                "dump_sha256": pg_dump,
                "public_table_count": 1,
                "public_tables_sha256": sha,
                "selected_row_counts": {"t": 1},
                "all_table_row_counts": {"t": 1},
            },
            "signal_state": {"present": True, "files": {}},
            "basic_memory": {"present": True},
            "arxiv_papers": {"present": True},
            "external_skills": {"present": True},
            "bailian": {"present": True},
        }

    base = _snap("bigmac", "macos", "pg-dump-base")
    tgt = _snap("vps-hub", "nixos", "pg-dump-other")
    waive_litellm = "operator ruling 2026-12-21: LiteLLM on vps-hub NON-GATING for this cutover"
    waive_bot = "operator ruling 2026-12-21: Bot Screen / cua-driver NON-GATING"

    strict = parity_mod.check_parity(
        base,
        tgt,
        manifest_keys=set(),
        platform_transforms=transforms,
        stage="staged",
        require_external_parity=False,
        require_external_inventory=False,
        waive_litellm=None,
        waive_bot_screen=None,
    )
    assert strict["ok"] is False
    assert any("4000" in g or "LiteLLM PG" in g or "litellm.service" in g or "Bot Screen" in g for g in strict["gaps"])

    waived = parity_mod.check_parity(
        base,
        tgt,
        manifest_keys=set(),
        platform_transforms=transforms,
        stage="staged",
        require_external_parity=False,
        require_external_inventory=False,
        waive_litellm=waive_litellm,
        waive_bot_screen=waive_bot,
    )
    assert waived["waivers"]["litellm"]["reason"] == waive_litellm
    assert waived["waivers"]["bot_screen"]["reason"] == waive_bot
    assert waived["waivers_receipt"]["receipt_sha256"] == parity_mod.compute_receipt_sha256(waived["waivers_receipt"])
    assert not any("4000" in g or "LiteLLM PG" in g or "litellm.service" in g or "Bot Screen" in g for g in waived["gaps"])

    b_path = tmp_path / "b.json"
    t_path = tmp_path / "t.json"
    b_path.write_text(json.dumps(base))
    t_path.write_text(json.dumps(tgt))
    assert parity_mod.main(["--baseline", str(b_path), "--target", str(t_path), "--waive-litellm", "   "]) == 2
    assert parity_mod.main(["--baseline", str(b_path), "--target", str(t_path), "--stage", "pre-release", "--skip-pg-parity"]) == 2


def test_operator_recorded_runtime_churn_waiver(tmp_path: Path):
    parity_mod = _load_script("hermes-migrate-parity")
    sha = "a" * 64
    file_entry = {"sha256": sha, "mode": "0600", "type": "file", "owner_class": "self"}
    transforms = dict(parity_mod.DEFAULT_PLATFORM_TRANSFORMS)
    reason = "operator ruling 2026-12-24: RUNTIME-MANAGED paths NON-GATING on vps-hub"
    common = dict(
        manifest_keys=set(),
        platform_transforms=transforms,
        stage="staged",
        require_external_parity=False,
        require_external_inventory=False,
        waive_litellm=reason,
        waive_bot_screen=reason,
    )

    assert parity_mod.is_runtime_churn_managed_path("runtime/provider-plugins/p1/index.js")
    assert parity_mod.is_runtime_churn_managed_path("profiles/default/cache/plugin-catalog.json")
    assert parity_mod.is_runtime_churn_managed_path(".hermes-update-in-progress.tmp")
    assert not parity_mod.is_runtime_churn_managed_path("config.yaml")

    services = {
        u: {
            "probe_ok": True,
            "load_state": "loaded",
            "user": "djbclark",
            "running": u not in parity_mod.STAGED_HELD_NIXOS_UNITS,
            "active_state": "inactive" if u in parity_mod.STAGED_HELD_NIXOS_UNITS else "active",
            "tz": "America/New_York",
            "tz_source": "proc_environ",
        }
        for u in parity_mod.REQUIRED_LOADED_NIXOS_UNITS
    }
    listeners = {
        p: (["100.82.208.87"] if p == "9119" else ["127.0.0.1"])
        for p in ("9119", "18790", "18791", "5433", "8890", "18796", "18800", "18802", "18805")
    }

    def _snap(host: str, platform: str, tree: dict) -> dict:
        return {
            "schema": 4,
            "hostname": host,
            "platform": platform,
            "run_id": "runtime-churn-test",
            "collected_at_utc": "2026-12-24T12:00:00+00:00",
            "tree_manifest": tree,
            "git_worktree": {"is_git_repo": False, "present": False},
            "auth": {"present": False},
            "config": {"present": False},
            "cron": {"parse_error": None, "jobs": {}},
            "sqlite_dbs": {},
            "sensitive_file_modes": {},
            "services": dict(services),
            "listeners_probe_ok": True,
            "listeners_meta": {"ports": dict(listeners)},
            "tailscale_serve": {"ok": True, "routes": {"443": {"/": "http://127.0.0.1:8642"}, "7263": {"/": "http://127.0.0.1:7263"}}},
            "paseo_hermes_provider": {"explicit_enabled": False},
            "host_timezone": "UTC" if platform == "nixos" else "America/New_York",
            "bot_screen": {"ok": True},
            "litellm_pg": {"reachable": False},
            "signal_state": {"present": True, "files": {}},
            "basic_memory": {"present": True},
            "arxiv_papers": {"present": True},
            "external_skills": {"present": True},
            "bailian": {"present": True},
        }

    base_tree = {"only.txt": dict(file_entry)}
    runtime_path = "runtime/provider-plugins/pack/a.so"
    base = _snap("bigmac", "macos", dict(base_tree))
    tgt = _snap("vps-hub", "nixos", {**base_tree, runtime_path: dict(file_entry)})

    strict = parity_mod.check_parity(base, tgt, waive_runtime_churn=None, **common)
    assert any(runtime_path in g for g in strict["gaps"])

    waived = parity_mod.check_parity(base, tgt, waive_runtime_churn=reason, **common)
    assert waived["waivers"]["runtime_churn"]["reason"] == reason
    assert waived["waivers_receipt"]["receipt_sha256"] == parity_mod.compute_receipt_sha256(waived["waivers_receipt"])
    assert not any(runtime_path in g for g in waived["gaps"])

    missing_base = {**base_tree, "spawn-ledger.json": dict(file_entry)}
    miss_src = _snap("bigmac", "macos", missing_base)
    miss_tgt = _snap("vps-hub", "nixos", dict(base_tree))
    assert any("spawn-ledger.json" in g for g in parity_mod.check_parity(miss_src, miss_tgt, waive_runtime_churn=None, **common)["gaps"])
    assert not any("spawn-ledger.json" in g for g in parity_mod.check_parity(miss_src, miss_tgt, waive_runtime_churn=reason, **common)["gaps"])

    still_bad = json.loads(json.dumps(tgt))
    still_bad["tree_manifest"]["migration-only-state.bin"] = dict(file_entry)
    assert any("migration-only-state.bin" in g for g in parity_mod.check_parity(base, still_bad, waive_runtime_churn=reason, **common)["gaps"])

    b_path = tmp_path / "b.json"
    t_path = tmp_path / "t.json"
    b_path.write_text(json.dumps(base))
    t_path.write_text(json.dumps(tgt))
    assert parity_mod.main(["--baseline", str(b_path), "--target", str(t_path), "--waive-runtime-churn", "  "]) == 2


def test_endpoints_dashboard_signing_secret_status_and_litellm_gate(tmp_path: Path):
    ep_mod = _load_script("hermes-migrate-endpoints")
    gate_mod = _load_script("litellm-gate-check")
    mcp_tok = "MCP_CANARY_TOKEN_111"
    # 48 decoded bytes valid base64 signing key (NOT a basic-auth password!)
    signing_sec = base64.b64encode(b"S" * 48).decode("ascii")
    gate_tok = "GATE_CANARY_TOKEN_333"

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            pass

        def do_GET(self):
            port = self.server.server_address[1]
            if self.path == "/api/status":
                self.send_response(200)
                self.end_headers()
                self.wfile.write(json.dumps({
                    "auth_required": True,
                    "auth_providers": ["basic", "nous"],
                    "auth_flows": ["cookie", "native_pkce"],
                    "nous_session_valid": "terminal",
                }).encode())
            elif self.path == "/api/sessions":
                self.send_response(401)
                self.end_headers()
            elif self.path == "/auth/login?provider=nous":
                self.send_response(302)
                self.send_header("Location", f"https://portal.nousresearch.com/auth?redirect_uri=http://127.0.0.1:{port}/auth/callback")
                self.end_headers()
            elif self.path == "/custom/oauth/login":
                self.send_response(302)
                self.send_header("Location", f"https://portal.nousresearch.com/auth?redirect_uri=http://127.0.0.1:{port}/auth/callback")
                self.end_headers()
            elif self.path == "/api/auth/oauth/login":
                self.send_response(401)
                self.end_headers()
            elif self.path == "/v1/models":
                if self.headers.get("Authorization") != f"Bearer {gate_tok}":
                    self.send_response(401)
                    self.end_headers()
                    return
                self.send_response(200)
                self.end_headers()
                self.wfile.write(json.dumps({"data": [{"id": "grok-4-fast"}]}).encode())

        def do_POST(self):
            raw = self.rfile.read(int(self.headers.get("Content-Length", "0")))
            if self.path == "/hermes-mcp/mcp":
                if self.headers.get("Authorization") != f"Bearer {mcp_tok}":
                    self.send_response(401)
                    self.end_headers()
                    return
                req = json.loads(raw.decode("utf-8"))
                # Session-enforcing backend: only initialize may omit the id it hands out.
                if req["method"] != "initialize" and self.headers.get("mcp-session-id") != "sess-1":
                    self.send_response(400)
                    self.end_headers()
                    return
                self.send_response(200)
                if req["method"] == "initialize":
                    self.send_header("Mcp-Session-Id", "sess-1")
                self.end_headers()
                body = {"jsonrpc": "2.0", "id": req["id"], "result": {"serverInfo": {}} if req["method"] == "initialize" else {"tools": [{"name": "ask_hermes"}]}}
                self.wfile.write(json.dumps(body).encode())
            elif self.path == "/v1/chat/completions":
                if self.headers.get("Authorization") != f"Bearer {gate_tok}":
                    self.send_response(401)
                    self.end_headers()
                    return
                self.send_response(200)
                self.end_headers()
                self.wfile.write(json.dumps({"choices": [{"message": {"content": "ok"}}]}).encode())

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        mcp_res = ep_mod.check_mcp_endpoint(f"http://127.0.0.1:{port}/hermes-mcp/mcp", mcp_tok)
        assert mcp_res["ok"] is True and mcp_tok not in json.dumps(mcp_res)

        dash_res = ep_mod.check_dashboard_endpoint(f"http://127.0.0.1:{port}", signing_sec, expected_public_url=f"http://127.0.0.1:{port}")
        assert dash_res["ok"] is True and dash_res["manual_login_receipt_required"] is True
        assert dash_res["oauth_login_path"] == "/auth/login?provider=nous"
        assert signing_sec not in json.dumps(dash_res)

        # Mismatched expected_public_url host fails redirect_uri validation.
        mismatch_res = ep_mod.check_dashboard_endpoint(f"http://127.0.0.1:{port}", signing_sec, expected_public_url=f"http://100.113.53.87:{port}")
        assert mismatch_res["ok"] is False and mismatch_res["oauth_redirect_ok"] is False

        # Legacy /api/auth/oauth/login returns 401 on mock server; --oauth-login-path override works cleanly via CLI.
        from unittest import mock
        import contextlib, io
        clean_env = {k: v for k, v in os.environ.items() if k != "HERMES_HOST"}
        clean_env.update({
            "HERMES_MCP_TOKEN": mcp_tok,
            "HERMES_DASHBOARD_BASIC_AUTH_SECRET": signing_sec,
            "HERMES_ENDPOINTS_NO_SECRETSPEC": "1",
        })
        with mock.patch.dict(os.environ, clean_env, clear=True), mock.patch.object(ep_mod.shutil, "which", return_value="/usr/bin/sudo-secretspec"):
            buf_ok = io.StringIO()
            with contextlib.redirect_stdout(buf_ok):
                rc_ok = ep_mod.main([
                    "--mcp-url", f"http://127.0.0.1:{port}/hermes-mcp/mcp",
                    "--dashboard-url", f"http://127.0.0.1:{port}",
                    "--expected-public-url", f"http://127.0.0.1:{port}",
                    "--oauth-login-path", "/custom/oauth/login",
                    "--skip-host-match",
                ])
            cli_ok = json.loads(buf_ok.getvalue())
            assert rc_ok == 0 and cli_ok["dashboard"]["ok"] is True
            assert cli_ok["dashboard"]["oauth_login_path"] == "/custom/oauth/login"
            assert mcp_tok not in buf_ok.getvalue() and signing_sec not in buf_ok.getvalue()

            buf_legacy = io.StringIO()
            with contextlib.redirect_stdout(buf_legacy):
                rc_legacy = ep_mod.main([
                    "--mcp-url", f"http://127.0.0.1:{port}/hermes-mcp/mcp",
                    "--dashboard-url", f"http://127.0.0.1:{port}",
                    "--expected-public-url", f"http://127.0.0.1:{port}",
                    "--oauth-login-path", "/api/auth/oauth/login",
                    "--skip-host-match",
                ])
            cli_legacy = json.loads(buf_legacy.getvalue())
            assert rc_legacy == 1 and cli_legacy["dashboard"]["oauth_login_status"] == 401
            assert cli_legacy["dashboard"]["oauth_redirect_ok"] is False

        # Short signing secret (<48B) fails!
        short_res = ep_mod.check_dashboard_endpoint(f"http://127.0.0.1:{port}", base64.b64encode(b"short").decode(), expected_public_url=f"http://127.0.0.1:{port}")
        assert short_res["ok"] is False and short_res["signing_secret_ok"] is False

        # B12: transient connection error -> unverifiable!
        err_res = ep_mod.check_mcp_endpoint("http://127.0.0.1:1/hermes-mcp/mcp", mcp_tok, timeout_s=1.0)
        assert err_res.get("unverifiable") is True

        # LiteLLM YAML structural route check + authenticated inference smoke
        cfg = tmp_path / "litellm.yaml"
        cfg.write_text(f"# http://127.0.0.1:{port}/v1\nmodel_list:\n  - model_name: grok-sub\n    litellm_params:\n      api_base: http://127.0.0.1:14011/v1\n")
        assert gate_mod.check_litellm_config(cfg, f"http://127.0.0.1:{port}/v1")["ok"] is False
        cfg.write_text(f"model_list:\n  - model_name: grok-sub\n    litellm_params:\n      api_base: http://127.0.0.1:{port}/v1\n")
        assert gate_mod.check_litellm_config(cfg, f"http://127.0.0.1:{port}/v1")["ok"] is True
        gate_res = gate_mod.check_gate_auth(f"http://127.0.0.1:{port}/v1", gate_tok, inference_smoke=True)
        assert gate_res["ok"] is True and gate_res["inference_ok"] is True and gate_tok not in json.dumps(gate_res)
    finally:
        server.shutdown()
        server.server_close()


def test_runtime_churn_waiver_live_gateway_is_post_cutover_only_and_bounded(tmp_path: Path):
    parity_mod = _load_script("hermes-migrate-parity")
    baseline_mod = _load_script("hermes-migrate-baseline")

    def cron_hashes(**job):
        (tmp_path / "cron").mkdir(exist_ok=True)
        base = {"id": "j1", "prompt": "p", "schedule": "1 * * * *", "repeat": {"times": None, "completed": 1}}
        (tmp_path / "cron" / "jobs.json").write_text(json.dumps({"jobs": [{**base, **job}]}))
        return baseline_mod.inspect_cron_jobs(tmp_path)["jobs"]["j1"]

    before = cron_hashes()
    ran = cron_hashes(failure_streak=2, last_dispatch="x", repeat={"times": None, "completed": 9})
    edited = cron_hashes(prompt="other")
    assert ran["canonical_payload_sha256"] != before["canonical_payload_sha256"]
    assert ran["stable_payload_sha256"] == before["stable_payload_sha256"]
    assert edited["stable_payload_sha256"] != before["stable_payload_sha256"]

    def entry(digest="a"):
        return {"sha256": digest * 64, "mode": "0600", "type": "file", "owner_class": "self"}

    def snap(host, tree, pool, cron):
        return parity_mod.seal_receipt({
            "phase": "final-source" if host == "bigmac" else "post-cutover", "bailian": {"present": True},
            "schema": 4, "hostname": host, "run_id": "live", "platform": "nixos", "tree_manifest": tree, "sensitive_file_modes": {},
            "git_worktree": {"is_git_repo": False},
            "listeners_probe_ok": True,
            "listeners_meta": {"ports": {"18765": ["::ffff:127.0.0.1"], "18790": ["::ffff:10.0.0.1"]}},
            "auth": {"present": True, "credential_pool": pool}, "config": {"present": False},
            "cron": {"jobs": {"0b6fed6d562b": cron}}, "sqlite_dbs": {},
        })

    base = snap(
        "bigmac",
        {"state.db": entry(), "config.yaml": entry(), "gateway_state.json": entry(), "cron/output/j/1.md": entry(),
         "cron/output/lost/1.md": entry()},
        {"x": [{"request_count": 5, "last_status": "ok"}]}, before,
    )
    tgt = snap(
        "vps-hub",
        {"state.db": entry("b"), "config.yaml": entry("b"), "cron/output/j/2.md": entry(),
         "profiles/a/b/state.db": entry()},
        {"x": [{"request_count": 9, "last_status": None}]}, ran,
    )

    # Activation evidence has its own tests; stand in a verified boundary here.
    parity_mod._validated_activation = lambda *_: parity_mod._parse_iso_utc("2026-12-24T12:00:00+00:00")

    def gaps(stage, reason):
        res = parity_mod.check_parity(
            base, tgt, manifest_keys=set(), platform_transforms={}, stage=stage,
            require_external_parity=False, require_external_inventory=False, waive_runtime_churn=reason,
        )
        assert res["gaps"], res
        return "\n".join(res["gaps"])

    strict = gaps("post-cutover", None)
    assert "port 18765 must be loopback-only" not in strict
    assert "port 18790 must be loopback-only" in strict
    waived = gaps("post-cutover", "operator ruling")
    for allowed in ("mismatch on target: state.db", "cron/output/j/1.md", "cron/output/j/2.md",
                    "request_count", "payload mismatch"):
        assert allowed in strict and allowed not in waived, allowed
        if allowed != "request_count":
            assert allowed in gaps("staged", "operator ruling"), allowed
    for still_closed in ("mismatch on target: config.yaml", "missing ~/.hermes entry on target: gateway_state.json",
                         "cron/output/lost/1.md", "profiles/a/b/state.db"):
        assert still_closed in waived, still_closed
    assert "last_status" not in waived
    assert "last_status" in strict
    assert "last_status" in gaps("staged", "operator ruling")


def test_post_cutover_live_churn_waives_signal_account_db_only_when_hardened_and_waived():
    parity_mod = _load_script("hermes-migrate-parity")

    def snap(host, sig, phase=None):
        return parity_mod.seal_receipt({
            "phase": phase or ("final-source" if host == "bigmac" else "post-cutover"),
            "bailian": {"present": True},
            "schema": 4,
            "hostname": host,
            "run_id": "sig-live",
            "platform": "nixos",
            "tree_manifest": {"config.yaml": {"sha256": "a" * 64, "mode": "0600", "type": "file", "owner_class": "self"}},
            "sensitive_file_modes": {},
            "git_worktree": {"is_git_repo": False},
            "listeners_probe_ok": True,
            "listeners_meta": {"ports": {}},
            "auth": {"present": False},
            "config": {"present": False},
            "cron": {"jobs": {}},
            "sqlite_dbs": {},
            "signal_state": sig,
        })

    base = snap("bigmac", {"present": True, "dir_mode": "0700", "files": {"data/611541.d/account.db": {"sha256": "a" * 64, "size": 100, "mode": "0600"}}})
    tgt_ok = snap("vps-hub", {"present": True, "dir_mode": "0700", "files": {"data/611541.d/account.db": {"sha256": "b" * 64, "size": 120, "mode": "0600"}}})
    tgt_pre = snap("vps-hub", {"present": True, "dir_mode": "0700", "files": {"data/611541.d/account.db": {"sha256": "b" * 64, "size": 120, "mode": "0600"}}}, phase="pre-release")
    tgt_bad_mode = snap("vps-hub", {"present": True, "dir_mode": "0700", "files": {"data/611541.d/account.db": {"sha256": "b" * 64, "size": 120, "mode": "0644"}}})
    tgt_empty = snap("vps-hub", {"present": True, "dir_mode": "0700", "files": {"data/611541.d/account.db": {"sha256": "b" * 64, "size": 0, "mode": "0600"}}})
    parity_mod._validated_activation = lambda *_: parity_mod._parse_iso_utc("2026-12-24T12:00:00+00:00")

    def run(tgt, stage, reason):
        return parity_mod.check_parity(
            base, tgt, manifest_keys=set(), platform_transforms={}, stage=stage,
            require_external_parity=False, require_external_inventory=False, waive_runtime_churn=reason,
        )

    waived_res = run(tgt_ok, "post-cutover", "operator ruling")
    assert "Signal linked-device file missing or mismatch on target: data/611541.d/account.db" not in waived_res["gaps"]
    assert waived_res["waivers"]["runtime_churn"]["live_gateway"]["waived_signal_account_db"] == ["data/611541.d/account.db"]
    assert "Signal linked-device file missing or mismatch on target: data/611541.d/account.db" in run(tgt_ok, "post-cutover", None)["gaps"]
    assert "Signal linked-device file missing or mismatch on target: data/611541.d/account.db" in run(tgt_pre, "pre-release", "operator ruling")["gaps"]
    assert "Signal linked-device file missing or mismatch on target: data/611541.d/account.db" in run(tgt_bad_mode, "post-cutover", "operator ruling")["gaps"]
    assert "Signal linked-device file missing or mismatch on target: data/611541.d/account.db" in run(tgt_empty, "post-cutover", "operator ruling")["gaps"]
