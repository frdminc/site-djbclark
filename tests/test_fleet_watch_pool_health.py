"""Regression coverage for fleet-watch pool health."""

import importlib.util
import json
import subprocess
from pathlib import Path

import pytest

spec = importlib.util.spec_from_file_location(
    "check_pool_health",
    Path(__file__).resolve().parents[1] / "bin" / "check_pool_health.py",
)
assert spec is not None and spec.loader is not None
check = importlib.util.module_from_spec(spec)
spec.loader.exec_module(check)


def test_missing_account_remains_a_gap_until_it_returns():
    healthy = {
        "available": [
            {"provider": "clinepass", "account": "primary", "pool_id": "cline:pass"}
        ]
    }
    previous = check.survey(healthy)
    current = {}
    check.retain_missing(current, previous, [])
    assert check.degradations(current, previous) == [
        ("clinepass/primary/cline:pass", "missing from the aiuse report")
    ]
    still_missing = {}
    check.retain_missing(still_missing, current, [])
    assert check.degradations(still_missing, current) == []
    recovered = check.survey(healthy)
    check.retain_missing(recovered, still_missing, [])
    assert recovered == previous


def test_expected_account_can_be_missing_on_first_run_and_then_appear():
    current = {}
    check.retain_missing(current, {}, ["clinepass/primary"])
    assert check.degradations(current, {}) == [
        ("clinepass/primary", "missing from the aiuse report")
    ]
    recovered = check.survey(
        {
            "available": [
                {"provider": "clinepass", "account": "primary", "pool_id": "cline:pass"}
            ]
        }
    )
    check.retain_missing(recovered, current, ["clinepass/primary"])
    assert list(recovered) == ["clinepass/primary/cline:pass"]
    assert check.degradations(recovered, current) == []


def test_provider_gaps_cover_required_and_enabled_providers():
    rows = [
        {"provider": "cursor", "enabled": "Enabled", "status": "error"},
        {"provider": "claude", "enabled": "Enabled", "status": "available"},
        {"provider": "pi", "enabled": "Disabled", "status": "unavailable"},
        {"provider": "optional", "enabled": "Disabled", "status": "unavailable"},
    ]
    assert check.provider_gaps(rows, {"pi", "claude-mit"}) == {
        "cursor": "Paseo reports an error",
        "pi": "disabled in Paseo",
        "claude-mit": "missing from Paseo",
    }


def test_quota_reset_low_headroom_and_explicit_exclusion_are_not_setup_faults():
    report = {
        "available": [
            {"provider": "opencode-go", "headroom_percent": 17, "floor_percent": 20}
        ],
        "unavailable": [
            {
                "provider": "clinepass",
                "recovery": "reset",
                "available_at": "2026-12-19T18:51:55Z",
            }
        ],
        "excluded": [{"provider": "claude"}],
    }
    current = check.survey(report)
    assert {row["usable"] for row in current.values()} == {"low", "quota", "excluded"}
    assert check.degradations(current, {}) == []


def test_no_usable_pools_exit_preserves_account_readings(monkeypatch):
    report = {
        "available": [],
        "unavailable": [
            {"provider": "clinepass", "reason": "no_reading", "recovery": "unknown"}
        ],
    }
    monkeypatch.setattr(
        check.subprocess,
        "run",
        lambda *a, **k: subprocess.CompletedProcess(a, 3, json.dumps(report)),
    )
    assert check.read_aiuse() == report
    assert check.degradations(check.survey(report), {}) == [
        ("clinepass/None/None", "no verified quota reading")
    ]


def test_failed_notice_retries_without_losing_new_gaps(monkeypatch, tmp_path):
    monkeypatch.setattr(
        check, "read_aiuse", lambda _host: {"available": [], "unavailable": []}
    )
    monkeypatch.setattr(check, "read_paseo", lambda _host: [])
    state = tmp_path / "pool-state.json"
    alerts = []

    def notify(argv, **kwargs):
        alerts.append(argv[1])
        if len(alerts) == 1:
            raise subprocess.CalledProcessError(1, argv)

    monkeypatch.setattr(check.subprocess, "run", notify)
    args = ["--state", str(state), "--expect-provider", "pi"]
    assert check.main([*args, "--check-only"]) == 0
    assert not state.exists()
    assert alerts == []
    assert check.main(args) == 2
    assert not state.exists()
    assert check.main(args) == 0
    assert "paseo/pi: missing from Paseo" in alerts[-1]
    assert check.main(args) == 0
    assert len(alerts) == 2


def test_ssh_check_uses_verified_transport_and_check_only_is_read_only(
    monkeypatch, tmp_path, capsys
):
    monkeypatch.setattr(check, "STATE_DEFAULT", str(tmp_path / "pool-health.json"))
    calls = []

    def run(argv, **kwargs):
        calls.append(argv)
        if argv[-1].endswith("exec aiuse --available --json"):
            data = {
                "available": [],
                "unavailable": [{"provider": "claude", "recovery": "unknown"}],
            }
            return subprocess.CompletedProcess(argv, 3, json.dumps(data))
        assert argv[-1].endswith("exec paseo provider ls --json")
        catalog = [
            {"provider": "claude", "enabled": "Enabled", "status": "unavailable"}
        ]
        return subprocess.CompletedProcess(argv, 0, json.dumps(catalog))

    monkeypatch.setattr(check.subprocess, "run", run)
    assert check.main(["--ssh-host", "remote-agent", "--check-only", "--json"]) == 0
    assert len(calls) == 2
    for argv in calls:
        assert argv[0] == "ssh"
        assert "BatchMode=yes" in argv
        assert "StrictHostKeyChecking=yes" in argv
        assert "ForwardAgent=no" in argv
        assert "ClearAllForwardings=yes" in argv
        assert argv[-3:-1] == ["--", "remote-agent"]
    body = json.loads(capsys.readouterr().out)
    assert body["ssh_host"] == "remote-agent"
    assert body["pool_gaps"] == {"claude/None/None": "unknown"}
    assert body["provider_gaps"] == {"claude": "Paseo reports unavailable"}
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize("alias", ["-invalid", "a/b", "account@host"])
def test_ssh_target_must_be_an_alias(alias):
    with pytest.raises(SystemExit) as result:
        check.main([f"--ssh-host={alias}"])
    assert result.value.code == 2


def test_remote_source_failures_alert_once_per_target_and_rearm(monkeypatch, tmp_path):
    monkeypatch.setattr(check, "STATE_DEFAULT", str(tmp_path / "pool-health.json"))
    offline = {"remote-a", "remote-b"}
    alerts = []

    def run(argv, **kwargs):
        if argv[0] == "hermes-ping":
            alerts.append(argv[1])
            return subprocess.CompletedProcess(argv, 0)
        assert argv[0] == "ssh"
        host = argv[-2]
        if host in offline:
            if kwargs["check"]:
                raise subprocess.CalledProcessError(255, argv)
            return subprocess.CompletedProcess(argv, 255, "", "remote-only details")
        data = {"available": [], "unavailable": []} if "exec aiuse" in argv[-1] else []
        return subprocess.CompletedProcess(argv, 0, json.dumps(data))

    monkeypatch.setattr(check.subprocess, "run", run)
    first = ["--ssh-host", "remote-a"]
    second = ["--ssh-host", "remote-b"]
    assert check.main(first) == 2
    assert check.main(first) == 2
    assert check.main(second) == 2
    assert [a.split(":", 1)[0] for a in alerts] == [
        "pool-health on remote-a",
        "pool-health on remote-b",
    ]
    assert all(
        "source: SSH could not read aiuse" in a and "remote-only details" not in a
        for a in alerts
    )
    assert (tmp_path / "pool-health-ssh-remote-a.json").exists()
    assert (tmp_path / "pool-health-ssh-remote-b.json").exists()
    assert not (tmp_path / "pool-health.json").exists()

    offline.remove("remote-a")
    assert check.main(first) == 0
    offline.add("remote-a")
    assert check.main(first) == 2
    assert len(alerts) == 3


def test_stale_empty_remote_snapshot_preserves_last_good_pools(
    monkeypatch, tmp_path, capsys
):
    state = tmp_path / "pool-state.json"
    previous = check.survey(
        {
            "available": [
                {"provider": "claude", "account": "default", "pool_id": "claude"}
            ]
        }
    )
    state.write_text(json.dumps({"pools": previous}), encoding="utf-8")
    stale = {
        "available": [],
        "unavailable": [],
        "fresh": False,
        "age_seconds": 2084.3,
        "stale_pools": [],
    }
    monkeypatch.setattr(check, "read_aiuse", lambda _host: stale)
    monkeypatch.setattr(check, "read_paseo", lambda _host: [])
    monkeypatch.setattr(
        check.subprocess,
        "run",
        lambda argv, **_: subprocess.CompletedProcess(argv, 0),
    )

    assert (
        check.main(["--ssh-host", "remote-agent", "--state", str(state), "--json"]) == 2
    )
    body = json.loads(capsys.readouterr().out)
    assert body["errors"] == ["remote aiuse quota snapshot is stale"]
    assert body["aiuse_age_seconds"] == 2084.3
    assert body["summary"] == "quota readiness unknown"
    assert json.loads(state.read_text(encoding="utf-8"))["pools"] == previous


def _load_fresh_module(monkeypatch, home_value):
    import os
    import sys

    if home_value is None:
        monkeypatch.delenv("HOME", raising=False)
    elif "\x00" in home_value or any(0xD800 <= ord(ch) <= 0xDFFF for ch in home_value):
        env_copy = dict(os.environ)
        env_copy["HOME"] = home_value
        monkeypatch.setattr(os, "environ", env_copy)
    else:
        monkeypatch.setenv("HOME", home_value)
    module_path = Path(__file__).resolve().parents[1] / "bin" / "check_pool_health.py"
    fresh_spec = importlib.util.spec_from_file_location(
        "check_pool_health_fresh", module_path
    )
    assert fresh_spec is not None and fresh_spec.loader is not None
    mod = importlib.util.module_from_spec(fresh_spec)
    sys.modules.pop("check_pool_health_fresh", None)
    fresh_spec.loader.exec_module(mod)
    return mod


@pytest.mark.parametrize(
    "bad_home",
    [
        None,
        "",
        "   ",
        "relative/path",
        "  leading",
        "trailing  ",
        "bad\x00home",
        "bad\nhome",
        "bad\u202ehome",
        "bad\ud800home",
        "bad\u2028home",
        "bad\u2029home",
    ],
)
def test_safe_home_and_state_default_reject_invalid_home(monkeypatch, bad_home):
    if bad_home is not None and bad_home.startswith("bad"):
        bad_home = str(Path.cwd()) + bad_home
    elif bad_home in ("  leading", "trailing  "):
        bad_home = f" {Path.cwd()}" if bad_home.startswith(" ") else f"{Path.cwd()} "
    mod = _load_fresh_module(monkeypatch, bad_home)
    assert mod._safe_home() is None
    assert mod.STATE_DEFAULT is None


def test_import_safe_state_default_and_explicit_state_without_home(
    monkeypatch, tmp_path
):
    valid_mod = _load_fresh_module(monkeypatch, str(tmp_path))
    assert isinstance(valid_mod.STATE_DEFAULT, str)
    assert valid_mod.STATE_DEFAULT.startswith(str(tmp_path))

    unset_mod = _load_fresh_module(monkeypatch, None)
    assert unset_mod.STATE_DEFAULT is None
    with pytest.raises(SystemExit) as missing_state:
        unset_mod.main([])
    assert missing_state.value.code == 2

    state = tmp_path / "explicit.json"
    monkeypatch.setattr(
        unset_mod, "read_aiuse", lambda _host: {"available": [], "unavailable": []}
    )
    monkeypatch.setattr(unset_mod, "read_paseo", lambda _host: [])
    assert unset_mod.main(["--state", str(state)]) == 0
    assert state.exists()


@pytest.mark.parametrize(
    "bad_path",
    [
        "",
        "   ",
        "~otheruser/state.json",
        "~//double/state.json",
        " ~/leading.json",
        "~/trailing.json ",
        "~/bad\x00.json",
        "~/bad\n.json",
        "~/bad\u202e.json",
        "~/bad\ud800.json",
    ],
)
def test_expand_user_path_rejects_unsafe_inputs(monkeypatch, tmp_path, bad_path):
    monkeypatch.setenv("HOME", str(tmp_path))
    with pytest.raises(ValueError):
        check._expand_user_path(bad_path)


def test_expand_user_path_expands_valid_tilde_and_rejects_cli_empty_state(
    monkeypatch, tmp_path
):
    monkeypatch.setenv("HOME", str(tmp_path))
    assert check._expand_user_path("~") == str(tmp_path)
    assert check._expand_user_path("~/sub/state.json") == str(
        tmp_path / "sub" / "state.json"
    )
    with pytest.raises(SystemExit) as result:
        check.main(["--state", ""])
    assert result.value.code == 2


@pytest.mark.parametrize(
    "bad_host",
    [
        "",
        "-flag",
        "a/b",
        "user@host",
        "host\n",
        "host\x00",
        "host\u202e",
        "host\ud800",
        "a" * 254,
    ],
)
def test_source_command_validates_ssh_host_and_argv_nuls(bad_host):
    with pytest.raises(ValueError):
        check.source_command(["aiuse", "--json"], bad_host)
    with pytest.raises(ValueError):
        check.source_command(["aiuse", "bad\x00arg"], None)
    with pytest.raises(ValueError):
        check.source_command([], None)


def test_subprocess_calls_enforce_kwargs_int_returncode_and_catch_errors(
    monkeypatch, tmp_path
):
    seen_kwargs = []

    def bad_bool_rc(argv, **kwargs):
        seen_kwargs.append(kwargs)
        return subprocess.CompletedProcess(
            argv, True, json.dumps({"available": [], "unavailable": []})
        )

    monkeypatch.setattr(check.subprocess, "run", bad_bool_rc)
    with pytest.raises(RuntimeError, match="invalid exit status"):
        check.read_aiuse()
    with pytest.raises(RuntimeError, match="cannot read the local Paseo"):
        check.read_paseo()
    for kw in seen_kwargs:
        assert kw["stdin"] is subprocess.DEVNULL
        assert kw["encoding"] == "utf-8"
        assert kw["errors"] == "replace"

    for exc in (OverflowError("boom"), RecursionError("deep"), ValueError("bad")):

        def raise_exc(argv, _exc=exc, **kwargs):
            raise _exc

        monkeypatch.setattr(check.subprocess, "run", raise_exc)
        with pytest.raises(RuntimeError):
            check.read_aiuse()
        with pytest.raises(RuntimeError):
            check.read_paseo()

    state = tmp_path / "notify.json"
    monkeypatch.setattr(
        check, "read_aiuse", lambda _host: {"available": [], "unavailable": []}
    )
    monkeypatch.setattr(check, "read_paseo", lambda _host: [])
    notify_kwargs = []

    def bad_notify(argv, **kwargs):
        notify_kwargs.append(kwargs)
        return subprocess.CompletedProcess(argv, False, "")

    monkeypatch.setattr(check.subprocess, "run", bad_notify)
    assert check.main(["--state", str(state), "--expect-provider", "pi"]) == 2
    assert notify_kwargs[0]["stdin"] is subprocess.DEVNULL
    assert notify_kwargs[0]["encoding"] == "utf-8"
    assert notify_kwargs[0]["errors"] == "replace"
    assert not state.exists()


@pytest.mark.parametrize(
    "raw",
    [
        '{"a": NaN}',
        '{"a": Infinity}',
        '{"a": -Infinity}',
        '{"a": 1e999}',
        '{"a": 1, "a": 2}',
        '"\\ud800"',
        '{"\\udc00": 1}',
        '["\\ud800"]',
        '"\ud800"',
    ],
)
def test_loads_strict_json_rejects_malformed_or_unsafe_payloads(raw):
    with pytest.raises(ValueError):
        check._loads_strict_json(raw, max_bytes=1024 * 1024)


def test_loads_strict_json_byte_cap_bool_max_bytes_recursion_and_valid_pair(
    monkeypatch,
):
    with pytest.raises(ValueError):
        check._loads_strict_json('{"a": 1}', max_bytes=True)
    with pytest.raises(ValueError):
        check._loads_strict_json('{"a": 1}', max_bytes=False)
    with pytest.raises(ValueError):
        check._loads_strict_json('"éé"', max_bytes=5)
    assert check._loads_strict_json('"\\ud83d\\ude00"', max_bytes=32) == "\U0001f600"

    def raise_recursion(*args, **kwargs):
        raise RecursionError("too deep")

    monkeypatch.setattr(check.json, "loads", raise_recursion)
    with pytest.raises(ValueError):
        check._loads_strict_json("[]", max_bytes=32)


def test_state_read_ignores_symlink_fifo_oversize_and_corrupt_json(tmp_path):
    import os

    target = tmp_path / "target.json"
    target.write_text(json.dumps({"pools": {"a/b/c": {"provider": "a"}}}), encoding="utf-8")
    link = tmp_path / "state-link.json"
    link.symlink_to(target)
    assert check._read_state_file(link) == {}

    fifo = tmp_path / "state.fifo"
    os.mkfifo(fifo)
    assert check._read_state_file(fifo) == {}

    oversized = tmp_path / "big.json"
    oversized.write_text('{"x": "' + ("a" * (check.MAX_STATE_BYTES + 16)) + '"}', encoding="utf-8")
    assert check._read_state_file(oversized) == {}

    dup = tmp_path / "dup.json"
    dup.write_text('{"pools": {}, "pools": {}}', encoding="utf-8")
    assert check._read_state_file(dup) == {}

    sym_dir = tmp_path / "sym-dir"
    sym_dir.symlink_to(tmp_path)
    assert check._read_state_file(sym_dir / "target.json") == {}


def test_state_write_refuses_symlink_ancestor_sets_0600_and_cleans_up_temp(
    monkeypatch, tmp_path
):
    import os
    import stat

    real_dir = tmp_path / "real"
    real_dir.mkdir()
    sym_dir = tmp_path / "sym"
    sym_dir.symlink_to(real_dir)
    with pytest.raises(OSError):
        check._write_state_file(sym_dir / "nested" / "state.json", {"ok": True})
    assert not (real_dir / "nested").exists()

    target = tmp_path / "untouched.json"
    target.write_text("KEEP", encoding="utf-8")
    state_link = tmp_path / "state.json"
    state_link.symlink_to(target)

    old_umask = os.umask(0o000)
    try:
        check._write_state_file(state_link, {"ok": True})
    finally:
        os.umask(old_umask)
    assert target.read_text(encoding="utf-8") == "KEEP"
    assert not state_link.is_symlink()
    assert stat.S_IMODE(state_link.stat().st_mode) == 0o600
    assert not (tmp_path / "state.json.tmp").exists()

    def boom_replace(*args, **kwargs):
        raise KeyboardInterrupt()

    monkeypatch.setattr(check.os, "replace", boom_replace)
    with pytest.raises(KeyboardInterrupt):
        check._write_state_file(state_link, {"ok": False})
    assert json.loads(state_link.read_text(encoding="utf-8")) == {"ok": True}
    assert [p.name for p in tmp_path.iterdir() if p.name.endswith(".tmp")] == []


def test_state_write_fsyncs_file_and_dir_and_rejects_nan(monkeypatch, tmp_path):
    fsync_calls = []
    real_fsync = check.os.fsync

    def record_fsync(fd):
        fsync_calls.append(fd)
        return real_fsync(fd)

    monkeypatch.setattr(check.os, "fsync", record_fsync)
    state = tmp_path / "fsync-state.json"
    check._write_state_file(state, {"ok": True})
    assert len(fsync_calls) == 2

    with pytest.raises(ValueError):
        check._write_state_file(state, {"bad": float("nan")})
    assert [p.name for p in tmp_path.iterdir() if p.name.endswith(".tmp")] == []


def test_corrupt_state_shapes_and_numeric_guards_and_sanitization(
    monkeypatch, tmp_path, capsys
):
    state = tmp_path / "corrupt.json"
    state.write_text(
        json.dumps(
            {
                "pools": {"bad": "not-a-dict", "missing_usable": {"provider": "p"}},
                "provider_gaps": ["not-a-dict"],
                "seen_providers": "claude",
                "source_errors": "SSH could not read aiuse",
            }
        ),
        encoding="utf-8",
    )
    dirty_reason = (
        "auth failed \x1b[31mred\x1b[0m \x1b]0;osc\x07 \u202e\ud800\u2028\u2029\r\n"
        "https://user:secret@api.example.com:8443/v1/quota?api_key=tok#frag."
    )
    monkeypatch.setattr(
        check,
        "read_aiuse",
        lambda _host: {
            "age_seconds": 10**400,
            "available": [
                {
                    "provider": "p1",
                    "account": "a1",
                    "pool_id": 123,
                    "headroom_percent": True,
                    "floor_percent": 50,
                },
                {
                    "provider": "p2",
                    "account": "a2",
                    "pool_id": "id2",
                    "headroom_percent": 10**400,
                    "floor_percent": float("nan"),
                },
            ],
            "unavailable": [
                {
                    "provider": "p3",
                    "account": "a3",
                    "pool_id": "id3",
                    "reason": dirty_reason,
                }
            ],
        },
    )
    monkeypatch.setattr(
        check,
        "read_paseo",
        lambda _host: [{"provider": "p1", "enabled": True, "status": ["unhashable"]}],
    )
    alerts = []

    def capture_ping(argv, **kwargs):
        alerts.append(argv[1])
        return subprocess.CompletedProcess(argv, 0)

    monkeypatch.setattr(check.subprocess, "run", capture_ping)
    assert check.main(["--state", str(state), "--json"]) == 0
    out = capsys.readouterr().out
    body = json.loads(out)
    assert body["aiuse_age_seconds"] is None
    assert body["provider_gaps"] == {"p1": "Paseo reports unknown status"}
    assert "\x1b" not in out
    assert "\u202e" not in out
    assert "user:secret" not in out
    assert "api_key=tok" not in out
    assert "#frag" not in out
    assert "https://api.example.com:8443/v1/quota." in body["summary"]
    assert alerts
    assert "user:secret" not in alerts[0]
    assert "api_key=tok" not in alerts[0]
    assert "\x1b" not in alerts[0]
    assert "\n" not in alerts[0]

    assert (
        check.verdict(
            {"headroom_percent": True, "floor_percent": 1}, "available"
        )
        == "usable"
    )
    assert (
        check.verdict(
            {"headroom_percent": 10**400, "floor_percent": 20}, "available"
        )
        == "usable"
    )
    assert (
        check.verdict(
            {"headroom_percent": float("-inf"), "floor_percent": 20}, "available"
        )
        == "usable"
    )


def test_main_handles_keyboard_interrupt_overflow_and_recursion(monkeypatch, capsys):
    def raise_kb(argv):
        raise KeyboardInterrupt()

    monkeypatch.setattr(check, "_run", raise_kb)
    assert check.main([]) == 130
    assert "interrupted" in capsys.readouterr().err

    for exc in (OverflowError("huge"), RecursionError("deep")):

        def raise_err(argv, _exc=exc):
            raise _exc

        monkeypatch.setattr(check, "_run", raise_err)
        assert check.main([]) == 2
        assert type(exc).__name__ in capsys.readouterr().err
