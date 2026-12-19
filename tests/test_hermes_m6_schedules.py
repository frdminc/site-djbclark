"""Offline checks for the stage-only M6 role and its runtime evidence."""

import ast
import hashlib
import importlib.util
import io
import json
import os
import plistlib
import signal
import sys
import types
from pathlib import Path

import jinja2
import pytest
import yaml

REPO = Path(__file__).resolve().parents[1]
ROLE = REPO / "roles/site_agents"
TASK = yaml.safe_load((ROLE / "tasks/hermes-m6.yml").read_text())[0]
JOBS = TASK["vars"]["m6_all_jobs"]
BIGMAC = {
    "d57379d219a6": 21600,
    "32b6ee6385da": 3600,
    "55e1cc2744a4": 3600,
    "27f41da1b93a": {"Weekday": 6, "Hour": 3, "Minute": 14},
    "a5a1d18b8389": {"Hour": 9, "Minute": 0},
    "aba7fec8f5f8": {"Hour": 9, "Minute": 0},
    "686a1823ce6d": {"Hour": 5, "Minute": 0},
    "9af9aeff6a7f": 21600,
    "7815f71831f5": 600,
    "9d3c911fc0c5": 1800,
    "b75bca72f1cf": 3600,
    "39d3abfde579": 21600,
}
MAC = {"32b6ee6385da": 3600, "55e1cc2744a4": 3600, "7815f71831f5": 600}


def frozen_host_map():
    parity = ast.parse((REPO / "bin/hermes-migrate-parity").read_text())
    return next(
        ast.literal_eval(node.value)
        for node in parity.body
        if isinstance(node, ast.AnnAssign)
        and isinstance(node.target, ast.Name)
        and node.target.id == "CRON_JOB_CLASSIFICATIONS"
    )


def test_staging_only_default_off():
    defaults = yaml.safe_load((ROLE / "defaults/main.yml").read_text())
    main = yaml.safe_load((ROLE / "tasks/main.yml").read_text())
    entry = next(
        task for task in main
        if task.get("ansible.builtin.include_tasks", {}).get("file") == "hermes-m6.yml"
    )
    assert defaults["site_agents_hermes_m6_stage"] is False
    assert entry["when"] == "site_agents_hermes_m6_stage | bool"
    assert entry["tags"] == ["never", "hermes-m6-stage"]
    modules = {"ansible.builtin.assert", "ansible.builtin.file", "ansible.builtin.template"}
    meta = {"name", "loop", "loop_control"}
    for task in TASK["block"]:
        assert set(task) <= modules | meta
        assert len(set(task) & modules) == 1
        if "ansible.builtin.template" in task:
            template = task["ansible.builtin.template"]
            assert template["dest"].startswith("{{ m6_root }}/staged/")
            if template["src"] == "hermes-m6-schedule.plist.j2":
                assert template["dest"].endswith(".plist.disabled")
        if "ansible.builtin.file" in task:
            assert task["ansible.builtin.file"]["mode"] == "0700"
            assert "{{ m6_root }}/launcher" in task["loop"]


def test_frozen_host_and_exact_cadence():
    frozen = frozen_host_map()
    assert len(JOBS) == len({job["id"] for job in JOBS}) == 12
    for job in JOBS:
        assert job["hosts"] == [h for h in frozen[job["id"]]["execution_hosts"] if h != "vps-hub"]
        assert ("interval" in job) != ("calendar" in job)
        assert job["route"] in ("local", "ops", "reminders")
    for host, expected in (("bigmac", BIGMAC), ("mac", MAC), ("vps-hub", {}), ("dann", {})):
        found = {
            job["id"]: job.get("interval", job.get("calendar"))
            for job in JOBS if host in job["hosts"]
        }
        assert found == expected
    daemon_check = next(job for job in JOBS if job["id"] == "55e1cc2744a4")
    assert daemon_check["argv"][-1] == "--check"


@pytest.fixture
def render(tmp_path):
    env = jinja2.Environment(
        loader=jinja2.FileSystemLoader(ROLE / "templates"), undefined=jinja2.StrictUndefined,
    )
    env.filters["to_json"] = json.dumps

    def template(name, *, host="bigmac", **extra):
        home = tmp_path / "home"
        vals = {
            "m6_host": host, "m6_host_uids": {"bigmac": os.getuid(), "mac": os.getuid()},
            "m6_home": str(home), "m6_root": str(home / "state"),
            "m6_lib": str(home / "lib"), "m6_site": str(home / "site"), "m6_python": sys.executable,
        }
        jobs = [
            {
                **job,
                "argv": [env.from_string(arg).render(**vals) for arg in job["argv"]],
            }
            for job in JOBS if host in job["hosts"]
        ]
        return env.get_template(name).render(**vals, m6_jobs=jobs, **extra)

    return template


@pytest.mark.parametrize("host", ["bigmac", "mac"])
def test_plists(render, host):
    for job in JOBS:
        if host not in job["hosts"]:
            continue
        data = plistlib.loads(render("hermes-m6-schedule.plist.j2", host=host, item=job).encode())
        assert data["Label"] == f"com.djbclark.hermes-m6.{job['id']}"
        assert data["ProgramArguments"][-2:] == ["--job", job["id"]]
        assert all(Path(arg).is_absolute() for arg in data["ProgramArguments"][:2])
        assert data["ProgramArguments"][1].endswith("/lib/runner.py")
        assert not data["RunAtLoad"] and not data["KeepAlive"]
        env = data["EnvironmentVariables"]
        assert set(env) == {"HOME", "PATH", "TZ"}
        assert env["TZ"] == "America/New_York"
        assert Path(data["StandardOutPath"]).parent == Path(env["HOME"]) / "state/launcher"
        assert Path(data["StandardErrorPath"]).parent == Path(env["HOME"]) / "state/launcher"
        if "interval" in job:
            assert data["StartInterval"] == job["interval"]
            assert "StartCalendarInterval" not in data
        else:
            assert data["StartCalendarInterval"] == job["calendar"]
            assert "StartInterval" not in data


@pytest.fixture
def runner(tmp_path, render):
    module = load_rendered(tmp_path / "m6_runner.py", render("hermes-m6-runner.py.j2"))
    module.LIB.mkdir(parents=True)
    module.ROOT.mkdir(mode=0o700)
    registry = module.HOME / ".hermes/cron/jobs.json"
    registry.parent.mkdir(parents=True)
    registry.write_text(json.dumps({"jobs": [{"id": job, "enabled": False} for job in module.JOBS]}))
    return module


def load_rendered(path, source):
    path.write_text(source)
    spec = importlib.util.spec_from_file_location(path.stem, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def fixture_job(runner, job, body, route="local"):
    script = runner.LIB / "test_job.py"
    script.write_text(body)
    runner.JOBS[job] = ([sys.executable, str(script)], route)
    return {
        "asset_sha256": {str(script): hashlib.sha256(script.read_bytes()).hexdigest()},
        "run_id": "fixture",
        "activated_at_utc": "2026-12-19T03:00:00Z",
    }


def last_record(runner, job):
    record, = (runner.ROOT / "runs" / job).glob("*/execution-record.json")
    return record.parent, json.loads(record.read_text())


@pytest.mark.parametrize("code", [0, 1, 2, 3, 10])
def test_native_exit_and_raw_stdout(runner, code):
    job = "686a1823ce6d"
    activation = fixture_job(runner, job, f"import sys; sys.stdout.buffer.write(b'a\\x00b\\n'); sys.exit({code})")
    assert runner.execute(job, activation) == code
    directory, record = last_record(runner, job)
    assert (directory / "stdout").read_bytes() == b"a\x00b\n"
    assert record["exit_code"] == code
    assert record["stdout_sha256"] == hashlib.sha256(b"a\x00b\n").hexdigest()
    assert record["trigger_evidence"] == "external_scheduler_record_required"


def test_timeout_and_missing_asset_are_not_success(runner):
    job = "686a1823ce6d"
    activation = fixture_job(runner, job, "import time; time.sleep(20)")
    runner.TIMEOUT = 0.1
    assert runner.execute(job, activation) == 125
    _, record = last_record(runner, job)
    assert record["execution_status"] == "timeout"
    assert record["exit_code"] is None and record["signal"] == signal.SIGKILL
    other = "7815f71831f5"
    activation = fixture_job(runner, other, "print('must not run')")
    activation["asset_sha256"].clear()
    assert runner.execute(other, activation) == 125
    _, record = last_record(runner, other)
    assert record["execution_status"] == "preflight_failed"
    assert record["stdout_sha256"] is None


def test_signal_is_recorded_separately(runner):
    job = "7815f71831f5"
    activation = fixture_job(runner, job, "import os, signal; os.kill(os.getpid(), signal.SIGTERM)")
    assert runner.execute(job, activation) == 125
    _, record = last_record(runner, job)
    assert record["signal"] == signal.SIGTERM and record["exit_code"] is None


def test_interrupt_after_child_start_is_not_a_preflight_failure(runner, monkeypatch):
    job = "7815f71831f5"
    activation = fixture_job(runner, job, "print('fixture')")
    killed = []

    class Child:
        pid = 42
        returncode = None

        def __init__(self, _argv, *, stdout, **_kwargs):
            stdout.write(b"started\n")

        def wait(self, timeout=None):
            if timeout is not None:
                raise InterruptedError
            self.returncode = -signal.SIGKILL
            return self.returncode

    monkeypatch.setattr(runner.subprocess, "Popen", Child)
    monkeypatch.setattr(runner.os, "killpg", lambda pid, sig: killed.append((pid, sig)))
    assert runner.execute(job, activation) == 125
    directory, record = last_record(runner, job)
    assert killed == [(42, signal.SIGKILL)]
    assert record["execution_status"] == "interrupted"
    assert record["exit_code"] is None and record["signal"] == signal.SIGKILL
    assert (directory / "stdout").read_bytes() == b"started\n"


def test_alert_transport_error_is_recorded_with_native_status(runner, monkeypatch):
    job = "d57379d219a6"
    activation = fixture_job(runner, job, "print('alert output')", "ops")

    def unreachable(*_args):
        raise OSError("fixture transport failure")

    monkeypatch.setattr(runner, "send_alert", unreachable)
    assert runner.execute(job, activation) == 0
    directory, record = last_record(runner, job)
    assert record["exit_code"] == 0
    assert record["alert_status"] == "failed" and record["transport_error"] is True
    assert not (directory / "telegram-response.json").exists()


def run_main(runner, job, monkeypatch):
    monkeypatch.setattr(sys, "argv", ["runner.py", "--job", job])
    previous = signal.getsignal(signal.SIGTERM)
    mask = os.umask(0o077)
    try:
        return runner.main()
    finally:
        os.umask(mask)
        signal.signal(signal.SIGTERM, previous)


@pytest.fixture
def approval(runner, monkeypatch, tmp_path):
    job = "686a1823ce6d"
    record = fixture_job(runner, job, "print('scheduled fixture output'); raise SystemExit(10)")
    runtime = {
        "host": runner.HOST,
        "boot_session": "fixture-boot-session",
        "uid": runner.UID,
        "euid": runner.UID,
        "owner_uid": runner.UID,
        "timezone": "America/New_York",
    }
    record.update(
        host=runner.HOST,
        uid=runner.UID,
        boot_session=runtime["boot_session"],
        drained_jobs=sorted(runner.JOBS),
        activated_at_utc="2000-01-01T00:00:00Z",
    )
    runner_path = Path(runner.__file__)
    record["asset_sha256"][str(runner_path)] = hashlib.sha256(runner_path.read_bytes()).hexdigest()
    path = runner.ROOT / "activation.json"
    path.touch(mode=0o600)

    def host_facts(argv, **_kwargs):
        commands = {
            ("/usr/sbin/scutil", "--get", "LocalHostName"): "host",
            ("/usr/sbin/sysctl", "-n", "kern.bootsessionuuid"): "boot_session",
        }
        return runtime[commands[tuple(argv)]] + "\n"

    def owner_readback(fd):
        info = os.fstat(fd)
        return types.SimpleNamespace(st_mode=info.st_mode, st_uid=runtime["owner_uid"])

    # Isolate the OS facts to this rendered module. The gate and artifact
    # read, permission check, runner digest and child invocation are real.
    runtime_os = types.SimpleNamespace(**vars(os))
    runtime_os.getuid = lambda: runtime["uid"]
    runtime_os.geteuid = lambda: runtime["euid"]
    runtime_os.fstat = owner_readback
    monkeypatch.setattr(runner, "os", runtime_os)
    monkeypatch.setattr(runner.subprocess, "check_output", host_facts)
    monkeypatch.setattr(
        runner, "Path",
        lambda value: tmp_path / "zoneinfo" / runtime["timezone"] if value == "/etc/localtime" else Path(value),
    )
    return job, record, path, runtime


def test_approved_activation_runs_job(runner, monkeypatch, approval):
    job, record, path, _ = approval
    path.write_text(json.dumps(record))
    assert runner.approved_activation() == record
    assert run_main(runner, job, monkeypatch) == 10
    directory, actual = last_record(runner, job)
    assert actual["execution_status"] == "completed"
    assert actual["run_id"] == record["run_id"]
    assert (directory / "stdout").read_bytes() == b"scheduled fixture output\n"


@pytest.mark.parametrize(("field", "value"), [
    ("host", "dann"),
    ("boot_session", ""),
    ("timezone", "Etc/UTC"),
    ("uid", -1),
    ("euid", -1),
    ("owner_uid", -1),
])
def test_activation_rejects_wrong_runtime_facts(runner, monkeypatch, approval, field, value):
    job, record, path, runtime = approval
    runtime[field] = value
    path.write_text(json.dumps(record))
    assert run_main(runner, job, monkeypatch) == 125
    assert not (runner.ROOT / "runs").exists()


@pytest.mark.parametrize(("field", "value"), [
    ("host", "mac"),
    ("uid", -1),
    ("boot_session", "previous-boot-session"),
    ("run_id", " "),
    ("activated_at_utc", "2000-01-01T00:00:00"),
    ("activated_at_utc", "2000-01-01T00:00:00-05:00"),
    ("activated_at_utc", "9999-01-01T00:00:00Z"),
    ("drained_jobs", []),
    ("drained_jobs", "extra"),
    ("asset_sha256", {}),
    ("asset_sha256", []),
])
def test_activation_rejects_invalid_record(runner, monkeypatch, approval, field, value):
    job, record, path, _ = approval
    record[field] = [*record[field], "unrelated-job"] if field == "drained_jobs" and value == "extra" else value
    path.write_text(json.dumps(record))
    assert run_main(runner, job, monkeypatch) == 125
    assert not (runner.ROOT / "runs").exists()


def test_activation_requires_an_integer_uid(runner, monkeypatch, approval):
    job, record, path, _ = approval
    record["uid"] = float(record["uid"])
    path.write_text(json.dumps(record))
    assert run_main(runner, job, monkeypatch) == 125
    assert not (runner.ROOT / "runs").exists()


@pytest.mark.parametrize("field", [
    "host", "uid", "boot_session", "run_id", "activated_at_utc", "drained_jobs", "asset_sha256",
])
def test_activation_requires_each_record_field(runner, monkeypatch, approval, field):
    job, record, path, _ = approval
    del record[field]
    path.write_text(json.dumps(record))
    assert run_main(runner, job, monkeypatch) == 125
    assert not (runner.ROOT / "runs").exists()


@pytest.mark.parametrize("artifact", ["missing", "public_mode", "symlink", "malformed", "changed_runner"])
def test_activation_rejects_untrusted_artifact(runner, monkeypatch, approval, artifact):
    job, record, path, _ = approval
    path.write_text(json.dumps(record))
    if artifact == "missing":
        path.unlink()
    elif artifact == "public_mode":
        path.chmod(0o644)
    elif artifact == "symlink":
        target = path.rename(path.with_suffix(".fixture"))
        path.symlink_to(target)
    elif artifact == "malformed":
        path.write_text("{")
    elif artifact == "changed_runner":
        with Path(runner.__file__).open("a") as script:
            script.write("\n# unapproved change\n")
    assert run_main(runner, job, monkeypatch) == 125
    assert not (runner.ROOT / "runs").exists()


def test_active_lock_refuses_second_stats_invocation(runner):
    job = "686a1823ce6d"
    activation = fixture_job(runner, job, "print('must not run')")
    locks = runner.ROOT / "locks"
    locks.mkdir()
    with (locks / "agent-stats").open("w") as lock:
        runner.fcntl.flock(lock, runner.fcntl.LOCK_EX)
        with pytest.raises(BlockingIOError):
            runner.execute(job, activation)
    assert not (runner.ROOT / "runs").exists()


def test_enabled_hermes_job_blocks_replacement(runner):
    job = "686a1823ce6d"
    activation = fixture_job(runner, job, "print('must not run')")
    registry = runner.HOME / ".hermes/cron/jobs.json"
    registry.write_text(json.dumps({"jobs": [{"id": job, "enabled": True}]}))
    assert runner.execute(job, activation) == 125
    directory, record = last_record(runner, job)
    assert not (directory / "stdout").exists()
    assert record["execution_status"] == "preflight_failed"


@pytest.mark.parametrize(("exit_code", "bridge"), [(0, False), (2, True), (3, False)])
def test_shortwave_preserves_collector_status(runner, monkeypatch, exit_code, bridge):
    activation = fixture_job(runner, runner.SHORTWAVE, f"raise SystemExit({exit_code})", "reminders")
    seen = []
    monkeypatch.setattr(runner, "send_alert", lambda *_: b"{}")

    def receive(actual):
        seen.append(actual["run_id"])
        return b'{"generation_id":"fixture"}'

    monkeypatch.setattr(runner, "deliver_shortwave", receive)
    assert runner.execute(runner.SHORTWAVE, activation) == exit_code
    directory, record = last_record(runner, runner.SHORTWAVE)
    assert record["exit_code"] == exit_code
    assert bool(seen) is bridge
    assert (directory / "shortwave-receiver-response.json").exists() is bridge
    assert record["alert_status"] == ("delivered" if exit_code == 2 else "quiet")


def test_shortwave_response_must_match_receiver_readback(runner, monkeypatch):
    package = {"manifest": {"bridge_generated_at_utc": "new", "payload_sha256": "snapshot"}}
    receipt = {
        "run_id": "fixture", "kind": "hermes-shortwave-bridge-delivery",
        "source_collection_status": "baseline_red", "producer": "hermes-shortwave-bridge-receiver",
        "source_host": "bigmac", "target_host": "vps-hub", "bridge_generated_at_utc": "new",
        "payload_sha256": "snapshot", "target_readback_sha256": "snapshot",
        "generation_id": "new-generation", "current_pointer_generation": "new-generation",
    }

    def response(value):
        if value is receipt:
            payload = json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
            value = {**value, "receipt_sha256": hashlib.sha256(payload).hexdigest()}
        return types.SimpleNamespace(stdout=json.dumps(value).encode())

    def transport(argv, **kwargs):
        if argv[0] != "/usr/bin/ssh":
            return response(package)
        assert json.loads(kwargs["input"]) == package
        assert "StrictHostKeyChecking=yes" in argv
        return response(receipt)

    monkeypatch.setattr(runner, "verify_asset", lambda *_: None)
    monkeypatch.setattr(runner.subprocess, "run", transport)
    assert json.loads(runner.deliver_shortwave({"run_id": "fixture"}))["generation_id"] == "new-generation"
    receipt["target_readback_sha256"] = "old-snapshot"
    with pytest.raises(ValueError, match="does not match"):
        runner.deliver_shortwave({"run_id": "fixture"})


def test_tcc_permission_failure_cannot_pass(runner, monkeypatch):
    job = "32b6ee6385da"
    activation = fixture_job(runner, job, "print('unexpected')")

    def cannot_read(*_, **_kw):
        raise runner.sqlite3.OperationalError("denied")

    monkeypatch.setattr(runner.sqlite3, "connect", cannot_read)
    assert runner.execute(job, activation) == 125
    _, record = last_record(runner, job)
    assert record["execution_status"] == "preflight_failed"
    assert record["exit_code"] is None


def test_notifier_only_uses_the_selected_destination(render, monkeypatch, tmp_path):
    sender = load_rendered(tmp_path / "m6_notify.py", render("hermes-m6-notify.py.j2"))
    submissions = []

    class Transport:
        def open(self, request, *, timeout):
            data = json.loads(request.data)
            submissions.append(data)
            result = {"message_id": 7, "chat": {"id": 3}, "message_thread_id": 9}
            return io.BytesIO(json.dumps({"ok": True, "result": result}).encode())

    monkeypatch.setattr(sender.urllib.request, "build_opener", lambda *_: Transport())
    mapping = {
        "ops": {"chat_id": 1, "message_thread_id": 2},
        "reminders": {"chat_id": 3, "message_thread_id": 9},
    }
    assert sender.deliver({"route": "reminders", "text": "redacted text"}, mapping, "fixture") == [7]
    assert submissions == [{"chat_id": 3, "message_thread_id": 9, "text": "redacted text"}]
    with pytest.raises(ValueError, match="destination differs"):
        sender.deliver({"route": "ops", "text": "redacted text"}, mapping, "fixture")
    with pytest.raises(KeyError):
        sender.deliver({"route": "ops", "text": "redacted text"}, {}, "fixture")
