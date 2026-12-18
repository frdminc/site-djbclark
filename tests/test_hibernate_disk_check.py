"""Tests for hibernate-disk-check auto-diskfree (Tier 1 + Tier 2) and apfs-compress fixes."""

from __future__ import annotations

import fcntl
import json
import os
import shutil
import stat
import subprocess
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT = REPO_ROOT / "roles" / "site_agents" / "files" / "hibernate-disk-check"
APFS_TEMPLATE = REPO_ROOT / "roles" / "site_agents" / "templates" / "apfs-compress.sh.j2"
JOBBER_TEMPLATE = REPO_ROOT / "roles" / "site_agents" / "templates" / "jobber.yaml.j2"


def _write_exe(path: Path, body: str) -> None:
    path.write_text(body, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR)


def _make_fake_env(
    tmp_path: Path,
    *,
    df_sequence: list[int],
    watcher_status: str = "idle",
    watcher_archived: bool = False,
    watcher_perms: list | None = None,
    kiri_running: str = "",
    pgrep_busy: bool = False,
) -> tuple[dict[str, str], Path]:
    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    fake_home = tmp_path / "home"
    fake_home.mkdir()
    log_file = tmp_path / "calls.log"
    df_counter = tmp_path / "df_count"
    df_counter.write_text("0", encoding="utf-8")

    # Fake df: returns successive GB values from df_sequence
    seq_str = " ".join(str(x) for x in df_sequence)
    _write_exe(
        fake_bin / "df",
        f"""#!/usr/bin/env bash
if [[ "$1" == "-g" ]]; then
    vals=({seq_str})
    idx=$(cat "{df_counter}")
    if (( idx >= ${{#vals[@]}} )); then idx=$(( ${{#vals[@]}} - 1 )); fi
    echo $(( idx + 1 )) > "{df_counter}"
    echo "Filesystem 1G-blocks Used Available Capacity"
    echo "/dev/disk3s5 500 400 ${{vals[$idx]}} 80%"
else
    echo "Filesystem Size Used Avail Capacity"
    echo "/dev/disk3s5 500Gi 490Gi 10Gi 98%"
fi
""",
    )

    _write_exe(
        fake_bin / "pgrep",
        f"#!/usr/bin/env bash\nexit {0 if pgrep_busy else 1}\n",
    )

    for tool in (
        "npm",
        "go",
        "pnpm",
        "brew",
        "osascript",
        "hermes",
        "hermes-ping",
        "tmpdir-media-clean",
    ):
        _write_exe(
            fake_bin / tool,
            f'#!/usr/bin/env bash\necho "{tool} $*" >> "{log_file}"\n',
        )

    for gnu_name, std_name in (("gawk", "awk"), ("gdate", "date")):
        if not shutil.which(gnu_name):
            _write_exe(
                fake_bin / gnu_name,
                f'#!/usr/bin/env bash\nexec {std_name} "$@"\n',
            )

    _write_exe(
        fake_bin / "kiri",
        f"""#!/usr/bin/env bash
if [[ "$1" == "ps" ]]; then
    printf "%s" "{kiri_running}"
    exit 0
fi
echo "kiri $*" >> "{log_file}"
""",
    )

    _write_exe(
        fake_bin / "load-watch",
        """#!/usr/bin/env bash
echo '{"target": "6886a3be-b00e-49fa-869d-6eb32f8b5024"}'
""",
    )

    inspect_payload = json.dumps(
        {
            "Id": "6886a3be-b00e-49fa-869d-6eb32f8b5024",
            "Status": watcher_status,
            "Archived": watcher_archived,
            "PendingPermissions": [] if watcher_perms is None else watcher_perms,
        }
    )
    _write_exe(
        fake_bin / "paseo",
        f"""#!/usr/bin/env bash
if [[ "$1" == "inspect" ]]; then
    cat <<'EOF'
{inspect_payload}
EOF
    exit 0
fi
echo "paseo $*" >> "{log_file}"
""",
    )

    # Pre-create target dirs to verify Tier 1 deletes
    (fake_home / ".cargo" / "target-shared").mkdir(parents=True)
    (fake_home / ".cache" / "pre-commit").mkdir(parents=True)

    env = os.environ.copy()
    env["HOME"] = str(fake_home)
    env["PATH"] = f"{fake_bin}:{env['PATH']}"
    env["LOAD_WATCH_BIN"] = str(fake_bin / "load-watch")
    env["PASEO_BIN"] = str(fake_bin / "paseo")
    env["HERMES_PING_BIN"] = str(fake_bin / "hermes-ping")
    env["HERMES_BIN"] = str(fake_bin / "hermes")
    env["TMPDIR_MEDIA_CLEAN_BIN"] = str(fake_bin / "tmpdir-media-clean")
    env["HERMES_TO"] = "telegram:test:1"
    return env, log_file


def test_healthy_disk_clears_state_and_exits(tmp_path: Path) -> None:
    env, log_file = _make_fake_env(tmp_path, df_sequence=[40])
    state_dir = Path(env["HOME"]) / ".local" / "state"
    state_dir.mkdir(parents=True)
    (state_dir / "hibernate-disk-check.last").write_text("1", encoding="utf-8")
    (state_dir / "diskfree-auto.last").write_text("1", encoding="utf-8")

    res = subprocess.run(["/bin/bash", str(SCRIPT)], env=env, capture_output=True, text=True, check=False)
    assert res.returncode == 0
    assert not (state_dir / "hibernate-disk-check.last").exists()
    assert not (state_dir / "diskfree-auto.last").exists()
    assert not log_file.exists()


def test_tier1_reclaim_recovers_without_tier2_escalation(tmp_path: Path) -> None:
    # Starts at 10 GB (<15) pre-lock and post-lock, recovers to 30 GB (>=25) after Tier 1
    env, log_file = _make_fake_env(tmp_path, df_sequence=[10, 10, 30])
    fake_home = Path(env["HOME"])

    res = subprocess.run(["/bin/bash", str(SCRIPT)], env=env, capture_output=True, text=True, check=False)
    assert res.returncode == 0
    assert not (fake_home / ".cargo" / "target-shared").exists()
    assert not (fake_home / ".cache" / "pre-commit").exists()

    calls = log_file.read_text(encoding="utf-8")
    assert "npm cache clean --force" in calls
    assert "go clean -cache" in calls
    assert "go clean -modcache" in calls
    assert "pnpm store prune" in calls
    assert "brew cleanup -s" in calls
    assert "kiri storage reclaim" in calls
    assert "tmpdir-media-clean" in calls
    assert "paseo send" not in calls
    assert "hermes-ping" not in calls


def test_tier1_guards_skip_busy_cargo_go_and_kiri(tmp_path: Path) -> None:
    env, log_file = _make_fake_env(
        tmp_path, df_sequence=[10, 10, 30], kiri_running="vm-1", pgrep_busy=True
    )
    fake_home = Path(env["HOME"])

    res = subprocess.run(["/bin/bash", str(SCRIPT)], env=env, capture_output=True, text=True, check=False)
    assert res.returncode == 0
    assert (fake_home / ".cargo" / "target-shared").exists()
    assert not (fake_home / ".cache" / "pre-commit").exists()

    calls = log_file.read_text(encoding="utf-8")
    assert "go clean" not in calls
    assert "kiri storage reclaim" not in calls
    assert "npm cache clean --force" in calls


def test_tier2_escalates_to_idle_watcher_and_respects_cooldown(tmp_path: Path) -> None:
    # Still 10 GB after Tier 1 -> escalates to Tier 2
    env, log_file = _make_fake_env(tmp_path, df_sequence=[10, 10])

    res1 = subprocess.run(["/bin/bash", str(SCRIPT)], env=env, capture_output=True, text=True, check=False)
    assert res1.returncode == 0
    calls1 = log_file.read_text(encoding="utf-8")
    assert "paseo send --json --no-wait --behavior queue 6886a3be-b00e-49fa-869d-6eb32f8b5024" in calls1
    assert "~/.agents/skills/diskfree/SKILL.md" in calls1
    assert "/diskfree" in calls1
    assert "hermes-ping" in calls1

    # Second run within 6h cooldown must not re-run Tier 1 or Tier 2
    log_file.write_text("", encoding="utf-8")
    res2 = subprocess.run(["/bin/bash", str(SCRIPT)], env=env, capture_output=True, text=True, check=False)
    assert res2.returncode == 0
    assert log_file.read_text(encoding="utf-8") == ""


def test_tier2_skips_paseo_send_when_watcher_not_idle(tmp_path: Path) -> None:
    env, log_file = _make_fake_env(
        tmp_path, df_sequence=[10, 10], watcher_status="running"
    )
    res = subprocess.run(["/bin/bash", str(SCRIPT)], env=env, capture_output=True, text=True, check=False)
    assert res.returncode == 0
    calls = log_file.read_text(encoding="utf-8")
    assert "paseo send" not in calls
    assert "hermes-ping" in calls


def test_flock_prevents_overlapping_reclaim(tmp_path: Path) -> None:
    env, log_file = _make_fake_env(tmp_path, df_sequence=[10, 10])
    state_dir = Path(env["HOME"]) / ".local" / "state"
    state_dir.mkdir(parents=True)
    lock_path = state_dir / "diskfree-auto.lock"

    with lock_path.open("w+", encoding="utf-8") as lock_fh:
        fcntl.flock(lock_fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        res = subprocess.run(["/bin/bash", str(SCRIPT)], env=env, capture_output=True, text=True, check=False)
    assert res.returncode == 0
    assert not log_file.exists()


def test_apfs_compress_and_jobber_backoff_fix() -> None:
    apfs = APFS_TEMPLATE.read_text(encoding="utf-8")
    assert 'before="$(gdu -skL "$d" 2>/dev/null | gawk \'{print $1}\' || true)"' in apfs
    assert 'after="$(gdu -skL "$d" 2>/dev/null | gawk \'{print $1}\' || true)"' in apfs

    jobber = JOBBER_TEMPLATE.read_text(encoding="utf-8")
    apfs_block = jobber.split("apfs-compress:", 1)[1].split("sqlite-vacuum:", 1)[0]
    assert "onError: Continue" in apfs_block
    assert "onError: Backoff" not in apfs_block
