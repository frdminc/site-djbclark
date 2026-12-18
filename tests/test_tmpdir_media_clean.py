"""Tests for roles/site_agents/files/tmpdir-media-clean and SuperBrain retirement."""

from __future__ import annotations

import importlib.machinery
import importlib.util
import os
import stat
import time
from pathlib import Path

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT = REPO_ROOT / "roles" / "site_agents" / "files" / "tmpdir-media-clean"
DEFAULTS = REPO_ROOT / "roles" / "site_agents" / "defaults" / "main.yml"
JOBBER = REPO_ROOT / "roles" / "site_agents" / "templates" / "jobber.yaml.j2"
HIBERNATE = REPO_ROOT / "roles" / "site_agents" / "files" / "hibernate-disk-check"


def _load_module():
    loader = importlib.machinery.SourceFileLoader("tmpdir_media_clean", str(SCRIPT))
    spec = importlib.util.spec_from_loader("tmpdir_media_clean", loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


tmc = _load_module()


def _write_fake_lsof(tmp_path: Path, open_files: list[Path] | None = None, rc: int = 1):
    fake = tmp_path / "fake-lsof"
    if open_files:
        lines = "\n".join(f"n{p.resolve()}" for p in open_files)
        body = f"#!/usr/bin/env bash\ncat <<'EOF'\n{lines}\nEOF\nexit 0\n"
    else:
        body = f"#!/usr/bin/env bash\nexit {rc}\n"
    fake.write_text(body, encoding="utf-8")
    fake.chmod(fake.stat().st_mode | stat.S_IXUSR)
    return str(fake)


def _set_age_hours(path: Path, hours: float, now: float) -> None:
    ts = now - hours * 3600.0
    os.utime(path, (ts, ts))


def test_cleans_old_orphaned_media_and_preserves_recent_and_non_media(tmp_path):
    now = time.time()
    root = tmp_path / "user-tmp"
    root.mkdir()
    lsof_bin = _write_fake_lsof(tmp_path, open_files=None, rc=1)

    old_dir = root / "tmpabc123"
    old_dir.mkdir()
    old_mp3 = old_dir / "audio_12345.mp3"
    old_mp3.write_bytes(b"x" * 2048)
    _set_age_hours(old_mp3, 48, now)
    _set_age_hours(old_dir, 48, now)

    mixed_dir = root / "yt-dlp-job1"
    mixed_dir.mkdir()
    old_webm = mixed_dir / "video.webm"
    old_webm.write_bytes(b"y" * 1024)
    fresh_mp3 = mixed_dir / "audio_fresh.mp3"
    fresh_mp3.write_bytes(b"z" * 512)
    keep_txt = mixed_dir / "notes.txt"
    keep_txt.write_text("keep")
    _set_age_hours(old_webm, 30, now)
    _set_age_hours(fresh_mp3, 2, now)
    _set_age_hours(keep_txt, 48, now)
    _set_age_hours(mixed_dir, 30, now)

    other_dir = root / "com.apple.unrelated"
    other_dir.mkdir()
    other_mp3 = other_dir / "audio_999.mp3"
    other_mp3.write_bytes(b"w" * 512)
    _set_age_hours(other_mp3, 72, now)
    _set_age_hours(other_dir, 72, now)

    files_n, dirs_n, nbytes, rc = tmc.clean_tmpdir(
        root, min_age_hours=24, now=now, lsof_bin=lsof_bin
    )
    assert rc == 0
    assert files_n == 2
    assert dirs_n == 1
    assert nbytes == 3072
    assert not old_mp3.exists()
    assert not old_dir.exists()
    assert not old_webm.exists()
    assert fresh_mp3.exists()
    assert keep_txt.exists()
    assert mixed_dir.exists()
    assert other_mp3.exists()


def test_skips_open_files_from_lsof_even_with_rc1_mixed_chunk(tmp_path):
    """Real lsof exits 1 when any listed file isn't open, while printing open ones."""
    now = time.time()
    root = tmp_path / "user-tmp"
    root.mkdir()
    d = root / "tmpmixed"
    d.mkdir()
    f_open = d / "audio_live.webm"
    f_open.write_bytes(b"a" * 1000)
    f_closed = d / "audio_stale.mp3"
    f_closed.write_bytes(b"b" * 2048)
    _set_age_hours(f_open, 72, now)
    _set_age_hours(f_closed, 72, now)
    _set_age_hours(d, 72, now)

    fake = tmp_path / "fake-lsof-mixed"
    fake.write_text(
        f"#!/usr/bin/env bash\nprintf 'p123\\nn{f_open.resolve()}\\n'\nexit 1\n",
        encoding="utf-8",
    )
    fake.chmod(fake.stat().st_mode | stat.S_IXUSR)

    files_n, dirs_n, nbytes, rc = tmc.clean_tmpdir(
        root, min_age_hours=24, now=now, lsof_bin=str(fake)
    )
    assert rc == 0
    assert files_n == 1
    assert dirs_n == 0
    assert nbytes == 2048
    assert f_open.exists()
    assert not f_closed.exists()


def test_resolve_root_rejects_arbitrary_tmpdir_outside_var_folders(
    tmp_path, monkeypatch
):
    # /usr exists on both macOS and Linux and is outside /var/folders/.
    monkeypatch.delenv("TMPDIR_CLEAN_ROOT", raising=False)
    monkeypatch.setenv("TMPDIR", "/usr")
    monkeypatch.setattr(tmc, "_darwin_user_temp_dir", lambda: None)
    assert tmc._resolve_root() is None
    # Explicit override still works for tests/manual invocations.
    stray = tmp_path / "explicit-root"
    stray.mkdir()
    assert tmc._resolve_root(str(stray)) == stray.resolve()


def test_resolve_root_falls_back_to_darwin_user_temp_dir(monkeypatch):
    # If TMPDIR is /tmp (e.g., under Jobber/launchd), fall back to getconf
    # DARWIN_USER_TEMP_DIR rather than failing or scanning /tmp.
    monkeypatch.delenv("TMPDIR_CLEAN_ROOT", raising=False)
    monkeypatch.setenv("TMPDIR", "/tmp")
    real_darwin = tmc._darwin_user_temp_dir()
    if real_darwin:
        got = tmc._resolve_root()
        assert got is not None
        assert str(got).startswith(("/var/folders/", "/private/var/folders/"))
    else:
        # On Linux, getconf DARWIN_USER_TEMP_DIR is unavailable -> fail closed.
        assert tmc._resolve_root() is None


def test_fails_closed_when_lsof_errors(tmp_path):
    now = time.time()
    root = tmp_path / "user-tmp"
    root.mkdir()
    d = root / "tmpfail"
    d.mkdir()
    f = d / "audio_old.mp3"
    f.write_bytes(b"a" * 1000)
    _set_age_hours(f, 72, now)
    _set_age_hours(d, 72, now)
    lsof_bin = _write_fake_lsof(tmp_path, open_files=None, rc=2)

    files_n, _dirs_n, _nbytes, rc = tmc.clean_tmpdir(
        root, min_age_hours=24, now=now, lsof_bin=lsof_bin
    )
    assert rc == 1
    assert files_n == 0
    assert f.exists()


def test_fails_closed_when_lsof_exits_1_with_stderr(tmp_path):
    """Real lsof exits 1 on CLI/permission errors with stderr; must fail closed."""
    now = time.time()
    root = tmp_path / "user-tmp"
    root.mkdir()
    d = root / "tmpfail1"
    d.mkdir()
    f = d / "audio_old.mp3"
    f.write_bytes(b"a" * 1000)
    _set_age_hours(f, 72, now)
    _set_age_hours(d, 72, now)

    fake = tmp_path / "fake-lsof-err1"
    fake.write_text(
        "#!/usr/bin/env bash\necho 'lsof: status error on /x: Permission denied' >&2\nexit 1\n",
        encoding="utf-8",
    )
    fake.chmod(fake.stat().st_mode | stat.S_IXUSR)

    files_n, _dirs_n, _nbytes, rc = tmc.clean_tmpdir(
        root, min_age_hours=24, now=now, lsof_bin=str(fake)
    )
    assert rc == 1
    assert files_n == 0
    assert f.exists()


def test_never_follows_symlinks_and_refuses_forbidden_roots(tmp_path):
    now = time.time()
    root = tmp_path / "user-tmp"
    root.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    target = outside / "audio_secret.mp3"
    target.write_bytes(b"secret")
    _set_age_hours(target, 72, now)

    sym_dir = root / "tmp_symlink_dir"
    sym_dir.symlink_to(outside)

    real_dir = root / "tmp_real"
    real_dir.mkdir()
    sym_file = real_dir / "audio_link.mp3"
    sym_file.symlink_to(target)
    _set_age_hours(real_dir, 72, now)

    lsof_bin = _write_fake_lsof(tmp_path, open_files=None, rc=1)
    files_n, _dirs_n, _, rc = tmc.clean_tmpdir(
        root, min_age_hours=24, now=now, lsof_bin=lsof_bin
    )
    assert rc == 0
    assert files_n == 0
    assert target.exists()
    assert sym_file.is_symlink()

    assert tmc._resolve_root("/") is None
    assert tmc._resolve_root("/tmp") is None
    assert tmc._resolve_root(str(Path.home())) is None


def test_dry_run_does_not_delete(tmp_path):
    now = time.time()
    root = tmp_path / "user-tmp"
    root.mkdir()
    d = root / "tmpdry"
    d.mkdir()
    f = d / "clip.mp4"
    f.write_bytes(b"m" * 4096)
    _set_age_hours(f, 48, now)
    _set_age_hours(d, 48, now)
    lsof_bin = _write_fake_lsof(tmp_path, open_files=None, rc=1)

    files_n, dirs_n, nbytes, rc = tmc.clean_tmpdir(
        root, min_age_hours=24, dry_run=True, now=now, lsof_bin=lsof_bin
    )
    assert rc == 0
    assert files_n == 1
    assert dirs_n == 0
    assert nbytes == 4096
    assert f.exists()


def test_site_agents_wiring_and_superbrain_retired():
    defaults = yaml.safe_load(DEFAULTS.read_text(encoding="utf-8"))
    dbs = defaults["site_agents_sqlite_vacuum_dbs"]
    assert all("superbrain" not in db.lower() for db in dbs)
    assert "tmpdir-media-clean" in defaults["site_agents_tmpdir_media_clean_script"]
    assert defaults["site_agents_tmpdir_media_clean_min_age_hours"] >= 24

    jobber_text = JOBBER.read_text(encoding="utf-8")
    assert "tmpdir-media-clean:" in jobber_text
    assert "site_agents_tmpdir_media_clean_script" in jobber_text

    hib_text = HIBERNATE.read_text(encoding="utf-8")
    assert "TMPDIR_MEDIA_CLEAN_BIN" in hib_text


def test_rejects_min_age_below_one_hour(tmp_path):
    with pytest.raises(ValueError):
        tmc.clean_tmpdir(tmp_path, min_age_hours=0.5)
