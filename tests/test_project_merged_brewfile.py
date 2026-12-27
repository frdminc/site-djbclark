from __future__ import annotations

import importlib.util
import os
import stat
import sys
from pathlib import Path
from types import ModuleType

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT_PATH = REPO_ROOT / "bin" / "project_merged_brewfile.py"


def _load_module() -> ModuleType:
    spec = importlib.util.spec_from_file_location("project_merged_brewfile", SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture
def mod() -> ModuleType:
    return _load_module()


def _write_fragment(
    frags_dir: Path,
    filename: str,
    content: str,
) -> Path:
    frags_dir.mkdir(parents=True, exist_ok=True)
    path = frags_dir / filename
    path.write_text(content, encoding="utf-8")
    return path


def _configure_paths(
    mod: ModuleType,
    monkeypatch: pytest.MonkeyPatch,
    frags_dir: Path,
    out_path: Path,
) -> None:
    monkeypatch.setattr(mod, "FRAGMENTS_DIR", frags_dir)
    monkeypatch.setattr(mod, "OUT_PATH", out_path)


def test_real_fragments_match_committed_merged_brewfile(mod: ModuleType) -> None:
    fragments = mod.load_fragments()
    claims = mod.collect_claims(fragments)
    rendered = mod.render_brewfile(fragments, claims)
    committed = (REPO_ROOT / "generated" / "Merged-Brewfile").read_text(encoding="utf-8")
    assert rendered == committed


@pytest.mark.parametrize(
    "bad_value",
    [
        "",
        "   ",
        'foo"bar',
        "foo\\bar",
        "foo\nbar",
        "foo\rbar",
        "foo\tbar",
        "foo\x7fbar",
        "foo\x85bar",
        "foo bar",
        "foo\x00bar",
    ],
)
def test_injection_rejected_in_name_url_and_stack(
    mod: ModuleType,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    bad_value: str,
) -> None:
    with pytest.raises(SystemExit) as exc:
        mod._entries([bad_value])
    assert exc.value.code == 2

    with pytest.raises(SystemExit) as exc:
        mod._entries([{"name": "ok-tap", "url": bad_value}])
    assert exc.value.code == 2

    frags_dir = tmp_path / "frags"
    _write_fragment(frags_dir, "bad.yml", f"stack: {bad_value!r}\n")
    _configure_paths(mod, monkeypatch, frags_dir, tmp_path / "out" / "Merged-Brewfile")
    with pytest.raises(SystemExit) as exc:
        mod.load_fragments()
    assert exc.value.code == 2

    # Defense-in-depth directly inside render_brewfile()
    good_frag = [{"stack": "safe", "_path": "brew/fragments/safe.yml", "description": "ok"}]
    for field in ("name", "url"):
        bad_tap = {"name": "owner/tap", "stack": "safe", "source": "s", "note": ""}
        bad_tap[field] = bad_value
        with pytest.raises(SystemExit) as exc:
            mod.render_brewfile(good_frag, {"tap": {"k": bad_tap}, "brew": {}, "cask": {}})
        assert exc.value.code == 2

    bad_brew = {"name": bad_value, "stack": "safe", "source": "s", "note": ""}
    with pytest.raises(SystemExit) as exc:
        mod.render_brewfile(good_frag, {"tap": {}, "brew": {"k": bad_brew}, "cask": {}})
    assert exc.value.code == 2

    bad_cask = {"name": bad_value, "stack": "safe", "source": "s", "note": ""}
    with pytest.raises(SystemExit) as exc:
        mod.render_brewfile(good_frag, {"tap": {}, "brew": {}, "cask": {"k": bad_cask}})
    assert exc.value.code == 2

    bad_frag = [{"stack": bad_value, "_path": "brew/fragments/bad.yml", "description": "ok"}]
    with pytest.raises(SystemExit) as exc:
        mod.render_brewfile(bad_frag, {"tap": {}, "brew": {}, "cask": {}})
    assert exc.value.code == 2


def test_comment_flattening_and_path_control_rejection(mod: ModuleType) -> None:
    fragments = [
        {
            "stack": "demo",
            "_path": "brew/fragments/demo.yml",
            "description": "line1\nbrew \"evil\"\r\tline2\x1b[31m\x7f\x85!",
        }
    ]
    claims = {
        "tap": {
            "org/tap": {
                "name": "org/tap",
                "stack": "demo",
                "source": "brew/fragments/demo.yml",
                "note": "ok\ntap \"evil\"\r\x00\x85end",
                "url": None,
            }
        },
        "brew": {
            "ripgrep": {
                "name": "ripgrep",
                "stack": "demo",
                "source": "brew/fragments/demo.yml",
                "note": "search\nbrew \"pwn\"\x07\tfast",
            }
        },
        "cask": {
            "paseo": {
                "name": "paseo",
                "stack": "demo",
                "source": "brew/fragments/demo.yml",
                "note": "app\rcask \"pwn\"\x9b[0m",
            }
        },
    }
    rendered = mod.render_brewfile(fragments, claims)
    for line in rendered.splitlines():
        assert not line.startswith('brew "pwn"')
        assert not line.startswith('brew "evil"')
        assert not line.startswith('tap "evil"')
        assert not line.startswith('cask "pwn"')
        assert not mod._has_control_chars(line)
    assert '# line1 brew "evil"  line2[31m!' in rendered
    assert 'tap "org/tap"  # ok tap "evil" end' in rendered
    assert 'brew "ripgrep"  # [demo] search brew "pwn" fast' in rendered
    assert 'cask "paseo"  # [demo] app cask "pwn"[0m' in rendered

    bad_path_frag = [{"stack": "demo", "_path": "bad\nbrew \"evil\".yml", "description": ""}]
    with pytest.raises(SystemExit) as exc:
        mod.render_brewfile(bad_path_frag, {"tap": {}, "brew": {}, "cask": {}})
    assert exc.value.code == 2


@pytest.mark.parametrize("bad_list", [123, "ripgrep", b"ripgrep", {"name": "ripgrep"}])
def test_entries_rejects_non_list(mod: ModuleType, bad_list: object) -> None:
    with pytest.raises(SystemExit) as exc:
        mod._entries(bad_list)
    assert exc.value.code == 2


def test_entries_rejects_non_string_fields_and_bad_aliases(mod: ModuleType) -> None:
    assert mod._entries(None) == []
    for bad_item in (
        123,
        {"url": "https://example.com"},
        {"name": 123},
        {"name": "ok", "url": 456},
        {"name": "ok", "note": ["bad"]},
    ):
        with pytest.raises(SystemExit) as exc:
            mod._entries([bad_item])
        assert exc.value.code == 2

    with pytest.raises(SystemExit) as exc:
        mod.collect_claims(
            [
                {
                    "stack": "demo",
                    "_path": "demo.yml",
                    "formulae": [{"name": "foo", "also_match": {"bad": 1}}],
                }
            ]
        )
    assert exc.value.code == 2


def test_load_fragments_rejects_symlink_fifo_oversized_corrupt_and_deep_yaml(
    mod: ModuleType,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    out_path = tmp_path / "out" / "Merged-Brewfile"

    # Symlinked fragment
    target = tmp_path / "real.yml"
    target.write_text("stack: real\n", encoding="utf-8")
    frags_sym = tmp_path / "frags_sym"
    frags_sym.mkdir()
    (frags_sym / "link.yml").symlink_to(target)
    _configure_paths(mod, monkeypatch, frags_sym, out_path)
    with pytest.raises(SystemExit) as exc:
        mod.load_fragments()
    assert exc.value.code == 2

    # FIFO fragment
    frags_fifo = tmp_path / "frags_fifo"
    frags_fifo.mkdir()
    os.mkfifo(frags_fifo / "pipe.yml")
    _configure_paths(mod, monkeypatch, frags_fifo, out_path)
    with pytest.raises(SystemExit) as exc:
        mod.load_fragments()
    assert exc.value.code == 2

    # Oversized fragment
    frags_big = tmp_path / "frags_big"
    _write_fragment(frags_big, "big.yml", "stack: big\n")
    monkeypatch.setattr(mod, "_MAX_TEXT_BYTES", 4)
    _configure_paths(mod, monkeypatch, frags_big, out_path)
    with pytest.raises(SystemExit) as exc:
        mod.load_fragments()
    assert exc.value.code == 2
    monkeypatch.setattr(mod, "_MAX_TEXT_BYTES", 4 * 1024 * 1024)

    # Corrupt YAML
    frags_bad_yaml = tmp_path / "frags_bad_yaml"
    _write_fragment(frags_bad_yaml, "bad.yml", "stack: [unclosed\n")
    _configure_paths(mod, monkeypatch, frags_bad_yaml, out_path)
    with pytest.raises(SystemExit) as exc:
        mod.load_fragments()
    assert exc.value.code == 2

    # Non-UTF-8 bytes
    frags_utf8 = tmp_path / "frags_utf8"
    frags_utf8.mkdir()
    (frags_utf8 / "bad.yml").write_bytes(b"\xff\xfe\x00invalid")
    _configure_paths(mod, monkeypatch, frags_utf8, out_path)
    with pytest.raises(SystemExit) as exc:
        mod.load_fragments()
    assert exc.value.code == 2

    # Deeply nested YAML (RecursionError)
    frags_deep = tmp_path / "frags_deep"
    depth = 1500
    _write_fragment(frags_deep, "deep.yml", "[" * depth + "]" * depth)
    _configure_paths(mod, monkeypatch, frags_deep, out_path)
    with pytest.raises(SystemExit) as exc:
        mod.load_fragments()
    assert exc.value.code == 2

    # Duplicate stacks
    frags_dup = tmp_path / "frags_dup"
    _write_fragment(frags_dup, "a.yml", "stack: same\n")
    _write_fragment(frags_dup, "b.yaml", "stack: same\n")
    _configure_paths(mod, monkeypatch, frags_dup, out_path)
    with pytest.raises(SystemExit) as exc:
        mod.load_fragments()
    assert exc.value.code == 2

    # Non-mapping root (falsy list must not be coerced to {})
    frags_list = tmp_path / "frags_list"
    _write_fragment(frags_list, "list.yml", "[]\n")
    _configure_paths(mod, monkeypatch, frags_list, out_path)
    with pytest.raises(SystemExit) as exc:
        mod.load_fragments()
    assert exc.value.code == 2

    # Non-string description
    frags_desc = tmp_path / "frags_desc"
    _write_fragment(frags_desc, "desc.yml", "stack: ok\ndescription: 42\n")
    _configure_paths(mod, monkeypatch, frags_desc, out_path)
    with pytest.raises(SystemExit) as exc:
        mod.load_fragments()
    assert exc.value.code == 2


def test_atomic_write_and_cmd_project_lifecycle(
    mod: ModuleType,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    frags_dir = tmp_path / "frags"
    _write_fragment(
        frags_dir,
        "site.yml",
        "stack: site\ndescription: Demo stack\nformulae:\n  - name: jq\n    note: JSON tool\n",
    )
    out_path = tmp_path / "out" / "Merged-Brewfile"
    _configure_paths(mod, monkeypatch, frags_dir, out_path)

    assert mod.cmd_project() == 0
    assert "created" in capsys.readouterr().out
    assert stat.S_IMODE(out_path.stat().st_mode) == 0o644

    assert mod.cmd_project() == 0
    assert "unchanged" in capsys.readouterr().out

    _write_fragment(
        frags_dir,
        "site.yml",
        "stack: site\ndescription: Demo stack\nformulae:\n  - name: jq\n  - name: fd\n",
    )
    assert mod.cmd_project() == 0
    assert "updated" in capsys.readouterr().out
    assert stat.S_IMODE(out_path.stat().st_mode) == 0o644
    assert list(out_path.parent.glob("*.tmp")) == []

    # Symlinked OUT_PATH refused by both cmd_project and _atomic_write_text
    real_target = tmp_path / "target"
    real_target.write_text("keep-me", encoding="utf-8")
    sym_out = tmp_path / "sym-out"
    sym_out.symlink_to(real_target)
    monkeypatch.setattr(mod, "OUT_PATH", sym_out)
    with pytest.raises(SystemExit) as exc:
        mod.cmd_project()
    assert exc.value.code == 2
    assert real_target.read_text(encoding="utf-8") == "keep-me"

    dangling = tmp_path / "dangling-out"
    dangling.symlink_to(tmp_path / "missing-target")
    with pytest.raises(SystemExit) as exc:
        mod._atomic_write_text(dangling, "nope")
    assert exc.value.code == 2

    # Failure during fchmod cleans up temp file and closes fd
    fail_out = tmp_path / "fail-dir" / "Merged-Brewfile"

    def boom_fchmod(_fd: int, _mode: int) -> None:
        raise OSError("fchmod failed")

    monkeypatch.setattr(mod.os, "fchmod", boom_fchmod)
    with pytest.raises(OSError, match="fchmod failed"):
        mod._atomic_write_text(fail_out, "data")
    assert not fail_out.exists()
    assert list(fail_out.parent.glob("*.tmp")) == []


def test_resolve_snapshot_guards(
    mod: ModuleType,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    snap = tmp_path / "Brewfile"
    snap.write_text('brew "jq"\n', encoding="utf-8")

    # Valid override
    monkeypatch.setenv("SITE_BREW_SNAPSHOT", str(snap))
    assert mod.resolve_snapshot() == snap

    # Invalid overrides
    for bad in (
        "",
        "   ",
        " ~/Brewfile",
        "\t~/Brewfile",
        "~no_such_user_xyz/Brewfile",
        f"{snap}\n",
    ):
        monkeypatch.setenv("SITE_BREW_SNAPSHOT", bad)
        with pytest.raises(SystemExit) as exc:
            mod.resolve_snapshot()
        assert exc.value.code == 2

    # Embedded NUL cannot be placed in real os.environ, so mock the mapping.
    fake_env = dict(os.environ)
    fake_env["SITE_BREW_SNAPSHOT"] = f"{snap}\x00"
    with monkeypatch.context() as mp:
        mp.setattr(mod.os, "environ", fake_env)
        with pytest.raises(SystemExit) as exc:
            mod.resolve_snapshot()
        assert exc.value.code == 2

    # HOME="", whitespace-only HOME with ~/Brewfile and ~
    for blank_home in ("", "   ", "\t\n"):
        monkeypatch.setenv("HOME", blank_home)
        for tilde_path in ("~/Brewfile", "~"):
            monkeypatch.setenv("SITE_BREW_SNAPSHOT", tilde_path)
            with pytest.raises(SystemExit) as exc:
                mod.resolve_snapshot()
            assert exc.value.code == 2

    # Unset HOME with ~/Brewfile
    monkeypatch.delenv("HOME", raising=False)
    monkeypatch.setenv("SITE_BREW_SNAPSHOT", "~/Brewfile")
    with pytest.raises(SystemExit) as exc:
        mod.resolve_snapshot()
    assert exc.value.code == 2

    # expanduser raising RuntimeError
    def boom_expand(self: Path) -> Path:
        raise RuntimeError("no home")

    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("SITE_BREW_SNAPSHOT", "~/Brewfile")
    monkeypatch.setattr(Path, "expanduser", boom_expand)
    with pytest.raises(SystemExit) as exc:
        mod.resolve_snapshot()
    assert exc.value.code == 2

    # Unset and whitespace-only HOME without override skip Path.home() cleanly
    monkeypatch.delenv("SITE_BREW_SNAPSHOT", raising=False)
    probed: list[Path] = []

    def record_is_file(self: Path) -> bool:
        probed.append(self)
        return False

    monkeypatch.setattr(Path, "is_file", record_is_file)
    for blank_home in (None, "", "   ", "\t\n"):
        probed.clear()
        if blank_home is None:
            monkeypatch.delenv("HOME", raising=False)
        else:
            monkeypatch.setenv("HOME", blank_home)
        with pytest.raises(SystemExit) as exc:
            mod.resolve_snapshot()
        assert exc.value.code == 2
        assert probed == [
            Path("/opt/homebrew/var/system-state/Brewfile"),
            Path("/usr/local/var/system-state/Brewfile"),
        ]

    # Path.home raising RuntimeError when HOME is set falls back cleanly
    def boom_home() -> Path:
        raise RuntimeError("cannot determine home")

    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr(Path, "home", staticmethod(boom_home))
    with pytest.raises(SystemExit) as exc:
        mod.resolve_snapshot()
    assert exc.value.code == 2


def test_cmd_diff_strict_nonstrict_and_snapshot_guards(
    mod: ModuleType,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    frags_dir = tmp_path / "frags"
    _write_fragment(
        frags_dir,
        "site.yml",
        "stack: site\nformulae:\n  - name: jq\n  - name: fd\n",
    )
    out_path = tmp_path / "out" / "Merged-Brewfile"
    _configure_paths(mod, monkeypatch, frags_dir, out_path)

    snap_partial = tmp_path / "partial.Brewfile"
    snap_partial.write_text('brew "jq"\nbrew "extra"\n', encoding="utf-8")
    monkeypatch.setenv("SITE_BREW_SNAPSHOT", str(snap_partial))
    assert mod.cmd_diff(strict=False) == 0
    assert mod.cmd_diff(strict=True) == 1

    # Symlinked snapshot pointing to a regular file is allowed
    snap_full = tmp_path / "full.Brewfile"
    snap_full.write_text('brew "jq"\nbrew "fd"\n', encoding="utf-8")
    snap_link = tmp_path / "link.Brewfile"
    snap_link.symlink_to(snap_full)
    monkeypatch.setenv("SITE_BREW_SNAPSHOT", str(snap_link))
    assert mod.cmd_diff(strict=True) == 0

    # Oversized snapshot rejected
    monkeypatch.setattr(mod, "_MAX_TEXT_BYTES", 8)
    with pytest.raises(SystemExit) as exc:
        mod.cmd_diff(strict=False)
    assert exc.value.code == 2
    monkeypatch.setattr(mod, "_MAX_TEXT_BYTES", 4 * 1024 * 1024)

    # FIFO snapshot rejected even if resolve_snapshot returns it
    fifo_snap = tmp_path / "fifo.Brewfile"
    os.mkfifo(fifo_snap)
    monkeypatch.setattr(mod, "resolve_snapshot", lambda: fifo_snap)
    with pytest.raises(SystemExit) as exc:
        mod.cmd_diff(strict=False)
    assert exc.value.code == 2

    # Missing snapshot fails closed
    def missing_snap() -> Path:
        mod.die("no live Brewfile snapshot found")
        raise AssertionError("unreachable")

    monkeypatch.setattr(mod, "resolve_snapshot", missing_snap)
    with pytest.raises(SystemExit) as exc:
        mod.cmd_diff(strict=False)
    assert exc.value.code == 2


def test_main_argv_and_keyboard_interrupt(
    mod: ModuleType,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    frags_dir = tmp_path / "frags"
    _write_fragment(frags_dir, "site.yml", "stack: site\nformulae:\n  - jq\n")
    out_path = tmp_path / "out" / "Merged-Brewfile"
    snap = tmp_path / "Brewfile"
    snap.write_text('brew "jq"\n', encoding="utf-8")
    _configure_paths(mod, monkeypatch, frags_dir, out_path)
    monkeypatch.setenv("SITE_BREW_SNAPSHOT", str(snap))

    assert mod.main(["project"]) == 0
    assert mod.main(["diff", "--strict"]) == 0
    assert mod.main(["both", "--strict"]) == 0

    def raise_interrupt() -> int:
        raise KeyboardInterrupt

    monkeypatch.setattr(mod, "cmd_project", raise_interrupt)
    assert mod.main(["project"]) == 130


def test_die_sanitizes_stderr(
    mod: ModuleType,
    capsys: pytest.CaptureFixture[str],
) -> None:
    with pytest.raises(SystemExit) as exc:
        mod.die("bad\nmsg\r\twith\x1b[31m\x00\x7f\x85ctrl")
    assert exc.value.code == 2
    err = capsys.readouterr().err
    assert err == "merged-brewfile: FAIL: bad msg  with[31mctrl\n"
    assert not mod._has_control_chars(err.rstrip("\n"))


def test_read_regular_text_rejects_stat_oversized_and_non_regular(
    mod: ModuleType,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    sample = tmp_path / "sample.yml"
    sample.write_text("stack: ok\n", encoding="utf-8")

    class _FakeStat:
        st_mode = stat.S_IFREG | 0o644
        st_size = 99999999

    monkeypatch.setattr(mod.os, "fstat", lambda _fd: _FakeStat())
    with pytest.raises(ValueError, match="exceeds"):
        mod._read_regular_text(sample, max_bytes=1024)

    class _FakeDirStat:
        st_mode = stat.S_IFDIR | 0o755
        st_size = 0

    monkeypatch.setattr(mod.os, "fstat", lambda _fd: _FakeDirStat())
    with pytest.raises(ValueError, match="not a regular file"):
        mod._read_regular_text(sample)

    # Concurrent growth past max_bytes caught by the read loop.
    class _FakeSmallStat:
        st_mode = stat.S_IFREG | 0o644
        st_size = 2

    chunks = iter([b"1234", b"5678", b""])
    monkeypatch.setattr(mod.os, "fstat", lambda _fd: _FakeSmallStat())
    monkeypatch.setattr(mod.os, "read", lambda _fd, _n: next(chunks))
    with pytest.raises(ValueError, match="exceeds"):
        mod._read_regular_text(sample, max_bytes=5)

    # Non-regular FIFO refused by _atomic_write_text.
    fifo_out = tmp_path / "fifo-out"
    os.mkfifo(fifo_out)
    with pytest.raises(SystemExit) as exc:
        mod._atomic_write_text(fifo_out, "nope")
    assert exc.value.code == 2

    # Confirm Path.stat mock shape compatibility isn't broken by helper logic.
    real_stat = Path.stat
    monkeypatch.setattr(
        Path,
        "stat",
        lambda self, *_args, **_kwargs: real_stat(self, *_args, **_kwargs),
    )
    assert stat.S_ISREG(sample.stat().st_mode)


def test_cmd_diff_sanitizes_control_and_ansi_escapes(
    mod: ModuleType,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    frags_dir = tmp_path / "frags"
    _write_fragment(
        frags_dir,
        "site.yml",
        'stack: site\nformulae:\n  - name: jq\n  - name: fd\n    note: "note\\x1b[33mhere"\n',
    )
    out_path = tmp_path / "out" / "Merged-Brewfile"
    _configure_paths(mod, monkeypatch, frags_dir, out_path)

    snap_text = (
        'brew "jq"\n'
        'brew "evil\x1b[31m"\n'
        'cask "bad\x9b[0m"\n'
        'tap "org/t\x07ap\x7f\tname"\n'
    )
    snap_path = Path("snap\x1b[35m.Brewfile")
    real_read = mod._read_regular_text

    def fake_read(path: Path, *, max_bytes: int | None = None, allow_symlink: bool = False) -> str:
        if path == snap_path:
            return snap_text
        return real_read(path, max_bytes=max_bytes, allow_symlink=allow_symlink)

    monkeypatch.setattr(mod, "resolve_snapshot", lambda: snap_path)
    monkeypatch.setattr(mod, "_read_regular_text", fake_read)

    assert mod.cmd_diff(strict=False) == 0
    out = capsys.readouterr().out
    assert "\x1b" not in out
    assert "\x9b" not in out
    assert "\x07" not in out
    assert "\x7f" not in out
    assert "\t" not in out
    for line in out.splitlines():
        assert not mod._has_control_chars(line)
    assert "merged-brewfile: diff vs snap[35m.Brewfile" in out
    assert "  MISSING  formula fd [site] — note[33mhere" in out
    assert "  live-only  brew evil[31m" in out
    assert "  live-only  cask bad[0m" in out
    assert "  live-only  tap org/tap name" in out


@pytest.mark.parametrize(
    ("content", "expected_msg"),
    [
        ("stack: first\nstack: second\n", "duplicate key"),
        (
            "stack: site\nformulae:\n  - jq\nformulae:\n  - fd\n",
            "duplicate key",
        ),
        (
            "stack: site\nformulae:\n  - name: jq\n    name: fd\n",
            "duplicate key",
        ),
        (
            "a: &a\n  x: 1\nb: &b\n  y: 2\nstack: site\n<<: *a\n<<: *b\n",
            "duplicate merge key",
        ),
        (
            "base: &base\n  stack: first\nstack: second\n<<: *base\n",
            "duplicate key",
        ),
        (
            "stack: site\nextra:\n  1: one\n  true: yes\n",
            "duplicate key",
        ),
        (
            "stack: site\n[a]: 1\n",
            "unhashable key",
        ),
    ],
)
def test_load_fragments_rejects_duplicate_yaml_keys(
    mod: ModuleType,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    content: str,
    expected_msg: str,
) -> None:
    frags_dir = tmp_path / "frags"
    _write_fragment(frags_dir, "dup.yml", content)
    _configure_paths(mod, monkeypatch, frags_dir, tmp_path / "out" / "Merged-Brewfile")
    with pytest.raises(SystemExit) as exc:
        mod.load_fragments()
    assert exc.value.code == 2
    err = capsys.readouterr().err
    assert "cannot parse" in err
    assert expected_msg in err
