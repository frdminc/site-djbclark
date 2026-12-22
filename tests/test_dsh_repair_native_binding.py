"""Tests for bin/dsh_repair_native_binding.py."""

from __future__ import annotations

import importlib.util
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from unittest import mock

import pytest

REPO = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "dsh_repair_native_binding", REPO / "bin" / "dsh_repair_native_binding.py"
)
assert SPEC and SPEC.loader
repair = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = repair
SPEC.loader.exec_module(repair)


def _extract_inline_js() -> str:
    captured: list[str] = []

    def fake_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        captured.append(cmd[2])
        return subprocess.CompletedProcess(cmd, 0)

    p_which = mock.patch.object(repair.shutil, "which", return_value="/bin/node")
    p_run = mock.patch.object(repair.subprocess, "run", side_effect=fake_run)
    with p_which, p_run:
        rc = repair._node_probe_and_repair(Path("bin.js"))
    assert rc == 0
    assert len(captured) == 1
    return captured[0]


def _make_fake_node_tree(root: Path, node: str) -> tuple[Path, Path, Path, Path]:
    """Create a pnpm-like layout where loader resolves outside builtin's node_modules.

    Returns (bin_js, loader_dest_dir, platform_pkg_dir, pkg_name_path).
    """
    info = subprocess.run(
        [node, "-p", "process.platform + ':' + process.arch"],
        check=True,
        capture_output=True,
        text=True,
    )
    platform, arch = info.stdout.strip().split(":", 1)
    pkg_name = f"node-addon-require-builtin-{platform}-{arch}"

    dsh_dir = root / "dsh"
    dsh_dir.mkdir()
    bin_js = dsh_dir / "bin.js"
    bin_js.write_text("", encoding="utf-8")

    builtin_dir = dsh_dir / "node_modules" / "node-addon-require-builtin"
    builtin_dir.mkdir(parents=True)
    (builtin_dir / "package.json").write_text(
        json.dumps({"name": "node-addon-require-builtin", "main": "index.js"}),
        encoding="utf-8",
    )
    (builtin_dir / "index.js").write_text(
        f"""
const load = require("node-addon-native-custom-loader");
module.exports = {{
  getBindingInfo() {{
    load();
    return {{
      bindingSource: "optional",
      optionalPackageName: {json.dumps(pkg_name)},
      abi: "test",
    }};
  }},
}};
""",
        encoding="utf-8",
    )

    loader_real = root / "store" / "loader"
    (loader_real / "lib").mkdir(parents=True)
    (loader_real / "package.json").write_text(
        json.dumps({"name": "node-addon-native-custom-loader", "main": "lib/index.js"}),
        encoding="utf-8",
    )
    (loader_real / "lib" / "index.js").write_text(
        f"module.exports = () => require({json.dumps(pkg_name)});\n",
        encoding="utf-8",
    )
    loader_link = builtin_dir / "node_modules" / "node-addon-native-custom-loader"
    loader_link.parent.mkdir(parents=True, exist_ok=True)
    loader_link.symlink_to(loader_real)

    platform_dir = builtin_dir / "node_modules" / pkg_name
    platform_dir.mkdir(parents=True)
    (platform_dir / "package.json").write_text(
        json.dumps({"name": pkg_name, "main": "index.js"}),
        encoding="utf-8",
    )
    (platform_dir / "index.js").write_text(
        "module.exports = { loaded: true };\n",
        encoding="utf-8",
    )

    dest_dir = loader_real / "node_modules"
    dest_dir.mkdir(parents=True, exist_ok=True)
    dest = dest_dir / pkg_name
    return bin_js, dest_dir, platform_dir, dest


class TestResolveBinJs:
    def test_absolute_cmd_shim_target(self, tmp_path: Path) -> None:
        target = tmp_path / "pkg" / "bin.js"
        target.parent.mkdir()
        target.write_text("", encoding="utf-8")
        shim = tmp_path / "dsh"
        shim.write_text(f"#!/bin/sh\n# cmd-shim-target={target}\n", encoding="utf-8")
        assert repair._resolve_bin_js(shim) == target.resolve()

    def test_relative_cmd_shim_target(self, tmp_path: Path) -> None:
        bin_dir = tmp_path / "bin"
        bin_dir.mkdir()
        target = tmp_path / "lib" / "bin.js"
        target.parent.mkdir()
        target.write_text("", encoding="utf-8")
        shim = bin_dir / "dsh"
        shim.write_text("#!/bin/sh\n# cmd-shim-target=../lib/bin.js\n", encoding="utf-8")
        assert repair._resolve_bin_js(shim) == target.resolve()

    def test_empty_target_ignored(self, tmp_path: Path) -> None:
        shim = tmp_path / "dsh"
        shim.write_text("#!/bin/sh\n# cmd-shim-target=   \n", encoding="utf-8")
        assert repair._resolve_bin_js(shim) is None

    def test_nul_byte_target_ignored(self, tmp_path: Path) -> None:
        target = tmp_path / "bin.js"
        target.write_text("", encoding="utf-8")
        shim = tmp_path / "dsh"
        shim.write_bytes(b"#!/bin/sh\n# cmd-shim-target=" + str(target).encode() + b"\x00extra\n")
        assert repair._resolve_bin_js(shim) is None

    def test_oversize_shim_capped(self, tmp_path: Path) -> None:
        target = tmp_path / "bin.js"
        target.write_text("", encoding="utf-8")
        shim = tmp_path / "dsh"
        padding = b"#" * (repair._MAX_SHIM_BYTES + 128) + b"\n"
        shim.write_bytes(padding + f"# cmd-shim-target={target}\n".encode())
        assert repair._resolve_bin_js(shim) is None

    def test_plain_js_symlink_fallback(self, tmp_path: Path) -> None:
        target = tmp_path / "real" / "bin.js"
        target.parent.mkdir()
        target.write_text("", encoding="utf-8")
        shim = tmp_path / "dsh"
        shim.symlink_to(target)
        assert repair._resolve_bin_js(shim) == target.resolve()

    def test_unreadable_shim_oserror(self, tmp_path: Path) -> None:
        shim = tmp_path / "dsh"
        with mock.patch.object(Path, "open", side_effect=OSError("permission denied")):
            assert repair._resolve_bin_js(shim) is None

    @pytest.mark.parametrize("exc_cls", [OSError, ValueError])
    def test_resolve_error_returns_none(
        self, tmp_path: Path, exc_cls: type[Exception]
    ) -> None:
        shim = tmp_path / "dsh.js"
        shim.write_text("", encoding="utf-8")
        with mock.patch.object(Path, "resolve", side_effect=exc_cls("bad path")):
            assert repair._resolve_bin_js(shim) is None

    @pytest.mark.parametrize("exc_cls", [OSError, ValueError])
    def test_is_file_error_returns_none(
        self, tmp_path: Path, exc_cls: type[Exception]
    ) -> None:
        shim = tmp_path / "dsh.js"
        shim.write_text("", encoding="utf-8")
        with mock.patch.object(Path, "is_file", side_effect=exc_cls("bad stat")):
            assert repair._resolve_bin_js(shim) is None

    def test_circular_symlink_returns_none(self, tmp_path: Path) -> None:
        a = tmp_path / "a.js"
        b = tmp_path / "b.js"
        a.symlink_to(b)
        b.symlink_to(a)
        assert repair._resolve_bin_js(a) is None

    def test_non_js_target_and_shim_ignored(self, tmp_path: Path) -> None:
        other = tmp_path / "bin.mjs"
        other.write_text("", encoding="utf-8")
        shim = tmp_path / "dsh.sh"
        shim.write_text(f"#!/bin/sh\n# cmd-shim-target={other}\n", encoding="utf-8")
        assert repair._resolve_bin_js(shim) is None


class TestNodeProbeAndRepair:
    def test_missing_node_returns_one(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        with mock.patch.object(repair.shutil, "which", return_value=None):
            rc = repair._node_probe_and_repair(Path("bin.js"))
        assert rc == 1
        assert "[dsh-repair]" in capsys.readouterr().err

    def test_timeout_expired_returns_one(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        timeout = subprocess.TimeoutExpired(cmd=["node"], timeout=repair._NODE_TIMEOUT)
        p_which = mock.patch.object(repair.shutil, "which", return_value="/bin/node")
        p_run = mock.patch.object(repair.subprocess, "run", side_effect=timeout)
        with p_which, p_run:
            rc = repair._node_probe_and_repair(Path("bin.js"))
        assert rc == 1
        err = capsys.readouterr().err
        assert "[dsh-repair]" in err
        assert "timed out" in err

    def test_oserror_returns_one(self, capsys: pytest.CaptureFixture[str]) -> None:
        p_which = mock.patch.object(repair.shutil, "which", return_value="/bin/node")
        p_run = mock.patch.object(
            repair.subprocess, "run", side_effect=OSError("exec failed")
        )
        with p_which, p_run:
            rc = repair._node_probe_and_repair(Path("bin.js"))
        assert rc == 1
        assert "[dsh-repair]" in capsys.readouterr().err

    def test_forwards_exit_code_and_timeout_and_search_path(self) -> None:
        proc = subprocess.CompletedProcess(args=[], returncode=7)
        p_which = mock.patch.object(
            repair.shutil, "which", return_value="/custom/node"
        )
        p_run = mock.patch.object(repair.subprocess, "run", return_value=proc)
        with p_which as mock_which, p_run as mock_run:
            rc = repair._node_probe_and_repair(
                Path("bin.js"), node_search_path="/custom:/usr/bin"
            )
        assert rc == 7
        mock_which.assert_called_once_with("node", path="/custom:/usr/bin")
        assert mock_run.call_args.kwargs["timeout"] == repair._NODE_TIMEOUT
        assert mock_run.call_args.kwargs["check"] is False
        assert mock_run.call_args.args[0][0] == "/custom/node"

    def test_inline_js_syntax_check(self, tmp_path: Path) -> None:
        node = shutil.which("node")
        if node is None:
            pytest.skip("node not installed")
        js_file = tmp_path / "probe.js"
        js_file.write_text(_extract_inline_js(), encoding="utf-8")
        res = subprocess.run(
            [node, "--check", str(js_file)],
            check=False,
            capture_output=True,
            text=True,
        )
        assert res.returncode == 0, res.stderr

    def test_real_node_replaces_broken_symlink(self, tmp_path: Path) -> None:
        node = shutil.which("node")
        if node is None:
            pytest.skip("node not installed")
        bin_js, _dest_dir, platform_dir, dest = _make_fake_node_tree(tmp_path, node)
        dest.symlink_to(tmp_path / "does-not-exist")
        assert dest.is_symlink()
        assert not dest.exists()

        js = _extract_inline_js()
        res = subprocess.run(
            [node, "-e", js, str(bin_js)],
            check=False,
            capture_output=True,
            text=True,
            timeout=repair._NODE_TIMEOUT,
        )
        assert res.returncode == 0, res.stderr
        assert "[dsh-repair] repaired" in res.stdout
        assert dest.is_symlink()
        assert dest.resolve() == platform_dir.resolve()

    def test_real_node_refuses_non_symlink_directory(self, tmp_path: Path) -> None:
        node = shutil.which("node")
        if node is None:
            pytest.skip("node not installed")
        bin_js, _dest_dir, _platform_dir, dest = _make_fake_node_tree(tmp_path, node)
        dest.mkdir()
        sentinel = dest / "keep.txt"
        sentinel.write_text("keep", encoding="utf-8")

        js = _extract_inline_js()
        res = subprocess.run(
            [node, "-e", js, str(bin_js)],
            check=False,
            capture_output=True,
            text=True,
            timeout=repair._NODE_TIMEOUT,
        )
        assert res.returncode == 1
        assert "non-symlink directory" in res.stderr
        assert dest.is_dir()
        assert not dest.is_symlink()
        assert sentinel.exists()


class TestMain:
    def test_missing_dsh_returns_two(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        with mock.patch.object(repair, "_which_dsh", return_value=None):
            rc = repair.main()
        assert rc == 2
        assert "[dsh-repair]" in capsys.readouterr().err

    def test_unresolvable_bin_js_returns_one(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        shim = tmp_path / "dsh"
        p_which = mock.patch.object(repair, "_which_dsh", return_value=shim)
        p_resolve = mock.patch.object(repair, "_resolve_bin_js", return_value=None)
        with p_which, p_resolve:
            rc = repair.main()
        assert rc == 1
        assert "[dsh-repair]" in capsys.readouterr().err

    def test_shim_dir_prepended_to_node_search_path(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        shim = tmp_path / "shims" / "dsh"
        bin_js = tmp_path / "pkg" / "bin.js"
        monkeypatch.setenv("PATH", "/usr/bin:/bin")
        p_which = mock.patch.object(repair, "_which_dsh", return_value=shim)
        p_resolve = mock.patch.object(repair, "_resolve_bin_js", return_value=bin_js)
        p_probe = mock.patch.object(repair, "_node_probe_and_repair", return_value=0)
        with p_which, p_resolve, p_probe as mock_probe:
            rc = repair.main()
        assert rc == 0
        expected = os.pathsep.join([str(shim.parent), "/usr/bin:/bin"])
        mock_probe.assert_called_once_with(bin_js, node_search_path=expected)

    def test_shim_dir_only_when_path_empty(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        shim = tmp_path / "shims" / "dsh"
        bin_js = tmp_path / "pkg" / "bin.js"
        monkeypatch.setenv("PATH", "")
        p_which = mock.patch.object(repair, "_which_dsh", return_value=shim)
        p_resolve = mock.patch.object(repair, "_resolve_bin_js", return_value=bin_js)
        p_probe = mock.patch.object(repair, "_node_probe_and_repair", return_value=0)
        with p_which, p_resolve, p_probe as mock_probe:
            rc = repair.main()
        assert rc == 0
        mock_probe.assert_called_once_with(bin_js, node_search_path=str(shim.parent))

    def test_keyboard_interrupt_returns_130(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        with mock.patch.object(repair, "_which_dsh", side_effect=KeyboardInterrupt):
            rc = repair.main()
        assert rc == 130
        assert "[dsh-repair]" in capsys.readouterr().err
