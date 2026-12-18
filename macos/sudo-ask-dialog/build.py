#!/usr/bin/env python3
"""Build and install SudoAskDialog.app into ~/.local/libexec/sudo-ask-dialog/SudoAskDialog.app.

    build.py [--if-stale]   build when missing or source SHA-256 differs
    build.py --force        rebuild now
    build.py --status       print missing / stale / ok
    build.py --check        `swiftc -typecheck` only (no bundle)
    build.py --self-test    compile into temp dir and run `--self-test` (headless)
    build.py --demo [KIND]  launch interactive demo (approval | root | grant | critical)
    --dest DIR              install destination (default ~/.local/libexec/sudo-ask-dialog/SudoAskDialog.app)

No shell, argv lists only, atomic swap of the installed bundle, ad-hoc codesigned.
"""

from __future__ import annotations

import argparse
import fcntl
import hashlib
import os
import platform
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
TARGET_OS = "macosx15"
SWIFTC_ARGS = ["-O", "-swift-version", "5", "-framework", "AppKit", "-framework", "CoreGraphics"]
DEFAULT_DEST = Path.home() / ".local" / "libexec" / "sudo-ask-dialog" / "SudoAskDialog.app"


def say(msg: str) -> None:
    print(f"sudo-ask-dialog-build: {msg}")


def have_swiftc() -> tuple[str | None, str]:
    if sys.platform != "darwin":
        return None, "not macOS (no AppKit)"
    swiftc = shutil.which("swiftc")
    return (swiftc, "") if swiftc else (None, "swiftc not found (install Xcode Command Line Tools)")


def target() -> str:
    return f"{'arm64' if platform.machine() == 'arm64' else 'x86_64'}-apple-{TARGET_OS}"


def source_files(src: Path) -> list[Path]:
    return sorted(src.glob("*.swift"))


def source_hash(src: Path) -> str:
    h = hashlib.sha256()
    for p in [*source_files(src), src / "Info.plist"]:
        if p.exists():
            h.update(p.name.encode("utf-8"))
            h.update(b"\0")
            h.update(p.read_bytes())
            h.update(b"\0")
    return h.hexdigest()


def bundle_state(dest: Path, src: Path) -> tuple[str, str]:
    exe = dest / "Contents" / "MacOS" / "sudo-ask-dialog"
    stamp = dest / "Contents" / "Resources" / "source.sha256"
    if not exe.is_file() or not os.access(exe, os.X_OK):
        return "missing", "binary absent"
    if not stamp.is_file():
        return "stale", "missing source.sha256"
    have = stamp.read_text(encoding="utf-8", errors="replace").strip()
    want = source_hash(src)
    if have != want:
        return "stale", f"hash differs ({have[:10]} != {want[:10]})"
    return "ok", want[:12]


def run(argv: list[str], timeout: int = 300) -> tuple[int, str]:
    env = dict(os.environ)
    # ~/.bashrc may export DEVELOPER_DIR to a removed Xcode; fall back to CLT if missing.
    dev = env.get("DEVELOPER_DIR", "")
    if dev and not os.path.isdir(dev) and os.path.isdir("/Library/Developer/CommandLineTools"):
        env["DEVELOPER_DIR"] = "/Library/Developer/CommandLineTools"
    r = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, env=env, check=False)
    return r.returncode, (r.stdout + r.stderr).strip()


def compile_to(exe: Path, files: list[Path], swiftc: str) -> None:
    rc, out = run([swiftc, *SWIFTC_ARGS, "-target", target(), "-o", str(exe), *map(str, files)], 600)
    if rc != 0:
        raise RuntimeError(f"swiftc failed (rc={rc}):\n{out[-3000:]}")


def assemble(app: Path, exe: Path, src: Path, digest: str) -> None:
    (app / "Contents" / "MacOS").mkdir(parents=True)
    (app / "Contents" / "Resources").mkdir(parents=True)
    shutil.copy2(exe, app / "Contents" / "MacOS" / "sudo-ask-dialog")
    shutil.copy2(src / "Info.plist", app / "Contents" / "Info.plist")
    (app / "Contents" / "Resources" / "source.sha256").write_text(digest + "\n", encoding="utf-8")
    rc, out = run(["codesign", "--force", "-s", "-", str(app)], 120)
    if rc != 0:
        raise RuntimeError(f"codesign failed (rc={rc}): {out[-500:]}")


def install_bundle(app_tmp: Path, dest: Path) -> None:
    old = None
    if dest.exists() or dest.is_symlink():
        old = dest.with_name(dest.name + f".old-{os.getpid()}")
        os.rename(dest, old)
    try:
        os.rename(app_tmp, dest)
    except OSError:
        if old:
            os.rename(old, dest)
        raise
    if old:
        shutil.rmtree(old, ignore_errors=True)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="sudo-ask-dialog/build.py")
    ap.add_argument("--if-stale", action="store_true")
    ap.add_argument("--force", action="store_true")
    ap.add_argument("--status", action="store_true")
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--demo", nargs="?", const="approval", default=None)
    ap.add_argument("--dest")
    a = ap.parse_args(argv)

    dest = Path(a.dest) if a.dest else DEFAULT_DEST
    files = source_files(HERE)

    if a.status:
        state, detail = bundle_state(dest, HERE)
        say(f"{state}" + (f": {detail}" if detail else "") + f" ({dest})")
        return 0 if state == "ok" else 1

    swiftc, why = have_swiftc()
    strict = a.check or a.self_test or a.force or a.demo is not None
    if not swiftc:
        say(f"skipped: {why}")
        return 3 if strict else 0
    if not files or not (HERE / "Info.plist").exists():
        say(f"missing Swift sources in {HERE}")
        return 1

    if a.check:
        rc, out = run([swiftc, "-typecheck", *SWIFTC_ARGS[2:], "-target", target(), *map(str, files)], 300)
        say("typecheck ok" if rc == 0 else f"typecheck FAILED:\n{out[-3000:]}")
        return 0 if rc == 0 else 1

    if a.self_test:
        with tempfile.TemporaryDirectory(prefix="sudo-ask-selftest-") as td:
            exe = Path(td) / "sudo-ask-dialog"
            try:
                compile_to(exe, files, swiftc)
            except (RuntimeError, subprocess.TimeoutExpired) as e:
                say(str(e))
                return 1
            rc, out = run([str(exe), "--self-test"], 60)
            print(out)
            return 0 if rc == 0 else 1

    state, _detail = bundle_state(dest, HERE)
    if state != "ok" or a.force:
        digest = source_hash(HERE)
        dest.parent.mkdir(parents=True, exist_ok=True)
        lock = os.open(dest.parent / ".sudo-ask-dialog-build.lock", os.O_RDWR | os.O_CREAT, 0o600)
        try:
            fcntl.flock(lock, fcntl.LOCK_EX)
            state, _d = bundle_state(dest, HERE)
            if state != "ok" or a.force:
                say(f"building ({state}) -> {dest}")
                with tempfile.TemporaryDirectory(prefix="sudo-ask-build-") as td:
                    exe = Path(td) / "sudo-ask-dialog"
                    app = dest.parent / (dest.name + f".new-{os.getpid()}")
                    try:
                        compile_to(exe, files, swiftc)
                        assemble(app, exe, HERE, digest)
                        install_bundle(app, dest)
                    except (RuntimeError, OSError, subprocess.TimeoutExpired) as e:
                        shutil.rmtree(app, ignore_errors=True)
                        say(f"build failed: {e}")
                        return 1 if strict else 0
                say(f"built {dest}")
            else:
                say(f"up to date ({dest})")
        finally:
            os.close(lock)
    else:
        say(f"up to date ({dest})")

    if a.demo is not None:
        exe = dest / "Contents" / "MacOS" / "sudo-ask-dialog"
        return subprocess.run([str(exe), "--demo", a.demo], check=False).returncode
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
