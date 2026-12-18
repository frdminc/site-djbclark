"""Unit tests for Linux clipboard forwarding in tools/book-to-kb/bin/clip."""
from __future__ import annotations

import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest

REPO = Path(__file__).resolve().parents[1]
CLIP = REPO / "tools" / "book-to-kb" / "bin" / "clip"


def _write_fake_sender(path: Path, body: str) -> Path:
    path.write_text(f"#!/usr/bin/env python3\n{body}\n", encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR)
    return path


@unittest.skipIf(sys.platform == "darwin", "non-macOS relay tests run on Linux")
class ClipLinuxRelayTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def _run_clip(self, args: list[str], *, stdin_bytes: bytes = b"", sender_bin: str | None = None) -> subprocess.CompletedProcess:
        env = dict(os.environ)
        if sender_bin is not None:
            env["ADE_CLIP_SEND_BIN"] = sender_bin
        else:
            env.pop("ADE_CLIP_SEND_BIN", None)
        return subprocess.run(
            [str(CLIP), *args],
            input=stdin_bytes,
            capture_output=True,
            env=env,
            timeout=15,
            check=False,
        )

    def test_sender_absent_and_unexecutable_env_exit_3_with_accurate_message(self) -> None:
        # Empty ADE_CLIP_SEND_BIN -> explicit message, not "not on PATH".
        res_empty = self._run_clip([], stdin_bytes=b"hello", sender_bin="")
        self.assertEqual(res_empty.returncode, 3)
        stderr_empty = res_empty.stderr.decode("utf-8")
        self.assertIn("clip: no pbcopy here; Mac clipboard route unavailable", stderr_empty)
        self.assertIn("ADE_CLIP_SEND_BIN is empty", stderr_empty)
        self.assertNotIn("not on PATH", stderr_empty)

        # Non-executable ADE_CLIP_SEND_BIN -> explicit message, not "not on PATH".
        nonexec = self.root / "not-executable"
        nonexec.write_text("#!/bin/sh\n", encoding="utf-8")
        nonexec.chmod(0o600)
        res_nonexec = self._run_clip([], stdin_bytes=b"hello", sender_bin=str(nonexec))
        self.assertEqual(res_nonexec.returncode, 3)
        stderr_nonexec = res_nonexec.stderr.decode("utf-8")
        self.assertIn("ADE_CLIP_SEND_BIN is not executable", stderr_nonexec)
        self.assertNotIn("not on PATH", stderr_nonexec)

        # Unset ADE_CLIP_SEND_BIN and absent from PATH -> "ade-clip-send not on PATH".
        import shutil
        bash_dir = str(Path(shutil.which("bash") or "/bin/bash").parent)
        uname_dir = str(Path(shutil.which("uname") or "/usr/bin/uname").parent)
        env = dict(os.environ)
        env.pop("ADE_CLIP_SEND_BIN", None)
        env["PATH"] = f"{bash_dir}:{uname_dir}:/usr/bin:/bin"
        res_path = subprocess.run([str(CLIP)], input=b"hello", capture_output=True, env=env, timeout=15, check=False)
        self.assertEqual(res_path.returncode, 3, res_path.stderr.decode("utf-8", "replace"))
        self.assertIn("ade-clip-send not on PATH", res_path.stderr.decode("utf-8"))

    def test_unwrap_uses_no_mktemp_file(self) -> None:
        script_text = CLIP.read_text(encoding="utf-8")
        self.assertNotIn("mktemp", script_text)

    def test_sender_exit_3_wraps_reason_cleanly(self) -> None:
        fake = _write_fake_sender(
            self.root / "fake-send-noroute",
            "import sys\nsys.stderr.write('ade-clip-send: no route: coord.sock absent\\n')\nsys.exit(3)",
        )
        res = self._run_clip([], stdin_bytes=b"hello", sender_bin=str(fake))
        self.assertEqual(res.returncode, 3)
        stderr = res.stderr.decode("utf-8").strip()
        self.assertEqual(
            stderr,
            "clip: no pbcopy here; Mac clipboard route unavailable (ADE NATS clip relay not live: coord.sock absent)",
        )

    def test_sender_exit_0_forwards_raw_utf8_and_reports_result(self) -> None:
        out_file = self.root / "received.bin"
        args_file = self.root / "args.txt"
        fake = _write_fake_sender(
            self.root / "fake-send-ok",
            f"""import sys
from pathlib import Path
data = sys.stdin.buffer.read()
Path({str(out_file)!r}).write_bytes(data)
Path({str(args_file)!r}).write_text(" ".join(sys.argv[1:]), encoding="utf-8")
if "--quiet" not in sys.argv[1:]:
    sys.stderr.write(f"ade-clip-send: delivered {{len(data)}} bytes\\n")
sys.exit(0)
""",
        )
        payload = "em-dash \u2014 line 1\nline 2\n".encode("utf-8")
        res = self._run_clip([], stdin_bytes=payload, sender_bin=str(fake))
        self.assertEqual(res.returncode, 0, res.stderr.decode("utf-8", "replace"))
        self.assertEqual(out_file.read_bytes(), payload)
        self.assertIn("delivered", res.stderr.decode("utf-8"))

        # --quiet suppresses stderr and passes --quiet to sender.
        res_q = self._run_clip(["--quiet"], stdin_bytes=payload, sender_bin=str(fake))
        self.assertEqual(res_q.returncode, 0)
        self.assertEqual(res_q.stderr, b"")
        self.assertIn("--quiet", args_file.read_text(encoding="utf-8"))

    def test_file_input_and_unwrap_flag(self) -> None:
        src = self.root / "input.txt"
        src.write_text("first line\nwrapped line\n\nsecond para\nnext line\n", encoding="utf-8")
        out_file = self.root / "unwrapped.bin"
        fake = _write_fake_sender(
            self.root / "fake-send-unwrap",
            f"""import sys
from pathlib import Path
Path({str(out_file)!r}).write_bytes(sys.stdin.buffer.read())
sys.exit(0)
""",
        )
        res = self._run_clip(["--unwrap", str(src)], sender_bin=str(fake))
        self.assertEqual(res.returncode, 0, res.stderr.decode("utf-8", "replace"))
        self.assertEqual(out_file.read_text(encoding="utf-8"), "first line wrapped line\n\nsecond para next line")

    def test_nul_bytes_pass_through_to_sender_without_silent_stripping(self) -> None:
        out_file = self.root / "nul.bin"
        fake = _write_fake_sender(
            self.root / "fake-send-nul",
            f"""import sys
from pathlib import Path
data = sys.stdin.buffer.read()
Path({str(out_file)!r}).write_bytes(data)
if b"\\x00" in data:
    sys.stderr.write("ade-clip-send: clipboard payload contains NUL byte\\n")
    sys.exit(1)
sys.exit(0)
""",
        )
        res = self._run_clip([], stdin_bytes=b"abc\x00def", sender_bin=str(fake))
        self.assertEqual(res.returncode, 1)
        self.assertEqual(out_file.read_bytes(), b"abc\x00def")
        self.assertIn("NUL byte", res.stderr.decode("utf-8"))

    def test_help_and_unknown_option(self) -> None:
        h = self._run_clip(["--help"], sender_bin="")
        self.assertEqual(h.returncode, 0)
        self.assertIn("clip", h.stdout.decode("utf-8"))
        bad = self._run_clip(["--bogus"], sender_bin="")
        self.assertEqual(bad.returncode, 2)


if __name__ == "__main__":
    unittest.main()
