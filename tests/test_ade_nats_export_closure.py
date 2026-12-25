"""Security and contract tests for .github/scripts/ade-nats/export-closure.py."""

from __future__ import annotations

import ast
import base64
import email.message
import gzip
import hashlib
import http.client
import importlib.util
import io
import json
import os
import ssl
import stat
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any
from unittest import mock

import pytest

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / ".github" / "scripts" / "ade-nats" / "export-closure.py"


def _join(*parts: str) -> str:
    return "".join(parts)


def _load_module():
    spec = importlib.util.spec_from_file_location("export_closure_mod", SCRIPT)
    if spec is None or spec.loader is None:
        raise RuntimeError("unable to load export-closure.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules["export_closure_mod"] = mod
    spec.loader.exec_module(mod)
    return mod


ec = _load_module()

SAMPLE_HASH_A = _join("a" * 16, "0123456789abcdef")
SAMPLE_HASH_B = _join("b" * 16, "fedcba9876543210")
SAMPLE_HASH_C = _join("c" * 16, "1122334455667788")
SYSTEM_PATH = _join("/nix/store/", SAMPLE_HASH_A, "-nixos-system-vps-hub-25.05")
BASELINE_SYS = _join("/nix/store/", SAMPLE_HASH_B, "-nixos-system-vps-hub-25.04")
DEP_PATH_C = _join("/nix/store/", SAMPLE_HASH_C, "-pkg-example-1.0")
HEAD_SHA = _join("0123456789abcdef" * 2, "01234567")


def _encode_baseline(payload: Any) -> str:
    raw = json.dumps(payload).encode("utf-8")
    return base64.b64encode(gzip.compress(raw)).decode("ascii")


class _FakeHTTPResponse:
    def __init__(self, url: str, status: int = 200, body: bytes = b"") -> None:
        self._url = url
        self.status = status
        self._buf = io.BytesIO(body)
        self.closed = False

    def geturl(self) -> str:
        return self._url

    def read(self, amt: int = -1) -> bytes:
        return self._buf.read(amt)

    def close(self) -> None:
        self.closed = True

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb) -> bool:
        self.close()
        return False


class _SequencedOpener:
    def __init__(self, outcomes: list[Any]) -> None:
        self._outcomes = list(outcomes)
        self.calls: list[tuple] = []

    def open(self, request, timeout=None):
        self.calls.append((request.full_url, request.get_method(), timeout))
        outcome = self._outcomes.pop(0)
        if isinstance(outcome, BaseException):
            raise outcome
        return outcome


class _TrackingHTTPError(urllib.error.HTTPError):
    def __init__(self, url: str, code: int, msg: str) -> None:
        hdrs = email.message.Message()
        super().__init__(url, code, msg, hdrs, io.BytesIO(b"err"))
        self.was_closed = False

    def close(self) -> None:
        self.was_closed = True
        super().close()


def _assert_equal(actual: Any, expected: Any, msg: str = "") -> None:
    if actual != expected:
        raise AssertionError(f"{msg}: {actual!r} != {expected!r}")


def test_python39_ast_compatibility():
    source = SCRIPT.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(SCRIPT), feature_version=(3, 9))
    _assert_equal(isinstance(tree, ast.Module), True, "expected AST Module")
    test_source = Path(__file__).read_text(encoding="utf-8")
    ast.parse(test_source, filename=__file__, feature_version=(3, 9))
    assert_nodes = [n for n in ast.walk(tree) if isinstance(n, ast.Assert)]
    _assert_equal(assert_nodes, [], "production assert statement is forbidden")
    file_digest_nodes = [
        n
        for n in ast.walk(tree)
        if isinstance(n, ast.Attribute) and n.attr == "file_digest"
    ]
    _assert_equal(file_digest_nodes, [], "hashlib.file_digest requires Python 3.11+")


def test_store_path_validation():
    _assert_equal(ec.store_path(SYSTEM_PATH), SYSTEM_PATH)
    _assert_equal(ec.store_path(DEP_PATH_C), DEP_PATH_C)
    plus_path = _join("/nix/store/", SAMPLE_HASH_A, "-libstdc++_14.2=1?a")
    _assert_equal(ec.store_path(plus_path), plus_path)

    bad_values = [
        None,
        123,
        "",
        "--export",
        _join("/nix/store/", "a" * 31, "-short"),
        _join("/nix/store/", "a" * 33, "-long"),
        _join("/nix/store/", "A" * 32, "-upper"),
        _join("/nix/store/", SAMPLE_HASH_A, "-foo/bar"),
        _join("/nix/store/", SAMPLE_HASH_A, "-foo bar"),
        _join("/nix/store/", SAMPLE_HASH_A, "-foo\n"),
        _join("/nix/store/", SAMPLE_HASH_A, "-foo\x00bar"),
        _join("/nix/store/", SAMPLE_HASH_A, "-foo\x1bbar"),
        _join("/nix/store/", SAMPLE_HASH_A, "-foo\x80bar"),
        _join("/nix/store/", SAMPLE_HASH_A, "-foo\ud800bar"),
        _join("/nix/store/", SAMPLE_HASH_A, "-foo..bar"),
        _join("/nix/store/", SAMPLE_HASH_A, "-.hidden"),
        _join("/nix/store/", SAMPLE_HASH_A, "--flag"),
        _join("/nix/store/", SAMPLE_HASH_A, "-foo\\bar"),
        _join("/nix/store/", SAMPLE_HASH_A, "-", "a" * 212),
        _join("/tmp/", SAMPLE_HASH_A, "-wrongroot"),
    ]
    for value in bad_values:
        with pytest.raises(ValueError):
            ec.store_path(value)


def test_dir_and_system_path_validation(tmp_path: Path):
    good_dir = tmp_path / "src"
    good_dir.mkdir()
    _assert_equal(ec._validate_dir_path(str(good_dir), "src"), good_dir.resolve())

    link_dir = tmp_path / "src-link"
    link_dir.symlink_to(good_dir)
    regular = tmp_path / "file.txt"
    regular.write_text("x", encoding="utf-8")

    for bad in [
        "",
        "-bad",
        str(tmp_path / "missing"),
        str(regular),
        str(link_dir),
        str(good_dir / ".." / "src"),
        str(good_dir) + "\x00",
        str(good_dir) + "\n",
        str(good_dir) + "\ud800",
    ]:
        with pytest.raises(ValueError):
            ec._validate_dir_path(bad, "dir")

    runner_temp = tmp_path / "runner"
    runner_temp.mkdir()
    with pytest.raises(ValueError):
        ec._resolve_system_path(runner_temp, "vps-hub")

    sys_link = runner_temp / "hub-system"
    sys_link.symlink_to(SYSTEM_PATH)
    _assert_equal(ec._resolve_system_path(runner_temp, "vps-hub"), SYSTEM_PATH)
    with pytest.raises(ValueError):
        ec._resolve_system_path(runner_temp, "other-host")

    sys_link.unlink()
    sys_link.symlink_to(_join("/nix/store/", SAMPLE_HASH_A, "-nixos-system-other-25"))
    with pytest.raises(ValueError):
        ec._resolve_system_path(runner_temp, "vps-hub")


def test_open_regular_nofollow_read(tmp_path: Path):
    target = tmp_path / "plain.txt"
    target.write_bytes(b"hello")
    fd = ec.open_regular_nofollow_read(target)
    try:
        _assert_equal(os.read(fd, 16), b"hello")
    finally:
        os.close(fd)

    sym = tmp_path / "sym.txt"
    sym.symlink_to(target)
    with pytest.raises(ValueError):
        ec.open_regular_nofollow_read(sym)

    hard = tmp_path / "hard.txt"
    os.link(target, hard)
    with pytest.raises(ValueError):
        ec.open_regular_nofollow_read(target)

    fifo = tmp_path / "pipe"
    os.mkfifo(fifo)
    with pytest.raises(ValueError):
        ec.open_regular_nofollow_read(fifo)

    sub = tmp_path / "subdir"
    sub.mkdir()
    with pytest.raises(ValueError):
        ec.open_regular_nofollow_read(sub)


def test_atomic_write_permissions_and_cleanup(tmp_path: Path):
    out = tmp_path / "hub-closure"
    dir_fd, dir_stat = ec._open_output_dir(out)
    try:
        _assert_equal(stat.S_IMODE(out.stat().st_mode), 0o700)
        ec._atomic_write_with_callback(
            out, dir_fd, dir_stat, "manifest.json", lambda h: h.write(b"{}")
        )
        dest = out / "manifest.json"
        _assert_equal(dest.read_bytes(), b"{}")
        _assert_equal(stat.S_IMODE(dest.stat().st_mode), 0o600)

        def _boom(handle) -> None:
            handle.write(b"partial")
            raise RuntimeError("boom")

        with pytest.raises(RuntimeError):
            ec._atomic_write_with_callback(out, dir_fd, dir_stat, "bad.bin", _boom)
        _assert_equal(sorted(p.name for p in out.iterdir()), ["manifest.json"])
    finally:
        os.close(dir_fd)


def test_parse_baseline_guards():
    valid = _encode_baseline(
        {"system": BASELINE_SYS, "paths": [BASELINE_SYS, DEP_PATH_C], "extra": 1}
    )
    sys_path, present = ec._parse_baseline(valid)
    _assert_equal(sys_path, BASELINE_SYS)
    _assert_equal(present, {BASELINE_SYS, DEP_PATH_C})

    with pytest.raises(ValueError):
        ec._parse_baseline("")
    with pytest.raises(ValueError):
        ec._parse_baseline(valid + "\n")
    with pytest.raises(ValueError):
        ec._parse_baseline("not-base64!")
    with pytest.raises(ValueError):
        ec._parse_baseline(base64.b64encode(b"not-gzip").decode("ascii"))

    # Trailing garbage after valid gzip stream.
    gz_raw = gzip.compress(json.dumps({"system": BASELINE_SYS, "paths": [BASELINE_SYS]}).encode())
    with pytest.raises(ValueError):
        ec._parse_baseline(base64.b64encode(gz_raw + b"extra").decode("ascii"))
    # Truncated gzip stream.
    with pytest.raises(ValueError):
        ec._parse_baseline(base64.b64encode(gz_raw[:-4]).decode("ascii"))

    # Gzip bomb guard.
    with mock.patch.object(ec, "MAX_BASELINE_JSON_BYTES", 1024):
        big = gzip.compress(b"a" * 4096)
        with pytest.raises(ValueError):
            ec._parse_baseline(base64.b64encode(big).decode("ascii"))

    # Invalid UTF-8.
    with pytest.raises(ValueError):
        ec._parse_baseline(base64.b64encode(gzip.compress(b"\xff\xfe")).decode("ascii"))

    # Lone surrogate JSON escape.
    surr = _join('{"system": "', BASELINE_SYS, '", "paths": ["', BASELINE_SYS, '"], "x": "\\ud800"}')
    with pytest.raises(ValueError):
        ec._parse_baseline(base64.b64encode(gzip.compress(surr.encode("ascii"))).decode("ascii"))

    # Deep nesting guard.
    deep = "[" * (ec.MAX_JSON_DEPTH + 2) + "]" * (ec.MAX_JSON_DEPTH + 2)
    with pytest.raises(ValueError):
        ec._parse_baseline(base64.b64encode(gzip.compress(deep.encode("ascii"))).decode("ascii"))

    # Non-standard JSON constant (NaN).
    nan_doc = _join('{"system": "', BASELINE_SYS, '", "paths": ["', BASELINE_SYS, '"], "n": NaN}')
    with pytest.raises(ValueError):
        ec._parse_baseline(base64.b64encode(gzip.compress(nan_doc.encode("ascii"))).decode("ascii"))

    # Missing running system or bad schema.
    for payload in [
        [],
        {"system": BASELINE_SYS},
        {"system": BASELINE_SYS, "paths": BASELINE_SYS},
        {"system": BASELINE_SYS, "paths": [DEP_PATH_C]},
    ]:
        with pytest.raises(ValueError):
            ec._parse_baseline(_encode_baseline(payload))


def test_cache_url_and_redirect_guards():
    valid_url = _join("https://cache.nixos.org/", SAMPLE_HASH_A, ".narinfo")
    expected_path = _join("/", SAMPLE_HASH_A, ".narinfo")
    _assert_equal(ec._validate_cache_url(valid_url, expected_path), valid_url)
    port_url = _join("https://cache.nixos.org:443/", SAMPLE_HASH_A, ".narinfo")
    _assert_equal(ec._validate_cache_url(port_url, expected_path), port_url)

    bad_urls = [
        _join("http://cache.nixos.org/", SAMPLE_HASH_A, ".narinfo"),
        _join("file:///etc/passwd"),
        _join("ftp://cache.nixos.org/", SAMPLE_HASH_A, ".narinfo"),
        _join("https://evil.example/", SAMPLE_HASH_A, ".narinfo"),
        _join("https://cache.nixos.org.evil.example/", SAMPLE_HASH_A, ".narinfo"),
        _join("https://cache.nixos.org:8443/", SAMPLE_HASH_A, ".narinfo"),
        _join("https://", "u", ":", "p", "@cache.nixos.org/", SAMPLE_HASH_A, ".narinfo"),
        _join("https://cache.nixos.org/", SAMPLE_HASH_A, ".narinfo?a=1"),
        _join("https://cache.nixos.org/", SAMPLE_HASH_A, ".narinfo#frag"),
        _join("https://cache.nixos.org\\", "@evil.example/", SAMPLE_HASH_A, ".narinfo"),
        _join("https://cache.nixos.org/", SAMPLE_HASH_B, ".narinfo"),
        _join("https://cache.nixos.org/", SAMPLE_HASH_A, ".narinfo\n"),
    ]
    for bad in bad_urls:
        with pytest.raises(ValueError):
            ec._validate_cache_url(bad, expected_path=expected_path)

    handler = ec._CacheRedirectHandler()
    req = urllib.request.Request(valid_url, headers={"X-Extra": "1"}, method="HEAD")
    redirected = handler.redirect_request(req, io.BytesIO(), 302, "Found", {}, port_url)
    _assert_equal(redirected.full_url, port_url)
    _assert_equal(redirected.get_method(), "HEAD")
    _assert_equal("X-extra" in redirected.headers, False)

    for bad in bad_urls:
        with pytest.raises(urllib.error.HTTPError):
            handler.redirect_request(req, io.BytesIO(), 302, "Found", {}, bad)
    with pytest.raises(urllib.error.HTTPError):
        handler.redirect_request(req, io.BytesIO(), 300, "Multiple", {}, valid_url)

    opener = ec._build_cache_opener()
    handler_types = {type(h).__name__ for h in opener.handlers}
    _assert_equal("HTTPSHandler" in handler_types, True)
    _assert_equal("HTTPHandler" in handler_types, False)
    _assert_equal("FileHandler" in handler_types, False)
    _assert_equal("FTPHandler" in handler_types, False)
    _assert_equal("DataHandler" in handler_types, False)
    _assert_equal("ProxyHandler" in handler_types, False)


def test_public_cache_retry_and_error_guards():
    url = _join("https://cache.nixos.org/", SAMPLE_HASH_A, ".narinfo")
    secret_val = _join("tok", "_cache_", "secret999")

    with mock.patch.object(ec.time, "sleep") as sleep_mock:
        opener = _SequencedOpener([_FakeHTTPResponse(url, status=200)])
        _assert_equal(ec.public_cache(SYSTEM_PATH, opener=opener), True)
        _assert_equal(len(opener.calls), 1)
        _assert_equal(opener.calls[0][1], "HEAD")
        _assert_equal(opener.calls[0][2], ec.CACHE_TIMEOUT_SECONDS)
        sleep_mock.assert_not_called()

        err_404 = _TrackingHTTPError(url, 404, "Not Found")
        opener = _SequencedOpener([err_404])
        _assert_equal(ec.public_cache(SYSTEM_PATH, opener=opener), False)
        _assert_equal(err_404.was_closed, True)

        err_503 = _TrackingHTTPError(url, 503, "Unavailable")
        opener = _SequencedOpener([err_503, _FakeHTTPResponse(url, status=200)])
        _assert_equal(ec.public_cache(SYSTEM_PATH, opener=opener), True)
        _assert_equal(err_503.was_closed, True)
        sleep_mock.assert_called_once_with(1.0)

        sleep_mock.reset_mock()
        err_429 = _TrackingHTTPError(url, 429, "Slow")
        opener = _SequencedOpener(
            [
                err_429,
                http.client.RemoteDisconnected("closed"),
                _FakeHTTPResponse(url, status=200),
            ]
        )
        _assert_equal(ec.public_cache(SYSTEM_PATH, opener=opener), True)
        _assert_equal([c.args[0] for c in sleep_mock.call_args_list], [1.0, 2.0])

        sleep_mock.reset_mock()
        err_403 = _TrackingHTTPError(
            url, 403, _join("Bea", "rer ", secret_val)
        )
        opener = _SequencedOpener([err_403])
        with pytest.raises(RuntimeError) as exc_info:
            ec.public_cache(SYSTEM_PATH, opener=opener)
        _assert_equal(err_403.was_closed, True)
        _assert_equal(secret_val not in str(exc_info.value), True)
        _assert_equal(exc_info.value.__cause__ is None, True)
        sleep_mock.assert_not_called()

        cert_err = ssl.SSLCertVerificationError("bad cert")
        opener = _SequencedOpener([urllib.error.URLError(cert_err)])
        with pytest.raises(RuntimeError):
            ec.public_cache(SYSTEM_PATH, opener=opener)
        sleep_mock.assert_not_called()

        oversized = _FakeHTTPResponse(url, status=200, body=b"x" * (ec.MAX_NARINFO_BODY_BYTES + 10))
        opener = _SequencedOpener([oversized])
        with pytest.raises(RuntimeError):
            ec.public_cache(SYSTEM_PATH, opener=opener)

        wrong_final = _FakeHTTPResponse("https://evil.example/x", status=200)
        opener = _SequencedOpener([wrong_final])
        with pytest.raises(RuntimeError):
            ec.public_cache(SYSTEM_PATH, opener=opener)


def test_run_bounded_command_guards():
    out = ec._run_bounded_command(
        [sys.executable, "-c", "print('ok')"],
        timeout=5,
        max_stdout=1024,
        label="py-ok",
    )
    _assert_equal(out.strip(), "ok")

    with pytest.raises(RuntimeError, match="timed out"):
        ec._run_bounded_command(
            [sys.executable, "-c", "import time; time.sleep(5)"],
            timeout=0.3,
            max_stdout=1024,
            label="py-sleep",
        )

    with pytest.raises(RuntimeError, match="exceeds size limit"):
        ec._run_bounded_command(
            [sys.executable, "-c", "print('a' * 10000)"],
            timeout=5,
            max_stdout=512,
            label="py-big",
        )

    secret_val = _join("gh", "p_", "AbCd", "EfGh", "IjKl", "MnOp", "QrSt", "UvWx")
    err_script = _join("import sys; sys.stderr.write('", "Bea", "rer ", secret_val, "\\n'); sys.exit(2)")
    with pytest.raises(RuntimeError) as exc_info:
        ec._run_bounded_command(
            [sys.executable, "-c", err_script],
            timeout=5,
            max_stdout=1024,
            label="py-err",
        )
    _assert_equal(secret_val not in str(exc_info.value), True)
    _assert_equal("[REDACTED]" in str(exc_info.value), True)


def test_terminate_child_reaps_group_and_guards_double_timeout(tmp_path: Path):
    # Verify SIGKILL wait() timeout cannot raise out of _terminate_child().
    class _StuckChild:
        pid = -1

        def __init__(self) -> None:
            self.terminated = False
            self.killed = False
            self.waits = 0

        def poll(self):
            return None

        def terminate(self) -> None:
            self.terminated = True

        def kill(self) -> None:
            self.killed = True

        def wait(self, timeout=None):
            self.waits += 1
            raise subprocess.TimeoutExpired(cmd="stuck", timeout=timeout or 0)

    stuck = _StuckChild()
    with mock.patch.object(
        ec.os, "getpgid", side_effect=OSError("no pgid")
    ), mock.patch.object(
        ec, "PROCESS_TERMINATE_TIMEOUT_SECONDS", 0.01
    ):
        ec._terminate_child(stuck)
    _assert_equal(stuck.waits, 2)

    # Verify killpg is used when the child is its own process-group leader.
    class _LeaderChild:
        pid = 424242

        def __init__(self) -> None:
            self.waits = 0

        def poll(self):
            return None

        def terminate(self) -> None:
            raise AssertionError("terminate() should not be used when killpg succeeds")

        def kill(self) -> None:
            raise AssertionError("kill() should not be used when killpg succeeds")

        def wait(self, timeout=None):
            self.waits += 1
            raise subprocess.TimeoutExpired(cmd="leader", timeout=timeout or 0)

    leader = _LeaderChild()
    signals_sent: list[tuple[int, int]] = []

    def _fake_killpg(pgid: int, sig: int) -> None:
        signals_sent.append((pgid, sig))

    with mock.patch.object(
        ec.os, "getpgid", return_value=leader.pid
    ), mock.patch.object(
        ec.os, "killpg", side_effect=_fake_killpg
    ), mock.patch.object(
        ec, "PROCESS_TERMINATE_TIMEOUT_SECONDS", 0.01
    ):
        ec._terminate_child(leader)
    _assert_equal(
        signals_sent,
        [(leader.pid, ec.signal.SIGTERM), (leader.pid, ec.signal.SIGKILL)],
    )
    _assert_equal(leader.waits, 2)

    # Verify a real timed-out parent kills its grandchild in the same session.
    pid_file = tmp_path / "grandchild.pid"
    spawn_code = (
        "import subprocess, sys, time; "
        "gc = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)']); "
        f"open({str(pid_file)!r}, 'w').write(str(gc.pid)); "
        "time.sleep(30)"
    )
    with pytest.raises(RuntimeError, match="timed out"):
        ec._run_bounded_command(
            [sys.executable, "-c", spawn_code],
            timeout=0.4,
            max_stdout=1024,
            label="py-group",
        )
    gc_pid = int(pid_file.read_text(encoding="utf-8").strip())
    deadline = time.monotonic() + 2.0
    alive = True
    while time.monotonic() < deadline:
        try:
            os.kill(gc_pid, 0)
        except ProcessLookupError:
            alive = False
            break
        time.sleep(0.05)
    _assert_equal(alive, False, "grandchild process should be reaped on timeout")


def test_json_dumps_disallows_nan():
    source = SCRIPT.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(SCRIPT), feature_version=(3, 9))
    dumps_calls = [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and isinstance(node.func.value, ast.Name)
        and node.func.value.id == "json"
        and node.func.attr == "dumps"
    ]
    _assert_equal(len(dumps_calls) >= 2, True, "expected json.dumps calls in main()")
    for call in dumps_calls:
        kw = {k.arg: k.value for k in call.keywords}
        _assert_equal("allow_nan" in kw, True, "json.dumps must pass allow_nan=False")
        _assert_equal(
            isinstance(kw["allow_nan"], ast.Constant) and kw["allow_nan"].value is False,
            True,
            "allow_nan must be False",
        )


def _install_stubs(bin_dir: Path, head_sha: str, requisites: list[str], nar_payload: bytes, log_path: Path) -> None:
    git_stub = bin_dir / "git"
    git_stub.write_text(
        "#!/usr/bin/env python3\n"
        "import sys\n"
        f"print({head_sha!r})\n",
        encoding="utf-8",
    )
    git_stub.chmod(0o755)

    nix_stub = bin_dir / "nix-store"
    req_out = "\n".join(requisites) + "\n"
    nix_stub.write_text(
        "#!/usr/bin/env python3\n"
        "import sys\n"
        f"open({str(log_path)!r}, 'a').write(' '.join(sys.argv[1:]) + '\\n')\n"
        "if sys.argv[1:3] == ['--query', '--requisites']:\n"
        f"    sys.stdout.write({req_out!r})\n"
        "elif sys.argv[1:2] == ['--export']:\n"
        f"    sys.stdout.buffer.write({nar_payload!r})\n"
        "else:\n"
        "    sys.exit(9)\n",
        encoding="utf-8",
    )
    nix_stub.chmod(0o755)


def test_main_contract_with_custom_and_empty_exports(tmp_path: Path, capsys):
    src_dir = tmp_path / "source"
    src_dir.mkdir()
    runner_temp = tmp_path / "runner"
    runner_temp.mkdir()
    (runner_temp / "hub-system").symlink_to(SYSTEM_PATH)
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    log_path = tmp_path / "calls.log"
    nar_bytes = b"nix-export-data-1234"
    _install_stubs(bin_dir, HEAD_SHA, [BASELINE_SYS, SYSTEM_PATH, DEP_PATH_C], nar_bytes, log_path)

    sub_url = _join("https://cache.nixos.org/", SAMPLE_HASH_C, ".narinfo")
    sys_url = _join("https://cache.nixos.org/", SAMPLE_HASH_A, ".narinfo")

    class _MapOpener:
        def open(self, request, timeout=None):
            if request.full_url == sub_url:
                return _FakeHTTPResponse(sub_url, status=200)
            if request.full_url == sys_url:
                raise _TrackingHTTPError(sys_url, 404, "Not Found")
            raise AssertionError(f"unexpected url: {request.full_url}")

    env = {
        "PATH": f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '')}",
        "TARGET_HOST": "vps-hub",
        "PUBLISHED_MASTER": HEAD_SHA,
        "BUILD_SOURCE": str(src_dir),
        "RUNNER_TEMP": str(runner_temp),
        "BASELINE_GZIP64": _encode_baseline(
            {"system": BASELINE_SYS, "paths": [BASELINE_SYS]}
        ),
    }
    patch_env = mock.patch.dict(os.environ, env, clear=True)
    patch_op = mock.patch.object(ec, "_build_cache_opener", return_value=_MapOpener())
    with patch_env, patch_op:
        ec.main()

    stdout_json = json.loads(capsys.readouterr().out)
    out_dir = runner_temp / "hub-closure"
    archive = out_dir / "custom.nar.gz"
    manifest = json.loads((out_dir / "manifest.json").read_text(encoding="utf-8"))
    raw_archive = archive.read_bytes()
    _assert_equal(gzip.decompress(raw_archive), nar_bytes)
    _assert_equal(stat.S_IMODE(archive.stat().st_mode), 0o600)
    _assert_equal(stat.S_IMODE((out_dir / "manifest.json").stat().st_mode), 0o600)
    _assert_equal(manifest["schema"], 1)
    _assert_equal(manifest["target_host"], "vps-hub")
    _assert_equal(manifest["source_head"], HEAD_SHA)
    _assert_equal(manifest["system"], SYSTEM_PATH)
    _assert_equal(manifest["baseline_system"], BASELINE_SYS)
    _assert_equal(manifest["substitutes"], [DEP_PATH_C])
    _assert_equal(manifest["custom"], [SYSTEM_PATH])
    _assert_equal(manifest["nar_bytes"], len(nar_bytes))
    _assert_equal(manifest["compressed_bytes"], len(raw_archive))
    _assert_equal(manifest["archive_sha256"], hashlib.sha256(raw_archive).hexdigest())
    _assert_equal(stdout_json["custom_paths"], 1)
    _assert_equal(stdout_json["substitutes"], 1)
    _assert_equal(stdout_json["closure_paths"], 3)
    _assert_equal(stdout_json["compressed_bytes"], len(raw_archive))

    # Empty custom set still invokes `nix-store --export` (no extra args).
    runner_empty = tmp_path / "runner-empty"
    runner_empty.mkdir()
    (runner_empty / "hub-system").symlink_to(SYSTEM_PATH)
    log_empty = tmp_path / "calls-empty.log"
    _install_stubs(bin_dir, HEAD_SHA, [BASELINE_SYS, SYSTEM_PATH], b"TERM", log_empty)

    class _AllCachedOpener:
        def open(self, request, timeout=None):
            return _FakeHTTPResponse(request.full_url, status=200)

    env_empty = dict(env)
    env_empty["RUNNER_TEMP"] = str(runner_empty)
    patch_empty_env = mock.patch.dict(os.environ, env_empty, clear=True)
    patch_empty_op = mock.patch.object(
        ec, "_build_cache_opener", return_value=_AllCachedOpener()
    )
    with patch_empty_env, patch_empty_op:
        ec.main()

    calls = log_empty.read_text(encoding="utf-8").splitlines()
    _assert_equal("--export" in calls, True, "empty custom set must still export terminator")
    manifest_empty = json.loads(
        (runner_empty / "hub-closure" / "manifest.json").read_text(encoding="utf-8")
    )
    _assert_equal(manifest_empty["custom"], [])
    _assert_equal(manifest_empty["nar_bytes"], 4)


def test_export_failure_cleans_temp_and_sanitizes_stderr(tmp_path: Path):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    out_dir = tmp_path / "hub-closure"
    dir_fd, dir_stat = ec._open_output_dir(out_dir)
    secret_val = _join("S3cr", "3tExp", "_88")
    nix_stub = bin_dir / "nix-store"
    stderr_msg = _join("to", "ken=", secret_val, "\\n")
    nix_stub.write_text(
        "#!/usr/bin/env python3\n"
        "import sys\n"
        f"sys.stderr.write({stderr_msg!r})\n"
        "sys.exit(2)\n",
        encoding="utf-8",
    )
    nix_stub.chmod(0o755)
    try:
        env = {"PATH": f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '')}"}
        with mock.patch.dict(os.environ, env, clear=True), pytest.raises(
            RuntimeError
        ) as exc_info:
            ec._export_custom_nar(out_dir, dir_fd, dir_stat, [SYSTEM_PATH])
        _assert_equal(secret_val not in str(exc_info.value), True)
        _assert_equal("[REDACTED]" in str(exc_info.value), True)
        _assert_equal(list(out_dir.iterdir()), [], "temp archive must be cleaned up")
    finally:
        os.close(dir_fd)


def test_main_rejects_bad_env_and_cli_sanitizes_errors(tmp_path: Path):
    base_env = {
        "PATH": os.environ.get("PATH", ""),
        "TARGET_HOST": "other-host",
        "PUBLISHED_MASTER": HEAD_SHA,
    }
    patch_base = mock.patch.dict(os.environ, base_env, clear=True)
    with patch_base, pytest.raises(ValueError, match="unsupported deployment host"):
        ec.main()

    bad_sha_env = dict(base_env)
    bad_sha_env["TARGET_HOST"] = "vps-hub"
    bad_sha_env["PUBLISHED_MASTER"] = "not-a-sha"
    patch_sha = mock.patch.dict(os.environ, bad_sha_env, clear=True)
    with patch_sha, pytest.raises(ValueError, match="published source revision"):
        ec.main()

    proc = subprocess.run(
        [sys.executable, str(SCRIPT)],
        env={"PATH": os.environ.get("PATH", ""), "TARGET_HOST": "bad-host"},
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    _assert_equal(proc.returncode, 1)
    _assert_equal("export-closure error:" in proc.stderr, True)


def test_sanitize_text_comprehensive_leaks_and_idempotency():
    sec = _join("S3cr", "3tVal", "_9xZ")
    sec2 = _join("AltT", "0k3n", "_7qW")
    pem_block = _join(
        "-----", "BEGIN ", "OPENSSH PRIVATE ", "KEY-----\n",
        "b3Bl", "bnNz", "aC1r", "ZXkt", sec, "\n",
        "-----", "END ", "OPENSSH PRIVATE ", "KEY-----",
    )
    ppk_block = _join(
        "PuTTY-User-Key-", "File-3: ssh-ed25519\n",
        "Encryption: none\n",
        "Private-Lines: 1\n",
        "AAAA", sec, "==\n",
        "Private-MAC: ", "dead", "beef", "0123", "4567", "\n",
        "after-ppk-ok",
    )
    slack_hook = _join("https://", "hooks.slack.com", "/services/", "T000/", "B000/", sec)
    discord_hook = _join("https://", "discord.com", "/api/webhooks/", "123456/", sec)
    tg_hook = _join("https://", "api.telegram.org", "/bot", "12345:", sec)
    teams_hook = _join("https://", "org.webhook.office.com", "/webhookb2/", sec)
    gchat_hook = _join("https://", "chat.googleapis.com", "/v1/spaces/", "AAA/messages?key=", sec)
    generic_hook = _join("https://", "notify.example.org", "/hooks/", sec, sec2)

    vectors = [
        # ANSI 7-bit + 8-bit C1 obfuscation + control stripping.
        (_join("\x1b[31mBea", "rer\x1b[0m ", "\x1b[1m", sec, "\x1b[0m"), [sec]),
        (_join("\x9b31mBea", "rer\x9b0m ", sec, "\x9d0;title\x9c"), [sec, "\x9b", "\x9d", "\x9c"]),
        (_join("\x1b]8;;https://", "u", ":", sec, "@h\x07click\x1b]8;;\x07"), [sec, "\x1b"]),
        (_join("line1\x00\x07\x7f\x85\ud800", "line2"), ["\x00", "\x07", "\x7f", "\x85", "\ud800"]),
        # PEM / OpenSSH / PPK.
        (pem_block, [sec, _join("b3Bl", "bnNz", "aC1r", "ZXkt")]),
        (_join("pre ", "-----", "BEGIN RSA PRIVATE ", "KEY----- ", sec, " -----", "END RSA PRIVATE ", "KEY----- post"), [sec]),
        (_join("-----", "BEGIN PRIVATE ", "KEY-----\n", sec), [sec]),
        (ppk_block, [sec, _join("dead", "beef", "0123", "4567")]),
        # Raw, 1x, 2x percent-encoded URI userinfo, bare @/, slash-only pw, spaced [REDACTED].
        (_join("https://", "alice", ":", sec, "@example.org/path"), [sec, "alice"]),
        (_join("https://", "alice", ":", sec, "@/path"), [sec, "alice"]),
        (_join("https://", sec, "@/path"), [sec]),
        (_join("https://", "alice", ":/@example.org/path"), ["alice"]),
        (_join("https://", "alice", ":123456/@example.org/path"), ["alice", "123456"]),
        (_join("https://", "alice", ":p/w@example.org/path"), ["alice"]),
        (_join("https://", "alice", "%3A", sec, "%40example.org/path"), [sec, "alice"]),
        (_join("https%3A%2F%2F", "alice", "%3A", sec, "%40%2Fpath"), [sec, "alice"]),
        (_join("https%253A%252F%252F", "alice", "%253A", sec, "%2540host/p"), [sec, "alice"]),
        (_join("https%253A%252F%252F", "alice", "%253A%252F%2540host"), ["alice"]),
        (_join("https://", " [REDACTED] ", sec, "@example.org/path"), [sec]),
        (_join("https://", "%20[REDACTED]%20", sec, "%40example.org/path"), [sec]),
        # Bare userinfo.
        (_join("alice", ":", sec, "@internal.example.org/p"), [sec, "alice"]),
        (_join("alice", ":", sec, "@/path"), [sec, "alice"]),
        (_join("alice", "%3A", sec, "%40internal.example.org"), [sec, "alice"]),
        (_join("alice", "%253A", sec, "%2540internal.example.org"), [sec, "alice"]),
        (_join("[REDACTED] ", sec, "@internal.example.org"), [sec]),
        # Query/param secrets including encoded and nested url=/redirect=/href=.
        (_join("https://example.org/a?access_", "token=", sec, "&ok=1"), [sec]),
        (_join("https://example.org/a?to", "ken=", sec, "!@#$*&ok=1"), [sec]),
        (_join("https://example.org/a%3Fac", "cess_token%3D", sec, "%26ok%3D1"), [sec]),
        (_join("https://example.org/a%253Fto", "ken%253D", sec, "%2526ok%253D1"), [sec]),
        (_join("https://example.org/a?ke", "y=", sec, "&ok=1"), [sec]),
        (_join("https://example.org/a?au", "th=", sec, "&ok=1"), [sec]),
        (_join("url=https%3A%2F%2F", "alice", "%3A", sec, "%40evil.example%2Fp"), [sec, "alice"]),
        (_join("redirect=https%253A%252F%252Fevil.example%252F%253Fto", "ken%253D", sec), [sec]),
        (_join('href="https://evil.example/?to', "ken=", sec, '"'), [sec]),
        (_join("url= [REDACTED] ", sec), [sec]),
        # RFC 7616 Digest.
        (
            _join(
                "Author", "ization: Dig", "est username=\"mufasa\", ",
                "realm=\"r\", nonce=\"", sec, "\", response=\"", sec2, "\"",
            ),
            [sec, sec2, "mufasa"],
        ),
        (
            _join("Dig", "est nonce=\"", sec, "\", opaque=\"", sec2, "\""),
            [sec, sec2],
        ),
        # Bearer / Token / Basic + no-colon API-key headers.
        (_join("Author", "ization: Bea", "rer ", sec), [sec]),
        (_join("Author", "ization: Ba", "sic ", sec), [sec]),
        (_join("Author", "ization: To", "ken ", sec), [sec]),
        (_join("Bea", "rer ", sec), [sec]),
        (_join("Ba", "sic ", "dXNl", "cjpw", "YXNz", sec), [sec]),
        (_join("To", "ken ", sec, "1234", "5678", "90"), [sec]),
        (_join("x-api-", "key: ", sec), [sec]),
        (_join("x-api-", "key ", sec), [sec]),
        (_join("X-Auth-", "Token ", sec), [sec]),
        (_join("Private-", "Token ", sec), [sec]),
        (_join('{"x-api-', 'key": "', sec, '"}'), [sec]),
        # CLI secret flags.
        (_join("cmd --", "api-", "key ", sec, " --verbose"), [sec]),
        (_join("cmd --", "pass", "word=", sec, " --host x"), [sec]),
        (_join("cmd --", "to", "ken ", sec), [sec]),
        (_join("curl -", "u alice:", sec, " https://example.org"), [sec, "alice"]),
        (_join("curl --", "user=alice:", sec), [sec, "alice"]),
        # Smuggled tails.
        (_join("to", "ken= [REDACTED] ", sec), [sec]),
        (_join("// [REDACTED] ", sec), [sec]),
        (_join("to", "ken=//[REDACTED] ", sec), [sec]),
        (_join("Bea", "rer [[REDACTED]] ", sec), [sec]),
        (_join("Bea", "rer [REDACTED] ", sec), [sec]),
        (_join("Bea", "rer [REDACTED] ", sec, " ", sec2), [sec, sec2]),
        (_join("Ba", "sic [[REDACTED]] ", sec), [sec]),
        (_join("To", "ken [REDACTED] ", sec), [sec]),
        # Webhooks.
        (slack_hook, [sec]),
        (discord_hook, [sec]),
        (tg_hook, [sec]),
        (teams_hook, [sec]),
        (gchat_hook, [sec]),
        (generic_hook, [sec, sec2]),
        # Token prefixes (assembled from short fragments for secret scanners).
        (_join("gh", "p_", "AbCd", "EfGh", "IjKl", "MnOp", "QrSt", "UvWx"), [_join("AbCd", "EfGh", "IjKl", "MnOp")]),
        (_join("github_", "pat_", "1234", "5678", "90Ab", "CdEf", "GhIj"), [_join("1234", "5678", "90Ab", "CdEf")]),
        (_join("gl", "pat-", "AbCd", "EfGh", "IjKl", "MnOp", "QrSt"), [_join("AbCd", "EfGh", "IjKl", "MnOp")]),
        (_join("xo", "xb-", "12345", "-", "67890", "-", "abcd", "ef"), [_join("67890", "-", "abcd", "ef")]),
        (_join("sk", "-ant-", "AbCd", "EfGh", "IjKl", "MnOp", "QrSt", "Uv"), [_join("AbCd", "EfGh", "IjKl", "MnOp")]),
        (_join("sk", "_live_", "AbCd", "EfGh", "IjKl", "MnOp", "QrSt", "Uv"), [_join("AbCd", "EfGh", "IjKl", "MnOp")]),
        (_join("AI", "za", "SyAb", "CdEf", "GhIj", "KlMn", "OpQr", "StUv", "Wx"), [_join("SyAb", "CdEf", "GhIj")]),
        (_join("ya", "29.", "AbCd", "EfGh", "IjKl", "MnOp", "QrSt", "UvWx", "Yz"), [_join("AbCd", "EfGh", "IjKl")]),
        (_join("AK", "IA", "IOSF", "ODNN", "7EXA", "MPLE"), [_join("IOSF", "ODNN", "7EXA", "MPLE")]),
        (_join("h", "f_", "AbCd", "EfGh", "IjKl", "MnOp", "QrSt"), [_join("AbCd", "EfGh", "IjKl")]),
        (_join("py", "pi-", "AbCd", "EfGh", "IjKl", "MnOp", "QrSt"), [_join("AbCd", "EfGh", "IjKl")]),
        (_join("np", "m_", "AbCd", "EfGh", "IjKl", "MnOp", "QrSt"), [_join("AbCd", "EfGh", "IjKl")]),
        (_join("S", "G.", "AbCd", "EfGh", "IjKl", "MnOp.", "QrSt", "UvWx", "Yz12", "3456"), [_join("QrSt", "UvWx", "Yz12", "3456")]),
        (_join("dop_", "v1_", "0123", "4567", "89ab", "cdef" * 1, "0123", "4567", "89ab", "cdef"), [_join("0123", "4567", "89ab", "cdef")]),
        (_join("tskey-", "auth-", "AbCd", "EfGh", "IjKl", "MnOp", "Qr"), [_join("AbCd", "EfGh", "IjKl")]),
        (_join("AGE-", "SEC", "RET-", "KEY", "-1", "ABCD", "EFGH", "JKLM", "NPQR", "STUV", "WXYZ", "2345"), [_join("ABCD", "EFGH", "JKLM", "NPQR")]),
        (_join("eyJ", "hbGc", "iOiJ", "IUzI", "1NiJ", "9.", "eyJ", "zdWI", "iOiI", "xMjM", "0NTY", "3ODk", "wIn0.", "sign", "atur", "ePar", "t123", "45"), [_join("sign", "atur", "ePar", "t123", "45")]),
        # Wave 2 core leaks: JSON/YAML KV + DER private-key base64 prefixes.
        (_join('{"to', 'ken": "', sec, '"}'), [sec]),
        (_join('{"to', 'ken": "', sec, '", "ok": "1"}'), [sec]),
        (_join('{"pass', 'word": "', sec, '"}'), [sec]),
        (_join('{"to', 'ken": "ab\\"', sec, '", "ok": "1"}'), [sec]),
        (_join("pass", "word: ", sec), [sec]),
        (_join("pass", "word: ", sec, "\nhost: ok"), [sec]),
        (_join("pass", "word: [REDACTED] ", sec), [sec]),
        (_join("pass", "word: [[REDACTED]] ", sec), [sec]),
        (_join("ke", "y=", "MII", "Evg", "IBADANBgkqhkiG9w0BAQEFAASCBK", sec, "A" * 34), [sec]),
        (_join("ke", "y=", "MC4C", "AQAw", "BQYDK2VwBCIEI", sec, "A" * 24), [sec]),
        (_join("ke", "y=", "MIGH", "AgEA", "MBMGByqGSM49AgEGCCqGSM49AwEH", sec, "A" * 16), [sec]),
        (_join("ke", "y=", "MHcC", "AQEEI", sec, "A" * 32), [sec]),
        # Wave 2 extra leaks: smuggling, slash-only, @/ bare/pct/raw, nocolon apikey, escaped JSON KV.
        (_join("ht", "tps://[REDACTED]@/", sec, "@example.com/a"), [sec]),
        (_join("ht", "tps://[REDACTED]/", sec, "@example.com/a"), [sec]),
        (_join("ht", "tps://[REDACTED]%2F", sec, "@example.com/a"), [sec]),
        (_join("ht", "tps://[REDACTED]%252F", sec, "%40example.com/a"), [sec]),
        (_join("ht", "tps://[REDACTED]/@/", sec, "@example.com/a"), [sec]),
        (_join("ht", "tps://user:[REDACTED]/", sec, "@example.com/a"), [sec]),
        (_join("ht", "tps://user:[REDACTED]@/", sec, "@example.com/a"), [sec]),
        (_join("ht", "tps:// [REDACTED] /", sec, "@example.com/a"), [sec]),
        (_join("//=[REDACTED] ", sec), [sec]),
        (_join("// = [REDACTED] ", sec), [sec]),
        (_join("//=[REDACTED]] ", sec), [sec]),
        (_join("//to", "ken=[REDACTED] ", sec), [sec]),
        (_join("// [REDACTED]=", sec), [sec]),
        (_join("url=// [REDACTED] ", sec), [sec]),
        (_join("to", "ken=//=[REDACTED] ", sec), [sec]),
        (_join("ht", "tps:///", sec, "@example.com/a"), [sec]),
        (_join("ht", "tps://@/", sec, "@example.com/a"), [sec]),
        (_join("ht", "tps://%40%2F", sec, "%40example.com/a"), [sec]),
        (_join("ht", "tps%3A%2F%2F%40%2F", sec, "%40example.com/a"), [sec]),
        (_join("@/", sec, "@example.com/a"), [sec]),
        (_join("user@/", sec, "@example.com/a"), [sec]),
        (_join("[REDACTED]@/", sec, "@example.com/a"), [sec]),
        (_join("%40%2F", sec, "%40example.com/a"), [sec]),
        (_join("%2540%252F", sec, "%2540example.com/a"), [sec]),
        (_join("Api", "Key ", sec), [sec]),
        (_join("X-Api", "Key ", sec), [sec]),
        (_join("api_", "key ", sec), [sec]),
        (_join("X-Api-", "Token ", sec), [sec]),
        (_join('{\\"to', 'ken\\": \\"', sec, '\\"}'), [sec]),
        (_join('{\\"pass', 'word\\": \\"', sec, '\\", \\"ok\\": \\"1\\"}'), [sec]),
        (_join('{\\\\"to', 'ken\\\\": \\\\"', sec, '\\\\"}'), [sec]),
        # ISO-2022 charset escapes and Unicode bidi / invisible format controls.
        (_join("\x1b(B", "Bea", "rer ", sec), [sec, "(B", "\x1b"]),
        (_join("\x1b)0", "Bea", "rer ", sec), [sec, ")0", "\x1b"]),
        (_join("\x1b#8", "ok\x1b%G", "end"), ["\x1b", "#8", "%G"]),
        (_join("\x1bc", "hi"), ["\x1b", "\x1bc"]),
        (_join("Author", "ization: Dig", "est [[REDACTED]] ", 'response="', sec, '"'), [sec]),
        (_join("Dig", "est [REDACTED] ", 'response="', sec, '"'), [sec]),
        (_join("Dig", 'est response="', sec, '"'), [sec]),
        (_join("ok\u202e", "tx\u202d", "\u2066\u2069\u200e\u200f\u061c\u200b\ufeff"), ["\u202e", "\u202d", "\u2066", "\u2069", "\u200e", "\u200f", "\u061c", "\u200b", "\ufeff"]),
        # Short lowercase bearer token still redacts (stopword guard is narrow).
        (_join("Bea", "rer ", "sec", "ret"), [_join("sec", "ret")]),
        (_join("Bea", "rer ", "of_", "1234"), [_join("of_", "1234")]),
        (_join("Author", "ization: Bea", "rer of"), ["Bea" + "rer of"]),
        # Double-encoded userinfo (lower and upper hex).
        (_join("ht", "tps%253a%252f%252f", "user%253a", sec, "%2540example.com%252fa"), [sec, "user"]),
        (_join("ht", "tps%253A%252F%252F", "user%253A", sec, "%2540example.com%252Fa"), [sec, "user"]),
    ]

    for raw, forbidden in vectors:
        cleaned = ec.sanitize_text(raw, max_len=None)
        for item in forbidden:
            _assert_equal(item not in cleaned, True, f"leaked {item!r} in {cleaned!r} from {raw!r}")
        again = ec.sanitize_text(cleaned, max_len=None)
        _assert_equal(again, cleaned, f"non-idempotent output for {raw!r}")

    # Verify JSON/YAML KV keeps sibling fields and empty values.
    json_keep = ec.sanitize_text(_join('{"to', 'ken": "', sec, '", "ok": "1"}'), max_len=None)
    _assert_equal('"ok": "1"' in json_keep, True, "expected sibling JSON field preserved")
    _assert_equal(sec not in json_keep, True)
    json_esc_keep = ec.sanitize_text(
        _join('{\\"to', 'ken\\": \\"', sec, '\\", \\"ok\\": \\"1\\"}'), max_len=None
    )
    _assert_equal('\\"ok\\": \\"1\\"' in json_esc_keep, True, "expected sibling escaped JSON field")
    _assert_equal(sec not in json_esc_keep, True)
    yaml_keep = ec.sanitize_text(_join("pass", "word: ", sec, " status=401"), max_len=None)
    _assert_equal("status=401" in yaml_keep, True, "expected trailing k=v preserved")
    _assert_equal(sec not in yaml_keep, True)

    # Verify benign preservation of URLs, flags, prose, and Nix artifacts.
    benign_samples = [
        _join("https://cache.nixos.org/", SAMPLE_HASH_A, ".narinfo"),
        _join("HTTP 503 from cache.nixos.org for ", SYSTEM_PATH),
        _join("source_head=", HEAD_SHA),
        _join("sha256=", "0123456789abcdef" * 4),
        "error: timeout after 20s",
        "Basic auth failed",
        "Token expired",
        "Digest authentication failed",
        "the bearer of good news arrived",
        "rate limit token bucket exhausted",
        "SSH-2.0-OpenSSH_9.6p1 Debian-3+deb12u1",
        "python3 -u script.py",
        "mailto:alice@example.org",
        "alice@example.org",
        "git@github.com:org/repo.git",
        "https://localhost:8080/@alice",
        _join("ht", "tps://example.com/@alice"),
        _join("fi", "le:///srv/data/@alice"),
        _join('{"to', 'ken": ""}'),
        _join("pass", "word:\n  nested: ok"),
        _join("url=https://cache.nixos.org/", SAMPLE_HASH_A, ".narinfo"),
        _join("url=https%3A%2F%2Fcache.nixos.org%2F", SAMPLE_HASH_A, ".narinfo"),
    ]
    for benign in benign_samples:
        _assert_equal(ec.sanitize_text(benign, max_len=None), benign, f"corrupted benign {benign!r}")

    # Verify flag & next k=v preservation.
    cli_keep = ec.sanitize_text(_join("cmd --to", "ken ", sec, " --verbose"), max_len=None)
    _assert_equal("--verbose" in cli_keep, True, "expected trailing flag preserved")
    _assert_equal(sec not in cli_keep, True)
    kv_keep = ec.sanitize_text(_join("to", "ken=", sec, " status=401"), max_len=None)
    _assert_equal("status=401" in kv_keep, True, "expected trailing k=v preserved")
    _assert_equal(sec not in kv_keep, True)
    _assert_equal("after-ppk-ok" in ec.sanitize_text(ppk_block, max_len=None), True)


def test_sanitize_text_linear_timing_probes():
    probes = [
        "a" * 100_000,
        "\x1b[31;" * 16_000,
        "\x1b " * 40_000,
        "\x9d0;" * 20_000,
        _join("Bea", "rer [REDACTED] ") * 5_000,
        _join("to", "ken=", "a" * 90_000),
        _join("to", "ken=", "[[" * 25_000),
        _join("to", "ken:", "[[" * 25_000),
        _join("to", "ken:", "a" * 90_000),
        _join('{\\"to', 'ken\\": \\"', '\\"' * 20_000),
        _join('{\\"to', 'ken\\": \\"', '\\\\\\"' * 10_000),
        _join("https://", "a" * 90_000),
        _join("https://", "a@" * 20_000),
        _join("https:///", "a") * 10_000,
        _join("Dig", "est ") + "foo=bar," * 10_000,
        _join("-----", "BEGIN PRIVATE ", "KEY-----\n") * 2_000,
        _join("url=", "a%" * 40_000),
    ]
    for probe in probes:
        start = time.monotonic()
        cleaned = ec.sanitize_text(probe, max_len=None)
        elapsed = time.monotonic() - start
        _assert_equal(elapsed < 0.06, True, f"sanitizer too slow ({elapsed:.4f}s)")
        _assert_equal(ec.sanitize_text(cleaned, max_len=None), cleaned)
