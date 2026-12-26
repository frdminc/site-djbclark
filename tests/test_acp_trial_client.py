"""Tests for hardened research/acp-trial/trial_client.py."""

from __future__ import annotations

import asyncio
import importlib.util
import json
import os
import signal
import stat
import subprocess
import sys
import time
import types
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT_PATH = REPO_ROOT / "research" / "acp-trial" / "trial_client.py"


def _join(*parts: str) -> str:
    return "".join(parts)


def _install_acp_stubs() -> dict[str, types.ModuleType | None]:
    saved: dict[str, types.ModuleType | None] = {
        "acp": sys.modules.get("acp"),
        "acp.schema": sys.modules.get("acp.schema"),
    }
    acp_mod = types.ModuleType("acp")
    schema_mod = types.ModuleType("acp.schema")

    class RequestError(Exception):
        @classmethod
        def method_not_found(cls, method: str) -> RequestError:
            return cls(f"method not found: {method}")

    class Client:
        pass

    class _BaseModel:
        def __init__(self, **kw: Any) -> None:
            for k, v in kw.items():
                setattr(self, k, v)

        def model_dump(
            self,
            *,
            mode: str = "python",
            by_alias: bool = False,
            exclude_none: bool = False,
        ) -> dict[str, Any]:
            _ = (mode, by_alias)
            data = dict(self.__dict__)
            if exclude_none:
                data = {k: v for k, v in data.items() if v is not None}
            return data

    class AgentMessageChunk(_BaseModel):
        pass

    class AllowedOutcome(_BaseModel):
        pass

    class ClientCapabilities(_BaseModel):
        pass

    class DeniedOutcome(_BaseModel):
        pass

    class Implementation(_BaseModel):
        pass

    class RequestPermissionResponse(_BaseModel):
        pass

    class TextContentBlock(_BaseModel):
        pass

    def connect_to_agent(client: Any, stdin: Any, stdout: Any) -> Any:
        raise RuntimeError("stub connect_to_agent")

    for name, val in (
        ("PROTOCOL_VERSION", 1),
        ("Client", Client),
        ("RequestError", RequestError),
        ("connect_to_agent", connect_to_agent),
    ):
        setattr(acp_mod, name, val)

    for name, val in (
        ("AgentMessageChunk", AgentMessageChunk),
        ("AllowedOutcome", AllowedOutcome),
        ("ClientCapabilities", ClientCapabilities),
        ("DeniedOutcome", DeniedOutcome),
        ("Implementation", Implementation),
        ("RequestPermissionResponse", RequestPermissionResponse),
        ("TextContentBlock", TextContentBlock),
    ):
        setattr(schema_mod, name, val)

    sys.modules["acp"] = acp_mod
    sys.modules["acp.schema"] = schema_mod
    return saved


def _load_module() -> Any:
    saved: dict[str, types.ModuleType | None] | None = None
    if importlib.util.find_spec("acp") is None:
        saved = _install_acp_stubs()
    try:
        spec = importlib.util.spec_from_file_location("trial_client_under_test", SCRIPT_PATH)
        if spec is None or spec.loader is None:
            raise RuntimeError("failed to load trial_client.py spec")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod
    finally:
        if saved is not None:
            for name, prev in saved.items():
                if prev is None:
                    sys.modules.pop(name, None)
                else:
                    sys.modules[name] = prev


TC = _load_module()


class _FakeModel:
    def __init__(self, data: dict[str, Any]) -> None:
        self._data = data
        self.session_update = ""

    def model_dump(
        self,
        *,
        mode: str = "python",
        by_alias: bool = False,
        exclude_none: bool = False,
    ) -> dict[str, Any]:
        _ = (mode, by_alias)
        if exclude_none:
            return {k: v for k, v in self._data.items() if v is not None}
        return dict(self._data)


class _FakeOption(_FakeModel):
    def __init__(self, option_id: str, kind: str) -> None:
        super().__init__({"optionId": option_id, "kind": kind})
        self.option_id = option_id
        self.kind = kind


class _FakeToolCall(_FakeModel):
    def __init__(self, title: str) -> None:
        super().__init__({"title": title})
        self.title = title


class _FakeWriter:
    def __init__(self) -> None:
        self.closed = False

    def close(self) -> None:
        self.closed = True

    async def wait_closed(self) -> None:
        return None


class _FakeProc:
    def __init__(
        self,
        pid: int = 4242,
        ignore_term: bool = False,
        stderr_data: bytes = b"",
    ) -> None:
        self.pid = pid
        self.returncode: int | None = None
        self.stdin = _FakeWriter()
        self.stdout: Any = None
        self.stderr: Any = None
        self._stderr_data = stderr_data
        self._ignore_term = ignore_term
        self.terminated = False
        self.killed = False

    def bind_streams(self) -> None:
        self.stdout = asyncio.StreamReader()
        self.stdout.feed_eof()
        self.stderr = asyncio.StreamReader()
        if self._stderr_data:
            self.stderr.feed_data(self._stderr_data)
        self.stderr.feed_eof()

    def terminate(self) -> None:
        self.terminated = True
        if not self._ignore_term:
            self.returncode = -signal.SIGTERM

    def kill(self) -> None:
        self.killed = True
        self.returncode = -signal.SIGKILL

    async def wait(self) -> int:
        while self.returncode is None:
            await asyncio.sleep(0.01)
        return self.returncode


def test_parse_cli_args_valid_and_invalid(tmp_path: Path) -> None:
    label = str(tmp_path / "run1")
    work = tmp_path / "work"
    work.mkdir()

    parsed = TC.parse_cli_args([label, str(work), "fix bug", "--", "echo", "hi"])
    assert parsed == (label, str(work), "fix bug", ["echo", "hi"])

    bad_cases = [
        [label, str(work), "prompt"],
        [label, str(work), "--", "echo"],
        [label, str(work), "prompt", "extra", "--", "echo"],
        [label, str(work), "prompt", "--"],
        ["", str(work), "prompt", "--", "echo"],
        [str(tmp_path / ".." / "escape"), str(work), "prompt", "--", "echo"],
        ["-leading-dash", str(work), "prompt", "--", "echo"],
        [label + "/", str(work), "prompt", "--", "echo"],
        [label + "\x00bad", str(work), "prompt", "--", "echo"],
        [label, str(work), "", "--", "echo"],
        [label, str(work), "p\x00x", "--", "echo"],
        [label, str(tmp_path / "missing"), "prompt", "--", "echo"],
        [label, str(work), "prompt", "--", ""],
        [label, str(work), "prompt", "--", "echo", "a\x00b"],
    ]
    for argv in bad_cases:
        with pytest.raises(ValueError):
            TC.parse_cli_args(argv)

    link_dir = tmp_path / "link_work"
    link_dir.symlink_to(work)
    with pytest.raises(ValueError):
        TC.parse_cli_args([label, str(link_dir), "prompt", "--", "echo"])

    reg_file = tmp_path / "not_a_dir"
    reg_file.write_text("x", encoding="utf-8")
    with pytest.raises(ValueError):
        TC.parse_cli_args([label, str(reg_file), "prompt", "--", "echo"])


def test_open_secure_log_file_rejects_symlink_hardlink_fifo_and_sets_0600(tmp_path: Path) -> None:
    target = tmp_path / "out.jsonl"
    handle = TC.open_secure_log_file(str(target))
    try:
        handle.write('{"ok": true}\n')
    finally:
        handle.close()
    assert stat.S_IMODE(os.lstat(target).st_mode) == 0o600

    sym = tmp_path / "sym.jsonl"
    sym.symlink_to(target)
    with pytest.raises(OSError):
        TC.open_secure_log_file(str(sym))

    hard = tmp_path / "hard.jsonl"
    os.link(target, hard)
    with pytest.raises(OSError):
        TC.open_secure_log_file(str(hard))
    hard.unlink()

    if hasattr(os, "mkfifo"):
        fifo = tmp_path / "pipe.jsonl"
        os.mkfifo(fifo)
        with pytest.raises(OSError):
            TC.open_secure_log_file(str(fifo))


def test_atomic_write_text_mode_replace_guards_and_cleanup(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    dest = tmp_path / "run.stderr"
    TC.atomic_write_text(str(dest), "hello\ud800world\n")
    assert dest.read_text(encoding="utf-8") == "hello?world\n"
    assert stat.S_IMODE(os.lstat(dest).st_mode) == 0o600

    sym = tmp_path / "sym.stderr"
    sym.symlink_to(dest)
    with pytest.raises(OSError):
        TC.atomic_write_text(str(sym), "nope")

    hard = tmp_path / "hard.stderr"
    os.link(dest, hard)
    with pytest.raises(OSError):
        TC.atomic_write_text(str(hard), "nope")
    hard.unlink()

    with pytest.raises(ValueError):
        TC.atomic_write_text(str(dest), "x" * 16, max_bytes=8)

    def _boom_replace(src: str, dst: str) -> None:
        _ = (src, dst)
        raise OSError("replace failed")

    monkeypatch.setattr(os, "replace", _boom_replace)
    with pytest.raises(OSError):
        TC.atomic_write_text(str(tmp_path / "clean.stderr"), "data")
    assert list(tmp_path.glob(".clean.stderr.*.tmp")) == []


def test_json_dumps_safe_handles_nan_cycles_depth_and_surrogates() -> None:
    cyclic: dict[str, Any] = {"name": "a"}
    cyclic["self"] = cyclic
    dumped = TC.json_dumps_safe(cyclic)
    parsed = json.loads(dumped)
    assert parsed == {"name": "a", "self": "[cycle]"}

    deep: Any = "leaf"
    for _ in range(TC.MAX_JSON_DEPTH + 10):
        deep = [deep]
    assert "[max-depth-exceeded]" in TC.json_dumps_safe(deep)

    vals = {"nan": float("nan"), "inf": float("inf"), "sur": "ok\ud800end"}
    parsed_vals = json.loads(TC.json_dumps_safe(vals))
    assert parsed_vals == {"nan": None, "inf": None, "sur": "ok?end"}


def test_terminate_process_group_uses_killpg_and_verifies_pgid(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    signals_sent: list[tuple[int, int]] = []
    monkeypatch.setattr(TC, "TERMINATE_TIMEOUT_S", 0.05)
    monkeypatch.setattr(TC, "KILL_TIMEOUT_S", 0.05)
    monkeypatch.setattr(os, "getpgid", lambda pid: pid)

    def _fake_killpg(pgid: int, sig: int) -> None:
        signals_sent.append((pgid, sig))
        if sig == signal.SIGKILL:
            proc.returncode = -signal.SIGKILL

    monkeypatch.setattr(os, "killpg", _fake_killpg)
    proc = _FakeProc(pid=7777, ignore_term=True)
    asyncio.run(TC._terminate_process_group(proc))
    assert signals_sent == [(7777, signal.SIGTERM), (7777, signal.SIGKILL)]
    assert proc.stdin.closed is True

    # Mismatched PGID must fall back to proc.terminate(), never killpg.
    signals_sent.clear()
    monkeypatch.setattr(os, "getpgid", lambda pid: pid + 1)
    proc2 = _FakeProc(pid=8888, ignore_term=False)
    asyncio.run(TC._terminate_process_group(proc2))
    assert signals_sent == []
    assert proc2.terminated is True


def test_trial_client_permissions_updates_and_bounds(tmp_path: Path) -> None:
    log_path = tmp_path / "events.jsonl"
    secret = _join("Z9x", "8vQ", "7mN", "6kP", "5wR")
    with TC.open_secure_log_file(str(log_path)) as log:
        client = TC.TrialClient(log)

        async def _exercise() -> tuple[Any, Any]:
            allow_resp = await client.request_permission(
                "s1",
                _FakeToolCall(_join("Run with ", "Author", "ization: Bearer ", secret)),
                [_FakeOption("opt-deny", "reject_once"), _FakeOption("opt-allow", "allow_once")],
            )
            deny_resp = await client.request_permission(
                "s1",
                _FakeToolCall("Delete file"),
                [_FakeOption("opt-deny", "reject_once")],
            )
            text_block = TC.TextContentBlock(type="text", text="DONE")
            chunk = TC.AgentMessageChunk(session_update="agent_message_chunk", content=text_block)
            await client.session_update("s1", chunk)
            usage_update = _FakeModel(
                {
                    "sessionUpdate": "usage_update",
                    "used": 100,
                    "size": 1000,
                    "total_tokens": 166795,
                }
            )
            usage_update.session_update = "usage_update"
            await client.session_update("s1", usage_update)
            with pytest.raises(TC.RequestError):
                await client.ext_method("unknown/method", {})
            await client.ext_notification("unknown/note", {})
            return allow_resp, deny_resp

        allow_resp, deny_resp = asyncio.run(_exercise())

    assert allow_resp.outcome.outcome == "selected"
    assert allow_resp.outcome.option_id == "opt-allow"
    assert deny_resp.outcome.outcome == "cancelled"
    assert client.text == ["DONE"]
    assert client.usage["total_tokens"] == 166795
    logged = log_path.read_text(encoding="utf-8")
    assert secret not in logged
    assert "[REDACTED]" in logged

    # Rolling buffer bound protects against runaway chunks.
    with TC.open_secure_log_file(str(tmp_path / "buf.jsonl")) as log2:
        c2 = TC.TrialClient(log2)
        c2._append_text("a" * (TC.MAX_TEXT_BUFFER_CHARS + 500) + "TAIL")
        assert "".join(c2.text).endswith("TAIL")
        assert sum(len(x) for x in c2.text) <= TC.MAX_TEXT_BUFFER_CHARS


def test_run_trial_sanitizes_stderr_and_handles_spawn_and_protocol_errors(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    work = tmp_path / "work"
    work.mkdir()
    label = str(tmp_path / "trial")
    secret = _join("Q4w", "5eR", "6tY", "7uI", "8oP")

    async def _fail_spawn(*cmd: str, **kw: Any) -> Any:
        _ = (cmd, kw)
        raise OSError(_join("bad spawn ", "tok", "en=", secret))

    code, out = asyncio.run(TC._run_trial(label, str(work), "go", ["nonexistent"], spawn_fn=_fail_spawn))
    assert code == 1
    assert secret not in out["error"]
    assert "[REDACTED]" in out["error"]

    class _FakeConn:
        async def initialize(self, **kw: Any) -> Any:
            _ = kw
            return types.SimpleNamespace(agent_info=_FakeModel({"name": "fake", "version": "1"}))

        async def new_session(self, **kw: Any) -> Any:
            _ = kw
            return types.SimpleNamespace(session_id="sess-1")

        async def prompt(self, **kw: Any) -> Any:
            _ = kw
            raise RuntimeError(_join("boom https://", "alice", ":", secret, "@example.com/api"))

    async def _ok_spawn(*cmd: str, **kw: Any) -> Any:
        _ = (cmd, kw)
        stderr_payload = _join("warn \x1b[31mAuthor", "ization: ", "Bearer ", secret, "\x1b[0m\n").encode()
        p = _FakeProc(pid=9999, stderr_data=stderr_payload)
        p.bind_streams()
        return p

    monkeypatch.setattr(TC, "connect_to_agent", lambda c, i, o: _FakeConn())
    monkeypatch.setattr(os, "getpgid", lambda pid: pid + 1)
    code2, out2 = asyncio.run(
        TC._run_trial(label, str(work), "go", ["curl", "-u", _join("alice", ":", secret), "https://example.com"], spawn_fn=_ok_spawn)
    )
    assert code2 == 0
    assert secret not in json.dumps(out2)
    assert out2["cmd"] == ["curl", "-u", "[REDACTED]", "https://example.com"]
    assert TC._sanitize_cmd(["mycli", "--bearer", "Bearer", secret]) == ["mycli", "--bearer", "[REDACTED]", "[REDACTED]"]
    assert TC._sanitize_cmd(["python3", "-u", "script.py"]) == ["python3", "-u", "script.py"]
    assert TC._sanitize_cmd(["adb", "--user", "0", "shell"]) == ["adb", "--user", "0", "shell"]
    stderr_text = (tmp_path / "trial.stderr").read_text(encoding="utf-8")
    assert secret not in stderr_text
    assert "\x1b" not in stderr_text
    assert "[REDACTED]" in stderr_text
    assert stat.S_IMODE(os.lstat(tmp_path / "trial.stderr").st_mode) == 0o600


def test_run_trial_handles_subprocess_error_and_cli_exit(tmp_path: Path) -> None:
    res = subprocess.run(
        [sys.executable, str(SCRIPT_PATH), "--missing-sep"],
        capture_output=True,
        text=True,
        check=False,
        timeout=10,
    )
    # Note: when acp isn't installed in non-acp envs, import fails before main; otherwise exit 2.
    if importlib.util.find_spec("acp") is not None:
        assert res.returncode == 2
        assert "usage:" in res.stderr

    work = tmp_path / "work"
    work.mkdir()
    label = str(tmp_path / "suberr")

    async def _sub_err(*cmd: str, **kw: Any) -> Any:
        _ = (cmd, kw)
        raise subprocess.SubprocessError("spawn failure")

    code, out = asyncio.run(TC._run_trial(label, str(work), "go", ["cmd"], spawn_fn=_sub_err))
    assert code == 1
    assert "SubprocessError" in out["error"]


def test_sanitizer_leak_and_idempotency_probes() -> None:
    s1 = _join("Z9x", "8vQ", "7mN", "6kP", "5wR")
    s2 = _join("A1b", "2cD", "3eF", "4gH", "5iJ")
    hex32 = _join("dead", "beef", "0123", "4567", "89ab", "cdef", "fedc", "ba98")
    b64_80 = _join(
        "MII", "EvQIBADAN", "BgkqhkiG9w0", "BAQEFAASC", "BKcwggSjAg", "EAAoIBAQC",
        "7vX9kLmNpQ", "rStUvWxYz0", "123456789+/==",
    )

    probes = [
        ("pem_raw", _join("-----", "BEGIN ", "PRIVATE ", "KEY-----\n", s1, "\n", s2, "\n-----", "END ", "PRIVATE ", "KEY-----"), [s1, s2]),
        ("pem_openssh", _join("-----", "BEGIN OPENSSH ", "PRIVATE ", "KEY-----\n", s1, "\n-----", "END OPENSSH ", "PRIVATE ", "KEY-----"), [s1]),
        ("pem_json_esc", _join('{"k":"', "-----", "BEGIN ", "PRIVATE ", r"KEY-----\n", s1, r"\n-----", "END ", "PRIVATE ", r'KEY-----\n"}'), [s1]),
        ("pem_trunc", _join("-----", "BEGIN ", "PRIVATE ", "KEY-----\n", s1, "\nrest"), [s1, "rest"]),
        ("ppk_raw", _join("PuTTY-", "User-", "Key-", "File-3: ssh-ed25519\nEncryption: none\nPrivate-Lines: 1\n", s1, "\nPrivate-MAC: ", hex32), [s1, hex32]),
        ("ppk_v2", _join("PuTTY-", "User-", "Key-", "File-2: ssh-rsa\nEncryption: none\nPrivate-Lines: 1\n", s1, "\nPrivate-MAC: ", hex32), [s1, hex32]),
        ("ppk_json_esc", _join('{"ppk":"', "PuTTY-", "User-", "Key-", r"File-3: ssh-ed25519\nEncryption: none\nPrivate-Lines: 1\n", s1, r"\nPrivate-MAC: ", hex32, '"}'), [s1, hex32]),
        ("ppk_dbl_esc", _join(r'\"ppk\":\"', "PuTTY-", "User-", "Key-", r"File-3: ssh-ed25519\\nEncryption: none\\nPrivate-Lines: 1\\n", s1, r"\\nPrivate-MAC: ", hex32, r'\"'), [s1, hex32]),
        ("ppk_trunc", _join("PuTTY-", "User-", "Key-", "File-3: ssh-rsa\nEncryption: none\nPrivate-Lines: 1\n", s1), [s1]),
        ("der_b64_pkcs8_80", _join("err: ", b64_80, " end"), [b64_80, "7vX9kLmNpQrStUvWxYz"]),
        ("der_b64_pkcs8_80_eq", _join("key=", b64_80, " end"), [b64_80, "7vX9kLmNpQ"]),
        ("der_b64_pkcs8_100_eq", _join("key=", b64_80, "abcdefghijABCDEFGHIJ end"), ["7vX9kLmNpQ"]),
        ("key_eq_ghp", _join("key=", "g", "hp_", "1234567890abcdef", "1234567890abcdef"), ["1234567890abcdef"]),
        ("key_eq_akia", _join("key=", "A", "KIA", "IOSFODNN7EXAMPLE"), ["IOSFODNN7EXAMPLE"]),
        ("uri_raw", _join("https://", "alice", ":", s1, "@example.com/api"), [s1, "alice"]),
        ("uri_raw_p_at_ss", _join("https://", "alice", ":", "p@ss", "@example.com/api"), ["alice"]),
        ("uri_cred_at_bob", _join("https://", "alice", ":", s1, "@example.com/@bob/posts"), [s1, "alice"]),
        ("uri_bare_at_slash", _join("https://", "alice", ":", s1, "@/path"), [s1, "alice"]),
        ("uri_slash_pw", _join("https://", "alice", ":", "///", "@example.com/a"), ["alice"]),
        ("uri_slash_only", _join("https://", ":", "///", "@example.com/a"), [":///@"]),
        ("uri_slash_only_pw_bare", _join("https://", "/", s1, "@example.com/a"), [s1]),
        ("uri_at_slash_bare", _join("https://", "@/", s1, "@example.com/a"), [s1]),
        ("uri_at_slash_bare_pct1", _join("https://", "@%2F", s1, "@example.com/a"), [s1]),
        ("uri_at_slash_bare_pct2", _join("https://", "%40%2F", s1, "@example.com/a"), [s1]),
        ("uri_at_slash_bare_pct_uri", _join("https://", "%2540%252F", s1, "@example.com/a"), [s1]),
        ("uri_red_smug_at_slash", _join("https://", "[REDACTED]@/", s1, "@example.com/a"), [s1]),
        ("uri_red_smug_slash", _join("https://", "[REDACTED]/", s1, "@example.com/a"), [s1]),
        ("uri_red_smug_user_slash", _join("https://", "user:[REDACTED]/", s1, "@example.com/a"), [s1]),
        ("uri_red_smug_pct_slash", _join("https://", "[REDACTED]%2F", s1, "@example.com/a"), [s1]),
        ("uri_red_smug_pct2_slash", _join("https://", "[REDACTED]%252F", s1, "@example.com/a"), [s1]),
        ("uri_sp_at", _join("https:// ", s1, "@example.com"), [s1]),
        ("uri_user_sp_at", _join("https://", "user: ", s1, "@example.com"), [s1]),
        ("uri_spaced_red", _join("https://", "[REDACTED] ", s1, "@example.com/api"), [s1]),
        ("uri_spaced_red_slash", _join("https://", "[REDACTED] ", s1, "@/api"), [s1]),
        ("uri_1x_pct", _join("https%3A%2F%2F", "alice", "%3A", s1, "%40example.com%2Fpath"), [s1, "alice"]),
        ("uri_2x_pct", _join("https%253A%252F%252F", "alice", "%253A", s1, "%2540example.com%252Fpath"), [s1, "alice"]),
        ("uri_enc2_userinfo_pw", _join("https://", "alice%253a", s1, "%2540example.com/p"), [s1, "alice"]),
        ("uri_enc2_userinfo_pw_upper", _join("https://", "alice%253A", s1, "%2540example.com/p"), [s1, "alice"]),
        ("uri_1x_slash_pw", _join("https%3A%2F%2F", "alice", "%3A", "%2F%2F%2F", "%40example.com"), ["alice"]),
        ("uri_2x_slash_pw", _join("https%253A%252F%252F", "alice", "%253A", "%252F%252F%252F", "%2540example.com"), ["alice"]),
        ("bare_userinfo", _join("connect ", "alice", ":", s1, "@db.internal"), [s1, "alice"]),
        ("bare_userinfo_at_slash", _join("alice", ":", s1, "@/"), [s1, "alice"]),
        ("bare_token_at_slash", _join(s1, "@/"), [s1]),
        ("bare_at_slash_raw", _join("@/", s1, "@example.com/a"), [s1]),
        ("bare_at_slash_pct1", _join("%40%2F", s1, "@example.com/a"), [s1]),
        ("bare_at_slash_pct2", _join("%2540%252F", s1, "@example.com/a"), [s1]),
        ("bare_slash_only_raw", _join("///", s1, "@example.com/a"), [s1]),
        ("bare_red_at_tok", _join("[REDACTED]@", s1), [s1]),
        ("bare_red_at_tok_slash", _join("[REDACTED]@", s1, "/"), [s1]),
        ("uri_red_at_tok", _join("https://", "[REDACTED]@", s1), [s1]),
        ("bare_red_at_at", _join("[REDACTED]@", s1, "@example.com"), [s1]),
        ("bare_red_colon_at", _join("[REDACTED]:", s1, "@example.com"), [s1]),
        ("bare_red_smug_slash", _join("[REDACTED]/", s1, "@example.com/a"), [s1]),
        ("bare_red_smug_pct_slash", _join("[REDACTED]%2F", s1, "@example.com/a"), [s1]),
        ("bare_red_smug_pct2_slash", _join("[REDACTED]%252F", s1, "@example.com/a"), [s1]),
        ("bare_spaced_red", _join("[REDACTED] ", s1, "@db.internal"), [s1]),
        ("bare_slash_pw", _join("alice", ":", "///", "@db.internal"), ["alice"]),
        ("bare_1x_pct", _join("alice", "%3A", s1, "%40db.internal"), [s1, "alice"]),
        ("bare_2x_pct", _join("alice", "%253A", s1, "%2540db.internal"), [s1, "alice"]),
        ("query_tok", _join("https://example.com/a?access_", "tok", "en=", s1, "&page=2"), [s1]),
        ("query_pct1", _join("https://example.com/a%3Fapi_", "key%3D", s1, "%26page%3D2"), [s1]),
        ("query_pct2", _join("https://example.com/a%253Fapi_", "key%253D", s1, "%2526page%253D2"), [s1]),
        ("env_tok", _join("MY_API_", "TOK", "EN=", s1), [s1]),
        ("env_export", _join("export SERVICE_", "TOK=", s1), [s1]),
        ("ovh_app_key", _join("OVH_APPLI", "CATION_KEY=", s1), [s1]),
        ("ovh_app_sec", _join("OVH_APPLI", "CATION_SEC", "RET=", s1), [s1]),
        ("ovh_consumer_key", _join("OVH_CON", "SUMER_KEY=", s1), [s1]),
        ("ovh_app_key_short", _join("OVH_APP_", "KEY=", s1), [s1]),
        ("ovh_app_sec_short", _join("OVH_APP_", "SEC", "RET=", s1), [s1]),
        ("ovh_sig", _join("X-Ovh-Sig", "nature: ", s1), [s1]),
        ("ovh_app_hdr", _join("X-Ovh-Appli", "cation: ", s1), [s1]),
        ("ovh_consumer_hdr", _join("X-Ovh-Con", "sumer: ", s1), [s1]),
        ("yaml_pw", _join("pass", "word: ", s1), [s1]),
        ("yaml_space_key", _join("api ", "key: ", s1), [s1]),
        ("yaml_quoted", _join("pass", 'word: "', s1, '"'), [s1]),
        ("json_tok", _join('{"access_', 'tok', 'en": "', s1, '"}'), [s1]),
        ("json_pw", _join('{"pass', 'word": "', s1, '"}'), [s1]),
        ("json_esc_kv", _join(r'{\"api_', r'key\": \"', s1, r'\"}'), [s1]),
        ("json_esc_nested_q", _join(r'{\"pass', r'word\": \"ab\\\"cd', s1, r'\"}'), [s1]),
        ("digest_hdr", _join("Author", "ization: ", "Digest ", 'username="alice", nonce="', s1, '", response="', hex32, '"'), [s1, hex32]),
        ("digest_standalone", _join("Digest ", 'username="alice", realm="my realm", nonce="', s1, '", response="', hex32, '"'), [s1, hex32]),
        ("dbl_bracket_digest", _join("Digest ", "[[REDACTED]] ", 'username="alice", realm="my realm", response="', hex32, '"'), [hex32, "alice"]),
        ("dbl_bracket_digest_bare", _join("Digest ", "[[REDACTED]] ", s1), [s1]),
        ("dbl_bracket_digest_nonstd", _join("Author", "ization: Digest [[REDACTED]]foo=", '"', s1, '"'), [s1]),
        ("dbl_bracket_digest_sp_eq", _join("Digest [[REDACTED]] response= ", '"', s1, '"'), [s1]),
        ("dbl_bracket_digest_json_esc", _join(r'{"h": "Digest [[REDACTED]] response=\"', s1, r'\""}'), [s1]),
        ("bearer_hdr", _join("Author", "ization: ", "Bea", "rer ", s1), [s1]),
        ("basic_hdr", _join("Author", "ization: ", "Basic ", s1), [s1]),
        ("token_hdr", _join("Author", "ization: ", "Tok", "en ", s1), [s1]),
        ("auth_eq_bearer", _join("author", "ization=", "Bea", "rer ", s1), [s1]),
        ("bearer_standalone", _join("Bea", "rer ", s1), [s1]),
        ("token_standalone", _join("Tok", "en ", s1), [s1]),
        ("basic_standalone", _join("Basic ", s1), [s1]),
        ("nocolon_xapikey", _join("X-Api-", "Key ", s1), [s1]),
        ("nocolon_xauthtok", _join("X-Auth-", "Tok", "en ", s1), [s1]),
        ("nocolon_xgoog", _join("X-Goog-Api-", "Key ", s1), [s1]),
        ("colon_xapikey", _join("X-Api-", "Key: ", s1), [s1]),
        ("cli_curl_u", _join("curl", " -sS ", "-u ", "alice", ":", s1, " https://example.com"), [s1, "alice"]),
        ("cli_curl_u_quoted", _join("curl", " -u ", '"alice:', s1, '" https://example.com'), [s1, "alice"]),
        ("cli_curl_u_trail_q", _join("curl", " -u ", "alice:", s1, ' "https://example.com/p"'), [s1, "alice"]),
        ("cli_curl_u_tok", _join("curl", " -u ", s1, " https://example.com"), [s1]),
        ("cli_u_attached", _join("-u", "alice", ":", s1), [s1, "alice"]),
        ("cli_user_eq", _join("--user", "=", "alice", ":", s1), [s1, "alice"]),
        ("cli_bearer_dbl_q", _join("--bear", 'er="', "Bea", "rer ", s1, '"'), [s1]),
        ("cli_bearer_dbl_brk", _join("--bear", "er=[[REDACTED]] ", s1), [s1]),
        ("cli_bearer_dbl_sp", _join("--bear", "er ", "Bea", "rer ", s1), [s1]),
        ("cli_bearer_dbl_slash_red", _join('--header "Author', 'ization: ', 'Bea', 'rer //[REDACTED] ', s1, '"'), [s1]),
        ("cli_bearer_dbl_slash_red_red", _join('--header "Author', 'ization: ', 'Bea', 'rer //[REDACTED] [REDACTED] ', s1, '"'), [s1]),
        ("cli_bearer_tok_brk", _join("--bear", "er-", "tok", "en [[REDACTED]] ", s1), [s1]),
        ("smuggle_tok_sp", _join("tok", "en= ", "[REDACTED] ", s1), [s1]),
        ("smuggle_slash_sp", _join("// ", "[REDACTED] ", s1), [s1]),
        ("smuggle_tok_slash", _join("tok", "en=//", "[REDACTED] ", s1), [s1]),
        ("smuggle_tok_slash_dbl", _join("tok", "en=// ", "[REDACTED] ", "[REDACTED] ", s1), [s1]),
        ("eq_dbl_slash_red_sp_red", _join("tok", "en=//[REDACTED] [REDACTED]"), []),
        ("eq_dbl_open_leak", _join("tok", "en=[[", s1, "]]"), [s1]),
        ("eq_dbl_open_red", _join("tok", "en=[[REDACTED]]", s1), [s1]),
        ("trail_q_brack", _join("tok", "en=[", s1, "]"), [s1]),
        ("trail_q_brack_red", _join("tok", "en=[REDACTED]]]"), []),
        ("colon_dbl_open_leak", _join("tok", "en:[[", s1, "]]"), [s1]),
        ("colon_dbl_open_red", _join("tok", "en:[[REDACTED]]", s1), [s1]),
        ("colon_dbl_open_red_sp", _join("tok", "en:[[REDACTED] ", s1), [s1]),
        ("colon_inline_dbl_open", _join("msg tok", "en:[[", s1, "]] end"), [s1]),
        ("colon_trail_q_brack", _join("tok", "en:[", s1, "]"), [s1]),
        ("colon_trail_q_brack_red", _join("tok", "en:[REDACTED]]]"), []),
        ("smuggle_bearer_dbl", _join("Bea", "rer ", "[[REDACTED]] ", s1), [s1]),
        ("smuggle_bearer_sgl", _join("Bea", "rer ", "[REDACTED] ", s1), [s1]),
        ("discord_v10", _join("https://discord", ".com/api/v10/webhooks/", "123456789012345678", "/", s1), [s1, "123456789012345678"]),
        ("discord_v9", _join("https://canary.discord", ".com/api/v9/webhooks/", "123456789012345678", "/", s1), [s1]),
        ("discord_unver", _join("https://discord", "app.com/api/webhooks/", "123456789012345678", "/", s1), [s1]),
        ("slack_12", _join("https://hooks.slack", ".com/services/", "T123456789/", "B123456789/", "abcdEFGH1234"), ["abcdEFGH1234"]),
        ("slack_gov", _join("https://hooks.slack-gov", ".com/services/", "T123456789/", "B123456789/", "abcdEFGH1234"), ["abcdEFGH1234"]),
        ("jwt", _join("e", "yJhbGciOiJIUzI1NiJ9.", "e", "yJzdWIiOiIxMjM0NTY3ODkwIn0.", s1), [s1]),
        ("prefix_ghp", _join("g", "hp_", "1234567890abcdef", "1234567890abcdef"), ["1234567890abcdef"]),
        ("prefix_sk", _join("s", "k-proj-", "1234567890abcdef", "1234567890"), ["1234567890abcdef"]),
        ("prefix_xoxb", _join("x", "oxb-", "1234567890-", "1234567890-", "abcdef"), ["1234567890-abcdef"]),
        ("prose_tok", _join("rate limit tok", "en ", s1, " reset"), []),
        ("prose_bearer", _join("the bea", "rer ", s1, " arrived"), []),
        ("trailing_bearer", _join("Bea", "rer "), []),
        ("trailing_slash_red", _join("// ", "[REDACTED]"), []),
    ]

    for name, raw, forbidden in probes:
        out1 = TC.sanitize_text(raw)
        out2 = TC.sanitize_text(out1)
        for token in forbidden:
            assert token not in out1, f"leak in {name}: {out1!r}"
        assert out1 == out2, f"not idempotent in {name}: {out1!r} != {out2!r}"

    # Verify deferred bracket collapse handles standalone [[REDACTED]].
    assert TC.sanitize_text("[[REDACTED]]") == "[REDACTED]"


def test_truncate_helpers_never_split_redacted_marker() -> None:
    assert TC._truncate_str("abc [REDACTED] xyz", 8) == "abc "
    assert TC._truncate_str("abc [REDACTED] xyz", 13) == "abc "
    assert TC._truncate_str("abc [REDACTED] xyz", 14) == "abc [REDACTED]"
    assert TC._truncate_str("[REDACTED]", 5) == ""
    assert TC._truncate_tail_str("abc [REDACTED] xyz", 8) == " xyz"
    assert TC._truncate_tail_str("abc [REDACTED] xyz", 13) == " xyz"
    assert TC._truncate_tail_str("abc [REDACTED] xyz", 14) == "[REDACTED] xyz"
    assert TC._truncate_tail_str("[REDACTED]", 5) == ""


def test_sanitizer_ansi_c1_iso2022_bidi_and_controls() -> None:
    cases = [
        ("\x1b[31mhi\x1b[0m", "hi"),
        ("\x1b[38;2;255;0;0mhi\x1b[m", "hi"),
        ("\x1b[?25lhi\x1b[?25h", "hi"),
        ("\x1b[2Jhi\x1b[H", "hi"),
        ("\x9b31mhi\x9b0m", "hi"),
        ("\x9b?1049hhi\x9bK", "hi"),
        ("\x1b]0;title\x07hi", "hi"),
        ("\x1b]8;;https://evil.test\x1b\\hi\x1b]8;;\x1b\\", "hi"),
        ("\x9d0;title\x9chi", "hi"),
        ("\x9d8;;https://evil.test\x9chi\x9d8;;\x9c", "hi"),
        ("\x9d0;title\x07hi", "hi"),
        ("\x1bP1$r0m\x1b\\hi", "hi"),
        ("\x90qdata\x9chi", "hi"),
        ("\x1b_apc\x1b\\hi", "hi"),
        ("\x1b^pm\x1b\\hi", "hi"),
        ("\x1bXsos\x1b\\hi", "hi"),
        ("\x9epm\x9chi", "hi"),
        ("\x9fapc\x9chi", "hi"),
        ("\x98sos\x9chi", "hi"),
        ("\x1b(Bhi\x1b)0", "hi"),
        ("\x1b$Bhi\x1b$(C", "hi"),
        ("\x1bchi\x1bM", "hi"),
        ("\u202ehi\u202c\u2066\u2069\u200b\ufeff", "hi"),
        ("h\x00\x07\x08\x0b\x0c\x1f\x7f\x80\x85\x9fi", "hi"),
    ]
    assert len(cases) == 24
    for inp, expected in cases:
        assert TC.sanitize_text(inp) == expected
    assert TC.sanitize_text("line1\r\nline2\r") == "line1\nline2"


def test_sanitizer_preservation_and_linear_timing() -> None:
    preserved = [
        "The bearer of bad news said bearer authentication failed",
        "Your token expired; each token maps to one id and token count is 5",
        "https://example.com/search?q=hello&page=2&lang=en",
        "https://example.com:8080/@alice/posts",
        "https://example.com/users?email=bob@example.com",
        "mailto:alice@example.com",
        "python3 -u script.py && diff -u a.py b.py && sort -u list.txt && adb --user 0 shell",
        '{"total_tokens": 166795, "input_tokens": 6, "token_type": "Bearer"}',
        "Digest of SHA-256 matched; X-Api-Key header is missing; DONE",
        "return a + b // add two numbers",
        "https://[REDACTED]/@alice/posts",
        "https://[REDACTED]/path?email=bob@example.com",
        "https://[REDACTED]@example.com/a",
        "https://[REDACTED]@localhost:8080/a",
        _join("rate limit tok", "en [REDACTED] reset"),
        _join("the bea", "rer [REDACTED] arrived"),
    ]
    for sample in preserved:
        assert TC.sanitize_text(sample) == sample

    payloads = [
        _join("hello world tok", "en expired bea", "rer auth check ") * 1200,
        _join(r'{\"note\": \"a: b c\", ' * 2500),
        _join(r'{\"note\": \"hello world\", ' * 2000),
        "https://example.com/path/to/resource " * 1400,
        "foo=bar&page=2&lang=en&" * 2300,
        "x [REDACTED] ok " * 3200,
        _join("Bea", "rer ") * 7142,
        _join("tok", "en=") * 8500,
        _join("tok", "en:") + "[" * 50000,
        _join("tok", "en=") + "[" * 50000,
        "[" * 50000 + "@example.com",
        "[" * 50000 + "REDACTED",
        "[" * 25000 + "REDACTED" + "]" * 25000,
        "https://" + "@ " * 25000 + "example.com",
        "https://" + "%252f%2540" * 5000 + "example.com",
        "https://%253a%2540" * 2630,
        _join("tok", "en=//[REDACTED] ") * 2500,
        "\x1b]" * 25000,
        _join("PuTTY-", "User-", "Key-", "File-3: ssh-rsa\n") * 1700,
    ]
    for payload in payloads:
        t0 = time.perf_counter()
        out1 = TC.sanitize_text(payload)
        elapsed = time.perf_counter() - t0
        # Generous absolute bound avoids parallel CPU-load flakes while catching O(N^2) stalls.
        assert elapsed < 1.0, f"slow sanitize_text ({elapsed:.4f}s) for len={len(payload)}"
        assert TC.sanitize_text(out1) == out1

    # Verify linear scaling ratio (10x input must stay well below quadratic 100x blowup).
    for make_payload in (
        lambda n: _join("tok", "en:") + "[" * n,
        lambda n: _join("tok", "en=") + "[" * n,
        lambda n: "[" * n + "@example.com",
    ):
        small = make_payload(5000)
        large = make_payload(50000)
        t0 = time.perf_counter()
        TC.sanitize_text(small)
        t_small = time.perf_counter() - t0
        t0 = time.perf_counter()
        TC.sanitize_text(large)
        t_large = time.perf_counter() - t0
        assert t_large < max(0.10, t_small * 25), (
            f"superlinear scaling: 5k={t_small:.4f}s, 50k={t_large:.4f}s"
        )
