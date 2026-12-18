"""Tests for bin/hermes-ping Telegram Bot API fallback on non-Hermes hosts (mac)."""

from __future__ import annotations

import http.server
import json
import os
import stat
import subprocess
import threading
from pathlib import Path
from typing import ClassVar

REPO_ROOT = Path(__file__).resolve().parent.parent
HERMES_PING = REPO_ROOT / "bin" / "hermes-ping"


class _CaptureHandler(http.server.BaseHTTPRequestHandler):
    requests: ClassVar[list[tuple[str, dict]]] = []
    status_code: ClassVar[int] = 200
    response_body: ClassVar[dict] = {"ok": True}

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length).decode("utf-8")
        self.__class__.requests.append((self.path, json.loads(raw)))
        self.send_response(self.__class__.status_code)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(json.dumps(self.__class__.response_body).encode("utf-8"))

    def log_message(self, format: str, *args: object) -> None:
        return


def _start_server(status_code: int = 200, response_body: dict | None = None):
    class Handler(_CaptureHandler):
        requests: ClassVar[list[tuple[str, dict]]] = []
        status_code: ClassVar[int] = 200
        response_body: ClassVar[dict] = {"ok": True}

    Handler.status_code = status_code
    Handler.response_body = response_body or {"ok": True}
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, port, Handler.requests


def test_hermes_ping_falls_back_to_telegram_api_when_hermes_missing(tmp_path: Path) -> None:
    srv, port, received = _start_server(200, {"ok": True})
    try:
        env = os.environ.copy()
        env["HERMES_BIN"] = str(tmp_path / "nonexistent-hermes")
        env["HERMES_PING_TARGET"] = "telegram:838808636:44130"
        env["HERMES_PING_TG_API_BASE"] = f"http://127.0.0.1:{port}"
        env["TELEGRAM_BOT_TOKEN"] = "123456:TEST_SECRET_TOKEN"
        res = subprocess.run(
            [str(HERMES_PING), "ops: test fallback"],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert res.returncode == 0, res.stderr
        assert "sent" in res.stdout
        assert len(received) == 1
        path, payload = received[0]
        assert path == "/bot123456:TEST_SECRET_TOKEN/sendMessage"
        assert payload["chat_id"] == 838808636
        assert payload["message_thread_id"] == 44130
        assert "ops: test fallback" in payload["text"]
    finally:
        srv.shutdown()
        srv.server_close()


def test_hermes_ping_telegram_api_error_does_not_leak_token(tmp_path: Path) -> None:
    srv, port, _ = _start_server(401, {"ok": False})
    try:
        env = os.environ.copy()
        env["HERMES_BIN"] = str(tmp_path / "nonexistent-hermes")
        env["HERMES_PING_TARGET"] = "telegram:838808636:44130"
        env["HERMES_PING_TG_API_BASE"] = f"http://127.0.0.1:{port}"
        env["TELEGRAM_BOT_TOKEN"] = "999999:SUPER_SECRET_DO_NOT_LEAK"
        res = subprocess.run(
            [str(HERMES_PING), "ops: test error"],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert res.returncode != 0
        assert "SUPER_SECRET_DO_NOT_LEAK" not in res.stderr
        assert "SUPER_SECRET_DO_NOT_LEAK" not in res.stdout
        assert "HTTP 401" in res.stderr
    finally:
        srv.shutdown()
        srv.server_close()


def test_hermes_ping_uses_hermes_cli_when_present(tmp_path: Path) -> None:
    log_file = tmp_path / "hermes.log"
    fake_hermes = tmp_path / "hermes"
    fake_hermes.write_text(f'#!/usr/bin/env bash\necho "$*" > "{log_file}"\n', encoding="utf-8")
    fake_hermes.chmod(fake_hermes.stat().st_mode | stat.S_IXUSR)

    env = os.environ.copy()
    env["HERMES_BIN"] = str(fake_hermes)
    env["HERMES_PING_TARGET"] = "telegram:838808636:44130"
    env["TELEGRAM_BOT_TOKEN"] = "already-set"
    res = subprocess.run(
        [str(HERMES_PING), "ops: local cli test"],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert res.returncode == 0, res.stderr
    logged = log_file.read_text(encoding="utf-8")
    assert "send -t telegram:838808636:44130 ops: local cli test" in logged
