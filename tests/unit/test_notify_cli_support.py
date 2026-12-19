"""Helpers for the ``mtpanel notify`` tests: a configured environment, fake Telegram and SMTP.

The CLI tests are plain (synchronous) functions: the commands call ``asyncio.run`` themselves.
The fake servers therefore run in their own threads and speak over real loopback sockets.
"""

from __future__ import annotations

import base64
import json
import socketserver
import sqlite3
import threading
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import httpx
import pytest
from typer.testing import CliRunner, Result

from mtpanel import cli
from mtpanel.cli_cmds import notify as notify_cli

#: Obviously fake credentials; the tests plant them and then scan everything for them.
TOKEN = "987654321:AAPlantedTokenForCliTests_0123456789ab"
SMTP_PASSWORD = "planted-smtp-pw-xyzzy-4711"
DEADMAN_TOKEN = "6f1f1c2e-aaaa-bbbb-cccc-0123456789ab"
DEADMAN_URL = f"https://hc-ping.example.org/{DEADMAN_TOKEN}?create=1"
CHAT_ID = 123456789
MASTER_KEY = bytes(range(32))
OTHER_KEY = bytes(range(1, 33))
SECRETS = (TOKEN, TOKEN.split(":", 1)[1], SMTP_PASSWORD, DEADMAN_TOKEN, DEADMAN_URL)

runner = CliRunner()


def write_config(
    path: Path,
    state_dir: Path,
    *,
    chat_id: int | None = CHAT_ID,
    smtp_host: str | None = "smtp.example.org",
    smtp_port: int = 587,
    starttls: bool = True,
    smtp_user: str | None = None,
    from_addr: str | None = "panel@example.org",
    from_name: str | None = None,
    reply_to: str | None = None,
    admin_to: tuple[str, ...] = ("admin@example.org",),
    admin_user_ids: tuple[int, ...] = (),
) -> None:
    lines = [
        'env = "dev"',
        'base_url = "http://localhost"',
        "",
        "[paths]",
        f'state_dir = "{state_dir}"',
    ]
    lines += ["", "[telegram]"]
    if chat_id is not None:
        lines.append(f"admin_chat_id = {chat_id}")
    if admin_user_ids:
        lines.append(f"admin_user_ids = [{', '.join(str(i) for i in admin_user_ids)}]")
    lines += ["", "[smtp]"]
    if smtp_host is not None:
        lines.append(f'host = "{smtp_host}"')
    lines += [f"port = {smtp_port}", f"starttls = {str(starttls).lower()}"]
    if smtp_user is not None:
        lines.append(f'user = "{smtp_user}"')
    if from_addr is not None:
        lines.append(f'from_addr = "{from_addr}"')
    if from_name is not None:
        lines.append(f'from_name = "{from_name}"')
    if reply_to is not None:
        lines.append(f'reply_to = "{reply_to}"')
    quoted = ", ".join(f'"{a}"' for a in admin_to)
    lines.append(f"admin_to = [{quoted}]")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


@dataclass
class CliEnv:
    """A migrated database, a configuration file and a master key, all in one temp directory."""

    root: Path
    db_path: Path
    config_path: Path
    key_path: Path
    monkeypatch: pytest.MonkeyPatch

    def invoke(
        self, *args: str, input: str | None = None, env: dict[str, str] | None = None
    ) -> Result:
        return runner.invoke(cli.app, ["notify", *args], input=input, env=env)

    # -- reading the database the plain way ----------------------------------------------------

    def query(self, sql: str, params: tuple[Any, ...] = ()) -> list[tuple[Any, ...]]:
        con = sqlite3.connect(self.db_path)
        try:
            return con.execute(sql, params).fetchall()
        finally:
            con.close()

    def setting(self, key: str) -> tuple[bytes | None, str | None, str | None] | None:
        rows = self.query(
            "SELECT value_enc, value_json, updated_by FROM settings WHERE key = ?", (key,)
        )
        return rows[0] if rows else None

    def audit(self) -> list[tuple[Any, ...]]:
        return self.query(
            "SELECT actor, action, entity_type, entity_id, summary, diff_json FROM audit_log "
            "ORDER BY id"
        )

    def db_bytes(self) -> bytes:
        """The database file plus its WAL (a committed row may still sit in the WAL)."""
        out = self.db_path.read_bytes()
        wal = self.db_path.with_name(self.db_path.name + "-wal")
        return out + (wal.read_bytes() if wal.exists() else b"")

    def reconfigure(self, **kwargs: Any) -> None:
        write_config(self.config_path, self.root, **kwargs)


def make_cli_env(tmp_path: Path, migrated_db_path: Path, monkeypatch: pytest.MonkeyPatch) -> CliEnv:
    """The body of the ``cli_env`` fixture each test module declares (see its docstring)."""
    config = tmp_path / "mtpanel.toml"
    write_config(config, tmp_path)
    key = tmp_path / "master.key"
    key.write_bytes(MASTER_KEY)
    key.chmod(0o600)
    monkeypatch.setenv("MTPANEL_CONFIG", str(config))
    monkeypatch.setenv("MTPANEL_MASTER_KEY_FILE", str(key))
    monkeypatch.delenv("CREDENTIALS_DIRECTORY", raising=False)
    return CliEnv(tmp_path, migrated_db_path, config, key, monkeypatch)


def all_output(result: Result) -> str:
    """stdout, stderr and the interleaved terminal view of one invocation."""
    return result.stdout + result.stderr + result.output


def assert_no_secrets(*texts: str) -> None:
    joined = "\n".join(texts)
    for secret in SECRETS:
        assert secret not in joined, f"a planted secret leaked: {secret[:6]}..."


# ---------------------------------------------------------------------------------------------
# Fake Telegram (HTTP)
# ---------------------------------------------------------------------------------------------


@dataclass
class FakeTelegram:
    """Answers ``POST /bot<token>/sendMessage`` like the Bot API; scriptable; records requests."""

    status: int = 200
    body: dict[str, Any] | None = None
    hang: threading.Event | None = None
    requests: list[tuple[str, dict[str, Any]]] = field(default_factory=list)
    port: int = 0
    _server: ThreadingHTTPServer | None = None

    def start(self) -> None:
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                payload = json.loads(self.rfile.read(length) or b"{}")
                fake.requests.append((self.path, payload))
                if fake.hang is not None:
                    fake.hang.wait(timeout=30)
                body = fake.body
                if body is None:
                    body = (
                        {"ok": True, "result": {"message_id": 17}}
                        if fake.status == 200
                        else {"ok": False, "error_code": fake.status, "description": "Unauthorized"}
                    )
                data = json.dumps(body).encode()
                self.send_response(fake.status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, format: str, *args: Any) -> None:
                return None

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._server.daemon_threads = True
        self.port = self._server.server_address[1]
        threading.Thread(
            target=self._server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True
        ).start()

    def stop(self) -> None:
        if self.hang is not None:
            self.hang.set()
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()


class _LocalTransport(httpx.AsyncBaseTransport):
    """Sends every request to the local fake instead of ``api.telegram.org``."""

    def __init__(self, port: int) -> None:
        self._port = port
        self._inner = httpx.AsyncHTTPTransport()

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        url = request.url.copy_with(scheme="http", host="127.0.0.1", port=self._port)
        forwarded = httpx.Request(
            request.method, url, headers=request.headers, stream=request.stream
        )
        return await self._inner.handle_async_request(forwarded)

    async def aclose(self) -> None:
        await self._inner.aclose()


def serve_telegram(monkeypatch: pytest.MonkeyPatch) -> Iterator[FakeTelegram]:
    """Start the fake Bot API and point the CLI's Telegram client at it (a fixture body)."""
    fake = FakeTelegram()
    fake.start()
    monkeypatch.setattr(
        notify_cli, "_http_client", lambda: httpx.AsyncClient(transport=_LocalTransport(fake.port))
    )
    try:
        yield fake
    finally:
        fake.stop()


def telegram_via(
    monkeypatch: pytest.MonkeyPatch, handler: Callable[[httpx.Request], httpx.Response]
) -> None:
    """Replace the Telegram HTTP client with a mock transport (no sockets)."""
    monkeypatch.setattr(
        notify_cli,
        "_http_client",
        lambda: httpx.AsyncClient(transport=httpx.MockTransport(handler)),
    )


# ---------------------------------------------------------------------------------------------
# Fake SMTP (a minimal server in a thread)
# ---------------------------------------------------------------------------------------------


@dataclass
class FakeSmtp:
    """A small SMTP server: records commands, DATA and AUTH logins; reply codes are scriptable."""

    rcpt_reply: str = "250 OK"
    data_reply: str = "250 queued"
    offer_auth: bool = False
    hang: threading.Event | None = None
    commands: list[str] = field(default_factory=list)
    data: list[bytes] = field(default_factory=list)
    logins: list[tuple[str, str]] = field(default_factory=list)
    connections: int = 0
    port: int = 0
    _server: socketserver.ThreadingTCPServer | None = None

    def start(self) -> None:
        fake = self

        class Handler(socketserver.StreamRequestHandler):
            def reply(self, line: str) -> None:
                self.wfile.write(line.encode() + b"\r\n")
                self.wfile.flush()

            def handle(self) -> None:
                fake.connections += 1
                if fake.hang is not None:
                    fake.hang.wait(timeout=30)
                    return
                self.reply("220 fake ESMTP ready")
                while True:
                    raw = self.rfile.readline()
                    if not raw:
                        return
                    command = raw.decode(errors="replace").rstrip("\r\n")
                    fake.commands.append(command)
                    verb = command.split(" ", 1)[0].upper()
                    if verb == "EHLO":
                        if fake.offer_auth:
                            self.wfile.write(b"250-fake\r\n250 AUTH PLAIN LOGIN\r\n")
                            self.wfile.flush()
                        else:
                            self.reply("250 fake")
                    elif verb == "AUTH":
                        self.auth(command)
                    elif verb == "RCPT":
                        self.reply(fake.rcpt_reply)
                    elif verb == "DATA":
                        self.reply("354 go ahead")
                        chunks: list[bytes] = []
                        while True:
                            line = self.rfile.readline()
                            if line == b".\r\n" or not line:
                                break
                            chunks.append(line)
                        fake.data.append(b"".join(chunks))
                        self.reply(fake.data_reply)
                    elif verb == "QUIT":
                        self.reply("221 bye")
                        return
                    else:
                        self.reply("250 OK")

            def auth(self, command: str) -> None:
                parts = command.split()
                mechanism = parts[1].upper()
                if mechanism == "PLAIN":
                    blob = parts[2] if len(parts) > 2 else self.challenge("")
                    _, user, password = base64.b64decode(blob).decode().split("\x00")
                else:  # LOGIN
                    user = base64.b64decode(
                        parts[2] if len(parts) > 2 else self.challenge("Username:")
                    ).decode()
                    password = base64.b64decode(self.challenge("Password:")).decode()
                fake.logins.append((user, password))
                self.reply("235 authenticated")

            def challenge(self, text: str) -> str:
                self.reply("334 " + base64.b64encode(text.encode()).decode())
                return self.rfile.readline().decode().strip()

        class Server(socketserver.ThreadingTCPServer):
            allow_reuse_address = True
            daemon_threads = True

        self._server = Server(("127.0.0.1", 0), Handler)
        self.port = self._server.server_address[1]
        threading.Thread(
            target=self._server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True
        ).start()

    def stop(self) -> None:
        if self.hang is not None:
            self.hang.set()
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()


def serve_smtp() -> Iterator[FakeSmtp]:
    """Start the fake SMTP server (a fixture body)."""
    fake = FakeSmtp()
    fake.start()
    try:
        yield fake
    finally:
        fake.stop()
