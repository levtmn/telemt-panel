"""A real local HTTP server standing in for telemt's management API (disable endpoint only)."""

# ruff: noqa: PT018, PT011, PT017, S104, S603, S607, E501, SIM102, RUF005, C420, RUF100

from __future__ import annotations

import json
import re
import threading
import time
from collections.abc import Callable
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from tests.integration.node_helper.support import NodeRig

DISABLE_RE = re.compile(r"/v1/users/([^/]+)/disable")


class FakeTelemtApi:
    """Records every request; answers per user; can persist ``user_enabled`` like telemt does."""

    def __init__(self, access_path: Path | None = None, required_header: str | None = None) -> None:
        self.requests: list[dict[str, Any]] = []
        self.status_for: dict[str, int] = {}
        self.delay_for: dict[str, float] = {}
        self.default_delay = 0.0
        self.required_header = required_header
        self.access_path = access_path
        self.on_disable: Callable[[str], None] | None = None
        self._lock = threading.Lock()
        api = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:
                pass

            def _answer(
                self, status: int, body: dict[str, Any], extra: dict[str, str] | None = None
            ) -> None:
                raw = json.dumps(body).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                for key, value in (extra or {}).items():
                    self.send_header(key, value)
                self.end_headers()
                self.wfile.write(raw)

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length) if length else b""
                match = DISABLE_RE.fullmatch(self.path)
                name = match.group(1) if match else ""
                with api._lock:
                    api.requests.append(
                        {
                            "method": "POST",
                            "path": self.path,
                            "name": name,
                            "auth": self.headers.get("Authorization"),
                            "length": length,
                            "body": body,
                            "headers": dict(self.headers),
                            "at": time.monotonic(),
                        }
                    )
                delay = api.delay_for.get(name, api.default_delay)
                if delay:
                    time.sleep(delay)
                if match is None:
                    self._answer(404, {"ok": False, "error": {"code": "not_found"}})
                    return
                if (
                    api.required_header is not None
                    and self.headers.get("Authorization") != api.required_header
                ):
                    self._answer(401, {"ok": False, "error": {"code": "unauthorized"}})
                    return
                status = api.status_for.get(name, 200)
                if status in (301, 302, 307, 308):
                    self._answer(status, {}, {"Location": f"http://127.0.0.1:1/elsewhere/{name}"})
                    return
                if api.on_disable is not None:
                    api.on_disable(name)
                if 200 <= status < 300:
                    api.persist_disable(name)
                    self._answer(status, {"ok": True, "data": {"username": name, "enabled": False}})
                else:
                    self._answer(status, {"ok": False, "error": {"code": "internal_error"}})

            def do_GET(self) -> None:
                with api._lock:
                    api.requests.append({"method": "GET", "path": self.path, "name": ""})
                self._answer(405, {"ok": False})

        class QuietServer(ThreadingHTTPServer):
            def handle_error(self, request: Any, client_address: Any) -> None:
                pass  # clients that give up (timeouts) are expected in these tests

        self.server = QuietServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.thread = threading.Thread(
            target=lambda: self.server.serve_forever(poll_interval=0.02), daemon=True
        )

    @property
    def port(self) -> int:
        return int(self.server.server_address[1])

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def __enter__(self) -> FakeTelemtApi:
        self.thread.start()
        return self

    def __exit__(self, *exc: object) -> None:
        self.server.shutdown()
        self.server.server_close()

    @property
    def disabled_names(self) -> list[str]:
        return [r["name"] for r in self.requests if r["method"] == "POST"]

    def persist_disable(self, name: str) -> None:
        """Mimic telemt: a successful /disable writes ``user_enabled[name] = false``."""
        if self.access_path is None:
            return
        with self._lock:
            text = self.access_path.read_text()
            if "[access.user_enabled]" in text:
                text = text.replace(
                    "[access.user_enabled]\n", f"[access.user_enabled]\n{name} = false\n", 1
                )
            tmp = self.access_path.with_name(".access.tmp")
            tmp.write_text(text)
            tmp.replace(self.access_path)


# --- file builders ------------------------------------------------------------------------


def write_root_config(
    rig: NodeRig,
    *,
    auth_header: str | None = "",
    listen: str = "0.0.0.0:9091",
    section: str = "server.api",
) -> None:
    lines = ['include = "access/access.toml"', ""]
    if auth_header is not None:
        lines += [f"[{section}]", "enabled = true", f'listen = "{listen}"']
        if auth_header != "":
            lines.append(f"auth_header = {json.dumps(auth_header)}")
        lines.append("")
    rig.path("/etc/telemt/telemt.toml").write_text("\n".join(lines))


def write_access(
    rig: NodeRig,
    expirations: dict[str, Any],
    *,
    enabled: dict[str, bool] | None = None,
    users: list[str] | None = None,
) -> Path:
    def value(v: Any) -> str:
        return json.dumps(v) if isinstance(v, (str, int, float, bool)) else json.dumps(str(v))

    names = users if users is not None else list(expirations)
    lines = ["[access.users]"]
    lines += [f'{json.dumps(n)} = "00112233445566778899aabbccddeeff"' for n in names]
    lines += ["", "[access.user_enabled]"]
    lines += [f"{json.dumps(n)} = {str(v).lower()}" for n, v in (enabled or {}).items()]
    lines += ["", "[access.user_expirations]"]
    lines += [f"{json.dumps(n)} = {value(v)}" for n, v in expirations.items()]
    path = rig.path("/etc/telemt/access/access.toml")
    path.write_text("\n".join(lines) + "\n")
    return path
