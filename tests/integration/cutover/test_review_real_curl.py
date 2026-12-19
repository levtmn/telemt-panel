"""Review: the health wait with the REAL curl against a real HTTP server (401, 200, 503 first)."""

from __future__ import annotations

import shutil
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from tests.integration.cutover.conftest import NodeEnv
from tests.unit.test_cutover_support import API_AUTH, LEGACY

REAL_CURL = shutil.which("curl")
pytestmark = pytest.mark.skipif(REAL_CURL is None, reason="curl is not installed")

HEADER_KEY = "Zk3 obviously-fake$HOME`id`'key#1"


@contextmanager
def api_server(key: str, fail_first: int = 0) -> Iterator[tuple[int, list[str | None]]]:
    seen: list[str | None] = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            seen.append(self.headers.get("Authorization"))
            ok = self.path == "/v1/health" and self.headers.get("Authorization") == key
            code = 200 if ok and len(seen) > fail_first else (401 if not ok else 503)
            self.send_response(code)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"{}")

        def log_message(self, *args: object) -> None:  # silence
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server.server_address[1], seen
    finally:
        server.shutdown()
        server.server_close()


def run_with_real_curl(node: NodeEnv, port: int, key: str) -> int:
    rendered = node.render(LEGACY, api_auth=key, api_port=port, rebind_api_listen=True)
    result = node.run(rendered, env={"MTPANEL_CURL": str(REAL_CURL)})
    return result.returncode


def test_200_with_the_exact_header_value(node: NodeEnv) -> None:
    with api_server(HEADER_KEY) as (port, seen):
        assert run_with_real_curl(node, port, HEADER_KEY) == 0
    assert seen == [HEADER_KEY]
    assert node.legacy_saved.exists()


def test_503_first_then_200_still_succeeds(node: NodeEnv) -> None:
    with api_server(API_AUTH, fail_first=4) as (port, seen):
        assert run_with_real_curl(node, port, API_AUTH) == 0
    assert len(seen) == 5


def test_401_is_a_failure_and_rolls_back(node: NodeEnv) -> None:
    with api_server("some other header value") as (port, seen):
        assert run_with_real_curl(node, port, API_AUTH) == 4
    assert len(seen) == 60  # the whole budget was used, every answer was 401
    assert node.legacy.read_bytes() == LEGACY.encode()
    assert not node.legacy_saved.exists()
    assert not node.new_root.exists()
