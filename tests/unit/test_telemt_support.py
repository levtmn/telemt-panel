"""Helpers shared by the telemt client unit tests (and a few tests of the helpers themselves).

``Wire`` is a scripted ``httpx.MockTransport`` that records every request, so a test can assert
the exact sequence of calls (paths, ``Authorization`` values, bodies) the client made.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any

import httpx
import pytest

from mtpanel.telemt.client import ClientTimeouts, TelemtClient
from tests.unit.test_telemt_models import OTHER_SECRET, SECRET, tls_link, user_json

__all__ = [
    "AUTH",
    "AUTH_PREV",
    "BASE_URL",
    "OTHER_SECRET",
    "SECRET",
    "Wire",
    "client_for",
    "err",
    "ok",
    "tls_link",
    "user_json",
]

BASE_URL = "http://node-a.test:9091"
#: Obviously fake ``Authorization`` values: the tests scan outputs for them.
AUTH = "fake-auth-current-0000"
AUTH_PREV = "fake-auth-previous-1111"

Item = httpx.Response | Exception | Callable[[httpx.Request], httpx.Response]


def ok(data: Any, *, status: int = 200, revision: str = "rev-1") -> httpx.Response:
    """A telemt success envelope."""
    return httpx.Response(status, json={"ok": True, "data": data, "revision": revision})


def err(
    status: int, code: str | None, message: str = "injected", *, request_id: int = 7
) -> httpx.Response:
    """A telemt error envelope."""
    body = {"ok": False, "error": {"code": code, "message": message}, "request_id": request_id}
    return httpx.Response(status, json=body)


class Wire:
    """A scripted transport: each request pops the next scripted item (a response, an exception
    to raise, or a function of the request)."""

    def __init__(self, *items: Item) -> None:
        self.queue: list[Item] = list(items)
        self.requests: list[httpx.Request] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        if not self.queue:
            raise AssertionError(f"unexpected request: {request.method} {request.url.path}")
        item = self.queue.pop(0)
        if isinstance(item, Exception):
            raise item
        if callable(item):
            return item(request)
        return item

    @property
    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self)

    @property
    def calls(self) -> list[tuple[str, str]]:
        return [(r.method, r.url.path) for r in self.requests]

    @property
    def auth(self) -> list[str | None]:
        return [r.headers.get("authorization") for r in self.requests]

    def body(self, index: int = 0) -> Any:
        return json.loads(self.requests[index].content)


def client_for(
    wire: Wire,
    *,
    auth: str | None = AUTH,
    prev: str | None = None,
    **kwargs: Any,
) -> TelemtClient:
    kwargs.setdefault("timeouts", ClientTimeouts(total=5.0))
    return TelemtClient(BASE_URL, auth, auth_header_prev=prev, transport=wire.transport, **kwargs)


# ---------------------------------------------------------------------------
# tests of the helpers
# ---------------------------------------------------------------------------


async def test_wire_records_and_scripts() -> None:
    wire = Wire(
        ok({"status": "ok", "read_only": False}),
        lambda _request: ok({"status": "ok", "read_only": True}),
    )
    async with client_for(wire) as client:
        first = await client.health()
        second = await client.health()
    assert (first.data.read_only, second.data.read_only) == (False, True)
    assert wire.calls == [("GET", "/v1/health"), ("GET", "/v1/health")]
    assert wire.auth == [AUTH, AUTH]


async def test_wire_rejects_unscripted_requests() -> None:
    wire = Wire()
    async with httpx.AsyncClient(transport=wire.transport) as http:
        with pytest.raises(AssertionError, match="unexpected request: GET /x"):
            await http.get("http://node-a.test/x")


async def test_wire_pops_in_order_and_raises_exceptions() -> None:
    wire = Wire(httpx.Response(200, text="one"), httpx.ConnectError("down"))
    async with httpx.AsyncClient(transport=wire.transport) as http:
        assert (await http.get("http://node-a.test/a")).text == "one"
        with pytest.raises(httpx.ConnectError):
            await http.get("http://node-a.test/b")
    assert wire.calls == [("GET", "/a"), ("GET", "/b")]


def test_envelope_helpers() -> None:
    assert json.loads(ok([1], status=201, revision="r").content) == {
        "ok": True,
        "data": [1],
        "revision": "r",
    }
    response = err(409, "user_exists", "dup")
    assert response.status_code == 409
    assert json.loads(response.content) == {
        "ok": False,
        "error": {"code": "user_exists", "message": "dup"},
        "request_id": 7,
    }
