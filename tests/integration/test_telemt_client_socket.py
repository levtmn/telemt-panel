# ruff: noqa: F401, F811  (fixtures are imported and used as parameters)
"""The client over real TCP sockets (127.0.0.1): what the in-process transport cannot show.

Connection handling (``Connection: close``, one connection per call), ``httpx``'s own connect and
read timeouts, a peer that dies mid-answer, redirects to another host, and the rule that the
environment's proxy variables never capture the node API.
"""

from __future__ import annotations

import asyncio
import json
import socket
import time
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager

import httpx
import pytest

from mtpanel.telemt import (
    ClientTimeouts,
    TelemtClient,
    TelemtError,
    TelemtServerError,
    TelemtTransportError,
)
from tests.integration.fake_telemt import SECRET_A, SECRET_B
from tests.integration.fake_telemt.fixtures import fake_clock, fake_node
from tests.integration.fake_telemt.node import FakeNode
from tests.integration.fake_telemt.serve import serve

Factory = Callable[..., FakeNode]
Handler = Callable[[asyncio.StreamReader, asyncio.StreamWriter], Awaitable[None]]

HEALTH_BODY = json.dumps(
    {"ok": True, "data": {"status": "ok", "read_only": False}, "revision": "r"}
)


@asynccontextmanager
async def raw_server(handler: Handler) -> AsyncIterator[str]:
    """A TCP server that speaks (or breaks) HTTP by hand."""
    server = await asyncio.start_server(handler, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    try:
        yield f"http://127.0.0.1:{port}"
    finally:
        server.close()
        await server.wait_closed()


async def read_head(reader: asyncio.StreamReader, wait: float = 1.0) -> bytes | None:
    try:
        return await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), wait)
    except (TimeoutError, asyncio.IncompleteReadError, ConnectionError):
        return None


def response(body: str, *, headers: str = "") -> bytes:
    data = body.encode()
    head = (
        f"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {len(data)}\r\n"
        f"{headers}\r\n"
    )
    return head.encode() + data


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def client_for(base_url: str, **kwargs: object) -> TelemtClient:
    kwargs.setdefault("timeouts", ClientTimeouts(total=10.0))
    return TelemtClient(base_url, "fake-auth-socket-0001", **kwargs)  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# against the fake application served by uvicorn
# ---------------------------------------------------------------------------


async def test_the_whole_api_works_over_a_real_socket(fake_node: Factory) -> None:
    node = fake_node("node-a", initial_users={"seed": SECRET_B})
    async with serve(node.app) as base_url, TelemtClient(base_url, node.auth_header) as client:
        created = await client.create_user("alice", SECRET_A, expiration=1792270740)
        assert created.status == 202
        listing = await client.users()
        assert [u.username for u in listing.data] == ["alice", "seed"]
        assert listing.revision == node.state.revision == created.revision
        patched = await client.patch_user("alice", {"max_tcp_conns": 3, "enabled": False})
        assert (patched.data.max_tcp_conns, patched.data.enabled) == (3, False)
        assert (await client.disable_user("alice")).status == 200
        assert (await client.enable_user("alice")).status == 200
        assert (await client.user("nobody")) is None
        assert (await client.ready()).data.ready
        assert (await client.config_domains()).data.all_domains == ("tls.example.com",)
        assert (await client.delete_user("alice")) is not None
        assert (await client.delete_user("alice")) is None
    assert [r.authorization for r in node.requests] == [node.auth_header] * len(node.requests)


async def test_the_whole_fleet_listing_arrives_over_a_socket(fake_node: Factory) -> None:
    node = fake_node("node-a")
    node.state.bulk_load({f"user-{i:04d}": {"secret": f"{i:032x}"} for i in range(1000)})
    async with serve(node.app) as base_url:
        client = TelemtClient(base_url, node.auth_header)
        reply = await client.users()
        assert len(reply.data) == 1000
        small = TelemtClient(base_url, node.auth_header, max_response_bytes=50_000)
        with pytest.raises(TelemtServerError, match="response too large"):
            await small.users()
        await client.aclose()
        await small.aclose()


async def test_auth_rotation_over_a_real_socket(fake_node: Factory) -> None:
    node = fake_node("node-a", auth_header="fake-auth-old-0001")
    async with (
        serve(node.app) as base_url,
        TelemtClient(
            base_url, "fake-auth-new-0002", auth_header_prev="fake-auth-old-0001"
        ) as client,
    ):
        reply = await client.health()
        assert reply.auth_slot == "previous"
        assert [r.status for r in node.requests] == [401, 200]


async def test_a_hanging_node_ends_with_the_read_timeout(fake_node: Factory) -> None:
    node = fake_node("node-a")
    node.failures.hang()
    async with serve(node.app) as base_url:
        client = TelemtClient(
            base_url,
            node.auth_header,
            timeouts=ClientTimeouts(connect=1.0, read=0.3, total=30.0),
        )
        started = time.monotonic()
        with pytest.raises(TelemtTransportError) as caught:
            await client.health()
        assert time.monotonic() - started < 5
        assert (
            str(caught.value) == "telemt GET /v1/health: ReadTimeout"
        )  # httpx's, not the deadline
        await client.aclose()


async def test_http_level_failures_over_a_socket(fake_node: Factory) -> None:
    node = fake_node("node-a", initial_users={"alice": SECRET_A})
    async with serve(node.app) as base_url:
        client = TelemtClient(base_url, node.auth_header)
        node.failures.http_error(503, "maestro_unavailable", times=1)
        with pytest.raises(TelemtServerError) as caught:
            await client.users()
        assert (caught.value.status, caught.value.code) == (503, "maestro_unavailable")
        node.failures.truncated_json(times=1)
        with pytest.raises(TelemtServerError, match="not JSON"):
            await client.users()
        node.failures.raw_response(502, b"<html>Bad Gateway</html>", times=1)
        with pytest.raises(TelemtServerError):
            await client.users()
        assert len((await client.users()).data) == 1
        await client.aclose()


async def test_a_refused_connection_is_a_transport_error() -> None:
    client = client_for(f"http://127.0.0.1:{free_port()}")
    with pytest.raises(TelemtTransportError) as caught:
        await client.health()
    assert str(caught.value) == "telemt GET /v1/health: ConnectError"
    await client.aclose()


# ---------------------------------------------------------------------------
# connection handling
# ---------------------------------------------------------------------------


async def test_every_call_opens_its_own_connection_and_asks_to_close() -> None:
    heads: list[bytes] = []
    connections = 0

    async def handler(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        nonlocal connections
        connections += 1
        try:
            while (head := await read_head(reader, 0.5)) is not None:
                heads.append(head)
                writer.write(response(HEALTH_BODY))  # a server that would happily keep alive
                await writer.drain()
        finally:
            writer.close()

    async with raw_server(handler) as base_url:
        client = client_for(base_url)
        for _ in range(4):
            assert (await client.health()).data.status == "ok"
        await client.aclose()
    assert connections == 4
    assert len(heads) == 4
    for head in heads:
        lowered = head.lower()
        assert lowered.startswith(b"get /v1/health http/1.1\r\n")
        assert b"\r\nconnection: close\r\n" in lowered
        assert b"\r\nauthorization: fake-auth-socket-0001\r\n" in lowered
        assert b"\r\nuser-agent: mtpanel-telemt-client\r\n" in lowered
        assert b"\r\naccept: application/json\r\n" in lowered
        assert b"\r\ncookie:" not in lowered


async def test_the_request_line_and_headers_of_a_mutation() -> None:
    seen: list[bytes] = []

    async def handler(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        head = await read_head(reader)
        assert head is not None
        length = int(
            next(
                ln for ln in head.split(b"\r\n") if ln.lower().startswith(b"content-length")
            ).split(b":")[1]
        )
        seen.append(head + await reader.readexactly(length))
        writer.write(
            response(
                json.dumps(
                    {"ok": True, "data": {"user": USER, "secret": SECRET_A}, "revision": "r"}
                ),
                headers="",
            )
        )
        await writer.drain()
        writer.close()

    USER = {
        "username": "alice",
        "enabled": True,
        "in_runtime": True,
        "current_connections": 0,
        "active_unique_ips": 0,
        "active_unique_ips_list": [],
        "total_octets": 0,
    }
    async with raw_server(handler) as base_url:
        client = client_for(base_url)
        await client.create_user("alice", SECRET_A)
        await client.aclose()
    request = seen[0]
    assert request.startswith(b"POST /v1/users HTTP/1.1\r\n")
    assert b"\r\ncontent-type: application/json\r\n" in request.lower()
    assert request.endswith(
        json.dumps(
            {"username": "alice", "secret": SECRET_A, "enabled": True}, separators=(",", ":")
        ).encode()
    )


# ---------------------------------------------------------------------------
# environment, redirects
# ---------------------------------------------------------------------------


async def test_proxy_variables_of_the_environment_do_not_capture_the_node_api(
    fake_node: Factory, monkeypatch: pytest.MonkeyPatch
) -> None:
    dead_proxy = f"http://127.0.0.1:{free_port()}"
    for name in (
        "HTTP_PROXY",
        "http_proxy",
        "ALL_PROXY",
        "all_proxy",
        "HTTPS_PROXY",
        "https_proxy",
    ):
        monkeypatch.setenv(name, dead_proxy)
    for name in ("NO_PROXY", "no_proxy"):
        monkeypatch.delenv(name, raising=False)
    node = fake_node("node-a")
    async with serve(node.app) as base_url:
        # the control: a default httpx client does follow the environment ...
        async with httpx.AsyncClient() as plain:
            with pytest.raises(httpx.TransportError):
                await plain.get(f"{base_url}/v1/health")
        # ... and ours does not
        async with TelemtClient(base_url, node.auth_header) as client:
            assert (await client.health()).status == 200


async def test_a_redirect_to_another_host_is_not_followed_and_nothing_is_sent_there(
    fake_node: Factory,
) -> None:
    target = fake_node("node-b")
    node = fake_node("node-a")
    async with serve(target.app) as target_url, serve(node.app) as base_url:
        node.failures.redirect(f"{target_url}/v1/health")
        async with TelemtClient(base_url, node.auth_header) as client:
            with pytest.raises(TelemtServerError) as caught:
                await client.health()
    assert caught.value.status == 302
    assert target.requests == []  # the Authorization header never travelled


# ---------------------------------------------------------------------------
# a peer that misbehaves
# ---------------------------------------------------------------------------


async def test_a_peer_that_closes_without_answering() -> None:
    async def handler(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        await read_head(reader)
        writer.close()

    async with raw_server(handler) as base_url:
        client = client_for(base_url)
        with pytest.raises(TelemtTransportError) as caught:
            await client.health()
        assert str(caught.value) == "telemt GET /v1/health: RemoteProtocolError"
        await client.aclose()


async def test_a_peer_that_dies_in_the_middle_of_the_body() -> None:
    async def handler(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        await read_head(reader)
        writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\n" + HEALTH_BODY[:10].encode())
        await writer.drain()
        writer.close()

    async with raw_server(handler) as base_url:
        client = client_for(base_url)
        with pytest.raises(TelemtTransportError) as caught:
            await client.health()
        assert caught.value.status is None
        await client.aclose()


async def test_a_peer_that_speaks_garbage() -> None:
    async def handler(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        await read_head(reader)
        writer.write(b"\x16\x03\x01 definitely not http\r\n\r\n")
        await writer.drain()
        writer.close()

    async with raw_server(handler) as base_url:
        client = client_for(base_url)
        with pytest.raises(TelemtTransportError):
            await client.health()
        await client.aclose()


async def test_a_peer_that_sends_a_body_one_byte_at_a_time_hits_the_total_deadline() -> None:
    async def handler(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        await read_head(reader)
        data = HEALTH_BODY.encode()
        writer.write(f"HTTP/1.1 200 OK\r\nContent-Length: {len(data)}\r\n\r\n".encode())
        try:
            for byte in data:
                writer.write(bytes([byte]))
                await writer.drain()
                await asyncio.sleep(0.05)  # well inside the 5 s read timeout every time
        except ConnectionError:
            pass
        finally:
            writer.close()

    async with raw_server(handler) as base_url:
        client = client_for(base_url, timeouts=ClientTimeouts(connect=1.0, read=5.0, total=0.4))
        started = time.monotonic()
        with pytest.raises(TelemtTransportError) as caught:
            await client.health()
        assert time.monotonic() - started < 3
        assert str(caught.value) == "telemt GET /v1/health: timeout"
        await client.aclose()


async def test_a_peer_that_accepts_and_never_answers_hits_the_read_timeout() -> None:
    async def handler(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        await read_head(reader)
        await asyncio.sleep(1)
        writer.close()

    async with raw_server(handler) as base_url:
        client = client_for(base_url, timeouts=ClientTimeouts(connect=1.0, read=0.2, total=30.0))
        started = time.monotonic()
        with pytest.raises(TelemtTransportError) as caught:
            await client.health()
        assert time.monotonic() - started < 3
        assert str(caught.value) == "telemt GET /v1/health: ReadTimeout"
        await client.aclose()


async def test_an_error_body_from_a_real_peer_is_still_not_echoed() -> None:
    leak = f"leak {SECRET_A}"

    async def handler(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        await read_head(reader)
        body = json.dumps({"ok": False, "error": {"code": "internal_error", "message": leak}})
        data = body.encode()
        writer.write(
            b"HTTP/1.1 500 Internal Server Error\r\nContent-Type: application/json\r\n"
            + f"Content-Length: {len(data)}\r\n\r\n".encode()
            + data
        )
        await writer.drain()
        writer.close()

    async with raw_server(handler) as base_url:
        client = client_for(base_url)
        with pytest.raises(TelemtError) as caught:
            await client.health()
        assert SECRET_A not in str(caught.value)
        assert SECRET_A not in repr(caught.value)
        assert caught.value.code == "internal_error"
        await client.aclose()
