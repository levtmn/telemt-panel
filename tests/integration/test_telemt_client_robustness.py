# ruff: noqa: F401, F811  (fixtures are imported and used as parameters)
"""Hostile and broken servers over real sockets: what the in-process transport cannot show.

A decompression bomb, the connect timeout, descriptors and tasks after every kind of failure and
cancellation, many calls sharing one client, and a node that is configured in a way HTTP/1.1
cannot express. Complements ``test_telemt_client_socket.py`` (which owns the basic socket cases).
"""

from __future__ import annotations

import asyncio
import contextlib
import gc
import gzip
import json
import os
import socket
import time
import tracemalloc
from collections.abc import Callable, Iterator

import pytest

from mtpanel.telemt import (
    ClientTimeouts,
    TelemtClient,
    TelemtError,
    TelemtServerError,
    TelemtTransportError,
)
from tests.integration.fake_telemt import SECRET_A
from tests.integration.fake_telemt.fixtures import fake_clock, fake_node
from tests.integration.fake_telemt.node import FakeNode
from tests.integration.fake_telemt.serve import serve
from tests.integration.test_telemt_client_socket import (
    HEALTH_BODY,
    Handler,
    raw_server,
    read_head,
    response,
)

Factory = Callable[..., FakeNode]
AUTH = "fake-auth-robust-0001"


def client_for(base_url: str, **kwargs: object) -> TelemtClient:
    kwargs.setdefault("timeouts", ClientTimeouts(connect=1.0, read=0.3, total=2.0))
    return TelemtClient(base_url, AUTH, **kwargs)


# ---------------------------------------------------------------------------
# a decompression bomb
# ---------------------------------------------------------------------------


async def test_a_gzip_bomb_is_refused_without_inflating_it() -> None:
    raw = bytes(256 * 1024 * 1024)  # 256 MiB of zeros ...
    bomb = gzip.compress(raw, 9)  # ... are ~250 KiB on the wire
    del raw
    assert len(bomb) < 400_000
    heads: list[bytes] = []

    async def handler(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        head = await read_head(reader)
        assert head is not None
        heads.append(head)
        writer.write(
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Encoding: gzip\r\n"
            + f"Content-Length: {len(bomb)}\r\n\r\n".encode()
            + bomb
        )
        with contextlib.suppress(ConnectionError):
            await writer.drain()
        writer.close()

    async with raw_server(handler) as base_url:
        client = client_for(base_url, timeouts=ClientTimeouts(total=10.0))
        gc.collect()
        tracemalloc.start()
        try:
            started = time.monotonic()
            with pytest.raises(TelemtServerError) as caught:
                await client.health()
            _, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        await client.aclose()
    assert str(caught.value) == "telemt GET /v1/health: unsupported content encoding"
    assert time.monotonic() - started < 5
    assert peak < 8 * 1024 * 1024  # the old code inflated ~130 MiB before its size check looked
    assert b"\r\naccept-encoding: identity\r\n" in heads[0].lower()


async def test_a_bomb_in_an_error_answer_is_refused_too() -> None:
    bomb = gzip.compress(bytes(32 * 1024 * 1024), 9)

    async def handler(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        await read_head(reader)
        writer.write(
            b"HTTP/1.1 500 Internal Server Error\r\nContent-Encoding: gzip\r\n"
            + f"Content-Length: {len(bomb)}\r\n\r\n".encode()
            + bomb
        )
        with contextlib.suppress(ConnectionError):
            await writer.drain()
        writer.close()

    async with raw_server(handler) as base_url:
        client = client_for(base_url)
        with pytest.raises(TelemtServerError, match="unsupported content encoding"):
            await client.users()
        await client.aclose()


# ---------------------------------------------------------------------------
# the connect timeout is really applied
# ---------------------------------------------------------------------------


@contextlib.contextmanager
def unreachable_listener() -> Iterator[int]:
    """A listening socket whose accept queue is full: further SYNs are dropped, so a connect to it
    hangs until the connect timeout (no packet leaves the machine)."""
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen(0)
    fillers: list[socket.socket] = []
    try:
        for _ in range(6):
            filler = socket.socket()
            filler.setblocking(False)
            with contextlib.suppress(BlockingIOError):
                filler.connect(server.getsockname())
            fillers.append(filler)
        yield server.getsockname()[1]
    finally:
        for filler in fillers:
            filler.close()
        server.close()


async def test_a_connect_that_never_completes_ends_at_the_connect_timeout() -> None:
    with unreachable_listener() as port:
        await asyncio.sleep(0.1)
        probe = socket.socket()
        probe.setblocking(False)
        loop = asyncio.get_running_loop()
        try:
            await asyncio.wait_for(loop.sock_connect(probe, ("127.0.0.1", port)), timeout=0.3)
        except TimeoutError:
            pass
        else:
            pytest.skip("this kernel completes connects on a full accept queue")
        finally:
            probe.close()
        client = client_for(
            f"http://127.0.0.1:{port}", timeouts=ClientTimeouts(connect=0.4, read=5.0, total=20.0)
        )
        started = time.monotonic()
        with pytest.raises(TelemtTransportError) as caught:
            await client.health()
        elapsed = time.monotonic() - started
        await client.aclose()
    assert str(caught.value) == "telemt GET /v1/health: ConnectTimeout"
    assert 0.3 < elapsed < 3  # the connect timeout (0.4 s), not the read (5 s) or total (20 s)


# ---------------------------------------------------------------------------
# no leaked descriptors or tasks
# ---------------------------------------------------------------------------


def open_descriptors() -> int:
    return len(os.listdir("/proc/self/fd"))


def server_behaviours() -> dict[str, Handler]:
    """Ways a node can answer (or not): each one ends a call with an error or a result."""

    async def hang(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        await read_head(reader)
        # silent until the client hangs up: a client that leaked its socket would keep us here
        with contextlib.suppress(TimeoutError, ConnectionError):
            await asyncio.wait_for(reader.read(), timeout=10)
        writer.close()

    async def drip(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        await read_head(reader)
        data = HEALTH_BODY.encode()
        writer.write(f"HTTP/1.1 200 OK\r\nContent-Length: {len(data)}\r\n\r\n".encode())
        try:
            for byte in data:
                writer.write(bytes([byte]))
                await writer.drain()
                await asyncio.sleep(0.05)
        except (ConnectionError, asyncio.CancelledError):
            pass
        writer.close()

    async def reset_mid_body(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        await read_head(reader)
        writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\n{")
        with contextlib.suppress(ConnectionError):
            await writer.drain()
        writer.close()

    async def close_at_once(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        writer.close()

    async def garbage(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        await read_head(reader)
        writer.write(b"\x16\x03\x01 not http\r\n\r\n")
        with contextlib.suppress(ConnectionError):
            await writer.drain()
        writer.close()

    async def too_big(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        await read_head(reader)
        writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 999999999\r\n\r\nxx")
        with contextlib.suppress(ConnectionError):
            await writer.drain()
        writer.close()

    async def fine(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        await read_head(reader)
        writer.write(response(HEALTH_BODY))
        with contextlib.suppress(ConnectionError):
            await writer.drain()
        writer.close()

    return {
        "hang": hang,
        "drip": drip,
        "reset_mid_body": reset_mid_body,
        "close_at_once": close_at_once,
        "garbage": garbage,
        "too_big": too_big,
        "fine": fine,
    }


@pytest.mark.skipif(not os.path.isdir("/proc/self/fd"), reason="needs /proc")
@pytest.mark.parametrize("cancel", [False, True], ids=["to-the-end", "cancelled-midway"])
@pytest.mark.parametrize("behaviour", list(server_behaviours()))
async def test_no_descriptor_or_task_survives_any_kind_of_failure(
    behaviour: str, cancel: bool
) -> None:
    handler = server_behaviours()[behaviour]
    async with raw_server(handler) as base_url:
        await asyncio.sleep(0.05)
        gc.collect()
        fds_before = open_descriptors()
        tasks_before = len(asyncio.all_tasks())
        client = client_for(base_url, timeouts=ClientTimeouts(connect=1.0, read=0.2, total=0.5))
        for _ in range(4):
            if cancel:
                task = asyncio.create_task(client.health())
                await asyncio.sleep(0.1)
                task.cancel()
                with contextlib.suppress(asyncio.CancelledError, TelemtError):
                    await task
            else:
                with contextlib.suppress(TelemtError):
                    await client.health()
        await client.aclose()
        # The server side of every connection lives in this process too, and a handler notices
        # the hang-up a moment later: wait for the counts to settle, then they must be the old ones.
        for _ in range(100):
            gc.collect()
            if open_descriptors() == fds_before and len(asyncio.all_tasks()) == tasks_before:
                break
            await asyncio.sleep(0.05)
        assert open_descriptors() == fds_before
        assert len(asyncio.all_tasks()) == tasks_before


# ---------------------------------------------------------------------------
# one client shared by many callers
# ---------------------------------------------------------------------------


async def test_many_calls_in_parallel_all_complete_on_one_client() -> None:
    active = 0
    peak = 0

    async def handler(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        nonlocal active, peak
        await read_head(reader)
        active += 1
        peak = max(peak, active)
        await asyncio.sleep(0.05)
        active -= 1
        writer.write(response(HEALTH_BODY))
        with contextlib.suppress(ConnectionError):
            await writer.drain()
        writer.close()

    async with raw_server(handler) as base_url:
        client = client_for(base_url, timeouts=ClientTimeouts(total=10.0))
        results = await asyncio.gather(*(client.health() for _ in range(40)))
        await client.aclose()
    assert all(r.data.status == "ok" for r in results)
    assert 1 < peak <= 8  # parallel, but never more connections than the pool allows


async def test_hung_calls_do_not_block_the_others_of_the_same_client(fake_node: Factory) -> None:
    node = fake_node("node-a", initial_users={"alice": SECRET_A})
    node.failures.hang(endpoint="GET /v1/system/info")
    async with serve(node.app) as base_url:
        client = TelemtClient(
            base_url, node.auth_header, timeouts=ClientTimeouts(connect=1.0, read=0.5, total=5.0)
        )
        started = time.monotonic()
        outcomes = await asyncio.gather(
            client.system_info(),
            client.system_info(),
            client.health(),
            client.users(),
            client.active_ips(),
            return_exceptions=True,
        )
        elapsed = time.monotonic() - started
        await client.aclose()
    kinds = [type(o).__name__ for o in outcomes]
    assert kinds == ["TelemtTransportError", "TelemtTransportError", "Reply", "Reply", "Reply"]
    assert elapsed < 3  # the hung ones ended at the read timeout (0.5 s), together


async def test_cancelling_half_of_the_calls_leaves_the_rest_intact() -> None:
    async def handler(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        await read_head(reader)
        await asyncio.sleep(0.2)
        writer.write(response(HEALTH_BODY))
        with contextlib.suppress(ConnectionError):
            await writer.drain()
        writer.close()

    async with raw_server(handler) as base_url:
        client = client_for(base_url, timeouts=ClientTimeouts(total=10.0, read=5.0))
        tasks = [asyncio.create_task(client.health()) for _ in range(10)]
        await asyncio.sleep(0.05)
        for task in tasks[::2]:
            task.cancel()
        results = await asyncio.gather(*tasks, return_exceptions=True)
        assert (await client.health()).data.status == "ok"  # the client is still usable
        await client.aclose()
    assert [isinstance(r, asyncio.CancelledError) for r in results] == [True, False] * 5
    assert all(not isinstance(r, BaseException) for r in results[1::2])


# ---------------------------------------------------------------------------
# a header HTTP/1.1 cannot carry
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("auth", ["abc ", " abc"])
async def test_an_auth_header_with_an_edge_space_never_becomes_a_network_failure(
    auth: str,
) -> None:
    with pytest.raises(ValueError, match="without edge spaces"):
        TelemtClient("http://127.0.0.1:9", auth)
