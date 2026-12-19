# ruff: noqa: F811  (the imported fixture is used by name)
"""Review: replacing a client of the pool must never kill a request that is still running on it.

httpx closes the connections of a client that is ``aclose``d: a request in flight on it fails with
a read error, which the pollers would count as a failed poll of a healthy node. The pollers
therefore lease a client for the duration of a poll; a replaced or forgotten client is closed when
its last lease ends.
"""

from __future__ import annotations

import asyncio
import json

import httpx
import pytest

from mtpanel.crypto import SecretBox
from mtpanel.db.engine import write_tx
from mtpanel.domain import nodes as nodes_domain
from mtpanel.worker.clients import NodeClientPool, NodeCredentialError
from tests.integration.worker_poller.conftest import fleet  # noqa: F401  (fixture)
from tests.integration.worker_poller.support import BOX_KEY, Fleet
from tests.unit.test_worker_poller_clients import NEW, OLD, closed, make_node

BOX = SecretBox(BOX_KEY)


class BusyTransport(httpx.AsyncBaseTransport):
    """Answers ``/v1/health`` after ``release()``; a close while a request is running breaks it."""

    def __init__(self) -> None:
        self.in_flight = 0
        self.started = asyncio.Event()
        self._go = asyncio.Event()
        self.closed = False
        self.broken = 0

    def release(self) -> None:
        self._go.set()

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        self.in_flight += 1
        self.started.set()
        try:
            await self._go.wait()
        finally:
            self.in_flight -= 1
        if self.closed:
            self.broken += 1
            raise httpx.ReadError("the client was closed under the request")
        body = json.dumps({"ok": True, "data": {"status": "ok"}, "revision": "r"}).encode()
        return httpx.Response(200, content=body, headers={"content-type": "application/json"})

    async def aclose(self) -> None:
        self.closed = True


@pytest.fixture
def transports() -> list[BusyTransport]:
    return []


@pytest.fixture
def pool(transports: list[BusyTransport]) -> NodeClientPool:
    def factory(_url: str) -> BusyTransport:
        transports.append(BusyTransport())
        return transports[-1]

    return NodeClientPool(BOX, transport_factory=factory)


async def test_a_replaced_client_stays_open_while_a_lease_is_held(
    pool: NodeClientPool, transports: list[BusyTransport]
) -> None:
    node = make_node(BOX)
    async with pool.lease(node) as client:
        request = asyncio.create_task(client.health())
        await transports[0].started.wait()
        newer = await pool.client_for(make_node(BOX, auth=OLD))  # the credential changed
        assert newer is not client
        assert not transports[0].closed  # the request still runs on the old client
        transports[0].release()
        reply = await request
    assert reply.data.status == "ok"
    assert transports[0].broken == 0
    assert transports[0].closed  # the last lease ended: now it is closed
    assert not closed(newer)
    await pool.close()


async def test_a_forgotten_client_is_closed_when_the_last_lease_ends(
    pool: NodeClientPool, transports: list[BusyTransport]
) -> None:
    node = make_node(BOX)
    async with pool.lease(node) as first:
        async with pool.lease(node) as second:
            assert second is first
            pool.forget(1)
            await pool.client_for(make_node(BOX, 2, awg_ip="10.66.0.12"))  # a call that reaps
            assert not closed(first)
        assert not closed(first)  # one lease is still open
    assert closed(first)
    await pool.close()


async def test_a_released_lease_does_not_keep_a_current_client_open(pool: NodeClientPool) -> None:
    node = make_node(BOX)
    async with pool.lease(node) as client:
        pass
    assert not closed(client)  # the client is still the cached one
    assert await pool.client_for(node) is client
    await pool.close()


async def test_the_lease_is_released_when_the_body_raises(pool: NodeClientPool) -> None:
    node = make_node(BOX)
    held: list[object] = []

    async def body() -> None:
        async with pool.lease(node) as client:
            held.append(client)
            pool.forget(1)
            raise RuntimeError("boom")

    with pytest.raises(RuntimeError, match="boom"):
        await body()
    assert closed(held[0])  # closed at once: nobody holds it any more
    await pool.close()


async def test_a_lease_of_an_unusable_credential_raises_and_leaks_nothing(
    pool: NodeClientPool,
) -> None:
    first = await pool.client_for(make_node(BOX))
    broken = make_node(BOX)
    broken.api_auth_enc = b"not a blob at all, not a blob at all"
    with pytest.raises(NodeCredentialError):
        async with pool.lease(broken):
            raise AssertionError("not reached")  # pragma: no cover
    assert closed(first)  # the stale client of the old credentials is dropped, as client_for does
    await pool.close()


async def test_close_closes_clients_that_are_still_leased(
    pool: NodeClientPool, transports: list[BusyTransport]
) -> None:
    node = make_node(BOX)
    lease = pool.lease(node)
    client = await lease.__aenter__()
    await pool.close()  # shutdown wins over a running poll
    assert closed(client)
    await lease.__aexit__(None, None, None)
    await pool.close()


class ClosingTransport(httpx.AsyncBaseTransport):
    """The fake node's transport; a request running when ``aclose`` is called fails (as with a
    real connection). The first request to ``/v1/health`` waits for ``go`` when ``gated``."""

    def __init__(self, inner: httpx.AsyncBaseTransport, *, gated: bool) -> None:
        self._inner = inner
        self.closed = False
        self.waiting = asyncio.Event()
        self.go = asyncio.Event()
        self._gated = gated

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        if self._gated and request.url.path == "/v1/health":
            self._gated = False
            self.waiting.set()
            await self.go.wait()
        response = await self._inner.handle_async_request(request)
        await response.aread()
        if self.closed:
            raise httpx.ReadError("closed under the request")
        return response

    async def aclose(self) -> None:
        self.closed = True


async def test_a_poll_survives_a_credential_rotation_that_starts_while_it_runs(
    fleet: Fleet,
) -> None:
    """End to end: the full poll replaces the fast poll's client while the fast poll is running."""
    fake = await fleet.add_node("node-a", auth_header=OLD)
    await fleet.add_user("alice")
    fake.state.set_active_ips("alice", ["203.0.113.5"])
    made: list[ClosingTransport] = []
    built = asyncio.Event()

    def factory(_url: str) -> ClosingTransport:
        made.append(ClosingTransport(fake.transport, gated=not made))
        built.set()
        return made[-1]

    fleet.pool = NodeClientPool(fleet.box, transport_factory=factory)
    fast = asyncio.create_task(fleet.fast().run_tick())
    await asyncio.wait_for(built.wait(), 5)  # the poll builds its client
    await asyncio.wait_for(made[0].waiting.wait(), 5)
    async with write_tx(fleet.sm) as session:  # the admin starts a key rotation
        await nodes_domain.set_api_auth(
            session, fleet.node_ids["node-a"], NEW, box=fleet.box, actor="admin:1"
        )
    report = await fleet.full().run_round()  # builds the new client; the old one is retired
    assert report.failed == ()
    assert len(made) == 2
    assert not made[0].closed  # the fast poll is still running on it
    made[0].go.set()
    tick = await fast
    assert tick.failed == (), tick.errors
    assert made[0].closed  # closed once the poll that used it had ended


async def test_a_closed_client_is_not_kept_in_the_retired_list(pool: NodeClientPool) -> None:
    """Retired clients are closed once and forgotten (no growth with every rotation)."""
    for round_no in range(3):
        node = make_node(BOX, auth=OLD if round_no % 2 else NEW)
        async with pool.lease(node):
            pass
        pool.forget(1)
        await pool.client_for(make_node(BOX, 2, awg_ip="10.66.0.12"))  # any call reaps
    assert pool._retired == []
    leased = pool.lease(make_node(BOX))
    client = await leased.__aenter__()
    pool.forget(1)
    await pool.client_for(make_node(BOX, 2, awg_ip="10.66.0.12"))
    assert len(pool._retired) == 1  # kept while a lease is open
    assert not closed(client)
    await leased.__aexit__(None, None, None)
    assert pool._retired == []
    assert closed(client)
    await pool.close()


async def test_a_reap_closes_the_idle_retired_clients_and_keeps_the_leased_ones(
    pool: NodeClientPool,
) -> None:
    idle = await pool.client_for(make_node(BOX, 1))
    leased = pool.lease(make_node(BOX, 2, awg_ip="10.66.0.12"))
    busy = await leased.__aenter__()
    pool.forget(1)
    pool.forget(2)
    await pool.client_for(make_node(BOX, 3, awg_ip="10.66.0.13"))  # a call that reaps
    assert closed(idle)
    assert not closed(busy)
    assert [entry.client for entry in pool._retired] == [busy]
    await pool.client_for(make_node(BOX, 3, awg_ip="10.66.0.13"))  # another reap changes nothing
    assert not closed(busy)
    await leased.__aexit__(None, None, None)
    assert closed(busy)
    assert pool._retired == []
    await pool.close()
