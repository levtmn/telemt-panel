"""A small world for the poller tests: panel database, fake telemt nodes, client pool, pollers.

``Fleet`` wires the pieces the way the worker does: the database rows of the nodes carry the
(sealed) API credential of the fake node, the ``NodeClientPool`` maps each node's
``http://{awg_ip}:{api_port}`` to the fake node's in-process transport, and ``fast()`` / ``full()``
build pollers on the shared ``FakeClock``. The SSH reachability probe is a recording fake.

Secrets are obviously fake: user secrets are ``f"{n:032x}"`` and the nodes' ``auth_header`` is
``fake-auth-<name>``.
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from typing import Any

import httpx
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from mtpanel.crypto import SecretBox
from mtpanel.db.engine import write_tx
from mtpanel.db.models import EntryPoint, Node, Plan, User
from mtpanel.domain.nodes import api_auth_context, ensure_node_user_states
from mtpanel.timeutil import FakeClock, to_telemt_rfc3339
from mtpanel.worker.clients import NodeClientPool, node_base_url
from mtpanel.worker.poller import FastPoller, FullPoller
from mtpanel.worker.state import WorkerState
from tests.integration.fake_telemt.node import FakeNode

SessionMaker = async_sessionmaker[AsyncSession]

BOX_KEY = bytes(range(32))
#: The fake clock's first instant, 2026-01-01T00:00:00Z (a minute boundary).
T0 = 1767225600


class HookTransport(httpx.AsyncBaseTransport):
    """Wraps a transport and awaits ``hook(request)`` after (default) or before each request."""

    def __init__(
        self,
        inner: httpx.AsyncBaseTransport,
        hook: Callable[[httpx.Request], Awaitable[None]],
        *,
        when: str = "after",
    ) -> None:
        self._inner = inner
        self._hook = hook
        self._when = when

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        if self._when == "before":
            await self._hook(request)
        response = await self._inner.handle_async_request(request)
        if self._when == "after":
            await self._hook(request)
        return response

    async def aclose(self) -> None:
        await self._inner.aclose()


def before_lease(pool: NodeClientPool, hook: Callable[[Any], Awaitable[None]]) -> None:
    """Await ``hook(node)`` whenever a poller leases a client (it may raise: a failing node)."""
    original = pool.lease

    @asynccontextmanager
    async def wrapped(node: Any) -> AsyncIterator[Any]:
        await hook(node)
        async with original(node) as client:
            yield client

    pool.lease = wrapped  # type: ignore[method-assign]


def secret_of(index: int) -> str:
    """The fake 32-hex secret of the ``index``-th user."""
    return f"{index:032x}"


@dataclass
class Fleet:
    """Panel DB + fake nodes + pool + pollers on one clock."""

    sm: SessionMaker
    clock: FakeClock
    factory: Callable[..., FakeNode]
    box: SecretBox = field(default_factory=lambda: SecretBox(BOX_KEY))
    state: WorkerState = field(default_factory=WorkerState)
    nodes: dict[str, FakeNode] = field(default_factory=dict)
    node_ids: dict[str, int] = field(default_factory=dict)
    node_ips: dict[str, str] = field(default_factory=dict)
    user_ids: dict[str, int] = field(default_factory=dict)
    secrets: dict[str, str] = field(default_factory=dict)
    transports: dict[str, httpx.AsyncBaseTransport] = field(default_factory=dict)
    ssh_answers: dict[str, bool] = field(default_factory=dict)
    ssh_calls: list[tuple[str, int]] = field(default_factory=list)
    plan_id: int | None = None
    pool: NodeClientPool = field(init=False)

    def __post_init__(self) -> None:
        self.pool = NodeClientPool(self.box, transport_factory=self.transports.get)

    # -- building the world ------------------------------------------------

    async def add_node(
        self,
        name: str,
        *,
        status: str = "active",
        with_auth: bool = True,
        tls_domain: str = "tls.example.com",
        **fake_kwargs: Any,
    ) -> FakeNode:
        """A fake telemt node plus its ``nodes`` row (credential sealed when ``with_auth``)."""
        fake = self.factory(name, tls_domain=tls_domain, **fake_kwargs)
        index = len(self.nodes) + 1
        awg_ip = f"10.66.0.{10 + index}"
        async with write_tx(self.sm) as session:
            row = Node(
                name=name,
                status=status,
                public_ipv4=f"198.51.100.{index}",
                awg_ip=awg_ip,
                tls_domain=tls_domain,
                created_at=T0,
                updated_at=T0,
            )
            session.add(row)
            await session.flush()
            if with_auth and fake.auth_header is not None:
                row.api_auth_enc = self.box.seal(fake.auth_header, api_auth_context(row.id))
            await ensure_node_user_states(session, node_ids=[row.id])
            node_id = row.id
        self.nodes[name] = fake
        self.node_ids[name] = node_id
        self.node_ips[name] = awg_ip
        self.transports[node_base_url(awg_ip, 9091)] = fake.transport
        return fake

    async def add_user(
        self,
        username: str,
        *,
        devices: int | None = 2,
        status: str = "active",
        expires_at: int | None = None,
        is_system: bool = False,
        on_nodes: bool | list[str] = True,
        secret: str | None = None,
        node_enabled: bool | None = None,
    ) -> int:
        """A panel user (plan with ``devices`` allowed) and, by default, the same user on every
        fake node. ``node_enabled`` overrides the ``enabled`` flag the nodes hold."""
        index = len(self.user_ids) + 1
        value = secret or secret_of(index)
        async with write_tx(self.sm) as session:
            if self.plan_id is None:
                plan = Plan(
                    code="p",
                    name="plan",
                    kind="paid",
                    devices=devices,
                    period_unit="month",
                    period_count=1,
                    price_minor=0,
                    is_active=True,
                    created_at=T0,
                    updated_at=T0,
                )
                session.add(plan)
                await session.flush()
                self.plan_id = plan.id
            user = User(
                username=username,
                display_name=username,
                is_system=is_system,
                status=status,
                plan_id=self.plan_id,
                secret=value,
                expires_at=expires_at,
                created_at=T0,
                updated_at=T0,
            )
            session.add(user)
            await session.flush()
            user_id = user.id
            await ensure_node_user_states(session, user_ids=[user_id])
        self.user_ids[username] = user_id
        self.secrets[username] = value
        names = list(self.nodes) if on_nodes is True else ([] if on_nodes is False else on_nodes)
        for name in names:
            self.put_on_node(
                name,
                username,
                secret=value,
                expires_at=expires_at,
                enabled=node_enabled if node_enabled is not None else status == "active",
            )
        return user_id

    def put_on_node(
        self,
        node: str,
        username: str,
        *,
        secret: str,
        expires_at: int | None = None,
        enabled: bool = True,
        **fields: Any,
    ) -> None:
        extra: dict[str, Any] = dict(fields)
        if expires_at is not None:
            extra["expiration_rfc3339"] = to_telemt_rfc3339(expires_at)
        if not enabled:
            extra["enabled"] = False
        self.nodes[node].state.add_user(username, secret, **extra)

    def hook(
        self,
        node: str,
        hook: Callable[[httpx.Request], Awaitable[None]],
        *,
        when: str = "after",
    ) -> None:
        """Run ``hook`` around every request to ``node`` (install before the first poll)."""
        url = node_base_url(self.node_ips[node], 9091)
        self.transports[url] = HookTransport(self.transports[url], hook, when=when)

    async def add_entry(
        self,
        node: str,
        *,
        kind: str = "mirror",
        source_ip: str | None = "192.0.2.9",
        retired: bool = False,
        host: str | None = None,
    ) -> int:
        async with write_tx(self.sm) as session:
            entry = EntryPoint(
                node_id=self.node_ids[node],
                kind=kind,
                label=f"{kind}-{node}",
                host=host or f"{kind}.{node}.example.com",
                port=443,
                tls_domain="tls.example.com",
                mirror_source_ip=source_ip if kind == "mirror" else None,
                created_at=T0,
                updated_at=T0,
                retired_at=T0 if retired else None,
            )
            session.add(entry)
            await session.flush()
            return entry.id

    async def put_setting(self, key: str, value_json: str) -> None:
        async with write_tx(self.sm) as session:
            await session.execute(
                text(
                    "INSERT INTO settings (key, value_json, updated_at, updated_by) "
                    "VALUES (:k, :v, :t, 'test') ON CONFLICT(key) DO UPDATE SET value_json = :v"
                ),
                {"k": key, "v": value_json, "t": T0},
            )

    # -- pollers -----------------------------------------------------------

    async def _ssh_probe(self, host: str, port: int) -> bool:
        self.ssh_calls.append((host, port))
        return self.ssh_answers.get(host, True)

    def fast(self, **kwargs: Any) -> FastPoller:
        kwargs.setdefault("ssh_probe", self._ssh_probe)
        return FastPoller(self.sm, self.pool, self.state, self.clock, **kwargs)

    def full(self, **kwargs: Any) -> FullPoller:
        return FullPoller(self.sm, self.pool, self.state, self.clock, **kwargs)

    # -- inspection --------------------------------------------------------

    async def rows(self, sql: str, **params: Any) -> list[dict[str, Any]]:
        async with self.sm() as session:
            result = await session.execute(text(sql), params)
            return [dict(row._mapping) for row in result]

    async def node_row(self, name: str) -> dict[str, Any]:
        (row,) = await self.rows("SELECT * FROM nodes WHERE id = :id", id=self.node_ids[name])
        return row

    async def setting(self, key: str) -> str | None:
        rows = await self.rows("SELECT value_json FROM settings WHERE key = :k", k=key)
        return None if not rows else str(rows[0]["value_json"])

    async def set_user_status(self, username: str, status: str) -> None:
        async with write_tx(self.sm) as session:
            user = (
                await session.execute(select(User).where(User.id == self.user_ids[username]))
            ).scalar_one()
            user.status = status

    async def set_node_status(self, name: str, status: str) -> None:
        async with write_tx(self.sm) as session:
            node = (
                await session.execute(select(Node).where(Node.id == self.node_ids[name]))
            ).scalar_one()
            node.status = status

    async def snapshot(self, *tables: str) -> dict[str, list[dict[str, Any]]]:
        return {t: await self.rows(f"SELECT * FROM {t} ORDER BY 1, 2") for t in tables}

    async def tick(self, poller: FastPoller, *, advance: int = 60) -> Any:
        """Move the clock on by ``advance`` seconds, then run the tick of the new minute."""
        self.clock.advance(advance)
        return await poller.run_tick()

    def stop_node(self, name: str) -> None:
        self.nodes[name].failures.down()

    async def aclose(self) -> None:
        await self.pool.close()


async def never_sleep(stop: asyncio.Event, timeout_s: float) -> bool:
    """A ``wait`` that returns at once (False: not stopped), for loops under a ``FakeClock``."""
    await asyncio.sleep(0)
    return stop.is_set()
