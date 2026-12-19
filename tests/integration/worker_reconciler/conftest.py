# ruff: noqa: F401, F811  (fixtures are used by name)
"""A small world for the reconciler tests: panel database, fake telemt nodes, pool, reconciler.

``World`` wires the pieces the way the worker does. The panel side is driven through the real
domain functions (``users.create_user``, ``set_expiry``, ``set_status``, ``soft_delete_user``,
``rotate_secret``), so ``rev`` and the ``node_user_state`` rows behave as in production; the node
side is :class:`~tests.integration.fake_telemt.node.FakeNode`. Everything runs on one
:class:`~mtpanel.timeutil.FakeClock`: nothing sleeps, ``World.settle`` advances virtual time by the
reconciler's period between passes.

Secrets are obviously fake: user secrets are ``f"{n:032x}"`` and the nodes' ``auth_header`` is
``fake-auth-<name>``.
"""

from __future__ import annotations

import shutil
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path
from typing import Any

import httpx
import pytest
import pytest_asyncio
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from mtpanel.crypto import SecretBox
from mtpanel.db.engine import make_engine, make_sessionmaker, write_tx
from mtpanel.db.models import Node, Plan, User
from mtpanel.domain import users as users_domain
from mtpanel.domain.guard import MassChangeGuard
from mtpanel.domain.nodes import api_auth_context, ensure_node_user_states
from mtpanel.domain.sync_runtime import SyncRuntime
from mtpanel.telemt.client import ClientTimeouts
from mtpanel.timeutil import FakeClock, to_telemt_rfc3339
from mtpanel.worker.clients import NodeClientPool, node_base_url
from mtpanel.worker.reconciler import ReconcilePassReport, Reconciler
from mtpanel.worker.state import WorkerState
from tests.integration.fake_telemt.fixtures import fake_clock, fake_node
from tests.integration.fake_telemt.node import FakeNode, make_node

SessionMaker = async_sessionmaker[AsyncSession]

BOX_KEY = bytes(range(32))
#: The fake clock's first instant, 2026-01-01T00:00:00Z.
T0 = 1767225600
ACTOR = "admin:1"
PERIOD_S = 2


def secret_of(index: int) -> str:
    """The fake 32-hex secret of the ``index``-th user."""
    return f"{index:032x}"


class CountingTransport(httpx.AsyncBaseTransport):
    """Delegates to a fake node's transport and records ``(method, path)`` of every request."""

    def __init__(self, inner: httpx.AsyncBaseTransport) -> None:
        self._inner = inner
        self.calls: list[tuple[str, str]] = []

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        self.calls.append((request.method, request.url.path))
        return await self._inner.handle_async_request(request)

    async def aclose(self) -> None:  # the fake node owns the real transport
        return None


@dataclass
class World:
    """Panel DB + fake nodes + pool + reconciler on one clock."""

    sm: SessionMaker
    clock: FakeClock
    factory: Callable[..., FakeNode]
    box: SecretBox = field(default_factory=lambda: SecretBox(BOX_KEY))
    state: WorkerState = field(default_factory=WorkerState)
    runtime: SyncRuntime = field(default_factory=SyncRuntime)
    nodes: dict[str, FakeNode] = field(default_factory=dict)
    node_ids: dict[str, int] = field(default_factory=dict)
    user_ids: dict[str, int] = field(default_factory=dict)
    transports: dict[str, httpx.AsyncBaseTransport] = field(default_factory=dict)
    counters: dict[str, CountingTransport] = field(default_factory=dict)
    plan_id: int | None = None
    timeouts: ClientTimeouts | None = None
    pool: NodeClientPool = field(init=False)
    reconciler: Reconciler = field(init=False)

    def __post_init__(self) -> None:
        self.pool = NodeClientPool(
            self.box, transport_factory=self.transports.get, timeouts=self.timeouts
        )
        self.reconciler = self.make_reconciler()

    def with_timeouts(self, total: float) -> None:
        """Rebuild the pool and the reconciler with short client deadlines (hang tests)."""
        self.timeouts = ClientTimeouts(
            connect=total, read=total, write=total, pool=total, total=total
        )
        self.pool = NodeClientPool(
            self.box, transport_factory=self.transports.get, timeouts=self.timeouts
        )
        self.reconciler = self.make_reconciler()

    def make_reconciler(self, **kwargs: Any) -> Reconciler:
        kwargs.setdefault("rand", lambda: 0.5)  # exact backoff values, no jitter
        return Reconciler(self.sm, self.pool, self.state, self.clock, self.runtime, **kwargs)

    # -- building the world ------------------------------------------------

    async def add_node(
        self,
        name: str,
        *,
        mode: str = "managed",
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
                mode=mode,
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
        counter = CountingTransport(fake.transport)
        self.counters[name] = counter
        self.transports[node_base_url(awg_ip, 9091)] = counter
        return fake

    async def _plan(self, session: AsyncSession) -> int:
        if self.plan_id is None:
            plan = Plan(
                code="p",
                name="plan",
                kind="paid",
                devices=2,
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
        return self.plan_id

    async def create_user(
        self,
        username: str,
        *,
        expires_on: date | None = None,
        secret: str | None = None,
        on_nodes: bool | list[str] = False,
    ) -> int:
        """A user through ``users.create_user`` (``rev = 1``, one dirty row per node).

        ``on_nodes`` pre-seeds the same user on the fake nodes (``True``: all), as if the node
        already held it.
        """
        index = len(self.user_ids) + 1
        value = secret or secret_of(index)
        async with write_tx(self.sm) as session:
            plan_id = await self._plan(session)
            user = await users_domain.create_user(
                session,
                actor=ACTOR,
                username=username,
                display_name=username,
                plan_id=plan_id,
                expires_on=expires_on,
                secret=value,
                clock=self.clock,
            )
            user_id = user.id
            expires_at = user.expires_at
        self.user_ids[username] = user_id
        names = list(self.nodes) if on_nodes is True else ([] if on_nodes is False else on_nodes)
        for name in names:
            self.put_on_node(name, username, secret=value, expires_at=expires_at)
        return user_id

    async def create_users(self, count: int, *, prefix: str = "u", **kwargs: Any) -> list[int]:
        return [await self.create_user(f"{prefix}{i:04d}", **kwargs) for i in range(count)]

    async def add_probe(self, *, on_nodes: bool = True) -> int:
        """The hidden system user ``_probe`` (a node must never be left without a user)."""
        index = len(self.user_ids) + 1
        value = secret_of(index)
        async with write_tx(self.sm) as session:
            user = User(
                username="_probe",
                display_name="probe",
                is_system=True,
                status="active",
                plan_id=None,
                secret=value,
                created_at=T0,
                updated_at=T0,
            )
            session.add(user)
            await session.flush()
            user_id = user.id
            await ensure_node_user_states(session, user_ids=[user_id])
        self.user_ids["_probe"] = user_id
        if on_nodes:
            for name in self.nodes:
                self.put_on_node(name, "_probe", secret=value, max_tcp_conns=16, max_unique_ips=2)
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

    # -- panel-side events -------------------------------------------------

    async def edit(self, work: Callable[[AsyncSession], Awaitable[Any]]) -> Any:
        """Run ``work(session)`` in one ``write_tx`` (domain functions take the session)."""
        async with write_tx(self.sm) as session:
            return await work(session)

    async def set_expiry(self, username: str, on: date | None) -> None:
        await self.edit(
            lambda s: users_domain.set_expiry(
                s, self.user_ids[username], actor=ACTOR, expires_on=on, clock=self.clock
            )
        )

    async def set_status(self, username: str, status: str, reason: str | None = None) -> None:
        await self.edit(
            lambda s: users_domain.set_status(
                s,
                self.user_ids[username],
                actor=ACTOR,
                status=status,
                reason=reason,
                clock=self.clock,
            )
        )

    async def delete_user(self, username: str) -> None:
        await self.edit(
            lambda s: users_domain.soft_delete_user(
                s, self.user_ids[username], actor=ACTOR, clock=self.clock
            )
        )

    async def rotate(self, username: str, secret: str | None = None) -> None:
        await self.edit(
            lambda s: users_domain.rotate_secret(
                s, self.user_ids[username], actor=ACTOR, secret=secret, clock=self.clock
            )
        )

    async def set_node(self, name: str, **values: Any) -> None:
        async with write_tx(self.sm) as session:
            node = (
                await session.execute(select(Node).where(Node.id == self.node_ids[name]))
            ).scalar_one()
            for key, value in values.items():
                setattr(node, key, value)

    async def put_setting(self, key: str, value_json: str) -> None:
        async with write_tx(self.sm) as session:
            await session.execute(
                text(
                    "INSERT INTO settings (key, value_json, updated_at, updated_by) "
                    "VALUES (:k, :v, :t, 'test') ON CONFLICT(key) DO UPDATE SET value_json = :v"
                ),
                {"k": key, "v": value_json, "t": T0},
            )

    # -- running ---------------------------------------------------------------------------

    async def run_pass(self) -> ReconcilePassReport:
        return await self.reconciler.run_pass()

    async def settle(
        self, *, max_passes: int = 60, period: int = PERIOD_S, reconciler: Reconciler | None = None
    ) -> list[ReconcilePassReport]:
        """Run passes, advancing virtual time ``period`` s between them, until none is dirty.

        "Dirty" here means a pass that selected nothing; the clock is advanced after every pass.
        """
        runner = reconciler or self.reconciler
        reports: list[ReconcilePassReport] = []
        for _ in range(max_passes):
            report = await runner.run_pass()
            reports.append(report)
            held = runner.held_nodes(self.clock.now())
            if report.blocked is not None or (report.selected == 0 and not held):
                break
            self.clock.advance(period)
        return reports

    # -- inspection ------------------------------------------------------------------------

    async def rows(self, sql: str, **params: Any) -> list[dict[str, Any]]:
        async with self.sm() as session:
            result = await session.execute(text(sql), params)
            return [dict(row._mapping) for row in result]

    async def state_row(self, node: str, username: str) -> dict[str, Any]:
        (row,) = await self.rows(
            "SELECT * FROM node_user_state WHERE node_id = :n AND user_id = :u",
            n=self.node_ids[node],
            u=self.user_ids[username],
        )
        return row

    async def user_row(self, username: str) -> dict[str, Any]:
        (row,) = await self.rows("SELECT * FROM users WHERE id = :u", u=self.user_ids[username])
        return row

    async def node_row(self, name: str) -> dict[str, Any]:
        (row,) = await self.rows("SELECT * FROM nodes WHERE id = :id", id=self.node_ids[name])
        return row

    async def dirty(self) -> list[tuple[str, str]]:
        """``(node, user)`` names with ``applied_rev < rev``."""
        rows = await self.rows(
            "SELECT n.name AS node, u.username AS user FROM node_user_state s "
            "JOIN users u ON u.id = s.user_id JOIN nodes n ON n.id = s.node_id "
            "WHERE s.applied_rev < u.rev ORDER BY n.name, u.username"
        )
        return [(r["node"], r["user"]) for r in rows]

    async def audit_actions(self) -> list[str]:
        return [r["action"] for r in await self.rows("SELECT action FROM audit_log ORDER BY id")]

    def mutations(self, node: str) -> list[tuple[str, str]]:
        """``(method, path)`` of the non-GET requests the fake node's application received."""
        return [(r.method, r.path) for r in self.nodes[node].requests if r.method != "GET"]

    def requests(self, node: str) -> list[tuple[str, str]]:
        return [(r.method, r.path) for r in self.nodes[node].requests]

    def user_on(self, node: str, username: str) -> dict[str, Any]:
        """The node's own view (``UserInfo`` JSON) of a user; raises when the node lacks it."""
        return self.nodes[node].state.get_user(username)

    def usernames_on(self, node: str) -> list[str]:
        return list(self.nodes[node].state.usernames)

    async def aclose(self) -> None:
        await self.pool.close()


@pytest_asyncio.fixture
async def world(
    sessionmaker: SessionMaker,
    fake_clock: FakeClock,
    fake_node: Callable[..., FakeNode],
) -> AsyncIterator[World]:
    w = World(sessionmaker, fake_clock, fake_node)
    try:
        yield w
    finally:
        await w.aclose()


@pytest.fixture
def template_db(_template_db: Path) -> Path:
    """The migrated template database (a file to copy for a fresh database per example)."""
    return _template_db


@asynccontextmanager
async def scratch_world(
    template: Path, workdir: Path, name: str = "scratch"
) -> AsyncIterator[World]:
    """A world on a fresh copy of the template database (for hypothesis examples)."""
    path = workdir / f"{name}.db"
    shutil.copy(template, path)
    engine = make_engine(path)
    clock = FakeClock(T0)
    nodes: list[FakeNode] = []

    def factory(node_name: str, **kwargs: Any) -> FakeNode:
        node = make_node(node_name, clock, **kwargs)
        nodes.append(node)
        return node

    world = World(make_sessionmaker(engine), clock, factory)
    try:
        yield world
    finally:
        for node in nodes:
            await node.aclose()
        await world.aclose()
        await engine.dispose()
