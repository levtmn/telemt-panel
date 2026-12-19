"""Helpers shared by the ``test_tick_writer*`` modules (plans, users, nodes, a tick feeder).

They live in a ``test_tick_writer_*`` file because that is the glob this package owns. The
helpers are exercised by every test of the package, so they have no tests of their own.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import insert, select, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from mtpanel.db.engine import write_tx
from mtpanel.db.models import Node, Plan, User
from mtpanel.domain.devices import DeviceSettings, DeviceTracker, TickResult
from mtpanel.domain.tick_writer import TickWriteResult, write_tick

SessionMaker = async_sessionmaker[AsyncSession]

#: 2026-10-07 12:00:00 Moscow time (09:00 UTC), a minute boundary in the middle of an MSK day.
T0 = int(datetime(2026, 10, 7, 9, 0, tzinfo=UTC).timestamp())
#: 2026-10-08 00:00:00 Moscow time (2026-10-07 21:00 UTC): the first instant of the next MSK day.
MSK_MIDNIGHT = int(datetime(2026, 10, 7, 21, 0, tzinfo=UTC).timestamp())
DAY = "2026-10-07"
NEXT_DAY = "2026-10-08"

NodeSets = Mapping[int, Mapping[int, frozenset[str]] | None]


async def add_plan(
    session: AsyncSession, *, code: str = "p2", devices: int | None = 2, now: int = T0
) -> int:
    result = await session.execute(
        insert(Plan)
        .values(
            code=code,
            name=f"plan {code}",
            kind="paid",
            devices=devices,
            period_unit="month",
            period_count=1,
            price_minor=0,
            is_active=True,
            created_at=now,
            updated_at=now,
        )
        .returning(Plan.id)
    )
    return int(result.scalar_one())


async def add_user(
    session: AsyncSession,
    username: str,
    plan_id: int | None,
    *,
    override: int | None = None,
    is_system: bool = False,
    now: int = T0,
    index: int = 1,
) -> int:
    result = await session.execute(
        insert(User)
        .values(
            username=username,
            display_name=username,
            is_system=is_system,
            status="active",
            plan_id=plan_id,
            devices_override=override,
            secret=f"{index:032x}",
            created_at=now,
            updated_at=now,
        )
        .returning(User.id)
    )
    return int(result.scalar_one())


async def add_node(session: AsyncSession, name: str = "node-a", *, index: int = 1) -> int:
    result = await session.execute(
        insert(Node)
        .values(
            name=name,
            status="active",
            public_ipv4=f"198.51.100.{index}",
            awg_ip=f"10.66.0.{index + 10}",
            tls_domain="www.example.com",
            created_at=T0,
            updated_at=T0,
        )
        .returning(Node.id)
    )
    return int(result.scalar_one())


async def add_users_bulk(
    session: AsyncSession, count: int, plan_id: int | None, *, prefix: str = "u"
) -> list[int]:
    rows: list[dict[str, Any]] = [
        {
            "username": f"{prefix}{i:05d}",
            "display_name": f"{prefix}{i:05d}",
            "is_system": False,
            "status": "active",
            "plan_id": plan_id,
            "secret": f"{i + 1:032x}",
            "created_at": T0,
            "updated_at": T0,
        }
        for i in range(count)
    ]
    result = await session.execute(insert(User).returning(User.id), rows)
    return [int(row[0]) for row in result]


async def user_ids(session: AsyncSession) -> dict[str, int]:
    rows = await session.execute(select(User.username, User.id))
    return dict(rows.tuples().all())


def presence_of(node_sets: NodeSets) -> dict[int, dict[int, dict[str, str]]]:
    """Presence for ``write_tick`` from tracker input: key text doubles as the address."""
    out: dict[int, dict[int, dict[str, str]]] = {}
    for node, users in node_sets.items():
        if users is None:
            continue
        out[node] = {user: {key: key for key in keys} for user, keys in users.items() if keys}
    return out


@dataclass
class Feeder:
    """Drives a tracker and the writer one minute at a time (one ``write_tx`` per tick)."""

    sm: SessionMaker
    t: int = T0
    tracker: DeviceTracker = field(default_factory=DeviceTracker)
    settings: DeviceSettings = field(default_factory=DeviceSettings)
    last_tick: TickResult | None = None

    async def feed(
        self,
        node_sets: NodeSets,
        *,
        presence: dict[int, dict[int, dict[str, str]]] | None = None,
        advance: int = 60,
    ) -> TickWriteResult:
        """Process the tick at the current instant, then move the clock on by ``advance``."""
        tick = self.tracker.observe_tick(self.t, node_sets)
        self.last_tick = tick
        async with write_tx(self.sm) as session:
            result = await write_tick(
                session,
                self.t,
                tick,
                presence=presence_of(node_sets) if presence is None else presence,
                settings=self.settings,
            )
        self.t += advance
        return result

    async def feed_many(self, node_sets: NodeSets, count: int) -> list[TickWriteResult]:
        return [await self.feed(node_sets) for _ in range(count)]

    def restart_worker(self) -> None:
        """A worker restart: the in-memory window is gone, the database stays."""
        self.tracker = DeviceTracker()


def keys(*names: str) -> frozenset[str]:
    return frozenset(names)


async def table_rows(sm: SessionMaker, table: str, order: str = "1") -> list[dict[str, Any]]:
    """Every row of ``table`` as a dict, read in a fresh read transaction."""
    async with sm() as session:
        result = await session.execute(text(f"SELECT * FROM {table} ORDER BY {order}"))
        return [dict(row._mapping) for row in result]


STATS_TABLES = {
    "ip_presence": "id",
    "device_runs": "user_id, start_ts",
    "user_live": "user_id",
    "user_daily": "user_id, day",
    "user_node_daily": "user_id, node_id, day",
    "node_daily": "node_id, day",
    "device_overages": "id",
    "traffic_cursor": "node_id, user_id",
    "settings": "key",
}


async def snapshot(sm: SessionMaker) -> dict[str, list[dict[str, Any]]]:
    """A copy of every table a tick or a traffic sample may touch."""
    return {name: await table_rows(sm, name, order) for name, order in STATS_TABLES.items()}


@dataclass(frozen=True)
class World:
    """A small installation: plans, users and two nodes."""

    sm: SessionMaker
    plan2: int
    plan_unlimited: int
    node_a: int
    node_b: int
    alice: int  # plan with 2 devices
    bob: int  # plan with 2 devices
    carol: int  # plan with no limit
    probe: int  # the _probe system user


async def make_world(sm: SessionMaker) -> World:
    async with write_tx(sm) as s:
        plan2 = await add_plan(s, code="p2", devices=2)
        unlimited = await add_plan(s, code="free", devices=None)
        node_a = await add_node(s, "node-a", index=1)
        node_b = await add_node(s, "node-b", index=2)
        alice = await add_user(s, "alice", plan2, index=1)
        bob = await add_user(s, "bob", plan2, index=2)
        carol = await add_user(s, "carol", unlimited, index=3)
        probe = await add_user(s, "_probe", None, is_system=True, index=4)
    return World(sm, plan2, unlimited, node_a, node_b, alice, bob, carol, probe)
