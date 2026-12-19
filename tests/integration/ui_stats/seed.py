"""Hand-built statistics for the stats UI tests (no screen is tested against its own formulas).

``make_world`` creates plans, two nodes and a handful of users through the domain layer (fixed fake
secrets, so a test can assert that one never appears on a statistics page); ``seed_stats`` then
inserts rows straight into the statistics tables with numbers a test can compute by hand. The clock
is the harness' ``FakeClock`` (``2026-01-01T00:00:00Z``, i.e. 03:00 on 2026-01-01 in Moscow); the
last applied tick is one minute old and the worker's heartbeat ten seconds old, so "fresh".

Who is who (``allowed`` = devices_override or the plan's devices):

=========  =======  ================================================================
user       allowed  statistics
=========  =======  ================================================================
alice      2        online, sustained 3 (over); open episode; 4 addresses; runs; 10 days
bob        2        online, sustained 1; closed episode (acknowledged, with a note)
carol      5        online, sustained undefined ("считается"); old closed episode
dave       none     online, sustained 4 (no limit)
erin       2        no statistics at all
frank      2        soft deleted; online row, closed episode, traffic
mallory    2        hostile texts everywhere; online, sustained 3; open episode
_probe     none     system user: online row, presence, huge traffic (never listed)
=========  =======  ================================================================
"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import timedelta
from pathlib import Path
from typing import Any, Final

from sqlalchemy import event, insert, update
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from mtpanel.db.engine import write_tx
from mtpanel.db.models import (
    DeviceOverage,
    DeviceRun,
    IpPresence,
    Node,
    NodeDaily,
    Setting,
    User,
    UserDaily,
    UserLive,
    UserNodeDaily,
)
from mtpanel.db.seed import ensure_system_plans
from mtpanel.domain import nodes, plans, users
from mtpanel.timeutil import expiry_date
from tests.unit.test_web_harness import WebEnv

SECRETS: Final = {
    "alice": "00112233445566778899aabbccddeeff",
    "bob": "ffeeddccbbaa99887766554433221100",
    "carol": "0123456789abcdef0123456789abcdef",
    "dave": "fedcba9876543210fedcba9876543210",
    "erin": "a1b2c3d4e5f60718293a4b5c6d7e8f90",
    "frank": "1f2e3d4c5b6a79880918273645546372",
    "mallory": "5a5a5a5a6b6b6b6b7c7c7c7c8d8d8d8d",
}
ALL_SECRETS: Final = tuple(SECRETS.values())
XSS: Final = '"><script>alert(1)</script><img src=x onerror=alert(2)>'
XSS_MARKERS: Final = ("<script>alert(1)", "<img src=x onerror")
GIB: Final = 1024**3
MIB: Final = 1024**2
DAY: Final = 86_400


@dataclass
class World:
    now: int
    last_tick: int
    plan_ids: dict[str, int]
    node_ids: dict[str, int]
    user_ids: dict[str, int]
    episode_ids: dict[str, int] = field(default_factory=dict)
    today: str = ""

    def day(self, back: int) -> str:
        """The Moscow day ``back`` days before today as ``YYYY-MM-DD``."""
        day: str = (expiry_date(self.now) - timedelta(days=back)).isoformat()
        return day


async def put_setting(s: AsyncSession, key: str, value: Any, now: int) -> None:
    existing = await s.get(Setting, key)
    text = json.dumps(value)
    if existing is None:
        s.add(Setting(key=key, value_json=text, updated_at=now, updated_by="worker"))
    else:
        existing.value_json = text
        existing.updated_at = now


def new_user(username: str, *, plan_id: int | None, now: int, **extra: Any) -> User:
    """A user row inserted without the domain layer (bulk data, system user)."""
    values: dict[str, Any] = {
        "username": username,
        "display_name": username,
        "is_system": False,
        "status": "active",
        "plan_id": plan_id,
        "secret": SECRETS["alice"],
        "created_at": now,
        "updated_at": now,
    }
    values.update(extra)
    return User(**values)


async def make_world(env: WebEnv, *, stats: bool = True) -> World:
    clock = env.clock
    now = clock.now()
    async with write_tx(env.sm) as s:
        await ensure_system_plans(s, now=now)
        made = {}
        for code, name, kind, devices, unit, count in (
            ("m1d2", "Месяц, 2 устройства", "paid", 2, "month", 1),
            ("m3d3", "3 месяца, 3 устройства", "paid", 3, "month", 3),
            ("free", "Бесплатный", "free", None, None, None),
            ("evil", f"План {XSS}", "paid", 2, "month", 1),
        ):
            made[code] = await plans.create_plan(
                s,
                actor="cli",
                code=code,
                name=name,
                kind=kind,
                devices=devices,
                period_unit=unit,
                period_count=count,
                price_minor=0,
                clock=clock,
            )
        node_ids: dict[str, int] = {}
        for name, awg, host in (
            ("node-1", "10.66.0.11", "a.example.com"),
            ("node-2", "10.66.0.12", "b.example.com"),
        ):
            node = await nodes.create_node(
                s,
                actor="cli",
                name=name,
                public_ipv4="93.184.216.34" if name == "node-1" else "1.1.1.1",
                awg_ip=awg,
                tls_domain=host,
                settings=env.settings,
                clock=clock,
            )
            node_ids[name] = node.id
        spec: tuple[tuple[str, str, str, dict[str, Any]], ...] = (
            ("alice", "Алиса Иванова", "m1d2", {"category": "друзья"}),
            ("bob", "Боб Петров", "m1d2", {"category": "коллеги"}),
            ("carol", "Кэрол Смит", "m3d3", {"devices_override": 5, "category": "друзья"}),
            ("dave", "Дэйв Дымов", "free", {}),
            ("erin", "Эрин", "m1d2", {"category": "семья"}),
            ("frank", "Франк", "m1d2", {}),
            ("mallory", XSS, "evil", {"category": XSS[:60], "notes": XSS}),
        )
        user_ids: dict[str, int] = {}
        for username, display, plan_code, extra in spec:
            user = await users.create_user(
                s,
                actor="cli",
                username=username,
                display_name=display,
                plan_id=made[plan_code].id,
                secret=SECRETS[username],
                clock=clock,
                **extra,
            )
            user_ids[username] = user.id
        await users.soft_delete_user(s, user_ids["frank"], actor="cli", clock=clock)
        probe = new_user("_probe", plan_id=None, now=now, is_system=True)
        s.add(probe)
        await s.flush()
        user_ids["_probe"] = probe.id
    world = World(
        now=now,
        last_tick=now - 60,
        plan_ids={code: plan.id for code, plan in made.items()},
        node_ids=node_ids,
        user_ids=user_ids,
        today=expiry_date(now).isoformat(),
    )
    if stats:
        await seed_stats(env.sm, world)
    return world


async def seed_stats(sm: async_sessionmaker[AsyncSession], w: World) -> None:
    now = w.now
    u = w.user_ids
    n1, n2 = w.node_ids["node-1"], w.node_ids["node-2"]
    async with write_tx(sm) as s:
        await put_setting(s, "stats.last_tick", w.last_tick, now)
        await put_setting(s, "worker.heartbeat", now - 10, now)
        await s.execute(update(Node).values(last_full_poll_ok_at=now - 120))

        def live(
            name: str, ips: dict[str, list[int]], per_node: dict[int, int], sustained: int | None
        ) -> UserLive:
            return UserLive(
                user_id=u[name],
                ts=w.last_tick,
                ip_count=len(ips),
                sustained=sustained,
                ips_json=json.dumps(ips, sort_keys=True),
                per_node_json=json.dumps({str(k): v for k, v in per_node.items()}),
                connections=None,
            )

        s.add_all(
            [
                live(
                    "alice",
                    {"198.51.100.1": [n1], "198.51.100.2": [n1], "198.51.100.3": [n2]},
                    {n1: 2, n2: 1},
                    3,
                ),
                live("bob", {"198.51.100.1": [n1]}, {n1: 1}, 1),
                live("carol", {"198.51.100.2": [n1], "198.51.100.9": [n2]}, {n1: 1, n2: 1}, None),
                live("dave", {"203.0.113.5": [n2]}, {n2: 1}, 4),
                live("frank", {"203.0.113.6": [n1]}, {n1: 1}, 1),
                live("mallory", {"192.0.2.1": [n1], "192.0.2.2": [n2]}, {n1: 1, n2: 1}, 3),
                live("_probe", {"203.0.113.77": [n1]}, {n1: 1}, 1),
            ]
        )
        episodes = {
            "alice_open": DeviceOverage(
                user_id=u["alice"], started_at=now - 3600, allowed=2, max_sustained=3
            ),
            "mallory_open": DeviceOverage(
                user_id=u["mallory"],
                started_at=now - 1800,
                allowed=2,
                max_sustained=3,
                acknowledged_at=now - 600,
                note=XSS,
            ),
            "bob_closed": DeviceOverage(
                user_id=u["bob"],
                started_at=now - DAY,
                ended_at=now - 80_000,
                allowed=2,
                max_sustained=4,
                acknowledged_at=now - 79_000,
                note="проверено",
            ),
            "carol_old": DeviceOverage(
                user_id=u["carol"],
                started_at=now - 41 * DAY,
                ended_at=now - 40 * DAY,
                allowed=3,
                max_sustained=4,
            ),
            "frank_closed": DeviceOverage(
                user_id=u["frank"],
                started_at=now - 5 * DAY,
                ended_at=now - 5 * DAY + 7200,
                allowed=2,
                max_sustained=3,
            ),
        }
        s.add_all(episodes.values())
        await s.flush()
        w.episode_ids = {name: ep.id for name, ep in episodes.items()}
        # device runs of alice: one that began before the 24 h window, then two inside it
        s.add_all(
            [
                DeviceRun(
                    user_id=u["alice"],
                    start_ts=now - 25 * 3600,
                    end_ts=now - 23 * 3600,
                    count=1,
                    partial=False,
                ),
                DeviceRun(
                    user_id=u["alice"],
                    start_ts=now - 7200,
                    end_ts=now - 3660,
                    count=2,
                    partial=False,
                ),
                DeviceRun(
                    user_id=u["alice"], start_ts=now - 3600, end_ts=now - 120, count=3, partial=True
                ),
            ]
        )

        def seen(
            name: str, node: int, ip: str, key: str, first: int, last: int, ticks: int = 10
        ) -> IpPresence:
            return IpPresence(
                user_id=u[name],
                node_id=node,
                ip=ip,
                ip_key=key,
                first_seen=first,
                last_seen=last,
                ticks=ticks,
            )

        v6 = "2001:db8:0:1:aaaa::1"
        s.add_all(
            [
                seen("alice", n1, "198.51.100.1", "198.51.100.1", now - 7200, now - 60, 100),
                seen(
                    "alice",
                    n1,
                    "198.51.100.1",
                    "198.51.100.1",
                    now - 5 * DAY,
                    now - 5 * DAY + 600,
                    11,
                ),
                seen("alice", n1, "198.51.100.2", "198.51.100.2", now - 3600, now - 60, 60),
                seen("alice", n2, "198.51.100.3", "198.51.100.3", now - 3600, now - 60, 60),
                seen("alice", n2, v6, "2001:db8:0:1::/64", now - DAY, now - DAY + 60, 2),
                seen(
                    "alice",
                    n1,
                    "203.0.113.9",
                    "203.0.113.9",
                    now - 40 * DAY,
                    now - 40 * DAY + 60,
                    2,
                ),
                seen("bob", n1, "198.51.100.1", "198.51.100.1", now - 500, now - 100),
                seen("dave", n2, "198.51.100.1", "198.51.100.1", now - 2 * DAY, now - 2 * DAY + 60),
                seen(
                    "frank", n1, "198.51.100.1", "198.51.100.1", now - 3 * DAY, now - 3 * DAY + 60
                ),
                seen("_probe", n1, "198.51.100.1", "198.51.100.1", now - 100, now - 60),
                seen("carol", n1, "198.51.100.2", "198.51.100.2", now - 3600, now - 60),
            ]
        )
        # daily rows: today and nine days back; day 5 is a gap (no rows), day 3 had failed polls
        per_day = {
            "alice": GIB,
            "bob": 3 * GIB,
            "carol": 2 * GIB,
            "dave": 512 * MIB,
            "frank": 4 * GIB,
            "mallory": 100 * MIB,
            "_probe": 10 * GIB,
        }
        daily: list[dict[str, Any]] = []
        for back in range(10):
            if back == 5:
                continue
            for name, size in per_day.items():
                today = back == 0
                daily.append(
                    {
                        "user_id": u[name],
                        "day": w.day(back),
                        "bytes": size if not (today and name == "alice") else 5_000_000,
                        "active_minutes": 166 if today else 600,
                        "max_instant": 3 if name == "alice" else 1,
                        "max_sustained": 3 if name == "alice" else 1,
                        "allowed_devices": 2,
                        "minutes_over": 36 if (today and name == "alice") else 0,
                        "distinct_ips": 3 if name == "alice" else 1,
                        "partial_minutes": (
                            1 if (today and name == "alice") else 5 if back == 3 else 0
                        ),
                    }
                )
        await s.execute(insert(UserDaily), daily)
        await s.execute(
            insert(UserNodeDaily),
            [
                {
                    "user_id": u["alice"],
                    "node_id": n1,
                    "day": w.today,
                    "bytes": 3_000_000,
                    "active_minutes": 100,
                    "max_ips": 2,
                    "max_connections": 4,
                },
                {
                    "user_id": u["alice"],
                    "node_id": n2,
                    "day": w.today,
                    "bytes": 2_000_000,
                    "active_minutes": 66,
                    "max_ips": 1,
                    "max_connections": 2,
                },
            ],
        )
        node_rows: list[dict[str, Any]] = []
        for back in range(10):
            if back == 5:
                continue
            node_rows.append(
                {
                    "node_id": n1,
                    "day": w.day(back),
                    "bytes": 12 * GIB,
                    "max_users_online": 5,
                    "max_ips_online": 9,
                    "max_connections": 20,
                    "polls_ok": 1440,
                    "polls_failed": 0,
                    "restarts": 0,
                }
            )
            node_rows.append(
                {
                    "node_id": n2,
                    "day": w.day(back),
                    "bytes": 8 * GIB + 612 * MIB,
                    "max_users_online": 4,
                    "max_ips_online": 7,
                    "max_connections": 12,
                    "polls_ok": 1428 if back == 3 else 1440,
                    "polls_failed": 12 if back == 3 else 0,
                    "restarts": 0,
                }
            )
        await s.execute(insert(NodeDaily), node_rows)


# --- query plans --------------------------------------------------------------------------------


@contextmanager
def capture_selects(engine: AsyncEngine) -> Iterator[list[tuple[str, tuple[Any, ...]]]]:
    """Collect every ``SELECT`` (statement, parameters) the engine executes inside the block."""
    captured: list[tuple[str, tuple[Any, ...]]] = []

    def listener(
        conn: Any, cursor: Any, statement: str, parameters: Any, context: Any, executemany: bool
    ) -> None:
        if statement.lstrip().upper().startswith(("SELECT", "WITH")):
            captured.append((statement, tuple(parameters)))

    event.listen(engine.sync_engine, "before_cursor_execute", listener)
    try:
        yield captured
    finally:
        event.remove(engine.sync_engine, "before_cursor_execute", listener)


def query_plans(db_path: Path, captured: list[tuple[str, tuple[Any, ...]]]) -> list[str]:
    """``EXPLAIN QUERY PLAN`` detail lines of every captured statement, on the same database."""
    lines: list[str] = []
    with sqlite3.connect(db_path) as conn:
        for statement, parameters in captured:
            for row in conn.execute("EXPLAIN QUERY PLAN " + statement, parameters):
                lines.append(str(row[3]))
    return lines
