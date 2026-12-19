"""Volume: 1000 users and 365 days of ``user_daily`` rows must still answer in well under a second.

The data is inserted with bulk statements (not through the writers), then every statistics screen
is requested through the whole application: authentication, queries, template and JSON. The limit
is generous for the machine (``LIMIT_S``) but the *measured* times are printed (run with ``-s``)
and are what the package report quotes. The ranking of users over a year is the heavy read: with
the day index it takes about 0.9 s here (365k per-row lookups); ``stats_query.top_users`` reads the
table once in key order instead, and ``test_a_year_ranking_*`` pins that margin.
"""

from __future__ import annotations

import json
import time
from collections.abc import Awaitable, Callable
from datetime import date, timedelta
from typing import Any

import pytest
from sqlalchemy import insert, select

from mtpanel.db.engine import write_tx
from mtpanel.db.models import (
    DeviceOverage,
    DeviceRun,
    IpPresence,
    NodeDaily,
    User,
    UserDaily,
    UserLive,
    UserNodeDaily,
)
from mtpanel.domain import stats_query
from mtpanel.timeutil import expiry_date
from tests.integration.ui_stats.conftest import Ui
from tests.integration.ui_stats.seed import GIB, World, put_setting

pytestmark = pytest.mark.slow

USERS = 1000
DAYS = 365
LIMIT_S = 1.0
#: A year of the ranking must stay clearly under the limit (measured about 0.05-0.1 s).
RANKING_LIMIT_S = 0.35
CHUNK = 40_000


async def bulk(s: Any, model: Any, rows: list[dict[str, Any]]) -> None:
    for start in range(0, len(rows), CHUNK):
        await s.execute(insert(model), rows[start : start + CHUNK])


async def seed_volume(ui: Ui, world: World) -> list[int]:
    """1000 users, 365 daily rows each, two nodes, a month of runs and addresses, 600 online."""
    now = world.now
    today = expiry_date(now)
    n1, n2 = world.node_ids["node-1"], world.node_ids["node-2"]
    plan = world.plan_ids["m1d2"]
    async with write_tx(ui.env.sm) as s:
        await put_setting(s, "stats.last_tick", world.last_tick, now)
        await put_setting(s, "worker.heartbeat", now - 10, now)
        await bulk(
            s,
            User,
            [
                {
                    "username": f"vol{i:04d}",
                    "display_name": f"Объём {i}",
                    "is_system": False,
                    "status": "active",
                    "plan_id": plan,
                    "secret": "00112233445566778899aabbccddeeff",
                    "created_at": now,
                    "updated_at": now,
                    "category": ("друзья", "коллеги", "семья")[i % 3],
                }
                for i in range(USERS)
            ],
        )
        found = await s.execute(select(User.id).where(User.username.like("vol%")).order_by(User.id))
        ids = [int(i) for i in found.scalars()]
        days = [(today - timedelta(days=d)).isoformat() for d in range(DAYS)]
        await bulk(
            s,
            UserDaily,
            [
                {
                    "user_id": uid,
                    "day": day,
                    "bytes": (uid * 7919 + d * 104729) % (3 * GIB) + 1,
                    "active_minutes": 300,
                    "max_instant": 2,
                    "max_sustained": 2,
                    "allowed_devices": 2,
                    "minutes_over": 0,
                    "distinct_ips": 2,
                    "partial_minutes": 1 if d % 50 == 0 else 0,
                }
                for uid in ids
                for d, day in enumerate(days)
            ],
        )
        await bulk(
            s,
            NodeDaily,
            [
                {
                    "node_id": node,
                    "day": day,
                    "bytes": 400 * GIB,
                    "polls_ok": 1440,
                    "polls_failed": 0,
                    "restarts": 0,
                }
                for node in (n1, n2)
                for day in days
            ],
        )
        await bulk(
            s,
            UserNodeDaily,
            [
                {
                    "user_id": uid,
                    "node_id": node,
                    "day": days[0],
                    "bytes": GIB,
                    "active_minutes": 100,
                    "max_ips": 2,
                    "max_connections": 3,
                }
                for uid in ids
                for node in (n1, n2)
            ],
        )
        runs = []
        presence = []
        for k, uid in enumerate(ids):
            for r in range(150):  # about five runs a day for 30 days
                start = now - 30 * 86400 + r * 17_000 + k
                runs.append(
                    {
                        "user_id": uid,
                        "start_ts": start,
                        "end_ts": start + 1200,
                        "count": 1 + r % 3,
                        "partial": 1 if r % 40 == 0 else 0,
                    }
                )
            for p in range(100):
                ip = f"10.{k % 250}.{p % 250}.{(k * 7 + p) % 250 + 1}"
                presence.append(
                    {
                        "user_id": uid,
                        "node_id": n1 if p % 2 else n2,
                        "ip": ip,
                        "ip_key": ip,
                        "first_seen": now - 30 * 86400 + p * 20_000,
                        "last_seen": now - 30 * 86400 + p * 20_000 + 3000,
                        "ticks": 40,
                    }
                )
        await bulk(s, DeviceRun, runs)
        await bulk(s, IpPresence, presence)
        await bulk(
            s,
            DeviceOverage,
            [
                {
                    "user_id": ids[i % USERS],
                    "started_at": now - (i + 1) * 5000,
                    "ended_at": None if i < 40 else now - (i + 1) * 5000 + 4000,
                    "allowed": 2,
                    "max_sustained": 3,
                }
                for i in range(5000)
                if i < 40 or ids[i % USERS] not in ids[:40]
            ],
        )
        await bulk(
            s,
            UserLive,
            [
                {
                    "user_id": uid,
                    "ts": world.last_tick,
                    "ip_count": 1 + uid % 3,
                    "sustained": uid % 4,
                    "ips_json": json.dumps({"10.0.0.1": [n1]}),
                    "per_node_json": json.dumps({str(n1): 1}),
                    "connections": 3,
                }
                for uid in ids[:600]
            ],
        )
    return ids


async def timed(label: str, call: Callable[[], Awaitable[Any]], timings: dict[str, float]) -> Any:
    started = time.perf_counter()
    response = await call()
    timings[label] = time.perf_counter() - started
    return response


async def test_everything_answers_in_well_under_a_second_at_1000_users_and_a_year(
    ui: Ui, empty_world: World
) -> None:
    ids = await seed_volume(ui, empty_world)
    base = f"/users/{ids[500]}/stats"
    cases: dict[str, str] = {
        "/traffic?days=365": "/traffic?days=365",
        "/traffic?days=90": "/traffic?days=90",
        "/traffic?days=30": "/traffic?days=30",
        "/traffic?days=7": "/traffic?days=7",
        "/traffic/data/daily?days=365": "/traffic/data/daily?days=365",
        "/devices": "/devices",
        "/devices?q=vol05": "/devices?q=vol05",
        "user stats fragment": base,
        "devices.json?hours=168": f"{base}/devices.json?hours=168",
        "devices.json?hours=24": f"{base}/devices.json?hours=24",
        "traffic.json?days=365": f"{base}/traffic.json?days=365",
    }
    timings: dict[str, float] = {}
    for label, url in cases.items():
        await ui.get(url, headers={"HX-Request": "true"})  # warm the page cache and the engine

        async def request(url: str = url) -> Any:
            return await ui.get(url)

        response = await timed(label, request, timings)
        assert response.status_code == 200, (label, response.status_code)
    for label, seconds in timings.items():
        print(f"PERF {label:32s} {seconds * 1000:7.1f} ms")
    slow = {label: round(seconds, 3) for label, seconds in timings.items() if seconds > LIMIT_S}
    assert slow == {}, slow
    # the long periods were the slow ones: they must keep a wide margin, not just pass
    assert timings["/traffic?days=365"] < 0.6, timings["/traffic?days=365"]


async def test_a_year_ranking_reads_the_table_once_and_stays_well_under_the_limit(
    ui: Ui, empty_world: World
) -> None:
    await seed_volume(ui, empty_world)
    last = expiry_date(empty_world.now)
    first = last - timedelta(days=DAYS - 1)
    async with ui.env.sm() as s:
        await stats_query.top_users(s, first=first, last=last)  # warm
        started = time.perf_counter()
        ranking = await stats_query.top_users(s, first=first, last=last)
        elapsed = time.perf_counter() - started
    print(f"PERF top_users 365 days            {elapsed * 1000:7.1f} ms")
    assert len(ranking) == 20
    assert ranking == sorted(ranking, key=lambda t: -t.bytes)
    assert elapsed < RANKING_LIMIT_S, elapsed


async def test_the_numbers_are_right_at_volume(ui: Ui, empty_world: World) -> None:
    """Speed is worthless if the answer is wrong: a year of one user adds up."""
    world = empty_world
    ids = await seed_volume(ui, world)
    uid = ids[10]
    body = (await ui.get(f"/users/{uid}/stats/traffic.json?days=365")).json()
    expected = sum((uid * 7919 + d * 104729) % (3 * GIB) + 1 for d in range(DAYS))
    assert sum(body["series"][0]["values"]) == expected
    assert len(body["partial"]) == 8  # d = 0, 50, ..., 350
    top = await ui.get("/traffic?days=365")
    assert top.status_code == 200
    day: date = expiry_date(world.now)
    assert f"{day:%d.%m.%Y}" in top.text
