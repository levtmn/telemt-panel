"""Processing budget: 1000 users on 3 nodes must take well under 2 s per tick (design 14, M2).

The wall clock is used here on purpose (a budget is a statement about elapsed time); the logic
itself is driven by explicit tick instants.
"""

from __future__ import annotations

import time
from collections.abc import AsyncIterator, Iterator
from contextlib import contextmanager
from typing import Any

import pytest
import pytest_asyncio
from sqlalchemy import event, func, select
from sqlalchemy.ext.asyncio import AsyncEngine

from mtpanel.db.engine import write_tx
from mtpanel.db.models import DeviceOverage, DeviceRun, IpPresence, UserDaily, UserLive
from mtpanel.domain.devices import DeviceTracker, OverageOpened, TickResult
from mtpanel.domain.tick_writer import TickWriteResult, record_traffic, write_tick
from tests.unit.test_tick_writer_support import (
    T0,
    NodeSets,
    SessionMaker,
    add_node,
    add_plan,
    add_users_bulk,
    table_rows,
)

USERS = 1000
BUDGET_S = 2.0
#: A tick takes about 25 statements however many users there are; this is the alarm level.
MAX_STATEMENTS_PER_TICK = 45


class Counter:
    def __init__(self) -> None:
        self.statements = 0


@contextmanager
def count_statements(engine: AsyncEngine) -> Iterator[Counter]:
    counter = Counter()

    def on_execute(*_: Any) -> None:
        counter.statements += 1

    event.listen(engine.sync_engine, "before_cursor_execute", on_execute)
    try:
        yield counter
    finally:
        event.remove(engine.sync_engine, "before_cursor_execute", on_execute)


class Install:
    def __init__(self, sm: SessionMaker, users: list[int], nodes: list[int]) -> None:
        self.sm = sm
        self.users = users
        self.nodes = nodes


@pytest_asyncio.fixture
async def install(sessionmaker: SessionMaker) -> AsyncIterator[Install]:
    async with write_tx(sessionmaker) as s:
        plan = await add_plan(s, devices=2)
        nodes = [await add_node(s, f"node-{i}", index=i + 1) for i in range(3)]
        users = await add_users_bulk(s, USERS, plan)
    yield Install(sessionmaker, users, nodes)


def load(inst: Install, *, devices: int) -> NodeSets:
    """Every user online with ``devices`` keys; each key is seen on two of the three nodes."""
    out: dict[int, dict[int, frozenset[str]]] = {n: {} for n in inst.nodes}
    for index, user in enumerate(inst.users):
        keys = [f"u{index}-d{d}" for d in range(devices)]
        for d, key in enumerate(keys):
            for node in (inst.nodes[(index + d) % 3], inst.nodes[(index + d + 1) % 3]):
                out[node].setdefault(user, frozenset())
                out[node][user] = out[node][user] | {key}
    return out


def presence(sets: NodeSets) -> dict[int, dict[int, dict[str, str]]]:
    return {
        node: {user: {key: key for key in keys} for user, keys in users.items()}
        for node, users in sets.items()
        if users is not None
    }


async def one_tick(
    inst: Install,
    tracker: DeviceTracker,
    t: int,
    sets: NodeSets,
    pres: dict[int, dict[int, dict[str, str]]],
) -> tuple[TickResult, TickWriteResult, float]:
    started = time.perf_counter()
    tick = tracker.observe_tick(t, sets)
    async with write_tx(inst.sm) as s:
        result = await write_tick(s, t, tick, presence=pres)
    return tick, result, time.perf_counter() - started


async def test_a_thousand_users_on_three_nodes_are_processed_within_the_budget(
    install: Install, engine: AsyncEngine
) -> None:
    inst = install
    sets = load(inst, devices=2)
    pres = presence(sets)
    tracker = DeviceTracker()
    seen_triples = sum(len(keys) for users in sets.values() if users for keys in users.values())
    assert seen_triples == USERS * 4  # 2 devices x 2 nodes each
    slowest = 0.0
    most_statements = 0
    for i in range(14):
        with count_statements(engine) as counter:
            _, result, elapsed = await one_tick(inst, tracker, T0 + i * 60, sets, pres)
        assert result.applied
        assert result.users_written == USERS
        assert elapsed < BUDGET_S, f"tick {i} took {elapsed:.2f}s"
        slowest = max(slowest, elapsed)
        most_statements = max(most_statements, counter.statements)
    assert most_statements <= MAX_STATEMENTS_PER_TICK, most_statements
    assert slowest < BUDGET_S
    async with inst.sm() as s:
        count = lambda model: select(func.count()).select_from(model)  # noqa: E731
        assert (await s.execute(count(UserLive))).scalar_one() == USERS
        assert (await s.execute(count(IpPresence))).scalar_one() == USERS * 4
        assert (await s.execute(count(DeviceRun))).scalar_one() == USERS  # one steady run each
        assert (await s.execute(count(UserDaily))).scalar_one() == USERS
        assert (await s.execute(count(DeviceOverage))).scalar_one() == 0
    runs = await table_rows(inst.sm, "device_runs", "user_id")
    assert {(r["start_ts"], r["end_ts"], r["count"]) for r in runs} == {(T0, T0 + 13 * 60, 2)}
    presence_rows = await table_rows(inst.sm, "ip_presence", "id")
    assert {r["ticks"] for r in presence_rows} == {14}
    daily = await table_rows(inst.sm, "user_daily", "user_id")
    assert {r["active_minutes"] for r in daily} == {14}


async def test_a_tick_in_which_every_user_opens_an_episode_stays_within_the_budget(
    install: Install, engine: AsyncEngine
) -> None:
    inst = install
    sets = load(inst, devices=3)  # 3 devices on a 2-device plan for everybody
    pres = presence(sets)
    tracker = DeviceTracker()
    last: TickWriteResult | None = None
    for i in range(11):
        with count_statements(engine) as counter:
            _, result, elapsed = await one_tick(inst, tracker, T0 + i * 60, sets, pres)
        assert elapsed < BUDGET_S, f"tick {i} took {elapsed:.2f}s"
        assert counter.statements <= MAX_STATEMENTS_PER_TICK
        last = result
    assert last is not None
    assert len(last.overages) == USERS
    assert all(isinstance(r.event, OverageOpened) for r in last.overages)
    assert len({r.episode_id for r in last.overages}) == USERS
    assert len({r.dedup_key for r in last.overages}) == USERS
    # every user got exactly one open episode
    rows = await table_rows(inst.sm, "device_overages", "user_id")
    assert [r["user_id"] for r in rows] == sorted(inst.users)
    assert all(r["ended_at"] is None and r["max_sustained"] == 3 for r in rows)
    # the next tick keeps all of them open and notifies nobody
    with count_statements(engine) as counter:
        _, result, elapsed = await one_tick(inst, tracker, T0 + 11 * 60, sets, pres)
    assert result.overages == ()
    assert elapsed < BUDGET_S
    assert counter.statements <= MAX_STATEMENTS_PER_TICK


async def test_users_leaving_and_coming_back_cost_no_more(
    install: Install, engine: AsyncEngine
) -> None:
    inst = install
    sets = load(inst, devices=2)
    pres = presence(sets)
    empty: NodeSets = {n: {} for n in inst.nodes}
    tracker = DeviceTracker()
    times = []
    for i in range(7):  # on, off, on, off, on, off, on
        use = (sets, pres) if i % 2 == 0 else (empty, {})
        _, _, elapsed = await one_tick(inst, tracker, T0 + i * 60, use[0], use[1])
        times.append(elapsed)
    assert max(times) < BUDGET_S
    async with inst.sm() as s:
        assert (await s.execute(select(func.count()).select_from(UserLive))).scalar_one() == USERS


async def test_a_failed_node_among_three_stays_cheap(install: Install) -> None:
    inst = install
    sets = dict(load(inst, devices=2))
    sets[inst.nodes[2]] = None
    pres = presence(sets)
    tracker = DeviceTracker()
    _, result, elapsed = await one_tick(inst, tracker, T0, sets, pres)
    assert result.applied
    assert elapsed < BUDGET_S
    polls = await table_rows(inst.sm, "node_daily", "node_id")
    assert [(r["polls_ok"], r["polls_failed"]) for r in polls] == [(1, 0), (1, 0), (0, 1)]


async def test_a_thousand_users_traffic_sample_is_cheap(
    install: Install, engine: AsyncEngine
) -> None:
    inst = install
    proc = 1_790_000_000
    first = {user: 10_000 + i for i, user in enumerate(inst.users)}
    second = {user: value + 5_000 for user, value in first.items()}
    for node in inst.nodes:
        async with write_tx(inst.sm) as s:
            await record_traffic(
                s, node, T0, first, proc_started_before=proc, proc_started_after=proc
            )
    for step, node in enumerate(inst.nodes):
        started = time.perf_counter()
        with count_statements(engine) as counter:
            async with write_tx(inst.sm) as s:
                result = await record_traffic(
                    s,
                    node,
                    T0 + 300 + step,
                    second,
                    proc_started_before=proc,
                    proc_started_after=proc,
                )
        elapsed = time.perf_counter() - started
        assert elapsed < BUDGET_S
        assert counter.statements <= 15
        assert result.bytes_total == 5_000 * USERS
        assert result.users_with_traffic == USERS
    daily = await table_rows(inst.sm, "user_daily", "user_id")
    assert len(daily) == USERS
    assert {r["bytes"] for r in daily} == {3 * 5_000}
    nodes = await table_rows(inst.sm, "node_daily", "node_id")
    assert {r["bytes"] for r in nodes} == {5_000 * USERS}
    cursors = await table_rows(inst.sm, "traffic_cursor", "node_id, user_id")
    assert len(cursors) == 3 * USERS


@pytest.mark.parametrize("chunk_edge", [499, 500, 501, 999])
async def test_user_lookups_are_correct_across_the_in_list_chunk_boundary(
    install: Install, chunk_edge: int
) -> None:
    # users 0..chunk_edge are online; all of them must get rows whichever chunk they fall in
    inst = install
    online = inst.users[: chunk_edge + 1]
    sets: NodeSets = {inst.nodes[0]: {u: frozenset({f"k{u}"}) for u in online}}
    tracker = DeviceTracker()
    _, result, _ = await one_tick(inst, tracker, T0, sets, presence(sets))
    assert result.users_written == len(online)
    _, result, _ = await one_tick(inst, tracker, T0 + 60, sets, presence(sets))
    runs = await table_rows(inst.sm, "device_runs", "user_id")
    assert [r["user_id"] for r in runs] == sorted(online)
    assert {(r["start_ts"], r["end_ts"]) for r in runs} == {(T0, T0 + 60)}
