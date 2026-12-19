"""``record_traffic`` / ``write_traffic`` against a real database (design 6.5)."""

from __future__ import annotations

from collections.abc import AsyncIterator

import pytest
import pytest_asyncio
from sqlalchemy import select, update

from mtpanel.db.engine import write_tx
from mtpanel.db.models import Node
from mtpanel.domain.devices import DeviceTracker
from mtpanel.domain.tick_writer import (
    TrafficWriteResult,
    load_cursors,
    record_traffic,
    write_tick,
    write_traffic,
)
from mtpanel.domain.traffic import TrafficCursor, TrafficSample, apply_octet_deltas
from tests.unit.test_tick_writer_support import (
    DAY,
    MSK_MIDNIGHT,
    NEXT_DAY,
    T0,
    SessionMaker,
    World,
    keys,
    make_world,
    presence_of,
    snapshot,
    table_rows,
)

P1 = 1_790_000_000
P2 = P1 + 86_400


@pytest_asyncio.fixture
async def world(sessionmaker: SessionMaker) -> AsyncIterator[World]:
    yield await make_world(sessionmaker)


async def sample(
    w: World,
    node: int,
    t: int,
    users: dict[int, int],
    *,
    before: int = P1,
    after: int | None = None,
) -> TrafficWriteResult:
    async with write_tx(w.sm) as s:
        return await record_traffic(
            s,
            node,
            t,
            users,
            proc_started_before=before,
            proc_started_after=before if after is None else after,
        )


async def node_proc(w: World, node: int) -> int | None:
    async with w.sm() as s:
        return (
            await s.execute(select(Node.traffic_proc_started_at).where(Node.id == node))
        ).scalar()


async def test_the_first_sample_counts_nothing_but_arms_the_cursors(world: World) -> None:
    w = world
    result = await sample(w, w.node_a, T0, {w.alice: 5_000, w.bob: 100})
    assert result == TrafficWriteResult(
        applied=True,
        discarded=False,
        day=DAY,
        bytes_total=0,
        users_with_traffic=0,
        cursors_written=2,
    )
    assert await table_rows(w.sm, "user_daily") == []
    assert await table_rows(w.sm, "user_node_daily") == []
    assert await table_rows(w.sm, "node_daily") == []
    cursors = await table_rows(w.sm, "traffic_cursor", "user_id")
    assert [(c["node_id"], c["user_id"], c["last_octets"]) for c in cursors] == [
        (w.node_a, w.alice, 5_000),
        (w.node_a, w.bob, 100),
    ]
    assert all(c["process_started_at"] == P1 and c["ts"] == T0 for c in cursors)
    assert await node_proc(w, w.node_a) == P1
    assert await node_proc(w, w.node_b) is None  # other nodes are untouched


async def test_following_samples_add_the_deltas_to_every_aggregate(world: World) -> None:
    w = world
    await sample(w, w.node_a, T0, {w.alice: 5_000, w.bob: 100})
    result = await sample(w, w.node_a, T0 + 300, {w.alice: 7_000, w.bob: 150, w.carol: 400})
    assert (result.bytes_total, result.users_with_traffic, result.cursors_written) == (2_450, 3, 3)
    assert result.applied
    assert not result.discarded
    # carol is new in a known generation: her whole counter belongs to this interval
    per_node = {r["user_id"]: r for r in await table_rows(w.sm, "user_node_daily", "user_id")}
    assert {u: r["bytes"] for u, r in per_node.items()} == {w.alice: 2_000, w.bob: 50, w.carol: 400}
    assert all(r["node_id"] == w.node_a and r["day"] == DAY for r in per_node.values())
    daily = {r["user_id"]: r for r in await table_rows(w.sm, "user_daily", "user_id")}
    assert {u: r["bytes"] for u, r in daily.items()} == {w.alice: 2_000, w.bob: 50, w.carol: 400}
    node = (await table_rows(w.sm, "node_daily"))[0]
    assert (node["node_id"], node["day"], node["bytes"]) == (w.node_a, DAY, 2_450)
    # the next sample accumulates
    await sample(w, w.node_a, T0 + 600, {w.alice: 7_500, w.bob: 150, w.carol: 400})
    daily = {r["user_id"]: r["bytes"] for r in await table_rows(w.sm, "user_daily")}
    assert daily == {w.alice: 2_500, w.bob: 50, w.carol: 400}
    per_node_after = {r["user_id"]: r["bytes"] for r in await table_rows(w.sm, "user_node_daily")}
    assert per_node_after == {w.alice: 2_500, w.bob: 50, w.carol: 400}  # accumulated, not replaced
    assert (await table_rows(w.sm, "node_daily"))[0]["bytes"] == 2_950
    cursors = {c["user_id"]: c for c in await table_rows(w.sm, "traffic_cursor")}
    assert cursors[w.alice]["last_octets"] == 7_500
    assert cursors[w.alice]["ts"] == T0 + 600
    assert cursors[w.bob]["ts"] == T0 + 600  # an unchanged counter still moves the timestamp


async def test_two_nodes_add_up_in_user_daily_and_stay_separate_per_node(world: World) -> None:
    w = world
    for node in (w.node_a, w.node_b):
        await sample(w, node, T0, {w.alice: 1_000})
    await sample(w, w.node_a, T0 + 300, {w.alice: 1_700})
    await sample(w, w.node_b, T0 + 300, {w.alice: 1_050})
    per_node = {r["node_id"]: r["bytes"] for r in await table_rows(w.sm, "user_node_daily")}
    assert per_node == {w.node_a: 700, w.node_b: 50}
    assert (await table_rows(w.sm, "user_daily"))[0]["bytes"] == 750
    nodes = {r["node_id"]: r["bytes"] for r in await table_rows(w.sm, "node_daily")}
    assert nodes == {w.node_a: 700, w.node_b: 50}


async def test_load_cursors_returns_only_this_nodes_cursors(world: World) -> None:
    w = world
    await sample(w, w.node_a, T0, {w.alice: 10, w.bob: 20})
    await sample(w, w.node_b, T0, {w.alice: 99})
    async with w.sm() as s:
        a = await load_cursors(s, w.node_a)
        b = await load_cursors(s, w.node_b)
        none = await load_cursors(s, 12345)
    assert a == {
        w.alice: TrafficCursor(last_octets=10, process_started_at=P1),
        w.bob: TrafficCursor(last_octets=20, process_started_at=P1),
    }
    assert b == {w.alice: TrafficCursor(last_octets=99, process_started_at=P1)}
    assert none == {}


async def test_a_process_restart_counts_from_zero_and_never_goes_negative(world: World) -> None:
    w = world
    await sample(w, w.node_a, T0, {w.alice: 9_000})
    await sample(w, w.node_a, T0 + 300, {w.alice: 9_500})
    result = await sample(w, w.node_a, T0 + 600, {w.alice: 300}, before=P2)  # restarted
    assert result.bytes_total == 300
    assert (await table_rows(w.sm, "user_daily"))[0]["bytes"] == 500 + 300
    cursor = (await table_rows(w.sm, "traffic_cursor"))[0]
    assert (cursor["last_octets"], cursor["process_started_at"]) == (300, P2)
    assert await node_proc(w, w.node_a) == P2
    # and the sample after that is an ordinary delta in the new process
    await sample(w, w.node_a, T0 + 900, {w.alice: 450}, before=P2)
    assert (await table_rows(w.sm, "user_daily"))[0]["bytes"] == 500 + 300 + 150


async def test_an_idle_reset_counts_the_new_counter(world: World) -> None:
    w = world
    await sample(w, w.node_a, T0, {w.alice: 9_000})
    result = await sample(w, w.node_a, T0 + 300, {w.alice: 120})  # evicted after 24 h idle
    assert result.bytes_total == 120
    assert (await table_rows(w.sm, "user_daily"))[0]["bytes"] == 120


async def test_an_unchanged_counter_adds_nothing_and_creates_no_rows(world: World) -> None:
    w = world
    await sample(w, w.node_a, T0, {w.alice: 777})
    before = await snapshot(w.sm)
    result = await sample(w, w.node_a, T0 + 300, {w.alice: 777})  # e.g. after an API mutation
    assert result.bytes_total == 0
    assert result.users_with_traffic == 0
    after = await snapshot(w.sm)
    assert after["user_daily"] == before["user_daily"] == []
    assert after["node_daily"] == before["node_daily"] == []
    assert after["traffic_cursor"][0]["ts"] == T0 + 300


async def test_a_node_restarting_during_the_sample_discards_it_completely(world: World) -> None:
    w = world
    await sample(w, w.node_a, T0, {w.alice: 1_000})
    before = await snapshot(w.sm)
    result = await sample(w, w.node_a, T0 + 300, {w.alice: 5_000, w.bob: 70}, before=P1, after=P2)
    assert result == TrafficWriteResult(
        applied=False,
        discarded=True,
        day=DAY,
        bytes_total=0,
        users_with_traffic=0,
        cursors_written=0,
    )
    assert await snapshot(w.sm) == before
    assert await node_proc(w, w.node_a) == P1
    # the next clean sample is not hurt: the counter is cumulative within the new process
    follow = await sample(w, w.node_a, T0 + 600, {w.alice: 40, w.bob: 70}, before=P2)
    assert follow.bytes_total == 40  # bob has no cursor in a generation the node never saw: 0
    assert (await table_rows(w.sm, "user_daily"))[0]["bytes"] == 40


async def test_replaying_a_listing_counts_nothing_twice(world: World) -> None:
    w = world
    await sample(w, w.node_a, T0, {w.alice: 1_000, w.bob: 10})
    await sample(w, w.node_a, T0 + 300, {w.alice: 1_900, w.bob: 10})
    before = (await table_rows(w.sm, "user_daily"), await table_rows(w.sm, "node_daily"))
    again = await sample(w, w.node_a, T0 + 300, {w.alice: 1_900, w.bob: 10})
    assert again.bytes_total == 0
    assert (await table_rows(w.sm, "user_daily"), await table_rows(w.sm, "node_daily")) == before


async def test_bytes_go_to_the_moscow_day_of_the_sample_time(world: World) -> None:
    w = world
    await sample(w, w.node_a, MSK_MIDNIGHT - 600, {w.alice: 100})
    await sample(w, w.node_a, MSK_MIDNIGHT - 1, {w.alice: 300})  # 23:59:59
    await sample(w, w.node_a, MSK_MIDNIGHT, {w.alice: 600})  # 00:00:00
    await sample(w, w.node_a, MSK_MIDNIGHT + 300, {w.alice: 1_000})
    daily = {r["day"]: r["bytes"] for r in await table_rows(w.sm, "user_daily")}
    assert daily == {DAY: 200, NEXT_DAY: 300 + 400}
    nodes = {r["day"]: r["bytes"] for r in await table_rows(w.sm, "node_daily")}
    assert nodes == {DAY: 200, NEXT_DAY: 700}


async def test_the_system_users_traffic_is_booked_like_any_other(world: World) -> None:
    w = world
    await sample(w, w.node_a, T0, {w.alice: 10, w.probe: 5})
    await sample(w, w.node_a, T0 + 300, {w.alice: 30, w.probe: 25})
    daily = {r["user_id"]: r["bytes"] for r in await table_rows(w.sm, "user_daily")}
    assert daily == {w.alice: 20, w.probe: 20}
    assert (await table_rows(w.sm, "node_daily"))[0]["bytes"] == 40  # adds up with the users


async def test_an_unknown_node_is_an_error_and_writes_nothing(world: World) -> None:
    w = world
    before = await snapshot(w.sm)
    with pytest.raises(LookupError, match="node 9999"):
        await sample(w, 9999, T0, {w.alice: 1})
    assert await snapshot(w.sm) == before


async def test_a_negative_counter_is_refused_before_anything_is_written(world: World) -> None:
    w = world
    await sample(w, w.node_a, T0, {w.alice: 100})
    before = await snapshot(w.sm)
    with pytest.raises(ValueError, match="must not be negative"):
        await sample(w, w.node_a, T0 + 300, {w.alice: 200, w.bob: -1})
    assert await snapshot(w.sm) == before


async def test_a_discarded_sample_passed_to_write_traffic_writes_nothing(world: World) -> None:
    w = world
    before = await snapshot(w.sm)
    async with write_tx(w.sm) as s:
        result = await write_traffic(s, w.node_a, T0, TrafficSample({}, {}, True), proc_started=P2)
    assert result.applied is False
    assert result.discarded is True
    assert await snapshot(w.sm) == before
    assert await node_proc(w, w.node_a) is None


async def test_write_traffic_stores_a_computed_sample(world: World) -> None:
    w = world
    computed = apply_octet_deltas(
        {w.alice: 50},
        {w.alice: TrafficCursor(last_octets=20, process_started_at=P1)},
        proc_started_before=P1,
        proc_started_after=P1,
        node_traffic_proc_started=P1,
    )
    async with write_tx(w.sm) as s:
        result = await write_traffic(s, w.node_b, T0, computed, proc_started=P1)
    assert (result.bytes_total, result.users_with_traffic, result.cursors_written) == (30, 1, 1)
    assert (await table_rows(w.sm, "user_node_daily"))[0]["node_id"] == w.node_b
    assert await node_proc(w, w.node_b) == P1


async def test_traffic_and_ticks_do_not_overwrite_each_others_columns(world: World) -> None:
    w = world
    # a tick first, then traffic
    tracker = DeviceTracker()
    sets = {w.node_a: {w.alice: keys("a", "b")}}
    for i in range(3):
        tick = tracker.observe_tick(T0 + i * 60, sets)
        async with write_tx(w.sm) as s:
            await write_tick(s, tick.t, tick, presence=presence_of(sets))
    await sample(w, w.node_a, T0 + 200, {w.alice: 100})
    await sample(w, w.node_a, T0 + 500, {w.alice: 400})
    # ...and more ticks after the traffic
    for i in range(3, 5):
        tick = tracker.observe_tick(T0 + i * 60, sets)
        async with write_tx(w.sm) as s:
            await write_tick(s, tick.t, tick, presence=presence_of(sets))
    daily = (await table_rows(w.sm, "user_daily"))[0]
    assert (daily["bytes"], daily["active_minutes"], daily["max_instant"]) == (300, 5, 2)
    per_node = (await table_rows(w.sm, "user_node_daily"))[0]
    assert (per_node["bytes"], per_node["active_minutes"], per_node["max_ips"]) == (300, 5, 2)
    node = (await table_rows(w.sm, "node_daily"))[0]
    assert (node["bytes"], node["polls_ok"]) == (300, 5)


async def test_traffic_only_rows_have_zero_device_columns(world: World) -> None:
    w = world
    await sample(w, w.node_a, T0, {w.bob: 0})
    await sample(w, w.node_a, T0 + 300, {w.bob: 10})
    daily = (await table_rows(w.sm, "user_daily"))[0]
    assert daily["bytes"] == 10
    assert (daily["active_minutes"], daily["max_instant"], daily["max_sustained"]) == (0, 0, 0)
    assert (daily["minutes_over"], daily["partial_minutes"]) == (0, 0)
    assert (daily["sustained_at"], daily["allowed_devices"], daily["distinct_ips"]) == (
        None,
        None,
        None,
    )


async def test_the_node_generation_decides_the_fate_of_a_new_user(world: World) -> None:
    w = world
    await sample(w, w.node_a, T0, {w.alice: 100})
    # the process restarted between samples and a new user shows up with a counter already > 0
    result = await sample(w, w.node_a, T0 + 300, {w.alice: 50, w.bob: 900}, before=P2)
    # alice: another process -> counts from zero; bob: no cursor, unknown generation -> 0
    assert result.bytes_total == 50
    assert {r["user_id"]: r["bytes"] for r in await table_rows(w.sm, "user_daily")} == {w.alice: 50}
    # the same user in the now-known generation is counted in full
    await sample(w, w.node_a, T0 + 600, {w.alice: 60, w.bob: 950}, before=P2)
    assert {r["user_id"]: r["bytes"] for r in await table_rows(w.sm, "user_daily")} == {
        w.alice: 60,
        w.bob: 50,
    }


async def test_node_proc_is_only_updated_by_applied_samples(world: World) -> None:
    w = world
    async with write_tx(w.sm) as s:
        await s.execute(update(Node).where(Node.id == w.node_a).values(traffic_proc_started_at=P1))
    await sample(w, w.node_a, T0, {w.alice: 5}, before=P2, after=P1)  # discarded
    assert await node_proc(w, w.node_a) == P1
    await sample(w, w.node_a, T0 + 300, {w.alice: 5}, before=P2)
    assert await node_proc(w, w.node_a) == P2
