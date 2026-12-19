"""``write_tick`` against a real migrated SQLite database: contents, idempotence, episodes."""

from __future__ import annotations

import json
from collections.abc import AsyncIterator

import pytest
import pytest_asyncio
from sqlalchemy import insert, text, update

import mtpanel.domain.tick_writer as tick_writer_module
from mtpanel.db.engine import write_tx
from mtpanel.db.models import DeviceOverage, IpPresence, Plan, Setting, User
from mtpanel.domain.devices import (
    CloseReason,
    DeviceSettings,
    DeviceTracker,
    OverageClosed,
    OverageEscalated,
    OverageOpened,
    TickResult,
)
from mtpanel.domain.tick_writer import (
    LAST_TICK_KEY,
    TickWriteResult,
    _write_presence,
    _write_runs,
    load_device_settings,
    write_tick,
)
from tests.unit.test_tick_writer_support import (
    DAY,
    MSK_MIDNIGHT,
    NEXT_DAY,
    T0,
    Feeder,
    NodeSets,
    SessionMaker,
    World,
    add_plan,
    add_user,
    keys,
    make_world,
    presence_of,
    snapshot,
    table_rows,
)

P = 60


@pytest_asyncio.fixture
async def world(sessionmaker: SessionMaker) -> AsyncIterator[World]:
    yield await make_world(sessionmaker)


class Boom(Exception):
    """Raised inside a transaction to force a rollback."""


async def write_then_fail(
    w: World, t: int, tick: TickResult, sets: NodeSets, *, expect_events: int
) -> None:
    async with write_tx(w.sm) as s:
        result = await write_tick(s, t, tick, presence=presence_of(sets))
        assert result.applied
        assert len(result.overages) == expect_events
        raise Boom


def alice_three(w: World) -> NodeSets:
    """Alice on two nodes with three distinct devices (b is on both)."""
    return {w.node_a: {w.alice: keys("a", "b")}, w.node_b: {w.alice: keys("b", "c")}}


def alice_two(w: World) -> NodeSets:
    return {w.node_a: {w.alice: keys("a", "b")}, w.node_b: {w.alice: keys("b")}}


def quiet(w: World) -> NodeSets:
    return {w.node_a: {}, w.node_b: {}}


# --- the design 15 scenarios, end to end ------------------------------------------------------


async def test_eleven_ticks_of_three_ips_on_two_nodes_open_exactly_one_episode(
    world: World,
) -> None:
    w = world
    feeder = Feeder(w.sm)
    await feeder.feed_many(quiet(w), 12)
    results = await feeder.feed_many(alice_three(w), 10)
    assert all(r.overages == () for r in results)
    assert await table_rows(w.sm, "device_overages") == []
    eleventh = await feeder.feed(alice_three(w))
    assert len(eleventh.overages) == 1
    record = eleventh.overages[0]
    opened_at = T0 + (12 + 10) * P
    assert record.event == OverageOpened(user_id=w.alice, t=opened_at, allowed=2, sustained=3)
    assert record.dedup_key == f"devover:{record.episode_id}"
    rows = await table_rows(w.sm, "device_overages")
    assert len(rows) == 1
    row = rows[0]
    assert row["id"] == record.episode_id
    assert (row["user_id"], row["started_at"], row["ended_at"]) == (w.alice, opened_at, None)
    assert (row["allowed"], row["max_sustained"], row["alerted_max"]) == (2, 3, 3)
    assert (row["below_since"], row["acknowledged_at"], row["note"]) == (None, None, None)
    # the episode goes on without a second notification
    later = await feeder.feed_many(alice_three(w), 20)
    assert all(r.overages == () for r in later)
    assert len(await table_rows(w.sm, "device_overages")) == 1


@pytest.mark.parametrize("ticks", [9, 10])
async def test_fewer_than_eleven_ticks_flag_nothing(world: World, ticks: int) -> None:
    w = world
    feeder = Feeder(w.sm)
    await feeder.feed_many(quiet(w), 12)
    results = await feeder.feed_many(alice_three(w), ticks)
    assert all(r.overages == () for r in results)
    assert await table_rows(w.sm, "device_overages") == []
    daily = (await table_rows(w.sm, "user_daily"))[0]
    assert daily["minutes_over"] == 0
    assert daily["max_sustained"] == 0
    assert daily["max_instant"] == 3
    assert (daily["sustained_at"], daily["sustained_ips_json"]) == (None, None)  # no evidence


async def test_the_episode_escalates_once_per_new_maximum(world: World) -> None:
    w = world
    feeder = Feeder(w.sm)
    four: NodeSets = {w.node_a: {w.alice: keys("a", "b")}, w.node_b: {w.alice: keys("c", "d")}}
    five: NodeSets = {w.node_a: {w.alice: keys("a", "b", "e")}, w.node_b: {w.alice: keys("c", "d")}}
    await feeder.feed_many(quiet(w), 12)
    opened = [r for res in await feeder.feed_many(alice_three(w), 12) for r in res.overages]
    assert len(opened) == 1
    episode = opened[0].episode_id
    escalations = []
    for sets in (four, five):
        for res in await feeder.feed_many(sets, 12):
            escalations.extend(res.overages)
    assert [type(r.event) for r in escalations] == [OverageEscalated, OverageEscalated]
    assert [r.dedup_key for r in escalations] == [
        f"devover:{episode}:max:4",
        f"devover:{episode}:max:5",
    ]
    assert [r.episode_id for r in escalations] == [episode, episode]
    first = escalations[0].event
    assert isinstance(first, OverageEscalated)
    assert (first.sustained, first.previous_max, first.allowed) == (4, 3, 2)
    row = (await table_rows(w.sm, "device_overages"))[0]
    assert (row["max_sustained"], row["alerted_max"], row["ended_at"]) == (5, 5, None)
    # a dip below the maximum and back does not escalate again
    await feeder.feed_many(four, 12)
    again = await feeder.feed_many(five, 12)
    assert all(r.overages == () for r in again)


async def open_episode(w: World, feeder: Feeder) -> int:
    await feeder.feed_many(quiet(w), 12)
    records = [r for res in await feeder.feed_many(alice_three(w), 11) for r in res.overages]
    assert len(records) == 1
    return int(records[0].episode_id)


async def test_the_episode_closes_after_exactly_sixty_minutes_below_the_limit(
    world: World,
) -> None:
    w = world
    feeder = Feeder(w.sm)
    episode = await open_episode(w, feeder)
    first_below = feeder.t  # S drops to 2 on the very next tick
    held = await feeder.feed_many(alice_two(w), 60)  # streak: 0 .. 59 minutes
    assert all(r.overages == () for r in held)
    row = (await table_rows(w.sm, "device_overages"))[0]
    assert (row["ended_at"], row["below_since"]) == (None, first_below)
    closing = await feeder.feed(alice_two(w))  # 60 minutes after the streak began
    assert len(closing.overages) == 1
    record = closing.overages[0]
    assert record.episode_id == episode
    assert record.dedup_key is None
    assert record.event == OverageClosed(
        user_id=w.alice,
        t=first_below + 3600,
        reason=CloseReason.BELOW_HOLD,
        allowed=2,
        max_sustained=3,
        below_since=first_below,
    )
    row = (await table_rows(w.sm, "device_overages"))[0]
    assert (row["ended_at"], row["below_since"], row["max_sustained"]) == (
        first_below + 3600,
        first_below,
        3,
    )
    more = await feeder.feed_many(alice_two(w), 5)
    assert all(r.overages == () for r in more)
    assert len(await table_rows(w.sm, "device_overages")) == 1


async def test_going_over_again_during_the_hold_restarts_it(world: World) -> None:
    w = world
    feeder = Feeder(w.sm)
    await open_episode(w, feeder)
    await feeder.feed_many(alice_two(w), 30)
    row = (await table_rows(w.sm, "device_overages"))[0]
    assert row["below_since"] is not None
    await feeder.feed_many(alice_three(w), 12)  # back to 3 devices: S climbs back over
    row = (await table_rows(w.sm, "device_overages"))[0]
    assert row["below_since"] is None
    assert row["ended_at"] is None
    restart = feeder.t
    await feeder.feed_many(alice_two(w), 60)
    row = (await table_rows(w.sm, "device_overages"))[0]
    assert (row["ended_at"], row["below_since"]) == (None, restart)  # the new streak, not the old
    await feeder.feed(alice_two(w))
    assert (await table_rows(w.sm, "device_overages"))[0]["ended_at"] == restart + 3600


async def test_a_new_episode_after_a_closed_one_is_a_new_row(world: World) -> None:
    w = world
    feeder = Feeder(w.sm)
    first = await open_episode(w, feeder)
    await feeder.feed_many(quiet(w), 80)  # long quiet: closed
    assert (await table_rows(w.sm, "device_overages"))[0]["ended_at"] is not None
    records = [r for res in await feeder.feed_many(alice_three(w), 12) for r in res.overages]
    assert len(records) == 1
    assert records[0].episode_id != first
    rows = await table_rows(w.sm, "device_overages")
    assert [r["ended_at"] is None for r in rows] == [False, True]


async def test_raising_the_plan_closes_the_open_episode_at_once(world: World) -> None:
    w = world
    feeder = Feeder(w.sm)
    episode = await open_episode(w, feeder)
    async with write_tx(w.sm) as s:
        await s.execute(update(Plan).where(Plan.id == w.plan2).values(devices=3))
    when = feeder.t
    result = await feeder.feed(alice_three(w))
    assert len(result.overages) == 1
    record = result.overages[0]
    assert record.episode_id == episode
    assert record.event == OverageClosed(
        user_id=w.alice,
        t=when,
        reason=CloseReason.ALLOWANCE_RAISED,
        allowed=3,
        max_sustained=3,
        below_since=None,
    )
    row = (await table_rows(w.sm, "device_overages"))[0]
    assert (row["ended_at"], row["allowed"], row["below_since"]) == (when, 3, None)


async def test_an_override_above_s_closes_the_episode_and_the_override_wins_over_the_plan(
    world: World,
) -> None:
    w = world
    feeder = Feeder(w.sm)
    await open_episode(w, feeder)
    async with write_tx(w.sm) as s:
        await s.execute(update(User).where(User.id == w.alice).values(devices_override=5))
    result = await feeder.feed(alice_three(w))
    assert [type(r.event) for r in result.overages] == [OverageClosed]
    assert (await table_rows(w.sm, "device_overages"))[0]["allowed"] == 5
    daily = (await table_rows(w.sm, "user_daily"))[0]
    assert daily["allowed_devices"] == 5


async def test_removing_the_limit_closes_the_episode_even_with_s_undefined(
    world: World,
) -> None:
    w = world
    feeder = Feeder(w.sm)
    await open_episode(w, feeder)
    async with write_tx(w.sm) as s:
        await s.execute(update(Plan).where(Plan.id == w.plan2).values(devices=None))
    feeder.restart_worker()  # S is undefined after a restart
    result = await feeder.feed(alice_three(w))
    assert feeder.last_tick is not None
    assert feeder.last_tick.users[w.alice].s is None
    assert len(result.overages) == 1
    event = result.overages[0].event
    assert isinstance(event, OverageClosed)
    assert event.allowed is None
    assert event.reason is CloseReason.ALLOWANCE_RAISED
    row = (await table_rows(w.sm, "device_overages"))[0]
    assert row["ended_at"] == event.t
    assert row["allowed"] == 2  # the NOT NULL column keeps the last allowance


async def test_lowering_the_plan_opens_an_episode(world: World) -> None:
    w = world
    feeder = Feeder(w.sm)
    async with write_tx(w.sm) as s:
        await s.execute(update(Plan).where(Plan.id == w.plan2).values(devices=3))
    await feeder.feed_many(quiet(w), 12)
    results = await feeder.feed_many(alice_three(w), 15)
    assert all(r.overages == () for r in results)  # 3 devices on a 3-device plan
    async with write_tx(w.sm) as s:
        await s.execute(update(Plan).where(Plan.id == w.plan2).values(devices=2))
    result = await feeder.feed(alice_three(w))
    assert [type(r.event) for r in result.overages] == [OverageOpened]
    assert (await table_rows(w.sm, "device_overages"))[0]["allowed"] == 2


@pytest.mark.parametrize(
    ("plan_devices", "override", "expected"),
    [
        (2, None, 2),
        (2, 3, 3),  # the override wins even when it is higher
        (3, 1, 1),  # and when it is lower
        (None, None, None),  # no limit
        (None, 4, 4),  # an override on a plan without a limit
        (2, 0, 0),  # zero is a value, not "unset"
    ],
)
async def test_the_allowance_is_override_before_plan(
    sessionmaker: SessionMaker, plan_devices: int | None, override: int | None, expected: int | None
) -> None:
    async with write_tx(sessionmaker) as s:
        plan = await add_plan(s, code="x", devices=plan_devices)
        user = await add_user(s, "dave", plan, override=override)
    await Feeder(sessionmaker).feed({1: {user: keys("a")}})
    assert (await table_rows(sessionmaker, "user_daily"))[0]["allowed_devices"] == expected


async def test_a_user_without_a_plan_and_without_an_override_has_no_limit(
    sessionmaker: SessionMaker,
) -> None:
    async with write_tx(sessionmaker) as s:
        user = await add_user(s, "eve", None)
    feeder = Feeder(sessionmaker)
    await feeder.feed_many({1: {user: keys(*"abcdef")}}, 14)
    assert (await table_rows(sessionmaker, "user_daily"))[0]["allowed_devices"] is None
    assert await table_rows(sessionmaker, "device_overages") == []


async def test_a_user_without_a_limit_is_never_flagged_and_counts_no_minutes_over(
    world: World,
) -> None:
    w = world
    feeder = Feeder(w.sm)
    many: NodeSets = {w.node_a: {w.carol: keys(*"abcdefgh")}}
    results = await feeder.feed_many(many, 30)
    assert all(r.overages == () for r in results)
    daily = (await table_rows(w.sm, "user_daily"))[0]
    assert (daily["allowed_devices"], daily["minutes_over"], daily["max_sustained"]) == (None, 0, 8)
    assert await table_rows(w.sm, "device_overages") == []


async def test_the_system_user_and_unknown_ids_are_skipped_but_nodes_still_count_them(
    world: World,
) -> None:
    w = world
    sets: NodeSets = {
        w.node_a: {w.probe: keys("p1", "p2", "p3"), 9999: keys("z"), w.bob: keys("b")}
    }
    feeder = Feeder(w.sm)
    results = await feeder.feed_many(sets, 14)
    assert all(r.overages == () for r in results)
    assert {r["user_id"] for r in await table_rows(w.sm, "user_daily")} == {w.bob}
    assert {r["user_id"] for r in await table_rows(w.sm, "user_live")} == {w.bob}
    assert {r["user_id"] for r in await table_rows(w.sm, "device_runs")} == {w.bob}
    assert {r["user_id"] for r in await table_rows(w.sm, "ip_presence")} == {w.bob}
    assert {r["user_id"] for r in await table_rows(w.sm, "user_node_daily")} == {w.bob}
    assert await table_rows(w.sm, "device_overages") == []
    node = (await table_rows(w.sm, "node_daily"))[0]
    assert (node["max_users_online"], node["max_ips_online"]) == (3, 5)  # the probe is traffic


async def test_the_system_users_open_episode_is_left_alone(world: World) -> None:
    w = world
    async with write_tx(w.sm) as s:
        await s.execute(
            insert(DeviceOverage).values(
                user_id=w.probe, started_at=T0 - 5000, allowed=1, max_sustained=2, alerted_max=2
            )
        )
    feeder = Feeder(w.sm)
    await feeder.feed_many(quiet(w), 15)
    row = (await table_rows(w.sm, "device_overages"))[0]
    assert row["ended_at"] is None
    assert row["below_since"] is None


# --- worker restart ---------------------------------------------------------------------------


async def test_a_worker_restart_neither_closes_nor_reopens_the_episode(world: World) -> None:
    w = world
    feeder = Feeder(w.sm)
    episode = await open_episode(w, feeder)
    feeder.restart_worker()
    results = await feeder.feed_many(alice_three(w), 25)
    assert all(r.overages == () for r in results)
    rows = await table_rows(w.sm, "device_overages")
    assert [r["id"] for r in rows] == [episode]
    assert rows[0]["ended_at"] is None
    assert rows[0]["below_since"] is None
    live = (await table_rows(w.sm, "user_live"))[0]
    assert live["sustained"] == 3


async def test_after_a_restart_s_is_undefined_for_ten_ticks_then_defined(world: World) -> None:
    w = world
    feeder = Feeder(w.sm)
    await feeder.feed_many(alice_three(w), 15)
    feeder.restart_worker()
    seen = []
    for _ in range(11):
        await feeder.feed(alice_three(w))
        seen.append((await table_rows(w.sm, "user_live"))[0]["sustained"])
    assert seen == [None] * 10 + [3]


async def test_a_restart_with_the_user_quiet_does_not_close_before_the_window_is_full(
    world: World,
) -> None:
    w = world
    feeder = Feeder(w.sm)
    await open_episode(w, feeder)
    feeder.restart_worker()
    await feeder.feed_many(quiet(w), 10)  # S undefined: nothing is decided
    row = (await table_rows(w.sm, "device_overages"))[0]
    assert row["below_since"] is None
    await feeder.feed(quiet(w))  # the 11th tick: S = 0, exact, the streak starts
    row = (await table_rows(w.sm, "device_overages"))[0]
    assert row["below_since"] == feeder.t - P


async def test_a_failed_poll_pauses_the_close_decision(world: World) -> None:
    w = world
    feeder = Feeder(w.sm)
    await open_episode(w, feeder)
    node_b_down: NodeSets = {w.node_a: {w.alice: keys("a", "b")}, w.node_b: None}
    await feeder.feed_many(node_b_down, 150)  # c = 2 <= allowed, but never trustworthy
    row = (await table_rows(w.sm, "device_overages"))[0]
    assert row["ended_at"] is None
    assert row["below_since"] is None
    # once node B answers again and the window is clean, the hold starts
    await feeder.feed_many(alice_two(w), 11)
    row = (await table_rows(w.sm, "device_overages"))[0]
    assert row["below_since"] is not None


# --- idempotence, order, rollback -------------------------------------------------------------


async def test_the_same_tick_twice_changes_nothing(world: World) -> None:
    w = world
    feeder = Feeder(w.sm)
    await feeder.feed_many(alice_three(w), 5)
    before = await snapshot(w.sm)
    tick = feeder.last_tick
    assert tick is not None
    async with write_tx(w.sm) as s:
        again = await write_tick(
            s, tick.t, tick, presence=presence_of(alice_three(w)), settings=feeder.settings
        )
    assert again == TickWriteResult(
        applied=False, skipped="replay", day=DAY, users_written=0, overages=()
    )
    assert await snapshot(w.sm) == before


async def test_an_older_tick_is_stale_and_changes_nothing(world: World) -> None:
    w = world
    feeder = Feeder(w.sm)
    await feeder.feed_many(alice_three(w), 5)
    before = await snapshot(w.sm)
    older = DeviceTracker().observe_tick(feeder.t - 10 * P, alice_three(w))
    async with write_tx(w.sm) as s:
        result = await write_tick(s, older.t, older, presence=presence_of(alice_three(w)))
    assert result.applied is False
    assert result.skipped == "stale"
    assert await snapshot(w.sm) == before


async def test_a_replayed_tick_does_not_double_count_even_with_an_open_episode(
    world: World,
) -> None:
    w = world
    feeder = Feeder(w.sm)
    await open_episode(w, feeder)
    before = await snapshot(w.sm)
    tick = feeder.last_tick
    assert tick is not None
    async with write_tx(w.sm) as s:
        again = await write_tick(s, tick.t, tick, presence=presence_of(alice_three(w)))
    assert again.skipped == "replay"
    assert again.overages == ()
    assert await snapshot(w.sm) == before


async def test_the_guard_holds_the_last_applied_tick(world: World) -> None:
    w = world
    feeder = Feeder(w.sm)
    await feeder.feed_many(alice_three(w), 3)
    rows = await table_rows(w.sm, "settings")
    guard = [r for r in rows if r["key"] == LAST_TICK_KEY]
    assert len(guard) == 1
    assert json.loads(guard[0]["value_json"]) == T0 + 2 * P
    assert guard[0]["updated_by"] == "worker"
    assert guard[0]["updated_at"] == T0 + 2 * P


async def test_a_tick_instant_that_disagrees_with_the_tick_is_refused(world: World) -> None:
    w = world
    tick = DeviceTracker().observe_tick(T0, alice_three(w))
    before = await snapshot(w.sm)
    async with write_tx(w.sm) as s:
        with pytest.raises(ValueError, match="mismatch"):
            await write_tick(s, T0 + P, tick, presence={})
    assert await snapshot(w.sm) == before


async def test_a_rolled_back_tick_leaves_no_trace_and_can_be_applied_again(
    world: World,
) -> None:
    w = world
    tracker = DeviceTracker()
    tick = tracker.observe_tick(T0, alice_three(w))
    before = await snapshot(w.sm)

    with pytest.raises(Boom):
        await write_then_fail(w, T0, tick, alice_three(w), expect_events=0)
    assert await snapshot(w.sm) == before
    async with write_tx(w.sm) as s:
        redo = await write_tick(s, T0, tick, presence=presence_of(alice_three(w)))
    assert redo.applied
    daily = (await table_rows(w.sm, "user_daily"))[0]
    assert daily["active_minutes"] == 1


async def test_a_rolled_back_opening_is_reported_again_by_the_next_attempt(world: World) -> None:
    w = world
    feeder = Feeder(w.sm)
    await feeder.feed_many(quiet(w), 12)
    await feeder.feed_many(alice_three(w), 10)
    tick = feeder.tracker.observe_tick(feeder.t, alice_three(w))

    with pytest.raises(Boom):
        await write_then_fail(w, feeder.t, tick, alice_three(w), expect_events=1)
    assert await table_rows(w.sm, "device_overages") == []
    async with write_tx(w.sm) as s:
        redo = await write_tick(s, feeder.t, tick, presence=presence_of(alice_three(w)))
    assert [type(r.event) for r in redo.overages] == [OverageOpened]
    assert len(await table_rows(w.sm, "device_overages")) == 1


# --- ip_presence ------------------------------------------------------------------------------


async def test_ip_presence_extends_one_interval_and_counts_observations(world: World) -> None:
    w = world
    feeder = Feeder(w.sm)
    sets: NodeSets = {w.node_a: {w.alice: keys("203.0.113.1")}}
    await feeder.feed_many(sets, 4)
    rows = await table_rows(w.sm, "ip_presence")
    assert len(rows) == 1
    row = rows[0]
    assert (row["user_id"], row["node_id"], row["ip"], row["ip_key"]) == (
        w.alice,
        w.node_a,
        "203.0.113.1",
        "203.0.113.1",
    )
    assert (row["first_seen"], row["last_seen"], row["ticks"]) == (T0, T0 + 3 * P, 4)


async def test_one_missed_tick_does_not_split_an_interval_two_do(world: World) -> None:
    w = world
    feeder = Feeder(w.sm)
    seen: NodeSets = {w.node_a: {w.alice: keys("203.0.113.1")}}
    gone: NodeSets = {w.node_a: {}}
    await feeder.feed(seen)
    await feeder.feed(gone)
    await feeder.feed(seen)  # t - last_seen == 2P: still the same interval
    rows = await table_rows(w.sm, "ip_presence")
    assert len(rows) == 1
    assert (rows[0]["first_seen"], rows[0]["last_seen"], rows[0]["ticks"]) == (T0, T0 + 2 * P, 2)
    await feeder.feed(gone)
    await feeder.feed(gone)
    await feeder.feed(seen)  # t - last_seen == 3P: a new interval
    rows = await table_rows(w.sm, "ip_presence")
    assert len(rows) == 2
    assert (rows[1]["first_seen"], rows[1]["last_seen"], rows[1]["ticks"]) == (
        T0 + 5 * P,
        T0 + 5 * P,
        1,
    )


async def test_the_merge_gap_follows_the_configured_period(world: World) -> None:
    w = world
    settings = DeviceSettings(period_s=30, sustain_minutes=1)
    feeder = Feeder(w.sm, tracker=DeviceTracker.from_settings(settings), settings=settings)
    seen: NodeSets = {w.node_a: {w.alice: keys("203.0.113.1")}}
    await feeder.feed(seen, advance=30)
    await feeder.feed(seen, advance=30 * 2)  # a missed 30 s tick would restart the tracker...
    rows = await table_rows(w.sm, "ip_presence")
    # ...but the writer only looks at last_seen: 60 s == 2P still merges
    assert len(rows) == 1
    assert rows[0]["last_seen"] == T0 + 30


async def test_ip_presence_is_per_node_per_address_with_the_group_key(world: World) -> None:
    w = world
    feeder = Feeder(w.sm)
    v6a, v6b = "2001:db8:0:1::5", "2001:db8:0:1:aaaa::9"
    key = "2001:db8:0:1::/64"
    sets: NodeSets = {
        w.node_a: {w.alice: keys(key)},
        w.node_b: {w.alice: keys(key), w.bob: keys("203.0.113.9")},
    }
    presence = {
        w.node_a: {w.alice: {v6a: key, v6b: key}},
        w.node_b: {w.alice: {v6a: key}, w.bob: {"203.0.113.9": "203.0.113.9"}},
    }
    await feeder.feed(sets, presence=presence)
    rows = await table_rows(w.sm, "ip_presence", "user_id, node_id, ip")
    assert [(r["user_id"], r["node_id"], r["ip"], r["ip_key"]) for r in rows] == [
        (w.alice, w.node_a, v6a, key),
        (w.alice, w.node_a, v6b, key),
        (w.alice, w.node_b, v6a, key),
        (w.bob, w.node_b, "203.0.113.9", "203.0.113.9"),
    ]
    live = {r["user_id"]: r for r in await table_rows(w.sm, "user_live")}
    assert live[w.alice]["ip_count"] == 1  # one device key although three addresses


async def test_a_failed_node_writes_no_presence_and_extends_nothing(world: World) -> None:
    w = world
    feeder = Feeder(w.sm)
    seen = {w.node_a: {w.alice: keys("a")}, w.node_b: {w.alice: keys("b")}}
    await feeder.feed(seen)
    down = {w.node_a: {w.alice: keys("a")}, w.node_b: None}
    # a caller that wrongly hands presence for the failed node: it is ignored
    await feeder.feed(
        down, presence={w.node_a: {w.alice: {"a": "a"}}, w.node_b: {w.alice: {"b": "b"}}}
    )
    rows = {(r["node_id"], r["ip"]): r for r in await table_rows(w.sm, "ip_presence")}
    assert rows[(w.node_a, "a")]["last_seen"] == T0 + P
    assert rows[(w.node_b, "b")]["last_seen"] == T0  # not extended by the failed poll


async def test_a_duplicate_interval_is_resolved_to_the_newest_row(world: World) -> None:
    w = world
    ident = {"user_id": w.alice, "node_id": w.node_a, "ip": "203.0.113.1", "ip_key": "203.0.113.1"}
    async with write_tx(w.sm) as s:
        await s.execute(
            insert(IpPresence),
            [
                {**ident, "first_seen": T0 - 900, "last_seen": T0 - 2 * P, "ticks": 5},
                {**ident, "first_seen": T0 - 600, "last_seen": T0 - P, "ticks": 7},  # the newer
            ],
        )
    feeder = Feeder(w.sm)
    await feeder.feed({w.node_a: {w.alice: keys("203.0.113.1")}})
    rows = await table_rows(w.sm, "ip_presence", "id")
    assert [(r["last_seen"], r["ticks"]) for r in rows] == [(T0 - 2 * P, 5), (T0, 8)]


async def test_presence_of_offline_or_unlisted_users_is_ignored(world: World) -> None:
    w = world
    feeder = Feeder(w.sm)
    sets: NodeSets = {w.node_a: {w.alice: keys("a")}}
    presence = {w.node_a: {w.alice: {"a": "a"}, w.bob: {"x": "x"}}}  # bob is not online
    await feeder.feed(sets, presence=presence)
    assert {r["user_id"] for r in await table_rows(w.sm, "ip_presence")} == {w.alice}


async def test_ip_presence_never_counts_the_same_tick_twice(world: World) -> None:
    w = world
    tick = DeviceTracker().observe_tick(T0, {w.node_a: {w.alice: keys("a")}})
    presence = presence_of({w.node_a: {w.alice: keys("a")}})
    async with write_tx(w.sm) as s:
        for _ in range(3):
            await _write_presence(s, T0, tick, presence, tick.users, 2 * P)
    rows = await table_rows(w.sm, "ip_presence")
    assert len(rows) == 1
    assert rows[0]["ticks"] == 1
    # the next tick extends exactly once
    later = DeviceTracker().observe_tick(T0 + P, {w.node_a: {w.alice: keys("a")}})
    async with write_tx(w.sm) as s:
        for _ in range(2):
            await _write_presence(s, T0 + P, later, presence, later.users, 2 * P)
    rows = await table_rows(w.sm, "ip_presence")
    assert (rows[0]["ticks"], rows[0]["last_seen"]) == (2, T0 + P)


# --- device_runs ------------------------------------------------------------------------------


async def test_device_runs_run_length_encode_count_and_partial(world: World) -> None:
    w = world
    feeder = Feeder(w.sm)
    one: NodeSets = {w.node_a: {w.alice: keys("a")}, w.node_b: {}}
    two: NodeSets = {w.node_a: {w.alice: keys("a", "b")}, w.node_b: {}}
    two_partial: NodeSets = {w.node_a: {w.alice: keys("a", "b")}, w.node_b: None}
    gone: NodeSets = {w.node_a: {}, w.node_b: {}}
    for sets in (one, one, two, two, two_partial, gone, two):
        await feeder.feed(sets)
    runs = await table_rows(w.sm, "device_runs", "start_ts")
    assert [(r["start_ts"], r["end_ts"], r["count"], r["partial"]) for r in runs] == [
        (T0, T0 + P, 1, 0),
        (T0 + 2 * P, T0 + 3 * P, 2, 0),
        (T0 + 4 * P, T0 + 4 * P, 2, 1),
        (T0 + 6 * P, T0 + 6 * P, 2, 0),
    ]
    assert {r["user_id"] for r in runs} == {w.alice}


async def test_a_gap_of_one_tick_ends_a_run_even_with_the_same_count(world: World) -> None:
    w = world
    feeder = Feeder(w.sm)
    on: NodeSets = {w.node_a: {w.alice: keys("a")}}
    off: NodeSets = {w.node_a: {}}
    for sets in (on, off, on):
        await feeder.feed(sets)
    runs = await table_rows(w.sm, "device_runs", "start_ts")
    assert [(r["start_ts"], r["end_ts"]) for r in runs] == [(T0, T0), (T0 + 2 * P, T0 + 2 * P)]


async def test_device_runs_are_independent_per_user(world: World) -> None:
    w = world
    feeder = Feeder(w.sm)
    both: NodeSets = {w.node_a: {w.alice: keys("a"), w.bob: keys("x", "y")}}
    only_bob: NodeSets = {w.node_a: {w.bob: keys("x", "y")}}
    for sets in (both, both, only_bob):
        await feeder.feed(sets)
    runs = await table_rows(w.sm, "device_runs", "user_id, start_ts")
    assert [(r["user_id"], r["start_ts"], r["end_ts"], r["count"]) for r in runs] == [
        (w.alice, T0, T0 + P, 1),
        (w.bob, T0, T0 + 2 * P, 2),
    ]


async def test_a_tick_that_is_not_one_period_later_starts_a_new_run(world: World) -> None:
    w = world
    on: NodeSets = {w.node_a: {w.alice: keys("a")}}
    tracker = DeviceTracker()
    for t in (T0, T0 + 30, T0 + 90, T0 + 150):  # 30 s, 60 s, 60 s apart
        tick = tracker.observe_tick(t, on)
        async with write_tx(w.sm) as s:
            await write_tick(s, t, tick, presence=presence_of(on))
    runs = await table_rows(w.sm, "device_runs", "start_ts")
    # T0 and T0+30 are only half a period apart, so the second tick begins its own run;
    # T0+30 -> T0+90 -> T0+150 are whole periods apart and continue it
    assert [(r["start_ts"], r["end_ts"]) for r in runs] == [(T0, T0), (T0 + 30, T0 + 150)]


async def test_a_run_is_never_written_twice_for_one_tick(world: World) -> None:
    w = world
    tracker = DeviceTracker()
    first = tracker.observe_tick(T0, {w.node_a: {w.alice: keys("a")}})
    second = tracker.observe_tick(T0 + P, {w.node_a: {w.alice: keys("a")}})
    async with write_tx(w.sm) as s:
        await _write_runs(s, T0, first.users, P)
        await _write_runs(s, T0, first.users, P)  # replay of the first tick
        await _write_runs(s, T0 + P, second.users, P)
        await _write_runs(s, T0 + P, second.users, P)
    runs = await table_rows(w.sm, "device_runs")
    assert [(r["start_ts"], r["end_ts"], r["count"]) for r in runs] == [(T0, T0 + P, 1)]


async def test_zero_device_ticks_are_not_stored_as_runs(world: World) -> None:
    w = world
    feeder = Feeder(w.sm)
    await feeder.feed_many(quiet(w), 5)
    assert await table_rows(w.sm, "device_runs") == []


# --- user_live --------------------------------------------------------------------------------


async def test_user_live_is_upserted_and_users_who_left_are_deleted(world: World) -> None:
    w = world
    feeder = Feeder(w.sm)
    await feeder.feed({w.node_a: {w.alice: keys("a", "b")}, w.node_b: {w.alice: keys("b")}})
    live = await table_rows(w.sm, "user_live")
    assert len(live) == 1
    row = live[0]
    assert (row["user_id"], row["ts"], row["ip_count"], row["sustained"]) == (w.alice, T0, 2, None)
    assert json.loads(row["ips_json"]) == {"a": [w.node_a], "b": [w.node_a, w.node_b]}
    assert json.loads(row["per_node_json"]) == {str(w.node_a): 2, str(w.node_b): 1}
    assert row["connections"] is None
    # the full poll fills in connections; the next tick must leave it alone
    async with write_tx(w.sm) as s:
        await s.execute(text("UPDATE user_live SET connections = 7"))
    await feeder.feed({w.node_a: {w.alice: keys("a", "b", "c")}})
    row = (await table_rows(w.sm, "user_live"))[0]
    assert (row["ts"], row["ip_count"], row["connections"]) == (T0 + P, 3, 7)
    assert json.loads(row["per_node_json"]) == {str(w.node_a): 3}
    # alice leaves, bob arrives
    await feeder.feed({w.node_a: {w.bob: keys("x")}})
    live = await table_rows(w.sm, "user_live")
    assert [r["user_id"] for r in live] == [w.bob]
    # nobody online: the table is empty
    await feeder.feed(quiet(w))
    assert await table_rows(w.sm, "user_live") == []


async def test_user_live_holds_the_sustained_value_once_defined(world: World) -> None:
    w = world
    feeder = Feeder(w.sm)
    await feeder.feed_many(alice_three(w), 11)
    row = (await table_rows(w.sm, "user_live"))[0]
    assert (row["ip_count"], row["sustained"]) == (3, 3)
    await feeder.feed({w.node_a: {w.alice: keys("a")}})
    row = (await table_rows(w.sm, "user_live"))[0]
    assert (row["ip_count"], row["sustained"]) == (1, 1)


# --- user_daily / user_node_daily -------------------------------------------------------------


async def test_daily_values_follow_maxima_counters_and_the_evidence_at_the_peak(
    world: World,
) -> None:
    w = world
    feeder = Feeder(w.sm)
    a: NodeSets = {w.node_a: {w.alice: keys("a")}, w.node_b: {}}
    ab: NodeSets = {w.node_a: {w.alice: keys("a", "b")}, w.node_b: {}}
    abc: NodeSets = {w.node_a: {w.alice: keys("a", "b", "c")}, w.node_b: {}}
    await feeder.feed_many(a, 11)  # S = 1 from the 11th tick
    row = (await table_rows(w.sm, "user_daily"))[0]
    assert (row["day"], row["active_minutes"], row["max_instant"]) == (DAY, 11, 1)
    assert (row["max_sustained"], row["sustained_at"]) == (1, T0 + 10 * P)
    assert json.loads(row["sustained_ips_json"]) == {"a": 11}
    await feeder.feed_many(ab, 10)  # c = 2, S stays 1 while the 1-device ticks are in the window
    row = (await table_rows(w.sm, "user_daily"))[0]
    assert (row["max_instant"], row["max_sustained"], row["sustained_at"]) == (2, 1, T0 + 10 * P)
    await feeder.feed(ab)  # S = 2 for the first time
    peak = feeder.t - P
    row = (await table_rows(w.sm, "user_daily"))[0]
    assert (row["max_sustained"], row["sustained_at"]) == (2, peak)
    assert json.loads(row["sustained_ips_json"]) == {"a": 11, "b": 11}
    await feeder.feed_many(ab, 5)  # a tie does not move the evidence
    row = (await table_rows(w.sm, "user_daily"))[0]
    assert (row["max_sustained"], row["sustained_at"]) == (2, peak)
    await feeder.feed(abc)  # c = 3 briefly: max_instant rises, S does not
    row = (await table_rows(w.sm, "user_daily"))[0]
    assert (row["max_instant"], row["max_sustained"], row["sustained_at"]) == (3, 2, peak)
    await feeder.feed_many(a, 12)  # quieter again: nothing recorded as a maximum may fall
    row = (await table_rows(w.sm, "user_daily"))[0]
    assert (row["max_instant"], row["max_sustained"], row["sustained_at"]) == (3, 2, peak)
    assert json.loads(row["sustained_ips_json"]) == {"a": 11, "b": 11}
    assert row["active_minutes"] == 11 + 10 + 1 + 5 + 1 + 12
    assert row["allowed_devices"] == 2
    assert row["minutes_over"] == 0  # S never exceeded the 2 allowed
    assert row["partial_minutes"] == 0
    assert row["bytes"] == 0
    assert row["distinct_ips"] is None  # the nightly job fills this


async def test_minutes_over_counts_the_ticks_with_s_above_the_allowance(world: World) -> None:
    w = world
    feeder = Feeder(w.sm)
    await feeder.feed_many(quiet(w), 12)
    await feeder.feed_many(alice_three(w), 25)
    row = (await table_rows(w.sm, "user_daily"))[0]
    assert row["active_minutes"] == 25
    assert row["minutes_over"] == 15  # S = 3 from the 11th tick of presence on
    assert row["max_sustained"] == 3
    assert row["sustained_at"] == T0 + (12 + 10) * P
    assert json.loads(row["sustained_ips_json"]) == {"a": 11, "b": 11, "c": 11}


async def test_partial_minutes_count_ticks_with_a_failed_poll(world: World) -> None:
    w = world
    feeder = Feeder(w.sm)
    up: NodeSets = {w.node_a: {w.alice: keys("a")}, w.node_b: {}}
    down: NodeSets = {w.node_a: {w.alice: keys("a")}, w.node_b: None}
    for sets in (up, down, down, up):
        await feeder.feed(sets)
    row = (await table_rows(w.sm, "user_daily"))[0]
    assert (row["active_minutes"], row["partial_minutes"]) == (4, 2)


async def test_a_partial_tick_counts_for_users_with_a_row_today_even_when_offline(
    world: World,
) -> None:
    w = world
    feeder = Feeder(w.sm)
    both: NodeSets = {w.node_a: {w.alice: keys("a"), w.bob: keys("x")}, w.node_b: {}}
    nobody_failed: NodeSets = {w.node_a: {}, w.node_b: None}
    only_carol_failed: NodeSets = {w.node_a: {w.carol: keys("c")}, w.node_b: None}
    await feeder.feed(both)  # alice and bob get a row; carol has none yet
    await feeder.feed(nobody_failed)  # partial, everyone offline
    await feeder.feed(only_carol_failed)  # partial; carol's first minute of the day
    rows = {r["user_id"]: r for r in await table_rows(w.sm, "user_daily")}
    assert {u: r["partial_minutes"] for u, r in rows.items()} == {w.alice: 2, w.bob: 2, w.carol: 1}
    assert {u: r["active_minutes"] for u, r in rows.items()} == {w.alice: 1, w.bob: 1, w.carol: 1}
    # a user who was never online today is not given a row by a partial tick
    assert w.probe not in rows
    await feeder.feed(both)  # a clean tick adds nothing to partial_minutes
    rows = {r["user_id"]: r for r in await table_rows(w.sm, "user_daily")}
    assert {u: r["partial_minutes"] for u, r in rows.items()} == {w.alice: 2, w.bob: 2, w.carol: 1}


async def test_partial_minutes_are_kept_per_day(world: World) -> None:
    w = world
    feeder = Feeder(w.sm, t=MSK_MIDNIGHT - P)
    on_failed: NodeSets = {w.node_a: {w.alice: keys("a")}, w.node_b: None}
    off_failed: NodeSets = {w.node_a: {}, w.node_b: None}
    await feeder.feed(on_failed)  # 23:59, alice's row for the old day
    await feeder.feed(off_failed)  # 00:00 of the new day: alice has no row there yet
    (first,) = await table_rows(w.sm, "user_daily")
    assert (first["day"], first["partial_minutes"]) == (DAY, 1)


async def test_the_latest_allowance_of_the_day_is_kept(world: World) -> None:
    w = world
    feeder = Feeder(w.sm)
    on: NodeSets = {w.node_a: {w.alice: keys("a")}}
    await feeder.feed(on)
    assert (await table_rows(w.sm, "user_daily"))[0]["allowed_devices"] == 2
    async with write_tx(w.sm) as s:
        await s.execute(update(Plan).where(Plan.id == w.plan2).values(devices=4))
    await feeder.feed(on)
    assert (await table_rows(w.sm, "user_daily"))[0]["allowed_devices"] == 4
    async with write_tx(w.sm) as s:
        await s.execute(update(Plan).where(Plan.id == w.plan2).values(devices=None))
    await feeder.feed(on)
    assert (await table_rows(w.sm, "user_daily"))[0]["allowed_devices"] is None


async def test_user_node_daily_counts_minutes_and_peaks_per_node(world: World) -> None:
    w = world
    feeder = Feeder(w.sm)
    await feeder.feed({w.node_a: {w.alice: keys("a", "b")}, w.node_b: {w.alice: keys("b")}})
    await feeder.feed({w.node_a: {w.alice: keys("a")}, w.node_b: {w.alice: keys("b", "c", "d")}})
    await feeder.feed({w.node_a: {}, w.node_b: {w.alice: keys("b")}})
    rows = await table_rows(w.sm, "user_node_daily", "node_id")
    assert [(r["user_id"], r["node_id"], r["day"]) for r in rows] == [
        (w.alice, w.node_a, DAY),
        (w.alice, w.node_b, DAY),
    ]
    assert [(r["active_minutes"], r["max_ips"]) for r in rows] == [(2, 2), (3, 3)]
    assert all(r["bytes"] == 0 and r["max_connections"] == 0 for r in rows)


async def test_a_failed_node_adds_no_per_node_minutes(world: World) -> None:
    w = world
    feeder = Feeder(w.sm)
    await feeder.feed({w.node_a: {w.alice: keys("a")}, w.node_b: {w.alice: keys("b")}})
    await feeder.feed({w.node_a: {w.alice: keys("a")}, w.node_b: None})
    rows = {r["node_id"]: r for r in await table_rows(w.sm, "user_node_daily")}
    assert rows[w.node_a]["active_minutes"] == 2
    assert rows[w.node_b]["active_minutes"] == 1


# --- day rollover -----------------------------------------------------------------------------


async def test_the_day_changes_at_midnight_moscow_time(world: World) -> None:
    w = world
    feeder = Feeder(w.sm, t=MSK_MIDNIGHT - 3 * P)
    on: NodeSets = {w.node_a: {w.alice: keys("a", "b")}}
    results = await feeder.feed_many(on, 6)
    assert [r.day for r in results] == [DAY, DAY, DAY, NEXT_DAY, NEXT_DAY, NEXT_DAY]
    assert [r["day"] for r in await table_rows(w.sm, "user_daily", "day")] == [DAY, NEXT_DAY]
    first, second = await table_rows(w.sm, "user_daily", "day")
    assert (first["active_minutes"], second["active_minutes"]) == (3, 3)
    node_rows = await table_rows(w.sm, "user_node_daily", "day")
    assert [(r["day"], r["active_minutes"]) for r in node_rows] == [(DAY, 3), (NEXT_DAY, 3)]
    polls = await table_rows(w.sm, "node_daily", "node_id, day")
    assert [(r["node_id"], r["day"], r["polls_ok"]) for r in polls] == [
        (w.node_a, DAY, 3),
        (w.node_a, NEXT_DAY, 3),
    ]


async def test_the_last_minute_of_the_day_is_still_that_day(world: World) -> None:
    w = world
    feeder = Feeder(w.sm, t=MSK_MIDNIGHT - P)  # 23:59:00
    result = await feeder.feed({w.node_a: {w.alice: keys("a")}})
    assert result.day == DAY
    result = await feeder.feed({w.node_a: {w.alice: keys("a")}})  # 00:00:00
    assert result.day == NEXT_DAY


async def test_the_sustained_window_runs_across_midnight(world: World) -> None:
    w = world
    feeder = Feeder(w.sm, t=MSK_MIDNIGHT - 13 * P)
    await feeder.feed_many(quiet(w), 2)
    await feeder.feed_many(alice_three(w), 13)  # 11 ticks before midnight, 2 after it
    day1, day2 = await table_rows(w.sm, "user_daily", "day")
    assert day1["day"] == DAY
    assert day2["day"] == NEXT_DAY
    assert (day1["max_sustained"], day1["minutes_over"]) == (
        3,
        1,
    )  # only the tick that completes it
    assert (day2["max_sustained"], day2["minutes_over"], day2["active_minutes"]) == (3, 2, 2)
    assert day2["sustained_at"] == MSK_MIDNIGHT
    assert day1["sustained_at"] == MSK_MIDNIGHT - P


# --- node_daily -------------------------------------------------------------------------------


async def test_node_daily_counts_polls_and_keeps_the_maxima(world: World) -> None:
    w = world
    feeder = Feeder(w.sm)
    await feeder.feed(
        {
            w.node_a: {w.alice: keys("a", "b"), w.bob: keys("x")},
            w.node_b: {w.alice: keys("b")},
        }
    )
    rows = {r["node_id"]: r for r in await table_rows(w.sm, "node_daily")}
    assert (rows[w.node_a]["max_users_online"], rows[w.node_a]["max_ips_online"]) == (2, 3)
    assert (rows[w.node_b]["max_users_online"], rows[w.node_b]["max_ips_online"]) == (1, 1)
    # a quieter tick and a failed poll never lower the maxima, they only count
    await feeder.feed({w.node_a: {w.bob: keys("x")}, w.node_b: None})
    await feeder.feed(
        {w.node_a: {w.alice: keys("a", "b", "c"), w.bob: keys("x", "y")}, w.node_b: None}
    )
    rows = {r["node_id"]: r for r in await table_rows(w.sm, "node_daily")}
    a, b = rows[w.node_a], rows[w.node_b]
    assert (a["polls_ok"], a["polls_failed"]) == (3, 0)
    assert (a["max_users_online"], a["max_ips_online"]) == (2, 5)
    assert (b["polls_ok"], b["polls_failed"]) == (1, 2)
    assert (b["max_users_online"], b["max_ips_online"]) == (1, 1)
    assert (a["bytes"], a["restarts"], a["max_connections"]) == (0, 0, None)


async def test_a_node_whose_first_poll_of_the_day_failed_has_null_maxima_until_it_answers(
    world: World,
) -> None:
    w = world
    feeder = Feeder(w.sm)
    await feeder.feed({w.node_a: {w.alice: keys("a")}, w.node_b: None})
    row = {r["node_id"]: r for r in await table_rows(w.sm, "node_daily")}[w.node_b]
    assert (row["polls_ok"], row["polls_failed"]) == (0, 1)
    assert (row["max_users_online"], row["max_ips_online"]) == (None, None)
    await feeder.feed({w.node_a: {w.alice: keys("a")}, w.node_b: {w.alice: keys("b")}})
    row = {r["node_id"]: r for r in await table_rows(w.sm, "node_daily")}[w.node_b]
    assert (row["polls_ok"], row["polls_failed"]) == (1, 1)
    assert (row["max_users_online"], row["max_ips_online"]) == (1, 1)


async def test_a_node_with_nobody_online_still_counts_the_poll_with_zero_maxima(
    world: World,
) -> None:
    w = world
    feeder = Feeder(w.sm)
    await feeder.feed(quiet(w))
    rows = await table_rows(w.sm, "node_daily", "node_id")
    assert [(r["polls_ok"], r["max_users_online"], r["max_ips_online"]) for r in rows] == [
        (1, 0, 0),
        (1, 0, 0),
    ]


# --- several users in one tick ----------------------------------------------------------------


async def test_many_users_in_one_tick_get_their_own_rows(world: World) -> None:
    w = world
    feeder = Feeder(w.sm)
    sets: NodeSets = {
        w.node_a: {w.alice: keys("a1", "a2", "a3"), w.bob: keys("b1"), w.carol: keys("c1", "c2")},
        w.node_b: {w.alice: keys("a3"), w.bob: keys("b1", "b2")},
    }
    await feeder.feed_many(sets, 12)
    daily = {r["user_id"]: r for r in await table_rows(w.sm, "user_daily")}
    assert {u: (r["max_instant"], r["max_sustained"]) for u, r in daily.items()} == {
        w.alice: (3, 3),
        w.bob: (2, 2),
        w.carol: (2, 2),
    }
    assert {u: r["allowed_devices"] for u, r in daily.items()} == {
        w.alice: 2,
        w.bob: 2,
        w.carol: None,
    }
    overages = await table_rows(w.sm, "device_overages")
    assert [r["user_id"] for r in overages] == [w.alice]  # bob has exactly 2 on a 2-device plan


async def test_two_users_open_episodes_on_the_same_tick(world: World) -> None:
    w = world
    feeder = Feeder(w.sm)
    both: NodeSets = {
        w.node_a: {w.alice: keys("a", "b", "c"), w.bob: keys("x", "y", "z", "w")},
    }
    results = await feeder.feed_many(both, 11)
    records = results[-1].overages
    assert [r.event.user_id for r in records] == sorted([w.alice, w.bob])
    ids = {r.event.user_id: r.episode_id for r in records}
    assert len(set(ids.values())) == 2
    rows = {r["user_id"]: r for r in await table_rows(w.sm, "device_overages")}
    assert (rows[w.alice]["max_sustained"], rows[w.bob]["max_sustained"]) == (3, 4)
    assert {r.dedup_key for r in records} == {f"devover:{ids[w.alice]}", f"devover:{ids[w.bob]}"}


# --- the stored episode is the source of truth -------------------------------------------------


async def test_an_episode_row_without_alerted_max_does_not_escalate_spuriously(
    world: World,
) -> None:
    w = world
    async with write_tx(w.sm) as s:
        await s.execute(
            insert(DeviceOverage).values(
                user_id=w.alice, started_at=T0 - 900, allowed=2, max_sustained=3, alerted_max=None
            )
        )
    feeder = Feeder(w.sm)
    results = await feeder.feed_many(alice_three(w), 12)
    assert all(r.overages == () for r in results)  # 3 is not above the (implied) announced 3


async def test_updates_and_closures_only_touch_the_open_episode_not_earlier_ones(
    world: World,
) -> None:
    w = world
    old = {
        "user_id": w.alice,
        "started_at": T0 - 90_000,
        "ended_at": T0 - 80_000,
        "allowed": 1,
        "max_sustained": 2,
        "alerted_max": 2,
        "below_since": T0 - 85_000,
    }
    async with write_tx(w.sm) as s:
        await s.execute(insert(DeviceOverage).values(**old))
    feeder = Feeder(w.sm)
    four: NodeSets = {w.node_a: {w.alice: keys("a", "b")}, w.node_b: {w.alice: keys("c", "d")}}
    await feeder.feed_many(quiet(w), 12)
    await feeder.feed_many(alice_three(w), 11)  # opens the second episode
    await feeder.feed_many(four, 11)  # escalates it: an UPDATE of the open row
    await feeder.feed_many(alice_two(w), 61)  # and closes it
    rows = await table_rows(w.sm, "device_overages", "id")
    assert len(rows) == 2
    first, second = rows
    assert {k: first[k] for k in old} == old  # the earlier episode is untouched
    assert (second["max_sustained"], second["alerted_max"], second["allowed"]) == (4, 4, 2)
    assert second["ended_at"] is not None


async def test_lookups_stay_correct_when_the_in_list_is_split_into_chunks(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(tick_writer_module, "_CHUNK", 2)
    w = world
    async with write_tx(w.sm) as s:
        extra = [await add_user(s, f"u{i}", w.plan2, index=10 + i) for i in range(5)]
    feeder = Feeder(w.sm)
    users = [w.alice, w.bob, w.carol, w.probe, *extra]
    sets: NodeSets = {w.node_a: {u: keys(f"k{u}") for u in users}}
    await feeder.feed_many(sets, 3)
    runs = await table_rows(w.sm, "device_runs", "user_id")
    assert [r["user_id"] for r in runs] == sorted(u for u in users if u != w.probe)
    assert {(r["start_ts"], r["end_ts"]) for r in runs} == {(T0, T0 + 2 * P)}
    daily = await table_rows(w.sm, "user_daily", "user_id")
    assert {r["active_minutes"] for r in daily} == {3}


def test_the_in_list_chunk_stays_below_the_oldest_sqlite_variable_limit() -> None:
    assert 1 <= tick_writer_module._CHUNK <= 900  # SQLite before 3.32 allows 999 variables


async def test_acknowledgement_and_note_survive_updates_and_closing(world: World) -> None:
    w = world
    feeder = Feeder(w.sm)
    await open_episode(w, feeder)
    async with write_tx(w.sm) as s:
        await s.execute(
            update(DeviceOverage).values(acknowledged_at=T0 + 5, note="friend of the family")
        )
    await feeder.feed_many(alice_two(w), 62)
    row = (await table_rows(w.sm, "device_overages"))[0]
    assert row["ended_at"] is not None
    assert (row["acknowledged_at"], row["note"]) == (T0 + 5, "friend of the family")


async def test_an_open_episode_of_an_unknown_user_is_not_touched(world: World) -> None:
    w = world
    async with write_tx(w.sm) as s:
        await s.execute(
            insert(DeviceOverage).values(
                user_id=424242, started_at=T0 - 900, allowed=1, max_sustained=2, alerted_max=2
            )
        )
    feeder = Feeder(w.sm)
    await feeder.feed_many(quiet(w), 15)
    row = (await table_rows(w.sm, "device_overages"))[0]
    assert (row["ended_at"], row["below_since"]) == (None, None)


async def test_closed_events_use_the_stored_allowance_when_the_limit_was_lifted(
    world: World,
) -> None:
    w = world
    feeder = Feeder(w.sm)
    await open_episode(w, feeder)
    async with write_tx(w.sm) as s:
        await s.execute(update(User).where(User.id == w.alice).values(devices_override=None))
        await s.execute(update(Plan).where(Plan.id == w.plan2).values(devices=None))
    result = await feeder.feed(alice_three(w))
    assert [type(r.event) for r in result.overages] == [OverageClosed]
    assert (await table_rows(w.sm, "device_overages"))[0]["allowed"] == 2


# --- the result -------------------------------------------------------------------------------


async def test_the_result_reports_what_was_written(world: World) -> None:
    w = world
    feeder = Feeder(w.sm)
    result = await feeder.feed({w.node_a: {w.alice: keys("a"), w.probe: keys("p")}})
    assert result == TickWriteResult(
        applied=True, skipped=None, day=DAY, users_written=1, overages=()
    )


async def test_an_empty_tick_writes_only_node_counters_and_the_guard(world: World) -> None:
    w = world
    feeder = Feeder(w.sm)
    result = await feeder.feed({})
    assert result.applied
    assert result.users_written == 0
    snap = await snapshot(w.sm)
    assert snap["user_daily"] == []
    assert snap["user_live"] == []
    assert snap["ip_presence"] == []
    assert snap["node_daily"] == []
    assert [r["key"] for r in snap["settings"]] == [LAST_TICK_KEY]


# --- settings ---------------------------------------------------------------------------------


async def test_load_device_settings_defaults_and_overrides(sessionmaker: SessionMaker) -> None:
    async with sessionmaker() as s:
        assert await load_device_settings(s) == DeviceSettings()
    async with write_tx(sessionmaker) as s:
        for key, value in {
            "devices.sustain_minutes": "5",
            "devices.episode_close_minutes": "30",
            "devices.ipv4_prefix": "24",
            "devices.ipv6_prefix": "56",
        }.items():
            s.add(Setting(key=key, value_json=value, value_enc=None, updated_at=T0))
        s.add(Setting(key="devices.unrelated", value_json="1", value_enc=None, updated_at=T0))
    async with sessionmaker() as s:
        loaded = await load_device_settings(s)
    assert loaded == DeviceSettings(5, 60, 30, 24, 56)


async def test_load_device_settings_ignores_null_values(sessionmaker: SessionMaker) -> None:
    async with write_tx(sessionmaker) as s:
        s.add(
            Setting(key="devices.sustain_minutes", value_json=None, value_enc=None, updated_at=T0)
        )
    async with sessionmaker() as s:
        assert await load_device_settings(s) == DeviceSettings()


@pytest.mark.parametrize(
    ("value", "needle"),
    [("not json", "not valid JSON"), ('"ten"', "devices.sustain_minutes"), ("0", "sustain")],
)
async def test_load_device_settings_rejects_bad_values_naming_the_key(
    sessionmaker: SessionMaker, value: str, needle: str
) -> None:
    async with write_tx(sessionmaker) as s:
        s.add(
            Setting(key="devices.sustain_minutes", value_json=value, value_enc=None, updated_at=T0)
        )
    async with sessionmaker() as s:
        with pytest.raises(ValueError, match=needle) as info:
            await load_device_settings(s)
    assert "devices.sustain_minutes" in str(info.value)


async def test_the_configured_hold_time_is_used(world: World) -> None:
    w = world
    settings = DeviceSettings(episode_close_minutes=5)
    feeder = Feeder(w.sm, tracker=DeviceTracker.from_settings(settings), settings=settings)
    await feeder.feed_many(quiet(w), 12)
    await feeder.feed_many(alice_three(w), 11)
    first_below = feeder.t
    await feeder.feed_many(alice_two(w), 5)
    assert (await table_rows(w.sm, "device_overages"))[0]["ended_at"] is None
    result = await feeder.feed(alice_two(w))
    assert [type(r.event) for r in result.overages] == [OverageClosed]
    assert (await table_rows(w.sm, "device_overages"))[0]["ended_at"] == first_below + 300
