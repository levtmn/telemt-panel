"""Acceptance scenario 1 (design M2): sustained devices over two nodes, via the fast poller.

3 IPs of a user on a 2-device plan held for >= 11 ticks (a full 10 minutes) give exactly one
episode; 9 (or 10) ticks give none. The episode events leave the poller as ``OverageRecord``s
and reach ``enqueue_overage`` inside the tick's own transaction.
"""

from __future__ import annotations

import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from mtpanel.db.engine import in_write_tx
from mtpanel.domain.devices import OverageEscalated, OverageOpened, devover_dedup_key
from mtpanel.domain.tick_writer import OverageRecord
from mtpanel.worker.poller import FastPoller, FastTickReport
from tests.integration.worker_poller.support import T0, Fleet

A, B, C, D = "203.0.113.1", "203.0.113.2", "203.0.113.3", "203.0.113.4"


async def setup_alice(fleet: Fleet, *, devices: int | None = 2) -> None:
    await fleet.add_node("node-a")
    await fleet.add_node("node-b")
    await fleet.add_user("alice", devices=devices)


def connect(fleet: Fleet, *, a: list[str], b: list[str]) -> None:
    fleet.nodes["node-a"].state.set_active_ips("alice", a)
    fleet.nodes["node-b"].state.set_active_ips("alice", b)


async def run(fleet: Fleet, poller: FastPoller, n: int, first: bool = True) -> list[FastTickReport]:
    """``n`` consecutive ticks; the first one at the current instant when ``first``."""
    reports = []
    for i in range(n):
        if not (first and i == 0):
            fleet.clock.advance(60)
        reports.append(await poller.run_tick())
    return reports


def records(reports: list[FastTickReport]) -> list[OverageRecord]:
    return [r for report in reports for r in report.overages]


async def episodes(fleet: Fleet) -> list[dict[str, object]]:
    return await fleet.rows("SELECT * FROM device_overages ORDER BY id")


async def test_eleven_ticks_of_three_devices_open_exactly_one_episode(fleet: Fleet) -> None:
    await setup_alice(fleet)
    connect(fleet, a=[A, B], b=[C])
    poller = fleet.fast()
    reports = await run(fleet, poller, 11)
    found = records(reports)
    assert len(found) == 1
    (record,) = found
    assert isinstance(record.event, OverageOpened)
    assert (record.event.allowed, record.event.sustained) == (2, 3)
    assert record.event.user_id == fleet.user_ids["alice"]
    assert record.dedup_key == devover_dedup_key(record.episode_id)
    # the record belongs to the 11th tick, the first with a full window
    assert reports[-1].overages == (record,)
    assert all(r.overages == () for r in reports[:-1])
    (row,) = await episodes(fleet)
    assert row["id"] == record.episode_id
    assert (row["allowed"], row["max_sustained"], row["alerted_max"]) == (2, 3, 3)
    assert (row["started_at"], row["ended_at"]) == (T0 + 600, None)


@pytest.mark.parametrize("ticks", [9, 10])
async def test_fewer_than_eleven_ticks_open_nothing(fleet: Fleet, ticks: int) -> None:
    await setup_alice(fleet)
    connect(fleet, a=[A, B], b=[C])
    poller = fleet.fast()
    assert records(await run(fleet, poller, ticks)) == []
    assert await episodes(fleet) == []


async def test_a_third_device_that_leaves_after_ten_ticks_is_not_sustained(fleet: Fleet) -> None:
    await setup_alice(fleet)
    connect(fleet, a=[A, B], b=[C])
    poller = fleet.fast()
    found = records(await run(fleet, poller, 10))
    fleet.nodes["node-b"].state.set_active_ips("alice", [])  # C disconnects
    found += records(await run(fleet, poller, 12, first=False))
    assert found == []
    assert await episodes(fleet) == []


async def test_a_gap_in_the_third_device_resets_the_count(fleet: Fleet) -> None:
    await setup_alice(fleet)
    connect(fleet, a=[A, B], b=[C])
    poller = fleet.fast()
    found = records(await run(fleet, poller, 8))
    fleet.nodes["node-b"].state.set_active_ips("alice", [])
    found += records(await run(fleet, poller, 1, first=False))  # one minute without C
    fleet.nodes["node-b"].state.set_active_ips("alice", [C])
    found += records(await run(fleet, poller, 10, first=False))  # 10 ticks with C again
    assert found == []
    found += records(await run(fleet, poller, 1, first=False))  # the 11th in a row
    assert len(found) == 1


async def test_the_same_address_on_two_nodes_is_one_device(fleet: Fleet) -> None:
    await setup_alice(fleet)
    connect(fleet, a=[A, B], b=[A, B])
    assert records(await run(fleet, fleet.fast(), 14)) == []
    (live,) = await fleet.rows("SELECT ip_count, sustained FROM user_live")
    assert (live["ip_count"], live["sustained"]) == (2, 2)


async def test_a_plan_without_a_limit_is_never_flagged(fleet: Fleet) -> None:
    await setup_alice(fleet, devices=None)
    connect(fleet, a=[A, B, C, D], b=[])
    assert records(await run(fleet, fleet.fast(), 13)) == []


async def test_no_second_record_while_nothing_changes_and_one_escalation_when_it_grows(
    fleet: Fleet,
) -> None:
    await setup_alice(fleet)
    connect(fleet, a=[A, B], b=[C])
    poller = fleet.fast()
    reports = await run(fleet, poller, 11)
    assert len(records(reports)) == 1
    quiet = await run(fleet, poller, 6, first=False)  # still three devices
    assert records(quiet) == []
    fleet.nodes["node-b"].state.set_active_ips("alice", [C, D])  # a fourth device joins
    grown = await run(fleet, poller, 12, first=False)
    found = records(grown)
    assert len(found) == 1
    (record,) = found
    assert isinstance(record.event, OverageEscalated)
    assert (record.event.sustained, record.event.previous_max) == (4, 3)
    assert record.dedup_key == devover_dedup_key(record.episode_id, 4)
    assert record.dedup_key.endswith(":max:4")
    # the 4th device has been there for 11 ticks only on the last tick of the run
    assert grown[10].overages == (record,)
    (row,) = await episodes(fleet)
    assert (row["max_sustained"], row["alerted_max"]) == (4, 4)


async def test_a_worker_restart_does_not_open_a_second_episode(fleet: Fleet) -> None:
    await setup_alice(fleet)
    connect(fleet, a=[A, B], b=[C])
    first = fleet.fast()
    assert len(records(await run(fleet, first, 11))) == 1
    second = fleet.fast()  # a new process: the window is empty
    after = records(await run(fleet, second, 14, first=False))
    assert after == []  # the episode is in the database; no new open, no new message
    assert len(await episodes(fleet)) == 1


async def test_enqueue_overage_runs_inside_the_tick_transaction(fleet: Fleet) -> None:
    await setup_alice(fleet)
    connect(fleet, a=[A, B], b=[C])
    calls: list[tuple[bool, OverageRecord]] = []

    async def enqueue(session: AsyncSession, record: OverageRecord) -> None:
        calls.append((in_write_tx(), record))
        await session.execute(
            text("INSERT INTO settings (key, value_json, updated_at) VALUES (:k, '1', 1)"),
            {"k": f"test.enqueued.{record.episode_id}"},
        )

    poller = fleet.fast(enqueue_overage=enqueue)
    reports = await run(fleet, poller, 11)
    assert [c[0] for c in calls] == [True]
    assert [c[1] for c in calls] == records(reports)
    keys = await fleet.rows("SELECT key FROM settings WHERE key LIKE 'test.enqueued.%'")
    assert len(keys) == 1  # committed together with the tick


async def test_a_failing_enqueue_rolls_the_tick_back_and_the_next_tick_repairs_it(
    fleet: Fleet,
) -> None:
    await setup_alice(fleet)
    connect(fleet, a=[A, B], b=[C])
    broken = True
    delivered: list[OverageRecord] = []

    async def enqueue(session: AsyncSession, record: OverageRecord) -> None:
        if broken:
            raise RuntimeError("outbox unavailable")
        delivered.append(record)

    poller = fleet.fast(enqueue_overage=enqueue)
    await run(fleet, poller, 10)
    fleet.clock.advance(60)
    with pytest.raises(RuntimeError, match="outbox unavailable"):
        await poller.run_tick()  # the 11th tick: the episode would open here
    assert await episodes(fleet) == []  # rolled back with the whole tick
    live = await fleet.rows("SELECT ts FROM user_live")
    assert live[0]["ts"] == T0 + 540  # the previous tick's row
    nodes_row = await fleet.node_row("node-a")
    assert nodes_row["last_fast_poll_ok_at"] == T0 + 540

    broken = False
    fleet.clock.advance(60)
    report = await poller.run_tick()  # the 12th tick opens it
    assert len(report.overages) == 1
    assert delivered == list(report.overages)
    assert len(await episodes(fleet)) == 1


async def test_nothing_is_enqueued_for_a_replayed_tick(fleet: Fleet) -> None:
    await setup_alice(fleet)
    connect(fleet, a=[A, B], b=[C])
    delivered: list[OverageRecord] = []

    async def enqueue(_session: AsyncSession, record: OverageRecord) -> None:
        delivered.append(record)

    poller = fleet.fast(enqueue_overage=enqueue)
    await run(fleet, poller, 11)
    assert len(delivered) == 1
    replay = await poller.run_tick()  # the same minute again
    assert replay.skipped == "replay"
    assert replay.overages == ()
    assert len(delivered) == 1


async def test_a_failed_node_makes_the_tick_partial_and_never_opens_an_episode(
    fleet: Fleet,
) -> None:
    await setup_alice(fleet)
    connect(fleet, a=[A, B], b=[C])
    fleet.nodes["node-b"].failures.down()  # C is only on the node we cannot reach
    reports = await run(fleet, fleet.fast(), 14)
    assert records(reports) == []
    assert all(r.partial for r in reports)
    runs = await fleet.rows("SELECT count, partial FROM device_runs")
    assert {(r["count"], r["partial"]) for r in runs} == {(2, 1)}
