"""Review: time. A poll that straddles MSK midnight, a skewed clock, odd process start times.

Every daily row belongs to the day of the *tick* (or of the round's start), never to the moment
the transaction happens to run: a poll that was started at 23:59 MSK and finished at 00:00:30
writes yesterday's rows.
"""

from __future__ import annotations

import httpx
import pytest

from mtpanel.timeutil import msk_day
from tests.integration.worker_poller.support import T0, Fleet

#: 2026-01-01T20:59:00Z = 23:59 MSK; one minute later it is 2026-01-02 in Moscow.
BEFORE_MIDNIGHT = T0 + 20 * 3600 + 59 * 60
LAST_MINUTE_DAY = "2026-01-01"
NEXT_DAY = "2026-01-02"


async def advance_during_poll(fleet: Fleet, node: str, seconds: int = 90) -> None:
    done = False

    async def jump(_request: httpx.Request) -> None:
        nonlocal done
        if not done:
            done = True
            fleet.clock.advance(seconds)

    fleet.hook(node, jump, when="after")


async def test_the_days_of_a_tick_that_ends_after_midnight_are_the_ticks(fleet: Fleet) -> None:
    await fleet.add_node("node-a")
    await fleet.add_user("alice")
    fleet.nodes["node-a"].state.set_active_ips("alice", ["203.0.113.5"])
    fleet.clock.set(BEFORE_MIDNIGHT)
    await advance_during_poll(fleet, "node-a")
    poller = fleet.fast()
    report = await poller.run_tick()
    assert report.t == BEFORE_MIDNIGHT
    assert msk_day(fleet.clock.now()) == NEXT_DAY  # the tick really ended after midnight
    assert [r["day"] for r in await fleet.rows("SELECT day FROM user_daily")] == [LAST_MINUTE_DAY]
    nodes = await fleet.rows("SELECT day, polls_ok FROM node_daily")
    assert nodes == [{"day": LAST_MINUTE_DAY, "polls_ok": 1}]
    assert (await fleet.node_row("node-a"))["last_fast_poll_ok_at"] == fleet.clock.now()


async def test_a_restart_found_by_a_tick_that_ends_after_midnight_is_counted_on_the_ticks_day(
    fleet: Fleet,
) -> None:
    await fleet.add_node("node-a")
    await fleet.add_user("alice")
    fleet.clock.set(BEFORE_MIDNIGHT - 60)
    poller = fleet.fast()
    await poller.run_tick()
    fleet.clock.advance(60)
    fleet.nodes["node-a"].state.restart_process()
    await advance_during_poll(fleet, "node-a")
    report = await poller.run_tick()
    assert report.restarted == (fleet.node_ids["node-a"],)
    rows = await fleet.rows("SELECT day, restarts FROM node_daily WHERE restarts > 0")
    assert rows == [{"day": LAST_MINUTE_DAY, "restarts": 1}]


async def test_the_connection_maxima_of_a_round_that_ends_after_midnight_are_the_rounds_day(
    fleet: Fleet,
) -> None:
    await fleet.add_node("node-a")
    await fleet.add_user("alice")
    fleet.nodes["node-a"].state.set_active_ips("alice", ["203.0.113.5"], connections=4)
    fleet.clock.set(BEFORE_MIDNIGHT)
    await advance_during_poll(fleet, "node-a")
    report = await fleet.full().run_round()
    assert report.now == BEFORE_MIDNIGHT
    assert msk_day(fleet.clock.now()) == NEXT_DAY
    rows = await fleet.rows("SELECT day, max_connections FROM node_daily")
    assert rows == [{"day": LAST_MINUTE_DAY, "max_connections": 4}]
    days = await fleet.rows("SELECT day FROM user_node_daily")
    assert days == [{"day": LAST_MINUTE_DAY}]


@pytest.mark.parametrize("step", [-3600, -61, -1, 1, 59, 3600, 86400 * 3])
async def test_a_stepped_clock_never_writes_a_tick_twice_or_loses_the_health(
    fleet: Fleet, step: int
) -> None:
    await fleet.add_node("node-a")
    await fleet.add_user("alice")
    fleet.nodes["node-a"].state.set_active_ips("alice", ["203.0.113.5"])
    poller = fleet.fast()
    fleet.clock.set(T0 + 7200)
    first = await poller.run_tick()
    fleet.clock.advance(60)
    second = await poller.run_tick()
    fleet.clock.advance(step)
    third = await poller.run_tick()
    assert (first.skipped, second.skipped) == (None, None)
    row = await fleet.node_row("node-a")
    assert row["fast_fail_streak"] == 0
    (ok,) = await fleet.rows("SELECT sum(polls_ok) AS n FROM node_daily")
    if third.skipped == "replay":  # the same minute again: nothing is polled, nothing is written
        assert row["last_fast_poll_ok_at"] == T0 + 7200 + 60
        assert ok["n"] == 2
    else:  # a new minute is a tick; an older one only records the node's health
        assert row["last_fast_poll_ok_at"] == fleet.clock.now()
        assert ok["n"] == (3 if third.skipped is None else 2)
    assert third.skipped in (None, "replay", "stale")
    assert (third.skipped == "stale") == (step < 0)  # the clock stood on a minute boundary


async def test_a_request_is_honoured_at_once_after_the_clock_stepped_back(fleet: Fleet) -> None:
    await fleet.add_node("node-a")
    full = fleet.full()
    a = fleet.node_ids["node-a"]
    await full.run_round(now=T0 + 10_000)
    full.request_full(a)
    assert full._due_requests(T0 + 10_000 + 29) == []  # the normal gap still applies
    assert full._due_requests(T0 + 10_000 + 30) == [a]
    assert full._due_requests(T0 + 10_000) == []  # the instant of the poll itself: not due
    assert full._due_requests(T0 + 9_999) == [a]  # one second before the last poll: a step back
    assert full._due_requests(T0) == [a]


async def test_the_hourly_refresh_is_not_postponed_for_ever_by_a_clock_step_back(
    fleet: Fleet,
) -> None:
    await fleet.add_node("node-a", tls_domain="one.example.com")
    a = fleet.node_ids["node-a"]
    full = fleet.full(hourly_every_s=3600)
    await full.run_round(now=T0 + 100_000)  # due again at T0 + 103_600
    fleet.nodes["node-a"].state.set_tls_domains("Two.Example.com")
    await full.run_round(now=T0 + 100_000 + 3599)
    assert fleet.state.node(a).censorship_domains == {"one.example.com"}  # not yet due
    await full.run_round(now=T0 + 10)  # the clock jumped back by more than a day
    assert fleet.state.node(a).censorship_domains == {"two.example.com"}


async def test_the_hourly_refresh_is_not_repeated_at_the_same_instant(fleet: Fleet) -> None:
    await fleet.add_node("node-a")
    full = fleet.full(hourly_every_s=3600)
    await full.run_round(now=T0 + 500)
    await full.run_round(now=T0 + 500)  # exactly one period before the next refresh is due
    paths = [r.path for r in fleet.nodes["node-a"].requests]
    assert paths.count("/v1/config") == 1
    assert paths.count("/v1/security/posture") == 1
    await full.run_round(now=T0 + 500 + 3600)  # due now
    paths = [r.path for r in fleet.nodes["node-a"].requests]
    assert paths.count("/v1/config") == 2


def test_the_documented_optional_timeout(fleet: Fleet) -> None:
    from mtpanel.worker import poller

    assert poller.OPTIONAL_TIMEOUT_S == 10.0
    assert fleet.full()._optional_timeout_s == 10.0
