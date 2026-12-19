"""The loops: ``run_forever`` of both pollers against a ``FakeClock`` with an instant ``wait``."""

from __future__ import annotations

import asyncio
import logging
import math
from collections.abc import Awaitable, Callable

import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from mtpanel.db.engine import write_tx
from mtpanel.db.models import Node
from mtpanel.domain.tick_writer import OverageRecord
from mtpanel.worker.poller import wait_for_stop
from tests.integration.worker_poller.support import T0, Fleet


class Waiter:
    """A ``wait`` that records the requested sleeps and moves the fake clock by them.

    ``advance=False`` leaves the clock where it is (a timer that fires early). ``on_wait`` runs
    after each wait; the loop ends when ``stop_after`` waits have been made.
    """

    def __init__(
        self,
        fleet: Fleet,
        *,
        stop_after: int,
        advance: bool = True,
        on_wait: Callable[[int], Awaitable[None]] | None = None,
    ) -> None:
        self.fleet = fleet
        self.stop_after = stop_after
        self.advance = advance
        self.on_wait = on_wait
        self.requested: list[float] = []

    async def __call__(self, stop: asyncio.Event, timeout_s: float) -> bool:
        self.requested.append(timeout_s)
        if self.advance:
            self.fleet.clock.advance(math.ceil(timeout_s))
        if self.on_wait is not None:  # after the sleep: the clock has moved on
            await self.on_wait(len(self.requested))
        if len(self.requested) >= self.stop_after:
            stop.set()
            return True
        await asyncio.sleep(0)
        return stop.is_set()


async def alice_world(fleet: Fleet) -> None:
    await fleet.add_node("node-a")
    await fleet.add_user("alice")
    fleet.nodes["node-a"].state.set_active_ips("alice", ["203.0.113.5"])


async def test_ticks_are_aligned_to_the_minute_and_consecutive(fleet: Fleet) -> None:
    await alice_world(fleet)
    fleet.clock.set(T0 + 37)  # the worker starts in the middle of a minute
    seen: list[int] = []

    async def after(t: int) -> None:
        seen.append(t)

    waiter = Waiter(fleet, stop_after=4)
    poller = fleet.fast(after_tick=after, wait=waiter)
    stop = asyncio.Event()
    await poller.run_forever(stop)
    # the first tick is labelled with its own minute; the next ones fall on the boundaries
    assert seen == [T0, T0 + 60, T0 + 120, T0 + 180]
    assert waiter.requested == [23.0, 60.0, 60.0, 60.0]
    assert (poller.ticks_ok, poller.ticks_failed) == (4, 0)
    assert fleet.state.heartbeats["poller.fast"] == T0 + 180


async def test_a_wait_that_returns_early_does_not_repeat_the_tick(fleet: Fleet) -> None:
    await alice_world(fleet)
    count = 0

    async def after(_t: int) -> None:
        nonlocal count
        count += 1

    waiter = Waiter(fleet, stop_after=6, advance=False)  # the clock never moves
    poller = fleet.fast(after_tick=after, wait=waiter)
    await poller.run_forever(asyncio.Event())
    assert count == 1
    assert poller.ticks_ok == 1  # the minute is not processed (or counted) again
    assert len(waiter.requested) == 6
    assert all(w == 60.0 for w in waiter.requested)  # the minute still has a minute to go


async def test_the_loop_survives_a_failing_tick_and_counts_it(
    fleet: Fleet, caplog: pytest.LogCaptureFixture
) -> None:
    await alice_world(fleet)
    poller = fleet.fast(wait=Waiter(fleet, stop_after=4))
    original = poller.run_tick
    calls = 0

    async def flaky(t: int | None = None):  # type: ignore[no-untyped-def]
        nonlocal calls
        calls += 1
        if calls <= 2:
            raise OSError("database is locked")
        return await original(t)

    poller.run_tick = flaky  # type: ignore[method-assign]
    with caplog.at_level(logging.ERROR, logger="mtpanel.worker.poller"):
        await poller.run_forever(asyncio.Event())
    assert (poller.ticks_failed, poller.ticks_ok) == (2, 2)
    assert "fast tick" in caplog.text
    assert "database is locked" in caplog.text
    assert fleet.state.heartbeats["poller.fast"] == T0 + 180  # only successful ticks beat


async def test_no_heartbeat_while_every_tick_fails(fleet: Fleet) -> None:
    await alice_world(fleet)
    poller = fleet.fast(wait=Waiter(fleet, stop_after=3))

    async def broken(t: int | None = None):  # type: ignore[no-untyped-def]
        raise OSError("database is locked")

    poller.run_tick = broken  # type: ignore[method-assign]
    await poller.run_forever(asyncio.Event())
    assert poller.ticks_failed == 3
    assert "poller.fast" not in fleet.state.heartbeats


async def test_a_database_failure_inside_a_real_tick_does_not_stop_the_loop(
    fleet: Fleet,
) -> None:
    await alice_world(fleet)

    async def enqueue(_s: AsyncSession, _r: OverageRecord) -> None:
        raise RuntimeError("outbox down")

    # three devices on a two-device plan: from the 11th tick on the tick wants to enqueue
    fleet.nodes["node-a"].state.set_active_ips(
        "alice", ["203.0.113.5", "203.0.113.6", "203.0.113.7"]
    )
    poller = fleet.fast(enqueue_overage=enqueue, wait=Waiter(fleet, stop_after=14))
    await poller.run_forever(asyncio.Event())
    assert poller.ticks_ok == 10
    assert poller.ticks_failed == 4  # ticks 11..14: rolled back each time, the loop goes on


async def test_a_clock_step_back_is_logged_and_the_older_minute_is_processed(
    fleet: Fleet, caplog: pytest.LogCaptureFixture
) -> None:
    await alice_world(fleet)
    seen: list[int] = []

    async def after(t: int) -> None:
        seen.append(t)

    async def step_back(n: int) -> None:
        if n == 3:
            fleet.clock.set(T0 + 60)  # the clock was corrected: two minutes back

    waiter = Waiter(fleet, stop_after=5, on_wait=step_back)
    poller = fleet.fast(after_tick=after, wait=waiter)
    with caplog.at_level(logging.WARNING, logger="mtpanel.worker.poller"):
        await poller.run_forever(asyncio.Event())
    # ticks: T0, T0+60, T0+120, then the clock reads T0+60 again: processed as a stale tick
    assert seen[:3] == [T0, T0 + 60, T0 + 120]
    assert T0 + 60 in seen[3:]
    assert "clock stepped back" in caplog.text
    assert poller.ticks_failed == 0


async def test_a_late_loop_logs_the_skipped_minutes(
    fleet: Fleet, caplog: pytest.LogCaptureFixture
) -> None:
    await alice_world(fleet)

    async def jump(n: int) -> None:
        if n == 2:
            fleet.clock.advance(300)

    waiter = Waiter(fleet, stop_after=4, on_wait=jump)
    poller = fleet.fast(wait=waiter)
    with caplog.at_level(logging.WARNING, logger="mtpanel.worker.poller"):
        await poller.run_forever(asyncio.Event())
    assert "tick(s) were skipped" in caplog.text
    assert poller.ticks_failed == 0


async def test_the_stop_event_ends_the_loop_at_once(fleet: Fleet) -> None:
    await alice_world(fleet)
    stop = asyncio.Event()
    stop.set()
    poller = fleet.fast()
    await poller.run_forever(stop)
    assert fleet.nodes["node-a"].requests == []


async def test_the_real_waiter_wakes_up_on_stop() -> None:
    stop = asyncio.Event()
    assert await wait_for_stop(stop, 0.01) is False  # timed out
    stop.set()
    assert await wait_for_stop(stop, 60.0) is True  # returns at once
    assert await wait_for_stop(stop, 0.0) is True


async def test_the_loop_stops_cleanly_when_cancelled(fleet: Fleet) -> None:
    await alice_world(fleet)
    poller = fleet.fast()  # the real waiter: it sleeps until the next minute
    task = asyncio.create_task(poller.run_forever(asyncio.Event()))
    for _ in range(200):
        if fleet.nodes["node-a"].requests:
            break
        await asyncio.sleep(0.01)
    assert fleet.nodes["node-a"].requests
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task


# ---------------------------------------------------------------------------
# FullPoller loop
# ---------------------------------------------------------------------------


async def test_the_full_loop_runs_now_then_every_five_minutes(fleet: Fleet) -> None:
    await alice_world(fleet)
    rounds: list[int] = []
    waiter = Waiter(fleet, stop_after=2000)
    poller = fleet.full(wait=waiter)
    original = poller.run_round

    async def counting(now: int | None = None, *, node_ids=None):  # type: ignore[no-untyped-def]
        rounds.append(fleet.clock.now())
        return await original(now, node_ids=node_ids)

    poller.run_round = counting  # type: ignore[method-assign]

    async def stop_at_900(n: int) -> None:
        if fleet.clock.now() >= T0 + 900:
            waiter.stop_after = min(waiter.stop_after, n + 1)  # one more pass: the round

    waiter.on_wait = stop_at_900
    await poller.run_forever(asyncio.Event())
    assert rounds == [T0, T0 + 300, T0 + 600, T0 + 900]
    assert (poller.rounds_ok, poller.rounds_failed) == (4, 0)
    assert max(waiter.requested) <= 2.0  # it looks for requests every couple of seconds


async def test_a_request_is_honoured_within_a_few_seconds_and_only_for_that_node(
    fleet: Fleet,
) -> None:
    await fleet.add_node("node-a")
    await fleet.add_node("node-b")
    a, b = fleet.node_ids["node-a"], fleet.node_ids["node-b"]
    polled: list[tuple[int, tuple[int, ...]]] = []

    async def ask(n: int) -> None:
        if n == 2:
            poller.request_full(b)

    waiter = Waiter(fleet, stop_after=60, on_wait=ask)
    poller = fleet.full(wait=waiter)
    original = poller.run_round

    async def counting(now: int | None = None, *, node_ids=None):  # type: ignore[no-untyped-def]
        report = await original(now, node_ids=node_ids)
        polled.append((fleet.clock.now() - T0, report.polled))
        if len(polled) == 2:
            waiter.stop_after = len(waiter.requested) + 1
        return report

    poller.run_round = counting  # type: ignore[method-assign]
    await poller.run_forever(asyncio.Event())
    assert polled[0] == (0, (a, b))
    when, which = polled[1]
    assert which == (b,)
    assert when >= 30  # the minimum gap between two polls of one node
    assert when <= 32  # honoured as soon as the gap allows (the loop looks every 2 s)


async def test_requests_are_rate_limited_per_node_and_cleared_when_served(fleet: Fleet) -> None:
    await fleet.add_node("node-a")
    full = fleet.full()
    a = fleet.node_ids["node-a"]
    await full.run_round()
    full.request_full(a)
    assert full._due_requests(T0 + 29) == []  # polled 29 s ago
    assert full._due_requests(T0 + 30) == [a]  # exactly the gap
    full.request_full(424242)  # a node nobody has polled: due at once
    assert full._due_requests(T0 + 30) == [a, 424242]
    await full.run_round(node_ids=[a])
    assert full._due_requests(T0 + 1000) == [424242]
    await full.run_round()  # a round of everything answers every request
    assert full._due_requests(T0 + 2000) == []


async def test_a_request_for_a_node_that_cannot_be_polled_is_dropped(fleet: Fleet) -> None:
    await fleet.add_node("node-a", status="paused")
    full = fleet.full()
    full.request_full(fleet.node_ids["node-a"])
    report = await full.run_round(node_ids=[fleet.node_ids["node-a"]])
    assert report.polled == ()
    assert full._due_requests(T0 + 1000) == []


async def test_a_failing_round_does_not_stop_the_full_loop(
    fleet: Fleet, caplog: pytest.LogCaptureFixture
) -> None:
    await alice_world(fleet)
    waiter = Waiter(fleet, stop_after=2000)
    poller = fleet.full(wait=waiter)
    original = poller.run_round
    calls = 0

    async def flaky(now: int | None = None, *, node_ids=None):  # type: ignore[no-untyped-def]
        nonlocal calls
        calls += 1
        if calls == 1:
            raise OSError("database is locked")
        return await original(now, node_ids=node_ids)

    poller.run_round = flaky  # type: ignore[method-assign]

    async def stop_late(n: int) -> None:
        if fleet.clock.now() >= T0 + 300:
            waiter.stop_after = min(waiter.stop_after, n + 1)

    waiter.on_wait = stop_late
    with caplog.at_level(logging.ERROR, logger="mtpanel.worker.poller"):
        await poller.run_forever(asyncio.Event())
    assert (poller.rounds_failed, poller.rounds_ok) == (1, 1)
    assert "full round failed" in caplog.text


async def test_the_full_loop_survives_a_clock_step_back(
    fleet: Fleet, caplog: pytest.LogCaptureFixture
) -> None:
    await alice_world(fleet)
    rounds = 0

    async def back(n: int) -> None:
        if n == 2:
            fleet.clock.set(T0 - 3600)

    waiter = Waiter(fleet, stop_after=4, on_wait=back)
    poller = fleet.full(wait=waiter)
    original = poller.run_round

    async def counting(now: int | None = None, *, node_ids=None):  # type: ignore[no-untyped-def]
        nonlocal rounds
        rounds += 1
        return await original(now, node_ids=node_ids)

    poller.run_round = counting  # type: ignore[method-assign]
    with caplog.at_level(logging.WARNING, logger="mtpanel.worker.poller"):
        await poller.run_forever(asyncio.Event())
    assert rounds == 2  # the round after the step does not wait an hour
    assert "clock stepped back" in caplog.text


# ---------------------------------------------------------------------------
# the revision hand-over
# ---------------------------------------------------------------------------


async def test_a_changed_revision_asks_for_a_full_poll_once(fleet: Fleet) -> None:
    await fleet.add_node("node-a")
    await fleet.add_user("alice")
    a = fleet.node_ids["node-a"]
    asked: list[int] = []
    poller = fleet.fast(on_revision_change=asked.append)
    await fleet.full().run_round()  # stores api_revision
    assert (await poller.run_tick()).revision_changed == ()
    fleet.nodes["node-a"].state.edit_user("alice", max_unique_ips=3)  # someone edits the config
    report = await fleet.tick(poller)
    assert report.revision_changed == (a,)
    assert asked == [a]
    report = await fleet.tick(poller)  # still the same new revision: not asked again
    assert report.revision_changed == ()
    assert asked == [a]
    await fleet.full().run_round()  # the full poll catches up
    assert (await fleet.tick(poller)).revision_changed == ()
    fleet.nodes["node-a"].state.edit_user("alice", max_unique_ips=4)
    assert (await fleet.tick(poller)).revision_changed == (a,)
    assert asked == [a, a]


async def test_our_own_revision_is_not_a_change(fleet: Fleet) -> None:
    await fleet.add_node("node-a")
    await fleet.add_user("alice")
    poller = fleet.fast(on_revision_change=lambda _n: pytest.fail("not expected"))
    await fleet.full().run_round()
    fleet.nodes["node-a"].state.edit_user("alice", max_unique_ips=3)
    async with write_tx(fleet.sm) as session:
        node = await session.get(Node, fleet.node_ids["node-a"])
        assert node is not None
        node.last_own_revision = fleet.nodes["node-a"].state.revision  # our reconciler did it
    assert (await poller.run_tick()).revision_changed == ()


async def test_without_a_full_poll_there_is_nothing_to_compare(fleet: Fleet) -> None:
    await fleet.add_node("node-a")
    poller = fleet.fast(on_revision_change=lambda _n: pytest.fail("not expected"))
    assert (await poller.run_tick()).revision_changed == ()
