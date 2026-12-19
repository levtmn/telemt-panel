"""Review: overlapping ticks and rounds, and a failing store of one node.

Neither poller loop ever overlaps itself, but ``run_tick`` / ``run_round`` are public (a manual
run, the self-test, a future caller). Overlap must be harmless: ticks and rounds are serialised.
A failure while *storing* one node's round must not discard the other nodes' results or stop the
heartbeat.
"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

import httpx
import pytest

from mtpanel.db.engine import in_write_tx
from mtpanel.redact import RedactingFilter
from mtpanel.worker import poller as poller_module
from tests.integration.worker_poller.support import Fleet

PLANTED = "a1a2a3a4a5a6a7a8a9aaabacadaeafa0"


async def one_node(fleet: Fleet) -> None:
    await fleet.add_node("node-a")
    await fleet.add_user("alice")
    fleet.nodes["node-a"].state.set_active_ips("alice", ["203.0.113.5"])


class Gate:
    """Blocks the first request that matches ``path`` (after ``arm()``) until ``release()``.

    Install it with ``fleet.hook`` before the node's first poll: the pool caches the transport.
    """

    def __init__(self, path: str, *, armed: bool = True) -> None:
        self.path = path
        self.reached = asyncio.Event()
        self._open = asyncio.Event()
        self._used = False
        self._armed = armed

    def arm(self) -> None:
        self._armed = True

    async def __call__(self, request: httpx.Request) -> None:
        if self._armed and request.url.path == self.path and not self._used:
            self._used = True
            self.reached.set()
            await self._open.wait()

    def release(self) -> None:
        self._open.set()


async def settle() -> None:
    """Let every runnable task run (a bounded number of loop turns)."""
    for _ in range(30):
        await asyncio.sleep(0)


async def test_two_overlapping_ticks_of_the_same_minute_poll_once(fleet: Fleet) -> None:
    await one_node(fleet)
    gate = Gate("/v1/health")
    fleet.hook("node-a", gate, when="before")
    poller = fleet.fast()
    first = asyncio.create_task(poller.run_tick())
    await gate.reached.wait()
    second = asyncio.create_task(poller.run_tick())
    await settle()
    waiting = not second.done()  # waits for the first tick instead of polling alongside it
    gate.release()
    reports = [await first, await second]
    assert waiting
    assert [r.skipped for r in reports] == [None, "replay"]
    assert len(fleet.nodes["node-a"].requests) == 4  # one poll, not two


async def test_overlapping_ticks_of_two_minutes_are_processed_in_order(fleet: Fleet) -> None:
    await one_node(fleet)
    gate = Gate("/v1/health")
    fleet.hook("node-a", gate, when="before")
    poller = fleet.fast()
    first = asyncio.create_task(poller.run_tick())
    await gate.reached.wait()
    fleet.clock.advance(60)
    second = asyncio.create_task(poller.run_tick())
    await settle()
    gate.release()
    r1, r2 = await first, await second
    assert (r2.t - r1.t, r1.skipped, r2.skipped) == (60, None, None)
    (row,) = await fleet.rows("SELECT value_json FROM settings WHERE key = 'stats.last_tick'")
    assert int(row["value_json"]) == r2.t


async def test_overlapping_full_rounds_do_not_count_traffic_twice(fleet: Fleet) -> None:
    await one_node(fleet)
    state = fleet.nodes["node-a"].state
    state.add_traffic("alice", 1000)
    gate = Gate("/v1/stats/summary", armed=False)
    fleet.hook("node-a", gate, when="before")
    full = fleet.full()
    await full.run_round()  # the first sample only sets the cursor
    gate.arm()
    state.add_traffic("alice", 1000)  # 2000
    fleet.clock.advance(300)
    slow = asyncio.create_task(full.run_round())
    await gate.reached.wait()  # the slow round already holds the answer "2000"
    state.add_traffic("alice", 1000)  # 3000
    fleet.clock.advance(300)
    fast = asyncio.create_task(full.run_round())
    await settle()
    gate.release()
    await slow
    await fast
    (row,) = await fleet.rows("SELECT sum(bytes) AS b FROM user_daily")
    assert row["b"] == 2000  # 1000 + 1000: an out-of-order store would add the 2000 again


async def test_a_failing_store_of_one_node_keeps_the_others_and_the_heartbeat(
    fleet: Fleet,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    request: pytest.FixtureRequest,
) -> None:
    await fleet.add_node("node-a")
    await fleet.add_node("node-b")
    await fleet.add_user("alice")
    a, b = fleet.node_ids["node-a"], fleet.node_ids["node-b"]
    real = poller_module.record_traffic

    async def flaky(session: object, node_id: int, *args: object, **kwargs: object) -> object:
        if node_id == b:
            raise RuntimeError(f"disk image is malformed ee{PLANTED}")
        return await real(session, node_id, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(poller_module, "record_traffic", flaky)
    scrub = RedactingFilter()  # as in production: the root handler scrubs
    caplog.handler.addFilter(scrub)
    request.addfinalizer(lambda: caplog.handler.removeFilter(scrub))
    caplog.set_level(logging.DEBUG)
    full = fleet.full()
    report = await full.run_round()
    assert (report.ok, report.failed) == ((a,), (b,))
    assert [n.error for n in report.nodes] == [None, "internal"]
    assert fleet.state.heartbeats["poller.full"] == fleet.clock.now()
    assert (await fleet.node_row("node-a"))["last_full_poll_ok_at"] is not None
    row_b = await fleet.node_row("node-b")
    assert row_b["last_full_poll_ok_at"] is None  # the failed transaction left no trace
    assert row_b["last_poll_error"] == "full:internal"
    assert fleet.state.node(a).connections == 0
    assert PLANTED not in caplog.text
    assert PLANTED not in str(row_b)


async def test_a_database_failure_while_recording_a_failure_does_not_raise(
    fleet: Fleet, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    await fleet.add_node("node-a")
    await fleet.add_node("node-b")
    fleet.nodes["node-b"].failures.down()

    def broken(*_args: object, **_kwargs: object) -> object:
        raise RuntimeError("the database is gone")

    monkeypatch.setattr(poller_module, "write_tx", broken)
    caplog.set_level(logging.INFO)
    report = await fleet.full().run_round()
    assert report.ok == ()  # nothing could be stored, but the round reported and returned
    assert {n.error for n in report.nodes} == {"transport", "internal"}


async def test_a_node_that_stops_answering_stops_counting_in_the_live_connections(
    fleet: Fleet,
) -> None:
    await fleet.add_node("node-a")
    await fleet.add_node("node-b")
    await fleet.add_user("alice")
    fleet.nodes["node-a"].state.set_active_ips("alice", ["203.0.113.5"], connections=2)
    fleet.nodes["node-b"].state.set_active_ips("alice", ["203.0.113.6"], connections=3)
    await fleet.fast().run_tick()
    full = fleet.full()
    await full.run_round()
    (live,) = await fleet.rows("SELECT connections FROM user_live")
    assert live["connections"] == 5
    fleet.stop_node("node-b")
    fleet.clock.advance(300)
    await full.run_round(node_ids=[fleet.node_ids["node-b"]])  # node-b fails
    await full.run_round(node_ids=[fleet.node_ids["node-a"]])  # node-a stores its numbers
    (live,) = await fleet.rows("SELECT connections FROM user_live")
    assert live["connections"] == 2  # not 2 + the 3 that node-b reported half an hour ago


def count_transactions(monkeypatch: pytest.MonkeyPatch) -> list[int]:
    """Count the entries of ``write_tx`` made by the pollers (one list item per transaction)."""
    entered: list[int] = []
    real = poller_module.write_tx

    @asynccontextmanager
    async def counting(sm: object) -> AsyncIterator[object]:
        entered.append(len(entered))
        async with real(sm) as session:  # type: ignore[arg-type]
            yield session

    monkeypatch.setattr(poller_module, "write_tx", counting)
    return entered


async def test_a_fast_tick_is_written_in_exactly_one_transaction(
    fleet: Fleet, monkeypatch: pytest.MonkeyPatch
) -> None:
    await fleet.add_node("node-a")
    await fleet.add_node("node-b")
    await fleet.add_user("alice")
    fleet.stop_node("node-b")  # a failing node costs no extra transaction either
    fleet.nodes["node-a"].state.set_active_ips("alice", ["203.0.113.5"])
    entered = count_transactions(monkeypatch)
    poller = fleet.fast()
    await poller.run_tick()
    assert len(entered) == 1
    await fleet.tick(poller)
    assert len(entered) == 2
    await poller.run_tick()  # the same minute again: replayed, nothing is opened at all
    assert len(entered) == 2


async def test_a_full_round_is_one_transaction_per_node_and_none_while_polling(
    fleet: Fleet, monkeypatch: pytest.MonkeyPatch
) -> None:
    await fleet.add_node("node-a")
    await fleet.add_node("node-b")
    await fleet.add_user("alice")
    entered = count_transactions(monkeypatch)
    seen: list[tuple[int, bool]] = []

    async def spy(_request: object) -> None:
        seen.append((len(entered), in_write_tx()))

    for name in ("node-a", "node-b"):
        fleet.hook(name, spy, when="before")
    await fleet.full().run_round()
    assert len(entered) == 2
    assert seen
    assert not any(inside for _count, inside in seen)
    fleet.stop_node("node-b")
    fleet.clock.advance(300)
    before = len(entered)
    await fleet.full().run_round()
    assert len(entered) - before == 2  # the store of node-a and the error field of node-b


async def test_only_the_first_failure_of_a_streak_is_logged(
    fleet: Fleet, caplog: pytest.LogCaptureFixture
) -> None:
    await fleet.add_node("node-a")
    poller = fleet.fast()
    await poller.run_tick()
    fleet.stop_node("node-a")
    seen: list[int] = []
    with caplog.at_level(logging.INFO, logger="mtpanel.worker.poller"):
        for _ in range(2):
            await fleet.tick(poller)
            seen.append(len([r for r in caplog.records if "fast poll failed" in r.getMessage()]))
    assert seen == [1, 1]  # logged at the first failure, silent at the second
