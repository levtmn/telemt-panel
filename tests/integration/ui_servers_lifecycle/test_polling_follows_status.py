# ruff: noqa: PT018  (compound asserts keep the failing operand readable)
"""The real pollers against the fake telemt: a node is polled exactly while it is observed.

``new`` nodes are never touched; ``start_observing`` makes the next tick poll them;
``pause_observing`` stops it (nothing reaches the node, no counter moves); ``resume_observing``
brings the polls back and forgets the failure streak of the pause. The lifecycle functions run in
their own ``write_tx`` like the web routes and the CLI do; the clock is the fleet's ``FakeClock``.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from typing import Any

from mtpanel.db.engine import write_tx
from mtpanel.domain import node_lifecycle as lc
from tests.integration.worker_poller.support import Fleet

ACTOR = "admin:1"


async def act(
    fleet: Fleet, name: str, action: Callable[..., Awaitable[lc.LifecycleResult]]
) -> lc.LifecycleResult:
    async with write_tx(fleet.sm) as session:
        return await action(session, fleet.node_ids[name], actor=ACTOR, clock=fleet.clock)


async def node_world(fleet: Fleet, **node_kwargs: Any) -> int:
    await fleet.add_node("node-a", status="new", **node_kwargs)
    await fleet.add_user("alice")
    fleet.nodes["node-a"].state.set_active_ips("alice", ["203.0.113.5"])
    return fleet.node_ids["node-a"]


async def daily(fleet: Fleet, node_id: int) -> tuple[int, int]:
    rows = await fleet.rows(
        "SELECT polls_ok, polls_failed FROM node_daily WHERE node_id = :n", n=node_id
    )
    return (rows[0]["polls_ok"], rows[0]["polls_failed"]) if rows else (0, 0)


async def test_a_new_node_is_polled_only_after_start_and_not_while_paused(fleet: Fleet) -> None:
    node_id = await node_world(fleet)
    fake = fleet.nodes["node-a"]
    fast = fleet.fast()

    # new: nothing is polled and nothing reaches the node
    report = await fleet.tick(fast)
    assert report.polled == () and report.skipped == "no_nodes"
    assert fake.requests == []
    row = await fleet.node_row("node-a")
    assert (row["status"], row["last_fast_poll_ok_at"], row["telemt_version"]) == (
        "new",
        None,
        None,
    )
    assert await fleet.rows("SELECT * FROM user_live") == []

    # start: the next tick polls it
    outcome = await act(fleet, "node-a", lc.start_observing)
    assert outcome.changed and outcome.node.status == "active"
    report = await fleet.tick(fast)
    assert report.polled == (node_id,) and report.ok == (node_id,) and report.failed == ()
    row = await fleet.node_row("node-a")
    assert (row["status"], row["telemt_version"], row["fast_fail_streak"]) == (
        "active",
        "3.5.11",
        0,
    )
    assert row["last_fast_poll_ok_at"] == fleet.clock.now()
    assert await daily(fleet, node_id) == (1, 0)
    (live,) = await fleet.rows("SELECT ip_count FROM user_live")
    assert live["ip_count"] == 1
    polled_requests = len(fake.requests)
    assert polled_requests > 0
    assert {r.method for r in fake.requests} == {"GET"}  # observation only reads

    # pause: nothing is polled, nothing reaches the node, no counter moves
    last_ok = row["last_fast_poll_ok_at"]
    paused_time = fleet.clock.now()
    outcome = await act(fleet, "node-a", lc.pause_observing)
    assert outcome.changed and outcome.node.status == "paused"
    for _ in range(3):
        report = await fleet.tick(fast)
        assert report.polled == ()
    assert len(fake.requests) == polled_requests
    row = await fleet.node_row("node-a")
    assert (row["status"], row["last_fast_poll_ok_at"]) == ("paused", last_ok)
    assert row["paused_at"] == paused_time
    assert await daily(fleet, node_id) == (1, 0)

    # resume: polled again
    outcome = await act(fleet, "node-a", lc.resume_observing)
    assert outcome.changed and outcome.node.status == "active"
    report = await fleet.tick(fast)
    assert report.polled == (node_id,) and report.ok == (node_id,)
    assert len(fake.requests) > polled_requests
    row = await fleet.node_row("node-a")
    assert (row["status"], row["paused_at"], row["last_fast_poll_ok_at"]) == (
        "active",
        None,
        fleet.clock.now(),
    )
    assert await daily(fleet, node_id) == (2, 0)


async def test_the_full_poller_follows_the_same_switch(fleet: Fleet) -> None:
    node_id = await node_world(fleet)
    fake = fleet.nodes["node-a"]
    full = fleet.full()

    report = await full.run_round()
    assert report.polled == () and fake.requests == []

    await act(fleet, "node-a", lc.start_observing)
    fleet.clock.advance(300)
    report = await full.run_round()
    assert report.polled == (node_id,) and report.ok == (node_id,)
    assert {r.method for r in fake.requests} == {"GET"}
    obs = await fleet.rows("SELECT obs_present FROM node_user_state WHERE node_id = :n", n=node_id)
    assert [r["obs_present"] for r in obs] == [1]
    full_ok = (await fleet.node_row("node-a"))["last_full_poll_ok_at"]
    assert full_ok == fleet.clock.now()

    await act(fleet, "node-a", lc.pause_observing)
    seen = len(fake.requests)
    fleet.clock.advance(300)
    report = await full.run_round()
    assert report.polled == ()
    assert len(fake.requests) == seen
    assert (await fleet.node_row("node-a"))["last_full_poll_ok_at"] == full_ok

    await act(fleet, "node-a", lc.resume_observing)
    fleet.clock.advance(300)
    report = await full.run_round()
    assert report.polled == (node_id,) and report.ok == (node_id,)
    assert (await fleet.node_row("node-a"))["last_full_poll_ok_at"] == fleet.clock.now()


async def test_a_node_without_an_api_key_is_polled_without_an_auth_header(fleet: Fleet) -> None:
    """Shadow mode (design 12.2): the legacy node's API has no ``auth_header``."""
    node_id = await node_world(fleet, with_auth=False, auth_header=None)
    assert (await fleet.node_row("node-a"))["api_auth_enc"] is None
    await act(fleet, "node-a", lc.start_observing)
    report = await fleet.tick(fleet.fast())
    assert report.ok == (node_id,)
    requests = fleet.nodes["node-a"].requests
    assert requests and all(r.authorization is None for r in requests)
    assert {r.method for r in requests} == {"GET"}


async def test_pausing_a_failing_node_stops_the_failures_and_resume_forgets_them(
    fleet: Fleet,
) -> None:
    node_id = await node_world(fleet)
    fast = fleet.fast()
    await act(fleet, "node-a", lc.start_observing)
    await fleet.tick(fast)
    fleet.stop_node("node-a")
    for expected in (1, 2, 3):
        await fleet.tick(fast)
        assert (await fleet.node_row("node-a"))["fast_fail_streak"] == expected
    row = await fleet.node_row("node-a")
    assert (row["status"], row["last_poll_error"]) == ("error", "transport")
    assert await daily(fleet, node_id) == (1, 3)

    # an `error` node can be paused; the failures stop being counted
    outcome = await act(fleet, "node-a", lc.pause_observing)
    assert outcome.previous_status == "error" and outcome.node.status == "paused"
    for _ in range(4):
        report = await fleet.tick(fast)
        assert report.polled == ()
    row = await fleet.node_row("node-a")
    assert (row["status"], row["fast_fail_streak"]) == ("paused", 3)
    assert await daily(fleet, node_id) == (1, 3)

    # resume with the node still down: the streak starts again at 1, the node is not `error` yet
    await act(fleet, "node-a", lc.resume_observing)
    row = await fleet.node_row("node-a")
    assert (row["status"], row["fast_fail_streak"], row["last_poll_error"]) == ("active", 0, None)
    await fleet.tick(fast)
    row = await fleet.node_row("node-a")
    assert (row["status"], row["fast_fail_streak"]) == ("active", 1)
    assert await daily(fleet, node_id) == (1, 4)

    # the node comes back: the very next tick is clean
    fleet.nodes["node-a"].failures.clear()
    report = await fleet.tick(fast)
    assert report.ok == (node_id,)
    row = await fleet.node_row("node-a")
    assert (row["status"], row["fast_fail_streak"], row["last_poll_error"]) == ("active", 0, None)


async def test_only_the_started_node_of_two_is_polled(fleet: Fleet) -> None:
    await fleet.add_node("node-a", status="new")
    await fleet.add_node("node-b", status="new")
    await fleet.add_user("alice")
    b = fleet.node_ids["node-b"]
    await act(fleet, "node-b", lc.start_observing)
    report = await fleet.tick(fleet.fast())
    assert report.polled == (b,)
    assert fleet.nodes["node-a"].requests == []
    assert (await fleet.node_row("node-a"))["status"] == "new"
    assert (await fleet.node_row("node-b"))["status"] == "active"


async def test_the_lifecycle_writes_nothing_the_pollers_would_overwrite(fleet: Fleet) -> None:
    """start/pause/resume race with a tick: the poller's own write re-checks the status."""
    node_id = await node_world(fleet)
    fast = fleet.fast()
    await act(fleet, "node-a", lc.start_observing)

    paused_at_gather = False

    async def pause_during_the_tick(request: Any) -> None:
        nonlocal paused_at_gather
        if not paused_at_gather:
            paused_at_gather = True
            await act(fleet, "node-a", lc.pause_observing)

    fleet.hook("node-a", pause_during_the_tick)
    report = await fleet.tick(fast)
    assert report.polled == (node_id,)  # it was polled before the pause landed
    row = await fleet.node_row("node-a")
    # the tick must not resurrect a node that was paused while its answers were in flight
    assert row["status"] == "paused"
    assert row["paused_at"] is not None
    report = await fleet.tick(fast)
    assert report.polled == ()
    assert (await fleet.node_row("node-a"))["status"] == "paused"
