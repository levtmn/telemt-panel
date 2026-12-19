"""Scenario 3: telemt process restarts seen by the fast poll (traffic is in ``test_full_poll``)."""

from __future__ import annotations

from tests.integration.worker_poller.support import T0, Fleet


async def test_a_changed_process_start_is_reported_once_and_counted(fleet: Fleet) -> None:
    await fleet.add_node("node-a")
    await fleet.add_node("node-b")
    a, b = fleet.node_ids["node-a"], fleet.node_ids["node-b"]
    poller = fleet.fast()
    first = await poller.run_tick()
    assert first.restarted == ()  # the first observation is not a restart
    assert (await fleet.node_row("node-b"))["process_started_at"] == T0

    fleet.clock.advance(60)
    fleet.nodes["node-b"].state.restart_process()
    restarted_at = fleet.nodes["node-b"].state.process_started_at
    report = await poller.run_tick()
    assert report.restarted == (b,)
    assert (await fleet.node_row("node-b"))["process_started_at"] == restarted_at
    assert (await fleet.node_row("node-a"))["process_started_at"] == T0
    days = {r["node_id"]: r["restarts"] for r in await fleet.rows("SELECT * FROM node_daily")}
    assert days == {a: 0, b: 1}

    report = await fleet.tick(poller)
    assert report.restarted == ()  # reported once
    days = {r["node_id"]: r["restarts"] for r in await fleet.rows("SELECT * FROM node_daily")}
    assert days == {a: 0, b: 1}


async def test_two_restarts_are_two(fleet: Fleet) -> None:
    await fleet.add_node("node-a")
    poller = fleet.fast()
    await poller.run_tick()
    for _ in range(2):
        fleet.clock.advance(60)
        fleet.nodes["node-a"].state.restart_process()
        report = await poller.run_tick()
        assert report.restarted == (fleet.node_ids["node-a"],)
    (day,) = await fleet.rows("SELECT restarts FROM node_daily")
    assert day["restarts"] == 2


async def test_a_replayed_tick_does_not_report_or_count_a_restart_twice(fleet: Fleet) -> None:
    await fleet.add_node("node-a")
    first = fleet.fast()
    await first.run_tick()
    fleet.clock.advance(60)
    fleet.nodes["node-a"].state.restart_process()
    assert (await first.run_tick()).restarted == (fleet.node_ids["node-a"],)
    second = fleet.fast()  # the worker restarted within the same minute
    again = await second.run_tick()
    assert again.skipped == "replay"
    assert again.restarted == ()
    (day,) = await fleet.rows("SELECT restarts FROM node_daily")
    assert day["restarts"] == 1
    fleet.clock.advance(60)
    assert (await second.run_tick()).restarted == ()  # the stored start time is current


async def test_a_restart_while_the_poll_was_failing_is_seen_when_the_node_returns(
    fleet: Fleet,
) -> None:
    await fleet.add_node("node-a")
    poller = fleet.fast()
    await poller.run_tick()
    fleet.nodes["node-a"].failures.down()
    await fleet.tick(poller)
    fleet.nodes["node-a"].state.restart_process()
    fleet.nodes["node-a"].failures.clear()
    report = await fleet.tick(poller)
    assert report.restarted == (fleet.node_ids["node-a"],)


async def test_the_restart_is_reported_only_through_the_tick_report(fleet: Fleet) -> None:
    # The poller keeps no restart flag in the shared runtime state: the alerting side decides,
    # from the report and its job table, whether a restart of ours explains it.
    await fleet.add_node("node-a")
    poller = fleet.fast()
    await poller.run_tick()
    fleet.clock.advance(60)
    fleet.nodes["node-a"].state.restart_process()
    await poller.run_tick()
    runtime = fleet.state.node(fleet.node_ids["node-a"])
    assert set(runtime.__slots__) == {
        "node_id",
        "ready",
        "ssh_reachable",
        "api_read_only",
        "api_read_only_at",
        "connections",
        "censorship_domains",
        "mirror_ips_seen",
        "tick",
    }
