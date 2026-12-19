"""Review: nodes that appear, pause and come back while the pollers run."""

from __future__ import annotations

from tests.integration.worker_poller.support import Fleet


async def test_a_node_added_at_runtime_joins_the_next_tick_without_a_restart_of_the_window(
    fleet: Fleet,
) -> None:
    await fleet.add_node("node-a")
    await fleet.add_user("alice", on_nodes=["node-a"])
    fleet.nodes["node-a"].state.set_active_ips("alice", ["203.0.113.5"])
    poller = fleet.fast()
    await poller.run_tick()
    await fleet.tick(poller)
    await fleet.add_node("node-b", status="provisioning")
    fleet.put_on_node("node-b", "alice", secret=fleet.secrets["alice"])
    fleet.nodes["node-b"].state.set_active_ips("alice", ["203.0.113.6"])
    report = await fleet.tick(poller)
    assert report.polled == (fleet.node_ids["node-a"],)  # still provisioning: not touched
    assert fleet.nodes["node-b"].requests == []
    await fleet.set_node_status("node-b", "active")
    report = await fleet.tick(poller)
    b = fleet.node_ids["node-b"]
    assert report.polled == (fleet.node_ids["node-a"], b)
    assert report.restarted == ()  # the first sight of a process start is not a restart
    assert report.partial is False
    assert (await fleet.rows("SELECT ip_count FROM user_live"))[0]["ip_count"] == 2
    row = await fleet.node_row("node-b")
    assert (row["status"], row["fast_fail_streak"], row["last_poll_error"]) == ("active", 0, None)
    assert row["process_started_at"] is not None


async def test_a_node_added_at_runtime_is_observed_by_the_next_full_round(fleet: Fleet) -> None:
    await fleet.add_node("node-a")
    await fleet.add_user("alice", on_nodes=["node-a"])
    full = fleet.full()
    await full.run_round()
    await fleet.add_node("node-b")
    fleet.put_on_node("node-b", "alice", secret=fleet.secrets["alice"])
    fleet.nodes["node-b"].state.add_traffic("alice", 700)
    fleet.clock.advance(300)
    report = await full.run_round()
    assert report.polled == (fleet.node_ids["node-a"], fleet.node_ids["node-b"])
    rows = await fleet.rows(
        "SELECT obs_present FROM node_user_state WHERE node_id = :n", n=fleet.node_ids["node-b"]
    )
    assert rows == [{"obs_present": 1}]
    # the first sample of a node only sets the baseline: the 700 bytes are not "today's traffic"
    assert await fleet.rows("SELECT * FROM user_daily") == []


async def test_a_paused_and_resumed_node_does_not_lose_or_repeat_traffic(fleet: Fleet) -> None:
    await fleet.add_node("node-a")
    await fleet.add_user("alice")
    state = fleet.nodes["node-a"].state
    state.add_traffic("alice", 100)
    full = fleet.full()
    await full.run_round()  # baseline 100
    state.add_traffic("alice", 50)
    fleet.clock.advance(300)
    await full.run_round()  # +50
    await fleet.set_node_status("node-a", "paused")
    state.add_traffic("alice", 25)
    fleet.clock.advance(300)
    await full.run_round()  # paused: nothing is polled
    await fleet.set_node_status("node-a", "active")
    fleet.clock.advance(300)
    await full.run_round()  # +25 that moved while the node was paused
    (row,) = await fleet.rows("SELECT sum(bytes) AS b FROM user_daily")
    assert row["b"] == 75
