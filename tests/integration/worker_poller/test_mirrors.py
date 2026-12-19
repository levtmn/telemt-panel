"""Scenario 5: IPv4-mapped IPv6 and the mirror source IP (PROXY protocol), design 6.2."""

from __future__ import annotations

from tests.integration.worker_poller.support import Fleet

MIRROR = "192.0.2.9"


async def setup(fleet: Fleet) -> None:
    await fleet.add_node("node-a")
    await fleet.add_node("node-b")
    await fleet.add_user("alice")


async def test_the_mirror_source_ip_is_not_a_device_and_is_reported(fleet: Fleet) -> None:
    await setup(fleet)
    await fleet.add_entry("node-a", source_ip=MIRROR)
    state = fleet.nodes["node-a"].state
    state.set_active_ips("alice", [MIRROR, "203.0.113.5"])
    await fleet.fast().run_tick()
    (live,) = await fleet.rows("SELECT ip_count, ips_json FROM user_live")
    assert live["ip_count"] == 1
    assert MIRROR not in live["ips_json"]
    assert [r["ip"] for r in await fleet.rows("SELECT ip FROM ip_presence")] == ["203.0.113.5"]
    runtime = fleet.state.node(fleet.node_ids["node-a"])
    assert runtime.mirror_ips_seen == {MIRROR}
    assert fleet.state.node(fleet.node_ids["node-b"]).mirror_ips_seen == frozenset()


async def test_the_mapped_spelling_of_the_mirror_address_is_the_same_address(fleet: Fleet) -> None:
    await setup(fleet)
    await fleet.add_entry("node-a", source_ip="::ffff:192.0.2.9")  # stored spelling
    fleet.nodes["node-a"].state.set_active_ips("alice", ["::ffff:192.0.2.9", "203.0.113.5"])
    await fleet.fast().run_tick()
    assert fleet.state.node(fleet.node_ids["node-a"]).mirror_ips_seen == {MIRROR}
    assert (await fleet.rows("SELECT ip_count FROM user_live"))[0]["ip_count"] == 1


async def test_a_user_with_only_the_mirror_address_is_not_online(fleet: Fleet) -> None:
    await setup(fleet)
    await fleet.add_entry("node-a", source_ip=MIRROR)
    fleet.nodes["node-a"].state.set_active_ips("alice", [MIRROR])
    await fleet.fast().run_tick()
    assert await fleet.rows("SELECT * FROM user_live") == []
    assert fleet.state.node(fleet.node_ids["node-a"]).mirror_ips_seen == {MIRROR}


async def test_the_mirror_address_of_an_unknown_user_is_still_reported(fleet: Fleet) -> None:
    await setup(fleet)
    await fleet.add_entry("node-a", source_ip=MIRROR)
    fleet.nodes["node-a"].state.add_user("stranger", "ab" * 16)
    fleet.nodes["node-a"].state.set_active_ips("stranger", [MIRROR])
    await fleet.fast().run_tick()
    assert fleet.state.node(fleet.node_ids["node-a"]).mirror_ips_seen == {MIRROR}


async def test_the_flag_clears_when_the_mirror_address_is_gone(fleet: Fleet) -> None:
    await setup(fleet)
    await fleet.add_entry("node-a", source_ip=MIRROR)
    state = fleet.nodes["node-a"].state
    state.set_active_ips("alice", [MIRROR])
    poller = fleet.fast()
    await poller.run_tick()
    state.set_active_ips("alice", ["203.0.113.5"])
    await fleet.tick(poller)
    assert fleet.state.node(fleet.node_ids["node-a"]).mirror_ips_seen == frozenset()


async def test_a_retired_mirror_and_a_direct_entry_are_not_excluded(fleet: Fleet) -> None:
    await setup(fleet)
    await fleet.add_entry("node-a", source_ip=MIRROR, retired=True)
    await fleet.add_entry("node-a", kind="direct", host="direct.example.com")
    fleet.nodes["node-a"].state.set_active_ips("alice", [MIRROR])
    await fleet.fast().run_tick()
    assert (await fleet.rows("SELECT ip_count FROM user_live"))[0]["ip_count"] == 1
    assert fleet.state.node(fleet.node_ids["node-a"]).mirror_ips_seen == frozenset()


async def test_a_mirror_registered_on_another_node_is_excluded_everywhere(fleet: Fleet) -> None:
    await setup(fleet)
    await fleet.add_entry("node-b", source_ip=MIRROR)
    fleet.nodes["node-a"].state.set_active_ips("alice", [MIRROR, "203.0.113.5"])
    await fleet.fast().run_tick()
    assert (await fleet.rows("SELECT ip_count FROM user_live"))[0]["ip_count"] == 1


async def test_a_failed_poll_makes_the_mirror_fact_unknown(fleet: Fleet) -> None:
    await setup(fleet)
    await fleet.add_entry("node-a", source_ip=MIRROR)
    poller = fleet.fast()
    await poller.run_tick()
    assert fleet.state.node(fleet.node_ids["node-a"]).mirror_ips_seen == frozenset()
    fleet.nodes["node-a"].failures.down()
    await fleet.tick(poller)
    assert fleet.state.node(fleet.node_ids["node-a"]).mirror_ips_seen is None


async def test_ipv4_mapped_ipv6_and_plain_ipv4_are_one_device_across_nodes(fleet: Fleet) -> None:
    await setup(fleet)
    fleet.nodes["node-a"].state.set_active_ips("alice", ["203.0.113.5"])
    fleet.nodes["node-b"].state.set_active_ips("alice", ["::ffff:203.0.113.5"])
    await fleet.fast().run_tick()
    (live,) = await fleet.rows("SELECT ip_count, ips_json FROM user_live")
    assert live["ip_count"] == 1
    assert '"203.0.113.5"' in live["ips_json"]
    presence = await fleet.rows("SELECT node_id, ip, ip_key FROM ip_presence ORDER BY node_id")
    assert [(r["ip"], r["ip_key"]) for r in presence] == [("203.0.113.5", "203.0.113.5")] * 2
