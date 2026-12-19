"""The fast tick end to end against fake telemt nodes: what is polled, what is written."""

from __future__ import annotations

import json
import logging
from itertools import count

import pytest

from mtpanel.db.engine import in_write_tx
from mtpanel.domain.devices import DeviceSettings
from mtpanel.timeutil import FakeClock
from mtpanel.worker.poller import FastTickReport
from tests.integration.worker_poller.support import T0, Fleet, before_lease

TABLES = (
    "nodes",
    "user_live",
    "user_daily",
    "user_node_daily",
    "node_daily",
    "device_runs",
    "ip_presence",
    "device_overages",
    "settings",
)


async def two_nodes(fleet: Fleet) -> None:
    await fleet.add_node("node-a")
    await fleet.add_node("node-b")
    await fleet.add_user("alice")
    await fleet.add_user("bob")


async def test_a_tick_records_devices_and_node_health(fleet: Fleet) -> None:
    await two_nodes(fleet)
    fleet.nodes["node-a"].state.set_active_ips("alice", ["203.0.113.5"])
    fleet.nodes["node-b"].state.set_active_ips("alice", ["203.0.113.6", "203.0.113.5"])
    fleet.nodes["node-b"].state.set_active_ips("bob", ["198.51.100.1"])
    seen: list[int] = []

    async def after(t: int) -> None:
        seen.append(t)

    poller = fleet.fast(after_tick=after, monotonic=lambda: 0.0)
    report = await poller.run_tick()

    a, b = fleet.node_ids["node-a"], fleet.node_ids["node-b"]
    assert isinstance(report, FastTickReport)
    assert report.t == T0
    assert (report.polled, report.ok, report.failed) == ((a, b), (a, b), ())
    assert (report.partial, report.restarted, report.overages) == (False, (), ())
    assert (report.skipped, report.revision_changed, dict(report.errors)) == (None, (), {})
    assert report.elapsed_ms == 0.0
    assert seen == [T0]

    live = {r["user_id"]: r for r in await fleet.rows("SELECT * FROM user_live")}
    alice, bob = fleet.user_ids["alice"], fleet.user_ids["bob"]
    assert live[alice]["ip_count"] == 2  # the union over both nodes: .5 and .6
    assert json.loads(live[alice]["per_node_json"]) == {str(a): 1, str(b): 2}
    assert live[bob]["ip_count"] == 1
    assert live[alice]["ts"] == T0
    node_daily = {r["node_id"]: r for r in await fleet.rows("SELECT * FROM node_daily")}
    assert [node_daily[n]["polls_ok"] for n in (a, b)] == [1, 1]
    assert [node_daily[n]["polls_failed"] for n in (a, b)] == [0, 0]
    assert (node_daily[a]["max_users_online"], node_daily[b]["max_users_online"]) == (1, 2)
    presence = await fleet.rows("SELECT user_id, node_id, ip, ip_key, ticks FROM ip_presence")
    assert len(presence) == 4
    assert {(r["user_id"], r["node_id"], r["ip"]) for r in presence} >= {(alice, a, "203.0.113.5")}

    for name in ("node-a", "node-b"):
        row = await fleet.node_row(name)
        assert row["last_fast_poll_ok_at"] == T0
        assert row["fast_fail_streak"] == 0
        assert row["last_poll_error"] is None
        assert row["process_started_at"] == T0
        assert row["telemt_version"] == "3.5.11"
        assert row["clock_skew_s"] == 0.0
        assert row["status"] == "active"
        assert row["last_full_poll_ok_at"] is None  # the full poller's column

    runtime = fleet.state.node(a)
    assert (runtime.ready, runtime.ssh_reachable, runtime.tick) == (True, None, T0)
    assert runtime.mirror_ips_seen == frozenset()
    assert fleet.state.heartbeats["poller.fast"] == T0
    assert fleet.ssh_calls == []  # the API answered: no TCP probe


async def test_only_the_four_cheap_calls_are_made(fleet: Fleet) -> None:
    await fleet.add_node("node-a")
    await fleet.tick(fleet.fast(), advance=0)
    paths = sorted((r.method, r.path) for r in fleet.nodes["node-a"].requests)
    assert paths == [
        ("GET", "/v1/health"),
        ("GET", "/v1/health/ready"),
        ("GET", "/v1/stats/users/active-ips"),
        ("GET", "/v1/system/info"),
    ]


async def test_a_not_ready_node_is_reported_not_failed(fleet: Fleet) -> None:
    await fleet.add_node("node-a")
    fleet.nodes["node-a"].state.set_ready(admission_open=False)
    report = await fleet.fast().run_tick()
    assert report.ok == (fleet.node_ids["node-a"],)
    assert fleet.state.node(fleet.node_ids["node-a"]).ready is False
    assert (await fleet.node_row("node-a"))["fast_fail_streak"] == 0


async def test_the_clock_skew_follows_the_node_clock(fleet: Fleet) -> None:
    ahead = FakeClock(T0 + 30)
    await fleet.add_node("node-a")
    await fleet.add_node("node-b", clock=ahead)
    await fleet.add_node("node-c", clock=FakeClock(T0 - 12))
    await fleet.fast(monotonic=lambda: 0.0).run_tick()
    skews = [(await fleet.node_row(n))["clock_skew_s"] for n in ("node-a", "node-b", "node-c")]
    assert skews == [0.0, 30.0, -12.0]


async def test_the_skew_is_corrected_by_half_the_round_trip(fleet: Fleet) -> None:
    await fleet.add_node("node-a")
    ticks = count(0)
    # every reading is one second after the previous one: the round trip of system/info is 1 s
    poller = fleet.fast(monotonic=lambda: float(next(ticks)))
    await poller.run_tick()
    assert (await fleet.node_row("node-a"))["clock_skew_s"] == -0.5


async def test_unknown_names_are_ignored_by_the_fast_poll(fleet: Fleet) -> None:
    await fleet.add_node("node-a")
    await fleet.add_user("alice")
    fleet.nodes["node-a"].state.add_user("stranger", "ab" * 16)
    fleet.nodes["node-a"].state.set_active_ips("stranger", ["203.0.113.9"])
    fleet.nodes["node-a"].state.set_active_ips("alice", ["203.0.113.5"])
    report = await fleet.fast().run_tick()
    assert report.partial is False
    assert [r["user_id"] for r in await fleet.rows("SELECT user_id FROM user_live")] == [
        fleet.user_ids["alice"]
    ]
    assert [r["ip"] for r in await fleet.rows("SELECT ip FROM ip_presence")] == ["203.0.113.5"]


async def test_disabled_and_expired_users_that_are_still_online_are_counted(fleet: Fleet) -> None:
    await fleet.add_node("node-a")
    await fleet.add_user("off", status="disabled", node_enabled=True)
    await fleet.add_user("old", expires_at=T0 - 3600, node_enabled=True)
    for name in ("off", "old"):
        fleet.nodes["node-a"].state.set_active_ips(name, ["203.0.113.5", "203.0.113.6"])
    await fleet.fast().run_tick()
    live = {r["user_id"]: r["ip_count"] for r in await fleet.rows("SELECT * FROM user_live")}
    assert live == {fleet.user_ids["off"]: 2, fleet.user_ids["old"]: 2}


async def test_the_system_user_is_not_a_device_user_but_node_counts_include_it(
    fleet: Fleet,
) -> None:
    await fleet.add_node("node-a")
    await fleet.add_user("_probe", is_system=True)
    fleet.nodes["node-a"].state.set_active_ips("_probe", ["198.51.100.77"])
    await fleet.fast().run_tick()
    assert await fleet.rows("SELECT * FROM user_live") == []
    (daily,) = await fleet.rows("SELECT * FROM node_daily")
    assert daily["max_users_online"] == 1


# ---------------------------------------------------------------------------
# which nodes are polled
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("status", ["paused", "provisioning", "new", "removed"])
async def test_nodes_that_are_not_active_or_error_are_left_alone(fleet: Fleet, status: str) -> None:
    await fleet.add_node("node-a")
    await fleet.add_node("node-b", status=status)
    b = fleet.node_ids["node-b"]
    stale = fleet.state.node(b)  # facts from the time the node was alive
    stale.ready = True
    stale.mirror_ips_seen = frozenset({"192.0.2.9"})
    stale.ssh_reachable = False
    report = await fleet.fast().run_tick()
    assert report.polled == (fleet.node_ids["node-a"],)
    assert fleet.nodes["node-b"].requests == []  # not even touched
    assert b not in fleet.state.nodes  # no data, no alert facts
    row = await fleet.node_row("node-b")
    assert (row["status"], row["fast_fail_streak"], row["last_fast_poll_ok_at"]) == (
        status,
        0,
        None,
    )
    assert [r["node_id"] for r in await fleet.rows("SELECT node_id FROM node_daily")] == [
        fleet.node_ids["node-a"]
    ]


async def test_a_node_that_is_paused_later_is_forgotten_and_its_client_dropped(
    fleet: Fleet,
) -> None:
    await fleet.add_node("node-a")
    await fleet.add_node("node-b")
    poller = fleet.fast()
    await fleet.tick(poller, advance=0)
    b = fleet.node_ids["node-b"]
    assert b in fleet.state.nodes
    await fleet.set_node_status("node-b", "paused")
    report = await fleet.tick(poller)
    assert report.polled == (fleet.node_ids["node-a"],)
    assert b not in fleet.state.nodes
    assert len(fleet.nodes["node-b"].requests) == 4  # only the first tick's calls


async def test_an_error_node_is_still_polled_and_recovers(fleet: Fleet) -> None:
    await fleet.add_node("node-a", status="error")
    row = await fleet.node_row("node-a")
    assert row["status"] == "error"
    await fleet.fast().run_tick()
    assert (await fleet.node_row("node-a"))["status"] == "active"


async def test_a_node_paused_while_it_is_being_polled_is_not_touched(fleet: Fleet) -> None:
    await fleet.add_node("node-a")
    await fleet.add_node("node-b")
    fleet.nodes["node-b"].failures.down()
    paused = False

    async def pause(_request: object) -> None:
        nonlocal paused
        if not paused:
            paused = True
            await fleet.set_node_status("node-b", "paused")

    fleet.hook("node-a", pause)
    report = await fleet.fast().run_tick()
    assert report.failed == (fleet.node_ids["node-b"],)
    row = await fleet.node_row("node-b")
    assert (row["status"], row["fast_fail_streak"], row["last_poll_error"]) == ("paused", 0, None)
    assert (await fleet.node_row("node-a"))["last_fast_poll_ok_at"] == T0


async def test_no_pollable_nodes_writes_nothing(fleet: Fleet) -> None:
    await fleet.add_node("node-a", status="paused")
    poller = fleet.fast()
    before = await fleet.snapshot(*TABLES)
    report = await poller.run_tick()
    assert report.skipped == "no_nodes"
    assert (report.polled, report.ok, report.failed, report.partial) == ((), (), (), False)
    assert await fleet.snapshot(*TABLES) == before
    assert poller.tracker is None


# ---------------------------------------------------------------------------
# idempotence, clock steps, gaps
# ---------------------------------------------------------------------------


async def test_the_same_tick_twice_writes_nothing_the_second_time(fleet: Fleet) -> None:
    await two_nodes(fleet)
    fleet.nodes["node-a"].state.set_active_ips("alice", ["203.0.113.5"])
    calls: list[int] = []

    async def after(t: int) -> None:
        calls.append(t)

    poller = fleet.fast(after_tick=after)
    await poller.run_tick()
    before = await fleet.snapshot(*TABLES)
    requests = [len(n.requests) for n in fleet.nodes.values()]
    again = await poller.run_tick()
    assert again.skipped == "replay"
    assert (again.polled, again.overages) == ((), ())
    assert await fleet.snapshot(*TABLES) == before
    assert [len(n.requests) for n in fleet.nodes.values()] == requests  # not even polled
    assert calls == [T0]


async def test_a_restarted_worker_replaying_the_tick_counts_no_failure_twice(fleet: Fleet) -> None:
    await two_nodes(fleet)
    fleet.nodes["node-b"].failures.down()
    first = fleet.fast()
    report = await first.run_tick()
    assert report.failed == (fleet.node_ids["node-b"],)
    before = await fleet.snapshot(*TABLES)
    calls: list[int] = []

    async def after(t: int) -> None:
        calls.append(t)

    second = fleet.fast(after_tick=after)  # a new process: nothing in memory
    again = await second.run_tick()
    assert again.skipped == "replay"
    assert again.polled == (fleet.node_ids["node-a"], fleet.node_ids["node-b"])
    assert await fleet.snapshot(*TABLES) == before
    assert (await fleet.node_row("node-b"))["fast_fail_streak"] == 1
    assert calls == []  # a replay is not an observation


async def test_a_clock_that_stepped_back_records_the_node_health_but_no_stats(
    fleet: Fleet, caplog: pytest.LogCaptureFixture
) -> None:
    await two_nodes(fleet)
    fleet.nodes["node-a"].state.set_active_ips("alice", ["203.0.113.5"])
    calls: list[int] = []

    async def after(t: int) -> None:
        calls.append(t)

    poller = fleet.fast(after_tick=after)
    await fleet.tick(poller, advance=120)  # tick T0+120
    live_before = await fleet.rows("SELECT * FROM user_live")
    fleet.nodes["node-b"].failures.down()
    fleet.clock.set(T0 + 60)  # the wall clock jumped a minute back
    with caplog.at_level(logging.WARNING, logger="mtpanel.worker.poller"):
        report = await poller.run_tick()
    assert report.t == T0 + 60
    assert report.skipped == "stale"
    assert "clock stepped back" in caplog.text
    assert await fleet.rows("SELECT * FROM user_live") == live_before  # nothing written
    assert (await fleet.node_row("node-b"))["fast_fail_streak"] == 1  # the real outcome is kept
    assert calls == [T0 + 120, T0 + 60]


async def test_skipped_minutes_are_logged_and_restart_the_sustained_window(
    fleet: Fleet, caplog: pytest.LogCaptureFixture
) -> None:
    await fleet.add_node("node-a")
    await fleet.add_user("alice")
    fleet.nodes["node-a"].state.set_active_ips("alice", ["203.0.113.5"])
    poller = fleet.fast()
    for _ in range(12):
        await fleet.tick(poller)
    (live,) = await fleet.rows("SELECT sustained FROM user_live")
    assert live["sustained"] == 1  # warm: 12 ticks seen
    with caplog.at_level(logging.WARNING, logger="mtpanel.worker.poller"):
        report = await fleet.tick(poller, advance=60 * 4)  # 3 minutes missing
    assert report.skipped is None
    assert "3 tick(s) were skipped" in caplog.text
    (live,) = await fleet.rows("SELECT sustained FROM user_live")
    assert live["sustained"] is None  # the window starts over


async def test_after_tick_failure_is_logged_and_swallowed(
    fleet: Fleet, caplog: pytest.LogCaptureFixture
) -> None:
    await fleet.add_node("node-a")

    async def broken(_t: int) -> None:
        raise RuntimeError("alerting is broken")

    poller = fleet.fast(after_tick=broken)
    with caplog.at_level(logging.ERROR, logger="mtpanel.worker.poller"):
        report = await poller.run_tick()
    assert report.ok == (fleet.node_ids["node-a"],)
    assert "after-tick hook failed" in caplog.text
    assert (await fleet.node_row("node-a"))["last_fast_poll_ok_at"] == T0  # committed before


async def test_after_tick_runs_after_the_commit_outside_any_transaction(fleet: Fleet) -> None:
    await fleet.add_node("node-a")
    await fleet.add_user("alice")
    fleet.nodes["node-a"].state.set_active_ips("alice", ["203.0.113.5"])
    seen: dict[str, object] = {}

    async def after(_t: int) -> None:
        seen["in_tx"] = in_write_tx()
        seen["live"] = await fleet.rows("SELECT user_id FROM user_live")
        seen["node"] = (await fleet.node_row("node-a"))["last_fast_poll_ok_at"]

    await fleet.fast(after_tick=after).run_tick()
    assert seen["in_tx"] is False
    assert seen["live"] == [{"user_id": fleet.user_ids["alice"]}]
    assert seen["node"] == T0


async def test_the_network_is_never_awaited_inside_a_write_transaction(fleet: Fleet) -> None:
    await two_nodes(fleet)
    inside: list[bool] = []

    async def spy(_request: object) -> None:
        inside.append(in_write_tx())

    for name in ("node-a", "node-b"):
        fleet.hook(name, spy, when="before")
    await fleet.fast().run_tick()
    assert inside
    assert not any(inside)


# ---------------------------------------------------------------------------
# devices.* settings
# ---------------------------------------------------------------------------


async def test_the_devices_settings_are_read_from_the_database(fleet: Fleet) -> None:
    await fleet.add_node("node-a")
    await fleet.add_user("alice")
    fleet.nodes["node-a"].state.set_active_ips("alice", ["203.0.113.5"])
    await fleet.put_setting("devices.sustain_minutes", "2")  # K = 3 ticks
    poller = fleet.fast()
    sustained = []
    for _ in range(4):
        await fleet.tick(poller)
        sustained.append((await fleet.rows("SELECT sustained FROM user_live"))[0]["sustained"])
    assert sustained == [None, None, 1, 1]
    assert poller.tracker is not None
    assert poller.tracker.window_ticks == 3


async def test_a_changed_setting_restarts_the_window(
    fleet: Fleet, caplog: pytest.LogCaptureFixture
) -> None:
    await fleet.add_node("node-a")
    await fleet.add_user("alice")
    fleet.nodes["node-a"].state.set_active_ips("alice", ["203.0.113.5"])
    await fleet.put_setting("devices.sustain_minutes", "2")
    poller = fleet.fast()
    for _ in range(3):
        await fleet.tick(poller)
    assert (await fleet.rows("SELECT sustained FROM user_live"))[0]["sustained"] == 1
    await fleet.put_setting("devices.sustain_minutes", "3")
    with caplog.at_level(logging.INFO, logger="mtpanel.worker.poller"):
        await fleet.tick(poller)
    assert (await fleet.rows("SELECT sustained FROM user_live"))[0]["sustained"] is None
    assert "settings changed" in caplog.text


async def test_an_invalid_setting_keeps_the_last_valid_one_and_warns_once(
    fleet: Fleet, caplog: pytest.LogCaptureFixture
) -> None:
    await fleet.add_node("node-a")
    await fleet.put_setting("devices.sustain_minutes", "2")
    poller = fleet.fast()
    await fleet.tick(poller)
    await fleet.put_setting("devices.sustain_minutes", '"ten"')
    with caplog.at_level(logging.WARNING, logger="mtpanel.worker.poller"):
        await fleet.tick(poller)
        await fleet.tick(poller)
    assert poller.tracker is not None
    assert poller.tracker.window_ticks == 3  # the valid "2" stayed in force
    warnings = [r for r in caplog.records if "devices.sustain_minutes" in r.getMessage()]
    assert len(warnings) == 1


async def test_fixed_device_settings_ignore_the_database(fleet: Fleet) -> None:
    await fleet.add_node("node-a")
    await fleet.put_setting("devices.sustain_minutes", "2")
    poller = fleet.fast(device_settings=DeviceSettings(sustain_minutes=5))
    await fleet.tick(poller)
    assert poller.tracker is not None
    assert poller.tracker.window_ticks == 6


async def test_ipv6_devices_are_keyed_by_the_configured_prefix(fleet: Fleet) -> None:
    await fleet.add_node("node-a")
    await fleet.add_user("alice")
    ips = ["2001:db8:0:1::1", "2001:db8:0:1::2", "2001:db8:0:2::1"]
    fleet.nodes["node-a"].state.set_active_ips("alice", ips)
    await fleet.fast().run_tick()
    assert (await fleet.rows("SELECT ip_count FROM user_live"))[0]["ip_count"] == 2  # two /64s


async def test_probe_ips_are_not_devices(fleet: Fleet) -> None:
    await fleet.add_node("node-a")
    await fleet.add_user("alice")
    fleet.nodes["node-a"].state.set_active_ips("alice", ["198.51.100.77", "203.0.113.5"])
    await fleet.fast(probe_ips=["::ffff:198.51.100.77"]).run_tick()
    assert (await fleet.rows("SELECT ip_count FROM user_live"))[0]["ip_count"] == 1
    assert [r["ip"] for r in await fleet.rows("SELECT ip FROM ip_presence")] == ["203.0.113.5"]


def test_constructor_arguments_are_validated(fleet: Fleet) -> None:
    with pytest.raises(ValueError, match="concurrency"):
        fleet.fast(concurrency=0)
    with pytest.raises(ValueError, match="node_timeout_s"):
        fleet.fast(node_timeout_s=0)
    with pytest.raises(ValueError, match="concurrency"):
        fleet.full(concurrency=0)
    with pytest.raises(ValueError, match="node_timeout_s"):
        fleet.full(node_timeout_s=-1)
    with pytest.raises(ValueError, match="positive"):
        fleet.full(hourly_every_s=0)


async def test_an_address_that_is_not_an_ip_in_the_registry_is_skipped_not_fatal(
    fleet: Fleet, caplog: pytest.LogCaptureFixture
) -> None:
    await fleet.add_node("node-a")
    await fleet.add_user("alice")
    await fleet.add_entry("node-a", source_ip="not-an-ip")
    fleet.nodes["node-a"].state.set_active_ips("alice", ["203.0.113.5"])
    with caplog.at_level(logging.WARNING, logger="mtpanel.worker.poller"):
        report = await fleet.fast().run_tick()
    assert report.ok == (fleet.node_ids["node-a"],)
    assert "not IP addresses" in caplog.text
    assert (await fleet.rows("SELECT ip_count FROM user_live"))[0]["ip_count"] == 1


async def test_an_unexpected_failure_is_a_failed_poll_with_a_scrubbed_log_line(
    fleet: Fleet, caplog: pytest.LogCaptureFixture
) -> None:
    await two_nodes(fleet)
    secret = "a1a2a3a4a5a6a7a8a9aaabacadaeafa0"
    b = fleet.node_ids["node-b"]

    async def broken(node):  # type: ignore[no-untyped-def]
        if node.id == b:
            raise RuntimeError(f"bug with secret={secret}")

    before_lease(fleet.pool, broken)
    with caplog.at_level(logging.ERROR, logger="mtpanel.worker.poller"):
        report = await fleet.fast().run_tick()
    assert report.errors == {b: "internal"}
    assert report.ok == (fleet.node_ids["node-a"],)
    assert "unexpected failure in the fast poll" in caplog.text
    assert secret not in caplog.text
    assert (await fleet.node_row("node-b"))["last_poll_error"] == "internal"


async def test_wait_for_stop_returns_true_when_stopped_while_waiting() -> None:
    import asyncio

    from mtpanel.worker.poller import wait_for_stop

    stop = asyncio.Event()
    asyncio.get_running_loop().call_later(0.01, stop.set)
    assert await wait_for_stop(stop, 30.0) is True
