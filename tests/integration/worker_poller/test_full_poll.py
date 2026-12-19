"""The full poll (scenario 4): observation columns, summary, traffic, connections, hourly data.

The full poller only ever reads from a node. Every test that can, checks the request log.
"""

from __future__ import annotations

import json
import logging
from typing import Any

import pytest
from sqlalchemy import text

from mtpanel.crypto import secret_fingerprint
from mtpanel.db.engine import write_tx
from mtpanel.domain.desired import NULL_LIMITS_HASH, Limits, limits_hash
from mtpanel.worker.poller import FullPoller, FullRoundReport
from tests.integration.worker_poller.support import T0, Fleet, before_lease, secret_of

FUTURE = T0 + 30 * 86400
PAST = T0 - 86400
PATHS_ROUND = [
    ("GET", "/v1/system/info"),
    ("GET", "/v1/users"),
    ("GET", "/v1/system/info"),
    ("GET", "/v1/stats/summary"),
]
PATHS_HOURLY = [("GET", "/v1/config"), ("GET", "/v1/security/posture")]


def request_log(fleet: Fleet, node: str = "node-a") -> list[tuple[str, str]]:
    return [(r.method, r.path) for r in fleet.nodes[node].requests]


async def obs(fleet: Fleet, node: str = "node-a") -> dict[str, dict[str, Any]]:
    rows = await fleet.rows(
        "SELECT u.username, s.* FROM node_user_state s JOIN users u ON u.id = s.user_id "
        "WHERE s.node_id = :n",
        n=fleet.node_ids[node],
    )
    return {r["username"]: r for r in rows}


async def summary(fleet: Fleet, node: str = "node-a") -> dict[str, Any]:
    raw = await fleet.setting(f"observe.node.{fleet.node_ids[node]}")
    assert raw is not None
    return json.loads(raw)  # type: ignore[no-any-return]


async def mixed_world(fleet: Fleet) -> None:
    """One user (or two) per discrepancy class, plus a converged one."""
    await fleet.add_node("node-a")
    await fleet.add_user("alice", expires_at=FUTURE)  # converged
    await fleet.add_user("bob", expires_at=PAST, node_enabled=True)  # expire_disable
    await fleet.add_user("carol", on_nodes=False)  # missing_user
    await fleet.add_user("erin", on_nodes=False, expires_at=FUTURE)  # secret_mismatch
    fleet.put_on_node("node-a", "erin", secret=secret_of(99), expires_at=FUTURE)
    await fleet.add_user("gina", on_nodes=False, expires_at=FUTURE)  # expiry_mismatch
    fleet.put_on_node("node-a", "gina", secret=fleet.secrets["gina"], expires_at=FUTURE + 3600)
    await fleet.add_user("hank", status="disabled", node_enabled=True)  # enabled_mismatch
    await fleet.add_user("frank", on_nodes=False)  # limits_clear
    fleet.put_on_node("node-a", "frank", secret=fleet.secrets["frank"], max_unique_ips=2)
    await fleet.add_user("_probe", is_system=True, on_nodes=False)  # probe_create
    await fleet.add_user("zed", on_nodes=False)  # unknown_user (a tombstone still on the node)
    fleet.put_on_node("node-a", "zed", secret=fleet.secrets["zed"])
    await fleet.set_user_status("zed", "deleted")
    fleet.nodes["node-a"].state.add_user("stranger", secret_of(77))  # unknown_user (not in panel)


async def test_the_full_poll_writes_the_observation_of_every_panel_user(fleet: Fleet) -> None:
    await mixed_world(fleet)
    report = await fleet.full().run_round()
    a = fleet.node_ids["node-a"]
    assert isinstance(report, FullRoundReport)
    assert (report.now, report.polled, report.ok, report.failed) == (T0, (a,), (a,), ())
    rows = await obs(fleet)
    assert set(rows) == set(fleet.user_ids)  # a row per panel user, the stranger has none

    alice = rows["alice"]
    assert (alice["obs_present"], alice["obs_enabled"], alice["obs_in_runtime"]) == (1, 1, 1)
    assert alice["obs_expires_at"] == FUTURE
    assert alice["obs_secret_fp"] == secret_fingerprint(fleet.secrets["alice"])
    assert alice["obs_limits_hash"] == NULL_LIMITS_HASH
    assert (alice["obs_at"], alice["not_in_runtime_since"]) == (T0, None)

    assert (rows["bob"]["obs_enabled"], rows["bob"]["obs_expires_at"]) == (1, PAST)
    assert rows["erin"]["obs_secret_fp"] == secret_fingerprint(secret_of(99))
    assert rows["gina"]["obs_expires_at"] == FUTURE + 3600
    assert rows["hank"]["obs_enabled"] == 1
    assert rows["frank"]["obs_limits_hash"] == limits_hash(Limits(max_unique_ips=2))
    assert rows["zed"]["obs_present"] == 1  # a tombstone still on the node

    for name in ("carol", "_probe"):  # wanted by the panel, lacking on the node
        row = rows[name]
        assert (row["obs_present"], row["obs_enabled"], row["obs_in_runtime"]) == (0, 0, 0)
        assert (row["obs_expires_at"], row["obs_secret_fp"]) == (None, None)
        assert row["obs_limits_hash"] == NULL_LIMITS_HASH
        assert row["obs_at"] == T0


async def test_the_summary_is_stored_under_the_node_key(fleet: Fleet) -> None:
    await mixed_world(fleet)
    await fleet.full().run_round()
    data = await summary(fleet)
    assert set(data) == {"at", "counts", "samples", "unknown_users"}
    assert data["at"] == T0
    assert data["counts"] == {
        "expire_disable": 1,
        "probe_create": 1,
        "limits_clear": 1,
        "missing_user": 1,
        "unknown_user": 2,
        "secret_mismatch": 1,
        "expiry_mismatch": 1,
        "enabled_mismatch": 1,
    }
    assert data["samples"] == {
        "expire_disable": ["bob"],
        "probe_create": ["_probe"],
        "limits_clear": ["frank"],
        "missing_user": ["carol"],
        "unknown_user": ["stranger", "zed"],
        "secret_mismatch": ["erin"],
        "expiry_mismatch": ["gina"],
        "enabled_mismatch": ["hank"],
    }
    assert data["unknown_users"] == 1  # the stranger; the tombstone is a panel user
    raw = await fleet.setting(f"observe.node.{fleet.node_ids['node-a']}")
    assert raw is not None
    assert " " not in raw  # compact


async def test_the_summary_is_replaced_by_the_next_round(fleet: Fleet) -> None:
    await mixed_world(fleet)
    full = fleet.full()
    await full.run_round()
    fleet.nodes["node-a"].state.remove_user("stranger")
    fleet.clock.advance(300)
    await full.run_round()
    data = await summary(fleet)
    assert data["at"] == T0 + 300
    assert data["counts"]["unknown_user"] == 1
    assert data["unknown_users"] == 0
    assert len(await fleet.rows("SELECT key FROM settings WHERE key LIKE 'observe.node.%'")) == 1


async def test_the_full_poll_never_changes_a_node_or_a_panel_user(fleet: Fleet) -> None:
    await mixed_world(fleet)
    node = fleet.nodes["node-a"]
    users_before = await fleet.snapshot("users")
    revision, reloads = node.state.revision, node.state.config_reload_count
    mutations = node.state.mutations
    persisted = node.state.persisted_snapshot()
    await fleet.full().run_round()
    assert {r.method for r in node.requests} == {"GET"}
    assert request_log(fleet) == PATHS_ROUND + PATHS_HOURLY
    assert node.state.mutations == mutations
    assert node.state.revision == revision
    assert node.state.config_reload_count == reloads
    assert node.state.persisted_snapshot() == persisted
    assert await fleet.snapshot("users") == users_before


async def test_the_node_row_gets_the_revision_and_the_time_but_no_fast_poll_fields(
    fleet: Fleet,
) -> None:
    await mixed_world(fleet)
    before = await fleet.node_row("node-a")
    await fleet.full().run_round()
    row = await fleet.node_row("node-a")
    assert row["api_revision"] == fleet.nodes["node-a"].state.revision
    assert row["last_full_poll_ok_at"] == T0
    assert row["last_poll_error"] is None
    for column in (
        "status",
        "fast_fail_streak",
        "last_fast_poll_ok_at",
        "process_started_at",
        "telemt_version",
        "clock_skew_s",
        "facts_json",
        "last_own_revision",
    ):
        assert row[column] == before[column], column


async def test_runtime_facts_connections_and_domains(fleet: Fleet) -> None:
    await fleet.add_node("node-a", tls_domain="tls.example.com")
    await fleet.add_user("alice")
    await fleet.add_user("bob")
    fleet.nodes["node-a"].state.add_user("stranger", secret_of(77))
    for name, n in (("alice", 3), ("bob", 2), ("stranger", 4)):
        fleet.nodes["node-a"].state.set_connections(name, n)
    full = fleet.full()
    await full.run_round()
    runtime = fleet.state.node(fleet.node_ids["node-a"])
    assert runtime.connections == 9  # every user of the listing
    assert runtime.censorship_domains == {"tls.example.com"}
    assert fleet.state.heartbeats["poller.full"] == T0
    posture = full.posture[fleet.node_ids["node-a"]]
    assert posture.api_auth_header_enabled is True
    assert full.summary[fleet.node_ids["node-a"]].configured_users == 3


async def test_connection_maxima_and_the_live_row(fleet: Fleet) -> None:
    await fleet.add_node("node-a")
    await fleet.add_node("node-b")
    await fleet.add_user("alice")
    await fleet.add_user("bob")
    a, b = fleet.nodes["node-a"].state, fleet.nodes["node-b"].state
    a.set_active_ips("alice", ["203.0.113.5"], connections=3)
    b.set_active_ips("alice", ["203.0.113.5"], connections=4)
    a.set_connections("bob", 0)
    await fleet.fast().run_tick()  # user_live rows exist for the users that are online
    await fleet.full().run_round()
    live = {r["user_id"]: r["connections"] for r in await fleet.rows("SELECT * FROM user_live")}
    assert live == {fleet.user_ids["alice"]: 7}  # the sum over both nodes
    node_daily = {
        r["node_id"]: r["max_connections"] for r in await fleet.rows("SELECT * FROM node_daily")
    }
    assert node_daily == {fleet.node_ids["node-a"]: 3, fleet.node_ids["node-b"]: 4}
    per_node = {
        (r["node_id"], r["user_id"]): r["max_connections"]
        for r in await fleet.rows("SELECT * FROM user_node_daily")
    }
    assert per_node[(fleet.node_ids["node-a"], fleet.user_ids["alice"])] == 3
    assert per_node[(fleet.node_ids["node-b"], fleet.user_ids["alice"])] == 4
    assert (fleet.node_ids["node-a"], fleet.user_ids["bob"]) not in per_node  # 0 is not a maximum
    # a lower reading later in the day does not lower the maximum
    a.set_connections("alice", 1)
    fleet.clock.advance(300)
    await fleet.full().run_round()
    node_daily = {
        r["node_id"]: r["max_connections"] for r in await fleet.rows("SELECT * FROM node_daily")
    }
    assert node_daily[fleet.node_ids["node-a"]] == 3
    live = {r["user_id"]: r["connections"] for r in await fleet.rows("SELECT * FROM user_live")}
    assert live[fleet.user_ids["alice"]] == 5  # 1 + 4


# ---------------------------------------------------------------------------
# calls and cadence
# ---------------------------------------------------------------------------


async def test_the_order_of_the_calls_and_the_hourly_refresh(fleet: Fleet) -> None:
    await fleet.add_node("node-a")
    await fleet.add_user("alice")
    full = fleet.full()
    await full.run_round()
    assert request_log(fleet) == PATHS_ROUND + PATHS_HOURLY
    fleet.nodes["node-a"].requests.clear()
    fleet.clock.advance(300)
    await full.run_round()
    assert request_log(fleet) == PATHS_ROUND  # not due yet
    fleet.nodes["node-a"].requests.clear()
    fleet.clock.advance(3300 - 1)  # 3599 s after the first refresh
    await full.run_round()
    assert request_log(fleet) == PATHS_ROUND
    fleet.nodes["node-a"].requests.clear()
    fleet.clock.advance(1)  # exactly an hour
    await full.run_round()
    assert request_log(fleet) == PATHS_ROUND + PATHS_HOURLY


async def test_a_failed_hourly_refresh_is_retried_at_the_next_round_and_does_not_fail_the_poll(
    fleet: Fleet,
) -> None:
    await fleet.add_node("node-a")
    await fleet.add_user("alice")
    fleet.nodes["node-a"].failures.http_error(500, endpoint="GET /v1/config", times=1)
    full = fleet.full()
    report = await full.run_round()
    assert report.failed == ()
    runtime = fleet.state.node(fleet.node_ids["node-a"])
    assert runtime.censorship_domains is None
    assert (await fleet.node_row("node-a"))["last_poll_error"] is None
    fleet.clock.advance(300)
    await full.run_round()
    assert runtime.censorship_domains == {"tls.example.com"}


async def test_domains_follow_the_node_at_the_next_refresh_and_are_lower_case(
    fleet: Fleet,
) -> None:
    await fleet.add_node("node-a")
    full = fleet.full(hourly_every_s=600)
    await full.run_round()
    fleet.nodes["node-a"].state.set_tls_domains("A.Example.com", ["B.example.COM"])
    fleet.clock.advance(600)
    await full.run_round()
    runtime = fleet.state.node(fleet.node_ids["node-a"])
    assert runtime.censorship_domains == {"a.example.com", "b.example.com"}


async def test_stats_summary_is_best_effort(fleet: Fleet) -> None:
    await fleet.add_node("node-a")
    await fleet.add_user("alice")
    fleet.nodes["node-a"].failures.http_error(500, endpoint="GET /v1/stats/summary")
    full = fleet.full()
    report = await full.run_round()
    assert report.failed == ()
    assert (await obs(fleet))["alice"]["obs_present"] == 1
    assert fleet.node_ids["node-a"] not in full.summary


async def test_only_the_requested_nodes_are_polled(fleet: Fleet) -> None:
    await fleet.add_node("node-a")
    await fleet.add_node("node-b")
    report = await fleet.full().run_round(node_ids=[fleet.node_ids["node-b"]])
    assert report.polled == (fleet.node_ids["node-b"],)
    assert fleet.nodes["node-a"].requests == []
    assert (await fleet.node_row("node-a"))["last_full_poll_ok_at"] is None


@pytest.mark.parametrize("status", ["paused", "provisioning", "new", "removed"])
async def test_nodes_that_are_not_active_or_error_are_not_polled_and_forgotten(
    fleet: Fleet, status: str
) -> None:
    await fleet.add_node("node-a")
    await fleet.add_node("node-b", status=status)
    runtime = fleet.state.node(fleet.node_ids["node-b"])
    runtime.connections = 5
    report = await fleet.full().run_round()
    assert report.polled == (fleet.node_ids["node-a"],)
    assert fleet.nodes["node-b"].requests == []
    assert fleet.node_ids["node-b"] not in fleet.state.nodes
    assert await fleet.setting(f"observe.node.{fleet.node_ids['node-b']}") is None
    assert await fleet.setting(f"observe.node.{fleet.node_ids['node-a']}") is not None


async def test_the_now_argument_stamps_the_round(fleet: Fleet) -> None:
    await fleet.add_node("node-a")
    await fleet.add_user("alice")
    await fleet.full().run_round(now=T0 + 77)
    assert (await obs(fleet))["alice"]["obs_at"] == T0 + 77
    assert (await fleet.node_row("node-a"))["last_full_poll_ok_at"] == T0 + 77
    assert (await summary(fleet))["at"] == T0 + 77


# ---------------------------------------------------------------------------
# failures leave the observations alone
# ---------------------------------------------------------------------------


async def test_a_failed_full_poll_changes_only_the_error_field(fleet: Fleet) -> None:
    await mixed_world(fleet)
    full = fleet.full()
    await full.run_round()
    rows_before = await fleet.snapshot("node_user_state")
    summary_before = await fleet.setting(f"observe.node.{fleet.node_ids['node-a']}")
    node_before = await fleet.node_row("node-a")
    fleet.nodes["node-a"].failures.down()
    fleet.clock.advance(300)
    report = await full.run_round()
    assert report.failed == (fleet.node_ids["node-a"],)
    assert report.nodes[0].error == "transport"
    assert await fleet.snapshot("node_user_state") == rows_before
    assert await fleet.setting(f"observe.node.{fleet.node_ids['node-a']}") == summary_before
    row = await fleet.node_row("node-a")
    assert row["last_poll_error"] == "full:transport"
    changed = {k for k in row if row[k] != node_before[k]}
    assert changed == {"last_poll_error"}
    # the observation is stale and says so
    assert (await obs(fleet))["alice"]["obs_at"] == T0


async def test_a_fast_error_is_not_overwritten_by_a_full_error_and_a_full_success_clears_its_own(
    fleet: Fleet,
) -> None:
    await fleet.add_node("node-a")
    await fleet.add_user("alice")
    fleet.nodes["node-a"].failures.down()
    fast, full = fleet.fast(), fleet.full()
    await fast.run_tick()
    await full.run_round()
    assert (await fleet.node_row("node-a"))["last_poll_error"] == "transport"
    fleet.nodes["node-a"].failures.clear()
    fleet.nodes["node-a"].failures.http_error(500, endpoint="GET /v1/users")
    await fleet.tick(fast)  # fast ok: clears its own error
    assert (await fleet.node_row("node-a"))["last_poll_error"] is None
    await full.run_round()
    assert (await fleet.node_row("node-a"))["last_poll_error"] == "full:http_500"
    fleet.nodes["node-a"].failures.clear()
    await fleet.tick(fast)
    assert (await fleet.node_row("node-a"))["last_poll_error"] == "full:http_500"  # kept
    await full.run_round()
    assert (await fleet.node_row("node-a"))["last_poll_error"] is None


async def test_a_failing_node_does_not_stop_the_others(fleet: Fleet) -> None:
    await fleet.add_node("node-a")
    await fleet.add_node("node-b")
    await fleet.add_user("alice")
    fleet.nodes["node-b"].failures.unauthorized()
    report = await fleet.full().run_round()
    a, b = fleet.node_ids["node-a"], fleet.node_ids["node-b"]
    assert (report.ok, report.failed) == ((a,), (b,))
    assert report.nodes[1].error == "auth"
    assert (await obs(fleet, "node-a"))["alice"]["obs_present"] == 1
    assert (await fleet.node_row("node-b"))["last_poll_error"] == "full:auth"


async def test_a_hung_node_is_bounded_by_the_node_timeout(fleet: Fleet) -> None:
    await fleet.add_node("node-a")
    await fleet.add_node("node-b")
    fleet.nodes["node-b"].failures.hang(endpoint="GET /v1/users")
    report = await fleet.full(node_timeout_s=0.3).run_round()
    assert report.nodes[1].error == "timeout"
    assert report.nodes[0].ok


async def test_a_node_paused_while_it_is_polled_is_not_written(fleet: Fleet) -> None:
    await fleet.add_node("node-a")
    await fleet.add_user("alice")
    paused = False

    async def pause(_request: object) -> None:
        nonlocal paused
        if not paused:
            paused = True
            await fleet.set_node_status("node-a", "paused")

    fleet.hook("node-a", pause)
    report = await fleet.full().run_round()
    assert report.nodes[0].ok is False
    assert report.nodes[0].error == "status"
    assert (await obs(fleet))["alice"]["obs_at"] is None
    assert await fleet.setting(f"observe.node.{fleet.node_ids['node-a']}") is None
    assert (await fleet.node_row("node-a"))["last_full_poll_ok_at"] is None


# ---------------------------------------------------------------------------
# in_runtime and tombstones
# ---------------------------------------------------------------------------


async def test_not_in_runtime_since_tracks_the_lag(fleet: Fleet) -> None:
    await fleet.add_node("node-a", runtime_lag_seconds=700)
    await fleet.add_user("alice")
    full = fleet.full()
    seen = []
    for _ in range(4):
        await full.run_round()
        row = (await obs(fleet))["alice"]
        seen.append((row["obs_in_runtime"], row["not_in_runtime_since"]))
        fleet.clock.advance(300)
    # rounds at T0, +300, +600 (not yet: the runtime takes the user at +700), +900 (there)
    assert seen == [(0, T0), (0, T0), (0, T0), (1, None)]


async def test_a_user_that_leaves_the_node_becomes_absent(fleet: Fleet) -> None:
    await fleet.add_node("node-a")
    await fleet.add_user("alice")
    full = fleet.full()
    await full.run_round()
    fleet.nodes["node-a"].state.remove_user("alice")
    fleet.clock.advance(300)
    await full.run_round()
    row = (await obs(fleet))["alice"]
    assert (row["obs_present"], row["obs_at"]) == (0, T0 + 300)


async def test_rows_are_created_for_users_without_a_sync_row(fleet: Fleet) -> None:
    await fleet.add_node("node-a")
    await fleet.add_user("alice")
    async with write_tx(fleet.sm) as session:
        await session.execute(text("DELETE FROM node_user_state"))
    await fleet.full().run_round()
    assert (await obs(fleet))["alice"]["obs_present"] == 1


async def test_a_tombstone_that_never_had_a_row_is_not_given_one(fleet: Fleet) -> None:
    await fleet.add_node("node-a")
    await fleet.add_user("alice")
    await fleet.add_user("gone", status="deleted", on_nodes=False)
    await fleet.full().run_round()
    assert set(await obs(fleet)) == {"alice"}


# ---------------------------------------------------------------------------
# traffic
# ---------------------------------------------------------------------------


async def traffic(fleet: Fleet) -> dict[str, Any]:
    return {
        "node_daily": await fleet.rows("SELECT node_id, day, bytes FROM node_daily"),
        "user_daily": await fleet.rows("SELECT user_id, day, bytes FROM user_daily"),
        "user_node_daily": await fleet.rows(
            "SELECT user_id, node_id, day, bytes FROM user_node_daily WHERE bytes > 0"
        ),
        "cursors": await fleet.rows(
            "SELECT node_id, user_id, last_octets, process_started_at FROM traffic_cursor"
        ),
    }


async def test_traffic_is_counted_from_the_second_sample_on(fleet: Fleet) -> None:
    await fleet.add_node("node-a")
    await fleet.add_user("alice")
    state = fleet.nodes["node-a"].state
    state.add_traffic("alice", 5000)  # history from before we looked
    full = fleet.full()
    await full.run_round()
    first = await traffic(fleet)
    assert first["user_node_daily"] == []  # the first sample only sets the baseline
    assert [c["last_octets"] for c in first["cursors"]] == [5000]
    state.add_traffic("alice", 1234)
    fleet.clock.advance(300)
    await full.run_round()
    second = await traffic(fleet)
    day = "2026-01-01"
    a, alice = fleet.node_ids["node-a"], fleet.user_ids["alice"]
    assert second["user_node_daily"] == [
        {"user_id": alice, "node_id": a, "day": day, "bytes": 1234}
    ]
    assert second["user_daily"] == [{"user_id": alice, "day": day, "bytes": 1234}]
    assert second["node_daily"] == [{"node_id": a, "day": day, "bytes": 1234}]
    assert (await fleet.node_row("node-a"))["traffic_proc_started_at"] == T0
    await full.run_round()  # nothing new: nothing counted twice
    assert (await traffic(fleet))["user_node_daily"] == second["user_node_daily"]


async def test_traffic_of_unknown_names_is_ignored(fleet: Fleet) -> None:
    await fleet.add_node("node-a")
    await fleet.add_user("alice")
    state = fleet.nodes["node-a"].state
    state.add_user("stranger", secret_of(77))
    full = fleet.full()
    await full.run_round()
    state.add_traffic("stranger", 9999)
    state.add_traffic("alice", 10)
    fleet.clock.advance(300)
    await full.run_round()
    data = await traffic(fleet)
    assert [r["bytes"] for r in data["node_daily"]] == [10]
    assert len(data["cursors"]) == 1


async def test_a_process_restart_counts_the_new_counter_from_zero(fleet: Fleet) -> None:
    await fleet.add_node("node-a")
    await fleet.add_user("alice")
    state = fleet.nodes["node-a"].state
    state.add_traffic("alice", 1000)
    full = fleet.full()
    await full.run_round()
    fleet.clock.advance(300)
    state.restart_process()
    state.add_traffic("alice", 400)
    await full.run_round()
    data = await traffic(fleet)
    assert [r["bytes"] for r in data["user_node_daily"]] == [400]  # no negative delta
    assert data["cursors"][0]["process_started_at"] == state.process_started_at
    assert (await fleet.node_row("node-a"))["traffic_proc_started_at"] == state.process_started_at


async def test_a_restart_between_the_two_system_info_calls_discards_the_sample(
    fleet: Fleet,
) -> None:
    await fleet.add_node("node-a")
    await fleet.add_user("alice")
    state = fleet.nodes["node-a"].state
    state.add_traffic("alice", 1000)
    armed = {"on": False}

    async def restart_after_listing(request: Any) -> None:
        if request.url.path == "/v1/users" and armed["on"]:
            armed["on"] = False
            fleet.clock.advance(1)
            state.restart_process()

    fleet.hook("node-a", restart_after_listing)
    full = fleet.full()
    await full.run_round()
    before = await traffic(fleet)
    node_before = await fleet.node_row("node-a")

    armed["on"] = True  # the node restarts right after it has listed the users
    fleet.clock.advance(300)
    state.add_traffic("alice", 77)
    report = await full.run_round()
    assert report.nodes[0].ok is True
    assert report.nodes[0].traffic_discarded is True
    assert await traffic(fleet) == before  # traffic rows and cursors untouched
    node_row = await fleet.node_row("node-a")
    assert node_row["traffic_proc_started_at"] == node_before["traffic_proc_started_at"]
    # the observation itself was written
    assert (await obs(fleet))["alice"]["obs_at"] == T0 + 300  # stamped when the round began

    fleet.clock.advance(300)
    state.add_traffic("alice", 5)
    report = await full.run_round()
    assert report.nodes[0].traffic_discarded is False
    data = await traffic(fleet)
    assert [r["bytes"] for r in data["user_node_daily"]] == [5]  # the new process, from zero


async def test_a_failing_second_system_info_also_skips_the_sample(fleet: Fleet) -> None:
    await fleet.add_node("node-a")
    await fleet.add_user("alice")
    state = fleet.nodes["node-a"].state
    state.add_traffic("alice", 1000)
    full = fleet.full()
    await full.run_round()
    before = await traffic(fleet)
    state.add_traffic("alice", 50)
    fleet.nodes["node-a"].failures.http_error(500, endpoint="GET /v1/system/info", skip=1, times=1)
    fleet.clock.advance(300)
    report = await full.run_round()
    assert report.nodes[0].ok is True
    assert report.nodes[0].traffic_discarded is True
    assert await traffic(fleet) == before
    fleet.clock.advance(300)
    await full.run_round()
    assert [r["bytes"] for r in (await traffic(fleet))["user_node_daily"]] == [50]


async def test_huge_counters_are_clamped_to_the_sqlite_range(fleet: Fleet) -> None:
    await fleet.add_node("node-a")
    await fleet.add_user("alice")
    fleet.nodes["node-a"].state.add_traffic("alice", 2**64 - 1)
    await fleet.full().run_round()
    (cursor,) = (await traffic(fleet))["cursors"]
    assert cursor["last_octets"] == 2**63 - 1


async def test_a_new_user_in_a_known_generation_is_counted_in_full(fleet: Fleet) -> None:
    await fleet.add_node("node-a")
    await fleet.add_user("alice")
    full = fleet.full()
    await full.run_round()  # sets traffic_proc_started_at
    await fleet.add_user("bob")
    fleet.nodes["node-a"].state.add_traffic("bob", 321)
    fleet.clock.advance(300)
    await full.run_round()
    rows = (await traffic(fleet))["user_node_daily"]
    assert [(r["user_id"], r["bytes"]) for r in rows] == [(fleet.user_ids["bob"], 321)]


def test_the_poller_type_is_the_documented_one(fleet: Fleet) -> None:
    assert isinstance(fleet.full(), FullPoller)


# ---------------------------------------------------------------------------
# odd situations
# ---------------------------------------------------------------------------


async def test_an_unexpected_failure_in_a_round_is_a_failed_node_with_a_scrubbed_log_line(
    fleet: Fleet, caplog: pytest.LogCaptureFixture
) -> None:
    await fleet.add_node("node-a")
    secret = "a1a2a3a4a5a6a7a8a9aaabacadaeafa0"

    async def broken(_node: Any) -> None:
        raise RuntimeError(f"bug with secret={secret}")

    before_lease(fleet.pool, broken)
    with caplog.at_level(logging.ERROR, logger="mtpanel.worker.poller"):
        report = await fleet.full().run_round()
    assert report.nodes[0].error == "internal"
    assert "unexpected failure in the full poll" in caplog.text
    assert secret not in caplog.text
    assert (await fleet.node_row("node-a"))["last_poll_error"] == "full:internal"


async def test_a_failure_for_a_node_paused_meanwhile_writes_nothing(fleet: Fleet) -> None:
    await fleet.add_node("node-a")
    fleet.nodes["node-a"].failures.down()
    paused = False

    async def pause_then_fail(_node: Any) -> None:
        nonlocal paused
        if not paused:
            paused = True
            await fleet.set_node_status("node-a", "paused")

    before_lease(fleet.pool, pause_then_fail)
    report = await fleet.full().run_round()
    assert report.failed == (fleet.node_ids["node-a"],)
    row = await fleet.node_row("node-a")
    assert (row["status"], row["last_poll_error"]) == ("paused", None)


async def test_a_panel_user_with_invalid_stored_data_is_skipped_not_fatal(
    fleet: Fleet, caplog: pytest.LogCaptureFixture
) -> None:
    await fleet.add_node("node-a")
    await fleet.add_user("alice")
    await fleet.add_user("broken", on_nodes=False, secret="short")
    fleet.nodes["node-a"].state.add_user("broken", secret_of(5))
    with caplog.at_level(logging.WARNING, logger="mtpanel.worker.poller"):
        report = await fleet.full().run_round()
    assert report.failed == ()
    assert "invalid stored data" in caplog.text
    data = await summary(fleet)
    assert data["unknown_users"] == 0  # the broken user is neither classified nor "unknown"
    assert (await obs(fleet))["broken"]["obs_present"] == 1  # but it is observed


async def test_a_failing_posture_does_not_block_the_domains(fleet: Fleet) -> None:
    await fleet.add_node("node-a")
    fleet.nodes["node-a"].failures.http_error(500, endpoint="GET /v1/security/posture")
    full = fleet.full()
    await full.run_round()
    runtime = fleet.state.node(fleet.node_ids["node-a"])
    assert runtime.censorship_domains == {"tls.example.com"}
    assert fleet.node_ids["node-a"] not in full.posture
    # the domains arrived, so the hourly refresh is done: no new attempt at the next round
    fleet.nodes["node-a"].requests.clear()
    fleet.clock.advance(300)
    await full.run_round()
    assert request_log(fleet) == PATHS_ROUND


async def test_the_hourly_refresh_is_not_marked_done_when_the_store_was_skipped(
    fleet: Fleet,
) -> None:
    await fleet.add_node("node-a")
    paused = False

    async def pause(_request: object) -> None:
        nonlocal paused
        if not paused:
            paused = True
            await fleet.set_node_status("node-a", "paused")

    fleet.hook("node-a", pause)
    full = fleet.full()
    report = await full.run_round()
    assert report.nodes[0].error == "status"
    await fleet.set_node_status("node-a", "active")
    fleet.nodes["node-a"].requests.clear()
    await full.run_round()
    assert request_log(fleet) == PATHS_ROUND + PATHS_HOURLY  # fetched again
