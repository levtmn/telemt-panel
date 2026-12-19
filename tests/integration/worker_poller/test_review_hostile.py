"""Review: values a hostile or broken node can send must never break the pollers.

A node (or whatever answers on ``awg_ip:9091``) controls every number and string in its answers.
The panel's database is SQLite: an integer above 2**63 - 1 cannot be bound, so a counter that is
valid for telemt (a Rust ``u64``) can still abort a write transaction. These tests inject such
values through a rewriting transport and check that the other nodes, the heartbeat and the rows of
the same node are unaffected.
"""

from __future__ import annotations

import json
import logging

import pytest

from mtpanel.worker.state import WorkerState
from tests.integration.worker_poller.review_support import rewriting, set_data, set_user_fields
from tests.integration.worker_poller.support import T0, Fleet

U64 = 2**64 - 1
I64 = 2**63 - 1


async def two_nodes(fleet: Fleet) -> None:
    await fleet.add_node("node-a")
    await fleet.add_node("node-b")
    await fleet.add_user("alice")
    fleet.nodes["node-a"].state.set_active_ips("alice", ["203.0.113.5"])
    fleet.nodes["node-b"].state.set_active_ips("alice", ["203.0.113.6"])


@pytest.mark.parametrize("started", [I64 + 1, U64])
async def test_a_process_start_beyond_the_sqlite_range_fails_only_that_node(
    fleet: Fleet, started: int
) -> None:
    await two_nodes(fleet)
    rewriting(fleet, "node-b").rules["/v1/system/info"] = set_data(
        process_started_at_epoch_secs=started
    )
    a, b = fleet.node_ids["node-a"], fleet.node_ids["node-b"]
    report = await fleet.fast().run_tick()
    assert (report.ok, report.failed) == ((a,), (b,))
    assert dict(report.errors) == {b: "bad_response"}
    # the healthy node's tick was written
    assert (await fleet.node_row("node-a"))["last_fast_poll_ok_at"] == T0
    assert (await fleet.node_row("node-b"))["process_started_at"] is None


@pytest.mark.parametrize("field", ["current_connections"])
async def test_a_connection_counter_beyond_the_sqlite_range_does_not_abort_the_round(
    fleet: Fleet, field: str
) -> None:
    await two_nodes(fleet)
    rewriting(fleet, "node-b").rules["/v1/users"] = set_user_fields("alice", **{field: U64})
    report = await fleet.full().run_round()
    assert len(report.ok) == 2
    row = (
        await fleet.rows(
            "SELECT max_connections FROM node_daily WHERE node_id = :n", n=fleet.node_ids["node-b"]
        )
    )[0]
    assert row["max_connections"] == I64


async def test_connection_counters_whose_sum_leaves_the_sqlite_range_are_clamped(
    fleet: Fleet,
) -> None:
    await two_nodes(fleet)
    await fleet.add_user("bob")
    rewriting(fleet, "node-b").rules["/v1/users"] = set_user_fields(None, current_connections=I64)
    report = await fleet.full().run_round()
    assert len(report.ok) == 2
    rows = await fleet.rows(
        "SELECT max_connections FROM node_daily WHERE node_id = :n", n=fleet.node_ids["node-b"]
    )
    assert rows[0]["max_connections"] == I64


async def test_a_gigantic_revision_is_bounded_before_it_is_stored(fleet: Fleet) -> None:
    await two_nodes(fleet)
    big = "r" * 100_000

    def rule(envelope: dict) -> dict:  # type: ignore[type-arg]
        envelope["revision"] = big
        return envelope

    for path in ("/v1/system/info", "/v1/users", "/v1/stats/users/active-ips", "/v1/health"):
        rewriting(fleet, "node-b").rules[path] = rule
    await fleet.fast().run_tick()
    await fleet.full().run_round()
    row = await fleet.node_row("node-b")
    assert row["api_revision"] is None or len(row["api_revision"]) <= 128


async def test_hostile_unknown_user_names_are_bounded_in_the_stored_summary(fleet: Fleet) -> None:
    await two_nodes(fleet)
    hostile = "x" * 10_000
    fleet.nodes["node-a"].state.add_user("stranger", "0" * 31 + "1")

    def rule(envelope: dict) -> dict:  # type: ignore[type-arg]
        for user in envelope["data"]:
            if user["username"] == "stranger":
                user["username"] = hostile
        return envelope

    rewriting(fleet, "node-a").rules["/v1/users"] = rule
    await fleet.full().run_round()
    raw = await fleet.setting(f"observe.node.{fleet.node_ids['node-a']}")
    assert raw is not None
    assert len(raw) < 4000
    assert hostile not in raw
    assert json.loads(raw)["unknown_users"] == 1


async def test_a_round_that_fails_to_store_one_node_still_beats_and_reports(
    fleet: Fleet, caplog: pytest.LogCaptureFixture
) -> None:
    await two_nodes(fleet)
    rewriting(fleet, "node-b").rules["/v1/system/info"] = set_data(
        process_started_at_epoch_secs=U64
    )
    full = fleet.full()
    caplog.set_level(logging.INFO)
    report = await full.run_round()
    assert report.failed == (fleet.node_ids["node-b"],)
    assert fleet.state.heartbeats.get("poller.full") is not None
    assert isinstance(fleet.state, WorkerState)


# ---------------------------------------------------------------------------
# odd but well-formed answers
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("uptime", "expected"),
    [(1e308, 1e9), (1.7976931348623157e308, 1e9), (0.0, 0.0), (86400.0, 0.0)],
)
async def test_an_absurd_uptime_is_a_bounded_clock_skew(
    fleet: Fleet, uptime: float, expected: float
) -> None:
    await two_nodes(fleet)
    started = T0 - int(min(uptime, 1e6))  # a plausible start for the small uptimes
    rewriting(fleet, "node-b").rules["/v1/system/info"] = set_data(
        uptime_seconds=uptime, process_started_at_epoch_secs=started
    )
    report = await fleet.fast().run_tick()
    assert report.failed == ()
    skew = (await fleet.node_row("node-b"))["clock_skew_s"]
    assert skew == pytest.approx(expected, abs=1.0)


async def test_a_process_start_in_the_future_is_a_skew_not_an_error(fleet: Fleet) -> None:
    await two_nodes(fleet)
    rewriting(fleet, "node-b").rules["/v1/system/info"] = set_data(
        process_started_at_epoch_secs=T0 + 10 * 365 * 86400, uptime_seconds=5.0
    )
    report = await fleet.fast().run_tick()
    assert report.failed == ()
    row = await fleet.node_row("node-b")
    assert row["clock_skew_s"] == pytest.approx(10 * 365 * 86400 + 5, abs=2)
    assert row["process_started_at"] == T0 + 10 * 365 * 86400


async def test_a_process_start_of_zero_is_stored_and_later_changes_are_restarts(
    fleet: Fleet,
) -> None:
    await two_nodes(fleet)
    rule = rewriting(fleet, "node-b").rules
    rule["/v1/system/info"] = set_data(process_started_at_epoch_secs=0)
    poller = fleet.fast()
    await poller.run_tick()
    assert (await fleet.node_row("node-b"))["process_started_at"] == 0
    rule["/v1/system/info"] = set_data(process_started_at_epoch_secs=I64)
    report = await fleet.tick(poller)
    assert report.restarted == (fleet.node_ids["node-b"],)
    assert (await fleet.node_row("node-b"))["process_started_at"] == I64


HOSTILE_NAMES = [
    "x" * 10_000,
    "../../etc/passwd",
    "a\x00b",
    "‮evil",
    "ünïcode-имя-用户",
    "line\nbreak",
    "' OR 1=1 --",
    "<script>alert(1)</script>",
    " alice",
    "Alice",
    "",
]


async def test_hostile_user_names_in_the_fast_poll_are_ignored(fleet: Fleet) -> None:
    await two_nodes(fleet)

    def rule(envelope: dict) -> dict:  # type: ignore[type-arg]
        envelope["data"] = [
            *envelope["data"],
            *({"username": name, "active_ips": ["198.51.100.1"]} for name in HOSTILE_NAMES),
        ]
        return envelope

    rewriting(fleet, "node-b").rules["/v1/stats/users/active-ips"] = rule
    report = await fleet.fast().run_tick()
    assert report.failed == ()
    live = await fleet.rows("SELECT user_id, ip_count FROM user_live")
    assert [(r["user_id"], r["ip_count"]) for r in live] == [(fleet.user_ids["alice"], 2)]
    ips = await fleet.rows("SELECT DISTINCT ip FROM ip_presence")
    assert {r["ip"] for r in ips} == {"203.0.113.5", "203.0.113.6"}


async def test_hostile_user_names_in_the_full_poll_are_classified_not_stored(
    fleet: Fleet,
) -> None:
    await two_nodes(fleet)
    names = [n for n in HOSTILE_NAMES if n]

    def rule(envelope: dict) -> dict:  # type: ignore[type-arg]
        template = next(u for u in envelope["data"] if u["username"] == "alice")
        for name in names:
            envelope["data"].append({**template, "username": name})
        return envelope

    rewriting(fleet, "node-a").rules["/v1/users"] = rule
    report = await fleet.full().run_round()
    assert len(report.ok) == 2
    a = fleet.node_ids["node-a"]
    stored = json.loads(await fleet.setting(f"observe.node.{a}") or "{}")
    assert stored["unknown_users"] == len(names)
    assert stored["counts"]["unknown_user"] == len(names)
    for sample in stored["samples"]["unknown_user"]:
        assert len(sample) <= 64
        assert sample.isprintable()
    assert len(json.dumps(stored)) < 5000
    # nothing is created, patched or deleted: the panel's users are untouched
    users = await fleet.rows("SELECT username FROM users")
    assert [u["username"] for u in users] == ["alice"]
    methods = {r.method for r in fleet.nodes["node-a"].requests}
    assert methods == {"GET"}


@pytest.mark.parametrize(
    "expiry",
    [
        "0000-01-01T00:00:00+00:00",
        "0001-01-01T00:00:00+00:00",
        "9999-12-31T23:59:59.999999999+00:00",
        "2026-06-30T23:59:60+00:00",
        "2026-01-01T00:00:00.123456+00:00",
        "2026-01-01T03:00:00+03:00",
    ],
)
async def test_extreme_expiries_are_stored_in_range_and_never_fail_the_round(
    fleet: Fleet, expiry: str
) -> None:
    await two_nodes(fleet)
    rewriting(fleet, "node-a").rules["/v1/users"] = set_user_fields(
        "alice", expiration_rfc3339=expiry
    )
    report = await fleet.full().run_round()
    assert len(report.ok) == 2
    (row,) = await fleet.rows(
        "SELECT obs_expires_at FROM node_user_state WHERE node_id = :n",
        n=fleet.node_ids["node-a"],
    )
    assert -62135596800 <= row["obs_expires_at"] <= 253402300799


@pytest.mark.parametrize(
    "links",
    [
        {"tls": []},
        {"tls": ["not a link"]},
        {"tls": ["tg://proxy?server=1.2.3.4&port=443&secret=zz"]},
        {"tls": ["tg://proxy?secret=ee" + "0" * 31]},
        {"tls": ["tg://proxy?secret=ee" + "0" * 33 + "&secret=ee" + "1" * 33]},
        {"tls": ["tg://proxy?" + "x=1&" * 10_000 + "secret=ee" + "0" * 32 + "aa"]},
        {"tls": ["tg://proxy?secret=ee" + "g" * 40]},
        {"tls": ["z" * 200_000]},
        {"tls": ["tg://proxy?secret=ee" + "0" * 32 + "6161"] * 2000},
    ],
)
async def test_secrets_of_odd_shape_are_unobservable_not_fatal(
    fleet: Fleet, links: dict[str, list[str]]
) -> None:
    await two_nodes(fleet)
    rewriting(fleet, "node-a").rules["/v1/users"] = set_user_fields("alice", links=links)
    report = await fleet.full().run_round()
    assert len(report.ok) == 2
    (row,) = await fleet.rows(
        "SELECT obs_present, obs_secret_fp FROM node_user_state WHERE node_id = :n",
        n=fleet.node_ids["node-a"],
    )
    assert row["obs_present"] == 1
    fingerprint = row["obs_secret_fp"]
    assert fingerprint is None or len(fingerprint) == 16
