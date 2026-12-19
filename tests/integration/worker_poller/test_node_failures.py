"""Failing nodes: streaks, status, SSH probe, error vocabulary, hung nodes (scenarios 2, 7, 8)."""

from __future__ import annotations

import asyncio
import json
import re
import time
from collections.abc import Callable

import pytest

from mtpanel.db.engine import write_tx
from mtpanel.db.models import Node
from mtpanel.worker import poller as poller_module
from mtpanel.worker.poller import FastPoller, tcp_probe
from tests.integration.fake_telemt.failures import FailurePlan
from tests.integration.worker_poller.support import T0, Fleet

TOKEN_RE = re.compile(
    r"timeout|transport|auth|read_only|credential|bad_response|internal|http_[1-5][0-9][0-9]"
)


async def world(fleet: Fleet) -> None:
    await fleet.add_node("node-a")
    await fleet.add_node("node-b")
    await fleet.add_user("alice")
    fleet.nodes["node-a"].state.set_active_ips("alice", ["203.0.113.5"])
    fleet.nodes["node-b"].state.set_active_ips("alice", ["203.0.113.6"])


async def test_a_stopped_node_counts_failures_goes_to_error_at_three_and_recovers(
    fleet: Fleet,
) -> None:
    await world(fleet)
    a, b = fleet.node_ids["node-a"], fleet.node_ids["node-b"]
    poller = fleet.fast()
    await poller.run_tick()
    fleet.stop_node("node-b")
    expected = [(1, "active"), (2, "active"), (3, "error"), (4, "error")]
    for streak, status in expected:
        report = await fleet.tick(poller)
        assert (report.ok, report.failed, report.partial) == ((a,), (b,), True)
        assert dict(report.errors) == {b: "transport"}
        row = await fleet.node_row("node-b")
        assert (row["fast_fail_streak"], row["status"]) == (streak, status)
        assert row["last_poll_error"] == "transport"
        assert row["last_fast_poll_ok_at"] == T0  # the last success
        assert (await fleet.node_row("node-a"))["fast_fail_streak"] == 0
    assert fleet.state.node(b).ssh_reachable is True  # the probe says: the host is up
    assert fleet.state.node(b).ready is None
    assert fleet.state.node(b).mirror_ips_seen is None
    assert fleet.state.node(a).ready is True
    failed = await fleet.rows("SELECT polls_failed FROM node_daily WHERE node_id = :n", n=b)
    assert failed == [{"polls_failed": 4}]

    fleet.nodes["node-b"].failures.clear()
    report = await fleet.tick(poller)
    assert report.failed == ()
    row = await fleet.node_row("node-b")
    assert (row["fast_fail_streak"], row["status"], row["last_poll_error"]) == (0, "active", None)
    assert row["last_fast_poll_ok_at"] == T0 + 300
    assert fleet.state.node(b).ssh_reachable is None  # reset as soon as the API answers
    assert fleet.state.node(b).ready is True


async def test_the_ssh_probe_runs_only_for_failed_nodes_and_stores_the_answer(fleet: Fleet) -> None:
    await world(fleet)
    b = fleet.node_ids["node-b"]
    fleet.nodes["node-b"].failures.down()
    fleet.ssh_answers[fleet.node_ips["node-b"]] = False
    await fleet.fast().run_tick()
    assert fleet.ssh_calls == [(fleet.node_ips["node-b"], 22)]
    assert fleet.state.node(b).ssh_reachable is False
    assert fleet.state.node(fleet.node_ids["node-a"]).ssh_reachable is None


async def test_a_broken_ssh_probe_leaves_the_fact_unknown(fleet: Fleet) -> None:
    await world(fleet)
    fleet.nodes["node-b"].failures.down()

    async def broken(_host: str, _port: int) -> bool:
        raise OSError("network is unreachable")

    report = await fleet.fast(ssh_probe=broken).run_tick()
    assert report.failed == (fleet.node_ids["node-b"],)
    assert fleet.state.node(fleet.node_ids["node-b"]).ssh_reachable is None


async def test_a_failed_poll_is_an_empty_set_and_a_partial_tick(fleet: Fleet) -> None:
    await world(fleet)
    poller = fleet.fast()
    await poller.run_tick()
    fleet.stop_node("node-b")
    await fleet.tick(poller)
    (live,) = await fleet.rows("SELECT ip_count, per_node_json FROM user_live")
    assert live["ip_count"] == 1  # only node-a's address: no data is carried forward
    assert json.loads(live["per_node_json"]) == {str(fleet.node_ids["node-a"]): 1}
    runs = await fleet.rows("SELECT start_ts, count, partial FROM device_runs ORDER BY start_ts")
    assert [(r["count"], r["partial"]) for r in runs] == [(2, 0), (1, 1)]
    (daily,) = await fleet.rows("SELECT partial_minutes FROM user_daily")
    assert daily["partial_minutes"] == 1
    assert (await fleet.rows("SELECT ip FROM ip_presence WHERE last_seen = :t", t=T0 + 60)) == [
        {"ip": "203.0.113.5"}
    ]


# ---------------------------------------------------------------------------
# the error vocabulary, one failure plan at a time
# ---------------------------------------------------------------------------

PLANS: list[tuple[str, Callable[[FailurePlan], object], str]] = [
    ("down", lambda p: p.down(), "transport"),
    ("connect_timeout", lambda p: p.connect_timeout(), "timeout"),
    ("drop", lambda p: p.drop(), "transport"),
    ("reset_mid_body", lambda p: p.reset_mid_body(), "transport"),
    ("http_500", lambda p: p.http_error(500), "http_500"),
    ("http_503", lambda p: p.http_error(503, "maestro_unavailable"), "http_503"),
    ("http_404", lambda p: p.http_error(404, "not_found"), "http_404"),
    ("http_400", lambda p: p.http_error(400, "bad_request"), "http_400"),
    ("conflict", lambda p: p.conflict("reload_in_progress"), "http_409"),
    ("unauthorized", lambda p: p.unauthorized(), "auth"),
    ("forbidden", lambda p: p.forbidden(), "auth"),
    ("read_only", lambda p: p.forbidden("read_only"), "read_only"),
    ("truncated", lambda p: p.truncated_json(), "bad_response"),
    ("wrong_shape", lambda p: p.wrong_shape("data"), "bad_response"),
    ("wrong_shape_ok", lambda p: p.wrong_shape("ok"), "bad_response"),
    ("html_502", lambda p: p.raw_response(502, b"<html>bad gateway</html>"), "http_502"),
    ("gray_200", lambda p: p.raw_response(200, b""), "bad_response"),
    ("redirect", lambda p: p.redirect(), "bad_response"),
]


@pytest.mark.parametrize(("name", "inject", "token"), PLANS, ids=[p[0] for p in PLANS])
async def test_each_failure_becomes_its_token(
    fleet: Fleet, name: str, inject: Callable[[FailurePlan], object], token: str
) -> None:
    await world(fleet)
    inject(fleet.nodes["node-b"].failures)
    report = await fleet.fast().run_tick()
    b = fleet.node_ids["node-b"]
    assert report.failed == (b,), name
    assert report.errors[b] == token
    row = await fleet.node_row("node-b")
    assert row["last_poll_error"] == token
    assert row["fast_fail_streak"] == 1
    assert fleet.ssh_calls == [(fleet.node_ips["node-b"], 22)]  # the host is probed for any of them


async def test_every_token_stays_inside_the_vocabulary(fleet: Fleet) -> None:
    await world(fleet)
    for _name, inject, _token in PLANS:
        fleet.nodes["node-b"].failures.clear()
        inject(fleet.nodes["node-b"].failures)
        await fleet.tick(fleet.fast(), advance=60)
        error = (await fleet.node_row("node-b"))["last_poll_error"]
        assert TOKEN_RE.fullmatch(error), error


@pytest.mark.parametrize(
    "endpoint",
    [
        "GET /v1/stats/users/active-ips",
        "GET /v1/system/info",
        "GET /v1/health",
        "GET /v1/health/ready",
    ],
)
async def test_the_poll_fails_when_any_one_of_the_four_calls_fails(
    fleet: Fleet, endpoint: str
) -> None:
    await world(fleet)
    fleet.nodes["node-b"].failures.http_error(500, endpoint=endpoint)
    report = await fleet.fast().run_tick()
    assert report.failed == (fleet.node_ids["node-b"],)
    assert report.partial is True
    (live,) = await fleet.rows("SELECT ip_count FROM user_live")
    assert live["ip_count"] == 1  # the data that did arrive from node-b is not used


async def test_a_failing_node_does_not_distort_the_others(fleet: Fleet) -> None:
    await world(fleet)
    await fleet.add_node("node-c")
    fleet.nodes["node-c"].state.add_user("alice", fleet.secrets["alice"])
    fleet.nodes["node-c"].state.set_active_ips("alice", ["203.0.113.7"])
    fleet.nodes["node-b"].failures.http_error(500)
    report = await fleet.fast().run_tick()
    assert set(report.ok) == {fleet.node_ids["node-a"], fleet.node_ids["node-c"]}
    (live,) = await fleet.rows("SELECT ip_count FROM user_live")
    assert live["ip_count"] == 2
    for name in ("node-a", "node-c"):
        row = await fleet.node_row(name)
        assert (row["fast_fail_streak"], row["last_poll_error"], row["last_fast_poll_ok_at"]) == (
            0,
            None,
            T0,
        )


async def test_a_full_poll_error_is_not_erased_by_a_fast_success(fleet: Fleet) -> None:
    await world(fleet)
    full = fleet.full()
    fleet.nodes["node-b"].failures.http_error(500, endpoint="GET /v1/users")
    await full.run_round()
    assert (await fleet.node_row("node-b"))["last_poll_error"] == "full:http_500"
    await fleet.fast().run_tick()  # the fast poll works: it must not clear the full poll's error
    assert (await fleet.node_row("node-b"))["last_poll_error"] == "full:http_500"
    fleet.nodes["node-b"].failures.down()
    await fleet.tick(fleet.fast())
    assert (await fleet.node_row("node-b"))["last_poll_error"] == "transport"  # the fast one wins


# ---------------------------------------------------------------------------
# scenario 7: 401 / 403 / read_only
# ---------------------------------------------------------------------------


async def test_a_node_that_rejects_the_credential_goes_to_error_with_an_auth_token(
    fleet: Fleet,
) -> None:
    await world(fleet)
    fleet.nodes["node-b"].state.set_auth_header("fake-auth-changed-0009")  # rotated behind our back
    poller = fleet.fast()
    for i in range(1, 4):
        report = await fleet.tick(poller, advance=60 if i > 1 else 0)
        row = await fleet.node_row("node-b")
        assert report.errors == {fleet.node_ids["node-b"]: "auth"}
        assert (row["fast_fail_streak"], row["last_poll_error"]) == (i, "auth")
    assert (await fleet.node_row("node-b"))["status"] == "error"


async def test_read_only_is_not_a_credential_problem(fleet: Fleet) -> None:
    await world(fleet)
    fleet.nodes["node-b"].failures.forbidden("read_only")
    report = await fleet.fast().run_tick()
    assert report.errors == {fleet.node_ids["node-b"]: "read_only"}
    assert (await fleet.node_row("node-b"))["last_poll_error"] == "read_only"


async def test_an_undecryptable_credential_is_a_credential_failure_without_leaks(
    fleet: Fleet,
) -> None:
    await world(fleet)
    async with write_tx(fleet.sm) as session:
        node = await session.get(Node, fleet.node_ids["node-b"])
        assert node is not None
        node.api_auth_enc = b"v1" + bytes(40)
    report = await fleet.fast().run_tick()
    assert report.errors == {fleet.node_ids["node-b"]: "credential"}
    assert (await fleet.node_row("node-b"))["last_poll_error"] == "credential"
    assert fleet.nodes["node-b"].requests == []


# ---------------------------------------------------------------------------
# scenario 8: a hung node is bounded by node_timeout_s
# ---------------------------------------------------------------------------


async def test_a_hung_node_is_cut_off_and_the_others_are_unaffected(fleet: Fleet) -> None:
    await world(fleet)
    fleet.nodes["node-b"].failures.hang()
    started = time.perf_counter()
    report = await fleet.fast(node_timeout_s=0.3).run_tick()
    elapsed = time.perf_counter() - started
    assert elapsed < 3.0
    b = fleet.node_ids["node-b"]
    assert report.failed == (b,)
    assert report.errors[b] == "timeout"
    assert (await fleet.node_row("node-b"))["last_poll_error"] == "timeout"
    assert fleet.ssh_calls == [(fleet.node_ips["node-b"], 22)]
    (live,) = await fleet.rows("SELECT ip_count FROM user_live")
    assert live["ip_count"] == 1
    assert (await fleet.node_row("node-a"))["last_fast_poll_ok_at"] == T0


async def test_one_hung_call_of_the_four_fails_the_node_within_the_timeout(fleet: Fleet) -> None:
    await world(fleet)
    fleet.nodes["node-b"].failures.hang(endpoint="GET /v1/health")
    started = time.perf_counter()
    report = await fleet.fast(node_timeout_s=0.3).run_tick()
    assert time.perf_counter() - started < 3.0
    assert report.errors == {fleet.node_ids["node-b"]: "timeout"}


async def test_all_nodes_hanging_still_finishes_within_one_timeout(fleet: Fleet) -> None:
    await world(fleet)
    await fleet.add_node("node-c")
    for node in fleet.nodes.values():
        node.failures.hang()
    started = time.perf_counter()
    report = await fleet.fast(node_timeout_s=0.4).run_tick()
    elapsed = time.perf_counter() - started
    assert len(report.failed) == 3
    assert report.ok == ()
    assert elapsed < 0.4 * 2  # concurrent: about one timeout, not three
    assert report.elapsed_ms < 800


async def test_a_slow_node_inside_the_timeout_is_fine(fleet: Fleet) -> None:
    await world(fleet)
    fleet.nodes["node-b"].failures.slow(0.05)
    report = await fleet.fast(node_timeout_s=2.0).run_tick()
    assert report.failed == ()


async def test_the_next_tick_after_a_hang_is_complete(fleet: Fleet) -> None:
    await world(fleet)
    fleet.nodes["node-b"].failures.hang()
    poller = fleet.fast(node_timeout_s=0.3)
    await poller.run_tick()
    fleet.nodes["node-b"].failures.clear()
    report = await fleet.tick(poller)  # the node is back: the next tick is complete
    assert report.failed == ()
    assert (await fleet.node_row("node-b"))["fast_fail_streak"] == 0


async def test_the_concurrency_limit_serialises_the_polls(fleet: Fleet) -> None:
    await world(fleet)
    await fleet.add_node("node-c")
    for node in fleet.nodes.values():
        node.failures.hang()
    started = time.perf_counter()
    report = await fleet.fast(node_timeout_s=0.25, concurrency=1).run_tick()
    assert len(report.failed) == 3
    assert time.perf_counter() - started >= 0.7  # one after another: 3 x 0.25


async def test_a_hung_injected_ssh_probe_cannot_hold_the_tick(
    fleet: Fleet, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(poller_module, "SSH_PROBE_TIMEOUT_S", 0.1)
    await world(fleet)
    fleet.nodes["node-b"].failures.down()

    async def hangs(_host: str, _port: int) -> bool:
        await asyncio.Event().wait()
        return True

    started = time.perf_counter()
    report = await fleet.fast(ssh_probe=hangs).run_tick()
    assert time.perf_counter() - started < 2.0
    assert report.failed == (fleet.node_ids["node-b"],)
    assert fleet.state.node(fleet.node_ids["node-b"]).ssh_reachable is None


# ---------------------------------------------------------------------------
# the real TCP probe
# ---------------------------------------------------------------------------


async def test_tcp_probe_against_a_listening_and_a_closed_port() -> None:
    server = await asyncio.start_server(lambda r, w: w.close(), "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    try:
        assert await tcp_probe("127.0.0.1", port, 1.0) is True
    finally:
        server.close()
        await server.wait_closed()
    assert await tcp_probe("127.0.0.1", port, 1.0) is False  # now closed: refused
    assert await tcp_probe("127.0.0.1", 0, 1.0) is False  # a port that cannot be connected


async def test_the_default_probe_is_the_tcp_probe(fleet: Fleet) -> None:
    await world(fleet)
    poller = FastPoller(fleet.sm, fleet.pool, fleet.state, fleet.clock)
    assert poller._ssh_probe is tcp_probe
