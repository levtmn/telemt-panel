"""Review: a node that answers slowly or hangs on the *optional* calls of the full poll.

``stats/summary``, the hourly ``config`` / ``posture`` and the second ``system/info`` only add to
a round (a traffic sample, in-memory facts); the observation of the users does not depend on them.
A node whose optional routes hang must not make the round lose the users it already delivered.
"""

from __future__ import annotations

import logging
import time

import pytest

from mtpanel.telemt.client import ClientTimeouts
from mtpanel.worker.clients import NodeClientPool
from tests.integration.worker_poller.support import Fleet


def short_client_timeouts(fleet: Fleet) -> None:
    """Client time limits far above the poller's (only the poller's deadlines decide)."""
    fleet.pool = NodeClientPool(
        fleet.box, transport_factory=fleet.transports.get, timeouts=ClientTimeouts(total=5.0)
    )


async def world(fleet: Fleet) -> None:
    short_client_timeouts(fleet)
    await fleet.add_node("node-a")
    await fleet.add_user("alice")
    fleet.nodes["node-a"].state.add_traffic("alice", 500)


async def test_hanging_optional_routes_do_not_cost_the_round_its_users(fleet: Fleet) -> None:
    await world(fleet)
    failures = fleet.nodes["node-a"].failures
    for endpoint in ("GET /v1/stats/summary", "GET /v1/config", "GET /v1/security/posture"):
        failures.hang(endpoint=endpoint)
    full = fleet.full(node_timeout_s=1.0, optional_timeout_s=0.2)
    started = time.perf_counter()
    report = await full.run_round()
    elapsed = time.perf_counter() - started
    assert report.nodes[0].ok, report.nodes[0].error
    assert elapsed < 1.5  # three hangs of 0.2 s, not one deadline of 1 s per call
    row = await fleet.node_row("node-a")
    assert row["last_full_poll_ok_at"] is not None
    assert row["last_poll_error"] is None
    assert fleet.state.node(fleet.node_ids["node-a"]).censorship_domains is None
    assert full.summary == {}
    assert full.posture == {}
    (obs,) = await fleet.rows("SELECT obs_present FROM node_user_state")
    assert obs["obs_present"] == 1


async def test_a_hanging_second_system_info_skips_only_the_traffic_sample(fleet: Fleet) -> None:
    await world(fleet)
    fleet.nodes["node-a"].failures.hang(endpoint="GET /v1/system/info", skip=1)
    full = fleet.full(node_timeout_s=1.0, optional_timeout_s=0.2)
    report = await full.run_round()
    assert report.nodes[0].ok, report.nodes[0].error
    assert report.nodes[0].traffic_discarded is True
    (obs,) = await fleet.rows("SELECT obs_present FROM node_user_state")
    assert obs["obs_present"] == 1


async def test_the_essential_calls_keep_the_node_deadline(fleet: Fleet) -> None:
    await world(fleet)
    fleet.nodes["node-a"].failures.hang(endpoint="GET /v1/users")
    report = await fleet.full(node_timeout_s=0.3, optional_timeout_s=5.0).run_round()
    assert report.nodes[0].error == "timeout"


def test_the_optional_timeout_is_validated(fleet: Fleet) -> None:
    for bad in (0, -1.0, float("nan")):
        with pytest.raises(ValueError, match="optional_timeout_s"):
            fleet.full(optional_timeout_s=bad)


async def test_each_failing_optional_call_is_named_in_the_log(
    fleet: Fleet, caplog: pytest.LogCaptureFixture
) -> None:
    await world(fleet)
    failures = fleet.nodes["node-a"].failures
    failures.hang(endpoint="GET /v1/system/info", skip=1)
    failures.hang(endpoint="GET /v1/stats/summary")
    failures.http_error(500, endpoint="GET /v1/config")
    failures.hang(endpoint="GET /v1/security/posture")
    with caplog.at_level(logging.INFO, logger="mtpanel.worker.poller"):
        report = await fleet.full(optional_timeout_s=0.1).run_round()
    assert report.nodes[0].ok
    lines = sorted(r.getMessage() for r in caplog.records)
    assert lines == [
        "node 1: stats/summary failed (timeout)",
        "node 1: the domains refresh failed (http_500)",
        "node 1: the posture refresh failed (timeout)",
        "node 1: the second system/info failed (timeout)",
    ]
