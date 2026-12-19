"""Small contracts of the pollers: defaults, constants, immutable reports, report defaults."""

from __future__ import annotations

import asyncio
import dataclasses
import time

import pytest

from mtpanel.worker import observe as observe_module
from mtpanel.worker import poller as poller_module
from mtpanel.worker.poller import (
    FAST_LOOP,
    FAST_PERIOD_S,
    FULL_LOOP,
    FULL_PERIOD_S,
    SSH_PROBE_TIMEOUT_S,
    FastNodeResult,
    FastTickReport,
    FullNodeReport,
    FullRoundReport,
    wait_for_stop,
)
from tests.integration.worker_poller.support import T0, Fleet


def test_the_documented_constants() -> None:
    assert (FAST_LOOP, FULL_LOOP) == ("poller.fast", "poller.full")
    assert (FAST_PERIOD_S, FULL_PERIOD_S) == (60, 300)
    assert SSH_PROBE_TIMEOUT_S == 3.0
    assert poller_module.REQUEST_MIN_GAP_S == 30
    assert poller_module.REQUEST_POLL_S == 2.0
    assert poller_module.MIN_SLEEP_S == 0.05


def test_the_documented_defaults(fleet: Fleet) -> None:
    fast = fleet.fast()
    assert fast._sem._value == 8
    assert fast._node_timeout_s == 20.0
    full = fleet.full()
    assert full._sem._value == 4
    assert full._node_timeout_s == 60.0
    assert full._hourly_every_s == 3600
    assert full._period_s == 300


def test_the_constructor_messages_name_the_argument(fleet: Fleet) -> None:
    with pytest.raises(ValueError, match=r"^concurrency must be at least 1$"):
        fleet.fast(concurrency=0)
    with pytest.raises(ValueError, match=r"^node_timeout_s must be positive$"):
        fleet.fast(node_timeout_s=0)
    with pytest.raises(ValueError, match=r"^concurrency must be at least 1$"):
        fleet.full(concurrency=0)
    with pytest.raises(ValueError, match=r"^node_timeout_s must be positive$"):
        fleet.full(node_timeout_s=0)
    with pytest.raises(ValueError, match=r"^hourly_every_s and period_s must be positive$"):
        fleet.full(period_s=0)


@pytest.mark.parametrize("module", [poller_module, observe_module])
def test_every_dataclass_is_frozen_and_slotted(module: object) -> None:
    found = [
        obj
        for obj in vars(module).values()
        if isinstance(obj, type)
        and dataclasses.is_dataclass(obj)
        and obj.__module__ == module.__name__  # type: ignore[attr-defined]
    ]
    assert found
    for cls in found:
        params = cls.__dataclass_params__  # type: ignore[attr-defined]
        assert params.frozen, cls.__name__
        assert params.slots, cls.__name__


def test_the_reports_are_immutable_and_hashable() -> None:
    tick = FastTickReport(
        t=1, polled=(1,), ok=(1,), failed=(), partial=False, restarted=(), overages=(), elapsed_ms=0
    )
    node = FullNodeReport(node_id=1, ok=True)
    rnd = FullRoundReport(now=1, polled=(1,), ok=(1,), failed=(), elapsed_ms=0.0, nodes=(node,))
    for report in (tick, node, rnd, FastNodeResult(node_id=1, ok=False)):
        assert isinstance(hash(report), int)
        field = dataclasses.fields(report)[0].name
        with pytest.raises(dataclasses.FrozenInstanceError):
            setattr(report, field, 99)


def test_report_defaults() -> None:
    tick = FastTickReport(
        t=1, polled=(), ok=(), failed=(), partial=False, restarted=(), overages=(), elapsed_ms=0
    )
    assert (tick.skipped, tick.revision_changed, dict(tick.errors)) == (None, (), {})
    node = FullNodeReport(node_id=1, ok=False, error="timeout")
    assert (node.users, node.unknown_users, node.traffic_discarded) == (0, 0, False)
    assert (dict(node.counts), node.connections) == ({}, None)
    result = FastNodeResult(node_id=1, ok=False)
    assert (result.error, result.presence, result.ready, result.ssh_reachable) == (
        None,
        None,
        None,
        None,
    )


async def test_a_failed_full_node_reports_nothing_it_did_not_see(fleet: Fleet) -> None:
    await fleet.add_node("node-a")
    fleet.nodes["node-a"].failures.down()
    report = await fleet.full().run_round()
    (node,) = report.nodes
    assert (node.ok, node.error) == (False, "transport")
    assert (node.users, node.unknown_users, node.traffic_discarded) == (0, 0, False)
    assert (dict(node.counts), node.connections) == ({}, None)


async def test_the_default_wait_for_a_negative_timeout_does_not_sleep() -> None:
    started = time.perf_counter()
    assert await wait_for_stop(asyncio.Event(), -5.0) is False
    assert time.perf_counter() - started < 0.5


async def test_the_default_ssh_timeout_is_three_seconds() -> None:
    import inspect

    assert inspect.signature(poller_module.tcp_probe).parameters["timeout_s"].default == 3.0


async def test_the_loop_never_sleeps_less_than_the_minimum(fleet: Fleet) -> None:
    await fleet.add_node("node-a")
    requested: list[float] = []

    async def slow_tick_wait(stop: asyncio.Event, timeout_s: float) -> bool:
        requested.append(timeout_s)
        stop.set()
        return True

    async def late(_request: object) -> None:
        fleet.clock.advance(70)  # the tick takes longer than its own minute

    fleet.hook("node-a", late)
    poller = fleet.fast(wait=slow_tick_wait)
    await poller.run_forever(asyncio.Event())
    assert requested == [poller_module.MIN_SLEEP_S]


async def test_the_observation_settings_row_is_written_by_the_worker(fleet: Fleet) -> None:
    await fleet.add_node("node-a")
    await fleet.full().run_round()
    rows = await fleet.rows(
        "SELECT updated_by, updated_at, value_enc FROM settings WHERE key LIKE 'observe.node.%'"
    )
    assert rows == [{"updated_by": "worker", "updated_at": T0, "value_enc": None}]


async def test_a_restart_on_a_day_without_stats_inserts_the_day_row(fleet: Fleet) -> None:
    await fleet.add_node("node-a")
    poller = fleet.fast()
    fleet.clock.advance(2 * 86400)
    await poller.run_tick()  # the stats of day D+2 are written
    fleet.clock.set(T0)  # the wall clock jumped two days back
    fleet.nodes["node-a"].state.restart_process()
    report = await poller.run_tick()
    assert report.skipped == "stale"
    assert report.restarted == (fleet.node_ids["node-a"],)
    days = {
        r["day"]: (r["restarts"], r["polls_ok"])
        for r in await fleet.rows("SELECT day, restarts, polls_ok FROM node_daily")
    }
    assert days == {"2026-01-01": (1, 0), "2026-01-03": (0, 1)}


async def test_the_first_failing_call_in_the_documented_order_names_the_error(
    fleet: Fleet,
) -> None:
    # active-ips fails late with a 500, system/info fails at once with a 403: the documented
    # precedence (active-ips first) decides, not whichever failure arrives first.
    await fleet.add_node("node-a")

    async def delay_active_ips(request: object) -> None:
        if str(request.url).endswith("/active-ips"):  # type: ignore[attr-defined]
            await asyncio.sleep(0.05)

    fleet.hook("node-a", delay_active_ips, when="before")
    plan = fleet.nodes["node-a"].failures
    plan.http_error(500, endpoint="GET /v1/stats/users/active-ips")
    plan.http_error(403, "forbidden", endpoint="GET /v1/system/info")
    report = await fleet.fast().run_tick()
    assert report.errors == {fleet.node_ids["node-a"]: "http_500"}


async def test_all_calls_are_finished_before_the_error_is_raised(fleet: Fleet) -> None:
    await fleet.add_node("node-a")
    fleet.nodes["node-a"].failures.http_error(500, endpoint="GET /v1/system/info")
    finished: list[str] = []

    async def slow_ready(request: object) -> None:
        if str(request.url).endswith("/health/ready"):  # type: ignore[attr-defined]
            await asyncio.sleep(0.2)

    async def note_ready(request: object) -> None:
        if str(request.url).endswith("/health/ready"):  # type: ignore[attr-defined]
            finished.append("ready")

    fleet.hook("node-a", slow_ready, when="before")
    fleet.hook("node-a", note_ready, when="after")
    report = await fleet.fast().run_tick()
    assert report.errors == {fleet.node_ids["node-a"]: "http_500"}
    assert finished == ["ready"]  # the slow call was awaited, not abandoned


async def test_an_invalid_devices_setting_at_the_very_first_tick_falls_back_to_the_defaults(
    fleet: Fleet,
) -> None:
    await fleet.add_node("node-a")
    await fleet.put_setting("devices.sustain_minutes", '"ten"')
    poller = fleet.fast()
    report = await poller.run_tick()
    assert report.ok == (fleet.node_ids["node-a"],)
    assert poller.tracker is not None
    assert poller.tracker.window_ticks == 11  # the built-in default of 10 minutes


async def test_consecutive_ticks_log_no_warning(
    fleet: Fleet, caplog: pytest.LogCaptureFixture
) -> None:
    import logging

    await fleet.add_node("node-a")
    poller = fleet.fast()
    with caplog.at_level(logging.WARNING, logger="mtpanel.worker.poller"):
        for i in range(3):
            await fleet.tick(poller, advance=60 if i else 0)
        assert caplog.records == []
        await fleet.tick(poller, advance=120)  # one minute missing
    assert [r.getMessage() for r in caplog.records] == [
        f"1 tick(s) were skipped between {T0 + 120} and {T0 + 240}"
    ]


# ---------------------------------------------------------------------------
# heartbeats of ticks that poll nothing
# ---------------------------------------------------------------------------


async def test_a_tick_without_pollable_nodes_still_beats(fleet: Fleet) -> None:
    await fleet.add_node("node-a", status="paused")
    await fleet.fast().run_tick()
    assert fleet.state.heartbeats["poller.fast"] == T0  # a worker with no active node is alive


async def test_a_replayed_tick_still_beats(fleet: Fleet) -> None:
    await fleet.add_node("node-a")
    poller = fleet.fast()
    await poller.run_tick()
    fleet.state.heartbeats.clear()
    await poller.run_tick()
    assert fleet.state.heartbeats["poller.fast"] == T0


# ---------------------------------------------------------------------------
# the elapsed time of a report
# ---------------------------------------------------------------------------


class Stopwatch:
    """A ``monotonic`` that only moves when a node request is made: 0.5 s per request."""

    def __init__(self) -> None:
        self.value = 100.0

    def __call__(self) -> float:
        return self.value

    async def on_request(self, _request: object) -> None:
        self.value += 0.5


async def test_the_fast_tick_reports_its_elapsed_milliseconds(fleet: Fleet) -> None:
    await fleet.add_node("node-a")
    watch = Stopwatch()
    fleet.hook("node-a", watch.on_request, when="before")
    report = await fleet.fast(monotonic=watch).run_tick()
    assert report.elapsed_ms == 2000.0  # four requests, half a second each


async def test_the_full_round_reports_its_elapsed_milliseconds(fleet: Fleet) -> None:
    await fleet.add_node("node-a")
    watch = Stopwatch()
    fleet.hook("node-a", watch.on_request, when="before")
    report = await fleet.full(monotonic=watch).run_round()
    assert report.elapsed_ms == 3000.0  # four calls and the two hourly ones


async def test_the_report_of_a_tick_that_polled_nothing_has_an_elapsed_time(fleet: Fleet) -> None:
    await fleet.add_node("node-a", status="paused")
    readings = iter([5.0, 5.25])
    report = await fleet.fast(monotonic=lambda: next(readings)).run_tick()
    assert report.elapsed_ms == 250.0


# ---------------------------------------------------------------------------
# bounds and boundaries
# ---------------------------------------------------------------------------


def test_the_smallest_legal_arguments_are_accepted(fleet: Fleet) -> None:
    fleet.fast(concurrency=1, node_timeout_s=0.001)
    fleet.full(concurrency=1, node_timeout_s=0.001, hourly_every_s=1, period_s=1)
    with pytest.raises(ValueError, match="positive"):
        fleet.full(hourly_every_s=0)
    with pytest.raises(ValueError, match="positive"):
        fleet.full(period_s=0)
    with pytest.raises(ValueError, match="positive"):
        fleet.full(hourly_every_s=-1, period_s=1)
    with pytest.raises(ValueError, match="positive"):
        fleet.full(hourly_every_s=1, period_s=-1)


async def test_a_probe_slower_than_its_own_timeout_but_within_the_slack_is_still_heard(
    fleet: Fleet, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(poller_module, "SSH_PROBE_TIMEOUT_S", 0.3)
    await fleet.add_node("node-a")
    fleet.nodes["node-a"].failures.down()

    async def slowish(_host: str, _port: int) -> bool:
        await asyncio.sleep(0.6)  # past 0.3 s, inside the 1 s slack
        return False

    await fleet.fast(ssh_probe=slowish).run_tick()
    assert fleet.state.node(fleet.node_ids["node-a"]).ssh_reachable is False


# ---------------------------------------------------------------------------
# what is logged about a node
# ---------------------------------------------------------------------------


async def test_status_changes_are_logged_once_each(
    fleet: Fleet, caplog: pytest.LogCaptureFixture
) -> None:
    import logging

    await fleet.add_node("node-a")
    poller = fleet.fast()
    await poller.run_tick()
    fleet.nodes["node-a"].failures.down()
    with caplog.at_level(logging.INFO, logger="mtpanel.worker.poller"):
        for _ in range(4):
            await fleet.tick(poller)
        fleet.nodes["node-a"].failures.clear()
        await fleet.tick(poller)
    lines = [(r.levelno, r.getMessage()) for r in caplog.records if "node-a" in r.getMessage()]
    assert lines == [
        (logging.INFO, "node node-a (id 1): the fast poll failed (transport)"),
        (
            logging.WARNING,
            "node node-a (id 1): status active -> error "
            "(failed polls in a row: 3, last error: transport)",
        ),
        (
            logging.INFO,
            "node node-a (id 1): status error -> active "
            "(failed polls in a row: 0, last error: None)",
        ),
    ]


# ---------------------------------------------------------------------------
# connection numbers
# ---------------------------------------------------------------------------


async def test_a_single_connection_is_a_maximum_too(fleet: Fleet) -> None:
    await fleet.add_node("node-a")
    await fleet.add_user("alice")
    fleet.nodes["node-a"].state.set_connections("alice", 1)
    await fleet.full().run_round()
    rows = await fleet.rows("SELECT user_id, max_connections FROM user_node_daily")
    assert rows == [{"user_id": fleet.user_ids["alice"], "max_connections": 1}]


async def test_the_live_connections_count_only_the_nodes_that_know_the_user(fleet: Fleet) -> None:
    await fleet.add_node("node-a")
    await fleet.add_node("node-b")
    await fleet.add_user("alice", on_nodes=["node-b"])  # node-a has never heard of alice
    fleet.nodes["node-b"].state.set_active_ips("alice", ["203.0.113.5"], connections=3)
    await fleet.fast().run_tick()
    full = fleet.full()
    await full.run_round(node_ids=[fleet.node_ids["node-a"]])  # node-a is stored first
    await full.run_round(node_ids=[fleet.node_ids["node-b"]])
    (live,) = await fleet.rows("SELECT connections FROM user_live")
    assert live["connections"] == 3


# ---------------------------------------------------------------------------
# the full loop's clock handling
# ---------------------------------------------------------------------------


async def test_the_full_loop_does_not_repeat_a_round_while_the_clock_stands_still(
    fleet: Fleet, caplog: pytest.LogCaptureFixture
) -> None:
    import logging

    await fleet.add_node("node-a")
    rounds = 0
    requested: list[float] = []

    async def stuck(stop: asyncio.Event, timeout_s: float) -> bool:
        requested.append(timeout_s)
        if len(requested) == 2:
            fleet.clock.advance(299)  # one second before the next round is due
        if len(requested) >= 4:
            stop.set()
        return stop.is_set()

    poller = fleet.full(wait=stuck)
    original = poller.run_round

    async def counting(now: int | None = None, *, node_ids=None):  # type: ignore[no-untyped-def]
        nonlocal rounds
        rounds += 1
        return await original(now, node_ids=node_ids)

    poller.run_round = counting  # type: ignore[method-assign]
    with caplog.at_level(logging.WARNING, logger="mtpanel.worker.poller"):
        await poller.run_forever(asyncio.Event())
    assert rounds == 1  # (exactly one period ahead is not a clock that stepped back)
    assert caplog.records == []
    # at first a whole period is ahead (exactly 300 s: not a clock that stepped back), then 1 s
    assert requested == [2.0, 2.0, 1.0, 1.0]
