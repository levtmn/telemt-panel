"""Review round 1 of ``worker/alerting.py``: stale facts, garbage settings."""

from __future__ import annotations

import logging

import pytest
from sqlalchemy import update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from mtpanel.db.engine import write_tx
from mtpanel.db.models import Node
from mtpanel.domain.alerts_rules import DEFAULT_THRESHOLDS
from mtpanel.timeutil import FakeClock, tick_floor
from mtpanel.worker.alerting import (
    AlertingLoop,
    ThresholdsLoader,
    build_rule_input,
    parse_thresholds,
)
from mtpanel.worker.hostinfo import HostFactsStore, read_setting, write_setting
from mtpanel.worker.state import WorkerState
from tests.unit.test_worker_runtime_support import (
    T0,
    add_node,
    admin_recipients,
    alerts,
    make_clock,
)


@pytest.fixture
def clock() -> FakeClock:
    return make_clock()


@pytest.fixture
def state() -> WorkerState:
    return WorkerState()


@pytest.fixture
def loop(
    sessionmaker: async_sessionmaker[AsyncSession], state: WorkerState, clock: FakeClock
) -> AlertingLoop:
    return AlertingLoop(sessionmaker, state, clock, admin_recipients, host_store=HostFactsStore())


async def set_node(sm: async_sessionmaker[AsyncSession], node_id: int, **values: object) -> None:
    async with write_tx(sm) as session:
        await session.execute(update(Node).where(Node.id == node_id).values(**values))


# ---------------------------------------------------------------------------------------------
# A node whose last fast poll failed has no current skew and no current connection count
# ---------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("streak", "known"),
    [(0, True), (1, False), (2, False), (3, False), (50, False)],
)
async def test_skew_and_connections_are_unknown_after_a_failed_poll(
    sessionmaker: async_sessionmaker[AsyncSession], state: WorkerState, streak: int, known: bool
) -> None:
    node_id = await add_node(sessionmaker, fast_fail_streak=streak, clock_skew_s=-4.5)
    state.node(node_id).connections = 77
    async with sessionmaker() as session:
        rule_input = await build_rule_input(session, state, T0, None)
    (facts,) = rule_input.nodes
    assert facts.clock_skew_s == (-4.5 if known else None)
    assert facts.connections == (77 if known else None)
    assert facts.fast_fail_streak == streak


async def test_a_stale_all_clear_does_not_resolve_a_skew_alert_of_a_node_that_is_down(
    sessionmaker: async_sessionmaker[AsyncSession],
    loop: AlertingLoop,
    clock: FakeClock,
) -> None:
    node_id = await add_node(sessionmaker, name="alpha", clock_skew_s=75.0)
    await loop.evaluate(tick_floor(clock.now()))
    (alert,) = [a for a in await alerts(sessionmaker) if a.rule == "node_clock_skew"]
    assert (alert.state, alert.severity) == ("firing", "critical")

    # the node stops answering; the database still holds the last skew, which is now "fine"
    await set_node(sessionmaker, node_id, fast_fail_streak=1, clock_skew_s=0.5)
    for _ in range(5):
        clock.advance(60)
        await loop.evaluate(tick_floor(clock.now()))
    (alert,) = [a for a in await alerts(sessionmaker) if a.rule == "node_clock_skew"]
    assert (alert.state, alert.ok_streak) == ("firing", 0)

    # a successful poll with a good skew counts again
    await set_node(sessionmaker, node_id, fast_fail_streak=0)
    for _ in range(2):
        clock.advance(60)
        await loop.evaluate(tick_floor(clock.now()))
    (alert,) = [a for a in await alerts(sessionmaker) if a.rule == "node_clock_skew"]
    assert alert.state == "resolved"


async def test_a_stale_connection_count_does_not_resolve_a_capacity_alert(
    sessionmaker: async_sessionmaker[AsyncSession],
    state: WorkerState,
    loop: AlertingLoop,
    clock: FakeClock,
) -> None:
    node_id = await add_node(sessionmaker, name="alpha", max_connections=100)
    state.node(node_id).connections = 90
    await loop.evaluate(tick_floor(clock.now()))
    (alert,) = [a for a in await alerts(sessionmaker) if a.rule == "node_conn_capacity"]
    assert alert.state == "firing"

    state.node(node_id).connections = 10  # the old number: the node is gone now
    await set_node(sessionmaker, node_id, fast_fail_streak=2)
    for _ in range(4):
        clock.advance(60)
        await loop.evaluate(tick_floor(clock.now()))
    (alert,) = [a for a in await alerts(sessionmaker) if a.rule == "node_conn_capacity"]
    assert (alert.state, alert.ok_streak) == ("firing", 0)


# ---------------------------------------------------------------------------------------------
# Garbage in the settings table never stops alerting
# ---------------------------------------------------------------------------------------------


def test_a_setting_nested_deeper_than_the_json_parser_allows_is_dropped() -> None:
    nested = "[" * 100_000
    thresholds, problems = parse_thresholds(
        {"alerts.api_down_polls": nested, "alerts.disk_low_pct": "20"}
    )
    assert thresholds.api_down_polls == DEFAULT_THRESHOLDS.api_down_polls
    assert thresholds.disk_low_pct == 20
    assert any("api_down_polls" in problem for problem in problems)


async def test_the_loader_survives_a_hostile_settings_row(
    sessionmaker: async_sessionmaker[AsyncSession], caplog: pytest.LogCaptureFixture
) -> None:
    async with write_tx(sessionmaker) as session:
        await write_setting(session, "alerts.disk_low_pct", 25, now=T0)
    async with write_tx(sessionmaker) as session:
        from mtpanel.db.models import Setting

        session.add(
            Setting(
                key="alerts.api_down_polls",
                value_json="[" * 100_000,
                updated_at=T0,
                updated_by="test",
            )
        )
    caplog.set_level(logging.WARNING)
    async with sessionmaker() as session:
        thresholds = await ThresholdsLoader()(session)
    assert thresholds.disk_low_pct == 25
    assert thresholds.api_down_polls == DEFAULT_THRESHOLDS.api_down_polls


@pytest.mark.parametrize(
    "garbage",
    ["1e999", "NaN", "Infinity", "-Infinity", "[]", "{}", '"3"', "null", "true", "9" * 5000],
)
def test_garbage_threshold_values_fall_back_to_the_default(garbage: str) -> None:
    thresholds, _problems = parse_thresholds({"alerts.api_down_polls": garbage})
    assert thresholds == DEFAULT_THRESHOLDS


async def test_read_setting_survives_a_value_nested_too_deeply(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    from mtpanel.db.models import Setting

    async with write_tx(sessionmaker) as session:
        session.add(
            Setting(
                key="worker.restart_seen", value_json="[" * 100_000, updated_at=T0, updated_by="t"
            )
        )
    async with sessionmaker() as session:
        assert await read_setting(session, "worker.restart_seen") is None


async def test_alerting_goes_on_with_a_hostile_pinned_version_and_baseline(
    sessionmaker: async_sessionmaker[AsyncSession], loop: AlertingLoop, clock: FakeClock
) -> None:
    from mtpanel.db.models import Setting

    await add_node(sessionmaker, fast_fail_streak=3)
    async with write_tx(sessionmaker) as session:
        for key in ("telemt.pinned_version", "worker.restart_seen"):
            session.add(Setting(key=key, value_json="[" * 100_000, updated_at=T0, updated_by="t"))
    await loop.evaluate(tick_floor(clock.now()))
    assert [a.rule for a in await alerts(sessionmaker)] == ["node_api_down"]


# ---------------------------------------------------------------------------------------------
# Survivors of the first mutation round
# ---------------------------------------------------------------------------------------------


async def test_the_restart_event_row_counts_its_one_message(
    sessionmaker: async_sessionmaker[AsyncSession], loop: AlertingLoop, clock: FakeClock
) -> None:
    node_id = await add_node(sessionmaker, name="alpha", process_started_at=1000)
    await loop.evaluate(tick_floor(clock.now()))
    await set_node(sessionmaker, node_id, process_started_at=2000)
    clock.advance(60)
    await loop.evaluate(tick_floor(clock.now()))
    (event,) = [a for a in await alerts(sessionmaker) if a.rule == "node_restarted"]
    assert (event.notify_count, event.transitions, event.ok_streak) == (1, 2, 0)
    assert event.last_notified_at == event.fired_at == event.resolved_at == clock.now()


async def test_closed_episodes_are_ordered_by_when_they_ended(
    sessionmaker: async_sessionmaker[AsyncSession], state: WorkerState
) -> None:
    from mtpanel.db.models import DeviceOverage

    user_id = await add_user_row(sessionmaker)
    async with write_tx(sessionmaker) as session:
        # id 1 ended later than id 2: ordering by id alone would put id 2 first
        session.add_all(
            [
                DeviceOverage(
                    user_id=user_id,
                    started_at=T0 - 5000,
                    ended_at=T0 - 100,
                    allowed=2,
                    max_sustained=3,
                ),
                DeviceOverage(
                    user_id=user_id,
                    started_at=T0 - 9000,
                    ended_at=T0 - 8000,
                    allowed=2,
                    max_sustained=4,
                ),
            ]
        )
    async with sessionmaker() as session:
        rule_input = await build_rule_input(session, state, T0, None)
    assert [e.ended_at for e in rule_input.device_episodes] == [T0 - 100, T0 - 8000]


async def add_user_row(sm: async_sessionmaker[AsyncSession]) -> int:
    from tests.unit.test_worker_runtime_support import add_user

    return await add_user(sm)
