"""The alerting loop: rule input, once-per-observation runs, host rules and the safety net."""

from __future__ import annotations

import asyncio
import logging
from typing import Any

import pytest
from sqlalchemy import event, update
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from mtpanel.db.engine import write_tx
from mtpanel.db.models import Alert, DeviceOverage, Node, Rollout
from mtpanel.domain.alerts_rules import (
    DEFAULT_THRESHOLDS,
    HOST_RULES,
    HostFacts,
    Thresholds,
)
from mtpanel.domain.outbox import AdminRecipients
from mtpanel.timeutil import FakeClock, tick_floor
from mtpanel.worker import alerting
from mtpanel.worker.alerting import (
    NODE_RULES,
    AlertingLoop,
    ThresholdsLoader,
    build_rule_input,
    parse_thresholds,
)
from mtpanel.worker.hostinfo import HostFactsStore, write_setting
from mtpanel.worker.state import WorkerState
from tests.unit.test_worker_runtime_support import (
    FAKE_API_AUTH,
    T0,
    add_entry,
    add_node,
    add_user,
    admin_recipients,
    alerts,
    make_clock,
    notifications,
)

TICK = 60

# ---------------------------------------------------------------------------------------------
# Thresholds
# ---------------------------------------------------------------------------------------------


def test_parse_thresholds_without_settings_gives_the_defaults() -> None:
    assert parse_thresholds({}) == (DEFAULT_THRESHOLDS, ())


def test_parse_thresholds_applies_valid_overrides() -> None:
    thresholds, problems = parse_thresholds(
        {
            "alerts.api_down_polls": "5",
            "alerts.disk_low_pct": "20",
            "alerts.clock_skew_warn_s": "12.5",
        }
    )
    assert problems == ()
    assert thresholds.api_down_polls == 5
    assert thresholds.disk_low_pct == 20
    assert thresholds.clock_skew_warn_s == 12.5
    assert thresholds.unreachable_polls == DEFAULT_THRESHOLDS.unreachable_polls


@pytest.mark.parametrize(
    ("raw", "expected_problem"),
    [
        ({"alerts.api_down_polls": "{oops"}, "alerts.api_down_polls: not valid JSON"),
        ({"alerts.api_down_polls": '"three"'}, "api_down_polls"),
        ({"alerts.api_down_polls": "0"}, "api_down_polls"),
        ({"alerts.api_down_polls": "true"}, "api_down_polls"),
        ({"alerts.api_down_polls": "2.5"}, "api_down_polls"),
        ({"alerts.api_down_polls": "-3"}, "api_down_polls"),
        ({"alerts.nonsense": "1"}, "unknown setting alerts.nonsense"),
    ],
)
def test_a_bad_value_is_dropped_alone_and_reported(
    raw: dict[str, str | None], expected_problem: str
) -> None:
    thresholds, problems = parse_thresholds({**raw, "alerts.disk_low_pct": "25"})
    assert any(expected_problem in problem for problem in problems)
    assert thresholds.api_down_polls == DEFAULT_THRESHOLDS.api_down_polls
    assert thresholds.disk_low_pct == 25  # the good neighbour survives


def test_an_inconsistent_set_falls_back_to_the_defaults() -> None:
    # warn (3) below the default clear threshold (5): invalid on its own, and the set stays invalid.
    thresholds, problems = parse_thresholds({"alerts.clock_skew_warn_s": "3"})
    assert thresholds == DEFAULT_THRESHOLDS
    assert problems


def test_a_consistent_pair_is_accepted_together() -> None:
    thresholds, problems = parse_thresholds(
        {"alerts.clock_skew_warn_s": "3", "alerts.clock_skew_clear_s": "1"}
    )
    assert problems == ()
    assert (thresholds.clock_skew_clear_s, thresholds.clock_skew_warn_s) == (1, 3)


def test_null_value_means_default() -> None:
    assert parse_thresholds({"alerts.api_down_polls": None}) == (DEFAULT_THRESHOLDS, ())


async def test_loader_reads_the_settings_table_and_warns_once(
    sessionmaker: async_sessionmaker[AsyncSession], caplog: pytest.LogCaptureFixture
) -> None:
    async with write_tx(sessionmaker) as session:
        await write_setting(session, "alerts.api_down_polls", 4, now=T0)
        await write_setting(session, "alerts.disk_low_pct", "abc", now=T0)
        await write_setting(session, "alerts.mystery", 1, now=T0)
        await write_setting(session, "other.key", 1, now=T0)
    loader = ThresholdsLoader()
    caplog.set_level(logging.WARNING)
    for _ in range(3):
        async with sessionmaker() as session:
            thresholds = await loader(session)
    assert thresholds.api_down_polls == 4
    assert thresholds.disk_low_pct == DEFAULT_THRESHOLDS.disk_low_pct
    warnings = [r.getMessage() for r in caplog.records]
    assert len(warnings) == 2  # one per problem, logged on the first load only
    assert any("alerts.mystery" in w for w in warnings)
    # a changed problem set is reported again
    async with write_tx(sessionmaker) as session:
        await write_setting(session, "alerts.disk_low_pct", 30, now=T0)
    async with sessionmaker() as session:
        await loader(session)
    assert len(caplog.records) == 3


# ---------------------------------------------------------------------------------------------
# Fixtures and helpers (re-used by test_worker_alerting_events.py)
# ---------------------------------------------------------------------------------------------


@pytest.fixture
def clock() -> FakeClock:
    return make_clock()


@pytest.fixture
def state() -> WorkerState:
    return WorkerState()


@pytest.fixture
def store() -> HostFactsStore:
    return HostFactsStore()


@pytest.fixture
def loop(
    sessionmaker: async_sessionmaker[AsyncSession],
    state: WorkerState,
    clock: FakeClock,
    store: HostFactsStore,
) -> AlertingLoop:
    return AlertingLoop(sessionmaker, state, clock, admin_recipients, host_store=store)


def tick(clock: FakeClock) -> int:
    return tick_floor(clock.now())


async def set_node(sm: async_sessionmaker[AsyncSession], node_id: int, **values: Any) -> None:
    async with write_tx(sm) as session:
        await session.execute(update(Node).where(Node.id == node_id).values(**values))


def host_facts(*, free: int = 900, total: int = 1000) -> HostFacts:
    return HostFacts(disk_total_bytes=total, disk_free_bytes=free)


async def advance_and_evaluate(loop: AlertingLoop, clock: FakeClock, seconds: int = TICK) -> int:
    clock.advance(seconds)
    t = tick(clock)
    await loop.evaluate(t)
    return t


async def rule_alerts(sm: async_sessionmaker[AsyncSession], rule: str) -> list[Alert]:
    return [a for a in await alerts(sm) if a.rule == rule]


# ---------------------------------------------------------------------------------------------
# Once per observation
# ---------------------------------------------------------------------------------------------


async def test_a_down_node_fires_one_message_and_resolves_after_two_clear_ticks(
    sessionmaker: async_sessionmaker[AsyncSession], loop: AlertingLoop, clock: FakeClock
) -> None:
    node_id = await add_node(sessionmaker, name="alpha", fast_fail_streak=3)
    await loop.evaluate(tick(clock))
    (alert,) = await rule_alerts(sessionmaker, "node_api_down")
    assert (alert.state, alert.severity, alert.subject_key) == (
        "firing",
        "critical",
        f"node:{node_id}",
    )
    keys = [n.dedup_key for n in await notifications(sessionmaker)]
    assert keys == [f"alert:{alert.id}:fire"]

    await set_node(sessionmaker, node_id, fast_fail_streak=0)
    await advance_and_evaluate(loop, clock)
    (alert,) = await rule_alerts(sessionmaker, "node_api_down")
    assert (alert.state, alert.ok_streak) == ("firing", 1)
    await advance_and_evaluate(loop, clock)
    (alert,) = await rule_alerts(sessionmaker, "node_api_down")
    assert alert.state == "resolved"
    keys = [n.dedup_key for n in await notifications(sessionmaker)]
    assert keys == [f"alert:{alert.id}:fire", f"alert:{alert.id}:resolve"]


async def test_evaluating_the_same_tick_twice_does_not_advance_ok_streak_twice(
    sessionmaker: async_sessionmaker[AsyncSession], loop: AlertingLoop, clock: FakeClock
) -> None:
    node_id = await add_node(sessionmaker, fast_fail_streak=3)
    await loop.evaluate(tick(clock))
    await set_node(sessionmaker, node_id, fast_fail_streak=0)
    clock.advance(TICK)
    t = tick(clock)
    await loop.evaluate(t)
    await loop.evaluate(t)  # a replayed callback
    await loop.evaluate(t)
    (alert,) = await rule_alerts(sessionmaker, "node_api_down")
    assert (alert.state, alert.ok_streak) == ("firing", 1)


async def test_concurrent_evaluations_of_one_tick_run_once(
    sessionmaker: async_sessionmaker[AsyncSession], loop: AlertingLoop, clock: FakeClock
) -> None:
    node_id = await add_node(sessionmaker, fast_fail_streak=3)
    await loop.evaluate(tick(clock))
    await set_node(sessionmaker, node_id, fast_fail_streak=0)
    clock.advance(TICK)
    t = tick(clock)
    await asyncio.gather(loop.evaluate(t), loop.evaluate(t), loop.evaluate(t))
    (alert,) = await rule_alerts(sessionmaker, "node_api_down")
    assert alert.ok_streak == 1


async def test_an_older_tick_is_ignored(
    sessionmaker: async_sessionmaker[AsyncSession], loop: AlertingLoop, clock: FakeClock
) -> None:
    node_id = await add_node(sessionmaker, fast_fail_streak=3)
    t = tick(clock)
    await loop.evaluate(t)
    await set_node(sessionmaker, node_id, fast_fail_streak=0)
    clock.advance(TICK)
    await loop.evaluate(t - 60)  # the wall clock stepped back: not newer than the last tick
    (alert,) = await rule_alerts(sessionmaker, "node_api_down")
    assert alert.ok_streak == 0
    assert loop.last_tick == t


async def test_a_failed_evaluation_does_not_mark_the_tick_done(
    sessionmaker: async_sessionmaker[AsyncSession], state: WorkerState, clock: FakeClock
) -> None:
    await add_node(sessionmaker, fast_fail_streak=3)
    calls = 0

    async def flaky(_session: AsyncSession) -> Thresholds:
        nonlocal calls
        calls += 1
        if calls == 1:
            raise RuntimeError("boom")
        return DEFAULT_THRESHOLDS

    loop = AlertingLoop(sessionmaker, state, clock, admin_recipients, thresholds_loader=flaky)
    t = tick(clock)
    with pytest.raises(RuntimeError):
        await loop.evaluate(t)
    assert loop.last_tick is None
    assert await alerts(sessionmaker) == []  # rolled back
    await loop.evaluate(t)  # the same tick is retried and succeeds
    assert loop.last_tick == t
    assert len(await rule_alerts(sessionmaker, "node_api_down")) == 1


async def test_a_restarted_worker_does_not_announce_an_open_alert_again(
    sessionmaker: async_sessionmaker[AsyncSession], clock: FakeClock
) -> None:
    await add_node(sessionmaker, fast_fail_streak=5)
    first = AlertingLoop(sessionmaker, WorkerState(), clock, admin_recipients)
    await first.evaluate(tick(clock))
    for _ in range(2):  # two restarts during the outage: fresh objects, empty memory
        clock.advance(TICK)
        restarted = AlertingLoop(sessionmaker, WorkerState(), clock, admin_recipients)
        await restarted.evaluate(tick(clock))
    firing = [n for n in await notifications(sessionmaker) if n.dedup_key.endswith(":fire")]
    assert len(firing) == 1
    (alert,) = await rule_alerts(sessionmaker, "node_api_down")
    assert alert.notify_count == 1


async def test_evaluation_beats_the_alerting_heartbeat(
    loop: AlertingLoop, state: WorkerState, clock: FakeClock
) -> None:
    assert "alerting" not in state.heartbeats
    await loop.evaluate(tick(clock))
    assert state.heartbeats["alerting"] == clock.now()


async def test_custom_thresholds_loader_is_used(
    sessionmaker: async_sessionmaker[AsyncSession], state: WorkerState, clock: FakeClock
) -> None:
    await add_node(sessionmaker, fast_fail_streak=1)

    async def eager(_session: AsyncSession) -> Thresholds:
        return Thresholds(api_down_polls=1)

    loop = AlertingLoop(sessionmaker, state, clock, admin_recipients, thresholds_loader=eager)
    await loop.evaluate(tick(clock))
    assert [a.rule for a in await alerts(sessionmaker)] == ["node_api_down"]


async def test_no_recipient_still_records_the_alert(
    sessionmaker: async_sessionmaker[AsyncSession], state: WorkerState, clock: FakeClock
) -> None:
    await add_node(sessionmaker, fast_fail_streak=3)
    loop = AlertingLoop(sessionmaker, state, clock, AdminRecipients)
    await loop.evaluate(tick(clock))
    assert [a.state for a in await alerts(sessionmaker)] == ["firing"]
    assert await notifications(sessionmaker) == []


async def test_paused_and_maintenance_nodes_raise_nothing(
    sessionmaker: async_sessionmaker[AsyncSession], loop: AlertingLoop, clock: FakeClock
) -> None:
    await add_node(sessionmaker, status="paused", fast_fail_streak=9)
    maintenance = await add_node(
        sessionmaker, fast_fail_streak=9, maintenance_until=clock.now() + 60
    )
    await loop.evaluate(tick(clock))
    assert await alerts(sessionmaker) == []
    clock.advance(TICK)  # exactly at maintenance_until: the window is over
    await loop.evaluate(tick(clock))
    assert [a.subject_key for a in await alerts(sessionmaker)] == [f"node:{maintenance}"]


async def test_observe_mode_nodes_alert_normally(
    sessionmaker: async_sessionmaker[AsyncSession], loop: AlertingLoop, clock: FakeClock
) -> None:
    await add_node(sessionmaker, mode="observe", layout="legacy", fast_fail_streak=3)
    await loop.evaluate(tick(clock))
    assert [a.rule for a in await alerts(sessionmaker)] == ["node_api_down"]


async def test_expired_mutes_are_cleared(
    sessionmaker: async_sessionmaker[AsyncSession], loop: AlertingLoop, clock: FakeClock
) -> None:
    await add_node(sessionmaker, fast_fail_streak=3)
    await loop.evaluate(tick(clock))
    async with write_tx(sessionmaker) as session:
        await session.execute(update(Alert).values(muted_until=clock.now() + 30))
    clock.advance(30)  # exactly at the end of the mute
    await loop.evaluate(tick(clock) + TICK)
    (alert,) = await alerts(sessionmaker)
    assert alert.muted_until is None


async def test_unacknowledged_critical_alert_repeats_every_two_hours_once(
    sessionmaker: async_sessionmaker[AsyncSession], clock: FakeClock
) -> None:
    await add_node(sessionmaker, fast_fail_streak=9)
    await AlertingLoop(sessionmaker, WorkerState(), clock, admin_recipients).evaluate(tick(clock))
    clock.advance(2 * 3600 - 1)
    await AlertingLoop(sessionmaker, WorkerState(), clock, admin_recipients).evaluate(tick(clock))
    assert len(await notifications(sessionmaker)) == 1  # not yet due
    clock.advance(1)
    # the same instant seen by two different worker processes announces the repeat only once
    first = AlertingLoop(sessionmaker, WorkerState(), clock, admin_recipients)
    await first.evaluate(tick(clock) + TICK)
    second = AlertingLoop(sessionmaker, WorkerState(), clock, admin_recipients)
    await second.evaluate(tick(clock) + 2 * TICK)
    keys = [n.dedup_key for n in await notifications(sessionmaker)]
    assert len(keys) == 2
    assert keys[1].endswith(":repeat:1")


async def test_a_mute_that_ran_out_is_cleared_even_on_an_alert_nobody_evaluates(
    sessionmaker: async_sessionmaker[AsyncSession],
    loop: AlertingLoop,
    store: HostFactsStore,
    clock: FakeClock,
) -> None:
    # A host alert is only judged when a new host snapshot arrives; the mute of a row the manager
    # does not touch must still end on time (the UI shows muted_until).
    store.publish(host_facts(free=100), clock.now())
    await loop.evaluate(tick(clock))
    async with write_tx(sessionmaker) as session:
        await session.execute(update(Alert).values(muted_until=clock.now() + 120))
    await advance_and_evaluate(loop, clock)  # 60 s later: still muted, and no new snapshot
    (alert,) = await alerts(sessionmaker)
    assert alert.muted_until is not None
    await advance_and_evaluate(loop, clock)  # exactly at the end of the mute
    (alert,) = await alerts(sessionmaker)
    assert alert.muted_until is None
    assert alert.state == "firing"  # only the mute ended; the alert was not judged


# ---------------------------------------------------------------------------------------------
# Host rules and the safety net
# ---------------------------------------------------------------------------------------------


async def ok_streak(sm: async_sessionmaker[AsyncSession], rule: str) -> int:
    (alert,) = await rule_alerts(sm, rule)
    return alert.ok_streak


async def test_host_rules_are_judged_once_per_host_observation(
    sessionmaker: async_sessionmaker[AsyncSession],
    loop: AlertingLoop,
    store: HostFactsStore,
    clock: FakeClock,
) -> None:
    store.publish(host_facts(free=100), clock.now())  # 10 % free: disk_low
    await loop.evaluate(tick(clock))
    assert [a.rule for a in await alerts(sessionmaker)] == ["disk_low"]

    clock.advance(TICK)
    store.publish(host_facts(free=900), clock.now())  # generation 2, fine again
    await loop.evaluate(tick(clock))
    assert await ok_streak(sessionmaker, "disk_low") == 1

    clock.advance(TICK)  # a tick but no new host observation: nothing to count
    await loop.evaluate(tick(clock))
    await loop.safety_net()
    assert await ok_streak(sessionmaker, "disk_low") == 1

    clock.advance(TICK)
    store.publish(host_facts(free=900), clock.now())  # generation 3
    await loop.evaluate(tick(clock))
    (alert,) = await rule_alerts(sessionmaker, "disk_low")
    assert alert.state == "resolved"


async def test_open_host_alert_is_untouched_by_a_tick_without_a_new_snapshot(
    sessionmaker: async_sessionmaker[AsyncSession],
    loop: AlertingLoop,
    store: HostFactsStore,
    clock: FakeClock,
) -> None:
    store.publish(host_facts(free=100), clock.now())
    await loop.evaluate(tick(clock))
    for _ in range(4):
        await advance_and_evaluate(loop, clock)
    (alert,) = await rule_alerts(sessionmaker, "disk_low")
    assert (alert.state, alert.ok_streak) == ("firing", 0)  # not retired as "vanished"


async def test_safety_net_judges_a_new_host_snapshot_without_a_tick(
    sessionmaker: async_sessionmaker[AsyncSession],
    loop: AlertingLoop,
    store: HostFactsStore,
    clock: FakeClock,
    state: WorkerState,
) -> None:
    await add_node(sessionmaker)  # a pollable node: node rules are not judged by the net
    store.publish(host_facts(free=100), clock.now())
    assert await loop.safety_net() is True
    assert [a.rule for a in await alerts(sessionmaker)] == ["disk_low"]
    assert loop.last_tick is None  # no node observation was consumed
    assert await loop.safety_net() is False  # nothing new
    assert state.heartbeats["alerting"] == clock.now()


async def test_tick_evaluation_consumes_the_snapshot_so_the_net_stays_quiet(
    sessionmaker: async_sessionmaker[AsyncSession],
    loop: AlertingLoop,
    store: HostFactsStore,
    clock: FakeClock,
) -> None:
    await add_node(sessionmaker)
    store.publish(host_facts(free=100), clock.now())
    await loop.evaluate(tick(clock))
    assert await loop.safety_net() is False


async def test_safety_net_does_not_double_count_node_rules(
    sessionmaker: async_sessionmaker[AsyncSession],
    loop: AlertingLoop,
    store: HostFactsStore,
    clock: FakeClock,
) -> None:
    node_id = await add_node(sessionmaker, fast_fail_streak=3)
    await loop.evaluate(tick(clock))
    await set_node(sessionmaker, node_id, fast_fail_streak=0)
    for _ in range(5):  # a hung poller: the net runs but must not count stale "clear" facts
        clock.advance(300)
        store.publish(host_facts(), clock.now())
        await loop.safety_net()
    assert await ok_streak(sessionmaker, "node_api_down") == 0


async def test_safety_net_judges_node_rules_when_no_node_is_pollable(
    sessionmaker: async_sessionmaker[AsyncSession], loop: AlertingLoop, clock: FakeClock
) -> None:
    node_id = await add_node(sessionmaker, fast_fail_streak=3)
    await loop.evaluate(tick(clock))
    assert [a.state for a in await alerts(sessionmaker)] == ["firing"]
    await set_node(sessionmaker, node_id, status="removed")
    clock.advance(300)
    assert await loop.safety_net() is True
    (alert,) = await alerts(sessionmaker)
    assert alert.state == "resolved"  # retired silently: the subject is gone
    assert len(await notifications(sessionmaker)) == 1  # no resolve message for a vanished node
    # once per minute at most
    assert await loop.safety_net() is False


async def test_a_paused_only_fleet_is_idle_for_the_safety_net(
    sessionmaker: async_sessionmaker[AsyncSession], loop: AlertingLoop, clock: FakeClock
) -> None:
    await add_node(sessionmaker, status="paused")
    assert await loop.has_pollable_nodes() is False
    await add_node(sessionmaker, status="error")
    assert await loop.has_pollable_nodes() is True


async def test_stale_host_snapshot_is_not_used(
    sessionmaker: async_sessionmaker[AsyncSession],
    loop: AlertingLoop,
    store: HostFactsStore,
    clock: FakeClock,
) -> None:
    await add_node(sessionmaker)
    store.publish(host_facts(free=100), clock.now())
    clock.advance(601)  # older than host_max_age_s (600)
    assert await loop.safety_net() is False
    await loop.evaluate(tick(clock))
    assert await alerts(sessionmaker) == []


async def test_snapshot_exactly_at_the_age_limit_is_still_used(
    sessionmaker: async_sessionmaker[AsyncSession],
    loop: AlertingLoop,
    store: HostFactsStore,
    clock: FakeClock,
) -> None:
    await add_node(sessionmaker)
    store.publish(host_facts(free=100), clock.now())
    clock.advance(600)
    assert await loop.safety_net() is True


async def test_failed_notifications_count_feeds_notify_failed(
    sessionmaker: async_sessionmaker[AsyncSession],
    loop: AlertingLoop,
    store: HostFactsStore,
    clock: FakeClock,
) -> None:
    store.publish(HostFacts(failed_notifications=60), clock.now())  # beyond recent_failures' cap
    await loop.safety_net()
    (alert,) = await alerts(sessionmaker)
    assert alert.rule == "notify_failed"
    assert "60" in alert.title


def test_node_rules_and_host_rules_partition_all_rules() -> None:
    assert not NODE_RULES & HOST_RULES
    assert NODE_RULES | HOST_RULES == alerting.ALL_RULES


# ---------------------------------------------------------------------------------------------
# build_rule_input
# ---------------------------------------------------------------------------------------------


async def test_rule_input_combines_database_rows_and_worker_state(
    sessionmaker: async_sessionmaker[AsyncSession], state: WorkerState
) -> None:
    node_id = await add_node(
        sessionmaker,
        name="alpha",
        status="error",
        maintenance_until=T0 + 100,
        fast_fail_streak=0,
        telemt_version="3.5.11",
        clock_skew_s=-4.5,
        max_connections=1234,
    )
    runtime = state.node(node_id)
    runtime.ready = False
    runtime.ssh_reachable = True
    runtime.connections = 77
    runtime.censorship_domains = frozenset({"a.example"})
    runtime.mirror_ips_seen = frozenset({"198.51.100.7"})
    live = await add_entry(sessionmaker, node_id, kind="mirror", mirror_source_ip="198.51.100.7")
    await add_entry(sessionmaker, node_id, retired_at=T0)  # retired: left out
    async with write_tx(sessionmaker) as session:
        await write_setting(session, "telemt.pinned_version", "3.5.11", now=T0)
    async with sessionmaker() as session:
        rule_input = await build_rule_input(session, state, T0, HostFacts(wal_bytes=5))
    (facts,) = rule_input.nodes
    assert (facts.node_id, facts.name, facts.status) == (node_id, "alpha", "error")
    assert facts.maintenance_until == T0 + 100
    assert facts.fast_fail_streak == 0
    assert (facts.ready, facts.ssh_reachable, facts.connections) == (False, True, 77)
    assert (facts.version, facts.clock_skew_s, facts.max_connections) == ("3.5.11", -4.5, 1234)
    assert facts.censorship_domains == frozenset({"a.example"})
    assert facts.mirror_ips_seen == frozenset({"198.51.100.7"})
    (entry,) = rule_input.entry_points
    assert (entry.entry_id, entry.kind, entry.mirror_source_ip) == (live, "mirror", "198.51.100.7")
    assert rule_input.pinned_version == "3.5.11"
    assert rule_input.rollout_active is False
    assert rule_input.host == HostFacts(wal_bytes=5)
    assert rule_input.now == T0


async def test_a_node_without_a_full_poll_is_judged_from_its_last_registry_change(
    sessionmaker: async_sessionmaker[AsyncSession], state: WorkerState
) -> None:
    # registered a week ago, observation started just now: the clock restarts at the start
    week = 7 * 86400
    never = await add_node(sessionmaker, name="never", now=T0 - week, updated_at=T0 - 30)
    polled = await add_node(
        sessionmaker, name="polled", now=T0 - week, updated_at=T0 - 30, last_full_poll_ok_at=T0 - 90
    )
    async with sessionmaker() as session:
        rule_input = await build_rule_input(session, state, T0, None)
    by_id = {n.node_id: n for n in rule_input.nodes}
    assert by_id[never].full_poll_ok_at == T0 - 30
    assert by_id[polled].full_poll_ok_at == T0 - 90  # a real success always wins


async def test_node_without_runtime_facts_is_unknown_not_false(
    sessionmaker: async_sessionmaker[AsyncSession], state: WorkerState
) -> None:
    await add_node(sessionmaker)
    async with sessionmaker() as session:
        rule_input = await build_rule_input(session, state, T0, None)
    (facts,) = rule_input.nodes
    assert facts.ready is None
    assert facts.ssh_reachable is None
    assert facts.connections is None
    assert facts.censorship_domains is None
    assert state.nodes == {}  # looking does not create runtime records


@pytest.mark.parametrize(
    ("stored", "expected"),
    [("3.5.11", "3.5.11"), ("  ", None), (None, None), (5, None), ([], None)],
)
async def test_pinned_version_must_be_a_non_blank_string(
    sessionmaker: async_sessionmaker[AsyncSession], state: WorkerState, stored: Any, expected: Any
) -> None:
    if stored is not None:
        async with write_tx(sessionmaker) as session:
            await write_setting(session, "telemt.pinned_version", stored, now=T0)
    async with sessionmaker() as session:
        rule_input = await build_rule_input(session, state, T0, None)
    assert rule_input.pinned_version == expected


@pytest.mark.parametrize(
    ("rollout_state", "active"),
    [
        ("running", True),
        ("halted", True),
        ("succeeded", False),
        ("cancelled", False),
        ("rolled_back", False),
    ],
)
async def test_rollout_active_for_running_and_halted_only(
    sessionmaker: async_sessionmaker[AsyncSession],
    state: WorkerState,
    rollout_state: str,
    active: bool,
) -> None:
    async with write_tx(sessionmaker) as session:
        session.add(
            Rollout(
                from_version="1",
                to_version="2",
                state=rollout_state,
                node_ids_json="[]",
                created_at=T0,
                created_by="t",
            )
        )
    async with sessionmaker() as session:
        rule_input = await build_rule_input(session, state, T0, None)
    assert rule_input.rollout_active is active


async def test_device_episodes_open_recent_closed_and_system_user(
    sessionmaker: async_sessionmaker[AsyncSession], state: WorkerState
) -> None:
    alice = await add_user(sessionmaker, username="alice")
    bob = await add_user(sessionmaker, username="bob")
    probe = await add_user(sessionmaker, username="_probe", is_system=True)
    async with write_tx(sessionmaker) as session:
        session.add_all(
            [
                DeviceOverage(
                    user_id=alice, started_at=T0 - 500, ended_at=None, allowed=2, max_sustained=3
                ),
                # closed exactly at the look-back boundary: kept; one second older: dropped
                DeviceOverage(
                    user_id=bob, started_at=1, ended_at=T0 - 86400, allowed=1, max_sustained=2
                ),
                DeviceOverage(
                    user_id=bob, started_at=1, ended_at=T0 - 86401, allowed=1, max_sustained=9
                ),
                DeviceOverage(
                    user_id=probe, started_at=T0, ended_at=None, allowed=1, max_sustained=5
                ),
                DeviceOverage(
                    user_id=987, started_at=T0, ended_at=None, allowed=1, max_sustained=4
                ),
            ]
        )
    async with sessionmaker() as session:
        rule_input = await build_rule_input(session, state, T0, None)
    by_user = {e.user_id: e for e in rule_input.device_episodes}
    assert set(by_user) == {alice, bob, 987}
    assert by_user[alice].ended_at is None
    assert by_user[alice].username == "alice"
    assert by_user[bob].max_sustained == 2
    assert by_user[987].username == "#987"


async def test_building_the_input_never_reads_node_credentials_or_user_secrets(
    sessionmaker: async_sessionmaker[AsyncSession], engine: AsyncEngine, state: WorkerState
) -> None:
    node_id = await add_node(sessionmaker, api_auth_enc=FAKE_API_AUTH.encode())
    user = await add_user(sessionmaker)
    await add_entry(sessionmaker, node_id)
    async with write_tx(sessionmaker) as session:
        session.add(DeviceOverage(user_id=user, started_at=T0, allowed=1, max_sustained=2))
    statements: list[str] = []

    @event.listens_for(engine.sync_engine, "before_cursor_execute")
    def capture(_c: Any, _cur: Any, statement: str, *_rest: Any) -> None:
        statements.append(statement.lower())

    async with sessionmaker() as session:
        await build_rule_input(session, state, T0, None)
    event.remove(engine.sync_engine, "before_cursor_execute", capture)
    selected = " ".join(s.split(" from ")[0] for s in statements)
    assert statements
    assert "api_auth" not in selected
    assert "users.secret" not in selected
    assert "ssh_host_key" not in selected
