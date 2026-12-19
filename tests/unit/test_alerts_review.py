"""Independent review tests of the alert engine (design 9.4 lifecycle, 8.2 keys).

Written from the design tables, not from the implementation: the lifecycle numbers of every M2
rule, the M2 acceptance criterion "a stopped telemt -> a message in <= 4 minutes", worker
restarts, a skew hovering around a severity threshold, and the admin actions racing the worker.
Time is an explicit integer everywhere.
"""

from __future__ import annotations

import asyncio
from collections.abc import Callable

import pytest
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from mtpanel.db.engine import write_tx
from mtpanel.db.enums import AlertSeverity
from mtpanel.domain.alerts import MUTE_1H, AlertManager, ack, mute
from mtpanel.domain.alerts_rules import (
    DEFAULT_THRESHOLDS,
    HostFacts,
    RuleInput,
    run_rules,
)
from tests.unit.test_alerts_support import (
    HOUR,
    MIN,
    SYNC_RULES,
    T0,
    FakeSink,
    all_alerts,
    entry,
    episode,
    expired_fact,
    node,
    only_alert,
    rule_input,
)

SIZE_GIB = 1024**3


@pytest.fixture
def sink() -> FakeSink:
    return FakeSink()


@pytest.fixture
def manager(sink: FakeSink) -> AlertManager:
    return AlertManager(sink)


async def play(sm: async_sessionmaker[AsyncSession], manager: AlertManager, inp: RuleInput) -> None:
    run = run_rules(inp, DEFAULT_THRESHOLDS)
    async with write_tx(sm) as session:
        await manager.evaluate(session, run.findings, inp.now, covered_rules=run.covered)


# ---------------------------------------------------------------------------
# the lifecycle numbers of design 9.4, rule by rule
# ---------------------------------------------------------------------------

_BAD_HOST = HostFacts(
    disk_total_bytes=100 * SIZE_GIB,
    disk_free_bytes=14 * SIZE_GIB,
    wal_bytes=257 * 1024 * 1024,
    last_backup_status="failed",
    last_backup_uploaded_at=T0 - 3 * HOUR - 1,
    failed_notifications=1,
)

#: rule -> (an input in which it is met, severity, pending_for_s, clear_checks, clear_after_s)
_LIFECYCLE: dict[str, tuple[Callable[[], RuleInput], AlertSeverity, int, int, int]] = {
    "node_api_down": (
        lambda: rule_input(nodes=(node(1, fast_fail_streak=3),)),
        AlertSeverity.CRITICAL,
        0,
        2,
        0,
    ),
    "node_unreachable": (
        lambda: rule_input(nodes=(node(1, fast_fail_streak=3, ssh_reachable=False),)),
        AlertSeverity.CRITICAL,
        0,
        1,  # "any response" clears
        0,
    ),
    "node_not_ready": (
        lambda: rule_input(nodes=(node(1, ready=False),)),
        AlertSeverity.WARNING,
        5 * MIN,  # "for more than 5 min"
        1,
        2 * MIN,  # "ready for 2 min"
    ),
    "node_full_poll_failing": (
        lambda: rule_input(nodes=(node(1, full_poll_ok_at=T0 - HOUR),)),
        AlertSeverity.WARNING,
        5 * MIN,  # a third of the 15-minute threshold
        2,
        0,
    ),
    "expiry_not_enforced": (
        lambda: rule_input(nodes=(node(1),), expired=(expired_fact(1, 1),)),
        AlertSeverity.CRITICAL,
        0,  # the 5-minute grace is part of the condition, not of the lifecycle
        2,
        0,
    ),
    "node_clock_skew": (
        lambda: rule_input(nodes=(node(1, clock_skew_s=10.5),)),
        AlertSeverity.WARNING,
        0,
        2,
        0,
    ),
    "node_conn_capacity": (
        lambda: rule_input(nodes=(node(1, connections=81, max_connections=100),)),
        AlertSeverity.WARNING,
        0,
        2,
        0,
    ),
    "version_drift": (
        lambda: rule_input(nodes=(node(1, version="3.5.10"),), pinned="3.5.11"),
        AlertSeverity.WARNING,
        10 * MIN,  # "for more than 10 min"
        1,  # "match" clears
        0,
    ),
    "entry_sni_missing": (
        lambda: rule_input(
            nodes=(node(1, censorship_domains=frozenset({"other.example.com"})),),
            entries=(entry(7, 1, tls_domain="www.example.com"),),
        ),
        AlertSeverity.CRITICAL,
        0,
        1,  # "fixed" clears
        0,
    ),
    "proxy_protocol_misconfig": (
        lambda: rule_input(
            nodes=(node(1, mirror_ips_seen=frozenset({"203.0.113.9"})),),
            entries=(entry(8, 1, kind="mirror", mirror_source_ip="203.0.113.9"),),
        ),
        AlertSeverity.WARNING,
        0,
        1,
        HOUR,  # "1 h without repeats"
    ),
    "device_over": (
        lambda: rule_input(episodes=(episode(3),)),
        AlertSeverity.WARNING,
        0,
        1,  # "episode closed"
        0,
    ),
    "disk_low": (lambda: rule_input(host=_BAD_HOST), AlertSeverity.WARNING, 0, 2, 0),
    "db_wal_large": (lambda: rule_input(host=_BAD_HOST), AlertSeverity.WARNING, 0, 2, 0),
    "backup_failed": (lambda: rule_input(host=_BAD_HOST), AlertSeverity.WARNING, 0, 1, 0),
    "backup_stale": (lambda: rule_input(host=_BAD_HOST), AlertSeverity.CRITICAL, 0, 1, 0),
    "notify_failed": (lambda: rule_input(host=_BAD_HOST), AlertSeverity.WARNING, 0, 2, 0),
}


def test_the_lifecycle_table_names_every_implemented_rule() -> None:
    from mtpanel.domain.alerts_rules import ALL_RULES

    assert set(_LIFECYCLE) == set(ALL_RULES) - SYNC_RULES  # those: test_alerts_sync_rules.py


@pytest.mark.parametrize("rule", sorted(_LIFECYCLE))
def test_every_rule_carries_the_lifecycle_numbers_of_the_design(rule: str) -> None:
    build, severity, pending, checks, after = _LIFECYCLE[rule]
    found = [f for f in run_rules(build()).findings if f.rule == rule]
    assert len(found) == 1
    finding = found[0]
    assert finding.condition_met, finding
    assert not finding.undecided
    assert finding.suppress is None
    assert (
        finding.severity,
        finding.pending_for_s,
        finding.clear_checks,
        finding.clear_after_s,
    ) == (
        severity,
        pending,
        checks,
        after,
    )


# ---------------------------------------------------------------------------
# M2 acceptance: a stopped telemt is announced within 4 minutes
# ---------------------------------------------------------------------------


async def test_a_stopped_telemt_is_announced_within_four_minutes(
    sessionmaker: async_sessionmaker[AsyncSession], manager: AlertManager, sink: FakeSink
) -> None:
    # the fast poll runs every 60 s; the node stops answering right after the poll at T0
    for tick in range(1, 6):
        await play(
            sessionmaker,
            manager,
            rule_input(
                T0 + tick * MIN, nodes=(node(1, fast_fail_streak=tick, ssh_reachable=True),)
            ),
        )
        if sink.calls:
            break
    assert sink.kinds() == ["fire"]
    row = await only_alert(sessionmaker)
    assert (row.rule, row.subject_key, row.severity) == ("node_api_down", "node:1", "critical")
    assert row.fired_at is not None
    assert row.fired_at - T0 <= 4 * MIN  # sending adds seconds, not minutes (design 8.4)


# ---------------------------------------------------------------------------
# worker restarts
# ---------------------------------------------------------------------------


async def test_a_restarted_worker_continues_without_new_fire_or_repeat_messages(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    down = [node(1, fast_fail_streak=9, ssh_reachable=True)]

    async def worker_life(start: int, end: int, sink: FakeSink) -> None:
        manager = AlertManager(sink)  # a fresh process: nothing is remembered but the rows
        for now in range(start, end + 1, MIN):
            await play(sessionmaker, manager, rule_input(now, nodes=tuple(down)))

    first, second, third = FakeSink(), FakeSink(), FakeSink()
    await worker_life(T0, T0 + 30 * MIN, first)
    await worker_life(T0 + 31 * MIN, T0 + 90 * MIN, second)  # restart after half an hour
    await worker_life(T0 + 90 * MIN, T0 + 2 * HOUR + 5 * MIN, third)  # and once more
    assert first.kinds() == ["fire"]
    assert second.calls == []  # nothing is announced twice
    # the only new message is the repeat due two hours after the fire, sent exactly once
    assert third.kinds() == ["repeat"]
    assert third.calls[0].repeat_no == 1
    row = await only_alert(sessionmaker)
    assert third.calls[0].key == f"alert:{row.id}:repeat:1"
    assert first.calls[0].key == f"alert:{row.id}:fire"
    assert row.last_notified_at == T0 + 2 * HOUR
    assert row.notify_count == 2


async def test_a_restart_inside_the_cooldown_neither_resends_nor_loses_the_held_fire(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    sink_a = FakeSink()
    manager_a = AlertManager(sink_a)
    healthy = node(1, fast_fail_streak=0)
    broken = node(1, fast_fail_streak=3, ssh_reachable=True)
    await play(sessionmaker, manager_a, rule_input(T0, nodes=(broken,)))
    await play(sessionmaker, manager_a, rule_input(T0 + MIN, nodes=(healthy,)))
    await play(sessionmaker, manager_a, rule_input(T0 + 2 * MIN, nodes=(healthy,)))  # resolved
    assert sink_a.kinds() == ["fire", "resolve"]
    sink_b = FakeSink()
    manager_b = AlertManager(sink_b)  # restart; the node breaks again 3 minutes after the fire
    await play(sessionmaker, manager_b, rule_input(T0 + 3 * MIN, nodes=(broken,)))
    await play(sessionmaker, manager_b, rule_input(T0 + 4 * MIN, nodes=(broken,)))
    assert sink_b.calls == []  # held back, not lost
    rows = await all_alerts(sessionmaker)
    assert [r.state for r in rows] == ["resolved", "firing"]
    await play(sessionmaker, manager_b, rule_input(T0 + 2 * MIN + 30 * MIN, nodes=(broken,)))
    assert sink_b.kinds() == ["fire"]
    assert sink_b.calls[0].key == f"alert:{rows[1].id}:fire"
    assert sink_b.calls[0].key != sink_a.calls[0].key


# ---------------------------------------------------------------------------
# a skew hovering around the critical threshold (59 s / 61 s)
# ---------------------------------------------------------------------------


async def test_a_skew_hovering_around_sixty_seconds_is_announced_twice_at_most(
    sessionmaker: async_sessionmaker[AsyncSession], manager: AlertManager, sink: FakeSink
) -> None:
    await play(sessionmaker, manager, rule_input(T0, nodes=(node(1, clock_skew_s=11.0),)))
    for minute in range(1, 25):
        skew = 61.0 if minute % 2 else 59.0
        await play(
            sessionmaker,
            manager,
            rule_input(T0 + minute * MIN, nodes=(node(1, clock_skew_s=skew),)),
        )
    assert sink.kinds() == ["fire", "repeat"]  # the escalation once, not 12 times
    sink.assert_no_duplicate_keys()


# ---------------------------------------------------------------------------
# admin actions racing the worker
# ---------------------------------------------------------------------------


async def test_an_ack_racing_an_evaluation_is_never_lost(
    sessionmaker: async_sessionmaker[AsyncSession], manager: AlertManager, sink: FakeSink
) -> None:
    broken = node(1, fast_fail_streak=5, ssh_reachable=True)
    await play(sessionmaker, manager, rule_input(T0, nodes=(broken,)))
    alert_id = (await only_alert(sessionmaker)).id

    async def acknowledge() -> None:
        async with write_tx(sessionmaker) as session:
            await ack(session, alert_id, actor="admin:1", now=T0 + 30)

    await asyncio.gather(
        acknowledge(),
        *(play(sessionmaker, manager, rule_input(T0 + 60 * i, nodes=(broken,))) for i in (1, 2, 3)),
    )
    row = await only_alert(sessionmaker)
    assert row.acked_at == T0 + 30  # the worker's write did not overwrite the ack
    assert row.state == "firing"
    assert sink.kinds() == ["fire"]


async def test_a_mute_set_just_before_a_due_repeat_delays_it_until_the_mute_ends(
    sessionmaker: async_sessionmaker[AsyncSession], manager: AlertManager, sink: FakeSink
) -> None:
    broken = node(1, fast_fail_streak=5, ssh_reachable=True)
    await play(sessionmaker, manager, rule_input(T0, nodes=(broken,)))
    alert_id = (await only_alert(sessionmaker)).id

    async def silence() -> None:
        async with write_tx(sessionmaker) as session:
            await mute(session, alert_id, MUTE_1H, actor="admin:1", now=T0 + 2 * HOUR - 10)

    await silence()
    await play(sessionmaker, manager, rule_input(T0 + 2 * HOUR, nodes=(broken,)))
    assert sink.kinds() == ["fire"]  # the repeat that was due is swallowed by the mute
    await play(sessionmaker, manager, rule_input(T0 + 3 * HOUR - 11, nodes=(broken,)))
    assert sink.kinds() == ["fire"]
    # the first evaluation after the mute ran out sends the repeat that is still due
    await play(sessionmaker, manager, rule_input(T0 + 3 * HOUR - 10, nodes=(broken,)))
    assert sink.kinds() == ["fire", "repeat"]
    assert (await only_alert(sessionmaker)).muted_until is None
