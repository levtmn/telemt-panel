"""The rules and the lifecycle together: ``run_rules`` -> ``AlertManager.evaluate``.

Each scenario is a timeline of explicit instants. It shows that the clearing rules of design 9.4
("2 successful", "ready for 2 min", "1 h without repeats", "< 5 s", "< 70 %", ...) really behave
that way end to end, including the alerts being retired and suspended correctly.
"""

from __future__ import annotations

import re

import pytest
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from mtpanel.db.engine import write_tx
from mtpanel.domain.alerts import AlertManager, EvaluationReport
from mtpanel.domain.alerts_rules import (
    DEFAULT_THRESHOLDS,
    HostFacts,
    RuleInput,
    Thresholds,
    run_rules,
)
from tests.unit.test_alerts_support import (
    HOUR,
    MIN,
    T0,
    FakeSink,
    all_alerts,
    entry,
    episode,
    node,
    only_alert,
    rule_input,
    snapshot,
)

ONE_DAY = 24 * HOUR


@pytest.fixture
def sink() -> FakeSink:
    return FakeSink()


@pytest.fixture
def manager(sink: FakeSink) -> AlertManager:
    return AlertManager(sink)


async def play(
    sm: async_sessionmaker[AsyncSession],
    manager: AlertManager,
    inp: RuleInput,
    thresholds: Thresholds = DEFAULT_THRESHOLDS,
) -> EvaluationReport:
    """One worker round: run the rules, apply the findings in one write transaction."""
    run = run_rules(inp, thresholds)
    async with write_tx(sm) as session:
        return await manager.evaluate(session, run.findings, inp.now, covered_rules=run.covered)


async def states(sm: async_sessionmaker[AsyncSession]) -> dict[tuple[str, str], str]:
    return {(row.rule, row.subject_key): row.state for row in await all_alerts(sm)}


# ---------------------------------------------------------------------------
# node_api_down / node_unreachable
# ---------------------------------------------------------------------------


async def test_node_api_down_fires_after_three_failed_polls_and_clears_after_two_successes(
    sessionmaker: async_sessionmaker[AsyncSession], manager: AlertManager, sink: FakeSink
) -> None:
    timeline = [  # (offset, fast_fail_streak)
        (0, 0),
        (60, 1),
        (120, 2),
        (180, 3),  # third consecutive failure: fires
        (240, 4),
        (300, 0),  # first success
        (360, 1),  # failed again: the clear streak restarts
        (420, 0),  # success 1
        (480, 0),  # success 2: resolved
    ]
    seen: list[tuple[int, str | None]] = []
    for offset, streak in timeline:
        await play(
            sessionmaker,
            manager,
            rule_input(T0 + offset, nodes=(node(1, fast_fail_streak=streak),), host=None),
        )
        rows = await all_alerts(sessionmaker)
        seen.append((offset, rows[0].state if rows else None))
    assert seen == [
        (0, None),
        (60, None),
        (120, None),
        (180, "firing"),
        (240, "firing"),
        (300, "firing"),
        (360, "firing"),
        (420, "firing"),
        (480, "resolved"),
    ]
    row = await only_alert(sessionmaker)
    assert (row.severity, row.fired_at, row.resolved_at, row.transitions) == (
        "critical",
        T0 + 180,
        T0 + 480,
        2,
    )
    assert "API telemt не отвечает" in row.title
    assert sink.kinds() == ["fire", "resolve"]


async def test_a_node_that_dies_again_after_recovering_is_announced_after_the_cooldown(
    sessionmaker: async_sessionmaker[AsyncSession], manager: AlertManager, sink: FakeSink
) -> None:
    def inp(offset: int, streak: int) -> RuleInput:
        return rule_input(T0 + offset, nodes=(node(1, fast_fail_streak=streak),))

    await play(sessionmaker, manager, inp(0, 3))  # down: fire
    await play(sessionmaker, manager, inp(60, 0))
    await play(sessionmaker, manager, inp(120, 0))  # two successes: resolve
    assert sink.kinds() == ["fire", "resolve"]
    for offset in range(180, 120 + 30 * MIN, MIN):  # down again, minute after minute
        await play(sessionmaker, manager, inp(offset, 3 + (offset - 180) // MIN))
    assert sink.kinds() == ["fire", "resolve"]  # held back for 30 minutes after the resolve
    first, second = await all_alerts(sessionmaker)
    assert (second.state, second.notify_count) == ("firing", 0)
    await play(sessionmaker, manager, inp(120 + 30 * MIN, 40))
    assert sink.kinds() == ["fire", "resolve", "fire"]
    assert sink.calls[2].alert_id == second.id
    assert first.id != second.id
    # and it is an ordinary critical alert from now on: the node answers twice, "resolved" follows
    await play(sessionmaker, manager, inp(121 + 30 * MIN, 0))
    await play(sessionmaker, manager, inp(181 + 30 * MIN, 0))
    assert sink.kinds() == ["fire", "resolve", "fire", "resolve"]
    sink.assert_no_duplicate_keys()


async def test_a_dead_host_raises_both_critical_alerts_and_unreachable_clears_on_any_response(
    sessionmaker: async_sessionmaker[AsyncSession], manager: AlertManager, sink: FakeSink
) -> None:
    down = {"fast_fail_streak": 3, "ssh_reachable": False}
    await play(sessionmaker, manager, rule_input(T0, nodes=(node(1, **down),)))
    assert await states(sessionmaker) == {
        ("node_api_down", "node:1"): "firing",
        ("node_unreachable", "node:1"): "firing",
    }
    assert sorted(sink.kinds()) == ["fire", "fire"]
    # The host answers on SSH but telemt is still down: "unreachable" clears at once ("any
    # response"), "api_down" stays.
    await play(
        sessionmaker,
        manager,
        rule_input(T0 + MIN, nodes=(node(1, fast_fail_streak=4, ssh_reachable=True),)),
    )
    assert await states(sessionmaker) == {
        ("node_api_down", "node:1"): "firing",
        ("node_unreachable", "node:1"): "resolved",
    }
    assert sorted(sink.kinds()) == ["fire", "fire", "resolve"]


async def test_telemt_down_on_a_reachable_host_is_not_unreachable(
    sessionmaker: async_sessionmaker[AsyncSession], manager: AlertManager
) -> None:
    await play(
        sessionmaker,
        manager,
        rule_input(T0, nodes=(node(1, fast_fail_streak=5, ssh_reachable=True),)),
    )
    assert await states(sessionmaker) == {("node_api_down", "node:1"): "firing"}


# ---------------------------------------------------------------------------
# node_not_ready
# ---------------------------------------------------------------------------


async def test_not_ready_needs_five_minutes_and_two_minutes_of_ready_to_clear(
    sessionmaker: async_sessionmaker[AsyncSession], manager: AlertManager, sink: FakeSink
) -> None:
    def inp(offset: int, ready: bool | None) -> RuleInput:
        return rule_input(T0 + offset, nodes=(node(1, ready=ready),))

    for offset in (0, 60, 120, 180, 240):
        await play(sessionmaker, manager, inp(offset, False))
        assert (await only_alert(sessionmaker)).state == "pending"
    await play(sessionmaker, manager, inp(299, False))
    assert (await only_alert(sessionmaker)).state == "pending"
    await play(sessionmaker, manager, inp(300, False))  # not ready for 5 minutes
    row = await only_alert(sessionmaker)
    assert (row.state, row.severity, row.fired_at) == ("firing", "warning", T0 + 300)
    assert sink.kinds() == ["fire"]

    await play(sessionmaker, manager, inp(360, True))  # ready again, but only for 1 minute
    assert (await only_alert(sessionmaker)).state == "firing"
    await play(sessionmaker, manager, inp(419, True))
    assert (await only_alert(sessionmaker)).state == "firing"
    await play(sessionmaker, manager, inp(420, True))  # 2 minutes after the last "not ready"
    assert (await only_alert(sessionmaker)).state == "resolved"
    assert sink.kinds() == ["fire", "resolve"]


async def test_a_short_not_ready_blip_never_alerts(
    sessionmaker: async_sessionmaker[AsyncSession], manager: AlertManager, sink: FakeSink
) -> None:
    for offset, ready in ((0, False), (60, False), (120, True), (180, False), (240, False)):
        await play(sessionmaker, manager, rule_input(T0 + offset, nodes=(node(1, ready=ready),)))
    # the second window started at 180, so it is still pending at 240
    row = await only_alert(sessionmaker)
    assert (row.state, row.first_at) == ("pending", T0 + 180)
    assert sink.calls == []


async def test_unknown_readiness_does_not_break_the_wait(
    sessionmaker: async_sessionmaker[AsyncSession], manager: AlertManager
) -> None:
    await play(sessionmaker, manager, rule_input(T0, nodes=(node(1, ready=False),)))
    await play(sessionmaker, manager, rule_input(T0 + 120, nodes=(node(1, ready=None),)))
    row = await only_alert(sessionmaker)
    assert (row.state, row.first_at) == ("pending", T0)


# ---------------------------------------------------------------------------
# node_clock_skew
# ---------------------------------------------------------------------------


async def test_clock_skew_escalates_de_escalates_and_clears_through_the_dead_band(
    sessionmaker: async_sessionmaker[AsyncSession], manager: AlertManager, sink: FakeSink
) -> None:
    timeline = [  # (offset, skew, expected severity/state of the row after the round)
        (0, 3.0, None),
        (60, 12.0, ("warning", "firing")),
        (120, 75.0, ("critical", "firing")),  # escalation
        (180, 30.0, ("critical", "firing")),  # held: the escalation was announced a minute ago
        (2000, 30.0, ("warning", "firing")),  # back to a warning, silently
        (2060, 3.0, ("warning", "firing")),  # clear check 1
        (2120, 7.0, ("warning", "firing")),  # dead band: the streak restarts
        (2180, 3.0, ("warning", "firing")),  # clear check 1 again
        (2240, 4.9, ("warning", "resolved")),  # clear check 2: resolved
    ]
    for offset, skew, expected in timeline:
        await play(
            sessionmaker, manager, rule_input(T0 + offset, nodes=(node(1, clock_skew_s=skew),))
        )
        rows = await all_alerts(sessionmaker)
        actual = (rows[0].severity, rows[0].state) if rows else None
        assert actual == expected, (offset, skew)
    assert sink.kinds() == ["fire", "repeat", "resolve"]
    assert sink.calls[1].severity == "critical"


async def test_a_skew_in_the_dead_band_never_opens_an_alert(
    sessionmaker: async_sessionmaker[AsyncSession], manager: AlertManager
) -> None:
    for offset, skew in enumerate((5.0, 7.5, 10.0, -10.0)):
        await play(
            sessionmaker, manager, rule_input(T0 + offset * 60, nodes=(node(1, clock_skew_s=skew),))
        )
    assert await all_alerts(sessionmaker) == []


# ---------------------------------------------------------------------------
# node_conn_capacity
# ---------------------------------------------------------------------------


async def test_capacity_alert_has_a_hysteresis_between_70_and_80_percent(
    sessionmaker: async_sessionmaker[AsyncSession], manager: AlertManager, sink: FakeSink
) -> None:
    def inp(offset: int, used: int) -> RuleInput:
        return rule_input(T0 + offset, nodes=(node(1, connections=used, max_connections=1000),))

    await play(sessionmaker, manager, inp(0, 800))  # exactly 80 %: not above
    assert await all_alerts(sessionmaker) == []
    await play(sessionmaker, manager, inp(60, 801))
    assert (await only_alert(sessionmaker)).state == "firing"
    await play(sessionmaker, manager, inp(120, 750))  # in the band: stays, no progress
    await play(sessionmaker, manager, inp(180, 650))  # clear check 1
    await play(sessionmaker, manager, inp(240, 700))  # exactly 70 %: not below, restart
    await play(sessionmaker, manager, inp(300, 650))  # clear check 1
    assert (await only_alert(sessionmaker)).state == "firing"
    await play(sessionmaker, manager, inp(360, 699))  # clear check 2
    assert (await only_alert(sessionmaker)).state == "resolved"
    assert sink.kinds() == ["fire", "resolve"]


# ---------------------------------------------------------------------------
# version_drift
# ---------------------------------------------------------------------------


async def test_version_drift_waits_ten_minutes_and_not_during_a_rollout(
    sessionmaker: async_sessionmaker[AsyncSession], manager: AlertManager, sink: FakeSink
) -> None:
    def inp(offset: int, version: str, *, rollout: bool = False) -> RuleInput:
        return rule_input(
            T0 + offset, nodes=(node(1, version=version),), pinned="3.5.11", rollout=rollout
        )

    await play(sessionmaker, manager, inp(0, "3.5.10"))
    await play(sessionmaker, manager, inp(599, "3.5.10"))
    assert (await only_alert(sessionmaker)).state == "pending"
    await play(sessionmaker, manager, inp(600, "3.5.10"))
    assert (await only_alert(sessionmaker)).state == "firing"
    assert sink.kinds() == ["fire"]
    # a rollout starts: versions differ on purpose, the alert is neither raised nor cleared
    await play(sessionmaker, manager, inp(660, "3.5.12", rollout=True))
    assert (await only_alert(sessionmaker)).state == "firing"
    # the rollout finished and the node matches the pin: one check resolves ("match")
    await play(sessionmaker, manager, inp(720, "3.5.11"))
    assert (await only_alert(sessionmaker)).state == "resolved"
    assert sink.kinds() == ["fire", "resolve"]


async def test_a_version_that_matches_before_the_wait_is_over_leaves_no_trace(
    sessionmaker: async_sessionmaker[AsyncSession], manager: AlertManager, sink: FakeSink
) -> None:
    await play(
        sessionmaker,
        manager,
        rule_input(T0, nodes=(node(1, version="3.5.10"),), pinned="3.5.11"),
    )
    await play(
        sessionmaker,
        manager,
        rule_input(T0 + 300, nodes=(node(1, version="3.5.11"),), pinned="3.5.11"),
    )
    assert await all_alerts(sessionmaker) == []
    assert sink.calls == []


# ---------------------------------------------------------------------------
# entry points
# ---------------------------------------------------------------------------


async def test_missing_sni_is_critical_and_one_check_after_the_fix_resolves_it(
    sessionmaker: async_sessionmaker[AsyncSession], manager: AlertManager, sink: FakeSink
) -> None:
    entries = (entry(5, 1, tls_domain="www.example.com"),)
    bad = node(1, censorship_domains=frozenset({"other.org"}))
    good = node(1, censorship_domains=frozenset({"other.org", "www.example.com"}))
    await play(sessionmaker, manager, rule_input(T0, nodes=(bad,), entries=entries))
    row = await only_alert(sessionmaker)
    assert (row.rule, row.subject_key, row.severity, row.state) == (
        "entry_sni_missing",
        "entry:5",
        "critical",
        "firing",
    )
    await play(sessionmaker, manager, rule_input(T0 + HOUR, nodes=(good,), entries=entries))
    assert (await only_alert(sessionmaker)).state == "resolved"
    assert sink.kinds() == ["fire", "resolve"]


async def test_an_entry_point_that_is_deleted_retires_its_alert_silently(
    sessionmaker: async_sessionmaker[AsyncSession], manager: AlertManager, sink: FakeSink
) -> None:
    bad = node(1, censorship_domains=frozenset())
    await play(sessionmaker, manager, rule_input(T0, nodes=(bad,), entries=(entry(5, 1),)))
    assert (await only_alert(sessionmaker)).state == "firing"
    report = await play(sessionmaker, manager, rule_input(T0 + HOUR, nodes=(bad,), entries=()))
    assert (await only_alert(sessionmaker)).state == "resolved"
    assert report.count("retired") == 1
    assert sink.kinds() == ["fire"]  # no "resolved" message for something that was deleted


async def test_domains_not_fetched_yet_neither_raise_nor_clear(
    sessionmaker: async_sessionmaker[AsyncSession], manager: AlertManager
) -> None:
    entries = (entry(5, 1),)
    await play(
        sessionmaker,
        manager,
        rule_input(T0, nodes=(node(1, censorship_domains=frozenset()),), entries=entries),
    )
    await play(
        sessionmaker,
        manager,
        rule_input(T0 + 60, nodes=(node(1, censorship_domains=None),), entries=entries),
    )
    assert (await only_alert(sessionmaker)).state == "firing"


# ---------------------------------------------------------------------------
# proxy_protocol_misconfig
# ---------------------------------------------------------------------------


async def test_proxy_protocol_alert_clears_after_an_hour_without_repeats(
    sessionmaker: async_sessionmaker[AsyncSession], manager: AlertManager, sink: FakeSink
) -> None:
    mirror = entry(5, 1, kind="mirror", mirror_source_ip="10.0.0.5", label="Зеркало")

    def inp(offset: int, seen: frozenset[str]) -> RuleInput:
        return rule_input(T0 + offset, nodes=(node(1, mirror_ips_seen=seen),), entries=(mirror,))

    await play(sessionmaker, manager, inp(0, frozenset({"10.0.0.5"})))
    row = await only_alert(sessionmaker)
    assert (row.rule, row.severity, row.state) == ("proxy_protocol_misconfig", "warning", "firing")
    await play(sessionmaker, manager, inp(1200, frozenset({"10.0.0.5"})))  # seen again at 20 min
    for offset in range(1260, 1200 + HOUR, 60):  # quiet from here on
        await play(sessionmaker, manager, inp(offset, frozenset()))
    assert (await only_alert(sessionmaker)).state == "firing"  # 59 minutes of silence
    await play(sessionmaker, manager, inp(1200 + HOUR - 1, frozenset()))
    assert (await only_alert(sessionmaker)).state == "firing"
    await play(sessionmaker, manager, inp(1200 + HOUR, frozenset()))  # one full hour
    assert (await only_alert(sessionmaker)).state == "resolved"
    assert sink.kinds() == ["fire", "resolve"]


# ---------------------------------------------------------------------------
# device_over
# ---------------------------------------------------------------------------


async def test_device_over_alert_follows_the_episode_without_sending_messages(
    sessionmaker: async_sessionmaker[AsyncSession], manager: AlertManager, sink: FakeSink
) -> None:
    await play(sessionmaker, manager, rule_input(T0, episodes=(episode(3, max_sustained=3),)))
    row = await only_alert(sessionmaker)
    assert (row.rule, row.subject_key, row.severity, row.state) == (
        "device_over",
        "user:3",
        "warning",
        "firing",
    )
    assert "user3" in row.title
    # escalation inside the episode updates the title, still no message
    await play(sessionmaker, manager, rule_input(T0 + 600, episodes=(episode(3, max_sustained=5),)))
    assert "5" in (await only_alert(sessionmaker)).title
    closed = episode(3, max_sustained=5, ended_at=T0 + 3600)
    await play(sessionmaker, manager, rule_input(T0 + 3600, episodes=(closed,)))
    assert (await only_alert(sessionmaker)).state == "resolved"
    assert sink.calls == []


async def test_a_second_episode_of_the_same_user_soon_after_reopens_the_alert(
    sessionmaker: async_sessionmaker[AsyncSession], manager: AlertManager, sink: FakeSink
) -> None:
    await play(sessionmaker, manager, rule_input(T0, episodes=(episode(3),)))
    await play(sessionmaker, manager, rule_input(T0 + 600, episodes=(episode(3, ended_at=T0 + 1),)))
    await play(
        sessionmaker, manager, rule_input(T0 + 900, episodes=(episode(3, started_at=T0 + 800),))
    )
    row = await only_alert(sessionmaker)
    assert (row.state, row.transitions) == ("firing", 3)
    assert sink.calls == []


# ---------------------------------------------------------------------------
# pause and maintenance
# ---------------------------------------------------------------------------


async def test_a_paused_node_raises_nothing_and_its_open_alerts_stay_frozen(
    sessionmaker: async_sessionmaker[AsyncSession], manager: AlertManager, sink: FakeSink
) -> None:
    await play(sessionmaker, manager, rule_input(T0, nodes=(node(1, fast_fail_streak=9),)))
    frozen = snapshot(await all_alerts(sessionmaker))
    for offset in (HOUR, 3 * HOUR, ONE_DAY):  # a critical repeat would be due
        paused = node(1, status="paused", fast_fail_streak=0, ready=False, clock_skew_s=500.0)
        await play(sessionmaker, manager, rule_input(T0 + offset, nodes=(paused,)))
    assert snapshot(await all_alerts(sessionmaker)) == frozen
    assert sink.kinds() == ["fire"]
    # Back in service and healthy: two good polls resolve it.
    healthy = node(1, fast_fail_streak=0)
    await play(sessionmaker, manager, rule_input(T0 + ONE_DAY + 60, nodes=(healthy,)))
    await play(sessionmaker, manager, rule_input(T0 + ONE_DAY + 120, nodes=(healthy,)))
    assert (await only_alert(sessionmaker)).state == "resolved"


async def test_nothing_is_raised_for_a_node_while_it_is_paused(
    sessionmaker: async_sessionmaker[AsyncSession], manager: AlertManager, sink: FakeSink
) -> None:
    paused = node(
        1,
        status="paused",
        fast_fail_streak=9,
        ssh_reachable=False,
        ready=False,
        clock_skew_s=900.0,
        connections=10,
        max_connections=10,
        version="1.0",
        censorship_domains=frozenset(),
    )
    inp = rule_input(T0, nodes=(paused,), entries=(entry(5, 1),), pinned="2.0")
    await play(sessionmaker, manager, inp)
    await play(
        sessionmaker,
        manager,
        rule_input(T0 + HOUR, nodes=(paused,), entries=(entry(5, 1),), pinned="2.0"),
    )
    assert await all_alerts(sessionmaker) == []
    assert sink.calls == []


async def test_maintenance_window_suppresses_alerts_and_ends_exactly_at_its_time(
    sessionmaker: async_sessionmaker[AsyncSession], manager: AlertManager, sink: FakeSink
) -> None:
    until = T0 + 600
    for offset in (0, 300, 599):
        inp = rule_input(T0 + offset, nodes=(node(1, fast_fail_streak=9, maintenance_until=until),))
        await play(sessionmaker, manager, inp)
    assert await all_alerts(sessionmaker) == []
    await play(
        sessionmaker,
        manager,
        rule_input(T0 + 600, nodes=(node(1, fast_fail_streak=9, maintenance_until=until),)),
    )
    assert (await only_alert(sessionmaker)).state == "firing"
    assert sink.kinds() == ["fire"]


async def test_maintenance_after_a_wait_started_does_not_turn_into_an_instant_alert(
    sessionmaker: async_sessionmaker[AsyncSession], manager: AlertManager, sink: FakeSink
) -> None:
    await play(sessionmaker, manager, rule_input(T0, nodes=(node(1, ready=False),)))
    assert (await only_alert(sessionmaker)).state == "pending"
    await play(
        sessionmaker,
        manager,
        rule_input(T0 + 60, nodes=(node(1, ready=False, maintenance_until=T0 + 3600),)),
    )
    assert await all_alerts(sessionmaker) == []
    await play(sessionmaker, manager, rule_input(T0 + 3600, nodes=(node(1, ready=False),)))
    row = await only_alert(sessionmaker)
    assert (row.state, row.first_at) == ("pending", T0 + 3600)
    assert sink.calls == []


async def test_removed_node_retires_its_alerts(
    sessionmaker: async_sessionmaker[AsyncSession], manager: AlertManager, sink: FakeSink
) -> None:
    await play(sessionmaker, manager, rule_input(T0, nodes=(node(1, fast_fail_streak=9),)))
    await play(sessionmaker, manager, rule_input(T0 + 60, nodes=(node(1, status="removed"),)))
    assert (await only_alert(sessionmaker)).state == "resolved"
    assert sink.kinds() == ["fire"]


# ---------------------------------------------------------------------------
# host rules
# ---------------------------------------------------------------------------


async def test_disk_wal_notify_alerts_fire_and_clear_after_two_checks(
    sessionmaker: async_sessionmaker[AsyncSession], manager: AlertManager, sink: FakeSink
) -> None:
    bad = HostFacts(
        disk_total_bytes=1000,
        disk_free_bytes=100,
        wal_bytes=300 * 1024 * 1024,
        failed_notifications=2,
    )
    good = HostFacts(
        disk_total_bytes=1000, disk_free_bytes=900, wal_bytes=0, failed_notifications=0
    )
    await play(sessionmaker, manager, rule_input(T0, host=bad))
    assert await states(sessionmaker) == {
        ("db_wal_large", "host"): "firing",
        ("disk_low", "host"): "firing",
        ("notify_failed", "host"): "firing",
    }
    assert all(row.severity == "warning" for row in await all_alerts(sessionmaker))
    await play(sessionmaker, manager, rule_input(T0 + 60, host=good))
    assert set((await states(sessionmaker)).values()) == {"firing"}
    await play(sessionmaker, manager, rule_input(T0 + 120, host=good))
    assert set((await states(sessionmaker)).values()) == {"resolved"}
    assert sink.count("fire") == 3
    assert sink.count("resolve") == 3


async def test_a_round_without_host_facts_leaves_host_alerts_alone(
    sessionmaker: async_sessionmaker[AsyncSession], manager: AlertManager
) -> None:
    await play(sessionmaker, manager, rule_input(T0, host=HostFacts(wal_bytes=300 * 1024 * 1024)))
    await play(sessionmaker, manager, rule_input(T0 + 60, host=None))
    assert await states(sessionmaker) == {("db_wal_large", "host"): "firing"}


async def test_backup_failed_clears_with_the_next_good_backup(
    sessionmaker: async_sessionmaker[AsyncSession], manager: AlertManager, sink: FakeSink
) -> None:
    failed = HostFacts(last_backup_status="failed", last_backup_kind="hourly")
    await play(sessionmaker, manager, rule_input(T0, host=failed))
    await play(
        sessionmaker, manager, rule_input(T0 + 60, host=HostFacts(last_backup_status="running"))
    )
    assert (await only_alert(sessionmaker)).state == "firing"  # unknown: neither raised nor cleared
    await play(sessionmaker, manager, rule_input(T0 + 120, host=HostFacts(last_backup_status="ok")))
    assert (await only_alert(sessionmaker)).state == "resolved"
    assert sink.kinds() == ["fire", "resolve"]


async def test_backup_stale_is_critical_repeats_until_an_upload_and_resolves_on_it(
    sessionmaker: async_sessionmaker[AsyncSession], manager: AlertManager, sink: FakeSink
) -> None:
    uploaded = T0 - 3 * HOUR  # the last upload; the alert needs "more than 3 h"
    stale = HostFacts(last_backup_uploaded_at=uploaded)
    await play(sessionmaker, manager, rule_input(T0, host=stale))
    assert await all_alerts(sessionmaker) == []  # exactly 3 h
    await play(sessionmaker, manager, rule_input(T0 + 1, host=stale))
    row = await only_alert(sessionmaker)
    assert (row.rule, row.severity, row.state) == ("backup_stale", "critical", "firing")
    await play(sessionmaker, manager, rule_input(T0 + 1 + 2 * HOUR, host=stale))
    assert sink.kinds() == ["fire", "repeat"]
    fresh = HostFacts(last_backup_uploaded_at=T0 + 2 * HOUR + 100)
    await play(sessionmaker, manager, rule_input(T0 + 2 * HOUR + 200, host=fresh))
    assert (await only_alert(sessionmaker)).state == "resolved"
    assert sink.kinds() == ["fire", "repeat", "resolve"]


async def test_a_fresh_install_does_not_start_with_a_stale_backup_alert(
    sessionmaker: async_sessionmaker[AsyncSession], manager: AlertManager
) -> None:
    host = HostFacts(backup_baseline_at=T0)
    await play(sessionmaker, manager, rule_input(T0 + HOUR, host=host))
    assert await all_alerts(sessionmaker) == []
    await play(sessionmaker, manager, rule_input(T0 + 3 * HOUR + 1, host=host))
    assert (await only_alert(sessionmaker)).rule == "backup_stale"


# ---------------------------------------------------------------------------
# thresholds from settings reach the lifecycle
# ---------------------------------------------------------------------------


async def test_custom_thresholds_change_when_alerts_fire(
    sessionmaker: async_sessionmaker[AsyncSession], manager: AlertManager
) -> None:
    th = Thresholds.from_values({"alerts.api_down_polls": 5, "alerts.clear_checks": 1})
    for offset, streak in ((0, 3), (60, 4)):
        await play(
            sessionmaker,
            manager,
            rule_input(T0 + offset, nodes=(node(1, fast_fail_streak=streak),)),
            th,
        )
    assert await all_alerts(sessionmaker) == []
    await play(
        sessionmaker, manager, rule_input(T0 + 120, nodes=(node(1, fast_fail_streak=5),)), th
    )
    assert (await only_alert(sessionmaker)).state == "firing"
    await play(
        sessionmaker, manager, rule_input(T0 + 180, nodes=(node(1, fast_fail_streak=0),)), th
    )
    assert (await only_alert(sessionmaker)).state == "resolved"  # one success is enough here


# ---------------------------------------------------------------------------
# a full round
# ---------------------------------------------------------------------------


def busy_input(now: int) -> RuleInput:
    nodes = (
        node(
            1,
            fast_fail_streak=9,
            ssh_reachable=False,
            ready=False,
            version="3.5.10",
            clock_skew_s=75.0,
            connections=900,
            max_connections=1000,
            censorship_domains=frozenset({"other.org"}),
            mirror_ips_seen=frozenset({"10.0.0.5"}),
        ),
        node(2),
    )
    entries = (
        entry(1, 1, tls_domain="www.example.com"),
        entry(2, 1, kind="mirror", mirror_source_ip="10.0.0.5", label="Зеркало"),
    )
    host = HostFacts(
        disk_total_bytes=100,
        disk_free_bytes=1,
        wal_bytes=10 * 1024**3,
        last_backup_status="failed",
        last_backup_uploaded_at=now - 9 * HOUR,
        failed_notifications=3,
    )
    return rule_input(
        now,
        nodes=nodes,
        entries=entries,
        episodes=(episode(3, username="vasya"),),
        host=host,
        pinned="3.5.11",
    )


async def test_a_full_round_fires_every_rule_once_and_replays_idempotently(
    sessionmaker: async_sessionmaker[AsyncSession], sink: FakeSink
) -> None:
    await play(sessionmaker, AlertManager(sink), busy_input(T0))
    # version_drift and node_not_ready wait for their 10 and 5 minutes
    assert {row.rule for row in await all_alerts(sessionmaker) if row.state == "firing"} == {
        "node_api_down",
        "node_unreachable",
        "node_clock_skew",
        "node_conn_capacity",
        "entry_sni_missing",
        "proxy_protocol_misconfig",
        "device_over",
        "disk_low",
        "db_wal_large",
        "backup_failed",
        "backup_stale",
        "notify_failed",
    }
    assert {row.rule for row in await all_alerts(sessionmaker) if row.state == "pending"} == {
        "node_not_ready",
        "version_drift",
    }
    await play(sessionmaker, AlertManager(sink), busy_input(T0 + 600))
    rows = await all_alerts(sessionmaker)
    assert {row.rule for row in rows if row.state == "pending"} == set()
    # 14 rules, but entry_sni_missing fires for both entry points of the node
    assert len(rows) == 15
    assert len({(row.rule, row.subject_key) for row in rows}) == 15
    assert sink.count("fire") == 14  # device_over is silent
    sink.assert_no_duplicate_keys()
    # a replay of the same round at the same instant changes nothing
    before = snapshot(rows)
    report = await play(sessionmaker, AlertManager(sink), busy_input(T0 + 600))
    assert report.messages == ()
    assert snapshot(await all_alerts(sessionmaker)) == before


async def test_no_stored_alert_text_contains_secret_material(
    sessionmaker: async_sessionmaker[AsyncSession], sink: FakeSink
) -> None:
    await play(sessionmaker, AlertManager(sink), busy_input(T0))
    await play(sessionmaker, AlertManager(sink), busy_input(T0 + 600))
    hex32 = re.compile(r"[0-9a-fA-F]{32}")
    for row in await all_alerts(sessionmaker):
        text = f"{row.title}|{row.details_json}"
        assert hex32.search(text) is None, row.rule
        assert "***" not in text, row.rule  # nothing had to be masked: the rules are clean
    for call in sink.calls:
        assert hex32.search(call.title) is None
