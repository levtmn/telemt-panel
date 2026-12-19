"""``AlertManager`` against a real temporary SQLite database (design 9.4 lifecycle, 8.2 keys).

Every round runs in its own ``write_tx`` like the worker's, with an in-memory sink that records
(and does not deduplicate) the messages. Time is an explicit integer.
"""

from __future__ import annotations

import asyncio
import json
import random
from itertools import pairwise
from typing import Any

import pytest
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from mtpanel.db.engine import read_session, write_tx
from mtpanel.db.enums import AlertState
from mtpanel.db.models.alerts import Alert
from mtpanel.domain import alerts as alerts_module
from mtpanel.domain.alerts import (
    AlertEvent,
    AlertManager,
    EvaluationReport,
    LifecyclePolicy,
    SentMessage,
    ack,
    mute,
    open_alerts,
)
from mtpanel.domain.alerts_rules import SuppressReason
from tests.unit.test_alerts_support import (
    CRIT,
    FAKE_LINK,
    FAKE_SECRET,
    HOUR,
    MIN,
    T0,
    WARN,
    Call,
    FailingSink,
    FakeSink,
    all_alerts,
    clear,
    make_finding,
    met,
    only_alert,
    run_round,
    snapshot,
    undecided,
)

COOLDOWN = 30 * MIN
REPEAT = 2 * HOUR


@pytest.fixture
def sink() -> FakeSink:
    return FakeSink()


@pytest.fixture
def manager(sink: FakeSink) -> AlertManager:
    return AlertManager(sink)


# ---------------------------------------------------------------------------
# opening and firing
# ---------------------------------------------------------------------------


async def test_first_firing_creates_the_row_and_announces_it(
    sessionmaker: async_sessionmaker[AsyncSession], manager: AlertManager, sink: FakeSink
) -> None:
    finding = met(
        rule="node_api_down",
        subject="node:1",
        severity=CRIT,
        title="Узел «fra-1»: API telemt не отвечает",
        details={"node": "fra-1", "fail_streak": 3},
    )
    report = await run_round(sessionmaker, manager, [finding], T0)
    row = await only_alert(sessionmaker)
    assert row.rule == "node_api_down"
    assert row.subject_key == "node:1"
    assert row.severity == "critical"
    assert row.state == "firing"
    assert row.title == "Узел «fra-1»: API telemt не отвечает"
    assert row.details_json == '{"node":"fra-1","fail_streak":3}'
    assert (row.first_at, row.last_at, row.fired_at) == (T0, T0, T0)
    assert (row.resolved_at, row.ok_streak, row.transitions) == (None, 0, 1)
    assert (row.last_notified_at, row.notify_count) == (T0, 1)
    assert (row.acked_at, row.muted_until, row.tg_message_id) == (None, None, None)
    assert report.events == (AlertEvent(row.id, "node_api_down", "node:1", "fired", "critical"),)
    assert report.messages == (SentMessage(row.id, "node_api_down", "node:1", "fire", None),)
    assert sink.calls == [
        Call(
            "fire",
            row.id,
            None,
            f"alert:{row.id}:fire",
            "critical",
            "firing",
            "Узел «fra-1»: API telemt не отвечает",
            None,
        )
    ]


async def test_report_counts_events(
    sessionmaker: async_sessionmaker[AsyncSession], manager: AlertManager
) -> None:
    report = await run_round(
        sessionmaker,
        manager,
        [met(subject="node:1"), met(subject="node:2"), met(subject="node:3", pending=60)],
        T0,
    )
    assert report.count("fired") == 2
    assert report.count("opened") == 1
    assert report.count("resolved") == 0
    assert isinstance(report, EvaluationReport)


async def test_messages_are_sent_in_a_deterministic_order(
    sessionmaker: async_sessionmaker[AsyncSession], manager: AlertManager, sink: FakeSink
) -> None:
    findings = [
        met(rule="node_not_ready", subject="node:2"),
        met(rule="node_api_down", subject="node:3"),
        met(rule="node_api_down", subject="node:1"),
    ]
    await run_round(sessionmaker, manager, findings, T0)
    rows = {row.id: (row.rule, row.subject_key) for row in await all_alerts(sessionmaker)}
    assert [rows[call.alert_id] for call in sink.calls] == [
        ("node_api_down", "node:1"),
        ("node_api_down", "node:3"),
        ("node_not_ready", "node:2"),
    ]


async def test_pending_alert_fires_when_the_wait_is_over(
    sessionmaker: async_sessionmaker[AsyncSession], manager: AlertManager, sink: FakeSink
) -> None:
    finding = met(rule="node_not_ready", subject="node:1", severity=WARN, pending=300)
    report = await run_round(sessionmaker, manager, [finding], T0)
    row = await only_alert(sessionmaker)
    assert row.state == "pending"
    assert (row.first_at, row.fired_at, row.transitions) == (T0, None, 0)
    assert report.count("opened") == 1
    for offset in (60, 120, 299):
        await run_round(sessionmaker, manager, [finding], T0 + offset)
        row = await only_alert(sessionmaker)
        assert row.state == "pending"
        assert row.last_at == T0 + offset
    assert sink.calls == []
    report = await run_round(sessionmaker, manager, [finding], T0 + 300)
    row = await only_alert(sessionmaker)
    assert row.state == "firing"
    assert (row.first_at, row.fired_at, row.last_at) == (T0, T0 + 300, T0 + 300)
    assert row.transitions == 1
    assert row.notify_count == 1
    assert sink.kinds() == ["fire"]
    assert report.count("fired") == 1


async def test_pending_alert_that_clears_leaves_no_trace(
    sessionmaker: async_sessionmaker[AsyncSession], manager: AlertManager, sink: FakeSink
) -> None:
    await run_round(sessionmaker, manager, [met(pending=300)], T0)
    report = await run_round(sessionmaker, manager, [clear(pending=300)], T0 + 60)
    assert await all_alerts(sessionmaker) == []
    assert report.count("dropped") == 1
    # The next occurrence starts a new observation window.
    await run_round(sessionmaker, manager, [met(pending=300)], T0 + 120)
    row = await only_alert(sessionmaker)
    assert (row.state, row.first_at) == ("pending", T0 + 120)
    assert sink.calls == []


async def test_undecided_leaves_a_pending_alert_alone(
    sessionmaker: async_sessionmaker[AsyncSession], manager: AlertManager
) -> None:
    await run_round(sessionmaker, manager, [met(pending=300)], T0)
    before = snapshot(await all_alerts(sessionmaker))
    await run_round(sessionmaker, manager, [undecided(pending=300)], T0 + 60)
    assert snapshot(await all_alerts(sessionmaker)) == before


async def test_nothing_is_opened_for_a_clear_or_undecided_finding(
    sessionmaker: async_sessionmaker[AsyncSession], manager: AlertManager
) -> None:
    report = await run_round(
        sessionmaker, manager, [clear(subject="node:1"), undecided(subject="node:2")], T0
    )
    assert await all_alerts(sessionmaker) == []
    assert report == EvaluationReport()


async def test_empty_round_is_a_no_op(
    sessionmaker: async_sessionmaker[AsyncSession], manager: AlertManager
) -> None:
    assert await run_round(sessionmaker, manager, [], T0) == EvaluationReport()
    assert await run_round(sessionmaker, manager, [], T0, covered=()) == EvaluationReport()


async def test_firing_alert_refreshes_title_details_and_last_seen(
    sessionmaker: async_sessionmaker[AsyncSession], manager: AlertManager, sink: FakeSink
) -> None:
    await run_round(sessionmaker, manager, [met(title="одно", details={"n": 1})], T0)
    await run_round(sessionmaker, manager, [met(title="другое", details={"n": 2})], T0 + 60)
    row = await only_alert(sessionmaker)
    assert (row.title, row.details_json, row.last_at) == ("другое", '{"n":2}', T0 + 60)
    assert row.first_at == T0
    assert sink.kinds() == ["fire"]


async def test_clear_evaluation_keeps_the_last_title_and_details(
    sessionmaker: async_sessionmaker[AsyncSession], manager: AlertManager
) -> None:
    await run_round(sessionmaker, manager, [met(title="плохо", details={"n": 1})], T0)
    await run_round(sessionmaker, manager, [clear(title="хорошо", details={"n": 0})], T0 + 60)
    row = await only_alert(sessionmaker)
    assert (row.title, row.details_json) == ("плохо", '{"n":1}')


# ---------------------------------------------------------------------------
# restart idempotence
# ---------------------------------------------------------------------------


async def test_restart_replaying_a_round_changes_nothing_and_sends_nothing(
    sessionmaker: async_sessionmaker[AsyncSession], sink: FakeSink
) -> None:
    findings = [
        met(),
        met(rule="node_not_ready", subject="node:2", severity=WARN, pending=300),
        met(rule="device_over", subject="user:3", severity=WARN),
    ]
    await run_round(sessionmaker, AlertManager(sink), findings, T0)
    first = snapshot(await all_alerts(sessionmaker))
    for _ in range(3):  # each "restart" builds a new manager on a new session
        report = await run_round(sessionmaker, AlertManager(sink), findings, T0)
        assert report.events == ()
        assert report.messages == ()
        assert snapshot(await all_alerts(sessionmaker)) == first
    assert sink.kinds() == ["fire"]  # the pending one waits, the silent one never speaks
    sink.assert_no_duplicate_keys()


async def test_a_restart_in_the_middle_of_a_wait_still_fires_on_time(
    sessionmaker: async_sessionmaker[AsyncSession], sink: FakeSink
) -> None:
    finding = met(rule="node_not_ready", severity=WARN, pending=300)
    await run_round(sessionmaker, AlertManager(sink), [finding], T0)
    await run_round(sessionmaker, AlertManager(sink), [finding], T0 + 299)
    assert sink.calls == []
    await run_round(sessionmaker, AlertManager(sink), [finding], T0 + 300)
    await run_round(sessionmaker, AlertManager(sink), [finding], T0 + 300)
    assert sink.kinds() == ["fire"]


async def test_later_rounds_of_the_same_condition_only_move_last_seen(
    sessionmaker: async_sessionmaker[AsyncSession], manager: AlertManager, sink: FakeSink
) -> None:
    finding = met(severity=WARN)
    await run_round(sessionmaker, manager, [finding], T0)
    before = await only_alert(sessionmaker)
    for offset in range(60, 3600, 60):
        await run_round(sessionmaker, manager, [finding], T0 + offset)
    row = await only_alert(sessionmaker)
    assert row.last_at == T0 + 3540
    assert (row.id, row.first_at, row.fired_at, row.transitions) == (
        before.id,
        T0,
        T0,
        1,
    )
    assert sink.kinds() == ["fire"]  # a warning is never repeated


# ---------------------------------------------------------------------------
# concurrency
# ---------------------------------------------------------------------------


async def test_concurrent_rounds_open_one_alert_and_send_one_message(
    sessionmaker: async_sessionmaker[AsyncSession], sink: FakeSink
) -> None:
    findings = [met(), met(rule="node_not_ready", subject="node:2", severity=WARN, pending=0)]
    await asyncio.gather(
        *(run_round(sessionmaker, AlertManager(sink), findings, T0) for _ in range(8))
    )
    rows = await all_alerts(sessionmaker)
    assert sorted((row.rule, row.subject_key) for row in rows) == [
        ("node_api_down", "node:1"),
        ("node_not_ready", "node:2"),
    ]
    assert sink.count("fire") == 2
    sink.assert_no_duplicate_keys()
    assert all(row.transitions == 1 and row.notify_count == 1 for row in rows)


async def test_concurrent_rounds_at_different_times_stay_consistent(
    sessionmaker: async_sessionmaker[AsyncSession], sink: FakeSink
) -> None:
    finding = met()
    await asyncio.gather(
        *(run_round(sessionmaker, AlertManager(sink), [finding], T0 + 60 * i) for i in range(6))
    )
    row = await only_alert(sessionmaker)
    assert row.state == "firing"
    assert sink.kinds() == ["fire"]
    assert T0 <= row.first_at <= row.last_at <= T0 + 300


async def test_unique_index_race_continues_from_the_row_the_other_writer_made(
    sessionmaker: async_sessionmaker[AsyncSession],
    sink: FakeSink,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    finding = met(severity=CRIT)
    await run_round(sessionmaker, AlertManager(sink), [finding], T0)
    first = await only_alert(sessionmaker)

    async def stale_snapshot(session: AsyncSession, rules: Any) -> dict[Any, Alert]:
        return {}  # as if the other writer's row had been committed after this load

    monkeypatch.setattr(alerts_module, "_load_open", stale_snapshot)
    report = await run_round(sessionmaker, AlertManager(sink), [finding], T0 + 60)
    monkeypatch.undo()

    row = await only_alert(sessionmaker)  # still exactly one row
    assert row.id == first.id
    assert row.last_at == T0 + 60
    assert sink.kinds() == ["fire"]  # the refused insert must not leak a second fire message
    assert report.messages == ()


async def test_unique_index_race_with_a_pending_row_promotes_it_once(
    sessionmaker: async_sessionmaker[AsyncSession],
    sink: FakeSink,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    pending_finding = met(severity=WARN, pending=300)
    await run_round(sessionmaker, AlertManager(sink), [pending_finding], T0)

    async def stale_snapshot(session: AsyncSession, rules: Any) -> dict[Any, Alert]:
        return {}

    monkeypatch.setattr(alerts_module, "_load_open", stale_snapshot)
    # The stale view would open a *new* pending row; the index refuses it and the existing
    # pending row is continued instead (its own wait is what counts).
    await run_round(sessionmaker, AlertManager(sink), [pending_finding], T0 + 400)
    monkeypatch.undo()
    row = await only_alert(sessionmaker)
    assert row.state == "firing"
    assert row.first_at == T0
    assert sink.kinds() == ["fire"]


async def test_insert_failure_other_than_the_open_index_propagates(
    sessionmaker: async_sessionmaker[AsyncSession],
    sink: FakeSink,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    real_new_row = alerts_module._new_row

    def broken_row(*args: Any, **kwargs: Any) -> Alert:
        row = real_new_row(*args, **kwargs)
        row.severity = "bogus"  # violates the severity CHECK constraint: a bug, not a race
        return row

    monkeypatch.setattr(alerts_module, "_new_row", broken_row)
    with pytest.raises(IntegrityError, match="CHECK constraint failed"):
        await run_round(sessionmaker, AlertManager(sink), [met()], T0)
    monkeypatch.undo()
    assert await all_alerts(sessionmaker) == []
    assert sink.calls == []


# ---------------------------------------------------------------------------
# clearing and resolving
# ---------------------------------------------------------------------------


async def test_two_clear_checks_resolve_the_alert_and_announce_it(
    sessionmaker: async_sessionmaker[AsyncSession], manager: AlertManager, sink: FakeSink
) -> None:
    await run_round(sessionmaker, manager, [met()], T0)
    report = await run_round(sessionmaker, manager, [clear()], T0 + 60)
    row = await only_alert(sessionmaker)
    assert (row.state, row.ok_streak, row.resolved_at) == ("firing", 1, None)
    assert report.messages == ()
    report = await run_round(sessionmaker, manager, [clear()], T0 + 120)
    row = await only_alert(sessionmaker)
    assert row.state == "resolved"
    assert (row.ok_streak, row.resolved_at, row.transitions) == (2, T0 + 120, 2)
    assert row.last_at == T0  # when the condition was last seen
    assert row.last_notified_at == T0 + 120
    assert sink.kinds() == ["fire", "resolve"]
    assert sink.calls[1].key == f"alert:{row.id}:resolve"
    assert sink.calls[1].state == "resolved"
    assert report.count("resolved") == 1
    sink.assert_no_duplicate_keys()


async def test_a_return_of_the_condition_resets_the_clear_streak(
    sessionmaker: async_sessionmaker[AsyncSession], manager: AlertManager, sink: FakeSink
) -> None:
    await run_round(sessionmaker, manager, [met()], T0)
    await run_round(sessionmaker, manager, [clear()], T0 + 60)
    await run_round(sessionmaker, manager, [met()], T0 + 120)
    assert (await only_alert(sessionmaker)).ok_streak == 0
    await run_round(sessionmaker, manager, [clear()], T0 + 180)
    row = await only_alert(sessionmaker)
    assert (row.state, row.ok_streak) == ("firing", 1)
    assert sink.kinds() == ["fire"]


async def test_undecided_does_not_count_as_a_clear_check(
    sessionmaker: async_sessionmaker[AsyncSession], manager: AlertManager, sink: FakeSink
) -> None:
    await run_round(sessionmaker, manager, [met()], T0)
    await run_round(sessionmaker, manager, [clear()], T0 + 60)
    await run_round(sessionmaker, manager, [undecided()], T0 + 120)
    assert (await only_alert(sessionmaker)).ok_streak == 0
    await run_round(sessionmaker, manager, [clear()], T0 + 180)
    assert (await only_alert(sessionmaker)).state == "firing"
    await run_round(sessionmaker, manager, [clear()], T0 + 240)
    assert (await only_alert(sessionmaker)).state == "resolved"
    assert sink.kinds() == ["fire", "resolve"]


async def test_clear_time_keeps_the_alert_open_until_it_has_elapsed(
    sessionmaker: async_sessionmaker[AsyncSession], manager: AlertManager, sink: FakeSink
) -> None:
    finding = met(rule="node_not_ready", severity=WARN)
    ok = clear(rule="node_not_ready", severity=WARN, clear_checks=1, clear_after=120)
    await run_round(sessionmaker, manager, [finding], T0)
    await run_round(sessionmaker, manager, [ok], T0 + 60)
    await run_round(sessionmaker, manager, [ok], T0 + 119)
    row = await only_alert(sessionmaker)
    assert (row.state, row.ok_streak) == ("firing", 2)
    await run_round(sessionmaker, manager, [ok], T0 + 120)  # exactly 2 min after the last bad
    assert (await only_alert(sessionmaker)).state == "resolved"
    assert sink.kinds() == ["fire", "resolve"]


async def test_clear_checks_come_from_the_finding(
    sessionmaker: async_sessionmaker[AsyncSession], manager: AlertManager, sink: FakeSink
) -> None:
    await run_round(sessionmaker, manager, [met()], T0)
    await run_round(sessionmaker, manager, [clear(clear_checks=1)], T0 + 60)
    assert (await only_alert(sessionmaker)).state == "resolved"
    assert sink.kinds() == ["fire", "resolve"]


async def test_resolved_alert_is_not_touched_by_clear_evaluations(
    sessionmaker: async_sessionmaker[AsyncSession], manager: AlertManager, sink: FakeSink
) -> None:
    await run_round(sessionmaker, manager, [met()], T0)
    await run_round(sessionmaker, manager, [clear(clear_checks=1)], T0 + 60)
    resolved = snapshot(await all_alerts(sessionmaker))
    for offset in (120, 180, 240):
        await run_round(sessionmaker, manager, [clear()], T0 + offset)
        await run_round(sessionmaker, manager, [undecided()], T0 + offset)
    assert snapshot(await all_alerts(sessionmaker)) == resolved
    assert sink.kinds() == ["fire", "resolve"]


# ---------------------------------------------------------------------------
# cooldown and flapping
# ---------------------------------------------------------------------------


async def test_refiring_inside_the_cooldown_opens_a_new_row_whose_fire_is_held_back(
    sessionmaker: async_sessionmaker[AsyncSession], manager: AlertManager, sink: FakeSink
) -> None:
    sink.tg_id_on_fire = "777"
    await run_round(sessionmaker, manager, [met()], T0)
    await run_round(sessionmaker, manager, [clear(clear_checks=1)], T0 + 60)  # resolved at +60
    report = await run_round(sessionmaker, manager, [met()], T0 + 60 + COOLDOWN - 1)
    first, second = await all_alerts(sessionmaker)
    # the old row keeps its story: fired once, resolved once (its resolve message is spent)
    assert (first.state, first.transitions, first.resolved_at) == ("resolved", 2, T0 + 60)
    assert first.tg_message_id == "777"
    # the new incident is a row of its own, firing but not announced yet
    assert (second.state, second.transitions) == ("firing", 1)
    assert (second.first_at, second.fired_at) == (T0 + 60 + COOLDOWN - 1,) * 2
    assert (second.notify_count, second.tg_message_id) == (0, None)
    assert second.last_notified_at == T0 + 60  # the last message about the subject, carried over
    assert report.count("fired") == 1
    assert report.messages == ()
    assert sink.kinds() == ["fire", "resolve"]  # nothing new yet
    # one second later a cooldown has passed since that last message: the fire goes out
    report = await run_round(sessionmaker, manager, [met()], T0 + 60 + COOLDOWN)
    second = (await all_alerts(sessionmaker))[1]
    assert (second.notify_count, second.last_notified_at) == (1, T0 + 60 + COOLDOWN)
    assert report.messages == (SentMessage(second.id, "node_api_down", "node:1", "fire", None),)
    assert sink.keys == [
        f"alert:{first.id}:fire",
        f"alert:{first.id}:resolve",
        f"alert:{second.id}:fire",
    ]
    sink.assert_no_duplicate_keys()


async def test_an_alert_that_returns_and_stays_is_announced_after_all(
    sessionmaker: async_sessionmaker[AsyncSession], manager: AlertManager, sink: FakeSink
) -> None:
    """The admin got "resolved"; a node that is down again must not stay unannounced."""
    finding = met(severity=CRIT)
    await run_round(sessionmaker, manager, [finding], T0)
    await run_round(sessionmaker, manager, [clear(clear_checks=1)], T0 + 300)  # "resolved" sent
    for offset in range(360, 300 + COOLDOWN, 60):  # back at +6 min, then every minute
        await run_round(sessionmaker, manager, [finding], T0 + offset)
    assert sink.kinds() == ["fire", "resolve"]
    await run_round(sessionmaker, manager, [finding], T0 + 300 + COOLDOWN)
    assert sink.kinds() == ["fire", "resolve", "fire"]
    first, second = await all_alerts(sessionmaker)
    assert sink.calls[2].alert_id == second.id
    # from here on it is an ordinary critical alert: repeats until acknowledged, then a resolve
    await run_round(sessionmaker, manager, [finding], T0 + 300 + COOLDOWN + REPEAT)
    assert sink.kinds() == ["fire", "resolve", "fire", "repeat"]
    await run_round(
        sessionmaker, manager, [clear(clear_checks=1)], T0 + 300 + COOLDOWN + REPEAT + 60
    )
    assert sink.kinds() == ["fire", "resolve", "fire", "repeat", "resolve"]
    assert sink.calls[-1].key == f"alert:{second.id}:resolve"
    assert first.id != second.id
    sink.assert_no_duplicate_keys()


async def test_a_blip_inside_the_cooldown_is_never_announced_and_reuses_its_row(
    sessionmaker: async_sessionmaker[AsyncSession], manager: AlertManager, sink: FakeSink
) -> None:
    await run_round(sessionmaker, manager, [met()], T0)
    await run_round(sessionmaker, manager, [clear(clear_checks=1)], T0 + 60)
    await run_round(sessionmaker, manager, [met()], T0 + 120)  # new row, held back
    await run_round(sessionmaker, manager, [clear(clear_checks=1)], T0 + 180)  # gone again
    first, second = await all_alerts(sessionmaker)
    assert (second.state, second.notify_count, second.transitions) == ("resolved", 0, 2)
    assert sink.kinds() == ["fire", "resolve"]  # no resolve for something never announced
    await run_round(sessionmaker, manager, [met()], T0 + 240)  # back: the blip row is reused
    rows = await all_alerts(sessionmaker)
    assert [row.id for row in rows] == [first.id, second.id]
    assert (rows[1].state, rows[1].transitions, rows[1].resolved_at) == ("firing", 3, None)
    assert sink.kinds() == ["fire", "resolve"]


async def test_refiring_after_the_cooldown_is_a_new_alert_with_new_messages(
    sessionmaker: async_sessionmaker[AsyncSession], manager: AlertManager, sink: FakeSink
) -> None:
    await run_round(sessionmaker, manager, [met()], T0)
    await run_round(sessionmaker, manager, [clear(clear_checks=1)], T0 + 60)
    await run_round(sessionmaker, manager, [met()], T0 + 60 + COOLDOWN)  # exactly 30 minutes
    rows = await all_alerts(sessionmaker)
    assert [row.state for row in rows] == ["resolved", "firing"]
    assert rows[0].id != rows[1].id
    assert (rows[1].first_at, rows[1].transitions, rows[1].tg_message_id) == (
        T0 + 60 + COOLDOWN,
        1,
        None,
    )
    assert sink.kinds() == ["fire", "resolve", "fire"]
    assert sink.keys == [
        f"alert:{rows[0].id}:fire",
        f"alert:{rows[0].id}:resolve",
        f"alert:{rows[1].id}:fire",
    ]


async def test_cooldown_is_measured_from_the_latest_resolution(
    sessionmaker: async_sessionmaker[AsyncSession], manager: AlertManager, sink: FakeSink
) -> None:
    await run_round(sessionmaker, manager, [met()], T0)
    await run_round(sessionmaker, manager, [clear(clear_checks=1)], T0 + 60)  # "resolved" sent
    await run_round(sessionmaker, manager, [met()], T0 + 1000)  # a new, held back row
    await run_round(sessionmaker, manager, [clear(clear_checks=1)], T0 + 1060)  # silent
    # 1740 s after the first resolution but only 740 s after the latest one: the second row is
    # reopened (its resolution was silent) instead of a third one being started ...
    await run_round(sessionmaker, manager, [met()], T0 + 1800)
    rows = await all_alerts(sessionmaker)
    assert len(rows) == 2
    assert (rows[1].state, rows[1].transitions) == ("firing", 3)
    # ... and it is still held back: the last message was the resolve at T0 + 60.
    assert sink.kinds() == ["fire", "resolve"]
    await run_round(sessionmaker, manager, [met()], T0 + 60 + COOLDOWN)
    assert sink.kinds() == ["fire", "resolve", "fire"]


async def test_flapping_alert_yields_one_fire_and_one_resolve_message(
    sessionmaker: async_sessionmaker[AsyncSession], manager: AlertManager, sink: FakeSink
) -> None:
    ok = clear(clear_checks=1)
    schedule = [
        (0, met()),  # transition 1: fired
        (60, ok),  # 2: resolved
        (120, met()),  # 3: fired again
        (180, ok),  # 4: resolved again
        (240, met()),  # 5: fired again
    ]
    for offset, finding in schedule:
        await run_round(sessionmaker, manager, [finding], T0 + offset)
    rows = await all_alerts(sessionmaker)
    assert sum(row.transitions for row in rows) == 5  # all flips are counted for the digest
    assert [row.state for row in rows] == ["resolved", "firing"]
    assert sink.count("fire") == 1
    assert sink.count("resolve") == 1
    assert sink.kinds() == ["fire", "resolve"]
    sink.assert_no_duplicate_keys()


async def test_long_flapping_sends_at_most_one_fire_and_one_resolve_per_cooldown(
    sessionmaker: async_sessionmaker[AsyncSession], manager: AlertManager, sink: FakeSink
) -> None:
    ok = clear(clear_checks=1)
    now = T0
    at: list[tuple[int, str]] = []  # (time, kind) of every message

    async def play(finding: Any, when: int) -> None:
        before = len(sink.calls)
        await run_round(sessionmaker, manager, [finding], when)
        at.extend((when, call.kind) for call in sink.calls[before:])

    for _ in range(20):  # 20 flaps, each phase 5 minutes
        await play(met(severity=WARN), now)
        await play(ok, now + 5 * MIN)
        now += 10 * MIN
    rows = await all_alerts(sessionmaker)
    assert sum(row.transitions for row in rows) == 40  # nothing is lost to the digest
    for kind in ("fire", "resolve"):
        times = [when for when, k in at if k == kind]
        assert len(times) >= 2
        assert all(b - a >= COOLDOWN for a, b in pairwise(times)), kind
    assert sink.count("fire") < 20 // 2  # the flapping is aggregated, not repeated
    assert sink.count("repeat") == 0
    sink.assert_no_duplicate_keys()


async def test_flapping_alert_with_a_wait_judges_the_wait_again(
    sessionmaker: async_sessionmaker[AsyncSession], manager: AlertManager, sink: FakeSink
) -> None:
    finding = met(rule="node_not_ready", severity=WARN, pending=300)
    ok = clear(rule="node_not_ready", severity=WARN, pending=300, clear_checks=1)
    await run_round(sessionmaker, manager, [finding], T0)
    await run_round(sessionmaker, manager, [finding], T0 + 300)  # fires
    await run_round(sessionmaker, manager, [ok], T0 + 360)  # resolved, announced
    await run_round(sessionmaker, manager, [finding], T0 + 420)  # not ready again: pending
    first, second = await all_alerts(sessionmaker)
    assert (second.state, second.first_at, second.transitions) == ("pending", T0 + 420, 0)
    await run_round(sessionmaker, manager, [ok], T0 + 480)  # a short blip: no trace
    assert [row.id for row in await all_alerts(sessionmaker)] == [first.id]
    await run_round(sessionmaker, manager, [finding], T0 + 540)
    await run_round(sessionmaker, manager, [finding], T0 + 540 + 300)  # the wait is over
    second = (await all_alerts(sessionmaker))[1]
    assert (second.state, second.notify_count) == ("firing", 0)  # held back: 360 + 1800
    assert sink.kinds() == ["fire", "resolve"]
    await run_round(sessionmaker, manager, [finding], T0 + 360 + COOLDOWN)
    assert sink.kinds() == ["fire", "resolve", "fire"]


async def test_a_return_at_a_higher_severity_is_not_held_back(
    sessionmaker: async_sessionmaker[AsyncSession], manager: AlertManager, sink: FakeSink
) -> None:
    await run_round(sessionmaker, manager, [met(severity=WARN)], T0)
    await run_round(sessionmaker, manager, [clear(clear_checks=1, severity=WARN)], T0 + 60)
    await run_round(sessionmaker, manager, [met(severity=CRIT)], T0 + 120)
    first, second = await all_alerts(sessionmaker)
    assert (second.severity, second.notify_count) == ("critical", 1)
    assert sink.kinds() == ["fire", "resolve", "fire"]
    assert sink.calls[2].alert_id == second.id
    assert sink.calls[2].key == f"alert:{second.id}:fire"
    assert first.severity == "warning"


async def test_a_held_back_alert_that_escalates_is_announced_at_once(
    sessionmaker: async_sessionmaker[AsyncSession], manager: AlertManager, sink: FakeSink
) -> None:
    rule = "node_clock_skew"
    await run_round(sessionmaker, manager, [met(rule=rule, severity=WARN)], T0)
    await run_round(sessionmaker, manager, [clear(rule=rule, clear_checks=1)], T0 + 60)
    await run_round(sessionmaker, manager, [met(rule=rule, severity=WARN)], T0 + 120)
    assert sink.kinds() == ["fire", "resolve"]
    await run_round(sessionmaker, manager, [met(rule=rule, severity=CRIT)], T0 + 180)
    assert sink.kinds() == ["fire", "resolve", "fire"]
    _, second = await all_alerts(sessionmaker)
    assert (second.severity, second.notify_count, second.last_notified_at) == (
        "critical",
        1,
        T0 + 180,
    )


async def test_a_row_resolved_while_muted_is_reopened_and_its_resolution_announced_later(
    sessionmaker: async_sessionmaker[AsyncSession], manager: AlertManager, sink: FakeSink
) -> None:
    await run_round(sessionmaker, manager, [met()], T0)
    row = await only_alert(sessionmaker)
    async with write_tx(sessionmaker) as session:
        await mute(session, row.id, 100, actor="admin:1", now=T0 + 10)  # until T0 + 110
    await run_round(sessionmaker, manager, [clear(clear_checks=1)], T0 + 60)  # silent resolution
    assert sink.kinds() == ["fire"]  # the admin still believes it is firing
    await run_round(sessionmaker, manager, [met()], T0 + 70)  # back inside the cooldown
    row = await only_alert(sessionmaker)  # the same row, because "resolved" was never announced
    assert (row.state, row.transitions) == ("firing", 3)
    await run_round(sessionmaker, manager, [clear(clear_checks=1)], T0 + 200)
    assert sink.kinds() == ["fire", "resolve"]  # the mute is over: this one is announced
    assert sink.calls[1].alert_id == row.id


# ---------------------------------------------------------------------------
# repeats, acknowledgement, mute (explicit instants)
# ---------------------------------------------------------------------------


async def test_unacknowledged_critical_alert_repeats_every_two_hours(
    sessionmaker: async_sessionmaker[AsyncSession], manager: AlertManager, sink: FakeSink
) -> None:
    finding = met(severity=CRIT)
    await run_round(sessionmaker, manager, [finding], T0)
    for offset in (60, HOUR, REPEAT - 1):
        await run_round(sessionmaker, manager, [finding], T0 + offset)
    assert sink.kinds() == ["fire"]
    await run_round(sessionmaker, manager, [finding], T0 + REPEAT)
    assert sink.kinds() == ["fire", "repeat"]
    await run_round(sessionmaker, manager, [finding], T0 + REPEAT + 60)
    await run_round(sessionmaker, manager, [finding], T0 + 2 * REPEAT - 1)
    assert sink.count("repeat") == 1
    await run_round(sessionmaker, manager, [finding], T0 + 2 * REPEAT)
    await run_round(sessionmaker, manager, [finding], T0 + 3 * REPEAT)
    row = await only_alert(sessionmaker)
    assert [call.repeat_no for call in sink.calls if call.kind == "repeat"] == [1, 2, 3]
    assert sink.keys == [
        f"alert:{row.id}:fire",
        f"alert:{row.id}:repeat:1",
        f"alert:{row.id}:repeat:2",
        f"alert:{row.id}:repeat:3",
    ]
    assert (row.notify_count, row.last_notified_at) == (4, T0 + 3 * REPEAT)
    sink.assert_no_duplicate_keys()


async def test_a_warning_is_never_repeated(
    sessionmaker: async_sessionmaker[AsyncSession], manager: AlertManager, sink: FakeSink
) -> None:
    finding = met(severity=WARN)
    await run_round(sessionmaker, manager, [finding], T0)
    for hours in (2, 4, 24, 100):
        await run_round(sessionmaker, manager, [finding], T0 + hours * HOUR)
    assert sink.kinds() == ["fire"]


async def test_acknowledged_alert_stops_repeating_but_still_resolves_with_a_message(
    sessionmaker: async_sessionmaker[AsyncSession], manager: AlertManager, sink: FakeSink
) -> None:
    finding = met(severity=CRIT)
    await run_round(sessionmaker, manager, [finding], T0)
    row = await only_alert(sessionmaker)
    async with write_tx(sessionmaker) as session:
        await ack(session, row.id, actor="admin:1", now=T0 + 600)
    for offset in (REPEAT, 2 * REPEAT, 10 * REPEAT):
        await run_round(sessionmaker, manager, [finding], T0 + offset)
    assert sink.kinds() == ["fire"]
    await run_round(sessionmaker, manager, [clear(clear_checks=1)], T0 + 10 * REPEAT + 60)
    assert sink.kinds() == ["fire", "resolve"]
    assert (await only_alert(sessionmaker)).acked_at == T0 + 600


async def test_mute_silences_repeats_until_it_expires_then_a_due_repeat_goes_out(
    sessionmaker: async_sessionmaker[AsyncSession], manager: AlertManager, sink: FakeSink
) -> None:
    finding = met(severity=CRIT)
    await run_round(sessionmaker, manager, [finding], T0)
    row = await only_alert(sessionmaker)
    async with write_tx(sessionmaker) as session:
        await mute(session, row.id, 3 * HOUR, actor="admin:1", now=T0 + HOUR)  # until T0 + 4 h
    await run_round(sessionmaker, manager, [finding], T0 + REPEAT)  # a repeat is due, muted
    await run_round(sessionmaker, manager, [finding], T0 + 4 * HOUR - 1)
    assert sink.kinds() == ["fire"]
    assert (await only_alert(sessionmaker)).muted_until == T0 + 4 * HOUR
    await run_round(sessionmaker, manager, [finding], T0 + 4 * HOUR)  # the mute ends exactly now
    row = await only_alert(sessionmaker)
    assert sink.kinds() == ["fire", "repeat"]
    assert row.muted_until is None
    assert row.last_notified_at == T0 + 4 * HOUR


async def test_mute_silences_the_resolve_message_too(
    sessionmaker: async_sessionmaker[AsyncSession], manager: AlertManager, sink: FakeSink
) -> None:
    await run_round(sessionmaker, manager, [met()], T0)
    row = await only_alert(sessionmaker)
    async with write_tx(sessionmaker) as session:
        await mute(session, row.id, HOUR, actor="admin:1", now=T0 + 10)
    await run_round(sessionmaker, manager, [clear(clear_checks=1)], T0 + 60)
    assert (await only_alert(sessionmaker)).state == "resolved"
    assert sink.kinds() == ["fire"]


async def test_a_fire_that_was_muted_is_sent_after_the_mute(
    sessionmaker: async_sessionmaker[AsyncSession], manager: AlertManager, sink: FakeSink
) -> None:
    finding = met(rule="node_not_ready", severity=WARN, pending=300)
    await run_round(sessionmaker, manager, [finding], T0)
    row = await only_alert(sessionmaker)
    async with write_tx(sessionmaker) as session:
        await mute(session, row.id, 1000, actor="admin:1", now=T0 + 10)  # until T0 + 1010
    await run_round(sessionmaker, manager, [finding], T0 + 300)  # fires, muted: silent
    fired = await only_alert(sessionmaker)
    assert (fired.state, fired.notify_count, fired.last_notified_at) == ("firing", 0, None)
    assert sink.calls == []
    await run_round(sessionmaker, manager, [finding], T0 + 1009)
    assert sink.calls == []
    await run_round(sessionmaker, manager, [finding], T0 + 1010)
    row = await only_alert(sessionmaker)
    assert sink.kinds() == ["fire"]
    assert (row.notify_count, row.last_notified_at, row.muted_until) == (1, T0 + 1010, None)


async def test_an_alert_that_fires_and_resolves_while_muted_never_announces_anything(
    sessionmaker: async_sessionmaker[AsyncSession], manager: AlertManager, sink: FakeSink
) -> None:
    finding = met(rule="node_not_ready", severity=WARN, pending=300)
    await run_round(sessionmaker, manager, [finding], T0)
    row = await only_alert(sessionmaker)
    async with write_tx(sessionmaker) as session:
        await mute(session, row.id, 24 * HOUR, actor="admin:1", now=T0 + 10)
    await run_round(sessionmaker, manager, [finding], T0 + 300)  # fires, silently
    ok = clear(rule="node_not_ready", severity=WARN, clear_checks=1)
    await run_round(sessionmaker, manager, [ok], T0 + 360)
    row = await only_alert(sessionmaker)
    assert row.state == "resolved"
    assert (row.notify_count, row.last_notified_at) == (0, None)
    assert sink.calls == []


# ---------------------------------------------------------------------------
# severity
# ---------------------------------------------------------------------------


async def test_escalation_updates_the_row_announces_once_and_cancels_the_ack(
    sessionmaker: async_sessionmaker[AsyncSession], manager: AlertManager, sink: FakeSink
) -> None:
    rule = "node_clock_skew"
    await run_round(sessionmaker, manager, [met(rule=rule, severity=WARN)], T0)
    row = await only_alert(sessionmaker)
    async with write_tx(sessionmaker) as session:
        await ack(session, row.id, actor="admin:1", now=T0 + 10)
    report = await run_round(sessionmaker, manager, [met(rule=rule, severity=CRIT)], T0 + 60)
    row = await only_alert(sessionmaker)
    assert row.severity == "critical"
    assert row.acked_at is None
    assert sink.kinds() == ["fire", "repeat"]
    assert sink.calls[1].severity == "critical"
    assert sink.calls[1].key == f"alert:{row.id}:repeat:1"
    assert report.count("escalated") == 1
    # The same severity again says nothing more.
    await run_round(sessionmaker, manager, [met(rule=rule, severity=CRIT)], T0 + 120)
    assert sink.kinds() == ["fire", "repeat"]


async def test_de_escalation_is_silent_and_re_escalation_is_announced_again(
    sessionmaker: async_sessionmaker[AsyncSession], manager: AlertManager, sink: FakeSink
) -> None:
    rule = "node_clock_skew"
    await run_round(sessionmaker, manager, [met(rule=rule, severity=CRIT)], T0)
    await run_round(sessionmaker, manager, [met(rule=rule, severity=WARN)], T0 + COOLDOWN)
    assert (await only_alert(sessionmaker)).severity == "warning"
    assert sink.kinds() == ["fire"]
    await run_round(sessionmaker, manager, [met(rule=rule, severity=CRIT)], T0 + COOLDOWN + 60)
    assert sink.kinds() == ["fire", "repeat"]


async def test_a_skew_hovering_around_the_critical_threshold_announces_one_escalation(
    sessionmaker: async_sessionmaker[AsyncSession], manager: AlertManager, sink: FakeSink
) -> None:
    rule = "node_clock_skew"
    await run_round(sessionmaker, manager, [met(rule=rule, severity=WARN)], T0)
    for minute in range(1, 30):  # 61 s, 59 s, 61 s, ...
        severity = CRIT if minute % 2 else WARN
        await run_round(
            sessionmaker, manager, [met(rule=rule, severity=severity)], T0 + minute * MIN
        )
    row = await only_alert(sessionmaker)
    assert sink.kinds() == ["fire", "repeat"]  # not one message per crossing
    assert sink.calls[1].severity == "critical"
    assert row.severity == "critical"  # held at the severity the admin was told
    assert row.notify_count == 2
    sink.assert_no_duplicate_keys()


async def test_severity_of_a_pending_alert_follows_the_finding(
    sessionmaker: async_sessionmaker[AsyncSession], manager: AlertManager, sink: FakeSink
) -> None:
    await run_round(sessionmaker, manager, [met(severity=WARN, pending=300)], T0)
    await run_round(sessionmaker, manager, [met(severity=CRIT, pending=300)], T0 + 60)
    row = await only_alert(sessionmaker)
    assert (row.state, row.severity) == ("pending", "critical")
    assert sink.calls == []


# ---------------------------------------------------------------------------
# suppression: paused nodes and maintenance
# ---------------------------------------------------------------------------


async def test_suppressed_finding_opens_nothing(
    sessionmaker: async_sessionmaker[AsyncSession], manager: AlertManager, sink: FakeSink
) -> None:
    finding = met(node_id=1, suppress=SuppressReason.PAUSED)
    report = await run_round(sessionmaker, manager, [finding], T0)
    assert await all_alerts(sessionmaker) == []
    assert report == EvaluationReport()
    assert sink.calls == []


async def test_firing_alert_of_a_suspended_node_is_frozen(
    sessionmaker: async_sessionmaker[AsyncSession], manager: AlertManager, sink: FakeSink
) -> None:
    await run_round(sessionmaker, manager, [met(node_id=1)], T0)
    frozen = snapshot(await all_alerts(sessionmaker))
    for offset in (60, REPEAT, 5 * REPEAT):  # a repeat would be due at 2 h
        for reason in (SuppressReason.PAUSED, SuppressReason.MAINTENANCE):
            finding = met(node_id=1, suppress=reason)
            await run_round(sessionmaker, manager, [finding], T0 + offset)
            await run_round(
                sessionmaker, manager, [clear(node_id=1, suppress=reason)], T0 + offset + 1
            )
    assert snapshot(await all_alerts(sessionmaker)) == frozen
    assert sink.kinds() == ["fire"]
    # After the node is back the normal rules resume: the condition is gone, two checks resolve.
    await run_round(sessionmaker, manager, [clear(node_id=1)], T0 + 6 * REPEAT)
    await run_round(sessionmaker, manager, [clear(node_id=1)], T0 + 6 * REPEAT + 60)
    assert (await only_alert(sessionmaker)).state == "resolved"
    assert sink.kinds() == ["fire", "resolve"]


async def test_pending_alert_is_dropped_when_the_node_is_suspended(
    sessionmaker: async_sessionmaker[AsyncSession], manager: AlertManager, sink: FakeSink
) -> None:
    finding = met(rule="node_not_ready", severity=WARN, pending=300, node_id=1)
    await run_round(sessionmaker, manager, [finding], T0)
    await run_round(
        sessionmaker,
        manager,
        [met(rule="node_not_ready", pending=300, node_id=1, suppress=SuppressReason.MAINTENANCE)],
        T0 + 60,
    )
    assert await all_alerts(sessionmaker) == []
    # The condition is still there after the maintenance: the wait starts over, no instant fire.
    await run_round(sessionmaker, manager, [finding], T0 + 4000)
    row = await only_alert(sessionmaker)
    assert (row.state, row.first_at) == ("pending", T0 + 4000)
    assert sink.calls == []


# ---------------------------------------------------------------------------
# absent subjects and coverage
# ---------------------------------------------------------------------------


async def test_subject_that_vanished_from_a_covered_rule_is_retired_silently(
    sessionmaker: async_sessionmaker[AsyncSession], manager: AlertManager, sink: FakeSink
) -> None:
    rule = "entry_sni_missing"
    await run_round(
        sessionmaker,
        manager,
        [met(rule=rule, subject="entry:1"), met(rule=rule, subject="entry:2")],
        T0,
    )
    report = await run_round(
        sessionmaker, manager, [met(rule=rule, subject="entry:2")], T0 + 60, covered={rule}
    )
    rows = {row.subject_key: row for row in await all_alerts(sessionmaker)}
    assert rows["entry:1"].state == "resolved"
    assert rows["entry:1"].resolved_at == T0 + 60
    assert rows["entry:1"].transitions == 2
    assert rows["entry:2"].state == "firing"
    assert sink.kinds() == ["fire", "fire"]  # no "resolved" message for a deleted subject
    assert report.count("retired") == 1


async def test_vanished_pending_alert_is_dropped(
    sessionmaker: async_sessionmaker[AsyncSession], manager: AlertManager
) -> None:
    rule = "entry_sni_missing"
    await run_round(sessionmaker, manager, [met(rule=rule, subject="entry:1", pending=300)], T0)
    await run_round(sessionmaker, manager, [], T0 + 60, covered={rule})
    assert await all_alerts(sessionmaker) == []


async def test_rules_that_were_not_covered_are_left_alone(
    sessionmaker: async_sessionmaker[AsyncSession], manager: AlertManager, sink: FakeSink
) -> None:
    await run_round(
        sessionmaker,
        manager,
        [met(rule="disk_low", subject="host"), met(rule="node_api_down", subject="node:1")],
        T0,
    )
    before = snapshot(await all_alerts(sessionmaker))
    # Only node rules ran this round, and node 1 is not reported any more.
    await run_round(sessionmaker, manager, [], T0 + 60, covered={"node_api_down"})
    after = {row.rule: row for row in await all_alerts(sessionmaker)}
    assert after["disk_low"].state == "firing"
    assert after["node_api_down"].state == "resolved"
    assert snapshot([after["disk_low"]]) == [r for r in before if r[1] == "disk_low"]
    # A finding for another rule does not retire the uncovered one either.
    await run_round(sessionmaker, manager, [met(rule="db_wal_large", subject="host")], T0 + 120)
    assert {row.rule: row.state for row in await all_alerts(sessionmaker)}["disk_low"] == "firing"


async def test_covered_rule_with_no_findings_and_no_alerts_is_a_no_op(
    sessionmaker: async_sessionmaker[AsyncSession], manager: AlertManager
) -> None:
    assert (
        await run_round(sessionmaker, manager, [], T0, covered={"disk_low"}) == EvaluationReport()
    )


# ---------------------------------------------------------------------------
# silent rules (device_over has its own message)
# ---------------------------------------------------------------------------


async def test_device_over_runs_the_lifecycle_without_any_message(
    sessionmaker: async_sessionmaker[AsyncSession], manager: AlertManager, sink: FakeSink
) -> None:
    rule, subject = "device_over", "user:3"
    await run_round(sessionmaker, manager, [met(rule=rule, subject=subject, severity=WARN)], T0)
    row = await only_alert(sessionmaker)
    assert (row.state, row.fired_at, row.notify_count, row.last_notified_at) == (
        "firing",
        T0,
        0,
        None,
    )
    await run_round(
        sessionmaker, manager, [clear(rule=rule, subject=subject, clear_checks=1)], T0 + 60
    )
    assert (await only_alert(sessionmaker)).state == "resolved"
    await run_round(
        sessionmaker, manager, [met(rule=rule, subject=subject, severity=CRIT)], T0 + 120
    )
    row = await only_alert(sessionmaker)
    assert (row.state, row.transitions) == ("firing", 3)
    await run_round(
        sessionmaker, manager, [met(rule=rule, subject=subject, severity=CRIT)], T0 + 5 * HOUR
    )
    assert sink.calls == []


# ---------------------------------------------------------------------------
# input handling
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("bad", [1.5, "1800000000", None, True])
async def test_now_must_be_an_integer(
    sessionmaker: async_sessionmaker[AsyncSession], manager: AlertManager, bad: Any
) -> None:
    with pytest.raises(ValueError, match="integer epoch time"):
        await run_round(sessionmaker, manager, [met()], bad)


async def test_duplicate_findings_for_one_subject_keep_the_most_cautious_verdict(
    sessionmaker: async_sessionmaker[AsyncSession], manager: AlertManager, sink: FakeSink
) -> None:
    await run_round(sessionmaker, manager, [met()], T0)
    # met beats clear: the alert must not be cleared by a buggy second rule instance
    await run_round(sessionmaker, manager, [clear(clear_checks=1), met()], T0 + 60)
    assert (await only_alert(sessionmaker)).state == "firing"
    # undecided beats clear
    await run_round(sessionmaker, manager, [clear(clear_checks=1), undecided()], T0 + 120)
    assert (await only_alert(sessionmaker)).state == "firing"
    # among two met findings the higher severity wins
    await run_round(sessionmaker, manager, [met(severity=WARN), met(severity=CRIT)], T0 + 180)
    assert (await only_alert(sessionmaker)).severity == "critical"
    await run_round(sessionmaker, manager, [met(severity=CRIT), met(severity=WARN)], T0 + 240)
    assert (await only_alert(sessionmaker)).severity == "critical"
    assert sink.kinds() == ["fire"]


async def test_a_failing_sink_rolls_the_whole_round_back(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    with pytest.raises(RuntimeError, match="sink down"):
        await run_round(sessionmaker, AlertManager(FailingSink()), [met()], T0)
    assert await all_alerts(sessionmaker) == []


async def test_manager_never_commits_for_the_caller(
    sessionmaker: async_sessionmaker[AsyncSession], manager: AlertManager
) -> None:
    class Abort(Exception):
        pass

    async def evaluate_then_abort() -> None:
        async with write_tx(sessionmaker) as session:
            await manager.evaluate(session, [met()], T0)
            raise Abort

    with pytest.raises(Abort):
        await evaluate_then_abort()
    assert await all_alerts(sessionmaker) == []


async def test_manager_exposes_its_policy(sink: FakeSink) -> None:
    policy = LifecyclePolicy(repeat_interval_s=10, cooldown_s=20)
    assert AlertManager(sink, policy).policy is policy
    assert AlertManager(sink).policy == LifecyclePolicy()


async def test_custom_policy_changes_the_timings(
    sessionmaker: async_sessionmaker[AsyncSession], sink: FakeSink
) -> None:
    manager = AlertManager(sink, LifecyclePolicy(repeat_interval_s=100, cooldown_s=50))
    await run_round(sessionmaker, manager, [met(severity=CRIT)], T0)
    await run_round(sessionmaker, manager, [met(severity=CRIT)], T0 + 99)
    assert sink.kinds() == ["fire"]
    await run_round(sessionmaker, manager, [met(severity=CRIT)], T0 + 100)
    assert sink.kinds() == ["fire", "repeat"]
    await run_round(sessionmaker, manager, [clear(clear_checks=1)], T0 + 110)  # resolve message
    await run_round(sessionmaker, manager, [met(severity=CRIT)], T0 + 110 + 49)
    first, second = await all_alerts(sessionmaker)  # inside the cooldown: held back
    assert (second.state, second.notify_count) == ("firing", 0)
    assert sink.kinds() == ["fire", "repeat", "resolve"]
    await run_round(sessionmaker, manager, [met(severity=CRIT)], T0 + 110 + 50)
    assert sink.kinds() == ["fire", "repeat", "resolve", "fire"]
    await run_round(sessionmaker, manager, [clear(clear_checks=1)], T0 + 260)
    await run_round(sessionmaker, manager, [met(severity=CRIT)], T0 + 260 + 50)
    assert len(await all_alerts(sessionmaker)) == 3  # exactly one cooldown later: a fresh row
    assert sink.kinds() == ["fire", "repeat", "resolve", "fire", "resolve", "fire"]
    assert first.id != second.id


# ---------------------------------------------------------------------------
# secrets never reach the table
# ---------------------------------------------------------------------------


async def test_a_secret_in_a_finding_is_masked_before_it_is_stored(
    sessionmaker: async_sessionmaker[AsyncSession], manager: AlertManager, sink: FakeSink
) -> None:
    finding = met(
        title=f"Ссылка {FAKE_LINK} и секрет {FAKE_SECRET}",
        details={"secret": FAKE_SECRET, "note": f"x {FAKE_SECRET} y", "link": FAKE_LINK, "n": 1},
    )
    await run_round(sessionmaker, manager, [finding], T0)
    row = await only_alert(sessionmaker)
    stored = f"{row.title}|{row.details_json}"
    assert FAKE_SECRET not in stored
    assert FAKE_LINK not in stored
    assert "***" in stored
    assert json.loads(row.details_json or "{}")["n"] == 1
    assert FAKE_SECRET not in sink.calls[0].title


# ---------------------------------------------------------------------------
# open_alerts
# ---------------------------------------------------------------------------


async def test_open_alerts_lists_pending_and_firing_oldest_first(
    sessionmaker: async_sessionmaker[AsyncSession], manager: AlertManager
) -> None:
    await run_round(sessionmaker, manager, [met(subject="node:2", pending=300)], T0)
    await run_round(sessionmaker, manager, [met(subject="node:1")], T0 + 10)
    await run_round(sessionmaker, manager, [met(subject="node:3")], T0 + 20)
    await run_round(sessionmaker, manager, [clear(subject="node:3", clear_checks=1)], T0 + 80)
    async with read_session(sessionmaker) as session:
        listed = await open_alerts(session)
    assert [(a.subject_key, a.state) for a in listed] == [
        ("node:2", "pending"),
        ("node:1", "firing"),
    ]


# ---------------------------------------------------------------------------
# a long deterministic random walk checked against the table invariants
# ---------------------------------------------------------------------------


async def test_random_walk_keeps_every_database_invariant(
    sessionmaker: async_sessionmaker[AsyncSession], sink: FakeSink
) -> None:
    rng = random.Random(20260101)
    keys = [
        ("node_api_down", "node:1", CRIT, 0),
        ("node_not_ready", "node:1", WARN, 300),
        ("node_clock_skew", "node:2", WARN, 0),
        ("device_over", "user:3", WARN, 0),
    ]
    covered = {rule for rule, _, _, _ in keys}
    now = T0
    for _ in range(400):
        now += rng.choice([1, 30, 60, 60, 60, 120, 900, 2400, 8000])
        findings = []
        for rule, subject, severity, wait in keys:
            kind = rng.choice(["met", "met", "clear", "clear", "undecided", "absent", "paused"])
            if kind == "absent":
                continue
            if rule == "node_clock_skew":
                severity = rng.choice([WARN, CRIT])
            findings.append(
                make_finding(
                    rule,
                    subject,
                    met=kind in {"met", "paused"},
                    undecided=kind == "undecided",
                    severity=severity,
                    pending=wait,
                    clear_checks=rng.choice([1, 2]),
                    suppress=SuppressReason.PAUSED if kind == "paused" else None,
                )
            )
        await run_round(sessionmaker, AlertManager(sink), findings, now, covered=covered)
        if rng.random() < 0.15:
            async with write_tx(sessionmaker) as session:
                opened = await open_alerts(session)
                if opened:
                    target = rng.choice(opened)
                    if rng.random() < 0.5:
                        await ack(session, target.id, actor="admin:1", now=now)
                    else:
                        duration = rng.choice([60, 3600])
                        await mute(session, target.id, duration, actor="admin:1", now=now)
        await check_invariants(sessionmaker, sink)


async def check_invariants(sm: async_sessionmaker[AsyncSession], sink: FakeSink) -> None:
    async with read_session(sm) as session:
        open_dupes = (
            await session.execute(
                select(Alert.rule, Alert.subject_key, func.count())
                .where(Alert.state.in_(["pending", "firing"]))
                .group_by(Alert.rule, Alert.subject_key)
                .having(func.count() > 1)
            )
        ).all()
        rows = list((await session.scalars(select(Alert))).all())
    assert open_dupes == []
    sink.assert_no_duplicate_keys()
    for row in rows:
        mine = [c for c in sink.calls if c.alert_id == row.id]
        fires = [c for c in mine if c.kind == "fire"]
        resolves = [c for c in mine if c.kind == "resolve"]
        repeats = [c for c in mine if c.kind == "repeat"]
        assert len(fires) <= 1
        assert len(resolves) <= 1
        assert row.notify_count == len(fires) + len(repeats)
        assert [c.repeat_no for c in repeats] == list(range(1, len(repeats) + 1))
        if resolves:
            assert fires
            assert mine.index(resolves[0]) > mine.index(fires[0])
            # a row is spent once its resolve message went out: it is never reopened
            assert row.state == AlertState.RESOLVED.value
            assert row.last_notified_at == row.resolved_at
        if row.rule == "device_over":
            assert mine == []
        if row.state == AlertState.PENDING.value:
            assert (row.fired_at, row.resolved_at, row.transitions, row.notify_count) == (
                None,
                None,
                0,
                0,
            )
        elif row.state == AlertState.FIRING.value:
            assert row.fired_at is not None
            assert row.resolved_at is None
            assert row.transitions % 2 == 1
        else:
            assert row.resolved_at is not None
            assert row.transitions % 2 == 0
        assert row.first_at <= row.last_at
        assert row.ok_streak >= 0
