"""Edge cases of ``AlertManager`` and the admin actions found by mutation checks.

Pinned here: the stored shape of ``details_json``, the report of a dropped pending row, the
choice among duplicate findings, the silent-rule path of the unique-index race, the audit row of
``unmute`` and the fact that every admin action leaves the session flushed.
"""

from __future__ import annotations

import json
from typing import Any

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from mtpanel.db.engine import read_session, write_tx
from mtpanel.db.models.admin import AuditLog
from mtpanel.db.models.alerts import Alert
from mtpanel.domain import alerts as alerts_module
from mtpanel.domain.alerts import (
    MUTE_1H,
    AlertEvent,
    AlertManager,
    ack,
    expire_mutes,
    mute,
    unmute,
)
from tests.unit.test_alerts_support import (
    CRIT,
    T0,
    WARN,
    FakeSink,
    all_alerts,
    clear,
    make_finding,
    met,
    only_alert,
    run_round,
    undecided,
)


@pytest.fixture
def sink() -> FakeSink:
    return FakeSink()


@pytest.fixture
def manager(sink: FakeSink) -> AlertManager:
    return AlertManager(sink)


# ---------------------------------------------------------------------------
# What is stored
# ---------------------------------------------------------------------------


async def test_details_are_stored_as_readable_utf8_in_the_given_order(
    sessionmaker: async_sessionmaker[AsyncSession], manager: AlertManager
) -> None:
    finding = met(details={"Узел": "fra-1", "Опросов подряд без ответа": 3, "SSH": None})
    await run_round(sessionmaker, manager, [finding], T0)
    row = await only_alert(sessionmaker)
    assert row.details_json == '{"Узел":"fra-1","Опросов подряд без ответа":3,"SSH":null}'
    assert "\\u" not in (row.details_json or "")


# ---------------------------------------------------------------------------
# The report
# ---------------------------------------------------------------------------


async def test_a_pending_row_that_clears_is_reported_as_dropped(
    sessionmaker: async_sessionmaker[AsyncSession], manager: AlertManager
) -> None:
    await run_round(sessionmaker, manager, [met(severity=WARN, pending=300)], T0)
    (row,) = await all_alerts(sessionmaker)
    report = await run_round(sessionmaker, manager, [clear(severity=WARN, pending=300)], T0 + 60)
    assert report.events == (AlertEvent(row.id, "node_api_down", "node:1", "dropped", "warning"),)
    assert await all_alerts(sessionmaker) == []


# ---------------------------------------------------------------------------
# Duplicate findings of one subject
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "order",
    ["undecided-first", "met-first"],
)
async def test_met_beats_undecided_whatever_the_order(
    sessionmaker: async_sessionmaker[AsyncSession], manager: AlertManager, order: str
) -> None:
    findings = [undecided(), met()]
    if order == "met-first":
        findings.reverse()
    await run_round(sessionmaker, manager, findings, T0)
    assert (await only_alert(sessionmaker)).state == "firing"


async def test_undecided_beats_clear_whatever_the_order(
    sessionmaker: async_sessionmaker[AsyncSession], manager: AlertManager
) -> None:
    await run_round(sessionmaker, manager, [met()], T0)
    for findings in ([clear(clear_checks=1), undecided()], [undecided(), clear(clear_checks=1)]):
        await run_round(sessionmaker, manager, findings, T0 + 60)
        assert (await only_alert(sessionmaker)).state == "firing"


async def test_equal_duplicates_keep_the_first_one(
    sessionmaker: async_sessionmaker[AsyncSession], manager: AlertManager
) -> None:
    first = met(severity=WARN, title="Первая")
    second = met(severity=WARN, title="Вторая")
    await run_round(sessionmaker, manager, [first, second], T0)
    assert (await only_alert(sessionmaker)).title == "Первая"


# ---------------------------------------------------------------------------
# The unique-index race of a silent rule stays silent
# ---------------------------------------------------------------------------


async def test_unique_index_race_of_a_silent_rule_sends_nothing(
    sessionmaker: async_sessionmaker[AsyncSession],
    sink: FakeSink,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    finding = make_finding(rule="device_over", subject="user:1", severity=WARN)
    await run_round(sessionmaker, AlertManager(sink), [finding], T0)

    async def stale_snapshot(session: AsyncSession, rules: Any) -> dict[Any, Alert]:
        return {}

    monkeypatch.setattr(alerts_module, "_load_open", stale_snapshot)
    report = await run_round(sessionmaker, AlertManager(sink), [finding], T0 + 60)
    monkeypatch.undo()
    row = await only_alert(sessionmaker)
    assert (row.state, row.notify_count, row.last_at) == ("firing", 0, T0 + 60)
    assert sink.calls == []
    assert report.messages == ()


# ---------------------------------------------------------------------------
# Admin actions
# ---------------------------------------------------------------------------


async def audit_rows(sm: async_sessionmaker[AsyncSession]) -> list[AuditLog]:
    async with read_session(sm) as session:
        return list(await session.scalars(select(AuditLog).order_by(AuditLog.id)))


async def open_one(sm: async_sessionmaker[AsyncSession], manager: AlertManager) -> Alert:
    await run_round(sm, manager, [met(severity=CRIT)], T0)
    return await only_alert(sm)


async def test_unmute_audit_row_names_the_alert_and_its_subject(
    sessionmaker: async_sessionmaker[AsyncSession], manager: AlertManager
) -> None:
    alert = await open_one(sessionmaker, manager)
    async with write_tx(sessionmaker) as session:
        await mute(session, alert.id, MUTE_1H, actor="admin:1", now=T0 + 1)
    async with write_tx(sessionmaker) as session:
        await unmute(session, alert.id, actor="admin:9", now=T0 + 2)
    _, entry = await audit_rows(sessionmaker)
    assert (entry.action, entry.actor, entry.entity_type, entry.entity_id) == (
        "alert.unmute",
        "admin:9",
        "alert",
        alert.id,
    )
    assert json.loads(entry.diff_json or "{}") == {"rule": "node_api_down", "subject": "node:1"}


async def test_admin_actions_leave_the_session_flushed(
    sessionmaker: async_sessionmaker[AsyncSession], manager: AlertManager
) -> None:
    alert = await open_one(sessionmaker, manager)
    async with write_tx(sessionmaker) as session:
        await ack(session, alert.id, actor="admin:1", now=T0 + 1)
        assert not session.dirty
        await mute(session, alert.id, MUTE_1H, actor="admin:1", now=T0 + 2)
        assert not session.dirty
        await unmute(session, alert.id, actor="admin:1", now=T0 + 3)
        assert not session.dirty
        await mute(session, alert.id, 5, actor="admin:1", now=T0 + 4)
        assert await expire_mutes(session, T0 + 9) == 1
        assert not session.dirty
