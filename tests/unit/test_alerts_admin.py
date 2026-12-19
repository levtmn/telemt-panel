"""Acknowledge, mute, unmute and mute expiry (design 9.4 "Подтвердить" / "Заглушить 1 ч / 24 ч").

Each action writes an audit row in the caller's transaction; none of them commits.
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
from mtpanel.domain.alerts import (
    MAX_MUTE_S,
    MUTE_1H,
    MUTE_24H,
    AlertManager,
    ack,
    expire_mutes,
    mute,
    unmute,
)
from mtpanel.domain.errors import Conflict, NotFound, ValidationError
from tests.unit.test_alerts_support import (
    CRIT,
    FAKE_SECRET,
    T0,
    FakeSink,
    all_alerts,
    clear,
    met,
    only_alert,
    run_round,
    snapshot,
)


async def audit_rows(sm: async_sessionmaker[AsyncSession]) -> list[AuditLog]:
    async with read_session(sm) as session:
        return list(await session.scalars(select(AuditLog).order_by(AuditLog.id)))


@pytest.fixture
def manager() -> AlertManager:
    return AlertManager(FakeSink())


async def open_one(
    sm: async_sessionmaker[AsyncSession], manager: AlertManager, **kwargs: Any
) -> Alert:
    """Open (and, with ``pending=0``, fire) one alert and return its row."""
    await run_round(sm, manager, [met(severity=CRIT, **kwargs)], T0)
    return (await all_alerts(sm))[-1]


# ---------------------------------------------------------------------------
# ack
# ---------------------------------------------------------------------------


async def test_ack_marks_the_alert_and_writes_an_audit_row(
    sessionmaker: async_sessionmaker[AsyncSession], manager: AlertManager
) -> None:
    alert = await open_one(sessionmaker, manager, title="Узел «fra-1»: API telemt не отвечает")
    async with write_tx(sessionmaker) as session:
        result = await ack(session, alert.id, actor="admin:7", now=T0 + 500)
        assert result.acked_at == T0 + 500
    row = await only_alert(sessionmaker)
    assert row.acked_at == T0 + 500
    assert (row.state, row.severity, row.muted_until) == ("firing", "critical", None)
    (entry,) = await audit_rows(sessionmaker)
    assert entry.action == "alert.ack"
    assert entry.actor == "admin:7"
    assert (entry.entity_type, entry.entity_id) == ("alert", alert.id)
    assert entry.at == T0 + 500
    assert entry.summary == "Тревога подтверждена: Узел «fra-1»: API telemt не отвечает"
    assert json.loads(entry.diff_json or "{}") == {
        "rule": "node_api_down",
        "subject": "node:1",
        "acked_at": T0 + 500,
    }


async def test_ack_is_idempotent_and_keeps_the_first_time(
    sessionmaker: async_sessionmaker[AsyncSession], manager: AlertManager
) -> None:
    alert = await open_one(sessionmaker, manager)
    async with write_tx(sessionmaker) as session:
        await ack(session, alert.id, actor="admin:1", now=T0 + 10)
    async with write_tx(sessionmaker) as session:
        again = await ack(session, alert.id, actor="admin:2", now=T0 + 99)
        assert again.acked_at == T0 + 10
    assert (await only_alert(sessionmaker)).acked_at == T0 + 10
    assert len(await audit_rows(sessionmaker)) == 1


async def test_ack_of_a_pending_alert_is_allowed(
    sessionmaker: async_sessionmaker[AsyncSession], manager: AlertManager
) -> None:
    alert = await open_one(sessionmaker, manager, pending=300)
    assert alert.state == "pending"
    async with write_tx(sessionmaker) as session:
        await ack(session, alert.id, actor="adminbot:42", now=T0 + 1)
    assert (await only_alert(sessionmaker)).acked_at == T0 + 1


async def test_ack_of_a_resolved_alert_is_a_conflict(
    sessionmaker: async_sessionmaker[AsyncSession], manager: AlertManager
) -> None:
    alert = await open_one(sessionmaker, manager)
    await run_round(sessionmaker, manager, [clear(clear_checks=1)], T0 + 60)

    async def attempt() -> None:
        async with write_tx(sessionmaker) as session:
            await ack(session, alert.id, actor="admin:1", now=T0 + 120)

    with pytest.raises(Conflict, match="уже закрыта"):
        await attempt()
    assert (await only_alert(sessionmaker)).acked_at is None
    assert await audit_rows(sessionmaker) == []


@pytest.mark.parametrize("bad_id", [999, 0, -1, 2**63, 10**30, True])
async def test_ack_of_an_unknown_alert_is_not_found(
    sessionmaker: async_sessionmaker[AsyncSession], bad_id: int
) -> None:
    async def attempt() -> None:
        async with write_tx(sessionmaker) as session:
            await ack(session, bad_id, actor="admin:1", now=T0)

    with pytest.raises(NotFound, match="не найдена"):
        await attempt()
    assert await audit_rows(sessionmaker) == []


async def test_ack_with_a_malformed_actor_changes_nothing(
    sessionmaker: async_sessionmaker[AsyncSession], manager: AlertManager
) -> None:
    alert = await open_one(sessionmaker, manager)

    async def attempt() -> None:
        async with write_tx(sessionmaker) as session:
            await ack(session, alert.id, actor="Not An Actor", now=T0 + 5)

    with pytest.raises(ValueError, match="invalid audit actor"):
        await attempt()
    assert (await only_alert(sessionmaker)).acked_at is None
    assert await audit_rows(sessionmaker) == []


@pytest.mark.parametrize("bad_now", [1.5, "now", None, True])
async def test_admin_actions_need_an_integer_now(
    sessionmaker: async_sessionmaker[AsyncSession], manager: AlertManager, bad_now: Any
) -> None:
    alert = await open_one(sessionmaker, manager)
    async with write_tx(sessionmaker) as session:
        with pytest.raises(ValueError, match="integer epoch time"):
            await ack(session, alert.id, actor="admin:1", now=bad_now)
        with pytest.raises(ValueError, match="integer epoch time"):
            await mute(session, alert.id, 60, actor="admin:1", now=bad_now)
        with pytest.raises(ValueError, match="integer epoch time"):
            await unmute(session, alert.id, actor="admin:1", now=bad_now)
        with pytest.raises(ValueError, match="integer epoch time"):
            await expire_mutes(session, bad_now)


async def test_ack_does_not_commit_for_the_caller(
    sessionmaker: async_sessionmaker[AsyncSession], manager: AlertManager
) -> None:
    alert = await open_one(sessionmaker, manager)

    class Abort(Exception):
        pass

    async def attempt() -> None:
        async with write_tx(sessionmaker) as session:
            await ack(session, alert.id, actor="admin:1", now=T0 + 5)
            raise Abort

    with pytest.raises(Abort):
        await attempt()
    assert (await only_alert(sessionmaker)).acked_at is None
    assert await audit_rows(sessionmaker) == []


# ---------------------------------------------------------------------------
# mute
# ---------------------------------------------------------------------------


def test_mute_presets_are_one_hour_and_one_day() -> None:
    assert MUTE_1H == 3600
    assert MUTE_24H == 86400
    assert MAX_MUTE_S == 30 * 86400


@pytest.mark.parametrize("duration", [1, 60, MUTE_1H, MUTE_24H, MAX_MUTE_S - 1, MAX_MUTE_S])
async def test_mute_sets_the_end_time_and_audits_it(
    sessionmaker: async_sessionmaker[AsyncSession], manager: AlertManager, duration: int
) -> None:
    alert = await open_one(sessionmaker, manager, title="Мало места на диске")
    async with write_tx(sessionmaker) as session:
        result = await mute(session, alert.id, duration, actor="admin:3", now=T0 + 100)
        assert result.muted_until == T0 + 100 + duration
    row = await only_alert(sessionmaker)
    assert row.muted_until == T0 + 100 + duration
    assert row.acked_at is None  # a mute is not an acknowledgement
    (entry,) = await audit_rows(sessionmaker)
    assert (entry.action, entry.actor, entry.entity_type, entry.entity_id) == (
        "alert.mute",
        "admin:3",
        "alert",
        alert.id,
    )
    assert entry.summary == "Тревога заглушена: Мало места на диске"
    assert json.loads(entry.diff_json or "{}") == {
        "rule": "node_api_down",
        "subject": "node:1",
        "duration_s": duration,
        "muted_until": T0 + 100 + duration,
    }


@pytest.mark.parametrize("bad", [0, -1, -3600, MAX_MUTE_S + 1, 10**12])
async def test_mute_rejects_durations_out_of_range(
    sessionmaker: async_sessionmaker[AsyncSession], manager: AlertManager, bad: int
) -> None:
    alert = await open_one(sessionmaker, manager)

    async def attempt() -> None:
        async with write_tx(sessionmaker) as session:
            await mute(session, alert.id, bad, actor="admin:1", now=T0)

    with pytest.raises(ValidationError, match="от секунды до 30 суток") as raised:
        await attempt()
    assert raised.value.field == "duration"
    assert (await only_alert(sessionmaker)).muted_until is None
    assert await audit_rows(sessionmaker) == []


@pytest.mark.parametrize("bad", [True, False, 1.5, "3600", None])
async def test_mute_rejects_non_integer_durations(
    sessionmaker: async_sessionmaker[AsyncSession], manager: AlertManager, bad: Any
) -> None:
    alert = await open_one(sessionmaker, manager)

    async def attempt() -> None:
        async with write_tx(sessionmaker) as session:
            await mute(session, alert.id, bad, actor="admin:1", now=T0)

    with pytest.raises(ValidationError, match="целым числом"):
        await attempt()


async def test_a_new_mute_replaces_the_old_one_even_when_it_is_shorter(
    sessionmaker: async_sessionmaker[AsyncSession], manager: AlertManager
) -> None:
    alert = await open_one(sessionmaker, manager)
    async with write_tx(sessionmaker) as session:
        await mute(session, alert.id, MUTE_24H, actor="admin:1", now=T0 + 10)
    async with write_tx(sessionmaker) as session:
        await mute(session, alert.id, MUTE_1H, actor="admin:1", now=T0 + 20)
    assert (await only_alert(sessionmaker)).muted_until == T0 + 20 + MUTE_1H
    assert len(await audit_rows(sessionmaker)) == 2


async def test_mute_of_a_resolved_or_unknown_alert_is_refused(
    sessionmaker: async_sessionmaker[AsyncSession], manager: AlertManager
) -> None:
    alert = await open_one(sessionmaker, manager)
    await run_round(sessionmaker, manager, [clear(clear_checks=1)], T0 + 60)
    async with write_tx(sessionmaker) as session:
        with pytest.raises(Conflict, match="уже закрыта"):
            await mute(session, alert.id, 60, actor="admin:1", now=T0 + 70)
        with pytest.raises(NotFound):
            await mute(session, 12345, 60, actor="admin:1", now=T0 + 70)
    assert await audit_rows(sessionmaker) == []


async def test_mute_with_a_malformed_actor_changes_nothing(
    sessionmaker: async_sessionmaker[AsyncSession], manager: AlertManager
) -> None:
    alert = await open_one(sessionmaker, manager)

    async def attempt() -> None:
        async with write_tx(sessionmaker) as session:
            await mute(session, alert.id, 60, actor="", now=T0)

    with pytest.raises(ValueError, match="invalid audit actor"):
        await attempt()
    assert (await only_alert(sessionmaker)).muted_until is None


async def test_audit_rows_never_contain_a_secret_from_a_title(
    sessionmaker: async_sessionmaker[AsyncSession], manager: AlertManager
) -> None:
    alert = await open_one(sessionmaker, manager, title=f"Секрет {FAKE_SECRET} в заголовке")
    async with write_tx(sessionmaker) as session:
        await ack(session, alert.id, actor="admin:1", now=T0 + 1)
        await mute(session, alert.id, 60, actor="admin:1", now=T0 + 2)
    for entry in await audit_rows(sessionmaker):
        assert FAKE_SECRET not in f"{entry.summary}|{entry.diff_json}"


# ---------------------------------------------------------------------------
# unmute
# ---------------------------------------------------------------------------


async def test_unmute_lifts_the_mute_and_audits_it(
    sessionmaker: async_sessionmaker[AsyncSession], manager: AlertManager
) -> None:
    alert = await open_one(sessionmaker, manager, title="Заголовок")
    async with write_tx(sessionmaker) as session:
        await mute(session, alert.id, MUTE_24H, actor="admin:1", now=T0 + 1)
    async with write_tx(sessionmaker) as session:
        result = await unmute(session, alert.id, actor="admin:1", now=T0 + 2)
        assert result.muted_until is None
    assert (await only_alert(sessionmaker)).muted_until is None
    mute_entry, unmute_entry = await audit_rows(sessionmaker)
    assert mute_entry.action == "alert.mute"
    assert unmute_entry.action == "alert.unmute"
    assert unmute_entry.summary == "Заглушение снято: Заголовок"
    assert unmute_entry.entity_id == alert.id
    assert unmute_entry.at == T0 + 2


async def test_unmute_of_an_alert_that_is_not_muted_writes_no_audit_row(
    sessionmaker: async_sessionmaker[AsyncSession], manager: AlertManager
) -> None:
    alert = await open_one(sessionmaker, manager)
    async with write_tx(sessionmaker) as session:
        await unmute(session, alert.id, actor="admin:1", now=T0 + 2)
    assert await audit_rows(sessionmaker) == []


async def test_unmute_of_a_resolved_alert_is_a_conflict(
    sessionmaker: async_sessionmaker[AsyncSession], manager: AlertManager
) -> None:
    alert = await open_one(sessionmaker, manager)
    await run_round(sessionmaker, manager, [clear(clear_checks=1)], T0 + 60)
    async with write_tx(sessionmaker) as session:
        with pytest.raises(Conflict):
            await unmute(session, alert.id, actor="admin:1", now=T0 + 70)


# ---------------------------------------------------------------------------
# expiry
# ---------------------------------------------------------------------------


async def test_expire_mutes_clears_only_the_ones_that_ran_out(
    sessionmaker: async_sessionmaker[AsyncSession], manager: AlertManager
) -> None:
    findings = [met(subject=f"node:{i}") for i in (1, 2, 3, 4)]
    await run_round(sessionmaker, manager, findings, T0)
    ids = {row.subject_key: row.id for row in await all_alerts(sessionmaker)}
    async with write_tx(sessionmaker) as session:
        await mute(session, ids["node:1"], 100, actor="admin:1", now=T0)  # ends T0 + 100
        await mute(session, ids["node:2"], 101, actor="admin:1", now=T0)  # ends T0 + 101
        await mute(session, ids["node:3"], 500, actor="admin:1", now=T0)
    async with write_tx(sessionmaker) as session:
        assert await expire_mutes(session, T0 + 99) == 0
    async with write_tx(sessionmaker) as session:
        assert await expire_mutes(session, T0 + 100) == 1  # exactly at the end: over
    muted = {row.subject_key: row.muted_until for row in await all_alerts(sessionmaker)}
    assert muted == {"node:1": None, "node:2": T0 + 101, "node:3": T0 + 500, "node:4": None}
    async with write_tx(sessionmaker) as session:
        assert await expire_mutes(session, T0 + 100_000) == 2
        assert await expire_mutes(session, T0 + 100_000) == 0
    assert all(row.muted_until is None for row in await all_alerts(sessionmaker))
    # expiry itself is housekeeping: only the three mutes were audited
    assert [e.action for e in await audit_rows(sessionmaker)] == ["alert.mute"] * 3


async def test_expire_mutes_also_tidies_resolved_alerts(
    sessionmaker: async_sessionmaker[AsyncSession], manager: AlertManager
) -> None:
    alert = await open_one(sessionmaker, manager)
    async with write_tx(sessionmaker) as session:
        await mute(session, alert.id, 100, actor="admin:1", now=T0)
    await run_round(sessionmaker, manager, [clear(clear_checks=1)], T0 + 60)
    resolved = await only_alert(sessionmaker)
    assert (resolved.state, resolved.muted_until) == ("resolved", T0 + 100)
    async with write_tx(sessionmaker) as session:
        assert await expire_mutes(session, T0 + 100) == 1
    assert (await only_alert(sessionmaker)).muted_until is None


async def test_evaluation_clears_an_expired_mute_on_the_alerts_it_touches(
    sessionmaker: async_sessionmaker[AsyncSession], manager: AlertManager
) -> None:
    alert = await open_one(sessionmaker, manager)
    async with write_tx(sessionmaker) as session:
        await mute(session, alert.id, 100, actor="admin:1", now=T0)
    await run_round(sessionmaker, manager, [met(severity=CRIT)], T0 + 99)
    assert (await only_alert(sessionmaker)).muted_until == T0 + 100
    await run_round(sessionmaker, manager, [met(severity=CRIT)], T0 + 100)
    assert (await only_alert(sessionmaker)).muted_until is None


async def test_actions_do_not_disturb_the_lifecycle_columns(
    sessionmaker: async_sessionmaker[AsyncSession], manager: AlertManager
) -> None:
    alert = await open_one(sessionmaker, manager)
    before = snapshot([alert])[0]
    async with write_tx(sessionmaker) as session:
        await ack(session, alert.id, actor="admin:1", now=T0 + 5)
        await mute(session, alert.id, 60, actor="admin:1", now=T0 + 6)
        await unmute(session, alert.id, actor="admin:1", now=T0 + 7)
    after = snapshot(await all_alerts(sessionmaker))[0]
    # id, rule, subject, severity, state, title, details, first_at, last_at, fired_at, resolved_at,
    # ok_streak, transitions, last_notified_at, notify_count are all unchanged; only acked_at is set
    changed = [i for i, (a, b) in enumerate(zip(before, after, strict=True)) if a != b]
    assert changed == [15]  # acked_at
