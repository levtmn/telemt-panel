"""The real alert engine (``domain/alerts.py``) driving :class:`AlertSink` end to end.

The other outbox modules test the sink against a copy of the engine's protocol; here the actual
:class:`~mtpanel.domain.alerts.AlertManager` decides what to announce, the sink queues it and
``run_sender_once`` delivers it through an in-memory channel with a fake clock (design 8.2, 8.4,
9.4).
"""

from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from mtpanel.db.engine import read_session, write_tx
from mtpanel.db.enums import AlertSeverity
from mtpanel.db.models import Alert
from mtpanel.domain import alerts as alert_engine
from mtpanel.domain.alerts import AlertManager, NotificationSink
from mtpanel.domain.alerts_rules import Finding
from mtpanel.domain.outbox import AlertSink, run_sender_once
from mtpanel.timeutil import FakeClock
from tests.unit.test_outbox_support import (
    ADMIN,
    ADMIN_CHAT,
    T0,
    FakeChannel,
    all_rows,
    make_clock,
)

HOUR = 3600
MINUTE = 60
TITLE = "Узел de-1: API не отвечает"


def finding(*, met: bool, severity: AlertSeverity = AlertSeverity.CRITICAL) -> Finding:
    return Finding(
        rule="node_api_down",
        subject_key="node:1",
        severity=severity,
        title_ru=TITLE,
        details={"fast_fail_streak": 3},
        condition_met=met,
        clear_checks=2,
    )


async def round_at(
    sm: async_sessionmaker[AsyncSession], clock: FakeClock, offset: int, item: Finding
) -> None:
    """One worker round at ``T0 + offset``: the sink joins the engine's transaction."""
    now = T0 + offset
    clock.set(now)
    async with write_tx(sm) as session:
        manager = AlertManager(AlertSink(session, ADMIN, clock))
        await manager.evaluate(session, [item], now, covered_rules=["node_api_down"])


async def the_alert(sm: async_sessionmaker[AsyncSession]) -> Alert:
    async with read_session(sm) as session:
        rows = (await session.scalars(select(Alert))).all()
        assert len(rows) == 1
        return rows[0]


async def queued(sm: async_sessionmaker[AsyncSession]) -> list[tuple[str, str, str]]:
    """``(dedup_key suffix, template, status)`` of every notification, oldest first."""
    async with read_session(sm) as session:
        return [
            (n.dedup_key.split(":", 2)[2], n.template_key, n.status)
            for n in await all_rows(session)
        ]


async def test_the_sink_is_accepted_by_the_real_engine(session: AsyncSession) -> None:
    sink: NotificationSink = AlertSink(session, ADMIN, make_clock())
    assert AlertManager(sink).policy.repeat_interval_s == 2 * HOUR


async def test_fire_then_resolve_replies_to_the_fire_message(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    clock = make_clock()
    channel = FakeChannel(["501", "502"])
    await round_at(sessionmaker, clock, 0, finding(met=True))
    async with read_session(sessionmaker) as session:
        rows = await all_rows(session)
    alert = await the_alert(sessionmaker)
    assert [(n.dedup_key, n.template_key, n.channel, n.recipient) for n in rows] == [
        (f"alert:{alert.id}:fire", "admin.alert_fired", "tg_admin", ADMIN_CHAT)
    ]
    assert rows[0].priority == 1  # critical goes first
    assert rows[0].body.startswith("[!!] КРИТИЧНО: " + TITLE)
    assert "fast_fail_streak: 3" in rows[0].body

    report = await run_sender_once(sessionmaker, {"tg_admin": channel}, clock, recipients=ADMIN)
    assert report.sent == 1
    assert (await the_alert(sessionmaker)).tg_message_id == "501"  # remembered for the reply

    await round_at(sessionmaker, clock, 5 * MINUTE, finding(met=False))
    assert (await the_alert(sessionmaker)).state == "firing"  # one good check is not enough
    await round_at(sessionmaker, clock, 6 * MINUTE, finding(met=False))
    assert (await the_alert(sessionmaker)).state == "resolved"

    report = await run_sender_once(sessionmaker, {"tg_admin": channel}, clock, recipients=ADMIN)
    assert report.sent == 1
    resolved = channel.sent[-1]
    assert resolved.body.startswith("[OK] Восстановлено: " + TITLE)
    assert resolved.reply_to == "501"
    assert resolved.recipient == ADMIN_CHAT
    assert await queued(sessionmaker) == [
        ("fire", "admin.alert_fired", "sent"),
        ("resolve", "admin.alert_resolved", "sent"),
    ]


async def test_a_critical_alert_repeats_every_two_hours_with_numbered_keys(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    clock = make_clock()
    for offset in (0, 2 * HOUR - 1, 2 * HOUR, 4 * HOUR):
        await round_at(sessionmaker, clock, offset, finding(met=True))
    assert await queued(sessionmaker) == [
        ("fire", "admin.alert_fired", "pending"),
        ("repeat:1", "admin.alert_repeat", "pending"),
        ("repeat:2", "admin.alert_repeat", "pending"),
    ]


async def test_an_acknowledged_alert_cancels_its_queued_repeat(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    clock = make_clock()
    channel = FakeChannel()
    await round_at(sessionmaker, clock, 0, finding(met=True))
    await run_sender_once(sessionmaker, {"tg_admin": channel}, clock, recipients=ADMIN)
    # The repeat is queued two hours later, then the admin acknowledges before it is sent.
    await round_at(sessionmaker, clock, 2 * HOUR, finding(met=True))
    alert = await the_alert(sessionmaker)
    async with write_tx(sessionmaker) as session:
        await alert_engine.ack(session, alert.id, actor="admin", now=T0 + 2 * HOUR)

    report = await run_sender_once(sessionmaker, {"tg_admin": channel}, clock, recipients=ADMIN)
    assert (report.cancelled, report.sent) == (1, 0)
    assert len(channel.sent) == 1  # only the fire message ever went out
    assert await queued(sessionmaker) == [
        ("fire", "admin.alert_fired", "sent"),
        ("repeat:1", "admin.alert_repeat", "cancelled"),
    ]


async def test_a_warning_alert_is_queued_with_the_warning_priority(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    clock = make_clock()
    await round_at(sessionmaker, clock, 0, finding(met=True, severity=AlertSeverity.WARNING))
    async with read_session(sessionmaker) as session:
        rows = await all_rows(session)
    assert [(n.template_key, n.priority) for n in rows] == [("admin.alert_fired", 3)]
    assert rows[0].body.startswith("[!] ВНИМАНИЕ: " + TITLE)
