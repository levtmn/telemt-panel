"""Edge cases found by mutation checks of ``domain/outbox.py``.

Three families:

* **Stale objects.** The state functions take the caller's session. An ORM object that the session
  loaded earlier (and that another connection changed since) must not decide what is written, so
  every function re-reads its row (``populate_existing``). The tests build the situation with two
  sessions: one keeps a committed (and so never expired) object, a second one changes the row.
* **Boundaries and tables** that the other modules only test at their middle (recipient control
  characters, claim limits, digest quietness and ordering).
* **Sender bookkeeping** (the ``skipped`` counter, reply targets) reached through the private
  helpers, because the public cycle cannot produce those states on its own.
"""

from __future__ import annotations

import json
from datetime import date

import pytest
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from mtpanel.channels import OutgoingMessage
from mtpanel.channels.render import sample_context
from mtpanel.db.engine import read_session, write_tx
from mtpanel.db.models import Alert, Notification
from mtpanel.domain import outbox
from mtpanel.domain.outbox import (
    DigestAlert,
    DigestData,
    DigestOverage,
    DigestUser,
    SenderReport,
    claim_due,
    collect_digest,
    create_fallback,
    enqueue,
    ensure_fallbacks,
    mark_cancelled,
    mark_failed,
    mark_sent,
    presend_check,
    recover_stuck,
)
from tests.unit.test_outbox_support import (
    ADMIN,
    ADMIN_CHAT,
    T0,
    FakeChannel,
    add_alert,
    add_row,
    all_rows,
    fetch,
)

# --- helpers ---------------------------------------------------------------------------------


async def stale_row(
    sm: async_sessionmaker[AsyncSession], **fields: object
) -> tuple[AsyncSession, Notification]:
    """A session that holds a committed, never-expired ``Notification`` (the caller closes it)."""
    s = sm()
    row = await add_row(s, **fields)  # type: ignore[arg-type]
    await s.commit()
    return s, row


async def change_row(
    sm: async_sessionmaker[AsyncSession], notification_id: int, **values: object
) -> None:
    """Change a row behind the back of every open session (a Core UPDATE in its own transaction)."""
    async with write_tx(sm) as other:
        await other.execute(
            update(Notification).where(Notification.id == notification_id).values(**values)
        )


async def status_of(sm: async_sessionmaker[AsyncSession], notification_id: int) -> tuple[str, int]:
    async with read_session(sm) as s:
        row = await fetch(s, notification_id)
        return row.status, row.attempts


# --- stale objects: result recording ---------------------------------------------------------


async def test_mark_failed_re_reads_the_row(sessionmaker: async_sessionmaker[AsyncSession]) -> None:
    s, row = await stale_row(sessionmaker, status="sending", claimed_at=T0)
    rid = row.id
    try:
        await change_row(sessionmaker, rid, status="sent", attempts=1)
        assert await mark_failed(s, row, error="late", now=T0) is None
        await s.rollback()
    finally:
        await s.close()
    assert await status_of(sessionmaker, rid) == ("sent", 1)


async def test_mark_cancelled_re_reads_the_row(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    s, row = await stale_row(sessionmaker, status="pending")
    rid = row.id
    try:
        await change_row(sessionmaker, rid, status="sent")
        assert await mark_cancelled(s, row, reason="late", now=T0) is False
        await s.rollback()
    finally:
        await s.close()
    assert (await status_of(sessionmaker, rid))[0] == "sent"


async def test_mark_sent_re_reads_the_row(sessionmaker: async_sessionmaker[AsyncSession]) -> None:
    s, row = await stale_row(sessionmaker, status="sending", claimed_at=T0)
    rid = row.id
    try:
        await change_row(sessionmaker, rid, status="cancelled")
        assert await mark_sent(s, row, provider_msg_id="9", now=T0) is False
        await s.rollback()
    finally:
        await s.close()
    assert (await status_of(sessionmaker, rid))[0] == "cancelled"


# --- stale objects: recovery, fallbacks, pre-send checks -------------------------------------


async def test_recover_stuck_uses_the_current_attempt_count(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    s, row = await stale_row(sessionmaker, status="pending", attempts=0)
    try:
        await change_row(sessionmaker, row.id, status="sending", claimed_at=T0 - 1000, attempts=2)
        report = await recover_stuck(s, T0)
        await s.commit()
    finally:
        await s.close()
    assert report.requeued == (row.id,)
    assert await status_of(sessionmaker, row.id) == ("pending", 3)


async def test_the_fallback_sweep_judges_the_current_attempt_count(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    s, row = await stale_row(
        sessionmaker,
        status="pending",
        attempts=0,
        not_before=T0 - 60,
        context=_alert_context_json(),
    )
    try:
        await change_row(sessionmaker, row.id, attempts=3)
        made = await ensure_fallbacks(s, T0, ADMIN)
        await s.commit()
    finally:
        await s.close()
    assert [n.fallback_for for n in made] == [row.id]


async def test_the_repeat_check_reads_the_current_alert_state(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    s = sessionmaker()
    try:
        alert = await add_alert(s, state="firing")
        repeat = await add_row(s, template_key="admin.alert_repeat", alert_id=alert.id)
        await s.commit()
        async with write_tx(sessionmaker) as other:
            await other.execute(
                update(Alert).where(Alert.id == alert.id).values(state="resolved", resolved_at=T0)
            )
        verdict = await presend_check(s, repeat, T0)
        await s.rollback()
    finally:
        await s.close()
    assert verdict.cancelled
    assert verdict.reason == "the alert is no longer firing"


async def test_the_reply_target_reads_the_current_alert(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    s = sessionmaker()
    try:
        alert = await add_alert(s, tg_message_id=None)
        resolved = await add_row(s, template_key="admin.alert_resolved", alert_id=alert.id)
        await s.commit()
        async with write_tx(sessionmaker) as other:
            await other.execute(
                update(Alert).where(Alert.id == alert.id).values(tg_message_id="777")
            )
        target = await outbox._reply_target(s, resolved)
        await s.rollback()
    finally:
        await s.close()
    assert target == "777"


# --- the reply target ------------------------------------------------------------------------


async def test_a_stored_reply_target_wins(session: AsyncSession) -> None:
    alert = await add_alert(session, tg_message_id="9")
    row = await add_row(
        session, template_key="admin.alert_resolved", alert_id=alert.id, reply_to="5"
    )
    assert await outbox._reply_target(session, row) == "5"


async def test_a_resolved_message_replies_to_the_alert_message(session: AsyncSession) -> None:
    alert = await add_alert(session, tg_message_id="9")
    row = await add_row(session, template_key="admin.alert_resolved", alert_id=alert.id)
    assert await outbox._reply_target(session, row) == "9"


async def test_the_alert_message_id_beats_the_fire_notification(session: AsyncSession) -> None:
    alert = await add_alert(session, tg_message_id="900")
    await add_row(session, status="sent", dedup=f"alert:{alert.id}:fire", alert_id=alert.id)
    row = await add_row(session, template_key="admin.alert_resolved", alert_id=alert.id)
    sent = await session.scalar(select(Notification).where(Notification.dedup_key.like("alert:%")))
    assert sent is not None
    sent.provider_msg_id = "55"
    await session.flush()
    assert await outbox._reply_target(session, row) == "900"


async def test_without_an_alert_message_id_the_sent_fire_notification_is_used(
    session: AsyncSession,
) -> None:
    alert = await add_alert(session, tg_message_id=None)
    fired = await add_row(session, status="sent", dedup=f"alert:{alert.id}:fire", alert_id=alert.id)
    fired.provider_msg_id = "31"
    row = await add_row(session, template_key="admin.alert_resolved", alert_id=alert.id)
    assert await outbox._reply_target(session, row) == "31"


@pytest.mark.parametrize(
    ("fire_channel", "fire_status"),
    [("tg_admin", "pending"), ("tg_admin", "failed"), ("email_admin", "sent")],
)
async def test_only_a_sent_telegram_fire_message_can_be_replied_to(
    session: AsyncSession, fire_channel: str, fire_status: str
) -> None:
    alert = await add_alert(session, tg_message_id=None)
    fired = await add_row(
        session,
        channel=fire_channel,
        status=fire_status,
        dedup=f"alert:{alert.id}:fire",
        alert_id=alert.id,
    )
    fired.provider_msg_id = "31"
    row = await add_row(session, template_key="admin.alert_resolved", alert_id=alert.id)
    assert await outbox._reply_target(session, row) is None


async def test_no_reply_target_for_other_templates_channels_or_without_an_alert(
    session: AsyncSession,
) -> None:
    alert = await add_alert(session, tg_message_id="9")
    other_template = await add_row(session, template_key="admin.alert_fired", alert_id=alert.id)
    by_email = await add_row(
        session, channel="email_admin", template_key="admin.alert_resolved", alert_id=alert.id
    )
    no_alert = await add_row(session, template_key="admin.alert_resolved", alert_id=None)
    for row in (other_template, by_email, no_alert):
        assert await outbox._reply_target(session, row) is None


# --- sender bookkeeping ----------------------------------------------------------------------


def _report() -> SenderReport:
    return SenderReport()


async def test_prepare_skips_a_missing_row(sessionmaker: async_sessionmaker[AsyncSession]) -> None:
    prepared = await outbox._prepare(sessionmaker, 424242, T0, None)
    assert isinstance(prepared, outbox._Skip)


@pytest.mark.parametrize("status", ["pending", "sent", "cancelled", "failed", "unknown"])
async def test_prepare_skips_a_row_that_is_not_being_sent(
    sessionmaker: async_sessionmaker[AsyncSession], status: str
) -> None:
    async with write_tx(sessionmaker) as s:
        row = await add_row(s, status=status)
    prepared = await outbox._prepare(sessionmaker, row.id, T0, None)
    assert isinstance(prepared, outbox._Skip)


async def test_prepare_accepts_a_sending_row(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    async with write_tx(sessionmaker) as s:
        row = await add_row(s, status="sending", claimed_at=T0)
    prepared = await outbox._prepare(sessionmaker, row.id, T0, None)
    assert isinstance(prepared, outbox._Ready)
    assert prepared.message.body == "тело сообщения"


async def test_delivering_a_row_that_is_not_sending_counts_as_skipped(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    async with write_tx(sessionmaker) as s:
        row = await add_row(s, status="pending")
    channel = FakeChannel()
    report = _report()
    await outbox._deliver(
        sessionmaker,
        {"tg_admin": channel},
        row.id,
        now_fn=lambda: T0,
        recipients=ADMIN,
        link_resolver=None,
        send_timeout_s=5.0,
        report=report,
    )
    assert (report.skipped, report.sent, report.failed) == (1, 0, 0)
    assert channel.sent == []


async def test_recording_a_failure_for_a_row_that_is_not_sending_counts_as_skipped(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    async with write_tx(sessionmaker) as s:
        row = await add_row(s, status="sent", attempts=1)
    report = _report()
    await outbox._record_failure(
        sessionmaker,
        row.id,
        kind="transient",
        text="late",
        retry_after=None,
        now=T0,
        recipients=ADMIN,
        report=report,
    )
    assert (report.skipped, report.retried, report.failed) == (1, 0, 0)
    assert await status_of(sessionmaker, row.id) == ("sent", 1)


async def test_a_row_cancelled_during_the_send_is_not_recorded_as_sent(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    class CancelsWhileSending:
        async def send(self, message: OutgoingMessage) -> str | None:
            assert message.notification_id is not None
            await change_row(sessionmaker, message.notification_id, status="cancelled")
            return "55"

    async with write_tx(sessionmaker) as s:
        row = await add_row(s, status="sending", claimed_at=T0)
    report = _report()
    await outbox._deliver(
        sessionmaker,
        {"tg_admin": CancelsWhileSending()},
        row.id,
        now_fn=lambda: T0,
        recipients=ADMIN,
        link_resolver=None,
        send_timeout_s=5.0,
        report=report,
    )
    assert (report.skipped, report.sent) == (1, 0)
    assert (await status_of(sessionmaker, row.id))[0] == "cancelled"


# --- claim limits ----------------------------------------------------------------------------


@pytest.mark.parametrize("limit", [0, -1, -100])
async def test_a_limit_below_one_claims_nothing(session: AsyncSession, limit: int) -> None:
    await add_row(session)
    await add_row(session)
    assert await claim_due(session, T0, limit) == []
    assert {n.status for n in await all_rows(session)} == {"pending"}


async def test_a_limit_of_one_claims_the_most_urgent_row(session: AsyncSession) -> None:
    await add_row(session, priority=5)
    urgent = await add_row(session, priority=1)
    assert [n.id for n in await claim_due(session, T0, 1)] == [urgent.id]


# --- enqueue: stored text and recipient characters -------------------------------------------


async def test_the_stored_context_keeps_cyrillic_readable(session: AsyncSession) -> None:
    context = sample_context("admin.alert_fired") | {"title": "Узел de-1 недоступен"}
    row = await enqueue(
        session,
        channel="tg_admin",
        template_key="admin.alert_fired",
        context=context,
        dedup_key="alert:12:fire",
        recipient=ADMIN_CHAT,
        now=T0,
    )
    assert row is not None
    assert "Узел de-1 недоступен" in row.context_json
    assert "\\u" not in row.context_json


async def test_the_stored_context_has_sorted_keys(session: AsyncSession) -> None:
    context = sample_context("admin.alert_fired") | {"zzz": 1, "aaa": 2}
    row = await enqueue(
        session,
        channel="tg_admin",
        template_key="admin.alert_fired",
        context=context,
        dedup_key="alert:12:fire",
        recipient=ADMIN_CHAT,
        now=T0,
    )
    assert row is not None
    keys = list(json.loads(row.context_json))
    assert keys == sorted(keys)
    assert {"aaa", "zzz"} <= set(keys)


@pytest.mark.parametrize("bad", ["12\x003", "12\x1f3", "12\x7f3", "12\n3", "12\r3", "12\t3"])
async def test_a_control_character_in_a_recipient_is_refused(
    session: AsyncSession, bad: str
) -> None:
    with pytest.raises(ValueError, match="recipient"):
        await enqueue(
            session,
            channel="tg_admin",
            template_key="admin.alert_fired",
            context=sample_context("admin.alert_fired"),
            dedup_key="alert:12:fire",
            recipient=bad,
            now=T0,
        )


@pytest.mark.parametrize("good", ["12 3", "12~3", "a@example.com,b@example.com"])
async def test_printable_characters_in_a_recipient_are_accepted(
    session: AsyncSession, good: str
) -> None:
    row = await enqueue(
        session,
        channel="email_admin",
        template_key="admin.alert_fired",
        context=sample_context("admin.alert_fired"),
        dedup_key="alert:12:fire",
        recipient=good,
        now=T0,
    )
    assert row is not None
    assert row.recipient == good


# --- fallback sweep --------------------------------------------------------------------------


async def test_one_existing_copy_does_not_hide_the_other_originals(session: AsyncSession) -> None:
    first = await add_row(session, status="failed", attempts=6, context=_alert_context_json())
    second = await add_row(session, status="failed", attempts=6, context=_alert_context_json())
    assert await create_fallback(session, first, T0, ADMIN) is not None
    made = await ensure_fallbacks(session, T0, ADMIN)
    assert [n.fallback_for for n in made] == [second.id]


async def test_a_corrupted_context_gives_no_copy_but_does_not_raise(session: AsyncSession) -> None:
    broken = await add_row(session, status="failed", attempts=6, context="not json at all")
    good = await add_row(session, status="failed", attempts=6, context=_alert_context_json())
    assert await create_fallback(session, broken, T0, ADMIN) is None
    made = await ensure_fallbacks(session, T0, ADMIN)
    assert [n.fallback_for for n in made] == [good.id]


async def test_a_non_object_context_gives_no_copy_but_does_not_raise(session: AsyncSession) -> None:
    broken = await add_row(session, status="failed", attempts=6, context="[1, 2]")
    assert await create_fallback(session, broken, T0, ADMIN) is None


def _alert_context_json() -> str:
    return json.dumps(sample_context("admin.alert_fired"), ensure_ascii=False)


# --- digest ----------------------------------------------------------------------------------

_USER = DigestUser(name="Иван", username="ivan", expires_at=T0)
_OVERAGE = DigestOverage(name="Иван", username="ivan", devices=4, allowed=3, started_at=T0)
_ALERT = DigestAlert(severity="info", title="x", since=T0)


@pytest.mark.parametrize(
    "field",
    ["expiring_today", "expiring_tomorrow", "expired_yesterday", "overages", "alerts"],
)
def test_any_single_section_makes_the_digest_not_quiet(field: str) -> None:
    day = date(2026, 10, 7)
    items: dict[str, DigestData] = {
        "expiring_today": DigestData(day=day, expiring_today=(_USER,)),
        "expiring_tomorrow": DigestData(day=day, expiring_tomorrow=(_USER,)),
        "expired_yesterday": DigestData(day=day, expired_yesterday=(_USER,)),
        "overages": DigestData(day=day, overages=(_OVERAGE,)),
        "alerts": DigestData(day=day, alerts=(_ALERT,)),
    }
    assert DigestData(day=day).is_quiet is True
    assert items[field].is_quiet is False


async def test_alerts_are_ordered_by_severity_before_age(session: AsyncSession) -> None:
    await add_alert(
        session, rule="a", subject_key="1", severity="info", title="инфо", first_at=T0 - 900
    )
    await add_alert(
        session, rule="b", subject_key="1", severity="warning", title="пред", first_at=T0 - 500
    )
    await add_alert(
        session, rule="c", subject_key="1", severity="critical", title="крит", first_at=T0 - 10
    )
    data = await collect_digest(session, T0)
    assert [a.title for a in data.alerts] == ["крит", "пред", "инфо"]


def test_severity_rank_puts_unknown_values_last() -> None:
    ranks = [outbox._severity_rank(s) for s in ("critical", "warning", "info", "bogus", "")]
    assert ranks == [0, 1, 2, 3, 3]
