"""The Telegram -> e-mail fallback (design 8.1): when, what it contains, idempotence."""

from __future__ import annotations

import json

import pytest
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from mtpanel.channels import ChannelError
from mtpanel.channels.render import sample_context
from mtpanel.db.engine import read_session, write_tx
from mtpanel.db.models import Notification
from mtpanel.domain import outbox
from mtpanel.domain.outbox import (
    FALLBACK_AFTER_FAILURES,
    FALLBACK_AFTER_S,
    FALLBACK_LOOKBACK_S,
    FALLBACK_NOTE,
    AdminRecipients,
    create_fallback,
    enqueue,
    ensure_fallbacks,
    needs_fallback,
    run_sender_once,
)
from tests.unit.test_outbox_support import (
    ADMIN,
    ADMIN_CHAT,
    ADMIN_EMAIL_ONLY,
    ADMIN_TG_ONLY,
    T0,
    FakeChannel,
    add_alert,
    add_row,
    all_rows,
    fetch,
    make_clock,
)

ALERT = sample_context("admin.alert_fired")


def row(**fields: object) -> Notification:
    """An unsaved row for the pure predicate."""
    base: dict[str, object] = {
        "channel": "tg_admin",
        "status": "pending",
        "attempts": 0,
        "not_before": T0,
        "fallback_for": None,
    }
    base.update(fields)
    return Notification(**base)


def test_the_constants_are_the_design_numbers() -> None:
    assert FALLBACK_AFTER_FAILURES == 3
    assert FALLBACK_AFTER_S == 600  # "Telegram unavailable for more than 10 minutes"
    assert FALLBACK_LOOKBACK_S == 24 * 3600


# --- needs_fallback (pure) ---------------------------------------------------------------------


@pytest.mark.parametrize(
    ("fields", "now", "expected"),
    [
        # failed: always (permanent error or six failures)
        ({"status": "failed", "attempts": 1}, T0, True),
        ({"status": "failed", "attempts": 6}, T0, True),
        ({"status": "failed", "attempts": 0}, T0, True),
        # pending, never tried: no
        ({"status": "pending", "attempts": 0}, T0 + 10**6, False),
        # pending after failures: three failures
        ({"status": "pending", "attempts": 1}, T0, False),
        ({"status": "pending", "attempts": 2}, T0, False),
        ({"status": "pending", "attempts": 3}, T0, True),
        ({"status": "pending", "attempts": 5}, T0, True),
        # pending after one failure: strictly more than 600 s since it became due
        ({"status": "pending", "attempts": 1}, T0 + 599, False),
        ({"status": "pending", "attempts": 1}, T0 + 600, False),
        ({"status": "pending", "attempts": 1}, T0 + 601, True),
        ({"status": "pending", "attempts": 2}, T0 + 601, True),
        # the age counts from not_before, not from when it was created
        ({"status": "pending", "attempts": 1, "not_before": T0 + 5000}, T0 + 5600, False),
        ({"status": "pending", "attempts": 1, "not_before": T0 + 5000}, T0 + 5601, True),
        # other states never qualify
        ({"status": "sending", "attempts": 3}, T0 + 10**6, False),
        ({"status": "sent", "attempts": 3}, T0 + 10**6, False),
        ({"status": "cancelled", "attempts": 3}, T0 + 10**6, False),
        ({"status": "unknown", "attempts": 3}, T0 + 10**6, False),
        ({"status": "suppressed", "attempts": 3}, T0 + 10**6, False),
        # other channels never qualify
        ({"channel": "email_admin", "status": "failed", "attempts": 6}, T0, False),
        ({"channel": "email_user", "status": "failed", "attempts": 6}, T0, False),
        # a tg_user message is copied to e-mail only after a final failure, never while retrying
        ({"channel": "tg_user", "status": "failed", "attempts": 6}, T0, True),
        ({"channel": "tg_user", "status": "failed", "attempts": 1}, T0, True),
        ({"channel": "tg_user", "status": "pending", "attempts": 5}, T0 + 10**6, False),
        ({"channel": "tg_user", "status": "failed", "attempts": 6, "fallback_for": 5}, T0, False),
        # a fallback copy is never copied again
        ({"status": "failed", "attempts": 6, "fallback_for": 5}, T0, False),
    ],
)
def test_needs_fallback_table(fields: dict[str, object], now: int, expected: bool) -> None:
    assert needs_fallback(row(**fields), now) is expected


# --- create_fallback ---------------------------------------------------------------------------


async def original(session: AsyncSession, **fields: object) -> Notification:
    alert = await add_alert(session)
    made = await enqueue(
        session,
        channel="tg_admin",
        template_key="admin.alert_fired",
        context=ALERT,
        dedup_key=f"alert:{alert.id}:fire",
        recipient=ADMIN_CHAT,
        priority=1,
        alert_id=alert.id,
        user_id=3,
        now=T0 - 700,
    )
    assert made is not None
    for key, value in fields.items():
        setattr(made, key, value)
    await session.flush()
    return made


async def test_the_copy_is_an_email_admin_notification(session: AsyncSession) -> None:
    orig = await original(session, status="failed", attempts=6)
    copy = await create_fallback(session, orig, T0, ADMIN)
    assert copy is not None
    assert copy.channel == "email_admin"
    assert copy.recipient == "admin@example.com,ops@example.com"
    assert copy.dedup_key == f"fb:{orig.id}"
    assert copy.fallback_for == orig.id
    assert copy.template_key == "admin.alert_fired"
    assert copy.alert_id == orig.alert_id
    assert copy.user_id == 3
    assert copy.priority == 1
    assert copy.status == "pending"
    assert copy.not_before == T0  # due at once, not at the original's time
    assert copy.created_at == T0
    assert copy.attempts == 0
    assert copy.include_links is False
    assert copy.reply_to_msg_id is None
    assert copy.subject == "[!!] Узел de-1: API не отвечает"
    assert copy.body.startswith("[!!] КРИТИЧНО: Узел de-1: API не отвечает")
    assert copy.body.endswith("\n\n" + FALLBACK_NOTE)
    assert json.loads(copy.context_json) == json.loads(orig.context_json)


async def test_the_copy_is_created_once(session: AsyncSession) -> None:
    orig = await original(session, status="failed")
    assert await create_fallback(session, orig, T0, ADMIN) is not None
    assert await create_fallback(session, orig, T0 + 60, ADMIN) is None
    count = await session.scalar(select(func.count()).select_from(Notification))
    assert count == 2


@pytest.mark.parametrize("recipients", [AdminRecipients(), ADMIN_TG_ONLY])
async def test_without_an_admin_email_there_is_no_copy(
    session: AsyncSession, recipients: AdminRecipients
) -> None:
    orig = await original(session, status="failed")
    assert await create_fallback(session, orig, T0, recipients) is None
    assert await ensure_fallbacks(session, T0, recipients) == []


async def test_the_original_is_left_untouched(session: AsyncSession) -> None:
    orig = await original(session, status="pending", attempts=3, next_attempt_at=T0 + 3600)
    await create_fallback(session, orig, T0, ADMIN)
    fresh = await fetch(session, orig.id)
    assert (fresh.status, fresh.attempts, fresh.next_attempt_at) == ("pending", 3, T0 + 3600)


async def test_the_copy_uses_an_edited_email_template(session: AsyncSession) -> None:
    from mtpanel.db.models import NotificationTemplate

    session.add(
        NotificationTemplate(
            key="admin.alert_fired",
            channel="email",
            subject="ТРЕВОГА {{ rule }}",
            body="Письмо: {{ title }}",
            is_default=False,
            updated_at=T0,
        )
    )
    orig = await original(session, status="failed")
    copy = await create_fallback(session, orig, T0, ADMIN)
    assert copy is not None
    assert copy.subject == "ТРЕВОГА node_api_down"
    assert copy.body == f"Письмо: Узел de-1: API не отвечает\n\n{FALLBACK_NOTE}"


# --- ensure_fallbacks (the sweep) --------------------------------------------------------------


async def test_the_sweep_creates_copies_for_qualifying_rows_only(session: AsyncSession) -> None:
    failed = await add_row(session, status="failed", attempts=6, not_before=T0 - 100)
    three = await add_row(session, status="pending", attempts=3, not_before=T0 - 100)
    young = await add_row(session, status="pending", attempts=1, not_before=T0 - 600)
    untried = await add_row(session, status="pending", attempts=0, not_before=T0 - 5000)
    sending = await add_row(session, status="sending", attempts=3, not_before=T0 - 5000)
    sent = await add_row(session, status="sent", attempts=3, not_before=T0 - 5000)
    mail = await add_row(
        session, channel="email_admin", status="failed", attempts=6, not_before=T0 - 100
    )
    for r in (failed, three, young, untried, sending, sent, mail):
        r.body = "тело"
        r.context_json = json.dumps(ALERT)
    created = await ensure_fallbacks(session, T0, ADMIN)
    assert sorted(c.fallback_for or 0 for c in created) == sorted([failed.id, three.id])
    assert all(c.channel == "email_admin" for c in created)


async def test_the_sweep_ten_minute_boundary_is_strict(session: AsyncSession) -> None:
    # (a lone row: a row older than ten minutes is an outage, and then every failed row qualifies)
    young = await add_row(session, status="pending", attempts=1, not_before=T0 - 600)
    young.context_json = json.dumps(ALERT)
    assert await ensure_fallbacks(session, T0, ADMIN) == []
    slow = await add_row(session, status="pending", attempts=1, not_before=T0 - 601)
    slow.context_json = json.dumps(ALERT)
    created = await ensure_fallbacks(session, T0, ADMIN)
    # The slow row proves an outage, so the young one (one failure, due ten minutes ago) goes too.
    assert sorted(c.fallback_for or 0 for c in created) == sorted([young.id, slow.id])


async def test_the_sweep_is_idempotent(session: AsyncSession) -> None:
    r = await add_row(session, status="failed", attempts=6, not_before=T0 - 100)
    r.context_json = json.dumps(ALERT)
    assert len(await ensure_fallbacks(session, T0, ADMIN)) == 1
    assert await ensure_fallbacks(session, T0 + 60, ADMIN) == []
    assert await ensure_fallbacks(session, T0 + 120, ADMIN) == []
    rows = await all_rows(session)
    assert [x.fallback_for for x in rows] == [None, r.id]


async def test_the_sweep_skips_notifications_older_than_the_lookback(session: AsyncSession) -> None:
    old = await add_row(
        session, status="failed", attempts=6, not_before=T0 - FALLBACK_LOOKBACK_S - 1
    )
    edge = await add_row(session, status="failed", attempts=6, not_before=T0 - FALLBACK_LOOKBACK_S)
    for r in (old, edge):
        r.context_json = json.dumps(ALERT)
    created = await ensure_fallbacks(session, T0, ADMIN)
    assert [c.fallback_for for c in created] == [edge.id]


async def test_the_sweep_does_not_copy_a_copy(session: AsyncSession) -> None:
    orig = await add_row(session, status="failed", attempts=6, not_before=T0 - 10)
    orig.context_json = json.dumps(ALERT)
    first = await ensure_fallbacks(session, T0, ADMIN)
    assert len(first) == 1
    first[0].channel = "tg_admin"  # even a (hypothetical) tg copy in a failed state is not copied
    first[0].status = "failed"
    first[0].attempts = 6
    await session.flush()
    assert await ensure_fallbacks(session, T0, ADMIN) == []


# --- through the sender ------------------------------------------------------------------------


async def queue_alert(sm: async_sessionmaker[AsyncSession], now: int = T0) -> int:
    async with write_tx(sm) as s:
        alert = await add_alert(s)
        made = await enqueue(
            s,
            channel="tg_admin",
            template_key="admin.alert_fired",
            context=ALERT,
            dedup_key=f"alert:{alert.id}:fire",
            recipient=ADMIN_CHAT,
            alert_id=alert.id,
            now=now,
        )
        assert made is not None
        return made.id


async def rows_by_channel(sm: async_sessionmaker[AsyncSession], channel: str) -> list[Notification]:
    async with read_session(sm) as s:
        return [r for r in await all_rows(s) if r.channel == channel]


async def test_three_telegram_failures_create_one_email_copy(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    clock = make_clock()
    nid = await queue_alert(sessionmaker)
    telegram = FakeChannel([ChannelError("transient", "down")] * 10)
    mail = FakeChannel(prefix="mid-")
    channels = {"tg_admin": telegram, "email_admin": mail}
    # attempt 1 at T0, attempt 2 after 1 minute, attempt 3 after 5 more minutes
    timeline = []
    for offset in (0, 60, 360):
        clock.set(T0 + offset)
        report = await run_sender_once(sessionmaker, channels, clock, recipients=ADMIN)
        timeline.append((offset, report.sent, report.retried, report.fallbacks_created))
    assert timeline == [(0, 0, 1, 0), (60, 0, 1, 0), (360, 0, 1, 1)]
    copies = await rows_by_channel(sessionmaker, "email_admin")
    assert len(copies) == 1
    assert copies[0].fallback_for == nid
    assert copies[0].dedup_key == f"fb:{nid}"
    async with read_session(sessionmaker) as s:
        original_row = await fetch(s, nid)
    assert original_row.status == "pending"  # the Telegram original keeps retrying
    assert original_row.attempts == 3
    # The copy goes out on the next cycle.
    clock.set(T0 + 361)
    report = await run_sender_once(sessionmaker, channels, clock, recipients=ADMIN)
    assert report.sent == 1
    assert [m.recipient for m in mail.sent] == ["admin@example.com,ops@example.com"]
    assert mail.sent[0].subject == "[!!] Узел de-1: API не отвечает"
    assert mail.sent[0].body.endswith(FALLBACK_NOTE)


async def test_a_permanent_telegram_error_falls_back_at_once(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    clock = make_clock()
    nid = await queue_alert(sessionmaker)
    channels = {
        "tg_admin": FakeChannel([ChannelError("permanent", "bot was blocked by the user")]),
        "email_admin": FakeChannel(),
    }
    report = await run_sender_once(sessionmaker, channels, clock, recipients=ADMIN)
    assert (report.failed, report.fallbacks_created) == (1, 1)
    async with read_session(sessionmaker) as s:
        assert (await fetch(s, nid)).status == "failed"
    assert len(await rows_by_channel(sessionmaker, "email_admin")) == 1


async def test_a_missing_telegram_channel_falls_back_to_email(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    clock = make_clock()
    await queue_alert(sessionmaker)
    mail = FakeChannel()
    report = await run_sender_once(sessionmaker, {"email_admin": mail}, clock, recipients=ADMIN)
    assert (report.failed, report.fallbacks_created) == (1, 1)
    clock.advance(1)
    report2 = await run_sender_once(sessionmaker, {"email_admin": mail}, clock, recipients=ADMIN)
    assert report2.sent == 1
    assert len(mail.sent) == 1


async def test_ten_minutes_of_telegram_unavailability_creates_the_copy_by_the_sweep(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    clock = make_clock()
    nid = await queue_alert(sessionmaker)
    # A flood-wait of an hour: attempt 1 fails with 429, the next attempt is an hour away.
    telegram = FakeChannel([ChannelError("rate_limited", "flood", retry_after=3600)] * 3)
    channels = {"tg_admin": telegram, "email_admin": FakeChannel()}
    report = await run_sender_once(sessionmaker, channels, clock, recipients=ADMIN)
    assert (report.retried, report.fallbacks_created) == (1, 0)
    async with read_session(sessionmaker) as s:
        assert (await fetch(s, nid)).next_attempt_at == T0 + 3600
    clock.set(T0 + 600)  # exactly ten minutes: not yet "more than"
    report = await run_sender_once(sessionmaker, channels, clock, recipients=ADMIN)
    assert report.fallbacks_created == 0
    assert report.claimed == 0
    clock.set(T0 + 601)
    report = await run_sender_once(sessionmaker, channels, clock, recipients=ADMIN)
    assert report.fallbacks_created == 1
    assert report.claimed == 1  # the copy is claimed in the same cycle (the sweep runs first)
    assert len(telegram.sent) == 1  # the original was not retried early
    clock.set(T0 + 700)
    report = await run_sender_once(sessionmaker, channels, clock, recipients=ADMIN)
    assert report.fallbacks_created == 0


async def test_no_email_configured_means_no_copy_and_no_error(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    clock = make_clock()
    await queue_alert(sessionmaker)
    channels = {"tg_admin": FakeChannel([ChannelError("permanent", "blocked")])}
    report = await run_sender_once(sessionmaker, channels, clock, recipients=ADMIN_TG_ONLY)
    assert (report.failed, report.fallbacks_created) == (1, 0)
    assert await rows_by_channel(sessionmaker, "email_admin") == []


async def test_a_telegram_success_never_creates_a_copy(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    clock = make_clock()
    await queue_alert(sessionmaker)
    channels = {"tg_admin": FakeChannel(), "email_admin": FakeChannel()}
    report = await run_sender_once(sessionmaker, channels, clock, recipients=ADMIN)
    assert (report.sent, report.fallbacks_created) == (1, 0)
    assert await rows_by_channel(sessionmaker, "email_admin") == []


async def test_the_email_copy_that_fails_is_not_copied_again(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    clock = make_clock()
    await queue_alert(sessionmaker)
    channels = {
        "tg_admin": FakeChannel([ChannelError("permanent", "blocked")]),
        "email_admin": FakeChannel([ChannelError("permanent", "smtp down")]),
    }
    await run_sender_once(sessionmaker, channels, clock, recipients=ADMIN)
    clock.advance(1)
    report = await run_sender_once(sessionmaker, channels, clock, recipients=ADMIN)
    assert report.failed == 1
    rows = await rows_by_channel(sessionmaker, "email_admin")
    assert len(rows) == 1
    assert rows[0].status == "failed"
    # No notify_failed either: an admin message about a failed admin message would loop.
    async with read_session(sessionmaker) as s:
        assert len(await all_rows(s)) == 2


def test_the_note_is_russian_and_mentions_telegram() -> None:
    assert "Telegram" in outbox.FALLBACK_NOTE
    assert "e-mail" in outbox.FALLBACK_NOTE


def test_unused_recipient_constants_exist() -> None:
    assert ADMIN_EMAIL_ONLY.email_recipient == "admin@example.com,ops@example.com"
