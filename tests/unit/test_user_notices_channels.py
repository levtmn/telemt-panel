"""User messages go to every enabled channel: two rows, dedup keys, fallback, renewal, trial."""

# ruff: noqa: PT018

from __future__ import annotations

from datetime import date, datetime
from pathlib import Path

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from mtpanel.db.enums import NotificationChannel as Ch
from mtpanel.db.models import Notification, Plan, ReminderRule, User
from mtpanel.domain import billing, outbox
from mtpanel.domain import user_notices as un
from mtpanel.domain.expiry_cut import cut_expired
from mtpanel.domain.trial_lifecycle import run_lifecycle
from mtpanel.timeutil import MSK
from tests.unit.test_billing_support import renew_args
from tests.unit.test_domain_support import make_clock, make_plan, make_user
from tests.unit.test_trials_lifecycle import make_trial
from tests.unit.trial_support import managed_node

TG = 555_000_111
MAIL = "ivan@example.com"


def at(y: int, mo: int, d: int, h: int = 0, mi: int = 0) -> int:
    return int(datetime(y, mo, d, h, mi, tzinfo=MSK).timestamp())


NOW = at(2026, 10, 7, 12, 0)


async def user_with(
    session: AsyncSession,
    *,
    telegram: bool = True,
    email: str | None = MAIL,
    notify_email: bool = True,
    on: date = date(2026, 10, 8),
) -> User:
    plan = await make_plan(session)
    user = await make_user(session, plan, "ivan", expires_on=on, email=email)
    user.notify_email = notify_email
    if telegram:
        user.telegram_user_id = TG
        user.telegram_state = "started"
        user.notify_telegram = True
    await session.flush()
    return user


async def add_rule(session: AsyncSession) -> None:
    session.add(
        ReminderRule(
            offset_days=-1,
            send_at_local="12:00",
            audience="user",
            template_key="user.reminder",
            plan_kinds="paid,trial,free",
            enabled=True,
        )
    )
    await session.flush()


async def notes(session: AsyncSession, template: str | None = None) -> list[Notification]:
    query = select(Notification).order_by(Notification.id).execution_options(populate_existing=True)
    if template is not None:
        query = query.where(Notification.template_key == template)
    return list((await session.scalars(query)).all())


def keys(rows: list[Notification]) -> list[tuple[str, str]]:
    return [(r.channel, r.dedup_key) for r in rows]


# --- pure ---------------------------------------------------------------------------------------


def test_resolve_deliveries_lists_every_usable_channel() -> None:
    both = un.resolve_deliveries(
        MAIL, True, telegram_user_id=TG, telegram_state="linked", notify_telegram=True
    )
    assert [(d.channel, d.recipient) for d in both] == [
        (Ch.TG_USER, str(TG)),
        (Ch.EMAIL_USER, MAIL),
    ]
    mail_only = un.resolve_deliveries(MAIL, True)
    assert [(d.channel, d.suppressed) for d in mail_only] == [(Ch.EMAIL_USER, False)]
    tg_only = un.resolve_deliveries(
        MAIL, False, telegram_user_id=TG, telegram_state="started", notify_telegram=True
    )
    assert [d.channel for d in tg_only] == [Ch.TG_USER]
    assert (
        un.resolve_delivery(
            MAIL, True, telegram_user_id=TG, telegram_state="started", notify_telegram=True
        )
        == both[0]
    )


@pytest.mark.parametrize(("email", "notify"), [(None, True), (MAIL, False), ("a,b@x.org", True)])
def test_no_usable_channel_is_one_suppressed_email_delivery(
    email: str | None, notify: bool
) -> None:
    (only,) = un.resolve_deliveries(email, notify)
    assert only.channel is Ch.EMAIL_USER and only.suppressed
    assert un.resolve_delivery(email, notify) == only


# --- the five messages, both channels -----------------------------------------------------------


async def test_reminder_both_channels_and_a_second_pass_adds_nothing(session: AsyncSession) -> None:
    await managed_node(session)
    user = await user_with(session)
    await add_rule(session)
    report = await un.plan_reminders(session, NOW)
    assert (report.candidates, report.queued, report.duplicates) == (1, 2, 0)
    rows = await notes(session)
    base = f"rem:1:{user.id}:{user.expires_at}"
    assert keys(rows) == [("tg_user", base), ("email_user", base + ":email")]
    assert [r.recipient for r in rows] == [str(TG), MAIL]
    again = await un.plan_reminders(session, NOW + 300)
    assert (again.queued, again.duplicates) == (0, 1)
    assert len(await notes(session)) == 2


async def test_reminder_telegram_only_keeps_the_base_key(session: AsyncSession) -> None:
    await managed_node(session)
    user = await user_with(session, notify_email=False)
    await add_rule(session)
    assert (await un.plan_reminders(session, NOW)).queued == 1
    (row,) = await notes(session)
    assert keys([row]) == [("tg_user", f"rem:1:{user.id}:{user.expires_at}")]


async def test_reminder_email_only_keeps_the_base_key(session: AsyncSession) -> None:
    await managed_node(session)
    user = await user_with(session, telegram=False)
    await add_rule(session)
    assert (await un.plan_reminders(session, NOW)).queued == 1
    (row,) = await notes(session)
    assert keys([row]) == [("email_user", f"rem:1:{user.id}:{user.expires_at}")]


async def test_reminder_without_any_channel_is_one_suppressed_row(session: AsyncSession) -> None:
    await managed_node(session)
    await user_with(session, telegram=False, email=None)
    await add_rule(session)
    report = await un.plan_reminders(session, NOW)
    assert (report.queued, report.suppressed) == (0, 1)
    (row,) = await notes(session)
    assert row.status == "suppressed" and row.channel == "email_user"


async def test_a_base_row_that_exists_already_adds_no_email_row(session: AsyncSession) -> None:
    """Planned before the upgrade (e-mail flag on): no late e-mail next to the old row."""
    await managed_node(session)
    user = await user_with(session)
    await add_rule(session)
    base = f"rem:1:{user.id}:{user.expires_at}"
    await outbox.enqueue(
        session,
        channel="tg_user",
        template_key="user.reminder",
        context=un.user_context(
            username="ivan",
            display_name="Ivan",
            expires_at=user.expires_at,
            now=NOW,
            admin_contact="",
            bot_link="",
        ),
        dedup_key=base,
        recipient=str(TG),
        user_id=user.id,
        now=NOW - 60,
    )
    report = await un.plan_reminders(session, NOW)
    assert (report.queued, report.duplicates) == (0, 1)
    assert keys(await notes(session)) == [("tg_user", base)]


async def test_expired_both_channels(session: AsyncSession) -> None:
    user = await user_with(session, on=date(2026, 10, 5))
    exp = user.expires_at or 0
    assert await un.enqueue_expired(session, user, exp, exp + 30) == (True, False)
    assert keys(await notes(session)) == [
        ("tg_user", f"exp:{user.id}:{exp}"),
        ("email_user", f"exp:{user.id}:{exp}:email"),
    ]
    assert await un.enqueue_expired(session, user, exp, exp + 90) == (False, False)
    assert len(await notes(session)) == 2


async def test_renewed_both_channels_and_the_renewal_cancels_both_reminders(
    session: AsyncSession,
) -> None:
    await managed_node(session)
    user = await user_with(session, on=date(2026, 10, 8))
    await add_rule(session)
    await un.plan_reminders(session, NOW)
    reminders = await notes(session, "user.reminder")
    assert len(reminders) == 2 and {r.status for r in reminders} == {"pending"}
    clock = make_clock()
    plan_row = await session.get(Plan, user.plan_id)
    assert plan_row is not None
    await billing.renew(
        session,
        user.id,
        clock=clock,
        notifier=un.default_notifier,
        **renew_args(plan_row, date(2026, 11, 10)),
    )
    reminders = await notes(session, "user.reminder")
    assert {r.status for r in reminders} == {"cancelled"}
    renewed = await notes(session, "user.renewed")
    assert [r.channel for r in renewed] == ["tg_user", "email_user"]
    assert renewed[1].dedup_key == renewed[0].dedup_key + ":email"
    assert {r.status for r in renewed} == {"pending"}


async def test_welcome_is_once_per_channel_and_resend_twice_in_a_minute_is_one_pair(
    session: AsyncSession,
) -> None:
    await _welcome_world(session)
    user = (await session.scalars(select(User))).one()
    first = await un.queue_welcome(session, user, now=NOW)
    assert first.queued
    assert keys(await notes(session)) == [
        ("tg_user", f"welcome:{user.id}"),
        ("email_user", f"welcome:{user.id}:email"),
    ]
    again = await un.queue_welcome(session, user, now=NOW + 5)
    assert not again.queued and len(await notes(session)) == 2
    assert (await un.queue_welcome(session, user, now=NOW + 100, resend=True)).queued
    assert not (await un.queue_welcome(session, user, now=NOW + 110, resend=True)).queued
    rows = await notes(session)
    minute = (NOW + 100) // 60
    assert [r.dedup_key for r in rows[2:]] == [
        f"welcome:{user.id}:{minute}",
        f"welcome:{user.id}:{minute}:email",
    ]


async def test_welcome_without_any_channel_is_suppressed(session: AsyncSession) -> None:
    await _welcome_world(session, telegram=False, email=None)
    user = (await session.scalars(select(User))).one()
    result = await un.queue_welcome(session, user, now=NOW)
    assert (result.queued, result.suppressed) == (False, True)
    (row,) = await notes(session)
    assert row.status == "suppressed"


async def _welcome_world(
    session: AsyncSession, *, telegram: bool = True, email: str | None = MAIL
) -> None:
    await managed_node(session)
    await user_with(session, telegram=telegram, email=email, on=date(2026, 10, 20))


async def test_trial_ended_both_channels(session: AsyncSession, tmp_path: Path) -> None:
    await managed_node(session)
    user, trial = await make_trial(session, tmp_path)
    user.telegram_user_id = TG
    user.telegram_state = "started"
    user.notify_telegram = True
    user.notify_email = True
    await session.flush()
    await cut_expired(session, trial.expires_at)
    report = await run_lifecycle(session, trial.expires_at + 10, delete_after_days=7)
    assert report.ended_mails == 1
    rows = await notes(session, "user.trial_ended")
    assert keys(rows) == [
        ("tg_user", f"trialend:{trial.id}"),
        ("email_user", f"trialend:{trial.id}:email"),
    ]


# --- the Telegram fallback ----------------------------------------------------------------------


async def _fail_telegram(session: AsyncSession, now: int) -> list[Notification]:
    original = (await notes(session, "user.reminder"))[0]
    original.status = "failed"
    return await outbox._ensure_user_fallbacks(session, now)


async def test_a_failed_telegram_row_with_an_email_sibling_gets_no_fb_copy(
    session: AsyncSession,
) -> None:
    await managed_node(session)
    await user_with(session)
    await add_rule(session)
    await un.plan_reminders(session, NOW)
    assert await _fail_telegram(session, NOW + 10) == []
    assert [r.dedup_key.startswith("fb:") for r in await notes(session)] == [False, False]


async def test_a_failed_telegram_row_without_a_sibling_still_gets_the_copy(
    session: AsyncSession,
) -> None:
    await managed_node(session)
    await user_with(session)
    await add_rule(session)
    await un.plan_reminders(session, NOW)
    sibling = (await notes(session))[1]
    await session.delete(sibling)
    await session.flush()
    made = await _fail_telegram(session, NOW + 10)
    assert [m.dedup_key for m in made] == [f"fb:{(await notes(session))[0].id}"]
    assert made[0].channel == "email_user"
