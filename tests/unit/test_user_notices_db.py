"""The reminder scheduler, the "expired"/"renewed" messages and the default rule, on a real DB."""

from __future__ import annotations

import json
from datetime import date, datetime

import pytest
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from mtpanel.db.models import Notification, Plan, ReminderRule, Setting, User
from mtpanel.domain import billing, users
from mtpanel.domain import user_notices as un
from mtpanel.timeutil import MSK, FakeClock
from tests.unit.test_billing_support import renew_args
from tests.unit.test_domain_support import make_clock, make_plan, make_user

SECRET = "00112233445566778899aabbccddeeff"


def at(y: int, mo: int, d: int, h: int = 0, mi: int = 0, s: int = 0) -> int:
    return int(datetime(y, mo, d, h, mi, s, tzinfo=MSK).timestamp())


NOW = at(2026, 10, 7, 12, 0, 0)  # the day before the 8th, at send_at


async def add_rule(session: AsyncSession, **kw: object) -> ReminderRule:
    fields: dict[str, object] = {
        "offset_days": -1,
        "send_at_local": "12:00",
        "audience": "user",
        "template_key": "user.reminder",
        "plan_kinds": "paid,trial,free",
        "enabled": True,
    }
    fields.update(kw)
    row = ReminderRule(**fields)
    session.add(row)
    await session.flush()
    return row


async def notes(session: AsyncSession, **where: object) -> list[Notification]:
    query = select(Notification).order_by(Notification.id)
    for key, value in where.items():
        query = query.where(getattr(Notification, key) == value)
    return list((await session.scalars(query)).all())


async def paid_user(
    session: AsyncSession,
    name: str = "ivan",
    on: date | None = date(2026, 10, 8),
    *,
    email: str | None = "ivan@example.com",
    plan: Plan | None = None,
) -> User:
    plan = plan or await make_plan(session)
    user = await make_user(session, plan, name, expires_on=on, email=email)
    return user


# --- the happy path --------------------------------------------------------------------------


async def test_a_reminder_is_queued_with_every_field(session: AsyncSession) -> None:
    rule = await add_rule(session)
    user = await paid_user(session)
    report = await un.plan_reminders(session, NOW)
    assert (report.rules, report.candidates, report.queued) == (1, 1, 1)
    (row,) = await notes(session)
    assert row.dedup_key == f"rem:{rule.id}:{user.id}:{user.expires_at}"
    assert row.template_key == "user.reminder"
    assert row.channel == "email_user"
    assert row.recipient == "ivan@example.com"
    assert row.user_id == user.id
    assert row.ref_expires_at == user.expires_at
    assert row.status == "pending"
    assert row.not_before == NOW
    assert row.priority == 5
    assert row.include_links is False
    assert row.subject == "Доступ к прокси действует до 08.10.2026"
    assert "до 08.10.2026 (23:59 МСК)" in row.body
    assert "1 день" in row.body
    ctx = json.loads(row.context_json)
    assert ctx["links"] == []
    assert ctx["username"] == "ivan"
    assert ctx["days_left"] == 1


async def test_a_second_pass_is_a_no_op(session: AsyncSession) -> None:
    await add_rule(session)
    await paid_user(session)
    await un.plan_reminders(session, NOW)
    again = await un.plan_reminders(session, NOW + 300)
    assert (again.queued, again.duplicates, again.candidates) == (0, 1, 1)
    assert len(await notes(session)) == 1


async def test_nothing_before_the_send_time(session: AsyncSession) -> None:
    await add_rule(session)
    await paid_user(session)
    report = await un.plan_reminders(session, NOW - 1)
    assert (report.rules, report.queued) == (0, 0)
    assert await notes(session) == []
    assert (await un.plan_reminders(session, NOW)).queued == 1


async def test_a_missed_window_is_sent_late_the_same_day(session: AsyncSession) -> None:
    await add_rule(session)
    await paid_user(session)
    late = at(2026, 10, 7, 21, 59, 59)
    assert (await un.plan_reminders(session, late)).queued == 1
    (row,) = await notes(session)
    assert row.not_before == late


async def test_a_day_that_has_passed_is_skipped(session: AsyncSession) -> None:
    await add_rule(session)
    await paid_user(session)
    assert (await un.plan_reminders(session, at(2026, 10, 8, 12, 0, 0))).queued == 0
    assert (await un.plan_reminders(session, at(2026, 10, 8, 0, 0, 0))).queued == 0
    assert await notes(session) == []


async def test_quiet_hours_are_skipped_not_deferred(session: AsyncSession) -> None:
    await add_rule(session)
    await paid_user(session)
    assert (await un.plan_reminders(session, at(2026, 10, 7, 22, 0, 0))).queued == 0
    assert (await un.plan_reminders(session, at(2026, 10, 7, 23, 59, 59))).queued == 0
    assert await notes(session) == []


async def test_the_other_offsets_and_send_times(session: AsyncSession) -> None:
    await add_rule(session, offset_days=-3, send_at_local="09:00")
    await paid_user(session, on=date(2026, 10, 10))
    assert (await un.plan_reminders(session, at(2026, 10, 7, 8, 59, 59))).queued == 0
    assert (await un.plan_reminders(session, at(2026, 10, 7, 9, 0, 0))).queued == 1


# --- who is reminded -------------------------------------------------------------------------


async def test_only_active_non_system_users_with_an_expiry(session: AsyncSession) -> None:
    await add_rule(session)
    plan = await make_plan(session)
    await make_user(session, plan, "ok", expires_on=date(2026, 10, 8), email="a@example.com")
    gone = await make_user(session, plan, "gone", expires_on=date(2026, 10, 8), email="b@x.com")
    off = await make_user(session, plan, "off", expires_on=date(2026, 10, 8), email="c@x.com")
    sysu = await make_user(session, plan, "sysu", expires_on=date(2026, 10, 8), email="d@x.com")
    await make_user(session, plan, "noexp", expires_on=None, email="e@example.com")
    await make_user(session, plan, "other", expires_on=date(2026, 10, 9), email="f@example.com")
    await users.set_status(session, off.id, actor="admin:1", status="disabled", reason="admin")
    await users.soft_delete_user(session, gone.id, actor="admin:1")
    sysu.is_system = True
    await session.flush()
    report = await un.plan_reminders(session, NOW)
    assert report.queued == 1
    (row,) = await notes(session)
    assert row.recipient == "a@example.com"


async def test_plan_kinds_filter_the_audience(session: AsyncSession) -> None:
    await add_rule(session, plan_kinds="paid")
    paid = await make_plan(session)
    trial = await make_plan(
        session,
        code="t",
        name="Пробный",
        kind="trial",
        period_unit="day",
        period_count=3,
        price_minor=0,
    )
    free = await make_plan(
        session,
        code="f",
        name="Бесплатный",
        kind="free",
        devices=None,
        period_unit=None,
        period_count=None,
        price_minor=0,
    )
    for name, plan in (("p", paid), ("t", trial), ("f", free)):
        await make_user(session, plan, name, expires_on=date(2026, 10, 8), email=f"{name}@x.org")
    assert (await un.plan_reminders(session, NOW)).queued == 1
    (row,) = await notes(session)
    assert row.recipient == "p@x.org"


async def test_free_users_with_an_expiry_are_reminded_by_the_default_kinds(
    session: AsyncSession,
) -> None:
    await add_rule(session)
    free = await make_plan(
        session,
        code="f",
        name="Бесплатный",
        kind="free",
        devices=None,
        period_unit=None,
        period_count=None,
        price_minor=0,
    )
    await make_user(session, free, "f", expires_on=date(2026, 10, 8), email="f@x.org")
    assert (await un.plan_reminders(session, NOW)).queued == 1


# --- no usable mailbox -----------------------------------------------------------------------


@pytest.mark.parametrize(
    ("email", "notify", "reason"),
    [
        (None, True, "у пользователя не указана почта"),
        ("a@example.com", False, "почтовые уведомления отключены у пользователя"),
        ("not-an-address", True, "адрес почты пользователя некорректен"),
    ],
)
async def test_no_mailbox_leaves_a_suppressed_record_only(
    session: AsyncSession, email: str | None, notify: bool, reason: str
) -> None:
    await add_rule(session)
    user = await paid_user(session, email=None)
    user.email = email
    user.notify_email = notify
    await session.flush()
    report = await un.plan_reminders(session, NOW)
    assert (report.queued, report.suppressed) == (0, 1)
    (row,) = await notes(session)
    assert row.status == "suppressed"
    assert row.last_error == reason
    assert row.recipient == ""
    assert row.sent_at is None
    again = await un.plan_reminders(session, NOW + 300)
    assert (again.suppressed, again.duplicates) == (0, 1)
    assert len(await notes(session)) == 1


# --- rules -----------------------------------------------------------------------------------


async def test_disabled_and_admin_rules_do_nothing(session: AsyncSession) -> None:
    await add_rule(session, enabled=False)
    await add_rule(session, audience="admin")
    await paid_user(session)
    report = await un.plan_reminders(session, NOW)
    assert (report.rules, report.queued) == (0, 0)


async def test_two_rules_make_two_independent_reminders(session: AsyncSession) -> None:
    first = await add_rule(session, offset_days=-1)
    second = await add_rule(session, offset_days=-1, send_at_local="13:00")
    user = await paid_user(session)
    assert (await un.plan_reminders(session, NOW)).queued == 1  # the 13:00 rule is not due yet
    assert (await un.plan_reminders(session, NOW + 3600)).queued == 1
    keys = {n.dedup_key for n in await notes(session)}
    assert keys == {
        f"rem:{first.id}:{user.id}:{user.expires_at}",
        f"rem:{second.id}:{user.id}:{user.expires_at}",
    }


async def test_a_malformed_rule_is_skipped_and_counted(session: AsyncSession) -> None:
    await add_rule(session, send_at_local="noon")
    await add_rule(session)
    await paid_user(session)
    report = await un.plan_reminders(session, NOW)
    assert (report.bad_rules, report.queued) == (1, 1)


async def test_a_rule_with_a_missing_template_does_not_stop_the_others(
    session: AsyncSession,
) -> None:
    await add_rule(session, template_key="user.no_such_template")
    await add_rule(session)
    await paid_user(session)
    report = await un.plan_reminders(session, NOW)
    assert (report.bad_rules, report.queued) == (1, 1)
    assert [n.template_key for n in await notes(session)] == ["user.reminder"]


async def test_a_renewed_term_gets_its_own_reminder(session: AsyncSession) -> None:
    rule = await add_rule(session)
    user = await paid_user(session)
    await un.plan_reminders(session, NOW)
    first = user.expires_at
    await users.set_expiry(session, user.id, actor="admin:1", expires_on=date(2026, 11, 8))
    assert (await un.plan_reminders(session, NOW + 600)).queued == 0
    later = at(2026, 11, 7, 12, 0, 0)
    assert (await un.plan_reminders(session, later)).queued == 1
    keys = [n.dedup_key for n in await notes(session)]
    assert keys == [
        f"rem:{rule.id}:{user.id}:{first}",
        f"rem:{rule.id}:{user.id}:{user.expires_at}",
    ]


async def test_a_reminder_for_a_nonstandard_expiry_shows_its_time(session: AsyncSession) -> None:
    await add_rule(session)
    user = await paid_user(session)
    user.expires_at = at(2026, 10, 8, 8, 30, 0)
    user.expiry_nonstandard = True
    await session.flush()
    assert (await un.plan_reminders(session, NOW)).queued == 1
    (row,) = await notes(session)
    assert "08.10.2026 (08:30 МСК)" in row.body


# --- secrets never reach the stored text -----------------------------------------------------


async def test_no_secret_in_the_stored_rows(session: AsyncSession) -> None:
    await add_rule(session)
    plan = await make_plan(session)
    user = await make_user(
        session, plan, "ivan", expires_on=date(2026, 10, 8), email="ivan@example.com", secret=SECRET
    )
    await un.plan_reminders(session, NOW)
    await un.enqueue_expired(session, user, user.expires_at or 0, NOW)
    for row in await notes(session):
        for text in (row.body, row.subject or "", row.context_json):
            assert SECRET not in text
            assert "ee" + SECRET not in text


# --- the admin contact -----------------------------------------------------------------------


@pytest.mark.parametrize(
    ("stored", "expected"),
    [
        (None, ""),
        ('"@admin"', "@admin"),
        ('"  @admin \\n second  "', "@admin second"),
        ("123", ""),
        ("not json", ""),
        ('["x"]', ""),
        (json.dumps("x" * 500), "x" * 200),
    ],
)
async def test_admin_contact_setting(
    session: AsyncSession, stored: str | None, expected: str
) -> None:
    if stored is not None:
        session.add(Setting(key=un.ADMIN_CONTACT_KEY, value_json=stored, updated_at=0))
        await session.flush()
    assert await un.load_admin_contact(session) == expected


async def test_the_admin_contact_reaches_the_text(session: AsyncSession) -> None:
    session.add(Setting(key=un.ADMIN_CONTACT_KEY, value_json='"@example_admin"', updated_at=0))
    await add_rule(session)
    await paid_user(session)
    await un.plan_reminders(session, NOW)
    (row,) = await notes(session)
    assert "свяжитесь с администратором: @example_admin." in row.body


# --- user.expired ----------------------------------------------------------------------------


async def test_enqueue_expired_fields(session: AsyncSession) -> None:
    user = await paid_user(session, on=date(2026, 10, 5))
    exp = user.expires_at or 0
    now = exp + 30
    assert await un.enqueue_expired(session, user, exp, now) == (True, False)
    (row,) = await notes(session)
    assert row.dedup_key == f"exp:{user.id}:{exp}"
    assert row.template_key == "user.expired"
    assert row.ref_expires_at == exp
    assert row.not_before == at(2026, 10, 6, 10, 0, 0)
    assert row.status == "pending"
    assert row.subject == "Доступ к прокси закончился 05.10.2026"
    assert "истёк 05.10.2026 (23:59 МСК)" in row.body
    assert await un.enqueue_expired(session, user, exp, now + 60) == (False, False)
    assert len(await notes(session)) == 1


async def test_enqueue_expired_without_a_mailbox_is_suppressed(session: AsyncSession) -> None:
    user = await paid_user(session, on=date(2026, 10, 5), email=None)
    created, suppressed = await un.enqueue_expired(session, user, user.expires_at or 0, 0)
    assert (created, suppressed) == (True, True)
    (row,) = await notes(session)
    assert row.status == "suppressed"


# --- user.renewed ----------------------------------------------------------------------------


async def renewed_user(session: AsyncSession, clock: FakeClock) -> tuple[User, Plan]:
    plan = await make_plan(session)
    user = await make_user(session, plan, "ivan", expires_on=date(2026, 10, 10), email="i@x.org")
    await session.flush()
    await billing.renew(
        session,
        user.id,
        clock=clock,
        notifier=un.default_notifier,
        **renew_args(plan, date(2026, 11, 10)),
    )
    return user, plan


async def test_renew_queues_the_renewed_message(session: AsyncSession) -> None:
    clock = make_clock()  # 2026-10-07 09:00 MSK
    user, _ = await renewed_user(session, clock)
    (row,) = await notes(session, template_key="user.renewed")
    from mtpanel.db.models import SubscriptionPeriod

    period_id = await session.scalar(
        select(func.max(SubscriptionPeriod.id)).where(SubscriptionPeriod.user_id == user.id)
    )
    assert row.dedup_key == f"ren:{period_id}"
    assert row.ref_expires_at is None
    assert row.user_id == user.id
    assert row.recipient == "i@x.org"
    assert row.not_before == clock.now()  # 09:00 is outside the quiet hours
    assert row.subject == "Доступ к прокси продлён до 10.11.2026"
    assert "10.11.2026 (23:59 МСК)" in row.body
    assert "Принятый платёж: 300 ₽." in row.body
    assert "Тариф: Платный (1 мес, 3 устройства)." in row.body


async def test_renewed_at_night_waits_for_the_morning(session: AsyncSession) -> None:
    clock = FakeClock(at(2026, 10, 7, 23, 30, 0))
    await renewed_user(session, clock)
    (row,) = await notes(session, template_key="user.renewed")
    assert row.not_before == at(2026, 10, 8, 9, 0, 0)


async def test_renewed_gift_has_no_amount(session: AsyncSession) -> None:
    clock = make_clock()
    plan = await make_plan(session)
    user = await make_user(session, plan, "ivan", expires_on=date(2026, 10, 10), email="i@x.org")
    await billing.renew(
        session,
        user.id,
        clock=clock,
        notifier=un.default_notifier,
        **renew_args(plan, date(2026, 11, 10), no_payment=True, amount_minor=None, paid_on=None),
    )
    (row,) = await notes(session, template_key="user.renewed")
    assert "Принятый платёж" not in row.body


async def test_renewed_without_a_mailbox_is_suppressed(session: AsyncSession) -> None:
    clock = make_clock()
    plan = await make_plan(session)
    user = await make_user(session, plan, "ivan", expires_on=date(2026, 10, 10))
    await billing.renew(
        session,
        user.id,
        clock=clock,
        notifier=un.default_notifier,
        **renew_args(plan, date(2026, 11, 10)),
    )
    (row,) = await notes(session, template_key="user.renewed")
    assert row.status == "suppressed"


async def test_renewed_without_a_period_row_queues_nothing(session: AsyncSession) -> None:
    plan = await make_plan(session)
    user = await make_user(session, plan, "ivan", expires_on=date(2026, 10, 10), email="i@x.org")
    from sqlalchemy import delete

    from mtpanel.db.models import SubscriptionPeriod

    await session.execute(delete(SubscriptionPeriod))
    await un.default_notifier.renewed(session, user, 123, 1)
    assert await notes(session) == []


async def test_renewed_is_idempotent_per_period(session: AsyncSession) -> None:
    clock = make_clock()
    user, _ = await renewed_user(session, clock)
    await un.default_notifier.renewed(session, user, user.expires_at, clock.now())
    assert len(await notes(session, template_key="user.renewed")) == 1


async def test_default_notifier_satisfies_the_billing_protocol() -> None:
    assert isinstance(un.default_notifier, billing.UserNotifier)


async def test_billing_route_finds_the_notifier() -> None:
    from mtpanel.web.routes.billing import notifier_or_none

    assert notifier_or_none() is un.default_notifier


# --- the default rule ------------------------------------------------------------------------


async def test_ensure_default_rule_seeds_once(session: AsyncSession) -> None:
    assert await un.ensure_default_reminder_rules(session, now=5) is True
    (rule,) = (await session.scalars(select(ReminderRule))).all()
    assert (rule.offset_days, rule.send_at_local, rule.audience) == (-1, "12:00", "user")
    assert rule.template_key == "user.reminder"
    assert set(rule.plan_kinds.split(",")) == {"paid", "trial", "free"}
    assert rule.enabled is True
    assert await un.ensure_default_reminder_rules(session, now=6) is False
    assert (await session.scalar(select(func.count()).select_from(ReminderRule))) == 1


async def test_ensure_default_rule_does_not_return_after_a_deletion(session: AsyncSession) -> None:
    await un.ensure_default_reminder_rules(session)
    await session.execute(ReminderRule.__table__.delete())  # type: ignore[attr-defined]
    assert await un.ensure_default_reminder_rules(session) is False
    assert (await session.scalar(select(func.count()).select_from(ReminderRule))) == 0


async def test_ensure_default_rule_respects_existing_rules(session: AsyncSession) -> None:
    await add_rule(session, offset_days=-7)
    assert await un.ensure_default_reminder_rules(session) is False
    rows = (await session.scalars(select(ReminderRule))).all()
    assert [r.offset_days for r in rows] == [-7]
    marker = await session.scalar(
        select(Setting.key).where(Setting.key == un.DEFAULT_REMINDER_SEED_KEY)
    )
    assert marker == un.DEFAULT_REMINDER_SEED_KEY


async def test_the_default_rule_drives_a_real_reminder(session: AsyncSession) -> None:
    await un.ensure_default_reminder_rules(session)
    await paid_user(session)
    assert (await un.plan_reminders(session, NOW - 1)).queued == 0
    assert (await un.plan_reminders(session, NOW)).queued == 1
