"""Review round 1: reminder edge cases (expired users, positive offsets)."""

from __future__ import annotations

from datetime import date

from sqlalchemy.ext.asyncio import AsyncSession

from mtpanel.domain import user_notices as un
from tests.unit.test_user_notices_db import NOW, add_rule, at, notes, paid_user


async def test_no_reminder_for_a_user_whose_expiry_has_already_passed(
    session: AsyncSession,
) -> None:
    """offset 0 + a nonstandard expiry earlier on the same day: "valid until" would be a lie."""
    await add_rule(session, offset_days=0, send_at_local="12:00")
    user = await paid_user(session, on=date(2026, 10, 7))
    user.expires_at = at(2026, 10, 7, 8, 0)  # expired four hours before send_at
    user.expiry_nonstandard = True
    await session.flush()
    report = await un.plan_reminders(session, NOW)
    assert report.queued == 0
    assert await notes(session) == []


async def test_a_positive_offset_follow_up_still_reaches_a_cut_user(
    session: AsyncSession,
) -> None:
    await add_rule(session, offset_days=2, send_at_local="12:00")
    await paid_user(session, on=date(2026, 10, 5))  # expired on the 5th, today is the 7th
    assert (await un.plan_reminders(session, NOW)).queued == 1


async def test_the_reminder_on_the_expiry_day_still_goes_out_before_the_cut(
    session: AsyncSession,
) -> None:
    await add_rule(session, offset_days=0, send_at_local="12:00")
    await paid_user(session, on=date(2026, 10, 7))  # expires 23:59 today, send_at 12:00
    report = await un.plan_reminders(session, NOW)
    assert report.queued == 1


async def test_reminder_is_still_sent_one_second_before_the_expiry(session: AsyncSession) -> None:
    await add_rule(session, offset_days=0, send_at_local="12:00")
    user = await paid_user(session, on=date(2026, 10, 7))
    user.expires_at = NOW + 1
    await session.flush()
    assert (await un.plan_reminders(session, NOW)).queued == 1


async def test_no_reminder_at_the_exact_second_of_the_expiry(session: AsyncSession) -> None:
    await add_rule(session, offset_days=0, send_at_local="12:00")
    user = await paid_user(session, on=date(2026, 10, 7))
    user.expires_at = NOW
    await session.flush()
    assert (await un.plan_reminders(session, NOW)).queued == 0


# --- the renewed message ----------------------------------------------------------------------


async def _renew(session: AsyncSession, *, status: str, enable: bool) -> list[str]:
    from datetime import date as _date

    from mtpanel.domain import billing
    from tests.unit.test_billing_support import renew_args
    from tests.unit.test_domain_support import make_clock, make_plan, make_user

    plan = await make_plan(session)
    user = await make_user(session, plan, "ivan", expires_on=_date(2026, 10, 10), email="i@x.org")
    if status != "active":
        user.status = status
        user.disabled_reason = "abuse"
        await session.flush()
    await billing.renew(
        session,
        user.id,
        clock=make_clock(),
        notifier=un.default_notifier,
        **renew_args(plan, _date(2026, 11, 10), enable_access=enable),
    )
    return [n.template_key for n in await notes(session)]


async def test_a_still_disabled_user_is_not_told_the_access_was_extended(
    session: AsyncSession,
) -> None:
    assert await _renew(session, status="disabled", enable=False) == []


async def test_a_reenabled_user_is_told(session: AsyncSession) -> None:
    assert await _renew(session, status="disabled", enable=True) == ["user.renewed"]


async def test_an_active_user_is_told(session: AsyncSession) -> None:
    assert await _renew(session, status="active", enable=False) == ["user.renewed"]


# --- hostile names ----------------------------------------------------------------------------


async def test_hostile_names_are_data_in_the_expired_and_renewed_messages(
    session: AsyncSession,
) -> None:
    from datetime import date as _date

    from mtpanel.domain import billing
    from tests.unit.test_billing_support import renew_args
    from tests.unit.test_domain_support import make_clock, make_plan, make_user

    secret = "00112233445566778899aabbccddeeff"
    plan = await make_plan(session, name="{{ 7*7 }}{{ ''.__class__ }}")
    user = await make_user(
        session,
        plan,
        "ivan",
        display_name=f"{{{{ 7*7 }}}} ee{secret} Bcc: evil@example.com",
        expires_on=_date(2026, 10, 10),
        email="i@x.org",
    )
    await un.enqueue_expired(session, user, user.expires_at or 0, NOW)
    await billing.renew(
        session,
        user.id,
        clock=make_clock(),
        notifier=un.default_notifier,
        **renew_args(plan, _date(2026, 11, 10)),
    )
    rows = await notes(session)
    assert {r.template_key for r in rows} == {"user.expired", "user.renewed"}
    for row in rows:
        text = f"{row.subject}\n{row.body}\n{row.context_json}"
        assert secret not in text
        assert "49" not in row.body
        assert "{{ 7*7 }}" in row.body  # shown literally, never evaluated
        assert "\n" not in (row.subject or "")


def test_the_reminder_template_does_not_claim_an_expired_term_is_running() -> None:
    from mtpanel.channels.render import render

    ctx = un.user_context(
        username="ivan", display_name="Иван", expires_at=at(2026, 10, 5, 23, 59), now=NOW
    )
    assert ctx["days_left"] == -2
    _, body = render("user.reminder", "email", ctx)
    assert "Срок уже истёк." in body
    assert "заканчивается сегодня" not in body


def test_reminders_across_month_year_and_leap_day_boundaries() -> None:
    from mtpanel.timeutil import expiry_ts

    rule = un.ReminderRuleSpec(
        id=1,
        offset_days=-1,
        send_at=(12, 0),
        plan_kinds=frozenset({"paid"}),
        template_key="user.reminder",
    )
    cases = [
        (date(2028, 2, 29), at(2028, 2, 28, 12, 0)),  # leap day
        (date(2027, 3, 1), at(2027, 2, 28, 12, 0)),  # no leap day: 28 Feb -> 1 Mar
        (date(2027, 1, 1), at(2026, 12, 31, 12, 0)),  # year end
        (date(2026, 10, 1), at(2026, 9, 30, 12, 0)),  # month end
    ]
    for expiry_day, now in cases:
        assert un.reminder_due(rule, expiry_ts(expiry_day), "paid", now)
        assert not un.reminder_due(rule, expiry_ts(expiry_day), "paid", now - 86400)
        assert not un.reminder_due(rule, expiry_ts(expiry_day), "paid", now + 86400)
        assert not un.reminder_due(rule, expiry_ts(expiry_day), "paid", now - 1)  # before 12:00


def test_reminder_due_boundary_at_the_expiry_second() -> None:
    rule = un.ReminderRuleSpec(
        id=1,
        offset_days=0,
        send_at=(12, 0),
        plan_kinds=frozenset({"paid"}),
        template_key="user.reminder",
    )
    assert un.reminder_due(rule, NOW + 1, "paid", NOW)
    assert not un.reminder_due(rule, NOW, "paid", NOW)
    assert not un.reminder_due(rule, NOW - 1, "paid", NOW)
    follow_up = un.ReminderRuleSpec(
        id=2,
        offset_days=1,
        send_at=(12, 0),
        plan_kinds=frozenset({"paid"}),
        template_key="user.reminder",
    )
    assert un.reminder_due(follow_up, NOW - 86400, "paid", NOW)  # a follow-up is after the expiry
