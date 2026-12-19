"""presend_check (design 8.4): a notification is only sent if it is still worth sending."""

from __future__ import annotations

import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from mtpanel.db.models import Notification
from mtpanel.domain.outbox import PresendVerdict, presend_check
from mtpanel.timeutil import expiry_ts, today_msk
from tests.unit.test_outbox_support import T0, add_alert, add_row, add_user, make_clock

EXPIRY = expiry_ts(today_msk(make_clock()))  # today 23:59 MSK (after T0 = 09:00)


async def check(session: AsyncSession, row: Notification, now: int = T0) -> PresendVerdict:
    return await presend_check(session, row, now)


def test_the_verdict_helpers() -> None:
    assert PresendVerdict(True).valid
    assert not PresendVerdict(True).cancelled
    cancelled = PresendVerdict(False, "why")
    assert cancelled.cancelled
    assert not cancelled.valid
    assert cancelled.reason == "why"


# --- reminders with ref_expires_at -------------------------------------------------------------


async def test_a_reminder_for_an_unchanged_expiry_is_valid(session: AsyncSession) -> None:
    user = await add_user(session, expires_at=EXPIRY)
    row = await add_row(
        session,
        channel="email_user",
        template_key="user.reminder",
        user_id=user.id,
        ref_expires_at=EXPIRY,
    )
    verdict = await check(session, row)
    assert verdict.valid
    assert verdict.reason is None


async def test_a_renewal_cancels_the_reminder(session: AsyncSession) -> None:
    user = await add_user(session, expires_at=EXPIRY + 30 * 86400)
    row = await add_row(
        session,
        channel="email_user",
        template_key="user.reminder",
        user_id=user.id,
        ref_expires_at=EXPIRY,
    )
    verdict = await check(session, row)
    assert verdict.cancelled
    assert verdict.reason == "the expiry date changed"


async def test_a_one_second_difference_cancels(session: AsyncSession) -> None:
    user = await add_user(session, expires_at=EXPIRY + 1)
    row = await add_row(
        session,
        channel="email_user",
        template_key="user.reminder",
        user_id=user.id,
        ref_expires_at=EXPIRY,
    )
    assert (await check(session, row)).cancelled


async def test_removing_the_expiry_cancels(session: AsyncSession) -> None:
    user = await add_user(session, expires_at=None)
    row = await add_row(
        session,
        channel="email_user",
        template_key="user.reminder",
        user_id=user.id,
        ref_expires_at=EXPIRY,
    )
    assert (await check(session, row)).cancelled


@pytest.mark.parametrize("status", ["disabled", "deleted"])
async def test_an_inactive_user_cancels(session: AsyncSession, status: str) -> None:
    user = await add_user(session, status=status, expires_at=EXPIRY)
    row = await add_row(
        session,
        channel="email_user",
        template_key="user.reminder",
        user_id=user.id,
        ref_expires_at=EXPIRY,
    )
    verdict = await check(session, row)
    assert verdict.cancelled
    assert verdict.reason == "the user is no longer active"


async def test_a_missing_user_cancels(session: AsyncSession) -> None:
    row = await add_row(
        session,
        channel="email_user",
        template_key="user.reminder",
        user_id=99999,
        ref_expires_at=EXPIRY,
    )
    verdict = await check(session, row)
    assert verdict.cancelled
    assert verdict.reason == "the user no longer exists"


async def test_ref_expires_at_without_a_user_cancels(session: AsyncSession) -> None:
    row = await add_row(
        session,
        channel="email_user",
        template_key="user.reminder",
        user_id=None,
        ref_expires_at=EXPIRY,
    )
    assert (await check(session, row)).cancelled


async def test_without_ref_expires_at_a_reminder_is_not_checked(session: AsyncSession) -> None:
    user = await add_user(session, status="disabled", expires_at=None)
    row = await add_row(
        session,
        channel="email_user",
        template_key="user.links",
        user_id=user.id,
        ref_expires_at=None,
    )
    assert (await check(session, row)).valid


# --- user.expired -----------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("delta", "valid"),
    [(-(10**6), True), (-1, True), (0, True), (1, False), (10**6, False)],
)
async def test_expired_needs_expires_at_at_or_before_now(
    session: AsyncSession, delta: int, valid: bool
) -> None:
    expires = T0 + delta
    user = await add_user(session, expires_at=expires)
    row = await add_row(
        session,
        channel="email_user",
        template_key="user.expired",
        user_id=user.id,
        ref_expires_at=expires,
    )
    verdict = await check(session, row)
    assert verdict.valid is valid
    if not valid:
        assert verdict.reason == "the user has not expired"


async def test_expired_is_cancelled_when_the_user_was_renewed(session: AsyncSession) -> None:
    user = await add_user(session, expires_at=T0 + 30 * 86400)
    row = await add_row(
        session,
        channel="email_user",
        template_key="user.expired",
        user_id=user.id,
        ref_expires_at=T0 - 60,
    )
    assert (await check(session, row)).cancelled


async def test_expired_is_cancelled_when_the_expiry_was_removed(session: AsyncSession) -> None:
    user = await add_user(session, expires_at=None)
    for ref in (T0 - 60, None):
        row = await add_row(
            session,
            channel="email_user",
            template_key="user.expired",
            user_id=user.id,
            ref_expires_at=ref,
        )
        assert (await check(session, row)).cancelled


async def test_expired_without_a_ref_still_needs_an_expired_user(session: AsyncSession) -> None:
    expired = await add_user(session, "a", expires_at=T0 - 5)
    active = await add_user(session, "b", expires_at=T0 + 5)
    ok = await add_row(
        session, channel="email_user", template_key="user.expired", user_id=expired.id
    )
    bad = await add_row(
        session, channel="email_user", template_key="user.expired", user_id=active.id
    )
    assert (await check(session, ok)).valid
    assert (await check(session, bad)).cancelled


async def test_expired_without_a_user_cancels(session: AsyncSession) -> None:
    for uid in (None, 99999):
        row = await add_row(session, channel="email_user", template_key="user.expired", user_id=uid)
        assert (await check(session, row)).cancelled


async def test_expired_for_a_disabled_user_with_a_ref_cancels(session: AsyncSession) -> None:
    user = await add_user(session, status="disabled", expires_at=T0 - 5)
    row = await add_row(
        session,
        channel="email_user",
        template_key="user.expired",
        user_id=user.id,
        ref_expires_at=T0 - 5,
    )
    assert (await check(session, row)).cancelled


# --- admin.alert_repeat -----------------------------------------------------------------------


async def test_a_repeat_for_an_open_unacknowledged_alert_is_valid(session: AsyncSession) -> None:
    alert = await add_alert(session)
    row = await add_row(session, template_key="admin.alert_repeat", alert_id=alert.id)
    assert (await check(session, row)).valid


@pytest.mark.parametrize("state", ["resolved", "pending"])
async def test_a_repeat_for_an_alert_that_is_not_firing_is_cancelled(
    session: AsyncSession, state: str
) -> None:
    alert = await add_alert(session, state=state)
    row = await add_row(session, template_key="admin.alert_repeat", alert_id=alert.id)
    verdict = await check(session, row)
    assert verdict.cancelled
    assert verdict.reason == "the alert is no longer firing"


async def test_a_repeat_for_an_acknowledged_alert_is_cancelled(session: AsyncSession) -> None:
    alert = await add_alert(session, acked_at=T0 - 5)
    row = await add_row(session, template_key="admin.alert_repeat", alert_id=alert.id)
    verdict = await check(session, row)
    assert verdict.cancelled
    assert verdict.reason == "the alert was acknowledged"


@pytest.mark.parametrize(
    ("muted_until", "valid"), [(None, True), (T0 - 1, True), (T0, True), (T0 + 1, False)]
)
async def test_a_repeat_is_cancelled_only_while_muted(
    session: AsyncSession, muted_until: int | None, valid: bool
) -> None:
    alert = await add_alert(session, muted_until=muted_until)
    row = await add_row(session, template_key="admin.alert_repeat", alert_id=alert.id)
    verdict = await check(session, row)
    assert verdict.valid is valid
    if not valid:
        assert verdict.reason == "the alert is muted"


@pytest.mark.parametrize("alert_id", [None, 99999])
async def test_a_repeat_without_its_alert_is_cancelled(
    session: AsyncSession, alert_id: int | None
) -> None:
    row = await add_row(session, template_key="admin.alert_repeat", alert_id=alert_id)
    verdict = await check(session, row)
    assert verdict.cancelled
    assert verdict.reason == "the alert no longer exists"


# --- everything else is valid -----------------------------------------------------------------


@pytest.mark.parametrize(
    "template",
    [
        "admin.alert_fired",
        "admin.alert_resolved",
        "admin.digest",
        "admin.device_over",
        "admin.notify_failed",
    ],
)
async def test_other_admin_messages_are_always_valid(session: AsyncSession, template: str) -> None:
    alert = await add_alert(session, state="resolved", acked_at=T0, muted_until=T0 + 10**6)
    row = await add_row(session, template_key=template, alert_id=alert.id)
    assert (await check(session, row)).valid


async def test_a_message_that_needs_no_checks_is_valid_without_any_references(
    session: AsyncSession,
) -> None:
    row = await add_row(session, template_key="admin.digest")
    assert await check(session, row) == PresendVerdict(True)


async def test_the_check_sees_the_current_database_state_not_a_cached_object(
    session: AsyncSession,
) -> None:
    user = await add_user(session, expires_at=EXPIRY)
    row = await add_row(
        session,
        channel="email_user",
        template_key="user.reminder",
        user_id=user.id,
        ref_expires_at=EXPIRY,
    )
    assert (await check(session, row)).valid
    # Another transaction renews the user while our identity map still holds the old object.
    from sqlalchemy import update

    from mtpanel.db.models import User

    await session.execute(
        update(User)
        .where(User.id == user.id)
        .values(expires_at=EXPIRY + 86400)
        .execution_options(synchronize_session=False)
    )
    assert (await check(session, row)).cancelled
