"""``billing.change_expiry`` and ``billing.normalize_expiry`` (design 7.1, 7.3, 7.4)."""

from __future__ import annotations

import json
from datetime import date, datetime

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from mtpanel.db.models import AuditLog, Notification, Payment, SubscriptionPeriod, User
from mtpanel.domain import billing
from mtpanel.domain.errors import Conflict, Forbidden, NotFound, ValidationError
from mtpanel.timeutil import MSK, FakeClock, expiry_ts
from tests.unit.test_billing_support import (
    ACTOR,
    Cast,
    add_notification,
    all_rows,
    make_cast,
    make_clock,
    renew_args,
    worker_cut,
)

NOW = int(make_clock().now())


@pytest.fixture
def clock() -> FakeClock:
    return make_clock()


@pytest.fixture
async def cast(session: AsyncSession) -> Cast:
    return await make_cast(session)


async def load(session: AsyncSession, user_id: int) -> User:
    return (
        await session.execute(
            select(User).where(User.id == user_id).execution_options(populate_existing=True)
        )
    ).scalar_one()


async def edit_periods(session: AsyncSession, user_id: int) -> list[SubscriptionPeriod]:
    return list(
        (
            await session.scalars(
                select(SubscriptionPeriod)
                .where(
                    SubscriptionPeriod.user_id == user_id, SubscriptionPeriod.source == "admin_edit"
                )
                .order_by(SubscriptionPeriod.id)
            )
        ).all()
    )


# --- change_expiry ----------------------------------------------------------------------------


async def test_change_expiry_forward(session: AsyncSession, cast: Cast, clock: FakeClock) -> None:
    alice_id, old, rev = cast.alice.id, cast.alice.expires_at, cast.alice.rev
    stale = await add_notification(session, cast.alice, key="rem:1", ref_expires_at=old)
    result = await billing.change_expiry(
        session,
        alice_id,
        new_date=date(2026, 12, 31),
        comment="Договорились до конца года",
        actor=ACTOR,
        clock=clock,
    )
    user = await load(session, alice_id)
    assert user.expires_at == expiry_ts(date(2026, 12, 31))
    assert user.rev == rev + 1
    assert user.expiry_nonstandard is False
    edits = await edit_periods(session, alice_id)
    assert len(edits) == 1
    period = edits[0]
    assert (period.prev_expires_at, period.new_expires_at) == (old, expiry_ts(date(2026, 12, 31)))
    assert period.payment_id is None
    assert period.comment == "Договорились до конца года"
    assert (period.created_by, period.created_at) == (ACTOR, NOW)
    assert await all_rows(session, Payment) == []  # an edit is not a payment
    assert result == billing.ExpiryChange(
        user_id=alice_id,
        username="alice",
        changed=True,
        period_id=period.id,
        prev_expires_at=old,
        new_expires_at=expiry_ts(date(2026, 12, 31)),
        cancelled_notifications=1,
        rev=rev + 1,
    )
    row = (
        await session.execute(
            select(Notification)
            .where(Notification.id == stale)
            .execution_options(populate_existing=True)
        )
    ).scalar_one()
    assert (row.status, row.last_error) == ("cancelled", "the expiry date changed (edit)")
    audits = (await session.scalars(select(AuditLog).where(AuditLog.action == "user.expiry"))).all()
    assert len(audits) == 1  # one audit row for the one mutation


async def test_change_expiry_does_not_queue_a_renewal_message(
    session: AsyncSession, cast: Cast, clock: FakeClock
) -> None:
    before = len(await all_rows(session, Notification))
    await billing.change_expiry(
        session, cast.alice.id, new_date=date(2026, 12, 31), actor=ACTOR, clock=clock
    )
    assert len(await all_rows(session, Notification)) == before


async def test_change_expiry_leaves_other_notifications_alone(
    session: AsyncSession, cast: Cast, clock: FakeClock
) -> None:
    old = cast.alice.expires_at
    other = await add_notification(session, cast.alice, key="rem:later", ref_expires_at=old + 86400)
    links = await add_notification(session, cast.alice, key="links", ref_expires_at=None)
    sent = await add_notification(
        session, cast.alice, key="rem:sent", ref_expires_at=old, status="sent"
    )
    bobs = await add_notification(session, cast.bob, key="rem:bob", ref_expires_at=old)
    result = await billing.change_expiry(
        session, cast.alice.id, new_date=date(2026, 12, 31), actor=ACTOR, clock=clock
    )
    assert result.cancelled_notifications == 0
    for notification_id in (other, links, bobs):
        row = await session.get(Notification, notification_id)
        assert row is not None
        assert row.status == "pending"
    sent_row = await session.get(Notification, sent)
    assert sent_row is not None
    assert sent_row.status == "sent"


async def test_change_expiry_backwards_is_allowed_and_is_cut_again(
    session: AsyncSession, cast: Cast, clock: FakeClock
) -> None:
    """The ``<>`` case of design 7.4: ``expiry_applied_at`` holds an older expiry."""
    alice_id = cast.alice.id
    first = cast.alice.expires_at  # 2026-11-07
    await worker_cut(session, first)  # cut at the first expiry
    await billing.renew(
        session,
        alice_id,
        **renew_args(cast.month, date(2026, 12, 7), paid_on=date(2026, 11, 7)),
        clock=FakeClock(first + 5),
    )
    edited = date(2026, 11, 20)  # earlier than the renewed date, later than the cut one
    result = await billing.change_expiry(
        session, alice_id, new_date=edited, actor=ACTOR, clock=FakeClock(first + 10)
    )
    assert result.changed is True
    assert result.new_expires_at == expiry_ts(edited) < result.prev_expires_at  # type: ignore[operator]
    user = await load(session, alice_id)
    assert user.expiry_applied_at == first
    # the worker cuts at the edited date because the marker differs from expires_at
    assert await worker_cut(session, expiry_ts(edited) - 1) == []
    assert await worker_cut(session, expiry_ts(edited)) == [(alice_id, expiry_ts(edited))]


async def test_change_expiry_to_the_already_cut_moment_is_left_to_the_reconciler(
    session: AsyncSession, cast: Cast, clock: FakeClock
) -> None:
    """Editing back onto the cut date: the worker does not re-cut, but ``rev`` moves, so the
    reconciler sees ``enabled = now < expires_at`` = false and disables the user on the nodes."""
    alice_id, rev = cast.alice.id, cast.alice.rev
    first = cast.alice.expires_at
    await worker_cut(session, first)
    await billing.renew(
        session,
        alice_id,
        **renew_args(cast.month, date(2026, 12, 7), paid_on=date(2026, 11, 7)),
        clock=FakeClock(first + 5),
    )
    rev_after_renewal = (await load(session, alice_id)).rev
    assert rev_after_renewal == rev + 2
    await billing.change_expiry(
        session,
        alice_id,
        new_date=date(2026, 11, 7),
        confirm_past=True,
        actor=ACTOR,
        clock=FakeClock(first + 10),
    )
    user = await load(session, alice_id)
    assert user.expires_at == first == user.expiry_applied_at
    assert user.rev == rev_after_renewal + 1
    assert await worker_cut(session, first + 20) == []


async def test_no_expiry_is_allowed(session: AsyncSession, cast: Cast, clock: FakeClock) -> None:
    result = await billing.change_expiry(
        session, cast.alice.id, new_date=None, actor=ACTOR, clock=clock
    )
    assert result.new_expires_at is None
    assert (await load(session, cast.alice.id)).expires_at is None
    period = (await edit_periods(session, cast.alice.id))[-1]
    assert period.new_expires_at is None


async def test_asking_for_the_current_date_changes_nothing(
    session: AsyncSession, cast: Cast, clock: FakeClock
) -> None:
    rev = cast.alice.rev
    periods = len(await all_rows(session, SubscriptionPeriod))
    audits = len(await all_rows(session, AuditLog))
    result = await billing.change_expiry(
        session, cast.alice.id, new_date=date(2026, 11, 7), actor=ACTOR, clock=clock
    )
    assert result.changed is False
    assert result.period_id is None
    assert result.cancelled_notifications == 0
    assert (await load(session, cast.alice.id)).rev == rev
    assert len(await all_rows(session, SubscriptionPeriod)) == periods
    assert len(await all_rows(session, AuditLog)) == audits


@pytest.mark.parametrize(
    ("new_date", "needs_confirmation"),
    [(date(2026, 10, 8), False), (date(2026, 10, 7), True), (date(2026, 10, 6), True)],
)
async def test_a_date_not_after_today_needs_confirmation(
    session: AsyncSession,
    cast: Cast,
    clock: FakeClock,
    new_date: date,
    needs_confirmation: bool,
) -> None:
    alice_id = cast.alice.id
    if needs_confirmation:
        with pytest.raises(ValidationError) as caught:
            await billing.change_expiry(
                session, alice_id, new_date=new_date, actor=ACTOR, clock=clock
            )
        assert caught.value.field == "confirm_past"
        assert (await load(session, alice_id)).expires_at == expiry_ts(date(2026, 11, 7))
    await billing.change_expiry(
        session,
        alice_id,
        new_date=new_date,
        confirm_past=needs_confirmation,
        actor=ACTOR,
        clock=clock,
    )
    assert (await load(session, alice_id)).expires_at == expiry_ts(new_date)


@pytest.mark.parametrize(
    "bad",
    [datetime(2026, 12, 1, 9, 0), "2026-12-01", 20261201, date(1999, 12, 31), date(2101, 1, 1)],
)
async def test_unrepresentable_dates_are_refused(
    session: AsyncSession, cast: Cast, clock: FakeClock, bad: object
) -> None:
    with pytest.raises(ValidationError) as caught:
        await billing.change_expiry(
            session,
            cast.alice.id,
            new_date=bad,
            confirm_past=True,
            actor=ACTOR,
            clock=clock,  # type: ignore[arg-type]
        )
    assert caught.value.field == "new_date"


@pytest.mark.parametrize(("year", "ok"), [(1999, False), (2000, True), (2100, True), (2101, False)])
async def test_year_limits(
    session: AsyncSession, cast: Cast, clock: FakeClock, year: int, ok: bool
) -> None:
    call = billing.change_expiry(
        session,
        cast.alice.id,
        new_date=date(year, 6, 1),
        confirm_past=True,
        actor=ACTOR,
        clock=clock,
    )
    if ok:
        assert (await call).changed is True
    else:
        with pytest.raises(ValidationError):
            await call


async def test_comment_and_flag_validation(
    session: AsyncSession, cast: Cast, clock: FakeClock
) -> None:
    for kwargs in ({"comment": "x" * 501}, {"comment": 5}, {"comment": "a\x00"}):
        with pytest.raises(ValidationError) as caught:
            await billing.change_expiry(
                session,
                cast.alice.id,
                new_date=date(2026, 12, 31),
                actor=ACTOR,
                clock=clock,
                **kwargs,  # type: ignore[arg-type]
            )
        assert caught.value.field == "comment"
    with pytest.raises(ValidationError) as caught:
        await billing.change_expiry(
            session,
            cast.alice.id,
            new_date=date(2026, 12, 31),
            confirm_past=1,  # type: ignore[arg-type]
            actor=ACTOR,
            clock=clock,
        )
    assert caught.value.field == "confirm_past"


async def test_the_form_token_is_checked(
    session: AsyncSession, cast: Cast, clock: FakeClock
) -> None:
    with pytest.raises(Conflict, match="уже изменился"):
        await billing.change_expiry(
            session,
            cast.alice.id,
            new_date=date(2026, 12, 31),
            expected_prev_expires_at=expiry_ts(date(2026, 11, 6)),
            actor=ACTOR,
            clock=clock,
        )
    result = await billing.change_expiry(
        session,
        cast.alice.id,
        new_date=date(2026, 12, 31),
        expected_prev_expires_at=cast.alice.expires_at,
        actor=ACTOR,
        clock=clock,
    )
    assert result.changed is True


async def test_unknown_deleted_and_system_users_are_refused(
    session: AsyncSession, cast: Cast, clock: FakeClock
) -> None:
    from mtpanel.domain import users

    with pytest.raises(NotFound):
        await billing.change_expiry(
            session, 987654, new_date=date(2026, 12, 31), actor=ACTOR, clock=clock
        )
    await users.soft_delete_user(session, cast.bob.id, actor=ACTOR, clock=clock)
    with pytest.raises(Conflict):
        await billing.change_expiry(
            session, cast.bob.id, new_date=date(2026, 12, 31), actor=ACTOR, clock=clock
        )
    system = User(
        username="_probe",
        display_name="probe",
        is_system=True,
        status="active",
        plan_id=None,
        secret="0123456789abcdef0123456789abcdef",
        rev=1,
        expiry_nonstandard=False,
        notify_email=False,
        notify_telegram=False,
        created_at=1,
        updated_at=1,
    )
    session.add(system)
    await session.flush()
    with pytest.raises(Forbidden):
        await billing.change_expiry(
            session, system.id, new_date=date(2026, 12, 31), actor=ACTOR, clock=clock
        )
    with pytest.raises(Forbidden):
        await billing.normalize_expiry(session, system.id, actor=ACTOR, clock=clock)


async def test_change_expiry_works_for_a_disabled_user_and_keeps_it_disabled(
    session: AsyncSession, cast: Cast, clock: FakeClock
) -> None:
    from mtpanel.domain import users

    await users.set_status(
        session, cast.alice.id, actor=ACTOR, status="disabled", reason="abuse", clock=clock
    )
    await billing.change_expiry(
        session, cast.alice.id, new_date=date(2026, 12, 31), actor=ACTOR, clock=clock
    )
    user = await load(session, cast.alice.id)
    assert (user.status, user.disabled_reason) == ("disabled", "abuse")


async def test_a_failing_edit_leaves_nothing_in_the_transaction(
    session: AsyncSession, cast: Cast, clock: FakeClock, monkeypatch: pytest.MonkeyPatch
) -> None:
    alice_id, old, rev = cast.alice.id, cast.alice.expires_at, cast.alice.rev
    stale = await add_notification(session, cast.alice, key="rem:1", ref_expires_at=old)

    async def broken(*args: object, **kwargs: object) -> int:
        raise RuntimeError("boom")

    monkeypatch.setattr(billing, "_cancel_stale_notifications", broken)
    with pytest.raises(RuntimeError, match="boom"):
        await billing.change_expiry(
            session, alice_id, new_date=date(2026, 12, 31), actor=ACTOR, clock=clock
        )
    user = await load(session, alice_id)
    assert (user.expires_at, user.rev) == (old, rev)
    assert await edit_periods(session, alice_id) == []
    row = await session.get(Notification, stale)
    assert row is not None
    assert row.status == "pending"


# --- normalize_expiry -------------------------------------------------------------------------


def msk(day: date, hour: int, minute: int = 0, second: int = 0) -> int:
    return int(datetime(day.year, day.month, day.day, hour, minute, second, tzinfo=MSK).timestamp())


async def make_nonstandard(
    session: AsyncSession, cast: Cast, day: date, hour: int = 10, minute: int = 0
) -> User:
    cast.alice.expires_at = msk(day, hour, minute)
    cast.alice.expiry_nonstandard = True
    await session.flush()
    return cast.alice


async def test_normalize_brings_the_moment_to_2359_with_history_and_audit(
    session: AsyncSession, cast: Cast, clock: FakeClock
) -> None:
    alice = await make_nonstandard(session, cast, date(2026, 11, 7))
    alice_id, old, rev = alice.id, alice.expires_at, alice.rev
    stale = await add_notification(session, alice, key="rem:1", ref_expires_at=old)
    result = await billing.normalize_expiry(session, alice_id, actor=ACTOR, clock=clock)
    assert result.changed is True
    assert (result.prev_expires_at, result.new_expires_at) == (old, expiry_ts(date(2026, 11, 7)))
    assert result.cancelled_notifications == 1
    user = await load(session, alice_id)
    assert user.expires_at == expiry_ts(date(2026, 11, 7))
    assert user.expiry_nonstandard is False
    assert user.rev == rev + 1
    period = (await edit_periods(session, alice_id))[-1]
    assert period.comment == "Нормализация срока до 23:59 МСК"
    assert (period.prev_expires_at, period.new_expires_at) == (old, user.expires_at)
    audit = (await session.scalars(select(AuditLog).where(AuditLog.action == "user.expiry"))).one()
    diff = json.loads(audit.diff_json or "{}")
    assert diff["expiry_nonstandard"] == {"from": True, "to": False}
    row = await session.get(Notification, stale)
    assert row is not None
    assert row.status == "cancelled"


async def test_normalize_keeps_the_admins_comment(
    session: AsyncSession, cast: Cast, clock: FakeClock
) -> None:
    await make_nonstandard(session, cast, date(2026, 11, 7))
    await billing.normalize_expiry(
        session, cast.alice.id, comment="Привели после импорта", actor=ACTOR, clock=clock
    )
    assert (await edit_periods(session, cast.alice.id))[-1].comment == "Привели после импорта"


@pytest.mark.parametrize("attr", ["bob", "carol"])
async def test_normalize_refuses_a_standard_or_missing_expiry(
    session: AsyncSession, cast: Cast, clock: FakeClock, attr: str
) -> None:
    user: User = getattr(cast, attr)
    with pytest.raises(Conflict, match="стандартный"):
        await billing.normalize_expiry(session, user.id, actor=ACTOR, clock=clock)


async def test_normalize_does_not_give_access_back_to_a_user_cut_today(
    session: AsyncSession, cast: Cast
) -> None:
    today = date(2026, 10, 7)
    await make_nonstandard(session, cast, today, 10, 0)  # expired at 10:00 today
    rev = cast.alice.rev
    at_noon = FakeClock(msk(today, 12))
    with pytest.raises(Conflict, match="вернула бы"):
        await billing.normalize_expiry(session, cast.alice.id, actor=ACTOR, clock=at_noon)
    assert (await load(session, cast.alice.id)).rev == rev


@pytest.mark.parametrize(
    ("now_hour", "now_minute", "now_second", "refused"),
    [
        (9, 59, 59, False),  # not expired yet: normalising extends a live term
        (10, 0, 0, True),  # exactly at the moment: already expired
        (23, 58, 59, True),
        (23, 59, 0, False),  # at 23:59:00 the normalised moment has passed too: harmless
        (23, 59, 30, False),
    ],
)
async def test_normalize_boundaries_around_the_moment(
    session: AsyncSession,
    cast: Cast,
    now_hour: int,
    now_minute: int,
    now_second: int,
    refused: bool,
) -> None:
    today = date(2026, 10, 7)
    await make_nonstandard(session, cast, today, 10, 0)
    clock = FakeClock(msk(today, now_hour, now_minute, now_second))
    call = billing.normalize_expiry(session, cast.alice.id, actor=ACTOR, clock=clock)
    if refused:
        with pytest.raises(Conflict):
            await call
    else:
        assert (await call).changed is True


async def test_normalize_a_past_date_is_harmless(
    session: AsyncSession, cast: Cast, clock: FakeClock
) -> None:
    await make_nonstandard(session, cast, date(2026, 10, 1), 10, 0)
    result = await billing.normalize_expiry(session, cast.alice.id, actor=ACTOR, clock=clock)
    assert result.new_expires_at == expiry_ts(date(2026, 10, 1))


async def test_normalize_is_not_repeatable(
    session: AsyncSession, cast: Cast, clock: FakeClock
) -> None:
    await make_nonstandard(session, cast, date(2026, 11, 7))
    await billing.normalize_expiry(session, cast.alice.id, actor=ACTOR, clock=clock)
    with pytest.raises(Conflict, match="стандартный"):
        await billing.normalize_expiry(session, cast.alice.id, actor=ACTOR, clock=clock)


async def test_normalize_validates_the_comment(
    session: AsyncSession, cast: Cast, clock: FakeClock
) -> None:
    await make_nonstandard(session, cast, date(2026, 11, 7))
    with pytest.raises(ValidationError) as caught:
        await billing.normalize_expiry(
            session, cast.alice.id, comment="x" * 501, actor=ACTOR, clock=clock
        )
    assert caught.value.field == "comment"
    assert (await load(session, cast.alice.id)).expiry_nonstandard is True
