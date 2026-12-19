"""``billing.renew`` is one unit: atomicity, ``rev`` and the notifications it cancels."""

from __future__ import annotations

from datetime import date
from typing import Any

import pytest
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from mtpanel.db.engine import read_session, write_tx
from mtpanel.db.models import AuditLog, Notification, Payment, SubscriptionPeriod, User
from mtpanel.domain import billing
from mtpanel.domain.errors import Conflict
from mtpanel.timeutil import FakeClock, expiry_ts
from tests.unit.test_billing_support import (
    ACTOR,
    Cast,
    Notifier,
    add_notification,
    all_rows,
    make_cast,
    make_clock,
    renew_args,
)

SessionMaker = async_sessionmaker[AsyncSession]


@pytest.fixture
def clock() -> FakeClock:
    return make_clock()


@pytest.fixture
async def cast(session: AsyncSession) -> Cast:
    return await make_cast(session)


async def snapshot(session: AsyncSession, user_id: int) -> dict[str, Any]:
    """Everything a renewal could have touched."""
    user = (
        await session.execute(
            select(User).where(User.id == user_id).execution_options(populate_existing=True)
        )
    ).scalar_one()
    return {
        "user": (
            user.expires_at,
            user.plan_id,
            user.status,
            user.disabled_reason,
            user.rev,
            user.expiry_nonstandard,
            user.updated_at,
        ),
        "payments": len(await all_rows(session, Payment)),
        "periods": len(await all_rows(session, SubscriptionPeriod)),
        "audit": len(await all_rows(session, AuditLog)),
        "notifications": [
            (n.id, n.status, n.last_error)
            for n in await session.scalars(select(Notification).order_by(Notification.id))
        ],
    }


# --- atomicity ------------------------------------------------------------------------------------


async def test_a_failing_notifier_leaves_nothing_even_in_the_same_transaction(
    session: AsyncSession, cast: Cast, clock: FakeClock
) -> None:
    # a reminder for the old expiry: it is cancelled *before* the notifier runs
    await add_notification(session, cast.alice, key="rem:1", ref_expires_at=cast.alice.expires_at)
    alice_id = cast.alice.id  # objects of a rolled back savepoint are expired: keep plain values
    before = await snapshot(session, alice_id)
    notifier = Notifier(fail=RuntimeError("outbox is down"))
    with pytest.raises(RuntimeError, match="outbox is down"):
        await billing.renew(
            session,
            alice_id,
            **renew_args(cast.quarter, date(2027, 2, 7), enable_access=True),
            clock=clock,
            notifier=notifier,
        )
    assert notifier.calls  # it did run, after the payment, the period and the user were written
    # the caller keeps using the same transaction: nothing of the renewal may be visible
    assert await snapshot(session, alice_id) == before


async def test_a_failing_audit_write_leaves_nothing(
    session: AsyncSession, cast: Cast, clock: FakeClock, monkeypatch: pytest.MonkeyPatch
) -> None:
    await add_notification(session, cast.alice, key="rem:1", ref_expires_at=cast.alice.expires_at)
    alice_id = cast.alice.id
    before = await snapshot(session, alice_id)

    async def broken(*args: object, **kwargs: object) -> None:
        raise RuntimeError("audit is down")

    monkeypatch.setattr(billing.audit, "record", broken)
    with pytest.raises(RuntimeError, match="audit is down"):
        await billing.renew(
            session, alice_id, **renew_args(cast.month, date(2026, 12, 7)), clock=clock
        )
    assert await snapshot(session, alice_id) == before


async def test_a_failure_in_write_tx_is_rolled_back_completely(
    sessionmaker: SessionMaker, clock: FakeClock
) -> None:
    async with write_tx(sessionmaker) as s:
        cast = await make_cast(s)
        alice_id, month_id = cast.alice.id, cast.month.id
    async with read_session(sessionmaker) as s:
        before = await snapshot(s, alice_id)
    with pytest.raises(RuntimeError, match="boom"):
        async with write_tx(sessionmaker) as s:
            await billing.renew(
                s,
                alice_id,
                plan_id=month_id,
                new_date=date(2026, 12, 7),
                amount_minor=30000,
                method="cash",
                paid_on=date(2026, 10, 7),
                actor=ACTOR,
                clock=clock,
                notifier=Notifier(fail=RuntimeError("boom")),
            )
    async with read_session(sessionmaker) as s:
        assert await snapshot(s, alice_id) == before


async def test_a_refusal_writes_nothing_and_the_transaction_stays_usable(
    session: AsyncSession, cast: Cast, clock: FakeClock
) -> None:
    before = await snapshot(session, cast.alice.id)
    with pytest.raises(Conflict):
        await billing.renew(
            session, cast.alice.id, **renew_args(cast.month, date(2026, 11, 7)), clock=clock
        )
    assert await snapshot(session, cast.alice.id) == before
    await billing.renew(
        session, cast.alice.id, **renew_args(cast.month, date(2026, 12, 7)), clock=clock
    )  # the same session carries on
    assert (await snapshot(session, cast.alice.id))["payments"] == 1


async def test_two_sequential_submits_in_separate_transactions_pay_once(
    sessionmaker: SessionMaker, clock: FakeClock
) -> None:
    async with write_tx(sessionmaker) as s:
        cast = await make_cast(s)
        alice_id, month_id, token = cast.alice.id, cast.month.id, cast.alice.expires_at
    kwargs: dict[str, Any] = {
        "plan_id": month_id,
        "new_date": date(2026, 12, 7),
        "amount_minor": 30000,
        "method": "cash",
        "paid_on": date(2026, 10, 7),
        "expected_prev_expires_at": token,
        "actor": ACTOR,
        "clock": clock,
    }
    async with write_tx(sessionmaker) as s:
        await billing.renew(s, alice_id, **kwargs)
    with pytest.raises(Conflict, match="уже изменился"):
        async with write_tx(sessionmaker) as s:
            await billing.renew(s, alice_id, **kwargs)
    async with read_session(sessionmaker) as s:
        assert len(await all_rows(s, Payment)) == 1
        assert len(await all_rows(s, SubscriptionPeriod)) == 4  # three creations + one renewal


# --- rev ------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("plan_attr", "new_date", "enable"),
    [
        ("month", date(2026, 12, 7), False),  # date only
        ("quarter", date(2026, 11, 7), False),  # plan only (same date): not a no-op, plan changes
        ("quarter", date(2027, 2, 7), False),  # plan and date
        ("quarter", date(2027, 2, 7), True),  # plan, date and status
    ],
)
async def test_rev_moves_exactly_once(
    session: AsyncSession,
    cast: Cast,
    clock: FakeClock,
    plan_attr: str,
    new_date: date,
    enable: bool,
) -> None:
    if enable:
        from mtpanel.domain import users

        await users.set_status(
            session, cast.alice.id, actor=ACTOR, status="disabled", reason="admin", clock=clock
        )
    rev = (await snapshot(session, cast.alice.id))["user"][4]
    result = await billing.renew(
        session,
        cast.alice.id,
        **renew_args(getattr(cast, plan_attr), new_date, enable_access=enable),
        clock=clock,
    )
    after = (await snapshot(session, cast.alice.id))["user"]
    assert after[4] == rev + 1
    assert result.rev == rev + 1


async def test_a_refused_renewal_does_not_move_rev(
    session: AsyncSession, cast: Cast, clock: FakeClock
) -> None:
    rev = cast.alice.rev
    with pytest.raises(Conflict):
        await billing.renew(
            session, cast.alice.id, **renew_args(cast.month, date(2026, 11, 7)), clock=clock
        )
    await session.refresh(cast.alice)
    assert cast.alice.rev == rev


# --- pending notifications ----------------------------------------------------------------------


async def test_only_pending_rows_of_this_user_for_the_old_expiry_are_cancelled(
    session: AsyncSession, cast: Cast, clock: FakeClock
) -> None:
    old = cast.alice.expires_at
    later = expiry_ts(date(2027, 1, 1))
    reminder = await add_notification(session, cast.alice, key="rem:a:1", ref_expires_at=old)
    expired_msg = await add_notification(
        session, cast.alice, key="exp:a", ref_expires_at=old, template="user.expired"
    )
    other_cycle = await add_notification(session, cast.alice, key="rem:a:2", ref_expires_at=later)
    links = await add_notification(
        session, cast.alice, key="links:a", ref_expires_at=None, template="user.links"
    )
    already_sent = await add_notification(
        session, cast.alice, key="rem:a:sent", ref_expires_at=old, status="sent"
    )
    in_flight = await add_notification(
        session, cast.alice, key="rem:a:send", ref_expires_at=old, status="sending"
    )
    suppressed = await add_notification(
        session, cast.alice, key="rem:a:sup", ref_expires_at=old, status="suppressed"
    )
    bobs = await add_notification(session, cast.bob, key="rem:b:1", ref_expires_at=old)

    result = await billing.renew(
        session, cast.alice.id, **renew_args(cast.month, date(2026, 12, 7)), clock=clock
    )

    rows = {
        n.id: n
        for n in await session.scalars(
            select(Notification).execution_options(populate_existing=True)
        )
    }
    assert result.cancelled_notifications == 2
    for cancelled_id in (reminder, expired_msg):
        assert rows[cancelled_id].status == "cancelled"
        assert rows[cancelled_id].last_error == "the expiry date changed (renewal)"
        assert rows[cancelled_id].next_attempt_at is None
    assert rows[other_cycle].status == "pending"
    assert rows[links].status == "pending"
    assert rows[already_sent].status == "sent"
    assert rows[in_flight].status == "sending"
    assert rows[suppressed].status == "suppressed"
    assert rows[bobs].status == "pending"  # another user, even with the same timestamp
    assert rows[bobs].last_error is None


async def test_the_count_is_in_the_audit_row(
    session: AsyncSession, cast: Cast, clock: FakeClock
) -> None:
    await add_notification(session, cast.alice, key="rem:a:1", ref_expires_at=cast.alice.expires_at)
    await billing.renew(
        session, cast.alice.id, **renew_args(cast.month, date(2026, 12, 7)), clock=clock
    )
    audit = (await session.scalars(select(AuditLog).where(AuditLog.action == "user.renew"))).one()
    assert '"cancelled_notifications":1' in (audit.diff_json or "")


async def test_nothing_is_cancelled_when_the_expiry_does_not_move(
    session: AsyncSession, cast: Cast, clock: FakeClock
) -> None:
    pending = await add_notification(
        session, cast.alice, key="rem:a:1", ref_expires_at=cast.alice.expires_at
    )
    result = await billing.renew(
        session, cast.alice.id, **renew_args(cast.quarter, date(2026, 11, 7)), clock=clock
    )  # plan change only: the reminder is still true
    assert result.cancelled_notifications == 0
    row = await session.get(Notification, pending)
    assert row is not None
    assert row.status == "pending"


async def test_a_user_without_an_old_expiry_has_nothing_to_cancel(
    session: AsyncSession, cast: Cast, clock: FakeClock
) -> None:
    pending = await add_notification(session, cast.carol, key="links:c", ref_expires_at=None)
    result = await billing.renew(
        session, cast.carol.id, **renew_args(cast.month, date(2026, 11, 7)), clock=clock
    )
    assert result.cancelled_notifications == 0
    row = await session.get(Notification, pending)
    assert row is not None
    assert row.status == "pending"


async def test_the_pending_count_is_bounded_by_the_user(
    session: AsyncSession, cast: Cast, clock: FakeClock
) -> None:
    for i in range(30):
        await add_notification(
            session, cast.alice, key=f"rem:many:{i}", ref_expires_at=cast.alice.expires_at
        )
    total_before = await session.scalar(select(func.count()).select_from(Notification))
    result = await billing.renew(
        session, cast.alice.id, **renew_args(cast.month, date(2026, 12, 7)), clock=clock
    )
    assert result.cancelled_notifications == 30
    assert await session.scalar(select(func.count()).select_from(Notification)) == total_before
