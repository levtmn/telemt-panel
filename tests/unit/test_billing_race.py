"""A renewal racing the 23:59 hard cut (design 7.4), at the database level.

SQLite serialises writers, so a "race" is the order of two transactions: the renewal commits just
before the cut or just after it. Both orders must end in a state in which the user is active, has
the new expiry and is *desired enabled* (design 5.1), and ``expiry_applied_at`` still describes the
last cut that really happened (the worker owns it; a renewal never touches it).
"""

from __future__ import annotations

from datetime import date

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from mtpanel.db.models import Notification, User
from mtpanel.domain import billing
from mtpanel.domain.desired import Present, Snapshot, desired
from mtpanel.timeutil import FakeClock, expiry_ts
from tests.unit.test_billing_support import (
    Cast,
    add_notification,
    make_cast,
    renew_args,
    worker_cut,
)

# alice's term ends on 2026-11-07 at 23:59 MSK
E = expiry_ts(date(2026, 11, 7))
NEW = date(2026, 12, 7)


@pytest.fixture
async def cast(session: AsyncSession) -> Cast:
    made = await make_cast(session)
    made.bob.expiry_applied_at = made.bob.expires_at  # bob was cut long ago: not part of the race
    await session.flush()
    return made


async def load(session: AsyncSession, user_id: int) -> User:
    return (
        await session.execute(
            select(User).where(User.id == user_id).execution_options(populate_existing=True)
        )
    ).scalar_one()


async def enabled_at(session: AsyncSession, user_id: int, now: int) -> bool:
    """Would the reconciler leave the user enabled on a node at ``now``? (design 5.1)"""
    user = await load(session, user_id)
    state = desired(
        Snapshot(
            status=user.status,
            expires_at=user.expires_at,
            secret=user.secret,
            is_system=False,
            node_status="active",
        ),
        now,
    )
    assert isinstance(state, Present)
    return state.enabled


async def renew_at(session: AsyncSession, cast: Cast, when: int) -> billing.RenewalResult:
    return await billing.renew(
        session,
        cast.alice.id,
        **renew_args(cast.month, NEW, paid_on=date(2026, 11, 7)),
        clock=FakeClock(when),
    )


@pytest.mark.parametrize("seconds_before", [1, 2, 59, 60, 3600])
async def test_renewal_lands_before_the_cut(
    session: AsyncSession, cast: Cast, seconds_before: int
) -> None:
    alice_id = cast.alice.id
    rev = cast.alice.rev
    await renew_at(session, cast, E - seconds_before)
    assert await worker_cut(session, E) == []  # the cut finds nothing to do
    assert await worker_cut(session, E + 61) == []
    user = await load(session, alice_id)
    assert user.status == "active"
    assert user.expires_at == expiry_ts(NEW)
    assert user.expiry_applied_at is None  # never cut
    assert user.rev == rev + 1  # the renewal's bump only
    assert await enabled_at(session, alice_id, E) is True
    assert await enabled_at(session, alice_id, E + 61) is True


@pytest.mark.parametrize("seconds_after", [0, 1, 59, 60, 61, 3600])
async def test_renewal_lands_after_the_cut(
    session: AsyncSession, cast: Cast, seconds_after: int
) -> None:
    alice_id = cast.alice.id
    rev = cast.alice.rev
    assert await worker_cut(session, E) == [(alice_id, E)]  # the cut happens at 23:59:00
    cut = await load(session, alice_id)
    assert (cut.rev, cut.expiry_applied_at) == (rev + 1, E)
    assert await enabled_at(session, alice_id, E) is False

    await renew_at(session, cast, E + seconds_after)

    user = await load(session, alice_id)
    assert user.status == "active"
    assert user.expires_at == expiry_ts(NEW)
    assert (
        user.expiry_applied_at == E
    )  # the old cut stays on record; the renewal does not rewrite it
    assert user.rev == rev + 2  # one bump by the cut, one by the renewal
    assert await worker_cut(session, E + seconds_after + 60) == []  # nothing to cut again
    assert await enabled_at(session, alice_id, E + seconds_after) is True


async def test_renewal_at_the_very_second_of_expiry_before_the_cut_ran(
    session: AsyncSession, cast: Cast
) -> None:
    """Expired (``expires_at <= now``) but not yet cut: the renewal must win cleanly."""
    alice_id = cast.alice.id
    await renew_at(session, cast, E)
    assert await worker_cut(session, E) == []
    user = await load(session, alice_id)
    assert (user.status, user.expires_at, user.expiry_applied_at) == (
        "active",
        expiry_ts(NEW),
        None,
    )
    assert await enabled_at(session, alice_id, E) is True


async def test_the_next_expiry_is_cut_after_a_renewal_that_followed_a_cut(
    session: AsyncSession, cast: Cast
) -> None:
    """The ``<>`` of design 7.4: ``expiry_applied_at`` holds the OLD expiry, so the new one cuts."""
    alice_id = cast.alice.id
    await worker_cut(session, E)
    await renew_at(session, cast, E + 5)
    new_e = expiry_ts(NEW)
    assert await worker_cut(session, new_e - 1) == []
    assert await worker_cut(session, new_e) == [(alice_id, new_e)]
    user = await load(session, alice_id)
    assert user.expiry_applied_at == new_e
    assert await enabled_at(session, alice_id, new_e) is False


async def test_the_pending_expired_message_of_the_cut_is_cancelled_by_the_renewal(
    session: AsyncSession, cast: Cast
) -> None:
    alice_id = cast.alice.id
    await worker_cut(session, E)
    # what the cut queued in the same transaction (design 7.4): exp:{id}:{expires_at}
    queued = await add_notification(
        session, cast.alice, key=f"exp:{alice_id}:{E}", ref_expires_at=E, template="user.expired"
    )
    result = await renew_at(session, cast, E + 3)
    assert result.cancelled_notifications == 1
    row = (
        await session.execute(
            select(Notification)
            .where(Notification.id == queued)
            .execution_options(populate_existing=True)
        )
    ).scalar_one()
    assert row.status == "cancelled"
    assert row.dedup_key == f"exp:{alice_id}:{E}"  # the key stays: no second message for E


async def test_a_message_already_sent_before_the_renewal_stays_sent(
    session: AsyncSession, cast: Cast
) -> None:
    sent = await add_notification(
        session,
        cast.alice,
        key="exp:sent",
        ref_expires_at=E,
        status="sent",
        template="user.expired",
    )
    await worker_cut(session, E)
    await renew_at(session, cast, E + 3)
    row = await session.get(Notification, sent)
    assert row is not None
    assert row.status == "sent"


async def test_a_disabled_user_is_not_touched_by_the_cut_and_the_renewal_keeps_it_that_way(
    session: AsyncSession, cast: Cast
) -> None:
    alice_id = cast.alice.id
    cast.alice.status = "disabled"
    cast.alice.disabled_reason = "admin"
    await session.flush()
    assert await worker_cut(session, E + 1) == []  # the cut only applies to active users
    await billing.renew(
        session,
        alice_id,
        **renew_args(cast.month, NEW, enable_access=False),
        clock=FakeClock(E + 2),
    )
    user = await load(session, alice_id)
    assert (user.status, user.disabled_reason) == ("disabled", "admin")
    assert await enabled_at(session, alice_id, E + 2) is False


async def test_renew_then_cut_then_renew_again_is_stable(session: AsyncSession, cast: Cast) -> None:
    alice_id = cast.alice.id
    rev = cast.alice.rev
    await renew_at(session, cast, E - 10)
    new_e = expiry_ts(NEW)
    await worker_cut(session, new_e)  # the second term runs out
    await billing.renew(
        session,
        alice_id,
        **renew_args(cast.month, date(2027, 1, 7), paid_on=NEW),
        clock=FakeClock(new_e + 10),
    )
    user = await load(session, alice_id)
    assert user.expires_at == expiry_ts(date(2027, 1, 7))
    assert user.expiry_applied_at == new_e
    assert user.rev == rev + 3
    assert await enabled_at(session, alice_id, new_e + 10) is True
