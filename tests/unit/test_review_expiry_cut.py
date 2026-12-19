"""Review round 1: the cut under load and at the edges."""

from __future__ import annotations

import time

import pytest
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from mtpanel.db.models import AuditLog, Notification
from mtpanel.domain.expiry_cut import CUT_BATCH_LIMIT, cut_expired
from tests.unit.test_expiry_cut import EXP, plan_of, user_at


async def test_a_thousand_simultaneous_expiries_are_drained_in_short_batches(
    session: AsyncSession,
) -> None:
    """One transaction per 200 users keeps the write lock short (busy_timeout is 5 s)."""
    plan = await plan_of(session)
    for i in range(1000):
        await user_at(session, plan, f"u{i:04d}", EXP)
    seen: set[int] = set()
    batches = 0
    slowest = 0.0
    while True:
        started = time.perf_counter()
        report = await cut_expired(session, EXP)
        slowest = max(slowest, time.perf_counter() - started)
        batches += 1
        ids = {c.user_id for c in report.users}
        assert not ids & seen  # nobody twice
        seen |= ids
        if not report.full:
            break
    assert len(seen) == 1000
    assert batches == 1000 // CUT_BATCH_LIMIT + 1  # four full batches, then the empty one
    assert slowest < 3, slowest
    audits = await session.scalar(
        select(func.count()).select_from(AuditLog).where(AuditLog.action == "user.expired")
    )
    messages = await session.scalar(
        select(func.count())
        .select_from(Notification)
        .where(Notification.template_key == "user.expired")
    )
    assert (audits, messages) == (1000, 1000)
    assert (await cut_expired(session, EXP + 60)).count == 0


async def test_a_batch_takes_the_longest_expired_first(session: AsyncSession) -> None:
    plan = await plan_of(session)
    late = await user_at(session, plan, "late", EXP)
    early = await user_at(session, plan, "early", EXP - 3600)
    first = await cut_expired(session, EXP, limit=1)
    assert [c.user_id for c in first.users] == [early.id]
    assert first.full
    second = await cut_expired(session, EXP, limit=1)
    assert [c.user_id for c in second.users] == [late.id]
    assert (await cut_expired(session, EXP, limit=1)).count == 0


async def test_a_batch_that_is_not_full_says_so(session: AsyncSession) -> None:
    plan = await plan_of(session)
    await user_at(session, plan, "a", EXP)
    assert not (await cut_expired(session, EXP, limit=2)).full


async def test_a_non_positive_limit_is_refused(session: AsyncSession) -> None:
    with pytest.raises(ValueError, match="limit"):
        await cut_expired(session, EXP, limit=0)


async def test_a_failing_message_never_stops_the_cut(
    session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The cut is a security action: a broken notice is counted and logged, nobody stays open."""
    from mtpanel.db.models import User
    from mtpanel.domain import expiry_cut

    real = expiry_cut.enqueue_expired

    async def flaky(session: AsyncSession, user: User, *args: object, **kw: object):  # type: ignore[no-untyped-def]
        if user.username == "bad":
            await real(session, user, *args, **kw)  # writes a row first ...
            raise RuntimeError("boom")  # ... then fails: the savepoint must undo it
        return await real(session, user, *args, **kw)

    monkeypatch.setattr(expiry_cut, "enqueue_expired", flaky)
    plan = await plan_of(session)
    for name in ("a", "bad", "c"):
        await user_at(session, plan, name, EXP)
    report = await cut_expired(session, EXP)
    assert report.count == 3
    assert report.notice_failures == 1
    assert report.notified == 2
    users = (await session.scalars(select(User).order_by(User.id))).all()
    assert [u.expiry_applied_at for u in users] == [EXP, EXP, EXP]
    assert [u.rev for u in users] == [2, 2, 2]  # create = 1, cut = 2
    keys = sorted(
        (
            await session.scalars(
                select(Notification.dedup_key).where(Notification.user_id.is_not(None))
            )
        ).all()
    )
    assert len(keys) == 2
    assert not any(f":{users[1].id}:" in k for k in keys)
    audited = await session.scalar(
        select(func.count()).select_from(AuditLog).where(AuditLog.action == "user.expired")
    )
    assert audited == 2  # the failed user's audit row was rolled back with its savepoint
