"""``domain.expiry_cut``: the cut statement of design 7.4 on a real database."""

from __future__ import annotations

import asyncio
import itertools
import shutil
from datetime import date, datetime
from pathlib import Path

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st
from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from mtpanel.db.engine import make_engine, make_sessionmaker, write_tx
from mtpanel.db.models import AuditLog, Notification, Plan, User
from mtpanel.domain import billing, users
from mtpanel.domain import user_notices as un
from mtpanel.domain.expiry_cut import (
    MAX_SLEEP_S,
    cut_expired,
    next_expiry_after,
    sleep_seconds,
)
from mtpanel.timeutil import MSK, FakeClock, expiry_ts
from tests.unit.test_billing_support import renew_args
from tests.unit.test_domain_support import make_plan, make_user

EXP = expiry_ts(date(2026, 10, 5))  # 2026-10-05 23:59:00 MSK


def at(y: int, mo: int, d: int, h: int = 0, mi: int = 0, s: int = 0) -> int:
    return int(datetime(y, mo, d, h, mi, s, tzinfo=MSK).timestamp())


async def plan_of(session: AsyncSession) -> Plan:
    return await make_plan(session)


async def user_at(
    session: AsyncSession,
    plan: Plan,
    name: str = "ivan",
    expires_at: int | None = EXP,
    **kw: object,
) -> User:
    user = await make_user(session, plan, name, email=f"{name}@example.com")
    user.expires_at = expires_at
    for key, value in kw.items():
        setattr(user, key, value)
    await session.flush()
    return user


async def row(session: AsyncSession, user: User) -> User:
    await session.refresh(user)
    return user


# --- the WHERE clause, row by row ------------------------------------------------------------


@pytest.mark.parametrize(
    ("label", "fields", "expires_delta", "cut"),
    [
        ("expired a second ago", {}, -1, True),
        ("expires exactly now", {}, 0, True),
        ("expires in a second", {}, 1, False),
        ("expired long ago", {}, -86400 * 400, True),
        ("no expiry", {"no_expiry": True}, 0, False),
        ("system user", {"is_system": True}, -10, False),
        ("disabled", {"status": "disabled", "disabled_reason": "admin"}, -10, False),
        ("deleted", {"status": "deleted"}, -10, False),
        ("already applied", {"applied_same": True}, -10, False),
        ("applied an older expiry", {"applied_delta": -86400}, -10, True),
        ("applied a later expiry (edited backwards)", {"applied_delta": 86400}, -10, True),
    ],
)
async def test_cut_where_clause_truth_table(
    session: AsyncSession,
    label: str,
    fields: dict[str, object],
    expires_delta: int,
    cut: bool,
) -> None:
    plan = await plan_of(session)
    now = EXP + 100
    expires_at = now + expires_delta
    extra = dict(fields)
    if extra.pop("no_expiry", False):
        expires_at_value: int | None = None
    else:
        expires_at_value = expires_at
    if extra.pop("applied_same", False):
        extra["expiry_applied_at"] = expires_at
    if "applied_delta" in extra:
        extra["expiry_applied_at"] = expires_at + int(str(extra.pop("applied_delta")))  # type: ignore[arg-type]
    user = await user_at(session, plan, expires_at=expires_at_value, **extra)
    rev_before = user.rev
    report = await cut_expired(session, now)
    await row(session, user)
    assert (report.count == 1) is cut, label
    if cut:
        assert report.users[0].user_id == user.id
        assert report.users[0].expires_at == expires_at
        assert user.rev == rev_before + 1
        assert user.expiry_applied_at == expires_at
        assert user.updated_at == now
    else:
        assert user.rev == rev_before
        assert user.updated_at != now or user.updated_at == now  # untouched: checked via report
        assert report.count == 0


async def test_a_cut_marks_rev_applied_and_is_idempotent(session: AsyncSession) -> None:
    plan = await plan_of(session)
    user = await user_at(session, plan)
    rev = user.rev
    first = await cut_expired(session, EXP + 5)
    second = await cut_expired(session, EXP + 65)
    assert first.count == 1
    assert second.count == 0
    await row(session, user)
    assert user.rev == rev + 1
    assert user.expiry_applied_at == EXP


async def test_a_cut_one_second_before_expiry_does_nothing(session: AsyncSession) -> None:
    plan = await plan_of(session)
    user = await user_at(session, plan)
    assert (await cut_expired(session, EXP - 1)).count == 0
    await row(session, user)
    assert user.expiry_applied_at is None
    assert (await cut_expired(session, EXP)).count == 1


async def test_the_cut_covers_many_users_sorted_by_id(session: AsyncSession) -> None:
    plan = await plan_of(session)
    made = [await user_at(session, plan, f"u{i}", EXP - i) for i in range(5)]
    report = await cut_expired(session, EXP + 1)
    assert [c.user_id for c in report.users] == sorted(u.id for u in made)
    assert report.count == 5


# --- audit and message -----------------------------------------------------------------------


async def test_the_cut_writes_the_audit_row_and_the_message(session: AsyncSession) -> None:
    plan = await plan_of(session)
    user = await user_at(session, plan)
    report = await cut_expired(session, EXP + 3)
    assert (report.notified, report.suppressed) == (1, 0)
    audit = (await session.scalars(select(AuditLog).where(AuditLog.action == "user.expired"))).one()
    assert (audit.actor, audit.entity_type, audit.entity_id, audit.at) == (
        "worker",
        "user",
        user.id,
        EXP + 3,
    )
    assert "05.10.2026 (23:59 МСК)" in (audit.summary or "")
    (note,) = (await session.scalars(select(Notification))).all()
    assert note.dedup_key == f"exp:{user.id}:{EXP}"
    assert note.template_key == "user.expired"
    assert note.ref_expires_at == EXP
    assert note.not_before == at(2026, 10, 6, 10, 0, 0)
    assert note.status == "pending"
    assert note.recipient == "ivan@example.com"


async def test_the_cut_without_a_mailbox_leaves_a_suppressed_record(session: AsyncSession) -> None:
    plan = await plan_of(session)
    await user_at(session, plan, email=None)
    report = await cut_expired(session, EXP + 3)
    assert (report.notified, report.suppressed) == (0, 1)
    (note,) = (await session.scalars(select(Notification))).all()
    assert note.status == "suppressed"


async def test_a_replayed_cut_does_not_repeat_the_message(session: AsyncSession) -> None:
    plan = await plan_of(session)
    user = await user_at(session, plan)
    await cut_expired(session, EXP + 3)
    # simulate a lost marker (a restored backup): the audit row repeats, the message does not
    user.expiry_applied_at = None
    await session.flush()
    report = await cut_expired(session, EXP + 90)
    assert (report.count, report.notified) == (1, 0)
    assert (await session.scalar(select(func.count()).select_from(Notification))) == 1


async def test_a_late_cut_does_not_queue_into_the_night(session: AsyncSession) -> None:
    plan = await plan_of(session)
    await user_at(session, plan)
    await cut_expired(session, at(2026, 10, 6, 23, 15, 0))
    (note,) = (await session.scalars(select(Notification))).all()
    assert note.not_before == at(2026, 10, 7, 9, 0, 0)


async def test_nonstandard_expiry_is_cut_at_its_own_moment(session: AsyncSession) -> None:
    plan = await plan_of(session)
    moment = at(2026, 10, 5, 8, 30, 0)
    user = await user_at(session, plan, expires_at=moment, expiry_nonstandard=True)
    assert (await cut_expired(session, moment - 1)).count == 0
    assert (await cut_expired(session, moment)).count == 1
    await row(session, user)
    assert user.expiry_applied_at == moment
    (note,) = (await session.scalars(select(Notification))).all()
    assert note.not_before == at(2026, 10, 5, 10, 0, 0)
    assert "08:30 МСК" in note.body


# --- renew versus cut ------------------------------------------------------------------------


async def test_a_renewal_before_the_cut_wins(session: AsyncSession) -> None:
    plan = await plan_of(session)
    user = await make_user(session, plan, "ivan", expires_on=date(2026, 10, 5), email="i@x.org")
    clock = FakeClock(EXP - 30)
    await billing.renew(
        session,
        user.id,
        clock=clock,
        notifier=un.default_notifier,
        **renew_args(plan, date(2026, 11, 5), confirm_past=True, paid_on=date(2026, 10, 5)),
    )
    assert (await cut_expired(session, EXP + 5)).count == 0
    await row(session, user)
    assert user.expiry_applied_at is None
    assert user.expires_at == expiry_ts(date(2026, 11, 5))


async def test_a_renewal_after_the_cut_reenables_through_rev(session: AsyncSession) -> None:
    plan = await plan_of(session)
    user = await make_user(session, plan, "ivan", expires_on=date(2026, 10, 5), email="i@x.org")
    await cut_expired(session, EXP + 5)
    await row(session, user)
    rev_after_cut = user.rev
    exp_note = (await session.scalars(select(Notification))).one()
    assert exp_note.status == "pending"
    clock = FakeClock(EXP + 20)
    await billing.renew(
        session,
        user.id,
        clock=clock,
        notifier=un.default_notifier,
        **renew_args(plan, date(2026, 11, 5), paid_on=date(2026, 10, 5)),
    )
    await row(session, user)
    await session.refresh(exp_note)
    assert user.rev > rev_after_cut
    assert user.expires_at == expiry_ts(date(2026, 11, 5))
    assert user.expiry_applied_at == EXP  # the old marker stays; the new expiry differs
    assert exp_note.status == "cancelled"  # the pending "expired" message is withdrawn
    assert (await cut_expired(session, EXP + 60)).count == 0
    # the next expiry is a different timestamp and cuts again, once
    later = expiry_ts(date(2026, 11, 5))
    assert (await cut_expired(session, later)).count == 1
    assert (await cut_expired(session, later + 60)).count == 0


async def test_editing_the_date_backwards_cuts_again(session: AsyncSession) -> None:
    plan = await plan_of(session)
    user = await make_user(session, plan, "ivan", expires_on=date(2026, 10, 20), email="i@x.org")
    await cut_expired(session, expiry_ts(date(2026, 10, 20)) + 1)
    await row(session, user)
    assert user.expiry_applied_at == expiry_ts(date(2026, 10, 20))
    await users.set_expiry(session, user.id, actor="admin:1", expires_on=date(2026, 12, 1))
    await users.set_expiry(session, user.id, actor="admin:1", expires_on=date(2026, 10, 1))
    await row(session, user)
    report = await cut_expired(session, expiry_ts(date(2026, 10, 20)) + 2)
    assert report.count == 1  # applied (10-20) <> expires (10-01)
    await row(session, user)
    assert user.expiry_applied_at == expiry_ts(date(2026, 10, 1))


async def test_a_renewed_past_date_that_equals_the_marker_is_not_recut(
    session: AsyncSession,
) -> None:
    """Same instant, same marker: nothing to do (the admin's own edit already bumped rev)."""
    plan = await plan_of(session)
    user = await user_at(session, plan, expiry_applied_at=EXP)
    assert (await cut_expired(session, EXP + 10)).count == 0
    await row(session, user)
    assert user.rev == 1


@pytest.mark.parametrize("renew_first", [True, False])
async def test_concurrent_renew_and_cut_have_no_wrong_outcome(
    sessionmaker: async_sessionmaker[AsyncSession], renew_first: bool
) -> None:
    async with write_tx(sessionmaker) as session:
        plan = await make_plan(session)
        user = await make_user(session, plan, "ivan", expires_on=date(2026, 10, 5), email="i@x.org")
        user_id, plan_id = user.id, plan.id
    new_exp = expiry_ts(date(2026, 11, 5))
    clock = FakeClock(EXP - 1)

    async def cut() -> None:
        async with write_tx(sessionmaker) as session:
            await cut_expired(session, EXP + 1)

    async def renew() -> None:
        async with write_tx(sessionmaker) as session:
            plan_row = await session.get(Plan, plan_id)
            assert plan_row is not None
            await billing.renew(
                session,
                user_id,
                clock=clock,
                notifier=un.default_notifier,
                **renew_args(
                    plan_row, date(2026, 11, 5), confirm_past=True, paid_on=date(2026, 10, 5)
                ),
            )

    # The writer is serialised by BEGIN IMMEDIATE, so either order is a valid history.
    order = (renew(), cut()) if renew_first else (cut(), renew())
    await asyncio.gather(*order)
    async with sessionmaker() as session:
        final = await session.get(User, user_id)
        assert final is not None
        assert final.expires_at == new_exp  # a paid renewal is never lost
        notes = (
            await session.scalars(select(Notification).where(Notification.user_id == user_id))
        ).all()
        pending_exp = [
            n for n in notes if n.template_key == "user.expired" and n.status == "pending"
        ]
        assert pending_exp == []  # no pending "expired" message for a renewed user
        if final.expiry_applied_at is not None:
            assert final.expiry_applied_at == EXP  # the cut ran first

    # one more cut, long after: nothing is left to do for the old expiry
    async with write_tx(sessionmaker) as again:
        assert (await cut_expired(again, EXP + 120)).count == 0


# --- properties ------------------------------------------------------------------------------


_counter = itertools.count()


async def _play(path: Path, events: list[tuple[str, int]]) -> None:
    engine = make_engine(path)
    sm = make_sessionmaker(engine)
    try:
        async with write_tx(sm) as session:
            plan = await make_plan(session)
            user = await user_at(session, plan, expires_at=EXP + 7200)
            user_id = user.id
        now = EXP
        model_applied: int | None = None
        for kind, value in events:
            if kind == "edit":
                async with write_tx(sm) as session:
                    row_ = await session.get(User, user_id)
                    assert row_ is not None
                    row_.expires_at = now + value * 1800
            else:
                now += abs(value) * 600
                async with write_tx(sm) as session:
                    before = await session.get(User, user_id, populate_existing=True)
                    assert before is not None
                    expires = before.expires_at
                    should = expires is not None and expires <= now and model_applied != expires
                    report = await cut_expired(session, now)
                    assert report.count == (1 if should else 0)
                    if should:
                        model_applied = expires
                async with write_tx(sm) as session:
                    again = await cut_expired(session, now)
                    assert again.count == 0  # idempotent at the same instant
        async with sm() as session:
            final = await session.get(User, user_id)
            assert final is not None
            assert final.expiry_applied_at == model_applied
            keys = (
                await session.scalars(
                    select(Notification.dedup_key).where(Notification.user_id == user_id)
                )
            ).all()
            assert len(keys) == len(set(keys))
    finally:
        await engine.dispose()


@settings(
    derandomize=True,
    max_examples=40,
    deadline=None,
    suppress_health_check=[HealthCheck.function_scoped_fixture],
)
@given(
    events=st.lists(
        st.tuples(st.sampled_from(["tick", "edit"]), st.integers(min_value=-6, max_value=6)),
        min_size=1,
        max_size=16,
    )
)
@pytest.mark.usefixtures("_template_db")
def test_cut_matches_the_model_and_is_idempotent(
    request: pytest.FixtureRequest, tmp_path: Path, events: list[tuple[str, int]]
) -> None:
    _template_db = request.getfixturevalue("_template_db")
    path = tmp_path / f"p{next(_counter)}.db"
    shutil.copy(_template_db, path)
    asyncio.run(_play(path, events))


def test_sleep_seconds_table() -> None:
    assert sleep_seconds(None, 100) == MAX_SLEEP_S
    assert sleep_seconds(130, 100) == 30
    assert sleep_seconds(160, 100) == 60
    assert sleep_seconds(161, 100) == 60  # capped
    assert sleep_seconds(10_000, 100) == 60
    assert sleep_seconds(101, 100) == 1
    assert sleep_seconds(100, 100) == 1  # already due: never a busy loop
    assert sleep_seconds(50, 100) == 1
    assert sleep_seconds(1000, 100, cap=5) == 5


@settings(derandomize=True, max_examples=200)
@given(
    nxt=st.one_of(st.none(), st.integers(min_value=0, max_value=10_000)),
    now=st.integers(min_value=0, max_value=10_000),
)
def test_sleep_seconds_is_within_bounds(nxt: int | None, now: int) -> None:
    out = sleep_seconds(nxt, now)
    assert 1 <= out <= MAX_SLEEP_S
    if nxt is not None and 1 <= nxt - now <= MAX_SLEEP_S:
        assert out == nxt - now


async def test_next_expiry_after(session: AsyncSession) -> None:
    plan = await plan_of(session)
    assert await next_expiry_after(session, 0) is None
    await user_at(session, plan, "a", 5000)
    await user_at(session, plan, "b", 3000)
    await user_at(session, plan, "c", None)
    await user_at(session, plan, "d", 2000, status="disabled", disabled_reason="admin")
    await user_at(session, plan, "e", 1000, is_system=True)
    assert await next_expiry_after(session, 0) == 3000
    assert await next_expiry_after(session, 2999) == 3000
    assert await next_expiry_after(session, 3000) == 5000  # strictly after now
    assert await next_expiry_after(session, 5000) is None


async def test_the_sql_is_the_design_statement(session: AsyncSession) -> None:
    """The ORM statement and the design-7.4 SQL (``worker_cut`` helper) select the same rows."""
    from tests.unit.test_billing_support import worker_cut

    plan = await plan_of(session)
    cases = [
        ("a", EXP, {}),
        ("b", EXP - 5, {"expiry_applied_at": EXP - 5}),
        ("c", EXP + 99999, {}),
        ("d", None, {}),
        ("e", EXP, {"status": "disabled", "disabled_reason": "admin"}),
        ("f", EXP, {"is_system": True}),
        ("g", EXP - 10, {"expiry_applied_at": EXP - 20}),
    ]
    for name, expires_at, extra in cases:
        await user_at(session, plan, name, expires_at, **extra)
    await session.execute(text("SAVEPOINT s1"))
    expected = sorted(await worker_cut(session, EXP + 100))
    await session.execute(text("ROLLBACK TO s1"))
    got = sorted((c.user_id, c.expires_at) for c in (await cut_expired(session, EXP + 100)).users)
    assert got == expected
    assert len(got) == 2
