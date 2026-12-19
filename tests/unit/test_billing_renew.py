"""``billing.renew``: the happy paths and every refusal (design 7.3)."""

from __future__ import annotations

import json
from datetime import date, datetime

import pytest
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from mtpanel.db.models import AuditLog, Payment, SubscriptionPeriod, User
from mtpanel.domain import billing, plans, users
from mtpanel.domain.errors import Conflict, DomainError, Forbidden, NotFound, ValidationError
from mtpanel.timeutil import FakeClock, expiry_ts
from tests.unit.test_billing_support import (
    ACTOR,
    TODAY,
    Cast,
    Notifier,
    all_rows,
    make_cast,
    make_clock,
    renew_args,
)
from tests.unit.test_domain_support import make_plan

NOW = int(make_clock().now())


@pytest.fixture
def clock() -> FakeClock:
    return make_clock()


@pytest.fixture
async def cast(session: AsyncSession) -> Cast:
    return await make_cast(session)


async def counts(session: AsyncSession) -> tuple[int, int, int]:
    """(payments, subscription periods, audit rows)."""
    return (
        int(await session.scalar(select(func.count()).select_from(Payment)) or 0),
        int(await session.scalar(select(func.count()).select_from(SubscriptionPeriod)) or 0),
        int(await session.scalar(select(func.count()).select_from(AuditLog)) or 0),
    )


async def fresh(session: AsyncSession, user: User) -> User:
    await session.refresh(user)
    return user


async def renew(
    session: AsyncSession, user: User, plan_attr_or_args: dict[str, object], clock: FakeClock
) -> billing.RenewalResult:
    return await billing.renew(session, user.id, clock=clock, **plan_attr_or_args)  # type: ignore[arg-type]


# --- happy path ----------------------------------------------------------------------------------


async def test_renew_writes_every_row_of_design_7_3(
    session: AsyncSession, cast: Cast, clock: FakeClock
) -> None:
    alice = cast.alice
    old = alice.expires_at
    rev = alice.rev
    notifier = Notifier()
    result = await billing.renew(
        session,
        alice.id,
        **renew_args(
            cast.month,
            date(2026, 12, 7),
            payer_note="Алиса, наличными",
            comment="Оплатила лично",
        ),
        clock=clock,
        notifier=notifier,
    )

    payments = await all_rows(session, Payment)
    assert len(payments) == 1
    payment = payments[0]
    assert (payment.user_id, payment.amount_minor, payment.currency) == (alice.id, 30000, "RUB")
    assert (payment.method, payment.paid_on) == ("cash", "2026-10-07")
    assert (payment.source, payment.status) == ("admin", "verified")
    assert payment.plan_id == cast.month.id
    assert (payment.verified_at, payment.verified_by) == (NOW, ACTOR)
    assert (payment.rejected_at, payment.rejected_by, payment.reject_reason) == (None, None, None)
    assert (payment.payer_note, payment.comment) == ("Алиса, наличными", "Оплатила лично")
    assert (payment.created_at, payment.created_by) == (NOW, ACTOR)

    periods = [p for p in await all_rows(session, SubscriptionPeriod) if p.payment_id is not None]
    assert len(periods) == 1
    period = periods[0]
    assert period.user_id == alice.id
    assert period.source == "admin"
    assert period.payment_id == payment.id
    assert (period.prev_plan_id, period.new_plan_id) == (cast.month.id, cast.month.id)
    assert period.prev_expires_at == old
    assert period.new_expires_at == expiry_ts(date(2026, 12, 7))
    assert period.base_date == "2026-11-07"
    assert period.comment == "Оплатила лично"
    assert (period.created_at, period.created_by) == (NOW, ACTOR)
    assert period.rolled_back_at is None

    await fresh(session, alice)
    assert alice.expires_at == expiry_ts(date(2026, 12, 7))
    assert alice.plan_id == cast.month.id
    assert alice.expiry_nonstandard is False
    assert alice.status == "active"
    assert alice.rev == rev + 1
    assert alice.updated_at == NOW

    assert result == billing.RenewalResult(
        user_id=alice.id,
        username="alice",
        payment_id=payment.id,
        period_id=period.id,
        plan_id=cast.month.id,
        prev_expires_at=old,
        new_expires_at=expiry_ts(date(2026, 12, 7)),
        access_enabled=False,
        cancelled_notifications=0,
        rev=rev + 1,
    )
    assert notifier.calls == [(alice.id, expiry_ts(date(2026, 12, 7)), NOW)]
    assert notifier.period_ids == [period.id]  # the history row is flushed before the notifier


async def test_renew_writes_one_audit_row_without_free_text_secrets(
    session: AsyncSession, cast: Cast, clock: FakeClock
) -> None:
    before = (await counts(session))[2]
    old = cast.alice.expires_at
    result = await billing.renew(
        session,
        cast.alice.id,
        **renew_args(cast.month, date(2026, 12, 7), payer_note="n", comment="c"),
        clock=clock,
    )
    rows = (await session.scalars(select(AuditLog).where(AuditLog.action == "user.renew"))).all()
    assert len(rows) == 1
    assert (await counts(session))[2] == before + 1
    row = rows[0]
    assert (row.actor, row.entity_type, row.entity_id, row.at) == (
        ACTOR,
        "user",
        cast.alice.id,
        NOW,
    )
    assert row.summary == ("Продлён пользователь alice до 07.12.2026 (тариф «Месяц», с оплатой)")
    diff = json.loads(row.diff_json or "{}")
    assert diff["expires_at"] == {"from": old, "to": expiry_ts(date(2026, 12, 7))}
    assert diff["payment_id"] == result.payment_id
    assert diff["period_id"] == result.period_id
    assert (diff["amount_minor"], diff["method"], diff["paid_on"]) == (30000, "cash", "2026-10-07")
    assert diff["rev"] == result.rev
    assert "secret" not in (row.diff_json or "").lower()


async def test_renew_without_a_notifier_is_fine(
    session: AsyncSession, cast: Cast, clock: FakeClock
) -> None:
    await billing.renew(
        session, cast.alice.id, **renew_args(cast.month, date(2026, 12, 7)), clock=clock
    )
    assert (await fresh(session, cast.alice)).expires_at == expiry_ts(date(2026, 12, 7))


async def test_gift_has_no_payment_and_ignores_the_payment_fields(
    session: AsyncSession, cast: Cast, clock: FakeClock
) -> None:
    result = await billing.renew(
        session,
        cast.alice.id,
        **renew_args(
            cast.month,
            date(2026, 12, 7),
            no_payment=True,
            amount_minor=None,
            method="nonsense",
            paid_on=None,
            currency="XXX",
        ),
        clock=clock,
    )
    assert result.payment_id is None
    assert await all_rows(session, Payment) == []
    period = (
        await session.scalars(
            select(SubscriptionPeriod).where(SubscriptionPeriod.id == result.period_id)
        )
    ).one()
    assert period.payment_id is None
    assert period.comment == "Без оплаты"
    assert period.source == "admin"
    audit = (await session.scalars(select(AuditLog).where(AuditLog.action == "user.renew"))).one()
    diff = json.loads(audit.diff_json or "{}")
    assert diff["no_payment"] is True
    assert "amount_minor" not in diff
    assert "без оплаты" in (audit.summary or "")


async def test_gift_keeps_the_admins_comment_in_history(
    session: AsyncSession, cast: Cast, clock: FakeClock
) -> None:
    result = await billing.renew(
        session,
        cast.alice.id,
        **renew_args(cast.month, date(2026, 12, 7), no_payment=True, comment="Подарок на ДР"),
        clock=clock,
    )
    period = await session.get(SubscriptionPeriod, result.period_id)
    assert period is not None
    assert period.comment == "Подарок на ДР"


async def test_a_zero_amount_payment_is_allowed(
    session: AsyncSession, cast: Cast, clock: FakeClock
) -> None:
    result = await billing.renew(
        session,
        cast.alice.id,
        **renew_args(cast.month, date(2026, 12, 7), amount_minor=0),
        clock=clock,
    )
    payment = await session.get(Payment, result.payment_id)
    assert payment is not None
    assert payment.amount_minor == 0


async def test_the_largest_amount_is_allowed(
    session: AsyncSession, cast: Cast, clock: FakeClock
) -> None:
    await billing.renew(
        session,
        cast.alice.id,
        **renew_args(cast.month, date(2026, 12, 7), amount_minor=billing.MAX_AMOUNT_MINOR),
        clock=clock,
    )
    assert (await all_rows(session, Payment))[0].amount_minor == billing.MAX_AMOUNT_MINOR


@pytest.mark.parametrize("method", ["cash", "transfer", "sbp", "card", "other"])
async def test_every_payment_method_is_accepted(
    session: AsyncSession, cast: Cast, clock: FakeClock, method: str
) -> None:
    await billing.renew(
        session,
        cast.alice.id,
        **renew_args(cast.month, date(2026, 12, 7), method=method),
        clock=clock,
    )
    assert (await all_rows(session, Payment))[0].method == method


async def test_a_plan_change_moves_the_user_and_the_history_shows_both_plans(
    session: AsyncSession, cast: Cast, clock: FakeClock
) -> None:
    result = await billing.renew(
        session,
        cast.alice.id,
        **renew_args(cast.quarter, date(2027, 2, 7)),
        clock=clock,
    )
    period = await session.get(SubscriptionPeriod, result.period_id)
    assert period is not None
    assert (period.prev_plan_id, period.new_plan_id) == (cast.month.id, cast.quarter.id)
    assert (await fresh(session, cast.alice)).plan_id == cast.quarter.id
    payment = (await all_rows(session, Payment))[0]
    assert payment.plan_id == cast.quarter.id
    assert payment.amount_minor == 80000


async def test_a_lapsed_user_can_be_renewed_from_today(
    session: AsyncSession, cast: Cast, clock: FakeClock
) -> None:
    bob = cast.bob
    result = await billing.renew(
        session,
        bob.id,
        **renew_args(cast.month, date(2026, 11, 7), base_date=TODAY),
        clock=clock,
    )
    period = await session.get(SubscriptionPeriod, result.period_id)
    assert period is not None
    assert period.base_date == "2026-10-07"
    assert (await fresh(session, bob)).expires_at == expiry_ts(date(2026, 11, 7))


async def test_the_default_base_date_is_the_old_date_or_today(
    session: AsyncSession, cast: Cast, clock: FakeClock
) -> None:
    first = await billing.renew(
        session, cast.bob.id, **renew_args(cast.month, date(2026, 10, 30)), clock=clock
    )
    second = await billing.renew(
        session,
        cast.carol.id,
        **renew_args(cast.month, date(2026, 11, 7)),
        clock=clock,
    )
    first_period = await session.get(SubscriptionPeriod, first.period_id)
    second_period = await session.get(SubscriptionPeriod, second.period_id)
    assert first_period is not None
    assert second_period is not None
    assert first_period.base_date == "2026-09-30"  # the old expiry date
    assert second_period.base_date == "2026-10-07"  # no old expiry: today


async def test_a_user_without_expiry_gets_one(
    session: AsyncSession, cast: Cast, clock: FakeClock
) -> None:
    result = await billing.renew(
        session, cast.carol.id, **renew_args(cast.month, date(2026, 11, 7)), clock=clock
    )
    assert result.prev_expires_at is None
    carol = await fresh(session, cast.carol)
    assert (carol.expires_at, carol.plan_id) == (expiry_ts(date(2026, 11, 7)), cast.month.id)


async def test_a_free_plan_can_have_no_expiry(
    session: AsyncSession, cast: Cast, clock: FakeClock
) -> None:
    result = await billing.renew(
        session,
        cast.alice.id,
        **renew_args(cast.free, None, no_payment=True),
        clock=clock,
    )
    assert result.new_expires_at is None
    alice = await fresh(session, cast.alice)
    assert (alice.expires_at, alice.plan_id) == (None, cast.free.id)
    audit = (await session.scalars(select(AuditLog).where(AuditLog.action == "user.renew"))).one()
    assert "бессрочно" in (audit.summary or "")


async def test_a_nonstandard_expiry_is_normalised_by_a_renewal(
    session: AsyncSession, cast: Cast, clock: FakeClock
) -> None:
    cast.alice.expires_at = expiry_ts(date(2026, 11, 7)) - 3 * 3600
    cast.alice.expiry_nonstandard = True
    await session.flush()
    await billing.renew(
        session, cast.alice.id, **renew_args(cast.month, date(2026, 11, 7)), clock=clock
    )
    alice = await fresh(session, cast.alice)
    assert alice.expiry_nonstandard is False
    assert alice.expires_at == expiry_ts(date(2026, 11, 7))


async def test_a_nonstandard_moment_after_2359_cannot_be_renewed_to_its_own_date(
    session: AsyncSession, cast: Cast, clock: FakeClock
) -> None:
    cast.alice.expires_at = expiry_ts(date(2026, 11, 7)) + 30  # 23:59:30
    cast.alice.expiry_nonstandard = True
    await session.flush()
    with pytest.raises(ValidationError) as caught:
        await billing.renew(
            session, cast.alice.id, **renew_args(cast.month, date(2026, 11, 7)), clock=clock
        )
    assert caught.value.field == "new_date"


async def test_a_deactivated_current_plan_can_still_be_renewed(
    session: AsyncSession, cast: Cast, clock: FakeClock
) -> None:
    await plans.deactivate_plan(session, cast.month.id, actor=ACTOR, clock=clock)
    await billing.renew(
        session, cast.alice.id, **renew_args(cast.month, date(2026, 12, 7)), clock=clock
    )
    assert (await fresh(session, cast.alice)).expires_at == expiry_ts(date(2026, 12, 7))


# --- access -------------------------------------------------------------------------------------


@pytest.mark.parametrize("reason", ["payment_rejected", "admin", "abuse"])
async def test_enable_access_reopens_a_disabled_user(
    session: AsyncSession, cast: Cast, clock: FakeClock, reason: str
) -> None:
    await users.set_status(
        session, cast.alice.id, actor=ACTOR, status="disabled", reason=reason, clock=clock
    )
    rev = (await fresh(session, cast.alice)).rev
    result = await billing.renew(
        session,
        cast.alice.id,
        **renew_args(cast.month, date(2026, 12, 7), enable_access=True),
        clock=clock,
    )
    alice = await fresh(session, cast.alice)
    assert (alice.status, alice.disabled_reason) == ("active", None)
    assert alice.rev == rev + 1  # one bump for the date, the plan and the status together
    assert result.access_enabled is True
    audit = (await session.scalars(select(AuditLog).where(AuditLog.action == "user.renew"))).one()
    diff = json.loads(audit.diff_json or "{}")
    assert diff["status"] == {"from": "disabled", "to": "active"}
    assert diff["disabled_reason"] == {"from": reason, "to": None}


@pytest.mark.parametrize("reason", ["payment_rejected", "admin", "abuse"])
async def test_without_enable_access_a_disabled_user_stays_disabled(
    session: AsyncSession, cast: Cast, clock: FakeClock, reason: str
) -> None:
    await users.set_status(
        session, cast.alice.id, actor=ACTOR, status="disabled", reason=reason, clock=clock
    )
    rev = (await fresh(session, cast.alice)).rev
    result = await billing.renew(
        session,
        cast.alice.id,
        **renew_args(cast.month, date(2026, 12, 7), enable_access=False),
        clock=clock,
    )
    alice = await fresh(session, cast.alice)
    assert (alice.status, alice.disabled_reason) == ("disabled", reason)
    assert alice.rev == rev + 1  # the expiry still reaches the nodes
    assert result.access_enabled is False


async def test_enable_access_on_an_active_user_changes_nothing_about_status(
    session: AsyncSession, cast: Cast, clock: FakeClock
) -> None:
    result = await billing.renew(
        session,
        cast.alice.id,
        **renew_args(cast.month, date(2026, 12, 7), enable_access=True),
        clock=clock,
    )
    assert result.access_enabled is False
    alice = await fresh(session, cast.alice)
    assert (alice.status, alice.disabled_reason) == ("active", None)


# --- the past -------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("new_date", "needs_confirmation"),
    [
        (date(2026, 10, 8), False),  # tomorrow
        (TODAY, True),  # today is "not after today"
        (date(2026, 10, 6), True),  # yesterday
    ],
)
async def test_a_date_not_after_today_needs_confirmation(
    session: AsyncSession, cast: Cast, clock: FakeClock, new_date: date, needs_confirmation: bool
) -> None:
    cast.bob.expires_at = expiry_ts(date(2026, 9, 1))  # lapsed long ago, so none is a shortening
    await session.flush()
    args = renew_args(cast.month, new_date)
    if needs_confirmation:
        before = await counts(session)
        with pytest.raises(ValidationError) as caught:
            await billing.renew(session, cast.bob.id, **args, clock=clock)
        assert caught.value.field == "confirm_past"
        assert await counts(session) == before
        args["confirm_past"] = True
    await billing.renew(session, cast.bob.id, **args, clock=clock)
    assert (await fresh(session, cast.bob)).expires_at == expiry_ts(new_date)


async def test_a_past_renewal_leaves_the_user_expired_but_records_it(
    session: AsyncSession, cast: Cast, clock: FakeClock
) -> None:
    cast.bob.expires_at = expiry_ts(date(2026, 1, 15))
    await session.flush()
    await billing.renew(
        session,
        cast.bob.id,
        **renew_args(cast.month, date(2026, 2, 15), confirm_past=True),
        clock=clock,
    )
    bob = await fresh(session, cast.bob)
    assert bob.expires_at == expiry_ts(date(2026, 2, 15)) < NOW
    assert bob.status == "active"  # the worker's cut handles it; this module does not cut


async def test_a_renewal_never_shortens_the_term(
    session: AsyncSession, cast: Cast, clock: FakeClock
) -> None:
    before = await counts(session)
    with pytest.raises(ValidationError, match="Изменить срок") as caught:
        await billing.renew(
            session, cast.alice.id, **renew_args(cast.month, date(2026, 11, 6)), clock=clock
        )
    assert caught.value.field == "new_date"
    assert await counts(session) == before


# --- refusals: payment fields --------------------------------------------------------------------


@pytest.mark.parametrize(
    ("override", "field"),
    [
        ({"amount_minor": -1}, "amount_minor"),
        ({"amount_minor": billing.MAX_AMOUNT_MINOR + 1}, "amount_minor"),
        ({"amount_minor": True}, "amount_minor"),
        ({"amount_minor": "300"}, "amount_minor"),
        ({"amount_minor": 300.5}, "amount_minor"),
        ({"amount_minor": None}, "amount_minor"),
        ({"method": "bitcoin"}, "method"),
        ({"method": ""}, "method"),
        ({"method": None}, "method"),
        ({"method": "CASH"}, "method"),
        ({"currency": "USD"}, "currency"),
        ({"currency": "rub"}, "currency"),
        ({"currency": None}, "currency"),
        ({"paid_on": date(2026, 10, 8)}, "paid_on"),
        ({"paid_on": date(1999, 12, 31)}, "paid_on"),
        ({"paid_on": datetime(2026, 10, 7, 12, 0)}, "paid_on"),
        ({"paid_on": "2026-10-07"}, "paid_on"),
        ({"payer_note": "x" * 201}, "payer_note"),
        ({"payer_note": "a\x00b"}, "payer_note"),
        ({"comment": "x" * 501}, "comment"),
        ({"comment": 5}, "comment"),
        ({"enable_access": 1}, "enable_access"),
        ({"no_payment": "yes"}, "no_payment"),
        ({"confirm_past": 1}, "confirm_past"),
    ],
)
async def test_invalid_fields_are_refused_and_nothing_is_written(
    session: AsyncSession, cast: Cast, clock: FakeClock, override: dict[str, object], field: str
) -> None:
    before = await counts(session)
    rev = cast.alice.rev
    with pytest.raises(ValidationError) as caught:
        await billing.renew(
            session,
            cast.alice.id,
            **renew_args(cast.month, date(2026, 12, 7), **override),
            clock=clock,
        )
    assert caught.value.field == field
    assert await counts(session) == before
    assert (await fresh(session, cast.alice)).rev == rev


async def test_boundary_values_that_are_accepted(
    session: AsyncSession, cast: Cast, clock: FakeClock
) -> None:
    await billing.renew(
        session,
        cast.alice.id,
        **renew_args(
            cast.month,
            date(2026, 12, 7),
            paid_on=date(2000, 1, 1),
            payer_note="x" * 200,
            comment="y" * 500,
        ),
        clock=clock,
    )
    payment = (await all_rows(session, Payment))[0]
    assert payment.paid_on == "2000-01-01"
    assert len(payment.payer_note or "") == 200
    assert len(payment.comment or "") == 500


async def test_paid_on_today_is_accepted_and_defaults_to_today(
    session: AsyncSession, cast: Cast, clock: FakeClock
) -> None:
    await billing.renew(
        session,
        cast.alice.id,
        **renew_args(cast.month, date(2026, 12, 7), paid_on=None),
        clock=clock,
    )
    assert (await all_rows(session, Payment))[0].paid_on == "2026-10-07"


async def test_paid_on_follows_the_moscow_day_not_utc(session: AsyncSession, cast: Cast) -> None:
    # 2026-10-07 22:30 UTC is already 2026-10-08 01:30 in Moscow
    late = FakeClock(datetime(2026, 10, 7, 22, 30).replace(tzinfo=None))
    await billing.renew(
        session,
        cast.alice.id,
        **renew_args(cast.month, date(2026, 12, 7), paid_on=date(2026, 10, 8)),
        clock=late,
    )
    assert (await all_rows(session, Payment))[0].paid_on == "2026-10-08"


# --- refusals: plan and date ---------------------------------------------------------------------


async def test_plan_refusals(session: AsyncSession, cast: Cast, clock: FakeClock) -> None:
    other = await make_plan(session, code="old", name="Старый", price_minor=1)
    await plans.deactivate_plan(session, other.id, actor=ACTOR, clock=clock)
    before = await counts(session)
    for plan_id, message in (
        (None, "Тариф не выбран"),
        (True, "Тариф не выбран"),
        ("1", "Тариф не выбран"),
        (987654, "Тариф не найден"),
        (2**70, "Тариф не найден"),
        (cast.import_plan.id, "Импорт"),
        (other.id, "отключён"),
    ):
        with pytest.raises(ValidationError, match=message) as caught:
            await billing.renew(
                session,
                cast.alice.id,
                **renew_args(cast.month, date(2026, 12, 7), plan_id=plan_id),
                clock=clock,
            )
        assert caught.value.field == "plan_id"
    assert await counts(session) == before


@pytest.mark.parametrize(
    "bad",
    [datetime(2026, 12, 7, 12, 0), "2026-12-07", 20261207, date(1999, 12, 31), date(2101, 1, 1)],
)
async def test_unrepresentable_dates_are_refused(
    session: AsyncSession, cast: Cast, clock: FakeClock, bad: object
) -> None:
    before = await counts(session)
    with pytest.raises(ValidationError) as caught:
        await billing.renew(
            session,
            cast.alice.id,
            **renew_args(cast.month, bad),
            clock=clock,  # type: ignore[arg-type]
        )
    assert caught.value.field == "new_date"
    assert await counts(session) == before


@pytest.mark.parametrize(
    ("year", "ok"), [(1999, False), (2000, True), (2099, True), (2100, True), (2101, False)]
)
async def test_the_year_limits_are_those_of_users(
    session: AsyncSession, cast: Cast, clock: FakeClock, year: int, ok: bool
) -> None:
    cast.carol.expires_at = None
    await session.flush()
    args = renew_args(cast.month, date(year, 6, 1), confirm_past=True)
    if ok:
        await billing.renew(session, cast.carol.id, **args, clock=clock)
        assert (await fresh(session, cast.carol)).expires_at == expiry_ts(date(year, 6, 1))
    else:
        with pytest.raises(ValidationError) as caught:
            await billing.renew(session, cast.carol.id, **args, clock=clock)
        assert caught.value.field == "new_date"


@pytest.mark.parametrize("plan_attr", ["month", "quarter", "days", "trial"])
async def test_no_expiry_is_for_free_plans_only(
    session: AsyncSession, cast: Cast, clock: FakeClock, plan_attr: str
) -> None:
    before = await counts(session)
    with pytest.raises(ValidationError) as caught:
        await billing.renew(
            session, cast.alice.id, **renew_args(getattr(cast, plan_attr), None), clock=clock
        )
    assert caught.value.field == "new_date"
    assert await counts(session) == before


async def test_a_missing_amount_is_refused_unless_it_is_a_gift(
    session: AsyncSession, cast: Cast, clock: FakeClock
) -> None:
    with pytest.raises(ValidationError, match="Без оплаты"):
        await billing.renew(
            session,
            cast.alice.id,
            plan_id=cast.month.id,
            new_date=date(2026, 12, 7),
            actor=ACTOR,
            clock=clock,
        )


# --- refusals: the user -------------------------------------------------------------------------


async def test_unknown_deleted_and_system_users_are_refused(
    session: AsyncSession, cast: Cast, clock: FakeClock
) -> None:
    with pytest.raises(NotFound):
        await billing.renew(
            session, 987654, **renew_args(cast.month, date(2026, 12, 7)), clock=clock
        )
    with pytest.raises(NotFound):
        await billing.renew(
            session, 2**70, **renew_args(cast.month, date(2026, 12, 7)), clock=clock
        )
    await users.soft_delete_user(session, cast.bob.id, actor=ACTOR, clock=clock)
    before = await counts(session)
    with pytest.raises(Conflict):
        await billing.renew(
            session, cast.bob.id, **renew_args(cast.month, date(2026, 12, 7)), clock=clock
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
        await billing.renew(
            session, system.id, **renew_args(cast.month, date(2026, 12, 7)), clock=clock
        )
    assert await counts(session) == before
    assert (await fresh(session, cast.bob)).status == "deleted"


# --- a renewal that changes nothing ---------------------------------------------------------------


async def test_a_renewal_that_changes_nothing_is_refused(
    session: AsyncSession, cast: Cast, clock: FakeClock
) -> None:
    before = await counts(session)
    with pytest.raises(Conflict, match="ничего не меняет"):
        await billing.renew(
            session,
            cast.alice.id,
            **renew_args(cast.month, date(2026, 11, 7)),  # the date and the plan alice has
            clock=clock,
        )
    assert await counts(session) == before
    assert await all_rows(session, Payment) == []


async def test_a_free_user_without_expiry_cannot_be_renewed_to_the_same_nothing(
    session: AsyncSession, cast: Cast, clock: FakeClock
) -> None:
    with pytest.raises(Conflict, match="ничего не меняет"):
        await billing.renew(
            session, cast.carol.id, **renew_args(cast.free, None, no_payment=True), clock=clock
        )


@pytest.mark.parametrize(
    "change",
    ["plan", "date", "enable"],
)
async def test_any_single_change_makes_the_renewal_valid(
    session: AsyncSession, cast: Cast, clock: FakeClock, change: str
) -> None:
    if change == "enable":
        await users.set_status(
            session, cast.alice.id, actor=ACTOR, status="disabled", reason="admin", clock=clock
        )
    plan = cast.quarter if change == "plan" else cast.month
    new_date = date(2026, 11, 8) if change == "date" else date(2026, 11, 7)
    await billing.renew(
        session,
        cast.alice.id,
        **renew_args(plan, new_date, enable_access=change == "enable"),
        clock=clock,
    )
    assert len(await all_rows(session, Payment)) == 1


# --- the double-submit token --------------------------------------------------------------------


async def test_the_form_token_refuses_a_stale_form(
    session: AsyncSession, cast: Cast, clock: FakeClock
) -> None:
    stale = cast.alice.expires_at
    await billing.renew(
        session,
        cast.alice.id,
        **renew_args(cast.month, date(2026, 12, 7)),
        expected_prev_expires_at=stale,
        clock=clock,
    )
    before = await counts(session)
    with pytest.raises(Conflict, match="уже изменился"):
        await billing.renew(
            session,
            cast.alice.id,
            **renew_args(cast.month, date(2026, 12, 7)),
            expected_prev_expires_at=stale,
            clock=clock,
        )
    assert await counts(session) == before
    assert len(await all_rows(session, Payment)) == 1


async def test_the_token_for_a_user_without_expiry_is_none(
    session: AsyncSession, cast: Cast, clock: FakeClock
) -> None:
    await billing.renew(
        session,
        cast.carol.id,
        **renew_args(cast.month, date(2026, 11, 7)),
        expected_prev_expires_at=None,
        clock=clock,
    )
    with pytest.raises(Conflict, match="уже изменился"):
        await billing.renew(
            session,
            cast.carol.id,
            **renew_args(cast.quarter, date(2027, 2, 7)),
            expected_prev_expires_at=None,
            clock=clock,
        )


async def test_a_double_submit_without_the_token_pays_once(
    session: AsyncSession, cast: Cast, clock: FakeClock
) -> None:
    args = renew_args(cast.month, date(2026, 12, 7))
    await billing.renew(session, cast.alice.id, **args, clock=clock)
    with pytest.raises(Conflict, match="ничего не меняет"):
        await billing.renew(session, cast.alice.id, **args, clock=clock)
    assert len(await all_rows(session, Payment)) == 1


def test_domain_errors_have_russian_messages() -> None:
    error: DomainError = Conflict("Срок")
    assert str(error) == "Срок"
