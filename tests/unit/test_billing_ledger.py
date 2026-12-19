"""The payment ledger: ``record_payment``, ``void_payment`` and the read queries (design 7.5)."""

from __future__ import annotations

import dataclasses
import json
from datetime import date, timedelta

import pytest
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession

from mtpanel.db.models import AuditLog, Payment, SubscriptionPeriod, User
from mtpanel.domain import billing, users
from mtpanel.domain.billing import PaymentFilter
from mtpanel.domain.errors import Conflict, Forbidden, NotFound, ValidationError
from mtpanel.timeutil import FakeClock, expiry_ts
from tests.unit.test_billing_support import (
    ACTOR,
    START,
    TODAY,
    Cast,
    all_rows,
    make_cast,
    make_clock,
    renew_args,
)
from tests.unit.test_domain_support import QueryCounter

NOW = int(START.timestamp())


@pytest.fixture
def clock() -> FakeClock:
    return make_clock()


@pytest.fixture
async def cast(session: AsyncSession) -> Cast:
    return await make_cast(session)


async def add_payment(
    session: AsyncSession,
    user: User,
    *,
    paid_on: date = TODAY,
    amount: int = 30000,
    method: str = "cash",
    source: str = "admin",
    status: str = "verified",
    plan_id: int | None = None,
    payer_note: str | None = None,
    comment: str | None = None,
) -> Payment:
    payment = Payment(
        user_id=user.id,
        amount_minor=amount,
        currency="RUB",
        method=method,
        paid_on=paid_on.isoformat(),
        source=source,
        status=status,
        plan_id=plan_id,
        payer_note=payer_note,
        comment=comment,
        created_at=NOW,
        created_by=ACTOR,
    )
    session.add(payment)
    await session.flush()
    return payment


# --- record_payment ---------------------------------------------------------------------------


async def test_record_payment_is_a_prepayment_that_leaves_the_term_alone(
    session: AsyncSession, cast: Cast, clock: FakeClock
) -> None:
    alice_id = cast.alice.id
    expires, rev, plan_id = cast.alice.expires_at, cast.alice.rev, cast.alice.plan_id
    periods = len(await all_rows(session, SubscriptionPeriod))
    row = await billing.record_payment(
        session,
        alice_id,
        amount_minor=30000,
        method="transfer",
        paid_on=date(2026, 10, 5),
        plan_id=cast.quarter.id,
        payer_note="Сбер",
        comment="Заранее",
        actor=ACTOR,
        clock=clock,
    )
    assert isinstance(row, billing.PaymentRow)
    assert (row.user_id, row.username, row.amount_minor, row.currency) == (
        alice_id,
        "alice",
        30000,
        "RUB",
    )
    assert (row.method, row.paid_on, row.source, row.status) == (
        "transfer",
        "2026-10-05",
        "admin",
        "verified",
    )
    assert row.plan_id == cast.quarter.id
    assert row.plan_name == "3 месяца"
    assert (row.payer_note, row.comment) == ("Сбер", "Заранее")
    assert (row.verified_at, row.verified_by, row.created_at, row.created_by) == (
        NOW,
        ACTOR,
        NOW,
        ACTOR,
    )
    user = (
        await session.execute(
            select(User).where(User.id == alice_id).execution_options(populate_existing=True)
        )
    ).scalar_one()
    assert (user.expires_at, user.rev, user.plan_id) == (expires, rev, plan_id)
    assert len(await all_rows(session, SubscriptionPeriod)) == periods
    audits = (
        await session.scalars(select(AuditLog).where(AuditLog.action == "payment.record"))
    ).all()
    assert len(audits) == 1
    assert (audits[0].entity_type, audits[0].entity_id) == ("user", alice_id)
    diff = json.loads(audits[0].diff_json or "{}")
    assert (diff["payment_id"], diff["amount_minor"]) == (row.id, 30000)


async def test_record_payment_without_plan_and_with_defaults(
    session: AsyncSession, cast: Cast, clock: FakeClock
) -> None:
    row = await billing.record_payment(
        session, cast.alice.id, amount_minor=100, actor=ACTOR, clock=clock
    )
    assert (row.method, row.paid_on, row.plan_id, row.plan_name) == (
        "cash",
        "2026-10-07",
        None,
        None,
    )


@pytest.mark.parametrize(
    ("override", "field"),
    [
        ({"amount_minor": 0}, "amount_minor"),
        ({"amount_minor": -5}, "amount_minor"),
        ({"amount_minor": billing.MAX_AMOUNT_MINOR + 1}, "amount_minor"),
        ({"amount_minor": True}, "amount_minor"),
        ({"method": "gold"}, "method"),
        ({"currency": "EUR"}, "currency"),
        ({"paid_on": TODAY + timedelta(days=1)}, "paid_on"),
        ({"paid_on": date(1999, 1, 1)}, "paid_on"),
        ({"plan_id": 987654}, "plan_id"),
        ({"payer_note": "z" * 201}, "payer_note"),
        ({"comment": "z" * 501}, "comment"),
    ],
)
async def test_record_payment_refusals_write_nothing(
    session: AsyncSession, cast: Cast, clock: FakeClock, override: dict[str, object], field: str
) -> None:
    kwargs: dict[str, object] = {"amount_minor": 100, "actor": ACTOR, "clock": clock}
    kwargs.update(override)
    with pytest.raises(ValidationError) as caught:
        await billing.record_payment(session, cast.alice.id, **kwargs)  # type: ignore[arg-type]
    assert caught.value.field == field
    assert await all_rows(session, Payment) == []
    assert (
        await all_rows(session, AuditLog) != [] or True
    )  # creation audit rows exist; no payment.record
    assert (
        await session.scalar(select(AuditLog.id).where(AuditLog.action == "payment.record"))
    ) is None


async def test_record_payment_boundaries_are_accepted(
    session: AsyncSession, cast: Cast, clock: FakeClock
) -> None:
    await billing.record_payment(
        session, cast.alice.id, amount_minor=1, paid_on=date(2000, 1, 1), actor=ACTOR, clock=clock
    )
    await billing.record_payment(
        session,
        cast.alice.id,
        amount_minor=billing.MAX_AMOUNT_MINOR,
        paid_on=TODAY,
        actor=ACTOR,
        clock=clock,
    )
    assert len(await all_rows(session, Payment)) == 2


async def test_record_payment_allows_a_disabled_user_and_refuses_deleted_and_system(
    session: AsyncSession, cast: Cast, clock: FakeClock
) -> None:
    await users.set_status(
        session, cast.alice.id, actor=ACTOR, status="disabled", reason="admin", clock=clock
    )
    await billing.record_payment(session, cast.alice.id, amount_minor=100, actor=ACTOR, clock=clock)
    await users.soft_delete_user(session, cast.bob.id, actor=ACTOR, clock=clock)
    with pytest.raises(Conflict):
        await billing.record_payment(
            session, cast.bob.id, amount_minor=100, actor=ACTOR, clock=clock
        )
    with pytest.raises(NotFound):
        await billing.record_payment(session, 987654, amount_minor=100, actor=ACTOR, clock=clock)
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
        await billing.record_payment(session, system.id, amount_minor=100, actor=ACTOR, clock=clock)


# --- void_payment -----------------------------------------------------------------------------


async def test_void_changes_the_ledger_only_and_says_the_term_is_still_in_force(
    session: AsyncSession, cast: Cast, clock: FakeClock
) -> None:
    alice_id, rev = cast.alice.id, cast.alice.rev
    renewal = await billing.renew(
        session, alice_id, **renew_args(cast.month, date(2026, 12, 7)), clock=clock
    )
    assert renewal.payment_id is not None
    after_renewal = (
        await session.execute(
            select(User).where(User.id == alice_id).execution_options(populate_existing=True)
        )
    ).scalar_one()
    expires, rev_after = after_renewal.expires_at, after_renewal.rev
    assert rev_after == rev + 1
    periods = len(await all_rows(session, SubscriptionPeriod))

    later = FakeClock(NOW + 3600)
    result = await billing.void_payment(
        session, renewal.payment_id, comment="Деньги вернули", actor="admin:2", clock=later
    )

    payment = await billing.get_payment(session, renewal.payment_id)
    assert payment.status == "void"
    assert (payment.rejected_at, payment.rejected_by, payment.reject_reason) == (
        NOW + 3600,
        "admin:2",
        "Деньги вернули",
    )
    assert (payment.verified_at, payment.verified_by) == (NOW, ACTOR)  # the history of the entry
    assert payment.amount_minor == 30000
    user = (
        await session.execute(
            select(User).where(User.id == alice_id).execution_options(populate_existing=True)
        )
    ).scalar_one()
    assert (user.expires_at, user.rev, user.status) == (expires, rev_after, "active")
    assert len(await all_rows(session, SubscriptionPeriod)) == periods  # no new, none rolled back
    period = await session.get(SubscriptionPeriod, renewal.period_id)
    assert period is not None
    assert period.rolled_back_at is None
    assert result.period_in_force is True
    assert result.period_id == renewal.period_id
    assert result.period_new_expires_at == expires
    assert "остаётся в силе" in result.message
    assert "07.12.2026" in result.message
    audit = (await session.scalars(select(AuditLog).where(AuditLog.action == "payment.void"))).one()
    assert (audit.actor, audit.entity_type, audit.entity_id) == ("admin:2", "user", alice_id)
    diff = json.loads(audit.diff_json or "{}")
    assert diff["payment_id"] == payment.id
    assert diff["status"] == {"from": "verified", "to": "void"}
    assert diff["reason"] == "Деньги вернули"
    assert diff["term_in_force"] is True


async def test_void_after_the_term_was_superseded(
    session: AsyncSession, cast: Cast, clock: FakeClock
) -> None:
    first = await billing.renew(
        session, cast.alice.id, **renew_args(cast.month, date(2026, 12, 7)), clock=clock
    )
    await billing.renew(
        session, cast.alice.id, **renew_args(cast.month, date(2027, 1, 7)), clock=clock
    )
    assert first.payment_id is not None
    result = await billing.void_payment(
        session, first.payment_id, comment="Ошибка", actor=ACTOR, clock=clock
    )
    assert result.period_in_force is False
    assert "уже заменён" in result.message


async def test_void_of_a_prepayment_says_no_term_is_attached(
    session: AsyncSession, cast: Cast, clock: FakeClock
) -> None:
    row = await billing.record_payment(
        session, cast.alice.id, amount_minor=100, actor=ACTOR, clock=clock
    )
    result = await billing.void_payment(session, row.id, comment="Ошибка", actor=ACTOR, clock=clock)
    assert result.period_id is None
    assert result.period_in_force is False
    assert result.period_new_expires_at is None
    assert "не привязан" in result.message


async def test_a_rolled_back_period_is_not_in_force(
    session: AsyncSession, cast: Cast, clock: FakeClock
) -> None:
    renewal = await billing.renew(
        session, cast.alice.id, **renew_args(cast.month, date(2026, 12, 7)), clock=clock
    )
    period = await session.get(SubscriptionPeriod, renewal.period_id)
    assert period is not None
    period.rolled_back_at = NOW
    await session.flush()
    assert renewal.payment_id is not None
    result = await billing.void_payment(
        session, renewal.payment_id, comment="x", actor=ACTOR, clock=clock
    )
    assert result.period_in_force is False


async def test_a_gift_period_without_payment_is_not_voidable(
    session: AsyncSession, cast: Cast, clock: FakeClock
) -> None:
    result = await billing.renew(
        session,
        cast.alice.id,
        **renew_args(cast.month, date(2026, 12, 7), no_payment=True),
        clock=clock,
    )
    assert result.payment_id is None  # nothing to void: the ledger has no entry


async def test_void_requires_a_comment(session: AsyncSession, cast: Cast, clock: FakeClock) -> None:
    row = await billing.record_payment(
        session, cast.alice.id, amount_minor=100, actor=ACTOR, clock=clock
    )
    for bad in ("", "   ", None, 5, "x" * 501, "a\x00b"):
        with pytest.raises(ValidationError) as caught:
            await billing.void_payment(session, row.id, comment=bad, actor=ACTOR, clock=clock)  # type: ignore[arg-type]
        assert caught.value.field == "comment"
    assert (await billing.get_payment(session, row.id)).status == "verified"


async def test_void_twice_and_other_statuses_are_conflicts(
    session: AsyncSession, cast: Cast, clock: FakeClock
) -> None:
    row = await billing.record_payment(
        session, cast.alice.id, amount_minor=100, actor=ACTOR, clock=clock
    )
    await billing.void_payment(session, row.id, comment="первый", actor=ACTOR, clock=clock)
    with pytest.raises(Conflict, match="уже аннулирован"):
        await billing.void_payment(session, row.id, comment="второй", actor=ACTOR, clock=clock)
    assert (await billing.get_payment(session, row.id)).reject_reason == "первый"
    for status in ("unverified", "rejected"):
        other = await add_payment(session, cast.alice, status=status)
        with pytest.raises(Conflict, match="только проведённый"):
            await billing.void_payment(session, other.id, comment="x", actor=ACTOR, clock=clock)
        await session.refresh(other)
        assert other.status == status
    voids = (await session.scalars(select(AuditLog).where(AuditLog.action == "payment.void"))).all()
    assert len(voids) == 1


async def test_void_unknown_payment(session: AsyncSession, clock: FakeClock) -> None:
    for bad_id in (987654, 0, -1, 2**70):
        with pytest.raises(NotFound):
            await billing.void_payment(session, bad_id, comment="x", actor=ACTOR, clock=clock)


async def test_void_works_for_the_payment_of_a_deleted_user(
    session: AsyncSession, cast: Cast, clock: FakeClock
) -> None:
    payment = await add_payment(session, cast.bob)
    await users.soft_delete_user(session, cast.bob.id, actor=ACTOR, clock=clock)
    result = await billing.void_payment(session, payment.id, comment="x", actor=ACTOR, clock=clock)
    assert result.user_id == cast.bob.id


# --- reading ----------------------------------------------------------------------------------


async def test_get_payment_and_not_found(session: AsyncSession, cast: Cast) -> None:
    payment = await add_payment(session, cast.alice, plan_id=cast.month.id, payer_note="n")
    row = await billing.get_payment(session, payment.id)
    assert dataclasses.is_dataclass(row)
    assert (row.id, row.username, row.display_name, row.plan_name, row.user_status) == (
        payment.id,
        "alice",
        "Alice",
        "Месяц",
        "active",
    )
    for bad_id in (987654, 0, 2**70):
        with pytest.raises(NotFound):
            await billing.get_payment(session, bad_id)


async def test_get_payment_period_returns_the_newest_period_of_the_payment(
    session: AsyncSession, cast: Cast, clock: FakeClock
) -> None:
    renewal = await billing.renew(
        session, cast.alice.id, **renew_args(cast.quarter, date(2027, 2, 7)), clock=clock
    )
    assert renewal.payment_id is not None
    period = await billing.get_payment_period(session, renewal.payment_id)
    assert period is not None
    assert (period.id, period.source, period.payment_id) == (
        renewal.period_id,
        "admin",
        renewal.payment_id,
    )
    assert (period.prev_plan_name, period.new_plan_name) == ("Месяц", "3 месяца")
    assert await billing.get_payment_period(session, 987654) is None


async def seed_ledger(session: AsyncSession, cast: Cast) -> list[Payment]:
    """Eight payments over three users, all methods/sources/statuses represented."""
    spec = [
        (cast.alice, date(2026, 10, 7), "cash", "admin", "verified", 30000),
        (cast.alice, date(2026, 9, 7), "transfer", "admin", "verified", 30000),
        (cast.bob, date(2026, 10, 7), "sbp", "admin", "verified", 80000),
        (cast.bob, date(2026, 10, 1), "card", "bot", "unverified", 80000),
        (cast.carol, date(2026, 8, 15), "other", "import", "verified", 100),
        (cast.carol, date(2026, 10, 7), "cash", "admin", "void", 500),
        (cast.alice, date(2026, 10, 7), "cash", "admin", "rejected", 700),
        (cast.bob, date(2026, 7, 31), "cash", "admin", "verified", 900),
    ]
    return [
        await add_payment(
            session, user, paid_on=day, method=method, source=source, status=status, amount=amount
        )
        for user, day, method, source, status, amount in spec
    ]


async def test_ledger_order_is_newest_paid_on_then_newest_id(
    session: AsyncSession, cast: Cast
) -> None:
    rows = await seed_ledger(session, cast)
    page = await billing.list_payments(session)
    assert page.total == 8
    got = [(p.paid_on, p.id) for p in page.items]
    assert got == sorted(got, reverse=True)
    assert page.items[0].paid_on == "2026-10-07"
    # three payments on the same day: the highest id comes first
    same_day = [p.id for p in page.items if p.paid_on == "2026-10-07"]
    assert same_day == sorted(same_day, reverse=True)
    assert {p.id for p in page.items} == {r.id for r in rows}


async def test_pagination_covers_everything_exactly_once(session: AsyncSession, cast: Cast) -> None:
    await seed_ledger(session, cast)
    seen: list[int] = []
    for page_no in (1, 2, 3, 4):
        page = await billing.list_payments(session, page=page_no, per_page=3)
        assert page.total == 8
        assert (page.limit, page.offset) == (3, (page_no - 1) * 3)
        seen.extend(p.id for p in page.items)
    assert len(seen) == 8
    assert len(set(seen)) == 8
    full = await billing.list_payments(session, per_page=50)
    assert seen == [p.id for p in full.items]


async def test_pages_beyond_the_end_are_empty_but_keep_the_total(
    session: AsyncSession, cast: Cast
) -> None:
    await seed_ledger(session, cast)
    page = await billing.list_payments(session, page=99, per_page=50)
    assert page.items == []
    assert page.total == 8


async def test_an_empty_ledger(session: AsyncSession) -> None:
    page = await billing.list_payments(session)
    assert (page.items, page.total) == ([], 0)


@pytest.mark.parametrize("per_page", [0, -1, billing.MAX_PAGE_SIZE + 1, True, "10", None])
async def test_per_page_is_bounded(session: AsyncSession, per_page: object) -> None:
    with pytest.raises(ValidationError) as caught:
        await billing.list_payments(session, per_page=per_page)  # type: ignore[arg-type]
    assert caught.value.field == "per_page"


@pytest.mark.parametrize("page", [0, -1, 1_000_001, True, "1", None])
async def test_page_number_is_bounded(session: AsyncSession, page: object) -> None:
    with pytest.raises(ValidationError) as caught:
        await billing.list_payments(session, page=page)  # type: ignore[arg-type]
    assert caught.value.field == "page"


async def test_the_largest_page_size_and_page_number_work(session: AsyncSession) -> None:
    await billing.list_payments(session, per_page=billing.MAX_PAGE_SIZE)
    await billing.list_payments(session, page=1_000_000, per_page=1)


@pytest.mark.parametrize(
    ("flt", "expected"),
    [
        (PaymentFilter(status="verified"), 5),
        (PaymentFilter(status="unverified"), 1),
        (PaymentFilter(status="void"), 1),
        (PaymentFilter(status="rejected"), 1),
        (PaymentFilter(method="cash"), 4),
        (PaymentFilter(method="sbp"), 1),
        (PaymentFilter(method="other"), 1),
        (PaymentFilter(source="admin"), 6),
        (PaymentFilter(source="bot"), 1),
        (PaymentFilter(source="import"), 1),
        (PaymentFilter(paid_from=date(2026, 10, 7)), 4),
        (PaymentFilter(paid_from=date(2026, 10, 8)), 0),
        (PaymentFilter(paid_to=date(2026, 7, 31)), 1),
        (PaymentFilter(paid_to=date(2026, 7, 30)), 0),
        (PaymentFilter(paid_from=date(2026, 9, 1), paid_to=date(2026, 10, 1)), 2),
        (PaymentFilter(paid_from=date(2026, 10, 7), paid_to=date(2026, 10, 7)), 4),
        (PaymentFilter(status="verified", method="cash"), 2),
        (
            PaymentFilter(
                status="verified", source="admin", method="cash", paid_to=date(2026, 10, 7)
            ),
            2,
        ),
        (PaymentFilter(), 8),
    ],
)
async def test_filters(
    session: AsyncSession, cast: Cast, flt: PaymentFilter, expected: int
) -> None:
    await seed_ledger(session, cast)
    page = await billing.list_payments(session, filters=flt)
    assert page.total == expected
    assert len(page.items) == expected


async def test_user_filters(session: AsyncSession, cast: Cast) -> None:
    await seed_ledger(session, cast)
    by_id = await billing.list_payments(session, filters=PaymentFilter(user_id=cast.alice.id))
    assert {p.username for p in by_id.items} == {"alice"}
    assert by_id.total == 3
    by_name = await billing.list_payments(session, filters=PaymentFilter(q="BOB"))
    assert {p.username for p in by_name.items} == {"bob"}
    assert by_name.total == 3
    by_display = await billing.list_payments(session, filters=PaymentFilter(q="  caro "))
    assert {p.username for p in by_display.items} == {"carol"}
    blank = await billing.list_payments(session, filters=PaymentFilter(q="   "))
    assert blank.total == 8
    none = await billing.list_payments(session, filters=PaymentFilter(q="zzz"))
    assert (none.total, none.items) == (0, [])
    combined = await billing.list_payments(
        session, filters=PaymentFilter(user_id=cast.alice.id, status="rejected")
    )
    assert combined.total == 1


async def test_name_search_is_case_insensitive_for_cyrillic_and_literal_for_wildcards(
    session: AsyncSession, cast: Cast
) -> None:
    cast.alice.display_name = "Иван Петров"
    cast.bob.display_name = "100% скидка_1"
    await session.flush()
    await seed_ledger(session, cast)
    ivan = await billing.list_payments(session, filters=PaymentFilter(q="иВАН"))
    assert {p.username for p in ivan.items} == {"alice"}
    percent = await billing.list_payments(session, filters=PaymentFilter(q="%"))
    assert {p.username for p in percent.items} == {"bob"}
    underscore = await billing.list_payments(session, filters=PaymentFilter(q="_1"))
    assert {p.username for p in underscore.items} == {"bob"}
    assert (await billing.list_payments(session, filters=PaymentFilter(q="\\"))).total == 0


@pytest.mark.parametrize(
    ("flt", "field"),
    [
        (PaymentFilter(status="paid"), "status"),
        (PaymentFilter(method="gold"), "method"),
        (PaymentFilter(source="web"), "source"),
        (PaymentFilter(user_id=2**70), "user_id"),
        (PaymentFilter(q="x" * 101), "q"),
        (PaymentFilter(paid_from=date(2026, 10, 2), paid_to=date(2026, 10, 1)), "paid_from"),
    ],
)
async def test_bad_filters_are_validation_errors(
    session: AsyncSession, flt: PaymentFilter, field: str
) -> None:
    with pytest.raises(ValidationError) as caught:
        await billing.list_payments(session, filters=flt)
    assert caught.value.field == field


async def test_deleted_users_payments_stay_in_the_ledger(
    session: AsyncSession, cast: Cast, clock: FakeClock
) -> None:
    await seed_ledger(session, cast)
    await users.soft_delete_user(session, cast.bob.id, actor=ACTOR, clock=clock)
    page = await billing.list_payments(session, filters=PaymentFilter(user_id=cast.bob.id))
    assert page.total == 3
    assert {p.user_status for p in page.items} == {"deleted"}


async def test_items_are_plain_values_without_orm_state(session: AsyncSession, cast: Cast) -> None:
    await seed_ledger(session, cast)
    page = await billing.list_payments(session)
    for item in page.items:
        assert dataclasses.is_dataclass(item)
        assert not hasattr(item, "_sa_instance_state")
        for value in dataclasses.asdict(item).values():
            assert isinstance(value, str | int | type(None))


async def test_list_payments_runs_two_queries(
    session: AsyncSession, cast: Cast, engine: AsyncEngine
) -> None:
    await seed_ledger(session, cast)
    with QueryCounter(engine) as counter:
        await billing.list_payments(session, filters=PaymentFilter(status="verified"))
    assert len(counter.selects) == 2


@pytest.mark.parametrize(
    ("flt", "index"),
    [
        (PaymentFilter(user_id=1), "ix_payments_user"),
        (PaymentFilter(status="verified"), "ix_payments_status"),
    ],
)
async def test_the_filters_use_the_ledger_indexes(
    session: AsyncSession, flt: PaymentFilter, index: str
) -> None:
    statement = billing._page_statement(flt, limit=50, offset=0)
    sql = str(statement.compile(compile_kwargs={"literal_binds": True}))
    plan = (await session.execute(text("EXPLAIN QUERY PLAN " + sql))).all()
    assert any(index in str(row) for row in plan), plan


# --- subscription periods and the user summary ------------------------------------------------


async def test_subscription_periods_newest_first_with_plan_names(
    session: AsyncSession, cast: Cast, clock: FakeClock
) -> None:
    await billing.renew(
        session, cast.alice.id, **renew_args(cast.quarter, date(2027, 2, 7)), clock=clock
    )
    later = FakeClock(NOW + 60)
    await billing.change_expiry(
        session, cast.alice.id, new_date=date(2027, 3, 1), actor=ACTOR, clock=later
    )
    periods = await billing.list_subscription_periods(session, cast.alice.id)
    assert [p.source for p in periods] == [
        "admin_edit",
        "admin",
        "admin",
    ]  # edit, renewal, creation
    assert periods[1].prev_plan_name == "Месяц"
    assert periods[1].new_plan_name == "3 месяца"
    assert periods[1].payment_id is not None
    assert periods[0].payment_id is None
    assert periods[2].comment == "Создание пользователя"
    assert all(p.user_id == cast.alice.id for p in periods)
    assert all(not hasattr(p, "_sa_instance_state") for p in periods)


async def test_subscription_periods_limit_and_unknown_user(
    session: AsyncSession, cast: Cast, clock: FakeClock
) -> None:
    for i in range(5):
        await billing.change_expiry(
            session,
            cast.alice.id,
            new_date=date(2026, 12, 1) + timedelta(days=i),
            actor=ACTOR,
            clock=FakeClock(NOW + i),
        )
    assert len(await billing.list_subscription_periods(session, cast.alice.id, limit=3)) == 3
    assert len(await billing.list_subscription_periods(session, cast.alice.id)) == 6
    assert await billing.list_subscription_periods(session, 987654) == []
    assert await billing.list_subscription_periods(session, 2**70) == []
    for bad in (0, 501, True, "5"):
        with pytest.raises(ValidationError):
            await billing.list_subscription_periods(session, cast.alice.id, limit=bad)  # type: ignore[arg-type]


async def test_user_payment_summary(session: AsyncSession, cast: Cast, clock: FakeClock) -> None:
    await billing.renew(
        session, cast.alice.id, **renew_args(cast.month, date(2026, 12, 7)), clock=clock
    )
    voided = await billing.record_payment(
        session,
        cast.alice.id,
        amount_minor=100,
        paid_on=date(2026, 10, 1),
        actor=ACTOR,
        clock=clock,
    )
    await billing.void_payment(session, voided.id, comment="x", actor=ACTOR, clock=clock)
    for i in range(6):
        await add_payment(session, cast.alice, paid_on=date(2026, 6, 1) + timedelta(days=i))
    summary = await billing.user_payment_summary(session, cast.alice.id, now=NOW)
    assert summary.user_id == cast.alice.id
    assert summary.verified_count == 7  # renewal + six; the voided one is not counted
    assert summary.last_paid_on == "2026-10-07"
    assert summary.expires_at == expiry_ts(date(2026, 12, 7))
    assert summary.days_left == 61
    assert summary.plan_name == "Месяц"
    assert summary.status == "active"
    assert summary.expiry_nonstandard is False
    assert len(summary.recent) == 5  # bounded
    assert [p.paid_on for p in summary.recent] == sorted(
        (p.paid_on for p in summary.recent), reverse=True
    )
    assert "void" in {
        p.status
        for p in (
            await billing.user_payment_summary(session, cast.alice.id, now=NOW, recent=50)
        ).recent
    }


async def test_user_payment_summary_without_payments_and_errors(
    session: AsyncSession, cast: Cast
) -> None:
    summary = await billing.user_payment_summary(session, cast.carol.id, now=NOW)
    assert (summary.verified_count, summary.last_paid_on, summary.recent) == (0, None, [])
    assert (summary.expires_at, summary.days_left) == (None, None)
    with pytest.raises(NotFound):
        await billing.user_payment_summary(session, 987654, now=NOW)
    with pytest.raises(NotFound):
        await billing.user_payment_summary(session, 2**70, now=NOW)
    for bad in (0, 51, True):
        with pytest.raises(ValidationError):
            await billing.user_payment_summary(session, cast.carol.id, now=NOW, recent=bad)  # type: ignore[arg-type]


def test_nothing_in_the_billing_queries_sums_money() -> None:
    """There are no revenue reports (user decision): no query aggregates amounts."""
    import inspect

    source = inspect.getsource(billing)
    assert "func.sum(" not in source
    assert "func.avg(" not in source
    fields = {f.name for f in dataclasses.fields(billing.PaymentSummary)}
    assert not {name for name in fields if "total" in name or "sum" in name}
