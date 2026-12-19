"""``billing.suggest_renewal``: the prefill of the renewal form (design 7.3), as truth tables."""

from __future__ import annotations

from datetime import date

import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from mtpanel.db.models import Plan, User
from mtpanel.domain import billing, users
from mtpanel.domain.errors import Conflict, Forbidden, NotFound
from mtpanel.timeutil import FakeClock, expiry_ts
from tests.unit.test_billing_support import Cast, make_cast, make_clock
from tests.unit.test_domain_support import ACTOR, make_plan

TODAY = date(2026, 10, 7)


@pytest.fixture
def clock() -> FakeClock:
    return make_clock()


@pytest.fixture
async def cast(session: AsyncSession) -> Cast:
    return await make_cast(session)


async def set_expiry_directly(session: AsyncSession, user: User, value: date | None) -> None:
    user.expires_at = None if value is None else expiry_ts(value)
    await session.flush()


# (old date, plan attr, base, base_is_today, new date, alt date, can_count_from_today)
SCHEDULE = [
    # still valid: counted from the old date, no "from today" hint
    (date(2026, 11, 7), "month", date(2026, 11, 7), False, date(2026, 12, 7), None, False),
    # the expiry day itself is not "in the past" yet
    (TODAY, "month", TODAY, False, date(2026, 11, 7), None, False),
    # lapsed by one day: from the old date by default, with the alternative from today
    (
        date(2026, 10, 6),
        "month",
        date(2026, 10, 6),
        False,
        date(2026, 11, 6),
        date(2026, 11, 7),
        True,
    ),
    (
        date(2026, 9, 30),
        "month",
        date(2026, 9, 30),
        False,
        date(2026, 10, 30),
        date(2026, 11, 7),
        True,
    ),
    # month-end rollovers (clamped to the end of the month)
    (date(2026, 12, 31), "month", date(2026, 12, 31), False, date(2027, 1, 31), None, False),
    (date(2027, 1, 31), "month", date(2027, 1, 31), False, date(2027, 2, 28), None, False),
    (date(2028, 1, 31), "month", date(2028, 1, 31), False, date(2028, 2, 29), None, False),  # leap
    (date(2027, 1, 30), "month", date(2027, 1, 30), False, date(2027, 2, 28), None, False),
    (date(2026, 11, 30), "quarter", date(2026, 11, 30), False, date(2027, 2, 28), None, False),
    (date(2026, 11, 29), "quarter", date(2026, 11, 29), False, date(2027, 2, 28), None, False),
    # day plans
    (date(2026, 11, 7), "days", date(2026, 11, 7), False, date(2026, 11, 17), None, False),
    (
        date(2026, 10, 1),
        "days",
        date(2026, 10, 1),
        False,
        date(2026, 10, 11),
        date(2026, 10, 17),
        True,
    ),
    # a trial plan has a period too
    (date(2026, 11, 7), "trial", date(2026, 11, 7), False, date(2026, 11, 10), None, False),
    # no expiry: counted from today, there is nothing to "count from today" instead
    (None, "month", TODAY, True, date(2026, 11, 7), None, False),
    (None, "days", TODAY, True, date(2026, 10, 17), None, False),
    # a plan without a period proposes no date at all
    (None, "free", TODAY, True, None, None, False),
    (date(2026, 11, 7), "free", date(2026, 11, 7), False, None, None, False),
]


@pytest.mark.parametrize(
    ("old", "plan_attr", "base", "base_is_today", "new", "alt", "can_today"),
    SCHEDULE,
    ids=[f"{row[0]}-{row[1]}" for row in SCHEDULE],
)
async def test_truth_table(
    session: AsyncSession,
    cast: Cast,
    clock: FakeClock,
    old: date | None,
    plan_attr: str,
    base: date,
    base_is_today: bool,
    new: date | None,
    alt: date | None,
    can_today: bool,
) -> None:
    plan: Plan = getattr(cast, plan_attr)
    await set_expiry_directly(session, cast.alice, old)
    suggestion = await billing.suggest_renewal(session, cast.alice.id, clock=clock, plan_id=plan.id)
    assert suggestion.plan_id == plan.id
    assert suggestion.old_date == old
    assert suggestion.today == TODAY
    assert suggestion.base_date == base
    assert suggestion.base_is_today is base_is_today
    assert suggestion.new_date == new
    assert suggestion.alt_new_date == alt
    assert suggestion.can_count_from_today is can_today


async def test_from_today_switches_the_base_only_for_a_lapsed_term(
    session: AsyncSession, cast: Cast, clock: FakeClock
) -> None:
    lapsed = await billing.suggest_renewal(session, cast.bob.id, clock=clock, from_today=True)
    assert lapsed.base_is_today is True
    assert lapsed.base_date == TODAY
    assert lapsed.new_date == date(2026, 11, 7)
    assert lapsed.can_count_from_today is True  # the hint stays offered (to switch back)
    still_valid = await billing.suggest_renewal(
        session, cast.alice.id, clock=clock, from_today=True
    )
    assert still_valid.base_is_today is False  # would silently drop paid days
    assert still_valid.base_date == date(2026, 11, 7)
    assert still_valid.new_date == date(2026, 12, 7)


async def test_the_current_plan_is_the_default(
    session: AsyncSession, cast: Cast, clock: FakeClock
) -> None:
    suggestion = await billing.suggest_renewal(session, cast.alice.id, clock=clock)
    assert suggestion.plan_id == cast.month.id
    assert suggestion.plan_name == "Месяц"
    assert suggestion.plan_kind == "paid"
    assert suggestion.requires_plan_choice is False
    assert suggestion.amount_minor == 30000
    assert suggestion.currency == "RUB"
    assert suggestion.method == "cash"
    assert suggestion.paid_on == TODAY
    assert suggestion.no_payment_default is False
    assert suggestion.old_expires_at == cast.alice.expires_at
    assert suggestion.old_expiry_nonstandard is False


@pytest.mark.parametrize(
    ("plan_attr", "amount", "no_payment"),
    [("month", 30000, False), ("quarter", 80000, False), ("free", 0, True), ("trial", 0, True)],
)
async def test_amount_and_gift_default_follow_the_plan_price(
    session: AsyncSession,
    cast: Cast,
    clock: FakeClock,
    plan_attr: str,
    amount: int,
    no_payment: bool,
) -> None:
    plan: Plan = getattr(cast, plan_attr)
    suggestion = await billing.suggest_renewal(session, cast.alice.id, clock=clock, plan_id=plan.id)
    assert suggestion.amount_minor == amount
    assert suggestion.no_payment_default is no_payment


async def test_a_plan_in_another_currency_is_not_priced(
    session: AsyncSession, cast: Cast, clock: FakeClock
) -> None:
    usd = await make_plan(session, code="usd", name="Dollar", price_minor=500, currency="USD")
    suggestion = await billing.suggest_renewal(session, cast.alice.id, clock=clock, plan_id=usd.id)
    assert suggestion.amount_minor == 0
    assert suggestion.currency == "RUB"


async def test_the_import_plan_requires_a_choice(
    session: AsyncSession, cast: Cast, clock: FakeClock
) -> None:
    cast.alice.plan_id = cast.import_plan.id
    await session.flush()
    suggestion = await billing.suggest_renewal(session, cast.alice.id, clock=clock)
    assert suggestion.requires_plan_choice is True
    assert suggestion.plan_id is None
    assert suggestion.plan_name is None
    assert suggestion.new_date is None
    assert suggestion.amount_minor == 0
    assert suggestion.no_payment_default is False
    # asking for the import plan explicitly gives the same answer
    again = await billing.suggest_renewal(
        session, cast.alice.id, clock=clock, plan_id=cast.import_plan.id
    )
    assert again.requires_plan_choice is True
    # ... and a real plan can be proposed for the form to start with
    proposed = await billing.suggest_renewal(
        session, cast.alice.id, clock=clock, plan_id=cast.quarter.id
    )
    assert proposed.requires_plan_choice is False
    assert proposed.plan_id == cast.quarter.id
    assert proposed.new_date == date(2027, 2, 7)


async def test_plan_choices_exclude_the_system_plan_and_inactive_plans(
    session: AsyncSession, cast: Cast, clock: FakeClock
) -> None:
    from mtpanel.domain import plans

    old = await make_plan(session, code="old", name="Старый", price_minor=100)
    await plans.deactivate_plan(session, old.id, actor=ACTOR, clock=clock)
    suggestion = await billing.suggest_renewal(session, cast.alice.id, clock=clock)
    names = {choice.name for choice in suggestion.plans}
    assert "Импорт (не назначен)" not in names
    assert "Старый" not in names
    assert {"Месяц", "3 месяца", "10 дней", "Бесплатный", "Пробный"} <= names
    current = [choice for choice in suggestion.plans if choice.is_current]
    assert [choice.id for choice in current] == [cast.month.id]
    by_name = {choice.name: choice for choice in suggestion.plans}
    assert by_name["Месяц"].date_from_base == date(2026, 12, 7)
    assert by_name["3 месяца"].date_from_base == date(2027, 2, 7)
    assert by_name["Бесплатный"].date_from_base is None


async def test_an_inactive_current_plan_stays_offered(
    session: AsyncSession, cast: Cast, clock: FakeClock
) -> None:
    from mtpanel.domain import plans

    await plans.deactivate_plan(session, cast.month.id, actor=ACTOR, clock=clock)
    suggestion = await billing.suggest_renewal(session, cast.alice.id, clock=clock)
    current = [choice for choice in suggestion.plans if choice.is_current]
    assert len(current) == 1
    assert current[0].is_active is False
    assert suggestion.plan_id == cast.month.id


@pytest.mark.parametrize(
    ("status", "reason", "can_enable", "default"),
    [
        ("active", None, False, False),
        ("disabled", "payment_rejected", True, True),
        ("disabled", "admin", True, False),
        ("disabled", "abuse", True, False),
    ],
)
async def test_enable_access_default_per_disabled_reason(
    session: AsyncSession,
    cast: Cast,
    clock: FakeClock,
    status: str,
    reason: str | None,
    can_enable: bool,
    default: bool,
) -> None:
    if status == "disabled":
        await users.set_status(
            session, cast.alice.id, actor=ACTOR, status="disabled", reason=reason, clock=clock
        )
    suggestion = await billing.suggest_renewal(session, cast.alice.id, clock=clock)
    assert suggestion.status == status
    assert suggestion.disabled_reason == reason
    assert suggestion.can_enable_access is can_enable
    assert suggestion.enable_access_default is default


async def test_a_nonstandard_expiry_is_reported_and_counted_from_its_moscow_date(
    session: AsyncSession, cast: Cast, clock: FakeClock
) -> None:
    cast.alice.expires_at = expiry_ts(date(2026, 11, 7)) - 3 * 3600  # 20:59 MSK
    cast.alice.expiry_nonstandard = True
    await session.flush()
    suggestion = await billing.suggest_renewal(session, cast.alice.id, clock=clock)
    assert suggestion.old_expiry_nonstandard is True
    assert suggestion.old_date == date(2026, 11, 7)
    assert suggestion.new_date == date(2026, 12, 7)


async def test_a_date_beyond_the_calendar_gives_no_proposal(
    session: AsyncSession, cast: Cast, clock: FakeClock
) -> None:
    cast.alice.expires_at = expiry_ts(date(9999, 12, 31))
    await session.flush()
    suggestion = await billing.suggest_renewal(session, cast.alice.id, clock=clock)
    assert suggestion.new_date is None


async def test_the_suggestion_changes_nothing(
    session: AsyncSession, cast: Cast, clock: FakeClock
) -> None:
    rev = cast.alice.rev
    await billing.suggest_renewal(session, cast.alice.id, clock=clock)
    await session.refresh(cast.alice)
    assert cast.alice.rev == rev


async def test_refusals(session: AsyncSession, cast: Cast, clock: FakeClock) -> None:
    with pytest.raises(NotFound):
        await billing.suggest_renewal(session, 987654, clock=clock)
    with pytest.raises(NotFound):
        await billing.suggest_renewal(session, 2**70, clock=clock)
    await users.soft_delete_user(session, cast.bob.id, actor=ACTOR, clock=clock)
    with pytest.raises(Conflict):
        await billing.suggest_renewal(session, cast.bob.id, clock=clock)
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
        await billing.suggest_renewal(session, system.id, clock=clock)
