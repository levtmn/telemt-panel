"""``domain.plans``: validation, the system plan, deactivation and deletion rules."""

from __future__ import annotations

import json
from datetime import date

import pytest
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from mtpanel.db.models import Payment, Plan, SubscriptionPeriod, User
from mtpanel.db.seed import IMPORT_PLAN_CODE, ensure_system_plans
from mtpanel.domain import plans, users
from mtpanel.domain.errors import Conflict, Forbidden, NotFound, ValidationError
from mtpanel.timeutil import FakeClock
from tests.unit.test_domain_support import (
    ACTOR,
    START,
    audit_rows,
    make_clock,
    make_plan,
    make_user,
)


async def system_plan(session: AsyncSession) -> Plan:
    return (await ensure_system_plans(session, now=1))[IMPORT_PLAN_CODE]


# --- create_plan ----------------------------------------------------------------------------


async def test_create_plan_stores_every_field_and_audits(session: AsyncSession) -> None:
    clock = make_clock()
    plan = await plans.create_plan(
        session,
        actor=ACTOR,
        code="family-3",
        name="Семейный",
        kind="paid",
        devices=5,
        period_unit="month",
        period_count=3,
        price_minor=90000,
        currency="RUB",
        is_active=True,
        bot_visible=True,
        sort_order=20,
        clock=clock,
    )
    assert plan.id is not None
    assert (plan.code, plan.name, plan.kind) == ("family-3", "Семейный", "paid")
    assert (plan.devices, plan.period_unit, plan.period_count) == (5, "month", 3)
    assert (plan.price_minor, plan.currency) == (90000, "RUB")
    assert (plan.is_active, plan.bot_visible, plan.sort_order) == (True, True, 20)
    assert plan.created_at == plan.updated_at == clock.now()
    (row,) = await audit_rows(session, "plan.create")
    assert (row.actor, row.entity_type, row.entity_id) == (ACTOR, "plan", plan.id)
    assert json.loads(row.diff_json or "")["code"] == "family-3"


async def test_create_plan_defaults(session: AsyncSession) -> None:
    plan = await plans.create_plan(
        session, actor=ACTOR, code="free", name="Бесплатный", kind="free"
    )
    assert (plan.devices, plan.period_unit, plan.period_count) == (None, None, None)
    assert (plan.price_minor, plan.currency) == (0, "RUB")
    assert (plan.is_active, plan.bot_visible, plan.sort_order) == (True, False, 0)


@pytest.mark.parametrize("kind", ["paid", "free", "trial"])
async def test_create_plan_accepts_each_kind(session: AsyncSession, kind: str) -> None:
    plan = await make_plan(session, code=f"p-{kind}", name=kind, kind=kind)
    assert plan.kind == kind


@pytest.mark.parametrize(
    ("kwargs", "field"),
    [
        ({"code": ""}, "code"),
        ({"code": "Upper"}, "code"),
        ({"code": "has space"}, "code"),
        ({"code": "-leading"}, "code"),
        ({"code": "x" * 33}, "code"),
        ({"code": "кириллица"}, "code"),
        ({"code": None}, "code"),
        ({"code": "import"}, "code"),
        ({"name": ""}, "name"),
        ({"name": "   "}, "name"),
        ({"name": "x" * 101}, "name"),
        ({"name": "a\x00b"}, "name"),
        ({"kind": "gold"}, "kind"),
        ({"kind": ""}, "kind"),
        ({"devices": 0}, "devices"),
        ({"devices": -1}, "devices"),
        ({"devices": 1001}, "devices"),
        ({"devices": True}, "devices"),
        ({"devices": "3"}, "devices"),
        ({"period_unit": "year", "period_count": 1}, "period_unit"),
        ({"period_unit": "month", "period_count": None}, "period_count"),
        ({"period_unit": None, "period_count": 3}, "period_unit"),
        ({"period_unit": "month", "period_count": 0}, "period_count"),
        ({"period_unit": "month", "period_count": -1}, "period_count"),
        ({"period_unit": "month", "period_count": 121}, "period_count"),
        ({"period_unit": "day", "period_count": 3651}, "period_count"),
        ({"period_unit": "day", "period_count": True}, "period_count"),
        ({"price_minor": -1}, "price_minor"),
        ({"price_minor": 1.5}, "price_minor"),
        ({"price_minor": True}, "price_minor"),
        ({"currency": "rub"}, "currency"),
        ({"currency": "RU"}, "currency"),
        ({"currency": "RUBL"}, "currency"),
        ({"currency": None}, "currency"),
        ({"is_active": 1}, "is_active"),
        ({"bot_visible": "yes"}, "bot_visible"),
        ({"is_active": False, "bot_visible": True}, "bot_visible"),
        ({"sort_order": 10**7}, "sort_order"),
        ({"sort_order": 1.0}, "sort_order"),
    ],
)
async def test_create_plan_validation(
    session: AsyncSession, kwargs: dict[str, object], field: str
) -> None:
    params: dict[str, object] = {"code": "ok", "name": "Тариф", "kind": "paid"}
    params.update(kwargs)
    with pytest.raises(ValidationError) as err:
        await plans.create_plan(session, actor=ACTOR, clock=make_clock(), **params)  # type: ignore[arg-type]
    assert err.value.field == field
    assert (await session.scalar(select(func.count(Plan.id)))) == 0
    assert await audit_rows(session) == []


@pytest.mark.parametrize(
    ("unit", "count"), [("day", 1), ("day", 3650), ("month", 1), ("month", 120), (None, None)]
)
async def test_create_plan_period_boundaries(
    session: AsyncSession, unit: str | None, count: int | None
) -> None:
    plan = await make_plan(session, period_unit=unit, period_count=count)
    assert (plan.period_unit, plan.period_count) == (unit, count)


async def test_plan_code_and_name_must_be_unique(session: AsyncSession) -> None:
    await make_plan(session, code="a", name="Семейный")
    with pytest.raises(Conflict) as err:
        await make_plan(session, code="a", name="Другой")
    assert err.value.field == "code"
    with pytest.raises(Conflict) as err2:
        await make_plan(session, code="b", name="СЕМЕЙНЫЙ")  # Cyrillic, ignoring case
    assert err2.value.field == "name"
    assert (await session.scalar(select(func.count(Plan.id)))) == 1


async def test_plan_code_race_is_a_conflict_and_the_session_survives(
    session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    await make_plan(session, code="a", name="Первый")

    async def missing(_session: AsyncSession, _code: str) -> None:
        return None

    monkeypatch.setattr(plans, "get_plan_by_code", missing)
    with pytest.raises(Conflict):
        await make_plan(session, code="a", name="Второй")
    monkeypatch.undo()
    assert (await make_plan(session, code="c", name="Третий")).code == "c"


async def test_the_system_code_is_reserved_even_before_it_is_seeded(session: AsyncSession) -> None:
    with pytest.raises(ValidationError, match="зарезервирован"):
        await make_plan(session, code="import", name="Мой импорт")


# --- reads ----------------------------------------------------------------------------------


async def test_get_plan_and_by_code(session: AsyncSession) -> None:
    plan = await make_plan(session, code="a", name="A")
    assert (await plans.get_plan(session, plan.id)).code == "a"
    found = await plans.get_plan_by_code(session, "a")
    assert found is not None
    assert found.id == plan.id
    assert await plans.get_plan_by_code(session, "A") is None  # exact match
    assert await plans.get_plan_by_code(session, "zzz") is None
    with pytest.raises(NotFound):
        await plans.get_plan(session, 424242)


async def test_list_plans_orders_and_counts_users(session: AsyncSession) -> None:
    system = await system_plan(session)
    late = await make_plan(session, code="late", name="Поздний", sort_order=5)
    early = await make_plan(session, code="early", name="Ранний", sort_order=-5)
    b = await make_plan(session, code="b", name="Бета", sort_order=0)
    a = await make_plan(session, code="a", name="алфа", sort_order=0)  # lowercase Cyrillic
    await make_user(session, early, "u1")
    await make_user(session, early, "u2")
    gone = await make_user(session, early, "u3")
    await users.soft_delete_user(session, gone.id, actor=ACTOR)
    await make_user(session, a, "u4")

    rows = await plans.list_plans(session)
    assert [row.code for row in rows] == ["early", "a", "b", "late", "import"]
    by_code = {row.code: row for row in rows}
    assert by_code["early"].users_count == 2  # the deleted user is not counted
    assert by_code["a"].users_count == 1
    assert by_code["b"].users_count == by_code["late"].users_count == 0
    assert by_code["import"].is_system is True
    assert by_code["early"].is_system is False
    assert (by_code["import"].id, by_code["import"].users_count) == (system.id, 0)
    assert b.id is not None
    assert late.id is not None


async def test_list_plans_active_only_and_empty(session: AsyncSession) -> None:
    assert await plans.list_plans(session) == []
    keep = await make_plan(session, code="keep", name="Оставить")
    drop = await make_plan(session, code="drop", name="Убрать")
    await plans.deactivate_plan(session, drop.id, actor=ACTOR)
    assert [row.code for row in await plans.list_plans(session, active_only=True)] == ["keep"]
    # equal sort_order: by name ignoring case ("Оставить" < "Убрать")
    assert [row.code for row in await plans.list_plans(session)] == ["keep", "drop"]
    assert keep.is_active is True


async def test_list_plans_does_not_count_system_users(session: AsyncSession) -> None:
    plan = await make_plan(session)
    session.add(
        User(
            username="_probe",
            display_name="p",
            is_system=True,
            status="active",
            plan_id=plan.id,
            secret="1" * 32,
            rev=1,
            expiry_nonstandard=False,
            notify_email=False,
            notify_telegram=False,
            created_at=1,
            updated_at=1,
        )
    )
    await session.flush()
    assert (await plans.list_plans(session))[0].users_count == 0


# --- period_end -----------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("unit", "count", "base", "expected"),
    [
        ("month", 1, date(2026, 10, 5), date(2026, 11, 5)),
        ("month", 1, date(2026, 1, 31), date(2026, 2, 28)),  # clamped to the month end
        ("month", 12, date(2026, 10, 5), date(2027, 10, 5)),
        ("day", 3, date(2026, 10, 5), date(2026, 10, 8)),
        ("day", 30, date(2026, 12, 15), date(2027, 1, 14)),
    ],
)
async def test_period_end(
    session: AsyncSession, unit: str, count: int, base: date, expected: date
) -> None:
    plan = await make_plan(session, period_unit=unit, period_count=count)
    assert plans.period_end(plan, base) == expected


async def test_period_end_without_a_period(session: AsyncSession) -> None:
    plan = await make_plan(session, kind="free", period_unit=None, period_count=None)
    assert plans.period_end(plan, date(2026, 10, 5)) is None


# --- update_plan ----------------------------------------------------------------------------


async def test_update_plan_changes_fields_and_audits_the_diff(session: AsyncSession) -> None:
    plan = await make_plan(session, devices=3, price_minor=30000)
    later = FakeClock(START.timestamp() + 60)
    result = await plans.update_plan(
        session,
        plan.id,
        actor=ACTOR,
        devices=4,
        price_minor=35000,
        name="Переименован",
        clock=later,
    )
    assert (result.devices, result.price_minor, result.name) == (4, 35000, "Переименован")
    assert result.updated_at == later.now()
    (row,) = await audit_rows(session, "plan.update")
    diff = json.loads(row.diff_json or "")
    assert diff == {
        "devices": {"from": 3, "to": 4},
        "price_minor": {"from": 30000, "to": 35000},
        "name": {"from": "Платный (1 мес, 3 устройства)", "to": "Переименован"},
    }


async def test_update_plan_none_means_no_device_limit(session: AsyncSession) -> None:
    plan = await make_plan(session, devices=3)
    assert (await plans.update_plan(session, plan.id, actor=ACTOR, devices=None)).devices is None


async def test_update_plan_does_not_touch_users_or_revs(session: AsyncSession) -> None:
    plan = await make_plan(session, devices=3)
    user = await make_user(session, plan, "alice")
    await plans.update_plan(session, plan.id, actor=ACTOR, devices=1, kind="trial", price_minor=0)
    fresh = await users.get_user(session, user.id)
    assert (fresh.rev, fresh.plan_id) == (1, plan.id)


async def test_update_plan_is_validated_as_a_whole(session: AsyncSession) -> None:
    plan = await make_plan(session, period_unit="month", period_count=1)
    with pytest.raises(ValidationError):  # removing only one half of the period
        await plans.update_plan(session, plan.id, actor=ACTOR, period_unit=None)
    with pytest.raises(ValidationError) as err:  # 200 months is too long
        await plans.update_plan(session, plan.id, actor=ACTOR, period_count=200)
    assert err.value.field == "period_count"
    with pytest.raises(ValidationError):  # a negative count
        await plans.update_plan(session, plan.id, actor=ACTOR, period_unit="day", period_count=-1)
    changed = await plans.update_plan(
        session, plan.id, actor=ACTOR, period_unit=None, period_count=None
    )
    assert (changed.period_unit, changed.period_count) == (None, None)
    again = await plans.update_plan(
        session, plan.id, actor=ACTOR, period_unit="day", period_count=14
    )
    assert (again.period_unit, again.period_count) == ("day", 14)


async def test_update_plan_cannot_show_an_inactive_plan_in_the_bot(session: AsyncSession) -> None:
    plan = await make_plan(session, bot_visible=True)
    with pytest.raises(ValidationError) as err:
        await plans.update_plan(session, plan.id, actor=ACTOR, is_active=False)
    assert err.value.field == "bot_visible"
    result = await plans.update_plan(
        session, plan.id, actor=ACTOR, is_active=False, bot_visible=False
    )
    assert (result.is_active, result.bot_visible) == (False, False)
    with pytest.raises(ValidationError):
        await plans.update_plan(session, plan.id, actor=ACTOR, bot_visible=True)
    reactivated = await plans.update_plan(
        session, plan.id, actor=ACTOR, is_active=True, bot_visible=True
    )
    assert (reactivated.is_active, reactivated.bot_visible) == (True, True)


async def test_update_plan_no_op_writes_nothing(session: AsyncSession) -> None:
    plan = await make_plan(session)
    stamp = plan.updated_at
    result = await plans.update_plan(
        session,
        plan.id,
        actor=ACTOR,
        name=plan.name,
        devices=plan.devices,
        clock=FakeClock(START.timestamp() + 500),
    )
    assert result.updated_at == stamp
    assert await audit_rows(session, "plan.update") == []


async def test_update_plan_refuses_code_and_unknown_fields(session: AsyncSession) -> None:
    plan = await make_plan(session)
    with pytest.raises(ValidationError, match="Код") as err:
        await plans.update_plan(session, plan.id, actor=ACTOR, code="other")
    assert err.value.field == "code"
    for field in ("id", "created_at", "users_count", "whatever"):
        with pytest.raises(ValidationError) as err2:
            await plans.update_plan(session, plan.id, actor=ACTOR, **{field: 1})
        assert err2.value.field == field


async def test_update_plan_name_must_stay_unique(session: AsyncSession) -> None:
    await make_plan(session, code="a", name="Первый")
    second = await make_plan(session, code="b", name="Второй")
    with pytest.raises(Conflict) as err:
        await plans.update_plan(session, second.id, actor=ACTOR, name="первый")
    assert err.value.field == "name"
    same = await plans.update_plan(
        session, second.id, actor=ACTOR, name="ВТОРОЙ"
    )  # own name, other case
    assert same.name == "ВТОРОЙ"


async def test_update_plan_missing(session: AsyncSession) -> None:
    with pytest.raises(NotFound):
        await plans.update_plan(session, 424242, actor=ACTOR, name="x")


# --- the system plan ------------------------------------------------------------------------


async def test_the_system_plan_accepts_only_a_new_sort_order(session: AsyncSession) -> None:
    system = await system_plan(session)
    moved = await plans.update_plan(session, system.id, actor=ACTOR, sort_order=5)
    assert moved.sort_order == 5
    for fields in (
        {"name": "Другое"},
        {"kind": "paid"},
        {"devices": 3},
        {"price_minor": 100},
        {"is_active": False},
        {"bot_visible": True},
        {"period_unit": "day", "period_count": 1},
        {"sort_order": 7, "name": "Другое"},
    ):
        with pytest.raises(Forbidden):
            await plans.update_plan(session, system.id, actor=ACTOR, **fields)
    fresh = await plans.get_plan(session, system.id)
    assert (fresh.name, fresh.kind, fresh.devices, fresh.is_active, fresh.sort_order) == (
        "Импорт (не назначен)",
        "free",
        None,
        True,
        5,
    )


async def test_the_system_plan_cannot_be_deactivated_or_deleted(session: AsyncSession) -> None:
    system = await system_plan(session)
    with pytest.raises(Forbidden):
        await plans.deactivate_plan(session, system.id, actor=ACTOR)
    with pytest.raises(Forbidden):
        await plans.delete_plan(session, system.id, actor=ACTOR)
    assert (await plans.get_plan(session, system.id)).is_active is True


# --- deactivate_plan ------------------------------------------------------------------------


async def test_deactivate_plan_keeps_users_and_hides_it_from_the_bot(session: AsyncSession) -> None:
    plan = await make_plan(session, bot_visible=True)
    user = await make_user(session, plan, "alice")
    later = FakeClock(START.timestamp() + 5)
    result = await plans.deactivate_plan(session, plan.id, actor=ACTOR, clock=later)
    assert (result.is_active, result.bot_visible, result.updated_at) == (False, False, later.now())
    assert (await users.get_user(session, user.id)).plan_id == plan.id
    (row,) = await audit_rows(session, "plan.deactivate")
    diff = json.loads(row.diff_json or "")
    assert diff["is_active"] == {"from": True, "to": False}
    assert diff["bot_visible"] == {"from": True, "to": False}


async def test_deactivated_plans_cannot_be_assigned_to_new_users(session: AsyncSession) -> None:
    plan = await make_plan(session)
    await plans.deactivate_plan(session, plan.id, actor=ACTOR)
    with pytest.raises(ValidationError, match="отключён"):
        await make_user(session, plan, "alice")


async def test_deactivating_twice_is_a_no_op(session: AsyncSession) -> None:
    plan = await make_plan(session)
    await plans.deactivate_plan(session, plan.id, actor=ACTOR)
    await plans.deactivate_plan(session, plan.id, actor=ACTOR)
    assert len(await audit_rows(session, "plan.deactivate")) == 1


async def test_deactivate_missing_plan(session: AsyncSession) -> None:
    with pytest.raises(NotFound):
        await plans.deactivate_plan(session, 424242, actor=ACTOR)


# --- delete_plan ----------------------------------------------------------------------------


async def test_delete_unused_plan(session: AsyncSession) -> None:
    plan = await make_plan(session)
    await plans.delete_plan(session, plan.id, actor=ACTOR)
    assert (await session.scalar(select(func.count(Plan.id)))) == 0
    (row,) = await audit_rows(session, "plan.delete")
    assert row.entity_id == plan.id
    assert json.loads(row.diff_json or "")["code"] == "paid-1"
    with pytest.raises(NotFound):
        await plans.delete_plan(session, plan.id, actor=ACTOR)


async def test_delete_refused_while_users_refer_to_the_plan(session: AsyncSession) -> None:
    plan = await make_plan(session)
    user = await make_user(session, plan, "alice")
    with pytest.raises(Conflict, match="отключите") as err:
        await plans.delete_plan(session, plan.id, actor=ACTOR)
    assert "1 пользователь" in err.value.message
    # a deleted user keeps its plan reference, so the plan still cannot go
    await users.soft_delete_user(session, user.id, actor=ACTOR)
    with pytest.raises(Conflict):
        await plans.delete_plan(session, plan.id, actor=ACTOR)
    assert await plans.get_plan(session, plan.id) is not None
    assert await audit_rows(session, "plan.delete") == []


@pytest.mark.parametrize("n", [2, 5, 11, 21])
async def test_delete_refusal_message_agrees_with_the_count(session: AsyncSession, n: int) -> None:
    plan = await make_plan(session)
    for i in range(n):
        await make_user(session, plan, f"user{i}")
    with pytest.raises(Conflict) as err:
        await plans.delete_plan(session, plan.id, actor=ACTOR)
    forms = {
        2: "2 пользователя",
        5: "5 пользователей",
        11: "11 пользователей",
        21: "21 пользователь",
    }
    assert forms[n] in err.value.message


async def test_delete_refused_when_a_payment_or_period_history_refers_to_the_plan(
    session: AsyncSession,
) -> None:
    holder = await make_plan(session, code="holder", name="Держатель")
    user = await make_user(session, holder, "alice")
    paid_plan = await make_plan(session, code="paid-x", name="Оплаченный")
    session.add(
        Payment(
            user_id=user.id,
            amount_minor=100,
            currency="RUB",
            method="cash",
            paid_on="2026-10-01",
            source="admin",
            status="verified",
            plan_id=paid_plan.id,
            created_at=1,
            created_by=ACTOR,
        )
    )
    await session.flush()
    with pytest.raises(Conflict, match="истории"):
        await plans.delete_plan(session, paid_plan.id, actor=ACTOR)

    moved_plan = await make_plan(session, code="moved", name="Переходный")
    await users.set_plan(session, user.id, actor=ACTOR, plan_id=moved_plan.id)
    await users.set_plan(session, user.id, actor=ACTOR, plan_id=holder.id)
    # nobody uses 'moved' now, but the period history mentions it (no foreign key there)
    assert (
        await session.scalar(
            select(func.count(SubscriptionPeriod.id)).where(
                SubscriptionPeriod.new_plan_id == moved_plan.id
            )
        )
    ) == 1
    with pytest.raises(Conflict, match="истории"):
        await plans.delete_plan(session, moved_plan.id, actor=ACTOR)
