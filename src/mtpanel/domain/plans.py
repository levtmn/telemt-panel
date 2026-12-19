"""Tariff plans (design 4.2, 7.2).

A plan fixes the device allowance, the renewal period and the price; the *kind* of a user
(``paid`` / ``free`` / ``trial``) is derived from the plan. Plans never take part in the desired
node state, so nothing here moves ``users.rev``.

Rules
-----
* ``code``: a lowercase slug, unique, immutable (it is the stable identifier the importer and
  the bot refer to). ``import`` is the system plan's code and cannot be created by hand.
* ``kind`` in ``paid`` / ``free`` / ``trial``.
* ``devices``: ``None`` (no limit: the user is never flagged) or an integer >= 1.
* ``period_unit`` / ``period_count``: both set or both ``None`` (``None`` = no renewal period,
  as for the system plan and typically for free plans). Day plans allow 1..3650, month plans
  1..120.
* ``price_minor`` >= 0 (kopecks), ``currency`` three capital letters.
* A plan that is not active cannot be bot-visible; deactivating a plan clears ``bot_visible``.
* Names are unique ignoring case (the admin picks plans by name).
* The system plan ``import`` ('Импорт (не назначен)') is read-only except for ``sort_order``:
  every other change, deactivation or deletion is :class:`~mtpanel.domain.errors.Forbidden`.
* A plan that users (of any status: deleted users keep their plan), payments or period history
  refer to cannot be deleted: deactivate it instead. Existing users keep a deactivated plan;
  only new assignments are refused (see :mod:`mtpanel.domain.users`).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import date
from typing import Any, Final

from sqlalchemy import func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from mtpanel.db.enums import PeriodUnit, PlanKind, UserStatus
from mtpanel.db.models import Payment, Plan, SubscriptionPeriod, User
from mtpanel.db.seed import IMPORT_PLAN_CODE
from mtpanel.domain import audit
from mtpanel.domain.errors import (
    Conflict,
    Forbidden,
    NotFound,
    ValidationError,
    add_or_conflict,
    check_bool,
    check_int,
    clean_text,
    is_row_id,
    now_ts,
    unique_guard,
)
from mtpanel.i18n.ru import count_ru
from mtpanel.timeutil import Clock, add_period

__all__ = [
    "PLAN_CODE_RE",
    "PlanRow",
    "create_plan",
    "deactivate_plan",
    "delete_plan",
    "get_plan",
    "get_plan_by_code",
    "list_plans",
    "period_end",
    "update_plan",
]

PLAN_CODE_RE: Final = re.compile(r"[a-z0-9][a-z0-9_-]{0,31}")
_CURRENCY_RE: Final = re.compile(r"[A-Z]{3}")

_NAME_MAX: Final = 100
_DEVICES_MAX: Final = 1000
_PRICE_MAX: Final = 1_000_000_000
_SORT_MIN: Final = -1_000_000
_SORT_MAX: Final = 1_000_000
_PERIOD_MAX: Final = {PeriodUnit.DAY.value: 3650, PeriodUnit.MONTH.value: 120}

_UPDATABLE: Final = frozenset(
    {
        "name",
        "kind",
        "devices",
        "period_unit",
        "period_count",
        "price_minor",
        "currency",
        "is_active",
        "bot_visible",
        "sort_order",
    }
)
_SYSTEM_EDITABLE: Final = frozenset({"sort_order"})


@dataclass(frozen=True, slots=True)
class PlanRow:
    """A plan with the number of users on it (deleted and system users not counted)."""

    id: int
    code: str
    name: str
    kind: str
    devices: int | None
    period_unit: str | None
    period_count: int | None
    price_minor: int
    currency: str
    is_active: bool
    bot_visible: bool
    sort_order: int
    is_system: bool
    users_count: int


# ---------------------------------------------------------------------------
# Validation
# ---------------------------------------------------------------------------


def _normalize_fields(fields: dict[str, Any]) -> dict[str, Any]:
    """Validate and normalise the given fields; cross-field rules are checked separately."""
    out: dict[str, Any] = {}
    if "name" in fields:
        out["name"] = clean_text(
            fields["name"], field="name", label="Название", max_len=_NAME_MAX, required=True
        )
    if "kind" in fields:
        if fields["kind"] not in tuple(member.value for member in PlanKind):
            raise ValidationError("Тип тарифа: paid, free или trial", "kind")
        out["kind"] = str(fields["kind"])
    if "devices" in fields:
        devices = fields["devices"]
        out["devices"] = (
            None
            if devices is None
            else check_int(
                devices, field="devices", label="Устройств", min_value=1, max_value=_DEVICES_MAX
            )
        )
    if "period_unit" in fields:
        unit = fields["period_unit"]
        if unit is not None and unit not in tuple(member.value for member in PeriodUnit):
            raise ValidationError("Единица периода: day или month", "period_unit")
        out["period_unit"] = None if unit is None else str(unit)
    if "period_count" in fields:
        count = fields["period_count"]
        if count is not None:
            check_int(count, field="period_count", label="Период", min_value=1, max_value=3650)
        out["period_count"] = count
    if "price_minor" in fields:
        out["price_minor"] = check_int(
            fields["price_minor"],
            field="price_minor",
            label="Цена",
            min_value=0,
            max_value=_PRICE_MAX,
        )
    if "currency" in fields:
        currency = fields["currency"]
        if not isinstance(currency, str) or not _CURRENCY_RE.fullmatch(currency):
            raise ValidationError("Валюта: три заглавные латинские буквы, например RUB", "currency")
        out["currency"] = currency
    if "is_active" in fields:
        out["is_active"] = check_bool(fields["is_active"], field="is_active", label="Активен")
    if "bot_visible" in fields:
        out["bot_visible"] = check_bool(
            fields["bot_visible"], field="bot_visible", label="Виден в боте"
        )
    if "sort_order" in fields:
        out["sort_order"] = check_int(
            fields["sort_order"],
            field="sort_order",
            label="Порядок",
            min_value=_SORT_MIN,
            max_value=_SORT_MAX,
        )
    return out


def _check_merged(state: dict[str, Any]) -> None:
    """Cross-field rules on the complete (merged) plan state."""
    unit, count = state["period_unit"], state["period_count"]
    if (unit is None) != (count is None):
        raise ValidationError(
            "Период тарифа: укажите и единицу, и количество, либо ни то, ни другое",
            "period_count" if unit is not None else "period_unit",
        )
    if unit is not None and count > _PERIOD_MAX[unit]:
        raise ValidationError(
            f"Период тарифа слишком большой (не более {_PERIOD_MAX[unit]})", "period_count"
        )
    if state["bot_visible"] and not state["is_active"]:
        raise ValidationError("Отключённый тариф нельзя показывать в боте", "bot_visible")


async def _ensure_name_free(session: AsyncSession, name: str, *, exclude_id: int | None) -> None:
    folded = name.casefold()
    rows = (await session.execute(select(Plan.id, Plan.name))).all()
    for plan_id, existing in rows:
        if plan_id != exclude_id and existing.casefold() == folded:
            raise Conflict("Тариф с таким названием уже есть", "name")


def _snapshot(plan: Plan) -> dict[str, Any]:
    return {
        "code": plan.code,
        "name": plan.name,
        "kind": plan.kind,
        "devices": plan.devices,
        "period_unit": plan.period_unit,
        "period_count": plan.period_count,
        "price_minor": plan.price_minor,
        "currency": plan.currency,
        "is_active": bool(plan.is_active),
        "bot_visible": bool(plan.bot_visible),
        "sort_order": plan.sort_order,
    }


async def _load_for_write(session: AsyncSession, plan_id: int) -> Plan:
    plan = (
        (
            await session.execute(
                select(Plan).where(Plan.id == plan_id).execution_options(populate_existing=True)
            )
        ).scalar_one_or_none()
        if is_row_id(plan_id)
        else None
    )
    if plan is None:
        raise NotFound("Тариф не найден")
    return plan


# ---------------------------------------------------------------------------
# Reads
# ---------------------------------------------------------------------------


async def get_plan(session: AsyncSession, plan_id: int) -> Plan:
    """The plan; :class:`NotFound` when it does not exist."""
    plan = await session.get(Plan, plan_id) if is_row_id(plan_id) else None
    if plan is None:
        raise NotFound("Тариф не найден")
    return plan


async def get_plan_by_code(session: AsyncSession, code: str) -> Plan | None:
    """The plan with this ``code`` (exact match), or ``None``."""
    if not isinstance(code, str):
        return None
    return (await session.execute(select(Plan).where(Plan.code == code))).scalar_one_or_none()


async def list_plans(session: AsyncSession, *, active_only: bool = False) -> list[PlanRow]:
    """All plans (or only the active ones) in display order, with user counts (one query).

    Order: ``sort_order``, then name (case-insensitive), then id. ``users_count`` counts users
    that are not deleted and not system.
    """
    live_user = (
        (User.id.is_not(None))
        & (User.status != UserStatus.DELETED.value)
        & (User.is_system.is_(False))
    )
    stmt = (
        select(Plan, func.count(User.id).filter(live_user))
        .outerjoin(User, User.plan_id == Plan.id)
        .group_by(Plan.id)
    )
    if active_only:
        stmt = stmt.where(Plan.is_active.is_(True))
    rows = (await session.execute(stmt)).all()
    items = [
        PlanRow(
            id=plan.id,
            code=plan.code,
            name=plan.name,
            kind=plan.kind,
            devices=plan.devices,
            period_unit=plan.period_unit,
            period_count=plan.period_count,
            price_minor=plan.price_minor,
            currency=plan.currency,
            is_active=bool(plan.is_active),
            bot_visible=bool(plan.bot_visible),
            sort_order=plan.sort_order,
            is_system=plan.code == IMPORT_PLAN_CODE,
            users_count=int(users_count),
        )
        for plan, users_count in rows
    ]
    items.sort(key=lambda row: (row.sort_order, row.name.casefold(), row.id))
    return items


def period_end(plan: Plan, base: date) -> date | None:
    """``base`` plus the plan's period (the pre-filled renewal date), or ``None`` without one."""
    if plan.period_unit is None or plan.period_count is None:
        return None
    unit = PeriodUnit(plan.period_unit)
    return add_period(base, unit.value, plan.period_count)


# ---------------------------------------------------------------------------
# Writes
# ---------------------------------------------------------------------------


async def create_plan(
    session: AsyncSession,
    *,
    actor: str,
    code: str,
    name: str,
    kind: str,
    devices: int | None = None,
    period_unit: str | None = None,
    period_count: int | None = None,
    price_minor: int = 0,
    currency: str = "RUB",
    is_active: bool = True,
    bot_visible: bool = False,
    sort_order: int = 0,
    clock: Clock | None = None,
) -> Plan:
    """Create a plan; the caller commits. See the module docstring for the rules."""
    now = now_ts(clock)
    if not isinstance(code, str) or not PLAN_CODE_RE.fullmatch(code.strip()):
        raise ValidationError(
            "Код тарифа: 1-32 символа, строчные латинские буквы, цифры, «-» и «_»", "code"
        )
    code = code.strip()
    if code == IMPORT_PLAN_CODE:
        raise ValidationError("Код «import» зарезервирован за системным тарифом", "code")
    values = _normalize_fields(
        {
            "name": name,
            "kind": kind,
            "devices": devices,
            "period_unit": period_unit,
            "period_count": period_count,
            "price_minor": price_minor,
            "currency": currency,
            "is_active": is_active,
            "bot_visible": bot_visible,
            "sort_order": sort_order,
        }
    )
    _check_merged(values)
    if await get_plan_by_code(session, code) is not None:
        raise Conflict("Тариф с таким кодом уже есть", "code")
    await _ensure_name_free(session, values["name"], exclude_id=None)
    plan = Plan(code=code, created_at=now, updated_at=now, **values)
    await add_or_conflict(
        session, plan, message="Тариф с таким кодом или названием уже есть", field="code"
    )
    await audit.record(
        session,
        actor=actor,
        action="plan.create",
        entity_type="plan",
        entity_id=plan.id,
        summary=f"Создан тариф «{plan.name}»",
        diff=_snapshot(plan),
        now=now,
    )
    return plan


async def update_plan(
    session: AsyncSession,
    plan_id: int,
    *,
    actor: str,
    clock: Clock | None = None,
    **fields: Any,
) -> Plan:
    """Change plan fields (``code`` is immutable); the caller commits.

    Accepted: ``name``, ``kind``, ``devices`` (``None`` = no limit), ``period_unit``,
    ``period_count``, ``price_minor``, ``currency``, ``is_active``, ``bot_visible``,
    ``sort_order``. The merged plan is validated as a whole (the period pair, bot visibility of
    an inactive plan). The system plan accepts ``sort_order`` only. A call that changes nothing
    writes no audit row. Existing users are unaffected except through what the plan defines
    (their allowed devices follow ``devices``); no ``rev`` moves.
    """
    plan = await _load_for_write(session, plan_id)
    if "code" in fields:
        raise ValidationError("Код тарифа нельзя изменить", "code")
    unknown = sorted(set(fields) - _UPDATABLE)
    if unknown:
        raise ValidationError(f"Поле «{unknown[0]}» нельзя изменить", unknown[0])
    if plan.code == IMPORT_PLAN_CODE and set(fields) - _SYSTEM_EDITABLE:
        raise Forbidden("Системный тариф «Импорт» нельзя изменять, можно менять только порядок")
    new = _normalize_fields(fields)
    before = _snapshot(plan)
    changes = {key: value for key, value in new.items() if before[key] != value}
    if not changes:
        return plan
    merged = {**before, **changes}
    _check_merged(merged)
    if "name" in changes:
        await _ensure_name_free(session, changes["name"], exclude_id=plan.id)
    now = now_ts(clock)
    async with unique_guard(session, message="Тариф с таким названием уже есть", field="name"):
        for key, value in changes.items():
            setattr(plan, key, value)
        plan.updated_at = now
    await audit.record(
        session,
        actor=actor,
        action="plan.update",
        entity_type="plan",
        entity_id=plan.id,
        summary=f"Изменён тариф «{plan.name}»: {', '.join(sorted(changes))}",
        diff={key: {"from": before[key], "to": value} for key, value in changes.items()},
        now=now,
    )
    return plan


async def deactivate_plan(
    session: AsyncSession,
    plan_id: int,
    *,
    actor: str,
    clock: Clock | None = None,
) -> Plan:
    """Make a plan unavailable for new assignments (and for the bot); the caller commits.

    Users keep the plan. Deactivating an inactive plan is a no-op. The system plan is
    :class:`Forbidden`.
    """
    plan = await _load_for_write(session, plan_id)
    if plan.code == IMPORT_PLAN_CODE:
        raise Forbidden("Системный тариф «Импорт» нельзя отключить")
    if not plan.is_active:
        return plan
    now = now_ts(clock)
    diff: dict[str, Any] = {"is_active": {"from": True, "to": False}}
    plan.is_active = False
    if plan.bot_visible:
        plan.bot_visible = False
        diff["bot_visible"] = {"from": True, "to": False}
    plan.updated_at = now
    await session.flush()
    await audit.record(
        session,
        actor=actor,
        action="plan.deactivate",
        entity_type="plan",
        entity_id=plan.id,
        summary=f"Отключён тариф «{plan.name}»",
        diff=diff,
        now=now,
    )
    return plan


async def delete_plan(
    session: AsyncSession,
    plan_id: int,
    *,
    actor: str,
    clock: Clock | None = None,
) -> None:
    """Delete a plan nobody refers to; the caller commits.

    :class:`Conflict` (advising :func:`deactivate_plan`) when any user (deleted ones included),
    payment or subscription period refers to it; :class:`Forbidden` for the system plan.
    """
    plan = await _load_for_write(session, plan_id)
    if plan.code == IMPORT_PLAN_CODE:
        raise Forbidden("Системный тариф «Импорт» нельзя удалить")
    users = (
        await session.execute(select(func.count(User.id)).where(User.plan_id == plan.id))
    ).scalar_one()
    if users:
        who = count_ru(users, "пользователь", "пользователя", "пользователей")
        raise Conflict(f"Тариф используется ({who}): отключите его вместо удаления")
    other = (
        await session.execute(
            select(
                select(func.count(Payment.id)).where(Payment.plan_id == plan.id).scalar_subquery()
                + select(func.count(SubscriptionPeriod.id))
                .where(
                    or_(
                        SubscriptionPeriod.prev_plan_id == plan.id,
                        SubscriptionPeriod.new_plan_id == plan.id,
                    )
                )
                .scalar_subquery()
            )
        )
    ).scalar_one()
    if other:
        raise Conflict("Тариф есть в истории платежей и сроков: отключите его вместо удаления")
    snapshot = _snapshot(plan)
    now = now_ts(clock)
    await session.delete(plan)
    await session.flush()
    await audit.record(
        session,
        actor=actor,
        action="plan.delete",
        entity_type="plan",
        entity_id=plan_id,
        summary=f"Удалён тариф «{snapshot['name']}»",
        diff=snapshot,
        now=now,
    )
