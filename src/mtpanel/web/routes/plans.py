"""The Plans screens ("Тарифы", design 3, 4.2, 7.2).

Routes (behind the global login/CSRF guard; every mutation is POST + Post/Redirect/Get):

===================================  =========================================================
``GET  /plans``                      the table: type, devices, period, price, flags, user count
``GET  /plans/new``                  create form
``POST /plans``                      create (redirects to the list)
``GET  /plans/{id}/edit``            edit form (read-only page for the system plan)
``POST /plans/{id}``                 save the edit form
``POST /plans/{id}/deactivate``      make the plan unavailable for new assignments
``POST /plans/{id}/delete``          delete an unused plan; needs the confirmation checkbox
===================================  =========================================================

Decisions where the design is silent (the safer option was taken):

* **The ``import`` plan is read-only.** Its edit page is a plain description with no form. A crafted
  POST at it, a deactivation or a deletion is refused with ``403`` (the domain says the same).
* **No node banner.** A plan never takes part in the desired node state (``domain.plans``), so an
  edit cannot reach a node later either; the "observe mode" banner is for the pages where it does.
* **The price is entered in whole currency units** ("300" or "299,50") and converted to the
  minor units the database stores; more than two decimals, signs, exponents and anything else are
  refused with a message in the form. A paid plan needs a price (type ``0`` for a free one); a
  ``free`` plan cannot carry one (a contradiction no screen should create).
* **The code is chosen once.** It is a field of the create form only; the edit page shows it, and
  a ``code`` field posted to the edit route is ignored (the domain would refuse a change anyway).
* **Deleting is gated twice.** The page offers the form only when no live user is on the plan, and
  asks for a checkbox; the domain still refuses a plan that deleted users, payments or period
  history refer to, and the page then shows that reason (``409``) next to the deactivate button.
* **Unknown or malformed ids are a plain 404**, never a validation page.
"""

from __future__ import annotations

import re
from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Annotated, Any, Final

from fastapi import APIRouter, Depends, Request
from fastapi.responses import RedirectResponse, Response
from sqlalchemy.ext.asyncio import AsyncSession

from mtpanel.db.engine import read_session, write_tx
from mtpanel.db.enums import PeriodUnit, PlanKind
from mtpanel.domain import plans as plans_domain
from mtpanel.domain.errors import DomainError, Forbidden, NotFound
from mtpanel.domain.plans import PlanRow
from mtpanel.timeutil import Clock
from mtpanel.web.deps import CurrentAdmin, DbSession, Sessionmaker, flash, render
from mtpanel.web.errors import WebError
from mtpanel.web.forms import FormErrors, field_bool, field_int, field_str, read_form
from mtpanel.web.nav import NavItem

__all__ = ["NAV", "router"]

router = APIRouter()
NAV = [NavItem("Тарифы", "/plans", order=40)]

# --- limits and allowlists ------------------------------------------------------------------------

_ID_RE: Final = re.compile(r"[0-9]{1,18}")
_PRICE_RE: Final = re.compile(r"([0-9]{1,9})(?:[.,]([0-9]{1,2}))?")

NAME_MAX: Final = 100
CODE_HINT: Final = "Код тарифа: 1-32 символа, строчные латинские буквы, цифры, «-» и «_»."
DEVICES_MAX: Final = 1000
PERIOD_MAX: Final = 3650
SORT_MIN: Final = -1_000_000
SORT_MAX: Final = 1_000_000
SORT_STEP: Final = 10
#: ``domain.plans`` keeps its own private copy of this limit (kopecks); a test checks they agree.
PRICE_MAX_MINOR: Final = 1_000_000_000

KIND_OPTIONS: Final = (
    (PlanKind.PAID.value, "Платный"),
    (PlanKind.FREE.value, "Бесплатный"),
    (PlanKind.TRIAL.value, "Пробный"),
)
PERIOD_UNIT_OPTIONS: Final = (
    ("", "— без периода —"),
    (PeriodUnit.DAY.value, "дней"),
    (PeriodUnit.MONTH.value, "месяцев"),
)
CURRENCY_OPTIONS: Final = (
    ("RUB", "RUB, ₽"),
    ("USD", "USD, $"),
    ("EUR", "EUR, €"),
    ("KZT", "KZT, ₸"),
    ("UAH", "UAH, ₴"),
    ("BYN", "BYN, Br"),
    ("GBP", "GBP, £"),
)

#: The HTML ``name`` of every form field the page knows.
FORM_FIELDS: Final = (
    "code",
    "name",
    "kind",
    "devices",
    "period_count",
    "period_unit",
    "price",
    "currency",
    "sort_order",
    "is_active",
    "bot_visible",
)


# --- view models ----------------------------------------------------------------------------------


@dataclass(slots=True)
class FormView:
    """What the form needs to render: field values, per-field errors, form-level errors."""

    values: dict[str, str] = field(default_factory=dict)
    errors: dict[str, str] = field(default_factory=dict)
    general: list[str] = field(default_factory=list)


@dataclass(frozen=True, slots=True)
class PlanInput:
    """A validated form: what ``create_plan`` / ``update_plan`` receive."""

    code: str
    name: str
    kind: str
    devices: int | None
    period_unit: str | None
    period_count: int | None
    price_minor: int
    currency: str
    sort_order: int | None  # None: append (create) / keep (edit)
    is_active: bool
    bot_visible: bool


# --- small helpers --------------------------------------------------------------------------------


def _clock(request: Request) -> Clock:
    clock: Clock = request.app.state.clock
    return clock


def _not_found() -> WebError:
    return WebError(404, "Тариф не найден.")


def _plan_id(plan_id: str) -> int:
    """The ``{plan_id}`` path segment; anything that is not a plausible id is a plain 404."""
    if not _ID_RE.fullmatch(plan_id):
        raise _not_found()
    return int(plan_id)


PlanId = Annotated[int, Depends(_plan_id)]


def _record(errors: FormErrors, exc: DomainError, known: Collection[str], **aliases: str) -> None:
    """File a domain error under its form field (``aliases`` maps domain -> form field names)."""
    name = aliases.get(exc.field or "", exc.field)
    if name is not None and name in known:
        errors.add(name, exc.message)
    else:
        errors.general.append(exc.message)


def _price_text(minor: int) -> str:
    """Minor units -> the text a form shows: ``30000`` -> ``"300"``, ``29950`` -> ``"299.50"``."""
    major, fraction = divmod(minor, 100)
    return str(major) if fraction == 0 else f"{major}.{fraction:02d}"


def parse_price(raw: str) -> int | None:
    """``"300"`` / ``"299,50"`` / ``"1 500"`` -> minor units; ``None`` when malformed or too big.

    Only digits with an optional ``.`` or ``,`` and one or two decimals are accepted: no sign, no
    exponent, no ``NaN``. Spaces (also no-break ones) are ignored as thousands separators.
    """
    text = raw.replace(" ", "").replace(" ", "").strip()
    match = _PRICE_RE.fullmatch(text)
    if match is None:
        return None
    major, fraction = match.group(1), (match.group(2) or "").ljust(2, "0")
    minor = int(major) * 100 + int(fraction or "0")
    return minor if minor <= PRICE_MAX_MINOR else None


def _next_sort_order(rows: Sequence[PlanRow]) -> int:
    """A ``sort_order`` that puts a new plan after the ordinary ones (the system plan is last)."""
    ordinary = [row.sort_order for row in rows if not row.is_system]
    return (max(ordinary) if ordinary else 0) + SORT_STEP


def _values_from_row(row: PlanRow) -> dict[str, str]:
    return {
        "code": row.code,
        "name": row.name,
        "kind": row.kind,
        "devices": "" if row.devices is None else str(row.devices),
        "period_count": "" if row.period_count is None else str(row.period_count),
        "period_unit": row.period_unit or "",
        "price": _price_text(row.price_minor),
        "currency": row.currency,
        "sort_order": str(row.sort_order),
        "is_active": "1" if row.is_active else "",
        "bot_visible": "1" if row.bot_visible else "",
    }


def _values_from_form(form: Mapping[str, str]) -> dict[str, str]:
    values = {name: form.get(name, "") for name in FORM_FIELDS}
    for flag in ("is_active", "bot_visible"):
        values[flag] = "1" if field_bool(form, flag) else ""
    return values


def _currency_options(current: str) -> list[tuple[str, str]]:
    """The select options; a value outside the usual ones (older data) is kept selectable."""
    options = list(CURRENCY_OPTIONS)
    if current and current not in {code for code, _ in options}:
        options.append((current, current))
    return options


def _parse_form(form: Mapping[str, str], errors: FormErrors, *, creating: bool) -> PlanInput | None:
    """Turn the posted strings into typed values; messages go to ``errors`` (Russian)."""
    code = field_str(form, "code", errors, label="Код", max_len=32) if creating else ""
    if code and "code" not in errors.fields and not plans_domain.PLAN_CODE_RE.fullmatch(code):
        # the domain checks this too, but it stops at the first problem: checking the shape here
        # lets one submit report the code together with the other fields
        errors.add("code", CODE_HINT)
    name = field_str(form, "name", errors, label="Название", max_len=NAME_MAX)
    kind = form.get("kind", "").strip()
    if kind not in {value for value, _ in KIND_OPTIONS}:
        errors.add("kind", "Выберите тип тарифа.")
    devices = field_int(
        form,
        "devices",
        errors,
        label="Устройств",
        required=False,
        minimum=1,
        maximum=DEVICES_MAX,
    )
    period_count = field_int(
        form,
        "period_count",
        errors,
        label="Период",
        required=False,
        minimum=1,
        maximum=PERIOD_MAX,
    )
    unit_raw = form.get("period_unit", "").strip()
    if unit_raw not in {value for value, _ in PERIOD_UNIT_OPTIONS}:
        errors.add("period_unit", "Выберите «дней» или «месяцев».")
    currency = form.get("currency", "").strip()
    if not currency:
        errors.add("currency", "Выберите валюту.")
    sort_order = field_int(
        form,
        "sort_order",
        errors,
        label="Порядок",
        required=False,
        minimum=SORT_MIN,
        maximum=SORT_MAX,
    )
    price_raw = form.get("price", "").strip()
    price_minor = 0
    if price_raw:
        parsed = parse_price(price_raw)
        if parsed is None:
            errors.add(
                "price",
                "Цена: число в рублях не больше 10 000 000, не более двух знаков после "
                "запятой, например 300 или 299,50.",
            )
        else:
            price_minor = parsed
    elif kind == PlanKind.PAID.value:
        errors.add("price", "Укажите цену платного тарифа в рублях.")
    if kind == PlanKind.FREE.value and price_minor > 0:
        errors.add("price", "У бесплатного тарифа не может быть цены: укажите 0 или смените тип.")
    if errors:
        return None
    return PlanInput(
        code=code,
        name=name,
        kind=kind,
        devices=devices,
        period_unit=unit_raw or None,
        period_count=period_count,
        price_minor=price_minor,
        currency=currency,
        sort_order=sort_order,
        is_active=field_bool(form, "is_active"),
        bot_visible=field_bool(form, "bot_visible"),
    )


async def _plan_row(session: AsyncSession, plan_id: int) -> PlanRow:
    row = next((r for r in await plans_domain.list_plans(session) if r.id == plan_id), None)
    if row is None:
        raise _not_found()
    return row


def _plain_edit_fields(data: PlanInput) -> dict[str, Any]:
    """The keyword arguments of ``update_plan`` (``code`` is immutable and not among them)."""
    fields: dict[str, Any] = {
        "name": data.name,
        "kind": data.kind,
        "devices": data.devices,
        "period_unit": data.period_unit,
        "period_count": data.period_count,
        "price_minor": data.price_minor,
        "currency": data.currency,
        "is_active": data.is_active,
        "bot_visible": data.bot_visible,
    }
    if data.sort_order is not None:
        fields["sort_order"] = data.sort_order
    return fields


def _to_list() -> RedirectResponse:
    return RedirectResponse("/plans", status_code=303)


def _domain_to_web(exc: DomainError) -> WebError:
    """NotFound -> 404, Forbidden -> 403; the Russian message of the domain is shown."""
    if isinstance(exc, NotFound):
        return _not_found()
    if isinstance(exc, Forbidden):
        return WebError(403, exc.message)
    return WebError(409, exc.message)


# --- pages ----------------------------------------------------------------------------------------


def _new_page(request: Request, form: FormView, *, status_code: int = 200) -> Response:
    return render(
        request,
        "plans/form.html",
        {
            "mode": "new",
            "plan": None,
            "form": form,
            "kind_options": KIND_OPTIONS,
            "unit_options": PERIOD_UNIT_OPTIONS,
            "currency_options": _currency_options(form.values.get("currency", "")),
            "delete_error": None,
            "confirm_error": None,
        },
        status_code=status_code,
    )


async def _edit_page(
    request: Request,
    session: AsyncSession,
    plan_id: int,
    form: FormView | None = None,
    *,
    delete_error: str | None = None,
    confirm_error: str | None = None,
    status_code: int = 200,
) -> Response:
    plan = await _plan_row(session, plan_id)
    view = form or FormView(values=_values_from_row(plan))
    return render(
        request,
        "plans/form.html",
        {
            "mode": "edit",
            "plan": plan,
            "form": view,
            "kind_options": KIND_OPTIONS,
            "unit_options": PERIOD_UNIT_OPTIONS,
            "currency_options": _currency_options(view.values.get("currency", plan.currency)),
            "delete_error": delete_error,
            "confirm_error": confirm_error,
        },
        status_code=status_code,
    )


@router.get("/plans")
async def plans_list(request: Request, admin: CurrentAdmin, db: DbSession) -> Response:
    rows = await plans_domain.list_plans(db)
    return render(request, "plans/list.html", {"plans": rows})


@router.get("/plans/new")
async def plan_new(request: Request, admin: CurrentAdmin, db: DbSession) -> Response:
    rows = await plans_domain.list_plans(db)
    values = {
        "code": "",
        "name": "",
        "kind": PlanKind.PAID.value,
        "devices": "",
        "period_count": "1",
        "period_unit": PeriodUnit.MONTH.value,
        "price": "",
        "currency": "RUB",
        "sort_order": str(_next_sort_order(rows)),
        "is_active": "1",
        "bot_visible": "",
    }
    return _new_page(request, FormView(values=values))


@router.post("/plans")
async def plan_create(request: Request, admin: CurrentAdmin, sm: Sessionmaker) -> Response:
    form = await read_form(request)
    errors = FormErrors()
    data = _parse_form(form, errors, creating=True)
    created: str | None = None
    if data is not None and not errors:
        try:
            async with write_tx(sm) as session:
                sort_order = data.sort_order
                if sort_order is None:
                    sort_order = _next_sort_order(await plans_domain.list_plans(session))
                plan = await plans_domain.create_plan(
                    session,
                    actor=admin.actor,
                    code=data.code,
                    name=data.name,
                    kind=data.kind,
                    devices=data.devices,
                    period_unit=data.period_unit,
                    period_count=data.period_count,
                    price_minor=data.price_minor,
                    currency=data.currency,
                    is_active=data.is_active,
                    bot_visible=data.bot_visible,
                    sort_order=sort_order,
                    clock=_clock(request),
                )
                created = plan.name
        except DomainError as exc:
            _record(errors, exc, FORM_FIELDS, price_minor="price")
    if created is None:
        view = FormView(
            values=_values_from_form(form),
            errors=dict(errors.fields),
            general=list(errors.general),
        )
        return _new_page(request, view, status_code=422)
    flash(request, f"Тариф «{created}» создан.")
    return _to_list()


@router.get("/plans/{plan_id}/edit")
async def plan_edit(
    request: Request, plan_id: PlanId, admin: CurrentAdmin, db: DbSession
) -> Response:
    return await _edit_page(request, db, plan_id)


@router.post("/plans/{plan_id}")
async def plan_update(
    request: Request, plan_id: PlanId, admin: CurrentAdmin, sm: Sessionmaker
) -> Response:
    async with read_session(sm) as session:
        current = await _plan_row(session, plan_id)
    if current.is_system:
        raise WebError(403, "Системный тариф «Импорт» нельзя изменять.")
    form = await read_form(request)
    errors = FormErrors()
    data = _parse_form(form, errors, creating=False)
    saved: str | None = None
    if data is not None and not errors:
        try:
            async with write_tx(sm) as session:
                plan = await plans_domain.update_plan(
                    session,
                    plan_id,
                    actor=admin.actor,
                    clock=_clock(request),
                    **_plain_edit_fields(data),
                )
                saved = plan.name
        except (NotFound, Forbidden) as exc:
            raise _domain_to_web(exc) from exc
        except DomainError as exc:
            _record(errors, exc, FORM_FIELDS, price_minor="price")
    if saved is None:
        view = FormView(
            values={**_values_from_form(form), "code": current.code},
            errors=dict(errors.fields),
            general=list(errors.general),
        )
        async with read_session(sm) as session:
            return await _edit_page(request, session, plan_id, view, status_code=422)
    flash(request, f"Тариф «{saved}» сохранён.")
    return _to_list()


@router.post("/plans/{plan_id}/deactivate")
async def plan_deactivate(
    request: Request, plan_id: PlanId, admin: CurrentAdmin, sm: Sessionmaker
) -> Response:
    try:
        async with write_tx(sm) as session:
            plan = await plans_domain.get_plan(session, plan_id)
            name, was_active = plan.name, bool(plan.is_active)
            await plans_domain.deactivate_plan(
                session, plan_id, actor=admin.actor, clock=_clock(request)
            )
    except (NotFound, Forbidden) as exc:
        raise _domain_to_web(exc) from exc
    if was_active:
        flash(
            request,
            f"Тариф «{name}» отключён: пользователи сохранили его, но новым назначить его нельзя.",
        )
    else:
        flash(request, f"Тариф «{name}» уже был отключён.", "info")
    return _to_list()


@router.post("/plans/{plan_id}/delete")
async def plan_delete(
    request: Request, plan_id: PlanId, admin: CurrentAdmin, sm: Sessionmaker
) -> Response:
    form = await read_form(request)
    async with read_session(sm) as session:
        current = await _plan_row(session, plan_id)
    if current.is_system:
        raise WebError(403, "Системный тариф «Импорт» нельзя удалить.")
    if not field_bool(form, "confirm"):
        async with read_session(sm) as session:
            return await _edit_page(
                request,
                session,
                plan_id,
                confirm_error="Отметьте подтверждение, чтобы удалить тариф.",
                status_code=422,
            )
    try:
        async with write_tx(sm) as session:
            await plans_domain.delete_plan(
                session, plan_id, actor=admin.actor, clock=_clock(request)
            )
    except (NotFound, Forbidden) as exc:
        raise _domain_to_web(exc) from exc
    except DomainError as exc:  # in use (history, deleted users): say why, offer deactivation
        async with read_session(sm) as session:
            return await _edit_page(
                request, session, plan_id, delete_error=exc.message, status_code=409
            )
    flash(request, f"Тариф «{current.name}» удалён.")
    return _to_list()
