"""The billing screens: renewal, expiry edits, the payment ledger (design 7.1-7.5).

====================================================  =============================================
``GET  /users/{id}/renew``                            the prefilled renewal form (7.3)
``POST /users/{id}/renew``                            renew (``intent=preview`` only recomputes)
``GET  /users/{id}/expiry``                           "Изменить срок" + "Нормализовать до 23:59"
``POST /users/{id}/expiry/change``                    set the expiry by hand
``POST /users/{id}/expiry/normalize``                 bring a nonstandard import expiry to 23:59
``GET  /users/{id}/payments/new``                     record a payment without a renewal
``POST /users/{id}/payments/new``                     (the prepayment)
``GET  /users/{id}/billing``                          htmx fragment of the user card
``GET  /payments``                                    the ledger: filters, paging
``GET  /payments/{id}``                               a payment: user, amounts, status, linked term
``POST /payments/{id}/void``                          void (the comment is required)
====================================================  =============================================

Every mutation is POST + CSRF (the global guard) + Post/Redirect/Get; there is no inline script or
style. The M1 card keeps its own inline ``POST /users/{id}/expiry``; the billing form posts to
``/users/{id}/expiry/change`` instead of shadowing it.

Decisions where the design is silent (the safer option was taken):

* **Deleted and system users do not exist** for these screens (``404``), like on the card.
* **The form carries the expiry it was built on** (``prev_expires_at``). A form submitted twice, or
  one opened before another change, is refused instead of paying twice
  (:func:`mtpanel.domain.billing.renew`).
* **The preview is server-side.** Without scripts the page cannot recompute on typing, so the
  "Показать результат" button re-renders the form with what would happen (``intent=preview``,
  nothing is written); the plan switch moves the date by ``data-period-end`` through the existing
  ``users.js`` (the field ids ``f-plan_id`` / ``f-expires_on`` are deliberate).
* **The notifier is optional.** ``mtpanel.domain.user_notices.default_notifier`` is used when that
  module exists; otherwise the renewal simply sends no message.
* **Query strings are clamped, never trusted**; a hostile one cannot make the domain layer raise.
* **A voided payment does not shorten the term.** The flash after voiding says whether the term it
  paid for is still in force, in a warning when it is.
"""

from __future__ import annotations

import importlib
import logging
import re
from dataclasses import dataclass, field
from datetime import date, timedelta
from typing import Annotated, Any, Final
from urllib.parse import urlencode

from fastapi import APIRouter, Depends, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from mtpanel.db.engine import read_session, write_tx
from mtpanel.db.enums import UserStatus
from mtpanel.db.models import Admin, User
from mtpanel.domain import billing
from mtpanel.domain import plans as plans_domain
from mtpanel.domain import users as users_domain
from mtpanel.domain.billing import PaymentFilter, PaymentRow, PeriodRow, UserNotifier
from mtpanel.domain.errors import Conflict, DomainError, NotFound, ValidationError
from mtpanel.i18n import ru
from mtpanel.timeutil import Clock, expiry_date, expiry_ts, today_msk
from mtpanel.web.deps import CurrentAdmin, DbSession, Sessionmaker, flash, render
from mtpanel.web.errors import WebError
from mtpanel.web.forms import FormErrors, field_bool, field_date, field_int, read_form
from mtpanel.web.nav import NavItem
from mtpanel.web.templating import get_env

__all__ = ["NAV", "router"]

logger = logging.getLogger("mtpanel.web.billing")

router = APIRouter()
NAV = [NavItem("Платежи", "/payments", order=18)]

# --- limits and allowlists --------------------------------------------------------------------

PAGE_SIZE: Final = 50
MAX_PAGE: Final = 100_000
MAX_SEARCH_LEN: Final = 100
FRAGMENT_PAYMENTS: Final = 5
FRAGMENT_PERIODS: Final = 6
_ID_RE: Final = re.compile(r"[0-9]{1,18}")
_PAGE_RE: Final = re.compile(r"[0-9]{1,6}")
_DAY_RE: Final = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")
_TOKEN_RE: Final = re.compile(r"[0-9]{1,12}")
_DAY_MIN: Final = date(2000, 1, 1)
_DAY_MAX: Final = date(2100, 12, 31)

METHOD_LABELS: Final = (
    ("cash", "Наличные"),
    ("transfer", "Перевод"),
    ("sbp", "СБП"),
    ("card", "Карта"),
    ("other", "Другое"),
)
SOURCE_LABELS: Final = (
    ("admin", "Администратор"),
    ("bot", "Бот"),
    ("import", "Импорт"),
)
STATUS_LABELS: Final = (
    ("verified", "Проведён"),
    ("unverified", "Не проверен"),
    ("rejected", "Отклонён"),
    ("void", "Аннулирован"),
)
STATUS_TONES: Final = {
    "verified": "success",
    "unverified": "warning",
    "rejected": "danger",
    "void": "secondary",
}
PERIOD_SOURCES: Final = {
    "admin": "Продление",
    "admin_edit": "Правка администратора",
    "bot": "Бот",
    "trial": "Пробный период",
    "import": "Импорт",
    "rollback": "Откат",
    "restore": "Восстановление из копии",
    "node_accept": "Принято с ноды",
}
_METHOD_TEXT: Final = dict(METHOD_LABELS)
_SOURCE_TEXT: Final = dict(SOURCE_LABELS)
_STATUS_TEXT: Final = dict(STATUS_LABELS)

RENEW_FIELDS: Final = frozenset(
    {
        "plan_id",
        "expires_on",
        "amount",
        "currency",
        "method",
        "paid_on",
        "no_payment",
        "enable_access",
        "confirm_past",
        "payer_note",
        "comment",
    }
)
EXPIRY_FIELDS: Final = frozenset({"expires_on", "no_expiry", "comment", "confirm_past"})
PAYMENT_FIELDS: Final = frozenset(
    {"amount", "currency", "method", "paid_on", "plan_id", "payer_note", "comment"}
)
#: domain field name -> form field name
ALIASES: Final = {"new_date": "expires_on", "amount_minor": "amount"}


# --- view models (templates never see an ORM object) ------------------------------------------


@dataclass(slots=True)
class FormState:
    """What a form needs to render: values, per-field errors, form-level errors."""

    values: dict[str, str] = field(default_factory=dict)
    errors: dict[str, str] = field(default_factory=dict)
    general: list[str] = field(default_factory=list)


@dataclass(frozen=True, slots=True)
class PlanOption:
    id: int
    label: str
    period_end: str  # ISO date counted from the form's base date, '' without a period
    price_text: str


@dataclass(frozen=True, slots=True)
class PreviewLine:
    label: str
    text: str
    tone: str  # '' | 'warning' | 'danger'


@dataclass(frozen=True, slots=True)
class PaymentView:
    id: int
    user_id: int
    username: str
    display_name: str
    user_deleted: bool
    date_text: str
    amount_text: str
    method_text: str
    source_text: str
    status: str
    status_text: str
    status_tone: str
    plan_name: str
    payer_note: str
    comment: str
    created_text: str
    verified_text: str
    void_text: str
    void_reason: str


@dataclass(frozen=True, slots=True)
class PeriodView:
    when_text: str
    source_text: str
    prev_text: str
    new_text: str
    plan_text: str | None
    base_text: str
    who: str
    comment: str
    payment_id: int | None
    rolled_back: bool


@dataclass(frozen=True, slots=True)
class LedgerQuery:
    """The validated query string of ``GET /payments``."""

    paid_from: date | None = None
    paid_to: date | None = None
    status: str = ""
    method: str = ""
    source: str = ""
    user_id: int | None = None
    q: str = ""
    page: int = 1

    @property
    def filtered(self) -> bool:
        return bool(
            self.paid_from
            or self.paid_to
            or self.status
            or self.method
            or self.source
            or self.user_id
            or self.q
        )


# --- helpers ----------------------------------------------------------------------------------


def _clock(request: Request) -> Clock:
    clock: Clock = request.app.state.clock
    return clock


def _user_not_found() -> WebError:
    return WebError(404, "Пользователь не найден.")


def _payment_not_found() -> WebError:
    return WebError(404, "Платёж не найден.")


def _user_id(user_id: str) -> int:
    if not _ID_RE.fullmatch(user_id):
        raise _user_not_found()
    return int(user_id)


def _payment_id(payment_id: str) -> int:
    if not _ID_RE.fullmatch(payment_id):
        raise _payment_not_found()
    return int(payment_id)


UserId = Annotated[int, Depends(_user_id)]
PaymentId = Annotated[int, Depends(_payment_id)]


def notifier_or_none() -> UserNotifier | None:
    """``domain.user_notices.default_notifier`` when that module exists, else ``None``.

    The module belongs to another package. Only its *absence* is tolerated: any other import
    failure is a bug and propagates. The attribute may be the notifier itself or a factory.
    """
    try:
        module = importlib.import_module("mtpanel.domain.user_notices")
    except ModuleNotFoundError as exc:
        if exc.name != "mtpanel.domain.user_notices":
            raise
        return None
    candidate: Any = getattr(module, "default_notifier", None)
    if candidate is None:
        return None
    if isinstance(candidate, UserNotifier):
        return candidate
    if callable(candidate):
        made: Any = candidate()
        if isinstance(made, UserNotifier):
            return made
    return None


def _record(errors: FormErrors, exc: DomainError, known: frozenset[str]) -> None:
    """File a domain error under its form field (ALIASES maps domain -> form field names)."""
    name = ALIASES.get(exc.field or "", exc.field)
    if name is not None and name in known:
        errors.add(name, exc.message)
    else:
        errors.general.append(exc.message)


def _day_text(day: date | str | None) -> str:
    """``05.10.2026`` for a date or an ISO day; garbage in a hand-edited row is shown as it is."""
    if day is None:
        return "—"
    if isinstance(day, str):
        try:
            parsed = date.fromisoformat(day)
        except ValueError:
            return day
        return f"{parsed:%d.%m.%Y}"
    return f"{day:%d.%m.%Y}"


def _expiry_text(expires_at: int | None) -> str:
    return ru.format_expiry_ru(expires_at)


def _actor_label(actor: str, admins: dict[int, str]) -> str:
    kind, _, ident = actor.partition(":")
    if kind == "admin" and ident.isdigit():
        return admins.get(int(ident)) or f"администратор №{ident}"
    return {
        "cli": "консоль",
        "worker": "система",
        "adminbot": "админ-бот",
        "bot": "бот",
        "node": "нода",
    }.get(kind, actor)


async def _admin_names(session: AsyncSession) -> dict[int, str]:
    return {
        int(admin_id): name
        for admin_id, name in (await session.execute(select(Admin.id, Admin.username))).all()
    }


def _payment_view(row: PaymentRow, admins: dict[int, str]) -> PaymentView:
    void_text = ""
    if row.rejected_at is not None:
        void_text = (
            f"{ru.format_dt_msk(row.rejected_at)}, {_actor_label(row.rejected_by or '', admins)}"
        )
    return PaymentView(
        id=row.id,
        user_id=row.user_id,
        username=row.username,
        display_name=row.display_name,
        user_deleted=row.user_status == UserStatus.DELETED.value,
        date_text=_day_text(row.paid_on),
        amount_text=ru.format_money_minor(row.amount_minor, row.currency),
        method_text=_METHOD_TEXT.get(row.method, row.method),
        source_text=_SOURCE_TEXT.get(row.source, row.source),
        status=row.status,
        status_text=_STATUS_TEXT.get(row.status, row.status),
        status_tone=STATUS_TONES.get(row.status, "secondary"),
        plan_name=row.plan_name or "—",
        payer_note=row.payer_note or "",
        comment=row.comment or "",
        created_text=f"{ru.format_dt_msk(row.created_at)}, {_actor_label(row.created_by, admins)}",
        verified_text=(
            f"{ru.format_dt_msk(row.verified_at)}, {_actor_label(row.verified_by or '', admins)}"
            if row.verified_at is not None
            else ""
        ),
        void_text=void_text,
        void_reason=row.reject_reason or "",
    )


def _period_view(row: PeriodRow, admins: dict[int, str]) -> PeriodView:
    plan_text = None
    if row.prev_plan_id != row.new_plan_id:
        new_name = row.new_plan_name or (f"тариф №{row.new_plan_id}" if row.new_plan_id else "—")
        old_name = row.prev_plan_name or (f"тариф №{row.prev_plan_id}" if row.prev_plan_id else "")
        plan_text = f"тариф: {old_name} → {new_name}" if old_name else f"тариф: {new_name}"
    starts = row.prev_plan_id is None and row.prev_expires_at is None
    return PeriodView(
        when_text=ru.format_dt_msk(row.created_at),
        source_text=PERIOD_SOURCES.get(row.source, row.source),
        prev_text="—" if starts else _expiry_text(row.prev_expires_at),
        new_text=_expiry_text(row.new_expires_at),
        plan_text=plan_text,
        base_text=_day_text(row.base_date) if row.base_date else "—",
        who=_actor_label(row.created_by, admins),
        comment=row.comment or "",
        payment_id=row.payment_id,
        rolled_back=row.rolled_back_at is not None,
    )


async def _live_user_row(session: AsyncSession, user_id: int, now: int) -> users_domain.UserRow:
    """The user's list row, or a 404 for an unknown, deleted or system user (like the card)."""
    flags = (
        await session.execute(select(User.is_system, User.status).where(User.id == user_id))
    ).first()
    if flags is None or flags.is_system or flags.status == UserStatus.DELETED.value:
        raise _user_not_found()
    try:
        return await users_domain.get_user_row(session, user_id, now=now)
    except NotFound as exc:
        raise _user_not_found() from exc


def _format_day_input(day: date | None) -> str:
    return "" if day is None else day.isoformat()


def _token_text(expires_at: int | None) -> str:
    return "none" if expires_at is None else str(expires_at)


def _parse_token(raw: str, errors: FormErrors) -> billing.ExpectedExpiry:
    """The ``prev_expires_at`` hidden field: absent -> no protection, ``none`` -> no expiry."""
    value = raw.strip()
    if not value:
        return billing.UNSET
    if value == "none":
        return None
    if _TOKEN_RE.fullmatch(value):
        return int(value)
    errors.general.append("Форма повреждена. Откройте страницу заново.")
    return billing.UNSET


def _method_options() -> tuple[tuple[str, str], ...]:
    return METHOD_LABELS


# --- the renewal form -------------------------------------------------------------------------


def _plan_options(suggestion: billing.RenewalSuggestion) -> list[PlanOption]:
    options: list[PlanOption] = []
    for choice in suggestion.plans:
        price = (
            ru.format_money_minor(choice.price_minor, choice.currency)
            if choice.price_minor
            else "бесплатно"
        )
        label = choice.name if choice.is_active else f"{choice.name} (отключён)"
        options.append(
            PlanOption(
                id=choice.id,
                label=f"{label} · {price}",
                period_end=_format_day_input(choice.date_from_base),
                price_text=price,
            )
        )
    return options


def _initial_renew_values(suggestion: billing.RenewalSuggestion) -> dict[str, str]:
    return {
        "plan_id": "" if suggestion.plan_id is None else str(suggestion.plan_id),
        "expires_on": _format_day_input(suggestion.new_date),
        "amount": billing.format_amount(suggestion.amount_minor),
        "currency": suggestion.currency,
        "method": suggestion.method,
        "paid_on": suggestion.paid_on.isoformat(),
        "no_payment": "1" if suggestion.no_payment_default else "",
        "enable_access": "1" if suggestion.enable_access_default else "",
        "confirm_past": "",
        "payer_note": "",
        "comment": "",
        "prev_expires_at": _token_text(suggestion.old_expires_at),
        "base": "today" if suggestion.base_is_today and suggestion.can_count_from_today else "old",
    }


def _field_date(values: dict[str, str], name: str) -> date | None:
    raw = values.get(name, "").strip()
    if not _DAY_RE.fullmatch(raw):
        return None
    try:
        return date.fromisoformat(raw)
    except ValueError:
        return None


def build_preview(
    suggestion: billing.RenewalSuggestion, values: dict[str, str]
) -> list[PreviewLine]:
    """What the renewal would do with the current form values (server-side, nothing is written)."""
    lines: list[PreviewLine] = []
    new_date = _field_date(values, "expires_on")
    plan = next((p for p in suggestion.plans if str(p.id) == values.get("plan_id", "")), None)
    old_text = _expiry_text(suggestion.old_expires_at)
    if new_date is None:
        if plan is not None and plan.kind == "free":
            lines.append(PreviewLine("Срок", f"{old_text} → бессрочно", ""))
        else:
            lines.append(PreviewLine("Срок", "дата не указана или записана неверно", "danger"))
    else:
        text = f"{old_text} → действует до {ru.format_expiry_ru(expiry_ts(new_date))}"
        lines.append(PreviewLine("Срок", text, ""))
        if new_date <= suggestion.today:
            lines.append(
                PreviewLine(
                    "Внимание",
                    "Новая дата не позже сегодняшней: доступ будет закрыт сразу. "
                    "Нужно подтверждение.",
                    "warning",
                )
            )
        if (
            suggestion.old_expires_at is not None
            and expiry_ts(new_date) < suggestion.old_expires_at
        ):
            lines.append(
                PreviewLine(
                    "Внимание",
                    "Новая дата раньше текущего срока: продление не сокращает срок "
                    "(используйте «Изменить срок»).",
                    "danger",
                )
            )
    if plan is not None and plan.id != suggestion.plan_id:
        current = suggestion.plan_name or "не назначен"
        lines.append(PreviewLine("Тариф", f"{current} → {plan.name}", ""))
    elif plan is not None:
        lines.append(PreviewLine("Тариф", plan.name, ""))
    if values.get("no_payment") == "1":
        lines.append(PreviewLine("Платёж", "не записывается (без оплаты)", ""))
    else:
        try:
            minor = billing.parse_amount(values.get("amount", ""))
        except ValidationError as exc:
            lines.append(PreviewLine("Платёж", exc.message, "danger"))
        else:
            method = _METHOD_TEXT.get(values.get("method", ""), values.get("method", ""))
            paid = _day_text(_field_date(values, "paid_on"))
            lines.append(
                PreviewLine("Платёж", f"{ru.format_money_minor(minor)}, {method}, {paid}", "")
            )
    if suggestion.can_enable_access:
        lines.append(
            PreviewLine(
                "Доступ",
                "будет включён" if values.get("enable_access") == "1" else "останется отключённым",
                "" if values.get("enable_access") == "1" else "warning",
            )
        )
    if suggestion.old_expires_at is not None:
        lines.append(
            PreviewLine("Напоминания", "ожидающие сообщения о прежнем сроке будут отменены", "")
        )
    return lines


async def _renew_page(
    request: Request,
    session: AsyncSession,
    user_id: int,
    *,
    plan_id: int | None = None,
    from_today: bool = False,
    form: FormState | None = None,
    preview: bool = False,
    status_code: int = 200,
) -> Response:
    clock = _clock(request)
    now = clock.now()
    row = await _live_user_row(session, user_id, now)
    try:
        suggestion = await billing.suggest_renewal(
            session, user_id, clock=clock, plan_id=plan_id, from_today=from_today
        )
    except DomainError as exc:
        raise _user_not_found() from exc
    if form is None:
        form = FormState(values=_initial_renew_values(suggestion))
    values = form.values
    base_href = f"/users/{user_id}/renew"
    plan_query = {"plan": values.get("plan_id", "")} if values.get("plan_id") else {}
    today_href = f"{base_href}?{urlencode({**plan_query, 'from': 'today'})}"
    old_href = f"{base_href}?{urlencode(plan_query)}" if plan_query else base_href
    date_in_values = _field_date(values, "expires_on")
    confirm_needed = bool(
        values.get("confirm_past") == "1"
        or "confirm_past" in form.errors
        or (date_in_values is not None and date_in_values <= suggestion.today)
    )
    return render(
        request,
        "billing/renew.html",
        {
            "row": row,
            "s": suggestion,
            "form": form,
            "values": values,
            "plan_options": _plan_options(suggestion),
            "methods": _method_options(),
            "preview": build_preview(suggestion, values),
            "show_preview": preview or not form.errors,
            "today_href": today_href if suggestion.can_count_from_today else "",
            "old_href": old_href if suggestion.can_count_from_today else "",
            "base_is_today": values.get("base") == "today",
            "confirm_needed": confirm_needed,
            "old_expiry_text": _expiry_text(suggestion.old_expires_at),
            "price_hint": (
                ru.format_money_minor(suggestion.amount_minor) if suggestion.amount_minor else ""
            ),
            "notifier_active": notifier_or_none() is not None,
        },
        status_code=status_code,
    )


def _query_int(raw: str) -> int | None:
    return int(raw) if _ID_RE.fullmatch(raw) and int(raw) <= 2**62 else None


@router.get("/users/{user_id}/renew")
async def renew_form(
    request: Request, user_id: UserId, admin: CurrentAdmin, db: DbSession
) -> Response:
    plan = _query_int(request.query_params.get("plan", ""))
    from_today = request.query_params.get("from", "") == "today"
    return await _renew_page(request, db, user_id, plan_id=plan, from_today=from_today)


@router.post("/users/{user_id}/renew")
async def renew_submit(
    request: Request, user_id: UserId, admin: CurrentAdmin, sm: Sessionmaker
) -> Response:
    form = await read_form(request)
    errors = FormErrors()
    clock = _clock(request)
    today = today_msk(clock)
    gift = field_bool(form, "no_payment")
    plan_id = field_int(form, "plan_id", errors, label="Тариф", minimum=1)
    new_date = field_date(form, "expires_on", errors, label="Новый срок", required=False)
    paid_on = field_date(form, "paid_on", errors, label="Дата оплаты", required=False)
    token = _parse_token(form.get("prev_expires_at", ""), errors)
    amount: int | None = None
    if not gift:
        try:
            amount = billing.parse_amount(form.get("amount", ""), field="amount")
        except ValidationError as exc:
            errors.add("amount", exc.message)
    values = {
        **{name: form.get(name, "") for name in RENEW_FIELDS},
        "no_payment": "1" if gift else "",
        "enable_access": "1" if field_bool(form, "enable_access") else "",
        "confirm_past": "1" if field_bool(form, "confirm_past") else "",
        "prev_expires_at": form.get("prev_expires_at", ""),
        "base": "today" if form.get("base") == "today" else "old",
    }
    intent = form.get("intent", "save")
    status = 422
    if intent == "preview":
        state = FormState(values=values, errors=dict(errors.fields), general=list(errors.general))
        async with read_session(sm) as session:
            return await _renew_page(
                request, session, user_id, plan_id=plan_id, form=state, preview=True
            )
    result: billing.RenewalResult | None = None
    if not errors and plan_id is not None:
        try:
            async with write_tx(sm) as session:
                await _live_user_row(session, user_id, clock.now())
                result = await billing.renew(
                    session,
                    user_id,
                    plan_id=plan_id,
                    new_date=new_date,
                    amount_minor=amount,
                    method=form.get("method", ""),
                    paid_on=paid_on,
                    enable_access=field_bool(form, "enable_access"),
                    payer_note=form.get("payer_note", ""),
                    comment=form.get("comment", ""),
                    no_payment=gift,
                    confirm_past=field_bool(form, "confirm_past"),
                    currency=form.get("currency", billing.DEFAULT_CURRENCY),
                    base_date=today if form.get("base") == "today" else None,
                    expected_prev_expires_at=token,
                    actor=admin.actor,
                    clock=clock,
                    notifier=notifier_or_none(),
                )
        except DomainError as exc:
            _record(errors, exc, RENEW_FIELDS)
            status = 409 if isinstance(exc, Conflict) else 422
    if result is None:
        state = FormState(values=values, errors=dict(errors.fields), general=list(errors.general))
        async with read_session(sm) as session:
            return await _renew_page(
                request, session, user_id, plan_id=plan_id, form=state, status_code=status
            )
    until = (
        "бессрочно"
        if result.new_expires_at is None
        else f"действует до {ru.format_expiry_ru(result.new_expires_at)}"
    )
    parts = [f"Продлено: {result.username}, {until}."]
    if result.access_enabled:
        parts.append("Доступ включён.")
    if result.cancelled_notifications:
        parts.append(f"Отменено напоминаний: {result.cancelled_notifications}.")
    flash(request, " ".join(parts))
    return RedirectResponse(f"/users/{user_id}", status_code=303)


# --- the expiry form --------------------------------------------------------------------------


async def _expiry_page(
    request: Request,
    session: AsyncSession,
    user_id: int,
    *,
    form: FormState | None = None,
    normalize_error: list[str] | None = None,
    status_code: int = 200,
) -> Response:
    clock = _clock(request)
    now = clock.now()
    row = await _live_user_row(session, user_id, now)
    today = today_msk(clock)
    if form is None:
        form = FormState(
            values={
                "expires_on": (
                    "" if row.expires_at is None else expiry_date(row.expires_at).isoformat()
                ),
                "no_expiry": "",
                "comment": "",
                "confirm_past": "",
                "prev_expires_at": _token_text(row.expires_at),
            }
        )
    typed = _field_date(form.values, "expires_on")
    confirm_needed = bool(
        form.values.get("confirm_past") == "1"
        or "confirm_past" in form.errors
        or (typed is not None and typed <= today)
    )
    can_normalize = bool(row.expiry_nonstandard and row.expires_at is not None)
    if normalize_error and not can_normalize:
        # the normalisation card is not on the page (nothing to normalise): show the refusal on top
        form.general.extend(normalize_error)
        normalize_error = []
    return render(
        request,
        "billing/expiry.html",
        {
            "row": row,
            "form": form,
            "values": form.values,
            "old_expiry_text": _expiry_text(row.expires_at),
            "confirm_needed": confirm_needed,
            "can_normalize": can_normalize,
            "normalized_text": (
                ru.format_expiry_ru(expiry_ts(expiry_date(row.expires_at)))
                if can_normalize and row.expires_at is not None
                else ""
            ),
            "normalize_errors": normalize_error or [],
        },
        status_code=status_code,
    )


@router.get("/users/{user_id}/expiry")
async def expiry_form(
    request: Request, user_id: UserId, admin: CurrentAdmin, db: DbSession
) -> Response:
    return await _expiry_page(request, db, user_id)


@router.post("/users/{user_id}/expiry/change")
async def expiry_change(
    request: Request, user_id: UserId, admin: CurrentAdmin, sm: Sessionmaker
) -> Response:
    form = await read_form(request)
    errors = FormErrors()
    clock = _clock(request)
    no_expiry = field_bool(form, "no_expiry")
    new_date = field_date(form, "expires_on", errors, label="Новый срок", required=False)
    if not errors and new_date is None and not no_expiry:
        errors.add("expires_on", "Укажите дату или отметьте «Бессрочно».")
    if not errors and new_date is not None and no_expiry:
        errors.add("no_expiry", "Выберите одно: дату или «Бессрочно».")
    token = _parse_token(form.get("prev_expires_at", ""), errors)
    change: billing.ExpiryChange | None = None
    status = 422
    if not errors:
        try:
            async with write_tx(sm) as session:
                await _live_user_row(session, user_id, clock.now())
                change = await billing.change_expiry(
                    session,
                    user_id,
                    new_date=None if no_expiry else new_date,
                    comment=form.get("comment", ""),
                    confirm_past=field_bool(form, "confirm_past"),
                    expected_prev_expires_at=token,
                    actor=admin.actor,
                    clock=clock,
                )
        except DomainError as exc:
            _record(errors, exc, EXPIRY_FIELDS)
            status = 409 if isinstance(exc, Conflict) else 422
    if change is None:
        state = FormState(
            values={
                "expires_on": form.get("expires_on", ""),
                "no_expiry": "1" if no_expiry else "",
                "comment": form.get("comment", ""),
                "confirm_past": "1" if field_bool(form, "confirm_past") else "",
                "prev_expires_at": form.get("prev_expires_at", ""),
            },
            errors=dict(errors.fields),
            general=list(errors.general),
        )
        async with read_session(sm) as session:
            return await _expiry_page(request, session, user_id, form=state, status_code=status)
    if not change.changed:
        flash(request, "Срок не изменился: указана та же дата.", "info")
    else:
        until = (
            "бессрочно"
            if change.new_expires_at is None
            else f"действует до {ru.format_expiry_ru(change.new_expires_at)}"
        )
        flash(request, f"Срок обновлён: {change.username}, {until}.")
    return RedirectResponse(f"/users/{user_id}", status_code=303)


@router.post("/users/{user_id}/expiry/normalize")
async def expiry_normalize(
    request: Request, user_id: UserId, admin: CurrentAdmin, sm: Sessionmaker
) -> Response:
    form = await read_form(request)
    clock = _clock(request)
    problems: list[str] = []
    change: billing.ExpiryChange | None = None
    status = 422
    try:
        async with write_tx(sm) as session:
            await _live_user_row(session, user_id, clock.now())
            change = await billing.normalize_expiry(
                session,
                user_id,
                comment=form.get("normalize_comment", ""),
                actor=admin.actor,
                clock=clock,
            )
    except DomainError as exc:
        problems.append(exc.message)
        status = 409 if isinstance(exc, Conflict) else 422
    if change is None:
        async with read_session(sm) as session:
            return await _expiry_page(
                request, session, user_id, normalize_error=problems, status_code=status
            )
    flash(
        request,
        f"Срок приведён к 23:59 МСК: {change.username}, "
        f"действует до {ru.format_expiry_ru(change.new_expires_at)}.",
    )
    return RedirectResponse(f"/users/{user_id}", status_code=303)


# --- a payment without a renewal --------------------------------------------------------------


async def _payment_new_page(
    request: Request,
    session: AsyncSession,
    user_id: int,
    *,
    form: FormState | None = None,
    status_code: int = 200,
) -> Response:
    clock = _clock(request)
    row = await _live_user_row(session, user_id, clock.now())
    plans = [p for p in await plans_domain.list_plans(session) if not p.is_system]
    if form is None:
        form = FormState(
            values={
                "amount": "",
                "currency": billing.DEFAULT_CURRENCY,
                "method": billing.DEFAULT_METHOD,
                "paid_on": today_msk(clock).isoformat(),
                "plan_id": "",
                "payer_note": "",
                "comment": "",
            }
        )
    return render(
        request,
        "billing/payment_new.html",
        {
            "row": row,
            "form": form,
            "values": form.values,
            "methods": _method_options(),
            "plan_options": [("", "Не указывать")] + [(str(p.id), p.name) for p in plans],
            "old_expiry_text": _expiry_text(row.expires_at),
        },
        status_code=status_code,
    )


@router.get("/users/{user_id}/payments/new")
async def payment_new_form(
    request: Request, user_id: UserId, admin: CurrentAdmin, db: DbSession
) -> Response:
    return await _payment_new_page(request, db, user_id)


@router.post("/users/{user_id}/payments/new")
async def payment_new_submit(
    request: Request, user_id: UserId, admin: CurrentAdmin, sm: Sessionmaker
) -> Response:
    form = await read_form(request)
    errors = FormErrors()
    clock = _clock(request)
    plan_id = field_int(form, "plan_id", errors, label="Тариф", required=False, minimum=1)
    paid_on = field_date(form, "paid_on", errors, label="Дата оплаты", required=False)
    amount: int | None = None
    try:
        amount = billing.parse_amount(form.get("amount", ""), field="amount")
    except ValidationError as exc:
        errors.add("amount", exc.message)
    row: PaymentRow | None = None
    if not errors and amount is not None:
        try:
            async with write_tx(sm) as session:
                await _live_user_row(session, user_id, clock.now())
                row = await billing.record_payment(
                    session,
                    user_id,
                    amount_minor=amount,
                    method=form.get("method", ""),
                    paid_on=paid_on,
                    plan_id=plan_id,
                    payer_note=form.get("payer_note", ""),
                    comment=form.get("comment", ""),
                    currency=form.get("currency", billing.DEFAULT_CURRENCY),
                    actor=admin.actor,
                    clock=clock,
                )
        except DomainError as exc:
            _record(errors, exc, PAYMENT_FIELDS)
    if row is None:
        state = FormState(
            values={name: form.get(name, "") for name in PAYMENT_FIELDS},
            errors=dict(errors.fields),
            general=list(errors.general),
        )
        async with read_session(sm) as session:
            return await _payment_new_page(request, session, user_id, form=state, status_code=422)
    flash(
        request,
        f"Платёж записан: {ru.format_money_minor(row.amount_minor, row.currency)}. "
        "Срок пользователя не менялся.",
    )
    return RedirectResponse(f"/users/{user_id}", status_code=303)


# --- the card fragment ------------------------------------------------------------------------


@router.get("/users/{user_id}/billing")
async def user_billing_fragment(
    request: Request, user_id: UserId, admin: CurrentAdmin, db: DbSession
) -> Response:
    """The "Платежи и сроки" block of the user card (loaded lazily, not a page)."""
    now = _clock(request).now()
    row = await _live_user_row(db, user_id, now)
    summary = await billing.user_payment_summary(db, user_id, now=now, recent=FRAGMENT_PAYMENTS)
    periods = await billing.list_subscription_periods(db, user_id, limit=FRAGMENT_PERIODS)
    admins = await _admin_names(db)
    body = (
        get_env()
        .get_template("billing/_fragment.html")
        .render(
            {
                "user_id": user_id,
                "row": row,
                "expiry_text": _expiry_text(summary.expires_at),
                "days_text": (
                    ru.days_left_text(summary.expires_at, now)
                    if summary.expires_at is not None
                    else ""
                ),
                "summary": summary,
                "last_paid_text": _day_text(summary.last_paid_on) if summary.last_paid_on else "",
                "payments": [_payment_view(p, admins) for p in summary.recent],
                "periods": [_period_view(p, admins) for p in periods],
                "periods_limit": FRAGMENT_PERIODS,
            }
        )
    )
    return HTMLResponse(body)


# --- the ledger -------------------------------------------------------------------------------


def _clamp_day(raw: str) -> date | None:
    if not _DAY_RE.fullmatch(raw):
        return None
    try:
        day = date.fromisoformat(raw)
    except ValueError:
        return None
    return day if _DAY_MIN <= day <= _DAY_MAX else None


def _printable(value: str, limit: int) -> str:
    return "".join(ch for ch in value if ch.isprintable()).strip()[:limit]


def parse_ledger_query(params: Any) -> LedgerQuery:
    """Validate and clamp the query string; anything unexpected is dropped."""
    status = params.get("status", "")
    method = params.get("method", "")
    source = params.get("source", "")
    user_id = _query_int(params.get("user", ""))
    page_raw = params.get("page", "")
    page = int(page_raw) if _PAGE_RE.fullmatch(page_raw) else 1
    return LedgerQuery(
        paid_from=_clamp_day(params.get("from", "")),
        paid_to=_clamp_day(params.get("to", "")),
        status=status if status in _STATUS_TEXT else "",
        method=method if method in _METHOD_TEXT else "",
        source=source if source in _SOURCE_TEXT else "",
        user_id=user_id if user_id else None,
        q=_printable(params.get("q", ""), MAX_SEARCH_LEN),
        page=min(max(page, 1), MAX_PAGE),
    )


def _ledger_params(query: LedgerQuery, **override: str | None) -> dict[str, str]:
    params: dict[str, str] = {}
    if query.paid_from:
        params["from"] = query.paid_from.isoformat()
    if query.paid_to:
        params["to"] = query.paid_to.isoformat()
    for key, value in (
        ("status", query.status),
        ("method", query.method),
        ("source", query.source),
        ("q", query.q),
    ):
        if value:
            params[key] = value
    if query.user_id:
        params["user"] = str(query.user_id)
    for key, replacement in override.items():
        if replacement:
            params[key] = replacement
        else:
            params.pop(key, None)
    return params


def _ledger_href(params: dict[str, str]) -> str:
    return "/payments" + (f"?{urlencode(params)}" if params else "")


def _quick_periods(today: date) -> list[tuple[str, str, str]]:
    first_this = today.replace(day=1)
    last_prev = first_this - timedelta(days=1)
    return [
        ("Этот месяц", first_this.isoformat(), today.isoformat()),
        ("Прошлый месяц", last_prev.replace(day=1).isoformat(), last_prev.isoformat()),
        ("30 дней", (today - timedelta(days=29)).isoformat(), today.isoformat()),
    ]


async def _fetch_ledger(session: AsyncSession, query: LedgerQuery) -> tuple[Any, int, str | None]:
    """The requested page (or the last one when beyond the end) and a note about dropped input."""
    note: str | None = None
    paid_from, paid_to = query.paid_from, query.paid_to
    if paid_from and paid_to and paid_from > paid_to:
        note = "Начало периода позже конца: период не применён."
        paid_from = paid_to = None
    flt = PaymentFilter(
        paid_from=paid_from,
        paid_to=paid_to,
        status=query.status or None,
        method=query.method or None,
        source=query.source or None,
        user_id=query.user_id,
        q=query.q or None,
    )
    page_no = query.page
    page = await billing.list_payments(session, filters=flt, page=page_no, per_page=PAGE_SIZE)
    if page_no > 1 and not page.items and page.total > 0:
        page_no = -(-page.total // PAGE_SIZE)
        page = await billing.list_payments(session, filters=flt, page=page_no, per_page=PAGE_SIZE)
    return page, page_no, note


@router.get("/payments")
async def ledger(request: Request, admin: CurrentAdmin, db: DbSession) -> Response:
    clock = _clock(request)
    today = today_msk(clock)
    query = parse_ledger_query(request.query_params)
    page, page_no, note = await _fetch_ledger(db, query)
    admins = await _admin_names(db)
    items = [_payment_view(p, admins) for p in page.items]
    user_label = ""
    if query.user_id is not None:
        found = (
            await db.execute(
                select(User.username, User.display_name).where(User.id == query.user_id)
            )
        ).first()
        user_label = (
            f"{found.display_name} ({found.username})"
            if found
            else f"пользователь №{query.user_id}"
        )
    pages = max(1, -(-page.total // PAGE_SIZE))
    return render(
        request,
        "billing/ledger.html",
        {
            "items": items,
            "total": page.total,
            "page": page_no,
            "pages": pages,
            "first": page.offset + 1 if items else 0,
            "last": page.offset + len(items),
            "query": query,
            "note": note,
            "status_options": [("", "Любой статус"), *STATUS_LABELS],
            "method_options": [("", "Любой способ"), *METHOD_LABELS],
            "source_options": [("", "Любой источник"), *SOURCE_LABELS],
            "quick_periods": [
                (
                    label,
                    _ledger_href(_ledger_params(query, **{"from": start, "to": end, "page": None})),
                )
                for label, start, end in _quick_periods(today)
            ],
            "reset_href": _ledger_href({"user": str(query.user_id)})
            if query.user_id
            else "/payments",
            "clear_user_href": _ledger_href(_ledger_params(query, user=None, page=None)),
            "user_label": user_label,
            "page_size": PAGE_SIZE,
        },
    )


# --- one payment ------------------------------------------------------------------------------


async def _payment_page(
    request: Request,
    session: AsyncSession,
    payment_id: int,
    *,
    void_form: FormState | None = None,
    status_code: int = 200,
) -> Response:
    try:
        payment = await billing.get_payment(session, payment_id)
    except NotFound as exc:
        raise _payment_not_found() from exc
    period = await billing.get_payment_period(session, payment_id)
    in_force = await billing.term_in_force(session, period)
    admins = await _admin_names(session)
    deleted = payment.user_status == UserStatus.DELETED.value
    return render(
        request,
        "billing/payment.html",
        {
            "p": _payment_view(payment, admins),
            "period": _period_view(period, admins) if period is not None else None,
            "in_force": in_force,
            "can_void": payment.status == "verified",
            "void_form": void_form or FormState(values={"comment": ""}),
            "user_href": "" if deleted else f"/users/{payment.user_id}",
            "ledger_href": f"/payments?user={payment.user_id}",
        },
        status_code=status_code,
    )


@router.get("/payments/{payment_id}")
async def payment_card(
    request: Request, payment_id: PaymentId, admin: CurrentAdmin, db: DbSession
) -> Response:
    return await _payment_page(request, db, payment_id)


@router.post("/payments/{payment_id}/void")
async def payment_void(
    request: Request, payment_id: PaymentId, admin: CurrentAdmin, sm: Sessionmaker
) -> Response:
    form = await read_form(request)
    errors = FormErrors()
    result: billing.VoidResult | None = None
    status = 422
    try:
        async with write_tx(sm) as session:
            result = await billing.void_payment(
                session,
                payment_id,
                comment=form.get("comment", ""),
                actor=admin.actor,
                clock=_clock(request),
            )
    except NotFound as exc:
        raise _payment_not_found() from exc
    except DomainError as exc:
        name = exc.field if exc.field == "comment" else None
        if name is None:
            errors.general.append(exc.message)
        else:
            errors.add("comment", exc.message)
        status = 409 if isinstance(exc, Conflict) else 422
    if result is None:
        state = FormState(
            values={"comment": form.get("comment", "")},
            errors=dict(errors.fields),
            general=list(errors.general),
        )
        async with read_session(sm) as session:
            return await _payment_page(
                request, session, payment_id, void_form=state, status_code=status
            )
    flash(request, result.message, "warning" if result.period_in_force else "success")
    return RedirectResponse(f"/payments/{payment_id}", status_code=303)
