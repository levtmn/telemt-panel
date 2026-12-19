"""Billing: renewals, expiry edits and the payment ledger (design 7.1-7.5).

Every mutator takes the caller's ``AsyncSession`` first (the caller owns ``write_tx`` and commits),
keyword-only ``actor`` and ``clock``, writes exactly one audit row, and re-reads the user from the
database inside the transaction, so a stale form can never act on a stale object. Failures are
:class:`~mtpanel.domain.errors.DomainError` subclasses with Russian messages.

What :func:`renew` does (design 7.3, one transaction)
-----------------------------------------------------
1. ``payments`` row (``verified``, source ``admin``), or none in the *no payment / gift* variant;
2. ``subscription_periods`` row (``source='admin'``: previous and new plan and expiry,
   ``base_date``, ``payment_id``);
3. ``users``: ``expires_at``, ``plan_id``, ``expiry_nonstandard = 0``; with ``enable_access`` on a
   disabled user also ``status = 'active'`` and ``disabled_reason = NULL``; ``rev`` moves **once**
   through :func:`mtpanel.domain.users._bump`, so the rev rules stay in one place;
4. pending notifications with ``ref_expires_at`` = the old expiry (reminders, ``exp:``) are
   ``cancelled``;
5. ``notifier.renewed(...)`` (the ``user.renewed`` message);
6. one ``user.renew`` audit row.

All checks run **before** the first write, and the writes run inside a SAVEPOINT: a refusal leaves
the session untouched and a failure in the middle (the notifier included) leaves nothing behind
even when the caller catches the exception and goes on using the transaction.

Decisions where the design is silent (the safer option was taken)
-----------------------------------------------------------------
* **Double submit.** The form sends the expiry it was built on (``expected_prev_expires_at``). If
  the user's expiry moved meanwhile, the renewal is a :class:`Conflict`. Callers
  without the token are still protected: repeating the same renewal "changes nothing" and is
  refused, so a second payment row is never written.
* **A renewal never shortens the term.** A new date before the current expiry is refused (use
  :func:`change_expiry`, which is explicit about it). A new date that is not after today needs the
  confirmation ``confirm_past`` (design 7.3), also when it is later than the old, long lapsed date.
* **No expiry** (``new_date=None``) is possible only on a ``free`` plan (design 7.2). The system
  plan 'Импорт (не назначен)' is never assignable: the admin must pick a real plan (design 7.3).
  The user's current plan may be renewed even after it was deactivated (existing users keep it,
  as in :func:`mtpanel.domain.users.set_plan`); any other plan must be active.
* **Payment dates.** ``paid_on`` cannot be in the future (Moscow date) or before 2000.
* **Amounts** are minor units, ``0 <= amount <= MAX_AMOUNT_MINOR``; the only currency is RUB.
* **A failing notifier aborts the renewal** (design 7.3: step 5 is part of the transaction).
  The implementation finds the row of this renewal as the user's newest ``subscription_periods``
  row (already flushed); ``RenewalResult.period_id`` carries the same id for the ``ren:{period_id}``
  dedup key.
* **Audit.** Payment events are recorded on the *user* (``entity_type='user'``, the payment id in
  the diff), so they show up in the user's card and in the audit log with a link to the card.
* **Voiding** a payment changes the ledger only. It never touches the term (see
  :func:`void_payment`); the result says whether the term granted by the payment is still in
  force. The schema has no ``void_*`` columns, so for status ``void`` the ``rejected_at`` /
  ``rejected_by`` / ``reject_reason`` columns hold when, by whom and why.
* **No revenue reports** (user decision): no query here sums amounts.
* **Cancelling reminders is belt and braces.** The sender's pre-send check (design 8.4) cancels a
  notification whose ``ref_expires_at`` no longer matches; cancelling at renewal time makes the
  outbox honest at once and shows the reason.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import date, datetime
from typing import Any, Final, Protocol, runtime_checkable

from sqlalchemy import ColumnElement, func, select, update
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import aliased

from mtpanel.db.enums import (
    DisabledReason,
    NotificationStatus,
    PaymentMethod,
    PaymentSource,
    PaymentStatus,
    PeriodSource,
    PlanKind,
    UserStatus,
)
from mtpanel.db.models import Notification, Payment, Plan, SubscriptionPeriod, User
from mtpanel.db.seed import IMPORT_PLAN_CODE
from mtpanel.domain import audit
from mtpanel.domain import plans as plans_domain
from mtpanel.domain import trials as trials_domain
from mtpanel.domain import users as users_domain
from mtpanel.domain.errors import (
    Conflict,
    NotFound,
    ValidationError,
    check_bool,
    clean_text,
    is_row_id,
)
from mtpanel.domain.users import (
    Page,
    _bump,
    _expiry_ts_of,
    _fold_sql,
    _install_sql_functions,
    _like_contains,
    _load_editable,
    _period_row,
)
from mtpanel.timeutil import Clock, add_period, days_left, expiry_date, expiry_ts, today_msk

__all__ = [
    "AMOUNT_MAX_MAJOR",
    "DEFAULT_CURRENCY",
    "DEFAULT_METHOD",
    "MAX_AMOUNT_MINOR",
    "MAX_PAGE_SIZE",
    "SUPPORTED_CURRENCIES",
    "UNSET",
    "ExpectedExpiry",
    "ExpiryChange",
    "PaymentFilter",
    "PaymentRow",
    "PaymentSummary",
    "PeriodRow",
    "PlanChoice",
    "RenewalResult",
    "RenewalSuggestion",
    "UserNotifier",
    "VoidResult",
    "change_expiry",
    "format_amount",
    "get_payment",
    "get_payment_period",
    "list_payments",
    "list_subscription_periods",
    "normalize_expiry",
    "parse_amount",
    "record_payment",
    "renew",
    "suggest_renewal",
    "term_in_force",
    "user_payment_summary",
    "void_payment",
]

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

#: The only accepted currency for now (the column and the form field exist for later).
SUPPORTED_CURRENCIES: Final = ("RUB",)
DEFAULT_CURRENCY: Final = "RUB"
DEFAULT_METHOD: Final = PaymentMethod.CASH.value

#: Largest amount in whole currency units, and the same in minor units (kopecks).
AMOUNT_MAX_MAJOR: Final = 10_000_000
MAX_AMOUNT_MINOR: Final = AMOUNT_MAX_MAJOR * 100

#: Upper bound of ``list_payments(per_page=...)``.
MAX_PAGE_SIZE: Final = 200
_MAX_PAGE_NUMBER: Final = 1_000_000
_MAX_PERIODS: Final = 500
_MAX_QUERY_LEN: Final = 100

_COMMENT_MAX: Final = 500
_PAYER_NOTE_MAX: Final = 200
_PAID_ON_MIN: Final = date(2000, 1, 1)

# ASCII digits only (``\d`` would take Arabic-Indic digits too); optional thousands groups of
# exactly three digits separated by a space, NBSP or narrow NBSP; at most two fraction digits.
_AMOUNT_RE: Final = re.compile(
    r"(?P<whole>[0-9]+|[0-9]{1,3}(?:[   ][0-9]{3})+)(?:[.,](?P<frac>[0-9]{1,2}))?"
)

_ALL_METHODS: Final = tuple(member.value for member in PaymentMethod)
_ALL_SOURCES: Final = tuple(member.value for member in PaymentSource)
_ALL_STATUSES: Final = tuple(member.value for member in PaymentStatus)

_NO_PAYMENT_NOTE: Final = "Без оплаты"
_CANCEL_RENEWED: Final = "the expiry date changed (renewal)"
_CANCEL_EDITED: Final = "the expiry date changed (edit)"


class _Unset:
    """The type of :data:`UNSET`."""

    __slots__ = ()

    def __repr__(self) -> str:
        return "UNSET"


#: "No expectation about the user's current expiry" (the default of ``expected_prev_expires_at``).
UNSET: Final = _Unset()
type ExpectedExpiry = int | _Unset | None


@runtime_checkable
class UserNotifier(Protocol):
    """Sends the ``user.renewed`` message; implemented by another package.

    ``renewed`` runs inside the renewal's transaction, after the ``subscription_periods`` row was
    flushed. That row is the user's newest ``subscription_periods`` row (its id is the
    ``ren:{period_id}`` dedup key). ``new_expires_at`` is ``None`` for a plan without expiry. The
    implementation only queues an outbox row (``domain.outbox.enqueue``); it never sends.
    """

    async def renewed(
        self, session: AsyncSession, user: User, new_expires_at: int | None, now: int
    ) -> None: ...


# ---------------------------------------------------------------------------
# Value objects
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class PlanChoice:
    """One tariff offered by the renewal form.

    ``date_from_base`` is the expiry date this plan would give if counted from the suggestion's
    base date (``None`` for a plan without a period).
    """

    id: int
    name: str
    kind: str
    price_minor: int
    currency: str
    period_unit: str | None
    period_count: int | None
    is_active: bool
    is_current: bool
    date_from_base: date | None


@dataclass(frozen=True, slots=True)
class RenewalSuggestion:
    """The prefill of the renewal form (design 7.3).

    * ``plan_id`` is the plan the form starts with: the current one, or ``None`` when the user
      sits on 'Импорт (не назначен)' (``requires_plan_choice``; no date or price can be proposed);
    * ``base_date`` is the date the term is counted from: the old expiry date, or today when
      there is no old date or ``from_today`` was asked for a lapsed one (``base_is_today``);
    * ``new_date`` is ``add_period(base_date, plan period)``, ``None`` without a period;
      ``alt_new_date`` is the same counted from today, offered as the "считать от сегодня" hint
      when the old date is in the past (``can_count_from_today``);
    * ``enable_access_default`` follows ``disabled_reason``: ``payment_rejected`` ticked,
      ``admin`` / ``abuse`` not; ``can_enable_access`` is true for disabled users only.
    """

    user_id: int
    username: str
    display_name: str
    status: str
    disabled_reason: str | None
    plan_id: int | None
    plan_name: str | None
    plan_kind: str | None
    requires_plan_choice: bool
    old_expires_at: int | None
    old_expiry_nonstandard: bool
    old_date: date | None
    today: date
    base_date: date
    base_is_today: bool
    can_count_from_today: bool
    new_date: date | None
    alt_new_date: date | None
    amount_minor: int
    currency: str
    method: str
    paid_on: date
    no_payment_default: bool
    can_enable_access: bool
    enable_access_default: bool
    plans: tuple[PlanChoice, ...]


@dataclass(frozen=True, slots=True)
class RenewalResult:
    """What :func:`renew` did. ``payment_id`` is ``None`` in the no-payment variant."""

    user_id: int
    username: str
    payment_id: int | None
    period_id: int
    plan_id: int
    prev_expires_at: int | None
    new_expires_at: int | None
    access_enabled: bool
    cancelled_notifications: int
    rev: int


@dataclass(frozen=True, slots=True)
class ExpiryChange:
    """What :func:`change_expiry` / :func:`normalize_expiry` did.

    ``changed`` is false when the request asked for what the user already had (nothing was written).
    """

    user_id: int
    username: str
    changed: bool
    period_id: int | None
    prev_expires_at: int | None
    new_expires_at: int | None
    cancelled_notifications: int
    rev: int


@dataclass(frozen=True, slots=True)
class PaymentRow:
    """A ledger entry with the user's and the plan's names. ``paid_on`` is the stored ISO day."""

    id: int
    user_id: int
    username: str
    display_name: str
    user_status: str
    amount_minor: int
    currency: str
    method: str
    paid_on: str
    source: str
    status: str
    plan_id: int | None
    plan_name: str | None
    verified_at: int | None
    verified_by: str | None
    rejected_at: int | None
    rejected_by: str | None
    reject_reason: str | None
    payer_note: str | None
    comment: str | None
    created_at: int
    created_by: str


@dataclass(frozen=True, slots=True)
class PeriodRow:
    """One step of a user's subscription history, with plan names."""

    id: int
    user_id: int
    source: str
    prev_plan_id: int | None
    new_plan_id: int | None
    prev_plan_name: str | None
    new_plan_name: str | None
    prev_expires_at: int | None
    new_expires_at: int | None
    base_date: str | None
    payment_id: int | None
    comment: str | None
    created_at: int
    created_by: str
    rolled_back_at: int | None
    rolled_back_by: str | None
    rollback_reason: str | None


@dataclass(frozen=True, slots=True)
class PaymentFilter:
    """Ledger filters (all optional, combined with AND).

    ``paid_from`` / ``paid_to`` are inclusive Moscow days of ``paid_on``; ``q`` is a
    case-insensitive substring of the user name or display name; ``user_id`` an exact user.
    """

    paid_from: date | None = None
    paid_to: date | None = None
    status: str | None = None
    method: str | None = None
    source: str | None = None
    user_id: int | None = None
    q: str | None = None


@dataclass(frozen=True, slots=True)
class PaymentSummary:
    """The billing block of the user card: no sums, only facts (there are no revenue reports)."""

    user_id: int
    status: str
    plan_name: str | None
    expires_at: int | None
    expiry_nonstandard: bool
    days_left: int | None
    verified_count: int
    last_paid_on: str | None
    recent: list[PaymentRow]


@dataclass(frozen=True, slots=True)
class VoidResult:
    """Result of :func:`void_payment`.

    ``period_in_force`` is true when a linked subscription period (not rolled back) is still the
    user's current term, i.e. voiding the payment did **not** end the access it paid for.
    ``message`` is Russian and says so, ready to show to the admin.
    """

    payment_id: int
    user_id: int
    period_id: int | None
    period_in_force: bool
    period_new_expires_at: int | None
    message: str


# ---------------------------------------------------------------------------
# Money
# ---------------------------------------------------------------------------


def parse_amount(text: object, *, field: str = "amount_minor") -> int:
    """Minor units (kopecks) from what an admin types: ``'300'``, ``'300,50'``, ``'300.5'``.

    Accepts ASCII digits, one ``,`` or ``.`` with one or two fraction digits, and thousands groups
    of exactly three digits separated by a space ("1 500"). Everything else is refused: signs,
    exponents, more than two decimals, a bare separator, other digit scripts. The result is
    ``0 <= value <= MAX_AMOUNT_MINOR``.
    """
    if not isinstance(text, str):
        raise ValidationError("Сумма: введите число, например 300 или 300,50", field)
    raw = text.strip()
    if not raw:
        raise ValidationError("Сумма обязательна", field)
    if raw.startswith("-"):
        raise ValidationError("Сумма не может быть отрицательной", field)
    match = _AMOUNT_RE.fullmatch(raw)
    if match is None:
        raise ValidationError("Сумма: введите число, например 300 или 300,50", field)
    whole = int(re.sub(r"[   ]", "", match.group("whole")))
    fraction = (match.group("frac") or "").ljust(2, "0")
    minor = whole * 100 + int(fraction or "0")
    if minor > MAX_AMOUNT_MINOR:
        raise ValidationError(f"Сумма слишком большая (не более {AMOUNT_MAX_MAJOR} ₽)", field)
    return minor


def format_amount(minor: int) -> str:
    """Input form of an amount: ``30000`` -> ``'300'``, ``30050`` -> ``'300,50'``.

    The inverse of :func:`parse_amount`.
    """
    if isinstance(minor, bool) or not isinstance(minor, int) or minor < 0:
        raise ValueError("an amount is a non-negative integer")
    major, fraction = divmod(minor, 100)
    return f"{major},{fraction:02d}" if fraction else str(major)


def _check_amount(value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValidationError("Сумма должна быть целым числом копеек", "amount_minor")
    if value < 0:
        raise ValidationError("Сумма не может быть отрицательной", "amount_minor")
    if value > MAX_AMOUNT_MINOR:
        raise ValidationError(
            f"Сумма слишком большая (не более {AMOUNT_MAX_MAJOR} ₽)", "amount_minor"
        )
    return value


def _check_method(value: object) -> str:
    if not isinstance(value, str) or value not in _ALL_METHODS:
        raise ValidationError("Способ оплаты: наличные, перевод, СБП, карта или другое", "method")
    return value


def _check_currency(value: object) -> str:
    if not isinstance(value, str) or value not in SUPPORTED_CURRENCIES:
        raise ValidationError("Валюта: пока поддерживаются только рубли (RUB)", "currency")
    return value


def _check_paid_on(value: object, today: date) -> date:
    if isinstance(value, datetime) or not isinstance(value, date):
        raise ValidationError("Дата оплаты: нужна дата", "paid_on")
    if value > today:
        raise ValidationError("Дата оплаты не может быть в будущем", "paid_on")
    if value < _PAID_ON_MIN:
        raise ValidationError("Дата оплаты слишком давняя (не раньше 2000 года)", "paid_on")
    return value


def _notes(payer_note: object, comment: object) -> tuple[str | None, str | None]:
    return (
        clean_text(payer_note, field="payer_note", label="Кто платил", max_len=_PAYER_NOTE_MAX),
        clean_text(
            comment, field="comment", label="Комментарий", max_len=_COMMENT_MAX, multiline=True
        ),
    )


# ---------------------------------------------------------------------------
# Shared helpers
# ---------------------------------------------------------------------------


def _check_expected(user: User, expected: ExpectedExpiry) -> None:
    if isinstance(expected, _Unset):
        return
    if user.expires_at != expected:
        raise Conflict(
            "Срок пользователя уже изменился (возможно, форма отправлена повторно). "
            "Обновите страницу и проверьте, что получилось."
        )


def _expiry_target(new_date: object) -> int | None:
    """Epoch of 23:59 MSK of ``new_date``; a bad date is reported under the field ``new_date``."""
    if new_date is None:
        return None
    if isinstance(new_date, datetime) or not isinstance(new_date, date):
        raise ValidationError("Срок: нужна дата (без времени)", "new_date")
    try:
        return _expiry_ts_of(new_date)
    except ValidationError as exc:
        raise ValidationError(exc.message, "new_date") from exc


async def _fresh_plan(session: AsyncSession, plan_id: object) -> Plan | None:
    if isinstance(plan_id, bool) or not isinstance(plan_id, int) or not is_row_id(plan_id):
        return None
    return (
        await session.execute(
            select(Plan).where(Plan.id == plan_id).execution_options(populate_existing=True)
        )
    ).scalar_one_or_none()


async def _renewal_plan(session: AsyncSession, plan_id: object, user: User) -> Plan:
    if isinstance(plan_id, bool) or not isinstance(plan_id, int):
        raise ValidationError("Тариф не выбран", "plan_id")
    plan = await _fresh_plan(session, plan_id)
    if plan is None:
        raise ValidationError("Тариф не найден", "plan_id")
    if plan.code == IMPORT_PLAN_CODE:
        raise ValidationError(
            "Тариф «Импорт (не назначен)» нельзя назначить: выберите настоящий тариф", "plan_id"
        )
    if not plan.is_active and plan.id != user.plan_id:
        raise ValidationError("Тариф отключён, выберите другой", "plan_id")
    return plan


async def _cancel_stale_notifications(
    session: AsyncSession,
    user_id: int,
    *,
    old_expires_at: int | None,
    new_expires_at: int | None,
    reason: str,
) -> int:
    """Cancel the user's *pending* notifications that belong to the old expiry; returns the count.

    Nothing to do when there was no old expiry or the expiry did not move. ``sending`` rows are
    left to the sender's pre-send check (design 8.4); other users' rows and rows for another
    expiry (a later reminder cycle) are never touched.
    """
    if old_expires_at is None or old_expires_at == new_expires_at:
        return 0
    result = await session.execute(
        update(Notification)
        .where(
            Notification.user_id == user_id,
            Notification.ref_expires_at == old_expires_at,
            Notification.status == NotificationStatus.PENDING.value,
        )
        .values(status=NotificationStatus.CANCELLED.value, next_attempt_at=None, last_error=reason)
        .execution_options(synchronize_session=False)
    )
    return int(getattr(result, "rowcount", 0) or 0)


# ---------------------------------------------------------------------------
# Suggestion (the prefill of the form)
# ---------------------------------------------------------------------------


def _plan_end(plan: Plan | plans_domain.PlanRow, base: date) -> date | None:
    """``base`` plus the plan's period, ``None`` without a period or out of the date range."""
    unit, count = plan.period_unit, plan.period_count
    if unit not in ("day", "month") or count is None:
        return None
    try:
        return add_period(base, unit, count)  # type: ignore[arg-type]
    except ValueError:
        return None


def _choice(plan: plans_domain.PlanRow, current_id: int | None, base: date) -> PlanChoice:
    return PlanChoice(
        id=plan.id,
        name=plan.name,
        kind=plan.kind,
        price_minor=plan.price_minor,
        currency=plan.currency,
        period_unit=plan.period_unit,
        period_count=plan.period_count,
        is_active=plan.is_active,
        is_current=plan.id == current_id,
        date_from_base=_plan_end(plan, base),
    )


async def suggest_renewal(
    session: AsyncSession,
    user_id: int,
    *,
    clock: Clock,
    plan_id: int | None = None,
    from_today: bool = False,
) -> RenewalSuggestion:
    """The prefill of the renewal form (design 7.3); read-only.

    ``plan_id`` proposes another plan than the user's current one (the form's plan switch);
    ``from_today`` asks for the term to be counted from today, honoured only when the old date is
    in the past (counting from today for a still valid term would silently drop paid days).
    A soft-deleted or system user is refused exactly as :func:`renew` refuses it.
    """
    user = await _load_editable(session, user_id)
    today = today_msk(clock)
    current = await _fresh_plan(session, user.plan_id) if user.plan_id is not None else None
    chosen = await _fresh_plan(session, plan_id) if plan_id is not None else current
    if chosen is not None and chosen.code == IMPORT_PLAN_CODE:
        chosen = None  # "not assigned yet": the admin has to choose

    old_date = expiry_date(user.expires_at) if user.expires_at is not None else None
    lapsed = old_date is not None and old_date < today
    base_is_today = old_date is None or (lapsed and from_today)
    base = today if base_is_today or old_date is None else old_date

    amount = 0
    new_date: date | None = None
    alt_new_date: date | None = None
    if chosen is not None:
        new_date = _plan_end(chosen, base)
        alt_new_date = _plan_end(chosen, today) if lapsed else None
        amount = chosen.price_minor if chosen.currency == DEFAULT_CURRENCY else 0
    all_plans = await plans_domain.list_plans(session)
    choices = tuple(
        _choice(plan, current.id if current else None, base)
        for plan in all_plans
        if not plan.is_system
        and (plan.is_active or (current is not None and plan.id == current.id))
    )
    disabled = user.status == UserStatus.DISABLED.value
    return RenewalSuggestion(
        user_id=user.id,
        username=user.username,
        display_name=user.display_name,
        status=user.status,
        disabled_reason=user.disabled_reason,
        plan_id=chosen.id if chosen is not None else None,
        plan_name=chosen.name if chosen is not None else None,
        plan_kind=chosen.kind if chosen is not None else None,
        requires_plan_choice=chosen is None,
        old_expires_at=user.expires_at,
        old_expiry_nonstandard=bool(user.expiry_nonstandard),
        old_date=old_date,
        today=today,
        base_date=base,
        base_is_today=base_is_today,
        can_count_from_today=lapsed,
        new_date=new_date,
        alt_new_date=alt_new_date,
        amount_minor=amount,
        currency=DEFAULT_CURRENCY,
        method=DEFAULT_METHOD,
        paid_on=today,
        no_payment_default=chosen is not None and amount == 0,
        can_enable_access=disabled,
        enable_access_default=disabled and user.disabled_reason == DisabledReason.PAYMENT_REJECTED,
        plans=choices,
    )


# ---------------------------------------------------------------------------
# Renewal
# ---------------------------------------------------------------------------


async def renew(
    session: AsyncSession,
    user_id: int,
    *,
    plan_id: int,
    new_date: date | None,
    amount_minor: int | None = None,
    method: str = DEFAULT_METHOD,
    paid_on: date | None = None,
    enable_access: bool = False,
    payer_note: str | None = None,
    comment: str | None = None,
    no_payment: bool = False,
    confirm_past: bool = False,
    currency: str = DEFAULT_CURRENCY,
    base_date: date | None = None,
    expected_prev_expires_at: ExpectedExpiry = UNSET,
    actor: str,
    clock: Clock,
    notifier: UserNotifier | None = None,
) -> RenewalResult:
    """Renew a user: payment, history row, new term, cancelled reminders, message, audit.

    See the module docstring for the steps and the rules. ``base_date`` is what goes into
    ``subscription_periods.base_date`` (the date the term was counted from: the old date or
    today); by default the old expiry date, or today without one. The caller commits.
    """
    now = clock.now()
    today = today_msk(clock)
    enable = check_bool(enable_access, field="enable_access", label="Включить доступ")
    gift = check_bool(no_payment, field="no_payment", label="Без оплаты")
    confirmed = check_bool(confirm_past, field="confirm_past", label="Подтверждение")
    user = await _load_editable(session, user_id)
    _check_expected(user, expected_prev_expires_at)
    plan = await _renewal_plan(session, plan_id, user)
    new_expires_at = _expiry_target(new_date)
    if new_expires_at is None and plan.kind != PlanKind.FREE.value:
        raise ValidationError(
            "Укажите дату: бессрочно можно продлить только на бесплатном тарифе", "new_date"
        )
    note_payer, note = _notes(payer_note, comment)
    amount = 0
    paid_day = today
    pay_method = DEFAULT_METHOD
    pay_currency = DEFAULT_CURRENCY
    if not gift:
        if amount_minor is None:
            raise ValidationError("Сумма обязательна (или отметьте «Без оплаты»)", "amount_minor")
        amount = _check_amount(amount_minor)
        pay_method = _check_method(method)
        pay_currency = _check_currency(currency)
        paid_day = _check_paid_on(paid_on if paid_on is not None else today, today)
    if base_date is not None and (
        isinstance(base_date, datetime) or not isinstance(base_date, date)
    ):
        raise ValidationError("Дата отсчёта: нужна дата", "base_date")
    old = user.expires_at
    if new_expires_at is not None and old is not None and new_expires_at < old:
        raise ValidationError(
            "Новая дата раньше текущего срока. Продление не сокращает срок: "
            "используйте «Изменить срок».",
            "new_date",
        )
    if new_date is not None and new_date <= today and not confirmed:
        raise ValidationError(
            "Новая дата не позже сегодняшней: доступ будет закрыт сразу. "
            "Отметьте подтверждение, если так и задумано.",
            "confirm_past",
        )
    reenable = enable and user.status == UserStatus.DISABLED.value
    unchanged = (
        new_expires_at == old
        and plan.id == user.plan_id
        and not user.expiry_nonstandard
        and not reenable
    )
    if unchanged:
        raise Conflict(
            "Продление ничего не меняет: срок, тариф и доступ остаются прежними. "
            "Если нужно только записать платёж, используйте «Записать платёж»."
        )
    period_base = base_date or (expiry_date(old) if old is not None else today)

    async with session.begin_nested():
        payment_id: int | None = None
        if not gift:
            payment = Payment(
                user_id=user.id,
                amount_minor=amount,
                currency=pay_currency,
                method=pay_method,
                paid_on=paid_day.isoformat(),
                source=PaymentSource.ADMIN.value,
                status=PaymentStatus.VERIFIED.value,
                plan_id=plan.id,
                verified_at=now,
                verified_by=actor,
                payer_note=note_payer,
                comment=note,
                created_at=now,
                created_by=actor,
            )
            session.add(payment)
            await session.flush()
            payment_id = payment.id
        period = _period_row(
            user,
            actor=actor,
            now=now,
            source=PeriodSource.ADMIN,
            prev_plan_id=user.plan_id,
            new_plan_id=plan.id,
            prev_expires_at=old,
            new_expires_at=new_expires_at,
            base_date=period_base,
            comment=note or (_NO_PAYMENT_NOTE if gift else None),
        )
        period.payment_id = payment_id
        session.add(period)
        old_plan, old_status, old_reason = user.plan_id, user.status, user.disabled_reason
        user.expires_at = new_expires_at
        user.plan_id = plan.id
        user.expiry_nonstandard = False
        if reenable:
            user.status = UserStatus.ACTIVE.value
            user.disabled_reason = None
        _bump(user, now)
        await session.flush()
        # A trial renewed to a non-trial plan becomes a normal user and is kept (T16).
        await trials_domain.mark_converted(session, user.id, plan, now)
        cancelled = await _cancel_stale_notifications(
            session,
            user.id,
            old_expires_at=old,
            new_expires_at=new_expires_at,
            reason=_CANCEL_RENEWED,
        )
        if notifier is not None:
            await notifier.renewed(session, user, new_expires_at, now)
        diff: dict[str, Any] = {
            "expires_at": {"from": old, "to": new_expires_at},
            "plan_id": {"from": old_plan, "to": plan.id},
            "payment_id": payment_id,
            "period_id": period.id,
            "no_payment": gift,
            "cancelled_notifications": cancelled,
            "rev": user.rev,
        }
        if not gift:
            diff.update(
                amount_minor=amount,
                currency=pay_currency,
                method=pay_method,
                paid_on=paid_day.isoformat(),
            )
        if reenable:
            diff["status"] = {"from": old_status, "to": user.status}
            diff["disabled_reason"] = {"from": old_reason, "to": None}
        await audit.record(
            session,
            actor=actor,
            action="user.renew",
            entity_type="user",
            entity_id=user.id,
            summary=_renew_summary(user.username, plan.name, new_expires_at, gift),
            diff=diff,
            now=now,
        )
        return RenewalResult(
            user_id=user.id,
            username=user.username,
            payment_id=payment_id,
            period_id=period.id,
            plan_id=plan.id,
            prev_expires_at=old,
            new_expires_at=new_expires_at,
            access_enabled=reenable,
            cancelled_notifications=cancelled,
            rev=user.rev,
        )


def _renew_summary(username: str, plan_name: str, new_expires_at: int | None, gift: bool) -> str:
    until = "бессрочно" if new_expires_at is None else f"до {expiry_date(new_expires_at):%d.%m.%Y}"
    how = "без оплаты" if gift else "с оплатой"
    return f"Продлён пользователь {username} {until} (тариф «{plan_name}», {how})"


# ---------------------------------------------------------------------------
# Expiry edits
# ---------------------------------------------------------------------------


async def _newest_period_id(session: AsyncSession, user_id: int) -> int | None:
    return await session.scalar(
        select(SubscriptionPeriod.id)
        .where(SubscriptionPeriod.user_id == user_id)
        .order_by(SubscriptionPeriod.id.desc())
        .limit(1)
    )


async def _apply_expiry(
    session: AsyncSession,
    user: User,
    *,
    new_date: date | None,
    comment: str | None,
    actor: str,
    clock: Clock,
) -> ExpiryChange:
    """Write the new expiry through ``users.set_expiry`` and cancel what it made stale."""
    old = user.expires_at
    was_standard = not user.expiry_nonstandard
    new_ts = _expiry_target(new_date)
    if new_ts == old and was_standard:
        return ExpiryChange(user.id, user.username, False, None, old, old, 0, user.rev)
    async with session.begin_nested():
        before = await _newest_period_id(session, user.id)
        await users_domain.set_expiry(
            session, user.id, actor=actor, expires_on=new_date, comment=comment, clock=clock
        )
        after = await _newest_period_id(session, user.id)
        cancelled = await _cancel_stale_notifications(
            session, user.id, old_expires_at=old, new_expires_at=new_ts, reason=_CANCEL_EDITED
        )
        await session.refresh(user)
        return ExpiryChange(
            user_id=user.id,
            username=user.username,
            changed=True,
            period_id=after if after != before else None,
            prev_expires_at=old,
            new_expires_at=new_ts,
            cancelled_notifications=cancelled,
            rev=user.rev,
        )


async def change_expiry(
    session: AsyncSession,
    user_id: int,
    *,
    new_date: date | None,
    comment: str | None = None,
    confirm_past: bool = False,
    expected_prev_expires_at: ExpectedExpiry = UNSET,
    actor: str,
    clock: Clock,
) -> ExpiryChange:
    """Set the expiry by hand ("Изменить срок"): no payment, no message, ``source='admin_edit'``.

    Goes through :func:`mtpanel.domain.users.set_expiry` (one place for the rev rules and the
    history row) and then cancels the user's pending notifications for the *old* expiry. Moving
    the date backwards is allowed (the ``<>`` case of design 7.4: the worker cuts again because
    ``expiry_applied_at`` no longer equals ``expires_at``). A date that is not after today needs
    ``confirm_past``; ``None`` means no expiry. Asking for what the user has is a no-op
    (``changed=False``).
    """
    confirmed = check_bool(confirm_past, field="confirm_past", label="Подтверждение")
    user = await _load_editable(session, user_id)
    _check_expected(user, expected_prev_expires_at)
    note = clean_text(
        comment, field="comment", label="Комментарий", max_len=_COMMENT_MAX, multiline=True
    )
    _expiry_target(new_date)  # reports a wild year as ``new_date`` before anything else
    if new_date is not None and new_date <= today_msk(clock) and not confirmed:
        raise ValidationError(
            "Новая дата не позже сегодняшней: доступ будет закрыт сразу. "
            "Отметьте подтверждение, если так и задумано.",
            "confirm_past",
        )
    return await _apply_expiry(
        session, user, new_date=new_date, comment=note, actor=actor, clock=clock
    )


async def normalize_expiry(
    session: AsyncSession,
    user_id: int,
    *,
    comment: str | None = None,
    actor: str,
    clock: Clock,
) -> ExpiryChange:
    """Bring an imported, nonstandard expiry to 23:59 MSK of the same date (design 7.1).

    An explicit action with a history row (``admin_edit``) and an audit row. Refused
    (:class:`Conflict`) for a user whose expiry is already standard or missing, and when the
    nonstandard moment has already passed but the normalised one has not (it would give access
    back to a user who was just cut): use :func:`change_expiry` or :func:`renew` then.
    """
    user = await _load_editable(session, user_id)
    if user.expires_at is None or not user.expiry_nonstandard:
        raise Conflict("Срок уже стандартный: до 23:59 МСК. Приводить нечего.")
    target_date = expiry_date(user.expires_at)
    if user.expires_at <= clock.now() < expiry_ts(target_date):
        raise Conflict(
            "Срок уже истёк, а до 23:59 этой даты ещё не конец дня: нормализация вернула бы "
            "доступ. Используйте «Изменить срок» или продление."
        )
    note = clean_text(
        comment, field="comment", label="Комментарий", max_len=_COMMENT_MAX, multiline=True
    )
    return await _apply_expiry(
        session, user, new_date=target_date, comment=note, actor=actor, clock=clock
    )


# ---------------------------------------------------------------------------
# Payments without a renewal, voiding
# ---------------------------------------------------------------------------


def _payment_select() -> Any:
    return (
        select(
            Payment.id,
            Payment.user_id,
            Payment.amount_minor,
            Payment.currency,
            Payment.method,
            Payment.paid_on,
            Payment.source,
            Payment.status,
            Payment.plan_id,
            Payment.verified_at,
            Payment.verified_by,
            Payment.rejected_at,
            Payment.rejected_by,
            Payment.reject_reason,
            Payment.payer_note,
            Payment.comment,
            Payment.created_at,
            Payment.created_by,
            User.username,
            User.display_name,
            User.status.label("user_status"),
            Plan.name.label("plan_name"),
        )
        .select_from(Payment)
        .join(User, User.id == Payment.user_id)
        .outerjoin(Plan, Plan.id == Payment.plan_id)
    )


def _payment_row(c: Any) -> PaymentRow:
    return PaymentRow(
        id=c.id,
        user_id=c.user_id,
        username=c.username,
        display_name=c.display_name,
        user_status=c.user_status,
        amount_minor=c.amount_minor,
        currency=c.currency,
        method=c.method,
        paid_on=c.paid_on,
        source=c.source,
        status=c.status,
        plan_id=c.plan_id,
        plan_name=c.plan_name,
        verified_at=c.verified_at,
        verified_by=c.verified_by,
        rejected_at=c.rejected_at,
        rejected_by=c.rejected_by,
        reject_reason=c.reject_reason,
        payer_note=c.payer_note,
        comment=c.comment,
        created_at=c.created_at,
        created_by=c.created_by,
    )


async def get_payment(session: AsyncSession, payment_id: int) -> PaymentRow:
    """One ledger entry; :class:`NotFound` when it does not exist."""
    row = (
        (await session.execute(_payment_select().where(Payment.id == payment_id))).first()
        if is_row_id(payment_id)
        else None
    )
    if row is None:
        raise NotFound("Платёж не найден")
    return _payment_row(row)


async def record_payment(
    session: AsyncSession,
    user_id: int,
    *,
    amount_minor: int,
    method: str = DEFAULT_METHOD,
    paid_on: date | None = None,
    plan_id: int | None = None,
    payer_note: str | None = None,
    comment: str | None = None,
    currency: str = DEFAULT_CURRENCY,
    actor: str,
    clock: Clock,
) -> PaymentRow:
    """Record a payment without a renewal (a prepayment, design 7.3). The term is not touched.

    The amount must be positive (a zero payment is a renewal without payment, see :func:`renew`).
    ``plan_id`` is optional and informational. Allowed for disabled users; refused for deleted
    and system users. No ``rev`` bump: nothing reaches the nodes.
    """
    now = clock.now()
    today = today_msk(clock)
    user = await _load_editable(session, user_id)
    amount = _check_amount(amount_minor)
    if amount == 0:
        raise ValidationError("Сумма платежа должна быть больше нуля", "amount_minor")
    pay_method = _check_method(method)
    pay_currency = _check_currency(currency)
    paid_day = _check_paid_on(paid_on if paid_on is not None else today, today)
    note_payer, note = _notes(payer_note, comment)
    plan: Plan | None = None
    if plan_id is not None:
        plan = await _fresh_plan(session, plan_id)
        if plan is None:
            raise ValidationError("Тариф не найден", "plan_id")
    async with session.begin_nested():
        payment = Payment(
            user_id=user.id,
            amount_minor=amount,
            currency=pay_currency,
            method=pay_method,
            paid_on=paid_day.isoformat(),
            source=PaymentSource.ADMIN.value,
            status=PaymentStatus.VERIFIED.value,
            plan_id=plan.id if plan is not None else None,
            verified_at=now,
            verified_by=actor,
            payer_note=note_payer,
            comment=note,
            created_at=now,
            created_by=actor,
        )
        session.add(payment)
        await session.flush()
        await audit.record(
            session,
            actor=actor,
            action="payment.record",
            entity_type="user",
            entity_id=user.id,
            summary=f"Записан платёж №{payment.id} пользователя {user.username} без продления",
            diff={
                "payment_id": payment.id,
                "amount_minor": amount,
                "currency": pay_currency,
                "method": pay_method,
                "paid_on": paid_day.isoformat(),
                "plan_id": plan.id if plan is not None else None,
            },
            now=now,
        )
        return await get_payment(session, payment.id)


async def get_payment_period(session: AsyncSession, payment_id: int) -> PeriodRow | None:
    """The newest subscription period created by this payment, or ``None`` (a prepayment)."""
    prev_plan, new_plan = aliased(Plan), aliased(Plan)
    row = (
        await session.execute(
            _period_select(prev_plan, new_plan)
            .where(SubscriptionPeriod.payment_id == payment_id)
            .order_by(SubscriptionPeriod.id.desc())
            .limit(1)
        )
    ).first()
    return None if row is None else _period_row_of(row)


async def term_in_force(session: AsyncSession, period: PeriodRow | None) -> bool:
    """Is the term this period granted still the user's current one?

    True when the period was not rolled back and its ``new_expires_at`` equals the user's current
    expiry (a later renewal or edit makes it false: the term was superseded, not ended).
    """
    if period is None or period.rolled_back_at is not None:
        return False
    current = await session.scalar(
        select(User.expires_at)
        .where(User.id == period.user_id)
        .execution_options(populate_existing=True)
    )
    return current is not None and current == period.new_expires_at


async def void_payment(
    session: AsyncSession,
    payment_id: int,
    *,
    comment: str,
    actor: str,
    clock: Clock,
) -> VoidResult:
    """Void a verified payment (status ``void``, comment required, audited).

    The ledger changes, the term does **not**: the linked subscription period and the user's
    expiry stay as they are, and the result says when that term is still in force so the admin
    can shorten it deliberately (:func:`change_expiry`). Only a ``verified`` payment can be voided;
    voiding twice is a :class:`Conflict`. The reason goes to ``reject_reason`` (see the module
    docstring).
    """
    now = clock.now()
    reason = clean_text(
        comment,
        field="comment",
        label="Причина",
        max_len=_COMMENT_MAX,
        multiline=True,
        required=True,
    )
    assert reason is not None  # noqa: S101 - required=True
    payment = (
        (
            await session.execute(
                select(Payment)
                .where(Payment.id == payment_id)
                .execution_options(populate_existing=True)
            )
        ).scalar_one_or_none()
        if is_row_id(payment_id)
        else None
    )
    if payment is None:
        raise NotFound("Платёж не найден")
    if payment.status == PaymentStatus.VOID.value:
        raise Conflict("Платёж уже аннулирован")
    if payment.status != PaymentStatus.VERIFIED.value:
        raise Conflict("Аннулировать можно только проведённый платёж")
    period = await get_payment_period(session, payment.id)
    in_force = await term_in_force(session, period)
    async with session.begin_nested():
        previous = payment.status
        payment.status = PaymentStatus.VOID.value
        payment.rejected_at = now
        payment.rejected_by = actor
        payment.reject_reason = reason
        await session.flush()
        await audit.record(
            session,
            actor=actor,
            action="payment.void",
            entity_type="user",
            entity_id=payment.user_id,
            summary=f"Аннулирован платёж №{payment.id}",
            diff={
                "payment_id": payment.id,
                "status": {"from": previous, "to": payment.status},
                "amount_minor": payment.amount_minor,
                "reason": reason,
                "period_id": period.id if period is not None else None,
                "term_in_force": in_force,
            },
            now=now,
        )
    return VoidResult(
        payment_id=payment.id,
        user_id=payment.user_id,
        period_id=period.id if period is not None else None,
        period_in_force=in_force,
        period_new_expires_at=period.new_expires_at if period is not None else None,
        message=_void_message(period, in_force),
    )


def _void_message(period: PeriodRow | None, in_force: bool) -> str:
    if period is None:
        return "Платёж аннулирован. Срок пользователя не менялся: к этому платежу срок не привязан."
    if in_force:
        until = (
            "бессрочно"
            if period.new_expires_at is None
            else f"до {expiry_date(period.new_expires_at):%d.%m.%Y}"
        )
        return (
            f"Платёж аннулирован, но срок ({until}) остаётся в силе: аннулирование не отключает "
            "доступ. Если доступ тоже нужно сократить, измените срок вручную."
        )
    return (
        "Платёж аннулирован. Срок, который он давал, уже заменён более поздним изменением; "
        "текущий срок не менялся."
    )


# ---------------------------------------------------------------------------
# Queries
# ---------------------------------------------------------------------------


def _filter_conditions(filters: PaymentFilter) -> list[ColumnElement[bool]]:
    conditions: list[ColumnElement[bool]] = []
    if filters.status is not None:
        if filters.status not in _ALL_STATUSES:
            raise ValidationError("Неизвестный статус платежа", "status")
        conditions.append(Payment.status == filters.status)
    if filters.method is not None:
        if filters.method not in _ALL_METHODS:
            raise ValidationError("Неизвестный способ оплаты", "method")
        conditions.append(Payment.method == filters.method)
    if filters.source is not None:
        if filters.source not in _ALL_SOURCES:
            raise ValidationError("Неизвестный источник платежа", "source")
        conditions.append(Payment.source == filters.source)
    if filters.user_id is not None:
        if not is_row_id(filters.user_id):
            raise ValidationError("Неизвестный пользователь", "user_id")
        conditions.append(Payment.user_id == filters.user_id)
    for bound, name, op in (
        (filters.paid_from, "paid_from", "ge"),
        (filters.paid_to, "paid_to", "le"),
    ):
        if bound is None:
            continue
        if isinstance(bound, datetime) or not isinstance(bound, date):
            raise ValidationError("Период: нужны даты", name)
        iso = bound.isoformat()
        conditions.append(Payment.paid_on >= iso if op == "ge" else Payment.paid_on <= iso)
    if (
        filters.paid_from is not None
        and filters.paid_to is not None
        and filters.paid_from > filters.paid_to
    ):
        raise ValidationError("Период: начало позже конца", "paid_from")
    if filters.q is not None:
        if not isinstance(filters.q, str) or len(filters.q.strip()) > _MAX_QUERY_LEN:
            raise ValidationError("Поиск пользователя: слишком длинный запрос", "q")
        needle = filters.q.strip()
        if needle:
            pattern = _like_contains(needle)
            conditions.append(
                _fold_sql(User.username).like(pattern, escape="\\")
                | _fold_sql(User.display_name).like(pattern, escape="\\")
            )
    return conditions


def _page_statement(filters: PaymentFilter, *, limit: int, offset: int) -> Any:
    return (
        _payment_select()
        .where(*_filter_conditions(filters))
        .order_by(Payment.paid_on.desc(), Payment.id.desc())
        .limit(limit)
        .offset(offset)
    )


async def list_payments(
    session: AsyncSession,
    *,
    filters: PaymentFilter | None = None,
    page: int = 1,
    per_page: int = 50,
) -> Page[PaymentRow]:
    """A page of the ledger, newest ``paid_on`` first (ties: newest id first), plus the total.

    Two queries whatever the size. ``page`` is 1-based; ``per_page`` is 1..:data:`MAX_PAGE_SIZE`.
    The filters use ``ix_payments_user`` (user) and ``ix_payments_status`` (status, ordered by
    ``paid_on``). Deleted users' payments stay in the ledger. No amount is summed anywhere.
    """
    flt = filters or PaymentFilter()
    if (
        isinstance(per_page, bool)
        or not isinstance(per_page, int)
        or not 1 <= per_page <= MAX_PAGE_SIZE
    ):
        raise ValidationError(f"Размер страницы: от 1 до {MAX_PAGE_SIZE}", "per_page")
    if isinstance(page, bool) or not isinstance(page, int) or not 1 <= page <= _MAX_PAGE_NUMBER:
        raise ValidationError("Номер страницы: положительное целое число", "page")
    conditions = _filter_conditions(flt)
    if flt.q is not None and flt.q.strip():
        await _install_sql_functions(session)
    offset = (page - 1) * per_page
    rows = (await session.execute(_page_statement(flt, limit=per_page, offset=offset))).all()
    total = (
        await session.execute(
            select(func.count())
            .select_from(Payment)
            .join(User, User.id == Payment.user_id)
            .where(*conditions)
        )
    ).scalar_one()
    return Page(
        items=[_payment_row(row) for row in rows], total=int(total), limit=per_page, offset=offset
    )


def _period_select(prev_plan: Any, new_plan: Any) -> Any:
    return (
        select(
            SubscriptionPeriod.id,
            SubscriptionPeriod.user_id,
            SubscriptionPeriod.source,
            SubscriptionPeriod.prev_plan_id,
            SubscriptionPeriod.new_plan_id,
            SubscriptionPeriod.prev_expires_at,
            SubscriptionPeriod.new_expires_at,
            SubscriptionPeriod.base_date,
            SubscriptionPeriod.payment_id,
            SubscriptionPeriod.comment,
            SubscriptionPeriod.created_at,
            SubscriptionPeriod.created_by,
            SubscriptionPeriod.rolled_back_at,
            SubscriptionPeriod.rolled_back_by,
            SubscriptionPeriod.rollback_reason,
            prev_plan.name.label("prev_plan_name"),
            new_plan.name.label("new_plan_name"),
        )
        .select_from(SubscriptionPeriod)
        .outerjoin(prev_plan, prev_plan.id == SubscriptionPeriod.prev_plan_id)
        .outerjoin(new_plan, new_plan.id == SubscriptionPeriod.new_plan_id)
    )


def _period_row_of(c: Any) -> PeriodRow:
    return PeriodRow(
        id=c.id,
        user_id=c.user_id,
        source=c.source,
        prev_plan_id=c.prev_plan_id,
        new_plan_id=c.new_plan_id,
        prev_plan_name=c.prev_plan_name,
        new_plan_name=c.new_plan_name,
        prev_expires_at=c.prev_expires_at,
        new_expires_at=c.new_expires_at,
        base_date=c.base_date,
        payment_id=c.payment_id,
        comment=c.comment,
        created_at=c.created_at,
        created_by=c.created_by,
        rolled_back_at=c.rolled_back_at,
        rolled_back_by=c.rolled_back_by,
        rollback_reason=c.rollback_reason,
    )


async def list_subscription_periods(
    session: AsyncSession, user_id: int, *, limit: int = 50
) -> list[PeriodRow]:
    """The user's subscription history, newest first (``ix_subperiods_user``), at most ``limit``."""
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= _MAX_PERIODS:
        raise ValidationError(f"Размер выборки: от 1 до {_MAX_PERIODS}", "limit")
    if not is_row_id(user_id):
        return []
    prev_plan, new_plan = aliased(Plan), aliased(Plan)
    rows = (
        await session.execute(
            _period_select(prev_plan, new_plan)
            .where(SubscriptionPeriod.user_id == user_id)
            .order_by(SubscriptionPeriod.created_at.desc(), SubscriptionPeriod.id.desc())
            .limit(limit)
        )
    ).all()
    return [_period_row_of(row) for row in rows]


async def user_payment_summary(
    session: AsyncSession, user_id: int, *, now: int, recent: int = 5
) -> PaymentSummary:
    """The billing block of the user card; :class:`NotFound` for an unknown user.

    ``recent`` newest payments of any status (a voided one is shown as such), the number of
    verified payments, the last verified ``paid_on`` and the expiry facts. Deliberately no sums.
    """
    if isinstance(recent, bool) or not isinstance(recent, int) or not 1 <= recent <= 50:
        raise ValidationError("Размер выборки: от 1 до 50", "recent")
    row = (
        (
            await session.execute(
                select(User.status, User.expires_at, User.expiry_nonstandard, Plan.name)
                .select_from(User)
                .outerjoin(Plan, Plan.id == User.plan_id)
                .where(User.id == user_id)
            )
        ).first()
        if is_row_id(user_id)
        else None
    )
    if row is None:
        raise NotFound("Пользователь не найден")
    status, expires_at, nonstandard, plan_name = row
    count, last_paid = (
        await session.execute(
            select(func.count(), func.max(Payment.paid_on)).where(
                Payment.user_id == user_id, Payment.status == PaymentStatus.VERIFIED.value
            )
        )
    ).one()
    rows = (
        await session.execute(
            _payment_select()
            .where(Payment.user_id == user_id)
            .order_by(Payment.paid_on.desc(), Payment.id.desc())
            .limit(recent)
        )
    ).all()
    return PaymentSummary(
        user_id=user_id,
        status=status,
        plan_name=plan_name,
        expires_at=expires_at,
        expiry_nonstandard=bool(nonstandard),
        days_left=None if expires_at is None else days_left(expires_at, now),
        verified_count=int(count),
        last_paid_on=last_paid,
        recent=[_payment_row(r) for r in rows],
    )
