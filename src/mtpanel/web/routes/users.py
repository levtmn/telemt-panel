"""The Users screens (design 3): list, create, user card and the single-user actions.

Routes (all behind the global login/CSRF guard; every mutation is POST + Post/Redirect/Get):

====================================  =====================================================
``GET  /users``                       list: search, filters, sorting, paging, summary chips
``GET  /users/new``                   create form
``POST /users``                       create (redirects to the card)
``GET  /users/{id}``                  card: summary, links + QR, history, audit, actions
``POST /users/{id}/edit``             name, e-mail, notification flags, category, notes, devices
``POST /users/{id}/telegram``         paste or clear the Telegram ID (the link to the bot, T11)
``POST /users/{id}/send-links``       send the welcome message with the links again (T13); needs
                                      the confirmation checkbox, audited as ``user.send_links``
``POST /users/{id}/plan``             move to another active plan
``POST /users/{id}/expiry``           set the expiry date (empty = no expiry)
``POST /users/{id}/status``           disable (with a reason) / enable
``POST /users/{id}/rotate-secret``    new secret; needs the confirmation checkbox
``POST /users/{id}/delete``           soft delete; needs the user name typed in
====================================  =====================================================

Decisions where the design is silent (the safer option was taken):

* **Secrets only on the card.** The proxy secret and the ``ee<secret>`` links are rendered nowhere
  but ``GET /users/{id}`` (and the card re-rendered after a failed action). Lists, flashes, error
  pages and audit rows never contain them; the view models handed to templates have no secret
  field at all. A card render that shows links records ``user.links_viewed`` (design 11.4) before
  the response is built, so a failing audit write means no links are shown.
* **Deleted and system users do not exist** for these screens: their card and every action answer
  ``404``. The list can show deleted users (``status=deleted``) as an archive without links.
* **Query parameters are clamped, never trusted.** Unknown filter values fall back to the default,
  sort keys come from an allowlist, numbers are bounded; nothing here can make the domain layer
  raise on a hostile query string.
* **Unchecked destructive actions are refused.** Rotating a secret needs the checkbox, deleting
  needs the exact user name, an expiry in the past needs its own confirmation.
* **Crafted requests get no more than the forms offer.** The system "import" plan (not assigned
  yet) is never assignable by hand; creating a user with a date that has already passed is
  refused (change the expiry afterwards, with the confirmation, to close access on purpose); a
  wild expiry year is reported before the "date in the past" confirmation.
* **A failed action is visible.** The card is re-rendered with ``422``: a banner at the top names
  the action and repeats the message, links to the form (``#form-<key>``), and ``users.js`` scrolls
  to and focuses the first invalid field.
* **Edits only change the panel database** (milestone M1 has no node synchronisation); the pages
  that matter say so in a banner.
* ``domain.users.list_users`` has no "no expiry" filter; :func:`_list_without_expiry` derives it
  from the documented sort order of that function (see there).
"""

from __future__ import annotations

import logging
import re
import unicodedata
from collections.abc import Collection, Mapping
from dataclasses import dataclass, field
from datetime import date
from typing import Annotated, Any, Final
from urllib.parse import urlencode

from fastapi import APIRouter, Depends, Request
from fastapi.responses import RedirectResponse, Response
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from mtpanel.db.engine import read_session, write_tx
from mtpanel.db.enums import DisabledReason, UserStatus
from mtpanel.db.models import Admin, AuditLog, Plan, SubscriptionPeriod, User
from mtpanel.db.seed import IMPORT_PLAN_CODE
from mtpanel.domain import audit, user_notices
from mtpanel.domain import plans as plans_domain
from mtpanel.domain import telegram_users as telegram_domain
from mtpanel.domain import users as users_domain
from mtpanel.domain.errors import DomainError, NotFound, ValidationError, is_row_id
from mtpanel.domain.plans import PlanRow
from mtpanel.domain.users import Page, UserRow
from mtpanel.i18n import ru
from mtpanel.timeutil import (
    Clock,
    add_period,
    days_left,
    expiry_date,
    expiry_ts,
    is_standard_expiry,
    msk_dt,
    today_msk,
)
from mtpanel.web.deps import CurrentAdmin, DbSession, Sessionmaker, flash, render
from mtpanel.web.errors import WebError
from mtpanel.web.forms import FormErrors, field_bool, field_date, field_int, read_form
from mtpanel.web.nav import NavItem
from mtpanel.web.observe_banner import load_observe_banner
from mtpanel.web.qr import qr_svg_data_uri
from mtpanel.web.security import request_id_var
from mtpanel.web.templating import url_with

__all__ = ["NAV", "router"]

logger = logging.getLogger("mtpanel.web.users")

router = APIRouter(dependencies=[Depends(load_observe_banner)])
NAV = [NavItem("Пользователи", "/users", order=10)]

# --- limits and allowlists ------------------------------------------------------------------------

PAGE_SIZE: Final = 50
MAX_PAGE: Final = 100_000
MAX_SEARCH_LEN: Final = 100
MAX_CATEGORY_LEN: Final = 64
MAX_DEVICES: Final = 1000
HISTORY_LIMIT: Final = 50
AUDIT_LIMIT: Final = 20
LINKS_VIEWED: Final = "user.links_viewed"
#: Years the domain accepts for an expiry date (``domain.users`` keeps its own private copy; a
#: unit test checks that they agree). The route repeats the check to report a wild year before it
#: asks for the "date in the past" confirmation.
EXPIRY_MIN_YEAR: Final = 2000
EXPIRY_MAX_YEAR: Final = 2100

#: URL sort key -> ``domain.users`` sort key.
SORT_KEYS: Final = {
    "username": "username",
    "name": "display_name",
    "plan": "plan",
    "expiry": "expires_at",
    "created": "created_at",
}
DEFAULT_SORT: Final = "username"
STATUS_FILTERS: Final = ("active", "disabled", "deleted")
EXPIRY_FILTERS: Final = ("valid", "expired", "7", "30", "none")

#: How many rows the ``no expiry`` fallback reads per query (tests lower it).
_SCAN_CHUNK = users_domain.MAX_PAGE_LIMIT

_ID_RE: Final = re.compile(r"[0-9]{1,18}")
_TG_ID_RE: Final = re.compile(r"[0-9]{1,19}")
_DIGITS_RE: Final = re.compile(r"[0-9]{1,10}")

STATUS_LABELS: Final = (
    ("", "Без удалённых"),
    ("active", "Включённые"),
    ("disabled", "Отключённые"),
    ("deleted", "Удалённые"),
)
EXPIRY_LABELS: Final = (
    ("", "Любой срок"),
    ("valid", "Срок не истёк"),
    ("expired", "Срок истёк"),
    ("7", "Истекает за 7 дн."),
    ("30", "Истекает за 30 дн."),
    ("none", "Бессрочные"),
)
SORT_LABELS: Final = (
    ("username", "Логин"),
    ("name", "Имя"),
    ("plan", "Тариф"),
    ("expiry", "Срок"),
    ("created", "Дата создания"),
)

REASON_LABELS: Final = {
    DisabledReason.ADMIN.value: "по решению администратора",
    DisabledReason.PAYMENT_REJECTED.value: "платёж отклонён",
    DisabledReason.ABUSE.value: "нарушение правил",
}
KIND_LABELS: Final = {"paid": "платный", "free": "бесплатный", "trial": "пробный"}
SOURCE_LABELS: Final = {
    "admin": "Администратор",
    "admin_edit": "Правка администратора",
    "bot": "Бот",
    "trial": "Пробный период",
    "import": "Импорт",
    "rollback": "Откат",
    "restore": "Восстановление из копии",
    "node_accept": "Принято с ноды",
}
ACTION_LABELS: Final = {
    "user.create": "Создание",
    "user.update": "Правка данных",
    "user.plan": "Смена тарифа",
    "user.expiry": "Смена срока",
    "user.enable": "Включение",
    "user.disable": "Отключение",
    "user.delete": "Удаление",
    "user.secret_rotate": "Смена секрета",
    "user.renew": "Продление",
    "payment.record": "Платёж без продления",
    "payment.void": "Аннулирование платежа",
    "user.import": "Импорт из прежней панели",
    "user.import_update": "Обновление при импорте",
    "device.ack": "Подтверждение превышения устройств",
    "user.accept_from_node": "Принят с узла",
    "user.probe_create": "Создание служебного пользователя проверки",
    "user.probe_repair": "Восстановление служебного пользователя проверки",
    "user.probe_rotate": "Смена секрета служебного пользователя проверки",
    "user.send_links": "Отправка ссылок пользователю",
    "user.telegram_link": "Привязка Telegram",
    "user.telegram_unlink": "Отвязка Telegram",
    "telegram.admins_update": "Изменение списка администраторов бота",
    LINKS_VIEWED: "Просмотр ссылок",
}
#: ``user.update`` names the changed fields in its summary; the admin reads Russian.
FIELD_LABELS: Final = {
    "display_name": "имя",
    "email": "e-mail",
    "notify_email": "уведомления по e-mail",
    "notify_telegram": "уведомления в Telegram",
    "category": "категория",
    "notes": "заметки",
    "devices_override": "лимит устройств",
}

# Form field names (the HTML ``name`` attributes); unique per page so element ids do not clash.
NEW_FIELDS: Final = frozenset(
    {
        "username",
        "display_name",
        "plan_id",
        "expires_on",
        "email",
        "category",
        "notes",
        "devices_override",
    }
)
EDIT_FIELDS: Final = frozenset(
    {
        "display_name",
        "email",
        "category",
        "notes",
        "devices_override",
        "notify_email",
        "notify_telegram",
    }
)
CARD_FORMS: Final = (
    "edit",
    "telegram",
    "sendlinks",
    "plan",
    "expiry",
    "status",
    "rotate",
    "delete",
)
#: The heading of each action block of the card (named in the banner of a failed action).
FORM_TITLES: Final = {
    "edit": "Редактировать данные",
    "plan": "Сменить тариф",
    "expiry": "Изменить срок",
    "telegram": "Telegram ID",
    "sendlinks": "Отправить ссылки",
    "status": "Отключить или включить доступ",
    "rotate": "Сменить секрет",
    "delete": "Удалить пользователя",
}


# --- view models (templates never see an ORM object, so they can never print a secret) ------------


@dataclass(frozen=True, slots=True)
class ExpiryView:
    """The expiry of a user as the list and card show it."""

    kind: str  # none | expired | today | soon | ok
    css_class: str
    date_text: str  # '05.10.2026' (with the time for a nonstandard moment); '' without expiry
    badge_text: str  # 'осталось 3 дня' / 'истёк сегодня' / 'бессрочно'


@dataclass(frozen=True, slots=True)
class UserListItem:
    id: int
    username: str
    display_name: str
    plan_name: str
    devices_text: str
    expiry: ExpiryView
    status_key: str
    category: str
    created_text: str
    deleted: bool
    telegram_title: str = ""


@dataclass(frozen=True, slots=True)
class Chip:
    label: str
    count: int
    href: str
    active: bool
    tone: str


@dataclass(frozen=True, slots=True)
class SortLink:
    href: str
    arrow: str
    aria: str


@dataclass(frozen=True, slots=True)
class LinkView:
    label: str
    url: str
    web_url: str
    host: str
    port: int
    qr: str | None
    ru_blocked: bool = False


@dataclass(frozen=True, slots=True)
class HistoryView:
    created_text: str
    source: str
    prev_expiry: str
    new_expiry: str
    plan_change: str | None
    who: str
    comment: str | None
    rolled_back: bool


@dataclass(frozen=True, slots=True)
class AuditView:
    at_text: str
    actor: str
    action: str
    summary: str


@dataclass(frozen=True, slots=True)
class PlanOption:
    id: int
    label: str
    period_end: str  # ISO date (today + the plan's period) or '' without a period


@dataclass(slots=True)
class FormView:
    """What one form needs to render: field values, per-field errors, form-level errors."""

    values: dict[str, str] = field(default_factory=dict)
    errors: dict[str, str] = field(default_factory=dict)
    general: list[str] = field(default_factory=list)
    #: ``(user id, user name)`` of the user that already has the pasted Telegram ID.
    conflict: tuple[int, str] | None = None


@dataclass(frozen=True, slots=True)
class ListQuery:
    """The validated query string of ``GET /users``."""

    q: str = ""
    status: str = ""
    plan: int | None = None
    category: str = ""
    expiry: str = ""
    sort: str = DEFAULT_SORT
    desc: bool = False
    page: int = 1

    @property
    def filtered(self) -> bool:
        return bool(self.q or self.status or self.plan or self.category or self.expiry)


@dataclass(slots=True)
class CardData:
    row: UserRow
    links: list[LinkView]
    links_error: bool
    secret_rotated_at: int | None
    legacy_peak_ips: int | None
    legacy_peak_at: int | None
    history: list[HistoryView]
    history_truncated: bool
    audit: list[AuditView]
    views_count: int
    last_view_at: int | None
    plans: list[PlanRow]
    categories: list[str]


# --- small helpers ------------------------------------------------------------------------------


def _clock(request: Request) -> Clock:
    clock: Clock = request.app.state.clock
    return clock


def _not_found() -> WebError:
    return WebError(404, "Пользователь не найден.")


def _user_id(user_id: str) -> int:
    """The ``{user_id}`` path segment; anything that is not a plausible id is a plain 404."""
    if not _ID_RE.fullmatch(user_id):
        raise _not_found()
    return int(user_id)


UserId = Annotated[int, Depends(_user_id)]


def _audit_summary(action: str, summary: str | None) -> str:
    """The audit text of an entry (masked); field names of ``user.update`` in Russian."""
    text = str(audit.mask_secrets(summary or ""))
    if action == "user.update":
        head, sep, tail = text.rpartition(": ")
        names = [name.strip() for name in tail.split(",")]
        if sep and all(name in FIELD_LABELS for name in names):
            return f"{head}: " + ", ".join(FIELD_LABELS[name] for name in names)
    return text


def _printable(value: str, limit: int) -> str:
    return "".join(ch for ch in value if ch.isprintable()).strip()[:limit]


def _fold(value: str) -> str:
    return unicodedata.normalize("NFC", value).casefold()


def _devices_text(allowed: int | None, override: int | None) -> str:
    if allowed is None:
        return "без ограничений"
    text = ru.count_ru(allowed, "устройство", "устройства", "устройств")
    return f"{text}, индивидуально" if override is not None else text


def _expiry_text(expires_at: int | None) -> str:
    """Date for the history table: ``05.10.2026`` (with the time if not 23:59 MSK)."""
    if expires_at is None:
        return "бессрочно"
    if is_standard_expiry(expires_at):
        return f"{msk_dt(expires_at):%d.%m.%Y}"
    return ru.format_dt_msk(expires_at)


def _expiry_view(row: UserRow, now: int) -> ExpiryView:
    expires_at = row.expires_at
    if expires_at is None:
        return ExpiryView("none", "bg-secondary-subtle text-secondary-emphasis", "", "бессрочно")
    date_text = ru.format_dt_msk(expires_at) if row.expiry_nonstandard else _expiry_text(expires_at)
    badge = ru.days_left_text(expires_at, now)
    if row.expired:
        return ExpiryView("expired", "text-bg-danger", date_text, badge)
    left = days_left(expires_at, now)
    if left <= 0:
        return ExpiryView("today", "users-expiry-today", date_text, badge)
    if left <= 7:
        return ExpiryView("soon", "text-bg-warning", date_text, badge)
    return ExpiryView("ok", "bg-success-subtle text-success-emphasis", date_text, badge)


def _telegram_view(row: UserRow) -> dict[str, Any] | None:
    """What the summary shows about the Telegram link (``None`` when there is none)."""
    if row.telegram_user_id is None:
        return None
    return {
        "id": row.telegram_user_id,
        "linked_at": row.telegram_linked_at,
        "seen_at": row.telegram_seen_at,
        "state": TELEGRAM_STATE_LABELS.get(row.telegram_state or "", "неизвестно"),
        "state_key": row.telegram_state or "",
    }


def _status_key(row: UserRow) -> str:
    """The badge key: an active user whose term has run out is shown as expired."""
    return "expired" if row.status == UserStatus.ACTIVE and row.expired else row.status


#: ``users.telegram_state`` -> what the card says.
TELEGRAM_STATE_LABELS: Final = {
    "linked": "ещё не писал боту",
    "started": "пишет боту",
    "blocked": "бот заблокирован",
}


def _telegram_title(row: UserRow) -> str:
    """The text alternative of the Telegram mark in the list ('' when not linked)."""
    if row.telegram_user_id is None:
        return ""
    state = TELEGRAM_STATE_LABELS.get(row.telegram_state or "", "")
    return f"Telegram привязан: {state}" if state else "Telegram привязан"


def _list_item(row: UserRow, now: int) -> UserListItem:
    return UserListItem(
        id=row.id,
        username=row.username,
        display_name=row.display_name,
        plan_name=row.plan_name or "—",
        devices_text=_devices_text(row.allowed_devices, row.devices_override),
        expiry=_expiry_view(row, now),
        status_key=_status_key(row),
        category=row.category or "",
        created_text=f"{msk_dt(row.created_at):%d.%m.%Y}",
        deleted=row.status == UserStatus.DELETED,
        telegram_title=_telegram_title(row),
    )


def _record(errors: FormErrors, exc: DomainError, known: Collection[str], **aliases: str) -> None:
    """File a domain error under its form field (``aliases`` maps domain -> form field names)."""
    name = aliases.get(exc.field or "", exc.field)
    if name is not None and name in known:
        errors.add(name, exc.message)
    else:
        errors.general.append(exc.message)


def _year_range_message() -> str:
    return f"Срок: год должен быть от {EXPIRY_MIN_YEAR} до {EXPIRY_MAX_YEAR}"


def _to_card(user_id: int) -> RedirectResponse:
    return RedirectResponse(f"/users/{user_id}", status_code=303)


# --- the list -----------------------------------------------------------------------------------


def parse_list_query(params: Mapping[str, str]) -> ListQuery:
    """Validate and clamp the query string; anything unexpected falls back to the default."""
    status = params.get("status", "")
    expiry = params.get("expiry", "")
    sort = params.get("sort", DEFAULT_SORT)
    plan_raw = params.get("plan", "")
    page_raw = params.get("page", "")
    page = int(page_raw) if re.fullmatch(r"[0-9]{1,6}", page_raw) else 1
    plan = int(plan_raw) if _DIGITS_RE.fullmatch(plan_raw) else 0
    return ListQuery(
        q=_printable(params.get("q", ""), MAX_SEARCH_LEN),
        status=status if status in STATUS_FILTERS else "",
        plan=plan if plan >= 1 else None,
        category=_printable(params.get("category", ""), MAX_CATEGORY_LEN),
        expiry=expiry if expiry in EXPIRY_FILTERS else "",
        sort=sort if sort in SORT_KEYS else DEFAULT_SORT,
        desc=params.get("dir", "") == "desc",
        page=min(max(page, 1), MAX_PAGE),
    )


def _domain_filters(query: ListQuery) -> dict[str, Any]:
    filters: dict[str, Any] = {
        "q": query.q or None,
        "status": query.status or None,
        "plan_id": query.plan,
        "category": query.category or None,
    }
    if query.expiry == "expired":
        filters["expired"] = True
    elif query.expiry == "valid":
        filters["expired"] = False
    elif query.expiry in ("7", "30"):
        filters["expiring_within_days"] = int(query.expiry)
    return filters


def _fallback_sort_key(sort: str) -> Any:
    if sort == "username":
        return lambda row: row.username.lower()
    if sort == "name":
        return lambda row: _fold(row.display_name)
    if sort == "plan":
        return lambda row: _fold(row.plan_name or "")
    if sort == "created":
        return lambda row: row.created_at
    return lambda row: 0  # every row has no expiry: the id decides


async def _list_without_expiry(
    session: AsyncSession, query: ListQuery, *, offset: int, now: int
) -> Page[UserRow]:
    """Users with no expiry date, for the ``expiry=none`` filter.

    ``domain.users.list_users`` has no such filter. It does document that "no expiry sorts as
    infinity", so ``expired=False`` (no expiry or still in the future) sorted by ``expires_at``
    descending lists exactly the users without expiry first. They are read in chunks until the
    first row that has an expiry, then sorted and paged here. The number of queries is
    ``ceil(users without expiry / chunk) + 1`` at most, whatever the page. (If ``list_users``
    ever gains a ``no_expiry`` argument, this function can be replaced by one call.)
    """
    filters = _domain_filters(query)
    filters["expired"] = False
    found: list[UserRow] = []
    scan_offset = 0
    finished = False
    while not finished:
        chunk = await users_domain.list_users(
            session,
            **filters,
            sort="expires_at",
            desc=True,
            limit=_SCAN_CHUNK,
            offset=scan_offset,
            now=now,
        )
        for row in chunk.items:
            if row.expires_at is not None:
                finished = True
                break
            found.append(row)
        if len(chunk.items) < _SCAN_CHUNK:
            finished = True
        scan_offset += _SCAN_CHUNK
    key = _fallback_sort_key(query.sort)
    found.sort(key=lambda row: (key(row), row.id), reverse=query.desc)
    return Page(
        items=found[offset : offset + PAGE_SIZE], total=len(found), limit=PAGE_SIZE, offset=offset
    )


async def _query_users(
    session: AsyncSession, query: ListQuery, *, offset: int, now: int
) -> Page[UserRow]:
    try:
        if query.expiry == "none":
            return await _list_without_expiry(session, query, offset=offset, now=now)
        return await users_domain.list_users(
            session,
            **_domain_filters(query),
            sort=SORT_KEYS[query.sort],
            desc=query.desc,
            limit=PAGE_SIZE,
            offset=offset,
            now=now,
        )
    except ValidationError as exc:  # clamped above, so unreachable; never a 500 for a query string
        raise WebError(400, exc.message) from exc


async def _fetch_page(
    session: AsyncSession, query: ListQuery, now: int
) -> tuple[Page[UserRow], int]:
    """The requested page, or the last one when the page number is beyond the end."""
    page = query.page
    result = await _query_users(session, query, offset=(page - 1) * PAGE_SIZE, now=now)
    if page > 1 and not result.items and result.total > 0:
        page = -(-result.total // PAGE_SIZE)
        result = await _query_users(session, query, offset=(page - 1) * PAGE_SIZE, now=now)
    return result, page


def _base_params(query: ListQuery) -> dict[str, str]:
    params: dict[str, str] = {}
    if query.sort != DEFAULT_SORT:
        params["sort"] = query.sort
    if query.desc:
        params["dir"] = "desc"
    return params


def _chips(counts: Mapping[str, int], query: ListQuery) -> list[Chip]:
    definitions: tuple[tuple[str, str, dict[str, str], str], ...] = (
        ("total", "Всего", {}, "primary"),
        ("active", "Действуют", {"status": "active", "expiry": "valid"}, "success"),
        ("disabled", "Отключены", {"status": "disabled"}, "secondary"),
        ("expired", "Срок истёк", {"status": "active", "expiry": "expired"}, "danger"),
        ("expiring_7d", "Истекают за 7 дней", {"status": "active", "expiry": "7"}, "warning"),
        ("no_expiry", "Без срока", {"expiry": "none"}, "info"),
    )
    chips: list[Chip] = []
    for key, label, params, tone in definitions:
        href_params = {**_base_params(query), **params}
        chips.append(
            Chip(
                label=label,
                count=int(counts.get(key, 0)),
                href="/users" + (f"?{urlencode(href_params)}" if href_params else ""),
                active=(
                    not (query.q or query.plan or query.category)
                    and query.status == params.get("status", "")
                    and query.expiry == params.get("expiry", "")
                ),
                tone=tone,
            )
        )
    return chips


def _sort_links(request: Request, query: ListQuery) -> dict[str, SortLink]:
    links: dict[str, SortLink] = {}
    for key in SORT_KEYS:
        current = query.sort == key
        next_desc = current and not query.desc
        links[key] = SortLink(
            href=url_with(request, sort=key, dir="desc" if next_desc else "asc", page=None),
            arrow=("▼" if query.desc else "▲") if current else "",
            aria=("descending" if query.desc else "ascending") if current else "none",
        )
    return links


@router.get("/users")
async def users_list(request: Request, admin: CurrentAdmin, db: DbSession) -> Response:
    now = _clock(request).now()
    query = parse_list_query(request.query_params)
    page_data, page_no = await _fetch_page(db, query, now)
    counts = await users_domain.counts_summary(db, now)
    plans = await plans_domain.list_plans(db)
    categories = await users_domain.list_categories(db)

    plan_options = [("", "Все тарифы")] + [
        (str(p.id), p.name if p.is_active else f"{p.name} (отключён)") for p in plans
    ]
    if query.plan is not None and str(query.plan) not in {value for value, _ in plan_options}:
        plan_options.append((str(query.plan), f"Тариф №{query.plan}"))
    category_options = [("", "Все категории")] + [(name, name) for name in categories]
    if query.category and query.category not in categories:
        category_options.append((query.category, query.category))

    pages = max(1, -(-page_data.total // PAGE_SIZE))
    items = [_list_item(row, now) for row in page_data.items]
    return render(
        request,
        "users/list.html",
        {
            "items": items,
            "total": page_data.total,
            "page": page_no,
            "pages": pages,
            "first": page_data.offset + 1 if items else 0,
            "last": page_data.offset + len(items),
            "query": query,
            "chips": _chips(counts, query),
            "sort_links": _sort_links(request, query),
            "status_options": STATUS_LABELS,
            "expiry_options": EXPIRY_LABELS,
            "sort_options": SORT_LABELS,
            "plan_options": plan_options,
            "category_options": category_options,
            "show_deleted": query.status == "deleted",
            "page_size": PAGE_SIZE,
        },
    )


# --- create -------------------------------------------------------------------------------------


async def _selectable_plans(session: AsyncSession) -> list[PlanRow]:
    """Active plans a user can be put on (the system 'import' plan is not offered)."""
    return [p for p in await plans_domain.list_plans(session, active_only=True) if not p.is_system]


def _plan_period_end(plan: PlanRow, today: date) -> str:
    if plan.period_unit not in ("day", "month") or plan.period_count is None:
        return ""
    unit: Any = plan.period_unit
    try:
        return add_period(today, unit, plan.period_count).isoformat()
    except ValueError:
        return ""


async def _new_page(
    request: Request, session: AsyncSession, form: FormView | None = None, status_code: int = 200
) -> Response:
    today = today_msk(_clock(request))
    plans = await _selectable_plans(session)
    options = [PlanOption(p.id, p.name, _plan_period_end(p, today)) for p in plans]
    if form is None:
        first = options[0] if options else None
        form = FormView(
            values={
                "username": "",
                "display_name": "",
                "plan_id": str(first.id) if first else "",
                "expires_on": first.period_end if first else "",
                "email": "",
                "category": "",
                "notes": "",
                "devices_override": "",
            }
        )
    selected = form.values.get("plan_id", "")
    return render(
        request,
        "users/new.html",
        {
            "form": form,
            "plan_options": options,
            "plans_missing": not options,
            "default_period_end": next(
                (o.period_end for o in options if str(o.id) == selected), ""
            ),
            "categories": await users_domain.list_categories(session),
        },
        status_code=status_code,
    )


@router.get("/users/new")
async def user_new(request: Request, admin: CurrentAdmin, db: DbSession) -> Response:
    return await _new_page(request, db)


@router.post("/users")
async def user_create(request: Request, admin: CurrentAdmin, sm: Sessionmaker) -> Response:
    form = await read_form(request)
    errors = FormErrors()
    plan_id = field_int(form, "plan_id", errors, label="Тариф", minimum=1)
    expires_on = field_date(form, "expires_on", errors, label="Срок действия", required=False)
    devices = field_int(
        form,
        "devices_override",
        errors,
        label="Лимит устройств",
        required=False,
        minimum=1,
        maximum=MAX_DEVICES,
    )
    today = today_msk(_clock(request))
    if expires_on is not None and not errors:
        if not EXPIRY_MIN_YEAR <= expires_on.year <= EXPIRY_MAX_YEAR:
            errors.add("expires_on", _year_range_message())
        elif expires_on < today:
            errors.add(
                "expires_on",
                "Эта дата уже прошла: выберите сегодняшнюю или более позднюю дату. "
                "Чтобы закрыть доступ, создайте пользователя и отключите его.",
            )
    created: tuple[int, str] | None = None
    welcome_user: int | None = None
    if not errors and plan_id is not None:
        try:
            async with write_tx(sm) as session:
                await _refuse_system_plan(session, plan_id)
                user = await users_domain.create_user(
                    session,
                    actor=admin.actor,
                    username=form.get("username", ""),
                    display_name=form.get("display_name", ""),
                    plan_id=plan_id,
                    expires_on=expires_on,
                    email=form.get("email", ""),
                    category=form.get("category", ""),
                    notes=form.get("notes", ""),
                    devices_override=devices,
                    clock=_clock(request),
                )
                created = (user.id, user.username)
                welcome_user = user.id
        except DomainError as exc:
            _record(errors, exc, NEW_FIELDS)
    if created is None:
        view = FormView(
            values={name: form.get(name, "") for name in sorted(NEW_FIELDS)},
            errors=dict(errors.fields),
            general=list(errors.general),
        )
        async with read_session(sm) as session:
            return await _new_page(request, session, view, status_code=422)
    flash(request, f"Пользователь {created[1]} создан.")
    if welcome_user is not None:
        await _queue_welcome_after_create(request, sm, welcome_user)
    return _to_card(created[0])


async def _queue_welcome_after_create(
    request: Request, sm: async_sessionmaker[AsyncSession], user_id: int
) -> None:
    """Queue the first-connection message after the new user is committed (T13).

    A separate transaction: a failing message (no template, a full disk) must never undo or hide
    the creation. Nothing is flashed on success or on a quiet skip (observe mode, no address): the
    journal of notifications shows the row, and the card has the "Отправить ссылки" button.
    """
    try:
        async with write_tx(sm) as session:
            user = await users_domain.get_user(session, user_id)
            await user_notices.queue_welcome(session, user, now=int(_clock(request).now()))
    except Exception as exc:  # the user is already created; only the message is lost
        logger.warning(
            "welcome message for user %s was not queued (%s)", user_id, type(exc).__name__
        )


# --- the card -----------------------------------------------------------------------------------


def _actor_label(actor: str, admins: Mapping[int, str]) -> str:
    kind, _, ident = actor.partition(":")
    if kind == "admin" and ident.isdigit():
        return admins.get(int(ident)) or f"администратор №{ident}"
    return {
        "cli": "консоль",
        "worker": "система",
        "anon": "аноним",
        "adminbot": "админ-бот",
        "bot": "бот",
        "node": "нода",
    }.get(kind, actor)


def _link_views(links: list[Any]) -> list[LinkView]:
    views: list[LinkView] = []
    for link in links:
        try:
            qr: str | None = qr_svg_data_uri(link.web_url)
        except ValueError:
            qr = None
        views.append(
            LinkView(
                link.label,
                link.url,
                link.web_url,
                link.host,
                link.port,
                qr,
                bool(getattr(link, "ru_blocked", False)),
            )
        )
    return views


def _history_view(
    period: SubscriptionPeriod, plans: Mapping[int, str], admins: Mapping[int, str]
) -> HistoryView:
    def plan_name(plan_id: int | None) -> str:
        return "—" if plan_id is None else plans.get(plan_id, f"тариф №{plan_id}")

    starts = period.prev_plan_id is None and period.prev_expires_at is None
    plan_change = None
    if period.prev_plan_id != period.new_plan_id:
        plan_change = (
            f"тариф: {plan_name(period.new_plan_id)}"
            if period.prev_plan_id is None
            else f"тариф: {plan_name(period.prev_plan_id)} → {plan_name(period.new_plan_id)}"
        )
    return HistoryView(
        created_text=ru.format_dt_msk(period.created_at),
        source=SOURCE_LABELS.get(period.source, period.source),
        prev_expiry="—" if starts else _expiry_text(period.prev_expires_at),
        new_expiry=_expiry_text(period.new_expires_at),
        plan_change=plan_change,
        who=_actor_label(period.created_by, admins),
        comment=period.comment,
        rolled_back=period.rolled_back_at is not None,
    )


async def _load_card(session: AsyncSession, user_id: int, *, now: int) -> CardData:
    """Everything the card shows, from a read-only session. 404 for unknown/system/deleted."""
    try:
        user = await users_domain.get_user(session, user_id)
    except NotFound as exc:
        raise _not_found() from exc
    if user.is_system or user.status == UserStatus.DELETED:
        raise _not_found()
    row = await users_domain.get_user_row(session, user_id, now=now)
    links_error = False
    links: list[LinkView] = []
    try:
        links = _link_views(await users_domain.links_for_user(session, user))
    except ValueError:  # a broken entry point row; the message could name a host, not a secret
        logger.exception("cannot build the links of user %s", user_id)
        links_error = True
    plans = await plans_domain.list_plans(session)
    plan_names = {p.id: p.name for p in plans}
    admins = {
        int(admin_id): name
        for admin_id, name in (await session.execute(select(Admin.id, Admin.username))).all()
    }
    periods = (
        await session.scalars(
            select(SubscriptionPeriod)
            .where(SubscriptionPeriod.user_id == user_id)
            .order_by(SubscriptionPeriod.created_at.desc(), SubscriptionPeriod.id.desc())
            .limit(HISTORY_LIMIT + 1)
        )
    ).all()
    entries = (
        await session.scalars(
            select(AuditLog)
            .where(
                AuditLog.entity_type == "user",
                AuditLog.entity_id == user_id,
                AuditLog.action != LINKS_VIEWED,
            )
            .order_by(AuditLog.at.desc(), AuditLog.id.desc())
            .limit(AUDIT_LIMIT)
        )
    ).all()
    views_count, last_view_at = (
        await session.execute(
            select(func.count(), func.max(AuditLog.at)).where(
                AuditLog.entity_type == "user",
                AuditLog.entity_id == user_id,
                AuditLog.action == LINKS_VIEWED,
            )
        )
    ).one()
    return CardData(
        row=row,
        links=links,
        links_error=links_error,
        secret_rotated_at=user.secret_rotated_at,
        legacy_peak_ips=user.legacy_peak_ips,
        legacy_peak_at=user.legacy_peak_at,
        history=[_history_view(p, plan_names, admins) for p in periods[:HISTORY_LIMIT]],
        history_truncated=len(periods) > HISTORY_LIMIT,
        audit=[
            AuditView(
                at_text=ru.format_dt_msk(entry.at),
                actor=_actor_label(entry.actor, admins),
                action=ACTION_LABELS.get(entry.action, entry.action),
                summary=_audit_summary(entry.action, entry.summary),
            )
            for entry in entries
        ],
        views_count=int(views_count),
        last_view_at=last_view_at,
        plans=plans,
        categories=await users_domain.list_categories(session),
    )


def _card_forms(row: UserRow) -> dict[str, FormView]:
    return {
        "edit": FormView(
            values={
                "display_name": row.display_name,
                "email": row.email or "",
                "category": row.category or "",
                "notes": row.notes or "",
                "devices_override": (
                    "" if row.devices_override is None else str(row.devices_override)
                ),
                "notify_email": "1" if row.notify_email else "",
                "notify_telegram": "1" if row.notify_telegram else "",
            }
        ),
        "telegram": FormView(
            values={
                "telegram_user_id": ""
                if row.telegram_user_id is None
                else str(row.telegram_user_id)
            }
        ),
        "plan": FormView(values={"plan_id": str(row.plan_id or ""), "plan_comment": ""}),
        "expiry": FormView(
            values={
                "expires_on": (
                    "" if row.expires_at is None else expiry_date(row.expires_at).isoformat()
                ),
                "expiry_comment": "",
                "confirm_past": "",
            }
        ),
        "status": FormView(values={"reason": DisabledReason.ADMIN.value, "status_comment": ""}),
        "sendlinks": FormView(),
        "rotate": FormView(),
        "delete": FormView(),
    }


async def _render_card(
    request: Request,
    sm: async_sessionmaker[AsyncSession],
    admin: Any,
    user_id: int,
    *,
    status_code: int = 200,
    failed: tuple[str, FormView] | None = None,
) -> Response:
    """Build the card page. This is the only place the links are shown, and it audits that."""
    clock = _clock(request)
    now = clock.now()
    async with read_session(sm) as session:
        data = await _load_card(session, user_id, now=now)
    if data.links:
        async with write_tx(sm) as session:
            await audit.record(
                session,
                actor=admin.actor,
                action=LINKS_VIEWED,
                entity_type="user",
                entity_id=user_id,
                summary=f"Просмотр ссылок пользователя {data.row.username}",
                diff={"links": len(data.links)},
                ip=admin.ip,
                request_id=request_id_var.get(),
                now=now,
            )
    forms = _card_forms(data.row)
    open_form = None
    failed_messages: list[str] = []
    if failed is not None:
        open_form, forms[failed[0]] = failed[0], failed[1]
        failed_messages = [*failed[1].general, *failed[1].errors.values()]
    plan = next((p for p in data.plans if p.id == data.row.plan_id), None)
    plan_options = [(str(p.id), p.name) for p in data.plans if p.is_active and not p.is_system]
    if plan is not None and plan.is_system:
        # "Not assigned yet" (imported): the admin must pick a real plan, so nothing is preselected.
        plan_options.insert(0, ("", "Выберите тариф"))
        if failed is None:
            forms["plan"].values["plan_id"] = ""
    elif plan is not None and str(plan.id) not in {v for v, _ in plan_options}:
        plan_options.insert(0, (str(plan.id), f"{plan.name} (текущий)"))
    return render(
        request,
        "users/detail.html",
        {
            "row": data.row,
            "expiry": _expiry_view(data.row, now),
            "status_key": _status_key(data.row),
            "reason_text": (
                REASON_LABELS.get(data.row.disabled_reason or "", data.row.disabled_reason)
                if data.row.status == UserStatus.DISABLED
                else None
            ),
            "plan_kind": KIND_LABELS.get(plan.kind, plan.kind) if plan else None,
            "devices_text": _devices_text(data.row.allowed_devices, data.row.devices_override),
            "telegram": _telegram_view(data.row),
            "links": data.links,
            "links_error": data.links_error,
            "secret_rotated_at": data.secret_rotated_at,
            "legacy_peak_ips": data.legacy_peak_ips,
            "legacy_peak_at": data.legacy_peak_at,
            "history": data.history,
            "history_truncated": data.history_truncated,
            "history_limit": HISTORY_LIMIT,
            "audit_entries": data.audit,
            "views_count": data.views_count,
            "last_view_at": data.last_view_at,
            "forms": forms,
            "open_form": open_form,
            "failed_title": FORM_TITLES.get(open_form or "", ""),
            "failed_messages": failed_messages,
            "normalize_date": (
                expiry_date(data.row.expires_at).isoformat()
                if data.row.expiry_nonstandard and data.row.expires_at is not None
                else ""
            ),
            "plan_options": plan_options,
            "categories": data.categories,
            "reason_options": [(key, text) for key, text in REASON_LABELS.items()],
            "audit_limit": AUDIT_LIMIT,
        },
        status_code=status_code,
    )


async def _card_error(
    request: Request,
    sm: async_sessionmaker[AsyncSession],
    admin: Any,
    user_id: int,
    form_key: str,
    values: dict[str, str],
    errors: FormErrors,
    conflict: tuple[int, str] | None = None,
) -> Response:
    view = FormView(
        values=values, errors=dict(errors.fields), general=list(errors.general), conflict=conflict
    )
    return await _render_card(request, sm, admin, user_id, status_code=422, failed=(form_key, view))


async def _live_user(session: AsyncSession, user_id: int) -> User:
    """A live (not deleted, not system) user, or a 404."""
    try:
        user = await users_domain.get_user(session, user_id)
    except NotFound as exc:
        raise _not_found() from exc
    if user.is_system or user.status == UserStatus.DELETED:
        raise _not_found()
    return user


async def _require_live_user(session: AsyncSession, user_id: int) -> str:
    """The user name of a live (not deleted, not system) user, or a 404."""
    return (await _live_user(session, user_id)).username


async def _refuse_system_plan(
    session: AsyncSession, plan_id: int, *, current_plan_id: int | None = None
) -> None:
    """The system 'import' plan means "not assigned yet": it is never offered, so a request that
    names it was crafted. Keeping the user on it (``current_plan_id``) is a harmless no-op."""
    plan = await session.get(Plan, plan_id) if is_row_id(plan_id) else None
    if plan is not None and plan.code == IMPORT_PLAN_CODE and plan.id != current_plan_id:
        raise ValidationError("Этот тариф нельзя назначить вручную: выберите другой.", "plan_id")


@router.get("/users/{user_id}")
async def user_card(
    request: Request, user_id: UserId, admin: CurrentAdmin, sm: Sessionmaker
) -> Response:
    return await _render_card(request, sm, admin, user_id)


# --- single-user actions ------------------------------------------------------------------------


@router.post("/users/{user_id}/edit")
async def user_edit(
    request: Request, user_id: UserId, admin: CurrentAdmin, sm: Sessionmaker
) -> Response:
    form = await read_form(request)
    errors = FormErrors()
    devices = field_int(
        form,
        "devices_override",
        errors,
        label="Лимит устройств",
        required=False,
        minimum=1,
        maximum=MAX_DEVICES,
    )
    if not errors:
        try:
            async with write_tx(sm) as session:
                await _require_live_user(session, user_id)
                await users_domain.update_user(
                    session,
                    user_id,
                    actor=admin.actor,
                    clock=_clock(request),
                    display_name=form.get("display_name", ""),
                    email=form.get("email", ""),
                    notify_email=field_bool(form, "notify_email"),
                    notify_telegram=field_bool(form, "notify_telegram"),
                    category=form.get("category", ""),
                    notes=form.get("notes", ""),
                    devices_override=devices,
                )
        except DomainError as exc:
            _record(errors, exc, EDIT_FIELDS)
    if errors:
        values = {
            name: form.get(name, "")
            for name in ("display_name", "email", "category", "notes", "devices_override")
        }
        for flag in ("notify_email", "notify_telegram"):
            values[flag] = "1" if field_bool(form, flag) else ""
        return await _card_error(request, sm, admin, user_id, "edit", values, errors)
    flash(request, "Данные пользователя сохранены.")
    return _to_card(user_id)


@router.post("/users/{user_id}/telegram")
async def user_telegram(
    request: Request, user_id: UserId, admin: CurrentAdmin, sm: Sessionmaker
) -> Response:
    """Paste the Telegram ID of the user (it is the link to the bot) or clear it to unlink."""
    form = await read_form(request)
    errors = FormErrors()
    raw = form.get("telegram_user_id", "").strip()
    tg_id: int | None = None
    if raw:
        if _TG_ID_RE.fullmatch(raw) and raw.isascii():
            tg_id = int(raw)
        else:
            errors.add(
                "telegram_user_id", "Telegram ID — положительное целое число (цифры без пробелов)."
            )
    conflict: tuple[int, str] | None = None
    if not errors:
        try:
            async with write_tx(sm) as session:
                await _require_live_user(session, user_id)
                await telegram_domain.set_telegram_id(
                    session, user_id, tg_id, actor=admin.actor, now=_clock(request).now()
                )
        except telegram_domain.TelegramIdTaken as exc:
            errors.add("telegram_user_id", exc.message)
            conflict = (exc.user_id, exc.username)
        except DomainError as exc:
            _record(errors, exc, {"telegram_user_id"})
    if errors:
        return await _card_error(
            request, sm, admin, user_id, "telegram", {"telegram_user_id": raw}, errors, conflict
        )
    flash(request, "Telegram ID привязан." if tg_id is not None else "Telegram отвязан.")
    return _to_card(user_id)


@router.post("/users/{user_id}/send-links")
async def user_send_links(
    request: Request, user_id: UserId, admin: CurrentAdmin, sm: Sessionmaker
) -> Response:
    """Queue the welcome message again (T13); the once-only key does not apply to the button."""
    form = await read_form(request)
    errors = FormErrors()
    if not field_bool(form, "confirm_send_links"):
        errors.add(
            "confirm_send_links", "Подтвердите отправку: ссылки содержат секрет пользователя."
        )
        return await _card_error(request, sm, admin, user_id, "sendlinks", {}, errors)
    now = int(_clock(request).now())
    async with write_tx(sm) as session:
        user = await _live_user(session, user_id)
        result = await user_notices.queue_welcome(session, user, now=now, resend=True)
        if result.queued:
            await audit.record(
                session,
                actor=admin.actor,
                action="user.send_links",
                entity_type="user",
                entity_id=user_id,
                summary=f"Пользователю {user.username} отправлены ссылки для подключения",
                diff={"username": user.username},
                ip=admin.ip,
                request_id=request_id_var.get(),
                now=now,
            )
    if result.queued:
        flash(request, "Ссылки отправлены")
    else:
        flash(request, f"Ссылки не отправлены. {result.reason}", "warning")
    return _to_card(user_id)


@router.post("/users/{user_id}/plan")
async def user_plan(
    request: Request, user_id: UserId, admin: CurrentAdmin, sm: Sessionmaker
) -> Response:
    form = await read_form(request)
    errors = FormErrors()
    plan_id = field_int(form, "plan_id", errors, label="Тариф", minimum=1)
    if not errors and plan_id is not None:
        try:
            async with write_tx(sm) as session:
                user = await _live_user(session, user_id)
                await _refuse_system_plan(session, plan_id, current_plan_id=user.plan_id)
                await users_domain.set_plan(
                    session,
                    user_id,
                    actor=admin.actor,
                    plan_id=plan_id,
                    comment=form.get("plan_comment", ""),
                    clock=_clock(request),
                )
        except DomainError as exc:
            _record(errors, exc, {"plan_id", "plan_comment"}, comment="plan_comment")
    if errors:
        values = {"plan_id": form.get("plan_id", ""), "plan_comment": form.get("plan_comment", "")}
        return await _card_error(request, sm, admin, user_id, "plan", values, errors)
    flash(request, "Тариф изменён.")
    return _to_card(user_id)


@router.post("/users/{user_id}/expiry")
async def user_expiry(
    request: Request, user_id: UserId, admin: CurrentAdmin, sm: Sessionmaker
) -> Response:
    form = await read_form(request)
    errors = FormErrors()
    clock = _clock(request)
    expires_on = field_date(form, "expires_on", errors, label="Срок действия", required=False)
    if (
        expires_on is not None
        and not errors
        and not (EXPIRY_MIN_YEAR <= expires_on.year <= EXPIRY_MAX_YEAR)
    ):
        errors.add("expires_on", _year_range_message())
    if (
        not errors
        and expires_on is not None
        and expiry_ts(expires_on) <= clock.now()
        and not field_bool(form, "confirm_past")
    ):
        errors.add(
            "confirm_past",
            "Срок уже прошёл: доступ будет отключён сразу. Отметьте подтверждение.",
        )
    if not errors:
        try:
            async with write_tx(sm) as session:
                await _require_live_user(session, user_id)
                await users_domain.set_expiry(
                    session,
                    user_id,
                    actor=admin.actor,
                    expires_on=expires_on,
                    comment=form.get("expiry_comment", ""),
                    clock=clock,
                )
        except DomainError as exc:
            _record(
                errors,
                exc,
                {"expires_on", "expiry_comment"},
                comment="expiry_comment",
            )
    if errors:
        values = {
            "expires_on": form.get("expires_on", ""),
            "expiry_comment": form.get("expiry_comment", ""),
            "confirm_past": "1" if field_bool(form, "confirm_past") else "",
        }
        return await _card_error(request, sm, admin, user_id, "expiry", values, errors)
    flash(request, "Срок обновлён.")
    return _to_card(user_id)


@router.post("/users/{user_id}/status")
async def user_status(
    request: Request, user_id: UserId, admin: CurrentAdmin, sm: Sessionmaker
) -> Response:
    form = await read_form(request)
    errors = FormErrors()
    action = form.get("action", "")
    if action not in ("disable", "enable"):
        errors.general.append("Неизвестное действие.")
    else:
        try:
            async with write_tx(sm) as session:
                await _require_live_user(session, user_id)
                await users_domain.set_status(
                    session,
                    user_id,
                    actor=admin.actor,
                    status="disabled" if action == "disable" else "active",
                    reason=(form.get("reason", "") or None) if action == "disable" else None,
                    comment=form.get("status_comment", ""),
                    clock=_clock(request),
                )
        except DomainError as exc:
            _record(errors, exc, {"reason", "status_comment"}, comment="status_comment")
    if errors:
        values = {
            "reason": form.get("reason", ""),
            "status_comment": form.get("status_comment", ""),
        }
        return await _card_error(request, sm, admin, user_id, "status", values, errors)
    flash(request, "Пользователь отключён." if action == "disable" else "Пользователь включён.")
    return _to_card(user_id)


@router.post("/users/{user_id}/rotate-secret")
async def user_rotate_secret(
    request: Request, user_id: UserId, admin: CurrentAdmin, sm: Sessionmaker
) -> Response:
    form = await read_form(request)
    errors = FormErrors()
    if not field_bool(form, "confirm_rotate"):
        errors.add("confirm_rotate", "Подтвердите, что понимаете последствия смены секрета.")
    else:
        try:
            async with write_tx(sm) as session:
                await _require_live_user(session, user_id)
                await users_domain.rotate_secret(
                    session, user_id, actor=admin.actor, clock=_clock(request)
                )
        except DomainError as exc:
            _record(errors, exc, {"confirm_rotate"})
    if errors:
        return await _card_error(request, sm, admin, user_id, "rotate", {}, errors)
    flash(request, "Секрет сменён. Старые ссылки перестанут работать; новые показаны ниже.")
    return _to_card(user_id)


@router.post("/users/{user_id}/delete")
async def user_delete(
    request: Request, user_id: UserId, admin: CurrentAdmin, sm: Sessionmaker
) -> Response:
    form = await read_form(request)
    errors = FormErrors()
    username = ""
    try:
        async with write_tx(sm) as session:
            username = await _require_live_user(session, user_id)
            if form.get("confirm_username", "").strip() != username:
                errors.add("confirm_username", "Введите имя пользователя точно, как оно написано.")
            else:
                await users_domain.soft_delete_user(
                    session, user_id, actor=admin.actor, clock=_clock(request)
                )
    except DomainError as exc:
        _record(errors, exc, {"confirm_username"})
    if errors:
        values = {"confirm_username": form.get("confirm_username", "")}
        return await _card_error(request, sm, admin, user_id, "delete", values, errors)
    flash(request, f"Пользователь {username} удалён.")
    return RedirectResponse("/users", status_code=303)
