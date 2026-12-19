"""The Audit log screen ("Журнал аудита", design 3, 11.4, 4.1): a read-only, filterable journal.

====================================  =====================================================
``GET  /audit``                       newest first, 100 per page, filters in the query string
====================================  =====================================================

Query parameters (all optional): ``actor`` (substring), ``action`` (prefix), ``entity_type`` and
``entity_id``, ``date_from`` and ``date_to`` (``YYYY-MM-DD``, Moscow days, both inclusive),
``q`` (text in the summary) and ``page``.

Decisions where the design is silent (the safer option was taken):

* **Filters are validated, not trusted.** Text is stripped of control characters and cut to
  :data:`MAX_FILTER_LEN`; the entity type must look like an identifier; the entity number is a
  positive integer and needs a type; dates are ``YYYY-MM-DD`` within 2000..2100 and ``from`` may
  not be after ``to``. A bad value answers ``422`` with the form re-rendered (values kept, the
  message under the field) and **no table**: a log that silently ignored a filter would be read
  as "nothing happened". The page number is only clamped (beyond the end: the last page).
* **Masked twice, by two maskers.** ``domain.audit.record`` masks ``summary`` and ``diff_json``
  when a row is written; the same masking runs again before anything is rendered, followed by
  the general log redactor (:mod:`mtpanel.redact`, which also knows password hashes and
  ``key=value`` forms), so a row that was written by another path (or before the masker existed)
  cannot show a proxy secret, an ``ee`` link, a token or a password hash. Mapping keys count
  too, not only values. A secret with no recognisable shape and no telling key cannot be found
  by either; the domain must keep such values out of the log.
* **Diffs are bounded.** ``diff_json`` is parsed, masked and pretty-printed; more than
  :data:`MAX_DIFF_CHARS` characters are cut with a note (a 64 KiB diff on each of 100 rows would
  make the page unusable). Unparsable text is shown masked as it is. Everything is escaped by the
  template; ``<details>`` is plain HTML, no script.
* **Links only to objects that have a card**: a user that exists and is not deleted, a server
  that is not removed (:func:`~mtpanel.domain.audit_query.linkable_entities`); the link target
  is built from the integer id, never from stored text.
* ``/audit`` never writes: no audit row is added for looking at the log (it would feed itself).
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import date, datetime, time, timedelta
from typing import Any, Final

from fastapi import APIRouter, Request
from fastapi.responses import Response
from sqlalchemy.ext.asyncio import AsyncSession

from mtpanel.domain import audit as audit_domain
from mtpanel.domain import audit_query
from mtpanel.domain.audit_query import AuditRow
from mtpanel.domain.errors import ValidationError, is_row_id
from mtpanel.domain.users import Page
from mtpanel.redact import redact_obj, redact_text
from mtpanel.timeutil import MSK
from mtpanel.web.deps import CurrentAdmin, DbSession, render
from mtpanel.web.forms import FormErrors
from mtpanel.web.nav import NavItem
from mtpanel.web.routes.backups import number_ru, safe_epoch

__all__ = ["NAV", "AuditView", "build_views", "router"]

router = APIRouter()
NAV = [NavItem("Журнал аудита", "/audit", order=80)]

PAGE_SIZE: Final = 100
MAX_PAGE: Final = 100_000
MAX_FILTER_LEN: Final = 100
MAX_DIFF_CHARS: Final = 6000
MIN_YEAR: Final = 2000
MAX_YEAR: Final = 2100

#: The entity types the domain records, shown by name; anything else is shown as stored.
ENTITY_LABELS: Final = {
    "user": "Пользователь",
    "plan": "Тариф",
    "node": "Сервер",
    "entry_point": "Точка входа",
    "admin": "Администратор",
    "backup": "Резервная копия",
}
#: entity type -> card path of that type (``{id}`` is an integer).
CARD_PATHS: Final = {"user": "/users/{id}", "node": "/servers/{id}"}
ACTION_PREFIXES: Final = (
    "admin",
    "auth",
    "backup",
    "entry_point",
    "import",
    "node",
    "plan",
    "restore",
    "telegram",
    "user",
)

_ENTITY_TYPE_RE: Final = re.compile(r"[a-z][a-z0-9_]{0,39}")
_DIGITS_RE: Final = re.compile(r"[0-9]{1,18}")
_PAGE_RE: Final = re.compile(r"[0-9]{1,6}")
#: Where an action name may wrap: right after a "." or "_" ("restore." "safe_" "mode." "enter").
_ACTION_BREAK_RE: Final = re.compile(r"(?<=[._])")
_DATE_RE: Final = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")


@dataclass(frozen=True, slots=True)
class AuditFilters:
    """The validated query: what the form shows (``raw``) and what the domain gets."""

    actor: str = ""
    action: str = ""
    entity_type: str = ""
    entity_id: str = ""
    date_from: str = ""
    date_to: str = ""
    q: str = ""
    page: int = 1
    errors: dict[str, str] = field(default_factory=dict)
    since: int | None = None
    until: int | None = None
    entity_id_value: int | None = None

    @property
    def filtered(self) -> bool:
        return any(
            (
                self.actor,
                self.action,
                self.entity_type,
                self.entity_id,
                self.date_from,
                self.date_to,
                self.q,
            )
        )


def _printable(value: str, limit: int = MAX_FILTER_LEN) -> str:
    return "".join(ch for ch in value if ch.isprintable()).strip()[:limit]


def _msk_start(day: date) -> int:
    return int(datetime.combine(day, time.min, tzinfo=MSK).timestamp())


def _parse_day(raw: str, name: str, label: str, errors: FormErrors) -> date | None:
    if not raw:
        return None
    try:
        if _DATE_RE.fullmatch(raw) is None:
            raise ValueError(raw)
        day = date.fromisoformat(raw)
    except ValueError:
        errors.add(name, f"Поле «{label}»: дата в формате ГГГГ-ММ-ДД.")
        return None
    if not MIN_YEAR <= day.year <= MAX_YEAR:
        errors.add(name, f"Поле «{label}»: год от {MIN_YEAR} до {MAX_YEAR}.")
        return None
    return day


def parse_filters(params: Mapping[str, str]) -> AuditFilters:
    """Validate and clamp the query string (see the module docstring)."""
    errors = FormErrors()
    actor = _printable(params.get("actor", ""))
    action = _printable(params.get("action", ""))
    entity_type = _printable(params.get("entity_type", ""), 40)
    entity_raw = _printable(params.get("entity_id", ""), 40)
    date_from = _printable(params.get("date_from", ""), 10)
    date_to = _printable(params.get("date_to", ""), 10)
    text = _printable(params.get("q", ""))
    page_raw = params.get("page", "")
    page = min(max(int(page_raw), 1), MAX_PAGE) if _PAGE_RE.fullmatch(page_raw) else 1

    if entity_type and _ENTITY_TYPE_RE.fullmatch(entity_type) is None:
        errors.add("entity_type", "Тип объекта: латинские буквы, цифры и «_».")
    entity_id: int | None = None
    if entity_raw:
        number = int(entity_raw) if _DIGITS_RE.fullmatch(entity_raw) else 0
        if not is_row_id(number) or number < 1:
            errors.add("entity_id", "Номер объекта: целое число от 1.")
        elif not entity_type:
            errors.add("entity_id", "Номер объекта указывается вместе с типом объекта.")
        else:
            entity_id = number

    first = _parse_day(date_from, "date_from", "С даты", errors)
    last = _parse_day(date_to, "date_to", "По дату", errors)
    if first and last and first > last:
        errors.add("date_to", "Дата «По дату» раньше даты «С даты».")
    since = _msk_start(first) if first and "date_from" not in errors.fields else None
    until = (
        _msk_start(last + timedelta(days=1)) if last and "date_to" not in errors.fields else None
    )
    return AuditFilters(
        actor=actor,
        action=action,
        entity_type=entity_type,
        entity_id=entity_raw,
        date_from=date_from,
        date_to=date_to,
        q=text,
        page=page,
        errors=dict(errors.fields),
        since=since,
        until=until,
        entity_id_value=entity_id,
    )


# --- display models ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class AuditView:
    """An audit row prepared for display: masked texts, a card link only where one exists."""

    id: int
    at: int
    actor: str
    ip: str | None
    action: str
    action_parts: tuple[str, ...]
    entity_label: str | None
    entity_id: int | None
    entity_href: str | None
    summary: str | None
    diff_text: str | None
    diff_cut: bool
    request_id: str | None


def _masked_text(value: str | None) -> str | None:
    if value is None:
        return None
    return redact_text(str(audit_domain.mask_secrets(value)))


def pretty_diff(diff_json: str | None) -> tuple[str | None, bool]:
    """``(masked pretty JSON or masked raw text, cut?)`` for a stored ``diff_json``."""
    if not diff_json:
        return None, False
    try:
        parsed: Any = json.loads(diff_json)
    except ValueError:
        text = redact_text(str(audit_domain.mask_secrets(diff_json)))
    else:
        text = json.dumps(
            redact_obj(audit_domain.mask_secrets(parsed)),
            ensure_ascii=False,
            indent=2,
            sort_keys=True,
        )
    if len(text) > MAX_DIFF_CHARS:
        return text[:MAX_DIFF_CHARS], True
    return text, False


def _entity_text(entity_type: str | None) -> str | None:
    if entity_type is None:
        return None
    return ENTITY_LABELS.get(entity_type, entity_type)


async def build_views(session: AsyncSession, rows: Sequence[AuditRow]) -> list[AuditView]:
    """Display models for ``rows`` (one existence check per entity type, not per row)."""
    linkable = await audit_query.linkable_entities(
        session, [(row.entity_type, row.entity_id) for row in rows]
    )
    views: list[AuditView] = []
    for row in rows:
        href: str | None = None
        if (
            row.entity_type is not None
            and row.entity_id is not None
            and (row.entity_type, row.entity_id) in linkable
        ):
            href = CARD_PATHS[row.entity_type].format(id=int(row.entity_id))
        diff_text, cut = pretty_diff(row.diff_json)
        action = _masked_text(row.action) or ""
        views.append(
            AuditView(
                id=row.id,
                at=safe_epoch(row.at) or 0,
                actor=_masked_text(row.actor) or "",
                ip=_masked_text(row.ip),
                action=action,
                action_parts=tuple(_ACTION_BREAK_RE.split(action)),
                entity_label=_entity_text(row.entity_type),
                entity_id=row.entity_id,
                entity_href=href,
                summary=_masked_text(row.summary),
                diff_text=diff_text,
                diff_cut=cut,
                request_id=_masked_text(row.request_id),
            )
        )
    return views


# --- the page ---------------------------------------------------------------------------------


async def _fetch(session: AsyncSession, query: AuditFilters, page: int) -> Page[AuditRow]:
    try:
        return await audit_query.list_audit(
            session,
            actor=query.actor or None,
            action=query.action or None,
            entity_type=query.entity_type or None,
            entity_id=query.entity_id_value,
            since=query.since,
            until=query.until,
            text=query.q or None,
            limit=PAGE_SIZE,
            offset=(page - 1) * PAGE_SIZE,
        )
    except ValidationError:  # validated above, so unreachable; a query string is never a 500
        return Page(items=[], total=0, limit=PAGE_SIZE, offset=0)


@router.get("/audit")
async def audit_list(request: Request, admin: CurrentAdmin, db: DbSession) -> Response:
    query = parse_filters(request.query_params)
    context: dict[str, Any] = {
        "query": query,
        "errors": query.errors,
        "entity_options": entity_options(query.entity_type),
        "action_prefixes": ACTION_PREFIXES,
        "items": [],
        "total_text": "0",
        "page": 1,
        "pages": 1,
        "first_text": "0",
        "last_text": "0",
        "page_size": PAGE_SIZE,
        "max_diff_chars": MAX_DIFF_CHARS,
    }
    if query.errors:
        return render(request, "audit/list.html", context, status_code=422)
    page_no = query.page
    result = await _fetch(db, query, page_no)
    if page_no > 1 and not result.items and result.total > 0:  # beyond the end: the last page
        page_no = -(-result.total // PAGE_SIZE)
        result = await _fetch(db, query, page_no)
    items = await build_views(db, result.items)
    context.update(
        items=items,
        total_text=number_ru(result.total),
        page=page_no,
        pages=max(1, -(-result.total // PAGE_SIZE)),
        first_text=number_ru(result.offset + 1 if items else 0),
        last_text=number_ru(result.offset + len(items)),
    )
    return render(request, "audit/list.html", context)


def entity_options(current: str) -> list[tuple[str, str]]:
    """``(value, label)`` pairs of the entity type select; an unknown valid type is kept."""
    options = [("", "Любой объект")] + [(key, label) for key, label in ENTITY_LABELS.items()]
    if current and current not in ENTITY_LABELS and _ENTITY_TYPE_RE.fullmatch(current):
        options.append((current, current))
    return options
