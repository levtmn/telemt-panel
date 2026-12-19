"""Read-only queries over the audit trail (design 11.4) for the audit screen and the overview.

:mod:`mtpanel.domain.audit` writes the rows; this module only reads them. It never adds, changes
or deletes anything, never commits, and works on the read-only session of a request.

* :func:`list_audit` is a filtered, newest-first page plus the total that matches the filters.
* :func:`recent_audit` is the newest few rows without the count (the overview widget).
* :func:`linkable_entities` says which ``(entity_type, entity_id)`` pairs of a page still name an
  object a screen exists for (a link is shown only for those).

Filters combine with AND. Text filters are *literal*: ``%``, ``_`` and ``\\`` typed by the admin
never act as wildcards (they are escaped, ``ESCAPE '\\'``). Every value is a bound parameter.

Index use (``ix_audit_at (at)`` and ``ix_audit_entity (entity_type, entity_id, at)``):

* the order is ``at DESC, id DESC``; ``id`` is the rowid, which every index entry carries, so
  ``ix_audit_at`` delivers rows in exactly that order and SQLite never sorts (an unfiltered or
  time-windowed page reads only ``limit`` index entries);
* the time window is a plain range on ``at``;
* the entity filter is an equality on ``entity_type`` and ``entity_id``: ``ix_audit_entity`` serves
  it, also in order (``at`` is its next column). A type without an id leaves ``entity_id`` free,
  so SQLite sorts the rows of that type;
* actor, action prefix and summary text are filters over the rows the indexed predicate leaves
  (an unfiltered log read stops after ``limit`` rows; a text search is a scan by nature, and the
  summary comparison folds case with Unicode rules, so Russian text matches in any case).

Bounds: ``limit`` is 1..:data:`MAX_LIMIT`, ``offset`` is 0..:data:`MAX_OFFSET`, every text value is
at most :data:`MAX_TEXT_LEN` characters without control characters; anything else is a
:class:`~mtpanel.domain.errors.ValidationError` (Russian message, ``field`` set), never a
database error.
"""

from __future__ import annotations

import unicodedata
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any, Final

from sqlalchemy import ColumnElement, and_, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from mtpanel.db.enums import NodeStatus, UserStatus
from mtpanel.db.models import AuditLog, Node, User
from mtpanel.domain.errors import ValidationError, is_row_id
from mtpanel.domain.users import Page

__all__ = [
    "DEFAULT_LIMIT",
    "LINKABLE_TYPES",
    "MAX_LIMIT",
    "MAX_OFFSET",
    "MAX_TEXT_LEN",
    "AuditRow",
    "linkable_entities",
    "list_audit",
    "recent_audit",
]

DEFAULT_LIMIT: Final = 100
MAX_LIMIT: Final = 500
MAX_OFFSET: Final = 10_000_000
MAX_TEXT_LEN: Final = 200
_MAX_EPOCH: Final = 253_402_300_799  # 9999-12-31T23:59:59Z
_FOLD_FUNCTION: Final = "mt_audit_fold"

#: Entity types a screen exists for (``user`` card, ``node`` = server card).
LINKABLE_TYPES: Final = frozenset({"user", "node"})


@dataclass(frozen=True, slots=True)
class AuditRow:
    """One ``audit_log`` row as stored (``summary`` and ``diff_json`` were masked on write)."""

    id: int
    at: int
    actor: str
    ip: str | None
    request_id: str | None
    action: str
    entity_type: str | None
    entity_id: int | None
    summary: str | None
    diff_json: str | None


def _row_of(row: AuditLog) -> AuditRow:
    return AuditRow(
        id=row.id,
        at=row.at,
        actor=row.actor,
        ip=row.ip,
        request_id=row.request_id,
        action=row.action,
        entity_type=row.entity_type,
        entity_id=row.entity_id,
        summary=row.summary,
        diff_json=row.diff_json,
    )


# ---------------------------------------------------------------------------
# Validation and LIKE helpers
# ---------------------------------------------------------------------------


def _fold(value: object) -> str | None:
    """NFC + Unicode case folding (``None`` stays ``None``): ``Й`` finds ``й`` in any spelling."""
    return None if value is None else unicodedata.normalize("NFC", str(value)).casefold()


async def _install_fold(session: AsyncSession) -> None:
    """Register the folding function on the session's connection (cheap, idempotent)."""
    connection = await session.connection()
    raw = await connection.get_raw_connection()
    driver: Any = raw.driver_connection
    await driver.create_function(_FOLD_FUNCTION, 1, _fold, deterministic=True)


def _escape_like(text: str) -> str:
    return text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _clean(value: object, *, field: str, label: str) -> str | None:
    """A stripped text filter, ``None`` when absent or blank; control characters are refused."""
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValidationError(f"Поле «{label}» должно быть строкой", field)
    text = value.strip()
    if not text:
        return None
    if len(text) > MAX_TEXT_LEN:
        raise ValidationError(f"Поле «{label}»: не более {MAX_TEXT_LEN} символов", field)
    if any(unicodedata.category(char) == "Cc" for char in text):
        raise ValidationError(f"Поле «{label}»: недопустимые символы", field)
    return text


def _clean_epoch(value: object, *, field: str, label: str) -> int | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= _MAX_EPOCH:
        raise ValidationError(f"Поле «{label}»: недопустимое время", field)
    return value


def _check_paging(limit: object, offset: object) -> tuple[int, int]:
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= MAX_LIMIT:
        raise ValidationError(f"Размер страницы: от 1 до {MAX_LIMIT}", "limit")
    if isinstance(offset, bool) or not isinstance(offset, int) or not 0 <= offset <= MAX_OFFSET:
        raise ValidationError("Смещение: целое число от 0", "offset")
    return limit, offset


# ---------------------------------------------------------------------------
# Queries
# ---------------------------------------------------------------------------


async def list_audit(
    session: AsyncSession,
    *,
    actor: str | None = None,
    action: str | None = None,
    entity_type: str | None = None,
    entity_id: int | None = None,
    since: int | None = None,
    until: int | None = None,
    text: str | None = None,
    limit: int = DEFAULT_LIMIT,
    offset: int = 0,
) -> Page[AuditRow]:
    """A filtered page of the audit trail, newest first, plus the total that matches.

    * ``actor``: substring of the actor (``admin:1``, ``cli``); case-insensitive for ASCII;
    * ``action``: prefix of the action (``user`` finds ``user.create``);
    * ``entity_type`` (exact) and ``entity_id`` (exact; needs ``entity_type``);
    * ``since`` (inclusive) and ``until`` (exclusive): UTC epoch seconds on ``at``;
    * ``text``: case-insensitive substring of the summary (Unicode case folding).

    The order is ``at`` then ``id``, both descending, so equal times are listed stably and a page
    boundary never repeats or skips a row of an unchanged log. Raises
    :class:`~mtpanel.domain.errors.ValidationError` for an out-of-range value.
    """
    limit, offset = _check_paging(limit, offset)
    actor_text = _clean(actor, field="actor", label="Кто")
    action_text = _clean(action, field="action", label="Действие")
    type_text = _clean(entity_type, field="entity_type", label="Тип объекта")
    summary_text = _clean(text, field="text", label="Текст")
    since = _clean_epoch(since, field="since", label="С")
    until = _clean_epoch(until, field="until", label="По")
    if entity_id is not None:
        if not is_row_id(entity_id) or entity_id < 1:
            raise ValidationError("Номер объекта: целое число от 1", "entity_id")
        if type_text is None:
            raise ValidationError("Номер объекта нужно указывать вместе с типом", "entity_id")

    conditions: list[ColumnElement[bool]] = []
    if since is not None:
        conditions.append(AuditLog.at >= since)
    if until is not None:
        conditions.append(AuditLog.at < until)
    if type_text is not None:
        conditions.append(AuditLog.entity_type == type_text)
        if entity_id is not None:
            conditions.append(AuditLog.entity_id == entity_id)
    if actor_text is not None:
        conditions.append(AuditLog.actor.like(f"%{_escape_like(actor_text)}%", escape="\\"))
    if action_text is not None:
        conditions.append(AuditLog.action.like(f"{_escape_like(action_text)}%", escape="\\"))
    if summary_text is not None:
        await _install_fold(session)
        pattern = f"%{_escape_like(_fold(summary_text) or '')}%"
        conditions.append(
            func.mt_audit_fold(func.coalesce(AuditLog.summary, "")).like(pattern, escape="\\")
        )

    page_stmt = (
        select(AuditLog)
        .where(*conditions)
        .order_by(AuditLog.at.desc(), AuditLog.id.desc())
        .limit(limit)
        .offset(offset)
    )
    count_stmt = select(func.count()).select_from(AuditLog).where(*conditions)
    rows = (await session.execute(page_stmt)).scalars().all()
    total = (await session.execute(count_stmt)).scalar_one()
    return Page(items=[_row_of(row) for row in rows], total=int(total), limit=limit, offset=offset)


async def recent_audit(session: AsyncSession, *, limit: int = 5) -> list[AuditRow]:
    """The newest ``limit`` rows (1..:data:`MAX_LIMIT`) without counting the whole log."""
    limit, _ = _check_paging(limit, 0)
    stmt = select(AuditLog).order_by(AuditLog.at.desc(), AuditLog.id.desc()).limit(limit)
    return [_row_of(row) for row in (await session.execute(stmt)).scalars()]


async def linkable_entities(
    session: AsyncSession, refs: Iterable[tuple[str | None, int | None]]
) -> set[tuple[str, int]]:
    """The ``(entity_type, entity_id)`` pairs of ``refs`` that name an object with a screen.

    * ``user``: the user exists, is not deleted and not the system user (the card answers 404
      for the others);
    * ``node``: the server exists and is not ``removed``.

    Other types, ``None`` values and ids no row can have are never linkable. Two queries at most,
    however many references there are.
    """
    wanted: dict[str, set[int]] = {}
    for entity_type, entity_id in refs:
        if entity_type in LINKABLE_TYPES and entity_id is not None and is_row_id(entity_id):
            wanted.setdefault(entity_type, set()).add(entity_id)
    found: set[tuple[str, int]] = set()
    if user_ids := wanted.get("user"):
        user_stmt = select(User.id).where(
            and_(
                User.id.in_(user_ids),
                User.status != UserStatus.DELETED.value,
                User.is_system.is_(False),
            )
        )
        found.update(("user", int(i)) for i in (await session.execute(user_stmt)).scalars())
    if node_ids := wanted.get("node"):
        node_stmt = select(Node.id).where(
            and_(Node.id.in_(node_ids), Node.status != NodeStatus.REMOVED.value)
        )
        found.update(("node", int(i)) for i in (await session.execute(node_stmt)).scalars())
    return found
