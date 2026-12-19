"""The Telegram ids that may use the admin side of the bot (work item T10).

Two sources, one effective list
-------------------------------
* ``[telegram] admin_user_ids`` in ``mtpanel.toml`` is the **bootstrap** list (the file value);
* the DB setting :data:`ADMIN_IDS_KEY` (``telegram.admin_user_ids``, a JSON list) is edited on the
  "Каналы уведомлений" screen or with ``mtpanel notify set-admins``.

The effective list is the DB value when it is set (and well formed), else the file value. An
**empty** DB list is refused: it would lock everybody out of the bot's admin commands, and "no
override" is expressed by deleting the setting (:func:`reset_admin_ids`, "reset to the file
value"). A DB value that is not a valid list (hand-edited) is ignored and reported
(:attr:`AdminIdsState.db_invalid`); the file value stays in effect.

Rules of a list: 1 to :data:`MAX_ADMINS` entries, each a positive integer below 2**63, duplicates
removed (first occurrence wins).

:class:`DbAdminIds` is what the worker passes to the bot: a synchronous ``() -> ids`` that returns
the last value read, plus an async :meth:`DbAdminIds.refresh` the bot loop awaits every step; the
database is read at most every :data:`CACHE_TTL_S` seconds and a database error keeps the file
value. DB functions take the caller's ``AsyncSession`` first and never commit.
"""

from __future__ import annotations

import json
import logging
import re
from collections.abc import Collection, Sequence
from dataclasses import dataclass
from typing import Final, Literal

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from mtpanel.db.engine import read_session
from mtpanel.db.models import Setting
from mtpanel.domain import audit
from mtpanel.domain.errors import ValidationError
from mtpanel.timeutil import Clock
from mtpanel.worker.hostinfo import write_setting

__all__ = [
    "ADMIN_IDS_ACTION",
    "ADMIN_IDS_KEY",
    "CACHE_TTL_S",
    "ID_LIMIT",
    "MAX_ADMINS",
    "AdminIdsState",
    "DbAdminIds",
    "effective_admin_ids",
    "load_admin_ids_state",
    "parse_admin_ids_text",
    "reset_admin_ids",
    "set_admin_ids",
    "validate_admin_ids",
]

log = logging.getLogger(__name__)

#: ``settings`` key (JSON list of ints).
ADMIN_IDS_KEY: Final = "telegram.admin_user_ids"
#: Audit action of a change (set or reset).
ADMIN_IDS_ACTION: Final = "telegram.admins_update"
MAX_ADMINS: Final = 5
#: Exclusive upper bound of an id (a signed 64-bit integer, what SQLite and Telegram's ids fit).
ID_LIMIT: Final = 2**63
#: How long the worker keeps the value it read.
CACHE_TTL_S: Final = 60

_TOKEN_SPLIT_RE: Final = re.compile(r"[\s,;]+")
_ID_RE: Final = re.compile(r"[0-9]{1,19}")

Source = Literal["db", "file", "none"]

_ERR_EMPTY: Final = (
    "Список не может быть пустым: тогда никто не сможет управлять ботом. "
    "Чтобы вернуться к значению из файла настроек, нажмите «Сбросить к значению из файла»."
)


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def validate_admin_ids(ids: Sequence[object]) -> list[int]:
    """The cleaned list (duplicates removed, order kept) or :class:`ValidationError` (Russian)."""
    cleaned: list[int] = []
    for value in ids:
        if not _is_int(value) or not 0 < int(value) < ID_LIMIT:  # type: ignore[call-overload]
            raise ValidationError(
                "Telegram ID — положительное целое число (цифры без пробелов).", "admin_ids"
            )
        number = int(value)  # type: ignore[call-overload]
        if number not in cleaned:
            cleaned.append(number)
    if not cleaned:
        raise ValidationError(_ERR_EMPTY, "admin_ids")
    if len(cleaned) > MAX_ADMINS:
        raise ValidationError(f"Не больше {MAX_ADMINS} администраторов.", "admin_ids")
    return cleaned


def parse_admin_ids_text(text: str) -> list[int]:
    """Ids typed in a form or on the command line (separated by spaces, commas or lines)."""
    tokens = [token for token in _TOKEN_SPLIT_RE.split(text.strip()) if token]
    numbers: list[object] = []
    for token in tokens:
        if _ID_RE.fullmatch(token) is None or not token.isascii():
            raise ValidationError(
                "Telegram ID — положительное целое число (цифры без пробелов).", "admin_ids"
            )
        numbers.append(int(token))
    return validate_admin_ids(numbers)


# ---------------------------------------------------------------------------------------------
# Reading
# ---------------------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class AdminIdsState:
    """What the settings screen shows: both sources and the one in effect."""

    effective: tuple[int, ...]
    source: Source
    db_ids: tuple[int, ...] | None
    file_ids: tuple[int, ...]
    #: A DB value exists but is not a valid list: it is ignored.
    db_invalid: bool = False


def _decode(raw: str | None) -> tuple[tuple[int, ...] | None, bool]:
    """``(ids, invalid)`` of a stored value: ``(None, False)`` when unset."""
    if raw is None:
        return None, False
    try:
        value = json.loads(raw)
    except (ValueError, RecursionError):
        return None, True
    if not isinstance(value, list):
        return None, True
    try:
        return tuple(validate_admin_ids(value)), False
    except ValidationError:
        return None, True


async def load_admin_ids_state(session: AsyncSession, file_ids: Collection[int]) -> AdminIdsState:
    """Both sources and the effective list (see the module docstring)."""
    raw = await session.scalar(select(Setting.value_json).where(Setting.key == ADMIN_IDS_KEY))
    db_ids, invalid = _decode(raw)
    file_tuple = tuple(i for i in file_ids if _is_int(i) and i > 0)
    if db_ids is not None:
        return AdminIdsState(db_ids, "db", db_ids, file_tuple, False)
    return AdminIdsState(file_tuple, "file" if file_tuple else "none", None, file_tuple, invalid)


async def effective_admin_ids(session: AsyncSession, file_ids: Collection[int]) -> tuple[int, ...]:
    """The list that decides who is an admin in the bot."""
    return (await load_admin_ids_state(session, file_ids)).effective


# ---------------------------------------------------------------------------------------------
# Writing
# ---------------------------------------------------------------------------------------------


async def set_admin_ids(
    session: AsyncSession, ids: Sequence[object], *, actor: str, now: int
) -> list[int]:
    """Store the DB list (validated; an empty list is refused). Audited; returns the stored ids.

    A call that stores the list that is already stored changes and audits nothing.
    """
    cleaned = validate_admin_ids(ids)
    raw = await session.scalar(select(Setting.value_json).where(Setting.key == ADMIN_IDS_KEY))
    old, _invalid = _decode(raw)
    if old is not None and list(old) == cleaned:
        return cleaned
    await write_setting(session, ADMIN_IDS_KEY, cleaned, now=now, actor=actor)
    await audit.record(
        session,
        actor=actor,
        action=ADMIN_IDS_ACTION,
        entity_type="setting",
        summary=f"Изменён список администраторов бота ({len(cleaned)})",
        diff={"from": None if old is None else list(old), "to": cleaned},
        now=now,
    )
    return cleaned


async def reset_admin_ids(session: AsyncSession, *, actor: str, now: int) -> bool:
    """Delete the DB list so the file value applies again; ``True`` when something was removed."""
    row = await session.get(Setting, ADMIN_IDS_KEY)
    if row is None:
        return False
    old, _invalid = _decode(row.value_json)
    await session.delete(row)
    await session.flush()
    await audit.record(
        session,
        actor=actor,
        action=ADMIN_IDS_ACTION,
        entity_type="setting",
        summary="Список администраторов бота сброшен к значению из файла настроек",
        diff={"from": None if old is None else list(old), "to": None, "reset": True},
        now=now,
    )
    return True


# ---------------------------------------------------------------------------------------------
# The worker's view
# ---------------------------------------------------------------------------------------------


class DbAdminIds:
    """The effective admin ids for the bot: DB value, else file value, cached for ``ttl_s``.

    Call the instance for the current ids (never touches the database); ``await refresh()`` re-reads
    them when the cache is older than ``ttl_s``. A database error is logged (class name only) and
    leaves the file value in effect until the next successful read.
    """

    def __init__(
        self,
        sessionmaker: async_sessionmaker[AsyncSession],
        clock: Clock,
        file_ids: Collection[int],
        *,
        ttl_s: int = CACHE_TTL_S,
    ) -> None:
        self._sm = sessionmaker
        self._clock = clock
        self._file = tuple(i for i in file_ids if _is_int(i) and i > 0)
        self._ttl_s = ttl_s
        self._ids: tuple[int, ...] = self._file
        self._read_at: int | None = None
        self.source: Source = "file" if self._file else "none"

    def __call__(self) -> tuple[int, ...]:
        return self._ids

    async def refresh(self) -> None:
        now = self._clock.now()
        if self._read_at is not None and 0 <= now - self._read_at < self._ttl_s:
            return
        self._read_at = now
        try:
            async with read_session(self._sm) as session:
                state = await load_admin_ids_state(session, self._file)
        except Exception as exc:  # a locked or broken database must not silence the admins
            log.warning(
                "admin ids: cannot read the setting (%s); using the file value", type(exc).__name__
            )
            self._ids, self.source = self._file, "file" if self._file else "none"
            return
        self._ids, self.source = state.effective, state.source
