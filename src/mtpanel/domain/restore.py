"""Restore safe-mode flag (design 13.2).

A database restored from a backup may disagree with the nodes: users created, renewed or
deleted after the backup was taken exist only on the nodes (or not at all), and the nodes may
hold newer expiry dates than the restored panel. Until an administrator has reconciled the two,
the panel must not push its (stale) desired state to the nodes. ``restore_backup`` therefore
sets the flag this module owns, and the worker (milestone M3) refuses every destructive node
mutation while it is set.

This module only provides the flag and its audit trail:

* :func:`enter_safe_mode`: set the flag (upsert; entering again refreshes it).
* :func:`is_safe_mode` / :func:`safe_mode_info`: read it.
* :func:`leave_safe_mode`: clear it, but only with the exact phrase :data:`CONFIRM_PHRASE`.

Storage
-------
One row of ``settings`` with key :data:`SAFE_MODE_KEY` (``restore.safe_mode``) and ``value_json``
``{"entered_at": <epoch>, "source": "<text>", "backup_taken_at": <epoch or null>}``. Leaving
deletes the row (the audit log keeps the history).

Fail safe
---------
*Any* row under that key means "safe mode is on", even if its ``value_json`` is missing or
unparsable: a damaged flag must never silently switch the protection off (:func:`safe_mode_info`
then returns a placeholder with ``source == "unknown"``). A backup that was itself taken while the
flag was set carries the flag into the restored database; restoring it enters safe mode again.

Leaving safe mode
-----------------
The phrase is deliberate friction, not authentication. The reconciliation screens of milestone M3
("Сверка после восстановления", design 13.2) must have been completed *before* anybody calls
:func:`leave_safe_mode`: the screen applies the per-user decisions, and only when no unresolved
row is left does its "Включить управление" button call this function. The CLI command
``mtpanel backup safe-mode leave`` is an emergency escape hatch for the case where those screens
are not available; using it without reconciling can push stale state to the nodes (an expiry
rolled back, a user the nodes know disabled).

Like every domain function these take the caller's session and never commit.
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from typing import Final

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from mtpanel.db.models import Setting
from mtpanel.domain import audit
from mtpanel.domain.errors import Conflict, ValidationError, check_int, clean_text, now_ts
from mtpanel.timeutil import Clock

__all__ = [
    "CONFIRM_PHRASE",
    "SAFE_MODE_KEY",
    "SafeModeInfo",
    "enter_safe_mode",
    "is_safe_mode",
    "leave_safe_mode",
    "safe_mode_info",
]

SAFE_MODE_KEY: Final = "restore.safe_mode"

#: The exact (case-sensitive, not stripped) phrase :func:`leave_safe_mode` requires.
CONFIRM_PHRASE: Final = "I UNDERSTAND"

_SOURCE_MAX_LEN: Final = 300
_MAX_EPOCH: Final = 253_402_300_799  # 9999-12-31T23:59:59Z


@dataclass(frozen=True, slots=True)
class SafeModeInfo:
    """What the flag records: when it was set, by which restore, and how old the backup was."""

    entered_at: int
    source: str
    backup_taken_at: int | None


def _dump(info: SafeModeInfo) -> str:
    return json.dumps(asdict(info), sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _load(raw: str | None) -> SafeModeInfo:
    """Parse ``value_json``; anything unusable becomes a placeholder (the flag stays *set*)."""
    placeholder = SafeModeInfo(entered_at=0, source="unknown", backup_taken_at=None)
    if not raw:
        return placeholder
    try:
        data = json.loads(raw)
    except ValueError:
        return placeholder
    if not isinstance(data, dict):
        return placeholder
    entered_at = data.get("entered_at")
    source = data.get("source")
    taken = data.get("backup_taken_at")
    if isinstance(entered_at, bool) or not isinstance(entered_at, int):
        entered_at = 0
    if not isinstance(source, str) or not source:
        source = "unknown"
    if isinstance(taken, bool) or not isinstance(taken, int):
        taken = None
    return SafeModeInfo(entered_at=entered_at, source=source, backup_taken_at=taken)


async def _row(session: AsyncSession) -> Setting | None:
    # ``populate_existing``: a session that lives across transactions must see the committed
    # state, not an instance cached in its identity map.
    result = await session.execute(
        select(Setting)
        .where(Setting.key == SAFE_MODE_KEY)
        .execution_options(populate_existing=True)
    )
    return result.scalar_one_or_none()


async def enter_safe_mode(
    session: AsyncSession,
    *,
    actor: str,
    source: str,
    backup_taken_at: int | None,
    now: int,
) -> SafeModeInfo:
    """Set the safe-mode flag (upsert) and write an audit row; the caller commits.

    ``source`` says where the data came from (for example ``backup:hourly-...sqlite.zst.age``);
    ``backup_taken_at`` is the epoch the backup was taken at, ``None`` when unknown; ``now`` is
    the event time. Entering while the flag is already set replaces it (a newer restore wins).
    Raises :class:`~mtpanel.domain.errors.ValidationError` for a blank/overlong ``source`` or a
    non-integer time.
    """
    clean_source = clean_text(
        source, field="source", label="Источник", max_len=_SOURCE_MAX_LEN, required=True
    )
    if clean_source is None:  # unreachable: required=True
        raise ValidationError("Поле «Источник» обязательно", "source")
    entered_at = check_int(now, field="now", label="Время", min_value=0, max_value=_MAX_EPOCH)
    taken: int | None = None
    if backup_taken_at is not None:
        taken = check_int(
            backup_taken_at,
            field="backup_taken_at",
            label="Время резервной копии",
            min_value=0,
            max_value=_MAX_EPOCH,
        )
    info = SafeModeInfo(entered_at=entered_at, source=clean_source, backup_taken_at=taken)
    row = await _row(session)
    previous = None if row is None else _load(row.value_json)
    if row is None:
        session.add(
            Setting(
                key=SAFE_MODE_KEY,
                value_json=_dump(info),
                value_enc=None,
                updated_at=entered_at,
                updated_by=actor,
            )
        )
    else:
        row.value_json = _dump(info)
        row.value_enc = None
        row.updated_at = entered_at
        row.updated_by = actor
    await audit.record(
        session,
        actor=actor,
        action="restore.safe_mode.enter",
        summary="Включён безопасный режим после восстановления из резервной копии",
        diff={
            "key": SAFE_MODE_KEY,
            "source": info.source,
            "backup_taken_at": info.backup_taken_at,
            "was_already_set": previous is not None,
        },
        now=entered_at,
    )
    await session.flush()
    return info


async def is_safe_mode(session: AsyncSession) -> bool:
    """True while the flag is set (any row under the key counts, see the module docstring)."""
    return await _row(session) is not None


async def safe_mode_info(session: AsyncSession) -> SafeModeInfo | None:
    """The flag's details, or ``None`` when safe mode is off."""
    row = await _row(session)
    return None if row is None else _load(row.value_json)


async def leave_safe_mode(
    session: AsyncSession,
    *,
    actor: str,
    confirm_phrase: str,
    now: int | None = None,
    clock: Clock | None = None,
) -> SafeModeInfo:
    """Clear the flag and write an audit row; returns what was cleared. The caller commits.

    ``confirm_phrase`` must equal :data:`CONFIRM_PHRASE` exactly (no stripping, case-sensitive);
    otherwise :class:`~mtpanel.domain.errors.ValidationError` (field ``confirm_phrase``) and
    nothing changes. Calling it while the flag is off raises
    :class:`~mtpanel.domain.errors.Conflict`. The reconciliation screens (milestone M3) must have
    been completed first; see the module docstring. ``now`` (or ``clock``) is the event time and
    defaults to the wall clock.
    """
    if not isinstance(confirm_phrase, str) or confirm_phrase != CONFIRM_PHRASE:
        raise ValidationError(
            f"Для выхода из безопасного режима введите точную фразу «{CONFIRM_PHRASE}»",
            "confirm_phrase",
        )
    row = await _row(session)
    if row is None:
        raise Conflict("Безопасный режим не включён")
    info = _load(row.value_json)
    event_time = now if now is not None else now_ts(clock)
    await session.delete(row)
    await audit.record(
        session,
        actor=actor,
        action="restore.safe_mode.leave",
        summary="Безопасный режим выключен",
        diff={
            "key": SAFE_MODE_KEY,
            "source": info.source,
            "entered_at": info.entered_at,
            "backup_taken_at": info.backup_taken_at,
        },
        now=event_time,
    )
    await session.flush()
    return info
