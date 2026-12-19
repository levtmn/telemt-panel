"""The Backups screen ("Резервные копии", design 3, 4.5, 13.1): a read-only journal.

====================================  =====================================================
``GET  /backups``                     the ``backups`` table, newest first, 50 per page
====================================  =====================================================

Decisions where the design is silent (the safer option was taken):

* **No action buttons.** Backups are made by the systemd timer and ``mtpanel backup ...`` on the
  control VM; the page only reports them and says how to run the commands.
* **Error texts are scrubbed again on the way out.** ``backups.error`` is redacted when it is
  stored (``domain.backup``); :func:`~mtpanel.redact.redact_text` runs once more here, so a row
  written by anything else (or by an older version) still cannot show a secret. The text is
  escaped by the template like everything else.
* **Only the file name of a backup is shown**, never the directory (``local_path`` may point
  into the private snapshots folder), and it is scrubbed like the error text (real names are
  ``<kind>-<UTC stamp>.sqlite.zst.age``; anything secret-shaped is not one of ours).
* **The page number is clamped, not trusted**: a number beyond the end shows the last page.
* The helpers :func:`describe_backup` and :func:`age_ru` are shared with the overview, which
  shows the latest backup in the same words.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import Final

from fastapi import APIRouter, Request
from fastapi.responses import Response
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from mtpanel.db.enums import BackupKind, BackupStatus
from mtpanel.db.models import Backup
from mtpanel.i18n.ru import NBSP, plural_ru
from mtpanel.redact import redact_text
from mtpanel.web.deps import CurrentAdmin, DbSession, render
from mtpanel.web.nav import NavItem

__all__ = [
    "NAV",
    "BackupView",
    "age_ru",
    "describe_backup",
    "latest_backups",
    "number_ru",
    "router",
    "safe_epoch",
]

router = APIRouter()
NAV = [NavItem("Резервные копии", "/backups", order=95)]

PAGE_SIZE: Final = 50
MAX_PAGE: Final = 100_000
#: Longest error text that is shown (the domain stores at most 500 characters).
MAX_ERROR_CHARS: Final = 500

KIND_LABELS: Final = {
    BackupKind.HOURLY.value: "Ежечасная",
    BackupKind.DAILY.value: "Ежедневная",
    BackupKind.PRE_UPGRADE.value: "Перед обновлением",
    BackupKind.HOSTCONF.value: "Конфигурация сервера",
}
#: status -> (badge tone, Russian label)
STATUS_BADGES: Final = {
    BackupStatus.RUNNING.value: ("info", "Выполняется"),
    BackupStatus.OK.value: ("success", "Успешно"),
    BackupStatus.FAILED.value: ("danger", "Ошибка"),
}

#: Latest instant the date filters can show (the year 9999 overflows the formatting).
MAX_SHOWN_EPOCH: Final = 253_402_000_000

_PAGE_RE: Final = re.compile(r"[0-9]{1,6}")
_MINUTE: Final = 60
_HOUR: Final = 3600
_DAY: Final = 86400


def number_ru(n: int) -> str:
    """``1 234 567`` with a no-break space as the thousands separator."""
    return f"{n:,}".replace(",", NBSP)


def safe_epoch(ts: int | None) -> int | None:
    """``ts`` clamped into what the date filters can print; ``None`` stays ``None``.

    A damaged row (a time in the year 30000) must show as a far date, not turn the whole
    journal into an error page: the screens that read history are the ones used to find out what
    went wrong.
    """
    if ts is None:
        return None
    return min(max(int(ts), 0), MAX_SHOWN_EPOCH)


def age_ru(seconds: int) -> str:
    """How long ago, in Russian: ``только что``, ``5 минут назад``, ``2 часа назад``, ...

    A negative age (a clock that went back) reads as ``только что``; the unit is the largest one
    that fits (minutes below an hour, hours below a day), rounded down.
    """
    if seconds < _MINUTE:
        return "только что"
    if seconds < _HOUR:
        n = seconds // _MINUTE
        return f"{n} {plural_ru(n, 'минуту', 'минуты', 'минут')} назад"
    if seconds < _DAY:
        n = seconds // _HOUR
        return f"{n} {plural_ru(n, 'час', 'часа', 'часов')} назад"
    n = seconds // _DAY
    return f"{n} {plural_ru(n, 'день', 'дня', 'дней')} назад"


@dataclass(frozen=True, slots=True)
class BackupView:
    """A backup row as the templates see it (nothing here is a path, key or secret)."""

    id: int
    kind: str
    kind_label: str
    file_name: str | None
    started_at: int
    finished_at: int | None
    size_bytes: int | None
    status: str
    status_tone: str
    status_label: str
    integrity_ok: bool | None
    uploaded_at: int | None
    error: str | None
    age: str


def describe_backup(row: Backup, now: int) -> BackupView:
    """The display model of one row (``now`` is epoch seconds, for the age text)."""
    tone, label = STATUS_BADGES.get(row.status, ("secondary", row.status))
    error = redact_text(row.error)[:MAX_ERROR_CHARS] if row.error else None
    name = redact_text(PurePosixPath(row.local_path).name) if row.local_path else None
    return BackupView(
        id=row.id,
        kind=row.kind,
        kind_label=KIND_LABELS.get(row.kind, row.kind),
        file_name=name or None,
        started_at=safe_epoch(row.started_at) or 0,
        finished_at=safe_epoch(row.finished_at),
        size_bytes=row.size_bytes,
        status=row.status,
        status_tone=tone,
        status_label=label,
        integrity_ok=None if row.integrity_ok is None else bool(row.integrity_ok),
        uploaded_at=safe_epoch(row.uploaded_at),
        error=error,
        age=age_ru(now - row.started_at),
    )


async def latest_backups(session: AsyncSession) -> tuple[Backup | None, Backup | None]:
    """``(newest attempt, newest successful one)``; both ``None`` when nothing was ever tried."""
    order = (Backup.started_at.desc(), Backup.id.desc())
    newest = (await session.execute(select(Backup).order_by(*order).limit(1))).scalar_one_or_none()
    if newest is None:
        return None, None
    if newest.status == BackupStatus.OK.value:
        return newest, newest
    ok_stmt = select(Backup).where(Backup.status == BackupStatus.OK.value).order_by(*order)
    return newest, (await session.execute(ok_stmt.limit(1))).scalar_one_or_none()


async def _page(session: AsyncSession, page: int) -> tuple[list[Backup], int]:
    stmt = (
        select(Backup)
        .order_by(Backup.started_at.desc(), Backup.id.desc())
        .limit(PAGE_SIZE)
        .offset((page - 1) * PAGE_SIZE)
    )
    rows = list((await session.execute(stmt)).scalars())
    total = int((await session.execute(select(func.count()).select_from(Backup))).scalar_one())
    return rows, total


@router.get("/backups")
async def backups_list(request: Request, admin: CurrentAdmin, db: DbSession) -> Response:
    raw = request.query_params.get("page", "")
    page = min(max(int(raw), 1), MAX_PAGE) if _PAGE_RE.fullmatch(raw) else 1
    rows, total = await _page(db, page)
    if page > 1 and not rows and total > 0:  # beyond the end: show the last page
        page = -(-total // PAGE_SIZE)
        rows, total = await _page(db, page)
    pages = max(1, -(-total // PAGE_SIZE))
    now = request.app.state.clock.now()
    settings = request.app.state.settings
    return render(
        request,
        "backups/list.html",
        {
            "items": [describe_backup(row, now) for row in rows],
            "total_text": number_ru(total),
            "page": page,
            "pages": pages,
            "first_text": number_ru((page - 1) * PAGE_SIZE + 1 if rows else 0),
            "last_text": number_ru((page - 1) * PAGE_SIZE + len(rows)),
            "keep_local_days": settings.backup.keep_local_days,
            "hourly_keep": settings.backup.hourly_keep,
            "recipients": len(settings.backup.age_recipients),
            "gcs_configured": bool(settings.backup.gcs_bucket),
        },
    )
