"""The «Пробные» screen (T16): trials issued by the panel, read-only.

``GET /trials`` lists the newest trials (masked e-mail, user link, source, issue and expiry time,
status active / ended / converted / deleted) and the counters (trials in the last 24 hours,
codes in the last hour) against the limits. Nothing can be changed here: a trial is converted by
renewing its user to a paid plan, and an unpaid one is deleted by the worker. The page never shows
a full address, a code or a hash.
"""

from __future__ import annotations

from typing import Annotated, Final

from fastapi import APIRouter, Depends, Request
from fastapi.responses import Response

from mtpanel.config import Settings
from mtpanel.domain import trials as trials_domain
from mtpanel.timeutil import Clock
from mtpanel.web.deps import CurrentAdmin, DbSession, get_clock, get_settings, render
from mtpanel.web.nav import NavItem

__all__ = ["NAV", "STATUS_LABELS", "router"]

router = APIRouter()
NAV = [NavItem("Пробные", "/trials", order=17)]

STATUS_LABELS: Final = {
    "active": ("success", "Идёт"),
    "ended": ("warning", "Закончился"),
    "converted": ("primary", "Оплачен"),
    "deleted": ("secondary", "Удалён"),
}
SOURCE_LABELS: Final = {"web": "Сайт", "bot": "Бот", "legacy": "Старый сервис"}


@router.get("/trials")
async def trials_page(
    request: Request,
    admin: CurrentAdmin,
    db: DbSession,
    settings: Annotated[Settings, Depends(get_settings)],
    clock: Annotated[Clock, Depends(get_clock)],
) -> Response:
    now = clock.now()
    rows = await trials_domain.trial_rows(db, now)
    counters = await trials_domain.current_counters(db, settings, now)
    reason = await trials_domain.unavailable_reason(db, settings)
    unavailable = None
    if reason is not None:
        unavailable = (
            "выдача выключена в настройках ([trial] enabled = false)"
            if not settings.trial.enabled
            else "ни один узел не управляется панелью (режим наблюдения)"
        )
    return render(
        request,
        "trials/index.html",
        rows=rows,
        counters=counters,
        status_labels=STATUS_LABELS,
        source_labels=SOURCE_LABELS,
        unavailable=unavailable,
        length_hours=settings.trial.length_hours,
        delete_after_days=settings.trial.delete_after_days,
    )
