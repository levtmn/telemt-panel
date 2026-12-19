"""The "Устройства и трафик" section of the user card (design 6.6): an htmx fragment and its JSON.

====================================================  =============================================
``GET /users/{id}/stats``                             HTML fragment, loaded by the card on page load
``GET /users/{id}/stats/devices.json``                device chart data (``?hours=24`` or ``168``)
``GET /users/{id}/stats/traffic.json``                traffic chart data (``?days=30`` or ``365``)
====================================================  =============================================

The card (``users/detail.html``) holds a placeholder with ``hx-get`` and ``hx-trigger="load"``; the
statistics are therefore not part of the card's own queries and a slow statistics read can never
block the card. The fragment is a background request (``mtpanel.web.session.is_background_poll``):
it does not extend the session and it is **not** rendered through ``render()``, which would pop the
admin's pending flash messages into a fragment that is then swapped away.

Decisions where the design is silent (the safer option was taken):

* **Same visibility as the card.** A deleted or system user, or an unknown id, answers ``404`` here
  too (the card does the same), for the fragment and for both JSON endpoints.
* **No secret is read at all.** The user is loaded through the list-row query (no secret column)
  plus a two-column check; the IPs shown are the device keys the worker stored, and the "also seen
  with" lists hold other users' *names*, never links or secrets.
* **Honest numbers.** The fragment starts with the data's age. "Не в сети" is claimed only when the
  last tick is fresh; with old data the card says what was seen last and when. A failed poll can
  hide devices, so the figures are lower bounds, and days/stretches with a failed poll are marked.
* **Period switches are allowlists** (24 h / 7 d for devices, 30 / 365 days for traffic); other
  values fall back to the first. The device chart shows the instantaneous count of distinct IPs
  with the plan's *current* limit as a reference line (the limit applies to the sustained value).
* **Bounded:** the 20 newest episodes and at most 200 addresses.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import timedelta
from typing import Annotated, Final

from fastapi import APIRouter, Depends, Request
from fastapi.responses import HTMLResponse, JSONResponse, Response
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from mtpanel.db.enums import UserStatus
from mtpanel.db.models import User
from mtpanel.domain import stats_query
from mtpanel.domain import users as users_domain
from mtpanel.domain.errors import NotFound
from mtpanel.domain.stats_query import (
    DeviceStateName,
    Freshness,
    IpEvidence,
    OtherUser,
    UserDayRow,
    UserLiveRow,
    UserNodeDayRow,
    device_state,
)
from mtpanel.domain.tick_writer import load_device_settings
from mtpanel.domain.users import UserRow
from mtpanel.timeutil import expiry_date
from mtpanel.web.deps import CurrentAdmin, DbSession
from mtpanel.web.errors import WebError
from mtpanel.web.routes.devices import (
    NOTE_MAX,
    STATE_BADGES,
    EpisodeView,
    age_ru,
    clock_text,
    duration_ru,
    episode_view,
    freshness_view,
)
from mtpanel.web.templating import get_env

__all__ = ["router"]

router = APIRouter()

EPISODES_SHOWN: Final = 20
MAX_LIVE_IPS: Final = 20
_ID_RE: Final = re.compile(r"[0-9]{1,18}")


def _not_found() -> WebError:
    return WebError(404, "Пользователь не найден.")


def _user_id(user_id: str) -> int:
    """The ``{user_id}`` path segment; anything that is not a plausible id is a plain 404."""
    if not _ID_RE.fullmatch(user_id):
        raise _not_found()
    return int(user_id)


UserId = Annotated[int, Depends(_user_id)]


def _choice(raw: str, allowed: tuple[int, ...], default: int) -> int:
    """``raw`` as an int if it is one of ``allowed``, else ``default`` (never an error)."""
    if raw.isascii() and raw.isdigit() and len(raw) <= 5 and int(raw) in allowed:
        return int(raw)
    return default


async def _live_user(session: AsyncSession, user_id: int, now: int) -> UserRow:
    """The user's list row, or 404 for an unknown, deleted or system user (like the card)."""
    flags = (
        await session.execute(select(User.is_system, User.status).where(User.id == user_id))
    ).first()
    if flags is None or flags.is_system or flags.status == UserStatus.DELETED.value:
        raise _not_found()
    try:
        return await users_domain.get_user_row(session, user_id, now=now)
    except NotFound as exc:
        raise _not_found() from exc


# --- view models --------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class LiveView:
    """The "Сейчас" block. ``kind``: online | stale | offline | offline_stale | nodata."""

    kind: str
    headline: str
    seen_text: str | None
    badge_tone: str
    badge_label: str
    ip_count: int
    sustained_line: str
    allowed_text: str
    nodes: list[tuple[str, int]]
    ips: list[tuple[str, str]]
    ips_more: int
    connections: int | None


def _sustained_line(sustained: int | None, allowed: int | None) -> str:
    """``'3 из 2'``, ``'4, лимита нет'`` or ``'ещё считается, лимит 5'``."""
    if sustained is None:
        return "ещё считается" + ("" if allowed is None else f", лимит {allowed}")
    if allowed is None:
        return f"{sustained}, лимита нет"
    return f"{sustained} из {allowed}"


def _idle_view(kind: str, headline: str, label: str, allowed_text: str) -> LiveView:
    """The "Сейчас" block of a user with nothing to show."""
    return LiveView(
        kind=kind,
        headline=headline,
        seen_text=None,
        badge_tone="secondary",
        badge_label=label,
        ip_count=0,
        sustained_line="—",
        allowed_text=allowed_text,
        nodes=[],
        ips=[],
        ips_more=0,
        connections=None,
    )


def live_view(
    user: UserRow, live: UserLiveRow | None, fresh: Freshness, names: dict[int, str]
) -> LiveView:
    allowed = user.allowed_devices
    allowed_text = "без лимита" if allowed is None else str(allowed)
    if not fresh.has_data or fresh.last_tick_at is None:
        return _idle_view("nodata", "Данных о подключениях пока нет.", "Нет данных", allowed_text)
    if live is None:
        if fresh.stale:
            headline = (
                "Свежих данных нет. В последнем записанном опросе "
                f"({clock_text(fresh.last_tick_at, fresh.now)}) пользователя не было в сети."
            )
            return _idle_view("offline_stale", headline, "Нет свежих данных", allowed_text)
        return _idle_view("offline", "Сейчас не в сети.", "Не в сети", allowed_text)
    state: DeviceStateName = device_state(allowed, live.sustained)
    tone, label = STATE_BADGES[state]
    ips: list[tuple[str, str]] = []
    for key, node_ids in sorted(live.ips.items()):
        where = ", ".join(sorted(names.get(n, f"нода №{n}") for n in set(node_ids)))
        ips.append((key, where or "—"))
    seen = f"{clock_text(live.ts, fresh.now)}, {age_ru(fresh.now - live.ts)}"
    if fresh.stale:
        headline = "Последнее наблюдение (данные устарели): пользователь был в сети."
        kind = "stale"
    else:
        headline = "Сейчас в сети."
        kind = "online"
    return LiveView(
        kind=kind,
        headline=headline,
        seen_text=seen,
        badge_tone=tone,
        badge_label=label,
        ip_count=live.ip_count,
        sustained_line=_sustained_line(live.sustained, allowed),
        allowed_text=allowed_text,
        nodes=[(names.get(n, f"нода №{n}"), c) for n, c in sorted(live.per_node.items())],
        ips=ips[:MAX_LIVE_IPS],
        ips_more=max(0, len(ips) - MAX_LIVE_IPS),
        connections=live.connections,
    )


@dataclass(frozen=True, slots=True)
class TodayNodeView:
    name: str
    bytes: int
    max_ips: int
    active_text: str


@dataclass(frozen=True, slots=True)
class TodayView:
    """Today's maximums (Moscow day). ``has_row`` is false when nothing was recorded yet."""

    day_label: str
    has_row: bool
    bytes: int
    max_instant: int
    max_sustained: int
    allowed_text: str
    over_text: str | None
    active_text: str
    partial_text: str | None
    nodes: list[TodayNodeView]


def today_view(
    day: str,
    row: UserDayRow | None,
    node_rows: list[UserNodeDayRow],
    names: dict[int, str],
) -> TodayView:
    if row is None:
        return TodayView(day, False, 0, 0, 0, "—", None, "—", None, [])
    allowed = row.allowed_devices
    return TodayView(
        day_label=day,
        has_row=True,
        bytes=row.bytes,
        max_instant=row.max_instant,
        max_sustained=row.max_sustained,
        allowed_text="без лимита" if allowed is None else str(allowed),
        over_text=duration_ru(row.minutes_over * 60) if row.minutes_over > 0 else None,
        active_text=duration_ru(row.active_minutes * 60) if row.active_minutes else "—",
        partial_text=(
            f"{duration_ru(row.partial_minutes * 60)} с неполным опросом: цифры могут быть занижены"
            if row.partial_minutes > 0
            else None
        ),
        nodes=[
            TodayNodeView(
                name=names.get(r.node_id, f"нода №{r.node_id}"),
                bytes=r.bytes,
                max_ips=r.max_ips,
                active_text=duration_ru(r.active_minutes * 60) if r.active_minutes else "—",
            )
            for r in node_rows
        ],
    )


@dataclass(frozen=True, slots=True)
class IpRowView:
    ip: str
    key_note: str
    first_seen: int
    last_seen: int
    minutes_text: str
    intervals: int
    others: list[OtherUser]
    others_more: int


@dataclass(frozen=True, slots=True)
class IpGroupView:
    node_name: str
    rows: list[IpRowView]


def ip_groups(evidence: IpEvidence) -> list[IpGroupView]:
    return [
        IpGroupView(
            node_name=group.node_name,
            rows=[
                IpRowView(
                    ip=row.ip,
                    key_note=f"сеть {row.ip_key}" if row.ip_key != row.ip else "",
                    first_seen=row.first_seen,
                    last_seen=row.last_seen,
                    minutes_text=duration_ru(row.minutes * 60) if row.minutes else "—",
                    intervals=row.intervals,
                    others=row.others,
                    others_more=row.others_more,
                )
                for row in group.rows
            ],
        )
        for group in evidence.groups
    ]


# --- the fragment -------------------------------------------------------------------------------


@router.get("/users/{user_id}/stats")
async def user_stats_fragment(
    request: Request, user_id: UserId, admin: CurrentAdmin, db: DbSession
) -> Response:
    now: int = request.app.state.clock.now()
    user = await _live_user(db, user_id, now)
    fresh = await stats_query.freshness(db, now)
    names = await stats_query.node_names(db)
    live = await stats_query.user_live_row(db, user_id)
    today = expiry_date(now)
    today_rows = await stats_query.user_daily_rows(db, user_id, first=today, last=today)
    node_rows = await stats_query.user_node_day_rows(db, user_id, today)
    episode_rows = await stats_query.user_episodes(db, user_id, limit=EPISODES_SHOWN)
    evidence = await stats_query.ip_evidence(db, user_id, now=now, names=names)
    live_ok = not fresh.stale
    episodes: list[EpisodeView] = [episode_view(r, now=now, fresh=live_ok) for r in episode_rows]
    base = f"/users/{user_id}/stats"
    context = {
        "csrf_token": admin.csrf_token,
        "user_id": user_id,
        "fresh": freshness_view(fresh),
        "live": live_view(user, live, fresh, names),
        "today": today_view(
            f"{today:%d.%m.%Y}", today_rows[0] if today_rows else None, node_rows, names
        ),
        "episodes": episodes,
        "open_episodes": sum(1 for e in episodes if e.is_open),
        "ip_groups": ip_groups(evidence),
        "ip_shown": evidence.shown,
        "ip_total": evidence.total,
        "ip_days": stats_query.IP_EVIDENCE_DAYS,
        "device_periods_urls": [
            (h, "24 часа" if h == 24 else "7 дней", f"{base}/devices.json?hours={h}")
            for h in stats_query.DEVICE_HOURS
        ],
        "traffic_periods_urls": [
            (d, f"{d} дн.", f"{base}/traffic.json?days={d}") for d in stats_query.USER_TRAFFIC_DAYS
        ],
        "allowed_devices": user.allowed_devices,
        "sustain_minutes": (await load_device_settings(db)).sustain_minutes,
        "return_to": f"/users/{user_id}#stats",
        "note_max": NOTE_MAX,
        "ack_failure": None,
    }
    body = get_env().get_template("user_stats/section.html").render(context)
    return HTMLResponse(body)


# --- chart data -----------------------------------------------------------------------------------


@router.get("/users/{user_id}/stats/devices.json")
async def user_devices_json(
    request: Request, user_id: UserId, admin: CurrentAdmin, db: DbSession
) -> Response:
    """Devices over the last 24 h / 7 d from ``device_runs`` (see ``charts.js`` for the shape)."""
    now: int = request.app.state.clock.now()
    user = await _live_user(db, user_id, now)
    hours = _choice(request.query_params.get("hours", ""), stats_query.DEVICE_HOURS, 24)
    runs = await stats_query.device_runs_for(db, user_id, since=now - hours * 3600, until=now)
    fresh = await stats_query.freshness(db, now)
    chart = stats_query.build_device_chart(
        runs, now=now, hours=hours, allowed=user.allowed_devices, data_until=fresh.last_tick_at
    )
    return JSONResponse(chart.as_json(), headers={"Cache-Control": "no-store"})


@router.get("/users/{user_id}/stats/traffic.json")
async def user_traffic_json(
    request: Request, user_id: UserId, admin: CurrentAdmin, db: DbSession
) -> Response:
    """Bytes per Moscow day of the last 30 / 365 days from ``user_daily``."""
    now: int = request.app.state.clock.now()
    await _live_user(db, user_id, now)
    days = _choice(request.query_params.get("days", ""), stats_query.USER_TRAFFIC_DAYS, 30)
    last = expiry_date(now)
    first = last - timedelta(days=days - 1)
    rows = await stats_query.user_daily_rows(db, user_id, first=first, last=last)
    chart = stats_query.build_user_traffic_chart(rows, last=last, days=days)
    return JSONResponse(chart.as_json(), headers={"Cache-Control": "no-store"})
