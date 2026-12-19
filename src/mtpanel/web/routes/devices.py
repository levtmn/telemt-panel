"""The Devices screen ("Устройства", design 6.3 and 6.6) and the acknowledgement of an episode.

====================================================  =============================================
``GET  /devices``                                     open episodes, everyone online, closed ones
``POST /devices/episodes/{id}/ack``                   acknowledge / annotate an episode, then PRG
====================================================  =============================================

What the numbers mean (the page says it, prominently): a *device* is a distinct IP address (an IPv6
/64 counts once) seen **at the same time** across all nodes; a user is *over* the allowance only
when that number has stayed above it for at least 10 minutes (the "sustained" value). Connections
are never limited: an episode only flags the user and notifies the admin. A failed poll can hide
devices but never invent them, so every figure is a lower bound.

Decisions where the design is silent (the safer option was taken):

* **Everything comes from the database**, with the data's age on top ("данные от 12:41 МСК,
  2 мин назад") and a warning when the worker's heartbeat is older than two minutes. Missing data
  gets an honest empty state, never a zero that looks like a measurement.
* **Acknowledging does not touch the episode's life cycle.** It sets ``acknowledged_at`` (the first
  time only) and ``note`` (replaced by what the form sends, empty clears it) on an open *or* closed
  episode; the worker still opens, escalates and closes episodes on its own. The write is one
  ``write_tx`` with the audit row ``device.ack`` (entity ``user`` so it shows in the user's journal;
  the episode id is in the diff). The mutation lives here because ``domain/`` is not part of this
  package; it is small and never commits by itself.
* **The note is free text, so it is masked** (``audit.mask_secrets``) before it is stored: a pasted
  proxy secret or link must not end up in a list. It is at most 500 characters, control characters
  are dropped, a newline stays.
* **The return address is whitelisted.** The form carries ``next``; only ``/devices...`` and
  ``/users/...`` paths are followed, anything else goes back to ``/devices``.
* **Deleted users stay visible** (their episodes and live rows are history) but are not linked: the
  card answers 404 for them.
* **Query parameters are clamped, never trusted**: the page number, text filter, category and plan.

The module also exports the small presentation helpers shared with ``traffic.py`` and
``user_stats.py`` (durations, data age, the freshness banner, the episode view model).
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Annotated, Final

from fastapi import APIRouter, Depends, Request
from fastapi.responses import RedirectResponse, Response
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from mtpanel.db.engine import read_session, write_tx
from mtpanel.db.models import DeviceOverage, User
from mtpanel.domain import audit, stats_query
from mtpanel.domain import plans as plans_domain
from mtpanel.domain import users as users_domain
from mtpanel.domain.devices import DEFAULT_SUSTAIN_MINUTES
from mtpanel.domain.errors import is_row_id
from mtpanel.domain.stats_query import EpisodeRow, Freshness, OnlineRow
from mtpanel.domain.tick_writer import load_device_settings
from mtpanel.timeutil import msk_dt
from mtpanel.web.deps import CurrentAdmin, DbSession, Sessionmaker, flash, render
from mtpanel.web.errors import WebError
from mtpanel.web.forms import read_form, safe_next
from mtpanel.web.nav import NavItem
from mtpanel.web.security import request_id_var

__all__ = [
    "NAV",
    "EpisodeView",
    "FreshnessView",
    "age_ru",
    "clock_text",
    "duration_ru",
    "episode_view",
    "freshness_view",
    "over_limit_end",
    "router",
]

router = APIRouter()
NAV = [NavItem("Устройства", "/devices", order=15)]

PAGE_SIZE: Final = 100
MAX_PAGE: Final = 100_000
MAX_SEARCH_LEN: Final = 100
MAX_CATEGORY_LEN: Final = 64
NOTE_MAX: Final = 500
ACK_ACTION: Final = "device.ack"

_ID_RE: Final = re.compile(r"[0-9]{1,18}")
_DIGITS_RE: Final = re.compile(r"[0-9]{1,10}")

STATE_BADGES: Final = {
    "over": ("danger", "Превышает"),
    "ok": ("success", "В норме"),
    "nolimit": ("secondary", "Без лимита"),
    "warming": ("info", "Считается"),
}


# --- presentation helpers (shared with traffic.py and user_stats.py) ---------------------------


def duration_ru(seconds: int) -> str:
    """``95`` -> ``'1 мин'``, ``7500`` -> ``'2 ч 5 мин'``, ``200000`` -> ``'2 дн 7 ч'``."""
    seconds = max(0, int(seconds))
    if seconds < 60:
        return "меньше минуты"
    minutes = seconds // 60
    if minutes < 60:
        return f"{minutes} мин"
    hours, minutes = divmod(minutes, 60)
    if hours < 24:
        return f"{hours} ч {minutes} мин" if minutes else f"{hours} ч"
    days, hours = divmod(hours, 24)
    return f"{days} дн {hours} ч" if hours else f"{days} дн"


def age_ru(seconds: int) -> str:
    """How long ago: ``'только что'``, ``'2 мин назад'``, ``'3 ч назад'``, ``'2 дн назад'``."""
    seconds = max(0, int(seconds))
    if seconds < 45:
        return "только что"
    if seconds < 3600:
        return f"{max(1, round(seconds / 60))} мин назад"
    if seconds < 86400:
        return f"{seconds // 3600} ч назад"
    return f"{seconds // 86400} дн назад"


def clock_text(ts: int, now: int) -> str:
    """``'12:41 МСК'`` for today (Moscow time), ``'05.10 12:41 МСК'`` for another day."""
    moment = msk_dt(ts)
    if moment.date() == msk_dt(now).date():
        return f"{moment:%H:%M} МСК"
    return f"{moment:%d.%m %H:%M} МСК"


@dataclass(frozen=True, slots=True)
class FreshnessView:
    """The "how old is this" line and the worker warning every statistics page shows."""

    headline: str
    tone: str  # Bootstrap tone of the line: secondary | warning
    no_data: bool
    stale: bool
    warning: str | None  # the banner text, if one is needed


WORKER_DOWN: Final = "Воркер не отвечает: данные могут быть устаревшими."


def freshness_view(fresh: Freshness) -> FreshnessView:
    age = fresh.age_s
    last = fresh.last_tick_at
    if age is None or last is None:
        return FreshnessView(
            headline="Данных пока нет: воркер ещё не записал ни одного опроса.",
            tone="secondary",
            no_data=True,
            stale=True,
            warning=WORKER_DOWN if fresh.worker == "down" else None,
        )
    warning: str | None = None
    if fresh.worker == "down":
        warning = WORKER_DOWN
    elif fresh.stale:
        warning = (
            f"Новые опросы не записываются уже {duration_ru(age)}: "
            "цифры на странице могли устареть."
        )
    return FreshnessView(
        headline=f"Данные от {clock_text(last, fresh.now)}, {age_ru(age)}",
        tone="warning" if fresh.stale else "secondary",
        no_data=False,
        stale=fresh.stale,
        warning=warning,
    )


@dataclass(frozen=True, slots=True)
class EpisodeView:
    """An episode as the tables show it (every text is plain, templates escape it)."""

    id: int
    user_id: int
    username: str
    display_name: str
    user_link: bool
    allowed: int
    max_sustained: int
    started_at: int
    ended_at: int | None
    closed_at: int | None
    is_open: bool
    duration_text: str
    sustained_now_text: str
    over_now: bool
    ip_now_text: str
    acknowledged_at: int | None
    note: str | None


def over_limit_end(row: EpisodeRow) -> int | None:
    """When a closed episode's user was last above the limit, or ``None`` for an open one.

    The worker closes an episode only after the sustained count has been within the limit for an
    hour (``ended_at`` is that closing moment, ``below_since`` the start of the hour). Showing
    ``ended_at`` as the end made a five-minute excess read as "1 ч 5 мин", so the end and the
    duration use ``below_since`` when it lies between the start and the closing (anything else,
    such as a closing caused by a raised allowance, has no earlier moment and falls back).
    """
    if row.ended_at is None:
        return None
    if row.below_since is not None and row.started_at <= row.below_since <= row.ended_at:
        return row.below_since
    return row.ended_at


def episode_view(row: EpisodeRow, *, now: int, fresh: bool) -> EpisodeView:
    """Build the view of one episode; ``fresh`` says whether live numbers can be trusted."""
    is_open = row.ended_at is None
    ended = over_limit_end(row)
    end = now if ended is None else ended
    username = row.username if row.username is not None else f"№{row.user_id}"
    over_now = False
    sustained_text = "—"
    ip_text = "—"
    if is_open:
        if row.live_ts is None:
            sustained_text = "не в сети" if fresh else "—"
            ip_text = "0" if fresh else "—"
        else:
            if row.sustained_now is None:
                sustained_text = "считается"
            else:
                sustained_text = str(row.sustained_now)
                over_now = row.sustained_now > row.allowed
            ip_text = str(row.ip_count_now if row.ip_count_now is not None else 0)
    return EpisodeView(
        id=row.id,
        user_id=row.user_id,
        username=username,
        display_name=row.display_name or "",
        user_link=row.username is not None and not row.user_deleted,
        allowed=row.allowed,
        max_sustained=row.max_sustained,
        started_at=row.started_at,
        ended_at=ended,
        closed_at=row.ended_at,
        is_open=is_open,
        duration_text=duration_ru(end - row.started_at),
        sustained_now_text=sustained_text,
        over_now=over_now,
        ip_now_text=ip_text,
        acknowledged_at=row.acknowledged_at,
        note=row.note,
    )


@dataclass(frozen=True, slots=True)
class OnlineView:
    user_id: int
    username: str
    display_name: str
    user_link: bool
    plan_name: str
    category: str
    allowed_text: str
    sustained_text: str
    ip_count: int
    per_node_text: str
    state: str
    badge_tone: str
    badge_label: str


def _per_node_text(row: OnlineRow, names: dict[int, str]) -> str:
    parts = [
        f"{names.get(node_id, f'нода №{node_id}')}: {count}"
        for node_id, count in sorted(row.per_node.items())
    ]
    return " · ".join(parts) if parts else "—"


def _online_view(row: OnlineRow, names: dict[int, str]) -> OnlineView:
    state = row.state
    tone, label = STATE_BADGES[state]
    return OnlineView(
        user_id=row.user_id,
        username=row.username,
        display_name=row.display_name,
        user_link=not row.deleted,
        plan_name=row.plan_name or "—",
        category=row.category or "",
        allowed_text="без лимита" if row.allowed is None else str(row.allowed),
        sustained_text="—" if row.sustained is None else str(row.sustained),
        ip_count=row.ip_count,
        per_node_text=_per_node_text(row, names),
        state=state,
        badge_tone=tone,
        badge_label=label,
    )


# --- the page -------------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class DevicesQuery:
    """The validated query string of ``GET /devices``."""

    q: str = ""
    category: str = ""
    plan: int | None = None
    page: int = 1

    @property
    def filtered(self) -> bool:
        return bool(self.q or self.category or self.plan)


def _printable(value: str, limit: int) -> str:
    return "".join(ch for ch in value if ch.isprintable()).strip()[:limit]


def parse_query(params: Mapping[str, str]) -> DevicesQuery:
    """Validate and clamp the query string; anything unexpected falls back to the default."""
    plan_raw = params.get("plan", "")
    page_raw = params.get("page", "")
    plan = int(plan_raw) if _DIGITS_RE.fullmatch(plan_raw) else 0
    page = int(page_raw) if re.fullmatch(r"[0-9]{1,6}", page_raw) else 1
    return DevicesQuery(
        q=_printable(params.get("q", ""), MAX_SEARCH_LEN),
        category=_printable(params.get("category", ""), MAX_CATEGORY_LEN),
        plan=plan if plan >= 1 else None,
        page=min(max(page, 1), MAX_PAGE),
    )


@dataclass(frozen=True, slots=True)
class AckFailure:
    """A rejected acknowledgement form: re-shown open, with what the admin typed."""

    episode_id: int
    note: str
    message: str


async def _sustain_minutes(session: AsyncSession) -> int:
    """``devices.sustain_minutes`` for the note on the page (the default if it is unreadable)."""
    try:
        return (await load_device_settings(session)).sustain_minutes
    except ValueError:
        return DEFAULT_SUSTAIN_MINUTES


async def _devices_page(
    request: Request,
    session: AsyncSession,
    *,
    ack_failure: AckFailure | None = None,
    status_code: int = 200,
) -> Response:
    now: int = request.app.state.clock.now()
    query = parse_query(request.query_params)
    fresh = await stats_query.freshness(session, now)
    names = await stats_query.node_names(session)
    open_rows = await stats_query.open_episodes(session)
    live_ok = not fresh.stale
    open_views = [episode_view(r, now=now, fresh=live_ok) for r in open_rows]
    page_data = await stats_query.online_now(
        session,
        q=query.q,
        category=query.category,
        plan_id=query.plan,
        limit=PAGE_SIZE,
        offset=(query.page - 1) * PAGE_SIZE,
    )
    pages = max(1, -(-page_data.total // PAGE_SIZE))
    if query.page > pages:  # beyond the end: show the last page
        page_data = await stats_query.online_now(
            session,
            q=query.q,
            category=query.category,
            plan_id=query.plan,
            limit=PAGE_SIZE,
            offset=(pages - 1) * PAGE_SIZE,
        )
    page_no = min(query.page, pages)
    since = now - stats_query.CLOSED_EPISODE_DAYS * 86400
    closed_rows = await stats_query.closed_episodes(session, since=since, limit=200)
    closed_total = await stats_query.count_closed_episodes(session, since=since)

    plans = [p for p in await plans_domain.list_plans(session) if not p.is_system]
    plan_options: list[tuple[str, str]] = [("", "Все тарифы")] + [
        (str(p.id), p.name if p.is_active else f"{p.name} (отключён)") for p in plans
    ]
    if query.plan is not None and str(query.plan) not in {v for v, _ in plan_options}:
        plan_options.append((str(query.plan), f"Тариф №{query.plan}"))
    categories = await users_domain.list_categories(session)
    category_options: list[tuple[str, str]] = [("", "Все категории")] + [
        (name, name) for name in categories
    ]
    if query.category and query.category not in categories:
        category_options.append((query.category, query.category))

    first = (page_no - 1) * PAGE_SIZE + 1 if page_data.rows else 0
    return render(
        request,
        "devices/index.html",
        {
            "fresh": freshness_view(fresh),
            "open_episodes": open_views,
            "online": [_online_view(r, names) for r in page_data.rows],
            "online_total": page_data.total,
            "online_users": page_data.online_users,
            "online_ips": page_data.online_ips,
            "over_users": page_data.over_users,
            "online_stale": fresh.stale,
            "online_since": fresh.last_tick_at,
            "page": page_no,
            "pages": pages,
            "first": first,
            "last": first + len(page_data.rows) - 1 if page_data.rows else 0,
            "page_size": PAGE_SIZE,
            "query": query,
            "plan_options": plan_options,
            "category_options": category_options,
            "closed_episodes": [episode_view(r, now=now, fresh=False) for r in closed_rows],
            "closed_total": closed_total,
            "closed_days": stats_query.CLOSED_EPISODE_DAYS,
            "ack_failure": ack_failure,
            "note_max": NOTE_MAX,
            "return_to": "/devices",
            "sustain_minutes": await _sustain_minutes(session),
        },
        status_code=status_code,
    )


@router.get("/devices")
async def devices_page(request: Request, admin: CurrentAdmin, db: DbSession) -> Response:
    return await _devices_page(request, db)


# --- acknowledging an episode ---------------------------------------------------------------------


def _episode_id(episode_id: str) -> int:
    """The ``{episode_id}`` path segment; anything that is not a plausible id is a plain 404."""
    if not _ID_RE.fullmatch(episode_id):
        raise WebError(404, "Превышение не найдено.")
    return int(episode_id)


EpisodeId = Annotated[int, Depends(_episode_id)]


def return_target(value: str | None) -> str:
    """Where to go after the form: ``/devices...`` or ``/users/...`` only, else ``/devices``."""
    target = safe_next(value, "/devices")
    if target == "/devices" or target.startswith(("/devices?", "/devices#", "/users/")):
        return target
    return "/devices"


def clean_note(raw: str) -> str:
    """The note without control characters (a newline stays), CRLF folded, stripped."""
    folded = raw.replace("\r\n", "\n").replace("\r", "\n")
    return "".join(ch for ch in folded if ch == "\n" or ch.isprintable()).strip()


async def acknowledge_episode(
    session: AsyncSession,
    episode_id: int,
    *,
    note: str,
    actor: str,
    ip: str | None,
    request_id: str | None,
    now: int,
) -> tuple[str, bool]:
    """Mark an episode acknowledged and store ``note``; returns ``(user name, first time)``.

    ``acknowledged_at`` is set the first time only; ``note`` is replaced (empty clears it). Writes
    the audit row ``device.ack`` (entity ``user``, so it shows in the user's journal) in the
    caller's transaction. Raises ``WebError(404)`` for an unknown episode. Never commits.
    """
    episode = await session.get(DeviceOverage, episode_id) if is_row_id(episode_id) else None
    if episode is None:
        raise WebError(404, "Превышение не найдено.")
    username = await session.scalar(select(User.username).where(User.id == episode.user_id))
    label = username if username is not None else f"№{episode.user_id}"
    first_time = episode.acknowledged_at is None
    if first_time:
        episode.acknowledged_at = now
    episode.note = note or None
    summary = (
        f"Принято превышение устройств пользователя {label}"
        if first_time
        else f"Заметка к превышению устройств пользователя {label}"
    )
    await audit.record(
        session,
        actor=actor,
        action=ACK_ACTION,
        entity_type="user",
        entity_id=int(episode.user_id),
        summary=summary,
        diff={
            "episode_id": int(episode.id),
            "first_ack": first_time,
            "note": note or None,
            "allowed": int(episode.allowed),
            "max_sustained": int(episode.max_sustained),
        },
        ip=ip,
        request_id=request_id,
        now=now,
    )
    return label, first_time


@router.post("/devices/episodes/{episode_id}/ack")
async def ack_episode(
    request: Request, episode_id: EpisodeId, admin: CurrentAdmin, sm: Sessionmaker
) -> Response:
    form = await read_form(request)
    raw_note = form.get("note", "")
    note = str(audit.mask_secrets(clean_note(raw_note)))  # a pasted secret never reaches a list
    target = return_target(form.get("next"))
    now: int = request.app.state.clock.now()
    if len(note) > NOTE_MAX:
        failure = AckFailure(
            episode_id,
            # what is shown again is masked too: a pasted secret never comes back into a page
            str(audit.mask_secrets(raw_note[: NOTE_MAX * 2])),
            f"Заметка: не более {NOTE_MAX} символов.",
        )
        async with read_session(sm) as session:
            return await _devices_page(request, session, ack_failure=failure, status_code=422)
    async with write_tx(sm) as session:
        label, first_time = await acknowledge_episode(
            session,
            episode_id,
            note=note,
            actor=admin.actor,
            ip=admin.ip,
            request_id=request_id_var.get(),
            now=now,
        )
    flash(
        request,
        (
            f"Превышение пользователя {label} принято к сведению."
            if first_time
            else f"Заметка к превышению пользователя {label} сохранена."
        ),
    )
    return RedirectResponse(target, status_code=303)
