"""The Overview screen ("Обзор", design 3): the landing page of the panel.

====================================  =====================================================
``GET  /overview``                    counts, live blocks, nearest expiries, last audit rows, backup
``GET  /overview/live``               the live blocks only (polled by htmx every 30 s)
====================================  =====================================================

The web core redirects ``/`` to the first sidebar entry, which is this page (``order=0``).

The live blocks (milestone M2) are built from the database only, since the web process never sees
the worker's memory: "Сейчас онлайн" (``user_live``), the node health cards (the ``nodes`` health
columns), "Устройства" (open ``device_overages``) and "Оповещения" (``alerts``), plus a banner when
``settings['worker.heartbeat']`` is older than two minutes or missing. The first render embeds the
same template that the fragment returns, so the page is complete without JavaScript.

Decisions where the design is silent (the safer option was taken):

* **Read-only and numbers only.** Counts, names, dates and a few audit lines; no secret, link or
  token exists in any view model here (the user rows have no secret field, audit text is masked
  by :func:`mtpanel.web.routes.audit.build_views`).
* **Honest empty states.** Data may be missing (a fresh install, a worker that is not running):
  every live block then says so, shows dashes instead of numbers, and always states the age of what
  it shows ("данные от 12:41, 2 минуты назад"). Numbers older than three minutes are not shown as
  "now". A failed poll makes the numbers a lower bound, and the page says so.
* **The polled fragment is a plain GET without the base context**, so a background poll neither
  pops the admin's flash messages (they belong to the next real page) nor extends the session
  (``mtpanel.web.session.is_background_poll``); it only reads.
* **Safe mode is loud.** While the restore flag is set, a red banner says the panel will not push
  anything to the nodes and how it is cleared; the flag is read through
  :func:`mtpanel.domain.restore.safe_mode_info` (a damaged flag still counts as set).
* **A stale backup is flagged.** Backups run hourly; with no successful one for
  :data:`STALE_BACKUP_S` the card turns into a warning, and a newest attempt that failed shows
  the last good one next to it.
* The nearest-expiries table lists active users only: a disabled user has no access to cut.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Final

from fastapi import APIRouter, Depends, Request
from fastapi.responses import HTMLResponse, Response
from sqlalchemy.ext.asyncio import AsyncSession

from mtpanel.db.enums import NodeMode, NodeStatus
from mtpanel.domain import audit_query, ops_query, restore
from mtpanel.domain import users as users_domain
from mtpanel.domain.ops_query import (
    DevicesSummary,
    NodeHealth,
    NodeLive,
    OnlineSnapshot,
    WorkerStatus,
)
from mtpanel.domain.users import UserRow
from mtpanel.redact import redact_text
from mtpanel.web.deps import CurrentAdmin, DbSession, render
from mtpanel.web.nav import NavItem
from mtpanel.web.observe_banner import load_observe_banner
from mtpanel.web.routes.alerts import AlertView, build_alert_views
from mtpanel.web.routes.audit import build_views
from mtpanel.web.routes.backups import (
    BackupView,
    age_ru,
    describe_backup,
    latest_backups,
    number_ru,
)
from mtpanel.web.templating import get_env

__all__ = [
    "NAV",
    "LiveView",
    "NodeHealthView",
    "build_live",
    "build_node_health",
    "describe_poll_error",
    "router",
]

router = APIRouter()
NAV = [NavItem("Обзор", "/overview", order=0)]

#: "Ближайшие окончания": the next ``UPCOMING_LIMIT`` expiries within ``UPCOMING_DAYS`` days.
UPCOMING_LIMIT: Final = 10
UPCOMING_DAYS: Final = 14
AUDIT_LIMIT: Final = 5
#: Rows of the "Устройства" and "Оповещения" live blocks.
DEVICE_ROWS: Final = 5
ALERT_ROWS: Final = 5
#: Backups are hourly (design 13.1): this long without a successful one is a warning.
STALE_BACKUP_S: Final = 3 * 3600
#: Expiries this close (calendar days, Moscow) are shown in a warning tone.
SOON_DAYS: Final = 3

#: (key of ``counts_summary``, caption, filtered ``/users`` list, tone)
USER_CARDS: Final = (
    ("total", "Всего", "/users", "primary"),
    ("active", "Действуют", "/users?status=active&expiry=valid", "success"),
    ("disabled", "Отключены", "/users?status=disabled", "secondary"),
    ("expired", "Срок истёк", "/users?status=active&expiry=expired", "danger"),
    ("expiring_7d", "Истекают за 7 дней", "/users?status=active&expiry=7", "warning"),
    ("no_expiry", "Без срока", "/users?expiry=none", "info"),
)
#: status -> (badge tone, Russian label)
NODE_STATUS_BADGES: Final = {
    NodeStatus.NEW.value: ("secondary", "Новый"),
    NodeStatus.PROVISIONING.value: ("info", "Установка"),
    NodeStatus.ACTIVE.value: ("success", "Активен"),
    NodeStatus.PAUSED.value: ("secondary", "Приостановлен"),
    NodeStatus.ERROR.value: ("danger", "Ошибка"),
    NodeStatus.REMOVED.value: ("dark", "Удалён"),
}
NODE_MODE_LABELS: Final = {
    NodeMode.OBSERVE.value: "Наблюдение",
    NodeMode.MANAGED.value: "Управление",
}


@dataclass(frozen=True, slots=True)
class CountCard:
    label: str
    count: str
    href: str
    tone: str


@dataclass(frozen=True, slots=True)
class UpcomingRow:
    id: int
    display_name: str
    username: str
    plan_name: str | None
    expires_at: int
    tone: str


@dataclass(frozen=True, slots=True)
class BackupCard:
    """The newest attempt, the newest good one, and how worried the page should look."""

    latest: BackupView | None
    last_ok: BackupView | None
    stale: bool


def _count_cards(counts: dict[str, int]) -> list[CountCard]:
    return [
        CountCard(label=label, count=number_ru(int(counts.get(key, 0))), href=href, tone=tone)
        for key, label, href, tone in USER_CARDS
    ]


def _upcoming(rows: list[UserRow]) -> list[UpcomingRow]:
    result: list[UpcomingRow] = []
    for row in rows:
        if row.expires_at is None:  # cannot happen for an expiry window; never show a blank date
            continue
        days = row.days_left if row.days_left is not None else 0
        result.append(
            UpcomingRow(
                id=row.id,
                display_name=row.display_name,
                username=row.username,
                plan_name=row.plan_name,
                expires_at=row.expires_at,
                tone="danger" if days <= 0 else "warning" if days <= SOON_DAYS else "secondary",
            )
        )
    return result


# --- live blocks ------------------------------------------------------------------------------

#: A node whose last successful fast poll is older than this is shown in a warning tone ...
POLL_WARN_S: Final = 180
#: ... and in a danger tone beyond this.
POLL_BAD_S: Final = 600
#: |clock skew| above this is a warning, above ``SKEW_BAD_S`` an error (design 9.4).
SKEW_WARN_S: Final = 10.0
SKEW_BAD_S: Final = 60.0
#: Consecutive failed fast polls: a warning from the first, an error from the third (design 9.4).
STREAK_BAD: Final = 3

#: ``nodes.last_poll_error`` is a short token of the poller (``timeout``, ``http_500``, ...),
#: optionally prefixed ``full:`` when the full poll failed.
POLL_ERROR_LABELS: Final = {
    "timeout": "сервер не ответил вовремя",
    "transport": "нет соединения с сервером",
    "auth": "сервер отклонил ключ API",
    "read_only": "API сервера работает только на чтение",
    "bad_response": "сервер вернул неожиданный ответ",
    "credential": "ключ API не задан или не читается",
    "internal": "внутренняя ошибка панели при опросе",
}
FULL_ERROR_PREFIX: Final = "full:"
_HTTP_ERROR_PREFIX: Final = "http_"
MAX_ERROR_CODE: Final = 64


def describe_poll_error(raw: str | None) -> tuple[str | None, str | None]:
    """``(Russian description, token)`` of ``nodes.last_poll_error``; ``(None, None)`` without one.

    Only the *class* of the failure is ever shown: the token is cut, redacted and escaped by the
    template; free text from a node never reaches the page.
    """
    if not raw or not raw.strip():
        return None, None
    token = redact_text(raw.strip())[:MAX_ERROR_CODE]
    body = token.removeprefix(FULL_ERROR_PREFIX)
    full = token.startswith(FULL_ERROR_PREFIX)
    if body.startswith(_HTTP_ERROR_PREFIX) and body[len(_HTTP_ERROR_PREFIX) :].isdigit():
        label = f"сервер ответил ошибкой HTTP {body[len(_HTTP_ERROR_PREFIX) :]}"
    else:
        label = POLL_ERROR_LABELS.get(body, "неизвестная ошибка опроса")
    return (f"полный опрос: {label}" if full else label), token


@dataclass(frozen=True, slots=True)
class NodeHealthView:
    """One node's health as text and tones (``""``, ``"warning"`` or ``"danger"``)."""

    id: int
    name: str
    status_tone: str
    status_label: str
    mode_label: str
    pollable: bool
    level: str
    polling_note: str | None
    never_polled: bool
    version: str | None
    uptime: str | None
    skew_text: str | None
    skew_tone: str
    fast_at: int | None
    fast_age: str | None
    fast_tone: str
    full_at: int | None
    full_age: str | None
    streak: int
    streak_tone: str
    error_label: str | None
    error_code: str | None
    online_users: int | None
    online_ips: int | None
    maintenance: bool


def _health_level(node: NodeHealth, *tones: str) -> str:
    """``idle`` (not polled), ``danger``, ``warning`` or ``ok``: the colour of the card's edge."""
    if not node.pollable:
        return "idle"
    if node.status == NodeStatus.ERROR.value or "danger" in tones:
        return "danger"
    return "warning" if "warning" in tones else "ok"


def build_node_health(
    node: NodeHealth, snapshot: OnlineSnapshot | None, now: int
) -> NodeHealthView:
    """The display model of a node (``snapshot`` supplies the online numbers when it is fresh)."""
    tone, label = NODE_STATUS_BADGES.get(node.status, ("secondary", node.status))
    fast = node.last_fast_poll_ok_at
    fast_age_s = None if fast is None else max(0, now - fast)
    polled_recently = node.pollable and fast_age_s is not None and fast_age_s <= POLL_WARN_S
    fast_tone = ""
    if node.pollable and fast_age_s is not None:
        fast_tone = (
            "danger" if fast_age_s > POLL_BAD_S else "warning" if fast_age_s > POLL_WARN_S else ""
        )
    skew = node.clock_skew_s
    skew_tone = ""
    if skew is not None and polled_recently:
        skew_tone = (
            "danger" if abs(skew) > SKEW_BAD_S else "warning" if abs(skew) > SKEW_WARN_S else ""
        )
    streak_tone = (
        "danger"
        if node.fast_fail_streak >= STREAK_BAD
        else "warning"
        if node.fast_fail_streak
        else ""
    )
    started = node.process_started_at
    live: NodeLive | None = None
    if snapshot is not None and snapshot.fresh and node.pollable:
        live = snapshot.per_node.get(node.id, NodeLive(0, 0))
    error_label, error_code = describe_poll_error(node.last_poll_error)
    note: str | None = None
    if not node.pollable:
        note = f"Сервер не опрашивается (статус «{label}»): числа ниже могут быть устаревшими."
    return NodeHealthView(
        id=node.id,
        name=node.name,
        status_tone=tone,
        status_label=label,
        mode_label=NODE_MODE_LABELS.get(node.mode, node.mode),
        pollable=node.pollable,
        level=_health_level(node, fast_tone, skew_tone, streak_tone),
        polling_note=note,
        never_polled=node.pollable and fast is None,
        version=node.telemt_version,
        uptime=(
            ops_query.format_duration_ru(now - started)
            if started is not None and started <= now and polled_recently
            else None
        ),
        skew_text=(
            ops_query.format_skew_ru(skew) if skew is not None and polled_recently else None
        ),
        skew_tone=skew_tone,
        fast_at=fast,
        fast_age=None if fast_age_s is None else age_ru(fast_age_s),
        fast_tone=fast_tone,
        full_at=node.last_full_poll_ok_at,
        full_age=(
            None
            if node.last_full_poll_ok_at is None
            else age_ru(max(0, now - node.last_full_poll_ok_at))
        ),
        streak=node.fast_fail_streak,
        streak_tone=streak_tone,
        error_label=error_label,
        error_code=error_code,
        online_users=None if live is None else live.users,
        online_ips=None if live is None else live.ips,
        maintenance=node.maintenance_until is not None and node.maintenance_until > now,
    )


@dataclass(frozen=True, slots=True)
class WorkerView:
    """The worker banner: shown when the heartbeat is stale or missing."""

    alive: bool
    detail: str


@dataclass(frozen=True, slots=True)
class NodeOnlineRow:
    id: int
    name: str
    users: int
    ips: int


@dataclass(frozen=True, slots=True)
class OnlineView:
    """The "Сейчас онлайн" block; the numbers exist only while the data is fresh."""

    has_data: bool
    fresh: bool
    clock_text: str | None
    age_text: str | None
    users: int
    ips: int
    connections: int | None
    per_node: tuple[NodeOnlineRow, ...]
    lower_bound: bool
    no_nodes: bool


@dataclass(frozen=True, slots=True)
class DeviceRowView:
    user_id: int
    display_name: str
    username: str
    linkable: bool
    allowed: int
    sustained_now: int | None
    started_at: int
    since_age: str
    acknowledged: bool


@dataclass(frozen=True, slots=True)
class DevicesView:
    open_count: int
    rows: tuple[DeviceRowView, ...]
    more: int


@dataclass(frozen=True, slots=True)
class AlertsBlock:
    critical: int
    warning: int
    info: int
    pending: int
    firing: int
    newest: tuple[AlertView, ...]


@dataclass(frozen=True, slots=True)
class LiveView:
    """Everything the live blocks show (one value for both the page and the fragment)."""

    worker: WorkerView
    online: OnlineView
    nodes: tuple[NodeHealthView, ...]
    devices: DevicesView
    alerts: AlertsBlock


def _worker_view(status: WorkerStatus, now: int) -> WorkerView:
    if status.heartbeat_at is None or status.age_s is None:
        return WorkerView(False, "Сигналов от воркера ещё не было.")
    when = ops_query.format_clock_msk(status.heartbeat_at, now)
    return WorkerView(status.alive, f"Последний сигнал: {when} ({age_ru(status.age_s)}).")


def _online_view(snapshot: OnlineSnapshot, nodes: list[NodeHealth], now: int) -> OnlineView:
    pollable = [node for node in nodes if node.pollable]
    lower_bound = snapshot.fresh and any(
        node.fast_fail_streak > 0
        or node.last_fast_poll_ok_at is None
        or now - node.last_fast_poll_ok_at > POLL_WARN_S
        for node in pollable
    )
    per_node: tuple[NodeOnlineRow, ...] = ()
    if snapshot.fresh:
        empty = NodeLive(0, 0)
        per_node = tuple(
            NodeOnlineRow(node.id, node.name, live.users, live.ips)
            for node in pollable
            for live in [snapshot.per_node.get(node.id, empty)]
        )
    return OnlineView(
        has_data=snapshot.last_tick_at is not None,
        fresh=snapshot.fresh,
        clock_text=(
            None
            if snapshot.last_tick_at is None
            else ops_query.format_clock_msk(snapshot.last_tick_at, now)
        ),
        age_text=None if snapshot.age_s is None else age_ru(snapshot.age_s),
        users=snapshot.users,
        ips=snapshot.ips,
        connections=snapshot.connections,
        per_node=per_node,
        lower_bound=lower_bound,
        no_nodes=not pollable,
    )


def _devices_view(summary: DevicesSummary, now: int) -> DevicesView:
    rows = tuple(
        DeviceRowView(
            user_id=row.user_id,
            display_name=row.display_name,
            username=row.username,
            linkable=not row.user_deleted,
            allowed=row.allowed,
            sustained_now=row.sustained_now,
            started_at=row.started_at,
            since_age=age_ru(max(0, now - row.started_at)),
            acknowledged=row.acknowledged,
        )
        for row in summary.top
    )
    return DevicesView(
        open_count=summary.open_count, rows=rows, more=max(0, summary.open_count - len(rows))
    )


async def build_live(db: AsyncSession, now: int) -> LiveView:
    """Read everything the live blocks need (about a dozen small queries, all read-only)."""
    status = await ops_query.worker_status(db, now)
    snapshot = await ops_query.online_snapshot(db, now)
    nodes = await ops_query.list_node_health(db)
    devices = await ops_query.open_device_episodes(db, now, limit=DEVICE_ROWS)
    counts = await ops_query.alert_counts(db)
    newest = await ops_query.newest_firing_alerts(db, ALERT_ROWS)
    subjects = await ops_query.resolve_subjects(db, [row.subject_key for row in newest])
    return LiveView(
        worker=_worker_view(status, now),
        online=_online_view(snapshot, nodes, now),
        nodes=tuple(build_node_health(node, snapshot, now) for node in nodes),
        devices=_devices_view(devices, now),
        alerts=AlertsBlock(
            critical=counts.critical,
            warning=counts.warning,
            info=counts.info,
            pending=counts.pending,
            firing=counts.firing,
            newest=tuple(build_alert_views(newest, subjects, now)),
        ),
    )


@router.get("/overview", dependencies=[Depends(load_observe_banner)])
async def overview(request: Request, admin: CurrentAdmin, db: DbSession) -> Response:
    now: int = request.app.state.clock.now()
    counts = await users_domain.counts_summary(db, now)
    upcoming = await users_domain.list_users(
        db,
        status="active",
        expiring_within_days=UPCOMING_DAYS,
        sort="expires_at",
        desc=False,
        limit=UPCOMING_LIMIT,
        offset=0,
        now=now,
    )
    live = await build_live(db, now)
    audit_rows = await audit_query.recent_audit(db, limit=AUDIT_LIMIT)
    audit_views = await build_views(db, audit_rows)
    newest, last_ok = await latest_backups(db)
    safe_mode = await restore.safe_mode_info(db)

    backup = BackupCard(
        latest=describe_backup(newest, now) if newest is not None else None,
        last_ok=describe_backup(last_ok, now) if last_ok is not None else None,
        stale=last_ok is None or now - last_ok.started_at > STALE_BACKUP_S,
    )
    return render(
        request,
        "overview/index.html",
        {
            "cards": _count_cards(counts),
            "upcoming": _upcoming(upcoming.items),
            "upcoming_days": UPCOMING_DAYS,
            "live": live,
            "audit": audit_views,
            "backup": backup,
            "safe_mode": safe_mode,
            "safe_mode_entered_at": (
                safe_mode.entered_at if safe_mode is not None and safe_mode.entered_at > 0 else None
            ),
        },
    )


@router.get("/overview/live")
async def overview_live(request: Request, admin: CurrentAdmin, db: DbSession) -> Response:
    """The live blocks only (see the module docstring: no base context, nothing is written)."""
    now: int = request.app.state.clock.now()
    live = await build_live(db, now)
    body = get_env().get_template("overview/_live.html").render(live=live, now=now)
    return HTMLResponse(body)
