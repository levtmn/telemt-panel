"""Read-only statistics queries for the devices, traffic and user-card screens (design 6.3-6.6).

Everything here takes an ``AsyncSession`` first, **only reads** (the web process hands in a
read-only session) and returns frozen dataclasses: no ORM object, and above all no user secret,
ever leaves this module. The numbers come from the tables the worker fills
(:mod:`mtpanel.domain.tick_writer`); this module never recomputes a device count, it only selects,
bounds and reshapes.

Honesty rules the callers rely on
---------------------------------
* **Data age.** :func:`freshness` reports when the last tick was applied
  (``settings['stats.last_tick']``) and when the worker last said it was alive
  (``settings['worker.heartbeat']``); a screen must always show it.
* **Lower bounds.** A failed poll can hide devices, never invent them. ``device_runs.partial``,
  ``user_daily.partial_minutes`` and ``node_daily.polls_failed`` mark such stretches; the chart
  builders carry them through (``ChartData.partial`` / a separate "partial" series).
* **Gaps are not zeros.** A day without a ``node_daily`` / ``user_daily`` row is ``None`` in the
  chart data. ``device_runs`` stores no row for ``c = 0``, so a device chart cannot tell "no
  device" from "no data" inside the past; it can tell "after the last applied tick", which is
  ``None`` too.

Index use (checked by ``EXPLAIN QUERY PLAN`` tests)
---------------------------------------------------
``device_runs`` by its primary key ``(user_id, start_ts)`` (a range, plus the one run that began
before the window); ``user_daily`` by ``(user_id, day)`` for one user and by a primary-key scan
for the period ranking; ``node_daily`` by ``(node_id, day)``; ``ip_presence`` by
``ix_ipp_user_last`` (a user's evidence) and ``ix_ipp_ipkey_last`` (other users on the same IP);
``user_live`` by its primary key. ``device_overages`` has no index for closed episodes (only the
partial unique index of open ones); the table is small (episodes, not ticks), so those two reads
scan it. See the report of the package for the suggested index.

The chart JSON (:meth:`ChartData.as_json`) is the contract with ``static/charts.js``::

    {"x": [epoch seconds ...],
     "series": [{"label": "...", "values": [number | null ...], "role": "main|partial|limit",
                 "slot": 1}],
     "unit": "bytes" | "count",
     "partial": [epoch seconds ...]}      # x values whose data is incomplete (optional)
"""

from __future__ import annotations

import json
import unicodedata
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import date, datetime, time, timedelta
from typing import Any, Final, Literal

from sqlalchemy import String, func, literal_column, select
from sqlalchemy.ext.asyncio import AsyncSession

from mtpanel.db.enums import UserStatus
from mtpanel.db.models import (
    DeviceOverage,
    DeviceRun,
    IpPresence,
    Node,
    NodeDaily,
    Plan,
    Setting,
    User,
    UserDaily,
    UserLive,
    UserNodeDaily,
)
from mtpanel.timeutil import MSK

__all__ = [
    "CLOSED_EPISODE_DAYS",
    "DATA_STALE_S",
    "DEVICE_HOURS",
    "HEARTBEAT_FUTURE_S",
    "HEARTBEAT_KEY",
    "IP_EVIDENCE_DAYS",
    "LAST_TICK_KEY",
    "MAX_FOLDED_SLOTS",
    "RANKING_SCAN_DAYS",
    "TRAFFIC_PERIODS",
    "USER_TRAFFIC_DAYS",
    "WORKER_STALE_S",
    "ChartData",
    "ChartSeries",
    "DayCell",
    "EpisodeRow",
    "Freshness",
    "IpEvidence",
    "IpRow",
    "NodeIpGroup",
    "NodeTotal",
    "OnlinePage",
    "OnlineRow",
    "OtherUser",
    "RunRow",
    "TopUser",
    "TrafficPeriod",
    "UserDayRow",
    "UserLiveRow",
    "UserNodeDayRow",
    "build_device_chart",
    "build_traffic_chart",
    "build_user_traffic_chart",
    "closed_episodes",
    "count_closed_episodes",
    "day_range",
    "device_runs_for",
    "device_state",
    "freshness",
    "ip_evidence",
    "load_traffic_period",
    "msk_midnight",
    "node_names",
    "online_now",
    "open_episodes",
    "slot_for",
    "top_users",
    "traffic_updated_at",
    "user_daily_rows",
    "user_episodes",
    "user_live_row",
    "user_node_day_rows",
]

#: ``settings`` keys written by the worker (``tick_writer.LAST_TICK_KEY``, the runtime heartbeat).
LAST_TICK_KEY: Final = "stats.last_tick"
HEARTBEAT_KEY: Final = "worker.heartbeat"
#: A heartbeat older than this means the worker is down (design 1.3).
WORKER_STALE_S: Final = 120
#: A heartbeat this far ahead of the panel clock is a clock fault, not a live worker (the same
#: rule as :func:`mtpanel.domain.ops_query.worker_status`).
HEARTBEAT_FUTURE_S: Final = 120
#: Live numbers older than this are "stale": the last tick is more than three minutes behind.
DATA_STALE_S: Final = 180

CLOSED_EPISODE_DAYS: Final = 30
IP_EVIDENCE_DAYS: Final = 30
#: Allowlists of the period switches (hours of the device chart, days of the traffic charts).
DEVICE_HOURS: Final = (24, 168)
USER_TRAFFIC_DAYS: Final = (30, 365)
TRAFFIC_PERIODS: Final = (7, 30, 90, 365)
#: Palette slots of the charts; more nodes than this are folded into one "other" series.
MAX_FOLDED_SLOTS: Final = 8
#: Periods of at least this many days rank users by a primary-key scan (see :func:`top_users`).
RANKING_SCAN_DAYS: Final = 90

#: Hard caps on every list a screen can ask for (a screen never gets an unbounded result).
MAX_EPISODES: Final = 1000
MAX_ONLINE_ROWS: Final = 5000
MAX_IP_ROWS: Final = 200
OTHERS_PER_IP: Final = 5
_KEY_CHUNK: Final = 200

_DEVICE_STEP_S: Final = {24: 60, 168: 600}

DeviceStateName = Literal["over", "ok", "nolimit", "warming"]
Unit = Literal["bytes", "count"]


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------


def msk_midnight(day: date) -> int:
    """Epoch of 00:00 Moscow time on ``day`` (the x value of a daily chart point)."""
    return int(datetime.combine(day, time(0, 0), tzinfo=MSK).timestamp())


def day_range(first: date, last: date) -> list[date]:
    """Every calendar day from ``first`` to ``last`` inclusive (empty when ``last < first``)."""
    count = (last - first).days + 1
    return [first + timedelta(days=i) for i in range(max(0, count))]


def device_state(allowed: int | None, sustained: int | None) -> DeviceStateName:
    """``over`` (sustained above the allowance), ``ok``, ``nolimit`` or ``warming``.

    ``warming`` is a user whose sustained value is not defined yet (the worker's window refills for
    10 minutes after a restart): neither over nor ok may be claimed.
    """
    if allowed is None:
        return "nolimit"
    if sustained is None:
        return "warming"
    return "over" if sustained > allowed else "ok"


def _fold(value: str) -> str:
    return unicodedata.normalize("NFC", value).casefold()


def _json_int_map(raw: str | None) -> dict[int, int]:
    """``{"1": 2}`` -> ``{1: 2}``; anything that is not that shape yields what is valid."""
    if not raw:
        return {}
    try:
        data = json.loads(raw)
    except ValueError:
        return {}
    if not isinstance(data, dict):
        return {}
    result: dict[int, int] = {}
    for key, value in data.items():
        try:
            node_id = int(key)
        except (TypeError, ValueError):
            continue
        if isinstance(value, int) and not isinstance(value, bool):
            result[node_id] = value
    return result


def _json_node_lists(raw: str | None) -> dict[str, list[int]]:
    """``user_live.ips_json``: ``{ip_key: [node ids]}`` (invalid entries are dropped)."""
    if not raw:
        return {}
    try:
        data = json.loads(raw)
    except ValueError:
        return {}
    if not isinstance(data, dict):
        return {}
    result: dict[str, list[int]] = {}
    for key, nodes in data.items():
        if isinstance(key, str) and isinstance(nodes, list):
            result[key] = [n for n in nodes if isinstance(n, int) and not isinstance(n, bool)]
    return result


def _epoch_setting(raw: str | None) -> int | None:
    """An epoch stored as JSON text (a number, or ``{"at": number}``); ``None`` when unusable."""
    if raw is None:
        return None
    try:
        value: Any = json.loads(raw)
    except ValueError:
        return None
    if isinstance(value, dict):
        value = value.get("at")
    if isinstance(value, bool) or not isinstance(value, int | float):
        return None
    if value < 0 or value > 4_102_444_800:  # not a plausible epoch (before 1970 / after 2100)
        return None
    return int(value)


# ---------------------------------------------------------------------------
# Data age
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Freshness:
    """How old the statistics are and whether the worker is alive.

    ``last_tick_at`` is the instant of the last applied tick (``None`` = no statistics yet);
    ``heartbeat_at`` the worker's last heartbeat (``None`` = never seen). ``worker`` is ``"ok"``
    (heartbeat within :data:`WORKER_STALE_S`), ``"down"`` (older, or more than
    :data:`HEARTBEAT_FUTURE_S` ahead of the panel clock: a clock fault is not a live worker) or
    ``"unknown"`` (never).
    """

    now: int
    last_tick_at: int | None
    heartbeat_at: int | None

    @property
    def age_s(self) -> int | None:
        """Seconds since the last applied tick (never negative), ``None`` without data."""
        return None if self.last_tick_at is None else max(0, self.now - self.last_tick_at)

    @property
    def worker(self) -> Literal["ok", "down", "unknown"]:
        if self.heartbeat_at is None:
            return "unknown"
        age = self.now - self.heartbeat_at
        return "ok" if -HEARTBEAT_FUTURE_S <= age <= WORKER_STALE_S else "down"

    @property
    def has_data(self) -> bool:
        return self.last_tick_at is not None

    @property
    def stale(self) -> bool:
        """True when the numbers may be out of date (no tick for 3 min, or the worker is down)."""
        age = self.age_s
        return age is None or age > DATA_STALE_S or self.worker == "down"


async def freshness(session: AsyncSession, now: int) -> Freshness:
    """Read ``stats.last_tick`` and ``worker.heartbeat`` (one query)."""
    rows = (
        await session.execute(
            select(Setting.key, Setting.value_json).where(
                Setting.key.in_((LAST_TICK_KEY, HEARTBEAT_KEY))
            )
        )
    ).all()
    values = {key: _epoch_setting(value) for key, value in rows}
    return Freshness(
        now=now, last_tick_at=values.get(LAST_TICK_KEY), heartbeat_at=values.get(HEARTBEAT_KEY)
    )


async def node_names(session: AsyncSession) -> dict[int, str]:
    """``{node id: name}`` of every node (removed ones too: their history stays on screen)."""
    return {int(i): str(name) for i, name in (await session.execute(select(Node.id, Node.name)))}


# ---------------------------------------------------------------------------
# Chart data (the JSON contract of static/charts.js)
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class ChartSeries:
    """One series. ``role``: ``main`` (default), ``partial`` (lower-bound overlay) or ``limit``.

    ``slot`` (1-based) is the palette slot: it follows the entity (a node keeps its colour when
    the period changes), not the position of the series in this response.
    """

    label: str
    values: list[int | None]
    role: str = "main"
    slot: int | None = None


@dataclass(frozen=True, slots=True)
class ChartData:
    x: list[int]
    series: list[ChartSeries]
    unit: Unit
    partial: list[int] = field(default_factory=list)

    @property
    def has_data(self) -> bool:
        """True when some ``main`` series has a non-null value."""
        return any(value is not None for s in self.series if s.role == "main" for value in s.values)

    def as_json(self) -> dict[str, Any]:
        """The response body; an all-empty chart is sent as empty arrays (the page shows the
        empty state) instead of a long list of nulls."""
        if not self.has_data:
            return {"x": [], "series": [], "unit": self.unit, "partial": []}
        series: list[dict[str, Any]] = []
        for s in self.series:
            item: dict[str, Any] = {"label": s.label, "values": s.values, "role": s.role}
            if s.slot is not None:
                item["slot"] = s.slot
            series.append(item)
        return {"x": self.x, "series": series, "unit": self.unit, "partial": self.partial}


# ---------------------------------------------------------------------------
# Device episodes
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class EpisodeRow:
    """One ``device_overages`` row with the user and (for an open one) the live numbers.

    ``sustained_now`` / ``ip_count_now`` / ``live_ts`` are filled for open episodes from
    ``user_live``; ``ip_count_now`` is ``None`` when the user has no live row (offline, or no
    data: the caller decides by :class:`Freshness`). ``ended_at`` is when the worker *closed* the
    episode; ``below_since`` is when the sustained count last came back within the limit (the
    closing needs that to hold for an hour, so it is at least an hour earlier than ``ended_at``
    unless the allowance was raised, when it is ``None``).
    """

    id: int
    user_id: int
    username: str | None
    display_name: str | None
    user_deleted: bool
    allowed: int
    max_sustained: int
    started_at: int
    ended_at: int | None
    acknowledged_at: int | None
    note: str | None
    sustained_now: int | None = None
    ip_count_now: int | None = None
    live_ts: int | None = None
    below_since: int | None = None


def _episode_columns() -> list[Any]:
    return [
        DeviceOverage.id,
        DeviceOverage.user_id,
        DeviceOverage.started_at,
        DeviceOverage.ended_at,
        DeviceOverage.allowed,
        DeviceOverage.max_sustained,
        DeviceOverage.acknowledged_at,
        DeviceOverage.note,
        DeviceOverage.below_since,
        User.username,
        User.display_name,
        User.status,
    ]


def _episode_row(row: Any, *, live: bool) -> EpisodeRow:
    return EpisodeRow(
        id=int(row.id),
        user_id=int(row.user_id),
        username=row.username,
        display_name=row.display_name,
        user_deleted=row.status == UserStatus.DELETED.value,
        allowed=int(row.allowed),
        max_sustained=int(row.max_sustained),
        started_at=int(row.started_at),
        ended_at=row.ended_at,
        acknowledged_at=row.acknowledged_at,
        note=row.note,
        sustained_now=row.sustained if live else None,
        ip_count_now=row.ip_count if live else None,
        live_ts=row.live_ts if live else None,
        below_since=row.below_since,
    )


async def open_episodes(session: AsyncSession) -> list[EpisodeRow]:
    """Every open episode (at most one per user), oldest first, with the live numbers."""
    stmt = (
        select(
            *_episode_columns(),
            UserLive.sustained.label("sustained"),
            UserLive.ip_count.label("ip_count"),
            UserLive.ts.label("live_ts"),
        )
        .select_from(DeviceOverage)
        .outerjoin(User, User.id == DeviceOverage.user_id)
        .outerjoin(UserLive, UserLive.user_id == DeviceOverage.user_id)
        .where(DeviceOverage.ended_at.is_(None))
        .order_by(DeviceOverage.started_at, DeviceOverage.id)
        .limit(MAX_EPISODES)
    )
    return [_episode_row(row, live=True) for row in (await session.execute(stmt)).all()]


async def closed_episodes(
    session: AsyncSession, *, since: int, limit: int = 200
) -> list[EpisodeRow]:
    """Episodes that ended at or after ``since``, newest first (``limit`` is clamped to 1..1000)."""
    limit = min(max(1, limit), MAX_EPISODES)
    stmt = (
        select(*_episode_columns())
        .select_from(DeviceOverage)
        .outerjoin(User, User.id == DeviceOverage.user_id)
        .where(DeviceOverage.ended_at.is_not(None), DeviceOverage.ended_at >= since)
        .order_by(DeviceOverage.ended_at.desc(), DeviceOverage.id.desc())
        .limit(limit)
    )
    return [_episode_row(row, live=False) for row in (await session.execute(stmt)).all()]


async def count_closed_episodes(session: AsyncSession, *, since: int) -> int:
    """How many episodes ended at or after ``since`` (for the "showing N of M" line)."""
    stmt = select(func.count()).where(
        DeviceOverage.ended_at.is_not(None), DeviceOverage.ended_at >= since
    )
    return int((await session.execute(stmt)).scalar_one())


async def user_episodes(
    session: AsyncSession, user_id: int, *, limit: int = 20
) -> list[EpisodeRow]:
    """The newest episodes of one user (open first, then by start), for the user card."""
    limit = min(max(1, limit), 200)
    stmt = (
        select(*_episode_columns())
        .select_from(DeviceOverage)
        .outerjoin(User, User.id == DeviceOverage.user_id)
        .where(DeviceOverage.user_id == user_id)
        .order_by(DeviceOverage.started_at.desc(), DeviceOverage.id.desc())
        .limit(limit)
    )
    return [_episode_row(row, live=False) for row in (await session.execute(stmt)).all()]


# ---------------------------------------------------------------------------
# Everyone online now
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class OnlineRow:
    user_id: int
    username: str
    display_name: str
    deleted: bool
    category: str | None
    plan_id: int | None
    plan_name: str | None
    allowed: int | None
    sustained: int | None
    ip_count: int
    connections: int | None
    ts: int
    per_node: dict[int, int]

    @property
    def state(self) -> DeviceStateName:
        return device_state(self.allowed, self.sustained)


@dataclass(frozen=True, slots=True)
class OnlinePage:
    """One page of the online table plus the unfiltered totals for the summary line.

    ``total`` is the number of rows that match the filters, ``online_users`` / ``online_ips`` /
    ``over_users`` describe everybody who was online at the last tick (filters ignored).
    ``online_ips`` counts *distinct* device keys over all users, the figure the Overview shows
    (two users behind one router are one address); a row whose ``ips_json`` is unreadable still
    adds its own ``ip_count`` as a lower bound.
    """

    rows: list[OnlineRow]
    total: int
    limit: int
    offset: int
    online_users: int
    online_ips: int
    over_users: int


async def online_now(
    session: AsyncSession,
    *,
    q: str = "",
    category: str = "",
    plan_id: int | None = None,
    limit: int = 100,
    offset: int = 0,
) -> OnlinePage:
    """Users in ``user_live`` (system users excluded), sustained descending.

    ``user_live`` holds one row per user who was online at the last tick, so the result is bounded
    by the number of users (capped at :data:`MAX_ONLINE_ROWS`); the text filter is applied here
    with Unicode case folding (SQLite's ``LIKE`` folds ASCII only) and the page is cut here too.
    Sorting: sustained descending (undefined last), then IP count descending, then name.
    """
    limit = min(max(1, limit), 500)
    offset = max(0, offset)
    stmt = (
        select(
            UserLive.user_id,
            UserLive.ts,
            UserLive.ip_count,
            UserLive.sustained,
            UserLive.connections,
            UserLive.per_node_json,
            UserLive.ips_json,
            User.username,
            User.display_name,
            User.status,
            User.category,
            User.plan_id,
            User.devices_override,
            Plan.name.label("plan_name"),
            Plan.devices.label("plan_devices"),
        )
        .select_from(UserLive)
        .join(User, User.id == UserLive.user_id)
        .outerjoin(Plan, Plan.id == User.plan_id)
        .where(User.is_system.is_(False))
        .order_by(
            UserLive.sustained.is_(None),
            UserLive.sustained.desc(),
            UserLive.ip_count.desc(),
            func.lower(User.username),
            User.id,
        )
        .limit(MAX_ONLINE_ROWS)
    )
    everyone: list[OnlineRow] = []
    device_keys: set[str] = set()
    unreadable_ips = 0
    for row in (await session.execute(stmt)).all():
        keys = _json_node_lists(row.ips_json)
        if keys or not row.ip_count:
            device_keys.update(keys)
        else:
            unreadable_ips += max(0, int(row.ip_count))
        allowed = row.devices_override if row.devices_override is not None else row.plan_devices
        everyone.append(
            OnlineRow(
                user_id=int(row.user_id),
                username=row.username,
                display_name=row.display_name,
                deleted=row.status == UserStatus.DELETED.value,
                category=row.category,
                plan_id=row.plan_id,
                plan_name=row.plan_name,
                allowed=allowed,
                sustained=row.sustained,
                ip_count=int(row.ip_count),
                connections=row.connections,
                ts=int(row.ts),
                per_node=_json_int_map(row.per_node_json),
            )
        )
    needle = _fold(q.strip()) if q.strip() else ""
    wanted_category = _fold(category.strip()) if category.strip() else ""
    matching = [
        r
        for r in everyone
        if (plan_id is None or r.plan_id == plan_id)
        and (not wanted_category or _fold(r.category or "") == wanted_category)
        and (not needle or needle in _fold(r.username) or needle in _fold(r.display_name))
    ]
    return OnlinePage(
        rows=matching[offset : offset + limit],
        total=len(matching),
        limit=limit,
        offset=offset,
        online_users=len(everyone),
        online_ips=len(device_keys) + unreadable_ips,
        over_users=sum(1 for r in everyone if r.state == "over"),
    )


# ---------------------------------------------------------------------------
# Traffic (the /traffic screen)
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class DayCell:
    """One ``node_daily`` row: the bytes of a node on a day and how its polls went."""

    bytes: int
    polls_ok: int
    polls_failed: int


@dataclass(frozen=True, slots=True)
class NodeTotal:
    node_id: int
    name: str
    bytes: int
    days_with_data: int
    days_incomplete: int


@dataclass(frozen=True, slots=True)
class TrafficPeriod:
    """``node_daily`` over a range of Moscow days.

    ``cells`` has a key only for a (node, day) that has a row: a missing key is a gap, not zero.
    ``nodes`` is ``[(id, name)]`` of every node, ordered by id (the order fixes the palette slot).
    """

    days: list[date]
    nodes: list[tuple[int, str]]
    cells: dict[tuple[int, str], DayCell]

    def cell(self, node_id: int, day: date) -> DayCell | None:
        return self.cells.get((node_id, day.isoformat()))

    def day_total(self, day: date) -> int | None:
        """Bytes of all nodes on ``day``; ``None`` when no node has a row (a gap)."""
        parts = [c.bytes for n, _ in self.nodes if (c := self.cell(n, day)) is not None]
        return sum(parts) if parts else None

    def day_incomplete(self, day: date) -> bool:
        """True when a poll failed on some node that day (the numbers are a lower bound)."""
        return any(
            (c := self.cell(n, day)) is not None and c.polls_failed > 0 for n, _ in self.nodes
        )

    @property
    def total_bytes(self) -> int:
        return sum(c.bytes for c in self.cells.values())

    @property
    def has_data(self) -> bool:
        return bool(self.cells)

    def node_totals(self) -> list[NodeTotal]:
        totals: list[NodeTotal] = []
        for node_id, name in self.nodes:
            mine = [c for (n, _), c in self.cells.items() if n == node_id]
            if not mine:
                continue
            totals.append(
                NodeTotal(
                    node_id=node_id,
                    name=name,
                    bytes=sum(c.bytes for c in mine),
                    days_with_data=len(mine),
                    days_incomplete=sum(1 for c in mine if c.polls_failed > 0),
                )
            )
        return totals


async def load_traffic_period(session: AsyncSession, *, first: date, last: date) -> TrafficPeriod:
    """``node_daily`` for ``first..last`` (inclusive), by primary key ``(node_id, day)``."""
    nodes = [
        (int(i), str(name))
        for i, name in (await session.execute(select(Node.id, Node.name).order_by(Node.id)))
    ]
    cells: dict[tuple[int, str], DayCell] = {}
    if nodes:
        stmt = select(
            NodeDaily.node_id,
            NodeDaily.day,
            NodeDaily.bytes,
            NodeDaily.polls_ok,
            NodeDaily.polls_failed,
        ).where(
            NodeDaily.node_id.in_([n for n, _ in nodes]),
            NodeDaily.day >= first.isoformat(),
            NodeDaily.day <= last.isoformat(),
        )
        for row in (await session.execute(stmt)).all():
            cells[(int(row.node_id), str(row.day))] = DayCell(
                bytes=int(row.bytes), polls_ok=int(row.polls_ok), polls_failed=int(row.polls_failed)
            )
    return TrafficPeriod(days=day_range(first, last), nodes=nodes, cells=cells)


def slot_for(position: int, count: int) -> int:
    """Palette slot (1-based) of the node at ``position`` among ``count`` nodes ordered by id.

    The first seven always keep their own slot; with more than :data:`MAX_FOLDED_SLOTS` nodes the
    rest share the last slot ("Остальные ноды").
    """
    if count > MAX_FOLDED_SLOTS and position >= MAX_FOLDED_SLOTS - 1:
        return MAX_FOLDED_SLOTS
    return position + 1


async def traffic_updated_at(session: AsyncSession) -> int | None:
    """When any node's last successful full poll (the one that collects traffic) finished."""
    value = (await session.execute(select(func.max(Node.last_full_poll_ok_at)))).scalar_one()
    return None if value is None else int(value)


def build_traffic_chart(period: TrafficPeriod) -> ChartData:
    """Bytes per day, one series per node (stackable), gaps as ``None``.

    A node keeps its palette slot (its position among *all* nodes by id) whatever the period; a
    node with no row in the period gets no series. With more nodes than palette slots, the nodes
    past the seventh are summed into "Остальные ноды".
    """
    x = [msk_midnight(d) for d in period.days]
    series: list[ChartSeries] = []
    folded: list[int | None] = [None] * len(period.days)
    folded_any = False
    for position, (node_id, name) in enumerate(period.nodes):
        values: list[int | None] = []
        for day in period.days:
            cell = period.cell(node_id, day)
            values.append(None if cell is None else cell.bytes)
        if all(v is None for v in values):
            continue
        slot = slot_for(position, len(period.nodes))
        if slot == MAX_FOLDED_SLOTS and len(period.nodes) > MAX_FOLDED_SLOTS:
            folded_any = True
            folded = [
                (a or 0) + (b or 0) if a is not None or b is not None else None
                for a, b in zip(folded, values, strict=True)
            ]
            continue
        series.append(ChartSeries(label=name, values=values, slot=slot))
    if folded_any:
        series.append(ChartSeries(label="Остальные ноды", values=folded, slot=MAX_FOLDED_SLOTS))
    partial = [msk_midnight(d) for d in period.days if period.day_incomplete(d)]
    return ChartData(x=x, series=series, unit="bytes", partial=partial)


@dataclass(frozen=True, slots=True)
class TopUser:
    user_id: int
    username: str
    display_name: str
    deleted: bool
    bytes: int


async def top_users(
    session: AsyncSession, *, first: date, last: date, limit: int = 20
) -> list[TopUser]:
    """The users with the most traffic in ``first..last`` (system users excluded).

    One grouped pass over ``user_daily``, then a join with ``users`` for the ``limit`` winners.

    How the pass is made depends on the period (measured, 1000 users x 365 days = 365k rows):
    a short period (under :data:`RANKING_SCAN_DAYS` days) is a range of ``ix_ud_day``; a long one
    would make SQLite do the same range and then one primary-key lookup *per row* (about 0.6 s),
    so the ``day`` comparison is written as ``+day``, which keeps the planner off that index and
    makes it read the table once in primary-key order (``(user_id, day)``: the groups come out in
    order, no temporary b-tree; about 40 ms for the whole year).
    """
    limit = min(max(1, limit), 100)
    day: Any = UserDaily.day
    if (last - first).days + 1 >= RANKING_SCAN_DAYS:
        day = literal_column("+user_daily.day", String)
    totals = (
        select(UserDaily.user_id.label("user_id"), func.sum(UserDaily.bytes).label("total"))
        .where(day >= first.isoformat(), day <= last.isoformat())
        .group_by(UserDaily.user_id)
        .subquery()
    )
    stmt = (
        select(totals.c.user_id, totals.c.total, User.username, User.display_name, User.status)
        .select_from(totals)
        .join(User, User.id == totals.c.user_id)
        .where(User.is_system.is_(False), totals.c.total > 0)
        .order_by(totals.c.total.desc(), User.id)
        .limit(limit)
    )
    return [
        TopUser(
            user_id=int(row.user_id),
            username=row.username,
            display_name=row.display_name,
            deleted=row.status == UserStatus.DELETED.value,
            bytes=int(row.total),
        )
        for row in (await session.execute(stmt)).all()
    ]


# ---------------------------------------------------------------------------
# One user (the user-card fragment)
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class UserLiveRow:
    """The ``user_live`` row of a user (they were online at ``ts``)."""

    ts: int
    ip_count: int
    sustained: int | None
    connections: int | None
    per_node: dict[int, int]
    ips: dict[str, list[int]]  # device key -> node ids that reported it


async def user_live_row(session: AsyncSession, user_id: int) -> UserLiveRow | None:
    row = (
        await session.execute(
            select(
                UserLive.ts,
                UserLive.ip_count,
                UserLive.sustained,
                UserLive.connections,
                UserLive.per_node_json,
                UserLive.ips_json,
            ).where(UserLive.user_id == user_id)
        )
    ).first()
    if row is None:
        return None
    return UserLiveRow(
        ts=int(row.ts),
        ip_count=int(row.ip_count),
        sustained=row.sustained,
        connections=row.connections,
        per_node=_json_int_map(row.per_node_json),
        ips=_json_node_lists(row.ips_json),
    )


@dataclass(frozen=True, slots=True)
class UserDayRow:
    """One ``user_daily`` row (the day is a Moscow date)."""

    day: str
    bytes: int
    active_minutes: int
    max_instant: int
    max_sustained: int
    sustained_at: int | None
    allowed_devices: int | None
    minutes_over: int
    distinct_ips: int | None
    partial_minutes: int


async def user_daily_rows(
    session: AsyncSession, user_id: int, *, first: date, last: date
) -> list[UserDayRow]:
    """The user's ``user_daily`` rows for ``first..last`` (primary-key range, oldest first)."""
    stmt = (
        select(
            UserDaily.day,
            UserDaily.bytes,
            UserDaily.active_minutes,
            UserDaily.max_instant,
            UserDaily.max_sustained,
            UserDaily.sustained_at,
            UserDaily.allowed_devices,
            UserDaily.minutes_over,
            UserDaily.distinct_ips,
            UserDaily.partial_minutes,
        )
        .where(
            UserDaily.user_id == user_id,
            UserDaily.day >= first.isoformat(),
            UserDaily.day <= last.isoformat(),
        )
        .order_by(UserDaily.day)
    )
    return [
        UserDayRow(
            day=str(r.day),
            bytes=int(r.bytes),
            active_minutes=int(r.active_minutes),
            max_instant=int(r.max_instant),
            max_sustained=int(r.max_sustained),
            sustained_at=r.sustained_at,
            allowed_devices=r.allowed_devices,
            minutes_over=int(r.minutes_over),
            distinct_ips=r.distinct_ips,
            partial_minutes=int(r.partial_minutes),
        )
        for r in (await session.execute(stmt)).all()
    ]


@dataclass(frozen=True, slots=True)
class UserNodeDayRow:
    node_id: int
    bytes: int
    active_minutes: int
    max_ips: int
    max_connections: int


async def user_node_day_rows(
    session: AsyncSession, user_id: int, day: date
) -> list[UserNodeDayRow]:
    """The user's per-node numbers of one day (primary-key prefix ``(user_id, node_id, day)``)."""
    stmt = (
        select(
            UserNodeDaily.node_id,
            UserNodeDaily.bytes,
            UserNodeDaily.active_minutes,
            UserNodeDaily.max_ips,
            UserNodeDaily.max_connections,
        )
        .where(UserNodeDaily.user_id == user_id, UserNodeDaily.day == day.isoformat())
        .order_by(UserNodeDaily.node_id)
    )
    return [
        UserNodeDayRow(
            node_id=int(r.node_id),
            bytes=int(r.bytes),
            active_minutes=int(r.active_minutes),
            max_ips=int(r.max_ips),
            max_connections=int(r.max_connections),
        )
        for r in (await session.execute(stmt)).all()
    ]


def build_user_traffic_chart(rows: Sequence[UserDayRow], *, last: date, days: int) -> ChartData:
    """Bytes per day of one user for the ``days`` days ending on ``last``; no row = gap."""
    period = day_range(last - timedelta(days=days - 1), last)
    by_day = {r.day: r for r in rows}
    values: list[int | None] = []
    partial: list[int] = []
    for day in period:
        row = by_day.get(day.isoformat())
        values.append(None if row is None else row.bytes)
        if row is not None and row.partial_minutes > 0:
            partial.append(msk_midnight(day))
    return ChartData(
        x=[msk_midnight(d) for d in period],
        series=[ChartSeries(label="Трафик за сутки", values=values, slot=1)],
        unit="bytes",
        partial=partial,
    )


@dataclass(frozen=True, slots=True)
class RunRow:
    """One ``device_runs`` row: ``count`` distinct IPs from ``start`` to ``end`` (inclusive)."""

    start: int
    end: int
    count: int
    partial: bool


async def device_runs_for(
    session: AsyncSession, user_id: int, *, since: int, until: int
) -> list[RunRow]:
    """Runs of a user that overlap ``since..until`` (oldest first).

    Runs of one user never overlap, so at most one run began before ``since`` and reaches into the
    window: one extra ``ORDER BY start_ts DESC LIMIT 1`` probe on the primary key instead of
    scanning the user's whole 30-day history.
    """
    columns = (
        DeviceRun.start_ts,
        DeviceRun.end_ts,
        DeviceRun.count.label("devices"),
        DeviceRun.partial,
    )
    inside = (
        await session.execute(
            select(*columns)
            .where(
                DeviceRun.user_id == user_id,
                DeviceRun.start_ts >= since,
                DeviceRun.start_ts <= until,
            )
            .order_by(DeviceRun.start_ts)
        )
    ).all()
    before = (
        await session.execute(
            select(*columns)
            .where(DeviceRun.user_id == user_id, DeviceRun.start_ts < since)
            .order_by(DeviceRun.start_ts.desc())
            .limit(1)
        )
    ).first()
    found = [before, *inside] if before is not None and before.end_ts >= since else list(inside)
    return [
        RunRow(int(r.start_ts), int(r.end_ts), int(r.devices), bool(r.partial))
        for r in found
        if r.devices > 0
    ]


def build_device_chart(
    runs: Iterable[RunRow],
    *,
    now: int,
    hours: int,
    allowed: int | None,
    data_until: int | None,
) -> ChartData:
    """Devices of one user over the last ``hours`` hours from run-length encoded rows.

    One bucket per minute for 24 hours, per 10 minutes for 7 days; the value of a bucket is the
    largest count of a run that touches it, 0 when none does (no row = no device *or* no data),
    and ``None`` after ``data_until`` (the last applied tick: nothing was measured since). The
    ``partial`` series repeats the buckets that rest on an incomplete poll: those values are lower
    bounds. ``allowed`` adds a constant limit line. Shows the instantaneous count ``c``, not the
    sustained value that decides an episode. Without any run in the window the chart is empty.
    """
    step = _DEVICE_STEP_S.get(hours, 600)
    first = (now - hours * 3600) // step * step
    last = now // step * step
    xs = list(range(first, last + 1, step))
    counts = [0] * len(xs)
    partial_counts: list[int | None] = [None] * len(xs)
    latest = None
    for run in runs:
        latest = run.end if latest is None else max(latest, run.end)
        i0 = max(0, (run.start - first) // step)
        i1 = min(len(xs) - 1, (run.end - first) // step)
        for i in range(i0, i1 + 1):
            counts[i] = max(counts[i], run.count)
            if run.partial:
                partial_counts[i] = max(partial_counts[i] or 0, run.count)
    # no run in the window at all: nothing to draw (an empty chart, not a flat zero line)
    cutoff = None if latest is None else data_until if data_until is not None else latest
    values: list[int | None] = []
    for x, count in zip(xs, counts, strict=True):
        values.append(None if cutoff is None or x > cutoff else count)
    partial_values = [None if v is None else p for v, p in zip(values, partial_counts, strict=True)]
    series = [ChartSeries(label="Устройства (IP одновременно)", values=values, slot=1)]
    if any(p is not None for p in partial_values):
        series.append(
            ChartSeries(
                label="Неполный опрос (нижняя оценка)",
                values=partial_values,
                role="partial",
                slot=2,
            )
        )
    if allowed is not None:
        series.append(
            ChartSeries(
                label="Лимит по тарифу сейчас",
                values=[None if v is None else allowed for v in values],
                role="limit",
                slot=8,
            )
        )
    return ChartData(x=xs, series=series, unit="count")


# --- IP evidence --------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class OtherUser:
    user_id: int
    username: str
    deleted: bool


@dataclass(frozen=True, slots=True)
class IpRow:
    """An address of the user on a node, over the evidence window.

    ``minutes`` is the number of ticks the address was seen in (one tick = one minute);
    ``intervals`` how many separate stretches that took. ``others`` are up to
    :data:`OTHERS_PER_IP` other users who showed the same device key in the window,
    ``others_more`` how many more there are.
    """

    ip: str
    ip_key: str
    first_seen: int
    last_seen: int
    minutes: int
    intervals: int
    others: list[OtherUser]
    others_more: int


@dataclass(frozen=True, slots=True)
class NodeIpGroup:
    node_id: int
    node_name: str
    rows: list[IpRow]


@dataclass(frozen=True, slots=True)
class IpEvidence:
    groups: list[NodeIpGroup]
    shown: int
    total: int  # distinct (node, ip) pairs in the window; > shown when the list is capped

    @property
    def truncated(self) -> bool:
        return self.total > self.shown


async def ip_evidence(
    session: AsyncSession,
    user_id: int,
    *,
    now: int,
    days: int = IP_EVIDENCE_DAYS,
    limit: int = MAX_IP_ROWS,
    names: Mapping[int, str] | None = None,
) -> IpEvidence:
    """The user's addresses of the last ``days`` days grouped by node, newest first.

    One grouped read through ``ix_ipp_user_last``, one count, and (for the shown device keys) one
    windowed read through ``ix_ipp_ipkey_last`` that returns at most :data:`OTHERS_PER_IP` + 1
    other users per key. System users are never listed; deleted users are, flagged.
    """
    limit = min(max(1, limit), MAX_IP_ROWS)
    since = now - days * 86400
    node_label = dict(names) if names is not None else await node_names(session)
    grouped = (
        select(
            IpPresence.node_id,
            IpPresence.ip,
            IpPresence.ip_key,
            func.min(IpPresence.first_seen).label("first_seen"),
            func.max(IpPresence.last_seen).label("last_seen"),
            func.sum(IpPresence.ticks).label("minutes"),
            func.count().label("intervals"),
        )
        .where(IpPresence.user_id == user_id, IpPresence.last_seen >= since)
        .group_by(IpPresence.node_id, IpPresence.ip, IpPresence.ip_key)
    )
    rows = (
        await session.execute(grouped.order_by(func.max(IpPresence.last_seen).desc()).limit(limit))
    ).all()
    total = int(
        (await session.execute(select(func.count()).select_from(grouped.subquery()))).scalar_one()
    )
    others = await _others_by_key(session, user_id, {r.ip_key for r in rows}, since=since)
    by_node: dict[int, list[IpRow]] = {}
    for r in rows:
        listed, more = others.get(r.ip_key, ([], 0))
        by_node.setdefault(int(r.node_id), []).append(
            IpRow(
                ip=r.ip,
                ip_key=r.ip_key,
                first_seen=int(r.first_seen),
                last_seen=int(r.last_seen),
                minutes=int(r.minutes),
                intervals=int(r.intervals),
                others=listed,
                others_more=more,
            )
        )
    groups = [
        NodeIpGroup(node_id=n, node_name=node_label.get(n, f"нода №{n}"), rows=rs)
        for n, rs in sorted(by_node.items(), key=lambda item: node_label.get(item[0], ""))
    ]
    return IpEvidence(groups=groups, shown=len(rows), total=total)


async def _others_by_key(
    session: AsyncSession, user_id: int, keys: set[str], *, since: int
) -> dict[str, tuple[list[OtherUser], int]]:
    """``{ip_key: (up to 5 other users, how many more)}`` for the keys, by ``ix_ipp_ipkey_last``."""
    result: dict[str, tuple[list[OtherUser], int]] = {}
    ordered = sorted(keys)
    for start in range(0, len(ordered), _KEY_CHUNK):
        chunk = ordered[start : start + _KEY_CHUNK]
        distinct = (
            select(IpPresence.ip_key.label("ip_key"), IpPresence.user_id.label("user_id"))
            .join(User, User.id == IpPresence.user_id)
            .where(
                IpPresence.ip_key.in_(chunk),
                IpPresence.last_seen >= since,
                IpPresence.user_id != user_id,
                User.is_system.is_(False),
            )
            .distinct()
            .subquery()
        )
        ranked = select(
            distinct.c.ip_key,
            distinct.c.user_id,
            func.row_number()
            .over(partition_by=distinct.c.ip_key, order_by=distinct.c.user_id)
            .label("rn"),
            func.count().over(partition_by=distinct.c.ip_key).label("cnt"),
        ).subquery()
        picked = (
            await session.execute(
                select(ranked.c.ip_key, ranked.c.user_id, ranked.c.cnt, User.username, User.status)
                .join(User, User.id == ranked.c.user_id)
                .where(ranked.c.rn <= OTHERS_PER_IP)
                .order_by(ranked.c.ip_key, func.lower(User.username), User.id)
            )
        ).all()
        for row in picked:
            listed, _ = result.setdefault(row.ip_key, ([], 0))
            listed.append(
                OtherUser(
                    user_id=int(row.user_id),
                    username=row.username,
                    deleted=row.status == UserStatus.DELETED.value,
                )
            )
            result[row.ip_key] = (listed, max(0, int(row.cnt) - OTHERS_PER_IP))
    return result
