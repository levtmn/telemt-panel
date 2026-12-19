"""Read-only queries behind the operations screens (design 1.3, 6.3, 6.6, 9.4, 12.2).

The screens built on this module: the live blocks of the Overview, the health section of the server
card, the Alerts list and the observe-mode report. Everything here is a plain ``SELECT`` through a
**read-only session** (the web process never writes statistics; the alert actions go through
:mod:`mtpanel.domain.alerts`): dataclasses out, no ORM object leaks into a template, every listing
has a hard limit.

The web process never sees the worker's memory, so "is the worker alive" and "how old is the data"
are answered from the database only:

* **Heartbeat.** ``settings['worker.heartbeat']`` (epoch, written every 30 s). Older than
  :data:`HEARTBEAT_STALE_S` (2 minutes), missing or unreadable means the worker is down; a value
  far in the future is a clock fault and does not count as alive either.
* **Live snapshot.** ``user_live`` holds one row per user online at the last applied tick (the
  writer deletes the rows of users who left). Rows older than :data:`LIVE_FRESH_S` (3 minutes) are
  not "now"; the age of the data is the newest of ``settings['stats.last_tick']`` (the tick
  writer's idempotence guard) and the newest ``user_live.ts``. A worker that is alive but sees no
  one online has a fresh tick and no rows: that is a real zero, not missing data.
* **Lower bound.** A failed poll makes a minute partial: the numbers can only be too low. The
  queries report the facts (``fast_fail_streak``, last poll times); the screens say so.

Choices where the design is silent (the safer option was taken):

* Everything read from ``settings`` is validated; a damaged value reads as "unknown", never as a
  crash and never as a number.
* ``user_live`` has no index on ``ts`` and does not need one: it is bounded by the number of users
  online (at most a few hundred rows) and is read whole. The alert and episode queries use the
  existing partial indexes (``ux_alert_open``, ``ux_overage_open``) or are bounded by ``LIMIT``.
* The system user (``_probe``) never appears in a device list; a deleted user appears without a
  link.
* A subject key that does not follow the ``node:<id>`` / ``user:<id>`` / ``entry:<id>`` / ``host``
  convention is shown as plain text, never as a link.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import timedelta
from typing import Any, Final

from sqlalchemy import case, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from mtpanel.db.enums import AlertSeverity, AlertState, NodeStatus, UserStatus
from mtpanel.db.models import (
    Alert,
    DeviceOverage,
    EntryPoint,
    Node,
    NodeDaily,
    Setting,
    User,
    UserLive,
)
from mtpanel.domain.alerts_rules import HOST_SUBJECT, is_valid_subject_key, parse_subject_key
from mtpanel.domain.classify import EXPECTED_CLASSES, DiscrepancyClass
from mtpanel.domain.errors import is_row_id
from mtpanel.i18n.ru import NBSP
from mtpanel.timeutil import msk_dt

__all__ = [
    "AVAILABILITY_DAYS",
    "EXPECTED_CLASS_NAMES",
    "HEARTBEAT_KEY",
    "HEARTBEAT_STALE_S",
    "LAST_TICK_KEY",
    "LIVE_FRESH_S",
    "MAX_OPEN_ALERT_ROWS",
    "OBSERVE_KEY_PREFIX",
    "OBSERVE_STALE_S",
    "AlertCounts",
    "AlertRow",
    "DeviceEpisodeRow",
    "DevicesSummary",
    "NodeDayRow",
    "NodeHealth",
    "NodeLive",
    "ObserveEntry",
    "ObserveSummary",
    "OnlineSnapshot",
    "Subject",
    "WorkerStatus",
    "alert_counts",
    "availability_tenths",
    "distinct_alert_rules",
    "format_clock_msk",
    "format_duration_ru",
    "format_percent_tenths",
    "format_skew_ru",
    "get_alert",
    "get_node_health",
    "list_node_health",
    "list_open_alerts",
    "list_resolved_alerts",
    "load_observe_entries",
    "newest_firing_alerts",
    "node_daily_rows",
    "online_snapshot",
    "open_device_episodes",
    "recent_msk_days",
    "resolve_subjects",
    "unexpected_count",
    "worker_status",
]

#: ``settings`` keys written by the worker.
HEARTBEAT_KEY: Final = "worker.heartbeat"
LAST_TICK_KEY: Final = "stats.last_tick"
OBSERVE_KEY_PREFIX: Final = "observe.node."

#: A heartbeat older than this means the worker is down (design 1.3).
HEARTBEAT_STALE_S: Final = 120
#: ``user_live`` rows older than this are not "online now" (three missed minute ticks).
LIVE_FRESH_S: Final = 180
#: An observe summary older than this no longer describes the node (the full poll runs every 5 min).
OBSERVE_STALE_S: Final = 30 * 60
#: Days of ``node_daily`` shown on the server card.
AVAILABILITY_DAYS: Final = 14

#: Upper bounds that keep a damaged or huge table from turning a page into a long computation.
MAX_LIVE_ROWS: Final = 50_000
MAX_OPEN_ALERT_ROWS: Final = 300
MAX_RULE_OPTIONS: Final = 200
MAX_SAMPLE_USERS: Final = 20
MAX_TEXT: Final = 64
_ID_CHUNK: Final = 400
#: Largest epoch the date filters can print (the year 9999 overflows the formatting).
_MAX_EPOCH: Final = 253_402_000_000
#: A heartbeat this far ahead of the panel clock is a clock fault, not a live worker.
_HEARTBEAT_FUTURE_S: Final = 120

#: ``DiscrepancyClass`` values that are expected (the admin may confirm them in bulk).
EXPECTED_CLASS_NAMES: Final = frozenset(c.value for c in EXPECTED_CLASSES)
_CLASS_NAME_RE: Final = re.compile(r"[a-z][a-z0-9_]{0,39}")
_OPEN_STATES: Final = (AlertState.PENDING.value, AlertState.FIRING.value)
_SEVERITY_ORDER: Final = case(
    (Alert.severity == AlertSeverity.CRITICAL.value, 2),
    (Alert.severity == AlertSeverity.WARNING.value, 1),
    else_=0,
)


# ---------------------------------------------------------------------------
# Formatting (pure)
# ---------------------------------------------------------------------------


def format_duration_ru(seconds: int) -> str:
    """A span as the two largest useful units: ``45 с``, ``12 мин``, ``3 ч 10 мин``, ``2 д 4 ч``."""
    total = max(0, int(seconds))
    if total < 60:
        return f"{total}{NBSP}с"
    if total < 3600:
        return f"{total // 60}{NBSP}мин"
    if total < 86400:
        hours, rest = divmod(total, 3600)
        minutes = rest // 60
        return f"{hours}{NBSP}ч" + (f" {minutes}{NBSP}мин" if minutes else "")
    days, rest = divmod(total, 86400)
    hours = rest // 3600
    return f"{days}{NBSP}д" + (f" {hours}{NBSP}ч" if hours else "")


def format_clock_msk(ts: int, now: int) -> str:
    """The Moscow time of ``ts`` (``12:41``); the date is added unless it is today."""
    try:
        moment = msk_dt(ts)
        today = msk_dt(now).date()
    except ValueError:
        return "—"
    clock = moment.strftime("%H:%M")
    return clock if moment.date() == today else f"{moment:%d.%m} {clock}"


def format_skew_ru(skew_s: float) -> str:
    """A clock offset with its sign and a decimal comma: ``+0,4 с``, ``−12,9 с``, ``+120 с``."""
    sign = "−" if skew_s < 0 else "+"
    magnitude = abs(skew_s)
    number = f"{magnitude:.0f}" if magnitude >= 100 else f"{magnitude:.1f}".replace(".", ",")
    return f"{sign}{number}{NBSP}с"


def availability_tenths(polls_ok: int, polls_failed: int) -> int | None:
    """Availability in tenths of a percent (``997`` is 99,7 %), rounded *down*.

    ``None`` when there was no poll at all. Rounding down means that a day with any failed poll
    never reads ``100,0 %``.
    """
    ok = max(0, polls_ok)
    total = ok + max(0, polls_failed)
    if total == 0:
        return None
    return ok * 1000 // total


def format_percent_tenths(tenths: int | None) -> str:
    """``997`` -> ``99,7 %``; ``None`` -> ``—``."""
    if tenths is None:
        return "—"
    return f"{tenths // 10},{tenths % 10}{NBSP}%"


def recent_msk_days(now: int, count: int = AVAILABILITY_DAYS) -> list[str]:
    """The last ``count`` Moscow calendar days (``YYYY-MM-DD``), today first."""
    today = msk_dt(now).date()
    return [(today - timedelta(days=back)).isoformat() for back in range(max(1, count))]


# ---------------------------------------------------------------------------
# Settings helpers
# ---------------------------------------------------------------------------


def _epoch(value: object) -> int | None:
    """``value`` as an epoch second, or ``None`` for anything that is not a plausible one."""
    if isinstance(value, bool):
        return None
    if isinstance(value, float) and value.is_integer():
        value = int(value)
    if isinstance(value, str) and re.fullmatch(r"[0-9]{1,12}", value.strip()):
        value = int(value.strip())
    if isinstance(value, int) and 0 <= value <= _MAX_EPOCH:
        return value
    return None


def _short(value: object, limit: int = MAX_TEXT) -> str:
    """Printable text cut to ``limit`` characters (control characters become spaces)."""
    text = "".join(ch if ch.isprintable() else " " for ch in str(value))
    return text.strip()[:limit]


async def _setting(session: AsyncSession, key: str) -> tuple[object | None, int | None]:
    """``(parsed value_json, updated_at)`` of a settings row; ``(None, None)`` when absent."""
    row = (
        await session.execute(
            select(Setting.value_json, Setting.updated_at).where(Setting.key == key)
        )
    ).first()
    if row is None:
        return None, None
    parsed: object | None = None
    if row.value_json is not None:
        try:
            parsed = json.loads(row.value_json)
        except ValueError:
            parsed = None
    return parsed, _epoch(row.updated_at)


# ---------------------------------------------------------------------------
# Worker heartbeat and the live snapshot
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class WorkerStatus:
    """Whether the worker is alive, judged from ``settings['worker.heartbeat']``.

    ``heartbeat_at`` is ``None`` when the row is missing or unusable (a fresh install, a worker that
    never ran); ``age_s`` is then ``None`` too and ``alive`` is false.
    """

    heartbeat_at: int | None
    age_s: int | None
    alive: bool


async def worker_status(session: AsyncSession, now: int) -> WorkerStatus:
    """The worker's liveness (see the module docstring)."""
    value, updated_at = await _setting(session, HEARTBEAT_KEY)
    beat = _epoch(value)
    if beat is None:
        beat = updated_at  # the value is the epoch of the beat; so is the row's own timestamp
    if beat is None or beat > now + _HEARTBEAT_FUTURE_S:
        return WorkerStatus(heartbeat_at=None, age_s=None, alive=False)
    age = max(0, now - beat)
    return WorkerStatus(heartbeat_at=beat, age_s=age, alive=age <= HEARTBEAT_STALE_S)


@dataclass(frozen=True, slots=True)
class NodeLive:
    """Who is online on one node at the last tick (from ``per_node_json`` and ``ips_json``)."""

    users: int
    ips: int


@dataclass(frozen=True, slots=True)
class OnlineSnapshot:
    """The "now" picture of the proxy fleet.

    ``last_tick_at`` / ``age_s`` say how old the data is (``None``: no tick was ever recorded);
    ``fresh`` is false when the newest evidence is older than :data:`LIVE_FRESH_S`, and then the
    counts are zero by construction and must not be read as "nobody is online". ``connections`` is
    the sum of the per-user counts of the last full poll (``None`` when no row has one yet).
    """

    last_tick_at: int | None
    age_s: int | None
    fresh: bool
    users: int
    ips: int
    connections: int | None
    per_node: Mapping[int, NodeLive]


def _json_object(raw: str) -> dict[str, object]:
    try:
        parsed = json.loads(raw)
    except ValueError:
        return {}
    return parsed if isinstance(parsed, dict) else {}


def _node_ids(value: object) -> list[int]:
    if not isinstance(value, list):
        return []
    return [n for n in value if isinstance(n, int) and not isinstance(n, bool) and n > 0]


async def online_snapshot(session: AsyncSession, now: int) -> OnlineSnapshot:
    """Users, distinct IPs and connections online now, and per node (see the module docstring)."""
    tick_value, _ = await _setting(session, LAST_TICK_KEY)
    newest_row = (await session.execute(select(func.max(UserLive.ts)))).scalar_one_or_none()
    evidence = [t for t in (_epoch(tick_value), _epoch(newest_row)) if t is not None]
    last_tick = max(evidence) if evidence else None
    if last_tick is None:
        return OnlineSnapshot(None, None, False, 0, 0, None, {})
    age = max(0, now - last_tick)
    if age > LIVE_FRESH_S:
        return OnlineSnapshot(last_tick, age, False, 0, 0, None, {})

    rows = (
        await session.execute(
            select(
                UserLive.ip_count, UserLive.ips_json, UserLive.per_node_json, UserLive.connections
            )
            .where(UserLive.ts >= now - LIVE_FRESH_S)
            .limit(MAX_LIVE_ROWS)
        )
    ).all()
    all_keys: set[str] = set()
    unparsed_ips = 0
    node_users: dict[int, int] = {}
    node_keys: dict[int, set[str]] = {}
    connections: int | None = None
    for ip_count, ips_json, per_node_json, conns in rows:
        ips = _json_object(ips_json)
        if ips or not ip_count:
            all_keys.update(ips)
            for key, nodes in ips.items():
                for node_id in _node_ids(nodes):
                    node_keys.setdefault(node_id, set()).add(key)
        else:
            unparsed_ips += max(0, int(ip_count))  # a damaged row still counts as a lower bound
        for raw_node, count in _json_object(per_node_json).items():
            if raw_node.isdigit() and isinstance(count, int) and count > 0:
                node_users[int(raw_node)] = node_users.get(int(raw_node), 0) + 1
        if isinstance(conns, int) and not isinstance(conns, bool) and conns >= 0:
            connections = (connections or 0) + conns
    per_node = {
        node_id: NodeLive(node_users.get(node_id, 0), len(node_keys.get(node_id, ())))
        for node_id in sorted(set(node_users) | set(node_keys))
    }
    return OnlineSnapshot(
        last_tick_at=last_tick,
        age_s=age,
        fresh=True,
        users=len(rows),
        ips=len(all_keys) + unparsed_ips,
        connections=connections,
        per_node=per_node,
    )


# ---------------------------------------------------------------------------
# Node health
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class NodeHealth:
    """What the poller knows about one node (no credential, no address, no raw facts)."""

    id: int
    name: str
    status: str
    mode: str
    layout: str
    telemt_version: str | None
    process_started_at: int | None
    clock_skew_s: float | None
    last_fast_poll_ok_at: int | None
    last_full_poll_ok_at: int | None
    fast_fail_streak: int
    last_poll_error: str | None
    maintenance_until: int | None

    @property
    def pollable(self) -> bool:
        """The worker polls ``active`` and ``error`` nodes only (design 6.3)."""
        return self.status in (NodeStatus.ACTIVE.value, NodeStatus.ERROR.value)


_NODE_COLUMNS: Final = (
    Node.id,
    Node.name,
    Node.status,
    Node.mode,
    Node.layout,
    Node.telemt_version,
    Node.process_started_at,
    Node.clock_skew_s,
    Node.last_fast_poll_ok_at,
    Node.last_full_poll_ok_at,
    Node.fast_fail_streak,
    Node.last_poll_error,
    Node.maintenance_until,
)


def _health_of(row: Any) -> NodeHealth:  # a SQLAlchemy Row of _NODE_COLUMNS
    skew = row.clock_skew_s
    return NodeHealth(
        id=int(row.id),
        name=str(row.name),
        status=str(row.status),
        mode=str(row.mode),
        layout=str(row.layout),
        telemt_version=None if row.telemt_version is None else _short(row.telemt_version),
        process_started_at=_epoch(row.process_started_at),
        clock_skew_s=float(skew) if isinstance(skew, int | float) else None,
        last_fast_poll_ok_at=_epoch(row.last_fast_poll_ok_at),
        last_full_poll_ok_at=_epoch(row.last_full_poll_ok_at),
        fast_fail_streak=max(0, int(row.fast_fail_streak or 0)),
        last_poll_error=None if row.last_poll_error is None else _short(row.last_poll_error),
        maintenance_until=_epoch(row.maintenance_until),
    )


async def list_node_health(
    session: AsyncSession, *, include_removed: bool = False
) -> list[NodeHealth]:
    """The nodes' health columns, ordered by name (one query)."""
    stmt = select(*_NODE_COLUMNS).order_by(Node.name, Node.id)
    if not include_removed:
        stmt = stmt.where(Node.status != NodeStatus.REMOVED.value)
    return [_health_of(row) for row in (await session.execute(stmt)).all()]


async def get_node_health(session: AsyncSession, node_id: int) -> NodeHealth | None:
    """One node's health columns, or ``None`` for an unknown id."""
    if not is_row_id(node_id):
        return None
    row = (await session.execute(select(*_NODE_COLUMNS).where(Node.id == node_id))).first()
    return None if row is None else _health_of(row)


@dataclass(frozen=True, slots=True)
class NodeDayRow:
    """One ``node_daily`` row (``day`` is a Moscow date ``YYYY-MM-DD``)."""

    day: str
    bytes: int
    max_users_online: int | None
    max_ips_online: int | None
    max_connections: int | None
    polls_ok: int
    polls_failed: int
    restarts: int


async def node_daily_rows(
    session: AsyncSession, node_id: int, days: Sequence[str]
) -> dict[str, NodeDayRow]:
    """The ``node_daily`` rows of ``node_id`` for the given days (a primary-key range scan)."""
    if not is_row_id(node_id) or not days:
        return {}
    rows = (
        await session.execute(
            select(
                NodeDaily.day,
                NodeDaily.bytes,
                NodeDaily.max_users_online,
                NodeDaily.max_ips_online,
                NodeDaily.max_connections,
                NodeDaily.polls_ok,
                NodeDaily.polls_failed,
                NodeDaily.restarts,
            ).where(
                NodeDaily.node_id == node_id,
                NodeDaily.day >= min(days),
                NodeDaily.day <= max(days),
            )
        )
    ).all()
    wanted = set(days)
    return {
        row.day: NodeDayRow(
            day=row.day,
            bytes=max(0, int(row.bytes or 0)),
            max_users_online=row.max_users_online,
            max_ips_online=row.max_ips_online,
            max_connections=row.max_connections,
            polls_ok=max(0, int(row.polls_ok or 0)),
            polls_failed=max(0, int(row.polls_failed or 0)),
            restarts=max(0, int(row.restarts or 0)),
        )
        for row in rows
        if row.day in wanted
    }


# ---------------------------------------------------------------------------
# Device episodes
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class DeviceEpisodeRow:
    """An open device-limit episode with the user's name and the current sustained count."""

    episode_id: int
    user_id: int
    username: str
    display_name: str
    user_deleted: bool
    allowed: int
    max_sustained: int
    sustained_now: int | None
    started_at: int
    acknowledged: bool


@dataclass(frozen=True, slots=True)
class DevicesSummary:
    """The number of open episodes and the worst few (largest excess first, then oldest)."""

    open_count: int
    top: tuple[DeviceEpisodeRow, ...]


async def open_device_episodes(
    session: AsyncSession, now: int, *, limit: int = 5
) -> DevicesSummary:
    """Open ``device_overages`` rows (``ux_overage_open`` serves the ``IS NULL`` filter)."""
    limit = min(max(1, limit), 100)
    total = (
        await session.execute(
            select(func.count())
            .select_from(DeviceOverage)
            .join(User, User.id == DeviceOverage.user_id)
            .where(DeviceOverage.ended_at.is_(None), User.is_system.is_(False))
        )
    ).scalar_one()
    rows = (
        await session.execute(
            select(
                DeviceOverage.id,
                DeviceOverage.user_id,
                DeviceOverage.started_at,
                DeviceOverage.allowed,
                DeviceOverage.max_sustained,
                DeviceOverage.acknowledged_at,
                User.username,
                User.display_name,
                User.status,
                UserLive.sustained,
                UserLive.ts,
            )
            .join(User, User.id == DeviceOverage.user_id)
            .outerjoin(UserLive, UserLive.user_id == DeviceOverage.user_id)
            .where(DeviceOverage.ended_at.is_(None), User.is_system.is_(False))
            .order_by(
                (DeviceOverage.max_sustained - DeviceOverage.allowed).desc(),
                DeviceOverage.started_at,
                DeviceOverage.id,
            )
            .limit(limit)
        )
    ).all()
    top = tuple(
        DeviceEpisodeRow(
            episode_id=row.id,
            user_id=row.user_id,
            username=_short(row.username),
            display_name=_short(row.display_name),
            user_deleted=row.status == UserStatus.DELETED.value,
            allowed=row.allowed,
            max_sustained=row.max_sustained,
            sustained_now=(
                row.sustained
                if row.sustained is not None
                and (live_ts := _epoch(row.ts)) is not None
                and now - live_ts <= LIVE_FRESH_S
                else None
            ),
            started_at=row.started_at,
            acknowledged=row.acknowledged_at is not None,
        )
        for row in rows
    )
    return DevicesSummary(open_count=int(total), top=top)


# ---------------------------------------------------------------------------
# Alerts
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class AlertRow:
    """An alert as the screens see it (``details_json`` is raw text: the caller redacts it)."""

    id: int
    rule: str
    subject_key: str
    severity: str
    state: str
    title: str
    details_json: str | None
    first_at: int
    last_at: int
    fired_at: int | None
    resolved_at: int | None
    transitions: int
    acked_at: int | None
    muted_until: int | None

    @property
    def is_open(self) -> bool:
        return self.state in _OPEN_STATES

    def is_muted(self, now: int) -> bool:
        """A mute counts while ``muted_until`` is in the future (an expired one is not a mute)."""
        return self.muted_until is not None and self.muted_until > now


_ALERT_COLUMNS: Final = (
    Alert.id,
    Alert.rule,
    Alert.subject_key,
    Alert.severity,
    Alert.state,
    Alert.title,
    Alert.details_json,
    Alert.first_at,
    Alert.last_at,
    Alert.fired_at,
    Alert.resolved_at,
    Alert.transitions,
    Alert.acked_at,
    Alert.muted_until,
)


def _alert_of(row: Any) -> AlertRow:  # a SQLAlchemy Row of _ALERT_COLUMNS
    return AlertRow(
        id=int(row.id),
        rule=str(row.rule),
        subject_key=str(row.subject_key),
        severity=str(row.severity),
        state=str(row.state),
        title=str(row.title),
        details_json=None if row.details_json is None else str(row.details_json),
        first_at=int(row.first_at),
        last_at=int(row.last_at),
        fired_at=None if row.fired_at is None else int(row.fired_at),
        resolved_at=None if row.resolved_at is None else int(row.resolved_at),
        transitions=max(0, int(row.transitions or 0)),
        acked_at=None if row.acked_at is None else int(row.acked_at),
        muted_until=None if row.muted_until is None else int(row.muted_until),
    )


@dataclass(frozen=True, slots=True)
class AlertCounts:
    """Firing alerts per severity, and how many more are still ``pending``."""

    critical: int
    warning: int
    info: int
    pending: int

    @property
    def firing(self) -> int:
        return self.critical + self.warning + self.info


async def alert_counts(session: AsyncSession) -> AlertCounts:
    """Counts of the open alerts (a ``GROUP BY`` over the partial index of open rows)."""
    rows = (
        await session.execute(
            select(Alert.severity, Alert.state, func.count())
            .where(Alert.state.in_(_OPEN_STATES))
            .group_by(Alert.severity, Alert.state)
        )
    ).all()
    firing = {s.value: 0 for s in AlertSeverity}
    pending = 0
    for severity, state, count in rows:
        if state == AlertState.PENDING.value:
            pending += int(count)
        elif severity in firing:
            firing[severity] += int(count)
    return AlertCounts(
        critical=firing[AlertSeverity.CRITICAL.value],
        warning=firing[AlertSeverity.WARNING.value],
        info=firing[AlertSeverity.INFO.value],
        pending=pending,
    )


async def newest_firing_alerts(session: AsyncSession, limit: int = 5) -> list[AlertRow]:
    """The firing alerts that fired most recently (the Overview block)."""
    limit = min(max(1, limit), 50)
    stmt = (
        select(*_ALERT_COLUMNS)
        .where(Alert.state == AlertState.FIRING.value)
        .order_by(func.coalesce(Alert.fired_at, Alert.first_at).desc(), Alert.id.desc())
        .limit(limit)
    )
    return [_alert_of(row) for row in (await session.execute(stmt)).all()]


async def list_open_alerts(
    session: AsyncSession,
    *,
    severity: str | None = None,
    state: str | None = None,
    rule: str | None = None,
    limit: int = MAX_OPEN_ALERT_ROWS,
) -> tuple[list[AlertRow], bool]:
    """Open alerts, most severe first, then the most recent; ``(rows, truncated)``.

    ``state`` may narrow to ``pending`` or ``firing`` (anything else means both open states).
    """
    limit = min(max(1, limit), MAX_OPEN_ALERT_ROWS)
    states = (state,) if state in _OPEN_STATES else _OPEN_STATES
    stmt = select(*_ALERT_COLUMNS).where(Alert.state.in_(states))
    if severity:
        stmt = stmt.where(Alert.severity == severity)
    if rule:
        stmt = stmt.where(Alert.rule == rule)
    stmt = stmt.order_by(
        _SEVERITY_ORDER.desc(),
        (Alert.state == AlertState.FIRING.value).desc(),
        Alert.first_at.desc(),
        Alert.id.desc(),
    ).limit(limit + 1)
    rows = [_alert_of(row) for row in (await session.execute(stmt)).all()]
    return rows[:limit], len(rows) > limit


async def list_resolved_alerts(
    session: AsyncSession,
    *,
    severity: str | None = None,
    rule: str | None = None,
    page: int = 1,
    page_size: int = 100,
) -> tuple[list[AlertRow], int]:
    """One page of the resolved history, newest first, and the total number of resolved rows."""
    page_size = min(max(1, page_size), 200)
    page = max(1, page)
    where = [Alert.state == AlertState.RESOLVED.value]
    if severity:
        where.append(Alert.severity == severity)
    if rule:
        where.append(Alert.rule == rule)
    total = (await session.execute(select(func.count()).select_from(Alert).where(*where))).scalar()
    stmt = (
        select(*_ALERT_COLUMNS)
        .where(*where)
        .order_by(Alert.resolved_at.desc(), Alert.id.desc())
        .limit(page_size)
        .offset((page - 1) * page_size)
    )
    rows = [_alert_of(row) for row in (await session.execute(stmt)).all()]
    return rows, int(total or 0)


async def distinct_alert_rules(session: AsyncSession) -> list[str]:
    """Rule names that occur in the table (the rule filter's options), bounded."""
    rows = await session.scalars(
        select(Alert.rule).distinct().order_by(Alert.rule).limit(MAX_RULE_OPTIONS)
    )
    return [rule for rule in rows if isinstance(rule, str)]


async def get_alert(session: AsyncSession, alert_id: int) -> AlertRow | None:
    """One alert by id, or ``None`` (also for an id no row can have)."""
    if not is_row_id(alert_id):
        return None
    row = (await session.execute(select(*_ALERT_COLUMNS).where(Alert.id == alert_id))).first()
    return None if row is None else _alert_of(row)


@dataclass(frozen=True, slots=True)
class Subject:
    """What an alert is about, as text and (when the object has a screen) a link.

    ``kind`` is ``node``, ``user``, ``entry``, ``host`` or ``other``; ``sub`` is a second line
    (the user name under a display name).
    """

    kind: str
    label: str
    sub: str | None
    href: str | None


def _chunks(items: Sequence[int]) -> Iterable[Sequence[int]]:
    for start in range(0, len(items), _ID_CHUNK):
        yield items[start : start + _ID_CHUNK]


async def resolve_subjects(session: AsyncSession, keys: Iterable[str]) -> dict[str, Subject]:
    """The subject of each distinct key (``node:3``, ``user:7``, ``entry:2``, ``host``).

    Three queries at most, however many keys. A link is offered only for an object that has a
    screen: a server that exists (a removed one still has its history card), a user that is not
    deleted and not the system user, an entry point that is not retired. Link targets are built
    from the integer id, never from stored text.
    """
    result: dict[str, Subject] = {}
    wanted: dict[str, set[int]] = {"node": set(), "user": set(), "entry": set()}
    for key in set(keys):
        if not is_valid_subject_key(key):
            result[key] = Subject("other", _short(key), None, None)
            continue
        kind, object_id = parse_subject_key(key)
        if kind == HOST_SUBJECT or object_id is None:
            result[key] = Subject("host", "Сервер управления", None, None)
        elif is_row_id(object_id):
            wanted[kind].add(object_id)

    for chunk in _chunks(sorted(wanted["node"])):
        for node_id, name in (
            await session.execute(select(Node.id, Node.name).where(Node.id.in_(chunk)))
        ).all():
            result[f"node:{node_id}"] = Subject("node", _short(name), None, f"/servers/{node_id}")
    for chunk in _chunks(sorted(wanted["user"])):
        for user_id, username, display_name, status, is_system in (
            await session.execute(
                select(
                    User.id, User.username, User.display_name, User.status, User.is_system
                ).where(User.id.in_(chunk))
            )
        ).all():
            linkable = status != UserStatus.DELETED.value and not is_system
            result[f"user:{user_id}"] = Subject(
                "user",
                _short(display_name or username),
                _short(username),
                f"/users/{user_id}" if linkable else None,
            )
    for chunk in _chunks(sorted(wanted["entry"])):
        for entry_id, label, retired_at in (
            await session.execute(
                select(EntryPoint.id, EntryPoint.label, EntryPoint.retired_at).where(
                    EntryPoint.id.in_(chunk)
                )
            )
        ).all():
            result[f"entry:{entry_id}"] = Subject(
                "entry",
                _short(label),
                None,
                f"/entry-points/{entry_id}/edit" if retired_at is None else None,
            )
    for key in set(keys):  # the object is gone: keep the id, link nothing
        if key not in result and is_valid_subject_key(key):
            kind, object_id = parse_subject_key(key)
            result[key] = Subject(kind, f"№{object_id} (удалён)", None, None)
    return result


# ---------------------------------------------------------------------------
# Observe-mode summaries (design 5.5, 12.2)
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class ObserveSummary:
    """The worker's latest classification of one node (``settings['observe.node.<id>']``).

    ``counts`` has the classes the worker reported; ``samples`` at most
    :data:`MAX_SAMPLE_USERS` user names per class (names only: the summary holds no secret).
    """

    at: int | None
    counts: Mapping[str, int]
    samples: Mapping[str, tuple[str, ...]]
    unknown_users: int


@dataclass(frozen=True, slots=True)
class ObserveEntry:
    """A node's summary, ``None`` when the worker has not written one, ``damaged`` when unusable."""

    summary: ObserveSummary | None
    damaged: bool


def _count(value: object) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= 10**9:
        return None
    return value


def parse_observe_summary(value: object) -> ObserveSummary | None:
    """Validate a decoded summary; ``None`` when it is not the documented shape."""
    if not isinstance(value, dict):
        return None
    raw_counts = value.get("counts")
    if not isinstance(raw_counts, dict):
        return None
    counts: dict[str, int] = {}
    for name, number in raw_counts.items():
        parsed = _count(number)
        if isinstance(name, str) and _CLASS_NAME_RE.fullmatch(name) and parsed is not None:
            counts[name] = parsed
    samples: dict[str, tuple[str, ...]] = {}
    raw_samples = value.get("samples")
    if isinstance(raw_samples, dict):
        for name, names in raw_samples.items():
            if isinstance(name, str) and _CLASS_NAME_RE.fullmatch(name) and isinstance(names, list):
                samples[name] = tuple(
                    _short(item) for item in names[:MAX_SAMPLE_USERS] if isinstance(item, str)
                )
    unknown = _count(value.get("unknown_users"))
    return ObserveSummary(
        at=_epoch(value.get("at")),
        counts=counts,
        samples=samples,
        unknown_users=unknown or 0,
    )


async def load_observe_entries(
    session: AsyncSession, node_ids: Sequence[int]
) -> dict[int, ObserveEntry]:
    """The observe summary of each node id (one query)."""
    keys = {f"{OBSERVE_KEY_PREFIX}{n}": n for n in node_ids if is_row_id(n) and n > 0}
    entries = dict.fromkeys(keys.values(), ObserveEntry(None, False))
    if not keys:
        return entries
    rows = (
        await session.execute(
            select(Setting.key, Setting.value_json).where(Setting.key.in_(list(keys)))
        )
    ).all()
    for key, value_json in rows:
        node_id = keys[key]
        try:
            parsed = json.loads(value_json) if value_json is not None else None
        except ValueError:
            parsed = None
        summary = parse_observe_summary(parsed)
        entries[node_id] = ObserveEntry(summary, damaged=summary is None)
    return entries


def unexpected_count(summary: ObserveSummary) -> int:
    """Discrepancies that block the switch to ``managed`` (every class but the three expected).

    A class the worker reports that this panel does not know counts as unexpected (the safe side).
    ``unknown_user`` is at least the summary's ``unknown_users``.
    """
    counts = dict(summary.counts)
    key = DiscrepancyClass.UNKNOWN_USER.value
    counts[key] = max(counts.get(key, 0), summary.unknown_users)
    return sum(n for name, n in counts.items() if name not in EXPECTED_CLASS_NAMES)
