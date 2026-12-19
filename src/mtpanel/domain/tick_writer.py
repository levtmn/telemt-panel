"""The database side of one tick and one traffic sample (design sections 6.4 and 6.5).

Everything here takes an ``AsyncSession`` first and **never commits**: the caller opens
``write_tx`` (one transaction per tick), polls nothing inside it and awaits no network call
while the write lock is held. The functions are batched (``executemany`` and
``INSERT ... ON CONFLICT``), so a tick costs a bounded, small number of statements (about 25)
whatever the number of users: 1000 users on 3 nodes take well under a second.

:func:`write_tick`
------------------
Given the :class:`~mtpanel.domain.devices.TickResult` of the tracker and the per-node
``presence`` (``{node_id: {user_id: {ip: ip_key}}}``, built with
:func:`mtpanel.domain.ipnorm.classify_ips`), it writes, for the MSK day of ``t``:

1. ``ip_presence``: an open ``(user, node, ip)`` interval is extended while ``t - last_seen <=
   2P`` (so one missed tick does not split it), otherwise a new row is inserted. ``ticks`` counts
   the ticks in which the address was seen. Only nodes that answered are written: data is never
   carried forward.
2. ``device_runs``: run-length encoding of ``(c, partial)`` per user. ``start_ts`` is the first
   tick of a run and ``end_ts`` its last tick (inclusive); a run continues only when the previous
   tick was exactly one period earlier. Ticks with ``c = 0`` are not stored: no row means no
   device (or no data).
3. ``user_live``: one row per online user (``ip_count``, ``sustained``, ``ips_json`` =
   ``{ip_key: [node ids]}``, ``per_node_json`` = ``{"node id": key count}``), upserted; rows of
   users who are no longer online are deleted. ``connections`` belongs to the full poll and is
   left untouched.
4. ``user_daily`` and ``user_node_daily``: for the users online now, ``active_minutes``,
   ``max_instant``/``max_sustained`` (with ``sustained_at`` and ``sustained_ips_json``, replaced
   only when ``S`` rises strictly), ``minutes_over`` and ``allowed_devices``
   (``devices_override ?? plan.devices``, ``NULL`` = no limit; the latest value of the day); per
   node ``active_minutes`` and ``max_ips``. ``partial_minutes`` counts every partial tick for
   every user who has a ``user_daily`` row for the day, online or not: a failed poll may hide
   exactly the devices that would have counted. Users with no row yet (never online today) get
   none, so a failed poll does not create rows for the whole user base.
5. ``node_daily``: ``polls_ok``/``polls_failed`` for every included node and the maxima of users
   and IPs online.
6. ``device_overages``: the episodes of :mod:`mtpanel.domain.devices`, with the state **read from
   the table at the start of every tick**. Nothing about episodes is kept in memory, so a worker
   restart, a rolled-back tick or a restored database cannot desynchronise them. At most one open
   episode per user is guaranteed by the table's partial unique index. ``device_overages.allowed``
   of an open episode is the allowance it was last *decided* against: a change that arrives on a
   tick that cannot decide (``S`` undefined after a restart, or a window with a failed poll) is
   not written until a tick can, so that a growth still closes the episode at once then.

The system user (``users.is_system``, i.e. ``_probe``) and ids that are not in ``users`` take no
part in any of this (no presence, runs, live row, daily row or episode); node-level counts still
include them.

Idempotence and order: the last applied tick is kept in ``settings['stats.last_tick']``. A tick
whose ``t`` is not newer is **not applied** (``skipped='replay'`` for the same ``t``,
``'stale'`` for an older one): the counters of ``user_daily`` & co. are increments and must not be
counted twice. A ``'stale'`` result means the panel clock went backwards; the caller should log it.
The guard is written in the same transaction as the data, so a rollback re-opens the tick.

Notifications are the caller's job: the result lists the episode events with the episode id and
the deduplication key (``devover:{id}``, ``devover:{id}:max:{n}``).

:func:`record_traffic` / :func:`write_traffic`
----------------------------------------------
:func:`record_traffic` reads the node's cursors and ``traffic_proc_started_at``, computes the
deltas with :func:`mtpanel.domain.traffic.apply_octet_deltas` and writes them, all on the given
session (so inside one ``write_tx``): ``user_node_daily.bytes`` and ``user_daily.bytes`` are
incremented for users with a positive delta, ``node_daily.bytes`` by their sum,
``traffic_cursor`` is upserted for every user of the listing and
``nodes.traffic_proc_started_at`` is set. Re-running a listing is harmless: the second run finds
the moved cursors and counts nothing. A discarded sample writes nothing at all. Traffic of the
system user is recorded like any other (the node's total must add up). The bytes of an interval
are booked to the MSK day of the sample time ``t``; around midnight the day boundary is off by up
to one interval (5 minutes).
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Final, Literal, cast

from sqlalchemy import Table, bindparam, case, delete, func, select, text, update
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.sql.elements import ColumnElement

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
from mtpanel.db.models import TrafficCursor as TrafficCursorRow
from mtpanel.domain.devices import (
    SETTING_KEYS,
    DeviceSettings,
    OverageClosed,
    OverageEscalated,
    OverageEvent,
    OverageOpened,
    OverageState,
    TickResult,
    UserTick,
    devover_dedup_key,
    step_overages,
)
from mtpanel.domain.traffic import TrafficCursor, TrafficSample, apply_octet_deltas
from mtpanel.timeutil import msk_day

__all__ = [
    "LAST_TICK_KEY",
    "OverageRecord",
    "TickWriteResult",
    "TrafficWriteResult",
    "load_cursors",
    "load_device_settings",
    "record_traffic",
    "write_tick",
    "write_traffic",
]

#: ``settings`` key that holds the instant of the last applied tick (the idempotence guard).
LAST_TICK_KEY: Final = "stats.last_tick"

#: Rows per ``IN (...)`` list: far below SQLite's variable limit on every build.
_CHUNK: Final = 500

_WORKER_ACTOR: Final = "worker"


def _table(model: type[Any]) -> Table:
    return cast("Table", model.__table__)


_IP_PRESENCE = _table(IpPresence)
_DEVICE_RUNS = _table(DeviceRun)
_USER_LIVE = _table(UserLive)
_USER_DAILY = _table(UserDaily)
_USER_NODE_DAILY = _table(UserNodeDaily)
_NODE_DAILY = _table(NodeDaily)
_DEVICE_OVERAGES = _table(DeviceOverage)
_TRAFFIC_CURSOR = _table(TrafficCursorRow)
_SETTINGS = _table(Setting)

# The newest run of each listed user (an index seek per user on the primary key).
_LATEST_RUNS = text(
    "SELECT d.user_id, d.start_ts, d.end_ts, d.count, d.partial FROM device_runs AS d "
    "WHERE d.user_id IN :ids AND d.start_ts = "
    "(SELECT max(m.start_ts) FROM device_runs AS m WHERE m.user_id = d.user_id)"
).bindparams(bindparam("ids", expanding=True))


def _chunks[T](items: Sequence[T]) -> Iterable[Sequence[T]]:
    for start in range(0, len(items), _CHUNK):
        yield items[start : start + _CHUNK]


def _json(value: object) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


# ---------------------------------------------------------------------------
# Settings
# ---------------------------------------------------------------------------


async def load_device_settings(session: AsyncSession) -> DeviceSettings:
    """The ``devices.*`` settings from the ``settings`` table (missing keys use the defaults).

    Raises ``ValueError`` (naming the key) for a value that is not valid JSON or not a valid
    setting; a caller that must keep running falls back to ``DeviceSettings()`` and reports it.
    """
    rows = await session.execute(
        select(Setting.key, Setting.value_json).where(Setting.key.in_(list(SETTING_KEYS)))
    )
    values: dict[str, object] = {}
    for key, value_json in rows:
        if value_json is None:
            continue
        try:
            values[key] = json.loads(value_json)
        except ValueError:
            raise ValueError(f"invalid setting {key}: not valid JSON") from None
    return DeviceSettings.from_values(values)


# ---------------------------------------------------------------------------
# One tick
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class OverageRecord:
    """An episode event with the database id of its episode.

    ``dedup_key`` is the notification key for ``opened`` (``devover:{id}``) and ``escalated``
    (``devover:{id}:max:{n}``); a ``closed`` event sends nothing and has ``None``.
    """

    event: OverageEvent
    episode_id: int
    dedup_key: str | None


@dataclass(frozen=True, slots=True)
class TickWriteResult:
    """What :func:`write_tick` did. ``applied`` is false when the tick was skipped."""

    applied: bool
    skipped: Literal["replay", "stale"] | None
    day: str
    users_written: int
    overages: tuple[OverageRecord, ...]


async def _read_last_tick(session: AsyncSession) -> int | None:
    value = (
        await session.execute(select(Setting.value_json).where(Setting.key == LAST_TICK_KEY))
    ).scalar_one_or_none()
    if value is None:
        return None
    try:
        parsed = json.loads(value)
    except ValueError:
        return None
    return parsed if isinstance(parsed, int) and not isinstance(parsed, bool) else None


async def _write_last_tick(session: AsyncSession, t: int) -> None:
    stmt = sqlite_insert(_SETTINGS).values(
        key=LAST_TICK_KEY, value_json=str(t), value_enc=None, updated_at=t, updated_by=_WORKER_ACTOR
    )
    await session.execute(
        stmt.on_conflict_do_update(
            index_elements=[_SETTINGS.c.key],
            set_={
                "value_json": stmt.excluded.value_json,
                "updated_at": stmt.excluded.updated_at,
                "updated_by": stmt.excluded.updated_by,
            },
        )
    )


async def _load_open_episodes(session: AsyncSession) -> dict[int, tuple[int, OverageState]]:
    rows = await session.execute(
        select(
            DeviceOverage.id,
            DeviceOverage.user_id,
            DeviceOverage.started_at,
            DeviceOverage.allowed,
            DeviceOverage.max_sustained,
            DeviceOverage.alerted_max,
            DeviceOverage.below_since,
        )
        .where(DeviceOverage.ended_at.is_(None))
        .order_by(DeviceOverage.id)
    )
    out: dict[int, tuple[int, OverageState]] = {}
    for row in rows:
        alerted = row.max_sustained if row.alerted_max is None else row.alerted_max
        out[row.user_id] = (
            row.id,
            OverageState(
                started_at=row.started_at,
                allowed=row.allowed,
                max_sustained=row.max_sustained,
                alerted_max=alerted,
                below_since=row.below_since,
            ),
        )
    return out


async def _load_allowances(session: AsyncSession, user_ids: Iterable[int]) -> dict[int, int | None]:
    """``{user_id: allowed}`` of the known, non-system users among ``user_ids``.

    ``allowed = devices_override ?? plan.devices``; ``None`` is "no limit" (also for a user
    without a plan). Unknown ids and the system user are left out.
    """
    ordered = sorted(set(user_ids))
    out: dict[int, int | None] = {}
    for chunk in _chunks(ordered):
        rows = await session.execute(
            select(User.id, User.is_system, User.devices_override, Plan.devices)
            .select_from(User)
            .outerjoin(Plan, Plan.id == User.plan_id)
            .where(User.id.in_(chunk))
        )
        for user_id, is_system, override, plan_devices in rows:
            if is_system:
                continue
            out[user_id] = override if override is not None else plan_devices
    return out


async def _write_presence(
    session: AsyncSession,
    t: int,
    tick: TickResult,
    presence: Mapping[int, Mapping[int, Mapping[str, str]]],
    live: Mapping[int, UserTick],
    max_gap_s: int,
) -> None:
    wanted: dict[tuple[int, int, str], str] = {}
    for node_id, per_user in presence.items():
        if node_id not in tick.ok_nodes:
            continue
        for user_id, ips in per_user.items():
            if user_id not in live:
                continue
            for ip, key in ips.items():
                wanted[(user_id, node_id, ip)] = key
    if not wanted:
        return
    rows = await session.execute(
        select(
            IpPresence.id,
            IpPresence.user_id,
            IpPresence.node_id,
            IpPresence.ip,
            IpPresence.last_seen,
            IpPresence.ticks,
        ).where(IpPresence.last_seen >= t - max_gap_s)
    )
    newest: dict[tuple[int, int, str], tuple[int, int, int]] = {}
    for row_id, user_id, node_id, ip, last_seen, ticks in rows:
        ident = (user_id, node_id, ip)
        known = newest.get(ident)
        if known is None or (last_seen, row_id) > (known[1], known[0]):
            newest[ident] = (row_id, last_seen, ticks)
    updates: list[dict[str, Any]] = []
    inserts: list[dict[str, Any]] = []
    for ident, key in wanted.items():
        found = newest.get(ident)
        if found is None:
            user_id, node_id, ip = ident
            inserts.append(
                {
                    "user_id": user_id,
                    "node_id": node_id,
                    "ip": ip,
                    "ip_key": key,
                    "first_seen": t,
                    "last_seen": t,
                    "ticks": 1,
                }
            )
        elif found[1] < t:  # an interval that already reaches t is not counted twice
            updates.append({"b_id": found[0], "b_last": t, "b_ticks": found[2] + 1})
    if updates:
        await session.execute(
            update(_IP_PRESENCE)
            .where(_IP_PRESENCE.c.id == bindparam("b_id"))
            .values(last_seen=bindparam("b_last"), ticks=bindparam("b_ticks")),
            updates,
        )
    if inserts:
        await session.execute(_IP_PRESENCE.insert(), inserts)


async def _write_runs(
    session: AsyncSession, t: int, live: Mapping[int, UserTick], period_s: int
) -> None:
    if not live:
        return
    latest: dict[int, tuple[int, int, int, bool]] = {}
    for chunk in _chunks(sorted(live)):
        rows = await session.execute(_LATEST_RUNS, {"ids": list(chunk)})
        for user_id, start_ts, end_ts, count, partial in rows:
            latest[user_id] = (start_ts, end_ts, count, bool(partial))
    upserts: list[dict[str, Any]] = []
    for user_id, user in live.items():
        run = latest.get(user_id)
        start = t
        if run is not None:
            if run[1] >= t:  # the run already covers this tick
                continue
            if run[1] == t - period_s and run[2] == user.c and run[3] == user.partial:
                start = run[0]
        upserts.append(
            {
                "user_id": user_id,
                "start_ts": start,
                "end_ts": t,
                "count": user.c,
                "partial": user.partial,
            }
        )
    if upserts:
        stmt = sqlite_insert(_DEVICE_RUNS)
        await session.execute(
            stmt.on_conflict_do_update(
                index_elements=[_DEVICE_RUNS.c.user_id, _DEVICE_RUNS.c.start_ts],
                set_={
                    "end_ts": stmt.excluded.end_ts,
                    "count": stmt.excluded.count,
                    "partial": stmt.excluded.partial,
                },
            ),
            upserts,
        )


async def _write_live(session: AsyncSession, t: int, live: Mapping[int, UserTick]) -> None:
    rows = [
        {
            "user_id": user_id,
            "ts": t,
            "ip_count": user.c,
            "sustained": user.s,
            "ips_json": _json({key: list(nodes) for key, nodes in user.keys.items()}),
            "per_node_json": _json({str(node): n for node, n in user.per_node.items()}),
        }
        for user_id, user in live.items()
    ]
    if rows:
        stmt = sqlite_insert(_USER_LIVE)
        await session.execute(
            stmt.on_conflict_do_update(
                index_elements=[_USER_LIVE.c.user_id],
                set_={
                    "ts": stmt.excluded.ts,
                    "ip_count": stmt.excluded.ip_count,
                    "sustained": stmt.excluded.sustained,
                    "ips_json": stmt.excluded.ips_json,
                    "per_node_json": stmt.excluded.per_node_json,
                },  # ``connections`` is written by the full poll
            ),
            rows,
        )
    # Every row written above has ts == t; anything older belongs to a user who left.
    await session.execute(delete(_USER_LIVE).where(_USER_LIVE.c.ts < t))


def _nullable_max(old: ColumnElement[Any], new: ColumnElement[Any]) -> ColumnElement[Any]:
    """``max(old, new)`` where NULL means "no value yet" (SQLite's ``max()`` would give NULL).

    A NULL ``new`` compares as NULL (not true) and so keeps ``old``; only a NULL ``old`` needs its
    own branch.
    """
    return case((old.is_(None), new), (new > old, new), else_=old)


async def _write_daily(
    session: AsyncSession,
    t: int,
    day: str,
    tick: TickResult,
    live: Mapping[int, UserTick],
    allowances: Mapping[int, int | None],
) -> None:
    if tick.partial:
        # Every user who already has a row today lives through this partial minute, online or
        # not (a failed poll may be hiding the very devices that would have made it count).
        # Users first seen on this tick get their 1 from the insert below.
        await session.execute(
            update(_USER_DAILY)
            .where(_USER_DAILY.c.day == day)
            .values(partial_minutes=_USER_DAILY.c.partial_minutes + 1)
        )
    user_rows: list[dict[str, Any]] = []
    node_rows: list[dict[str, Any]] = []
    for user_id, user in live.items():
        allowed = allowances[user_id]
        sustained = user.s if user.s is not None else 0
        over = allowed is not None and sustained > allowed
        user_rows.append(
            {
                "user_id": user_id,
                "day": day,
                "active_minutes": 1,
                "max_instant": user.c,
                "max_sustained": sustained,
                "sustained_at": t if sustained > 0 else None,
                "sustained_ips_json": _json(user.window_counts) if sustained > 0 else None,
                "allowed_devices": allowed,
                "minutes_over": 1 if over else 0,
                "partial_minutes": 1 if tick.partial else 0,
            }
        )
        for node_id, count in user.per_node.items():
            node_rows.append(
                {
                    "user_id": user_id,
                    "node_id": node_id,
                    "day": day,
                    "active_minutes": 1,
                    "max_ips": count,
                }
            )
    if user_rows:
        ud = _USER_DAILY
        stmt = sqlite_insert(ud)
        raises = stmt.excluded.max_sustained > ud.c.max_sustained
        await session.execute(
            stmt.on_conflict_do_update(
                index_elements=[ud.c.user_id, ud.c.day],
                set_={
                    "active_minutes": ud.c.active_minutes + stmt.excluded.active_minutes,
                    "max_instant": func.max(ud.c.max_instant, stmt.excluded.max_instant),
                    "max_sustained": func.max(ud.c.max_sustained, stmt.excluded.max_sustained),
                    "sustained_at": case(
                        (raises, stmt.excluded.sustained_at), else_=ud.c.sustained_at
                    ),
                    "sustained_ips_json": case(
                        (raises, stmt.excluded.sustained_ips_json), else_=ud.c.sustained_ips_json
                    ),
                    "allowed_devices": stmt.excluded.allowed_devices,
                    "minutes_over": ud.c.minutes_over + stmt.excluded.minutes_over,
                },
            ),
            user_rows,
        )
    if node_rows:
        und = _USER_NODE_DAILY
        stmt = sqlite_insert(und)
        await session.execute(
            stmt.on_conflict_do_update(
                index_elements=[und.c.user_id, und.c.node_id, und.c.day],
                set_={
                    "active_minutes": und.c.active_minutes + stmt.excluded.active_minutes,
                    "max_ips": func.max(und.c.max_ips, stmt.excluded.max_ips),
                },
            ),
            node_rows,
        )
    poll_rows: list[dict[str, Any]] = []
    for node_id in sorted(tick.ok_nodes | tick.failed_nodes):
        answered = node_id in tick.ok_nodes
        counts = tick.nodes.get(node_id)
        poll_rows.append(
            {
                "node_id": node_id,
                "day": day,
                "polls_ok": 1 if answered else 0,
                "polls_failed": 0 if answered else 1,
                "max_users_online": counts.users_online if counts else None,
                "max_ips_online": counts.ips_online if counts else None,
            }
        )
    if poll_rows:
        nd = _NODE_DAILY
        stmt = sqlite_insert(nd)
        await session.execute(
            stmt.on_conflict_do_update(
                index_elements=[nd.c.node_id, nd.c.day],
                set_={
                    "polls_ok": nd.c.polls_ok + stmt.excluded.polls_ok,
                    "polls_failed": nd.c.polls_failed + stmt.excluded.polls_failed,
                    "max_users_online": _nullable_max(
                        nd.c.max_users_online, stmt.excluded.max_users_online
                    ),
                    "max_ips_online": _nullable_max(
                        nd.c.max_ips_online, stmt.excluded.max_ips_online
                    ),
                },
            ),
            poll_rows,
        )


async def _write_overages(
    session: AsyncSession,
    t: int,
    open_rows: Mapping[int, tuple[int, OverageState]],
    states: Mapping[int, OverageState | None],
    events: Sequence[OverageEvent],
) -> tuple[OverageRecord, ...]:
    ids = {user_id: row[0] for user_id, row in open_rows.items()}
    inserts: list[dict[str, Any]] = []
    updates: list[dict[str, Any]] = []
    closes: list[dict[str, Any]] = []
    for user_id, new in states.items():
        if new is None:  # a closure: handled from the events below
            continue
        if user_id not in open_rows:
            inserts.append(
                {
                    "user_id": user_id,
                    "started_at": new.started_at,
                    "ended_at": None,
                    "allowed": new.allowed,
                    "max_sustained": new.max_sustained,
                    "alerted_max": new.alerted_max,
                    "below_since": new.below_since,
                }
            )
        else:
            updates.append(
                {
                    "b_user": user_id,
                    "b_allowed": new.allowed,
                    "b_max": new.max_sustained,
                    "b_alerted": new.alerted_max,
                    "b_below": new.below_since,
                }
            )
    for event in events:
        if isinstance(event, OverageClosed):
            before = open_rows[event.user_id]
            closes.append(
                {
                    "b_user": event.user_id,
                    "b_t": event.t,
                    "b_allowed": before[1].allowed if event.allowed is None else event.allowed,
                    "b_max": event.max_sustained,
                    "b_below": event.below_since,
                }
            )
    if inserts:
        result = await session.execute(
            _DEVICE_OVERAGES.insert().returning(_DEVICE_OVERAGES.c.id, _DEVICE_OVERAGES.c.user_id),
            inserts,
        )
        for episode_id, user_id in result:
            ids[user_id] = episode_id
    open_only = _DEVICE_OVERAGES.c.ended_at.is_(None)
    if updates:
        await session.execute(
            update(_DEVICE_OVERAGES)
            .where(_DEVICE_OVERAGES.c.user_id == bindparam("b_user"), open_only)
            .values(
                allowed=bindparam("b_allowed"),
                max_sustained=bindparam("b_max"),
                alerted_max=bindparam("b_alerted"),
                below_since=bindparam("b_below"),
            ),
            updates,
        )
    if closes:
        await session.execute(
            update(_DEVICE_OVERAGES)
            .where(_DEVICE_OVERAGES.c.user_id == bindparam("b_user"), open_only)
            .values(
                ended_at=bindparam("b_t"),
                allowed=bindparam("b_allowed"),
                max_sustained=bindparam("b_max"),
                below_since=bindparam("b_below"),
            ),
            closes,
        )
    records: list[OverageRecord] = []
    for event in events:
        episode_id = ids[event.user_id]
        key: str | None = None
        if isinstance(event, OverageOpened):
            key = devover_dedup_key(episode_id)
        elif isinstance(event, OverageEscalated):
            key = devover_dedup_key(episode_id, event.sustained)
        records.append(OverageRecord(event=event, episode_id=episode_id, dedup_key=key))
    return tuple(records)


async def write_tick(
    session: AsyncSession,
    t: int,
    tick: TickResult,
    *,
    presence: Mapping[int, Mapping[int, Mapping[str, str]]],
    settings: DeviceSettings = DeviceSettings(),  # noqa: B008 - an immutable value
) -> TickWriteResult:
    """Write one tick (design 6.4; the module docstring lists every table and rule).

    ``t`` must equal ``tick.t``. ``presence`` is ``{node_id: {user_id: {ip: ip_key}}}`` for the
    nodes that answered (entries for other nodes and for users who are not online are ignored).
    ``settings`` supplies the tick period (the ``2P`` merge gap) and the episode hold time.
    Never commits. Raises ``ValueError`` if ``t != tick.t``.
    """
    if t != tick.t:
        raise ValueError(f"tick instant mismatch: t={t}, tick.t={tick.t}")
    day = msk_day(t)
    last = await _read_last_tick(session)
    if last is not None and t <= last:
        return TickWriteResult(
            applied=False,
            skipped="replay" if t == last else "stale",
            day=day,
            users_written=0,
            overages=(),
        )
    open_rows = await _load_open_episodes(session)
    allowances = await _load_allowances(session, set(tick.users) | set(open_rows))
    live = {user_id: user for user_id, user in tick.users.items() if user_id in allowances}

    await _write_presence(session, t, tick, presence, live, settings.max_presence_gap_s)
    await _write_runs(session, t, live, settings.period_s)
    await _write_live(session, t, live)
    await _write_daily(session, t, day, tick, live, allowances)
    step = step_overages(
        {user_id: row[1] for user_id, row in open_rows.items()},
        tick,
        allowances,
        close_after_s=settings.close_after_s,
    )
    records = await _write_overages(session, t, open_rows, step.states, step.events)
    await _write_last_tick(session, t)
    return TickWriteResult(
        applied=True, skipped=None, day=day, users_written=len(live), overages=records
    )


# ---------------------------------------------------------------------------
# Traffic
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class TrafficWriteResult:
    """What :func:`write_traffic` did. ``applied`` is false for a discarded sample."""

    applied: bool
    discarded: bool
    day: str
    bytes_total: int
    users_with_traffic: int
    cursors_written: int


async def load_cursors(session: AsyncSession, node_id: int) -> dict[int, TrafficCursor]:
    """The stored traffic cursors of one node by user id."""
    rows = await session.execute(
        select(
            TrafficCursorRow.user_id,
            TrafficCursorRow.last_octets,
            TrafficCursorRow.process_started_at,
        ).where(TrafficCursorRow.node_id == node_id)
    )
    return {
        user_id: TrafficCursor(last_octets=last, process_started_at=started)
        for user_id, last, started in rows
    }


async def write_traffic(
    session: AsyncSession,
    node_id: int,
    t: int,
    sample: TrafficSample,
    *,
    proc_started: int,
) -> TrafficWriteResult:
    """Store a computed traffic sample of ``node_id`` taken at ``t`` (see the module docstring).

    ``proc_started`` is the node's ``process_started_at`` of the sample; it becomes
    ``nodes.traffic_proc_started_at``. Applying the same sample twice counts the bytes twice: use
    :func:`record_traffic`, which derives the sample from the stored cursors. A discarded sample
    writes nothing. Never commits.
    """
    day = msk_day(t)
    if sample.discarded:
        return TrafficWriteResult(
            applied=False,
            discarded=True,
            day=day,
            bytes_total=0,
            users_with_traffic=0,
            cursors_written=0,
        )
    moved = {user_id: delta for user_id, delta in sample.deltas.items() if delta > 0}
    total = sum(moved.values())
    if moved:
        und = _USER_NODE_DAILY
        stmt = sqlite_insert(und)
        await session.execute(
            stmt.on_conflict_do_update(
                index_elements=[und.c.user_id, und.c.node_id, und.c.day],
                set_={"bytes": und.c.bytes + stmt.excluded.bytes},
            ),
            [
                {"user_id": user_id, "node_id": node_id, "day": day, "bytes": delta}
                for user_id, delta in moved.items()
            ],
        )
        ud = _USER_DAILY
        stmt = sqlite_insert(ud)
        await session.execute(
            stmt.on_conflict_do_update(
                index_elements=[ud.c.user_id, ud.c.day],
                set_={"bytes": ud.c.bytes + stmt.excluded.bytes},
            ),
            [{"user_id": user_id, "day": day, "bytes": delta} for user_id, delta in moved.items()],
        )
        nd = _NODE_DAILY
        stmt = sqlite_insert(nd)
        await session.execute(
            stmt.on_conflict_do_update(
                index_elements=[nd.c.node_id, nd.c.day],
                set_={"bytes": nd.c.bytes + stmt.excluded.bytes},
            ),
            [{"node_id": node_id, "day": day, "bytes": total}],
        )
    if sample.new_cursors:
        tc = _TRAFFIC_CURSOR
        stmt = sqlite_insert(tc)
        await session.execute(
            stmt.on_conflict_do_update(
                index_elements=[tc.c.node_id, tc.c.user_id],
                set_={
                    "last_octets": stmt.excluded.last_octets,
                    "process_started_at": stmt.excluded.process_started_at,
                    "ts": stmt.excluded.ts,
                },
            ),
            [
                {
                    "node_id": node_id,
                    "user_id": user_id,
                    "last_octets": cursor.last_octets,
                    "process_started_at": cursor.process_started_at,
                    "ts": t,
                }
                for user_id, cursor in sample.new_cursors.items()
            ],
        )
    await session.execute(
        update(Node).where(Node.id == node_id).values(traffic_proc_started_at=proc_started)
    )
    return TrafficWriteResult(
        applied=True,
        discarded=False,
        day=day,
        bytes_total=total,
        users_with_traffic=len(moved),
        cursors_written=len(sample.new_cursors),
    )


async def record_traffic(
    session: AsyncSession,
    node_id: int,
    t: int,
    users: Mapping[int, int],
    *,
    proc_started_before: int,
    proc_started_after: int,
) -> TrafficWriteResult:
    """Read the node's cursors, compute the deltas of a ``/v1/users`` listing and store them.

    ``users`` maps ``user_id`` to ``total_octets``; ``proc_started_before`` / ``_after`` come
    from the ``system/info`` calls around the listing. Everything runs on ``session``: call it
    inside one ``write_tx`` (after the network calls) so the cursors cannot change in between.
    Raises ``LookupError`` for an unknown ``node_id`` and ``ValueError`` for a negative counter.
    """
    row = (
        await session.execute(select(Node.traffic_proc_started_at).where(Node.id == node_id))
    ).first()
    if row is None:
        raise LookupError(f"node {node_id} does not exist")
    cursors = await load_cursors(session, node_id)
    sample = apply_octet_deltas(
        users,
        cursors,
        proc_started_before=proc_started_before,
        proc_started_after=proc_started_after,
        node_traffic_proc_started=row[0],
    )
    return await write_traffic(session, node_id, t, sample, proc_started=proc_started_after)
