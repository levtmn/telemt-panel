"""Fill a demo database with realistic statistics (development tool, not part of the product).

Used by ``scripts/ui_demo.py`` so the statistics pages (overview, devices, traffic, alerts, node
health) can be looked at in a real browser. Everything goes through the real domain writers
(:class:`DeviceTracker`, :func:`write_tick`, :func:`record_traffic`, :class:`AlertManager`), so the
rows have exactly the shape the worker will produce.

What it creates, relative to ``now``:

* three hours of one-minute ticks for the demo users (two nodes, devices that come and go, one
  node poll that fails, users who exceed their plan for a while: one episode is still open, one has
  closed, a few are free);
* traffic cursors and a second sample for the byte counters;
* thirteen earlier days of daily rows, per user and per node, plus some ``device_runs`` and
  ``ip_presence`` evidence for the user cards;
* node health columns, an alert that fires, one that resolved, one acknowledged, and the observe
  summary under ``settings['observe.node.<id>']``.
"""

from __future__ import annotations

import json
import random
from collections.abc import Mapping
from dataclasses import dataclass

from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from mtpanel.db.engine import write_tx
from mtpanel.db.enums import AlertSeverity, NodeStatus
from mtpanel.db.models.admin import Setting
from mtpanel.db.models.alerts import Alert
from mtpanel.db.models.billing import Plan, User
from mtpanel.db.models.nodes import Node
from mtpanel.db.models.stats import (
    DeviceRun,
    IpPresence,
    NodeDaily,
    UserDaily,
    UserNodeDaily,
)
from mtpanel.domain.alerts import AlertManager
from mtpanel.domain.alerts_rules import Finding, RuleName, node_subject
from mtpanel.domain.devices import DeviceSettings, DeviceTracker
from mtpanel.domain.ipnorm import ip_key
from mtpanel.domain.tick_writer import record_traffic, write_tick
from mtpanel.timeutil import msk_day, tick_floor

__all__ = ["seed_stats"]

_HOURS = 3
_HISTORY_DAYS = 13
_GB = 1024**3


@dataclass(frozen=True, slots=True)
class _Device:
    ip: str
    node_id: int
    first: int  # tick index (0 = oldest) from which the device is online
    last: int  # last tick index (inclusive)


class _NullSink:
    """The demo does not send anything."""

    async def enqueue(self, kind: str, alert: Alert, repeat_no: int | None = None) -> None:
        return None


def _ip(user_index: int, device: int) -> str:
    if (user_index + device) % 11 == 0:
        return f"2001:db8:{user_index:x}:{device:x}::{user_index + 1:x}"
    return f"198.51.{100 + user_index % 3}.{(10 + user_index * 4 + device) % 250 + 1}"


def _devices(
    rng: random.Random, index: int, node_ids: list[int], ticks: int, allowed: int | None
) -> list[_Device]:
    """The devices of one demo user over the simulated window."""
    count = 1 + index % 3 if allowed is None else min(1 + index % 3, allowed)
    out = [
        _Device(_ip(index, j), node_ids[(index + j) % len(node_ids)], 0, ticks)
        for j in range(count)
    ]
    if allowed is not None and index % 7 == 3:
        # a short-lived extra device: over the plan for ~70 minutes, then gone (a closed episode)
        out.append(_Device(_ip(index, 9), node_ids[index % len(node_ids)], 10, 80))
    if allowed is not None and index % 7 == 5:
        # an extra device that is still connected: an open episode
        out.append(_Device(_ip(index, 8), node_ids[(index + 1) % len(node_ids)], ticks - 45, ticks))
    if index % 4 == 1:
        # a device that flickers: present for a few minutes only, never sustained
        start = rng.randrange(20, max(21, ticks - 20))
        out.append(_Device(_ip(index, 7), node_ids[0], start, start + 6))
    return out


async def seed_stats(sm: async_sessionmaker[AsyncSession], now: int, *, seed: int = 7) -> None:
    """Fill ``sm``'s database with the statistics described in the module docstring."""
    rng = random.Random(seed)  # noqa: S311  (demo data only)
    t_end = tick_floor(now)
    ticks = _HOURS * 60
    async with write_tx(sm) as s:
        nodes = list((await s.scalars(select(Node).order_by(Node.id))).all())
        users = list(
            (
                await s.scalars(
                    select(User).where(User.is_system.is_(False)).order_by(User.id).limit(36)
                )
            ).all()
        )
        plan_devices = {p.id: p.devices for p in (await s.scalars(select(Plan))).all()}
    if not nodes or not users:
        return
    node_ids = [n.id for n in nodes]
    allowed_of = {u.id: (u.devices_override or plan_devices.get(u.plan_id)) for u in users}

    fleet = {u.id: _devices(rng, i, node_ids, ticks, allowed_of[u.id]) for i, u in enumerate(users)}
    tracker = DeviceTracker.from_settings(DeviceSettings())
    failing_tick = ticks - 70  # one poll of the second node fails: a partial minute
    for k in range(ticks + 1):
        t = t_end - (ticks - k) * 60
        sets: dict[int, dict[int, frozenset[str]]] = {nid: {} for nid in node_ids}
        presence: dict[int, dict[int, dict[str, str]]] = {nid: {} for nid in node_ids}
        for index, user in enumerate(users):
            if (k // 15 + index) % 9 == 0:  # users drop offline for a quarter of an hour
                continue
            for device in fleet[user.id]:
                if not device.first <= k <= device.last:
                    continue
                if k == failing_tick and device.node_id == node_ids[-1]:
                    continue
                key = ip_key(device.ip)
                node_map = sets[device.node_id]
                node_map[user.id] = node_map.get(user.id, frozenset()) | {key}
                presence[device.node_id].setdefault(user.id, {})[device.ip] = key
        per_node: dict[int, Mapping[int, frozenset[str]] | None] = dict(sets)
        if k == failing_tick and len(node_ids) > 1:
            per_node[node_ids[-1]] = None
            presence[node_ids[-1]] = {}
        result = tracker.observe_tick(t, per_node)
        async with write_tx(sm) as s:
            await write_tick(s, t, result, presence=presence)

    async with write_tx(sm) as s:
        for n, node in enumerate(nodes):
            counters = {u.id: (i + 1) * (n + 2) * 37_000_000 for i, u in enumerate(users)}
            started = now - 3 * 86_400
            await record_traffic(
                s,
                node.id,
                t_end - 300,
                counters,
                proc_started_before=started,
                proc_started_after=started,
            )
        for n, node in enumerate(nodes):
            counters = {
                u.id: (i + 1) * (n + 2) * 37_000_000 + (i + 3) * 1_900_000
                for i, u in enumerate(users)
            }
            started = now - 3 * 86_400
            await record_traffic(
                s,
                node.id,
                t_end,
                counters,
                proc_started_before=started,
                proc_started_after=started,
            )

    async with write_tx(sm) as s:
        await _history(s, rng, now, users, node_ids, allowed_of)
        await _nodes(s, now, nodes)
        await _alerts(s, now, nodes)
        await _observe(s, now, nodes, [u.username for u in users])


async def _history(
    s: AsyncSession,
    rng: random.Random,
    now: int,
    users: list[User],
    node_ids: list[int],
    allowed_of: Mapping[int, int | None],
) -> None:
    first_tick_day = msk_day(tick_floor(now) - _HOURS * 3600)
    for back in range(1, _HISTORY_DAYS + 1):
        ts = now - back * 86_400
        day = msk_day(ts)
        if day >= first_tick_day:  # the tick window already wrote this day (00:00-03:00 MSK)
            continue
        node_bytes = dict.fromkeys(node_ids, 0)
        for index, user in enumerate(users):
            total = 0
            allowed = allowed_of[user.id]
            peak = 1 + (index + back) % 3
            sustained = peak if (index + back) % 6 else peak + 1
            for j, nid in enumerate(node_ids):
                part = int(rng.uniform(0.05, 1.4) * _GB * (1 + index % 5) / (j + 1))
                total += part
                node_bytes[nid] += part
                s.add(
                    UserNodeDaily(
                        user_id=user.id,
                        node_id=nid,
                        day=day,
                        bytes=part,
                        active_minutes=rng.randrange(60, 900),
                        max_ips=peak,
                        max_connections=peak * rng.randrange(2, 9),
                    )
                )
            over = 0 if allowed is None or sustained <= allowed else rng.randrange(8, 140)
            s.add(
                UserDaily(
                    user_id=user.id,
                    day=day,
                    bytes=total,
                    active_minutes=rng.randrange(120, 1200),
                    max_instant=peak + 1,
                    max_sustained=sustained,
                    sustained_at=ts - rng.randrange(0, 43_200),
                    sustained_ips_json=json.dumps(
                        {_ip(index, j): 11 for j in range(sustained)}, sort_keys=True
                    ),
                    allowed_devices=allowed,
                    minutes_over=over,
                    distinct_ips=sustained + rng.randrange(0, 3),
                    partial_minutes=rng.randrange(0, 4),
                )
            )
            for hour in (9, 14, 20):  # a few device runs and IP intervals as evidence
                start = ts - ts % 86_400 + hour * 3600
                s.add(DeviceRun(user_id=user.id, start_ts=start, end_ts=start + 5400, count=peak))
                s.add(
                    IpPresence(
                        user_id=user.id,
                        node_id=node_ids[(index + hour) % len(node_ids)],
                        ip=_ip(index, hour % 3),
                        ip_key=ip_key(_ip(index, hour % 3)),
                        first_seen=start,
                        last_seen=start + 5400,
                        ticks=91,
                    )
                )
        for nid in node_ids:
            s.add(
                NodeDaily(
                    node_id=nid,
                    day=day,
                    bytes=node_bytes[nid],
                    max_users_online=rng.randrange(8, 30),
                    max_ips_online=rng.randrange(12, 60),
                    max_connections=rng.randrange(200, 1800),
                    polls_ok=1440 - (0 if back % 5 else 12),
                    polls_failed=0 if back % 5 else 12,
                    restarts=1 if back == 4 else 0,
                )
            )


async def _nodes(s: AsyncSession, now: int, nodes: list[Node]) -> None:
    for n, node in enumerate(nodes):
        await s.execute(
            update(Node)
            .where(Node.id == node.id)
            .values(
                status=NodeStatus.ACTIVE.value,
                telemt_version="3.5.11",
                process_started_at=now - 3 * 86_400 - n * 7_200,
                clock_skew_s=(0.4, -1.3)[n % 2],
                last_fast_poll_ok_at=now - 18,
                last_full_poll_ok_at=now - 140,
                fast_fail_streak=0,
                api_revision=f"demo-{n}",
            )
        )


async def _alerts(s: AsyncSession, now: int, nodes: list[Node]) -> None:
    manager = AlertManager(_NullSink())
    first, last = nodes[0], nodes[-1]

    def finding(
        rule: RuleName, node: Node, severity: AlertSeverity, title: str, met: bool
    ) -> Finding:
        return Finding(
            rule=rule.value,
            subject_key=node_subject(node.id),
            severity=severity,
            title_ru=title,
            details={"node": node.name},
            condition_met=met,
            node_id=node.id,
        )

    down = (
        RuleName.NODE_API_DOWN,
        last,
        AlertSeverity.CRITICAL,
        f"Узел {last.name}: API не отвечает",
    )
    await manager.evaluate(s, [finding(*down, True)], now - 7_200)
    await manager.evaluate(s, [finding(*down, False)], now - 6_900)
    await manager.evaluate(s, [finding(*down, False)], now - 6_840)
    skew = (
        RuleName.NODE_CLOCK_SKEW,
        first,
        AlertSeverity.WARNING,
        f"Узел {first.name}: часы расходятся на 14 с",
    )
    await manager.evaluate(s, [finding(*skew, True)], now - 1_500)
    cap = (
        RuleName.NODE_CONN_CAPACITY,
        last,
        AlertSeverity.WARNING,
        f"Узел {last.name}: заполнено 83 % соединений",
    )
    await manager.evaluate(s, [finding(*cap, True)], now - 600)
    await s.execute(
        update(Alert)
        .where(Alert.rule == RuleName.NODE_CONN_CAPACITY.value, Alert.resolved_at.is_(None))
        .values(acked_at=now - 300)
    )


async def _observe(s: AsyncSession, now: int, nodes: list[Node], names: list[str]) -> None:
    key = "worker.heartbeat"  # a live worker: the demo pages show fresh data, not the stale banner
    beat = await s.get(Setting, key)
    if beat is None:
        s.add(Setting(key=key, value_json=json.dumps(now - 5), updated_at=now, updated_by="demo"))
    else:
        beat.value_json = json.dumps(now - 5)
        beat.updated_at = now
    for n, node in enumerate(nodes):
        summary = {
            "at": now - 140,
            "counts": {
                "expire_disable": 0,
                "limits_clear": 3 + n,
                "unknown_user": n,
                "secret_mismatch": 0,
            },
            "samples": {"limits_clear": names[: 3 + n], "unknown_user": ["legacy-test"] * n},
            "unknown_users": n,
        }
        key = f"observe.node.{node.id}"
        row = await s.get(Setting, key)
        value = json.dumps(summary, sort_keys=True)
        if row is None:
            s.add(Setting(key=key, value_json=value, updated_at=now, updated_by="demo"))
        else:
            row.value_json = value
            row.updated_at = now
