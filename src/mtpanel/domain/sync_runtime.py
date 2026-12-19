"""In-memory guard state of the reconciler: windows, permissions, pauses, clock guard (design 5.6).

:class:`SyncRuntime` wraps the pure :class:`~mtpanel.domain.guard.MassChangeGuard` (sliding windows
per node, in memory) and adds what the worker needs around it:

* **Projected checks.** The guard's own ``check`` looks at events already *recorded*; the design
  says the 11th delete of a 1000-user fleet must not go out ("more than 10 trips"), so
  :meth:`SyncRuntime.precheck_delete` / :meth:`~SyncRuntime.precheck_disable` ask "would this event
  push the window over the limit?" **before** the request is sent, and the reconciler records the
  event with :meth:`~SyncRuntime.record_delete` / :meth:`~SyncRuntime.record_disable` only after
  telemt accepted it. Expiry cuts (``expires_at <= now``), events of a node under :meth:`allow`
  and users in an :meth:`allow_set` are never counted.
* **Tripping.** :meth:`SyncRuntime.trip` sets ``nodes.sync_paused = 1`` with the reason
  (``mass_delete`` / ``mass_disable``), writes the ``node.sync_paused`` audit row and, when two
  or more nodes are paused by the guard, sets the global pause ``settings['sync.global_paused']``
  (audit ``sync.global_pause``). The pair that tripped is *not* applied (the caller stops there).
* **Permissions across processes.** The "Разрешить" button and the admin's bulk operations run in
  the web process, the guard lives in the worker. :func:`request_allow` and
  :func:`request_allow_set` leave a request in ``settings`` (``sync.allow.<node>`` /
  ``sync.allow_set.<node>``) and write the audit row; the worker's
  :meth:`SyncRuntime.apply_requests` consumes them at the start of a pass (a request older than the
  30-minute permission is discarded), grants the permission in memory and lifts a mass-change
  pause. Clearing the *global* pause is the administrator's decision (:func:`set_global_pause`).
* **Clock guard (design 5.6).** :meth:`SyncRuntime.clock_verdict` feeds
  :func:`~mtpanel.domain.guard.clock_guard` with the fresh ``nodes.clock_skew_s`` of the pollable
  nodes and keeps its hysteresis (suspend above 60 s, resume below 30 s).
  :meth:`~SyncRuntime.expiry_suspended` answers the expiry loop's question (clock guard, global
  pause or restore safe mode), and the reconciler itself stays idle while the clock guard trips: a
  panel clock that runs ahead would otherwise disable users that have not expired.
* **Facts for the alert rules.** :func:`sync_facts` / :meth:`SyncRuntime.facts` return a small
  :class:`SyncFacts` (paused nodes with their reasons, global pause, safe mode, clock state) that a
  rule for ``sync_paused_mass_change`` and ``panel_clock_skew`` can read.

Limits of the in-memory state, by design: a worker restart forgets the windows and the granted
permissions (a restart in the middle of a bulk operation may trip the guard again, which is safe).
"""

from __future__ import annotations

import json
from collections.abc import Collection, Iterable
from dataclasses import dataclass
from typing import Any, Final, cast

from sqlalchemy import CursorResult, delete, select, update
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.ext.asyncio import AsyncSession

from mtpanel.db.enums import NodeMode, NodeStatus
from mtpanel.db.models import Node, Setting
from mtpanel.domain import audit
from mtpanel.domain.errors import NotFound, ValidationError, is_row_id
from mtpanel.domain.guard import (
    ClockVerdict,
    GuardVerdict,
    MassChangeGuard,
    TripReason,
    clock_guard,
)
from mtpanel.domain.sync_queue import GLOBAL_PAUSE_KEY, UserCounts, load_gate

__all__ = [
    "ALLOW_KEY_PREFIX",
    "ALLOW_SET_KEY_PREFIX",
    "DEFAULT_PERMISSION_S",
    "MASS_REASON_PREFIX",
    "SKEW_MAX_AGE_S",
    "ExpiryGate",
    "GuardDecision",
    "PausedNode",
    "RequestsReport",
    "SyncFacts",
    "SyncRuntime",
    "TripResult",
    "request_allow",
    "request_allow_set",
    "set_global_pause",
    "sync_facts",
]

#: ``settings`` key prefixes of the admin's requests (suffix: the node id).
ALLOW_KEY_PREFIX: Final = "sync.allow."
ALLOW_SET_KEY_PREFIX: Final = "sync.allow_set."
#: ``nodes.sync_paused_reason`` of a pause set by the mass-change guard starts with this.
MASS_REASON_PREFIX: Final = "mass_"
#: A node's ``clock_skew_s`` is used only while its last fast poll is at most this old.
SKEW_MAX_AGE_S: Final = 180
#: How long an "allow" lasts (design 5.6: 30 minutes).
DEFAULT_PERMISSION_S: Final = 1800
#: At most this many user ids in one ``allow_set`` request.
MAX_ALLOW_SET_USERS: Final = 100_000

_POLLABLE: Final = (NodeStatus.ACTIVE.value, NodeStatus.ERROR.value)
_MANAGED: Final = NodeMode.MANAGED.value


def _valid_id(value: object) -> bool:
    """A usable row id: a positive integer SQLite can bind."""
    return is_row_id(value) and isinstance(value, int) and value > 0


# ---------------------------------------------------------------------------
# Value types
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class GuardDecision:
    """Answer of a projected check.

    ``allowed`` is false when sending the event would push the node's window over the limit;
    ``reason`` is then ``mass_delete`` or ``mass_disable``. ``counted`` says whether the event
    would count toward the window at all (a cut or a permitted event does not). ``count`` is the
    window count *including* this event and ``limit`` the threshold it is compared with (the count
    must exceed it to trip).
    """

    allowed: bool
    counted: bool
    kind: str
    reason: str = ""
    count: int = 0
    limit: float = 0.0


@dataclass(frozen=True, slots=True)
class TripResult:
    """What :meth:`SyncRuntime.trip` did."""

    node_id: int
    reason: str
    newly_paused: bool
    global_paused: bool


@dataclass(frozen=True, slots=True)
class RequestsReport:
    """What :meth:`SyncRuntime.apply_requests` consumed."""

    allowed_nodes: tuple[int, ...] = ()
    granted_sets: tuple[int, ...] = ()
    resumed_nodes: tuple[int, ...] = ()
    discarded: int = 0


@dataclass(frozen=True, slots=True)
class ExpiryGate:
    """Whether the expiry cycle must stay suspended, and why (design 7.4, 5.6, 13.2)."""

    suspended: bool
    reasons: tuple[str, ...]
    clock: ClockVerdict


@dataclass(frozen=True, slots=True)
class PausedNode:
    """A node with ``sync_paused = 1`` and the stored reason (``mass_delete`` ...)."""

    node_id: int
    name: str
    reason: str | None

    @property
    def by_guard(self) -> bool:
        return bool(self.reason) and str(self.reason).startswith(MASS_REASON_PREFIX)


@dataclass(frozen=True, slots=True)
class SyncFacts:
    """The facts the alert rules ``sync_paused_mass_change`` and ``panel_clock_skew`` read."""

    at: int
    paused_nodes: tuple[PausedNode, ...]
    global_paused: bool
    safe_mode: bool
    clock_suspended: bool
    clock_ahead_s: float | None
    clock_nodes_used: int

    @property
    def mass_change_nodes(self) -> tuple[PausedNode, ...]:
        """The paused nodes whose pause was set by the mass-change guard."""
        return tuple(node for node in self.paused_nodes if node.by_guard)


# ---------------------------------------------------------------------------
# Settings helpers
# ---------------------------------------------------------------------------


async def _upsert_setting(
    session: AsyncSession, key: str, value: object, *, now: int, actor: str
) -> None:
    statement = sqlite_insert(Setting).values(
        key=key,
        value_json=json.dumps(value, separators=(",", ":"), sort_keys=True),
        value_enc=None,
        updated_at=now,
        updated_by=actor,
    )
    await session.execute(
        statement.on_conflict_do_update(
            index_elements=[Setting.key],
            set_={
                "value_json": statement.excluded.value_json,
                "value_enc": None,
                "updated_at": statement.excluded.updated_at,
                "updated_by": statement.excluded.updated_by,
            },
        )
    )


async def set_global_pause(
    session: AsyncSession, paused: bool, *, actor: str, now: int, reason: str | None = None
) -> bool:
    """Set or clear ``settings['sync.global_paused']``; returns whether the value changed.

    Writes the audit row ``sync.global_pause`` (``{"key": "sync.global_paused", "from": ...,
    "to": ...}``). Setting the value it already has is a no-op without an audit row. The caller
    commits.
    """
    gate = await load_gate(session)
    if gate.global_paused == paused:
        return False
    await _upsert_setting(session, GLOBAL_PAUSE_KEY, paused, now=now, actor=actor)
    diff: dict[str, Any] = {"key": GLOBAL_PAUSE_KEY, "from": gate.global_paused, "to": paused}
    if reason:
        diff["reason"] = reason
    await audit.record(
        session,
        actor=actor,
        action="sync.global_pause",
        summary=(
            "Включена общая пауза синхронизации" if paused else "Общая пауза синхронизации снята"
        ),
        diff=diff,
        now=now,
    )
    return True


async def _node_name(session: AsyncSession, node_id: int) -> str:
    name = await session.scalar(select(Node.name).where(Node.id == node_id))
    if name is None:
        raise NotFound("Нода не найдена")
    return str(name)


async def request_allow(session: AsyncSession, node_id: int, *, actor: str, now: int) -> None:
    """The administrator pressed "Разрешить" for a paused node (design 5.6).

    Leaves a request that the worker's :meth:`SyncRuntime.apply_requests` consumes: the node gets
    the 30-minute permission and its mass-change pause is lifted. Writes the audit row
    ``node.sync_allow``. The caller commits. Raises :class:`~mtpanel.domain.errors.NotFound` for an
    unknown node.
    """
    if not _valid_id(node_id):
        raise NotFound("Нода не найдена")
    name = await _node_name(session, node_id)
    await _upsert_setting(
        session, f"{ALLOW_KEY_PREFIX}{node_id}", {"at": now, "by": actor}, now=now, actor=actor
    )
    await audit.record(
        session,
        actor=actor,
        action="node.sync_allow",
        entity_type="node",
        entity_id=node_id,
        summary=f"Разрешено массовое изменение на ноде {name} (30 минут)",
        diff={"valid_for_s": DEFAULT_PERMISSION_S},
        now=now,
    )


async def request_allow_set(
    session: AsyncSession,
    user_ids: Collection[int],
    *,
    actor: str,
    now: int,
    node_ids: Iterable[int] | None = None,
) -> int:
    """Announce a bulk operation on ``user_ids`` in advance (design 5.6); returns the node count.

    Each user id covers one delete / disable event of that user on each of ``node_ids`` (default:
    every managed node) for 30 minutes after the worker picks the request up; an operation that
    does more than it announced still trips the guard. Several requests for one node are merged.
    Writes one ``node.sync_allow_set`` audit row per call (the count, not the ids). The caller
    commits.
    """
    ids = sorted({int(i) for i in user_ids if _valid_id(i)})
    if not ids:
        raise ValidationError("Список пользователей пуст", "user_ids")
    if len(ids) > MAX_ALLOW_SET_USERS:
        raise ValidationError("Слишком много пользователей в одной операции", "user_ids")
    if node_ids is None:
        targets = [
            int(n)
            for n in (await session.scalars(select(Node.id).where(Node.mode == _MANAGED))).all()
        ]
    else:
        targets = sorted({int(n) for n in node_ids if _valid_id(n)})
    for node_id in targets:
        key = f"{ALLOW_SET_KEY_PREFIX}{node_id}"
        merged = set(ids)
        raw = await session.scalar(select(Setting.value_json).where(Setting.key == key))
        existing = _parse_request(raw)
        if existing is not None:
            merged |= set(existing.get("users", []))
        await _upsert_setting(
            session, key, {"at": now, "by": actor, "users": sorted(merged)}, now=now, actor=actor
        )
    await audit.record(
        session,
        actor=actor,
        action="node.sync_allow_set",
        summary=f"Заранее разрешено массовое изменение: пользователей {len(ids)}",
        diff={"users": len(ids), "nodes": targets},
        now=now,
    )
    return len(targets)


def _parse_request(raw: str | None) -> dict[str, Any] | None:
    if raw is None:
        return None
    try:
        data = json.loads(raw)
    except (ValueError, RecursionError):
        return None
    if not isinstance(data, dict):
        return None
    users = data.get("users", [])
    if not isinstance(users, list) or not all(
        isinstance(u, int) and not isinstance(u, bool) for u in users
    ):
        return None
    at = data.get("at")
    if isinstance(at, bool) or not isinstance(at, int):
        return None
    return {"at": at, "users": users}


def _key_node_id(key: str, prefix: str) -> int | None:
    tail = key.removeprefix(prefix)
    # ``int()`` refuses more than 4300 digits (a ValueError would kill every pass): 18 is plenty.
    if not (tail.isascii() and tail.isdigit() and len(tail) <= 18):
        return None
    return int(tail) if _valid_id(int(tail)) else None


# ---------------------------------------------------------------------------
# The runtime
# ---------------------------------------------------------------------------


class SyncRuntime:
    """The guard state of one worker (see the module docstring).

    ``guard`` defaults to a :class:`~mtpanel.domain.guard.MassChangeGuard` with the design's
    thresholds; tests inject one with small ones. ``clock_threshold_s`` / ``clock_recovery_s`` are
    the 60 s / 30 s hysteresis of the clock guard. Not thread-safe: one event loop.
    """

    def __init__(
        self,
        guard: MassChangeGuard | None = None,
        *,
        permission_s: int = DEFAULT_PERMISSION_S,
        clock_threshold_s: float = 60.0,
        clock_recovery_s: float = 30.0,
    ) -> None:
        self.guard = guard if guard is not None else MassChangeGuard(permission_s=permission_s)
        self._permission_s = permission_s
        self._clock_threshold_s = clock_threshold_s
        self._clock_recovery_s = clock_recovery_s
        self._clock_suspended = False
        self._clock_last: ClockVerdict | None = None

    # -- guard hooks ----------------------------------------------------------------------

    def check(self, node_id: int, now: int, counts: UserCounts) -> GuardVerdict:
        """The guard's verdict on the events recorded so far (``ok`` while ``allow`` is valid)."""
        return self.guard.check(node_id, now, counts.active, counts.total)

    def _decide(
        self,
        kind: str,
        node_id: int,
        now: int,
        user_id: int,
        counts: UserCounts,
        *,
        cut: bool = False,
    ) -> GuardDecision:
        if cut:
            return GuardDecision(allowed=True, counted=False, kind=kind)
        if self.guard.is_allowed(node_id, now) or user_id in self.guard.granted_ids(node_id, now):
            return GuardDecision(allowed=True, counted=False, kind=kind)
        verdict = self.guard.check(node_id, now, counts.active, counts.total)
        if kind == "delete":
            count, limit, reason = verdict.deletes + 1, verdict.delete_limit, TripReason.MASS_DELETE
        else:
            count, limit, reason = (
                verdict.disables + 1,
                verdict.disable_limit,
                TripReason.MASS_DISABLE,
            )
        if count > limit:
            return GuardDecision(
                allowed=False,
                counted=True,
                kind=kind,
                reason=reason.value,
                count=count,
                limit=limit,
            )
        return GuardDecision(allowed=True, counted=True, kind=kind, count=count, limit=limit)

    def precheck_delete(
        self, node_id: int, now: int, user_id: int, counts: UserCounts
    ) -> GuardDecision:
        """Would sending this ``DELETE`` push the node's window over ``max(3, 1 %)``?"""
        return self._decide("delete", node_id, now, user_id, counts)

    def precheck_disable(
        self,
        node_id: int,
        now: int,
        user_id: int,
        user_expires_at: int | None,
        counts: UserCounts,
    ) -> GuardDecision:
        """Would this ``enabled true -> false`` push the window over ``max(20, 10 %)``?

        A user whose expiry has passed (``user_expires_at <= now``) is a cut and never counts.
        """
        cut = user_expires_at is not None and user_expires_at <= now
        return self._decide("disable", node_id, now, user_id, counts, cut=cut)

    def record_delete(self, node_id: int, now: int, user_id: int) -> bool:
        """Record a ``DELETE`` that telemt accepted; True when it was counted."""
        return self.guard.record_delete(node_id, now, user_id)

    def record_disable(
        self, node_id: int, now: int, user_expires_at: int | None, user_id: int
    ) -> bool:
        """Record an ``enabled true -> false`` that telemt accepted; True when it was counted."""
        return self.guard.record_disable(node_id, now, user_expires_at, user_id)

    def allow(self, node_id: int, now: int) -> int:
        """Permit everything on ``node_id`` for the permission period; returns the lapse instant.

        The caller writes the audit row (the web action does it in :func:`request_allow`).
        """
        return self.guard.allow(node_id, now)

    def allow_set(self, node_id: int, user_ids: Iterable[int], now: int) -> int:
        """Permit one event for each of ``user_ids`` on ``node_id``; returns the lapse instant."""
        return self.guard.allow_set(node_id, now, user_ids)

    def forget(self, node_id: int) -> None:
        """Drop everything held for a removed node."""
        self.guard.forget(node_id)

    # -- tripping -------------------------------------------------------------------------

    async def trip(
        self, session: AsyncSession, node_id: int, decision: GuardDecision, *, now: int
    ) -> TripResult:
        """Pause the node because ``decision`` was refused; escalate to the global pause.

        Sets ``sync_paused`` with the reason (only if the node was not paused already), writes the
        ``node.sync_paused`` audit row and, when the guard has now paused two or more nodes,
        sets the global pause. Runs in the caller's ``write_tx``; never commits.
        """
        reason = decision.reason or TripReason.MASS_DELETE.value
        result = await session.execute(
            update(Node)
            .where(Node.id == node_id, Node.sync_paused.is_(False))
            .values(sync_paused=True, sync_paused_reason=reason, updated_at=now)
        )
        newly = max(cast("CursorResult[Any]", result).rowcount, 0) > 0
        if newly:
            name = await _node_name(session, node_id)
            what = "удаления" if decision.kind == "delete" else "отключения"
            await audit.record(
                session,
                actor="worker",
                action="node.sync_paused",
                entity_type="node",
                entity_id=node_id,
                summary=f"Синхронизация ноды {name} остановлена: массовые {what}",
                diff={
                    "reason": reason,
                    "kind": decision.kind,
                    "count": decision.count,
                    "limit": decision.limit,
                },
                now=now,
            )
        tripped = [
            int(n)
            for n in (
                await session.scalars(
                    select(Node.id).where(
                        Node.sync_paused.is_(True),
                        Node.sync_paused_reason.startswith(MASS_REASON_PREFIX, autoescape=True),
                    )
                )
            ).all()
        ]
        escalated = False
        if self.guard.global_pause_needed(tripped):
            escalated = await set_global_pause(
                session,
                True,
                actor="worker",
                now=now,
                reason=f"mass change on {len(tripped)} nodes",
            )
        paused = (await load_gate(session)).global_paused
        return TripResult(
            node_id=node_id, reason=reason, newly_paused=newly, global_paused=paused or escalated
        )

    # -- admin requests -------------------------------------------------------------------

    async def apply_requests(self, session: AsyncSession, now: int) -> RequestsReport:
        """Consume the administrator's ``Разрешить`` / bulk-operation requests (see module doc).

        Runs in the worker's ``write_tx`` at the start of a pass (also while a node is paused).
        Requests older than the permission period are discarded; every request row is deleted.
        """
        rows = (
            await session.execute(
                select(Setting.key, Setting.value_json).where(
                    Setting.key.startswith(ALLOW_KEY_PREFIX, autoescape=True)
                    | Setting.key.startswith(ALLOW_SET_KEY_PREFIX, autoescape=True)
                )
            )
        ).all()
        if not rows:
            return RequestsReport()
        allowed: list[int] = []
        granted: list[int] = []
        resumed: list[int] = []
        discarded = 0
        for key, raw in sorted(rows, key=lambda r: str(r[0])):
            is_set = key.startswith(ALLOW_SET_KEY_PREFIX)
            node_id = _key_node_id(key, ALLOW_SET_KEY_PREFIX if is_set else ALLOW_KEY_PREFIX)
            request = _parse_request(raw)
            await session.execute(delete(Setting).where(Setting.key == key))
            if node_id is None or request is None or now - request["at"] > self._permission_s:
                discarded += 1
                continue
            if is_set:
                self.allow_set(node_id, request["users"], now)
                granted.append(node_id)
                continue
            self.allow(node_id, now)
            allowed.append(node_id)
            lifted = await session.execute(
                update(Node)
                .where(
                    Node.id == node_id,
                    Node.sync_paused.is_(True),
                    Node.sync_paused_reason.startswith(MASS_REASON_PREFIX, autoescape=True),
                )
                .values(sync_paused=False, sync_paused_reason=None, updated_at=now)
            )
            if max(cast("CursorResult[Any]", lifted).rowcount, 0) > 0:
                resumed.append(node_id)
                await audit.record(
                    session,
                    actor="worker",
                    action="node.sync_resumed",
                    entity_type="node",
                    entity_id=node_id,
                    summary="Синхронизация ноды возобновлена после разрешения администратора",
                    diff={"valid_for_s": self._permission_s},
                    now=now,
                )
        return RequestsReport(
            allowed_nodes=tuple(allowed),
            granted_sets=tuple(granted),
            resumed_nodes=tuple(resumed),
            discarded=discarded,
        )

    # -- clock guard ----------------------------------------------------------------------

    def clock_guard(self, panel_now: int, node_clock_skews: Iterable[float]) -> ClockVerdict:
        """:func:`~mtpanel.domain.guard.clock_guard` with this runtime's hysteresis state."""
        verdict = clock_guard(
            panel_now,
            node_clock_skews,
            suspended=self._clock_suspended,
            threshold_s=self._clock_threshold_s,
            recovery_s=self._clock_recovery_s,
        )
        self._clock_suspended = verdict.suspended
        self._clock_last = verdict
        return verdict

    async def clock_verdict(self, session: AsyncSession, now: int) -> ClockVerdict:
        """The clock guard fed with the fresh skews of the pollable nodes (``clock_skew_s``)."""
        rows = (
            await session.execute(
                select(Node.clock_skew_s).where(
                    Node.status.in_(_POLLABLE),
                    Node.clock_skew_s.is_not(None),
                    Node.last_fast_poll_ok_at.is_not(None),
                    Node.last_fast_poll_ok_at >= now - SKEW_MAX_AGE_S,
                )
            )
        ).all()
        return self.clock_guard(now, [float(r[0]) for r in rows if r[0] is not None])

    async def expiry_gate(self, session: AsyncSession, now: int) -> ExpiryGate:
        """Must the expiry cycle stay suspended? (clock guard, global pause, restore safe mode)"""
        verdict = await self.clock_verdict(session, now)
        gate = await load_gate(session)
        reasons: list[str] = []
        if verdict.suspended:
            reasons.append("clock_guard")
        if gate.global_paused:
            reasons.append("global_pause")
        if gate.safe_mode:
            reasons.append("safe_mode")
        return ExpiryGate(suspended=bool(reasons), reasons=tuple(reasons), clock=verdict)

    async def expiry_suspended(self, session: AsyncSession, now: int) -> bool:
        """True when the expiry loop must skip its cycle (see :meth:`expiry_gate`)."""
        return (await self.expiry_gate(session, now)).suspended

    # -- facts ----------------------------------------------------------------------------

    async def facts(self, session: AsyncSession, now: int) -> SyncFacts:
        """The facts for the alert rules (paused nodes, global pause, safe mode, clock state)."""
        return await sync_facts(session, now, self)


async def sync_facts(
    session: AsyncSession, now: int, runtime: SyncRuntime | None = None
) -> SyncFacts:
    """Read the sync facts; with a ``runtime`` the clock state includes its hysteresis."""
    rows = (
        await session.execute(
            select(Node.id, Node.name, Node.sync_paused_reason)
            .where(Node.sync_paused.is_(True), Node.status != NodeStatus.REMOVED.value)
            .order_by(Node.id)
        )
    ).all()
    gate = await load_gate(session)
    clock: ClockVerdict
    if runtime is None:
        clock = await SyncRuntime().clock_verdict(session, now)
    else:
        clock = await runtime.clock_verdict(session, now)
    return SyncFacts(
        at=now,
        paused_nodes=tuple(PausedNode(int(r[0]), str(r[1]), r[2]) for r in rows),
        global_paused=gate.global_paused,
        safe_mode=gate.safe_mode,
        clock_suspended=clock.suspended,
        clock_ahead_s=clock.ahead_s,
        clock_nodes_used=clock.nodes_used,
    )
