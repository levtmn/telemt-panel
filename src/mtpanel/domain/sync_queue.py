"""Database side of the node reconciler: the dirty queue, snapshots and result recording (design 5).

The reconciler (:mod:`mtpanel.worker.reconciler`) owns the network and the control flow;
everything it reads from or writes to the panel database goes through here. Every function takes
the caller's ``AsyncSession`` first and **never commits**: the caller owns ``read_session`` /
``write_tx``, and no network call may happen inside a ``write_tx`` (design 1.3).

What is selected (design 5.2)
-----------------------------
:func:`select_dirty` returns the ``(node, user)`` pairs whose ``applied_rev < users.rev``, cuts
first::

    node.status IN ('active','error') AND node.mode = 'managed' AND node.sync_paused = 0
    AND NOT global pause AND (next_attempt_at IS NULL OR next_attempt_at <= now)
    ORDER BY cut DESC, user_id          -- cut: the user is not active, or its expiry has passed
    LIMIT 200

plus the skip rules of the design, applied per node:

* the last fast poll was unsuccessful (``fast_fail_streak > 0``): the node is skipped entirely;
* ``status = 'error'`` and the last attempt on the node is less than 10 minutes old: skipped;
* ``maintenance_until`` is in the future: only users that are *disabled or expired* (and not
  deleted) go through, i.e. mutations with ``enabled = false`` (design 5.2 "exception");
* nodes the caller passes in ``exclude_nodes`` (the reconciler's in-memory holds after a node-level
  failure) so a dead node cannot fill the ``LIMIT`` and starve the healthy ones.

Recording (design 5.3)
----------------------
:func:`record_success` is the compare-and-set of the design: ``UPDATE ... WHERE applied_rev <
:rev0``. A user that changed while the request was on the wire keeps ``rev > rev0`` and is simply
dirty again. :func:`record_failure` counts the attempt, stores a *scrubbed* error text and class
and schedules the retry with :func:`mtpanel.telemt.errors.retry_delay` (``None`` from it, e.g.
``last_user_forbidden``, becomes the 10-minute periodic retry: a pair must never be retried hot).
Error texts that come from a node are scrubbed (:func:`mtpanel.redact.redact_text`), whitespace is
collapsed and the text is cut to 200 characters, so a secret that a hostile node echoes can never
reach ``last_error``.

Drift (design 5.5.1) and tombstones
-----------------------------------
:func:`detect_drift` finds pairs that were applied (``applied_rev == rev``) but that the node has
changed behind the panel's back and sets ``applied_rev = 0`` so the reconciler repairs them; an
expiry cut made by the node-side ``expire-sweep`` is not drift. A deleted user is a tombstone: it
stays dirty until ``obs_present = 0`` is observed on every node that is not removed
(:func:`pending_tombstones`, :func:`tombstone_cleared`); the name is never reused.
"""

from __future__ import annotations

import json
import math
import random
from collections.abc import Callable, Collection, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Final, cast

from sqlalchemy import (
    ColumnElement,
    CursorResult,
    Table,
    and_,
    bindparam,
    case,
    func,
    literal,
    or_,
    select,
    true,
    update,
)
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.ext.asyncio import AsyncSession

from mtpanel.crypto import secret_fingerprint
from mtpanel.db.enums import NodeMode, NodeStatus, UserStatus
from mtpanel.db.models import Node, NodeUserState, Setting, User
from mtpanel.domain import audit, restore
from mtpanel.domain.desired import Desired, Snapshot, desired
from mtpanel.domain.diff import Observed, is_converged, observed_hash
from mtpanel.redact import redact_text
from mtpanel.telemt.errors import (
    PERIODIC_RETRY_SECONDS,
    TelemtError,
    backoff_seconds,
    retry_delay,
)

__all__ = [
    "DEFAULT_PAIR_LIMIT",
    "DRIFT_CLEAN_KEY_PREFIX",
    "DRIFT_SLACK_S",
    "ERROR_NODE_RETRY_S",
    "GLOBAL_PAUSE_KEY",
    "MAX_ERROR_CHARS",
    "OBS_MAX_AGE_S",
    "DirtyPair",
    "DriftReport",
    "FailureRecord",
    "Gate",
    "ObsUpdate",
    "PairSnapshot",
    "Tombstone",
    "UserCounts",
    "detect_drift",
    "drift_clean_marks",
    "ensure_state_rows",
    "load_gate",
    "load_snapshot",
    "pending_tombstones",
    "record_failure",
    "record_success",
    "release_node_retries",
    "scrub_error",
    "select_dirty",
    "tombstone_cleared",
    "user_counts",
]

#: ``LIMIT`` of :func:`select_dirty` (design 5.2).
DEFAULT_PAIR_LIMIT: Final = 200
#: A cached observation younger than this (``obs_at >= now - 600``) is used instead of a GET.
OBS_MAX_AGE_S: Final = 600
#: A node in status ``error`` is attempted at most once per this many seconds (design 5.2/5.4).
ERROR_NODE_RETRY_S: Final = 600
#: ``obs_at`` must be this much newer than ``last_applied_at`` for the drift check (design 5.5.1).
DRIFT_SLACK_S: Final = 5
#: ``settings`` key prefix (suffix: node id) of the "last drift check that came out clean" marker,
#: JSON ``{"at": <epoch seconds>}``. :func:`detect_drift` sets it when it ran for a node, found
#: nothing and no pair of the node is waiting to be re-applied; the ``node_drift`` alert counts
#: only the drift found after it.
DRIFT_CLEAN_KEY_PREFIX: Final = "node.drift_clean."
#: ``last_error`` is cut to this many characters.
MAX_ERROR_CHARS: Final = 200
#: ``settings`` key of the global pause (JSON ``true``/``false``).
GLOBAL_PAUSE_KEY: Final = "sync.global_paused"

_SAMPLE_USERS: Final = 20
#: The Core table, for the one executemany UPDATE (an ORM bulk update refuses extra criteria).
_STATE_TABLE: Final = cast("Table", NodeUserState.__table__)
_ACTIVE: Final = UserStatus.ACTIVE.value
_DELETED: Final = UserStatus.DELETED.value
_MANAGED: Final = NodeMode.MANAGED.value
_POLLABLE: Final = (NodeStatus.ACTIVE.value, NodeStatus.ERROR.value)


def scrub_error(text: str) -> str:
    """A node-supplied or exception text made safe to store: redacted, one line, <= 200 chars."""
    flat = " ".join(redact_text(text).split())
    if len(flat) > MAX_ERROR_CHARS:
        flat = flat[: MAX_ERROR_CHARS - 1] + "…"
    return flat


# ---------------------------------------------------------------------------
# Value types
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class DirtyPair:
    """One ``(node, user)`` pair that needs reconciling; ``cut`` pairs sort first."""

    node_id: int
    user_id: int
    rev: int
    cut: bool


@dataclass(frozen=True, slots=True)
class ObsUpdate:
    """The ``obs_*`` columns a reconciler result writes (an observation made at ``now``).

    ``present = False`` is "the node does not have the user". ``not_in_runtime_since`` follows the
    poller's bookkeeping (:func:`mtpanel.worker.observe.obs_row_present`).
    """

    present: bool
    enabled: bool
    expires_at: int | None
    secret_fp: str | None
    limits_hash: str
    in_runtime: bool
    not_in_runtime_since: int | None


@dataclass(frozen=True, slots=True)
class Gate:
    """Process-wide switches that stop every mutation: restore safe mode and the global pause."""

    safe_mode: bool
    global_paused: bool

    @property
    def blocked(self) -> str | None:
        """Why mutations are refused (``safe_mode`` wins over ``global_pause``), else ``None``."""
        if self.safe_mode:
            return "safe_mode"
        if self.global_paused:
            return "global_pause"
        return None


@dataclass(frozen=True, slots=True)
class UserCounts:
    """The user counts the mass-change guard scales its thresholds with (system user excluded)."""

    total: int
    active: int


@dataclass(frozen=True, slots=True)
class PairSnapshot:
    """One consistent read of everything the reconciler needs about a pair (design 5.3).

    It is built from a single ``SELECT`` over ``users``, ``nodes`` and ``node_user_state``, so the
    user columns, the node flags and the cached observation all belong to the same moment.
    ``rev`` is the ``rev0`` of the design: the value recorded as ``applied_rev`` on success. The
    secret is never printed by ``repr``.
    """

    node_id: int
    user_id: int
    username: str
    rev: int
    status: str
    expires_at: int | None
    secret: str = field(repr=False)
    is_system: bool
    node_status: str
    node_mode: str
    node_sync_paused: bool
    node_tls_domain: str
    maintenance_until: int | None
    applied_rev: int
    attempts: int
    obs_present: bool | None
    obs_enabled: bool | None
    obs_expires_at: int | None
    obs_secret_fp: str | None
    obs_limits_hash: str | None
    obs_in_runtime: bool | None
    obs_at: int | None
    not_in_runtime_since: int | None

    def desired_snapshot(self) -> Snapshot:
        """The input of :func:`~mtpanel.domain.desired.desired` (``ValueError`` on bad data)."""
        return Snapshot(
            status=self.status,
            expires_at=self.expires_at,
            secret=self.secret,
            is_system=self.is_system,
            node_status=self.node_status,
        )

    def desired(self, now: int) -> Desired:
        """The desired state of the user on the node at ``now``."""
        return desired(self.desired_snapshot(), now)

    def cached_observed(self, now: int) -> Observed | None:
        """The cached observation, or ``None`` when it is unknown or older than 10 minutes.

        Unknown means any of ``obs_present`` / ``obs_at`` is NULL, or a present user without
        ``obs_enabled`` / ``obs_limits_hash``; a stored value the planner rejects (a hand-edited
        row) is unknown too. ``None`` makes the reconciler ask the node.
        """
        if self.obs_present is None or self.obs_at is None or self.obs_at < now - OBS_MAX_AGE_S:
            return None
        if not self.obs_present:
            return Observed.absent()
        if self.obs_enabled is None or self.obs_limits_hash is None:
            return None
        try:
            return Observed(
                present=True,
                enabled=bool(self.obs_enabled),
                expiration=self.obs_expires_at,
                secret_fp=self.obs_secret_fp,
                limits_hash=self.obs_limits_hash,
                in_runtime=True if self.obs_in_runtime is None else bool(self.obs_in_runtime),
            )
        except ValueError:
            return None


@dataclass(frozen=True, slots=True)
class FailureRecord:
    """What :func:`record_failure` stored: the attempt number and the scheduled retry."""

    attempts: int
    next_attempt_at: int


@dataclass(frozen=True, slots=True)
class DriftReport:
    """Aggregate of one :func:`detect_drift` run (feeds the ``node_drift`` info alert).

    ``by_node`` maps a node id to the number of users re-queued; ``samples`` holds up to 20 user
    names per node.
    """

    at: int
    total: int = 0
    by_node: Mapping[int, int] = field(default_factory=dict)
    samples: Mapping[int, tuple[str, ...]] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class Tombstone:
    """A deleted user and the nodes that may still hold it (``obs_present`` is not 0 there)."""

    user_id: int
    username: str
    pending_nodes: tuple[int, ...]


# ---------------------------------------------------------------------------
# Selecting
# ---------------------------------------------------------------------------


def _cut_expression(now: int) -> ColumnElement[bool]:
    """A user that is not active, or whose expiry has passed: its mutation is a cut/disable."""
    return or_(
        User.status != _ACTIVE,
        and_(User.expires_at.is_not(None), User.expires_at <= now),
    )


async def _eligible_nodes(
    session: AsyncSession, now: int, exclude: Collection[int]
) -> dict[int, bool]:
    """Nodes that pass the node-level rules of design 5.2, mapped to "in maintenance"."""
    stmt = select(Node.id, Node.status, Node.maintenance_until).where(
        Node.status.in_(_POLLABLE),
        Node.mode == _MANAGED,
        Node.sync_paused.is_(False),
        Node.fast_fail_streak <= 0,
    )
    if exclude:
        stmt = stmt.where(Node.id.not_in(list(exclude)))
    rows = (await session.execute(stmt.order_by(Node.id))).all()
    error_ids = [r.id for r in rows if r.status == NodeStatus.ERROR.value]
    recent: set[int] = set()
    if error_ids:
        last = await session.execute(
            select(NodeUserState.node_id, func.max(NodeUserState.last_attempt_at))
            .where(NodeUserState.node_id.in_(error_ids))
            .group_by(NodeUserState.node_id)
        )
        recent = {
            node_id
            for node_id, attempted in last.all()
            if attempted is not None and now - attempted < ERROR_NODE_RETRY_S
        }
    return {
        r.id: r.maintenance_until is not None and r.maintenance_until > now
        for r in rows
        if r.id not in recent
    }


async def select_dirty(
    session: AsyncSession,
    now: int,
    *,
    limit: int = DEFAULT_PAIR_LIMIT,
    global_paused: bool,
    exclude_nodes: Collection[int] = (),
) -> list[DirtyPair]:
    """The pairs to reconcile now, cuts first (design 5.2; see the module docstring).

    ``global_paused`` is the value of ``settings['sync.global_paused']``: when true nothing is
    returned. ``limit`` bounds the result (the design uses 200). The order is "cuts first, then
    user id, then node id", which keeps the two nodes of one user adjacent.
    """
    if global_paused or limit <= 0:
        return []
    nodes = await _eligible_nodes(session, now, exclude_nodes)
    if not nodes:
        return []
    cut = _cut_expression(now)
    conditions: list[ColumnElement[bool]] = [
        NodeUserState.node_id.in_(list(nodes)),
        NodeUserState.applied_rev < User.rev,
        or_(NodeUserState.next_attempt_at.is_(None), NodeUserState.next_attempt_at <= now),
    ]
    maintenance = [node_id for node_id, in_maintenance in nodes.items() if in_maintenance]
    if maintenance:
        conditions.append(
            or_(
                NodeUserState.node_id.not_in(maintenance),
                and_(User.status != _DELETED, cut),
            )
        )
    stmt = (
        select(NodeUserState.node_id, NodeUserState.user_id, User.rev, cut.label("cut"))
        .join(User, User.id == NodeUserState.user_id)
        .where(*conditions)
        .order_by(cut.desc(), NodeUserState.user_id, NodeUserState.node_id)
        .limit(limit)
    )
    rows = (await session.execute(stmt)).all()
    return [DirtyPair(r.node_id, r.user_id, r.rev, bool(r.cut)) for r in rows]


# ---------------------------------------------------------------------------
# Snapshots and gates
# ---------------------------------------------------------------------------


async def load_snapshot(session: AsyncSession, node_id: int, user_id: int) -> PairSnapshot | None:
    """One consistent read of the pair (a single ``SELECT``); ``None`` when the row is gone."""
    stmt = (
        select(
            User.username,
            User.rev,
            User.status,
            User.expires_at,
            User.secret,
            User.is_system,
            Node.status.label("node_status"),
            Node.mode,
            Node.sync_paused,
            Node.tls_domain,
            Node.maintenance_until,
            NodeUserState.applied_rev,
            NodeUserState.attempts,
            NodeUserState.obs_present,
            NodeUserState.obs_enabled,
            NodeUserState.obs_expires_at,
            NodeUserState.obs_secret_fp,
            NodeUserState.obs_limits_hash,
            NodeUserState.obs_in_runtime,
            NodeUserState.obs_at,
            NodeUserState.not_in_runtime_since,
        )
        .select_from(NodeUserState)
        .join(User, User.id == NodeUserState.user_id)
        .join(Node, Node.id == NodeUserState.node_id)
        .where(NodeUserState.node_id == node_id, NodeUserState.user_id == user_id)
    )
    row = (await session.execute(stmt)).first()
    if row is None:
        return None
    return PairSnapshot(
        node_id=node_id,
        user_id=user_id,
        username=row.username,
        rev=row.rev,
        status=row.status,
        expires_at=row.expires_at,
        secret=row.secret,
        is_system=bool(row.is_system),
        node_status=row.node_status,
        node_mode=row.mode,
        node_sync_paused=bool(row.sync_paused),
        node_tls_domain=row.tls_domain,
        maintenance_until=row.maintenance_until,
        applied_rev=row.applied_rev,
        attempts=row.attempts,
        obs_present=None if row.obs_present is None else bool(row.obs_present),
        obs_enabled=None if row.obs_enabled is None else bool(row.obs_enabled),
        obs_expires_at=row.obs_expires_at,
        obs_secret_fp=row.obs_secret_fp,
        obs_limits_hash=row.obs_limits_hash,
        obs_in_runtime=None if row.obs_in_runtime is None else bool(row.obs_in_runtime),
        obs_at=row.obs_at,
        not_in_runtime_since=row.not_in_runtime_since,
    )


def _truthy_setting(raw: str | None) -> bool:
    """``settings.value_json`` of the global pause as a flag; fail-closed.

    Absent, JSON ``false`` and ``null`` mean "not paused". ``true`` and anything else, including a
    value that cannot be read (a hand-edited row), mean "paused": a gate that stops mutations must
    not open because its flag is garbled.
    """
    if raw is None:
        return False
    return raw.strip().lower() not in ("false", "null")


async def load_gate(session: AsyncSession) -> Gate:
    """The restore safe-mode flag and the global pause (two cheap reads); both fail closed."""
    safe = await restore.is_safe_mode(session)
    raw = await session.scalar(select(Setting.value_json).where(Setting.key == GLOBAL_PAUSE_KEY))
    return Gate(safe_mode=safe, global_paused=_truthy_setting(raw))


async def user_counts(session: AsyncSession) -> UserCounts:
    """Non-system users: ``total`` that are not deleted, and ``active`` ones."""
    row = (
        await session.execute(
            select(
                func.coalesce(func.sum(case((User.status != _DELETED, 1), else_=0)), 0),
                func.coalesce(func.sum(case((User.status == _ACTIVE, 1), else_=0)), 0),
            ).where(User.is_system.is_(False))
        )
    ).one()
    return UserCounts(total=int(row[0]), active=int(row[1]))


# ---------------------------------------------------------------------------
# Recording results
# ---------------------------------------------------------------------------


def _obs_values(obs: ObsUpdate, now: int) -> dict[str, object]:
    return {
        "obs_present": obs.present,
        "obs_enabled": obs.enabled,
        "obs_expires_at": obs.expires_at,
        "obs_secret_fp": obs.secret_fp,
        "obs_limits_hash": obs.limits_hash,
        "obs_in_runtime": obs.in_runtime,
        "obs_at": now,
        "not_in_runtime_since": obs.not_in_runtime_since,
    }


async def _note_revision(session: AsyncSession, node_id: int, revision: str | None) -> None:
    if revision:
        await session.execute(
            update(Node).where(Node.id == node_id).values(last_own_revision=revision)
        )


async def record_success(
    session: AsyncSession,
    *,
    node_id: int,
    user_id: int,
    rev0: int,
    applied_hash: str,
    now: int,
    obs: ObsUpdate | None = None,
    revision: str | None = None,
) -> bool:
    """Record that the pair now matches the desired state at user revision ``rev0`` (design 5.3).

    ``UPDATE node_user_state SET applied_rev = :rev0, applied_hash = ..., obs_* = ..., attempts = 0,
    last_error = NULL, last_applied_at = :now WHERE node_id = ? AND user_id = ? AND applied_rev <
    :rev0``. Returns whether the compare-and-set won: ``False`` means the row already holds
    ``rev0`` or newer (another pass recorded it) and nothing but ``nodes.last_own_revision`` is
    touched. ``obs`` is the observation made from the node's answer (``None``: the cached
    observation was already right and no request was made). ``revision`` is the envelope revision
    of a mutation that was sent (it becomes ``nodes.last_own_revision`` even when the CAS loses,
    because the mutation did happen).
    """
    values: dict[str, object] = {
        "applied_rev": rev0,
        "applied_hash": applied_hash,
        "attempts": 0,
        "next_attempt_at": None,
        "last_attempt_at": now,
        "last_applied_at": now,
        "last_error": None,
        "last_error_class": None,
    }
    if obs is not None:
        values.update(_obs_values(obs, now))
    result = await session.execute(
        update(NodeUserState)
        .where(
            NodeUserState.node_id == node_id,
            NodeUserState.user_id == user_id,
            NodeUserState.applied_rev < rev0,
        )
        .values(**values)
    )
    await _note_revision(session, node_id, revision)
    return max(cast("CursorResult[Any]", result).rowcount, 0) > 0


async def record_failure(
    session: AsyncSession,
    *,
    node_id: int,
    user_id: int,
    now: int,
    error_class: str,
    message: str,
    error: TelemtError | None = None,
    retry_in_s: float | None = None,
    rand: Callable[[], float] = random.random,
    obs: ObsUpdate | None = None,
    revision: str | None = None,
) -> FailureRecord:
    """Count a failed attempt and schedule the retry (design 5.4).

    The delay is ``retry_in_s`` when given, else :func:`~mtpanel.telemt.errors.retry_delay` of
    ``error`` for the new attempt number, else the plain backoff. A ``None`` delay (an answer that
    must not be retried, such as ``last_user_forbidden``) becomes the periodic 10-minute probe.
    ``error_class`` is a telemt error kind (``transport``, ``server``, ``auth``, ``bad_request``,
    ``conflict``, ``not_found``) or one of the reconciler's own (``read_only``, ``not_converged``,
    ``credential``, ``invalid``, ``internal``); ``message`` is scrubbed before it is stored.
    ``obs`` refreshes the observation columns when the node's answer is known (a mutation that
    succeeded but did not converge).
    """
    attempts = (
        await session.scalar(
            select(NodeUserState.attempts).where(
                NodeUserState.node_id == node_id, NodeUserState.user_id == user_id
            )
        )
        or 0
    ) + 1
    delay: float | None
    if retry_in_s is not None:
        delay = retry_in_s
    elif error is not None:
        delay = retry_delay(error, attempts, rand)
    else:
        delay = backoff_seconds(attempts, rand)
    if delay is None:
        delay = PERIODIC_RETRY_SECONDS
    next_attempt_at = now + max(0, math.ceil(delay))
    values: dict[str, object] = {
        "attempts": attempts,
        "next_attempt_at": next_attempt_at,
        "last_attempt_at": now,
        "last_error": scrub_error(message),
        "last_error_class": error_class[:32],
    }
    if obs is not None:
        values.update(_obs_values(obs, now))
    await session.execute(
        update(NodeUserState)
        .where(NodeUserState.node_id == node_id, NodeUserState.user_id == user_id)
        .values(**values)
    )
    await _note_revision(session, node_id, revision)
    return FailureRecord(attempts=attempts, next_attempt_at=next_attempt_at)


#: Error classes that describe the *node* (not the pair): they are cleared when the node answers.
_NODE_LEVEL_CLASSES: Final = ("transport", "server", "auth", "read_only", "credential")


async def release_node_retries(session: AsyncSession, node_id: int) -> int:
    """Make a recovered node's pairs eligible at once; returns how many were released.

    While a node was unreachable the probing pairs collected backoff (up to 12 minutes). When the
    node answers again those waits describe a failure that no longer exists, so the retry time of
    pairs whose last error was a node-level one (transport, server, auth, read-only, credential)
    is cleared. Pairs that failed for their own reasons (``bad_request``, ``conflict``,
    ``not_converged``) keep their schedule.
    """
    result = await session.execute(
        update(NodeUserState)
        .where(
            NodeUserState.node_id == node_id,
            NodeUserState.next_attempt_at.is_not(None),
            NodeUserState.last_error_class.in_(_NODE_LEVEL_CLASSES),
        )
        .values(next_attempt_at=None)
    )
    return max(cast("CursorResult[Any]", result).rowcount, 0)


# ---------------------------------------------------------------------------
# Safety net: missing rows
# ---------------------------------------------------------------------------


async def ensure_state_rows(session: AsyncSession) -> int:
    """Create the missing ``node_user_state`` rows of managed nodes (``applied_rev = 0``).

    The domain functions create these rows with the user or the node; this repairs a crash between
    two steps. Pairs of nodes that are removed and of deleted users are not created (a user
    deleted before a node existed was never on it). ``INSERT OR IGNORE``: existing rows are left
    alone. Returns how many rows were created.
    """
    pairs = (
        select(Node.id, User.id, literal(0), literal(0))
        .select_from(Node)
        .join(User, true())
        .where(
            Node.mode == _MANAGED,
            Node.status != NodeStatus.REMOVED.value,
            User.status != _DELETED,
        )
    )
    result = await session.execute(
        sqlite_insert(NodeUserState)
        .from_select(["node_id", "user_id", "applied_rev", "attempts"], pairs)
        .on_conflict_do_nothing()
    )
    return max(cast("CursorResult[Any]", result).rowcount, 0)


# ---------------------------------------------------------------------------
# Tombstones
# ---------------------------------------------------------------------------


def _holds_user() -> ColumnElement[bool]:
    """``obs_present`` is not a confirmed 0 (unknown counts as "may still be there")."""
    return NodeUserState.obs_present.is_not(False)


async def pending_tombstones(session: AsyncSession, *, limit: int = 1000) -> list[Tombstone]:
    """Deleted users that some node may still hold, with those nodes (design 5.4).

    A tombstone is cleared once ``obs_present = 0`` is observed on every node that is not removed.
    The list is ordered by user id and bounded by ``limit``.
    """
    stmt = (
        select(User.id, User.username, NodeUserState.node_id)
        .join(NodeUserState, NodeUserState.user_id == User.id)
        .join(Node, Node.id == NodeUserState.node_id)
        .where(
            User.status == _DELETED,
            User.is_system.is_(False),
            Node.status != NodeStatus.REMOVED.value,
            _holds_user(),
        )
        .order_by(User.id, NodeUserState.node_id)
    )
    pending: dict[int, tuple[str, list[int]]] = {}
    for user_id, username, node_id in (await session.execute(stmt)).all():
        if user_id not in pending and len(pending) >= limit:
            break
        pending.setdefault(user_id, (username, []))[1].append(node_id)
    return [Tombstone(uid, name, tuple(nodes)) for uid, (name, nodes) in pending.items()]


async def tombstone_cleared(session: AsyncSession, user_id: int) -> bool:
    """True when no node that is not removed may still hold the (deleted) user."""
    stmt = (
        select(func.count())
        .select_from(NodeUserState)
        .join(Node, Node.id == NodeUserState.node_id)
        .where(
            NodeUserState.user_id == user_id,
            Node.status != NodeStatus.REMOVED.value,
            _holds_user(),
        )
    )
    return int(await session.scalar(stmt) or 0) == 0


# ---------------------------------------------------------------------------
# Drift
# ---------------------------------------------------------------------------


def _row_observed(row: object) -> Observed | None:
    """The ``obs_*`` columns of a drift candidate as an :class:`Observed` (``None``: unknown)."""
    present = getattr(row, "obs_present", None)
    if present is None:
        return None
    if not present:
        return Observed.absent()
    limits = getattr(row, "obs_limits_hash", None)
    enabled = getattr(row, "obs_enabled", None)
    if limits is None or enabled is None:
        return None
    runtime = getattr(row, "obs_in_runtime", None)
    try:
        return Observed(
            present=True,
            enabled=bool(enabled),
            expiration=getattr(row, "obs_expires_at", None),
            secret_fp=getattr(row, "obs_secret_fp", None),
            limits_hash=limits,
            in_runtime=True if runtime is None else bool(runtime),
        )
    except ValueError:
        return None


async def detect_drift(
    session: AsyncSession, now: int, *, node_ids: Collection[int] | None = None
) -> DriftReport:
    """Re-queue pairs the node changed behind the panel's back (design 5.5.1).

    A pair drifted when, for a managed node, ``applied_rev == rev``, the latest observation is
    more than 5 s newer than ``last_applied_at``, ``hash(obs) != applied_hash`` **and** ``obs`` is
    not what :func:`~mtpanel.domain.desired.desired` asks for *now* (the last condition keeps a cut
    made by the node-side ``expire-sweep`` from counting). Such a pair gets ``applied_rev = 0`` (and
    its retry schedule cleared) so the reconciler repairs it; one ``node.drift`` audit row per
    node records the count and up to 20 user names. An unknown secret fingerprint is treated as
    "unchanged" (it cannot be compared). ``node_ids`` restricts the check to those nodes.
    """
    conditions: list[ColumnElement[bool]] = [
        Node.mode == _MANAGED,
        Node.status.in_(_POLLABLE),
        NodeUserState.applied_rev == User.rev,
        NodeUserState.applied_rev > 0,
        NodeUserState.applied_hash.is_not(None),
        NodeUserState.obs_at.is_not(None),
        NodeUserState.last_applied_at.is_not(None),
        NodeUserState.obs_at > NodeUserState.last_applied_at + DRIFT_SLACK_S,
        NodeUserState.obs_present.is_not(None),
    ]
    if node_ids is not None:
        if not node_ids:
            return DriftReport(at=now)
        conditions.append(Node.id.in_(list(node_ids)))
    # A node that refused a write as read_only cannot be repaired: its "drift" is the node having
    # gone back to the old layout, and re-queueing it would only claim fixes that cannot happen.
    refused = NodeUserState.__table__.alias("refused")
    conditions.append(
        ~select(refused.c.node_id)
        .where(
            refused.c.node_id == NodeUserState.node_id, refused.c.last_error_class == "read_only"
        )
        .exists()
    )
    stmt = (
        select(
            NodeUserState.node_id,
            NodeUserState.user_id,
            NodeUserState.applied_hash,
            NodeUserState.obs_present,
            NodeUserState.obs_enabled,
            NodeUserState.obs_expires_at,
            NodeUserState.obs_secret_fp,
            NodeUserState.obs_limits_hash,
            NodeUserState.obs_in_runtime,
            User.username,
            User.secret,
            User.status,
            User.expires_at,
            User.is_system,
            Node.status.label("node_status"),
        )
        .select_from(NodeUserState)
        .join(User, User.id == NodeUserState.user_id)
        .join(Node, Node.id == NodeUserState.node_id)
        .where(*conditions)
    )
    drifted: list[tuple[int, int, str]] = []
    for row in (await session.execute(stmt)).all():
        observed = _row_observed(row)
        if observed is None:
            continue
        try:
            wanted = desired(
                Snapshot(
                    status=row.status,
                    expires_at=row.expires_at,
                    secret=row.secret,
                    is_system=bool(row.is_system),
                    node_status=row.node_status,
                ),
                now,
            )
            assumed = secret_fingerprint(row.secret)
        except ValueError:
            continue  # stored data the planner rejects is not drift
        if observed_hash(observed, assume_secret_fp=assumed) == row.applied_hash:
            continue
        if is_converged(wanted, observed):
            continue  # the node already holds what the panel wants now (an expire-sweep cut)
        drifted.append((row.node_id, row.user_id, row.username))
    if not drifted:
        await _mark_drift_clean(session, now, node_ids)
        return DriftReport(at=now)
    await session.execute(
        update(_STATE_TABLE)
        .where(
            _STATE_TABLE.c.node_id == bindparam("b_node"),
            _STATE_TABLE.c.user_id == bindparam("b_user"),
        )
        .values(applied_rev=0, next_attempt_at=None, attempts=0),
        [{"b_node": n, "b_user": u} for n, u, _name in drifted],
    )
    by_node: dict[int, list[str]] = {}
    for node_id, _user_id, username in drifted:
        by_node.setdefault(node_id, []).append(username)
    for node_id, names in sorted(by_node.items()):
        await audit.record(
            session,
            actor="worker",
            action="node.drift",
            entity_type="node",
            entity_id=node_id,
            summary=f"Нода изменила данные в обход панели: пользователей {len(names)}",
            diff={"users": len(names), "sample": sorted(names)[:_SAMPLE_USERS]},
            now=now,
        )
    await _mark_drift_clean(session, now, node_ids, exclude=set(by_node))
    return DriftReport(
        at=now,
        total=len(drifted),
        by_node={n: len(v) for n, v in sorted(by_node.items())},
        samples={n: tuple(sorted(v)[:_SAMPLE_USERS]) for n, v in sorted(by_node.items())},
    )


async def _mark_drift_clean(
    session: AsyncSession,
    now: int,
    node_ids: Collection[int] | None,
    *,
    exclude: Collection[int] = (),
) -> None:
    """Record that the drift check of these nodes came out clean at ``now``.

    A node counts as clean only when the check found no drifted pair **and** no pair of the node
    is waiting to be applied (``applied_rev < users.rev``): a pair re-queued by an earlier drift
    check that has not been repaired yet is not a node that "matches the panel again". Nodes that
    are not managed or not pollable are not marked.
    """
    nodes = select(Node.id).where(Node.mode == _MANAGED, Node.status.in_(_POLLABLE))
    if node_ids is not None:
        nodes = nodes.where(Node.id.in_(list(node_ids)))
    waiting = (
        select(NodeUserState.node_id)
        .join(User, User.id == NodeUserState.user_id)
        .where(NodeUserState.applied_rev < User.rev, User.status != _DELETED)
        .distinct()
    )
    blocked = set(await session.scalars(waiting)) | set(exclude)
    for node_id in await session.scalars(nodes):
        if node_id in blocked:
            continue
        stmt = sqlite_insert(Setting).values(
            key=f"{DRIFT_CLEAN_KEY_PREFIX}{node_id}",
            value_json=json.dumps({"at": now}),
            value_enc=None,
            updated_at=now,
            updated_by="worker",
        )
        await session.execute(
            stmt.on_conflict_do_update(
                index_elements=[Setting.key],
                set_={
                    "value_json": stmt.excluded.value_json,
                    "value_enc": None,
                    "updated_at": stmt.excluded.updated_at,
                    "updated_by": stmt.excluded.updated_by,
                },
            )
        )


async def drift_clean_marks(session: AsyncSession) -> dict[int, int]:
    """``node id -> instant`` of each node's last clean drift check (``DRIFT_CLEAN_KEY_PREFIX``)."""
    rows = await session.execute(
        select(Setting.key, Setting.value_json).where(
            Setting.key.startswith(DRIFT_CLEAN_KEY_PREFIX, autoescape=True)
        )
    )
    out: dict[int, int] = {}
    for key, raw in rows:
        suffix = key.removeprefix(DRIFT_CLEAN_KEY_PREFIX)
        try:
            at = json.loads(raw or "null")["at"]
        except (ValueError, KeyError, TypeError):
            continue
        if suffix.isdigit() and isinstance(at, int) and not isinstance(at, bool):
            out[int(suffix)] = at
    return out


def pair_key(pair: DirtyPair) -> tuple[int, int]:
    """``(node_id, user_id)``, the key of the reconciler's in-flight set."""
    return (pair.node_id, pair.user_id)


def group_by_node(pairs: Sequence[DirtyPair]) -> dict[int, list[DirtyPair]]:
    """The pairs grouped by node, each group in the order given, nodes in first-seen order."""
    grouped: dict[int, list[DirtyPair]] = {}
    for pair in pairs:
        grouped.setdefault(pair.node_id, []).append(pair)
    return grouped
