"""Mass-change guard and clock-shift protection (design 5.6).

Both guards are pure in the sense of the design: no database, no network and no clock. The
mass-change guard keeps its sliding windows in memory (one :class:`MassChangeGuard` per worker) and
every method takes the current time as an argument; the clock guard is a plain function.

Mass-change guard
-----------------
Per node and per kind of event, in a sliding window of ``window_s`` seconds (10 minutes):

* ``DELETE`` requests: tripped when more than ``max(3, 1 % of all users)`` happened;
* ``enabled true -> false`` transitions of users whose ``expires_at`` is ``None`` or still in the
  future: tripped when more than ``max(20, 10 % of the active users)`` happened. A cut at expiry
  (``expires_at <= now``, design 7.4) is *not* counted; the caller reports only genuine
  ``true -> false`` transitions (the guard cannot know the previous state).

"More than" is strict: with 1000 users 10 deletes are fine, the 11th trips. The thresholds are
constructor parameters with the design defaults. The window is half-open: an event at time ``t``
counts while ``now - t < window_s`` (at exactly ``window_s`` seconds old it has left the window);
an event stamped in the *future* (the clock moved backwards) keeps counting.

The reconciler calls ``record_*`` after every successful mutation and :meth:`~MassChangeGuard.check`
before the next one. A tripped verdict means: set ``nodes.sync_paused`` with the reason and raise
``sync_paused_mass_change``; two or more tripped nodes mean the global pause
(:func:`global_pause_needed`).

Permissions ("Разрешить"):

* :meth:`~MassChangeGuard.allow` grants a node-wide permission for ``permission_s`` (30 minutes).
  It also forgets the events recorded so far (the admin has acknowledged them), and while it is
  valid nothing is counted and ``check`` reports ``ok``. Valid means ``now < granted_at +
  permission_s``.
* :meth:`~MassChangeGuard.allow_set` grants a set of user ids in advance (bulk operations of the
  admin UI, the confirmed set of the observe -> managed switch). Each id covers **one** event of
  that user, recorded with ``user_id=...``, and lapses after the same ``permission_s``. A bulk
  operation that does more than it announced still trips the guard.

Clock guard
-----------
:func:`clock_guard` implements "the panel clock ahead of the median node clock by more than 60 s
suspends the expiry cycle", with hysteresis: once suspended, the cycle resumes only when the
panel is ahead by less than 30 s. The skews are those of design 6.1 (``skew = node clock -
panel clock``, positive when the node is ahead). Without any usable skew the previous state is
kept. A panel clock that is *behind* the nodes never suspends anything: a late cut is covered by
the node-side ``expire-sweep`` (design 7.4).
"""

from __future__ import annotations

import math
import statistics
from collections.abc import Iterable
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Final

__all__ = [
    "DEFAULT_GLOBAL_PAUSE_NODES",
    "ClockReason",
    "ClockVerdict",
    "GuardVerdict",
    "MassChangeGuard",
    "TripReason",
    "WindowCounts",
    "clock_guard",
    "global_pause_needed",
]

#: Tripped nodes that turn the per-node pause into the global one (design 5.6).
DEFAULT_GLOBAL_PAUSE_NODES: Final = 2


def _check_time(name: str, value: int) -> None:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} must be an int epoch second")


def _check_count(name: str, value: int) -> None:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError(f"{name} must be a non-negative int")


class TripReason(StrEnum):
    """Why the guard tripped (stable strings; ``nodes.sync_paused_reason`` stores them)."""

    MASS_DELETE = "mass_delete"
    MASS_DISABLE = "mass_disable"


@dataclass(frozen=True, slots=True)
class WindowCounts:
    """Events currently inside a node's window."""

    deletes: int
    disables: int


@dataclass(frozen=True, slots=True)
class GuardVerdict:
    """Result of :meth:`MassChangeGuard.check`: ok, or tripped with the reason(s).

    ``delete_limit`` / ``disable_limit`` are the thresholds the counts are compared with (a count
    must *exceed* them); ``permitted`` is true while an ``allow`` is valid.
    """

    reasons: tuple[TripReason, ...] = ()
    deletes: int = 0
    delete_limit: float = 0.0
    disables: int = 0
    disable_limit: float = 0.0
    permitted: bool = False

    @property
    def ok(self) -> bool:
        return not self.reasons

    @property
    def tripped(self) -> bool:
        return bool(self.reasons)

    @property
    def reason(self) -> str:
        """The reasons joined by ``+`` (``""`` when ok), e.g. ``mass_delete+mass_disable``."""
        return "+".join(r.value for r in self.reasons)


@dataclass(slots=True)
class _NodeState:
    deletes: list[int] = field(default_factory=list)
    disables: list[int] = field(default_factory=list)
    allowed_until: int | None = None
    granted: dict[int, int] = field(default_factory=dict)  # user id -> grant expiry


def global_pause_needed(
    tripped_nodes: Iterable[int], *, threshold: int = DEFAULT_GLOBAL_PAUSE_NODES
) -> bool:
    """True when at least ``threshold`` distinct nodes are tripped (design 5.6: two)."""
    return len(set(tripped_nodes)) >= threshold


class MassChangeGuard:
    """Sliding-window guard against delete / disable spikes, per node, in memory.

    Not thread-safe by design: it lives in the worker's single event loop. ``now`` and every
    other time is an epoch second passed in by the caller.
    """

    def __init__(
        self,
        *,
        window_s: int = 600,
        min_deletes: int = 3,
        delete_percent: float = 1.0,
        min_disables: int = 20,
        disable_percent: float = 10.0,
        permission_s: int = 1800,
        global_pause_nodes: int = DEFAULT_GLOBAL_PAUSE_NODES,
    ) -> None:
        if window_s <= 0 or permission_s <= 0:
            raise ValueError("window_s and permission_s must be positive")
        if min_deletes < 0 or min_disables < 0:
            raise ValueError("min_deletes and min_disables must not be negative")
        if not (math.isfinite(delete_percent) and math.isfinite(disable_percent)):
            raise ValueError("percentages must be finite")
        if delete_percent < 0 or disable_percent < 0:
            raise ValueError("percentages must not be negative")
        if global_pause_nodes < 1:
            raise ValueError("global_pause_nodes must be at least 1")
        self._window_s = window_s
        self._min_deletes = min_deletes
        self._delete_percent = delete_percent
        self._min_disables = min_disables
        self._disable_percent = disable_percent
        self._permission_s = permission_s
        self._global_pause_nodes = global_pause_nodes
        self._nodes: dict[int, _NodeState] = {}

    # -- bookkeeping ------------------------------------------------------

    def _state(self, node: int) -> _NodeState:
        """The state of ``node``, created on first use (recording and granting)."""
        state = self._nodes.get(node)
        if state is None:
            state = self._nodes[node] = _NodeState()
        return state

    def _peek(self, node: int) -> _NodeState:
        """The state of ``node`` for a read-only query: never stored, so queries cannot grow it."""
        return self._nodes.get(node) or _NodeState()

    def _prune(self, state: _NodeState, now: int) -> None:
        window = self._window_s
        state.deletes = [t for t in state.deletes if now - t < window]
        state.disables = [t for t in state.disables if now - t < window]
        if state.allowed_until is not None and now >= state.allowed_until:
            state.allowed_until = None
        if state.granted:
            state.granted = {uid: until for uid, until in state.granted.items() if now < until}

    def _covered(self, state: _NodeState, user_id: int | None) -> bool:
        """True when a permission covers this event (a one-shot grant is consumed).

        The state must have been pruned at the event's time, so whatever is still held is valid.
        """
        if state.allowed_until is not None:
            return True
        if user_id is not None and user_id in state.granted:
            del state.granted[user_id]
            return True
        return False

    # -- recording --------------------------------------------------------

    def record_delete(self, node: int, now: int, user_id: int | None = None) -> bool:
        """Record one ``DELETE`` sent to ``node``; True when it was counted.

        Not counted when an ``allow`` is valid or ``user_id`` holds an unused ``allow_set`` grant.
        """
        _check_time("now", now)
        state = self._state(node)
        self._prune(state, now)
        if self._covered(state, user_id):
            return False
        state.deletes.append(now)
        return True

    def record_disable(
        self, node: int, now: int, user_expires_at: int | None, user_id: int | None = None
    ) -> bool:
        """Record one ``enabled true -> false`` transition on ``node``; True when it was counted.

        A user whose ``expires_at`` has passed (``user_expires_at <= now``) is an expiry cut and
        is never counted; ``None`` (no expiry) and a future expiry count. Permissions apply as for
        :meth:`record_delete`.
        """
        _check_time("now", now)
        state = self._state(node)
        self._prune(state, now)
        if user_expires_at is not None and user_expires_at <= now:
            return False
        if self._covered(state, user_id):
            return False
        state.disables.append(now)
        return True

    # -- verdict ----------------------------------------------------------

    def counts(self, node: int, now: int) -> WindowCounts:
        """Events of ``node`` currently inside the window."""
        _check_time("now", now)
        state = self._peek(node)
        self._prune(state, now)
        return WindowCounts(deletes=len(state.deletes), disables=len(state.disables))

    def check(self, node: int, now: int, active_users: int, total_users: int) -> GuardVerdict:
        """Has ``node`` exceeded a threshold? ``ok`` while an ``allow`` is valid.

        ``total_users`` scales the delete threshold (``max(min_deletes, 1 % of total)``),
        ``active_users`` the disable threshold (``max(min_disables, 10 % of active)``).
        """
        _check_time("now", now)
        _check_count("active_users", active_users)
        _check_count("total_users", total_users)
        state = self._peek(node)
        self._prune(state, now)
        deletes, disables = len(state.deletes), len(state.disables)
        delete_limit = max(float(self._min_deletes), total_users * self._delete_percent / 100)
        disable_limit = max(float(self._min_disables), active_users * self._disable_percent / 100)
        permitted = state.allowed_until is not None  # pruned above: still valid
        reasons: list[TripReason] = []
        if not permitted:
            if deletes > delete_limit:
                reasons.append(TripReason.MASS_DELETE)
            if disables > disable_limit:
                reasons.append(TripReason.MASS_DISABLE)
        return GuardVerdict(
            reasons=tuple(reasons),
            deletes=deletes,
            delete_limit=delete_limit,
            disables=disables,
            disable_limit=disable_limit,
            permitted=permitted,
        )

    # -- permissions ------------------------------------------------------

    def allow(self, node: int, now: int) -> int:
        """The admin pressed "Разрешить": permit everything on ``node`` until the returned instant.

        The events recorded so far are forgotten; nothing is counted while the permission is
        valid (``now < returned instant``).
        """
        _check_time("now", now)
        state = self._state(node)
        state.deletes.clear()
        state.disables.clear()
        state.allowed_until = now + self._permission_s
        return state.allowed_until

    def allow_set(self, node: int, now: int, user_ids: Iterable[int]) -> int:
        """Grant a one-shot permission for each of ``user_ids`` (a bulk operation, in advance).

        Returns the instant the grants lapse. A second call extends the lapse time of the ids it
        names.
        """
        _check_time("now", now)
        state = self._state(node)
        until = now + self._permission_s
        for user_id in user_ids:
            state.granted[user_id] = until
        return until

    def is_allowed(self, node: int, now: int) -> bool:
        """True while a node-wide ``allow`` is valid."""
        _check_time("now", now)
        state = self._peek(node)
        self._prune(state, now)
        return state.allowed_until is not None

    def granted_ids(self, node: int, now: int) -> frozenset[int]:
        """The user ids with an unused, unexpired ``allow_set`` grant."""
        _check_time("now", now)
        state = self._peek(node)
        self._prune(state, now)
        return frozenset(state.granted)

    def forget(self, node: int) -> None:
        """Drop everything held for ``node`` (a removed node)."""
        self._nodes.pop(node, None)

    def global_pause_needed(self, tripped_nodes: Iterable[int]) -> bool:
        """True when this guard's threshold of distinct tripped nodes is reached (default two)."""
        return global_pause_needed(tripped_nodes, threshold=self._global_pause_nodes)


# ---------------------------------------------------------------------------
# Clock guard
# ---------------------------------------------------------------------------


class ClockReason(StrEnum):
    """Why :func:`clock_guard` decided as it did."""

    OK = "ok"
    PANEL_AHEAD = "panel_ahead"
    RECOVERING = "recovering"
    NO_DATA = "no_data"


@dataclass(frozen=True, slots=True)
class ClockVerdict:
    """Result of :func:`clock_guard`.

    ``suspended`` says whether the expiry cycle must stay suspended (and ``panel_clock_skew``
    firing). ``ahead_s`` is how far the panel clock is ahead of the median node clock (negative
    when behind; ``None`` without data), ``median_node_clock`` that median as an epoch second.
    """

    suspended: bool
    reason: ClockReason
    ahead_s: float | None = None
    median_node_clock: float | None = None
    nodes_used: int = 0


def clock_guard(
    panel_now: int,
    node_clock_skews: Iterable[float],
    *,
    suspended: bool = False,
    threshold_s: float = 60.0,
    recovery_s: float = 30.0,
) -> ClockVerdict:
    """Should the expiry cycle be suspended because the panel clock runs ahead? (design 5.6)

    ``node_clock_skews`` are the nodes' ``skew = node clock - panel clock`` values in seconds
    (only nodes with a fresh, successful poll; NaN and infinities are ignored). The median node
    clock is ``panel_now + median(skews)``; the panel is *ahead* by ``-median(skews)``.

    * Not suspended before: suspend when ``ahead > threshold_s`` (exactly 60 s is still fine).
    * ``suspended`` before: stay suspended until ``ahead < recovery_s`` (exactly 30 s is still
      suspended); between the two thresholds the state does not change.
    * No usable skew: the previous state is kept (``reason`` is ``no_data``).
    """
    _check_time("panel_now", panel_now)
    if not (0 <= recovery_s <= threshold_s):
        raise ValueError("thresholds must satisfy 0 <= recovery_s <= threshold_s")
    usable = [float(s) for s in node_clock_skews if math.isfinite(s)]
    if not usable:
        return ClockVerdict(suspended=suspended, reason=ClockReason.NO_DATA)
    median_skew = statistics.median(usable)
    ahead = -median_skew
    median_clock = panel_now + median_skew
    if suspended:
        if ahead >= recovery_s:
            reason = ClockReason.PANEL_AHEAD if ahead > threshold_s else ClockReason.RECOVERING
            now_suspended = True
        else:
            reason = ClockReason.OK
            now_suspended = False
    else:
        now_suspended = ahead > threshold_s
        reason = ClockReason.PANEL_AHEAD if now_suspended else ClockReason.OK
    return ClockVerdict(
        suspended=now_suspended,
        reason=reason,
        ahead_s=ahead,
        median_node_clock=median_clock,
        nodes_used=len(usable),
    )
