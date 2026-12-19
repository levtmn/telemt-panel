"""Device tracking: the sustained-devices window and the overage episodes (design section 6.3).

Pure logic: no database, no clock, no globals. Time is the tick instant ``t`` passed in; the
worker owns the polling and the persistence (:mod:`mtpanel.domain.tick_writer`).

The measure
-----------
One *tick* is one minute (``P = period_s = 60``). For every user, ``c(t)`` is the number of
distinct device keys (:func:`mtpanel.domain.ipnorm.ip_key`) in the **union** of the IPs the user
has on every polled node. The *sustained* value ``S(t)`` is the minimum of ``c`` over the last
``K = W*60/P + 1 = 11`` ticks (``W = devices.sustain_minutes = 10``): a device counts only if it
was present at all 11 ticks, i.e. for a full 10 minutes: presence at only 10 ticks does not count,
11 ticks do. ``S`` is defined only once ``K`` ticks have been processed without a gap;
after a worker restart the window is refilled over 10 minutes (nothing is recovered from the
database) and ``S`` is ``None`` meanwhile.

Failed polls never invent devices. A node whose poll failed contributes the empty set and the
tick is marked ``partial``; data is never carried forward from an earlier tick. Therefore
``c_partial <= c_true`` pointwise and ``S_partial <= S_true``: a missed poll can hide a device but
cannot create a false flag. A tick that is not exactly one period after the previous one (a
skipped tick, a duplicate, the clock going backwards) restarts the window: its history would
otherwise contain a hole that no value can honestly fill. A tick on which *no* polled node
answered (no node is included, or all failed) is partial too.

Nodes that are excluded from the computation (``paused``, ``provisioning``, ``removed``) are
simply absent from ``per_node_sets``; nodes in ``active`` or ``error`` status are present, as a
mapping when their poll succeeded and as ``None`` when it failed.

Which result belongs to which users
-----------------------------------
:attr:`TickResult.users` holds only the users who are online *now* (``c > 0``). A user who is
not in it is offline with ``c = 0``; :meth:`TickResult.user_tick` returns that implied row
(``S = 0`` once the window is full), which is what the episode logic needs for a user whose
episode is open but who has gone quiet.

Overage episodes (6.3.6)
------------------------
An episode is **open** while the user's flag is raised, at most one per user:

* ``S > allowed`` and no open episode: *opened* (the notification ``devover:{id}``).
* ``S`` above everything announced so far (``alerted_max``): *escalated*
  (``devover:{id}:max:{S}``).
* ``S <= allowed`` for at least ``devices.episode_close_minutes`` (60): *closed*. ``below_since``
  is the instant the current streak began; only valid ticks (``S`` defined and exact: no partial
  tick inside the window, see below) can start it or close the episode. A tick that cannot be
  trusted is skipped: the streak start is neither set nor cleared and nothing is decided. A tick
  with ``S > allowed`` clears the streak (that is reliable even on a lower bound).
* The allowance grows (plan change, override, or removed altogether) to a value ``>= S`` while an
  episode is open: *closed* at once. When the allowance is lifted (``None``) that needs no ``S``;
  otherwise an exact ``S`` is required. A growth seen on a tick that cannot decide (``S``
  undefined or not exact) is **not forgotten**: the open state keeps the allowance it was last
  judged against until a tick can decide, and the first such tick closes the episode at once
  (``S <= allowed``) or adopts the new allowance (``S > allowed``). It never degrades into the
  60-minute hold.

``allowed`` is ``devices_override ?? plan.devices``; ``None`` means no limit (no episode is ever
opened). Whether a user takes part at all (the ``_probe`` system user does not) is decided by the
caller: it simply leaves that user out of the ``allowed`` mapping.

Why "exact": ``S`` computed over a window that contains a partial tick is only a lower bound of
the truth. Raising an episode on a lower bound is safe (the truth is at least as high), but
*closing* one on it is not: the hidden devices could still be there. A decision to close is
therefore taken only on ticks whose whole window is clean (:attr:`UserTick.s_exact`). This is
slightly stricter than "the tick itself is not partial": after a failed poll the hold clock
pauses for up to ``K`` ticks. The effect is a later close, never an early one.

Connections are never limited; this module only decides what is reported.
"""

from __future__ import annotations

from collections import deque
from collections.abc import Mapping
from dataclasses import dataclass, replace
from enum import StrEnum
from typing import Final

from mtpanel.domain.ipnorm import DEFAULT_IPV4_PREFIX, DEFAULT_IPV6_PREFIX, check_prefixes

__all__ = [
    "DEFAULT_EPISODE_CLOSE_MINUTES",
    "DEFAULT_PERIOD_S",
    "DEFAULT_SUSTAIN_MINUTES",
    "SETTING_KEYS",
    "CloseReason",
    "DeviceSettings",
    "DeviceTracker",
    "NodeTick",
    "OverageClosed",
    "OverageEscalated",
    "OverageEvent",
    "OverageOpened",
    "OverageOutcome",
    "OverageState",
    "OverageStep",
    "TickResult",
    "UserTick",
    "devover_dedup_key",
    "step_overage",
    "step_overages",
]

DEFAULT_SUSTAIN_MINUTES: Final = 10
DEFAULT_PERIOD_S: Final = 60
DEFAULT_EPISODE_CLOSE_MINUTES: Final = 60

#: The ``settings`` keys of the ``devices.*`` family and the field each one fills.
SETTING_KEYS: Final = {
    "devices.sustain_minutes": "sustain_minutes",
    "devices.episode_close_minutes": "episode_close_minutes",
    "devices.ipv4_prefix": "ipv4_prefix",
    "devices.ipv6_prefix": "ipv6_prefix",
}

#: The smallest legal value of each setting field (the upper bounds live in ``DeviceSettings``).
_FIELD_MINIMUM: Final = {
    "sustain_minutes": 1,
    "episode_close_minutes": 0,
    "ipv4_prefix": 1,
    "ipv6_prefix": 1,
}

_EMPTY: Final[frozenset[str]] = frozenset()


def _check_int(name: str, value: object, *, minimum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} must be an integer, got {value!r}")
    if value < minimum:
        raise ValueError(f"{name} must be at least {minimum}, got {value}")
    return value


@dataclass(frozen=True, slots=True)
class DeviceSettings:
    """The ``devices.*`` settings plus the tick period; validated on construction.

    ``sustain_minutes * 60`` must be a whole number of periods, otherwise the window ``K`` would
    not be an integer. ``episode_close_minutes`` may be 0 (close on the first valid tick).
    """

    sustain_minutes: int = DEFAULT_SUSTAIN_MINUTES
    period_s: int = DEFAULT_PERIOD_S
    episode_close_minutes: int = DEFAULT_EPISODE_CLOSE_MINUTES
    ipv4_prefix: int = DEFAULT_IPV4_PREFIX
    ipv6_prefix: int = DEFAULT_IPV6_PREFIX

    def __post_init__(self) -> None:
        _check_int("sustain_minutes", self.sustain_minutes, minimum=1)
        _check_int("period_s", self.period_s, minimum=1)
        _check_int("episode_close_minutes", self.episode_close_minutes, minimum=0)
        if (self.sustain_minutes * 60) % self.period_s:
            raise ValueError(
                f"sustain_minutes*60 ({self.sustain_minutes * 60}) must be a multiple of "
                f"period_s ({self.period_s})"
            )
        check_prefixes(self.ipv4_prefix, self.ipv6_prefix)

    @property
    def window_ticks(self) -> int:
        """``K = W*60/P + 1``: the number of ticks the window covers (11 by default)."""
        return self.sustain_minutes * 60 // self.period_s + 1

    @property
    def close_after_s(self) -> int:
        """Seconds ``S <= allowed`` must hold before an episode closes."""
        return self.episode_close_minutes * 60

    @property
    def max_presence_gap_s(self) -> int:
        """Longest ``t - last_seen`` that still extends an ``ip_presence`` interval (``2P``)."""
        return 2 * self.period_s

    @classmethod
    def from_values(
        cls, values: Mapping[str, object], *, period_s: int = DEFAULT_PERIOD_S
    ) -> DeviceSettings:
        """Build from decoded ``settings`` values keyed by ``devices.*`` (missing = default).

        Raises ``ValueError`` naming the key for a value that is not a valid integer setting.
        """
        fields: dict[str, int] = {}
        for key, field in SETTING_KEYS.items():
            if key in values:
                try:
                    fields[field] = _check_int(key, values[key], minimum=_FIELD_MINIMUM[field])
                except ValueError as exc:
                    raise ValueError(f"invalid setting {key}: {exc}") from None
        try:
            return cls(period_s=period_s, **fields)
        except ValueError as exc:
            raise ValueError(f"invalid devices.* settings: {exc}") from None


# ---------------------------------------------------------------------------
# The tick result
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class UserTick:
    """One online user at one tick.

    ``c`` is the union size; ``s`` the sustained value (``None`` until the window is full);
    ``s_exact`` says ``s`` is the true value (the window is full and has no partial tick);
    ``partial`` is whether *this* tick was partial. ``keys`` maps each current device key to the
    sorted ids of the nodes that reported it; ``per_node`` is the key count per answering node;
    ``window_counts`` is ``{key: number of window ticks in which the key was present}`` (the
    evidence behind ``user_daily.sustained_ips_json``). The mappings must not be modified.
    """

    user_id: int
    c: int
    s: int | None
    s_exact: bool
    partial: bool
    keys: Mapping[str, tuple[int, ...]]
    per_node: Mapping[int, int]
    window_counts: Mapping[str, int]


@dataclass(frozen=True, slots=True)
class NodeTick:
    """What one answering node showed at one tick: users online and (user, key) pairs."""

    users_online: int
    ips_online: int


@dataclass(frozen=True, slots=True)
class TickResult:
    """The outcome of :meth:`DeviceTracker.observe_tick`.

    ``partial``: a polled node failed or none answered. ``window_partial``: a partial tick is
    inside the window, so ``S`` may understate. ``warm``: the window is full (``S`` is defined).
    ``ticks_in_window``: valid ticks held so far (at most ``K``). ``restarted``: this tick began
    a new window (first tick, a gap, a duplicate or a backwards step).
    """

    t: int
    partial: bool
    window_partial: bool
    warm: bool
    ticks_in_window: int
    restarted: bool
    ok_nodes: frozenset[int]
    failed_nodes: frozenset[int]
    users: Mapping[int, UserTick]
    nodes: Mapping[int, NodeTick]

    def user_tick(self, user_id: int) -> UserTick:
        """The row of ``user_id``: the real one if online, else the implied offline row.

        The offline row has ``c = 0`` and ``s = 0`` once the window is full (``None`` before),
        no keys and ``partial`` of this tick; ``s_exact`` is true only when the window is clean.
        """
        found = self.users.get(user_id)
        if found is not None:
            return found
        return UserTick(
            user_id=user_id,
            c=0,
            s=0 if self.warm else None,
            s_exact=self.warm and not self.window_partial,
            partial=self.partial,
            keys={},
            per_node={},
            window_counts={},
        )


# ---------------------------------------------------------------------------
# The tracker
# ---------------------------------------------------------------------------


class DeviceTracker:
    """The sliding window over the last ``K`` ticks, one ``deque(maxlen=K)`` per user.

    A deque holds the union of device keys of each tick. Every tracked user gets an entry on
    every tick (the empty set when absent), so all deques always have the same length: the number
    of valid ticks since the window started, capped at ``K``. A user first seen mid-run starts
    with that many empty ticks, which is exactly what absence meant. A user whose whole window is
    empty is forgotten, so memory follows the users who were online in the last 10 minutes.

    The tracker is deterministic and holds no clock. It is not thread-safe; the worker owns it.
    """

    __slots__ = ("_last_t", "_n", "_partials", "_settings", "_windows")

    def __init__(
        self,
        sustain_minutes: int = DEFAULT_SUSTAIN_MINUTES,
        period_s: int = DEFAULT_PERIOD_S,
        episode_close_minutes: int = DEFAULT_EPISODE_CLOSE_MINUTES,
    ) -> None:
        self._settings = DeviceSettings(
            sustain_minutes=sustain_minutes,
            period_s=period_s,
            episode_close_minutes=episode_close_minutes,
        )
        self._windows: dict[int, deque[frozenset[str]]] = {}
        self._partials: deque[bool] = deque(maxlen=self._settings.window_ticks)
        self._last_t: int | None = None
        self._n = 0

    @classmethod
    def from_settings(cls, settings: DeviceSettings) -> DeviceTracker:
        """A tracker configured from validated settings (the prefixes are not its business)."""
        return cls(
            sustain_minutes=settings.sustain_minutes,
            period_s=settings.period_s,
            episode_close_minutes=settings.episode_close_minutes,
        )

    @property
    def settings(self) -> DeviceSettings:
        return self._settings

    @property
    def window_ticks(self) -> int:
        """``K``."""
        return self._settings.window_ticks

    @property
    def last_tick(self) -> int | None:
        """The instant of the last processed tick, ``None`` before the first."""
        return self._last_t

    @property
    def tracked_users(self) -> int:
        """How many users currently have a non-empty window."""
        return len(self._windows)

    def reset(self) -> None:
        """Forget the window (as after a worker restart)."""
        self._windows.clear()
        self._partials.clear()
        self._last_t = None
        self._n = 0

    def observe_tick(
        self,
        t: int,
        per_node_sets: Mapping[int, Mapping[int, frozenset[str]] | None],
    ) -> TickResult:
        """Feed one tick and return its :class:`TickResult`.

        ``per_node_sets[node_id]`` maps ``user_id`` to the user's device keys on that node, or is
        ``None`` if that node's poll failed. Only nodes that take part in the computation appear.
        Raises ``ValueError`` if ``t`` is not an integer.
        """
        if isinstance(t, bool) or not isinstance(t, int):
            raise ValueError(f"tick instant must be an integer, got {t!r}")
        k = self._settings.window_ticks
        restarted = self._last_t is None or t != self._last_t + self._settings.period_s
        if restarted:
            self._windows.clear()
            self._partials.clear()
            self._n = 0
        self._last_t = t
        history = self._n  # ticks already held; a deque of maxlen K drops the excess on append
        self._n = min(self._n + 1, k)

        answered = {node: users for node, users in per_node_sets.items() if users is not None}
        ok_nodes = sorted(answered)
        failed_nodes = sorted(node for node, users in per_node_sets.items() if users is None)
        partial = bool(failed_nodes) or not ok_nodes
        self._partials.append(partial)
        window_partial = any(self._partials)
        warm = self._n >= k

        # Union per user over the answering nodes: user -> key -> nodes that reported it.
        by_user: dict[int, dict[str, list[int]]] = {}
        per_node: dict[int, dict[int, int]] = {}
        node_ticks: dict[int, NodeTick] = {}
        for node in ok_nodes:
            users_online = 0
            ips_online = 0
            for user_id, keys in answered[node].items():
                if not keys:
                    continue
                users_online += 1
                ips_online += len(keys)
                reported = by_user.setdefault(user_id, {})
                for key in keys:
                    reported.setdefault(key, []).append(node)
                per_node.setdefault(user_id, {})[node] = len(keys)
            node_ticks[node] = NodeTick(users_online=users_online, ips_online=ips_online)

        online: dict[int, UserTick] = {}
        for user_id in sorted(self._windows.keys() | by_user.keys()):
            reported_keys = by_user.get(user_id, {})
            current = frozenset(reported_keys) if reported_keys else _EMPTY
            window = self._windows.get(user_id)
            if window is None:
                window = deque([_EMPTY] * history, maxlen=k)
                self._windows[user_id] = window
            window.append(current)
            if not current:
                if not any(window):
                    del self._windows[user_id]  # nothing left in the last K ticks
                continue
            counts: dict[str, int] = {}
            for earlier in window:
                for key in earlier:
                    counts[key] = counts.get(key, 0) + 1
            online[user_id] = UserTick(
                user_id=user_id,
                c=len(current),
                s=min(len(x) for x in window) if warm else None,
                s_exact=warm and not window_partial,
                partial=partial,
                keys={key: tuple(nodes) for key, nodes in sorted(reported_keys.items())},
                per_node=dict(sorted(per_node[user_id].items())),
                window_counts=dict(sorted(counts.items())),
            )

        return TickResult(
            t=t,
            partial=partial,
            window_partial=window_partial,
            warm=warm,
            ticks_in_window=self._n,
            restarted=restarted,
            ok_nodes=frozenset(ok_nodes),
            failed_nodes=frozenset(failed_nodes),
            users=online,
            nodes=node_ticks,
        )


# ---------------------------------------------------------------------------
# Overage episodes
# ---------------------------------------------------------------------------


class CloseReason(StrEnum):
    """Why an episode closed."""

    BELOW_HOLD = "below_hold"  # S <= allowed for the whole hold time
    ALLOWANCE_RAISED = "allowance_raised"  # allowed grew to >= S (or the limit was removed)


@dataclass(frozen=True, slots=True)
class OverageState:
    """An **open** episode (no episode is ``None`` where this is optional).

    Mirrors the open ``device_overages`` row: ``allowed`` is the allowance the episode was last
    judged against (it follows the live allowance on every tick that can decide; on a tick that
    cannot it is kept, so that a growth is not forgotten); ``max_sustained`` the highest ``S``
    seen; ``alerted_max`` the highest value announced (they differ only when a caller suppresses
    a notification); ``below_since`` the start of the current ``S <= allowed`` streak.
    """

    started_at: int
    allowed: int
    max_sustained: int
    alerted_max: int
    below_since: int | None = None


@dataclass(frozen=True, slots=True)
class OverageOpened:
    """An episode was opened (notification ``devover:{id}``)."""

    user_id: int
    t: int
    allowed: int
    sustained: int


@dataclass(frozen=True, slots=True)
class OverageEscalated:
    """``S`` rose above everything announced (notification ``devover:{id}:max:{sustained}``)."""

    user_id: int
    t: int
    allowed: int
    sustained: int
    previous_max: int


@dataclass(frozen=True, slots=True)
class OverageClosed:
    """The episode ended at ``t``; the remaining fields are its final values."""

    user_id: int
    t: int
    reason: CloseReason
    allowed: int | None
    max_sustained: int
    below_since: int | None


OverageEvent = OverageOpened | OverageEscalated | OverageClosed


def devover_dedup_key(episode_id: int, escalation_max: int | None = None) -> str:
    """The notification deduplication key: ``devover:{id}`` or ``devover:{id}:max:{n}``."""
    if escalation_max is None:
        return f"devover:{episode_id}"
    return f"devover:{episode_id}:max:{escalation_max}"


@dataclass(frozen=True, slots=True)
class OverageOutcome:
    """The new state of one user's episode (``None`` = none open) and the events it caused."""

    state: OverageState | None
    events: tuple[OverageEvent, ...]


def step_overage(
    state: OverageState | None,
    *,
    user_id: int,
    t: int,
    sustained: int | None,
    partial: bool,
    allowed: int | None,
    close_after_s: int,
) -> OverageOutcome:
    """Advance one user's episode by one tick (design 6.3.6; see the module docstring).

    ``sustained`` is ``S`` (``None`` while the window is not full). ``partial`` says ``S`` may be
    a lower bound because this tick, or another tick of its window, was partial (it is
    ``not UserTick.s_exact``). ``allowed`` is ``None`` for no limit and ``close_after_s`` the hold
    time. Pure and total: any input yields an outcome.
    """
    if state is None:
        if allowed is None or sustained is None or sustained <= allowed:
            return OverageOutcome(None, ())
        opened = OverageState(
            started_at=t, allowed=allowed, max_sustained=sustained, alerted_max=sustained
        )
        return OverageOutcome(opened, (OverageOpened(user_id, t, allowed, sustained),))

    if allowed is None:  # the limit was lifted: nothing to exceed any more
        closed = OverageClosed(
            user_id, t, CloseReason.ALLOWANCE_RAISED, None, state.max_sustained, None
        )
        return OverageOutcome(None, (closed,))

    raised = allowed > state.allowed
    current = replace(state, allowed=allowed)

    if sustained is not None and sustained > allowed:
        # Over the limit: reliable even on a lower bound. The below-streak is broken.
        events: list[OverageEvent] = []
        alerted = current.alerted_max
        if sustained > alerted:
            events.append(OverageEscalated(user_id, t, allowed, sustained, alerted))
            alerted = sustained
        current = replace(
            current,
            max_sustained=max(current.max_sustained, sustained),
            alerted_max=alerted,
            below_since=None,
        )
        return OverageOutcome(current, tuple(events))

    if sustained is None or partial:
        # Undecidable: skipped. The streak start is neither set nor cleared and nothing closes.
        # The state is returned as it was, *including its old allowance*: that is how a growth of
        # the allowance on this tick stays visible (``allowed > state.allowed``) on the first tick
        # that can decide it, instead of being forgotten and replaced by the 60-minute hold.
        return OverageOutcome(state, ())

    if raised:
        closed = OverageClosed(
            user_id, t, CloseReason.ALLOWANCE_RAISED, allowed, current.max_sustained, None
        )
        return OverageOutcome(None, (closed,))

    since = t if current.below_since is None else current.below_since
    if t - since >= close_after_s:
        closed = OverageClosed(
            user_id, t, CloseReason.BELOW_HOLD, allowed, current.max_sustained, since
        )
        return OverageOutcome(None, (closed,))
    return OverageOutcome(replace(current, below_since=since), ())


@dataclass(frozen=True, slots=True)
class OverageStep:
    """The effect of one tick on all episodes.

    ``events`` are in user-id order. ``states`` holds only the users whose episode state changed,
    mapped to the new state (``None`` = closed); a user not listed keeps its previous state.
    """

    events: tuple[OverageEvent, ...]
    states: Mapping[int, OverageState | None]


def step_overages(
    states: Mapping[int, OverageState],
    tick: TickResult,
    allowed: Mapping[int, int | None],
    *,
    close_after_s: int,
) -> OverageStep:
    """Advance every episode and open new ones for one tick.

    ``states`` are the currently open episodes by user id, ``allowed`` the allowance of every user
    that takes part (``None`` value = no limit). A user missing from ``allowed`` is skipped
    entirely: this is how the ``_probe`` system user and unknown users are kept out. Users who
    are offline are evaluated through :meth:`TickResult.user_tick`.
    """
    candidates = set(states)
    for user_id, user in tick.users.items():
        if user.s is not None and user.s > 0:
            candidates.add(user_id)
    events: list[OverageEvent] = []
    changed: dict[int, OverageState | None] = {}
    for user_id in sorted(candidates):
        if user_id not in allowed:
            continue
        user = tick.user_tick(user_id)
        before = states.get(user_id)
        outcome = step_overage(
            before,
            user_id=user_id,
            t=tick.t,
            sustained=user.s,
            partial=not user.s_exact,
            allowed=allowed[user_id],
            close_after_s=close_after_s,
        )
        events.extend(outcome.events)
        if outcome.state != before:
            changed[user_id] = outcome.state
    return OverageStep(events=tuple(events), states=changed)
