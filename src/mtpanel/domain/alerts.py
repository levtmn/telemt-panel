"""Alert lifecycle and persistence (design 9.4 and the alert part of 8.2).

:mod:`mtpanel.domain.alerts_rules` turns the facts of one round into :class:`Finding` objects; this
module keeps them in the ``alerts`` table and decides what the admin is told. The state machine
itself is the pure function :func:`step` (no database, no clock); :class:`AlertManager` loads the
rows, calls it, writes the result and calls the :class:`NotificationSink` for every message that is
due. Every function takes the session first and **never commits**: the worker runs one evaluation
inside ``write_tx`` (no network ``await`` in there: the sink only enqueues rows).

Lifecycle
---------
``pending`` (the condition holds, the time threshold is not reached) -> ``firing`` (fire
message) -> ``resolved`` (clear for ``clear_checks`` consecutive checks and ``clear_after_s``
seconds; resolve message). Per evaluation of a ``(rule, subject)``, the finding is one of

* **met**: no open row -> a new row (``pending``, or ``firing`` at once when ``pending_for_s`` is
  0); ``pending`` -> ``firing`` once ``now - first_at >= pending_for_s``; ``firing`` stays, the
  title, details and severity are refreshed;
* **clear**: a ``pending`` row is deleted (it was never announced and the observation window is
  broken); a ``firing`` row counts ``ok_streak`` and resolves when the finding's clearing rule is
  met;
* **undecided**: nothing is raised or cleared; a ``firing`` row's ``ok_streak`` restarts (an
  unknown value or the dead band of a hysteresis is not a clear check);
* **suppressed** (paused node or ``maintenance_until``): the subject is frozen: no new row, no
  messages, a ``firing`` row is left as it is, a ``pending`` row is deleted;
* **absent** (the rule ran but no longer reports the subject: an entry point was deleted, a node
  removed): ``pending`` is deleted, ``firing`` is retired silently (resolved, no message).

Columns
-------
``first_at`` is when the row was opened; ``fired_at`` the first time it fired; ``last_at`` the last
evaluation at which the condition was *met*; ``resolved_at`` is ``NULL`` while the row is open;
``transitions`` counts firing/resolved flips (+1 on every promotion to firing and +1 on every
resolution, so a clean fire-then-resolve is 2); ``notify_count`` counts the fire and repeat
messages enqueued (resolve messages are not counted) and ``last_notified_at`` is the time of the
latest message of any kind about the subject (a row that follows a resolved one inside the
cooldown starts with the previous row's value, see below, and ``notify_count`` 0).

Messages and their keys (design 8.2)
------------------------------------
``kind='fire'`` -> ``alert:{id}:fire``, ``'resolve'`` -> ``alert:{id}:resolve``, ``'repeat'`` ->
``alert:{id}:repeat:{n}``. The sink derives the key from ``alert.id`` and ``repeat_no``; it must be
idempotent for a key it has already seen (the real one, ``domain/outbox.py``, returns without
inserting). The manager does not rely on that: it decides itself that nothing is sent twice.

* The fire message goes out when the row first fires (or later, if it was muted or silenced then).
* **Repeat**: a ``critical`` firing alert that nobody acknowledged is repeated every 2 hours
  (``repeat_no`` = ``notify_count`` before the message, 1, 2, ...), but only while the condition
  is still *met*.
* **Escalation**: when the severity of a firing alert rises (``node_clock_skew`` warning ->
  critical) a ``repeat`` message announces it at once, the acknowledgement is cancelled, and the
  new severity restarts the repeat timer. A fall in severity changes the row silently, but only
  once a cooldown (or a repeat interval, if that is shorter) has passed since the latest message
  about the alert: a value that hovers around a threshold (a skew of 59 s / 61 s) would
  otherwise announce every upward crossing, so at most one escalation message goes out per
  cooldown, and a row that is held at ``critical`` never repeats on behalf of a lower finding.
* **Cooldown / flapping** (design 9.4): a ``(rule, subject)`` whose condition returns less than
  30 minutes after the row resolved sends no new message *at that moment*:

  - if the admin was **not** told "resolved" (the row never announced anything, or it resolved
    while muted), the **same row is reopened** (``transitions`` +1; only an escalation is still
    announced), because what the admin last heard ("firing", or nothing) is still true;
  - if the resolve message **was** sent, its dedup key ``alert:{id}:resolve`` is spent, so
    reopening could never announce the end of the new incident, and the admin would be left
    believing "resolved" while the alert is firing. Instead a **new row** is opened. Its fire
    message is held back until 30 minutes have passed since the last message about the subject
    (``last_notified_at`` is carried over; a *higher* severity than the resolved row had is news
    and goes out at once) and is sent then if the condition is still met. A blip that clears
    first resolves silently and is reopened silently, never announced. Fire messages of one
    ``(rule, subject)`` are therefore at least one cooldown apart and so are resolve messages;
  - a finding that wants an observation window (``pending_for_s > 0``) always gets a new row
    (``pending``), so "not ready for more than 5 minutes" holds after a recovery too.

  After 30 quiet minutes everything starts afresh: a new row and an immediate fire message. The
  flips are visible in ``transitions`` of the reused row and in the rows themselves for the digest.
* **Mute**: while ``muted_until`` is in the future nothing at all is sent for the alert (fire,
  repeat, escalation, resolve); the row keeps running. A fire that was muted is sent when the mute
  runs out and the alert is still firing; a critical unacknowledged one then repeats at once if a
  repeat is due. An expired mute is cleared (``muted_until`` becomes ``NULL``) by the next
  evaluation or by :func:`expire_mutes`.
* **Acknowledge** stops the repeats (not the first fire message, not the resolve message).
* Rules in :data:`mtpanel.domain.alerts_rules.NO_NOTIFY_RULES` (``device_over``) run the same
  lifecycle without any message: a dedicated notification exists for them.

Evaluations must move forward in time: one that is older than the last time the condition was
seen is ignored, and a *clear* evaluation at the very instant the condition was last met cannot
count (it contradicts the observation).
"""

from __future__ import annotations

import json
import logging
from collections.abc import Collection, Iterable, Mapping
from dataclasses import dataclass, replace
from typing import Any, Final, Literal, Protocol

from sqlalchemy import select, update
from sqlalchemy.engine import CursorResult
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from mtpanel.db.enums import AlertSeverity, AlertState
from mtpanel.db.models.alerts import Alert
from mtpanel.domain import audit
from mtpanel.domain.alerts_rules import Finding, rule_notifies, severity_rank
from mtpanel.domain.errors import Conflict, NotFound, ValidationError, is_row_id

__all__ = [
    "DEFAULT_POLICY",
    "MAX_MUTE_S",
    "MUTE_1H",
    "MUTE_24H",
    "AlertEvent",
    "AlertManager",
    "EvaluationReport",
    "LifecyclePolicy",
    "LifecycleState",
    "Message",
    "NotificationSink",
    "NotifyKind",
    "SentMessage",
    "Step",
    "ack",
    "expire_mutes",
    "mute",
    "open_alerts",
    "step",
    "unmute",
]

log = logging.getLogger(__name__)

NotifyKind = Literal["fire", "resolve", "repeat"]

#: The two mute presets of the UI and the admin bot ("Заглушить 1 ч / 24 ч").
MUTE_1H: Final = 3600
MUTE_24H: Final = 24 * 3600
#: The longest mute accepted (30 days): a mute is a pause, not a way to delete an alert.
MAX_MUTE_S: Final = 30 * 24 * 3600

_OPEN_STATES: Final = (AlertState.PENDING.value, AlertState.FIRING.value)
_UNIQUE_FAILED: Final = "UNIQUE constraint failed"


class NotificationSink(Protocol):
    """Where the alert engine hands over the messages it decided to send.

    ``alert`` is the (flushed) ORM row, so ``alert.id`` exists; ``repeat_no`` is set for
    ``kind='repeat'`` only. Implementations enqueue a notification keyed ``alert:{id}:fire``,
    ``alert:{id}:resolve`` or ``alert:{id}:repeat:{repeat_no}`` and must be idempotent per key.
    The call runs inside the caller's write transaction: it must not do network I/O.
    """

    async def enqueue(
        self, kind: NotifyKind, alert: Alert, repeat_no: int | None = None
    ) -> None: ...


# ---------------------------------------------------------------------------
# Policy and the pure state machine
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class LifecyclePolicy:
    """Timing of the lifecycle (design 9.4): the repeat period and the cooldown, in seconds."""

    repeat_interval_s: int = 2 * 3600
    cooldown_s: int = 30 * 60

    def __post_init__(self) -> None:
        for name in ("repeat_interval_s", "cooldown_s"):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int) or value < 1:
                raise ValueError(f"{name} must be a positive integer, got {value!r}")


DEFAULT_POLICY: Final = LifecyclePolicy()


@dataclass(frozen=True, slots=True)
class LifecycleState:
    """The lifecycle columns of one alert row (see the module docstring for their meaning)."""

    state: AlertState
    severity: AlertSeverity
    first_at: int
    last_at: int
    fired_at: int | None = None
    resolved_at: int | None = None
    ok_streak: int = 0
    transitions: int = 0
    last_notified_at: int | None = None
    notify_count: int = 0
    acked_at: int | None = None
    muted_until: int | None = None


@dataclass(frozen=True, slots=True)
class Message:
    """A message the sink must be asked for; ``repeat_no`` is set for ``repeat`` only."""

    kind: NotifyKind
    repeat_no: int | None = None


@dataclass(frozen=True, slots=True)
class Step:
    """What one evaluation did to one alert.

    ``state`` is the new state of the row (``None``: there is none). ``new_row`` says ``state`` is
    a **new** row (the row that was passed in, a resolved one, stays untouched); ``delete`` says
    the row must be removed; ``refresh`` that its title and details are to be refreshed from the
    finding. ``events`` are the state changes (``opened``, ``fired``, ``reopened``, ``escalated``,
    ``resolved``, ``retired``, ``dropped``) and ``messages`` the notifications due.
    """

    state: LifecycleState | None
    new_row: bool = False
    delete: bool = False
    refresh: bool = False
    messages: tuple[Message, ...] = ()
    events: tuple[str, ...] = ()


def _muted(state: LifecycleState, now: int) -> bool:
    return state.muted_until is not None and state.muted_until > now


def _announce(
    state: LifecycleState,
    *,
    escalated: bool,
    now: int,
    policy: LifecyclePolicy,
    notify: bool,
) -> tuple[LifecycleState, tuple[Message, ...]]:
    """The message due for a firing alert whose condition is met right now (at most one)."""
    if not notify or _muted(state, now):
        return state, ()
    if state.notify_count == 0:  # never announced: the fire message (maybe a late one)
        if (
            not escalated
            and state.last_notified_at is not None
            and now - state.last_notified_at < policy.cooldown_s
        ):
            return state, ()  # withheld: the admin was told about this subject a moment ago
        return replace(state, notify_count=1, last_notified_at=now), (Message("fire"),)
    if escalated:
        message = Message("repeat", state.notify_count)
        return replace(state, notify_count=state.notify_count + 1, last_notified_at=now), (message,)
    if (
        state.severity is AlertSeverity.CRITICAL
        and state.acked_at is None
        and state.last_notified_at is not None
        and now - state.last_notified_at >= policy.repeat_interval_s
    ):
        message = Message("repeat", state.notify_count)
        return replace(state, notify_count=state.notify_count + 1, last_notified_at=now), (message,)
    return state, ()


def _resolution_announced(state: LifecycleState) -> bool:
    """True if the resolve message of this resolved row went out.

    The message is stamped with the resolution time (``last_notified_at`` = ``resolved_at``);
    a silent resolution leaves the time of the last fire or repeat message, which is older.
    """
    return (
        state.resolved_at is not None
        and state.last_notified_at is not None
        and state.last_notified_at >= state.resolved_at
    )


def _open(
    finding: Finding, now: int, policy: LifecyclePolicy, notify: bool, anchor: int | None
) -> Step:
    """A new row for a new episode; ``anchor`` is the time of the last message about the subject."""
    opened = LifecycleState(
        state=AlertState.PENDING,
        severity=finding.severity,
        first_at=now,
        last_at=now,
        last_notified_at=anchor,
    )
    if finding.pending_for_s > 0:
        return Step(opened, new_row=True, refresh=True, events=("opened",))
    firing = replace(opened, state=AlertState.FIRING, fired_at=now, transitions=1)
    firing, messages = _announce(firing, escalated=False, now=now, policy=policy, notify=notify)
    return Step(firing, new_row=True, refresh=True, messages=messages, events=("fired",))


def _met(
    current: LifecycleState | None,
    finding: Finding,
    now: int,
    policy: LifecyclePolicy,
    notify: bool,
) -> Step:
    severity = finding.severity
    if current is not None and current.state is AlertState.RESOLVED:
        resolved_at = current.last_at if current.resolved_at is None else current.resolved_at
        if now - resolved_at >= policy.cooldown_s:
            current = None  # quiet long enough: a new episode, a new row
        elif _resolution_announced(current) or finding.pending_for_s > 0:
            # Inside the cooldown, but the admin was told "resolved" (that message belongs to the
            # old row and is spent), or the finding wants its observation window again: a new
            # row, whose fire message waits until a cooldown has passed since the last message.
            # A higher severity than the resolved row had is news and is not held back.
            news = severity_rank(severity) > severity_rank(current.severity)
            return _open(finding, now, policy, notify, None if news else current.last_notified_at)

    if current is None:
        return _open(finding, now, policy, notify, None)

    if current.state is AlertState.PENDING:
        pending = replace(current, severity=severity, last_at=now, ok_streak=0)
        if now - current.first_at < finding.pending_for_s:
            return Step(pending, refresh=True)
        firing = replace(
            pending, state=AlertState.FIRING, fired_at=now, transitions=current.transitions + 1
        )
        firing, messages = _announce(firing, escalated=False, now=now, policy=policy, notify=notify)
        return Step(firing, refresh=True, messages=messages, events=("fired",))

    if (
        current.state is AlertState.FIRING
        and severity_rank(severity) < severity_rank(current.severity)
        and current.last_notified_at is not None
        and now - current.last_notified_at < min(policy.cooldown_s, policy.repeat_interval_s)
    ):
        # A value hovering around a severity threshold (a skew of 59/61 s) must not announce
        # every upward crossing: the row keeps the severity the admin was last told for one
        # cooldown after the latest message, then follows the finding down.
        severity = current.severity
    escalated = severity_rank(severity) > severity_rank(current.severity)
    events: tuple[str, ...] = ()
    if current.state is AlertState.RESOLVED:  # inside the cooldown: reopen the same row
        updated = replace(
            current,
            state=AlertState.FIRING,
            severity=severity,
            last_at=now,
            resolved_at=None,
            ok_streak=0,
            transitions=current.transitions + 1,
        )
        events = ("reopened",)
    else:
        updated = replace(current, severity=severity, last_at=now, ok_streak=0)
        if escalated:
            events = ("escalated",)
    if escalated:
        updated = replace(updated, acked_at=None)  # new information: the ack no longer holds
    updated, messages = _announce(
        updated, escalated=escalated, now=now, policy=policy, notify=notify
    )
    return Step(updated, refresh=True, messages=messages, events=events)


def _clear(current: LifecycleState | None, finding: Finding, now: int, notify: bool) -> Step:
    if current is None or current.state is AlertState.RESOLVED:
        return Step(current)
    if current.state is AlertState.PENDING:
        return Step(None, delete=True, events=("dropped",))
    if now <= current.last_at:  # contradicts the observation of this very instant
        return Step(current)
    streak = current.ok_streak + 1
    if streak < finding.clear_checks or now - current.last_at < finding.clear_after_s:
        return Step(replace(current, ok_streak=streak))
    resolved = replace(
        current,
        state=AlertState.RESOLVED,
        resolved_at=now,
        ok_streak=streak,
        transitions=current.transitions + 1,
    )
    # The resolve message tells the admin the fire message is obsolete: it exists only if a fire
    # message was sent. A row is never reopened after it was sent (see _met), so it is sent once.
    if notify and current.notify_count >= 1 and not _muted(current, now):
        return Step(
            replace(resolved, last_notified_at=now),
            messages=(Message("resolve"),),
            events=("resolved",),
        )
    return Step(resolved, events=("resolved",))


def _undecided(current: LifecycleState | None) -> Step:
    if current is not None and current.state is AlertState.FIRING and current.ok_streak:
        return Step(replace(current, ok_streak=0))
    return Step(current)


def _frozen(current: LifecycleState | None) -> Step:
    if current is not None and current.state is AlertState.PENDING:
        return Step(None, delete=True, events=("dropped",))
    return Step(current)


def _vanished(current: LifecycleState | None, now: int) -> Step:
    if current is None or current.state is AlertState.RESOLVED:
        return Step(current)
    if current.state is AlertState.PENDING:
        return Step(None, delete=True, events=("dropped",))
    retired = replace(
        current,
        state=AlertState.RESOLVED,
        resolved_at=now,
        transitions=current.transitions + 1,
    )
    return Step(retired, events=("retired",))


def step(
    current: LifecycleState | None,
    finding: Finding | None,
    now: int,
    policy: LifecyclePolicy = DEFAULT_POLICY,
    *,
    notify: bool = True,
) -> Step:
    """Advance one ``(rule, subject)`` by one evaluation (pure; see the module docstring).

    ``current`` is the open row, or the most recent resolved row when it resolved less than
    ``policy.cooldown_s`` ago (``None``: nothing to continue from). ``finding`` is ``None`` when
    the rule ran and no longer reports the subject. ``notify=False`` runs the lifecycle without
    messages.
    """
    if finding is not None and finding.suppress is not None:
        return _frozen(current)  # inert: not even an expired mute is touched
    if (
        current is not None
        and current.state is not AlertState.RESOLVED
        and finding is not None
        and now < current.last_at
    ):
        return Step(current)  # an evaluation from the past
    if current is not None and current.muted_until is not None and current.muted_until <= now:
        current = replace(current, muted_until=None)  # un-mute on expiry
    if finding is None:
        return _vanished(current, now)
    if finding.condition_met:
        return _met(current, finding, now, policy, notify)
    if finding.undecided:
        return _undecided(current)
    return _clear(current, finding, now, notify)


# ---------------------------------------------------------------------------
# Persistence
# ---------------------------------------------------------------------------


def _to_state(row: Alert) -> LifecycleState:
    return LifecycleState(
        state=AlertState(row.state),
        severity=AlertSeverity(row.severity),
        first_at=row.first_at,
        last_at=row.last_at,
        fired_at=row.fired_at,
        resolved_at=row.resolved_at,
        ok_streak=row.ok_streak,
        transitions=row.transitions,
        last_notified_at=row.last_notified_at,
        notify_count=row.notify_count,
        acked_at=row.acked_at,
        muted_until=row.muted_until,
    )


def _write_state(row: Alert, state: LifecycleState) -> None:
    row.state = state.state.value
    row.severity = state.severity.value
    row.first_at = state.first_at
    row.last_at = state.last_at
    row.fired_at = state.fired_at
    row.resolved_at = state.resolved_at
    row.ok_streak = state.ok_streak
    row.transitions = state.transitions
    row.last_notified_at = state.last_notified_at
    row.notify_count = state.notify_count
    row.acked_at = state.acked_at
    row.muted_until = state.muted_until


def _details_json(details: Mapping[str, Any]) -> str:
    """Compact JSON of ``details`` with secrets masked (a safety net; rules carry none).

    The order of the keys is kept: the admin messages print the lines in that order.
    """
    return json.dumps(audit.mask_secrets(dict(details)), ensure_ascii=False, separators=(",", ":"))


def _refresh(row: Alert, finding: Finding) -> None:
    row.title = str(audit.mask_secrets(finding.title_ru))
    row.details_json = _details_json(finding.details)


AlertKey = tuple[str, str]


async def _load_open(session: AsyncSession, rules: Collection[str]) -> dict[AlertKey, Alert]:
    rows = await session.scalars(
        select(Alert).where(Alert.rule.in_(sorted(rules)), Alert.state.in_(_OPEN_STATES))
    )
    return {(row.rule, row.subject_key): row for row in rows}


async def _load_recent_resolved(
    session: AsyncSession, rules: Collection[str], now: int, cooldown_s: int
) -> dict[AlertKey, Alert]:
    """The latest resolved row per key that resolved less than ``cooldown_s`` ago."""
    rows = await session.scalars(
        select(Alert)
        .where(
            Alert.rule.in_(sorted(rules)),
            Alert.state == AlertState.RESOLVED.value,
            Alert.resolved_at > now - cooldown_s,
        )
        .order_by(Alert.resolved_at.desc(), Alert.id.desc())
    )
    latest: dict[AlertKey, Alert] = {}
    for row in rows:
        latest.setdefault((row.rule, row.subject_key), row)
    return latest


async def _load_open_row(session: AsyncSession, key: AlertKey) -> Alert | None:
    return await session.scalar(
        select(Alert).where(
            Alert.rule == key[0], Alert.subject_key == key[1], Alert.state.in_(_OPEN_STATES)
        )
    )


def _new_row(key: AlertKey, state: LifecycleState, finding: Finding) -> Alert:
    row = Alert(rule=key[0], subject_key=key[1])
    _write_state(row, state)
    _refresh(row, finding)
    return row


async def _insert(session: AsyncSession, row: Alert) -> bool:
    """Insert ``row`` in a SAVEPOINT; False if the open-alert unique index refused it."""
    try:
        async with session.begin_nested():
            session.add(row)
            await session.flush()
    except IntegrityError as exc:
        if _UNIQUE_FAILED not in str(exc.orig):
            raise
        return False
    return True


def _verdict_weight(finding: Finding) -> tuple[int, int]:
    verdict = 2 if finding.condition_met else 1 if finding.undecided else 0
    return verdict, severity_rank(finding.severity)


def _merge(findings: Iterable[Finding]) -> dict[AlertKey, Finding]:
    """One finding per key. A duplicate is a rule bug: keep the most cautious verdict
    (met over undecided over clear, then the higher severity) rather than crash alerting."""
    merged: dict[AlertKey, Finding] = {}
    for finding in findings:
        key = (finding.rule, finding.subject_key)
        previous = merged.get(key)
        if previous is None or _verdict_weight(finding) > _verdict_weight(previous):
            merged[key] = finding
    return merged


def _check_now(now: object) -> int:
    if isinstance(now, bool) or not isinstance(now, int):
        raise ValueError(f"now must be an integer epoch time, got {now!r}")
    return now


@dataclass(frozen=True, slots=True)
class AlertEvent:
    """A state change of one alert (``event`` as in :attr:`Step.events`)."""

    alert_id: int
    rule: str
    subject_key: str
    event: str
    severity: str


@dataclass(frozen=True, slots=True)
class SentMessage:
    """A message handed to the sink."""

    alert_id: int
    rule: str
    subject_key: str
    kind: NotifyKind
    repeat_no: int | None


@dataclass(frozen=True, slots=True)
class EvaluationReport:
    """What :meth:`AlertManager.evaluate` changed (for logging, metrics and tests)."""

    events: tuple[AlertEvent, ...] = ()
    messages: tuple[SentMessage, ...] = ()

    def count(self, event: str) -> int:
        """How many alerts had this ``event``."""
        return sum(1 for item in self.events if item.event == event)


class AlertManager:
    """Applies findings to the ``alerts`` table and hands due messages to the sink.

    Stateless apart from its two collaborators, so a restarted worker continues exactly where
    the rows say (nothing is announced twice: the rows record what was sent).
    """

    def __init__(self, sink: NotificationSink, policy: LifecyclePolicy = DEFAULT_POLICY) -> None:
        self._sink = sink
        self._policy = policy

    @property
    def policy(self) -> LifecyclePolicy:
        return self._policy

    async def evaluate(
        self,
        session: AsyncSession,
        findings: Iterable[Finding],
        now: int,
        *,
        covered_rules: Collection[str] = (),
    ) -> EvaluationReport:
        """Apply one round of findings at time ``now`` (epoch seconds). The caller commits.

        ``covered_rules`` names the rules that ran in full this round (``RuleRun.covered``): an
        open alert of a covered rule whose subject has no finding is retired (the subject is
        gone). Alerts of other rules that have no finding are not touched.

        Every call is one *check* of each finding in it: a *clear* finding advances
        ``ok_streak`` and a second evaluation of the same facts (the same poll, the same ``now``)
        would count as a second check. A met finding is idempotent, a clear one is not, because
        the table has no column for the time of the last check. The worker must therefore
        evaluate a rule once per new observation of its inputs (``run_rules(..., only=...)``
        for the rules whose inputs just changed), never twice for the same poll.
        """
        _check_now(now)
        merged = _merge(findings)
        covered = frozenset(covered_rules)
        rules = {rule for rule, _ in merged} | covered
        if not rules:
            return EvaluationReport()

        open_rows = await _load_open(session, rules)
        keys = set(merged) | {key for key in open_rows if key[0] in covered}
        want_reopen = {
            key
            for key in keys
            if key not in open_rows
            and (finding := merged.get(key)) is not None
            and finding.condition_met
            and finding.suppress is None
        }
        recent: dict[AlertKey, Alert] = {}
        if want_reopen:
            recent = await _load_recent_resolved(
                session, {rule for rule, _ in want_reopen}, now, self._policy.cooldown_s
            )

        events: list[AlertEvent] = []
        sent: list[SentMessage] = []
        for key in sorted(keys):
            row = open_rows.get(key) or recent.get(key)
            await self._apply(session, key, row, merged.get(key), now, events, sent)
        return EvaluationReport(events=tuple(events), messages=tuple(sent))

    async def _apply(
        self,
        session: AsyncSession,
        key: AlertKey,
        row: Alert | None,
        finding: Finding | None,
        now: int,
        events: list[AlertEvent],
        sent: list[SentMessage],
    ) -> None:
        result = step(
            None if row is None else _to_state(row),
            finding,
            now,
            self._policy,
            notify=rule_notifies(key[0]),
        )
        target = row
        if result.delete:
            if row is not None:
                await session.delete(row)
                await session.flush()
                events.append(AlertEvent(row.id, key[0], key[1], "dropped", row.severity))
            return
        if result.new_row:
            if result.state is None or finding is None:
                raise RuntimeError("step() produced a new row without a state or a finding")
            target = _new_row(key, result.state, finding)
            if not await _insert(session, target):
                # Another writer opened the same (rule, subject) first: continue from its row.
                existing = await _load_open_row(session, key)
                if existing is None:
                    raise RuntimeError("alert insert refused but no open alert exists")
                result = step(
                    _to_state(existing),
                    finding,
                    now,
                    self._policy,
                    notify=rule_notifies(key[0]),
                )
                target = existing
                self._write(target, result, finding)
        elif row is not None and result.state is not None:
            self._write(row, result, finding)
        if target is None:
            return
        await session.flush()
        for event in result.events:
            events.append(AlertEvent(target.id, key[0], key[1], event, target.severity))
            log.info("alert %s: rule=%s subject=%s id=%s", event, key[0], key[1], target.id)
        for message in result.messages:
            await self._sink.enqueue(message.kind, target, message.repeat_no)
            sent.append(SentMessage(target.id, key[0], key[1], message.kind, message.repeat_no))

    @staticmethod
    def _write(row: Alert, result: Step, finding: Finding | None) -> None:
        if result.state is not None:
            _write_state(row, result.state)
        if result.refresh and finding is not None:
            _refresh(row, finding)


async def open_alerts(session: AsyncSession) -> list[Alert]:
    """Pending and firing alerts, oldest first (the alert list and the digest)."""
    rows = await session.scalars(
        select(Alert).where(Alert.state.in_(_OPEN_STATES)).order_by(Alert.first_at, Alert.id)
    )
    return list(rows)


# ---------------------------------------------------------------------------
# Admin actions: acknowledge, mute, unmute
# ---------------------------------------------------------------------------


async def _open_alert(session: AsyncSession, alert_id: int) -> Alert:
    if not is_row_id(alert_id):
        raise NotFound("Тревога не найдена")
    alert = await session.get(Alert, alert_id)
    if alert is None:
        raise NotFound("Тревога не найдена")
    if alert.state == AlertState.RESOLVED.value:
        raise Conflict("Тревога уже закрыта")
    return alert


async def ack(session: AsyncSession, alert_id: int, *, actor: str, now: int) -> Alert:
    """Acknowledge an open alert: its repeats stop. Idempotent (the first time is kept).

    ``NotFound`` for an unknown id, ``Conflict`` for a resolved alert. Writes an ``alert.ack``
    audit row the first time. The caller commits.
    """
    _check_now(now)
    alert = await _open_alert(session, alert_id)
    if alert.acked_at is not None:
        return alert
    # The audit row first: a malformed actor must fail before the alert is touched.
    await audit.record(
        session,
        actor=actor,
        action="alert.ack",
        entity_type="alert",
        entity_id=alert.id,
        summary=f"Тревога подтверждена: {alert.title}",
        diff={"rule": alert.rule, "subject": alert.subject_key, "acked_at": now},
        now=now,
    )
    alert.acked_at = now
    await session.flush()
    return alert


async def mute(
    session: AsyncSession, alert_id: int, duration_s: int, *, actor: str, now: int
) -> Alert:
    """Silence an open alert for ``duration_s`` seconds from ``now`` (``MUTE_1H`` / ``MUTE_24H``).

    A new mute replaces an earlier one (a shorter one shortens it). ``ValidationError`` unless
    ``1 <= duration_s <= MAX_MUTE_S``; ``NotFound`` / ``Conflict`` as for :func:`ack`. Writes an
    ``alert.mute`` audit row. The caller commits.
    """
    _check_now(now)
    if isinstance(duration_s, bool) or not isinstance(duration_s, int):
        raise ValidationError("Длительность должна быть целым числом секунд", "duration")
    if not 1 <= duration_s <= MAX_MUTE_S:
        raise ValidationError("Заглушить можно на срок от секунды до 30 суток", "duration")
    alert = await _open_alert(session, alert_id)
    await audit.record(
        session,
        actor=actor,
        action="alert.mute",
        entity_type="alert",
        entity_id=alert.id,
        summary=f"Тревога заглушена: {alert.title}",
        diff={
            "rule": alert.rule,
            "subject": alert.subject_key,
            "duration_s": duration_s,
            "muted_until": now + duration_s,
        },
        now=now,
    )
    alert.muted_until = now + duration_s
    await session.flush()
    return alert


async def unmute(session: AsyncSession, alert_id: int, *, actor: str, now: int) -> Alert:
    """Lift a mute early. Idempotent (no audit row when the alert was not muted)."""
    _check_now(now)
    alert = await _open_alert(session, alert_id)
    if alert.muted_until is None:
        return alert
    await audit.record(
        session,
        actor=actor,
        action="alert.unmute",
        entity_type="alert",
        entity_id=alert.id,
        summary=f"Заглушение снято: {alert.title}",
        diff={"rule": alert.rule, "subject": alert.subject_key},
        now=now,
    )
    alert.muted_until = None
    await session.flush()
    return alert


async def expire_mutes(session: AsyncSession, now: int) -> int:
    """Clear every mute that has run out (``muted_until <= now``); returns how many were cleared.

    ``AlertManager.evaluate`` does this for the alerts it touches; the worker may call this
    on a timer so that a mute shown in the UI never outlives its end. No audit row: it is
    housekeeping, the mute itself was audited.
    """
    _check_now(now)
    result = await session.execute(
        update(Alert)
        .where(Alert.muted_until.is_not(None), Alert.muted_until <= now)
        .values(muted_until=None)
    )
    await session.flush()
    return result.rowcount if isinstance(result, CursorResult) else 0
