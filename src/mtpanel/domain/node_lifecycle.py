"""Node lifecycle for observation: start, pause and resume polling (design 1.3, 4.3, 9.4, 12.2).

A node is registered as ``status='new'`` and stays that way: the pollers only touch ``active`` and
``error`` nodes (:data:`mtpanel.worker.observe.POLLABLE_STATUSES`). This module is the one place
that moves a node in and out of observation. It changes **panel state only**; it never talks to
the node and never writes anything to it.

Actions and the status table
----------------------------
``start``
    ``new`` -> ``active``; ``paused`` -> ``active``; ``active`` and ``error``: no-op;
    ``provisioning`` and ``removed``: refused.
``pause``
    ``active`` and ``error`` -> ``paused``; ``paused``: no-op; ``new``, ``provisioning`` and
    ``removed``: refused.
``resume``
    ``paused`` -> ``active``; ``active`` and ``error``: no-op; ``new``, ``provisioning`` and
    ``removed``: refused.
``retire``
    ``new``, ``active``, ``error`` and ``paused`` -> ``removed`` (panel only, see below);
    ``removed``: no-op; ``provisioning``: refused.
``restore``
    ``removed`` -> ``paused`` (never straight to observing: use ``resume`` afterwards); any other
    status: refused.

* **No-op** means the node is already where the action would put it: nothing is written (no audit
  row, ``updated_at`` stays) and the result says ``changed=False``. This keeps a double click or
  two racing requests harmless: exactly one of them changes the node. ``error`` counts as
  observing (the poller keeps polling a failing node, design 9.4); a node that is not paused has
  nothing to resume.
* **Refused** raises :class:`TransitionRefused` (a :class:`~mtpanel.domain.errors.Conflict`, UI 409)
  with a Russian :attr:`~mtpanel.domain.errors.DomainError.message` and an English
  :attr:`LifecycleError.message_en` for the command line.
* ``start`` needs an API address (``awg_ip`` that parses as an address, ``api_port`` in 1..65535,
  :class:`NoApiAddress`). It does **not** need ``api_auth``: shadow mode (design 12.2) runs
  against nodes whose API has no ``auth_header``. It also sets ``mode='observe'`` (a ``managed``
  node that is started again goes back to observing, the safe direction); this module never
  switches a node to ``managed`` (that is ``set_mode`` of M3). ``start`` on a ``paused`` node is
  accepted and behaves like ``resume`` plus the mode rule; the UI offers ``resume`` there.
* ``pause`` stops **polling and alerting** (the alert engine suppresses ``paused`` nodes). In M2
  that is all it does: telemt itself keeps running and keeps serving users (stopping it is a
  provisioning job of M6). The audit summary says so. ``paused_at`` is set to now.
* ``resume`` (and ``start`` from ``paused``) makes the node ``active``, clears ``paused_at``,
  resets ``fast_fail_streak`` to 0 and ``last_poll_error`` to ``NULL`` so that the old failure
  streak of a long pause cannot flip the node to ``error`` or alarm on the first poll.

Every function takes the session first, keyword-only ``actor`` (and an optional ``clock``), never
commits (the caller owns :func:`~mtpanel.db.engine.write_tx`, whose ``BEGIN IMMEDIATE`` makes two
racing callers take turns) and writes exactly one audit row per **change** (``node.observe_start``,
``node.observe_pause``, ``node.observe_resume``, ``node.api_auth_clear``). Audit rows record the
status change and never a credential.

``retire`` / ``restore`` (release 2026-12-18)
    ``retire`` takes a node out of the panel for good: ``status='removed'`` (the same state the M6
    removal job reaches, so every reader that already skips ``removed`` skips it). It is a
    **panel-only** transition: it never talks to the node and telemt keeps running there. It is
    refused while a live entry point (``retired_at IS NULL``) still belongs to the node, and while
    a ``queued``/``running`` job of the node exists. ``paused_at`` is kept (set to now when empty),
    ``sync_paused`` and the ``node_user_state`` rows (history) stay. Open alerts of the node are
    **not** closed here: the alert engine retires them silently (pending deleted, firing resolved
    without a message) on its next pass, because the node is then absent from its rule input (see
    ``domain.alerts``); no "resolved" message is sent. A retired node frees its name and AWG
    address (migration 0009: uniqueness only among live nodes). ``restore`` brings it back as
    ``paused`` and is refused when a live node took the name or the AWG address meanwhile (or, for
    ``127.0.0.1``, the loopback slot); entry points that were retired stay retired. Refusals of
    both are :class:`RetireRefused` (exit status 2 in the CLI). Audit: ``node.retire``,
    ``node.restore`` with ``{status: {from, to}}``.

Also here, because the command line and the UI both need them: :func:`describe_transitions` (which
buttons to show), :func:`resolve_node` (a node by name or numeric id) and :func:`clear_api_auth`
(``domain.nodes`` can store and rotate the credential but not remove it).
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from enum import StrEnum
from typing import Any, Final

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import defer

from mtpanel.db.enums import JobStatus, NodeMode, NodeStatus
from mtpanel.db.models import EntryPoint, Job, Node
from mtpanel.domain import audit
from mtpanel.domain import nodes as nodes_domain
from mtpanel.domain.errors import Conflict, NotFound, is_row_id, now_ts
from mtpanel.domain.nodes import NodeRow
from mtpanel.timeutil import Clock

__all__ = [
    "AmbiguousNodeRef",
    "Decision",
    "DecisionKind",
    "LifecycleAction",
    "LifecycleError",
    "LifecycleResult",
    "NoApiAddress",
    "RetireRefused",
    "TransitionRefused",
    "Transitions",
    "clear_api_auth",
    "describe_transitions",
    "ensure_live",
    "pause_observing",
    "plan_transition",
    "resolve_node",
    "restore_node",
    "resume_observing",
    "retire_node",
    "start_observing",
]

_NOT_FOUND: Final = "Нода не найдена"
_MAX_REF_DIGITS: Final = 18


class LifecycleAction(StrEnum):
    """What the admin asks for."""

    START = "start"
    PAUSE = "pause"
    RESUME = "resume"
    RETIRE = "retire"
    RESTORE = "restore"


class DecisionKind(StrEnum):
    """What :func:`plan_transition` says about a ``(status, action)`` pair."""

    CHANGE = "change"
    NOOP = "noop"
    REFUSE = "refuse"


@dataclass(frozen=True, slots=True)
class Decision:
    """The outcome of a pair: ``to_status`` for a change, the two messages for a refusal."""

    kind: DecisionKind
    to_status: str | None = None
    message: str = ""
    message_en: str = ""


class LifecycleError(Conflict):
    """A lifecycle request that cannot be carried out; adds an English text for the CLI."""

    def __init__(self, message: str, message_en: str, field: str | None = None) -> None:
        super().__init__(message, field)
        self.message_en: str = message_en


class TransitionRefused(LifecycleError):
    """The action is not allowed in the node's current status."""

    def __init__(self, message: str, message_en: str, *, status: str, action: str) -> None:
        super().__init__(message, message_en)
        self.status: str = status
        self.action: str = action


class RetireRefused(TransitionRefused):
    """``retire`` / ``restore`` cannot be carried out (live entry points, running job, name taken).

    A subclass of :class:`TransitionRefused` so the web layer shows it like any refusal; the command
    line maps it to exit status 2 (the brief: nothing was changed, fix the cause first).
    """


class NoApiAddress(LifecycleError):
    """The node has no usable API address, so there is nothing to poll."""

    def __init__(self) -> None:
        super().__init__(
            "У ноды не задан адрес API (адрес AWG и порт API): наблюдать нечего",
            "the node has no usable API address (AWG address and API port)",
            "awg_ip",
        )


class AmbiguousNodeRef(LifecycleError):
    """A reference such as ``12`` names one node by id and another by name."""

    def __init__(self, ref: str, candidates: tuple[tuple[int, str], ...]) -> None:
        listing = ", ".join(f"id {node_id} ({name})" for node_id, name in candidates)
        super().__init__(
            f"«{ref}» подходит сразу к нескольким нодам",
            f"{ref!r} is ambiguous, it matches {listing}; write id:{ref} or name:{ref}",
        )
        self.ref: str = ref
        self.candidates: tuple[tuple[int, str], ...] = candidates


@dataclass(frozen=True, slots=True)
class LifecycleResult:
    """What an action did: the node after it, and whether anything changed."""

    node: NodeRow
    changed: bool
    previous_status: str
    action: LifecycleAction


@dataclass(frozen=True, slots=True)
class Transitions:
    """What the UI shows for a status: the words and the buttons that make sense."""

    status: str
    label: str
    tone: str
    hint: str
    can_start: bool
    can_pause: bool
    can_resume: bool
    can_retire: bool = False
    can_restore: bool = False


# ---------------------------------------------------------------------------
# The status table (pure)
# ---------------------------------------------------------------------------

_OBSERVING: Final = frozenset({NodeStatus.ACTIVE.value, NodeStatus.ERROR.value})
_KNOWN: Final = frozenset(member.value for member in NodeStatus)
_RETIRABLE: Final = frozenset(
    {
        NodeStatus.NEW.value,
        NodeStatus.ACTIVE.value,
        NodeStatus.ERROR.value,
        NodeStatus.PAUSED.value,
    }
)

_REMOVED: Final = Decision(
    DecisionKind.REFUSE,
    message="Нода удалена из реестра",
    message_en="the node was removed from the registry",
)
_PROVISIONING: Final = Decision(
    DecisionKind.REFUSE,
    message="Идёт установка ноды: дождитесь её окончания",
    message_en="the node is being provisioned; wait until that finishes",
)
_UNKNOWN: Final = Decision(
    DecisionKind.REFUSE,
    message="Неизвестное состояние ноды",
    message_en="the node is in an unknown state",
)
_NEVER_STARTED: Final = Decision(
    DecisionKind.REFUSE,
    message="Нода ещё не наблюдается: сначала начните наблюдение",
    message_en="the node is not being observed yet; start observing first",
)
_NOOP: Final = Decision(DecisionKind.NOOP)


def plan_transition(status: str, action: LifecycleAction) -> Decision:
    """The outcome of ``action`` on a node in ``status`` (the table of the module docstring).

    Only the three observation actions are planned here; ``retire`` / ``restore`` have their own
    functions (:func:`retire_node`, :func:`restore_node`).
    """
    if action not in (LifecycleAction.START, LifecycleAction.PAUSE, LifecycleAction.RESUME):
        raise ValueError(f"plan_transition does not plan {action.value!r}")
    if status == NodeStatus.REMOVED.value:
        return _REMOVED
    if status == NodeStatus.PROVISIONING.value:
        return _PROVISIONING
    if status not in _KNOWN:
        return _UNKNOWN
    if action is LifecycleAction.START:
        if status in _OBSERVING:
            return _NOOP
        return Decision(DecisionKind.CHANGE, NodeStatus.ACTIVE.value)  # new, paused
    if action is LifecycleAction.PAUSE:
        if status in _OBSERVING:
            return Decision(DecisionKind.CHANGE, NodeStatus.PAUSED.value)
        if status == NodeStatus.PAUSED.value:
            return _NOOP
        return _NEVER_STARTED  # new
    # resume
    if status == NodeStatus.PAUSED.value:
        return Decision(DecisionKind.CHANGE, NodeStatus.ACTIVE.value)
    if status in _OBSERVING:
        return _NOOP
    return _NEVER_STARTED  # new


#: status -> (label, tone, hint, offered actions). Offered = what the card shows as buttons.
_VIEW: Final[dict[str, tuple[str, str, str, tuple[LifecycleAction, ...]]]] = {
    NodeStatus.NEW.value: (
        "не наблюдается",
        "secondary",
        "Нода добавлена, но панель её пока не опрашивает. После начала наблюдения воркер "
        "каждую минуту читает с ноды состояние, устройства и трафик.",
        (LifecycleAction.START,),
    ),
    NodeStatus.ACTIVE.value: (
        "наблюдается",
        "success",
        "Воркер опрашивает ноду каждую минуту: читает пользователей, устройства и трафик.",
        (LifecycleAction.PAUSE,),
    ),
    NodeStatus.ERROR.value: (
        "наблюдается, нода не отвечает",
        "danger",
        "Воркер продолжает опрашивать ноду, но последние опросы не удались. Подробности "
        "в разделе «Состояние».",
        (LifecycleAction.PAUSE,),
    ),
    NodeStatus.PAUSED.value: (
        "опрос приостановлен",
        "warning",
        "Воркер не опрашивает ноду и не шлёт по ней оповещений. Сама нода работает как "
        "работала. Возобновите опрос, когда будете готовы.",
        (LifecycleAction.RESUME,),
    ),
    NodeStatus.PROVISIONING.value: (
        "идёт установка",
        "info",
        "Наблюдение станет доступно, когда установка закончится.",
        (),
    ),
    NodeStatus.REMOVED.value: ("удалена из реестра", "dark", "", ()),
}
_UNKNOWN_VIEW: Final = ("состояние неизвестно", "secondary", "", ())


def describe_transitions(status: str) -> Transitions:
    """The state in words and which of the three buttons to offer for a node in ``status``.

    A button is offered only when its action would change the node (``start`` for ``new``,
    ``pause`` for ``active``/``error``, ``resume`` for ``paused``); a ``removed`` or
    ``provisioning`` node gets none. ``start`` on a ``paused`` node works (see the module
    docstring) but is not offered: ``resume`` is the button there.
    """
    label, tone, hint, offered = _VIEW.get(status, _UNKNOWN_VIEW)
    return Transitions(
        status=status,
        label=label,
        tone=tone,
        hint=hint,
        can_start=LifecycleAction.START in offered,
        can_pause=LifecycleAction.PAUSE in offered,
        can_resume=LifecycleAction.RESUME in offered,
        can_retire=status in _RETIRABLE,
        can_restore=status == NodeStatus.REMOVED.value,
    )


# ---------------------------------------------------------------------------
# Loading
# ---------------------------------------------------------------------------


async def _load(session: AsyncSession, node_id: int) -> Node:
    """The node, re-read from the database (never a stale identity-map copy)."""
    node: Node | None = None
    if is_row_id(node_id):
        stmt = (
            select(Node)
            .where(Node.id == node_id)
            .options(defer(Node.facts_json))
            .execution_options(populate_existing=True)
        )
        node = (await session.execute(stmt)).scalar_one_or_none()
    if node is None:
        raise NotFound(_NOT_FOUND)
    return node


def _check_api_address(node: Node) -> None:
    """:class:`NoApiAddress` unless ``awg_ip`` is an address and ``api_port`` a valid port."""
    port = node.api_port
    if not isinstance(port, int) or not 1 <= port <= 65535:  # SQLite may hold any type
        raise NoApiAddress
    try:
        ip = ipaddress.ip_address(node.awg_ip.strip())
    except (ValueError, AttributeError):
        raise NoApiAddress from None
    if ip.is_unspecified:
        raise NoApiAddress


# ---------------------------------------------------------------------------
# The three actions
# ---------------------------------------------------------------------------


_AUDIT: Final[dict[LifecycleAction, tuple[str, str]]] = {
    LifecycleAction.START: ("node.observe_start", "Начато наблюдение за нодой {name}"),
    LifecycleAction.PAUSE: (
        "node.observe_pause",
        "Опрос ноды {name} приостановлен: остановлены только опрос и оповещения, "
        "сам telemt продолжает работать",
    ),
    LifecycleAction.RESUME: ("node.observe_resume", "Опрос ноды {name} возобновлён"),
}


async def _apply(
    session: AsyncSession,
    node_id: int,
    action: LifecycleAction,
    *,
    actor: str,
    clock: Clock | None,
) -> LifecycleResult:
    node = await _load(session, node_id)
    before = node.status
    decision = plan_transition(before, action)
    if decision.kind is DecisionKind.REFUSE:
        raise TransitionRefused(
            decision.message, decision.message_en, status=before, action=action.value
        )
    if decision.kind is DecisionKind.NOOP or decision.to_status is None:
        return LifecycleResult(await nodes_domain.get_node(session, node.id), False, before, action)

    target = decision.to_status
    now = now_ts(clock)
    diff: dict[str, Any] = {"status": {"from": before, "to": target}}
    if target == NodeStatus.ACTIVE.value:
        _check_api_address(node)
        if node.paused_at is not None:
            diff["paused_at"] = {"from": node.paused_at, "to": None}
            node.paused_at = None
        if node.fast_fail_streak:
            diff["fast_fail_streak"] = {"from": node.fast_fail_streak, "to": 0}
            node.fast_fail_streak = 0
        if node.last_poll_error is not None:
            diff["last_poll_error"] = "cleared"  # the text itself stays out of the audit log
            node.last_poll_error = None
        if action is LifecycleAction.START and node.mode != NodeMode.OBSERVE.value:
            diff["mode"] = {"from": node.mode, "to": NodeMode.OBSERVE.value}
            node.mode = NodeMode.OBSERVE.value
    else:  # paused
        diff["paused_at"] = {"from": node.paused_at, "to": now}
        diff["effect"] = "polling_and_alerts_only"
        node.paused_at = now
    node.status = target
    node.updated_at = now
    await session.flush()

    if target == NodeStatus.PAUSED.value:
        verb, summary = _AUDIT[LifecycleAction.PAUSE]
    elif action is LifecycleAction.RESUME or before == NodeStatus.PAUSED.value:
        verb, summary = _AUDIT[LifecycleAction.RESUME]  # also: start of a paused node
    else:
        verb, summary = _AUDIT[LifecycleAction.START]
    await audit.record(
        session,
        actor=actor,
        action=verb,
        entity_type="node",
        entity_id=node.id,
        summary=summary.format(name=node.name),
        diff=diff,
        now=now,
    )
    return LifecycleResult(await nodes_domain.get_node(session, node.id), True, before, action)


async def start_observing(
    session: AsyncSession, node_id: int, *, actor: str, clock: Clock | None = None
) -> LifecycleResult:
    """``new`` (or ``paused``) -> ``active``; idempotent for a node that is already observed.

    See the module docstring for the rules (API address required, ``api_auth`` not required,
    ``mode`` forced to ``observe``). :class:`NotFound`, :class:`TransitionRefused` (``removed``,
    ``provisioning``) and :class:`NoApiAddress` are the failures; the caller commits.
    """
    return await _apply(session, node_id, LifecycleAction.START, actor=actor, clock=clock)


async def pause_observing(
    session: AsyncSession, node_id: int, *, actor: str, clock: Clock | None = None
) -> LifecycleResult:
    """``active``/``error`` -> ``paused`` with ``paused_at`` = now.

    In M2 this stops polling and alerting only; it does not stop telemt (M6). A node that is
    already paused is a no-op; ``new`` is refused (it was never observed).
    """
    return await _apply(session, node_id, LifecycleAction.PAUSE, actor=actor, clock=clock)


async def resume_observing(
    session: AsyncSession, node_id: int, *, actor: str, clock: Clock | None = None
) -> LifecycleResult:
    """``paused`` -> ``active``; clears ``paused_at``, ``fast_fail_streak`` and ``last_poll_error``.

    A node that is not paused is a no-op if it is observed (``active``/``error``) and refused if
    it is ``new``.
    """
    return await _apply(session, node_id, LifecycleAction.RESUME, actor=actor, clock=clock)


# ---------------------------------------------------------------------------
# retire / restore (panel only)
# ---------------------------------------------------------------------------

_ACTIVE_JOBS: Final = (JobStatus.QUEUED.value, JobStatus.RUNNING.value)
_MAX_LISTED: Final = 10


def _entry_label(entry: EntryPoint) -> str:
    return f"id {entry.id}, {entry.label}, {entry.host}:{entry.port}"


async def retire_node(
    session: AsyncSession, node_id: int, *, actor: str, clock: Clock | None = None
) -> LifecycleResult:
    """``new``/``active``/``error``/``paused`` -> ``removed``; panel only (see module docstring).

    ``removed`` is a no-op (``changed=False``, no audit row). Refused with :class:`RetireRefused`
    for ``provisioning``, while a live entry point of the node exists (listed in the message) and
    while a ``queued``/``running`` job of the node exists. The caller commits.
    """
    node = await _load(session, node_id)
    before = node.status
    if before == NodeStatus.REMOVED.value:
        return LifecycleResult(
            await nodes_domain.get_node(session, node.id), False, before, LifecycleAction.RETIRE
        )
    if before == NodeStatus.PROVISIONING.value:
        raise RetireRefused(
            _PROVISIONING.message,
            _PROVISIONING.message_en,
            status=before,
            action=LifecycleAction.RETIRE.value,
        )
    if before not in _RETIRABLE:
        raise RetireRefused(
            _UNKNOWN.message,
            _UNKNOWN.message_en,
            status=before,
            action=LifecycleAction.RETIRE.value,
        )

    entries = (
        (
            await session.execute(
                select(EntryPoint)
                .where(EntryPoint.node_id == node.id, EntryPoint.retired_at.is_(None))
                .order_by(EntryPoint.id)
            )
        )
        .scalars()
        .all()
    )
    if entries:
        listing = "; ".join(_entry_label(e) for e in entries[:_MAX_LISTED])
        if len(entries) > _MAX_LISTED:
            listing += f"; ... (+{len(entries) - _MAX_LISTED})"
        raise RetireRefused(
            f"У ноды есть действующие точки входа: {listing}. Сначала выведите их из обращения",
            f"the node still has live entry points ({listing}); retire them first",
            status=before,
            action=LifecycleAction.RETIRE.value,
        )
    jobs = (
        await session.scalar(
            select(func.count())
            .select_from(Job)
            .where(Job.node_id == node.id, Job.status.in_(_ACTIVE_JOBS))
        )
        or 0
    )
    if jobs:
        raise RetireRefused(
            f"У ноды есть незавершённые задачи ({jobs}): дождитесь их окончания или отмените",
            f"the node has {jobs} queued or running job(s); wait for them or cancel them",
            status=before,
            action=LifecycleAction.RETIRE.value,
        )

    now = now_ts(clock)
    node.status = NodeStatus.REMOVED.value
    if node.paused_at is None:
        node.paused_at = now
    node.updated_at = now
    await session.flush()
    await audit.record(
        session,
        actor=actor,
        action="node.retire",
        entity_type="node",
        entity_id=node.id,
        summary=(
            f"Нода {node.name} выведена из эксплуатации "
            "(только в панели; на самом сервере ничего не менялось)"
        ),
        diff={"status": {"from": before, "to": NodeStatus.REMOVED.value}},
        now=now,
    )
    return LifecycleResult(
        await nodes_domain.get_node(session, node.id), True, before, LifecycleAction.RETIRE
    )


async def restore_node(
    session: AsyncSession, node_id: int, *, actor: str, clock: Clock | None = None
) -> LifecycleResult:
    """``removed`` -> ``paused``: the node is back in the registry but not observed.

    Any other status is refused (:class:`RetireRefused`, «нода не выведена из эксплуатации»), and so
    is a restore while another live node uses the same name or AWG address (or the loopback slot).
    Retired entry points stay retired. Use ``resume`` afterwards to observe the node again.
    """
    node = await _load(session, node_id)
    before = node.status
    action = LifecycleAction.RESTORE.value
    if before != NodeStatus.REMOVED.value:
        raise RetireRefused(
            "Нода не выведена из эксплуатации",
            "the node is not retired",
            status=before,
            action=action,
        )
    for column, value, text_ru, text_en in (
        (Node.name, node.name, "Нода с таким именем уже есть", "a live node already has the name"),
        (
            Node.awg_ip,
            node.awg_ip,
            "Этот адрес AWG уже занят другой нодой",
            "a live node already uses the AWG address",
        ),
    ):
        clash = await session.scalar(
            select(Node.name).where(
                column == value, Node.id != node.id, Node.status != NodeStatus.REMOVED.value
            )
        )
        if clash is not None:
            raise RetireRefused(
                f"{text_ru}: {value}", f"{text_en} {value!r}", status=before, action=action
            )

    now = now_ts(clock)
    node.status = NodeStatus.PAUSED.value
    if node.paused_at is None:
        node.paused_at = now
    node.updated_at = now
    await session.flush()
    await audit.record(
        session,
        actor=actor,
        action="node.restore",
        entity_type="node",
        entity_id=node.id,
        summary=(
            f"Нода {node.name} возвращена в панель (приостановлена: возобновите опрос, "
            "когда будете готовы)"
        ),
        diff={"status": {"from": before, "to": NodeStatus.PAUSED.value}},
        now=now,
    )
    return LifecycleResult(
        await nodes_domain.get_node(session, node.id), True, before, LifecycleAction.RESTORE
    )


# ---------------------------------------------------------------------------
# Helpers for the command line
# ---------------------------------------------------------------------------


async def resolve_node(session: AsyncSession, ref: str) -> NodeRow:
    """The node a command-line reference names: a name, a numeric id, ``id:N`` or ``name:X``.

    A reference made of digits can be both an id and (names are slugs, digits are allowed) the name
    of another node: that is :class:`AmbiguousNodeRef`, and ``id:12`` / ``name:12`` settle it. An
    unknown reference is :class:`NotFound`. ``removed`` nodes are found too (their actions are
    refused later with a clear message).
    """
    text = ref.strip() if isinstance(ref, str) else ""
    by_id: NodeRow | None = None
    by_name: NodeRow | None = None
    if text.startswith("id:"):
        by_id = await _by_id(session, text[3:])
    elif text.startswith("name:"):
        by_name = await nodes_domain.get_node_by_name(session, text[5:])
    else:
        by_name = await nodes_domain.get_node_by_name(session, text) if text else None
        by_id = await _by_id(session, text)
    if by_id is not None and by_name is not None and by_id.id != by_name.id:
        raise AmbiguousNodeRef(text, ((by_id.id, by_id.name), (by_name.id, by_name.name)))
    found = by_id or by_name
    if found is None:
        raise NotFound(_NOT_FOUND)
    return found


async def _by_id(session: AsyncSession, digits: str) -> NodeRow | None:
    if not digits.isascii() or not digits.isdigit() or len(digits) > _MAX_REF_DIGITS:
        return None
    try:
        return await nodes_domain.get_node(session, int(digits))
    except NotFound:
        return None


def ensure_live(status: str, action: str) -> None:
    """:class:`TransitionRefused` (English text for the CLI included) for a ``removed`` node.

    For callers that change something other than the status (the API key) and want the same
    refusal the lifecycle actions give.
    """
    if status == NodeStatus.REMOVED.value:
        raise TransitionRefused(_REMOVED.message, _REMOVED.message_en, status=status, action=action)


async def clear_api_auth(
    session: AsyncSession, node_id: int, *, actor: str, clock: Clock | None = None
) -> NodeRow:
    """Remove the node's API credential (current and previous); the caller commits.

    The node is then polled without an ``Authorization`` header, as in shadow mode (design 12.2).
    A node without a stored credential is a no-op (no audit row). A ``removed`` node is a
    :class:`~mtpanel.domain.errors.Conflict`. The audit row says that the credential was removed,
    never what it was.
    """
    node = await _load(session, node_id)
    ensure_live(node.status, "clear-api-auth")
    if node.api_auth_enc is None and node.api_auth_prev_enc is None:
        return await nodes_domain.get_node(session, node.id)
    had_previous = node.api_auth_prev_enc is not None
    now = now_ts(clock)
    node.api_auth_enc = None
    node.api_auth_prev_enc = None
    node.updated_at = now
    await session.flush()
    await audit.record(
        session,
        actor=actor,
        action="node.api_auth_clear",
        entity_type="node",
        entity_id=node.id,
        summary=f"Удалён ключ API ноды {node.name}",
        diff={"credential": "cleared", "previous_cleared": had_previous},
        now=now,
    )
    return await nodes_domain.get_node(session, node.id)
