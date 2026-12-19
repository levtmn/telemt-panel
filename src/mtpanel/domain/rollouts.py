"""Rollouts: a staged telemt upgrade across the nodes, one node at a time (design 10.4 "Rollout").

A rollout row says "move these nodes, in this order, from ``from_version`` to ``to_version``".
``settings.telemt.pinned_version`` is **not** touched until the last node succeeded, so a node
installed in the meantime gets the old version and a halted rollout leaves the fleet pinned where
it was. Only one rollout can be active (``running`` or ``halted``): the partial unique index
``ux_rollout_active`` of the schema decides, and :func:`create_rollout` turns its violation into a
:class:`~mtpanel.domain.errors.Conflict`.

How it runs
-----------
There is exactly one ``node.upgrade`` job in flight per rollout: the one of the node at
``current_idx``. When that job finishes the node's checks and its canary wait, its handler calls
:func:`advance`, which moves ``current_idx`` and queues the next node's job (or completes the
rollout and pins ``to_version``). When it fails, the handler brings the node back to the old
version and calls :func:`halt`: the rollout becomes ``halted`` with a reason, an alert fires and
nothing else is touched (the later nodes have no job yet).

State machine (:data:`TRANSITIONS`)::

    running -- halt ------> halted      (a node failed; it was already rolled back)
    running -- complete --> succeeded   (all nodes done; pinned_version = to_version)
    halted  -- retry -----> running     (a new job for the failed node)
    running/halted -- rollback --> rolled_back   (nodes done so far go back to from_version)
    running/halted -- cancel ----> cancelled     (nothing moves; done nodes stay on to_version)

``rollback`` and ``cancel`` refuse while a node job is running (it would be cut in the middle of
an ``activate``); a queued one is cancelled. ``succeeded``, ``rolled_back`` and ``cancelled`` are
terminal. A rollout never starts inside the 23:30-00:30 MSK window: ``not_before`` is the end of
the window and the first job waits for it (the job claim also holds back every node job there).

Every function takes the session first and never commits. Alerts use the normal alert engine
(rule ``rollout_halted``, subject ``node:<id>``), resolved again when the admin retries, rolls
back or cancels.
"""

from __future__ import annotations

import json
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import timedelta
from enum import StrEnum
from typing import Any, Final

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from mtpanel.db.enums import AlertSeverity, JobKind, NodeLayout, NodeStatus, RolloutState
from mtpanel.db.models import Job, Node, Rollout, TelemtRelease
from mtpanel.domain import audit, node_ops
from mtpanel.domain import jobs as jobs_domain
from mtpanel.domain.alerts import AlertManager
from mtpanel.domain.alerts_rules import Finding
from mtpanel.domain.errors import Conflict, NotFound, ValidationError, is_row_id
from mtpanel.domain.outbox import AdminRecipients, AlertSink
from mtpanel.timeutil import msk_dt

__all__ = [
    "KNOWN_ARCHES",
    "RULE_RELEASE_HASH_CHANGED",
    "RULE_ROLLOUT_HALTED",
    "TRANSITIONS",
    "NodeProgress",
    "RolloutAction",
    "RolloutView",
    "active_rollout",
    "admin_actions",
    "advance",
    "cancel",
    "create_rollout",
    "describe_reason",
    "fire_alert",
    "get_rollout",
    "halt",
    "list_rollouts",
    "node_progress",
    "not_before_for",
    "plan",
    "release_hash_finding",
    "retry",
    "rollback_all",
    "rollout_node_ids",
    "window_end",
]

RULE_ROLLOUT_HALTED: Final = "rollout_halted"
RULE_RELEASE_HASH_CHANGED: Final = "release_hash_changed"
KNOWN_ARCHES: Final = ("x86_64", "aarch64")

_RUNNING: Final = RolloutState.RUNNING.value
_HALTED: Final = RolloutState.HALTED.value
_ACTIVE_STATES: Final = (_RUNNING, _HALTED)
_REASON_MAX: Final = 200


class RolloutAction(StrEnum):
    """What can happen to a rollout (admin buttons and the node handler's outcomes)."""

    HALT = "halt"
    COMPLETE = "complete"
    RETRY = "retry"
    ROLLBACK = "rollback"
    CANCEL = "cancel"


#: ``(state, action) -> new state``; any other pair is refused.
TRANSITIONS: Final[dict[tuple[str, RolloutAction], str]] = {
    (_RUNNING, RolloutAction.HALT): _HALTED,
    (_RUNNING, RolloutAction.COMPLETE): RolloutState.SUCCEEDED.value,
    (_HALTED, RolloutAction.RETRY): _RUNNING,
    (_RUNNING, RolloutAction.ROLLBACK): RolloutState.ROLLED_BACK.value,
    (_HALTED, RolloutAction.ROLLBACK): RolloutState.ROLLED_BACK.value,
    (_RUNNING, RolloutAction.CANCEL): RolloutState.CANCELLED.value,
    (_HALTED, RolloutAction.CANCEL): RolloutState.CANCELLED.value,
}


def plan(state: str, action: RolloutAction) -> str | None:
    """The state ``action`` leads to from ``state``, or ``None`` when it is not allowed."""
    return TRANSITIONS.get((state, action))


def admin_actions(state: str) -> tuple[RolloutAction, ...]:
    """The buttons the rollout screen offers in ``state`` (retry only when halted)."""
    return tuple(
        a
        for a in (RolloutAction.RETRY, RolloutAction.ROLLBACK, RolloutAction.CANCEL)
        if plan(state, a) is not None
    )


def window_end(now: int) -> int:
    """The first second after the expiry window that contains ``now`` (00:30:01 MSK)."""
    local = msk_dt(now)
    end = local.replace(hour=0, minute=30, second=1, microsecond=0)
    if local.time() >= jobs_domain.WINDOW_START:
        end += timedelta(days=1)
    return int(end.timestamp())


def not_before_for(now: int) -> int | None:
    """``None`` outside the 23:30-00:30 MSK window, otherwise the end of the window."""
    return window_end(now) if jobs_domain.in_expiry_window(now) else None


# ---------------------------------------------------------------------------
# Views
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class RolloutView:
    """A rollout row with its node list decoded."""

    id: int
    from_version: str
    to_version: str
    state: str
    node_ids: tuple[int, ...]
    current_idx: int
    halted_reason: str | None
    not_before: int | None
    created_at: int
    created_by: str
    finished_at: int | None

    @property
    def active(self) -> bool:
        return self.state in _ACTIVE_STATES

    @property
    def done_ids(self) -> tuple[int, ...]:
        """The nodes whose upgrade completed (those before ``current_idx``)."""
        return self.node_ids[: self.current_idx]


def rollout_node_ids(raw: str) -> tuple[int, ...]:
    """Decode ``rollouts.node_ids_json`` (a malformed value is an empty list, never an error)."""
    try:
        value = json.loads(raw)
    except (ValueError, RecursionError):
        return ()
    if not isinstance(value, list):
        return ()
    return tuple(v for v in value if isinstance(v, int) and not isinstance(v, bool) and v > 0)


def _view(row: Rollout) -> RolloutView:
    return RolloutView(
        id=row.id,
        from_version=row.from_version,
        to_version=row.to_version,
        state=row.state,
        node_ids=rollout_node_ids(row.node_ids_json),
        current_idx=row.current_idx,
        halted_reason=row.halted_reason,
        not_before=row.not_before,
        created_at=row.created_at,
        created_by=row.created_by,
        finished_at=row.finished_at,
    )


async def _load(session: AsyncSession, rollout_id: int) -> Rollout:
    row = (
        (
            await session.execute(
                select(Rollout)
                .where(Rollout.id == rollout_id)
                .execution_options(populate_existing=True)
            )
        ).scalar_one_or_none()
        if is_row_id(rollout_id)
        else None
    )
    if row is None:
        raise NotFound("Обновление не найдено")
    return row


async def get_rollout(session: AsyncSession, rollout_id: int) -> RolloutView:
    """One rollout; :class:`NotFound` for an unknown id."""
    return _view(await _load(session, rollout_id))


async def list_rollouts(session: AsyncSession, *, limit: int = 20) -> list[RolloutView]:
    """The newest rollouts first."""
    rows = await session.execute(select(Rollout).order_by(Rollout.id.desc()).limit(max(1, limit)))
    return [_view(r) for r in rows.scalars()]


async def active_rollout(session: AsyncSession) -> RolloutView | None:
    """The running or halted rollout, if any."""
    row = await session.scalar(select(Rollout).where(Rollout.state.in_(_ACTIVE_STATES)).limit(1))
    return None if row is None else _view(row)


@dataclass(frozen=True, slots=True)
class NodeProgress:
    """One node of a rollout for the detail screen."""

    node_id: int
    name: str
    state: str  # done | current | pending
    job_id: int | None
    job_status: str | None
    job_step: str | None


async def node_progress(session: AsyncSession, rollout: RolloutView) -> list[NodeProgress]:
    """Per node: done / current / pending, and the latest job of the rollout for it."""
    names = {
        n.id: n.name
        for n in (
            await session.execute(select(Node).where(Node.id.in_(rollout.node_ids)))
        ).scalars()
    }
    out: list[NodeProgress] = []
    for idx, node_id in enumerate(rollout.node_ids):
        job = await session.scalar(
            select(Job)
            .where(Job.dedup_key == _dedup(rollout.id, node_id))
            .order_by(Job.id.desc())
            .limit(1)
        )
        if idx < rollout.current_idx or rollout.state == RolloutState.SUCCEEDED.value:
            state = "done"
        elif idx == rollout.current_idx and rollout.active:
            state = "current"
        else:
            state = "pending"
        out.append(
            NodeProgress(
                node_id=node_id,
                name=names.get(node_id, f"#{node_id}"),
                state=state,
                job_id=None if job is None else job.id,
                job_status=None if job is None else job.status,
                job_step=None if job is None else job.step,
            )
        )
    return out


# ---------------------------------------------------------------------------
# Alerts
# ---------------------------------------------------------------------------


class _Frozen:
    def __init__(self, now: int) -> None:
        self._now = now

    def now(self) -> int:
        return self._now


async def fire_alert(
    session: AsyncSession,
    finding: Finding,
    *,
    now: int,
    recipients: AdminRecipients | None = None,
) -> None:
    """Hand one finding to the alert engine inside the caller's transaction.

    A *met* finding opens (or refreshes) the alert; an unmet one with ``clear_checks=1`` resolves
    it. With no admin recipient configured the alert row still exists (visible in the panel).
    """
    sink = AlertSink(session, recipients or AdminRecipients(), _Frozen(now))
    await AlertManager(sink).evaluate(session, [finding], now)


def _halted_finding(
    rollout: Rollout | RolloutView, node_id: int, reason: str, *, met: bool
) -> Finding:
    return Finding(
        rule=RULE_ROLLOUT_HALTED,
        subject_key=f"node:{node_id}",
        severity=AlertSeverity.WARNING,
        title_ru=(
            f"Обновление telemt до {rollout.to_version} остановлено: нода #{node_id} "
            "вернулась на прежнюю версию"
        ),
        details={
            "rollout_id": rollout.id,
            "to_version": rollout.to_version,
            "from_version": rollout.from_version,
            "reason": reason[:_REASON_MAX],
        },
        condition_met=met,
        pending_for_s=0,
        clear_checks=1,
        clear_after_s=0,
        node_id=node_id,
    )


def release_hash_finding(version: str, asset: str, *, met: bool = True) -> Finding:
    """The alert for a release whose archive hash differs from the one stored (supply chain)."""
    return Finding(
        rule=RULE_RELEASE_HASH_CHANGED,
        subject_key="host",
        severity=AlertSeverity.CRITICAL,
        title_ru=f"Хеш релиза telemt {version} изменился: загрузка отклонена",
        details={"version": version, "asset": asset},
        condition_met=met,
        pending_for_s=0,
        clear_checks=1,
        clear_after_s=0,
    )


async def _resolve_alert(
    session: AsyncSession, rollout: Rollout, *, now: int, recipients: AdminRecipients | None
) -> None:
    ids = rollout_node_ids(rollout.node_ids_json)
    if rollout.current_idx < len(ids):
        await fire_alert(
            session,
            _halted_finding(rollout, ids[rollout.current_idx], "", met=False),
            now=now,
            recipients=recipients,
        )


# ---------------------------------------------------------------------------
# Creating and driving
# ---------------------------------------------------------------------------


def _dedup(rollout_id: int, node_id: int) -> str:
    return f"rollout:{rollout_id}:{node_id}"


async def _enqueue_node(
    session: AsyncSession, rollout: Rollout, node_id: int, *, now: int, actor: str
) -> int:
    canary = await node_ops.canary_wait_min(session)
    return await jobs_domain.enqueue(
        session,
        JobKind.NODE_UPGRADE.value,
        {"to_version": rollout.to_version, "rollout_id": rollout.id, "canary_wait_min": canary},
        node_id=node_id,
        dedup_key=_dedup(rollout.id, node_id),
        created_by=actor,
        now=now,
        run_after=max(now, rollout.not_before or 0),
    )


def _arch_of(facts_json: str | None) -> str:
    """The architecture the last check reported; ``x86_64`` when unknown."""
    if facts_json:
        try:
            data = json.loads(facts_json)
        except (ValueError, RecursionError):
            data = None
        facts = data.get("facts") if isinstance(data, dict) else None
        arch = facts.get("arch") if isinstance(facts, dict) else None
        if arch in KNOWN_ARCHES:
            return str(arch)
    return "x86_64"


async def create_rollout(
    session: AsyncSession,
    *,
    to_version: str,
    node_ids: Sequence[int] | None,
    actor: str,
    now: int,
) -> RolloutView:
    """Start a rollout to ``to_version`` over ``node_ids`` (default: every active managed node).

    Refused (:class:`Conflict` / :class:`ValidationError`, Russian text) when: no version is pinned
    yet or ``to_version`` equals it; another rollout is active; no listed node is an ``active``
    managed one; the release archive for a node's architecture was not downloaded. The first job
    is queued at once, or at the end of the 23:30-00:30 window. ``pinned_version`` is unchanged.
    """
    if node_ops.parse_version(to_version) is None:
        raise ValidationError("Версия telemt: три числа через точку, например 3.5.11", "to_version")
    pinned = await node_ops.pinned_version(session)
    if pinned is None:
        raise Conflict("Текущая версия telemt не закреплена: сначала закрепите её.")
    if to_version == pinned:
        raise Conflict("Эта версия уже закреплена: обновлять нечего.")
    if await active_rollout(session) is not None:
        raise Conflict("Уже идёт другое обновление: завершите или отмените его.")
    candidates = {
        n.id: n
        for n in (
            await session.execute(
                select(Node)
                .where(
                    Node.status == NodeStatus.ACTIVE.value,
                    Node.layout == NodeLayout.MANAGED.value,
                )
                .order_by(Node.id)
            )
        ).scalars()
    }
    if node_ids is None:
        chosen = list(candidates)
    else:
        chosen = []
        for node_id in node_ids:
            if node_id not in candidates:
                raise Conflict("В обновление можно включить только работающие серверы панели.")
            if node_id not in chosen:
                chosen.append(node_id)
    if not chosen:
        raise Conflict("Нет работающих серверов, которые можно обновить.")
    for node_id in chosen:
        arch = _arch_of(candidates[node_id].facts_json)
        asset = f"telemt-{arch}-linux-musl.tar.gz"
        if await session.get(TelemtRelease, (to_version, asset)) is None:
            raise Conflict(
                f"Версия {to_version} ({arch}) ещё не загружена: сначала загрузите релиз."
            )
    row = Rollout(
        from_version=pinned,
        to_version=to_version,
        state=_RUNNING,
        node_ids_json=json.dumps(chosen, separators=(",", ":")),
        current_idx=0,
        halted_reason=None,
        not_before=not_before_for(now),
        created_at=now,
        created_by=actor,
        finished_at=None,
    )
    try:
        async with session.begin_nested():
            session.add(row)
            await session.flush()
    except IntegrityError:
        raise Conflict("Уже идёт другое обновление: завершите или отмените его.") from None
    await _enqueue_node(session, row, chosen[0], now=now, actor=actor)
    await audit.record(
        session,
        actor=actor,
        action="rollout.start",
        entity_type="rollout",
        entity_id=row.id,
        summary=f"Начато обновление telemt {pinned} → {to_version}",
        diff={"from": pinned, "to": to_version, "nodes": chosen, "not_before": row.not_before},
        now=now,
    )
    return _view(row)


async def advance(
    session: AsyncSession, rollout_id: int, node_id: int, *, now: int, actor: str
) -> str:
    """The node at ``current_idx`` is done: queue the next one or finish. Idempotent.

    Returns ``"next"``, ``"completed"`` or ``"noop"`` (the rollout is not running, or this node is
    not the current one: the call was already made, e.g. by a job that resumed after a crash).
    On completion ``settings.telemt.pinned_version`` becomes ``to_version``.
    """
    row = await _load(session, rollout_id)
    ids = rollout_node_ids(row.node_ids_json)
    if row.state != _RUNNING or row.current_idx >= len(ids) or ids[row.current_idx] != node_id:
        return "noop"
    row.current_idx += 1
    if row.current_idx >= len(ids):
        row.state = RolloutState.SUCCEEDED.value
        row.finished_at = now
        await session.flush()
        await node_ops.set_pinned_version(
            session, row.to_version, actor=actor, now=now, reason="rollout"
        )
        await audit.record(
            session,
            actor=actor,
            action="rollout.complete",
            entity_type="rollout",
            entity_id=row.id,
            summary=f"Обновление telemt до {row.to_version} завершено",
            diff={"to": row.to_version},
            now=now,
        )
        return "completed"
    await session.flush()
    await _enqueue_node(session, row, ids[row.current_idx], now=now, actor=actor)
    return "next"


async def halt(
    session: AsyncSession,
    rollout_id: int,
    node_id: int,
    reason: str,
    *,
    now: int,
    actor: str,
    recipients: AdminRecipients | None = None,
) -> bool:
    """The node at ``current_idx`` failed (and was brought back): halt, audit and alert. Idempotent.

    ``reason`` is a short English code (it is shown in the UI and the alert, so it never holds a
    secret). ``False`` when the rollout is not running or ``node_id`` is not the current node.
    """
    row = await _load(session, rollout_id)
    ids = rollout_node_ids(row.node_ids_json)
    if row.state != _RUNNING or row.current_idx >= len(ids) or ids[row.current_idx] != node_id:
        return False
    row.state = _HALTED
    row.halted_reason = reason[:_REASON_MAX]
    await session.flush()
    await audit.record(
        session,
        actor=actor,
        action="rollout.halt",
        entity_type="rollout",
        entity_id=row.id,
        summary=f"Обновление telemt до {row.to_version} остановлено на ноде #{node_id}",
        diff={"node_id": node_id, "reason": row.halted_reason},
        now=now,
    )
    await fire_alert(
        session, _halted_finding(row, node_id, reason, met=True), now=now, recipients=recipients
    )
    return True


async def _running_job(session: AsyncSession, row: Rollout) -> Job | None:
    ids = rollout_node_ids(row.node_ids_json)
    if row.current_idx >= len(ids):
        return None
    return await session.scalar(
        select(Job).where(
            Job.dedup_key == _dedup(row.id, ids[row.current_idx]),
            Job.status.in_(("queued", "running")),
        )
    )


async def _stop_current_job(session: AsyncSession, row: Rollout, *, now: int, actor: str) -> None:
    job = await _running_job(session, row)
    if job is None:
        return
    if job.status == "running":
        raise Conflict("Сейчас идёт обновление ноды: дождитесь окончания шага и повторите.")
    await jobs_domain.cancel(session, job.id, now, actor=actor)


async def retry(
    session: AsyncSession,
    rollout_id: int,
    *,
    actor: str,
    now: int,
    recipients: AdminRecipients | None = None,
) -> RolloutView:
    """«Повторить»: a halted rollout runs again from the node that failed."""
    row = await _load(session, rollout_id)
    new = plan(row.state, RolloutAction.RETRY)
    if new is None:
        raise Conflict("Повторить можно только остановленное обновление.")
    ids = rollout_node_ids(row.node_ids_json)
    row.state = new
    row.halted_reason = None
    await session.flush()
    await _resolve_alert(session, row, now=now, recipients=recipients)
    await _enqueue_node(session, row, ids[row.current_idx], now=now, actor=actor)
    await audit.record(
        session,
        actor=actor,
        action="rollout.retry",
        entity_type="rollout",
        entity_id=row.id,
        summary=f"Обновление telemt до {row.to_version} запущено повторно",
        now=now,
    )
    return _view(row)


async def rollback_all(
    session: AsyncSession,
    rollout_id: int,
    *,
    actor: str,
    now: int,
    recipients: AdminRecipients | None = None,
) -> RolloutView:
    """«Откатить всё»: the nodes done so far go back to ``from_version`` (newest first).

    The rollout becomes ``rolled_back`` and ``pinned_version`` stays as it was. Each node gets a
    convergence ``node.upgrade`` back to ``from_version`` (no rollout id, no further rollback
    target); a node that is not active is skipped (it catches up on resume).
    """
    row = await _load(session, rollout_id)
    new = plan(row.state, RolloutAction.ROLLBACK)
    if new is None:
        raise Conflict("Откатить можно только идущее или остановленное обновление.")
    await _stop_current_job(session, row, now=now, actor=actor)
    ids = rollout_node_ids(row.node_ids_json)
    done = ids[: row.current_idx]
    await _resolve_alert(session, row, now=now, recipients=recipients)
    row.state = new
    row.finished_at = now
    await session.flush()
    live = {
        n.id
        for n in (
            await session.execute(
                select(Node).where(
                    Node.id.in_(done),
                    Node.status == NodeStatus.ACTIVE.value,
                    Node.layout == NodeLayout.MANAGED.value,
                )
            )
        ).scalars()
    }
    queued: list[int] = []
    for node_id in reversed(done):
        if node_id not in live:
            continue
        await jobs_domain.enqueue(
            session,
            JobKind.NODE_UPGRADE.value,
            {"to_version": row.from_version, "canary_wait_min": 0},
            node_id=node_id,
            dedup_key=f"rollback:{row.id}:{node_id}",
            created_by=actor,
            now=now,
        )
        queued.append(node_id)
    await audit.record(
        session,
        actor=actor,
        action="rollout.rollback",
        entity_type="rollout",
        entity_id=row.id,
        summary=f"Обновление telemt до {row.to_version} откатывается на {row.from_version}",
        diff={"nodes": queued},
        now=now,
    )
    return _view(row)


async def cancel(
    session: AsyncSession,
    rollout_id: int,
    *,
    actor: str,
    now: int,
    recipients: AdminRecipients | None = None,
) -> RolloutView:
    """«Отменить»: stop the rollout where it is. Nodes already upgraded stay on ``to_version``."""
    row = await _load(session, rollout_id)
    new = plan(row.state, RolloutAction.CANCEL)
    if new is None:
        raise Conflict("Отменить можно только идущее или остановленное обновление.")
    await _stop_current_job(session, row, now=now, actor=actor)
    await _resolve_alert(session, row, now=now, recipients=recipients)
    row.state = new
    row.finished_at = now
    await session.flush()
    await audit.record(
        session,
        actor=actor,
        action="rollout.cancel",
        entity_type="rollout",
        entity_id=row.id,
        summary=f"Обновление telemt до {row.to_version} отменено",
        now=now,
    )
    return _view(row)


def describe_reason(reason: str | None) -> dict[str, Any]:
    """Split ``code`` / ``code: detail`` of a halt reason (the UI translates the code)."""
    if not reason:
        return {"code": "", "detail": ""}
    code, _, detail = reason.partition(":")
    return {"code": code.strip(), "detail": detail.strip()}
