"""The observe -> managed switch of a node (design 5.5.4, 12.3 steps 4-5, 5.6).

A node starts in ``observe`` mode: the worker computes everything and writes nothing to it. This
module owns the moves between the two modes:

* :func:`gate_for_node` is the read-only verdict "may this node be switched?" It classifies the
  node's latest stored observation (``node_user_state.obs_*`` plus the worker's observe summary for
  the names the panel does not know) and lists the *expected* discrepancies (``expire_disable``,
  ``probe_create``, ``limits_clear``) and the *unexpected* ones. The node is **ready** only with a
  fresh observation (at most :data:`STALE_AFTER_S` = 15 minutes old), zero unexpected items and no
  other blocker (restore safe mode, global or node pause, a node that is not ``active``).
* :func:`switch_to_managed` runs the gate **again inside the caller's write transaction** and
  refuses unless the admin's :class:`ConfirmedSet` equals the expected list *exactly* (a list the
  node changed under the admin's hands is refused, never silently accepted). On success it ensures
  the ``_probe`` user and its sync rows, makes every pair of the node dirty (so the reconciler
  verifies each one), sets ``mode = 'managed'``, asks the mass-change guard for the permission of
  exactly the confirmed users (``sync_runtime.request_allow_set``) and records the expected
  mutation count in ``settings['managed.switch.<node id>']``.
* :func:`switch_to_observe` is always allowed and idempotent.
* :func:`check_probe_result` implements the *first mutation* rule of design 12.3 step 5: the
  ``_probe`` user is created first (it is the write-path check: lock, rename, permissions,
  ``read_only``). If that pair fails with a write-path error (``read_only``, a 5xx, a permission
  error) the node goes **back to observe** automatically and the record says why (alert
  ``sync_error``).
* :func:`verify_switch` compares the number of mutations the reconciler really sent to the node
  with the expected count: more is a mismatch at once, fewer or different once the node has been
  fully reconciled. A mismatch pauses the node's sync with the reason ``switch_mismatch`` (alert
  ``sync_paused_mass_change``). The count comes from the worker (``applied``); a worker that cannot
  tell passes ``None`` and the check then only waits for the node to settle (``verified`` with
  ``checked = False``).

The record ``managed.switch.<id>`` (plain JSON, no secrets) has ``state`` ``pending`` ->
``verified`` | ``mismatch`` | ``failed`` | ``cancelled``, ``at`` (the switch instant),
``expected_count`` and ``usernames_hash`` (sha256 of the sorted confirmed ids).

Design choices where the design is silent (safe side):

* A user with several expected items (``expire_disable`` and ``limits_clear``) is one mutation: the
  planner merges them into one PATCH. ``expected_count`` counts distinct user names.
* The worker's mutation count includes attempts that failed (a flapping node can raise a false
  ``switch_mismatch``); the pause is the cheap, safe outcome.
* Going back to ``observe`` lifts a pause whose reason belongs to the switch
  (``switch_mismatch`` / ``switch_failed``); a mass-change pause is left alone.
* Switching a node that is already managed is a no-op (no second permission, no audit row).
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any, Final

from sqlalchemy import delete, func, select, update
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.ext.asyncio import AsyncSession

from mtpanel.db.enums import NodeLayout, NodeMode, NodeStatus, UserStatus
from mtpanel.db.models import Node, NodeUserState, Setting, User
from mtpanel.domain import audit
from mtpanel.domain.classify import (
    Discrepancy,
    DiscrepancyClass,
    classify,
)
from mtpanel.domain.desired import Desired, Snapshot, desired
from mtpanel.domain.diff import Observed
from mtpanel.domain.errors import Conflict, NotFound, ValidationError, is_row_id, now_ts
from mtpanel.domain.nodes import ensure_node_user_states
from mtpanel.domain.ops_query import ObserveSummary, load_observe_entries
from mtpanel.domain.probe_user import PROBE_USERNAME, ensure_probe_user
from mtpanel.domain.sync_queue import load_gate
from mtpanel.domain.sync_runtime import (
    ALLOW_KEY_PREFIX,
    ALLOW_SET_KEY_PREFIX,
    SyncRuntime,
    request_allow_set,
)
from mtpanel.timeutil import Clock

__all__ = [
    "FUTURE_TOLERANCE_S",
    "MAX_CONFIRMED_IDS",
    "NOT_WRITABLE_KEY_PREFIX",
    "NOT_WRITABLE_REASON_RU",
    "PROBE_PAIR_ERRORS",
    "STALE_AFTER_S",
    "SWITCH_KEY_PREFIX",
    "WRITE_PATH_ERRORS",
    "Blocker",
    "ConfirmedSet",
    "GateItem",
    "GateReport",
    "ProbeCheck",
    "SwitchRecord",
    "SwitchRefused",
    "SwitchResult",
    "VerifyResult",
    "check_probe_result",
    "confirm_all_expected",
    "gate_for_node",
    "load_switch_record",
    "not_writable_key",
    "not_writable_node_ids",
    "pending_switch_nodes",
    "switch_key",
    "switch_to_managed",
    "switch_to_observe",
    "switch_to_observe_not_writable",
    "verify_switch",
]

#: ``settings`` key prefix of the switch record (suffix: the node id).
SWITCH_KEY_PREFIX: Final = "managed.switch."
#: ``settings`` key prefix of the "the node stopped accepting writes" marker (suffix: node id).
#: Set when the worker sends a managed node back to ``observe`` because it is read-only; read by
#: the ``node_not_writable`` alert; removed by the next switch to ``managed``.
NOT_WRITABLE_KEY_PREFIX: Final = "node.not_writable."
#: Audit reason (Russian) of that automatic switch.
NOT_WRITABLE_REASON_RU: Final = "узел вернулся к старой схеме или API только для чтения"
#: An observation older than this is not a basis for a switch (design: 15 minutes).
STALE_AFTER_S: Final = 900
#: ``node_user_state.last_error_class`` values that mean "the node cannot be written to".
WRITE_PATH_ERRORS: Final = frozenset({"read_only", "server", "auth"})
#: Extra error classes that fail the switch when they hit the ``_probe`` pair itself: the very
#: first mutation was refused or never took effect, so the write path is not proven.
PROBE_PAIR_ERRORS: Final = frozenset({"bad_request", "invalid", "not_converged"})
#: An observation stamped more than this far in the future is not trusted (a clock that was
#: wrong when it was taken): it counts as stale instead of "0 seconds old".
FUTURE_TOLERANCE_S: Final = 60
#: ``nodes.sync_paused_reason`` values that belong to the switch itself.
SWITCH_PAUSE_REASONS: Final = frozenset({"switch_mismatch", "switch_failed"})
#: At most this many ids in one confirmed list.
MAX_CONFIRMED_IDS: Final = 100_000

_MANAGED: Final = NodeMode.MANAGED.value
_OBSERVE: Final = NodeMode.OBSERVE.value
_EXPECTED_ORDER: Final = (
    DiscrepancyClass.PROBE_CREATE,
    DiscrepancyClass.EXPIRE_DISABLE,
    DiscrepancyClass.LIMITS_CLEAR,
)


def switch_key(node_id: int) -> str:
    """``managed.switch.<node id>``."""
    return f"{SWITCH_KEY_PREFIX}{node_id}"


def not_writable_key(node_id: int) -> str:
    """``node.not_writable.<node id>``."""
    return f"{NOT_WRITABLE_KEY_PREFIX}{node_id}"


async def not_writable_node_ids(session: AsyncSession) -> set[int]:
    """Ids of the nodes that carry the "not writable" marker (:data:`NOT_WRITABLE_KEY_PREFIX`)."""
    keys = await session.scalars(
        select(Setting.key).where(Setting.key.startswith(NOT_WRITABLE_KEY_PREFIX, autoescape=True))
    )
    out: set[int] = set()
    for key in keys:
        suffix = key.removeprefix(NOT_WRITABLE_KEY_PREFIX)
        if suffix.isdigit():
            out.add(int(suffix))
    return out


# ---------------------------------------------------------------------------
# Value types
# ---------------------------------------------------------------------------


#: Why a node is not ready: a stable machine code (the web layer words it in Russian).
type Blocker = str

#: The blocker codes of :class:`GateReport`.
B_NOT_ACTIVE: Final = "not_active"
B_ALREADY_MANAGED: Final = "already_managed"
B_SAFE_MODE: Final = "safe_mode"
B_GLOBAL_PAUSE: Final = "global_pause"
B_NODE_PAUSED: Final = "node_paused"
B_CLOCK: Final = "clock_guard"
B_NO_OBSERVATION: Final = "no_observation"
B_STALE: Final = "stale_observation"
B_INCOMPLETE: Final = "incomplete_observation"
B_UNEXPECTED: Final = "unexpected"


@dataclass(frozen=True, slots=True)
class GateItem:
    """One discrepancy of the gate report (names and codes only, never a secret)."""

    id: str
    kind: str
    username: str
    expected: bool
    detail: str = ""


@dataclass(frozen=True, slots=True)
class GateReport:
    """The verdict of :func:`gate_for_node` (see the module docstring).

    ``unlisted_unknown`` counts unknown user names that the worker's summary counted but did not
    list (it keeps 20 names per class). ``expected_count`` is the number of distinct user names with
    an expected item, i.e. the mutations the switch will cause.
    """

    node_id: int
    node_name: str
    mode: str
    status: str
    observed_at: int | None
    age_s: int | None
    blockers: tuple[Blocker, ...]
    expected: tuple[GateItem, ...]
    unexpected: tuple[GateItem, ...]
    unlisted_unknown: int = 0

    @property
    def ready(self) -> bool:
        return not self.blockers

    @property
    def unexpected_total(self) -> int:
        return len(self.unexpected) + self.unlisted_unknown

    @property
    def expected_ids(self) -> frozenset[str]:
        return frozenset(item.id for item in self.expected)

    @property
    def expected_count(self) -> int:
        return len({item.username for item in self.expected})

    @property
    def digest(self) -> str:
        """Fingerprint of the expected list (the web form posts it to detect a changed list)."""
        return ids_digest(self.expected_ids)


def ids_digest(ids: Iterable[str]) -> str:
    """sha256 (hex, 16 digits) of the sorted ids: names and classes, no secret."""
    joined = "\n".join(sorted(set(ids)))
    return hashlib.sha256(joined.encode("utf-8", "surrogatepass")).hexdigest()[:16]


@dataclass(frozen=True, slots=True)
class ConfirmedSet:
    """The expected discrepancies the admin confirmed (``kind:username`` ids)."""

    ids: frozenset[str]

    @classmethod
    def of(cls, ids: Iterable[str]) -> ConfirmedSet:
        found = frozenset(str(item) for item in ids)
        if len(found) > MAX_CONFIRMED_IDS:
            raise ValidationError("Слишком длинный список подтверждения", "confirm")
        return cls(found)

    @classmethod
    def from_text(cls, text: str) -> ConfirmedSet:
        """One id per line; blank lines and ``#`` comments are ignored."""
        lines = (line.strip() for line in text.splitlines())
        return cls.of(line for line in lines if line and not line.startswith("#"))


class SwitchRefused(Conflict):
    """The node may not be switched now; ``code`` is a stable machine reason."""

    def __init__(self, message: str, code: str) -> None:
        super().__init__(message)
        self.code = code


@dataclass(frozen=True, slots=True)
class SwitchResult:
    """What :func:`switch_to_managed` / :func:`switch_to_observe` did."""

    node_id: int
    node_name: str
    changed: bool
    expected_count: int = 0
    users: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class SwitchRecord:
    """``settings['managed.switch.<id>']`` decoded."""

    state: str
    at: int
    expected_count: int
    usernames_hash: str
    by: str = ""
    error_class: str | None = None
    applied: int | None = None
    checked: bool = True
    ended_at: int | None = None
    probe_ok_at: int | None = None


@dataclass(frozen=True, slots=True)
class ProbeCheck:
    """Outcome of :func:`check_probe_result`: ``state`` is ``no_switch``, ``pending``, ``ok`` or
    ``failed`` (the node was returned to observe)."""

    node_id: int
    state: str
    error_class: str | None = None


@dataclass(frozen=True, slots=True)
class VerifyResult:
    """Outcome of :func:`verify_switch`: ``state`` is ``none``, ``pending``, ``verified`` or
    ``mismatch``."""

    node_id: int
    state: str
    expected: int = 0
    applied: int | None = None
    dirty: int = 0
    checked: bool = True


# ---------------------------------------------------------------------------
# Settings helpers
# ---------------------------------------------------------------------------


async def _put(session: AsyncSession, key: str, value: object, *, now: int, actor: str) -> None:
    stmt = sqlite_insert(Setting).values(
        key=key,
        value_json=json.dumps(value, separators=(",", ":"), sort_keys=True),
        value_enc=None,
        updated_at=now,
        updated_by=actor,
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


def _int_or_none(value: object) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


async def load_switch_record(session: AsyncSession, node_id: int) -> SwitchRecord | None:
    """The switch record of a node, or ``None`` (missing or damaged)."""
    if not is_row_id(node_id):
        return None
    raw = await session.scalar(select(Setting.value_json).where(Setting.key == switch_key(node_id)))
    if raw is None:
        return None
    try:
        data = json.loads(raw)
    except (ValueError, RecursionError):
        return None
    if not isinstance(data, dict):
        return None
    at = _int_or_none(data.get("at"))
    expected = _int_or_none(data.get("expected_count"))
    state = data.get("state")
    if at is None or expected is None or not isinstance(state, str):
        return None
    error_class = data.get("error_class")
    return SwitchRecord(
        state=state,
        at=at,
        expected_count=expected,
        usernames_hash=str(data.get("usernames_hash", "")),
        by=str(data.get("by", "")),
        error_class=error_class if isinstance(error_class, str) else None,
        applied=_int_or_none(data.get("applied")),
        checked=data.get("checked") is not False,
        ended_at=_int_or_none(data.get("ended_at")),
        probe_ok_at=_int_or_none(data.get("probe_ok_at")),
    )


async def _store_record(
    session: AsyncSession, node_id: int, record: SwitchRecord, *, now: int, actor: str
) -> None:
    value: dict[str, Any] = {
        "state": record.state,
        "at": record.at,
        "expected_count": record.expected_count,
        "usernames_hash": record.usernames_hash,
        "by": record.by,
        "checked": record.checked,
    }
    for name in ("error_class", "applied", "ended_at", "probe_ok_at"):
        item = getattr(record, name)
        if item is not None:
            value[name] = item
    await _put(session, switch_key(node_id), value, now=now, actor=actor)


# ---------------------------------------------------------------------------
# The gate
# ---------------------------------------------------------------------------


def _observed(row: Any) -> Observed | None:
    """The ``obs_*`` columns as an :class:`Observed`; ``None`` for an unknown observation."""
    if row.obs_present is None:
        return None
    if not row.obs_present:
        return Observed.absent()
    if row.obs_enabled is None or row.obs_limits_hash is None:
        return None
    try:
        return Observed(
            present=True,
            enabled=bool(row.obs_enabled),
            expiration=row.obs_expires_at,
            secret_fp=row.obs_secret_fp,
            limits_hash=row.obs_limits_hash,
            in_runtime=True if row.obs_in_runtime is None else bool(row.obs_in_runtime),
        )
    except ValueError:
        return None


def _detail(item: Discrepancy) -> str:
    reason = item.details.get("reason")
    return reason if isinstance(reason, str) else ""


def _gate_item(item: Discrepancy) -> GateItem:
    return GateItem(
        id=item.id,
        kind=item.kind.value,
        username=item.username,
        expected=item.expected,
        detail=_detail(item),
    )


_VIRTUAL_PROBE_SECRET: Final = "0" * 32


async def _load_node(session: AsyncSession, node_id: int) -> Node:
    node: Node | None = None
    if is_row_id(node_id):
        stmt = select(Node).where(Node.id == node_id).execution_options(populate_existing=True)
        node = (await session.execute(stmt)).scalar_one_or_none()
    if node is None:
        raise NotFound("Нода не найдена")
    return node


async def _build_report(session: AsyncSession, node: Node, now: int) -> GateReport:
    blockers: list[Blocker] = []
    if node.mode == _MANAGED:
        blockers.append(B_ALREADY_MANAGED)
    if node.status != NodeStatus.ACTIVE.value:
        blockers.append(B_NOT_ACTIVE)
    gate = await load_gate(session)
    if gate.safe_mode:
        blockers.append(B_SAFE_MODE)
    if gate.global_paused:
        blockers.append(B_GLOBAL_PAUSE)
    if node.sync_paused:
        blockers.append(B_NODE_PAUSED)
    # A panel clock that runs ahead of the nodes makes "expired" wrong: the expected list (and the
    # cuts it confirms) would be computed from a bad ``now``. The same guard as the expiry cycle.
    if (await SyncRuntime().clock_verdict(session, now)).suspended:
        blockers.append(B_CLOCK)

    entry = (await load_observe_entries(session, [node.id])).get(node.id)
    summary: ObserveSummary | None = None if entry is None else entry.summary
    observed_at = None if summary is None else summary.at
    age = None if observed_at is None else max(now - observed_at, 0)
    if summary is None or observed_at is None:
        blockers.append(B_NO_OBSERVATION)
    elif (age is not None and age > STALE_AFTER_S) or (
        observed_at is not None and observed_at > now + FUTURE_TOLERANCE_S
    ):
        blockers.append(B_STALE)

    users = (
        await session.execute(
            select(
                User.id, User.username, User.status, User.expires_at, User.secret, User.is_system
            )
        )
    ).all()
    rows = {
        int(r.user_id): r
        for r in (
            await session.execute(
                select(
                    NodeUserState.user_id,
                    NodeUserState.obs_present,
                    NodeUserState.obs_enabled,
                    NodeUserState.obs_expires_at,
                    NodeUserState.obs_secret_fp,
                    NodeUserState.obs_limits_hash,
                    NodeUserState.obs_in_runtime,
                ).where(NodeUserState.node_id == node.id)
            )
        ).all()
    }

    wanted: dict[str, Desired] = {}
    observed: dict[str, Observed] = {}
    incomplete = False
    has_probe = False
    for user in users:
        try:
            wanted[user.username] = desired(
                Snapshot(
                    status=user.status,
                    expires_at=user.expires_at,
                    secret=user.secret,
                    is_system=bool(user.is_system),
                    node_status=node.status,
                ),
                now,
            )
        except ValueError:
            continue  # stored data the planner rejects is not judged (the pollers log it)
        if user.username == PROBE_USERNAME:
            has_probe = True
        row = rows.get(int(user.id))
        obs = None if row is None else _observed(row)
        if obs is None:
            if user.status != UserStatus.DELETED.value:
                # never observed on this node: not judged, but the gate is not ready
                incomplete = True
                wanted.pop(user.username, None)
            continue
        observed[user.username] = obs
    if not has_probe:
        # No _probe row yet: judge the node as if it existed. The switch creates it first, so the
        # list the admin confirms already contains ``probe_create``. A node that happens to hold a
        # `_probe` already is ignored by the classifier either way.
        wanted[PROBE_USERNAME] = desired(
            Snapshot(
                status=UserStatus.ACTIVE.value,
                expires_at=None,
                secret=_VIRTUAL_PROBE_SECRET,
                is_system=True,
                node_status=node.status,
            ),
            now,
        )
    if incomplete and B_NO_OBSERVATION not in blockers:
        blockers.append(B_INCOMPLETE)

    found = classify(wanted, observed, PROBE_USERNAME, now=now)
    expected_items = sorted(
        (_gate_item(d) for d in found if d.expected),
        key=lambda i: (_EXPECTED_ORDER.index(DiscrepancyClass(i.kind)), i.username),
    )
    unexpected_items = [_gate_item(d) for d in found if not d.expected]

    panel_names = {u.username for u in users}
    listed_foreign = 0
    if summary is not None:
        for name in summary.samples.get(DiscrepancyClass.UNKNOWN_USER.value, ()):
            if name in panel_names:
                continue
            listed_foreign += 1
            unexpected_items.append(
                GateItem(
                    id=f"{DiscrepancyClass.UNKNOWN_USER.value}:{name}",
                    kind=DiscrepancyClass.UNKNOWN_USER.value,
                    username=name,
                    expected=False,
                    detail="not_in_panel",
                )
            )
    unlisted = 0 if summary is None else max(summary.unknown_users - listed_foreign, 0)
    if unexpected_items or unlisted:
        blockers.append(B_UNEXPECTED)
    return GateReport(
        node_id=node.id,
        node_name=node.name,
        mode=node.mode,
        status=node.status,
        observed_at=observed_at,
        age_s=age,
        blockers=tuple(blockers),
        expected=tuple(expected_items),
        unexpected=tuple(unexpected_items),
        unlisted_unknown=unlisted,
    )


async def gate_for_node(
    session: AsyncSession, node_id: int, now: int | None = None, *, clock: Clock | None = None
) -> GateReport:
    """May the node be switched to ``managed``? Read-only (see the module docstring).

    ``now`` defaults to ``clock`` (the wall clock when none is given). Raises
    :class:`~mtpanel.domain.errors.NotFound` for an unknown node.
    """
    instant = now if now is not None else now_ts(clock)
    node = await _load_node(session, node_id)
    return await _build_report(session, node, instant)


async def confirm_all_expected(
    session: AsyncSession, node_id: int, now: int | None = None, *, clock: Clock | None = None
) -> ConfirmedSet:
    """The expected list as it is *right now* (the CLI's ``--confirm-all-expected``).

    Only for a caller that shows the list to the admin and runs the switch in the same
    transaction; a web form must post the list it displayed instead.
    """
    report = await gate_for_node(session, node_id, now, clock=clock)
    return ConfirmedSet(report.expected_ids)


# ---------------------------------------------------------------------------
# Switch to managed
# ---------------------------------------------------------------------------

_REFUSAL_TEXT: Final = {
    B_NOT_ACTIVE: "Нода не опрашивается (нужен статус «активна»)",
    B_SAFE_MODE: "Включён безопасный режим после восстановления",
    B_GLOBAL_PAUSE: "Включена общая пауза синхронизации",
    B_NODE_PAUSED: "Синхронизация этой ноды на паузе",
    B_CLOCK: "Часы панели опережают часы нод: сроки считаются неверно",
    B_NO_OBSERVATION: "Сравнения с нодой ещё не было",
    B_STALE: "Сравнение с нодой устарело (старше 15 минут)",
    B_INCOMPLETE: "Сравнение с нодой неполное: дождитесь следующего опроса",
    B_UNEXPECTED: "На ноде есть неожиданные расхождения",
}


def _ordered_blockers(report: GateReport) -> list[str]:
    return [b for b in report.blockers if b != B_ALREADY_MANAGED]


async def _remove_requests(session: AsyncSession, node_id: int) -> None:
    await session.execute(
        delete(Setting).where(
            Setting.key.in_((f"{ALLOW_KEY_PREFIX}{node_id}", f"{ALLOW_SET_KEY_PREFIX}{node_id}"))
        )
    )


async def _set_layout(
    session: AsyncSession, node: Node, layout: NodeLayout, *, actor: str, now: int, reason: str
) -> bool:
    """Record the layout of the node (audited); ``False`` when it already has that value.

    ``legacy`` means the telemt binary and unit are not the panel's; a node that passed the switch
    to ``managed`` runs the include layout the cutover wrote, a node that was rolled back runs the
    old one again.
    """
    if node.layout == layout.value:
        return False
    previous = node.layout
    node.layout = layout.value
    node.updated_at = now
    await session.flush()
    await audit.record(
        session,
        actor=actor,
        action="node.layout",
        entity_type="node",
        entity_id=node.id,
        summary=(f"Нода {node.name}: установка telemt теперь «{layout.value}» (было «{previous}»)"),
        diff={"layout": {"from": previous, "to": layout.value}, "reason": reason},
        now=now,
    )
    return True


async def set_layout_by_hand(
    session: AsyncSession,
    node_id: int,
    layout: NodeLayout,
    *,
    actor: str,
    clock: Clock | None = None,
) -> tuple[str, str]:
    """Set ``nodes.layout`` of a node by hand (``(old, new)``; equal when nothing changed).

    For nodes switched to ``managed`` before the release that made the switch record the layout.
    Same audited write as the switch (``node.layout``, reason ``set by hand``). Raises
    :class:`SwitchRefused` (``removed`` / ``not_managed``) and :class:`NotFound`; a node that is
    not in ``managed`` mode cannot be given the ``managed`` layout.
    """
    now = now_ts(clock)
    node = await _load_node(session, node_id)
    if node.status == NodeStatus.REMOVED.value:
        raise SwitchRefused("The node is removed", "removed")
    if layout is NodeLayout.MANAGED and node.mode != _MANAGED:
        raise SwitchRefused("The node is not in managed mode", "not_managed")
    previous = node.layout
    await _set_layout(session, node, layout, actor=actor, now=now, reason="set by hand")
    return previous, node.layout


async def switch_to_managed(
    session: AsyncSession,
    node_id: int,
    *,
    confirmed: ConfirmedSet,
    actor: str,
    clock: Clock | None = None,
) -> SwitchResult:
    """Switch an observed node to ``managed`` (see the module docstring).

    Must run in the caller's ``write_tx`` (the gate is recomputed inside it, so an observation
    that changed between the admin's look and this call is seen). Raises :class:`SwitchRefused`
    (``code`` is the first blocker, ``confirmation_mismatch`` or ``nothing_to_confirm``) and
    :class:`~mtpanel.domain.errors.NotFound`. Never touches the node itself.
    """
    now = now_ts(clock)
    node = await _load_node(session, node_id)
    if node.mode == _MANAGED:
        return SwitchResult(node.id, node.name, changed=False)
    report = await _build_report(session, node, now)
    blockers = _ordered_blockers(report)
    if blockers:
        first = blockers[0]
        raise SwitchRefused(_REFUSAL_TEXT.get(first, "Переключение сейчас невозможно"), first)
    expected = report.expected_ids
    if confirmed.ids != expected:
        missing = len(expected - confirmed.ids)
        extra = len(confirmed.ids - expected)
        raise SwitchRefused(
            "Подтверждённый список не совпадает с текущим "
            f"(не хватает: {missing}, лишних: {extra}). Откройте страницу заново.",
            "confirmation_mismatch",
        )

    probe = await ensure_probe_user(session, actor=actor, clock=clock)
    await ensure_node_user_states(session, user_ids=[probe.id])
    usernames = sorted({item.username for item in report.expected})
    user_ids = (
        list(await session.scalars(select(User.id).where(User.username.in_(usernames))))
        if usernames
        else []
    )
    await session.execute(
        update(NodeUserState)
        .where(NodeUserState.node_id == node.id)
        .values(
            applied_rev=0,
            next_attempt_at=None,
            attempts=0,
            last_error=None,
            last_error_class=None,
        )
    )
    node.mode = _MANAGED
    node.updated_at = now
    await session.execute(delete(Setting).where(Setting.key == not_writable_key(node.id)))
    await session.flush()
    # The gate above passed, which needs a writable include layout: the cutover has been done.
    await _set_layout(session, node, NodeLayout.MANAGED, actor=actor, now=now, reason="switch")
    if user_ids:
        await request_allow_set(session, user_ids, actor=actor, now=now, node_ids=[node.id])
    digest = ids_digest(expected)
    await _store_record(
        session,
        node.id,
        SwitchRecord(
            state="pending",
            at=now,
            expected_count=len(usernames),
            usernames_hash=digest,
            by=actor,
        ),
        now=now,
        actor=actor,
    )
    await audit.record(
        session,
        actor=actor,
        action="node.mode_managed",
        entity_type="node",
        entity_id=node.id,
        summary=f"Нода {node.name} переведена в режим управления: изменений {len(usernames)}",
        diff={
            "mode": {"from": _OBSERVE, "to": _MANAGED},
            "expected_count": len(usernames),
            "confirmed_ids": len(expected),
            "usernames_hash": digest,
        },
        now=now,
    )
    return SwitchResult(
        node.id, node.name, changed=True, expected_count=len(usernames), users=tuple(usernames)
    )


async def switch_to_observe(
    session: AsyncSession,
    node_id: int,
    *,
    actor: str,
    clock: Clock | None = None,
    reason: str = "admin",
    error_class: str | None = None,
) -> SwitchResult:
    """Return a node to ``observe``: always allowed, idempotent, audited.

    Drops the pending permission requests of the node and lifts a pause that belongs to the switch
    (``switch_mismatch`` / ``switch_failed``). The switch record is kept with the state
    ``cancelled`` (admin), ``failed`` (the probe write check failed) or its previous terminal state.
    """
    now = now_ts(clock)
    node = await _load_node(session, node_id)
    if node.mode == _OBSERVE:
        return SwitchResult(node.id, node.name, changed=False)
    node.mode = _OBSERVE
    node.updated_at = now
    lifted = False
    if node.sync_paused and node.sync_paused_reason in SWITCH_PAUSE_REASONS:
        node.sync_paused = False
        node.sync_paused_reason = None
        lifted = True
    await _remove_requests(session, node.id)
    record = await load_switch_record(session, node.id)
    if record is not None and record.state == "pending":
        failed = reason != "admin"
        await _store_record(
            session,
            node.id,
            SwitchRecord(
                state="failed" if failed else "cancelled",
                at=record.at,
                expected_count=record.expected_count,
                usernames_hash=record.usernames_hash,
                by=record.by,
                error_class=error_class,
                applied=record.applied,
                checked=record.checked,
                ended_at=now,
            ),
            now=now,
            actor=actor,
        )
    await session.flush()
    await audit.record(
        session,
        actor=actor,
        action="node.mode_observe",
        entity_type="node",
        entity_id=node.id,
        summary=(
            f"Нода {node.name} возвращена в режим наблюдения"
            if reason == "admin"
            else f"Нода {node.name} возвращена в режим наблюдения: {NOT_WRITABLE_REASON_RU}"
            if reason == "not_writable"
            else f"Нода {node.name} возвращена в режим наблюдения: проверка записи не прошла"
        ),
        diff={
            "mode": {"from": _MANAGED, "to": _OBSERVE},
            "reason": reason,
            "error_class": error_class,
            "pause_lifted": lifted,
        },
        now=now,
    )
    return SwitchResult(node.id, node.name, changed=True)


async def switch_to_observe_not_writable(
    session: AsyncSession,
    node_id: int,
    *,
    now: int,
    error_class: str = "read_only",
) -> bool:
    """A MANAGED node refused a write as ``read_only``: send it back to ``observe``.

    The node went back to the old layout (a rollback) or its API became read-only; nothing the
    reconciler sends can work, and every "fix" it would claim is false. Switches the node to
    ``observe`` (audit actor ``worker``, reason :data:`NOT_WRITABLE_REASON_RU`) and sets the
    marker the ``node_not_writable`` alert is judged from. Returns ``True`` when the node was
    switched by this call, ``False`` when it was not managed (a second report of the same
    refusal changes nothing and raises no second alert). Runs in the caller's ``write_tx``.
    """
    node = await session.get(Node, node_id, populate_existing=True)
    if node is None or node.mode != _MANAGED:
        return False
    await switch_to_observe(
        session,
        node_id,
        actor="worker",
        clock=_At(now),
        reason="not_writable",
        error_class=error_class,
    )
    await _put(
        session,
        not_writable_key(node_id),
        {"at": now, "error_class": error_class},
        now=now,
        actor="worker",
    )
    # A rollback put the old layout back (or the API cannot write): the panel's include layout
    # is not there any more.
    await _set_layout(
        session, node, NodeLayout.LEGACY, actor="worker", now=now, reason="not_writable"
    )
    return True


# ---------------------------------------------------------------------------
# After the switch: the probe check and the exact-count check
# ---------------------------------------------------------------------------


async def check_probe_result(session: AsyncSession, node_id: int, now: int) -> ProbeCheck:
    """The first-mutation check of design 12.3 step 5 (see the module docstring).

    ``no_switch``: the node is not managed or has no pending record. ``ok``: the ``_probe`` pair
    of the node is applied. ``failed``: its last error is a write-path error
    (:data:`WRITE_PATH_ERRORS`) newer than the switch; the node is back in ``observe`` (the record
    state ``failed`` carries the error class). Otherwise ``pending``. Runs in the caller's
    ``write_tx``.
    """
    node = await session.get(Node, node_id, populate_existing=True)
    record = await load_switch_record(session, node_id)
    if node is None or node.mode != _MANAGED or record is None or record.state != "pending":
        return ProbeCheck(node_id, "no_switch")
    if record.probe_ok_at is not None:
        return ProbeCheck(node_id, "ok")
    row = (
        await session.execute(
            select(NodeUserState.applied_rev, User.rev)
            .join(User, User.id == NodeUserState.user_id)
            .where(NodeUserState.node_id == node_id, User.username == PROBE_USERNAME)
        )
    ).first()
    if row is not None and row.applied_rev > 0 and row.applied_rev >= row.rev:
        await _store_record(
            session,
            node_id,
            SwitchRecord(
                state=record.state,
                at=record.at,
                expected_count=record.expected_count,
                usernames_hash=record.usernames_hash,
                by=record.by,
                applied=record.applied,
                checked=record.checked,
                probe_ok_at=now,
            ),
            now=now,
            actor="worker",
        )
        return ProbeCheck(node_id, "ok")
    probe_failing = (
        await session.execute(
            select(NodeUserState.last_error_class)
            .join(User, User.id == NodeUserState.user_id)
            .where(
                NodeUserState.node_id == node_id,
                User.username == PROBE_USERNAME,
                NodeUserState.last_error_class.in_(sorted(PROBE_PAIR_ERRORS)),
                NodeUserState.last_attempt_at.is_not(None),
                NodeUserState.last_attempt_at >= record.at,
            )
        )
    ).scalar_one_or_none()
    # The reconciler's queue is ordered cuts first, then by user id, so ``_probe`` is not always
    # the first pair to be tried. Until the probe has succeeded, a write-path error on ANY pair
    # of the node (newer than the switch) proves that writing does not work: back to observe.
    failing = (
        await session.execute(
            select(NodeUserState.last_error_class)
            .where(
                NodeUserState.node_id == node_id,
                NodeUserState.last_error_class.in_(sorted(WRITE_PATH_ERRORS)),
                NodeUserState.last_attempt_at.is_not(None),
                NodeUserState.last_attempt_at >= record.at,
            )
            .order_by(NodeUserState.last_attempt_at, NodeUserState.user_id)
            .limit(1)
        )
    ).scalar_one_or_none()
    failing = failing if failing is not None else probe_failing
    if failing is not None:
        error_class = str(failing)
        if error_class == "read_only":
            await switch_to_observe_not_writable(session, node_id, now=now)
        else:
            await switch_to_observe(
                session,
                node_id,
                actor="worker",
                clock=_At(now),
                reason="probe_failed",
                error_class=error_class,
            )
        return ProbeCheck(node_id, "failed", error_class)
    return ProbeCheck(node_id, "pending")


class _At:
    """A clock frozen at one instant."""

    def __init__(self, now: int) -> None:
        self._now = now

    def now(self) -> int:
        return self._now


async def _dirty_pairs(session: AsyncSession, node_id: int) -> int:
    count = await session.scalar(
        select(func.count())
        .select_from(NodeUserState)
        .join(User, User.id == NodeUserState.user_id)
        .where(NodeUserState.node_id == node_id, NodeUserState.applied_rev < User.rev)
    )
    return int(count or 0)


async def verify_switch(
    session: AsyncSession, node_id: int, now: int, *, applied: int | None = None
) -> VerifyResult:
    """Compare the mutations sent to the node since the switch with the confirmed count.

    ``applied`` is the worker's count (``None``: unknown, see the module docstring). More mutations
    than confirmed is a ``mismatch`` immediately; once no pair of the node is dirty any more a
    different count is one too. A mismatch pauses the node (``sync_paused`` with the reason
    ``switch_mismatch``) and writes the audit row ``node.switch_mismatch``. An exact match is
    ``verified``. Runs in the caller's ``write_tx``; idempotent after a terminal state.
    """
    node = await session.get(Node, node_id, populate_existing=True)
    record = await load_switch_record(session, node_id)
    if node is None or node.mode != _MANAGED or record is None or record.state != "pending":
        return VerifyResult(node_id, "none")
    dirty = await _dirty_pairs(session, node_id)
    expected = record.expected_count
    over = applied is not None and applied > expected
    complete = dirty == 0
    if not over and not complete:
        return VerifyResult(node_id, "pending", expected, applied, dirty, applied is not None)
    mismatch = over or (applied is not None and applied != expected)
    if not mismatch:
        await _store_record(
            session,
            node_id,
            SwitchRecord(
                state="verified",
                at=record.at,
                expected_count=expected,
                usernames_hash=record.usernames_hash,
                by=record.by,
                applied=applied,
                checked=applied is not None,
                ended_at=now,
                probe_ok_at=record.probe_ok_at,
            ),
            now=now,
            actor="worker",
        )
        return VerifyResult(node_id, "verified", expected, applied, dirty, applied is not None)
    node.sync_paused = True
    node.sync_paused_reason = "switch_mismatch"
    node.updated_at = now
    await _store_record(
        session,
        node_id,
        SwitchRecord(
            state="mismatch",
            at=record.at,
            expected_count=expected,
            usernames_hash=record.usernames_hash,
            by=record.by,
            applied=applied,
            ended_at=now,
        ),
        now=now,
        actor="worker",
    )
    await audit.record(
        session,
        actor="worker",
        action="node.switch_mismatch",
        entity_type="node",
        entity_id=node_id,
        summary=(
            f"Нода {node.name}: число изменений при переходе в управление не совпало "
            f"с подтверждённым (ожидалось {expected}, выполнено {applied}); "
            "синхронизация остановлена"
        ),
        diff={"expected": expected, "applied": applied, "dirty": dirty},
        now=now,
    )
    return VerifyResult(node_id, "mismatch", expected, applied, dirty, True)


async def pending_switch_nodes(session: AsyncSession) -> list[int]:
    """Ids of the managed nodes whose switch record is still ``pending`` (the watcher's work)."""
    rows = (
        await session.execute(
            select(Setting.key, Setting.value_json).where(
                Setting.key.startswith(SWITCH_KEY_PREFIX, autoescape=True)
            )
        )
    ).all()
    wanted: list[int] = []
    for key, raw in rows:
        tail = key.removeprefix(SWITCH_KEY_PREFIX)
        if not (tail.isascii() and tail.isdigit()) or raw is None:
            continue
        try:
            data = json.loads(raw)
        except (ValueError, RecursionError):
            continue
        if isinstance(data, dict) and data.get("state") == "pending":
            wanted.append(int(tail))
    if not wanted:
        return []
    managed = set(
        await session.scalars(select(Node.id).where(Node.id.in_(wanted), Node.mode == _MANAGED))
    )
    return sorted(managed)
