"""The alerting loop of the worker (design 9.4, 8.2, 1.3 ``alerting`` row).

:class:`AlertingLoop` turns the database and the worker's volatile state into one
:class:`~mtpanel.domain.alerts_rules.RuleInput`, runs the pure rules, applies the findings with
:class:`~mtpanel.domain.alerts.AlertManager` and enqueues the resulting notifications through
:class:`~mtpanel.domain.outbox.AlertSink`, all in **one** ``write_tx`` (the sink only inserts
rows; nothing in there touches the network).

Once per observation
--------------------
``AlertManager.evaluate`` counts a *clear* finding as one more check (``ok_streak``), so the same
facts must never be judged twice. The loop therefore keeps what it has already judged:

* **node, entry-point and device rules** run from :meth:`AlertingLoop.evaluate` ``(t)``, which the
  fast poller calls after every committed tick. A call whose ``t`` is not newer than the last
  evaluated tick is ignored (a replayed callback, a second wake-up, a clock step back);
* **host rules** (disk, WAL, backups, failed notifications) are judged once per *host
  observation*: every :class:`~mtpanel.worker.hostinfo.HostSnapshot` has a ``generation`` and the
  loop remembers the last one it judged. They are included in the tick evaluation when a new
  snapshot is there, and :meth:`AlertingLoop.safety_net` (the 5-minute fallback of the worker, for
  the time when no poller tick arrives) judges a new snapshot on its own. Each call passes the
  rules it really ran as ``covered_rules`` (``RuleRun.covered``), so one path never retires or
  re-counts the alerts of the other. A snapshot older than ``host_max_age_s`` is not used: stale
  facts are *unknown*, and unknown never raises or clears an alert.

A tick is marked evaluated only after its transaction committed, so a failed evaluation is retried
by the next call for the same tick.

Restart of the worker
---------------------
Nothing about an alert lives in memory: the rows say what was announced, ``alert:{id}:fire`` and
friends are unique, so a restarted worker continues exactly where the previous one stopped and
never sends the same firing message twice.

``node_restarted`` (design 9.4, info)
-------------------------------------
Not a lifecycle rule: it is an *event*. The loop compares ``nodes.process_started_at`` with the
last value it saw (``settings['worker.restart_seen']``, one JSON object ``{node_id: epoch}``,
updated in the same transaction as the alert). The first observation of a node only records the
baseline. A change forward without a job of ours on that node (queued, running, or finished in the
last 10 minutes; read-only ``node.check`` and ``release.fetch`` do not restart telemt) is a
restart nobody asked for: an ``alerts`` row (``rule='node_restarted'``, already ``resolved``, so it
never lingers as an open alert) and one "fire" message with the usual dedup key. The fast tick
report also lists restarted nodes, but its callback only carries the tick time, so the database is
the source of truth here (it also notices a restart that happened while the worker was down).

Thresholds
----------
``settings`` keys ``alerts.*`` (:data:`mtpanel.domain.alerts_rules.SETTING_KEYS`) override the
defaults. A key that is not valid JSON, has an invalid value, or breaks the consistency of the set
is dropped with one warning (repeated only when the problem changes) and the default is used; a
bad setting never stops alerting.
"""

from __future__ import annotations

import asyncio
import json
import logging
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, field, replace
from typing import Any, Final

from sqlalchemy import func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from mtpanel.db.engine import read_session, write_tx
from mtpanel.db.enums import (
    AlertSeverity,
    AlertState,
    JobKind,
    JobStatus,
    NodeMode,
    NodeStatus,
    RolloutState,
    UserStatus,
)
from mtpanel.db.models import (
    Alert,
    AuditLog,
    DeviceOverage,
    EntryPoint,
    IpPresence,
    Job,
    Node,
    NodeUserState,
    Rollout,
    User,
)
from mtpanel.domain import audit
from mtpanel.domain.alerts import (
    DEFAULT_POLICY,
    AlertEvent,
    AlertManager,
    LifecyclePolicy,
    SentMessage,
    expire_mutes,
)
from mtpanel.domain.alerts_rules import (
    ALL_RULES,
    DEFAULT_THRESHOLDS,
    DRIFT_LOOKBACK_S,
    EXPIRY_GRACE_S,
    HOST_RULES,
    SETTING_KEYS,
    DeviceEpisode,
    EntryFacts,
    ExpiredUserFact,
    HostFacts,
    NodeFacts,
    RuleInput,
    SyncState,
    Thresholds,
    node_subject,
    run_rules,
)
from mtpanel.domain.devices import OverageEscalated, OverageOpened
from mtpanel.domain.node_mode import load_switch_record, not_writable_node_ids
from mtpanel.domain.ops_query import load_observe_entries
from mtpanel.domain.outbox import AdminRecipients, AlertSink, enqueue_device_over
from mtpanel.domain.sync_queue import drift_clean_marks
from mtpanel.domain.sync_runtime import SyncRuntime, sync_facts
from mtpanel.domain.tick_writer import OverageRecord, load_device_settings
from mtpanel.i18n.ru import format_dt_msk
from mtpanel.timeutil import Clock, tick_floor
from mtpanel.worker.hostinfo import (
    HostFactsStore,
    HostSnapshot,
    read_setting,
    read_settings_prefix,
    write_setting,
)
from mtpanel.worker.state import NodeRuntime, WorkerState

__all__ = [
    "EPISODE_LOOKBACK_S",
    "LOOP_ALERTING",
    "NODE_RULES",
    "RESTART_EXPLAIN_WINDOW_S",
    "RESTART_RULE",
    "RESTART_SEEN_KEY",
    "AlertingLoop",
    "AlertingReport",
    "ThresholdsLoader",
    "build_rule_input",
    "load_restart_baseline",
    "parse_thresholds",
]

log = logging.getLogger(__name__)

#: Name of the loop in :class:`~mtpanel.worker.state.WorkerState` heartbeats.
LOOP_ALERTING: Final = "alerting"

#: The rules judged from a fast-poll observation (everything that is not a host rule).
NODE_RULES: Final = frozenset(ALL_RULES - HOST_RULES)

#: ``alerts.rule`` of the restart event, and the ``settings`` key of its per-node baseline.
RESTART_RULE: Final = "node_restarted"
RESTART_SEEN_KEY: Final = "worker.restart_seen"
#: A job of ours that is active, or ended within this many seconds, explains a restart.
RESTART_EXPLAIN_WINDOW_S: Final = 600
#: Jobs that cannot restart telemt: a read-only check and a download that is not tied to a node.
_HARMLESS_JOBS: Final = (JobKind.NODE_CHECK.value, JobKind.RELEASE_FETCH.value)

#: Closed device-overage episodes younger than this are fed to the ``device_over`` rule, so an
#: open alert can resolve properly instead of being retired as "vanished".
EPISODE_LOOKBACK_S: Final = 24 * 3600

#: A host snapshot older than this is treated as unknown (the hostinfo loop runs every 60 s).
HOST_MAX_AGE_S: Final = 600

_MAX_PROBLEM_CHARS: Final = 200

RecipientsFactory = Callable[[], AdminRecipients]
ThresholdsFn = Callable[[AsyncSession], Awaitable[Thresholds]]


# ---------------------------------------------------------------------------------------------
# Thresholds
# ---------------------------------------------------------------------------------------------


def _clip(text: str) -> str:
    one_line = " ".join(text.split())
    return one_line if len(one_line) <= _MAX_PROBLEM_CHARS else one_line[:_MAX_PROBLEM_CHARS] + "…"


def parse_thresholds(raw: Mapping[str, str | None]) -> tuple[Thresholds, tuple[str, ...]]:
    """Build :class:`Thresholds` from raw ``alerts.*`` settings (JSON text) and say what was wrong.

    Returns ``(thresholds, problems)``; ``problems`` is empty when everything was fine. Never
    raises: unknown keys are ignored, a value that is not JSON or not valid is dropped alone, and
    if the remaining set is still inconsistent the defaults are used.
    """
    problems: list[str] = []
    values: dict[str, object] = {}
    for key in sorted(raw):
        text = raw[key]
        if key not in SETTING_KEYS:
            problems.append(f"unknown setting {key}")
            continue
        if text is None:
            continue
        try:
            values[key] = json.loads(text)
        except ValueError:
            problems.append(f"{key}: not valid JSON")
        except RecursionError:  # a value nested deeper than the parser allows
            problems.append(f"{key}: not valid JSON")
    try:
        return Thresholds.from_values(values), tuple(problems)
    except ValueError:
        pass
    usable: dict[str, object] = {}
    for key, value in values.items():
        try:
            Thresholds.from_values({key: value})
        except ValueError as exc:
            problems.append(_clip(str(exc)))
        else:
            usable[key] = value
    try:
        return Thresholds.from_values(usable), tuple(problems)
    except ValueError as exc:
        problems.append(_clip(str(exc)) + "; the defaults are used")
        return DEFAULT_THRESHOLDS, tuple(problems)


class ThresholdsLoader:
    """Reads the ``alerts.*`` settings; warns once per distinct problem, never raises."""

    def __init__(self) -> None:
        self._warned: tuple[str, ...] = ()

    async def __call__(self, session: AsyncSession) -> Thresholds:
        raw = await read_settings_prefix(session, "alerts.")
        thresholds, problems = parse_thresholds(raw)
        if problems != self._warned:
            for problem in problems:
                log.warning("alerts settings: %s", problem)
            self._warned = problems
        return thresholds


# ---------------------------------------------------------------------------------------------
# Building the rule input
# ---------------------------------------------------------------------------------------------


async def _node_facts(session: AsyncSession, state: WorkerState) -> tuple[NodeFacts, ...]:
    # Only the columns the rules need: the encrypted API credentials are never loaded here.
    rows = await session.execute(
        select(
            Node.id,
            Node.name,
            Node.status,
            Node.maintenance_until,
            Node.fast_fail_streak,
            Node.telemt_version,
            Node.clock_skew_s,
            Node.max_connections,
            Node.last_full_poll_ok_at,
            Node.last_poll_error,
            Node.created_at,
            Node.updated_at,
        ).order_by(Node.id)
    )
    facts: list[NodeFacts] = []
    for row in rows:
        runtime = state.nodes.get(row.id) or NodeRuntime(row.id)
        # The skew and the connection count are only refreshed by a successful poll: while the last
        # fast poll failed the stored numbers are old, and judging them again would count a stale
        # "all clear" as a fresh check (and resolve an alert about a node nobody can see).
        current = row.fast_fail_streak == 0
        facts.append(
            NodeFacts(
                node_id=row.id,
                name=row.name,
                status=row.status,
                maintenance_until=row.maintenance_until,
                fast_fail_streak=row.fast_fail_streak,
                ssh_reachable=runtime.ssh_reachable,
                ready=runtime.ready,
                version=row.telemt_version,
                clock_skew_s=row.clock_skew_s if current else None,
                connections=runtime.connections if current else None,
                max_connections=row.max_connections,
                censorship_domains=runtime.censorship_domains,
                mirror_ips_seen=runtime.mirror_ips_seen,
                # A node that never had a full poll is judged from the last change of its registry
                # row: registering it, and above all starting its observation, restarts the clock
                # (a node registered long ago and started only now must not alarm at once).
                full_poll_ok_at=(
                    row.last_full_poll_ok_at
                    if row.last_full_poll_ok_at is not None
                    else max(row.created_at, row.updated_at)
                ),
                full_poll_error=(
                    row.last_poll_error
                    if row.last_poll_error and row.last_poll_error.startswith("full:")
                    else None
                ),
            )
        )
    return tuple(facts)


async def _entry_facts(session: AsyncSession) -> tuple[EntryFacts, ...]:
    rows = await session.execute(
        select(
            EntryPoint.id,
            EntryPoint.node_id,
            EntryPoint.kind,
            EntryPoint.label,
            EntryPoint.host,
            EntryPoint.tls_domain,
            EntryPoint.mirror_source_ip,
        )
        .where(EntryPoint.retired_at.is_(None))
        .order_by(EntryPoint.id)
    )
    return tuple(
        EntryFacts(
            entry_id=row.id,
            node_id=row.node_id,
            kind=row.kind,
            label=row.label,
            host=row.host,
            tls_domain=row.tls_domain,
            mirror_source_ip=row.mirror_source_ip,
        )
        for row in rows
    )


async def _device_episodes(session: AsyncSession, now: int) -> tuple[DeviceEpisode, ...]:
    rows = await session.execute(
        select(
            DeviceOverage.id,
            DeviceOverage.user_id,
            DeviceOverage.started_at,
            DeviceOverage.ended_at,
            DeviceOverage.allowed,
            DeviceOverage.max_sustained,
            User.username,
            User.is_system,
        )
        .outerjoin(User, User.id == DeviceOverage.user_id)
        .where(
            or_(
                DeviceOverage.ended_at.is_(None),
                DeviceOverage.ended_at >= now - EPISODE_LOOKBACK_S,
            )
        )
    )
    ordered = sorted(
        (row for row in rows if not row.is_system),
        key=lambda row: (row.ended_at is None, row.ended_at or 0, row.id),
        reverse=True,
    )
    sustain_minutes = (await load_device_settings(session)).sustain_minutes
    return tuple(
        DeviceEpisode(
            user_id=row.user_id,
            username=row.username if row.username is not None else f"#{row.user_id}",
            started_at=row.started_at,
            allowed=row.allowed,
            max_sustained=row.max_sustained,
            ended_at=row.ended_at,
            sustain_minutes=sustain_minutes,
        )
        for row in ordered
    )


#: An IP seen this recently (two fast ticks) counts as "connected now" for ``expiry_not_enforced``.
EXPIRY_PRESENCE_WINDOW_S: Final = 150


async def _expired_user_facts(session: AsyncSession, now: int) -> tuple[ExpiredUserFact, ...]:
    """Expired users that an active managed node still serves (rule ``expiry_not_enforced``).

    Two small queries over expired users only (``expires_at <= now - 5 min``): the observed
    ``enabled`` flag per node, and the recently seen IPs per node. Nodes in ``observe`` mode are
    skipped: the panel does not enforce there, and the node-side sweep is the safety net.
    """
    cutoff = now - EXPIRY_GRACE_S
    user_filters = (
        User.status == UserStatus.ACTIVE.value,
        User.is_system.is_(False),
        User.expires_at.is_not(None),
        User.expires_at <= cutoff,
    )
    node_filters = (
        Node.status == NodeStatus.ACTIVE.value,
        Node.mode == NodeMode.MANAGED.value,
    )
    enabled_rows = await session.execute(
        select(NodeUserState.node_id, NodeUserState.user_id, User.username, User.expires_at)
        .join(User, User.id == NodeUserState.user_id)
        .join(Node, Node.id == NodeUserState.node_id)
        .where(NodeUserState.obs_enabled.is_(True), *user_filters, *node_filters)
    )
    presence_rows = await session.execute(
        select(IpPresence.node_id, IpPresence.user_id, func.count(), User.username, User.expires_at)
        .join(User, User.id == IpPresence.user_id)
        .join(Node, Node.id == IpPresence.node_id)
        .where(IpPresence.last_seen >= now - EXPIRY_PRESENCE_WINDOW_S, *user_filters, *node_filters)
        .group_by(IpPresence.node_id, IpPresence.user_id, User.username, User.expires_at)
    )
    merged: dict[tuple[int, int], ExpiredUserFact] = {}
    for node_id, user_id, username, expires_at in enabled_rows.all():
        merged[(node_id, user_id)] = ExpiredUserFact(
            node_id=node_id,
            user_id=user_id,
            username=username,
            expires_at=expires_at or 0,
            node_enabled=True,
        )
    for node_id, user_id, ips, username, expires_at in presence_rows.all():
        known = merged.get((node_id, user_id))
        merged[(node_id, user_id)] = ExpiredUserFact(
            node_id=node_id,
            user_id=user_id,
            username=username,
            expires_at=expires_at or 0,
            node_enabled=known.node_enabled if known is not None else None,
            active_ips=int(ips),
        )
    return tuple(merged[key] for key in sorted(merged))


async def _rollout_active(session: AsyncSession) -> bool:
    found = await session.scalar(
        select(Rollout.id)
        .where(Rollout.state.in_((RolloutState.RUNNING.value, RolloutState.HALTED.value)))
        .limit(1)
    )
    return found is not None


# ---------------------------------------------------------------------------------------------
# Sync facts (M3: sync_error, node_drift, node_unknown_users, node_api_auth, node_runtime_lag,
# secret_unobservable, sync_paused_mass_change, panel_clock_skew)
# ---------------------------------------------------------------------------------------------

#: ``node_user_state.last_error_class`` values that count as a permanent sync error (design 5.4).
_PERMANENT_SYNC_ERRORS: Final = ("bad_request", "not_converged")
#: A 409 becomes an alert after this many attempts ("up to 3 immediate retries, then an alert").
_CONFLICT_ATTEMPTS: Final = 3
#: A failed switch is reported for this long.
_SWITCH_FAILURE_TTL_S: Final = 24 * 3600


def _is_auth_error(token: str | None) -> bool:
    """``nodes.last_poll_error`` is the token ``auth`` (a full poll's has a ``full:`` prefix)."""
    return token is not None and token.removeprefix("full:") == "auth"


async def _by_node(session: AsyncSession, statement: Any) -> dict[int, int]:
    return {int(row[0]): int(row[1] or 0) for row in (await session.execute(statement)).all()}


async def _sync_extras(
    session: AsyncSession, now: int, facts: tuple[NodeFacts, ...]
) -> tuple[NodeFacts, ...]:
    """Add the sync facts of the M3 rules to ``facts`` (see :class:`NodeFacts`)."""
    if not facts:
        return facts
    ids = [fact.node_id for fact in facts]
    node_rows = {
        int(row.id): row
        for row in (
            await session.execute(
                select(
                    Node.id,
                    Node.mode,
                    Node.sync_paused,
                    Node.sync_paused_reason,
                    Node.last_poll_error,
                ).where(Node.id.in_(ids))
            )
        ).all()
    }
    auth_nodes = set(
        await session.scalars(
            select(NodeUserState.node_id)
            .where(NodeUserState.node_id.in_(ids), NodeUserState.last_error_class == "auth")
            .distinct()
        )
    )
    error_stmt = (
        select(NodeUserState.node_id, func.count())
        .where(
            NodeUserState.node_id.in_(ids),
            or_(
                NodeUserState.last_error_class.in_(_PERMANENT_SYNC_ERRORS),
                (NodeUserState.last_error_class == "conflict")
                & (NodeUserState.attempts >= _CONFLICT_ATTEMPTS),
            ),
        )
        .group_by(NodeUserState.node_id)
    )
    error_pairs = await _by_node(session, error_stmt)
    error_class_rows = (
        await session.execute(
            select(NodeUserState.node_id, NodeUserState.last_error_class)
            .where(
                NodeUserState.node_id.in_(ids),
                NodeUserState.last_error_class.in_((*_PERMANENT_SYNC_ERRORS, "conflict")),
            )
            .order_by(NodeUserState.node_id, NodeUserState.last_attempt_at.desc())
        )
    ).all()
    error_class: dict[int, str] = {}
    for node_id, klass in error_class_rows:
        error_class.setdefault(int(node_id), str(klass))
    # Drift counts only while it is unresolved: rows older than the node's last clean drift
    # check (nothing found, nothing waiting to be re-applied) are history, not a current problem.
    clean_at = await drift_clean_marks(session)
    drift_rows = (
        await session.execute(
            select(
                AuditLog.entity_id,
                AuditLog.at,
                func.coalesce(func.json_extract(AuditLog.diff_json, "$.users"), 0),
            ).where(
                AuditLog.action == "node.drift",
                AuditLog.entity_type == "node",
                AuditLog.at >= now - DRIFT_LOOKBACK_S,
            )
        )
    ).all()
    drift: dict[int, int] = {}
    for entity_id, at, users in drift_rows:
        node_key = int(entity_id)
        if node_key in clean_at and at <= clean_at[node_key]:
            continue
        drift[node_key] = drift.get(node_key, 0) + int(users or 0)
    unwritable = await not_writable_node_ids(session)
    lag_stmt = (
        select(NodeUserState.node_id, func.count())
        .join(Node, Node.id == NodeUserState.node_id)
        .where(
            NodeUserState.node_id.in_(ids),
            NodeUserState.obs_present.is_(True),
            NodeUserState.not_in_runtime_since.is_not(None),
            Node.last_full_poll_ok_at > NodeUserState.not_in_runtime_since,
        )
        .group_by(NodeUserState.node_id)
    )
    lag = await _by_node(session, lag_stmt)
    secret_stmt = (
        select(NodeUserState.node_id, func.count())
        .join(User, User.id == NodeUserState.user_id)
        .where(
            NodeUserState.node_id.in_(ids),
            NodeUserState.obs_present.is_(True),
            NodeUserState.obs_secret_fp.is_(None),
            User.status != UserStatus.DELETED.value,
        )
        .group_by(NodeUserState.node_id)
    )
    secret = await _by_node(session, secret_stmt)
    summaries = await load_observe_entries(session, ids)
    sample_names = {
        name
        for entry in summaries.values()
        if entry.summary is not None
        for name in entry.summary.samples.get("unknown_user", ())
    }
    live_names = (
        set(
            await session.scalars(
                select(User.username).where(
                    User.username.in_(sorted(sample_names)),
                    User.status != UserStatus.DELETED.value,
                )
            )
        )
        if sample_names
        else set()
    )

    out: list[NodeFacts] = []
    for fact in facts:
        row = node_rows.get(fact.node_id)
        if row is None:
            out.append(fact)
            continue
        managed = row.mode == NodeMode.MANAGED.value
        poll_error = row.last_poll_error
        summary = summaries[fact.node_id].summary if fact.node_id in summaries else None
        unknown: int | None = None
        names: tuple[str, ...] = ()
        if summary is not None:
            listed = summary.samples.get("unknown_user", ())
            handled = sum(1 for name in listed if name in live_names)
            unknown = max(summary.unknown_users - handled, 0)
            names = tuple(name for name in listed if name not in live_names)
        record = await load_switch_record(session, fact.node_id)
        not_writable = fact.node_id in unwritable and not managed
        switch_failed = (
            not not_writable
            and record is not None
            and record.state == "failed"
            and not managed
            and record.ended_at is not None
            and now - record.ended_at <= _SWITCH_FAILURE_TTL_S
        )
        out.append(
            replace(
                fact,
                mode=row.mode,
                poll_error=poll_error,
                auth_rejected=_is_auth_error(poll_error)
                or (managed and fact.node_id in auth_nodes),
                sync_paused=bool(row.sync_paused),
                sync_paused_reason=row.sync_paused_reason,
                sync_error_pairs=error_pairs.get(fact.node_id, 0) if managed else None,
                sync_error_class=error_class.get(fact.node_id) if managed else None,
                switch_failure=(record.error_class or "failed")
                if switch_failed and record
                else None,
                drift_pairs=drift.get(fact.node_id, 0),
                not_writable=not_writable,
                unknown_users=unknown,
                unknown_names=names,
                runtime_lag_users=lag.get(fact.node_id, 0),
                secret_unobservable_users=secret.get(fact.node_id, 0),
            )
        )
    return tuple(out)


async def _sync_state(session: AsyncSession, now: int, runtime: SyncRuntime | None) -> SyncState:
    snapshot = await sync_facts(session, now, runtime)
    return SyncState(
        global_paused=snapshot.global_paused,
        safe_mode=snapshot.safe_mode,
        clock_suspended=snapshot.clock_suspended,
        clock_ahead_s=snapshot.clock_ahead_s,
        clock_nodes_used=snapshot.clock_nodes_used,
    )


async def build_rule_input(
    session: AsyncSession,
    state: WorkerState,
    now: int,
    host: HostFacts | None,
    sync_runtime: SyncRuntime | None = None,
) -> RuleInput:
    """Collect the facts of one evaluation round from the database and the worker state.

    ``sync_runtime`` (the reconciler's) gives the clock guard its hysteresis; without it the
    clock facts are computed from the stored node skews alone.
    """
    pinned = await read_setting(session, "telemt.pinned_version")
    return RuleInput(
        now=now,
        nodes=await _sync_extras(session, now, await _node_facts(session, state)),
        sync=await _sync_state(session, now, sync_runtime),
        entry_points=await _entry_facts(session),
        device_episodes=await _device_episodes(session, now),
        host=host,
        pinned_version=pinned if isinstance(pinned, str) and pinned.strip() else None,
        rollout_active=await _rollout_active(session),
        expired_users=await _expired_user_facts(session, now),
    )


# ---------------------------------------------------------------------------------------------
# node_restarted
# ---------------------------------------------------------------------------------------------


def _parse_baseline(raw: object) -> dict[int, int]:
    """``{node_id: process_started_at}`` from the stored JSON object; bad entries are dropped."""
    out: dict[int, int] = {}
    if not isinstance(raw, dict):
        return out
    for key, value in raw.items():
        try:
            node_id = int(key)
        except (TypeError, ValueError):
            continue
        if isinstance(value, int) and not isinstance(value, bool) and node_id > 0:
            out[node_id] = value
    return out


async def load_restart_baseline(session: AsyncSession) -> dict[int, int]:
    """The last ``process_started_at`` seen per node (empty before the first evaluation)."""
    return _parse_baseline(await read_setting(session, RESTART_SEEN_KEY))


async def _explained_by_job(session: AsyncSession, node_id: int, now: int) -> bool:
    """Is there a job of ours on this node that may have restarted telemt?"""
    active = (JobStatus.QUEUED.value, JobStatus.RUNNING.value)
    finished = (JobStatus.SUCCEEDED.value, JobStatus.FAILED.value)
    horizon = now - RESTART_EXPLAIN_WINDOW_S
    found = await session.scalar(
        select(Job.id)
        .where(
            Job.node_id == node_id,
            Job.kind.not_in(_HARMLESS_JOBS),
            or_(
                Job.status.in_(active),
                (Job.status.in_(finished)) & (Job.finished_at >= horizon),
            ),
        )
        .limit(1)
    )
    return found is not None


async def _record_restart(
    session: AsyncSession,
    sink: AlertSink,
    *,
    node_id: int,
    name: str,
    started_at: int,
    previous: int,
    now: int,
) -> None:
    """Write the (already resolved) ``node_restarted`` event row and queue its message."""
    details = {
        "Узел": name,
        "Процесс запущен": format_dt_msk(started_at),
        "Предыдущий запуск": format_dt_msk(previous),
    }
    alert = Alert(
        rule=RESTART_RULE,
        subject_key=node_subject(node_id),
        severity=AlertSeverity.INFO.value,
        state=AlertState.RESOLVED.value,
        title=str(audit.mask_secrets(f"Узел «{name}» перезапущен")),
        details_json=json.dumps(
            audit.mask_secrets(details), ensure_ascii=False, separators=(",", ":")
        ),
        first_at=now,
        last_at=now,
        fired_at=now,
        resolved_at=now,
        ok_streak=0,
        transitions=2,
        last_notified_at=now,
        notify_count=1,
    )
    session.add(alert)
    await session.flush()
    await sink.enqueue("fire", alert)
    log.info("alert fired: rule=%s subject=%s id=%s", RESTART_RULE, alert.subject_key, alert.id)


async def _process_restarts(session: AsyncSession, sink: AlertSink, now: int) -> tuple[int, ...]:
    """Compare ``nodes.process_started_at`` with the baseline; return the ids that were reported."""
    rows = await session.execute(
        select(Node.id, Node.name, Node.status, Node.process_started_at).order_by(Node.id)
    )
    nodes = {row.id: row for row in rows}
    baseline = await load_restart_baseline(session)
    updated = {node_id: value for node_id, value in baseline.items() if node_id in nodes}
    reported: list[int] = []
    for node_id, row in nodes.items():
        started = row.process_started_at
        if started is None or row.status not in (NodeStatus.ACTIVE.value, NodeStatus.ERROR.value):
            continue
        previous = updated.get(node_id)
        updated[node_id] = started
        if previous is None or previous == started or started < previous:
            continue  # first sight, no change, or the value went back (not a restart)
        if await _explained_by_job(session, node_id, now):
            continue
        await _record_restart(
            session,
            sink,
            node_id=node_id,
            name=row.name,
            started_at=started,
            previous=previous,
            now=now,
        )
        reported.append(node_id)
    if updated != baseline:
        await write_setting(
            session, RESTART_SEEN_KEY, {str(k): v for k, v in updated.items()}, now=now
        )
    return tuple(reported)


# ---------------------------------------------------------------------------------------------
# The loop
# ---------------------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class AlertingReport:
    """What the last evaluation did (for logs and tests)."""

    tick: int | None
    now: int
    rules: frozenset[str]
    events: tuple[AlertEvent, ...] = ()
    messages: tuple[SentMessage, ...] = ()
    restarts: tuple[int, ...] = field(default_factory=tuple)


class AlertingLoop:
    """Evaluates the alert rules once per observation (see the module docstring)."""

    def __init__(
        self,
        sessionmaker: async_sessionmaker[AsyncSession],
        state: WorkerState,
        clock: Clock,
        outbox_recipients_factory: RecipientsFactory,
        *,
        thresholds_loader: ThresholdsFn | None = None,
        host_store: HostFactsStore | None = None,
        host_max_age_s: int = HOST_MAX_AGE_S,
        policy: LifecyclePolicy = DEFAULT_POLICY,
        sync_runtime: SyncRuntime | None = None,
    ) -> None:
        self._sync_runtime = sync_runtime
        self._sm = sessionmaker
        self._state = state
        self._clock = clock
        self._recipients = outbox_recipients_factory
        self._thresholds: ThresholdsFn = (
            thresholds_loader if thresholds_loader is not None else ThresholdsLoader()
        )
        self._host_store = host_store
        self._host_max_age_s = host_max_age_s
        self._policy = policy
        self._lock = asyncio.Lock()
        self._last_tick: int | None = None
        self._last_host_generation = 0
        self.last_report: AlertingReport | None = None

    @property
    def last_tick(self) -> int | None:
        """The newest tick that was evaluated and committed (``None`` before the first)."""
        return self._last_tick

    # -- host facts ---------------------------------------------------------------------------

    def _new_host_snapshot(self, now: int) -> HostSnapshot | None:
        """The latest host snapshot if it is fresh and has not been judged yet."""
        if self._host_store is None:
            return None
        snapshot = self._host_store.latest()
        if snapshot is None or snapshot.generation <= self._last_host_generation:
            return None
        if now - snapshot.gathered_at > self._host_max_age_s:
            return None
        return snapshot

    # -- evaluation ---------------------------------------------------------------------------

    async def evaluate(self, t: int) -> None:
        """Judge the observation of fast tick ``t`` (called by the poller after each tick).

        A tick that is not newer than the last evaluated one is ignored, so two calls for the same
        tick advance no ``ok_streak`` twice.
        """
        async with self._lock:
            if self._last_tick is not None and t <= self._last_tick:
                log.debug("alerting: tick %s already evaluated; skipped", t)
                return
            snapshot = self._new_host_snapshot(self._clock.now())
            rules = NODE_RULES | HOST_RULES if snapshot is not None else NODE_RULES
            await self._run(rules, snapshot, tick=t, with_restarts=True)
            self._last_tick = t
            if snapshot is not None:
                self._last_host_generation = snapshot.generation

    async def has_pollable_nodes(self) -> bool:
        """Is there a node the fast poller would poll (status ``active`` or ``error``)?"""
        async with read_session(self._sm) as session:
            found = await session.scalar(
                select(Node.id)
                .where(Node.status.in_((NodeStatus.ACTIVE.value, NodeStatus.ERROR.value)))
                .limit(1)
            )
        return found is not None

    async def safety_net(self) -> bool:
        """The periodic fallback (the worker calls it every 5 minutes); ``True`` if rules ran.

        * A **new** fresh host snapshot is judged with the host rules, unless a tick evaluation
          already consumed it (then there is nothing new and no alert is touched).
        * When there is **no pollable node** (all paused, removed or none yet) the fast poller has
          nothing to observe and never calls :meth:`evaluate`; the node and entry-point rules are
          then judged here, once per minute at most, so that alerts of a removed node are retired.
          With pollable nodes the node rules are never judged here: a hung poller must not make
          stale facts count as fresh "clear" checks.
        """
        async with self._lock:
            now = self._clock.now()
            snapshot = self._new_host_snapshot(now)
            tick = tick_floor(now)
            idle = not await self.has_pollable_nodes()
            nodes_due = idle and (self._last_tick is None or tick > self._last_tick)
            if not nodes_due and snapshot is None:
                self._state.beat(LOOP_ALERTING, now)
                return False
            rules = (NODE_RULES if nodes_due else frozenset()) | (
                HOST_RULES if snapshot is not None else frozenset()
            )
            await self._run(
                rules, snapshot, tick=tick if nodes_due else None, with_restarts=nodes_due
            )
            if nodes_due:
                self._last_tick = tick
            if snapshot is not None:
                self._last_host_generation = snapshot.generation
            return True

    async def _run(
        self,
        rules: frozenset[str],
        snapshot: HostSnapshot | None,
        *,
        tick: int | None,
        with_restarts: bool,
    ) -> None:
        async with write_tx(self._sm) as session:
            now = self._clock.now()
            thresholds = await self._thresholds(session)
            host = snapshot.facts if snapshot is not None else None
            rule_input = await build_rule_input(session, self._state, now, host, self._sync_runtime)
            run = run_rules(rule_input, thresholds, only=rules)
            sink = AlertSink(session, self._recipients(), self._clock)
            report = await AlertManager(sink, self._policy).evaluate(
                session, run.findings, now, covered_rules=run.covered
            )
            restarts = await _process_restarts(session, sink, now) if with_restarts else ()
            await expire_mutes(session, now)
        self.last_report = AlertingReport(
            tick=tick,
            now=now,
            rules=run.covered,
            events=report.events,
            messages=report.messages,
            restarts=restarts,
        )
        self._state.beat(LOOP_ALERTING, now)

    # -- device overage notifications ---------------------------------------------------------

    async def enqueue_overage(self, session: AsyncSession, record: OverageRecord) -> None:
        """Queue the admin message of a device-overage event (the poller's ``enqueue_overage``).

        Runs inside the tick's transaction. ``opened`` -> ``devover:{id}``; ``escalated`` ->
        ``devover:{id}:max:{n}``; ``closed`` sends nothing. Idempotent through the dedup key.
        """
        event = record.event
        if not isinstance(event, OverageOpened | OverageEscalated):
            return  # a closed episode sends nothing
        user = await session.get(User, event.user_id)
        episode = await session.get(DeviceOverage, record.episode_id)
        started_at = episode.started_at if episode is not None else event.t
        username = user.username if user is not None else f"#{event.user_id}"
        display = (user.display_name or user.username) if user is not None else username
        escalated = isinstance(event, OverageEscalated)
        notification = await enqueue_device_over(
            session,
            recipients=self._recipients(),
            episode_id=record.episode_id,
            username=username,
            display_name=display,
            devices=event.sustained,
            allowed=event.allowed,
            started_at=started_at,
            max_devices=event.sustained if escalated else None,
            user_id=event.user_id,
            now=self._clock.now(),
        )
        if notification is not None and record.dedup_key not in (None, notification.dedup_key):
            log.warning(
                "device overage %s: notification key differs from the tick record",
                record.episode_id,
            )
