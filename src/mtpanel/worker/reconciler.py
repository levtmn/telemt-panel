"""The reconciler: the worker loop that applies the desired state to the nodes (design 5.1-5.6).

Level-based, not event-based. Every change of a user bumps ``users.rev`` in the same transaction;
a ``node_user_state`` row with ``applied_rev < users.rev`` is *dirty*. Each pass (every 2 s) takes
the dirty pairs of the **managed** nodes (:func:`mtpanel.domain.sync_queue.select_dirty`, cuts
first), groups them by node and works through each node serially (different nodes in parallel,
at most ``concurrency`` at once). A node that is down simply keeps its rows dirty; when it comes
back a chain such as "renewal, cancellation, renewal" has collapsed into one mutation because only
the *latest* desired state is ever applied.

One pair (design 5.3, followed literally)
-----------------------------------------
1. ONE snapshot (user, node flags, cached observation) and the process-wide gate (restore safe mode,
   global pause) from one read session; ``rev0`` is the snapshot's ``rev``.
2. ``desired()``. ``Absent`` (a deleted user): ``DELETE`` (200/202/404 are all fine; a fresh cached
   observation that already says "absent" saves the request). Otherwise the observation is the
   cached one when ``obs_at >= now - 600`` and complete, else ``GET /v1/users/{u}`` (404 means
   absent).
3. :func:`~mtpanel.domain.diff.plan_mutation` plans the single call (create / enable / disable /
   patch of only the differing fields; the secret only when the observed fingerprint is known and
   different) and :func:`~mtpanel.domain.diff.mutation_to_request` is the source of truth for the
   method, path and body: the client call below is fed from that request, and the integration tests
   compare the wire with it. A 409 ``user_exists`` on create is a race: GET, then the patch branch;
   a 404 on enable/disable/patch means the cache was stale: create. The answer (a ``UserInfo``) is
   the new observation; if it still differs from the desired state the step is repeated **once**,
   after that the pair is reported as ``not_converged`` (it never loops).
4. The result is recorded in **one** ``write_tx`` (:func:`~mtpanel.domain.sync_queue.record_success`
   is a compare-and-set on ``applied_rev < rev0``). No network ``await`` ever happens inside a write
   transaction. HTTP 201/202 and ``in_runtime = false`` are successes; ``not_in_runtime_since``
   starts the ``node_runtime_lag`` bookkeeping exactly like the poller does.

Errors (design 5.4)
-------------------
==================  ========================================================================
transport, server   backoff for the pair *and* a hold on the node (it is skipped for the same
                    backoff; one probe pair per hold tells when it is back, then the pairs'
                    waits are released at once)
auth 401/403        the node becomes ``error`` (the client has already tried ``api_auth_prev``),
                    pairs and node wait 10 minutes
read_only           telemt answers 403 ``read_only``: the node is read-only (it went back to the
                    old layout, or its API is read-only), which no retry fixes; reported in
                    ``read_only_nodes``. The node is switched back to ``observe`` at once
                    (:func:`mtpanel.domain.node_mode.switch_to_observe_not_writable`, alert
                    ``node_not_writable``); nothing more is sent to it
bad_request 400     the pair retries every 10 minutes (the pass goes on with other pairs)
conflict 409        ``revision_conflict`` / ``config_patch_not_atomic``: three immediate retries on
                    the next passes, then backoff; ``last_user_forbidden`` waits 10 minutes
==================  ========================================================================

Safety
------
Nothing here ever mutates a node that is in ``observe`` mode, is paused (``sync_paused`` or the
global pause), while the restore safe mode is on, or while the panel clock guard trips: the pass
is refused with ``blocked`` set, and the per-pair snapshot repeats the check of the node's mode,
status and pause at mutation time. The mass-change guard (:class:`~mtpanel.domain.sync_runtime.
SyncRuntime`) is asked *before* a ``DELETE`` or an ``enabled true -> false`` is sent; when it would
trip, the node is paused, the pair is **not** applied and the node's pass ends. Automation never
deletes an unknown user: only users the panel itself has marked ``deleted`` are deleted.

Secrets never reach logs, errors or reports: only counts, ids and error classes are logged, and
``last_error`` is scrubbed (``record_failure``).
"""

from __future__ import annotations

import asyncio
import logging
import math
import random
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from typing import Final, Literal

from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from mtpanel.db.engine import read_session, write_tx
from mtpanel.db.enums import NodeMode, NodeStatus
from mtpanel.db.models import Node, Setting
from mtpanel.domain import node_mode
from mtpanel.domain.desired import Absent, Desired, Present, desired_hash
from mtpanel.domain.diff import (
    Create,
    Delete,
    Disable,
    Enable,
    Mutation,
    Nothing,
    Observed,
    Patch,
    Request,
    mutation_to_request,
    plan_mutation,
)
from mtpanel.domain.sync_queue import (
    DEFAULT_PAIR_LIMIT,
    DirtyPair,
    DriftReport,
    ObsUpdate,
    PairSnapshot,
    UserCounts,
    detect_drift,
    ensure_state_rows,
    load_gate,
    load_snapshot,
    record_failure,
    record_success,
    release_node_retries,
    select_dirty,
    user_counts,
)
from mtpanel.domain.sync_runtime import (
    ALLOW_KEY_PREFIX,
    ALLOW_SET_KEY_PREFIX,
    GuardDecision,
    RequestsReport,
    SyncRuntime,
)
from mtpanel.redact import redact_text
from mtpanel.telemt.client import TelemtClient
from mtpanel.telemt.errors import (
    PERIODIC_RETRY_SECONDS,
    TelemtAuthError,
    TelemtBadRequest,
    TelemtConflict,
    TelemtError,
    TelemtNotFound,
    TelemtTransportError,
    backoff_seconds,
)
from mtpanel.telemt.models import DeleteResult, Reply, UserInfo, UserLimits
from mtpanel.timeutil import Clock
from mtpanel.worker.clients import NodeClientPool, NodeCredentialError
from mtpanel.worker.hostinfo import TRANSIENT_DB_ERRORS
from mtpanel.worker.observe import (
    ObservedUser,
    obs_row_absent,
    obs_row_present,
    observed_user,
)
from mtpanel.worker.state import WorkerState

__all__ = [
    "ENSURE_ROWS_EVERY_S",
    "LOOP_RECONCILER",
    "MAX_ROUNDS",
    "NODE_BUDGET_S",
    "RECONCILER_PERIOD_S",
    "FailurePlan",
    "NodePassReport",
    "ReconcilePassReport",
    "Reconciler",
    "StopWaiter",
    "classify_failure",
    "guard_kind",
    "maintenance_allows",
]

_log = logging.getLogger("mtpanel.worker.reconciler")

#: Heartbeat name of the loop (design 1.3).
LOOP_RECONCILER: Final = "reconciler"
#: Period of the loop (design 1.3).
RECONCILER_PERIOD_S: Final = 2.0
#: Mutation steps per pair: the planned call and "repeat once immediately" (design 5.3).
MAX_ROUNDS: Final = 2
#: The safety net that creates missing ``node_user_state`` rows runs this often.
ENSURE_ROWS_EVERY_S: Final = 60
#: A node that failed in an unexpected way (a bug) is left alone this long; a busy database
#: only briefly.
UNEXPECTED_HOLD_S: Final = 30
DB_BUSY_HOLD_S: Final = 2
#: A node's share of one pass: after this many seconds (and at least one pair) its pass ends and
#: the rest waits for the next one, so a slow node cannot delay the others past the 10 s goal.
NODE_BUDGET_S: Final = 5.0
_MANAGED: Final = NodeMode.MANAGED.value

type StopWaiter = Callable[[asyncio.Event, float], Awaitable[bool]]
type GuardKind = Literal["delete", "disable"]
type Answer = Reply[UserInfo] | Reply[DeleteResult] | None


async def _wait_for_stop(stop: asyncio.Event, timeout_s: float) -> bool:
    """Sleep up to ``timeout_s`` seconds; True when ``stop`` was set."""
    if stop.is_set():
        return True
    try:
        async with asyncio.timeout(max(timeout_s, 0.0)):
            await stop.wait()
    except TimeoutError:
        return False
    return True


# ---------------------------------------------------------------------------
# Pure helpers
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class FailurePlan:
    """How a failed call is handled (see the table in the module docstring).

    ``error_class`` is what ``last_error_class`` stores; ``node_level`` failures put a hold on the
    whole node and end its pass; ``retry_in_s`` is a fixed wait (``None``: the pair's own backoff
    from :func:`~mtpanel.telemt.errors.retry_delay`); ``mark_node_error`` sets the node status to
    ``error`` (an authorization failure).
    """

    error_class: str
    node_level: bool
    retry_in_s: float | None = None
    mark_node_error: bool = False


def classify_failure(exc: TelemtError) -> FailurePlan:
    """The reaction to a failed call of the telemt client (design 5.4)."""
    if isinstance(exc, TelemtAuthError):
        if exc.code == "read_only":
            return FailurePlan("read_only", True, PERIODIC_RETRY_SECONDS)
        return FailurePlan("auth", True, PERIODIC_RETRY_SECONDS, mark_node_error=True)
    if isinstance(exc, TelemtBadRequest):
        return FailurePlan("bad_request", False, PERIODIC_RETRY_SECONDS)
    if isinstance(exc, TelemtConflict):
        return FailurePlan("conflict", False)
    if isinstance(exc, TelemtNotFound):
        return FailurePlan("not_found", False, PERIODIC_RETRY_SECONDS)
    if isinstance(exc, TelemtTransportError):
        return FailurePlan("transport", True)
    return FailurePlan("server", True)


def guard_kind(mutation: Mutation, obs: Observed | None) -> GuardKind | None:
    """Which mass-change window the mutation would count in, or ``None``.

    A ``DELETE`` counts as a delete. An ``enabled true -> false`` transition (a ``Disable``, or a
    ``Patch`` that sets ``enabled`` to false) counts as a disable, but only when the node is
    *known* to hold the user enabled: creating a user as disabled, or disabling one that is
    already disabled, is no transition. Whether the transition is an expiry cut is the guard's
    business (it looks at the user's ``expires_at``).
    """
    if isinstance(mutation, Delete):
        return "delete"
    if obs is None or not obs.present or not obs.enabled:
        return None
    if isinstance(mutation, Disable):
        return "disable"
    if isinstance(mutation, Patch) and mutation.fields.get("enabled") is False:
        return "disable"
    return None


def maintenance_allows(wanted: Desired) -> bool:
    """During a node's maintenance only mutations with ``enabled = false`` go through (5.2)."""
    return isinstance(wanted, Present) and not wanted.enabled


def _opt_int(value: object) -> int | None:
    return None if value is None else int(str(value))


def _limits_of(body: Mapping[str, object]) -> UserLimits:
    tag = body.get("user_ad_tag")
    return UserLimits(
        user_ad_tag=None if tag is None else str(tag),
        max_tcp_conns=_opt_int(body.get("max_tcp_conns")),
        data_quota_bytes=_opt_int(body.get("data_quota_bytes")),
        rate_limit_up_bps=_opt_int(body.get("rate_limit_up_bps")),
        rate_limit_down_bps=_opt_int(body.get("rate_limit_down_bps")),
        max_unique_ips=_opt_int(body.get("max_unique_ips")),
    )


async def send_mutation(client: TelemtClient, username: str, mutation: Mutation) -> Answer:
    """Send ``mutation`` through the client's typed call, fed from :func:`mutation_to_request`.

    The request built by ``mutation_to_request`` is the one source of the body: the create call
    gets its secret / enabled / expiry / limits from it and the patch call the merge patch itself,
    so what goes over the wire is exactly ``Request(method, path, json)`` (the integration tests
    assert it). ``Delete`` answers ``None`` when the node did not have the user. ``Nothing`` is a
    programming error.
    """
    request: Request | None = mutation_to_request(username, mutation)
    if request is None:
        raise ValueError("there is nothing to send")
    body: Mapping[str, object] = request.json or {}
    match mutation:
        case Create():
            expiration = body.get("expiration_rfc3339")
            return await client.create_user(
                username,
                str(body["secret"]),
                enabled=bool(body["enabled"]),
                expiration=None if expiration is None else str(expiration),
                limits=_limits_of(body),
            )
        case Patch():
            return await client.patch_user(username, body)
        case Enable():
            return await client.enable_user(username)
        case Disable():
            return await client.disable_user(username)
        case Delete():
            return await client.delete_user(username)
        case Nothing():
            raise ValueError("there is nothing to send")


# ---------------------------------------------------------------------------
# Reports
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class NodePassReport:
    """What one node's work in a pass came to.

    ``synced`` pairs were recorded as applied (``converged`` of them without any request because
    the cached observation was already right); ``requests`` counts every call issued to the node
    (GET included) and ``mutations`` the mutating ones (POST / PATCH / DELETE / enable / disable)
    issued. ``stopped`` says why the node's pass ended early (``transport``, ``server``, ``auth``,
    ``read_only``, ``credential``, ``guard``, ``gate``, ``not_eligible``, ``stopping``, ``budget``,
    ``unexpected``) or is ``None``.
    """

    node_id: int
    selected: int = 0
    synced: int = 0
    converged: int = 0
    failed: int = 0
    skipped: int = 0
    requests: int = 0
    mutations: int = 0
    stopped: str | None = None


@dataclass(frozen=True, slots=True)
class ReconcilePassReport:
    """The outcome of one :meth:`Reconciler.run_pass`.

    ``blocked`` is why nothing was done (``safe_mode``, ``global_pause``, ``clock_guard``) or
    ``None``. ``tripped_nodes`` were paused by the mass-change guard in this pass,
    ``read_only_nodes`` answered 403 ``read_only`` and ``auth_error_nodes`` rejected the
    credentials. ``busy_nodes`` were skipped because an earlier pass still works on them.
    """

    now: int
    blocked: str | None = None
    selected: int = 0
    synced: int = 0
    converged: int = 0
    failed: int = 0
    skipped: int = 0
    requests: int = 0
    mutations: int = 0
    tripped_nodes: tuple[int, ...] = ()
    read_only_nodes: tuple[int, ...] = ()
    auth_error_nodes: tuple[int, ...] = ()
    busy_nodes: tuple[int, ...] = ()
    nodes: tuple[NodePassReport, ...] = ()
    drift: DriftReport | None = None
    requests_applied: RequestsReport | None = None


@dataclass(slots=True)
class _Tally:
    """The mutable counters of one node's work (frozen into a :class:`NodePassReport`)."""

    node_id: int
    selected: int = 0
    synced: int = 0
    converged: int = 0
    failed: int = 0
    skipped: int = 0
    requests: int = 0
    mutations: int = 0
    stopped: str | None = None
    tripped: bool = False
    read_only: bool = False
    auth_error: bool = False
    #: The instant to use for the next pair (see :meth:`Reconciler.run_pass`).
    now: Callable[[], int] = lambda: 0

    def freeze(self) -> NodePassReport:
        return NodePassReport(
            node_id=self.node_id,
            selected=self.selected,
            synced=self.synced,
            converged=self.converged,
            failed=self.failed,
            skipped=self.skipped,
            requests=self.requests,
            mutations=self.mutations,
            stopped=self.stopped,
        )


@dataclass(slots=True)
class _Hold:
    """A node left alone until ``until`` after a node-level failure (set at ``at``)."""

    until: int
    failures: int
    error_class: str
    at: int = 0


@dataclass(slots=True)
class _Progress:
    """What a pair has learned so far (so a late error does not lose a successful step)."""

    obs: Observed | None
    known: bool
    update: ObsUpdate | None = None
    revision: str | None = None
    since: int | None = None
    rounds: int = 0


class _Tripped(Exception):
    """The mass-change guard refused a mutation: stop the node's pass."""

    def __init__(self, decision: GuardDecision) -> None:
        super().__init__(decision.reason)
        self.decision = decision


class _Blocked(Exception):
    """A switch was flipped between the snapshot and the mutation: send nothing, end the pass."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class _Diverged(Exception):
    """The node still differs from the desired state after the repeated step."""


# ---------------------------------------------------------------------------
# The reconciler
# ---------------------------------------------------------------------------


class Reconciler:
    """Applies the desired state to the managed nodes (see the module docstring).

    ``pool`` leases the telemt clients (network I/O only goes through ``pool.lease(node)``),
    ``runtime`` is the mass-change guard state, ``concurrency`` bounds how many nodes are worked
    on at once, ``limit`` is the ``LIMIT`` of the dirty query, ``wait`` the (injectable) sleeper of
    :meth:`run_forever` and ``rand`` the jitter source of the backoff.
    """

    def __init__(
        self,
        sessionmaker: async_sessionmaker[AsyncSession],
        pool: NodeClientPool,
        state: WorkerState,
        clock: Clock,
        runtime: SyncRuntime,
        *,
        concurrency: int = 4,
        limit: int = DEFAULT_PAIR_LIMIT,
        period_s: float = RECONCILER_PERIOD_S,
        wait: StopWaiter = _wait_for_stop,
        rand: Callable[[], float] = random.random,
        node_budget_s: float = NODE_BUDGET_S,
    ) -> None:
        if concurrency < 1:
            raise ValueError("concurrency must be at least 1")
        if node_budget_s <= 0:
            raise ValueError("node_budget_s must be positive")
        self._sm = sessionmaker
        self._pool = pool
        self._state = state
        self._clock = clock
        self.runtime = runtime
        self._sem = asyncio.Semaphore(concurrency)
        self._limit = limit
        self._period_s = period_s
        self._wait = wait
        self._rand = rand
        self._budget_s = node_budget_s
        self._stop: asyncio.Event | None = None
        self._inflight: set[tuple[int, int]] = set()
        self._busy: set[int] = set()
        self._holds: dict[int, _Hold] = {}
        self._drift_seen: dict[int, int | None] = {}
        self._last_ensure: int | None = None
        #: Cumulative counters (since construction), for tests and the status line.
        self.passes = 0
        self.pass_errors = 0
        self.requests_sent = 0
        self.mutations_sent = 0
        #: cumulative mutations sent per node id (the mode watcher's exact-count check)
        self.mutations_by_node: dict[int, int] = {}
        self.pairs_synced = 0

    # -- introspection ------------------------------------------------------------------------

    @property
    def inflight(self) -> frozenset[tuple[int, int]]:
        """The ``(node, user)`` pairs being worked on right now."""
        return frozenset(self._inflight)

    def held_nodes(self, now: int) -> frozenset[int]:
        """Nodes currently left alone after a node-level failure."""
        return frozenset(n for n, hold in self._holds.items() if hold.until > now)

    def forget_node(self, node_id: int) -> None:
        """Drop the in-memory state of a node that was removed."""
        self._holds.pop(node_id, None)
        self._drift_seen.pop(node_id, None)
        self.runtime.forget(node_id)

    def _reset_node(self, node_id: int) -> None:
        """Forget what depends on the node's old layout (hold, drift sighting, guard windows).

        Called for every node that is not managed: a node in ``observe`` is not worked on, so
        whatever the reconciler remembers about it (a 600 s ``read_only`` wait, the last full poll
        it checked for drift, the mass-change windows) describes the layout it had before. When
        the node is switched to ``managed`` again it starts from a clean slate.
        """
        self._holds.pop(node_id, None)
        self._drift_seen.pop(node_id, None)
        self.runtime.forget(node_id)

    async def _release_writable_again(self, t: int) -> None:
        """End a ``read_only`` hold when the node's API reports itself writable again.

        The fast poll reads ``/v1/health``: ``read_only: false`` seen after the hold began means
        the wait describes a failure that no longer exists. The pairs' own waits go with it.
        """
        for node_id, hold in list(self._holds.items()):
            if hold.error_class != "read_only":
                continue
            runtime = self._state.nodes.get(node_id)
            if (
                runtime is None
                or runtime.api_read_only is not False
                or runtime.api_read_only_at is None
                or runtime.api_read_only_at <= hold.at
            ):
                continue
            del self._holds[node_id]
            self._drift_seen.pop(node_id, None)
            async with write_tx(self._sm) as session:
                await release_node_retries(session, node_id)
            _log.info("reconciler: node %s reports a writable API again", node_id)

    def _stopping(self) -> bool:
        return self._stop is not None and self._stop.is_set()

    # -- the loop ----------------------------------------------------------------------------

    async def run_forever(self, stop: asyncio.Event) -> None:
        """Run a pass now and every ``period_s`` until ``stop`` is set.

        A pass that fails is logged (class name only) and counted, the loop carries on; only a pass
        that completes beats the ``reconciler`` heartbeat, so a persistently failing loop goes
        stale and the supervisor restarts it.
        """
        self._stop = stop
        _log.info("reconciler started")
        try:
            while not stop.is_set():
                try:
                    await self.run_pass()
                except asyncio.CancelledError:
                    raise
                except TRANSIENT_DB_ERRORS as exc:
                    _log.warning("reconciler: database busy (%s)", type(exc).__name__)
                except Exception as exc:
                    self.pass_errors += 1
                    _log.error("reconciler pass failed: %s", _safe_exc(exc))
                else:
                    self._state.beat(LOOP_RECONCILER, int(self._clock.now()))
                if await self._wait(stop, self._period_s):
                    break
        finally:
            self._stop = None
            _log.info("reconciler stopped")

    # -- one pass -----------------------------------------------------------------------------

    async def run_pass(self, now: int | None = None) -> ReconcilePassReport:
        """Reconcile every dirty pair that may be reconciled now; see the module docstring.

        ``now`` defaults to the clock. Passes may overlap (a test, a slow node): a node that an
        earlier pass still works on is skipped (``busy_nodes``), and a pair is never in flight
        twice.
        """
        t = int(self._clock.now()) if now is None else int(now)
        self.passes += 1
        async with read_session(self._sm) as session:
            gate = await load_gate(session)
            managed = await session.scalar(
                select(func.count()).select_from(Node).where(Node.mode == _MANAGED)
            )
            unmanaged = list(await session.scalars(select(Node.id).where(Node.mode != _MANAGED)))
            has_requests = bool(
                await session.scalar(
                    select(func.count())
                    .select_from(Setting)
                    .where(
                        Setting.key.startswith(ALLOW_KEY_PREFIX, autoescape=True)
                        | Setting.key.startswith(ALLOW_SET_KEY_PREFIX, autoescape=True)
                    )
                )
            )
        for node_id in unmanaged:
            self._reset_node(node_id)
        if not managed:
            return ReconcilePassReport(now=t)
        applied: RequestsReport | None = None
        if has_requests:
            async with write_tx(self._sm) as session:
                applied = await self.runtime.apply_requests(session, t)
        blocked = gate.blocked
        if blocked is None:
            async with read_session(self._sm) as session:
                verdict = await self.runtime.clock_verdict(session, t)
            if verdict.suspended:
                blocked = "clock_guard"
        if blocked is not None:
            return ReconcilePassReport(now=t, blocked=blocked, requests_applied=applied)

        # Neither the safety net nor drift detection may stop the mutations: a bug or a busy
        # database there is logged and the pass goes on.
        drift: DriftReport | None = None
        try:
            await self._housekeeping(t)
            drift = await self._check_drift(t)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            self.pass_errors += 1
            _log.error("reconciler: housekeeping failed: %s", _safe_exc(exc))
        busy_nodes = tuple(sorted(self._busy))
        await self._release_writable_again(t)
        async with read_session(self._sm) as session:
            pairs = await select_dirty(
                session,
                t,
                limit=self._limit,
                global_paused=False,
                exclude_nodes=self.held_nodes(t) | self._busy,
            )
        selected = len(pairs)
        fresh = [pair for pair in pairs if (pair.node_id, pair.user_id) not in self._inflight]
        by_node: dict[int, list[DirtyPair]] = {}
        for pair in fresh:
            by_node.setdefault(pair.node_id, []).append(pair)
        # A pass can take much longer than one clock tick (a slow node, 200 pairs): the desired
        # state of every pair is computed at the time the pair is processed, never at the pass
        # start, or a cut that falls due meanwhile would be recorded as "enabled" under its new
        # revision. An explicit ``now`` (tests) is used as given; time never runs backwards.
        if now is None:

            def pair_now() -> int:
                return max(t, int(self._clock.now()))

        else:

            def pair_now() -> int:
                return t

        tallies = {n: _Tally(node_id=n, selected=len(p), now=pair_now) for n, p in by_node.items()}
        try:
            async with asyncio.TaskGroup() as group:
                for node_id, node_pairs in by_node.items():
                    self._busy.add(node_id)
                    self._inflight.update((p.node_id, p.user_id) for p in node_pairs)
                    group.create_task(self._run_node(node_id, node_pairs, t, tallies[node_id]))
        finally:
            # A task cancelled before its first step never runs its own ``finally``: without this
            # a cancelled pass (supervisor restart, shutdown) would leave the node "busy" forever.
            for node_id, node_pairs in by_node.items():
                self._busy.discard(node_id)
                self._inflight.difference_update((p.node_id, p.user_id) for p in node_pairs)
        return self._report(t, selected, tallies, busy_nodes, drift, applied)

    @staticmethod
    def _report(
        t: int,
        selected: int,
        tallies: Mapping[int, _Tally],
        busy_nodes: tuple[int, ...],
        drift: DriftReport | None,
        applied: RequestsReport | None,
    ) -> ReconcilePassReport:
        ordered = [tallies[n] for n in sorted(tallies)]
        return ReconcilePassReport(
            now=t,
            selected=selected,
            synced=sum(x.synced for x in ordered),
            converged=sum(x.converged for x in ordered),
            failed=sum(x.failed for x in ordered),
            skipped=sum(x.skipped for x in ordered),
            requests=sum(x.requests for x in ordered),
            mutations=sum(x.mutations for x in ordered),
            tripped_nodes=tuple(x.node_id for x in ordered if x.tripped),
            read_only_nodes=tuple(x.node_id for x in ordered if x.read_only),
            auth_error_nodes=tuple(x.node_id for x in ordered if x.auth_error),
            busy_nodes=busy_nodes,
            nodes=tuple(x.freeze() for x in ordered),
            drift=drift,
            requests_applied=applied,
        )

    # -- housekeeping --------------------------------------------------------------------------

    async def _housekeeping(self, t: int) -> None:
        """The safety net: create missing ``node_user_state`` rows (once a minute)."""
        if self._last_ensure is not None and 0 <= t - self._last_ensure < ENSURE_ROWS_EVERY_S:
            return
        async with write_tx(self._sm) as session:
            created = await ensure_state_rows(session)
        self._last_ensure = t
        if created:
            _log.warning("reconciler: %d missing node_user_state rows were created", created)

    async def _check_drift(self, t: int) -> DriftReport | None:
        """Drift detection (design 5.5.1) for managed nodes whose full poll has new data."""
        async with read_session(self._sm) as session:
            rows = (
                await session.execute(
                    select(Node.id, Node.last_full_poll_ok_at).where(
                        Node.mode == _MANAGED,
                        Node.status.in_((NodeStatus.ACTIVE.value, NodeStatus.ERROR.value)),
                    )
                )
            ).all()
        changed = [
            row.id
            for row in rows
            if row.last_full_poll_ok_at is not None
            and self._drift_seen.get(row.id) != row.last_full_poll_ok_at
        ]
        if not changed:
            return None
        async with write_tx(self._sm) as session:
            report = await detect_drift(session, t, node_ids=changed)
        for row in rows:
            if row.id in changed:
                self._drift_seen[row.id] = row.last_full_poll_ok_at
        if report.total:
            _log.info("reconciler: drift found on %d pairs", report.total)
        return report

    # -- one node ------------------------------------------------------------------------------

    async def _run_node(self, node_id: int, pairs: list[DirtyPair], t: int, tally: _Tally) -> None:
        """Work through one node's pairs serially; never raises (but for cancellation)."""
        try:
            async with self._sem:
                await self._node_body(node_id, pairs, t, tally)
        except asyncio.CancelledError:
            raise
        except TRANSIENT_DB_ERRORS as exc:
            tally.stopped = "db_busy"
            self._hold(node_id, t, "db_busy", fixed_s=DB_BUSY_HOLD_S)
            _log.warning("reconciler: database busy (%s) on node %s", type(exc).__name__, node_id)
        except Exception as exc:
            tally.stopped = "unexpected"
            self._hold(node_id, t, "unexpected", fixed_s=UNEXPECTED_HOLD_S)
            _log.error("reconciler: node %s failed unexpectedly: %s", node_id, _safe_exc(exc))
        finally:
            self._busy.discard(node_id)
            for pair in pairs:
                self._inflight.discard((pair.node_id, pair.user_id))

    async def _node_body(self, node_id: int, pairs: list[DirtyPair], t: int, tally: _Tally) -> None:
        async with read_session(self._sm) as session:
            node = await session.get(Node, node_id)
            counts = await user_counts(session)
        if node is None:
            tally.skipped += len(pairs)
            tally.stopped = "not_eligible"
            return
        try:
            async with self._pool.lease(node) as client:
                began = tally.now()
                for index, pair in enumerate(pairs):
                    if self._stopping():
                        tally.stopped = "stopping"
                        tally.skipped += len(pairs) - index
                        return
                    if index > 0 and tally.now() - began >= self._budget_s:
                        tally.stopped = "budget"
                        tally.skipped += len(pairs) - index
                        return
                    reason = await self._sync_pair(client, node_id, pair, t, counts, tally)
                    if reason is not None:
                        tally.stopped = reason
                        tally.skipped += len(pairs) - index - 1
                        return
        except NodeCredentialError:
            tally.stopped = "credential"
            self._hold(node_id, t, "credential", fixed_s=PERIODIC_RETRY_SECONDS)
            await self._fail_probe(node_id, pairs, t, tally)

    async def _fail_probe(
        self, node_id: int, pairs: list[DirtyPair], t: int, tally: _Tally
    ) -> None:
        """Record the unusable credential on the first pair (the probe of the node's hold)."""
        async with write_tx(self._sm) as session:
            await record_failure(
                session,
                node_id=node_id,
                user_id=pairs[0].user_id,
                now=t,
                error_class="credential",
                message="the node's API credential cannot be used",
                retry_in_s=PERIODIC_RETRY_SECONDS,
            )
        tally.failed += 1
        tally.skipped += max(len(pairs) - 1, 0)

    def _hold(self, node_id: int, t: int, error_class: str, *, fixed_s: float | None = None) -> int:
        """Leave the node alone for a while after a node-level failure; returns the wait."""
        previous = self._holds.get(node_id)
        failures = 1 if previous is None else previous.failures + 1
        delay = fixed_s if fixed_s is not None else backoff_seconds(failures, self._rand)
        wait = max(1, math.ceil(delay))
        self._holds[node_id] = _Hold(
            until=t + wait, failures=failures, error_class=error_class, at=t
        )
        if previous is None:
            _log.warning("reconciler: node %s left alone for %d s (%s)", node_id, wait, error_class)
        return wait

    # -- one pair ------------------------------------------------------------------------------

    async def _sync_pair(
        self,
        client: TelemtClient,
        node_id: int,
        pair: DirtyPair,
        t: int,
        counts: UserCounts,
        tally: _Tally,
    ) -> str | None:
        """Reconcile one pair. Returns the reason the node's pass must end, or ``None``."""
        t = max(t, tally.now())  # the time of THIS pair, not of the pass start
        async with read_session(self._sm) as session:
            snap = await load_snapshot(session, node_id, pair.user_id)
            gate = await load_gate(session)
        if snap is None:
            tally.skipped += 1
            return None
        if gate.blocked is not None:
            tally.skipped += 1
            return "gate"
        # The dirty query already excluded these; the snapshot repeats the check at mutation time.
        if (
            snap.node_mode != _MANAGED
            or snap.node_sync_paused
            or snap.node_status not in (NodeStatus.ACTIVE.value, NodeStatus.ERROR.value)
        ):
            tally.skipped += 1
            return "not_eligible"
        if snap.applied_rev >= snap.rev:
            tally.skipped += 1  # an earlier pass already applied this revision
            return None
        try:
            wanted = snap.desired(t)
        except ValueError:
            await self._record_failure(
                snap, t, tally, error_class="invalid", message="the stored user data is invalid"
            )
            return None
        if (
            snap.maintenance_until is not None
            and snap.maintenance_until > t
            and not maintenance_allows(wanted)
        ):
            tally.skipped += 1
            return None

        cached = snap.cached_observed(t)
        progress = _Progress(obs=cached, known=cached is not None, since=snap.not_in_runtime_since)
        try:
            await self._converge(client, snap, wanted, t, counts, tally, progress)
        except _Tripped as tripped:
            await self._trip(snap, tripped.decision, t, tally)
            return "guard"
        except _Blocked as blocked:
            tally.skipped += 1
            return blocked.reason
        except _Diverged:
            await self._record_failure(
                snap,
                t,
                tally,
                error_class="not_converged",
                message="the node still differs from the desired state after a retry",
                progress=progress,
            )
            return None
        except TelemtError as exc:
            return await self._on_error(snap, exc, t, tally, progress)
        except ValueError:
            await self._record_failure(
                snap, t, tally, error_class="invalid", message="the request cannot be built"
            )
            return None
        await self._record_success(snap, wanted, t, tally, progress)
        return None

    async def _converge(
        self,
        client: TelemtClient,
        snap: PairSnapshot,
        wanted: Desired,
        t: int,
        counts: UserCounts,
        tally: _Tally,
        progress: _Progress,
    ) -> None:
        """Plan, send and observe until the node matches ``wanted`` (at most twice)."""
        while True:
            if isinstance(wanted, Absent):
                mutation: Mutation = (
                    plan_mutation(wanted, progress.obs) if progress.known else Delete()
                )
            else:
                if not progress.known:
                    await self._observe(client, snap, tally, progress, t)
                mutation = plan_mutation(wanted, progress.obs)
            if isinstance(mutation, Nothing):
                return
            if progress.rounds >= MAX_ROUNDS:
                raise _Diverged
            self._check_guard(snap, mutation, t, counts, progress)
            blocked = await self._blocked_now(snap.node_id)
            if blocked is not None:
                raise _Blocked(blocked)
            progress.rounds += 1
            try:
                answer = await self._send(client, snap, mutation, tally)
            except TelemtConflict as exc:
                if exc.user_exists and isinstance(mutation, Create):
                    await self._observe(client, snap, tally, progress, t)  # a race: patch branch
                    continue
                raise
            except TelemtNotFound as exc:
                if exc.is_missing_user:  # the cache was stale: the node lacks the user
                    self._set_absent(snap, progress)
                    continue
                raise
            self._absorb(snap, mutation, answer, t, progress)

    async def _blocked_now(self, node_id: int) -> str | None:
        """Re-read the switches right before a mutation goes out (the snapshot may be stale).

        The snapshot was taken before the observing ``GET`` (and, on a slow node, seconds before
        the mutation): the administrator may have switched the node to ``observe`` (the rollback of
        design 12.4), paused it, or entered safe mode meanwhile. Returns why nothing may be sent.
        """
        async with read_session(self._sm) as session:
            gate = await load_gate(session)
            row = (
                await session.execute(
                    select(Node.mode, Node.sync_paused, Node.status).where(Node.id == node_id)
                )
            ).first()
        if gate.blocked is not None:
            return "gate"
        if (
            row is None
            or row.mode != _MANAGED
            or row.sync_paused
            or row.status not in (NodeStatus.ACTIVE.value, NodeStatus.ERROR.value)
        ):
            return "not_eligible"
        return None

    def _check_guard(
        self,
        snap: PairSnapshot,
        mutation: Mutation,
        t: int,
        counts: UserCounts,
        progress: _Progress,
    ) -> None:
        kind = guard_kind(mutation, progress.obs)
        if kind is None:
            return
        if kind == "delete":
            decision = self.runtime.precheck_delete(snap.node_id, t, snap.user_id, counts)
        else:
            decision = self.runtime.precheck_disable(
                snap.node_id, t, snap.user_id, snap.expires_at, counts
            )
        if not decision.allowed:
            raise _Tripped(decision)

    async def _send(
        self, client: TelemtClient, snap: PairSnapshot, mutation: Mutation, tally: _Tally
    ) -> Answer:
        mutation_to_request(
            snap.username, mutation
        )  # validates the name before anything is counted
        tally.requests += 1
        tally.mutations += 1
        self.requests_sent += 1
        self.mutations_sent += 1
        self.mutations_by_node[snap.node_id] = self.mutations_by_node.get(snap.node_id, 0) + 1
        return await send_mutation(client, snap.username, mutation)

    async def _observe(
        self,
        client: TelemtClient,
        snap: PairSnapshot,
        tally: _Tally,
        progress: _Progress,
        t: int,
    ) -> None:
        """``GET /v1/users/{u}``: 404 means the node does not have the user."""
        tally.requests += 1
        self.requests_sent += 1
        reply = await client.user(snap.username)
        if reply is None:
            self._set_absent(snap, progress)
            return
        self._set_observed(snap, observed_user(reply.data, snap.node_tls_domain), t, progress)

    def _set_absent(self, snap: PairSnapshot, progress: _Progress) -> None:
        row = obs_row_absent(snap.user_id)
        progress.obs = Observed.absent()
        progress.known = True
        progress.since = None
        progress.update = ObsUpdate(
            present=False,
            enabled=row.enabled,
            expires_at=row.expires_at,
            secret_fp=row.secret_fp,
            limits_hash=row.limits_hash,
            in_runtime=row.in_runtime,
            not_in_runtime_since=None,
        )

    def _set_observed(
        self, snap: PairSnapshot, seen: ObservedUser, t: int, progress: _Progress
    ) -> None:
        row = obs_row_present(snap.user_id, seen, progress.since, t)
        progress.obs = seen.to_observed()
        progress.known = True
        progress.since = row.not_in_runtime_since
        progress.update = ObsUpdate(
            present=True,
            enabled=row.enabled,
            expires_at=row.expires_at,
            secret_fp=row.secret_fp,
            limits_hash=row.limits_hash,
            in_runtime=row.in_runtime,
            not_in_runtime_since=row.not_in_runtime_since,
        )

    def _absorb(
        self,
        snap: PairSnapshot,
        mutation: Mutation,
        answer: Answer,
        t: int,
        progress: _Progress,
    ) -> None:
        """Take the node's answer: the new observation, the guard event and the revision."""
        if isinstance(mutation, Delete):
            if answer is not None:
                progress.revision = answer.revision
                self.runtime.record_delete(snap.node_id, t, snap.user_id)
            self._set_absent(snap, progress)
            return
        if answer is None or not isinstance(answer.data, UserInfo):  # pragma: no cover
            raise ValueError("the node's answer is not a user")
        progress.revision = answer.revision
        kind = guard_kind(mutation, progress.obs)
        if kind == "disable":
            self.runtime.record_disable(snap.node_id, t, snap.expires_at, snap.user_id)
        self._set_observed(snap, observed_user(answer.data, snap.node_tls_domain), t, progress)

    # -- recording ---------------------------------------------------------------------------

    async def _record_success(
        self,
        snap: PairSnapshot,
        wanted: Desired,
        t: int,
        tally: _Tally,
        progress: _Progress,
    ) -> None:
        recovered = snap.node_id in self._holds
        async with write_tx(self._sm) as session:
            await record_success(
                session,
                node_id=snap.node_id,
                user_id=snap.user_id,
                rev0=snap.rev,
                applied_hash=desired_hash(wanted),
                now=t,
                obs=progress.update,
                revision=progress.revision,
            )
            if recovered:
                await release_node_retries(session, snap.node_id)
        if recovered:
            self._holds.pop(snap.node_id, None)
            _log.info("reconciler: node %s answers again", snap.node_id)
        tally.synced += 1
        self.pairs_synced += 1
        if progress.rounds == 0:
            tally.converged += 1

    async def _record_failure(
        self,
        snap: PairSnapshot,
        t: int,
        tally: _Tally,
        *,
        error_class: str,
        message: str,
        error: TelemtError | None = None,
        retry_in_s: float | None = None,
        progress: _Progress | None = None,
    ) -> None:
        async with write_tx(self._sm) as session:
            await record_failure(
                session,
                node_id=snap.node_id,
                user_id=snap.user_id,
                now=t,
                error_class=error_class,
                message=message,
                error=error,
                retry_in_s=retry_in_s,
                rand=self._rand,
                obs=None if progress is None else progress.update,
                revision=None if progress is None else progress.revision,
            )
        tally.failed += 1

    async def _on_error(
        self,
        snap: PairSnapshot,
        exc: TelemtError,
        t: int,
        tally: _Tally,
        progress: _Progress,
    ) -> str | None:
        """Record a failed call; node-level failures put a hold on the node and end its pass."""
        plan = classify_failure(exc)
        await self._record_failure(
            snap,
            t,
            tally,
            error_class=plan.error_class,
            message=exc.message,
            error=exc,
            retry_in_s=plan.retry_in_s,
            progress=progress,
        )
        if not plan.node_level:
            return None
        if plan.error_class == "read_only":
            tally.read_only = True
            async with write_tx(self._sm) as session:
                switched = await node_mode.switch_to_observe_not_writable(
                    session, snap.node_id, now=t
                )
            if switched:
                _log.warning(
                    "reconciler: node %s refuses writes (read_only): back to observe", snap.node_id
                )
        if plan.mark_node_error:
            tally.auth_error = True
            await self._mark_node_error(snap.node_id, t)
        self._hold(snap.node_id, t, plan.error_class, fixed_s=plan.retry_in_s)
        return plan.error_class

    async def _mark_node_error(self, node_id: int, t: int) -> None:
        """An authorization failure: the node's status becomes ``error`` (design 5.4)."""
        async with write_tx(self._sm) as session:
            await session.execute(
                update(Node)
                .where(Node.id == node_id, Node.status == NodeStatus.ACTIVE.value)
                .values(status=NodeStatus.ERROR.value, updated_at=t)
            )

    async def _trip(
        self, snap: PairSnapshot, decision: GuardDecision, t: int, tally: _Tally
    ) -> None:
        """The guard refused: pause the node (and maybe the whole fleet); the pair stays dirty."""
        async with write_tx(self._sm) as session:
            result = await self.runtime.trip(session, snap.node_id, decision, now=t)
        tally.tripped = True
        tally.skipped += 1
        _log.warning(
            "reconciler: node %s paused by the mass-change guard (%s)%s",
            snap.node_id,
            result.reason,
            "; global pause is on" if result.global_paused else "",
        )


def _safe_exc(exc: BaseException) -> str:
    """``Class: message`` with secrets scrubbed (for the rare unexpected failure)."""
    return redact_text(f"{type(exc).__name__}: {exc}")
