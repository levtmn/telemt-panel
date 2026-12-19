"""The node pollers of the worker: ``poller.fast`` and ``poller.full`` (design 1.3, 5.5, 6.1-6.5).

Everything that talks to the telemt nodes and turns the answers into database rows and in-memory
runtime facts (:class:`~mtpanel.worker.state.NodeRuntime`) lives here. The pollers only **read**
from the nodes: ``GET`` requests, never a ``POST``/``PATCH``/``DELETE`` (the reconciler of a later
milestone mutates). Pure decisions are in :mod:`mtpanel.worker.observe`.

Write discipline
----------------
A tick or a round first **gathers** the nodes' answers (no transaction open), then writes with
**one** ``write_tx`` (one per tick for :class:`FastPoller`, one per node for
:class:`FullPoller`). No network ``await`` ever happens inside a write transaction: the runtime
check of :func:`mtpanel.db.engine.write_tx` would catch it, and the code is arranged so that the
transaction body only awaits database calls (and the injected ``enqueue_overage`` callback, which
the caller promises not to use for I/O).

FastPoller (every minute, aligned)
----------------------------------
Per tick ``t = floor(now / 60) * 60``: the nodes with status ``active`` or ``error`` are polled
concurrently (bounded by ``concurrency``, each under its own ``node_timeout_s``): ``active-ips``,
``health``, ``health/ready`` and ``system/info`` (the cheap four, concurrently). A node counts as
**failed** when any of the four fails: its device set is then empty and the tick is partial
(design 6.3.1, so a missed poll can only lower the sustained value ``S``). Nodes that are paused,
provisioning, new or removed produce nothing and their runtime facts are forgotten.

The tick is written in one transaction: the tracker's result (``write_tick``), the episode
notifications (``enqueue_overage``, inside the same transaction), and the nodes' health columns
(``last_fast_poll_ok_at``, ``fast_fail_streak``, ``last_poll_error``, ``process_started_at``,
``telemt_version``, ``clock_skew_s``, ``status``, ``node_daily.restarts``). A rolled-back tick
leaves the database as it was; the next tick repairs the episode state from the tables (nothing
about episodes is kept in memory).

Idempotence: a tick that the database has already applied (``stats.last_tick``) writes nothing,
neither the stats nor the node columns (a failure streak must not be counted twice); a tick that
is **older** than the last applied one (the wall clock stepped back) writes no stats but still
records the real poll outcome of the nodes. The in-memory tracker is never fed the same tick
twice.

After the commit the runtime facts are published (``ready``, ``ssh_reachable``,
``mirror_ips_seen``, ``tick``) and ``after_tick(t)`` is awaited (an exception there is logged and
swallowed).

FullPoller (every 5 minutes, and on request)
--------------------------------------------
Per node ``system/info`` -> ``GET /v1/users`` -> ``system/info`` -> ``stats/summary``; once an hour
(``hourly_every_s``) also ``security/posture`` and ``GET /v1/config`` (the fake-TLS domains). One
write transaction per node stores the ``obs_*`` columns of **every** panel user (users the node
lacks get ``obs_present = 0``), the traffic deltas, the connection maxima, the revision and the
classification summary (``settings['observe.node.<id>']``). A failed full poll writes only the
error field of the node (``last_poll_error`` with the ``full:`` prefix) and leaves every
``obs_*`` column as it was (stale observations are recognisable by ``obs_at``). ``request_full``
asks for an out-of-schedule round of one node (honoured within ``tick`` seconds, at most once per
30 s per node).

Secrets
-------
Auth headers, user secrets and links never leave the client and :mod:`~mtpanel.worker.observe`'s
fingerprints: nothing here logs a response body, an exception text from a node or a header.
Errors are reduced to the fixed vocabulary of :func:`~mtpanel.worker.observe.classify_error`
before they are stored or logged.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import time
from collections.abc import Awaitable, Callable, Collection, Mapping, Sequence
from dataclasses import dataclass, field, replace
from typing import Any, Final, Literal, cast

from sqlalchemy import Table, bindparam, case, func, select, update
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from sqlalchemy.orm import defer

from mtpanel.db.engine import read_session, write_tx
from mtpanel.db.models import (
    EntryPoint,
    Node,
    NodeDaily,
    NodeUserState,
    Setting,
    User,
    UserLive,
    UserNodeDaily,
)
from mtpanel.domain.devices import DeviceSettings, DeviceTracker, TickResult
from mtpanel.domain.nodes import ensure_node_user_states, is_local_node
from mtpanel.domain.tick_writer import (
    OverageRecord,
    TickWriteResult,
    load_device_settings,
    record_traffic,
    write_tick,
)
from mtpanel.redact import redact_text
from mtpanel.telemt.client import TelemtClient
from mtpanel.telemt.errors import TelemtServerError
from mtpanel.telemt.models import (
    ActiveIps,
    Health,
    Ready,
    Reply,
    SecurityPosture,
    StatsSummary,
    UserInfo,
)
from mtpanel.timeutil import Clock, msk_day, tick_floor
from mtpanel.worker.clients import NodeClientPool
from mtpanel.worker.observe import (
    POLLABLE_STATUSES,
    Exclusions,
    NodePresence,
    ObservedUser,
    PanelUser,
    assemble_tick_input,
    build_exclusions,
    build_node_presence,
    build_observation_summary,
    check_process_start,
    clamp_count,
    clamp_octets,
    classify_error,
    classify_node,
    clock_skew_s,
    detect_restart,
    dump_summary,
    next_poll_error,
    next_status,
    next_streak,
    normalize_domains,
    obs_row_absent,
    obs_row_present,
    observe_setting_key,
    observed_user,
    revision_changed,
    sanitize_revision,
    sanitize_version,
)
from mtpanel.worker.state import WorkerState

__all__ = [
    "FAST_LOOP",
    "FAST_PERIOD_S",
    "FULL_LOOP",
    "FULL_PERIOD_S",
    "OPTIONAL_TIMEOUT_S",
    "SSH_PROBE_TIMEOUT_S",
    "FastNodeResult",
    "FastPoller",
    "FastTickReport",
    "FullNodeReport",
    "FullPoller",
    "FullRoundReport",
    "SshProbe",
    "StopWaiter",
    "poll_node_fast",
    "tcp_probe",
    "wait_for_stop",
]

_log = logging.getLogger("mtpanel.worker.poller")


def _table(model: type[Any]) -> Table:
    return cast("Table", model.__table__)


_SETTINGS = _table(Setting)
_NODE_DAILY = _table(NodeDaily)
_NODE_USER_STATE = _table(NodeUserState)
_USER_NODE_DAILY = _table(UserNodeDaily)
_USER_LIVE = _table(UserLive)

#: The heartbeat names of :meth:`WorkerState.beat` (the loop names of design 1.3).
FAST_LOOP: Final = "poller.fast"
FULL_LOOP: Final = "poller.full"
#: Tick period of the fast poller and round period of the full poller, in seconds.
FAST_PERIOD_S: Final = 60
FULL_PERIOD_S: Final = 300
#: TCP connect timeout of the ``awg_ip:ssh_port`` reachability probe (design 9.1).
SSH_PROBE_TIMEOUT_S: Final = 3.0
#: Deadline of each optional call of a full poll (second ``system/info``, summary, posture, config).
OPTIONAL_TIMEOUT_S: Final = 10.0
#: A node's out-of-schedule full poll is honoured at most this often.
REQUEST_MIN_GAP_S: Final = 30
#: How often ``FullPoller.run_forever`` looks for requested polls.
REQUEST_POLL_S: Final = 2.0
#: Shortest sleep of a loop (never a busy loop).
MIN_SLEEP_S: Final = 0.05

type SshProbe = Callable[[str, int], Awaitable[bool]]
type StopWaiter = Callable[[asyncio.Event, float], Awaitable[bool]]

SkipReason = Literal["replay", "stale", "no_nodes"]


# ---------------------------------------------------------------------------
# I/O helpers (injectable in tests)
# ---------------------------------------------------------------------------


async def tcp_probe(host: str, port: int, timeout_s: float = SSH_PROBE_TIMEOUT_S) -> bool:
    """True when a TCP connection to ``host:port`` succeeds within ``timeout_s`` (never raises)."""
    try:
        async with asyncio.timeout(timeout_s):
            _reader, writer = await asyncio.open_connection(host, port)
    except (OSError, TimeoutError):
        return False
    writer.close()
    with contextlib.suppress(OSError):
        await writer.wait_closed()
    return True


async def wait_for_stop(stop: asyncio.Event, timeout_s: float) -> bool:
    """Sleep up to ``timeout_s`` seconds; True when ``stop`` was set (the loop should end).

    The pollers take this as an injectable ``wait`` so that tests can run their loops against a
    :class:`~mtpanel.timeutil.FakeClock` without really sleeping.
    """
    if stop.is_set():
        return True
    try:
        async with asyncio.timeout(max(timeout_s, 0.0)):
            await stop.wait()
    except TimeoutError:
        return False
    return True


def _safe_exc(exc: BaseException) -> str:
    """``Class: message`` with secrets scrubbed (for the rare unexpected failure)."""
    return redact_text(f"{type(exc).__name__}: {exc}")


def _checked_process_start(value: int) -> int:
    """``process_started_at`` of an answer, or a ``bad_response`` failure when it cannot be stored.

    A ``u64`` above SQLite's INTEGER range would abort the write transaction of the whole tick;
    the node that sent it is simply failing (the message carries no value).
    """
    try:
        return check_process_start(value)
    except ValueError:
        raise TelemtServerError(
            "telemt GET /v1/system/info: invalid response (process_started_at out of range)",
            status=200,
            endpoint="GET /v1/system/info",
        ) from None


# ---------------------------------------------------------------------------
# Fast poll of one node
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class FastNodeResult:
    """The outcome of one node's fast poll.

    ``ok`` means all four calls answered. A failed poll carries only ``error`` (a token of
    :func:`~mtpanel.worker.observe.classify_error`) and, when the API did not answer, the result
    of the SSH reachability probe. ``revision`` is the envelope's config revision.
    """

    node_id: int
    ok: bool
    error: str | None = None
    presence: NodePresence | None = None
    ready: bool | None = None
    version: str | None = None
    process_started_at: int | None = None
    skew_s: float | None = None
    revision: str | None = None
    ssh_reachable: bool | None = None
    #: ``/v1/health`` ``read_only`` of this poll (``None``: not known).
    api_read_only: bool | None = None


async def poll_node_fast(
    client: TelemtClient,
    node_id: int,
    *,
    user_ids: Mapping[str, int],
    exclusions: Exclusions,
    ipv4_prefix: int,
    ipv6_prefix: int,
    clock: Clock,
    monotonic: Callable[[], float] = time.monotonic,
) -> FastNodeResult:
    """The four cheap calls of the fast poll, concurrently; raises the first failure.

    Order of precedence when several fail: ``active-ips``, ``system/info``, ``health``,
    ``health/ready``. The round trip of ``system/info`` (measured with ``monotonic``) corrects the
    clock skew by half. The caller owns the deadline and the error handling.
    """
    sent_at = clock.now()

    async def timed_info() -> tuple[int, float, str, float, str]:
        began = monotonic()
        reply = await client.system_info()
        info = reply.data
        return (
            _checked_process_start(info.process_started_at_epoch_secs),
            info.uptime_seconds,
            info.version,
            monotonic() - began,
            sanitize_revision(reply.revision),
        )

    outcomes = await asyncio.gather(
        client.active_ips(), timed_info(), client.health(), client.ready(), return_exceptions=True
    )
    for outcome in outcomes:  # in the documented order of precedence
        if isinstance(outcome, BaseException):
            raise outcome
    active = cast("Reply[ActiveIps]", outcomes[0])
    started, uptime, version, rtt, revision = cast(
        "tuple[int, float, str, float, str]", outcomes[1]
    )
    health = cast("Reply[Health]", outcomes[2])
    ready = cast("Reply[Ready]", outcomes[3])
    presence = build_node_presence(
        active.data.by_user(),
        user_ids,
        exclusions,
        ipv4_prefix=ipv4_prefix,
        ipv6_prefix=ipv6_prefix,
    )
    return FastNodeResult(
        node_id=node_id,
        ok=True,
        presence=presence,
        ready=ready.data.ready,
        api_read_only=bool(health.data.read_only),
        version=sanitize_version(version),
        process_started_at=started,
        skew_s=clock_skew_s(started, uptime, sent_at, rtt),
        revision=revision,
    )


# ---------------------------------------------------------------------------
# Reports
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class FastTickReport:
    """What one fast tick did.

    ``polled`` are the nodes that took part, ``ok`` / ``failed`` the split of them; ``partial`` is
    the tracker's flag (a node failed, or none answered); ``restarted`` the nodes whose
    ``process_started_at`` changed; ``overages`` the episode events written in this tick.
    ``skipped`` is set when the tick wrote no statistics: ``"replay"`` (already applied: nothing
    was written at all), ``"stale"`` (older than the last applied tick: the wall clock stepped
    back; the nodes' health was still recorded) or ``"no_nodes"`` (nothing to poll).
    ``revision_changed`` are the nodes whose config revision differs from the last full poll;
    ``errors`` maps a failed node to its error token.
    """

    t: int
    polled: tuple[int, ...]
    ok: tuple[int, ...]
    failed: tuple[int, ...]
    partial: bool
    restarted: tuple[int, ...]
    overages: tuple[OverageRecord, ...]
    elapsed_ms: float
    skipped: SkipReason | None = None
    revision_changed: tuple[int, ...] = ()
    errors: Mapping[int, str] = field(default_factory=dict, hash=False)


@dataclass(frozen=True, slots=True)
class FullNodeReport:
    """One node of a full round: ``error`` is a token (``None`` on success); ``counts`` the
    classification counts per class; ``traffic_discarded`` the sample was thrown away because the
    process restarted between the two ``system/info`` calls."""

    node_id: int
    ok: bool
    error: str | None = None
    users: int = 0
    unknown_users: int = 0
    counts: Mapping[str, int] = field(default_factory=dict, hash=False)
    traffic_discarded: bool = False
    connections: int | None = None


@dataclass(frozen=True, slots=True)
class FullRoundReport:
    """What one full round did (``polled`` / ``ok`` / ``failed`` are node ids)."""

    now: int
    polled: tuple[int, ...]
    ok: tuple[int, ...]
    failed: tuple[int, ...]
    elapsed_ms: float
    nodes: tuple[FullNodeReport, ...] = ()


# ---------------------------------------------------------------------------
# Small database helpers
# ---------------------------------------------------------------------------


async def _upsert_setting(session: AsyncSession, key: str, value_json: str, now: int) -> None:
    table = _SETTINGS
    stmt = sqlite_insert(table).values(
        key=key, value_json=value_json, value_enc=None, updated_at=now, updated_by="worker"
    )
    await session.execute(
        stmt.on_conflict_do_update(
            index_elements=[table.c.key],
            set_={
                "value_json": stmt.excluded.value_json,
                "value_enc": None,
                "updated_at": stmt.excluded.updated_at,
                "updated_by": stmt.excluded.updated_by,
            },
        )
    )


async def _count_restarts(session: AsyncSession, node_ids: Sequence[int], day: str) -> None:
    table = _NODE_DAILY
    for node_id in node_ids:
        stmt = sqlite_insert(table).values(node_id=node_id, day=day, restarts=1)
        await session.execute(
            stmt.on_conflict_do_update(
                index_elements=[table.c.node_id, table.c.day],
                set_={"restarts": table.c.restarts + 1},
            )
        )


@dataclass(frozen=True, slots=True)
class _NodeChange:
    """A status transition worth a log line (decided inside the transaction, logged after it)."""

    node_id: int
    name: str
    before: str
    after: str
    streak: int
    error: str | None


# ---------------------------------------------------------------------------
# FastPoller
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class _FastPlan:
    """What the read phase of a tick found (immutable snapshot)."""

    pollable: tuple[Node, ...]
    others: tuple[int, ...]
    user_ids: Mapping[str, int]
    exclusions: Exclusions
    settings: DeviceSettings


@dataclass(frozen=True, slots=True)
class _Committed:
    written: TickWriteResult
    restarted: tuple[int, ...]
    changes: tuple[_NodeChange, ...]


class FastPoller:
    """The minute poller: devices, liveness, clock offset, process restarts (design 6.1-6.4).

    ``sessionmaker`` is the async session factory, ``pool`` the client cache, ``state`` the shared
    runtime state, ``clock`` the injected clock. ``device_settings`` fixes the ``devices.*``
    settings (``None``: read them from the database at every tick; a change restarts the sustained
    window, design 6.3). ``after_tick(t)`` is awaited after the commit of a tick that recorded
    something (alerting); ``enqueue_overage(session, record)`` is awaited inside the tick's
    transaction for every episode event (an exception rolls the whole tick back: the next tick
    opens the episode again, nothing is lost silently).

    Optional keyword arguments: ``probe_ips`` (addresses of the probe VPS, excluded from the
    device sets like the registered mirror source IPs), ``ssh_probe(host, port)`` (default
    :func:`tcp_probe`, 3 s), ``on_revision_change(node_id)`` (wire it to
    :meth:`FullPoller.request_full`), ``monotonic`` (elapsed time and round trip) and ``wait``
    (sleeping, see :func:`wait_for_stop`).
    """

    def __init__(
        self,
        sessionmaker: async_sessionmaker[AsyncSession],
        pool: NodeClientPool,
        state: WorkerState,
        clock: Clock,
        *,
        device_settings: DeviceSettings | None = None,
        concurrency: int = 8,
        node_timeout_s: float = 20.0,
        after_tick: Callable[[int], Awaitable[None]] | None = None,
        enqueue_overage: Callable[[AsyncSession, OverageRecord], Awaitable[None]] | None = None,
        probe_ips: Collection[str] = (),
        ssh_probe: SshProbe | None = None,
        on_revision_change: Callable[[int], None] | None = None,
        monotonic: Callable[[], float] = time.monotonic,
        wait: StopWaiter = wait_for_stop,
    ) -> None:
        if concurrency < 1:
            raise ValueError("concurrency must be at least 1")
        if not node_timeout_s > 0:
            raise ValueError("node_timeout_s must be positive")
        self._sm = sessionmaker
        self._pool = pool
        self._state = state
        self._clock = clock
        self._fixed_settings = device_settings
        self._last_settings = device_settings or DeviceSettings()
        self._settings_warning: str | None = None
        self._sem = asyncio.Semaphore(concurrency)
        self._node_timeout_s = node_timeout_s
        self._after_tick = after_tick
        self._enqueue_overage = enqueue_overage
        self._probe_ips = tuple(probe_ips)
        self._ssh_probe: SshProbe = ssh_probe or tcp_probe
        self._on_revision_change = on_revision_change
        self._monotonic = monotonic
        self._wait = wait
        self._tracker: DeviceTracker | None = None
        self._requested_revision: dict[int, str] = {}
        self._last_attempt: int | None = None
        self._tick_lock = asyncio.Lock()
        #: Ticks that finished without an exception / ticks that raised (logged, never fatal).
        self.ticks_ok = 0
        self.ticks_failed = 0

    @property
    def tracker(self) -> DeviceTracker | None:
        """The in-memory device tracker (``None`` before the first tick)."""
        return self._tracker

    # -- one tick ----------------------------------------------------------

    async def run_tick(self, t: int | None = None) -> FastTickReport:
        """Poll every pollable node once and record the tick ``t`` (default: this minute).

        Infrastructure failures (the database) propagate; node failures never do (they are the
        result). A tick the tracker has already seen returns at once with ``skipped="replay"``.
        Ticks are serialised: a call made while another tick is running waits for it (the loop
        never overlaps itself, but a manual run or a self-test might), so the tracker always sees
        the ticks in the order they were applied.
        """
        async with self._tick_lock:
            return await self._run_tick(t)

    async def _run_tick(self, t: int | None) -> FastTickReport:
        started = self._monotonic()
        now = self._clock.now()
        tick_t = tick_floor(now, FAST_PERIOD_S) if t is None else t
        last = None if self._tracker is None else self._tracker.last_tick
        if last is not None and tick_t == last:
            return self._empty_report(tick_t, "replay", started)  # the loop is alive: it beats
        if last is not None and tick_t < last:
            _log.warning(
                "the clock stepped back: tick %s is older than the last processed tick %s",
                tick_t,
                last,
            )
        elif last is not None and tick_t > last + FAST_PERIOD_S:
            _log.warning(
                "%s tick(s) were skipped between %s and %s",
                (tick_t - last) // FAST_PERIOD_S - 1,
                last,
                tick_t,
            )

        plan = await self._read_plan()
        for node_id in plan.others:
            self._state.forget_node(node_id)
            self._pool.forget(node_id)
        if not plan.pollable:
            return self._empty_report(tick_t, "no_nodes", started)

        results = await asyncio.gather(*(self._poll_target(node, plan) for node in plan.pollable))
        polled_ids = tuple(node.id for node in plan.pollable)
        tick_input = assemble_tick_input(polled_ids, {r.node_id: r.presence for r in results})
        tracker = self._tracker_for(plan.settings)
        tick = tracker.observe_tick(tick_t, tick_input.node_sets)

        finished_at = self._clock.now()
        committed = await self._commit(
            tick_t, finished_at, plan, results, tick, tick_input.presence
        )
        written = committed.written
        self._publish(tick_t, results)
        changed = self._revision_changes(plan, results)
        for change in committed.changes:
            self._log_change(change)

        skipped: SkipReason | None = written.skipped
        if skipped != "replay":
            await self._run_after_tick(tick_t)
        self._state.beat(FAST_LOOP, self._clock.now())
        errors = {r.node_id: r.error for r in results if r.error is not None}
        return FastTickReport(
            t=tick_t,
            polled=polled_ids,
            ok=tuple(r.node_id for r in results if r.ok),
            failed=tuple(r.node_id for r in results if not r.ok),
            partial=tick.partial,
            restarted=committed.restarted,
            overages=written.overages,
            elapsed_ms=(self._monotonic() - started) * 1000.0,
            skipped=skipped,
            revision_changed=changed,
            errors=errors,
        )

    def _empty_report(self, t: int, reason: SkipReason, started: float) -> FastTickReport:
        """The report of a tick that polled nothing; the loop did run, so it still beats (a worker
        with no active node must not look stale to the watchdog)."""
        self._state.beat(FAST_LOOP, self._clock.now())
        return FastTickReport(
            t=t,
            polled=(),
            ok=(),
            failed=(),
            partial=False,
            restarted=(),
            overages=(),
            elapsed_ms=(self._monotonic() - started) * 1000.0,
            skipped=reason,
        )

    # -- read phase --------------------------------------------------------

    async def _read_plan(self) -> _FastPlan:
        async with read_session(self._sm) as session:
            nodes = (await session.scalars(select(Node).options(defer(Node.facts_json)))).all()
            user_ids = dict((await session.execute(select(User.username, User.id))).all())
            mirrors = (
                await session.scalars(
                    select(EntryPoint.mirror_source_ip).where(
                        EntryPoint.kind == "mirror",
                        EntryPoint.retired_at.is_(None),
                        EntryPoint.mirror_source_ip.is_not(None),
                    )
                )
            ).all()
            settings = await self._device_settings(session)
        exclusions = build_exclusions(mirrors, self._probe_ips)
        if exclusions.invalid:
            _log.warning(
                "%s excluded address(es) are not IP addresses and were skipped", exclusions.invalid
            )
        return _FastPlan(
            pollable=tuple(n for n in nodes if n.status in POLLABLE_STATUSES),
            others=tuple(n.id for n in nodes if n.status not in POLLABLE_STATUSES),
            user_ids=user_ids,
            exclusions=exclusions,
            settings=settings,
        )

    async def _device_settings(self, session: AsyncSession) -> DeviceSettings:
        if self._fixed_settings is not None:
            return self._fixed_settings
        try:
            loaded = await load_device_settings(session)
        except ValueError as exc:
            text = str(exc)
            if text != self._settings_warning:
                _log.warning("%s; the last valid devices settings stay in force", text)
                self._settings_warning = text
            return self._last_settings
        self._settings_warning = None
        self._last_settings = loaded
        return loaded

    def _tracker_for(self, settings: DeviceSettings) -> DeviceTracker:
        tracker = self._tracker
        if tracker is not None:
            have = tracker.settings
            same = (have.sustain_minutes, have.period_s, have.episode_close_minutes) == (
                settings.sustain_minutes,
                settings.period_s,
                settings.episode_close_minutes,
            )
            if same:
                return tracker
            _log.info("the devices settings changed: the sustained-devices window restarts")
        self._tracker = DeviceTracker.from_settings(settings)
        return self._tracker

    # -- gather phase ------------------------------------------------------

    async def _poll_target(self, node: Node, plan: _FastPlan) -> FastNodeResult:
        """Poll one node; never raises (a failure is the result, ``CancelledError`` excepted)."""
        async with self._sem:
            try:
                async with self._pool.lease(node) as client, asyncio.timeout(self._node_timeout_s):
                    return await poll_node_fast(
                        client,
                        node.id,
                        user_ids=plan.user_ids,
                        exclusions=plan.exclusions,
                        ipv4_prefix=plan.settings.ipv4_prefix,
                        ipv6_prefix=plan.settings.ipv6_prefix,
                        clock=self._clock,
                        monotonic=self._monotonic,
                    )
            except Exception as exc:
                error = classify_error(exc)
                if error == "internal":
                    _log.error(
                        "node %s: unexpected failure in the fast poll: %s", node.id, _safe_exc(exc)
                    )
            reachable = await self._probe_ssh(node)
        return FastNodeResult(node_id=node.id, ok=False, error=error, ssh_reachable=reachable)

    async def _probe_ssh(self, node: Node) -> bool | None:
        if is_local_node(node):
            return None  # the panel's own host: never an SSH target
        try:
            async with asyncio.timeout(SSH_PROBE_TIMEOUT_S + 1.0):  # also bounds an injected probe
                return bool(await self._ssh_probe(node.awg_ip, node.ssh_port))
        except Exception as exc:  # a broken or hung probe must not break the poll
            _log.warning("node %s: the SSH reachability probe failed: %s", node.id, _safe_exc(exc))
            return None

    # -- write phase -------------------------------------------------------

    async def _commit(
        self,
        t: int,
        now: int,
        plan: _FastPlan,
        results: Sequence[FastNodeResult],
        tick: TickResult,
        presence: Mapping[int, Mapping[int, Mapping[str, str]]],
    ) -> _Committed:
        names = {node.id: node.name for node in plan.pollable}
        async with write_tx(self._sm) as session:
            written = await write_tick(session, t, tick, presence=presence, settings=plan.settings)
            if written.skipped == "replay":
                return _Committed(written, (), ())
            if self._enqueue_overage is not None:
                for record in written.overages:
                    await self._enqueue_overage(session, record)
            stored = {
                row.id: row
                for row in (
                    await session.execute(
                        select(
                            Node.id,
                            Node.status,
                            Node.fast_fail_streak,
                            Node.process_started_at,
                            Node.last_poll_error,
                        ).where(Node.id.in_([r.node_id for r in results]))
                    )
                )
            }
            restarted: list[int] = []
            changes: list[_NodeChange] = []
            confirmed: list[int] = []
            for result in results:
                row = stored.get(result.node_id)
                if row is None or row.status not in POLLABLE_STATUSES:
                    continue  # paused or removed while we were polling: leave it alone
                streak = next_streak(row.fast_fail_streak, result.ok)
                status = next_status(row.status, result.ok, streak)
                values: dict[str, Any] = {
                    "fast_fail_streak": streak,
                    "status": status,
                    "last_poll_error": next_poll_error(row.last_poll_error, "fast", result.error),
                }
                if result.process_started_at is not None:  # only a successful poll has it
                    if detect_restart(row.process_started_at, result.process_started_at):
                        restarted.append(result.node_id)
                    values.update(
                        last_fast_poll_ok_at=now,
                        process_started_at=result.process_started_at,
                        telemt_version=result.version,
                        clock_skew_s=result.skew_s,
                    )
                    confirmed.append(result.node_id)
                await session.execute(
                    update(Node).where(Node.id == result.node_id).values(**values)
                )
                if status != row.status or (not result.ok and streak == 1):
                    changes.append(
                        _NodeChange(
                            result.node_id,
                            names[result.node_id],
                            row.status,
                            status,
                            streak,
                            result.error,
                        )
                    )
            if restarted:
                await _count_restarts(session, restarted, msk_day(t))
            for node_id in confirmed:
                await self._pool.promote_auth_if_confirmed(node_id, session, now=now)
        return _Committed(written, tuple(restarted), tuple(changes))

    # -- after the commit --------------------------------------------------

    def _publish(self, t: int, results: Sequence[FastNodeResult]) -> None:
        """Runtime facts for the rule engine (design 9.1). ``None`` always means "not known"."""
        for result in results:
            runtime = self._state.node(result.node_id)
            runtime.tick = t
            if result.presence is not None:  # only a successful poll has it
                runtime.ready = result.ready
                runtime.api_read_only = result.api_read_only
                runtime.api_read_only_at = t
                runtime.ssh_reachable = None
                runtime.mirror_ips_seen = result.presence.mirror_ips_seen
            else:
                runtime.ready = None
                runtime.ssh_reachable = result.ssh_reachable
                runtime.mirror_ips_seen = None

    def _revision_changes(
        self, plan: _FastPlan, results: Sequence[FastNodeResult]
    ) -> tuple[int, ...]:
        changed: list[int] = []
        by_id = {node.id: node for node in plan.pollable}
        for result in results:
            node = by_id[result.node_id]
            if result.revision is None:  # only a successful poll has one
                continue
            if not revision_changed(result.revision, node.api_revision, node.last_own_revision):
                self._requested_revision.pop(node.id, None)
                continue
            if self._requested_revision.get(node.id) == result.revision:
                continue  # already asked for this revision
            self._requested_revision[node.id] = result.revision
            changed.append(node.id)
            if self._on_revision_change is not None:
                self._on_revision_change(node.id)
        return tuple(changed)

    @staticmethod
    def _log_change(change: _NodeChange) -> None:
        if change.after != change.before:
            level = logging.WARNING if change.after == "error" else logging.INFO
            _log.log(
                level,
                "node %s (id %s): status %s -> %s (failed polls in a row: %s, last error: %s)",
                change.name,
                change.node_id,
                change.before,
                change.after,
                change.streak,
                change.error,
            )
        else:
            _log.info(
                "node %s (id %s): the fast poll failed (%s)",
                change.name,
                change.node_id,
                change.error,
            )

    async def _run_after_tick(self, t: int) -> None:
        if self._after_tick is None:
            return
        try:
            await self._after_tick(t)
        except Exception as exc:  # the hook belongs to the alerting loop: never fatal here
            _log.error("the after-tick hook failed: %s", _safe_exc(exc))

    # -- the loop ----------------------------------------------------------

    async def run_forever(self, stop: asyncio.Event) -> None:
        """Tick at every minute boundary until ``stop`` is set; never raises.

        A failing tick is logged and counted (:attr:`ticks_failed`), the loop goes on with the
        next minute. A clock that stepped back (the minute is older than the last attempt) or a
        loop that was late (minutes were skipped) is logged and the current minute is processed.
        """
        _log.info("poller.fast started")
        while not stop.is_set():
            now = self._clock.now()
            t = tick_floor(now, FAST_PERIOD_S)
            last = self._last_attempt
            if last is None or t != last:
                if last is not None and t < last:
                    _log.warning("the clock stepped back by %s s", last - t)
                self._last_attempt = t
                try:
                    await self.run_tick(t)
                    self.ticks_ok += 1
                except Exception as exc:
                    self.ticks_failed += 1
                    _log.error("fast tick %s failed: %s", t, _safe_exc(exc))
                    _log.debug("fast tick failure", exc_info=True)
            delay = t + FAST_PERIOD_S - self._clock.now()
            if await self._wait(stop, max(float(delay), MIN_SLEEP_S)):
                break
        _log.info("poller.fast stopped")


# ---------------------------------------------------------------------------
# FullPoller
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class _FullFetch:
    """The answers of one node's full poll (no secrets: links are only fingerprinted later)."""

    revision: str
    proc_before: int
    proc_after: int | None
    users: tuple[UserInfo, ...]
    summary: StatsSummary | None
    domains: frozenset[str] | None
    posture: SecurityPosture | None


@dataclass(frozen=True, slots=True)
class _Stored:
    counts: Mapping[str, int]
    unknown_users: int
    users: int
    traffic_discarded: bool
    connections: int
    per_user_connections: Mapping[int, int]


class FullPoller:
    """The five-minute poller: observation, traffic, connections, classification.

    ``concurrency`` nodes are polled at once, each under ``node_timeout_s`` (the essential calls,
    ``system/info`` and ``users``; the database write follows). The optional calls (second
    ``system/info``, summary, hourly posture and domains) each have their own
    ``optional_timeout_s`` deadline: a node whose optional routes hang still delivers its users.
    ``hourly_every_s`` is how often a node's security posture and fake-TLS
    domains are refreshed (a failed refresh is retried at the next round). ``pool`` / ``state`` /
    ``clock`` / ``sessionmaker`` as for :class:`FastPoller`; ``monotonic`` and ``wait`` are the same
    test hooks, ``period_s`` the round period (300 s).

    **It never changes a node.** Only ``GET`` requests are sent. The latest posture of every node
    is kept in :attr:`posture` and the latest ``stats/summary`` in :attr:`summary` (in memory,
    for later milestones); the fake-TLS domains go to ``NodeRuntime.censorship_domains``.
    """

    def __init__(
        self,
        sessionmaker: async_sessionmaker[AsyncSession],
        pool: NodeClientPool,
        state: WorkerState,
        clock: Clock,
        *,
        concurrency: int = 4,
        node_timeout_s: float = 60.0,
        hourly_every_s: int = 3600,
        period_s: int = FULL_PERIOD_S,
        optional_timeout_s: float = OPTIONAL_TIMEOUT_S,
        monotonic: Callable[[], float] = time.monotonic,
        wait: StopWaiter = wait_for_stop,
    ) -> None:
        if concurrency < 1:
            raise ValueError("concurrency must be at least 1")
        if not node_timeout_s > 0:
            raise ValueError("node_timeout_s must be positive")
        if not optional_timeout_s > 0:
            raise ValueError("optional_timeout_s must be positive")
        if hourly_every_s < 1 or period_s < 1:
            raise ValueError("hourly_every_s and period_s must be positive")
        self._sm = sessionmaker
        self._pool = pool
        self._state = state
        self._clock = clock
        self._sem = asyncio.Semaphore(concurrency)
        self._store_lock = asyncio.Lock()
        self._round_lock = asyncio.Lock()
        self._node_timeout_s = node_timeout_s
        self._optional_timeout_s = optional_timeout_s
        self._hourly_every_s = hourly_every_s
        self._period_s = period_s
        self._monotonic = monotonic
        self._wait = wait
        self._hourly_due: dict[int, int] = {}
        self._requested: set[int] = set()
        self._last_polled: dict[int, int] = {}
        self._connections: dict[int, dict[int, int]] = {}
        self.posture: dict[int, SecurityPosture] = {}
        self.summary: dict[int, StatsSummary] = {}
        self.rounds_ok = 0
        self.rounds_failed = 0

    def request_full(self, node_id: int) -> None:
        """Ask for an out-of-schedule round of ``node_id`` (honoured by :meth:`run_forever`)."""
        self._requested.add(node_id)

    # -- one round ---------------------------------------------------------

    async def run_round(
        self, now: int | None = None, *, node_ids: Collection[int] | None = None
    ) -> FullRoundReport:
        """Poll the pollable nodes (or only ``node_ids``) once and store what they said.

        Rounds are serialised (a call made while another round is running waits for it): the
        traffic cursors compare each sample with the previous *stored* one, so a round that was
        fetched earlier must never be stored after a later one.
        """
        async with self._round_lock:
            return await self._run_round(now, node_ids)

    async def _run_round(
        self, now: int | None, node_ids: Collection[int] | None
    ) -> FullRoundReport:
        started = self._monotonic()
        stamp = self._clock.now() if now is None else now
        async with read_session(self._sm) as session:
            nodes = (await session.scalars(select(Node).options(defer(Node.facts_json)))).all()
        wanted = None if node_ids is None else set(node_ids)
        targets: list[Node] = []
        for node in nodes:
            if node.status not in POLLABLE_STATUSES:
                self._forget(node.id)
            elif wanted is None or node.id in wanted:
                targets.append(node)
        # Every request for a node of this round is answered by it (also one for a node that is
        # not pollable: nothing is left to ask for).
        self._requested.difference_update(self._requested if wanted is None else wanted)
        for node in targets:
            self._last_polled[node.id] = stamp
        reports = await asyncio.gather(*(self._round_node(node, stamp) for node in targets))
        self._state.beat(FULL_LOOP, self._clock.now())
        return FullRoundReport(
            now=stamp,
            polled=tuple(node.id for node in targets),
            ok=tuple(r.node_id for r in reports if r.ok),
            failed=tuple(r.node_id for r in reports if not r.ok),
            elapsed_ms=(self._monotonic() - started) * 1000.0,
            nodes=tuple(reports),
        )

    def _forget(self, node_id: int) -> None:
        self._state.forget_node(node_id)
        self._pool.forget(node_id)
        self._connections.pop(node_id, None)
        self._hourly_due.pop(node_id, None)
        self.posture.pop(node_id, None)
        self.summary.pop(node_id, None)

    async def _round_node(self, node: Node, now: int) -> FullNodeReport:
        """One node: fetch (under the deadline), then store in one transaction. Never raises."""
        failure: str | None = None
        async with self._sem:
            try:
                async with self._pool.lease(node) as client:
                    async with asyncio.timeout(self._node_timeout_s):
                        fetch = await self._fetch(client)
                    fetch = await self._fetch_extras(client, node, fetch, now)
            except Exception as exc:
                failure = classify_error(exc)
                if failure == "internal":
                    _log.error(
                        "node %s: unexpected failure in the full poll: %s", node.id, _safe_exc(exc)
                    )
        stored: _Stored | None = None
        if failure is None:
            async with self._store_lock:
                # One store at a time: ``user_live.connections`` sums the nodes' last numbers, so
                # a node's numbers must be in ``_connections`` before the next node's transaction.
                try:
                    stored = await self._store(node, fetch, now)
                except Exception as exc:
                    # The transaction rolled back: nothing of this node's round is stored. The
                    # other nodes' rounds, the report and the heartbeat must not suffer for it.
                    failure = "internal"
                    _log.error("node %s: storing the full poll failed: %s", node.id, _safe_exc(exc))
                    _log.debug("full poll store failure", exc_info=True)
                else:
                    if stored is not None:
                        self._connections[node.id] = dict(stored.per_user_connections)
        if failure is not None:
            # Like the device sets, the connection numbers of a node that does not answer are
            # not carried forward: a dead node must not keep adding its last counts to the live
            # totals of the other nodes' rounds.
            self._connections.pop(node.id, None)
            await self._store_failure(node, failure)
            return FullNodeReport(node_id=node.id, ok=False, error=failure)
        if stored is None:  # the node was paused or removed while it was polled
            return FullNodeReport(node_id=node.id, ok=False, error="status")
        runtime = self._state.node(node.id)
        runtime.connections = stored.connections
        if fetch.domains is not None:
            runtime.censorship_domains = fetch.domains
            self._hourly_due[node.id] = now + self._hourly_every_s
        if fetch.posture is not None:
            self.posture[node.id] = fetch.posture
        if fetch.summary is not None:
            self.summary[node.id] = fetch.summary
        return FullNodeReport(
            node_id=node.id,
            ok=True,
            users=stored.users,
            unknown_users=stored.unknown_users,
            counts=stored.counts,
            traffic_discarded=stored.traffic_discarded,
            connections=stored.connections,
        )

    # -- network phase -----------------------------------------------------

    async def _fetch(self, client: TelemtClient) -> _FullFetch:
        """The essential calls: ``system/info`` -> ``users`` (the node deadline covers them)."""
        before = await client.system_info()
        proc_before = _checked_process_start(before.data.process_started_at_epoch_secs)
        listing = await client.users()
        return _FullFetch(
            revision=sanitize_revision(before.revision),
            proc_before=proc_before,
            proc_after=None,
            users=listing.data,
            summary=None,
            domains=None,
            posture=None,
        )

    async def _optional[T](
        self, node: Node, what: str, call: Callable[[], Awaitable[T]]
    ) -> T | None:
        """``await call()`` under the optional-call deadline; ``None`` (and a log line) on failure.

        These calls only add to a round, so a failing or hanging one must not cost the round the
        users it already has. Each has its own short deadline: the slowest node needs at most
        four of them, so the extras of a round are bounded by ``4 * optional_timeout_s``.
        """
        try:
            async with asyncio.timeout(self._optional_timeout_s):
                return await call()
        except Exception as exc:
            _log.info("node %s: %s failed (%s)", node.id, what, classify_error(exc))
            return None

    async def _fetch_extras(
        self, client: TelemtClient, node: Node, fetch: _FullFetch, now: int
    ) -> _FullFetch:
        """The optional calls: the second ``system/info`` (the traffic sample needs it), the
        summary and, once an hour, the fake-TLS domains and the posture.

        The domains matter (``entry_sni_missing``); the posture is informational. Each is its own
        request, so a failing posture never blocks the domains. A failed refresh is retried at
        the next round.
        """

        async def process_start() -> int:
            return _checked_process_start(
                (await client.system_info()).data.process_started_at_epoch_secs
            )

        async def summary() -> StatsSummary:
            return (await client.stats_summary()).data

        async def domains() -> frozenset[str]:
            return normalize_domains((await client.config_domains()).data.all_domains)

        async def posture() -> SecurityPosture:
            return (await client.security_posture()).data

        proc_after = await self._optional(node, "the second system/info", process_start)
        found_summary = await self._optional(node, "stats/summary", summary)
        found_domains: frozenset[str] | None = None
        found_posture: SecurityPosture | None = None
        due_at = self._hourly_due.get(node.id)
        # A due time further away than one period can only come from a clock that stepped back.
        if due_at is None or due_at <= now or due_at - now > self._hourly_every_s:
            found_domains = await self._optional(node, "the domains refresh", domains)
            found_posture = await self._optional(node, "the posture refresh", posture)
        return replace(
            fetch,
            proc_after=proc_after,
            summary=found_summary,
            domains=found_domains,
            posture=found_posture,
        )

    # -- write phase -------------------------------------------------------

    async def _store_failure(self, node: Node, error: str) -> None:
        """A failed full poll changes the error field only (never an ``obs_*`` column).

        Never raises: when even this write fails (the database is unavailable) the failure is
        logged and the round goes on, so that one broken node cannot hide the other nodes' results.
        """
        try:
            async with write_tx(self._sm) as session:
                row = (
                    await session.execute(
                        select(Node.status, Node.last_poll_error).where(Node.id == node.id)
                    )
                ).first()
                if row is None or row.status not in POLLABLE_STATUSES:
                    return
                new = next_poll_error(row.last_poll_error, "full", error)
                if new != row.last_poll_error:
                    await session.execute(
                        update(Node).where(Node.id == node.id).values(last_poll_error=new)
                    )
        except Exception as exc:
            _log.error(
                "node %s: the failed full poll could not be recorded: %s", node.id, _safe_exc(exc)
            )
            return
        _log.info("node %s (id %s): the full poll failed (%s)", node.name, node.id, error)

    async def _store(self, node: Node, fetch: _FullFetch, now: int) -> _Stored | None:
        """Write one node's round in one transaction; ``None``: the node left the pollable set."""
        async with write_tx(self._sm) as session:
            row = (
                await session.execute(
                    select(Node.status, Node.last_poll_error).where(Node.id == node.id)
                )
            ).first()
            if row is None or row.status not in POLLABLE_STATUSES:
                return None
            panel_users = [
                PanelUser(
                    id=r.id,
                    username=r.username,
                    status=r.status,
                    expires_at=r.expires_at,
                    secret=r.secret,
                    is_system=r.is_system,
                )
                for r in await session.execute(
                    select(
                        User.id,
                        User.username,
                        User.status,
                        User.expires_at,
                        User.secret,
                        User.is_system,
                    )
                )
            ]
            listing = {info.username: observed_user(info, node.tls_domain) for info in fetch.users}
            await ensure_node_user_states(session, node_ids=[node.id])
            await self._write_observations(session, node.id, panel_users, listing, now)
            ids = {user.username: user.id for user in panel_users}
            known = {name: obs for name, obs in listing.items() if name in ids}

            discarded = True  # without a second reading the sample cannot be trusted
            if fetch.proc_after is not None:
                traffic = await record_traffic(
                    session,
                    node.id,
                    now,
                    {ids[name]: clamp_octets(obs.total_octets) for name, obs in known.items()},
                    proc_started_before=fetch.proc_before,
                    proc_started_after=fetch.proc_after,
                )
                discarded = traffic.discarded

            connections = clamp_count(sum(obs.current_connections for obs in listing.values()))
            per_user = {ids[name]: obs.current_connections for name, obs in known.items()}
            await self._write_connections(session, node.id, now, connections, per_user)

            outcome = classify_node(panel_users, listing, row.status, now)
            summary = build_observation_summary(now, outcome.discrepancies, outcome.unknown_users)
            await _upsert_setting(session, observe_setting_key(node.id), dump_summary(summary), now)
            for name in sorted(outcome.skipped):
                _log.warning(
                    "a panel user (%s) has invalid stored data and was not classified",
                    ids.get(name),
                )

            await session.execute(
                update(Node)
                .where(Node.id == node.id)
                .values(
                    api_revision=fetch.revision,
                    last_full_poll_ok_at=now,
                    last_poll_error=next_poll_error(row.last_poll_error, "full", None),
                )
            )
            await self._pool.promote_auth_if_confirmed(node.id, session, now=now)
        return _Stored(
            counts=summary["counts"],
            unknown_users=outcome.unknown_users,
            users=len(listing),
            traffic_discarded=discarded,
            connections=connections,
            per_user_connections=per_user,
        )

    @staticmethod
    async def _write_observations(
        session: AsyncSession,
        node_id: int,
        panel_users: Sequence[PanelUser],
        listing: Mapping[str, ObservedUser],
        now: int,
    ) -> None:
        previous: dict[int, int | None] = dict(
            (
                await session.execute(
                    select(NodeUserState.user_id, NodeUserState.not_in_runtime_since).where(
                        NodeUserState.node_id == node_id
                    )
                )
            ).all()
        )
        rows: list[dict[str, Any]] = []
        for user in panel_users:
            if user.id not in previous:
                continue  # a tombstone that never had a row: nothing to observe
            obs = listing.get(user.username)
            row = (
                obs_row_present(user.id, obs, previous[user.id], now)
                if obs is not None
                else obs_row_absent(user.id)
            )
            rows.append(
                {
                    "b_node": node_id,
                    "b_user": row.user_id,
                    "b_present": row.present,
                    "b_enabled": row.enabled,
                    "b_expires": row.expires_at,
                    "b_fp": row.secret_fp,
                    "b_limits": row.limits_hash,
                    "b_runtime": row.in_runtime,
                    "b_at": now,
                    "b_since": row.not_in_runtime_since,
                }
            )
        if not rows:
            return
        table = _NODE_USER_STATE
        await session.execute(
            update(table)
            .where(table.c.node_id == bindparam("b_node"), table.c.user_id == bindparam("b_user"))
            .values(
                obs_present=bindparam("b_present"),
                obs_enabled=bindparam("b_enabled"),
                obs_expires_at=bindparam("b_expires"),
                obs_secret_fp=bindparam("b_fp"),
                obs_limits_hash=bindparam("b_limits"),
                obs_in_runtime=bindparam("b_runtime"),
                obs_at=bindparam("b_at"),
                not_in_runtime_since=bindparam("b_since"),
            ),
            rows,
        )

    async def _write_connections(
        self,
        session: AsyncSession,
        node_id: int,
        now: int,
        total: int,
        per_user: Mapping[int, int],
    ) -> None:
        """Connection maxima of the day and ``user_live.connections`` (the full poll's columns)."""
        day = msk_day(now)
        nd = _NODE_DAILY
        stmt = sqlite_insert(nd).values(node_id=node_id, day=day, max_connections=total)
        await session.execute(
            stmt.on_conflict_do_update(
                index_elements=[nd.c.node_id, nd.c.day],
                set_={
                    "max_connections": case(
                        (nd.c.max_connections.is_(None), stmt.excluded.max_connections),
                        (
                            stmt.excluded.max_connections > nd.c.max_connections,
                            stmt.excluded.max_connections,
                        ),
                        else_=nd.c.max_connections,
                    )
                },
            )
        )
        busy = [
            {"user_id": uid, "node_id": node_id, "day": day, "max_connections": n}
            for uid, n in per_user.items()
            if n > 0
        ]
        if busy:
            und = _USER_NODE_DAILY
            ustmt = sqlite_insert(und)
            await session.execute(
                ustmt.on_conflict_do_update(
                    index_elements=[und.c.user_id, und.c.node_id, und.c.day],
                    set_={
                        "max_connections": func.max(
                            und.c.max_connections, ustmt.excluded.max_connections
                        )
                    },
                ),
                busy,
            )
        # user_live.connections is the sum over the nodes' last full polls; this node's fresh
        # numbers replace its old ones.
        merged = {n: dict(users) for n, users in self._connections.items()}
        merged[node_id] = dict(per_user)
        live = [
            {
                "b_user": uid,
                "b_conn": clamp_count(sum(users.get(uid, 0) for users in merged.values())),
            }
            for uid in per_user
        ]
        if live:
            await session.execute(
                update(_USER_LIVE)
                .where(_USER_LIVE.c.user_id == bindparam("b_user"))
                .values(connections=bindparam("b_conn")),
                live,
            )

    # -- the loop ----------------------------------------------------------

    def _due_requests(self, now: int) -> list[int]:
        """Requested nodes that may be polled now (at most once per 30 s each).

        A node "polled in the future" (the clock stepped back since) may be polled at once.
        """
        due: list[int] = []
        for node_id in sorted(self._requested):
            last = self._last_polled.get(node_id)
            if last is None or now < last or now - last >= REQUEST_MIN_GAP_S:
                due.append(node_id)
        return due

    async def _guarded_round(self, node_ids: Collection[int] | None) -> None:
        try:
            await self.run_round(node_ids=node_ids)
            self.rounds_ok += 1
        except Exception as exc:
            self.rounds_failed += 1
            _log.error("full round failed: %s", _safe_exc(exc))
            _log.debug("full round failure", exc_info=True)

    async def run_forever(self, stop: asyncio.Event) -> None:
        """Run a round now and then every ``period_s`` (and for requested nodes). Never raises."""
        _log.info("poller.full started")
        next_round: int | None = None
        while not stop.is_set():
            now = self._clock.now()
            stepped_back = next_round is not None and next_round - now > self._period_s
            if next_round is None or now >= next_round or stepped_back:
                if stepped_back:
                    _log.warning("the clock stepped back; running the full round now")
                next_round = now + self._period_s
                await self._guarded_round(None)
            else:
                due = self._due_requests(now)
                if due:
                    await self._guarded_round(due)
            wake = max(min(float(next_round - self._clock.now()), REQUEST_POLL_S), MIN_SLEEP_S)
            if await self._wait(stop, wake):
                break
        _log.info("poller.full stopped")
