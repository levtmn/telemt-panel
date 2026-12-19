"""The worker process shell: loops, supervision, heartbeats, ``sd_notify`` (design 1.3, 13.3).

:class:`Worker` owns the loops of the worker process and runs them under one
:class:`asyncio.TaskGroup`. Every loop is a :class:`LoopSpec` (a name and a coroutine function that
runs until the stop event is set), wrapped by a supervisor:

* a loop that raises is logged (class name and a scrubbed one-line message, never a traceback with
  its message), counted in :class:`LoopMonitor` and restarted after a capped exponential
  :class:`Backoff` (1 s, 2 s ... 60 s; the delay restarts from 1 s once a run lasted two
  minutes). It never takes another loop down: the supervisor catches every ``Exception``;
* a loop that returns while the process is not stopping is treated as a failure and restarted;
* cancellation (``SIGTERM``/``SIGINT`` set the stop event; the loops finish the unit they are in;
  after ``shutdown_grace_s`` whatever is left is cancelled) ends with the node client pool closed,
  the lock released and exit status ``0``.

Loops (periods of design 1.3)
-----------------------------
================= ============ ====================================================================
name              period       what
================= ============ ====================================================================
poller.fast       60 s aligned ``FastPoller.run_forever``; its ``after_tick`` is :class:`TickHook`
                               (heartbeat, then ``AlertingLoop.evaluate(t)`` once per tick)
poller.full       5 min        ``FullPoller.run_forever``
reconciler        2 s          ``Reconciler.run_forever``: applies the desired state to the managed
                               nodes (design 5; nothing happens while a node is in ``observe``)
expiry            <= 60 s      ``ExpiryLoop.run_forever``: the hard cut (design 7.4); sleeps up
                               to the next ``expires_at``, at most 60 s
reminders         5 min        ``ReminderLoop.step``: the user reminder scheduler (design 8.3)
alerting          5 min        ``AlertingLoop.safety_net``: host-only rules for a new host
                               snapshot, and all rules while no node is pollable
notify.sender     5 s          ``SenderLoop.step``
hostinfo          60 s         ``HostInfo.step``
daily             60 s         ``DailyJobs.step`` (04:00 / 10:00 MSK tasks)
heartbeat         30 s         ``settings['worker.heartbeat']``, the safe-mode flag
sdnotify          1 s, then    ``READY=1``, ``WATCHDOG=1``, ``STATUS=`` (see below)
                  WATCHDOG/2
================= ============ ====================================================================

Heartbeats and the watchdog
---------------------------
Each loop beats :class:`~mtpanel.worker.state.WorkerState` when an iteration did its work
(``periodic`` loops after every successful step; the pollers themselves, at the end of a tick or a
round). The fast poller does **not** tick when no node is pollable (nothing to observe), so the
heartbeat loop beats ``poller.fast`` and ``poller.full`` on their behalf while no node is
``active`` or ``error`` and their tasks are alive. ``WATCHDOG=1`` goes out only while **every**
loop that has an allowance (:data:`ALLOWANCES_S`: the longest acceptable silence) is fresh; a loop
that never beat counts as fresh for one allowance after the start. ``READY=1`` is sent once, when
every *critical* loop has made its first successful iteration. Messages are written to
``$NOTIFY_SOCKET`` without any dependency (:class:`SdNotifier`); ``STATUS=`` carries only counts
and loop names.

Once every 30 seconds ``settings['worker.heartbeat']`` (an epoch integer as JSON) is updated for the
web UI's stale-worker banner (it should warn when the value is more than 2 minutes old).

Start-up
--------
Before any loop starts: the single-instance lock (``fcntl`` on ``paths.worker_lock``), the schema
check (the database must be exactly at the head migration; otherwise
:class:`~mtpanel.db.migrate.SchemaVersionError` and no loop runs) and a read of the restore
safe-mode flag (:attr:`Worker.safe_mode`, refreshed with every heartbeat; M3's destructive node
work must call :meth:`Worker.require_normal_mode` first; M2 has none).

Time
----
Everything uses the injected :class:`~mtpanel.timeutil.Clock`; waiting goes through an injectable
:data:`Sleeper`, so tests drive the loops without real time.
"""

from __future__ import annotations

import asyncio
import contextlib
import fcntl
import logging
import os
import signal
import socket
import traceback
from collections.abc import Awaitable, Callable, Collection, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Final, Protocol, Self

from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from mtpanel.channels import scrub_text
from mtpanel.config import Settings
from mtpanel.crypto import SecretBox, load_master_key
from mtpanel.db.engine import make_engine, make_sessionmaker, read_session, write_tx
from mtpanel.db.migrate import assert_schema_at_head
from mtpanel.domain import restore
from mtpanel.domain.outbox import AdminRecipients
from mtpanel.domain.sync_runtime import SyncRuntime
from mtpanel.domain.telegram_admins import DbAdminIds
from mtpanel.domain.user_notices import ensure_default_reminder_rules
from mtpanel.timeutil import Clock, SystemClock
from mtpanel.worker.admin_bot import (
    ADMIN_BOT_ALLOWANCE_S,
    LOOP_ADMIN_BOT,
    AdminBotLoop,
    ApiFactory,
    default_api_factory,
)
from mtpanel.worker.alerting import LOOP_ALERTING, AlertingLoop
from mtpanel.worker.daily import LOOP_DAILY, DailyJobs
from mtpanel.worker.deadman import LOOP_DEADMAN, DeadmanLoop
from mtpanel.worker.expiry import LOOP_EXPIRY, ExpiryLoop
from mtpanel.worker.hostinfo import (
    TRANSIENT_DB_ERRORS,
    UPLOADER_STATUS_NAME,
    DiskUsageFn,
    HostFactsStore,
    HostInfo,
    system_disk_usage,
    write_setting,
)
from mtpanel.worker.mode_watch import LOOP_MODE_WATCH, MODE_WATCH_PERIOD_S, ModeWatcher
from mtpanel.worker.notify import LOOP_SENDER, ChannelsFactory, SenderLoop, default_channels_factory
from mtpanel.worker.reconciler import LOOP_RECONCILER, Reconciler
from mtpanel.worker.reminders import LOOP_REMINDERS, REMINDERS_PERIOD_S, ReminderLoop
from mtpanel.worker.state import WorkerState

if TYPE_CHECKING:
    from types import TracebackType

    import httpx

__all__ = [
    "ALLOWANCES_S",
    "CRITICAL_LOOPS",
    "HEARTBEAT_KEY",
    "HEARTBEAT_PERIOD_S",
    "LOOP_FAST",
    "LOOP_FULL",
    "LOOP_HEARTBEAT",
    "LOOP_HOSTINFO",
    "LOOP_SDNOTIFY",
    "Backoff",
    "LoopMonitor",
    "LoopSpec",
    "LoopStats",
    "SafeModeActive",
    "SdNotifier",
    "Sleeper",
    "TickHook",
    "Worker",
    "WorkerAlreadyRunning",
    "WorkerLock",
    "install_signal_handlers",
    "real_sleep",
]

log = logging.getLogger(__name__)

LOOP_FAST: Final = "poller.fast"
LOOP_FULL: Final = "poller.full"
LOOP_HOSTINFO: Final = "hostinfo"
LOOP_HEARTBEAT: Final = "heartbeat"
LOOP_SDNOTIFY: Final = "sdnotify"

#: ``settings`` key the web UI reads for its stale-worker banner (epoch seconds as JSON).
HEARTBEAT_KEY: Final = "worker.heartbeat"
HEARTBEAT_PERIOD_S: Final = 30

#: The longest silence (seconds) of each loop that still counts as healthy for ``WATCHDOG=1``.
#: Three missed periods plus slack for the slow ones; the sender runs every 5 s but may spend up to
#: a minute in one channel call, so it gets two minutes.
ALLOWANCES_S: Final[Mapping[str, int]] = {
    LOOP_FAST: 180,
    LOOP_FULL: 900,
    LOOP_RECONCILER: 120,
    LOOP_EXPIRY: 180,
    LOOP_REMINDERS: 900,
    LOOP_ALERTING: 900,
    LOOP_SENDER: 120,
    LOOP_HOSTINFO: 300,
    LOOP_DAILY: 300,
    LOOP_HEARTBEAT: 120,
    LOOP_ADMIN_BOT: ADMIN_BOT_ALLOWANCE_S,
}

#: Loops that must have made their first iteration before ``READY=1``.
CRITICAL_LOOPS: Final = (
    LOOP_FAST,
    LOOP_FULL,
    LOOP_RECONCILER,
    LOOP_EXPIRY,
    LOOP_ALERTING,
    LOOP_SENDER,
)

ALERTING_NET_PERIOD_S: Final = 300
SENDER_PERIOD_S: Final = 5
HOSTINFO_PERIOD_S: Final = 60
DAILY_PERIOD_S: Final = 60
DEFAULT_WATCHDOG_INTERVAL_S: Final = 20.0
DEFAULT_SHUTDOWN_GRACE_S: Final = 20.0
#: A loop that ran at least this long before it failed starts its backoff from the beginning.
HEALTHY_RUN_S: Final = 120
_MAX_STATUS_CHARS: Final = 200

# ---------------------------------------------------------------------------------------------
# Waiting
# ---------------------------------------------------------------------------------------------

Sleeper = Callable[[float, asyncio.Event], Awaitable[None]]


async def real_sleep(seconds: float, stop: asyncio.Event) -> None:
    """Wait up to ``seconds`` or until ``stop`` is set, whichever comes first."""
    if stop.is_set():
        return
    with contextlib.suppress(TimeoutError):
        await asyncio.wait_for(stop.wait(), timeout=max(0.0, seconds))


@dataclass(slots=True)
class Backoff:
    """Capped exponential delays: ``initial``, ``2 * initial`` ... ``cap``."""

    initial: float
    cap: float
    factor: float = 2.0
    _next: float = field(init=False, repr=False)

    def __post_init__(self) -> None:
        if self.initial <= 0 or self.cap < self.initial or self.factor < 1:
            raise ValueError("invalid backoff parameters")
        self._next = self.initial

    def next(self) -> float:
        """The delay to wait now; the following call returns a longer one (up to ``cap``)."""
        delay = self._next
        self._next = min(self.cap, self._next * self.factor)
        return delay

    def reset(self) -> None:
        self._next = self.initial


# ---------------------------------------------------------------------------------------------
# sd_notify without a dependency
# ---------------------------------------------------------------------------------------------


class SdNotifier:
    """Writes ``sd_notify`` messages to a unix datagram socket (``$NOTIFY_SOCKET``).

    An address starting with ``@`` is an abstract socket. With no address every call is a no-op.
    The send never blocks the event loop: a datagram socket whose queue is full (the supervisor is
    busy) drops the message, which is harmless for the periodic ``WATCHDOG=1``/``STATUS=`` and is
    retried for ``READY=1``. A send error is logged once at debug level and swallowed: a missing
    supervisor must never stop the worker.
    """

    def __init__(self, address: str | None) -> None:
        self._address = address or None
        self._warned = False

    @classmethod
    def from_env(cls, environ: Mapping[str, str] | None = None) -> Self:
        env = os.environ if environ is None else environ
        return cls(env.get("NOTIFY_SOCKET"))

    @property
    def enabled(self) -> bool:
        return self._address is not None

    def send(self, message: str) -> bool:
        """Send one datagram; ``True`` if it was handed to the socket."""
        if self._address is None:
            return False
        address = "\0" + self._address[1:] if self._address.startswith("@") else self._address
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM | socket.SOCK_CLOEXEC) as sock:
                sock.setblocking(False)
                sock.sendto(message.encode("utf-8"), address)
        except OSError as exc:
            if not self._warned:
                self._warned = True
                log.debug("sd_notify failed (%s)", type(exc).__name__)
            return False
        return True

    def ready(self) -> bool:
        return self.send("READY=1")

    def watchdog(self) -> bool:
        return self.send("WATCHDOG=1")

    def stopping(self) -> bool:
        return self.send("STOPPING=1")

    def status(self, text: str) -> bool:
        """``STATUS=<text>``: one line, redacted and cut to 200 characters."""
        return self.send("STATUS=" + scrub_text(text, limit=_MAX_STATUS_CHARS))


def watchdog_interval_s(environ: Mapping[str, str] | None = None) -> float:
    """Half of ``$WATCHDOG_USEC`` in seconds (the ``sd_watchdog_enabled`` convention), else 20 s."""
    env = os.environ if environ is None else environ
    raw = env.get("WATCHDOG_USEC")
    try:
        usec = int(raw) if raw else 0
    except ValueError:
        usec = 0
    return max(1.0, usec / 2_000_000) if usec > 0 else DEFAULT_WATCHDOG_INTERVAL_S


# ---------------------------------------------------------------------------------------------
# The single-instance lock
# ---------------------------------------------------------------------------------------------


class WorkerAlreadyRunning(RuntimeError):
    """Another worker holds the lock file."""


class WorkerLock:
    """An exclusive ``flock`` on a file (design 1.2: "a single instance")."""

    def __init__(self, path: Path) -> None:
        self._path = path
        self._fd: int | None = None

    def acquire(self) -> None:
        """Take the lock or raise :class:`WorkerAlreadyRunning`; the file is never followed."""
        fd = os.open(self._path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            os.close(fd)
            raise WorkerAlreadyRunning(
                f"another worker is already running (lock {self._path})"
            ) from None
        self._fd = fd
        os.ftruncate(fd, 0)
        os.write(fd, f"{os.getpid()}\n".encode("ascii"))

    def release(self) -> None:
        if self._fd is not None:
            with contextlib.suppress(OSError):
                fcntl.flock(self._fd, fcntl.LOCK_UN)
            with contextlib.suppress(OSError):
                os.close(self._fd)
            self._fd = None


# ---------------------------------------------------------------------------------------------
# Supervision bookkeeping
# ---------------------------------------------------------------------------------------------


def describe_error(exc: BaseException) -> str:
    """``ClassName: message`` on one line with secrets redacted (never a traceback)."""
    return f"{type(exc).__name__}: {scrub_text(str(exc), limit=200)}"


@dataclass(slots=True)
class LoopStats:
    """Per-loop counters kept for the status line and for tests."""

    starts: int = 0
    errors: int = 0
    restarts: int = 0
    last_error: str | None = None


class LoopMonitor:
    """Counts starts, errors and restarts per loop and logs errors in a scrubbed form."""

    def __init__(self) -> None:
        self.stats: dict[str, LoopStats] = {}

    def _of(self, name: str) -> LoopStats:
        return self.stats.setdefault(name, LoopStats())

    def started(self, name: str) -> None:
        self._of(name).starts += 1

    def restarted(self, name: str) -> None:
        self._of(name).restarts += 1

    def error(self, name: str, exc: BaseException) -> None:
        stats = self._of(name)
        stats.errors += 1
        stats.last_error = describe_error(exc)
        log.error("loop %s failed: %s", name, stats.last_error)
        if log.isEnabledFor(logging.DEBUG):
            # Frames only: the exception text (which may hold anything) is not repeated here.
            log.debug("loop %s frames:\n%s", name, "".join(traceback.format_tb(exc.__traceback__)))

    @property
    def total_errors(self) -> int:
        return sum(s.errors for s in self.stats.values())

    @property
    def total_restarts(self) -> int:
        return sum(s.restarts for s in self.stats.values())


class AlertingHook(Protocol):
    async def evaluate(self, t: int) -> None: ...


class TickHook:
    """The fast poller's ``after_tick``: heartbeat first, then the alert evaluation of the tick.

    An error in the evaluation is logged (scrubbed) and counted, never raised: the poller must
    carry on with the next tick whatever alerting did.
    """

    def __init__(
        self,
        state: WorkerState,
        clock: Clock,
        alerting: AlertingHook,
        monitor: LoopMonitor | None = None,
    ) -> None:
        self._state = state
        self._clock = clock
        self._alerting = alerting
        self._monitor = monitor if monitor is not None else LoopMonitor()

    async def __call__(self, t: int) -> None:
        self._state.beat(LOOP_FAST, self._clock.now())
        try:
            await self._alerting.evaluate(t)
        except asyncio.CancelledError:
            raise
        except TRANSIENT_DB_ERRORS as exc:
            log.warning(
                "alerting: database busy (%s); tick %s not evaluated", type(exc).__name__, t
            )
        except Exception as exc:
            self._monitor.error(LOOP_ALERTING, exc)


# ---------------------------------------------------------------------------------------------
# What the worker needs from the pollers (W1) and from the pool
# ---------------------------------------------------------------------------------------------


class PollerLike(Protocol):
    async def run_forever(self, stop: asyncio.Event) -> None: ...


class FastPollerLike(PollerLike, Protocol):
    async def run_tick(self, t: int | None = None) -> object: ...


class FullPollerLike(PollerLike, Protocol):
    async def run_round(
        self, now: int | None = None, *, node_ids: Collection[int] | None = None
    ) -> object: ...


class ClosableLike(Protocol):
    async def close(self) -> None: ...


class ReconcilerLike(Protocol):
    async def run_forever(self, stop: asyncio.Event) -> None: ...


class ExpiryLike(Protocol):
    """The expiry loop (design 7.4): ``run_forever`` beats its own heartbeat."""

    async def run_forever(self, stop: asyncio.Event) -> None: ...


class ModeWatchLike(Protocol):
    """The managed-mode watcher: ``step`` returns False for a busy database."""

    async def step(self) -> bool: ...


class AdminBotLike(Protocol):
    """The admin Telegram bot loop (design 11.6): ``run`` returns once ``stop`` is set."""

    on_progress: Callable[[], None] | None

    async def run(self, stop: asyncio.Event) -> None: ...


class RemindersLike(Protocol):
    """The reminder scheduler (design 8.3): ``step`` returns False for a busy database."""

    async def step(self) -> bool: ...


@dataclass(frozen=True, slots=True)
class LoopSpec:
    """One supervised loop.

    ``run(stop)`` must return once ``stop`` is set (after finishing its current unit).
    ``critical`` loops gate ``READY=1``. ``allowance_s`` is the longest heartbeat silence the
    watchdog tolerates (``None``: the loop is not judged).
    """

    name: str
    run: Callable[[asyncio.Event], Awaitable[None]]
    critical: bool = False
    allowance_s: int | None = None


_TICK_FIELDS: Final = (
    "t",
    "polled",
    "ok",
    "failed",
    "partial",
    "restarted",
    "overages",
    "elapsed_ms",
    "skipped",
)
_ROUND_FIELDS: Final = ("now", "polled", "ok", "failed", "elapsed_ms")


def summarize_report(report: object, fields: Sequence[str]) -> dict[str, object]:
    """The listed fields of a poller report as JSON-friendly values (a whitelist, no free text).

    Integers, booleans, floats and short strings pass; a list or tuple becomes the list of its
    integers (node ids), except ``overages``, which is reduced to a count.
    """
    out: dict[str, object] = {}
    for name in fields:
        value = getattr(report, name, None)
        if name == "overages":
            out["overages"] = len(value) if isinstance(value, Sequence) else 0
        elif isinstance(value, bool | int | float) or value is None:
            out[name] = value if not isinstance(value, float) else round(value, 1)
        elif isinstance(value, str) and len(value) <= 32:
            out[name] = value
        elif isinstance(value, Sequence) and not isinstance(value, str):
            out[name] = [item for item in value if isinstance(item, int)]
    return out


def _cancelled_from_outside() -> bool:
    """Was the current task asked to cancel (by the reaper, the task group or its owner)?"""
    task = asyncio.current_task()
    return task is None or task.cancelling() > 0


class SafeModeActive(RuntimeError):
    """Raised by :meth:`Worker.require_normal_mode` while the restore safe mode is on."""


def install_signal_handlers(
    loop: asyncio.AbstractEventLoop,
    stop: asyncio.Event,
    signals: Sequence[signal.Signals] = (signal.SIGTERM, signal.SIGINT),
) -> Callable[[], None]:
    """Make each signal set ``stop``; returns a function that removes the handlers again."""
    installed: list[signal.Signals] = []
    for sig in signals:
        try:
            loop.add_signal_handler(sig, stop.set)
        except (NotImplementedError, RuntimeError, ValueError):  # not the main thread, no support
            continue
        installed.append(sig)

    def remove() -> None:
        for sig in installed:
            with contextlib.suppress(Exception):
                loop.remove_signal_handler(sig)

    return remove


# ---------------------------------------------------------------------------------------------
# The worker
# ---------------------------------------------------------------------------------------------


class Worker:
    """Owns the loops of the worker process (see the module docstring).

    The constructor takes ready components (tests pass fakes); :meth:`from_settings` wires the
    production ones.
    """

    def __init__(
        self,
        *,
        sessionmaker: async_sessionmaker[AsyncSession],
        state: WorkerState,
        clock: Clock,
        fast_poller: FastPollerLike,
        full_poller: FullPollerLike,
        alerting: AlertingLoop,
        sender: SenderLoop,
        hostinfo: HostInfo,
        daily: DailyJobs,
        reconciler: ReconcilerLike | None = None,
        expiry: ExpiryLike | None = None,
        reminders: RemindersLike | None = None,
        mode_watch: ModeWatchLike | None = None,
        admin_bot: AdminBotLike | None = None,
        monitor: LoopMonitor | None = None,
        pool: ClosableLike | None = None,
        engine: AsyncEngine | None = None,
        db_path: Path | None = None,
        lock: WorkerLock | None = None,
        sd: SdNotifier | None = None,
        sleeper: Sleeper = real_sleep,
        extra_loops: Sequence[LoopSpec] = (),
        watchdog_interval: float = DEFAULT_WATCHDOG_INTERVAL_S,
        shutdown_grace_s: float = DEFAULT_SHUTDOWN_GRACE_S,
        allowances_s: Mapping[str, int] = ALLOWANCES_S,
    ) -> None:
        self._sm = sessionmaker
        self.state = state
        self.clock = clock
        self._fast = fast_poller
        self._full = full_poller
        self.alerting = alerting
        self.sender = sender
        self.hostinfo = hostinfo
        self.daily = daily
        self.reconciler = reconciler
        self.expiry = expiry
        self.reminders = reminders
        self.mode_watch = mode_watch
        self.admin_bot = admin_bot
        if admin_bot is not None:
            admin_bot.on_progress = lambda: self.state.beat(LOOP_ADMIN_BOT, self.clock.now())
        self.monitor = monitor if monitor is not None else LoopMonitor()
        self._pool = pool
        self._engine = engine
        self._db_path = db_path
        self._lock = lock
        self.sd = sd if sd is not None else SdNotifier(None)
        self._sleep = sleeper
        self._extra = tuple(extra_loops)
        self._watchdog_interval = watchdog_interval
        self._grace_s = shutdown_grace_s
        self._allowances = dict(allowances_s)
        self._stop = asyncio.Event()
        self._started_at = 0
        self._ready_sent = False
        self._last_status: str | None = None
        self._running: set[str] = set()
        self._safe_mode = False
        self._specs: tuple[LoopSpec, ...] = ()
        # Long units of work (a slow notification batch, a catch-up prune) keep their loop's
        # heartbeat fresh while they run; a unit that really hangs still goes stale.
        self.sender.on_progress = lambda: self.state.beat(LOOP_SENDER, self.clock.now())
        self.daily.on_progress = lambda: self.state.beat(LOOP_DAILY, self.clock.now())

    # -- construction -------------------------------------------------------------------------

    @classmethod
    def from_settings(
        cls,
        settings: Settings,
        *,
        clock: Clock | None = None,
        transport_factory: Callable[[str], httpx.AsyncBaseTransport | None] | None = None,
        channels_factory: ChannelsFactory = default_channels_factory,
        secret_box: SecretBox | None = None,
        sleeper: Sleeper = real_sleep,
        sd: SdNotifier | None = None,
        use_lock: bool = True,
        shutdown_grace_s: float = DEFAULT_SHUTDOWN_GRACE_S,
        poller_wait: Callable[[asyncio.Event, float], Awaitable[bool]] | None = None,
        ssh_probe: Callable[[str, int], Awaitable[bool]] | None = None,
        disk_usage: DiskUsageFn | None = None,
        bot_api_factory: ApiFactory = default_api_factory,
    ) -> Self:
        """Wire the production worker from the panel configuration.

        ``clock``, ``transport_factory`` (the node clients' ``httpx`` transport, for the in-process
        fake telemt), ``channels_factory`` (recording fake channels), ``secret_box``, ``sleeper``,
        ``sd``, ``poller_wait`` (the pollers' sleeping), ``ssh_probe``, ``disk_usage`` and
        ``bot_api_factory`` (the Telegram transport of the bot, which serves users too and so runs
        whenever a token is stored) replace the real ones in tests. The pollers are imported here,
        not at module level, so the runtime can be used and tested without them.
        """
        from mtpanel.worker.clients import NodeClientPool
        from mtpanel.worker.poller import FastPoller, FullPoller, wait_for_stop

        the_clock: Clock = clock if clock is not None else SystemClock()
        box = secret_box if secret_box is not None else SecretBox(load_master_key())
        engine = make_engine(settings.paths.db_path)
        sm = make_sessionmaker(engine)
        state = WorkerState()
        monitor = LoopMonitor()

        def recipients() -> AdminRecipients:
            return AdminRecipients.from_settings(settings)

        store = HostFactsStore()
        hostinfo = HostInfo(
            sm,
            the_clock,
            state_dir=settings.paths.state_dir,
            db_path=settings.paths.db_path,
            upload_status_path=settings.paths.upload_dir / UPLOADER_STATUS_NAME,
            bucket_configured=settings.backup.gcs_bucket is not None,
            store=store,
            disk_usage=disk_usage if disk_usage is not None else system_disk_usage,
        )
        sync_runtime = SyncRuntime()
        alerting = AlertingLoop(
            sm, state, the_clock, recipients, host_store=store, sync_runtime=sync_runtime
        )
        sender = SenderLoop(
            sm,
            the_clock,
            recipients,
            secret_box=box,
            smtp=settings.smtp,
            channels_factory=channels_factory,
        )
        daily = DailyJobs(sm, engine, the_clock, settings.sessions, recipients)
        pool = NodeClientPool(box, transport_factory=transport_factory)
        hook = TickHook(state, the_clock, alerting, monitor)
        wait = poller_wait if poller_wait is not None else wait_for_stop
        reconciler = Reconciler(sm, pool, state, the_clock, sync_runtime, wait=wait)
        expiry = ExpiryLoop(sm, state, the_clock, sync_runtime, wait=wait)
        reminders = ReminderLoop(
            sm, the_clock, trial_delete_after_days=settings.trial.delete_after_days
        )
        mode_watch = ModeWatcher(
            sm,
            the_clock,
            pool=pool,
            state=state,
            mutation_count=lambda node_id: reconciler.mutations_by_node.get(node_id),
            clock_suspended=sync_runtime.expiry_suspended,
        )
        admin_ids = DbAdminIds(sm, the_clock, settings.telegram.admin_user_ids)
        admin_bot = AdminBotLoop(
            sm,
            the_clock,
            admin_ids,
            secret_box=box,
            api_factory=bot_api_factory,
            refresh_admin_ids=admin_ids.refresh,
            user_side=True,
            trial_url=settings.telegram.trial_url,
            smtp_configured=bool(settings.smtp.host and settings.smtp.from_addr),
            settings=settings,
        )
        full = FullPoller(sm, pool, state, the_clock, wait=wait)
        fast = FastPoller(
            sm,
            pool,
            state,
            the_clock,
            after_tick=hook,
            enqueue_overage=alerting.enqueue_overage,
            probe_ips=(str(settings.net.probe_awg_ip),),
            on_revision_change=full.request_full,
            ssh_probe=ssh_probe,
            wait=wait,
        )
        return cls(
            sessionmaker=sm,
            state=state,
            clock=the_clock,
            fast_poller=fast,
            full_poller=full,
            alerting=alerting,
            sender=sender,
            hostinfo=hostinfo,
            daily=daily,
            reconciler=reconciler,
            expiry=expiry,
            reminders=reminders,
            mode_watch=mode_watch,
            admin_bot=admin_bot,
            monitor=monitor,
            pool=pool,
            engine=engine,
            db_path=settings.paths.db_path,
            lock=WorkerLock(settings.paths.worker_lock) if use_lock else None,
            sd=sd if sd is not None else SdNotifier.from_env(),
            sleeper=sleeper,
            watchdog_interval=watchdog_interval_s(),
            shutdown_grace_s=shutdown_grace_s,
        )

    # -- safe mode ----------------------------------------------------------------------------

    @property
    def safe_mode(self) -> bool:
        """True while the restore safe mode is on (read at start-up, refreshed per heartbeat)."""
        return self._safe_mode

    def require_normal_mode(self) -> None:
        """Raise :class:`SafeModeActive` while the safe mode is on (called by M3's node work)."""
        if self._safe_mode:
            raise SafeModeActive("refusing destructive node work: the restore safe mode is on")

    async def refresh_safe_mode(self) -> bool:
        """Read ``restore.is_safe_mode`` into :attr:`safe_mode` and return it."""
        async with read_session(self._sm) as session:
            self._safe_mode = await restore.is_safe_mode(session)
        return self._safe_mode

    # -- the loops ----------------------------------------------------------------------------

    @property
    def stop_event(self) -> asyncio.Event:
        return self._stop

    def stop(self) -> None:
        """Ask every loop to finish its current unit and the worker to exit."""
        self._stop.set()

    def loop_specs(self) -> tuple[LoopSpec, ...]:
        """The supervised loops: the pollers, alerting, sender, hostinfo, daily and the helpers."""

        def periodic(
            name: str, period_s: float, step: Callable[[], Awaitable[bool]], cap_s: float
        ) -> Callable[[asyncio.Event], Awaitable[None]]:
            async def run(stop: asyncio.Event) -> None:
                await self._periodic(name, period_s, step, stop, cap_s=cap_s)

            return run

        async def sender_loop(stop: asyncio.Event) -> None:
            with self.sender.claim():
                await self._periodic(LOOP_SENDER, SENDER_PERIOD_S, self.sender.step, stop, cap_s=60)

        deadman = DeadmanLoop(
            self._sm,
            self.state,
            self.clock,
            allowances_s={
                n: self._allowances[n] for n in self._critical_loops() if n in self._allowances
            },
        )

        return (
            LoopSpec(
                LOOP_FAST,
                self._fast.run_forever,
                critical=True,
                allowance_s=self._allowance(LOOP_FAST),
            ),
            LoopSpec(
                LOOP_FULL,
                self._full.run_forever,
                critical=True,
                allowance_s=self._allowance(LOOP_FULL),
            ),
            *self._reconciler_specs(),
            *self._expiry_specs(),
            LoopSpec(
                LOOP_ALERTING,
                periodic(LOOP_ALERTING, ALERTING_NET_PERIOD_S, self._alerting_net_step, 600),
                critical=True,
                allowance_s=self._allowance(LOOP_ALERTING),
            ),
            LoopSpec(
                LOOP_SENDER, sender_loop, critical=True, allowance_s=self._allowance(LOOP_SENDER)
            ),
            *self._reminder_specs(periodic),
            LoopSpec(
                LOOP_HOSTINFO,
                periodic(LOOP_HOSTINFO, HOSTINFO_PERIOD_S, self._hostinfo_step, 300),
                allowance_s=self._allowance(LOOP_HOSTINFO),
            ),
            LoopSpec(
                LOOP_DAILY,
                periodic(LOOP_DAILY, DAILY_PERIOD_S, self.daily.step, 300),
                allowance_s=self._allowance(LOOP_DAILY),
            ),
            LoopSpec(
                LOOP_HEARTBEAT,
                periodic(LOOP_HEARTBEAT, HEARTBEAT_PERIOD_S, self._heartbeat_step, 120),
                allowance_s=self._allowance(LOOP_HEARTBEAT),
            ),
            LoopSpec(LOOP_SDNOTIFY, self._sdnotify_loop),
            # The dead-man ping (design 9.5): beats like the others but has no allowance, so a
            # slow external service can never make the watchdog restart the worker.
            LoopSpec(LOOP_DEADMAN, periodic(LOOP_DEADMAN, deadman.interval_s, deadman.step, 600)),
            *self._mode_watch_specs(periodic),
            *self._admin_bot_specs(),
            *self._extra,
        )

    def _allowance(self, name: str) -> int | None:
        return self._allowances.get(name)

    def _critical_loops(self) -> tuple[str, ...]:
        """The critical loops this worker runs (a worker built without a reconciler has none)."""
        return tuple(
            name
            for name in CRITICAL_LOOPS
            if (name != LOOP_RECONCILER or self.reconciler is not None)
            and (name != LOOP_EXPIRY or self.expiry is not None)
        )

    def _reconciler_specs(self) -> tuple[LoopSpec, ...]:
        """The reconciler loop (critical; its own loop beats the heartbeat after every pass)."""
        if self.reconciler is None:
            return ()
        return (
            LoopSpec(
                LOOP_RECONCILER,
                self.reconciler.run_forever,
                critical=True,
                allowance_s=self._allowance(LOOP_RECONCILER),
            ),
        )

    def _expiry_specs(self) -> tuple[LoopSpec, ...]:
        """The expiry loop (critical; it beats its own heartbeat after every iteration)."""
        if self.expiry is None:
            return ()
        return (
            LoopSpec(
                LOOP_EXPIRY,
                self.expiry.run_forever,
                critical=True,
                allowance_s=self._allowance(LOOP_EXPIRY),
            ),
        )

    def _mode_watch_specs(
        self,
        periodic: Callable[
            [str, float, Callable[[], Awaitable[bool]], float],
            Callable[[asyncio.Event], Awaitable[None]],
        ],
    ) -> tuple[LoopSpec, ...]:
        """The managed-mode watcher (a node whose write check failed goes back to observe)."""
        if self.mode_watch is None:
            return ()
        return (
            LoopSpec(
                LOOP_MODE_WATCH,
                periodic(LOOP_MODE_WATCH, MODE_WATCH_PERIOD_S, self.mode_watch.step, 120),
            ),
        )

    def _admin_bot_specs(self) -> tuple[LoopSpec, ...]:
        """The admin bot (not critical: a dead Telegram must never block the worker)."""
        if self.admin_bot is None:
            return ()
        return (LoopSpec(LOOP_ADMIN_BOT, self.admin_bot.run, allowance_s=ADMIN_BOT_ALLOWANCE_S),)

    def _reminder_specs(
        self,
        periodic: Callable[
            [str, float, Callable[[], Awaitable[bool]], float],
            Callable[[asyncio.Event], Awaitable[None]],
        ],
    ) -> tuple[LoopSpec, ...]:
        """The reminder scheduler, every 5 minutes (not critical)."""
        if self.reminders is None:
            return ()
        return (
            LoopSpec(
                LOOP_REMINDERS,
                periodic(LOOP_REMINDERS, REMINDERS_PERIOD_S, self.reminders.step, 900),
                allowance_s=self._allowance(LOOP_REMINDERS),
            ),
        )

    async def _alerting_net_step(self) -> bool:
        try:
            await self.alerting.safety_net()
        except TRANSIENT_DB_ERRORS as exc:
            log.warning("alerting: database busy (%s); retrying later", type(exc).__name__)
            return False
        return True

    async def _hostinfo_step(self) -> bool:
        await self.hostinfo.step()
        return True

    async def _heartbeat_step(self) -> bool:
        now = self.clock.now()
        try:
            async with write_tx(self._sm) as session:
                await write_setting(session, HEARTBEAT_KEY, now, now=now)
            await self.refresh_safe_mode()
            idle = not await self.alerting.has_pollable_nodes()
        except TRANSIENT_DB_ERRORS as exc:
            log.warning("heartbeat: database busy (%s); retrying later", type(exc).__name__)
            return False
        if idle:
            # The pollers have nothing to do and never beat: an idle poller is a healthy one.
            for name in (LOOP_FAST, LOOP_FULL):
                if name in self._running:
                    self.state.beat(name, now)
        return True

    async def _periodic(
        self,
        name: str,
        period_s: float,
        step: Callable[[], Awaitable[bool]],
        stop: asyncio.Event,
        *,
        cap_s: float,
    ) -> None:
        """Run ``step`` every ``period_s``; back off after a ``False`` and beat after a ``True``.

        A step that returns ``False`` met a busy database (handled inside it): the loop waits
        longer (``2 x period`` up to ``cap_s``), does not count the iteration as progress and
        carries on. A step that raises is a bug for the supervisor to restart.
        """
        backoff = Backoff(period_s * 2, max(cap_s, period_s * 2))
        while not stop.is_set():
            if await step():
                self.state.beat(name, self.clock.now())
                backoff.reset()
                delay = period_s
            else:
                delay = backoff.next()
            await self._sleep(delay, stop)

    # -- supervision --------------------------------------------------------------------------

    async def _supervise(self, spec: LoopSpec) -> None:
        backoff = Backoff(1.0, 60.0)
        while not self._stop.is_set():
            started = self.clock.now()
            self.monitor.started(spec.name)
            log.info("loop %s starting", spec.name)
            self._running.add(spec.name)
            try:
                await spec.run(self._stop)
                if not self._stop.is_set():
                    raise RuntimeError("the loop returned before the worker was stopped")
            except asyncio.CancelledError:
                if _cancelled_from_outside():
                    raise
                # Nobody cancelled this supervisor: a library leaked a cancellation into the
                # loop. Left alone it would end the supervisor and silence the loop for good.
                self.monitor.error(spec.name, RuntimeError("the loop was cancelled by itself"))
            except Exception as exc:
                self.monitor.error(spec.name, exc)
            finally:
                self._running.discard(spec.name)
            if self._stop.is_set():
                break
            if self.clock.now() - started >= HEALTHY_RUN_S:
                backoff.reset()
            delay = backoff.next()
            self.monitor.restarted(spec.name)
            log.warning("loop %s restarts in %.0f s", spec.name, delay)
            await self._sleep(delay, self._stop)
        log.info("loop %s stopped", spec.name)

    async def _reaper(self, supervisors: Sequence[asyncio.Task[None]]) -> None:
        """After the stop event, cancel whatever has not finished within the grace period."""
        await self._stop.wait()
        self.sd.stopping()  # as soon as the stop is requested: the grace period may take a while
        _, pending = await asyncio.wait(supervisors, timeout=self._grace_s)
        for task in pending:
            log.error("%s did not stop within %.0f s; cancelling", task.get_name(), self._grace_s)
            task.cancel()

    # -- watchdog and readiness ---------------------------------------------------------------

    def stale_loops(self, now: int | None = None) -> list[str]:
        """Loops whose heartbeat is older than their allowance.

        A loop that has not beaten yet is given one allowance, counted from the start of the
        worker, before it counts as stale.
        """
        moment = self.clock.now() if now is None else now
        allowances = {
            spec.name: spec.allowance_s for spec in self._specs if spec.allowance_s is not None
        }
        stale: list[str] = []
        for name in self.state.stale_loops(moment, allowances):
            if name not in self.state.heartbeats and moment - self._started_at <= allowances[name]:
                continue
            stale.append(name)
        return stale

    def is_ready(self) -> bool:
        """Has every critical loop made its first successful iteration?"""
        return all(name in self.state.heartbeats for name in self._critical_loops())

    def status_text(self, stale: Sequence[str]) -> str:
        """The ``STATUS=`` line: counts and loop names only."""
        judged = sum(1 for spec in self._specs if spec.allowance_s is not None)
        parts = [f"loops healthy: {judged - len(stale)}/{judged}"]
        if stale:
            parts.append("stale: " + ", ".join(stale))
        if self._safe_mode:
            parts.append("SAFE MODE")
        if self.monitor.total_restarts:
            parts.append(f"restarts: {self.monitor.total_restarts}")
        return "; ".join(parts)

    def notify_progress(self) -> list[str]:
        """One ``sdnotify`` pass: ``READY=1`` once, ``WATCHDOG=1`` if all is fresh, ``STATUS=``."""
        stale = self.stale_loops()
        if not self._ready_sent and self.is_ready() and (not self.sd.enabled or self.sd.ready()):
            self._ready_sent = True  # a dropped READY=1 is sent again on the next pass
            log.info("worker ready")
        if not stale:
            self.sd.watchdog()
        elif self._ready_sent:
            log.warning("watchdog withheld: stale loops: %s", ", ".join(stale))
        text = self.status_text(stale)
        if text != self._last_status:
            self._last_status = text
            self.sd.status(text)
        return stale

    async def _sdnotify_loop(self, stop: asyncio.Event) -> None:
        while not stop.is_set():
            self.notify_progress()
            # Poll quickly until READY has gone out (systemd's start timeout is short), then at
            # the watchdog pace.
            await self._sleep(self._watchdog_interval if self._ready_sent else 1.0, stop)

    # -- run ----------------------------------------------------------------------------------

    async def _startup(self) -> None:
        if self._lock is not None:
            self._lock.acquire()
        try:
            if self._db_path is not None:
                await asyncio.to_thread(assert_schema_at_head, self._db_path)
            await self.refresh_safe_mode()
            await self._seed_reminder_rules()
        except BaseException:
            if self._lock is not None:
                self._lock.release()
            raise
        if self._safe_mode:
            log.warning("restore safe mode is on: destructive node work is refused")
        self._started_at = self.clock.now()

    async def _seed_reminder_rules(self) -> None:
        """Create the default reminder rule once (idempotent; design 8.3)."""
        async with write_tx(self._sm) as session:
            await ensure_default_reminder_rules(session, now=self.clock.now())

    async def _close_resources(self) -> None:
        if self._pool is not None:
            try:
                await self._pool.close()
            except Exception as exc:
                log.error("closing the node clients failed: %s", describe_error(exc))
        if self._engine is not None:
            with contextlib.suppress(Exception):
                await self._engine.dispose()

    async def _shutdown(self) -> None:
        self.sd.stopping()
        await self._close_resources()
        if self._lock is not None:
            self._lock.release()

    async def run(self, stop: asyncio.Event | None = None) -> int:
        """Run until the stop event is set; returns ``0`` after a clean shutdown.

        Raises :class:`~mtpanel.db.migrate.SchemaVersionError` (the database is not at the head
        migration) or :class:`WorkerAlreadyRunning` before any loop starts.
        """
        if stop is not None:
            self._stop = stop
        await self._startup()
        try:
            self._specs = self.loop_specs()
            async with asyncio.TaskGroup() as group:
                supervisors = [
                    group.create_task(self._supervise(spec), name=f"loop:{spec.name}")
                    for spec in self._specs
                ]
                group.create_task(self._reaper(supervisors), name="reaper")
        finally:
            await self._shutdown()
        return 0

    async def run_once(self, ticks: int = 1) -> dict[str, object]:
        """Dev helper (``mtpanel worker once``): ``ticks`` fast ticks and one full round.

        Takes no lock and starts no loop: it checks the schema, gathers the host facts, runs the
        ticks (waiting for the next minute boundary between them; each tick evaluates the alerts
        through the poller's hook) and one full round, closes the clients and returns a summary
        of counts and node ids. The summary never contains a secret, a link or an error text.
        """
        if ticks < 1:
            raise ValueError("ticks must be at least 1")
        never = asyncio.Event()
        try:
            if self._db_path is not None:
                await asyncio.to_thread(assert_schema_at_head, self._db_path)
            await self.refresh_safe_mode()
            await self.hostinfo.step()
            tick_reports: list[dict[str, object]] = []
            for index in range(ticks):
                if index:
                    await self._sleep(60 - self.clock.now() % 60, never)
                tick_reports.append(summarize_report(await self._fast.run_tick(None), _TICK_FIELDS))
            full_report = summarize_report(await self._full.run_round(), _ROUND_FIELDS)
        finally:
            await self._close_resources()
        return {"safe_mode": self._safe_mode, "ticks": tick_reports, "full": full_report}

    async def run_until_signalled(self) -> int:
        """:meth:`run` with ``SIGTERM`` and ``SIGINT`` mapped to a clean stop."""
        remove = install_signal_handlers(asyncio.get_running_loop(), self._stop)
        try:
            return await self.run()
        finally:
            remove()

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.stop()
