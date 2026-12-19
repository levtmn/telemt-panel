"""The ``jobs`` loop: claims durable jobs and runs their handlers (design 1.3, 10.4).

:class:`JobRunner` is the dispatcher. Each :meth:`~JobRunner.step` (every 2 s in :meth:`run`)

1. takes back jobs whose lease expired (:func:`~mtpanel.domain.jobs.recover_expired`);
2. decides which kinds may start now (see *Gates*);
3. claims at most one job (:func:`~mtpanel.domain.jobs.claim_next`: one running job per node, the
   23:30-00:30 MSK window held back, oldest first) and runs its handler.

:meth:`run` keeps up to ``max_concurrent`` (2, design 1.3) jobs in flight, each in its own task.

Handlers
--------
A handler is ``async (JobContext) -> None``, registered by kind in the mapping given to the runner
(M6-D builds the real ones; :data:`ECHO_HANDLERS`/:func:`echo_handler` serve tests). Use
:func:`job_handler` to declare ``mutates_node`` (default ``True``: the safe default) and the ordered
``steps`` of the flow::

    @job_handler(mutates_node=True, steps=("put-binary", "put-config", "activate"))
    async def install(ctx: JobContext) -> None:
        if not ctx.done("put-binary"):
            ...
            await ctx.mark("put-binary")

``ctx.done(step)`` is true when ``step`` is at or before the step recorded in the database (the
last *completed* one); with no declared order only the recorded step itself counts as done. A
recorded step the handler does not know means nothing is done (the whole flow re-checks the
facts). ``ctx.mark(step)`` records progress, renews the lease and never moves the record back.

Failure classes: :class:`RetryableJobError` (queued again with backoff, until the attempts run
out), :class:`PermanentJobError` (failed at once; ``ctx.fail(reason)`` raises it) and anything
else (failed at once with ``unexpected error: <ClassName>``: the text and traceback of an
unforeseen exception may hold data, so neither is stored or logged). ``ctx.retry_later(delay)``
raises :class:`RetryLater` (a retryable error with an explicit delay; it consumes an attempt).

Lease and shutdown
------------------
While a handler runs, a background task renews the lease every ``renew_every_s`` (a third of the
lease). If the job is no longer ours (cancelled, or recovered because renewals were missed) the
handler task is cancelled and nothing is written. Cancelling the runner (shutdown) cancels the
handler and **does not touch the row**: the job stays ``running`` with its lease running out and
is recovered by the next worker start, resuming after the recorded step.

Transactions: every database call is one short ``write_tx``/``read_session``; none is open while a
handler runs (:func:`~mtpanel.db.engine.assert_not_in_write_tx` guards it).

Gates
-----
Like the reconciler, a job that changes a node (handler ``mutates_node``) is not claimed while the
restore safe mode or the global pause is on, nor while the clock guard (when a
:class:`~mtpanel.domain.sync_runtime.SyncRuntime` was given) says the panel clock is suspect.
Read-only handlers (``node.check``, ``release.fetch``) are unaffected. Kinds without a handler are
never claimed (they stay queued for a worker that has one).
"""

from __future__ import annotations

import asyncio
import json
import logging
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Final, Protocol, TypeVar

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from mtpanel.db.engine import assert_not_in_write_tx, read_session, write_tx
from mtpanel.db.enums import JobKind
from mtpanel.domain import jobs as jobs_domain
from mtpanel.domain.jobs import InvalidPayload
from mtpanel.domain.sync_queue import load_gate
from mtpanel.domain.sync_runtime import SyncRuntime
from mtpanel.redact import redact_text
from mtpanel.timeutil import Clock
from mtpanel.worker.hostinfo import TRANSIENT_DB_ERRORS
from mtpanel.worker.poller import wait_for_stop
from mtpanel.worker.state import WorkerState

__all__ = [
    "DEFAULT_LEASE_S",
    "ECHO_HANDLERS",
    "JOBS_PERIOD_S",
    "LOOP_JOBS",
    "JobContext",
    "JobHandler",
    "JobLeaseLost",
    "JobRunner",
    "PermanentJobError",
    "RetryLater",
    "RetryableJobError",
    "StepResult",
    "echo_handler",
    "job_handler",
]

log = logging.getLogger("mtpanel.worker.jobs")

#: Name of the loop in :class:`~mtpanel.worker.state.WorkerState` heartbeats.
LOOP_JOBS: Final = "jobs"
#: The dispatcher wakes this often (design 1.3).
JOBS_PERIOD_S: Final = 2
#: At most this many jobs at a time (design 1.3).
MAX_CONCURRENT: Final = 2
#: A claimed job is ours for this long unless renewed.
DEFAULT_LEASE_S: Final = 120
_MAX_REASON_CHARS: Final = 500
_MAX_DELAY_S: Final = 24 * 3600

type SleepFn = Callable[[float], Awaitable[None]]
type WaitFn = Callable[[asyncio.Event, float], Awaitable[bool]]


class RetryableJobError(Exception):
    """A failure worth retrying (network, a node that is still starting). The text is stored
    redacted, so keep it free of data anyway."""


class RetryLater(RetryableJobError):
    """Retry after ``delay`` seconds (instead of the exponential backoff)."""

    def __init__(self, delay: int, reason: str = "retry later") -> None:
        super().__init__(reason)
        self.delay = delay


class PermanentJobError(Exception):
    """A failure no retry can fix (bad input, a refused precondition): the job fails at once."""


class JobLeaseLost(Exception):
    """The job is no longer ours (cancelled or recovered); stop without writing anything."""


@dataclass(frozen=True, slots=True)
class ClaimedJob:
    """A detached copy of a claimed row (nothing here is tied to a session)."""

    id: int
    kind: str
    node_id: int | None
    payload: Mapping[str, Any]
    step: str | None
    attempt: int
    max_attempts: int


class JobHandler(Protocol):
    """``async (JobContext) -> None`` (see :func:`job_handler` for the optional attributes)."""

    def __call__(self, ctx: JobContext, /) -> Awaitable[None]: ...


_F = TypeVar("_F", bound=Callable[..., Awaitable[None]])


def job_handler(*, mutates_node: bool = True, steps: Sequence[str] = ()) -> Callable[[_F], _F]:
    """Declare a handler's ``mutates_node`` flag and the ordered names of its steps."""
    order = tuple(steps)
    if len(set(order)) != len(order):
        raise ValueError("duplicate step names")

    def deco(fn: _F) -> _F:
        fn.mutates_node = mutates_node  # type: ignore[attr-defined]
        fn.steps = order  # type: ignore[attr-defined]
        return fn

    return deco


def _mutates(handler: object) -> bool:
    return bool(getattr(handler, "mutates_node", True))


def _steps(handler: object) -> tuple[str, ...]:
    raw = getattr(handler, "steps", ())
    return tuple(raw) if isinstance(raw, (tuple, list)) else ()


class JobContext:
    """What a handler sees: the job, its payload and the progress/log/failure helpers."""

    def __init__(
        self,
        runner: JobRunner,
        job: ClaimedJob,
        steps: tuple[str, ...],
    ) -> None:
        self._runner = runner
        self.job_id = job.id
        self.kind = job.kind
        self.node_id = job.node_id
        self.attempt = job.attempt
        self.max_attempts = job.max_attempts
        self.recorded_step = job.step
        self._payload: dict[str, Any] = dict(job.payload)
        self._steps = steps
        self.lease_lost = False

    @property
    def payload(self) -> Mapping[str, Any]:
        return self._payload

    def now(self) -> int:
        return int(self._runner.clock.now())

    # -- progress -------------------------------------------------------------------------

    def _index(self, step: str | None) -> int | None:
        if step is None or step not in self._steps:
            return None
        return self._steps.index(step)

    def done(self, step: str) -> bool:
        """True when ``step`` was completed by an earlier run (at or before the recorded one)."""
        recorded = self.recorded_step
        if recorded is None:
            return False
        if not self._steps:
            return step == recorded
        have, want = self._index(recorded), self._index(step)
        return have is not None and want is not None and want <= have

    async def mark(self, step: str) -> None:
        """Record ``step`` as completed (never moves the record backwards) and renew the lease."""
        have, want = self._index(self.recorded_step), self._index(step)
        if self._steps and want is not None and have is not None and want < have:
            return
        ok = await self._runner._db(
            lambda s: jobs_domain.record_step(
                s,
                self.job_id,
                self._runner.worker_id,
                step,
                now=self.now(),
                lease_s=self._runner.lease_s,
            )
        )
        if not ok:
            self._lose()
        self.recorded_step = step

    async def update_payload(self, **changes: Any) -> None:
        """Merge ``changes`` into the stored payload (revalidated for the kind)."""
        ok = await self._runner._db(
            lambda s: jobs_domain.set_payload(s, self.job_id, self._runner.worker_id, changes)
        )
        if not ok:
            self._lose()
        self._payload.update(changes)

    async def log(self, line: str) -> None:
        """Append a redacted line to the job log."""
        await self._runner._db(
            lambda s: jobs_domain.append_log(s, self.job_id, line, now=self.now())
        )

    # -- outcomes -------------------------------------------------------------------------

    def retry_later(self, delay: int, reason: str = "retry later") -> None:
        """Give up this run and queue the job again after ``delay`` seconds (raises)."""
        raise RetryLater(min(max(int(delay), 0), _MAX_DELAY_S), reason)

    def fail(self, reason: str) -> None:
        """Fail the job for good (raises)."""
        raise PermanentJobError(reason)

    def _lose(self) -> None:
        self.lease_lost = True
        raise JobLeaseLost


async def echo_handler(ctx: JobContext) -> None:
    """A test handler: logs the payload keys, records three steps and succeeds."""
    await ctx.log(f"echo {ctx.kind} keys={','.join(sorted(ctx.payload))}")
    for step in ("start", "middle", "end"):
        if not ctx.done(step):
            await ctx.mark(step)


echo_handler.mutates_node = False  # type: ignore[attr-defined]
echo_handler.steps = ("start", "middle", "end")  # type: ignore[attr-defined]

#: Echo handlers for every kind (tests only; the real ones are M6-D's).
ECHO_HANDLERS: Final[Mapping[str, JobHandler]] = {k.value: echo_handler for k in JobKind}


@dataclass(frozen=True, slots=True)
class StepResult:
    """What one :meth:`JobRunner.step` did."""

    job_id: int | None = None
    outcome: str | None = None  # succeeded | retry | failed | lost | cancelled


class JobRunner:
    """Claims jobs and runs their handlers (see the module docstring)."""

    def __init__(
        self,
        sessionmaker: async_sessionmaker[AsyncSession],
        clock: Clock,
        handlers: Mapping[str, JobHandler],
        worker_id: str,
        *,
        state: WorkerState | None = None,
        runtime: SyncRuntime | None = None,
        lease_s: int = DEFAULT_LEASE_S,
        renew_every_s: float | None = None,
        max_concurrent: int = MAX_CONCURRENT,
        period_s: float = JOBS_PERIOD_S,
        sleep: SleepFn = asyncio.sleep,
        wait: WaitFn = wait_for_stop,
    ) -> None:
        if lease_s <= 0 or max_concurrent < 1:
            raise ValueError("lease_s and max_concurrent must be positive")
        self.sessionmaker = sessionmaker
        self.clock = clock
        self.handlers = dict(handlers)
        self.worker_id = worker_id
        self.lease_s = int(lease_s)
        self.renew_every_s = float(renew_every_s) if renew_every_s else lease_s / 3
        self._state = state
        self._runtime = runtime
        self._max_concurrent = max_concurrent
        self._period_s = period_s
        self._sleep = sleep
        self._wait = wait
        self._running: set[asyncio.Task[StepResult]] = set()
        self.last_result: StepResult | None = None

    # -- database helper ------------------------------------------------------------------

    async def _db[T](self, fn: Callable[[AsyncSession], Awaitable[T]]) -> T:
        async with write_tx(self.sessionmaker) as session:
            return await fn(session)

    # -- gates ----------------------------------------------------------------------------

    async def claimable_kinds(self, now: int) -> tuple[str, ...]:
        """The kinds that may be claimed now: handled ones, minus node-changing kinds while a
        gate (safe mode, global pause, clock guard) is closed."""
        handled = tuple(sorted(self.handlers))
        async with read_session(self.sessionmaker) as session:
            gate = await load_gate(session)
            blocked = gate.blocked
            if blocked is None and self._runtime is not None:
                verdict = await self._runtime.clock_verdict(session, now)
                if verdict.suspended:
                    blocked = "clock_guard"
        if blocked is None:
            return handled
        return tuple(k for k in handled if not _mutates(self.handlers[k]))

    # -- one dispatch ---------------------------------------------------------------------

    async def _claim(self, now: int) -> ClaimedJob | None:
        kinds = await self.claimable_kinds(now)
        async with write_tx(self.sessionmaker) as session:
            await jobs_domain.recover_expired(session, now)
            row = await jobs_domain.claim_next(
                session, self.worker_id, now, self.lease_s, kinds=kinds
            )
            if row is None:
                return None
            return ClaimedJob(
                id=row.id,
                kind=row.kind,
                node_id=row.node_id,
                payload=json.loads(row.payload_json),
                step=row.step,
                attempt=row.attempts,
                max_attempts=row.max_attempts,
            )

    async def step(self) -> bool:
        """Recover, claim one job and run it to its end; ``True`` when a job was run."""
        result = await self._step_once()
        return result.job_id is not None

    async def _step_once(self) -> StepResult:
        now = int(self.clock.now())
        job = await self._claim(now)
        if self._state is not None:
            self._state.beat(LOOP_JOBS, int(self.clock.now()))
        if job is None:
            return StepResult()
        result = await self._execute(job)
        self.last_result = result
        return result

    # -- running one job ------------------------------------------------------------------

    async def _execute(self, job: ClaimedJob) -> StepResult:
        assert_not_in_write_tx("job handler")
        handler = self.handlers.get(job.kind)
        if handler is None:  # claim_next only offers handled kinds; defensive
            return await self._finish_failed(job, "no handler for this job kind", retryable=False)
        try:
            jobs_domain.parse_payload(job.kind, job.payload)
        except InvalidPayload:
            return await self._finish_failed(job, "invalid payload", retryable=False)
        ctx = JobContext(self, job, _steps(handler))
        work = asyncio.ensure_future(handler(ctx))
        renewer = asyncio.create_task(self._renew(ctx, work))
        try:
            await work
        except asyncio.CancelledError:
            me = asyncio.current_task()
            if ctx.lease_lost and (me is None or me.cancelling() == 0):
                return StepResult(job.id, "lost")
            work.cancel()
            raise  # shutdown: the row stays running; its lease expires and it is recovered
        except JobLeaseLost:
            return StepResult(job.id, "lost")
        except RetryLater as exc:
            return await self._finish_failed(job, str(exc), retryable=True, backoff=exc.delay)
        except RetryableJobError as exc:
            return await self._finish_failed(job, str(exc), retryable=True)
        except PermanentJobError as exc:
            return await self._finish_failed(job, str(exc), retryable=False)
        except Exception as exc:
            # Never the message or the traceback: an unforeseen error may carry data.
            return await self._finish_failed(
                job, f"unexpected error: {type(exc).__name__}", retryable=False
            )
        else:
            return await self._finish_ok(job)
        finally:
            renewer.cancel()
            await asyncio.gather(renewer, return_exceptions=True)

    async def _renew(self, ctx: JobContext, work: asyncio.Future[None]) -> None:
        while True:
            await self._sleep(self.renew_every_s)
            if work.done():
                return
            try:
                ok = await self._db(
                    lambda s: jobs_domain.heartbeat(
                        s, ctx.job_id, self.worker_id, int(self.clock.now()), self.lease_s
                    )
                )
            except TRANSIENT_DB_ERRORS as exc:
                log.warning("jobs: lease renewal failed (%s); will retry", type(exc).__name__)
                continue
            if not ok:
                ctx.lease_lost = True
                work.cancel()
                return

    async def _finish_ok(self, job: ClaimedJob) -> StepResult:
        now = int(self.clock.now())
        try:
            async with write_tx(self.sessionmaker) as session:
                ok = await jobs_domain.succeed(session, job.id, self.worker_id, now)
                if ok:
                    await jobs_domain.append_log(session, job.id, "succeeded", now=now)
        except TRANSIENT_DB_ERRORS as exc:
            log.warning(
                "jobs: could not record success (%s); lease will expire", type(exc).__name__
            )
            return StepResult(job.id, "lost")
        return StepResult(job.id, "succeeded" if ok else "lost")

    async def _finish_failed(
        self, job: ClaimedJob, reason: str, *, retryable: bool, backoff: int | None = None
    ) -> StepResult:
        now = int(self.clock.now())
        message = redact_text(reason)[:_MAX_REASON_CHARS]
        try:
            async with write_tx(self.sessionmaker) as session:
                status = await jobs_domain.fail(
                    session,
                    job.id,
                    self.worker_id,
                    now,
                    message,
                    retryable=retryable,
                    backoff=backoff,
                )
                if status is not None:
                    await jobs_domain.append_log(session, job.id, f"failed: {message}", now=now)
        except TRANSIENT_DB_ERRORS as exc:
            log.warning(
                "jobs: could not record failure (%s); lease will expire", type(exc).__name__
            )
            return StepResult(job.id, "lost")
        if status is None:
            return StepResult(job.id, "lost")
        return StepResult(job.id, "retry" if status.value == "queued" else "failed")

    # -- the loop -------------------------------------------------------------------------

    async def run(self, stop: asyncio.Event) -> None:
        """Dispatch until ``stop`` is set; then cancel running handlers (rows stay ``running``)."""
        log.info("jobs loop started")
        try:
            while not stop.is_set():
                try:
                    await self._dispatch()
                except asyncio.CancelledError:
                    raise
                except TRANSIENT_DB_ERRORS as exc:
                    log.warning("jobs: database busy (%s)", type(exc).__name__)
                except Exception as exc:
                    log.error("jobs dispatch failed (%s)", type(exc).__name__)
                if await self._wait(stop, self._period_s):
                    break
        finally:
            tasks = list(self._running)
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            log.info("jobs loop stopped")

    def _reap(self, task: asyncio.Task[StepResult]) -> None:
        self._running.discard(task)
        if task.cancelled():
            return
        exc = task.exception()
        if exc is not None:
            log.error("jobs: a job task crashed (%s)", type(exc).__name__)
        else:
            self.last_result = task.result()

    async def _dispatch(self) -> None:
        """Start jobs while there is room; beat the loop heartbeat."""
        while len(self._running) < self._max_concurrent:
            now = int(self.clock.now())
            job = await self._claim(now)
            if job is None:
                break
            task = asyncio.create_task(self._execute(job))
            self._running.add(task)
            task.add_done_callback(self._reap)
        if self._state is not None:
            self._state.beat(LOOP_JOBS, int(self.clock.now()))
