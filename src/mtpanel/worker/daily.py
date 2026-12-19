"""The daily jobs of the worker (design 6.7, 1.3 ``daily`` row, 8.3, 13.1).

:class:`DailyJobs` is checked every minute (:meth:`DailyJobs.step`) and runs each task once per
Moscow calendar day, after its scheduled time:

============================ ======= ==============================================================
task                         when    what
============================ ======= ==============================================================
``distinct_ips``             04:00   ``user_daily.distinct_ips`` of the finished days from
                                     ``ip_presence`` (before the rows are pruned)
``prune_ip_presence``        04:00   ``ip_presence`` older than 30 days
``prune_device_runs``        04:00   ``device_runs`` older than 30 days
``prune_probe_results``      04:00   ``probe_results`` older than 90 days
``prune_jobs``               04:00   ``jobs`` in status ``succeeded`` finished more than 30 days ago
``auth_purge``               04:00   ``auth.purge_stale`` (dead sessions and ``login_attempts``
                                     older than 90 days; CONTRIBUTING.md "Known gaps")
``db_maintenance``           04:00   ``PRAGMA incremental_vacuum(2000)`` and
                                     ``wal_checkpoint(TRUNCATE)``, outside any transaction
``optimize``                 04:00   ``PRAGMA optimize``, at most once every 7 days
``digest``                   10:00   the admin digest (``outbox.enqueue_digest``)
============================ ======= ==============================================================

Notification retention is milestone M7 and is not done here.

Idempotence
-----------
The last day a task completed is ``settings['daily.last_day.<task>']`` (a JSON string, the Moscow
date). A task is **due** when the current Moscow time is past its scheduled time of today and its
last day is not today (for ``optimize``: not within the last 7 days). So

* a worker restarted in the middle of the day does not repeat anything;
* a worker that was down at 04:00 catches up at its first check after start-up, **once** per task
  (a run does not depend on how many days were missed; ``distinct_ips`` fills every finished day
  that still has none);
* the digest is marked in the **same transaction** that enqueues it, and its dedup key
  (``digest:<day>``) makes a second enqueue a no-op even if the marker were lost.

Independence and retries
------------------------
Each task runs in its own ``try``: a failure is logged (class and a redacted message, no
parameters), does not stop the others, and the task is not retried before ``retry_after_s``
(10 minutes) have passed. A busy database is such a failure too; nothing here can crash the loop.

Chunked deletes
---------------
Large deletes run in chunks of ``chunk_size`` (5000) rows, **each in its own** ``write_tx``, with a
short real pause (:data:`CHUNK_PAUSE_S`) in between, so the web UI's writes are never blocked for
long. After every chunk and every task :attr:`DailyJobs.on_progress` is called (the worker beats
the loop's heartbeat there): a catch-up prune may legitimately outlast the watchdog's allowance. A
chunk is ``DELETE ... WHERE <key> IN (SELECT <key> ... LIMIT n)``. The cut-off is fixed once at
the start of a task, so rows written meanwhile are never touched.
"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import date, datetime, time, timedelta
from typing import Final, Literal

from sqlalchemy import Delete, delete, func, select, tuple_, update
from sqlalchemy.engine import CursorResult
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from mtpanel.config import SessionPolicy
from mtpanel.db.engine import (
    autocommit_connection,
    incremental_vacuum,
    read_session,
    wal_checkpoint,
    write_tx,
)
from mtpanel.db.enums import JobStatus
from mtpanel.db.models import DeviceRun, IpPresence, Job, ProbeResult, UserDaily
from mtpanel.domain import auth
from mtpanel.domain.outbox import AdminRecipients, enqueue_digest
from mtpanel.redact import redact_text
from mtpanel.timeutil import MSK, Clock, expiry_date, msk_day
from mtpanel.worker.hostinfo import TRANSIENT_DB_ERRORS, read_settings_prefix, write_setting

__all__ = [
    "CHUNK_PAUSE_S",
    "DEVICE_RUNS_KEEP_S",
    "IP_PRESENCE_KEEP_S",
    "JOBS_KEEP_S",
    "LAST_DAY_PREFIX",
    "LOOP_DAILY",
    "PROBE_RESULTS_KEEP_S",
    "TASKS",
    "DailyJobs",
    "TaskOutcome",
    "TaskSpec",
    "last_day_key",
    "scheduled_at",
    "task_due",
]

log = logging.getLogger(__name__)

#: Name of the loop in the worker's heartbeats.
LOOP_DAILY: Final = "daily"

_DAY: Final = 24 * 3600
IP_PRESENCE_KEEP_S: Final = 30 * _DAY
DEVICE_RUNS_KEEP_S: Final = 30 * _DAY
PROBE_RESULTS_KEEP_S: Final = 90 * _DAY
JOBS_KEEP_S: Final = 30 * _DAY
#: ``ip_presence`` only reaches back this far, so older days cannot be recomputed.
_DISTINCT_HORIZON_DAYS: Final = 29

LAST_DAY_PREFIX: Final = "daily.last_day."
RETENTION_HOUR: Final = 4
DIGEST_HOUR: Final = 10
OPTIMIZE_EVERY_DAYS: Final = 7

DEFAULT_CHUNK: Final = 5000
#: Real pause between two chunks of one task: the transaction of the next chunk must not follow the
#: previous commit immediately, or a writer in another process (the web UI) can wait for it forever.
CHUNK_PAUSE_S: Final = 0.05
DEFAULT_RETRY_AFTER_S: Final = 600
_VACUUM_PAGES: Final = 2000
_USER_CHUNK: Final = 500
_MAX_ERROR_CHARS: Final = 200


async def _pause_between_chunks() -> None:
    await asyncio.sleep(CHUNK_PAUSE_S)


@dataclass(frozen=True, slots=True)
class TaskSpec:
    """A daily task: its name, the Moscow hour it becomes due and how often it may run."""

    name: str
    hour: int
    every_days: int = 1


#: Every task in the order they run within one pass (pruning before the maintenance).
TASKS: Final = (
    TaskSpec("distinct_ips", RETENTION_HOUR),
    TaskSpec("prune_ip_presence", RETENTION_HOUR),
    TaskSpec("prune_device_runs", RETENTION_HOUR),
    TaskSpec("prune_probe_results", RETENTION_HOUR),
    TaskSpec("prune_jobs", RETENTION_HOUR),
    TaskSpec("auth_purge", RETENTION_HOUR),
    TaskSpec("db_maintenance", RETENTION_HOUR),
    TaskSpec("optimize", RETENTION_HOUR, every_days=OPTIMIZE_EVERY_DAYS),
    TaskSpec("digest", DIGEST_HOUR),
)


# ---------------------------------------------------------------------------------------------
# Pure scheduling
# ---------------------------------------------------------------------------------------------


def last_day_key(task: str) -> str:
    """The ``settings`` key that holds the last completed day of ``task``."""
    return f"{LAST_DAY_PREFIX}{task}"


def scheduled_at(day: date, hour: int) -> int:
    """Epoch of ``hour``:00 Moscow time on ``day``."""
    return int(datetime.combine(day, time(hour, 0), tzinfo=MSK).timestamp())


def task_due(now: int, spec: TaskSpec, last_day: date | None) -> bool:
    """Is ``spec`` due at ``now`` given the last day it completed?

    Due once the Moscow clock is at or past ``spec.hour`` of today and ``last_day`` is at least
    ``spec.every_days`` days before today (a ``last_day`` in the future, after a clock step, counts
    as "done today": nothing runs twice).
    """
    today = expiry_date(now)
    if now < scheduled_at(today, spec.hour):
        return False
    if last_day is None:
        return True
    return (today - last_day).days >= spec.every_days


def _parse_day(raw: str | None) -> date | None:
    """A stored ``last_day`` (JSON text of a ``YYYY-MM-DD`` string); ``None`` if unusable."""
    if raw is None:
        return None
    text = raw.strip()
    if len(text) >= 2 and text[0] == text[-1] == '"':
        text = text[1:-1]
    try:
        return date.fromisoformat(text)
    except ValueError:
        return None


def _clip(text: str) -> str:
    one_line = " ".join(redact_text(text).split())
    return one_line if len(one_line) <= _MAX_ERROR_CHARS else one_line[:_MAX_ERROR_CHARS] + "…"


# ---------------------------------------------------------------------------------------------
# The jobs
# ---------------------------------------------------------------------------------------------

Status = Literal["ran", "failed"]


@dataclass(frozen=True, slots=True)
class TaskOutcome:
    """The result of one task in one pass (tasks that were not due are not reported)."""

    task: str
    status: Status
    detail: str = ""


class DailyJobs:
    """Runs the due daily tasks (see the module docstring)."""

    def __init__(
        self,
        sessionmaker: async_sessionmaker[AsyncSession],
        engine: AsyncEngine,
        clock: Clock,
        session_policy: SessionPolicy,
        recipients_factory: Callable[[], AdminRecipients],
        *,
        chunk_size: int = DEFAULT_CHUNK,
        retry_after_s: int = DEFAULT_RETRY_AFTER_S,
        yield_between_chunks: Callable[[], Awaitable[None]] = _pause_between_chunks,
    ) -> None:
        if chunk_size < 1:
            raise ValueError("chunk_size must be positive")
        self._sm = sessionmaker
        self._engine = engine
        self._clock = clock
        self._policy = session_policy
        self._recipients = recipients_factory
        self._chunk = chunk_size
        self._retry_after_s = retry_after_s
        self._yield = yield_between_chunks
        self._failed_at: dict[str, int] = {}
        #: Called after every chunk and every task; the worker beats the loop's heartbeat there.
        self.on_progress: Callable[[], None] | None = None
        self.last_outcomes: tuple[TaskOutcome, ...] = ()
        self._runners: dict[str, Callable[[int], Awaitable[None]]] = {
            "distinct_ips": self._distinct_ips,
            "prune_ip_presence": self._prune_ip_presence,
            "prune_device_runs": self._prune_device_runs,
            "prune_probe_results": self._prune_probe_results,
            "prune_jobs": self._prune_jobs,
            "auth_purge": self._auth_purge,
            "db_maintenance": self._db_maintenance,
            "optimize": self._optimize,
            "digest": self._digest,
        }

    # -- driver -------------------------------------------------------------------------------

    async def step(self) -> bool:
        """One loop iteration: run what is due. ``False`` when the database was busy."""
        try:
            self.last_outcomes = tuple(await self.run_pending())
        except TRANSIENT_DB_ERRORS as exc:
            log.warning("daily: database busy (%s); retrying later", type(exc).__name__)
            return False
        return True

    async def run_pending(self) -> list[TaskOutcome]:
        """Run every due task once; a failing task never blocks the others."""
        now = self._clock.now()
        async with read_session(self._sm) as session:
            stored = await read_settings_prefix(session, LAST_DAY_PREFIX)
        outcomes: list[TaskOutcome] = []
        for spec in TASKS:
            last_day = _parse_day(stored.get(last_day_key(spec.name)))
            if not task_due(now, spec, last_day):
                continue
            failed_at = self._failed_at.get(spec.name)
            if failed_at is not None and now - failed_at < self._retry_after_s:
                continue
            outcomes.append(await self._run_task(spec, now))
            self._progress()
        return outcomes

    def _progress(self) -> None:
        if self.on_progress is not None:
            self.on_progress()

    async def _run_task(self, spec: TaskSpec, now: int) -> TaskOutcome:
        try:
            await self._runners[spec.name](now)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            self._failed_at[spec.name] = now
            detail = f"{type(exc).__name__}: {_clip(str(exc))}"
            log.error(
                "daily task %s failed: %s; retrying in %ds", spec.name, detail, self._retry_after_s
            )
            return TaskOutcome(spec.name, "failed", detail)
        self._failed_at.pop(spec.name, None)
        log.info("daily task %s done", spec.name)
        return TaskOutcome(spec.name, "ran")

    async def _mark_done(self, session: AsyncSession, task: str, now: int) -> None:
        await write_setting(session, last_day_key(task), msk_day(now), now=now)

    async def _mark_in_tx(self, task: str, now: int) -> None:
        async with write_tx(self._sm) as session:
            await self._mark_done(session, task, now)

    # -- chunked deletes ----------------------------------------------------------------------

    async def _delete_in_chunks(self, make: Callable[[int], Delete]) -> int:
        """Run ``make(chunk_size)`` repeatedly, each in its own transaction, until it runs dry."""
        total = 0
        while True:
            async with write_tx(self._sm) as session:
                result = await session.execute(make(self._chunk))
                deleted = result.rowcount if isinstance(result, CursorResult) else 0
            total += deleted
            self._progress()
            if deleted < self._chunk:
                return total
            await self._yield()

    # -- the tasks ----------------------------------------------------------------------------

    async def _prune_ip_presence(self, now: int) -> None:
        cutoff = now - IP_PRESENCE_KEEP_S

        def make(limit: int) -> Delete:
            ids = select(IpPresence.id).where(IpPresence.last_seen < cutoff).limit(limit)
            return delete(IpPresence).where(IpPresence.id.in_(ids))

        deleted = await self._delete_in_chunks(make)
        await self._mark_in_tx("prune_ip_presence", now)
        log.info("retention: %d ip_presence rows deleted", deleted)

    async def _prune_device_runs(self, now: int) -> None:
        cutoff = now - DEVICE_RUNS_KEEP_S

        def make(limit: int) -> Delete:
            keys = (
                select(DeviceRun.user_id, DeviceRun.start_ts)
                .where(DeviceRun.end_ts < cutoff)
                .limit(limit)
            )
            return delete(DeviceRun).where(tuple_(DeviceRun.user_id, DeviceRun.start_ts).in_(keys))

        deleted = await self._delete_in_chunks(make)
        await self._mark_in_tx("prune_device_runs", now)
        log.info("retention: %d device_runs rows deleted", deleted)

    async def _prune_probe_results(self, now: int) -> None:
        cutoff = now - PROBE_RESULTS_KEEP_S

        def make(limit: int) -> Delete:
            ids = select(ProbeResult.id).where(ProbeResult.at < cutoff).limit(limit)
            return delete(ProbeResult).where(ProbeResult.id.in_(ids))

        deleted = await self._delete_in_chunks(make)
        await self._mark_in_tx("prune_probe_results", now)
        log.info("retention: %d probe_results rows deleted", deleted)

    async def _prune_jobs(self, now: int) -> None:
        cutoff = now - JOBS_KEEP_S

        def make(limit: int) -> Delete:
            ids = (
                select(Job.id)
                .where(Job.status == JobStatus.SUCCEEDED.value, Job.finished_at < cutoff)
                .limit(limit)
            )
            return delete(Job).where(Job.id.in_(ids))

        deleted = await self._delete_in_chunks(make)
        await self._mark_in_tx("prune_jobs", now)
        log.info("retention: %d succeeded jobs deleted", deleted)

    async def _auth_purge(self, now: int) -> None:
        async with write_tx(self._sm) as session:
            result = await auth.purge_stale(session, now=now, policy=self._policy)
            await self._mark_done(session, "auth_purge", now)
        log.info(
            "retention: %d sessions and %d login attempts purged", result.sessions, result.attempts
        )

    async def _distinct_ips(self, now: int) -> None:
        """Fill ``distinct_ips`` of every finished day that has none (and is still recomputable)."""
        today = expiry_date(now)
        oldest = msk_day(now - _DISTINCT_HORIZON_DAYS * _DAY)
        async with read_session(self._sm) as session:
            rows = await session.execute(
                select(UserDaily.day, UserDaily.user_id)
                .where(
                    UserDaily.distinct_ips.is_(None),
                    UserDaily.day < today.isoformat(),
                    UserDaily.day >= oldest,
                )
                .order_by(UserDaily.day, UserDaily.user_id)
            )
            pending = [(row.day, row.user_id) for row in rows]
        by_day: dict[str, list[int]] = {}
        for day, user_id in pending:
            by_day.setdefault(day, []).append(user_id)
        for day, user_ids in by_day.items():
            start = scheduled_at(date.fromisoformat(day), 0)
            end = scheduled_at(date.fromisoformat(day) + timedelta(days=1), 0)
            for offset in range(0, len(user_ids), _USER_CHUNK):
                chunk = user_ids[offset : offset + _USER_CHUNK]
                async with write_tx(self._sm) as session:
                    await self._set_distinct(session, day, chunk, start, end)
                self._progress()
                await self._yield()
        async with write_tx(self._sm) as session:
            await self._mark_done(session, "distinct_ips", now)
        log.info("retention: distinct_ips filled for %d user-days", len(pending))

    @staticmethod
    async def _set_distinct(
        session: AsyncSession, day: str, user_ids: list[int], start: int, end: int
    ) -> None:
        count = (
            select(func.count(func.distinct(IpPresence.ip_key)))
            .where(
                IpPresence.user_id == UserDaily.user_id,
                IpPresence.last_seen >= start,
                IpPresence.first_seen < end,
            )
            .scalar_subquery()
        )
        await session.execute(
            update(UserDaily)
            .where(
                UserDaily.day == day,
                UserDaily.user_id.in_(user_ids),
                UserDaily.distinct_ips.is_(None),
            )
            .values(distinct_ips=count)
            .execution_options(synchronize_session=False)
        )

    async def _db_maintenance(self, now: int) -> None:
        freed = await incremental_vacuum(self._engine, _VACUUM_PAGES)
        busy, wal_pages, done = await wal_checkpoint(self._engine, "TRUNCATE")
        if busy:
            log.info(
                "maintenance: the WAL checkpoint was blocked by a reader (%d/%d pages)",
                done,
                wal_pages,
            )
        await self._mark_in_tx("db_maintenance", now)
        log.info("maintenance: %d pages freed", freed)

    async def _optimize(self, now: int) -> None:
        async with autocommit_connection(self._engine) as conn:
            await conn.exec_driver_sql("PRAGMA optimize")
        await self._mark_in_tx("optimize", now)

    async def _digest(self, now: int) -> None:
        async with write_tx(self._sm) as session:
            await enqueue_digest(session, recipients=self._recipients(), now=now)
            await self._mark_done(session, "digest", now)
