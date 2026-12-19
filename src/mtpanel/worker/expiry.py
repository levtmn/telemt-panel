"""The ``expiry`` loop: the hard cut at 23:59 MSK (design 7.4).

One iteration is one ``BEGIN IMMEDIATE`` transaction:

1. ask :meth:`~mtpanel.domain.sync_runtime.SyncRuntime.expiry_gate` whether the cycle must stay
   suspended (the panel clock runs ahead of the nodes, the global pause is on, or the restore safe
   mode is on);
2. unless suspended, :func:`~mtpanel.domain.expiry_cut.cut_expired` (the ``UPDATE ... RETURNING``,
   the audit rows and the ``user.expired`` messages);
3. find the nearest future ``expires_at``.

Then the loop sleeps until ``min(next expires_at, now + 60 s)`` (at least one second). A cut
therefore happens at ``expires_at`` plus the scheduling latency, and never later than 60 s after it
while the loop runs. The reconciler turns the ``rev`` bump into ``POST /v1/users/{u}/disable`` on
every managed node; a node in ``observe`` mode is left alone by the reconciler, but the database
marking still happens here (and the node-side ``expire-sweep`` is the safety net there).

Suspension never loses a cut: rows that expired meanwhile still match the ``UPDATE`` when the gate
opens (``expires_at <= now``), so they are all caught up in the first unsuspended iteration. A
backward clock jump cuts nothing (``expires_at <= now`` is false); a forward jump that the clock
guard does not catch cuts early, which is why the guard exists.

The loop beats the ``expiry`` heartbeat after every completed iteration (a suspended one
included: suspension is a healthy, deliberate state). It never raises for a busy database; any
other error is logged by class only and counted, and the loop carries on, so a persistent failure
goes stale and the supervisor restarts it.
"""

from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass
from typing import Final

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from mtpanel.db.engine import write_tx
from mtpanel.domain.expiry_cut import (
    MAX_SLEEP_S,
    CutReport,
    cut_expired,
    next_expiry_after,
    sleep_seconds,
)
from mtpanel.domain.sync_runtime import SyncRuntime
from mtpanel.timeutil import Clock
from mtpanel.worker.hostinfo import TRANSIENT_DB_ERRORS
from mtpanel.worker.poller import wait_for_stop
from mtpanel.worker.reconciler import StopWaiter
from mtpanel.worker.state import WorkerState

__all__ = ["ERROR_RETRY_S", "LOOP_EXPIRY", "ExpiryLoop", "ExpiryReport"]

log = logging.getLogger(__name__)

#: Name of the loop in :class:`~mtpanel.worker.state.WorkerState` heartbeats.
LOOP_EXPIRY: Final = "expiry"
#: After a failed iteration the loop retries soon (not after a full minute): a cut that did not
#: happen is a user still served after the expiry.
ERROR_RETRY_S: Final = 5


@dataclass(frozen=True, slots=True)
class ExpiryReport:
    """What one iteration did: the cut (empty when suspended) and how long to sleep."""

    now: int
    suspended: bool
    reasons: tuple[str, ...]
    cut: CutReport
    sleep_s: int


class ExpiryLoop:
    """Runs the cut (see the module docstring).

    ``runtime`` is the :class:`SyncRuntime` shared with the reconciler, so both see the same clock
    guard hysteresis. ``wait`` is injectable for tests (``True`` means the stop event was set).
    """

    def __init__(
        self,
        sessionmaker: async_sessionmaker[AsyncSession],
        state: WorkerState,
        clock: Clock,
        runtime: SyncRuntime,
        *,
        wait: StopWaiter = wait_for_stop,
    ) -> None:
        self._sm = sessionmaker
        self._state = state
        self._clock = clock
        self._runtime = runtime
        self._wait = wait
        self.iterations = 0
        self.errors = 0
        self.last_report: ExpiryReport | None = None
        self._was_suspended = False

    async def run_once(self, now: int | None = None) -> ExpiryReport:
        """One iteration at ``now`` (default: the clock); commits its own transaction."""
        t = int(self._clock.now()) if now is None else int(now)
        self.iterations += 1
        async with write_tx(self._sm) as session:
            gate = await self._runtime.expiry_gate(session, t)
            cut = CutReport(now=t) if gate.suspended else await cut_expired(session, t)
            upcoming = await next_expiry_after(session, t)
        report = ExpiryReport(
            now=t,
            suspended=gate.suspended,
            reasons=gate.reasons,
            cut=cut,
            # a full batch means more expired users are waiting: come back at once
            sleep_s=sleep_seconds(t if cut.full else upcoming, t, cap=MAX_SLEEP_S),
        )
        self.last_report = report
        if gate.suspended != self._was_suspended:
            self._was_suspended = gate.suspended
            if gate.suspended:
                log.warning("expiry cut suspended: %s", ", ".join(gate.reasons))
            else:
                log.info("expiry cut resumed")
        if cut.count:
            log.info("expiry: %d user(s) cut", cut.count)
        return report

    async def run_forever(self, stop: asyncio.Event) -> None:
        """Iterate and sleep until ``stop`` is set (see the module docstring)."""
        log.info("expiry loop started")
        try:
            while not stop.is_set():
                delay: float = MAX_SLEEP_S
                try:
                    report = await self.run_once()
                except asyncio.CancelledError:
                    raise
                except TRANSIENT_DB_ERRORS as exc:
                    log.warning("expiry: database busy (%s)", type(exc).__name__)
                    delay = 2
                except Exception as exc:
                    self.errors += 1
                    log.error("expiry iteration failed (%s)", type(exc).__name__)
                    delay = ERROR_RETRY_S
                else:
                    self._state.beat(LOOP_EXPIRY, report.now)
                    delay = report.sleep_s
                if await self._wait(stop, delay):
                    break
        finally:
            log.info("expiry loop stopped")
