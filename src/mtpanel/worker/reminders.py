"""The ``reminders`` loop: the user reminder scheduler (design 8.3), every 5 minutes.

Each step is one short ``BEGIN IMMEDIATE`` transaction around
:func:`mtpanel.domain.user_notices.plan_reminders`, which is idempotent (``INSERT OR IGNORE`` on
the unique ``dedup_key``): running it twice, after a restart, or from two processes queues each
reminder once. The sender (``notify.sender``) delivers the queued rows; nothing here talks to the
network.

The loop is not critical: if it is late, a reminder is still sent the same day (a missed window is
served late, see the domain function), and a day that has passed is skipped by design.
"""

from __future__ import annotations

import logging
from typing import Final

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from mtpanel.db.engine import write_tx
from mtpanel.domain.trial_lifecycle import LifecycleReport, run_lifecycle
from mtpanel.domain.user_notices import ReminderReport, plan_reminders
from mtpanel.timeutil import Clock
from mtpanel.worker.hostinfo import TRANSIENT_DB_ERRORS

__all__ = ["LOOP_REMINDERS", "REMINDERS_PERIOD_S", "ReminderLoop"]

log = logging.getLogger(__name__)

LOOP_REMINDERS: Final = "reminders"
REMINDERS_PERIOD_S: Final = 300


class ReminderLoop:
    """Plans the user reminders; :meth:`step` is the unit the worker's ``periodic`` helper runs."""

    def __init__(
        self,
        sessionmaker: async_sessionmaker[AsyncSession],
        clock: Clock,
        *,
        trial_delete_after_days: int | None = None,
    ) -> None:
        self._sm = sessionmaker
        self._clock = clock
        #: ``[trial] delete_after_days``; ``None`` leaves the trial lifecycle (T16) out.
        self._trial_days = trial_delete_after_days
        self.last_report: ReminderReport | None = None
        self.last_trials: LifecycleReport | None = None
        self.passes = 0

    async def run_once(self, now: int | None = None) -> ReminderReport:
        """One pass at ``now`` (default: the clock); commits its own transaction."""
        t = int(self._clock.now()) if now is None else int(now)
        self.passes += 1
        async with write_tx(self._sm) as session:
            report = await plan_reminders(session, t)
            if self._trial_days is not None:
                await self._trial_lifecycle(session, t)
        self.last_report = report
        if report.queued or report.suppressed:
            log.info(
                "reminders: %d queued, %d suppressed (no usable mailbox)",
                report.queued,
                report.suppressed,
            )
        return report

    async def _trial_lifecycle(self, session: AsyncSession, now: int) -> None:
        """The "trial ended" mails and the deletion of unpaid trials (T16), in a savepoint: a
        failure here must never stop the reminders."""
        assert self._trial_days is not None  # noqa: S101 - checked by the caller
        try:
            async with session.begin_nested():
                self.last_trials = await run_lifecycle(
                    session, now, delete_after_days=self._trial_days
                )
        except TRANSIENT_DB_ERRORS:
            raise
        except Exception as exc:
            log.error("trials: the lifecycle pass failed (%s)", type(exc).__name__)
            return
        report = self.last_trials
        if report.ended_mails or report.deleted or report.converted:
            log.info(
                "trials: %d ended mail(s), %d deleted, %d converted",
                report.ended_mails,
                report.deleted,
                report.converted,
            )

    async def step(self) -> bool:
        """``True`` when the pass completed, ``False`` when the database was busy."""
        try:
            await self.run_once()
        except TRANSIENT_DB_ERRORS as exc:
            log.warning("reminders: database busy (%s); retrying later", type(exc).__name__)
            return False
        return True
