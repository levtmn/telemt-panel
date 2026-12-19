"""The ``mode-watch`` loop: finishes the observe -> managed switch (design 12.3 step 5).

Every 30 seconds :meth:`ModeWatcher.step`:

1. for each managed node whose switch record is still ``pending`` runs the **write-path check**
   (:func:`mtpanel.domain.node_mode.check_probe_result`: a failing first ``_probe`` mutation sends
   the node back to ``observe``) and the **exact-count check**
   (:func:`mtpanel.domain.node_mode.verify_switch`: the mutations the reconciler sent to the node
   must equal the confirmed count);
2. keeps the mutation baseline of every observed node (see below);
3. sends a managed node back to ``observe`` when it is not writable
   (:func:`mtpanel.domain.node_mode.switch_to_observe_not_writable`): its API reported
   ``read_only`` in the last fast poll (newer than the node's last change), or a pair still carries
   the ``read_only`` refusal of the reconciler. This is the net under the reconciler's own
   reaction, for a node that was rolled back or made read-only while nothing was being written;
4. executes the admin's manual commands on unknown users
   (:func:`mtpanel.domain.reconcile_ops.execute_commands`) when a client pool was given.

Counting mutations
------------------
The reconciler counts the mutating requests it sends. The watcher is given
``mutation_count(node_id)``, the reconciler's *cumulative* count for that node (``None``: not
known), and remembers the value it saw on its last step **while the node was still in observe
mode**; nothing is written to an observed node, so that value is the count at the instant of the
switch. The mutations of the switch are ``count - baseline``.

A worker that restarted after the switch has no baseline: the watcher then passes
``applied=None`` and :func:`verify_switch` only waits for the node to settle (the record says
``checked = false``). No ``mutation_count`` at all behaves the same.

Every database step is one short ``write_tx``; nothing here holds a transaction over a network call.
A failing step is logged by class name and the loop carries on.
"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Final

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from mtpanel.db.engine import read_session, write_tx
from mtpanel.db.enums import NodeMode
from mtpanel.db.models import Node, NodeUserState
from mtpanel.domain import node_mode, reconcile_ops
from mtpanel.timeutil import Clock
from mtpanel.worker.hostinfo import TRANSIENT_DB_ERRORS
from mtpanel.worker.state import WorkerState

__all__ = ["LOOP_MODE_WATCH", "MODE_WATCH_PERIOD_S", "ModeWatcher", "StepReport"]

_log = logging.getLogger("mtpanel.worker.mode_watch")

LOOP_MODE_WATCH: Final = "mode-watch"
MODE_WATCH_PERIOD_S: Final = 30
#: A ``read_only`` health flag older than this (seconds) is not used (fast poll: every minute).
API_FLAG_MAX_AGE_S: Final = 180

type ClockSuspended = Callable[[AsyncSession, int], Awaitable[bool]]


@dataclass(frozen=True, slots=True)
class StepReport:
    """What one :meth:`ModeWatcher.step` did (for tests and logs)."""

    probes: tuple[node_mode.ProbeCheck, ...] = ()
    verifications: tuple[node_mode.VerifyResult, ...] = ()
    commands: tuple[reconcile_ops.CommandOutcome, ...] = ()
    not_writable: tuple[int, ...] = ()


@dataclass(slots=True)
class ModeWatcher:
    """The watcher (see the module docstring)."""

    sessionmaker: async_sessionmaker[AsyncSession]
    clock: Clock
    pool: reconcile_ops.ClientLeaser | None = None
    state: WorkerState | None = None
    mutation_count: Callable[[int], int | None] | None = None
    clock_suspended: ClockSuspended | None = None
    period_s: float = MODE_WATCH_PERIOD_S
    last_report: StepReport = field(default_factory=StepReport)
    _baseline: dict[int, int] = field(default_factory=dict)

    async def _baselines(self) -> None:
        """Remember the mutation count of every node that is observed right now."""
        if self.mutation_count is None:
            return
        async with read_session(self.sessionmaker) as session:
            observed = list(
                await session.scalars(select(Node.id).where(Node.mode == NodeMode.OBSERVE.value))
            )
        for node_id in observed:
            count = self.mutation_count(int(node_id))
            if count is not None:
                self._baseline[int(node_id)] = count

    def _applied(self, node_id: int) -> int | None:
        if self.mutation_count is None:
            return None
        base = self._baseline.get(node_id)
        count = self.mutation_count(node_id)
        if base is None or count is None or count < base:
            return None
        return count - base

    async def _not_writable(self, now: int) -> list[int]:
        """Managed nodes that cannot be written to, switched back to ``observe``; returns ids."""
        async with read_session(self.sessionmaker) as session:
            managed = (
                await session.execute(
                    select(Node.id, Node.updated_at).where(Node.mode == NodeMode.MANAGED.value)
                )
            ).all()
            refused = set(
                await session.scalars(
                    select(NodeUserState.node_id)
                    .where(NodeUserState.last_error_class == "read_only")
                    .distinct()
                )
            )
        found: list[int] = []
        for node_id, updated_at in managed:
            flagged = False
            if self.state is not None:
                runtime = self.state.nodes.get(node_id)
                flagged = (
                    runtime is not None
                    and runtime.api_read_only is True
                    and runtime.api_read_only_at is not None
                    and runtime.api_read_only_at >= updated_at
                    and now - runtime.api_read_only_at <= API_FLAG_MAX_AGE_S
                )
            if flagged or node_id in refused:
                found.append(int(node_id))
        switched: list[int] = []
        for node_id in found:
            async with write_tx(self.sessionmaker) as session:
                if await node_mode.switch_to_observe_not_writable(session, node_id, now=now):
                    switched.append(node_id)
        return switched

    async def step(self) -> bool:
        """One pass of the loop; ``True`` when every part ran (the heartbeat is beaten)."""
        now = self.clock.now()
        probes: list[node_mode.ProbeCheck] = []
        verifications: list[node_mode.VerifyResult] = []
        not_writable: list[int] = []
        ok = True
        try:
            async with read_session(self.sessionmaker) as session:
                pending = await node_mode.pending_switch_nodes(session)
            for node_id in pending:
                async with write_tx(self.sessionmaker) as session:
                    probe = await node_mode.check_probe_result(session, node_id, now)
                probes.append(probe)
                if probe.state == "failed":
                    continue
                async with write_tx(self.sessionmaker) as session:
                    verifications.append(
                        await node_mode.verify_switch(
                            session, node_id, now, applied=self._applied(node_id)
                        )
                    )
            await self._baselines()
            not_writable.extend(await self._not_writable(now))
        except asyncio.CancelledError:
            raise
        except TRANSIENT_DB_ERRORS as exc:
            _log.warning("mode-watch: database busy (%s)", type(exc).__name__)
            ok = False
        except Exception as exc:
            _log.error("mode-watch: the switch check failed (%s)", type(exc).__name__)
            ok = False
        outcomes: list[reconcile_ops.CommandOutcome] = []
        if self.pool is not None:
            try:
                outcomes = await reconcile_ops.execute_commands(
                    self.sessionmaker,
                    self.pool,
                    self.clock,
                    clock_suspended=self.clock_suspended,
                )
            except asyncio.CancelledError:
                raise
            except TRANSIENT_DB_ERRORS as exc:
                _log.warning("mode-watch: database busy (%s)", type(exc).__name__)
                ok = False
            except Exception as exc:
                _log.error("mode-watch: the command run failed (%s)", type(exc).__name__)
                ok = False
        self.last_report = StepReport(
            tuple(probes), tuple(verifications), tuple(outcomes), tuple(not_writable)
        )
        if ok and self.state is not None:
            self.state.beat(LOOP_MODE_WATCH, now)
        return ok

    async def run_forever(self, stop: asyncio.Event) -> None:
        """Run :meth:`step` now and every ``period_s`` until ``stop`` is set."""
        while not stop.is_set():
            await self.step()
            try:
                async with asyncio.timeout(self.period_s):
                    await stop.wait()
            except TimeoutError:
                continue
