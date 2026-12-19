"""The reconciler tests' world, plus an expiry loop wired to the same clock and runtime."""

from __future__ import annotations

import asyncio
from datetime import date

from mtpanel.timeutil import expiry_ts
from mtpanel.worker.expiry import ExpiryLoop
from tests.integration.worker_reconciler.conftest import T0, World, world

__all__ = ["T0", "World", "drive", "expiry_loop", "world"]


def expiry_loop(w: World) -> ExpiryLoop:
    async def wait(stop: asyncio.Event, seconds: float) -> bool:
        return stop.is_set()

    return ExpiryLoop(w.sm, w.state, w.clock, w.runtime, wait=wait)


async def drive(w: World, loop: ExpiryLoop, until: int, *, passes: bool = True) -> list[int]:
    """Run the expiry loop as the worker does (sleep, wake, iterate) up to ``until``.

    The fake clock advances by each iteration's own ``sleep_s``; the reconciler runs one pass after
    every iteration. Returns the instants at which an iteration cut somebody.
    """
    cuts: list[int] = []
    while w.clock.now() < until:
        report = await loop.run_once()
        if report.cut.count:
            cuts.append(report.now)
        if passes:
            await w.run_pass()
        w.clock.advance(min(report.sleep_s, max(1, until - w.clock.now())))
    return cuts


def exp(day: date) -> int:
    return expiry_ts(day)
