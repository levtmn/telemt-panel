"""A Worker built from real components and fake pollers, driven by virtual time.

Imported by ``test_worker_runtime_supervision.py`` and ``test_worker_runtime_watchdog.py``.
"""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable, Collection, Iterator
from dataclasses import dataclass
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from mtpanel.config import SessionPolicy
from mtpanel.timeutil import FakeClock
from mtpanel.worker.alerting import AlertingLoop
from mtpanel.worker.daily import DailyJobs
from mtpanel.worker.expiry import LOOP_EXPIRY
from mtpanel.worker.hostinfo import DiskUsage, HostFactsStore, HostInfo
from mtpanel.worker.notify import SenderLoop
from mtpanel.worker.reconciler import LOOP_RECONCILER
from mtpanel.worker.reminders import ReminderLoop
from mtpanel.worker.runtime import (
    LOOP_FAST,
    LOOP_FULL,
    LoopSpec,
    SdNotifier,
    Worker,
    WorkerLock,
)
from mtpanel.worker.state import WorkerState
from tests.unit.test_worker_runtime_support import (
    RecordingChannel,
    SimTime,
    admin_recipients,
    make_clock,
    notify_socket,
)

# fast, full, reconciler, expiry, reminders, alerting, sender, hostinfo, daily, heartbeat,
# sdnotify, deadman
LOOP_COUNT = 12

Behaviour = Callable[[asyncio.Event], Awaitable[None]]


class Factory:
    def __init__(self) -> None:
        self.channel = RecordingChannel()

    def __call__(self, _config: Any) -> dict[str, Any]:
        return {"tg_admin": self.channel, "email_admin": self.channel}


class FakePoller:
    """A poller double. ``script`` behaviours are consumed one per start; then ``idle`` runs."""

    def __init__(self, name: str, state: WorkerState, clock: FakeClock, sim: SimTime) -> None:
        self.name = name
        self.state = state
        self.clock = clock
        self.sim = sim
        self.script: list[Behaviour] = []
        self.starts: list[int] = []
        self.beating = True
        self.ticks: list[int | None] = []
        self.rounds = 0

    async def run_forever(self, stop: asyncio.Event) -> None:
        self.starts.append(self.clock.now())
        if self.script:
            await self.script.pop(0)(stop)
            return
        await self.idle(stop)

    async def idle(self, stop: asyncio.Event) -> None:
        while not stop.is_set():
            if self.beating:
                self.state.beat(self.name, self.clock.now())
            await self.sim.sleep(60, stop)

    async def run_tick(self, t: int | None = None) -> object:
        self.ticks.append(t)
        return SimpleNamespace(
            t=t or 0,
            polled=(1,),
            ok=(1,),
            failed=(),
            partial=False,
            restarted=(),
            overages=(),
            elapsed_ms=1.0,
            skipped=None,
        )

    async def run_round(
        self, now: int | None = None, *, node_ids: Collection[int] | None = None
    ) -> object:
        self.rounds += 1
        return SimpleNamespace(now=1, polled=(1,), ok=(1,), failed=(), elapsed_ms=2.0)


class Pool:
    def __init__(self) -> None:
        self.closed = 0

    async def close(self) -> None:
        self.closed += 1


@dataclass
class Rig:
    worker: Worker
    sim: SimTime
    clock: FakeClock
    state: WorkerState
    fast: FakePoller
    full: FakePoller
    pool: Pool
    factory: Factory
    sd_socket: Any
    sm: async_sessionmaker[AsyncSession]
    reconciler: FakePoller | None = None


def build(
    sm: async_sessionmaker[AsyncSession],
    engine: AsyncEngine,
    tmp_path: Path,
    *,
    sd_socket: Any = None,
    lock: WorkerLock | None = None,
    db_path: Path | None = None,
    extra_loops: tuple[LoopSpec, ...] = (),
    grace_s: float = 0.2,
) -> Rig:
    clock = make_clock()
    sim = SimTime(clock)
    state = WorkerState()
    store = HostFactsStore()
    factory = Factory()
    fast = FakePoller(LOOP_FAST, state, clock, sim)
    full = FakePoller(LOOP_FULL, state, clock, sim)
    reconciler = FakePoller(LOOP_RECONCILER, state, clock, sim)
    expiry = FakePoller(LOOP_EXPIRY, state, clock, sim)
    pool = Pool()
    worker = Worker(
        sessionmaker=sm,
        state=state,
        clock=clock,
        fast_poller=fast,
        full_poller=full,
        alerting=AlertingLoop(sm, state, clock, admin_recipients, host_store=store),
        sender=SenderLoop(sm, clock, admin_recipients, channels_factory=factory),
        hostinfo=HostInfo(
            sm,
            clock,
            state_dir=tmp_path,
            db_path=tmp_path / "x.db",
            upload_status_path=tmp_path / "last.json",
            bucket_configured=False,
            store=store,
            disk_usage=lambda _p: DiskUsage(total=1000, free=900),
        ),
        daily=DailyJobs(sm, engine, clock, SessionPolicy(), admin_recipients),
        reconciler=reconciler,
        expiry=expiry,
        reminders=ReminderLoop(sm, clock),
        pool=pool,
        db_path=db_path,
        lock=lock,
        sd=SdNotifier(None if sd_socket is None else str(sd_socket.path)),
        sleeper=sim.sleep,
        extra_loops=extra_loops,
        watchdog_interval=20.0,
        shutdown_grace_s=grace_s,
    )
    return Rig(worker, sim, clock, state, fast, full, pool, factory, sd_socket, sm, reconciler)


@pytest.fixture
def rig(sessionmaker: async_sessionmaker[AsyncSession], engine: AsyncEngine, tmp_path: Path) -> Rig:
    return build(sessionmaker, engine, tmp_path)


@pytest.fixture
def sd(tmp_path: Path) -> Iterator[Any]:
    with notify_socket(tmp_path / "notify.sock") as sock:
        yield sock


async def start(rig: Rig, expected: int = LOOP_COUNT) -> asyncio.Task[int]:
    task = asyncio.create_task(rig.worker.run())
    await rig.sim.until_sleeping(expected)
    return task


async def stop(rig: Rig, task: asyncio.Task[int]) -> int:
    rig.worker.stop()
    return await asyncio.wait_for(task, timeout=10)


def count(messages: list[str], prefix: str) -> int:
    return sum(1 for m in messages if m.startswith(prefix))


async def run_for(rig: Rig, seconds: int, *, step: int = 5) -> list[tuple[int, str]]:
    """Advance in small steps, draining the notify socket each time (its queue is tiny)."""
    out: list[tuple[int, str]] = []
    for _ in range(seconds // step):
        await rig.sim.advance(step)
        out += [(rig.clock.now(), m) for m in rig.sd_socket.drain()]
    return out
