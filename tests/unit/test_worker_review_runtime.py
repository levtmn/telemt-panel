"""Review round 1 of the worker runtime: supervision, progress heartbeats, shutdown signalling."""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from mtpanel.channels import ChannelError, OutgoingMessage
from mtpanel.db.engine import write_tx
from mtpanel.db.models import IpPresence, Notification
from mtpanel.timeutil import FakeClock
from mtpanel.worker.notify import LOOP_SENDER, SenderLoop
from mtpanel.worker.runtime import LoopSpec
from tests.unit.test_worker_daily import AT_0400, make
from tests.unit.test_worker_runtime_rig import LOOP_COUNT, build
from tests.unit.test_worker_runtime_support import (
    T0,
    admin_recipients,
    make_clock,
    notify_socket,
    settle,
)

LOOP_SENDER_NAME = LOOP_SENDER


class SlowChannel:
    """A channel whose every delivery takes ``seconds`` of fake time (a hanging Telegram)."""

    def __init__(self, clock: FakeClock, seconds: int, *, fail: bool = True) -> None:
        self.clock = clock
        self.seconds = seconds
        self.fail = fail
        self.calls = 0
        self.observer: Any = None

    async def send(self, message: OutgoingMessage) -> str | None:
        self.calls += 1
        self.clock.advance(self.seconds)
        if self.observer is not None:
            self.observer()
        if self.fail:
            raise ChannelError("transient", "the channel did not answer in time")
        return str(self.calls)


async def queue_notifications(sm: async_sessionmaker[AsyncSession], total: int) -> None:
    async with write_tx(sm) as session:
        for n in range(total):
            session.add(
                Notification(
                    channel="tg_admin",
                    recipient="123456789",
                    template_key="admin.alert_fired",
                    context_json="{}",
                    body=f"message {n}",
                    dedup_key=f"review:{n}",
                    status="pending",
                    not_before=T0,
                    created_at=T0,
                )
            )


# ---------------------------------------------------------------------------------------------
# The sender beats while it works through a slow batch
# ---------------------------------------------------------------------------------------------


async def test_sender_reports_progress_after_every_delivery_attempt(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    clock = make_clock()
    channel = SlowChannel(clock, 30)
    progress: list[int] = []
    loop = SenderLoop(
        sessionmaker, clock, admin_recipients, channels_factory=lambda _c: {"tg_admin": channel}
    )
    loop.on_progress = lambda: progress.append(clock.now())
    await queue_notifications(sessionmaker, 4)
    assert await loop.step() is True
    assert channel.calls == 4
    assert progress == [T0 + 30, T0 + 60, T0 + 90, T0 + 120]


async def test_sender_without_a_progress_callback_still_works(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    clock = make_clock()
    channel = SlowChannel(clock, 1, fail=False)
    loop = SenderLoop(
        sessionmaker, clock, admin_recipients, channels_factory=lambda _c: {"tg_admin": channel}
    )
    await queue_notifications(sessionmaker, 2)
    assert await loop.step() is True
    assert channel.calls == 2


async def test_a_slow_batch_does_not_make_the_sender_look_stale_to_the_watchdog(
    sessionmaker: async_sessionmaker[AsyncSession],
    engine: AsyncEngine,
    tmp_path: Path,
) -> None:
    """20 deliveries of 30 s each last 10 minutes; the allowance of the loop is 2 minutes."""
    rig = build(sessionmaker, engine, tmp_path)
    channel = SlowChannel(rig.clock, 30, fail=False)
    rig.factory.channel = channel  # type: ignore[assignment]
    stale_seen: list[list[str]] = []
    channel.observer = lambda: stale_seen.append(rig.worker.stale_loops())
    await queue_notifications(sessionmaker, 20)
    task = asyncio.create_task(rig.worker.run())
    try:
        await rig.sim.until_sleeping(LOOP_COUNT)
        await rig.sim.advance(10)
        assert channel.calls == 20
    finally:
        rig.worker.stop()
        await asyncio.wait_for(task, timeout=10)
    assert stale_seen, "the channel was never called"
    assert all(LOOP_SENDER_NAME not in stale for stale in stale_seen), stale_seen


async def test_a_hanging_batch_with_no_progress_is_still_detected(
    sessionmaker: async_sessionmaker[AsyncSession],
    engine: AsyncEngine,
    tmp_path: Path,
) -> None:
    """One delivery that takes longer than the allowance IS a stale sender."""
    rig = build(sessionmaker, engine, tmp_path)
    channel = SlowChannel(rig.clock, 130, fail=False)
    rig.factory.channel = channel  # type: ignore[assignment]
    stale_seen: list[list[str]] = []
    # the observer runs after the clock moved but before the wrapper reports progress
    channel.observer = lambda: stale_seen.append(rig.worker.stale_loops())
    await queue_notifications(sessionmaker, 1)
    task = asyncio.create_task(rig.worker.run())
    try:
        await rig.sim.until_sleeping(LOOP_COUNT)
        await rig.sim.advance(10)
    finally:
        rig.worker.stop()
        await asyncio.wait_for(task, timeout=10)
    assert stale_seen
    assert LOOP_SENDER_NAME in stale_seen[0]


# ---------------------------------------------------------------------------------------------
# The daily jobs beat between chunks and tasks
# ---------------------------------------------------------------------------------------------


async def test_daily_reports_progress_after_every_chunk_and_every_task(
    sessionmaker: async_sessionmaker[AsyncSession], engine: AsyncEngine
) -> None:
    clock = FakeClock(AT_0400)
    jobs = make(sessionmaker, engine, clock, chunk_size=2)
    old = AT_0400 - 40 * 86400
    async with write_tx(sessionmaker) as session:
        session.add_all(
            IpPresence(
                user_id=1,
                node_id=1,
                ip=f"198.51.100.{n}",
                ip_key=f"198.51.100.{n}",
                first_seen=old,
                last_seen=old,
            )
            for n in range(1, 8)
        )
    beats: list[int] = []
    jobs.on_progress = lambda: beats.append(1)

    async def no_pause() -> None:
        await asyncio.sleep(0)

    jobs._yield = no_pause
    outcomes = await jobs.run_pending()
    chunks_of_ip_presence = 4  # 7 rows in chunks of 2: 2+2+2+1
    assert len(beats) >= chunks_of_ip_presence + len(outcomes)


async def test_a_long_prune_does_not_make_the_daily_loop_look_stale(
    sessionmaker: async_sessionmaker[AsyncSession],
    engine: AsyncEngine,
    tmp_path: Path,
) -> None:
    rig = build(sessionmaker, engine, tmp_path)
    rig.clock.set(AT_0400 - 30)
    old = AT_0400 - 40 * 86400
    async with write_tx(sessionmaker) as session:
        session.add_all(
            IpPresence(
                user_id=1,
                node_id=1,
                ip=f"198.51.100.{n}",
                ip_key=f"198.51.100.{n}",
                first_seen=old,
                last_seen=old,
            )
            for n in range(1, 8)
        )
    daily = rig.worker.daily
    daily._chunk = 2
    stale_seen: list[list[str]] = []

    async def slow_pause() -> None:
        rig.clock.advance(200)  # every chunk "takes" 200 s; the allowance is 300 s
        stale_seen.append(rig.worker.stale_loops())
        await asyncio.sleep(0)

    daily._yield = slow_pause
    task = asyncio.create_task(rig.worker.run())
    try:
        await rig.sim.until_sleeping(LOOP_COUNT)
        await rig.sim.advance(120)
    finally:
        rig.worker.stop()
        await asyncio.wait_for(task, timeout=10)
    assert len(stale_seen) >= 3
    assert all("daily" not in stale for stale in stale_seen), stale_seen
    async with sessionmaker() as session:
        assert await session.scalar(select(func.count()).select_from(IpPresence)) == 0


async def test_daily_pauses_for_real_between_chunks_by_default(
    sessionmaker: async_sessionmaker[AsyncSession],
    engine: AsyncEngine,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The default pause must give a writer in another process room (not ``sleep(0)``)."""
    from mtpanel.worker import daily as daily_module

    slept: list[float] = []
    real_sleep = asyncio.sleep

    async def spy(delay: float, *args: Any, **kwargs: Any) -> None:
        slept.append(delay)
        await real_sleep(0, *args, **kwargs)

    monkeypatch.setattr(daily_module.asyncio, "sleep", spy)
    clock = FakeClock(AT_0400)
    jobs = make(sessionmaker, engine, clock, chunk_size=2)
    old = AT_0400 - 40 * 86400
    async with write_tx(sessionmaker) as session:
        session.add_all(
            IpPresence(
                user_id=1,
                node_id=1,
                ip=f"198.51.100.{n}",
                ip_key=f"198.51.100.{n}",
                first_seen=old,
                last_seen=old,
            )
            for n in range(1, 6)
        )
    await jobs.run_pending()
    assert slept, "no pause between the chunks"
    assert all(delay >= 0.01 for delay in slept)


# ---------------------------------------------------------------------------------------------
# Supervision: a loop that is cancelled by something other than the worker
# ---------------------------------------------------------------------------------------------


async def test_a_loop_that_raises_cancelled_error_on_its_own_is_restarted(
    sessionmaker: async_sessionmaker[AsyncSession],
    engine: AsyncEngine,
    tmp_path: Path,
) -> None:
    runs: list[int] = []

    async def leaky(stop: asyncio.Event) -> None:
        runs.append(len(runs))
        if len(runs) == 1:
            raise asyncio.CancelledError  # a library leaked a cancellation into the loop
        await rig.sim.sleep(1000, stop)

    rig = build(sessionmaker, engine, tmp_path, extra_loops=(LoopSpec("leaky", leaky),))
    task = asyncio.create_task(rig.worker.run())
    try:
        await rig.sim.until_sleeping(LOOP_COUNT)
        await rig.sim.advance(5)
        await settle()
        assert runs == [0, 1], "the loop must be restarted after a stray CancelledError"
        assert rig.worker.monitor.stats["leaky"].errors == 1
        assert not task.done()
        # the rest of the worker keeps running
        assert rig.worker.stale_loops() == []
    finally:
        rig.worker.stop()
        await asyncio.wait_for(task, timeout=10)


async def test_cancelling_the_worker_still_stops_every_loop(
    sessionmaker: async_sessionmaker[AsyncSession],
    engine: AsyncEngine,
    tmp_path: Path,
) -> None:
    rig = build(sessionmaker, engine, tmp_path)
    task = asyncio.create_task(rig.worker.run())
    await rig.sim.until_sleeping(LOOP_COUNT)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await asyncio.wait_for(task, timeout=10)
    assert rig.pool.closed == 1


# ---------------------------------------------------------------------------------------------
# STOPPING=1 goes out as soon as the stop is requested
# ---------------------------------------------------------------------------------------------


async def test_stopping_is_announced_when_the_stop_is_requested_not_when_it_is_done(
    sessionmaker: async_sessionmaker[AsyncSession],
    engine: AsyncEngine,
    tmp_path: Path,
) -> None:
    with notify_socket(tmp_path / "n.sock") as sock:
        stuck_started = asyncio.Event()

        async def stubborn(stop: asyncio.Event) -> None:
            await stop.wait()
            stuck_started.set()
            await asyncio.sleep(3600)  # ignores the stop until the grace period cancels it

        rig = build(
            sessionmaker,
            engine,
            tmp_path,
            sd_socket=sock,
            extra_loops=(LoopSpec("stubborn", stubborn),),
            grace_s=0.3,
        )
        task = asyncio.create_task(rig.worker.run())
        await rig.sim.until_sleeping(LOOP_COUNT)
        sock.drain()
        rig.worker.stop()
        await asyncio.wait_for(stuck_started.wait(), timeout=5)
        await settle()
        # the stubborn loop is still alive (the grace period has not run out) but the supervisor
        # manager has already been told that the service is stopping
        assert not task.done()
        assert "STOPPING=1" in sock.drain()
        await asyncio.wait_for(task, timeout=10)


# ---------------------------------------------------------------------------------------------
# A really locked SQLite file: no loop crashes, everything reports "busy" and recovers
# ---------------------------------------------------------------------------------------------


async def test_a_database_locked_by_another_process_never_crashes_a_step(
    migrated_db_path: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import sqlite3

    from mtpanel.db import engine as db_engine
    from mtpanel.db.engine import make_engine, make_sessionmaker
    from mtpanel.worker.alerting import AlertingLoop
    from mtpanel.worker.state import WorkerState
    from tests.unit.test_worker_daily import AT_0400

    monkeypatch.setattr(db_engine, "BUSY_TIMEOUT_MS", 150)  # the real value is five seconds
    engine = make_engine(migrated_db_path)
    sm = make_sessionmaker(engine)
    rig = build(sm, engine, tmp_path)
    rig.clock.set(AT_0400 + 60)
    await queue_notifications(sm, 1)
    holder = sqlite3.connect(migrated_db_path, timeout=0, isolation_level=None)
    holder.execute("BEGIN IMMEDIATE")
    try:
        worker = rig.worker
        assert await worker.sender.step() is False
        assert await worker._alerting_net_step() is False
        assert await worker._heartbeat_step() is False
        assert await worker.daily.step() is True  # each task fails alone and is retried later
        assert worker.daily.last_outcomes
        assert {o.status for o in worker.daily.last_outcomes} == {"failed"}
        await worker.hostinfo.step()  # read-only: not affected
        hook_state = WorkerState()
        loop = AlertingLoop(sm, hook_state, rig.clock, admin_recipients)
        with pytest.raises(Exception, match="locked"):
            await loop.evaluate(60)  # the poller's hook (TickHook) swallows this one
    finally:
        holder.execute("ROLLBACK")
        holder.close()
    try:
        assert await worker.sender.step() is True
        assert await worker._alerting_net_step() is True
        assert await worker._heartbeat_step() is True
    finally:
        await engine.dispose()


# ---------------------------------------------------------------------------------------------
# Nothing a loop says reaches sd_notify except counts and loop names
# ---------------------------------------------------------------------------------------------


async def test_sd_notify_messages_carry_no_secret_even_when_a_loop_fails_with_one(
    sessionmaker: async_sessionmaker[AsyncSession],
    engine: AsyncEngine,
    tmp_path: Path,
) -> None:
    from tests.unit.test_worker_runtime_support import FAKE_SECRET, FAKE_TOKEN

    async def leaky(stop: asyncio.Event) -> None:
        raise RuntimeError(f"upstream said {FAKE_TOKEN} and ee{FAKE_SECRET} and {FAKE_SECRET}")

    with notify_socket(tmp_path / "s.sock") as sock:
        rig = build(
            sessionmaker,
            engine,
            tmp_path,
            sd_socket=sock,
            extra_loops=(LoopSpec("leaky", leaky),),
        )
        task = asyncio.create_task(rig.worker.run())
        seen: list[str] = []
        try:
            await rig.sim.until_sleeping(8)
            for _ in range(40):
                await rig.sim.advance(5)
                seen += sock.drain()
        finally:
            rig.worker.stop()
            await asyncio.wait_for(task, timeout=10)
            seen += sock.drain()
    assert any(m.startswith("STATUS=") for m in seen)
    for message in seen:
        for planted in (FAKE_TOKEN, FAKE_TOKEN.split(":")[1], FAKE_SECRET):
            assert planted not in message


# ---------------------------------------------------------------------------------------------
# Survivors of the first mutation round
# ---------------------------------------------------------------------------------------------


def test_describe_error_cuts_the_message_at_exactly_two_hundred_characters() -> None:
    from mtpanel.worker.runtime import describe_error

    text = describe_error(RuntimeError("x" * 500))
    prefix = "RuntimeError: "
    assert text.startswith(prefix)
    assert len(text) - len(prefix) == 200
    assert text.endswith("…")


def test_backoff_accepts_a_factor_of_exactly_one() -> None:
    from mtpanel.worker.runtime import Backoff

    backoff = Backoff(2.0, 8.0, factor=1.0)
    assert [backoff.next() for _ in range(4)] == [2.0, 2.0, 2.0, 2.0]


async def test_the_sender_logs_a_cycle_that_claimed_something_and_stays_quiet_otherwise(
    sessionmaker: async_sessionmaker[AsyncSession], caplog: pytest.LogCaptureFixture
) -> None:
    import logging

    clock = make_clock()
    channel = SlowChannel(clock, 1, fail=False)
    loop = SenderLoop(
        sessionmaker, clock, admin_recipients, channels_factory=lambda _c: {"tg_admin": channel}
    )
    caplog.set_level(logging.INFO, logger="mtpanel.worker.notify")
    assert await loop.step() is True  # nothing to do: no line
    assert not [r for r in caplog.records if r.getMessage().startswith("sender:")]
    await queue_notifications(sessionmaker, 2)
    assert await loop.step() is True
    lines = [r.getMessage() for r in caplog.records if r.getMessage().startswith("sender:")]
    assert lines == ["sender: claimed=2 sent=2 retried=0 failed=0 cancelled=0 errors=0"]
