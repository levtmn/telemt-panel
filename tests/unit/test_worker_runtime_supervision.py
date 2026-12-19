# ruff: noqa: F811  (fixtures imported by name are used as arguments)
"""Supervision: the loop table, start and stop, backoff, crash isolation, the periodic driver."""

from __future__ import annotations

import asyncio
import itertools
import logging
import math
import signal
from pathlib import Path

import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from mtpanel.db.engine import write_tx
from mtpanel.db.migrate import SchemaVersionError
from mtpanel.domain import restore
from mtpanel.worker import runtime
from mtpanel.worker.hostinfo import read_setting
from mtpanel.worker.notify import SenderLoop
from mtpanel.worker.runtime import (
    ALLOWANCES_S,
    CRITICAL_LOOPS,
    HEARTBEAT_KEY,
    LOOP_FAST,
    LOOP_FULL,
    LoopSpec,
    SafeModeActive,
    WorkerAlreadyRunning,
    WorkerLock,
)
from tests.unit.test_worker_notify import add_pending
from tests.unit.test_worker_runtime_rig import (  # noqa: F401
    LOOP_COUNT,
    Behaviour,
    Factory,
    Rig,
    build,
    rig,
    start,
    stop,
)
from tests.unit.test_worker_runtime_support import (
    FAKE_SECRET,
    FAKE_TOKEN,
    T0,
    add_node,
    admin_recipients,
    notifications,
    notify_socket,
)

# ---------------------------------------------------------------------------------------------
# Loop table
# ---------------------------------------------------------------------------------------------


def test_loop_table_matches_the_design(rig: Rig) -> None:
    specs = {s.name: s for s in rig.worker.loop_specs()}
    assert set(specs) == {
        "poller.fast",
        "poller.full",
        "reconciler",
        "expiry",
        "reminders",
        "alerting",
        "notify.sender",
        "hostinfo",
        "daily",
        "heartbeat",
        "sdnotify",
        "deadman",
    }
    assert {n for n, s in specs.items() if s.critical} == set(CRITICAL_LOOPS)
    allowances = {n: s.allowance_s for n, s in specs.items() if s.allowance_s is not None}
    # the admin bot is optional: the rig builds none, so its allowance is not in the table
    assert allowances == {n: a for n, a in ALLOWANCES_S.items() if n != "bot.admin"}
    assert specs["sdnotify"].allowance_s is None  # the judge is not judged


def test_periods_match_design_1_3() -> None:
    assert runtime.SENDER_PERIOD_S == 5
    assert runtime.HOSTINFO_PERIOD_S == 60
    assert runtime.DAILY_PERIOD_S == 60
    assert runtime.HEARTBEAT_PERIOD_S == 30
    assert runtime.ALERTING_NET_PERIOD_S == 300
    assert HEARTBEAT_KEY == "worker.heartbeat"


def test_the_allowance_table_is_pinned() -> None:
    # the longest heartbeat silence that still counts as healthy, per loop (seconds)
    assert dict(ALLOWANCES_S) == {
        "poller.fast": 180,
        "poller.full": 900,
        "reconciler": 120,
        "expiry": 180,
        "reminders": 900,
        "alerting": 900,
        "notify.sender": 120,
        "hostinfo": 300,
        "daily": 300,
        "heartbeat": 120,
        "bot.admin": 180,
    }
    assert CRITICAL_LOOPS == (
        "poller.fast",
        "poller.full",
        "reconciler",
        "expiry",
        "alerting",
        "notify.sender",
    )


def test_allowances_are_longer_than_the_loop_periods() -> None:
    assert ALLOWANCES_S["poller.fast"] > 60
    assert ALLOWANCES_S["poller.full"] > 300
    assert ALLOWANCES_S["reconciler"] > 2 * 30  # the loop runs every 2 s; one slow pass is fine
    assert ALLOWANCES_S["alerting"] > runtime.ALERTING_NET_PERIOD_S
    assert ALLOWANCES_S["notify.sender"] > runtime.SENDER_PERIOD_S
    assert ALLOWANCES_S["hostinfo"] > runtime.HOSTINFO_PERIOD_S
    assert ALLOWANCES_S["daily"] > runtime.DAILY_PERIOD_S
    assert ALLOWANCES_S["heartbeat"] > runtime.HEARTBEAT_PERIOD_S


def test_extra_loops_are_appended(
    sessionmaker: async_sessionmaker[AsyncSession], engine: AsyncEngine, tmp_path: Path
) -> None:
    async def noop(_stop: asyncio.Event) -> None:
        return None

    extra = build(sessionmaker, engine, tmp_path, extra_loops=(LoopSpec("extra", noop),))
    assert extra.worker.loop_specs()[-1].name == "extra"


# ---------------------------------------------------------------------------------------------
# Start, stop, signals
# ---------------------------------------------------------------------------------------------


async def test_clean_shutdown_returns_zero_and_closes_everything(
    sessionmaker: async_sessionmaker[AsyncSession], engine: AsyncEngine, tmp_path: Path
) -> None:
    with notify_socket(tmp_path / "n.sock") as sock:
        lock = WorkerLock(tmp_path / "w.lock")
        rig = build(sessionmaker, engine, tmp_path, sd_socket=sock, lock=lock)
        task = await start(rig)
        await rig.sim.advance(10)
        assert await stop(rig, task) == 0
        assert rig.pool.closed == 1
        assert "STOPPING=1" in sock.drain()
        WorkerLock(tmp_path / "w.lock").acquire()  # the lock was released


async def test_each_loop_logs_one_info_line_at_start(
    rig: Rig, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.INFO, logger="mtpanel.worker.runtime")
    task = await start(rig)
    await stop(rig, task)
    starts = [r.getMessage() for r in caplog.records if r.getMessage().endswith("starting")]
    assert sorted(starts) == sorted(f"loop {s.name} starting" for s in rig.worker.loop_specs())


async def test_sigterm_and_sigint_stop_the_worker(
    sessionmaker: async_sessionmaker[AsyncSession], engine: AsyncEngine, tmp_path: Path
) -> None:
    for sig in (signal.SIGTERM, signal.SIGINT):
        rig = build(sessionmaker, engine, tmp_path)
        task = asyncio.create_task(rig.worker.run_until_signalled())
        await rig.sim.until_sleeping(LOOP_COUNT)
        signal.raise_signal(sig)
        assert await asyncio.wait_for(task, timeout=10) == 0
        assert rig.pool.closed == 1


async def test_signal_handlers_are_removed_afterwards(rig: Rig) -> None:
    loop = asyncio.get_running_loop()
    task = asyncio.create_task(rig.worker.run_until_signalled())
    await rig.sim.until_sleeping(LOOP_COUNT)
    rig.worker.stop()
    await asyncio.wait_for(task, timeout=10)
    assert loop.remove_signal_handler(signal.SIGTERM) is False  # nothing left to remove


async def test_a_hung_loop_is_cancelled_after_the_grace_period(
    sessionmaker: async_sessionmaker[AsyncSession],
    engine: AsyncEngine,
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    rig = build(sessionmaker, engine, tmp_path, grace_s=0.05)

    async def hang(_stop: asyncio.Event) -> None:
        await asyncio.Event().wait()  # ignores the stop event

    rig.fast.script.append(hang)
    caplog.set_level(logging.ERROR)
    task = await start(rig, expected=LOOP_COUNT - 1)
    assert await stop(rig, task) == 0
    assert "did not stop" in caplog.text
    assert rig.pool.closed == 1


async def test_the_single_instance_lock_refuses_a_second_worker(
    sessionmaker: async_sessionmaker[AsyncSession], engine: AsyncEngine, tmp_path: Path
) -> None:
    holder = WorkerLock(tmp_path / "w.lock")
    holder.acquire()
    rig = build(sessionmaker, engine, tmp_path, lock=WorkerLock(tmp_path / "w.lock"))
    with pytest.raises(WorkerAlreadyRunning):
        await rig.worker.run()
    assert rig.fast.starts == []
    holder.release()


# ---------------------------------------------------------------------------------------------
# Start-up checks
# ---------------------------------------------------------------------------------------------


async def test_an_outdated_schema_refuses_to_start_and_releases_the_lock(
    sessionmaker: async_sessionmaker[AsyncSession],
    engine: AsyncEngine,
    migrated_db_path: Path,
    tmp_path: Path,
) -> None:
    async with write_tx(sessionmaker) as session:
        await session.execute(text("UPDATE alembic_version SET version_num = '0000_old'"))
    lock = WorkerLock(tmp_path / "w.lock")
    rig = build(sessionmaker, engine, tmp_path, lock=lock, db_path=migrated_db_path)
    with pytest.raises(SchemaVersionError, match="0000_old"):
        await rig.worker.run()
    assert rig.fast.starts == []
    assert rig.full.starts == []
    assert rig.pool.closed == 0  # nothing was started, nothing to close
    WorkerLock(tmp_path / "w.lock").acquire()


async def test_a_database_at_head_starts(
    sessionmaker: async_sessionmaker[AsyncSession],
    engine: AsyncEngine,
    migrated_db_path: Path,
    tmp_path: Path,
) -> None:
    rig = build(sessionmaker, engine, tmp_path, db_path=migrated_db_path)
    task = await start(rig)
    assert await stop(rig, task) == 0


async def test_safe_mode_is_read_at_start_and_refreshed_by_the_heartbeat(
    sessionmaker: async_sessionmaker[AsyncSession], engine: AsyncEngine, tmp_path: Path
) -> None:
    async with write_tx(sessionmaker) as session:
        await restore.enter_safe_mode(
            session, actor="t", source="test", backup_taken_at=None, now=T0
        )
    rig = build(sessionmaker, engine, tmp_path)
    task = await start(rig)
    assert rig.worker.safe_mode is True
    with pytest.raises(SafeModeActive, match="safe mode"):
        rig.worker.require_normal_mode()
    async with write_tx(sessionmaker) as session:
        await restore.leave_safe_mode(session, actor="t", confirm_phrase="I UNDERSTAND", now=T0)
    await rig.sim.advance(30)  # the next heartbeat re-reads the flag
    assert rig.worker.safe_mode is False
    rig.worker.require_normal_mode()
    await stop(rig, task)


async def test_start_up_reads_the_safe_mode_flag_before_any_loop_runs(
    sessionmaker: async_sessionmaker[AsyncSession], engine: AsyncEngine, tmp_path: Path
) -> None:
    async with write_tx(sessionmaker) as session:
        await restore.enter_safe_mode(
            session, actor="t", source="test", backup_taken_at=None, now=T0
        )
    rig = build(sessionmaker, engine, tmp_path)
    assert rig.worker.safe_mode is False  # nothing has been read yet
    await rig.worker._startup()
    assert rig.worker.safe_mode is True
    assert rig.fast.starts == []  # no loop has started


async def test_safe_mode_shows_in_the_status_line(rig: Rig) -> None:
    rig.worker._safe_mode = True
    assert "SAFE MODE" in rig.worker.status_text([])


# ---------------------------------------------------------------------------------------------
# Supervision
# ---------------------------------------------------------------------------------------------


def crash(message: str = "boom") -> Behaviour:
    async def behaviour(_stop: asyncio.Event) -> None:
        raise RuntimeError(message)

    return behaviour


async def test_a_crashing_loop_restarts_with_doubling_backoff(rig: Rig) -> None:
    rig.fast.script = [crash(), crash(), crash()]
    task = await start(rig)
    await rig.sim.advance(20)
    # crash at 0 -> wait 1 -> crash -> wait 2 -> crash -> wait 4 -> runs
    assert [t - T0 for t in rig.fast.starts] == [0, 1, 3, 7]
    stats = rig.worker.monitor.stats["poller.fast"]
    assert (stats.starts, stats.errors, stats.restarts) == (4, 3, 3)
    await stop(rig, task)


async def test_backoff_is_capped_at_sixty_seconds(rig: Rig) -> None:
    rig.fast.script = [crash() for _ in range(9)]
    task = await start(rig)
    await rig.sim.advance(1 + 2 + 4 + 8 + 16 + 32 + 60 + 60 + 60 + 1)
    starts = [t - T0 for t in rig.fast.starts]
    gaps = [b - a for a, b in itertools.pairwise(starts)]
    assert gaps[:9] == [1, 2, 4, 8, 16, 32, 60, 60, 60]
    await stop(rig, task)


@pytest.mark.parametrize(("uptime", "next_delay"), [(119, 2), (120, 1), (500, 1)])
async def test_backoff_restarts_after_a_healthy_run_of_two_minutes(
    rig: Rig, uptime: int, next_delay: int
) -> None:
    async def run_then_crash(stop_event: asyncio.Event) -> None:
        await rig.sim.sleep(uptime, stop_event)
        raise RuntimeError("late failure")

    rig.fast.script = [crash(), run_then_crash]  # the first crash moves the delay on to 2
    task = await start(rig)
    await rig.sim.advance(1 + uptime + next_delay + 1)
    starts = [t - T0 for t in rig.fast.starts]
    assert starts[:3] == [0, 1, 1 + uptime + next_delay]
    await stop(rig, task)


async def test_a_crashing_loop_never_silences_the_others(
    sessionmaker: async_sessionmaker[AsyncSession], rig: Rig
) -> None:
    rig.fast.script = [crash() for _ in range(5)]
    rig.full.script = [crash() for _ in range(5)]
    task = await start(rig)
    note = await add_pending(sessionmaker, 1)
    await rig.sim.advance(10)
    (row,) = await notifications(sessionmaker)
    assert (row.id, row.status) == (note, "sent")  # the sender kept going
    assert rig.worker.monitor.stats["poller.fast"].errors >= 3
    assert rig.state.heartbeats["notify.sender"] > T0
    assert "heartbeat" in rig.state.heartbeats
    await stop(rig, task)


async def test_a_loop_that_returns_early_is_restarted(rig: Rig) -> None:
    async def returns(_stop: asyncio.Event) -> None:
        return None

    rig.fast.script = [returns]
    task = await start(rig)
    await rig.sim.advance(5)
    assert len(rig.fast.starts) == 2
    assert "returned before" in (rig.worker.monitor.stats["poller.fast"].last_error or "")
    await stop(rig, task)


async def test_loop_errors_are_logged_scrubbed_and_without_a_traceback(
    rig: Rig, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG, logger="mtpanel.worker.runtime")
    rig.fast.script = [crash(f"connection to {FAKE_TOKEN} failed, secret={FAKE_SECRET}")]
    task = await start(rig)
    await rig.sim.advance(2)
    await stop(rig, task)
    assert FAKE_TOKEN not in caplog.text
    assert FAKE_SECRET not in caplog.text
    errors = [r for r in caplog.records if r.levelno == logging.ERROR]
    assert errors
    assert all(r.exc_info is None for r in errors)
    assert any("RuntimeError" in r.getMessage() for r in errors)


async def test_stop_during_a_backoff_wait_ends_promptly(rig: Rig) -> None:
    rig.fast.script = [crash()]
    task = await start(rig)  # the fast loop is now waiting out its 1 s backoff
    assert await stop(rig, task) == 0


async def test_a_second_sender_makes_only_the_sender_loop_fail(
    sessionmaker: async_sessionmaker[AsyncSession], engine: AsyncEngine, tmp_path: Path
) -> None:
    rig = build(sessionmaker, engine, tmp_path)
    other = SenderLoop(sessionmaker, rig.clock, admin_recipients, channels_factory=Factory())
    with other.claim():
        task = asyncio.create_task(rig.worker.run())
        await rig.sim.until_sleeping(LOOP_COUNT - 1)
        await rig.sim.advance(5)
        sender_stats = rig.worker.monitor.stats["notify.sender"]
        assert sender_stats.errors >= 1
        assert "already running" in (sender_stats.last_error or "")
        assert rig.worker.monitor.stats["poller.fast"].errors == 0
        await stop(rig, task)


# ---------------------------------------------------------------------------------------------
# periodic loops
# ---------------------------------------------------------------------------------------------


async def test_periodic_beats_after_success_and_backs_off_after_a_busy_database(rig: Rig) -> None:
    results = [True, False, False, False, False, False, False, True, True]
    stop_event = asyncio.Event()
    beats: list[int | None] = []

    async def step() -> bool:
        beats.append(rig.state.heartbeats.get("probe"))  # what the previous iterations left
        ok = results.pop(0)
        if not results:
            stop_event.set()
        return ok

    task = asyncio.create_task(rig.worker._periodic("probe", 5, step, stop_event, cap_s=60))
    while True:
        await rig.sim.until_sleeping(1)
        last = len(results) == 1  # the loop sleeps before its final step: no re-arm after it
        await rig.sim.advance(math.ceil(rig.sim.durations[-1]), expect_rearm=not last)
        if last:
            break
    await asyncio.wait_for(task, timeout=5)
    # period 5; the failures wait 10, 20, 40 and then the 60 s cap; a success returns to 5
    assert rig.sim.durations == [5, 10, 20, 40, 60, 60, 60, 5]
    # the heartbeat moved only after the successes (iterations 1, 8 and 9)
    assert beats[:2] == [None, T0]
    assert len(set(beats[1:8])) == 1  # unchanged through the seven iterations after the first
    assert rig.state.heartbeats["probe"] == T0 + 5 + 10 + 20 + 40 + 60 * 3 + 5


async def test_a_success_resets_the_backoff_of_the_periodic_loop(rig: Rig) -> None:
    results = [False, False, True, False, True]
    stop_event = asyncio.Event()

    async def step() -> bool:
        ok = results.pop(0)
        if not results:
            stop_event.set()
        return ok

    task = asyncio.create_task(rig.worker._periodic("probe", 5, step, stop_event, cap_s=60))
    while True:
        await rig.sim.until_sleeping(1)
        last = len(results) == 1
        await rig.sim.advance(math.ceil(rig.sim.durations[-1]), expect_rearm=not last)
        if last:
            break
    await asyncio.wait_for(task, timeout=5)
    # two failures wait 10 and 20, the success waits 5, and the next failure starts over at 10
    assert rig.sim.durations == [10, 20, 5, 10]


async def test_a_failed_step_does_not_beat(rig: Rig) -> None:
    async def failing() -> bool:
        return False

    stop_event = asyncio.Event()
    task = asyncio.create_task(rig.worker._periodic("probe", 5, failing, stop_event, cap_s=60))
    await rig.sim.until_sleeping(1)
    await rig.sim.advance(100)
    assert "probe" not in rig.state.heartbeats
    stop_event.set()
    await task


async def test_a_raising_step_propagates_to_the_supervisor(rig: Rig) -> None:
    async def bug() -> bool:
        raise ValueError("bug")

    with pytest.raises(ValueError, match="bug"):
        await rig.worker._periodic("probe", 5, bug, asyncio.Event(), cap_s=60)


# ---------------------------------------------------------------------------------------------
# Heartbeat settings and idle pollers
# ---------------------------------------------------------------------------------------------


async def test_heartbeat_setting_is_written_every_thirty_seconds(
    sessionmaker: async_sessionmaker[AsyncSession], rig: Rig
) -> None:
    task = await start(rig)

    async def value() -> object:
        async with sessionmaker() as session:
            return await read_setting(session, HEARTBEAT_KEY)

    assert await value() == T0
    await rig.sim.advance(29)
    assert await value() == T0
    await rig.sim.advance(1)
    assert await value() == T0 + 30
    await rig.sim.advance(60)
    assert await value() == T0 + 90
    await stop(rig, task)


async def test_heartbeat_step_reports_false_when_the_database_is_busy(
    rig: Rig, monkeypatch: pytest.MonkeyPatch
) -> None:
    from sqlalchemy.exc import OperationalError

    def locked(_sm: object) -> object:
        raise OperationalError("x", {}, Exception("database is locked"))

    monkeypatch.setattr(runtime, "write_tx", locked)
    assert await rig.worker._heartbeat_step() is False


async def test_idle_pollers_are_beaten_for_while_no_node_is_pollable(rig: Rig) -> None:
    rig.worker._running.update({LOOP_FAST, LOOP_FULL})
    assert await rig.worker._heartbeat_step() is True
    assert rig.state.heartbeats[LOOP_FAST] == T0
    assert rig.state.heartbeats[LOOP_FULL] == T0


async def test_idle_beats_stop_as_soon_as_a_node_is_pollable(
    sessionmaker: async_sessionmaker[AsyncSession], rig: Rig
) -> None:
    await add_node(sessionmaker, status="active")
    rig.worker._running.update({LOOP_FAST, LOOP_FULL})
    await rig.worker._heartbeat_step()
    assert LOOP_FAST not in rig.state.heartbeats  # a real tick must do it
    assert LOOP_FULL not in rig.state.heartbeats


async def test_a_paused_only_fleet_counts_as_idle(
    sessionmaker: async_sessionmaker[AsyncSession], rig: Rig
) -> None:
    await add_node(sessionmaker, status="paused")
    rig.worker._running.add(LOOP_FAST)
    await rig.worker._heartbeat_step()
    assert rig.state.heartbeats[LOOP_FAST] == T0


async def test_a_poller_that_crashed_is_not_beaten_for_while_it_waits_to_restart(rig: Rig) -> None:
    rig.fast.script = [crash(), crash(), crash()]
    task = await start(rig)  # the fast loop crashed at once and waits out its 1 s backoff
    assert LOOP_FAST not in rig.worker._running
    assert LOOP_FAST not in rig.state.heartbeats
    assert LOOP_FULL in rig.state.heartbeats  # the healthy idle poller is beaten for
    await stop(rig, task)


async def test_a_crashed_poller_is_not_beaten_for(rig: Rig) -> None:
    rig.worker._running.discard(LOOP_FAST)  # in backoff, not running
    await rig.worker._heartbeat_step()
    assert LOOP_FAST not in rig.state.heartbeats
