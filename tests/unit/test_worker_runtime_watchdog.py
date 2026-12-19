# ruff: noqa: F811  (fixtures imported by name are used as arguments)
"""READY and WATCHDOG, staleness, the status line, ``run_once`` and the wiring of the pollers."""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from mtpanel.config import Paths, Settings, Telegram
from mtpanel.crypto import SecretBox
from mtpanel.worker.runtime import (
    ALLOWANCES_S,
    CRITICAL_LOOPS,
    LOOP_FAST,
    LOOP_FULL,
    SdNotifier,
    Worker,
    WorkerAlreadyRunning,
)
from tests.unit.test_worker_notify import add_pending
from tests.unit.test_worker_runtime_rig import (  # noqa: F401
    LOOP_COUNT,
    Rig,
    build,
    count,
    rig,
    run_for,
    sd,
    start,
    stop,
)
from tests.unit.test_worker_runtime_support import (
    T0,
    SimTime,
    add_node,
    fill_datagram_queue,
    make_clock,
    notifications,
)

# ---------------------------------------------------------------------------------------------
# READY
# ---------------------------------------------------------------------------------------------


async def test_ready_is_sent_once_after_every_critical_loop_has_beaten(
    sessionmaker: async_sessionmaker[AsyncSession], engine: AsyncEngine, tmp_path: Path, sd: Any
) -> None:
    rig = build(sessionmaker, engine, tmp_path, sd_socket=sd)
    await add_node(sessionmaker)  # a real node: the pollers must beat for themselves
    rig.fast.beating = False
    rig.full.beating = False
    task = await start(rig)
    assert count([m for _, m in await run_for(rig, 5)], "READY=1") == 0
    assert not rig.worker.is_ready()  # the pollers have not made their first iteration
    rig.state.beat(LOOP_FAST, rig.clock.now())
    assert count([m for _, m in await run_for(rig, 5)], "READY=1") == 0  # one is still missing
    rig.state.beat(LOOP_FULL, rig.clock.now())
    assert count([m for _, m in await run_for(rig, 5)], "READY=1") == 1
    assert count([m for _, m in await run_for(rig, 120, step=10)], "READY=1") == 0  # never again
    await stop(rig, task)


async def test_a_dropped_ready_is_sent_again(
    sessionmaker: async_sessionmaker[AsyncSession], engine: AsyncEngine, tmp_path: Path, sd: Any
) -> None:
    rig = build(sessionmaker, engine, tmp_path, sd_socket=sd)
    rig.worker._specs = rig.worker.loop_specs()
    rig.worker._started_at = T0
    for name in ALLOWANCES_S:
        rig.state.beat(name, T0)
    fill_datagram_queue(sd.path)  # nobody drains: the receiver's queue is full
    rig.worker.notify_progress()
    assert rig.worker._ready_sent is False  # the datagram did not fit
    sd.drain()
    rig.worker.notify_progress()
    assert rig.worker._ready_sent is True
    assert count(sd.drain(), "READY=1") == 1


async def test_ready_waits_for_the_alerting_and_sender_loops_too(rig: Rig) -> None:
    assert rig.worker.is_ready() is False
    for name in CRITICAL_LOOPS[:-1]:
        rig.state.beat(name, T0)
        assert rig.worker.is_ready() is False
    rig.state.beat(CRITICAL_LOOPS[-1], T0)
    assert rig.worker.is_ready() is True


async def test_a_worker_without_nodes_becomes_ready_on_its_own(
    sessionmaker: async_sessionmaker[AsyncSession], engine: AsyncEngine, tmp_path: Path, sd: Any
) -> None:
    rig = build(sessionmaker, engine, tmp_path, sd_socket=sd)
    rig.fast.beating = False  # the real pollers do not tick without a pollable node
    rig.full.beating = False
    task = await start(rig)
    await rig.sim.advance(3)
    assert count(sd.drain(), "READY=1") == 1
    await stop(rig, task)


# ---------------------------------------------------------------------------------------------
# WATCHDOG
# ---------------------------------------------------------------------------------------------


async def test_watchdog_is_sent_while_fresh_and_withheld_when_a_loop_is_stale(
    sessionmaker: async_sessionmaker[AsyncSession], engine: AsyncEngine, tmp_path: Path, sd: Any
) -> None:
    rig = build(sessionmaker, engine, tmp_path, sd_socket=sd)
    await add_node(sessionmaker)  # a real node: the pollers must beat for themselves
    task = await start(rig)
    fresh = await run_for(rig, 120, step=10)
    assert count([m for _, m in fresh], "WATCHDOG=1") >= 4
    rig.fast.beating = False  # the fast poller hangs: no more heartbeats
    last_beat = rig.state.heartbeats[LOOP_FAST]
    window = await run_for(rig, ALLOWANCES_S[LOOP_FAST] + 120, step=10)
    stale_from = last_beat + ALLOWANCES_S[LOOP_FAST] + 1
    watchdogs = [at for at, m in window if m == "WATCHDOG=1"]
    assert watchdogs  # still sent while the silence is within the allowance
    assert max(watchdogs) < stale_from  # and not a single one after the loop went stale
    assert rig.worker.stale_loops() == [LOOP_FAST]
    assert any("stale: poller.fast" in m for _, m in window)
    rig.fast.beating = True  # it recovers on its next iteration
    recovered = await run_for(rig, 120, step=10)
    assert count([m for _, m in recovered], "WATCHDOG=1") >= 2
    assert rig.worker.stale_loops() == []
    await stop(rig, task)


async def test_watchdog_is_sent_at_half_the_watchdog_interval(
    sessionmaker: async_sessionmaker[AsyncSession], engine: AsyncEngine, tmp_path: Path, sd: Any
) -> None:
    rig = build(
        sessionmaker, engine, tmp_path, sd_socket=sd
    )  # no node: ready at once, interval 20 s
    task = await start(rig)
    window = await run_for(rig, 100, step=1)
    times = [at for at, m in window if m == "WATCHDOG=1"]
    assert times[1:] == [times[1] + 20 * i for i in range(len(times) - 1)]
    assert 4 <= len(times) <= 6
    await stop(rig, task)


async def test_the_other_loops_keep_working_while_the_watchdog_is_withheld(
    sessionmaker: async_sessionmaker[AsyncSession], engine: AsyncEngine, tmp_path: Path, sd: Any
) -> None:
    rig = build(sessionmaker, engine, tmp_path, sd_socket=sd)
    await add_node(sessionmaker)
    rig.fast.beating = False
    task = await start(rig)
    await run_for(rig, ALLOWANCES_S[LOOP_FAST] + 30, step=10)
    assert LOOP_FAST in rig.worker.stale_loops()
    await add_pending(sessionmaker, 99)
    await run_for(rig, 5, step=5)
    assert (await notifications(sessionmaker))[0].status == "sent"
    await stop(rig, task)


@pytest.mark.parametrize("name", sorted(n for n in ALLOWANCES_S if n != "bot.admin"))
@pytest.mark.parametrize("extra", [0, 1])
def test_staleness_boundary_is_strictly_greater_than_the_allowance(
    rig: Rig, name: str, extra: int
) -> None:
    rig.worker._specs = rig.worker.loop_specs()
    rig.worker._started_at = T0
    now = T0 + 10_000
    for spec in rig.worker._specs:
        if spec.allowance_s is not None:
            rig.state.beat(spec.name, now)  # everybody fresh ...
    rig.state.beat(name, now - ALLOWANCES_S[name] - extra)  # ... except this one
    assert rig.worker.stale_loops(now) == ([name] if extra else [])


def test_a_loop_that_never_beat_gets_one_allowance_after_the_start(rig: Rig) -> None:
    rig.worker._specs = rig.worker.loop_specs()
    rig.worker._started_at = T0
    allowance = ALLOWANCES_S[LOOP_FAST]
    assert LOOP_FAST not in rig.worker.stale_loops(T0 + allowance)
    assert LOOP_FAST in rig.worker.stale_loops(T0 + allowance + 1)


def test_notify_progress_sends_watchdog_only_when_fresh(
    sessionmaker: async_sessionmaker[AsyncSession], engine: AsyncEngine, tmp_path: Path, sd: Any
) -> None:
    rig = build(sessionmaker, engine, tmp_path, sd_socket=sd)
    rig.worker._specs = rig.worker.loop_specs()
    rig.worker._started_at = T0
    for spec in rig.worker._specs:
        if spec.allowance_s is not None:
            rig.state.beat(spec.name, T0)
    assert rig.worker.notify_progress() == []
    assert count(sd.drain(), "WATCHDOG=1") == 1
    rig.clock.advance(ALLOWANCES_S["notify.sender"] + 1)
    stale = rig.worker.notify_progress()
    assert "notify.sender" in stale
    messages = sd.drain()
    assert count(messages, "WATCHDOG=1") == 0
    assert any(m.startswith("STATUS=loops healthy") and "notify.sender" in m for m in messages)


def test_status_text_has_counts_and_names_but_no_secrets(rig: Rig) -> None:
    rig.worker._specs = rig.worker.loop_specs()
    rig.worker.monitor.restarted("poller.fast")
    line = rig.worker.status_text(["daily"])
    assert line == "loops healthy: 9/10; stale: daily; restarts: 1"


def test_status_is_sent_only_when_it_changes(
    sessionmaker: async_sessionmaker[AsyncSession], engine: AsyncEngine, tmp_path: Path, sd: Any
) -> None:
    rig = build(sessionmaker, engine, tmp_path, sd_socket=sd)
    rig.worker._specs = rig.worker.loop_specs()
    rig.worker._started_at = T0
    rig.worker.notify_progress()
    rig.worker.notify_progress()
    assert count(sd.drain(), "STATUS=") == 1


# ---------------------------------------------------------------------------------------------
# run_once (the development helper)
# ---------------------------------------------------------------------------------------------


async def test_run_once_runs_ticks_and_one_round_and_closes_resources(
    sessionmaker: async_sessionmaker[AsyncSession], engine: AsyncEngine, tmp_path: Path
) -> None:
    rig = build(sessionmaker, engine, tmp_path)
    rig.clock.advance(17)  # not on a minute boundary
    waits: list[float] = []

    async def sleeper(seconds: float, _stop: asyncio.Event) -> None:
        waits.append(seconds)
        rig.clock.advance(int(seconds))

    rig.worker._sleep = sleeper
    summary = await rig.worker.run_once(3)
    assert len(rig.fast.ticks) == 3
    assert rig.full.rounds == 1
    ticks = summary["ticks"]
    assert isinstance(ticks, list)
    assert len(ticks) == 3
    assert summary["full"] == {"now": 1, "polled": [1], "ok": [1], "failed": [], "elapsed_ms": 2.0}
    assert summary["safe_mode"] is False
    assert waits == [43, 60]  # to the next minute boundary, then a whole minute
    assert rig.pool.closed == 1


async def test_run_once_rejects_zero_ticks(rig: Rig) -> None:
    with pytest.raises(ValueError, match="ticks"):
        await rig.worker.run_once(0)


async def test_run_once_closes_resources_even_when_a_tick_fails(rig: Rig) -> None:
    async def broken(t: int | None = None) -> object:
        raise RuntimeError("db")

    rig.fast.run_tick = broken  # type: ignore[method-assign]
    with pytest.raises(RuntimeError):
        await rig.worker.run_once(1)
    assert rig.pool.closed == 1


# ---------------------------------------------------------------------------------------------
# Wiring with the real pollers (W1)
# ---------------------------------------------------------------------------------------------


def settings_for(db_path: Path) -> Settings:
    return Settings(
        env="dev",
        paths=Paths(
            state_dir=db_path.parent,
            run_dir=db_path.parent,
            upload_dir=db_path.parent / "upload",
        ),
        telegram=Telegram(admin_chat_id=123456789),
    )


async def test_from_settings_wires_the_production_components(migrated_db_path: Path) -> None:
    pytest.importorskip("mtpanel.worker.poller")
    clock = make_clock()
    sim = SimTime(clock)
    worker = Worker.from_settings(
        settings_for(migrated_db_path),
        clock=clock,
        secret_box=SecretBox(bytes(range(32))),
        sleeper=sim.sleep,
        poller_wait=sim.wait,
        sd=SdNotifier(None),
        use_lock=False,
        shutdown_grace_s=0.2,
    )
    try:
        names = [s.name for s in worker.loop_specs()]
        assert names == [
            "poller.fast",
            "poller.full",
            "reconciler",
            "expiry",
            "alerting",
            "notify.sender",
            "reminders",
            "hostinfo",
            "daily",
            "heartbeat",
            "sdnotify",
            "deadman",
            "mode-watch",
            "bot.admin",
        ]
        task = asyncio.create_task(worker.run())
        await sim.until_sleeping(
            LOOP_COUNT + 1
        )  # no mode watcher in the rig; the admin bot waits on real time
        await sim.advance(5)
        # no node exists: the real pollers do not tick, the idle logic keeps the worker healthy
        assert worker.is_ready()
        assert worker.stale_loops() == []
        worker.stop()
        assert await asyncio.wait_for(task, timeout=10) == 0
    finally:
        await worker._close_resources()


async def test_from_settings_takes_the_watchdog_pace_from_the_environment(
    migrated_db_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    pytest.importorskip("mtpanel.worker.poller")
    monkeypatch.setenv("WATCHDOG_USEC", "60000000")  # WatchdogSec=60 in the unit
    worker = Worker.from_settings(
        settings_for(migrated_db_path),
        secret_box=SecretBox(bytes(range(32))),
        sd=SdNotifier(None),
        use_lock=False,
    )
    try:
        assert worker._watchdog_interval == 30.0
    finally:
        await worker._close_resources()


async def test_from_settings_takes_the_lock_unless_told_not_to(migrated_db_path: Path) -> None:
    pytest.importorskip("mtpanel.worker.poller")
    settings = settings_for(migrated_db_path)
    box = SecretBox(bytes(range(32)))
    first = Worker.from_settings(settings, secret_box=box, sd=SdNotifier(None))
    second = Worker.from_settings(settings, secret_box=box, sd=SdNotifier(None))
    try:
        await first._startup()
        with pytest.raises(WorkerAlreadyRunning):
            await second._startup()
    finally:
        assert first._lock is not None
        first._lock.release()
        await first._close_resources()
        await second._close_resources()
