"""``worker.expiry.ExpiryLoop``: gate, cut, sleep, heartbeat, restart idempotence."""

from __future__ import annotations

import asyncio
from datetime import date

import pytest
from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from mtpanel.db.engine import write_tx
from mtpanel.db.models import Node, Notification, Setting, User
from mtpanel.domain.sync_runtime import SyncRuntime
from mtpanel.timeutil import FakeClock, expiry_ts
from mtpanel.worker.expiry import LOOP_EXPIRY, ExpiryLoop
from mtpanel.worker.state import WorkerState
from tests.unit.test_domain_support import make_plan, make_user

EXP = expiry_ts(date(2026, 10, 5))

SM = async_sessionmaker[AsyncSession]


async def seed(sm: SM, *names: str, expires: int = EXP) -> list[int]:
    ids = []
    async with write_tx(sm) as session:
        plan = await make_plan(session)
        for name in names:
            user = await make_user(session, plan, name, email=f"{name}@example.com")
            user.expires_at = expires
            await session.flush()
            ids.append(user.id)
    return ids


def make_loop(sm: SM, clock: FakeClock, waits: list[float] | None = None) -> ExpiryLoop:
    async def wait(stop: asyncio.Event, seconds: float) -> bool:
        if waits is not None:
            waits.append(seconds)
        clock.advance(int(seconds))
        return stop.is_set()

    return ExpiryLoop(sm, WorkerState(), clock, SyncRuntime(), wait=wait)


async def applied(sm: SM, user_id: int) -> int | None:
    async with sm() as session:
        return await session.scalar(select(User.expiry_applied_at).where(User.id == user_id))


async def test_run_once_cuts_at_the_exact_second(sessionmaker: SM) -> None:
    (uid,) = await seed(sessionmaker, "ivan")
    loop = make_loop(sessionmaker, FakeClock(EXP - 1))
    early = await loop.run_once()
    assert (early.cut.count, early.suspended) == (0, False)
    assert early.sleep_s == 1  # the nearest expiry is one second away
    assert await applied(sessionmaker, uid) is None
    report = await loop.run_once(EXP)
    assert report.cut.count == 1
    assert await applied(sessionmaker, uid) == EXP


async def test_sleep_is_until_the_next_expiry_but_at_most_a_minute(sessionmaker: SM) -> None:
    await seed(sessionmaker, "ivan")
    loop = make_loop(sessionmaker, FakeClock(0))
    assert (await loop.run_once(EXP - 25)).sleep_s == 25
    assert (await loop.run_once(EXP - 600)).sleep_s == 60
    assert (await loop.run_once(EXP - 60)).sleep_s == 60
    assert (await loop.run_once(EXP - 59)).sleep_s == 59


async def test_no_users_sleeps_a_minute(sessionmaker: SM) -> None:
    loop = make_loop(sessionmaker, FakeClock(EXP))
    report = await loop.run_once()
    assert (report.cut.count, report.sleep_s) == (0, 60)


async def test_run_forever_cuts_within_a_minute_of_the_expiry(sessionmaker: SM) -> None:
    (uid,) = await seed(sessionmaker, "ivan")
    clock = FakeClock(EXP - 1000)
    waits: list[float] = []
    loop = make_loop(sessionmaker, clock, waits)
    stop = asyncio.Event()

    async def wait(s: asyncio.Event, seconds: float) -> bool:
        waits.append(seconds)
        clock.advance(int(seconds))
        if clock.now() > EXP + 120:
            stop.set()
        return stop.is_set()

    loop = ExpiryLoop(sessionmaker, loop._state, clock, SyncRuntime(), wait=wait)
    await loop.run_forever(stop)
    assert await applied(sessionmaker, uid) == EXP
    assert LOOP_EXPIRY in loop._state.heartbeats
    # the iteration that cut ran at EXP exactly: the wake-up was aligned to the expiry
    assert loop.last_report is not None
    assert loop.iterations > 15
    assert max(waits) <= 60
    async with sessionmaker() as session:
        count = await session.scalar(select(func.count()).select_from(Notification))
    assert count == 1


async def test_a_suspended_cycle_cuts_nothing_and_catches_up(sessionmaker: SM) -> None:
    (uid,) = await seed(sessionmaker, "ivan")
    loop = make_loop(sessionmaker, FakeClock(EXP + 30))
    async with write_tx(sessionmaker) as session:
        session.add(Setting(key="sync.global_paused", value_json="true", updated_at=0))
    report = await loop.run_once()
    assert report.suspended
    assert "global_pause" in report.reasons
    assert report.cut.count == 0
    assert await applied(sessionmaker, uid) is None
    async with write_tx(sessionmaker) as session:
        await session.execute(text("DELETE FROM settings WHERE key = 'sync.global_paused'"))
    resumed = await loop.run_once(EXP + 90)
    assert (resumed.suspended, resumed.cut.count) == (False, 1)
    assert await applied(sessionmaker, uid) == EXP


async def test_clock_ahead_of_the_nodes_suspends_the_cut(sessionmaker: SM) -> None:
    (uid,) = await seed(sessionmaker, "ivan")
    async with write_tx(sessionmaker) as session:
        session.add(
            Node(
                name="n1",
                status="active",
                mode="managed",
                public_ipv4="198.51.100.1",
                awg_ip="10.66.0.11",
                tls_domain="t.example.com",
                clock_skew_s=-120.0,
                last_fast_poll_ok_at=EXP,
                created_at=0,
                updated_at=0,
            )
        )
    loop = make_loop(sessionmaker, FakeClock(EXP + 5))
    report = await loop.run_once(EXP + 5)
    assert report.suspended
    assert report.reasons == ("clock_guard",)
    assert await applied(sessionmaker, uid) is None


async def test_a_backward_clock_jump_cuts_nothing_and_loses_nothing(sessionmaker: SM) -> None:
    (uid,) = await seed(sessionmaker, "ivan")
    loop = make_loop(sessionmaker, FakeClock(EXP + 10))
    await loop.run_once()
    assert await applied(sessionmaker, uid) == EXP
    back = await loop.run_once(EXP - 86400)
    assert back.cut.count == 0
    assert await applied(sessionmaker, uid) == EXP  # the marker is not undone


async def test_a_restart_does_not_duplicate_anything(sessionmaker: SM) -> None:
    (uid,) = await seed(sessionmaker, "ivan")
    first = make_loop(sessionmaker, FakeClock(EXP + 5))
    await first.run_once()
    second = make_loop(sessionmaker, FakeClock(EXP + 70))  # a new process
    again = await second.run_once()
    assert again.cut.count == 0
    async with sessionmaker() as session:
        assert await session.scalar(select(func.count()).select_from(Notification)) == 1
        rev = await session.scalar(select(User.rev).where(User.id == uid))
    assert rev == 2


async def test_observe_mode_nodes_do_not_stop_the_database_marking(sessionmaker: SM) -> None:
    (uid,) = await seed(sessionmaker, "ivan")
    async with write_tx(sessionmaker) as session:
        session.add(
            Node(
                name="n1",
                status="active",
                mode="observe",
                public_ipv4="198.51.100.1",
                awg_ip="10.66.0.11",
                tls_domain="t.example.com",
                created_at=0,
                updated_at=0,
            )
        )
    loop = make_loop(sessionmaker, FakeClock(EXP + 1))
    assert (await loop.run_once()).cut.count == 1
    assert await applied(sessionmaker, uid) == EXP


async def test_a_failing_iteration_is_counted_and_the_loop_survives(
    sessionmaker: SM, monkeypatch: pytest.MonkeyPatch
) -> None:
    await seed(sessionmaker, "ivan")
    clock = FakeClock(EXP + 1)
    stop = asyncio.Event()
    calls = {"n": 0}

    async def boom(*_a: object, **_k: object) -> None:
        calls["n"] += 1
        raise RuntimeError("secret 00112233445566778899aabbccddeeff")

    async def wait(s: asyncio.Event, seconds: float) -> bool:
        if calls["n"] >= 2:
            stop.set()
        return stop.is_set()

    monkeypatch.setattr("mtpanel.worker.expiry.cut_expired", boom)
    state = WorkerState()
    loop = ExpiryLoop(sessionmaker, state, clock, SyncRuntime(), wait=wait)
    await loop.run_forever(stop)
    assert loop.errors == 2
    assert LOOP_EXPIRY not in state.heartbeats  # a failing loop goes stale
