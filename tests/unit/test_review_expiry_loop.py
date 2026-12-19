"""Review round 1: the expiry loop with a backlog bigger than one batch."""

from __future__ import annotations

import pytest
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from mtpanel.domain.expiry_cut import CUT_BATCH_LIMIT
from mtpanel.timeutil import FakeClock
from tests.unit.test_expiry_loop import EXP, make_loop, seed


async def test_a_backlog_over_one_batch_comes_back_after_a_second_not_a_minute(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    await seed(sessionmaker, *(f"u{i:03d}" for i in range(CUT_BATCH_LIMIT + 1)))
    loop = make_loop(sessionmaker, FakeClock(EXP))
    first = await loop.run_once()
    assert first.cut.count == CUT_BATCH_LIMIT
    assert first.cut.full
    assert first.sleep_s == 1
    second = await loop.run_once()
    assert second.cut.count == 1
    assert not second.cut.full
    assert second.sleep_s == 60


async def test_a_failed_iteration_is_retried_in_seconds_not_a_minute(
    sessionmaker: async_sessionmaker[AsyncSession], monkeypatch: pytest.MonkeyPatch
) -> None:
    import asyncio

    from mtpanel.domain.sync_runtime import SyncRuntime
    from mtpanel.worker.expiry import ERROR_RETRY_S, ExpiryLoop
    from mtpanel.worker.state import WorkerState

    await seed(sessionmaker, "ivan")
    waits: list[float] = []
    stop = asyncio.Event()

    async def boom(*_a: object, **_k: object) -> None:
        raise RuntimeError("x")

    async def wait(s: asyncio.Event, seconds: float) -> bool:
        waits.append(seconds)
        stop.set()
        return True

    monkeypatch.setattr("mtpanel.worker.expiry.cut_expired", boom)
    loop = ExpiryLoop(sessionmaker, WorkerState(), FakeClock(EXP), SyncRuntime(), wait=wait)
    await loop.run_forever(stop)
    assert waits == [ERROR_RETRY_S]
    assert 0 < ERROR_RETRY_S <= 10
