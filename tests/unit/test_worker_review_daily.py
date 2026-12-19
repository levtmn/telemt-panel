"""Review round 1 of ``worker/daily.py``: clock jumps, day boundaries, once per task per day."""

from __future__ import annotations

from datetime import UTC, date, datetime

import pytest
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from mtpanel.timeutil import FakeClock
from mtpanel.worker.daily import TASKS, DailyJobs, scheduled_at
from tests.unit.test_worker_daily import AT_0400, AT_1000, RETENTION_TASKS, make, msk
from tests.unit.test_worker_runtime_support import notifications


def ran(outcomes: list[object]) -> list[str]:
    return [o.task for o in outcomes]  # type: ignore[attr-defined]


@pytest.mark.parametrize("month", range(1, 13))
def test_four_and_ten_moscow_time_are_utc_plus_three_all_year(month: int) -> None:
    """Russia has no daylight saving time: 04:00 MSK is 01:00 UTC in every month."""
    day = date(2026, month, 15)
    assert scheduled_at(day, 4) == int(datetime(2026, month, 15, 1, 0, tzinfo=UTC).timestamp())
    assert scheduled_at(day, 10) == int(datetime(2026, month, 15, 7, 0, tzinfo=UTC).timestamp())


@pytest.mark.parametrize(
    ("utc", "msk_day"),
    [
        ((2026, 10, 7, 20, 59, 59), "2026-10-07"),  # 23:59:59 MSK
        ((2026, 10, 7, 21, 0, 0), "2026-10-08"),  # 00:00:00 MSK of the next day
    ],
)
async def test_the_day_changes_at_moscow_midnight_not_at_utc_midnight(
    sessionmaker: async_sessionmaker[AsyncSession],
    engine: AsyncEngine,
    utc: tuple[int, int, int, int, int, int],
    msk_day: str,
) -> None:
    clock = FakeClock(int(datetime(*utc, tzinfo=UTC).timestamp()))
    jobs = make(sessionmaker, engine, clock)
    # nothing is due at that hour (it is 23:59 or 00:00 MSK) but a marker of "today" must say
    # the Moscow date: set one by running at 11:00 on that day
    year, month, day = (int(x) for x in msk_day.split("-"))
    clock.set(msk(year, month, day, 11))
    await jobs.run_pending()
    async with sessionmaker() as session:
        from mtpanel.worker.hostinfo import read_setting

        assert await read_setting(session, "daily.last_day.prune_jobs") == msk_day


async def test_a_clock_stepped_back_within_the_day_repeats_nothing(
    sessionmaker: async_sessionmaker[AsyncSession], engine: AsyncEngine
) -> None:
    clock = FakeClock(AT_1000 + 1800)
    jobs = make(sessionmaker, engine, clock)
    assert set(ran(await jobs.run_pending())) == {t.name for t in TASKS}
    clock.set(AT_0400 + 600)  # six hours back
    assert await jobs.run_pending() == []
    clock.set(AT_1000 + 1800)
    assert await jobs.run_pending() == []
    assert len(await notifications(sessionmaker)) == 1


async def test_a_clock_stepped_back_over_midnight_waits_for_the_real_next_day(
    sessionmaker: async_sessionmaker[AsyncSession], engine: AsyncEngine
) -> None:
    clock = FakeClock(msk(2026, 10, 8, 11, 0))
    jobs = make(sessionmaker, engine, clock)
    assert set(ran(await jobs.run_pending())) == {t.name for t in TASKS}  # the 8th is done
    clock.set(msk(2026, 10, 7, 23, 0))  # the clock falls back into the 7th
    assert await jobs.run_pending() == []
    clock.set(msk(2026, 10, 7, 12, 0))
    assert await jobs.run_pending() == []  # the markers say "the 8th": nothing runs twice
    clock.set(msk(2026, 10, 8, 12, 0))
    assert await jobs.run_pending() == []  # the 8th again, still done
    assert len(await notifications(sessionmaker)) == 1
    clock.set(msk(2026, 10, 9, 4, 0))
    assert set(ran(await jobs.run_pending())) == set(RETENTION_TASKS) - {"optimize"}


async def test_a_clock_stepped_forward_over_both_hours_runs_each_task_once_in_order(
    sessionmaker: async_sessionmaker[AsyncSession], engine: AsyncEngine
) -> None:
    clock = FakeClock(msk(2026, 10, 7, 3, 0))
    jobs = make(sessionmaker, engine, clock)
    assert await jobs.run_pending() == []
    clock.set(msk(2026, 10, 7, 11, 30))
    outcomes = await jobs.run_pending()
    assert ran(outcomes) == [t.name for t in TASKS]
    assert {o.status for o in outcomes} == {"ran"}
    assert await jobs.run_pending() == []
    assert len(await notifications(sessionmaker)) == 1


async def test_a_jump_of_weeks_runs_each_task_once_and_the_digest_once(
    sessionmaker: async_sessionmaker[AsyncSession], engine: AsyncEngine
) -> None:
    clock = FakeClock(AT_1000)
    jobs = make(sessionmaker, engine, clock)
    await jobs.run_pending()
    clock.set(AT_1000 + 40 * 86400 + 3600)
    outcomes = await jobs.run_pending()
    assert ran(outcomes) == [t.name for t in TASKS]
    assert await jobs.run_pending() == []
    assert [n.dedup_key for n in await notifications(sessionmaker)] == [
        "digest:2026-10-07",
        "digest:2026-11-16",
    ]


async def test_two_workers_started_in_the_same_minute_send_one_digest(
    sessionmaker: async_sessionmaker[AsyncSession], engine: AsyncEngine
) -> None:
    clock = FakeClock(AT_1000 + 5)
    first = make(sessionmaker, engine, clock)
    second: DailyJobs = make(sessionmaker, engine, clock)  # a restart: no memory
    await first.run_pending()
    await second.run_pending()
    assert len(await notifications(sessionmaker)) == 1


async def test_a_failure_detail_is_cut_at_two_hundred_characters(
    sessionmaker: async_sessionmaker[AsyncSession],
    engine: AsyncEngine,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def failing(self: DailyJobs, now: int) -> None:
        raise ValueError("y" * 500)

    monkeypatch.setattr(DailyJobs, "_prune_jobs", failing)
    outcomes = await make(sessionmaker, engine, FakeClock(AT_0400)).run_pending()
    failed = next(o for o in outcomes if o.status == "failed")
    prefix = "ValueError: "
    assert failed.detail.startswith(prefix)
    assert len(failed.detail) - len(prefix) == 201  # 200 characters and the ellipsis
    assert failed.detail.endswith("…")


async def test_distinct_ips_reports_progress_after_every_user_chunk(
    sessionmaker: async_sessionmaker[AsyncSession],
    engine: AsyncEngine,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from mtpanel.db.engine import write_tx
    from mtpanel.db.models import UserDaily
    from mtpanel.worker import daily as daily_module

    monkeypatch.setattr(daily_module, "_USER_CHUNK", 2)
    async with write_tx(sessionmaker) as session:
        session.add_all(UserDaily(user_id=user, day="2026-10-06") for user in range(1, 6))
    clock = FakeClock(AT_0400)
    jobs = make(sessionmaker, engine, clock)
    events: list[str] = []
    jobs.on_progress = lambda: events.append("progress")

    async def mark_yield() -> None:
        events.append("yield")

    jobs._yield = mark_yield
    # only run the distinct_ips task: the other tasks beat too, so look at its own prefix
    await jobs._distinct_ips(clock.now())
    assert events == ["progress", "yield"] * 3  # 5 users in chunks of 2: 2 + 2 + 1
