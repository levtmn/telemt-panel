"""The daily jobs: scheduling, retention boundaries, chunking, catch-up, failures, idempotence."""

from __future__ import annotations

import asyncio
import logging
from datetime import UTC, date, datetime
from typing import Any

import pytest
from sqlalchemy import event, func, select
from sqlalchemy.exc import OperationalError
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from mtpanel.config import SessionPolicy
from mtpanel.db.engine import in_write_tx, write_tx
from mtpanel.db.models import (
    Admin,
    AdminSession,
    DeviceRun,
    IpPresence,
    Job,
    LoginAttempt,
    ProbeResult,
    Setting,
    UserDaily,
)
from mtpanel.domain.outbox import AdminRecipients
from mtpanel.timeutil import MSK, FakeClock, expiry_ts
from mtpanel.worker import daily
from mtpanel.worker.daily import (
    DEVICE_RUNS_KEEP_S,
    IP_PRESENCE_KEEP_S,
    JOBS_KEEP_S,
    PROBE_RESULTS_KEEP_S,
    TASKS,
    DailyJobs,
    TaskSpec,
    last_day_key,
    scheduled_at,
    task_due,
)
from mtpanel.worker.hostinfo import read_setting, write_setting
from tests.unit.test_worker_runtime_support import (
    FAKE_SECRET,
    FAKE_TOKEN,
    add_user,
    admin_recipients,
    notifications,
)


def msk(year: int, month: int, day: int, hour: int = 0, minute: int = 0, second: int = 0) -> int:
    return int(datetime(year, month, day, hour, minute, second, tzinfo=MSK).timestamp())


DAY = date(2026, 10, 7)
AT_0359 = msk(2026, 10, 7, 3, 59, 59)
AT_0400 = msk(2026, 10, 7, 4, 0, 0)
AT_1000 = msk(2026, 10, 7, 10, 0, 0)
RETENTION_TASKS = [t.name for t in TASKS if t.name != "digest"]

# ---------------------------------------------------------------------------------------------
# Pure scheduling
# ---------------------------------------------------------------------------------------------


def test_scheduled_at_is_moscow_time() -> None:
    assert scheduled_at(DAY, 4) == int(datetime(2026, 10, 7, 1, 0, tzinfo=UTC).timestamp())
    assert scheduled_at(DAY, 0) == msk(2026, 10, 7)
    assert scheduled_at(DAY, 10) - scheduled_at(DAY, 4) == 6 * 3600


def test_task_list_matches_the_design() -> None:
    assert [t.name for t in TASKS] == [
        "distinct_ips",
        "prune_ip_presence",
        "prune_device_runs",
        "prune_probe_results",
        "prune_jobs",
        "auth_purge",
        "db_maintenance",
        "optimize",
        "digest",
    ]
    hours = {t.name: t.hour for t in TASKS}
    assert hours["digest"] == 10
    assert all(h == 4 for name, h in hours.items() if name != "digest")
    assert {t.name: t.every_days for t in TASKS if t.every_days != 1} == {"optimize": 7}
    # distinct_ips must run before the rows it reads are pruned, the vacuum after the pruning
    order = [t.name for t in TASKS]
    assert order.index("distinct_ips") < order.index("prune_ip_presence")
    assert order.index("db_maintenance") > order.index("prune_jobs")


def test_retention_periods_match_the_design() -> None:
    assert IP_PRESENCE_KEEP_S == 30 * 86400
    assert DEVICE_RUNS_KEEP_S == 30 * 86400
    assert PROBE_RESULTS_KEEP_S == 90 * 86400
    assert JOBS_KEEP_S == 30 * 86400


RETENTION = TaskSpec("x", 4)
DIGEST = TaskSpec("d", 10)
WEEKLY = TaskSpec("w", 4, every_days=7)


@pytest.mark.parametrize(
    ("spec", "now", "last", "due"),
    [
        (RETENTION, AT_0359, None, False),  # one second before 04:00
        (RETENTION, AT_0400, None, True),  # exactly at 04:00
        (RETENTION, AT_0400 + 1, None, True),
        (RETENTION, AT_0400, DAY, False),  # done today
        (RETENTION, AT_0400, date(2026, 10, 6), True),  # done yesterday
        (RETENTION, AT_0400, date(2026, 9, 1), True),  # long ago: one catch-up run
        (RETENTION, AT_0400, date(2026, 10, 8), False),  # a day in the future: never twice
        (RETENTION, msk(2026, 10, 7, 23, 59, 59), DAY, False),
        (RETENTION, msk(2026, 10, 8, 0, 30), DAY, False),  # new day but before 04:00
        (RETENTION, msk(2026, 10, 8, 4, 0), DAY, True),
        (DIGEST, AT_1000 - 1, None, False),
        (DIGEST, AT_1000, None, True),
        (DIGEST, AT_1000, DAY, False),
        (DIGEST, msk(2026, 10, 7, 23, 59), None, True),  # late catch-up the same day
        (WEEKLY, AT_0400, date(2026, 10, 1), False),  # 6 days
        (WEEKLY, AT_0400, date(2026, 9, 30), True),  # 7 days
        (WEEKLY, AT_0400, None, True),
        (WEEKLY, AT_0359, date(2026, 9, 1), False),
    ],
)
def test_task_due_table(spec: TaskSpec, now: int, last: date | None, due: bool) -> None:
    assert task_due(now, spec, last) is due


def test_last_day_key_layout() -> None:
    assert last_day_key("digest") == "daily.last_day.digest"


# ---------------------------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------------------------


@pytest.fixture
def clock() -> FakeClock:
    return FakeClock(AT_0400)


def make(
    sm: async_sessionmaker[AsyncSession],
    engine: AsyncEngine,
    clock: FakeClock,
    **kwargs: Any,
) -> DailyJobs:
    return DailyJobs(sm, engine, clock, SessionPolicy(), admin_recipients, **kwargs)


async def last_day(sm: async_sessionmaker[AsyncSession], task: str) -> Any:
    async with sm() as session:
        return await read_setting(session, last_day_key(task))


async def count(sm: async_sessionmaker[AsyncSession], model: Any) -> int:
    async with sm() as session:
        return int(await session.scalar(select(func.count()).select_from(model)) or 0)


def outcome_map(outcomes: list[Any]) -> dict[str, str]:
    return {o.task: o.status for o in outcomes}


# ---------------------------------------------------------------------------------------------
# Running and idempotence
# ---------------------------------------------------------------------------------------------


async def test_nothing_runs_before_four(
    sessionmaker: async_sessionmaker[AsyncSession], engine: AsyncEngine, clock: FakeClock
) -> None:
    clock.set(AT_0359)
    jobs = make(sessionmaker, engine, clock)
    assert await jobs.run_pending() == []
    assert await last_day(sessionmaker, "distinct_ips") is None


async def test_at_four_the_retention_tasks_run_and_the_digest_waits(
    sessionmaker: async_sessionmaker[AsyncSession], engine: AsyncEngine, clock: FakeClock
) -> None:
    jobs = make(sessionmaker, engine, clock)
    outcomes = await jobs.run_pending()
    assert [o.task for o in outcomes] == RETENTION_TASKS
    assert {o.status for o in outcomes} == {"ran"}
    for task in RETENTION_TASKS:
        assert await last_day(sessionmaker, task) == "2026-10-07"
    assert await last_day(sessionmaker, "digest") is None
    assert await notifications(sessionmaker) == []


async def test_at_ten_the_digest_is_queued_once(
    sessionmaker: async_sessionmaker[AsyncSession], engine: AsyncEngine, clock: FakeClock
) -> None:
    jobs = make(sessionmaker, engine, clock)
    await jobs.run_pending()
    clock.set(AT_1000)
    outcomes = await jobs.run_pending()
    assert [o.task for o in outcomes] == ["digest"]
    (note,) = await notifications(sessionmaker)
    assert note.dedup_key == "digest:2026-10-07"
    assert note.template_key == "admin.digest"
    assert await last_day(sessionmaker, "digest") == "2026-10-07"
    assert await jobs.run_pending() == []


async def test_a_restart_in_the_middle_of_the_day_repeats_nothing(
    sessionmaker: async_sessionmaker[AsyncSession], engine: AsyncEngine, clock: FakeClock
) -> None:
    await make(sessionmaker, engine, clock).run_pending()
    clock.set(AT_1000)
    await make(sessionmaker, engine, clock).run_pending()
    clock.advance(3 * 3600)
    fresh = make(sessionmaker, engine, clock)  # a restarted worker has no memory
    assert await fresh.run_pending() == []
    assert len(await notifications(sessionmaker)) == 1


async def test_the_digest_is_not_duplicated_even_if_its_marker_is_lost(
    sessionmaker: async_sessionmaker[AsyncSession], engine: AsyncEngine, clock: FakeClock
) -> None:
    clock.set(AT_1000)
    await make(sessionmaker, engine, clock).run_pending()
    async with write_tx(sessionmaker) as session:
        row = await session.get(Setting, last_day_key("digest"))
        assert row is not None
        await session.delete(row)
    await make(sessionmaker, engine, clock).run_pending()
    assert len(await notifications(sessionmaker)) == 1  # the dedup key held


async def test_the_next_day_runs_everything_again(
    sessionmaker: async_sessionmaker[AsyncSession], engine: AsyncEngine, clock: FakeClock
) -> None:
    jobs = make(sessionmaker, engine, clock)
    await jobs.run_pending()
    clock.set(msk(2026, 10, 8, 4, 0))
    outcomes = await jobs.run_pending()
    assert [o.task for o in outcomes] == [t for t in RETENTION_TASKS if t != "optimize"]
    assert await last_day(sessionmaker, "prune_jobs") == "2026-10-08"


async def test_a_worker_started_late_catches_up_once_per_task(
    sessionmaker: async_sessionmaker[AsyncSession], engine: AsyncEngine
) -> None:
    clock = FakeClock(msk(2026, 10, 7, 15, 30))
    async with write_tx(sessionmaker) as session:
        for task in ("distinct_ips", "prune_jobs", "digest"):
            await write_setting(session, last_day_key(task), "2026-10-02", now=1)  # five days ago
    jobs = make(sessionmaker, engine, clock)
    outcomes = await jobs.run_pending()
    assert {o.task for o in outcomes} == set(RETENTION_TASKS) | {"digest"}
    assert await jobs.run_pending() == []  # once, not once per missed day
    assert len(await notifications(sessionmaker)) == 1


async def test_a_marker_that_is_garbage_counts_as_never_done(
    sessionmaker: async_sessionmaker[AsyncSession], engine: AsyncEngine, clock: FakeClock
) -> None:
    async with write_tx(sessionmaker) as session:
        await write_setting(session, last_day_key("prune_jobs"), "not a date", now=1)
    outcomes = await make(sessionmaker, engine, clock).run_pending()
    assert "prune_jobs" in outcome_map(outcomes)


async def test_optimize_runs_weekly(
    sessionmaker: async_sessionmaker[AsyncSession], engine: AsyncEngine, clock: FakeClock
) -> None:
    jobs = make(sessionmaker, engine, clock)
    assert "optimize" in outcome_map(await jobs.run_pending())
    for days in range(1, 7):
        clock.set(AT_0400 + days * 86400)
        assert "optimize" not in outcome_map(await jobs.run_pending()), days
    clock.set(AT_0400 + 7 * 86400)
    assert "optimize" in outcome_map(await jobs.run_pending())


# ---------------------------------------------------------------------------------------------
# Retention boundaries
# ---------------------------------------------------------------------------------------------


def presence(n: int, *, first: int, last: int, user: int = 1, key: str | None = None) -> IpPresence:
    return IpPresence(
        user_id=user,
        node_id=1,
        ip=f"198.51.100.{n}",
        ip_key=key or f"198.51.100.{n}",
        first_seen=first,
        last_seen=last,
    )


async def test_ip_presence_older_than_thirty_days_is_deleted_at_the_boundary(
    sessionmaker: async_sessionmaker[AsyncSession], engine: AsyncEngine, clock: FakeClock
) -> None:
    cutoff = AT_0400 - 30 * 86400
    async with write_tx(sessionmaker) as session:
        session.add_all(
            [
                presence(1, first=cutoff - 100, last=cutoff - 1),  # one second too old
                presence(2, first=cutoff - 100, last=cutoff),  # exactly 30 days: kept
                presence(3, first=cutoff - 100, last=cutoff + 1),
                presence(4, first=1, last=2),  # ancient
            ]
        )
    await make(sessionmaker, engine, clock).run_pending()
    async with sessionmaker() as session:
        left = sorted((await session.scalars(select(IpPresence.ip))).all())
    assert left == ["198.51.100.2", "198.51.100.3"]


async def test_device_runs_older_than_thirty_days_are_deleted_at_the_boundary(
    sessionmaker: async_sessionmaker[AsyncSession], engine: AsyncEngine, clock: FakeClock
) -> None:
    cutoff = AT_0400 - 30 * 86400
    async with write_tx(sessionmaker) as session:
        session.add_all(
            [
                DeviceRun(user_id=1, start_ts=cutoff - 500, end_ts=cutoff - 1, count=2),
                DeviceRun(user_id=1, start_ts=cutoff - 400, end_ts=cutoff, count=2),
                DeviceRun(user_id=2, start_ts=cutoff - 500, end_ts=cutoff + 1, count=3),
                DeviceRun(user_id=3, start_ts=5, end_ts=6, count=1),
            ]
        )
    await make(sessionmaker, engine, clock).run_pending()
    async with sessionmaker() as session:
        rows = await session.execute(select(DeviceRun.user_id, DeviceRun.end_ts))
        left = sorted(tuple(r) for r in rows)
    assert left == [(1, cutoff), (2, cutoff + 1)]


async def test_probe_results_older_than_ninety_days_are_deleted_at_the_boundary(
    sessionmaker: async_sessionmaker[AsyncSession], engine: AsyncEngine, clock: FakeClock
) -> None:
    cutoff = AT_0400 - 90 * 86400
    async with write_tx(sessionmaker) as session:
        session.add_all(
            ProbeResult(run_id=1, entry_point_id=1, at=at, outcome="ok", level_reached=2)
            for at in (cutoff - 1, cutoff, cutoff + 1, cutoff - 30 * 86400)
        )
    await make(sessionmaker, engine, clock).run_pending()
    async with sessionmaker() as session:
        left = sorted((await session.scalars(select(ProbeResult.at))).all())
    assert left == [cutoff, cutoff + 1]


def job(n: int, *, status: str, finished_at: int | None) -> Job:
    return Job(
        kind="node.check",
        payload_json="{}",
        status=status,
        run_after=0,
        created_at=0,
        created_by="t",
        finished_at=finished_at,
        dedup_key=f"j{n}" if status in ("queued", "running") else None,
    )


async def test_only_old_succeeded_jobs_are_deleted(
    sessionmaker: async_sessionmaker[AsyncSession], engine: AsyncEngine, clock: FakeClock
) -> None:
    cutoff = AT_0400 - 30 * 86400
    async with write_tx(sessionmaker) as session:
        session.add_all(
            [
                job(1, status="succeeded", finished_at=cutoff - 1),  # deleted
                job(2, status="succeeded", finished_at=cutoff),  # exactly 30 days: kept
                job(3, status="succeeded", finished_at=cutoff + 1),
                job(4, status="failed", finished_at=cutoff - 1000),  # failures are kept
                job(5, status="cancelled", finished_at=cutoff - 1000),
                job(6, status="queued", finished_at=None),
                job(7, status="running", finished_at=None),
                job(8, status="succeeded", finished_at=None),  # no finish time: not judged old
            ]
        )
    await make(sessionmaker, engine, clock).run_pending()
    async with sessionmaker() as session:
        left = sorted((await session.scalars(select(Job.id))).all())
    assert left == [2, 3, 4, 5, 6, 7, 8]


async def test_sessions_and_login_attempts_are_purged_by_the_auth_domain(
    sessionmaker: async_sessionmaker[AsyncSession], engine: AsyncEngine, clock: FakeClock
) -> None:
    async with write_tx(sessionmaker) as session:
        session.add(
            Admin(id=1, username="a", password_hash="x", password_changed_at=1, created_at=1)
        )
        await session.flush()
        session.add_all(
            [
                LoginAttempt(
                    at=AT_0400 - 91 * 86400, ip="203.0.113.1", username="a", success=False
                ),
                LoginAttempt(
                    at=AT_0400 - 89 * 86400, ip="203.0.113.1", username="a", success=False
                ),
                AdminSession(  # expired two days ago
                    id_hash="old",
                    admin_id=1,
                    csrf_token="c",
                    ip="203.0.113.1",
                    created_at=1,
                    last_seen_at=AT_0400 - 3 * 86400,
                    expires_at=AT_0400 - 2 * 86400,
                ),
                AdminSession(  # live
                    id_hash="live",
                    admin_id=1,
                    csrf_token="c",
                    ip="203.0.113.1",
                    created_at=1,
                    last_seen_at=AT_0400 - 10,
                    expires_at=AT_0400 + 3600,
                ),
            ]
        )
    await make(sessionmaker, engine, clock).run_pending()
    async with sessionmaker() as session:
        assert len((await session.scalars(select(LoginAttempt))).all()) == 1
        assert [s.id_hash for s in (await session.scalars(select(AdminSession))).all()] == ["live"]


# ---------------------------------------------------------------------------------------------
# Chunked deletes
# ---------------------------------------------------------------------------------------------


@pytest.mark.parametrize("rows", [0, 1, 4, 5, 6, 10, 11, 23])
async def test_chunked_delete_removes_everything_for_any_row_count(
    sessionmaker: async_sessionmaker[AsyncSession],
    engine: AsyncEngine,
    clock: FakeClock,
    rows: int,
) -> None:
    old = AT_0400 - 40 * 86400
    keep = AT_0400 - 10
    async with write_tx(sessionmaker) as session:
        session.add_all(
            presence(i % 250, first=old, last=old + i, key=f"k{i}") for i in range(rows)
        )
        session.add(presence(251, first=keep, last=keep))
    await make(sessionmaker, engine, clock, chunk_size=5).run_pending()
    assert await count(sessionmaker, IpPresence) == 1


async def test_every_chunk_is_its_own_transaction_and_yields_in_between(
    sessionmaker: async_sessionmaker[AsyncSession], engine: AsyncEngine, clock: FakeClock
) -> None:
    old = AT_0400 - 40 * 86400
    async with write_tx(sessionmaker) as session:
        session.add_all(presence(i, first=old, last=old + i, key=f"k{i}") for i in range(1, 13))
    yields: list[bool] = []

    async def record_yield() -> None:
        yields.append(in_write_tx())

    commits = 0

    @event.listens_for(engine.sync_engine, "commit")
    def count_commit(_conn: Any) -> None:
        nonlocal commits
        commits += 1

    jobs = make(sessionmaker, engine, clock, chunk_size=5, yield_between_chunks=record_yield)
    await jobs._prune_ip_presence(AT_0400)
    event.remove(engine.sync_engine, "commit", count_commit)
    # 12 rows in chunks of 5: 5 + 5 + 2 (the short chunk ends it) + the marker = 4 commits
    assert commits == 4
    assert yields == [False, False]  # between full chunks only, never inside a transaction
    assert await count(sessionmaker, IpPresence) == 0


async def test_rows_written_while_pruning_are_not_touched(
    sessionmaker: async_sessionmaker[AsyncSession], engine: AsyncEngine, clock: FakeClock
) -> None:
    old = AT_0400 - 40 * 86400
    async with write_tx(sessionmaker) as session:
        session.add_all(presence(i, first=old, last=old, key=f"k{i}") for i in range(1, 12))

    async def add_fresh_row_between_chunks() -> None:
        async with write_tx(sessionmaker) as session:
            session.add(presence(200, first=AT_0400, last=AT_0400, key="fresh"))

    jobs = make(
        sessionmaker, engine, clock, chunk_size=5, yield_between_chunks=add_fresh_row_between_chunks
    )
    await jobs._prune_ip_presence(AT_0400)
    async with sessionmaker() as session:
        keys = (await session.scalars(select(IpPresence.ip_key))).all()
    assert keys.count("fresh") == 2
    assert len(keys) == 2


def test_chunk_size_must_be_positive(
    sessionmaker: async_sessionmaker[AsyncSession], engine: AsyncEngine, clock: FakeClock
) -> None:
    with pytest.raises(ValueError, match="chunk_size"):
        make(sessionmaker, engine, clock, chunk_size=0)


# ---------------------------------------------------------------------------------------------
# distinct_ips
# ---------------------------------------------------------------------------------------------


def daily_row(user: int, day: str, *, distinct: int | None = None) -> UserDaily:
    return UserDaily(user_id=user, day=day, distinct_ips=distinct)


async def distinct_of(sm: async_sessionmaker[AsyncSession], user: int, day: str) -> int | None:
    async with sm() as session:
        row = await session.get(UserDaily, (user, day))
        assert row is not None
        return row.distinct_ips


async def test_distinct_ips_counts_keys_that_overlap_the_finished_day(
    sessionmaker: async_sessionmaker[AsyncSession], engine: AsyncEngine, clock: FakeClock
) -> None:
    start = msk(2026, 10, 6)
    end = msk(2026, 10, 7)
    async with write_tx(sessionmaker) as session:
        session.add_all(
            [
                daily_row(1, "2026-10-06"),
                daily_row(2, "2026-10-06"),
                daily_row(3, "2026-10-06"),
                daily_row(1, "2026-10-07"),  # today: not finished
                presence(1, first=start + 10, last=start + 20, user=1, key="a"),
                presence(2, first=start + 30, last=start + 40, user=1, key="a"),  # same key: once
                presence(
                    3, first=start - 500, last=start, user=1, key="b"
                ),  # ends at day start: in
                presence(4, first=start - 500, last=start - 1, user=1, key="c"),  # before: out
                presence(5, first=end - 1, last=end + 600, user=1, key="d"),  # starts last second
                presence(6, first=end, last=end + 600, user=1, key="e"),  # starts next day: out
                presence(7, first=start + 5, last=start + 6, user=2, key="z"),
                presence(8, first=start + 5, last=start + 6, user=99, key="other"),
            ]
        )
    await make(sessionmaker, engine, clock).run_pending()
    assert await distinct_of(sessionmaker, 1, "2026-10-06") == 3  # a, b, d
    assert await distinct_of(sessionmaker, 2, "2026-10-06") == 1
    assert await distinct_of(sessionmaker, 3, "2026-10-06") == 0
    assert await distinct_of(sessionmaker, 1, "2026-10-07") is None  # today is untouched


async def test_distinct_ips_is_computed_before_the_rows_are_pruned(
    sessionmaker: async_sessionmaker[AsyncSession], engine: AsyncEngine, clock: FakeClock
) -> None:
    # a day 29 days back still has its presence rows; the same night those older than 30 go
    day = date(2026, 9, 8)
    start = scheduled_at(day, 0)
    async with write_tx(sessionmaker) as session:
        session.add_all(
            [daily_row(1, day.isoformat()), presence(1, first=start + 1, last=start + 2, key="a")]
        )
    await make(sessionmaker, engine, clock).run_pending()
    assert await distinct_of(sessionmaker, 1, day.isoformat()) == 1


async def test_distinct_ips_keeps_values_already_set_and_skips_days_beyond_the_horizon(
    sessionmaker: async_sessionmaker[AsyncSession], engine: AsyncEngine, clock: FakeClock
) -> None:
    start = msk(2026, 10, 6)
    old_day = "2026-08-01"  # more than 29 days back: ip_presence no longer covers it
    async with write_tx(sessionmaker) as session:
        session.add_all(
            [
                daily_row(1, "2026-10-06", distinct=7),
                daily_row(2, old_day),
                presence(1, first=start + 1, last=start + 2, user=1, key="a"),
            ]
        )
    await make(sessionmaker, engine, clock).run_pending()
    assert await distinct_of(sessionmaker, 1, "2026-10-06") == 7
    assert await distinct_of(sessionmaker, 2, old_day) is None


async def test_distinct_ips_horizon_is_inclusive_at_29_days(
    sessionmaker: async_sessionmaker[AsyncSession], engine: AsyncEngine, clock: FakeClock
) -> None:
    edge = "2026-09-08"  # 29 days before 2026-10-07
    beyond = "2026-09-07"
    async with write_tx(sessionmaker) as session:
        session.add_all([daily_row(1, edge), daily_row(1, beyond)])
    await make(sessionmaker, engine, clock).run_pending()
    assert await distinct_of(sessionmaker, 1, edge) == 0
    assert await distinct_of(sessionmaker, 1, beyond) is None


async def test_distinct_ips_fills_every_missed_day_in_one_catch_up(
    sessionmaker: async_sessionmaker[AsyncSession], engine: AsyncEngine, clock: FakeClock
) -> None:
    days = ("2026-10-03", "2026-10-04", "2026-10-05", "2026-10-06")
    async with write_tx(sessionmaker) as session:
        for d in days:
            start = scheduled_at(date.fromisoformat(d), 0)
            session.add(daily_row(1, d))
            session.add(presence(int(d[-2:]), first=start + 5, last=start + 6, key=f"k{d}"))
    await make(sessionmaker, engine, clock, chunk_size=2).run_pending()
    for d in days:
        assert await distinct_of(sessionmaker, 1, d) == 1


async def test_distinct_ips_handles_more_users_than_one_chunk(
    sessionmaker: async_sessionmaker[AsyncSession], engine: AsyncEngine, clock: FakeClock
) -> None:
    start = msk(2026, 10, 6)
    async with write_tx(sessionmaker) as session:
        for user in range(1, 1202):
            session.add(daily_row(user, "2026-10-06"))
            session.add(
                presence(user % 200, first=start + 1, last=start + 2, user=user, key=f"k{user}")
            )
    await make(sessionmaker, engine, clock).run_pending()
    async with sessionmaker() as session:
        values = set((await session.scalars(select(UserDaily.distinct_ips))).all())
    assert values == {1}


# ---------------------------------------------------------------------------------------------
# Maintenance
# ---------------------------------------------------------------------------------------------


async def test_vacuum_and_checkpoint_run_outside_any_transaction_with_the_right_arguments(
    sessionmaker: async_sessionmaker[AsyncSession],
    engine: AsyncEngine,
    clock: FakeClock,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[tuple[str, Any, bool]] = []

    async def vacuum(eng: AsyncEngine, pages: int | None = None) -> int:
        calls.append(("vacuum", pages, in_write_tx()))
        assert eng is engine
        return 0

    async def checkpoint(eng: AsyncEngine, mode: str = "TRUNCATE") -> tuple[int, int, int]:
        calls.append(("checkpoint", mode, in_write_tx()))
        assert eng is engine
        return 0, 0, 0

    monkeypatch.setattr(daily, "incremental_vacuum", vacuum)
    monkeypatch.setattr(daily, "wal_checkpoint", checkpoint)
    await make(sessionmaker, engine, clock).run_pending()
    assert calls == [("vacuum", 2000, False), ("checkpoint", "TRUNCATE", False)]


async def test_a_blocked_checkpoint_is_not_a_failure(
    sessionmaker: async_sessionmaker[AsyncSession],
    engine: AsyncEngine,
    clock: FakeClock,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def checkpoint(_eng: AsyncEngine, _mode: str = "TRUNCATE") -> tuple[int, int, int]:
        return 1, 10, 3

    monkeypatch.setattr(daily, "wal_checkpoint", checkpoint)
    outcomes = outcome_map(await make(sessionmaker, engine, clock).run_pending())
    assert outcomes["db_maintenance"] == "ran"
    assert await last_day(sessionmaker, "db_maintenance") == "2026-10-07"


async def test_real_maintenance_runs_on_a_real_database(
    sessionmaker: async_sessionmaker[AsyncSession], engine: AsyncEngine, clock: FakeClock
) -> None:
    outcomes = outcome_map(await make(sessionmaker, engine, clock).run_pending())
    assert outcomes["db_maintenance"] == "ran"
    assert outcomes["optimize"] == "ran"


# ---------------------------------------------------------------------------------------------
# Failures
# ---------------------------------------------------------------------------------------------


def break_task(monkeypatch: pytest.MonkeyPatch, name: str, exc: BaseException) -> list[int]:
    calls: list[int] = []

    async def failing(self: DailyJobs, now: int) -> None:
        calls.append(now)
        raise exc

    monkeypatch.setattr(DailyJobs, name, failing)
    return calls


async def test_one_failing_task_does_not_block_the_others(
    sessionmaker: async_sessionmaker[AsyncSession],
    engine: AsyncEngine,
    clock: FakeClock,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    break_task(monkeypatch, "_prune_device_runs", RuntimeError("boom"))
    outcomes = outcome_map(await make(sessionmaker, engine, clock).run_pending())
    assert outcomes["prune_device_runs"] == "failed"
    assert all(status == "ran" for name, status in outcomes.items() if name != "prune_device_runs")
    assert await last_day(sessionmaker, "prune_device_runs") is None  # not marked: it will retry
    assert await last_day(sessionmaker, "prune_jobs") == "2026-10-07"


async def test_a_failed_task_is_retried_no_sooner_than_ten_minutes(
    sessionmaker: async_sessionmaker[AsyncSession],
    engine: AsyncEngine,
    clock: FakeClock,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls = break_task(monkeypatch, "_prune_jobs", RuntimeError("boom"))
    jobs = make(sessionmaker, engine, clock)
    await jobs.run_pending()
    assert len(calls) == 1
    clock.advance(599)
    await jobs.run_pending()
    assert len(calls) == 1  # still throttled
    clock.advance(1)  # exactly ten minutes
    await jobs.run_pending()
    assert len(calls) == 2
    monkeypatch.undo()
    jobs._runners["prune_jobs"] = jobs._prune_jobs  # the runner table binds methods at construction
    clock.advance(600)
    outcomes = outcome_map(await jobs.run_pending())
    assert outcomes == {"prune_jobs": "ran"}
    assert await last_day(sessionmaker, "prune_jobs") == "2026-10-07"
    clock.advance(600)
    assert await jobs.run_pending() == []


async def test_failure_text_is_redacted_and_carries_no_parameters(
    sessionmaker: async_sessionmaker[AsyncSession],
    engine: AsyncEngine,
    clock: FakeClock,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    message = f"failed with {FAKE_TOKEN} and {FAKE_SECRET}"
    break_task(monkeypatch, "_prune_jobs", RuntimeError(message))
    caplog.set_level(logging.ERROR)
    outcomes = await make(sessionmaker, engine, clock).run_pending()
    assert FAKE_TOKEN not in caplog.text
    assert FAKE_SECRET not in caplog.text
    failed = next(o for o in outcomes if o.status == "failed")
    assert FAKE_TOKEN not in failed.detail
    assert FAKE_SECRET not in failed.detail
    assert failed.detail.startswith("RuntimeError:")
    assert "prune_jobs" in caplog.text


async def test_a_busy_database_inside_a_task_is_a_failed_task_not_a_dead_loop(
    sessionmaker: async_sessionmaker[AsyncSession],
    engine: AsyncEngine,
    clock: FakeClock,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    locked = OperationalError("delete from jobs", {}, Exception("database is locked"))
    break_task(monkeypatch, "_prune_jobs", locked)
    jobs = make(sessionmaker, engine, clock)
    assert await jobs.step() is True
    assert outcome_map(list(jobs.last_outcomes))["prune_jobs"] == "failed"


async def test_a_busy_database_when_reading_the_markers_makes_the_step_false(
    sessionmaker: async_sessionmaker[AsyncSession],
    engine: AsyncEngine,
    clock: FakeClock,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def boom(_sm: Any) -> Any:
        raise OperationalError("select", {}, Exception("database is locked"))

    monkeypatch.setattr(daily, "read_session", boom)
    jobs = make(sessionmaker, engine, clock)
    assert await jobs.step() is False


async def test_cancellation_is_not_swallowed(
    sessionmaker: async_sessionmaker[AsyncSession],
    engine: AsyncEngine,
    clock: FakeClock,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    break_task(monkeypatch, "_prune_jobs", asyncio.CancelledError())
    with pytest.raises(asyncio.CancelledError):
        await make(sessionmaker, engine, clock).run_pending()


async def test_digest_without_recipients_is_marked_and_queues_nothing(
    sessionmaker: async_sessionmaker[AsyncSession], engine: AsyncEngine
) -> None:
    clock = FakeClock(AT_1000)
    jobs = DailyJobs(sessionmaker, engine, clock, SessionPolicy(), AdminRecipients)
    outcomes = outcome_map(await jobs.run_pending())
    assert outcomes["digest"] == "ran"
    assert await notifications(sessionmaker) == []
    assert await last_day(sessionmaker, "digest") == "2026-10-07"


async def test_the_digest_reports_a_user_expiring_today(
    sessionmaker: async_sessionmaker[AsyncSession], engine: AsyncEngine
) -> None:
    await add_user(sessionmaker, username="alice", display_name="Alice", expires_at=expiry_ts(DAY))
    clock = FakeClock(AT_1000)
    await make(sessionmaker, engine, clock).run_pending()
    digest = next(n for n in await notifications(sessionmaker) if n.template_key == "admin.digest")
    assert "alice" in digest.body


def test_every_task_has_a_runner(
    sessionmaker: async_sessionmaker[AsyncSession], engine: AsyncEngine, clock: FakeClock
) -> None:
    jobs = make(sessionmaker, engine, clock)
    assert set(jobs._runners) == {t.name for t in TASKS}
