"""Jobs engine on a real SQLite file with concurrent sessions and runners."""

from __future__ import annotations

import asyncio
from datetime import datetime

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from mtpanel.db.engine import read_session, write_tx
from mtpanel.db.models import Job
from mtpanel.domain import jobs
from mtpanel.timeutil import MSK, FakeClock
from mtpanel.worker.jobs_runner import JobContext, JobRunner, job_handler

NOON = int(datetime(2026, 3, 10, 12, 0, 0, tzinfo=MSK).timestamp())
SessionMaker = async_sessionmaker[AsyncSession]


async def seed(sm: SessionMaker, n: int, *, per_node: int = 1) -> list[int]:
    ids = []
    async with write_tx(sm) as s:
        for i in range(n):
            ids.append(
                await jobs.enqueue(
                    s,
                    "node.check",
                    {},
                    node_id=1 + i // per_node,
                    dedup_key=None,
                    created_by="cli",
                    now=NOON,
                )
            )
    return ids


async def test_concurrent_claims_never_return_the_same_job(sessionmaker: SessionMaker) -> None:
    ids = await seed(sessionmaker, 30)

    async def claimer(worker: str) -> list[int]:
        got: list[int] = []
        while True:
            async with write_tx(sessionmaker) as s:
                job = await jobs.claim_next(s, worker, NOON, 60)
            if job is None:
                return got
            got.append(job.id)

    results = await asyncio.gather(*(claimer(f"w{i}") for i in range(4)))
    flat = [j for r in results for j in r]
    assert sorted(flat) == sorted(ids)
    assert len(set(flat)) == len(flat)
    for r in results:
        assert r == sorted(r)  # each worker saw its jobs in queue order
    async with read_session(sessionmaker) as s:
        rows = (await s.execute(select(Job.attempts, Job.locked_by))).all()
    assert all(a == 1 for a, _ in rows)
    assert {w for _, w in rows} <= {f"w{i}" for i in range(4)}


async def test_two_sessions_claiming_one_job_exactly_one_wins(sessionmaker: SessionMaker) -> None:
    (jid,) = await seed(sessionmaker, 1)

    async def safe(worker: str) -> int | None:
        async with write_tx(sessionmaker) as s:
            job = await jobs.claim_next(s, worker, NOON, 60)
            return None if job is None else int(job.id)

    got = await asyncio.gather(safe("wa"), safe("wb"))
    assert sorted(g for g in got if g is not None) == [jid]
    assert got.count(None) == 1


async def test_a_rolled_back_claim_leaves_the_job_queued(sessionmaker: SessionMaker) -> None:
    (jid,) = await seed(sessionmaker, 1)
    try:
        async with write_tx(sessionmaker) as s:
            assert await jobs.claim_next(s, "w1", NOON, 60) is not None
            raise RuntimeError("crash before commit")
    except RuntimeError:
        pass
    async with read_session(sessionmaker) as s:
        job = await s.get(Job, jid)
    assert job is not None
    assert (job.status, job.attempts, job.locked_by) == ("queued", 0, None)


async def test_one_running_job_per_node_across_concurrent_claimers(
    sessionmaker: SessionMaker,
) -> None:
    await seed(sessionmaker, 8, per_node=8)  # eight jobs for one node

    async def claim(worker: str) -> int | None:
        async with write_tx(sessionmaker) as s:
            job = await jobs.claim_next(s, worker, NOON, 60)
            return None if job is None else int(job.id)

    got = await asyncio.gather(*(claim(f"w{i}") for i in range(5)))
    assert len([g for g in got if g is not None]) == 1
    async with read_session(sessionmaker) as s:
        running = await s.scalar(
            select(func.count()).select_from(Job).where(Job.status == "running")
        )
    assert running == 1


async def test_enqueue_dedup_under_contention_across_many_sessions(
    sessionmaker: SessionMaker,
) -> None:
    async def enq(i: int) -> int:
        async with write_tx(sessionmaker) as s:
            return await jobs.enqueue(
                s,
                "node.check",
                {},
                node_id=1,
                dedup_key="same",
                created_by="cli",
                now=NOON + i,
            )

    got = await asyncio.gather(*(enq(i) for i in range(8)))
    assert len(set(got)) == 1
    async with read_session(sessionmaker) as s:
        assert await s.scalar(select(func.count()).select_from(Job)) == 1


async def test_two_runners_on_one_database_finish_every_job_once(
    sessionmaker: SessionMaker,
) -> None:
    ids = await seed(sessionmaker, 60, per_node=3)
    clock = FakeClock(NOON)
    seen: list[int] = []

    def make(worker: str) -> JobRunner:
        @job_handler(mutates_node=False)
        async def handler(ctx: JobContext) -> None:
            seen.append(ctx.job_id)
            await asyncio.sleep(0)
            await ctx.log("ok")

        return JobRunner(sessionmaker, clock, {"node.check": handler}, worker, lease_s=60)

    async def work(r: JobRunner) -> None:
        while await r.step():
            pass

    await asyncio.gather(work(make("w1")), work(make("w2")))
    assert sorted(seen) == sorted(ids)
    async with read_session(sessionmaker) as s:
        rows = (await s.execute(select(Job.status, Job.attempts, Job.log))).all()
    assert all(r[0] == "succeeded" and r[1] == 1 and "ok" in (r[2] or "") for r in rows)


async def test_status_check_constraint_guards_the_table(sessionmaker: SessionMaker) -> None:
    """The domain never writes an unknown status; the database would refuse it too."""
    import pytest
    from sqlalchemy.exc import IntegrityError

    async with sessionmaker() as s:
        s.add(
            Job(
                kind="node.check",
                payload_json="{}",
                status="exploded",
                run_after=0,
                created_at=0,
                created_by="cli",
            )
        )
        with pytest.raises(IntegrityError):
            await s.flush()
