"""The job runner (worker/jobs_runner.py) with a FakeClock and a controlled lease sleeper."""

from __future__ import annotations

import asyncio
import json
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import datetime
from typing import Any

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from mtpanel.db.engine import in_write_tx, read_session, write_tx
from mtpanel.db.enums import JobKind
from mtpanel.db.models import Job
from mtpanel.domain import jobs, restore
from mtpanel.domain.sync_runtime import set_global_pause
from mtpanel.timeutil import MSK, FakeClock
from mtpanel.worker.jobs_runner import (
    ECHO_HANDLERS,
    LOOP_JOBS,
    JobContext,
    JobRunner,
    PermanentJobError,
    RetryableJobError,
    RetryLater,
    echo_handler,
    job_handler,
)
from mtpanel.worker.state import WorkerState

FAKE_SECRET = "00112233445566778899aabbccddeeff"
NOON = int(datetime(2026, 3, 10, 12, 0, 0, tzinfo=MSK).timestamp())
LEASE = 60

SessionMaker = async_sessionmaker[AsyncSession]


class Ticker:
    """The lease-renewal sleeper: a renewal happens only when the test calls ``tick()``."""

    def __init__(self) -> None:
        self._q: asyncio.Queue[None] = asyncio.Queue()

    async def sleep(self, seconds: float) -> None:
        await self._q.get()

    async def tick(self) -> None:
        self._q.put_nowait(None)


def runner(
    sm: SessionMaker,
    clock: FakeClock,
    handlers: dict[str, Any],
    worker_id: str = "w1",
    ticker: Ticker | None = None,
    **kw: Any,
) -> JobRunner:
    t = ticker or Ticker()
    return JobRunner(sm, clock, handlers, worker_id, lease_s=LEASE, sleep=t.sleep, **kw)


async def enq(
    sm: SessionMaker,
    kind: str = "node.check",
    payload: dict[str, Any] | None = None,
    node_id: int | None = 1,
    **kw: Any,
) -> int:
    kw.setdefault("dedup_key", None)
    async with write_tx(sm) as s:
        return await jobs.enqueue(
            s, kind, payload or {}, node_id=node_id, created_by="cli", now=NOON, **kw
        )


async def get(sm: SessionMaker, job_id: int) -> Job:
    async with read_session(sm) as s:
        job = await s.scalar(select(Job).where(Job.id == job_id))
    assert job is not None
    return job


async def until(pred: Callable[[], bool | Awaitable[bool]], limit_s: float = 5.0) -> None:
    """Poll (in real time, for database I/O) until ``pred`` holds; the fake clock is untouched."""
    deadline = asyncio.get_running_loop().time() + limit_s
    while True:
        value = pred()
        if (await value) if isinstance(value, Awaitable) else value:
            return
        if asyncio.get_running_loop().time() > deadline:
            raise AssertionError("condition not reached")
        await asyncio.sleep(0.005)


@pytest.fixture
def clock() -> FakeClock:
    return FakeClock(NOON)


# ---------------------------------------------------------------------------
# happy path and classification
# ---------------------------------------------------------------------------


async def test_echo_handler_runs_a_job_to_success(
    sessionmaker: SessionMaker, clock: FakeClock
) -> None:
    jid = await enq(sessionmaker, "node.check")
    r = runner(sessionmaker, clock, {"node.check": echo_handler})
    assert await r.step() is True
    job = await get(sessionmaker, jid)
    assert (job.status, job.step, job.attempts, job.locked_by, job.finished_at) == (
        "succeeded",
        "end",
        1,
        None,
        NOON,
    )
    assert "echo node.check keys=\n" in (job.log or "") + "\n"
    assert "succeeded" in (job.log or "")
    assert await r.step() is False


async def test_echo_registry_covers_every_kind_and_is_not_mutating() -> None:
    assert set(ECHO_HANDLERS) == {k.value for k in JobKind}
    assert echo_handler.mutates_node is False  # type: ignore[attr-defined]


async def test_nothing_queued_returns_false_and_beats(
    sessionmaker: SessionMaker, clock: FakeClock
) -> None:
    state = WorkerState()
    r = runner(sessionmaker, clock, ECHO_HANDLERS, state=state)
    assert await r.step() is False
    assert state.heartbeats[LOOP_JOBS] == NOON


async def test_heartbeat_staleness(sessionmaker: SessionMaker, clock: FakeClock) -> None:
    state = WorkerState()
    r = runner(sessionmaker, clock, ECHO_HANDLERS, state=state)
    assert state.stale_loops(NOON, {LOOP_JOBS: 30}) == [LOOP_JOBS]  # never beat
    await r.step()
    assert state.stale_loops(NOON + 30, {LOOP_JOBS: 30}) == []
    assert state.stale_loops(NOON + 31, {LOOP_JOBS: 30}) == [LOOP_JOBS]
    clock.advance(31)
    await r.step()
    assert state.stale_loops(NOON + 31, {LOOP_JOBS: 30}) == []


def raiser(exc: BaseException) -> Callable[[JobContext], Awaitable[None]]:
    @job_handler(mutates_node=False)
    async def handler(ctx: JobContext) -> None:
        raise exc

    return handler


CLASSIFY = [
    ("retryable", RetryableJobError("net down"), "queued", 30, "net down"),
    ("retry_later", RetryLater(100, "later"), "queued", 100, "later"),
    ("retry_later_zero", RetryLater(0, "now"), "queued", 0, "now"),
    ("permanent", PermanentJobError("bad input"), "failed", None, "bad input"),
    ("value_error", ValueError(FAKE_SECRET), "failed", None, "unexpected error: ValueError"),
    ("key_error", KeyError("api_auth"), "failed", None, "unexpected error: KeyError"),
    (
        "runtime",
        RuntimeError(f"token={FAKE_SECRET}"),
        "failed",
        None,
        "unexpected error: RuntimeError",
    ),
    (
        "oserror",
        OSError(111, "refused"),
        "failed",
        None,
        "unexpected error: ConnectionRefusedError",
    ),
]


@pytest.mark.parametrize(
    ("name", "exc", "status", "delay", "message"), CLASSIFY, ids=[c[0] for c in CLASSIFY]
)
async def test_handler_exceptions_are_classified(
    sessionmaker: SessionMaker,
    clock: FakeClock,
    name: str,
    exc: BaseException,
    status: str,
    delay: int | None,
    message: str,
) -> None:
    jid = await enq(sessionmaker)
    r = runner(sessionmaker, clock, {"node.check": raiser(exc)})
    assert await r.step() is True
    job = await get(sessionmaker, jid)
    assert job.status == status
    assert job.last_error == message
    assert FAKE_SECRET not in (job.last_error or "") + (job.log or "")
    if delay is not None:
        assert job.run_after == NOON + delay
    else:
        assert job.finished_at == NOON


async def test_ctx_helpers_fail_and_retry_later(
    sessionmaker: SessionMaker, clock: FakeClock
) -> None:
    @job_handler(mutates_node=False)
    async def handler(ctx: JobContext) -> None:
        if ctx.payload.get("version") == "1.2.3":
            ctx.fail("refused")
        ctx.retry_later(45, "wait")

    a = await enq(sessionmaker, "release.fetch", {"version": "1.2.3"}, node_id=None)
    b = await enq(sessionmaker, "release.fetch", {"version": "1.2.4"}, node_id=None)
    r = runner(sessionmaker, clock, {"release.fetch": handler})
    await r.step()
    await r.step()
    ja, jb = await get(sessionmaker, a), await get(sessionmaker, b)
    assert (ja.status, ja.last_error) == ("failed", "refused")
    assert (jb.status, jb.run_after, jb.last_error) == ("queued", NOON + 45, "wait")


async def test_retry_later_is_clamped(sessionmaker: SessionMaker, clock: FakeClock) -> None:
    @job_handler(mutates_node=False)
    async def handler(ctx: JobContext) -> None:
        ctx.retry_later(10**9)

    jid = await enq(sessionmaker)
    await runner(sessionmaker, clock, {"node.check": handler}).step()
    assert (await get(sessionmaker, jid)).run_after == NOON + 24 * 3600


async def test_error_text_of_our_own_error_classes_is_redacted(
    sessionmaker: SessionMaker, clock: FakeClock
) -> None:
    jid = await enq(sessionmaker)
    exc = RetryableJobError(f"node said secret={FAKE_SECRET}")
    await runner(sessionmaker, clock, {"node.check": raiser(exc)}).step()
    job = await get(sessionmaker, jid)
    assert FAKE_SECRET not in (job.last_error or "") + (job.log or "")


async def test_backoff_and_exhaustion_through_the_runner(
    sessionmaker: SessionMaker, clock: FakeClock
) -> None:
    jid = await enq(sessionmaker, max_attempts=3)
    r = runner(sessionmaker, clock, {"node.check": raiser(RetryableJobError("x"))})
    delays = []
    for _ in range(3):
        assert await r.step() is True
        job = await get(sessionmaker, jid)
        delays.append(job.run_after - int(clock.now()))
        assert await r.step() is False  # not due yet
        clock.set(job.run_after)
    assert delays == [30, 60, delays[2]]
    job = await get(sessionmaker, jid)
    assert (job.status, job.attempts, job.last_error) == ("failed", 3, "x")
    assert (
        delays[2] == 0 or job.run_after == NOON + 30 + 60
    )  # the terminal run leaves run_after alone
    assert await r.step() is False


async def test_unhandled_kind_stays_queued_and_other_kinds_run(
    sessionmaker: SessionMaker, clock: FakeClock
) -> None:
    a = await enq(sessionmaker, "node.install", node_id=1)
    b = await enq(sessionmaker, "node.check", node_id=2)
    r = runner(sessionmaker, clock, {"node.check": echo_handler})
    assert await r.step() is True
    assert (await get(sessionmaker, a)).status == "queued"
    assert (await get(sessionmaker, b)).status == "succeeded"
    assert await r.step() is False
    assert (await get(sessionmaker, a)).attempts == 0


async def test_invalid_stored_payload_fails_without_running_the_handler(
    sessionmaker: SessionMaker, clock: FakeClock
) -> None:
    jid = await enq(sessionmaker)
    async with write_tx(sessionmaker) as s:
        job = await s.get(Job, jid)
        assert job is not None
        job.payload_json = json.dumps({"surprise": FAKE_SECRET})
    ran: list[int] = []

    @job_handler(mutates_node=False)
    async def handler(ctx: JobContext) -> None:
        ran.append(1)

    await runner(sessionmaker, clock, {"node.check": handler}).step()
    job = await get(sessionmaker, jid)
    assert ran == []
    assert (job.status, job.last_error) == ("failed", "invalid payload")
    assert FAKE_SECRET not in (job.log or "")


# ---------------------------------------------------------------------------
# transactions and context helpers
# ---------------------------------------------------------------------------


async def test_no_write_transaction_is_open_while_a_handler_runs(
    sessionmaker: SessionMaker, clock: FakeClock
) -> None:
    seen: list[bool] = []

    @job_handler(mutates_node=False, steps=("a", "b"))
    async def handler(ctx: JobContext) -> None:
        seen.append(in_write_tx())
        await ctx.log("hello")
        await ctx.mark("a")
        seen.append(in_write_tx())
        await asyncio.sleep(0)
        # the database is writable from here: no lock is held by the runner
        async with write_tx(sessionmaker) as s:
            await s.execute(select(1))
        seen.append(in_write_tx())

    await enq(sessionmaker)
    await runner(sessionmaker, clock, {"node.check": handler}).step()
    assert seen == [False, False, False]


async def test_context_exposes_the_job(sessionmaker: SessionMaker, clock: FakeClock) -> None:
    captured: dict[str, Any] = {}

    @job_handler(mutates_node=False)
    async def handler(ctx: JobContext) -> None:
        captured.update(
            id=ctx.job_id,
            kind=ctx.kind,
            node=ctx.node_id,
            attempt=ctx.attempt,
            max=ctx.max_attempts,
            payload=dict(ctx.payload),
            step=ctx.recorded_step,
            now=ctx.now(),
        )

    jid = await enq(
        sessionmaker, "node.upgrade", {"to_version": "1.2.3"}, node_id=9, max_attempts=4
    )
    await runner(sessionmaker, clock, {"node.upgrade": handler}).step()
    assert captured == {
        "id": jid,
        "kind": "node.upgrade",
        "node": 9,
        "attempt": 1,
        "max": 4,
        "step": None,
        "now": NOON,
        "payload": {
            "to_version": "1.2.3",
            "emergency": False,
            "rollout_id": None,
            "canary_wait_min": 5,
        },
    }


async def test_ctx_log_is_redacted(sessionmaker: SessionMaker, clock: FakeClock) -> None:
    @job_handler(mutates_node=False)
    async def handler(ctx: JobContext) -> None:
        await ctx.log(f"link secret=ee{FAKE_SECRET}")
        await ctx.log(f"raw {FAKE_SECRET}")

    jid = await enq(sessionmaker)
    await runner(sessionmaker, clock, {"node.check": handler}).step()
    log = (await get(sessionmaker, jid)).log or ""
    assert FAKE_SECRET not in log
    assert "[REDACTED]" in log


async def test_ctx_update_payload(sessionmaker: SessionMaker, clock: FakeClock) -> None:
    @job_handler(mutates_node=False)
    async def handler(ctx: JobContext) -> None:
        await ctx.update_payload(snapshot_revs={"3": 4})
        assert ctx.payload["snapshot_revs"] == {"3": 4}

    jid = await enq(sessionmaker, "node.install", {})
    await runner(sessionmaker, clock, {"node.install": handler}).step()
    job = await get(sessionmaker, jid)
    assert job.status == "succeeded"
    assert json.loads(job.payload_json)["snapshot_revs"] == {"3": 4}


async def test_ctx_update_payload_rejects_unknown_fields_as_a_permanent_failure(
    sessionmaker: SessionMaker, clock: FakeClock
) -> None:
    @job_handler(mutates_node=False)
    async def handler(ctx: JobContext) -> None:
        await ctx.update_payload(bogus=1)

    jid = await enq(sessionmaker, "node.install", {})
    await runner(sessionmaker, clock, {"node.install": handler}).step()
    job = await get(sessionmaker, jid)
    assert job.status == "failed"
    assert job.last_error == "unexpected error: InvalidPayload"
    assert "bogus" not in json.loads(job.payload_json)


@dataclass
class Case:
    steps: tuple[str, ...]
    recorded: str | None
    step: str
    expect: bool


DONE_CASES = [
    Case(("a", "b", "c"), None, "a", False),
    Case(("a", "b", "c"), "a", "a", True),
    Case(("a", "b", "c"), "a", "b", False),
    Case(("a", "b", "c"), "b", "a", True),
    Case(("a", "b", "c"), "b", "b", True),
    Case(("a", "b", "c"), "b", "c", False),
    Case(("a", "b", "c"), "c", "a", True),
    Case(("a", "b", "c"), "zzz", "a", False),  # unknown recorded step: nothing is done
    Case(("a", "b", "c"), "a", "zzz", False),  # unknown asked step
    Case((), "a", "a", True),  # no declared order: only the recorded step itself
    Case((), "a", "b", False),
    Case((), None, "a", False),
]


@pytest.mark.parametrize("case", DONE_CASES, ids=lambda c: f"{c.recorded}-{c.step}-{len(c.steps)}")
async def test_ctx_done_semantics(sessionmaker: SessionMaker, clock: FakeClock, case: Case) -> None:
    got: list[bool] = []

    @job_handler(mutates_node=False, steps=case.steps)
    async def handler(ctx: JobContext) -> None:
        got.append(ctx.done(case.step))

    jid = await enq(sessionmaker)
    async with write_tx(sessionmaker) as s:
        job = await s.get(Job, jid)
        assert job is not None
        job.step = case.recorded
    await runner(sessionmaker, clock, {"node.check": handler}).step()
    assert got == [case.expect]


async def test_mark_never_moves_the_record_backwards(
    sessionmaker: SessionMaker, clock: FakeClock
) -> None:
    @job_handler(mutates_node=False, steps=("a", "b", "c"))
    async def handler(ctx: JobContext) -> None:
        await ctx.mark("c")
        await ctx.mark("a")

    jid = await enq(sessionmaker)
    await runner(sessionmaker, clock, {"node.check": handler}).step()
    assert (await get(sessionmaker, jid)).step == "c"


def test_job_handler_decorator() -> None:
    async def plain(ctx: JobContext) -> None: ...

    assert getattr(plain, "mutates_node", True) is True  # the safe default for undeclared handlers
    marked = job_handler(steps=("x", "y"))(plain)
    assert marked.mutates_node is True
    assert marked.steps == ("x", "y")
    with pytest.raises(ValueError, match=r".+"):
        job_handler(steps=("x", "x"))


async def test_undeclared_handlers_are_treated_as_mutating(
    sessionmaker: SessionMaker, clock: FakeClock
) -> None:
    async def plain(ctx: JobContext) -> None: ...

    await enq(sessionmaker)
    r = runner(sessionmaker, clock, {"node.check": plain})
    async with write_tx(sessionmaker) as s:
        await restore.enter_safe_mode(s, actor="cli", source="test", backup_taken_at=None, now=NOON)
    assert await r.step() is False


# ---------------------------------------------------------------------------
# gates
# ---------------------------------------------------------------------------


def two_handlers() -> tuple[dict[str, Any], list[str]]:
    ran: list[str] = []

    @job_handler(mutates_node=True)
    async def mutating(ctx: JobContext) -> None:
        ran.append(ctx.kind)

    @job_handler(mutates_node=False)
    async def reading(ctx: JobContext) -> None:
        ran.append(ctx.kind)

    return {"node.pause": mutating, "node.check": reading}, ran


async def drain(r: JobRunner) -> None:
    while await r.step():
        pass


async def test_safe_mode_blocks_mutating_handlers_only(
    sessionmaker: SessionMaker, clock: FakeClock
) -> None:
    handlers, ran = two_handlers()
    p = await enq(sessionmaker, "node.pause", node_id=1)
    c = await enq(sessionmaker, "node.check", node_id=2)
    async with write_tx(sessionmaker) as s:
        await restore.enter_safe_mode(s, actor="cli", source="test", backup_taken_at=None, now=NOON)
    r = runner(sessionmaker, clock, handlers)
    await drain(r)
    assert ran == ["node.check"]
    assert (await get(sessionmaker, p)).status == "queued"
    assert (await get(sessionmaker, p)).attempts == 0
    assert (await get(sessionmaker, c)).status == "succeeded"
    async with write_tx(sessionmaker) as s:
        await restore.leave_safe_mode(
            s, actor="cli", confirm_phrase=restore.CONFIRM_PHRASE, now=NOON
        )
    await drain(r)
    assert ran == ["node.check", "node.pause"]
    assert (await get(sessionmaker, p)).status == "succeeded"


async def test_global_pause_blocks_mutating_handlers(
    sessionmaker: SessionMaker, clock: FakeClock
) -> None:
    handlers, ran = two_handlers()
    await enq(sessionmaker, "node.pause", node_id=1)
    async with write_tx(sessionmaker) as s:
        await set_global_pause(s, True, actor="cli", now=NOON)
    r = runner(sessionmaker, clock, handlers)
    await drain(r)
    assert ran == []
    async with write_tx(sessionmaker) as s:
        await set_global_pause(s, False, actor="cli", now=NOON)
    await drain(r)
    assert ran == ["node.pause"]


@dataclass
class FakeVerdict:
    suspended: bool


class FakeRuntime:
    def __init__(self) -> None:
        self.suspended = True
        self.calls = 0

    async def clock_verdict(self, session: AsyncSession, now: int) -> FakeVerdict:
        self.calls += 1
        return FakeVerdict(self.suspended)


async def test_clock_guard_blocks_mutating_handlers(
    sessionmaker: SessionMaker, clock: FakeClock
) -> None:
    handlers, ran = two_handlers()
    await enq(sessionmaker, "node.pause", node_id=1)
    await enq(sessionmaker, "node.check", node_id=2)
    rt = FakeRuntime()
    r = runner(sessionmaker, clock, handlers, runtime=rt)
    await drain(r)
    assert ran == ["node.check"]
    assert rt.calls >= 1
    rt.suspended = False
    await drain(r)
    assert ran == ["node.check", "node.pause"]


async def test_window_blocks_mutating_kinds_in_the_runner(sessionmaker: SessionMaker) -> None:
    handlers, ran = two_handlers()
    await enq(sessionmaker, "node.pause", node_id=1)
    await enq(sessionmaker, "node.check", node_id=2)
    inside = FakeClock(int(datetime(2026, 3, 10, 23, 30, 0, tzinfo=MSK).timestamp()))
    r = runner(sessionmaker, inside, handlers)
    await drain(r)
    assert ran == ["node.check"]
    inside.set(int(datetime(2026, 3, 11, 0, 30, 1, tzinfo=MSK).timestamp()))
    await drain(r)
    assert ran == ["node.check", "node.pause"]


# ---------------------------------------------------------------------------
# kill -9, leases, concurrency
# ---------------------------------------------------------------------------


def flow(
    calls: list[str], stop_at: str | None = None, reached: asyncio.Event | None = None
) -> Callable[[JobContext], Awaitable[None]]:
    """A three-step flow that skips completed steps; blocks forever at ``stop_at``."""

    @job_handler(mutates_node=False, steps=("one", "two", "three"))
    async def handler(ctx: JobContext) -> None:
        for name in ("one", "two", "three"):
            if ctx.done(name):
                continue
            if name == stop_at:
                if reached is not None:
                    reached.set()
                await asyncio.Event().wait()  # killed here, before the step's effect
            calls.append(name)
            await ctx.mark(name)

    return handler


async def test_kill_9_resumes_from_the_recorded_step(
    sessionmaker: SessionMaker, clock: FakeClock
) -> None:
    jid = await enq(sessionmaker)
    calls1: list[str] = []
    reached = asyncio.Event()
    r1 = runner(
        sessionmaker,
        clock,
        {"node.check": flow(calls1, stop_at="two", reached=reached)},
        worker_id="w1",
    )
    t1 = asyncio.create_task(r1.step())
    await reached.wait()
    assert calls1 == ["one"]
    t1.cancel()  # kill -9: no cleanup, no row update
    with pytest.raises(asyncio.CancelledError):
        await t1
    job = await get(sessionmaker, jid)
    assert (job.status, job.step, job.attempts, job.locked_by) == ("running", "one", 1, "w1")
    assert job.locked_until is not None

    calls2: list[str] = []
    r2 = runner(sessionmaker, clock, {"node.check": flow(calls2)}, worker_id="w2")
    clock.set(job.locked_until - 1)
    assert await r2.step() is False  # the lease is still valid
    assert calls2 == []
    clock.set(job.locked_until)  # expired exactly now
    assert await r2.step() is True
    assert calls2 == ["two", "three"]  # "one" is not repeated
    job = await get(sessionmaker, jid)
    assert (job.status, job.step, job.attempts, job.locked_by) == ("succeeded", "three", 2, None)
    assert "recovered" in (job.log or "")


async def test_kill_9_on_the_last_attempt_fails_the_job(
    sessionmaker: SessionMaker, clock: FakeClock
) -> None:
    jid = await enq(sessionmaker, max_attempts=1)
    reached = asyncio.Event()
    r1 = runner(
        sessionmaker,
        clock,
        {"node.check": flow([], stop_at="one", reached=reached)},
        worker_id="w1",
    )
    t1 = asyncio.create_task(r1.step())
    await reached.wait()
    t1.cancel()
    with pytest.raises(asyncio.CancelledError):
        await t1
    clock.advance(LEASE)
    calls: list[str] = []
    assert (
        await runner(sessionmaker, clock, {"node.check": flow(calls)}, worker_id="w2").step()
        is False
    )
    job = await get(sessionmaker, jid)
    assert (job.status, calls) == ("failed", [])


async def test_cancelled_runner_leaves_the_row_untouched(
    sessionmaker: SessionMaker, clock: FakeClock
) -> None:
    jid = await enq(sessionmaker)
    reached = asyncio.Event()
    r = runner(sessionmaker, clock, {"node.check": flow([], stop_at="two", reached=reached)})
    t = asyncio.create_task(r.step())
    await reached.wait()
    before = await get(sessionmaker, jid)
    t.cancel()
    with pytest.raises(asyncio.CancelledError):
        await t
    after = await get(sessionmaker, jid)
    assert (
        after.status,
        after.last_error,
        after.finished_at,
        after.locked_until,
        after.attempts,
    ) == (before.status, None, None, before.locked_until, 1)


async def test_lease_renewal_keeps_a_long_handler_from_being_stolen(
    sessionmaker: SessionMaker, clock: FakeClock
) -> None:
    gate = asyncio.Event()
    started = asyncio.Event()
    calls: list[str] = []

    @job_handler(mutates_node=False)
    async def slow(ctx: JobContext) -> None:
        started.set()
        await gate.wait()
        calls.append("slow-done")

    jid = await enq(sessionmaker)
    ticker = Ticker()
    r1 = runner(sessionmaker, clock, {"node.check": slow}, worker_id="w1", ticker=ticker)
    t1 = asyncio.create_task(r1.step())
    await until(lambda: started.is_set())
    for _ in range(4):  # 4 x 50 s: far beyond the 60 s lease
        clock.advance(50)
        await ticker.tick()
        expected = int(clock.now()) + LEASE

        async def renewed(expected: int = expected) -> bool:
            return (await get(sessionmaker, jid)).locked_until == expected

        await until(renewed)
        other = runner(sessionmaker, clock, {"node.check": flow(calls)}, worker_id="w2")
        assert await other.step() is False  # not stolen
    gate.set()
    assert await t1 is True
    job = await get(sessionmaker, jid)
    assert (job.status, job.attempts, calls) == ("succeeded", 1, ["slow-done"])


async def test_a_stolen_job_stops_the_old_handler_and_writes_nothing(
    sessionmaker: SessionMaker, clock: FakeClock
) -> None:
    started = asyncio.Event()
    cancelled: list[bool] = []

    @job_handler(mutates_node=False)
    async def stuck(ctx: JobContext) -> None:
        started.set()
        try:
            await asyncio.Event().wait()
        except asyncio.CancelledError:
            cancelled.append(True)
            raise

    jid = await enq(sessionmaker)
    ticker = Ticker()
    r1 = runner(sessionmaker, clock, {"node.check": stuck}, worker_id="w1", ticker=ticker)
    t1 = asyncio.create_task(r1.step())
    await started.wait()
    clock.advance(LEASE + 1)  # no renewal tick happened: the lease ran out
    calls: list[str] = []
    assert (
        await runner(sessionmaker, clock, {"node.check": flow(calls)}, worker_id="w2").step()
        is True
    )
    assert (await get(sessionmaker, jid)).status == "succeeded"
    await ticker.tick()  # the old worker's renewal finally runs: it is told the job is not its own
    assert await asyncio.wait_for(t1, 5) is True
    assert cancelled == [True]
    job = await get(sessionmaker, jid)
    assert (job.status, job.attempts, job.last_error) == ("succeeded", 2, None)
    assert r1.last_result is not None
    assert r1.last_result.outcome == "lost"


async def test_cancelling_a_running_job_stops_its_handler(
    sessionmaker: SessionMaker, clock: FakeClock
) -> None:
    started = asyncio.Event()

    @job_handler(mutates_node=False)
    async def stuck(ctx: JobContext) -> None:
        started.set()
        await asyncio.Event().wait()

    jid = await enq(sessionmaker)
    ticker = Ticker()
    r = runner(sessionmaker, clock, {"node.check": stuck}, ticker=ticker)
    t = asyncio.create_task(r.step())
    await started.wait()
    async with write_tx(sessionmaker) as s:
        assert await jobs.cancel(s, jid, NOON + 1, actor="admin:1")
    await ticker.tick()
    assert await asyncio.wait_for(t, 5) is True
    job = await get(sessionmaker, jid)
    assert (job.status, job.last_error) == ("cancelled", None)
    assert r.last_result is not None
    assert r.last_result.outcome == "lost"


async def test_a_step_after_losing_the_lease_stops_the_handler(
    sessionmaker: SessionMaker, clock: FakeClock
) -> None:
    ran_after: list[str] = []

    @job_handler(mutates_node=False, steps=("a", "b"))
    async def handler(ctx: JobContext) -> None:
        async with write_tx(sessionmaker) as s:
            await jobs.cancel(s, ctx.job_id, NOON)
        await ctx.mark("a")
        ran_after.append("not reached")

    jid = await enq(sessionmaker)
    r = runner(sessionmaker, clock, {"node.check": handler})
    assert await r.step() is True
    assert ran_after == []
    assert (await get(sessionmaker, jid)).status == "cancelled"
    assert r.last_result is not None
    assert r.last_result.outcome == "lost"


async def test_two_runners_never_run_the_same_job(
    sessionmaker: SessionMaker, clock: FakeClock
) -> None:
    ids = [await enq(sessionmaker, node_id=i + 1) for i in range(40)]
    executed: list[tuple[str, int]] = []

    def make(worker: str) -> JobRunner:
        @job_handler(mutates_node=False)
        async def handler(ctx: JobContext) -> None:
            executed.append((worker, ctx.job_id))
            await asyncio.sleep(0)

        return runner(sessionmaker, clock, {"node.check": handler}, worker_id=worker)

    async def work(r: JobRunner) -> None:
        while await r.step():  # noqa: ASYNC110 - polling a database-backed queue
            await asyncio.sleep(0)

    await asyncio.gather(work(make("w1")), work(make("w2")))
    assert sorted(j for _, j in executed) == sorted(ids)
    assert len({w for w, _ in executed}) >= 1
    for jid in ids:
        assert (await get(sessionmaker, jid)).attempts == 1


async def test_one_job_per_node_while_two_runners_compete(
    sessionmaker: SessionMaker, clock: FakeClock
) -> None:
    for _ in range(6):
        await enq(sessionmaker, node_id=5)
    active = 0
    peak = 0

    def make(worker: str) -> JobRunner:
        @job_handler(mutates_node=False)
        async def handler(ctx: JobContext) -> None:
            nonlocal active, peak
            active += 1
            peak = max(peak, active)
            for _ in range(5):
                await asyncio.sleep(0)
            active -= 1

        return runner(sessionmaker, clock, {"node.check": handler}, worker_id=worker)

    async def work(r: JobRunner) -> None:
        for _ in range(40):
            await r.step()
            await asyncio.sleep(0)

    await asyncio.gather(work(make("w1")), work(make("w2")))
    assert peak == 1
    async with read_session(sessionmaker) as s:
        done = (await s.execute(select(Job.status))).scalars().all()
    assert done == ["succeeded"] * 6


# ---------------------------------------------------------------------------
# run(): the dispatcher
# ---------------------------------------------------------------------------


async def spin_wait(stop: asyncio.Event, timeout_s: float) -> bool:
    await asyncio.sleep(0)
    return stop.is_set()


async def test_run_dispatches_at_most_two_jobs_at_a_time(
    sessionmaker: SessionMaker, clock: FakeClock
) -> None:
    for i in range(3):
        await enq(sessionmaker, node_id=i + 1)
    gates = [asyncio.Event() for _ in range(3)]
    running: list[int] = []
    active = 0
    peak = 0

    @job_handler(mutates_node=False)
    async def handler(ctx: JobContext) -> None:
        nonlocal active, peak
        running.append(ctx.job_id)
        active += 1
        peak = max(peak, active)
        try:
            await gates[running.index(ctx.job_id)].wait()
        finally:
            active -= 1

    r = runner(sessionmaker, clock, {"node.check": handler}, wait=spin_wait)
    stop = asyncio.Event()
    task = asyncio.create_task(r.run(stop))
    await until(lambda: len(running) == 2)
    await asyncio.sleep(0.05)
    assert len(running) == 2  # the third waits for a free slot
    gates[0].set()
    await until(lambda: len(running) == 3)
    assert peak == 2
    for g in gates:
        g.set()

    async def all_done() -> bool:
        async with read_session(sessionmaker) as s:
            return (await s.execute(select(Job.status))).scalars().all() == ["succeeded"] * 3

    await until(all_done)
    stop.set()
    await task
    async with read_session(sessionmaker) as s:
        statuses = (await s.execute(select(Job.status))).scalars().all()
    assert statuses == ["succeeded"] * 3


async def test_run_shutdown_does_not_fail_running_jobs(
    sessionmaker: SessionMaker, clock: FakeClock
) -> None:
    jid = await enq(sessionmaker)
    started = asyncio.Event()

    @job_handler(mutates_node=False, steps=("one",))
    async def handler(ctx: JobContext) -> None:
        await ctx.mark("one")
        started.set()
        await asyncio.Event().wait()

    state = WorkerState()
    r = runner(sessionmaker, clock, {"node.check": handler}, wait=spin_wait, state=state)
    stop = asyncio.Event()
    task = asyncio.create_task(r.run(stop))
    await started.wait()
    stop.set()
    await task  # returns cleanly
    job = await get(sessionmaker, jid)
    assert (job.status, job.step, job.last_error, job.finished_at) == ("running", "one", None, None)
    assert state.heartbeats[LOOP_JOBS] == NOON
    # and the next worker start recovers it once the lease is gone
    clock.advance(LEASE)
    calls: list[str] = []
    assert (
        await runner(sessionmaker, clock, {"node.check": flow(calls)}, worker_id="w2").step()
        is True
    )
    assert calls == ["two", "three"]
    assert (await get(sessionmaker, jid)).status == "succeeded"


async def test_run_survives_a_crashing_dispatch(
    sessionmaker: SessionMaker, clock: FakeClock, monkeypatch: pytest.MonkeyPatch
) -> None:
    r = runner(sessionmaker, clock, ECHO_HANDLERS, wait=spin_wait)
    calls = 0

    async def boom() -> None:
        nonlocal calls
        calls += 1
        if calls == 1:
            raise RuntimeError(FAKE_SECRET)
        stop.set()

    monkeypatch.setattr(r, "_dispatch", boom)
    stop = asyncio.Event()
    await r.run(stop)
    assert calls == 2


def test_constructor_validation(sessionmaker: SessionMaker, clock: FakeClock) -> None:
    with pytest.raises(ValueError, match=r".+"):
        JobRunner(sessionmaker, clock, {}, "w1", lease_s=0)
    with pytest.raises(ValueError, match=r".+"):
        JobRunner(sessionmaker, clock, {}, "w1", max_concurrent=0)
    r = JobRunner(sessionmaker, clock, {}, "w1", lease_s=90)
    assert r.renew_every_s == 30
