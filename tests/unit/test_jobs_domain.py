"""The jobs engine (domain/jobs.py) on a real migrated SQLite database."""

from __future__ import annotations

import json
from datetime import datetime
from typing import Any

import pytest
from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from mtpanel.db.engine import write_tx
from mtpanel.db.enums import JobKind, JobStatus
from mtpanel.db.models import AuditLog, Job
from mtpanel.domain import jobs
from mtpanel.domain.errors import NotFound
from mtpanel.timeutil import MSK

FAKE_SECRET = "00112233445566778899aabbccddeeff"
NOON = int(datetime(2026, 3, 10, 12, 0, 0, tzinfo=MSK).timestamp())

Q, R, S, F, C = "queued", "running", "succeeded", "failed", "cancelled"
ALL = (Q, R, S, F, C)


def msk(h: int, m: int, s: int, day: int = 10) -> int:
    return int(datetime(2026, 3, day, h, m, s, tzinfo=MSK).timestamp())


async def mk(
    session: AsyncSession,
    *,
    status: str = Q,
    kind: str = "node.check",
    node_id: int | None = 1,
    payload: dict[str, Any] | None = None,
    run_after: int = NOON,
    attempts: int = 0,
    max_attempts: int = 3,
    locked_by: str | None = None,
    locked_until: int | None = None,
    step: str | None = None,
    dedup_key: str | None = None,
    log: str | None = None,
) -> int:
    job = Job(
        kind=kind,
        payload_json=json.dumps(payload or {}),
        dedup_key=dedup_key,
        node_id=node_id,
        status=status,
        step=step,
        run_after=run_after,
        attempts=attempts,
        max_attempts=max_attempts,
        locked_by=locked_by,
        locked_until=locked_until,
        log=log,
        created_at=NOON,
        created_by="cli",
    )
    session.add(job)
    await session.flush()
    return int(job.id)


async def status_of(session: AsyncSession, job_id: int) -> str:
    return str(
        await session.scalar(
            select(Job.status).where(Job.id == job_id).execution_options(populate_existing=True)
        )
    )


async def row(session: AsyncSession, job_id: int) -> Job:
    got = await session.scalar(
        select(Job).where(Job.id == job_id).execution_options(populate_existing=True)
    )
    assert got is not None
    return got


# ---------------------------------------------------------------------------
# Status machine
# ---------------------------------------------------------------------------

ALLOWED = {(Q, R), (Q, C), (R, S), (R, F), (R, Q), (R, C)}


@pytest.mark.parametrize("old", ALL)
@pytest.mark.parametrize("new", ALL)
def test_transition_table(old: str, new: str) -> None:
    assert jobs.can_transition(old, new) is ((old, new) in ALLOWED)


def test_terminal_statuses_have_no_exit() -> None:
    assert {s.value for s in JobStatus} == set(ALL)
    assert frozenset({S, F, C}) == jobs.TERMINAL_STATUSES
    for t in jobs.TERMINAL_STATUSES:
        assert not any(jobs.can_transition(t, n) for n in ALL)


OPS = ("claim", "heartbeat", "step", "succeed", "fail_retry", "fail_perm", "cancel", "recover")


async def apply_op(session: AsyncSession, op: str, jid: int, now: int) -> None:
    if op == "claim":
        await jobs.claim_next(session, "w1", now, 60)
    elif op == "heartbeat":
        await jobs.heartbeat(session, jid, "w1", now, 60)
    elif op == "step":
        await jobs.record_step(session, jid, "w1", "s1", now=now, lease_s=60)
    elif op == "succeed":
        await jobs.succeed(session, jid, "w1", now)
    elif op == "fail_retry":
        await jobs.fail(session, jid, "w1", now, "e", retryable=True)
    elif op == "fail_perm":
        await jobs.fail(session, jid, "w1", now, "e", retryable=False)
    elif op == "cancel":
        await jobs.cancel(session, jid, now)
    elif op == "recover":
        await jobs.recover_expired(session, now)


#: (operation, from status) -> resulting status; everything not listed leaves the status alone.
EXPECTED = {
    ("claim", Q): R,
    ("succeed", R): S,
    ("fail_retry", R): Q,
    ("fail_perm", R): F,
    ("cancel", Q): C,
    ("cancel", R): C,
    ("recover", R): Q,
}


@pytest.mark.parametrize("op", OPS)
@pytest.mark.parametrize("start", ALL)
async def test_every_operation_from_every_status(
    session: AsyncSession, op: str, start: str
) -> None:
    jid = await mk(
        session,
        status=start,
        attempts=1 if start == R else 0,
        locked_by="w1" if start == R else None,
        locked_until=NOON - 1 if start == R else None,  # expired: recover applies
    )
    await apply_op(session, op, jid, NOON)
    assert await status_of(session, jid) == EXPECTED.get((op, start), start)
    assert (op, start) not in EXPECTED or jobs.can_transition(start, EXPECTED[(op, start)])


async def test_foreign_worker_cannot_touch_a_running_job(session: AsyncSession) -> None:
    jid = await mk(session, status=R, attempts=1, locked_by="w1", locked_until=NOON + 60)
    assert not await jobs.heartbeat(session, jid, "w2", NOON, 60)
    assert not await jobs.record_step(session, jid, "w2", "s1", now=NOON, lease_s=60)
    assert not await jobs.succeed(session, jid, "w2", NOON)
    assert await jobs.fail(session, jid, "w2", NOON, "e", retryable=False) is None
    assert not await jobs.set_payload(session, jid, "w2", {})
    job = await row(session, jid)
    assert (job.status, job.locked_by, job.locked_until, job.step) == (R, "w1", NOON + 60, None)


# ---------------------------------------------------------------------------
# enqueue and dedup
# ---------------------------------------------------------------------------


async def enq(session: AsyncSession, kind: str = "node.check", **kw: Any) -> int:
    kw.setdefault("node_id", 7)
    kw.setdefault("dedup_key", None)
    kw.setdefault("created_by", "admin:1")
    kw.setdefault("now", NOON)
    return await jobs.enqueue(session, kind, kw.pop("payload", {}), **kw)


async def test_enqueue_stores_canonical_row_and_audit(session: AsyncSession) -> None:
    jid = await enq(
        session, "node.config", payload={"config_sha": "ab" * 32}, dedup_key="cfg:7", max_attempts=5
    )
    job = await row(session, jid)
    assert job.kind == "node.config"
    assert json.loads(job.payload_json) == {
        "config_sha": "ab" * 32,
        "emergency": False,
        "mirrors_changed": False,
    }
    assert (job.status, job.attempts, job.max_attempts) == (Q, 0, 5)
    assert (job.node_id, job.dedup_key, job.created_by, job.created_at) == (
        7,
        "cfg:7",
        "admin:1",
        NOON,
    )
    assert job.run_after == NOON  # default: now
    assert job.log is None
    assert job.locked_by is None
    assert job.step is None
    audit = (
        (await session.execute(select(AuditLog).where(AuditLog.action == "job.enqueue")))
        .scalars()
        .all()
    )
    assert [a.entity_id for a in audit] == [jid]
    assert audit[0].actor == "admin:1"


async def test_enqueue_run_after(session: AsyncSession) -> None:
    jid = await enq(session, run_after=NOON + 99)
    assert (await row(session, jid)).run_after == NOON + 99


async def test_dedup_returns_existing_active_job(session: AsyncSession) -> None:
    a = await enq(session, dedup_key="k1")
    b = await enq(session, dedup_key="k1")
    assert a == b
    assert await session.scalar(select(func.count()).select_from(Job)) == 1
    # a duplicate is not audited a second time
    assert await session.scalar(select(func.count()).select_from(AuditLog)) == 1


async def test_dedup_applies_while_running_not_after_finishing(session: AsyncSession) -> None:
    a = await enq(session, dedup_key="k1")
    claimed = await jobs.claim_next(session, "w1", NOON, 60)
    assert claimed is not None
    assert claimed.id == a
    assert await enq(session, dedup_key="k1") == a  # running is still active
    assert await jobs.succeed(session, a, "w1", NOON)
    b = await enq(session, dedup_key="k1")
    assert b != a  # a finished job frees its key


@pytest.mark.parametrize("final", [S, F, C])
async def test_dedup_key_is_free_after_each_terminal_status(
    session: AsyncSession, final: str
) -> None:
    a = await mk(session, status=final, dedup_key="k")
    assert await enq(session, dedup_key="k") != a


async def test_dedup_distinguishes_keys_and_none_never_dedups(session: AsyncSession) -> None:
    ids = {await enq(session, dedup_key="a"), await enq(session, dedup_key="b")}
    ids |= {await enq(session), await enq(session)}
    assert len(ids) == 4


async def test_enqueue_dedup_race_on_two_sessions(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    async def one() -> int:
        async with write_tx(sessionmaker) as s:
            return await enq(s, dedup_key="same")

    import asyncio

    got = await asyncio.gather(one(), one(), one())
    assert len(set(got)) == 1
    async with sessionmaker() as s:
        assert await s.scalar(select(func.count()).select_from(Job)) == 1


async def test_unique_index_decides_when_the_precheck_misses(session: AsyncSession) -> None:
    """The insert itself is guarded: a conflicting row that appears after the pre-check wins."""
    first = await mk(session, dedup_key="late")
    original = jobs._active_by_dedup
    calls = 0

    async def blind_once(s: AsyncSession, key: str) -> int | None:
        nonlocal calls
        calls += 1
        return None if calls == 1 else await original(s, key)

    jobs._active_by_dedup = blind_once  # type: ignore[assignment]
    try:
        assert await enq(session, dedup_key="late") == first
    finally:
        jobs._active_by_dedup = original  # type: ignore[assignment]
    assert calls == 2


@pytest.mark.parametrize(
    "kwargs",
    [
        {"kind": "node.explode"},
        {"kind": ""},
        {"kind": "node.check; DROP TABLE jobs"},
        {"node_id": None},  # node kind needs a node
        {"node_id": 0},
        {"node_id": -1},
        {"node_id": True},
        {"node_id": "7"},
        {"node_id": 2**63},
        {"kind": "release.fetch", "payload": {"version": "1.2.3"}, "node_id": 5},
        {"dedup_key": ""},
        {"dedup_key": "a b"},
        {"dedup_key": "x" * 129},
        {"dedup_key": "k\n"},
        {"created_by": ""},
        {"created_by": "Admin"},
        {"created_by": "admin:1; rm"},
        {"max_attempts": 0},
        {"max_attempts": 11},
        {"max_attempts": True},
        {"max_attempts": "3"},
        {"payload": {"surprise": 1}},
        {"payload": []},
    ],
)
async def test_enqueue_rejects_bad_arguments(session: AsyncSession, kwargs: dict[str, Any]) -> None:
    with pytest.raises(jobs.InvalidPayload):
        await enq(session, **kwargs)
    assert await session.scalar(select(func.count()).select_from(Job)) == 0


def test_release_fetch_has_no_node() -> None:
    assert not JobKind.RELEASE_FETCH.value.startswith("node.")


async def test_release_fetch_enqueues_without_node(session: AsyncSession) -> None:
    jid = await enq(session, "release.fetch", payload={"version": "3.5.11"}, node_id=None)
    assert (await row(session, jid)).node_id is None


async def test_max_attempts_bounds_inclusive(session: AsyncSession) -> None:
    assert await enq(session, max_attempts=1)
    assert await enq(session, max_attempts=10)


# ---------------------------------------------------------------------------
# claim_next
# ---------------------------------------------------------------------------


async def test_claim_sets_lease_attempts_and_started_at(session: AsyncSession) -> None:
    jid = await mk(session)
    got = await jobs.claim_next(session, "w1", NOON, 90)
    assert got is not None
    assert got.id == jid
    assert (got.status, got.locked_by, got.locked_until, got.attempts) == (R, "w1", NOON + 90, 1)
    assert got.started_at == NOON


async def test_claim_returns_none_when_nothing_is_ready(session: AsyncSession) -> None:
    assert await jobs.claim_next(session, "w1", NOON, 60) is None
    await mk(session, run_after=NOON + 1)
    assert await jobs.claim_next(session, "w1", NOON, 60) is None
    assert await jobs.claim_next(session, "w1", NOON + 1, 60) is not None  # exactly at run_after


async def test_started_at_survives_a_second_claim(session: AsyncSession) -> None:
    jid = await mk(session)
    await jobs.claim_next(session, "w1", NOON, 60)
    await jobs.fail(session, jid, "w1", NOON + 5, "e", retryable=True, backoff=0)
    again = await jobs.claim_next(session, "w2", NOON + 100, 60)
    assert again is not None
    assert again.started_at == NOON
    assert again.attempts == 2


async def test_claim_order_is_run_after_then_id(session: AsyncSession) -> None:
    late = await mk(session, run_after=NOON - 10, node_id=None)
    first = await mk(session, run_after=NOON - 50, node_id=None)
    tie_a = await mk(session, run_after=NOON - 10, node_id=None)
    order = []
    while (j := await jobs.claim_next(session, "w1", NOON, 60)) is not None:
        order.append(j.id)
    assert order == [first, late, tie_a]


async def test_thousand_queued_jobs_claim_in_order(session: AsyncSession) -> None:
    ids = [await mk(session, node_id=None, run_after=NOON - 5000 + i // 10) for i in range(1000)]
    got = []
    for _ in range(1000):
        j = await jobs.claim_next(session, "w1", NOON, 60)
        assert j is not None
        got.append(j.id)
    assert got == ids
    assert await jobs.claim_next(session, "w1", NOON, 60) is None


async def test_one_running_job_per_node(session: AsyncSession) -> None:
    a = await mk(session, node_id=1)
    b = await mk(session, node_id=1)
    c = await mk(session, node_id=2)
    d = await mk(session, node_id=None)
    e = await mk(session, node_id=None)
    got = [(await jobs.claim_next(session, "w1", NOON, 60)) for _ in range(5)]
    claimed = [j.id for j in got if j is not None]
    assert claimed == [a, c, d, e]  # b waits for a: skipped, not blocking the queue
    assert await status_of(session, b) == Q
    assert await jobs.succeed(session, a, "w1", NOON)
    nxt = await jobs.claim_next(session, "w1", NOON, 60)
    assert nxt is not None
    assert nxt.id == b


async def test_node_jobs_do_not_block_other_nodes_or_release_jobs(session: AsyncSession) -> None:
    await mk(session, status=R, node_id=1, locked_by="w9", locked_until=NOON + 60, attempts=1)
    other = await mk(session, node_id=2)
    got = await jobs.claim_next(session, "w1", NOON, 60)
    assert got is not None
    assert got.id == other


async def test_kinds_filter(session: AsyncSession) -> None:
    await mk(session, kind="node.install", node_id=1)
    chk = await mk(session, kind="node.check", node_id=2)
    got = await jobs.claim_next(session, "w1", NOON, 60, kinds={"node.check"})
    assert got is not None
    assert got.id == chk
    assert await jobs.claim_next(session, "w1", NOON, 60, kinds={"node.check"}) is None
    assert await jobs.claim_next(session, "w1", NOON, 60, kinds=set()) is None


@pytest.mark.parametrize("worker", ["", "w w", "w;x", "w" * 65])
async def test_claim_rejects_bad_worker_ids(session: AsyncSession, worker: str) -> None:
    with pytest.raises(ValueError, match=r".+"):
        await jobs.claim_next(session, worker, NOON, 60)


async def test_claim_rejects_non_positive_lease(session: AsyncSession) -> None:
    with pytest.raises(ValueError, match=r".+"):
        await jobs.claim_next(session, "w1", NOON, 0)


# ---------------------------------------------------------------------------
# The 23:30-00:30 MSK window
# ---------------------------------------------------------------------------

WINDOW_CASES = [
    (msk(23, 29, 59), False),
    (msk(23, 30, 0), True),
    (msk(23, 59, 59), True),
    (msk(0, 0, 0, day=11), True),
    (msk(0, 29, 59, day=11), True),
    (msk(0, 30, 0, day=11), True),  # both ends are blocked (documented choice)
    (msk(0, 30, 1, day=11), False),
    (msk(12, 0, 0), False),
    (msk(4, 0, 0), False),
]


@pytest.mark.parametrize(("ts", "inside"), WINDOW_CASES)
def test_in_expiry_window(ts: int, inside: bool) -> None:
    assert jobs.in_expiry_window(ts) is inside


@pytest.mark.parametrize(("ts", "inside"), WINDOW_CASES)
async def test_window_blocks_mutating_kinds_only(
    session: AsyncSession, ts: int, inside: bool
) -> None:
    mutating = [k for k in JobKind if k.value in jobs.WINDOW_BLOCKED_KINDS]
    for i, kind in enumerate(JobKind):
        await mk(
            session,
            kind=kind.value,
            node_id=None if kind is JobKind.RELEASE_FETCH else 100 + i,
            run_after=ts - 10,
        )
    claimed = set()
    while (j := await jobs.claim_next(session, "w1", ts, 60)) is not None:
        claimed.add(j.kind)
    read_only = {JobKind.NODE_CHECK.value, JobKind.RELEASE_FETCH.value}
    if inside:
        assert claimed == read_only
    else:
        assert claimed == {k.value for k in JobKind}
    assert {k.value for k in mutating} == {k.value for k in JobKind} - read_only


def test_blocked_kind_set_is_exactly_the_node_changing_kinds() -> None:
    assert {
        "node.install",
        "node.upgrade",
        "node.config",
        "node.firewall",
        "node.pause",
        "node.resume",
        "node.remove",
        "node.rotate_auth",
    } == jobs.WINDOW_BLOCKED_KINDS


async def test_window_skips_but_does_not_fail_and_resumes_after(session: AsyncSession) -> None:
    jid = await mk(
        session, kind="node.upgrade", run_after=msk(23, 0, 0), payload={"to_version": "1.2.3"}
    )
    inside = msk(23, 45, 0)
    assert await jobs.claim_next(session, "w1", inside, 60) is None
    job = await row(session, jid)
    assert (job.status, job.attempts, job.last_error) == (Q, 0, None)
    after = await jobs.claim_next(session, "w1", msk(0, 30, 1, day=11), 60)
    assert after is not None
    assert after.id == jid


async def test_window_does_not_hold_back_jobs_behind_it(session: AsyncSession) -> None:
    await mk(session, kind="node.install", node_id=1, run_after=NOON - 100)
    chk = await mk(session, kind="node.check", node_id=2, run_after=NOON)
    got = await jobs.claim_next(session, "w1", msk(23, 40, 0), 60)
    assert got is not None
    assert got.id == chk


async def test_emergency_payload_is_exempt_from_the_window(session: AsyncSession) -> None:
    normal = await mk(session, kind="node.pause", node_id=1, payload={"emergency": False})
    urgent = await mk(
        session, kind="node.pause", node_id=2, payload={"emergency": True}, run_after=NOON + 5
    )
    ts = msk(23, 50, 0)
    got = await jobs.claim_next(session, "w1", ts, 60)
    assert got is not None
    assert got.id == urgent
    assert await jobs.claim_next(session, "w1", ts, 60) is None
    assert await status_of(session, normal) == Q


@pytest.mark.parametrize(
    "payload_json",
    ["not json", "[]", "null", '{"emergency": "yes"}', '{"emergency": 2}', '{"emergency": null}'],
)
async def test_garbage_payload_never_grants_the_exemption_nor_breaks_claiming(
    session: AsyncSession, payload_json: str
) -> None:
    jid = await mk(session, kind="node.pause", node_id=1)
    await session.execute(update(Job).where(Job.id == jid).values(payload_json=payload_json))
    other = await mk(session, kind="node.check", node_id=2)
    got = await jobs.claim_next(session, "w1", msk(23, 50, 0), 60)
    assert got is not None
    assert got.id == other
    assert await status_of(session, jid) == Q


# ---------------------------------------------------------------------------
# heartbeat, steps, payload
# ---------------------------------------------------------------------------


async def test_heartbeat_extends_the_lease_and_is_owner_only(session: AsyncSession) -> None:
    jid = await mk(session)
    await jobs.claim_next(session, "w1", NOON, 60)
    assert await jobs.heartbeat(session, jid, "w1", NOON + 40, 60)
    assert (await row(session, jid)).locked_until == NOON + 100
    assert not await jobs.heartbeat(session, jid + 999, "w1", NOON, 60)
    assert await jobs.succeed(session, jid, "w1", NOON + 50)
    assert not await jobs.heartbeat(session, jid, "w1", NOON + 60, 60)


async def test_heartbeat_after_lease_expiry_still_works_until_recovered(
    session: AsyncSession,
) -> None:
    jid = await mk(session)
    await jobs.claim_next(session, "w1", NOON, 60)
    assert await jobs.heartbeat(session, jid, "w1", NOON + 61, 60)  # nobody recovered it yet
    await jobs.recover_expired(session, NOON + 200)
    assert not await jobs.heartbeat(session, jid, "w1", NOON + 201, 60)


async def test_record_step_keeps_the_last_step_and_renews(session: AsyncSession) -> None:
    jid = await mk(session)
    await jobs.claim_next(session, "w1", NOON, 60)
    assert await jobs.record_step(session, jid, "w1", "put-binary", now=NOON + 10, lease_s=60)
    assert await jobs.record_step(session, jid, "w1", "put-config", now=NOON + 20, lease_s=60)
    job = await row(session, jid)
    assert (job.step, job.locked_until) == ("put-config", NOON + 80)


@pytest.mark.parametrize("step", ["", "Put", "a b", "x;y", "-a", "a" * 65, "шаг", "a\n"])
async def test_record_step_rejects_bad_names(session: AsyncSession, step: str) -> None:
    jid = await mk(session)
    await jobs.claim_next(session, "w1", NOON, 60)
    with pytest.raises(jobs.InvalidPayload):
        await jobs.record_step(session, jid, "w1", step, now=NOON, lease_s=60)


async def test_set_payload_merges_and_revalidates(session: AsyncSession) -> None:
    jid = await enq(session, "node.install", payload={"enable_users": True})
    await jobs.claim_next(session, "w1", NOON, 60)
    assert await jobs.set_payload(session, jid, "w1", {"snapshot_revs": {"5": 3, "9": 1}})
    stored = json.loads((await row(session, jid)).payload_json)
    assert stored["snapshot_revs"] == {"5": 3, "9": 1}
    assert stored["enable_users"] is True
    with pytest.raises(jobs.InvalidPayload):
        await jobs.set_payload(session, jid, "w1", {"snapshot_revs": {"x": 1}})
    with pytest.raises(jobs.InvalidPayload):
        await jobs.set_payload(session, jid, "w1", {"extra": 1})
    assert json.loads((await row(session, jid)).payload_json) == stored


# ---------------------------------------------------------------------------
# fail and backoff
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("attempts", "delay"),
    [
        (0, 30),
        (1, 30),
        (2, 60),
        (3, 120),
        (4, 240),
        (5, 480),
        (6, 960),
        (7, 1800),
        (8, 1800),
        (16, 1800),
        (17, 1800),
        (10**9, 1800),
    ],
)
def test_backoff_schedule(attempts: int, delay: int) -> None:
    assert jobs.backoff_delay(attempts) == delay


async def test_retryable_failure_requeues_with_exponential_backoff(session: AsyncSession) -> None:
    jid = await mk(session, max_attempts=4)
    seen = []
    t = NOON
    for _ in range(3):
        j = await jobs.claim_next(session, "w1", t, 60)
        assert j is not None
        assert await jobs.fail(session, jid, "w1", t, "boom", retryable=True) is JobStatus.QUEUED
        job = await row(session, jid)
        seen.append(job.run_after - t)
        assert (job.locked_by, job.locked_until, job.last_error) == (None, None, "boom")
        assert await jobs.claim_next(session, "w1", job.run_after - 1, 60) is None
        t = job.run_after
    assert seen == [30, 60, 120]


async def test_attempts_exhaustion_is_terminal(session: AsyncSession) -> None:
    jid = await mk(session, max_attempts=2)
    await jobs.claim_next(session, "w1", NOON, 60)
    assert await jobs.fail(session, jid, "w1", NOON, "e1", retryable=True) is JobStatus.QUEUED
    await jobs.claim_next(session, "w1", NOON + 30, 60)
    assert await jobs.fail(session, jid, "w1", NOON + 30, "e2", retryable=True) is JobStatus.FAILED
    job = await row(session, jid)
    assert (job.status, job.attempts, job.finished_at, job.last_error) == (F, 2, NOON + 30, "e2")
    assert await jobs.claim_next(session, "w1", NOON + 99999, 60) is None


async def test_max_attempts_one_never_retries(session: AsyncSession) -> None:
    jid = await mk(session, max_attempts=1)
    await jobs.claim_next(session, "w1", NOON, 60)
    assert await jobs.fail(session, jid, "w1", NOON, "e", retryable=True) is JobStatus.FAILED


async def test_non_retryable_is_terminal_with_attempts_left(session: AsyncSession) -> None:
    jid = await mk(session, max_attempts=5)
    await jobs.claim_next(session, "w1", NOON, 60)
    assert await jobs.fail(session, jid, "w1", NOON, "bad", retryable=False) is JobStatus.FAILED
    assert (await row(session, jid)).finished_at == NOON


async def test_explicit_backoff_overrides_the_schedule(session: AsyncSession) -> None:
    jid = await mk(session)
    await jobs.claim_next(session, "w1", NOON, 60)
    await jobs.fail(session, jid, "w1", NOON, "e", retryable=True, backoff=7)
    assert (await row(session, jid)).run_after == NOON + 7


async def test_negative_backoff_is_clamped(session: AsyncSession) -> None:
    jid = await mk(session)
    await jobs.claim_next(session, "w1", NOON, 60)
    await jobs.fail(session, jid, "w1", NOON, "e", retryable=True, backoff=-50)
    assert (await row(session, jid)).run_after == NOON


async def test_last_error_is_redacted_and_bounded(session: AsyncSession) -> None:
    jid = await mk(session, max_attempts=1)
    await jobs.claim_next(session, "w1", NOON, 60)
    await jobs.fail(session, jid, "w1", NOON, f"bad {FAKE_SECRET} " + "x" * 5000, retryable=False)
    err = (await row(session, jid)).last_error or ""
    assert FAKE_SECRET not in err
    assert len(err) == 1000


async def test_succeed_clears_the_lock_and_error(session: AsyncSession) -> None:
    jid = await mk(session)
    await jobs.claim_next(session, "w1", NOON, 60)
    await jobs.fail(session, jid, "w1", NOON, "first", retryable=True, backoff=0)
    await jobs.claim_next(session, "w1", NOON, 60)
    assert await jobs.succeed(session, jid, "w1", NOON + 9)
    job = await row(session, jid)
    assert (job.status, job.locked_by, job.locked_until, job.last_error, job.finished_at) == (
        S,
        None,
        None,
        None,
        NOON + 9,
    )


# ---------------------------------------------------------------------------
# cancel
# ---------------------------------------------------------------------------


async def test_cancel_queued_and_running(session: AsyncSession) -> None:
    q = await mk(session, node_id=1)
    r = await mk(session, status=R, node_id=2, locked_by="w1", locked_until=NOON + 60, attempts=1)
    assert await jobs.cancel(session, q, NOON + 1, actor="admin:1")
    assert await jobs.cancel(session, r, NOON + 2, actor="admin:1")
    for jid, ts in ((q, NOON + 1), (r, NOON + 2)):
        job = await row(session, jid)
        assert (job.status, job.finished_at, job.locked_by, job.locked_until) == (C, ts, None, None)
    # the owner of the cancelled running job loses its lease
    assert not await jobs.heartbeat(session, r, "w1", NOON + 3, 60)
    assert not await jobs.succeed(session, r, "w1", NOON + 3)
    n = await session.scalar(
        select(func.count()).select_from(AuditLog).where(AuditLog.action == "job.cancel")
    )
    assert n == 2


@pytest.mark.parametrize("final", [S, F, C])
async def test_cancel_terminal_is_refused_and_unaudited(session: AsyncSession, final: str) -> None:
    jid = await mk(session, status=final)
    assert not await jobs.cancel(session, jid, NOON)
    assert await status_of(session, jid) == final
    assert await session.scalar(select(func.count()).select_from(AuditLog)) == 0


async def test_cancel_missing_job_and_bad_actor(session: AsyncSession) -> None:
    assert not await jobs.cancel(session, 12345, NOON)
    with pytest.raises(jobs.InvalidPayload):
        await jobs.cancel(session, 1, NOON, actor="Bad Actor")


async def test_cancelled_job_frees_its_dedup_key_and_node(session: AsyncSession) -> None:
    a = await enq(session, dedup_key="k", node_id=3)
    await jobs.cancel(session, a, NOON)
    b = await enq(session, dedup_key="k", node_id=3)
    assert b != a
    got = await jobs.claim_next(session, "w1", NOON, 60)
    assert got is not None
    assert got.id == b


# ---------------------------------------------------------------------------
# recover_expired
# ---------------------------------------------------------------------------


async def test_recover_requeues_expired_and_keeps_the_step(session: AsyncSession) -> None:
    jid = await mk(
        session, status=R, attempts=1, locked_by="dead", locked_until=NOON, step="put-config"
    )
    report = await jobs.recover_expired(session, NOON)  # expired exactly at locked_until
    assert report.requeued == (jid,)
    assert report.failed == ()
    job = await row(session, jid)
    assert (job.status, job.step, job.locked_by, job.locked_until, job.run_after) == (
        Q,
        "put-config",
        None,
        None,
        NOON,
    )
    assert job.attempts == 1  # the claim already counted the run that died
    assert "lease expired" in (job.last_error or "")
    assert "recovered" in (job.log or "")
    again = await jobs.claim_next(session, "w2", NOON, 60)
    assert again is not None
    assert again.attempts == 2
    assert again.step == "put-config"


async def test_recover_leaves_live_leases_alone(session: AsyncSession) -> None:
    jid = await mk(session, status=R, attempts=1, locked_by="w1", locked_until=NOON + 1)
    report = await jobs.recover_expired(session, NOON)
    assert report == jobs.RecoveryReport()
    assert await status_of(session, jid) == R


async def test_recover_handles_a_missing_lease(session: AsyncSession) -> None:
    jid = await mk(session, status=R, attempts=1, locked_by="w1", locked_until=None)
    assert (await jobs.recover_expired(session, NOON)).requeued == (jid,)


async def test_recover_fails_when_attempts_are_exhausted(session: AsyncSession) -> None:
    ok = await mk(
        session,
        status=R,
        attempts=2,
        max_attempts=3,
        locked_by="x",
        locked_until=NOON - 1,
        node_id=1,
    )
    dead = await mk(
        session,
        status=R,
        attempts=3,
        max_attempts=3,
        locked_by="x",
        locked_until=NOON - 1,
        node_id=2,
    )
    report = await jobs.recover_expired(session, NOON)
    assert report.requeued == (ok,)
    assert report.failed == (dead,)
    job = await row(session, dead)
    assert (job.status, job.finished_at) == (F, NOON)
    assert "no attempts" in (job.last_error or "")


async def test_recover_ignores_queued_and_terminal_rows(session: AsyncSession) -> None:
    ids = [
        await mk(session, status=s, locked_until=NOON - 100, node_id=i)
        for i, s in enumerate((Q, S, F, C))
    ]
    assert await jobs.recover_expired(session, NOON) == jobs.RecoveryReport()
    assert [await status_of(session, i) for i in ids] == [Q, S, F, C]


# ---------------------------------------------------------------------------
# log
# ---------------------------------------------------------------------------


async def test_log_cap_is_exactly_256_kib_oldest_dropped(session: AsyncSession) -> None:
    assert jobs.LOG_CAP_BYTES == 262144
    jid = await mk(session)
    line = "L" * 1023  # +1 newline = 1024 bytes per entry
    for i in range(300):
        await jobs.append_log(session, jid, f"{i:04d}" + line[4:])
    log = (await row(session, jid)).log or ""
    raw = log.encode()
    assert len(raw) == 262144
    assert log.endswith("0299" + line[4:])  # the newest line is intact
    assert "0000L" not in log
    assert "0043L" not in log
    assert log.count("\n") >= 255


async def test_log_below_the_cap_is_kept_whole_and_joined_by_newlines(
    session: AsyncSession,
) -> None:
    jid = await mk(session)
    await jobs.append_log(session, jid, "one")
    await jobs.append_log(session, jid, "two")
    assert (await row(session, jid)).log == "one\ntwo"


async def test_one_oversized_line_keeps_its_tail(session: AsyncSession) -> None:
    jid = await mk(session)
    await jobs.append_log(session, jid, "ab " * 100_000 + "END")
    log = (await row(session, jid)).log or ""
    assert len(log.encode()) == 262144
    assert log.endswith("END")


async def test_cap_counts_bytes_not_characters_and_never_splits_a_character(
    session: AsyncSession,
) -> None:
    jid = await mk(session)
    await jobs.append_log(session, jid, "я я" * 70_000)  # 400000 bytes
    log = (await row(session, jid)).log or ""
    raw = log.encode()
    assert len(raw) <= 262144
    assert len(raw) >= 262144 - 3
    assert set(log) <= {"я", " "}


async def test_log_lines_are_redacted_before_storage(session: AsyncSession) -> None:
    jid = await mk(session)
    link = f"tg://proxy?server=1.2.3.4&port=443&secret=ee{FAKE_SECRET}7777"
    for line in (
        f"user secret {FAKE_SECRET}",
        link,
        'api_auth = "tok-FAKE-1234567890"',
        "Authorization: Bearer abcdef0123456789",
        "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAAfake\n-----END OPENSSH PRIVATE KEY-----",
    ):
        await jobs.append_log(session, jid, line, now=NOON)
    log = (await row(session, jid)).log or ""
    for needle in (FAKE_SECRET, "tok-FAKE", "abcdef0123456789", "AAAAfake"):
        assert needle not in log
    assert "[REDACTED]" in log


async def test_log_timestamp_prefix_is_msk(session: AsyncSession) -> None:
    jid = await mk(session)
    await jobs.append_log(session, jid, "hello", now=NOON)
    assert (await row(session, jid)).log == "2026-03-10 12:00:00 hello"


async def test_append_log_on_a_missing_job(session: AsyncSession) -> None:
    assert not await jobs.append_log(session, 4242, "x")


# ---------------------------------------------------------------------------
# list/get
# ---------------------------------------------------------------------------


async def test_list_filters_pagination_and_clamping(session: AsyncSession) -> None:
    ids = []
    for i in range(7):
        ids.append(
            await mk(
                session,
                status=[Q, S][i % 2],
                kind="node.check" if i < 4 else "node.pause",
                node_id=1 + i % 2,
            )
        )
    page = await jobs.list_jobs(session, limit=3)
    assert [v.id for v in page.items] == ids[::-1][:3]
    assert page.total == 7
    page2 = await jobs.list_jobs(session, limit=3, offset=3)
    assert [v.id for v in page2.items] == ids[::-1][3:6]
    assert (await jobs.list_jobs(session, status=S)).total == 3
    assert (await jobs.list_jobs(session, kind="node.pause")).total == 3
    assert (await jobs.list_jobs(session, node_id=1)).total == 4
    assert (await jobs.list_jobs(session, status=Q, kind="node.check", node_id=1)).total == 2
    assert (await jobs.list_jobs(session, status="nope")).items == ()
    clamped = await jobs.list_jobs(session, limit=10_000, offset=-5)
    assert (clamped.limit, clamped.offset) == (200, 0)
    assert (await jobs.list_jobs(session, limit=0)).limit == 1


async def test_list_rows_carry_no_log(session: AsyncSession) -> None:
    await mk(session, log="secret-looking line")
    (view,) = (await jobs.list_jobs(session)).items
    assert not hasattr(view, "log")
    assert not hasattr(view, "payload_json")


async def test_get_job_returns_the_redacted_log_tail(session: AsyncSession) -> None:
    raw_log = "\n".join([f"line{i} " + "x" * 100 for i in range(500)] + [f"secret {FAKE_SECRET}"])
    jid = await mk(session, log=raw_log, payload={"emergency": True}, kind="node.pause")
    detail = await jobs.get_job(session, jid, log_tail_bytes=1000)
    assert FAKE_SECRET not in detail.log_tail
    assert "[REDACTED]" in detail.log_tail
    assert detail.log_truncated
    assert len(detail.log_tail) <= 1000 + 20
    assert "line0 " not in detail.log_tail
    assert detail.payload == {"emergency": True}
    assert detail.job.id == jid
    full = await jobs.get_job(session, jid, log_tail_bytes=10**9)
    assert full.log_tail.startswith("line0 ")
    assert not full.log_truncated
    none = await jobs.get_job(session, jid, log_tail_bytes=0)
    assert none.log_tail == ""
    assert none.log_truncated


async def test_get_job_without_a_log_and_missing(session: AsyncSession) -> None:
    jid = await mk(session)
    detail = await jobs.get_job(session, jid)
    assert (detail.log_tail, detail.log_truncated) == ("", False)
    with pytest.raises(NotFound):
        await jobs.get_job(session, 999_999)


async def test_job_view_redacts_a_stored_last_error(session: AsyncSession) -> None:
    jid = await mk(session)
    await session.execute(update(Job).where(Job.id == jid).values(last_error=f"x {FAKE_SECRET}"))
    (view,) = (await jobs.list_jobs(session)).items
    assert FAKE_SECRET not in (view.last_error or "")
