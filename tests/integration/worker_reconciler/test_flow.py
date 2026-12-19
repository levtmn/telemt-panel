"""Acceptance flows: 10 s propagation, catch-up, loop, drift, concurrency, scale, secrets."""

from __future__ import annotations

import asyncio
import logging
import time
from datetime import date
from pathlib import Path
from typing import Any

import httpx
import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st
from sqlalchemy import text

from mtpanel.db.engine import in_write_tx, write_tx
from mtpanel.domain.diff import Request, mutation_to_request  # noqa: F401
from mtpanel.timeutil import expiry_ts
from mtpanel.worker.poller import FullPoller
from mtpanel.worker.reconciler import LOOP_RECONCILER
from tests.integration.worker_reconciler.conftest import T0, World, scratch_world, secret_of
from tests.unit.test_worker_runtime_support import SimTime

FUTURE = date(2026, 6, 30)
LATER = date(2026, 12, 31)


# -- the loop under virtual time ------------------------------------------------------


async def test_changes_reach_all_nodes_within_ten_seconds_under_the_loop(world: World) -> None:
    await world.add_node("alpha")
    await world.add_node("beta")
    await world.add_probe(on_nodes=True)
    sim = SimTime(world.clock)
    rec = world.make_reconciler(wait=sim.wait)
    stop = asyncio.Event()
    task = asyncio.create_task(rec.run_forever(stop))
    try:
        await sim.until_sleeping(1)
        steps: list[tuple[str, Any]] = [
            ("create", lambda: world.create_user("alice", expires_on=FUTURE)),
            ("renew", lambda: world.set_expiry("alice", LATER)),
            ("disable", lambda: world.set_status("alice", "disabled")),
            ("enable", lambda: world.set_status("alice", "active")),
            ("rotate", lambda: world.rotate("alice", "ab" * 16)),
            ("delete", lambda: world.delete_user("alice")),
        ]
        for name, act in steps:
            await act()
            started = world.clock.now()
            for _ in range(10):
                if not await world.dirty():
                    break
                await sim.advance(1)
            assert await world.dirty() == [], name
            assert world.clock.now() - started <= 10, name
        assert "alice" not in world.usernames_on("alpha")
        assert LOOP_RECONCILER in world.state.heartbeats
    finally:
        stop.set()
        await asyncio.wait_for(task, 10)


async def test_the_loop_survives_a_failing_pass(
    world: World, caplog: pytest.LogCaptureFixture
) -> None:
    await world.add_node("alpha")
    sim = SimTime(world.clock)
    rec = world.make_reconciler(wait=sim.wait)

    async def boom(now: int | None = None) -> Any:
        raise RuntimeError(f"boom {'a' * 32}")

    rec.run_pass = boom  # type: ignore[method-assign]
    stop = asyncio.Event()
    task = asyncio.create_task(rec.run_forever(stop))
    await sim.until_sleeping(1)
    await sim.advance(6)
    assert rec.pass_errors >= 3
    assert LOOP_RECONCILER not in world.state.heartbeats  # a failing loop goes stale
    assert "a" * 32 not in caplog.text
    stop.set()
    await asyncio.wait_for(task, 5)


# -- a node that is down for 30 minutes ----------------------------------------------


async def test_a_node_down_for_thirty_minutes_catches_up_with_one_mutation_per_user(
    world: World,
) -> None:
    await world.add_node("alpha")
    await world.add_node("beta")
    await world.add_probe()
    await world.create_users(5, expires_on=FUTURE)
    await world.settle()
    handle = world.nodes["alpha"].failures.down()
    await world.set_expiry("u0000", LATER)  # renewal ...
    await world.set_status("u0000", "disabled")  # ... cancellation ...
    await world.set_status("u0000", "active")  # ... renewal again
    await world.delete_user("u0001")
    await world.create_user("late", expires_on=FUTURE)
    await world.rotate("u0002", "cd" * 16)
    for _ in range(30):  # 30 minutes
        world.clock.advance(60)
        await world.run_pass()
    assert len(await world.dirty()) >= 3
    handle.remove()
    world.clock.advance(600)  # the longest hold
    world.nodes["alpha"].requests.clear()
    reports = await world.settle()
    assert await world.dirty() == []
    assert len(reports) <= 6
    u0 = [m for m in world.mutations("alpha") if m[1] == "/v1/users/u0000"]
    assert u0 == [("PATCH", "/v1/users/u0000")]  # the chain collapsed into one call
    assert "u0001" not in world.usernames_on("alpha")
    assert "late" in world.usernames_on("alpha")
    assert world.nodes["alpha"].state.secret_of("u0002") == "cd" * 16


# -- drift ------------------------------------------------------------------------------


async def test_drift_is_repaired_and_unknown_users_are_left_alone(world: World) -> None:
    await world.add_node("alpha")
    await world.add_probe()
    await world.create_user("alice", expires_on=FUTURE)
    await world.settle()
    world.clock.advance(60)
    world.nodes["alpha"].state.edit_user("alice", enabled=False)
    world.put_on_node("alpha", "stranger", secret="d" * 32)
    await FullPoller(world.sm, world.pool, world.state, world.clock).run_round()
    report = await world.run_pass()
    assert report.drift is not None
    assert report.drift.total == 1
    assert "node.drift" in await world.audit_actions()
    await world.settle()
    assert world.user_on("alpha", "alice")["enabled"] is True
    assert "stranger" in world.usernames_on("alpha")


async def test_a_cut_by_the_nodes_expire_sweep_is_not_drift(world: World) -> None:
    await world.add_node("alpha")
    await world.add_probe()
    await world.create_user("alice", expires_on=FUTURE)
    await world.settle()
    world.clock.set(expiry_ts(FUTURE) + 30)
    world.nodes["alpha"].state.edit_user("alice", enabled=False)  # the local sweep
    await FullPoller(world.sm, world.pool, world.state, world.clock).run_round()
    report = await world.run_pass()
    assert report.drift is not None
    assert report.drift.total == 0


# -- concurrency ---------------------------------------------------------------------------


async def test_overlapping_passes_never_send_the_same_pair_twice(world: World) -> None:
    await world.add_node("alpha")
    await world.add_node("beta")
    await world.add_probe()
    await world.create_users(10, expires_on=FUTURE)
    reports = await asyncio.gather(*(world.run_pass() for _ in range(3)))
    for node in ("alpha", "beta"):
        posts = [r.json["username"] for r in world.nodes[node].requests if r.method == "POST"]
        assert len(posts) == len(set(posts)) == 10
    assert sum(r.mutations for r in reports) == 20
    assert await world.dirty() == []
    assert world.reconciler.inflight == frozenset()


async def test_one_node_is_serial_and_nodes_run_in_parallel(world: World) -> None:
    await world.add_node("alpha")
    await world.add_node("beta")
    await world.add_probe()
    await world.create_users(6, expires_on=FUTURE)
    active: dict[str, int] = {"alpha": 0, "beta": 0}
    peak: dict[str, int] = {"alpha": 0, "beta": 0}
    both = 0
    for name in ("alpha", "beta"):
        node = world.nodes[name]
        original = node.transport.handle_async_request

        async def slow(request: httpx.Request, name: str = name, original: Any = original) -> Any:
            nonlocal both
            active[name] += 1
            peak[name] = max(peak[name], active[name])
            both = max(both, sum(active.values()))
            await asyncio.sleep(0.005)
            try:
                return await original(request)
            finally:
                active[name] -= 1

        node.transport.handle_async_request = slow  # type: ignore[method-assign]
    await world.run_pass()
    assert peak == {"alpha": 1, "beta": 1}
    assert both == 2


async def test_no_network_call_happens_inside_a_write_transaction(world: World) -> None:
    await world.add_node("alpha")
    await world.add_probe()
    await world.create_users(4, expires_on=FUTURE)
    inside = 0
    node = world.nodes["alpha"]
    original = node.transport.handle_async_request

    async def watch(request: httpx.Request) -> Any:
        nonlocal inside
        inside += in_write_tx()
        return await original(request)

    node.transport.handle_async_request = watch  # type: ignore[method-assign]
    await world.settle()
    assert inside == 0
    assert len(node.requests) > 0


async def test_cancelling_a_pass_releases_the_in_flight_state(world: World) -> None:
    await world.add_node("alpha")
    await world.add_probe()
    await world.create_users(3)
    node = world.nodes["alpha"]
    original = node.transport.handle_async_request

    async def stuck(request: httpx.Request) -> Any:
        await asyncio.sleep(30)
        return await original(request)

    node.transport.handle_async_request = stuck  # type: ignore[method-assign]
    task = asyncio.create_task(world.run_pass())
    await asyncio.sleep(0.05)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert world.reconciler.inflight == frozenset()
    node.transport.handle_async_request = original  # type: ignore[method-assign]
    await world.settle()
    assert await world.dirty() == []


# -- scale ---------------------------------------------------------------------------------


async def test_a_thousand_users_on_two_nodes_sync_in_bounded_time(world: World) -> None:
    await world.add_node("alpha")
    await world.add_node("beta")
    await world.add_probe()
    async with write_tx(world.sm) as session:
        from mtpanel.db.models import NodeUserState, Plan, User

        plan = Plan(code="p", name="p", kind="paid", devices=2, created_at=T0, updated_at=T0)
        session.add(plan)
        await session.flush()
        session.add_all(
            User(
                username=f"b{i:04d}",
                display_name="b",
                status="active",
                plan_id=plan.id,
                secret=secret_of(10_000 + i),
                expires_at=expiry_ts(date(2027, 1, 1)),
                created_at=T0,
                updated_at=T0,
            )
            for i in range(1000)
        )
        await session.flush()
        ids = [
            r[0]
            for r in (
                await session.execute(text("SELECT id FROM users WHERE username LIKE 'b%'"))
            ).all()
        ]
        for node_id in world.node_ids.values():
            session.add_all(NodeUserState(node_id=node_id, user_id=i, applied_rev=0) for i in ids)
    started = time.monotonic()
    reports = await world.settle(max_passes=40)
    assert time.monotonic() - started < 60
    assert await world.dirty() == []
    assert len(reports) <= 14  # 2000 pairs, 200 per pass (+ the final empty one)
    assert world.clock.now() - T0 <= 2 * 13
    assert len(world.usernames_on("alpha")) == 1001


async def test_three_hundred_cuts_on_three_nodes_finish_quickly(world: World) -> None:
    for name in ("a", "b", "c"):
        await world.add_node(name)
    await world.add_probe()
    await world.create_users(300, expires_on=date(2027, 1, 1))
    await world.settle(max_passes=40)
    world.clock.set(expiry_ts(date(2027, 1, 1)))
    async with write_tx(world.sm) as session:
        await session.execute(text("UPDATE users SET rev = rev + 1 WHERE is_system = 0"))
    started = world.clock.now()
    await world.settle(max_passes=40)
    assert await world.dirty() == []
    assert world.clock.now() - started < 60
    assert all(not world.user_on("a", f"u{i:04d}")["enabled"] for i in range(300))


# -- secrets ---------------------------------------------------------------------------------


async def test_secrets_never_reach_errors_logs_audit_or_reports(
    world: World, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG, logger="mtpanel")
    await world.add_node("alpha")
    await world.add_probe()
    secret = "0123456789abcdef0123456789abcdef"
    await world.create_user("alice", expires_on=FUTURE, secret=secret)
    world.nodes["alpha"].failures.http_error(
        500, "internal_error", message=f"leak {secret}", endpoint="POST /v1/users", times=1
    )
    reports = [await world.run_pass()]
    world.clock.advance(10)
    reports += await world.settle()
    dump = repr(reports) + "\n".join(
        r.getMessage() for r in caplog.records if r.name.startswith("mtpanel")
    )
    for table in ("node_user_state", "audit_log", "nodes", "settings"):
        dump += repr(await world.rows(f"SELECT * FROM {table}"))
    assert secret not in dump
    assert "fake-auth" not in dump


# -- convergence ---------------------------------------------------------------------------------

EVENTS = st.lists(
    st.tuples(
        st.sampled_from(["create", "disable", "enable", "delete", "renew", "rotate", "down", "up"]),
        st.integers(0, 3),
        st.integers(0, 1),
    ),
    min_size=1,
    max_size=18,
)


@settings(
    max_examples=15,
    deadline=None,
    derandomize=True,
    suppress_health_check=[HealthCheck.function_scoped_fixture, HealthCheck.too_slow],
)
@given(events=EVENTS)
def test_after_enough_passes_every_node_equals_the_desired_state(
    template_db: Path, tmp_path_factory: pytest.TempPathFactory, events: list[tuple[str, int, int]]
) -> None:
    workdir = tmp_path_factory.mktemp("conv")

    async def run() -> None:
        async with scratch_world(template_db, workdir) as w:
            await w.add_node("n0")
            await w.add_node("n1")
            await w.add_probe()
            made: set[str] = set()
            gone: set[str] = set()
            handles: dict[int, Any] = {}
            for kind, u, n in events:
                name = f"u{u}"
                live = name in made and name not in gone
                if kind == "create" and name not in made:
                    await w.create_user(name, expires_on=FUTURE)
                    made.add(name)
                elif kind == "disable" and live:
                    await w.set_status(name, "disabled")
                elif kind == "enable" and live:
                    await w.set_status(name, "active")
                elif kind == "delete" and live:
                    await w.delete_user(name)
                    gone.add(name)
                elif kind == "renew" and live:
                    await w.set_expiry(name, LATER)
                elif kind == "rotate" and live:
                    await w.rotate(name)
                elif kind == "down" and n not in handles:
                    handles[n] = w.nodes[f"n{n}"].failures.down()
                elif kind == "up" and n in handles:
                    handles.pop(n).remove()
                await w.run_pass()
                w.clock.advance(3)
            for handle in handles.values():
                handle.remove()
            w.clock.advance(1300)
            await w.settle(max_passes=80)
            assert await w.dirty() == []
            mutating = sum(len(w.mutations(n)) for n in ("n0", "n1"))
            assert w.reconciler.mutations_sent >= mutating  # every real mutation was counted
            for node in ("n0", "n1"):
                present = set(w.usernames_on(node)) - {"_probe"}
                expected = {x for x in made if x not in gone}
                assert present == expected
                for name in expected:
                    row = await w.user_row(name)
                    view = w.user_on(node, name)
                    assert view["enabled"] is (row["status"] == "active")
                    assert w.nodes[node].state.secret_of(name) == row["secret"]

    asyncio.run(run())


async def test_a_pair_applied_since_it_was_selected_is_skipped(world: World) -> None:
    from mtpanel.domain.sync_queue import DirtyPair
    from mtpanel.worker.reconciler import _Tally

    await world.add_node("alpha")
    await world.add_probe()
    await world.create_user("alice", expires_on=FUTURE)
    await world.settle()
    node_id, user_id = world.node_ids["alpha"], world.user_ids["alice"]
    tally = _Tally(node_id=node_id, selected=1)
    before = len(world.counters["alpha"].calls)
    await world.reconciler._node_body(node_id, [DirtyPair(node_id, user_id, 1, False)], T0, tally)
    assert len(world.counters["alpha"].calls) == before
    assert (tally.skipped, tally.synced) == (1, 0)
