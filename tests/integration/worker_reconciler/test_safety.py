"""Safety: observe nodes, safe mode, pauses, clock guard, maintenance, mass-change guard."""

from __future__ import annotations

import asyncio
from datetime import date
from pathlib import Path
from typing import Any

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st
from sqlalchemy import text

from mtpanel.db.engine import write_tx
from mtpanel.domain import restore
from mtpanel.domain.sync_runtime import request_allow, request_allow_set, set_global_pause
from mtpanel.timeutil import expiry_ts
from tests.integration.worker_reconciler.conftest import T0, World, scratch_world

FUTURE = date(2026, 6, 30)


def total_calls(world: World, node: str) -> int:
    return len(world.counters[node].calls)


# -- observe / pauses / gates ------------------------------------------------


async def test_observe_nodes_are_never_touched(world: World) -> None:
    await world.add_node("alpha", mode="observe")
    await world.add_node("beta")
    await world.add_probe()
    await world.create_user("alice", expires_on=FUTURE)
    await world.delete_user("alice")
    await world.run_pass()
    assert total_calls(world, "alpha") == 0
    assert total_calls(world, "beta") > 0


async def test_safe_mode_blocks_everything(world: World) -> None:
    await world.add_node("alpha")
    await world.add_probe()
    await world.edit(
        lambda s: restore.enter_safe_mode(s, actor="cli", source="t", backup_taken_at=None, now=T0)
    )
    await world.create_user("alice")
    report = await world.run_pass()
    assert report.blocked == "safe_mode"
    assert total_calls(world, "alpha") == 0


async def test_global_pause_blocks_and_release_resumes(world: World) -> None:
    await world.add_node("alpha")
    await world.add_probe()
    await world.edit(lambda s: set_global_pause(s, True, actor="admin:1", now=T0))
    await world.create_user("alice")
    assert (await world.run_pass()).blocked == "global_pause"
    assert total_calls(world, "alpha") == 0
    await world.edit(lambda s: set_global_pause(s, False, actor="admin:1", now=T0))
    await world.settle()
    assert await world.dirty() == []


@pytest.mark.parametrize(
    "columns",
    [{"sync_paused": True}, {"fast_fail_streak": 2}, {"status": "paused"}, {"status": "new"},
     {"status": "removed"}, {"status": "provisioning"}],
)  # fmt: skip
async def test_unfit_nodes_are_skipped(world: World, columns: dict[str, Any]) -> None:
    await world.add_node("alpha")
    await world.add_node("beta")
    await world.add_probe()
    await world.set_node("alpha", **columns)
    await world.create_user("alice")
    await world.run_pass()
    assert total_calls(world, "alpha") == 0
    assert "alice" in world.usernames_on("beta")


@pytest.mark.parametrize("flip", ["mode", "sync_paused", "safe_mode", "global_pause"])
async def test_a_switch_flipped_mid_pass_stops_the_next_pair(world: World, flip: str) -> None:
    await world.add_node("alpha")
    await world.add_probe()
    await world.create_users(5)
    node = world.nodes["alpha"]
    original = node.transport.handle_async_request
    done = False

    async def flipping(request: Any) -> Any:
        nonlocal done
        response = await original(request)
        if not done and request.method == "POST":
            done = True
            if flip == "mode":
                await world.set_node("alpha", mode="observe")
            elif flip == "sync_paused":
                await world.set_node("alpha", sync_paused=True)
            elif flip == "safe_mode":
                await world.edit(
                    lambda s: restore.enter_safe_mode(
                        s, actor="cli", source="t", backup_taken_at=None, now=T0
                    )
                )
            else:
                await world.edit(lambda s: set_global_pause(s, True, actor="admin:1", now=T0))
        return response

    node.transport.handle_async_request = flipping  # type: ignore[method-assign]
    await world.run_pass()
    posts = [r for r in node.requests if r.method == "POST"]
    assert len(posts) == 1


async def test_unknown_users_are_never_deleted(world: World) -> None:
    await world.add_node("alpha")
    await world.add_probe()
    await world.create_user("alice", on_nodes=True)
    world.put_on_node("alpha", "stranger", secret="e" * 32)
    await world.settle()
    assert "stranger" in world.usernames_on("alpha")
    assert all(m != "DELETE" for m, _ in world.mutations("alpha"))


async def test_a_removed_node_gets_no_deletes(world: World) -> None:
    await world.add_node("alpha", status="removed")
    await world.create_user("alice", on_nodes=True)
    await world.delete_user("alice")
    await world.run_pass()
    assert total_calls(world, "alpha") == 0


# -- clock guard ----------------------------------------------------------------


async def test_clock_guard_blocks_until_the_skew_recovers(world: World) -> None:
    await world.add_node("alpha")
    await world.add_probe()
    await world.set_node("alpha", clock_skew_s=-120.0, last_fast_poll_ok_at=T0)
    await world.create_user("alice")
    report = await world.run_pass()
    assert report.blocked == "clock_guard"
    assert total_calls(world, "alpha") == 0
    await world.set_node("alpha", clock_skew_s=0.0)
    await world.settle()
    assert "alice" in world.usernames_on("alpha")


# -- maintenance ------------------------------------------------------------------


async def test_maintenance_lets_only_disabling_mutations_through(world: World) -> None:
    await world.add_node("alpha")
    await world.add_probe()
    await world.create_user("on", expires_on=FUTURE)
    await world.create_user("off", expires_on=FUTURE)
    await world.set_status("off", "disabled")
    await world.set_node("alpha", maintenance_until=T0 + 100)
    await world.run_pass()
    assert "off" in world.usernames_on("alpha")
    assert world.user_on("alpha", "off")["enabled"] is False
    assert "on" not in world.usernames_on("alpha")
    world.clock.advance(100)
    await world.settle()
    assert "on" in world.usernames_on("alpha")


# -- mass-change guard ------------------------------------------------------------


async def synced_fleet(world: World, users: int, nodes: tuple[str, ...] = ("alpha",)) -> None:
    for name in nodes:
        await world.add_node(name)
    await world.add_probe()
    await world.create_users(users, expires_on=date(2027, 1, 1))
    await world.settle()
    assert await world.dirty() == []


async def test_a_loop_disabling_thirty_users_trips_the_guard(world: World) -> None:
    await synced_fleet(world, 100)
    for i in range(30):
        await world.set_status(f"u{i:04d}", "disabled")
    report = await world.run_pass()
    assert report.tripped_nodes == (world.node_ids["alpha"],)
    disabled = [u for u in world.usernames_on("alpha") if not world.user_on("alpha", u)["enabled"]]
    assert len(disabled) == 20  # the 21st was refused
    row = await world.node_row("alpha")
    assert (row["sync_paused"], row["sync_paused_reason"]) == (1, "mass_disable")
    assert "node.sync_paused" in await world.audit_actions()
    before = len(world.mutations("alpha"))
    for _ in range(3):
        world.clock.advance(2)
        await world.run_pass()
    assert len(world.mutations("alpha")) == before  # then 0 mutations


async def test_mass_delete_trips_at_the_fourth_on_a_small_fleet(world: World) -> None:
    await synced_fleet(world, 50)
    for i in range(6):
        await world.delete_user(f"u{i:04d}")
    report = await world.run_pass()
    assert report.tripped_nodes == (world.node_ids["alpha"],)
    assert len([m for m in world.mutations("alpha") if m[0] == "DELETE"]) == 3
    assert (await world.node_row("alpha"))["sync_paused_reason"] == "mass_delete"


async def test_expiry_cuts_do_not_count(world: World) -> None:
    await synced_fleet(world, 60)
    world.clock.set(expiry_ts(date(2027, 1, 1)) + 1)
    async with write_tx(world.sm) as session:
        await session.execute(text("UPDATE users SET rev = rev + 1 WHERE is_system = 0"))
    report = await world.run_pass()
    assert report.tripped_nodes == ()
    assert len([m for m in world.mutations("alpha") if m[1].endswith("/disable")]) == 60


async def test_an_announced_bulk_operation_passes(world: World) -> None:
    await synced_fleet(world, 60)
    ids = [world.user_ids[f"u{i:04d}"] for i in range(30)]
    for i in range(30):
        await world.delete_user(f"u{i:04d}")
    await world.edit(lambda s: request_allow_set(s, ids, actor="admin:1", now=T0))
    report = await world.run_pass()
    assert report.tripped_nodes == ()
    assert len([m for m in world.mutations("alpha") if m[0] == "DELETE"]) == 30


async def test_allow_resumes_a_paused_node(world: World) -> None:
    await synced_fleet(world, 50)
    for i in range(6):
        await world.delete_user(f"u{i:04d}")
    await world.run_pass()
    await world.edit(lambda s: request_allow(s, world.node_ids["alpha"], actor="admin:1", now=T0))
    await world.settle()
    assert await world.dirty() == []
    assert (await world.node_row("alpha"))["sync_paused"] == 0


async def test_two_tripped_nodes_pause_the_whole_fleet(world: World) -> None:
    await synced_fleet(world, 50, ("alpha", "beta"))
    for i in range(6):
        await world.delete_user(f"u{i:04d}")
    await world.run_pass()
    report = await world.run_pass()
    assert report.blocked == "global_pause"
    assert "sync.global_pause" in await world.audit_actions()


# -- hypothesis: an observe node never sees a request ------------------------------

OPS = st.lists(
    st.tuples(
        st.sampled_from(["create", "disable", "delete", "renew", "rotate", "mode", "pass"]),
        st.integers(0, 3),
    ),
    min_size=1,
    max_size=14,
)


@settings(
    max_examples=12,
    deadline=None,
    derandomize=True,
    suppress_health_check=[HealthCheck.function_scoped_fixture, HealthCheck.too_slow],
)
@given(ops=OPS)
def test_random_operations_never_reach_an_observe_node(
    template_db: Path, tmp_path_factory: pytest.TempPathFactory, ops: list[tuple[str, int]]
) -> None:
    workdir = tmp_path_factory.mktemp("obs")

    async def run() -> None:
        async with scratch_world(template_db, workdir) as w:
            await w.add_node("alpha", mode="observe")
            await w.add_node("beta")
            await w.add_probe()
            made: set[str] = set()
            gone: set[str] = set()
            for op, n in ops:
                name = f"u{n}"
                live = name in made and name not in gone
                if op == "create" and name not in made:
                    await w.create_user(name, expires_on=FUTURE)
                    made.add(name)
                elif op == "disable" and live:
                    await w.set_status(name, "disabled")
                elif op == "delete" and live:
                    await w.delete_user(name)
                    gone.add(name)
                elif op == "renew" and live:
                    await w.set_expiry(name, date(2026, 12, 31))
                elif op == "rotate" and live:
                    await w.rotate(name)
                elif op == "mode":
                    await w.set_node("beta", mode="observe")
                    await w.set_node("alpha", mode="managed")
                    await w.set_node("alpha", mode="observe")
                    await w.set_node("beta", mode="managed")
                await w.run_pass()
                w.clock.advance(2)
            assert w.counters["alpha"].calls == []
            assert w.nodes["alpha"].requests == []

    asyncio.run(run())
