"""Review: time handling inside one pass (a pass can take far longer than a clock tick)."""

from __future__ import annotations

import asyncio
from datetime import date
from typing import Any

import httpx
import pytest
from sqlalchemy import text

from mtpanel.db.engine import write_tx  # noqa: F401
from mtpanel.domain import restore
from mtpanel.domain.sync_runtime import set_global_pause
from mtpanel.timeutil import expiry_ts
from tests.integration.worker_reconciler.conftest import T0, World

EXPIRY_DAY = date(2026, 1, 2)


def _advance_on_first_request(world: World, node: str, action: Any) -> None:
    """Run ``action()`` once, on the first request the node receives (a slow node, a long pass)."""
    transport = world.counters[node]
    original = transport.handle_async_request
    fired: list[bool] = []

    async def hooked(request: httpx.Request) -> httpx.Response:
        if not fired:
            fired.append(True)
            await action()
        return await original(request)

    transport.handle_async_request = hooked  # type: ignore[method-assign]


async def test_a_cut_that_falls_due_during_the_pass_is_not_lost(world: World) -> None:
    """The pass started before the expiry; the expiry loop bumps the rev while it runs.

    The desired state of the next pair must be computed at the time the pair is processed, not at
    the pass start: otherwise ``enabled = true`` is recorded under the NEW rev and the cut is lost
    (drift detection cannot see it either: the node matches what was applied).
    """
    await world.add_node("alpha")
    await world.add_probe()
    world.reconciler = world.make_reconciler(node_budget_s=3600)
    await world.create_user("a")  # sorts first, its GET fires the hook
    await world.create_user("b", expires_on=EXPIRY_DAY, on_nodes=True)
    due = expiry_ts(EXPIRY_DAY)
    world.clock.set(due - 5)

    async def expiry_loop_fires() -> None:
        world.clock.set(due + 1)
        await world.edit(
            lambda s: s.execute(text("UPDATE users SET rev = rev + 1 WHERE username = 'b'"))
        )

    _advance_on_first_request(world, "alpha", expiry_loop_fires)
    await world.run_pass()
    assert world.user_on("alpha", "b")["enabled"] is False
    row = await world.state_row("alpha", "b")
    user = await world.user_row("b")
    assert row["applied_rev"] == user["rev"]


async def test_a_slow_node_cannot_hold_up_the_others_for_a_whole_backlog(world: World) -> None:
    """Every request to alpha takes 3 s of virtual time; its pass ends after the 5 s budget."""
    await world.add_node("alpha")
    await world.add_node("beta")
    await world.add_probe()
    await world.create_users(12)
    transport = world.counters["alpha"]
    original = transport.handle_async_request

    async def slow(request: httpx.Request) -> httpx.Response:
        world.clock.advance(3)
        return await original(request)

    transport.handle_async_request = slow  # type: ignore[method-assign]
    report = await world.run_pass()
    by_node = {n.node_id: n for n in report.nodes}
    alpha = by_node[world.node_ids["alpha"]]
    assert alpha.stopped == "budget"
    assert 0 < alpha.synced < 13
    rest = await world.settle()
    assert rest
    assert await world.dirty() == []


async def test_a_node_task_cancelled_before_its_first_step_leaves_no_node_busy(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A cancelled child that never ran its first step must not leak the node as "busy"."""
    await world.add_node("alpha")
    await world.add_probe()
    await world.create_user("alice")
    real = asyncio.TaskGroup.create_task

    def create_then_cancel(self: asyncio.TaskGroup, coro: Any, **kw: Any) -> Any:
        child = real(self, coro, **kw)
        child.cancel()  # cancelled before it ever ran: its own ``finally`` never executes
        return child

    monkeypatch.setattr(asyncio.TaskGroup, "create_task", create_then_cancel)
    await world.reconciler.run_pass()
    monkeypatch.undo()
    assert world.reconciler.inflight == frozenset()
    report = await world.run_pass()
    assert report.busy_nodes == ()
    assert report.synced > 0


async def test_a_failing_drift_check_does_not_stop_the_mutations(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    await world.add_node("alpha")
    await world.add_probe()
    await world.create_user("alice")
    await world.set_node("alpha", last_full_poll_ok_at=world.clock.now())

    async def boom(*args: Any, **kwargs: Any) -> Any:
        raise RuntimeError("drift bug")

    monkeypatch.setattr("mtpanel.worker.reconciler.detect_drift", boom)
    report = await world.run_pass()
    assert report.synced > 0
    assert "alice" in world.usernames_on("alpha")
    assert world.reconciler.pass_errors == 1


async def test_a_huge_request_key_does_not_kill_the_pass(world: World) -> None:
    await world.add_node("alpha")
    await world.add_probe()
    await world.create_user("alice")
    await world.put_setting("sync.allow." + "9" * 5000, '{"at": 1}')
    report = await world.run_pass()
    assert report.requests_applied is not None
    assert report.requests_applied.discarded == 1
    assert "alice" in world.usernames_on("alpha")


@pytest.mark.parametrize("flip", ["mode", "sync_paused", "safe_mode", "global_pause", "removed"])
async def test_a_switch_flipped_between_the_get_and_the_mutation_sends_nothing(
    world: World, flip: str
) -> None:
    """The administrator's rollback (observe) lands while the observing GET is on the wire."""
    await world.add_node("alpha")
    await world.add_probe(on_nodes=False)
    await world.create_user("alice")
    node = world.nodes["alpha"]
    original = node.transport.handle_async_request
    done = False

    async def flipping(request: Any) -> Any:
        nonlocal done
        response = await original(request)
        if not done and request.method == "GET":
            done = True
            if flip == "mode":
                await world.set_node("alpha", mode="observe")
            elif flip == "sync_paused":
                await world.set_node("alpha", sync_paused=True)
            elif flip == "removed":
                await world.set_node("alpha", status="removed")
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
    report = await world.run_pass()
    assert world.mutations("alpha") == []
    assert report.synced == 0
    assert report.nodes[0].stopped in ("gate", "not_eligible")
    assert "alice" not in world.usernames_on("alpha")


async def test_a_renewal_landing_while_the_cut_is_on_the_wire_wins(world: World) -> None:
    """Renew-vs-cut: the final state is the desired state of the LATEST revision."""
    await world.add_node("alpha")
    await world.add_probe()
    await world.create_user("alice", expires_on=EXPIRY_DAY)
    await world.settle()
    due = expiry_ts(EXPIRY_DAY)
    world.clock.set(due + 1)
    await world.edit(lambda s: s.execute(text("UPDATE users SET rev = rev + 1")))  # the cut's rev

    async def renew() -> None:
        await world.set_expiry("alice", date(2027, 1, 1))

    _advance_on_first_request(world, "alpha", renew)
    await world.run_pass()
    await world.settle()
    assert await world.dirty() == []
    assert world.user_on("alpha", "alice")["enabled"] is True


async def test_the_node_budget_is_inclusive(world: World) -> None:
    """Exactly ``node_budget_s`` seconds spent: the node's pass ends (``>=``, not ``>``)."""
    await world.add_node("alpha")
    await world.add_probe(on_nodes=False)
    await world.create_users(3)
    world.reconciler = world.make_reconciler(node_budget_s=6)
    transport = world.counters["alpha"]
    original = transport.handle_async_request

    async def slow(request: httpx.Request) -> httpx.Response:
        world.clock.advance(3)  # one pair = a GET and a POST = 6 s
        return await original(request)

    transport.handle_async_request = slow  # type: ignore[method-assign]
    report = await world.run_pass()
    assert report.nodes[0].stopped == "budget"
    assert report.nodes[0].synced == 1
