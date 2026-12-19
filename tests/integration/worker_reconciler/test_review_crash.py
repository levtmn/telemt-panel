"""Review: a mutation applied on the node but not recorded must converge without double effects."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from datetime import date
from typing import Any

import pytest
from sqlalchemy.exc import OperationalError

from tests.integration.worker_reconciler.conftest import World

LATER = date(2027, 6, 30)

Change = Callable[[World], Awaitable[None]]


async def _renew(w: World) -> None:
    await w.set_expiry("alice", LATER)


async def _disable(w: World) -> None:
    await w.set_status("alice", "disabled")


async def _delete(w: World) -> None:
    await w.delete_user("alice")


async def _rotate(w: World) -> None:
    await w.rotate("alice", "ab" * 16)


@pytest.mark.parametrize(
    ("change", "expected_methods"),
    [
        (_renew, ["PATCH"]),
        (_disable, ["POST"]),  # /disable
        (_delete, ["DELETE"]),
        (_rotate, ["PATCH"]),
    ],
)
async def test_a_failed_write_after_the_mutation_converges_without_double_effects(
    world: World,
    monkeypatch: pytest.MonkeyPatch,
    change: Change,
    expected_methods: list[str],
) -> None:
    await world.add_node("alpha")
    await world.add_probe()
    await world.create_user("alice", expires_on=date(2026, 6, 30))
    await world.settle()
    assert await world.dirty() == []
    await change(world)
    before = len(world.mutations("alpha"))

    import mtpanel.worker.reconciler as module

    real = module.record_success
    boom: list[bool] = []

    async def flaky(*args: Any, **kwargs: Any) -> Any:
        if not boom:
            boom.append(True)
            raise OperationalError("UPDATE", {}, Exception("database is locked"))
        return await real(*args, **kwargs)

    monkeypatch.setattr(module, "record_success", flaky)
    await world.run_pass()
    assert boom, "the write was never attempted"
    assert await world.dirty() == [("alpha", "alice")]  # not recorded: still dirty
    world.clock.advance(10)
    await world.settle()
    assert await world.dirty() == []
    sent = world.mutations("alpha")[before:]
    # The node never saw a second *different* effect; a repeat of an idempotent call is allowed.
    assert {m for m, _ in sent} <= set(expected_methods)
    assert len(sent) <= 2
    if change is _delete:
        assert "alice" not in world.usernames_on("alpha")
    else:
        assert world.usernames_on("alpha").count("alice") == 1
    if change is _disable:
        assert world.user_on("alpha", "alice")["enabled"] is False
    if change is _rotate:
        assert await world.dirty() == []
