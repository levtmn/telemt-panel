# ruff: noqa: F811, PT018
"""``nodes.layout`` follows the cutover: legacy -> managed on the switch, back on a rollback."""

from __future__ import annotations

import contextlib

from sqlalchemy import select, update

from mtpanel.db.engine import read_session, write_tx
from mtpanel.db.models import AuditLog, Node
from mtpanel.domain import node_mode
from tests.integration.node_switch.conftest import (
    ACTOR,
    World,
    build_observed,
    confirm_now,
    fake_clock,  # noqa: F401
    fake_node,  # noqa: F401
    world,  # noqa: F401
)
from tests.integration.node_switch.test_retest_fixes import rolled_back_node
from tests.integration.node_switch.test_switch_flow import switch


async def set_layout(w: World, node_id: int, layout: str) -> None:
    async with write_tx(w.sm) as s:
        await s.execute(update(Node).where(Node.id == node_id).values(layout=layout))


async def layout_of(w: World, name: str) -> str:
    return str((await w.node_row(name))["layout"])


async def layout_audit(w: World) -> list[AuditLog]:
    async with read_session(w.sm) as s:
        rows = await s.scalars(
            select(AuditLog).where(AuditLog.action == "node.layout").order_by(AuditLog.id)
        )
        return list(rows)


async def test_a_legacy_node_becomes_managed_on_a_successful_switch(world: World) -> None:
    nid = await build_observed(world)
    await set_layout(world, nid, "legacy")
    assert await layout_of(world, "alpha") == "legacy"
    await switch(world, nid, await confirm_now(world, nid))
    assert await layout_of(world, "alpha") == "managed"
    (row,) = await layout_audit(world)
    assert row.entity_id == nid and row.actor == ACTOR
    assert '"from":"legacy"' in (row.diff_json or "").replace(" ", "")
    assert '"to":"managed"' in (row.diff_json or "").replace(" ", "")


async def test_a_refused_switch_leaves_the_layout_alone(world: World) -> None:
    nid = await build_observed(world)
    await set_layout(world, nid, "legacy")
    async with write_tx(world.sm) as s:
        with contextlib.suppress(node_mode.SwitchRefused):
            await node_mode.switch_to_managed(
                s,
                nid,
                confirmed=node_mode.ConfirmedSet(frozenset({"nope"})),
                actor="cli",
                clock=world.clock,
            )
    assert await layout_of(world, "alpha") == "legacy"
    assert await layout_audit(world) == []


async def test_an_already_managed_layout_writes_no_audit_row(world: World) -> None:
    nid = await build_observed(world)
    assert await layout_of(world, "alpha") == "managed"  # the column default
    await switch(world, nid, await confirm_now(world, nid))
    assert await layout_audit(world) == []


async def test_a_second_switch_call_does_not_audit_again(world: World) -> None:
    nid = await build_observed(world)
    await set_layout(world, nid, "legacy")
    confirmed = await confirm_now(world, nid)
    await switch(world, nid, confirmed)
    await switch(world, nid, confirmed)  # already managed: a no-op
    assert len(await layout_audit(world)) == 1


async def test_a_rollback_detected_as_not_writable_sets_the_layout_back(world: World) -> None:
    nid = await rolled_back_node(world)
    assert await layout_of(world, "alpha") == "managed"
    async with write_tx(world.sm) as s:
        assert await node_mode.switch_to_observe_not_writable(s, nid, now=world.clock.now())
    assert (await world.node_row("alpha"))["mode"] == "observe"
    assert await layout_of(world, "alpha") == "legacy"
    (row,) = await layout_audit(world)
    assert row.actor == "worker" and "legacy" in row.summary
    # a second report of the same refusal changes nothing
    async with write_tx(world.sm) as s:
        assert not await node_mode.switch_to_observe_not_writable(s, nid, now=world.clock.now())
    assert len(await layout_audit(world)) == 1


async def test_the_layout_goes_legacy_then_managed_again_with_a_new_cutover(world: World) -> None:
    nid = await rolled_back_node(world)
    async with write_tx(world.sm) as s:
        await node_mode.switch_to_observe_not_writable(s, nid, now=world.clock.now())
    assert await layout_of(world, "alpha") == "legacy"
    world.nodes["alpha"].state.set_read_only(False)
    world.clock.advance(30)
    from tests.integration.node_switch.conftest import full_poller

    await full_poller(world).run_round()
    await switch(world, nid, await confirm_now(world, nid))
    assert await layout_of(world, "alpha") == "managed"
    assert len(await layout_audit(world)) == 2
