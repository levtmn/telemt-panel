# ruff: noqa: PT018  (compound asserts keep the failing operand readable; divider lines)
# ruff: noqa: F811
"""The switch end to end: poller -> gate -> switch -> reconciler -> exact-count check."""

from __future__ import annotations

from datetime import date

import pytest

from mtpanel.db.engine import write_tx
from mtpanel.domain import node_mode
from mtpanel.worker.mode_watch import ModeWatcher
from tests.integration.node_switch.conftest import (
    ACTOR,
    World,
    build_observed,
    confirm_now,
    fake_clock,  # noqa: F401
    fake_node,  # noqa: F401
    world,  # noqa: F401
)


async def switch(w: World, node_id: int, confirmed: node_mode.ConfirmedSet | None = None) -> None:
    confirmed = confirmed or await confirm_now(w, node_id)
    async with write_tx(w.sm) as s:
        await node_mode.switch_to_managed(
            s, node_id, confirmed=confirmed, actor=ACTOR, clock=w.clock
        )


async def test_gate_lists_exactly_the_expected_changes(world: World) -> None:
    nid = await build_observed(world)
    async with world.sm() as s:
        report = await node_mode.gate_for_node(s, nid, world.clock.now())
    assert report.ready
    assert [i.id for i in report.expected] == [
        "probe_create:_probe",
        "expire_disable:alice",
        "limits_clear:bob",
    ]
    assert report.unexpected == ()
    assert world.mutations("alpha") == []  # observing wrote nothing


async def test_mutation_count_equals_the_confirmed_set_exactly(world: World) -> None:
    nid = await build_observed(world)
    await switch(world, nid)
    reports = await world.settle()
    sent = sorted(world.mutations("alpha"))
    assert sent == sorted(
        [
            ("POST", "/v1/users"),
            ("POST", "/v1/users/alice/disable"),
            ("PATCH", "/v1/users/bob"),
        ]
    )
    assert sum(r.mutations for r in reports) == 3
    assert "_probe" in world.usernames_on("alpha")
    assert world.user_on("alpha", "alice")["enabled"] is False
    assert world.user_on("alpha", "bob")["max_tcp_conns"] is None
    assert world.user_on("alpha", "carol")["enabled"] is True
    assert await world.dirty() == []
    async with write_tx(world.sm) as s:
        result = await node_mode.verify_switch(s, nid, world.clock.now(), applied=3)
        probe = await node_mode.check_probe_result(s, nid, world.clock.now())
    assert (result.state, result.expected, result.applied) == ("verified", 3, 3)
    assert probe.state == "no_switch"  # verified records are terminal


async def test_probe_ok_then_verified_through_the_watcher(world: World) -> None:
    nid = await build_observed(world)
    watcher = ModeWatcher(
        world.sm,
        world.clock,
        mutation_count=lambda _node: world.reconciler.mutations_sent,
    )
    await watcher.step()  # records the baseline while the node is observed
    await switch(world, nid)
    await world.settle()
    await watcher.step()
    (probe,) = watcher.last_report.probes
    (verified,) = watcher.last_report.verifications
    assert probe.state == "ok" and (verified.state, verified.applied) == ("verified", 3)
    async with world.sm() as s:
        record = await node_mode.load_switch_record(s, nid)
    assert record is not None and record.state == "verified" and record.checked


async def test_an_extra_mutation_is_a_mismatch_and_pauses_the_node(world: World) -> None:
    nid = await build_observed(world)
    watcher = ModeWatcher(
        world.sm, world.clock, mutation_count=lambda _n: world.reconciler.mutations_sent
    )
    await watcher.step()
    await switch(world, nid)
    await world.set_expiry("carol", date(2030, 1, 1))  # a panel change nobody confirmed
    await world.settle()
    await watcher.step()
    (verified,) = watcher.last_report.verifications
    assert (verified.state, verified.applied, verified.expected) == ("mismatch", 4, 3)
    row = await world.node_row("alpha")
    assert (row["sync_paused"], row["sync_paused_reason"]) == (1, "switch_mismatch")
    assert "node.switch_mismatch" in await world.audit_actions()
    before = len(world.mutations("alpha"))
    await world.set_expiry("carol", date(2031, 1, 1))
    await world.settle()
    assert len(world.mutations("alpha")) == before  # paused: nothing more is sent


async def test_watcher_without_a_baseline_only_waits_for_the_node_to_settle(world: World) -> None:
    nid = await build_observed(world)
    watcher = ModeWatcher(
        world.sm, world.clock, mutation_count=lambda _n: world.reconciler.mutations_sent
    )
    await switch(world, nid)  # the watcher never saw the node observed
    await world.settle()
    await watcher.step()
    (verified,) = watcher.last_report.verifications
    assert verified.state == "verified" and verified.applied is None and not verified.checked


async def test_write_path_failure_returns_the_node_to_observe(world: World) -> None:
    nid = await build_observed(world, read_only=True)
    watcher = ModeWatcher(world.sm, world.clock)
    await switch(world, nid)
    await world.settle(max_passes=3)
    # the reconciler's own reaction to the read_only refusal came first: the node is back in
    # observe and nothing is left for the watcher's probe check to do
    assert (await world.node_row("alpha"))["mode"] == "observe"
    await watcher.step()
    assert watcher.last_report.probes == ()
    assert "_probe" not in world.usernames_on("alpha")  # nothing got through
    assert world.user_on("alpha", "alice")["enabled"] is True
    async with world.sm() as s:
        record = await node_mode.load_switch_record(s, nid)
    assert record is not None and record.state == "failed"
    assert record.error_class == "read_only"
    before = world.reconciler.mutations_sent
    await world.settle(max_passes=3)
    assert world.reconciler.mutations_sent == before  # an observed node is left alone


async def test_switching_twice_sends_nothing_more(world: World) -> None:
    nid = await build_observed(world)
    confirmed = await confirm_now(world, nid)
    await switch(world, nid, confirmed)
    await world.settle()
    sent = len(world.mutations("alpha"))
    await switch(world, nid, confirmed)
    await world.settle()
    assert len(world.mutations("alpha")) == sent
    assert (await world.node_row("alpha"))["mode"] == "managed"


async def test_observe_mode_never_sends_anything_even_after_a_refused_switch(world: World) -> None:
    nid = await build_observed(world)
    world.nodes["alpha"].state.add_user("intruder", "ab" * 16)
    await (
        __import__("tests.integration.node_switch.conftest", fromlist=["x"])
        .full_poller(world)
        .run_round()
    )
    with pytest.raises(node_mode.SwitchRefused) as info:
        await switch(world, nid)
    assert info.value.code == "unexpected"
    await world.settle(max_passes=3)
    assert world.mutations("alpha") == []
