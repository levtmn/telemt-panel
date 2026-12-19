# ruff: noqa: F811
"""The node-c rollback re-test (PR #4, 2026-11-18): the panel notices a rollback, forgets its
read-only back-off on a mode change, and the ``node_drift`` alert follows the node."""

from __future__ import annotations

from datetime import date

from sqlalchemy import select, text

from mtpanel.db.engine import read_session, write_tx
from mtpanel.db.models import Alert, AuditLog, Setting
from mtpanel.domain import node_mode
from mtpanel.timeutil import to_telemt_rfc3339
from mtpanel.worker.mode_watch import ModeWatcher
from tests.integration.node_switch.conftest import (
    ACTOR,
    World,
    build_observed,
    confirm_now,
    fake_clock,  # noqa: F401
    fake_node,  # noqa: F401
    full_poller,
    world,  # noqa: F401
)
from tests.integration.node_switch.test_switch_flow import switch
from tests.integration.node_switch.test_sync_alerts import alerts, judge, make_loop, managed_fleet

REASON = "узел вернулся к старой схеме или API только для чтения"
NOT_WRITABLE_TITLE = "Узел больше не принимает изменения (откат или API только для чтения)"


async def audit_rows(w: World, action: str) -> list[AuditLog]:
    async with read_session(w.sm) as s:
        rows = await s.scalars(
            select(AuditLog).where(AuditLog.action == action).order_by(AuditLog.id)
        )
        return list(rows)


async def all_titles(w: World) -> list[str]:
    async with read_session(w.sm) as s:
        return list(await s.scalars(select(Alert.title)))


async def node_learns_the_expiry(w: World, username: str) -> None:
    """The cutover brought the panel's expiry to the node (still enabled): an expected cut."""
    expires_at = (await w.user_row(username))["expires_at"]
    w.nodes["alpha"].state.set_read_only(False)
    w.nodes["alpha"].state.edit_user(username, expiration_rfc3339=to_telemt_rfc3339(expires_at))
    w.nodes["alpha"].state.set_read_only(True)


async def rolled_back_node(w: World) -> int:
    """A managed node with two users that then becomes read-only (the old config is live)."""
    await managed_fleet(w, 2)
    w.nodes["alpha"].state.set_read_only(True)
    return w.node_ids["alpha"]


# ---------------------------------------------------------------------------
# item 2: the panel notices the rollback
# ---------------------------------------------------------------------------


async def test_a_read_only_refusal_sends_the_node_to_observe_with_one_critical_alert(
    world: World,
) -> None:
    nid = await rolled_back_node(world)
    loop = make_loop(world)
    await world.set_expiry("u0001", date(2025, 12, 30))  # something to write: a cut
    reports = await world.settle(max_passes=4)
    assert reports[0].read_only_nodes == (nid,)

    row = await world.node_row("alpha")
    assert row["mode"] == "observe"
    (entry,) = await audit_rows(world, "node.mode_observe")
    assert entry.actor == "worker"
    assert REASON in entry.summary
    assert '"not_writable"' in (entry.diff_json or "")

    await judge(world, loop, 3)
    assert await alerts(world, "node_not_writable") == [("node:1", "firing", "critical")]
    assert NOT_WRITABLE_TITLE in "\n".join(await all_titles(world))
    # no drift claim, whatever the node looks like now
    assert await alerts(world, "node_drift") == []
    assert not any("исправлен" in title for title in await all_titles(world))

    # the reconciler sends nothing more, however long it runs
    sent = world.reconciler.mutations_sent
    requests = len(world.nodes["alpha"].requests)
    for _ in range(5):
        world.clock.advance(120)
        await world.run_pass()
    assert world.reconciler.mutations_sent == sent
    assert len(world.nodes["alpha"].requests) == requests
    assert len(await audit_rows(world, "node.mode_observe")) == 1  # and one alert, not several
    assert len(await alerts(world, "node_not_writable")) == 1


async def test_a_second_refusal_changes_nothing(world: World) -> None:
    nid = await rolled_back_node(world)
    await world.set_expiry("u0001", date(2025, 12, 30))
    await world.settle(max_passes=3)
    async with write_tx(world.sm) as s:
        switched = await node_mode.switch_to_observe_not_writable(s, nid, now=world.clock.now())
    assert switched is False
    assert len(await audit_rows(world, "node.mode_observe")) == 1


async def test_switching_back_to_managed_after_a_new_cutover_works(world: World) -> None:
    nid = await rolled_back_node(world)
    loop = make_loop(world)
    await world.set_expiry("u0001", date(2025, 12, 30))
    await world.settle(max_passes=3)
    await judge(world, loop, 2)
    assert await alerts(world, "node_not_writable") == [("node:1", "firing", "critical")]

    # the operator ran a new cutover: the node accepts writes again, the admin switches it
    await node_learns_the_expiry(world, "u0001")
    world.nodes["alpha"].state.set_read_only(False)
    world.clock.advance(30)
    await full_poller(world).run_round()
    await switch(world, nid, await confirm_now(world, nid))
    async with read_session(world.sm) as s:
        assert (
            await s.scalar(
                select(Setting.key).where(Setting.key == node_mode.not_writable_key(nid))
            )
            is None
        )
    started = world.clock.now()
    await world.settle()
    assert (await world.node_row("alpha"))["mode"] == "managed"
    assert await world.dirty() == []
    assert world.user_on("alpha", "u0001")["enabled"] is False  # the cut went through
    assert world.clock.now() - started < 60  # no 600 s back-off left over (item 4)
    await judge(world, loop, 3)
    states = await alerts(world, "node_not_writable")
    assert states == [("node:1", "resolved", "critical")]


async def test_the_mode_watcher_catches_a_read_only_api_flag_without_a_write(
    world: World,
) -> None:
    """Rolled back while nothing was dirty: no write is refused, the health flag tells."""
    nid = await rolled_back_node(world)
    watcher = ModeWatcher(world.sm, world.clock, state=world.state)
    await watcher.step()
    assert watcher.last_report.not_writable == ()  # nothing known yet
    runtime = world.state.node(nid)
    runtime.api_read_only = False
    runtime.api_read_only_at = world.clock.now()
    await watcher.step()
    assert watcher.last_report.not_writable == ()
    world.clock.advance(60)
    runtime.api_read_only = True
    runtime.api_read_only_at = world.clock.now()
    await watcher.step()
    assert watcher.last_report.not_writable == (nid,)
    assert (await world.node_row("alpha"))["mode"] == "observe"
    loop = make_loop(world)
    await judge(world, loop, 2)
    assert await alerts(world, "node_not_writable") == [("node:1", "firing", "critical")]


async def test_a_stale_health_flag_does_not_undo_a_fresh_switch(world: World) -> None:
    nid = await build_observed(world)
    watcher = ModeWatcher(world.sm, world.clock, state=world.state)
    runtime = world.state.node(nid)
    runtime.api_read_only = True
    runtime.api_read_only_at = world.clock.now() - 100  # before the switch
    await switch(world, nid)
    await watcher.step()
    assert watcher.last_report.not_writable == ()
    assert (await world.node_row("alpha"))["mode"] == "managed"


# ---------------------------------------------------------------------------
# item 4: the back-off does not survive a mode change (fake clock)
# ---------------------------------------------------------------------------


async def test_the_read_only_backoff_is_dropped_by_a_mode_switch(world: World) -> None:
    nid = await rolled_back_node(world)
    await world.set_expiry("u0001", date(2025, 12, 30))
    await world.run_pass()
    assert world.reconciler.held_nodes(world.clock.now()) == frozenset({nid})
    # switch-observe -> (cutover) -> switch-managed, all within a few seconds of fake time
    async with write_tx(world.sm) as s:
        await node_mode.switch_to_observe(s, nid, actor=ACTOR, clock=world.clock)
    world.clock.advance(2)
    await world.run_pass()  # a pass sees the observed node: its old layout state is forgotten
    assert world.reconciler.held_nodes(world.clock.now()) == frozenset()
    await node_learns_the_expiry(world, "u0001")
    world.nodes["alpha"].state.set_read_only(False)
    world.clock.advance(30)
    await full_poller(world).run_round()
    await switch(world, nid)
    before = world.clock.now()
    reports = await world.settle(max_passes=5)
    assert world.clock.now() - before < 30  # not the 600 s of the old back-off
    assert sum(r.synced for r in reports) >= 1
    assert await world.dirty() == []


async def test_a_writable_api_ends_a_read_only_hold(world: World) -> None:
    nid = await rolled_back_node(world)
    await world.set_expiry("u0001", date(2025, 12, 30))
    await world.run_pass()
    hold_at = world.clock.now()
    # the refusal switched the node; put it back by hand as the admin would, then clear the hold
    assert (await world.node_row("alpha"))["mode"] == "observe"
    async with write_tx(world.sm) as s:
        await s.execute(text("UPDATE nodes SET mode = 'managed' WHERE id = :i"), {"i": nid})
    assert world.reconciler.held_nodes(world.clock.now()) == frozenset({nid})
    runtime = world.state.node(nid)
    runtime.api_read_only = True
    runtime.api_read_only_at = hold_at + 5
    world.clock.advance(10)
    await world.run_pass()
    assert world.reconciler.held_nodes(world.clock.now()) == frozenset({nid})  # still read-only
    world.nodes["alpha"].state.set_read_only(False)
    world.clock.advance(60)
    runtime.api_read_only = False
    runtime.api_read_only_at = world.clock.now()
    await world.settle(max_passes=5)
    assert world.reconciler.held_nodes(world.clock.now()) == frozenset()
    assert await world.dirty() == []


# ---------------------------------------------------------------------------
# item 5: the node_drift alert lifecycle
# ---------------------------------------------------------------------------


async def test_node_drift_fires_and_resolves_after_the_clean_passes(world: World) -> None:
    await managed_fleet(world, 2)
    loop = make_loop(world)
    world.nodes["alpha"].state.edit_user("u0000", enabled=False)  # behind the panel's back
    world.clock.advance(30)
    await full_poller(world).run_round()
    await world.settle()
    await judge(world, loop)
    assert await alerts(world, "node_drift") == [("node:1", "firing", "info")]
    assert world.user_on("alpha", "u0000")["enabled"] is True  # repaired

    # the node matches the panel again: the next full poll + drift check is clean
    world.clock.advance(60)
    await full_poller(world).run_round()
    await world.settle()
    await judge(world, loop)  # clean check 1: still firing, ok_streak counts
    assert await alerts(world, "node_drift") == [("node:1", "firing", "info")]
    async with read_session(world.sm) as s:
        streak = await s.scalar(select(Alert.ok_streak).where(Alert.rule == "node_drift"))
    assert streak == 1
    await judge(world, loop)  # clean check 2 (the configured number): resolved
    assert await alerts(world, "node_drift") == [("node:1", "resolved", "info")]


async def test_node_drift_stays_while_the_pair_is_not_repaired(world: World) -> None:
    await managed_fleet(world, 2)
    loop = make_loop(world)
    world.nodes["alpha"].state.edit_user("u0000", enabled=False)
    world.clock.advance(30)
    await full_poller(world).run_round()
    world.nodes["alpha"].failures.http_error(
        400, "bad_request", endpoint="POST /v1/users/u0000/enable", times=50
    )
    await world.settle(max_passes=3)  # drift found, the pair is queued again, the node refuses
    for _ in range(3):
        world.clock.advance(60)
        await full_poller(world).run_round()
        await world.run_pass()
        await judge(world, loop)
    assert await alerts(world, "node_drift") == [("node:1", "firing", "info")]
