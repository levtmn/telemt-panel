# ruff: noqa: F811
"""The sync alert rules end to end: real reconciler and pollers against fake telemt nodes."""

from __future__ import annotations

from datetime import date

from sqlalchemy import select

from mtpanel.db.engine import read_session, write_tx
from mtpanel.db.models import Alert
from mtpanel.domain.outbox import AdminRecipients
from mtpanel.domain.sync_runtime import request_allow
from mtpanel.timeutil import tick_floor
from mtpanel.worker.alerting import AlertingLoop
from tests.integration.node_switch.conftest import (
    ACTOR,
    World,
    build_observed,
    fake_clock,  # noqa: F401
    fake_node,  # noqa: F401
    full_poller,
    world,  # noqa: F401
)

RECIPIENTS = AdminRecipients(telegram_chat_id="123456789", emails=("admin@example.com",))


def make_loop(w: World) -> AlertingLoop:
    return AlertingLoop(w.sm, w.state, w.clock, lambda: RECIPIENTS, sync_runtime=w.runtime)


async def judge(w: World, loop: AlertingLoop, times: int = 1) -> None:
    for _ in range(times):
        w.clock.advance(60)
        await loop.evaluate(tick_floor(w.clock.now()))


async def alerts(w: World, rule: str) -> list[tuple[str, str, str]]:
    async with read_session(w.sm) as s:
        rows = (
            await s.execute(select(Alert).where(Alert.rule == rule).order_by(Alert.id))
        ).scalars()
        return [(a.subject_key, a.state, a.severity) for a in rows]


async def managed_fleet(w: World, users: int) -> None:
    await w.add_node("alpha")
    await w.add_probe()
    await w.create_users(users, on_nodes=True)
    await w.settle()


async def test_mass_disable_bug_pauses_and_allow_resumes(world: World) -> None:
    await managed_fleet(world, 30)
    loop = make_loop(world)
    await judge(world, loop)
    assert await alerts(world, "sync_paused_mass_change") == [
        ("node:1", "resolved", "critical")
    ] or (await alerts(world, "sync_paused_mass_change") == [])
    # the bug: the panel disables 25 of 30 active users at once
    for i in range(25):
        await world.set_status(f"u{i:04d}", "disabled", "admin")
    reports = await world.settle(max_passes=5)
    assert any(r.tripped_nodes for r in reports)
    row = await world.node_row("alpha")
    assert (row["sync_paused"], row["sync_paused_reason"]) == (1, "mass_disable")
    disabled_on_node = sum(
        1 for i in range(30) if not world.user_on("alpha", f"u{i:04d}")["enabled"]
    )
    assert disabled_on_node == 20  # the guard stopped the 21st
    await judge(world, loop)
    assert await alerts(world, "sync_paused_mass_change") == [("node:1", "firing", "critical")]
    # «Разрешить»
    async with write_tx(world.sm) as s:
        await request_allow(s, world.node_ids["alpha"], actor=ACTOR, now=world.clock.now())
    await world.settle()
    assert (await world.node_row("alpha"))["sync_paused"] == 0
    assert sum(1 for i in range(30) if not world.user_on("alpha", f"u{i:04d}")["enabled"]) == 25
    await judge(world, loop)
    assert await alerts(world, "sync_paused_mass_change") == [("node:1", "resolved", "critical")]


async def test_panel_clock_far_ahead_fires_and_resolves(world: World) -> None:
    await managed_fleet(world, 3)
    loop = make_loop(world)
    # the node's clock is 5 minutes behind the panel's: skew = node - panel = -300
    await world.set_node("alpha", clock_skew_s=-300.0, last_fast_poll_ok_at=world.clock.now())
    await judge(world, loop)
    found = await alerts(world, "panel_clock_skew")
    assert found == [("host", "firing", "critical")]
    # while it trips the reconciler stays idle
    await world.set_status("u0000", "disabled", "admin")
    report = await world.run_pass()
    assert report.blocked == "clock_guard"
    # back to normal: two clear checks resolve it
    await world.set_node("alpha", clock_skew_s=0.2, last_fast_poll_ok_at=world.clock.now())
    for _ in range(3):
        await world.set_node("alpha", last_fast_poll_ok_at=world.clock.now() + 60)
        await judge(world, loop)
    assert await alerts(world, "panel_clock_skew") == [("host", "resolved", "critical")]


async def test_a_node_clock_ahead_is_not_the_panels_problem(world: World) -> None:
    await managed_fleet(world, 3)
    loop = make_loop(world)
    await world.set_node("alpha", clock_skew_s=300.0, last_fast_poll_ok_at=world.clock.now())
    await judge(world, loop)
    assert await alerts(world, "panel_clock_skew") == []
    assert [a[1] for a in await alerts(world, "node_clock_skew")] == ["firing"]


async def test_unknown_users_alert_follows_the_node(world: World) -> None:
    await build_observed(world)
    loop = make_loop(world)
    await judge(world, loop)
    assert await alerts(world, "node_unknown_users") == []
    world.nodes["alpha"].state.add_user("stranger", "ab" * 16)
    await full_poller(world).run_round()
    await judge(world, loop)
    assert await alerts(world, "node_unknown_users") == [("node:1", "firing", "warning")]
    world.nodes["alpha"].state.remove_user("stranger")
    await full_poller(world).run_round()
    await judge(world, loop, 2)
    assert await alerts(world, "node_unknown_users") == [("node:1", "resolved", "warning")]


async def test_secret_unobservable_and_runtime_lag(world: World) -> None:
    await world.add_node("alpha", mode="observe", modes=(True, False, False))  # no ee links
    await world.create_user("alice", on_nodes=True)
    await full_poller(world).run_round()
    loop = make_loop(world)
    await judge(world, loop)
    assert await alerts(world, "secret_unobservable") == [("node:1", "firing", "warning")]


async def test_node_api_auth_fires_when_the_key_is_rejected(world: World) -> None:
    await managed_fleet(world, 2)
    loop = make_loop(world)
    await judge(world, loop)
    world.nodes["alpha"].state.auth_header = "rotated-elsewhere"
    await world.create_user("late", on_nodes=False)
    await world.settle(max_passes=3)
    await judge(world, loop)
    assert await alerts(world, "node_api_auth") == [("node:1", "firing", "critical")]


async def test_drift_is_reported_as_info(world: World) -> None:
    await managed_fleet(world, 2)
    loop = make_loop(world)
    world.nodes["alpha"].state.edit_user("u0000", enabled=False)  # edited behind the panel's back
    world.clock.advance(30)
    await full_poller(world).run_round()
    await world.settle()
    await judge(world, loop)
    assert await alerts(world, "node_drift") == [("node:1", "firing", "info")]
    assert world.user_on("alpha", "u0000")["enabled"] is True  # and repaired


async def test_sync_error_after_a_rejected_request(world: World) -> None:
    await managed_fleet(world, 2)
    world.nodes["alpha"].failures.http_error(
        400, "bad_request", endpoint="POST /v1/users", times=50
    )
    await world.create_user("newbie", expires_on=date(2030, 1, 1))
    await world.settle(max_passes=3)
    loop = make_loop(world)
    await judge(world, loop)
    assert await alerts(world, "sync_error") == [("node:1", "firing", "warning")]
