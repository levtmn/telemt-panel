"""End to end: the expiry loop, the reconciler and fake telemt nodes on one FakeClock."""

from __future__ import annotations

from datetime import date

from sqlalchemy import func, select

from mtpanel.db.models import Notification
from mtpanel.domain import billing
from mtpanel.domain import user_notices as un
from tests.integration.worker_expiry.conftest import World, drive, exp, expiry_loop
from tests.unit.test_billing_support import renew_args

DAY = date(2026, 1, 5)
EXPIRES = exp(DAY)  # 2026-01-05 23:59:00 MSK


async def fleet(w: World, *, mode: str = "managed") -> None:
    await w.add_node("alpha", mode=mode)
    await w.add_node("beta", mode=mode)
    await w.add_probe()


async def start(w: World, name: str = "alice", *, on: date = DAY) -> None:
    await w.create_user(name, expires_on=on, on_nodes=True)
    await w.settle()  # converge the initial state; nothing mutates afterwards but the cut


def enabled_on(w: World, node: str, name: str) -> bool:
    return bool(w.user_on(node, name)["enabled"])


async def test_the_cut_reaches_both_nodes_within_a_minute(world: World) -> None:
    await fleet(world)
    await start(world)
    assert enabled_on(world, "alpha", "alice")
    world.clock.set(EXPIRES - 150)
    loop = expiry_loop(world)
    cuts = await drive(world, loop, EXPIRES + 70)
    assert len(cuts) == 1
    assert EXPIRES <= cuts[0] <= EXPIRES + 60  # 23:59:00 + <= 60 s
    for node in ("alpha", "beta"):
        assert not enabled_on(world, node, "alice")
        assert ("POST", "/v1/users/alice/disable") in world.mutations(node)
    assert enabled_on(world, "alpha", "_probe")  # the system user is untouched


async def test_the_cut_happens_at_the_exact_second_when_the_loop_is_awake(world: World) -> None:
    await fleet(world)
    await start(world)
    world.clock.set(EXPIRES - 10)
    cuts = await drive(world, expiry_loop(world), EXPIRES + 5)
    assert cuts == [EXPIRES]  # the sleep was aligned to the expiry


async def test_nothing_is_cut_before_the_moment(world: World) -> None:
    await fleet(world)
    await start(world)
    world.clock.set(EXPIRES - 300)
    assert await drive(world, expiry_loop(world), EXPIRES - 1) == []
    assert enabled_on(world, "alpha", "alice")
    assert (await world.user_row("alice"))["expiry_applied_at"] is None


async def test_observe_mode_marks_the_database_but_never_touches_the_node(world: World) -> None:
    await fleet(world, mode="observe")
    await world.create_user("alice", expires_on=DAY, on_nodes=True)
    world.clock.set(EXPIRES - 5)
    before = [world.requests(n) for n in ("alpha", "beta")]
    cuts = await drive(world, expiry_loop(world), EXPIRES + 70)
    assert len(cuts) == 1
    assert (await world.user_row("alice"))["expiry_applied_at"] == EXPIRES
    assert [world.requests(n) for n in ("alpha", "beta")] == before
    assert enabled_on(world, "alpha", "alice")


async def test_a_renewal_before_the_cut_keeps_the_user_enabled(world: World) -> None:
    await fleet(world)
    await start(world)
    world.clock.set(EXPIRES - 20)
    loop = expiry_loop(world)
    plan_id = (await world.rows("SELECT id FROM plans"))[0]["id"]
    from mtpanel.db.engine import write_tx
    from mtpanel.db.models import Plan

    async with write_tx(world.sm) as session:
        plan = await session.get(Plan, plan_id)
        assert plan is not None
        await billing.renew(
            session,
            world.user_ids["alice"],
            clock=world.clock,
            notifier=un.default_notifier,
            **renew_args(plan, date(2026, 2, 5), confirm_past=True, paid_on=date(2026, 1, 5)),
        )
    assert await drive(world, loop, EXPIRES + 70) == []
    for node in ("alpha", "beta"):
        assert enabled_on(world, node, "alice")
    assert "/v1/users/alice/disable" not in [p for _, p in world.mutations("alpha")]


async def test_a_renewal_after_the_cut_reenables_on_every_node(world: World) -> None:
    await fleet(world)
    await start(world)
    world.clock.set(EXPIRES - 5)
    loop = expiry_loop(world)
    await drive(world, loop, EXPIRES + 70)
    assert not enabled_on(world, "alpha", "alice")
    plan_id = (await world.rows("SELECT id FROM plans"))[0]["id"]
    from mtpanel.db.engine import write_tx
    from mtpanel.db.models import Plan

    async with write_tx(world.sm) as session:
        plan = await session.get(Plan, plan_id)
        assert plan is not None
        await billing.renew(
            session,
            world.user_ids["alice"],
            clock=world.clock,
            notifier=un.default_notifier,
            **renew_args(plan, date(2026, 2, 5), paid_on=date(2026, 1, 5)),
        )
    await world.settle()
    for node in ("alpha", "beta"):
        assert enabled_on(world, node, "alice")


async def test_a_mass_expiry_is_not_a_mass_change(world: World) -> None:
    """Fifty users expiring in the same minute are cut without tripping the pause (design 5.6)."""
    await fleet(world)
    for index in range(50):
        await world.create_user(f"u{index:02d}", expires_on=DAY, on_nodes=True)
    await world.settle()
    world.clock.set(EXPIRES - 5)
    cuts = await drive(world, expiry_loop(world), EXPIRES + 90)
    assert len(cuts) == 1
    for node in ("alpha", "beta"):
        row = await world.node_row(node)
        assert not row["sync_paused"]
        disabled = [name for name in world.usernames_on(node) if not enabled_on(world, node, name)]
        assert len(disabled) == 50
    async with world.sm() as session:
        count = await session.scalar(
            select(func.count())
            .select_from(Notification)
            .where(Notification.template_key == "user.expired")
        )
    assert count == 50  # one per user (suppressed rows: no mailbox in this world)


async def test_a_restarted_loop_neither_recuts_nor_repeats_messages(world: World) -> None:
    await fleet(world)
    await start(world)
    world.clock.set(EXPIRES - 5)
    await drive(world, expiry_loop(world), EXPIRES + 70)
    mutations = [world.mutations(n) for n in ("alpha", "beta")]
    rev = (await world.user_row("alice"))["rev"]
    again = await drive(world, expiry_loop(world), EXPIRES + 400)  # a new process
    assert again == []
    assert (await world.user_row("alice"))["rev"] == rev
    assert [world.mutations(n) for n in ("alpha", "beta")] == mutations


async def test_a_downtime_over_the_expiry_is_caught_up_on_start(world: World) -> None:
    await fleet(world)
    await start(world)
    world.clock.set(EXPIRES + 6 * 3600)  # the worker was down across the moment
    cuts = await drive(world, expiry_loop(world), EXPIRES + 6 * 3600 + 30)
    assert len(cuts) == 1
    assert not enabled_on(world, "alpha", "alice")
