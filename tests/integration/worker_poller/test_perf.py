"""Budget: 1000 users x 3 nodes, a whole fast tick (all writes included) in well under 2 s.

The wall clock is used here on purpose (a budget is a statement about elapsed time); the logic
itself runs on the ``FakeClock``. Real temp SQLite database, the fake nodes in-process.
Measured on the development machine: a tick takes about 0.3-0.4 s, a full round about 0.7 s.
"""

from __future__ import annotations

import time

from sqlalchemy import insert

from mtpanel.db.engine import write_tx
from mtpanel.db.models import Plan, User
from mtpanel.domain.nodes import ensure_node_user_states
from tests.integration.worker_poller.support import T0, Fleet, secret_of

USERS = 1000
NODES = 3
BUDGET_S = 2.0


async def big_world(fleet: Fleet) -> None:
    for i in range(NODES):
        await fleet.add_node(f"node-{i}")
    async with write_tx(fleet.sm) as session:
        plan_id = (
            await session.execute(
                insert(Plan)
                .values(
                    code="p2",
                    name="p2",
                    kind="paid",
                    devices=2,
                    period_unit="month",
                    period_count=1,
                    price_minor=0,
                    is_active=True,
                    created_at=T0,
                    updated_at=T0,
                )
                .returning(Plan.id)
            )
        ).scalar_one()
        await session.execute(
            insert(User),
            [
                {
                    "username": f"user{i:04d}",
                    "display_name": f"user{i:04d}",
                    "is_system": False,
                    "status": "active",
                    "plan_id": plan_id,
                    "secret": secret_of(i + 1),
                    "created_at": T0,
                    "updated_at": T0,
                }
                for i in range(USERS)
            ],
        )
        await ensure_node_user_states(session)
    for node_index in range(NODES):
        state = fleet.nodes[f"node-{node_index}"].state
        state.bulk_load({f"user{i:04d}": {"secret": secret_of(i + 1)} for i in range(USERS)})
        for i in range(USERS):
            # every user online on every node, two addresses on each (some shared between nodes)
            state.set_active_ips(
                f"user{i:04d}",
                [f"10.{i // 250}.{i % 250}.{node_index + 1}", f"10.{i // 250}.{i % 250}.100"],
                connections=2,
            )
            state.add_traffic(f"user{i:04d}", 1000 * (i + 1))


async def test_a_fast_tick_of_a_thousand_users_on_three_nodes_is_fast(fleet: Fleet) -> None:
    await big_world(fleet)
    poller = fleet.fast()
    durations = []
    for i in range(5):
        if i:
            fleet.clock.advance(60)
        started = time.perf_counter()
        report = await poller.run_tick()
        durations.append(time.perf_counter() - started)
        assert report.partial is False
        assert len(report.ok) == NODES
    assert max(durations) < BUDGET_S, durations
    (live,) = await fleet.rows("SELECT count(*) AS n FROM user_live")
    assert live["n"] == USERS
    assert report.elapsed_ms < BUDGET_S * 1000


async def test_a_full_round_of_a_thousand_users_on_three_nodes_stays_bounded(fleet: Fleet) -> None:
    await big_world(fleet)
    full = fleet.full()
    started = time.perf_counter()
    report = await full.run_round()
    first = time.perf_counter() - started
    assert len(report.ok) == NODES
    fleet.clock.advance(300)
    started = time.perf_counter()
    await full.run_round()
    second = time.perf_counter() - started
    assert max(first, second) < 10.0, (first, second)
    (row,) = await fleet.rows("SELECT count(*) AS n FROM node_user_state WHERE obs_present = 1")
    assert row["n"] == USERS * NODES
