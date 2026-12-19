# ruff: noqa: F401  (fixtures are used by name)
"""The observe -> managed switch against fake telemt nodes: the reconciler's world plus pollers."""

from __future__ import annotations

from collections.abc import AsyncIterator
from datetime import date

import pytest_asyncio

from mtpanel.domain import node_mode
from mtpanel.timeutil import FakeClock
from mtpanel.worker.poller import FullPoller
from tests.integration.fake_telemt.fixtures import fake_clock, fake_node
from tests.integration.worker_reconciler.conftest import ACTOR, T0, World, secret_of, world


def full_poller(w: World) -> FullPoller:
    return FullPoller(w.sm, w.pool, w.state, w.clock)


async def build_observed(w: World, *, read_only: bool = False) -> int:
    """One observed node 'alpha' holding: alice (expired, still enabled), bob (extra limits),
    carol (matching); no ``_probe``. Returns the node id after one full poll."""
    await w.add_node("alpha", mode="observe")
    await w.create_user("alice", expires_on=date(2026, 1, 2), on_nodes=["alpha"])
    await w.create_user("bob", on_nodes=["alpha"])
    w.nodes["alpha"].state.edit_user("bob", max_tcp_conns=5)
    await w.create_user("carol", on_nodes=["alpha"])
    w.nodes["alpha"].state.read_only = read_only  # set after seeding: the seed writes
    w.clock.advance(3 * 86400)  # alice's day is over; the node never heard of it
    await full_poller(w).run_round()
    return w.node_ids["alpha"]


async def confirm_now(w: World, node_id: int) -> node_mode.ConfirmedSet:
    async with w.sm() as s:
        return await node_mode.confirm_all_expected(s, node_id, w.clock.now())
