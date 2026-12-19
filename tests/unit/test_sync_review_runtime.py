"""Review additions for ``sync_runtime`` / ``sync_queue`` (LIKE wildcards, fail-closed gates)."""

from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from mtpanel.db.models import Node
from mtpanel.domain.sync_queue import load_gate
from mtpanel.domain.sync_runtime import (
    GuardDecision,
    SyncRuntime,
    request_allow,
)
from tests.unit.test_sync_queue_support import NOW, mk_node

TRIP = GuardDecision(
    allowed=False, counted=True, kind="delete", reason="mass_delete", count=4, limit=3.0
)


async def test_a_pause_with_a_lookalike_reason_is_not_a_guard_pause(session: AsyncSession) -> None:
    """``_`` is a LIKE wildcard: ``massive`` must not count as ``mass_...`` for the global pause."""
    other = await mk_node(session, "other", sync_paused=True, sync_paused_reason="massive")
    tripped = await mk_node(session, "tripped")
    result = await SyncRuntime().trip(session, tripped.id, TRIP, now=NOW)
    assert result.global_paused is False
    assert (await load_gate(session)).global_paused is False
    assert other.sync_paused is True


async def test_allow_does_not_lift_a_lookalike_pause(session: AsyncSession) -> None:
    node = await mk_node(session, "x", sync_paused=True, sync_paused_reason="massive")
    await request_allow(session, node.id, actor="admin:1", now=NOW)
    report = await SyncRuntime().apply_requests(session, NOW)
    assert report.resumed_nodes == ()
    row = (await session.execute(select(Node).where(Node.id == node.id))).scalar_one()
    assert row.sync_paused is True
