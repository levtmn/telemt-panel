"""Review round 1: end-to-end scenarios the first build did not cover (design 1.3, 5.5, 9.4).

Every test runs the real :class:`~mtpanel.worker.runtime.Worker` against the fake telemt, a real
SQLite file and virtual time (see ``conftest.py``).
"""

from __future__ import annotations

from sqlalchemy import select

from mtpanel.db.models import Node
from tests.integration.worker_runtime.conftest import Harness
from tests.unit.test_worker_runtime_support import FAKE_SECRET


async def stored_revision(h: Harness) -> str | None:
    async with h.sm() as session:
        return await session.scalar(select(Node.api_revision).where(Node.id == h.node_id))


# ---------------------------------------------------------------------------------------------
# A changed api revision triggers an out-of-schedule full poll (fast poller -> request_full)
# ---------------------------------------------------------------------------------------------


async def test_a_changed_api_revision_triggers_a_full_poll_within_two_minutes(
    harness: Harness,
) -> None:
    h = harness
    async with h.running():
        await h.sim.advance(5)  # the start-up round has been stored
        first = await stored_revision(h)
        assert first == h.node.state.revision
        h.node.state.add_user("zed", FAKE_SECRET)  # somebody edits telemt.toml behind our back
        assert h.node.state.revision != first
        # the scheduled round is 5 minutes after the start; two minutes are enough for the
        # next fast tick to notice the revision and for the full poller to answer the request
        await h.sim.advance(120)
        assert await stored_revision(h) == h.node.state.revision


async def test_an_unchanged_revision_does_not_cause_extra_full_polls(harness: Harness) -> None:
    h = harness
    async with h.running() as worker:
        await h.sim.advance(5)
        rounds_before = worker_full_rounds(worker)
        await h.sim.advance(120)
        assert worker_full_rounds(worker) == rounds_before


def worker_full_rounds(worker: object) -> int:
    full = getattr(worker, "_full")  # noqa: B009 (white-box counter of the real FullPoller)
    rounds = full.rounds_ok
    assert isinstance(rounds, int)
    return rounds
