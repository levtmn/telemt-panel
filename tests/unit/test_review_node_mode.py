"""Review tests of the observe -> managed switch: stale/future observations, the probe check."""

from __future__ import annotations

import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from mtpanel.domain.node_mode import (
    FUTURE_TOLERANCE_S,
    PROBE_PAIR_ERRORS,
    STALE_AFTER_S,
    SwitchRefused,
    check_probe_result,
    gate_for_node,
    load_switch_record,
    switch_to_managed,
)
from tests.unit.test_node_mode_support import ACTOR, NOW, put_summary
from tests.unit.test_node_mode_switch import (
    CLOCK,
    node_with_expected,
    switched,
)


async def test_an_observation_from_the_future_is_not_fresh(session: AsyncSession) -> None:
    """A summary stamped by a clock that was ahead must not stay 'fresh' until the real clock
    catches up."""
    node, confirmed = await node_with_expected(session)
    await put_summary(session, node, at=NOW + FUTURE_TOLERANCE_S + 1)
    report = await gate_for_node(session, node.id, NOW)
    assert "stale_observation" in report.blockers
    with pytest.raises(SwitchRefused) as info:
        await switch_to_managed(session, node.id, confirmed=confirmed, actor=ACTOR, clock=CLOCK)
    assert info.value.code == "stale_observation"


async def test_a_slightly_future_observation_is_tolerated(session: AsyncSession) -> None:
    node, _ = await node_with_expected(session)
    await put_summary(session, node, at=NOW + FUTURE_TOLERANCE_S)
    assert (await gate_for_node(session, node.id, NOW)).ready


@pytest.mark.parametrize("age", [STALE_AFTER_S - 1, STALE_AFTER_S])
async def test_age_boundary_is_inclusive(session: AsyncSession, age: int) -> None:
    node, _ = await node_with_expected(session)
    await put_summary(session, node, at=NOW - age)
    assert (await gate_for_node(session, node.id, NOW)).ready


async def test_age_one_past_the_boundary_is_stale(session: AsyncSession) -> None:
    node, _ = await node_with_expected(session)
    await put_summary(session, node, at=NOW - STALE_AFTER_S - 1)
    assert "stale_observation" in (await gate_for_node(session, node.id, NOW)).blockers


@pytest.mark.parametrize("error_class", sorted(PROBE_PAIR_ERRORS))
async def test_a_refused_probe_creation_returns_the_node_to_observe(
    session: AsyncSession, error_class: str
) -> None:
    """A 400 on the very first mutation (the _probe) is a failed first mutation, not 'wait'."""
    node, _probe, row = await switched(session)
    row.last_error_class = error_class
    row.last_attempt_at = NOW + 2
    await session.flush()
    check = await check_probe_result(session, node.id, NOW + 3)
    assert (check.state, check.error_class) == ("failed", error_class)
    await session.refresh(node)
    assert node.mode == "observe"
    record = await load_switch_record(session, node.id)
    assert record is not None
    assert record.state == "failed"


async def test_a_bad_request_on_another_pair_does_not_fail_the_switch(
    session: AsyncSession,
) -> None:
    from sqlalchemy import select

    from mtpanel.db.models import NodeUserState, User

    node, probe, _row = await switched(session)
    other = (
        (
            await session.execute(
                select(NodeUserState)
                .join(User, User.id == NodeUserState.user_id)
                .where(NodeUserState.node_id == node.id, User.id != probe.id)
            )
        )
        .scalars()
        .first()
    )
    assert other is not None
    other.last_error_class = "bad_request"
    other.last_attempt_at = NOW + 2
    await session.flush()
    assert (await check_probe_result(session, node.id, NOW + 3)).state == "pending"


@pytest.mark.parametrize(
    ("skew", "age", "blocked"),
    [
        (-61.0, 10, True),  # the panel is 61 s ahead of the node: guard trips
        (-60.0, 10, False),  # exactly 60 s is still fine (guard.clock_guard)
        (-600.0, 181, False),  # the skew is older than SKEW_MAX_AGE_S: not evidence
        (-600.0, 180, True),
        (30.0, 10, False),  # the panel is behind: harmless for expiry
    ],
)
async def test_a_tripped_clock_guard_blocks_the_switch(
    session: AsyncSession, skew: float, age: int, blocked: bool
) -> None:
    node, confirmed = await node_with_expected(session)
    node.clock_skew_s = skew
    node.last_fast_poll_ok_at = NOW - age
    await session.flush()
    report = await gate_for_node(session, node.id, NOW)
    assert ("clock_guard" in report.blockers) is blocked
    if blocked:
        with pytest.raises(SwitchRefused) as info:
            await switch_to_managed(session, node.id, confirmed=confirmed, actor=ACTOR, clock=CLOCK)
        assert info.value.code == "clock_guard"


def test_probe_pair_error_classes_are_exactly_these() -> None:
    assert frozenset({"bad_request", "invalid", "not_converged"}) == PROBE_PAIR_ERRORS
