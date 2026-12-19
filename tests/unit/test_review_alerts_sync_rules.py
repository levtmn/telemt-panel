"""Review tests of the sync alert facts: a stale pair error must not outlive managed mode."""

from __future__ import annotations

import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from mtpanel.worker.alerting import build_rule_input
from mtpanel.worker.state import WorkerState
from tests.unit.test_node_mode_support import NOW, mk_state, mk_user, standard_node


@pytest.mark.parametrize(("mode", "expected"), [("managed", True), ("observe", False)])
async def test_a_pair_auth_error_only_counts_while_the_node_is_managed(
    session: AsyncSession, mode: str, expected: bool
) -> None:
    """After a failed probe check the node is back in observe with its pair errors in place;
    nothing is sent any more, so they are no evidence that the key is rejected now."""
    node, _users = await standard_node(session, mode=mode)
    extra = await mk_user(session, "extra")
    row = await mk_state(session, node, extra)
    row.last_error_class = "auth"
    row.last_attempt_at = NOW - 5
    await session.flush()
    inp = await build_rule_input(session, WorkerState(), NOW, None)
    (fact,) = [f for f in inp.nodes if f.node_id == node.id]
    assert fact.auth_rejected is expected
