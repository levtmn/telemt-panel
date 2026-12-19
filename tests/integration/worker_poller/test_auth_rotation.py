"""Scenario 6: API key rotation through the pollers (design 5.3).

The row holds the new value as current and the old one as previous. While the node still wants
the old value the polls succeed through the fallback; once the node accepts the new value the
fast (or full) poll clears ``api_auth_prev_enc`` in its own transaction.
"""

from __future__ import annotations

from mtpanel.db.engine import write_tx
from mtpanel.domain import nodes as nodes_domain
from tests.integration.worker_poller.support import T0, Fleet

OLD = "fake-auth-old-0001"
NEW = "fake-auth-new-0002"


async def rotated(fleet: Fleet, *, node_accepts: str) -> None:
    await fleet.add_node("node-a", auth_header=OLD)
    async with write_tx(fleet.sm) as session:
        await nodes_domain.set_api_auth(
            session, fleet.node_ids["node-a"], NEW, box=fleet.box, actor="admin:1"
        )
    fleet.nodes["node-a"].state.set_auth_header(node_accepts)


async def prev_set(fleet: Fleet) -> bool:
    return (await fleet.node_row("node-a"))["api_auth_prev_enc"] is not None


def headers(fleet: Fleet) -> list[str | None]:
    return [r.authorization for r in fleet.nodes["node-a"].requests]


async def test_polls_succeed_with_the_old_value_and_the_previous_credential_is_kept(
    fleet: Fleet,
) -> None:
    await rotated(fleet, node_accepts=OLD)
    poller = fleet.fast()
    for i in range(3):
        report = await fleet.tick(poller, advance=60 if i else 0)
        assert report.failed == ()
    row = await fleet.node_row("node-a")
    assert (row["fast_fail_streak"], row["last_poll_error"], row["status"]) == (0, None, "active")
    assert await prev_set(fleet)
    audit = await fleet.rows("SELECT * FROM audit_log WHERE action = 'node.api_auth_prev_clear'")
    assert audit == []
    # the first poll paid for the rejected new value; after that the client remembered what works
    assert headers(fleet)[-4:] == [OLD] * 4


async def test_the_previous_credential_is_cleared_as_soon_as_the_node_accepts_the_new_one(
    fleet: Fleet,
) -> None:
    await rotated(fleet, node_accepts=OLD)
    poller = fleet.fast()
    await poller.run_tick()
    assert await prev_set(fleet)
    fleet.nodes["node-a"].state.set_auth_header(NEW)  # the node restarted with the new key
    report = await fleet.tick(poller)  # the client tries the old one, gets 401, then the new one
    assert report.failed == ()
    assert not await prev_set(fleet)
    audit = await fleet.rows(
        "SELECT actor, entity_id, at FROM audit_log WHERE action = 'node.api_auth_prev_clear'"
    )
    assert audit == [{"actor": "worker", "entity_id": fleet.node_ids["node-a"], "at": T0 + 60}]
    # the polls go on with the new value alone
    fleet.nodes["node-a"].requests.clear()
    await fleet.tick(poller)
    assert set(headers(fleet)) == {NEW}
    assert (await fleet.node_row("node-a"))["fast_fail_streak"] == 0


async def test_a_node_that_already_has_the_new_value_is_promoted_at_the_first_poll(
    fleet: Fleet,
) -> None:
    await rotated(fleet, node_accepts=NEW)
    await fleet.fast().run_tick()
    assert not await prev_set(fleet)


async def test_the_full_poll_promotes_too(fleet: Fleet) -> None:
    await rotated(fleet, node_accepts=NEW)
    await fleet.full().run_round()
    assert not await prev_set(fleet)


async def test_neither_value_accepted_is_an_auth_failure_and_keeps_both(fleet: Fleet) -> None:
    await rotated(fleet, node_accepts="fake-auth-third-0003")
    poller = fleet.fast()
    for i in range(3):
        report = await fleet.tick(poller, advance=60 if i else 0)
        assert report.errors == {fleet.node_ids["node-a"]: "auth"}
    row = await fleet.node_row("node-a")
    assert (row["status"], row["fast_fail_streak"], row["last_poll_error"]) == ("error", 3, "auth")
    assert await prev_set(fleet)


async def test_a_second_rotation_after_the_client_was_built_is_picked_up_and_not_undone(
    fleet: Fleet,
) -> None:
    await rotated(fleet, node_accepts=NEW)
    poller = fleet.fast()
    await poller.run_tick()
    assert not await prev_set(fleet)
    third = "fake-auth-third-0003"
    async with write_tx(fleet.sm) as session:
        await nodes_domain.set_api_auth(
            session, fleet.node_ids["node-a"], third, box=fleet.box, actor="admin:1"
        )
    fleet.nodes["node-a"].state.set_auth_header(NEW)  # the node still has the second value
    report = await fleet.tick(poller)  # the pool rebuilds the client: current=third, previous=NEW
    assert report.failed == ()
    assert await prev_set(fleet)  # the second rotation is not complete: NEW is the previous value
    fleet.nodes["node-a"].state.set_auth_header(third)
    await fleet.tick(poller)
    assert not await prev_set(fleet)
