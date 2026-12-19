# ruff: noqa: F401, F811  (fixtures are imported and used as parameters)
"""Authorization against the fake telemt: the header, key rotation with ``api_auth_prev`` and what
the client reports so that the caller can promote the header that works (design 5.3, 5.4).
"""

from __future__ import annotations

from collections.abc import Callable

import pytest

from mtpanel.telemt import (
    TelemtAuthError,
    TelemtClient,
    TelemtConflict,
    TelemtServerError,
    TelemtTransportError,
)
from tests.integration.fake_telemt import SECRET_A, SECRET_B
from tests.integration.fake_telemt.fixtures import fake_clock, fake_node
from tests.integration.fake_telemt.node import FakeNode

Factory = Callable[..., FakeNode]

OLD = "fake-auth-old-0001"
NEW = "fake-auth-new-0002"


def _slot(client: TelemtClient) -> str | None:
    """``client.auth_slot`` through a call, so that mypy does not carry a narrowed type over."""
    return client.auth_slot


def headers_seen(node: FakeNode) -> list[str | None]:
    return [r.authorization for r in node.requests]


async def test_the_nodes_header_is_sent_verbatim(fake_node: Factory) -> None:
    node = fake_node("node-a", auth_header="Bearer  odd  spacing ~!")
    await node.client().health()
    assert headers_seen(node) == ["Bearer  odd  spacing ~!"]


async def test_a_wrong_header_is_an_auth_error(fake_node: Factory) -> None:
    node = fake_node("node-a")
    with pytest.raises(TelemtAuthError) as caught:
        await node.client(auth_header="fake-auth-wrong").users()
    error = caught.value
    assert (error.status, error.code, error.tried_previous) == (401, "unauthorized", False)
    assert error.endpoint == "GET /v1/users"
    assert len(node.requests) == 1
    assert node.requests[0].status == 401


async def test_a_missing_header_is_an_auth_error(fake_node: Factory) -> None:
    node = fake_node("node-a")
    with pytest.raises(TelemtAuthError):
        await node.client(auth_header=None).users()
    assert headers_seen(node) == [None]


async def test_a_node_without_auth_accepts_the_client_with_or_without_a_header(
    fake_node: Factory,
) -> None:
    node = fake_node("node-a", auth_header=None, initial_users={"alice": SECRET_A})
    assert (await node.client(auth_header=None).users()).status == 200
    assert (await node.client(auth_header="whatever-0000").users()).status == 200
    assert headers_seen(node) == [None, "whatever-0000"]


async def test_mutations_with_a_wrong_header_do_nothing(fake_node: Factory) -> None:
    node = fake_node("node-a", initial_users={"alice": SECRET_A})
    client = node.client(auth_header="fake-auth-wrong")
    for call in (
        lambda: client.create_user("bob", SECRET_B),
        lambda: client.patch_user("alice", {"enabled": False}),
        lambda: client.disable_user("alice"),
        lambda: client.delete_user("alice"),
    ):
        with pytest.raises(TelemtAuthError):
            await call()
    assert node.state.usernames == ["alice"]
    assert node.state.get_user("alice")["enabled"] is True
    assert node.state.config_reload_count == 0


# ---------------------------------------------------------------------------
# rotation
# ---------------------------------------------------------------------------


async def test_rotation_in_flight_the_node_still_expects_the_old_header(fake_node: Factory) -> None:
    node = fake_node("node-a", auth_header=OLD, initial_users={"alice": SECRET_A})
    client = node.client(auth_header=NEW, auth_header_prev=OLD)
    first = await client.users()
    assert headers_seen(node) == [NEW, OLD]  # the new value was rejected, the old one accepted
    assert [r.status for r in node.requests] == [401, 200]
    assert first.auth_slot == "previous"
    assert client.auth_slot == "previous"
    second = await client.users()
    assert headers_seen(node)[2:] == [OLD]  # remembered: no more 401 per call
    assert second.auth_slot == "previous"


async def test_rotation_completes_when_the_node_switches_to_the_new_header(
    fake_node: Factory,
) -> None:
    node = fake_node("node-a", auth_header=OLD, initial_users={"alice": SECRET_A})
    client = node.client(auth_header=NEW, auth_header_prev=OLD)
    await client.users()
    assert _slot(client) == "previous"
    node.state.set_auth_header(NEW)  # telemt restarted with the new auth_header
    reply = await client.users()
    assert reply.auth_slot == "current"
    assert _slot(client) == "current"
    assert headers_seen(node)[2:] == [OLD, NEW]  # one more rejection, then the new value works
    await client.users()
    assert headers_seen(node)[-1] == NEW
    assert len(node.requests) == 5


async def test_a_node_that_already_has_the_new_header_costs_nothing_extra(
    fake_node: Factory,
) -> None:
    node = fake_node("node-a", auth_header=NEW, initial_users={"alice": SECRET_A})
    client = node.client(auth_header=NEW, auth_header_prev=OLD)
    for _ in range(3):
        assert (await client.users()).auth_slot == "current"
    assert headers_seen(node) == [NEW, NEW, NEW]


async def test_neither_header_is_accepted(fake_node: Factory) -> None:
    node = fake_node("node-a", auth_header="fake-auth-third-0003")
    client = node.client(auth_header=NEW, auth_header_prev=OLD)
    with pytest.raises(TelemtAuthError) as caught:
        await client.users()
    assert caught.value.tried_previous is True
    assert (caught.value.status, caught.value.code) == (401, "unauthorized")
    assert headers_seen(node) == [NEW, OLD]
    assert client.auth_slot is None


async def test_a_mutation_is_executed_exactly_once_across_the_fallback(fake_node: Factory) -> None:
    node = fake_node("node-a", auth_header=OLD)
    client = node.client(auth_header=NEW, auth_header_prev=OLD)
    reply = await client.create_user("alice", SECRET_A)
    assert reply.status == 202
    assert reply.auth_slot == "previous"
    assert [(r.method, r.status) for r in node.requests] == [("POST", 401), ("POST", 202)]
    assert node.state.usernames == ["alice"]
    assert node.state.config_reload_count == 1


async def test_a_conflict_after_the_fallback_is_a_conflict_not_an_auth_error(
    fake_node: Factory,
) -> None:
    node = fake_node("node-a", auth_header=OLD, initial_users={"alice": SECRET_A})
    client = node.client(auth_header=NEW, auth_header_prev=OLD)
    with pytest.raises(TelemtConflict) as caught:
        await client.create_user("alice", SECRET_B)
    assert caught.value.user_exists
    assert client.auth_slot == "previous"


async def test_an_old_header_alone_works_after_the_node_is_rotated_back(fake_node: Factory) -> None:
    node = fake_node("node-a", auth_header=NEW)
    client = node.client(auth_header=OLD, auth_header_prev=NEW)  # configured the other way round
    reply = await client.health()
    assert reply.auth_slot == "previous"
    assert headers_seen(node) == [OLD, NEW]


async def test_a_transport_failure_during_the_fallback_is_a_transport_error(
    fake_node: Factory,
) -> None:
    node = fake_node("node-a", auth_header=OLD)
    node.failures.down(skip=1, times=1)  # the first (rejected) attempt reaches the app only
    client = node.client(auth_header=NEW, auth_header_prev=OLD)
    with pytest.raises(TelemtTransportError):
        await client.health()
    assert headers_seen(node) == [NEW]


async def test_a_server_error_after_a_good_header_is_not_an_auth_error(fake_node: Factory) -> None:
    node = fake_node("node-a", auth_header=NEW)
    node.failures.http_error(500, endpoint="GET /v1/users")
    client = node.client(auth_header=NEW, auth_header_prev=OLD)
    with pytest.raises(TelemtServerError):
        await client.users()
    assert len(node.failures.log) == 1  # one attempt: a 500 is not a reason to try another header
    assert client.auth_slot == "current"  # the header got us past the gate


async def test_injected_401_on_both_attempts_reports_both_tried(fake_node: Factory) -> None:
    node = fake_node("node-a", auth_header=NEW)
    node.failures.unauthorized()
    client = node.client(auth_header=NEW, auth_header_prev=OLD)
    with pytest.raises(TelemtAuthError) as caught:
        await client.health()
    assert caught.value.tried_previous is True
    assert node.requests == []  # the injected 401 is in front of the application


async def test_an_injected_401_does_not_hide_a_real_rejection_of_the_other_header(
    fake_node: Factory,
) -> None:
    node = fake_node("node-a", auth_header=NEW)
    node.failures.unauthorized(times=1)
    client = node.client(auth_header=NEW, auth_header_prev=OLD)
    with pytest.raises(TelemtAuthError) as caught:
        await client.health()
    # NEW was "rejected" by the injection, OLD is really wrong for the node: both failed
    assert caught.value.tried_previous is True
    assert headers_seen(node) == [OLD]


async def test_read_only_is_reported_as_auth_without_a_second_attempt(fake_node: Factory) -> None:
    node = fake_node("node-a", auth_header=NEW, initial_users={"alice": SECRET_A}, read_only=True)
    client = node.client(auth_header=NEW, auth_header_prev=OLD)
    with pytest.raises(TelemtAuthError) as caught:
        await client.disable_user("alice")
    assert (caught.value.status, caught.value.code, caught.value.tried_previous) == (
        403,
        "read_only",
        False,
    )
    assert headers_seen(node) == [NEW]
    assert client.auth_slot == "current"


async def test_two_clients_do_not_share_the_remembered_header(fake_node: Factory) -> None:
    node = fake_node("node-a", auth_header=OLD)
    first = node.client(auth_header=NEW, auth_header_prev=OLD)
    second = node.client(auth_header=NEW, auth_header_prev=OLD)
    await first.health()
    assert (first.auth_slot, second.auth_slot) == ("previous", None)
    await second.health()
    assert headers_seen(node) == [NEW, OLD, NEW, OLD]
