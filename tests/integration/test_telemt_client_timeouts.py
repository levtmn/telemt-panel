# ruff: noqa: F401, F811  (fixtures are imported and used as parameters)
"""Time limits of the client against the fake telemt's ``hang`` and ``slow`` injection.

The in-process transport has no socket, so ``httpx``'s own connect/read timeouts cannot fire here;
what ends a silent node is the client's *total* deadline (a real ``asyncio`` timeout, kept short in
these tests). The socket-level timeouts are covered in ``test_telemt_client_socket.py``.
"""

from __future__ import annotations

import asyncio
import time
from collections.abc import Awaitable, Callable
from typing import Any

import pytest

from mtpanel.telemt import (
    ClientTimeouts,
    TelemtClient,
    TelemtError,
    TelemtTransportError,
    UserLimits,
)
from tests.integration.fake_telemt import SECRET_A, SECRET_B
from tests.integration.fake_telemt.fixtures import fake_clock, fake_node
from tests.integration.fake_telemt.node import FakeNode

Factory = Callable[..., FakeNode]
SHORT = ClientTimeouts(total=0.1)
#: For tests whose later calls must succeed under the same deadline on a loaded machine.
MEDIUM = ClientTimeouts(total=0.5)


def calls(client: TelemtClient) -> list[tuple[str, Callable[[], Awaitable[Any]], str]]:
    return [
        ("users", lambda: client.users(), "GET /v1/users"),
        ("user", lambda: client.user("alice"), "GET /v1/users/{name}"),
        ("create_user", lambda: client.create_user("carol", SECRET_B), "POST /v1/users"),
        (
            "patch_user",
            lambda: client.patch_user("alice", {"enabled": False}),
            "PATCH /v1/users/{name}",
        ),
        ("enable_user", lambda: client.enable_user("alice"), "POST /v1/users/{name}/enable"),
        ("disable_user", lambda: client.disable_user("alice"), "POST /v1/users/{name}/disable"),
        ("delete_user", lambda: client.delete_user("alice"), "DELETE /v1/users/{name}"),
        ("active_ips", lambda: client.active_ips(), "GET /v1/stats/users/active-ips"),
        ("health", lambda: client.health(), "GET /v1/health"),
        ("ready", lambda: client.ready(), "GET /v1/health/ready"),
        ("system_info", lambda: client.system_info(), "GET /v1/system/info"),
        ("stats_summary", lambda: client.stats_summary(), "GET /v1/stats/summary"),
        ("config_domains", lambda: client.config_domains(), "GET /v1/config"),
        ("security_posture", lambda: client.security_posture(), "GET /v1/security/posture"),
    ]


@pytest.mark.parametrize("index", range(14))
async def test_every_method_gives_up_on_a_silent_node(fake_node: Factory, index: int) -> None:
    node = fake_node("node-a", initial_users={"alice": SECRET_A, "bob": SECRET_B})
    node.failures.hang()
    client = node.client(timeouts=SHORT)
    name, call, endpoint = calls(client)[index]
    started = time.monotonic()
    with pytest.raises(TelemtTransportError) as caught:
        await asyncio.wait_for(call(), timeout=10)
    assert time.monotonic() - started < 5, name
    assert str(caught.value) == f"telemt {endpoint}: timeout"
    assert caught.value.endpoint == endpoint
    assert caught.value.__context__ is None
    assert node.state.usernames == ["alice", "bob"]


async def test_a_hung_call_is_a_transport_error_the_next_call_works(fake_node: Factory) -> None:
    node = fake_node("node-a", initial_users={"alice": SECRET_A})
    node.failures.hang(times=1)
    client = node.client(timeouts=MEDIUM)
    with pytest.raises(TelemtTransportError):
        await client.users()
    assert (await client.users()).status == 200


async def test_a_mutation_that_hangs_after_being_applied_is_visible_afterwards(
    fake_node: Factory,
) -> None:
    node = fake_node("node-a", initial_users={"alice": SECRET_A})
    node.failures.hang(when="after", endpoint="POST /v1/users", times=1)
    client = node.client(timeouts=MEDIUM)
    with pytest.raises(TelemtTransportError):
        await client.create_user("carol", SECRET_B, limits=UserLimits(max_unique_ips=2))
    carol = await client.user("carol")
    assert carol is not None
    assert carol.data.max_unique_ips == 2


async def test_a_slow_node_within_the_deadline_is_fine(fake_node: Factory) -> None:
    node = fake_node("node-a", initial_users={"alice": SECRET_A})
    node.failures.slow(0.05)
    started = time.monotonic()
    reply = await node.client(timeouts=ClientTimeouts(total=3.0)).users()
    assert time.monotonic() - started >= 0.04
    assert len(reply.data) == 1


async def test_a_slow_node_past_the_deadline_times_out(fake_node: Factory) -> None:
    node = fake_node("node-a", initial_users={"alice": SECRET_A})
    node.failures.slow(2.0, times=1)
    client = node.client(timeouts=MEDIUM)
    started = time.monotonic()
    with pytest.raises(TelemtTransportError, match="timeout"):
        await client.users()
    assert time.monotonic() - started < 1.5  # it did not wait for the slow answer
    assert (await client.users()).status == 200


async def test_slow_after_applies_before_the_client_gives_up(fake_node: Factory) -> None:
    node = fake_node("node-a", initial_users={"alice": SECRET_A})
    node.failures.slow(2.0, when="after", times=1)
    with pytest.raises(TelemtTransportError):
        await node.client(timeouts=SHORT).create_user("carol", SECRET_B)
    assert "carol" in node.state.usernames


async def test_concurrent_calls_time_out_independently(fake_node: Factory) -> None:
    node = fake_node("node-a", initial_users={"alice": SECRET_A})
    node.failures.hang(endpoint="GET /v1/users")
    node.failures.hang(endpoint="GET /v1/system/info")
    client = node.client(timeouts=SHORT)
    results = await asyncio.gather(
        client.users(),
        client.health(),
        client.system_info(),
        client.stats_summary(),
        client.ready(),
        return_exceptions=True,
    )
    kinds = [type(r).__name__ for r in results]
    assert kinds == [
        "TelemtTransportError",
        "Reply",
        "TelemtTransportError",
        "Reply",
        "Reply",
    ]


async def test_cancelling_a_call_does_not_break_the_client(fake_node: Factory) -> None:
    node = fake_node("node-a", initial_users={"alice": SECRET_A})
    node.failures.hang(times=1)
    client = node.client(timeouts=ClientTimeouts(total=30.0))
    task = asyncio.create_task(client.users())
    await asyncio.sleep(0.02)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert (await client.users()).status == 200


async def test_the_pollers_deadline_wrapper_cancels_cleanly(fake_node: Factory) -> None:
    node = fake_node("node-a", initial_users={"alice": SECRET_A})
    node.failures.hang()
    client = node.client(timeouts=ClientTimeouts(total=30.0))
    with pytest.raises(TimeoutError):
        async with asyncio.timeout(0.05):
            await client.users()  # an outer deadline wins over the client's own


async def test_a_dead_node_fails_fast_without_waiting_for_the_deadline(fake_node: Factory) -> None:
    node = fake_node("node-a")
    node.failures.down()
    client = node.client(timeouts=ClientTimeouts(total=30.0))
    started = time.monotonic()
    with pytest.raises(TelemtTransportError):
        await client.users()
    assert time.monotonic() - started < 2


async def test_each_call_gets_its_own_full_deadline(fake_node: Factory) -> None:
    node = fake_node("node-a", initial_users={"alice": SECRET_A})
    node.failures.slow(0.1)
    client = node.client(timeouts=ClientTimeouts(total=0.3))
    for _ in range(5):  # 5 x 0.1 s > 0.3 s: a deadline shared by the calls would have expired
        await client.health()


async def test_the_total_deadline_covers_the_auth_fallback_attempts_separately(
    fake_node: Factory,
) -> None:
    node = fake_node("node-a", auth_header="fake-auth-old-0001")
    node.failures.slow(0.05)
    client = node.client(
        auth_header="fake-auth-new-0002",
        auth_header_prev="fake-auth-old-0001",
        timeouts=ClientTimeouts(total=0.5),
    )
    reply = await client.health()  # two exchanges of 0.05 s each, each under its own deadline
    assert reply.auth_slot == "previous"
