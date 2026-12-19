# ruff: noqa: F401, F811  (fixtures are imported and used as parameters)
"""A realistic fleet: 1000 users on a node (design 1: 200-1000 users), listing, polling and
single-user changes among them.
"""

from __future__ import annotations

import time
from collections.abc import Callable

import pytest

from mtpanel.crypto import secret_fingerprint
from mtpanel.telemt import DEFAULT_MAX_RESPONSE_BYTES, ClientTimeouts, TelemtServerError
from mtpanel.timeutil import FakeClock
from tests.integration.fake_telemt.fixtures import fake_clock, fake_node
from tests.integration.fake_telemt.node import FakeNode

Factory = Callable[..., FakeNode]
N = 1000
EXPIRY = 1792270740


def secret_of(i: int) -> str:
    return f"{i:032x}"  # 000...0001: obviously fake and unique


def name_of(i: int) -> str:
    return f"user-{i:04d}"


def build_fleet(fake_node: Factory, **kwargs: object) -> FakeNode:
    node = fake_node("node-a", **kwargs)
    node.state.bulk_load(
        {
            name_of(i): {
                "secret": secret_of(i),
                **({"expiration_rfc3339": f"2026-{1 + i % 12:02d}-15T20:59:00Z"} if i % 3 else {}),
                **({"enabled": False} if i % 10 == 0 else {}),
                **({"max_unique_ips": 2} if i % 50 == 0 else {}),
            }
            for i in range(N)
        }
    )
    for i in range(0, N, 3):
        ips = [f"10.{i // 256}.{i % 256}.{k}" for k in range(1 + i % 3)]
        node.state.set_active_ips(name_of(i), ips)
    for i in range(N):
        node.state.add_traffic(name_of(i), i * 1000)
    return node


async def test_a_thousand_users_in_one_listing(fake_node: Factory) -> None:
    node = build_fleet(fake_node)
    client = node.client()
    started = time.monotonic()
    reply = await client.users()
    elapsed = time.monotonic() - started
    users = reply.data
    assert len(users) == N
    assert [u.username for u in users] == [name_of(i) for i in range(N)]  # sorted by name
    assert reply.revision == node.state.revision
    assert reply.status == 200
    assert elapsed < 10  # loose: a regression to quadratic behaviour would show up here
    assert sum(u.total_octets for u in users) == sum(i * 1000 for i in range(N))
    assert sum(1 for u in users if not u.enabled) == N // 10
    assert sum(1 for u in users if u.expires_at is None) == len(range(0, N, 3))
    assert sum(1 for u in users if u.max_unique_ips == 2) == N // 50
    by_name = {u.username: u for u in users}
    for i in (0, 1, 2, 499, 999):
        user = by_name[name_of(i)]
        assert user.observed_secret_fp() == secret_fingerprint(secret_of(i))


async def test_the_listing_is_the_size_the_design_assumes(fake_node: Factory) -> None:
    node = build_fleet(fake_node)
    async with node.http(headers={"Authorization": node.auth_header or ""}) as http:
        size = len((await http.get("/v1/users")).content)
    assert 500_000 < size < DEFAULT_MAX_RESPONSE_BYTES  # "about 1 MB per node per minute"


async def test_every_user_is_observable_and_ips_match(fake_node: Factory) -> None:
    node = build_fleet(fake_node)
    users = (await node.client().users()).data
    observable = [u for u in users if u.observed_secret_fp() is not None]
    assert len(observable) == N
    with_ips = {u.username: u.active_unique_ips_list for u in users if u.active_unique_ips}
    assert len(with_ips) == len(range(0, N, 3))
    assert all(u.current_connections == len(u.active_unique_ips_list) for u in users)


async def test_the_lightweight_fast_poll_lists_only_the_active_users(fake_node: Factory) -> None:
    node = build_fleet(fake_node)
    reply = await node.client().active_ips()
    mapping = reply.data.by_user()
    assert len(mapping) == len(range(0, N, 3))
    assert mapping[name_of(0)] == ("10.0.0.0",)
    assert mapping[name_of(3)] == ("10.0.3.0",)
    assert all(1 <= len(ips) <= 3 for ips in mapping.values())
    assert list(mapping) == sorted(mapping)


async def test_one_change_among_a_thousand_users(fake_node: Factory) -> None:
    node = build_fleet(fake_node)
    client = node.client()
    before = {u.username: u for u in (await client.users()).data}
    reply = await client.patch_user(name_of(500), {"max_tcp_conns": 3, "enabled": False})
    assert reply.data.max_tcp_conns == 3
    after = {u.username: u for u in (await client.users()).data}
    assert [n for n in before if before[n] != after[n]] == [name_of(500)]
    assert after[name_of(500)].total_octets == 500 * 1000  # a mutation resets nothing


async def test_a_thousand_users_do_not_fit_a_tiny_response_limit(fake_node: Factory) -> None:
    node = build_fleet(fake_node)
    client = node.client(max_response_bytes=100_000)
    with pytest.raises(TelemtServerError, match="response too large"):
        await client.users()
    assert (await client.health()).status == 200  # small answers are unaffected


async def test_polling_a_fleet_of_nodes(fake_node: Factory, fake_clock: FakeClock) -> None:
    nodes = [build_fleet_small(fake_node, f"node-{k}", 100 + 50 * k) for k in range(4)]
    totals = []
    for node in nodes:
        reply = await node.client().users()
        totals.append(len(reply.data))
    assert totals == [100, 150, 200, 250]
    fake_clock.advance(300)
    uptimes = [(await n.client().system_info()).data.uptime_seconds for n in nodes]
    assert uptimes == [300.0] * 4


def build_fleet_small(fake_node: Factory, name: str, count: int) -> FakeNode:
    node = fake_node(name)
    node.state.bulk_load({name_of(i): {"secret": secret_of(i)} for i in range(count)})
    return node


async def test_creating_users_one_by_one_through_the_api_scales_linearly_enough(
    fake_node: Factory,
) -> None:
    node = fake_node("node-a")
    client = node.client(timeouts=ClientTimeouts(total=30.0))
    started = time.monotonic()
    for i in range(150):
        await client.create_user(name_of(i), secret_of(i))
    assert time.monotonic() - started < 30
    assert len((await client.users()).data) == 150
    assert node.state.config_reload_count == 150
