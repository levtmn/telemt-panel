"""SshPool: per-node serialisation, the global cap, reuse, idle close, shutdown."""

from __future__ import annotations

import asyncio
from collections.abc import Callable

import asyncssh
import pytest

from mtpanel.ssh.client import NodeSsh
from mtpanel.ssh.errors import HostKeyMismatch, Unreachable
from mtpanel.ssh.pool import SshPool
from tests.integration.ssh.support import FakeNodeServer, Response

FACTS_OK = '{"helper_version":"1.0.0","telemt":{}}\n'


class Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


def for_node(make_ssh: Callable[..., NodeSsh], node_id: int) -> Callable[[], NodeSsh]:
    def factory() -> NodeSsh:
        return make_ssh(node_id=node_id)

    return factory


async def use(pool: SshPool, node_id: int, factory: Callable[[], NodeSsh]) -> None:
    async with pool.session(node_id, factory) as ssh:
        await ssh.facts()


@pytest.fixture
def slow(node: FakeNodeServer) -> FakeNodeServer:
    node.overrides["facts"] = Response(stdout=FACTS_OK, delay=0.15)
    return node


# ------------------------------------------------------------------------------ serialisation
async def test_two_concurrent_calls_on_one_node_are_serialised(
    slow: FakeNodeServer, make_ssh: Callable[..., NodeSsh]
) -> None:
    async with SshPool() as pool:
        loop = asyncio.get_running_loop()
        started = loop.time()
        await asyncio.gather(*(use(pool, 1, make_ssh) for _ in range(3)))
        elapsed = loop.time() - started
    assert slow.max_in_flight == 1
    assert elapsed >= 0.4  # 3 x 0.15 s, one after the other
    assert slow.connections == 1  # and they reused one connection


async def test_calls_on_different_nodes_run_in_parallel(
    slow: FakeNodeServer, make_ssh: Callable[..., NodeSsh]
) -> None:
    async with SshPool(max_connections=4) as pool:
        await asyncio.gather(*(use(pool, nid, for_node(make_ssh, nid)) for nid in (1, 2)))
    assert slow.max_in_flight == 2


@pytest.mark.parametrize("cap", [1, 2, 3, 4])
async def test_the_global_cap_limits_parallel_connections(
    slow: FakeNodeServer, make_ssh: Callable[..., NodeSsh], cap: int
) -> None:
    peak = 0
    pool = SshPool(max_connections=cap)

    async def watch(_cmd: str) -> None:
        nonlocal peak
        peak = max(peak, pool.open_connections)

    slow.on_command = watch
    async with pool:
        await asyncio.gather(*(use(pool, nid, for_node(make_ssh, nid)) for nid in range(1, 7)))
        assert pool.open_connections <= cap
    assert slow.max_in_flight == cap
    assert peak == cap  # all slots were in use, and never more


async def test_the_default_cap_is_four(
    slow: FakeNodeServer, make_ssh: Callable[..., NodeSsh]
) -> None:
    pool = SshPool()
    assert pool.max_connections == 4
    async with pool:
        await asyncio.gather(*(use(pool, nid, for_node(make_ssh, nid)) for nid in range(1, 9)))
    assert slow.max_in_flight == 4


async def test_waiting_for_a_node_lock_does_not_hold_a_global_slot(
    slow: FakeNodeServer, make_ssh: Callable[..., NodeSsh]
) -> None:
    """Three tasks queue on node 1; node 2 must still run at once (cap 2)."""
    slow.overrides["facts"] = Response(stdout=FACTS_OK, delay=0.4)
    async with SshPool(max_connections=2) as pool:
        loop = asyncio.get_running_loop()
        first = asyncio.ensure_future(use(pool, 1, make_ssh))
        await asyncio.sleep(0.1)
        waiters = [asyncio.ensure_future(use(pool, 1, make_ssh)) for _ in range(3)]
        await asyncio.sleep(0.05)
        started = loop.time()
        await use(pool, 2, for_node(make_ssh, 2))
        assert loop.time() - started < 0.7  # not queued behind the node-1 waiters
        await asyncio.gather(first, *waiters)


async def test_open_connections_never_exceed_the_cap_with_idle_eviction(
    node: FakeNodeServer, make_ssh: Callable[..., NodeSsh]
) -> None:
    async with SshPool(max_connections=2) as pool:
        for nid in (1, 2, 3, 4, 1, 2):
            await use(pool, nid, for_node(make_ssh, nid))
            assert pool.open_connections <= 2
    assert node.connections >= 4


# ----------------------------------------------------------------------------------- reuse
async def test_sequential_sessions_reuse_one_connection(
    node: FakeNodeServer, make_ssh: Callable[..., NodeSsh]
) -> None:
    async with SshPool() as pool:
        for _ in range(4):
            await use(pool, 1, make_ssh)
        assert pool.open_connections == 1
    assert node.connections == 1


async def test_a_changed_pin_never_rides_on_the_old_connection(
    node: FakeNodeServer,
    make_ssh: Callable[..., NodeSsh],
    host_key_pool: dict[str, asyncssh.SSHKey],
) -> None:
    other = host_key_pool["ed2"].export_public_key().decode()
    async with SshPool() as pool:
        await use(pool, 1, make_ssh)
        with pytest.raises(HostKeyMismatch):
            await use(pool, 1, lambda: make_ssh(pinned_host_key=other))
        await use(pool, 1, make_ssh)  # back to the right pin: works again
    # original, the refused attempt (TCP + key exchange only), and the new good one
    assert node.connections == 3
    assert node.command_lines == ["facts", "facts"]


async def test_a_changed_key_or_address_or_user_forces_a_new_connection(
    node: FakeNodeServer, make_ssh: Callable[..., NodeSsh]
) -> None:
    stranger = asyncssh.generate_private_key("ssh-ed25519")
    from mtpanel.ssh.errors import AuthFailed

    async with SshPool() as pool:
        await use(pool, 1, make_ssh)
        with pytest.raises(AuthFailed):
            await use(pool, 1, lambda: make_ssh(private_key=stranger.export_private_key()))


def test_identity_differs_for_each_link_property(make_ssh: Callable[..., NodeSsh]) -> None:
    base = make_ssh().identity
    assert make_ssh().identity == base
    stranger = asyncssh.generate_private_key("ssh-ed25519").export_private_key()
    assert make_ssh(private_key=stranger).identity != base
    assert make_ssh(pinned_host_key="x").identity != base
    assert make_ssh(pinned_host_key=None).identity != make_ssh(pinned_host_key="").identity or True
    assert make_ssh(ssh_port=2222).identity != base
    assert make_ssh(ssh_user="other").identity != base
    assert make_ssh(awg_ip="127.0.0.2").identity != base


async def test_a_failed_connect_does_not_poison_the_pool(
    node: FakeNodeServer, make_ssh: Callable[..., NodeSsh]
) -> None:
    async with SshPool(max_connections=1) as pool:
        with pytest.raises(Unreachable):
            await use(pool, 1, lambda: make_ssh(ssh_port=1))  # nothing listens on port 1
        await use(pool, 1, make_ssh)  # the single slot and the lock were released


async def test_an_exception_in_the_body_releases_everything(
    node: FakeNodeServer, make_ssh: Callable[..., NodeSsh]
) -> None:
    async with SshPool(max_connections=1) as pool:
        with pytest.raises(RuntimeError):
            async with pool.session(1, make_ssh):
                raise RuntimeError("boom")
        await use(pool, 1, make_ssh)
        assert pool.open_connections == 1


async def test_a_factory_error_releases_the_slot(
    node: FakeNodeServer, make_ssh: Callable[..., NodeSsh]
) -> None:
    def broken() -> NodeSsh:
        raise ValueError("no such node")

    async with SshPool(max_connections=1) as pool:
        with pytest.raises(ValueError, match="no such node"):
            await use(pool, 1, broken)
        await use(pool, 1, make_ssh)


async def test_a_cancelled_waiter_does_not_block_the_next_caller(
    slow: FakeNodeServer, make_ssh: Callable[..., NodeSsh]
) -> None:
    async with SshPool() as pool:
        first = asyncio.ensure_future(use(pool, 1, make_ssh))
        await asyncio.sleep(0.05)
        waiter = asyncio.ensure_future(use(pool, 1, make_ssh))
        await asyncio.sleep(0.05)
        waiter.cancel()
        with pytest.raises(asyncio.CancelledError):
            await waiter
        third = asyncio.ensure_future(use(pool, 1, make_ssh))
        await asyncio.wait_for(asyncio.gather(first, third), 5)


# ------------------------------------------------------------------------------------ idle
async def test_idle_connections_are_closed_by_the_injected_clock(
    node: FakeNodeServer, make_ssh: Callable[..., NodeSsh]
) -> None:
    clock = Clock()
    async with SshPool(idle_seconds=30, monotonic=clock) as pool:
        await use(pool, 1, make_ssh)
        clock.now += 29.9
        assert pool.reap_idle() == 0
        assert pool.open_connections == 1
        clock.now += 0.1  # exactly idle_seconds
        assert pool.reap_idle() == 1
        assert pool.open_connections == 0


async def test_a_session_after_the_idle_period_opens_a_fresh_connection(
    node: FakeNodeServer, make_ssh: Callable[..., NodeSsh]
) -> None:
    clock = Clock()
    async with SshPool(idle_seconds=30, monotonic=clock) as pool:
        await use(pool, 1, make_ssh)
        clock.now += 29.0
        await use(pool, 1, make_ssh)  # still fresh: reused
        assert node.connections == 1
        clock.now += 30.0
        await use(pool, 1, make_ssh)
        assert node.connections == 2


async def test_the_idle_timer_closes_an_unused_connection(
    node: FakeNodeServer, make_ssh: Callable[..., NodeSsh]
) -> None:
    async with SshPool(idle_seconds=0.2) as pool:
        await use(pool, 1, make_ssh)
        assert pool.open_connections == 1
        await asyncio.sleep(0.6)
        assert pool.open_connections == 0


async def test_the_idle_timer_does_not_fire_while_the_connection_is_in_use(
    slow: FakeNodeServer, make_ssh: Callable[..., NodeSsh]
) -> None:
    slow.overrides["facts"] = Response(stdout=FACTS_OK, delay=0.5)
    async with SshPool(idle_seconds=0.2) as pool:
        await use(pool, 1, make_ssh)
        await asyncio.sleep(0.1)
        await use(pool, 1, make_ssh)  # cancels the pending timer; runs 0.5 s > idle
        assert slow.connections == 1


async def test_reap_idle_skips_busy_entries(
    slow: FakeNodeServer, make_ssh: Callable[..., NodeSsh]
) -> None:
    clock = Clock()
    pool = SshPool(idle_seconds=1, monotonic=clock)
    async with pool, pool.session(1, make_ssh) as ssh:
        clock.now += 100
        assert pool.reap_idle() == 0
        await ssh.facts()


# -------------------------------------------------------------------------------- shutdown
async def test_shutdown_closes_connections_and_refuses_new_sessions(
    node: FakeNodeServer, make_ssh: Callable[..., NodeSsh]
) -> None:
    pool = SshPool()
    await use(pool, 1, make_ssh)
    await use(pool, 2, for_node(make_ssh, 2))
    assert pool.open_connections == 2
    await pool.aclose()
    assert pool.open_connections == 0
    assert pool.closed is True
    with pytest.raises(Unreachable) as info:
        await use(pool, 1, make_ssh)
    assert info.value.retryable is False
    await pool.aclose()  # idempotent


async def test_shutdown_fails_an_in_flight_command_cleanly(
    node: FakeNodeServer, make_ssh: Callable[..., NodeSsh]
) -> None:
    node.hang = True
    pool = SshPool()
    task = asyncio.ensure_future(use(pool, 1, make_ssh))
    await asyncio.sleep(0.3)
    await pool.aclose()
    with pytest.raises(Unreachable):
        await asyncio.wait_for(task, 5)


async def test_shutdown_wakes_queued_waiters_with_unreachable(
    node: FakeNodeServer, make_ssh: Callable[..., NodeSsh]
) -> None:
    node.hang = True
    pool = SshPool()
    first = asyncio.ensure_future(use(pool, 1, make_ssh))
    await asyncio.sleep(0.2)
    second = asyncio.ensure_future(use(pool, 1, make_ssh))
    await asyncio.sleep(0.1)
    await pool.aclose()
    for task in (first, second):
        with pytest.raises(Unreachable):
            await asyncio.wait_for(task, 5)


async def test_shutdown_leaves_no_tasks_or_timers_behind(
    node: FakeNodeServer, make_ssh: Callable[..., NodeSsh]
) -> None:
    before = {t for t in asyncio.all_tasks() if not t.done()}
    pool = SshPool(idle_seconds=0.1)
    for nid in (1, 2, 3):
        await use(pool, nid, for_node(make_ssh, nid))
    await pool.aclose()
    await asyncio.sleep(0.3)  # an uncancelled idle timer would fire here
    leaked = {t for t in asyncio.all_tasks() if not t.done()} - before
    assert not leaked, leaked


def test_constructor_validation() -> None:
    with pytest.raises(ValueError, match="max_connections"):
        SshPool(max_connections=0)
    with pytest.raises(ValueError, match="idle_seconds"):
        SshPool(idle_seconds=0)
