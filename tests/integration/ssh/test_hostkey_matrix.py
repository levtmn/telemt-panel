"""Host-key matrix: only the pinned key is ever accepted; nothing is learned (design 10.1)."""

from __future__ import annotations

from collections.abc import Callable

import asyncssh
import pytest

from mtpanel.ssh.client import NodeSsh
from mtpanel.ssh.errors import HostKeyMismatch, HostKeyNotPinned
from tests.integration.ssh.support import FakeNodeServer


async def test_matching_key_connects(
    node: FakeNodeServer, make_ssh: Callable[..., NodeSsh]
) -> None:
    async with make_ssh() as ssh:
        await ssh.facts()
    assert node.command_lines == ["facts"]


async def test_full_known_hosts_line_with_a_foreign_host_field_connects(
    node: FakeNodeServer, make_ssh: Callable[..., NodeSsh]
) -> None:
    async with make_ssh(pinned_host_key=f"somewhere.example {node.pinned} comment") as ssh:
        await ssh.facts()


async def test_mismatching_key_is_refused_and_reports_the_pinned_fingerprint(
    node: FakeNodeServer,
    make_ssh: Callable[..., NodeSsh],
    host_key_pool: dict[str, asyncssh.SSHKey],
) -> None:
    other = host_key_pool["ed2"].export_public_key().decode().strip()
    ssh = make_ssh(pinned_host_key=other)
    with pytest.raises(HostKeyMismatch) as info:
        await ssh.connect()
    assert info.value.retryable is False
    assert info.value.fingerprint == host_key_pool["ed2"].get_fingerprint()
    # the presented (real) key is never trusted: no command ran, no authentication happened
    assert node.commands == []
    assert node.auth_attempts == []


@pytest.mark.parametrize("pin", [None, "", "   \n"])
async def test_missing_pin_refuses_before_any_network_traffic(
    node: FakeNodeServer, make_ssh: Callable[..., NodeSsh], pin: str | None
) -> None:
    ssh = make_ssh(pinned_host_key=pin)
    with pytest.raises(HostKeyNotPinned):
        await ssh.connect()
    assert node.connections == 0  # not even a TCP connection: no trust on first use


@pytest.mark.parametrize(
    "pin",
    [
        "ssh-ed25519 !!!!",
        "ssh-ed25519 AAAA",
        "garbage",
        "@cert-authority * ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBMjztO8Vdm7WYNW43lwZuiM5qPpgywvS6YH6eynu4W7",  # noqa: E501
        "-----BEGIN OPENSSH PRIVATE KEY-----",
    ],
)
async def test_malformed_pin_refuses_before_any_network_traffic(
    node: FakeNodeServer, make_ssh: Callable[..., NodeSsh], pin: str
) -> None:
    ssh = make_ssh(pinned_host_key=pin)
    with pytest.raises(HostKeyNotPinned):
        await ssh.connect()
    assert node.connections == 0


async def test_pin_of_another_key_type_is_a_mismatch(
    node: FakeNodeServer,
    make_ssh: Callable[..., NodeSsh],
    host_key_pool: dict[str, asyncssh.SSHKey],
) -> None:
    """The node only has an ed25519 key; the admin pinned an ECDSA key."""
    ecdsa = host_key_pool["ecdsa"].export_public_key().decode().strip()
    ssh = make_ssh(pinned_host_key=ecdsa)
    with pytest.raises(HostKeyMismatch):
        await ssh.connect()
    assert node.commands == []
    assert node.auth_attempts == []


async def test_node_presenting_only_an_unpinned_key_type_is_a_mismatch(
    client_key: asyncssh.SSHKey,
    host_key_pool: dict[str, asyncssh.SSHKey],
    make_ssh: Callable[..., NodeSsh],
) -> None:
    server = FakeNodeServer(
        host_key=host_key_pool["ecdsa"], authorized=client_key.get_fingerprint()
    )
    await server.start()
    try:
        # pinned: an ed25519 key; the node offers only ecdsa
        ssh = make_ssh(server, pinned_host_key=host_key_pool["ed1"].export_public_key().decode())
        with pytest.raises(HostKeyMismatch):
            await ssh.connect()
        assert server.commands == []
        assert server.auth_attempts == []
    finally:
        await server.stop()


async def test_a_pin_with_both_types_accepts_either_node_key(
    client_key: asyncssh.SSHKey,
    host_key_pool: dict[str, asyncssh.SSHKey],
    make_ssh: Callable[..., NodeSsh],
) -> None:
    server = FakeNodeServer(
        host_key=host_key_pool["ecdsa"], authorized=client_key.get_fingerprint()
    )
    await server.start()
    try:
        pin = (
            host_key_pool["ed1"].export_public_key().decode().strip()
            + "\n"
            + host_key_pool["ecdsa"].export_public_key().decode().strip()
        )
        async with make_ssh(server, pinned_host_key=pin) as ssh:
            await ssh.facts()
    finally:
        await server.stop()


async def test_repinning_takes_effect_on_the_next_connection(
    node: FakeNodeServer,
    make_ssh: Callable[..., NodeSsh],
    host_key_pool: dict[str, asyncssh.SSHKey],
) -> None:
    other = host_key_pool["ed2"].export_public_key().decode().strip()
    with pytest.raises(HostKeyMismatch):
        await make_ssh(pinned_host_key=other).connect()
    async with make_ssh() as ssh:  # the corrected pin works
        await ssh.facts()


async def test_the_mismatch_message_has_no_key_material(
    node: FakeNodeServer,
    make_ssh: Callable[..., NodeSsh],
    host_key_pool: dict[str, asyncssh.SSHKey],
) -> None:
    other = host_key_pool["ed2"]
    blob = other.export_public_key().decode().split()[1]
    with pytest.raises(HostKeyMismatch) as info:
        await make_ssh(pinned_host_key=other.export_public_key().decode()).connect()
    assert blob not in str(info.value)
    assert blob not in repr(info.value)
