"""Fixtures of the SSH client tests: an in-process fake node and client factories."""

from __future__ import annotations

import ipaddress
from collections.abc import AsyncIterator, Callable
from typing import Any

import asyncssh
import pytest

from mtpanel.ssh.client import NodeSsh, SshLimits
from tests.integration.ssh.support import LOCALHOST, FakeNodeServer

SUBNET = ipaddress.IPv4Network("127.0.0.0/8")

FAST = SshLimits(
    connect_timeout=3,
    login_timeout=5,
    command_timeout=5,
    service_timeout=5,
    upload_timeout=30,
    stall_timeout=2,
    keepalive_interval=5,
)


@pytest.fixture(scope="session")
def client_key() -> asyncssh.SSHKey:
    return asyncssh.generate_private_key("ssh-ed25519")


@pytest.fixture(scope="session")
def host_key_pool() -> dict[str, asyncssh.SSHKey]:
    """Generated once: RSA generation is slow, and tests only need distinct keys."""
    return {
        "ed1": asyncssh.generate_private_key("ssh-ed25519"),
        "ed2": asyncssh.generate_private_key("ssh-ed25519"),
        "ecdsa": asyncssh.generate_private_key("ecdsa-sha2-nistp256"),
    }


@pytest.fixture
async def node(
    client_key: asyncssh.SSHKey, host_key_pool: dict[str, asyncssh.SSHKey]
) -> AsyncIterator[FakeNodeServer]:
    server = FakeNodeServer(host_key=host_key_pool["ed1"], authorized=client_key.get_fingerprint())
    await server.start()
    try:
        yield server
    finally:
        await server.stop()


@pytest.fixture
def make_ssh(node: FakeNodeServer, client_key: asyncssh.SSHKey) -> Callable[..., NodeSsh]:
    """Build a NodeSsh pointing at ``node`` (override any field by keyword)."""
    built: list[NodeSsh] = []

    def _make(server: FakeNodeServer | None = None, **overrides: Any) -> NodeSsh:
        target = server or node
        params: dict[str, Any] = {
            "node_id": 1,
            "awg_ip": LOCALHOST,
            "ssh_port": target.port,
            "ssh_user": "mtpanel",
            "private_key": client_key.export_private_key(),
            "pinned_host_key": target.pinned,
            "awg_subnet": SUBNET,
            "limits": FAST,
        }
        params.update(overrides)
        ssh = NodeSsh(**params)
        built.append(ssh)
        return ssh

    return _make
