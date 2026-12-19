"""Authentication: the node's key only. No password, no keyboard-interactive, no agent."""

from __future__ import annotations

import os
from collections.abc import Callable

import asyncssh
import pytest

from mtpanel.ssh.client import NodeSsh
from mtpanel.ssh.errors import AuthFailed
from tests.integration.ssh.support import FakeNodeServer


async def test_a_successful_login_uses_publickey_only(
    node: FakeNodeServer, make_ssh: Callable[..., NodeSsh]
) -> None:
    async with make_ssh() as ssh:
        await ssh.facts()
    assert set(node.auth_attempts) == {"publickey"}
    assert node.usernames == ["mtpanel"]


async def test_a_rejected_key_does_not_fall_back_to_password_or_keyboard_interactive(
    node: FakeNodeServer, make_ssh: Callable[..., NodeSsh]
) -> None:
    stranger = asyncssh.generate_private_key("ssh-ed25519")
    ssh = make_ssh(private_key=stranger.export_private_key())
    with pytest.raises(AuthFailed) as info:
        await ssh.connect()
    assert info.value.retryable is False
    # the server offered password and keyboard-interactive; the client must not have tried them
    assert set(node.auth_attempts) == {"publickey"}
    assert node.commands == []


async def test_a_wrong_user_is_an_auth_failure(
    node: FakeNodeServer, make_ssh: Callable[..., NodeSsh]
) -> None:
    ssh = make_ssh(ssh_user="root")
    with pytest.raises(AuthFailed):
        await ssh.connect()
    assert set(node.auth_attempts) == {"publickey"}


async def test_the_agent_is_never_consulted(
    node: FakeNodeServer,
    make_ssh: Callable[..., NodeSsh],
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: object,
) -> None:
    # An agent socket that would accept connections is configured; the client must ignore it.
    import socket

    sock_path = str(tmp_path) + "/agent.sock"
    listener = socket.socket(socket.AF_UNIX)
    listener.bind(sock_path)
    listener.listen(1)
    listener.setblocking(False)
    monkeypatch.setenv("SSH_AUTH_SOCK", sock_path)
    stranger = asyncssh.generate_private_key("ssh-ed25519")
    try:
        ssh = make_ssh(private_key=stranger.export_private_key())
        with pytest.raises(AuthFailed):
            await ssh.connect()
        with pytest.raises(BlockingIOError):
            listener.accept()  # nobody connected to the agent socket
    finally:
        listener.close()
        os.unlink(sock_path)


async def test_user_ssh_config_and_default_keys_are_not_read(
    node: FakeNodeServer,
    make_ssh: Callable[..., NodeSsh],
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: object,
) -> None:
    home = tmp_path
    ssh_dir = home / ".ssh"  # type: ignore[operator]
    ssh_dir.mkdir()
    default_key = asyncssh.generate_private_key("ssh-ed25519")
    (ssh_dir / "id_ed25519").write_bytes(default_key.export_private_key())
    (ssh_dir / "config").write_text(
        "Host *\n  User root\n  Port 1\n  IdentityFile ~/.ssh/id_ed25519\n"
    )
    monkeypatch.setenv("HOME", str(home))
    # authorise ONLY the ~/.ssh/id_ed25519 key on the server: our own key then fails, and a
    # client that picked up the default key would get in
    node.authorized = default_key.get_fingerprint()
    ssh = make_ssh()
    with pytest.raises(AuthFailed):
        await ssh.connect()
    assert set(node.auth_attempts) == {"publickey"}
    assert node.usernames == ["mtpanel"]


@pytest.mark.parametrize(
    "pem",
    [
        b"",
        b"not a key",
        b"-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----\n",
    ],
)
async def test_an_unusable_private_key_is_an_auth_failure_without_traffic(
    node: FakeNodeServer, make_ssh: Callable[..., NodeSsh], pem: bytes
) -> None:
    ssh = make_ssh(private_key=pem)
    with pytest.raises(AuthFailed):
        await ssh.connect()
    assert node.connections == 0


async def test_a_non_ed25519_key_is_refused_without_traffic(
    node: FakeNodeServer, make_ssh: Callable[..., NodeSsh]
) -> None:
    ecdsa = asyncssh.generate_private_key("ecdsa-sha2-nistp256")
    ssh = make_ssh(private_key=ecdsa.export_private_key())
    with pytest.raises(AuthFailed):
        await ssh.connect()
    assert node.connections == 0


async def test_an_encrypted_key_is_refused_without_traffic(
    node: FakeNodeServer, make_ssh: Callable[..., NodeSsh]
) -> None:
    key = asyncssh.generate_private_key("ssh-ed25519")
    ssh = make_ssh(private_key=key.export_private_key("pkcs8-pem", passphrase="hunter2"))
    with pytest.raises(AuthFailed):
        await ssh.connect()
    assert node.connections == 0


async def test_the_key_text_is_not_in_the_auth_error(
    node: FakeNodeServer, make_ssh: Callable[..., NodeSsh]
) -> None:
    pem = asyncssh.generate_private_key("ssh-ed25519").export_private_key()
    body = pem.decode().splitlines()[1]
    with pytest.raises(AuthFailed) as info:
        await make_ssh(private_key=pem).connect()
    assert body not in str(info.value)
    assert body not in repr(info.value)
