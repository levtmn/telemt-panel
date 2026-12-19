"""Contract test: the client against the REAL ``deploy/node/mtpanel-node`` (run in a sandbox
directory by the node_helper test rig) behind the in-process SSH server. The forced command of
sshd becomes ``SSH_ORIGINAL_COMMAND`` and the helper is started with ``--ssh``."""

from __future__ import annotations

import hashlib
from collections.abc import Callable
from pathlib import Path

import pytest

from mtpanel.ssh.client import NodeSsh
from mtpanel.ssh.errors import RemoteRefused
from tests.integration.node_helper.support import NodeRig, make_rig
from tests.integration.ssh.support import FakeNodeServer

TELEMT_GID = "4242"
CONFIG = b'include = "access/access.toml"\n[server]\nport = 443\n'


@pytest.fixture
def rig(tmp_path: Path) -> NodeRig:
    return make_rig(tmp_path)


@pytest.fixture
def real_node(node: FakeNodeServer, rig: NodeRig) -> FakeNodeServer:
    def run(raw: str, stdin: bytes) -> tuple[int, bytes, bytes]:
        done = rig.run(ssh=raw, stdin=stdin, MTPANEL_NODE_TELEMT_GID=TELEMT_GID)
        return done.returncode, done.stdout, done.stderr

    node.delegate = run
    return node


async def test_facts_through_the_real_helper(
    real_node: FakeNodeServer, make_ssh: Callable[..., NodeSsh]
) -> None:
    async with make_ssh() as ssh:
        facts = await ssh.facts()
    assert facts.helper_version
    assert facts.layout == "none"
    assert facts.installed_versions == ()
    assert real_node.command_lines == ["facts"]


async def test_put_config_read_config_and_rollback_through_the_real_helper(
    real_node: FakeNodeServer, make_ssh: Callable[..., NodeSsh], rig: NodeRig
) -> None:
    second = CONFIG + b"# second\n"
    digest = hashlib.sha256(CONFIG).hexdigest()
    digest2 = hashlib.sha256(second).hexdigest()
    async with make_ssh() as ssh:
        first = await ssh.put_config(digest, CONFIG)
        again = await ssh.put_config(digest, CONFIG)
        await ssh.put_config(digest2, second)
        facts = await ssh.facts()
        text = await ssh.read_config()
        assert rig.path("/etc/telemt/telemt.toml").read_bytes() == second
        await ssh.rollback_config()
    assert first.unchanged is False
    assert again.unchanged is True
    assert facts.layout == "managed"
    assert facts.config_sha256 == digest2
    assert facts.config_prev_sha256 == digest
    assert "port = 443" in text.text
    assert rig.path("/etc/telemt/telemt.toml").read_bytes() == CONFIG  # rolled back


async def test_the_real_helper_refuses_a_sha_the_client_would_also_refuse(
    real_node: FakeNodeServer, make_ssh: Callable[..., NodeSsh]
) -> None:
    """Defence in depth: a client bug cannot make the helper write unverified bytes."""
    from mtpanel.ssh.errors import InvalidArgument

    async with make_ssh() as ssh:
        with pytest.raises(InvalidArgument):
            await ssh.put_config(hashlib.sha256(b"other").hexdigest(), CONFIG)
    assert real_node.commands == []


async def test_real_helper_exit_codes_reach_the_caller(
    real_node: FakeNodeServer, make_ssh: Callable[..., NodeSsh]
) -> None:
    async with make_ssh() as ssh:
        with pytest.raises(RemoteRefused) as info:
            await ssh.activate("9.9.9")  # not installed -> precondition (exit 3)
        assert info.value.exit_code == 3
        assert info.value.retryable is True
        with pytest.raises(RemoteRefused) as info2:
            await ssh.rollback_config()  # no .prev -> exit 3
        assert info2.value.exit_code == 3


async def test_real_helper_status_and_journal(
    real_node: FakeNodeServer, make_ssh: Callable[..., NodeSsh], rig: NodeRig
) -> None:
    rig.set_show({"ActiveState": "active", "SubState": "running", "LoadState": "loaded"})
    rig.set_journal("2026-11-09T10:00:00 telemt[1]: started\n")
    async with make_ssh() as ssh:
        status = await ssh.status()
        journal = await ssh.journal(10)
    assert status.active is True
    assert status.unit == "telemt.service"
    assert journal.lines
    assert "started" in journal.lines[-1]


async def test_apply_firewall_through_the_real_helper(
    real_node: FakeNodeServer, make_ssh: Callable[..., NodeSsh], rig: NodeRig
) -> None:
    async with make_ssh() as ssh:
        res = await ssh.apply_firewall(9091, 8443, ["203.0.113.7"])
    assert (res.listen_port, res.mirror_port, res.mirror_ip_count) == (9091, 8443, 1)


async def test_install_put_binary_and_activate_through_the_real_helper(
    real_node: FakeNodeServer, make_ssh: Callable[..., NodeSsh], rig: NodeRig
) -> None:
    binary = b"#!/bin/sh\necho telemt 3.5.11\n"
    digest = hashlib.sha256(binary).hexdigest()
    async with make_ssh() as ssh:
        unit = await ssh.install_unit()
        put = await ssh.put_binary("3.5.11", digest, binary)
        act = await ssh.activate("3.5.11")
        facts = await ssh.facts()
    assert unit.written
    assert put.version == "3.5.11"
    assert act.version == "3.5.11"
    assert facts.current_version == "3.5.11"
    assert facts.installed_versions == ("3.5.11",)
