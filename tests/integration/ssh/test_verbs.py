"""Every verb: happy path, exact command line seen by the node, typed result."""

from __future__ import annotations

import hashlib
from collections.abc import Callable

import pytest

from mtpanel.ssh.client import NodeSsh
from mtpanel.ssh.errors import RemoteRefused
from tests.integration.ssh.support import FakeNodeServer

CONFIG = b'include = "access/access.toml"\n[server]\nport = 443\n'
ACCESS = b'[access.users]\nalice = "00112233445566778899aabbccddeeff"\n'
BINARY = b"\x7fELF" + b"\x00" * 100


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


async def test_facts(node: FakeNodeServer, make_ssh: Callable[..., NodeSsh]) -> None:
    async with make_ssh() as ssh:
        facts = await ssh.facts()
    assert facts.helper_version == "1.0.0"
    assert facts.layout == "none"
    assert node.command_lines == ["facts"]
    assert node.commands[0].stdin_len == 0


async def test_put_binary_sends_the_bytes_and_the_exact_command(
    node: FakeNodeServer, make_ssh: Callable[..., NodeSsh]
) -> None:
    async with make_ssh() as ssh:
        res = await ssh.put_binary("3.5.11", sha(BINARY), BINARY)
    assert res.version == "3.5.11"
    assert res.sha256 == sha(BINARY)
    assert res.reported_version == "telemt 3.5.11"
    assert node.command_lines == [f"put-binary 3.5.11 {sha(BINARY)}"]
    assert node.commands[0].stdin_len == len(BINARY)
    assert node.commands[0].stdin_sha == sha(BINARY)


async def test_put_config_and_unchanged(
    node: FakeNodeServer, make_ssh: Callable[..., NodeSsh]
) -> None:
    async with make_ssh() as ssh:
        first = await ssh.put_config(sha(CONFIG), CONFIG)
        second = await ssh.put_config(sha(CONFIG), CONFIG)
    assert first.unchanged is False
    assert second.unchanged is True
    assert node.command_lines == [f"put-config {sha(CONFIG)}"] * 2
    assert [c.stdin_len for c in node.commands] == [len(CONFIG)] * 2
    assert node.helper.config == CONFIG


async def test_put_access(node: FakeNodeServer, make_ssh: Callable[..., NodeSsh]) -> None:
    async with make_ssh() as ssh:
        res = await ssh.put_access(sha(ACCESS), ACCESS)
    assert res.verb == "put-access"
    assert node.command_lines == [f"put-access {sha(ACCESS)}"]
    assert node.helper.access == ACCESS


async def test_put_access_refused_while_telemt_is_active_is_a_retryable_refusal(
    node: FakeNodeServer, make_ssh: Callable[..., NodeSsh]
) -> None:
    node.helper.state = "active"
    async with make_ssh() as ssh:
        with pytest.raises(RemoteRefused) as info:
            await ssh.put_access(sha(ACCESS), ACCESS)
    assert info.value.exit_code == 3
    assert info.value.retryable is True
    assert "telemt.service is active" in str(info.value)


async def test_read_config(node: FakeNodeServer, make_ssh: Callable[..., NodeSsh]) -> None:
    node.helper.config = CONFIG
    async with make_ssh() as ssh:
        cfg = await ssh.read_config()
    assert cfg.text == CONFIG.decode()
    assert node.command_lines == ["read-config"]


async def test_install_unit(node: FakeNodeServer, make_ssh: Callable[..., NodeSsh]) -> None:
    async with make_ssh() as ssh:
        res = await ssh.install_unit()
    assert res.written == ("telemt.service", "mtpanel-expire.timer")
    assert node.command_lines == ["install-unit"]


async def test_activate_and_status(node: FakeNodeServer, make_ssh: Callable[..., NodeSsh]) -> None:
    async with make_ssh() as ssh:
        await ssh.put_binary("3.5.11", sha(BINARY), BINARY)
        act = await ssh.activate("3.5.11")
        status = await ssh.status()
    assert act.version == "3.5.11"
    assert act.previous is None
    assert status.active is True
    assert status.main_pid == 1234
    assert node.command_lines[1:] == ["activate 3.5.11", "status"]


async def test_activate_unknown_version_is_refused(
    node: FakeNodeServer, make_ssh: Callable[..., NodeSsh]
) -> None:
    async with make_ssh() as ssh:
        with pytest.raises(RemoteRefused) as info:
            await ssh.activate("9.9.9")
    assert info.value.exit_code == 3


@pytest.mark.parametrize("verb", ["start", "stop", "restart", "enable", "disable"])
async def test_systemctl_verbs(
    node: FakeNodeServer, make_ssh: Callable[..., NodeSsh], verb: str
) -> None:
    async with make_ssh() as ssh:
        res = await getattr(ssh, verb)()
    assert res.verb == verb
    assert node.command_lines == [verb]


async def test_start_stop_change_the_state(
    node: FakeNodeServer, make_ssh: Callable[..., NodeSsh]
) -> None:
    async with make_ssh() as ssh:
        await ssh.start()
        assert (await ssh.status()).active is True
        await ssh.stop()
        assert (await ssh.status()).active is False


async def test_rollback_config(node: FakeNodeServer, make_ssh: Callable[..., NodeSsh]) -> None:
    other = CONFIG + b"# v2\n"
    async with make_ssh() as ssh:
        await ssh.put_config(sha(CONFIG), CONFIG)
        await ssh.put_config(sha(other), other)
        res = await ssh.rollback_config()
    assert res.verb == "rollback-config"
    assert node.helper.config == CONFIG
    assert node.command_lines[-1] == "rollback-config"


async def test_rollback_without_previous_is_refused(
    node: FakeNodeServer, make_ssh: Callable[..., NodeSsh]
) -> None:
    async with make_ssh() as ssh:
        with pytest.raises(RemoteRefused) as info:
            await ssh.rollback_config()
    assert info.value.exit_code == 3


async def test_apply_firewall_command_line(
    node: FakeNodeServer, make_ssh: Callable[..., NodeSsh]
) -> None:
    async with make_ssh() as ssh:
        res = await ssh.apply_firewall(9091, 8443, ["203.0.113.7", "2001:db8::1", "203.0.113.7"])
    assert (res.listen_port, res.mirror_port, res.mirror_ip_count) == (9091, 8443, 2)
    assert node.command_lines == [
        "apply-firewall --listen-port 9091 --mirror-port 8443 "
        "--mirror-ip 203.0.113.7 --mirror-ip 2001:db8::1"
    ]


async def test_apply_firewall_without_mirror_ips(
    node: FakeNodeServer, make_ssh: Callable[..., NodeSsh]
) -> None:
    async with make_ssh() as ssh:
        res = await ssh.apply_firewall(1, 65535)
    assert res.mirror_ip_count == 0
    assert node.command_lines == ["apply-firewall --listen-port 1 --mirror-port 65535"]


async def test_journal(node: FakeNodeServer, make_ssh: Callable[..., NodeSsh]) -> None:
    async with make_ssh() as ssh:
        res = await ssh.journal(5)
        top = await ssh.journal(500)
    assert len(res.lines) == 5
    assert res.lines[-1].endswith("line 4")
    assert len(top.lines) == 500
    assert node.command_lines == ["journal 5", "journal 500"]


async def test_the_command_has_no_shell_syntax_for_any_verb(
    node: FakeNodeServer, make_ssh: Callable[..., NodeSsh]
) -> None:
    async with make_ssh() as ssh:
        await ssh.facts()
        await ssh.put_binary("3.5.11", sha(BINARY), BINARY)
        await ssh.activate("3.5.11")
        await ssh.apply_firewall(9091, 8443, ["203.0.113.7"])
    for line in node.command_lines:
        assert not any(ch in line for ch in "'\"\\;|&$`<>(){}*?~#!\n\r\t"), line


async def test_a_dead_helper_answer_shape_is_a_protocol_error(
    node: FakeNodeServer, make_ssh: Callable[..., NodeSsh]
) -> None:
    from mtpanel.ssh.errors import ProtocolError
    from tests.integration.ssh.support import Response

    node.overrides["start"] = Response(stdout="ok stop\n")  # wrong echo
    node.overrides["facts"] = Response(stdout="<html>nope</html>\n")
    async with make_ssh() as ssh:
        with pytest.raises(ProtocolError):
            await ssh.start()
        with pytest.raises(ProtocolError) as info:
            await ssh.facts()
    assert info.value.retryable is False
    assert "html" not in str(info.value)
