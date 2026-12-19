"""Injection and boundary tables: a bad argument raises InvalidArgument and NOTHING is sent
(no command on the node and not even a TCP connection)."""

from __future__ import annotations

import hashlib
from collections.abc import Awaitable, Callable
from typing import Any

import pytest

from mtpanel.ssh.client import NodeSsh
from mtpanel.ssh.errors import InvalidArgument
from tests.integration.ssh.support import FakeNodeServer

DATA = b"x = 1\n"
GOOD_SHA = hashlib.sha256(DATA).hexdigest()
UNSAFE = [
    "1.0;rm -rf /",
    "1.0.0;id",
    "1.0.0\n",
    "1.0.0\nfacts",
    "1.0.0\x00",
    "１.０.０",
    "1.0.0 ",
    " 1.0.0",
    "1.0.0\t",
    "$(id)",
    "1.0.0 && id",
    "",
]
UNSAFE_SHA = [
    GOOD_SHA + "\n",
    GOOD_SHA[:-1],
    GOOD_SHA.upper(),
    GOOD_SHA[:-1] + ";",
    "x; id",
    GOOD_SHA + " ; id",
    " " + GOOD_SHA,
    GOOD_SHA[:-1] + "\x00",
    GOOD_SHA[:-1] + "٣",
    "",
]

Call = Callable[[NodeSsh, Any], Awaitable[object]]

VERSION_CALLS: dict[str, Call] = {
    "put_binary": lambda s, v: s.put_binary(v, GOOD_SHA, DATA),
    "activate": lambda s, v: s.activate(v),
}
SHA_CALLS: dict[str, Call] = {
    "put_binary": lambda s, v: s.put_binary("1.2.3", v, DATA),
    "put_config": lambda s, v: s.put_config(v, DATA),
    "put_access": lambda s, v: s.put_access(v, DATA),
}


async def _expect_nothing_sent(node: FakeNodeServer, coro: Awaitable[object]) -> None:
    with pytest.raises(InvalidArgument) as info:
        await coro
    assert info.value.retryable is False
    assert node.commands == []
    assert node.connections == 0


@pytest.mark.parametrize("value", UNSAFE)
@pytest.mark.parametrize("verb", sorted(VERSION_CALLS))
async def test_bad_version_sends_nothing(
    node: FakeNodeServer, make_ssh: Callable[..., NodeSsh], verb: str, value: str
) -> None:
    ssh = make_ssh()
    await _expect_nothing_sent(node, VERSION_CALLS[verb](ssh, value))


@pytest.mark.parametrize("value", UNSAFE_SHA)
@pytest.mark.parametrize("verb", sorted(SHA_CALLS))
async def test_bad_sha_sends_nothing(
    node: FakeNodeServer, make_ssh: Callable[..., NodeSsh], verb: str, value: str
) -> None:
    ssh = make_ssh()
    await _expect_nothing_sent(node, SHA_CALLS[verb](ssh, value))


@pytest.mark.parametrize("port", [0, -1, 65536, 70000, "443", 443.0, True, None])
@pytest.mark.parametrize("which", ["listen", "mirror"])
async def test_bad_firewall_port_sends_nothing(
    node: FakeNodeServer, make_ssh: Callable[..., NodeSsh], which: str, port: Any
) -> None:
    ssh = make_ssh()
    call = (
        ssh.apply_firewall(port, 8443, [])
        if which == "listen"
        else ssh.apply_firewall(9091, port, [])
    )
    await _expect_nothing_sent(node, call)


@pytest.mark.parametrize("port", [1, 2, 65534, 65535])
async def test_firewall_port_boundaries_accepted(
    node: FakeNodeServer, make_ssh: Callable[..., NodeSsh], port: int
) -> None:
    async with make_ssh() as ssh:
        res = await ssh.apply_firewall(port, port, [])
    assert res.listen_port == port
    assert node.command_lines == [f"apply-firewall --listen-port {port} --mirror-port {port}"]


@pytest.mark.parametrize(
    "ip",
    [
        "203.0.113.7; id",
        "203.0.113.7\n--mirror-ip 1.1.1.1",
        "--listen-port",
        "203.0.113.7 --mirror-ip 1.1.1.1",
        "0.0.0.0",  # noqa: S104
        "127.0.0.1",
        "::1",
        "224.0.0.1",
        "203.0.113.0/24",
        "fe80::1%lo",
        "example.com",
        "１０.0.0.1",
        "",
    ],
)
async def test_bad_mirror_ip_sends_nothing(
    node: FakeNodeServer, make_ssh: Callable[..., NodeSsh], ip: str
) -> None:
    ssh = make_ssh()
    await _expect_nothing_sent(node, ssh.apply_firewall(9091, 8443, [ip]))


async def test_too_many_mirror_ips_sends_nothing(
    node: FakeNodeServer, make_ssh: Callable[..., NodeSsh]
) -> None:
    ips = [f"198.51.{i // 250}.{i % 250 + 1}" for i in range(65)]
    ssh = make_ssh()
    await _expect_nothing_sent(node, ssh.apply_firewall(9091, 8443, ips))


@pytest.mark.parametrize("n", [0, -1, 501, 10**6, "5", 5.0, True, None])
async def test_bad_journal_count_sends_nothing(
    node: FakeNodeServer, make_ssh: Callable[..., NodeSsh], n: Any
) -> None:
    ssh = make_ssh()
    await _expect_nothing_sent(node, ssh.journal(n))


@pytest.mark.parametrize("n", [1, 500])
async def test_journal_boundaries_accepted(
    node: FakeNodeServer, make_ssh: Callable[..., NodeSsh], n: int
) -> None:
    async with make_ssh() as ssh:
        assert len((await ssh.journal(n)).lines) == n
    assert node.command_lines == [f"journal {n}"]


async def test_the_constructor_refuses_addresses_outside_the_awg_subnet(
    node: FakeNodeServer, make_ssh: Callable[..., NodeSsh]
) -> None:
    for ip in ("8.8.8.8", "10.0.0.1", "192.168.1.1", "localhost", "::1", ""):
        with pytest.raises(InvalidArgument):
            make_ssh(awg_ip=ip)
    assert node.connections == 0


@pytest.mark.parametrize("port", [0, 65536, -5, "22", None, True])
def test_the_constructor_refuses_bad_ssh_ports(make_ssh: Callable[..., NodeSsh], port: Any) -> None:
    with pytest.raises(InvalidArgument):
        make_ssh(ssh_port=port)


@pytest.mark.parametrize("user", ["", "-oProxyCommand=id", "a b", "root;id", "Root", "a\n"])
def test_the_constructor_refuses_bad_users(make_ssh: Callable[..., NodeSsh], user: str) -> None:
    with pytest.raises(InvalidArgument):
        make_ssh(ssh_user=user)


async def test_the_node_would_also_refuse_what_the_client_refuses(
    node: FakeNodeServer,
) -> None:
    """The fake helper uses the helper's own patterns: the client table above is not weaker."""
    from tests.integration.ssh.support import _Refuse

    for bad in (
        "put-binary 1.0;rm -rf / " + GOOD_SHA,
        "activate 1.0.0\n",
        "journal 501",
        "put-config " + GOOD_SHA.upper(),
        "apply-firewall --listen-port 0 --mirror-port 1",
    ):
        with pytest.raises(_Refuse):
            node.helper.parse(bad)
