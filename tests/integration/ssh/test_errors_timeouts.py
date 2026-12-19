"""Error classification (with retryable flags) and the three timeouts."""

from __future__ import annotations

import asyncio
import contextlib
import socket
from collections.abc import AsyncIterator, Callable

import pytest

from mtpanel.ssh.client import NodeSsh, SshLimits
from mtpanel.ssh.errors import (
    ProtocolError,
    RemoteRefused,
    RemoteTimeout,
    SshError,
    Unreachable,
)
from tests.integration.ssh.support import FakeNodeServer, Response

SECRET = "00112233445566778899aabbccddeeff"


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


@contextlib.asynccontextmanager
async def silent_tcp_server() -> AsyncIterator[int]:
    """Accepts TCP connections and never sends the SSH banner."""
    writers: list[asyncio.StreamWriter] = []

    async def on_conn(_r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
        writers.append(w)
        await asyncio.sleep(3600)

    server = await asyncio.start_server(on_conn, "127.0.0.1", 0)
    try:
        yield int(server.sockets[0].getsockname()[1])
    finally:
        for w in writers:
            w.close()
        server.close()
        await server.wait_closed()


# ------------------------------------------------------------------------------ connection
async def test_connection_refused_is_unreachable_and_retryable(
    make_ssh: Callable[..., NodeSsh],
) -> None:
    ssh = make_ssh(ssh_port=free_port())
    with pytest.raises(Unreachable) as info:
        await ssh.connect()
    assert info.value.retryable is True


async def test_a_silent_peer_hits_the_login_timeout_as_unreachable(
    make_ssh: Callable[..., NodeSsh],
) -> None:
    async with silent_tcp_server() as port:
        ssh = make_ssh(ssh_port=port, limits=SshLimits(connect_timeout=0.3, login_timeout=0.3))
        loop = asyncio.get_running_loop()
        started = loop.time()
        with pytest.raises(Unreachable) as info:
            await ssh.connect()
        assert info.value.retryable is True
        assert loop.time() - started < 3  # bounded by the limits, not by the 3600 s peer


async def test_connection_dropped_mid_command_is_unreachable_and_retryable(
    node: FakeNodeServer, make_ssh: Callable[..., NodeSsh]
) -> None:
    async def drop(_cmd: str) -> None:
        for conn in node.conns:
            conn.abort()
        await asyncio.sleep(0.1)

    node.on_command = drop
    ssh = make_ssh()
    with pytest.raises(Unreachable) as info:
        await ssh.facts()
    assert info.value.retryable is True
    assert ssh.is_connected is False


async def test_the_next_call_after_a_lost_connection_reconnects(
    node: FakeNodeServer, make_ssh: Callable[..., NodeSsh]
) -> None:
    ssh = make_ssh()
    await ssh.facts()
    for conn in node.conns:
        conn.abort()
    await asyncio.sleep(0.1)
    # the stale connection is noticed (Unreachable) or transparently replaced: never a hang
    with contextlib.suppress(Unreachable):
        await ssh.facts()
    await ssh.facts()
    assert node.connections >= 2
    await ssh.aclose()


# ----------------------------------------------------------------------------- command timeout
async def test_command_timeout_is_remote_timeout_and_drops_the_connection(
    node: FakeNodeServer, make_ssh: Callable[..., NodeSsh]
) -> None:
    node.hang = True
    ssh = make_ssh(limits=SshLimits(command_timeout=0.3, connect_timeout=3, login_timeout=3))
    loop = asyncio.get_running_loop()
    started = loop.time()
    with pytest.raises(RemoteTimeout) as info:
        await ssh.facts()
    assert 0.25 <= loop.time() - started < 3
    assert info.value.retryable is True
    assert ssh.is_connected is False  # the channel state is unknown: never reused
    node.hang = False
    await ssh.facts()  # and a fresh connection works
    await ssh.aclose()


async def test_service_verbs_use_the_longer_service_timeout(
    node: FakeNodeServer, make_ssh: Callable[..., NodeSsh]
) -> None:
    node.overrides["restart"] = Response(stdout="ok restart\n", delay=0.4)
    limits = SshLimits(command_timeout=0.2, service_timeout=3, connect_timeout=3, login_timeout=3)
    async with make_ssh(limits=limits) as ssh:
        await ssh.restart()  # 0.4 s > command_timeout, < service_timeout
        node.overrides["facts"] = Response(stdout="{}", delay=0.5)
        with pytest.raises(RemoteTimeout):
            await ssh.facts()  # 0.5 s > command_timeout


async def test_upload_timeout_covers_a_slow_binary_install(
    node: FakeNodeServer, make_ssh: Callable[..., NodeSsh]
) -> None:
    import hashlib

    data = b"\x00" * 1000
    node.overrides["put-binary"] = Response(
        stdout=f"ok put-binary 1.2.3 {hashlib.sha256(data).hexdigest()}\nversion: t\n", delay=0.4
    )
    limits = SshLimits(command_timeout=0.2, upload_timeout=3, connect_timeout=3, login_timeout=3)
    async with make_ssh(limits=limits) as ssh:
        await ssh.put_binary("1.2.3", hashlib.sha256(data).hexdigest(), data)


# ------------------------------------------------------------------------------ stalled upload
async def test_a_stalled_upload_is_a_remote_timeout(
    client_key: object, host_key_pool: dict[str, object], make_ssh: Callable[..., NodeSsh]
) -> None:
    import hashlib

    server = FakeNodeServer(host_key=host_key_pool["ed1"], authorized=client_key.get_fingerprint())  # type: ignore[attr-defined,arg-type]
    server.stall_after = 4096
    await server.start(window=32 * 1024)
    try:
        data = bytes(8 * 1024 * 1024)
        limits = SshLimits(
            stall_timeout=0.4,
            upload_timeout=20,
            command_timeout=5,
            connect_timeout=3,
            login_timeout=3,
        )
        ssh = make_ssh(server, limits=limits)
        loop = asyncio.get_running_loop()
        started = loop.time()
        with pytest.raises(RemoteTimeout) as info:
            await ssh.put_binary("1.2.3", hashlib.sha256(data).hexdigest(), data)
        assert loop.time() - started < 5  # the stall timeout, not the 20 s upload deadline
        assert info.value.retryable is True
        assert ssh.is_connected is False
    finally:
        await server.stop()


async def test_the_overall_upload_deadline_applies_even_without_a_stall(
    node: FakeNodeServer, make_ssh: Callable[..., NodeSsh]
) -> None:
    import hashlib

    data = b"\x00" * 100
    node.overrides["put-binary"] = Response(stdout="ok", delay=5)
    limits = SshLimits(upload_timeout=0.4, command_timeout=5, connect_timeout=3, login_timeout=3)
    ssh = make_ssh(limits=limits)
    with pytest.raises(RemoteTimeout):
        await ssh.put_binary("1.2.3", hashlib.sha256(data).hexdigest(), data)


async def test_cancelling_a_command_drops_the_connection_and_leaks_no_tasks(
    node: FakeNodeServer, make_ssh: Callable[..., NodeSsh]
) -> None:
    node.hang = True
    ssh = make_ssh(limits=SshLimits(command_timeout=30, connect_timeout=3, login_timeout=3))
    before = {t for t in asyncio.all_tasks() if not t.done()}
    task = asyncio.ensure_future(ssh.facts())
    await asyncio.sleep(0.3)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert ssh.is_connected is False
    await ssh.aclose()
    await asyncio.sleep(0.1)
    leaked = {t for t in asyncio.all_tasks() if not t.done()} - before
    # asyncssh's own connection teardown may take a tick; our reader/writer tasks must be gone
    assert not [t for t in leaked if "read_std" in repr(t) or "write_stdin" in repr(t)]


# -------------------------------------------------------------------------------- remote status
@pytest.mark.parametrize(
    ("code", "retryable"), [(1, True), (2, False), (3, True), (4, False), (5, False), (255, False)]
)
async def test_nonzero_exit_is_remote_refused_with_the_right_retryable_flag(
    node: FakeNodeServer, make_ssh: Callable[..., NodeSsh], code: int, retryable: bool
) -> None:
    node.overrides["status"] = Response(exit=code, stderr="mtpanel-node: nope\n")
    async with make_ssh() as ssh:
        with pytest.raises(RemoteRefused) as info:
            await ssh.status()
    assert info.value.exit_code == code
    assert info.value.retryable is retryable
    assert "nope" in str(info.value)


async def test_stderr_is_scrubbed_collapsed_and_truncated(
    node: FakeNodeServer, make_ssh: Callable[..., NodeSsh]
) -> None:
    noisy = (
        f"mtpanel-node: failed secret={SECRET}\nline2 ee{SECRET}\n"
        f"Authorization: Bearer tokentokentoken\n" + "x" * 5000 + "\n"
    )
    node.overrides["status"] = Response(exit=1, stderr=noisy)
    async with make_ssh() as ssh:
        with pytest.raises(RemoteRefused) as info:
            await ssh.status()
    text = str(info.value)
    assert SECRET not in text
    assert "tokentokentoken" not in text
    assert "\n" not in text
    assert len(text) <= 400


async def test_only_the_stderr_tail_is_kept(
    node: FakeNodeServer, make_ssh: Callable[..., NodeSsh]
) -> None:
    node.overrides["status"] = Response(
        exit=1, stderr="HEAD-MARKER " + "y" * 20000 + " TAIL-MARKER\n"
    )
    async with make_ssh() as ssh:
        with pytest.raises(RemoteRefused) as info:
            await ssh.status()
    assert "HEAD-MARKER" not in str(info.value)


async def test_a_refusal_with_empty_stderr_still_names_the_status(
    node: FakeNodeServer, make_ssh: Callable[..., NodeSsh]
) -> None:
    node.overrides["status"] = Response(exit=3)
    async with make_ssh() as ssh:
        with pytest.raises(RemoteRefused) as info:
            await ssh.status()
    assert "status 3" in str(info.value)


# --------------------------------------------------------------------------------- protocol
@pytest.mark.parametrize("stdout", ["", "not json\n", "[]\n", "{}\n", "\xff\xfe"])
async def test_garbage_stdout_is_a_protocol_error(
    node: FakeNodeServer, make_ssh: Callable[..., NodeSsh], stdout: str
) -> None:
    node.overrides["facts"] = Response(stdout=stdout)
    async with make_ssh() as ssh:
        with pytest.raises(ProtocolError) as info:
            await ssh.facts()
    assert info.value.retryable is False


async def test_oversized_stdout_is_a_protocol_error_and_drops_the_connection(
    node: FakeNodeServer, make_ssh: Callable[..., NodeSsh]
) -> None:
    node.overrides["facts"] = Response(stdout="x" * (3 * 1024 * 1024))
    ssh = make_ssh()
    with pytest.raises(ProtocolError):
        await ssh.facts()
    assert ssh.is_connected is False
    await ssh.aclose()


async def test_stdout_just_below_the_cap_is_still_parsed(
    node: FakeNodeServer, make_ssh: Callable[..., NodeSsh]
) -> None:
    import json

    pad = "p" * (2 * 1024 * 1024 - 200)
    node.overrides["facts"] = Response(
        stdout=json.dumps({"helper_version": "1.0.0", "telemt": {}, "pad": pad})
    )
    async with make_ssh() as ssh:
        assert (await ssh.facts()).helper_version == "1.0.0"


async def test_every_error_is_an_ssh_error(
    node: FakeNodeServer, make_ssh: Callable[..., NodeSsh]
) -> None:
    node.overrides["facts"] = Response(exit=1)
    ssh = make_ssh()
    with pytest.raises(SshError):
        await ssh.facts()
    await ssh.aclose()
