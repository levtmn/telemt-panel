"""Uploads: size caps, local sha256 check before sending, streaming, remote rejections."""

from __future__ import annotations

import hashlib
from collections.abc import AsyncIterator, Callable

import pytest

from mtpanel.ssh.client import NodeSsh, SshLimits
from mtpanel.ssh.errors import InvalidArgument, RemoteRefused
from tests.integration.ssh.support import MAX_BINARY, MAX_TEXT, FakeNodeServer, Response

MIB = 1024 * 1024


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


async def stream(data: bytes, size: int = 50_000) -> AsyncIterator[bytes]:
    for start in range(0, len(data), size):
        yield data[start : start + size]


def text_blob(n: int) -> bytes:
    return (b"# pad\n" * (n // 6 + 1))[:n]


# ------------------------------------------------------------------------- boundaries
@pytest.mark.parametrize("verb", ["put_config", "put_access"])
async def test_text_upload_exactly_1_mib_is_accepted(
    node: FakeNodeServer, make_ssh: Callable[..., NodeSsh], verb: str
) -> None:
    data = text_blob(MAX_TEXT)
    assert len(data) == MIB
    async with make_ssh() as ssh:
        await getattr(ssh, verb)(sha(data), data)
    assert node.commands[0].stdin_len == MIB


@pytest.mark.parametrize("verb", ["put_config", "put_access"])
async def test_text_upload_of_1_mib_plus_one_is_refused_before_sending(
    node: FakeNodeServer, make_ssh: Callable[..., NodeSsh], verb: str
) -> None:
    data = text_blob(MAX_TEXT + 1)
    ssh = make_ssh()
    with pytest.raises(InvalidArgument):
        await getattr(ssh, verb)(sha(data), data)
    assert node.commands == []
    assert node.connections == 0


@pytest.mark.parametrize("verb", ["put_config", "put_access"])
async def test_empty_upload_is_refused_before_sending(
    node: FakeNodeServer, make_ssh: Callable[..., NodeSsh], verb: str
) -> None:
    ssh = make_ssh()
    with pytest.raises(InvalidArgument):
        await getattr(ssh, verb)(sha(b""), b"")
    assert node.connections == 0


async def test_binary_of_64_mib_plus_one_is_refused_before_sending(
    node: FakeNodeServer, make_ssh: Callable[..., NodeSsh]
) -> None:
    data = bytes(MAX_BINARY + 1)
    ssh = make_ssh()
    with pytest.raises(InvalidArgument):
        await ssh.put_binary("1.2.3", sha(data), data)
    assert node.connections == 0


async def test_binary_stream_of_64_mib_plus_one_is_refused_before_sending(
    node: FakeNodeServer, make_ssh: Callable[..., NodeSsh]
) -> None:
    block = bytes(MIB)

    async def gen() -> AsyncIterator[bytes]:
        for _ in range(64):
            yield block
        yield b"\x00"

    ssh = make_ssh()
    with pytest.raises(InvalidArgument):
        await ssh.put_binary("1.2.3", "0" * 64, gen())
    assert node.connections == 0


async def test_binary_of_exactly_64_mib_is_accepted(
    node: FakeNodeServer, make_ssh: Callable[..., NodeSsh]
) -> None:
    data = bytes(MAX_BINARY)
    async with make_ssh(limits=_slow_ok()) as ssh:
        res = await ssh.put_binary("1.2.3", sha(data), data)
    assert res.version == "1.2.3"
    assert node.commands[0].stdin_len == MAX_BINARY


def _slow_ok() -> SshLimits:
    return SshLimits(upload_timeout=120, stall_timeout=30, command_timeout=30)


# ------------------------------------------------------------------------------ sha check
@pytest.mark.parametrize("verb", ["put_config", "put_access"])
async def test_sha_mismatch_is_refused_before_one_byte_is_sent(
    node: FakeNodeServer, make_ssh: Callable[..., NodeSsh], verb: str
) -> None:
    data = b"a = 1\n"
    ssh = make_ssh()
    with pytest.raises(InvalidArgument) as info:
        await getattr(ssh, verb)(sha(b"other"), data)
    assert "sha256" in str(info.value)
    assert node.commands == []
    assert node.connections == 0


async def test_binary_sha_mismatch_is_refused_before_sending(
    node: FakeNodeServer, make_ssh: Callable[..., NodeSsh]
) -> None:
    ssh = make_ssh()
    with pytest.raises(InvalidArgument):
        await ssh.put_binary("1.2.3", sha(b"other"), b"binary")
    assert node.connections == 0


async def test_a_one_byte_difference_in_a_stream_is_caught(
    node: FakeNodeServer, make_ssh: Callable[..., NodeSsh]
) -> None:
    data = text_blob(200_000)
    tampered = data[:-1] + b"X"
    ssh = make_ssh()
    with pytest.raises(InvalidArgument):
        await ssh.put_binary("1.2.3", sha(data), stream(tampered))
    assert node.connections == 0


# -------------------------------------------------------------------------------- streaming
async def test_binary_stream_is_uploaded_whole(
    node: FakeNodeServer, make_ssh: Callable[..., NodeSsh]
) -> None:
    data = bytes(range(256)) * 20_000  # 5 MiB-ish, not text
    async with make_ssh() as ssh:
        await ssh.put_binary("1.2.3", sha(data), stream(data, 70_001))
    assert node.commands[0].stdin_len == len(data)
    assert node.commands[0].stdin_sha == sha(data)


async def test_config_stream_is_uploaded_whole(
    node: FakeNodeServer, make_ssh: Callable[..., NodeSsh]
) -> None:
    data = text_blob(300_000)
    async with make_ssh() as ssh:
        await ssh.put_config(sha(data), stream(data, 4096))
    assert node.commands[0].stdin_sha == sha(data)


async def test_a_stream_of_non_bytes_is_refused(
    node: FakeNodeServer, make_ssh: Callable[..., NodeSsh]
) -> None:
    async def bad() -> AsyncIterator[object]:
        yield "text"

    ssh = make_ssh()
    with pytest.raises(InvalidArgument):
        await ssh.put_config("0" * 64, bad())  # type: ignore[arg-type]
    assert node.connections == 0


@pytest.mark.parametrize("value", ["text", 5, None, ["a"], object()])
async def test_non_bytes_data_is_refused(
    node: FakeNodeServer, make_ssh: Callable[..., NodeSsh], value: object
) -> None:
    ssh = make_ssh()
    with pytest.raises(InvalidArgument):
        await ssh.put_config("0" * 64, value)  # type: ignore[arg-type]
    assert node.connections == 0


async def test_bytearray_and_memoryview_are_accepted(
    node: FakeNodeServer, make_ssh: Callable[..., NodeSsh]
) -> None:
    data = b"a = 1\n"
    async with make_ssh() as ssh:
        await ssh.put_config(sha(data), bytearray(data))
        await ssh.put_access(sha(data), memoryview(data))
    assert [c.stdin_len for c in node.commands] == [len(data)] * 2


async def test_the_stream_is_not_consumed_twice(
    node: FakeNodeServer, make_ssh: Callable[..., NodeSsh]
) -> None:
    data = text_blob(10_000)
    calls = 0

    async def gen() -> AsyncIterator[bytes]:
        nonlocal calls
        calls += 1
        yield data

    async with make_ssh() as ssh:
        await ssh.put_binary("1.2.3", sha(data), gen())
    assert calls == 1


# ----------------------------------------------------------------------- remote rejections
async def test_remote_rejection_of_the_input_is_not_retryable(
    node: FakeNodeServer, make_ssh: Callable[..., NodeSsh]
) -> None:
    data = b"a = 1\n"
    node.overrides["put-config"] = Response(
        exit=4, stderr="mtpanel-node: input is not valid UTF-8 TOML\n"
    )
    async with make_ssh() as ssh:
        with pytest.raises(RemoteRefused) as info:
            await ssh.put_config(sha(data), data)
    assert info.value.exit_code == 4
    assert info.value.retryable is False
    assert "valid UTF-8 TOML" in str(info.value)


async def test_the_connection_survives_a_remote_rejection(
    node: FakeNodeServer, make_ssh: Callable[..., NodeSsh]
) -> None:
    data = b"a = 1\n"
    node.overrides["put-config"] = Response(exit=4, stderr="mtpanel-node: rejected\n")
    async with make_ssh() as ssh:
        with pytest.raises(RemoteRefused):
            await ssh.put_config(sha(data), data)
        del node.overrides["put-config"]
        await ssh.put_config(sha(data), data)
    assert node.connections == 1


async def test_a_helper_that_exits_before_reading_all_input_gives_its_exit_status(
    node: FakeNodeServer, make_ssh: Callable[..., NodeSsh]
) -> None:
    """put-access on an active telemt: the helper refuses without consuming the upload."""
    node.helper.state = "active"
    data = text_blob(900_000)
    async with make_ssh() as ssh:
        with pytest.raises(RemoteRefused) as info:
            await ssh.put_access(sha(data), data)
    assert info.value.exit_code == 3


async def test_a_helper_that_refuses_a_huge_upload_unread_still_yields_its_status(
    node: FakeNodeServer, make_ssh: Callable[..., NodeSsh]
) -> None:
    """The client keeps writing into a channel the helper has already closed."""
    node.skip_stdin.add("put-binary")
    node.overrides["put-binary"] = Response(exit=3, stderr="mtpanel-node: busy\n")
    data = bytes(20 * MIB)
    async with make_ssh() as ssh:
        with pytest.raises(RemoteRefused) as info:
            await ssh.put_binary("1.2.3", sha(data), data)
    assert info.value.exit_code == 3
    assert info.value.retryable is True
