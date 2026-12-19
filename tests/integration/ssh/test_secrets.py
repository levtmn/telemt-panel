"""Nothing secret (private key, config/stdin content, rejected values) ever reaches an exception
text, a repr, a traceback or a log record."""

from __future__ import annotations

import hashlib
import logging
import pickle
import traceback
from collections.abc import Callable
from types import SimpleNamespace
from typing import Any

import asyncssh
import pytest

from mtpanel.crypto import SecretBox
from mtpanel.ssh.client import NodeSsh
from mtpanel.ssh.errors import AuthFailed, SshError
from mtpanel.ssh.keys import ssh_key_context
from tests.integration.ssh.support import FAKE_SECRET, FakeNodeServer, Response

API_AUTH = "supersecret-api-auth-value-123"
CONFIG = (
    b'[server.api]\nauth_header = "' + API_AUTH.encode() + b'"\n'
    b'[access.users]\nalice = "' + FAKE_SECRET.encode() + b'"\n'
)
LINK_SECRET = "ee" + FAKE_SECRET + "7777"


def everything(exc: BaseException) -> str:
    return (
        str(exc)
        + repr(exc)
        + "".join(traceback.format_exception(exc))
        + repr(getattr(exc, "args", ()))
    )


def assert_clean(text: str, key_pem: bytes) -> None:
    body = [ln for ln in key_pem.decode().splitlines() if ln and not ln.startswith("-----")]
    for line in body:
        assert line not in text
    assert API_AUTH not in text
    assert FAKE_SECRET not in text
    assert LINK_SECRET not in text


@pytest.fixture
def key_pem(client_key: asyncssh.SSHKey) -> bytes:
    return client_key.export_private_key()


async def test_reprs_hide_the_key_and_the_data(
    node: FakeNodeServer, make_ssh: Callable[..., NodeSsh], key_pem: bytes
) -> None:
    ssh = make_ssh()
    assert_clean(repr(ssh) + str(ssh), key_pem)
    async with ssh:
        sha = hashlib.sha256(CONFIG).hexdigest()
        res = await ssh.put_config(sha, CONFIG)
        assert_clean(repr(res), key_pem)
        node.helper.config = CONFIG
        cfg = await ssh.read_config()
        assert API_AUTH not in repr(cfg)
        assert FAKE_SECRET not in repr(cfg)
        node.overrides["journal"] = Response(stdout=f"x {LINK_SECRET}\n")
        journal = await ssh.journal(5)
        assert_clean(repr(journal) + "".join(journal.lines), key_pem)


async def test_the_object_has_no_dict_to_dump_and_cannot_be_pickled(
    make_ssh: Callable[..., NodeSsh],
) -> None:
    ssh = make_ssh()
    assert not hasattr(ssh, "__dict__")
    with pytest.raises(TypeError):
        pickle.dumps(ssh)


async def test_a_remote_that_echoes_its_stdin_cannot_smuggle_it_into_the_error(
    node: FakeNodeServer, make_ssh: Callable[..., NodeSsh], key_pem: bytes
) -> None:
    echoed = CONFIG.decode() + f"\nsecret={FAKE_SECRET}\nlink {LINK_SECRET}\n"
    node.overrides["put-config"] = Response(exit=1, stderr=echoed)
    sha = hashlib.sha256(CONFIG).hexdigest()
    async with make_ssh() as ssh:
        with pytest.raises(SshError) as info:
            await ssh.put_config(sha, CONFIG)
    assert_clean(everything(info.value), key_pem)


async def test_validation_errors_do_not_echo_the_data_or_the_hash(
    node: FakeNodeServer, make_ssh: Callable[..., NodeSsh], key_pem: bytes
) -> None:
    ssh = make_ssh()
    with pytest.raises(SshError) as info:
        await ssh.put_config(hashlib.sha256(b"other").hexdigest(), CONFIG)
    text = everything(info.value)
    assert_clean(text, key_pem)
    assert hashlib.sha256(CONFIG).hexdigest() not in text
    assert hashlib.sha256(b"other").hexdigest() not in text
    with pytest.raises(SshError) as info2:
        await ssh.put_config(f"{FAKE_SECRET}{FAKE_SECRET}", CONFIG)
    assert FAKE_SECRET not in everything(info2.value)


async def test_auth_and_connect_errors_carry_no_key_material(
    node: FakeNodeServer, make_ssh: Callable[..., NodeSsh]
) -> None:
    stranger = asyncssh.generate_private_key("ssh-ed25519")
    pem = stranger.export_private_key()
    with pytest.raises(AuthFailed) as info:
        await make_ssh(private_key=pem).connect()
    assert_clean(everything(info.value), pem)
    bad = b"-----BEGIN OPENSSH PRIVATE KEY-----\nSECRETBODY\n"
    with pytest.raises(SshError) as info2:
        await make_ssh(private_key=bad).connect()
    assert "SECRETBODY" not in everything(info2.value)


async def test_nothing_secret_is_logged_at_debug_level(
    node: FakeNodeServer,
    make_ssh: Callable[..., NodeSsh],
    caplog: pytest.LogCaptureFixture,
    key_pem: bytes,
) -> None:
    caplog.set_level(logging.DEBUG)
    logging.getLogger("asyncssh").setLevel(logging.DEBUG)
    sha = hashlib.sha256(CONFIG).hexdigest()
    node.overrides["status"] = Response(exit=1, stderr=f"secret={FAKE_SECRET} {LINK_SECRET}\n")
    async with make_ssh() as ssh:
        await ssh.put_config(sha, CONFIG)
        await ssh.facts()
        with pytest.raises(SshError):
            await ssh.status()
    assert_clean(caplog.text, key_pem)
    for record in caplog.records:
        assert_clean(record.getMessage(), key_pem)
        assert_clean(repr(record.args), key_pem)


async def test_from_rows_decrypts_with_the_documented_context(
    node: FakeNodeServer, client_key: asyncssh.SSHKey
) -> None:
    from tests.integration.ssh.conftest import FAST, SUBNET

    box = SecretBox(bytes(range(32)))
    pem = client_key.export_private_key()
    key_row = SimpleNamespace(id=7, private_key_enc=box.seal(pem, ssh_key_context(7)))
    node_row = SimpleNamespace(
        id=3, awg_ip="127.0.0.1", ssh_port=node.port, ssh_user="mtpanel", ssh_host_key=node.pinned
    )
    async with NodeSsh.from_rows(node_row, key_row, box=box, awg_subnet=SUBNET, limits=FAST) as ssh:
        assert (await ssh.facts()).helper_version == "1.0.0"
        assert ssh.node_id == 3
    assert_clean(repr(ssh), pem)


@pytest.mark.parametrize("wrong", ["other:7", "ssh_keys.private_key:8", "nodes.api_auth:7"])
def test_from_rows_with_a_wrong_context_is_an_auth_failure(
    client_key: asyncssh.SSHKey, wrong: str
) -> None:
    from tests.integration.ssh.conftest import SUBNET

    box = SecretBox(bytes(range(32)))
    key_row = SimpleNamespace(
        id=7, private_key_enc=box.seal(client_key.export_private_key(), wrong)
    )
    node_row: Any = SimpleNamespace(
        id=3, awg_ip="127.0.0.1", ssh_port=22, ssh_user="mtpanel", ssh_host_key="x"
    )
    with pytest.raises(AuthFailed) as info:
        NodeSsh.from_rows(node_row, key_row, box=box, awg_subnet=SUBNET)
    assert_clean(everything(info.value), client_key.export_private_key())


def test_from_rows_with_another_master_key_is_an_auth_failure(client_key: asyncssh.SSHKey) -> None:
    from tests.integration.ssh.conftest import SUBNET

    sealed = SecretBox(bytes(range(32))).seal(client_key.export_private_key(), ssh_key_context(7))
    key_row = SimpleNamespace(id=7, private_key_enc=sealed)
    node_row: Any = SimpleNamespace(
        id=3, awg_ip="127.0.0.1", ssh_port=22, ssh_user="mtpanel", ssh_host_key="x"
    )
    with pytest.raises(AuthFailed):
        NodeSsh.from_rows(node_row, key_row, box=SecretBox(bytes(range(1, 33))), awg_subnet=SUBNET)
