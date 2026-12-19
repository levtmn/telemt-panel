"""Validators of the provisioning scripts: every value is checked before it reaches bash."""

# ruff: noqa: S104

from __future__ import annotations

import pytest

from mtpanel.provision.common import (
    ProvisionError,
    authorized_keys_line,
    check_arch,
    check_hub_ip,
    check_node_name,
    check_port,
    check_sha256,
    check_ssh_public_key,
    check_version,
    helper_version_of,
    sudoers_text,
    text_blob,
)
from tests.unit.test_provision_support import SSH_KEY, make_key

HOSTILE = [
    "",
    " ",
    "a b",
    "a\nb",
    "a\r\nb",
    "a'b",
    'a"b',
    "a$(id)b",
    "a`id`b",
    "a;b",
    "a|b",
    "a&b",
    "a\\b",
    "a\x00b",
    "a\tb",
    "имя",
    "a" * 33,
    "../x",
    "-x",
    "A",
    "a‪b",
    "a b\n",
]


@pytest.mark.parametrize("value", [*HOSTILE, None, 5, b"abc", ["a"]])
def test_node_name_rejects_hostile(value: object) -> None:
    with pytest.raises(ProvisionError):
        check_node_name(value)


@pytest.mark.parametrize("value", ["a", "node-1", "n_2", "0", "a" * 32])
def test_node_name_accepts_slugs(value: str) -> None:
    assert check_node_name(value) == value


def test_node_name_boundary_32_vs_33() -> None:
    assert check_node_name("a" * 32)
    with pytest.raises(ProvisionError):
        check_node_name("a" * 33)


@pytest.mark.parametrize(
    "value",
    [
        *HOSTILE,
        "10.66.0",
        "10.66.0.1.2",
        "10.66.0.256",
        "010.66.0.1",
        "10.66.0.01",
        " 10.66.0.1",
        "10.66.0.1 ",
        "10.66.0.1\n",
        "10.66.0.1/32",
        "0.0.0.0",
        "127.0.0.1",
        "224.0.0.1",
        "::1",
        "fd00::1",
        "10.66.0.1;id",
        "10.66.0.1$(id)",
        "１０.６６.０.１",
        None,
        1,
    ],
)
def test_hub_ip_rejects(value: object) -> None:
    with pytest.raises(ProvisionError):
        check_hub_ip(value)


@pytest.mark.parametrize("value", ["10.66.0.1", "10.66.0.254", "192.168.1.1"])
def test_hub_ip_accepts(value: str) -> None:
    assert check_hub_ip(value) == value


@pytest.mark.parametrize("value", [0, -1, 65536, 100000, True, False, "443", 443.0, None])
def test_port_rejects(value: object) -> None:
    with pytest.raises(ProvisionError):
        check_port(value, "p")


@pytest.mark.parametrize("value", [1, 443, 8443, 65535])
def test_port_accepts(value: int) -> None:
    assert check_port(value, "p") == value


@pytest.mark.parametrize(
    "value",
    [
        "1.0;rm -rf /",
        "1.0",
        "1.0.0.0",
        "v1.0.0",
        "1.0.0\n",
        " 1.0.0",
        "1.0.0 ",
        "1.a.0",
        "",
        "1.0.0$(id)",
        "１.０.０",
        "1." + "0" * 40 + ".0",
        None,
    ],
)
def test_version_rejects(value: object) -> None:
    with pytest.raises(ProvisionError):
        check_version(value)


@pytest.mark.parametrize("value", ["1.0.0", "3.5.11", "10.20.30"])
def test_version_accepts(value: str) -> None:
    assert check_version(value) == value


@pytest.mark.parametrize(
    "value",
    ["", "a" * 63, "a" * 65, "A" * 64, "g" * 64, ("ab" * 32) + "\n", " " + "ab" * 32, None, 5],
)
def test_sha256_rejects(value: object) -> None:
    with pytest.raises(ProvisionError):
        check_sha256(value, "d")


def test_sha256_accepts() -> None:
    assert check_sha256("0123456789abcdef" * 4, "d") == "0123456789abcdef" * 4


@pytest.mark.parametrize("value", ["arm64", "amd64", "x86_64\n", "x86_64;id", "", None, "i386"])
def test_arch_rejects(value: object) -> None:
    with pytest.raises(ProvisionError):
        check_arch(value)


@pytest.mark.parametrize("value", ["x86_64", "aarch64"])
def test_arch_accepts(value: str) -> None:
    assert check_arch(value) == value


# ---- the SSH public key: ONLY the public ed25519 half ----


def test_key_accepts_and_normalises() -> None:
    assert check_ssh_public_key(SSH_KEY) == SSH_KEY
    assert check_ssh_public_key("  " + SSH_KEY + "\r\n") == SSH_KEY


def test_key_gets_the_default_comment() -> None:
    bare = make_key(comment=None)
    assert check_ssh_public_key(bare) == bare + " mtpanel@control"


@pytest.mark.parametrize(
    "bad",
    [
        "",
        "not a key",
        # options in front: a smuggled command=, from= or environment=
        'command="id" ' + SSH_KEY,
        'restrict,from="1.2.3.4" ' + SSH_KEY,
        "no-pty " + SSH_KEY,
        # another key type, a private key
        SSH_KEY.replace("ssh-ed25519", "ssh-rsa"),
        "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----",
        # a second line = a second authorized_keys entry
        SSH_KEY + "\n" + SSH_KEY,
        SSH_KEY + "\nssh-ed25519 AAAA",
        # a comment with shell characters or spaces
        SSH_KEY + "x;id",
        SSH_KEY + "x$(id)",
        SSH_KEY.rsplit(" ", 1)[0] + ' c"d',
        SSH_KEY + " second comment",
        SSH_KEY + "\x00",
        SSH_KEY.rsplit(" ", 1)[0] + " " + "c" * 65,
        # too short / too long blob, bad base64, wrong wire format
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI",
        "ssh-ed25519 " + "A" * 200,
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI" + "!" * 43,
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI" + "A" * 42,
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI" + "A" * 44,
        "ssh-ed25519 AAAAB3NzaC1lZDI1NTE5AAAAI" + "A" * 43,
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIé" + "A" * 42,
        None,
        5,
        b"ssh-ed25519",
    ],
)
def test_key_rejects(bad: object) -> None:
    with pytest.raises(ProvisionError):
        check_ssh_public_key(bad)


def test_key_error_does_not_quote_the_input() -> None:
    secret = "-----BEGIN OPENSSH PRIVATE KEY-----SECRETSECRETSECRET"
    with pytest.raises(ProvisionError) as exc:
        check_ssh_public_key(secret)
    assert "SECRETSECRET" not in str(exc.value)


def test_authorized_keys_line_is_the_design_line() -> None:
    assert authorized_keys_line("10.66.0.1", SSH_KEY) == (
        'restrict,from="10.66.0.1",command="sudo -n /usr/local/sbin/mtpanel-node --ssh" ' + SSH_KEY
    )


def test_sudoers_text_is_the_two_rules_of_the_design() -> None:
    lines = [ln for ln in sudoers_text().splitlines() if not ln.startswith("#")]
    assert lines == [
        'Defaults!/usr/local/sbin/mtpanel-node env_keep += "SSH_ORIGINAL_COMMAND"',
        "mtpanel ALL=(root) NOPASSWD: /usr/local/sbin/mtpanel-node --ssh",
    ]
    assert sudoers_text().endswith("\n")


# ---- here-documents ----


def test_blob_gets_one_final_newline() -> None:
    assert text_blob("abc", "x", ["END"]) == "abc\n"
    assert text_blob("abc\n", "x", ["END"]) == "abc\n"
    assert text_blob("abc\n\n", "x", ["END"]) == "abc\n\n"  # kept: the digest is of this text


def test_blob_require_newline() -> None:
    with pytest.raises(ProvisionError):
        text_blob("abc", "x", ["END"], require_newline=True)
    assert text_blob("abc\n", "x", ["END"], require_newline=True) == "abc\n"


@pytest.mark.parametrize("text", ["a\nEND\nb", "END", "END\n", "x\nEND"])
def test_blob_rejects_its_own_delimiter_line(text: str) -> None:
    with pytest.raises(ProvisionError):
        text_blob(text, "x", ["END", "OTHER"])


def test_blob_allows_a_delimiter_inside_a_line() -> None:
    assert text_blob("a END b\nENDING\n END\n", "x", ["END"]).startswith("a END b")


@pytest.mark.parametrize("text", ["a\x00b", "a\rb", "a\r\n"])
def test_blob_rejects_nul_and_cr(text: str) -> None:
    with pytest.raises(ProvisionError):
        text_blob(text, "x", ["END"])


def test_blob_rejects_huge_text() -> None:
    with pytest.raises(ProvisionError):
        text_blob("a" * (4 * 1024 * 1024 + 1), "x", ["END"])


def test_blob_rejects_lone_surrogates() -> None:
    with pytest.raises(ProvisionError):
        text_blob("a\ud800b", "x", ["END"])


def test_helper_version_is_read_from_the_source() -> None:
    assert helper_version_of(b'x\nHELPER_VERSION = "1.2.3"\ny\n') == "1.2.3"
    with pytest.raises(ProvisionError):
        helper_version_of(b"no version here\n")
    with pytest.raises(ProvisionError):
        helper_version_of(b'  HELPER_VERSION = "1.2.3"\n')  # indented: not the module constant
