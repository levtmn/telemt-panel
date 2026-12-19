"""Parsing of the pinned host key text (design 10.1: pasted by the admin, never learned)."""

from __future__ import annotations

import asyncssh
import pytest

from mtpanel.ssh.errors import HostKeyNotPinned
from mtpanel.ssh.hostkey import MAX_PINNED_KEYS, parse_pinned_host_keys

ED = asyncssh.generate_private_key("ssh-ed25519")
ED_LINE = ED.export_public_key().decode().strip()
ED_TYPE, ED_BLOB = ED_LINE.split()[:2]
EC = asyncssh.generate_private_key("ecdsa-sha2-nistp256")
EC_LINE = EC.export_public_key().decode().strip()


def parse(text: str | None, host: str = "10.66.0.5", port: int = 22):  # type: ignore[no-untyped-def]
    return parse_pinned_host_keys(text, host=host, port=port)


def test_bare_key_is_bound_to_the_node_address() -> None:
    pinned = parse(ED_LINE)
    assert pinned.known_hosts_text == f"10.66.0.5 {ED_TYPE} {ED_BLOB}\n"
    assert pinned.fingerprints == (ED.get_fingerprint(),)
    assert pinned.algorithms == ("ssh-ed25519",)
    assert pinned.fingerprint == ED.get_fingerprint()


def test_non_default_port_uses_the_bracket_form() -> None:
    assert parse(ED_LINE, port=2222).known_hosts_text.startswith("[10.66.0.5]:2222 ssh-ed25519 ")


def test_a_foreign_host_field_is_ignored_and_rebound() -> None:
    pinned = parse(f"evil.example,203.0.113.9 {ED_LINE} comment")
    assert pinned.known_hosts_text.startswith("10.66.0.5 ssh-ed25519 ")
    assert "evil" not in pinned.known_hosts_text


def test_hashed_host_field_is_accepted_but_ignored() -> None:
    pinned = parse(f"|1|c2FsdA==|aGFzaA== {ED_LINE}")
    assert pinned.known_hosts_text.startswith("10.66.0.5 ")


def test_comments_blank_lines_and_duplicates() -> None:
    text = f"# printed by bootstrap\n\n{ED_LINE}\n10.66.0.5 {ED_LINE}\n"
    pinned = parse(text)
    assert pinned.known_hosts_text.count("\n") == 1


def test_two_key_types_allow_both_algorithms() -> None:
    pinned = parse(f"{ED_LINE}\n{EC_LINE}\n")
    assert set(pinned.algorithms) == {"ssh-ed25519", "ecdsa-sha2-nistp256"}
    assert len(pinned.fingerprints) == 2


@pytest.mark.parametrize("text", [None, "", "   ", "\n\n", "# only a comment\n", "\t"])
def test_missing_or_empty_is_not_pinned(text: str | None) -> None:
    with pytest.raises(HostKeyNotPinned):
        parse(text)


@pytest.mark.parametrize(
    "text",
    [
        "ssh-ed25519",
        "ssh-ed25519 !!!notbase64!!!",
        f"ssh-ed25519 {ED_BLOB[:-4]}",  # truncated blob
        f"ssh-ed25519 {ED_BLOB}AAAA",  # trailing garbage decodes but is not a key
        "ssh-ed25519 AAAA",
        f"ssh-rsa {ED_BLOB}",  # type does not match the blob
        f"ecdsa-sha2-nistp256 {ED_BLOB}",
        "hello world",
        "-----BEGIN OPENSSH PRIVATE KEY-----\nb3Blbg==\n-----END OPENSSH PRIVATE KEY-----",
        f"@cert-authority * {ED_LINE}",
        f"@revoked * {ED_LINE}",
        "ssh-dss AAAAB3NzaC1kc3MAAAA=",
        "sk-ssh-ed25519@openssh.com AAAA",
        "a" * 20000,
        f"{ED_LINE}\x00",
    ],
)
def test_malformed_or_unsupported_is_not_pinned(text: str) -> None:
    with pytest.raises(HostKeyNotPinned):
        parse(text)


def test_one_bad_line_poisons_the_whole_pin() -> None:
    with pytest.raises(HostKeyNotPinned):
        parse(f"{ED_LINE}\nssh-ed25519 !!!\n")


def test_too_many_keys_is_refused() -> None:
    keys = [asyncssh.generate_private_key("ssh-ed25519") for _ in range(MAX_PINNED_KEYS + 1)]
    text = "\n".join(k.export_public_key().decode().strip() for k in keys)
    with pytest.raises(HostKeyNotPinned):
        parse(text)
    ok = "\n".join(k.export_public_key().decode().strip() for k in keys[:MAX_PINNED_KEYS])
    assert len(parse(ok).fingerprints) == MAX_PINNED_KEYS


def test_errors_never_echo_the_input() -> None:
    with pytest.raises(HostKeyNotPinned) as info:
        parse("ssh-ed25519 SECRETLOOKINGTEXT==")
    assert "SECRETLOOKINGTEXT" not in str(info.value)
