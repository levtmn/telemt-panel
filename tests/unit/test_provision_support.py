"""Shared fixtures of the provisioning tests (every secret and key is an obvious fake)."""

# ruff: noqa: E501

from __future__ import annotations

import base64
from typing import Final

from mtpanel.provision.common import NodeAssets

HUB: Final = "10.66.0.1"
API_AUTH: Final = "test-api-auth-value-0123456789"
PROBE_SECRET: Final = "00112233445566778899aabbccddeeff"
USER_SECRET: Final = "ffeeddccbbaa99887766554433221100"
USER_SECRET_2: Final = "0123456789abcdef0123456789abcdef"
VERSION: Final = "3.5.11"
TAR_SHA: Final = "ab" * 32
TAR_SHA_ARM: Final = "cd" * 32


def make_key(seed: int = 1, comment: str | None = "mtpanel@control") -> str:
    """A syntactically valid ed25519 public key line (the 32 key bytes are fake)."""
    blob = b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20" + bytes(
        (seed + i) % 256 for i in range(32)
    )
    line = "ssh-ed25519 " + base64.b64encode(blob).decode("ascii")
    return f"{line} {comment}" if comment else line


SSH_KEY: Final = make_key()

ROOT_TOML: Final = f"""include = "access/access.toml"
[general]
use_middle_proxy = false
[general.modes]
classic = false
secure = false
tls = true
[general.links]
show = []

[server]
port = 443
max_connections = 1000
proxy_protocol = false
proxy_protocol_trusted_cidrs = []

[server.api]
enabled = true
listen = "0.0.0.0:9091"
whitelist = ["{HUB}/32", "127.0.0.1/32"]
auth_header = "{API_AUTH}"
read_only = false

[[server.listeners]]
ip = "0.0.0.0"
port = 443
proxy_protocol = false
announce = "203.0.113.7"

[censorship]
tls_domain = "www.example.com"
tls_domains = []
mask = true
tls_emulation = true
tls_front_dir = "/var/lib/telemt/tlsfront"
"""


def users_access(*users: tuple[str, str]) -> str:
    """An access.toml with the given (name, secret) users and all eight tables."""
    from mtpanel.cutover.layout import ACCESS_TABLES

    lines = ["[access.users]"] + [f'{n} = "{s}"' for n, s in users]
    chunks = ["\n".join(lines) + "\n"] + [f"[access.{t}]\n" for t in ACCESS_TABLES if t != "users"]
    return "\n".join(chunks)


HELPER_TEXT: Final = (
    b"#!/usr/bin/env python3\n"
    b'# fake helper for the script tests ($HOME `x` "y" \\z)\n'
    b'import sys\nHELPER_VERSION = "9.8.7"\n'
    b"print('mtpanel-node 9.8.7' if sys.argv[1:] == ['--version'] else 'hi')\n"
)
FAKE_ASSETS: Final = NodeAssets(
    helper=HELPER_TEXT,
    units={
        "telemt.service": "# Managed by mtpanel-node install-unit; test\n[Service]\nExecStart=/bin/true\n",
        "mtpanel-nft.service": "# Managed by mtpanel-node install-unit; test\n[Service]\nType=oneshot\n",
        "mtpanel-expire.service": "# Managed by mtpanel-node install-unit; test\n[Service]\nType=oneshot\n",
        "mtpanel-expire.timer": "# Managed by mtpanel-node install-unit; test\n[Timer]\nOnCalendar=*:*:05\n",
    },
)
