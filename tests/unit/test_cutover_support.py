"""Shared fixtures of the cutover tests (every secret and key is an obvious fake)."""

from __future__ import annotations

import tomllib
from typing import Any

from mtpanel.cutover.layout import ACCESS_TABLES, ApiSettings

HUB = "10.66.0.1"
API_AUTH = "test-api-auth-value-0123456789"
SECRET = "00112233445566778899aabbccddeeff"
SECRET_2 = "ffeeddccbbaa99887766554433221100"
SECRET_3 = "0123456789abcdef0123456789abcdef"
SSH_KEY = (
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEXAMPLEKEYEXAMPLEKEYEXAMPLEKEYEXAMPLEKEY mtpanel@control"
)

#: A shadow-mode legacy telemt.toml (what the cutover starts from).
LEGACY = f"""# legacy telemt.toml (synthetic, shadow mode)
[general]
use_middle_proxy = true  # keep
log_level = "normal"

[general.links]
show = []

[server]
port = 443

[server.api]
enabled = true
listen = "0.0.0.0:9091"   # shadow
whitelist = ["127.0.0.1/32", "10.66.0.1/32"]
auth_header = ""

[[server.listeners]]
ip = "0.0.0.0"
port = 443

[censorship]
tls_domain = "a.example.com"

[access]
user_max_tcp_conns_global_each = 0

# users
[access.users]
alice = "{SECRET}"
bob = "{SECRET_2}"   # trailing comment

# expiries
[access.user_expirations]
alice = "2026-06-30T20:59:00Z"
bob = 2026-07-31T20:59:00Z

[access.user_enabled]
bob = false
"""

# The generic layout tests use the rebinding shape (their fixtures have no [server.api] listen);
# the default (keep the node's listen) is covered in test_cutover_split_real.py.
API = ApiSettings(auth_header=API_AUTH, hub_awg_ip=HUB, port=9091, rebind_listen=True)


def load(text: str) -> dict[str, Any]:
    return tomllib.loads(text.removeprefix("﻿"))


def merged(root: str, access: str) -> dict[str, Any]:
    """What telemt sees: the root file with the include merged in."""
    r, a = load(root), load(access)
    out = {k: v for k, v in r.items() if k != "include"}
    out["access"] = {**a.get("access", {}), **r.get("access", {})}
    return out


def expand(root: str, access: str) -> str:
    """telemt's textual ``include`` expansion: the include line is replaced by the access file.

    Verified in the 3.5.11 source (docs/design/research/telemt-api.md): every line whose trimmed
    text starts with ``include`` and ``=`` is replaced by the included file's text.
    """
    lines = root.split("\n")
    hits = [i for i, line in enumerate(lines) if line.strip().startswith("include")]
    assert len(hits) == 1, hits
    return "\n".join([*lines[: hits[0]], access.rstrip("\n"), *lines[hits[0] + 1 :]])


def declared(data: dict[str, Any]) -> dict[str, Any]:
    """``data`` with the eight access tables present (empty when the legacy file lacked them)."""
    out = dict(data)
    access = dict(out.get("access", {}))
    for name in ACCESS_TABLES:
        access.setdefault(name, {})
    out["access"] = access
    return out
