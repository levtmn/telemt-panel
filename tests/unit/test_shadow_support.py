"""Shared fixtures of the shadow-mode tests (telemt.toml samples; every secret is fake)."""

from __future__ import annotations

import tomllib
from typing import Any

from mtpanel.shadow.patch import PatchResult, patch_telemt_toml

HUB = "10.66.0.1"
MIRROR = "203.0.113.7"
MIRROR_PORT = 8443
SECRET = "00112233445566778899aabbccddeeff"
SECRET_2 = "ffeeddccbbaa99887766554433221100"

LEGACY = f"""# legacy telemt.toml (synthetic)
[general]
use_middle_proxy = true  # keep
log_level = "normal"

[general.links]
show = "*"   # links shown

[server]
port = 443

[server.api]
enabled = true
listen = "127.0.0.1:9091"   # local
whitelist = ["127.0.0.1/32"]

[censorship]
tls_domain = "a.example.com"

# users
[access.users]
alice = "{SECRET}"
bob = "{SECRET_2}"

[access.user_expirations]
alice = "2026-06-30T20:59:00Z"
"""

#: Output of ``patch(LEGACY)`` (no mirrors); pinned so that format changes are deliberate.
LEGACY_PATCHED = (
    LEGACY.replace('show = "*"', "show = []")
    .replace('listen = "127.0.0.1:9091"', 'listen = "0.0.0.0:9091"')
    .replace(
        'whitelist = ["127.0.0.1/32"]\n',
        'whitelist = ["127.0.0.1/32", "10.66.0.1/32"]\nauth_header = ""\n',
    )
)


def patch(
    text: str,
    mirrors: tuple[str, ...] = (),
    *,
    hub: str = HUB,
    port: int = MIRROR_PORT,
    api_port: int = 9091,
) -> PatchResult:
    return patch_telemt_toml(
        text, hub_awg_ip=hub, mirror_source_ips=mirrors, mirror_listen_port=port, api_port=api_port
    )


def load(text: str) -> dict[str, Any]:
    return tomllib.loads(text.removeprefix("﻿"))
