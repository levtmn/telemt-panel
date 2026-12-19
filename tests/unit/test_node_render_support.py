"""Builders shared by the node-render tests (obviously fake values only)."""

from __future__ import annotations

import tomllib
from dataclasses import dataclass
from typing import Any

from mtpanel.domain.desired import Limits, Present
from mtpanel.domain.node_render import AccessUser

HUB = "10.66.0.1"
API_AUTH = "fake-api-auth-00112233445566778899aabbccddeeff"
SECRET_A = "00112233445566778899aabbccddeeff"
SECRET_B = "ffeeddccbbaa99887766554433221100"
SECRET_C = "0123456789abcdef0123456789abcdef"
TAG = "aaaabbbbccccddddeeeeffff00001111"


@dataclass
class FakeNode:
    listen_port: int = 443
    mirror_listen_port: int = 8443
    api_port: int = 9091
    public_ipv4: str = "203.0.113.5"
    tls_domain: str = "www.example.com"
    client_mss: str | None = None
    use_middle_proxy: bool = True
    max_connections: int = 50000


@dataclass
class FakeMirror:
    mirror_source_ip: str | None = "198.51.100.7"
    tls_domain: str = "mirror.example.org"
    kind: str = "mirror"
    retired_at: int | None = None
    backend_host: str | None = None
    backend_port: int | None = None


def present(
    secret: str = SECRET_A,
    *,
    enabled: bool = True,
    expiration: int | None = None,
    limits: Limits | None = None,
) -> Present:
    return Present(secret=secret, enabled=enabled, expiration=expiration, limits=limits or Limits())


def user(uid: int, name: str, rev: int = 1, state: Any = None) -> AccessUser:
    return AccessUser(user_id=uid, username=name, rev=rev, state=state or present())


def parse(text: str) -> dict[str, Any]:
    """An independent parser (stdlib ``tomllib``), not the one the renderer checks with."""
    return tomllib.loads(text)
