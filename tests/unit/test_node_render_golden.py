"""Golden files of the root config (design 10.3): any change of the template shows up here."""

from __future__ import annotations

import pytest

from mtpanel.domain.node_render import render_node_config
from tests.unit.test_node_render_support import API_AUTH, HUB, FakeMirror, FakeNode

PLAIN = """\
include = "access/access.toml"
[general]
use_middle_proxy = true
[general.modes]
classic = false
secure = false
tls = true
[general.links]
show = []

[server]
port = 443
max_connections = 50000
proxy_protocol = false
proxy_protocol_header_timeout_ms = 500
proxy_protocol_trusted_cidrs = []

[server.api]
enabled = true
listen = "0.0.0.0:9091"
whitelist = ["10.66.0.1/32", "127.0.0.1/32"]
auth_header = "fake-api-auth-00112233445566778899aabbccddeeff"
read_only = false

[[server.listeners]]
ip = "0.0.0.0"
port = 443
proxy_protocol = false
announce = "203.0.113.5"

[censorship]
tls_domain = "www.example.com"
tls_domains = []
mask = true
tls_emulation = true
tls_front_dir = "/var/lib/telemt/tlsfront"
"""

MIRRORS_V4_V6_MSS = """\
include = "access/access.toml"
[general]
use_middle_proxy = true
[general.modes]
classic = false
secure = false
tls = true
[general.links]
show = []

[server]
port = 443
max_connections = 50000
proxy_protocol = false
proxy_protocol_header_timeout_ms = 500
proxy_protocol_trusted_cidrs = ["198.51.100.7/32", "2001:db8::1/128"]
client_mss = "1200"

[server.api]
enabled = true
listen = "0.0.0.0:9091"
whitelist = ["10.66.0.1/32", "127.0.0.1/32"]
auth_header = "fake-api-auth-00112233445566778899aabbccddeeff"
read_only = false

[[server.listeners]]
ip = "0.0.0.0"
port = 443
proxy_protocol = false
announce = "203.0.113.5"

[[server.listeners]]
ip = "0.0.0.0"
port = 8443
proxy_protocol = true

[censorship]
tls_domain = "www.example.com"
tls_domains = ["m2.example.org", "mirror.example.org"]
mask = true
tls_emulation = true
tls_front_dir = "/var/lib/telemt/tlsfront"
"""

MIRROR_V6_ONLY = """\
include = "access/access.toml"
[general]
use_middle_proxy = true
[general.modes]
classic = false
secure = false
tls = true
[general.links]
show = []

[server]
port = 443
max_connections = 50000
proxy_protocol = false
proxy_protocol_header_timeout_ms = 500
proxy_protocol_trusted_cidrs = ["2001:db8::1/128"]

[server.api]
enabled = true
listen = "0.0.0.0:9091"
whitelist = ["10.66.0.1/32", "127.0.0.1/32"]
auth_header = "fake-api-auth-00112233445566778899aabbccddeeff"
read_only = false

[[server.listeners]]
ip = "0.0.0.0"
port = 443
proxy_protocol = false
announce = "203.0.113.5"

[[server.listeners]]
ip = "0.0.0.0"
port = 8443
proxy_protocol = true

[censorship]
tls_domain = "www.example.com"
tls_domains = ["m2.example.org"]
mask = true
tls_emulation = true
tls_front_dir = "/var/lib/telemt/tlsfront"
"""

MSS_NO_MIRROR = """\
include = "access/access.toml"
[general]
use_middle_proxy = true
[general.modes]
classic = false
secure = false
tls = true
[general.links]
show = []

[server]
port = 443
max_connections = 50000
proxy_protocol = false
proxy_protocol_header_timeout_ms = 500
proxy_protocol_trusted_cidrs = []
client_mss = "1360"

[server.api]
enabled = true
listen = "0.0.0.0:9091"
whitelist = ["10.66.0.1/32", "127.0.0.1/32"]
auth_header = "fake-api-auth-00112233445566778899aabbccddeeff"
read_only = false

[[server.listeners]]
ip = "0.0.0.0"
port = 443
proxy_protocol = false
announce = "203.0.113.5"

[censorship]
tls_domain = "www.example.com"
tls_domains = []
mask = true
tls_emulation = true
tls_front_dir = "/var/lib/telemt/tlsfront"
"""


CASES = {
    "plain": (FakeNode(), [], PLAIN),
    "mirrors_v4_v6_mss": (
        FakeNode(client_mss="1200"),
        [FakeMirror(), FakeMirror("2001:db8::1", "m2.example.org")],
        MIRRORS_V4_V6_MSS,
    ),
    "mirror_v6_only": (
        FakeNode(),
        [FakeMirror("2001:db8::1", "m2.example.org")],
        MIRROR_V6_ONLY,
    ),
    "mss_no_mirror": (FakeNode(client_mss="1360"), [], MSS_NO_MIRROR),
}


@pytest.mark.parametrize("case", sorted(CASES))
def test_golden(case: str) -> None:
    node, mirrors, golden = CASES[case]
    assert render_node_config(node, mirrors, HUB, API_AUTH).root_toml == golden


def test_the_goldens_themselves_obey_the_rules() -> None:
    for golden in (PLAIN, MIRRORS_V4_V6_MSS, MIRROR_V6_ONLY, MSS_NO_MIRROR):
        assert golden.startswith('include = "access/access.toml"\n[general]\n')
        assert "#" not in golden
        assert golden.endswith('tls_front_dir = "/var/lib/telemt/tlsfront"\n')
