"""How the rollback script decides what "healthy" means for the OLD config (generation time)."""

# ruff: noqa: S104 - 0.0.0.0 is test data here (what a listen address looks like), not a bind

from __future__ import annotations

import pytest

from mtpanel.cutover.script import _legacy_api_probe, _legacy_listeners


def api(body: str) -> str:
    return f"[server]\nport = 443\n\n[server.api]\n{body}\n"


@pytest.mark.parametrize(
    ("body", "host", "port", "full"),
    [
        # the node-c shape: the panel only, the node's own address is not in it
        (
            'enabled = true\nlisten = "10.99.4.1:9091"\nwhitelist = ["10.99.4.221/32"]',
            "10.99.4.1",
            9091,
            False,
        ),
        # the node's own address is listed (exactly, or by a network)
        (
            'listen = "10.99.4.1:9091"\nwhitelist = ["10.99.4.221/32", "10.99.4.1/32"]',
            "10.99.4.1",
            9091,
            True,
        ),
        ('listen = "10.99.4.1:9091"\nwhitelist = ["10.99.4.0/24"]', "10.99.4.1", 9091, True),
        # wildcard and loopback listens are probed on 127.0.0.1
        ('listen = "0.0.0.0:9091"\nwhitelist = ["10.99.4.221/32"]', "127.0.0.1", 9091, False),
        ('listen = "0.0.0.0:9091"\nwhitelist = ["127.0.0.1/32"]', "127.0.0.1", 9091, True),
        ('listen = "127.0.0.1:9191"\nwhitelist = ["127.0.0.0/8"]', "127.0.0.1", 9191, True),
        ('listen = "[::]:9091"\nwhitelist = ["127.0.0.1/32"]', "127.0.0.1", 9091, True),
        # no whitelist key: telemt's default is 127.0.0.0/8
        ('listen = "127.0.0.1:9091"', "127.0.0.1", 9091, True),
        ('listen = "10.99.4.1:9091"', "10.99.4.1", 9091, False),
        # unreadable whitelists never allow
        ('listen = "127.0.0.1:9091"\nwhitelist = []', "127.0.0.1", 9091, False),
        ('listen = "127.0.0.1:9091"\nwhitelist = "127.0.0.1/32"', "127.0.0.1", 9091, False),
        (
            'listen = "127.0.0.1:9091"\nwhitelist = ["nonsense", 5, "::1/128"]',
            "127.0.0.1",
            9091,
            False,
        ),
        # a missing or odd listen falls back to loopback and the registered port
        ("enabled = true", "127.0.0.1", 9090, True),
        ('listen = "not-an-address"', "127.0.0.1", 9090, True),
        ('listen = "example.org:9091"', "127.0.0.1", 9090, True),
        ('listen = "10.99.4.1:99999"', "127.0.0.1", 9090, True),
    ],
)
def test_the_probe_knows_whether_the_old_whitelist_lets_the_node_in(
    body: str, host: str, port: int, full: bool
) -> None:
    probe = _legacy_api_probe(api(body), 9090)
    assert (probe.kind, probe.host, probe.port, probe.whitelisted) == ("http", host, port, full)


def test_the_probe_remembers_the_listen_host_for_ss() -> None:
    assert _legacy_api_probe(api('listen = "0.0.0.0:9091"'), 9090).listen_host == "0.0.0.0"
    assert _legacy_api_probe(api('listen = "[::]:9091"'), 9090).listen_host == "[::]"
    assert _legacy_api_probe(api('listen = "10.99.4.1:9091"'), 9090).listen_host == "10.99.4.1"


@pytest.mark.parametrize(
    "text",
    ["[server]\nport = 443\n", api("enabled = false"), "this is not toml ["],
)
def test_no_api_means_the_unit_check(text: str) -> None:
    assert _legacy_api_probe(text, 9090).kind == "unit"


def test_the_admin_api_alias_is_read_too() -> None:
    text = '[server.admin_api]\nlisten = "10.99.4.1:9091"\nwhitelist = ["10.99.4.221/32"]\n'
    probe = _legacy_api_probe(text, 9090)
    assert (probe.kind, probe.host, probe.whitelisted) == ("http", "10.99.4.1", False)


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        # no listeners: the implicit one on 0.0.0.0:<server.port>, default port 443
        ("[server]\nport = 8443\n", [("0.0.0.0", 8443)]),
        ("[general]\nx = 1\n", [("0.0.0.0", 443)]),
        ('[server]\nlisten_addr_ipv4 = "203.0.113.5"\n', [("203.0.113.5", 443)]),
        (
            '[server]\nport = 443\nlisten_addr_ipv6 = "::"\n',
            [("0.0.0.0", 443), ("[::]", 443)],
        ),
        # explicit entries replace the implicit ones; a port may come from server.port
        (
            '[server]\nport = 443\n[[server.listeners]]\nip = "0.0.0.0"\n'
            '[[server.listeners]]\nip = "10.99.4.1"\nport = 7443\n'
            '[[server.listeners]]\nip = "2001:db8::1"\nport = 443\n',
            [("0.0.0.0", 443), ("10.99.4.1", 7443), ("[2001:db8::1]", 443)],
        ),
        # duplicates and unusable entries are dropped
        (
            '[[server.listeners]]\nip = "0.0.0.0"\nport = 443\n'
            '[[server.listeners]]\nip = "0.0.0.0"\nport = 443\n'
            '[[server.listeners]]\nip = "not-an-ip"\nport = 1\n'
            '[[server.listeners]]\nip = "1.2.3.4"\nport = 70000\n',
            [("0.0.0.0", 443)],
        ),
        ("not toml [", [("0.0.0.0", 443)]),  # the cutover refuses such a file earlier
    ],
)
def test_the_old_mtproto_listeners(text: str, expected: list[tuple[str, int]]) -> None:
    assert _legacy_listeners(text) == expected
