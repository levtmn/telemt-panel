"""``patch_telemt_toml`` with mirrors: the PROXY listener and the trusted CIDRs (12.2, 1.5)."""

# ruff: noqa: S104

from __future__ import annotations

from typing import Any

import pytest

from mtpanel.shadow.patch import ShadowPatchError
from tests.unit.test_shadow_support import LEGACY, MIRROR, SECRET, load, patch

TAIL = f'\n[access.users]\nalice = "{SECRET}"\n'


def server_of(text: str) -> dict[str, Any]:
    server: dict[str, Any] = load(text)["server"]
    return server


def test_no_listeners_gets_a_direct_listener_next_to_the_mirror_one() -> None:
    r = patch(LEGACY, (MIRROR,))
    server = server_of(r.new_text)
    assert server["listeners"] == [
        {"ip": "0.0.0.0", "port": 443, "proxy_protocol": False},
        {"ip": "0.0.0.0", "port": 8443, "proxy_protocol": True},
    ]
    assert server["proxy_protocol_trusted_cidrs"] == [f"{MIRROR}/32"]
    assert any("had no [[server.listeners]]" in w and "IPv6" in w for w in r.warnings)
    assert r.new_text.endswith(
        "# mtpanel shadow mode: added by `mtpanel shadow script`\n"
        '[[server.listeners]]\nip = "0.0.0.0"\nport = 443\nproxy_protocol = false\n\n'
        '[[server.listeners]]\nip = "0.0.0.0"\nport = 8443\nproxy_protocol = true\n'
    )


def test_trusted_cidrs_land_in_the_existing_server_table() -> None:
    r = patch(LEGACY, (MIRROR,))
    assert 'port = 443\nproxy_protocol_trusted_cidrs = ["203.0.113.7/32"]\n' in r.new_text


def test_server_table_is_created_when_missing() -> None:
    r = patch("[general]\nx = 1\n[server.api]\nenabled = true\n", (MIRROR,))
    assert server_of(r.new_text)["proxy_protocol_trusted_cidrs"] == [f"{MIRROR}/32"]
    assert "\n[server]\nproxy_protocol_trusted_cidrs" in r.new_text
    assert server_of(r.new_text)["api"]["enabled"] is True


def test_direct_port_and_ip_follow_the_server_table() -> None:
    text = (
        '[server]\nport = 8080\nlisten_addr_ipv4 = "192.0.2.5"\nlisten_addr_ipv6 = "2001:db8::5"\n'
    )
    server = server_of(patch(text, (MIRROR,)).new_text)
    assert server["listeners"][:2] == [
        {"ip": "192.0.2.5", "port": 8080, "proxy_protocol": False},
        {"ip": "2001:db8::5", "port": 8080, "proxy_protocol": False},
    ]
    assert server["listeners"][2]["port"] == 8443


def test_default_direct_port_is_443() -> None:
    server = server_of(patch("[general]\nx = 1\n", (MIRROR,)).new_text)
    assert server["listeners"][0] == {"ip": "0.0.0.0", "port": 443, "proxy_protocol": False}


def test_mirror_port_equal_to_the_direct_port_without_listeners_is_refused() -> None:
    with pytest.raises(ShadowPatchError, match=r"equals server\.port"):
        patch(LEGACY, (MIRROR,), port=443)


@pytest.mark.parametrize(
    "bad", ["listen_addr_ipv4 = 5", 'listen_addr_ipv4 = "nope"', 'listen_addr_ipv6 = "nope"']
)
def test_bad_listen_addresses_are_refused(bad: str) -> None:
    with pytest.raises(ShadowPatchError, match="listen_addr"):
        patch(f"[server]\nport = 443\n{bad}\n", (MIRROR,))


def test_existing_listeners_get_only_the_mirror_listener_after_the_last_one() -> None:
    text = (
        '[server]\nport = 443\n\n[[server.listeners]]\nip = "0.0.0.0"\nport = 443\n'
        '# the second\n[[server.listeners]]\nip = "::"\nport = 443\n\n[censorship]\nx = 1\n'
    )
    r = patch(text, (MIRROR,))
    listeners = server_of(r.new_text)["listeners"]
    assert [li["port"] for li in listeners] == [443, 443, 8443]
    assert listeners[2] == {"ip": "0.0.0.0", "port": 8443, "proxy_protocol": True}
    assert (
        'ip = "::"\nport = 443\n\n[[server.listeners]]\nip = "0.0.0.0"\nport = 8443\n' in r.new_text
    )
    assert "# the second\n" in r.new_text
    assert not any("had no [[server.listeners]]" in w for w in r.warnings)


def test_mirror_listener_goes_after_a_sub_table_of_the_last_listener() -> None:
    text = (
        '[[server.listeners]]\nip = "0.0.0.0"\nport = 443\n\n'
        "[server.listeners.extra]\nx = 1\n\n[censorship]\ny = 1\n"
    )
    r = patch(text, (MIRROR,))
    assert server_of(r.new_text)["listeners"][0]["extra"] == {"x": 1}
    assert server_of(r.new_text)["listeners"][1]["port"] == 8443


def test_existing_correct_mirror_listener_is_kept() -> None:
    text = (
        '[server]\nproxy_protocol_trusted_cidrs = ["203.0.113.7/32"]\n'
        '[[server.listeners]]\nip = "0.0.0.0"\nport = 443\n'
        '[[server.listeners]]\nip = "0.0.0.0"\nport = 8443\nproxy_protocol = true\n'
    )
    r = patch(text, (MIRROR,))
    assert not any(c.startswith("server.listeners") for c in r.changes)
    assert not any(c.startswith("server.proxy_protocol_trusted_cidrs") for c in r.changes)
    assert r.new_text.count("[[server.listeners]]") == 2


@pytest.mark.parametrize("pp", ["proxy_protocol = false\n", ""])
def test_a_direct_listener_on_the_mirror_port_is_refused(pp: str) -> None:
    text = f'[[server.listeners]]\nip = "0.0.0.0"\nport = 8443\n{pp}'
    with pytest.raises(ShadowPatchError, match="port 8443 exists without proxy_protocol = true"):
        patch(text, (MIRROR,))


def test_listener_without_port_inherits_server_port() -> None:
    text = '[server]\nport = 8443\n[[server.listeners]]\nip = "0.0.0.0"\n'
    with pytest.raises(ShadowPatchError, match="port 8443"):
        patch(text, (MIRROR,))


def test_global_proxy_protocol_counts_for_a_listener_without_its_own_setting() -> None:
    text = (
        "[server]\nport = 443\nproxy_protocol = true\n"
        '[[server.listeners]]\nip = "0.0.0.0"\nport = 8443\n'
    )
    r = patch(text, (MIRROR,))
    assert any("server.proxy_protocol is true" in w for w in r.warnings)
    assert server_of(r.new_text)["listeners"] == [{"ip": "0.0.0.0", "port": 8443}]


def test_a_listener_with_its_own_false_overrides_the_global_true() -> None:
    text = (
        "[server]\nproxy_protocol = true\n"
        '[[server.listeners]]\nip = "0.0.0.0"\nport = 8443\nproxy_protocol = false\n'
    )
    with pytest.raises(ShadowPatchError, match="without proxy_protocol"):
        patch(text, (MIRROR,))


@pytest.mark.parametrize(
    ("existing", "added"),
    [
        ('["198.51.100.9/32"]', ["203.0.113.7/32"]),
        ('["203.0.113.0/24"]', []),  # covers the mirror
        ('["203.0.113.7"]', []),  # a bare IP is a /32
        ("[]", ["203.0.113.7/32"]),
        ('["0.0.0.0/0"]', []),
        ('["2001:db8::/32"]', ["203.0.113.7/32"]),
    ],
)
def test_trusted_cidrs_are_a_union(existing: str, added: list[str]) -> None:
    text = f"[server]\nproxy_protocol_trusted_cidrs = {existing}\n"
    r = patch(text, (MIRROR,))
    before = server_of(text)["proxy_protocol_trusted_cidrs"]
    after = server_of(r.new_text)["proxy_protocol_trusted_cidrs"]
    assert after == before + added
    assert any("catch-all" in w for w in r.warnings) is (existing == '["0.0.0.0/0"]')


def test_trusted_cidrs_multiline_array_keeps_its_comments() -> None:
    text = '[server]\nproxy_protocol_trusted_cidrs = [\n  "198.51.100.9/32", # mirror A\n]\n'
    r = patch(text, (MIRROR, "2001:db8::7"))
    assert "# mirror A\n" in r.new_text
    assert server_of(r.new_text)["proxy_protocol_trusted_cidrs"] == [
        "198.51.100.9/32",
        "203.0.113.7/32",
        "2001:db8::7/128",
    ]


def test_mirror_ips_are_normalised_and_deduplicated() -> None:
    r = patch(LEGACY, (MIRROR, f" {MIRROR} ", f"::ffff:{MIRROR}", "2001:db8::1"))
    assert server_of(r.new_text)["proxy_protocol_trusted_cidrs"] == [
        f"{MIRROR}/32",
        "2001:db8::1/128",
    ]


def test_two_mirrors_make_two_cidrs() -> None:
    r = patch(LEGACY, (MIRROR, "198.51.100.1"))
    assert server_of(r.new_text)["proxy_protocol_trusted_cidrs"] == [
        f"{MIRROR}/32",
        "198.51.100.1/32",
    ]


def test_a_new_mirror_is_added_to_an_already_patched_file() -> None:
    first = patch(LEGACY, (MIRROR,))
    second = patch(first.new_text, (MIRROR, "198.51.100.1"))
    assert second.changes == ['server.proxy_protocol_trusted_cidrs: added "198.51.100.1/32"']
    assert server_of(second.new_text)["proxy_protocol_trusted_cidrs"] == [
        f"{MIRROR}/32",
        "198.51.100.1/32",
    ]
    assert patch(second.new_text, (MIRROR, "198.51.100.1")).changes == []


def test_a_mirror_that_left_is_never_removed() -> None:
    first = patch(LEGACY, (MIRROR, "198.51.100.1"))
    second = patch(first.new_text, (MIRROR,))
    assert second.changes == []
    assert second.new_text == first.new_text


def test_mirror_listener_on_a_custom_port() -> None:
    server = server_of(patch(LEGACY, (MIRROR,), port=9443).new_text)
    assert server["listeners"][-1] == {"ip": "0.0.0.0", "port": 9443, "proxy_protocol": True}


def test_server_proxy_protocol_must_be_boolean() -> None:
    with pytest.raises(ShadowPatchError, match=r"server\.proxy_protocol"):
        patch('[server]\nproxy_protocol = "yes"\n', (MIRROR,))


def test_listeners_must_be_an_array_of_tables() -> None:
    with pytest.raises(ShadowPatchError):
        patch("[server]\nlisteners = 5\n", (MIRROR,))


def test_ipv6_mirrors_are_covered_only_by_ipv6_networks() -> None:
    text = '[server]\nproxy_protocol_trusted_cidrs = ["2001:db8::/32"]\n'
    covered = patch(text, ("2001:db8::7",))
    assert not [c for c in covered.changes if "trusted_cidrs" in c]
    other = patch(text, ("2001:db9::7",))
    assert server_of(other.new_text)["proxy_protocol_trusted_cidrs"] == [
        "2001:db8::/32",
        "2001:db9::7/128",
    ]
    assert server_of(
        patch('[server]\nproxy_protocol_trusted_cidrs = ["::/0"]\n', (MIRROR,)).new_text
    )["proxy_protocol_trusted_cidrs"] == ["::/0", f"{MIRROR}/32"]


def test_listeners_written_as_a_plain_table_are_refused() -> None:
    with pytest.raises(ShadowPatchError, match="array of tables"):
        patch('[server.listeners]\nip = "0.0.0.0"\n', (MIRROR,))
