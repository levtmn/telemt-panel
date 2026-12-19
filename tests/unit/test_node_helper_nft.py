"""The helper's nft renderer is a copy of the shadow renderer: same output for the same input."""

# ruff: noqa: PT018, PT011, PT017, S104, S603, S607, E501, SIM102, RUF005, C420, RUF100

from __future__ import annotations

import ipaddress

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from mtpanel.shadow.script import render_nft_conf as shadow_render
from tests.integration.node_helper.support import load_helper

helper = load_helper()

ipv4 = st.ip_addresses(v=4).filter(lambda a: not (a.is_unspecified or a.is_multicast))
ipv6 = st.ip_addresses(v=6).filter(lambda a: not (a.is_unspecified or a.is_multicast))
ports = st.integers(min_value=1, max_value=65535)
ifaces = st.from_regex(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}", fullmatch=True)


def _both(hub: str, api: int, ips: list[str], mirror: int, iface: str) -> tuple[str, str]:
    mine = helper.render_nft_conf(
        hub_awg_ip=hub, api_port=api, mirror_ips=ips, mirror_port=mirror, awg_iface=iface
    )
    theirs = shadow_render(
        hub_awg_ip=hub,
        api_port=api,
        mirror_cidrs=[f"{ip}/{ipaddress.ip_address(ip).max_prefixlen}" for ip in ips],
        mirror_port=mirror,
        awg_iface=iface,
    )
    return mine, theirs


@pytest.mark.parametrize(
    ("ips", "label"),
    [
        ([], "no mirrors"),
        (["203.0.113.5"], "one v4"),
        (["203.0.113.5", "198.51.100.7"], "two v4"),
        (["2001:db8::1"], "one v6"),
        (["203.0.113.5", "2001:db8::1", "2001:db8::2"], "mixed"),
    ],
)
def test_renderers_agree_on_fixed_cases(ips: list[str], label: str) -> None:
    mine, theirs = _both("10.66.0.1", 9091, ips, 8443, "awg0")
    assert mine == theirs, label


@settings(derandomize=True, max_examples=300, deadline=None)
@given(
    hub=ipv4,
    api=ports,
    v4=st.lists(ipv4, max_size=5),
    v6=st.lists(ipv6, max_size=5),
    mirror=ports,
    iface=ifaces,
)
def test_renderers_agree_on_random_inputs(
    hub: ipaddress.IPv4Address,
    api: int,
    v4: list[ipaddress.IPv4Address],
    v6: list[ipaddress.IPv6Address],
    mirror: int,
    iface: str,
) -> None:
    ips = [str(a) for a in (*v4, *v6)]
    mine, theirs = _both(str(hub), api, ips, mirror, iface)
    assert mine == theirs


def test_design_1_4_rules_are_present() -> None:
    text = helper.render_nft_conf(
        hub_awg_ip="10.66.0.1", api_port=9091, mirror_ips=["203.0.113.5"], mirror_port=8443
    )
    assert text.splitlines()[3:5] == ["table inet mtpanel {}", "flush table inet mtpanel"]
    assert 'tcp dport 9091 iifname != { "lo", "awg0" } drop' in text
    assert 'tcp dport 9091 iifname "awg0" ip saddr != 10.66.0.1 drop' in text
    assert "tcp dport 8443 ip saddr != { 203.0.113.5 } drop" in text
    # never SSH or the AWG udp port
    assert "dport 22" not in text


def test_no_mirror_rules_without_mirrors() -> None:
    text = helper.render_nft_conf(
        hub_awg_ip="10.66.0.1", api_port=9091, mirror_ips=[], mirror_port=8443
    )
    assert "8443" not in text


@pytest.mark.parametrize("api", [0, 65536, -1, True, "9091"])
def test_bad_ports_raise(api: object) -> None:
    with pytest.raises(ValueError):
        helper.render_nft_conf(
            hub_awg_ip="10.66.0.1", api_port=api, mirror_ips=[], mirror_port=8443
        )


@pytest.mark.parametrize("iface", ["", "a" * 16, "bad iface", "a;b", "-x", "a\nb"])
def test_bad_interface_names_raise(iface: str) -> None:
    with pytest.raises(ValueError):
        helper.render_nft_conf(
            hub_awg_ip="10.66.0.1", api_port=9091, mirror_ips=[], mirror_port=8443, awg_iface=iface
        )


@pytest.mark.parametrize("hub", ["", "::1", "10.66.0.256", "abc", "10.66.0.1; drop"])
def test_bad_hub_ip_raises(hub: str) -> None:
    with pytest.raises(ValueError):
        helper.render_nft_conf(hub_awg_ip=hub, api_port=9091, mirror_ips=[], mirror_port=8443)
