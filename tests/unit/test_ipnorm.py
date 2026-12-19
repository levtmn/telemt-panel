"""IP normalisation, device keys and mirror/probe exclusion (design 6.2)."""

from __future__ import annotations

import ipaddress

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from mtpanel.domain.ipnorm import (
    ClassifiedIps,
    check_prefixes,
    classify_ips,
    excluded_seen,
    filter_excluded,
    ip_key,
    normalize_excluded,
    normalize_ip,
)

# --- normalize_ip ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("203.0.113.7", "203.0.113.7"),
        ("0.0.0.0", "0.0.0.0"),  # noqa: S104
        ("255.255.255.255", "255.255.255.255"),
        # IPv4-mapped IPv6 in every spelling becomes IPv4.
        ("::ffff:203.0.113.7", "203.0.113.7"),
        ("::FFFF:203.0.113.7", "203.0.113.7"),
        ("::ffff:cb00:7107", "203.0.113.7"),
        ("0:0:0:0:0:ffff:203.0.113.7", "203.0.113.7"),
        ("0000:0000:0000:0000:0000:ffff:cb00:7107", "203.0.113.7"),
        # IPv6 is canonical: compressed, lowercase.
        ("2001:DB8:0:0:0:0:0:1", "2001:db8::1"),
        ("2001:0db8::0001", "2001:db8::1"),
        ("::1", "::1"),
        ("::", "::"),
        # IPv4-compatible and NAT64 are not IPv4-mapped: they stay IPv6.
        ("::203.0.113.7", "::cb00:7107"),
        ("64:ff9b::203.0.113.7", "64:ff9b::cb00:7107"),
        # Almost mapped: ffff in the wrong place or a different prefix.
        ("::fffe:203.0.113.7", "::fffe:cb00:7107"),
        ("1::ffff:203.0.113.7", "1::ffff:cb00:7107"),
        # A zone id is dropped, whitespace is ignored.
        ("fe80::1%eth0", "fe80::1"),
        ("  203.0.113.7  ", "203.0.113.7"),
        ("\t2001:db8::1\n", "2001:db8::1"),
    ],
)
def test_normalize_ip_valid(raw: str, expected: str) -> None:
    assert normalize_ip(raw) == expected


@pytest.mark.parametrize(
    "raw",
    [
        "",
        "   ",
        "not an ip",
        "203.0.113",
        "203.0.113.7.1",
        "256.0.0.1",
        "203.0.113.7:443",  # with a port
        "[2001:db8::1]",  # bracketed
        "[2001:db8::1]:443",
        "203.0.113.0/24",  # a network, not an address
        "2001:db8::/64",
        "01.2.3.4",  # leading zero is ambiguous (octal)
        "1.2.3.-4",
        "２０３.0.113.7",  # full-width digits
        "203.0.113.7\x00",
        "203.0.113.7;rm",
        "::ffff:203.0.113.7:443",
        "2001:db8::1::2",
        "fe80::1%",  # empty zone id
        "g::1",
        "0x7f.0.0.1",
        "3405803783",  # an integer spelled as text
        "1" * 100,  # overlong
        "a" * 200,
    ],
)
def test_normalize_ip_invalid_is_none(raw: str) -> None:
    assert normalize_ip(raw) is None


@pytest.mark.parametrize("raw", [None, 12345, b"203.0.113.7", ["1.2.3.4"], 3.5])
def test_normalize_ip_non_string_is_none_not_an_exception(raw: object) -> None:
    assert normalize_ip(raw) is None  # type: ignore[arg-type]


def test_the_length_limit_is_80_characters() -> None:
    at_limit = "fe80::1%" + "a" * 72  # a zone id may be long; the text is exactly 80 characters
    assert len(at_limit) == 80
    assert normalize_ip(at_limit) == "fe80::1"
    assert normalize_ip(at_limit + "a") is None
    assert normalize_ip("  " + at_limit + "  ") == "fe80::1"  # the limit applies after stripping


def test_normalize_ip_accepts_the_longest_real_text() -> None:
    longest = "ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255"  # 45 characters
    assert len(longest) == 45
    assert normalize_ip(longest) == "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"


@settings(derandomize=True, max_examples=200)
@given(st.ip_addresses(v=4) | st.ip_addresses(v=6))
def test_normalize_ip_is_idempotent_and_canonical(addr: ipaddress.IPv4Address) -> None:
    once = normalize_ip(str(addr))
    assert once is not None
    assert normalize_ip(once) == once
    assert ipaddress.ip_address(once).version == (
        4 if addr.version == 4 or addr.ipv4_mapped is not None else 6  # type: ignore[union-attr]
    )


@settings(derandomize=True, max_examples=200)
@given(st.ip_addresses(v=4))
def test_mapped_spelling_normalises_to_the_plain_ipv4(addr: ipaddress.IPv4Address) -> None:
    assert normalize_ip(f"::ffff:{addr}") == str(addr)
    assert normalize_ip(str(ipaddress.IPv6Address(f"::ffff:{addr}"))) == str(addr)


# --- ip_key ---------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("ip", "v4", "v6", "expected"),
    [
        # defaults: IPv4 /32 is the plain address, IPv6 /64 is a network
        ("203.0.113.7", 32, 64, "203.0.113.7"),
        ("2001:db8:0:1:aaaa:bbbb:cccc:dddd", 32, 64, "2001:db8:0:1::/64"),
        ("2001:db8:0:1::", 32, 64, "2001:db8:0:1::/64"),
        # the /64 boundary: the last address of the network and the first of the next
        ("2001:db8:0:1:ffff:ffff:ffff:ffff", 32, 64, "2001:db8:0:1::/64"),
        ("2001:db8:0:2::", 32, 64, "2001:db8:0:2::/64"),
        # IPv4-mapped IPv6 follows the IPv4 rule
        ("::ffff:203.0.113.7", 32, 64, "203.0.113.7"),
        ("::ffff:203.0.113.77", 24, 64, "203.0.113.0/24"),
        # other prefixes
        ("203.0.113.77", 24, 64, "203.0.113.0/24"),
        ("203.0.113.77", 31, 64, "203.0.113.76/31"),
        ("203.0.113.77", 1, 64, "128.0.0.0/1"),
        ("2001:db8:0:1:aaaa::1", 32, 48, "2001:db8::/48"),
        ("2001:db8:0:1:aaaa::1", 32, 56, "2001:db8::/56"),
        ("2001:db8:0:1:aaaa::1", 32, 128, "2001:db8:0:1:aaaa::1"),
        ("2001:db8::1", 32, 1, "::/1"),
        # a zone id never reaches the key
        ("fe80::1%eth0", 32, 64, "fe80::/64"),
    ],
)
def test_ip_key_table(ip: str, v4: int, v6: int, expected: str) -> None:
    assert ip_key(ip, v4, v6) == expected


def test_ip_key_defaults_are_32_and_64() -> None:
    assert ip_key("203.0.113.7") == "203.0.113.7"
    assert ip_key("2001:db8:0:1::7") == "2001:db8:0:1::/64"


def test_ipv6_privacy_addresses_of_one_prefix_share_a_key() -> None:
    first = ip_key("2001:db8:0:1:1111:2222:3333:4444")
    second = ip_key("2001:db8:0:1:aaaa:bbbb:cccc:dddd")
    other = ip_key("2001:db8:0:2:1111:2222:3333:4444")
    assert first == second
    assert first != other


@pytest.mark.parametrize("bad", ["", "nope", "203.0.113.7:1", "203.0.113.0/24", "[::1]"])
def test_ip_key_rejects_non_addresses(bad: str) -> None:
    with pytest.raises(ValueError, match="not an IP address"):
        ip_key(bad)


@pytest.mark.parametrize(
    ("v4", "v6"),
    [(0, 64), (33, 64), (-1, 64), (32, 0), (32, 129), (32, -5), (True, 64), (32, True)],
)
def test_ip_key_rejects_bad_prefixes(v4: int, v6: int) -> None:
    with pytest.raises(ValueError, match="prefix"):
        ip_key("203.0.113.7", v4, v6)


@pytest.mark.parametrize(("v4", "v6"), [(1, 1), (32, 128), (24, 56)])
def test_prefix_bounds_are_inclusive(v4: int, v6: int) -> None:
    check_prefixes(v4, v6)
    assert ip_key("203.0.113.7", v4, v6)


@pytest.mark.parametrize("bad", ["24", 24.0, None])
def test_prefix_type_is_checked(bad: object) -> None:
    with pytest.raises(ValueError, match="prefix"):
        check_prefixes(bad, 64)  # type: ignore[arg-type]


@settings(derandomize=True, max_examples=300)
@given(
    st.ip_addresses(v=4) | st.ip_addresses(v=6),
    st.integers(min_value=1, max_value=32),
    st.integers(min_value=1, max_value=128),
)
def test_ip_key_always_contains_its_address(addr: ipaddress.IPv4Address, v4: int, v6: int) -> None:
    key = ip_key(str(addr), v4, v6)
    network = ipaddress.ip_network(key)
    normalised = ipaddress.ip_address(normalize_ip(str(addr)) or "")
    assert normalised in network
    expected_prefix = v4 if normalised.version == 4 else v6
    assert network.prefixlen == expected_prefix
    # every other address of that network has the same key
    assert ip_key(str(network[0]), v4, v6) == key
    assert ip_key(str(network[-1]), v4, v6) == key


# --- exclusion: mirrors and probes ----------------------------------------------------------


def test_normalize_excluded_normalises_and_dedups() -> None:
    result = normalize_excluded(["10.0.0.1", "::ffff:10.0.0.1", " 2001:DB8::1 ", "10.0.0.2"])
    assert result == frozenset({"10.0.0.1", "10.0.0.2", "2001:db8::1"})
    assert normalize_excluded([]) == frozenset()


@pytest.mark.parametrize("bad", ["", "mirror", "10.0.0.1/32", "10.0.0.1:8443"])
def test_normalize_excluded_refuses_a_non_address(bad: str) -> None:
    with pytest.raises(ValueError, match="excluded entry is not an IP address"):
        normalize_excluded(["10.0.0.1", bad])


def test_filter_excluded_keeps_order_dedups_and_drops_invalid() -> None:
    excluded = normalize_excluded(["198.51.100.9", "2001:db8::9"])
    ips = [
        "203.0.113.2",
        "198.51.100.9",
        "::ffff:203.0.113.2",  # same address, other spelling
        "garbage",
        "203.0.113.1",
        "::ffff:198.51.100.9",  # mapped mirror address
        "2001:db8::9",
        "2001:db8::10",
    ]
    assert filter_excluded(ips, excluded) == ("203.0.113.2", "203.0.113.1", "2001:db8::10")


def test_filter_excluded_with_nothing_excluded() -> None:
    assert filter_excluded(["203.0.113.2", "x", "203.0.113.2"], frozenset()) == ("203.0.113.2",)
    assert filter_excluded([], frozenset({"10.0.0.1"})) == ()


def test_excluded_seen_reports_only_excluded_addresses_that_appeared() -> None:
    excluded = normalize_excluded(["198.51.100.9", "198.51.100.10", "2001:db8::9"])
    assert excluded_seen(["203.0.113.1", "198.51.100.9"], excluded) == {"198.51.100.9"}
    assert excluded_seen(["::ffff:198.51.100.10", "2001:DB8::9", "x"], excluded) == {
        "198.51.100.10",
        "2001:db8::9",
    }
    assert excluded_seen(["203.0.113.1"], excluded) == frozenset()
    assert excluded_seen([], excluded) == frozenset()
    assert excluded_seen(["198.51.100.9"], frozenset()) == frozenset()


# --- classify_ips ---------------------------------------------------------------------------


def test_classify_ips_sorts_everything_in_one_pass() -> None:
    excluded = normalize_excluded(["198.51.100.9"])
    out = classify_ips(
        [
            "203.0.113.1",
            "::ffff:203.0.113.1",  # duplicate through another spelling
            "2001:db8:0:1::5",
            "2001:db8:0:1:aaaa::9",  # same /64: one key, two addresses
            "198.51.100.9",  # the mirror
            "junk",
            "",
        ],
        excluded=excluded,
    )
    assert out.ip_to_key == {
        "203.0.113.1": "203.0.113.1",
        "2001:db8:0:1::5": "2001:db8:0:1::/64",
        "2001:db8:0:1:aaaa::9": "2001:db8:0:1::/64",
    }
    assert out.keys == frozenset({"203.0.113.1", "2001:db8:0:1::/64"})
    assert out.excluded_seen == {"198.51.100.9"}
    assert out.invalid == 2


def test_classify_ips_excluded_address_is_not_a_device() -> None:
    excluded = normalize_excluded(["198.51.100.9"])
    out = classify_ips(["198.51.100.9", "::ffff:198.51.100.9"], excluded=excluded)
    assert out.ip_to_key == {}
    assert out.keys == frozenset()
    assert out.excluded_seen == {"198.51.100.9"}
    assert out.invalid == 0


def test_classify_ips_uses_the_prefix_settings() -> None:
    out = classify_ips(
        ["203.0.113.5", "203.0.113.200", "2001:db8:0:1::1", "2001:db8:0:2::1"],
        ipv4_prefix=24,
        ipv6_prefix=48,
    )
    assert out.keys == frozenset({"203.0.113.0/24", "2001:db8::/48"})
    assert len(out.ip_to_key) == 4


def test_classify_ips_empty_and_bad_prefix() -> None:
    assert classify_ips([]) == ClassifiedIps({}, frozenset(), 0)
    with pytest.raises(ValueError, match="ipv4_prefix"):
        classify_ips(["203.0.113.1"], ipv4_prefix=0)
    with pytest.raises(ValueError, match="ipv6_prefix"):
        classify_ips(["203.0.113.1"], ipv6_prefix=129)


def test_classify_ips_accepts_any_iterable() -> None:
    out = classify_ips(iter(["203.0.113.1", "203.0.113.2"]))
    assert out.keys == {"203.0.113.1", "203.0.113.2"}
