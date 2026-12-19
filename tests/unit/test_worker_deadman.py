"""The dead-man URL: validation (an SSRF surface), the host/fail helpers and the client defaults."""

from __future__ import annotations

import ipaddress

import httpx
import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from mtpanel.worker import deadman
from mtpanel.worker.deadman import (
    DeadmanUrlError,
    fail_url,
    is_public_ip,
    url_host,
    validate_deadman_url,
)

TOKEN = "6f1f1c2e-aaaa-bbbb-cccc-0123456789ab"

# ---------------------------------------------------------------------------------------------
# Accepted URLs and their canonical form
# ---------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("raw", "canonical"),
    [
        (f"https://hc-ping.com/{TOKEN}", f"https://hc-ping.com/{TOKEN}"),
        (f"https://hc-ping.com/{TOKEN}/", f"https://hc-ping.com/{TOKEN}/"),
        (f"HTTPS://Hc-Ping.COM/{TOKEN}", f"https://hc-ping.com/{TOKEN}"),
        (
            "https://hc.example.org:8443/ping/abc?create=1",
            "https://hc.example.org:8443/ping/abc?create=1",
        ),
        ("https://hc.example.org:443/x", "https://hc.example.org:443/x"),
        ("https://hc.example.org", "https://hc.example.org"),
        ("https://hc.example.org/?token=abc", "https://hc.example.org/?token=abc"),
        ("https://a.b.c.example.co.uk/x", "https://a.b.c.example.co.uk/x"),
        ("https://xn--80ak6aa92e.xn--p1ai/x", "https://xn--80ak6aa92e.xn--p1ai/x"),
        ("https://8.8.8.8/x", "https://8.8.8.8/x"),
        ("https://1.1.1.1:8443/x", "https://1.1.1.1:8443/x"),
        ("https://[2606:4700:4700::1111]/x", "https://[2606:4700:4700::1111]/x"),
        ("https://[2606:4700:4700::1111]:8443/x", "https://[2606:4700:4700::1111]:8443/x"),
        ("https://hc.example.org/a%20b", "https://hc.example.org/a%20b"),
        ("https://hc.example.org:65535/x", "https://hc.example.org:65535/x"),
        ("https://hc.example.org:1/x", "https://hc.example.org:1/x"),
    ],
)
def test_acceptable_urls_are_canonicalised(raw: str, canonical: str) -> None:
    assert validate_deadman_url(raw) == canonical


def test_the_longest_acceptable_url_is_2048_characters() -> None:
    base = "https://hc.example.org/"
    ok = base + "a" * (deadman.MAX_URL_CHARS - len(base))
    assert len(ok) == 2048
    assert validate_deadman_url(ok) == ok
    with pytest.raises(DeadmanUrlError, match="too long"):
        validate_deadman_url(ok + "a")


def test_label_and_host_length_boundaries() -> None:
    label63 = "a" * 63
    assert validate_deadman_url(f"https://{label63}.example.org/x").startswith("https://aaa")
    with pytest.raises(DeadmanUrlError):
        validate_deadman_url(f"https://{'a' * 64}.example.org/x")
    # 253 characters is the DNS limit for the whole name
    name253 = ".".join(["a" * 63, "b" * 63, "c" * 63, "d" * 57, "org"])
    assert len(name253) == 253
    assert validate_deadman_url(f"https://{name253}/x") == f"https://{name253}/x"
    name254 = name253.replace("d" * 57, "d" * 58)
    assert len(name254) == 254
    with pytest.raises(DeadmanUrlError, match="too long"):
        validate_deadman_url(f"https://{name254}/x")


# ---------------------------------------------------------------------------------------------
# Hostile URLs: every one must be refused, with a reason that never contains the input
# ---------------------------------------------------------------------------------------------

HOSTILE = [
    # scheme
    "http://hc-ping.com/abc",
    "HTTP://hc-ping.com/abc",
    "ftp://hc-ping.com/abc",
    "file:///etc/passwd",
    "gopher://hc-ping.com/_x",
    "javascript:alert(1)",
    "data:text/plain,hi",
    "//hc-ping.com/abc",
    "hc-ping.com/abc",
    "https:hc-ping.com/abc",
    "https:///abc",
    "",
    # credentials and parser confusion
    "https://user:pw@hc-ping.com/abc",
    "https://user@hc-ping.com/abc",
    "https://hc-ping.com@evil.example.org/abc",
    "https://hc-ping.com:443@evil.example.org/abc",
    "https://evil.example.org\\@hc-ping.com/abc",
    "https://hc.example.org/a\\b",
    "https://hc.example.org\\/abc",
    "https://hc-ping.com#@evil.example.org/abc",
    "https://hc-ping.com/abc#frag",
    # loopback and private IP literals
    "https://127.0.0.1/abc",
    "https://127.1.2.3:8443/abc",
    "https://10.0.0.5/abc",
    "https://10.66.0.2:9091/v1/users",
    "https://172.16.0.1/abc",
    "https://172.31.255.255/abc",
    "https://192.168.1.1/abc",
    "https://169.254.169.254/latest/meta-data/",
    "https://100.64.0.1/abc",
    "https://0.0.0.0/abc",
    "https://224.0.0.1/abc",
    "https://240.0.0.1/abc",
    "https://255.255.255.255/abc",
    "https://192.0.2.1/abc",
    "https://198.51.100.7/abc",
    "https://203.0.113.5/abc",
    "https://[::1]/abc",
    "https://[::]/abc",
    "https://[fe80::1]/abc",
    "https://[fc00::1]/abc",
    "https://[fd12:3456::1]/abc",
    "https://[::ffff:127.0.0.1]/abc",
    "https://[::ffff:10.0.0.1]/abc",
    "https://[::ffff:8.8.8.8]/abc",
    "https://[64:ff9b::7f00:1]/abc",
    "https://[2002:7f00:1::]/abc",
    "https://[2001:db8::1]/abc",
    "https://[ff02::1]/abc",
    "https://[fe80::1%25eth0]/abc",
    # numeric spellings of an address that inet_aton would accept
    "https://2130706433/abc",
    "https://0x7f000001/abc",
    "https://0x7f.0.0.1/abc",
    "https://127.1/abc",
    "https://0177.0.0.1/abc",
    "https://1.0x7f/abc",
    "https://017700000001/abc",
    # names that are not public services
    "https://localhost/abc",
    "https://LOCALHOST/abc",
    "https://localhost./abc",
    "https://hc-ping.com./abc",
    "https://foo.localhost/abc",
    "https://metadata.google.internal/computeMetadata/v1/",
    "https://hc.internal/abc",
    "https://printer.local/abc",
    "https://router.lan/abc",
    "https://nas.home/abc",
    "https://intranet/abc",
    "https://hc/abc",
    "https://hc.test/abc",
    "https://hc.example/abc",
    "https://hc.invalid/abc",
    "https://abcdefghijklmnop.onion/abc",
    "https://1.0.0.127.in-addr.arpa/abc",
    "https://hc.corp/abc",
    "https://hc.intranet/abc",
    "https://host.localdomain/abc",
    "https://example.xn-a/abc",
    "https://example.xnx--a/abc",
    "https://srv.private/abc",
    "https://srv.alt/abc",
    # malformed hosts, ports and characters
    "https://hc ping.com/abc",
    "https://hc-ping.com/a bc",
    "https://hc-ping.com/abc\n",
    "https://hc-ping.com/abc\r\nHost: evil",
    "https://hc-ping.com/\tabc",
    "https://hc-ping.com/\x00",
    "https://hc-ping.com/\x7f",
    "https://hc-ping.com/\x85",
    " https://hc-ping.com/abc",
    "https://hc-ping.com/abc ",
    "https://hc-ping.com:0/abc",
    "https://hc-ping.com:65536/abc",
    "https://hc-ping.com:99999/abc",
    "https://hc-ping.com:/abc",
    "https://hc-ping.com:abc/abc",
    "https://hc-ping.com:-1/abc",
    "https://-hc.example.org/abc",
    "https://hc-.example.org/abc",
    "https://hc..example.org/abc",
    "https://.example.org/abc",
    "https://hc_ping.example.org/abc",
    "https://%31%32%37.0.0.1/abc",
    "https://hc%2eexample.org/abc",
    "https://hc-ping.com%00.evil.example.org/abc",
    "https://exämple.org/abc",
    "https://пример.рф/abc",
    "https://hc.example.org/абв",
    "https:// hc.example.org/abc",
    "https://hc.example.org/abc ",
    "https://[::1/abc",
    "https://::1/abc",
    "https://hc.example.org:443:443/abc",
    "https://hc.exa$mple.org/abc",
    "https://hc.example.o1g/abc",
    "https://hc.example.123/abc",
    "https://example.a/abc",
]


@pytest.mark.parametrize("raw", HOSTILE)
def test_hostile_urls_are_refused_without_echoing_them(raw: str) -> None:
    with pytest.raises(DeadmanUrlError) as info:
        validate_deadman_url(raw)
    message = str(info.value)
    assert message
    assert raw.strip() not in message or raw.strip() == ""
    assert "hc-ping.com" not in message
    assert "127.0.0.1" not in message


def test_there_are_more_than_ten_hostile_samples() -> None:
    assert len(HOSTILE) >= 10
    assert len(set(HOSTILE)) == len(HOSTILE)


@pytest.mark.parametrize("raw", [None, 5, b"https://hc.example.org/x", ["https://hc.example.org"]])
def test_non_strings_are_refused(raw: object) -> None:
    with pytest.raises(DeadmanUrlError):
        validate_deadman_url(raw)


def test_a_too_long_url_is_refused_before_any_parsing() -> None:
    with pytest.raises(DeadmanUrlError, match="too long"):
        validate_deadman_url("https://hc.example.org/" + "a" * 3000)


@pytest.mark.parametrize(
    ("raw", "fragment"),
    [
        ("", "empty"),
        ("http://hc.example.org/x", "https"),
        ("https://u:p@hc.example.org/x", "credentials"),
        ("https://hc.example.org/x#y", "fragment"),
        ("https://hc.example.org/ x", "whitespace"),
        ("https://localhost/x", "two labels"),
        ("https://foo.internal/x", "reserved"),
        ("https://127.0.0.1/x", "public address"),
        ("https://hc.example.org:0/x", "port"),
        ("https://hc.example.org/" + "a" * 3000, "too long"),
        ("https://1.0x7f/x", "alphabetic"),
        ("https://hc..example.org/x", "valid DNS name"),
    ],
)
def test_each_rule_names_itself(raw: str, fragment: str) -> None:
    with pytest.raises(DeadmanUrlError, match=fragment):
        validate_deadman_url(raw)


# ---------------------------------------------------------------------------------------------
# is_public_ip
# ---------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "address",
    ["8.8.8.8", "1.1.1.1", "93.184.216.34", "2606:4700:4700::1111", "2a00:1450:4001::1"],
)
def test_public_addresses(address: str) -> None:
    assert is_public_ip(ipaddress.ip_address(address))


@pytest.mark.parametrize(
    "address",
    [
        "127.0.0.1",
        "127.255.255.254",
        "10.0.0.1",
        "172.16.0.1",
        "192.168.0.1",
        "169.254.169.254",
        "100.64.0.1",
        "0.0.0.0",  # noqa: S104 (an address under test)
        "224.0.0.1",
        "239.255.255.255",
        "240.0.0.1",
        "255.255.255.255",
        "192.0.2.1",
        "192.0.0.8",
        "198.18.0.1",
        "::1",
        "::",
        "fe80::1",
        "fc00::1",
        "ff02::1",
        "2001:db8::1",
        "::ffff:8.8.8.8",
        "::ffff:127.0.0.1",
        "64:ff9b::808:808",
        "64:ff9b:1::1",
        "2002:808:808::1",
        "2001:0:4136:e378:8000:63bf:3fff:fdd2",
    ],
)
def test_non_public_addresses(address: str) -> None:
    assert not is_public_ip(ipaddress.ip_address(address))


@settings(derandomize=True, max_examples=300)
@given(st.one_of(st.ip_addresses(v=4), st.ip_addresses(v=6)))
def test_nothing_the_stdlib_calls_non_global_is_ever_public(
    address: ipaddress.IPv4Address | ipaddress.IPv6Address,
) -> None:
    if is_public_ip(address):
        assert address.is_global
        assert not address.is_multicast


# The blocked ranges, spelled out here on purpose: the tests must not derive them from the module.
BLOCKED_V4 = [
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.0.0.0/24",
    "192.0.2.0/24",
    "192.88.99.0/24",
    "192.168.0.0/16",
    "198.18.0.0/15",
    "198.51.100.0/24",
    "203.0.113.0/24",
    "224.0.0.0/4",
    "240.0.0.0/4",
]
BLOCKED_V6 = ["2001::/23", "2001:db8::/32", "2002::/16", "3fff::/20"]
EMBEDDING_V6 = ["::ffff:0:0/96", "64:ff9b::/96", "64:ff9b:1::/48"]


def test_the_blocked_ranges_are_exactly_the_documented_ones() -> None:
    assert [str(n) for n in deadman._BLOCKED_V4_NETS] == BLOCKED_V4
    assert [str(n) for n in deadman._BLOCKED_V6_NETS] == BLOCKED_V6
    assert str(deadman._GLOBAL_UNICAST_V6) == "2000::/3"


@pytest.mark.parametrize("text", BLOCKED_V4 + BLOCKED_V6 + EMBEDDING_V6)
def test_every_blocked_range_is_blocked_at_both_ends_and_in_the_middle(text: str) -> None:
    net = ipaddress.ip_network(text)
    assert not is_public_ip(net[0])
    assert not is_public_ip(net[-1])
    assert not is_public_ip(net[net.num_addresses // 2])


@pytest.mark.parametrize(
    "address",
    [
        # just outside each blocked IPv4 range
        "1.0.0.0",
        "9.255.255.255",
        "11.0.0.0",
        "100.63.255.255",
        "100.128.0.0",
        "126.255.255.255",
        "128.0.0.0",
        "169.253.255.255",
        "169.255.0.0",
        "172.15.255.255",
        "172.32.0.0",
        "191.255.255.255",
        "192.0.1.0",
        "192.88.98.255",
        "192.88.100.0",
        "192.167.255.255",
        "192.169.0.0",
        "198.17.255.255",
        "198.20.0.0",
        "198.51.99.255",
        "198.51.101.0",
        "203.0.112.255",
        "203.0.114.0",
        "223.255.255.255",
        # IPv6: the edges of 2000::/3 and of the special ranges inside it
        "2000::1",
        "2001:200::1",
        "2001:db7:ffff::1",
        "2001:db9::1",
        "2003::1",
        "3fff:1000::1",
        "3fff:ffff::1",
        "3ffe::1",
    ],
)
def test_addresses_next_to_blocked_ranges_are_public(address: str) -> None:
    assert is_public_ip(ipaddress.ip_address(address))


@pytest.mark.parametrize(
    "address", ["1fff:ffff::1", "4000::1", "8000::1", "::2", "100::1", "fe00::1", "5f00::1"]
)
def test_ipv6_outside_global_unicast_is_refused(address: str) -> None:
    assert not is_public_ip(ipaddress.ip_address(address))


@settings(derandomize=True, max_examples=200)
@given(st.ip_addresses(v=4))
def test_any_ipv4_literal_is_accepted_only_when_public(address: ipaddress.IPv4Address) -> None:
    url = f"https://{address}/x"
    if is_public_ip(address):
        assert validate_deadman_url(url) == url
    else:
        with pytest.raises(DeadmanUrlError):
            validate_deadman_url(url)


@settings(derandomize=True, max_examples=100)
@given(st.ip_addresses(v=6))
def test_any_ipv6_literal_is_accepted_only_when_public(address: ipaddress.IPv6Address) -> None:
    url = f"https://[{address}]/x"
    if is_public_ip(address):
        assert validate_deadman_url(url) == url
    else:
        with pytest.raises(DeadmanUrlError):
            validate_deadman_url(url)


@settings(derandomize=True, max_examples=300)
@given(st.text(max_size=80))
def test_validation_never_raises_anything_but_deadman_url_error(raw: str) -> None:
    try:
        result = validate_deadman_url(raw)
    except DeadmanUrlError:
        return
    assert result.startswith("https://")
    assert result.isascii()
    assert not any(ch.isspace() or ord(ch) < 32 for ch in result)


# ---------------------------------------------------------------------------------------------
# url_host and fail_url
# ---------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("url", "host"),
    [
        (f"https://hc-ping.com/{TOKEN}", "hc-ping.com"),
        (f"https://hc.example.org:8443/{TOKEN}?x=1", "hc.example.org"),
        ("https://[2606:4700:4700::1111]:8443/x", "2606:4700:4700::1111"),
        ("https://8.8.8.8/x", "8.8.8.8"),
    ],
)
def test_url_host_is_the_host_only(url: str, host: str) -> None:
    result = url_host(url)
    assert result == host
    assert TOKEN not in result
    assert "/" not in result


def test_url_host_of_a_url_without_a_host_is_an_error() -> None:
    with pytest.raises(DeadmanUrlError):
        url_host("https:///x")


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        (f"https://hc-ping.com/{TOKEN}", f"https://hc-ping.com/{TOKEN}/fail"),
        (f"https://hc-ping.com/{TOKEN}/", f"https://hc-ping.com/{TOKEN}/fail"),
        (f"https://hc-ping.com/{TOKEN}///", f"https://hc-ping.com/{TOKEN}/fail"),
        (
            "https://hc.example.org:8443/ping/abc?create=1",
            "https://hc.example.org:8443/ping/abc/fail?create=1",
        ),
        ("https://hc.example.org", "https://hc.example.org/fail"),
        ("https://hc.example.org/", "https://hc.example.org/fail"),
        ("https://hc.example.org/?token=abc", "https://hc.example.org/fail?token=abc"),
    ],
)
def test_fail_url_appends_fail_to_the_path_and_keeps_the_query(url: str, expected: str) -> None:
    assert fail_url(url) == expected


def test_fail_url_of_a_validated_url_validates_again() -> None:
    url = validate_deadman_url(f"https://hc-ping.com/{TOKEN}?a=b")
    assert validate_deadman_url(fail_url(url)) == fail_url(url)


# ---------------------------------------------------------------------------------------------
# Client defaults and constants
# ---------------------------------------------------------------------------------------------


async def test_default_client_follows_no_redirects_and_times_out_after_ten_seconds() -> None:
    async with deadman.default_client_factory() as client:
        assert client.follow_redirects is False
        assert client.timeout == httpx.Timeout(10.0)
        assert client.trust_env is False


def test_constants_match_the_design() -> None:
    assert deadman.DEADMAN_PERIOD_S == 300  # design 9.5: every 5 minutes
    assert deadman.PING_TIMEOUT_S == 10.0
    assert deadman.DEADMAN_URL_KEY == "monitoring.deadman_url"
    assert deadman.LOOP_DEADMAN == "deadman"
    assert deadman.MAX_URL_CHARS == 2048
