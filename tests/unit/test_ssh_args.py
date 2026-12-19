"""Client-side argument validation: the same patterns as the node helper (design 10.2)."""

from __future__ import annotations

import ipaddress

import pytest

from mtpanel.ssh import args
from mtpanel.ssh.errors import InvalidArgument

SHA = "0123456789abcdef" * 4

BAD_TEXT = [
    "1.0;rm -rf /",
    "1.0.0\n",
    "\n1.0.0",
    "1.0.0\x00",
    "1.0.0 ",
    " 1.0.0",
    "\t1.0.0",
    "1.0.0\r\n",
    "１.０.０",  # fullwidth unicode digits
    "١.٠.٠",  # arabic-indic digits
    "1.0",
    "1.0.0.0",
    "1..0",
    "v1.0.0",
    "1.0.0-rc1",
    "-1.0.0",
    "",
    "$(id)",
    "`id`",
    "1.0.0|id",
    "1.0.0&&id",
    "1.0.0'",
    '1.0.0"',
]


@pytest.mark.parametrize("value", ["0.0.0", "1.2.3", "3.5.11", "10.20.30", "0" * 10 + ".1.2"])
def test_version_accepts_plain_triplets(value: str) -> None:
    assert args.check_version(value) == value


def test_version_length_limit_is_exactly_32() -> None:
    ok = "1." + "0" * 28 + ".1"  # 32 chars
    assert len(ok) == 32
    assert args.check_version(ok) == ok
    with pytest.raises(InvalidArgument):
        args.check_version("1." + "0" * 29 + ".1")


@pytest.mark.parametrize("value", BAD_TEXT)
def test_version_rejects_injection_and_whitespace(value: str) -> None:
    with pytest.raises(InvalidArgument):
        args.check_version(value)


@pytest.mark.parametrize("value", [None, 1, 1.0, b"1.0.0", ["1.0.0"], True])
def test_version_rejects_non_strings(value: object) -> None:
    with pytest.raises(InvalidArgument):
        args.check_version(value)


def test_invalid_argument_never_echoes_the_value() -> None:
    with pytest.raises(InvalidArgument) as info:
        args.check_version("1.0;rm -rf /")
    assert "rm" not in str(info.value)
    assert "1.0" not in str(info.value).replace("N.N.N", "")


@pytest.mark.parametrize(
    "value",
    [
        SHA,
        "0" * 64,
        "f" * 64,
    ],
)
def test_sha_accepts_lowercase_hex64(value: str) -> None:
    assert args.check_sha(value) == value


@pytest.mark.parametrize(
    "value",
    [
        SHA.upper(),
        SHA[:-1],
        SHA + "0",
        SHA + "\n",
        "\n" + SHA,
        " " + SHA,
        SHA + " ",
        SHA[:-1] + "g",
        SHA[:-1] + "٣",
        SHA[:-1] + "\x00",
        SHA[:32] + ";" + SHA[33:],
        "",
        None,
        123,
        SHA.encode(),
    ],
)
def test_sha_rejects_everything_else(value: object) -> None:
    with pytest.raises(InvalidArgument):
        args.check_sha(value)


@pytest.mark.parametrize("value", [1, 2, 22, 443, 8443, 65534, 65535])
def test_port_accepts_range(value: int) -> None:
    assert args.check_port(value) == value


@pytest.mark.parametrize(
    "value", [0, -1, 65536, 65537, 2**31, "443", "0443", 443.0, True, False, None, b"1"]
)
def test_port_boundaries_and_types(value: object) -> None:
    with pytest.raises(InvalidArgument):
        args.check_port(value)


@pytest.mark.parametrize("value", [1, 2, 499, 500])
def test_journal_accepts_range(value: int) -> None:
    assert args.check_journal_lines(value) == value


@pytest.mark.parametrize("value", [0, -1, 501, 1000, "5", 5.0, True, None])
def test_journal_boundaries_and_types(value: object) -> None:
    with pytest.raises(InvalidArgument):
        args.check_journal_lines(value)


@pytest.mark.parametrize("value", ["mtpanel", "_svc", "a", "a-b_c9", "u" * 32])
def test_ssh_user_accepts_posix_names(value: str) -> None:
    assert args.check_ssh_user(value) == value


@pytest.mark.parametrize(
    "value", ["", "-oProxyCommand=x", "Root", "a b", "a\n", "u" * 33, "ü", "9a", "a;b", None]
)
def test_ssh_user_rejects_the_rest(value: object) -> None:
    with pytest.raises(InvalidArgument):
        args.check_ssh_user(value)


# ------------------------------------------------------------------------------ mirror ips
def test_mirror_ips_canonical_dedup_and_order() -> None:
    got = args.check_mirror_ips(
        ["203.0.113.7", "2001:db8::1", "203.0.113.7", "::ffff:198.51.100.2"]
    )
    assert got == ("203.0.113.7", "2001:db8::1", "198.51.100.2")


def test_mirror_ips_accept_address_objects_and_empty() -> None:
    assert args.check_mirror_ips([ipaddress.ip_address("203.0.113.9")]) == ("203.0.113.9",)
    assert args.check_mirror_ips([]) == ()


@pytest.mark.parametrize(
    "value",
    [
        "0.0.0.0",  # noqa: S104
        "::",
        "127.0.0.1",
        "::1",
        "224.0.0.1",
        "ff02::1",
        "203.0.113.7/24",
        "fe80::1%eth0",
        "203.0.113.7 ",
        " 203.0.113.7",
        "203.0.113.7\n",
        "203.0.113.256",
        "01.2.3.4",
        "１２７.0.0.1",
        "example.com",
        "203.0.113.7;id",
        "",
        None,
        7,
    ],
)
def test_mirror_ips_reject_bad_values(value: object) -> None:
    with pytest.raises(InvalidArgument):
        args.check_mirror_ips([value])


def test_mirror_ips_reject_a_bare_string_and_non_iterables() -> None:
    for value in ("203.0.113.7", b"203.0.113.7", 5, None):
        with pytest.raises(InvalidArgument):
            args.check_mirror_ips(value)


def test_mirror_ips_limit_is_64_distinct() -> None:
    ok = [f"203.0.113.{i}" for i in range(1, 65)]
    assert len(args.check_mirror_ips(ok)) == 64
    with pytest.raises(InvalidArgument):
        args.check_mirror_ips([*ok, "198.51.100.1"])
    # duplicates do not count twice
    assert len(args.check_mirror_ips([*ok, *ok])) == 64


# ---------------------------------------------------------------------------------- awg ip
SUBNET = ipaddress.IPv4Network("10.66.0.0/24")


def test_awg_ip_inside_the_subnet() -> None:
    assert args.check_awg_ip("10.66.0.5", SUBNET) == "10.66.0.5"
    assert args.check_awg_ip("10.66.0.1", SUBNET) == "10.66.0.1"
    assert args.check_awg_ip("10.66.0.254", SUBNET) == "10.66.0.254"


@pytest.mark.parametrize(
    "value",
    [
        "10.66.1.5",
        "10.65.255.255",
        "8.8.8.8",
        "127.0.0.1",
        "10.66.0.0",  # network
        "10.66.0.255",  # broadcast
        "10.66.0.5/32",
        "10.66.0.5 ",
        "10.66.0.05",
        "::1",
        "example.com",
        "",
        None,
        167813125,
    ],
)
def test_awg_ip_rejects_outside_and_malformed(value: object) -> None:
    with pytest.raises(InvalidArgument):
        args.check_awg_ip(value, SUBNET)


def test_awg_ip_reserved_addresses_are_refused() -> None:
    reserved = {ipaddress.IPv4Address("10.66.0.1"), ipaddress.IPv4Address("10.66.0.200")}
    with pytest.raises(InvalidArgument):
        args.check_awg_ip("10.66.0.200", SUBNET, reserved)
    assert args.check_awg_ip("10.66.0.2", SUBNET, reserved) == "10.66.0.2"


def test_awg_ip_narrow_subnets_have_no_network_broadcast_exclusion() -> None:
    net31 = ipaddress.IPv4Network("10.66.0.0/31")
    assert args.check_awg_ip("10.66.0.0", net31) == "10.66.0.0"
    net30 = ipaddress.IPv4Network("10.66.0.0/30")
    with pytest.raises(InvalidArgument):
        args.check_awg_ip("10.66.0.0", net30)
    with pytest.raises(InvalidArgument):
        args.check_awg_ip("10.66.0.3", net30)
    assert args.check_awg_ip("10.66.0.1", net30) == "10.66.0.1"


# ------------------------------------------------------------------------------- sizes
@pytest.mark.parametrize(
    ("size", "limit", "ok"),
    [
        (1, 10, True),
        (10, 10, True),
        (11, 10, False),
        (0, 10, False),
        (-1, 10, False),
        (args.MAX_TEXT_BYTES, args.MAX_TEXT_BYTES, True),
        (args.MAX_TEXT_BYTES + 1, args.MAX_TEXT_BYTES, False),
        (args.MAX_BINARY_BYTES, args.MAX_BINARY_BYTES, True),
        (args.MAX_BINARY_BYTES + 1, args.MAX_BINARY_BYTES, False),
    ],
)
def test_upload_size_boundaries(size: int, limit: int, ok: bool) -> None:
    if ok:
        args.check_upload_size(size, limit)
    else:
        with pytest.raises(InvalidArgument):
            args.check_upload_size(size, limit)


def test_the_constants_match_the_helper() -> None:
    assert args.MAX_BINARY_BYTES == 64 * 1024 * 1024
    assert args.MAX_TEXT_BYTES == 1024 * 1024
    assert args.MAX_JOURNAL_LINES == 500
    assert args.MAX_MIRROR_IPS == 64
