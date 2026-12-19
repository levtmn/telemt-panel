"""Client-side argument validation: the SAME patterns as the node helper (design 10.2).

Everything is checked BEFORE anything is sent. A bad value raises :class:`InvalidArgument` whose
message names the argument and never echoes the value. All patterns use ``fullmatch`` with
``re.ASCII`` (a ``$`` anchor would accept a trailing newline, ``\\d`` would accept unicode
digits), and ``bool`` is not accepted where an ``int`` is expected.
"""

from __future__ import annotations

import hashlib
import ipaddress
import re
from collections.abc import Collection, Iterable, Sequence
from typing import Final

from mtpanel.ssh.errors import InvalidArgument

__all__ = [
    "MAX_BINARY_BYTES",
    "MAX_JOURNAL_LINES",
    "MAX_MIRROR_IPS",
    "MAX_TEXT_BYTES",
    "check_awg_ip",
    "check_journal_lines",
    "check_mirror_ips",
    "check_port",
    "check_sha",
    "check_ssh_user",
    "check_upload_size",
    "check_version",
    "sha256_hex",
]

MAX_BINARY_BYTES: Final = 64 * 1024 * 1024
MAX_TEXT_BYTES: Final = 1024 * 1024
MAX_JOURNAL_LINES: Final = 500
MAX_MIRROR_IPS: Final = 64
_MAX_VERSION_CHARS: Final = 32

_VERSION_RE = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+", re.ASCII)
_SHA_RE = re.compile(r"[0-9a-f]{64}", re.ASCII)
_SSH_USER_RE = re.compile(r"[a-z_][a-z0-9_-]{0,31}", re.ASCII)


def check_version(value: object) -> str:
    """A telemt version ``N.N.N`` (at most 32 characters, ASCII digits only)."""
    if (
        not isinstance(value, str)
        or len(value) > _MAX_VERSION_CHARS
        or not _VERSION_RE.fullmatch(value)
    ):
        raise InvalidArgument("invalid version: expected N.N.N")
    return value


def check_sha(value: object, name: str = "sha256") -> str:
    """A lowercase hex sha256 digest."""
    if not isinstance(value, str) or not _SHA_RE.fullmatch(value):
        raise InvalidArgument(f"invalid {name}: expected 64 lowercase hex characters")
    return value


def check_port(value: object, name: str = "port") -> int:
    """A TCP port 1..65535 (an ``int``; not a bool, not a string)."""
    if type(value) is not int or not 1 <= value <= 65535:
        raise InvalidArgument(f"invalid {name}: expected an integer from 1 to 65535")
    return value


def check_journal_lines(value: object) -> int:
    """A journal line count 1..500."""
    if type(value) is not int or not 1 <= value <= MAX_JOURNAL_LINES:
        raise InvalidArgument(
            f"invalid line count: expected an integer from 1 to {MAX_JOURNAL_LINES}"
        )
    return value


def check_ssh_user(value: object) -> str:
    """A POSIX login name; no whitespace, no option-looking leading dash."""
    if not isinstance(value, str) or not _SSH_USER_RE.fullmatch(value):
        raise InvalidArgument("invalid SSH user name")
    return value


def check_mirror_ips(values: object) -> tuple[str, ...]:
    """Routable unicast IPv4/IPv6 addresses in canonical form, de-duplicated, at most 64.

    Same rules as the helper: no ``%`` scope, no ``/`` prefix, IPv4-mapped IPv6 becomes IPv4,
    unspecified / loopback / multicast addresses are refused.
    """
    if isinstance(values, str | bytes) or not isinstance(values, Iterable):
        raise InvalidArgument("invalid mirror IPs: expected a list of addresses")
    out: list[str] = []
    for item in values:
        ip: ipaddress.IPv4Address | ipaddress.IPv6Address
        if isinstance(item, ipaddress.IPv4Address | ipaddress.IPv6Address):
            ip = item
        elif isinstance(item, str):
            if "%" in item or "/" in item:
                raise InvalidArgument("invalid mirror IP address")
            try:
                ip = ipaddress.ip_address(item)
            except ValueError:
                raise InvalidArgument("invalid mirror IP address") from None
        else:
            raise InvalidArgument("invalid mirror IP address")
        if isinstance(ip, ipaddress.IPv6Address):
            if ip.scope_id is not None:
                raise InvalidArgument("invalid mirror IP address")
            if ip.ipv4_mapped is not None:
                ip = ip.ipv4_mapped
        if ip.is_unspecified or ip.is_loopback or ip.is_multicast:
            raise InvalidArgument("the mirror IP must be a routable unicast address")
        text = str(ip)
        if text not in out:
            out.append(text)
    if len(out) > MAX_MIRROR_IPS:
        raise InvalidArgument(f"too many mirror IPs (at most {MAX_MIRROR_IPS})")
    return tuple(out)


def check_awg_ip(
    value: object,
    subnet: ipaddress.IPv4Network | Sequence[ipaddress.IPv4Network],
    reserved: Collection[ipaddress.IPv4Address] = (),
) -> str:
    """Pure SSRF guard (design 11.7): an IPv4 host address inside an allowed AWG subnet.

    ``subnet`` is one network or a sequence of them (``net.allowed_subnets``). The loopback node
    (127.0.0.1) is the panel's own host and is never an SSH target.

    The network and broadcast addresses (for a subnet wider than /30) and every ``reserved``
    address (the hub, the probe) are refused. Returns the canonical text.
    """
    if not isinstance(value, str):
        raise InvalidArgument("the node AWG address must be a string")
    try:
        ip = ipaddress.IPv4Address(value)
    except ValueError:
        raise InvalidArgument("the node AWG address is not a valid IPv4 address") from None
    subnets = (subnet,) if isinstance(subnet, ipaddress.IPv4Network) else tuple(subnet)
    containing = [net for net in subnets if ip in net]
    if not containing:
        raise InvalidArgument("the node AWG address is outside the AWG subnet")
    if any(
        net.prefixlen <= 30 and ip in (net.network_address, net.broadcast_address)
        for net in containing
    ):
        raise InvalidArgument("the node AWG address is a network or broadcast address")
    if ip in reserved:
        raise InvalidArgument("the node AWG address is reserved")
    return str(ip)


def check_upload_size(size: int, limit: int) -> None:
    """``1 <= size <= limit`` (the helper rejects empty input and anything above the cap)."""
    if size < 1:
        raise InvalidArgument("the upload is empty")
    if size > limit:
        raise InvalidArgument("the upload exceeds the size limit")


def sha256_hex(data: bytes | bytearray | memoryview) -> str:
    return hashlib.sha256(data).hexdigest()
