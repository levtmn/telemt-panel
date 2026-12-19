"""IP normalisation for device counting (design section 6.2). Pure: no I/O, no clock, no state.

What telemt reports (``active_ips[]``) is a list of IP strings. Before they are counted as
devices the panel does three things, all here:

1. **Normalise** (:func:`normalize_ip`). An IPv4-mapped IPv6 address (``::ffff:1.2.3.4``) becomes
   the IPv4 address, so one phone that reaches two listeners over different socket families is
   one address. Anything that does not parse is ``None`` and is dropped (counted as ``invalid``
   by :func:`classify_ips`): a garbage string must never become a device. The result is the
   canonical text of :mod:`ipaddress` (IPv6 compressed and lowercase, no zone id). IPv4-compatible
   (``::1.2.3.4``) and NAT64 (``64:ff9b::/96``) forms are *not* IPv4 and stay IPv6.
2. **Key** (:func:`ip_key`). Devices are counted per *key*: the IPv4 address itself
   (``devices.ipv4_prefix=32``) or the IPv6 network of ``devices.ipv6_prefix=64`` bits, because
   one IPv6 client rotates privacy addresses inside its /64. A key equal to a whole address
   (prefix 32 for IPv4, 128 for IPv6) is written as the plain address (``203.0.113.7``); any
   shorter prefix is written as a CIDR network (``2001:db8:0:1::/64``, ``203.0.113.0/24``).
3. **Exclude** (:func:`filter_excluded`, :func:`excluded_seen`). The ``mirror_source_ip`` of
   registered mirrors and the probe addresses are not devices. If a *mirror* address shows up
   among the active IPs, the PROXY protocol is not working on that mirror: the worker raises the
   ``proxy_protocol_misconfig`` alert from :attr:`ClassifiedIps.excluded_seen`.

Known limitations (documented in the design): CGNAT undercounts devices; a single dual-stack
device yields two keys once an IPv6 listener appears.

Callers on the hot path (1000 users x 3 nodes every minute) use :func:`classify_ips`, which
parses each address once and returns everything at once. The excluded set must be built once with
:func:`normalize_excluded`; the functions here compare *normalised* addresses and never re-parse
it per call.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv4Network, IPv6Address, IPv6Network
from typing import Final

__all__ = [
    "DEFAULT_IPV4_PREFIX",
    "DEFAULT_IPV6_PREFIX",
    "ClassifiedIps",
    "check_prefixes",
    "classify_ips",
    "excluded_seen",
    "filter_excluded",
    "ip_key",
    "normalize_excluded",
    "normalize_ip",
]

#: ``devices.ipv4_prefix`` default: every IPv4 address is its own device key.
DEFAULT_IPV4_PREFIX: Final = 32
#: ``devices.ipv6_prefix`` default: an IPv6 /64 is one device key.
DEFAULT_IPV6_PREFIX: Final = 64

# The longest textual IPv6 form is 45 characters (an embedded IPv4 tail); a zone id may follow.
# Anything longer is not an address and is rejected before it reaches the parser.
_MAX_RAW_LENGTH: Final = 80

_IPAddress = IPv4Address | IPv6Address


def _parse(raw: object) -> _IPAddress | None:
    """Parse ``raw`` into an address object; IPv4-mapped IPv6 becomes IPv4, junk is ``None``."""
    if not isinstance(raw, str):
        return None
    text = raw.strip()
    if len(text) > _MAX_RAW_LENGTH:
        return None
    try:
        addr = ipaddress.ip_address(text)
    except ValueError:
        return None
    if isinstance(addr, IPv6Address):
        mapped = addr.ipv4_mapped
        if mapped is not None:
            return mapped
        # Rebuild from the integer: this drops a zone id ("fe80::1%eth0"), which is local to a
        # host and must not split one device into several keys.
        return IPv6Address(int(addr))
    return addr


def normalize_ip(raw: str) -> str | None:
    """The canonical text of ``raw``, or ``None`` if it is not an IP address.

    IPv4-mapped IPv6 (``::ffff:1.2.3.4``, in any spelling) is converted to IPv4. Surrounding
    whitespace is ignored. An address with a port, a bracketed address, a CIDR network, an
    integer or any other text is invalid. Never raises.
    """
    addr = _parse(raw)
    return None if addr is None else str(addr)


def check_prefixes(ipv4_prefix: int, ipv6_prefix: int) -> None:
    """Raise ``ValueError`` unless ``ipv4_prefix`` is in 1..32 and ``ipv6_prefix`` in 1..128."""
    for name, value, high in (
        ("ipv4_prefix", ipv4_prefix, 32),
        ("ipv6_prefix", ipv6_prefix, 128),
    ):
        if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= high:
            raise ValueError(f"{name} must be an integer from 1 to {high}, got {value!r}")


def _key_of(addr: _IPAddress, ipv4_prefix: int, ipv6_prefix: int) -> str:
    """The device key of an already parsed address (prefixes are validated by the caller)."""
    if isinstance(addr, IPv4Address):
        if ipv4_prefix == 32:
            return str(addr)
        return str(IPv4Network((int(addr), ipv4_prefix), strict=False))
    if ipv6_prefix == 128:
        return str(addr)
    return str(IPv6Network((int(addr), ipv6_prefix), strict=False))


def ip_key(
    ip: str,
    ipv4_prefix: int = DEFAULT_IPV4_PREFIX,
    ipv6_prefix: int = DEFAULT_IPV6_PREFIX,
) -> str:
    """The device key of ``ip``: its IPv4 /``ipv4_prefix`` or IPv6 /``ipv6_prefix`` network.

    ``ip`` is normalised first (so an IPv4-mapped IPv6 address gets the IPv4 rule). A key that
    covers a single address is the plain address; a shorter prefix gives CIDR text with the host
    bits cleared. Raises ``ValueError`` for an address that does not parse or a prefix outside
    1..32 / 1..128 (prefix 0 would merge every user's every device into one).
    """
    check_prefixes(ipv4_prefix, ipv6_prefix)
    addr = _parse(ip)
    if addr is None:
        raise ValueError(f"not an IP address: {ip!r}")
    return _key_of(addr, ipv4_prefix, ipv6_prefix)


def normalize_excluded(raw: Iterable[str]) -> frozenset[str]:
    """Normalise an exclusion list (mirror source IPs, probe IPs) into a set of canonical text.

    Build this once per tick (or when the registry changes) and pass it to the functions below.
    An entry that is not an IP address raises ``ValueError``: dropping it silently would let
    that address be counted as a device, which is the failure this list exists to prevent.
    """
    out: set[str] = set()
    for item in raw:
        norm = normalize_ip(item)
        if norm is None:
            raise ValueError(f"excluded entry is not an IP address: {item!r}")
        out.add(norm)
    return frozenset(out)


@dataclass(frozen=True, slots=True)
class ClassifiedIps:
    """The active IPs of one user on one node, sorted into counted and not counted.

    ``ip_to_key`` maps every counted (normalised, non-excluded) address to its device key. It
    feeds both the :class:`~mtpanel.domain.devices.DeviceTracker` (via :attr:`keys`) and the
    ``ip_presence`` rows (address and key). ``excluded_seen`` lists the excluded addresses that
    appeared (normalised); when the excluded set mixes mirror and probe addresses, intersect it
    with the *mirror* addresses before raising ``proxy_protocol_misconfig`` (a probe address in
    the list is expected). ``invalid`` counts the entries that were not IP addresses.
    """

    ip_to_key: Mapping[str, str]
    excluded_seen: frozenset[str]
    invalid: int

    @property
    def keys(self) -> frozenset[str]:
        """The distinct device keys: what the tracker unions across nodes."""
        return frozenset(self.ip_to_key.values())


def classify_ips(
    raw_ips: Iterable[str],
    *,
    excluded: frozenset[str] = frozenset(),
    ipv4_prefix: int = DEFAULT_IPV4_PREFIX,
    ipv6_prefix: int = DEFAULT_IPV6_PREFIX,
) -> ClassifiedIps:
    """Normalise, exclude and key ``raw_ips`` in one pass.

    ``excluded`` must hold normalised addresses (:func:`normalize_excluded`). Duplicates (also
    through different spellings of one address) collapse. Raises ``ValueError`` for a bad prefix.
    """
    check_prefixes(ipv4_prefix, ipv6_prefix)
    ip_to_key: dict[str, str] = {}
    seen: set[str] = set()
    invalid = 0
    for raw in raw_ips:
        addr = _parse(raw)
        if addr is None:
            invalid += 1
            continue
        text = str(addr)
        if text in excluded:
            seen.add(text)
            continue
        ip_to_key[text] = _key_of(addr, ipv4_prefix, ipv6_prefix)
    return ClassifiedIps(ip_to_key=ip_to_key, excluded_seen=frozenset(seen), invalid=invalid)


def filter_excluded(ips: Iterable[str], excluded: frozenset[str]) -> tuple[str, ...]:
    """The normalised, de-duplicated ``ips`` that are not in ``excluded``, in first-seen order.

    Invalid entries are dropped. ``excluded`` holds normalised addresses
    (:func:`normalize_excluded`); an IPv4-mapped spelling in ``ips`` still matches its IPv4 entry.
    """
    out: dict[str, None] = {}
    for raw in ips:
        norm = normalize_ip(raw)
        if norm is not None and norm not in excluded:
            out[norm] = None
    return tuple(out)


def excluded_seen(ips: Iterable[str], excluded: frozenset[str]) -> frozenset[str]:
    """The members of ``excluded`` that occur in ``ips`` (the ``proxy_protocol_misconfig`` signal).

    A non-empty result for a *mirror* source address means that mirror's connections reach telemt
    without a working PROXY protocol header, so every client appears with the mirror's address.
    """
    seen: set[str] = set()
    for raw in ips:
        norm = normalize_ip(raw)
        if norm is not None and norm in excluded:
            seen.add(norm)
    return frozenset(seen)
