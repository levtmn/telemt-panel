# ruff: noqa: PT018  (``assert a and b`` is the narrowing idiom used throughout the tests)
"""Property-based checks of the security primitives, each against an *independent* oracle.

The example tests pin the behaviour we thought of; these try the ones we did not. The oracles are
deliberately not the implementation turned inside out:

* ``safe_next``: a model of how browsers resolve a redirect target (WHATWG URL: tabs and newlines
  are dropped, ``\\`` means ``/``, a leading ``//`` starts an authority) plus ``urllib``'s join.
* ``normalize_ip``: the C library's strict ``inet_pton`` parsers.
* ``resolve_client_ip``: "exactly one value, strictly an IP, inside the allowlist".
* ``origin_violation``: a table of labelled Origin and Sec-Fetch-Site spellings.
* ``SlidingWindowLimiter``: the invariant "never more than ``limit`` accepted events per window".
"""

from __future__ import annotations

import ipaddress
import socket
from urllib.parse import urljoin, urlsplit

from hypothesis import given, settings
from hypothesis import strategies as st

from mtpanel.web.forms import safe_next
from mtpanel.web.security import (
    SlidingWindowLimiter,
    normalize_ip,
    origin_violation,
    resolve_client_ip,
)
from tests.unit.test_web_harness import make_dev_settings, make_settings

PROP = settings(max_examples=400, deadline=None, derandomize=True)

BASE = "https://panel.example.com"

# --- open redirects: safe_next ------------------------------------------------------------------

NASTY_CHARS = [*"/\\.%@:?#a0 \t\n\r\x00\x7f;=&", "é", "я", "∕", "／", "。", "﹫"]
NASTY_PARTS = [
    "/",
    "//",
    "/\\",
    "/.",
    "/%2f",
    "/%5c",
    "/%09",
    "/?",
    "/#",
    "/..",
    "/@",
    "http:",
    "javascript:",
]
nasty_text = st.text(alphabet=st.sampled_from(NASTY_CHARS), max_size=24)
redirect_candidates = st.one_of(
    nasty_text,
    st.text(max_size=40),
    st.builds(lambda head, tail: head + tail, st.sampled_from(NASTY_PARTS), nasty_text),
    st.builds(
        lambda a, b, c: a + b + c,
        st.sampled_from(["/", "//", "/\\", "\\\\", "/\t/", "/\n/"]),
        st.sampled_from(["evil.example", "@evil.example", ".evil.example", "%65vil.example"]),
        st.sampled_from(["", "/", "/path", "?x=1"]),
    ),
)


def browser_authority(reference: str) -> str | None:
    """The host a browser would navigate to for a Location of ``reference`` (None: same host)."""
    cleaned = reference.translate({9: None, 10: None, 13: None}).replace("\\", "/")
    if cleaned.startswith("//"):
        return cleaned[2:].split("/", 1)[0].split("?", 1)[0].split("#", 1)[0] or "?"
    scheme, colon, _ = cleaned.partition(":")
    looks_like_scheme = scheme.replace("+", "").replace("-", "").replace(".", "").isalnum()
    if colon and scheme and looks_like_scheme and scheme[0].isalpha():
        return f"{scheme}:"  # "javascript:", "https:" ... leave the site (or run code)
    return None


@PROP
@given(redirect_candidates)
def test_safe_next_never_names_another_host(value: str) -> None:
    result = safe_next(value)
    assert result in ("/", value)
    assert result.startswith("/") and not result.startswith("//")
    assert all(0x21 <= ord(ch) <= 0x7E for ch in result), repr(result)
    assert "\\" not in result
    assert browser_authority(result) is None, (value, result)
    joined = urlsplit(urljoin(f"{BASE}/login", result))
    assert (joined.scheme, joined.netloc) == ("https", "panel.example.com"), (value, result)


@PROP
@given(redirect_candidates)
def test_safe_next_is_idempotent_and_never_loops_through_the_auth_pages(value: str) -> None:
    result = safe_next(value)
    assert safe_next(result) == result
    path = urlsplit(result).path
    assert path not in ("/login", "/logout") and not path.startswith(("/login/", "/logout/"))


@PROP
@given(redirect_candidates, st.sampled_from(["/", "/users", "/start?x=1"]))
def test_safe_next_returns_the_requested_default_when_it_refuses(value: str, default: str) -> None:
    result = safe_next(value, default=default)
    assert result in (default, value)


# --- client addresses: normalize_ip and resolve_client_ip ---------------------------------------

IP_ALPHABET = [
    *"0123456789abcdefABCDEF:.",
    "::",
    "ffff",
    "::ffff:",
    "0x",
    "00",
    " ",
    "\t",
    "%",
    "/",
    "[",
    "]",
    "x",
    "٣",
    "０",
    "-",
    "+",
    "_",
    "203",
    "113",
]
ip_like = st.lists(st.sampled_from(IP_ALPHABET), min_size=1, max_size=12).map("".join)


def libc_parse(text: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """What the C library accepts as a literal address (IPv4-mapped IPv6 folded to IPv4)."""
    try:
        return ipaddress.IPv4Address(
            socket.inet_ntop(socket.AF_INET, socket.inet_pton(socket.AF_INET, text))
        )
    except (OSError, ValueError, UnicodeError):
        pass
    try:
        v6 = ipaddress.IPv6Address(
            socket.inet_ntop(socket.AF_INET6, socket.inet_pton(socket.AF_INET6, text))
        )
    except (OSError, ValueError, UnicodeError):
        return None
    return v6.ipv4_mapped or v6


@PROP
@given(ip_like)
def test_normalize_ip_accepts_exactly_what_libc_accepts(text: str) -> None:
    assert normalize_ip(text) == libc_parse(text), text


@PROP
@given(st.ip_addresses(v=4) | st.ip_addresses(v=6))
def test_every_real_address_survives_and_mapped_ones_become_ipv4(
    address: ipaddress.IPv4Address | ipaddress.IPv6Address,
) -> None:
    result = normalize_ip(str(address))
    expected = (
        address.ipv4_mapped
        if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped
        else address
    )
    assert result == expected
    assert result is not None and normalize_ip(str(result)) == result  # canonical form is stable


@PROP
@given(st.ip_addresses(v=4))
def test_all_spellings_of_an_ipv4_address_share_one_identity(
    address: ipaddress.IPv4Address,
) -> None:
    spellings = [
        str(address),
        f"::ffff:{address}",
        f"::FFFF:{address}",
        f"0:0:0:0:0:ffff:{address}",
        f"::ffff:{address.packed[:2].hex()}:{address.packed[2:].hex()}",
        f" {address}\t",
    ]
    ips = []
    for spelling in spellings:
        result = resolve_client_ip(
            make_settings(access={"allowed_admin_ips": [f"{address}/32"]}),
            [(b"x-forwarded-for", spelling.encode())],
            None,
        )
        ips.append((result.ip, result.error))
    assert ips == [(address, None)] * len(spellings)


header_lines = st.lists(
    st.lists(
        st.one_of(
            ip_like, st.sampled_from(["203.0.113.10", "198.51.100.9", "::ffff:203.0.113.10"])
        ),
        min_size=1,
        max_size=3,
    ).map(", ".join),
    max_size=3,
)


@PROP
@given(header_lines, st.sampled_from(["prod", "staging", "dev"]), st.booleans())
def test_a_client_address_is_returned_only_for_one_strict_allowlisted_value(
    lines: list[str], env: str, with_peer: bool
) -> None:
    settings_ = make_dev_settings() if env == "dev" else make_settings(env=env)
    allowed = settings_.access.allowed_admin_ips
    peer = ("203.0.113.10", 1234) if with_peer else None
    result = resolve_client_ip(
        settings_, [(b"x-forwarded-for", line.encode()) for line in lines], peer
    )
    values = [part.strip() for line in lines for part in line.split(",")]
    if result.ip is not None:
        assert result.error is None
        assert any(result.ip in net for net in allowed)
        if lines:
            assert len(values) == 1
            assert libc_parse(values[0]) == result.ip
        else:  # no header at all: only the development setup falls back to the peer
            assert env == "dev" and with_peer
    if not lines and env != "dev":
        assert (result.ip, result.error) == (None, "bad_request")
    if len(values) != 1 and lines:
        assert result.ip is None
    if len(values) == 1 and lines and libc_parse(values[0]) is not None:
        parsed = libc_parse(values[0])
        assert (result.ip is not None) == any(
            parsed in net for net in allowed if parsed is not None
        )


# --- Origin / Sec-Fetch-Site: origin_violation ----------------------------------------------------

#: label -> (spelling, kind): ``self`` is the panel's own origin, ``null`` the opaque origin.
ORIGINS: list[tuple[str, str]] = [
    (BASE, "self"),
    (BASE + "/", "self"),
    (BASE + ":443", "self"),
    ("HTTPS://PANEL.EXAMPLE.COM", "self"),
    (" " + BASE + " ", "self"),
    ("null", "null"),
    ("NULL", "null"),
    (" null ", "null"),
    ("https://evil.example", "other"),
    (BASE + ".evil.example", "other"),
    ("http://panel.example.com", "other"),
    (BASE + ":8443", "other"),
    ("https://panel.example.com@evil.example", "other"),
    ("", "other"),
    ("*", "other"),
]
SITE_TOKENS = ["same-origin", "same-site", "cross-site", "none", "bogus", ""]


def render_site_list(tokens: list[str], pads: list[str], upper: bool) -> str:
    parts = [
        f"{pad}{token.upper() if upper else token}{pad}"
        for token, pad in zip(tokens, pads, strict=False)
    ]
    return ",".join(parts)


@PROP
@given(
    origins=st.lists(st.sampled_from(ORIGINS), max_size=3),
    site_lines=st.lists(
        st.tuples(
            st.lists(st.sampled_from(SITE_TOKENS), min_size=1, max_size=3),
            st.lists(st.sampled_from(["", " ", "\t"]), min_size=3, max_size=3),
            st.booleans(),
        ),
        max_size=3,
    ),
)
def test_origin_violation_matches_the_written_rules(
    origins: list[tuple[str, str]],
    site_lines: list[tuple[list[str], list[str], bool]],
) -> None:
    headers: list[tuple[bytes, bytes]] = [(b"origin", spelling.encode()) for spelling, _ in origins]
    elements: list[str] = []
    for tokens, pads, upper in site_lines:
        headers.append((b"sec-fetch-site", render_site_list(tokens, pads, upper).encode()))
        elements.extend(tokens)
    expected_refusal = "cross-site" in elements
    for _, kind in origins:
        if kind == "other":
            expected_refusal = True
        if kind == "null" and any(token != "same-origin" for token in elements):
            expected_refusal = True
    assert (origin_violation(headers, BASE) is not None) == expected_refusal, headers


# --- the sliding window limiter ------------------------------------------------------------------


@PROP
@given(
    limit=st.integers(1, 6),
    window=st.integers(1, 90),
    steps=st.lists(
        st.tuples(st.integers(0, 40), st.sampled_from(["a", "b"])), min_size=1, max_size=80
    ),
)
def test_the_limiter_never_accepts_more_than_the_limit_per_window(
    limit: int, window: int, steps: list[tuple[int, str]]
) -> None:
    limiter = SlidingWindowLimiter(limit, window)
    now = 1_000_000
    accepted: dict[str, list[int]] = {"a": [], "b": []}
    for gap, key in steps:
        now += gap
        in_window = [t for t in accepted[key] if t > now - window]
        wait = limiter.check(key, now)
        if len(in_window) >= limit:  # full: refused, told how long to wait
            assert 1 <= wait <= window
            # waiting exactly as long as told makes room (no event is recorded for a refusal)
            later = [t for t in accepted[key] if t > now + wait - window]
            assert len(later) < limit, (wait, accepted[key])
            assert wait == min(in_window) + window - now or wait == 1
        else:  # room left: accepted, never a spurious refusal
            assert wait == 0, (now, in_window)
            accepted[key].append(now)
            assert len([t for t in accepted[key] if t > now - window]) <= limit
    # keys are independent: one noisy client never uses up another's budget
    assert all(len([t for t in v if t > now - window]) <= limit for v in accepted.values())
