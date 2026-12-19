# ruff: noqa: PT018  (``assert x is not None and x.y`` is the narrowing idiom used throughout)
"""Pure units of the web security layer (design 11.1, 11.2): IP resolution, headers, origins.

The middleware stack itself is exercised end to end in ``tests/integration/test_web_*.py``.
"""

from __future__ import annotations

import ipaddress
from typing import Any

import pytest
from starlette.types import Message, Receive, Scope, Send

from mtpanel.web import security
from mtpanel.web.security import (
    CSP,
    BodyLimitMiddleware,
    SlidingWindowLimiter,
    normalize_ip,
    normalize_origin,
    origin_violation,
    resolve_client_ip,
    security_headers,
    tokens_match,
)
from tests.unit.test_web_harness import EXPECTED_CSP, make_dev_settings, make_settings

Headers = list[tuple[bytes, bytes]]


def xff(*values: str) -> Headers:
    return [(b"x-forwarded-for", v.encode("latin-1")) for v in values]


# --- normalize_ip -------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("203.0.113.5", "203.0.113.5"),
        ("2001:db8::1", "2001:db8::1"),
        ("::ffff:203.0.113.5", "203.0.113.5"),  # IPv4-mapped IPv6 is normalised to IPv4
        ("::FFFF:CB00:7105", "203.0.113.5"),
        ("0:0:0:0:0:ffff:203.0.113.5", "203.0.113.5"),
        ("::1", "::1"),
    ],
)
def test_normalize_ip_accepts_and_maps(raw: str, expected: str) -> None:
    ip = normalize_ip(raw)
    assert ip is not None
    assert str(ip) == expected
    assert isinstance(ip, ipaddress.IPv4Address) == ("." in expected)


@pytest.mark.parametrize(
    "raw",
    [
        "",
        " ",
        " 203.0.113.5",
        "203.0.113.5 ",
        "203.0.113.5:443",
        "[2001:db8::1]",
        "[2001:db8::1]:443",
        "fe80::1%eth0",
        "203.0.113.5/32",
        "010.0.0.1",
        "203.0.113",
        "203.0.113.256",
        "203.0.113.5.1",
        "٢٠٣.٠.١١٣.٥",  # non-ASCII digits
        "203.0.113.5\n",
        "203.0.113.5\r\nX: y",
        "0xcb007105",
        "3405803781",
        "localhost",
        "unknown",
        "203.0.113.5,203.0.113.6",
    ],
)
def test_normalize_ip_rejects(raw: str) -> None:
    assert normalize_ip(raw) is None


# --- resolve_client_ip --------------------------------------------------------------------------

PEER_ALLOWED = ("203.0.113.9", 4000)
PEER_FOREIGN = ("198.51.100.1", 4000)


@pytest.mark.parametrize("env", ["prod", "staging"])
def test_prod_and_staging_require_exactly_one_forwarded_value(env: str) -> None:
    settings = make_settings(env=env)
    assert resolve_client_ip(settings, [], PEER_ALLOWED).error == "bad_request"  # never the peer
    assert resolve_client_ip(settings, [], None).error == "bad_request"
    for headers in (
        xff("203.0.113.5", "203.0.113.6"),  # two header lines
        xff("203.0.113.5, 203.0.113.6"),  # comma separated
        xff("203.0.113.5,"),  # trailing comma = an empty second value
        xff(",203.0.113.5"),
        xff(""),
        xff("   "),
        xff("garbage"),
        xff("203.0.113.5:443"),
        xff("198.51.100.1, 203.0.113.5"),  # a spoofed prefix must not be accepted
    ):
        assert resolve_client_ip(settings, headers, PEER_ALLOWED).error == "bad_request", headers


@pytest.mark.parametrize("env", ["prod", "staging", "dev"])
def test_allowlist_decides_for_a_single_value(env: str) -> None:
    settings = make_settings(env=env) if env != "dev" else make_dev_settings()
    ok = resolve_client_ip(settings, xff("203.0.113.5"), PEER_FOREIGN)
    assert ok.error is None and str(ok.ip) == "203.0.113.5"  # the peer is ignored
    foreign = resolve_client_ip(settings, xff("198.51.100.1"), PEER_ALLOWED)
    assert foreign.ip is None and foreign.error == "forbidden"


def test_forwarded_value_is_stripped_and_mapped_before_the_check() -> None:
    settings = make_settings()
    assert resolve_client_ip(settings, xff("  203.0.113.5  "), None).ip is not None
    mapped = resolve_client_ip(settings, xff("::ffff:203.0.113.5"), None)
    assert str(mapped.ip) == "203.0.113.5"
    assert resolve_client_ip(settings, xff("::ffff:198.51.100.1"), None).error == "forbidden"


def test_header_name_is_case_insensitive() -> None:
    # ASGI servers lowercase header names; a mixed-case name must resolve (not be a bypass) anyway
    result = resolve_client_ip(make_settings(), [(b"X-Forwarded-For", b"203.0.113.5")], None)
    assert result.ip is not None and str(result.ip) == "203.0.113.5"
    foreign = resolve_client_ip(
        make_settings(), [(b"X-FORWARDED-FOR", b"198.51.100.1")], PEER_ALLOWED
    )
    assert foreign.error == "forbidden"


def test_dev_falls_back_to_the_peer_only_without_the_header() -> None:
    settings = make_dev_settings()
    assert str(resolve_client_ip(settings, [], PEER_ALLOWED).ip) == "203.0.113.9"
    assert resolve_client_ip(settings, [], PEER_FOREIGN).error == "forbidden"  # still allow-listed
    assert resolve_client_ip(settings, [], None).error == "bad_request"
    assert resolve_client_ip(settings, [], ("not-an-ip", 1)).error == "bad_request"
    assert str(resolve_client_ip(settings, [], ("::ffff:203.0.113.9", 1)).ip) == "203.0.113.9"
    # a present header wins over the peer, and the one-value rule still applies
    assert resolve_client_ip(settings, xff("203.0.113.5"), PEER_FOREIGN).ip is not None
    assert resolve_client_ip(settings, xff("198.51.100.1"), PEER_ALLOWED).error == "forbidden"
    assert resolve_client_ip(settings, xff("203.0.113.5", "203.0.113.6"), PEER_ALLOWED).error == (
        "bad_request"
    )


def test_prod_never_falls_back_to_the_peer_whatever_it_is() -> None:
    for env in ("prod", "staging"):
        settings = make_settings(env=env)
        for peer in (PEER_ALLOWED, ("203.0.113.5", 1), ("127.0.0.1", 1), None):
            result = resolve_client_ip(settings, [], peer)
            assert result.ip is None and result.error == "bad_request"


def test_expected_value_count_follows_the_configuration() -> None:
    settings = make_settings(
        access={"allowed_admin_ips": ["203.0.113.0/24"], "xff_values_expected": 2}
    )
    assert resolve_client_ip(settings, xff("203.0.113.5"), None).error == "bad_request"
    two = resolve_client_ip(settings, xff("203.0.113.5, 10.66.0.1"), None)
    assert two.ip is not None and str(two.ip) == "203.0.113.5"  # the first hop is the client


def test_ipv6_networks_in_the_allowlist() -> None:
    settings = make_settings(access={"allowed_admin_ips": ["2001:db8:1::/120", "203.0.113.5"]})
    assert resolve_client_ip(settings, xff("2001:db8:1::77"), None).ip is not None
    assert resolve_client_ip(settings, xff("2001:db8:1::177"), None).error == "forbidden"
    assert resolve_client_ip(settings, xff("203.0.113.5"), None).ip is not None
    assert resolve_client_ip(settings, xff("203.0.113.6"), None).error == "forbidden"


# --- headers ------------------------------------------------------------------------------------


def as_dict(headers: Headers) -> dict[str, str]:
    return {k.decode(): v.decode() for k, v in headers}


def test_csp_is_the_design_value_verbatim() -> None:
    assert CSP == EXPECTED_CSP
    assert "unsafe-inline" not in CSP and "unsafe-eval" not in CSP


def test_security_headers_content() -> None:
    headers = as_dict(security_headers(secure=True))
    assert headers["content-security-policy"] == EXPECTED_CSP
    assert headers["x-content-type-options"] == "nosniff"
    assert headers["referrer-policy"] == "no-referrer"
    assert headers["cross-origin-opener-policy"] == "same-origin"
    assert headers["cross-origin-resource-policy"] == "same-origin"
    assert headers["x-frame-options"] == "DENY"
    assert headers["strict-transport-security"].startswith("max-age=")
    permissions = headers["permissions-policy"]
    for feature in ("camera", "microphone", "geolocation", "usb", "payment"):
        assert f"{feature}=()" in permissions
    assert "clipboard-write" not in permissions  # "copy link" buttons keep working


def test_hsts_only_over_https() -> None:
    assert "strict-transport-security" not in as_dict(security_headers(secure=False))


# --- origin / CSRF header checks ----------------------------------------------------------------

BASE = "https://panel.example.com"


def hdrs(**values: str) -> Headers:
    return [(k.replace("_", "-").encode(), v.encode()) for k, v in values.items()]


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("https://panel.example.com", "https://panel.example.com"),
        ("https://PANEL.Example.com/", "https://panel.example.com"),
        ("https://panel.example.com:443", "https://panel.example.com"),
        ("http://panel.example.com:80", "http://panel.example.com"),
        ("https://panel.example.com:8443", "https://panel.example.com:8443"),
        ("http://[::1]:8000", "http://[::1]:8000"),
        ("null", None),
        ("", None),
        ("ftp://panel.example.com", None),
        ("https://user:pw@panel.example.com", None),
        ("https://panel.example.com/path", None),
        ("https://panel.example.com?x=1", None),
        ("https://", None),
        ("panel.example.com", None),
        ("https://panel.example.com:notaport", None),
    ],
)
def test_normalize_origin(raw: str, expected: str | None) -> None:
    assert normalize_origin(raw) == expected


def test_origin_violation_matrix() -> None:
    assert origin_violation(hdrs(), BASE) is None  # no Origin: the token decides
    assert origin_violation(hdrs(origin=BASE), BASE) is None
    assert origin_violation(hdrs(origin="https://PANEL.example.com"), BASE) is None
    assert origin_violation(hdrs(origin="https://evil.example"), BASE) is not None
    assert origin_violation(hdrs(origin="http://panel.example.com"), BASE) is not None  # scheme
    assert origin_violation(hdrs(origin="https://panel.example.com:8443"), BASE) is not None
    assert origin_violation(hdrs(origin="https://panel.example.com.evil.example"), BASE) is not None
    assert origin_violation(hdrs(origin=""), BASE) is not None
    for value in ("same-origin", "none", "same-site", "SAME-ORIGIN"):
        assert origin_violation(hdrs(sec_fetch_site=value), BASE) is None
    assert origin_violation(hdrs(sec_fetch_site="cross-site"), BASE) is not None
    assert origin_violation(hdrs(sec_fetch_site=" Cross-Site "), BASE) is not None
    both = hdrs(sec_fetch_site="same-origin", origin="https://evil.example")
    assert origin_violation(both, BASE) is not None
    two_origins = [(b"origin", BASE.encode()), (b"origin", b"https://evil.example")]
    assert origin_violation(two_origins, BASE) is not None


def test_origin_null_is_accepted_only_in_a_same_origin_context() -> None:
    """Under ``Referrer-Policy: no-referrer`` browsers send ``Origin: null`` on same-origin form
    posts (Fetch spec, "append a request Origin header"), so the login form depends on this."""
    assert origin_violation(hdrs(origin="null"), BASE) is None  # no Fetch Metadata (old browser)
    assert origin_violation(hdrs(origin="NULL", sec_fetch_site="same-origin"), BASE) is None
    assert origin_violation(hdrs(origin=" null ", sec_fetch_site="Same-Origin"), BASE) is None
    # a sandboxed iframe or data: URL on another site is "null" too, but never same-origin
    for site in ("cross-site", "same-site", "none", "bogus", ""):
        assert origin_violation(hdrs(origin="null", sec_fetch_site=site), BASE) is not None, site
    # a null that is paired with a foreign origin, or with any cross-site header, stays refused
    mixed = [(b"origin", b"null"), (b"origin", b"https://evil.example")]
    assert origin_violation(mixed, BASE) is not None
    two_sites = [
        (b"origin", b"null"),
        (b"sec-fetch-site", b"same-origin"),
        (b"sec-fetch-site", b"cross-site"),
    ]
    assert origin_violation(two_sites, BASE) is not None


@pytest.mark.parametrize(
    "value",
    [
        "same-origin, cross-site",
        "cross-site, same-origin",
        "same-origin,cross-site",
        " same-origin ,  Cross-Site ",
        "none, cross-site",
        "cross-site,",
        ",cross-site",
    ],
)
def test_a_comma_list_of_fetch_sites_is_refused_when_any_element_is_cross_site(value: str) -> None:
    """Every element counts: an intermediary that folds two header lines into one list must not
    be able to hide a ``cross-site`` behind a ``same-origin`` (found while attacking the guard)."""
    assert origin_violation(hdrs(sec_fetch_site=value), BASE) is not None
    with_origin = hdrs(sec_fetch_site=value, origin=BASE)
    assert origin_violation(with_origin, BASE) is not None


def test_origin_null_needs_every_element_of_a_fetch_site_list_to_be_same_origin() -> None:
    assert origin_violation(hdrs(origin="null", sec_fetch_site="same-origin"), BASE) is None
    assert (
        origin_violation(hdrs(origin="null", sec_fetch_site="same-origin, same-origin"), BASE)
        is None
    )
    for value in ("same-origin, same-site", "same-origin,", "same-origin, none", ","):
        assert origin_violation(hdrs(origin="null", sec_fetch_site=value), BASE) is not None, value


def test_origin_violation_with_a_dev_http_base() -> None:
    assert origin_violation(hdrs(origin="http://localhost:8000"), "http://localhost:8000") is None
    assert (
        origin_violation(hdrs(origin="http://localhost:9000"), "http://localhost:8000") is not None
    )


@pytest.mark.parametrize(
    ("expected", "supplied", "ok"),
    [
        ("abc", "abc", True),
        ("abc", "abd", False),
        ("abc", "", False),
        ("abc", None, False),
        ("", "", False),
        (None, None, False),
        ("абв", "абв", True),
        ("абв", "abc", False),
    ],
)
def test_tokens_match(expected: str | None, supplied: str | None, ok: bool) -> None:
    assert tokens_match(expected, supplied) is ok


# --- limiter ------------------------------------------------------------------------------------


def test_sliding_window_limiter() -> None:
    limiter = SlidingWindowLimiter(3, 60)
    assert [limiter.check("a", 100 + i) for i in range(3)] == [0, 0, 0]
    assert limiter.check("a", 103) == 57  # until the oldest event leaves the window
    assert limiter.check("a", 103) == 57  # a refused call is not recorded (no extension)
    assert limiter.check("b", 103) == 0  # keys are independent
    assert limiter.check("a", 159) == 1
    assert limiter.check("a", 160) == 0  # the oldest event is exactly 60 s old: out of the window
    assert limiter.check("a", 161) == 0
    assert limiter.check("a", 161) > 0


def test_limiter_memory_is_bounded() -> None:
    limiter = SlidingWindowLimiter(1, 60)
    for i in range(5000):
        limiter.check(f"ip{i}", 0)
    limiter.check("late", 1000)
    assert len(limiter._events) < 5000


# --- BodyLimitMiddleware ------------------------------------------------------------------------


async def run_asgi(
    app: Any, *, method: str = "POST", headers: Headers | None = None, chunks: list[bytes]
) -> tuple[int | None, bytes, list[str]]:
    """Drive an ASGI app with a body delivered in ``chunks``; returns (status, body, [])."""
    scope: Scope = {
        "type": "http",
        "method": method,
        "path": "/x",
        "headers": headers or [],
        "state": {},
    }
    queue: list[Message] = [
        {"type": "http.request", "body": c, "more_body": i < len(chunks) - 1}
        for i, c in enumerate(chunks)
    ]

    async def receive() -> Message:
        return queue.pop(0) if queue else {"type": "http.disconnect"}

    sent: list[Message] = []

    async def send(message: Message) -> None:
        sent.append(message)

    await app(scope, receive, send)
    status = next((m["status"] for m in sent if m["type"] == "http.response.start"), None)
    body = b"".join(m.get("body", b"") for m in sent if m["type"] == "http.response.body")
    return status, body, []


class Sink:
    """An ASGI app that reads its whole body, then answers 200 (unless it was cut off)."""

    def __init__(self) -> None:
        self.read = 0
        self.finished = False

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                return  # the client (or the limiter) went away
            self.read += len(message.get("body", b""))
            if not message.get("more_body"):
                break
        self.finished = True
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})


async def test_body_limit_content_length_is_refused_before_the_app_runs() -> None:
    sink = Sink()
    app = BodyLimitMiddleware(sink, form_limit=100, upload_limit=1000)
    status, _, _ = await run_asgi(
        app,
        headers=[
            (b"content-length", b"101"),
            (b"content-type", b"application/x-www-form-urlencoded"),
        ],
        chunks=[b"x" * 101],
    )
    assert status == 413
    assert sink.read == 0 and not sink.finished


async def test_body_limit_streaming_overflow_without_content_length() -> None:
    sink = Sink()
    app = BodyLimitMiddleware(sink, form_limit=100, upload_limit=1000)
    status, _, _ = await run_asgi(app, chunks=[b"x" * 60, b"x" * 60])
    assert status == 413
    assert not sink.finished


async def test_body_limit_allows_the_limit_and_scales_for_multipart() -> None:
    sink = Sink()
    app = BodyLimitMiddleware(sink, form_limit=100, upload_limit=1000)
    status, body, _ = await run_asgi(
        app, headers=[(b"content-length", b"100")], chunks=[b"x" * 100]
    )
    assert (status, body) == (200, b"ok")
    sink = Sink()
    app = BodyLimitMiddleware(sink, form_limit=100, upload_limit=1000)
    status, _, _ = await run_asgi(
        app,
        headers=[
            (b"content-type", b"multipart/form-data; boundary=x"),
            (b"content-length", b"900"),
        ],
        chunks=[b"x" * 900],
    )
    assert status == 200
    status, _, _ = await run_asgi(
        BodyLimitMiddleware(Sink(), form_limit=100, upload_limit=1000),
        headers=[
            (b"content-type", b"multipart/form-data; boundary=x"),
            (b"content-length", b"1001"),
        ],
        chunks=[b"x" * 1001],
    )
    assert status == 413


async def test_body_limit_ignores_safe_methods_and_bad_content_length() -> None:
    sink = Sink()
    app = BodyLimitMiddleware(sink, form_limit=10, upload_limit=10)
    status, _, _ = await run_asgi(app, method="GET", chunks=[b"x" * 50])
    assert status == 200
    status, _, _ = await run_asgi(
        BodyLimitMiddleware(Sink(), form_limit=10, upload_limit=10),
        headers=[(b"content-length", b"not-a-number")],
        chunks=[b"x" * 5],
    )
    assert status == 200  # an unparsable length is left to the server; the stream is counted


@pytest.mark.parametrize(
    ("length", "expected_status"),
    [
        ("9" * 5000, 413),  # int() refuses more than 4300 digits: must not become a 500
        ("1" + "0" * 4299, 413),
        ("9" * 30, 413),
        ("9" * 19, 413),
        ("0" * 5000 + "5", 200),  # leading zeros are not significant
        ("0" * 5000, 200),
        ("0", 200),
        ("100", 200),
        ("101", 413),
        ("٣", 200),  # a non-ASCII digit is "not a number", left to the server
        ("-5", 200),
        ("+5", 200),
        ("", 200),
        ("1e3", 200),
    ],
)
async def test_body_limit_survives_absurd_content_length_values(
    length: str, expected_status: int
) -> None:
    """Uvicorn refuses such headers itself; another ASGI server may not, and an exception inside
    the middleware would be a 500 for a request that should have been a clean 413."""
    app = BodyLimitMiddleware(Sink(), form_limit=100, upload_limit=1000)
    headers = [
        (b"content-type", b"application/x-www-form-urlencoded"),
        (b"content-length", length.encode("utf-8")),
    ]
    status, _, _ = await run_asgi(app, headers=headers, chunks=[b"x" * 5])
    assert status == expected_status


def test_module_exports() -> None:
    for name in security.__all__:
        assert hasattr(security, name), name
