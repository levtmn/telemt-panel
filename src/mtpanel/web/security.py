"""The web unit's security layer as pure-ASGI middleware (design 1.2, 11.1, 11.2).

Stack, outermost first (``create_app`` wires it)::

    RequestIdMiddleware          id for logs/audit/500 pages (never sent as a header: see below)
    SecurityHeadersMiddleware    wraps ``send``: every response gets the headers, whoever made it
    SafetyNetMiddleware          any unhandled exception -> generic Russian 500 page, no details
    ClientIPAllowlistMiddleware  X-Forwarded-For -> client IP, allowlist (404 / 400), every path
    OriginGuardMiddleware        Sec-Fetch-Site / Origin check for non-safe methods
    BodyLimitMiddleware          request body size limits (413)
    LoginRateLimitMiddleware     30 requests / minute / IP for /login (429)
    ...Starlette's ExceptionMiddleware and the router

The design lists "safety net -> allowlist -> headers"; the headers sit *outside* the safety net here
because the headers must also be on the safety net's own 500 page and on the allowlist's 400/404,
and a ``send`` wrapper at the outermost position guarantees that for every producer.

Client IP (design 11.1). Caddy rewrites ``X-Forwarded-For`` to the TCP peer, so exactly
``access.xff_values_expected`` (default 1) values are required: none or a different count is
``400`` with an empty body (the socket is reachable only by Caddy, so this means a
misconfiguration or a bypass attempt). The value (IPv4-mapped IPv6 normalised to IPv4) must lie in
``access.allowed_admin_ips``, otherwise ``404`` with exactly the body and headers of an unknown
route (:func:`canonical_not_found`), on *every* path: ``/static``, ``/healthz``, ``/docs``
included. In ``env = "dev"`` and only there, an absent ``X-Forwarded-For`` falls back to the TCP
peer (the ssh-tunnel setup); the peer must be allow-listed as well. Production and staging never
fall back.

The request id is deliberately not exposed in a response header: the 404 of a foreign IP must be
byte-for-byte the 404 of an unknown route. It appears in logs, audit rows and on the 500 page.
"""

from __future__ import annotations

import contextvars
import hmac
import ipaddress
import logging
import uuid
from collections import deque
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Final, Literal
from urllib.parse import urlsplit

from starlette.requests import ClientDisconnect
from starlette.responses import PlainTextResponse, Response
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from mtpanel.config import Settings
from mtpanel.domain.audit import reset_audit_context, set_audit_context
from mtpanel.timeutil import Clock
from mtpanel.web.templating import error_response

__all__ = [
    "CSP",
    "MAX_FORM_BODY",
    "MAX_UPLOAD_BODY",
    "PERMISSIONS_POLICY",
    "SAFE_METHODS",
    "BodyLimitMiddleware",
    "ClientIPAllowlistMiddleware",
    "ClientResolution",
    "LoginRateLimitMiddleware",
    "OriginGuardMiddleware",
    "RequestIdMiddleware",
    "SafetyNetMiddleware",
    "SecurityHeadersMiddleware",
    "SlidingWindowLimiter",
    "canonical_not_found",
    "normalize_ip",
    "normalize_origin",
    "origin_violation",
    "request_id_var",
    "resolve_client_ip",
    "security_headers",
    "tokens_match",
]

logger = logging.getLogger("mtpanel.web.security")

#: Design 11.2, verbatim.
CSP: Final = (
    "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
    "connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
)
PERMISSIONS_POLICY: Final = (
    "accelerometer=(), autoplay=(), camera=(), display-capture=(), encrypted-media=(), "
    "fullscreen=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), midi=(), "
    "payment=(), usb=(), interest-cohort=()"
)
HSTS: Final = "max-age=63072000; includeSubDomains"
STATIC_PREFIX: Final = "/static/"
STATIC_CACHE_CONTROL: Final = "public, max-age=3600"
NO_STORE: Final = "no-store"

SAFE_METHODS: Final = frozenset({"GET", "HEAD", "OPTIONS"})

#: Request body limits: forms are small; uploads (payment proofs, phase 2) match Caddy's 12 MB.
MAX_FORM_BODY: Final = 1024 * 1024
MAX_UPLOAD_BODY: Final = 12 * 1024 * 1024

request_id_var: contextvars.ContextVar[str | None] = contextvars.ContextVar(
    "mtpanel_request_id", default=None
)

_CLIENT_IP_KEY: Final = "client_ip"
_REQUEST_ID_KEY: Final = "request_id"


def security_headers(*, secure: bool) -> list[tuple[bytes, bytes]]:
    """Headers added to every response (``secure``: the panel is served over https: add HSTS)."""
    pairs = [
        ("content-security-policy", CSP),
        ("x-content-type-options", "nosniff"),
        ("referrer-policy", "no-referrer"),
        ("cross-origin-opener-policy", "same-origin"),
        ("cross-origin-resource-policy", "same-origin"),
        ("permissions-policy", PERMISSIONS_POLICY),
        ("x-frame-options", "DENY"),
        ("x-robots-tag", "noindex, nofollow"),
    ]
    if secure:
        pairs.append(("strict-transport-security", HSTS))
    return [(k.encode("ascii"), v.encode("ascii")) for k, v in pairs]


#: Names the security-headers layer owns: whatever a route set for them is replaced.
_MANAGED: Final = frozenset(
    {
        b"content-security-policy",
        b"x-content-type-options",
        b"referrer-policy",
        b"cross-origin-opener-policy",
        b"cross-origin-resource-policy",
        b"permissions-policy",
        b"x-frame-options",
        b"x-robots-tag",
        b"strict-transport-security",
        b"cache-control",
        b"server",  # a route never sets it; uvicorn adds its own (``--no-server-header``)
        b"x-powered-by",
    }
)


def canonical_not_found() -> Response:
    """The one 404 the panel ever shows to a stranger (foreign IP, unknown route, /docs ...)."""
    return PlainTextResponse("Not Found", status_code=404)


def _bad_request() -> Response:
    return Response(status_code=400)


async def _send_response(response: Response, scope: Scope, receive: Receive, send: Send) -> None:
    if scope["type"] == "websocket":
        await receive()
        await send({"type": "websocket.close", "code": 1008})
        return
    await response(scope, receive, send)


def _state(scope: Scope) -> dict[str, object]:
    state: dict[str, object] = scope.setdefault("state", {})
    return state


def _header_values(headers: Iterable[tuple[bytes, bytes]], name: bytes) -> list[str]:
    return [v.decode("latin-1") for k, v in headers if k.lower() == name]


# ---------------------------------------------------------------------------
# Client IP and allowlist
# ---------------------------------------------------------------------------

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address


def normalize_ip(raw: str) -> IPAddress | None:
    """Parse one textual IP; IPv4-mapped IPv6 becomes IPv4. ``None`` for anything else.

    Strict on purpose: ASCII only, no zone id (``%eth0``), no brackets or port, no surrounding or
    inner whitespace (the caller strips the header value), no leading-zero IPv4 octets.
    """
    if not raw or not raw.isascii() or any(c in raw for c in "%[]/ \t\r\n"):
        return None
    try:
        ip = ipaddress.ip_address(raw)
    except ValueError:
        return None
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    return ip


@dataclass(frozen=True, slots=True)
class ClientResolution:
    """Outcome of :func:`resolve_client_ip`: the IP, or why the request must be refused."""

    ip: IPAddress | None = None
    error: Literal["bad_request", "forbidden"] | None = None


def resolve_client_ip(
    settings: Settings,
    headers: Iterable[tuple[bytes, bytes]],
    peer: tuple[str, int] | None,
) -> ClientResolution:
    """Apply the X-Forwarded-For + allowlist rules of the module docstring."""
    forwarded = _header_values(headers, b"x-forwarded-for")
    if not forwarded:
        if settings.env != "dev":  # prod and staging: never trust the TCP peer
            return ClientResolution(error="bad_request")
        peer_ip = normalize_ip(peer[0]) if peer else None
        if peer_ip is None:
            return ClientResolution(error="bad_request")
        candidate: IPAddress | None = peer_ip
    else:
        values = [part.strip() for line in forwarded for part in line.split(",")]
        if len(values) != settings.access.xff_values_expected:
            return ClientResolution(error="bad_request")
        candidate = normalize_ip(values[0])
        if candidate is None:
            return ClientResolution(error="bad_request")
    if not any(candidate in net for net in settings.access.allowed_admin_ips):
        return ClientResolution(error="forbidden")
    return ClientResolution(ip=candidate)


class ClientIPAllowlistMiddleware:
    """Resolve the client IP and refuse everybody outside ``access.allowed_admin_ips``."""

    def __init__(self, app: ASGIApp, *, settings: Settings) -> None:
        self.app = app
        self.settings = settings

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] not in ("http", "websocket"):
            await self.app(scope, receive, send)
            return
        result = resolve_client_ip(self.settings, scope.get("headers", []), scope.get("client"))
        if result.ip is None:
            if result.error == "bad_request":
                logger.warning("rejected request: X-Forwarded-For missing or malformed (400)")
                await _send_response(_bad_request(), scope, receive, send)
            else:
                await _send_response(canonical_not_found(), scope, receive, send)
            return
        _state(scope)[_CLIENT_IP_KEY] = str(result.ip)
        # Domain code audits with only an actor; this gives those rows the client IP and request id.
        token = set_audit_context(ip=str(result.ip), request_id=request_id_var.get())
        try:
            await self.app(scope, receive, send)
        finally:
            reset_audit_context(token)


# ---------------------------------------------------------------------------
# Request id, headers, safety net
# ---------------------------------------------------------------------------


class RequestIdMiddleware:
    """Give every request an id (``scope["state"]["request_id"]`` and :data:`request_id_var`)."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] not in ("http", "websocket"):
            await self.app(scope, receive, send)
            return
        request_id = uuid.uuid4().hex[:16]
        _state(scope)[_REQUEST_ID_KEY] = request_id
        token = request_id_var.set(request_id)
        try:
            await self.app(scope, receive, send)
        finally:
            request_id_var.reset(token)


class SecurityHeadersMiddleware:
    """Add the security headers to every response and set ``Cache-Control``.

    ``Cache-Control`` is ``no-store`` everywhere, except successful (200/206/304) responses under
    ``/static/`` which get ``public, max-age=3600``. Error responses under ``/static`` stay
    ``no-store`` so that a stranger's 404 there equals any other 404.
    """

    def __init__(self, app: ASGIApp, *, secure: bool) -> None:
        self.app = app
        self._headers = security_headers(secure=secure)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        path: str = scope.get("path", "")

        async def send_with_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                status = int(message["status"])
                cacheable = path.startswith(STATIC_PREFIX) and status in (200, 206, 304)
                cache = STATIC_CACHE_CONTROL if cacheable else NO_STORE
                headers = [
                    (k, v) for k, v in message.get("headers", []) if k.lower() not in _MANAGED
                ]
                headers.extend(self._headers)
                headers.append((b"cache-control", cache.encode("ascii")))
                message = {**message, "headers": headers}
            await send(message)

        await self.app(scope, receive, send_with_headers)


class SafetyNetMiddleware:
    """Turn any unhandled exception into a generic Russian 500 page (no details, no traceback).

    The exception is logged (the root handler redacts secrets) together with the request id, which
    the page shows so the admin can find the log line. If the response already started, nothing
    can be changed: the exception is re-raised so the server drops the connection.
    """

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        started = False

        async def tracking_send(message: Message) -> None:
            nonlocal started
            if message["type"] == "http.response.start":
                started = True
            await send(message)

        try:
            await self.app(scope, receive, tracking_send)
        except Exception as exc:
            request_id = str(_state(scope).get(_REQUEST_ID_KEY, "-"))
            if isinstance(exc, ClientDisconnect):
                logger.info("client disconnected (request %s)", request_id)
                return
            logger.error("unhandled exception (request %s)", request_id, exc_info=exc)
            if started:
                raise
            await error_response(500, request_id=request_id)(scope, receive, tracking_send)


# ---------------------------------------------------------------------------
# CSRF header checks, body limit, login rate limit
# ---------------------------------------------------------------------------


def normalize_origin(value: str, *, allow_path: bool = False) -> str | None:
    """``scheme://host[:port]`` in lowercase without the default port; ``None`` if not an origin.

    A real ``Origin`` header has no path (``allow_path=False``); ``allow_path=True`` is for turning
    a configured ``base_url`` such as ``https://panel.example.com/`` into its origin.
    """
    try:
        parts = urlsplit(value.strip())
        host = parts.hostname
        port = parts.port
    except ValueError:
        return None
    if parts.scheme not in ("http", "https") or not host or parts.username or parts.password:
        return None
    if not allow_path and (parts.path not in ("", "/") or parts.query or parts.fragment):
        return None
    default = 443 if parts.scheme == "https" else 80
    shown_host = f"[{host}]" if ":" in host else host
    suffix = "" if port in (None, default) else f":{port}"
    return f"{parts.scheme}://{shown_host.lower()}{suffix}"


def origin_violation(headers: Iterable[tuple[bytes, bytes]], base_url: str) -> str | None:
    """Reason a non-safe request must be refused on header grounds alone, else ``None``.

    * ``Sec-Fetch-Site: cross-site`` is refused.
    * Any ``Origin`` other than the panel's own is refused.
    * ``Origin: null`` is accepted only when ``Sec-Fetch-Site`` is absent or ``same-origin``.
      Because the panel sends ``Referrer-Policy: no-referrer`` (design 11.2), browsers put
      ``Origin: null`` on *same-origin* form POSTs (Fetch spec, "append a request Origin header":
      no-referrer turns the origin into ``null`` for non-CORS requests), so refusing it would make
      the login form unusable. A cross-origin ``null`` (sandboxed iframe, ``data:`` URL) comes with
      ``cross-site``/``same-site`` and is still refused; the CSRF token must match in any case.
    * A missing ``Origin`` is fine: the token alone decides.

    ``Sec-Fetch-Site`` is a single token in every browser, but a header may legally repeat or hold
    a comma list (``same-origin, cross-site`` as built by an intermediary): every element counts,
    so one ``cross-site`` anywhere refuses the request, and ``Origin: null`` needs *every* element
    to be ``same-origin``.
    """
    fetch_sites = [
        part.strip().lower()
        for value in _header_values(headers, b"sec-fetch-site")
        for part in value.split(",")
    ]
    if "cross-site" in fetch_sites:
        return "sec-fetch-site: cross-site"
    expected = normalize_origin(base_url, allow_path=True)
    for value in _header_values(headers, b"origin"):
        if value.strip().lower() == "null":
            if all(site == "same-origin" for site in fetch_sites):
                continue
            return "origin null outside a same-origin context"
        if expected is None or normalize_origin(value) != expected:
            return "origin mismatch"
    return None


def tokens_match(expected: str | None, supplied: str | None) -> bool:
    """Constant-time comparison of two CSRF tokens; empty or missing never matches."""
    if not expected or not supplied:
        return False
    return hmac.compare_digest(
        expected.encode("utf-8", "replace"), supplied.encode("utf-8", "replace")
    )


class OriginGuardMiddleware:
    """Refuse non-safe requests with a cross-site ``Sec-Fetch-Site`` or a foreign ``Origin``."""

    def __init__(self, app: ASGIApp, *, base_url: str) -> None:
        self.app = app
        self.base_url = base_url

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or scope["method"] in SAFE_METHODS:
            await self.app(scope, receive, send)
            return
        reason = origin_violation(scope.get("headers", []), self.base_url)
        if reason is not None:
            request_id = str(_state(scope).get(_REQUEST_ID_KEY, "-"))
            logger.warning("csrf: %s (request %s, %s)", reason, request_id, scope["method"])
            response = error_response(
                403, message="Запрос отклонён: он пришёл с другого сайта.", request_id=request_id
            )
            await response(scope, receive, send)
            return
        await self.app(scope, receive, send)


def _declared_length_exceeds(value: str, limit: int) -> bool:
    """True if a ``Content-Length`` value is a number above ``limit``; anything else is ``False``.

    Digits only (ASCII). More than 18 significant digits is above any limit and is never handed to
    ``int()``: Python refuses to convert more than 4300 digits, and an exception here would turn a
    hostile header into a 500 instead of a 413 (uvicorn rejects such values itself, another ASGI
    server may not).
    """
    if not (value.isascii() and value.isdigit()):
        return False
    significant = value.lstrip("0")
    return len(significant) > 18 or int(significant or "0") > limit


class BodyLimitMiddleware:
    """Cap request bodies: 1 MiB for forms, 12 MiB for ``multipart/form-data`` (``413``)."""

    def __init__(
        self, app: ASGIApp, *, form_limit: int = MAX_FORM_BODY, upload_limit: int = MAX_UPLOAD_BODY
    ) -> None:
        self.app = app
        self.form_limit = form_limit
        self.upload_limit = upload_limit

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or scope["method"] in SAFE_METHODS:
            await self.app(scope, receive, send)
            return
        headers = scope.get("headers", [])
        ctype = next(iter(_header_values(headers, b"content-type")), "").lower()
        limit = self.upload_limit if ctype.startswith("multipart/form-data") else self.form_limit
        too_large = error_response(413)
        length = next(iter(_header_values(headers, b"content-length")), "")
        if _declared_length_exceeds(length, limit):
            await too_large(scope, receive, send)
            return

        received = 0
        responded = False
        app_started = False

        async def limited_receive() -> Message:
            nonlocal received, responded
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > limit and not app_started:
                    if not responded:
                        responded = True
                        await too_large(scope, receive, send)
                    return {"type": "http.disconnect"}
            return message

        async def guarded_send(message: Message) -> None:
            nonlocal app_started
            if responded:
                return  # the 413 already went out; swallow what the aborted handler tries to send
            if message["type"] == "http.response.start":
                app_started = True
            await send(message)

        await self.app(scope, limited_receive, guarded_send)


class SlidingWindowLimiter:
    """``limit`` events per ``window_s`` seconds per key (in memory; the web unit is one process).

    :meth:`check` returns ``0`` and records the event, or the seconds to wait (>= 1) without
    recording it, so a client that keeps hammering recovers as soon as its window clears.
    """

    def __init__(self, limit: int, window_s: int = 60) -> None:
        self.limit = limit
        self.window_s = window_s
        self._events: dict[str, deque[int]] = {}

    def check(self, key: str, now: int) -> int:
        events = self._events.setdefault(key, deque())
        while events and events[0] <= now - self.window_s:
            events.popleft()
        if len(events) >= self.limit:
            return max(1, events[0] + self.window_s - now)
        events.append(now)
        if len(self._events) > 4096:  # only allow-listed IPs get here; this is a safety valve
            self._events = {
                k: v for k, v in self._events.items() if v and v[-1] > now - self.window_s
            }
        return 0


class LoginRateLimitMiddleware:
    """``/login`` is limited to ``login_rate_per_min`` requests per minute per client IP (429)."""

    def __init__(self, app: ASGIApp, *, limiter: SlidingWindowLimiter, clock: Clock) -> None:
        self.app = app
        self.limiter = limiter
        self.clock = clock

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or scope.get("path", "").rstrip("/") != "/login":
            await self.app(scope, receive, send)
            return
        ip = str(_state(scope).get(_CLIENT_IP_KEY, ""))
        wait = self.limiter.check(ip, self.clock.now())
        if wait:
            request_id = str(_state(scope).get(_REQUEST_ID_KEY, "-"))
            logger.warning("login rate limit exceeded (request %s)", request_id)
            response = error_response(
                429,
                message="Слишком много запросов к странице входа. Подождите минуту и повторите.",
                request_id=request_id,
                headers={"Retry-After": str(wait)},
            )
            await response(scope, receive, send)
            return
        await self.app(scope, receive, send)
