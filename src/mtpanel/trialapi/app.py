"""The trial API application (T16): a minimal ASGI app, separate from the admin panel.

Why separate
------------
The admin app (``mtpanel.web.app``) is reachable only from the owner's address, behind Caddy. The
website form needs two public-ish endpoints, so they live in their own process (``mtpanel trial
serve``, unit ``mtpanel-trial``) on their own listener (``[trial] listen``, the control host's
address on the tunnel to the front) and share nothing with the admin UI: no templates, no
cookies, no sessions, no static files, no docs, no admin routes.

What it serves
--------------
``POST /api/trial/request`` ``{email, consent, website}`` and ``POST /api/trial/verify``
``{email, code}`` (also as ``/request`` and ``/verify``), JSON in, JSON out, the old
``telemt-trial`` responses (``mtpanel.domain.trials`` holds the mapping). Everything else, any other
method and any peer outside ``[trial] allowed_sources`` gets the same plain 404.

Layers, outermost first
-----------------------
peer allowlist (the TCP peer; ``X-Forwarded-For`` is ignored) -> security headers -> body limit
(4 KB, ``413``) -> router. A request body must be a JSON object (``Content-Type:
application/json``), otherwise «Некорректный запрос». The honeypot field ``website``: when it is
filled the answer is ``{"ok": true}`` and nothing is sent.

Nothing from a request (address, code, body) is logged; failures are logged by class name only.
The database is written through ``write_tx`` like the admin app; the master key is needed to
hash addresses and seal codes.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import os
from collections.abc import AsyncIterator, Sequence
from contextlib import asynccontextmanager
from typing import Any, Final

from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker
from starlette.applications import Starlette
from starlette.requests import ClientDisconnect, Request
from starlette.responses import JSONResponse, PlainTextResponse, Response
from starlette.routing import Route
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from mtpanel.config import IPNetwork, Settings, load_settings
from mtpanel.crypto import SecretBox, load_master_key
from mtpanel.db.engine import make_engine, make_sessionmaker, write_tx
from mtpanel.domain import trials
from mtpanel.logging_setup import setup_logging
from mtpanel.timeutil import Clock, SystemClock

__all__ = ["MAX_BODY_BYTES", "PathAllowlistMiddleware", "create_app", "peer_allowed"]

logger = logging.getLogger("mtpanel.trialapi")

#: Request bodies above this are refused (the real ones are a few dozen bytes).
MAX_BODY_BYTES: Final = 4096

_HEADERS: Final = (
    (b"cache-control", b"no-store"),
    (b"x-content-type-options", b"nosniff"),
    (b"referrer-policy", b"no-referrer"),
    (b"x-frame-options", b"DENY"),
    (b"content-security-policy", b"default-src 'none'; frame-ancestors 'none'"),
    (b"cross-origin-resource-policy", b"same-origin"),
    (b"x-robots-tag", b"noindex, nofollow"),
)
_MANAGED_HEADERS: Final = frozenset({k for k, _ in _HEADERS} | {b"server", b"x-powered-by"})


def peer_allowed(host: str | None, networks: Sequence[IPNetwork]) -> bool:
    """Is the TCP peer ``host`` inside one of ``networks``? (an IPv4-mapped IPv6 peer counts as
    its IPv4 address; anything that is not an IP address, or no peer at all, is refused)."""
    if not host:
        return False
    try:
        address: ipaddress.IPv4Address | ipaddress.IPv6Address = ipaddress.ip_address(host)
    except ValueError:
        return False
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    return any(address.version == net.version and address in net for net in networks)


def _not_found() -> Response:
    return PlainTextResponse("Not Found", status_code=404)


class PathAllowlistMiddleware:
    """Answers the canonical 404 to every peer that is not in ``allowed_sources``.

    The peer is ``scope["client"]`` (the TCP peer; uvicorn runs with ``--no-proxy-headers`` so it is
    never rewritten). ``X-Forwarded-For`` and friends are not looked at.
    """

    def __init__(self, app: ASGIApp, *, networks: Sequence[IPNetwork]) -> None:
        self.app = app
        self.networks = tuple(networks)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "lifespan":
            await self.app(scope, receive, send)
            return
        client = scope.get("client")
        host = client[0] if client else None
        if scope["type"] != "http" or not peer_allowed(host, self.networks):
            if scope["type"] == "websocket":
                await receive()
                await send({"type": "websocket.close", "code": 1008})
                return
            await _not_found()(scope, receive, send)
            return
        await self.app(scope, receive, send)


class SecurityHeadersMiddleware:
    """Adds the fixed headers to every response and drops ``Set-Cookie`` (no cookies, ever)."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        async def guarded_send(message: Message) -> None:
            if message["type"] == "http.response.start":
                headers = [
                    (k, v)
                    for k, v in message.get("headers", [])
                    if k.lower() not in _MANAGED_HEADERS and k.lower() != b"set-cookie"
                ]
                headers.extend(_HEADERS)
                message = {**message, "headers": headers}
            await send(message)

        await self.app(scope, receive, guarded_send)


def _declared_too_large(value: bytes) -> bool:
    text = value.decode("latin-1").strip()
    if not (text.isascii() and text.isdigit()):
        return False
    significant = text.lstrip("0")
    return len(significant) > 18 or int(significant or "0") > MAX_BODY_BYTES


class BodyLimitMiddleware:
    """``413`` for a body above :data:`MAX_BODY_BYTES` (declared, or counted while it streams)."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        too_large = JSONResponse({"ok": False, "error": "Некорректный запрос"}, status_code=413)
        for key, value in scope.get("headers", []):
            if key.lower() == b"content-length" and _declared_too_large(value):
                await too_large(scope, receive, send)
                return
        received = 0
        responded = False
        started = False

        async def limited_receive() -> Message:
            nonlocal received, responded
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > MAX_BODY_BYTES and not started:
                    if not responded:
                        responded = True
                        await too_large(scope, receive, send)
                    return {"type": "http.disconnect"}
            return message

        async def guarded_send(message: Message) -> None:
            nonlocal started
            if responded:
                return
            if message["type"] == "http.response.start":
                started = True
            await send(message)

        await self.app(scope, limited_receive, guarded_send)


def _reply(status: int, body: dict[str, Any]) -> Response:
    return JSONResponse(body, status_code=status)


async def _json_object(request: Request) -> dict[str, Any] | None:
    """The request body as a JSON object, or ``None`` (not JSON, not an object, wrong type)."""
    content_type = request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
    if content_type != "application/json":
        return None
    try:
        data = json.loads(await request.body())
    except (ValueError, RecursionError, UnicodeDecodeError, ClientDisconnect):
        return None  # also: the body limit cut the stream
    return data if isinstance(data, dict) else None


class _State:
    """What the handlers need, kept on ``app.state``."""

    def __init__(
        self,
        settings: Settings,
        clock: Clock,
        sessionmaker: async_sessionmaker[AsyncSession] | None,
        box: SecretBox | None,
    ) -> None:
        self.settings = settings
        self.clock = clock
        self.sessionmaker = sessionmaker
        self.box = box


async def _request(request: Request) -> Response:
    state: _State = request.app.state.trial
    body = await _json_object(request)
    if body is None:
        return _reply(*trials.request_response(trials.RequestOutcome.BAD_JSON))
    website = body.get("website")
    if website not in (None, "", False):  # the honeypot: a bot fills every field
        return _reply(*trials.request_response(trials.RequestOutcome.SENT))
    outcome = trials.RequestOutcome.SEND_FAILED
    try:
        assert state.sessionmaker is not None  # noqa: S101 - set by the lifespan
        async with write_tx(state.sessionmaker) as session:
            result = await trials.request_code(
                session,
                body.get("email"),
                source="web",
                consent=body.get("consent"),
                now=state.clock.now(),
                box=state.box,
                settings=state.settings,
            )
        outcome = result.outcome
    except Exception as exc:  # never a stack trace to the website, never a body in the log
        logger.error("trial request failed (%s)", type(exc).__name__)
    return _reply(*trials.request_response(outcome))


async def _verify(request: Request) -> Response:
    state: _State = request.app.state.trial
    body = await _json_object(request)
    if body is None:
        return _reply(*trials.verify_response(trials.VerifyResult(trials.VerifyOutcome.BAD_JSON)))
    result = trials.VerifyResult(trials.VerifyOutcome.CREATE_FAILED)
    try:
        assert state.sessionmaker is not None  # noqa: S101 - set by the lifespan
        async with write_tx(state.sessionmaker) as session:
            result = await trials.verify_code(
                session,
                body.get("email"),
                body.get("code"),
                source="web",
                now=state.clock.now(),
                box=state.box,
                settings=state.settings,
            )
    except Exception as exc:
        logger.error("trial verify failed (%s)", type(exc).__name__)
        result = trials.VerifyResult(trials.VerifyOutcome.CREATE_FAILED)
    return _reply(*trials.verify_response(result))


async def _no_route(request: Request, exc: Exception) -> Response:
    return _not_found()


async def _last_resort(request: Request, exc: Exception) -> Response:
    logger.error("trial api: unhandled exception (%s)", type(exc).__name__)
    return _reply(502, {"ok": False, "error": "Попробуйте позже."})


def create_app(
    settings: Settings | None = None,
    *,
    clock: Clock | None = None,
    sessionmaker: async_sessionmaker[AsyncSession] | None = None,
    box: SecretBox | None = None,
) -> Starlette:
    """Build the trial API (see the module docstring).

    Tests inject ``settings``, a clock, a ``sessionmaker`` and a ``box``; then the lifespan does
    not touch the database file or the key. In production the lifespan opens the database and
    loads the master key, and refuses to start when the disposable-domain list cannot be read.
    """
    settings = settings or load_settings()
    the_clock = clock or SystemClock()
    state = _State(settings, the_clock, sessionmaker, box)

    @asynccontextmanager
    async def lifespan(app: Starlette) -> AsyncIterator[None]:
        owned: AsyncEngine | None = None
        if state.sessionmaker is None:
            setup_logging(os.environ.get("MTPANEL_LOG_LEVEL", "INFO"))
            owned = make_engine(settings.paths.db_path)
            state.sessionmaker = make_sessionmaker(owned)
        if state.box is None:
            state.box = SecretBox(load_master_key())
        try:
            trials.disposable_domains(settings.trial.disposable_domains_file)
        except trials.TrialConfigError as exc:
            logger.error("trial api: %s; refusing to start", exc)
            raise
        try:
            yield
        finally:
            if owned is not None:
                await owned.dispose()
                state.sessionmaker = None

    routes = [
        Route(path, endpoint, methods=["POST"])
        for path, endpoint in (
            ("/api/trial/request", _request),
            ("/api/trial/verify", _verify),
            ("/request", _request),
            ("/verify", _verify),
        )
    ]
    app = Starlette(
        routes=routes,
        lifespan=lifespan,
        exception_handlers={404: _no_route, 405: _no_route, Exception: _last_resort},
    )
    # ``/request/`` is simply another, unknown path: Starlette's redirect would build a Location
    # from the Host header (a reflected, attacker-chosen host) instead of the plain 404.
    app.router.redirect_slashes = False
    app.state.trial = state
    app.add_middleware(BodyLimitMiddleware)
    app.add_middleware(SecurityHeadersMiddleware)
    app.add_middleware(PathAllowlistMiddleware, networks=settings.trial.allowed_sources)
    return app
