"""The web application factory (design 1.2, 11).

Run as ``uvicorn mtpanel.web.app:create_app --factory --uds /run/mtpanel-web/web.sock --workers 1
--no-proxy-headers --no-access-log --no-server-header``. The client IP never comes from uvicorn's
proxy handling but from :class:`~mtpanel.web.security.ClientIPAllowlistMiddleware`.

``create_app`` wires, outermost first: request id, security headers, exception safety net, client
IP allowlist, Origin/Sec-Fetch-Site guard, body limits, ``/login`` rate limit (see
``mtpanel.web.security``), then the router with the global auth/CSRF guard
(``mtpanel.web.deps.guard``). OpenAPI, ``/docs`` and ``/redoc`` are disabled, so they are unknown
routes (the same 404 as everything else).

Route modules are discovered (see ``mtpanel.web.routes``); ``app.state`` carries ``settings``,
``clock``, ``sessionmaker`` (injected, or created in the lifespan from ``settings.paths.db_path``),
``nav``, ``flashes`` and ``login_limiter``.
"""

from __future__ import annotations

import importlib
import logging
import os
import pkgutil
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from urllib.parse import quote, urlsplit

from fastapi import APIRouter, Depends, FastAPI
from fastapi.exceptions import RequestValidationError
from fastapi.staticfiles import StaticFiles
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.requests import Request
from starlette.responses import RedirectResponse, Response

from mtpanel.config import Settings, load_settings
from mtpanel.db.engine import make_engine, make_sessionmaker
from mtpanel.domain import auth
from mtpanel.logging_setup import setup_logging
from mtpanel.timeutil import Clock, SystemClock
from mtpanel.web import routes as routes_package
from mtpanel.web.deps import guard
from mtpanel.web.errors import AuthRequired, WebError
from mtpanel.web.flash import FlashStore
from mtpanel.web.nav import NavItem
from mtpanel.web.prefix import PathPrefixMiddleware
from mtpanel.web.security import (
    BodyLimitMiddleware,
    ClientIPAllowlistMiddleware,
    LoginRateLimitMiddleware,
    OriginGuardMiddleware,
    RequestIdMiddleware,
    SafetyNetMiddleware,
    SecurityHeadersMiddleware,
    SlidingWindowLimiter,
    canonical_not_found,
    request_id_var,
    security_headers,
)
from mtpanel.web.session import clear_session_cookie, session_cookie_name
from mtpanel.web.templating import (
    STATIC_DIR,
    STATUS_TEXT_RU,
    error_response,
    render,
    request_target,
)

__all__ = ["create_app", "discover_routes"]

logger = logging.getLogger("mtpanel.web.app")


def discover_routes() -> tuple[list[APIRouter], list[NavItem]]:
    """Import every module of ``mtpanel.web.routes`` and collect its ``router`` and ``NAV``.

    Deterministic (modules sorted by name, ``_private`` ones skipped). An import error or a
    malformed ``NAV`` is raised, never swallowed: a half-registered panel must not start.
    """
    routers: list[APIRouter] = []
    nav: list[NavItem] = []
    for info in sorted(pkgutil.iter_modules(routes_package.__path__), key=lambda m: m.name):
        if info.name.startswith("_"):
            continue
        module = importlib.import_module(f"{routes_package.__name__}.{info.name}")
        router = getattr(module, "router", None)
        if isinstance(router, APIRouter):
            routers.append(router)
        items = getattr(module, "NAV", None)
        if items is not None:
            if not isinstance(items, list) or not all(isinstance(i, NavItem) for i in items):
                raise TypeError(f"{module.__name__}.NAV must be a list[NavItem]")
            nav.extend(items)
    nav.sort(key=lambda item: (item.order, item.label_ru, item.href))
    return routers, nav


# ---------------------------------------------------------------------------
# Exception handlers
# ---------------------------------------------------------------------------


def _wants_htmx(request: Request) -> bool:
    return request.headers.get("hx-request", "").lower() == "true"


def _error_page(
    request: Request,
    status_code: int,
    *,
    message: str | None = None,
    headers: dict[str, str] | None = None,
) -> Response:
    """Error page; with the admin's layout when a session was resolved, standalone otherwise."""
    if getattr(request.state, "auth", None) is not None and not _wants_htmx(request):
        title, text = STATUS_TEXT_RU.get(status_code, ("Ошибка", "Запрос не удалось выполнить."))
        return render(
            request,
            "error.html",
            status_code=status_code,
            headers=headers,
            code=status_code,
            title=title,
            message=message or text,
            request_id=request_id_var.get() if status_code >= 500 else None,
        )
    return error_response(
        status_code, message=message, request_id=request_id_var.get(), headers=headers
    )


async def _http_exception(request: Request, exc: Exception) -> Response:
    assert isinstance(exc, StarletteHTTPException)  # noqa: S101
    matched = request.scope.get("endpoint") is not None
    headers = dict(exc.headers or {})
    if exc.status_code == 404 and not (matched and getattr(request.state, "auth", None)):
        # Unknown route, /static miss, or a 404 for an anonymous caller: the canonical 404, which
        # is also what a stranger's IP gets (the panel's existence is not revealed).
        return canonical_not_found()
    return _error_page(request, exc.status_code, headers=headers)


async def _validation_error(request: Request, exc: Exception) -> Response:
    # The default handler would echo the submitted input (passwords included) in a JSON body.
    return _error_page(request, 422)


async def _web_error(request: Request, exc: Exception) -> Response:
    assert isinstance(exc, WebError)  # noqa: S101
    return _error_page(request, exc.status_code, message=exc.message_ru)


def _return_path(request: Request) -> str | None:
    """Where the admin should land after logging in again, or ``None`` (plain ``/login``).

    A plain ``GET`` returns to the page that was asked for. An htmx request usually targets a
    *fragment* endpoint (a table body, a live counter); returning to that would show a bare
    fragment after the login, so the page the browser is on (``HX-Current-URL``) is used instead.
    A boosted navigation (``HX-Boosted``) is a real page request and keeps its own URL. Other
    methods return nowhere in particular. ``safe_next`` re-validates whatever is chosen here when
    the login page is opened.
    """
    if _wants_htmx(request) and request.headers.get("hx-boosted", "").lower() != "true":
        try:
            current = urlsplit(request.headers.get("hx-current-url", ""))
        except ValueError:
            return None
        if not current.path.startswith("/"):
            return None
        return current.path + (f"?{current.query}" if current.query else "")
    if request.method in ("GET", "HEAD"):
        return request_target(request)
    return None


async def _auth_required(request: Request, exc: Exception) -> Response:
    settings: Settings = request.app.state.settings
    target = "/login"
    path = _return_path(request)
    if path is not None and len(path) <= 1024:
        target = f"/login?next={quote(path, safe='')}"
    if _wants_htmx(request):
        response: Response = Response(status_code=401, headers={"HX-Redirect": target})
    else:
        response = RedirectResponse(target, status_code=303)
    if request.cookies.get(session_cookie_name(settings)):
        clear_session_cookie(response, settings)  # a dead cookie: drop it
    return response


async def _last_resort(request: Request, exc: Exception) -> Response:
    """Starlette's outermost handler; the safety-net middleware normally answers first."""
    logger.error("unhandled exception (request %s)", request_id_var.get(), exc_info=exc)
    response = error_response(500, request_id=request_id_var.get())
    settings: Settings = request.app.state.settings
    for key, value in security_headers(secure=settings.secure_cookies):
        response.raw_headers.append((key, value))
    response.headers["cache-control"] = "no-store"
    return response


# ---------------------------------------------------------------------------
# Factory
# ---------------------------------------------------------------------------


@asynccontextmanager
async def _lifespan(app: FastAPI) -> AsyncIterator[None]:
    owned: AsyncEngine | None = None
    if app.state.sessionmaker is None:
        setup_logging(os.environ.get("MTPANEL_LOG_LEVEL", "INFO"))
        owned = make_engine(app.state.settings.paths.db_path)
        app.state.engine = owned
        app.state.sessionmaker = make_sessionmaker(owned)
    await auth.warm_up()
    try:
        yield
    finally:
        if owned is not None:
            await owned.dispose()
            app.state.sessionmaker = None
            app.state.engine = None


def create_app(
    settings: Settings | None = None,
    *,
    clock: Clock | None = None,
    sessionmaker: async_sessionmaker[AsyncSession] | None = None,
) -> FastAPI:
    """Build the application (see the module docstring).

    ``settings=None`` loads ``$MTPANEL_CONFIG`` / ``/etc/mtpanel/mtpanel.toml``. Tests inject
    ``settings``, a ``FakeClock`` and a ``sessionmaker``; then the lifespan does not touch the
    database file.
    """
    settings = settings or load_settings()
    clock = clock or SystemClock()

    # ``redirect_slashes=False``: Starlette would answer ``/healthz/`` with a 307 whose ``Location``
    # is built from the Host header and the *ASGI* scheme. Uvicorn runs without ``--proxy-headers``
    # behind Caddy, so that scheme is always ``http`` and the redirect would downgrade an https
    # panel to ``http://`` (and reflect an attacker-chosen Host). A trailing slash is simply a
    # different, unknown path: the canonical 404.
    app = FastAPI(
        title="mtpanel",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        redirect_slashes=False,
        lifespan=_lifespan,
        dependencies=[Depends(guard)],
    )
    routers, nav = discover_routes()
    app.state.settings = settings
    app.state.clock = clock
    app.state.sessionmaker = sessionmaker
    app.state.engine = None
    app.state.nav = tuple(nav)
    app.state.flashes = FlashStore()
    app.state.login_limiter = SlidingWindowLimiter(settings.sessions.login_rate_per_min, 60)

    for router in routers:
        app.include_router(router)
    app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")

    app.add_exception_handler(AuthRequired, _auth_required)
    app.add_exception_handler(WebError, _web_error)
    app.add_exception_handler(RequestValidationError, _validation_error)
    app.add_exception_handler(StarletteHTTPException, _http_exception)
    app.add_exception_handler(Exception, _last_resort)

    # Starlette puts the last added middleware outermost: add innermost first.
    app.add_middleware(LoginRateLimitMiddleware, limiter=app.state.login_limiter, clock=clock)
    app.add_middleware(BodyLimitMiddleware)
    app.add_middleware(OriginGuardMiddleware, base_url=settings.base_url)
    app.add_middleware(ClientIPAllowlistMiddleware, settings=settings)
    app.add_middleware(SafetyNetMiddleware)
    app.add_middleware(SecurityHeadersMiddleware, secure=settings.secure_cookies)
    app.add_middleware(RequestIdMiddleware)
    if settings.path_prefix:
        # outermost: everything inside keeps using root-relative paths (mtpanel.web.prefix)
        app.add_middleware(PathPrefixMiddleware, prefix=settings.path_prefix)
    return app
