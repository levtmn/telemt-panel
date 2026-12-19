"""FastAPI dependencies, the auth/CSRF guard and the ``render`` helper (design 11.2).

How a page module plugs in (see ``mtpanel.web.routes``)::

    from fastapi import APIRouter
    from mtpanel.web.deps import CurrentAdmin, DbSession, Sessionmaker, render
    from mtpanel.web.nav import NavItem

    router = APIRouter()
    NAV = [NavItem("Пользователи", "/users", order=10)]

    @router.get("/users")
    async def users(request: Request, admin: CurrentAdmin, db: DbSession):
        return render(request, "users/list.html", rows=...)

    @router.post("/users/{user_id}/disable")
    async def disable(request: Request, user_id: int, admin: CurrentAdmin, sm: Sessionmaker):
        async with write_tx(sm) as session:            # mutations: write_tx, audited, one tx
            await users.set_status(session, user_id, actor=admin.actor, ...)
        flash(request, "Пользователь отключён")
        return RedirectResponse("/users", status_code=303)   # Post/Redirect/Get

Secure by default. :func:`guard` is a *global* dependency (``FastAPI(dependencies=[...])``), so
every route of every router, including ones written later, gets:

* authentication: a request without a valid session is redirected to ``/login`` (htmx: ``401`` +
  ``HX-Redirect``). Opt out only with the :func:`public` decorator (login, health);
* CSRF for every non-GET/HEAD/OPTIONS request: the session's synchronizer token must arrive as the
  form field ``csrf_token`` or the ``X-CSRF-Token`` header (htmx sends it via ``hx-headers`` on
  ``<body>``), compared in constant time. Public non-safe routes (``/login``) use a double-submit
  cookie instead. Missing/wrong token: ``403``.

Live pages. A ``GET`` that htmx sends on its own (``hx-trigger="every 5s"``, lazy loading) does not
extend the session (``mtpanel.web.session.is_background_poll``): the 8 h idle timeout must also end
a session whose browser tab is left open on a polling page. Nothing has to be added to such
requests; once the session is gone the poll gets ``401`` + ``HX-Redirect`` to the login page.

``tests/integration/test_web_csrf.py`` walks ``app.routes`` and posts to every mutating route
without a token, so a new route that bypasses the guard fails the build.
"""

from __future__ import annotations

import logging
from collections.abc import AsyncIterator, Callable
from typing import Annotated, Any, Final

from fastapi import Depends
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from starlette.requests import Request

from mtpanel.config import Settings
from mtpanel.db.engine import read_session
from mtpanel.timeutil import Clock
from mtpanel.web.errors import AuthRequired, WebError
from mtpanel.web.flash import flash
from mtpanel.web.security import SAFE_METHODS, request_id_var, tokens_match
from mtpanel.web.session import AuthContext, client_ip, read_anon_csrf, resolve_auth
from mtpanel.web.templating import render

__all__ = [
    "CurrentAdmin",
    "DbSession",
    "Sessionmaker",
    "client_ip",
    "current_admin",
    "flash",
    "get_clock",
    "get_session",
    "get_sessionmaker",
    "get_settings",
    "guard",
    "is_public",
    "public",
    "render",
]

logger = logging.getLogger("mtpanel.web.deps")

PUBLIC_ATTR: Final = "__mtpanel_public__"
CSRF_FORM_FIELD: Final = "csrf_token"
CSRF_HEADER: Final = "x-csrf-token"


def public[F: Callable[..., Any]](func: F) -> F:
    """Mark a route function as reachable without a session (login page, health check).

    Apply *below* the router decorator: ``@router.get("/x")`` then ``@public``.
    """
    setattr(func, PUBLIC_ATTR, True)
    return func


def is_public(request: Request) -> bool:
    return bool(getattr(request.scope.get("endpoint"), PUBLIC_ATTR, False))


async def current_admin(request: Request) -> AuthContext:
    """The authenticated admin or :class:`AuthRequired` (redirect to ``/login``)."""
    context = await resolve_auth(request)
    if context is None:
        raise AuthRequired
    return context


async def _supplied_token(request: Request) -> str | None:
    header = request.headers.get(CSRF_HEADER)
    if header:
        return header
    content_type = request.headers.get("content-type", "").lower()
    if content_type.startswith(("application/x-www-form-urlencoded", "multipart/form-data")):
        value = (await request.form()).get(CSRF_FORM_FIELD)
        return value if isinstance(value, str) else None
    return None


def _csrf_failure(request: Request, why: str) -> WebError:
    logger.warning(
        "csrf token rejected (%s) %s (request %s)", why, request.method, request_id_var.get()
    )
    return WebError(
        403,
        "Токен безопасности отсутствует или недействителен. "
        "Обновите страницу и повторите действие.",
    )


async def guard(request: Request) -> None:
    """Global dependency: default-deny authentication plus CSRF (see the module docstring)."""
    public_route = is_public(request)
    context = await resolve_auth(request)
    if context is None and not public_route:
        raise AuthRequired
    if request.method in SAFE_METHODS:
        return
    supplied = await _supplied_token(request)
    if public_route:  # no session to hold a token: double-submit cookie
        if not tokens_match(read_anon_csrf(request), supplied):
            raise _csrf_failure(request, "anonymous")
        return
    assert context is not None  # narrowed above  # noqa: S101
    if not tokens_match(context.csrf_token, supplied):
        raise _csrf_failure(request, "session")


def get_settings(request: Request) -> Settings:
    settings: Settings = request.app.state.settings
    return settings


def get_clock(request: Request) -> Clock:
    clock: Clock = request.app.state.clock
    return clock


def get_sessionmaker(request: Request) -> async_sessionmaker[AsyncSession]:
    sm: async_sessionmaker[AsyncSession] | None = request.app.state.sessionmaker
    if sm is None:
        raise RuntimeError("database not initialised: the app lifespan has not run")
    return sm


async def get_session(request: Request) -> AsyncIterator[AsyncSession]:
    """A **read-only** session for the request (deferred ``BEGIN``, ``query_only``).

    Writing through it fails loudly; mutations open their own ``write_tx(sm)`` (the
    :data:`Sessionmaker` dependency) so the write lock is held only for the change itself.

    The session holds one pooled connection until the response is done. A write endpoint
    should therefore take only :data:`Sessionmaker` (one connection inside ``write_tx``), not
    ``DbSession`` as well: many requests each holding a read connection while waiting for a
    second one for ``write_tx`` could exhaust the pool.
    """
    async with read_session(get_sessionmaker(request)) as session:
        yield session


CurrentAdmin = Annotated[AuthContext, Depends(current_admin)]
DbSession = Annotated[AsyncSession, Depends(get_session)]
Sessionmaker = Annotated[async_sessionmaker[AsyncSession], Depends(get_sessionmaker)]
