"""Cookies and per-request session resolution (design 11.2).

Session cookie: ``__Host-mtp_sid`` when the panel is served over https (``Secure``, ``Path=/``, no
``Domain``: the ``__Host-`` prefix makes the browser enforce exactly that), ``mtp_sid`` in the http
development setup. Always ``HttpOnly`` and ``SameSite=Strict``. The value is 32 random bytes
(urlsafe); the database only holds its sha256 (``domain.auth``).

A second cookie, ``__Host-mtp_csrf`` / ``mtp_csrf``, carries the *pre-login* CSRF token of the
double-submit scheme that protects ``/login`` (and any other public non-safe route): there is no
session yet, so the token cannot live in ``admin_sessions``.

:func:`resolve_auth` turns the cookie into an :class:`AuthContext` or ``None`` (anonymous). Expired,
revoked and unknown sessions are anonymous; a session presented from another IP is revoked and
audited. ``last_seen_at`` is refreshed at most once a minute, and only by *activity*: a background
poll (an htmx ``GET`` that is not a boosted navigation, e.g. ``hx-trigger="every 5s"`` on a live
page) never extends a session. Otherwise one forgotten browser tab would keep the session alive up
to the 72 h absolute limit and the 8 h idle timeout (design 11.2) would mean nothing on a live page.
"""

from __future__ import annotations

import logging
import re
import secrets
from dataclasses import dataclass
from typing import Final

from starlette.requests import Request
from starlette.responses import Response

from mtpanel.config import Settings
from mtpanel.db.engine import read_session, write_tx
from mtpanel.domain import auth
from mtpanel.web.security import request_id_var

__all__ = [
    "ANON_CSRF_MAX_AGE_S",
    "AuthContext",
    "anon_csrf_cookie_name",
    "clear_anon_csrf_cookie",
    "clear_session_cookie",
    "client_ip",
    "is_background_poll",
    "new_anon_csrf",
    "read_anon_csrf",
    "resolve_auth",
    "session_cookie_name",
    "set_anon_csrf_cookie",
    "set_session_cookie",
]

logger = logging.getLogger("mtpanel.web.session")

ANON_CSRF_MAX_AGE_S: Final = 12 * 3600
_ANON_TOKEN_RE: Final = re.compile(r"[A-Za-z0-9_-]{43}")


@dataclass(frozen=True, slots=True)
class AuthContext:
    """The authenticated administrator of the current request."""

    admin_id: int
    username: str
    csrf_token: str
    id_hash: str
    ip: str

    @property
    def actor(self) -> str:
        """The audit actor string (``admin:<id>``)."""
        return f"admin:{self.admin_id}"


def _cookie_prefix(settings: Settings) -> str:
    """``__Host-`` needs ``Path=/``; under a path prefix the cookie is scoped to it instead.

    With ``base_url = https://host/<prefix>`` other sites share the host, so the cookie must not
    be sent to them: ``Path=<prefix>`` with the ``__Secure-`` prefix (still Secure, no Domain).
    """
    if not settings.secure_cookies:
        return ""
    return "__Secure-" if settings.path_prefix else "__Host-"


def cookie_path(settings: Settings) -> str:
    """The ``Path`` of the panel's cookies: ``/`` or the path prefix."""
    return settings.path_prefix or "/"


def session_cookie_name(settings: Settings) -> str:
    return f"{_cookie_prefix(settings)}mtp_sid"


def anon_csrf_cookie_name(settings: Settings) -> str:
    return f"{_cookie_prefix(settings)}mtp_csrf"


def _set_cookie(
    response: Response, settings: Settings, name: str, value: str, max_age: int
) -> None:
    response.set_cookie(
        name,
        value,
        max_age=max_age,
        path=cookie_path(settings),
        domain=None,
        secure=settings.secure_cookies,
        httponly=True,
        samesite="strict",
    )


def _clear_cookie(response: Response, settings: Settings, name: str) -> None:
    response.delete_cookie(
        name,
        path=cookie_path(settings),
        domain=None,
        secure=settings.secure_cookies,
        httponly=True,
        samesite="strict",
    )


def set_session_cookie(response: Response, settings: Settings, token: str) -> None:
    """Set the session cookie (lifetime = the absolute session timeout)."""
    _set_cookie(
        response,
        settings,
        session_cookie_name(settings),
        token,
        settings.sessions.absolute_timeout_s,
    )


def clear_session_cookie(response: Response, settings: Settings) -> None:
    _clear_cookie(response, settings, session_cookie_name(settings))


def new_anon_csrf() -> str:
    return secrets.token_urlsafe(32)


def read_anon_csrf(request: Request) -> str | None:
    """The pre-login CSRF cookie if present and well-formed."""
    value = request.cookies.get(anon_csrf_cookie_name(request.app.state.settings))
    return value if value and _ANON_TOKEN_RE.fullmatch(value) else None


def set_anon_csrf_cookie(response: Response, settings: Settings, token: str) -> None:
    _set_cookie(response, settings, anon_csrf_cookie_name(settings), token, ANON_CSRF_MAX_AGE_S)


def clear_anon_csrf_cookie(response: Response, settings: Settings) -> None:
    _clear_cookie(response, settings, anon_csrf_cookie_name(settings))


def is_background_poll(request: Request) -> bool:
    """True for an htmx ``GET`` that a page sends by itself (polling, lazy loading).

    ``HX-Request: true`` marks htmx; ``HX-Boosted: true`` marks a boosted link or form, which is a
    page navigation the person asked for and therefore counts as activity, as does every non-GET
    request (a click on a button posts). The header can be forged, but forging it can only make a
    session end sooner, never later.
    """
    headers = request.headers
    return (
        request.method in ("GET", "HEAD")
        and headers.get("hx-request", "").lower() == "true"
        and headers.get("hx-boosted", "").lower() != "true"
    )


def client_ip(request: Request) -> str:
    """The client IP the allowlist middleware resolved (never a raw header)."""
    ip = request.scope.get("state", {}).get("client_ip")
    if not isinstance(ip, str):
        raise RuntimeError("client IP missing: ClientIPAllowlistMiddleware is not installed")
    return ip


async def resolve_auth(request: Request) -> AuthContext | None:
    """Session of the request, resolved once per request (cached on ``request.state``)."""
    state = request.state
    if getattr(state, "auth_resolved", False):
        resolved: AuthContext | None = state.auth
        return resolved
    context = await _resolve(request)
    state.auth = context
    state.auth_resolved = True
    return context


async def _resolve(request: Request) -> AuthContext | None:
    app_state = request.app.state
    settings: Settings = app_state.settings
    token = request.cookies.get(session_cookie_name(settings))
    if not token or not auth.is_plausible_token(token):
        return None
    sm = app_state.sessionmaker
    now: int = app_state.clock.now()
    ip = client_ip(request)
    policy = settings.sessions

    async with read_session(sm) as db:
        record = await auth.find_session(db, token)
    verdict = auth.judge_session(record, ip=ip, now=now, policy=policy)
    if record is None or verdict is not auth.SessionState.VALID:
        if verdict is auth.SessionState.IP_MISMATCH and record is not None:
            logger.warning(
                "session of admin %s used from another IP; revoked (request %s)",
                record.admin_id,
                request_id_var.get(),
            )
            async with write_tx(sm) as db:
                await auth.revoke_for_ip_mismatch(
                    db, record, new_ip=ip, now=now, request_id=request_id_var.get()
                )
        return None
    if now - record.last_seen_at >= auth.SESSION_TOUCH_INTERVAL_S and not is_background_poll(
        request
    ):
        async with write_tx(sm) as db:
            await auth.touch_session(db, record.id_hash, now)
    return AuthContext(
        admin_id=record.admin_id,
        username=record.username,
        csrf_token=record.csrf_token,
        id_hash=record.id_hash,
        ip=ip,
    )
