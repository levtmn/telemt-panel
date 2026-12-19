# ruff: noqa: PT018, F811  (narrowing asserts; imported fixtures are used as parameters)
"""Structural guarantees of the web core that must survive the business pages (design 11.1, 11.2).

The pages written later (users, plans, servers, ...) plug into ``mtpanel.web.routes``. These tests
walk whatever the app has registered, so a page that bypasses the global guard, or a route object
that is not an ``APIRoute``, fails the build instead of silently being public.
"""

from __future__ import annotations

import json
import re
from collections.abc import AsyncIterator, Iterator
from typing import Any
from urllib.parse import quote

import pytest
from fastapi import Request
from fastapi.responses import PlainTextResponse
from fastapi.routing import APIRoute
from sqlalchemy import text
from starlette.routing import Mount

from mtpanel.web.deps import PUBLIC_ATTR, CurrentAdmin, DbSession
from tests.unit.test_web_harness import (
    ADMIN_PASSWORD,
    WRONG_PASSWORD,
    WebEnv,
    add_route,
    api_routes,
    fast_argon2,  # noqa: F401  (autouse fixture)
    logged_in,
    login,
    session_csrf,
    set_cookies,
    web_env,  # noqa: F401  (fixture)
)


def leaf_routes(routes: Any) -> Iterator[Any]:
    """Every route object, looking through FastAPI's included-router wrappers."""
    for route in routes:
        inner = getattr(route, "original_router", None)
        if inner is not None:
            yield from leaf_routes(inner.routes)
        else:
            yield route


def concrete_path(route: APIRoute) -> str:
    return re.sub(r"\{[^}]+\}", "1", route.path_format)


async def test_the_app_registers_only_guarded_api_routes_and_the_static_mount(
    web_env: WebEnv,
) -> None:
    """A Starlette ``Route``/``Mount``/websocket added by hand would skip the global ``guard``."""
    for route in leaf_routes(web_env.app.routes):
        if isinstance(route, APIRoute):
            continue
        assert isinstance(route, Mount) and route.path == "/static", (
            f"{type(route).__name__} {getattr(route, 'path', '?')} bypasses the auth/CSRF guard; "
            "register it through an APIRouter in mtpanel.web.routes"
        )


async def test_every_route_that_is_not_public_needs_a_session_for_every_method(
    web_env: WebEnv,
) -> None:
    routes = api_routes(web_env.app)
    assert len(routes) >= 8  # login (2), logout (2), password (2), healthz, root
    checked = 0
    async with web_env.client() as anonymous:
        for route in routes:
            if getattr(route.endpoint, PUBLIC_ATTR, False):
                continue
            for method in sorted(route.methods or set()):
                response = await anonymous.request(method, concrete_path(route))
                assert response.status_code == 303, (method, route.path, response.status_code)
                assert response.headers["location"].startswith("/login"), (method, route.path)
                checked += 1
    assert checked >= 4


async def test_the_public_routes_are_exactly_the_documented_ones(web_env: WebEnv) -> None:
    """Adding a public route is a conscious decision: it has to be added to this list."""
    public = {
        (method, route.path)
        for route in api_routes(web_env.app)
        if getattr(route.endpoint, PUBLIC_ATTR, False)
        for method in route.methods or set()
    }
    assert public == {("GET", "/login"), ("POST", "/login"), ("GET", "/healthz"), ("GET", "/")}


async def test_an_oversized_chunked_form_on_a_session_route_is_a_clean_413(
    web_env: WebEnv, caplog: pytest.LogCaptureFixture
) -> None:
    """The guard itself reads the form (no token header), so the body limit trips *inside* it.

    The reader then sees a disconnect (``ClientDisconnect``) after the 413 went out. That must not
    be logged as a crash and must not surface as an exception to the server.
    """

    async def chunks() -> AsyncIterator[bytes]:
        for _ in range(12):
            yield b"x" * (128 * 1024)  # 1.5 MiB in total, no Content-Length

    async with logged_in(web_env) as client:
        response = await client.post(
            "/logout",
            content=chunks(),
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        assert response.status_code == 413
        assert "Слишком большой запрос" in response.text
        assert not [r for r in caplog.records if r.levelname in ("ERROR", "CRITICAL")]
        # the session is untouched: nothing was logged out by the refused request
        assert (await client.get("/account/password")).status_code == 200


# --- htmx: an expired session sends the browser back to the page, not to a fragment -------------


@pytest.mark.parametrize("method", ["GET", "POST"])
async def test_an_htmx_request_after_session_expiry_returns_to_the_current_page(
    web_env: WebEnv, method: str
) -> None:
    async def fragment(request: Request, admin: CurrentAdmin) -> PlainTextResponse:
        return PlainTextResponse("<tr>a fragment</tr>")

    add_route(web_env, "/_t/fragment", fragment, ["GET", "POST"])
    page = "https://panel.example.com/users?q=a%20b&page=2"
    async with web_env.client() as anonymous:
        response = await anonymous.request(
            method,
            "/_t/fragment?rows=1",
            headers={"HX-Request": "true", "HX-Current-URL": page},
        )
        assert response.status_code == 401
        assert response.headers["hx-redirect"] == "/login?next=" + quote(
            "/users?q=a%20b&page=2", safe=""
        )
        assert "fragment" not in response.text


async def test_an_htmx_boosted_navigation_keeps_its_own_url(web_env: WebEnv) -> None:
    async def page(request: Request, admin: CurrentAdmin) -> PlainTextResponse:
        return PlainTextResponse("a page")

    add_route(web_env, "/_t/page", page, ["GET"])
    async with web_env.client() as anonymous:
        response = await anonymous.get(
            "/_t/page?x=1",
            headers={
                "HX-Request": "true",
                "HX-Boosted": "true",
                "HX-Current-URL": "https://panel.example.com/other",
            },
        )
    assert response.status_code == 401
    assert response.headers["hx-redirect"] == "/login?next=" + quote("/_t/page?x=1", safe="")


@pytest.mark.parametrize(
    "current",
    ["", "not a url", "https://[::1", "https://panel.example.com", "javascript:alert(1)"],
)
async def test_an_htmx_request_without_a_usable_current_url_goes_to_the_plain_login(
    web_env: WebEnv, current: str
) -> None:
    async def fragment(request: Request, admin: CurrentAdmin) -> PlainTextResponse:
        return PlainTextResponse("x")

    add_route(web_env, "/_t/fragment", fragment, ["GET"])
    async with web_env.client() as anonymous:
        response = await anonymous.get(
            "/_t/fragment", headers={"HX-Request": "true", "HX-Current-URL": current}
        )
    assert response.status_code == 401
    assert response.headers["hx-redirect"] == "/login"


async def test_a_hostile_current_url_cannot_make_the_login_redirect_leave_the_site(
    web_env: WebEnv,
) -> None:
    async def fragment(request: Request, admin: CurrentAdmin) -> PlainTextResponse:
        return PlainTextResponse("x")

    add_route(web_env, "/_t/fragment", fragment, ["GET"])
    async with web_env.client() as anonymous:
        for evil in ("//evil.example/x", "https://evil.example//evil.example", "/\\evil.example"):
            response = await anonymous.get(
                "/_t/fragment", headers={"HX-Request": "true", "HX-Current-URL": evil}
            )
            target = response.headers["hx-redirect"]
            assert target.startswith("/login")
            # whatever was carried over is re-validated when the login form is opened
            page = await anonymous.get(target)
            assert page.status_code == 200
            assert "evil.example" not in page.text


# --- session timing ------------------------------------------------------------------------------


async def test_the_idle_timeout_is_never_longer_than_configured(web_env: WebEnv) -> None:
    """``last_seen_at`` is refreshed at most once a minute, so it may lag the last request.

    The lag shortens the idle period (by less than a minute); it must never stretch it.
    """
    idle = web_env.settings.sessions.idle_timeout_s
    async with web_env.client() as client:
        await login(client)
        web_env.clock.advance(59)
        assert (await client.get("/account/password")).status_code == 200  # no refresh yet
        web_env.clock.advance(idle - 59)  # exactly ``idle`` after the stored last_seen_at
        response = await client.get("/account/password")
        assert response.status_code == 303
        assert response.headers["location"].startswith("/login")


# --- the pre-login CSRF cookie -------------------------------------------------------------------


async def test_the_pre_login_token_cookie_lives_twelve_hours(web_env: WebEnv) -> None:
    async with web_env.client() as client:
        response = await client.get("/login")
    (cookie,) = set_cookies(response, "__Host-mtp_csrf")
    assert cookie.attrs["max-age"] == str(12 * 3600)


@pytest.mark.parametrize("weak", ["x", "1", "a" * 42, "a" * 44, "A" * 42 + ".", "A" * 42 + "!"])
async def test_the_pre_login_token_must_have_the_shape_of_a_generated_one(
    web_env: WebEnv, weak: str
) -> None:
    """Cookie and field agree, but a made-up short token is not accepted as a token."""
    async with web_env.client() as client:
        client.cookies.set("__Host-mtp_csrf", weak, domain="panel.example.com")
        response = await client.post(
            "/login",
            data={"username": "alice", "password": "irrelevant", "csrf_token": weak},
        )
    assert response.status_code == 403


# --- CSRF in multipart forms, the read-only request session, blocked re-authentication ----------


async def test_the_csrf_token_may_arrive_in_a_multipart_form(web_env: WebEnv) -> None:
    """Upload forms (payment proofs, phase 2) are multipart: the token field must still count."""
    async with logged_in(web_env) as client:
        csrf = await session_csrf(client)
        refused = await client.post("/logout", files={"csrf_token": (None, "wrong")})
        assert refused.status_code == 403
        missing = await client.post("/logout", files={"other": (None, csrf)})
        assert missing.status_code == 403
        accepted = await client.post("/logout", files={"csrf_token": (None, csrf)})
        assert accepted.status_code == 303
        assert accepted.headers["location"] == "/login?msg=logged_out"


async def test_the_request_session_is_read_only(web_env: WebEnv) -> None:
    """``DbSession`` is for reading; a write must fail loudly instead of taking the write lock."""

    async def reader(request: Request, admin: CurrentAdmin, db: DbSession) -> PlainTextResponse:
        name = (await db.execute(text("SELECT username FROM admins"))).scalar_one()
        return PlainTextResponse(f"admin {name}")

    async def writer(request: Request, admin: CurrentAdmin, db: DbSession) -> PlainTextResponse:
        await db.execute(text("UPDATE admins SET username = 'hacked'"))
        await db.commit()
        return PlainTextResponse("wrote")

    add_route(web_env, "/_t/read", reader, ["GET"])
    add_route(web_env, "/_t/write", writer, ["GET"])
    async with logged_in(web_env) as client:
        assert (await client.get("/_t/read")).text == "admin alice"
        response = await client.get("/_t/write")
        assert response.status_code == 500 and "wrote" not in response.text
        assert (await client.get("/_t/read")).text == "admin alice"
    assert (await web_env.admin()).username == "alice"


async def test_blocked_password_change_attempts_are_audited_as_re_authentication(
    web_env: WebEnv,
) -> None:
    async with logged_in(web_env) as client:
        csrf = await session_csrf(client)
        for guess in [WRONG_PASSWORD] * 5 + [ADMIN_PASSWORD]:
            response = await client.post(
                "/account/password",
                data={
                    "current_password": guess,
                    "new_password": "a brand new pass phrase",
                    "new_password2": "a brand new pass phrase",
                    "csrf_token": csrf,
                },
            )
        assert response.status_code == 429
    (blocked,) = await web_env.audit("auth.login_blocked")
    assert json.loads(blocked.diff_json or "{}")["purpose"] == "reauth"
    assert len(await web_env.audit("auth.reauth_failed")) == 5
    assert await web_env.audit("auth.password_changed") == []


async def test_only_server_errors_show_an_error_code(web_env: WebEnv) -> None:
    """The request id is for finding the log line of a crash; client errors do not need it."""

    async def boom(request: Request, admin: CurrentAdmin) -> PlainTextResponse:
        raise RuntimeError("secret detail")

    add_route(web_env, "/_t/boom", boom, ["GET"])
    async with logged_in(web_env) as client:
        crashed = await client.get("/_t/boom")
        assert crashed.status_code == 500 and "Код ошибки" in crashed.text
        refused = await client.post("/logout")  # no CSRF token: a 403 page inside the layout
        assert refused.status_code == 403 and "Код ошибки" not in refused.text
        wrong_method = await client.post("/healthz")
        assert wrong_method.status_code == 405 and "Код ошибки" not in wrong_method.text
        huge = await client.post("/login", content=b"a=" + b"x" * (1024 * 1024 + 1))
        assert huge.status_code == 413 and "Код ошибки" not in huge.text


async def test_a_password_typed_into_the_username_field_leaves_no_trace_in_the_database(
    web_env: WebEnv,
) -> None:
    pasted = "correcthorsebattery"  # all lowercase: it even looks like a user name
    async with web_env.client() as client:
        response = await login(client, pasted, "x")
    assert response.status_code == 401
    assert [a.username for a in await web_env.attempts()] == [None]
    audit = " ".join(f"{r.summary} {r.diff_json}" for r in await web_env.audit())
    assert pasted not in audit
    (failed,) = await web_env.audit("auth.login_failed")
    assert "имя не сохранено" in (failed.summary or "")
