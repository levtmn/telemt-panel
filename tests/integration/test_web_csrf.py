# ruff: noqa: PT018, F811  (narrowing asserts; imported fixtures are used as parameters)
"""CSRF: synchronizer token, Origin and Sec-Fetch-Site (design 11.2).

Also the guarantee behind it: *every* mutating route of the app, including those added by other
work packages later, refuses a request without the token, and every route is private by default.
"""

from __future__ import annotations

import httpx
import pytest
from fastapi import Request
from fastapi.responses import PlainTextResponse

from mtpanel.web.deps import public
from tests.unit.test_web_harness import (
    ADMIN_PASSWORD,
    ADMIN_USER,
    FOREIGN_IP,
    OTHER_ALLOWED_IP,
    WebEnv,
    add_route,
    api_routes,
    fast_argon2,  # noqa: F401  (autouse fixture)
    form_csrf,
    logged_in,
    login,
    meta_csrf,
    session_csrf,
    web_env,  # noqa: F401  (fixture)
)

MUTATING = {"POST", "PUT", "PATCH", "DELETE"}


async def still_logged_in(client: httpx.AsyncClient) -> bool:
    return (await client.get("/account/password")).status_code == 200


# --- the synchronizer token on authenticated requests -------------------------------------------


async def test_a_post_without_a_token_is_refused_and_changes_nothing(web_env: WebEnv) -> None:
    async with logged_in(web_env) as client:
        response = await client.post("/logout")
        assert response.status_code == 403
        assert "Токен безопасности" in response.text
        assert await still_logged_in(client)
    assert (await web_env.sessions())[0].revoked_at is None
    assert await web_env.audit("auth.logout") == []


@pytest.mark.parametrize(
    "token",
    ["", "wrong", "A" * 43, "0" * 43, " ", "null", "undefined", "x" * 5000],
)
async def test_a_wrong_token_is_refused(web_env: WebEnv, token: str) -> None:
    async with logged_in(web_env) as client:
        assert (await client.post("/logout", data={"csrf_token": token})).status_code == 403
        assert (await client.post("/logout", headers={"X-CSRF-Token": token})).status_code == 403
        assert await still_logged_in(client)


async def test_the_form_field_and_the_header_both_work(web_env: WebEnv) -> None:
    async with logged_in(web_env) as client:
        csrf = await session_csrf(client)
        via_header = await client.post("/logout/all", headers={"X-CSRF-Token": csrf})
        assert via_header.status_code == 303
    async with logged_in(web_env) as client:
        csrf = await session_csrf(client)
        via_field = await client.post("/logout", data={"csrf_token": csrf})
        assert via_field.status_code == 303


async def test_the_header_wins_over_the_field_and_a_wrong_one_is_not_rescued(
    web_env: WebEnv,
) -> None:
    async with logged_in(web_env) as client:
        csrf = await session_csrf(client)
        response = await client.post(
            "/logout", data={"csrf_token": csrf}, headers={"X-CSRF-Token": "wrong"}
        )
        assert response.status_code == 403
        assert await still_logged_in(client)


async def test_a_token_from_another_session_is_refused(web_env: WebEnv) -> None:
    async with logged_in(web_env) as a, logged_in(web_env, ip=OTHER_ALLOWED_IP) as b:
        token_a = await session_csrf(a)
        token_b = await session_csrf(b)
        assert token_a != token_b
        assert (await a.post("/logout", data={"csrf_token": token_b})).status_code == 403
        assert (await b.post("/logout", data={"csrf_token": token_a})).status_code == 403
        assert await still_logged_in(a) and await still_logged_in(b)


async def test_the_token_is_stable_for_a_session_and_not_the_cookie(web_env: WebEnv) -> None:
    async with logged_in(web_env) as client:
        first = await session_csrf(client)
        second = await session_csrf(client)
        assert first == second
        assert first != client.cookies.get("__Host-mtp_sid")
    async with logged_in(web_env) as other:
        assert await session_csrf(other) != first  # a new session has a new token


async def test_the_token_reaches_forms_and_htmx_headers(web_env: WebEnv) -> None:
    async with logged_in(web_env) as client:
        page = await client.get("/account/password")
    token = meta_csrf(page.text)
    assert (
        page.text.count(f'name="csrf_token" value="{token}"') == 3
    )  # logout, logout-all, change form
    assert f'hx-headers=\'{{"X-CSRF-Token": "{token}"}}\'' in page.text


async def test_a_token_cannot_be_used_after_the_session_ended(web_env: WebEnv) -> None:
    async with logged_in(web_env) as client:
        csrf = await session_csrf(client)
        assert (await client.post("/logout", data={"csrf_token": csrf})).status_code == 303
        replay = await client.post("/logout", data={"csrf_token": csrf})
        assert replay.status_code == 303 and replay.headers["location"] == "/login"
    assert len(await web_env.audit("auth.logout")) == 1


@pytest.mark.parametrize("method", ["PUT", "PATCH", "DELETE"])
async def test_other_mutating_methods_need_the_token_too(web_env: WebEnv, method: str) -> None:
    async def handler(request: Request) -> PlainTextResponse:
        return PlainTextResponse("mutated")

    add_route(web_env, "/_t/mutate", handler, [method])
    async with logged_in(web_env) as client:
        assert (await client.request(method, "/_t/mutate")).status_code == 403
        csrf = await session_csrf(client)
        ok = await client.request(method, "/_t/mutate", headers={"X-CSRF-Token": csrf})
        assert (ok.status_code, ok.text) == (200, "mutated")


async def test_json_bodies_use_the_header(web_env: WebEnv) -> None:
    async def handler(request: Request) -> PlainTextResponse:
        return PlainTextResponse((await request.json())["a"])

    add_route(web_env, "/_t/json", handler, ["POST"])
    async with logged_in(web_env) as client:
        csrf = await session_csrf(client)
        assert (await client.post("/_t/json", json={"a": "no token"})).status_code == 403
        # a token smuggled into the JSON body does not count: only the header or a form field
        assert (
            await client.post("/_t/json", json={"a": "x", "csrf_token": csrf})
        ).status_code == 403
        ok = await client.post("/_t/json", json={"a": "yes"}, headers={"X-CSRF-Token": csrf})
        assert ok.text == "yes"


async def test_safe_methods_never_need_a_token_and_cause_no_state_change(web_env: WebEnv) -> None:
    async with logged_in(web_env) as client:
        for method in ("GET", "HEAD", "OPTIONS"):
            response = await client.request(method, "/account/password")
            assert response.status_code in (200, 405), method
        # logout and logout-all do not exist as GET
        assert (await client.get("/logout")).status_code == 405
        assert (await client.get("/logout/all")).status_code == 405
        assert await still_logged_in(client)


# --- Origin and Sec-Fetch-Site ------------------------------------------------------------------


@pytest.mark.parametrize(
    "headers",
    [
        {"Sec-Fetch-Site": "cross-site"},
        {"Origin": "https://evil.example"},
        {"Origin": "null", "Sec-Fetch-Site": "cross-site"},  # sandboxed iframe / data: URL
        {"Origin": "null", "Sec-Fetch-Site": "same-site"},
        {"Origin": "null", "Sec-Fetch-Site": "none"},
        {"Origin": "http://panel.example.com"},  # wrong scheme
        {"Origin": "https://panel.example.com:8443"},
        {"Origin": "https://panel.example.com.evil.example"},
        {"Origin": "https://evil.example", "Sec-Fetch-Site": "same-origin"},
        {"Origin": "https://panel.example.com", "Sec-Fetch-Site": "cross-site"},
    ],
)
async def test_cross_site_requests_are_refused_even_with_a_valid_token(
    web_env: WebEnv, headers: dict[str, str]
) -> None:
    async with logged_in(web_env) as client:
        csrf = await session_csrf(client)
        response = await client.post("/logout", data={"csrf_token": csrf}, headers=headers)
        assert response.status_code == 403, headers
        assert "с другого сайта" in response.text
        assert await still_logged_in(client)


@pytest.mark.parametrize(
    "headers",
    [
        {},
        {"Sec-Fetch-Site": "same-origin"},
        {"Sec-Fetch-Site": "none"},
        {"Sec-Fetch-Site": "same-site", "Origin": "https://panel.example.com"},
        {"Origin": "https://PANEL.example.com"},
        {"Origin": "https://panel.example.com:443"},
        # Referrer-Policy: no-referrer makes browsers send "null" on same-origin form posts
        {"Origin": "null"},
        {"Origin": "null", "Sec-Fetch-Site": "same-origin"},
    ],
)
async def test_same_origin_requests_with_a_valid_token_pass(
    web_env: WebEnv, headers: dict[str, str]
) -> None:
    async with logged_in(web_env) as client:
        csrf = await session_csrf(client)
        response = await client.post("/logout", data={"csrf_token": csrf}, headers=headers)
        assert response.status_code == 303, headers


@pytest.mark.parametrize("fetch_site", [None, "same-origin"])
async def test_origin_null_never_excuses_a_missing_or_wrong_token(
    web_env: WebEnv, fetch_site: str | None
) -> None:
    headers = {"Origin": "null"} | ({"Sec-Fetch-Site": fetch_site} if fetch_site else {})
    async with logged_in(web_env) as client:
        assert (await client.post("/logout", headers=headers)).status_code == 403
        wrong = await client.post("/logout", data={"csrf_token": "wrong"}, headers=headers)
        assert wrong.status_code == 403
        assert await still_logged_in(client)


async def test_the_login_form_works_with_the_origin_null_of_a_no_referrer_page(
    web_env: WebEnv,
) -> None:
    """What a real browser sends for the login form post under ``Referrer-Policy: no-referrer``."""
    async with web_env.client() as client:
        response = await login(client, headers={"Origin": "null", "Sec-Fetch-Site": "same-origin"})
        assert response.status_code == 303
    async with web_env.client() as cross:
        page = await cross.get("/login")
        response = await cross.post(
            "/login",
            data={
                "username": ADMIN_USER,
                "password": ADMIN_PASSWORD,
                "csrf_token": form_csrf(page.text),
            },
            headers={"Origin": "null", "Sec-Fetch-Site": "cross-site"},
        )
        assert response.status_code == 403


async def test_a_missing_origin_is_fine_when_the_token_is_valid(web_env: WebEnv) -> None:
    async with logged_in(web_env) as client:
        csrf = await session_csrf(client)
        del client.headers["Origin"]
        assert (await client.post("/logout", data={"csrf_token": csrf})).status_code == 303


async def test_a_missing_origin_does_not_excuse_a_missing_token(web_env: WebEnv) -> None:
    async with logged_in(web_env) as client:
        del client.headers["Origin"]
        assert (await client.post("/logout")).status_code == 403


async def test_origin_check_runs_before_authentication(web_env: WebEnv) -> None:
    async with web_env.client(headers={"Origin": "https://evil.example"}) as client:
        response = await client.post("/logout", data={"csrf_token": "x"})
        assert response.status_code == 403  # not a redirect to the login page


# --- pre-login CSRF (double-submit cookie) ------------------------------------------------------


async def test_login_needs_the_cookie_and_the_matching_field(web_env: WebEnv) -> None:
    creds = {"username": ADMIN_USER, "password": ADMIN_PASSWORD}
    async with web_env.client() as client:
        assert (await client.post("/login", data=creds)).status_code == 403  # nothing at all
        page = await client.get("/login")
        token = form_csrf(page.text)
        assert (
            await client.post("/login", data={**creds, "csrf_token": "wrong"})
        ).status_code == 403
        assert (await client.post("/login", data=creds)).status_code == 403  # cookie but no field
        assert (await client.post("/login", data={**creds, "csrf_token": ""})).status_code == 403
        assert (
            await client.post(
                "/login", data={**creds, "csrf_token": token}, headers={"X-CSRF-Token": "wrong"}
            )
        ).status_code == 403
        assert (await client.post("/login", data={**creds, "csrf_token": token})).status_code == 303


async def test_login_field_without_the_cookie_is_refused(web_env: WebEnv) -> None:
    async with web_env.client() as first:
        token = form_csrf((await first.get("/login")).text)
    async with web_env.client() as attacker:  # a forged form carries a token the browser lacks
        response = await attacker.post(
            "/login", data={"username": ADMIN_USER, "password": ADMIN_PASSWORD, "csrf_token": token}
        )
        assert response.status_code == 403
    async with web_env.client() as other:  # a cookie of a different value
        other.cookies.set("__Host-mtp_csrf", "B" * 43, domain="panel.example.com")
        response = await other.post(
            "/login", data={"username": ADMIN_USER, "password": ADMIN_PASSWORD, "csrf_token": token}
        )
        assert response.status_code == 403


async def test_login_rejects_the_session_token_of_a_logged_in_user(web_env: WebEnv) -> None:
    """The login form uses its own token; a session token does not unlock it (and vice versa)."""
    async with logged_in(web_env) as client:
        session_token = await session_csrf(client)
        response = await client.post(
            "/login",
            data={"username": ADMIN_USER, "password": ADMIN_PASSWORD, "csrf_token": session_token},
        )
        assert response.status_code == 403


async def test_login_from_another_site_is_refused(web_env: WebEnv) -> None:
    async with web_env.client() as client:
        token = form_csrf((await client.get("/login")).text)
        response = await client.post(
            "/login",
            data={"username": ADMIN_USER, "password": ADMIN_PASSWORD, "csrf_token": token},
            headers={"Origin": "https://evil.example", "Sec-Fetch-Site": "cross-site"},
        )
        assert response.status_code == 403
    assert await web_env.sessions() == []
    assert await web_env.attempts() == []  # refused before any credential was looked at


# --- the global guarantees ----------------------------------------------------------------------


def mutating_paths(env: WebEnv) -> list[tuple[str, str]]:
    found = []
    for route in api_routes(env.app):
        for method in sorted((route.methods or set()) & MUTATING):
            found.append((method, route.path_format.replace("{", "").replace("}", "")))
    return found


async def test_every_mutating_route_of_the_app_refuses_a_request_without_a_token(
    web_env: WebEnv,
) -> None:
    routes = mutating_paths(web_env)
    assert ("POST", "/login") in routes and ("POST", "/logout") in routes
    assert ("POST", "/account/password") in routes and ("POST", "/logout/all") in routes
    async with logged_in(web_env) as client:
        for method, path in routes:
            response = await client.request(method, path)
            assert response.status_code == 403, f"{method} {path} is not CSRF protected"
        assert await still_logged_in(client)
    async with web_env.client() as anonymous:
        for method, path in routes:
            response = await anonymous.request(method, path)
            # anonymous: protected routes send you to /login, the public /login itself is 403
            assert response.status_code in (303, 403), f"{method} {path}: {response.status_code}"
            if path == "/login":
                assert response.status_code == 403


async def test_routes_are_private_by_default_and_public_is_an_explicit_choice(
    web_env: WebEnv,
) -> None:
    async def forgotten_auth(request: Request) -> PlainTextResponse:
        return PlainTextResponse("secret page")

    @public
    async def open_page(request: Request) -> PlainTextResponse:
        return PlainTextResponse("open page")

    add_route(web_env, "/_t/forgot", forgotten_auth, ["GET"])
    add_route(web_env, "/_t/open", open_page, ["GET"])
    add_route(web_env, "/_t/open-post", open_page, ["POST"])
    async with web_env.client() as anonymous:
        hidden = await anonymous.get("/_t/forgot")
        assert hidden.status_code == 303 and hidden.headers["location"].startswith("/login")
        assert "secret page" not in hidden.text
        assert (await anonymous.get("/_t/open")).text == "open page"
        # a public route that mutates still needs the pre-login token
        assert (await anonymous.post("/_t/open-post")).status_code == 403
    async with logged_in(web_env) as client:
        assert (await client.get("/_t/forgot")).text == "secret page"


async def test_foreign_ips_see_404_before_any_csrf_or_auth_logic(web_env: WebEnv) -> None:
    async with web_env.client(ip=FOREIGN_IP) as client:
        for method, path in mutating_paths(web_env):
            assert (await client.request(method, path)).status_code == 404


async def test_a_successful_flow_end_to_end_with_real_forms(web_env: WebEnv) -> None:
    """Login form -> session page -> logout form, as a browser would do it."""
    async with web_env.client() as client:
        assert (await login(client)).status_code == 303
        page = await client.get("/account/password")
        csrf = meta_csrf(page.text)
        assert csrf == form_csrf(page.text)
        out = await client.post("/logout", data={"csrf_token": csrf})
        assert out.status_code == 303 and out.headers["location"] == "/login?msg=logged_out"
