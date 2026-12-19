# ruff: noqa: PT018, F811  (narrowing asserts; imported fixtures are used as parameters)
"""Login, logout, limiter and lockout, cookies, redirects, password change (design 11.2, 11.3)."""

from __future__ import annotations

import hashlib
import logging
import re
from typing import Any
from urllib.parse import quote

import httpx
import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from mtpanel.db.engine import read_session
from mtpanel.domain import auth
from tests.unit.test_web_harness import (
    ADMIN_PASSWORD,
    ADMIN_USER,
    ALLOWED_IP,
    DEV_SESSION_COOKIE,
    LOGIN_ERROR,
    OTHER_ALLOWED_IP,
    SESSION_COOKIE,
    WRONG_PASSWORD,
    CountingHasher,
    WebEnv,
    counting,  # noqa: F401  (fixture)
    dev_env,  # noqa: F401  (fixture)
    fast_argon2,  # noqa: F401  (autouse fixture)
    form_csrf,
    logged_in,
    login,
    meta_csrf,
    session_csrf,
    set_cookies,
    stable_html,
    web_env,  # noqa: F401  (fixture)
)


def session_cookie(response: httpx.Response, name: str = SESSION_COOKIE) -> str:
    cookies = set_cookies(response, name)
    assert len(cookies) == 1, response.headers.get_list("set-cookie")
    return cookies[0].value


# --- the login page and a successful login ------------------------------------------------------


async def test_login_page_renders_a_russian_form_with_a_csrf_token(web_env: WebEnv) -> None:
    async with web_env.client() as client:
        response = await client.get("/login")
    assert response.status_code == 200
    html = response.text
    assert "Вход в панель" in html and 'name="username"' in html and 'name="password"' in html
    assert 'type="password"' in html and 'autocomplete="current-password"' in html
    token = form_csrf(html)
    assert len(token) == 43 and meta_csrf(html) == token
    anon = set_cookies(response, "__Host-mtp_csrf")
    assert len(anon) == 1 and anon[0].value == token  # double-submit cookie
    assert "<nav" not in html  # no sidebar for anonymous visitors


async def test_successful_login_redirects_and_opens_a_session(web_env: WebEnv) -> None:
    async with web_env.client() as client:
        response = await login(client)
        assert response.status_code == 303
        assert response.headers["location"] == "/"
        token = session_cookie(response)
        assert re.fullmatch(r"[A-Za-z0-9_-]{43}", token)
        page = await client.get("/account/password")
        assert page.status_code == 200
        assert "alice" in page.text and "Смена пароля" in page.text
        assert "<nav" in page.text
    rows = await web_env.sessions()
    assert len(rows) == 1
    assert rows[0].id_hash == hashlib.sha256(token.encode()).hexdigest()
    assert rows[0].ip == "203.0.113.10" and rows[0].revoked_at is None
    admin = await web_env.admin()
    assert admin.last_login_at == web_env.clock.now() and admin.last_login_ip == "203.0.113.10"
    assert [a.success for a in await web_env.attempts()] == [True]
    audit = await web_env.audit("auth.login")
    assert (
        len(audit) == 1 and audit[0].actor == f"admin:{admin.id}" and audit[0].ip == "203.0.113.10"
    )


async def test_the_session_token_is_stored_only_as_a_hash(web_env: WebEnv) -> None:
    async with web_env.client() as client:
        response = await login(client)
        token = session_cookie(response)
        csrf = await session_csrf(client)
    async with read_session(web_env.sm) as s:
        dump: list[str] = []
        for table in ("admin_sessions", "audit_log", "login_attempts", "admins"):
            rows = (await s.execute(text(f"SELECT * FROM {table}"))).all()
            dump.extend(str(row) for row in rows)
    blob = "\n".join(dump)
    assert token not in blob
    assert hashlib.sha256(token.encode()).hexdigest() in blob
    assert ADMIN_PASSWORD not in blob and WRONG_PASSWORD not in blob
    assert csrf != token and len(csrf) == 43


async def test_a_username_in_any_case_with_spaces_logs_in(web_env: WebEnv) -> None:
    async with web_env.client() as client:
        response = await login(client, "  ALICE ")
    assert response.status_code == 303


# --- cookie attributes --------------------------------------------------------------------------


async def test_session_cookie_flags_over_https(web_env: WebEnv) -> None:
    async with web_env.client() as client:
        response = await login(client)
    (cookie,) = set_cookies(response, SESSION_COOKIE)
    assert cookie.name == "__Host-mtp_sid"
    assert {"httponly", "secure"} <= cookie.flags
    assert cookie.attrs["samesite"].lower() == "strict"
    assert cookie.attrs["path"] == "/"
    assert "domain" not in cookie.attrs  # the __Host- prefix forbids it
    assert int(cookie.attrs["max-age"]) == web_env.settings.sessions.absolute_timeout_s
    # the pre-login token cookie is cleared with the same attributes
    (cleared,) = set_cookies(response, "__Host-mtp_csrf")
    assert cleared.attrs["max-age"] == "0" and {"secure", "httponly"} <= cleared.flags


async def test_anonymous_csrf_cookie_flags(web_env: WebEnv) -> None:
    async with web_env.client() as client:
        response = await client.get("/login")
    (cookie,) = set_cookies(response)
    assert cookie.name == "__Host-mtp_csrf"
    assert {"httponly", "secure"} <= cookie.flags
    assert cookie.attrs["samesite"].lower() == "strict" and cookie.attrs["path"] == "/"
    assert "domain" not in cookie.attrs


async def test_cookie_flags_in_http_development_mode(dev_env: WebEnv) -> None:
    async with dev_env.client() as client:
        page = await client.get("/login")
        (anon,) = set_cookies(page)
        assert anon.name == "mtp_csrf" and "secure" not in anon.flags
        response = await login(client)
        assert response.status_code == 303
    (cookie,) = set_cookies(response, DEV_SESSION_COOKIE)
    assert cookie.name == "mtp_sid"
    assert "secure" not in cookie.flags  # plain http: a Secure cookie would never be sent back
    assert "httponly" in cookie.flags
    assert cookie.attrs["samesite"].lower() == "strict" and cookie.attrs["path"] == "/"
    assert "domain" not in cookie.attrs
    assert not set_cookies(response, SESSION_COOKIE)  # no __Host- cookie over http


async def test_dev_session_works_end_to_end(dev_env: WebEnv) -> None:
    async with logged_in(dev_env) as client:
        assert (await client.get("/account/password")).status_code == 200
        csrf = await session_csrf(client)
        out = await client.post("/logout", data={"csrf_token": csrf})
        assert out.status_code == 303
        (cleared,) = set_cookies(out, DEV_SESSION_COOKIE)
        assert cleared.attrs["max-age"] == "0" and "secure" not in cleared.flags


# --- session fixation ---------------------------------------------------------------------------


async def test_every_login_issues_a_new_session_id(web_env: WebEnv) -> None:
    tokens = []
    for _ in range(3):
        async with web_env.client() as client:
            tokens.append(session_cookie(await login(client)))
    assert len(set(tokens)) == 3


async def test_a_planted_session_cookie_is_not_adopted(web_env: WebEnv) -> None:
    planted = "A" * 43
    async with web_env.client() as victim:
        victim.cookies.set(SESSION_COOKIE, planted, domain="panel.example.com")
        response = await login(victim)
        assert response.status_code == 303
        assert session_cookie(response) != planted
    async with web_env.client() as attacker:
        attacker.cookies.set(SESSION_COOKIE, planted, domain="panel.example.com")
        page = await attacker.get("/account/password")
    assert page.status_code == 303 and page.headers["location"].startswith("/login")


async def test_logging_in_again_revokes_the_previous_session_of_that_browser(
    web_env: WebEnv,
) -> None:
    async with web_env.client() as client:
        page = await client.get("/login")
        token = form_csrf(page.text)
        data = {"username": ADMIN_USER, "password": ADMIN_PASSWORD, "csrf_token": token}
        first = session_cookie(await client.post("/login", data=data))
        # a second tab still holds the login form: its token cookie is back, the session cookie
        # of the first login is sent along with the new POST
        client.cookies.set("__Host-mtp_csrf", token, domain="panel.example.com")
        second = session_cookie(await client.post("/login", data=data))
        assert first != second
        old = hashlib.sha256(first.encode()).hexdigest()
    rows = {r.id_hash: r for r in await web_env.sessions()}
    assert rows[old].revoked_at is not None
    assert rows[hashlib.sha256(second.encode()).hexdigest()].revoked_at is None
    async with web_env.client() as replay:
        replay.cookies.set(SESSION_COOKIE, first, domain="panel.example.com")
        assert (await replay.get("/account/password")).status_code == 303


# --- failures: identical messages, no oracle ----------------------------------------------------


async def test_wrong_password_and_unknown_user_look_identical(web_env: WebEnv) -> None:
    async with web_env.client() as one, web_env.client() as two:
        wrong = await login(one, ADMIN_USER, WRONG_PASSWORD)
        unknown = await login(two, "mallory", WRONG_PASSWORD)
    for response in (wrong, unknown):
        assert response.status_code == 401
        assert LOGIN_ERROR in response.text
        assert "set-cookie" not in {k.lower() for k in response.headers} or not set_cookies(
            response, SESSION_COOKIE
        )
        assert WRONG_PASSWORD not in response.text  # never echoed
    assert stable_html(wrong.text) == stable_html(unknown.text)
    assert len(wrong.content) - len(unknown.content) == len(ADMIN_USER) - len("mallory")


async def test_failed_login_keeps_the_entered_username_but_never_the_password(
    web_env: WebEnv,
) -> None:
    async with web_env.client() as client:
        response = await login(client, ADMIN_USER, WRONG_PASSWORD)
    assert 'value="alice"' in response.text
    assert WRONG_PASSWORD not in response.text
    assert 'name="password"' in response.text and 'type="password"' in response.text


async def test_unknown_user_burns_the_same_verification_as_a_wrong_password(
    counting: CountingHasher, web_env: WebEnv
) -> None:
    async with web_env.client() as client:
        before = counting.verify_calls
        await login(client, "mallory", WRONG_PASSWORD)
        unknown_calls = counting.verify_calls - before
        before = counting.verify_calls
        await login(client, ADMIN_USER, WRONG_PASSWORD)
        wrong_calls = counting.verify_calls - before
        before = counting.verify_calls
        await login(client, "", "")
        empty_calls = counting.verify_calls - before
    assert unknown_calls == wrong_calls == empty_calls == 1


async def test_every_attempt_is_recorded_and_audited(web_env: WebEnv) -> None:
    async with web_env.client() as client:
        await login(client, ADMIN_USER, WRONG_PASSWORD)
        await login(client, "mallory", WRONG_PASSWORD)
        await login(client)
    attempts = await web_env.attempts()
    assert [(a.username, a.success, a.ip) for a in attempts] == [
        ("alice", False, "203.0.113.10"),
        ("mallory", False, "203.0.113.10"),
        ("alice", True, "203.0.113.10"),
    ]
    failed = await web_env.audit("auth.login_failed")
    assert [r.actor for r in failed] == ["anon", "anon"]
    assert all(r.ip == "203.0.113.10" and r.request_id for r in failed)
    assert len(await web_env.audit("auth.login")) == 1


async def test_passwords_never_reach_logs_audit_or_the_database(
    web_env: WebEnv, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    async with web_env.client() as client:
        await login(client, ADMIN_USER, WRONG_PASSWORD)
        await login(client, ADMIN_USER, ADMIN_PASSWORD)
    assert WRONG_PASSWORD not in caplog.text and ADMIN_PASSWORD not in caplog.text
    async with read_session(web_env.sm) as s:
        for table in ("audit_log", "login_attempts"):
            rows = (await s.execute(text(f"SELECT * FROM {table}"))).all()
            assert WRONG_PASSWORD not in str(rows) and ADMIN_PASSWORD not in str(rows)


# --- IP limiter (5 / 15 min) --------------------------------------------------------------------


async def test_the_sixth_attempt_is_refused_even_with_the_right_password(web_env: WebEnv) -> None:
    async with web_env.client() as client:
        for _ in range(5):
            assert (await login(client, ADMIN_USER, WRONG_PASSWORD)).status_code == 401
        response = await login(client, ADMIN_USER, ADMIN_PASSWORD)
        assert response.status_code == 429
        assert "Слишком много неудачных попыток" in response.text and "15 минут" in response.text
        assert int(response.headers["retry-after"]) == 900
        assert not set_cookies(response, SESSION_COOKIE)
        assert (await client.get("/account/password")).status_code == 303  # still anonymous
    assert await web_env.sessions() == []
    assert len(await web_env.attempts()) == 5  # the refusal is audited, not a recorded failure
    blocked = await web_env.audit("auth.login_blocked")
    assert len(blocked) == 1 and blocked[0].ip == "203.0.113.10"


async def test_ip_block_expires_and_is_per_ip(web_env: WebEnv) -> None:
    async with web_env.client() as client:
        for _ in range(5):
            await login(client, ADMIN_USER, WRONG_PASSWORD)
        web_env.clock.advance(899)
        assert (await login(client)).status_code == 429
        async with web_env.client(ip=OTHER_ALLOWED_IP) as other:
            assert (await login(other)).status_code == 303  # another IP is not affected
        web_env.clock.advance(1)  # 900 s after the fifth failure
        assert (await login(client)).status_code == 303


async def test_one_typo_after_the_block_does_not_block_again(web_env: WebEnv) -> None:
    async with web_env.client() as client:
        for _ in range(5):
            await login(client, ADMIN_USER, WRONG_PASSWORD)
        web_env.clock.advance(901)
        assert (await login(client, ADMIN_USER, WRONG_PASSWORD)).status_code == 401
        assert (await login(client)).status_code == 303


async def test_failures_spread_over_more_than_the_window_do_not_block(web_env: WebEnv) -> None:
    async with web_env.client() as client:
        for _ in range(8):
            assert (await login(client, ADMIN_USER, WRONG_PASSWORD)).status_code in (401, 429)
            web_env.clock.advance(300)  # 4 failures per 15 minutes at most
    async with web_env.client() as client:
        assert (await login(client)).status_code == 303


# --- account lockout (20 / hour) ----------------------------------------------------------------


async def spread_failures(env: WebEnv, count: int, names: list[str], ips_from: int = 100) -> None:
    """``count`` failures from many IPs (4 per IP, below the per-IP limit)."""
    for i in range(count):
        async with env.client(ip=f"203.0.113.{ips_from + i // 4}") as client:
            response = await login(client, names[i % len(names)], WRONG_PASSWORD)
            assert response.status_code == 401, i


async def test_twenty_failures_lock_the_account_for_an_hour(web_env: WebEnv) -> None:
    await spread_failures(web_env, 19, [ADMIN_USER])
    assert (await web_env.admin()).locked_until is None
    await spread_failures(web_env, 1, [ADMIN_USER], ips_from=140)
    admin = await web_env.admin()
    assert admin.locked_until == web_env.clock.now() + 3600
    lockouts = await web_env.audit("auth.lockout")
    assert len(lockouts) == 1 and lockouts[0].entity_id == admin.id
    # the right password from a clean IP is refused with the same generic message
    async with web_env.client(ip="203.0.113.200") as client:
        response = await login(client)
        assert response.status_code == 401 and LOGIN_ERROR in response.text
        assert not set_cookies(response, SESSION_COOKIE)
    web_env.clock.advance(3599)
    async with web_env.client(ip="203.0.113.201") as client:
        assert (await login(client)).status_code == 401
    web_env.clock.advance(1)
    async with web_env.client(ip="203.0.113.202") as client:
        assert (await login(client)).status_code == 303


async def test_lockout_counts_name_variants_together_and_ignores_unknown_names(
    web_env: WebEnv,
) -> None:
    await spread_failures(web_env, 12, ["mallory", "bob", "root"], ips_from=60)  # other names
    assert (await web_env.admin()).locked_until is None
    variants = [" ALICE ", "Alice", "alice", "aLiCe\t"]
    await spread_failures(web_env, 19, variants, ips_from=100)
    assert (await web_env.admin()).locked_until is None
    await spread_failures(web_env, 1, variants, ips_from=140)
    assert (await web_env.admin()).locked_until is not None


async def test_failures_older_than_an_hour_do_not_count(web_env: WebEnv) -> None:
    await spread_failures(web_env, 19, [ADMIN_USER])
    web_env.clock.advance(3601)
    await spread_failures(web_env, 1, [ADMIN_USER], ips_from=140)
    assert (await web_env.admin()).locked_until is None


async def test_an_existing_session_survives_an_account_lock(web_env: WebEnv) -> None:
    async with logged_in(web_env, ip="203.0.113.50") as session_client:
        await spread_failures(web_env, 20, [ADMIN_USER])
        assert (await web_env.admin()).locked_until is not None
        assert (await session_client.get("/account/password")).status_code == 200


# --- /login rate limit (30 / minute / IP) -------------------------------------------------------


async def test_login_is_rate_limited_to_30_requests_a_minute_per_ip(web_env: WebEnv) -> None:
    async with web_env.client() as client:
        for _ in range(30):
            assert (await client.get("/login")).status_code == 200
        limited = await client.get("/login")
        assert limited.status_code == 429
        assert 1 <= int(limited.headers["retry-after"]) <= 60
        assert "Слишком много запросов" in limited.text
        assert (await client.get("/healthz")).status_code == 200  # only /login is limited
        async with web_env.client(ip=OTHER_ALLOWED_IP) as other:
            assert (await other.get("/login")).status_code == 200  # per IP
        web_env.clock.advance(60)
        assert (await client.get("/login")).status_code == 200


async def test_posts_count_towards_the_login_rate_limit_even_without_a_token(
    web_env: WebEnv,
) -> None:
    async with web_env.client() as client:
        for _ in range(30):
            assert (await client.post("/login", data={"username": "a"})).status_code == 403
        assert (await client.post("/login", data={"username": "a"})).status_code == 429
        assert (await client.get("/login/")).status_code == 429  # the slash variant is /login too


# --- redirect targets ---------------------------------------------------------------------------


async def test_login_redirects_to_a_safe_next_path(web_env: WebEnv) -> None:
    async with web_env.client() as client:
        response = await login(client, next_url="/account/password?x=1")
    assert response.status_code == 303
    assert response.headers["location"] == "/account/password?x=1"


@pytest.mark.parametrize(
    "target",
    [
        "//evil.example",
        "https://evil.example/",
        "/\\evil.example",
        "\\\\evil.example",
        "/\t/evil.example",
        "javascript:alert(1)",
        "evil.example",
        "/login",
        "/x\r\nSet-Cookie: pwned=1",
        pytest.param("/" + "a" * 3000, id="very-long"),
    ],
)
async def test_unsafe_next_values_fall_back_to_the_root(web_env: WebEnv, target: str) -> None:
    async with web_env.client() as client:
        response = await login(client, next_url=target)
    assert response.status_code == 303
    assert response.headers["location"] == "/"
    assert "pwned" not in str(response.headers)


async def test_login_form_carries_a_validated_next_only(web_env: WebEnv) -> None:
    async with web_env.client() as client:
        good = await client.get("/login", params={"next": "/account/password"})
        assert 'name="next" value="/account/password"' in good.text
        bad = await client.get("/login", params={"next": "//evil.example"})
        assert "evil.example" not in bad.text
        assert 'name="next" value=""' in bad.text


async def test_a_logged_in_visitor_of_the_login_page_is_sent_on(web_env: WebEnv) -> None:
    async with logged_in(web_env) as client:
        assert (await client.get("/login")).headers["location"] == "/"
        moved = await client.get("/login", params={"next": "/account/password"})
        assert moved.headers["location"] == "/account/password"
        evil = await client.get("/login", params={"next": "https://evil.example"})
        assert evil.headers["location"] == "/"


async def test_protected_pages_redirect_anonymous_visitors_to_login_with_next(
    web_env: WebEnv,
) -> None:
    async with web_env.client() as client:
        response = await client.get("/account/password", params={"x": "1"})
        assert response.status_code == 303
        assert response.headers["location"] == "/login?next=" + quote(
            "/account/password?x=1", safe=""
        )
        after = await login(client, next_url="/account/password?x=1")
        assert after.headers["location"] == "/account/password?x=1"
    async with web_env.client() as client:
        # a mutation from an expired/absent session goes to /login without a next target
        posted = await client.post("/logout", data={"csrf_token": "whatever"})
        assert posted.status_code == 303 and posted.headers["location"] == "/login"
        htmx = await client.get("/account/password", headers={"HX-Request": "true"})
        assert htmx.status_code == 401
        assert htmx.headers["hx-redirect"].startswith("/login")


@pytest.mark.parametrize(
    "host", ["", "evil.example/zzz?", "a b", "x@y/foo#", "panel.example.com:99"]
)
async def test_the_login_redirect_target_does_not_depend_on_the_host_header(
    web_env: WebEnv, host: str
) -> None:
    """Behind uvicorn on a unix socket the ASGI ``server`` is ``(<socket path>, None)``.

    ``request.url`` falls back to it when the Host header is missing or invalid, which turned the
    ``next`` target into ``/run/.../web.sock:None/account/password``. Caddy always sends a Host,
    but a health script, an HTTP/1.0 client or a mistake may not: the target comes from the scope.
    """

    async def on_unix_socket(scope: Any, receive: Any, send: Any) -> None:
        if scope["type"] == "http":
            scope = {**scope, "server": ("/run/mtpanel-web/web.sock", None)}
        await web_env.app(scope, receive, send)

    transport = httpx.ASGITransport(app=on_unix_socket)
    headers = {"X-Forwarded-For": ALLOWED_IP, "Host": host}
    async with httpx.AsyncClient(
        transport=transport, base_url="https://panel.example.com", headers=headers
    ) as client:
        response = await client.get("/account/password", params={"x": "1", "y": "a b"})
    assert response.status_code == 303
    assert response.headers["location"] == "/login?next=" + quote(
        "/account/password?x=1&y=a+b", safe=""
    )


# --- logout -------------------------------------------------------------------------------------


async def test_logout_revokes_the_session_and_the_cookie_stops_working(web_env: WebEnv) -> None:
    async with web_env.client() as client:
        token = session_cookie(await login(client))
        csrf = await session_csrf(client)
        response = await client.post("/logout", data={"csrf_token": csrf})
        assert (
            response.status_code == 303 and response.headers["location"] == "/login?msg=logged_out"
        )
        (cleared,) = set_cookies(response, SESSION_COOKIE)
        assert cleared.attrs["max-age"] == "0"
        page = await client.get("/login?msg=logged_out")
        assert "Вы вышли из панели." in page.text
        assert (await client.get("/account/password")).status_code == 303
    async with web_env.client() as replay:  # replaying the old cookie is anonymous
        replay.cookies.set(SESSION_COOKIE, token, domain="panel.example.com")
        assert (await replay.get("/account/password")).status_code == 303
    (row,) = await web_env.sessions()
    assert row.revoked_at is not None
    assert len(await web_env.audit("auth.logout")) == 1


async def test_logout_needs_post_and_a_token(web_env: WebEnv) -> None:
    async with logged_in(web_env) as client:
        assert (await client.get("/logout")).status_code == 405  # no state change on GET
        assert (await client.post("/logout")).status_code == 403
        assert (await client.get("/account/password")).status_code == 200
    assert (await web_env.sessions())[0].revoked_at is None


async def test_logout_everywhere_revokes_every_session_of_the_admin(web_env: WebEnv) -> None:
    async with logged_in(web_env) as a, logged_in(web_env, ip=OTHER_ALLOWED_IP) as b:
        csrf = await session_csrf(a)
        response = await a.post("/logout/all", data={"csrf_token": csrf})
        assert (
            response.status_code == 303
            and response.headers["location"] == "/login?msg=logged_out_all"
        )
        assert (await a.get("/account/password")).status_code == 303
        assert (await b.get("/account/password")).status_code == 303
    assert all(r.revoked_at is not None for r in await web_env.sessions())
    (entry,) = await web_env.audit("auth.logout_all")
    assert "2" in (entry.summary or "")


async def test_logout_everywhere_leaves_other_admins_alone(web_env: WebEnv) -> None:
    await web_env.add_admin("bob")
    async with logged_in(web_env) as a, web_env.client(ip=OTHER_ALLOWED_IP) as b:
        assert (await login(b, "bob")).status_code == 303
        await a.post("/logout/all", data={"csrf_token": await session_csrf(a)})
        assert (await b.get("/account/password")).status_code == 200


# --- password change ----------------------------------------------------------------------------

NEW_PASSWORD = "a completely new passphrase"


async def change(
    client: httpx.AsyncClient,
    *,
    current: str = ADMIN_PASSWORD,
    new: str = NEW_PASSWORD,
    again: str | None = None,
) -> httpx.Response:
    return await client.post(
        "/account/password",
        data={
            "csrf_token": await session_csrf(client),
            "current_password": current,
            "new_password": new,
            "new_password2": new if again is None else again,
        },
    )


async def test_password_change_revokes_other_sessions_but_not_the_current_one(
    web_env: WebEnv,
) -> None:
    async with logged_in(web_env) as a, logged_in(web_env, ip=OTHER_ALLOWED_IP) as b:
        response = await change(a)
        assert response.status_code == 303 and response.headers["location"] == "/account/password"
        assert (await a.get("/account/password")).status_code == 200  # still logged in
        assert (await b.get("/account/password")).status_code == 303  # the other one is gone
    async with web_env.client() as fresh, web_env.client(ip=OTHER_ALLOWED_IP) as fresh2:
        assert (await login(fresh, ADMIN_USER, ADMIN_PASSWORD)).status_code == 401
        assert (await login(fresh2, ADMIN_USER, NEW_PASSWORD)).status_code == 303
    (entry,) = await web_env.audit("auth.password_changed")
    assert "1" in (entry.summary or "")
    assert NEW_PASSWORD not in (entry.summary or "") + (entry.diff_json or "")
    assert len(await web_env.audit("auth.reauth")) == 1


async def test_password_change_flash_message_is_shown_once(web_env: WebEnv) -> None:
    async with logged_in(web_env) as client:
        await change(client)
        page = await client.get("/account/password")
        assert "Пароль изменён. Завершено других сессий: 0." in page.text
        assert "alert-success" in page.text
        again = await client.get("/account/password")
        assert "Пароль изменён" not in again.text


async def test_password_change_validation_errors(web_env: WebEnv) -> None:
    async with logged_in(web_env) as client:
        mismatch = await change(client, again="something else entirely")
        assert mismatch.status_code == 422 and "Пароли не совпадают." in mismatch.text
        short = await change(client, new="short", again="short")
        assert short.status_code == 422 and "не короче 12 символов" in short.text
        blank = await change(client, new=" " * 14, again=" " * 14)
        assert blank.status_code == 422
        wrong = await change(client, current=WRONG_PASSWORD)
        assert wrong.status_code == 422 and "Неверный текущий пароль." in wrong.text
        for page in (mismatch, short, wrong):
            assert WRONG_PASSWORD not in page.text and NEW_PASSWORD not in page.text
            assert 'value="' + NEW_PASSWORD not in page.text
    admin = await web_env.admin()
    assert await auth.verify_password(admin.password_hash, ADMIN_PASSWORD)  # unchanged
    assert await web_env.audit("auth.password_changed") == []
    failed = await web_env.audit("auth.reauth_failed")
    assert len(failed) == 1 and failed[0].ip == "203.0.113.10"


async def test_password_change_cannot_be_used_to_guess_the_current_password(
    web_env: WebEnv,
) -> None:
    async with logged_in(web_env) as client:
        for _ in range(5):
            assert (await change(client, current=WRONG_PASSWORD)).status_code == 422
        blocked = await change(client, current=ADMIN_PASSWORD)  # even the right one is refused
        assert blocked.status_code == 429 and "Слишком много неудачных попыток" in blocked.text
    admin = await web_env.admin()
    assert await auth.verify_password(admin.password_hash, ADMIN_PASSWORD)


async def test_password_change_requires_a_session_and_a_token(web_env: WebEnv) -> None:
    async with web_env.client() as anonymous:
        response = await anonymous.post(
            "/account/password",
            data={"current_password": "x", "new_password": "y" * 14, "new_password2": "y" * 14},
        )
        assert response.status_code == 303 and response.headers["location"] == "/login"
    async with logged_in(web_env) as client:
        no_token = await client.post(
            "/account/password",
            data={
                "current_password": ADMIN_PASSWORD,
                "new_password": NEW_PASSWORD,
                "new_password2": NEW_PASSWORD,
            },
        )
        assert no_token.status_code == 403


async def test_old_hashes_are_upgraded_on_login(
    sessionmaker: async_sessionmaker[AsyncSession],
    web_env: WebEnv,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from argon2 import PasswordHasher, Type

    stronger = PasswordHasher(time_cost=2, memory_cost=16, parallelism=1, type=Type.ID)
    old_hash = (await web_env.admin()).password_hash
    assert auth.needs_rehash(old_hash) is False
    monkeypatch.setattr(auth, "PASSWORD_HASHER", stronger)
    assert auth.needs_rehash(old_hash) is True
    async with web_env.client() as client:
        assert (await login(client)).status_code == 303
    new_hash = (await web_env.admin()).password_hash
    assert new_hash != old_hash and "m=16,t=2,p=1" in new_hash
    assert auth.needs_rehash(new_hash) is False
    assert await auth.verify_password(new_hash, ADMIN_PASSWORD)
    async with web_env.client() as client:
        assert (await login(client)).status_code == 303  # the upgraded hash works
