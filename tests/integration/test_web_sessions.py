# ruff: noqa: PT018, F811  (narrowing asserts; imported fixtures are used as parameters)
"""Session lifetime and binding, with a FakeClock (design 11.2): idle and absolute expiry,
refresh rate, IP binding, tampering, replay."""

from __future__ import annotations

import hashlib

import pytest
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from mtpanel.web.app import create_app
from tests.unit.test_web_harness import (
    OTHER_ALLOWED_IP,
    SESSION_COOKIE,
    WebEnv,
    fast_argon2,  # noqa: F401  (autouse fixture)
    login,
    session_csrf,
    set_cookies,
    web_env,  # noqa: F401  (fixture)
)

IDLE = 8 * 3600
ABSOLUTE = 72 * 3600
PROTECTED = "/account/password"


async def alive(client, path: str = PROTECTED) -> bool:  # type: ignore[no-untyped-def]
    response = await client.get(path)
    if response.status_code == 200:
        return True
    assert response.status_code == 303 and response.headers["location"].startswith("/login")
    return False


async def test_policy_defaults_match_the_design(web_env: WebEnv) -> None:
    policy = web_env.settings.sessions
    assert (policy.idle_timeout_s, policy.absolute_timeout_s) == (IDLE, ABSOLUTE)


async def test_idle_timeout_boundaries(web_env: WebEnv) -> None:
    async with web_env.client() as client:
        await login(client)
        web_env.clock.advance(IDLE - 1)
        assert await alive(client)  # one second before the idle limit
    async with web_env.client() as client:
        await login(client)
        web_env.clock.advance(IDLE)
        assert not await alive(client)  # exactly at the idle limit: gone


async def test_activity_keeps_the_session_alive_beyond_the_idle_timeout(web_env: WebEnv) -> None:
    async with web_env.client() as client:
        await login(client)
        for _ in range(5):
            web_env.clock.advance(IDLE - 60)
            assert await alive(client)
        # 5 * (8h - 60 s) is far beyond one idle period, still under the absolute limit
        assert web_env.clock.now() - (await web_env.sessions())[0].created_at < ABSOLUTE


async def test_absolute_timeout_ends_even_an_active_session(web_env: WebEnv) -> None:
    async with web_env.client() as client:
        await login(client)
        for _ in range(10):  # ten requests, 7 hours apart: 70 h of continuous activity
            web_env.clock.advance(7 * 3600)
            assert await alive(client)
        web_env.clock.advance(2 * 3600 - 1)  # 72 h minus one second after login
        assert await alive(client)
        web_env.clock.advance(1)  # exactly 72 h
        assert not await alive(client)
    (row,) = await web_env.sessions()
    assert row.expires_at - row.created_at == ABSOLUTE


async def test_expired_session_cookie_is_cleared_and_the_login_page_works_again(
    web_env: WebEnv,
) -> None:
    async with web_env.client() as client:
        await login(client)
        web_env.clock.advance(IDLE)
        response = await client.get(PROTECTED)
        assert response.status_code == 303
        (cleared,) = set_cookies(response, SESSION_COOKIE)
        assert cleared.attrs["max-age"] == "0"
        page = await client.get("/login")  # anonymous again: the form, not a redirect
        assert page.status_code == 200 and "Вход в панель" in page.text
        assert (await login(client)).status_code == 303
        assert await alive(client)


async def test_last_seen_is_refreshed_at_most_once_a_minute(web_env: WebEnv) -> None:
    async with web_env.client() as client:
        await login(client)
        t0 = web_env.clock.now()
        web_env.clock.advance(59)
        assert await alive(client)
        assert (await web_env.sessions())[0].last_seen_at == t0  # too soon: no write
        web_env.clock.advance(1)
        assert await alive(client)
        assert (await web_env.sessions())[0].last_seen_at == t0 + 60
        web_env.clock.advance(30)
        assert await alive(client)
        assert (await web_env.sessions())[0].last_seen_at == t0 + 60


async def test_idle_expiry_follows_the_refreshed_last_seen(web_env: WebEnv) -> None:
    async with web_env.client() as client:
        await login(client)
        web_env.clock.advance(3600)
        assert await alive(client)  # last_seen = t0 + 1 h
        web_env.clock.advance(IDLE - 1)
        assert await alive(client)
        web_env.clock.advance(IDLE)
        assert not await alive(client)


async def test_an_expired_request_writes_nothing(web_env: WebEnv) -> None:
    async with web_env.client() as client:
        await login(client)
        web_env.clock.advance(IDLE + 5)
        assert not await alive(client)
    (row,) = await web_env.sessions()
    assert row.revoked_at is None  # expiry is a judgement, not a write
    assert row.last_seen_at == row.created_at


# --- tampering and replay -----------------------------------------------------------------------


@pytest.mark.parametrize(
    "value",
    [
        "",
        "x",
        "A" * 43,
        "A" * 44,
        "a" * 1000,
        "'; DROP TABLE admin_sessions;--",
        "../../etc/passwd",
        "%00%00",
        "null",
        "undefined",
    ],
)
async def test_garbage_session_cookies_are_anonymous_not_errors(
    web_env: WebEnv, value: str
) -> None:
    async with web_env.client() as client:
        client.cookies.set(SESSION_COOKIE, value, domain="panel.example.com")
        assert not await alive(client)
        assert (await client.get("/healthz")).status_code == 200
    assert (await web_env.sessions()) == []


async def test_a_flipped_character_in_the_cookie_is_anonymous(web_env: WebEnv) -> None:
    async with web_env.client() as client:
        token = set_cookies(await login(client), SESSION_COOKIE)[0].value
    for index in (0, 20, 42):
        flipped = token[:index] + ("A" if token[index] != "A" else "B") + token[index + 1 :]
        async with web_env.client() as attacker:
            attacker.cookies.set(SESSION_COOKIE, flipped, domain="panel.example.com")
            assert not await alive(attacker)
    async with web_env.client() as owner:
        owner.cookies.set(SESSION_COOKIE, token, domain="panel.example.com")
        assert await alive(owner)


async def test_the_database_hash_is_not_a_usable_cookie(web_env: WebEnv) -> None:
    """A leaked database (id_hash) must not be replayable as a session cookie."""
    async with web_env.client() as client:
        await login(client)
    (row,) = await web_env.sessions()
    for forged in (row.id_hash, row.id_hash[:43]):
        async with web_env.client() as attacker:
            attacker.cookies.set(SESSION_COOKIE, forged, domain="panel.example.com")
            assert not await alive(attacker)


async def test_the_csrf_token_is_not_a_session_cookie(web_env: WebEnv) -> None:
    async with web_env.client() as client:
        await login(client)
    (row,) = await web_env.sessions()
    async with web_env.client() as attacker:
        attacker.cookies.set(SESSION_COOKIE, row.csrf_token, domain="panel.example.com")
        assert not await alive(attacker)


async def test_the_cookie_name_of_the_other_mode_is_ignored(web_env: WebEnv) -> None:
    async with web_env.client() as client:
        token = set_cookies(await login(client), SESSION_COOKIE)[0].value
    async with web_env.client() as other:
        other.cookies.set("mtp_sid", token, domain="panel.example.com")  # the http-dev name
        assert not await alive(other)


async def test_sessions_survive_an_application_restart(
    web_env: WebEnv, sessionmaker: async_sessionmaker[AsyncSession]
) -> None:
    async with web_env.client() as client:
        token = set_cookies(await login(client), SESSION_COOKIE)[0].value
    restarted = WebEnv(
        app=create_app(web_env.settings, clock=web_env.clock, sessionmaker=sessionmaker),
        settings=web_env.settings,
        clock=web_env.clock,
        sm=sessionmaker,
    )
    async with restarted.client() as client:
        client.cookies.set(SESSION_COOKIE, token, domain="panel.example.com")
        assert await alive(client)  # the state lives in the database, not in the process


# --- IP binding ---------------------------------------------------------------------------------


async def test_a_session_used_from_another_ip_is_revoked_and_audited(web_env: WebEnv) -> None:
    async with web_env.client() as owner:
        token = set_cookies(await login(owner), SESSION_COOKIE)[0].value
        assert await alive(owner)
    async with web_env.client(ip=OTHER_ALLOWED_IP) as thief:  # allow-listed, but not the owner's IP
        thief.cookies.set(SESSION_COOKIE, token, domain="panel.example.com")
        assert not await alive(thief)
    async with web_env.client() as owner_again:  # the legitimate owner is logged out too
        owner_again.cookies.set(SESSION_COOKIE, token, domain="panel.example.com")
        assert not await alive(owner_again)
    (row,) = await web_env.sessions()
    assert row.id_hash == hashlib.sha256(token.encode()).hexdigest()
    assert row.revoked_at == web_env.clock.now()
    (entry,) = await web_env.audit("auth.session_ip_mismatch")
    assert entry.ip == OTHER_ALLOWED_IP and entry.actor == f"admin:{(await web_env.admin()).id}"
    assert "203.0.113.10" in (entry.summary or "") and OTHER_ALLOWED_IP in (entry.summary or "")
    assert entry.request_id


async def test_equivalent_spellings_of_the_same_ip_keep_the_session(web_env: WebEnv) -> None:
    async with web_env.client() as owner:
        token = set_cookies(await login(owner), SESSION_COOKIE)[0].value
    async with web_env.client(ip="::ffff:203.0.113.10") as mapped:
        mapped.cookies.set(SESSION_COOKIE, token, domain="panel.example.com")
        assert await alive(mapped)  # IPv4-mapped IPv6 is the same address
    assert await web_env.audit("auth.session_ip_mismatch") == []


async def test_each_session_is_bound_to_its_own_ip(web_env: WebEnv) -> None:
    async with web_env.client() as a, web_env.client(ip=OTHER_ALLOWED_IP) as b:
        await login(a)
        await login(b)
        assert await alive(a) and await alive(b)
    assert {r.ip for r in await web_env.sessions()} == {"203.0.113.10", OTHER_ALLOWED_IP}


# --- background polls do not keep a session alive -----------------------------------------------

POLL = {"HX-Request": "true"}


async def test_a_polling_page_cannot_keep_a_session_alive_past_the_idle_timeout(
    web_env: WebEnv,
) -> None:
    """A forgotten tab on a live page polls every few seconds for days; the idle timeout must still
    end the session eight hours after the last thing a person did."""
    async with web_env.client() as client:
        await login(client)
        logged_in_at = web_env.clock.now()
        for _ in range(IDLE // 300 - 1):  # every five minutes for just under eight hours
            web_env.clock.advance(300)
            assert (await client.get(PROTECTED, headers=POLL)).status_code == 200
        assert (await web_env.sessions())[0].last_seen_at == logged_in_at  # polls wrote nothing
        web_env.clock.advance(300)  # eight hours after the login: the very next poll is refused
        poll = await client.get(PROTECTED, headers=POLL)
        assert poll.status_code == 401 and poll.headers["hx-redirect"].startswith("/login")
        assert not await alive(client)


async def test_what_a_person_does_still_extends_the_session(web_env: WebEnv) -> None:
    activity: list[tuple[str, dict[str, str]]] = [
        ("plain page load", {}),
        ("boosted navigation", {"HX-Request": "true", "HX-Boosted": "true"}),
        ("boosted, any case", {"HX-Request": "TRUE", "HX-Boosted": "True"}),
    ]
    for name, headers in activity:
        async with web_env.client() as client:
            await login(client)
            web_env.clock.advance(IDLE - 100)
            assert (await client.get(PROTECTED, headers=headers)).status_code == 200, name
            assert (await web_env.sessions())[-1].last_seen_at == web_env.clock.now(), name
            web_env.clock.advance(IDLE - 100)  # far past eight hours after the login ...
            assert await alive(client), name  # ... but not after the click


async def test_an_htmx_post_counts_as_activity(web_env: WebEnv) -> None:
    async with web_env.client() as client:
        await login(client)
        csrf = await session_csrf(client)
        web_env.clock.advance(IDLE - 100)
        done = await client.post(
            "/account/password",
            data={"current_password": "x", "new_password": "short", "new_password2": "short"},
            headers={**POLL, "X-CSRF-Token": csrf},
        )
        assert done.status_code == 422  # reached the handler: a user action, not a poll
        assert (await web_env.sessions())[0].last_seen_at == web_env.clock.now()
        web_env.clock.advance(IDLE - 100)
        assert await alive(client)


async def test_an_htmx_read_that_is_explicitly_not_boosted_does_not_count(web_env: WebEnv) -> None:
    async with web_env.client() as client:
        await login(client)
        t0 = web_env.clock.now()
        web_env.clock.advance(IDLE - 100)
        for spelling in ({"HX-Request": "true", "HX-Boosted": "false"}, {"HX-Request": "True"}):
            response = await client.get(PROTECTED, headers=spelling)
            assert response.status_code == 200
            assert (await web_env.sessions())[0].last_seen_at == t0
        web_env.clock.advance(100)
        assert (await client.get(PROTECTED, headers=POLL)).status_code == 401
