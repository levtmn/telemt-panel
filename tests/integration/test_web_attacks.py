# ruff: noqa: PT018, F811  (narrowing asserts; imported fixtures are used as parameters)
"""Attacker simulation against the web core (design 11.1 - 11.3).

Every test here is an exploit attempt that must fail: spoofed or exotic client addresses, path
tricks that try to leave ``/static`` or dodge the rate limit, forged tokens that agree with the real
one on a prefix only, headers and methods a browser never sends, parallel guessing, and script
payloads in every place a user-controlled string is echoed. They go through the ASGI interface
directly where an HTTP client library would normalise the evidence away (``httpx`` resolves ``..``
and re-encodes paths).
"""

from __future__ import annotations

import ast
import asyncio
import random
from collections import Counter
from collections.abc import Callable
from pathlib import Path
from typing import Any
from urllib.parse import quote, unquote

import httpx
import pytest
from fastapi import Request
from fastapi.responses import PlainTextResponse
from markupsafe import escape
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from starlette.types import Message

from mtpanel.web.forms import safe_next
from tests.unit.test_web_harness import (
    ADMIN_PASSWORD,
    ADMIN_USER,
    ALLOWED_IP,
    FOREIGN_IP,
    LOGIN_ERROR,
    WRONG_PASSWORD,
    CountingHasher,
    WebEnv,
    add_route,
    build_env,
    counting,  # noqa: F401  (fixture)
    fast_argon2,  # noqa: F401  (autouse fixture)
    form_csrf,
    logged_in,
    login,
    make_settings,
    session_csrf,
    set_cookies,
    stable_html,
    web_env,  # noqa: F401  (fixture)
)
from tests.unit.test_web_templates_lint import lint_template

ORIGIN = "https://panel.example.com"


class RawResponse:
    def __init__(self, status: int, headers: dict[str, str], body: bytes) -> None:
        self.status = status
        self.headers = headers
        self.body = body


async def raw_request(
    env: WebEnv,
    method: str,
    raw_path: str,
    *,
    headers: dict[str, str] | None = None,
    body: bytes = b"",
    ip: str | None = ALLOWED_IP,
) -> RawResponse:
    """One request as uvicorn hands it over: decoded ``path``, untouched ``raw_path``."""
    path, _, query = raw_path.partition("?")
    pairs: list[tuple[bytes, bytes]] = [(b"host", b"panel.example.com")]
    if ip is not None:
        pairs.append((b"x-forwarded-for", ip.encode()))
    for key, value in (headers or {}).items():
        pairs.append((key.lower().encode(), value.encode("latin-1")))
    scope: dict[str, Any] = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method,
        "scheme": "https",
        "path": unquote(path),
        "raw_path": path.encode(),
        "query_string": query.encode(),
        "root_path": "",
        "headers": pairs,
        "client": ("198.51.100.1", 40000),
        "server": ("panel.example.com", 443),
    }
    sent: list[Message] = []
    delivered = False

    async def receive() -> Message:
        nonlocal delivered
        if not delivered:
            delivered = True
            return {"type": "http.request", "body": body, "more_body": False}
        await asyncio.sleep(0.01)
        return {"type": "http.disconnect"}

    async def send(message: Message) -> None:
        sent.append(message)

    await env.app(scope, receive, send)
    start = next(m for m in sent if m["type"] == "http.response.start")
    response_headers = {k.decode(): v.decode("latin-1") for k, v in start["headers"]}
    payload = b"".join(m.get("body", b"") for m in sent if m["type"] == "http.response.body")
    return RawResponse(int(start["status"]), response_headers, payload)


def cookie_header(client: httpx.AsyncClient) -> str:
    return "; ".join(f"{name}={value}" for name, value in client.cookies.items())


# --- path tricks --------------------------------------------------------------------------------

#: Spellings that must never reach a file outside ``static/`` nor be served as anything but the
#: generic 404 (every one of them is rejected by the router or by StaticFiles).
PATH_TRICKS = [
    "/static/../app.py",
    "/static/%2e%2e/app.py",
    "/static/%2e%2e/%2e%2e/web/app.py",
    "/static/..%2fapp.py",
    "/static/..%5capp.py",
    "/static/%252e%252e/app.py",
    "/static/../../../../etc/passwd",
    "/static//etc/passwd",
    "/static/%2fetc/passwd",
    "/static/..;/app.py",
    "/static/%00",
    "/static/app.css%00.png",
    "/static/.",
    "/static/..",
    "/static/%2e%2e",
    "/static/vendor/",
    "/static",
    "/static/__pycache__/",
    "//static/app.css",
    "/./static/app.css",
    "//login",
    "/login/",
    "/login//",
    "/Login",
    "/login;x",
    "/login%2f",
    "/login%00",
    "/login%20",
    "/healthz/",
    "/healthz%2f",
    "//",
    "/..",
    "/%2e%2e/",
    "/templates/base.html",
    "/web/app.py",
    "/__pycache__/",
]


@pytest.mark.parametrize("ip", [ALLOWED_IP, FOREIGN_IP], ids=["allowed", "foreign"])
async def test_no_spelling_of_a_path_escapes_static_or_reveals_the_site(
    web_env: WebEnv, ip: str
) -> None:
    for path in PATH_TRICKS:
        response = await raw_request(web_env, "GET", path, ip=ip)
        assert (response.status, response.body) == (404, b"Not Found"), path
        assert "set-cookie" not in response.headers, path


async def test_static_serves_exactly_the_files_in_the_static_tree(web_env: WebEnv) -> None:
    served = await raw_request(web_env, "GET", "/static/vendor/../app.css")
    assert served.status == 200 and b".app-shell" in served.body  # inside the tree: fine
    direct = await raw_request(web_env, "GET", "/static/app.css")
    assert direct.body == served.body
    for hidden in ("/static/app.py", "/static/templates/base.html", "/static/../app.py"):
        assert (await raw_request(web_env, "GET", hidden)).status == 404


async def test_static_does_not_accept_writes_or_listings(web_env: WebEnv) -> None:
    async with logged_in(web_env) as client:
        csrf = await session_csrf(client)
        headers = {"cookie": cookie_header(client), "origin": ORIGIN, "x-csrf-token": csrf}
    for method in ("POST", "PUT", "DELETE", "PATCH"):
        response = await raw_request(web_env, method, "/static/app.css", headers=headers)
        assert response.status in (404, 405), method
    for listing in ("/static/", "/static/vendor", "/static/vendor/"):
        assert (await raw_request(web_env, "GET", listing)).status == 404


# --- the login rate limit and the failure counters cannot be dodged by spelling ------------------


async def test_the_login_rate_limit_counts_every_spelling_of_the_path(web_env: WebEnv) -> None:
    spellings = [
        "/login",
        "/%6cogin",
        "/%6C%6F%67%69%6E",
        "/login?a=1",
        "/login?",
        "/login?next=/x",
    ]
    for i in range(30):
        response = await raw_request(web_env, "GET", spellings[i % len(spellings)])
        assert response.status == 200, (i, spellings[i % len(spellings)])
    for spelling in spellings:
        blocked = await raw_request(web_env, "GET", spelling)
        assert blocked.status == 429, spelling
        assert int(blocked.headers["retry-after"]) >= 1
    # the limit is per IP: another allowed address is untouched
    assert (await raw_request(web_env, "GET", "/login", ip="203.0.113.77")).status == 200


SPELLINGS_OF_ONE_IP = [
    "203.0.113.10",
    " 203.0.113.10 ",
    "::ffff:203.0.113.10",
    "::FFFF:203.0.113.10",
    "::ffff:cb00:710a",
    "0:0:0:0:0:ffff:203.0.113.10",
    "0000:0000:0000:0000:0000:ffff:cb00:710a",
]


async def test_every_spelling_of_one_ip_shares_a_single_failure_counter(
    counting: CountingHasher, web_env: WebEnv
) -> None:
    statuses = []
    for i in range(14):
        async with web_env.client(ip=SPELLINGS_OF_ONE_IP[i % len(SPELLINGS_OF_ONE_IP)]) as client:
            page = await client.get("/login")
            response = await client.post(
                "/login",
                data={
                    "username": ADMIN_USER,
                    "password": WRONG_PASSWORD,
                    "csrf_token": form_csrf(page.text),
                },
            )
        statuses.append(response.status_code)
    assert statuses == [401] * 5 + [429] * 9
    assert counting.verify_calls == 5  # the blocked ones never reach Argon2


async def test_parallel_guesses_with_many_spellings_of_the_name_cannot_overshoot_the_limit(
    counting: CountingHasher, sessionmaker: async_sessionmaker[AsyncSession]
) -> None:
    env = await build_env(sessionmaker, make_settings(sessions={"login_rate_per_min": 1000}))
    names = [ADMIN_USER, " ALICE ", "Alice", "ａｌｉｃｅ", "alice "]

    async def guess(i: int) -> int:
        async with env.client() as client:
            page = await client.get("/login")
            response = await client.post(
                "/login",
                data={
                    "username": names[i % len(names)],
                    "password": f"{WRONG_PASSWORD} {i}",
                    "csrf_token": form_csrf(page.text),
                },
            )
            return response.status_code

    statuses = Counter(await asyncio.gather(*[guess(i) for i in range(40)]))
    assert statuses == {401: 5, 429: 35}
    assert counting.verify_calls == 5 and counting.max_active == 1
    # all five count against the one account, whatever the spelling
    assert [a.username for a in await env.attempts()] == [ADMIN_USER] * 5


# --- tokens that agree with the real one on a prefix only ----------------------------------------


def flip_last(token: str) -> str:
    return token[:-1] + ("A" if token[-1] != "A" else "B")


def flip_first(token: str) -> str:
    return ("A" if token[0] != "A" else "B") + token[1:]


def flip_middle(token: str) -> str:
    mid = len(token) // 2
    return token[:mid] + ("A" if token[mid] != "A" else "B") + token[mid + 1 :]


TOKEN_MUTATIONS: dict[str, Callable[[str], str]] = {
    "last": flip_last,
    "first": flip_first,
    "middle": flip_middle,
    "truncated": lambda t: t[:-1],
    "extended": lambda t: t + "A",
    "suffix-only": lambda t: "A" * 8 + t[8:],
    "prefix-only": lambda t: t[:8] + "A" * (len(t) - 8),
    "case-swapped": lambda t: t.swapcase(),
    "reversed": lambda t: t[::-1],
}


@pytest.mark.parametrize("mutation", TOKEN_MUTATIONS)
async def test_a_session_token_must_match_in_full(web_env: WebEnv, mutation: str) -> None:
    async with logged_in(web_env) as client:
        good = await session_csrf(client)
        bad = TOKEN_MUTATIONS[mutation](good)
        assert bad != good
        by_field = await client.post("/logout", data={"csrf_token": bad})
        by_header = await client.post("/logout", headers={"X-CSRF-Token": bad})
        assert (by_field.status_code, by_header.status_code) == (403, 403)
        assert (await client.get("/account/password")).status_code == 200  # still logged in
        assert (await client.post("/logout", data={"csrf_token": good})).status_code == 303


@pytest.mark.parametrize("mutation", TOKEN_MUTATIONS)
async def test_the_pre_login_token_must_match_in_full(web_env: WebEnv, mutation: str) -> None:
    async with web_env.client() as client:
        page = await client.get("/login")
        good = form_csrf(page.text)
        bad = TOKEN_MUTATIONS[mutation](good)
        assert bad != good
        credentials = {"username": ADMIN_USER, "password": ADMIN_PASSWORD}
        # forged form field, genuine cookie
        forged_field = await client.post("/login", data={**credentials, "csrf_token": bad})
        assert forged_field.status_code == 403
        # genuine form field, forged cookie (what a cookie-tossing attacker could do over http)
        client.cookies.set("__Host-mtp_csrf", bad, domain="panel.example.com")
        forged_cookie = await client.post("/login", data={**credentials, "csrf_token": good})
        assert forged_cookie.status_code == 403
        assert await web_env.sessions() == [] and await web_env.attempts() == []


async def test_a_cookie_and_a_field_that_agree_but_are_not_a_generated_token_are_refused(
    web_env: WebEnv,
) -> None:
    """The double-submit scheme must not accept an attacker-chosen pair (shape check)."""
    async with web_env.client() as client:
        for forged in (
            "a",
            "A" * 42,
            "A" * 44,
            "A" * 43 + "=",
            "../" * 15,
            " " * 43,
            "A B" * 14 + "AA",
        ):
            client.cookies.set("__Host-mtp_csrf", forged, domain="panel.example.com")
            response = await client.post(
                "/login",
                data={"username": ADMIN_USER, "password": ADMIN_PASSWORD, "csrf_token": forged},
            )
            assert response.status_code == 403, forged
    assert await web_env.sessions() == []


async def test_a_pre_login_token_is_not_a_session_token_and_the_reverse(web_env: WebEnv) -> None:
    async with logged_in(web_env) as session_client:
        session_token = await session_csrf(session_client)
    async with web_env.client() as anonymous:
        page = await anonymous.get("/login")
        anon_token = form_csrf(page.text)
        # the session's token as the field, the cookie genuine
        used_as_anon = await anonymous.post(
            "/login",
            data={"username": ADMIN_USER, "password": ADMIN_PASSWORD, "csrf_token": session_token},
        )
        assert used_as_anon.status_code == 403
    async with logged_in(web_env) as client:
        assert (await client.post("/logout", data={"csrf_token": anon_token})).status_code == 403


# --- the Origin / Sec-Fetch-Site guard covers every mutating method ------------------------------


@pytest.mark.parametrize("method", ["POST", "PUT", "PATCH", "DELETE"])
async def test_the_origin_guard_covers_every_mutating_method(web_env: WebEnv, method: str) -> None:
    calls: list[str] = []

    async def handler(request: Request) -> PlainTextResponse:
        calls.append(request.method)
        return PlainTextResponse("mutated")

    add_route(web_env, "/_t/mutate", handler, [method])
    async with logged_in(web_env) as client:
        csrf = await session_csrf(client)
        base = {"X-CSRF-Token": csrf}  # a perfectly valid token
        evil = [
            {"Origin": "https://evil.example"},
            {"Origin": "https://panel.example.com.evil.example"},
            {"Origin": "null", "Sec-Fetch-Site": "cross-site"},
            {"Sec-Fetch-Site": "cross-site"},
            {"Origin": ORIGIN, "Sec-Fetch-Site": "cross-site"},
        ]
        for extra in evil:
            merged = {**base, **extra}
            response = await client.request(method, "/_t/mutate", headers=merged)
            assert response.status_code == 403, extra
        assert calls == []
        ok = await client.request(method, "/_t/mutate", headers=base)
        assert (ok.status_code, ok.text) == (200, "mutated")
    assert calls == [method]


# --- websockets pass through the same gate -------------------------------------------------------


async def run_websocket(env: WebEnv, ip: str) -> list[Message]:
    sent: list[Message] = []
    queue: list[Message] = [{"type": "websocket.connect"}]

    async def receive() -> Message:
        return queue.pop(0) if queue else {"type": "websocket.disconnect", "code": 1000}

    async def send(message: Message) -> None:
        sent.append(message)

    scope = {
        "type": "websocket",
        "path": "/_t/ws",
        "raw_path": b"/_t/ws",
        "headers": [(b"x-forwarded-for", ip.encode()), (b"host", b"panel.example.com")],
        "client": ("198.51.100.1", 1),
        "scheme": "wss",
        "query_string": b"",
        "root_path": "",
        "subprotocols": [],
    }
    await env.app(scope, receive, send)
    return sent


async def test_the_allowlist_gates_a_websocket_endpoint_added_later(web_env: WebEnv) -> None:
    """A future live-update socket would otherwise be reachable from any address."""
    reached: list[str] = []

    async def endpoint(websocket: Any) -> None:
        reached.append("handler")
        await websocket.accept()
        await websocket.close()

    web_env.app.router.add_websocket_route("/_t/ws", endpoint)
    foreign = await run_websocket(web_env, FOREIGN_IP)
    assert [m["type"] for m in foreign] == ["websocket.close"] and reached == []
    absent = await run_websocket(web_env, "")  # an unparsable client address
    assert [m["type"] for m in absent] == ["websocket.close"] and reached == []
    allowed = await run_websocket(web_env, ALLOWED_IP)
    assert allowed[0]["type"] == "websocket.accept" and reached == ["handler"]


# --- methods and content types a browser would never send ----------------------------------------


@pytest.mark.parametrize(
    "method", ["post", "Post", "get", "HEAD", "TRACE", "CONNECT", "PROPFIND", "PURGE", "X" * 40]
)
async def test_odd_methods_never_reach_a_mutating_handler(web_env: WebEnv, method: str) -> None:
    async with logged_in(web_env) as client:
        csrf = await session_csrf(client)
        headers = {"cookie": cookie_header(client), "origin": ORIGIN, "x-csrf-token": csrf}
        response = await raw_request(web_env, method, "/logout", headers=headers)
        assert response.status == 405
        assert (await client.get("/account/password")).status_code == 200
    assert await web_env.audit("auth.logout") == []
    assert (await web_env.sessions())[0].revoked_at is None


async def test_the_content_type_is_matched_case_insensitively(web_env: WebEnv) -> None:
    async with logged_in(web_env) as client:
        csrf = await session_csrf(client)
        response = await client.post(
            "/logout",
            content=f"csrf_token={csrf}".encode(),
            headers={"content-type": "Application/X-WWW-Form-Urlencoded"},
        )
        assert response.status_code == 303 and response.headers["location"].startswith("/login")


async def test_a_token_in_the_query_string_or_a_text_body_is_ignored(web_env: WebEnv) -> None:
    async with logged_in(web_env) as client:
        csrf = await session_csrf(client)
        in_query = await client.post(f"/logout?csrf_token={csrf}")
        in_text = await client.post(
            "/logout", content=f"csrf_token={csrf}".encode(), headers={"content-type": "text/plain"}
        )
        in_json = await client.post(
            "/logout",
            content=f'{{"csrf_token": "{csrf}"}}'.encode(),
            headers={"content-type": "application/json"},
        )
        assert [in_query.status_code, in_text.status_code, in_json.status_code] == [403] * 3
        assert (await client.get("/account/password")).status_code == 200


async def test_no_cross_origin_resource_sharing_is_ever_granted(web_env: WebEnv) -> None:
    probe = {
        "origin": "https://evil.example",
        "access-control-request-method": "POST",
        "access-control-request-headers": "x-csrf-token",
    }
    for path in ("/login", "/healthz", "/account/password", "/logout", "/static/app.css"):
        for method in ("OPTIONS", "GET", "POST"):
            response = await raw_request(web_env, method, path, headers=probe)
            assert not [h for h in response.headers if h.startswith("access-control-")], (
                method,
                path,
            )
            if method == "OPTIONS":
                assert response.status in (404, 405), (path, response.status)


# --- scripts and markup in every place a user string is echoed -----------------------------------

PAYLOADS = [
    '"><script>alert(1)</script>',
    "' onfocus='alert(1)' autofocus x='",
    "</textarea><svg onload=alert(1)>",
    "<img src=x onerror=alert(1)>",
    "javascript:alert(1)",
    "{{7*7}}{% raw %}{{config}}",
    "${7*7}<%= 7*7 %>",
]


@pytest.mark.parametrize("payload", PAYLOADS)
async def test_user_strings_are_escaped_wherever_the_login_page_echoes_them(
    web_env: WebEnv, payload: str
) -> None:
    async with web_env.client() as client:
        # ``msg`` is a lookup key limited to 32 characters; it is never echoed
        page = await client.get("/login", params={"next": f"/x{payload}", "msg": payload[:32]})
        assert page.status_code == 200
        # the message key is only looked up, never echoed (``next`` may legitimately contain it)
        msg_only = await client.get("/login", params={"msg": payload[:32]})
        assert msg_only.status_code == 200 and payload not in msg_only.text
        failed = await client.post(
            "/login",
            data={
                "username": payload,
                "password": WRONG_PASSWORD,
                "next": f"/x{payload}",
                "csrf_token": form_csrf(page.text),
            },
        )
    assert failed.status_code == 401
    for html in (page.text, failed.text):
        # the lint of the template tests, run over the *output*: any injected script, handler or
        # style attribute would show up as a problem
        assert lint_template(html) == []
        assert html.count("<script") == html.count('<script src="/static/')  # only our files
    # the posted values come back escaped, never raw
    assert str(escape(payload)) in failed.text
    if str(escape(payload)) != payload:
        assert payload not in failed.text
    # the redirect target survives only if it is a valid same-site path, and then escaped
    target = safe_next(f"/x{payload}")
    assert f'name="next" value="{escape(target)}"' in failed.text


@pytest.mark.parametrize("payload", PAYLOADS)
async def test_an_oversized_or_hostile_message_key_is_a_plain_error_that_echoes_nothing(
    web_env: WebEnv, payload: str
) -> None:
    async with web_env.client() as client:
        response = await client.get("/login", params={"msg": payload * 3})
    assert response.status_code == 422
    assert payload not in response.text and str(escape(payload)) not in response.text


async def test_templates_are_never_evaluated_from_user_input(web_env: WebEnv) -> None:
    probe = "{{ 7*7 }}{{ config }}{{ request.app }}{% raw %}"
    async with web_env.client() as client:
        page = await client.get("/login")
        failed = await client.post(
            "/login",
            data={
                "username": probe,
                "password": WRONG_PASSWORD,
                "csrf_token": form_csrf(page.text),
            },
        )
    assert str(escape(probe)) in failed.text  # echoed verbatim and inert
    assert "FastAPI object" not in failed.text and "mtpanel.web" not in failed.text


# --- no oracle for user names: every kind of failure is the same page ----------------------------


async def failing_login_pages(env: WebEnv) -> dict[str, httpx.Response]:
    """One failed login per kind of failure, each from a fresh address (no IP block interferes)."""
    pages: dict[str, httpx.Response] = {}

    async def fail(kind: str, name: str, password: str, ip: str) -> None:
        async with env.client(ip=ip) as client:
            pages[kind] = await login(client, name, password)

    await fail("wrong password", ADMIN_USER, WRONG_PASSWORD, "203.0.113.21")
    await fail("unknown short name", "mallory", WRONG_PASSWORD, "203.0.113.22")
    await fail("unknown long name", "administrator-two", WRONG_PASSWORD, "203.0.113.23")
    await fail("name with spaces and capitals", "  ALICE  ", WRONG_PASSWORD, "203.0.113.24")
    await fail("password typed as name", "hunter2hunter2hunter2", WRONG_PASSWORD, "203.0.113.25")
    await fail("empty", "", "", "203.0.113.26")
    await fail("the right password under another name", "mallory", ADMIN_PASSWORD, "203.0.113.27")
    for i in range(20):  # lock the account from other addresses, 4 failures each
        async with env.client(ip=f"203.0.113.{100 + i // 4}") as client:
            await login(client, ADMIN_USER, WRONG_PASSWORD)
    assert (await env.admin()).locked_until is not None
    await fail("locked, wrong password", ADMIN_USER, WRONG_PASSWORD, "203.0.113.28")
    await fail("locked, right password", ADMIN_USER, ADMIN_PASSWORD, "203.0.113.29")
    return pages


def comparable(response: httpx.Response) -> tuple[int, list[str], str]:
    """Status, header names (no values: Content-Length differs with the echoed name), page."""
    names = sorted(k.lower() for k in response.headers if k.lower() != "content-length")
    return response.status_code, names, stable_html(response.text)


async def test_no_kind_of_failed_login_can_be_told_from_another(web_env: WebEnv) -> None:
    pages = await failing_login_pages(web_env)
    reference = comparable(pages["wrong password"])
    assert reference[0] == 401 and LOGIN_ERROR in pages["wrong password"].text
    for kind, response in pages.items():
        assert response.status_code == 401 and LOGIN_ERROR in response.text, kind
        assert not set_cookies(response), kind  # no cookie of any kind is set on a failure
        assert ADMIN_PASSWORD not in response.text and WRONG_PASSWORD not in response.text, kind
        if kind != "empty":  # (an empty name moves the autofocus to the user name field)
            assert comparable(response) == reference, kind


async def test_a_locked_account_still_costs_one_verification_like_any_other_failure(
    counting: CountingHasher, web_env: WebEnv
) -> None:
    await failing_login_pages(web_env)  # leaves alice locked
    async with web_env.client(ip="203.0.113.30") as client:
        before = counting.verify_calls
        response = await login(client, ADMIN_USER, ADMIN_PASSWORD)
    assert response.status_code == 401
    assert counting.verify_calls - before == 1  # a dummy hash, never "skip the work"
    assert not await web_env.sessions()


# --- response splitting and header injection ------------------------------------------------------

CRLF_PAYLOADS = [
    "%0d%0aSet-Cookie:%20evil=1",
    "%0aLocation:%20https://evil.example",
    "%0d%0a%0d%0a<script>alert(1)</script>",
    "%E5%98%8A%E5%98%8DSet-Cookie:%20evil=1",  # U+560A U+560D, cut to CR LF by a latin-1 fold
    "\r\nSet-Cookie: evil=1",
]


def redirect_quote(url: str) -> str:
    """How Starlette's ``RedirectResponse`` writes ``url`` into the ``Location`` header."""
    return quote(url, safe=":/%#?=@[]!$&'()*+,;")


def no_injected_header(response: RawResponse) -> None:
    """No raw CR/LF anywhere in a header, no header the application did not mean to send.

    (A *percent-encoded* ``%0d%0a`` inside a value is harmless text: it is exactly what proves the
    redirect was quoted.)
    """
    for name, value in response.headers.items():
        assert "\r" not in name + value and "\n" not in name + value, name
    assert not [name for name in response.headers if "evil" in name or "injected" in name]
    assert "set-cookie" not in response.headers


@pytest.mark.parametrize("payload", CRLF_PAYLOADS)
async def test_hostile_characters_never_end_up_in_a_response_header(
    web_env: WebEnv, payload: str
) -> None:
    # 1. an anonymous GET of a protected page is redirected to /login?next=<that page>
    unauthenticated = await raw_request(web_env, "GET", f"/account/password?x={payload}")
    assert unauthenticated.status == 303
    no_injected_header(unauthenticated)
    assert unauthenticated.headers["location"].startswith("/login?next=%2Faccount%2Fpassword")
    # 2. the same through the htmx path
    htmx = await raw_request(
        web_env,
        "GET",
        "/account/password",
        headers={"hx-request": "true", "hx-current-url": f"{ORIGIN}/page?q={payload}"},
    )
    assert htmx.status == 401
    no_injected_header(htmx)
    assert "\n" not in htmx.headers["hx-redirect"] and htmx.headers["hx-redirect"].startswith(
        "/login"
    )
    # 3. a successful login with a hostile ``next`` redirects to a safe place
    async with web_env.client() as client:
        response = await login(client, next_url=f"/x{payload}")
    assert response.status_code == 303
    location = response.headers["location"]
    assert "\r" not in location and "\n" not in location
    assert location == redirect_quote(safe_next(f"/x{payload}"))  # the validated path, or "/"
    assert not [name for name in response.headers if "evil" in name]
    # 4. the login page for a visitor who is already logged in
    async with logged_in(web_env, ip="203.0.113.60") as client:
        again = await client.get("/login", params={"next": f"/x{payload}"})
        assert again.status_code == 303
        assert "\r" not in again.headers["location"] and "\n" not in again.headers["location"]
        assert again.headers["location"] == redirect_quote(safe_next(f"/x{payload}"))


# --- the same question asked of a flood: nothing is written per request --------------------------


async def test_a_flood_of_refused_logins_leaves_a_single_audit_row(web_env: WebEnv) -> None:
    async with web_env.client() as client:
        for _ in range(5):
            assert (await login(client, ADMIN_USER, WRONG_PASSWORD)).status_code == 401
        # three more minutes of hammering a blocked address (rate limit: 30 requests a minute,
        # so the clock moves on a little between rounds)
        for _ in range(3):
            for _ in range(10):
                assert (await login(client, ADMIN_USER, WRONG_PASSWORD)).status_code == 429
            web_env.clock.advance(61)
    assert len(await web_env.audit("auth.login_blocked")) == 1
    assert len(await web_env.attempts()) == 5
    assert len(await web_env.audit("auth.login_failed")) == 5


# --- a seeded fuzz: hostile requests never produce a 500 or a response without the headers -------

FUZZ_METHODS = ["GET", "POST", "POST", "POST", "GET", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"]
FUZZ_PATHS = [
    "/",
    "/login",
    "/logout",
    "/logout/all",
    "/account/password",
    "/healthz",
    "/static/app.css",
    "/static/",
    "/nope",
    "//",
    "/login/",
    "/%",
    "/\x00",
    "/é",
]
FUZZ_CONTENT_TYPES = [
    "",
    "application/x-www-form-urlencoded",
    "multipart/form-data",
    "multipart/form-data; boundary=b",
    "multipart/form-data; boundary=",
    "application/json",
    "text/plain",
    "application/x-www-form-urlencoded; charset=utf-16",
    "x" * 300,
]
FUZZ_JUNK = ["", "a", "\x00", "\xff" * 50, "null", "{{7*7}}", "%", "..", "A" * 43, "A" * 5000]
FUZZ_LENGTHS = ["0", "5", "-1", "9" * 5000, "abc", "1" * 30, ""]


async def fuzz_once(
    env: WebEnv, rnd: random.Random, cookie: str, csrf: str
) -> tuple[int, dict[str, str]]:
    headers: list[tuple[bytes, bytes]] = [
        (b"host", rnd.choice([b"panel.example.com", b"", b"evil", b"a" * 300])),
        (
            b"x-forwarded-for",
            (ALLOWED_IP if rnd.random() < 0.95 else rnd.choice(["", "x"])).encode(),
        ),
    ]
    if rnd.random() < 0.8:
        headers.append(
            (
                b"cookie",
                (cookie if rnd.random() < 0.85 else rnd.choice(FUZZ_JUNK)).encode("latin-1"),
            )
        )
    content_type = rnd.choice(FUZZ_CONTENT_TYPES)
    if content_type:
        headers.append((b"content-type", content_type.encode("latin-1")))
    for name in (b"origin", b"sec-fetch-site", b"x-csrf-token", b"content-length", b"hx-request"):
        if rnd.random() < 0.3:
            if name == b"x-csrf-token":
                value = csrf if rnd.random() < 0.5 else rnd.choice(FUZZ_JUNK)
            elif name == b"origin":
                value = rnd.choice([ORIGIN, "null", "https://evil.example"])
            elif name == b"content-length":
                value = rnd.choice(FUZZ_LENGTHS)
            else:
                value = rnd.choice(FUZZ_JUNK)
            headers.append((name, value.encode("latin-1")))
    body = rnd.choice(
        [
            b"",
            f"csrf_token={csrf}".encode(),
            b"username=" + bytes(rnd.randrange(256) for _ in range(20)),
            bytes(rnd.randrange(256) for _ in range(rnd.randrange(400))),
            b'--b\r\nContent-Disposition: form-data; name="csrf_token"\r\n\r\n'
            + csrf.encode()
            + b"\r\n--b--\r\n",
            b"a=b&" * 2000,
        ]
    )
    path = rnd.choice(FUZZ_PATHS)
    scope: dict[str, Any] = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": rnd.choice(FUZZ_METHODS),
        "scheme": "https",
        "path": path,
        "raw_path": path.encode(),
        "query_string": rnd.choice([b"", b"next=/x", b"msg=" + b"a" * 100, b"page=" + b"9" * 5000]),
        "root_path": "",
        "headers": headers,
        "client": ("198.51.100.1", 40000),
        "server": ("panel.example.com", 443),
    }
    sent: list[Message] = []
    delivered = False

    async def receive() -> Message:
        nonlocal delivered
        if not delivered:
            delivered = True
            return {"type": "http.request", "body": body, "more_body": False}
        await asyncio.sleep(0.001)
        return {"type": "http.disconnect"}

    async def send(message: Message) -> None:
        sent.append(message)

    await env.app(scope, receive, send)
    start = next(m for m in sent if m["type"] == "http.response.start")
    return int(start["status"]), {k.decode(): v.decode("latin-1") for k, v in start["headers"]}


async def test_hostile_requests_never_produce_a_server_error(web_env: WebEnv) -> None:
    async with logged_in(web_env) as client:
        csrf = await session_csrf(client)
        cookie = cookie_header(client)
    rnd = random.Random(20261013)
    statuses: Counter[int] = Counter()
    for i in range(1500):
        web_env.clock.advance(rnd.choice([0, 0, 0, 1, 30]))
        status, headers = await fuzz_once(web_env, rnd, cookie, csrf)
        statuses[status] += 1
        assert status < 500, (i, status)
        assert "content-security-policy" in headers and headers["cache-control"] != "", (i, status)
    # the fuzz must actually reach the application, not die at the front door
    assert statuses[200] > 20 and statuses[303] > 20 and statuses[403] > 50 and statuses[405] > 50


# --- nothing but the allowlist middleware may decide who the client is ----------------------------


def test_only_the_security_layer_reads_the_client_address() -> None:
    """A route that used ``request.client.host`` (the TCP peer: Caddy, or the unix socket) or the
    raw ``X-Forwarded-For`` would decide on the wrong address; they must use ``client_ip(request)``.
    """
    web_dir = Path(__file__).resolve().parents[2] / "src" / "mtpanel" / "web"
    offenders: list[str] = []
    for path in sorted(web_dir.rglob("*.py")):
        if path.name == "security.py":
            continue
        tree = ast.parse(path.read_text(encoding="utf-8"))
        docstrings = {
            id(node.body[0].value)
            for node in ast.walk(tree)
            if isinstance(node, ast.Module | ast.ClassDef | ast.FunctionDef | ast.AsyncFunctionDef)
            and node.body
            and isinstance(node.body[0], ast.Expr)
            and isinstance(node.body[0].value, ast.Constant)
        }
        for node in ast.walk(tree):
            if isinstance(node, ast.Attribute) and node.attr == "client":
                offenders.append(f"{path.name}:{node.lineno} .client")
            if (
                isinstance(node, ast.Constant)
                and isinstance(node.value, str)
                and id(node) not in docstrings
                and node.value.lower() in {"x-forwarded-for", "client", "x-real-ip", "forwarded"}
            ):
                offenders.append(f"{path.name}:{node.lineno} {node.value!r}")
    assert offenders == []


# --- a cross-site marker cannot be hidden in a list ----------------------------------------------

FETCH_SITE_LISTS = ["same-origin, cross-site", "cross-site, same-origin", "same-origin,cross-site"]


@pytest.mark.parametrize("value", FETCH_SITE_LISTS)
async def test_a_cross_site_fetch_marker_inside_a_list_is_still_refused(
    web_env: WebEnv, value: str
) -> None:
    async with logged_in(web_env) as client:
        csrf = await session_csrf(client)
        headers = {
            "cookie": cookie_header(client),
            "origin": ORIGIN,
            "x-csrf-token": csrf,
            "sec-fetch-site": value,
        }
        refused = await raw_request(web_env, "POST", "/logout", headers=headers)
        assert refused.status == 403
        headers["sec-fetch-site"] = "same-origin"
        accepted = await raw_request(web_env, "POST", "/logout", headers=headers)
        assert accepted.status == 303  # the very same request without the marker works
    recorded_before = len(await web_env.attempts())
    async with web_env.client() as anonymous:
        page = await anonymous.get("/login")
        token = form_csrf(page.text)
        body = f"username={ADMIN_USER}&password={ADMIN_PASSWORD}&csrf_token={token}".encode()
        headers = {
            "cookie": cookie_header(anonymous),
            "origin": ORIGIN,
            "content-type": "application/x-www-form-urlencoded",
            "sec-fetch-site": value,
        }
        login_refused = await raw_request(web_env, "POST", "/login", headers=headers, body=body)
    assert login_refused.status == 403
    assert "set-cookie" not in login_refused.headers
    assert len(await web_env.attempts()) == recorded_before  # refused before any password check
