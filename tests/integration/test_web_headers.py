# ruff: noqa: PT018, F811  (narrowing asserts; imported fixtures are used as parameters)
"""Security headers on every response, error pages, the exception safety net (design 11.2)."""

from __future__ import annotations

import logging
import re
from collections.abc import AsyncIterator

import httpx
import pytest
from fastapi import Request
from fastapi.responses import PlainTextResponse, Response, StreamingResponse

from mtpanel.web.deps import public
from tests.unit.test_web_harness import (
    EXPECTED_CSP,
    FOREIGN_IP,
    SECURITY_HEADERS,
    WebEnv,
    add_route,
    dev_env,  # noqa: F401  (fixture)
    fast_argon2,  # noqa: F401  (autouse fixture)
    form_csrf,
    logged_in,
    login,
    web_env,  # noqa: F401  (fixture)
)

SECRET_DETAIL = "db-password=hunter2 /home/mtpanel/secret/path 0123456789abcdef0123456789abcdef"


def check_headers(response: httpx.Response, *, https: bool = True) -> None:
    headers = response.headers
    for name in SECURITY_HEADERS:
        assert name in headers, f"{name} missing on {response.status_code}"
    assert headers["content-security-policy"] == EXPECTED_CSP
    assert headers["x-content-type-options"] == "nosniff"
    assert headers["referrer-policy"] == "no-referrer"
    assert headers["cross-origin-opener-policy"] == "same-origin"
    assert headers["cross-origin-resource-policy"] == "same-origin"
    assert "camera=()" in headers["permissions-policy"]
    assert headers["x-frame-options"] == "DENY"  # frame-ancestors for browsers that ignore CSP 2
    assert "noindex" in headers["x-robots-tag"]
    assert ("strict-transport-security" in headers) is https
    for single in (
        "content-security-policy",
        "x-content-type-options",
        "referrer-policy",
        "permissions-policy",
        "cache-control",
    ):
        assert len(headers.get_list(single)) == 1, f"{single} duplicated"
    assert "server" not in headers and "x-powered-by" not in headers
    assert "x-request-id" not in headers  # the id must not make a stranger's 404 distinguishable


def add_test_routes(env: WebEnv) -> None:
    @public
    async def boom(request: Request) -> Response:
        raise RuntimeError(SECRET_DETAIL)

    @public
    async def lying(request: Request) -> Response:
        return PlainTextResponse(
            "x",
            headers={
                "Cache-Control": "public, max-age=999999",
                "Content-Security-Policy": "default-src *",
                "Referrer-Policy": "unsafe-url",
                "X-Content-Type-Options": "sniff",
                "Server": "my-server/1.0",
                "X-Powered-By": "php",
            },
        )

    @public
    async def halfway(request: Request) -> Response:
        async def body() -> AsyncIterator[bytes]:
            yield b"first chunk"
            raise RuntimeError("boom after the response started")

        return StreamingResponse(body())

    add_route(env, "/_t/boom", boom, ["GET"])
    add_route(env, "/_t/lying", lying, ["GET"])
    add_route(env, "/_t/halfway", halfway, ["GET"])


# --- every kind of response ---------------------------------------------------------------------


async def test_headers_on_ok_pages(web_env: WebEnv) -> None:
    async with web_env.client() as client:
        for path in ("/healthz", "/login"):
            response = await client.get(path)
            assert response.status_code == 200
            check_headers(response)
            assert response.headers["cache-control"] == "no-store"
    async with logged_in(web_env) as client:
        response = await client.get("/account/password")
        assert response.status_code == 200
        check_headers(response)
        assert response.headers["content-type"].startswith("text/html; charset=utf-8")


async def test_headers_on_redirects(web_env: WebEnv) -> None:
    async with web_env.client() as client:
        root = await client.get("/")
        assert root.status_code == 303
        check_headers(root)
        protected = await client.get("/account/password")
        assert protected.status_code == 303 and protected.headers["location"].startswith("/login")
        check_headers(protected)
        page = await client.get("/login")
        failed = await client.post(
            "/login",
            data={"username": "alice", "password": "x" * 20, "csrf_token": form_csrf(page.text)},
        )
        assert failed.status_code == 401
        check_headers(failed)
    async with web_env.client() as client:
        ok = await login(client)
        assert ok.status_code == 303
        check_headers(ok)


async def test_headers_on_400_404_403_405_422(web_env: WebEnv) -> None:
    async with web_env.client(ip=None) as no_xff:
        bad = await no_xff.get("/healthz")
        assert bad.status_code == 400
        check_headers(bad)
    async with web_env.client(ip=FOREIGN_IP) as foreign:
        stranger = await foreign.get("/")
        assert stranger.status_code == 404
        check_headers(stranger)
    async with web_env.client() as client:
        unknown = await client.get("/no-such-page")
        assert unknown.status_code == 404
        check_headers(unknown)
        csrf = await client.post("/login", data={"username": "a", "password": "b"})
        assert csrf.status_code == 403
        check_headers(csrf)
        wrong_method = await client.post("/healthz")
        assert wrong_method.status_code == 405
        check_headers(wrong_method)
        assert "GET" in wrong_method.headers["allow"]
        page = await client.get("/login")
        too_long = await client.post(
            "/login",
            data={"username": "a", "password": "p" * 2000, "csrf_token": form_csrf(page.text)},
        )
        assert too_long.status_code == 422
        check_headers(too_long)
        cross = await client.post(
            "/login", data={"csrf_token": "x"}, headers={"Origin": "https://evil.example"}
        )
        assert cross.status_code == 403
        check_headers(cross)


async def test_headers_on_413_and_429(web_env: WebEnv) -> None:
    async with web_env.client() as client:
        big = await client.post(
            "/login",
            content=b"a=" + b"x" * (1024 * 1024 + 10),
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        assert big.status_code == 413
        check_headers(big)
        for _ in range(web_env.settings.sessions.login_rate_per_min + 1):
            limited = await client.get("/login")
        assert limited.status_code == 429
        check_headers(limited)
        assert int(limited.headers["retry-after"]) >= 1


async def test_headers_on_a_500_and_no_details_leak(
    web_env: WebEnv, caplog: pytest.LogCaptureFixture
) -> None:
    add_test_routes(web_env)
    caplog.set_level(logging.ERROR)
    async with web_env.client() as client:
        response = await client.get("/_t/boom")
    assert response.status_code == 500
    check_headers(response)
    body = response.text
    assert "Внутренняя ошибка" in body
    for leaked in (
        "RuntimeError",
        "hunter2",
        "/home/mtpanel",
        "Traceback",
        "0123456789abcdef",
        "boom",
    ):
        assert leaked not in body
    assert response.headers["content-type"].startswith("text/html")
    request_id = re.search(r"<code>([0-9a-f]{16})</code>", body)
    assert request_id is not None
    logged = "\n".join(r.getMessage() for r in caplog.records)
    assert request_id.group(1) in logged  # the page's code finds the log line
    # the traceback went to the log, not to the page (a redacting root filter may have already
    # rendered ``exc_info`` into ``exc_text``, so look at the formatted output)
    assert "RuntimeError" in caplog.text and "Traceback" in caplog.text
    assert any(r.name == "mtpanel.web.security" for r in caplog.records)


async def test_a_500_from_an_authenticated_page_is_still_generic(web_env: WebEnv) -> None:
    add_test_routes(web_env)

    async def secret_boom(request: Request) -> Response:
        raise ValueError(SECRET_DETAIL)

    add_route(web_env, "/_t/private-boom", secret_boom, ["GET"])
    async with logged_in(web_env) as client:
        response = await client.get("/_t/private-boom")
    assert response.status_code == 500
    check_headers(response)
    assert "hunter2" not in response.text and "ValueError" not in response.text


async def test_routes_cannot_weaken_the_security_headers(web_env: WebEnv) -> None:
    add_test_routes(web_env)
    async with web_env.client() as client:
        response = await client.get("/_t/lying")
    assert response.status_code == 200
    check_headers(response)
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["referrer-policy"] == "no-referrer"


async def test_an_exception_after_the_response_started_is_not_hidden(web_env: WebEnv) -> None:
    add_test_routes(web_env)
    async with web_env.client() as client:
        with pytest.raises(RuntimeError, match="after the response started"):
            await client.get("/_t/halfway")


async def test_last_resort_handler_also_adds_the_headers(web_env: WebEnv) -> None:
    """Starlette's outermost handler (used if the safety net itself failed) is not a header gap."""
    from mtpanel.web.app import _last_resort

    request = Request(
        {
            "type": "http",
            "method": "GET",
            "path": "/x",
            "headers": [],
            "app": web_env.app,
            "state": {},
        }
    )
    response = await _last_resort(request, RuntimeError(SECRET_DETAIL))
    assert response.status_code == 500
    assert response.headers["content-security-policy"] == EXPECTED_CSP
    assert response.headers["cache-control"] == "no-store"
    assert "hunter2" not in bytes(response.body).decode()


# --- static assets, HSTS, dev mode --------------------------------------------------------------


async def test_static_assets_are_cacheable_but_everything_else_is_not(web_env: WebEnv) -> None:
    async with web_env.client() as client:
        css = await client.get("/static/app.css")
        assert css.status_code == 200
        check_headers(css)
        assert css.headers["cache-control"] == "public, max-age=3600"
        assert css.headers["content-type"].startswith("text/css")
        js = await client.get("/static/vendor/htmx.min.js")
        assert js.headers["cache-control"] == "public, max-age=3600"
        head = await client.request("HEAD", "/static/app.css")
        assert head.status_code == 200 and head.headers["cache-control"] == "public, max-age=3600"
        etag = css.headers["etag"]
        again = await client.get("/static/app.css", headers={"If-None-Match": etag})
        assert again.status_code == 304
        check_headers(again)
        assert again.headers["cache-control"] == "public, max-age=3600"
        missing = await client.get("/static/missing.css")
        assert missing.status_code == 404
        assert missing.headers["cache-control"] == "no-store"
        check_headers(missing)
        assert (await client.get("/healthz")).headers["cache-control"] == "no-store"


async def test_dev_over_http_has_no_hsts_but_all_other_headers(dev_env: WebEnv) -> None:
    async with dev_env.client() as client:
        for path in ("/healthz", "/login", "/nope", "/static/app.css"):
            response = await client.get(path)
            check_headers(response, https=False)


async def test_html_pages_load_assets_only_from_self_and_contain_no_inline_code(
    web_env: WebEnv,
) -> None:
    async with logged_in(web_env) as client:
        pages = [await client.get("/account/password")]
    async with web_env.client() as anonymous:
        pages.append(await anonymous.get("/login"))
    for page in pages:
        html = page.text
        assert re.findall(r"<script\b(?![^>]*\bsrc=)[^>]*>", html) == []
        assert not re.search(r"\son[a-z]+\s*=", html)
        assert "<style" not in html and 'style="' not in html
        assert "hx-on" not in html
        for url in re.findall(r'(?:src|href)="([^"]+)"', html):
            assert not re.match(r"(?:https?:)?//", url), url
        assert '"allowEval":false' in html and '"allowScriptTags":false' in html
