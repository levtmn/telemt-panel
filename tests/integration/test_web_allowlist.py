# ruff: noqa: PT018, F811  (narrowing asserts; imported fixtures are used as parameters)
"""Client IP resolution and the allowlist, end to end (design 11.1; M1 acceptance: "a foreign IP
is rejected and a spoofed XFF is ignored")."""

from __future__ import annotations

import httpx
import pytest
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from starlette.types import Message

from tests.unit.test_web_harness import (
    ALLOWED_IP,
    FOREIGN_IP,
    WebEnv,
    build_env,
    dev_env,  # noqa: F401  (fixture)
    fast_argon2,  # noqa: F401  (autouse fixture)
    make_settings,
    web_env,  # noqa: F401  (fixture)
)

PATHS = [
    "/",
    "/login",
    "/login/",
    "/healthz",
    "/account/password",
    "/logout",
    "/static/app.css",
    "/static/app.js",
    "/static/vendor/htmx.min.js",
    "/static/vendor/SHA256SUMS",
    "/static/nope.js",
    "/static/",
    "/static/../app.py",
    "/static/%2e%2e/app.py",
    "/%2e%2e/etc/passwd",
    "//",
    "///etc/passwd",
    "/nope",
    "/docs",
    "/redoc",
    "/openapi.json",
    "/docs/oauth2-redirect",
    "/favicon.ico",
    "/robots.txt",
]


def fingerprint(response: httpx.Response) -> tuple[int, bytes, dict[str, str]]:
    return response.status_code, response.content, dict(response.headers)


async def test_foreign_ip_gets_the_same_404_everywhere(web_env: WebEnv) -> None:
    async with web_env.client(ip=FOREIGN_IP) as foreign, web_env.client() as friend:
        reference = fingerprint(await friend.get("/definitely-not-a-route"))
        assert reference[0] == 404 and reference[1] == b"Not Found"
        for path in PATHS:
            for method in ("GET", "POST", "PUT", "DELETE", "OPTIONS", "PATCH"):
                got = fingerprint(await foreign.request(method, path))
                assert got == reference, f"{method} {path} differs from an unknown route"


async def test_foreign_head_and_trace_are_404_too(web_env: WebEnv) -> None:
    async with web_env.client(ip=FOREIGN_IP) as foreign:
        for path in ("/", "/healthz", "/static/app.css"):
            head = await foreign.request("HEAD", path)
            assert head.status_code == 404
        trace = await foreign.request("TRACE", "/healthz")
        assert trace.status_code == 404 and trace.content == b"Not Found"


async def test_unknown_docs_and_openapi_routes_look_like_any_unknown_route(web_env: WebEnv) -> None:
    async with web_env.client() as friend:  # even an allowed IP sees only the generic 404
        reference = fingerprint(await friend.get("/zzz-unknown"))
        for path in (
            "/docs",
            "/redoc",
            "/openapi.json",
            "/docs/oauth2-redirect",
            "/static/missing.css",
        ):
            assert fingerprint(await friend.get(path)) == reference, path


async def test_the_404_carries_no_hint_about_the_panel(web_env: WebEnv) -> None:
    async with web_env.client(ip=FOREIGN_IP) as foreign:
        response = await foreign.get("/login")
    text = response.text.lower()
    for word in (
        "panel",
        "панел",
        "login",
        "вход",
        "csrf",
        "fastapi",
        "starlette",
        "uvicorn",
        "mtproto",
    ):
        assert word not in text
    assert "set-cookie" not in response.headers
    assert "server" not in response.headers and "x-powered-by" not in response.headers


async def test_allowlist_wins_over_csrf_and_other_checks(web_env: WebEnv) -> None:
    async with web_env.client(ip=FOREIGN_IP, headers={"Origin": "https://evil.example"}) as foreign:
        for path in ("/login", "/logout", "/account/password", "/healthz"):
            response = await foreign.post(path, data={"x": "y"})
            assert response.status_code == 404, path  # not 403, not a redirect, not 405


@pytest.mark.parametrize(
    "ip", ["203.0.113.0", "203.0.113.10", "203.0.113.255", "::ffff:203.0.113.10"]
)
async def test_allowed_ips_pass(web_env: WebEnv, ip: str) -> None:
    async with web_env.client(ip=ip) as client:
        response = await client.get("/healthz")
    assert response.status_code == 200 and response.json() == {"status": "ok"}


@pytest.mark.parametrize(
    "ip",
    ["203.0.112.255", "203.0.114.0", "198.51.100.9", "::ffff:198.51.100.9", "::1", "2001:db8::1"],
)
async def test_just_outside_the_allowlist_is_404(web_env: WebEnv, ip: str) -> None:
    async with web_env.client(ip=ip) as client:
        response = await client.get("/healthz")
    assert response.status_code == 404


async def test_a_single_host_allowlist_entry(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    env = await build_env(
        sessionmaker, make_settings(access={"allowed_admin_ips": ["203.0.113.5"]})
    )
    async with env.client(ip="203.0.113.5") as ok, env.client(ip="203.0.113.6") as no:
        assert (await ok.get("/healthz")).status_code == 200
        assert (await no.get("/healthz")).status_code == 404


# --- X-Forwarded-For handling -------------------------------------------------------------------


@pytest.mark.parametrize("env_name", ["prod", "staging"])
async def test_prod_and_staging_without_xff_are_400_with_an_empty_body(
    sessionmaker: async_sessionmaker[AsyncSession], env_name: str
) -> None:
    env = await build_env(sessionmaker, make_settings(env=env_name))
    # the TCP peer is inside the allowlist, yet it must never be used as a fallback
    async with env.client(ip=None, peer=("203.0.113.9", 4000)) as client:
        for path in ("/healthz", "/login", "/static/app.css", "/nope"):
            response = await client.get(path)
            assert response.status_code == 400, path
            assert response.content == b""
            assert "set-cookie" not in response.headers


@pytest.mark.parametrize(
    "values",
    [
        [ALLOWED_IP, ALLOWED_IP],
        [ALLOWED_IP, FOREIGN_IP],
        [FOREIGN_IP, ALLOWED_IP],
        [f"{ALLOWED_IP}, {FOREIGN_IP}"],
        [f"{FOREIGN_IP}, {ALLOWED_IP}"],
        [f"{ALLOWED_IP},"],
        [""],
        ["not-an-ip"],
        [f"{ALLOWED_IP}:443"],
    ],
)
async def test_zero_or_several_forwarded_values_are_400(web_env: WebEnv, values: list[str]) -> None:
    async with web_env.client(ip=None) as client:
        response = await client.get("/healthz", headers=[("X-Forwarded-For", v) for v in values])
    assert response.status_code == 400
    assert response.content == b""


async def test_a_spoofed_forwarded_chain_cannot_smuggle_an_allowed_ip(web_env: WebEnv) -> None:
    async with web_env.client(ip=None) as client:
        # Caddy would rewrite this to the real peer; a bare request with a prefix is rejected
        response = await client.get(
            "/healthz", headers={"X-Forwarded-For": f"{ALLOWED_IP}, {FOREIGN_IP}"}
        )
    assert response.status_code == 400


@pytest.mark.parametrize(
    "header",
    [
        "X-Real-IP",
        "Forwarded",
        "X-Client-IP",
        "CF-Connecting-IP",
        "True-Client-IP",
        "X-Originating-IP",
    ],
)
async def test_only_x_forwarded_for_is_honoured(web_env: WebEnv, header: str) -> None:
    value = f"for={ALLOWED_IP}" if header == "Forwarded" else ALLOWED_IP
    async with web_env.client(ip=FOREIGN_IP, headers={header: value}) as client:
        assert (await client.get("/healthz")).status_code == 404  # spoof ignored
    async with web_env.client(ip=ALLOWED_IP, headers={header: FOREIGN_IP}) as client:
        assert (await client.get("/healthz")).status_code == 200  # ... in both directions


async def test_the_tcp_peer_is_ignored_when_xff_is_present(web_env: WebEnv) -> None:
    async with web_env.client(ip=ALLOWED_IP, peer=(FOREIGN_IP, 1)) as client:
        assert (await client.get("/healthz")).status_code == 200
    async with web_env.client(ip=FOREIGN_IP, peer=(ALLOWED_IP, 1)) as client:
        assert (await client.get("/healthz")).status_code == 404


# --- development mode ---------------------------------------------------------------------------


async def test_dev_falls_back_to_the_tcp_peer_when_xff_is_absent(dev_env: WebEnv) -> None:
    async with dev_env.client(ip=None, peer=("203.0.113.9", 5000)) as client:
        assert (await client.get("/healthz")).status_code == 200


async def test_dev_fallback_peer_must_still_be_allowlisted(dev_env: WebEnv) -> None:
    async with dev_env.client(ip=None, peer=(FOREIGN_IP, 5000)) as client:
        response = await client.get("/healthz")
    assert response.status_code == 404 and response.content == b"Not Found"


async def test_dev_prefers_xff_over_the_peer_and_keeps_the_one_value_rule(dev_env: WebEnv) -> None:
    async with dev_env.client(ip=FOREIGN_IP, peer=("203.0.113.9", 5000)) as client:
        assert (await client.get("/healthz")).status_code == 404
    async with dev_env.client(ip=None, peer=("203.0.113.9", 5000)) as client:
        response = await client.get(
            "/healthz", headers=[("X-Forwarded-For", ALLOWED_IP), ("X-Forwarded-For", ALLOWED_IP)]
        )
    assert response.status_code == 400


async def test_prod_never_falls_back_but_dev_does_with_identical_requests(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    peer = ("203.0.113.9", 5000)  # inside the allowlist in every environment
    outcomes: dict[str, tuple[int, bytes]] = {}
    for env_name in ("prod", "staging", "dev"):
        env = await build_env(sessionmaker, make_settings(env=env_name), seed_admin=False)
        async with env.client(ip=None, peer=peer) as client:
            response = await client.get("/healthz")
        outcomes[env_name] = (response.status_code, response.content)
    assert outcomes["prod"] == (400, b"")
    assert outcomes["staging"] == (400, b"")
    assert outcomes["dev"] == (200, b'{"status":"ok"}')


# --- websockets and lifespan are covered by the same gate ---------------------------------------


async def test_websocket_handshake_from_a_foreign_ip_is_closed(web_env: WebEnv) -> None:
    sent: list[Message] = []
    queue: list[Message] = [{"type": "websocket.connect"}]

    async def receive() -> Message:
        return queue.pop(0) if queue else {"type": "websocket.disconnect", "code": 1000}

    async def send(message: Message) -> None:
        sent.append(message)

    scope = {
        "type": "websocket",
        "path": "/ws",
        "headers": [(b"x-forwarded-for", FOREIGN_IP.encode())],
        "client": ("198.51.100.1", 1),
        "scheme": "ws",
        "query_string": b"",
        "subprotocols": [],
    }
    await web_env.app(scope, receive, send)
    assert [m["type"] for m in sent] == ["websocket.close"]
