# ruff: noqa: PT018, F811  (narrowing asserts; imported fixtures are used as parameters)
"""The web application behind a *real* uvicorn on a real TCP socket (design 1.2, 11.1, 11.2).

Everything else in the web tests calls the ASGI app directly, which cannot show how the HTTP server
parses a hostile request before the application sees it. Here uvicorn runs inside the test's event
loop (same flags as the production unit: no proxy headers, no access log) and the attacker writes
raw bytes: smuggling attempts, folded and duplicated headers, odd request targets, oversize
bodies, pipelined requests. Two things are asserted again and again: the application is never
reached by a request the server should have refused, and what the server does hand over is judged
by the same rules as in the direct tests.
"""

from __future__ import annotations

import asyncio
import logging
import re
import urllib.parse
from collections.abc import AsyncIterator, Iterator
from dataclasses import dataclass, field

import pytest
import pytest_asyncio
import uvicorn
from starlette.types import Receive, Scope, Send

from tests.unit.test_web_harness import (
    ADMIN_PASSWORD,
    ADMIN_USER,
    ALLOWED_IP,
    EXPECTED_CSP,
    FOREIGN_IP,
    OTHER_ALLOWED_IP,
    WebEnv,
    fast_argon2,  # noqa: F401  (autouse fixture)
    web_env,  # noqa: F401  (fixture)
)

ORIGIN = "https://panel.example.com"
FORM = "application/x-www-form-urlencoded"


@dataclass
class Reply:
    status: int
    headers: dict[str, str]
    cookies: dict[str, str] = field(default_factory=dict)
    body: bytes = b""

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", "replace")


def parse_reply(raw: bytes) -> Reply:
    head, _, body = raw.partition(b"\r\n\r\n")
    lines = head.decode("latin-1").split("\r\n")
    status = int(lines[0].split()[1])
    headers: dict[str, str] = {}
    cookies: dict[str, str] = {}
    for line in lines[1:]:
        name, _, value = line.partition(":")
        name = name.strip().lower()
        if name == "set-cookie":
            cookie_name, _, rest = value.strip().partition("=")
            cookies[cookie_name] = rest.split(";")[0].strip('"')
        headers.setdefault(name, value.strip())
    return Reply(status, headers, cookies, body)


def request_bytes(
    method: str = "GET",
    target: str = "/login",
    *,
    headers: list[tuple[str, str]] | None = None,
    body: bytes = b"",
    xff: str | None = ALLOWED_IP,
    host: str | None = "panel.example.com",
    version: str = "HTTP/1.1",
    close: bool = True,
) -> bytes:
    pairs: list[tuple[str, str]] = []
    if host is not None:
        pairs.append(("Host", host))
    if xff is not None:
        pairs.append(("X-Forwarded-For", xff))
    pairs.extend(headers or [])
    names = {k.lower() for k, _ in pairs}
    if (body or method in ("POST", "PUT", "PATCH")) and not names & {
        "content-length",
        "transfer-encoding",
    }:
        pairs.append(("Content-Length", str(len(body))))
    if close:
        pairs.append(("Connection", "close"))
    head = f"{method} {target} {version}\r\n" + "".join(f"{k}: {v}\r\n" for k, v in pairs) + "\r\n"
    return head.encode("latin-1") + body


@dataclass
class Live:
    env: WebEnv
    port: int
    reached: list[str]  # path of every request the server handed to the ASGI application

    async def send(self, data: bytes, *, idle: float = 2.0) -> bytes:
        reader, writer = await asyncio.open_connection("127.0.0.1", self.port)
        chunks: list[bytes] = []
        try:
            writer.write(data)
            await writer.drain()
        except (ConnectionResetError, BrokenPipeError):
            pass  # the server answered (413) and closed before we finished sending
        try:
            while True:
                chunk = await asyncio.wait_for(reader.read(65536), timeout=idle)
                if not chunk:
                    break
                chunks.append(chunk)
        except (TimeoutError, ConnectionResetError):
            pass
        finally:
            writer.close()
        return b"".join(chunks)

    async def get(self, data: bytes, *, idle: float = 2.0) -> Reply:
        raw = await self.send(data, idle=idle)
        assert raw, "the server closed the connection without an answer"
        return parse_reply(raw)


UVICORN_LOGGERS = ("uvicorn", "uvicorn.error", "uvicorn.access", "uvicorn.asgi")


@pytest.fixture
def untouched_logging() -> Iterator[None]:
    """``uvicorn.Config`` reconfigures process-wide logging (levels, handlers, ``propagate``, the
    TRACE level name); put everything back so later tests see the logging they expect."""
    saved = {
        name: (
            logging.getLogger(name).level,
            list(logging.getLogger(name).handlers),
            logging.getLogger(name).propagate,
            logging.getLogger(name).disabled,
        )
        for name in UVICORN_LOGGERS
    }
    trace_name = logging.getLevelName(5)
    yield
    for name, (level, handlers, propagate, disabled) in saved.items():
        logger = logging.getLogger(name)
        logger.setLevel(level)
        logger.handlers = handlers
        logger.propagate = propagate
        logger.disabled = disabled
    logging.addLevelName(5, trace_name)


@pytest_asyncio.fixture
async def live(web_env: WebEnv, untouched_logging: None) -> AsyncIterator[Live]:
    reached: list[str] = []
    inner = web_env.app

    async def recording_app(scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "http":
            reached.append(scope["path"])
        await inner(scope, receive, send)

    config = uvicorn.Config(
        recording_app,
        host="127.0.0.1",
        port=0,
        log_config=None,  # leave the process-wide logging alone ...
        log_level="critical",
        access_log=False,
        proxy_headers=False,  # as in the production unit
        server_header=False,  # ... which also needs --no-server-header (see the report)
        lifespan="on",
    )
    server = uvicorn.Server(config)
    task = asyncio.create_task(server.serve())
    for _ in range(500):
        if server.started:
            break
        await asyncio.sleep(0.01)
    assert server.started, "uvicorn did not start"
    port = server.servers[0].sockets[0].getsockname()[1]
    try:
        yield Live(web_env, port, reached)
    finally:
        server.should_exit = True
        await asyncio.wait_for(task, timeout=10)


# --- who is the client ----------------------------------------------------------------------------


async def test_the_header_rules_hold_behind_the_real_server(live: Live) -> None:
    ok = await live.get(request_bytes())
    assert ok.status == 200 and ok.headers["content-security-policy"] == EXPECTED_CSP
    assert "server" not in ok.headers and "x-powered-by" not in ok.headers
    stranger = await live.get(request_bytes(xff=FOREIGN_IP))
    unknown = await live.get(request_bytes("GET", "/no/such/page"))
    assert (stranger.status, stranger.body) == (404, b"Not Found") == (unknown.status, unknown.body)
    assert {k: v for k, v in stranger.headers.items() if k != "date"} == {
        k: v for k, v in unknown.headers.items() if k != "date"
    }
    cases: list[tuple[str, bytes, int]] = [
        ("no X-Forwarded-For", request_bytes(xff=None), 400),
        (
            "two header lines",
            request_bytes(headers=[("X-Forwarded-For", OTHER_ALLOWED_IP)]),
            400,
        ),
        ("a list", request_bytes(xff=f"{FOREIGN_IP}, {ALLOWED_IP}"), 400),
        ("a list, allowed first", request_bytes(xff=f"{ALLOWED_IP}, {FOREIGN_IP}"), 400),
        ("a port", request_bytes(xff=f"{ALLOWED_IP}:443"), 400),
        ("a different name", request_bytes(xff=None, headers=[("X-Real-IP", ALLOWED_IP)]), 400),
        (
            "Forwarded instead",
            request_bytes(xff=None, headers=[("Forwarded", f"for={ALLOWED_IP}")]),
            400,
        ),
        (
            "lower case name",
            request_bytes(xff=None, headers=[("x-forwarded-for", ALLOWED_IP)]),
            200,
        ),
        (
            "mixed case name",
            request_bytes(xff=None, headers=[("X-fORwarded-FoR", ALLOWED_IP)]),
            200,
        ),
        ("IPv4-mapped IPv6", request_bytes(xff=f"::ffff:{ALLOWED_IP}"), 200),
        ("IPv4-mapped, hex", request_bytes(xff="::ffff:cb00:710a"), 200),
        ("foreign, mapped", request_bytes(xff=f"::ffff:{FOREIGN_IP}"), 404),
        ("IPv6 outside", request_bytes(xff="2001:db8::1"), 404),
        ("the real peer is not an input", request_bytes(xff=FOREIGN_IP), 404),
    ]
    for name, data, expected in cases:
        assert (await live.get(data)).status == expected, name


# --- requests the server must refuse before the application is involved ---------------------------

SMUGGLING: dict[str, bytes] = {
    "folded header": (
        b"GET /login HTTP/1.1\r\nHost: p\r\nX-Forwarded-For: 198.51.100.9\r\n 203.0.113.10\r\n"
        b"Connection: close\r\n\r\n"
    ),
    "folded with tab": (
        b"GET /login HTTP/1.1\r\nHost: p\r\nX-Forwarded-For: 203.0.113.10\r\n\t,198.51.100.9\r\n"
        b"Connection: close\r\n\r\n"
    ),
    "space before the colon": (
        b"GET /login HTTP/1.1\r\nHost: p\r\nX-Forwarded-For : 203.0.113.10\r\n"
        b"Connection: close\r\n\r\n"
    ),
    "bare line feeds": b"GET /login HTTP/1.1\nHost: p\nX-Forwarded-For: 203.0.113.10\n\n",
    "NUL in a value": (
        b"GET /login HTTP/1.1\r\nHost: p\r\nX-Forwarded-For: 203.0.113.10\x00\r\n"
        b"Connection: close\r\n\r\n"
    ),
    "length and chunked together": request_bytes(
        "POST",
        "/login",
        headers=[("Content-Type", FORM), ("Transfer-Encoding", "chunked"), ("Content-Length", "4")],
        body=b"0\r\n\r\n",
    ),
    "two lengths": request_bytes(
        "POST",
        "/login",
        headers=[("Content-Type", FORM), ("Content-Length", "4"), ("Content-Length", "5")],
        body=b"abcde",
    ),
    "negative length": request_bytes(
        "POST", "/login", headers=[("Content-Type", FORM), ("Content-Length", "-1")]
    ),
    "signed length": request_bytes(
        "POST", "/login", headers=[("Content-Type", FORM), ("Content-Length", "+4")], body=b"abcd"
    ),
    "length with 5000 digits": request_bytes(
        "POST", "/login", headers=[("Content-Type", FORM), ("Content-Length", "9" * 5000)]
    ),
    "invalid method": request_bytes("G@T", "/login"),
    "CONNECT": request_bytes("CONNECT", "evil.example:443"),
    "request target with a space": b"GET /login HTTP/1.1 junk\r\nHost: p\r\n\r\n",
}


@pytest.mark.parametrize("name", list(SMUGGLING))
async def test_malformed_requests_never_reach_the_application(live: Live, name: str) -> None:
    raw = await live.send(SMUGGLING[name])
    assert raw == b"" or parse_reply(raw).status == 400, name
    assert live.reached == [], name


async def test_an_unknown_transfer_coding_is_answered_400_but_gains_nothing(live: Live) -> None:
    """Uvicorn (httptools) reports this framing error only *after* it has started the application,
    so the handler of such a request does run. Behind Caddy it cannot happen (Go refuses the coding
    with 501 and re-frames what it forwards). It matters only in that "the server said 400" does not
    prove "the application did not run": authentication and CSRF must hold for these requests too,
    and they do."""
    anonymous = await live.send(
        request_bytes(
            "POST",
            "/logout",
            headers=[("Origin", ORIGIN), ("Transfer-Encoding", "xchunked")],
            body=b"0\r\n\r\n",
        )
    )
    assert parse_reply(anonymous).status == 400
    cookie, _ = await real_login(live, ALLOWED_IP)
    no_token = await live.send(
        request_bytes(
            "POST",
            "/logout",
            headers=[
                ("Cookie", cookie),
                ("Origin", ORIGIN),
                ("Transfer-Encoding", "xchunked"),
            ],
            body=b"0\r\n\r\n",
        )
    )
    assert parse_reply(no_token).status == 400
    await asyncio.sleep(0.2)  # the handler of the refused request may still be finishing
    assert [s.revoked_at for s in await live.env.sessions()] == [None]  # nothing was logged out
    assert await live.env.audit("auth.logout") == []


# --- request targets ------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "target",
    [
        "/static/%2e%2e/app.py",
        "/static/%2e%2e/%2e%2e/web/app.py",
        "/static/..%2fapp.py",
        "/static/%2fetc/passwd",
        "/static/../../../../etc/passwd",
        "/static/..%5capp.py",
        "/static/%252e%252e/app.py",
        "/static/%00",
        "/static/",
        "/static/vendor/",
        "//login",
        "/login/",
        "/login%2f",
        "/Login",
        "/%2e%2e/",
        "/healthz/",
        "/docs",
        "/openapi.json",
        "/redoc",
    ],
)
async def test_odd_request_targets_are_the_one_generic_404(live: Live, target: str) -> None:
    reply = await live.get(request_bytes("GET", target))
    assert (reply.status, reply.body) == (404, b"Not Found"), target
    assert "set-cookie" not in reply.headers


async def test_absolute_form_targets_do_not_change_who_or_what_is_served(live: Live) -> None:
    served = await live.get(request_bytes("GET", "http://evil.example/login"))
    assert served.status == 200 and "Вход в панель" in served.text  # the Host is never used
    hidden = await live.get(request_bytes("GET", "http://evil.example/static/%2e%2e/app.py"))
    assert (hidden.status, hidden.body) == (404, b"Not Found")
    foreign = await live.get(request_bytes("GET", "http://panel.example.com/login", xff=FOREIGN_IP))
    assert foreign.status == 404
    spelled = await live.get(
        request_bytes("GET", "/%6cogin")
    )  # the server decodes, the router sees /login
    assert spelled.status == 200 and live.reached[-1] == "/login"


# --- bodies ---------------------------------------------------------------------------------------


async def test_oversized_bodies_are_cut_off_by_the_limit_not_by_memory(live: Live) -> None:
    declared = await live.get(
        request_bytes(
            "POST", "/login", headers=[("Content-Type", FORM), ("Content-Length", str(2 << 20))]
        )
    )
    assert declared.status == 413
    expect = await live.get(
        request_bytes(
            "POST",
            "/login",
            headers=[
                ("Content-Type", FORM),
                ("Content-Length", str(2 << 20)),
                ("Expect", "100-continue"),
            ],
        )
    )
    assert expect.status == 413  # refused before the body was invited
    chunk = b"a" * 65536
    chunked = b"".join(f"{len(chunk):x}\r\n".encode() + chunk + b"\r\n" for _ in range(20))
    streamed = await live.get(
        request_bytes(
            "POST",
            "/login",
            headers=[("Content-Type", FORM), ("Transfer-Encoding", "chunked")],
            body=chunked + b"0\r\n\r\n",
        )
    )
    assert streamed.status == 413
    multipart = await live.get(
        request_bytes(
            "POST",
            "/login",
            headers=[
                ("Content-Type", "multipart/form-data; boundary=b"),
                ("Content-Length", str(13 << 20)),
            ],
        )
    )
    assert multipart.status == 413
    for reply in (declared, expect, streamed, multipart):
        assert reply.headers["content-security-policy"] == EXPECTED_CSP
    assert await live.env.attempts() == []  # no login handler ran for any of them


# --- a whole session over the wire ----------------------------------------------------------------


def post_form(
    target: str, fields: dict[str, str], cookie: str, *, xff: str = ALLOWED_IP, **extra: str
) -> bytes:
    headers = [("Content-Type", FORM), ("Cookie", cookie), ("Origin", ORIGIN)]
    headers.extend(extra.items())
    return request_bytes(
        "POST", target, headers=headers, body=urllib.parse.urlencode(fields).encode(), xff=xff
    )


async def real_login(live: Live, xff: str) -> tuple[str, str]:
    """(session cookie header, CSRF token) of a fresh login from ``xff``."""
    page = await live.get(request_bytes("GET", "/login", xff=xff))
    token = page.cookies["__Host-mtp_csrf"]
    reply = await live.get(
        post_form(
            "/login",
            {"username": ADMIN_USER, "password": ADMIN_PASSWORD, "csrf_token": token},
            f"__Host-mtp_csrf={token}",
            xff=xff,
        )
    )
    assert reply.status == 303, reply.text
    cookie = f"__Host-mtp_sid={reply.cookies['__Host-mtp_sid']}"
    protected = await live.get(
        request_bytes("GET", "/account/password", headers=[("Cookie", cookie)], xff=xff)
    )
    assert protected.status == 200
    match = re.search(r'name="csrf-token" content="([^"]+)"', protected.text)
    assert match is not None
    return cookie, match.group(1)


async def test_login_session_ip_binding_and_logout_over_the_wire(live: Live) -> None:
    cookie, csrf = await real_login(live, ALLOWED_IP)
    # the cookie from another (allowed!) address is worthless and burns the session
    elsewhere = await live.get(
        request_bytes(
            "GET", "/account/password", headers=[("Cookie", cookie)], xff=OTHER_ALLOWED_IP
        )
    )
    assert elsewhere.status == 303
    again = await live.get(
        request_bytes("GET", "/account/password", headers=[("Cookie", cookie)], xff=ALLOWED_IP)
    )
    assert again.status == 303  # revoked for good, not just for that address
    # a new login; logging out with the Origin a no-referrer page sends, then replaying the cookie
    cookie, csrf = await real_login(live, ALLOWED_IP)
    out = await live.get(post_form("/logout", {"csrf_token": csrf}, cookie, Origin="null"))
    assert out.status == 303 and out.headers["location"] == "/login?msg=logged_out"
    assert out.cookies.get("__Host-mtp_sid") == ""
    for replay in (
        request_bytes("GET", "/account/password", headers=[("Cookie", cookie)]),
        post_form("/logout", {"csrf_token": csrf}, cookie),
    ):
        assert (await live.get(replay)).status == 303


async def test_a_cross_site_post_is_refused_by_the_real_server_stack(live: Live) -> None:
    cookie, csrf = await real_login(live, ALLOWED_IP)
    for extra in (
        {"Origin": "https://evil.example"},
        {"Sec-Fetch-Site": "cross-site"},
        {"Sec-Fetch-Site": "same-origin, cross-site"},
        {"Origin": "null", "Sec-Fetch-Site": "same-site"},
    ):
        headers = [("Content-Type", FORM), ("Cookie", cookie), ("Origin", ORIGIN)]
        headers = [(k, v) for k, v in headers if k not in extra] + list(extra.items())
        data = request_bytes("POST", "/logout", headers=headers, body=f"csrf_token={csrf}".encode())
        assert (await live.get(data)).status == 403, extra
    ok = await live.get(post_form("/logout", {"csrf_token": csrf}, cookie))
    assert ok.status == 303


# --- one connection, many requests ----------------------------------------------------------------


def split_replies(raw: bytes) -> list[Reply]:
    return [parse_reply(b"HTTP/1.1 " + part) for part in raw.split(b"HTTP/1.1 ")[1:]]


async def test_nothing_leaks_between_pipelined_requests(live: Live) -> None:
    cookie, _ = await real_login(live, ALLOWED_IP)
    live.reached.clear()
    pipeline = (
        request_bytes("GET", "/account/password", headers=[("Cookie", cookie)], close=False)
        + request_bytes("GET", "/account/password", close=False)  # same connection, no cookie
        + request_bytes(
            "GET", "/account/password", headers=[("Cookie", cookie)], xff=FOREIGN_IP, close=False
        )
        + request_bytes("GET", "/login", xff=None)
    )
    replies = split_replies(await live.send(pipeline, idle=3.0))
    assert [r.status for r in replies] == [200, 303, 404, 400]
    assert "Смена пароля" in replies[0].text
    assert "Смена пароля" not in replies[1].text and replies[1].headers["location"].startswith(
        "/login"
    )
    assert replies[2].body == b"Not Found" and replies[3].body == b""
    assert live.reached == ["/account/password"] * 3 + ["/login"]  # four separate requests


async def test_a_request_smuggled_inside_a_body_stays_a_body(live: Live) -> None:
    inner = request_bytes("GET", "/healthz", close=False)
    outer = request_bytes(
        "POST",
        "/login",
        headers=[("Content-Type", "text/plain")],
        body=inner,
        close=False,
    )
    replies = split_replies(await live.send(outer + request_bytes("GET", "/login"), idle=3.0))
    assert [r.status for r in replies] == [403, 200]  # the POST refused, the real GET served
    assert live.reached == ["/login", "/login"]  # /healthz was never requested


# --- the server really does what the production unit asks of it -----------------------------------


async def test_the_application_does_not_add_a_server_banner(live: Live) -> None:
    reply = await live.get(request_bytes())
    assert {"server", "x-powered-by", "x-request-id"}.isdisjoint(reply.headers)


async def test_a_flood_of_requests_hits_the_login_rate_limit_over_the_wire(live: Live) -> None:
    statuses = [(await live.get(request_bytes("GET", "/login"))).status for _ in range(34)]
    assert statuses[:30] == [200] * 30 and statuses[30:] == [429] * 4
    limited = await live.get(request_bytes("GET", "/login"))
    assert limited.status == 429 and int(limited.headers["retry-after"]) >= 1
