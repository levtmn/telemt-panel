"""Shared helpers for the web tests (no tests in here).

Test modules import what they need::

    from tests.unit.test_web_harness import (  # noqa: F401  (fixtures are used by name)
        ADMIN_PASSWORD, ADMIN_USER, WebEnv, fast_argon2, web_env, login, ...
    )

* ``fast_argon2`` (autouse where imported) swaps the production Argon2 hasher (64 MiB, t=3) for a
  cheap one so tests that log in dozens of times stay fast; ``test_auth_domain.py`` checks the real
  parameters separately.
* ``web_env`` builds an app with the production settings shape (``env = "prod"``, https base URL,
  allowlist ``203.0.113.0/24``), a ``FakeClock``, the migrated test database and one admin.
* ``WebEnv.client()`` returns an ``httpx.AsyncClient`` that behaves like Caddy in front of the app:
  it sends one ``X-Forwarded-For`` value and keeps cookies like a browser.
"""

from __future__ import annotations

import re
import threading
import time
from collections.abc import AsyncIterator, Callable, Iterable
from contextlib import asynccontextmanager
from dataclasses import dataclass
from typing import Any, Literal

import httpx
import pytest
import pytest_asyncio
from argon2 import PasswordHasher, Type
from fastapi import FastAPI
from fastapi.routing import APIRoute
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from mtpanel.config import Settings
from mtpanel.db.engine import read_session, write_tx
from mtpanel.db.models.admin import Admin, AdminSession, AuditLog, LoginAttempt
from mtpanel.domain import auth
from mtpanel.timeutil import FakeClock
from mtpanel.web.app import create_app

ALLOWED_IP = "203.0.113.10"
OTHER_ALLOWED_IP = "203.0.113.77"
FOREIGN_IP = "198.51.100.9"
ADMIN_USER = "alice"
ADMIN_PASSWORD = "correct horse battery staple"
WRONG_PASSWORD = "definitely not the password"
BASE_URL = "https://panel.example.com"
DEV_BASE_URL = "http://panel.test"
SESSION_COOKIE = "__Host-mtp_sid"
DEV_SESSION_COOKIE = "mtp_sid"
LOGIN_ERROR = "Неверное имя пользователя или пароль"

SECURITY_HEADERS = (
    "content-security-policy",
    "x-content-type-options",
    "referrer-policy",
    "cross-origin-opener-policy",
    "cross-origin-resource-policy",
    "permissions-policy",
    "cache-control",
)
EXPECTED_CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
    "connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
)


def make_settings(**overrides: Any) -> Settings:
    """Production-shaped settings; ``overrides`` replace top-level sections/fields."""
    data: dict[str, Any] = {
        "env": "prod",
        "base_url": BASE_URL,
        "access": {"allowed_admin_ips": ["203.0.113.0/24"]},
    }
    data.update(overrides)
    return Settings.model_validate(data)


def make_dev_settings(**overrides: Any) -> Settings:
    return make_settings(env="dev", base_url=DEV_BASE_URL, **overrides)


@pytest.fixture(autouse=True)
def fast_argon2(monkeypatch: pytest.MonkeyPatch) -> None:
    """A cheap Argon2id hasher for the whole test (production parameters are tested elsewhere)."""
    from argon2 import PasswordHasher, Type

    cheap = PasswordHasher(time_cost=1, memory_cost=8, parallelism=1, type=Type.ID)
    monkeypatch.setattr(auth, "PASSWORD_HASHER", cheap)
    monkeypatch.setattr(auth, "_dummy", None)


class CountingHasher(PasswordHasher):
    """A cheap Argon2id hasher that counts ``verify`` calls and the maximum concurrency."""

    def __init__(self, delay: float = 0.0) -> None:
        super().__init__(time_cost=1, memory_cost=8, parallelism=1, type=Type.ID)
        self.verify_calls = 0
        self.delay = delay
        self.active = 0
        self.max_active = 0
        self._lock = threading.Lock()

    def verify(self, hash: str | bytes, password: str | bytes) -> Literal[True]:
        with self._lock:
            self.verify_calls += 1
            self.active += 1
            self.max_active = max(self.max_active, self.active)
        try:
            if self.delay:
                time.sleep(self.delay)
            return super().verify(hash, password)
        finally:
            with self._lock:
                self.active -= 1


@pytest.fixture
def counting(monkeypatch: pytest.MonkeyPatch) -> CountingHasher:
    """Replace the cheap hasher by a counting one (request it before the env fixtures)."""
    hasher = CountingHasher()
    monkeypatch.setattr(auth, "PASSWORD_HASHER", hasher)
    monkeypatch.setattr(auth, "_dummy", None)
    return hasher


@dataclass(frozen=True)
class Cookie:
    """A parsed ``Set-Cookie`` header."""

    name: str
    value: str
    attrs: dict[str, str]  # lowercase attribute name -> value ("" for flags)

    @property
    def flags(self) -> set[str]:
        return {k for k, v in self.attrs.items() if v == ""}


def parse_set_cookie(header: str) -> Cookie:
    first, *rest = [part.strip() for part in header.split(";")]
    name, _, value = first.partition("=")
    attrs: dict[str, str] = {}
    for part in rest:
        key, _, val = part.partition("=")
        attrs[key.strip().lower()] = val.strip()
    return Cookie(name.strip(), value.strip().strip('"'), attrs)


def set_cookies(response: httpx.Response, name: str | None = None) -> list[Cookie]:
    cookies = [parse_set_cookie(h) for h in response.headers.get_list("set-cookie")]
    return [c for c in cookies if name is None or c.name == name]


_USERNAME_VALUE_RE = re.compile(r'(name="username"[^>]*? value=")[^"]*')


def stable_html(html: str) -> str:
    """The page with every CSRF token and the echoed user name blanked (to compare two pages)."""
    match = _CSRF_META_RE.search(html)
    if match is not None and match.group(1):
        html = html.replace(match.group(1), "<csrf>")
    return _USERNAME_VALUE_RE.sub(lambda m: m.group(1), html)


@dataclass
class WebEnv:
    app: FastAPI
    settings: Settings
    clock: FakeClock
    sm: async_sessionmaker[AsyncSession]

    def client(
        self,
        *,
        ip: str | None = ALLOWED_IP,
        peer: tuple[str, int] = ("198.51.100.1", 40000),
        base_url: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> httpx.AsyncClient:
        """A browser-like client; ``ip=None`` sends no X-Forwarded-For at all."""
        merged = {"Origin": self.settings.base_origin}
        if ip is not None:
            merged["X-Forwarded-For"] = ip
        merged.update(headers or {})
        return httpx.AsyncClient(
            transport=httpx.ASGITransport(app=self.app, client=peer),
            base_url=base_url or self.settings.base_origin,
            headers=merged,
            follow_redirects=False,
        )

    async def sessions(self) -> list[AdminSession]:
        async with read_session(self.sm) as s:
            return list(
                (await s.execute(select(AdminSession).order_by(AdminSession.created_at))).scalars()
            )

    async def audit(self, action: str | None = None) -> list[AuditLog]:
        async with read_session(self.sm) as s:
            stmt = select(AuditLog).order_by(AuditLog.id)
            if action is not None:
                stmt = stmt.where(AuditLog.action == action)
            return list((await s.execute(stmt)).scalars())

    async def attempts(self) -> list[LoginAttempt]:
        async with read_session(self.sm) as s:
            return list((await s.execute(select(LoginAttempt).order_by(LoginAttempt.id))).scalars())

    async def admin(self, username: str = ADMIN_USER) -> Admin:
        async with read_session(self.sm) as s:
            found = await auth.get_admin_by_username(s, username)
            assert found is not None
            return found

    async def add_admin(self, username: str, password: str = ADMIN_PASSWORD) -> int:
        async with write_tx(self.sm) as s:
            admin = await auth.create_admin(
                s, username=username, password=password, actor="cli", now=self.clock.now()
            )
            return int(admin.id)


async def build_env(
    sm: async_sessionmaker[AsyncSession],
    settings: Settings | None = None,
    *,
    seed_admin: bool = True,
) -> WebEnv:
    settings = settings or make_settings()
    clock = FakeClock()
    app = create_app(settings, clock=clock, sessionmaker=sm)
    env = WebEnv(app=app, settings=settings, clock=clock, sm=sm)
    if seed_admin:
        await env.add_admin(ADMIN_USER)
    return env


@pytest_asyncio.fixture
async def web_env(sessionmaker: async_sessionmaker[AsyncSession]) -> AsyncIterator[WebEnv]:
    yield await build_env(sessionmaker)


@pytest_asyncio.fixture
async def dev_env(sessionmaker: async_sessionmaker[AsyncSession]) -> AsyncIterator[WebEnv]:
    yield await build_env(sessionmaker, make_dev_settings())


_CSRF_INPUT_RE = re.compile(r'name="csrf_token"\s+value="([^"]*)"')
_CSRF_META_RE = re.compile(r'<meta name="csrf-token" content="([^"]*)"')


def form_csrf(html: str) -> str:
    """The hidden ``csrf_token`` field of the first form on the page."""
    match = _CSRF_INPUT_RE.search(html)
    assert match is not None, "no csrf_token field in the page"
    return match.group(1)


def meta_csrf(html: str) -> str:
    match = _CSRF_META_RE.search(html)
    assert match is not None, "no csrf-token meta tag in the page"
    return match.group(1)


async def login(
    client: httpx.AsyncClient,
    username: str = ADMIN_USER,
    password: str = ADMIN_PASSWORD,
    *,
    next_url: str | None = None,
    headers: dict[str, str] | None = None,
) -> httpx.Response:
    """GET /login (for the pre-login CSRF cookie and token), then POST the credentials."""
    page = await client.get("/login")
    assert page.status_code == 200, page.text
    data = {"username": username, "password": password, "csrf_token": form_csrf(page.text)}
    if next_url is not None:
        data["next"] = next_url
    return await client.post("/login", data=data, headers=headers)


@asynccontextmanager
async def logged_in(env: WebEnv, **kwargs: Any) -> AsyncIterator[httpx.AsyncClient]:
    """A browser-like client with a live session: ``async with logged_in(env) as client``."""
    async with env.client(**kwargs) as client:
        response = await login(client)
        assert response.status_code == 303, response.text
        yield client


async def session_csrf(client: httpx.AsyncClient) -> str:
    """The session CSRF token, read from an authenticated page."""
    page = await client.get("/account/password")
    assert page.status_code == 200, (page.status_code, page.text[:300])
    return meta_csrf(page.text)


def api_routes(app: FastAPI) -> list[APIRoute]:
    """Every ``APIRoute`` of the app, also those inside included routers (any FastAPI version)."""
    found: list[APIRoute] = []

    def walk(routes: Iterable[Any]) -> None:
        for route in routes:
            if isinstance(route, APIRoute):
                found.append(route)
                continue
            inner = getattr(route, "original_router", None)  # FastAPI's include_router wrapper
            walk(inner.routes if inner is not None else getattr(route, "routes", None) or [])

    walk(app.routes)
    return found


def add_route(env: WebEnv, path: str, endpoint: Callable[..., Any], methods: list[str]) -> None:
    """Attach an extra test route (it inherits the global auth/CSRF guard)."""
    env.app.router.add_api_route(path, endpoint, methods=methods)
