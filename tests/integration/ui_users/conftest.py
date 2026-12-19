# ruff: noqa: F811  (imported fixtures are used as parameters)
"""Fixtures and helpers of the Users UI tests.

``ui`` is a logged-in browser-like client on an app with the production settings shape (https
base URL, ``__Host-`` cookies) and a ``FakeClock``; ``world`` seeds plans, a node with entry points
and a handful of users whose expiries cover every badge state. Secrets are fixed fake values so a
test can assert that one does or does not appear in a page.
"""

from __future__ import annotations

import html
import re
from collections.abc import AsyncIterator
from dataclasses import dataclass, field
from datetime import timedelta
from html.parser import HTMLParser
from typing import Any

import httpx
import pytest_asyncio
from sqlalchemy import select

from mtpanel.db.engine import read_session, write_tx
from mtpanel.db.models import User
from mtpanel.db.seed import ensure_system_plans
from mtpanel.domain import entry_points, nodes, plans, users
from mtpanel.timeutil import today_msk
from tests.unit.test_web_harness import (  # noqa: F401  (fixtures are used by name)
    WebEnv,
    fast_argon2,
    logged_in,
    session_csrf,
    web_env,
)

SECRETS = {
    "alice": "00112233445566778899aabbccddeeff",
    "bob": "ffeeddccbbaa99887766554433221100",
    "carol": "0123456789abcdef0123456789abcdef",
    "dave": "fedcba9876543210fedcba9876543210",
    "erin": "a1b2c3d4e5f60718293a4b5c6d7e8f90",
    "frank": "1f2e3d4c5b6a79880918273645546372",
    "grace": "5a5a5a5a6b6b6b6b7c7c7c7c8d8d8d8d",
}
ALL_SECRETS = tuple(SECRETS.values())
XSS = '"><script>alert(1)</script><img src=x onerror=alert(2)>'
XSS_ESCAPED_MARKERS = ("<script>alert(1)", "<img src=x onerror")


@dataclass
class World:
    """Ids of the seeded objects."""

    plan_ids: dict[str, int]
    user_ids: dict[str, int]
    node_id: int
    entry_labels: list[str] = field(default_factory=list)


class Ui:
    """A logged-in client that adds the CSRF token to every POST."""

    def __init__(self, env: WebEnv, client: httpx.AsyncClient, csrf: str) -> None:
        self.env = env
        self.client = client
        self.csrf = csrf

    async def get(self, url: str, **kwargs: Any) -> httpx.Response:
        return await self.client.get(url, **kwargs)

    async def post(
        self, url: str, data: dict[str, str] | None = None, *, csrf: bool = True
    ) -> httpx.Response:
        payload = dict(data or {})
        if csrf:
            payload["csrf_token"] = self.csrf
        return await self.client.post(url, data=payload)

    async def follow(self, response: httpx.Response) -> httpx.Response:
        """GET the redirect target of a 303 (flash messages are shown on that page)."""
        assert response.status_code == 303, (response.status_code, response.text[:300])
        return await self.client.get(response.headers["location"])


@pytest_asyncio.fixture
async def ui(web_env: WebEnv) -> AsyncIterator[Ui]:
    async with logged_in(web_env) as client:
        yield Ui(web_env, client, await session_csrf(client))


async def make_world(env: WebEnv) -> World:
    clock = env.clock
    today = today_msk(clock)
    async with write_tx(env.sm) as s:
        await ensure_system_plans(s, now=clock.now())
        made = {}
        for code, name, kind, devices, unit, count, price, active in (
            ("m1d2", "Месяц, 2 устройства", "paid", 2, "month", 1, 30000, True),
            ("m3d3", "3 месяца, 3 устройства", "paid", 3, "month", 3, 80000, True),
            ("free", "Бесплатный", "free", None, None, None, 0, True),
            ("old", "Старый тариф", "paid", 1, "month", 1, 10000, False),
        ):
            made[code] = await plans.create_plan(
                s,
                actor="cli",
                code=code,
                name=name,
                kind=kind,
                devices=devices,
                period_unit=unit,
                period_count=count,
                price_minor=price,
                clock=clock,
            )
            if not active:
                await plans.deactivate_plan(s, made[code].id, actor="cli", clock=clock)
        node = await nodes.create_node(
            s,
            actor="cli",
            name="node-1",
            public_ipv4="93.184.216.34",
            awg_ip="10.66.0.11",
            tls_domain="a.example.com",
            settings=env.settings,
            clock=clock,
        )
        labels = ["Основной", "Резервный"]
        for label, host in zip(labels, ("proxy1.example.com", "proxy2.example.com"), strict=True):
            await entry_points.create_entry_point(
                s,
                actor="cli",
                node_id=node.id,
                kind="direct",
                label=label,
                host=host,
                tls_domain="a.example.com",
                clock=clock,
            )
        spec: list[tuple[str, str, str, int | None, dict[str, Any]]] = [
            (
                "alice",
                "Алиса Иванова",
                "m1d2",
                30,
                {"email": "alice@example.com", "category": "друзья", "notes": "Первая запись"},
            ),
            ("bob", "Боб Петров", "m1d2", -12, {"category": "коллеги"}),
            ("carol", "Кэрол Смит", "m3d3", 0, {"devices_override": 5}),
            ("dave", "Дэйв Дымов", "m1d2", 3, {"category": "друзья"}),
            ("erin", "Эрин", "free", None, {}),
            ("frank", "Франк", "m1d2", 40, {"category": "семья"}),
            ("grace", "Грейс", "m1d2", 10, {}),
        ]
        user_ids: dict[str, int] = {}
        for username, display, plan_code, offset, extra in spec:
            user = await users.create_user(
                s,
                actor="cli",
                username=username,
                display_name=display,
                plan_id=made[plan_code].id,
                expires_on=None if offset is None else today + timedelta(days=offset),
                secret=SECRETS[username],
                clock=clock,
                **extra,
            )
            user_ids[username] = user.id
        await users.set_status(
            s, user_ids["frank"], actor="cli", status="disabled", reason="abuse", clock=clock
        )
        await users.soft_delete_user(s, user_ids["grace"], actor="cli", clock=clock)
    return World(
        plan_ids={code: plan.id for code, plan in made.items()},
        user_ids=user_ids,
        node_id=node.id,
        entry_labels=labels,
    )


@pytest_asyncio.fixture
async def world(web_env: WebEnv) -> World:
    return await make_world(web_env)


async def db_user(env: WebEnv, username: str) -> User:
    async with read_session(env.sm) as s:
        return (await s.execute(select(User).where(User.username == username))).scalar_one()


# --- tiny HTML helpers (no HTML parser dependency) ---------------------------------------------


def text_of(page: str) -> str:
    """Visible text of a page: tags removed, entities decoded, whitespace collapsed."""
    stripped = re.sub(r"<(script|style)\b.*?</\1>", " ", page, flags=re.DOTALL)
    stripped = re.sub(r"<[^>]+>", " ", stripped)
    return re.sub(r"\s+", " ", html.unescape(stripped)).strip()


def list_usernames(page: str) -> list[str]:
    """User names in the order the list shows them."""
    return re.findall(r'<div class="users-login mono">([^<]*)</div>', page)


def flash_texts(page: str) -> list[str]:
    """Texts of the flash messages (alerts) shown on a page."""
    found = re.findall(
        r'<div class="alert alert-\w+ alert-dismissible" role="alert">\s*(.*?)\s*<button',
        page,
        flags=re.DOTALL,
    )
    return [html.unescape(text) for text in found]


def form_action_paths(page: str) -> list[str]:
    return re.findall(r'<form[^>]*\baction="([^"]+)"', page)


class _Scanner(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.attrs: list[tuple[str, str, str]] = []  # (tag, attribute, value)
        self.inline_scripts = 0
        self.style_blocks = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        names = {name for name, _ in attrs}
        if tag == "script" and "src" not in names:
            self.inline_scripts += 1
        if tag == "style":
            self.style_blocks += 1
        self.attrs.extend((tag, name, value or "") for name, value in attrs)

    handle_startendtag = handle_starttag


def scan_html(page: str) -> _Scanner:
    """Parse a page and collect every attribute of every real tag (escaped text is not a tag)."""
    scanner = _Scanner()
    scanner.feed(page)
    scanner.close()
    return scanner


def assert_no_active_content(page: str) -> None:
    """No inline script/style, no ``on*`` handler, no ``style=`` attribute, no ``javascript:``."""
    scanner = scan_html(page)
    assert scanner.inline_scripts == 0
    assert scanner.style_blocks == 0
    bad = [
        (tag, name)
        for tag, name, value in scanner.attrs
        if name == "style"
        or (name.startswith("on") and len(name) > 2)
        or name.startswith("hx-on")
        or value.strip().lower().startswith("javascript:")
    ]
    assert bad == []
