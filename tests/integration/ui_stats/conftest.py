# ruff: noqa: F811  (imported fixtures are used as parameters)
"""Fixtures and helpers of the statistics UI tests (Devices, Traffic, the user card section).

``ui`` is a logged-in browser-like client on an app with the production settings shape (https base
URL, ``__Host-`` cookies) and a ``FakeClock``; ``world`` seeds the users and statistics of
``tests/integration/ui_stats/seed.py``, ``empty_world`` the same users with no statistics at all.
"""

from __future__ import annotations

import html
import re
from collections.abc import AsyncIterator
from html.parser import HTMLParser
from typing import Any

import httpx
import pytest_asyncio

from tests.integration.ui_stats.seed import World, make_world
from tests.unit.test_web_harness import (  # noqa: F401  (fixtures are used by name)
    WebEnv,
    fast_argon2,
    logged_in,
    session_csrf,
    web_env,
)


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


@pytest_asyncio.fixture
async def world(web_env: WebEnv) -> World:
    return await make_world(web_env)


@pytest_asyncio.fixture
async def empty_world(web_env: WebEnv) -> World:
    """The same users and nodes, but the worker never wrote anything."""
    return await make_world(web_env, stats=False)


# --- tiny HTML helpers (no HTML parser dependency) -----------------------------------------------


def text_of(page: str) -> str:
    """Visible text of a page: tags removed, entities decoded, whitespace collapsed."""
    stripped = re.sub(r"<(script|style)\b.*?</\1>", " ", page, flags=re.DOTALL)
    stripped = re.sub(r"<[^>]+>", " ", stripped)
    return re.sub(r"\s+", " ", html.unescape(stripped)).strip()


def flash_texts(page: str) -> list[str]:
    found = re.findall(
        r'<div class="alert alert-\w+ alert-dismissible" role="alert">\s*(.*?)\s*<button',
        page,
        flags=re.DOTALL,
    )
    return [html.unescape(text) for text in found]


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
