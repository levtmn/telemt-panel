# ruff: noqa: F811  (imported fixtures are used as parameters)
"""Fixtures and helpers of the system-screen tests (Overview, Audit log, Settings, Backups).

``ui`` is a logged-in browser-like client on an app with the production settings shape (https base
URL, ``__Host-`` cookies) and a ``FakeClock``; ``world`` seeds plans, a server and users whose
expiries cover every card, plus backups. Secrets are fixed fake values so a test can assert that one
does or does not appear in a page.
"""

from __future__ import annotations

import html
import re
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from datetime import timedelta
from html.parser import HTMLParser
from typing import Any

import httpx
import pytest
import pytest_asyncio
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from mtpanel.config import Settings
from mtpanel.db.engine import read_session, write_tx
from mtpanel.db.models import AuditLog, Backup
from mtpanel.db.seed import ensure_system_plans
from mtpanel.domain import entry_points, nodes, plans, users
from mtpanel.timeutil import today_msk
from tests.unit.test_web_harness import (  # noqa: F401  (fixtures are used by name)
    WebEnv,
    build_env,
    fast_argon2,
    logged_in,
    make_settings,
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
}
ALL_SECRETS = tuple(SECRETS.values())
#: A secret-shaped text that a row may carry by mistake (written without the masker).
LEAKY_HEX = "9f8e7d6c5b4a39281706f5e4d3c2b1a0"
XSS = '"><script>alert(1)</script><img src=x onerror=alert(2)>'
XSS_ESCAPED_MARKERS = ("<script>alert(1)", "<img src=x onerror")
PAGES = ("/overview", "/audit", "/settings", "/backups")


@dataclass
class World:
    """Ids of the seeded objects."""

    plan_ids: dict[str, int]
    user_ids: dict[str, int]
    node_id: int
    backup_ids: list[int] = field(default_factory=list)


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


@asynccontextmanager
async def open_ui(
    sm: async_sessionmaker[AsyncSession], settings: Settings | None = None
) -> AsyncIterator[Ui]:
    env = await build_env(sm, settings)
    async with logged_in(env) as client:
        yield Ui(env, client, await session_csrf(client))


@pytest_asyncio.fixture
async def ui(web_env: WebEnv) -> AsyncIterator[Ui]:
    async with logged_in(web_env) as client:
        yield Ui(web_env, client, await session_csrf(client))


@pytest.fixture
def ui_for(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> Callable[..., Any]:
    """``async with ui_for(settings) as ui``: a logged-in client on custom settings."""

    def factory(settings: Settings | None = None) -> Any:
        return open_ui(sessionmaker, settings)

    return factory


# --- seeding -----------------------------------------------------------------------------------


async def make_plans(env: WebEnv) -> dict[str, int]:
    clock = env.clock
    made: dict[str, int] = {}
    async with write_tx(env.sm) as s:
        await ensure_system_plans(s, now=clock.now())
        for code, name, kind, devices, unit, count, price in (
            ("m1d2", "Месяц, 2 устройства", "paid", 2, "month", 1, 30000),
            ("free", "Бесплатный", "free", None, None, None, 0),
        ):
            plan = await plans.create_plan(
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
            made[code] = plan.id
    return made


async def add_user(
    env: WebEnv,
    plan_id: int,
    username: str,
    offset: int | None,
    *,
    display_name: str | None = None,
    secret: str | None = None,
    status: str = "active",
) -> int:
    """Create a user whose expiry is ``today + offset`` days (``None``: no expiry)."""
    clock = env.clock
    today = today_msk(clock)
    async with write_tx(env.sm) as s:
        user = await users.create_user(
            s,
            actor="cli",
            username=username,
            display_name=display_name or username.capitalize(),
            plan_id=plan_id,
            expires_on=None if offset is None else today + timedelta(days=offset),
            secret=secret or SECRETS.get(username),
            clock=clock,
        )
        if status != "active":
            await users.set_status(
                s, user.id, actor="cli", status=status, reason="admin", clock=clock
            )
        return user.id


async def add_node(
    env: WebEnv, name: str = "node-1", ip: str = "93.184.216.34", awg: int = 11
) -> int:
    async with write_tx(env.sm) as s:
        node = await nodes.create_node(
            s,
            actor="cli",
            name=name,
            public_ipv4=ip,
            awg_ip=f"10.66.0.{awg}",
            tls_domain=f"{name}.example.com",
            settings=env.settings,
            clock=env.clock,
        )
        await entry_points.create_entry_point(
            s,
            actor="cli",
            node_id=node.id,
            kind="direct",
            label=f"Прямой {name}",
            host=f"{name}.example.com",
            tls_domain=f"{name}.example.com",
            clock=env.clock,
        )
        return node.id


async def add_audit(env: WebEnv, **fields: Any) -> int:
    """Insert an audit row *without* the masker (a row that arrived by another path)."""
    values: dict[str, Any] = {
        "at": env.clock.now(),
        "actor": "cli",
        "action": "test.event",
        "ip": None,
        "request_id": None,
        "entity_type": None,
        "entity_id": None,
        "summary": None,
        "diff_json": None,
    } | fields
    async with write_tx(env.sm) as s:
        row = AuditLog(**values)
        s.add(row)
        await s.flush()
        return row.id


async def add_audit_rows(env: WebEnv, rows: list[dict[str, Any]]) -> list[int]:
    """Insert many audit rows (raw, unmasked) in one transaction; returns their ids in order."""
    defaults: dict[str, Any] = {
        "at": env.clock.now(),
        "actor": "cli",
        "action": "test.event",
        "ip": None,
        "request_id": None,
        "entity_type": None,
        "entity_id": None,
        "summary": None,
        "diff_json": None,
    }
    ids: list[int] = []
    async with write_tx(env.sm) as s:
        for fields in rows:
            row = AuditLog(**(defaults | fields))
            s.add(row)
            await s.flush()
            ids.append(row.id)
    return ids


async def add_backup(env: WebEnv, **fields: Any) -> int:
    """Insert a ``backups`` row; ``started_at`` defaults to two hours before the fake clock."""
    now = env.clock.now()
    started = fields.get("started_at", now - 7200)
    values: dict[str, Any] = {
        "kind": "hourly",
        "started_at": started,
        "finished_at": started + 12,
        "local_path": "/var/lib/mtpanel/backups/hourly-20251231T210000Z.sqlite.zst.age",
        "size_bytes": 2_500_000,
        "sha256": None,
        "integrity_ok": True,
        "row_counts_json": None,
        "uploaded_at": started + 60,
        "gcs_uri": None,
        "status": "ok",
        "error": None,
    } | fields
    async with write_tx(env.sm) as s:
        row = Backup(**values)
        s.add(row)
        await s.flush()
        return row.id


async def make_world(env: WebEnv) -> World:
    plan_ids = await make_plans(env)
    m1d2 = plan_ids["m1d2"]
    ids = {
        "alice": await add_user(env, m1d2, "alice", 30, display_name="Алиса Иванова"),
        "bob": await add_user(env, m1d2, "bob", -12, display_name="Боб Петров"),
        "carol": await add_user(env, m1d2, "carol", 0, display_name="Кэрол Смит"),
        "dave": await add_user(env, m1d2, "dave", 3, display_name="Дэйв Дымов"),
        "erin": await add_user(env, plan_ids["free"], "erin", None, display_name="Эрин"),
        "frank": await add_user(env, m1d2, "frank", 10, display_name="Франк", status="disabled"),
    }
    node_id = await add_node(env)
    world = World(plan_ids=plan_ids, user_ids=ids, node_id=node_id)
    now = env.clock.now()
    world.backup_ids = [
        await add_backup(env, started_at=now - 3 * 86400, kind="daily", size_bytes=900_000),
        await add_backup(env, started_at=now - 7200),
    ]
    return world


@pytest_asyncio.fixture
async def world(web_env: WebEnv) -> World:
    return await make_world(web_env)


# --- database probes ---------------------------------------------------------------------------


async def audit_count(env: WebEnv) -> int:
    async with read_session(env.sm) as s:
        return int((await s.execute(select(func.count()).select_from(AuditLog))).scalar_one())


# --- tiny HTML helpers (no HTML parser dependency) ---------------------------------------------


def text_of(page: str) -> str:
    """Visible text of a page: tags removed, entities decoded, whitespace collapsed."""
    stripped = re.sub(r"<(script|style)\b.*?</\1>", " ", page, flags=re.DOTALL)
    stripped = re.sub(r"<wbr\s*/?>", "", stripped)  # a wrap opportunity is not a space
    stripped = re.sub(r"<[^>]+>", " ", stripped)
    return re.sub(r"\s+", " ", html.unescape(stripped)).strip()


def main_of(page: str) -> str:
    """The ``<main>`` element only (the sidebar carries its own forms and texts)."""
    match = re.search(r"<main\b.*?</main>", page, flags=re.DOTALL)
    assert match is not None
    return match.group(0)


def flash_texts(page: str) -> list[str]:
    found = re.findall(
        r'<div class="alert alert-\w+ alert-dismissible" role="alert">\s*(.*?)\s*<button',
        page,
        flags=re.DOTALL,
    )
    return [html.unescape(text) for text in found]


def form_action_paths(page: str) -> list[str]:
    return re.findall(r'<form[^>]*\baction="([^"]+)"', page)


def audit_row_ids(page: str) -> list[int]:
    """Ids of the audit rows on a page, in the order shown."""
    return [int(n) for n in re.findall(r'<tr id="audit-([0-9]+)"', page)]


def backup_row_ids(page: str) -> list[int]:
    return [int(n) for n in re.findall(r'<tbody id="backup-([0-9]+)"', page)]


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


def assert_escaped(page: str) -> None:
    """The XSS payload is in the page only as escaped text."""
    for marker in XSS_ESCAPED_MARKERS:
        assert marker not in page
    assert "&lt;script&gt;alert(1)" in page
