# ruff: noqa: F811  (imported fixtures are used as parameters)
"""Fixtures and helpers of the catalog UI tests (Plans, Entry points, Servers).

``ui`` is a logged-in browser-like client on an app with the production settings shape (https
base URL, ``__Host-`` cookies), a ``FakeClock`` and an injected ``SecretBox`` (the servers screen
seals node credentials with it); ``world`` seeds plans, two servers with entry points and a few
users whose secrets are fixed fake values, so a test can assert that one does or does not appear.
"""

from __future__ import annotations

import html
import os
import re
from collections.abc import AsyncIterator
from dataclasses import dataclass, field
from html.parser import HTMLParser
from typing import Any

import httpx
import pytest
import pytest_asyncio
from sqlalchemy import select

from mtpanel.crypto import SecretBox
from mtpanel.db.engine import read_session, write_tx
from mtpanel.db.models import AuditLog, EntryPoint, Node, Plan
from mtpanel.db.seed import ensure_system_plans
from mtpanel.domain import entry_points, nodes, plans, users
from tests.unit.test_web_harness import (  # noqa: F401  (fixtures are used by name)
    WebEnv,
    fast_argon2,
    logged_in,
    session_csrf,
    web_env,
)

SECRETS = {
    "alice": "a1b2c3d4e5f60718293a4b5c6d7e8f90",
    "bob": "ffeeddccbbaa99887766554433221100",
    "carol": "0123456789abcdef0123456789abcdef",
}
ALL_SECRETS = tuple(SECRETS.values())
#: A fake node API credential: it must never appear in any response, audit row or log.
API_KEY = "Bearer fake-node-api-key-12345"
API_KEY_2 = "Bearer another-fake-key-67890"
XSS = '"><script>alert(1)</script><img src=x onerror=alert(2)>'
ESCAPED_MARKERS = ("<script>alert(1)", "<img src=x onerror")


@dataclass
class World:
    """Ids of the seeded objects."""

    plan_ids: dict[str, int]
    node_ids: dict[str, int]
    entry_ids: dict[str, int]
    user_ids: dict[str, int] = field(default_factory=dict)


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


@pytest.fixture
def box(web_env: WebEnv) -> SecretBox:
    """The master-key box the servers screen uses (injected, no key file needed)."""
    secret_box = SecretBox(os.urandom(32))
    web_env.app.state.secret_box = secret_box
    return secret_box


@pytest_asyncio.fixture
async def ui(web_env: WebEnv, box: SecretBox) -> AsyncIterator[Ui]:
    async with logged_in(web_env) as client:
        yield Ui(web_env, client, await session_csrf(client))


async def make_world(env: WebEnv) -> World:
    clock = env.clock
    async with write_tx(env.sm) as s:
        await ensure_system_plans(s, now=clock.now())
        made: dict[str, Plan] = {}
        for code, name, kind, devices, unit, count, price in (
            ("m1d2", "Месяц, 2 устройства", "paid", 2, "month", 1, 30000),
            ("m3d3", "3 месяца, 3 устройства", "paid", 3, "month", 3, 80000),
            ("free", "Бесплатный", "free", None, None, None, 0),
            ("trial3", "Пробный", "trial", 1, "day", 3, 0),
            ("old", "Старый тариф", "paid", 1, "month", 1, 10000),
            ("unused", "Годовой", "paid", 5, "month", 12, 270000),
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
        await plans.deactivate_plan(s, made["old"].id, actor="cli", clock=clock)
        node_ids: dict[str, int] = {}
        for name, ipv4, awg, domain in (
            ("node-1", "93.184.216.34", "10.66.0.11", "a.example.com"),
            ("node-2", "1.1.1.1", "10.66.0.12", "b.example.com"),
        ):
            node = await nodes.create_node(
                s,
                actor="cli",
                name=name,
                public_ipv4=ipv4,
                awg_ip=awg,
                tls_domain=domain,
                settings=env.settings,
                clock=clock,
            )
            node_ids[name] = node.id
        entry_ids: dict[str, int] = {}
        for key, node_name, kind, label, host, mirror_ip, domain in (
            ("main", "node-1", "direct", "Основной", "proxy1.example.com", None, "a.example.com"),
            (
                "mirror",
                "node-1",
                "mirror",
                "Зеркало 1",
                "mirror1.example.com",
                "198.51.100.7",
                "a.example.com",
            ),
            ("second", "node-2", "direct", "Второй", "proxy2.example.com", None, "b.example.com"),
        ):
            entry = await entry_points.create_entry_point(
                s,
                actor="cli",
                node_id=node_ids[node_name],
                kind=kind,
                label=label,
                host=host,
                tls_domain=domain,
                mirror_source_ip=mirror_ip,
                clock=clock,
            )
            entry_ids[key] = entry.id
        user_ids: dict[str, int] = {}
        for username, plan_code in (("alice", "m1d2"), ("bob", "m1d2"), ("carol", "free")):
            user = await users.create_user(
                s,
                actor="cli",
                username=username,
                display_name=username.title(),
                plan_id=made[plan_code].id,
                secret=SECRETS[username],
                clock=clock,
            )
            user_ids[username] = user.id
    return World(
        plan_ids={code: plan.id for code, plan in made.items()},
        node_ids=node_ids,
        entry_ids=entry_ids,
        user_ids=user_ids,
    )


@pytest_asyncio.fixture
async def world(web_env: WebEnv) -> World:
    return await make_world(web_env)


# --- database peeks -----------------------------------------------------------------------------


async def audit_rows(
    env: WebEnv, action: str | None = None, *, web_only: bool = True
) -> list[AuditLog]:
    """Audit rows (oldest first); by default only those the web UI wrote (``admin:<id>``), not
    the ones the seeding code wrote as ``cli``."""
    async with read_session(env.sm) as s:
        stmt = select(AuditLog).order_by(AuditLog.id)
        if action is not None:
            stmt = stmt.where(AuditLog.action == action)
        if web_only:
            stmt = stmt.where(AuditLog.actor.like("admin:%"))
        return list((await s.execute(stmt)).scalars())


async def catalog_audit(env: WebEnv) -> list[AuditLog]:
    """Audit rows of the catalog objects (plans, entry points, nodes) written by the web UI."""
    prefixes = ("plan.", "entry_point.", "node.")
    return [row for row in await audit_rows(env) if row.action.startswith(prefixes)]


async def db_plan(env: WebEnv, code: str) -> Plan | None:
    async with read_session(env.sm) as s:
        return (await s.execute(select(Plan).where(Plan.code == code))).scalar_one_or_none()


async def db_node(env: WebEnv, name: str) -> Node | None:
    async with read_session(env.sm) as s:
        return (await s.execute(select(Node).where(Node.name == name))).scalar_one_or_none()


async def db_entry(env: WebEnv, entry_id: int) -> EntryPoint | None:
    async with read_session(env.sm) as s:
        return await s.get(EntryPoint, entry_id)


async def entry_order(env: WebEnv) -> list[str]:
    """Labels of the live entry points in global order."""
    async with read_session(env.sm) as s:
        return [r.label for r in await entry_points.list_entry_points(s)]


# --- tiny HTML helpers (no HTML parser dependency) ----------------------------------------------


def text_of(page: str) -> str:
    """Visible text of a page: tags removed, entities decoded, whitespace collapsed."""
    stripped = re.sub(r"<(script|style)\b.*?</\1>", " ", page, flags=re.DOTALL)
    stripped = re.sub(r"<[^>]+>", " ", stripped)
    return re.sub(r"\s+", " ", html.unescape(stripped)).strip()


def flash_texts(page: str) -> list[str]:
    """Texts of the flash messages (alerts) shown on a page."""
    found = re.findall(
        r'<div class="alert alert-\w+ alert-dismissible" role="alert">\s*(.*?)\s*<button',
        page,
        flags=re.DOTALL,
    )
    return [html.unescape(text) for text in found]


def assert_field_error(page: str, field: str) -> None:
    """The page shows an error message next to the form field ``field``."""
    if field in {"kind", "period_unit", "currency", "node_id", "layout"}:
        assert f'<select class="form-select is-invalid" id="f-{field}"' in page, field
    elif field == "notes":
        assert '<textarea class="form-control is-invalid"' in page, field
    elif field in {"is_active", "bot_visible", "in_links", "probe_enabled"}:
        assert 'class="text-danger small mb-3"' in page, field
    else:
        assert f'id="e-{field}"' in page, field
        assert f'name="{field}"' in page, field


def form_actions(page: str) -> list[str]:
    return re.findall(r'<form[^>]*\baction="([^"]+)"', page)


def input_value(page: str, name: str) -> str | None:
    """The ``value`` of ``<input name=...>`` on the page (``None`` when absent or without one)."""
    match = re.search(rf'<input[^>]*\bname="{re.escape(name)}"[^>]*>', page)
    if match is None:
        return None
    value = re.search(r'\bvalue="([^"]*)"', match.group(0))
    return html.unescape(value.group(1)) if value else None


def selected_option(page: str, name: str) -> str | None:
    """The ``value`` of the selected ``<option>`` of ``<select name=...>``."""
    select_match = re.search(
        rf'<select[^>]*\bname="{re.escape(name)}"[^>]*>(.*?)</select>', page, flags=re.DOTALL
    )
    if select_match is None:
        return None
    chosen = re.search(r'<option value="([^"]*)" selected', select_match.group(1))
    return chosen.group(1) if chosen else None


def is_checked(page: str, name: str) -> bool:
    match = re.search(rf'<input[^>]*\bname="{re.escape(name)}"[^>]*>', page)
    return match is not None and " checked" in match.group(0)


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
