# ruff: noqa: F811  (imported fixtures are used as parameters)
"""Fixtures and helpers of the operations-screen tests (Overview live blocks, node health, Alerts,
observe report).

``ui`` is a logged-in browser-like client on an app with the production settings shape (https base
URL, ``__Host-`` cookies) and a ``FakeClock``. The ``add_*`` / ``set_*`` helpers write the rows the
worker would write (``user_live``, ``alerts``, ``device_overages``, ``node_daily``, the settings
keys, the node health columns) straight into the database, so a test states exactly the situation
it checks. Secrets are fixed fake values so a test can assert that one does not appear in a page.
"""

from __future__ import annotations

import html
import json
import re
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from datetime import timedelta
from html.parser import HTMLParser
from typing import Any

import httpx
import pytest_asyncio
from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from mtpanel.config import Settings
from mtpanel.db.engine import read_session, write_tx
from mtpanel.db.models import (
    Alert,
    AuditLog,
    DeviceOverage,
    Node,
    NodeDaily,
    Setting,
    UserLive,
)
from mtpanel.db.seed import ensure_system_plans
from mtpanel.domain import entry_points, nodes, plans, users
from mtpanel.timeutil import msk_day, today_msk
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
}
ALL_SECRETS = tuple(SECRETS.values())
XSS = '"><script>alert(1)</script><img src=x onerror=alert(2)>'
XSS_ESCAPED_MARKERS = ("<script>alert(1)", "<img src=x onerror")


@dataclass
class World:
    """Ids of the seeded objects: two nodes (status ``new``), three users, one entry point."""

    user_ids: dict[str, int]
    node_ids: dict[str, int]
    entry_ids: dict[str, int] = field(default_factory=dict)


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


# --- seeding: panel objects --------------------------------------------------------------------


async def make_plans(env: WebEnv) -> dict[str, int]:
    made: dict[str, int] = {}
    async with write_tx(env.sm) as s:
        await ensure_system_plans(s, now=env.clock.now())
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
                clock=env.clock,
            )
            made[code] = plan.id
    return made


async def add_user(
    env: WebEnv,
    plan_id: int,
    username: str,
    *,
    display_name: str | None = None,
    secret: str | None = None,
    offset: int | None = 30,
) -> int:
    today = today_msk(env.clock)
    async with write_tx(env.sm) as s:
        user = await users.create_user(
            s,
            actor="cli",
            username=username,
            display_name=display_name or username.capitalize(),
            plan_id=plan_id,
            expires_on=None if offset is None else today + timedelta(days=offset),
            secret=secret or SECRETS.get(username),
            clock=env.clock,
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
        return node.id


async def add_entry(
    env: WebEnv, node_id: int, label: str = "Прямой", host: str = "p1.example.com"
) -> int:
    async with write_tx(env.sm) as s:
        entry = await entry_points.create_entry_point(
            s,
            actor="cli",
            node_id=node_id,
            kind="direct",
            label=label,
            host=host,
            tls_domain="a.example.com",
            clock=env.clock,
        )
        return entry.id


async def make_world(env: WebEnv) -> World:
    plan_ids = await make_plans(env)
    user_ids = {
        "alice": await add_user(env, plan_ids["m1d2"], "alice", display_name="Алиса Иванова"),
        "bob": await add_user(env, plan_ids["m1d2"], "bob", display_name="Боб Петров"),
        "carol": await add_user(env, plan_ids["free"], "carol", display_name="Кэрол", offset=None),
    }
    node_ids = {
        "node-1": await add_node(env, "node-1", "93.184.216.34", 11),
        "node-2": await add_node(env, "node-2", "1.1.1.1", 12),
    }
    entry = await add_entry(env, node_ids["node-1"], "Прямой node-1", "p1.example.com")
    return World(user_ids=user_ids, node_ids=node_ids, entry_ids={"node-1": entry})


@pytest_asyncio.fixture
async def world(web_env: WebEnv) -> World:
    return await make_world(web_env)


# --- seeding: what the worker writes -----------------------------------------------------------


async def set_setting(
    env: WebEnv, key: str, value: object, *, updated_at: int | None = None
) -> None:
    """Write ``settings[key]`` as JSON (``value`` may be a ready string for damaged values)."""
    text = value if isinstance(value, str) else json.dumps(value)
    at = env.clock.now() if updated_at is None else updated_at
    async with write_tx(env.sm) as s:
        row = await s.get(Setting, key)
        if row is None:
            s.add(Setting(key=key, value_json=text, updated_at=at, updated_by="test"))
        else:
            row.value_json = text
            row.updated_at = at


async def set_heartbeat(env: WebEnv, age: int | None = 5) -> None:
    """The worker heartbeat ``age`` seconds old (``None``: no heartbeat row at all)."""
    if age is not None:
        await set_setting(env, "worker.heartbeat", env.clock.now() - age)


async def set_last_tick(env: WebEnv, age: int = 30) -> None:
    await set_setting(env, "stats.last_tick", env.clock.now() - age)


async def add_live(
    env: WebEnv,
    user_id: int,
    *,
    age: int = 30,
    ips: dict[str, list[int]] | None = None,
    per_node: dict[str, int] | None = None,
    connections: int | None = None,
    sustained: int | None = None,
    raw: tuple[str, str] | None = None,
) -> None:
    """A ``user_live`` row from ``age`` seconds ago (``raw``: damaged ``(ips, per_node)`` text)."""
    keys = ips if ips is not None else {"198.51.100.1": [1]}
    if raw is None:
        counts = per_node if per_node is not None else {"1": len(keys)}
        ips_json, per_node_json = json.dumps(keys), json.dumps(counts)
    else:
        ips_json, per_node_json = raw
    async with write_tx(env.sm) as s:
        s.add(
            UserLive(
                user_id=user_id,
                ts=env.clock.now() - age,
                ip_count=len(keys),
                sustained=sustained,
                ips_json=ips_json,
                per_node_json=per_node_json,
                connections=connections,
            )
        )


async def add_alert(env: WebEnv, **fields: Any) -> int:
    """Insert an ``alerts`` row; the defaults make a firing warning that started 10 minutes ago."""
    now = env.clock.now()
    values: dict[str, Any] = {
        "rule": "node_clock_skew",
        "subject_key": "node:1",
        "severity": "warning",
        "state": "firing",
        "title": "Сервер node-1: часы расходятся на 14 с",
        "details_json": None,
        "first_at": now - 600,
        "last_at": now - 60,
        "fired_at": now - 600,
        "resolved_at": None,
        "transitions": 0,
    } | fields
    async with write_tx(env.sm) as s:
        row = Alert(**values)
        s.add(row)
        await s.flush()
        return row.id


async def add_resolved_alerts(env: WebEnv, count: int, **fields: Any) -> list[int]:
    """``count`` resolved alerts, the i-th one resolved ``i + 1`` hours ago (distinct subjects)."""
    now = env.clock.now()
    ids: list[int] = []
    async with write_tx(env.sm) as s:
        for i in range(count):
            row = Alert(
                **(
                    {
                        "rule": "node_api_down",
                        "subject_key": f"node:{1000 + i}",
                        "severity": "critical",
                        "state": "resolved",
                        "title": f"Сервер №{i}: API не отвечает",
                        "first_at": now - (i + 1) * 3600 - 900,
                        "last_at": now - (i + 1) * 3600,
                        "fired_at": now - (i + 1) * 3600 - 600,
                        "resolved_at": now - (i + 1) * 3600,
                        "transitions": 1,
                    }
                    | fields
                )
            )
            s.add(row)
            await s.flush()
            ids.append(row.id)
    return ids


async def add_overage(
    env: WebEnv,
    user_id: int,
    *,
    allowed: int = 2,
    max_sustained: int = 3,
    started_ago: int = 3600,
    closed: bool = False,
    acknowledged: bool = False,
) -> int:
    now = env.clock.now()
    async with write_tx(env.sm) as s:
        row = DeviceOverage(
            user_id=user_id,
            started_at=now - started_ago,
            ended_at=now - 60 if closed else None,
            allowed=allowed,
            max_sustained=max_sustained,
            acknowledged_at=now - 30 if acknowledged else None,
        )
        s.add(row)
        await s.flush()
        return row.id


async def set_node(env: WebEnv, node_id: int, **columns: Any) -> None:
    async with write_tx(env.sm) as s:
        await s.execute(update(Node).where(Node.id == node_id).values(**columns))


async def poll_ok(env: WebEnv, node_id: int, *, fast_age: int = 20, **columns: Any) -> None:
    """Make a node look like the worker has been polling it successfully."""
    now = env.clock.now()
    values: dict[str, Any] = {
        "status": "active",
        "telemt_version": "3.5.11",
        "process_started_at": now - 3 * 86400 - 7200,
        "clock_skew_s": 0.4,
        "last_fast_poll_ok_at": now - fast_age,
        "last_full_poll_ok_at": now - 140,
        "fast_fail_streak": 0,
    } | columns
    await set_node(env, node_id, **values)


async def add_node_day(env: WebEnv, node_id: int, days_ago: int, **fields: Any) -> None:
    day = msk_day(env.clock.now() - days_ago * 86400)
    values: dict[str, Any] = {
        "bytes": 5 * 1024**3,
        "max_users_online": 12,
        "max_ips_online": 20,
        "max_connections": 400,
        "polls_ok": 1440,
        "polls_failed": 0,
        "restarts": 0,
    } | fields
    async with write_tx(env.sm) as s:
        s.add(NodeDaily(node_id=node_id, day=day, **values))


def summary(
    env: WebEnv,
    *,
    age: int = 140,
    counts: dict[str, int] | None = None,
    samples: dict[str, list[str]] | None = None,
    unknown_users: int = 0,
) -> dict[str, Any]:
    """The value the worker stores under ``settings['observe.node.<id>']``."""
    return {
        "at": env.clock.now() - age,
        "counts": counts or {},
        "samples": samples or {},
        "unknown_users": unknown_users,
    }


async def set_summary(env: WebEnv, node_id: int, value: object) -> None:
    await set_setting(env, f"observe.node.{node_id}", value)


# --- database probes ---------------------------------------------------------------------------


async def audit_rows(env: WebEnv, action: str | None = None) -> list[AuditLog]:
    async with read_session(env.sm) as s:
        stmt = select(AuditLog).order_by(AuditLog.id)
        if action is not None:
            stmt = stmt.where(AuditLog.action == action)
        return list((await s.execute(stmt)).scalars())


async def audit_count(env: WebEnv) -> int:
    async with read_session(env.sm) as s:
        return int((await s.execute(select(func.count()).select_from(AuditLog))).scalar_one())


async def alert_row(env: WebEnv, alert_id: int) -> Alert:
    async with read_session(env.sm) as s:
        row = await s.get(Alert, alert_id)
        assert row is not None
        s.expunge(row)
        return row


# --- tiny HTML helpers --------------------------------------------------------------------------


def text_of(page: str) -> str:
    """Visible text of a page: tags removed, entities decoded, whitespace collapsed."""
    stripped = re.sub(r"<(script|style)\b.*?</\1>", " ", page, flags=re.DOTALL)
    stripped = re.sub(r"<wbr\s*/?>", "", stripped)
    stripped = re.sub(r"<[^>]+>", " ", stripped)
    return re.sub(r"\s+", " ", html.unescape(stripped).replace("\xa0", " ")).strip()


def section(page: str, heading_id: str) -> str:
    """The ``<section>`` that carries ``aria-labelledby="<heading_id>"``."""
    match = re.search(
        rf'<section[^>]*aria-labelledby="{heading_id}".*?</section>', page, flags=re.DOTALL
    )
    assert match is not None, heading_id
    return match.group(0)


def main_of(page: str) -> str:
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


class _Scanner(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.attrs: list[tuple[str, str, str]] = []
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


def assert_no_active_content(page: str) -> None:
    """No inline script/style, no ``on*`` handler, no ``style=`` attribute, no ``javascript:``."""
    scanner = _Scanner()
    scanner.feed(page)
    scanner.close()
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


def forms_of(page: str) -> list[tuple[str, dict[str, str]]]:
    """``(action, {hidden field: value})`` of every POST form on the page."""
    result: list[tuple[str, dict[str, str]]] = []
    for match in re.finditer(r'<form[^>]*method="post"[^>]*>(.*?)</form>', page, flags=re.DOTALL):
        action = re.search(r'action="([^"]+)"', match.group(0))
        assert action is not None
        fields = dict(
            re.findall(r'<input type="hidden" name="([^"]+)" value="([^"]*)"', match.group(1))
        )
        result.append(
            (html.unescape(action.group(1)), {k: html.unescape(v) for k, v in fields.items()})
        )
    return result
