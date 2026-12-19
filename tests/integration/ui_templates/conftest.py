# ruff: noqa: F811  (imported fixtures are used as parameters)
"""Fixtures and helpers of the template editor and reminder rule UI tests.

``ui`` is a logged-in browser-like client on an app with the production settings shape (https base
URL, ``__Host-`` cookies) and a ``FakeClock``. ``world`` seeds one plan, the default reminder rule
and users that expire on known days (secrets are fixed fake values, so a test can assert that one
never appears in a page).
"""

from __future__ import annotations

import html
import re
from collections.abc import AsyncIterator
from dataclasses import dataclass, field
from datetime import timedelta
from typing import Any

import httpx
import pytest_asyncio
from sqlalchemy import select

from mtpanel.db.engine import read_session, write_tx
from mtpanel.db.models import AuditLog, Notification, NotificationTemplate, ReminderRule
from mtpanel.db.seed import ensure_system_plans
from mtpanel.domain import plans, users
from mtpanel.domain.user_notices import ensure_default_reminder_rules
from mtpanel.timeutil import today_msk
from tests.integration.ui_catalog.conftest import (  # noqa: F401  (re-exported for the tests)
    assert_no_active_content,
    flash_texts,
    form_actions,
    input_value,
    scan_html,
    selected_option,
    text_of,
)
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
}
XSS = '"><script>alert(1)</script><img src=x onerror=alert(2)>'


@dataclass
class World:
    """Ids of the seeded objects."""

    plan_id: int
    rule_id: int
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
        self,
        url: str,
        data: dict[str, str] | None = None,
        *,
        csrf: bool = True,
        headers: dict[str, str] | None = None,
    ) -> httpx.Response:
        payload = dict(data or {})
        if csrf:
            payload["csrf_token"] = self.csrf
        return await self.client.post(url, data=payload, headers=headers)

    async def follow(self, response: httpx.Response) -> httpx.Response:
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
        plan = await plans.create_plan(
            s,
            actor="cli",
            code="m1",
            name="Месяц",
            kind="paid",
            devices=2,
            period_unit="month",
            period_count=1,
            price_minor=30000,
            clock=clock,
        )
        await ensure_default_reminder_rules(s, now=clock.now())
        rule_id = int((await s.execute(select(ReminderRule.id))).scalars().first() or 0)
        user_ids: dict[str, int] = {}
        for username, display, days in (
            ("alice", "Алиса Иванова", 1),
            ("bob", "Боб Петров", 1),
            ("carol", "Кэрол Смит", 5),
        ):
            user = await users.create_user(
                s,
                actor="cli",
                username=username,
                display_name=display,
                plan_id=plan.id,
                secret=SECRETS[username],
                email=f"{username}@example.com",
                expires_on=today + timedelta(days=days),
                clock=clock,
            )
            user_ids[username] = user.id
    return World(plan_id=plan.id, rule_id=rule_id, user_ids=user_ids)


@pytest_asyncio.fixture
async def world(web_env: WebEnv) -> World:
    return await make_world(web_env)


async def audit_rows(env: WebEnv, prefix: str) -> list[AuditLog]:
    async with read_session(env.sm) as s:
        rows = (
            await s.execute(
                select(AuditLog).where(AuditLog.action.like(f"{prefix}%")).order_by(AuditLog.id)
            )
        ).scalars()
        return list(rows)


async def db_template(env: WebEnv, key: str, channel: str) -> NotificationTemplate | None:
    async with read_session(env.sm) as s:
        return await s.get(NotificationTemplate, (key, channel))


async def db_rules(env: WebEnv) -> list[ReminderRule]:
    async with read_session(env.sm) as s:
        return list((await s.execute(select(ReminderRule).order_by(ReminderRule.id))).scalars())


async def db_notifications(env: WebEnv) -> list[Notification]:
    async with read_session(env.sm) as s:
        return list((await s.execute(select(Notification).order_by(Notification.id))).scalars())


def page_text(page: str) -> str:
    return re.sub(r"\s+", " ", html.unescape(text_of(page)))
