"""Fixtures and helpers of the Notifications screen tests.

``ui`` is a logged-in browser-like client on an app with the production settings shape and a
``FakeClock``; the app has a Telegram admin chat, an SMTP section and a ``SecretBox`` with a test
key. ``add_notification`` writes outbox rows straight into the database, so a test states exactly
the situation it checks. Tokens and passwords are obviously fake and fixed, so a test can assert
that one does not appear in a page, a log or an audit row.
"""

from __future__ import annotations

import html
import re
from collections.abc import AsyncIterator
from typing import Any

import httpx
import pytest_asyncio
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from mtpanel.config import Settings
from mtpanel.crypto import SecretBox
from mtpanel.db.engine import read_session, write_tx
from mtpanel.db.models import AuditLog, Notification, Setting, User
from mtpanel.db.seed import ensure_system_plans
from mtpanel.domain import plans, users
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

FAKE_TOKEN = "123456789:AAFakeFakeFakeFakeFakeFakeFakeFake_123"
FAKE_TOKEN_2 = "987654321:BBFakeFakeFakeFakeFakeFakeFakeFake_987"
FAKE_PASSWORD = "hunter2-fake-smtp-pw"
FAKE_PASSWORD_2 = "correct horse fake battery"
MASTER_KEY = bytes(range(32))
CHAT_ID = 777000111
ADMIN_EMAIL = "boss@example.com"
USER_SECRET = "00112233445566778899aabbccddeeff"

TG = "tg_admin"
EMAIL = "email_admin"
EMAIL_USER = "email_user"
TG_USER = "tg_user"


def notify_settings() -> Settings:
    return make_settings(
        telegram={"admin_chat_id": CHAT_ID, "admin_user_ids": [CHAT_ID]},
        smtp={
            "host": "smtp.example.com",
            "port": 587,
            "user": "mailer",
            "from_addr": "panel@example.com",
            "from_name": "Панель",
            "reply_to": "support@example.com",
            "admin_to": [ADMIN_EMAIL],
        },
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


@pytest_asyncio.fixture
async def ui(sessionmaker: async_sessionmaker[AsyncSession]) -> AsyncIterator[Ui]:
    env = await build_env(sessionmaker, notify_settings())
    env.app.state.secret_box = SecretBox(MASTER_KEY)
    async with logged_in(env) as client:
        yield Ui(env, client, await session_csrf(client))


@pytest_asyncio.fixture
async def bare_ui(sessionmaker: async_sessionmaker[AsyncSession]) -> AsyncIterator[Ui]:
    """The same, with no Telegram chat, no SMTP and no secret box."""
    env = await build_env(sessionmaker)
    env.app.state.secret_box = SecretBox(MASTER_KEY)
    async with logged_in(env) as client:
        yield Ui(env, client, await session_csrf(client))


# --- seeding ------------------------------------------------------------------------------------


async def add_notification(env: WebEnv, **fields: Any) -> int:
    """Insert an outbox row; the defaults make a pending admin Telegram alert, due now."""
    now = env.clock.now()
    values: dict[str, Any] = {
        "channel": TG,
        "recipient": str(CHAT_ID),
        "template_key": "admin.alert_fired",
        "context_json": "{}",
        "include_links": False,
        "subject": None,
        "body": "Сервер node-1 не отвечает",
        "status": "pending",
        "priority": 3,
        "not_before": now,
        "attempts": 0,
        "created_at": now,
    } | fields
    values.setdefault(
        "dedup_key", f"test:{values['channel']}:{values['status']}:{now}:{id(values)}"
    )
    async with write_tx(env.sm) as s:
        row = Notification(**values)
        s.add(row)
        await s.flush()
        return row.id


async def add_many(env: WebEnv, count: int, **fields: Any) -> list[int]:
    """``count`` rows; the i-th was created ``i`` seconds ago (so the order is known)."""
    now = env.clock.now()
    ids: list[int] = []
    async with write_tx(env.sm) as s:
        for i in range(count):
            row = Notification(
                **(
                    {
                        "channel": TG,
                        "recipient": str(CHAT_ID),
                        "template_key": "admin.alert_fired",
                        "context_json": "{}",
                        "body": f"сообщение {i}",
                        "status": "sent",
                        "sent_at": now - i,
                        "priority": 3,
                        "not_before": now - i,
                        "attempts": 1,
                        "created_at": now - i,
                        "dedup_key": f"bulk:{i}",
                    }
                    | fields
                )
            )
            s.add(row)
            await s.flush()
            ids.append(row.id)
    return ids


async def add_user(env: WebEnv, username: str = "alice", display_name: str = "Алиса") -> int:
    async with write_tx(env.sm) as s:
        await ensure_system_plans(s, now=env.clock.now())
        plan = await plans.create_plan(
            s,
            actor="cli",
            code=f"p-{username}",
            name="Месяц",
            kind="paid",
            devices=2,
            period_unit="month",
            period_count=1,
            price_minor=30000,
            clock=env.clock,
        )
        user = await users.create_user(
            s,
            actor="cli",
            username=username,
            display_name=display_name,
            plan_id=plan.id,
            expires_on=today_msk(env.clock),
            secret=USER_SECRET,
            clock=env.clock,
        )
        return user.id


async def row_of(env: WebEnv, notification_id: int) -> Notification:
    async with read_session(env.sm) as s:
        row = await s.get(Notification, notification_id)
        assert row is not None
        s.expunge(row)
        return row


async def all_rows(env: WebEnv) -> list[Notification]:
    async with read_session(env.sm) as s:
        return list((await s.execute(select(Notification).order_by(Notification.id))).scalars())


async def audit_rows(env: WebEnv, action: str | None = None) -> list[AuditLog]:
    async with read_session(env.sm) as s:
        stmt = select(AuditLog).order_by(AuditLog.id)
        if action is not None:
            stmt = stmt.where(AuditLog.action == action)
        return list((await s.execute(stmt)).scalars())


async def audit_count(env: WebEnv) -> int:
    async with read_session(env.sm) as s:
        return int((await s.execute(select(func.count()).select_from(AuditLog))).scalar_one())


async def setting_row(env: WebEnv, key: str) -> Setting | None:
    async with read_session(env.sm) as s:
        row = await s.get(Setting, key)
        if row is not None:
            s.expunge(row)
        return row


async def user_row(env: WebEnv, user_id: int) -> User:
    async with read_session(env.sm) as s:
        row = await s.get(User, user_id)
        assert row is not None
        s.expunge(row)
        return row


# --- tiny HTML helpers --------------------------------------------------------------------------


def text_of(page: str) -> str:
    """Visible text of a page: tags removed, entities decoded, whitespace collapsed."""
    stripped = re.sub(r"<(script|style)\b.*?</\1>", " ", page, flags=re.DOTALL)
    stripped = re.sub(r"<[^>]+>", " ", stripped)
    return re.sub(r"\s+", " ", html.unescape(stripped).replace("\xa0", " ")).strip()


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


def forms_of(page: str) -> list[str]:
    """The ``action`` of every POST form in the page's ``<main>`` (the sidebar is left out)."""
    area = main_of(page)
    return [
        html.unescape(m.group(1))
        for m in re.finditer(r'<form[^>]*method="post"[^>]*action="([^"]+)"', area)
    ]


def row_ids(page: str) -> list[int]:
    """The ids of the journal rows on a page, in order."""
    return [int(n) for n in re.findall(r'<tr id="n-(\d+)"', page)]
