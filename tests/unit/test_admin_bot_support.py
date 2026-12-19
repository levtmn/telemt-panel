"""Shared builders and fakes for the admin bot tests (and the tests of the fakes)."""

from __future__ import annotations

import json
from typing import Any

from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from mtpanel.bot.core import AdminBotCore
from mtpanel.bot.types import BotReply, Button, TelegramApiError
from mtpanel.db.engine import read_session, write_tx
from mtpanel.db.models import Alert, AuditLog, Node, Setting
from mtpanel.timeutil import FakeClock

ADMIN = 1001
ADMIN2 = 1002
STRANGER = 2002
SECRET = "00112233445566778899aabbccddeeff"
EMAIL = "victim.person@example.org"
NOTE = "private-note-xyz"
TOKEN = "123456789:AAEhBOweik6ad9r_QXMENQjcrGbqCr4K-Rg"


def message(
    text: str | None = "/help",
    *,
    user: Any = ADMIN,
    chat_type: str = "private",
    chat_id: Any = None,
    is_bot: bool = False,
    update_id: int = 1,
    key: str = "message",
) -> dict[str, Any]:
    """A ``getUpdates`` item with a message (``key`` can be ``edited_message``/``channel_post``)."""
    body: dict[str, Any] = {
        "message_id": 10,
        "date": 1,
        "chat": {"id": user if chat_id is None else chat_id, "type": chat_type},
        "from": {"id": user, "is_bot": is_bot, "first_name": "x"},
    }
    if text is not None:
        body["text"] = text
    return {"update_id": update_id, key: body}


def callback(
    data: Any,
    *,
    user: Any = ADMIN,
    chat_type: str = "private",
    chat_id: Any = None,
    message_id: Any = 77,
    cq_id: str = "cq-1",
    update_id: int = 1,
) -> dict[str, Any]:
    msg: dict[str, Any] = {
        "message_id": message_id,
        "date": 1,
        "chat": {"id": user if chat_id is None else chat_id, "type": chat_type},
    }
    return {
        "update_id": update_id,
        "callback_query": {
            "id": cq_id,
            "from": {"id": user, "is_bot": False, "first_name": "x"},
            "message": msg,
            "chat_instance": "ci",
            "data": data,
        },
    }


async def add_alert(
    sm: async_sessionmaker[AsyncSession],
    *,
    rule: str = "node_api_down",
    subject: str = "node:1",
    severity: str = "critical",
    state: str = "firing",
    title: str = "Узел «fra-1»: API telemt не отвечает",
    first_at: int = 1_790_000_000,
    acked_at: int | None = None,
    muted_until: int | None = None,
    details: str | None = None,
) -> int:
    async with write_tx(sm) as session:
        row = Alert(
            rule=rule,
            subject_key=subject,
            severity=severity,
            state=state,
            title=title,
            details_json=details,
            first_at=first_at,
            last_at=first_at,
            fired_at=first_at if state == "firing" else None,
            resolved_at=first_at + 5 if state == "resolved" else None,
            acked_at=acked_at,
            muted_until=muted_until,
        )
        session.add(row)
        await session.flush()
        return row.id


async def get_alert(sm: async_sessionmaker[AsyncSession], alert_id: int) -> Alert:
    async with read_session(sm) as session:
        row = await session.get(Alert, alert_id)
        assert row is not None
        return row


async def audit_actions(sm: async_sessionmaker[AsyncSession]) -> list[tuple[str, str]]:
    async with read_session(sm) as session:
        rows = await session.execute(select(AuditLog.actor, AuditLog.action).order_by(AuditLog.id))
        return [(a, b) for a, b in rows.all()]


async def set_setting(
    sm: async_sessionmaker[AsyncSession], key: str, value: Any, *, now: int
) -> None:
    async with write_tx(sm) as session:
        await session.merge(
            Setting(key=key, value_json=json.dumps(value), value_enc=None, updated_at=now)
        )


async def set_node(
    sm: async_sessionmaker[AsyncSession],
    node_id: int,
    **values: Any,
) -> None:
    async with write_tx(sm) as session:
        await session.execute(update(Node).where(Node.id == node_id).values(**values))


def texts(replies: list[BotReply]) -> list[str]:
    return [r.text for r in replies]


def make_core(
    sm: async_sessionmaker[AsyncSession],
    clock: FakeClock,
    admins: Any = (ADMIN,),
    **kwargs: Any,
) -> AdminBotCore:
    return AdminBotCore(sm, clock, lambda: tuple(admins), **kwargs)


class FakeApi:
    """A scripted :class:`~mtpanel.bot.types.TelegramApi`; never touches a network.

    ``script`` holds, per ``get_updates`` call, either a list of updates or an exception to
    raise. When the script is used up, empty batches are returned.
    """

    def __init__(self, script: list[Any] | None = None) -> None:
        self.script = list(script or [])
        self.get_calls: list[tuple[int | None, int]] = []
        self.sent: list[tuple[int, str, tuple[tuple[Button, ...], ...]]] = []
        #: ``reply_keyboard`` of every ``send_message`` (``None`` when not given).
        self.keyboards: list[tuple[tuple[str, ...], ...] | None] = []
        self.edited: list[tuple[int, int, str, tuple[tuple[Button, ...], ...]]] = []
        self.answers: list[tuple[str, str]] = []
        self.closed = False
        self.fail_edit: Exception | None = None
        self.fail_send: Exception | None = None
        self.order: list[str] = []
        #: What ``getMe`` answers (a username, ``None`` for "none", or an exception to raise).
        self.username: str | Exception | None = "panel_test_bot"
        self.me_calls = 0

    async def get_me(self) -> str | None:
        self.me_calls += 1
        if isinstance(self.username, Exception):
            raise self.username
        return self.username

    async def get_updates(self, offset: int | None, poll_timeout_s: int) -> list[dict[str, Any]]:
        self.get_calls.append((offset, poll_timeout_s))
        item = self.script.pop(0) if self.script else []
        if isinstance(item, Exception):
            raise item
        return list(item)

    async def send_message(
        self,
        chat_id: int,
        text: str,
        buttons: tuple[tuple[Button, ...], ...],
        *,
        reply_keyboard: tuple[tuple[str, ...], ...] | None = None,
    ) -> None:
        self.order.append("send")
        if self.fail_send is not None:
            raise self.fail_send
        self.sent.append((chat_id, text, buttons))
        self.keyboards.append(reply_keyboard)

    async def edit_message(
        self, chat_id: int, message_id: int, text: str, buttons: tuple[tuple[Button, ...], ...]
    ) -> None:
        self.order.append("edit")
        if self.fail_edit is not None:
            raise self.fail_edit
        self.edited.append((chat_id, message_id, text, buttons))

    async def answer_callback(self, callback_query_id: str, text: str) -> None:
        self.order.append("answer")
        self.answers.append((callback_query_id, text))

    async def close(self) -> None:
        self.closed = True


def api_error(status: int = 500) -> TelegramApiError:
    return TelegramApiError(status)
