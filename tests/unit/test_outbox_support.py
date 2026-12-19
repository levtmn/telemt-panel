"""Helpers shared by the ``test_outbox_*`` modules, plus tests of the helpers themselves.

It lives under the ``tests/unit/test_outbox*.py`` glob this package owns but only holds factories:
a scriptable in-memory channel, row builders that write notifications/alerts/users in any state,
and the fixed "now" of the outbox tests.
"""

from __future__ import annotations

import asyncio
import itertools
from collections import deque
from collections.abc import Iterable
from datetime import datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from mtpanel.channels import OutgoingMessage
from mtpanel.db.engine import in_write_tx
from mtpanel.db.models import Alert, Notification, User
from mtpanel.domain.outbox import AdminRecipients
from mtpanel.timeutil import MSK, FakeClock

#: 2026-10-07 09:00 Moscow time: the "now" of every outbox test.
T0 = int(datetime(2026, 10, 7, 9, 0, tzinfo=MSK).timestamp())

#: A syntactically valid but obviously fake Telegram bot token (35-character secret part).
FAKE_TOKEN = "123456789:AAFakeTokenForTests_0123456789abcde"
FAKE_SMTP_PASSWORD = "hunter2-fake-smtp-password"
FAKE_SECRET = "00112233445566778899aabbccddeeff"
FAKE_LINK = f"tg://proxy?server=proxy.example.com&port=443&secret=ee{FAKE_SECRET}7777772e6578616d706c652e636f6d"
FAKE_HTTPS_LINK = f"https://t.me/proxy?server=proxy.example.com&port=443&secret=ee{FAKE_SECRET}"

ADMIN_CHAT = "123456789"
ADMIN_EMAILS = ("admin@example.com", "ops@example.com")
ADMIN = AdminRecipients(telegram_chat_id=ADMIN_CHAT, emails=ADMIN_EMAILS)
ADMIN_TG_ONLY = AdminRecipients(telegram_chat_id=ADMIN_CHAT)
ADMIN_EMAIL_ONLY = AdminRecipients(emails=ADMIN_EMAILS)

assert len(FAKE_TOKEN.split(":", 1)[1]) == 35  # the redaction patterns match it


def make_clock() -> FakeClock:
    return FakeClock(T0)


class FakeChannel:
    """An in-memory channel. ``script`` items are consumed one per call: an exception instance is
    raised, a string is returned as the provider id; once the script is empty it returns
    ``"<prefix><n>"`` ids forever.
    """

    def __init__(
        self,
        script: Iterable[str | BaseException | None] = (),
        *,
        prefix: str = "",
        clock: FakeClock | None = None,
        tick_s: int = 0,
    ) -> None:
        self.script: deque[str | BaseException | None] = deque(script)
        self.sent: list[OutgoingMessage] = []
        self.in_write_tx_during_send: list[bool] = []
        self._counter = itertools.count(1)
        self._prefix = prefix
        self._clock = clock
        self._tick_s = tick_s

    async def send(self, message: OutgoingMessage) -> str | None:
        self.sent.append(message)
        self.in_write_tx_during_send.append(in_write_tx())
        if self._clock is not None and self._tick_s:
            self._clock.advance(self._tick_s)
        if self.script:
            item = self.script.popleft()
            if isinstance(item, BaseException):
                raise item
            return item
        return f"{self._prefix}{next(self._counter)}"


class HangingChannel:
    """A channel that never answers (until cancelled)."""

    def __init__(self) -> None:
        self.calls = 0

    async def send(self, message: OutgoingMessage) -> str | None:
        self.calls += 1
        await asyncio.Event().wait()
        return None  # pragma: no cover


_dedup_counter = itertools.count(1)


async def add_row(
    session: AsyncSession,
    *,
    channel: str = "tg_admin",
    status: str = "pending",
    dedup: str | None = None,
    template_key: str = "admin.alert_fired",
    priority: int = 5,
    not_before: int = T0,
    next_attempt_at: int | None = None,
    claimed_at: int | None = None,
    attempts: int = 0,
    user_id: int | None = None,
    alert_id: int | None = None,
    ref_expires_at: int | None = None,
    recipient: str | None = None,
    subject: str | None = None,
    body: str = "тело сообщения",
    context: str = "{}",
    include_links: bool = False,
    fallback_for: int | None = None,
    reply_to: str | None = None,
    last_error: str | None = None,
    created_at: int = T0,
) -> Notification:
    """Insert a notification row in an arbitrary state (bypasses enqueue)."""
    if recipient is None:
        recipient = ADMIN_CHAT if channel.startswith("tg_") else "admin@example.com"
    row = Notification(
        channel=channel,
        recipient=recipient,
        user_id=user_id,
        alert_id=alert_id,
        template_key=template_key,
        context_json=context,
        include_links=include_links,
        ref_expires_at=ref_expires_at,
        subject=subject,
        body=body,
        dedup_key=dedup if dedup is not None else f"test:{next(_dedup_counter)}",
        status=status,
        priority=priority,
        not_before=not_before,
        attempts=attempts,
        next_attempt_at=next_attempt_at,
        claimed_at=claimed_at,
        last_error=last_error,
        reply_to_msg_id=reply_to,
        fallback_for=fallback_for,
        created_at=created_at,
    )
    session.add(row)
    await session.flush()
    return row


async def add_alert(
    session: AsyncSession,
    *,
    rule: str = "node_api_down",
    subject_key: str = "node:3",
    severity: str = "critical",
    state: str = "firing",
    title: str = "Узел de-1: API не отвечает",
    details_json: str | None = None,
    first_at: int = T0 - 600,
    fired_at: int | None = T0 - 300,
    resolved_at: int | None = None,
    acked_at: int | None = None,
    muted_until: int | None = None,
    tg_message_id: str | None = None,
    transitions: int = 0,
) -> Alert:
    alert = Alert(
        rule=rule,
        subject_key=subject_key,
        severity=severity,
        state=state,
        title=title,
        details_json=details_json,
        first_at=first_at,
        last_at=first_at,
        fired_at=fired_at,
        resolved_at=resolved_at,
        acked_at=acked_at,
        muted_until=muted_until,
        tg_message_id=tg_message_id,
        transitions=transitions,
    )
    session.add(alert)
    await session.flush()
    return alert


async def add_user(
    session: AsyncSession,
    username: str = "ivan",
    *,
    display_name: str | None = None,
    status: str = "active",
    expires_at: int | None = None,
    is_system: bool = False,
    plan_id: int | None = None,
) -> User:
    user = User(
        username=username,
        display_name=display_name if display_name is not None else username.title(),
        status=status,
        secret=FAKE_SECRET,
        expires_at=expires_at,
        is_system=is_system,
        plan_id=plan_id,
        created_at=T0,
        updated_at=T0,
    )
    session.add(user)
    await session.flush()
    return user


async def fetch(session: AsyncSession, notification_id: int) -> Notification:
    row = await session.get(Notification, notification_id, populate_existing=True)
    assert row is not None
    return row


async def all_rows(session: AsyncSession) -> list[Notification]:
    result = await session.execute(
        select(Notification).order_by(Notification.id).execution_options(populate_existing=True)
    )
    return list(result.scalars())


def row_text(row: Notification) -> str:
    """Every text column of a row joined, for "no secret anywhere" scans."""
    parts: list[Any] = [
        row.recipient,
        row.template_key,
        row.context_json,
        row.subject,
        row.body,
        row.dedup_key,
        row.last_error,
        row.provider_msg_id,
        row.reply_to_msg_id,
    ]
    return "\n".join(str(p) for p in parts if p is not None)


# --- tests of the helpers ------------------------------------------------------------------


async def test_fake_channel_script_then_counter() -> None:
    channel = FakeChannel(["a", RuntimeError("boom"), None], prefix="m")
    msg = OutgoingMessage(recipient="1", body="x")
    assert await channel.send(msg) == "a"
    try:
        await channel.send(msg)
    except RuntimeError:
        pass
    else:  # pragma: no cover
        raise AssertionError("expected the scripted error")
    assert await channel.send(msg) is None
    assert await channel.send(msg) == "m1"
    assert await channel.send(msg) == "m2"
    assert len(channel.sent) == 5


def test_fake_secret_shapes_are_redactable() -> None:
    assert len(FAKE_SECRET) == 32
    assert FAKE_TOKEN.startswith("123456789:")
