"""The sender with the real Telegram and e-mail channel objects over fake transports.

``run_sender_once`` -> ``TelegramChannel`` (httpx ``MockTransport``) / ``EmailChannel`` (a spy
instead of ``aiosmtplib.send``), a ``FakeClock`` for the schedule and a fake time source for the
rate limiters, so nothing waits and nothing touches the network (design 8.1, 8.4, 11.5).
"""

from __future__ import annotations

import logging
from collections.abc import Callable, Mapping
from typing import Any

import httpx
import pytest
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from mtpanel.channels import Channel, RateLimiter
from mtpanel.channels.email import EmailChannel
from mtpanel.channels.telegram import TelegramChannel
from mtpanel.db.engine import read_session, write_tx
from mtpanel.db.models import Notification
from mtpanel.domain.outbox import FALLBACK_NOTE, AlertSink, run_sender_once
from mtpanel.timeutil import FakeClock
from tests.unit.test_channels_core import FakeTime
from tests.unit.test_channels_email import SpySend
from tests.unit.test_channels_email import settings as smtp_settings
from tests.unit.test_outbox_support import (
    ADMIN,
    ADMIN_CHAT,
    ADMIN_EMAILS,
    FAKE_SECRET,
    FAKE_SMTP_PASSWORD,
    FAKE_TOKEN,
    T0,
    add_alert,
    all_rows,
    make_clock,
)

OK = {"ok": True, "result": {"message_id": 900, "chat": {"id": int(ADMIN_CHAT)}}}


class Telegram:
    """A scripted Bot API: each request pops the next answer (a status or an exception)."""

    def __init__(self, answers: list[int | Exception]) -> None:
        self.answers = answers
        self.requests: list[httpx.Request] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        answer = self.answers.pop(0) if self.answers else 200
        if isinstance(answer, Exception):
            raise answer
        if answer == 200:
            return httpx.Response(200, json=OK)
        if answer == 429:
            return httpx.Response(
                429, json={"ok": False, "parameters": {"retry_after": 30}, "description": "slow"}
            )
        return httpx.Response(answer, json={"ok": False, "description": "bad"})


def channels(
    bot: Telegram, mail: SpySend, clock: FakeClock
) -> tuple[Mapping[str, Channel], Callable[[], None]]:
    """Real channel objects; the limiters run on a fake time source that follows ``clock``."""
    fake = FakeTime(0.0)
    tg_client = httpx.AsyncClient(transport=httpx.MockTransport(bot))
    telegram = TelegramChannel(
        FAKE_TOKEN,
        client=tg_client,
        limiter=RateLimiter(20, 1.0, monotonic=fake.monotonic, sleep=fake.sleep),
    )
    email = EmailChannel(
        smtp_settings(user="panel", port=587),
        FAKE_SMTP_PASSWORD,
        limiter=RateLimiter(1, 2.0, monotonic=fake.monotonic, sleep=fake.sleep),
        smtp_send=mail,
    )
    mapping: dict[str, Channel] = {
        "tg_admin": telegram,
        "email_admin": email,
        "tg_user": telegram,
        "email_user": email,
    }

    def tick() -> None:
        fake.t = float(clock.now())

    return mapping, tick


async def fire(sm: async_sessionmaker[AsyncSession], clock: FakeClock) -> int:
    async with write_tx(sm) as session:
        alert = await add_alert(session)
        await AlertSink(session, ADMIN, clock).enqueue("fire", alert)
        return alert.id


async def cycle(
    sm: async_sessionmaker[AsyncSession],
    mapping: Mapping[str, Channel],
    tick: Callable[[], None],
    clock: FakeClock,
    at: int,
) -> Any:
    clock.set(T0 + at)
    tick()
    return await run_sender_once(sm, mapping, clock, recipients=ADMIN)


async def rows(sm: async_sessionmaker[AsyncSession]) -> list[Notification]:
    async with read_session(sm) as session:
        return await all_rows(session)


async def test_a_healthy_telegram_delivers_the_alert_with_the_bot_api(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    clock = make_clock()
    bot, mail = Telegram([]), SpySend()
    mapping, tick = channels(bot, mail, clock)
    alert_id = await fire(sessionmaker, clock)
    report = await cycle(sessionmaker, mapping, tick, clock, 0)
    assert (report.claimed, report.sent) == (1, 1)
    (request,) = bot.requests
    assert str(request.url) == f"https://api.telegram.org/bot{FAKE_TOKEN}/sendMessage"
    import json

    payload = json.loads(request.content)
    assert payload["chat_id"] == int(ADMIN_CHAT)
    assert payload["text"].startswith("[!!] КРИТИЧНО: Узел de-1: API не отвечает")
    assert "parse_mode" not in payload
    assert mail.calls == []
    (row,) = await rows(sessionmaker)
    assert (row.status, row.provider_msg_id, row.attempts) == ("sent", "900", 1)
    assert row.dedup_key == f"alert:{alert_id}:fire"


async def test_three_failed_telegram_attempts_end_in_one_email_through_the_real_channel(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    clock = make_clock()
    bot, mail = Telegram([502, 502, 502]), SpySend()
    mapping, tick = channels(bot, mail, clock)
    await fire(sessionmaker, clock)
    for at in (0, 60, 60 + 300):  # the retry schedule: 1 minute, then 5 minutes
        await cycle(sessionmaker, mapping, tick, clock, at)
    original, copy = await rows(sessionmaker)
    assert (original.status, original.attempts) == ("pending", 3)
    assert original.next_attempt_at == T0 + 360 + 900  # the third delay is 15 minutes
    assert (copy.channel, copy.dedup_key, copy.fallback_for) == (
        "email_admin",
        f"fb:{original.id}",
        original.id,
    )
    assert copy.body.endswith(FALLBACK_NOTE)

    report = await cycle(sessionmaker, mapping, tick, clock, 361)  # the copy is due at once
    assert (report.claimed, report.sent) == (1, 1)
    (message, kwargs) = mail.calls[0]
    assert kwargs["recipients"] == list(ADMIN_EMAILS)
    assert kwargs["username"] == "panel"
    assert kwargs["password"] == FAKE_SMTP_PASSWORD
    assert kwargs["start_tls"] is True
    assert kwargs["validate_certs"] is True
    assert str(message["Subject"]) == "[!!] Узел de-1: API не отвечает"
    assert FALLBACK_NOTE in message.get_content()

    # Telegram recovers: the original is delivered too (the accepted late duplicate).
    report = await cycle(sessionmaker, mapping, tick, clock, 360 + 900)
    assert report.sent == 1
    original, copy = await rows(sessionmaker)
    assert (original.status, original.attempts, original.provider_msg_id) == ("sent", 4, "900")
    assert copy.status == "sent"
    assert len(bot.requests) == 4
    assert len(mail.calls) == 1


async def test_a_bad_token_falls_back_at_once_and_the_token_never_reaches_the_database(
    sessionmaker: async_sessionmaker[AsyncSession], caplog: pytest.LogCaptureFixture
) -> None:
    clock = make_clock()
    bot, mail = Telegram([401]), SpySend()
    mapping, tick = channels(bot, mail, clock)
    await fire(sessionmaker, clock)
    with caplog.at_level(logging.DEBUG):
        await cycle(sessionmaker, mapping, tick, clock, 0)
        await cycle(sessionmaker, mapping, tick, clock, 1)
    original, copy = await rows(sessionmaker)
    assert (original.status, original.attempts) == ("failed", 1)
    assert original.last_error is not None
    assert "401" in original.last_error
    assert (copy.status, len(mail.calls)) == ("sent", 1)
    # An admin message that fails does not raise an admin.notify_failed about itself.
    assert [r.template_key for r in await rows(sessionmaker)] == ["admin.alert_fired"] * 2
    everything = "\n".join(
        str(value)
        for r in await rows(sessionmaker)
        for value in (r.context_json, r.subject, r.body, r.last_error, r.recipient)
    )
    for text in (everything, caplog.text):
        assert FAKE_TOKEN not in text
        assert FAKE_TOKEN.split(":")[1] not in text
        assert FAKE_SMTP_PASSWORD not in text
        assert FAKE_SECRET not in text


async def test_a_transport_error_that_carries_the_url_is_stored_without_the_token(
    sessionmaker: async_sessionmaker[AsyncSession], caplog: pytest.LogCaptureFixture
) -> None:
    clock = make_clock()
    url = f"https://api.telegram.org/bot{FAKE_TOKEN}/sendMessage"
    bot = Telegram([httpx.ConnectError(f"cannot connect to {url}")])
    mapping, tick = channels(bot, SpySend(), clock)
    await fire(sessionmaker, clock)
    with caplog.at_level(logging.DEBUG):
        await cycle(sessionmaker, mapping, tick, clock, 0)
    (row,) = await rows(sessionmaker)
    assert (row.status, row.attempts) == ("pending", 1)
    assert row.last_error == "telegram transport error (ConnectError)"
    assert FAKE_TOKEN not in caplog.text
    assert FAKE_TOKEN.split(":")[1] not in caplog.text


async def test_flood_control_waits_for_retry_after_and_then_delivers(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    clock = make_clock()
    bot = Telegram([429])
    mapping, tick = channels(bot, SpySend(), clock)
    await fire(sessionmaker, clock)
    await cycle(sessionmaker, mapping, tick, clock, 0)
    (row,) = await rows(sessionmaker)
    assert row.next_attempt_at == T0 + 60  # the first schedule step (60 s) is longer than 30 s
    assert (await cycle(sessionmaker, mapping, tick, clock, 59)).claimed == 0
    assert (await cycle(sessionmaker, mapping, tick, clock, 60)).sent == 1


async def test_a_missing_channel_object_falls_back_to_email(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    clock = make_clock()
    mail = SpySend()
    mapping, tick = channels(Telegram([]), mail, clock)
    without_telegram = {k: v for k, v in mapping.items() if not k.startswith("tg_")}
    await fire(sessionmaker, clock)
    await cycle(sessionmaker, without_telegram, tick, clock, 0)
    report = await cycle(sessionmaker, without_telegram, tick, clock, 1)
    assert report.sent == 1
    original, copy = await rows(sessionmaker)
    assert original.status == "failed"
    assert original.last_error == "channel tg_admin is not configured"
    assert copy.status == "sent"
    assert len(mail.calls) == 1
