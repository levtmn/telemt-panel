"""The admin bot end to end: worker loop -> poller -> core -> DB, with no network.

Acceptance (design 14, M4): the bot ignores a non-admin in a group and in a private chat; an admin
acknowledges and mutes alerts with the audit trail; the bot token never reaches a log line.
"""

# ruff: noqa: PT018

from __future__ import annotations

import logging
from typing import Any

import pytest
from aiogram import Bot
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from mtpanel.bot.aiogram_api import AiogramApi
from mtpanel.crypto import SecretBox
from mtpanel.domain.bot_identity import load_bot_username
from mtpanel.timeutil import FakeClock
from mtpanel.worker.admin_bot import AdminBotLoop
from tests.unit.test_admin_bot_loop import Factory, store_token
from tests.unit.test_admin_bot_support import (
    ADMIN,
    STRANGER,
    TOKEN,
    add_alert,
    audit_actions,
    callback,
    get_alert,
    message,
)
from tests.unit.test_admin_bot_transport import FakeSession, ok
from tests.unit.test_domain_support import make_box, make_clock

SM = async_sessionmaker[AsyncSession]


@pytest.fixture
def clock() -> FakeClock:
    return make_clock()


@pytest.fixture
def box() -> SecretBox:
    return make_box()


async def test_admin_flow_with_a_fake_transport(
    sessionmaker: SM, clock: FakeClock, box: SecretBox, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG, logger="mtpanel")
    caplog.set_level(logging.DEBUG, logger="aiogram")
    await store_token(sessionmaker, box, TOKEN)
    alert_id = await add_alert(sessionmaker)
    factory = Factory(
        [
            [message("/alerts", update_id=1)],  # discarded while priming: never replayed
            [
                message("/alerts", user=STRANGER, update_id=2),
                message("/alerts", user=STRANGER, chat_type="group", chat_id=-9, update_id=3),
                message("/alerts", chat_type="supergroup", chat_id=-10, update_id=4),
                message("/alerts", update_id=5),
                callback(f"mute1h:{alert_id}", chat_type="group", chat_id=-9, update_id=6),
                callback(f"mute1h:{alert_id}", update_id=7),
                callback(f"ack:{alert_id}", update_id=8, cq_id="cq-2"),
            ],
        ]
    )
    loop = AdminBotLoop(sessionmaker, clock, lambda: [ADMIN], secret_box=box, api_factory=factory)
    await loop.step()
    await loop.step()
    (api,) = factory.apis
    # replies exist only for the admin's private chat: the /alerts list (header + one card),
    # then answers and edits for the two taps
    assert [chat for chat, _, _ in api.sent] == [ADMIN, ADMIN]
    assert api.answers == [("cq-1", "Заглушено на 1 ч"), ("cq-2", "Подтверждено")]
    assert [e[1] for e in api.edited] == [77, 77]
    row = await get_alert(sessionmaker, alert_id)
    assert row.muted_until == clock.now() + 3600
    assert row.acked_at == clock.now()
    assert await audit_actions(sessionmaker) == [
        (f"tg:{ADMIN}", "alert.mute"),
        (f"tg:{ADMIN}", "alert.ack"),
    ]
    counters = loop.core.counters
    assert (counters["handled"], counters["ignored"], counters["rate_limited"]) == (3, 4, 0)
    assert TOKEN not in caplog.text and TOKEN.split(":")[1] not in caplog.text


async def test_loop_over_the_real_aiogram_adapter_on_a_fake_session(
    sessionmaker: SM, clock: FakeClock, box: SecretBox, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG, logger="mtpanel")
    caplog.set_level(logging.DEBUG, logger="aiogram")
    await store_token(sessionmaker, box, TOKEN)
    session = FakeSession()
    session.queue = [
        ok({"id": 4242, "is_bot": True, "first_name": "Panel", "username": "panel_admin_bot"}),
        ok([]),  # priming
        ok([message("/help", update_id=3), message("/help", user=STRANGER, update_id=4)]),
        ok({"message_id": 5, "date": 1, "chat": {"id": ADMIN, "type": "private"}}),
    ]

    def build(token: str) -> AiogramApi:
        assert token == TOKEN
        return AiogramApi(token, bot=Bot(token=token, session=session))

    loop = AdminBotLoop(sessionmaker, clock, lambda: [ADMIN], secret_box=box, api_factory=build)
    await loop.step()
    await loop.step()
    methods = [m for m, _ in session.requests]
    # getMe once per built transport (to store the username), then priming, one poll, the reply
    assert methods == ["getMe", "getUpdates", "getUpdates", "sendMessage"]
    assert "offset" not in session.requests[2][1]
    assert session.requests[3][1]["chat_id"] == ADMIN
    async with sessionmaker() as db:
        assert await load_bot_username(db) == "panel_admin_bot"
    assert session.queue == []
    assert loop.core.counters["handled"] == 1 and loop.core.counters["ignored"] == 1
    assert TOKEN not in caplog.text


async def test_unconfigured_bot_touches_nothing(
    sessionmaker: SM, clock: FakeClock, box: SecretBox
) -> None:
    factory: Any = Factory()
    loop = AdminBotLoop(sessionmaker, clock, lambda: [], secret_box=box, api_factory=factory)
    for _ in range(3):
        assert await loop.step() is True
    assert factory.apis == []
