"""T13: the bot's username (getMe), the ``bot_link`` variable and ``mtpanel notify status``."""

from __future__ import annotations

import json
import logging
from typing import Any

import pytest
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from mtpanel.bot.types import TelegramApiError, TelegramAuthError, TelegramNetworkError
from mtpanel.cli_cmds.notify import _Keys, _Row, render_status
from mtpanel.crypto import SecretBox
from mtpanel.db.engine import read_session, write_tx
from mtpanel.db.models import Setting
from mtpanel.domain import bot_identity as bi
from mtpanel.domain import user_notices as un
from mtpanel.timeutil import FakeClock
from mtpanel.worker.admin_bot import RECHECK_S, AdminBotLoop
from mtpanel.worker.notify import BOT_TOKEN_KEY
from tests.unit.test_admin_bot_loop import TOKEN2, store_token
from tests.unit.test_admin_bot_support import ADMIN, TOKEN, FakeApi
from tests.unit.test_domain_support import make_box, make_clock

SM = async_sessionmaker[AsyncSession]


@pytest.fixture
def clock() -> FakeClock:
    return make_clock()


@pytest.fixture
def box() -> SecretBox:
    return make_box()


# --- the username rules (pure) -----------------------------------------------------------------


@pytest.mark.parametrize(
    "name",
    [
        "panel_bot",
        "PanelBot",
        "abot",
        "a_bot",
        "Abcd_BOT",
        "x" * 29 + "bot",
        "ab1_bot",
        "my_proxy_Bot",
    ],
)
def test_valid_usernames_are_accepted(name: str) -> None:
    assert bi.valid_bot_username(name) == name
    assert bi.bot_link_for(name) == f"https://t.me/{name}"


@pytest.mark.parametrize(
    "name",
    [
        None,
        42,
        "",
        "bot",  # too short: letter + at least 3 more
        "@panel_bot",
        " panel_bot",
        "panel_bot ",
        "panel bot",
        "1panel_bot",
        "_panel_bot",
        "panel_user",  # does not end with bot
        "panel_botx",
        "x" * 31 + "bot",  # 34 characters
        "panel-bot",
        "панель_bot",
        "panel_bot\n",
        "panel_bot/../x",
        "panel_bot?x=1",
        "https://evil.example/bot",
        "panel_bot‮",
    ],
)
def test_invalid_usernames_are_refused(name: Any) -> None:
    assert bi.valid_bot_username(name) is None
    assert bi.bot_link_for(name) == ""


# --- storing -----------------------------------------------------------------------------------


async def test_store_load_and_clear(session: AsyncSession) -> None:
    assert await bi.load_bot_username(session) is None
    assert await bi.load_bot_link(session) == ""
    assert await bi.store_bot_username(session, "panel_bot", now=10) is True
    assert await bi.load_bot_username(session) == "panel_bot"
    assert await bi.load_bot_link(session) == "https://t.me/panel_bot"
    row = await session.get(Setting, bi.BOT_USERNAME_KEY)
    assert row is not None
    assert row.value_enc is None
    assert json.loads(row.value_json or "") == "panel_bot"
    assert await bi.clear_bot_username(session) is True
    assert await bi.clear_bot_username(session) is False
    assert await bi.load_bot_link(session) == ""


async def test_an_invalid_username_is_never_stored(session: AsyncSession) -> None:
    await bi.store_bot_username(session, "panel_bot", now=10)
    assert await bi.store_bot_username(session, "evil_user", now=11) is False
    assert await bi.load_bot_username(session) == "panel_bot"


@pytest.mark.parametrize(
    "raw", ["not json", "42", '["panel_bot"]', '"evil"', "null", '"@panel_bot"']
)
async def test_a_hand_edited_value_reads_as_unknown(session: AsyncSession, raw: str) -> None:
    session.add(Setting(key=bi.BOT_USERNAME_KEY, value_json=raw, updated_at=1))
    await session.flush()
    assert await bi.load_bot_username(session) is None
    assert await bi.load_bot_link(session) == ""


# --- the template context ----------------------------------------------------------------------


def test_bot_link_in_the_user_context() -> None:
    base: dict[str, Any] = {
        "username": "ivan",
        "display_name": None,
        "expires_at": None,
        "now": 0,
    }
    assert un.user_context(**base)["bot_link"] == ""
    ctx = un.user_context(**base, bot_link="https://t.me/panel_bot")
    assert ctx["bot_link"] == "https://t.me/panel_bot"
    assert ctx["links"] == []


# --- the worker loop: getMe on build, refresh on token change ----------------------------------


class Factory:
    def __init__(self, *usernames: str | Exception | None) -> None:
        self.usernames = list(usernames)
        self.apis: list[FakeApi] = []

    def __call__(self, token: str) -> FakeApi:
        api = FakeApi([])
        if self.usernames:
            api.username = self.usernames.pop(0)
        self.apis.append(api)
        return api


def make_loop(sm: SM, clock: FakeClock, box: SecretBox, factory: Any) -> AdminBotLoop:
    return AdminBotLoop(sm, clock, lambda: [ADMIN], secret_box=box, api_factory=factory)


async def stored_link(sm: SM) -> str:
    async with read_session(sm) as session:
        return await bi.load_bot_link(session)


async def test_get_me_username_is_stored_once(
    sessionmaker: SM, clock: FakeClock, box: SecretBox
) -> None:
    await store_token(sessionmaker, box, TOKEN)
    factory = Factory("panel_bot")
    loop = make_loop(sessionmaker, clock, box, factory)
    await loop.step()
    assert await stored_link(sessionmaker) == "https://t.me/panel_bot"
    for _ in range(3):
        clock.advance(RECHECK_S + 1)
        await loop.step()
    assert factory.apis[0].me_calls == 1  # once per transport, not per step
    assert len(factory.apis) == 1


async def test_an_invalid_username_from_telegram_is_refused_and_clears_the_old_one(
    sessionmaker: SM, clock: FakeClock, box: SecretBox, caplog: pytest.LogCaptureFixture
) -> None:
    async with write_tx(sessionmaker) as session:
        await bi.store_bot_username(session, "old_bot", now=1)
    await store_token(sessionmaker, box, TOKEN)
    loop = make_loop(sessionmaker, clock, box, Factory("evil_user"))
    with caplog.at_level(logging.DEBUG):
        await loop.step()
    assert await stored_link(sessionmaker) == ""
    assert "evil_user" not in caplog.text


async def test_getme_without_username_stores_nothing(
    sessionmaker: SM, clock: FakeClock, box: SecretBox
) -> None:
    await store_token(sessionmaker, box, TOKEN)
    loop = make_loop(sessionmaker, clock, box, Factory(None))
    await loop.step()
    assert await stored_link(sessionmaker) == ""


async def test_token_change_refreshes_the_username(
    sessionmaker: SM, clock: FakeClock, box: SecretBox
) -> None:
    await store_token(sessionmaker, box, TOKEN)
    factory = Factory("first_bot", "second_bot")
    loop = make_loop(sessionmaker, clock, box, factory)
    await loop.step()
    assert await stored_link(sessionmaker) == "https://t.me/first_bot"
    await store_token(sessionmaker, box, TOKEN2)
    clock.advance(RECHECK_S + 1)
    await loop.step()
    assert len(factory.apis) == 2
    assert await stored_link(sessionmaker) == "https://t.me/second_bot"


async def test_removing_the_token_clears_the_username(
    sessionmaker: SM, clock: FakeClock, box: SecretBox
) -> None:
    await store_token(sessionmaker, box, TOKEN)
    loop = make_loop(sessionmaker, clock, box, Factory("first_bot"))
    await loop.step()
    assert await stored_link(sessionmaker) == "https://t.me/first_bot"
    async with write_tx(sessionmaker) as session:
        row = await session.get(Setting, BOT_TOKEN_KEY)
        assert row is not None
        await session.delete(row)
    clock.advance(RECHECK_S + 1)
    await loop.step()
    assert await stored_link(sessionmaker) == ""


async def test_a_network_failure_keeps_the_old_value_and_is_retried(
    sessionmaker: SM, clock: FakeClock, box: SecretBox, caplog: pytest.LogCaptureFixture
) -> None:
    async with write_tx(sessionmaker) as session:
        await bi.store_bot_username(session, "old_bot", now=1)
    await store_token(sessionmaker, box, TOKEN)
    factory = Factory(TelegramNetworkError(None))
    loop = make_loop(sessionmaker, clock, box, factory)
    with caplog.at_level(logging.DEBUG):
        await loop.step()
        assert await stored_link(sessionmaker) == "https://t.me/old_bot"
        await loop.step()  # too early: no second call
        assert factory.apis[0].me_calls == 1
        factory.apis[0].username = "new_bot"
        clock.advance(RECHECK_S + 1)
        await loop.step()
    assert factory.apis[0].me_calls == 2
    assert await stored_link(sessionmaker) == "https://t.me/new_bot"
    assert TOKEN not in caplog.text
    assert TOKEN.split(":", 1)[1] not in caplog.text


async def test_a_refused_get_me_clears_the_username(
    sessionmaker: SM, clock: FakeClock, box: SecretBox
) -> None:
    async with write_tx(sessionmaker) as session:
        await bi.store_bot_username(session, "old_bot", now=1)
    await store_token(sessionmaker, box, TOKEN)
    loop = make_loop(sessionmaker, clock, box, Factory(TelegramAuthError(401)))
    await loop.step()
    assert await stored_link(sessionmaker) == ""


async def test_a_generic_api_error_is_survivable(
    sessionmaker: SM, clock: FakeClock, box: SecretBox
) -> None:
    await store_token(sessionmaker, box, TOKEN)
    loop = make_loop(sessionmaker, clock, box, Factory(TelegramApiError(500)))
    assert await loop.step() is True
    assert await stored_link(sessionmaker) == ""


# --- mtpanel notify status ---------------------------------------------------------------------


def bot_link_line(rows: dict[str, _Row]) -> str:
    lines = render_status(None, "x", rows, _Keys())
    (line,) = [ln for ln in lines if "bot link" in ln]
    return line


def test_notify_status_prints_the_bot_link() -> None:
    assert "unknown" in bot_link_line({})
    assert "https://t.me/panel_bot" in bot_link_line(
        {bi.BOT_USERNAME_KEY: _Row(None, '"panel_bot"')}
    )
    assert "invalid" in bot_link_line({bi.BOT_USERNAME_KEY: _Row(None, '"evil_user"')})
    assert "invalid" in bot_link_line({bi.BOT_USERNAME_KEY: _Row(None, "not json")})


async def test_the_channels_state_carries_the_bot_link(session: AsyncSession) -> None:
    from mtpanel.domain import notify_admin

    assert (await notify_admin.channels_state(session)).bot_link == ""
    await bi.store_bot_username(session, "panel_bot", now=1)
    assert (await notify_admin.channels_state(session)).bot_link == "https://t.me/panel_bot"


async def test_read_session_sees_the_committed_value(sessionmaker: SM) -> None:
    async with write_tx(sessionmaker) as session:
        await bi.store_bot_username(session, "panel_bot", now=1)
    assert await stored_link(sessionmaker) == "https://t.me/panel_bot"
