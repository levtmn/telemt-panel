"""Small pieces of the Telegram work: trial_url, key derivation, the reply keyboard."""

# ruff: noqa: PT018

from __future__ import annotations

import pytest
from aiogram import Bot
from pydantic import ValidationError

from mtpanel.bot.aiogram_api import AiogramApi
from mtpanel.bot.types import Button
from mtpanel.bot.user_side import KEYBOARD
from mtpanel.config import Settings, Telegram
from mtpanel.crypto import CryptoError, SecretBox
from tests.unit.test_admin_bot_support import TOKEN
from tests.unit.test_admin_bot_transport import FakeSession, ok

# --- [telegram] trial_url ----------------------------------------------------------------------


@pytest.mark.parametrize(
    "url", ["https://trial.example.com/new", "https://example.com", "  https://a.example/x?y=1 "]
)
def test_trial_url_accepts_plain_https(url: str) -> None:
    assert Telegram(trial_url=url).trial_url == url.strip()


@pytest.mark.parametrize(
    "url",
    [
        "",
        "   ",
        "http://trial.example.com",
        "trial.example.com/new",
        "javascript:alert(1)",
        "ftp://example.com",
        "https://user:pw@example.com/",
        "https://exa mple.com/",
        "https://example.com/\nX",
        "https://",
        "https://example.com/" + "a" * 200,
    ],
)
def test_trial_url_refuses_everything_else(url: str) -> None:
    with pytest.raises(ValidationError):
        Telegram(trial_url=url)


def test_trial_url_is_optional_and_part_of_settings() -> None:
    assert Settings(env="dev").telegram.trial_url is None
    settings = Settings.model_validate(
        {"env": "dev", "telegram": {"trial_url": "https://t.example.com/new"}}
    )
    assert settings.telegram.trial_url == "https://t.example.com/new"


# --- SecretBox.derive --------------------------------------------------------------------------


def test_derived_keys_are_stable_separate_and_not_the_master_key() -> None:
    key = bytes(range(32))
    box = SecretBox(key)
    first = box.derive("telegram-link-code")
    assert len(first) == 32 and first == box.derive("telegram-link-code")
    assert first != box.derive("something-else")
    assert first != SecretBox(bytes(range(1, 33))).derive("telegram-link-code")
    assert key not in first and first != key
    assert "telegram" not in repr(box) and key.hex() not in repr(box)


@pytest.mark.parametrize("label", ["", None, 5])
def test_derive_needs_a_label(label: object) -> None:
    with pytest.raises(CryptoError):
        SecretBox(bytes(range(32))).derive(label)  # type: ignore[arg-type]


# --- the reply keyboard through the aiogram adapter --------------------------------------------


async def test_the_adapter_sends_a_reply_keyboard() -> None:
    session = FakeSession()
    api = AiogramApi(TOKEN, bot=Bot(token=TOKEN, session=session))
    session.queue.append(ok({"message_id": 1, "date": 1, "chat": {"id": 7, "type": "private"}}))
    await api.send_message(7, "текст", (), reply_keyboard=KEYBOARD)
    method, params = session.requests[0]
    assert method == "sendMessage"
    markup = params["reply_markup"]
    assert [[b["text"] for b in row] for row in markup["keyboard"]] == [["Адреса прокси", "Статус"]]
    assert markup["resize_keyboard"] is True


async def test_without_a_keyboard_the_inline_buttons_are_used() -> None:
    session = FakeSession()
    api = AiogramApi(TOKEN, bot=Bot(token=TOKEN, session=session))
    for _ in range(2):
        session.queue.append(ok({"message_id": 1, "date": 1, "chat": {"id": 7, "type": "private"}}))
    await api.send_message(7, "текст", ((Button("OK", "ack:1"),),))
    await api.send_message(7, "текст", ())
    inline, plain = session.requests[0][1], session.requests[1][1]
    assert inline["reply_markup"]["inline_keyboard"][0][0]["callback_data"] == "ack:1"
    assert "reply_markup" not in plain
