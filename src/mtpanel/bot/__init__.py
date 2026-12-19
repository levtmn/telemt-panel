"""The admin Telegram bot (design 11.6): an aiogram-independent core plus a thin transport."""

from __future__ import annotations

from mtpanel.bot.core import AdminBotCore
from mtpanel.bot.poller import BotPoller, PollResult
from mtpanel.bot.types import (
    BotReply,
    Button,
    TelegramApi,
    TelegramApiError,
    TelegramAuthError,
    TelegramNetworkError,
    TelegramRateLimited,
)

__all__ = [
    "AdminBotCore",
    "BotPoller",
    "BotReply",
    "Button",
    "PollResult",
    "TelegramApi",
    "TelegramApiError",
    "TelegramAuthError",
    "TelegramNetworkError",
    "TelegramRateLimited",
]
