"""The thin aiogram 3 adapter behind :class:`~mtpanel.bot.types.TelegramApi`.

Only api.telegram.org (aiogram's default server) is contacted; no URL from any message is ever
fetched. Every aiogram / transport failure is converted to a :mod:`mtpanel.bot.types` error with a
fixed message (``raise ... from None``): the library text and request URLs contain the bot token.
"""

from __future__ import annotations

import asyncio
from typing import Any, Final

from aiogram import Bot
from aiogram.exceptions import (
    TelegramAPIError,
    TelegramForbiddenError,
    TelegramRetryAfter,
    TelegramUnauthorizedError,
)
from aiogram.exceptions import (
    TelegramNetworkError as AiogramNetworkError,
)
from aiogram.types import (
    InlineKeyboardButton,
    InlineKeyboardMarkup,
    KeyboardButton,
    ReplyKeyboardMarkup,
)

from mtpanel.bot.types import (
    Button,
    TelegramApiError,
    TelegramAuthError,
    TelegramNetworkError,
    TelegramRateLimited,
)

__all__ = ["ALLOWED_UPDATES", "AiogramApi"]

ALLOWED_UPDATES: Final = ["message", "callback_query"]

#: ``answerCallbackQuery`` text limit.
_MAX_ANSWER_CHARS: Final = 200

_GET_UPDATES_LIMIT: Final = 100


def _markup(buttons: tuple[tuple[Button, ...], ...]) -> InlineKeyboardMarkup | None:
    if not buttons:
        return None
    return InlineKeyboardMarkup(
        inline_keyboard=[
            [InlineKeyboardButton(text=b.text, callback_data=b.data) for b in row]
            for row in buttons
        ]
    )


def _reply_markup(keyboard: tuple[tuple[str, ...], ...]) -> ReplyKeyboardMarkup:
    return ReplyKeyboardMarkup(
        keyboard=[[KeyboardButton(text=label) for label in row] for row in keyboard],
        resize_keyboard=True,
        is_persistent=True,
    )


def _convert(exc: BaseException) -> TelegramApiError:
    """The token-free error for an aiogram / transport exception."""
    if isinstance(exc, TelegramRetryAfter):
        return TelegramRateLimited(int(exc.retry_after))
    if isinstance(exc, TelegramUnauthorizedError):
        return TelegramAuthError(401)
    if isinstance(exc, TelegramForbiddenError):
        return TelegramAuthError(403)
    if isinstance(exc, AiogramNetworkError | asyncio.TimeoutError | OSError):
        return TelegramNetworkError(None)
    if isinstance(exc, TelegramAPIError):
        return TelegramApiError(None)
    return TelegramNetworkError(None)


class AiogramApi:
    """A :class:`~mtpanel.bot.types.TelegramApi` over ``aiogram.Bot``.

    ``bot`` may be injected (tests pass a Bot on a fake session); otherwise one is created from the
    token. ``repr`` never shows the token.
    """

    def __init__(self, token: str, *, bot: Bot | None = None) -> None:
        self._bot: Bot = bot if bot is not None else Bot(token=token)

    def __repr__(self) -> str:
        return "AiogramApi(<token hidden>)"

    async def get_updates(self, offset: int | None, poll_timeout_s: int) -> list[dict[str, Any]]:
        try:
            updates = await self._bot.get_updates(
                offset=offset,
                limit=_GET_UPDATES_LIMIT,
                timeout=poll_timeout_s,
                allowed_updates=ALLOWED_UPDATES,
                request_timeout=poll_timeout_s + 15,
            )
        except Exception as exc:
            raise _convert(exc) from None
        # by_alias: the core reads the wire names ("from", not aiogram's "from_user").
        return [u.model_dump(mode="json", exclude_none=True, by_alias=True) for u in updates]

    async def send_message(
        self,
        chat_id: int,
        text: str,
        buttons: tuple[tuple[Button, ...], ...],
        *,
        reply_keyboard: tuple[tuple[str, ...], ...] | None = None,
    ) -> None:
        markup: InlineKeyboardMarkup | ReplyKeyboardMarkup | None
        markup = _reply_markup(reply_keyboard) if reply_keyboard else _markup(buttons)
        try:
            await self._bot.send_message(chat_id=chat_id, text=text, reply_markup=markup)
        except Exception as exc:
            raise _convert(exc) from None

    async def edit_message(
        self, chat_id: int, message_id: int, text: str, buttons: tuple[tuple[Button, ...], ...]
    ) -> None:
        try:
            await self._bot.edit_message_text(
                chat_id=chat_id, message_id=message_id, text=text, reply_markup=_markup(buttons)
            )
        except Exception as exc:
            raise _convert(exc) from None

    async def answer_callback(self, callback_query_id: str, text: str) -> None:
        try:
            await self._bot.answer_callback_query(
                callback_query_id=callback_query_id, text=text[:_MAX_ANSWER_CHARS] or None
            )
        except Exception as exc:
            raise _convert(exc) from None

    async def get_me(self) -> str | None:
        try:
            me = await self._bot.me()
        except Exception as exc:
            raise _convert(exc) from None
        return me.username

    async def close(self) -> None:
        try:
            await self._bot.session.close()
        except Exception as exc:
            raise _convert(exc) from None
