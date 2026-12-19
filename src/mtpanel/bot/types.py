"""Plain data types and the transport protocol of the admin bot (design 11.6).

Nothing here imports aiogram: the core and the poller work against :class:`TelegramApi`, and
``aiogram_api`` is the only module that knows the library.

Errors carry **no free text**: a Bot API description or a library message could contain the bot
token (it is part of every request URL), so the adapter turns every failure into one of these
classes with a fixed message and, at most, a numeric status.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Final, Literal, Protocol

__all__ = [
    "MAX_CALLBACK_DATA_BYTES",
    "MAX_MESSAGE_CHARS",
    "BotReply",
    "Button",
    "ReplyKind",
    "TelegramApi",
    "TelegramApiError",
    "TelegramAuthError",
    "TelegramNetworkError",
    "TelegramRateLimited",
]

#: Telegram's limit for ``callback_data``.
MAX_CALLBACK_DATA_BYTES: Final = 64

#: Telegram's limit for the text of one message.
MAX_MESSAGE_CHARS: Final = 4096

ReplyKind = Literal["message", "edit", "answer"]


@dataclass(frozen=True, slots=True)
class Button:
    """One inline keyboard button: a label and its ``callback_data`` (<= 64 bytes)."""

    text: str
    data: str

    def __post_init__(self) -> None:
        if len(self.data.encode("utf-8")) > MAX_CALLBACK_DATA_BYTES:
            raise ValueError("callback_data is longer than 64 bytes")


@dataclass(frozen=True, slots=True)
class BotReply:
    """One thing the transport must do after an update was handled (plain text, no parse mode).

    * ``message``: send ``text`` (with ``buttons``) to ``chat_id``;
    * ``edit``: replace the text and keyboard of message ``message_id`` in ``chat_id``;
    * ``answer``: ``answerCallbackQuery`` for ``callback_query_id`` with ``text`` (may be empty).

    ``keyboard`` (``message`` only) is a reply keyboard: rows of button labels; pressing one sends
    the label as an ordinary text message (the user side of the bot uses it).
    """

    kind: ReplyKind
    text: str = ""
    chat_id: int | None = None
    message_id: int | None = None
    callback_query_id: str | None = None
    buttons: tuple[tuple[Button, ...], ...] = ()
    keyboard: tuple[tuple[str, ...], ...] = ()


class TelegramApiError(Exception):
    """A failed Bot API call. ``status`` is the HTTP / Bot API code when there was one."""

    def __init__(self, status: int | None = None) -> None:
        super().__init__("telegram api error" if status is None else f"telegram api error {status}")
        self.status = status


class TelegramAuthError(TelegramApiError):
    """401 (bad token) or 403 (forbidden): polling must stop for a while."""


class TelegramRateLimited(TelegramApiError):
    """429 with the server's ``retry_after`` seconds."""

    def __init__(self, retry_after: int) -> None:
        super().__init__(429)
        self.retry_after = retry_after


class TelegramNetworkError(TelegramApiError):
    """A timeout, a connection failure or a 5xx: retry with a growing delay."""


class TelegramApi(Protocol):
    """The calls the poller needs. Implementations raise only :class:`TelegramApiError`."""

    async def get_updates(
        self, offset: int | None, poll_timeout_s: int
    ) -> list[dict[str, Any]]: ...

    async def send_message(
        self,
        chat_id: int,
        text: str,
        buttons: tuple[tuple[Button, ...], ...],
        *,
        reply_keyboard: tuple[tuple[str, ...], ...] | None = None,
    ) -> None: ...

    async def edit_message(
        self, chat_id: int, message_id: int, text: str, buttons: tuple[tuple[Button, ...], ...]
    ) -> None: ...

    async def answer_callback(self, callback_query_id: str, text: str) -> None: ...

    async def get_me(self) -> str | None:
        """``getMe``: the bot's username (without ``@``), ``None`` when Telegram gave none."""
        ...

    async def close(self) -> None: ...
