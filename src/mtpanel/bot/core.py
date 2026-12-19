"""The network-free heart of the admin bot (design 11.6, 9.4).

:class:`AdminBotCore` turns one raw Telegram update (the JSON object of ``getUpdates`` as a
``dict``) into a list of :class:`~mtpanel.bot.types.BotReply`. It reads and writes the database
through a sessionmaker and takes time from a ``Clock``; it never touches the network, so tests
need neither aiogram nor a server.

Authorisation (the first gate, before anything is parsed)
---------------------------------------------------------
An update is processed only when

* it is a ``message`` or a ``callback_query`` (edited messages, channel posts, inline queries and
  every other kind are ignored),
* the sender is a real user id (``int``, not ``bool``, not a bot) listed in ``admin_user_ids``,
* the chat is ``private`` (for a callback: the chat of the message the button belongs to) and,
  as an extra check, the chat id equals the sender id.

Everything else is dropped **silently**: no reply, no log line, only the ``ignored`` counter. An
empty admin list ignores every admin command.

Authorised updates then pass a per-admin sliding limit (:data:`RATE_LIMIT` per minute); the
excess is dropped silently as well (``rate_limited``).

When a :class:`~mtpanel.bot.user_side.UserSide` is given, a plain **private message from a
non-admin** is handed to it instead of being dropped (links, term and e-mail linking for users; its
own rate limit and counters); everything else a non-admin sends (groups, callbacks, edited
messages) is still ignored.

Commands and callbacks
----------------------
``/start /help /status /alerts /user /expiring`` (text capped to :data:`MAX_TEXT_CHARS` first).
Buttons carry ``ack:<id>``, ``mute1h:<id>``, ``mute24h:<id>`` and ``unmute:<id>``. The alert is
re-read inside the same write transaction as the action; a missing or resolved alert answers
«Оповещение уже закрыто» and changes nothing. The actor of the audit row is ``tg:<user id>``.
The bot never changes users or nodes: unknown commands (``/renew``, ``/delete`` ...) get a hint
that those are panel-only.

A handler that raises is logged by **class name only** (no update text, no token) and counted as
``errors``; a callback still gets its ``answerCallbackQuery`` so the button stops spinning.
"""

from __future__ import annotations

import logging
import re
from collections import Counter
from collections.abc import Callable, Collection, Mapping
from typing import Any, Final

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from mtpanel.bot import views
from mtpanel.bot.ratelimit import DEFAULT_LIMIT, DEFAULT_WINDOW_S, SlidingWindowLimiter
from mtpanel.bot.types import BotReply
from mtpanel.bot.user_side import UserSide, extract_private_message
from mtpanel.db.engine import read_session, write_tx
from mtpanel.domain import alerts as alerts_domain
from mtpanel.domain import ops_query
from mtpanel.domain.errors import Conflict, NotFound, ValidationError
from mtpanel.timeutil import Clock

__all__ = [
    "ALERT_CLOSED_TEXT",
    "CALLBACK_RE",
    "MAX_TEXT_CHARS",
    "RATE_LIMIT",
    "AdminBotCore",
    "AdminIds",
]

log = logging.getLogger(__name__)

#: Incoming message text is cut to this many characters before it is looked at.
MAX_TEXT_CHARS: Final = 256

#: Updates per admin per minute; the 31st within the window is dropped.
RATE_LIMIT: Final = DEFAULT_LIMIT

ALERT_CLOSED_TEXT: Final = "Оповещение уже закрыто"
_UNKNOWN_ACTION_TEXT: Final = "Неизвестное действие"
_ERROR_TEXT: Final = "Ошибка, попробуйте позже"
_LOCAL_ERROR_TEXT: Final = "Не удалось выполнить команду, попробуйте позже."

#: ``<action>:<decimal id>``; ASCII digits only, at most 19 of them (an int64 has 19).
CALLBACK_RE: Final = re.compile(r"(ack|mute1h|mute24h|unmute):([0-9]{1,19})")

#: Search text for ``/user`` is cut to this many characters.
_MAX_NEEDLE: Final = 64

_COMMAND_RE: Final = re.compile(
    r"/([A-Za-z_]{1,32})(?:@[A-Za-z0-9_]{1,64})?(?:\s+(.*))?", re.DOTALL
)

AdminIds = Callable[[], Collection[int]]


def _is_id(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


class AdminBotCore:
    """Handle updates for the configured admins (see the module docstring)."""

    def __init__(
        self,
        sessionmaker: async_sessionmaker[AsyncSession],
        clock: Clock,
        admin_user_ids: AdminIds | Collection[int],
        *,
        limit: int = RATE_LIMIT,
        window_s: int = DEFAULT_WINDOW_S,
        user_side: UserSide | None = None,
    ) -> None:
        self._sm = sessionmaker
        self._user_side = user_side
        self._clock = clock
        self._admin_ids: AdminIds = (
            admin_user_ids if callable(admin_user_ids) else (lambda ids=admin_user_ids: ids)  # type: ignore[misc]
        )
        self._limiter = SlidingWindowLimiter(limit, window_s)
        #: ``ignored`` / ``rate_limited`` / ``handled`` / ``errors``: counts only, never text.
        self.counters: Counter[str] = Counter()

    # -- gate --------------------------------------------------------------------------------

    def _admins(self) -> frozenset[int]:
        return frozenset(i for i in self._admin_ids() if _is_id(i))

    def _authorise(self, update: Mapping[str, Any]) -> tuple[str, int, Mapping[str, Any]] | None:
        """``(kind, admin id, payload)`` for an update that may be processed, else ``None``."""
        admins = self._admins()
        if not admins:
            return None
        for kind in ("message", "callback_query"):
            payload = update.get(kind)
            if isinstance(payload, Mapping):
                break
        else:
            return None
        sender = payload.get("from")
        if not isinstance(sender, Mapping) or sender.get("is_bot") is True:
            return None
        user_id = sender.get("id")
        if not _is_id(user_id) or user_id not in admins:
            return None
        message = payload if kind == "message" else payload.get("message")
        if not isinstance(message, Mapping):
            return None
        chat = message.get("chat")
        if not isinstance(chat, Mapping) or chat.get("type") != "private":
            return None
        if chat.get("id") != user_id or not _is_id(chat.get("id")):
            return None
        return kind, int(user_id), payload

    # -- entry point -------------------------------------------------------------------------

    async def handle_update(self, update: dict[str, Any]) -> list[BotReply]:
        """The replies to send for ``update`` (empty for anything ignored)."""
        if not isinstance(update, dict):
            self.counters["ignored"] += 1
            return []
        gate = self._authorise(update)
        if gate is None:
            return await self._handle_other(update)
        kind, admin_id, payload = gate
        now = self._clock.now()
        if not self._limiter.allow(admin_id, now):
            self.counters["rate_limited"] += 1
            return []
        try:
            if kind == "message":
                replies = await self._on_message(admin_id, payload, now)
            else:
                replies = await self._on_callback(admin_id, payload, now)
        except Exception as exc:  # the loop must survive any handler bug
            self.counters["errors"] += 1
            log.error("admin bot: handler failed (%s)", type(exc).__name__)
            return self._failure_replies(kind, payload)
        self.counters["handled"] += 1
        return replies

    async def _handle_other(self, update: Mapping[str, Any]) -> list[BotReply]:
        """A sender that is not an admin: the user side for a private message, else ignored."""
        if self._user_side is not None:
            found = extract_private_message(update)
            if found is not None:
                sender_id, message = found
                return await self._user_side.handle(sender_id, message, self._clock.now())
        self.counters["ignored"] += 1
        return []

    @staticmethod
    def _failure_replies(kind: str, payload: Mapping[str, Any]) -> list[BotReply]:
        if kind == "callback_query":
            cq_id = payload.get("id")
            if isinstance(cq_id, str) and cq_id:
                return [BotReply("answer", _ERROR_TEXT, callback_query_id=cq_id)]
            return []
        chat_id = payload["chat"]["id"]
        return [BotReply("message", _LOCAL_ERROR_TEXT, chat_id=int(chat_id))]

    # -- messages ----------------------------------------------------------------------------

    async def _on_message(
        self, admin_id: int, message: Mapping[str, Any], now: int
    ) -> list[BotReply]:
        text = message.get("text")
        chat_id = int(message["chat"]["id"])
        if not isinstance(text, str):
            return [BotReply("message", views.unknown_text(), chat_id=chat_id)]
        text = text[:MAX_TEXT_CHARS].strip()
        match = _COMMAND_RE.fullmatch(text)
        if match is None:
            return [BotReply("message", views.unknown_text(), chat_id=chat_id)]
        command = match.group(1).lower()
        argument = (match.group(2) or "").strip()

        if command in ("start", "help"):
            return [BotReply("message", views.help_text(), chat_id=chat_id)]
        if command == "alerts":
            async with read_session(self._sm) as session:
                return await views.alerts_replies(session, chat_id, now)
        if command == "status":
            async with read_session(self._sm) as session:
                body = await views.status_text(session, now)
        elif command == "user":
            async with read_session(self._sm) as session:
                body = await views.user_text(session, argument[:_MAX_NEEDLE], now)
        elif command == "expiring":
            async with read_session(self._sm) as session:
                body = await views.expiring_text(session, now)
        else:
            body = views.unknown_text()
        return [BotReply("message", body, chat_id=chat_id)]

    # -- callbacks ---------------------------------------------------------------------------

    async def _on_callback(
        self, admin_id: int, query: Mapping[str, Any], now: int
    ) -> list[BotReply]:
        cq_id = query.get("id")
        if not isinstance(cq_id, str) or not cq_id:
            return []  # nothing to answer
        message = query["message"]
        chat_id = int(message["chat"]["id"])
        message_id = message.get("message_id")
        data = query.get("data")

        def answer(text: str) -> list[BotReply]:
            return [BotReply("answer", text, callback_query_id=cq_id)]

        if not isinstance(data, str) or len(data.encode("utf-8")) > 64:
            return answer(_UNKNOWN_ACTION_TEXT)
        match = CALLBACK_RE.fullmatch(data)
        if match is None:
            return answer(_UNKNOWN_ACTION_TEXT)
        action, alert_id = match.group(1), int(match.group(2))

        outcome = await self._apply(action, alert_id, f"tg:{admin_id}", now)
        if outcome is None:
            return answer(ALERT_CLOSED_TEXT)
        toast, row = outcome
        replies = answer(toast)
        if _is_id(message_id):
            replies.append(
                BotReply(
                    "edit",
                    views.alert_text(row, now),
                    chat_id=chat_id,
                    message_id=int(message_id),
                    buttons=views.alert_buttons(row, now),
                )
            )
        return replies

    async def _apply(
        self, action: str, alert_id: int, actor: str, now: int
    ) -> tuple[str, ops_query.AlertRow] | None:
        """Run the action in one write transaction; ``None`` when the alert is gone or closed."""
        try:
            async with write_tx(self._sm) as session:
                # Re-read first: a missing or resolved alert changes nothing.
                current = await ops_query.get_alert(session, alert_id) if alert_id > 0 else None
                if current is None or not current.is_open:
                    return None
                if action == "ack":
                    await alerts_domain.ack(session, alert_id, actor=actor, now=now)
                    toast = "Подтверждено"
                elif action == "mute1h":
                    await alerts_domain.mute(
                        session, alert_id, alerts_domain.MUTE_1H, actor=actor, now=now
                    )
                    toast = "Заглушено на 1 ч"
                elif action == "mute24h":
                    await alerts_domain.mute(
                        session, alert_id, alerts_domain.MUTE_24H, actor=actor, now=now
                    )
                    toast = "Заглушено на 24 ч"
                else:
                    await alerts_domain.unmute(session, alert_id, actor=actor, now=now)
                    toast = "Заглушка снята"
                row = await ops_query.get_alert(session, alert_id)
        except (NotFound, Conflict, ValidationError):
            return None
        if row is None:
            return None
        return toast, row
