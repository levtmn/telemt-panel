"""Long polling for the admin bot (design 11.6), independent of aiogram.

:class:`BotPoller` owns one :class:`~mtpanel.bot.types.TelegramApi`, one
:class:`~mtpanel.bot.core.AdminBotCore` and the polling state. One call of :meth:`poll_once` does
one ``getUpdates`` and delivers the replies; it **returns the delay** the caller must wait before
the next call instead of sleeping itself, so the policy is testable without sleeping.

Start from "latest"
-------------------
The first call after a (re)build asks for the newest pending update (``offset=-1``, no wait) and
discards it, remembering ``update_id + 1`` as the offset. Commands typed while the worker was down
are therefore never replayed. The offset lives in memory only.

Failure policy
--------------
==========================  ==========================================================
401 / 403 on ``getUpdates``  polling stops for 10 minutes; one log line per episode
429                          wait ``retry_after`` (at least 1 s, at most 60 s)
network error / 5xx / other  exponential 1, 2, 4 ... 60 s; reset by the next success
==========================  ==========================================================

Logs carry class names and numeric statuses only: never update text, never the token.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
from dataclasses import dataclass
from typing import Any, Final

from mtpanel.bot.core import AdminBotCore
from mtpanel.bot.types import (
    BotReply,
    TelegramApi,
    TelegramApiError,
    TelegramAuthError,
    TelegramRateLimited,
)
from mtpanel.timeutil import Clock

__all__ = [
    "AUTH_PAUSE_S",
    "BACKOFF_INITIAL_S",
    "BACKOFF_MAX_S",
    "LONG_POLL_TIMEOUT_S",
    "MAX_RETRY_AFTER_S",
    "BotPoller",
    "PollResult",
]

log = logging.getLogger(__name__)

AUTH_PAUSE_S: Final = 10 * 60
BACKOFF_INITIAL_S: Final = 1.0
BACKOFF_MAX_S: Final = 60.0
MAX_RETRY_AFTER_S: Final = 60
LONG_POLL_TIMEOUT_S: Final = 20


@dataclass(frozen=True, slots=True)
class PollResult:
    """What one :meth:`BotPoller.poll_once` did: updates received and the wait before the next."""

    updates: int
    delay_s: float


class BotPoller:
    """One polling session (see the module docstring)."""

    def __init__(
        self,
        api: TelegramApi,
        core: AdminBotCore,
        clock: Clock,
        *,
        poll_timeout_s: int = LONG_POLL_TIMEOUT_S,
    ) -> None:
        self._api = api
        self._core = core
        self._clock = clock
        self._poll_timeout_s = poll_timeout_s
        self.offset: int | None = None
        self.primed = False
        self.paused_until = 0
        self._auth_logged = False
        self._net_delay = BACKOFF_INITIAL_S

    # -- failures ----------------------------------------------------------------------------

    def _on_auth_error(self, exc: TelegramAuthError, now: int) -> PollResult:
        self.paused_until = now + AUTH_PAUSE_S
        if not self._auth_logged:
            self._auth_logged = True
            log.error(
                "admin bot: Telegram refused the credentials (HTTP %s); polling paused for %d min",
                exc.status,
                AUTH_PAUSE_S // 60,
            )
        return PollResult(0, float(AUTH_PAUSE_S))

    def _on_rate_limited(self, exc: TelegramRateLimited) -> PollResult:
        delay = float(max(1, min(exc.retry_after, MAX_RETRY_AFTER_S)))
        log.warning("admin bot: rate limited by Telegram; waiting %d s", int(delay))
        return PollResult(0, delay)

    def _on_network_error(self, exc: Exception) -> PollResult:
        delay = self._net_delay
        self._net_delay = min(BACKOFF_MAX_S, self._net_delay * 2)
        log.warning(
            "admin bot: getUpdates failed (%s); retry in %d s", type(exc).__name__, int(delay)
        )
        return PollResult(0, delay)

    # -- one round ---------------------------------------------------------------------------

    async def _get_updates(
        self, offset: int | None, timeout_s: int, stop: asyncio.Event | None
    ) -> list[dict[str, Any]] | None:
        """``getUpdates``, abandoned (``None``) as soon as ``stop`` is set.

        The abandoned call is cancelled and awaited; nothing was acknowledged (the offset is not
        moved), and the next start begins from "latest" anyway.
        """
        if stop is None:
            return await self._api.get_updates(offset, timeout_s)
        if stop.is_set():
            return None
        call = asyncio.ensure_future(self._api.get_updates(offset, timeout_s))
        waiter = asyncio.ensure_future(stop.wait())
        try:
            await asyncio.wait({call, waiter}, return_when=asyncio.FIRST_COMPLETED)
        finally:
            waiter.cancel()
            if not call.done():
                call.cancel()
        if not call.done() or call.cancelled():
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await call
            return None
        return call.result()

    async def poll_once(self, stop: asyncio.Event | None = None) -> PollResult:
        """One round. With ``stop``, a set event abandons a pending ``getUpdates`` at once."""
        now = self._clock.now()
        if now < self.paused_until:
            return PollResult(0, float(self.paused_until - now))
        try:
            if not self.primed:
                batch = await self._get_updates(-1, 0, stop)
                if batch is None:
                    return PollResult(0, 0.0)
                self._advance(batch)
                self.primed = True
                updates: list[dict[str, Any]] = []
            else:
                got = await self._get_updates(self.offset, self._poll_timeout_s, stop)
                if got is None:
                    return PollResult(0, 0.0)
                updates = got
        except TelegramAuthError as exc:
            return self._on_auth_error(exc, now)
        except TelegramRateLimited as exc:
            return self._on_rate_limited(exc)
        except Exception as exc:  # network, 5xx, anything unexpected: back off, never crash
            return self._on_network_error(exc)
        self._net_delay = BACKOFF_INITIAL_S
        self._auth_logged = False
        self._advance(updates)
        for update in updates:
            try:
                replies = await self._core.handle_update(update)
            except Exception as exc:  # the core catches its own bugs; this is the last line
                log.error("admin bot: handler failed (%s)", type(exc).__name__)
                continue
            await self._deliver_all(replies)
        return PollResult(len(updates), 0.0)

    def _advance(self, updates: list[dict[str, Any]]) -> None:
        """Move the offset past every received update (before handling: no replay on a crash)."""
        for update in updates:
            update_id = update.get("update_id")
            if isinstance(update_id, int) and not isinstance(update_id, bool):
                nxt = update_id + 1
                if self.offset is None or nxt > self.offset:
                    self.offset = nxt

    # -- delivery ----------------------------------------------------------------------------

    async def _deliver_all(self, replies: list[BotReply]) -> None:
        for reply in replies:
            try:
                await self._deliver(reply)
            except TelegramApiError as exc:
                log.warning(
                    "admin bot: delivery of a %s failed (%s %s)",
                    reply.kind,
                    type(exc).__name__,
                    exc.status,
                )
            except Exception as exc:
                log.warning("admin bot: delivery failed (%s)", type(exc).__name__)

    async def _deliver(self, reply: BotReply) -> None:
        if reply.kind == "answer" and reply.callback_query_id is not None:
            await self._api.answer_callback(reply.callback_query_id, reply.text)
        elif reply.kind == "edit" and reply.chat_id is not None and reply.message_id is not None:
            await self._api.edit_message(reply.chat_id, reply.message_id, reply.text, reply.buttons)
        elif reply.kind == "message" and reply.chat_id is not None:
            if reply.keyboard:
                await self._api.send_message(
                    reply.chat_id, reply.text, reply.buttons, reply_keyboard=reply.keyboard
                )
            else:
                await self._api.send_message(reply.chat_id, reply.text, reply.buttons)

    async def close(self) -> None:
        try:
            await self._api.close()
        except Exception as exc:
            log.warning("admin bot: closing the session failed (%s)", type(exc).__name__)
