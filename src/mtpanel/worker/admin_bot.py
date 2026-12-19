"""The admin Telegram bot as a worker loop (design 11.6, 1.3).

:class:`AdminBotLoop` has the shape of the other optional loops: ``async step() -> bool`` (one unit
of work, ``True`` = progress), an ``on_progress`` hook the worker points at the loop's heartbeat,
and :meth:`run` (run-forever, returns once ``stop`` is set). One step is one long-poll round of at
most ``poll_timeout_s`` seconds, so the heartbeat is fresh well within the watchdog allowance.

Configuration, re-read every minute
-----------------------------------
The bot token is the encrypted setting :data:`~mtpanel.worker.notify.BOT_TOKEN_KEY` (decrypted the
same way as for the sender: ``SecretBox`` context ``settings:<key>``); the admin ids come from
``admin_ids_factory`` (called every step; the worker passes the effective list: the
``telegram.admin_user_ids`` setting, else the ``[telegram]`` section, see
:class:`~mtpanel.domain.telegram_admins.DbAdminIds`, which ``refresh_admin_ids`` re-reads with its
own 60 s cache).

With ``user_side`` the same loop also serves the users (non-admin private messages; see
:mod:`mtpanel.bot.user_side`): it then runs even when no admin id is set.

At most every ``recheck_s`` (60 s) the encrypted blob is read and fingerprinted with
:func:`~mtpanel.worker.notify.config_fingerprint`; only a changed fingerprint decrypts and rebuilds
the transport. A rebuild starts polling from "latest" again.

Without a usable token, or with nobody to serve (no admin id and no user side), a step is a
**no-op that still counts as progress** (the heartbeat stays fresh, nothing is sent, no network is
touched). A blob that cannot be decrypted, or a token of the wrong shape, is logged without detail
and treated as "not configured".

Bot username (T13)
------------------
Whenever a transport is built the loop calls ``getMe`` once and stores the username in the plain
setting ``telegram.bot_username`` (:mod:`mtpanel.domain.bot_identity`), which user messages show
as ``bot_link``. A username that is not a well-formed bot name is refused (nothing is stored and
the old value is cleared, it belonged to another token); a network failure keeps the stored value
and is retried at most every ``recheck_s``; a removed, unreadable or rejected token clears it.

The token is never logged, stored or put in an exception message: it exists only inside the
transport object (whose ``repr`` hides it); errors from the library are converted to token-free
classes; log lines carry class names only.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
from collections.abc import Awaitable, Callable
from typing import Final

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from mtpanel.bot import AdminBotCore, BotPoller, TelegramApi
from mtpanel.bot.core import AdminIds
from mtpanel.bot.types import TelegramApiError, TelegramAuthError
from mtpanel.bot.user_side import UserSide
from mtpanel.channels.telegram import is_valid_token
from mtpanel.config import Settings
from mtpanel.crypto import CryptoError, SecretBox
from mtpanel.db.engine import assert_not_in_write_tx, read_session, write_tx
from mtpanel.db.models import Setting
from mtpanel.domain.bot_identity import clear_bot_username, store_bot_username, valid_bot_username
from mtpanel.timeutil import Clock
from mtpanel.worker.notify import BOT_TOKEN_KEY, config_fingerprint, secret_context

__all__ = [
    "ADMIN_BOT_ALLOWANCE_S",
    "IDLE_PERIOD_S",
    "LOOP_ADMIN_BOT",
    "RECHECK_S",
    "AdminBotLoop",
    "ApiFactory",
    "default_api_factory",
]

log = logging.getLogger(__name__)

#: Name of the loop in the worker's heartbeats.
LOOP_ADMIN_BOT: Final = "bot.admin"

#: Longest heartbeat silence the watchdog should tolerate: one long poll (20 s) plus delivery,
#: a rate-limit wait (60 s) and the 60 s backoff cap, with margin. The auth pause (10 min) is
#: waited in slices that keep beating.
ADMIN_BOT_ALLOWANCE_S: Final = 180

#: How often the token blob is re-read.
RECHECK_S: Final = 60

#: Seconds to wait between steps while the bot is not configured.
IDLE_PERIOD_S: Final = 15.0

#: Longest wait for the one ``getMe`` call.
_GET_ME_TIMEOUT_S: Final = 20.0

#: The longest single wait inside :meth:`AdminBotLoop.run` (keeps the heartbeat alive).
_MAX_SLICE_S: Final = 30.0

ApiFactory = Callable[[str], TelegramApi]
Sleeper = Callable[[float, asyncio.Event], Awaitable[None]]


def default_api_factory(token: str) -> TelegramApi:
    """The production transport: aiogram against api.telegram.org."""
    from mtpanel.bot.aiogram_api import AiogramApi

    return AiogramApi(token)


async def _wait(delay: float, stop: asyncio.Event) -> None:
    with contextlib.suppress(TimeoutError):
        await asyncio.wait_for(stop.wait(), timeout=delay)


class AdminBotLoop:
    """The admin bot as a supervised loop (see the module docstring)."""

    def __init__(
        self,
        sessionmaker: async_sessionmaker[AsyncSession],
        clock: Clock,
        admin_ids_factory: AdminIds,
        *,
        secret_box: SecretBox | None,
        api_factory: ApiFactory = default_api_factory,
        poll_timeout_s: int = 20,
        recheck_s: int = RECHECK_S,
        idle_period_s: float = IDLE_PERIOD_S,
        sleeper: Sleeper = _wait,
        refresh_admin_ids: Callable[[], Awaitable[None]] | None = None,
        user_side: bool = False,
        trial_url: str | None = None,
        smtp_configured: Callable[[], bool] | bool = True,
        settings: Settings | None = None,
    ) -> None:
        self._sm = sessionmaker
        self._clock = clock
        self._admin_ids_factory = admin_ids_factory
        self._secret_box = secret_box
        self._api_factory = api_factory
        self._poll_timeout_s = poll_timeout_s
        self._recheck_s = recheck_s
        self._idle_period_s = idle_period_s
        self._sleep = sleeper
        self._refresh_admin_ids = refresh_admin_ids
        self._user_side = user_side
        side = (
            UserSide(
                sessionmaker,
                clock,
                box=secret_box,
                trial_url=trial_url,
                smtp_configured=smtp_configured,
                settings=settings,
            )
            if user_side
            else None
        )
        self._core = AdminBotCore(sessionmaker, clock, admin_ids_factory, user_side=side)
        self._poller: BotPoller | None = None
        self._api: TelegramApi | None = None
        self._username_synced = False
        self._username_tried_at: int | None = None
        self._fingerprint: str | None = None
        self._checked_at: int | None = None
        self._delay_s = idle_period_s
        #: Called once per step; the worker sets it to beat the loop's heartbeat.
        self.on_progress: Callable[[], None] | None = None
        self.builds = 0
        self._stop: asyncio.Event | None = None
        #: Bumped whenever the stored token changes (a rebuild, or the token is gone).
        self._config_epoch = 0

    def __repr__(self) -> str:
        return f"AdminBotLoop(configured={self._poller is not None})"

    @property
    def core(self) -> AdminBotCore:
        return self._core

    @property
    def configured(self) -> bool:
        """True while a transport is built (a token is set and valid)."""
        return self._poller is not None

    # -- configuration -------------------------------------------------------------------------

    async def _blob(self) -> bytes | None:
        async with read_session(self._sm) as session:
            row = await session.execute(
                select(Setting.value_enc).where(Setting.key == BOT_TOKEN_KEY)
            )
            return row.scalar_one_or_none()

    async def _drop_transport(self) -> None:
        poller, self._poller = self._poller, None
        self._api = None
        if poller is not None:
            await poller.close()

    def _decrypt(self, blob: bytes | None) -> str | None:
        if blob is None or self._secret_box is None:
            return None
        try:
            token = self._secret_box.open_str(blob, secret_context(BOT_TOKEN_KEY))
        except CryptoError:
            log.error("admin bot: cannot decrypt the bot token; the bot is disabled")
            return None
        if not is_valid_token(token):
            log.error("admin bot: the stored bot token is malformed; the bot is disabled")
            return None
        return token

    async def _refresh(self, now: int) -> None:
        """Re-read the token blob at most every ``recheck_s`` and rebuild on a change."""
        if self._checked_at is not None and now - self._checked_at < self._recheck_s:
            return
        self._checked_at = now
        blob = await self._blob()
        fingerprint = config_fingerprint(blob, None, None)
        if fingerprint == self._fingerprint:
            return
        self._fingerprint = fingerprint
        self._config_epoch += 1
        await self._drop_transport()
        token = self._decrypt(blob)
        if token is None:
            await self._write_username(None)
            return
        try:
            api = self._api_factory(token)
        except Exception as exc:  # no detail: the message could carry the token
            log.error("admin bot: cannot create the transport (%s)", type(exc).__name__)
            return
        self._poller = BotPoller(api, self._core, self._clock, poll_timeout_s=self._poll_timeout_s)
        self._api = api
        self._username_synced = False
        self._username_tried_at = None
        self.builds += 1
        log.info("admin bot: transport built")

    async def _write_username(self, username: str | None) -> None:
        """Store ``username`` (a validated bot name), or forget the stored one for ``None``."""
        async with write_tx(self._sm) as session:
            if username is None:
                await clear_bot_username(session)
            else:
                await store_bot_username(session, username, now=self._clock.now())

    async def _sync_username(self, now: int) -> None:
        """``getMe`` once per transport (retried after a network failure) and store the name."""
        api = self._api
        if api is None or self._username_synced:
            return
        if self._username_tried_at is not None and now - self._username_tried_at < self._recheck_s:
            return
        self._username_tried_at = now
        try:
            username = await asyncio.wait_for(api.get_me(), timeout=_GET_ME_TIMEOUT_S)
        except TelegramAuthError:
            log.warning("admin bot: getMe was refused; the bot username is cleared")
            username = None
        except (TelegramApiError, TimeoutError) as exc:  # no detail: could carry the token
            log.warning("admin bot: getMe failed (%s); will retry", type(exc).__name__)
            return
        if self._api is not api:  # the token changed while we waited
            return
        clean = valid_bot_username(username)
        if clean is None and username is not None:
            log.warning("admin bot: getMe returned an unusable username; it is not stored")
        await self._write_username(clean)
        self._username_synced = True

    # -- one unit of work ----------------------------------------------------------------------

    def _report_progress(self) -> None:
        if self.on_progress is not None:
            self.on_progress()

    async def step(self) -> bool:
        """One long-poll round, or a heartbeat-only no-op when the bot is not configured."""
        assert_not_in_write_tx("the admin bot")
        self._delay_s = self._idle_period_s
        try:
            await self._refresh_ids()
            if not self._wanted():
                await self._drop_transport()
                self._fingerprint = None  # rebuild (and start from "latest") when ids return
                self._checked_at = None
            else:
                await self._refresh(self._clock.now())
                await self._sync_username(self._clock.now())
                if self._poller is not None:
                    result = await self._poller.poll_once(self._stop)
                    self._delay_s = result.delay_s
        except Exception as exc:  # the bot must never take the worker down
            log.warning("admin bot: step failed (%s)", type(exc).__name__)
            self._delay_s = self._idle_period_s
        self._report_progress()
        return True

    async def _refresh_ids(self) -> None:
        """Let the admin-ids source re-read its setting (it has its own cache)."""
        if self._refresh_admin_ids is None:
            return
        try:
            await self._refresh_admin_ids()
        except Exception as exc:  # the last known ids stay in effect
            log.warning("admin bot: refreshing the admin ids failed (%s)", type(exc).__name__)

    def _wanted(self) -> bool:
        """Is there anybody to serve: an admin id, or the user side?"""
        return self._user_side or bool(self._admin_ids_factory())

    async def run(self, stop: asyncio.Event) -> None:
        """Run :meth:`step` until ``stop`` is set, waiting in slices that keep the heartbeat."""
        self._stop = stop
        try:
            while not stop.is_set():
                await self.step()
                remaining = self._delay_s
                if remaining <= 0:
                    await asyncio.sleep(0)  # never spin without yielding to the event loop
                epoch = self._config_epoch
                while remaining > 0 and not stop.is_set():
                    piece = min(remaining, _MAX_SLICE_S)
                    await self._sleep(piece, stop)
                    remaining -= piece
                    if remaining > 0:
                        self._report_progress()
                        # A new token must not wait out a long pause (a revoked token pauses
                        # polling for 10 minutes): re-check the stored token between slices.
                        if await self._token_changed(epoch):
                            break
        finally:
            self._stop = None
            await self._drop_transport()

    async def _token_changed(self, epoch: int) -> bool:
        """Re-read the token (at most every ``recheck_s``); True once it differs from ``epoch``."""
        try:
            if self._wanted():
                await self._refresh(self._clock.now())
        except Exception as exc:
            log.warning("admin bot: token re-check failed (%s)", type(exc).__name__)
            return False
        return self._config_epoch != epoch
