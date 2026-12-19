"""Delivery channels of the notification outbox (design 8.1, 8.4 and 11.5).

This package is the *I/O* side of notifications: it turns one prepared message into a Telegram
Bot API call or an SMTP transaction. Everything that is not I/O (deciding what to send, retries,
fallbacks, rendering) lives in :mod:`mtpanel.domain.outbox` and :mod:`mtpanel.channels.render`.

What this module defines
------------------------
:class:`OutgoingMessage` / :class:`Channel`
    The narrow interface the sender (``outbox.run_sender_once``) talks to. A channel object is
    bound to its credentials (bot token, SMTP settings + password), which the caller decrypts and
    passes in as plain arguments; nothing here reads the database or the master key.
:class:`ChannelError`
    The only exception a channel may raise on purpose. ``kind`` tells the sender what to do:
    ``transient`` (retry on the schedule of design 8.4), ``rate_limited`` (the same, but never
    sooner than ``retry_after``) or ``permanent`` (retrying cannot help: bad token, blocked bot,
    refused recipient). Its message is scrubbed before it is stored, so a bot token, an SMTP
    password, an ``ee`` link or an ``Authorization`` header never reaches
    ``notifications.last_error``, a log line or a traceback. It is raised *outside* the ``except``
    block that handled the original library error, so the library exception (which may carry the
    request URL, and with it the bot token) is neither ``__cause__`` nor ``__context__`` of what
    the caller sees.
:class:`RateLimiter`
    A sliding-window limiter with an injectable clock and sleeper (Telegram: 20 messages per
    second; e-mail: 1 message per 2 seconds, design 8.4). Tests drive it without waiting.
:func:`scrub_text`
    ``redact_text`` plus an explicit list of secrets that must disappear from a text whatever
    they look like (a short test password is not caught by any pattern).
:func:`build_channels`
    Convenience factory used by the worker: bot token + SMTP settings -> channel objects keyed by
    ``notifications.channel`` values.
"""

from __future__ import annotations

import asyncio
import logging
import time
import urllib.parse
from collections import deque
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from typing import TYPE_CHECKING, Final, Literal, Protocol

from mtpanel.redact import REDACTED, redact_text

if TYPE_CHECKING:
    import httpx

    from mtpanel.channels.email import SmtpSettingsLike

__all__ = [
    "MAX_ERROR_CHARS",
    "Channel",
    "ChannelError",
    "ErrorKind",
    "OutgoingMessage",
    "RateLimiter",
    "build_channels",
    "scrub_text",
]

logger = logging.getLogger(__name__)

ErrorKind = Literal["transient", "permanent", "rate_limited"]

#: Longest error text a :class:`ChannelError` keeps (it ends up in ``notifications.last_error``).
MAX_ERROR_CHARS: Final = 300

#: Upper bound for a server-supplied ``retry_after`` (seconds); a flood ban of a day is still
#: retried hourly, so a restored bot starts delivering again within the hour.
MAX_RETRY_AFTER_S: Final = 3600


def scrub_text(text: str, *secrets: str | None, limit: int = MAX_ERROR_CHARS) -> str:
    """A single-line, bounded, secret-free version of ``text``.

    Every non-empty entry of ``secrets`` (and its percent-encoded forms) is replaced first, then
    the generic patterns of :func:`mtpanel.redact.redact_text` run (bot tokens in URLs, ``ee``
    links, 32+ hex runs, ``Authorization`` and ``Bearer`` values). Whitespace runs, including line
    breaks, collapse to one space so the result is safe as a log line and as a header-ish value.
    """
    for secret in secrets:
        if not secret:
            continue
        variants = {secret, urllib.parse.quote(secret, safe=""), urllib.parse.quote(secret)}
        # A bot token is ``<id>:<secret>``; the secret part alone must go as well.
        if ":" in secret:
            tail = secret.split(":", 1)[1]
            if len(tail) >= 8:
                variants.add(tail)
        for variant in sorted(variants, key=len, reverse=True):
            text = text.replace(variant, REDACTED)
    text = " ".join(redact_text(text).split())
    if len(text) > limit:
        text = text[: limit - 1] + "…"
    return text


class ChannelError(Exception):
    """A delivery failed. ``kind`` is one of ``transient``, ``permanent``, ``rate_limited``.

    ``retry_after`` (seconds, only meaningful for ``rate_limited``) is what the remote side asked
    for. The message is scrubbed on construction (:func:`scrub_text`), so even a careless caller
    cannot smuggle a token into it; channel code additionally passes its own secrets to
    :func:`scrub_text` before constructing the error.
    """

    def __init__(self, kind: ErrorKind, message: str, *, retry_after: int | None = None) -> None:
        if kind not in ("transient", "permanent", "rate_limited"):
            raise ValueError(f"unknown channel error kind: {kind!r}")
        clean = scrub_text(message)
        super().__init__(clean)
        self.kind: ErrorKind = kind
        self.message = clean
        self.retry_after = (
            None if retry_after is None else max(1, min(int(retry_after), MAX_RETRY_AFTER_S))
        )

    def __str__(self) -> str:
        return self.message

    def __repr__(self) -> str:
        return (
            f"ChannelError(kind={self.kind!r}, message={self.message!r}, "
            f"retry_after={self.retry_after!r})"
        )

    def __reduce__(self) -> tuple[object, ...]:
        return (_rebuild_error, (self.kind, self.message, self.retry_after))


def _rebuild_error(kind: ErrorKind, message: str, retry_after: int | None) -> ChannelError:
    return ChannelError(kind, message, retry_after=retry_after)


@dataclass(frozen=True, slots=True)
class OutgoingMessage:
    """What the sender hands to a channel.

    ``recipient`` is a Telegram chat id or a comma-separated list of e-mail addresses (the
    ``notifications.recipient`` column). ``subject`` is ``None`` for Telegram. ``reply_to`` is the
    provider message id to reply to (Telegram only; e-mail ignores it). ``notification_id`` is for
    logging only.
    """

    recipient: str
    body: str
    subject: str | None = None
    reply_to: str | None = None
    notification_id: int | None = None

    def __repr__(self) -> str:
        # The body may hold a rendered link; keep it out of reprs (and so out of logs).
        return (
            f"OutgoingMessage(notification_id={self.notification_id!r}, "
            f"recipient={self.recipient!r}, body=<{len(self.body)} chars>)"
        )


class Channel(Protocol):
    """One delivery channel. ``send`` returns the provider message id (``None`` if there is none).

    Implementations raise :class:`ChannelError` for every expected failure; the sender treats any
    other exception as a ``transient`` error and stores only its class name.
    """

    async def send(self, message: OutgoingMessage) -> str | None: ...


Sleeper = Callable[[float], Awaitable[None]]
Monotonic = Callable[[], float]


class RateLimiter:
    """Sliding-window limiter: at most ``max_events`` acquisitions in any ``per_seconds`` window.

    ``await limiter.acquire()`` returns immediately while the window has room and otherwise sleeps
    exactly until the oldest recorded slot leaves the window. Concurrent callers queue behind an
    ``asyncio.Lock`` in arrival order, so the limit holds for any number of tasks. The slot is
    *planned* (``max(now, oldest + per_seconds)``) rather than re-read after the sleep, which
    keeps the arithmetic exact under a fake clock and sleeper.

    Telegram: ``RateLimiter(20, 1.0)``; e-mail: ``RateLimiter(1, 2.0)`` (design 8.4).
    """

    def __init__(
        self,
        max_events: int,
        per_seconds: float,
        *,
        monotonic: Monotonic = time.monotonic,
        sleep: Sleeper = asyncio.sleep,
    ) -> None:
        if max_events < 1:
            raise ValueError("max_events must be at least 1")
        if per_seconds <= 0:
            raise ValueError("per_seconds must be positive")
        self._max = max_events
        self._per = float(per_seconds)
        self._monotonic = monotonic
        self._sleep = sleep
        self._slots: deque[float] = deque(maxlen=max_events)
        self._lock = asyncio.Lock()

    @property
    def max_events(self) -> int:
        return self._max

    @property
    def per_seconds(self) -> float:
        return self._per

    async def acquire(self) -> float:
        """Wait for a free slot; return how long this call had to wait (seconds)."""
        async with self._lock:
            now = self._monotonic()
            slot = now
            if len(self._slots) == self._max:
                slot = max(now, self._slots[0] + self._per)
            delay = slot - now
            # Record before sleeping: if the sleep is cancelled the slot stays reserved, which
            # errs on the side of the remote limit.
            self._slots.append(slot)
            if delay > 0:
                await self._sleep(delay)
            return max(delay, 0.0)


def build_channels(
    *,
    bot_token: str | None,
    smtp: SmtpSettingsLike | None,
    smtp_password: str | None,
    http_client: httpx.AsyncClient | None = None,
) -> Mapping[str, Channel]:
    """Channel objects keyed by ``notifications.channel`` for the credentials that are set.

    ``tg_admin`` and ``tg_user`` share one :class:`~mtpanel.channels.telegram.TelegramChannel`
    (one rate limiter for the whole bot token: the 20 msg/s limit is per bot), ``email_admin`` and
    ``email_user`` share one :class:`~mtpanel.channels.email.EmailChannel`. A channel whose
    credentials are missing (or, for Telegram, malformed) is simply absent; the sender then fails
    those notifications with a permanent "channel not configured" error (and falls back from
    Telegram to e-mail).
    """
    from mtpanel.channels.email import EmailChannel
    from mtpanel.channels.telegram import TelegramChannel, is_valid_token

    channels: dict[str, Channel] = {}
    if bot_token and is_valid_token(bot_token):
        telegram = TelegramChannel(bot_token, client=http_client)
        channels["tg_admin"] = telegram
        channels["tg_user"] = telegram
    elif bot_token:
        # A mistyped token must not crash the worker (and with it polling and alerting): the
        # Telegram channels stay absent, the sender fails those rows ("not configured") and the
        # e-mail fallback delivers them. The token itself is never logged.
        logger.error("the Telegram bot token is malformed; Telegram delivery is disabled")
    if smtp is not None and smtp.host and smtp.from_addr:
        mail = EmailChannel(smtp, smtp_password)
        channels["email_admin"] = mail
        channels["email_user"] = mail
    return channels
