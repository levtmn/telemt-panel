"""The notification sender loop of the worker (design 8.4, 1.3 ``notify.sender`` row).

:class:`SenderLoop` calls :func:`mtpanel.domain.outbox.run_sender_once` every 5 seconds (the
worker's periodic driver calls :meth:`SenderLoop.step`). One cycle recovers stuck rows, creates
e-mail fallbacks, claims up to 20 due notifications, sends each through its channel **with no
transaction open** and records the result in short transactions; all of that is the domain
function's job. What this module adds:

Persistent channels
-------------------
``build_channels`` is called once, not per cycle: the Telegram rate limiter (20 messages per
second) and the e-mail one live inside the channel objects. The inputs are

* the ``[smtp]`` section of the configuration file (``mtpanel.config.Smtp``),
* the bot token and the SMTP password, which are AES-GCM encrypted in ``settings.value_enc``
  (keys :data:`BOT_TOKEN_KEY` and :data:`SMTP_PASSWORD_KEY`, ``SecretBox`` context
  ``settings:<key>``; the settings screen of M4/M7 must write them the same way).

A cheap fingerprint decides when to rebuild: SHA-256 over the two encrypted blobs (a re-saved
secret is re-sealed with a fresh nonce, so its blob changes even when the plaintext does not) and
the SMTP section. The fingerprint is computed from ciphertext, so the common cycle decrypts
nothing; the secrets are decrypted only when the fingerprint changed. A blob that cannot be
decrypted (a rotated master key, corruption) is logged without any detail and treated as "not
configured": the sender then fails those rows permanently and Telegram falls back to e-mail
(design 8.1), instead of stopping the loop. No secret is ever logged, stored or put into a status
line.

Recipients
----------
``recipients_factory`` returns :class:`~mtpanel.domain.outbox.AdminRecipients` (the Telegram chat
id and the admin e-mail addresses of the configuration file); it is called every cycle, so a
reloaded configuration takes effect without a restart.

One sender per process
----------------------
:meth:`SenderLoop.claim` is a context manager that registers the loop as *the* sender of the
process and raises ``RuntimeError`` if another one holds it: two senders would race for the same
rows (the claim is atomic, but the rate limits and the recovery of "stuck" rows assume one).

Progress while a batch is slow
------------------------------
A cycle delivers up to 20 messages one after the other and each may take up to the send timeout
(60 s), so a hanging Telegram can keep one cycle busy for many minutes. The worker's watchdog
judges the loop by its last heartbeat, so :attr:`SenderLoop.on_progress` is called after **every**
delivery attempt (the channels handed to the domain sender are wrapped for it): a slow batch keeps
the heartbeat fresh, while one attempt that hangs longer than the allowance is still seen as stale.

A locked or slow database never ends the loop: :meth:`SenderLoop.step` catches the transient
errors, logs the class name and returns ``False`` so that the driver backs off and does not
count the iteration as progress.
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Any, ClassVar, Final

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from mtpanel.channels import Channel, OutgoingMessage, build_channels
from mtpanel.config import Smtp
from mtpanel.crypto import CryptoError, SecretBox
from mtpanel.db.engine import assert_not_in_write_tx, read_session
from mtpanel.db.models import Notification, Setting
from mtpanel.domain.outbox import (
    CLAIM_LIMIT,
    SEND_TIMEOUT_S,
    AdminRecipients,
    SenderReport,
    run_sender_once,
)
from mtpanel.domain.user_notices import resolve_notification_links
from mtpanel.timeutil import Clock
from mtpanel.worker.hostinfo import TRANSIENT_DB_ERRORS

__all__ = [
    "BOT_TOKEN_KEY",
    "LOOP_SENDER",
    "SMTP_PASSWORD_KEY",
    "ChannelConfig",
    "ChannelsFactory",
    "SenderLoop",
    "config_fingerprint",
    "default_channels_factory",
    "secret_context",
]

log = logging.getLogger(__name__)

#: Name of the loop in the worker's heartbeats.
LOOP_SENDER: Final = "notify.sender"

#: ``settings`` keys whose ``value_enc`` holds the encrypted bot token / SMTP password.
BOT_TOKEN_KEY: Final = "telegram.bot_token"  # noqa: S105 (a settings key, not a secret)
SMTP_PASSWORD_KEY: Final = "smtp.password"  # noqa: S105 (a settings key, not a secret)
_SECRET_KEYS: Final = (BOT_TOKEN_KEY, SMTP_PASSWORD_KEY)


def secret_context(key: str) -> str:
    """The ``SecretBox`` context (AAD) of the encrypted setting ``key``."""
    return f"settings:{key}"


@dataclass(frozen=True, slots=True)
class ChannelConfig:
    """Everything the channels are built from. Its ``repr`` never shows a secret."""

    bot_token: str | None
    smtp: Smtp | None
    smtp_password: str | None

    def __repr__(self) -> str:
        return (
            f"ChannelConfig(bot_token={'<set>' if self.bot_token else None}, "
            f"smtp_host={None if self.smtp is None else self.smtp.host!r}, "
            f"smtp_password={'<set>' if self.smtp_password else None})"
        )


ChannelsFactory = Callable[[ChannelConfig], Mapping[str, Channel]]


class _ProgressChannel:
    """Delegates to a channel and reports progress after each send attempt (any outcome)."""

    __slots__ = ("_inner", "_report")

    def __init__(self, inner: Channel, report: Callable[[], None]) -> None:
        self._inner = inner
        self._report = report

    async def send(self, message: OutgoingMessage) -> str | None:
        try:
            return await self._inner.send(message)
        finally:
            self._report()


def default_channels_factory(config: ChannelConfig) -> Mapping[str, Channel]:
    """The production factory: Telegram and e-mail channels for the credentials that are set."""
    return build_channels(
        bot_token=config.bot_token, smtp=config.smtp, smtp_password=config.smtp_password
    )


def config_fingerprint(
    token_blob: bytes | None, password_blob: bytes | None, smtp: Smtp | None
) -> str:
    """A stable digest of the channel inputs, computed from ciphertext (pure).

    Not a secret and not reversible; used only to notice a change.
    """
    digest = hashlib.sha256()
    for blob in (token_blob, password_blob):
        digest.update(b"-" if blob is None else b"+" + hashlib.sha256(blob).digest())
    smtp_json = "null" if smtp is None else json.dumps(smtp.model_dump(mode="json"), sort_keys=True)
    digest.update(smtp_json.encode("utf-8"))
    return digest.hexdigest()


class SenderLoop:
    """Runs one outbox sender cycle per :meth:`step` (see the module docstring)."""

    _claimed_by: ClassVar[SenderLoop | None] = None

    def __init__(
        self,
        sessionmaker: async_sessionmaker[AsyncSession],
        clock: Clock,
        recipients_factory: Callable[[], AdminRecipients],
        *,
        secret_box: SecretBox | None = None,
        smtp: Smtp | None = None,
        channels_factory: ChannelsFactory = default_channels_factory,
        limit: int = CLAIM_LIMIT,
        send_timeout_s: float = SEND_TIMEOUT_S,
    ) -> None:
        self._sm = sessionmaker
        self._clock = clock
        self._recipients_factory = recipients_factory
        self._secret_box = secret_box
        self._smtp = smtp
        self._channels_factory = channels_factory
        self._limit = limit
        self._send_timeout_s = send_timeout_s
        self._fingerprint: str | None = None
        self._channels: Mapping[str, Channel] = {}
        self._wrapped: Mapping[str, Channel] = {}
        #: Called after every delivery attempt; the worker sets it to beat the loop's heartbeat.
        self.on_progress: Callable[[], None] | None = None
        self.builds = 0
        self.last_report: SenderReport | None = None

    # -- one process, one sender --------------------------------------------------------------

    @contextmanager
    def claim(self) -> Iterator[None]:
        """Register this loop as the process's sender; ``RuntimeError`` if there already is one."""
        if SenderLoop._claimed_by is not None:
            raise RuntimeError("a sender loop is already running in this process")
        SenderLoop._claimed_by = self
        try:
            yield
        finally:
            SenderLoop._claimed_by = None

    # -- channels -----------------------------------------------------------------------------

    async def _encrypted_blobs(self) -> dict[str, bytes | None]:
        async with read_session(self._sm) as session:
            rows = await session.execute(
                select(Setting.key, Setting.value_enc).where(Setting.key.in_(_SECRET_KEYS))
            )
            found = {key: blob for key, blob in rows.all()}  # noqa: C416 (Row pairs)
        return {key: found.get(key) for key in _SECRET_KEYS}

    def _decrypt(self, key: str, blob: bytes | None) -> str | None:
        if blob is None or self._secret_box is None:
            return None
        try:
            return self._secret_box.open_str(blob, secret_context(key))
        except CryptoError:
            # No detail on purpose: even the reason could help an attacker, and the log is not
            # the place for it. The sender treats the credential as not configured.
            log.error("cannot decrypt the setting %s; the channel that needs it is disabled", key)
            return None

    async def channels(self) -> Mapping[str, Channel]:
        """The persistent channels, rebuilt only when the fingerprint of their inputs changed."""
        blobs = await self._encrypted_blobs()
        fingerprint = config_fingerprint(blobs[BOT_TOKEN_KEY], blobs[SMTP_PASSWORD_KEY], self._smtp)
        if fingerprint != self._fingerprint:
            config = ChannelConfig(
                bot_token=self._decrypt(BOT_TOKEN_KEY, blobs[BOT_TOKEN_KEY]),
                smtp=self._smtp,
                smtp_password=self._decrypt(SMTP_PASSWORD_KEY, blobs[SMTP_PASSWORD_KEY]),
            )
            self._channels = self._channels_factory(config)
            self._wrapped = {
                name: _ProgressChannel(channel, self._report_progress)
                for name, channel in self._channels.items()
            }
            self._fingerprint = fingerprint
            self.builds += 1
            log.info("notification channels built: %s", ", ".join(sorted(self._channels)) or "none")
        return self._channels

    def _report_progress(self) -> None:
        if self.on_progress is not None:
            self.on_progress()

    # -- one cycle ----------------------------------------------------------------------------

    def _open_link_code(self, notification: Notification, context: Mapping[str, Any]) -> str | None:
        """The code of a link / trial code message, opened with the master key (never stored)."""
        sealed = context.get("code_enc")
        if self._secret_box is None or not isinstance(sealed, str):
            return None
        match = re.fullmatch(r"(tglink|trialcode):([0-9]{1,18})", notification.dedup_key)
        if match is None:
            return None
        if match.group(1) == "trialcode":
            from mtpanel.domain.trials import open_trial_code

            return open_trial_code(self._secret_box, sealed, int(match.group(2)))
        from mtpanel.domain.telegram_users import open_code

        return open_code(self._secret_box, sealed, int(match.group(2)))

    async def step(self) -> bool:
        """One sender cycle. ``False`` when the database was busy (the driver backs off)."""
        assert_not_in_write_tx("the notification sender")
        try:
            await self.channels()
            report = await run_sender_once(
                self._sm,
                self._wrapped,
                self._clock,
                recipients=self._recipients_factory(),
                limit=self._limit,
                send_timeout_s=self._send_timeout_s,
                secret_opener=self._open_link_code,
                link_resolver=resolve_notification_links,
            )
        except TRANSIENT_DB_ERRORS as exc:
            log.warning("sender: database busy (%s); retrying later", type(exc).__name__)
            return False
        self.last_report = report
        if report.claimed or report.internal_errors:
            log.info(
                "sender: claimed=%d sent=%d retried=%d failed=%d cancelled=%d errors=%d",
                report.claimed,
                report.sent,
                report.retried,
                report.failed,
                report.cancelled,
                report.internal_errors,
            )
        return True
