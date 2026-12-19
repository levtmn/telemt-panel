"""The notification outbox and its sender (design 8, admin side; user reminders are M3/M4).

Every message the panel sends is a row of ``notifications``. Producers (the alert engine, the
device tracker, the digest, later the reminder scheduler) call :func:`enqueue` inside their own
transaction, so the message commits or rolls back together with the event that caused it, and the
globally unique ``dedup_key`` makes every producer idempotent. A single sender cycle
(:func:`run_sender_once`, called every 5 seconds by the worker) claims due rows, checks they are
still worth sending, talks to the channel *outside any transaction* and records the result.

Conventions
-----------
* Every DB function takes the caller's ``AsyncSession`` first, never commits, and does not write
  audit rows (notifications are a delivery journal, not an administrative change). The only
  functions that open transactions themselves are :func:`run_sender_once` and its helpers; they
  keep each transaction short and never hold one across a network call
  (``assert_not_in_write_tx`` is checked right before every send).
* Time is an ``int`` (UTC epoch seconds) argument or an injected ``Clock``; nothing reads the wall
  clock.
* Lower ``priority`` numbers are sent first (``ORDER BY priority, not_before, id``); the default is
  5. Alerts use :data:`ALERT_PRIORITY`.
* Secrets: ``context_json`` is stored with secrets masked and never with raw links; ``subject``
  and ``body`` are stored masked; ``last_error`` is scrubbed. Links of user messages are resolved
  at send time by a caller-supplied resolver and exist only in memory (:data:`MASKED_LINK` shows
  in the stored body).

State machine of ``notifications.status``
-----------------------------------------
``pending`` -> ``sending`` (:func:`claim_due`, atomic) -> ``sent`` | ``pending`` (retry) |
``failed`` | ``cancelled`` (:func:`presend_check` said no). ``sending`` rows that stay
claimed for more than 5 minutes (a crash) are recovered by :func:`recover_stuck`: admin channels
go back to ``pending`` (at-least-once), user channels to ``unknown`` (never resent, visible in the
journal). A sender that is cancelled in the middle of a batch (a shutdown) puts the claimed rows
it never attempted back to ``pending`` at once, so only the message really in flight can end up
``unknown``. ``suppressed`` rows are written directly by :func:`enqueue` (``suppress_reason``) and
are never sent.

``attempts`` counts attempts that ended (success, failure or an interrupted ``sending``), not
claims, so a row cancelled before any send shows 0. Retry delays after the n-th failed attempt
are 1 min, 5 min, 15 min, 1 h, 3 h; the 6th failure is final (``failed``). A ``permanent`` error is
final at once. A ``rate_limited`` error waits ``max(schedule, retry_after)``.

Fallback (design 8.1): a ``tg_admin`` notification that is final-failed, or still unsent after 3
failures, or still unsent more than 10 minutes after it became due although it failed at least
once, or that failed once while Telegram as a whole has been failing for more than 10 minutes
(:func:`telegram_outage`), gets one ``email_admin`` copy (``dedup_key = fb:{id}``,
``fallback_for = id``). The Telegram original keeps its own retries; the copy is a safety net, so
a late duplicate is possible and accepted.

A ``tg_user`` message that is final-failed gets an ``email_user`` copy (``fb:{id}``) unless the user
already has an e-mail sibling of it (``dedup_key = original.dedup_key + ":email"``, queued together
with the Telegram row when both channels are enabled): then the e-mail was sent on its own.
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import date, datetime, time, timedelta
from typing import Any, Final, Literal, Protocol

from sqlalchemy import func, or_, select, update
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from sqlalchemy.orm import aliased

from mtpanel.channels import Channel, ChannelError, ErrorKind, OutgoingMessage, scrub_text
from mtpanel.channels.render import (
    SEVERITY_MARKS,
    SEVERITY_WORDS,
    TemplateChannelName,
    TemplateRenderError,
    TemplateSource,
    format_duration_ru,
    render,
    render_source,
)
from mtpanel.config import Settings
from mtpanel.db.engine import assert_not_in_write_tx, read_session, write_tx
from mtpanel.db.enums import (
    AlertSeverity,
    AlertState,
    NotificationChannel,
    NotificationStatus,
    UserStatus,
)
from mtpanel.db.models import (
    Alert,
    Announcement,
    DeviceOverage,
    Notification,
    NotificationTemplate,
    Plan,
    User,
)
from mtpanel.domain.audit import mask_secrets
from mtpanel.i18n.ru import format_date_ru, format_dt_msk, plural_ru
from mtpanel.timeutil import MSK, Clock, expiry_date, msk_day, msk_dt

__all__ = [
    "ADMIN_CHANNELS",
    "ALERT_PRIORITY",
    "CLAIM_LIMIT",
    "FALLBACK_NOTE",
    "MASKED_LINK",
    "MAX_ATTEMPTS",
    "RETRY_DELAYS_S",
    "STUCK_AFTER_S",
    "USER_CHANNELS",
    "AdminRecipients",
    "AlertKind",
    "AlertSink",
    "DigestAlert",
    "DigestData",
    "DigestOverage",
    "DigestUser",
    "FailedNotification",
    "FailureOutcome",
    "LinkResolver",
    "PresendVerdict",
    "RecoveryReport",
    "SecretOpener",
    "SenderReport",
    "alert_context",
    "claim_due",
    "collect_digest",
    "create_fallback",
    "digest_context",
    "enqueue",
    "enqueue_device_over",
    "enqueue_digest",
    "enqueue_notify_failed",
    "ensure_fallbacks",
    "mark_cancelled",
    "mark_failed",
    "mark_sent",
    "needs_fallback",
    "presend_check",
    "recent_failures",
    "recover_stuck",
    "run_sender_once",
    "telegram_outage",
]

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------------------------

_TG_ADMIN: Final = NotificationChannel.TG_ADMIN.value
_EMAIL_ADMIN: Final = NotificationChannel.EMAIL_ADMIN.value
_EMAIL_USER: Final = NotificationChannel.EMAIL_USER.value
_TG_USER: Final = NotificationChannel.TG_USER.value
_PENDING: Final = NotificationStatus.PENDING.value
_SENDING: Final = NotificationStatus.SENDING.value
_SENT: Final = NotificationStatus.SENT.value
_FAILED: Final = NotificationStatus.FAILED.value
_CANCELLED: Final = NotificationStatus.CANCELLED.value
_SUPPRESSED: Final = NotificationStatus.SUPPRESSED.value
_UNKNOWN: Final = NotificationStatus.UNKNOWN.value

ADMIN_CHANNELS: Final = frozenset({_TG_ADMIN, _EMAIL_ADMIN})
USER_CHANNELS: Final = frozenset({_EMAIL_USER, _TG_USER})

TPL_ALERT_FIRED: Final = "admin.alert_fired"
TPL_ALERT_RESOLVED: Final = "admin.alert_resolved"
TPL_ALERT_REPEAT: Final = "admin.alert_repeat"
TPL_DEVICE_OVER: Final = "admin.device_over"
TPL_DIGEST: Final = "admin.digest"
TPL_NOTIFY_FAILED: Final = "admin.notify_failed"
TPL_USER_EXPIRED: Final = "user.expired"
TPL_USER_LINK_CODE: Final = "user.link_code"
#: The one-time code of the trial flow (T16): sealed like the link code, opened at send time.
TPL_USER_TRIAL_CODE: Final = "user.trial_code"
TPL_USER_WELCOME: Final = "user.welcome"
#: A broadcast: its subject and body live in ``announcements`` (one text per send).
TPL_USER_ANNOUNCEMENT: Final = "user.announcement"

#: Delay before the next attempt after the n-th failed attempt (n = 1..5); the 6th failure is final.
RETRY_DELAYS_S: Final = (60, 300, 900, 3600, 10800)
MAX_ATTEMPTS: Final = len(RETRY_DELAYS_S) + 1

#: A ``sending`` row older than this is considered abandoned by a crashed sender (design 8.4).
STUCK_AFTER_S: Final = 300
CLAIM_LIMIT: Final = 20

#: Telegram failures before an e-mail copy is created, and the age after which a notification that
#: failed at least once is copied even with fewer failures (design 8.1).
FALLBACK_AFTER_FAILURES: Final = 3
FALLBACK_AFTER_S: Final = 600
#: Notifications older than this are never given a fallback by the sweep (stale by then).
FALLBACK_LOOKBACK_S: Final = 24 * 3600

#: Longest wait for one channel call in :func:`run_sender_once`; a hung call must not stall the
#: whole sender loop.
SEND_TIMEOUT_S: Final = 60.0

#: Shown in a stored body where the real link will be inserted at send time (design 8.4).
MASKED_LINK: Final = "ee3f…***"

#: Appended to the e-mail copy of a Telegram notification.
FALLBACK_NOTE: Final = (
    "Это резервная копия сообщения: Telegram не принял его, поэтому оно отправлено по e-mail."
)

#: Lower number = sent first.
ALERT_PRIORITY: Final[Mapping[str, int]] = {
    AlertSeverity.CRITICAL.value: 1,
    AlertSeverity.WARNING.value: 3,
    AlertSeverity.INFO.value: 5,
}
_PRIORITY_RESOLVED: Final = 5
_PRIORITY_DEVICE_OVER: Final = 3
_PRIORITY_NOTIFY_FAILED: Final = 4
_PRIORITY_DIGEST: Final = 7

_DEDUP_RE: Final = re.compile(r"[\x21-\x7e]{1,200}")
_MAX_CONTEXT_BYTES: Final = 64 * 1024
_MAX_ERROR_CHARS: Final = 500
_MAX_RECIPIENT_CHARS: Final = 512
_DETAIL_LINES_MAX: Final = 8
_DETAIL_VALUE_CHARS: Final = 200
#: Free-text fields of a message are cut to these lengths before they enter a context: a runaway
#: title must not make :func:`enqueue` raise inside the alert engine's transaction ("context too
#: large"), and Telegram takes 4096 characters at most.
_TITLE_CHARS: Final = 300
_FIELD_CHARS: Final = 200
_LINE_CHARS: Final = 300
DIGEST_LIST_LIMIT: Final = 15

_CHANNEL_NAMES_RU: Final[Mapping[str, str]] = {
    _TG_ADMIN: "Telegram администратору",
    _EMAIL_ADMIN: "e-mail администратору",
    _EMAIL_USER: "e-mail пользователю",
    _TG_USER: "Telegram пользователю",
}

AlertKind = Literal["fire", "resolve", "repeat"]


# ---------------------------------------------------------------------------------------------
# Recipients
# ---------------------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class AdminRecipients:
    """Where admin messages go: a Telegram chat id and/or e-mail addresses (from settings)."""

    telegram_chat_id: str | None = None
    emails: tuple[str, ...] = ()

    @classmethod
    def from_settings(cls, settings: Settings) -> AdminRecipients:
        """``[telegram] admin_chat_id`` and ``[smtp] admin_to`` of the configuration file."""
        chat = settings.telegram.admin_chat_id
        emails = tuple(addr.strip() for addr in settings.smtp.admin_to if addr.strip())
        return cls(telegram_chat_id=None if chat is None else str(chat), emails=emails)

    @property
    def email_recipient(self) -> str | None:
        """The comma-separated address list stored in ``notifications.recipient``."""
        return ",".join(self.emails) or None

    def recipient_for(self, channel: str) -> str | None:
        if channel == _TG_ADMIN:
            return self.telegram_chat_id or None
        if channel == _EMAIL_ADMIN:
            return self.email_recipient
        return None

    def primary(self) -> tuple[str, str] | None:
        """``(channel, recipient)`` for admin messages: Telegram if set, else e-mail, else None."""
        if self.telegram_chat_id:
            return _TG_ADMIN, self.telegram_chat_id
        if self.email_recipient:
            return _EMAIL_ADMIN, self.email_recipient
        return None


# ---------------------------------------------------------------------------------------------
# Rendering and masking helpers
# ---------------------------------------------------------------------------------------------


def _template_channel(channel: str) -> TemplateChannelName:
    return "telegram" if channel.startswith("tg_") else "email"


def _clean_error(text: str) -> str:
    return scrub_text(text, limit=_MAX_ERROR_CHARS)


def _masked_context(context: Mapping[str, Any]) -> dict[str, Any]:
    """JSON-safe copy of ``context`` with secrets masked and every link replaced by the mask."""
    masked = mask_secrets(dict(context))
    if not isinstance(masked, dict):  # pragma: no cover - mask_secrets of a dict is a dict
        raise TypeError("context must be a mapping")
    if "links" in context:
        raw = context["links"]
        entries = raw if isinstance(raw, list | tuple) else []
        masked["links"] = [
            {
                "label": mask_secrets(str(entry.get("label", "")))
                if isinstance(entry, Mapping)
                else "",
                "url": MASKED_LINK,
                "https_url": MASKED_LINK,
                "ru_blocked": bool(entry.get("ru_blocked", False))
                if isinstance(entry, Mapping)
                else False,
            }
            for entry in entries
        ]
    return masked


def _dump_context(masked: Mapping[str, Any]) -> str:
    text = json.dumps(masked, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    if len(text.encode("utf-8")) > _MAX_CONTEXT_BYTES:
        raise ValueError("notification context is too large")
    return text


async def _template_override(
    session: AsyncSession, template_key: str, kind: TemplateChannelName
) -> TemplateSource | None:
    """The admin-edited template of ``(key, channel)``, or None for the packaged default.

    A row with ``is_default`` set is ignored on purpose: it only mirrors the default text, and the
    packaged default may be newer.
    """
    row = await session.get(NotificationTemplate, (template_key, kind))
    if row is None or row.is_default:
        return None
    return TemplateSource(body=row.body, subject=row.subject)


async def _render_template(
    session: AsyncSession, channel: str, template_key: str, context: Mapping[str, Any]
) -> tuple[str | None, str]:
    """Render with the admin's template if there is one and it works, else the packaged default.

    A broken edited template must not stop an alert from being delivered: it falls back to the
    default (logged). An error of the default itself (a context without a required variable) is a
    programming error and raises :class:`TemplateRenderError`.
    """
    kind = _template_channel(channel)
    if template_key == TPL_USER_ANNOUNCEMENT and context.get("announcement_id") is not None:
        # The text of an announcement is the admin's text for that one send. A broken text must
        # not silently turn into the default announcement: the error is raised.
        announcement = await session.get(Announcement, context["announcement_id"])
        if announcement is None:
            raise TemplateRenderError("the announcement no longer exists")
        return render_source(
            TemplateSource(
                body=announcement.body, subject=announcement.subject if kind == "email" else None
            ),
            kind,
            context,
        )
    override = await _template_override(session, template_key, kind)
    if override is not None:
        try:
            return render_source(override, kind, context)
        except TemplateRenderError as exc:
            logger.warning(
                "edited template %s/%s failed (%s); using the default", template_key, kind, exc
            )
    return render(template_key, kind, context)


def _mask_text(text: str | None) -> str | None:
    if text is None:
        return None
    masked = mask_secrets(text)
    return masked if isinstance(masked, str) else str(masked)


# ---------------------------------------------------------------------------------------------
# enqueue
# ---------------------------------------------------------------------------------------------


def _check_dedup_key(dedup_key: str) -> None:
    if not isinstance(dedup_key, str) or _DEDUP_RE.fullmatch(dedup_key) is None:
        raise ValueError("dedup_key must be 1-200 printable ASCII characters without spaces")


def _check_recipient(recipient: str | None) -> str:
    if (
        not isinstance(recipient, str)
        or not recipient.strip()
        or len(recipient) > _MAX_RECIPIENT_CHARS
        or any(ord(ch) < 32 or ord(ch) == 127 for ch in recipient)
    ):
        raise ValueError("recipient is missing or malformed")
    return recipient.strip()


async def _insert(
    session: AsyncSession,
    *,
    channel: str | NotificationChannel,
    template_key: str,
    context: Mapping[str, Any],
    dedup_key: str,
    recipient: str | None,
    priority: int,
    not_before: int | None,
    user_id: int | None,
    alert_id: int | None,
    ref_expires_at: int | None,
    include_links: bool,
    reply_to: str | None,
    suppress_reason: str | None,
    fallback_for: int | None,
    body_suffix: str | None,
    admin: AdminRecipients | None,
    now: int,
) -> Notification | None:
    channel_value = NotificationChannel(channel).value
    _check_dedup_key(dedup_key)
    if recipient is None and admin is not None and channel_value in ADMIN_CHANNELS:
        recipient = admin.recipient_for(channel_value)
    if suppress_reason and (recipient is None or not recipient.strip()):
        # "No address" is itself a reason to suppress (design 8.1): the row documents that the
        # message was not sent, and the column is NOT NULL.
        recipient_value = ""
    else:
        recipient_value = _check_recipient(recipient)
    existing = await session.scalar(
        select(Notification.id).where(Notification.dedup_key == dedup_key)
    )
    if existing is not None:
        return None
    masked = _masked_context(context)
    context_json = _dump_context(masked)
    subject, body = await _render_template(session, channel_value, template_key, masked)
    if body_suffix:
        body = f"{body}\n\n{body_suffix}"
    statement = (
        sqlite_insert(Notification)
        .values(
            channel=channel_value,
            recipient=recipient_value,
            user_id=user_id,
            alert_id=alert_id,
            template_key=template_key,
            context_json=context_json,
            include_links=bool(include_links),
            ref_expires_at=ref_expires_at,
            subject=_mask_text(subject),
            body=_mask_text(body) or "",
            dedup_key=dedup_key,
            status=_SUPPRESSED if suppress_reason else _PENDING,
            priority=int(priority),
            not_before=now if not_before is None else int(not_before),
            attempts=0,
            last_error=_clean_error(suppress_reason) if suppress_reason else None,
            reply_to_msg_id=reply_to,
            fallback_for=fallback_for,
            created_at=now,
        )
        .on_conflict_do_nothing(index_elements=["dedup_key"])
        .returning(Notification.id)
    )
    new_id = (await session.execute(statement)).scalar_one_or_none()
    if new_id is None:  # lost a race with another producer of the same event
        return None
    return await session.get(Notification, new_id)


async def enqueue(
    session: AsyncSession,
    *,
    channel: str | NotificationChannel,
    template_key: str,
    context: Mapping[str, Any],
    dedup_key: str,
    recipient: str | None = None,
    priority: int = 5,
    not_before: int | None = None,
    user_id: int | None = None,
    alert_id: int | None = None,
    ref_expires_at: int | None = None,
    include_links: bool = False,
    reply_to: str | None = None,
    suppress_reason: str | None = None,
    admin: AdminRecipients | None = None,
    now: int,
) -> Notification | None:
    """Queue one notification; ``None`` when ``dedup_key`` already exists (nothing is changed).

    ``context`` holds the template variables. It is stored masked (``mask_secrets``), with every
    entry of ``links`` reduced to its label and :data:`MASKED_LINK`: raw links are never stored.
    ``subject`` and ``body`` are rendered now (the admin's edited template for ``(key, channel)`` if
    there is one, else the packaged default) and stored masked; a notification with
    ``include_links`` is rendered again at send time with the real links.

    ``recipient`` is a Telegram chat id or comma-separated e-mail addresses. For an admin channel
    it may be omitted when ``admin`` is given. ``suppress_reason`` stores the row as ``suppressed``
    (design 8.1: no address, ``notify_email`` off, quiet hours), which is never sent; such a row
    may have no recipient at all (it is stored as ``''``). ``priority`` lower = sooner. The caller
    owns the transaction and commits.
    """
    return await _insert(
        session,
        channel=channel,
        template_key=template_key,
        context=context,
        dedup_key=dedup_key,
        recipient=recipient,
        priority=priority,
        not_before=not_before,
        user_id=user_id,
        alert_id=alert_id,
        ref_expires_at=ref_expires_at,
        include_links=include_links,
        reply_to=reply_to,
        suppress_reason=suppress_reason,
        fallback_for=None,
        body_suffix=None,
        admin=admin,
        now=now,
    )


# ---------------------------------------------------------------------------------------------
# Claim, results, recovery
# ---------------------------------------------------------------------------------------------


def _notification_id(notification: Notification | int) -> int:
    return notification if isinstance(notification, int) else notification.id


async def claim_due(
    session: AsyncSession, now: int, limit: int = CLAIM_LIMIT
) -> list[Notification]:
    """Atomically move up to ``limit`` due ``pending`` rows to ``sending`` and return them.

    A row is due when ``not_before <= now`` and ``next_attempt_at`` is unset or ``<= now``. The
    claim is one ``UPDATE ... WHERE id IN (SELECT ... ORDER BY priority, not_before, id LIMIT n)
    AND status = 'pending'``, which SQLite runs under the write lock, so two senders can never
    claim the same row. The result is in send order.
    """
    limit = max(limit, 0)  # a negative LIMIT means "no limit" in SQLite
    due = (
        select(Notification.id)
        .where(
            Notification.status == _PENDING,
            Notification.not_before <= now,
            or_(Notification.next_attempt_at.is_(None), Notification.next_attempt_at <= now),
        )
        .order_by(Notification.priority, Notification.not_before, Notification.id)
        .limit(limit)
    )
    claim = (
        update(Notification)
        .where(Notification.id.in_(due), Notification.status == _PENDING)
        .values(status=_SENDING, claimed_at=now)
        .returning(Notification.id)
        .execution_options(synchronize_session=False)
    )
    ids = list((await session.execute(claim)).scalars())
    if not ids:
        return []
    rows = (
        (
            await session.execute(
                select(Notification)
                .where(Notification.id.in_(ids))
                .execution_options(populate_existing=True)
            )
        )
        .scalars()
        .all()
    )
    return sorted(rows, key=lambda n: (n.priority, n.not_before, n.id))


async def mark_sent(
    session: AsyncSession,
    notification: Notification | int,
    *,
    provider_msg_id: str | None,
    now: int,
) -> bool:
    """Record a successful delivery. False when the row is not in a state that can become sent.

    Accepted from ``sending`` and also from ``pending``/``unknown`` (a recovered row whose original
    send completed late): the delivery is a fact, and recording it prevents a duplicate. When a
    ``tg_admin`` alert-fired message is sent, its provider id is stored in ``alerts.tg_message_id``
    so the resolved message can reply to it.
    """
    row = await session.get(Notification, _notification_id(notification), populate_existing=True)
    if row is None or row.status not in (_SENDING, _PENDING, _UNKNOWN):
        return False
    row.status = _SENT
    row.sent_at = now
    row.attempts += 1
    row.next_attempt_at = None
    row.provider_msg_id = str(provider_msg_id)[:255] if provider_msg_id else None
    if (
        row.channel == _TG_ADMIN
        and row.template_key == TPL_ALERT_FIRED
        and row.alert_id is not None
        and row.provider_msg_id
    ):
        alert = await session.get(Alert, row.alert_id)
        if alert is not None:
            alert.tg_message_id = row.provider_msg_id
    await session.flush()
    return True


@dataclass(frozen=True, slots=True)
class FailureOutcome:
    """What :func:`mark_failed` decided: the new status, attempts made and the next attempt time."""

    status: str
    attempts: int
    next_attempt_at: int | None


async def mark_failed(
    session: AsyncSession,
    notification: Notification | int,
    *,
    error: str,
    kind: ErrorKind = "transient",
    retry_after: int | None = None,
    now: int,
) -> FailureOutcome | None:
    """Record a failed attempt of a ``sending`` row; ``None`` if it is not ``sending`` any more.

    Retry arithmetic: the n-th failed attempt schedules the next one after ``RETRY_DELAYS_S[n-1]``
    (1 min, 5 min, 15 min, 1 h, 3 h; at least ``retry_after`` for ``rate_limited``); the 6th
    failure, and any ``permanent`` one, ends in ``failed``.
    """
    row = await session.get(Notification, _notification_id(notification), populate_existing=True)
    if row is None or row.status != _SENDING:
        return None
    row.attempts += 1
    row.last_error = _clean_error(error)
    if kind == "permanent" or row.attempts >= MAX_ATTEMPTS:
        row.status = _FAILED
        row.next_attempt_at = None
    else:
        delay = RETRY_DELAYS_S[row.attempts - 1]
        if kind == "rate_limited" and retry_after:
            delay = max(delay, int(retry_after))
        row.status = _PENDING
        row.next_attempt_at = now + delay
    await session.flush()
    return FailureOutcome(row.status, row.attempts, row.next_attempt_at)


async def mark_cancelled(
    session: AsyncSession, notification: Notification | int, *, reason: str, now: int
) -> bool:
    """Cancel a ``sending`` or ``pending`` row (it is no longer worth sending)."""
    row = await session.get(Notification, _notification_id(notification), populate_existing=True)
    if row is None or row.status not in (_SENDING, _PENDING):
        return False
    row.status = _CANCELLED
    row.next_attempt_at = None
    row.last_error = _clean_error(reason)
    await session.flush()
    return True


@dataclass(frozen=True, slots=True)
class RecoveryReport:
    """Ids touched by :func:`recover_stuck`."""

    requeued: tuple[int, ...] = ()
    unknown: tuple[int, ...] = ()
    failed: tuple[int, ...] = ()


async def recover_stuck(session: AsyncSession, now: int) -> RecoveryReport:
    """Resolve ``sending`` rows claimed more than ``STUCK_AFTER_S`` (5 minutes) ago (design 8.4).

    * admin channels go back to ``pending`` (at-least-once); the interrupted attempt counts, and a
      row that has used its 6 attempts becomes ``failed`` instead, so a message that crashes the
      sender cannot loop forever;
    * user channels become ``unknown`` and are never resent: the message may have been delivered,
      and a duplicate reminder to a user is worse than a missing one.
    """
    rows = (
        (
            await session.execute(
                select(Notification)
                .where(
                    Notification.status == _SENDING,
                    or_(
                        Notification.claimed_at.is_(None),
                        Notification.claimed_at < now - STUCK_AFTER_S,
                    ),
                )
                .order_by(Notification.id)
                .execution_options(populate_existing=True)
            )
        )
        .scalars()
        .all()
    )
    requeued: list[int] = []
    unknown: list[int] = []
    failed: list[int] = []
    for row in rows:
        if row.channel in ADMIN_CHANNELS:
            row.attempts += 1
            if row.attempts >= MAX_ATTEMPTS:
                row.status = _FAILED
                row.last_error = "interrupted before the result was recorded; attempts exhausted"
                failed.append(row.id)
            else:
                row.status = _PENDING
                row.next_attempt_at = None
                row.last_error = "interrupted before the result was recorded; will be resent"
                requeued.append(row.id)
        else:
            row.status = _UNKNOWN
            row.last_error = "interrupted before the result was recorded; not resent"
            unknown.append(row.id)
    await session.flush()
    return RecoveryReport(tuple(requeued), tuple(unknown), tuple(failed))


# ---------------------------------------------------------------------------------------------
# Pre-send check
# ---------------------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class PresendVerdict:
    """Result of :func:`presend_check`: ``valid``, or cancelled with a ``reason``."""

    valid: bool
    reason: str | None = None

    @property
    def cancelled(self) -> bool:
        return not self.valid


_VALID: Final = PresendVerdict(True)


def _cancel(reason: str) -> PresendVerdict:
    return PresendVerdict(False, reason)


async def presend_check(
    session: AsyncSession, notification: Notification, now: int
) -> PresendVerdict:
    """Is ``notification`` still worth sending at ``now``? (design 8.4)

    * ``ref_expires_at`` set: cancelled unless the user exists, is ``active`` and still has exactly
      that expiry (a renewal, a rollback or a deletion cancels pending reminders);
    * ``user.expired``: additionally ``expires_at <= now`` (a message must not announce an expiry
      that has not happened) and the user must exist;
    * ``user.welcome`` and ``user.announcement``: the user must exist and be ``active`` (links of
      a disabled or deleted user are useless, and the sender could not resolve them);
    * ``tg_user``: cancelled unless the user is still linked to exactly that Telegram id;
    * ``admin.alert_repeat``: cancelled when the alert is gone, no longer ``firing``,
      acknowledged or muted at ``now`` (the reminder is for unacknowledged open alerts only).
    """
    user: User | None = None
    needs_user = notification.ref_expires_at is not None or notification.template_key in (
        TPL_USER_EXPIRED,
        TPL_USER_WELCOME,
        TPL_USER_ANNOUNCEMENT,
    )
    if needs_user:
        user = (
            await session.get(User, notification.user_id, populate_existing=True)
            if notification.user_id is not None
            else None
        )
        if user is None:
            return _cancel("the user no longer exists")
    if (
        notification.template_key in (TPL_USER_WELCOME, TPL_USER_ANNOUNCEMENT)
        and user is not None
        and (user.status != UserStatus.ACTIVE.value or user.is_system)
    ):
        return _cancel("the user is no longer active")
    if notification.ref_expires_at is not None and user is not None:
        if user.status != UserStatus.ACTIVE.value:
            return _cancel("the user is no longer active")
        if user.expires_at != notification.ref_expires_at:
            return _cancel("the expiry date changed")
    if (
        notification.template_key == TPL_USER_EXPIRED
        and user is not None
        and (user.expires_at is None or user.expires_at > now)
    ):
        return _cancel("the user has not expired")
    if notification.channel == _TG_USER:
        # Links only to the linked id: an unlink or a re-link since the message was queued must
        # not send it to the old account.
        account = (
            await session.get(User, notification.user_id, populate_existing=True)
            if notification.user_id is not None
            else None
        )
        if account is None or str(account.telegram_user_id) != notification.recipient:
            return _cancel("the Telegram account of the user changed")
    if notification.template_key == TPL_ALERT_REPEAT:
        alert = (
            await session.get(Alert, notification.alert_id, populate_existing=True)
            if notification.alert_id is not None
            else None
        )
        if alert is None:
            return _cancel("the alert no longer exists")
        if alert.state != AlertState.FIRING.value:
            return _cancel("the alert is no longer firing")
        if alert.acked_at is not None:
            return _cancel("the alert was acknowledged")
        if alert.muted_until is not None and alert.muted_until > now:
            return _cancel("the alert is muted")
    return _VALID


# ---------------------------------------------------------------------------------------------
# Fallback (design 8.1)
# ---------------------------------------------------------------------------------------------


def needs_fallback(notification: Notification, now: int, *, outage: bool = False) -> bool:
    """Should this ``tg_admin`` (or ``tg_user``) notification get an e-mail copy now? (pure)

    A ``tg_user`` notification qualifies only when it is ``failed``. A ``tg_admin`` one: yes when
    it is ``failed`` (permanent error or 6 failures), or ``pending`` after at least one
    failure and either 3 or more failures happened, it has been due for more than 10 minutes
    (strictly: ``now - not_before > 600``) or Telegram as a whole is in an ``outage`` (see
    :func:`telegram_outage`: the channel, not just this message, has been failing for more than 10
    minutes, so a message that arrived late in the outage need not wait for three failures of its
    own). Fallback copies and other channels never qualify.
    """
    if notification.channel == _TG_USER and notification.fallback_for is None:
        # A user message is never copied while Telegram may still deliver it (a duplicate reminder
        # is worse than a late one): only a final failure (403 / chat not found, or 6 failures)
        # leads to the e-mail copy.
        return notification.status == _FAILED
    if notification.channel != _TG_ADMIN or notification.fallback_for is not None:
        return False
    if notification.status == _FAILED:
        return True
    if notification.status == _PENDING and notification.attempts >= 1:
        return (
            outage
            or notification.attempts >= FALLBACK_AFTER_FAILURES
            or now - notification.not_before > FALLBACK_AFTER_S
        )
    return False


async def telegram_outage(session: AsyncSession, now: int) -> bool:
    """Has Telegram been unavailable for more than 10 minutes? (design 8.1)

    True when some ``tg_admin`` notification has failed at least once and is still waiting for its
    retry although it became due more than ``FALLBACK_AFTER_S`` seconds ago: nothing got through
    for that long. A permanent failure (a wrong chat id) does not count; it is one message's
    problem and falls back on its own.
    """
    oldest = await session.scalar(
        select(func.min(Notification.not_before)).where(
            Notification.channel == _TG_ADMIN,
            Notification.fallback_for.is_(None),
            Notification.status == _PENDING,
            Notification.attempts >= 1,
        )
    )
    return oldest is not None and now - oldest > FALLBACK_AFTER_S


async def create_fallback(
    session: AsyncSession, original: Notification, now: int, recipients: AdminRecipients
) -> Notification | None:
    """Create the ``email_admin`` copy of ``original`` (``fb:{id}``).

    Returns None when the copy already exists, no admin e-mail address is configured or the copy
    cannot be built (logged; never raised, so one bad row cannot stop the sender).

    The copy is rendered with the e-mail template of the same key from the original's stored
    (masked) context and ends with :data:`FALLBACK_NOTE`. It is due immediately and keeps the
    original's priority.
    """
    if original.channel == _TG_USER:
        return await _create_user_fallback(session, original, now)
    email = recipients.email_recipient
    if email is None:
        return None
    try:
        return await _insert(
            session,
            channel=_EMAIL_ADMIN,
            template_key=original.template_key,
            context=_load_context(original),
            dedup_key=f"fb:{original.id}",
            recipient=email,
            priority=original.priority,
            not_before=now,
            user_id=original.user_id,
            alert_id=original.alert_id,
            ref_expires_at=original.ref_expires_at,
            include_links=False,
            reply_to=None,
            suppress_reason=None,
            fallback_for=original.id,
            body_suffix=FALLBACK_NOTE,
            admin=None,
            now=now,
        )
    except (TemplateRenderError, ValueError) as exc:
        # A copy that cannot be built (a corrupted stored context, an e-mail address that the
        # check refuses) must not abort the sender cycle or roll back the result of the failed
        # attempt that triggered it: the original keeps its own retries and the failure stays
        # visible in the journal.
        logger.warning("notification %s: no e-mail fallback (%s)", original.id, type(exc).__name__)
        return None


async def _create_user_fallback(
    session: AsyncSession, original: Notification, now: int
) -> Notification | None:
    """The ``email_user`` copy of a failed ``tg_user`` message (``fb:{id}``), or ``None``.

    The address and the ``notify_email`` switch are the user's *current* ones; without a usable
    address nothing is created (the failure stays in the journal and the admin is told). The copy
    keeps ``ref_expires_at`` (the same pre-send validity rules apply) and is not sent in quiet
    hours. Nothing is created when the message already has its own e-mail sibling row
    (``dedup_key + ":email"``, any status).
    """
    from mtpanel.domain.user_notices import EMAIL_KEY_SUFFIX, defer_quiet, resolve_delivery

    if original.user_id is None or original.template_key == TPL_USER_ANNOUNCEMENT:
        # an announcement is not copied: e-mail is a separate row (or the user opted out)
        return None
    sibling = await session.scalar(
        select(Notification.id).where(
            Notification.dedup_key == original.dedup_key + EMAIL_KEY_SUFFIX
        )
    )
    if sibling is not None:
        return None
    user = await session.get(User, original.user_id)
    if user is None:
        return None
    delivery = resolve_delivery(user.email, bool(user.notify_email))
    if delivery.suppressed:
        return None
    try:
        return await _insert(
            session,
            channel=_EMAIL_USER,
            template_key=original.template_key,
            context=_load_context(original),
            dedup_key=f"fb:{original.id}",
            recipient=delivery.recipient,
            priority=original.priority,
            not_before=defer_quiet(now),
            user_id=original.user_id,
            alert_id=None,
            ref_expires_at=original.ref_expires_at,
            # the welcome message: the copy gets the links at send time like the original
            include_links=bool(original.include_links),
            reply_to=None,
            suppress_reason=None,
            fallback_for=original.id,
            body_suffix=FALLBACK_NOTE,
            admin=None,
            now=now,
        )
    except (TemplateRenderError, ValueError) as exc:
        logger.warning("notification %s: no e-mail fallback (%s)", original.id, type(exc).__name__)
        return None


async def _ensure_user_fallbacks(session: AsyncSession, now: int) -> list[Notification]:
    """The sweep for ``tg_user`` rows that failed for good and have no e-mail copy yet."""
    copy = aliased(Notification)
    has_copy = select(copy.id).where(copy.fallback_for == Notification.id).correlate(Notification)
    rows = (
        (
            await session.execute(
                select(Notification)
                .where(
                    Notification.channel == _TG_USER,
                    Notification.fallback_for.is_(None),
                    Notification.status == _FAILED,
                    Notification.not_before >= now - FALLBACK_LOOKBACK_S,
                    ~has_copy.exists(),
                )
                .order_by(Notification.id)
                .execution_options(populate_existing=True)
            )
        )
        .scalars()
        .all()
    )
    created: list[Notification] = []
    for row in rows:
        made = await _create_user_fallback(session, row, now)
        if made is not None:
            created.append(made)
    return created


async def ensure_fallbacks(
    session: AsyncSession, now: int, recipients: AdminRecipients
) -> list[Notification]:
    """Create the missing e-mail copies of ``tg_admin`` / ``tg_user`` notifications (sweep)."""
    created_users = await _ensure_user_fallbacks(session, now)
    if recipients.email_recipient is None:
        return created_users
    copy = aliased(Notification)
    has_copy = select(copy.id).where(copy.fallback_for == Notification.id).correlate(Notification)
    candidates = (
        (
            await session.execute(
                select(Notification)
                .where(
                    Notification.channel == _TG_ADMIN,
                    Notification.fallback_for.is_(None),
                    Notification.status.in_((_PENDING, _FAILED)),
                    Notification.not_before >= now - FALLBACK_LOOKBACK_S,
                    ~has_copy.exists(),
                )
                .order_by(Notification.id)
                .execution_options(populate_existing=True)
            )
        )
        .scalars()
        .all()
    )
    created: list[Notification] = []
    outage = await telegram_outage(session, now) if candidates else False
    for row in candidates:
        if needs_fallback(row, now, outage=outage):
            made = await create_fallback(session, row, now, recipients)
            if made is not None:
                created.append(made)
    return [*created_users, *created]


def _load_context(notification: Notification) -> dict[str, Any]:
    try:
        data = json.loads(notification.context_json)
    except ValueError:
        return {}
    return data if isinstance(data, dict) else {}


# ---------------------------------------------------------------------------------------------
# Alert messages
# ---------------------------------------------------------------------------------------------


def _details_lines(details_json: str | None) -> list[str]:
    """Up to ``_DETAIL_LINES_MAX`` short lines from ``alerts.details_json`` (dict or list)."""
    if not details_json:
        return []
    try:
        data = json.loads(details_json)
    except ValueError:
        return []
    lines: list[str] = []
    if isinstance(data, dict):
        for key, value in data.items():
            if value is None or value == "" or value == []:
                continue
            lines.append(f"{key}: {value}")
    elif isinstance(data, list):
        lines.extend(str(item) for item in data if item not in (None, ""))
    elif isinstance(data, str | int | float) and not isinstance(data, bool) and data != "":
        lines.append(str(data))
    shown = [_shorten(line, _DETAIL_VALUE_CHARS) for line in lines[:_DETAIL_LINES_MAX]]
    if len(lines) > _DETAIL_LINES_MAX:
        shown.append(f"… и ещё {len(lines) - _DETAIL_LINES_MAX}")
    return shown


def _shorten(text: str, limit: int) -> str:
    one_line = " ".join(text.split())
    return one_line if len(one_line) <= limit else one_line[: limit - 1] + "…"


def alert_context(alert: Alert, now: int, repeat_no: int | None = None) -> dict[str, Any]:
    """Template variables of the three ``admin.alert_*`` messages (pure)."""
    severity = alert.severity if alert.severity in SEVERITY_MARKS else AlertSeverity.INFO.value
    started = alert.fired_at if alert.fired_at is not None else alert.first_at
    ended = alert.resolved_at if alert.resolved_at is not None else now
    return {
        "alert_id": alert.id,
        "rule": _shorten(alert.rule, _FIELD_CHARS),
        "subject_key": _shorten(alert.subject_key, _FIELD_CHARS),
        "severity": severity,
        "severity_mark": SEVERITY_MARKS[severity],
        "severity_word": SEVERITY_WORDS[severity],
        "title": _shorten(alert.title, _TITLE_CHARS),
        "details_lines": _details_lines(alert.details_json),
        "fired_at_text": format_dt_msk(started),
        "resolved_at_text": format_dt_msk(alert.resolved_at)
        if alert.resolved_at is not None
        else "",
        "duration_text": format_duration_ru(ended - started),
        "repeat_no": repeat_no or 0,
        "transitions": alert.transitions,
    }


class AlertSink:
    """The notification sink of the alert engine (``domain/alerts.py``).

    Bind one to the engine's session and a clock::

        sink = AlertSink(session, AdminRecipients.from_settings(settings), clock)
        await sink.enqueue("fire", alert)

    Its rows join the engine's transaction, so a message exists exactly when the state change that
    caused it was committed. Dedup keys: ``alert:{id}:fire``, ``alert:{id}:resolve``,
    ``alert:{id}:repeat:{n}``; a re-fire of the same alert row inside the cooldown therefore sends
    nothing new. The resolved message replies to the fire message (``alerts.tg_message_id``; if the
    fire message has not been sent yet, the sender fills the reply target in at send time).
    Messages go to Telegram when a chat is configured, else to e-mail; with neither configured
    nothing is queued (logged), the alert stays visible in the panel.
    """

    _TEMPLATES: Final[Mapping[str, str]] = {
        "fire": TPL_ALERT_FIRED,
        "resolve": TPL_ALERT_RESOLVED,
        "repeat": TPL_ALERT_REPEAT,
    }

    def __init__(self, session: AsyncSession, recipients: AdminRecipients, clock: Clock) -> None:
        self._session = session
        self._recipients = recipients
        self._clock = clock

    async def enqueue(self, kind: AlertKind, alert: Alert, repeat_no: int | None = None) -> None:
        if kind not in self._TEMPLATES:
            raise ValueError(f"unknown alert message kind: {kind!r}")
        if alert.id is None:
            raise ValueError("the alert must be flushed (it has no id yet)")
        if kind == "repeat":
            if isinstance(repeat_no, bool) or not isinstance(repeat_no, int) or repeat_no < 1:
                raise ValueError("a repeat message needs repeat_no >= 1")
            dedup_key = f"alert:{alert.id}:repeat:{repeat_no}"
        else:
            dedup_key = f"alert:{alert.id}:{kind}"
        target = self._recipients.primary()
        if target is None:
            logger.warning("alert %s: no admin recipient configured, message not queued", alert.id)
            return
        channel, recipient = target
        now = self._clock.now()
        priority = (
            _PRIORITY_RESOLVED if kind == "resolve" else ALERT_PRIORITY.get(alert.severity, 5)
        )
        await enqueue(
            self._session,
            channel=channel,
            template_key=self._TEMPLATES[kind],
            context=alert_context(alert, now, repeat_no),
            dedup_key=dedup_key,
            recipient=recipient,
            priority=priority,
            alert_id=alert.id,
            reply_to=alert.tg_message_id if kind == "resolve" and channel == _TG_ADMIN else None,
            now=now,
        )


# ---------------------------------------------------------------------------------------------
# Device overage, failed notifications, digest
# ---------------------------------------------------------------------------------------------


async def enqueue_device_over(
    session: AsyncSession,
    *,
    recipients: AdminRecipients,
    episode_id: int,
    username: str,
    display_name: str,
    devices: int,
    allowed: int,
    started_at: int,
    max_devices: int | None = None,
    user_id: int | None = None,
    now: int,
) -> Notification | None:
    """Notify the admin about a device overage episode (``device_overages`` row ``episode_id``).

    The first notice of an episode has ``max_devices=None`` and the key ``devover:{id}``; when the
    sustained maximum grows, call again with ``max_devices=n`` (the new maximum, also the number
    shown) for the key ``devover:{id}:max:{n}``. It only informs: connections are never limited.
    """
    target = recipients.primary()
    if target is None:
        logger.warning("device overage %s: no admin recipient configured", episode_id)
        return None
    channel, recipient = target
    escalated = max_devices is not None
    shown = max_devices if max_devices is not None else devices
    dedup_key = f"devover:{episode_id}:max:{max_devices}" if escalated else f"devover:{episode_id}"
    return await enqueue(
        session,
        channel=channel,
        template_key=TPL_DEVICE_OVER,
        context={
            "name": _shorten(display_name, _FIELD_CHARS),
            "username": _shorten(username, _FIELD_CHARS),
            "devices": shown,
            "allowed": allowed,
            "since_text": format_dt_msk(started_at),
            "escalated": escalated,
            "episode_id": episode_id,
        },
        dedup_key=dedup_key,
        recipient=recipient,
        priority=_PRIORITY_DEVICE_OVER,
        user_id=user_id,
        now=now,
    )


async def enqueue_notify_failed(
    session: AsyncSession,
    failed: Notification,
    *,
    recipients: AdminRecipients,
    user_name: str | None = None,
    now: int,
) -> Notification | None:
    """Tell the admin that ``failed`` (a final ``failed`` row) could not be delivered.

    Key ``nfail:{id}``. Never created for admin messages (they have the e-mail fallback and a
    failed admin message about a failed admin message would loop) nor for ``admin.notify_failed``
    itself.
    """
    if failed.channel in ADMIN_CHANNELS or failed.template_key == TPL_NOTIFY_FAILED:
        return None
    target = recipients.primary()
    if target is None:
        return None
    channel, recipient = target
    return await enqueue(
        session,
        channel=channel,
        template_key=TPL_NOTIFY_FAILED,
        context={
            "notification_id": failed.id,
            "channel_name": _CHANNEL_NAMES_RU.get(failed.channel, failed.channel),
            "recipient": failed.recipient,
            "template_key": failed.template_key,
            "attempts": failed.attempts,
            "error": failed.last_error or "",
            "user_name": _shorten(user_name or "", _FIELD_CHARS),
        },
        dedup_key=f"nfail:{failed.id}",
        recipient=recipient,
        priority=_PRIORITY_NOTIFY_FAILED,
        user_id=failed.user_id,
        now=now,
    )


@dataclass(frozen=True, slots=True)
class FailedNotification:
    """A final-failed notification, for the ``notify_failed`` alert rule and the journal."""

    id: int
    channel: str
    template_key: str
    recipient: str
    attempts: int
    last_error: str | None
    user_id: int | None
    last_attempt_at: int | None


async def recent_failures(
    session: AsyncSession, *, since: int, limit: int = 50
) -> list[FailedNotification]:
    """Final-failed notifications whose last attempt began at or after ``since``, newest first."""
    rows = (
        (
            await session.execute(
                select(Notification)
                .where(Notification.status == _FAILED, Notification.claimed_at >= since)
                .order_by(Notification.claimed_at.desc(), Notification.id.desc())
                .limit(limit)
            )
        )
        .scalars()
        .all()
    )
    return [
        FailedNotification(
            id=row.id,
            channel=row.channel,
            template_key=row.template_key,
            recipient=row.recipient,
            attempts=row.attempts,
            last_error=row.last_error,
            user_id=row.user_id,
            last_attempt_at=row.claimed_at,
        )
        for row in rows
    ]


@dataclass(frozen=True, slots=True)
class DigestUser:
    name: str
    username: str
    expires_at: int
    plan_name: str | None = None


@dataclass(frozen=True, slots=True)
class DigestOverage:
    name: str
    username: str
    devices: int
    allowed: int
    started_at: int


@dataclass(frozen=True, slots=True)
class DigestAlert:
    severity: str
    title: str
    since: int
    state_note: str = ""


@dataclass(frozen=True, slots=True)
class DigestData:
    """Everything the daily digest reports (design 8.2, 8.3), already selected."""

    day: date
    expiring_today: tuple[DigestUser, ...] = ()
    expiring_tomorrow: tuple[DigestUser, ...] = ()
    expired_yesterday: tuple[DigestUser, ...] = ()
    overages: tuple[DigestOverage, ...] = ()
    alerts: tuple[DigestAlert, ...] = ()

    @property
    def is_quiet(self) -> bool:
        return not (
            self.expiring_today
            or self.expiring_tomorrow
            or self.expired_yesterday
            or self.overages
            or self.alerts
        )


def _user_line(user: DigestUser) -> str:
    clock = msk_dt(user.expires_at).strftime("%H:%M")
    plan = f", тариф «{user.plan_name}»" if user.plan_name else ""
    return _shorten(f"{user.name} ({user.username}): {clock} МСК{plan}", _LINE_CHARS)


def _overage_line(item: DigestOverage) -> str:
    word = plural_ru(item.devices, "устройство", "устройства", "устройств")
    return _shorten(
        f"{item.name} ({item.username}): {item.devices} {word} при лимите {item.allowed}, "
        f"с {format_dt_msk(item.started_at)}",
        _LINE_CHARS,
    )


_SEVERITY_ORDER: Final = (
    AlertSeverity.CRITICAL.value,
    AlertSeverity.WARNING.value,
    AlertSeverity.INFO.value,
)


def _severity_rank(severity: str) -> int:
    """Sort key of the digest's alert list: critical first, then warning, info, anything else."""
    return _SEVERITY_ORDER.index(severity) if severity in _SEVERITY_ORDER else len(_SEVERITY_ORDER)


def _alert_line(item: DigestAlert) -> str:
    mark = SEVERITY_MARKS.get(item.severity, SEVERITY_MARKS["info"])
    note = f", {item.state_note}" if item.state_note else ""
    return _shorten(f"{mark} {item.title} (с {format_dt_msk(item.since)}{note})", _LINE_CHARS)


def digest_context(data: DigestData) -> dict[str, Any]:
    """Template variables of ``admin.digest`` (pure). Lists are cut to ``DIGEST_LIST_LIMIT``."""
    sections: dict[str, list[str]] = {
        "expiring_today": [_user_line(u) for u in data.expiring_today],
        "expiring_tomorrow": [_user_line(u) for u in data.expiring_tomorrow],
        "expired_yesterday": [_user_line(u) for u in data.expired_yesterday],
        "overages": [_overage_line(o) for o in data.overages],
        "alerts": [_alert_line(a) for a in data.alerts],
    }
    context: dict[str, Any] = {"day_text": format_date_ru(data.day), "quiet": data.is_quiet}
    for name, lines in sections.items():
        context[name] = lines[:DIGEST_LIST_LIMIT]
        context[f"{name}_total"] = len(lines)
        context[f"{name}_more"] = max(len(lines) - DIGEST_LIST_LIMIT, 0)
    parts = [
        (len(data.expiring_today), "истекают сегодня"),
        (len(data.expiring_tomorrow), "завтра"),
        (len(data.expired_yesterday), "истекли вчера"),
        (len(data.overages), "превышений устройств"),
        (len(data.alerts), "открытых тревог"),
    ]
    context["headline"] = "; ".join(f"{label}: {count}" for count, label in parts if count)
    return context


def _msk_midnight(day: date) -> int:
    return int(datetime.combine(day, time(0, 0), tzinfo=MSK).timestamp())


async def _users_expiring_between(
    session: AsyncSession, start: int, end: int
) -> tuple[DigestUser, ...]:
    result = await session.execute(
        select(User, Plan.name)
        .outerjoin(Plan, Plan.id == User.plan_id)
        .where(
            User.status == UserStatus.ACTIVE.value,
            User.is_system.is_(False),
            User.expires_at.is_not(None),
            User.expires_at >= start,
            User.expires_at < end,
        )
        .order_by(User.expires_at, User.username)
    )
    return tuple(
        DigestUser(
            name=user.display_name or user.username,
            username=user.username,
            expires_at=int(user.expires_at),
            plan_name=plan_name,
        )
        for user, plan_name in result.all()
        if user.expires_at is not None  # always true: the query selects set expiries only
    )


async def collect_digest(session: AsyncSession, now: int) -> DigestData:
    """Select the digest data for the Moscow day containing ``now`` (read-only).

    "Today", "tomorrow" and "yesterday" are Moscow calendar days; only ``active`` non-system users
    count (a renewed user left the "expired yesterday" list because the expiry moved). Overages are
    the open ``device_overages`` episodes, alerts the ``firing`` ones.
    """
    today = expiry_date(now)
    day_start = _msk_midnight(today)
    day_end = _msk_midnight(today + timedelta(days=1))
    after_tomorrow = _msk_midnight(today + timedelta(days=2))
    yesterday_start = _msk_midnight(today - timedelta(days=1))
    overage_rows = (
        await session.execute(
            select(DeviceOverage, User)
            .outerjoin(User, User.id == DeviceOverage.user_id)
            .where(DeviceOverage.ended_at.is_(None))
            .order_by(DeviceOverage.started_at, DeviceOverage.id)
        )
    ).all()
    overages = tuple(
        DigestOverage(
            name=(user.display_name or user.username) if user is not None else f"user#{ep.user_id}",
            username=user.username if user is not None else str(ep.user_id),
            devices=ep.max_sustained,
            allowed=ep.allowed,
            started_at=ep.started_at,
        )
        for ep, user in overage_rows
    )
    alert_rows = (
        (
            await session.execute(
                select(Alert).where(Alert.state == AlertState.FIRING.value).order_by(Alert.first_at)
            )
        )
        .scalars()
        .all()
    )
    alerts = tuple(
        DigestAlert(
            severity=a.severity,
            title=a.title,
            since=a.fired_at if a.fired_at is not None else a.first_at,
            state_note=(
                "подтверждена"
                if a.acked_at is not None
                else ("заглушена" if a.muted_until is not None and a.muted_until > now else "")
            ),
        )
        for a in sorted(alert_rows, key=lambda a: (_severity_rank(a.severity), a.first_at))
    )
    return DigestData(
        day=today,
        expiring_today=await _users_expiring_between(session, day_start, day_end),
        expiring_tomorrow=await _users_expiring_between(session, day_end, after_tomorrow),
        expired_yesterday=await _users_expiring_between(session, yesterday_start, day_start),
        overages=overages,
        alerts=alerts,
    )


async def enqueue_digest(
    session: AsyncSession, *, recipients: AdminRecipients, now: int
) -> Notification | None:
    """Collect and queue the daily digest (key ``digest:{YYYY-MM-DD}`` of the Moscow day).

    Sent even when nothing is to report ("nothing urgent"): the daily message also proves that the
    worker, the bot and the mail path are alive.
    """
    target = recipients.primary()
    if target is None:
        logger.warning("digest: no admin recipient configured")
        return None
    channel, recipient = target
    data = await collect_digest(session, now)
    return await enqueue(
        session,
        channel=channel,
        template_key=TPL_DIGEST,
        context=digest_context(data),
        dedup_key=f"digest:{msk_day(now)}",
        recipient=recipient,
        priority=_PRIORITY_DIGEST,
        now=now,
    )


# ---------------------------------------------------------------------------------------------
# The sender
# ---------------------------------------------------------------------------------------------


class LinkResolver(Protocol):
    """Supplies the real links of a notification with ``include_links`` at send time.

    Called with a read-only session; returns ``[{"label": ..., "url": ..., "https_url": ...,
    "ru_blocked": ...}]`` in the order users see (see
    :func:`mtpanel.domain.entry_points.template_links`). The result is used for rendering only
    and is never stored.
    """

    async def __call__(
        self, session: AsyncSession, notification: Notification
    ) -> Sequence[Mapping[str, Any]]: ...


class SecretOpener(Protocol):
    """Opens the one-time secret a message carries sealed in its context (the link code).

    ``(notification, context) -> plaintext`` or ``None``; used for rendering only, never stored.
    """

    def __call__(self, notification: Notification, context: Mapping[str, Any]) -> str | None: ...


@dataclass(slots=True)
class SenderReport:
    """What one :func:`run_sender_once` cycle did (for logs and tests)."""

    recovered_requeued: int = 0
    recovered_unknown: int = 0
    recovered_failed: int = 0
    fallbacks_created: int = 0
    claimed: int = 0
    sent: int = 0
    retried: int = 0
    failed: int = 0
    cancelled: int = 0
    skipped: int = 0
    notify_failed_created: int = 0
    internal_errors: int = 0
    sent_ids: list[int] = field(default_factory=list)
    failed_ids: list[int] = field(default_factory=list)


def _now_function(now: int | Clock) -> Callable[[], int]:
    if isinstance(now, int):
        fixed = now
        return lambda: fixed
    return now.now


@dataclass(frozen=True, slots=True)
class _Ready:
    channel: str
    message: OutgoingMessage


@dataclass(frozen=True, slots=True)
class _Cancel:
    reason: str


@dataclass(frozen=True, slots=True)
class _PrepareFailure:
    kind: ErrorKind
    text: str


@dataclass(frozen=True, slots=True)
class _Skip:
    pass


async def _reply_target(session: AsyncSession, row: Notification) -> str | None:
    """The Telegram message a notification replies to, looked up at send time.

    A stored ``reply_to_msg_id`` wins. A resolved-alert message replies to the alert's fire message:
    ``alerts.tg_message_id`` (filled by :func:`mark_sent`) or, if that is empty, the
    ``provider_msg_id`` of the sent ``alert:{id}:fire`` Telegram notification itself.
    """
    if row.reply_to_msg_id:
        return row.reply_to_msg_id
    if row.template_key == TPL_ALERT_RESOLVED and row.channel == _TG_ADMIN and row.alert_id:
        alert = await session.get(Alert, row.alert_id, populate_existing=True)
        if alert is not None and alert.tg_message_id:
            return alert.tg_message_id
        fired = await session.scalar(
            select(Notification.provider_msg_id).where(
                Notification.dedup_key == f"alert:{row.alert_id}:fire",
                Notification.channel == _TG_ADMIN,
                Notification.status == _SENT,
            )
        )
        return fired or None
    return None


async def _prepare(
    sm: async_sessionmaker[AsyncSession],
    notification_id: int,
    now: int,
    link_resolver: LinkResolver | None,
    secret_opener: SecretOpener | None = None,
) -> _Ready | _Cancel | _PrepareFailure | _Skip:
    """Read-only step before the network call: validity, final text, reply target."""
    async with read_session(sm) as session:
        row = await session.get(Notification, notification_id)
        if row is None or row.status != _SENDING:
            return _Skip()
        verdict = await presend_check(session, row, now)
        if not verdict.valid:
            return _Cancel(verdict.reason or "cancelled before sending")
        subject, body = row.subject, row.body
        if row.template_key in (TPL_USER_LINK_CODE, TPL_USER_TRIAL_CODE):
            try:
                context = _load_context(row)
                code = secret_opener(row, context) if secret_opener is not None else None
                if not code:
                    return _PrepareFailure("permanent", "the link code cannot be opened")
                context["code"] = code
                context.pop("code_enc", None)
                subject, body = await _render_template(
                    session, row.channel, row.template_key, context
                )
            except TemplateRenderError as exc:
                return _PrepareFailure("transient", f"cannot render the message: {exc}")
            except Exception as exc:
                return _PrepareFailure(
                    "permanent", f"the link code cannot be opened ({type(exc).__name__})"
                )
        if row.include_links:
            if link_resolver is None:
                return _PrepareFailure("permanent", "links are required but no resolver is set")
            try:
                context = _load_context(row)
                context["links"] = await link_resolver(session, row)
                subject, body = await _render_template(
                    session, row.channel, row.template_key, context
                )
                if row.fallback_for is not None:  # the e-mail copy keeps its explanation
                    body = f"{body}\n\n{FALLBACK_NOTE}"
            except TemplateRenderError as exc:
                return _PrepareFailure("transient", f"cannot render the message: {exc}")
            except Exception as exc:
                return _PrepareFailure("transient", f"cannot resolve links ({type(exc).__name__})")
        message = OutgoingMessage(
            recipient=row.recipient,
            body=body,
            subject=subject,
            reply_to=await _reply_target(session, row),
            notification_id=row.id,
        )
        return _Ready(row.channel, message)


async def _send(
    channels: Mapping[str, Channel], ready: _Ready, timeout_s: float
) -> str | ChannelError | None:
    """The provider message id, or the :class:`ChannelError` that describes the failure."""
    channel = channels.get(ready.channel)
    if channel is None:
        return ChannelError("permanent", f"channel {ready.channel} is not configured")
    assert_not_in_write_tx("notification delivery")
    try:
        async with asyncio.timeout(timeout_s):
            return await channel.send(ready.message)
    except asyncio.CancelledError:
        raise
    except ChannelError as exc:
        return exc
    except TimeoutError:
        return ChannelError("transient", "the channel did not answer in time")
    except Exception as exc:
        # Not a ChannelError: the text may carry anything, keep only the class name.
        return ChannelError("transient", f"the channel failed unexpectedly ({type(exc).__name__})")


async def _after_tg_user_failure(
    session: AsyncSession,
    row: Notification,
    outcome: FailureOutcome,
    text: str,
    kind: ErrorKind,
    now: int,
    report: SenderReport,
    recipients: AdminRecipients,
) -> None:
    """Bookkeeping after a failed ``tg_user`` attempt (inside the failure's transaction).

    A permanent Telegram refusal of the "blocked" kind (403, chat not found, bot blocked) marks the
    user's account ``blocked`` so later messages go by e-mail until the user writes to the bot
    again. A final failure gets the e-mail copy; the admin is told (``admin.notify_failed``) only
    when no copy could be made.
    """
    from mtpanel.domain import telegram_users

    if kind == "permanent" and telegram_users.is_blocked_error(text) and row.recipient.isdigit():
        await telegram_users.mark_blocked(session, int(row.recipient), now)
    if outcome.status != _FAILED:
        report.retried += 1
        return
    report.failed += 1
    report.failed_ids.append(row.id)
    if await create_fallback(session, row, now, recipients):
        report.fallbacks_created += 1
    elif await enqueue_notify_failed(session, row, recipients=recipients, now=now):
        report.notify_failed_created += 1


async def _record_failure(
    sm: async_sessionmaker[AsyncSession],
    notification_id: int,
    *,
    kind: ErrorKind,
    text: str,
    retry_after: int | None,
    now: int,
    recipients: AdminRecipients,
    report: SenderReport,
) -> None:
    async with write_tx(sm) as session:
        outcome = await mark_failed(
            session, notification_id, error=text, kind=kind, retry_after=retry_after, now=now
        )
        if outcome is None:
            report.skipped += 1
            return
        row = await session.get(Notification, notification_id)
        if row is None:  # pragma: no cover - the row was just updated
            return
        if row.channel == _TG_USER:
            await _after_tg_user_failure(session, row, outcome, text, kind, now, report, recipients)
            return
        if outcome.status == _FAILED:
            report.failed += 1
            report.failed_ids.append(row.id)
            if await enqueue_notify_failed(session, row, recipients=recipients, now=now):
                report.notify_failed_created += 1
        else:
            report.retried += 1
        outage = row.channel == _TG_ADMIN and await telegram_outage(session, now)
        if needs_fallback(row, now, outage=outage) and await create_fallback(
            session, row, now, recipients
        ):
            report.fallbacks_created += 1


async def _deliver(
    sm: async_sessionmaker[AsyncSession],
    channels: Mapping[str, Channel],
    notification_id: int,
    *,
    now_fn: Callable[[], int],
    recipients: AdminRecipients,
    link_resolver: LinkResolver | None,
    send_timeout_s: float,
    report: SenderReport,
    secret_opener: SecretOpener | None = None,
) -> None:
    prepared = await _prepare(sm, notification_id, now_fn(), link_resolver, secret_opener)
    if isinstance(prepared, _Skip):
        report.skipped += 1
        return
    if isinstance(prepared, _Cancel):
        async with write_tx(sm) as session:
            if await mark_cancelled(session, notification_id, reason=prepared.reason, now=now_fn()):
                report.cancelled += 1
        return
    if isinstance(prepared, _PrepareFailure):
        await _record_failure(
            sm,
            notification_id,
            kind=prepared.kind,
            text=prepared.text,
            retry_after=None,
            now=now_fn(),
            recipients=recipients,
            report=report,
        )
        return
    outcome = await _send(channels, prepared, send_timeout_s)
    if isinstance(outcome, ChannelError):
        await _record_failure(
            sm,
            notification_id,
            kind=outcome.kind,
            text=outcome.message,
            retry_after=outcome.retry_after,
            now=now_fn(),
            recipients=recipients,
            report=report,
        )
        return
    async with write_tx(sm) as session:
        if await mark_sent(session, notification_id, provider_msg_id=outcome, now=now_fn()):
            report.sent += 1
            report.sent_ids.append(notification_id)
        else:
            report.skipped += 1


async def _release_unattempted(
    sm: async_sessionmaker[AsyncSession], notification_ids: Sequence[int]
) -> None:
    """Return claimed rows that never reached a channel to ``pending`` (best effort).

    Called when the sender is cancelled (a shutdown, a deploy) in the middle of a batch: the rows
    after the one in flight were claimed but not attempted, so nothing was sent and giving them
    back cannot duplicate anything. Without it a user message would sit in ``sending`` until
    :func:`recover_stuck` turned it into ``unknown`` ("never resent") although it was never tried.
    A failure here is logged and ignored; recovery after five minutes remains the safety net.
    """
    if not notification_ids:
        return
    try:
        async with write_tx(sm) as session:
            await session.execute(
                update(Notification)
                .where(Notification.id.in_(list(notification_ids)), Notification.status == _SENDING)
                .values(status=_PENDING)
                .execution_options(synchronize_session=False)
            )
    except Exception as exc:
        logger.error(
            "releasing %d unattempted notifications failed (%s)",
            len(notification_ids),
            type(exc).__name__,
        )


async def run_sender_once(
    session_factory: async_sessionmaker[AsyncSession],
    channels: Mapping[str, Channel],
    now: int | Clock,
    *,
    recipients: AdminRecipients | None = None,
    limit: int = CLAIM_LIMIT,
    link_resolver: LinkResolver | None = None,
    send_timeout_s: float = SEND_TIMEOUT_S,
    recover: bool = True,
    secret_opener: SecretOpener | None = None,
) -> SenderReport:
    """One sender cycle: recover, fall back, claim, deliver, record. The worker calls it every 5 s.

    1. One short write transaction: :func:`recover_stuck` (when ``recover``),
       :func:`ensure_fallbacks` and :func:`claim_due` (up to ``limit`` rows, priority order).
    2. For each claimed row, in order: a read-only step (:func:`presend_check`, links, reply
       target) -> the channel call with **no transaction open** (``send_timeout_s`` bounds it) ->
       one short write transaction that records the result (:func:`mark_sent`,
       :func:`mark_failed` + fallback + ``admin.notify_failed`` for user messages,
       :func:`mark_cancelled`).

    ``channels`` maps ``notifications.channel`` values to :class:`~mtpanel.channels.Channel`
    objects; a missing key fails those rows permanently ("not configured"; Telegram rows then fall
    back to e-mail). ``now`` is an int (fixed, tests) or a ``Clock`` read at every step. Must not be
    called inside ``write_tx``. A failure to *record* a result is logged and counted
    (``internal_errors``); the row stays ``sending`` and is recovered after 5 minutes, so the rest
    of the cycle still runs. Cancellation propagates; the rows of the batch that were not yet
    attempted are put back to ``pending`` first (the one in flight stays ``sending``).
    """
    now_fn = _now_function(now)
    admin = recipients if recipients is not None else AdminRecipients()
    report = SenderReport()
    async with write_tx(session_factory) as session:
        start = now_fn()
        if recover:
            recovery = await recover_stuck(session, start)
            report.recovered_requeued = len(recovery.requeued)
            report.recovered_unknown = len(recovery.unknown)
            report.recovered_failed = len(recovery.failed)
        report.fallbacks_created += len(await ensure_fallbacks(session, start, admin))
        claimed_ids = [n.id for n in await claim_due(session, start, limit)]
    report.claimed = len(claimed_ids)
    for position, notification_id in enumerate(claimed_ids):
        try:
            await _deliver(
                session_factory,
                channels,
                notification_id,
                now_fn=now_fn,
                recipients=admin,
                link_resolver=link_resolver,
                send_timeout_s=send_timeout_s,
                report=report,
                secret_opener=secret_opener,
            )
        except asyncio.CancelledError:
            # The row in flight stays ``sending`` (it may have been delivered); the ones behind it
            # were never tried and go back to the queue.
            await _release_unattempted(session_factory, claimed_ids[position + 1 :])
            raise
        except Exception as exc:
            report.internal_errors += 1
            logger.error(
                "notification %s: recording the result failed (%s); it will be recovered",
                notification_id,
                type(exc).__name__,
            )
    return report
