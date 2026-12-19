"""Admin operations on the notification outbox: the journal, its actions, the channel settings.

This is the domain side of the "Уведомления" screen (design 3, 8.1-8.4, 9.4, 11.5). The sender,
the state machine of ``notifications.status``, retries and fallbacks stay in
:mod:`mtpanel.domain.outbox`; nothing is re-implemented here. This module adds what a human does
to the journal and what the screen needs to read.

Conventions are those of the other domain modules: every DB function takes the caller's
``AsyncSession`` first, never commits (the caller owns ``write_tx``), time is an ``int``
argument, errors are :class:`~mtpanel.domain.errors.DomainError` subclasses with Russian messages
that are safe to show (never a secret, a recipient or an SQL fragment).

Actions on a row (:func:`allowed_actions` is the single source of truth, the UI asks it too)
-------------------------------------------------------------------------------------------
============  ======================================  ==========================================
action        allowed when                            effect
============  ======================================  ==========================================
``retry``     ADMIN channel and ``failed``/``unknown`` ``pending``, due now, ``attempts`` = 0
``cancel``    ``pending`` (any channel)               ``cancelled``
``checked``   USER channel and ``unknown``            annotation, the status stays ``unknown``
============  ======================================  ==========================================

Decisions where the design is silent (the safer option was taken):

* **Retry resets ``attempts`` to 0.** The admin has looked at the failure and decided to try
  again, so the row gets the whole schedule (1 min, 5 min, ... six attempts) once more instead of
  failing again at the first error, and the "Telegram outage" detector (``attempts >= 1``) does
  not count a manually restarted row as a failing one. ``not_before`` becomes ``now`` and
  ``next_attempt_at``/``claimed_at`` are cleared so the next sender cycle takes the row. The old
  ``last_error`` stays as the history of why the admin retried. Retrying an ``unknown`` admin row
  can duplicate a message that was in fact delivered; for admin messages the design accepts that
  (at-least-once, design 8.4).
* **User messages are never sent twice.** ``unknown`` and ``failed`` rows of the user channels can
  never return to ``pending``. An ``unknown`` one can only be annotated «проверено вручную»
  (the admin looked at the user's mailbox/chat and decided): the status stays ``unknown`` because
  that is the truth (nobody knows whether it was delivered), ``last_error`` gets the
  :data:`MANUAL_MARK` prefix and the audit row records who did it. A marked row offers no action.
* **Closed states are never reopened**: ``sent``, ``cancelled`` and ``suppressed`` accept no
  action; ``sending`` is in flight and accepts none either (the sender owns it until it ends or
  :func:`~mtpanel.domain.outbox.recover_stuck` resolves it).
* **Compare-and-swap.** Every action is one ``UPDATE ... WHERE id = ? AND status = <seen>``; if
  the sender claimed the row (or the admin double-clicked) the update touches nothing and the call
  raises :class:`~mtpanel.domain.errors.Conflict` without writing an audit row. ``expected_status``
  lets the screen refuse an action when the row changed since the admin looked at it.
* **Test messages** go through the outbox like everything else (template key
  :data:`TPL_TEST`, plain Russian text, no template file): a failed Telegram test may attempt an
  e-mail copy in the sender, which cannot be rendered for this key and is logged and skipped by
  the outbox, so a test never produces a second message. Dedup key ``admintest:{channel}:{minute}``
  (a double click in the same minute queues one message) and a limit of one test per channel per
  :data:`TEST_RATE_LIMIT_S` seconds, counted from the previous test's ``created_at``: exactly 30
  seconds later is allowed, 29 is not.
* **Secrets** are sealed exactly like ``mtpanel notify set-telegram-token`` does
  (``SecretBox``, context ``settings:<key>``, ``settings.value_enc``). The audit row carries the
  key name and a short fingerprint of the *stored ciphertext* (``sha256(value_enc)[:12]``): it
  identifies which stored version is meant without revealing anything about a possibly weak
  password, and it can be shown without the master key. An empty submitted value keeps the stored
  one.
"""

from __future__ import annotations

import hashlib
import json
import re
import unicodedata
from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass
from enum import StrEnum
from typing import Final

from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from mtpanel.config import Settings
from mtpanel.crypto import SecretBox
from mtpanel.db.enums import NotificationChannel, NotificationStatus
from mtpanel.db.models import Notification, Setting, User
from mtpanel.domain import audit
from mtpanel.domain.bot_identity import load_bot_link
from mtpanel.domain.errors import Conflict, NotFound, ValidationError, is_row_id
from mtpanel.domain.outbox import (
    ADMIN_CHANNELS,
    USER_CHANNELS,
    AdminRecipients,
    telegram_outage,
)
from mtpanel.domain.user_notices import ADMIN_CONTACT_KEY
from mtpanel.redact import redact_text
from mtpanel.worker.hostinfo import write_setting
from mtpanel.worker.notify import BOT_TOKEN_KEY, SMTP_PASSWORD_KEY, secret_context

__all__ = [
    "ADMIN_CONTACT_MAX_CHARS",
    "MANUAL_MARK",
    "PAGE_SIZE",
    "STATUS_WINDOW_S",
    "TEST_KINDS",
    "TEST_RATE_LIMIT_S",
    "TPL_TEST",
    "Action",
    "AlreadyQueued",
    "ChannelsState",
    "NotificationDetail",
    "NotificationFilters",
    "NotificationPage",
    "NotificationRow",
    "QueuedTest",
    "RateLimited",
    "SaveResult",
    "Summary",
    "Transition",
    "allowed_actions",
    "blocked_reason",
    "cancel",
    "channels_state",
    "enqueue_test",
    "get_detail",
    "last_tests",
    "list_notifications",
    "mark_checked",
    "mask_email",
    "mask_recipient",
    "retry",
    "save_channels",
    "stored_fingerprint",
    "summary",
    "validate_channels_input",
]

# ---------------------------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------------------------

_PENDING: Final = NotificationStatus.PENDING.value
_SENDING: Final = NotificationStatus.SENDING.value
_SENT: Final = NotificationStatus.SENT.value
_FAILED: Final = NotificationStatus.FAILED.value
_CANCELLED: Final = NotificationStatus.CANCELLED.value
_UNKNOWN: Final = NotificationStatus.UNKNOWN.value

_TG_ADMIN: Final = NotificationChannel.TG_ADMIN.value
_EMAIL_ADMIN: Final = NotificationChannel.EMAIL_ADMIN.value

#: Rows per page of the journal.
PAGE_SIZE: Final = 50
#: Upper bound for a requested page (anything beyond the last page is clamped anyway).
MAX_PAGE: Final = 100_000

#: Window of the status counters of the summary strip.
STATUS_WINDOW_S: Final = 24 * 3600

#: The prefix of ``last_error`` that marks an ``unknown`` user row as checked by hand.
MANUAL_MARK: Final = "Проверено вручную администратором"
CANCEL_NOTE: Final = "Отменено администратором"

_MAX_ERROR_CHARS: Final = 500

#: Template key of the test messages (no template file: subject and body are stored directly).
TPL_TEST: Final = "admin.test"
#: Minimum gap between two test messages of one channel, seconds.
TEST_RATE_LIMIT_S: Final = 30
TEST_PRIORITY: Final = 2
TEST_SUBJECT: Final = "Проверка связи: панель MTProto"

#: ``kind`` of the test buttons -> the outbox channel.
TEST_KINDS: Final[Mapping[str, str]] = {"telegram": _TG_ADMIN, "email": _EMAIL_ADMIN}

ADMIN_CONTACT_MAX_CHARS: Final = 200

#: Recipient kind filter -> channels.
_KIND_CHANNELS: Final[Mapping[str, frozenset[str]]] = {
    "admin": ADMIN_CHANNELS,
    "user": USER_CHANNELS,
}

_FINGERPRINT_CHARS: Final = 12
_TEMPLATE_KEY_RE: Final = re.compile(r"[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+")


class Action(StrEnum):
    """What an admin may do to one row of the journal."""

    RETRY = "retry"
    CANCEL = "cancel"
    CHECKED = "checked"


class RateLimited(Conflict):
    """A test message was requested too soon after the previous one (``retry_in`` seconds)."""

    def __init__(self, message: str, retry_in: int) -> None:
        super().__init__(message)
        self.retry_in = retry_in


class AlreadyQueued(Conflict):
    """The test message of this channel for the current minute is already in the outbox."""


# ---------------------------------------------------------------------------------------------
# Pure rules
# ---------------------------------------------------------------------------------------------


def is_manually_marked(last_error: str | None) -> bool:
    """True for an ``unknown`` row the admin has already marked as checked."""
    return last_error is not None and last_error.startswith(MANUAL_MARK)


def allowed_actions(channel: str, status: str, last_error: str | None = None) -> frozenset[Action]:
    """The actions the admin may take on a row with this channel/status (see the module table).

    The set is exact: a closed or in-flight row has none, a user row never has ``retry``, an admin
    row never has ``checked``, and a user ``unknown`` row that is already marked has none.
    """
    actions: set[Action] = set()
    if status == _PENDING:
        actions.add(Action.CANCEL)
    if channel in ADMIN_CHANNELS and status in (_FAILED, _UNKNOWN):
        actions.add(Action.RETRY)
    if channel in USER_CHANNELS and status == _UNKNOWN and not is_manually_marked(last_error):
        actions.add(Action.CHECKED)
    return frozenset(actions)


def blocked_reason(channel: str, status: str, last_error: str | None = None) -> str | None:
    """Why a user row offers no resend (Russian), or ``None`` when the question does not arise.

    Only the two states that look like "the admin should resend" for a user channel have a reason:
    ``failed`` and ``unknown``.
    """
    if channel not in USER_CHANNELS:
        return None
    if status == _FAILED:
        return (
            "Сообщение пользователю не удалось доставить. Панель не повторяет отправку "
            "пользователям сама, а вручную её запустить нельзя: свяжитесь с пользователем "
            "другим способом."
        )
    if status == _UNKNOWN:
        if is_manually_marked(last_error):
            return "Вы уже отметили, что проверили доставку вручную. Повторной отправки не будет."
        return (
            "Неизвестно, дошло ли сообщение: отправка прервалась. Повторять её пользователю "
            "нельзя, чтобы не прислать дубль. Проверьте вручную и отметьте это."
        )
    return None


def mask_email(address: str) -> str:
    """``alice@example.com`` -> ``a***@e***.com``; anything without ``@`` keeps one character."""
    text = address.strip()
    if "@" not in text:
        return (text[:1] + "***") if text else ""
    local, _, domain = text.rpartition("@")
    labels = domain.split(".")
    host = labels[0][:1] + "***" if labels[0] else "***"
    suffix = "." + labels[-1] if len(labels) > 1 and labels[-1] else ""
    return f"{local[:1]}***@{host}{suffix}"


def mask_recipient(channel: str, recipient: str) -> str:
    """The recipient as the journal shows it: e-mail addresses masked, chat ids as they are."""
    if channel in (_EMAIL_ADMIN, NotificationChannel.EMAIL_USER.value):
        parts = [mask_email(part) for part in recipient.split(",") if part.strip()]
        return ", ".join(parts)
    return redact_text(recipient)[:64]


def stored_fingerprint(blob: bytes | None) -> str | None:
    """Short id of a stored sealed value (``sha256`` of the ciphertext); ``None`` for no value."""
    if not blob:
        return None
    return hashlib.sha256(blob).hexdigest()[:_FINGERPRINT_CHARS]


_ADDRESS_RE: Final = re.compile(
    r"[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?"
)


def _mask_addresses(text: str) -> str:
    """Mask every e-mail address in ``text`` like the recipient column (SMTP errors echo them)."""
    return _ADDRESS_RE.sub(lambda match: mask_email(match.group(0)), text)


def _clean(text: str | None) -> str | None:
    if text is None:
        return None
    return _mask_addresses(" ".join(redact_text(text).split()))[:_MAX_ERROR_CHARS]


# ---------------------------------------------------------------------------------------------
# Actions
# ---------------------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Transition:
    """What an action did: the row, its status before and after."""

    notification_id: int
    from_status: str
    to_status: str
    changed: bool = True


async def _load(session: AsyncSession, notification_id: int) -> Notification:
    if not is_row_id(notification_id):
        raise NotFound("Уведомление не найдено.")
    row = await session.get(Notification, notification_id, populate_existing=True)
    if row is None:
        raise NotFound("Уведомление не найдено.")
    return row


async def _apply(
    session: AsyncSession,
    notification_id: int,
    action: Action,
    *,
    actor: str,
    now: int,
    expected_status: str | None,
) -> Transition:
    row = await _load(session, notification_id)
    seen = row.status
    channel, last_error = row.channel, row.last_error
    if expected_status is not None and seen != expected_status:
        raise Conflict("Состояние уведомления изменилось. Обновите страницу и проверьте его.")
    if action not in allowed_actions(channel, seen, last_error):
        raise Conflict(_refusal(action, channel, seen, last_error))
    values: dict[str, object]
    new_status = seen
    if action is Action.RETRY:
        new_status = _PENDING
        values = {
            "status": _PENDING,
            "attempts": 0,
            "not_before": now,
            "next_attempt_at": None,
            "claimed_at": None,
        }
    elif action is Action.CANCEL:
        new_status = _CANCELLED
        values = {"status": _CANCELLED, "next_attempt_at": None, "last_error": CANCEL_NOTE}
    else:
        note = f"{MANUAL_MARK}. Было: {_clean(last_error) or 'без текста ошибки'}"
        values = {"last_error": note[:_MAX_ERROR_CHARS]}
    unchanged = Notification.last_error == last_error
    if last_error is None:
        unchanged = Notification.last_error.is_(None)
    result = await session.execute(
        update(Notification)
        .where(Notification.id == notification_id, Notification.status == seen, unchanged)
        .values(**values)
        .execution_options(synchronize_session=False)
    )
    if result.rowcount != 1:  # type: ignore[attr-defined]  # CursorResult
        raise Conflict("Уведомление уже изменилось (его взял отправитель или другое действие).")
    await audit.record(
        session,
        actor=actor,
        action=f"notification.{'mark_checked' if action is Action.CHECKED else action.value}",
        entity_type="notification",
        entity_id=notification_id,
        summary=_audit_summary(action, notification_id),
        diff={
            "channel": channel,
            "template": row.template_key,
            "from": seen,
            "to": new_status,
            "attempts_before": row.attempts,
        },
        now=now,
    )
    await session.refresh(row)
    return Transition(notification_id, seen, new_status)


def _audit_summary(action: Action, notification_id: int) -> str:
    verb = {
        Action.RETRY: "Повторная отправка уведомления",
        Action.CANCEL: "Отмена уведомления",
        Action.CHECKED: "Уведомление отмечено как проверенное вручную",
    }[action]
    return f"{verb} №{notification_id}"


def _refusal(action: Action, channel: str, status: str, last_error: str | None) -> str:
    if action is Action.RETRY:
        if channel in USER_CHANNELS:
            return (
                blocked_reason(channel, status, last_error)
                or "Сообщения пользователям повторно не отправляются."
            )
        if status == _PENDING:
            return "Уведомление уже ждёт отправки."
        if status == _SENDING:
            return "Уведомление отправляется прямо сейчас."
        return "Повторить можно только недоставленное уведомление администратору."
    if action is Action.CANCEL:
        if status == _SENDING:
            return "Уведомление отправляется прямо сейчас: отменить его уже нельзя."
        return "Отменить можно только уведомление, которое ещё ждёт отправки."
    if channel in ADMIN_CHANNELS:
        return "Отметка «проверено вручную» относится только к сообщениям пользователям."
    if is_manually_marked(last_error):
        return "Это уведомление уже отмечено как проверенное вручную."
    return "Отметить можно только сообщение пользователю с неизвестным результатом."


async def retry(
    session: AsyncSession,
    notification_id: int,
    *,
    actor: str,
    now: int,
    expected_status: str | None = None,
) -> Transition:
    """Put a ``failed``/``unknown`` ADMIN-channel row back to ``pending`` (``notification.retry``).

    Raises :class:`NotFound`, or :class:`Conflict` when the row is not retryable (a user channel, a
    closed state, in flight, already pending or changed since ``expected_status``).
    """
    return await _apply(
        session,
        notification_id,
        Action.RETRY,
        actor=actor,
        now=now,
        expected_status=expected_status,
    )


async def cancel(
    session: AsyncSession,
    notification_id: int,
    *,
    actor: str,
    now: int,
    expected_status: str | None = None,
) -> Transition:
    """Cancel a ``pending`` row (audit ``notification.cancel``); nothing else can be cancelled."""
    return await _apply(
        session,
        notification_id,
        Action.CANCEL,
        actor=actor,
        now=now,
        expected_status=expected_status,
    )


async def mark_checked(
    session: AsyncSession,
    notification_id: int,
    *,
    actor: str,
    now: int,
    expected_status: str | None = None,
) -> Transition:
    """Annotate an ``unknown`` USER row «проверено вручную» (audit ``notification.mark_checked``).

    The status stays ``unknown`` and the row never becomes sendable again.
    """
    return await _apply(
        session,
        notification_id,
        Action.CHECKED,
        actor=actor,
        now=now,
        expected_status=expected_status,
    )


# ---------------------------------------------------------------------------------------------
# The journal
# ---------------------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class NotificationFilters:
    """Already validated filters (``None``: no restriction)."""

    status: str | None = None
    kind: str | None = None
    channel: str | None = None
    template: str | None = None


@dataclass(frozen=True, slots=True)
class NotificationRow:
    """A journal row as the screen shows it: recipient masked, error redacted, actions computed."""

    id: int
    created_at: int
    channel: str
    template_key: str
    recipient: str
    status: str
    attempts: int
    last_error: str | None
    user_id: int | None
    user_name: str | None
    user_username: str | None
    actions: frozenset[Action]
    blocked_reason: str | None
    manually_checked: bool
    is_fallback: bool


@dataclass(frozen=True, slots=True)
class NotificationPage:
    """One page of the journal; ``page`` is the clamped page actually returned."""

    rows: tuple[NotificationRow, ...]
    total: int
    page: int
    pages: int


def _row_view(row: Notification, users: Mapping[int, tuple[str, str]]) -> NotificationRow:
    user = users.get(row.user_id) if row.user_id is not None else None
    return NotificationRow(
        id=row.id,
        created_at=row.created_at,
        channel=row.channel,
        template_key=row.template_key,
        recipient=mask_recipient(row.channel, row.recipient),
        status=row.status,
        attempts=row.attempts,
        last_error=_clean(row.last_error),
        user_id=row.user_id if user is not None else None,
        user_name=user[0] if user else None,
        user_username=user[1] if user else None,
        actions=allowed_actions(row.channel, row.status, row.last_error),
        blocked_reason=blocked_reason(row.channel, row.status, row.last_error),
        manually_checked=is_manually_marked(row.last_error),
        is_fallback=row.fallback_for is not None,
    )


async def _users(session: AsyncSession, ids: Collection[int | None]) -> dict[int, tuple[str, str]]:
    wanted = {i for i in ids if i is not None}
    if not wanted:
        return {}
    rows = await session.execute(
        select(User.id, User.display_name, User.username).where(User.id.in_(wanted))
    )
    return {uid: (name, username) for uid, name, username in rows.all()}


async def list_notifications(
    session: AsyncSession, filters: NotificationFilters, page: int = 1
) -> NotificationPage:
    """Newest first (``created_at`` then ``id``); ``page`` is clamped into ``1..pages``."""
    conditions = []
    if filters.status is not None:
        conditions.append(Notification.status == filters.status)
    if filters.kind is not None:
        conditions.append(Notification.channel.in_(sorted(_KIND_CHANNELS[filters.kind])))
    if filters.channel is not None:
        conditions.append(Notification.channel == filters.channel)
    if filters.template is not None:
        conditions.append(Notification.template_key == filters.template)
    total = int(
        await session.scalar(select(func.count()).select_from(Notification).where(*conditions)) or 0
    )
    pages = max(1, -(-total // PAGE_SIZE))
    page = min(max(page, 1), pages)
    found = (
        (
            await session.execute(
                select(Notification)
                .where(*conditions)
                .order_by(Notification.created_at.desc(), Notification.id.desc())
                .limit(PAGE_SIZE)
                .offset((page - 1) * PAGE_SIZE)
            )
        )
        .scalars()
        .all()
    )
    users = await _users(session, [n.user_id for n in found])
    return NotificationPage(tuple(_row_view(n, users) for n in found), total, page, pages)


async def template_keys(session: AsyncSession) -> list[str]:
    """Every template key that occurs in the journal, sorted (for the filter's options)."""
    rows = await session.scalars(select(Notification.template_key).distinct())
    return sorted(key for key in rows if _TEMPLATE_KEY_RE.fullmatch(key))


@dataclass(frozen=True, slots=True)
class NotificationDetail:
    """Everything the detail page shows; subject and body are as stored (already masked)."""

    row: NotificationRow
    subject: str | None
    body: str
    dedup_key: str
    ref_expires_at: int | None
    priority: int
    not_before: int
    next_attempt_at: int | None
    claimed_at: int | None
    sent_at: int | None
    provider_msg_id: str | None
    fallback_for: int | None
    fallback_copy: int | None
    alert_id: int | None
    timeline: tuple[tuple[int, str], ...]


def build_timeline(row: Notification) -> tuple[tuple[int, str], ...]:
    """The events the row's own columns prove, oldest first (there is no per-attempt table).

    Created, due, last claim, last delivery, next scheduled attempt; the attempt count and the last
    error are shown next to it by the page. Events without a time are left out.
    """
    events: list[tuple[int, str]] = [(row.created_at, "Создано")]
    if row.not_before != row.created_at:
        events.append((row.not_before, "Должно уйти не раньше"))
    if row.claimed_at is not None:
        events.append((row.claimed_at, "Последняя попытка начата"))
    if row.sent_at is not None:
        events.append((row.sent_at, "Доставлено провайдеру"))
    if row.next_attempt_at is not None and row.status == _PENDING:
        events.append((row.next_attempt_at, "Следующая попытка"))
    return tuple(sorted(events, key=lambda event: event[0]))


async def get_detail(session: AsyncSession, notification_id: int) -> NotificationDetail:
    """The detail view; :class:`NotFound` for a missing or malformed id."""
    row = await _load(session, notification_id)
    users = await _users(session, [row.user_id])
    copy = await session.scalar(
        select(Notification.id).where(Notification.fallback_for == row.id).limit(1)
    )
    return NotificationDetail(
        row=_row_view(row, users),
        subject=_clean(row.subject),
        body=redact_text(row.body),
        dedup_key=redact_text(row.dedup_key),
        ref_expires_at=row.ref_expires_at,
        priority=row.priority,
        not_before=row.not_before,
        next_attempt_at=row.next_attempt_at,
        claimed_at=row.claimed_at,
        sent_at=row.sent_at,
        provider_msg_id=_clean(row.provider_msg_id),
        fallback_for=row.fallback_for,
        fallback_copy=copy,
        alert_id=row.alert_id,
        timeline=build_timeline(row),
    )


# ---------------------------------------------------------------------------------------------
# Summary strip
# ---------------------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Summary:
    """Counters of the strip on top of the screen.

    ``counts`` has every status (zero when absent) for rows *created* in the last
    :data:`STATUS_WINDOW_S` seconds (inclusive). ``oldest_pending_age`` is how long ago the oldest
    ``pending`` row became due (``not_before``; ``None`` when nothing is due), which also shows a
    row that keeps failing and waiting for its retry. ``last_sent`` maps every channel to the
    time of its last successful delivery (``None``: never).
    """

    counts: Mapping[str, int]
    oldest_pending_age: int | None
    last_sent: Mapping[str, int | None]
    telegram_outage: bool


async def summary(session: AsyncSession, now: int) -> Summary:
    counts = dict.fromkeys((s.value for s in NotificationStatus), 0)
    rows = await session.execute(
        select(Notification.status, func.count())
        .where(Notification.created_at >= now - STATUS_WINDOW_S)
        .group_by(Notification.status)
    )
    for status, count in rows.all():
        if status in counts:
            counts[status] = int(count)
    oldest = await session.scalar(
        select(func.min(Notification.not_before)).where(
            Notification.status == _PENDING, Notification.not_before <= now
        )
    )
    last_sent: dict[str, int | None] = dict.fromkeys(c.value for c in NotificationChannel)
    sent_rows = await session.execute(
        select(Notification.channel, func.max(Notification.sent_at))
        .where(Notification.status == _SENT, Notification.sent_at.is_not(None))
        .group_by(Notification.channel)
    )
    for channel, at in sent_rows.all():
        if channel in last_sent:
            last_sent[channel] = at
    return Summary(
        counts=counts,
        oldest_pending_age=None if oldest is None else max(0, now - oldest),
        last_sent=last_sent,
        telegram_outage=await telegram_outage(session, now),
    )


# ---------------------------------------------------------------------------------------------
# Channel settings
# ---------------------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class ChannelsState:
    """What the settings block shows: whether each secret is set and its fingerprint."""

    bot_token_set: bool
    bot_token_fp: str | None
    smtp_password_set: bool
    smtp_password_fp: str | None
    admin_contact: str
    #: ``https://t.me/<username>`` once the worker has asked Telegram ``getMe``, else ``''``.
    bot_link: str = ""


async def _secret_blob(session: AsyncSession, key: str) -> bytes | None:
    return await session.scalar(select(Setting.value_enc).where(Setting.key == key))


async def _load_contact(session: AsyncSession) -> str:
    raw = await session.scalar(select(Setting.value_json).where(Setting.key == ADMIN_CONTACT_KEY))
    if raw is None:
        return ""
    try:
        value = json.loads(raw)
    except (ValueError, RecursionError):
        return ""
    return " ".join(value.split())[:ADMIN_CONTACT_MAX_CHARS] if isinstance(value, str) else ""


async def channels_state(session: AsyncSession) -> ChannelsState:
    token = await _secret_blob(session, BOT_TOKEN_KEY)
    password = await _secret_blob(session, SMTP_PASSWORD_KEY)
    return ChannelsState(
        bot_token_set=bool(token),
        bot_token_fp=stored_fingerprint(token),
        smtp_password_set=bool(password),
        smtp_password_fp=stored_fingerprint(password),
        admin_contact=await _load_contact(session),
        bot_link=await load_bot_link(session),
    )


#: Same rules as ``mtpanel notify set-telegram-token`` / ``set-smtp-password`` (a test pins the two
#: against each other); kept here so the web process does not import the CLI (typer, click).
_BOT_TOKEN_RE: Final = re.compile(r"[0-9]{6,15}:[A-Za-z0-9_-]{30,50}")
_MAX_PASSWORD_CHARS: Final = 256
_FORBIDDEN_CATEGORIES: Final = frozenset({"Cc", "Cf", "Zl", "Zp"})


def _has_forbidden_chars(value: str) -> bool:
    return any(unicodedata.category(ch) in _FORBIDDEN_CATEGORIES for ch in value)


def _bot_token_ok(value: str) -> bool:
    return (
        bool(value)
        and not any(ch.isspace() for ch in value)
        and not _has_forbidden_chars(value)
        and _BOT_TOKEN_RE.fullmatch(value) is not None
    )


def _smtp_password_ok(value: str) -> bool:
    return (
        bool(value)
        and len(value) <= _MAX_PASSWORD_CHARS
        and not _has_forbidden_chars(value)
        and value == value.strip()
    )


_ERR_BOT_SHAPE: Final = (
    "Токен выглядит неверно: ожидается «<число>:<секрет>» без пробелов (его выдаёт @BotFather)."
)
_ERR_PW_SHAPE: Final = (
    "Пароль SMTP не принят: до 256 символов, без управляющих символов и без пробелов "
    "в начале и в конце."
)


def validate_channels_input(
    *, bot_token: str, smtp_password: str, admin_contact: str
) -> dict[str, str]:
    """Field -> Russian error for the settings form (pure). Messages never quote a value.

    An empty ``bot_token``/``smtp_password`` means "keep the stored one" and is valid.
    """
    errors: dict[str, str] = {}
    if bot_token and not _bot_token_ok(bot_token):
        errors["bot_token"] = _ERR_BOT_SHAPE
    if smtp_password and not _smtp_password_ok(smtp_password):
        errors["smtp_password"] = _ERR_PW_SHAPE
    cleaned = " ".join(admin_contact.split())
    if len(cleaned) > ADMIN_CONTACT_MAX_CHARS or _has_forbidden_chars(cleaned):
        errors["admin_contact"] = (
            f"Контакт: одна строка не длиннее {ADMIN_CONTACT_MAX_CHARS} символов, "
            "без управляющих символов."
        )
    return errors


@dataclass(frozen=True, slots=True)
class SaveResult:
    """Which parts of the settings block were actually changed."""

    bot_token: bool = False
    smtp_password: bool = False
    admin_contact: bool = False

    @property
    def any(self) -> bool:
        return self.bot_token or self.smtp_password or self.admin_contact


_SECRET_LABELS: Final = {
    BOT_TOKEN_KEY: "токен Telegram-бота",
    SMTP_PASSWORD_KEY: "пароль SMTP",
}


async def _seal(
    session: AsyncSession,
    key: str,
    plaintext: str,
    box: SecretBox,
    *,
    actor: str,
    now: int,
) -> None:
    blob = box.seal(plaintext, secret_context(key))
    row = await session.get(Setting, key)
    old_blob: bytes | None = None
    if row is None:
        session.add(
            Setting(key=key, value_json=None, value_enc=blob, updated_at=now, updated_by=actor)
        )
    else:
        old_blob = row.value_enc
        row.value_json = None
        row.value_enc = blob
        row.updated_at = now
        row.updated_by = actor
    await session.flush()
    await audit.record(
        session,
        actor=actor,
        action="notify.secret_set",
        entity_type="setting",
        summary=f"Сохранён секрет: {_SECRET_LABELS[key]} (через панель)",
        diff={
            "name": key,
            "op": "set",
            "replaced": old_blob is not None,
            "secret_fp": {"from": stored_fingerprint(old_blob), "to": stored_fingerprint(blob)},
        },
        now=now,
    )


async def save_channels(
    session: AsyncSession,
    *,
    box: SecretBox | None,
    actor: str,
    bot_token: str,
    smtp_password: str,
    admin_contact: str,
    now: int,
) -> SaveResult:
    """Store the submitted settings; an empty secret keeps the stored one.

    ``box`` may be ``None`` only when no secret is submitted (the master key is needed to seal).
    Raises :class:`ValidationError` (field set) on the first invalid value; nothing is written then
    because the caller's transaction rolls back. The contact is written through the worker's
    settings helper (``write_setting``), only when it differs from the stored value.
    """
    errors = validate_channels_input(
        bot_token=bot_token, smtp_password=smtp_password, admin_contact=admin_contact
    )
    for name, message in errors.items():
        raise ValidationError(message, field=name)
    if (bot_token or smtp_password) and box is None:
        raise ValidationError(
            "Мастер-ключ панели недоступен: секреты сейчас сохранить нельзя. Проверьте установку."
        )
    saved_token = saved_password = saved_contact = False
    if bot_token:
        assert box is not None  # noqa: S101 - narrowed above
        await _seal(session, BOT_TOKEN_KEY, bot_token, box, actor=actor, now=now)
        saved_token = True
    if smtp_password:
        assert box is not None  # noqa: S101 - narrowed above
        await _seal(session, SMTP_PASSWORD_KEY, smtp_password, box, actor=actor, now=now)
        saved_password = True
    contact = " ".join(admin_contact.split())
    if contact != await _load_contact(session):
        await write_setting(session, ADMIN_CONTACT_KEY, contact, now=now, actor=actor)
        await audit.record(
            session,
            actor=actor,
            action="notify.admin_contact_set",
            entity_type="setting",
            summary="Изменён контакт администратора для сообщений пользователям",
            diff={"name": ADMIN_CONTACT_KEY, "op": "set", "length": len(contact)},
            now=now,
        )
        saved_contact = True
    return SaveResult(saved_token, saved_password, saved_contact)


# ---------------------------------------------------------------------------------------------
# Test messages
# ---------------------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class QueuedTest:
    """The queued test message."""

    notification_id: int
    channel: str


def _test_body(kind: str, now: int) -> str:
    from mtpanel.i18n.ru import format_dt_msk

    where = "Telegram" if kind == "telegram" else "e-mail"
    return (
        f"Это тестовое сообщение из раздела «Уведомления» панели ({where}).\n"
        f"Отправлено {format_dt_msk(now)}.\n"
        "Если вы его видите, канал работает."
    )


async def enqueue_test(
    session: AsyncSession,
    *,
    kind: str,
    settings: Settings,
    actor: str,
    now: int,
) -> QueuedTest:
    """Queue an admin test message for ``kind`` (``telegram`` or ``email``) through the outbox.

    Refusals, all :class:`DomainError` with a Russian text: unknown kind (:class:`ValidationError`),
    channel not configured (:class:`ValidationError`: no chat id/token, or no SMTP host/sender/
    recipient), the previous test of the channel is less than :data:`TEST_RATE_LIMIT_S` seconds
    old (:class:`RateLimited`), a test of this channel is already queued for this minute
    (:class:`AlreadyQueued`). The result of the delivery appears in the journal and in
    :func:`last_tests`.
    """
    channel = TEST_KINDS.get(kind)
    if channel is None:
        raise ValidationError("Неизвестный канал для проверки.")
    recipients = AdminRecipients.from_settings(settings)
    recipient = recipients.recipient_for(channel)
    if channel == _TG_ADMIN:
        if recipient is None:
            raise ValidationError(
                "Не задан чат администратора ([telegram] admin_chat_id в файле настроек)."
            )
        if not await _secret_blob(session, BOT_TOKEN_KEY):
            raise ValidationError("Токен Telegram-бота не задан: сохраните его ниже.")
    else:
        smtp = settings.smtp
        if not smtp.host or not smtp.from_addr:
            raise ValidationError("Не настроена почта ([smtp] host и from_addr в файле настроек).")
        if recipient is None:
            raise ValidationError(
                "Не задан адрес администратора ([smtp] admin_to в файле настроек)."
            )
    previous = await session.scalar(
        select(func.max(Notification.created_at)).where(
            Notification.template_key == TPL_TEST, Notification.channel == channel
        )
    )
    if previous is not None and now - previous < TEST_RATE_LIMIT_S:
        wait = TEST_RATE_LIMIT_S - (now - previous)
        raise RateLimited(
            f"Проверку этого канала можно запускать раз в {TEST_RATE_LIMIT_S} секунд. "
            f"Подождите ещё {wait} с.",
            retry_in=wait,
        )
    dedup_key = f"admintest:{channel}:{now // 60}"
    if await session.scalar(select(Notification.id).where(Notification.dedup_key == dedup_key)):
        raise AlreadyQueued("Проверка этого канала уже поставлена в очередь в эту минуту.")
    row = Notification(
        channel=channel,
        recipient=recipient,
        user_id=None,
        alert_id=None,
        template_key=TPL_TEST,
        context_json="{}",
        include_links=False,
        subject=TEST_SUBJECT,
        body=_test_body(kind, now),
        dedup_key=dedup_key,
        status=_PENDING,
        priority=TEST_PRIORITY,
        not_before=now,
        attempts=0,
        created_at=now,
    )
    session.add(row)
    await session.flush()
    await audit.record(
        session,
        actor=actor,
        action="notification.test_send",
        entity_type="notification",
        entity_id=row.id,
        summary=f"Проверка канала: {'Telegram' if kind == 'telegram' else 'e-mail'}",
        diff={"channel": channel},
        now=now,
    )
    return QueuedTest(row.id, channel)


async def last_tests(session: AsyncSession) -> dict[str, NotificationRow | None]:
    """The newest test message of each kind (``telegram``/``email``), or ``None``."""
    result: dict[str, NotificationRow | None] = {}
    for kind, channel in TEST_KINDS.items():
        row = await session.scalar(
            select(Notification)
            .where(Notification.template_key == TPL_TEST, Notification.channel == channel)
            .order_by(Notification.id.desc())
            .limit(1)
        )
        result[kind] = None if row is None else _row_view(row, {})
    return result


def known_template_keys(extra: Sequence[str] = ()) -> list[str]:
    """Template keys the filter offers even when the journal has no such row yet."""
    from mtpanel.channels.render import ADMIN_TEMPLATE_KEYS

    keys = {*ADMIN_TEMPLATE_KEYS, TPL_TEST, "user.reminder", "user.expired", "user.renewed", *extra}
    return sorted(keys)
