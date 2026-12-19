"""Announcements: one text sent to many users through the normal outbox (release 2026-11-19).

The flow is *dry run first*: :func:`select_audience` says who would get the message (counts per
channel) and :func:`build_preview` renders one example with the links masked.
:func:`send_announcement` then queues the messages in the caller's transaction. It needs the
dry run's total typed back (``expected_total``) so a stale form cannot send to a different
set, and a one-time ``token`` so a second click of the same form cannot send twice.

Recipients
----------
* Users that are ``active`` and not system. By default only those with a valid term (no expiry or an
  expiry in the future); ``include_expired`` adds the expired ones (still ``active``).
* **E-mail**: the user has a usable address and ``notify_email`` on. E-mail is the main channel.
* **Telegram** (only with ``include_telegram``): ``notify_telegram`` on and the account is
  ``linked`` or ``started``. A user with both gets both messages; a user with only Telegram
  gets only that.
* While user messages are not allowed (observe mode, :func:`user_messages_allowed`) nothing is
  sent.

Delivery
--------
One ``notifications`` row per user and channel (``dedup_key = announce:<id>:<user>:<channel>``),
template key ``user.announcement``, low priority (alerts and reminders go first), not before the end
of the quiet hours. The links are never stored: they are rendered again at send time (the row has
``include_links``). The sender's e-mail rate limiter applies as for every other e-mail. The subject
and body are the admin's text for this one send, stored in ``announcements``; they are validated
with the template editor's rules.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Final

from sqlalchemy import or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from mtpanel.db.enums import NotificationChannel, UserStatus
from mtpanel.db.models import Announcement, User
from mtpanel.domain import audit
from mtpanel.domain import notify_config as nc
from mtpanel.domain.bot_identity import load_bot_link
from mtpanel.domain.entry_points import ordered_user_links, template_links
from mtpanel.domain.errors import DomainError
from mtpanel.domain.outbox import enqueue
from mtpanel.domain.user_notices import (
    _TELEGRAM_DELIVERABLE,
    TPL_USER_ANNOUNCEMENT,
    _clean_email,
    _plan_fields,
    _plan_of,
    defer_quiet,
    load_admin_contact,
    user_context,
    user_messages_allowed,
)

__all__ = [
    "ANNOUNCE_ACTION",
    "ANNOUNCE_PRIORITY",
    "Audience",
    "Recipient",
    "SendResult",
    "StaleAudience",
    "build_preview",
    "dedup_key",
    "select_audience",
    "send_announcement",
    "uses_links",
    "validate_text",
]

logger = logging.getLogger(__name__)

ANNOUNCE_ACTION: Final = "announcement.send"
#: Behind alerts (lower numbers go first) and the default 5 of reminders and codes.
ANNOUNCE_PRIORITY: Final = 8
MAX_SUBJECT_CHARS: Final = 200

_EMAIL: Final = NotificationChannel.EMAIL_USER
_TG: Final = NotificationChannel.TG_USER

REASON_OBSERVE: Final = (
    "Панель пока только наблюдает за узлами, сообщения пользователям выключены: "
    "рассылка не отправляется."
)
REASON_NO_LINKS: Final = (
    "В тексте есть ссылки пользователя, а точек входа для ссылок нет: рассылка не отправлена."
)


class StaleAudience(DomainError):
    """The typed-back count differs from the current audience; ``actual`` is the current total."""

    def __init__(self, actual: int) -> None:
        super().__init__(
            f"Число получателей изменилось: сейчас {actual}. Проверьте пробный запуск ещё раз."
        )
        self.actual = actual


@dataclass(frozen=True, slots=True)
class Recipient:
    user_id: int
    channel: NotificationChannel
    address: str


@dataclass(slots=True)
class Audience:
    """Who would get the announcement, per channel."""

    email: list[Recipient] = field(default_factory=list)
    telegram: list[Recipient] = field(default_factory=list)

    @property
    def total(self) -> int:
        return len(self.email) + len(self.telegram)


@dataclass(frozen=True, slots=True)
class SendResult:
    announcement_id: int
    emails: int
    telegrams: int
    already_sent: bool = False


def dedup_key(announcement_id: int, user_id: int, channel: NotificationChannel) -> str:
    return f"announce:{announcement_id}:{user_id}:{channel.value}"


def validate_text(subject: str, body: str) -> list[str]:
    """Problems with the admin's text (the template editor's rules, both channels), in Russian."""
    problems = nc.validate_template_text(TPL_USER_ANNOUNCEMENT, "email", subject, body)
    if problems:
        return problems
    return nc.validate_template_text(TPL_USER_ANNOUNCEMENT, "telegram", None, body)


def uses_links(subject: str, body: str) -> bool:
    return any("links" in nc._find_variables(text) for text in (subject, body) if text)


def build_preview(subject: str, body: str, channel: str = "email") -> nc.Preview:
    """One rendered example (sample data, the links masked)."""
    return nc.build_preview(
        TPL_USER_ANNOUNCEMENT, channel, subject if channel == "email" else None, body
    )


async def select_audience(
    session: AsyncSession, *, now: int, include_expired: bool, include_telegram: bool
) -> Audience:
    """The recipients of an announcement by the rules in the module docstring."""
    condition = [User.status == UserStatus.ACTIVE.value, User.is_system.is_(False)]
    if not include_expired:
        condition.append(or_(User.expires_at.is_(None), User.expires_at > now))
    users = (await session.scalars(select(User).where(*condition).order_by(User.id))).all()
    audience = Audience()
    for user in users:
        address = _clean_email(user.email)
        if address is not None and user.notify_email:
            audience.email.append(Recipient(user.id, _EMAIL, address))
        telegram_id = user.telegram_user_id
        if (
            include_telegram
            and user.notify_telegram
            and isinstance(telegram_id, int)
            and telegram_id > 0
            and user.telegram_state in _TELEGRAM_DELIVERABLE
        ):
            audience.telegram.append(Recipient(user.id, _TG, str(telegram_id)))
    return audience


async def send_announcement(
    session: AsyncSession,
    *,
    subject: str,
    body: str,
    token: str,
    include_expired: bool,
    include_telegram: bool,
    expected_total: int | None,
    actor: str,
    now: int,
    ip: str | None = None,
    request_id: str | None = None,
) -> SendResult:
    """Queue the announcement. The caller commits (one transaction: all rows or none).

    Raises :class:`~mtpanel.domain.errors.ValidationError`-like :class:`DomainError` for a bad text,
    while user messages are off, without links to send, and :class:`StaleAudience` when
    ``expected_total`` (if given) differs from the current audience. A ``token`` that was used
    before returns the earlier result and queues nothing.
    """
    previous = await session.scalar(select(Announcement).where(Announcement.token == token))
    if previous is not None:
        return SendResult(previous.id, previous.email_count, previous.telegram_count, True)
    subject = subject.strip()
    body = nc.normalize_text(body)
    problems = validate_text(subject, body)
    if problems:
        raise nc.TemplateInvalid(problems)
    if not await user_messages_allowed(session):
        raise DomainError(REASON_OBSERVE)
    audience = await select_audience(
        session, now=now, include_expired=include_expired, include_telegram=include_telegram
    )
    if expected_total is not None and expected_total != audience.total:
        raise StaleAudience(audience.total)
    if audience.total == 0:
        raise DomainError("Получателей нет: рассылка не отправлена.")
    with_links = uses_links(subject, body)
    announcement = Announcement(
        token=token,
        subject=subject,
        body=body,
        include_expired=include_expired,
        include_telegram=include_telegram,
        email_count=0,
        telegram_count=0,
        actor=actor,
        created_at=now,
    )
    session.add(announcement)
    await session.flush()
    admin_contact = await load_admin_contact(session)
    bot_link = await load_bot_link(session)
    not_before = defer_quiet(now)
    counts = {_EMAIL: 0, _TG: 0}
    for recipient in sorted(
        [*audience.email, *audience.telegram], key=lambda r: (r.user_id, r.channel.value)
    ):
        user = await session.get(User, recipient.user_id)
        if user is None:  # pragma: no cover - selected in this transaction
            continue
        links = template_links(await ordered_user_links(session, user.secret)) if with_links else []
        if with_links and not links:
            raise DomainError(REASON_NO_LINKS)
        context = user_context(
            username=user.username,
            display_name=user.display_name,
            expires_at=user.expires_at,
            now=now,
            admin_contact=admin_contact,
            bot_link=bot_link,
            links=links,
            **_plan_fields(await _plan_of(session, user)),
        )
        context["announcement_id"] = announcement.id
        created = await enqueue(
            session,
            channel=recipient.channel,
            template_key=TPL_USER_ANNOUNCEMENT,
            context=context,
            dedup_key=dedup_key(announcement.id, user.id, recipient.channel),
            recipient=recipient.address,
            priority=ANNOUNCE_PRIORITY,
            not_before=not_before,
            user_id=user.id,
            include_links=with_links,
            now=now,
        )
        if created is not None:
            counts[recipient.channel] += 1
    announcement.email_count = counts[_EMAIL]
    announcement.telegram_count = counts[_TG]
    await audit.record(
        session,
        actor=actor,
        action=ANNOUNCE_ACTION,
        entity_type="announcement",
        entity_id=announcement.id,
        summary=f"Рассылка: {counts[_EMAIL]} писем, {counts[_TG]} в Telegram",
        diff={
            "emails": counts[_EMAIL],
            "telegram": counts[_TG],
            "include_expired": include_expired,
            "include_telegram": include_telegram,
            "subject": subject,
        },
        ip=ip,
        request_id=request_id,
        now=now,
    )
    return SendResult(announcement.id, counts[_EMAIL], counts[_TG])
