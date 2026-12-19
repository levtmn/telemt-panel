"""Messages to users: welcome, expiry reminders, "expired" and "renewed" (design 8.1-8.3, 8.5).

What lives here
---------------
* **Pure helpers** (no I/O, no clock): the quiet hours of user messages (22:00-09:00 MSK), the
  "next 10:00" of the expired message, the Russian plural of "день", the template context
  (:func:`user_context`), the reminder window test (:func:`reminder_due`) and the channel choice
  (:func:`resolve_deliveries`).
* **DB functions** (take the caller's ``AsyncSession`` first, never commit, never send):
  :func:`plan_reminders` (the idempotent reminder scheduler, one pass), :func:`enqueue_expired`
  (called by the expiry cut in its transaction), :class:`DefaultUserNotifier` (the
  ``billing.UserNotifier`` that queues ``user.renewed``) and :func:`ensure_default_reminder_rules`
  (seeds the default rule once).

Delivery rules (design 8.1)
---------------------------
A user is reached on **every enabled channel**: ``tg_user`` when the Telegram account is
deliverable, and ``email_user`` when ``users.email`` is set, ``notify_email`` is on and the address
is usable (:func:`deliveries_for_user`). Both channels get their own outbox row, the Telegram one
first. Only when neither channel is usable is the message stored as one ``suppressed`` outbox row
with a Russian reason (design 8.1: "None: suppressed with a reason"). That row is the record of the
fact "this user could not be told", it is never sent, and its ``dedup_key`` keeps the planner
idempotent. (The task brief said "no notification"; a suppressed row is not a notification in the
sense of a message to anyone, and it is the only way to make the omission visible in the journal
without repeating it every 5 minutes.)

Dedup keys of the two rows: the first delivery of the list keeps the plain key of the message
(``rem:...``, ``exp:...``, ``ren:...``, ``welcome:...``), the second one adds the suffix ``:email``.
The second row is created only when the first insert of the same call created its row, so a pass
that finds the plain key already present (queued before the channels were doubled, or by an earlier
pass) adds nothing and repeated passes stay idempotent (:func:`enqueue_to_user`).

Quiet hours
-----------
User messages are not sent between 22:00 and 09:00 Moscow time. 21:59:59 and 09:00:00 are outside
the quiet period, 22:00:00 and 08:59:59 inside. The ``user.expired`` and ``user.renewed`` messages
are deferred (``not_before`` moves to 09:00); a *reminder* is not deferred but skipped while the
clock is quiet (see :func:`reminder_due`): its window is one Moscow day, and a message pushed to
09:00 of the next day would arrive after that day.

Links only once (T13, owner decision 2026-11-17)
------------------------------------------------
Once per channel (``welcome:{user}`` and ``welcome:{user}:email``). A user's links carry the
user's secret and are sent by message **only once**, in the first
connection ("welcome") message :data:`TPL_USER_WELCOME`: queued when an admin creates the user and
by the explicit "Отправить ссылки" button (:func:`queue_welcome`). Reminders, "expired" and
"renewed" never contain links. Every user message ends with the bot paragraph (``bot_link``, the
bot's ``https://t.me/<username>``): the bot shows the payment date and the current links at any
time.

Secrets
-------
The context holds no secret: the welcome's links are passed to ``enqueue`` (which stores them
masked and renders the stored body with the mask), and the real links are resolved again at send
time (:func:`resolve_notification_links`, ``include_links``). Nothing else puts a link into a
context.
"""

from __future__ import annotations

import json
import logging
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import date, datetime, time, timedelta
from typing import Any, Final

from sqlalchemy import select
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.ext.asyncio import AsyncSession

from mtpanel.channels.render import TemplateRenderError
from mtpanel.db.enums import (
    NodeMode,
    NodeStatus,
    NotificationChannel,
    ReminderAudience,
    UserStatus,
)
from mtpanel.db.models import (
    Node,
    Notification,
    Payment,
    Plan,
    ReminderRule,
    Setting,
    SubscriptionPeriod,
    Trial,
    User,
)
from mtpanel.domain.bot_identity import load_bot_link
from mtpanel.domain.entry_points import ordered_user_links, template_links
from mtpanel.domain.outbox import enqueue
from mtpanel.i18n.ru import format_expiry_ru, format_money_minor, plural_ru
from mtpanel.timeutil import MSK, days_left, expiry_date, msk_dt

__all__ = [
    "ADMIN_CONTACT_KEY",
    "DEFAULT_REMINDER_OFFSET_DAYS",
    "DEFAULT_REMINDER_SEED_KEY",
    "DEFAULT_REMINDER_SEND_AT",
    "EMAIL_KEY_SUFFIX",
    "EXPIRED_SEND_HOUR",
    "QUIET_END_HOUR",
    "QUIET_START_HOUR",
    "TPL_USER_ANNOUNCEMENT",
    "TPL_USER_EXPIRED",
    "TPL_USER_LINK_CODE",
    "TPL_USER_REMINDER",
    "TPL_USER_RENEWED",
    "TPL_USER_TRIAL_ENDED",
    "TPL_USER_WELCOME",
    "USER_MESSAGES_KEY",
    "USER_TEMPLATE_KEYS",
    "DefaultUserNotifier",
    "Delivery",
    "ReminderReport",
    "ReminderRuleSpec",
    "WelcomeResult",
    "days_word",
    "default_notifier",
    "defer_quiet",
    "deliveries_for_user",
    "delivery_for_user",
    "enqueue_expired",
    "enqueue_to_user",
    "ensure_default_reminder_rules",
    "expired_not_before",
    "has_open_trial",
    "in_quiet_hours",
    "load_admin_contact",
    "next_ten_oclock",
    "parse_plan_kinds",
    "parse_send_at",
    "plan_reminders",
    "queue_welcome",
    "reminder_dedup_key",
    "reminder_due",
    "reminder_target_date",
    "reminder_window_open",
    "resolve_deliveries",
    "resolve_delivery",
    "resolve_notification_links",
    "rule_spec",
    "user_context",
    "user_messages_allowed",
    "welcome_dedup_key",
]

logger = logging.getLogger(__name__)

TPL_USER_REMINDER: Final = "user.reminder"
TPL_USER_EXPIRED: Final = "user.expired"
TPL_USER_RENEWED: Final = "user.renewed"
#: The first-connection message: the only one that carries the user's links (T13).
TPL_USER_WELCOME: Final = "user.welcome"
#: The e-mail with the code that links a Telegram account (not an editable broadcast template).
TPL_USER_LINK_CODE: Final = "user.link_code"
#: Sent once after a trial ended (T16); the trial lifecycle queues it, the expiry cut does not.
TPL_USER_TRIAL_ENDED: Final = "user.trial_ended"
#: A broadcast written by the admin per send (``mtpanel notify announce``, screen «Рассылка»).
TPL_USER_ANNOUNCEMENT: Final = "user.announcement"
USER_TEMPLATE_KEYS: Final = (
    TPL_USER_REMINDER,
    TPL_USER_EXPIRED,
    TPL_USER_RENEWED,
    TPL_USER_WELCOME,
    TPL_USER_ANNOUNCEMENT,
)

#: ``settings`` key (JSON string) with the contact the templates show as ``admin_contact``.
ADMIN_CONTACT_KEY: Final = "notify.admin_contact"
#: ``settings`` key that records that the default reminder rule was seeded (never seeded twice).
DEFAULT_REMINDER_SEED_KEY: Final = "reminders.default_seeded"

#: The default rule of design 8.3: one day before the expiry date, at 12:00 MSK.
DEFAULT_REMINDER_OFFSET_DAYS: Final = -1
DEFAULT_REMINDER_SEND_AT: Final = "12:00"
_DEFAULT_PLAN_KINDS: Final = "paid,trial,free"

#: User messages are not sent from 22:00 (inclusive) until 09:00 (exclusive) Moscow time.
QUIET_START_HOUR: Final = 22
QUIET_END_HOUR: Final = 9
#: The "expired" message goes out at the next 10:00 MSK (design 7.4).
EXPIRED_SEND_HOUR: Final = 10

_SEND_AT_RE: Final = re.compile(r"([01][0-9]|2[0-3]):([0-5][0-9])")
_VALID_PLAN_KINDS: Final = frozenset({"paid", "trial", "free"})
_MAX_ADMIN_CONTACT_CHARS: Final = 200
_MAX_EMAIL_CHARS: Final = 254

_REASON_NO_EMAIL: Final = "у пользователя не указана почта"
_REASON_EMAIL_OFF: Final = "почтовые уведомления отключены у пользователя"
_REASON_BAD_EMAIL: Final = "адрес почты пользователя некорректен"


# ---------------------------------------------------------------------------------------------
# Time rules (pure)
# ---------------------------------------------------------------------------------------------


def _msk_at(day: date, hour: int, minute: int = 0) -> int:
    return int(datetime.combine(day, time(hour, minute), tzinfo=MSK).timestamp())


def in_quiet_hours(ts: int) -> bool:
    """True from 22:00:00 up to and including 08:59:59 Moscow time."""
    hour = msk_dt(ts).hour
    return hour >= QUIET_START_HOUR or hour < QUIET_END_HOUR


def defer_quiet(ts: int) -> int:
    """``ts`` itself outside the quiet hours, otherwise the next 09:00:00 MSK."""
    if not in_quiet_hours(ts):
        return ts
    local = msk_dt(ts)
    day = local.date() + timedelta(days=1) if local.hour >= QUIET_START_HOUR else local.date()
    return _msk_at(day, QUIET_END_HOUR)


def next_ten_oclock(ts: int) -> int:
    """The first 10:00:00 MSK at or after ``ts``."""
    day = msk_dt(ts).date()
    candidate = _msk_at(day, EXPIRED_SEND_HOUR)
    return candidate if candidate >= ts else _msk_at(day + timedelta(days=1), EXPIRED_SEND_HOUR)


def expired_not_before(expires_at: int, now: int) -> int:
    """When the "expired" message may be sent: next 10:00 after the expiry, never in quiet hours.

    ``now`` is when the cut happened: a cut that runs late (the worker was down) must not queue a
    message in the past or into the night.
    """
    return defer_quiet(max(next_ten_oclock(expires_at), now))


def days_word(count: int) -> str:
    """The Russian noun that agrees with ``count``: 1 день, 2 дня, 5 дней, 11 дней, 21 день."""
    return plural_ru(count, "день", "дня", "дней")


# ---------------------------------------------------------------------------------------------
# Template context (pure)
# ---------------------------------------------------------------------------------------------


def user_context(
    *,
    username: str,
    display_name: str | None,
    expires_at: int | None,
    now: int,
    plan_name: str | None = None,
    plan_price_minor: int | None = None,
    currency: str = "RUB",
    admin_contact: str = "",
    amount_minor: int | None = None,
    amount_currency: str = "RUB",
    reason: str = "",
    bot_link: str = "",
    links: Sequence[Mapping[str, Any]] | None = None,
) -> dict[str, Any]:
    """The variables of the user templates (design 8.5), without secrets.

    ``expires_date`` is ``ДД.ММ.ГГГГ`` and ``expires_human`` the UI form
    ``ДД.ММ.ГГГГ (23:59 МСК)`` (a nonstandard imported moment shows its own time); both read
    ``бессрочно`` for a user without expiry. ``days_left`` is a Moscow calendar-date difference
    (0 on the expiry day, negative after it) and ``days_word`` agrees with it. ``links`` is an
    empty list unless the caller passes the entries of :func:`~mtpanel.domain.entry_points.
    template_links` (only the welcome message does; ``enqueue`` masks them and the real links are
    resolved again at send time). ``bot_link`` is ``https://t.me/<username>`` or empty when the
    bot's username is not known (:func:`mtpanel.domain.bot_identity.load_bot_link`).
    """
    if expires_at is None:
        expires_date = "бессрочно"
        remaining = 0
    else:
        expires_date = f"{msk_dt(expires_at):%d.%m.%Y}"
        remaining = days_left(expires_at, now)
    return {
        "name": (display_name or "").strip() or username,
        "username": username,
        "expires_date": expires_date,
        "expires_human": format_expiry_ru(expires_at),
        "days_left": remaining,
        "days_word": days_word(remaining),
        "plan_name": plan_name or "",
        "plan_price": (
            "" if plan_price_minor is None else format_money_minor(plan_price_minor, currency)
        ),
        "links": [dict(entry) for entry in links] if links else [],
        "admin_contact": admin_contact,
        "bot_link": bot_link,
        "amount": "" if amount_minor is None else format_money_minor(amount_minor, amount_currency),
        "reason": reason,
    }


# ---------------------------------------------------------------------------------------------
# Delivery choice (pure)
# ---------------------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Delivery:
    """How a user message is delivered: a channel and recipient, or a reason it is suppressed."""

    channel: NotificationChannel
    recipient: str
    suppress_reason: str | None = None

    @property
    def suppressed(self) -> bool:
        return self.suppress_reason is not None


#: ``users.telegram_state`` values for which the bot may write to the user.
_TELEGRAM_DELIVERABLE: Final = frozenset({"linked", "started"})


def deliveries_for_user(user: User) -> list[Delivery]:
    """:func:`resolve_deliveries` for the fields of a user row."""
    return resolve_deliveries(
        user.email,
        bool(user.notify_email),
        telegram_user_id=user.telegram_user_id,
        telegram_state=user.telegram_state,
        notify_telegram=bool(user.notify_telegram),
    )


def delivery_for_user(user: User) -> Delivery:
    """The first of :func:`deliveries_for_user`: the channel that decides the plain dedup key."""
    return deliveries_for_user(user)[0]


def _clean_email(email: str | None) -> str | None:
    """The address if it looks usable for a single mailbox, else ``None``."""
    if email is None:
        return None
    text = email.strip()
    if (
        not text
        or len(text) > _MAX_EMAIL_CHARS
        or any(ord(ch) < 32 or ord(ch) == 127 or ch.isspace() for ch in text)
        or "," in text
        or text.count("@") != 1
        or text.startswith("@")
        or text.endswith("@")
    ):
        return None
    return text


def _telegram_deliverable(
    telegram_user_id: int | None, telegram_state: str | None, notify_telegram: bool
) -> bool:
    return (
        notify_telegram
        and isinstance(telegram_user_id, int)
        and not isinstance(telegram_user_id, bool)
        and telegram_user_id > 0
        and telegram_state in _TELEGRAM_DELIVERABLE
    )


def _email_delivery(email: str | None, notify_email: bool) -> Delivery:
    """``email_user`` with the address, or the same delivery suppressed with the Russian reason.

    The order of the checks decides the reason: no address at all, then the switch, then a
    malformed address (which would be refused by the outbox and must not stop a whole pass).
    """
    channel = NotificationChannel.EMAIL_USER
    if email is None or not email.strip():
        return Delivery(channel, "", _REASON_NO_EMAIL)
    if not notify_email:
        return Delivery(channel, "", _REASON_EMAIL_OFF)
    clean = _clean_email(email)
    if clean is None:
        return Delivery(channel, "", _REASON_BAD_EMAIL)
    return Delivery(channel, clean)


def resolve_deliveries(
    email: str | None,
    notify_email: bool,
    *,
    telegram_user_id: int | None = None,
    telegram_state: str | None = None,
    notify_telegram: bool = False,
) -> list[Delivery]:
    """Every enabled channel: ``tg_user`` when deliverable, then ``email_user`` when usable.

    Telegram is used when the user has a Telegram id, ``notify_telegram`` is on and the state is
    ``linked`` or ``started`` (a ``blocked`` account is skipped until the user writes to the bot
    again). E-mail is used when the address is set, ``notify_email`` is on and the address passes
    the single-mailbox check. When neither is usable the list holds exactly one suppressed
    ``email_user`` delivery with the Russian reason (no address, switch off, malformed address, in
    that order). The list is never empty.
    """
    result: list[Delivery] = []
    if _telegram_deliverable(telegram_user_id, telegram_state, notify_telegram):
        result.append(Delivery(NotificationChannel.TG_USER, str(telegram_user_id)))
    mail = _email_delivery(email, notify_email)
    if not mail.suppressed or not result:
        result.append(mail)
    return result


def resolve_delivery(
    email: str | None,
    notify_email: bool,
    *,
    telegram_user_id: int | None = None,
    telegram_state: str | None = None,
    notify_telegram: bool = False,
) -> Delivery:
    """The first of :func:`resolve_deliveries`: ``tg_user`` if deliverable, else ``email_user``.

    This is the channel the message was addressed to before both channels were used; it keeps the
    plain dedup key. For a Telegram-only user whose message fails for good, the outbox may still add
    an e-mail copy (``fallback_for``) when the address became usable later.
    """
    return resolve_deliveries(
        email,
        notify_email,
        telegram_user_id=telegram_user_id,
        telegram_state=telegram_state,
        notify_telegram=notify_telegram,
    )[0]


EMAIL_KEY_SUFFIX: Final = ":email"


async def enqueue_to_user(
    session: AsyncSession,
    user: User,
    deliveries: Sequence[Delivery],
    *,
    base_key: str,
    **enqueue_kwargs: Any,
) -> list[Notification]:
    """Queue one message to each delivery; the rows created, in delivery order.

    The first delivery uses ``base_key``, the others ``base_key + ":email"``. The others are
    inserted only when the first insert created its row: a base row that already exists (an earlier
    pass, or a message queued before both channels were used) means nothing is added. An empty list
    is returned then. ``enqueue_kwargs`` are passed to :func:`mtpanel.domain.outbox.enqueue`.
    """
    created: list[Notification] = []
    for index, delivery in enumerate(deliveries):
        row = await enqueue(
            session,
            channel=delivery.channel,
            dedup_key=base_key if index == 0 else base_key + EMAIL_KEY_SUFFIX,
            recipient=delivery.recipient or None,
            user_id=user.id,
            suppress_reason=delivery.suppress_reason,
            **enqueue_kwargs,
        )
        if row is None:
            break
        created.append(row)
    return created


# ---------------------------------------------------------------------------------------------
# Reminder rules (pure)
# ---------------------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class ReminderRuleSpec:
    """A validated ``reminder_rules`` row. ``send_at`` is ``(hour, minute)`` in Moscow time."""

    id: int
    offset_days: int
    send_at: tuple[int, int]
    plan_kinds: frozenset[str]
    template_key: str
    enabled: bool = True
    audience: str = ReminderAudience.USER.value


def parse_send_at(text: str) -> tuple[int, int]:
    """``'12:00'`` -> ``(12, 0)``; ``ValueError`` unless exactly ``HH:MM`` (00:00-23:59)."""
    match = _SEND_AT_RE.fullmatch(text.strip()) if isinstance(text, str) else None
    if match is None:
        raise ValueError(f"send_at_local must be HH:MM, got {text!r}")
    return int(match.group(1)), int(match.group(2))


def parse_plan_kinds(text: str) -> frozenset[str]:
    """``'paid, trial'`` -> ``{'paid', 'trial'}``; unknown kinds are ignored (they match nobody)."""
    parts = {part.strip() for part in str(text).split(",")}
    return frozenset(part for part in parts if part in _VALID_PLAN_KINDS)


def rule_spec(row: ReminderRule) -> ReminderRuleSpec:
    """Validate a ``reminder_rules`` row (``ValueError`` for a malformed ``send_at_local``)."""
    return ReminderRuleSpec(
        id=int(row.id),
        offset_days=int(row.offset_days),
        send_at=parse_send_at(row.send_at_local),
        plan_kinds=parse_plan_kinds(row.plan_kinds),
        template_key=str(row.template_key),
        enabled=bool(row.enabled),
        audience=str(row.audience),
    )


def reminder_window_open(rule: ReminderRuleSpec, now: int) -> bool:
    """Is it time for ``rule`` to produce reminders at all? (enabled, user audience, hours)

    True when the rule is enabled, addressed to users, ``now`` is at or after today's ``send_at``
    (Moscow) and not in quiet hours. A missed window is therefore served late on the same day (any
    pass after ``send_at``) and never on a later day, because :func:`reminder_due` ties the user to
    *today*.
    """
    if not rule.enabled or rule.audience != ReminderAudience.USER.value:
        return False
    send_at = _msk_at(expiry_date(now), rule.send_at[0], rule.send_at[1])
    return now >= send_at and not in_quiet_hours(now)


def reminder_target_date(rule: ReminderRuleSpec, now: int) -> date | None:
    """The expiry date whose users are reminded today: ``today - offset_days`` (None if invalid)."""
    try:
        return expiry_date(now) - timedelta(days=rule.offset_days)
    except OverflowError:
        return None


def reminder_due(
    rule: ReminderRuleSpec, expires_at: int | None, plan_kind: str | None, now: int
) -> bool:
    """Does ``rule`` want a reminder for a user with this expiry and plan kind right now?

    ``expiry_date + offset == today_msk``, ``now >= send_at``, outside quiet hours, the plan kind
    in ``plan_kinds`` and a set expiry. A rule at or before the expiry (``offset_days <= 0``) also
    needs the expiry to be still ahead (``expires_at > now``): such a reminder says "valid until
    ...", which is false for an imported exact moment earlier on the day (the "expired" message
    covers that user). A positive offset is a deliberate follow-up after the expiry and keeps
    working. Users without an expiry or without a plan are never reminded.
    """
    if expires_at is None or plan_kind is None or plan_kind not in rule.plan_kinds:
        return False
    if rule.offset_days <= 0 and expires_at <= now:
        return False
    if not reminder_window_open(rule, now):
        return False
    target = reminder_target_date(rule, now)
    return target is not None and expiry_date(expires_at) == target


def reminder_dedup_key(rule_id: int, user_id: int, expires_at: int) -> str:
    """``rem:{rule}:{user}:{expires_at}`` (design 8.2)."""
    return f"rem:{rule_id}:{user_id}:{expires_at}"


# ---------------------------------------------------------------------------------------------
# DB helpers
# ---------------------------------------------------------------------------------------------


async def load_admin_contact(session: AsyncSession) -> str:
    """``settings['notify.admin_contact']`` as one clean line, or ``''`` when unset or malformed."""
    raw = await session.scalar(select(Setting.value_json).where(Setting.key == ADMIN_CONTACT_KEY))
    if raw is None:
        return ""
    try:
        value = json.loads(raw)
    except (ValueError, RecursionError):
        return ""
    if not isinstance(value, str):
        return ""
    line = " ".join(value.split())
    return line[:_MAX_ADMIN_CONTACT_CHARS]


#: ``settings`` key: ``"on"`` / ``"off"`` force the answer of :func:`user_messages_allowed`;
#: anything else (unset) means "auto".
USER_MESSAGES_KEY: Final = "notify.user_messages"


async def user_messages_allowed(session: AsyncSession) -> bool:
    """May the panel write to users (reminders, "expired", "renewed") right now?

    While the panel only **observes** (shadow mode: nodes are registered and none is managed) the
    old system is still the one that serves and mails the users, so a message from the panel
    would be a duplicate or plainly wrong. The automatic rule: allowed unless at least one live
    node exists and none of them is in managed mode. ``settings['notify.user_messages']`` set to
    ``"on"`` or ``"off"`` overrides it (``mtpanel notify user-messages``). Nothing is queued while
    the answer is no: a message planned in shadow mode must not go out after the cutover.
    """
    raw = await session.scalar(select(Setting.value_json).where(Setting.key == USER_MESSAGES_KEY))
    if raw is not None:
        try:
            forced = json.loads(raw)
        except (ValueError, RecursionError):
            forced = None
        if forced == "on":
            return True
        if forced == "off":
            return False
    modes = (
        await session.scalars(select(Node.mode).where(Node.status != NodeStatus.REMOVED.value))
    ).all()
    return not modes or NodeMode.MANAGED.value in modes


async def ensure_default_reminder_rules(session: AsyncSession, *, now: int = 0) -> bool:
    """Seed the default reminder rule once; ``True`` when a rule was created. Idempotent.

    The rule is ``offset_days=-1``, ``12:00``, audience ``user``, ``paid,trial,free`` (design 8.3).
    It is created only when the ``reminders.default_seeded`` marker is absent *and* the table is
    empty, and the marker is written either way, so an admin who deleted every rule does not get
    the default back on the next start. The caller commits (the worker calls it in ``write_tx``).
    """
    marker = await session.scalar(
        select(Setting.key).where(Setting.key == DEFAULT_REMINDER_SEED_KEY)
    )
    if marker is not None:
        return False
    existing = await session.scalar(select(ReminderRule.id).limit(1))
    created = existing is None
    if created:
        session.add(
            ReminderRule(
                offset_days=DEFAULT_REMINDER_OFFSET_DAYS,
                send_at_local=DEFAULT_REMINDER_SEND_AT,
                audience=ReminderAudience.USER.value,
                template_key=TPL_USER_REMINDER,
                plan_kinds=_DEFAULT_PLAN_KINDS,
                enabled=True,
            )
        )
    await session.execute(
        sqlite_insert(Setting)
        .values(
            key=DEFAULT_REMINDER_SEED_KEY,
            value_json="true",
            value_enc=None,
            updated_at=now,
            updated_by="worker",
        )
        .on_conflict_do_nothing(index_elements=["key"])
    )
    await session.flush()
    return created


async def _plan_of(session: AsyncSession, user: User) -> Plan | None:
    return await session.get(Plan, user.plan_id) if user.plan_id is not None else None


def _plan_fields(plan: Plan | None) -> dict[str, Any]:
    if plan is None:
        return {"plan_name": None, "plan_price_minor": None}
    return {
        "plan_name": plan.name,
        "plan_price_minor": plan.price_minor,
        "currency": plan.currency,
    }


# ---------------------------------------------------------------------------------------------
# Reminder scheduler
# ---------------------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class ReminderReport:
    """What one :func:`plan_reminders` pass did (for logs and tests).

    ``queued`` and ``suppressed`` count messages (outbox rows): a user reached on two channels
    adds 2 to ``queued``. ``duplicates`` counts users whose plain-key row already existed.
    """

    rules: int = 0
    candidates: int = 0
    queued: int = 0
    suppressed: int = 0
    duplicates: int = 0
    bad_rules: int = 0


async def plan_reminders(session: AsyncSession, now: int) -> ReminderReport:
    """One pass of the reminder scheduler (design 8.3). Idempotent; the caller commits.

    For every enabled user-audience rule whose window is open (see :func:`reminder_window_open`) it
    selects the active, non-system users whose expiry falls on the Moscow date
    ``today - offset_days`` and whose plan kind the rule covers, and queues one ``user.reminder``
    each (``INSERT OR IGNORE`` through the unique ``dedup_key`` ``rem:{rule}:{user}:{expires_at}``,
    so a second pass, a restart or two workers produce no duplicates). ``ref_expires_at`` is the
    expiry the message was planned for: a renewal or an edit cancels it, both in
    ``billing.renew`` (pending rows) and at send time (the outbox pre-send check). A user the
    rule cannot reach (no mailbox, switch off) gets a ``suppressed`` row instead (see the module
    docstring). A rule with a malformed ``send_at_local`` or a template that cannot be rendered
    is skipped (logged) without stopping the other rules.
    """
    if not await user_messages_allowed(session):
        return ReminderReport()
    rows = (await session.scalars(select(ReminderRule).order_by(ReminderRule.id))).all()
    report_rules = report_candidates = queued = suppressed = duplicates = bad = 0
    contact: str | None = None
    bot_link = ""
    for row in rows:
        try:
            rule = rule_spec(row)
        except (ValueError, TypeError):
            bad += 1
            logger.warning("reminder rule %s has a malformed send_at_local; skipped", row.id)
            continue
        if row.template_key != TPL_USER_REMINDER:
            # a user rule may only send the reminder text: 'expired'/'renewed' sent on a running
            # subscription would be a false statement (and duplicate the real message)
            bad += 1
            logger.warning("reminder rule %s uses template %s; skipped", row.id, row.template_key)
            continue
        if not reminder_window_open(rule, now):
            continue
        target = reminder_target_date(rule, now)
        if target is None:
            continue
        report_rules += 1
        start = _msk_at(target, 0)
        end = _msk_at(target + timedelta(days=1), 0)
        found = await session.execute(
            select(User, Plan)
            .join(Plan, Plan.id == User.plan_id)
            .where(
                User.status == UserStatus.ACTIVE.value,
                User.is_system.is_(False),
                User.expires_at.is_not(None),
                User.expires_at >= (max(start, now + 1) if rule.offset_days <= 0 else start),
                User.expires_at < end,
                Plan.kind.in_(sorted(rule.plan_kinds)),
                # a trial (24 hours) is not reminded of its end: it gets its own "trial ended" mail
                ~select(Trial.id)
                .where(
                    Trial.user_id == User.id,
                    Trial.converted_at.is_(None),
                    Trial.deleted_at.is_(None),
                )
                .exists(),
            )
            .order_by(User.id)
        )
        for user, plan in found.all():
            if user.expires_at is None or not reminder_due(rule, user.expires_at, plan.kind, now):
                continue  # defensive: the query already encodes the same condition
            report_candidates += 1
            if contact is None:
                contact = await load_admin_contact(session)
                bot_link = await load_bot_link(session)
            deliveries = deliveries_for_user(user)
            context = user_context(
                username=user.username,
                display_name=user.display_name,
                expires_at=user.expires_at,
                now=now,
                admin_contact=contact,
                bot_link=bot_link,
                **_plan_fields(plan),
            )
            try:
                made = await enqueue_to_user(
                    session,
                    user,
                    deliveries,
                    base_key=reminder_dedup_key(rule.id, user.id, user.expires_at),
                    template_key=rule.template_key,
                    context=context,
                    not_before=now,
                    ref_expires_at=user.expires_at,
                    now=now,
                )
            except TemplateRenderError as exc:
                bad += 1
                logger.warning("reminder rule %s: template cannot be rendered (%s)", rule.id, exc)
                break
            if not made:
                duplicates += 1
            for message in made:
                if message.status == "suppressed":
                    suppressed += 1
                else:
                    queued += 1
    return ReminderReport(
        rules=report_rules,
        candidates=report_candidates,
        queued=queued,
        suppressed=suppressed,
        duplicates=duplicates,
        bad_rules=bad,
    )


# ---------------------------------------------------------------------------------------------
# "Expired" and "renewed"
# ---------------------------------------------------------------------------------------------


async def has_open_trial(session: AsyncSession, user_id: int) -> bool:
    """Is ``user_id`` the user of a trial that is not converted or deleted (T16)?

    The expiry cut uses it to leave the "expired" message to the trial's own "trial ended" mail
    (:mod:`mtpanel.domain.trial_lifecycle`): the two would say the same thing twice.
    """
    found = await session.scalar(
        select(Trial.id)
        .where(
            Trial.user_id == user_id,
            Trial.converted_at.is_(None),
            Trial.deleted_at.is_(None),
        )
        .limit(1)
    )
    return found is not None


async def enqueue_expired(
    session: AsyncSession,
    user: User,
    expires_at: int,
    now: int,
    *,
    admin_contact: str | None = None,
    plans: dict[int | None, Plan | None] | None = None,
    bot_link: str | None = None,
) -> tuple[bool, bool]:
    """Queue ``user.expired`` for ``user`` whose expiry ``expires_at`` has just been applied.

    ``dedup_key = exp:{user}:{expires_at}``, ``ref_expires_at = expires_at`` (a renewal cancels it,
    and the outbox pre-send check refuses it unless the user is still active, still has that
    expiry and ``expires_at <= now``), ``not_before`` = next 10:00 MSK, never in quiet hours.
    Returns ``(created, suppressed)`` (created = the plain-key row was created, so a user on two
    channels still gives one pair); ``(False, False)`` when the row already existed. Runs in the
    cut's transaction. A batch caller passes ``admin_contact``, ``bot_link`` and a ``plans`` cache
    (plan id -> plan) to avoid repeating the same queries for every user.
    """
    if not await user_messages_allowed(session):
        return (False, False)
    if await has_open_trial(session, user.id):
        return (False, False)  # the trial lifecycle sends its own "trial ended" mail
    if plans is None:
        plans = {}
    if user.plan_id not in plans:
        plans[user.plan_id] = await _plan_of(session, user)
    plan = plans[user.plan_id]
    if admin_contact is None:
        admin_contact = await load_admin_contact(session)
    if bot_link is None:
        bot_link = await load_bot_link(session)
    deliveries = deliveries_for_user(user)
    context = user_context(
        username=user.username,
        display_name=user.display_name,
        expires_at=expires_at,
        now=now,
        admin_contact=admin_contact,
        bot_link=bot_link,
        **_plan_fields(plan),
    )
    rows = await enqueue_to_user(
        session,
        user,
        deliveries,
        base_key=f"exp:{user.id}:{expires_at}",
        template_key=TPL_USER_EXPIRED,
        context=context,
        not_before=expired_not_before(expires_at, now),
        ref_expires_at=expires_at,
        now=now,
    )
    return bool(rows), bool(rows) and deliveries[0].suppressed


class DefaultUserNotifier:
    """The ``billing.UserNotifier`` that queues ``user.renewed`` (design 7.3 step 5).

    Called by ``billing.renew`` inside the renewal's transaction, after the newest
    ``subscription_periods`` row of the user was flushed; that row's id is the dedup key
    ``ren:{period_id}``, so a replayed renewal cannot produce a second message. The message is
    deferred out of the quiet hours and carries no ``ref_expires_at`` (a later change of the date
    must not cancel the news of this renewal). The amount is that of the period's payment, if
    any. A user that is still not ``active`` after the renewal (a block the admin chose not to lift)
    gets no message: "access extended" would be false.
    """

    async def renewed(
        self, session: AsyncSession, user: User, new_expires_at: int | None, now: int
    ) -> None:
        if user.status != UserStatus.ACTIVE.value:
            # renewed on paper but still switched off (an admin/abuse block the admin did not
            # lift): "your access is extended" would be a lie
            logger.info("user.renewed: user %s is not active; not queued", user.id)
            return
        if not await user_messages_allowed(session):
            logger.info("user.renewed: user messages are off (observe mode); not queued")
            return
        period = (
            await session.execute(
                select(SubscriptionPeriod)
                .where(SubscriptionPeriod.user_id == user.id)
                .order_by(SubscriptionPeriod.id.desc())
                .limit(1)
            )
        ).scalar_one_or_none()
        if period is None:  # nothing to key the message on: never invent a key
            logger.warning("user.renewed: user %s has no subscription period; not queued", user.id)
            return
        amount: int | None = None
        currency = "RUB"
        if period.payment_id is not None:
            payment = await session.get(Payment, period.payment_id)
            if payment is not None:
                amount, currency = payment.amount_minor, payment.currency
        plan = await _plan_of(session, user)
        deliveries = deliveries_for_user(user)
        context = user_context(
            username=user.username,
            display_name=user.display_name,
            expires_at=new_expires_at,
            now=now,
            admin_contact=await load_admin_contact(session),
            bot_link=await load_bot_link(session),
            amount_minor=amount,
            amount_currency=currency,
            **_plan_fields(plan),
        )
        await enqueue_to_user(
            session,
            user,
            deliveries,
            base_key=f"ren:{period.id}",
            template_key=TPL_USER_RENEWED,
            context=context,
            not_before=defer_quiet(now),
            now=now,
        )


# ---------------------------------------------------------------------------------------------
# Welcome (the only message with links)
# ---------------------------------------------------------------------------------------------

_REASON_OBSERVE: Final = (
    "Панель пока только наблюдает за узлами: пользователя там ещё нет, его ссылки не работают, "
    "поэтому сообщение не отправлено."
)
_REASON_NO_LINKS: Final = "Нет ни одной ссылки для пользователей: сообщение не отправлено."
_REASON_NOT_ACTIVE: Final = "Пользователь отключён или удалён: ссылки не отправлены."
_REASON_SYSTEM: Final = "Служебному пользователю сообщения не отправляются."
_REASON_ALREADY: Final = "Первое сообщение со ссылками этому пользователю уже отправлялось."
_REASON_THIS_MINUTE: Final = "Ссылки только что поставлены в очередь: повторите через минуту."


def welcome_dedup_key(user_id: int, *, resend_at: int | None = None) -> str:
    """``welcome:{user}`` (once per user, ever), or ``welcome:{user}:{minute}`` for a re-send."""
    if resend_at is None:
        return f"welcome:{user_id}"
    return f"welcome:{user_id}:{resend_at // 60}"


@dataclass(frozen=True, slots=True)
class WelcomeResult:
    """What :func:`queue_welcome` did. ``reason`` is a Russian sentence when ``queued`` is false.

    ``queued`` is true when at least one deliverable row was created (one per enabled channel).
    ``suppressed`` is true when only a suppressed row was stored (no usable channel); then
    ``reason`` says why and ``queued`` is false: the journal has the row, nobody was told.
    """

    queued: bool
    reason: str = ""
    suppressed: bool = False


async def queue_welcome(
    session: AsyncSession, user: User, *, now: int, resend: bool = False, immediate: bool = False
) -> WelcomeResult:
    """Queue the first-connection message with the user's links. The caller commits.

    ``resend=False`` is the automatic message after an admin created the user: deferred out of the
    quiet hours, ``dedup_key = welcome:{user}`` (once per user and channel, ever: the e-mail row
    adds ``:email``). ``resend=True`` is the
    admin's "Отправить ссылки" button: due now, ``dedup_key = welcome:{user}:{minute}``, so it
    bypasses the once-only key (a double click within the minute still queues one message).

    Nothing is queued (and the reason is returned in Russian) for a system, disabled or deleted
    user, while user messages are off (observe mode: the user does not exist on the nodes yet, the
    links would not work) and when there are no links. A user without a usable address gets a
    ``suppressed`` row, like a reminder. The links are resolved here only to render the stored
    (masked) body; ``enqueue`` never stores them and they are resolved again at send time.
    ``immediate`` keeps the once-only key but makes the message due now, also in quiet hours (a
    trial: the person is waiting for the links on the web page).
    """
    if user.is_system:
        return WelcomeResult(False, _REASON_SYSTEM)
    if user.status != UserStatus.ACTIVE.value:
        return WelcomeResult(False, _REASON_NOT_ACTIVE)
    if not await user_messages_allowed(session):
        return WelcomeResult(False, _REASON_OBSERVE)
    links = template_links(await ordered_user_links(session, user.secret))
    if not links:
        return WelcomeResult(False, _REASON_NO_LINKS)
    plan = await _plan_of(session, user)
    deliveries = deliveries_for_user(user)
    context = user_context(
        username=user.username,
        display_name=user.display_name,
        expires_at=user.expires_at,
        now=now,
        admin_contact=await load_admin_contact(session),
        bot_link=await load_bot_link(session),
        links=links,
        **_plan_fields(plan),
    )
    rows = await enqueue_to_user(
        session,
        user,
        deliveries,
        base_key=welcome_dedup_key(user.id, resend_at=now if resend else None),
        template_key=TPL_USER_WELCOME,
        context=context,
        not_before=now if (resend or immediate) else defer_quiet(now),
        include_links=True,
        now=now,
    )
    if not rows:
        return WelcomeResult(False, _REASON_THIS_MINUTE if resend else _REASON_ALREADY)
    if all(row.status == "suppressed" for row in rows):
        return WelcomeResult(False, deliveries[0].suppress_reason or "", suppressed=True)
    return WelcomeResult(True)


async def resolve_notification_links(
    session: AsyncSession, notification: Notification
) -> list[dict[str, Any]]:
    """The real links of the user a notification is for, in the user-facing order.

    The outbox ``LinkResolver``: called at send time with a read-only session, the result is used
    to render the message and is never stored. Raises ``LookupError`` when the user is gone or has
    no link, so the sender reports "cannot resolve links" instead of sending a message without any.
    """
    user = await session.get(User, notification.user_id) if notification.user_id else None
    if user is None or user.is_system:
        raise LookupError("the user of the message does not exist")
    links = template_links(await ordered_user_links(session, user.secret))
    if not links:
        raise LookupError("there are no links to send")
    return links


#: The instance ``web/routes/billing.py`` looks up by this name.
default_notifier: Final = DefaultUserNotifier()
