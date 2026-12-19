"""The user side of the one Telegram bot (work item T11): links, term and e-mail linking.

Who gets here: a private chat whose sender is **not** an effective admin id (admins keep the admin
commands, see :mod:`mtpanel.bot.core`). Groups, channels, edited messages and callback queries are
never served.

Known account (the Telegram id is linked to a user)
---------------------------------------------------
Every message stamps ``telegram_seen_at`` and moves the state to ``started`` (so the bot may write
back, also after a ``blocked`` episode). ``/start`` or any other text answers with the reply
keyboard (two buttons, «Статус» and «Адреса прокси») and a one-line hint; «Адреса прокси» sends the
user's ``tg://`` links, numbered «1.», «2.», ... in the user-facing order and **without** the
internal entry point labels; «Статус» sends the status and the paid-until date (plan and device
count only when they mean something to the user, see :func:`status_lines`). The old button texts
«Мои ссылки» / «Мой срок» are still accepted (an old keyboard may be on the phone). A disabled
or deleted user gets the card with that status and **no links**. Links go only to the linked
account, because the account *is* the sender of the message. A link is never called "working":
the panel has no probe data.

Unknown account
---------------
``/start`` greets and asks for the e-mail given at connection. Text that looks like an e-mail
address of an existing user runs :func:`~mtpanel.domain.telegram_users.start_link` and always
answers the same neutral sentence (no account enumeration). Six digits run
:func:`~mtpanel.domain.telegram_users.verify_link`.
Anything else gets one fixed hint (and the trial form URL, when ``[telegram] trial_url`` is set).

Trial (T16, only with ``[trial] enabled``)
------------------------------------------
An address that belongs to no user goes the trial way: one line says that writing the address is
the consent to its processing, then :func:`mtpanel.domain.trials.request_code` (source ``bot``,
bound to this Telegram id) mails a code. The six digits that follow run
:func:`mtpanel.domain.trials.verify_code`: the person gets a trial user (24 hours), the Telegram id
is linked to it and «Адреса прокси» is shown at once. One trial per Telegram id and per address.
Without ``[trial] enabled`` the bot creates no users and behaves as before.

Hygiene
-------
Per-sender limit: 20 updates per minute for non-admins, the excess dropped silently. Nothing from a
message (text, e-mail, code, links) is logged: handlers log class names only, and the counters are
the only record (``user_handled``, ``user_rate_limited``, ``user_errors``).
"""

from __future__ import annotations

import logging
import re
from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from typing import Any, Final

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from mtpanel.bot.ratelimit import SlidingWindowLimiter
from mtpanel.bot.types import MAX_MESSAGE_CHARS, BotReply
from mtpanel.config import Settings
from mtpanel.crypto import SecretBox
from mtpanel.db.engine import write_tx
from mtpanel.db.enums import UserStatus
from mtpanel.db.models import TelegramLinkCode, User
from mtpanel.domain import telegram_users as tg
from mtpanel.domain import trials
from mtpanel.domain.entry_points import RU_BLOCKED_HEADING
from mtpanel.domain.user_notices import load_admin_contact
from mtpanel.i18n import ru
from mtpanel.links import Link
from mtpanel.timeutil import Clock

__all__ = [
    "BUTTON_LINKS",
    "BUTTON_TERM",
    "KEYBOARD",
    "MAX_TEXT_CHARS",
    "OLD_BUTTON_LINKS",
    "OLD_BUTTON_TERM",
    "USER_LIMIT",
    "USER_WINDOW_S",
    "UserSide",
    "extract_private_message",
    "status_lines",
]

log = logging.getLogger(__name__)

BUTTON_LINKS: Final = "Адреса прокси"
BUTTON_TERM: Final = "Статус"
#: The previous button texts, still understood as input.
OLD_BUTTON_LINKS: Final = "Мои ссылки"
OLD_BUTTON_TERM: Final = "Мой срок"
KEYBOARD: Final = ((BUTTON_LINKS, BUTTON_TERM),)

#: Incoming text is cut to this many characters before it is looked at.
MAX_TEXT_CHARS: Final = 256
#: Updates per sender per window.
USER_LIMIT: Final = 20
USER_WINDOW_S: Final = 60

_CODE_RE: Final = re.compile(r"[0-9]{6}")
_START_RE: Final = re.compile(r"/start(?:@[A-Za-z0-9_]{1,64})?(?:\s.*)?", re.DOTALL)

TEXT_GREETING: Final = (
    "Здравствуйте! Это бот сервиса прокси для Telegram. "
    "Здесь можно посмотреть адреса прокси и срок оплаты."
)
TEXT_ASK_EMAIL: Final = (
    "Для авторизации в сервисе необходимо указать эл. почту и подтвердить её.\n"
    "Отправьте адрес следующим сообщением."
)
TEXT_NEUTRAL: Final = "Если этот адрес есть у нас, на него отправлен код.\nПришлите код из письма."
TEXT_TOO_MANY: Final = "Слишком много запросов. Попробуйте позже."
TEXT_CODE_FAILED: Final = (
    "Код не подошёл или устарел. Чтобы получить новый, напишите e-mail ещё раз."
)
TEXT_LINKED: Final = "Готово: этот Telegram привязан к вашему доступу."
TEXT_HINT_UNKNOWN: Final = f"{TEXT_ASK_EMAIL}\nЕсли вам пришёл код из письма, напишите его."
TEXT_HINT_KNOWN: Final = "Выберите кнопку ниже: «Статус» или «Адреса прокси»."
TEXT_ERROR: Final = "Ошибка, попробуйте позже."
TEXT_TRIAL_CONSENT: Final = (
    "Вы написали свой e-mail, и мы считаем это согласием на его обработку "
    "для выдачи бесплатного пробного доступа."
)
TEXT_TRIAL_SENT: Final = "Если адрес верный, на него отправлен код.\nПришлите код из письма."
TEXT_TRIAL_UNAVAILABLE: Final = "Пробный доступ сейчас недоступен. Попробуйте позже."
TEXT_TRIAL_EXISTS: Final = "Бесплатный тест для этого адреса уже был выдан."
TEXT_TRIAL_BAD_EMAIL: Final = "Проверьте адрес электронной почты."
TEXT_TRIAL_DISPOSABLE: Final = (
    "Временные почтовые ящики не поддерживаются — укажите постоянный адрес."
)
TEXT_TRIAL_QUOTA: Final = "Бесплатные тесты на сегодня закончились — напишите администратору."
TEXT_TRIAL_COOLDOWN: Final = "Код уже отправлен. Повторно — через минуту."
TEXT_LINKS_FOOTER: Final = (
    "Добавьте все ссылки в список прокси и поставьте галочку «Автопереключение прокси», "
    "чтобы всегда оставаться на связи."
)
TEXT_NO_ENTRY_POINTS: Final = "Ссылок пока нет."

_STATUS_TEXT: Final[Mapping[str, str]] = {
    UserStatus.ACTIVE.value: "активна",
    UserStatus.DISABLED.value: "отключена",
    UserStatus.DELETED.value: "удалена",
}
_STATUS_EXPIRED: Final = "истекла"


def extract_private_message(update: Mapping[str, Any]) -> tuple[int, Mapping[str, Any]] | None:
    """``(sender id, message)`` for a plain private-chat message from a human, else ``None``.

    The chat must be private and its id must equal the sender's (a message forwarded into a bot
    chat by someone else still has the real sender in ``from``).
    """
    message = update.get("message")
    if not isinstance(message, Mapping):
        return None
    sender = message.get("from")
    if not isinstance(sender, Mapping) or sender.get("is_bot") is True:
        return None
    user_id = sender.get("id")
    if not isinstance(user_id, int) or isinstance(user_id, bool) or user_id <= 0:
        return None
    chat = message.get("chat")
    if not isinstance(chat, Mapping) or chat.get("type") != "private":
        return None
    chat_id = chat.get("id")
    if not isinstance(chat_id, int) or isinstance(chat_id, bool) or chat_id != user_id:
        return None
    return user_id, message


def link_lines(links: Sequence[Link]) -> list[str]:
    """One line per link (``N. url``, numbered continuously, no entry point label).

    The links marked "not for Russia" (they come last, see
    :func:`mtpanel.domain.entry_points.user_facing_order`) are preceded by
    :data:`mtpanel.domain.entry_points.RU_BLOCKED_HEADING`, glued to the first of them so a split
    into several messages never leaves the heading alone at the end of one."""
    lines: list[str] = []
    heading_due = True
    for number, link in enumerate(links, start=1):
        line = f"{number}. {link.url}"
        if link.ru_blocked and heading_due:
            line = f"{RU_BLOCKED_HEADING}\n{line}"
            heading_due = False
        lines.append(line)
    return lines


def status_lines(
    *,
    status: str,
    expires_at: int | None,
    now: int,
    plan_name: str | None,
    plan_is_system: bool,
    plan_price_minor: int | None,
    devices: int | None,
) -> list[str]:
    """The lines of the «Статус» answer (pure): only what means something to the user.

    * the status in plain Russian (an active user past the expiry reads «истекла»);
    * «Оплачено до DD.MM.YYYY (23:59 МСК)» or «Без срока»;
    * the plan only when it is not a system/import plan and has a price;
    * the device count only when the plan or the user sets a limit (never «без ограничений»).
    """
    expired = expires_at is not None and expires_at <= now
    word = (
        _STATUS_EXPIRED
        if status == UserStatus.ACTIVE.value and expired
        else _STATUS_TEXT.get(status, status)
    )
    lines = [f"Статус: {word}"]
    if expires_at is None:
        lines.append("Без срока")
    else:
        lines.append(f"Оплачено до {ru.format_expiry_ru(expires_at)}")
    if plan_name and not plan_is_system and plan_price_minor:
        lines.append(f"Тариф: {plan_name}")
    if devices is not None:
        lines.append(f"Лимит устройств: {devices}")
    return lines


def _chunks(lines: list[str], footer: str) -> list[str]:
    """Messages of at most :data:`MAX_MESSAGE_CHARS` characters: the lines, then the footer."""
    messages: list[str] = []
    current = ""
    for line in lines:
        candidate = f"{current}\n{line}" if current else line
        if len(candidate) > MAX_MESSAGE_CHARS - 200 and current:
            messages.append(current)
            current = line
        else:
            current = candidate
    tail = f"{current}\n\n{footer}" if current else footer
    messages.append(tail)
    return messages


class UserSide:
    """Handles the private messages of non-admins (see the module docstring)."""

    def __init__(
        self,
        sessionmaker: async_sessionmaker[AsyncSession],
        clock: Clock,
        *,
        box: SecretBox | None = None,
        trial_url: str | None = None,
        smtp_configured: Callable[[], bool] | bool = True,
        settings: Settings | None = None,
        limit: int = USER_LIMIT,
        window_s: int = USER_WINDOW_S,
    ) -> None:
        self._sm = sessionmaker
        self._clock = clock
        self._box = box
        self._settings = settings
        self._trial_url = trial_url
        self._smtp_configured: Callable[[], bool] = (
            smtp_configured if callable(smtp_configured) else (lambda: smtp_configured)
        )
        self._limiter = SlidingWindowLimiter(limit, window_s)
        self._window_s = window_s
        self._last_gc = 0
        #: ``user_handled`` / ``user_rate_limited`` / ``user_errors``: counts only, never text.
        self.counters: Counter[str] = Counter()

    # -- entry point -------------------------------------------------------------------------

    async def handle(self, sender_id: int, message: Mapping[str, Any], now: int) -> list[BotReply]:
        """The replies to one private message of a non-admin (empty when rate limited)."""
        if now - self._last_gc >= self._window_s:
            self._last_gc = now
            self._limiter.forget_idle(now)
        if not self._limiter.allow(sender_id, now):
            self.counters["user_rate_limited"] += 1
            return []
        chat_id = int(message["chat"]["id"])
        raw = message.get("text")
        text = raw[:MAX_TEXT_CHARS].strip() if isinstance(raw, str) else ""
        try:
            async with write_tx(self._sm) as session:
                texts, keyboard = await self._reply(session, sender_id, text, now)
        except Exception as exc:  # the loop must survive any handler bug
            self.counters["user_errors"] += 1
            log.error("user bot: handler failed (%s)", type(exc).__name__)
            return [BotReply("message", TEXT_ERROR, chat_id=chat_id)]
        self.counters["user_handled"] += 1
        replies = [BotReply("message", body, chat_id=chat_id) for body in texts]
        if keyboard and replies:
            first = replies[0]
            replies[0] = BotReply("message", first.text, chat_id=chat_id, keyboard=KEYBOARD)
        return replies

    # -- the two kinds of sender -------------------------------------------------------------

    async def _reply(
        self, session: AsyncSession, sender_id: int, text: str, now: int
    ) -> tuple[list[str], bool]:
        """``(message texts, attach the keyboard to the first)``."""
        user = await tg.user_for_telegram(session, sender_id)
        if user is not None:
            return await self._known(session, user, text, now)
        return await self._unknown(session, sender_id, text, now)

    async def _known(
        self, session: AsyncSession, user: User, text: str, now: int
    ) -> tuple[list[str], bool]:
        if user.status != UserStatus.DELETED.value:
            await tg.touch_seen(session, user, now)
        if text in (BUTTON_LINKS, OLD_BUTTON_LINKS):
            return await self._links(session, user, now), False
        if text in (BUTTON_TERM, OLD_BUTTON_TERM):
            return [await self._card(session, user, now)], False
        return [TEXT_HINT_KNOWN], True

    async def _links(self, session: AsyncSession, user: User, now: int) -> list[str]:
        if user.status != UserStatus.ACTIVE.value:
            card = await self._card(session, user, now)
            contact = await load_admin_contact(session)
            hint = "Ссылки сейчас недоступны."
            if contact:
                hint += f" Свяжитесь с администратором: {contact}."
            return [f"{card}\n\n{hint}"]
        links = await tg.user_links(session, user)
        if not links:
            return [TEXT_NO_ENTRY_POINTS]
        return _chunks(link_lines(links), TEXT_LINKS_FOOTER)

    async def _card(self, session: AsyncSession, user: User, now: int) -> str:
        card = await tg.user_status_card(session, user)
        return "\n".join(
            status_lines(
                status=card.status,
                expires_at=card.expires_at,
                now=now,
                plan_name=card.plan_name,
                plan_is_system=card.plan_is_system,
                plan_price_minor=card.plan_price_minor,
                devices=card.devices,
            )
        )

    async def _unknown(
        self, session: AsyncSession, sender_id: int, text: str, now: int
    ) -> tuple[list[str], bool]:
        if _START_RE.fullmatch(text):
            return [f"{TEXT_GREETING}\n\n{TEXT_ASK_EMAIL}"], False
        if _CODE_RE.fullmatch(text):
            return await self._code(session, sender_id, text, now)
        address = tg.normalize_email(text)
        if address is not None:
            return await self._email(session, sender_id, text, address, now)
        hint = TEXT_HINT_UNKNOWN
        if self._trial_url:
            hint += f"\nПробный доступ оформляется на сайте: {self._trial_url}"
        return [hint], False

    def _trial_settings(self) -> Settings | None:
        """The settings when the trial flow is on (``[trial] enabled``), else ``None``."""
        settings = self._settings
        return settings if settings is not None and settings.trial.enabled else None

    async def _email(
        self, session: AsyncSession, sender_id: int, text: str, address: str, now: int
    ) -> tuple[list[str], bool]:
        settings = self._trial_settings()
        if settings is not None and not await _belongs_to_user(session, address):
            return await self._trial_request(session, settings, sender_id, text, now)
        outcome = await tg.start_link(
            session,
            sender_id,
            text,
            now,
            box=self._box,
            smtp_configured=self._smtp_configured(),
        )
        if outcome.status == "rate_limited":
            return [TEXT_TOO_MANY], False
        return [TEXT_NEUTRAL], False

    async def _trial_request(
        self, session: AsyncSession, settings: Settings, sender_id: int, text: str, now: int
    ) -> tuple[list[str], bool]:
        result = await trials.request_code(
            session,
            text,
            source="bot",
            consent=True,  # writing the address to the bot is the consent (the reply says so)
            now=now,
            box=self._box,
            settings=settings,
            telegram_user_id=sender_id,
        )
        outcome = trials.RequestOutcome
        answers = {
            outcome.BAD_EMAIL: TEXT_TRIAL_BAD_EMAIL,
            outcome.DISPOSABLE: TEXT_TRIAL_DISPOSABLE,
            outcome.RATE_GLOBAL: TEXT_TOO_MANY,
            outcome.RATE_EMAIL: TEXT_TOO_MANY,
            outcome.COOLDOWN: TEXT_TRIAL_COOLDOWN,
            outcome.DAILY_QUOTA: TEXT_TRIAL_QUOTA,
            outcome.SEND_FAILED: TEXT_TRIAL_UNAVAILABLE,
        }
        if result.outcome in answers:
            return [answers[result.outcome]], False
        return [f"{TEXT_TRIAL_CONSENT}\n{TEXT_TRIAL_SENT}"], False

    async def _code(
        self, session: AsyncSession, sender_id: int, text: str, now: int
    ) -> tuple[list[str], bool]:
        settings = self._trial_settings()
        pending = (
            await trials.pending_bot_code(session, sender_id, now) if settings is not None else None
        )
        if settings is not None and pending is not None:
            link_at = await session.scalar(
                select(func.max(TelegramLinkCode.created_at)).where(
                    TelegramLinkCode.telegram_user_id == sender_id,
                    TelegramLinkCode.user_id.is_not(None),
                    TelegramLinkCode.used_at.is_(None),
                    TelegramLinkCode.expires_at > now,
                )
            )
            if link_at is None or int(link_at) <= pending[1]:
                return await self._trial_verify(session, settings, sender_id, text, pending[0], now)
        result = await tg.verify_link(session, sender_id, text, now, box=self._box)
        if result.ok:
            return [TEXT_LINKED], True
        return [TEXT_CODE_FAILED], False

    async def _trial_verify(
        self,
        session: AsyncSession,
        settings: Settings,
        sender_id: int,
        text: str,
        digest: str,
        now: int,
    ) -> tuple[list[str], bool]:
        result = await trials.verify_code(
            session,
            None,
            text,
            source="bot",
            now=now,
            box=self._box,
            settings=settings,
            telegram_user_id=sender_id,
            email_digest=digest,
            link_telegram=True,
        )
        outcome = trials.VerifyOutcome
        if result.outcome is outcome.OK and result.expires_at is not None:
            head = (
                f"Готово: пробный доступ выдан до {trials.until_text(result.expires_at)}.\n"
                "Адреса прокси ниже; те же ссылки отправлены на почту."
            )
            return [head, *_chunks(link_lines(result.links), TEXT_LINKS_FOOTER)], True
        if result.outcome is outcome.WRONG_CODE:
            left = max(0, result.remaining or 0)
            return [f"Неверный код. Осталось попыток: {left}"], False
        if result.outcome is outcome.EXISTS:
            return [TEXT_TRIAL_EXISTS], False
        if result.outcome is outcome.DAILY_QUOTA:
            return [TEXT_TRIAL_QUOTA], False
        if result.outcome is outcome.CREATE_FAILED:
            return [TEXT_TRIAL_UNAVAILABLE], False
        return [TEXT_CODE_FAILED], False


async def _belongs_to_user(session: AsyncSession, address: str) -> bool:
    """Does a live (not deleted, not system) user have this e-mail address?"""
    found = await session.scalar(
        select(User.id)
        .where(
            func.lower(func.trim(User.email)) == address,
            User.status != UserStatus.DELETED.value,
            User.is_system.is_(False),
        )
        .limit(1)
    )
    return found is not None
