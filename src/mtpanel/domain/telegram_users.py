"""The Telegram side of a user: the link, the e-mail code flow and what the bot may show (T11).

What "linked" means
-------------------
``users.telegram_user_id`` is the Telegram account of a user (unique among users that are not
``deleted``). ``users.telegram_state`` says what the bot may do with it:

========== ====================================================================================
``linked``  the id is known (an admin pasted it), the user never wrote to the bot: the bot may
            not be able to write first, but a message to the id is tried
``started`` the user wrote to the bot, so the bot can write back
``blocked`` Telegram answered 403 / "chat not found" / "bot was blocked": messages go by e-mail
            until the user writes again (then the state is ``started`` again)
========== ====================================================================================

Two ways to link
----------------
1. An admin pastes the id on the user's page (:func:`set_telegram_id`): that account is that user
   from its first message.
2. The user proves ownership of an e-mail address of an existing user (:func:`start_link`,
   :func:`verify_link`): a 6-digit code goes to the address and the code, sent back by the same
   Telegram account within 15 minutes, links the id. Nothing here creates a user.

Answers do not depend on the address
------------------------------------
:func:`start_link` returns the same :class:`StartResult` whether or not the address belongs to
somebody, and spends the same work: every request leaves one row in ``telegram_link_codes`` (a
request that got no code leaves a spent row with ``user_id`` NULL), so the rate limits cannot be
used to tell the two apart either. Only two address-independent limits are visible to the person
(3 requests per Telegram id per hour, 200 per hour for everyone); the third (3 codes per address
per hour) is silent.

Codes
-----
Six digits from :mod:`secrets`, valid 15 minutes, at most 5 attempts, usable once, bound to the
Telegram id that asked. Stored only as ``h1$<HMAC-SHA256(derived key, "<tg id>:<code>")>`` where
the key is derived from the master key (:meth:`mtpanel.crypto.SecretBox.derive`); comparison is
constant time. The queued e-mail never holds the code in clear either: its stored body and context
show ``******`` and carry the code sealed with ``SecretBox`` (``code_enc``, bound to the code row);
the sender opens it only when it renders the message to send. Without a master key no code is
issued at all.

All DB functions take the caller's ``AsyncSession`` first and never commit. Admin actions are
audited (``user.telegram_link`` / ``user.telegram_unlink``); the bot's own linking is audited with
the actor ``tg:<id>``. Nothing here logs, and nothing returns the user's secret.
"""

from __future__ import annotations

import base64
import hmac
import re
import secrets
from dataclasses import dataclass
from typing import Final, Literal

from sqlalchemy import delete, func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from mtpanel.crypto import SecretBox
from mtpanel.db.enums import NotificationChannel, UserStatus
from mtpanel.db.models import Plan, TelegramLinkCode, User
from mtpanel.db.seed import IMPORT_PLAN_CODE
from mtpanel.domain import audit
from mtpanel.domain.entry_points import ordered_user_links
from mtpanel.domain.errors import Conflict, Forbidden, NotFound, ValidationError, is_row_id
from mtpanel.domain.outbox import enqueue
from mtpanel.domain.user_notices import (
    TPL_USER_LINK_CODE,
    load_admin_contact,
    resolve_delivery,
    user_context,
)
from mtpanel.links import Link

__all__ = [
    "CODE_ATTEMPTS",
    "CODE_MASK",
    "CODE_TTL_S",
    "GLOBAL_PER_HOUR",
    "ID_LIMIT",
    "PER_EMAIL_PER_HOUR",
    "PER_TG_PER_HOUR",
    "PURGE_AFTER_S",
    "STATES",
    "TPL_LINK_CODE",
    "StartResult",
    "StatusCard",
    "TelegramIdTaken",
    "VerifyResult",
    "is_blocked_error",
    "is_valid_telegram_id",
    "mark_blocked",
    "normalize_email",
    "open_code",
    "seal_code",
    "set_telegram_id",
    "start_link",
    "touch_seen",
    "user_for_telegram",
    "user_links",
    "user_status_card",
    "verify_link",
]

TPL_LINK_CODE: Final = TPL_USER_LINK_CODE

#: Exclusive upper bound of a Telegram id (a signed 64-bit integer).
ID_LIMIT: Final = 2**63
STATE_LINKED: Final = "linked"
STATE_STARTED: Final = "started"
STATE_BLOCKED: Final = "blocked"
STATES: Final = (STATE_LINKED, STATE_STARTED, STATE_BLOCKED)

CODE_TTL_S: Final = 15 * 60
CODE_ATTEMPTS: Final = 5
CODE_DIGITS: Final = 6
HOUR_S: Final = 3600
PER_TG_PER_HOUR: Final = 3
PER_EMAIL_PER_HOUR: Final = 3
GLOBAL_PER_HOUR: Final = 200
#: Rows of ``telegram_link_codes`` older than this are deleted by :func:`start_link` (the limits
#: only need the last hour; a week keeps a trace for the admin).
PURGE_AFTER_S: Final = 7 * 24 * 3600
#: Priority of the code e-mail (lower is sooner): a person is waiting for it.
_CODE_PRIORITY: Final = 2

_KEY_LABEL: Final = "telegram-link-code"
#: What the journal shows in place of the code.
CODE_MASK: Final = "******"
_CODE_RE: Final = re.compile(r"[0-9]{6}")
_ADDRESS_CHAR: Final = r"[^@\s,;:<>()\[\]\\\"]"
_EMAIL_RE: Final = re.compile(rf"{_ADDRESS_CHAR}{{1,64}}@{_ADDRESS_CHAR}+\.{_ADDRESS_CHAR}+")
_EMAIL_MAX: Final = 254


class TelegramIdTaken(Conflict):
    """Another live user already has this Telegram id; ``user_id`` / ``username`` name that user."""

    def __init__(self, user_id: int, username: str) -> None:
        super().__init__(
            f"Этот Telegram ID уже привязан к пользователю {username}.", "telegram_user_id"
        )
        self.user_id = user_id
        self.username = username


# ---------------------------------------------------------------------------------------------
# Small pure helpers
# ---------------------------------------------------------------------------------------------


def is_valid_telegram_id(value: object) -> bool:
    """A positive integer below 2**63 (not a ``bool``)."""
    return isinstance(value, int) and not isinstance(value, bool) and 0 < value < ID_LIMIT


def normalize_email(text: object) -> str | None:
    """The lower-cased single address in ``text``, or ``None`` when it does not look like one."""
    if not isinstance(text, str):
        return None
    candidate = text.strip().casefold()
    if not candidate or len(candidate) > _EMAIL_MAX:
        return None
    return candidate if _EMAIL_RE.fullmatch(candidate) else None


def code_context(code_id: int) -> str:
    """The encryption context that binds a sealed code to its ``telegram_link_codes`` row."""
    return f"telegram-link-code:{code_id}"


def seal_code(box: SecretBox, code: str, code_id: int) -> str:
    """The code sealed for the notification context (URL-safe base64 of a ``SecretBox`` blob)."""
    return base64.urlsafe_b64encode(box.seal(code, code_context(code_id))).decode("ascii")


def open_code(box: SecretBox, sealed: str, code_id: int) -> str:
    """The code from :func:`seal_code`; ``CryptoError``/``ValueError`` when it does not open."""
    return box.open_str(base64.urlsafe_b64decode(sealed.encode("ascii")), code_context(code_id))


def _hash_code(code: str, tg_id: int, box: SecretBox) -> str:
    message = f"{tg_id}:{code}".encode()
    return "h1$" + hmac.new(box.derive(_KEY_LABEL), message, "sha256").hexdigest()


def _code_matches(stored: str, code: str, tg_id: int, box: SecretBox | None) -> bool:
    message = f"{tg_id}:{code}".encode()
    if stored.startswith("h1$"):
        if box is None:
            return False
        expected = "h1$" + hmac.new(box.derive(_KEY_LABEL), message, "sha256").hexdigest()
        return hmac.compare_digest(stored, expected)
    return False


def is_blocked_error(text: str) -> bool:
    """Does a (scrubbed) Telegram error text say the user cannot be written to?

    HTTP 403 (``bot was blocked by the user``, ``user is deactivated``) or ``chat not found``.
    """
    lowered = text.casefold()
    return (
        "http 403" in lowered
        or "chat not found" in lowered
        or "bot was blocked" in lowered
        or "user is deactivated" in lowered
    )


def _live(user: User | None) -> bool:
    return user is not None and not user.is_system and user.status != UserStatus.DELETED.value


# ---------------------------------------------------------------------------------------------
# Lookups
# ---------------------------------------------------------------------------------------------


async def user_for_telegram(session: AsyncSession, tg_id: int) -> User | None:
    """The user linked to ``tg_id``: a live one first, else the newest deleted one, else ``None``.

    A deleted user is still returned (the bot shows its status and no links); the system user never.
    """
    if not is_valid_telegram_id(tg_id):
        return None
    live = (
        await session.execute(
            select(User)
            .where(
                User.telegram_user_id == tg_id,
                User.status != UserStatus.DELETED.value,
                User.is_system.is_(False),
            )
            .limit(1)
        )
    ).scalar_one_or_none()
    if live is not None:
        return live
    return (
        await session.execute(
            select(User)
            .where(User.telegram_user_id == tg_id, User.is_system.is_(False))
            .order_by(User.id.desc())
            .limit(1)
        )
    ).scalar_one_or_none()


async def touch_seen(session: AsyncSession, user: User, now: int) -> None:
    """The user wrote to the bot: ``telegram_seen_at = now`` and the state is ``started``."""
    user.telegram_seen_at = now
    user.telegram_state = STATE_STARTED
    await session.flush()


async def mark_blocked(session: AsyncSession, tg_id: int, now: int) -> int:
    """Telegram refused a message to ``tg_id``: the state becomes ``blocked``. Rows changed.

    Only a user that is not deleted is touched; ``updated_at`` is left alone (not an admin edit).
    """
    if not is_valid_telegram_id(tg_id):
        return 0
    result = await session.execute(
        update(User)
        .where(User.telegram_user_id == tg_id, User.status != UserStatus.DELETED.value)
        .values(telegram_state=STATE_BLOCKED)
        .execution_options(synchronize_session="fetch")
    )
    await session.flush()
    return int(result.rowcount or 0)  # type: ignore[attr-defined]


# ---------------------------------------------------------------------------------------------
# The admin pastes an id
# ---------------------------------------------------------------------------------------------


async def set_telegram_id(
    session: AsyncSession, user_id: int, tg_id: int | None, *, actor: str, now: int
) -> User:
    """Link (or, with ``None``, unlink) the Telegram account of a user. Audited.

    Refused with :class:`ValidationError` for something that is not a positive id, and with
    :class:`TelegramIdTaken` when another live user has it. Linking sets the state to ``linked``
    (the user has not written yet); setting the id the user already has changes nothing.
    """
    user = (
        (
            await session.execute(
                select(User).where(User.id == user_id).execution_options(populate_existing=True)
            )
        ).scalar_one_or_none()
        if is_row_id(user_id)
        else None
    )
    if user is None:
        raise NotFound("Пользователь не найден")
    if user.is_system:
        raise Forbidden("Системного пользователя нельзя изменять")
    if user.status == UserStatus.DELETED.value:
        raise Conflict("Пользователь удалён")
    old = user.telegram_user_id
    if tg_id is None:
        if old is None:
            return user
        user.telegram_user_id = None
        user.telegram_linked_at = None
        user.telegram_seen_at = None
        user.telegram_state = None
        user.updated_at = now
        await session.flush()
        await audit.record(
            session,
            actor=actor,
            action="user.telegram_unlink",
            entity_type="user",
            entity_id=user.id,
            summary=f"Отвязан Telegram пользователя {user.username}",
            diff={"telegram_user_id": {"from": old, "to": None}},
            now=now,
        )
        return user
    if not is_valid_telegram_id(tg_id):
        raise ValidationError(
            "Telegram ID — положительное целое число (цифры без пробелов).", "telegram_user_id"
        )
    if old == tg_id:
        return user
    await _ensure_free(session, tg_id, except_user=user.id)
    user.telegram_user_id = tg_id
    user.telegram_linked_at = now
    user.telegram_seen_at = None
    user.telegram_state = STATE_LINKED
    user.updated_at = now
    await session.flush()
    await audit.record(
        session,
        actor=actor,
        action="user.telegram_link",
        entity_type="user",
        entity_id=user.id,
        summary=f"Привязан Telegram пользователя {user.username}",
        diff={"telegram_user_id": {"from": old, "to": tg_id}},
        now=now,
    )
    return user


async def _ensure_free(session: AsyncSession, tg_id: int, *, except_user: int) -> None:
    other = (
        await session.execute(
            select(User.id, User.username)
            .where(
                User.telegram_user_id == tg_id,
                User.status != UserStatus.DELETED.value,
                User.id != except_user,
            )
            .limit(1)
        )
    ).first()
    if other is not None:
        raise TelegramIdTaken(int(other.id), str(other.username))


# ---------------------------------------------------------------------------------------------
# The e-mail code flow
# ---------------------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class StartResult:
    """The outcome of :func:`start_link`.

    ``neutral``: show "if this address is known, a code was sent" (whatever really happened).
    ``rate_limited``: too many requests from this Telegram id or from everybody (independent of
    the address).
    """

    status: Literal["neutral", "rate_limited", "invalid"]


async def _count_requests(session: AsyncSession, *conditions: object, since: int) -> int:
    value = await session.scalar(
        select(func.count())
        .select_from(TelegramLinkCode)
        .where(TelegramLinkCode.created_at > since, *conditions)  # type: ignore[arg-type]
    )
    return int(value or 0)


async def start_link(
    session: AsyncSession,
    tg_id: int,
    email: str,
    now: int,
    *,
    box: SecretBox | None = None,
    smtp_configured: bool = True,
) -> StartResult:
    """A Telegram account asks to be linked to the user that owns ``email`` (see the docstring).

    Creates a code and queues the ``user.link_code`` e-mail only when exactly one live user has the
    address, no Telegram id is linked to that user, the address may be written to (a plausible
    mailbox), SMTP is configured (``smtp_configured``) and fewer than 3 codes went to that user in
    the last hour. In every other case it only records the request. The e-mail is a direct answer
    to the person, so ``notify_email`` and the observe-mode switch (``user_messages_allowed``) do
    not apply to it.
    """
    address = normalize_email(email)
    if address is None or not is_valid_telegram_id(tg_id):
        return StartResult("invalid")
    since = now - HOUR_S
    await session.execute(
        delete(TelegramLinkCode).where(TelegramLinkCode.created_at < now - PURGE_AFTER_S)
    )
    if await _count_requests(session, TelegramLinkCode.telegram_user_id == tg_id, since=since) >= (
        PER_TG_PER_HOUR
    ):
        return StartResult("rate_limited")
    if await _count_requests(session, since=since) >= GLOBAL_PER_HOUR:
        return StartResult("rate_limited")

    matches = (
        (
            await session.execute(
                select(User)
                .where(
                    func.lower(func.trim(User.email)) == address,
                    User.status != UserStatus.DELETED.value,
                    User.is_system.is_(False),
                )
                .order_by(User.id)
                .limit(2)
            )
        )
        .scalars()
        .all()
    )
    # Without the master key the code cannot be kept out of the stored message: no code is issued.
    target = matches[0] if len(matches) == 1 and box is not None else None
    deliver = resolve_delivery(target.email, True) if target is not None else None
    if target is not None and (
        target.telegram_user_id is not None
        or not smtp_configured
        or deliver is None
        or deliver.suppressed
    ):
        target = None
    if target is not None and (
        await _count_requests(session, TelegramLinkCode.user_id == target.id, since=since)
        >= PER_EMAIL_PER_HOUR
    ):
        target = None

    if target is None:
        # A spent row: the request counts towards the limits, no code exists.
        session.add(
            TelegramLinkCode(
                telegram_user_id=tg_id,
                user_id=None,
                code_hash="",
                created_at=now,
                expires_at=now,
                attempts=0,
                used_at=now,
            )
        )
        await session.flush()
        return StartResult("neutral")

    assert deliver is not None  # noqa: S101 - narrowed with target
    # Older codes of this Telegram id stop working: only the newest mail counts.
    await session.execute(
        update(TelegramLinkCode)
        .where(TelegramLinkCode.telegram_user_id == tg_id, TelegramLinkCode.used_at.is_(None))
        .values(used_at=now)
    )
    assert box is not None  # noqa: S101 - target is None without a box
    code = f"{secrets.randbelow(10**CODE_DIGITS):0{CODE_DIGITS}d}"
    row = TelegramLinkCode(
        telegram_user_id=tg_id,
        user_id=target.id,
        code_hash=_hash_code(code, tg_id, box),
        created_at=now,
        expires_at=now + CODE_TTL_S,
        attempts=0,
        used_at=None,
    )
    session.add(row)
    await session.flush()
    context = user_context(
        username=target.username,
        display_name=target.display_name,
        expires_at=target.expires_at,
        now=now,
        admin_contact=await load_admin_contact(session),
    )
    # The stored message and context never hold the code: a placeholder is shown in the journal and
    # the real code is opened from ``code_enc`` at send time (see ``outbox.run_sender_once``).
    context["code"] = CODE_MASK
    context["code_enc"] = seal_code(box, code, row.id)
    context["ttl_minutes"] = CODE_TTL_S // 60
    await enqueue(
        session,
        channel=NotificationChannel.EMAIL_USER,
        template_key=TPL_LINK_CODE,
        context=context,
        dedup_key=f"tglink:{row.id}",
        recipient=deliver.recipient,
        priority=_CODE_PRIORITY,
        not_before=now,
        user_id=target.id,
        now=now,
    )
    return StartResult("neutral")


@dataclass(frozen=True, slots=True)
class VerifyResult:
    """The outcome of :func:`verify_link`: ``ok`` and, when linked, the user's id."""

    ok: bool
    user_id: int | None = None


_FAILED: Final = VerifyResult(False)


async def verify_link(
    session: AsyncSession, tg_id: int, code: str, now: int, *, box: SecretBox | None = None
) -> VerifyResult:
    """Check ``code`` for ``tg_id`` and link the account on success. Audited as ``tg:<id>``.

    Only the newest unused code of this Telegram id is considered, so a code issued to another
    id never matches. Each guess against an unexpired code counts as an attempt (the 5th still
    works, a 6th is refused even with the right code); a malformed code or an expired or missing
    one counts nothing.
    """
    if not is_valid_telegram_id(tg_id) or not isinstance(code, str) or not _CODE_RE.fullmatch(code):
        return _FAILED
    row = (
        await session.execute(
            select(TelegramLinkCode)
            .where(
                TelegramLinkCode.telegram_user_id == tg_id,
                TelegramLinkCode.user_id.is_not(None),
                TelegramLinkCode.used_at.is_(None),
            )
            .order_by(TelegramLinkCode.id.desc())
            .limit(1)
            .execution_options(populate_existing=True)
        )
    ).scalar_one_or_none()
    if row is None or row.expires_at <= now or row.attempts >= CODE_ATTEMPTS:
        return _FAILED
    row.attempts += 1
    await session.flush()
    if not _code_matches(row.code_hash, code, tg_id, box):
        return _FAILED
    row.used_at = now
    user = await session.get(User, row.user_id, populate_existing=True) if row.user_id else None
    if not _live(user) or user is None or user.telegram_user_id is not None:
        return _FAILED
    taken = (
        await session.execute(
            select(User.id).where(
                User.telegram_user_id == tg_id, User.status != UserStatus.DELETED.value
            )
        )
    ).first()
    if taken is not None:
        return _FAILED
    user.telegram_user_id = tg_id
    user.telegram_linked_at = now
    user.telegram_seen_at = now
    user.telegram_state = STATE_STARTED
    user.updated_at = now
    await session.flush()
    await audit.record(
        session,
        actor=f"tg:{tg_id}",
        action="user.telegram_link",
        entity_type="user",
        entity_id=user.id,
        summary=f"Telegram привязан пользователем {user.username} по коду из письма",
        diff={"telegram_user_id": {"from": None, "to": tg_id}, "via": "email_code"},
        now=now,
    )
    return VerifyResult(True, user.id)


# ---------------------------------------------------------------------------------------------
# What the bot shows a linked user
# ---------------------------------------------------------------------------------------------


async def user_links(session: AsyncSession, user: User) -> list[Link]:
    """The user's ``tg://`` links, one per entry point with ``in_links``, in the user-facing order
    (:func:`mtpanel.domain.entry_points.ordered_user_links`).

    Only an **active** user gets links (a disabled or deleted one gets none). Same entry points and
    builder as the user page. The links hold the user's secret: the caller puts them only into the
    message to that user and never logs them.
    """
    if user.is_system or user.status != UserStatus.ACTIVE.value:
        return []
    return await ordered_user_links(session, user.secret)


@dataclass(frozen=True, slots=True)
class StatusCard:
    """What «Статус» shows (no secret in it)."""

    status: str
    expires_at: int | None
    plan_name: str | None
    devices: int | None
    plan_is_system: bool = False
    plan_price_minor: int | None = None


async def user_status_card(session: AsyncSession, user: User) -> StatusCard:
    """Status, expiry, plan name and device limit (the override wins; ``None`` = no limit)."""
    plan = await session.get(Plan, user.plan_id) if user.plan_id is not None else None
    devices = (
        user.devices_override
        if user.devices_override is not None
        else (plan.devices if plan is not None else None)
    )
    return StatusCard(
        status=user.status,
        expires_at=user.expires_at,
        plan_name=plan.name if plan is not None else None,
        devices=devices,
        plan_is_system=plan is not None and plan.code == IMPORT_PLAN_CODE,
        plan_price_minor=plan.price_minor if plan is not None else None,
    )
