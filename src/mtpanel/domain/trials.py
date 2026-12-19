"""Free trial access in the panel (T16): one flow for the bot and the website form.

The flow
--------
1. :func:`request_code`: an address (and, for the website, the consent) asks for a code. A 6-digit
   code goes to the address by e-mail (``user.trial_code`` through the outbox).
2. :func:`verify_code`: the right code creates a user on the trial plan for exactly
   ``[trial] length_hours`` and queues the welcome mail with the links (``user.welcome``).

An address that already belongs to a live user, already had a trial (also in the old
``telemt-trial`` service, see :func:`import_legacy`) or belongs to a Telegram account that already
had one gets **no code and no trial**, and nothing tells the caller so: ``request_code`` answers
as if a code had been sent (a spent row is recorded, so the limits and the cost do not differ) and
``verify_code`` answers ``EXISTS`` (the website shows «Бесплатный тест для этого адреса уже был
выдан»). The bot links an address that belongs to a user to that user before it gets here.

Limits (all counted from rows, never from memory: the trial API and the worker are different
processes)
-------------------------------------------------------------------------------------------
cooldown ``resend_cooldown_s`` between two requests for one address; ``codes_per_email_hour``
requests per address per hour; ``codes_global_hour`` requests per hour for everybody;
``trials_per_day`` new trials in any rolling 24 hours (a trial created at or after ``now - 86400``
counts; the Moscow calendar day plays no part); a code lives ``code_ttl_s`` and allows
``code_attempts`` wrong guesses. Every *request* leaves a ``trial_codes`` row.

Hashes and codes
----------------
``email_hash`` = HMAC-SHA256 (hex) over the **canonical** e-mail (:func:`canonical_email`, the
old ``telemt-trial`` service's ``normalize_email``: ``strip()``, lower case, a ``+tag`` dropped from
the local part, dots removed from the local part of ``gmail.com`` / ``googlemail.com`` and the
domain ``gmail.com``) with a key derived from the master key (``SecretBox.derive("trial-email")``).
The same canonical form is used for "one trial per e-mail" (``name+x@gmail.com`` and
``n.ame@googlemail.com`` are ``name@gmail.com``) and for the old service's hash
(HMAC-SHA256 with its pepper). Mail goes to the address AS TYPED (stripped, lower-cased), never
to the canonical form.
A code is stored as ``h1$<HMAC-SHA256(derive("trial-code"), "<email_hash>:<code>")>`` (constant-time
comparison) and travels in the queued mail only sealed (``code_enc``), exactly like the Telegram
link codes. Nothing here logs an address, a code or a hash; audit rows carry neither.

The module never commits (the caller owns ``write_tx``) and never talks to the network.
"""

from __future__ import annotations

import base64
import hmac
import logging
import re
import secrets
import sqlite3
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from typing import Any, Final
from urllib.parse import quote

from sqlalchemy import delete, func, or_, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from mtpanel.config import Settings
from mtpanel.crypto import CryptoError, SecretBox
from mtpanel.db.enums import (
    NodeMode,
    NodeStatus,
    NotificationChannel,
    PeriodSource,
    PlanKind,
    TrialSource,
    UserStatus,
)
from mtpanel.db.models import Node, Notification, Plan, Setting, Trial, TrialCode, User
from mtpanel.db.seed import ensure_trial_plan
from mtpanel.domain import audit
from mtpanel.domain import users as users_domain
from mtpanel.domain.entry_points import ordered_user_links
from mtpanel.domain.errors import Conflict, ValidationError
from mtpanel.domain.outbox import TPL_USER_TRIAL_CODE, enqueue
from mtpanel.domain.telegram_users import CODE_MASK, normalize_email
from mtpanel.domain.user_notices import load_admin_contact, queue_welcome
from mtpanel.links import Link
from mtpanel.timeutil import msk_dt, to_telemt_rfc3339

__all__ = [
    "CODE_DIGITS",
    "LEGACY_PEPPER_KEY",
    "ActiveTrialRow",
    "FixedClock",
    "ImportReport",
    "RequestOutcome",
    "RequestResult",
    "TrialConfigError",
    "TrialCounters",
    "VerifyOutcome",
    "VerifyResult",
    "canonical_email",
    "current_counters",
    "disposable_domains",
    "email_hash",
    "import_legacy",
    "is_disposable",
    "legacy_email_hash",
    "load_legacy_pepper",
    "mark_converted",
    "mask_email",
    "open_trial_code",
    "pending_bot_code",
    "read_legacy_rows",
    "request_code",
    "request_response",
    "seal_trial_code",
    "store_legacy_pepper",
    "trial_rows",
    "trial_status",
    "typed_email",
    "unavailable_reason",
    "until_text",
    "verify_code",
    "verify_response",
]

log = logging.getLogger(__name__)

CODE_DIGITS: Final = 6
HOUR_S: Final = 3600
DAY_S: Final = 86400
#: ``trial_codes`` rows older than this are deleted by :func:`request_code`.
PURGE_AFTER_S: Final = 7 * DAY_S
#: Priority of the code e-mail (lower is sooner): a person is waiting for it.
_CODE_PRIORITY: Final = 2

_EMAIL_KEY_LABEL: Final = "trial-email"
_CODE_KEY_LABEL: Final = "trial-code"
_CODE_RE: Final = re.compile(r"[0-9]{6}")
_NAME_CHARS_RE: Final = re.compile(r"[^a-z0-9]")
_NAME_MAX: Final = 12
_USERNAME_TRIES: Final = 25

#: ``settings`` key of the old service's pepper (sealed with the master key).
LEGACY_PEPPER_KEY: Final = "trial.legacy_pepper"
_LEGACY_PEPPER_CONTEXT: Final = f"settings:{LEGACY_PEPPER_KEY}"


class TrialConfigError(Exception):
    """The trial feature cannot work as configured (a missing list file, no master key...)."""


# ---------------------------------------------------------------------------------------------
# Outcomes and their mapping to the website API (pure)
# ---------------------------------------------------------------------------------------------


class RequestOutcome(StrEnum):
    """What :func:`request_code` (and the API around it) decided."""

    SENT = "sent"  # a code was queued
    QUIET = "quiet"  # no code (known address) but the answer is the same as for SENT
    BAD_JSON = "bad_json"
    NO_CONSENT = "no_consent"
    BAD_EMAIL = "bad_email"
    DISPOSABLE = "disposable"
    RATE_GLOBAL = "rate_global"
    COOLDOWN = "cooldown"
    RATE_EMAIL = "rate_email"
    DAILY_QUOTA = "daily_quota"
    SEND_FAILED = "send_failed"


class VerifyOutcome(StrEnum):
    """What :func:`verify_code` (and the API around it) decided."""

    OK = "ok"
    BAD_JSON = "bad_json"
    BAD_CODE_FORMAT = "bad_code_format"
    CODE_EXPIRED = "code_expired"
    WRONG_CODE = "wrong_code"
    EXISTS = "exists"
    DAILY_QUOTA = "daily_quota"
    CREATE_FAILED = "create_failed"


_ERR_BAD_REQUEST: Final = "Некорректный запрос"
_ERR_QUOTA: Final = (
    "Бесплатные тесты на сегодня закончились — напишите нам, и мы выдадим доступ вручную."
)

#: The old service's texts, verbatim (the website shows them as they are).
REQUEST_RESPONSES: Final[Mapping[RequestOutcome, tuple[int, str | None]]] = {
    RequestOutcome.SENT: (200, None),
    RequestOutcome.QUIET: (200, None),
    RequestOutcome.BAD_JSON: (400, _ERR_BAD_REQUEST),
    RequestOutcome.NO_CONSENT: (400, "Нужно согласие на обработку email"),
    RequestOutcome.BAD_EMAIL: (400, "Проверьте адрес электронной почты"),
    RequestOutcome.DISPOSABLE: (
        400,
        "Временные почтовые ящики не поддерживаются — укажите постоянный адрес",
    ),
    RequestOutcome.RATE_GLOBAL: (429, "Слишком много запросов. Попробуйте через час."),
    RequestOutcome.COOLDOWN: (429, "Код уже отправлен. Повторно — через минуту."),
    RequestOutcome.RATE_EMAIL: (429, "Слишком много кодов для этого адреса. Попробуйте через час."),
    RequestOutcome.DAILY_QUOTA: (429, _ERR_QUOTA),
    RequestOutcome.SEND_FAILED: (502, "Не удалось отправить письмо. Попробуйте позже."),
}

VERIFY_RESPONSES: Final[Mapping[VerifyOutcome, tuple[int, str | None]]] = {
    VerifyOutcome.OK: (200, None),
    VerifyOutcome.BAD_JSON: (400, _ERR_BAD_REQUEST),
    VerifyOutcome.BAD_CODE_FORMAT: (400, "Введите 6-значный код из письма"),
    VerifyOutcome.CODE_EXPIRED: (400, "Код истёк или не запрашивался — запросите новый"),
    VerifyOutcome.WRONG_CODE: (400, None),  # "Неверный код. Осталось попыток: N"
    VerifyOutcome.EXISTS: (409, "Бесплатный тест для этого адреса уже был выдан"),
    VerifyOutcome.DAILY_QUOTA: (429, _ERR_QUOTA),
    VerifyOutcome.CREATE_FAILED: (
        502,
        "Не удалось создать доступ. Попробуйте ещё раз через минуту.",
    ),
}


@dataclass(frozen=True, slots=True)
class RequestResult:
    outcome: RequestOutcome


@dataclass(frozen=True, slots=True)
class VerifyResult:
    """The outcome of :func:`verify_code`; ``remaining`` for ``WRONG_CODE``, the rest for ``OK``."""

    outcome: VerifyOutcome
    remaining: int | None = None
    user_id: int | None = None
    username: str | None = None
    expires_at: int | None = None
    link: str | None = None
    links: tuple[Link, ...] = ()


def until_text(expires_at: int) -> str:
    """``'DD.MM.YYYY HH:MM МСК'`` (Moscow time, to the minute) for the website."""
    return f"{msk_dt(expires_at):%d.%m.%Y %H:%M} МСК"


def request_response(outcome: RequestOutcome) -> tuple[int, dict[str, Any]]:
    """``(HTTP status, JSON body)`` of ``/request`` for an outcome."""
    status, error = REQUEST_RESPONSES[outcome]
    if error is None:
        return status, {"ok": True}
    return status, {"ok": False, "error": error}


def verify_response(result: VerifyResult) -> tuple[int, dict[str, Any]]:
    """``(HTTP status, JSON body)`` of ``/verify`` for a result."""
    status, error = VERIFY_RESPONSES[result.outcome]
    if result.outcome is VerifyOutcome.OK:
        if result.expires_at is None or result.link is None:
            return 502, {"ok": False, "error": VERIFY_RESPONSES[VerifyOutcome.CREATE_FAILED][1]}
        return 200, {
            "ok": True,
            "link": result.link,
            "expires": to_telemt_rfc3339(result.expires_at),
            "until": until_text(result.expires_at),
        }
    if result.outcome is VerifyOutcome.WRONG_CODE:
        left = max(0, result.remaining or 0)
        return status, {"ok": False, "error": f"Неверный код. Осталось попыток: {left}"}
    return status, {"ok": False, "error": error}


# ---------------------------------------------------------------------------------------------
# Small pure helpers
# ---------------------------------------------------------------------------------------------


#: Domains of one mail service; the old service saw them as ``gmail.com``.
_GMAIL_DOMAINS: Final = frozenset({"gmail.com", "googlemail.com"})


def typed_email(text: object) -> str | None:
    """The address as typed (stripped, lower-cased) or ``None`` when it is not one.

    This is where mail goes and what is stored with the user: ``name+x@gmail.com`` stays that.
    """
    return normalize_email(text)


def canonical_email(text: object) -> str | None:
    """The address in canonical form, or ``None`` when it is not one.

    The old ``telemt-trial`` service's ``normalize_email``: strip, lower case; drop a ``+tag``
    from the local part; for ``gmail.com`` and ``googlemail.com`` remove the dots of the local
    part and use the domain ``gmail.com``. This is the string that is hashed and compared:
    ``Ivan@Example.COM``, `` ivan+news@example.com`` and ``i.van@googlemail.com`` count as
    ``ivan@example.com`` / ``ivan@gmail.com``. (A local part that would become empty is kept.)
    """
    typed = normalize_email(text)
    if typed is None:
        return None
    local, _, domain = typed.rpartition("@")
    untagged = local.partition("+")[0]
    if untagged:
        local = untagged
    if domain in _GMAIL_DOMAINS:
        domain = "gmail.com"
        dotless = local.replace(".", "")
        if dotless:
            local = dotless
    return f"{local}@{domain}"


def email_hash(box: SecretBox, address: str) -> str:
    """HMAC-SHA256 (hex) of the canonical ``address`` under the derived ``trial-email`` key."""
    return hmac.new(box.derive(_EMAIL_KEY_LABEL), address.encode("utf-8"), "sha256").hexdigest()


def legacy_email_hash(pepper: bytes, address: str) -> str:
    """The old service's hash: HMAC-SHA256 (hex) of the canonical ``address`` with its pepper."""
    return hmac.new(pepper, address.encode("utf-8"), "sha256").hexdigest()


def _hash_code(box: SecretBox, address_hash: str, code: str) -> str:
    message = f"{address_hash}:{code}".encode()
    return "h1$" + hmac.new(box.derive(_CODE_KEY_LABEL), message, "sha256").hexdigest()


def _code_matches(box: SecretBox, stored: str, address_hash: str, code: str) -> bool:
    if not stored.startswith("h1$"):
        return False
    return hmac.compare_digest(stored, _hash_code(box, address_hash, code))


def _code_context(code_id: int) -> str:
    return f"trial-code:{code_id}"


def seal_trial_code(box: SecretBox, code: str, code_id: int) -> str:
    """The code sealed for the queued message (URL-safe base64 of a ``SecretBox`` blob)."""
    return base64.urlsafe_b64encode(box.seal(code, _code_context(code_id))).decode("ascii")


def open_trial_code(box: SecretBox, sealed: str, code_id: int) -> str:
    """The code from :func:`seal_trial_code`; ``CryptoError``/``ValueError`` if it does not open."""
    return box.open_str(base64.urlsafe_b64decode(sealed.encode("ascii")), _code_context(code_id))


def mask_email(address: str | None) -> str:
    """``'iv***@example.com'`` for the admin screen (the local part is cut to two characters)."""
    if not address or "@" not in address:
        return "—"
    local, _, domain = address.partition("@")
    return f"{local[:2]}***@{domain}"


def _quota_window_start(now: int) -> int:
    """First instant of the rolling 24 h quota window: ``created_at >= now - 86400`` counts."""
    return now - DAY_S


class FixedClock:
    """A :class:`~mtpanel.timeutil.Clock` that always says ``now`` (the domain takes ``now``)."""

    def __init__(self, now: int) -> None:
        self._now = now

    def now(self) -> int:
        return self._now


# ---------------------------------------------------------------------------------------------
# Disposable domains
# ---------------------------------------------------------------------------------------------

_DISPOSABLE_CACHE: dict[Path, tuple[tuple[int, int], frozenset[str]]] = {}


def disposable_domains(path: Path) -> frozenset[str]:
    """The domains of the list file (one per line, ``#`` starts a comment), cached by mtime/size.

    Raises :class:`TrialConfigError` when the file is missing or unreadable: the trial API refuses
    to start without it (a list that silently turned empty would let every temporary mailbox in).
    """
    try:
        info = path.stat()
        key = (info.st_mtime_ns, info.st_size)
        cached = _DISPOSABLE_CACHE.get(path)
        if cached is not None and cached[0] == key:
            return cached[1]
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise TrialConfigError(
            f"the disposable domains list {path} cannot be read ({type(exc).__name__})"
        ) from None
    domains: set[str] = set()
    for line in text.splitlines():
        entry = line.split("#", 1)[0].strip().casefold().lstrip("@").rstrip(".")
        if entry:
            domains.add(entry)
    result = frozenset(domains)
    _DISPOSABLE_CACHE[path] = (key, result)
    return result


def is_disposable(domain: str, domains: frozenset[str]) -> bool:
    """Is ``domain`` (or a parent of it: ``a.mailinator.com``) on the list?"""
    parts = domain.casefold().rstrip(".").split(".")
    return any(".".join(parts[i:]) in domains for i in range(len(parts) - 1))


# ---------------------------------------------------------------------------------------------
# The legacy pepper
# ---------------------------------------------------------------------------------------------


async def store_legacy_pepper(
    session: AsyncSession, pepper: bytes, box: SecretBox, *, now: int
) -> None:
    """Seal the old service's pepper into ``settings['trial.legacy_pepper']``. Never logged."""
    blob = box.seal(pepper, _LEGACY_PEPPER_CONTEXT)
    row = await session.get(Setting, LEGACY_PEPPER_KEY)
    if row is None:
        session.add(
            Setting(
                key=LEGACY_PEPPER_KEY,
                value_json=None,
                value_enc=blob,
                updated_at=now,
                updated_by="cli",
            )
        )
    else:
        row.value_json = None
        row.value_enc = blob
        row.updated_at = now
        row.updated_by = "cli"
    await session.flush()


async def load_legacy_pepper(session: AsyncSession, box: SecretBox | None) -> bytes | None:
    """The stored pepper, or ``None`` (not imported, no master key, or it does not open)."""
    if box is None:
        return None
    blob = await session.scalar(select(Setting.value_enc).where(Setting.key == LEGACY_PEPPER_KEY))
    if blob is None:
        return None
    try:
        return box.open(blob, _LEGACY_PEPPER_CONTEXT)
    except CryptoError:
        log.error("trial: the stored legacy pepper does not open with this master key")
        return None


# ---------------------------------------------------------------------------------------------
# Availability
# ---------------------------------------------------------------------------------------------


async def unavailable_reason(session: AsyncSession, settings: Settings) -> str | None:
    """Why no trial can be issued right now (an English log reason), or ``None`` when it can.

    A trial needs ``[trial] enabled`` and at least one node in **managed** mode: while every node
    only observes, a new user would exist on no node.
    """
    if not settings.trial.enabled:
        return "trials are disabled ([trial] enabled = false)"
    modes = (
        await session.scalars(select(Node.mode).where(Node.status != NodeStatus.REMOVED.value))
    ).all()
    if NodeMode.MANAGED.value not in modes:
        return "no node is in managed mode (a new user would exist on no node)"
    return None


def _smtp_ready(settings: Settings) -> bool:
    return bool(settings.smtp.host and settings.smtp.from_addr)


# ---------------------------------------------------------------------------------------------
# Lookups
# ---------------------------------------------------------------------------------------------


async def _known(
    session: AsyncSession,
    canonical: str,
    address_hash: str,
    legacy_hash: str | None,
    telegram_user_id: int | None,
) -> bool:
    """Does this address (or Telegram account) already belong to a user or have had a trial?

    ``canonical`` is :func:`canonical_email` of the address: a user whose e-mail has the same
    canonical form counts (``n.ame@gmail.com`` against a user with ``name+vpn@gmail.com``).
    """
    domain = canonical.rpartition("@")[2]
    domains = sorted(_GMAIL_DOMAINS if domain in _GMAIL_DOMAINS else {domain})
    stored = func.lower(func.trim(User.email))
    emails = await session.scalars(
        select(User.email).where(
            or_(*(stored.endswith(f"@{d}", autoescape=True) for d in domains)),
            User.status != UserStatus.DELETED.value,
            User.is_system.is_(False),
        )
    )
    if any(canonical_email(email) == canonical for email in emails):
        return True
    conditions = [Trial.email_hash == address_hash]
    if legacy_hash is not None:
        conditions.append(Trial.legacy_hash == legacy_hash)
    if telegram_user_id is not None:
        conditions.append(Trial.telegram_user_id == telegram_user_id)
    found = await session.scalar(select(Trial.id).where(or_(*conditions)).limit(1))
    return found is not None


async def _count_codes(session: AsyncSession, *conditions: Any, since: int) -> int:
    value = await session.scalar(
        select(func.count()).select_from(TrialCode).where(TrialCode.created_at > since, *conditions)
    )
    return int(value or 0)


async def _trials_last_24h(session: AsyncSession, now: int) -> int:
    """Trials issued in the last 24 hours (rolling, inclusive of exactly 24 h ago); not legacy."""
    value = await session.scalar(
        select(func.count())
        .select_from(Trial)
        .where(
            Trial.created_at >= _quota_window_start(now), Trial.source != TrialSource.LEGACY.value
        )
    )
    return int(value or 0)


# ---------------------------------------------------------------------------------------------
# request_code
# ---------------------------------------------------------------------------------------------


async def request_code(
    session: AsyncSession,
    email: object,
    *,
    source: TrialSource | str,
    consent: object,
    now: int,
    box: SecretBox | None,
    settings: Settings,
    telegram_user_id: int | None = None,
) -> RequestResult:
    """Ask for a trial code for ``email`` (see the module docstring). The caller commits.

    ``consent`` must be exactly ``True`` (the website checkbox; the bot passes ``True`` after it
    told the person that writing the address means consent). The checks run in the order of the
    old service's table: consent, address, disposable domain, global hour, cooldown, per address
    hour, the day's quota; then availability, and only then a code is made.
    """
    kind = TrialSource(source)
    cfg = settings.trial
    if consent is not True:
        return RequestResult(RequestOutcome.NO_CONSENT)
    typed = typed_email(email)
    address = canonical_email(typed)
    if typed is None or address is None:
        return RequestResult(RequestOutcome.BAD_EMAIL)
    try:
        listed = disposable_domains(cfg.disposable_domains_file)
    except TrialConfigError as exc:
        log.error("trial: %s", exc)
        return RequestResult(RequestOutcome.SEND_FAILED)
    if is_disposable(typed.rpartition("@")[2], listed):
        return RequestResult(RequestOutcome.DISPOSABLE)
    if box is None:
        log.error("trial: no master key, no code can be issued")
        return RequestResult(RequestOutcome.SEND_FAILED)

    await session.execute(delete(TrialCode).where(TrialCode.created_at < now - PURGE_AFTER_S))
    # the code mails (the only rows that name an address without a user) go with their codes
    await session.execute(
        delete(Notification).where(
            Notification.template_key == TPL_USER_TRIAL_CODE,
            Notification.created_at < now - PURGE_AFTER_S,
            Notification.status.not_in(("pending", "sending")),
        )
    )
    digest = email_hash(box, address)
    since = now - HOUR_S
    if await _count_codes(session, since=since) >= cfg.codes_global_hour:
        return RequestResult(RequestOutcome.RATE_GLOBAL)
    last = await session.scalar(
        select(func.max(TrialCode.created_at)).where(TrialCode.email_hash == digest)
    )
    if last is not None and now - int(last) < cfg.resend_cooldown_s:
        return RequestResult(RequestOutcome.COOLDOWN)
    if (
        await _count_codes(session, TrialCode.email_hash == digest, since=since)
        >= cfg.codes_per_email_hour
    ):
        return RequestResult(RequestOutcome.RATE_EMAIL)
    if await _trials_last_24h(session, now) >= cfg.trials_per_day:
        return RequestResult(RequestOutcome.DAILY_QUOTA)
    reason = await unavailable_reason(session, settings)
    if reason is None and not _smtp_ready(settings):
        reason = "SMTP is not configured"
    if reason is not None:
        log.warning("trial: no code issued: %s", reason)
        return RequestResult(RequestOutcome.SEND_FAILED)

    pepper = await load_legacy_pepper(session, box)
    legacy = legacy_email_hash(pepper, address) if pepper is not None else None
    if await _known(session, address, digest, legacy, telegram_user_id):  # address is canonical
        session.add(
            TrialCode(
                email_hash=digest,
                code_hash="",
                source=kind.value,
                telegram_user_id=telegram_user_id,
                created_at=now,
                expires_at=now,
                attempts=0,
                used_at=now,
            )
        )
        await session.flush()
        return RequestResult(RequestOutcome.QUIET)

    # Older codes of this address stop working: only the newest mail counts.
    await session.execute(
        update(TrialCode)
        .where(TrialCode.email_hash == digest, TrialCode.used_at.is_(None))
        .values(used_at=now)
    )
    code = f"{secrets.randbelow(10**CODE_DIGITS):0{CODE_DIGITS}d}"
    row = TrialCode(
        email_hash=digest,
        code_hash=_hash_code(box, digest, code),
        source=kind.value,
        telegram_user_id=telegram_user_id,
        created_at=now,
        expires_at=now + cfg.code_ttl_s,
        attempts=0,
        used_at=None,
    )
    session.add(row)
    await session.flush()
    context: dict[str, Any] = {
        "code": CODE_MASK,
        "code_enc": seal_trial_code(box, code, row.id),
        "ttl_minutes": max(1, cfg.code_ttl_s // 60),
        "admin_contact": await load_admin_contact(session),
    }
    await enqueue(
        session,
        channel=NotificationChannel.EMAIL_USER,
        template_key=TPL_USER_TRIAL_CODE,
        context=context,
        dedup_key=f"trialcode:{row.id}",
        recipient=typed,  # as typed: the canonical form is for hashing only
        priority=_CODE_PRIORITY,
        not_before=now,
        now=now,
    )
    return RequestResult(RequestOutcome.SENT)


# ---------------------------------------------------------------------------------------------
# verify_code
# ---------------------------------------------------------------------------------------------


async def _pending_code(
    session: AsyncSession, digest: str, kind: TrialSource, telegram_user_id: int | None
) -> TrialCode | None:
    stmt = (
        select(TrialCode)
        .where(
            TrialCode.email_hash == digest,
            TrialCode.used_at.is_(None),
            TrialCode.code_hash != "",
            TrialCode.source == kind.value,
        )
        .order_by(TrialCode.id.desc())
        .limit(1)
        .execution_options(populate_existing=True)
    )
    if telegram_user_id is not None:
        stmt = stmt.where(TrialCode.telegram_user_id == telegram_user_id)
    return (await session.execute(stmt)).scalar_one_or_none()


async def pending_bot_code(
    session: AsyncSession, telegram_user_id: int, now: int
) -> tuple[str, int] | None:
    """For the bot: ``(address hash, created_at)`` of the newest unused, unexpired trial code asked
    for by this Telegram account, or ``None``. The bot uses it to know which e-mail a 6-digit
    message answers (the hash is never shown)."""
    row = (
        await session.execute(
            select(TrialCode.email_hash, TrialCode.created_at)
            .where(
                TrialCode.telegram_user_id == telegram_user_id,
                TrialCode.used_at.is_(None),
                TrialCode.code_hash != "",
                TrialCode.expires_at > now,
            )
            .order_by(TrialCode.id.desc())
            .limit(1)
        )
    ).first()
    return None if row is None else (str(row[0]), int(row[1]))


async def verify_code(
    session: AsyncSession,
    email: object,
    code: object,
    *,
    source: TrialSource | str,
    now: int,
    box: SecretBox | None,
    settings: Settings,
    telegram_user_id: int | None = None,
    email_digest: str | None = None,
    link_telegram: bool = False,
) -> VerifyResult:
    """Check ``code`` for ``email`` and, when it is right, issue the trial. The caller commits.

    An address that already had a trial (or belongs to a user, or a Telegram account that had one)
    answers ``EXISTS`` whatever the code is. A wrong guess counts one attempt (the 5th still leaves
    «Осталось попыток: 0», the next one finds the code spent); when trials are unavailable or the
    day's quota is used the right code is **not** consumed. ``email_digest`` (the bot) names the
    address by its hash when the e-mail itself is not at hand; ``link_telegram`` links the Telegram
    account to the new user.
    """
    kind = TrialSource(source)
    cfg = settings.trial
    if not isinstance(code, str) or not _CODE_RE.fullmatch(code):
        return VerifyResult(VerifyOutcome.BAD_CODE_FORMAT)
    if box is None:
        log.error("trial: no master key, no code can be checked")
        return VerifyResult(VerifyOutcome.CREATE_FAILED)
    address = typed_email(email) if email_digest is None else None
    digest = email_digest
    if digest is None:
        canonical = canonical_email(address)
        if address is None or canonical is None:
            return VerifyResult(VerifyOutcome.CODE_EXPIRED)
        digest = email_hash(box, canonical)
    row = await _pending_code(session, digest, kind, telegram_user_id)
    if address is None and row is not None:
        # The bot names the address by its hash; the e-mail it was written for is the recipient of
        # the queued code mail.
        address = await _address_of_code(session, row)
    canonical = canonical_email(address)
    if address is None or canonical is None:
        return VerifyResult(VerifyOutcome.CODE_EXPIRED)
    pepper = await load_legacy_pepper(session, box)
    legacy = legacy_email_hash(pepper, canonical) if pepper is not None else None
    if await _known(session, canonical, digest, legacy, telegram_user_id):
        # No code was issued for such an address, whatever is sent here: the website answers 409
        # (the same as for a used trial), so the form does not reveal more than it always did.
        if row is not None:
            row.used_at = now
            await session.flush()
        return VerifyResult(VerifyOutcome.EXISTS)
    if row is None or row.expires_at <= now or row.attempts >= cfg.code_attempts:
        return VerifyResult(VerifyOutcome.CODE_EXPIRED)
    if not _code_matches(box, row.code_hash, digest, code):
        row.attempts += 1
        await session.flush()
        return VerifyResult(VerifyOutcome.WRONG_CODE, remaining=cfg.code_attempts - row.attempts)

    # The right code. When trials are unavailable or the day's quota is used it is NOT consumed.
    reason = await unavailable_reason(session, settings)
    if reason is not None:
        log.warning("trial: no access issued: %s", reason)
        return VerifyResult(VerifyOutcome.CREATE_FAILED)
    if await _trials_last_24h(session, now) >= cfg.trials_per_day:
        return VerifyResult(VerifyOutcome.DAILY_QUOTA)
    links = await ordered_user_links(session, "0" * 32)
    if not links:
        log.warning("trial: no access issued: there is no entry point for users")
        return VerifyResult(VerifyOutcome.CREATE_FAILED)
    row.used_at = now
    return await _issue(
        session,
        address=address,
        digest=digest,
        kind=kind,
        telegram_user_id=telegram_user_id,
        link_telegram=link_telegram,
        now=now,
        settings=settings,
    )


async def _address_of_code(session: AsyncSession, row: TrialCode) -> str | None:
    """The address a trial code mail was queued for (the outbox row's recipient)."""
    recipient = await session.scalar(
        select(Notification.recipient).where(Notification.dedup_key == f"trialcode:{row.id}")
    )
    return typed_email(recipient) if recipient else None


# ---------------------------------------------------------------------------------------------
# Issuing the trial
# ---------------------------------------------------------------------------------------------


async def _free_username(session: AsyncSession, address: str) -> str:
    local = address.partition("@")[0]
    base = _NAME_CHARS_RE.sub("", local)[:_NAME_MAX] or "u"
    for _ in range(_USERNAME_TRIES):
        name = f"tr_{base}_{secrets.token_hex(2)}"
        if await users_domain.get_user_by_username(session, name) is None:
            return name
    raise Conflict("Не удалось подобрать имя пользователя")


async def _issue(
    session: AsyncSession,
    *,
    address: str,
    digest: str,
    kind: TrialSource,
    telegram_user_id: int | None,
    link_telegram: bool,
    now: int,
    settings: Settings,
) -> VerifyResult:
    cfg = settings.trial
    actor = (
        f"tg:{telegram_user_id}"
        if kind is TrialSource.BOT and telegram_user_id
        else (f"trial:{kind.value}")
    )
    plan = await ensure_trial_plan(session, cfg.plan_code, now=now)
    expires_at = now + cfg.length_hours * HOUR_S
    username = await _free_username(session, address)
    try:
        display = address.partition("@")[0][:60] or username
        user = await users_domain.create_user(
            session,
            actor=actor,
            username=username,
            display_name=display,
            plan_id=plan.id,
            email=None,  # set below: the audit row of the creation must not hold the address
            clock=FixedClock(now),
            expires_at_exact=expires_at,
            period_source=PeriodSource.TRIAL,
        )
    except ValidationError:
        user = await users_domain.create_user(
            session,
            actor=actor,
            username=username,
            display_name=username,
            plan_id=plan.id,
            email=None,
            clock=FixedClock(now),
            expires_at_exact=expires_at,
            period_source=PeriodSource.TRIAL,
        )
    user.email = address
    trial = Trial(
        email_hash=digest,
        legacy_hash=None,
        email=address,
        user_id=user.id,
        telegram_user_id=telegram_user_id if kind is TrialSource.BOT else None,
        source=kind.value,
        created_at=now,
        expires_at=expires_at,
    )
    session.add(trial)
    await session.flush()
    await audit.record(
        session,
        actor=actor,
        action="trial.issue",
        entity_type="user",
        entity_id=user.id,
        summary=f"Выдан пробный доступ пользователю {user.username} ({kind.value})",
        diff={"trial_id": trial.id, "source": kind.value, "expires_at": expires_at},
        now=now,
    )
    # The welcome goes by e-mail: queue it BEFORE the Telegram link (a linked account would be
    # chosen as the channel, but the bot shows the links in the chat itself).
    await queue_welcome(session, user, now=now, immediate=True)
    if link_telegram and telegram_user_id is not None:
        user.telegram_user_id = telegram_user_id
        user.telegram_linked_at = now
        user.telegram_seen_at = now
        user.telegram_state = "started"
        user.updated_at = now
        await session.flush()
    links = await ordered_user_links(session, user.secret)
    first = next((link for link in links if not link.ru_blocked), links[0] if links else None)
    return VerifyResult(
        VerifyOutcome.OK,
        user_id=user.id,
        username=user.username,
        expires_at=expires_at,
        link=first.url if first else None,
        links=tuple(links),
    )


# ---------------------------------------------------------------------------------------------
# Conversion (a renewal to a paid plan)
# ---------------------------------------------------------------------------------------------


async def mark_converted(session: AsyncSession, user_id: int, plan: Plan, now: int) -> bool:
    """A user renewed to a non-trial plan: its trial (if any) is ``converted`` and kept for good.

    Called by :func:`mtpanel.domain.billing.renew`. A renewal onto a trial plan does not convert.
    Returns whether a trial row was changed.
    """
    if plan.kind == PlanKind.TRIAL.value:
        return False
    result = await session.execute(
        update(Trial)
        .where(Trial.user_id == user_id, Trial.converted_at.is_(None), Trial.deleted_at.is_(None))
        .values(converted_at=now)
    )
    return bool(result.rowcount)  # type: ignore[attr-defined]


# ---------------------------------------------------------------------------------------------
# Admin screen
# ---------------------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class ActiveTrialRow:
    """One line of the «Пробные» screen (the e-mail is masked)."""

    id: int
    email_masked: str
    user_id: int | None
    username: str | None
    source: str
    created_at: int
    expires_at: int
    status: str  # 'active' | 'ended' | 'converted' | 'deleted'


@dataclass(frozen=True, slots=True)
class TrialCounters:
    """The counters against the limits (trials: rolling last 24 hours; codes: last hour)."""

    trials_24h: int
    trials_per_day: int
    codes_last_hour: int
    codes_global_hour: int


def trial_status(trial: Trial, now: int) -> str:
    if trial.deleted_at is not None:
        return "deleted"
    if trial.converted_at is not None:
        return "converted"
    return "active" if trial.expires_at > now else "ended"


async def trial_rows(session: AsyncSession, now: int, *, limit: int = 200) -> list[ActiveTrialRow]:
    """The newest ``limit`` trials with the user name and a masked address."""
    rows = (
        await session.execute(
            select(Trial, User.username)
            .join(User, User.id == Trial.user_id, isouter=True)
            .order_by(Trial.created_at.desc(), Trial.id.desc())
            .limit(limit)
        )
    ).all()
    return [
        ActiveTrialRow(
            id=trial.id,
            email_masked=mask_email(trial.email),
            user_id=trial.user_id,
            username=username,
            source=trial.source,
            created_at=trial.created_at,
            expires_at=trial.expires_at,
            status=trial_status(trial, now),
        )
        for trial, username in rows
    ]


async def current_counters(session: AsyncSession, settings: Settings, now: int) -> TrialCounters:
    return TrialCounters(
        trials_24h=await _trials_last_24h(session, now),
        trials_per_day=settings.trial.trials_per_day,
        codes_last_hour=await _count_codes(session, since=now - HOUR_S),
        codes_global_hour=settings.trial.codes_global_hour,
    )


# ---------------------------------------------------------------------------------------------
# Legacy history
# ---------------------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class ImportReport:
    """Counts only (never an address): what :func:`import_legacy` found and did."""

    rows: int = 0
    new: int = 0
    already: int = 0
    skipped: int = 0
    linked_users: int = 0
    with_email: int = 0
    converted: int = 0
    deleted: int = 0
    applied: bool = False
    #: Why rows were skipped, counted per reason (a fixed set of words, never an address).
    skip_reasons: Mapping[str, int] = field(default_factory=dict)
    #: Rows that still have an address and a pepper was given: does the old hash of the canonical
    #: address equal the hash stored in the row? (tells whether the pepper and the canonical form
    #: are right, before ``--apply``).
    hash_matched: int = 0
    hash_mismatched: int = 0


#: The reasons :func:`import_legacy` gives for a skipped row.
SKIP_NO_HASH: Final = "no e-mail hash"
SKIP_BAD_CREATED: Final = "unusable created time"
SKIP_BAD_EXPIRES: Final = "unusable expires time"


_LEGACY_COLUMNS: Final = (
    "email_hash",
    "email",
    "username",
    "created",
    "expires",
    "ended_mail_sent",
    "converted",
    "deleted",
)


def read_legacy_rows(db_path: Path) -> list[dict[str, Any]]:
    """The ``trials`` rows of the old service's SQLite file, read-only (``otp``/``sends`` ignored).

    Raises :class:`TrialConfigError` (no address or hash in the message) when the file is not a
    database of the old service.
    """
    try:
        uri = f"file:{quote(str(db_path.resolve()))}?mode=ro"
        conn = sqlite3.connect(uri, uri=True)
    except (sqlite3.Error, OSError):
        raise TrialConfigError("the legacy database cannot be opened") from None
    try:
        conn.row_factory = sqlite3.Row
        cursor = conn.execute("SELECT * FROM trials")
        names = {d[0] for d in cursor.description}
        missing = [c for c in ("email_hash", "created", "expires") if c not in names]
        if missing:
            raise TrialConfigError(
                f"the legacy trials table has no column(s): {', '.join(missing)}"
            )
        return [dict(row) for row in cursor.fetchall()]
    except sqlite3.Error:
        raise TrialConfigError("the legacy database has no readable trials table") from None
    finally:
        conn.close()


#: The old service wrote Unix seconds; nothing earlier than 2000 or later than 2200 is a time.
_EPOCH_MIN: Final = 946_684_800
_EPOCH_MAX: Final = 7_258_118_400


def _int_or_none(value: object) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(value)
    if isinstance(value, str):
        try:
            return int(float(value))
        except ValueError:
            return None
    return None


def parse_legacy_time(value: object) -> int | None:
    """A time column of the old database as Unix seconds, or ``None`` when it is unusable.

    The old service stored ``created`` as an integer and ``expires`` as RFC 3339 text
    (``2026-11-16T12:07:38Z``); both forms are accepted for every time column: an integer (or a
    numeric string), or an ISO 8601 / RFC 3339 text with ``Z`` or an offset (a text without a zone
    is UTC, a space may replace the ``T``).
    """
    number = _int_or_none(value)
    if number is None and isinstance(value, str):
        text = value.strip()
        if text[-1:] == "z":
            text = text[:-1] + "Z"
        try:
            parsed = datetime.fromisoformat(text)
        except ValueError:
            return None
        number = int((parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)).timestamp())
    if number is None or not _EPOCH_MIN <= number <= _EPOCH_MAX:
        return None
    return number


_FALSE_WORDS: Final = frozenset({"", "0", "false", "no", "null", "none"})


def _flag(value: object) -> bool:
    """A flag column: a number other than 0, or a time (the old rows may hold either)."""
    if value is None:
        return False
    if isinstance(value, str):
        return value.strip().casefold() not in _FALSE_WORDS
    if isinstance(value, (int, float)):
        return bool(value)
    return bool(value)


async def import_legacy(
    session: AsyncSession,
    rows: list[dict[str, Any]],
    *,
    box: SecretBox,
    pepper: bytes | None,
    now: int,
    apply: bool,
) -> ImportReport:
    """Import the old service's history so nobody gets a second trial. Counts only.

    Each row becomes a ``trials`` row (``source='legacy'``) with its ``legacy_hash``; where the row
    still has an address the panel's own ``email_hash`` is stored as well (and the address while the
    row is neither converted nor deleted). A row is linked to the user of the same name (``tr_*``
    users imported from ``telemt.toml``). A hash that is already present is skipped, so the import
    can be repeated. Without ``apply`` nothing is written (the report says what would be).
    """
    total = new = already = skipped = linked = with_email = converted = deleted = 0
    matched = mismatched = 0
    reasons: dict[str, int] = {}

    def skip(reason: str) -> None:
        nonlocal skipped
        skipped += 1
        reasons[reason] = reasons.get(reason, 0) + 1

    known_legacy = set(
        await session.scalars(select(Trial.legacy_hash).where(Trial.legacy_hash.is_not(None)))
    )
    known_panel = set(
        await session.scalars(select(Trial.email_hash).where(Trial.email_hash.is_not(None)))
    )
    for raw in rows:
        total += 1
        legacy_hash = raw.get("email_hash")
        if not isinstance(legacy_hash, str) or not legacy_hash.strip():
            skip(SKIP_NO_HASH)
            continue
        legacy_hash = legacy_hash.strip().lower()
        created = parse_legacy_time(raw.get("created"))
        expires = parse_legacy_time(raw.get("expires"))
        if created is None or expires is None:
            skip(SKIP_BAD_CREATED if created is None else SKIP_BAD_EXPIRES)
            continue
        is_deleted = _flag(raw.get("deleted"))
        is_converted = _flag(raw.get("converted"))
        keeps_address = not (is_deleted or is_converted)
        typed = typed_email(raw.get("email")) if keeps_address else None
        address = canonical_email(typed)  # hashed; the row keeps the address as the old one had it
        panel_hash = email_hash(box, address) if address else None
        if address is not None and pepper is not None:
            if hmac.compare_digest(legacy_email_hash(pepper, address), legacy_hash):
                matched += 1
            else:
                mismatched += 1
        if legacy_hash in known_legacy or (panel_hash is not None and panel_hash in known_panel):
            already += 1
            continue
        username = raw.get("username")
        user = (
            await users_domain.get_user_by_username(session, username)
            if isinstance(username, str) and username.strip()
            else None
        )
        new += 1
        with_email += int(typed is not None)
        converted += int(is_converted)
        deleted += int(is_deleted)
        linked += int(user is not None)
        known_legacy.add(legacy_hash)
        if panel_hash is not None:
            known_panel.add(panel_hash)
        if not apply:
            continue
        session.add(
            Trial(
                email_hash=panel_hash,
                legacy_hash=legacy_hash,
                email=typed,
                user_id=user.id if user is not None else None,
                telegram_user_id=None,
                source=TrialSource.LEGACY.value,
                created_at=created,
                expires_at=expires,
                ended_mail_at=expires if _flag(raw.get("ended_mail_sent")) else None,
                converted_at=expires if is_converted else None,
                deleted_at=expires if is_deleted else None,
            )
        )
    if apply:
        await session.flush()
        if pepper is not None:
            await store_legacy_pepper(session, pepper, box, now=now)
        await audit.record(
            session,
            actor="cli",
            action="trial.import_legacy",
            entity_type="trial",
            summary=f"Импортирована история пробных доступов: {new} новых, {already} уже были",
            diff={"rows": total, "new": new, "already": already, "skipped": skipped},
            now=now,
        )
    return ImportReport(
        rows=total,
        new=new,
        already=already,
        skipped=skipped,
        linked_users=linked,
        with_email=with_email,
        converted=converted,
        deleted=deleted,
        applied=apply,
        skip_reasons=dict(reasons),
        hash_matched=matched,
        hash_mismatched=mismatched,
    )
