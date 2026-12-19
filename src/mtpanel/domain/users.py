"""Users: creation, search, edits, expiry, status, secrets and links (design 4.2, 5.1, 7).

Every mutator takes the caller's ``AsyncSession`` (the caller owns ``write_tx`` and commits),
writes one audit row, and re-reads the user from the database before changing it, so it never
acts on a stale object from the session's identity map.

What bumps ``users.rev``
------------------------
``rev`` marks a user *dirty* for the node reconciler (design 5.1), so it moves exactly when the
**desired node state** changes, in the same flush as the change:

======================================  =========
change                                  bumps rev
======================================  =========
create (``rev = 1``)                    n/a
secret rotation                         yes
``set_expiry`` (``expires_at`` changes) yes
``set_status`` active <-> disabled      yes
``soft_delete_user``                    yes
display name, e-mail, notification      no
flags, category, notes, device override
``set_plan`` (devices/kind only)        no
``set_status`` reason change only       no
======================================  =========

The desired tuple is secret + enabled (status and expiry) + expiration + limits (limits depend on
``is_system`` only, and system users cannot be edited here). Plans and device allowances never
reach the nodes: connections are never limited (CONTRIBUTING.md).

Rules
-----
* ``username`` matches ``links.USER_NAME_RE``, is immutable, unique **ignoring case**, and is
  never reused: a deleted user keeps its row (tombstone) and its name. ``_probe`` is reserved for
  the system user.
* Secrets are 32 hex characters, stored lowercase, and unique across all users (also deleted
  ones: their secret may still be on a node until the tombstone is cleared).
* Expiry is a Moscow calendar date (``timeutil.expiry_ts``: 23:59 MSK) or ``None`` (no expiry).
* The system user (``is_system``) is invisible to lists and counts and cannot be changed or
  deleted through this module (:class:`~mtpanel.domain.errors.Forbidden`); a deleted user cannot
  be changed either (:class:`~mtpanel.domain.errors.Conflict`).
* Creating a user also creates its ``node_user_state`` rows (``applied_rev = 0``, design 5.1) via
  :func:`mtpanel.domain.nodes.ensure_node_user_states`.
* Audit rows never contain a secret: secret changes are logged as fingerprints only.

Search
------
``list_users(q=...)`` is a case-insensitive substring search over user name, display name, e-mail
and notes. SQLite's own ``LIKE`` folds case for ASCII only, which would make "иван" miss "Иван",
so a Python ``casefold`` function is registered on the session's connection (``mt_fold``) and
applied to both sides; ``%``, ``_`` and ``\\`` in the query are escaped and match literally.
"""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import date, datetime, time
from typing import Any, Final, cast

from sqlalchemy import ColumnElement, and_, case, false, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from mtpanel.crypto import secret_fingerprint
from mtpanel.db.enums import DisabledReason, PeriodSource, UserStatus
from mtpanel.db.models import Plan, SubscriptionPeriod, User
from mtpanel.domain import audit
from mtpanel.domain.entry_points import ordered_user_links
from mtpanel.domain.errors import (
    Conflict,
    Forbidden,
    NotFound,
    ValidationError,
    add_or_conflict,
    check_bool,
    check_int,
    clean_text,
    is_row_id,
    now_ts,
)
from mtpanel.domain.nodes import ensure_node_user_states
from mtpanel.links import SECRET_RE, USER_NAME_RE, Link, generate_secret
from mtpanel.timeutil import (
    MSK,
    Clock,
    add_period,
    days_left,
    expiry_date,
    expiry_ts,
)

__all__ = [
    "MAX_PAGE_LIMIT",
    "RESERVED_USERNAMES",
    "SORT_KEYS",
    "Page",
    "UserRow",
    "counts_summary",
    "create_user",
    "get_user",
    "get_user_by_username",
    "get_user_row",
    "links_for_user",
    "list_categories",
    "list_users",
    "rotate_secret",
    "set_expiry",
    "set_plan",
    "set_status",
    "soft_delete_user",
    "update_user",
]

#: Names that cannot be given to an ordinary user (compared case-insensitively).
RESERVED_USERNAMES: Final = frozenset({"_probe"})

#: Upper bound of ``list_users(limit=...)``.
MAX_PAGE_LIMIT: Final = 1000

#: Accepted ``list_users(sort=...)`` keys.
SORT_KEYS: Final = (
    "username",
    "display_name",
    "status",
    "plan",
    "expires_at",
    "created_at",
    "devices",
    "category",
    "id",
)

_FOLD_FUNCTION: Final = "mt_fold"
_INT_MAX: Final = 2**63 - 1
_EXPIRY_MIN_YEAR: Final = 2000
_EXPIRY_MAX_YEAR: Final = 2100
_MAX_FILTER_DAYS: Final = 3650
_MAX_QUERY_LEN: Final = 200

_DISPLAY_NAME_MAX: Final = 200
_CATEGORY_MAX: Final = 64
_NOTES_MAX: Final = 4000
_EMAIL_MAX: Final = 254
_DEVICES_MAX: Final = 1000
# No whitespace, no second "@", and none of the characters that structure an address header
# (list separators, angle brackets, comments, quoted strings, routes): ``a,b@example.com`` would be
# read by a mail library as two recipients, and the mails to a user can carry his links.
_ADDRESS_CHAR: Final = r'[^@\s,;:<>()\[\]\\"]'
_EMAIL_RE: Final = re.compile(rf"{_ADDRESS_CHAR}{{1,64}}@{_ADDRESS_CHAR}+\.{_ADDRESS_CHAR}+")

_PROFILE_FIELDS: Final = frozenset(
    {
        "display_name",
        "email",
        "notify_email",
        "notify_telegram",
        "category",
        "notes",
        "devices_override",
    }
)


@dataclass(frozen=True, slots=True)
class Page[T]:
    """One page of a listing: ``items`` plus the ``total`` that matches the filters."""

    items: list[T]
    total: int
    limit: int
    offset: int


@dataclass(frozen=True, slots=True)
class UserRow:
    """A user as the list and detail screens see it. It never carries the secret.

    ``allowed_devices`` is ``devices_override`` when set, else the plan's ``devices`` (``None`` =
    no limit). ``days_left`` is the Moscow calendar-day difference of :func:`timeutil.days_left`
    (``None`` without expiry, negative once expired); ``expired`` is true when ``expires_at`` is
    not after ``now``.
    """

    id: int
    username: str
    display_name: str
    status: str
    disabled_reason: str | None
    category: str | None
    plan_id: int | None
    plan_code: str | None
    plan_name: str | None
    plan_kind: str | None
    plan_devices: int | None
    devices_override: int | None
    allowed_devices: int | None
    expires_at: int | None
    expiry_nonstandard: bool
    days_left: int | None
    expired: bool
    email: str | None
    notify_email: bool
    notify_telegram: bool
    notes: str | None
    rev: int
    created_at: int
    updated_at: int
    telegram_user_id: int | None = None
    telegram_linked_at: int | None = None
    telegram_seen_at: int | None = None
    telegram_state: str | None = None


# ---------------------------------------------------------------------------
# Validation
# ---------------------------------------------------------------------------


def _validate_username(value: object) -> str:
    text = value.strip() if isinstance(value, str) else ""
    if not USER_NAME_RE.match(text):
        raise ValidationError(
            "Имя пользователя: 1-64 символа, латинские буквы, цифры, «_», «.» и «-»",
            "username",
        )
    if text.lower() in RESERVED_USERNAMES:
        raise ValidationError("Это имя зарезервировано для системы", "username")
    return text


def _normalize_secret(value: object) -> str:
    text = value.strip() if isinstance(value, str) else ""
    if not SECRET_RE.match(text):
        raise ValidationError("Секрет: ровно 32 шестнадцатеричных символа", "secret")
    return text.lower()


def _normalize_email(value: object) -> str | None:
    text = clean_text(value, field="email", label="E-mail", max_len=_EMAIL_MAX)
    if text is not None and not _EMAIL_RE.fullmatch(text):
        raise ValidationError("Поле «E-mail»: нужен адрес вида name@example.com", "email")
    return text


def _normalize_profile(fields: Mapping[str, Any]) -> dict[str, Any]:
    """Validate the profile fields that are present (see :data:`_PROFILE_FIELDS`)."""
    out: dict[str, Any] = {}
    if "display_name" in fields:
        out["display_name"] = clean_text(
            fields["display_name"],
            field="display_name",
            label="Имя",
            max_len=_DISPLAY_NAME_MAX,
            required=True,
        )
    if "email" in fields:
        out["email"] = _normalize_email(fields["email"])
    if "notify_email" in fields:
        out["notify_email"] = check_bool(
            fields["notify_email"], field="notify_email", label="Писать на e-mail"
        )
    if "notify_telegram" in fields:
        out["notify_telegram"] = check_bool(
            fields["notify_telegram"], field="notify_telegram", label="Писать в Telegram"
        )
    if "category" in fields:
        out["category"] = clean_text(
            fields["category"], field="category", label="Категория", max_len=_CATEGORY_MAX
        )
    if "notes" in fields:
        out["notes"] = clean_text(
            fields["notes"], field="notes", label="Заметки", max_len=_NOTES_MAX, multiline=True
        )
    if "devices_override" in fields:
        override = fields["devices_override"]
        out["devices_override"] = (
            None
            if override is None
            else check_int(
                override,
                field="devices_override",
                label="Лимит устройств",
                min_value=1,
                max_value=_DEVICES_MAX,
            )
        )
    return out


def _expiry_ts_of(expires_on: date | None) -> int | None:
    """Epoch of 23:59 MSK on ``expires_on``; ``None`` for "no expiry"."""
    if expires_on is None:
        return None
    if isinstance(expires_on, datetime) or not isinstance(expires_on, date):
        raise ValidationError("Срок: нужна дата (без времени)", "expires_on")
    if not _EXPIRY_MIN_YEAR <= expires_on.year <= _EXPIRY_MAX_YEAR:
        raise ValidationError(
            f"Срок: год должен быть от {_EXPIRY_MIN_YEAR} до {_EXPIRY_MAX_YEAR}", "expires_on"
        )
    return expiry_ts(expires_on)


async def _assignable_plan(session: AsyncSession, plan_id: object) -> Plan:
    if isinstance(plan_id, bool) or not isinstance(plan_id, int):
        raise ValidationError("Тариф не выбран", "plan_id")
    plan = await session.get(Plan, plan_id) if is_row_id(plan_id) else None
    if plan is None:
        raise ValidationError("Тариф не найден", "plan_id")
    if not plan.is_active:
        raise ValidationError("Тариф отключён, выберите другой", "plan_id")
    return plan


async def _ensure_username_free(session: AsyncSession, username: str) -> None:
    row = (
        await session.execute(
            select(User.status).where(func.lower(User.username) == username.lower())
        )
    ).first()
    if row is None:
        return
    if row[0] == UserStatus.DELETED:
        raise Conflict(
            "Это имя принадлежало удалённому пользователю и не может быть использовано снова",
            "username",
        )
    raise Conflict("Пользователь с таким именем уже есть", "username")


async def _ensure_secret_unused(
    session: AsyncSession, secret: str, *, exclude_user_id: int | None = None
) -> None:
    stmt = select(User.id).where(func.lower(User.secret) == secret)
    if exclude_user_id is not None:
        stmt = stmt.where(User.id != exclude_user_id)
    if (await session.execute(stmt)).first() is not None:
        raise Conflict("Такой секрет уже есть у другого пользователя", "secret")


# ---------------------------------------------------------------------------
# Loading
# ---------------------------------------------------------------------------


async def get_user(session: AsyncSession, user_id: int) -> User:
    """The user (any status, system users included); :class:`NotFound` when missing."""
    user = await session.get(User, user_id) if is_row_id(user_id) else None
    if user is None:
        raise NotFound("Пользователь не найден")
    return user


async def get_user_by_username(session: AsyncSession, username: str) -> User | None:
    """The user called ``username`` (case-insensitive, deleted ones included), or ``None``.

    New names are unique ignoring case, but rows that came in through the importer may differ
    only by case (telemt user names are case-sensitive): the exact spelling wins, then the oldest
    row, instead of the lookup failing for such a pair.
    """
    if not isinstance(username, str):
        return None
    stmt = (
        select(User)
        .where(func.lower(User.username) == username.lower())
        .order_by((User.username == username).desc(), User.id)
        .limit(1)
    )
    return (await session.execute(stmt)).scalar_one_or_none()


async def _load_editable(session: AsyncSession, user_id: int) -> User:
    """The user for a mutation: re-read from the database, not system, not deleted."""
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
    if user.status == UserStatus.DELETED:
        raise Conflict("Пользователь удалён")
    return user


def _fingerprint(secret: str) -> str:
    """:func:`mtpanel.crypto.secret_fingerprint`, tolerant of a malformed legacy secret.

    A row that does not hold 32 hex digits (a hand-edited database) must not make the secret
    impossible to rotate; the audit then gets the generic 12-digit digest instead.
    """
    try:
        return secret_fingerprint(secret)
    except ValueError:
        return audit.secret_fingerprint(secret)


def _bump(user: User, now: int) -> None:
    """Mark the desired node state changed (design 5.1) and stamp the row."""
    user.rev += 1
    user.updated_at = now


def _period_row(
    user: User,
    *,
    actor: str,
    now: int,
    source: PeriodSource,
    prev_plan_id: int | None,
    new_plan_id: int | None,
    prev_expires_at: int | None,
    new_expires_at: int | None,
    base_date: date,
    comment: str | None,
) -> SubscriptionPeriod:
    return SubscriptionPeriod(
        user_id=user.id,
        prev_plan_id=prev_plan_id,
        new_plan_id=new_plan_id,
        prev_expires_at=prev_expires_at,
        new_expires_at=new_expires_at,
        base_date=base_date.isoformat(),
        source=source.value,
        comment=comment,
        created_at=now,
        created_by=actor,
    )


# ---------------------------------------------------------------------------
# Create
# ---------------------------------------------------------------------------


async def create_user(
    session: AsyncSession,
    *,
    actor: str,
    username: str,
    display_name: str,
    plan_id: int,
    expires_on: date | None = None,
    email: str | None = None,
    category: str | None = None,
    notes: str | None = None,
    secret: str | None = None,
    devices_override: int | None = None,
    clock: Clock | None = None,
    expires_at_exact: int | None = None,
    period_source: PeriodSource = PeriodSource.ADMIN,
) -> User:
    """Create an active user on an active plan; the caller commits.

    ``expires_at_exact`` is an exact expiry instant (epoch seconds) instead of ``expires_on``: the
    user is marked ``expiry_nonstandard`` and is cut at that instant, not at 23:59 MSK (trials).
    ``period_source`` is the ``source`` of the first ``subscription_periods`` row.

    The secret is generated (:func:`mtpanel.links.generate_secret`) unless ``secret`` is given;
    a given secret must be 32 hex characters (stored lowercase) and unused. ``expires_on`` is a
    Moscow date (``None`` = no expiry). The row starts with ``rev = 1``; a
    ``subscription_periods`` row (``source='admin'``) records the start; the sync rows for every
    live node are created; the audit row holds the secret's fingerprint, not the secret.
    """
    now = now_ts(clock)
    name = _validate_username(username)
    profile = _normalize_profile(
        {
            "display_name": display_name,
            "email": email,
            "category": category,
            "notes": notes,
            "devices_override": devices_override,
        }
    )
    if expires_at_exact is not None and expires_on is not None:
        raise ValidationError("Нужна либо дата, либо точный момент срока", "expires_on")
    expires_at = expires_at_exact if expires_at_exact is not None else _expiry_ts_of(expires_on)
    plan = await _assignable_plan(session, plan_id)
    new_secret = generate_secret() if secret is None else _normalize_secret(secret)
    await _ensure_username_free(session, name)
    if secret is not None:
        await _ensure_secret_unused(session, new_secret)

    user = User(
        username=name,
        is_system=False,
        status=UserStatus.ACTIVE.value,
        plan_id=plan.id,
        secret=new_secret,
        expires_at=expires_at,
        expiry_nonstandard=expires_at_exact is not None,
        rev=1,
        notify_email=True,
        notify_telegram=True,
        created_at=now,
        updated_at=now,
        **profile,
    )
    await add_or_conflict(
        session, user, message="Пользователь с таким именем уже есть", field="username"
    )
    session.add(
        _period_row(
            user,
            actor=actor,
            now=now,
            source=period_source,
            prev_plan_id=None,
            new_plan_id=plan.id,
            prev_expires_at=None,
            new_expires_at=expires_at,
            base_date=expiry_date(now),
            comment="Создание пользователя",
        )
    )
    await ensure_node_user_states(session, user_ids=[user.id])
    await audit.record(
        session,
        actor=actor,
        action="user.create",
        entity_type="user",
        entity_id=user.id,
        summary=f"Создан пользователь {user.username}",
        diff={
            "username": user.username,
            "display_name": user.display_name,
            "plan_id": plan.id,
            "expires_at": expires_at,
            "email": user.email,
            "category": user.category,
            "devices_override": user.devices_override,
            "secret_fp": secret_fingerprint(new_secret),
            "rev": 1,
        },
        now=now,
    )
    await session.flush()
    return user


# ---------------------------------------------------------------------------
# Edit
# ---------------------------------------------------------------------------


async def update_user(
    session: AsyncSession,
    user_id: int,
    *,
    actor: str,
    clock: Clock | None = None,
    **fields: Any,
) -> User:
    """Change profile fields; no ``rev`` bump (they never reach a node).

    Accepted fields: ``display_name``, ``email``, ``notify_email``, ``notify_telegram``,
    ``category``, ``notes``, ``devices_override``. Absent means unchanged; ``None`` clears the
    nullable ones. Anything else (``username``, ``secret``, ``status``, ``expires_at``,
    ``plan_id``, ``rev``...) is refused: those have their own functions. A call that changes
    nothing writes no audit row and leaves ``updated_at`` alone.
    """
    user = await _load_editable(session, user_id)
    unknown = sorted(set(fields) - _PROFILE_FIELDS)
    if unknown:
        raise ValidationError(f"Поле «{unknown[0]}» нельзя изменить здесь", unknown[0])
    new = _normalize_profile(fields)
    changes = {key: value for key, value in new.items() if getattr(user, key) != value}
    if not changes:
        return user
    now = now_ts(clock)
    diff = {key: {"from": getattr(user, key), "to": value} for key, value in changes.items()}
    for key, value in changes.items():
        setattr(user, key, value)
    user.updated_at = now
    await session.flush()
    await audit.record(
        session,
        actor=actor,
        action="user.update",
        entity_type="user",
        entity_id=user.id,
        summary=f"Изменён пользователь {user.username}: {', '.join(sorted(changes))}",
        diff=diff,
        now=now,
    )
    return user


async def set_plan(
    session: AsyncSession,
    user_id: int,
    *,
    actor: str,
    plan_id: int,
    comment: str | None = None,
    clock: Clock | None = None,
) -> User:
    """Move the user to another active plan; no ``rev`` bump (plans never reach a node).

    Setting the current plan is a no-op (even if that plan has been deactivated since). A plan
    change is a step of the subscription history, so a ``subscription_periods`` row
    (``source='admin_edit'``, same expiry before and after) is written: the rollback math of a
    rejected payment (design 7.6, M3) then sees that the term was edited by hand after it and
    asks the admin instead of restoring a stale plan.
    """
    user = await _load_editable(session, user_id)
    if user.plan_id is not None and not isinstance(plan_id, bool) and user.plan_id == plan_id:
        return user  # also for a plan that has been deactivated since: nothing changes
    plan = await _assignable_plan(session, plan_id)
    note = clean_text(comment, field="comment", label="Комментарий", max_len=500, multiline=True)
    now = now_ts(clock)
    previous = user.plan_id
    user.plan_id = plan.id
    user.updated_at = now
    session.add(
        _period_row(
            user,
            actor=actor,
            now=now,
            source=PeriodSource.ADMIN_EDIT,
            prev_plan_id=previous,
            new_plan_id=plan.id,
            prev_expires_at=user.expires_at,
            new_expires_at=user.expires_at,
            base_date=expiry_date(now),
            comment=note or "Смена тарифа",
        )
    )
    await session.flush()
    await audit.record(
        session,
        actor=actor,
        action="user.plan",
        entity_type="user",
        entity_id=user.id,
        summary=f"Пользователю {user.username} назначен тариф «{plan.name}»",
        diff={"plan_id": {"from": previous, "to": plan.id}},
        now=now,
    )
    return user


async def set_expiry(
    session: AsyncSession,
    user_id: int,
    *,
    actor: str,
    expires_on: date | None,
    comment: str | None = None,
    clock: Clock | None = None,
) -> User:
    """Set the expiry to 23:59 MSK of ``expires_on`` (``None`` = no expiry).

    Bumps ``rev`` when the instant changes, clears ``expiry_nonstandard`` (so passing the date of
    a nonstandard imported moment *normalises* it to 23:59, design 7.1) and writes a
    ``subscription_periods`` row (``source='admin_edit'``). Asking for the value the user already
    has (a standard expiry) is a no-op. Past dates are allowed (the admin may cut access now);
    the UI asks for confirmation. ``expiry_applied_at`` belongs to the worker and is not touched.
    """
    user = await _load_editable(session, user_id)
    target = _expiry_ts_of(expires_on)
    note = clean_text(comment, field="comment", label="Комментарий", max_len=500, multiline=True)
    old = user.expires_at
    if target == old and not user.expiry_nonstandard:
        return user
    now = now_ts(clock)
    normalizing = bool(user.expiry_nonstandard)
    user.expires_at = target
    user.expiry_nonstandard = False
    if target != old:
        _bump(user, now)
    else:
        user.updated_at = now
    session.add(
        _period_row(
            user,
            actor=actor,
            now=now,
            source=PeriodSource.ADMIN_EDIT,
            prev_plan_id=user.plan_id,
            new_plan_id=user.plan_id,
            prev_expires_at=old,
            new_expires_at=target,
            base_date=expiry_date(old) if old is not None else expiry_date(now),
            comment=note or ("Нормализация срока до 23:59 МСК" if normalizing else None),
        )
    )
    await session.flush()
    await audit.record(
        session,
        actor=actor,
        action="user.expiry",
        entity_type="user",
        entity_id=user.id,
        summary=f"Изменён срок пользователя {user.username}",
        diff={
            "expires_at": {"from": old, "to": target},
            "expiry_nonstandard": {"from": normalizing, "to": False},
        },
        now=now,
    )
    return user


async def set_status(
    session: AsyncSession,
    user_id: int,
    *,
    actor: str,
    status: str,
    reason: str | None = None,
    comment: str | None = None,
    clock: Clock | None = None,
) -> User:
    """Enable (``'active'``) or disable (``'disabled'``) a user; ``'deleted'`` has its own function.

    ``reason`` is the ``disabled_reason`` (``payment_rejected`` or ``abuse``; ``admin`` when
    disabling without one); it must be ``None`` when enabling. Disabling a user who is already
    disabled *without* a reason keeps the reason on record (a user disabled for a rejected
    payment is not silently re-labelled ``admin``); an explicit reason replaces it. Bumps ``rev``
    when the status changes; changing only the reason of an already disabled user does not.
    Repeating the current state is a no-op. ``comment`` goes to the audit summary only.
    """
    if status not in (UserStatus.ACTIVE, UserStatus.DISABLED):
        raise ValidationError("Статус: active или disabled", "status")
    if status == UserStatus.ACTIVE and reason is not None:
        raise ValidationError("Причина указывается только при отключении", "reason")
    if reason is not None and reason not in tuple(member.value for member in DisabledReason):
        raise ValidationError("Причина отключения: admin, payment_rejected или abuse", "reason")
    note = clean_text(comment, field="comment", label="Комментарий", max_len=500, multiline=True)
    user = await _load_editable(session, user_id)
    new_reason: str | None
    if status == UserStatus.ACTIVE:
        new_reason = None
    elif reason is not None:
        new_reason = reason
    elif user.status == UserStatus.DISABLED and user.disabled_reason is not None:
        new_reason = user.disabled_reason
    else:
        new_reason = DisabledReason.ADMIN.value
    status_changed = user.status != status
    if not status_changed and user.disabled_reason == new_reason:
        return user
    now = now_ts(clock)
    old_status, old_reason = user.status, user.disabled_reason
    user.status = str(status)
    user.disabled_reason = new_reason
    if status_changed:
        _bump(user, now)
    else:
        user.updated_at = now
    await session.flush()
    verb = "включён" if status == UserStatus.ACTIVE else "отключён"
    await audit.record(
        session,
        actor=actor,
        action="user.enable" if status == UserStatus.ACTIVE else "user.disable",
        entity_type="user",
        entity_id=user.id,
        summary=f"Пользователь {user.username} {verb}" + (f": {note}" if note else ""),
        diff={
            "status": {"from": old_status, "to": user.status},
            "disabled_reason": {"from": old_reason, "to": new_reason},
        },
        now=now,
    )
    return user


async def soft_delete_user(
    session: AsyncSession,
    user_id: int,
    *,
    actor: str,
    clock: Clock | None = None,
) -> User:
    """Mark the user ``deleted`` (a tombstone); bumps ``rev`` so the nodes drop the user.

    The row stays (history, payments, tombstone for the nodes until every node confirms the
    user is gone) and the username is never reused. The secret stays in the row too. Deleting a
    deleted user is a :class:`Conflict`; the system user is :class:`Forbidden`.
    """
    user = await _load_editable(session, user_id)
    now = now_ts(clock)
    old_status = user.status
    user.status = UserStatus.DELETED.value
    user.disabled_reason = None
    user.deleted_at = now
    _bump(user, now)
    await session.flush()
    await audit.record(
        session,
        actor=actor,
        action="user.delete",
        entity_type="user",
        entity_id=user.id,
        summary=f"Удалён пользователь {user.username}",
        diff={"status": {"from": old_status, "to": user.status}, "deleted_at": now},
        now=now,
    )
    return user


async def rotate_secret(
    session: AsyncSession,
    user_id: int,
    *,
    actor: str,
    secret: str | None = None,
    clock: Clock | None = None,
) -> User:
    """Give the user a new secret (generated unless ``secret`` is given); bumps ``rev``.

    The old links stop working once the nodes catch up. The new secret must differ from the
    current one and be unused. The audit row records fingerprints (old and new), never a secret.
    """
    user = await _load_editable(session, user_id)
    if secret is None:
        new_secret = generate_secret()
        while new_secret == user.secret.lower():  # astronomically unlikely; keeps the contract
            new_secret = generate_secret()
    else:
        new_secret = _normalize_secret(secret)
        if new_secret == user.secret.lower():
            raise ValidationError("Новый секрет совпадает с текущим", "secret")
    await _ensure_secret_unused(session, new_secret, exclude_user_id=user.id)
    now = now_ts(clock)
    old_fp = _fingerprint(user.secret)
    user.secret = new_secret
    user.secret_rotated_at = now
    _bump(user, now)
    await session.flush()
    await audit.record(
        session,
        actor=actor,
        action="user.secret_rotate",
        entity_type="user",
        entity_id=user.id,
        summary=f"Сменён секрет пользователя {user.username}",
        diff={"secret_fp": {"from": old_fp, "to": secret_fingerprint(new_secret)}},
        now=now,
    )
    return user


# ---------------------------------------------------------------------------
# Links
# ---------------------------------------------------------------------------


async def links_for_user(session: AsyncSession, user: User) -> list[Link]:
    """The user's proxy links: one per non-retired entry point with ``in_links``.

    Ordered for users (:func:`mtpanel.domain.entry_points.ordered_user_links`: the links not
    marked "not for Russia" first). A deleted user gets none; the system user is
    :class:`Forbidden` (its secret is for the probe only). Showing or exporting links is an
    audited action (design 11.4): the *caller* records it, because only it knows whether links
    were shown, copied or exported.
    """
    if user.is_system:
        raise Forbidden("Ссылки системного пользователя недоступны")
    if user.status == UserStatus.DELETED:
        return []
    return await ordered_user_links(session, user.secret)


# ---------------------------------------------------------------------------
# Listing
# ---------------------------------------------------------------------------


def _window_end(now: int, days: int) -> int:
    """The first instant after the Moscow day ``today + days`` (an exclusive upper bound).

    "Expires within N days" means "by the end of that Moscow day". The end is midnight, not
    23:59:00: an imported, nonstandard moment such as 23:59:30 on the last day is still inside.
    """
    next_day = add_period(expiry_date(now), "day", days + 1)
    return int(datetime.combine(next_day, time(0, 0), tzinfo=MSK).timestamp())


def _fold(value: object) -> str | None:
    """NFC + Unicode case folding for ``mt_fold`` (``None`` stays ``None``).

    Normalising both the stored text and the query makes "й" typed as one code point or as "и" +
    a combining breve find each other.
    """
    return None if value is None else unicodedata.normalize("NFC", str(value)).casefold()


async def _install_sql_functions(session: AsyncSession) -> None:
    """Register ``mt_fold`` on the session's connection (cheap; per connection, idempotent)."""
    connection = await session.connection()
    raw = await connection.get_raw_connection()
    driver: Any = raw.driver_connection
    await driver.create_function(_FOLD_FUNCTION, 1, _fold, deterministic=True)


def _fold_sql(expression: Any) -> ColumnElement[str]:
    return cast("ColumnElement[str]", func.mt_fold(expression))


def _like_contains(text: str) -> str:
    escaped = _fold(text) or ""
    escaped = escaped.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return f"%{escaped}%"


def _sort_expression(sort: str) -> ColumnElement[Any]:
    allowed_devices = func.coalesce(User.devices_override, Plan.devices, _INT_MAX)
    expressions: dict[str, Any] = {
        "username": func.lower(User.username),
        "display_name": _fold_sql(User.display_name),
        "status": User.status,
        "plan": _fold_sql(func.coalesce(Plan.name, "")),
        "expires_at": func.coalesce(User.expires_at, _INT_MAX),
        "created_at": User.created_at,
        "devices": allowed_devices,
        "category": _fold_sql(func.coalesce(User.category, "")),
        "id": User.id,
    }
    expression = expressions.get(sort) if isinstance(sort, str) else None
    if expression is None:
        raise ValidationError(f"Сортировка: одно из {', '.join(SORT_KEYS)}", "sort")
    return cast("ColumnElement[Any]", expression)


def _row_of(columns: Any, now: int) -> UserRow:
    expires_at = columns.expires_at
    allowed = (
        columns.devices_override if columns.devices_override is not None else columns.plan_devices
    )
    return UserRow(
        id=columns.id,
        username=columns.username,
        display_name=columns.display_name,
        status=columns.status,
        disabled_reason=columns.disabled_reason,
        category=columns.category,
        plan_id=columns.plan_id,
        plan_code=columns.plan_code,
        plan_name=columns.plan_name,
        plan_kind=columns.plan_kind,
        plan_devices=columns.plan_devices,
        devices_override=columns.devices_override,
        allowed_devices=allowed,
        expires_at=expires_at,
        expiry_nonstandard=bool(columns.expiry_nonstandard),
        days_left=None if expires_at is None else days_left(expires_at, now),
        expired=expires_at is not None and expires_at <= now,
        email=columns.email,
        notify_email=bool(columns.notify_email),
        notify_telegram=bool(columns.notify_telegram),
        notes=columns.notes,
        rev=columns.rev,
        created_at=columns.created_at,
        updated_at=columns.updated_at,
        telegram_user_id=columns.telegram_user_id,
        telegram_linked_at=columns.telegram_linked_at,
        telegram_seen_at=columns.telegram_seen_at,
        telegram_state=columns.telegram_state,
    )


def _row_select() -> Any:
    return (
        select(
            User.id,
            User.username,
            User.display_name,
            User.status,
            User.disabled_reason,
            User.category,
            User.plan_id,
            User.devices_override,
            User.expires_at,
            User.expiry_nonstandard,
            User.email,
            User.notify_email,
            User.notify_telegram,
            User.notes,
            User.rev,
            User.created_at,
            User.updated_at,
            User.telegram_user_id,
            User.telegram_linked_at,
            User.telegram_seen_at,
            User.telegram_state,
            Plan.code.label("plan_code"),
            Plan.name.label("plan_name"),
            Plan.kind.label("plan_kind"),
            Plan.devices.label("plan_devices"),
        )
        .select_from(User)
        .outerjoin(Plan, Plan.id == User.plan_id)
    )


async def get_user_row(session: AsyncSession, user_id: int, *, now: int) -> UserRow:
    """One user in list-row form (with plan data, ``days_left``); :class:`NotFound` if missing."""
    row = (
        (await session.execute(_row_select().where(User.id == user_id))).first()
        if is_row_id(user_id)
        else None
    )
    if row is None:
        raise NotFound("Пользователь не найден")
    return _row_of(row, now)


async def list_users(
    session: AsyncSession,
    *,
    q: str | None = None,
    status: str | None = None,
    plan_id: int | None = None,
    category: str | None = None,
    expiring_within_days: int | None = None,
    expired: bool | None = None,
    over_devices: bool | None = None,
    sort: str = "username",
    desc: bool = False,
    limit: int = 50,
    offset: int = 0,
    now: int,
) -> Page[UserRow]:
    """A filtered, sorted page of users plus the total count: two queries, whatever the size.

    System users are never listed; deleted users only with ``status='deleted'`` (``status=None``
    means active and disabled together). Filters combine with AND:

    * ``q``: case-insensitive substring of user name, display name, e-mail or notes (``%``,
      ``_`` and ``\\`` are literal);
    * ``status``, ``plan_id``, ``category`` (exact, case-insensitive);
    * ``expiring_within_days=N``: expiry in the future but before the end of the Moscow day
      ``today + N`` (0 = today only);
    * ``expired=True``: ``expires_at <= now``; ``False``: no expiry or still in the future;
    * ``over_devices`` is **accepted and ignored** until device statistics exist (M2).

    ``sort`` is one of :data:`SORT_KEYS`; ties (and the default) end in ``id`` in the same
    direction, so paging through a list that is not modified meanwhile is stable and complete. No
    expiry and no device limit sort as "infinity" (last when ascending). ``limit`` is 1..
    :data:`MAX_PAGE_LIMIT`, ``offset`` >= 0; ``now`` drives ``days_left`` and the date filters.
    """
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= MAX_PAGE_LIMIT:
        raise ValidationError(f"Размер страницы: от 1 до {MAX_PAGE_LIMIT}", "limit")
    if not is_row_id(offset) or offset < 0:
        raise ValidationError("Смещение: неотрицательное целое число", "offset")
    if status is not None and status not in tuple(member.value for member in UserStatus):
        raise ValidationError("Неизвестный статус", "status")
    if expiring_within_days is not None and (
        isinstance(expiring_within_days, bool)
        or not isinstance(expiring_within_days, int)
        or not 0 <= expiring_within_days <= _MAX_FILTER_DAYS
    ):
        raise ValidationError(
            "Окно «истекает через» должно быть от 0 до 3650 дней", "expiring_within_days"
        )
    if q is not None and not isinstance(q, str):
        raise ValidationError("Поисковый запрос должен быть строкой", "q")
    if category is not None and not isinstance(category, str):
        raise ValidationError("Категория должна быть строкой", "category")
    primary = _sort_expression(sort)  # validates ``sort`` before any query

    conditions: list[ColumnElement[bool]] = [User.is_system.is_(False)]
    if status is None:
        conditions.append(User.status != UserStatus.DELETED.value)
    else:
        conditions.append(User.status == status)
    if plan_id is not None:
        conditions.append(User.plan_id == plan_id if is_row_id(plan_id) else false())
    if category is not None:
        conditions.append(_fold_sql(User.category) == (_fold(category.strip()) or ""))
    if expired is True:
        conditions.append(and_(User.expires_at.is_not(None), User.expires_at <= now))
    elif expired is False:
        conditions.append(or_(User.expires_at.is_(None), User.expires_at > now))
    if expiring_within_days is not None:
        end = _window_end(now, expiring_within_days)
        conditions.append(and_(User.expires_at > now, User.expires_at < end))
    needle = q.strip() if q is not None else ""
    if len(needle) > _MAX_QUERY_LEN:
        raise ValidationError("Поисковый запрос слишком длинный", "q")
    if needle:
        pattern = _like_contains(needle)
        conditions.append(
            or_(
                *(
                    _fold_sql(func.coalesce(column, "")).like(pattern, escape="\\")
                    for column in (User.username, User.display_name, User.email, User.notes)
                )
            )
        )
    # over_devices: accepted for the API; device statistics arrive with M2.
    del over_devices

    await _install_sql_functions(session)
    ordering = (primary.desc(), User.id.desc()) if desc else (primary.asc(), User.id.asc())
    page_stmt = _row_select().where(*conditions).order_by(*ordering).limit(limit).offset(offset)
    count_stmt = (
        select(func.count())
        .select_from(User)
        .outerjoin(Plan, Plan.id == User.plan_id)
        .where(*conditions)
    )
    rows = (await session.execute(page_stmt)).all()
    total = (await session.execute(count_stmt)).scalar_one()
    return Page(
        items=[_row_of(row, now) for row in rows], total=int(total), limit=limit, offset=offset
    )


async def list_categories(session: AsyncSession) -> list[str]:
    """Distinct non-empty categories of live (not deleted, not system) users, sorted."""
    stmt = select(User.category).where(
        User.category.is_not(None),
        User.status != UserStatus.DELETED.value,
        User.is_system.is_(False),
    )
    names = {name for (name,) in (await session.execute(stmt)).all() if name}
    return sorted(names, key=str.casefold)


async def counts_summary(session: AsyncSession, now: int) -> dict[str, int]:
    """Headline numbers for the dashboard (one query; system and deleted users excluded).

    * ``total``: all live users = ``active + disabled + expired``;
    * ``active``: status ``active`` and not expired;
    * ``disabled``: status ``disabled``;
    * ``expired``: status ``active`` but ``expires_at <= now`` (access is cut or about to be);
    * ``expiring_7d``: a subset of ``active`` that expires within the next 7 Moscow days
      (same window as ``list_users(expiring_within_days=7, status='active')``);
    * ``no_expiry``: live users (active or disabled) without an expiry date.
    """
    horizon = _window_end(now, 7)
    is_active = User.status == UserStatus.ACTIVE.value
    expired_cond = and_(is_active, User.expires_at.is_not(None), User.expires_at <= now)
    active_cond = and_(is_active, or_(User.expires_at.is_(None), User.expires_at > now))
    expiring_cond = and_(active_cond, User.expires_at.is_not(None), User.expires_at < horizon)

    def count_where(condition: ColumnElement[bool]) -> ColumnElement[int]:
        return cast("ColumnElement[int]", func.coalesce(func.sum(case((condition, 1), else_=0)), 0))

    row = (
        await session.execute(
            select(
                func.count(),
                count_where(active_cond),
                count_where(User.status == UserStatus.DISABLED.value),
                count_where(expired_cond),
                count_where(expiring_cond),
                count_where(User.expires_at.is_(None)),
            ).where(User.is_system.is_(False), User.status != UserStatus.DELETED.value)
        )
    ).one()
    total, active, disabled, expired, expiring, no_expiry = (int(value) for value in row)
    return {
        "total": total,
        "active": active,
        "disabled": disabled,
        "expired": expired,
        "expiring_7d": expiring,
        "no_expiry": no_expiry,
    }
