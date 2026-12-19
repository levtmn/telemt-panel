"""The hidden system user ``_probe`` (design 7.2, 5.5).

``_probe`` is the account the probe VPS uses to check an entry point end to end. In the panel it is
an ordinary ``users`` row with ``is_system = 1``, no plan, no expiry and a random 32-hex secret, so
the reconciler gives it a ``node_user_state`` row per node and creates it on every managed node
(``desired()`` applies ``SYSTEM_LIMITS``: 16 connections, 2 IPs). Everything else hides it:

* user lists, counts and search filter ``is_system`` (``domain/users.py``);
* billing, renewal and the stats screens refuse system users;
* the device tracker and the traffic ledger skip them (``tick_writer``).

This module only creates it (:func:`ensure_probe_user`) and rotates its secret
(:func:`rotate_probe_secret`). Both bump ``users.rev`` through the same rule as every other
desired-state change and write an audit row that carries fingerprints only, never a secret. The
caller owns the transaction and commits.

Where the design is silent (safe side): a row named ``_probe`` that is *not* a system user (a
hand-edited database) is a :class:`~mtpanel.domain.errors.Conflict`; nothing is guessed. A system
user that was disabled or given an expiry is repaired, because a probe user that does not pass
``desired()`` as enabled would make every probe fail for a reason nobody can see.
"""

from __future__ import annotations

import secrets
from typing import Any, Final

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from mtpanel.crypto import secret_fingerprint
from mtpanel.db.enums import UserStatus
from mtpanel.db.models import User
from mtpanel.domain import audit
from mtpanel.domain.errors import Conflict, NotFound, ValidationError, now_ts
from mtpanel.domain.nodes import ensure_node_user_states
from mtpanel.links import SECRET_RE
from mtpanel.timeutil import Clock

__all__ = ["PROBE_DISPLAY_NAME", "PROBE_USERNAME", "ensure_probe_user", "rotate_probe_secret"]

#: The reserved name of the system user (``users.RESERVED_USERNAMES``, ``classify``).
PROBE_USERNAME: Final = "_probe"
PROBE_DISPLAY_NAME: Final = "Проверка доступности (служебный)"


async def _find(session: AsyncSession) -> User | None:
    stmt = (
        select(User)
        .where(User.username == PROBE_USERNAME)
        .execution_options(populate_existing=True)
    )
    return (await session.execute(stmt)).scalar_one_or_none()


def _new_secret() -> str:
    return secrets.token_hex(16)


async def ensure_probe_user(
    session: AsyncSession, *, actor: str, clock: Clock | None = None
) -> User:
    """Return the ``_probe`` system user, creating it (and its sync rows) when it is missing.

    Idempotent: a second call changes nothing and writes no audit row. The sync rows
    (``applied_rev = 0``) are created for every live node, so the user is dirty on each of them;
    whether anything is *sent* is the reconciler's decision (only managed nodes). A repaired user
    (status not ``active``, an expiry, a missing flag) gets ``rev + 1``.
    """
    now = now_ts(clock)
    user = await _find(session)
    if user is None:
        user = User(
            username=PROBE_USERNAME,
            display_name=PROBE_DISPLAY_NAME,
            is_system=True,
            status=UserStatus.ACTIVE.value,
            plan_id=None,
            secret=_new_secret(),
            expires_at=None,
            expiry_nonstandard=False,
            rev=1,
            notify_email=False,
            notify_telegram=False,
            created_at=now,
            updated_at=now,
        )
        session.add(user)
        await session.flush()
        await ensure_node_user_states(session, user_ids=[user.id])
        await audit.record(
            session,
            actor=actor,
            action="user.probe_create",
            entity_type="user",
            entity_id=user.id,
            summary="Создан служебный пользователь _probe",
            diff={"username": PROBE_USERNAME, "secret_fp": secret_fingerprint(user.secret)},
            now=now,
        )
        return user
    if not user.is_system:
        raise Conflict("Имя _probe занято обычным пользователем", "username")
    repairs: dict[str, Any] = {}
    if user.status != UserStatus.ACTIVE.value:
        repairs["status"] = {"from": user.status, "to": UserStatus.ACTIVE.value}
        user.status = UserStatus.ACTIVE.value
        user.disabled_reason = None
    if user.expires_at is not None:
        repairs["expires_at"] = {"from": user.expires_at, "to": None}
        user.expires_at = None
    if repairs:
        user.rev += 1
        user.updated_at = now
        await ensure_node_user_states(session, user_ids=[user.id])
        await audit.record(
            session,
            actor=actor,
            action="user.probe_repair",
            entity_type="user",
            entity_id=user.id,
            summary="Служебный пользователь _probe приведён в порядок",
            diff=repairs,
            now=now,
        )
    return user


async def rotate_probe_secret(
    session: AsyncSession,
    *,
    actor: str,
    clock: Clock | None = None,
    secret: str | None = None,
) -> User:
    """Give ``_probe`` a new random secret (or the 32-hex ``secret``) and bump its revision.

    The audit row holds the old and the new *fingerprint* only. Raises
    :class:`~mtpanel.domain.errors.NotFound` when the user does not exist yet and
    :class:`~mtpanel.domain.errors.ValidationError` for a malformed or unchanged ``secret``.
    The caller commits; the reconciler pushes the secret to every managed node.
    """
    now = now_ts(clock)
    user = await _find(session)
    if user is None or not user.is_system:
        raise NotFound("Служебный пользователь _probe не создан")
    new = _new_secret() if secret is None else secret
    if not isinstance(new, str) or SECRET_RE.match(new) is None:
        raise ValidationError("Секрет должен состоять из 32 шестнадцатеричных символов", "secret")
    new = new.lower()
    if new == user.secret:
        raise ValidationError("Новый секрет совпадает со старым", "secret")
    old_fp = secret_fingerprint(user.secret)
    user.secret = new
    user.secret_rotated_at = now
    user.rev += 1
    user.updated_at = now
    await audit.record(
        session,
        actor=actor,
        action="user.probe_rotate",
        entity_type="user",
        entity_id=user.id,
        summary="Секрет служебного пользователя _probe заменён",
        diff={"secret_fp": {"from": old_fp, "to": secret_fingerprint(new)}, "rev": user.rev},
        now=now,
    )
    return user
