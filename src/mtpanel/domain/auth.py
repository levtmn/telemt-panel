"""Administrator authentication: passwords, login limiter, sessions (design 11.2 - 11.4).

Everything here takes the caller's ``AsyncSession`` and never commits (the caller owns
``write_tx``); every mutation writes an audit row (``domain.audit.record``). Time is always
passed in (``now``, UTC epoch seconds from the injected ``Clock``).

Passwords
---------
Argon2id (``t=3, m=64 MiB, p=2``) runs in a worker thread (``asyncio.to_thread``) under a
one-slot semaphore, so at most one 64 MiB hash is in flight and the event loop never blocks. An
unknown or locked account still burns one dummy verification, so response time does not reveal
whether a user name exists. ``PASSWORD_HASHER`` is a module attribute only so tests can swap in a
cheap hasher; ``verify`` reads the parameters from the stored hash and ``needs_rehash`` lets the
login flow upgrade old hashes. Hashing/verification must not run inside ``write_tx`` (the write lock
would be held for the whole computation); ``create_admin`` / ``change_password`` are the two
exceptions (rare, operator-driven).

Login flow (the web layer calls these in separate short transactions around the slow verify)::

    gate = await begin_login(...)            # write_tx 1: IP block? lock? tentative failed row
    ok = await verify_password(gate.password_hash, password)       # no transaction held
    outcome = await finish_login(..., verified=ok)                 # write_tx 2: flip row, session

The attempt row is written *before* the password is checked, as a failure. Concurrent requests
therefore see each other's in-flight attempts and the "6th attempt is refused" rule cannot be
raced; if the process dies in between, the attempt stays counted as a failure (fail closed).

Limiter rules (``SessionPolicy``, design 11.3):

* IP: ``ip_fail_limit`` failures within ``ip_fail_window_s`` block the IP for ``ip_block_s`` counted
  from the failure that triggered the block; failures during the block do not extend it and the
  counter restarts when it ends, so one more typo after the block is *not* an instant re-block.
  A successful login from the IP also restarts its counter. Refused attempts are not recorded as
  failures (nothing was checked). The first refusal of a block is audited (``auth.login_blocked``);
  the following ones are not, because the audit log is never purged and a client can repeat a
  refused request up to the ``/login`` rate limit (30 a minute, about 43,000 rows a day).
  History older than
  ``2 * (window + block)`` is ignored (documented approximation of the replay in
  :func:`compute_ip_block`).
* Account: ``account_fail_limit`` failures within ``account_fail_window_s`` set
  ``admins.locked_until = now + account_block_s`` and write ``auth.lockout``. Failures before the
  end of an earlier lock do not count again. A locked account behaves exactly like a wrong password
  towards the client (identical message, a dummy verification), so locking is no oracle for user
  names; the audit trail says what really happened.
* A mistyped password in the user-name field must never be persisted. The name of an attempt is
  stored in ``login_attempts`` / audit only if it is the name of an existing administrator, or if
  it looks like a name (:data:`USERNAME_RE`) *and* is shorter than the minimum password length
  (every real password is at least that long, so such a string cannot be one). Everything else is
  stored as NULL. Without the length rule a lowercase-only password would match the name pattern.

Sessions: 32 random bytes (urlsafe) in the cookie, ``sha256`` hex in ``admin_sessions.id_hash``;
a per-session CSRF token; absolute expiry ``expires_at``; idle expiry from ``last_seen_at``
(refreshed at most once per :data:`SESSION_TOUCH_INTERVAL_S`: the stored value can lag the last
request by up to that interval, so a session ends up to that interval *earlier* than
``idle_timeout_s`` after its last request, never later); bound to the client IP.

Housekeeping: :func:`purge_stale` deletes unusable sessions and old ``login_attempts`` (design 6.7);
the worker's nightly retention job calls it.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import re
import secrets
import unicodedata
from collections import deque
from collections.abc import Sequence
from dataclasses import dataclass
from enum import StrEnum
from typing import Any, Final, Literal, cast

from argon2 import PasswordHasher, Type
from argon2.exceptions import InvalidHashError, VerificationError
from sqlalchemy import CursorResult, delete, func, or_, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from mtpanel.config import SessionPolicy
from mtpanel.db.models.admin import Admin, AdminSession, AuditLog, LoginAttempt
from mtpanel.domain import audit
from mtpanel.i18n.ru import plural_ru

__all__ = [
    "ARGON2_MEMORY_KIB",
    "ARGON2_PARALLELISM",
    "ARGON2_TIME_COST",
    "DEFAULT_MIN_PASSWORD_LEN",
    "LOGIN_ATTEMPT_RETENTION_S",
    "MAX_PASSWORD_LEN",
    "PASSWORD_HASHER",
    "SESSION_PURGE_GRACE_S",
    "SESSION_TOUCH_INTERVAL_S",
    "USERNAME_RE",
    "AdminExistsError",
    "AdminNotFoundError",
    "AdminSummary",
    "AuthError",
    "LoginGate",
    "LoginOutcome",
    "NewSession",
    "PasswordPolicyError",
    "PurgeResult",
    "SessionRecord",
    "SessionState",
    "UnlockResult",
    "UsernameError",
    "begin_login",
    "change_password",
    "compute_ip_block",
    "constant_time_equals",
    "count_active_sessions",
    "create_admin",
    "create_session",
    "find_session",
    "finish_login",
    "get_admin_by_username",
    "hash_password",
    "hash_session_token",
    "ip_blocked_until",
    "is_plausible_token",
    "judge_session",
    "list_admins",
    "logout",
    "logout_everywhere",
    "make_password_hasher",
    "needs_rehash",
    "normalize_username",
    "purge_stale",
    "replace_password_hash",
    "revoke_all_sessions",
    "revoke_for_ip_mismatch",
    "revoke_session",
    "touch_session",
    "unlock",
    "validate_new_password",
    "validate_username",
    "verify_password",
    "warm_up",
]

ARGON2_TIME_COST: Final = 3
ARGON2_MEMORY_KIB: Final = 64 * 1024  # 64 MiB
ARGON2_PARALLELISM: Final = 2

DEFAULT_MIN_PASSWORD_LEN: Final = 12
MAX_PASSWORD_LEN: Final = 1024

SESSION_TOUCH_INTERVAL_S: Final = 60
_SESSION_TOKEN_BYTES: Final = 32
_SESSION_TOKEN_RE: Final = re.compile(r"[A-Za-z0-9_-]{43}")

#: Design 6.7: ``login_attempts`` older than 90 days are deleted by the nightly retention job.
LOGIN_ATTEMPT_RETENTION_S: Final = 90 * 24 * 3600
#: Unusable (revoked / expired) session rows are kept this long after they became unusable.
SESSION_PURGE_GRACE_S: Final = 24 * 3600

#: Admin user names: lowercase letters, digits, ``._-``; 1 to 32 characters (after normalisation).
USERNAME_RE: Final = re.compile(r"[a-z0-9][a-z0-9._-]{0,31}")

_ANON: Final = "anon"
_HISTORY_FACTOR: Final = 2


# ---------------------------------------------------------------------------
# Errors
# ---------------------------------------------------------------------------


class AuthError(Exception):
    """Base class: ``str(exc)`` is English (CLI, logs), ``message_ru`` is shown in the UI."""

    def __init__(self, message: str, message_ru: str) -> None:
        super().__init__(message)
        self.message_ru = message_ru


class UsernameError(AuthError):
    """The user name is empty or has characters outside :data:`USERNAME_RE`."""


class PasswordPolicyError(AuthError):
    """The new password violates the policy (length, whitespace-only, ...)."""


class AdminExistsError(AuthError):
    """An administrator with this user name already exists."""


class AdminNotFoundError(AuthError):
    """No administrator with this id / user name."""


# ---------------------------------------------------------------------------
# Passwords
# ---------------------------------------------------------------------------


def make_password_hasher() -> PasswordHasher:
    """The production hasher: Argon2id, ``t=3``, ``m=64 MiB``, ``p=2`` (design 11.3)."""
    return PasswordHasher(
        time_cost=ARGON2_TIME_COST,
        memory_cost=ARGON2_MEMORY_KIB,
        parallelism=ARGON2_PARALLELISM,
        hash_len=32,
        salt_len=16,
        type=Type.ID,
    )


#: Replaced by tests with a cheap hasher; production code never reassigns it.
PASSWORD_HASHER: PasswordHasher = make_password_hasher()

# The semaphore belongs to the running event loop: asyncio primitives are loop-bound, and the
# test-suite (and ``uvicorn --reload``) creates several loops in one process. Production has exactly
# one loop, so this is a module-level one-slot semaphore in practice.
_argon_slot: tuple[asyncio.AbstractEventLoop, asyncio.Semaphore] | None = None
_dummy: tuple[PasswordHasher, str] | None = None


def _argon_semaphore() -> asyncio.Semaphore:
    global _argon_slot
    loop = asyncio.get_running_loop()
    if _argon_slot is None or _argon_slot[0] is not loop:
        _argon_slot = (loop, asyncio.Semaphore(1))
    return _argon_slot[1]


async def _dummy_hash(hasher: PasswordHasher) -> str:
    """A hash made with the same parameters as real ones (caller holds the semaphore)."""
    global _dummy
    if _dummy is None or _dummy[0] is not hasher:
        _dummy = (hasher, await asyncio.to_thread(hasher.hash, secrets.token_urlsafe(24)))
    return _dummy[1]


async def warm_up() -> None:
    """Prepare the dummy hash so the first unknown-user login is not measurably slower."""
    async with _argon_semaphore():
        await _dummy_hash(PASSWORD_HASHER)


async def hash_password(password: str) -> str:
    """Argon2id hash of ``password`` (worker thread, one at a time)."""
    hasher = PASSWORD_HASHER
    async with _argon_semaphore():
        return await asyncio.to_thread(hasher.hash, password)


async def verify_password(stored_hash: str | None, password: str) -> bool:
    """Constant-effort password check.

    ``stored_hash=None`` (unknown or locked account) verifies against a dummy hash and returns
    ``False``, so both paths cost the same. Any malformed hash or password counts as a mismatch.
    """
    hasher = PASSWORD_HASHER
    async with _argon_semaphore():
        target = stored_hash if stored_hash else await _dummy_hash(hasher)
        try:
            await asyncio.to_thread(hasher.verify, target, password)
        except (VerificationError, InvalidHashError, UnicodeError):
            return False
    return stored_hash is not None


def needs_rehash(stored_hash: str) -> bool:
    """True if ``stored_hash`` was made with weaker parameters than the current hasher."""
    try:
        return PASSWORD_HASHER.check_needs_rehash(stored_hash)
    except InvalidHashError:
        return False


def normalize_username(raw: str) -> str:
    """NFKC, strip, casefold: ``' Admin '`` and ``'ＡＤＭＩＮ'`` both become ``'admin'``."""
    return unicodedata.normalize("NFKC", raw).strip().casefold()


def validate_username(raw: str) -> str:
    """Normalised user name, or :class:`UsernameError`."""
    name = normalize_username(raw)
    if USERNAME_RE.fullmatch(name) is None:
        raise UsernameError(
            f"invalid administrator name {name[:40]!r}: use 1-32 of a-z 0-9 . _ -",
            "Имя администратора: 1-32 символа из a-z, 0-9, точки, дефиса и подчёркивания.",
        )
    return name


def validate_new_password(
    password: str, *, min_len: int = DEFAULT_MIN_PASSWORD_LEN, username: str | None = None
) -> None:
    """Enforce the password policy (design 11.3: minimum length 12) or raise PasswordPolicyError."""
    if len(password) < min_len or not password.strip():
        raise PasswordPolicyError(
            f"password must have at least {min_len} characters",
            f"Пароль должен быть не короче {min_len} "
            f"{plural_ru(min_len, 'символ', 'символа', 'символов')}.",
        )
    if len(password) > MAX_PASSWORD_LEN or "\x00" in password:
        raise PasswordPolicyError(
            f"password is longer than {MAX_PASSWORD_LEN} characters or contains NUL",
            f"Пароль не должен быть длиннее {MAX_PASSWORD_LEN} символов или содержать NUL.",
        )
    if username is not None and normalize_username(password) == username:
        raise PasswordPolicyError(
            "password must differ from the user name",
            "Пароль не должен совпадать с именем пользователя.",
        )


def constant_time_equals(left: str, right: str) -> bool:
    """``hmac.compare_digest`` on UTF-8 bytes (tolerates non-ASCII input, never raises)."""
    return hmac.compare_digest(left.encode("utf-8", "replace"), right.encode("utf-8", "replace"))


# ---------------------------------------------------------------------------
# Administrators
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class AdminSummary:
    """Row of ``mtpanel admin list``."""

    id: int
    username: str
    last_login_at: int | None
    last_login_ip: str | None
    locked_until: int | None
    active_sessions: int


async def get_admin_by_username(session: AsyncSession, username: str) -> Admin | None:
    """Admin by (normalised) user name, or ``None``."""
    name = normalize_username(username)
    return (await session.execute(select(Admin).where(Admin.username == name))).scalar_one_or_none()


async def create_admin(
    session: AsyncSession,
    *,
    username: str,
    password: str,
    actor: str,
    now: int,
    min_password_len: int = DEFAULT_MIN_PASSWORD_LEN,
    ip: str | None = None,
    request_id: str | None = None,
) -> Admin:
    """Create an administrator (policy enforced; hashing happens inside the caller's tx)."""
    name = validate_username(username)
    validate_new_password(password, min_len=min_password_len, username=name)
    if await get_admin_by_username(session, name) is not None:
        raise AdminExistsError(
            f"administrator {name!r} already exists", f"Администратор «{name}» уже существует."
        )
    admin = Admin(
        username=name,
        password_hash=await hash_password(password),
        password_changed_at=now,
        created_at=now,
    )
    session.add(admin)
    await session.flush()
    await audit.record(
        session,
        actor=actor,
        action="admin.create",
        entity_type="admin",
        entity_id=admin.id,
        summary=f"Создан администратор «{name}»",
        diff={"username": name},
        ip=ip,
        request_id=request_id,
        now=now,
    )
    return admin


async def change_password(
    session: AsyncSession,
    *,
    admin_id: int,
    new_password: str,
    actor: str,
    now: int,
    min_password_len: int = DEFAULT_MIN_PASSWORD_LEN,
    keep_session: str | None = None,
    ip: str | None = None,
    request_id: str | None = None,
) -> int:
    """Set a new password and revoke every session except ``keep_session`` (an ``id_hash``).

    Returns the number of revoked sessions. ``keep_session=None`` (CLI, reset by the operator)
    revokes all of them.
    """
    admin = await session.get(Admin, admin_id)
    if admin is None:
        raise AdminNotFoundError(f"no administrator {admin_id}", "Администратор не найден.")
    validate_new_password(new_password, min_len=min_password_len, username=admin.username)
    admin.password_hash = await hash_password(new_password)
    admin.password_changed_at = now
    revoked = await revoke_all_sessions(session, admin_id, now, except_id_hash=keep_session)
    await audit.record(
        session,
        actor=actor,
        action="auth.password_changed",
        entity_type="admin",
        entity_id=admin_id,
        summary=f"Пароль администратора «{admin.username}» изменён; отозвано сессий: {revoked}",
        diff={"revoked_sessions": revoked},
        ip=ip,
        request_id=request_id,
        now=now,
    )
    return revoked


async def replace_password_hash(
    session: AsyncSession, *, admin_id: int, expected_hash: str, new_hash: str
) -> bool:
    """Compare-and-set the stored hash (rehash after login); no audit: the password is unchanged."""
    result = await session.execute(
        update(Admin)
        .where(Admin.id == admin_id, Admin.password_hash == expected_hash)
        .values(password_hash=new_hash)
    )
    return cast("CursorResult[Any]", result).rowcount == 1


async def list_admins(
    session: AsyncSession, *, now: int, policy: SessionPolicy
) -> list[AdminSummary]:
    """All administrators with their number of live sessions."""
    admins = (await session.execute(select(Admin).order_by(Admin.id))).scalars().all()
    return [
        AdminSummary(
            id=a.id,
            username=a.username,
            last_login_at=a.last_login_at,
            last_login_ip=a.last_login_ip,
            locked_until=a.locked_until,
            active_sessions=await count_active_sessions(session, a.id, now=now, policy=policy),
        )
        for a in admins
    ]


# ---------------------------------------------------------------------------
# Login limiter
# ---------------------------------------------------------------------------


def compute_ip_block(
    attempts: Sequence[tuple[int, bool]],
    *,
    now: int,
    limit: int,
    window_s: int,
    block_s: int,
) -> int | None:
    """Replay ``attempts`` (``(at, success)`` ascending) and return the end of an active IP block.

    A failure that makes ``limit`` failures within ``window_s`` blocks the IP until
    ``at + block_s``; the streak is then cleared. Attempts that fall inside a block are ignored
    (they neither extend the block nor count afterwards). A success clears the streak. Returns the
    block end if it is still in the future, else ``None``.
    """
    streak: deque[int] = deque()
    blocked_until = 0
    for at, success in attempts:
        if at < blocked_until:
            continue
        if success:
            streak.clear()
            continue
        streak.append(at)
        while streak and streak[0] < at - window_s:
            streak.popleft()
        if len(streak) >= limit:
            blocked_until = at + block_s
            streak.clear()
    return blocked_until if blocked_until > now else None


async def ip_blocked_until(
    session: AsyncSession, *, ip: str, now: int, policy: SessionPolicy
) -> int | None:
    """End of the block on ``ip`` if it is blocked at ``now`` (see the module docstring)."""
    horizon = _HISTORY_FACTOR * (policy.ip_fail_window_s + policy.ip_block_s)
    rows = (
        await session.execute(
            select(LoginAttempt.at, LoginAttempt.success)
            .where(LoginAttempt.ip == ip, LoginAttempt.at > now - horizon)
            .order_by(LoginAttempt.at, LoginAttempt.id)
        )
    ).all()
    return compute_ip_block(
        [(int(r[0]), bool(r[1])) for r in rows],
        now=now,
        limit=policy.ip_fail_limit,
        window_s=policy.ip_fail_window_s,
        block_s=policy.ip_block_s,
    )


@dataclass(frozen=True, slots=True)
class LoginGate:
    """Result of :func:`begin_login`.

    ``allowed=False``: the IP is blocked, nothing was checked or recorded as an attempt;
    ``retry_after`` is the remaining block in seconds. Otherwise ``password_hash`` is the hash to
    verify, or ``None`` (unknown/locked account: verify a dummy).
    """

    allowed: bool
    retry_after: int = 0
    attempt_id: int | None = None
    username: str | None = None
    admin_id: int | None = None
    password_hash: str | None = None


@dataclass(frozen=True, slots=True)
class LoginOutcome:
    """Result of :func:`finish_login`; ``session_token`` is the *plain* cookie value (one time)."""

    success: bool
    admin_id: int | None = None
    username: str | None = None
    session_token: str | None = None
    csrf_token: str | None = None
    locked_out: bool = False


Purpose = Literal["login", "reauth"]


def _is_locked(admin: Admin | None, now: int) -> bool:
    return admin is not None and admin.locked_until is not None and admin.locked_until > now


async def _block_already_audited(session: AsyncSession, *, ip: str, since: int) -> bool:
    """True if ``auth.login_blocked`` was already written for ``ip`` since the block began."""
    stmt = select(func.count()).where(
        AuditLog.action == "auth.login_blocked", AuditLog.ip == ip, AuditLog.at >= since
    )
    return int((await session.execute(stmt)).scalar_one()) > 0


async def begin_login(
    session: AsyncSession,
    *,
    username: str,
    ip: str,
    now: int,
    policy: SessionPolicy,
    purpose: Purpose = "login",
    request_id: str | None = None,
) -> LoginGate:
    """First transaction of a login (or of a re-authentication for a password change).

    Refuses (``allowed=False``) while the IP is blocked and audits the first refusal of the block
    as ``auth.login_blocked`` (later refusals of the same block only cost a read). Otherwise
    records a tentative *failed* attempt and returns what the caller must verify.
    """
    blocked_until = await ip_blocked_until(session, ip=ip, now=now, policy=policy)
    if blocked_until is not None:
        if not await _block_already_audited(
            session, ip=ip, since=blocked_until - policy.ip_block_s
        ):
            await audit.record(
                session,
                actor=_ANON,
                action="auth.login_blocked",
                summary=f"Вход отклонён: IP {ip} заблокирован после неудачных попыток",
                diff={"retry_after_s": blocked_until - now, "purpose": purpose},
                ip=ip,
                request_id=request_id,
                now=now,
            )
        return LoginGate(allowed=False, retry_after=blocked_until - now)

    name = normalize_username(username)
    looks_like_name = USERNAME_RE.fullmatch(name) is not None
    admin = await get_admin_by_username(session, name) if looks_like_name else None
    # ``len(username)`` is the raw length (padding spaces count): a password is never shorter.
    withheld = admin is None and (not looks_like_name or len(username) >= policy.min_password_len)
    recorded = None if withheld else name
    attempt = LoginAttempt(at=now, ip=ip, username=recorded, success=False)
    session.add(attempt)
    await session.flush()
    usable = admin is not None and not _is_locked(admin, now)
    return LoginGate(
        allowed=True,
        attempt_id=attempt.id,
        username=recorded,
        admin_id=admin.id if admin is not None else None,
        password_hash=admin.password_hash if admin is not None and usable else None,
    )


async def _account_failures(
    session: AsyncSession, admin: Admin, now: int, policy: SessionPolicy
) -> int:
    # Inclusive like the IP rule: a failure exactly ``window`` seconds old still counts. Failures
    # made before the end of an earlier lock are spent (``locked_until``), whatever the window.
    lower = max(now - policy.account_fail_window_s, admin.locked_until or 0)
    stmt = select(func.count()).where(
        LoginAttempt.username == admin.username,
        LoginAttempt.success.is_(False),
        LoginAttempt.at >= lower,
    )
    return int((await session.execute(stmt)).scalar_one())


async def finish_login(
    session: AsyncSession,
    gate: LoginGate,
    *,
    verified: bool,
    ip: str,
    user_agent: str | None,
    now: int,
    policy: SessionPolicy,
    purpose: Purpose = "login",
    request_id: str | None = None,
) -> LoginOutcome:
    """Second transaction: settle the attempt row, audit it, lock the account, open the session.

    ``verified`` is the result of :func:`verify_password` for ``gate.password_hash``. For
    ``purpose="reauth"`` no session is created and ``last_login_*`` is untouched.
    """
    if not gate.allowed or gate.attempt_id is None:
        raise ValueError("finish_login() needs the gate of an allowed attempt")
    admin = await session.get(Admin, gate.admin_id) if gate.admin_id is not None else None
    prefix = "auth.login" if purpose == "login" else "auth.reauth"

    if verified and admin is not None and not _is_locked(admin, now):
        await session.execute(
            update(LoginAttempt).where(LoginAttempt.id == gate.attempt_id).values(success=True)
        )
        if purpose == "login":
            admin.last_login_at = now
            admin.last_login_ip = ip
            new = await create_session(
                session, admin_id=admin.id, ip=ip, user_agent=user_agent, now=now, policy=policy
            )
            await audit.record(
                session,
                actor=f"admin:{admin.id}",
                action="auth.login",
                entity_type="admin",
                entity_id=admin.id,
                summary=f"Вход выполнен: «{admin.username}»",
                ip=ip,
                request_id=request_id,
                now=now,
            )
            return LoginOutcome(
                success=True,
                admin_id=admin.id,
                username=admin.username,
                session_token=new.token,
                csrf_token=new.csrf_token,
            )
        await audit.record(
            session,
            actor=f"admin:{admin.id}",
            action="auth.reauth",
            entity_type="admin",
            entity_id=admin.id,
            summary="Текущий пароль подтверждён",
            ip=ip,
            request_id=request_id,
            now=now,
        )
        return LoginOutcome(success=True, admin_id=admin.id, username=admin.username)

    locked = _is_locked(admin, now)
    shown = gate.username if gate.username else "(имя не сохранено)"
    reason = "учётная запись заблокирована" if locked else "неверное имя или пароль"
    await audit.record(
        session,
        actor=_ANON,
        action=f"{prefix}_failed",
        entity_type="admin" if admin is not None else None,
        entity_id=admin.id if admin is not None else None,
        summary=f"Неудачный вход ({shown}): {reason}",
        ip=ip,
        request_id=request_id,
        now=now,
    )
    locked_out = False
    if admin is not None and not locked:
        failures = await _account_failures(session, admin, now, policy)
        if failures >= policy.account_fail_limit:
            admin.locked_until = now + policy.account_block_s
            locked_out = True
            await audit.record(
                session,
                actor=_ANON,
                action="auth.lockout",
                entity_type="admin",
                entity_id=admin.id,
                summary=(
                    f"Учётная запись «{admin.username}» заблокирована на "
                    f"{policy.account_block_s // 60} мин: {failures} неудачных попыток"
                ),
                diff={"failures": failures, "locked_until": admin.locked_until},
                ip=ip,
                request_id=request_id,
                now=now,
            )
    return LoginOutcome(success=False, locked_out=locked_out)


@dataclass(frozen=True, slots=True)
class UnlockResult:
    accounts: int
    attempts: int


async def unlock(
    session: AsyncSession,
    *,
    actor: str,
    now: int,
    username: str | None = None,
    ip: str | None = None,
    request_id: str | None = None,
) -> UnlockResult:
    """Clear account locks and/or IP blocks (``mtpanel admin unlock``).

    No arguments: every lock and every block. ``username``: that account's lock and its recorded
    failures. ``ip``: that IP's recorded failures. Failed attempt rows are deleted because the
    limiter derives its state from them (a lock cleared while 20 failures still sit in the window
    would be re-armed by the next typo); the audit log keeps the history. Successful attempts stay.
    """
    accounts = 0
    attempts_deleted = 0
    everything = username is None and ip is None
    if username is not None or everything:
        name = normalize_username(username) if username is not None else None
        stmt = update(Admin).where(Admin.locked_until.is_not(None)).values(locked_until=None)
        if name is not None:
            stmt = stmt.where(Admin.username == name)
        accounts = cast("CursorResult[Any]", await session.execute(stmt)).rowcount
        del_stmt = delete(LoginAttempt).where(LoginAttempt.success.is_(False))
        if name is not None:
            del_stmt = del_stmt.where(LoginAttempt.username == name)
        attempts_deleted += cast("CursorResult[Any]", await session.execute(del_stmt)).rowcount
    if ip is not None:
        ip_stmt = delete(LoginAttempt).where(LoginAttempt.success.is_(False), LoginAttempt.ip == ip)
        attempts_deleted += cast("CursorResult[Any]", await session.execute(ip_stmt)).rowcount
    scope = "все блокировки" if everything else f"имя={username or '-'} ip={ip or '-'}"
    await audit.record(
        session,
        actor=actor,
        action="auth.unlock",
        summary=f"Сняты блокировки входа ({scope}): учётных записей {accounts}, "
        f"записей о неудачах {attempts_deleted}",
        diff={"accounts": accounts, "attempts": attempts_deleted},
        request_id=request_id,
        now=now,
    )
    return UnlockResult(accounts=accounts, attempts=attempts_deleted)


# ---------------------------------------------------------------------------
# Sessions
# ---------------------------------------------------------------------------


class SessionState(StrEnum):
    VALID = "valid"
    UNKNOWN = "unknown"
    REVOKED = "revoked"
    EXPIRED_ABSOLUTE = "expired_absolute"
    EXPIRED_IDLE = "expired_idle"
    IP_MISMATCH = "ip_mismatch"


@dataclass(frozen=True, slots=True)
class SessionRecord:
    """An ``admin_sessions`` row with the owner's user name."""

    id_hash: str
    admin_id: int
    username: str
    csrf_token: str
    ip: str
    created_at: int
    last_seen_at: int
    expires_at: int
    revoked_at: int | None


@dataclass(frozen=True, slots=True)
class NewSession:
    token: str  # the cookie value; never stored
    csrf_token: str
    id_hash: str


def hash_session_token(token: str) -> str:
    """``sha256`` hex of the cookie value: the only form stored in the database."""
    return hashlib.sha256(token.encode("ascii", "replace")).hexdigest()


def is_plausible_token(token: str) -> bool:
    """Cheap shape check before hitting the database (43 urlsafe base64 characters)."""
    return _SESSION_TOKEN_RE.fullmatch(token) is not None


async def create_session(
    session: AsyncSession,
    *,
    admin_id: int,
    ip: str,
    user_agent: str | None,
    now: int,
    policy: SessionPolicy,
) -> NewSession:
    """Open a session with a fresh id and CSRF token (a new id on every login: no fixation)."""
    token = secrets.token_urlsafe(_SESSION_TOKEN_BYTES)
    csrf = secrets.token_urlsafe(_SESSION_TOKEN_BYTES)
    id_hash = hash_session_token(token)
    session.add(
        AdminSession(
            id_hash=id_hash,
            admin_id=admin_id,
            csrf_token=csrf,
            ip=ip,
            user_agent=(user_agent or "")[:300] or None,
            created_at=now,
            last_seen_at=now,
            expires_at=now + policy.absolute_timeout_s,
        )
    )
    await session.flush()
    return NewSession(token=token, csrf_token=csrf, id_hash=id_hash)


async def find_session(session: AsyncSession, token: str) -> SessionRecord | None:
    """The session row for a cookie value (no validity judgement), or ``None``."""
    if not is_plausible_token(token):
        return None
    row = (
        await session.execute(
            select(AdminSession, Admin.username)
            .join(Admin, Admin.id == AdminSession.admin_id)
            .where(AdminSession.id_hash == hash_session_token(token))
        )
    ).first()
    if row is None:
        return None
    s, username = row
    return SessionRecord(
        id_hash=s.id_hash,
        admin_id=s.admin_id,
        username=username,
        csrf_token=s.csrf_token,
        ip=s.ip,
        created_at=s.created_at,
        last_seen_at=s.last_seen_at,
        expires_at=s.expires_at,
        revoked_at=s.revoked_at,
    )


def judge_session(
    record: SessionRecord | None, *, ip: str, now: int, policy: SessionPolicy
) -> SessionState:
    """Pure validity check: revoked, absolute expiry, idle expiry, then IP binding."""
    if record is None:
        return SessionState.UNKNOWN
    if record.revoked_at is not None:
        return SessionState.REVOKED
    if now >= record.expires_at:
        return SessionState.EXPIRED_ABSOLUTE
    if now - record.last_seen_at >= policy.idle_timeout_s:
        return SessionState.EXPIRED_IDLE
    if record.ip != ip:
        return SessionState.IP_MISMATCH
    return SessionState.VALID


async def touch_session(session: AsyncSession, id_hash: str, now: int) -> None:
    """Refresh ``last_seen_at`` (the caller rate-limits this to once per minute)."""
    await session.execute(
        update(AdminSession)
        .where(AdminSession.id_hash == id_hash, AdminSession.revoked_at.is_(None))
        .values(last_seen_at=now)
    )


async def revoke_session(session: AsyncSession, id_hash: str, now: int) -> bool:
    """Revoke one session by ``id_hash``; ``True`` if it was live."""
    result = await session.execute(
        update(AdminSession)
        .where(AdminSession.id_hash == id_hash, AdminSession.revoked_at.is_(None))
        .values(revoked_at=now)
    )
    return cast("CursorResult[Any]", result).rowcount == 1


async def revoke_for_ip_mismatch(
    session: AsyncSession,
    record: SessionRecord,
    *,
    new_ip: str,
    now: int,
    request_id: str | None = None,
) -> None:
    """Revoke a session presented from another IP and audit it (the cookie is burnt)."""
    await revoke_session(session, record.id_hash, now)
    await audit.record(
        session,
        actor=f"admin:{record.admin_id}",
        action="auth.session_ip_mismatch",
        entity_type="admin",
        entity_id=record.admin_id,
        summary=f"Сессия отозвана: запрос с IP {new_ip}, сессия открыта с IP {record.ip}",
        diff={"session_ip": record.ip, "request_ip": new_ip},
        ip=new_ip,
        request_id=request_id,
        now=now,
    )


async def logout(
    session: AsyncSession,
    *,
    admin_id: int,
    username: str,
    id_hash: str,
    now: int,
    ip: str | None = None,
    request_id: str | None = None,
) -> None:
    """Revoke the current session and audit ``auth.logout``."""
    await revoke_session(session, id_hash, now)
    await audit.record(
        session,
        actor=f"admin:{admin_id}",
        action="auth.logout",
        entity_type="admin",
        entity_id=admin_id,
        summary=f"Выход: «{username}»",
        ip=ip,
        request_id=request_id,
        now=now,
    )


async def revoke_all_sessions(
    session: AsyncSession, admin_id: int, now: int, *, except_id_hash: str | None = None
) -> int:
    """Revoke every live session of ``admin_id`` (optionally keeping one); returns the count."""
    stmt = (
        update(AdminSession)
        .where(AdminSession.admin_id == admin_id, AdminSession.revoked_at.is_(None))
        .values(revoked_at=now)
    )
    if except_id_hash is not None:
        stmt = stmt.where(AdminSession.id_hash != except_id_hash)
    return int(cast("CursorResult[Any]", await session.execute(stmt)).rowcount)


async def logout_everywhere(
    session: AsyncSession,
    admin_id: int,
    *,
    actor: str,
    now: int,
    ip: str | None = None,
    request_id: str | None = None,
) -> int:
    """ "Logout everywhere": revoke all sessions of the admin and audit ``auth.logout_all``."""
    revoked = await revoke_all_sessions(session, admin_id, now)
    await audit.record(
        session,
        actor=actor,
        action="auth.logout_all",
        entity_type="admin",
        entity_id=admin_id,
        summary=f"Выход на всех устройствах: отозвано сессий {revoked}",
        diff={"revoked_sessions": revoked},
        ip=ip,
        request_id=request_id,
        now=now,
    )
    return revoked


async def count_active_sessions(
    session: AsyncSession, admin_id: int, *, now: int, policy: SessionPolicy
) -> int:
    """Sessions of ``admin_id`` that are neither revoked nor expired (absolute or idle)."""
    stmt = select(func.count()).where(
        AdminSession.admin_id == admin_id,
        AdminSession.revoked_at.is_(None),
        AdminSession.expires_at > now,
        AdminSession.last_seen_at > now - policy.idle_timeout_s,
    )
    return int((await session.execute(stmt)).scalar_one())


@dataclass(frozen=True, slots=True)
class PurgeResult:
    sessions: int
    attempts: int


async def purge_stale(
    session: AsyncSession,
    *,
    now: int,
    policy: SessionPolicy,
    actor: str = "worker",
    attempts_keep_s: int = LOGIN_ATTEMPT_RETENTION_S,
    sessions_grace_s: int = SESSION_PURGE_GRACE_S,
) -> PurgeResult:
    """Nightly housekeeping for the two tables that only grow (design 6.7).

    * ``login_attempts`` older than ``attempts_keep_s`` (default 90 days; the limiter looks back at
      most ``2 * (window + block)``, about an hour, so nothing it needs is ever removed);
    * ``admin_sessions`` that stopped being usable at least ``sessions_grace_s`` ago: revoked,
      past the absolute expiry, or idle longer than the idle timeout (the very rules of
      :func:`judge_session`). Live sessions are never touched.

    The worker's daily task calls this inside ``write_tx``; it writes one audit row only when
    something was deleted, so a quiet night leaves no trace.
    """
    unusable_before = now - sessions_grace_s
    sessions_deleted = cast(
        "CursorResult[Any]",
        await session.execute(
            delete(AdminSession).where(
                or_(
                    AdminSession.revoked_at <= unusable_before,
                    AdminSession.expires_at <= unusable_before,
                    AdminSession.last_seen_at <= unusable_before - policy.idle_timeout_s,
                )
            )
        ),
    ).rowcount
    attempts_deleted = cast(
        "CursorResult[Any]",
        await session.execute(delete(LoginAttempt).where(LoginAttempt.at < now - attempts_keep_s)),
    ).rowcount
    if sessions_deleted or attempts_deleted:
        await audit.record(
            session,
            actor=actor,
            action="auth.purge",
            summary=(
                f"Очистка журнала входов: сессий {sessions_deleted}, "
                f"записей о попытках входа {attempts_deleted}"
            ),
            diff={"sessions": sessions_deleted, "attempts": attempts_deleted},
            now=now,
        )
    return PurgeResult(sessions=sessions_deleted, attempts=attempts_deleted)
