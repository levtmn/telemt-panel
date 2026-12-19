# ruff: noqa: PT018  (narrowing asserts)
"""``auth.purge_stale``: nightly housekeeping of ``admin_sessions`` and ``login_attempts`` (6.7)."""

from __future__ import annotations

import json

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from mtpanel.config import SessionPolicy
from mtpanel.db.engine import read_session, write_tx
from mtpanel.db.models.admin import AdminSession, AuditLog, LoginAttempt
from mtpanel.domain import auth
from tests.unit.test_auth_domain import NOW, make_admin
from tests.unit.test_web_harness import fast_argon2  # noqa: F401  (autouse fixture)

POLICY = SessionPolicy()  # idle 8 h, absolute 72 h
H = 3600
DAY = 24 * H


async def add_session(
    sm: async_sessionmaker[AsyncSession],
    admin_id: int,
    name: str,
    *,
    last_seen_ago: int = 0,
    expires_in: int = 10 * DAY,
    revoked_ago: int | None = None,
) -> str:
    async with write_tx(sm) as s:
        s.add(
            AdminSession(
                id_hash=name.ljust(64, "0"),
                admin_id=admin_id,
                csrf_token="c" * 43,
                ip="203.0.113.5",
                created_at=NOW - 20 * DAY,
                last_seen_at=NOW - last_seen_ago,
                expires_at=NOW + expires_in,
                revoked_at=None if revoked_ago is None else NOW - revoked_ago,
            )
        )
    return name.ljust(64, "0")


async def surviving(sm: async_sessionmaker[AsyncSession]) -> set[str]:
    async with read_session(sm) as s:
        return {r.id_hash.rstrip("0") for r in (await s.execute(select(AdminSession))).scalars()}


async def purge(
    sm: async_sessionmaker[AsyncSession], *, sessions_grace_s: int = auth.SESSION_PURGE_GRACE_S
) -> auth.PurgeResult:
    async with write_tx(sm) as s:
        return await auth.purge_stale(s, now=NOW, policy=POLICY, sessions_grace_s=sessions_grace_s)


async def test_only_sessions_that_stopped_being_usable_a_day_ago_are_deleted(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    admin = await make_admin(sessionmaker)
    await add_session(sessionmaker, admin.id, "live")
    await add_session(sessionmaker, admin.id, "revoked_long_ago", revoked_ago=2 * DAY)
    await add_session(sessionmaker, admin.id, "revoked_just_now", revoked_ago=DAY - 1)
    # an active session that hit its absolute limit 28 h / 8 h ago
    await add_session(sessionmaker, admin.id, "absolute_28h", last_seen_ago=H, expires_in=-28 * H)
    await add_session(sessionmaker, admin.id, "absolute_8h", last_seen_ago=H, expires_in=-8 * H)
    # idle 8 h: unusable since last_seen + 8 h, i.e. 32 h ago / 22 h ago
    await add_session(sessionmaker, admin.id, "idle_40h", last_seen_ago=40 * H)
    await add_session(sessionmaker, admin.id, "idle_30h", last_seen_ago=30 * H)
    result = await purge(sessionmaker)
    assert result == auth.PurgeResult(sessions=3, attempts=0)
    assert await surviving(sessionmaker) == {
        "live",
        "revoked_just_now",
        "absolute_8h",
        "idle_30h",
    }


async def test_the_grace_period_boundary_is_exact(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    admin = await make_admin(sessionmaker)
    await add_session(sessionmaker, admin.id, "revoked_at_grace", revoked_ago=DAY)
    await add_session(sessionmaker, admin.id, "revoked_before_grace", revoked_ago=DAY - 1)
    await add_session(sessionmaker, admin.id, "absolute_at_grace", last_seen_ago=0, expires_in=-DAY)
    await add_session(sessionmaker, admin.id, "idle_at_grace", last_seen_ago=DAY + 8 * H)
    await add_session(sessionmaker, admin.id, "idle_before_grace", last_seen_ago=DAY + 8 * H - 1)
    await purge(sessionmaker)
    assert await surviving(sessionmaker) == {"revoked_before_grace", "idle_before_grace"}


async def test_a_live_session_is_never_purged_whatever_the_grace(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    admin = await make_admin(sessionmaker)
    await add_session(sessionmaker, admin.id, "live", last_seen_ago=8 * H - 1, expires_in=1)
    result = await purge(sessionmaker, sessions_grace_s=0)
    assert result.sessions == 0 and await surviving(sessionmaker) == {"live"}
    # with no grace the very moment of expiry counts as unusable
    await add_session(sessionmaker, admin.id, "idle_now", last_seen_ago=8 * H)
    assert (await purge(sessionmaker, sessions_grace_s=0)).sessions == 1


async def test_login_attempts_are_kept_for_ninety_days(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    keep = auth.LOGIN_ATTEMPT_RETENTION_S
    assert keep == 90 * DAY
    async with write_tx(sessionmaker) as s:
        for label, age, success in (
            ("old_failure", keep + 1, False),
            ("old_success", keep + DAY, True),
            ("at_the_limit", keep, False),
            ("recent", keep - 1, False),
            ("fresh", 5, False),
        ):
            s.add(LoginAttempt(at=NOW - age, ip="203.0.113.5", username=label, success=success))
    result = await purge(sessionmaker)
    assert result == auth.PurgeResult(sessions=0, attempts=2)
    async with read_session(sessionmaker) as s:
        kept = {a.username for a in (await s.execute(select(LoginAttempt))).scalars()}
    assert kept == {"at_the_limit", "recent", "fresh"}


async def test_the_limiter_state_survives_a_purge(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    """The retention window is far above what the IP limiter looks back at."""
    async with write_tx(sessionmaker) as s:
        for i in range(5):
            s.add(LoginAttempt(at=NOW - 60 + i, ip="203.0.113.5", username="alice", success=False))
    await purge(sessionmaker)
    async with read_session(sessionmaker) as s:
        blocked = await auth.ip_blocked_until(s, ip="203.0.113.5", now=NOW, policy=POLICY)
    assert blocked == NOW - 60 + 4 + POLICY.ip_block_s


async def test_a_purge_is_audited_only_when_it_deleted_something(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    admin = await make_admin(sessionmaker)

    async def purge_entries() -> list[AuditLog]:
        async with read_session(sessionmaker) as s:
            stmt = select(AuditLog).where(AuditLog.action == "auth.purge")
            return list((await s.execute(stmt)).scalars())

    assert (await purge(sessionmaker)) == auth.PurgeResult(0, 0)
    assert await purge_entries() == []  # a quiet night leaves no trace
    await add_session(sessionmaker, admin.id, "old", revoked_ago=3 * DAY)
    async with write_tx(sessionmaker) as s:
        result = await auth.purge_stale(s, now=NOW, policy=POLICY, actor="worker")
    assert result.sessions == 1
    (entry,) = await purge_entries()
    assert entry.actor == "worker" and entry.at == NOW
    assert json.loads(entry.diff_json or "null") == {"sessions": 1, "attempts": 0}
    assert (await purge(sessionmaker)) == auth.PurgeResult(0, 0)  # idempotent
    assert len(await purge_entries()) == 1
