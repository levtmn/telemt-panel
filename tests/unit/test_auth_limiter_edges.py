# ruff: noqa: PT018  (narrowing asserts)
"""Edge cases of the login limiter found by mutation testing (design 11.3).

``test_auth_domain.py`` pins the happy paths with the default policy (window = block = 15 minutes,
lock = window = 1 hour), where several rules coincide. These tests use policies and sequences in
which they do not, so each rule is pinned on its own.
"""

from __future__ import annotations

from collections.abc import Sequence

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from mtpanel.config import SessionPolicy
from mtpanel.db.engine import read_session, write_tx
from mtpanel.db.models.admin import Admin, LoginAttempt
from mtpanel.domain import auth
from tests.unit.test_auth_domain import (
    NOW,
    PASSWORD,
    POLICY,
    attempt,
    make_admin,
    open_session,
)
from tests.unit.test_web_harness import fast_argon2  # noqa: F401  (autouse fixture)

WRONG = "nope nope nope"


def block(
    attempts: Sequence[tuple[int, bool]], now: int, *, window_s: int = 900, block_s: int = 900
) -> int | None:
    return auth.compute_ip_block(attempts, now=now, limit=5, window_s=window_s, block_s=block_s)


# --- IP block: the failures that caused a block are spent ---------------------------------------


def test_the_failures_that_caused_a_block_are_not_counted_again_when_the_block_is_shorter() -> None:
    """Block 60 s, window 900 s: after the block the five old failures are still inside the window.

    They must not count again, otherwise the first typo after the block would block the IP anew.
    """
    fails = [(NOW + i, False) for i in range(5)]
    assert block(fails, NOW + 4, block_s=60) == NOW + 4 + 60
    after = [(NOW + 100, False)]  # one typo 36 s after the block; the old failures are < 900 s old
    assert block([*fails, *after], NOW + 100, block_s=60) is None
    # ... but a fresh run of five does block again
    again = [(NOW + 100 + i, False) for i in range(5)]
    assert block([*fails, *again], NOW + 104, block_s=60) == NOW + 104 + 60


def test_a_block_longer_than_the_window_starts_a_clean_count_at_its_end() -> None:
    fails = [(NOW + i, False) for i in range(5)]
    end = NOW + 4 + 3600
    assert block(fails, NOW + 10, block_s=3600) == end
    assert block(fails, end, block_s=3600) is None
    assert block([*fails, (end, False)], end, block_s=3600) is None


# --- account lockout: failures made while locked never count towards the next lock --------------


async def test_many_failures_during_a_lock_do_not_re_arm_it(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    """25 more failures while locked, then one typo right after the lock ended: no new lock.

    ``test_failures_made_during_a_lock_do_not_relock_immediately`` uses ten, which stays below the
    limit of twenty even if they were (wrongly) counted.
    """
    admin = await make_admin(sessionmaker)
    for i in range(20):
        await attempt(sessionmaker, password=WRONG, ip=f"203.0.113.{10 + i}", now=NOW)
    end = NOW + POLICY.account_block_s
    for i in range(25):  # an attacker keeps trying from many addresses while the account is locked
        await attempt(sessionmaker, password=WRONG, ip=f"198.51.100.{10 + i}", now=NOW + 100 + i)
    async with read_session(sessionmaker) as s:
        locked = await s.get(Admin, admin.id)
    assert locked is not None and locked.locked_until == end
    _, outcome = await attempt(sessionmaker, password=WRONG, ip="203.0.113.99", now=end)
    assert outcome is not None and not outcome.locked_out
    # the count restarts at the end of the lock: nineteen more are needed, not zero
    for i in range(18):
        _, outcome = await attempt(
            sessionmaker, password=WRONG, ip=f"192.0.2.{10 + i}", now=end + 1 + i
        )
        assert outcome is not None and not outcome.locked_out, i
    _, outcome = await attempt(sessionmaker, password=WRONG, ip="192.0.2.99", now=end + 30)
    assert outcome is not None and outcome.locked_out
    async with read_session(sessionmaker) as s:
        rearmed = await s.get(Admin, admin.id)
    assert rearmed is not None and rearmed.locked_until == end + 30 + POLICY.account_block_s


async def test_a_lock_shorter_than_the_window_still_forgets_the_failures_made_before_it_ended(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    policy = SessionPolicy(account_fail_limit=3, account_fail_window_s=3600, account_block_s=60)
    admin = await make_admin(sessionmaker)
    for i in range(3):
        await attempt(
            sessionmaker, password=WRONG, ip=f"203.0.113.{10 + i}", now=NOW, policy=policy
        )
    async with read_session(sessionmaker) as s:
        stored = await s.get(Admin, admin.id)
    assert stored is not None and stored.locked_until == NOW + 60
    # the lock is over, the three failures are still inside the one-hour window: they are spent
    for i in range(2):
        _, outcome = await attempt(
            sessionmaker, password=WRONG, ip=f"203.0.113.{50 + i}", now=NOW + 61 + i, policy=policy
        )
        assert outcome is not None and not outcome.locked_out
    _, outcome = await attempt(
        sessionmaker, password=WRONG, ip="203.0.113.60", now=NOW + 70, policy=policy
    )
    assert outcome is not None and outcome.locked_out


# --- a failed attempt is a row the moment it passes the gate ------------------------------------


async def test_a_gate_that_never_finishes_stays_a_failure(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    """The process dying between the two transactions must not turn into a free attempt."""
    await make_admin(sessionmaker)
    async with write_tx(sessionmaker) as s:
        gate = await auth.begin_login(s, username="alice", ip="203.0.113.5", now=NOW, policy=POLICY)
    assert gate.allowed and gate.password_hash is not None
    async with read_session(sessionmaker) as s:
        rows = list((await s.execute(select(LoginAttempt))).scalars())
    assert [(r.username, r.success, r.ip, r.at) for r in rows] == [
        ("alice", False, "203.0.113.5", NOW)
    ]


async def test_successful_logins_do_not_count_towards_the_account_lock(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    admin = await make_admin(sessionmaker)
    for i in range(18):
        await attempt(sessionmaker, password=WRONG, ip=f"203.0.113.{10 + i}", now=NOW + i)
    for i in range(2):  # two good logins in between: rows of the same user name, but not failures
        _, ok = await attempt(
            sessionmaker, password=PASSWORD, ip=f"198.51.100.{10 + i}", now=NOW + 20 + i
        )
        assert ok is not None and ok.success
    _, outcome = await attempt(sessionmaker, password=WRONG, ip="192.0.2.10", now=NOW + 30)
    assert outcome is not None and not outcome.locked_out  # 19 failures, not 21 rows
    _, outcome = await attempt(sessionmaker, password=WRONG, ip="192.0.2.11", now=NOW + 31)
    assert outcome is not None and outcome.locked_out
    async with read_session(sessionmaker) as s:
        stored = await s.get(Admin, admin.id)
    assert stored is not None and stored.locked_until == NOW + 31 + POLICY.account_block_s


async def test_a_session_idle_for_the_idle_timeout_is_not_active_even_before_its_absolute_end(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    admin = await make_admin(sessionmaker)
    await open_session(sessionmaker, admin.id)
    async with read_session(sessionmaker) as s:
        idle = POLICY.idle_timeout_s
        assert await auth.count_active_sessions(s, admin.id, now=NOW + idle - 1, policy=POLICY) == 1
        assert await auth.count_active_sessions(s, admin.id, now=NOW + idle, policy=POLICY) == 0
        assert NOW + idle < NOW + POLICY.absolute_timeout_s  # the absolute limit is far away


async def test_the_account_window_is_inclusive_like_the_ip_window(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    """Nineteen failures exactly one window ago plus one now are twenty within the window."""
    await make_admin(sessionmaker)
    window = POLICY.account_fail_window_s
    for i in range(19):
        await attempt(sessionmaker, password=WRONG, ip=f"203.0.113.{10 + i}", now=NOW)
    _, outcome = await attempt(sessionmaker, password=WRONG, ip="203.0.113.99", now=NOW + window)
    assert outcome is not None and outcome.locked_out


async def test_one_second_past_the_account_window_the_failure_is_forgotten(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    await make_admin(sessionmaker)
    window = POLICY.account_fail_window_s
    for i in range(19):
        await attempt(sessionmaker, password=WRONG, ip=f"203.0.113.{10 + i}", now=NOW)
    _, outcome = await attempt(
        sessionmaker, password=WRONG, ip="203.0.113.99", now=NOW + window + 1
    )
    assert outcome is not None and not outcome.locked_out
