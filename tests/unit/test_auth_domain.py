# ruff: noqa: PT018, F811  (narrowing asserts; imported fixtures are used as parameters)
"""``mtpanel.domain.auth``: passwords, the login limiter and sessions (design 11.2 - 11.4).

Argon2 is swapped for a cheap hasher by ``fast_argon2``; the production parameters are asserted
once with a real hash in ``test_production_hasher_parameters``.
"""

from __future__ import annotations

import asyncio
from collections.abc import Sequence
from dataclasses import replace

import pytest
from argon2 import PasswordHasher, Type
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from mtpanel.config import SessionPolicy
from mtpanel.db.engine import read_session, write_tx
from mtpanel.db.models.admin import Admin, AdminSession, AuditLog, LoginAttempt
from mtpanel.domain import auth
from tests.unit.test_web_harness import (  # noqa: F401  (fixtures)
    CountingHasher,
    counting,
    fast_argon2,
)

PASSWORD = "correct horse battery staple"
POLICY = SessionPolicy()
NOW = 1_800_000_000


async def make_admin(sm: async_sessionmaker[AsyncSession], name: str = "alice") -> Admin:
    async with write_tx(sm) as s:
        return await auth.create_admin(s, username=name, password=PASSWORD, actor="cli", now=NOW)


# --- hashing ------------------------------------------------------------------------------------


def test_production_hasher_parameters() -> None:
    hasher = auth.make_password_hasher()
    digest = hasher.hash("whatever password")
    assert digest.startswith("$argon2id$v=19$m=65536,t=3,p=2$")
    assert (auth.ARGON2_TIME_COST, auth.ARGON2_MEMORY_KIB, auth.ARGON2_PARALLELISM) == (3, 65536, 2)


async def test_hash_and_verify_roundtrip() -> None:
    digest = await auth.hash_password(PASSWORD)
    assert digest.startswith("$argon2id$")
    assert PASSWORD not in digest
    assert await auth.verify_password(digest, PASSWORD) is True
    assert await auth.verify_password(digest, PASSWORD + "x") is False
    assert await auth.verify_password(digest, "") is False


async def test_verify_unknown_account_burns_a_dummy_verification(counting: CountingHasher) -> None:
    assert await auth.verify_password(None, PASSWORD) is False
    assert counting.verify_calls == 1  # the same work as for a real hash
    digest = await auth.hash_password(PASSWORD)
    await auth.verify_password(digest, "wrong wrong wrong")
    assert counting.verify_calls == 2


async def test_dummy_hash_is_cached_and_follows_hasher(counting: CountingHasher) -> None:
    await auth.warm_up()
    first = auth._dummy
    assert first is not None
    await auth.verify_password(None, "x")
    assert auth._dummy is first


@pytest.mark.parametrize("garbage", ["", "not a hash", "$argon2id$broken", "$2b$12$abc"])
async def test_verify_with_a_malformed_stored_hash_is_false_not_an_error(garbage: str) -> None:
    # an empty string is treated like "no hash": the dummy path, still False
    assert await auth.verify_password(garbage, PASSWORD) is False


async def test_verify_tolerates_unencodable_passwords() -> None:
    digest = await auth.hash_password(PASSWORD)
    assert await auth.verify_password(digest, "\ud800 lone surrogate") is False


async def test_argon2_runs_one_at_a_time(counting: CountingHasher) -> None:
    counting.delay = 0.05
    digest = await auth.hash_password(PASSWORD)
    results = await asyncio.gather(*(auth.verify_password(digest, PASSWORD) for _ in range(6)))
    assert results == [True] * 6
    assert counting.max_active == 1


def test_needs_rehash_detects_weaker_parameters(monkeypatch: pytest.MonkeyPatch) -> None:
    weak = PasswordHasher(time_cost=1, memory_cost=8, parallelism=1, type=Type.ID).hash("x" * 12)
    stronger = PasswordHasher(time_cost=2, memory_cost=16, parallelism=1, type=Type.ID)
    assert auth.needs_rehash(weak) is False
    monkeypatch.setattr(auth, "PASSWORD_HASHER", stronger)
    assert auth.needs_rehash(weak) is True
    assert auth.needs_rehash("garbage") is False


# --- user names and the password policy ---------------------------------------------------------


@pytest.mark.parametrize(
    ("raw", "expected"),
    [("alice", "alice"), ("  Alice ", "alice"), ("ＡＬＩＣＥ", "alice"), ("a.b-c_d", "a.b-c_d")],
)
def test_validate_username_normalises(raw: str, expected: str) -> None:
    assert auth.validate_username(raw) == expected


@pytest.mark.parametrize(
    "raw", ["", "   ", "-lead", "has space", "a/b", "ali​ce", "x" * 33, "имя", "a\nb"]
)
def test_validate_username_rejects(raw: str) -> None:
    with pytest.raises(auth.UsernameError) as info:
        auth.validate_username(raw)
    assert info.value.message_ru


@pytest.mark.parametrize(
    "password",
    ["x" * 11, "", " " * 40, "\t" * 20, "ab" * 5],
)
def test_short_or_blank_passwords_are_refused(password: str) -> None:
    with pytest.raises(auth.PasswordPolicyError) as info:
        auth.validate_new_password(password)
    assert "12" in info.value.message_ru  # the minimum length is stated


def test_password_policy_boundaries() -> None:
    auth.validate_new_password("x" * 12)  # exactly the minimum
    auth.validate_new_password("x" * auth.MAX_PASSWORD_LEN)
    with pytest.raises(auth.PasswordPolicyError):
        auth.validate_new_password("x" * (auth.MAX_PASSWORD_LEN + 1))
    with pytest.raises(auth.PasswordPolicyError):
        auth.validate_new_password("x" * 12 + "\x00")
    with pytest.raises(auth.PasswordPolicyError):
        auth.validate_new_password("administrator", username="administrator")
    with pytest.raises(auth.PasswordPolicyError):
        auth.validate_new_password("x" * 15, min_len=16)


def test_constant_time_equals_handles_non_ascii() -> None:
    assert auth.constant_time_equals("abc", "abc")
    assert not auth.constant_time_equals("abc", "abd")
    assert not auth.constant_time_equals("абв", "abc")
    assert auth.constant_time_equals("абв", "абв")


# --- administrators -----------------------------------------------------------------------------


async def test_create_admin_stores_only_a_hash_and_audits(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    admin = await make_admin(sessionmaker, "  Alice ")
    assert admin.username == "alice"
    assert admin.password_hash.startswith("$argon2id$")
    assert PASSWORD not in admin.password_hash
    assert (admin.created_at, admin.password_changed_at) == (NOW, NOW)
    async with read_session(sessionmaker) as s:
        rows = list((await s.execute(select(AuditLog))).scalars())
    assert [r.action for r in rows] == ["admin.create"]
    assert rows[0].actor == "cli"
    assert rows[0].entity_type == "admin"
    assert PASSWORD not in (rows[0].diff_json or "") + (rows[0].summary or "")
    assert "argon2" not in (rows[0].diff_json or "")


async def test_create_admin_refuses_duplicates_case_insensitively(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    await make_admin(sessionmaker, "alice")
    with pytest.raises(auth.AdminExistsError):
        await make_admin(sessionmaker, "ALICE ")
    async with read_session(sessionmaker) as s:
        assert (await s.execute(select(func.count()).select_from(Admin))).scalar_one() == 1


async def test_create_admin_enforces_the_password_policy(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    with pytest.raises(auth.PasswordPolicyError):
        async with write_tx(sessionmaker) as s:
            await auth.create_admin(s, username="bob", password="short", actor="cli", now=NOW)
    with pytest.raises(auth.PasswordPolicyError):  # a stricter configured minimum
        async with write_tx(sessionmaker) as s:
            await auth.create_admin(
                s, username="bob", password="x" * 12, actor="cli", now=NOW, min_password_len=20
            )
    async with read_session(sessionmaker) as s:
        assert await auth.get_admin_by_username(s, "bob") is None


async def test_change_password_revokes_other_sessions_and_keeps_one(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    admin = await make_admin(sessionmaker)
    async with write_tx(sessionmaker) as s:
        mine = await auth.create_session(
            s, admin_id=admin.id, ip="203.0.113.1", user_agent="a", now=NOW, policy=POLICY
        )
        other = await auth.create_session(
            s, admin_id=admin.id, ip="203.0.113.2", user_agent="b", now=NOW, policy=POLICY
        )
    async with write_tx(sessionmaker) as s:
        revoked = await auth.change_password(
            s,
            admin_id=admin.id,
            new_password="a brand new password",
            actor=f"admin:{admin.id}",
            now=NOW + 5,
            keep_session=mine.id_hash,
        )
    assert revoked == 1
    async with read_session(sessionmaker) as s:
        rec_mine = await auth.find_session(s, mine.token)
        rec_other = await auth.find_session(s, other.token)
        stored = await auth.get_admin_by_username(s, "alice")
        audit_rows = list(
            (
                await s.execute(select(AuditLog).where(AuditLog.action == "auth.password_changed"))
            ).scalars()
        )
    assert rec_mine is not None and rec_mine.revoked_at is None
    assert rec_other is not None and rec_other.revoked_at == NOW + 5
    assert stored is not None
    assert await auth.verify_password(stored.password_hash, "a brand new password")
    assert not await auth.verify_password(stored.password_hash, PASSWORD)
    assert stored.password_changed_at == NOW + 5
    assert len(audit_rows) == 1
    assert "a brand new password" not in (audit_rows[0].summary or "") + (
        audit_rows[0].diff_json or ""
    )


async def test_change_password_without_keep_revokes_everything(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    admin = await make_admin(sessionmaker)
    async with write_tx(sessionmaker) as s:
        for ip in ("203.0.113.1", "203.0.113.2"):
            await auth.create_session(
                s, admin_id=admin.id, ip=ip, user_agent=None, now=NOW, policy=POLICY
            )
    async with write_tx(sessionmaker) as s:
        revoked = await auth.change_password(
            s, admin_id=admin.id, new_password="another long password", actor="cli", now=NOW + 1
        )
    assert revoked == 2


async def test_change_password_policy_and_unknown_admin(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    admin = await make_admin(sessionmaker)
    with pytest.raises(auth.PasswordPolicyError):
        async with write_tx(sessionmaker) as s:
            await auth.change_password(
                s, admin_id=admin.id, new_password="short", actor="cli", now=NOW
            )
    with pytest.raises(auth.AdminNotFoundError):
        async with write_tx(sessionmaker) as s:
            await auth.change_password(
                s, admin_id=999, new_password="long enough password", actor="cli", now=NOW
            )
    async with read_session(sessionmaker) as s:
        stored = await auth.get_admin_by_username(s, "alice")
    assert stored is not None
    assert await auth.verify_password(stored.password_hash, PASSWORD)  # unchanged


async def test_replace_password_hash_is_compare_and_set(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    admin = await make_admin(sessionmaker)
    async with write_tx(sessionmaker) as s:
        assert (
            await auth.replace_password_hash(
                s, admin_id=admin.id, expected_hash="stale", new_hash="x"
            )
            is False
        )
        assert (
            await auth.replace_password_hash(
                s, admin_id=admin.id, expected_hash=admin.password_hash, new_hash="$argon2id$new"
            )
            is True
        )


# --- IP block replay (pure) ---------------------------------------------------------------------


def block(attempts: Sequence[tuple[int, bool]], now: int) -> int | None:
    return auth.compute_ip_block(attempts, now=now, limit=5, window_s=900, block_s=900)


def test_five_failures_in_the_window_block_for_the_block_period() -> None:
    fails = [(NOW + i, False) for i in range(5)]
    assert block(fails, NOW + 4) == NOW + 4 + 900
    assert block(fails[:4], NOW + 4) is None


def test_block_boundaries() -> None:
    fails = [(NOW + i, False) for i in range(5)]
    assert block(fails, NOW + 4 + 899) == NOW + 4 + 900  # one second before: still blocked
    assert block(fails, NOW + 4 + 900) is None  # the block ends exactly after block_s


def test_failures_spread_beyond_the_window_do_not_block() -> None:
    spread = [(NOW + 300 * i, False) for i in range(5)]  # 5 failures over 1200 s
    assert block(spread, NOW + 1200) is None
    tight = [(NOW + 225 * i, False) for i in range(5)]  # over 900 s exactly: still counts
    assert block(tight, NOW + 900) is not None


def test_a_success_restarts_the_streak() -> None:
    attempts = [(NOW, False), (NOW + 1, False), (NOW + 2, False), (NOW + 3, False)]
    attempts.append((NOW + 4, True))
    attempts.append((NOW + 5, False))
    assert block(attempts, NOW + 5) is None


def test_attempts_during_a_block_neither_extend_nor_count() -> None:
    fails = [(NOW + i, False) for i in range(5)]
    during = [(NOW + 100, False), (NOW + 200, False), (NOW + 300, False)]
    assert block([*fails, *during], NOW + 301) == NOW + 4 + 900
    assert block([*fails, *during], NOW + 4 + 900) is None  # they do not re-arm it afterwards


def test_a_full_set_of_failures_inside_a_block_is_still_ignored() -> None:
    """Rows written inside a block (a request that read its clock before the block began and was
    stored after it) must not add up to a second block, however many there are."""
    fails = [(NOW + i, False) for i in range(5)]
    ghosts = [(NOW + 10 + i, False) for i in range(8)]  # more than the limit, all inside the block
    assert block([*fails, *ghosts], NOW + 100) == NOW + 4 + 900  # neither longer ...
    assert block([*fails, *ghosts], NOW + 4 + 900) is None  # ... nor re-armed once it is over


def test_one_more_failure_after_a_block_is_not_an_instant_reblock() -> None:
    fails = [(NOW + i, False) for i in range(5)]
    after = [(NOW + 4 + 900, False)]
    assert block([*fails, *after], NOW + 4 + 900) is None
    again = [(NOW + 4 + 900 + i, False) for i in range(5)]
    assert block([*fails, *again], NOW + 4 + 900 + 4) == NOW + 4 + 900 + 4 + 900


# --- login flow (limiter, lockout, audit) -------------------------------------------------------


async def attempt(
    sm: async_sessionmaker[AsyncSession],
    *,
    username: str = "alice",
    password: str,
    ip: str = "203.0.113.5",
    now: int = NOW,
    policy: SessionPolicy = POLICY,
    verified_override: bool | None = None,
) -> tuple[auth.LoginGate, auth.LoginOutcome | None]:
    async with write_tx(sm) as s:
        gate = await auth.begin_login(s, username=username, ip=ip, now=now, policy=policy)
    if not gate.allowed:
        return gate, None
    ok = (
        verified_override
        if verified_override is not None
        else await auth.verify_password(gate.password_hash, password)
    )
    async with write_tx(sm) as s:
        outcome = await auth.finish_login(
            s, gate, verified=ok, ip=ip, user_agent="pytest", now=now, policy=policy
        )
    return gate, outcome


async def test_successful_login_creates_a_session_and_audits(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    admin = await make_admin(sessionmaker)
    gate, outcome = await attempt(sessionmaker, password=PASSWORD, now=NOW + 10)
    assert gate.allowed and outcome is not None and outcome.success
    assert outcome.session_token and outcome.csrf_token and outcome.admin_id == admin.id
    async with read_session(sessionmaker) as s:
        row = (await s.execute(select(AdminSession))).scalar_one()
        attempts = list((await s.execute(select(LoginAttempt))).scalars())
        stored = await s.get(Admin, admin.id)
        actions = [(r.actor, r.action) for r in (await s.execute(select(AuditLog))).scalars()]
    assert row.id_hash == auth.hash_session_token(outcome.session_token)
    assert row.id_hash != outcome.session_token
    assert outcome.session_token not in row.id_hash
    assert row.csrf_token == outcome.csrf_token
    assert (row.created_at, row.last_seen_at) == (NOW + 10, NOW + 10)
    assert row.expires_at == NOW + 10 + POLICY.absolute_timeout_s
    assert row.ip == "203.0.113.5" and row.user_agent == "pytest"
    assert [(a.username, a.success) for a in attempts] == [("alice", True)]
    assert stored is not None
    assert (stored.last_login_at, stored.last_login_ip) == (NOW + 10, "203.0.113.5")
    assert (f"admin:{admin.id}", "auth.login") in actions


async def test_every_login_gets_a_fresh_session_id_and_csrf_token(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    await make_admin(sessionmaker)
    _, first = await attempt(sessionmaker, password=PASSWORD)
    _, second = await attempt(sessionmaker, password=PASSWORD)
    assert first and second
    assert first.session_token != second.session_token
    assert first.csrf_token != second.csrf_token
    assert first.session_token and len(first.session_token) == 43


async def test_failed_logins_are_recorded_and_audited_without_the_password(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    await make_admin(sessionmaker)
    wrong = "wrong password for sure"
    _, outcome = await attempt(sessionmaker, password=wrong)
    assert outcome is not None and not outcome.success and outcome.session_token is None
    async with read_session(sessionmaker) as s:
        attempts = list((await s.execute(select(LoginAttempt))).scalars())
        audits = list(
            (
                await s.execute(select(AuditLog).where(AuditLog.action == "auth.login_failed"))
            ).scalars()
        )
        sessions = (await s.execute(select(func.count()).select_from(AdminSession))).scalar_one()
    assert [(a.username, a.success, a.ip) for a in attempts] == [("alice", False, "203.0.113.5")]
    assert len(audits) == 1 and audits[0].actor == "anon" and audits[0].ip == "203.0.113.5"
    assert wrong not in (audits[0].summary or "") + (audits[0].diff_json or "")
    assert sessions == 0


async def test_unknown_user_is_recorded_by_name_but_never_locks_anything(
    sessionmaker: async_sessionmaker[AsyncSession], counting: CountingHasher
) -> None:
    await make_admin(sessionmaker)
    gate, outcome = await attempt(sessionmaker, username="mallory", password="whatever it is")
    assert gate.allowed and gate.admin_id is None and gate.password_hash is None
    assert outcome is not None and not outcome.success and not outcome.locked_out
    assert counting.verify_calls == 1  # a dummy verification: same cost as a wrong password
    async with read_session(sessionmaker) as s:
        attempts = list((await s.execute(select(LoginAttempt))).scalars())
    assert [(a.username, a.success) for a in attempts] == [("mallory", False)]


async def test_a_pasted_password_in_the_username_field_is_never_persisted(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    await make_admin(sessionmaker)
    pasted = "My Secret Passw0rd!! with spaces"
    await attempt(sessionmaker, username=pasted, password="x")
    async with read_session(sessionmaker) as s:
        attempts = list((await s.execute(select(LoginAttempt))).scalars())
        audit_text = " ".join(
            (r.summary or "") + (r.diff_json or "")
            for r in (await s.execute(select(AuditLog))).scalars()
        )
    assert [a.username for a in attempts] == [None]
    assert pasted.casefold() not in audit_text.casefold()
    assert "Secret" not in audit_text


async def test_username_case_and_whitespace_hit_the_same_account(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    admin = await make_admin(sessionmaker)
    gate, outcome = await attempt(sessionmaker, username="  ALICE ", password=PASSWORD)
    assert gate.admin_id == admin.id and outcome is not None and outcome.success


async def test_sixth_attempt_from_an_ip_is_refused_even_with_the_right_password(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    await make_admin(sessionmaker)
    for i in range(5):
        _, outcome = await attempt(sessionmaker, password="nope nope nope", now=NOW + i)
        assert outcome is not None and not outcome.success
    gate, outcome = await attempt(sessionmaker, password=PASSWORD, now=NOW + 5)
    assert not gate.allowed and outcome is None
    assert gate.retry_after == NOW + 4 + POLICY.ip_block_s - (NOW + 5)
    async with read_session(sessionmaker) as s:
        rows = (await s.execute(select(func.count()).select_from(LoginAttempt))).scalar_one()
        blocked = list(
            (
                await s.execute(select(AuditLog).where(AuditLog.action == "auth.login_blocked"))
            ).scalars()
        )
        sessions = (await s.execute(select(func.count()).select_from(AdminSession))).scalar_one()
    assert rows == 5  # the refused attempt is audited, not recorded as a failure
    assert len(blocked) == 1 and blocked[0].ip == "203.0.113.5"
    assert sessions == 0


async def blocked_audits(sm: async_sessionmaker[AsyncSession]) -> list[AuditLog]:
    async with read_session(sm) as s:
        stmt = select(AuditLog).where(AuditLog.action == "auth.login_blocked").order_by(AuditLog.id)
        return list((await s.execute(stmt)).scalars())


async def test_a_flood_of_refused_attempts_writes_one_audit_row_per_block(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    """The audit log is never purged and a refused request is cheap to repeat (up to the /login
    rate limit, 30 a minute, i.e. ~43,000 rows a day from one address): only the first refusal of
    a block is written, later ones are read-only."""
    await make_admin(sessionmaker)
    for i in range(5):
        await attempt(sessionmaker, password="nope nope nope", now=NOW + i)
    for i in range(40):
        gate, outcome = await attempt(sessionmaker, password=PASSWORD, now=NOW + 5 + i * 10)
        assert not gate.allowed and outcome is None
    (first,) = await blocked_audits(sessionmaker)
    assert first.ip == "203.0.113.5" and first.at == NOW + 5
    async with read_session(sessionmaker) as s:
        assert (await s.execute(select(func.count()).select_from(LoginAttempt))).scalar_one() == 5


async def test_every_block_and_every_address_gets_its_own_audit_row(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    await make_admin(sessionmaker)
    other = "203.0.113.6"
    for ip in ("203.0.113.5", other):
        for i in range(5):
            await attempt(sessionmaker, password="nope nope nope", now=NOW + i, ip=ip)
        for _ in range(3):
            gate, _ = await attempt(sessionmaker, password=PASSWORD, now=NOW + 60, ip=ip)
            assert not gate.allowed
    assert sorted(r.ip or "" for r in await blocked_audits(sessionmaker)) == [
        "203.0.113.5",
        other,
    ]
    # the first block ended (15 minutes after the fifth failure); a second one is a new event
    later = NOW + 4 + POLICY.ip_block_s + 1
    for i in range(5):
        await attempt(sessionmaker, password="nope nope nope", now=later + i)
    for _ in range(3):
        gate, _ = await attempt(sessionmaker, password=PASSWORD, now=later + 30)
        assert not gate.allowed
    rows = await blocked_audits(sessionmaker)
    assert [r.ip for r in rows].count("203.0.113.5") == 2
    assert [r.ip for r in rows].count(other) == 1


async def test_the_ip_block_ends_after_fifteen_minutes_and_is_per_ip(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    await make_admin(sessionmaker)
    for _ in range(5):
        await attempt(sessionmaker, password="nope nope nope", now=NOW)
    gate, _ = await attempt(sessionmaker, password=PASSWORD, now=NOW + 899)
    assert not gate.allowed
    other_gate, other = await attempt(
        sessionmaker, password=PASSWORD, now=NOW + 899, ip="203.0.113.6"
    )
    assert other_gate.allowed and other is not None and other.success  # another IP is unaffected
    gate, outcome = await attempt(sessionmaker, password=PASSWORD, now=NOW + 900)
    assert gate.allowed and outcome is not None and outcome.success


async def test_concurrent_attempts_cannot_overshoot_the_ip_limit(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    """The attempt row exists before the (slow) verification, so in-flight attempts count."""
    await make_admin(sessionmaker)
    gates = []
    for _ in range(8):  # eight requests pass the gate before any of them has been verified
        async with write_tx(sessionmaker) as s:
            gates.append(
                await auth.begin_login(
                    s, username="alice", ip="203.0.113.5", now=NOW, policy=POLICY
                )
            )
    assert [g.allowed for g in gates] == [True] * 5 + [False] * 3


async def test_account_lockout_after_twenty_failures_from_many_ips(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    admin = await make_admin(sessionmaker)
    for i in range(19):
        _, outcome = await attempt(
            sessionmaker, password="nope nope nope", ip=f"203.0.113.{100 + i // 4}", now=NOW + i
        )
        assert outcome is not None and not outcome.locked_out
    _, outcome = await attempt(
        sessionmaker, password="nope nope nope", ip="203.0.113.150", now=NOW + 19
    )
    assert outcome is not None and outcome.locked_out
    async with read_session(sessionmaker) as s:
        stored = await s.get(Admin, admin.id)
        lockouts = list(
            (await s.execute(select(AuditLog).where(AuditLog.action == "auth.lockout"))).scalars()
        )
    assert stored is not None and stored.locked_until == NOW + 19 + POLICY.account_block_s
    assert len(lockouts) == 1 and lockouts[0].entity_id == admin.id and lockouts[0].actor == "anon"

    # the right password from a clean IP is refused while the lock lasts ...
    gate, outcome = await attempt(
        sessionmaker, password=PASSWORD, ip="203.0.113.200", now=NOW + 3000
    )
    assert gate.allowed and gate.password_hash is None  # locked: a dummy verification
    assert outcome is not None and not outcome.success
    # ... and works once it is over; failures made during the lock are not counted again
    gate, outcome = await attempt(
        sessionmaker, password=PASSWORD, ip="203.0.113.201", now=NOW + 19 + POLICY.account_block_s
    )
    assert outcome is not None and outcome.success


async def test_failures_made_during_a_lock_do_not_relock_immediately(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    admin = await make_admin(sessionmaker)
    for i in range(20):
        await attempt(sessionmaker, password="nope nope nope", ip=f"203.0.113.{10 + i}", now=NOW)
    end = NOW + POLICY.account_block_s
    for i in range(10):  # keep trying while locked
        await attempt(
            sessionmaker, password="nope nope nope", ip=f"203.0.113.{60 + i}", now=NOW + 100 + i
        )
    _, outcome = await attempt(sessionmaker, password="nope nope nope", ip="203.0.113.99", now=end)
    assert outcome is not None and not outcome.locked_out  # a fresh count starts at the lock end
    async with read_session(sessionmaker) as s:
        stored = await s.get(Admin, admin.id)
    assert stored is not None and stored.locked_until == end


async def test_account_failures_outside_the_window_are_forgotten(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    await make_admin(sessionmaker)
    for i in range(19):  # 19 failures, then more than an hour of silence
        await attempt(sessionmaker, password="nope nope nope", ip=f"203.0.113.{10 + i}", now=NOW)
    _, outcome = await attempt(
        sessionmaker, password="nope nope nope", ip="203.0.113.99", now=NOW + 3601
    )
    assert outcome is not None and not outcome.locked_out


async def test_unlock_clears_account_lock_and_ip_blocks(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    admin = await make_admin(sessionmaker)
    for i in range(20):
        await attempt(sessionmaker, password="nope nope nope", ip=f"203.0.113.{10 + i}", now=NOW)
    for _ in range(5):
        await attempt(sessionmaker, password="nope nope nope", ip="203.0.113.5", now=NOW)
    async with write_tx(sessionmaker) as s:
        result = await auth.unlock(s, actor="cli", now=NOW + 1)
    assert result.accounts == 1 and result.attempts == 25
    gate, outcome = await attempt(sessionmaker, password=PASSWORD, ip="203.0.113.5", now=NOW + 2)
    assert gate.allowed and outcome is not None and outcome.success
    async with read_session(sessionmaker) as s:
        stored = await s.get(Admin, admin.id)
        unlocks = list(
            (await s.execute(select(AuditLog).where(AuditLog.action == "auth.unlock"))).scalars()
        )
    assert stored is not None and stored.locked_until is None
    assert len(unlocks) == 1 and unlocks[0].actor == "cli"


async def test_unlock_by_account_and_by_ip_is_selective(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    await make_admin(sessionmaker, "alice")
    await make_admin(sessionmaker, "bob")
    for _ in range(5):
        await attempt(sessionmaker, password="nope nope nope", ip="203.0.113.5", now=NOW)
        await attempt(
            sessionmaker, username="bob", password="nope nope nope", ip="203.0.113.6", now=NOW
        )
    async with write_tx(sessionmaker) as s:
        await auth.unlock(s, actor="cli", now=NOW + 1, ip="203.0.113.5")
    blocked_a, _ = await attempt(sessionmaker, password=PASSWORD, ip="203.0.113.5", now=NOW + 2)
    blocked_b, _ = await attempt(
        sessionmaker, username="bob", password=PASSWORD, ip="203.0.113.6", now=NOW + 2
    )
    assert blocked_a.allowed and not blocked_b.allowed
    async with write_tx(sessionmaker) as s:
        await auth.unlock(s, actor="cli", now=NOW + 3, username="BOB")
    blocked_b, _ = await attempt(
        sessionmaker, username="bob", password=PASSWORD, ip="203.0.113.6", now=NOW + 4
    )
    assert blocked_b.allowed


async def test_finish_login_needs_an_allowed_gate(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    with pytest.raises(ValueError, match="allowed attempt"):
        async with write_tx(sessionmaker) as s:
            await auth.finish_login(
                s,
                auth.LoginGate(allowed=False),
                verified=True,
                ip="203.0.113.5",
                user_agent=None,
                now=NOW,
                policy=POLICY,
            )


async def test_reauth_does_not_open_a_session(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    await make_admin(sessionmaker)
    async with write_tx(sessionmaker) as s:
        gate = await auth.begin_login(
            s, username="alice", ip="203.0.113.5", now=NOW, policy=POLICY, purpose="reauth"
        )
    ok = await auth.verify_password(gate.password_hash, PASSWORD)
    async with write_tx(sessionmaker) as s:
        outcome = await auth.finish_login(
            s,
            gate,
            verified=ok,
            ip="203.0.113.5",
            user_agent=None,
            now=NOW,
            policy=POLICY,
            purpose="reauth",
        )
    assert outcome.success and outcome.session_token is None
    async with read_session(sessionmaker) as s:
        assert (await s.execute(select(func.count()).select_from(AdminSession))).scalar_one() == 0
        stored = (await s.execute(select(Admin))).scalar_one()
        actions = [r.action for r in (await s.execute(select(AuditLog))).scalars()]
    assert stored.last_login_at is None
    assert "auth.reauth" in actions


# --- sessions -----------------------------------------------------------------------------------


async def open_session(
    sm: async_sessionmaker[AsyncSession], admin_id: int, *, ip: str = "203.0.113.5", now: int = NOW
) -> auth.NewSession:
    async with write_tx(sm) as s:
        return await auth.create_session(
            s, admin_id=admin_id, ip=ip, user_agent=None, now=now, policy=POLICY
        )


async def record_of(sm: async_sessionmaker[AsyncSession], token: str) -> auth.SessionRecord | None:
    async with read_session(sm) as s:
        return await auth.find_session(s, token)


async def test_session_token_is_random_and_only_its_hash_is_stored(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    admin = await make_admin(sessionmaker)
    one = await open_session(sessionmaker, admin.id)
    two = await open_session(sessionmaker, admin.id)
    assert one.token != two.token and one.id_hash != two.id_hash
    assert auth.is_plausible_token(one.token)
    assert one.id_hash == auth.hash_session_token(one.token) and len(one.id_hash) == 64
    async with read_session(sessionmaker) as s:
        stored = list((await s.execute(select(AdminSession))).scalars())
    blob = " ".join(f"{r.id_hash} {r.csrf_token} {r.ip} {r.user_agent}" for r in stored)
    assert one.token not in blob and two.token not in blob


@pytest.mark.parametrize("token", ["", "short", "a" * 42, "a" * 44, "a" * 42 + "=", "a" * 42 + "é"])
def test_implausible_tokens_are_rejected_without_a_query(token: str) -> None:
    assert auth.is_plausible_token(token) is False


async def test_find_session_unknown_and_implausible(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    assert await record_of(sessionmaker, "A" * 43) is None
    assert await record_of(sessionmaker, "garbage") is None


def judge(record: auth.SessionRecord | None, *, ip: str = "203.0.113.5", now: int = NOW) -> str:
    return str(auth.judge_session(record, ip=ip, now=now, policy=POLICY))


async def test_judge_session_states_and_boundaries(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    admin = await make_admin(sessionmaker)
    new = await open_session(sessionmaker, admin.id)
    record = await record_of(sessionmaker, new.token)
    assert record is not None
    idle, absolute = POLICY.idle_timeout_s, POLICY.absolute_timeout_s
    assert judge(None) == "unknown"
    assert judge(record) == "valid"
    assert judge(record, now=NOW + idle - 1) == "valid"
    assert judge(record, now=NOW + idle) == "expired_idle"
    assert judge(record, now=NOW + absolute - 1) == "expired_idle"  # no activity at all
    assert judge(record, ip="203.0.113.6") == "ip_mismatch"
    refreshed = replace(record, last_seen_at=NOW + absolute - 5)
    assert judge(refreshed, now=NOW + absolute - 1) == "valid"
    assert judge(refreshed, now=NOW + absolute) == "expired_absolute"  # absolute wins over activity
    revoked = replace(record, revoked_at=NOW)
    assert judge(revoked) == "revoked"
    assert judge(revoked, now=NOW + absolute + 1) == "revoked"


async def test_touch_and_revoke_session(sessionmaker: async_sessionmaker[AsyncSession]) -> None:
    admin = await make_admin(sessionmaker)
    new = await open_session(sessionmaker, admin.id)
    async with write_tx(sessionmaker) as s:
        await auth.touch_session(s, new.id_hash, NOW + 77)
    record = await record_of(sessionmaker, new.token)
    assert record is not None and record.last_seen_at == NOW + 77 and record.username == "alice"
    async with write_tx(sessionmaker) as s:
        assert await auth.revoke_session(s, new.id_hash, NOW + 80) is True
        assert await auth.revoke_session(s, new.id_hash, NOW + 90) is False  # already revoked
        await auth.touch_session(s, new.id_hash, NOW + 99)  # a revoked session is not refreshed
    record = await record_of(sessionmaker, new.token)
    assert record is not None and record.revoked_at == NOW + 80 and record.last_seen_at == NOW + 77


async def test_revoke_all_sessions_except_one_and_count_active(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    admin = await make_admin(sessionmaker)
    other_admin = await make_admin(sessionmaker, "bob")
    keep = await open_session(sessionmaker, admin.id)
    await open_session(sessionmaker, admin.id)
    await open_session(sessionmaker, admin.id)
    bobs = await open_session(sessionmaker, other_admin.id)
    async with read_session(sessionmaker) as s:
        assert await auth.count_active_sessions(s, admin.id, now=NOW, policy=POLICY) == 3
    async with write_tx(sessionmaker) as s:
        assert (
            await auth.revoke_all_sessions(s, admin.id, NOW + 1, except_id_hash=keep.id_hash) == 2
        )
    async with read_session(sessionmaker) as s:
        assert await auth.count_active_sessions(s, admin.id, now=NOW + 1, policy=POLICY) == 1
        assert await auth.count_active_sessions(s, other_admin.id, now=NOW + 1, policy=POLICY) == 1
        # an expired session is not active
        far = NOW + POLICY.absolute_timeout_s
        assert await auth.count_active_sessions(s, admin.id, now=far, policy=POLICY) == 0
    bob_record = await record_of(sessionmaker, bobs.token)
    assert bob_record is not None and bob_record.revoked_at is None


async def test_logout_and_logout_everywhere_are_audited(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    admin = await make_admin(sessionmaker)
    one = await open_session(sessionmaker, admin.id)
    await open_session(sessionmaker, admin.id)
    async with write_tx(sessionmaker) as s:
        await auth.logout(
            s,
            admin_id=admin.id,
            username="alice",
            id_hash=one.id_hash,
            now=NOW + 1,
            ip="203.0.113.5",
        )
        revoked = await auth.logout_everywhere(
            s, admin.id, actor=f"admin:{admin.id}", now=NOW + 2, ip="203.0.113.5"
        )
    assert revoked == 1  # the first one was already revoked
    async with read_session(sessionmaker) as s:
        audits = [
            (r.actor, r.action)
            for r in (await s.execute(select(AuditLog).order_by(AuditLog.id))).scalars()
        ]
    assert (f"admin:{admin.id}", "auth.logout") in audits
    assert (f"admin:{admin.id}", "auth.logout_all") in audits


async def test_revoke_for_ip_mismatch_audits_both_addresses(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    admin = await make_admin(sessionmaker)
    new = await open_session(sessionmaker, admin.id, ip="203.0.113.5")
    record = await record_of(sessionmaker, new.token)
    assert record is not None
    async with write_tx(sessionmaker) as s:
        await auth.revoke_for_ip_mismatch(
            s, record, new_ip="203.0.113.99", now=NOW + 9, request_id="req123"
        )
    after = await record_of(sessionmaker, new.token)
    assert after is not None and after.revoked_at == NOW + 9
    async with read_session(sessionmaker) as s:
        row = (
            await s.execute(select(AuditLog).where(AuditLog.action == "auth.session_ip_mismatch"))
        ).scalar_one()
    assert row.actor == f"admin:{admin.id}" and row.ip == "203.0.113.99"
    assert row.request_id == "req123"
    assert "203.0.113.5" in (row.summary or "") and "203.0.113.99" in (row.summary or "")


async def test_list_admins_summary(sessionmaker: async_sessionmaker[AsyncSession]) -> None:
    admin = await make_admin(sessionmaker)
    await open_session(sessionmaker, admin.id)
    async with read_session(sessionmaker) as s:
        rows = await auth.list_admins(s, now=NOW, policy=POLICY)
    assert [(r.username, r.active_sessions, r.locked_until) for r in rows] == [("alice", 1, None)]
