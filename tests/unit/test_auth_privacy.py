# ruff: noqa: PT018  (narrowing asserts)
"""What a failed login may leave behind in the database (design 11.3, 11.4).

The user-name field is the one place where a mistyped *password* can end up in the audit trail, so
the rules for storing a name are pinned here: existing administrators and short name-like strings
are recorded, everything else is withheld.
"""

from __future__ import annotations

import random

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from mtpanel.db.engine import read_session, write_tx
from mtpanel.db.models.admin import AuditLog, LoginAttempt
from mtpanel.domain import auth
from tests.unit.test_auth_domain import NOW, PASSWORD, POLICY, attempt, make_admin
from tests.unit.test_web_harness import fast_argon2  # noqa: F401  (autouse fixture)


async def stored(sm: async_sessionmaker[AsyncSession]) -> tuple[list[str | None], str]:
    async with read_session(sm) as s:
        names = [a.username for a in (await s.execute(select(LoginAttempt))).scalars()]
        audit = " ".join(
            f"{r.summary} {r.diff_json}" for r in (await s.execute(select(AuditLog))).scalars()
        )
    return names, audit


@pytest.mark.parametrize(
    "pasted",
    [
        "correcthorsebattery",  # a lowercase password matches the name pattern
        "abcdefghijkl",  # exactly the minimum password length
        "  abcdefghij  ",  # padding does not make a password short
        "ＡＢＣＤＥＦＧＨＩＪＫＬ",  # full-width letters normalise to a name-like string
        "a" * 40,
        "correct.horse-battery_9",
    ],
)
async def test_a_password_typed_into_the_username_field_is_not_persisted(
    sessionmaker: async_sessionmaker[AsyncSession], pasted: str
) -> None:
    await make_admin(sessionmaker)
    gate, outcome = await attempt(sessionmaker, username=pasted, password="whatever")
    assert gate.allowed and outcome is not None and not outcome.success
    names, audit = await stored(sessionmaker)
    assert names == [None]
    for fragment in (pasted.strip(), auth.normalize_username(pasted), pasted.strip().lower()):
        assert fragment not in audit
    assert "(имя не сохранено)" in audit


async def test_short_unknown_names_are_still_recorded(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    await make_admin(sessionmaker)
    await attempt(sessionmaker, username="mallory", password="whatever")
    below_minimum = "abcdefghijk"  # 11 characters
    await attempt(sessionmaker, username=below_minimum, password="whatever")
    names, audit = await stored(sessionmaker)
    assert names == ["mallory", below_minimum]
    assert "mallory" in audit


async def test_a_long_name_is_recorded_when_it_belongs_to_an_administrator(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    """The account lockout counts failures per recorded name, so real names must be kept."""
    long_name = "alexander.petrov.admin"
    async with write_tx(sessionmaker) as s:
        await auth.create_admin(s, username=long_name, password=PASSWORD, actor="cli", now=NOW)
    gate, outcome = await attempt(sessionmaker, username=long_name.upper(), password="wrong")
    assert gate.admin_id is not None and outcome is not None and not outcome.success
    names, _ = await stored(sessionmaker)
    assert names == [long_name]


async def test_the_minimum_length_of_the_policy_decides(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    from mtpanel.config import SessionPolicy

    await make_admin(sessionmaker)
    policy = SessionPolicy(min_password_len=20)
    nineteen, twenty = "correcthorsebattery", "correcthorsebattery1"
    await attempt(sessionmaker, username=nineteen, password="x", policy=policy)
    await attempt(sessionmaker, username=twenty, password="x", policy=policy)
    names, _ = await stored(sessionmaker)
    assert names == ["correcthorsebattery", None]


def password_like_samples(count: int, seed: int) -> list[str]:
    """Strings a person could type into the user-name field: names, passwords, pasted junk."""
    rnd = random.Random(seed)
    words = ["correct", "horse", "battery", "staple", "Summer", "2026", "qwerty", "admin", "root"]
    samples: list[str] = []
    for _ in range(count):
        kind = rnd.randrange(6)
        if kind == 0:  # a passphrase
            text = rnd.choice(["-", " ", ".", "_", ""]).join(
                rnd.choices(words, k=rnd.randint(2, 4))
            )
        elif kind == 1:  # random name-like characters
            text = "".join(
                rnd.choices("abcdefghijklmnopqrstuvwxyz0123456789._-", k=rnd.randint(1, 40))
            )
        elif kind == 2:  # the same with capitals and padding
            text = (
                " " * rnd.randint(0, 5)
                + rnd.choice(words).upper()
                + rnd.choice(words)
                + " " * rnd.randint(0, 5)
            )
        elif kind == 3:  # full-width letters fold to ASCII under NFKC
            text = "".join(chr(0xFF41 + rnd.randrange(26)) for _ in range(rnd.randint(1, 30)))
        elif kind == 4:  # arbitrary printable characters
            text = "".join(chr(rnd.randrange(0x20, 0x250)) for _ in range(rnd.randint(1, 30)))
        else:  # whitespace only or empty
            text = " " * rnd.randint(0, 20)
        samples.append(text)
    return samples


async def test_a_sweep_of_password_like_strings_never_leaves_a_password_sized_name_behind(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    """Randomised version of the rule: anything as long as a password is withheld (unless it is an
    administrator's name), anything stored is a valid short name, and no fragment of a withheld
    string appears anywhere in the attempt table or the audit trail."""
    await make_admin(sessionmaker)
    samples = password_like_samples(300, seed=20261013)
    minimum = auth_policy_minimum()
    for i, raw in enumerate(samples):
        gate, outcome = await attempt(
            sessionmaker, username=raw, password="whatever", ip=f"2001:db8::{i:x}"
        )
        assert gate.allowed and outcome is not None and not outcome.success
    names, audit = await stored(sessionmaker)
    assert len(names) == len(samples)
    recorded = {n for n in names if n is not None}
    for raw, name in zip(samples, names, strict=True):
        folded = auth.normalize_username(raw)
        if folded == "alice":
            assert name == "alice"
        elif name is not None:
            assert auth.USERNAME_RE.fullmatch(name) and name == folded and len(raw) < minimum
        else:
            assert len(raw) >= minimum or auth.USERNAME_RE.fullmatch(folded) is None
        # (the same text may legitimately be stored for another, shorter spelling of it)
        if name is None and len(folded) >= 8 and folded not in recorded:
            assert folded not in audit and raw.strip() not in audit, raw


def auth_policy_minimum() -> int:
    return POLICY.min_password_len
