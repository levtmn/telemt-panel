"""``ensure_system_plans``: the only seeded row is the 'Импорт (не назначен)' plan."""

from __future__ import annotations

import asyncio

import sqlalchemy as sa
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from mtpanel.db.base import Base
from mtpanel.db.engine import read_session, write_tx
from mtpanel.db.models import Plan
from mtpanel.db.seed import (
    IMPORT_PLAN_CODE,
    IMPORT_PLAN_NAME,
    ensure_system_plans,
)

SessionMaker = async_sessionmaker[AsyncSession]


async def _counts(sm: SessionMaker) -> dict[str, int]:
    async with read_session(sm) as s:
        return {
            name: (await s.execute(sa.text(f"SELECT count(*) FROM {name}"))).scalar_one()
            for name in Base.metadata.tables
        }


async def test_creates_the_import_plan(sessionmaker: SessionMaker) -> None:
    async with write_tx(sessionmaker) as s:
        plans = await ensure_system_plans(s, now=1_700_000_000)
    assert set(plans) == {IMPORT_PLAN_CODE}
    plan = plans[IMPORT_PLAN_CODE]
    assert plan.code == "import"
    assert plan.name == "Импорт (не назначен)" == IMPORT_PLAN_NAME
    assert plan.kind == "free"
    assert plan.devices is None
    assert plan.period_unit is None
    assert plan.period_count is None
    assert plan.price_minor == 0
    assert plan.currency == "RUB"
    assert plan.is_active is True
    assert plan.bot_visible is False
    assert plan.sort_order == 1000
    assert plan.created_at == plan.updated_at == 1_700_000_000
    assert plan.id is not None


async def test_is_idempotent(sessionmaker: SessionMaker) -> None:
    async with write_tx(sessionmaker) as s:
        first = (await ensure_system_plans(s, now=100))[IMPORT_PLAN_CODE]
    async with write_tx(sessionmaker) as s:
        second = (await ensure_system_plans(s, now=200))[IMPORT_PLAN_CODE]
        third = (await ensure_system_plans(s, now=300))[IMPORT_PLAN_CODE]
    assert first.id == second.id == third.id
    assert second.created_at == 100  # never rewritten
    async with read_session(sessionmaker) as s:
        assert (await s.execute(select(func.count()).select_from(Plan))).scalar_one() == 1


async def test_does_not_overwrite_admin_edits(sessionmaker: SessionMaker) -> None:
    async with write_tx(sessionmaker) as s:
        plan = (await ensure_system_plans(s, now=100))[IMPORT_PLAN_CODE]
        plan.name = "Переименовано"
        plan.is_active = False
        plan.sort_order = 5
    async with write_tx(sessionmaker) as s:
        again = (await ensure_system_plans(s, now=200))[IMPORT_PLAN_CODE]
    assert again.name == "Переименовано"
    assert again.is_active is False
    assert again.sort_order == 5
    assert again.updated_at == 100


async def test_seeds_nothing_else(sessionmaker: SessionMaker) -> None:
    assert set((await _counts(sessionmaker)).values()) == {0}  # a migrated DB starts empty
    async with write_tx(sessionmaker) as s:
        await ensure_system_plans(s)
    counts = await _counts(sessionmaker)
    assert counts.pop("plans") == 1
    assert set(counts.values()) == {0}


async def test_concurrent_start_up_creates_exactly_one_row(sessionmaker: SessionMaker) -> None:
    async def start() -> int:
        async with write_tx(sessionmaker) as s:
            return (await ensure_system_plans(s, now=1))[IMPORT_PLAN_CODE].id

    ids = await asyncio.gather(*(start() for _ in range(6)))
    assert len(set(ids)) == 1
    assert (await _counts(sessionmaker))["plans"] == 1


async def test_uses_the_wall_clock_when_now_is_omitted(sessionmaker: SessionMaker) -> None:
    async with write_tx(sessionmaker) as s:
        plan = (await ensure_system_plans(s))[IMPORT_PLAN_CODE]
    assert plan.created_at > 1_700_000_000


async def test_the_plan_can_own_users_without_a_period(sessionmaker: SessionMaker) -> None:
    """Imported users reference the plan and may have no expiry (design 12.1)."""
    from mtpanel.db.models import User

    async with write_tx(sessionmaker) as s:
        plan = (await ensure_system_plans(s, now=1))[IMPORT_PLAN_CODE]
        s.add(
            User(
                username="legacy",
                display_name="Legacy",
                status="active",
                plan_id=plan.id,
                secret="00112233445566778899aabbccddeeff",
                expires_at=None,
                created_at=1,
                updated_at=1,
            )
        )
    async with read_session(sessionmaker) as s:
        user = (await s.execute(select(User))).scalar_one()
        assert user.plan_id == plan.id
        assert user.expires_at is None
