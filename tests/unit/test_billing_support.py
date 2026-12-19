"""Helpers shared by the ``test_billing_*`` modules, plus tests of the helpers themselves.

Every test works at "now" = 2026-10-07 09:00 Moscow time (``tests.unit.test_domain_support``).
``worker_cut`` is the cut statement of design 7.4 written down once, so the race tests exercise the
exact SQL the expiry worker will run.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import date
from typing import Any

from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from mtpanel.db.models import Notification, Payment, Plan, SubscriptionPeriod, User
from mtpanel.db.seed import ensure_system_plans
from mtpanel.domain import billing
from mtpanel.timeutil import FakeClock, expiry_ts
from tests.unit.test_domain_support import (
    ACTOR,
    START,
    TODAY,
    make_clock,
    make_plan,
    make_user,
)

__all__ = [
    "ACTOR",
    "START",
    "TODAY",
    "Cast",
    "Notifier",
    "add_notification",
    "all_rows",
    "make_cast",
    "make_clock",
    "renew_args",
    "worker_cut",
]


@dataclass
class Cast:
    """Plans and users used by the billing tests."""

    month: Plan
    quarter: Plan
    days: Plan
    free: Plan
    trial: Plan
    import_plan: Plan
    alice: User  # month plan, expires 2026-11-07 (in the future)
    bob: User  # month plan, expired 2026-09-30 (lapsed)
    carol: User  # free plan, no expiry


async def make_cast(session: AsyncSession) -> Cast:
    """Create the plans and three users; everything is flushed, nothing committed."""
    month = await make_plan(session, code="m1", name="Месяц", price_minor=30000)
    quarter = await make_plan(
        session, code="m3", name="3 месяца", period_count=3, price_minor=80000
    )
    days = await make_plan(
        session, code="d10", name="10 дней", period_unit="day", period_count=10, price_minor=10000
    )
    free = await make_plan(
        session,
        code="free",
        name="Бесплатный",
        kind="free",
        devices=None,
        period_unit=None,
        period_count=None,
        price_minor=0,
    )
    trial = await make_plan(
        session,
        code="trial",
        name="Пробный",
        kind="trial",
        period_unit="day",
        period_count=3,
        price_minor=0,
    )
    imported = (await ensure_system_plans(session, now=int(START.timestamp())))["import"]
    alice = await make_user(session, month, "alice", expires_on=date(2026, 11, 7))
    bob = await make_user(session, month, "bob", expires_on=date(2026, 9, 30))
    carol = await make_user(session, free, "carol", expires_on=None)
    await session.flush()
    return Cast(month, quarter, days, free, trial, imported, alice, bob, carol)


def renew_args(plan: Plan, new_date: date | None, **extra: Any) -> dict[str, Any]:
    """Keyword arguments of a plain cash renewal; ``extra`` overrides any of them."""
    args: dict[str, Any] = {
        "plan_id": plan.id,
        "new_date": new_date,
        "amount_minor": plan.price_minor,
        "method": "cash",
        "paid_on": TODAY,
        "enable_access": False,
        "payer_note": None,
        "comment": None,
        "actor": ACTOR,
    }
    args.update(extra)
    return args


class Notifier:
    """A recording :class:`billing.UserNotifier` (optionally failing)."""

    def __init__(self, *, fail: Exception | None = None) -> None:
        self.calls: list[tuple[int, int | None, int]] = []
        self.period_ids: list[int | None] = []
        self.fail = fail

    async def renewed(
        self, session: AsyncSession, user: User, new_expires_at: int | None, now: int
    ) -> None:
        self.calls.append((user.id, new_expires_at, now))
        self.period_ids.append(
            await session.scalar(
                select(SubscriptionPeriod.id)
                .where(SubscriptionPeriod.user_id == user.id)
                .order_by(SubscriptionPeriod.id.desc())
                .limit(1)
            )
        )
        if self.fail is not None:
            raise self.fail


async def add_notification(
    session: AsyncSession,
    user: User,
    *,
    key: str,
    ref_expires_at: int | None,
    status: str = "pending",
    template: str = "user.reminder",
) -> int:
    """Insert a notification row directly (the outbox API renders templates; not needed here)."""
    row = Notification(
        channel="email_user",
        recipient="user@example.com",
        user_id=user.id,
        template_key=template,
        context_json="{}",
        ref_expires_at=ref_expires_at,
        body="text",
        dedup_key=key,
        status=status,
        not_before=0,
        created_at=int(START.timestamp()),
    )
    session.add(row)
    await session.flush()
    return row.id


async def worker_cut(session: AsyncSession, now: int) -> list[tuple[int, int]]:
    """The expiry worker's cut statement (design 7.4), without the notification part.

    Returns ``[(user_id, expires_at), ...]`` of the users it cut.
    """
    result = await session.execute(
        text(
            "UPDATE users SET rev = rev + 1, expiry_applied_at = expires_at, updated_at = :now "
            "WHERE status = 'active' AND is_system = 0 AND expires_at IS NOT NULL "
            "AND expires_at <= :now "
            "AND (expiry_applied_at IS NULL OR expiry_applied_at <> expires_at) "
            "RETURNING id, expires_at"
        ),
        {"now": now},
    )
    return [(int(row[0]), int(row[1])) for row in result.all()]


async def all_rows(session: AsyncSession, model: Any) -> list[Any]:
    return list((await session.scalars(select(model).order_by(model.id))).all())


# --- tests of the helpers ------------------------------------------------------------------------


async def test_cast_shape(session: AsyncSession) -> None:
    cast = await make_cast(session)
    assert cast.alice.expires_at == expiry_ts(date(2026, 11, 7))
    assert cast.bob.expires_at == expiry_ts(date(2026, 9, 30)) < START.timestamp()
    assert cast.carol.expires_at is None
    assert cast.import_plan.code == "import"
    assert len(await all_rows(session, Payment)) == 0


async def test_worker_cut_matches_the_design_statement(session: AsyncSession) -> None:
    cast = await make_cast(session)
    now = int(START.timestamp())
    assert await worker_cut(session, now) == [(cast.bob.id, cast.bob.expires_at)]
    assert await worker_cut(session, now) == []  # idempotent: expiry_applied_at == expires_at
    await session.refresh(cast.bob)
    assert cast.bob.expiry_applied_at == cast.bob.expires_at


def test_clock_helper() -> None:
    assert isinstance(make_clock(), FakeClock)
    assert billing.UNSET is billing.UNSET
