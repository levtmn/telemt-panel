"""Rows the application needs to exist; nothing else is ever seeded.

Admin-editable data (ordinary plans, reminder rules, notification templates) is created by
the panel flows themselves, not here.
"""

from __future__ import annotations

import time
from typing import Final

from sqlalchemy import select
from sqlalchemy.dialects.sqlite import insert
from sqlalchemy.ext.asyncio import AsyncSession

from mtpanel.db.enums import PlanKind
from mtpanel.db.models.billing import Plan

IMPORT_PLAN_CODE: Final = "import"
IMPORT_PLAN_NAME: Final = "Импорт (не назначен)"

TRIAL_PLAN_NAME: Final = "Пробный доступ"
#: Sorts after the import plan.
TRIAL_PLAN_SORT_ORDER: Final = 1001

#: Sorts after every ordinary plan (which default to ``sort_order`` 0).
IMPORT_PLAN_SORT_ORDER: Final = 1000


async def ensure_system_plans(session: AsyncSession, *, now: int | None = None) -> dict[str, Plan]:
    """Create the system plans if missing and return them by ``code``. Idempotent.

    The only system plan is ``import`` ('Импорт (не назначен)'): the home of users that came
    from legacy files or were accepted from a node without a known tariff (design 5.5, 7.3,
    12.1). It has no period, no device limit and price 0.

    Its ``kind`` is ``free``. The design never states it; ``free`` is the safe choice because
    the plan behaves like one (no limit, no price, no period to add) and because phase 2 bans
    self-renewal for free plans (design 7.6), so an unassigned user cannot renew through the bot
    until the admin picks a real tariff, which the renewal form requires anyway (design 7.3).
    It stays ``is_active`` so imports and "accept from node" can reference it and the admin
    can see it, but is not ``bot_visible``.

    An existing row is never modified, so an admin's edits survive. The insert is
    ``ON CONFLICT DO NOTHING`` on ``code``, which also makes a start-up race between the web
    and worker processes harmless. The caller commits (use it inside ``write_tx``).
    """
    stamp = int(time.time()) if now is None else now
    await session.execute(
        insert(Plan)
        .values(
            code=IMPORT_PLAN_CODE,
            name=IMPORT_PLAN_NAME,
            kind=PlanKind.FREE.value,
            devices=None,
            period_unit=None,
            period_count=None,
            price_minor=0,
            is_active=True,
            bot_visible=False,
            sort_order=IMPORT_PLAN_SORT_ORDER,
            created_at=stamp,
            updated_at=stamp,
        )
        .on_conflict_do_nothing(index_elements=["code"])
    )
    rows = await session.scalars(select(Plan).where(Plan.code == IMPORT_PLAN_CODE))
    return {plan.code: plan for plan in rows}


async def ensure_trial_plan(session: AsyncSession, code: str, *, now: int | None = None) -> Plan:
    """The system plan trial users get (``[trial] plan_code``), created when missing. Idempotent.

    ``kind`` is ``trial`` (the user's kind comes from the plan), one day, price 0, no device limit,
    active but not ``bot_visible`` (a trial cannot be bought). An existing row (an admin may have
    renamed it) is never modified; ``ON CONFLICT DO NOTHING`` makes a race of two processes
    harmless. The caller commits.
    """
    stamp = int(time.time()) if now is None else now
    await session.execute(
        insert(Plan)
        .values(
            code=code,
            name=TRIAL_PLAN_NAME,
            kind=PlanKind.TRIAL.value,
            devices=None,
            period_unit="day",
            period_count=1,
            price_minor=0,
            is_active=True,
            bot_visible=False,
            sort_order=TRIAL_PLAN_SORT_ORDER,
            created_at=stamp,
            updated_at=stamp,
        )
        .on_conflict_do_nothing(index_elements=["code"])
    )
    return (await session.execute(select(Plan).where(Plan.code == code))).scalar_one()
