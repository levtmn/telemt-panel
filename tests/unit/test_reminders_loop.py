"""``worker.reminders.ReminderLoop`` and the runtime registration of the two new loops."""

from __future__ import annotations

from datetime import date, datetime

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from mtpanel.db.engine import write_tx
from mtpanel.db.models import Notification
from mtpanel.domain import user_notices as un
from mtpanel.timeutil import MSK, FakeClock
from mtpanel.worker import runtime
from mtpanel.worker.reminders import LOOP_REMINDERS, REMINDERS_PERIOD_S, ReminderLoop
from tests.unit.test_domain_support import make_plan, make_user

NOW = int(datetime(2026, 10, 7, 12, 0, tzinfo=MSK).timestamp())

SM = async_sessionmaker[AsyncSession]


async def setup(sm: SM) -> None:
    async with write_tx(sm) as session:
        await un.ensure_default_reminder_rules(session)
        plan = await make_plan(session)
        await make_user(session, plan, "ivan", expires_on=date(2026, 10, 8), email="i@x.org")


async def count(sm: SM) -> int:
    async with sm() as session:
        return int(await session.scalar(select(func.count()).select_from(Notification)) or 0)


async def test_step_queues_once_across_passes_and_restarts(sessionmaker: SM) -> None:
    await setup(sessionmaker)
    clock = FakeClock(NOW)
    loop = ReminderLoop(sessionmaker, clock)
    assert await loop.step() is True
    assert loop.last_report is not None
    assert loop.last_report.queued == 1
    clock.advance(300)
    assert await loop.step() is True
    assert await ReminderLoop(sessionmaker, clock).step() is True  # a restarted worker
    assert await count(sessionmaker) == 1
    assert loop.passes == 2


async def test_a_user_rule_on_the_expired_template_is_skipped(sessionmaker: SM) -> None:
    from sqlalchemy import update

    from mtpanel.db.models import ReminderRule

    await setup(sessionmaker)
    async with write_tx(sessionmaker) as session:
        await session.execute(update(ReminderRule).values(template_key=un.TPL_USER_EXPIRED))
    loop = ReminderLoop(sessionmaker, FakeClock(NOW))
    assert await loop.step() is True
    assert await count(sessionmaker) == 0  # 'expired' must never go out on a running subscription
    assert loop.last_report is not None
    assert loop.last_report.queued == 0


async def test_step_before_the_window_queues_nothing(sessionmaker: SM) -> None:
    await setup(sessionmaker)
    loop = ReminderLoop(sessionmaker, FakeClock(NOW - 1))
    await loop.step()
    assert await count(sessionmaker) == 0


async def test_a_busy_database_gives_false(sessionmaker: SM, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    import sqlite3

    from sqlalchemy.exc import OperationalError

    async def busy(*_a: object, **_k: object) -> None:
        raise OperationalError("x", None, sqlite3.OperationalError("database is locked"))

    monkeypatch.setattr("mtpanel.worker.reminders.plan_reminders", busy)
    loop = ReminderLoop(sessionmaker, FakeClock(NOW))
    assert await loop.step() is False


def test_the_period_is_five_minutes() -> None:
    assert REMINDERS_PERIOD_S == 300
    assert LOOP_REMINDERS == "reminders"
    assert runtime.ALLOWANCES_S["reminders"] > REMINDERS_PERIOD_S
    assert runtime.ALLOWANCES_S["expiry"] > 60
    assert "expiry" in runtime.CRITICAL_LOOPS
    assert "reminders" not in runtime.CRITICAL_LOOPS


# ---------------------------------------------------------------------------------------------
# Shadow mode: the panel only observes, the old system still mails the users (control, 2026-11-15)
# ---------------------------------------------------------------------------------------------


async def _set_mode(sm: SM, mode: str, status: str = "active") -> None:
    from sqlalchemy import update

    from mtpanel.db.models import Node

    async with write_tx(sm) as session:
        await session.execute(update(Node).values(mode=mode, status=status))


async def test_nothing_is_queued_for_users_while_every_node_only_observes(sessionmaker: SM) -> None:
    from tests.unit.test_domain_support import make_node

    await setup(sessionmaker)
    async with write_tx(sessionmaker) as session:
        await make_node(session)
    await _set_mode(sessionmaker, "observe")
    loop = ReminderLoop(sessionmaker, FakeClock(NOW))
    assert await loop.step() is True
    assert await count(sessionmaker) == 0  # not even a suppressed row: nothing may leak later
    async with sessionmaker() as session:
        assert await un.user_messages_allowed(session) is False

    await _set_mode(sessionmaker, "managed")
    assert await loop.step() is True
    assert await count(sessionmaker) == 1


async def test_the_setting_overrides_the_automatic_rule(sessionmaker: SM) -> None:
    import json

    from mtpanel.db.models import Setting
    from tests.unit.test_domain_support import make_node

    await setup(sessionmaker)
    async with write_tx(sessionmaker) as session:
        await make_node(session)
    await _set_mode(sessionmaker, "observe")

    async def force(value: object) -> bool:
        async with write_tx(sessionmaker) as session:
            await session.merge(
                Setting(key=un.USER_MESSAGES_KEY, value_json=json.dumps(value), updated_at=NOW)
            )
        async with sessionmaker() as session:
            return await un.user_messages_allowed(session)

    assert await force("on") is True
    assert await force("off") is False
    assert await force("auto") is False  # anything else: the automatic rule (observe only)
    assert await force(1) is False
    await _set_mode(sessionmaker, "managed")
    assert await force("off") is False
    assert await force("auto") is True
    # a removed node does not count: no live node at all means a fresh installation (allowed)
    await _set_mode(sessionmaker, "observe", status="removed")
    assert await force("auto") is True
