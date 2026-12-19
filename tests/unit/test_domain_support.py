"""Helpers shared by the ``test_domain_*`` modules, plus tests of the helpers themselves.

It lives under ``tests/unit/test_domain_*.py`` (the glob this package owns) but only holds
factories: ``bulk_create_users`` builds thousands of users with one multi-row INSERT, and
``QueryCounter`` counts the statements an operation sends to SQLite.
"""

from __future__ import annotations

from datetime import date, datetime
from types import TracebackType
from typing import Any

import pytest
from sqlalchemy import event, func, insert, select
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession

from mtpanel.config import Settings
from mtpanel.crypto import SecretBox
from mtpanel.db.models import AuditLog, EntryPoint, Plan, User
from mtpanel.domain import entry_points as entry_points_domain
from mtpanel.domain import nodes as nodes_domain
from mtpanel.domain import plans as plans_domain
from mtpanel.domain import users as users_domain
from mtpanel.domain.nodes import NodeRow
from mtpanel.timeutil import MSK, FakeClock, expiry_ts

ACTOR = "admin:1"
SECRET_A = "00112233445566778899aabbccddeeff"
SECRET_B = "ffeeddccbbaa99887766554433221100"
SECRET_C = "0123456789abcdef0123456789abcdef"

#: 2026-10-07 09:00 Moscow time (06:00 UTC): the "now" of every domain test.
START = datetime(2026, 10, 7, 9, 0, tzinfo=MSK)
TODAY = date(2026, 10, 7)


def make_clock() -> FakeClock:
    return FakeClock(START)


def make_settings() -> Settings:
    return Settings(env="dev")


def make_box(key: bytes | None = None) -> SecretBox:
    return SecretBox(key if key is not None else bytes(range(32)))


async def make_plan(
    session: AsyncSession,
    *,
    code: str = "paid-1",
    name: str = "Платный (1 мес, 3 устройства)",
    kind: str = "paid",
    devices: int | None = 3,
    period_unit: str | None = "month",
    period_count: int | None = 1,
    price_minor: int = 30000,
    **extra: Any,
) -> Plan:
    return await plans_domain.create_plan(
        session,
        actor=ACTOR,
        code=code,
        name=name,
        kind=kind,
        devices=devices,
        period_unit=period_unit,
        period_count=period_count,
        price_minor=price_minor,
        clock=make_clock(),
        **extra,
    )


async def make_user(
    session: AsyncSession,
    plan: Plan,
    username: str = "alice",
    *,
    display_name: str | None = None,
    clock: FakeClock | None = None,
    **extra: Any,
) -> User:
    return await users_domain.create_user(
        session,
        actor=ACTOR,
        username=username,
        display_name=display_name or username.title(),
        plan_id=plan.id,
        clock=clock or make_clock(),
        **extra,
    )


async def make_node(
    session: AsyncSession,
    *,
    name: str = "node-a",
    public_ipv4: str = "8.8.8.8",
    awg_ip: str = "10.66.0.11",
    tls_domain: str = "www.example.com",
    **extra: Any,
) -> NodeRow:
    return await nodes_domain.create_node(
        session,
        actor=ACTOR,
        name=name,
        public_ipv4=public_ipv4,
        awg_ip=awg_ip,
        tls_domain=tls_domain,
        settings=make_settings(),
        clock=make_clock(),
        **extra,
    )


async def make_entry(
    session: AsyncSession,
    node_id: int,
    *,
    host: str = "proxy.example.com",
    port: int = 443,
    kind: str = "direct",
    label: str = "Основной",
    tls_domain: str = "www.example.com",
    **extra: Any,
) -> EntryPoint:
    return await entry_points_domain.create_entry_point(
        session,
        actor=ACTOR,
        node_id=node_id,
        kind=kind,
        label=label,
        host=host,
        port=port,
        tls_domain=tls_domain,
        clock=make_clock(),
        **extra,
    )


async def audit_rows(session: AsyncSession, action: str | None = None) -> list[AuditLog]:
    stmt = select(AuditLog).order_by(AuditLog.id)
    if action is not None:
        stmt = stmt.where(AuditLog.action == action)
    return list((await session.scalars(stmt)).all())


async def audit_text(session: AsyncSession) -> str:
    """Everything the audit log holds, as one string (for "no secret in here" assertions)."""
    return "\n".join(
        f"{row.action}|{row.summary}|{row.diff_json}" for row in await audit_rows(session)
    )


async def bulk_create_users(
    session: AsyncSession,
    count: int,
    *,
    plan_id: int,
    now: int,
    prefix: str = "user",
    start: int = 0,
    categories: tuple[str | None, ...] = (None, "друзья", "работа", "семья"),
) -> list[int]:
    """Insert ``count`` active users with one multi-row INSERT; returns their ids.

    Users are deterministic: ``{prefix}{i:05d}``, secret ``i`` as 32 hex digits, a rotating
    category, an expiry that cycles through "none", yesterday, today and 1..30 days ahead.
    """
    today = TODAY
    rows: list[dict[str, Any]] = []
    for i in range(start, start + count):
        slot = i % 34
        if slot == 0:
            expires_at = None
        elif slot == 1:
            expires_at = expiry_ts(date.fromordinal(today.toordinal() - 1))
        else:
            expires_at = expiry_ts(date.fromordinal(today.toordinal() + slot - 2))
        rows.append(
            {
                "username": f"{prefix}{i:05d}",
                "display_name": f"Пользователь {i:05d}",
                "is_system": False,
                "status": "active",
                "category": categories[i % len(categories)],
                "plan_id": plan_id,
                "secret": f"{i + 1:032x}",
                "expires_at": expires_at,
                "expiry_nonstandard": False,
                "rev": 1,
                "email": f"{prefix}{i:05d}@example.com",
                "notify_email": True,
                "notify_telegram": True,
                "created_at": now - (count - i),
                "updated_at": now,
            }
        )
    await session.execute(insert(User), rows)
    ids = (
        await session.scalars(
            select(User.id).where(User.username.like(f"{prefix}%")).order_by(User.id)
        )
    ).all()
    return list(ids)


class QueryCounter:
    """Collect the SQL statements the engine executes while the ``with`` block runs."""

    def __init__(self, engine: AsyncEngine) -> None:
        self._engine = engine.sync_engine
        self.statements: list[str] = []

    def _on_execute(self, *args: Any) -> None:
        self.statements.append(str(args[2]))

    def __enter__(self) -> QueryCounter:
        event.listen(self._engine, "before_cursor_execute", self._on_execute)
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        event.remove(self._engine, "before_cursor_execute", self._on_execute)

    @property
    def selects(self) -> list[str]:
        return [s for s in self.statements if s.lstrip().upper().startswith("SELECT")]

    @property
    def writes(self) -> list[str]:
        return [
            s
            for s in self.statements
            if s.lstrip().upper().startswith(("INSERT", "UPDATE", "DELETE"))
        ]


# ---------------------------------------------------------------------------
# Tests of the helpers
# ---------------------------------------------------------------------------


async def test_bulk_create_users_is_fast_and_distinct(session: AsyncSession) -> None:
    plan = await make_plan(session)
    ids = await bulk_create_users(session, 500, plan_id=plan.id, now=make_clock().now())
    assert len(ids) == len(set(ids)) == 500
    secrets = set((await session.scalars(select(User.secret))).all())
    assert len(secrets) == 500
    usernames = set((await session.scalars(select(User.username))).all())
    assert len(usernames) == 500


async def test_bulk_create_users_can_be_called_twice(session: AsyncSession) -> None:
    plan = await make_plan(session)
    await bulk_create_users(session, 10, plan_id=plan.id, now=make_clock().now(), prefix="a")
    await bulk_create_users(session, 10, plan_id=plan.id, now=make_clock().now(), prefix="b")
    assert (await session.scalar(select(func.count(User.id)))) == 20


async def test_query_counter_counts_selects_and_writes(
    session: AsyncSession, engine: AsyncEngine
) -> None:
    with QueryCounter(engine) as counter:
        await session.execute(select(func.count(User.id)))
        await make_plan(session, code="x", name="X")
    assert len(counter.selects) >= 1
    assert len(counter.writes) >= 2  # the plan and its audit row


def test_make_box_round_trips() -> None:
    box = make_box()
    assert box.open_str(box.seal("hello", "ctx"), "ctx") == "hello"
    with pytest.raises(Exception, match="decryption failed"):
        make_box(bytes(range(1, 33))).open(box.seal("hello", "ctx"), "ctx")
