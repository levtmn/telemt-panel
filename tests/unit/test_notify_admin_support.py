"""Helpers of the notify_admin unit tests: rows in every state, audit probes."""

from __future__ import annotations

from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from mtpanel.db.engine import read_session, write_tx
from mtpanel.db.models import AuditLog, Notification

NOW = 1_800_000_000
CHAT = "777000111"
_counter = 0


def make_row(**fields: Any) -> Notification:
    global _counter
    _counter += 1
    values: dict[str, Any] = {
        "channel": "tg_admin",
        "recipient": CHAT,
        "template_key": "admin.alert_fired",
        "context_json": "{}",
        "body": "Сервер не отвечает",
        "dedup_key": f"unit:{_counter}",
        "status": "pending",
        "priority": 3,
        "not_before": NOW - 100,
        "attempts": 0,
        "created_at": NOW - 100,
    } | fields
    return Notification(**values)


async def add_row(sm: async_sessionmaker[AsyncSession], **fields: Any) -> int:
    async with write_tx(sm) as s:
        row = make_row(**fields)
        s.add(row)
        await s.flush()
        return row.id


async def fetch(sm: async_sessionmaker[AsyncSession], row_id: int) -> Notification:
    async with read_session(sm) as s:
        row = await s.get(Notification, row_id)
        assert row is not None
        s.expunge(row)
        return row


async def audits(sm: async_sessionmaker[AsyncSession], action: str | None = None) -> list[AuditLog]:
    async with read_session(sm) as s:
        stmt = select(AuditLog).order_by(AuditLog.id)
        if action:
            stmt = stmt.where(AuditLog.action == action)
        return list((await s.execute(stmt)).scalars())
