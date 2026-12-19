"""The link-code e-mail: the journal never holds the code, the sender renders the real one."""

# ruff: noqa: PT018

from __future__ import annotations

import json
from datetime import date
from typing import Any

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from mtpanel.crypto import CryptoError
from mtpanel.db.engine import read_session, write_tx
from mtpanel.db.models import Notification
from mtpanel.domain import telegram_users as tg
from mtpanel.domain.outbox import AdminRecipients, run_sender_once
from mtpanel.worker.notify import SenderLoop
from tests.unit.test_domain_support import make_box, make_clock, make_plan, make_user
from tests.unit.test_outbox_support import FakeChannel

SM = async_sessionmaker[AsyncSession]
BOX = make_box()
TGID = 555_000_111


async def issue(sm: SM) -> tuple[str, int]:
    async with write_tx(sm) as session:
        plan = await make_plan(session)
        await make_user(
            session, plan, "ivan", email="ivan@example.com", expires_on=date(2026, 12, 1)
        )
        await tg.start_link(session, TGID, "ivan@example.com", make_clock().now(), box=BOX)
    async with read_session(sm) as session:
        row = (await session.scalars(select(Notification))).one()
        code = tg.open_code(BOX, json.loads(row.context_json)["code_enc"], int(row.dedup_key[7:]))
        return code, row.id


async def stored(sm: SM) -> Notification:
    async with read_session(sm) as session:
        return (
            await session.scalars(
                select(Notification).where(Notification.dedup_key.like("tglink:%"))
            )
        ).one()


async def test_the_stored_row_is_masked_and_the_sender_sends_the_real_code(
    sessionmaker: SM,
) -> None:
    code, _ = await issue(sessionmaker)
    row = await stored(sessionmaker)
    for text in (row.body, row.subject or "", row.context_json, row.last_error or ""):
        assert code not in text
    assert "******" in row.body
    channel = FakeChannel()
    now = make_clock().now()
    report = await run_sender_once(
        sessionmaker,
        {"email_user": channel},
        now,
        recipients=AdminRecipients(),
        secret_opener=lambda n, ctx: tg.open_code(BOX, ctx["code_enc"], int(n.dedup_key[7:])),
    )
    assert report.sent == 1
    (message,) = channel.sent
    assert code in message.body and "******" not in message.body
    assert message.recipient == "ivan@example.com"
    after = await stored(sessionmaker)  # sending does not write the code back
    assert code not in after.body and code not in after.context_json


async def test_without_an_opener_the_code_is_not_sent(sessionmaker: SM) -> None:
    await issue(sessionmaker)
    channel = FakeChannel()
    report = await run_sender_once(
        sessionmaker, {"email_user": channel}, make_clock().now(), recipients=AdminRecipients()
    )
    assert report.sent == 0 and channel.sent == []
    assert report.failed == 1


async def test_the_workers_sender_loop_opens_the_code(sessionmaker: SM) -> None:
    code, _ = await issue(sessionmaker)
    channel = FakeChannel()
    loop = SenderLoop(
        sessionmaker,
        make_clock(),
        AdminRecipients,
        secret_box=BOX,
        channels_factory=lambda _config: {"email_user": channel},
    )
    await loop.step()
    (message,) = channel.sent
    assert code in message.body


async def test_a_wrong_key_or_a_moved_row_cannot_open_the_code(sessionmaker: SM) -> None:
    await issue(sessionmaker)
    row = await stored(sessionmaker)
    sealed = json.loads(row.context_json)["code_enc"]
    with pytest.raises(CryptoError):
        tg.open_code(make_box(bytes(range(1, 33))), sealed, int(row.dedup_key[7:]))
    with pytest.raises(CryptoError):
        tg.open_code(BOX, sealed, 999)


async def test_the_journal_page_never_shows_the_code(sessionmaker: SM) -> None:
    from tests.integration.ui_notifications.conftest import (  # noqa: F401
        build_env,
        logged_in,
        notify_settings,
        session_csrf,
    )

    code, nid = await issue(sessionmaker)
    env: Any = await build_env(sessionmaker, notify_settings())
    async with logged_in(env) as client:
        for url in ("/notifications", f"/notifications/{nid}"):
            page = (await client.get(url)).text
            assert code not in page
        detail = (await client.get(f"/notifications/{nid}")).text
        assert "******" in detail
