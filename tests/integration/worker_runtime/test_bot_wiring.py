"""The worker wires the one bot: admin ids from the DB, the user side, no real Telegram."""

from __future__ import annotations

from mtpanel.db.engine import write_tx
from mtpanel.domain import telegram_admins as ta
from mtpanel.worker.admin_bot import AdminBotLoop
from tests.integration.worker_runtime.conftest import Harness


async def test_the_worker_reads_the_admin_ids_from_the_database(harness: Harness) -> None:
    worker = harness.new_worker()
    loop = worker.admin_bot
    assert isinstance(loop, AdminBotLoop)
    ids = loop._admin_ids_factory
    assert isinstance(ids, ta.DbAdminIds)
    assert ids() == ()  # the file has none
    async with write_tx(harness.sm) as session:
        await ta.set_admin_ids(session, [555], actor="admin:1", now=harness.clock.now())
    harness.clock.advance(ta.CACHE_TTL_S)
    await ids.refresh()
    assert ids() == (555,)


async def test_the_same_loop_serves_the_users(harness: Harness) -> None:
    loop = harness.new_worker().admin_bot
    assert isinstance(loop, AdminBotLoop)
    assert loop.core._user_side is not None
    assert loop._user_side is True
