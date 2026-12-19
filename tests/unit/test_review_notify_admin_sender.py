"""A failing admin test message must not break the sender or spawn extra messages."""

from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from mtpanel.channels import ChannelError, OutgoingMessage
from mtpanel.config import Settings
from mtpanel.db.engine import read_session, write_tx
from mtpanel.db.models import Notification, Setting
from mtpanel.domain import notify_admin as na
from mtpanel.domain import outbox
from mtpanel.domain.outbox import AdminRecipients
from mtpanel.worker.notify import BOT_TOKEN_KEY

Sm = async_sessionmaker[AsyncSession]
NOW = 1_800_000_000
SETTINGS = Settings.model_validate(
    {
        "env": "dev",
        "telegram": {"admin_chat_id": 777000111},
        "smtp": {
            "host": "smtp.example.com",
            "from_addr": "panel@example.com",
            "admin_to": ["boss@example.com"],
        },
    }
)


class Failing:
    async def send(self, message: OutgoingMessage) -> str:
        raise ChannelError("permanent", "chat not found")


async def test_a_failed_telegram_test_does_not_break_the_sender(sessionmaker: Sm) -> None:
    async with write_tx(sessionmaker) as s:
        s.add(Setting(key=BOT_TOKEN_KEY, value_json=None, value_enc=b"x", updated_at=NOW))
    async with write_tx(sessionmaker) as s:
        queued = await na.enqueue_test(
            s, kind="telegram", settings=SETTINGS, actor="admin:1", now=NOW
        )
    report = await outbox.run_sender_once(
        sessionmaker,
        {"tg_admin": Failing()},
        NOW + 1,
        recipients=AdminRecipients.from_settings(SETTINGS),
    )
    assert report.internal_errors == 0
    assert report.failed == 1
    async with read_session(sessionmaker) as s:
        row = await s.get(Notification, queued.notification_id)
        assert row is not None
        assert row.status == "failed"
        rows = (await s.execute(select(Notification))).scalars().all()
    # No e-mail copy (the test key has no e-mail template) and no "not delivered" notice.
    assert [(r.channel, r.template_key) for r in rows] == [("tg_admin", "admin.test")]
