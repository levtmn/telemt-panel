"""tg_user delivery: channel choice, observe mode, 403 -> blocked, e-mail copy, back to started."""

# ruff: noqa: PT018

from __future__ import annotations

from datetime import date, datetime

import pytest
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from mtpanel.channels import ChannelError
from mtpanel.channels.render import render
from mtpanel.db.engine import read_session, write_tx
from mtpanel.db.enums import NotificationChannel as Ch
from mtpanel.db.models import Node, Notification, ReminderRule, User
from mtpanel.domain import outbox
from mtpanel.domain import telegram_users as tg
from mtpanel.domain import user_notices as un
from mtpanel.timeutil import MSK
from tests.unit.test_domain_support import make_node, make_plan, make_user
from tests.unit.test_outbox_support import ADMIN, FakeChannel

SM = async_sessionmaker[AsyncSession]
TG = 555_000_111
ACTOR = "admin:1"


def at(y: int, mo: int, d: int, h: int = 0, mi: int = 0) -> int:
    return int(datetime(y, mo, d, h, mi, tzinfo=MSK).timestamp())


NOW = at(2026, 10, 7, 12, 0)

BLOCKED = "telegram HTTP 403: Forbidden: bot was blocked by the user"


# --- resolve_delivery (pure) -------------------------------------------------------------------


@pytest.mark.parametrize(
    ("kwargs", "channel", "recipient"),
    [
        # linked / started + notify_telegram: Telegram
        (
            {"telegram_user_id": TG, "telegram_state": "linked", "notify_telegram": True},
            "tg_user",
            str(TG),
        ),
        (
            {"telegram_user_id": TG, "telegram_state": "started", "notify_telegram": True},
            "tg_user",
            str(TG),
        ),
        # blocked: e-mail until the user writes again
        (
            {"telegram_user_id": TG, "telegram_state": "blocked", "notify_telegram": True},
            "email_user",
            "u@example.com",
        ),
        # the switch is off
        (
            {"telegram_user_id": TG, "telegram_state": "started", "notify_telegram": False},
            "email_user",
            "u@example.com",
        ),
        # no id / no state / nonsense
        (
            {"telegram_user_id": None, "telegram_state": "started", "notify_telegram": True},
            "email_user",
            "u@example.com",
        ),
        (
            {"telegram_user_id": TG, "telegram_state": None, "notify_telegram": True},
            "email_user",
            "u@example.com",
        ),
        (
            {"telegram_user_id": 0, "telegram_state": "started", "notify_telegram": True},
            "email_user",
            "u@example.com",
        ),
        (
            {"telegram_user_id": True, "telegram_state": "started", "notify_telegram": True},
            "email_user",
            "u@example.com",
        ),
        # nothing given: the old behaviour
        ({}, "email_user", "u@example.com"),
    ],
)
def test_resolve_delivery_channel_choice(
    kwargs: dict[str, object], channel: str, recipient: str
) -> None:
    delivery = un.resolve_delivery("u@example.com", True, **kwargs)  # type: ignore[arg-type]
    assert (delivery.channel.value, delivery.recipient, delivery.suppressed) == (
        channel,
        recipient,
        False,
    )


def test_telegram_does_not_need_an_address_but_email_fallback_does() -> None:
    delivery = un.resolve_delivery(
        None, False, telegram_user_id=TG, telegram_state="started", notify_telegram=True
    )
    assert delivery.channel is Ch.TG_USER and not delivery.suppressed
    blocked = un.resolve_delivery(
        None, True, telegram_user_id=TG, telegram_state="blocked", notify_telegram=True
    )
    assert blocked.suppressed and blocked.channel is Ch.EMAIL_USER


@pytest.mark.parametrize("key", ["user.reminder", "user.expired", "user.renewed"])
def test_the_user_templates_render_for_telegram_as_plain_text(key: str) -> None:
    context = un.user_context(
        username="ivan", display_name="Иван", expires_at=at(2026, 10, 8, 23, 59), now=NOW
    )
    subject, body = render(key, "telegram", context)
    assert subject is None and "Иван" in body and "<" not in body


def test_the_link_code_template_renders() -> None:
    context = un.user_context(username="ivan", display_name="Иван", expires_at=None, now=NOW)
    context.update(code="123456", ttl_minutes=15)
    subject, body = render(tg.TPL_LINK_CODE, "email", context)
    assert subject == "Код для привязки Telegram"
    assert "123456" in body and "15 минут" in body


# --- the planner and the sender ----------------------------------------------------------------


async def seed(
    sm: SM,
    *,
    state: str | None = "started",
    tg_id: int | None = TG,
    email: str | None = "ivan@example.com",
    notify_telegram: bool = True,
    notify_email: bool = False,
    managed: bool = True,
) -> int:
    async with write_tx(sm) as session:
        plan = await make_plan(session)
        node = await make_node(session)
        if managed:
            await session.execute(update(Node).where(Node.id == node.id).values(mode="managed"))
        user = await make_user(session, plan, "ivan", email=email, expires_on=date(2026, 10, 8))
        user.notify_telegram = notify_telegram
        user.notify_email = notify_email
        if tg_id is not None:
            await tg.set_telegram_id(session, user.id, tg_id, actor=ACTOR, now=1)
            user.telegram_state = state
        session.add(
            ReminderRule(
                offset_days=-1,
                send_at_local="12:00",
                audience="user",
                template_key="user.reminder",
                plan_kinds="paid,trial,free",
                enabled=True,
            )
        )
        return user.id


async def plan(sm: SM, now: int = NOW) -> un.ReminderReport:
    async with write_tx(sm) as session:
        return await un.plan_reminders(session, now)


async def enable_mail(sm: SM) -> None:
    """The user turns e-mail on after the Telegram message was queued (so it has no sibling)."""
    async with write_tx(sm) as session:
        await session.execute(update(User).values(notify_email=True))


async def rows(sm: SM) -> list[Notification]:
    async with read_session(sm) as session:
        return list((await session.scalars(select(Notification).order_by(Notification.id))).all())


async def user_row(sm: SM, user_id: int) -> User:
    async with read_session(sm) as session:
        user = await session.get(User, user_id)
        assert user is not None
        return user


@pytest.mark.parametrize(
    ("state", "channel"),
    [
        ("linked", "tg_user"),
        ("started", "tg_user"),
        ("blocked", "email_user"),
        (None, "email_user"),
    ],
)
async def test_the_reminder_goes_where_the_state_says(
    sessionmaker: SM, state: str | None, channel: str
) -> None:
    await seed(sessionmaker, state=state, notify_email=channel == "email_user")
    report = await plan(sessionmaker)
    assert report.queued == 1
    (row,) = await rows(sessionmaker)
    assert row.channel == channel
    assert row.recipient == (str(TG) if channel == "tg_user" else "ivan@example.com")
    assert row.status == "pending" and "Ivan" in row.body


async def test_observe_mode_still_blocks_reminders_for_telegram_users(sessionmaker: SM) -> None:
    await seed(sessionmaker, managed=False)  # a node that only observes
    async with read_session(sessionmaker) as session:
        assert await un.user_messages_allowed(session) is False
    assert (await plan(sessionmaker)).queued == 0
    assert await rows(sessionmaker) == []
    # the same user is reached as soon as a node is managed
    async with write_tx(sessionmaker) as session:
        await session.execute(update(Node).values(mode="managed"))
    assert (await plan(sessionmaker)).queued == 1


async def test_a_telegram_message_is_sent_to_the_linked_id(sessionmaker: SM) -> None:
    await seed(sessionmaker)
    await plan(sessionmaker)
    channel = FakeChannel()
    report = await outbox.run_sender_once(
        sessionmaker, {"tg_user": channel, "email_user": FakeChannel()}, NOW, recipients=ADMIN
    )
    assert report.sent == 1
    (message,) = channel.sent
    assert message.recipient == str(TG) and message.subject is None


async def test_a_403_marks_the_user_blocked_and_sends_the_mail_instead(sessionmaker: SM) -> None:
    uid = await seed(sessionmaker)
    await plan(sessionmaker)
    await enable_mail(sessionmaker)
    telegram = FakeChannel([ChannelError("permanent", BLOCKED)])
    email = FakeChannel()
    report = await outbox.run_sender_once(
        sessionmaker, {"tg_user": telegram, "email_user": email}, NOW, recipients=ADMIN
    )
    assert (report.failed, report.fallbacks_created, report.notify_failed_created) == (1, 1, 0)
    assert (await user_row(sessionmaker, uid)).telegram_state == "blocked"
    original, copy = await rows(sessionmaker)
    assert original.status == "failed" and original.channel == "tg_user"
    assert (copy.channel, copy.recipient, copy.fallback_for) == (
        "email_user",
        "ivan@example.com",
        original.id,
    )
    assert outbox.FALLBACK_NOTE in copy.body
    assert copy.ref_expires_at == original.ref_expires_at and copy.user_id == uid
    # the copy goes out on the next cycle
    again = await outbox.run_sender_once(
        sessionmaker, {"tg_user": telegram, "email_user": email}, NOW + 5, recipients=ADMIN
    )
    assert again.sent == 1
    assert [m.recipient for m in email.sent] == ["ivan@example.com"]


async def test_after_the_block_later_messages_use_mail_until_the_user_writes(
    sessionmaker: SM,
) -> None:
    uid = await seed(sessionmaker, notify_email=True)
    async with write_tx(sessionmaker) as session:
        await tg.mark_blocked(session, TG, NOW)
    await plan(sessionmaker)
    (row,) = await rows(sessionmaker)
    assert row.channel == "email_user"
    # the user writes to the bot: Telegram again, for the next kind of message
    async with write_tx(sessionmaker) as session:
        user = await session.get(User, uid)
        assert user is not None
        await tg.touch_seen(session, user, NOW + 10)
        delivery = un.delivery_for_user(user)
    assert delivery.channel is Ch.TG_USER


@pytest.mark.parametrize(
    "text",
    [
        "telegram HTTP 400: Bad Request: chat not found",
        "telegram HTTP 403: Forbidden: user is deactivated",
    ],
)
async def test_other_blocked_answers_are_recognised(sessionmaker: SM, text: str) -> None:
    uid = await seed(sessionmaker)
    await plan(sessionmaker)
    await outbox.run_sender_once(
        sessionmaker,
        {"tg_user": FakeChannel([ChannelError("permanent", text)]), "email_user": FakeChannel()},
        NOW,
        recipients=ADMIN,
    )
    assert (await user_row(sessionmaker, uid)).telegram_state == "blocked"


async def test_a_permanent_error_that_is_not_a_block_keeps_the_state(sessionmaker: SM) -> None:
    uid = await seed(sessionmaker)
    await plan(sessionmaker)
    await enable_mail(sessionmaker)
    report = await outbox.run_sender_once(
        sessionmaker,
        {
            "tg_user": FakeChannel(
                [ChannelError("permanent", "telegram HTTP 400: message is too long")]
            ),
            "email_user": FakeChannel(),
        },
        NOW,
        recipients=ADMIN,
    )
    assert report.failed == 1 and report.fallbacks_created == 1
    assert (await user_row(sessionmaker, uid)).telegram_state == "started"


async def test_a_transient_error_retries_without_a_mail_copy(sessionmaker: SM) -> None:
    uid = await seed(sessionmaker)
    await plan(sessionmaker)
    report = await outbox.run_sender_once(
        sessionmaker,
        {
            "tg_user": FakeChannel([ChannelError("transient", "telegram HTTP 502")]),
            "email_user": FakeChannel(),
        },
        NOW,
        recipients=ADMIN,
    )
    assert (report.retried, report.fallbacks_created, report.failed) == (1, 0, 0)
    assert len(await rows(sessionmaker)) == 1
    assert (await user_row(sessionmaker, uid)).telegram_state == "started"


async def test_without_a_mailbox_the_admin_is_told(sessionmaker: SM) -> None:
    uid = await seed(sessionmaker, email=None)
    await plan(sessionmaker)
    admin_channel = FakeChannel()
    report = await outbox.run_sender_once(
        sessionmaker,
        {
            "tg_user": FakeChannel([ChannelError("permanent", BLOCKED)]),
            "email_user": FakeChannel(),
            "tg_admin": admin_channel,
        },
        NOW,
        recipients=ADMIN,
    )
    assert (report.failed, report.fallbacks_created, report.notify_failed_created) == (1, 0, 1)
    assert (await user_row(sessionmaker, uid)).telegram_state == "blocked"


async def test_the_mail_copy_respects_the_users_email_switch(sessionmaker: SM) -> None:
    uid = await seed(sessionmaker)
    async with write_tx(sessionmaker) as session:
        user = await session.get(User, uid)
        assert user is not None
        user.notify_email = False
    await plan(sessionmaker)
    report = await outbox.run_sender_once(
        sessionmaker,
        {"tg_user": FakeChannel([ChannelError("permanent", BLOCKED)]), "email_user": FakeChannel()},
        NOW,
        recipients=ADMIN,
    )
    assert report.fallbacks_created == 0 and report.notify_failed_created == 1


async def test_the_mail_copy_is_not_sent_at_night(sessionmaker: SM) -> None:
    await seed(sessionmaker)
    await plan(sessionmaker)
    await enable_mail(sessionmaker)
    night = at(2026, 10, 7, 23, 30)
    await outbox.run_sender_once(
        sessionmaker,
        {"tg_user": FakeChannel([ChannelError("permanent", BLOCKED)]), "email_user": FakeChannel()},
        night,
        recipients=ADMIN,
    )
    _original, copy = await rows(sessionmaker)
    assert copy.not_before == at(2026, 10, 8, 9, 0)


async def test_a_message_never_goes_to_an_id_the_user_no_longer_has(sessionmaker: SM) -> None:
    uid = await seed(sessionmaker)
    await plan(sessionmaker)
    async with write_tx(sessionmaker) as session:
        await tg.set_telegram_id(session, uid, TG + 1, actor=ACTOR, now=NOW)
    telegram = FakeChannel()
    report = await outbox.run_sender_once(
        sessionmaker, {"tg_user": telegram, "email_user": FakeChannel()}, NOW, recipients=ADMIN
    )
    assert telegram.sent == [] and report.cancelled == 1
    async with write_tx(sessionmaker) as session:
        await tg.set_telegram_id(session, uid, None, actor=ACTOR, now=NOW)
    (row,) = await rows(sessionmaker)
    assert row.status == "cancelled"
