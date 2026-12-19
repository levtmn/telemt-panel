"""T13: links only in the welcome message; every user message points to the bot."""

# ruff: noqa: PT018

from __future__ import annotations

import json
import logging
import re
from collections.abc import Mapping
from datetime import date, datetime
from typing import Any

import pytest
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from mtpanel.channels import Channel, ChannelError
from mtpanel.channels.render import render, sample_context
from mtpanel.db.engine import read_session, write_tx
from mtpanel.db.models import EntryPoint, Node, Notification, Plan, Setting, User
from mtpanel.domain import bot_identity as bi
from mtpanel.domain import notify_config as nc
from mtpanel.domain import outbox
from mtpanel.domain import user_notices as un
from mtpanel.domain.entry_points import RU_BLOCKED_HEADING, ordered_user_links
from mtpanel.timeutil import MSK, FakeClock
from mtpanel.worker.notify import SenderLoop
from tests.unit.test_domain_support import make_clock, make_entry, make_node, make_plan, make_user
from tests.unit.test_outbox_support import ADMIN, FakeChannel

SM = async_sessionmaker[AsyncSession]
SECRET = "00112233445566778899aabbccddeeff"
OTHER_SECRET = "ffeeddccbbaa99887766554433221100"
BOT = "https://t.me/panel_bot"
TG = 555_000_111


def at(y: int, mo: int, d: int, h: int = 0, mi: int = 0) -> int:
    return int(datetime(y, mo, d, h, mi, tzinfo=MSK).timestamp())


NOW = at(2026, 10, 7, 12, 0)


class World:
    def __init__(self, user_id: int, plan_id: int) -> None:
        self.user_id = user_id
        self.plan_id = plan_id


async def seed(
    sm: SM,
    *,
    managed: bool = True,
    email: str | None = "ivan@example.com",
    entries: bool = True,
    bot: bool = True,
) -> World:
    """A plan, a node with two entry points (the first one marked «not for Russia») and a user."""
    async with write_tx(sm) as session:
        plan = await make_plan(session)
        node = await make_node(session)
        if entries:
            await make_entry(
                session, node.id, host="direct.example.com", label="Прямая", ru_blocked=True
            )
            await make_entry(session, node.id, host="front.example.com", label="Основной")
        if managed:
            await session.execute(update(Node).values(mode="managed"))
        if bot:
            await bi.store_bot_username(session, "panel_bot", now=NOW)
        user = await make_user(
            session, plan, "ivan", expires_on=date(2026, 10, 20), email=email, secret=SECRET
        )
        return World(user.id, plan.id)


async def welcome(
    sm: SM, user_id: int, *, now: int = NOW, resend: bool = False
) -> un.WelcomeResult:
    async with write_tx(sm) as session:
        user = await session.get_one(User, user_id)
        return await un.queue_welcome(session, user, now=now, resend=resend)


async def rows(sm: SM) -> list[Notification]:
    async with read_session(sm) as session:
        return list((await session.scalars(select(Notification).order_by(Notification.id))).all())


# --- the default templates ---------------------------------------------------------------------


LINKS = sample_context()["links"]
BOT_PARAGRAPH = "Срок оплаты и актуальные ссылки всегда можно посмотреть в нашем Telegram-боте: "
EMAIL_SENTENCE = (
    "Нажмите «Запустить» и, если бот попросит, укажите e-mail, на который пришло это письмо."
)


def context(key: str, **kw: Any) -> dict[str, Any]:
    return un.user_context(
        username="ivan",
        display_name="Иван Петров",
        expires_at=at(2026, 10, 20, 23, 59),
        now=NOW,
        plan_name="Платный",
        admin_contact="@admin",
        links=LINKS if key == "user.welcome" else None,
        **kw,
    )


@pytest.mark.parametrize("key", ["user.reminder", "user.expired", "user.renewed"])
@pytest.mark.parametrize("channel", ["email", "telegram"])
@pytest.mark.parametrize("with_bot", [True, False])
def test_broadcast_messages_have_no_link_and_the_bot_paragraph_only_with_a_link(
    key: str, channel: str, with_bot: bool
) -> None:
    ctx = context(key, bot_link=BOT if with_bot else "", amount_minor=30000)
    # even a context that (wrongly) carries links prints none: the default text has no link output
    ctx["links"] = LINKS
    subject, body = render(key, channel, ctx)  # type: ignore[arg-type]
    assert "t.me/proxy" not in body and "secret=" not in body and "tg://" not in body
    assert (BOT_PARAGRAPH + BOT + ".") in body if with_bot else BOT_PARAGRAPH not in body
    assert ("t.me/panel_bot" in body) is with_bot
    assert (EMAIL_SENTENCE in body) is (with_bot and channel == "email")
    assert (subject is None) is (channel == "telegram")


@pytest.mark.parametrize("channel", ["email", "telegram"])
def test_the_welcome_lists_the_links_in_order_with_the_separator(channel: str) -> None:
    subject, body = render("user.welcome", channel, context("user.welcome", bot_link=BOT))  # type: ignore[arg-type]
    first, second = LINKS[0]["https_url"], LINKS[1]["https_url"]
    assert body.index(first) < body.index(RU_BLOCKED_HEADING) < body.index(second)
    assert body.count(RU_BLOCKED_HEADING) == 1
    assert "Иван Петров" in body and "20.10.2026" in body and "Платный" in body
    assert "откройте любую из ссылок на телефоне" in body
    assert (
        "Добавьте все ссылки в список прокси и поставьте галочку «Автопереключение прокси», "
        "чтобы всегда оставаться на связи."
    ) in body
    assert "попробуйте другую" not in body
    assert "@admin" in body
    assert (BOT_PARAGRAPH + BOT + ".") in body
    assert (EMAIL_SENTENCE in body) is (channel == "email")
    assert (subject is None) is (channel == "telegram")


def test_the_welcome_without_optional_parts() -> None:
    ctx = un.user_context(
        username="ivan", display_name=None, expires_at=None, now=NOW, links=LINKS[:1]
    )
    _, body = render("user.welcome", "telegram", ctx)
    assert "Ivan" not in body and "ivan" in body
    assert "Доступ действует" not in body and "Тариф" not in body
    assert RU_BLOCKED_HEADING not in body and "Telegram-боте" not in body
    assert LINKS[0]["https_url"] in body


def test_the_separator_comes_before_the_first_marked_link_only() -> None:
    marked = [dict(LINKS[1], label=f"Закрытая {i}") for i in range(2)]
    ctx = un.user_context(
        username="ivan", display_name=None, expires_at=None, now=NOW, links=marked
    )
    _, body = render("user.welcome", "email", ctx)
    assert body.count(RU_BLOCKED_HEADING) == 1
    assert body.index(RU_BLOCKED_HEADING) < body.index("1. ")
    assert "Закрытая" not in body  # no internal label for the user


def test_the_welcome_numbers_the_links_without_labels_across_the_separator() -> None:
    links = [LINKS[0], dict(LINKS[0], label="Второй"), LINKS[1]]
    ctx = un.user_context(username="ivan", display_name=None, expires_at=None, now=NOW, links=links)
    _, body = render("user.welcome", "email", ctx)
    lines = [line for line in body.splitlines() if re.match(r"\d+\. ", line)]
    assert lines == [f"{n}. {link['https_url']}" for n, link in enumerate(links, start=1)]
    assert body.index("2. ") < body.index(RU_BLOCKED_HEADING) < body.index("3. ")
    for link in links:
        assert link["label"] not in body


# --- the validation warning --------------------------------------------------------------------


@pytest.mark.parametrize("key", ["user.reminder", "user.expired", "user.renewed"])
def test_links_in_a_broadcast_template_get_a_russian_warning(key: str) -> None:
    body = "Привет, {{ name }}.\n{% for link in links %}{{ link.label }}\n{% endfor %}"
    assert nc.validate_template_text(key, "email", "Тема", body) == []
    (warning,) = nc.template_warnings(key, "Тема", body)
    assert warning == nc.LINKS_WARNING
    assert "ссылки" in warning and "только при подключении" in warning
    assert nc.template_warnings(key, "Тема", "Привет, {{ name }}.") == []


def test_no_warning_for_the_welcome_or_admin_templates() -> None:
    body = "{% for link in links %}{{ link.https_url }}\n{% endfor %}{{ name }}"
    assert nc.validate_template_text("user.welcome", "email", "Тема", body) == []
    assert nc.template_warnings("user.welcome", "Тема", body) == []
    assert nc.template_warnings("admin.digest", "Тема", body) == []


async def test_saving_such_a_template_succeeds_and_returns_the_warning(
    session: AsyncSession,
) -> None:
    body = "Здравствуйте, {{ name }}.\n{% for link in links %}{{ link.label }}\n{% endfor %}"
    warnings = await nc.save_template(
        session,
        actor="admin:1",
        key="user.reminder",
        channel="email",
        subject="Т",
        body=body,
        now=NOW,
    )
    assert warnings == [nc.LINKS_WARNING]
    clean = await nc.save_template(
        session,
        actor="admin:1",
        key="user.reminder",
        channel="email",
        subject="Т",
        body="Привет",
        now=NOW,
    )
    assert clean == []


def test_the_welcome_template_is_editable_and_has_the_user_variables() -> None:
    assert nc.TEMPLATE_CHANNELS["user.welcome"] == ("email",)
    assert "user.welcome" in nc.TEMPLATE_TITLES
    names = {v.name for v in nc.template_variables("user.welcome")}
    assert {"links", "bot_link", "name", "admin_contact"} <= names
    view_body = nc.build_preview("user.welcome", "email", "Тема", "{{ name }} {{ bot_link }}")
    assert view_body.ok
    assert "https://t.me/example_bot" in (view_body.body or "")


# --- queuing -----------------------------------------------------------------------------------


async def test_welcome_is_queued_once_masked_and_never_with_the_secret(sessionmaker: SM) -> None:
    world = await seed(sessionmaker)
    result = await welcome(sessionmaker, world.user_id)
    assert result == un.WelcomeResult(True)
    (row,) = await rows(sessionmaker)
    assert row.dedup_key == f"welcome:{world.user_id}"
    assert (row.template_key, row.channel, row.recipient) == (
        "user.welcome",
        "email_user",
        "ivan@example.com",
    )
    assert row.include_links is True and row.ref_expires_at is None
    assert row.status == "pending" and row.user_id == world.user_id
    assert row.subject == "Ваш доступ к прокси"
    # defer_quiet(12:00) is 12:00 itself
    assert row.not_before == NOW
    # masked: labels and the mask are stored, the secret is not
    for text in (row.body, row.context_json, row.subject or ""):
        assert SECRET not in text
    assert outbox.MASKED_LINK in row.body
    assert "Основной" not in row.body and "Прямая" not in row.body  # no internal labels
    assert row.body.index("1. ") < row.body.index(RU_BLOCKED_HEADING) < row.body.index("2. ")
    assert BOT in row.body
    ctx = json.loads(row.context_json)
    assert [entry["label"] for entry in ctx["links"]] == ["Основной", "Прямая"]
    assert {entry["url"] for entry in ctx["links"]} == {outbox.MASKED_LINK}
    assert ctx["bot_link"] == BOT


async def test_welcome_is_sent_once_per_user_ever(sessionmaker: SM) -> None:
    world = await seed(sessionmaker)
    assert (await welcome(sessionmaker, world.user_id)).queued
    for later in (NOW + 60, NOW + 86400):
        again = await welcome(sessionmaker, world.user_id, now=later)
        assert again == un.WelcomeResult(False, again.reason)
        assert "уже отправлялось" in again.reason
    # re-saving the user (edit, plan, expiry) does not queue anything
    async with write_tx(sessionmaker) as session:
        from mtpanel.domain import users

        await users.update_user(
            session, world.user_id, actor="admin:1", clock=make_clock(), display_name="Иван"
        )
    assert len(await rows(sessionmaker)) == 1


async def test_another_user_gets_their_own_welcome(sessionmaker: SM) -> None:
    world = await seed(sessionmaker)
    async with write_tx(sessionmaker) as session:
        plan = await session.get_one(Plan, world.plan_id)
        other = await make_user(
            session, plan, "petr", email="petr@example.com", secret=OTHER_SECRET
        )
        other_id = other.id
    assert (await welcome(sessionmaker, world.user_id)).queued
    assert (await welcome(sessionmaker, other_id)).queued
    keys = [row.dedup_key for row in await rows(sessionmaker)]
    assert keys == [f"welcome:{world.user_id}", f"welcome:{other_id}"]


async def test_the_button_bypasses_the_once_only_key(sessionmaker: SM) -> None:
    world = await seed(sessionmaker)
    assert (await welcome(sessionmaker, world.user_id)).queued
    first = await welcome(sessionmaker, world.user_id, now=NOW + 120, resend=True)
    assert first == un.WelcomeResult(True)
    # a double click inside the same minute queues one message
    double = await welcome(sessionmaker, world.user_id, now=NOW + 130, resend=True)
    assert not double.queued and "только что" in double.reason
    third = await welcome(sessionmaker, world.user_id, now=NOW + 300, resend=True)
    assert third.queued
    keys = [row.dedup_key for row in await rows(sessionmaker)]
    assert keys == [
        f"welcome:{world.user_id}",
        f"welcome:{world.user_id}:{(NOW + 120) // 60}",
        f"welcome:{world.user_id}:{(NOW + 300) // 60}",
    ]
    assert all(row.include_links for row in await rows(sessionmaker))


async def test_the_button_sends_at_once_even_in_quiet_hours_the_automatic_one_waits(
    sessionmaker: SM,
) -> None:
    world = await seed(sessionmaker)
    night = at(2026, 10, 7, 23, 30)
    assert (await welcome(sessionmaker, world.user_id, now=night)).queued
    assert (await welcome(sessionmaker, world.user_id, now=night, resend=True)).queued
    auto, button = await rows(sessionmaker)
    assert auto.not_before == at(2026, 10, 8, 9, 0)
    assert button.not_before == night


@pytest.mark.parametrize("resend", [False, True])
async def test_observe_mode_blocks_the_welcome_like_reminders(
    sessionmaker: SM, resend: bool
) -> None:
    world = await seed(sessionmaker, managed=False)
    async with read_session(sessionmaker) as session:
        assert await un.user_messages_allowed(session) is False
    result = await welcome(sessionmaker, world.user_id, resend=resend)
    assert result.queued is False and not result.suppressed
    assert "наблюдает" in result.reason and "ссылки не работают" in result.reason
    assert await rows(sessionmaker) == []
    # as soon as a node is managed the same call works
    async with write_tx(sessionmaker) as session:
        await session.execute(update(Node).values(mode="managed"))
    assert (await welcome(sessionmaker, world.user_id, resend=resend)).queued


async def test_the_forced_switch_overrides_observe_mode(sessionmaker: SM) -> None:
    world = await seed(sessionmaker, managed=False)
    async with write_tx(sessionmaker) as session:
        session.add(Setting(key=un.USER_MESSAGES_KEY, value_json='"on"', updated_at=1))
    assert (await welcome(sessionmaker, world.user_id)).queued
    async with write_tx(sessionmaker) as session:
        row = await session.get_one(Setting, un.USER_MESSAGES_KEY)
        row.value_json = '"off"'
    assert not (await welcome(sessionmaker, world.user_id, resend=True)).queued


async def test_nothing_for_system_disabled_or_deleted_users(sessionmaker: SM) -> None:
    world = await seed(sessionmaker)
    async with write_tx(sessionmaker) as session:
        await session.execute(update(User).values(is_system=True))
    system = await welcome(sessionmaker, world.user_id)
    assert not system.queued and "Служебному" in system.reason
    async with write_tx(sessionmaker) as session:
        await session.execute(update(User).values(is_system=False, status="disabled"))
    disabled = await welcome(sessionmaker, world.user_id)
    assert not disabled.queued and "отключён" in disabled.reason
    async with write_tx(sessionmaker) as session:
        await session.execute(update(User).values(status="deleted"))
    assert not (await welcome(sessionmaker, world.user_id, resend=True)).queued
    assert await rows(sessionmaker) == []


async def test_nothing_is_queued_without_any_link(sessionmaker: SM) -> None:
    world = await seed(sessionmaker, entries=False)
    result = await welcome(sessionmaker, world.user_id)
    assert not result.queued and "Нет ни одной ссылки" in result.reason
    assert await rows(sessionmaker) == []


async def test_a_user_without_an_address_gets_a_suppressed_row(sessionmaker: SM) -> None:
    world = await seed(sessionmaker, email=None)
    result = await welcome(sessionmaker, world.user_id)
    assert result.queued is False and result.suppressed is True
    assert result.reason == "у пользователя не указана почта"
    (row,) = await rows(sessionmaker)
    assert row.status == "suppressed" and row.last_error == result.reason
    assert SECRET not in row.body and SECRET not in row.context_json
    # the button can still be used once an address exists
    async with write_tx(sessionmaker) as session:
        await session.execute(update(User).values(email="ivan@example.com"))
    assert (await welcome(sessionmaker, world.user_id, now=NOW + 600, resend=True)).queued


async def test_a_linked_telegram_user_gets_it_in_telegram(sessionmaker: SM) -> None:
    world = await seed(sessionmaker)
    async with write_tx(sessionmaker) as session:
        await session.execute(
            update(User).values(telegram_user_id=TG, telegram_state="started", notify_telegram=True)
        )
    assert (await welcome(sessionmaker, world.user_id)).queued
    row, mail = await rows(sessionmaker)  # every enabled channel: Telegram first, then e-mail
    assert (row.channel, row.recipient, row.subject) == ("tg_user", str(TG), None)
    assert EMAIL_SENTENCE not in row.body and BOT in row.body
    assert (mail.channel, mail.dedup_key) == ("email_user", f"{row.dedup_key}:email")


async def test_without_a_known_bot_the_message_has_no_bot_paragraph(sessionmaker: SM) -> None:
    world = await seed(sessionmaker, bot=False)
    assert (await welcome(sessionmaker, world.user_id)).queued
    (row,) = await rows(sessionmaker)
    assert "Telegram-боте" not in row.body
    assert json.loads(row.context_json)["bot_link"] == ""


# --- reminders, expired and renewed carry the bot link and no links ----------------------------


async def test_reminder_expired_and_renewed_producers_pass_the_bot_link(sessionmaker: SM) -> None:
    world = await seed(sessionmaker)
    async with write_tx(sessionmaker) as session:
        user = await session.get_one(User, world.user_id)
        user.expires_at = at(2026, 10, 7, 23, 59)
        await un.enqueue_expired(session, user, at(2026, 10, 7, 0, 5), NOW)
        await un.ensure_default_reminder_rules(session, now=NOW)
    async with write_tx(sessionmaker) as session:
        user = await session.get_one(User, world.user_id)
        user.expires_at = at(2026, 10, 8, 23, 59)
        report = await un.plan_reminders(session, NOW)
        assert report.queued == 1
    got = {row.template_key: row for row in await rows(sessionmaker)}
    assert set(got) == {"user.expired", "user.reminder"}
    for row in got.values():
        assert BOT in row.body and "Нажмите «Запустить»" in row.body
        assert SECRET not in row.body and "t.me/proxy" not in row.body and not row.include_links
        assert json.loads(row.context_json)["bot_link"] == BOT
        assert json.loads(row.context_json)["links"] == []


# --- sending: the real links are inserted at send time -----------------------------------------


async def real_links(sm: SM, user_id: int) -> list[str]:
    async with read_session(sm) as session:
        user = await session.get_one(User, user_id)
        return [link.web_url for link in await ordered_user_links(session, user.secret)]


async def test_the_sent_message_holds_the_real_links_in_order_and_the_row_stays_masked(
    sessionmaker: SM, caplog: pytest.LogCaptureFixture
) -> None:
    world = await seed(sessionmaker)
    await welcome(sessionmaker, world.user_id)
    channel = FakeChannel()
    with caplog.at_level(logging.DEBUG):
        report = await outbox.run_sender_once(
            sessionmaker,
            {"email_user": channel},
            NOW,
            recipients=ADMIN,
            link_resolver=un.resolve_notification_links,
        )
    assert report.sent == 1
    (message,) = channel.sent
    expected = await real_links(sessionmaker, world.user_id)
    assert len(expected) == 2 and all(f"secret=ee{SECRET}" in url for url in expected)
    positions = [message.body.index(url) for url in expected]
    assert positions == sorted(positions)
    assert message.body.index(expected[0]) < message.body.index(RU_BLOCKED_HEADING)
    assert message.body.index(RU_BLOCKED_HEADING) < message.body.index(expected[1])
    assert "Основной" not in message.body and "Прямая" not in message.body
    assert message.body.index("1. ") < message.body.index(expected[0])
    assert BOT in message.body
    assert message.subject == "Ваш доступ к прокси"
    # the stored row is still masked after the send, and nothing secret reached the log
    (row,) = await rows(sessionmaker)
    assert row.status == "sent" and SECRET not in row.body and SECRET not in row.context_json
    assert SECRET not in caplog.text


async def test_the_sender_loop_wires_the_resolver(sessionmaker: SM) -> None:
    world = await seed(sessionmaker)
    await welcome(sessionmaker, world.user_id)
    channel = FakeChannel()

    def factory(config: Any) -> Mapping[str, Channel]:
        return {"email_user": channel}

    loop = SenderLoop(
        sessionmaker,
        FakeClock(datetime.fromtimestamp(NOW, MSK)),
        lambda: ADMIN,
        channels_factory=factory,
    )
    assert await loop.step() is True
    (message,) = channel.sent
    assert f"secret=ee{SECRET}" in message.body
    assert message.body.count("https://t.me/proxy?") == 2


async def test_links_follow_a_secret_rotated_before_the_send(sessionmaker: SM) -> None:
    world = await seed(sessionmaker)
    await welcome(sessionmaker, world.user_id)
    async with write_tx(sessionmaker) as session:
        await session.execute(update(User).values(secret=OTHER_SECRET))
    channel = FakeChannel()
    await outbox.run_sender_once(
        sessionmaker,
        {"email_user": channel},
        NOW,
        recipients=ADMIN,
        link_resolver=un.resolve_notification_links,
    )
    (message,) = channel.sent
    assert f"secret=ee{OTHER_SECRET}" in message.body and SECRET not in message.body


async def test_a_user_disabled_before_the_send_gets_nothing(sessionmaker: SM) -> None:
    world = await seed(sessionmaker)
    await welcome(sessionmaker, world.user_id)
    async with write_tx(sessionmaker) as session:
        await session.execute(update(User).values(status="disabled"))
    channel = FakeChannel()
    report = await outbox.run_sender_once(
        sessionmaker,
        {"email_user": channel},
        NOW,
        recipients=ADMIN,
        link_resolver=un.resolve_notification_links,
    )
    assert channel.sent == [] and report.cancelled == 1
    (row,) = await rows(sessionmaker)
    assert row.status == "cancelled" and "no longer active" in (row.last_error or "")


async def test_without_links_at_send_time_nothing_goes_out(sessionmaker: SM) -> None:
    world = await seed(sessionmaker)
    await welcome(sessionmaker, world.user_id)
    async with write_tx(sessionmaker) as session:
        await session.execute(update(EntryPoint).values(in_links=False))
    channel = FakeChannel()
    report = await outbox.run_sender_once(
        sessionmaker,
        {"email_user": channel},
        NOW,
        recipients=ADMIN,
        link_resolver=un.resolve_notification_links,
    )
    assert channel.sent == [] and report.sent == 0
    (row,) = await rows(sessionmaker)
    assert row.status == "pending" and row.attempts == 1  # retried later, never sent link-less
    assert "LookupError" in (row.last_error or "")


async def test_the_email_copy_of_a_failed_telegram_welcome_also_gets_the_links(
    sessionmaker: SM,
) -> None:
    world = await seed(sessionmaker)
    async with write_tx(sessionmaker) as session:
        await session.execute(
            update(User).values(
                telegram_user_id=TG,
                telegram_state="started",
                notify_telegram=True,
                notify_email=False,
            )
        )
    await welcome(sessionmaker, world.user_id)
    async with write_tx(sessionmaker) as session:  # e-mail turned on after the message was queued
        await session.execute(update(User).values(notify_email=True))
    telegram = FakeChannel([ChannelError("permanent", "telegram HTTP 400: Bad Request")])
    email = FakeChannel()
    channels: dict[str, Channel] = {"tg_user": telegram, "email_user": email}
    kwargs: dict[str, Any] = {"recipients": ADMIN, "link_resolver": un.resolve_notification_links}
    report = await outbox.run_sender_once(sessionmaker, channels, NOW, **kwargs)
    assert (report.failed, report.fallbacks_created) == (1, 1)
    original, copy = await rows(sessionmaker)
    assert copy.fallback_for == original.id and copy.include_links is True
    assert SECRET not in copy.body
    # the copy goes out on the next cycle (the night deferral is not in play at noon)
    await outbox.run_sender_once(sessionmaker, channels, NOW + 5, **kwargs)
    (message,) = email.sent
    assert f"secret=ee{SECRET}" in message.body and outbox.FALLBACK_NOTE in message.body
