"""The user side of the one bot: routing, links, term, the e-mail code flow, limits, log hygiene."""

# ruff: noqa: PT018

from __future__ import annotations

import json
import logging
import re
from datetime import UTC, date, datetime
from typing import Any

import pytest
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from mtpanel.bot.core import AdminBotCore
from mtpanel.bot.poller import BotPoller
from mtpanel.bot.types import BotReply
from mtpanel.bot.user_side import (
    BUTTON_LINKS,
    BUTTON_TERM,
    KEYBOARD,
    OLD_BUTTON_LINKS,
    OLD_BUTTON_TERM,
    TEXT_ASK_EMAIL,
    TEXT_CODE_FAILED,
    TEXT_ERROR,
    TEXT_GREETING,
    TEXT_HINT_KNOWN,
    TEXT_HINT_UNKNOWN,
    TEXT_LINKED,
    TEXT_NEUTRAL,
    TEXT_TOO_MANY,
    UserSide,
    status_lines,
)
from mtpanel.db.engine import read_session, write_tx
from mtpanel.db.models import EntryPoint, Notification, Plan, User
from mtpanel.domain import telegram_users as tg
from mtpanel.timeutil import FakeClock
from tests.unit.test_admin_bot_support import ADMIN, EMAIL, SECRET, STRANGER, FakeApi, message
from tests.unit.test_domain_support import (
    make_box,
    make_clock,
    make_entry,
    make_node,
    make_plan,
    make_user,
)

FOOTER = (
    "Добавьте все ссылки в список прокси и поставьте галочку «Автопереключение прокси», "
    "чтобы всегда оставаться на связи."
)

SM = async_sessionmaker[AsyncSession]
ACTOR = "admin:1"
BOX = make_box()
USER_EMAIL = "ivan@example.com"
TRIAL = "https://trial.example.com/new"


@pytest.fixture
def clock() -> FakeClock:
    return make_clock()


def make_core(sm: SM, clock: FakeClock, **kwargs: Any) -> AdminBotCore:
    side_args = {k: kwargs.pop(k) for k in ("trial_url", "smtp_configured", "box") if k in kwargs}
    side_args.setdefault("box", BOX)
    side = UserSide(sm, clock, **side_args)
    return AdminBotCore(sm, clock, lambda: (ADMIN,), user_side=side, **kwargs)


async def seed_user(
    sm: SM,
    *,
    tg_id: int | None = STRANGER,
    email: str | None = USER_EMAIL,
    entries: tuple[tuple[str, int, str], ...] = (("Основной", 10, "a.example.com"),),
    status: str = "active",
) -> int:
    async with write_tx(sm) as session:
        plan = await session.scalar(select(Plan).where(Plan.code == "paid-1")) or await make_plan(
            session
        )
        node = await make_node(session)
        for label, order, host in entries:
            await make_entry(session, node.id, host=host, label=label, sort_order=order)
        user = await make_user(
            session, plan, "ivan", email=email, expires_on=date(2026, 12, 1), secret=SECRET
        )
        if tg_id is not None:
            await tg.set_telegram_id(session, user.id, tg_id, actor=ACTOR, now=1)
        user.status = status
        return user.id


async def get_user(sm: SM, user_id: int) -> User:
    async with read_session(sm) as session:
        user = await session.get(User, user_id)
        assert user is not None
        return user


def texts(replies: list[BotReply]) -> list[str]:
    return [r.text for r in replies]


# --- routing matrix ----------------------------------------------------------------------------


@pytest.mark.parametrize("known", [True, False], ids=["known", "unknown"])
@pytest.mark.parametrize("who", ["admin", "other"])
@pytest.mark.parametrize("chat_type", ["private", "group", "supergroup", "channel"])
async def test_routing_matrix(
    sessionmaker: SM, clock: FakeClock, known: bool, who: str, chat_type: str
) -> None:
    sender = ADMIN if who == "admin" else STRANGER
    if known and who == "other":
        await seed_user(sessionmaker, tg_id=STRANGER)
    core = make_core(sessionmaker, clock)
    chat_id = sender if chat_type == "private" else -100500
    update = message("/start", user=sender, chat_type=chat_type, chat_id=chat_id)
    replies = await core.handle_update(update)
    if chat_type != "private":
        assert replies == [] and core.counters["ignored"] == 1
    elif who == "admin":
        assert "/status" in replies[0].text  # the admin help, unchanged
        assert replies[0].keyboard == ()
    elif known:
        assert texts(replies) == [TEXT_HINT_KNOWN]
        assert replies[0].keyboard == KEYBOARD
    else:
        assert texts(replies) == [f"{TEXT_GREETING}\n\n{TEXT_ASK_EMAIL}"]
        assert replies[0].keyboard == ()


@pytest.mark.parametrize("key", ["edited_message", "channel_post", "my_chat_member"])
async def test_other_update_kinds_are_ignored(sessionmaker: SM, clock: FakeClock, key: str) -> None:
    core = make_core(sessionmaker, clock)
    update = message("hi", user=STRANGER, key=key)
    assert await core.handle_update(update) == []
    assert core.counters["ignored"] == 1


async def test_callbacks_and_bots_and_odd_chats_from_non_admins_are_ignored(
    sessionmaker: SM, clock: FakeClock
) -> None:
    core = make_core(sessionmaker, clock)
    callback = {
        "update_id": 1,
        "callback_query": {
            "id": "c",
            "from": {"id": STRANGER, "is_bot": False},
            "message": {"message_id": 1, "chat": {"id": STRANGER, "type": "private"}},
            "data": "ack:1",
        },
    }
    assert await core.handle_update(callback) == []
    assert await core.handle_update(message("hi", user=STRANGER, is_bot=True)) == []
    assert await core.handle_update(message("hi", user=STRANGER, chat_id=STRANGER + 1)) == []
    assert await core.handle_update(message("hi", user=0, chat_id=0)) == []
    assert core.counters["ignored"] == 4


async def test_without_a_user_side_a_stranger_is_still_ignored(
    sessionmaker: SM, clock: FakeClock
) -> None:
    core = AdminBotCore(sessionmaker, clock, lambda: (ADMIN,))
    assert await core.handle_update(message("/start", user=STRANGER)) == []
    assert core.counters["ignored"] == 1


async def test_an_admin_who_is_also_a_user_gets_the_admin_commands(
    sessionmaker: SM, clock: FakeClock
) -> None:
    await seed_user(sessionmaker, tg_id=ADMIN)
    core = make_core(sessionmaker, clock)
    (reply,) = await core.handle_update(message(BUTTON_LINKS, user=ADMIN))
    assert "tg://" not in reply.text  # not the user side: the admin help text answers


async def test_with_no_admin_ids_users_are_still_served(sessionmaker: SM, clock: FakeClock) -> None:
    await seed_user(sessionmaker)
    core = AdminBotCore(sessionmaker, clock, lambda: (), user_side=UserSide(sessionmaker, clock))
    (reply,) = await core.handle_update(message("/start", user=STRANGER))
    assert reply.text == TEXT_HINT_KNOWN


# --- a known account ---------------------------------------------------------------------------


async def test_any_text_shows_the_keyboard_and_stamps_the_user(
    sessionmaker: SM, clock: FakeClock
) -> None:
    uid = await seed_user(sessionmaker)
    core = make_core(sessionmaker, clock)
    before = await get_user(sessionmaker, uid)
    assert (before.telegram_state, before.telegram_seen_at) == ("linked", None)
    for text in ("/start", "привет", ""):
        (reply,) = await core.handle_update(message(text or None, user=STRANGER))
        assert (reply.text, reply.keyboard) == (TEXT_HINT_KNOWN, KEYBOARD)
    after = await get_user(sessionmaker, uid)
    assert (after.telegram_state, after.telegram_seen_at) == ("started", clock.now())


async def test_my_links_lists_every_in_links_entry_point_in_order(
    sessionmaker: SM, clock: FakeClock
) -> None:
    await seed_user(
        sessionmaker,
        entries=(("Второй", 20, "b.example.com"), ("Первый", 10, "a.example.com")),
    )
    async with write_tx(sessionmaker) as session:
        node = await make_node(session, name="node-b", awg_ip="10.66.0.12", public_ipv4="8.8.4.4")
        hidden = await make_entry(session, node.id, host="h.example.com", label="Скрытый")
        hidden.in_links = False
        retired = await make_entry(session, node.id, host="r.example.com", label="Снятый")
        retired.retired_at = 1
    core = make_core(sessionmaker, clock)
    (reply,) = await core.handle_update(message(BUTTON_LINKS, user=STRANGER))
    lines = reply.text.splitlines()
    link_lines = [line for line in lines if "tg://proxy" in line]
    assert [line.split(". ", 1)[0] for line in link_lines] == ["1", "2"]
    assert ["server=a.example.com&" in link_lines[0], "server=b.example.com&" in link_lines[1]] == [
        True,
        True,
    ]
    for label in ("Первый", "Второй"):
        assert label not in reply.text  # no internal label for the user
    assert all(SECRET in line for line in lines if "tg://proxy" in line)
    assert "Скрытый" not in reply.text and "Снятый" not in reply.text
    assert reply.text.endswith(FOOTER)
    assert "рабоч" not in reply.text.lower()  # never claims that a link works
    assert reply.keyboard == ()  # the keyboard stays; it is not resent


def _link(number: int, host: str) -> str:
    domain = b"www.example.com".hex()
    return f"{number}. tg://proxy?server={host}&port=443&secret=ee{SECRET}{domain}"


async def _mark(sm: SM, *labels: str) -> None:
    async with write_tx(sm) as session:
        for entry in (await session.scalars(select(EntryPoint))).all():
            entry.ru_blocked = entry.label in labels


async def test_my_links_text_exactly_without_a_marked_link(
    sessionmaker: SM, clock: FakeClock
) -> None:
    await seed_user(
        sessionmaker, entries=(("Прямая", 10, "a.example.com"), ("Фронт", 20, "f.example.com"))
    )
    (reply,) = await make_core(sessionmaker, clock).handle_update(
        message(BUTTON_LINKS, user=STRANGER)
    )
    assert reply.text == (f"{_link(1, 'a.example.com')}\n{_link(2, 'f.example.com')}\n\n" + FOOTER)
    assert "Могут не работать из России" not in reply.text


async def test_my_links_text_exactly_with_a_marked_link(sessionmaker: SM, clock: FakeClock) -> None:
    await seed_user(
        sessionmaker,
        entries=(
            ("Прямая", 10, "a.example.com"),
            ("Фронт", 20, "f.example.com"),
            ("Фронт 2", 30, "g.example.com"),
        ),
    )
    await _mark(sessionmaker, "Прямая")
    (reply,) = await make_core(sessionmaker, clock).handle_update(
        message(BUTTON_LINKS, user=STRANGER)
    )
    assert reply.text == (
        f"{_link(1, 'f.example.com')}\n{_link(2, 'g.example.com')}\n"
        f"Могут не работать из России:\n{_link(3, 'a.example.com')}\n\n" + FOOTER
    )
    assert reply.text.count("Могут не работать из России:") == 1


async def test_my_links_with_only_marked_links_starts_with_the_heading(
    sessionmaker: SM, clock: FakeClock
) -> None:
    await seed_user(
        sessionmaker, entries=(("Прямая", 10, "a.example.com"), ("Вторая", 20, "b.example.com"))
    )
    await _mark(sessionmaker, "Прямая", "Вторая")
    (reply,) = await make_core(sessionmaker, clock).handle_update(
        message(BUTTON_LINKS, user=STRANGER)
    )
    assert reply.text == (
        "Могут не работать из России:\n"
        f"{_link(1, 'a.example.com')}\n{_link(2, 'b.example.com')}\n\n" + FOOTER
    )


async def test_the_heading_is_never_left_alone_at_the_end_of_a_split_message(
    sessionmaker: SM, clock: FakeClock
) -> None:
    entries = tuple((f"Точка {i:02d}", i, f"h{i:02d}.example.com") for i in range(40))
    await seed_user(sessionmaker, entries=entries)
    await _mark(sessionmaker, *(label for label, _, _ in entries[10:]))
    replies = await make_core(sessionmaker, clock).handle_update(
        message(BUTTON_LINKS, user=STRANGER)
    )
    assert len(replies) >= 2
    for reply in replies:
        lines = reply.text.splitlines()
        assert lines[-1] != "Могут не работать из России:"
        assert len(reply.text) <= 4096
    joined = "\n".join(texts(replies))
    assert joined.count("Могут не работать из России:") == 1
    assert re.findall(r"^(\d+)\. tg://", joined, re.M) == [str(i) for i in range(1, 41)]
    assert "Точка" not in joined
    assert joined.index("Могут не работать из России:\n11. tg://") > 0
    assert joined.index("server=h09.") < joined.index("Могут не работать из России:")
    assert joined.index("Могут не работать из России:") < joined.index("server=h10.")


async def test_many_links_are_split_into_messages_within_the_telegram_limit(
    sessionmaker: SM, clock: FakeClock
) -> None:
    entries = tuple((f"Точка {i:02d}", i, f"h{i:02d}.example.com") for i in range(40))
    await seed_user(sessionmaker, entries=entries)
    core = make_core(sessionmaker, clock)
    replies = await core.handle_update(message(BUTTON_LINKS, user=STRANGER))
    assert len(replies) >= 2 and all(len(r.text) <= 4096 for r in replies)
    joined = "\n".join(texts(replies))
    assert re.findall(r"^(\d+)\. tg://", joined, re.M) == [str(i) for i in range(1, 41)]
    assert joined.count("Автопереключение прокси") == 1


async def test_my_links_without_entry_points(sessionmaker: SM, clock: FakeClock) -> None:
    await seed_user(sessionmaker, entries=())
    core = make_core(sessionmaker, clock)
    (reply,) = await core.handle_update(message(BUTTON_LINKS, user=STRANGER))
    assert reply.text == "Ссылок пока нет."


async def test_my_term_card(sessionmaker: SM, clock: FakeClock) -> None:
    await seed_user(sessionmaker)
    core = make_core(sessionmaker, clock)
    (reply,) = await core.handle_update(message(BUTTON_TERM, user=STRANGER))
    assert reply.text.splitlines() == [
        "Статус: активна",
        "Оплачено до 01.12.2026 (23:59 МСК)",
        "Тариф: Платный (1 мес, 3 устройства)",
        "Лимит устройств: 3",
    ]
    assert SECRET not in reply.text


@pytest.mark.parametrize(
    ("status", "word"),
    [("disabled", "отключена"), ("deleted", "удалена")],
)
async def test_a_disabled_or_deleted_user_gets_the_card_and_no_links(
    sessionmaker: SM, clock: FakeClock, status: str, word: str
) -> None:
    uid = await seed_user(sessionmaker, status=status)
    core = make_core(sessionmaker, clock)
    for button in (BUTTON_LINKS, BUTTON_TERM):
        (reply,) = await core.handle_update(message(button, user=STRANGER))
        assert f"Статус: {word}" in reply.text
        assert "tg://" not in reply.text and SECRET not in reply.text
    after = await get_user(sessionmaker, uid)
    assert (after.telegram_seen_at is not None) is (status != "deleted")


async def test_an_expired_active_user_sees_that_the_term_ran_out(
    sessionmaker: SM, clock: FakeClock
) -> None:
    await seed_user(sessionmaker)
    clock.advance(400 * 86400)
    core = make_core(sessionmaker, clock)
    (reply,) = await core.handle_update(message(BUTTON_TERM, user=STRANGER))
    assert reply.text.splitlines()[0] == "Статус: истекла"


async def test_a_blocked_account_is_started_again_by_a_message(
    sessionmaker: SM, clock: FakeClock
) -> None:
    uid = await seed_user(sessionmaker)
    async with write_tx(sessionmaker) as session:
        await tg.mark_blocked(session, STRANGER, clock.now())
    assert (await get_user(sessionmaker, uid)).telegram_state == "blocked"
    await make_core(sessionmaker, clock).handle_update(message("/start", user=STRANGER))
    assert (await get_user(sessionmaker, uid)).telegram_state == "started"


# --- an unknown account ------------------------------------------------------------------------


async def test_the_hint_mentions_the_trial_page_only_when_configured(
    sessionmaker: SM, clock: FakeClock
) -> None:
    plain = make_core(sessionmaker, clock)
    (reply,) = await plain.handle_update(message("что это?", user=STRANGER))
    assert reply.text == TEXT_HINT_UNKNOWN
    with_url = make_core(sessionmaker, clock, trial_url=TRIAL)
    (reply,) = await with_url.handle_update(message("что это?", user=STRANGER + 1))
    assert reply.text == f"{TEXT_HINT_UNKNOWN}\nПробный доступ оформляется на сайте: {TRIAL}"
    (reply,) = await with_url.handle_update(message(None, user=STRANGER + 2))  # a photo
    assert TRIAL in reply.text


def code_from_mail(rows: list[Notification]) -> str:
    """The code, opened from the sealed context: the stored body only shows a mask."""
    row = rows[-1]
    return tg.open_code(BOX, json.loads(row.context_json)["code_enc"], int(row.dedup_key[7:]))


async def mails(sm: SM) -> list[Notification]:
    async with read_session(sm) as session:
        return list(
            (
                await session.scalars(
                    select(Notification).where(Notification.template_key == tg.TPL_LINK_CODE)
                )
            ).all()
        )


async def test_the_whole_linking_flow(sessionmaker: SM, clock: FakeClock) -> None:
    uid = await seed_user(sessionmaker, tg_id=None)
    core = make_core(sessionmaker, clock)
    assert texts(await core.handle_update(message("/start", user=STRANGER))) == [
        f"{TEXT_GREETING}\n\n{TEXT_ASK_EMAIL}"
    ]
    assert texts(await core.handle_update(message(USER_EMAIL, user=STRANGER))) == [TEXT_NEUTRAL]
    rows = await mails(sessionmaker)
    assert len(rows) == 1 and rows[0].recipient == USER_EMAIL
    code = code_from_mail(rows)
    wrong = "000000" if code != "000000" else "111111"
    assert texts(await core.handle_update(message(wrong, user=STRANGER))) == [TEXT_CODE_FAILED]
    (done,) = await core.handle_update(message(code, user=STRANGER))
    assert (done.text, done.keyboard) == (TEXT_LINKED, KEYBOARD)
    linked = await get_user(sessionmaker, uid)
    assert (linked.telegram_user_id, linked.telegram_state) == (STRANGER, "started")
    # and the account is now a known one
    (reply,) = await core.handle_update(message(BUTTON_TERM, user=STRANGER))
    assert reply.text.startswith("Статус: ")
    # the code does not work a second time, for anybody
    other = await core.handle_update(message(code, user=STRANGER + 5))
    assert texts(other) == [TEXT_CODE_FAILED]


async def test_known_and_unknown_addresses_get_identical_answers(
    sessionmaker: SM, clock: FakeClock
) -> None:
    await seed_user(sessionmaker, tg_id=None)
    core = make_core(sessionmaker, clock)
    known = await core.handle_update(message(USER_EMAIL, user=STRANGER))
    unknown = await core.handle_update(message("nobody@example.com", user=STRANGER + 1))
    assert known == [BotReply("message", TEXT_NEUTRAL, chat_id=STRANGER)]  # same text, same shape
    assert unknown == [BotReply("message", TEXT_NEUTRAL, chat_id=STRANGER + 1)]
    assert len(await mails(sessionmaker)) == 1  # a mail only for the known one


async def test_the_bot_never_creates_users(sessionmaker: SM, clock: FakeClock) -> None:
    await seed_user(sessionmaker, tg_id=None)
    core = make_core(sessionmaker, clock, trial_url=TRIAL)
    async with read_session(sessionmaker) as session:
        before = await session.scalar(select(func.count()).select_from(User))
    for text in ("/start", "nobody@example.com", "123456", "привет", "/trial"):
        await core.handle_update(message(text, user=STRANGER + 9))
    async with read_session(sessionmaker) as session:
        assert await session.scalar(select(func.count()).select_from(User)) == before


async def test_the_fourth_request_in_an_hour_is_refused_with_a_fixed_line(
    sessionmaker: SM, clock: FakeClock
) -> None:
    core = make_core(sessionmaker, clock)
    answers = []
    for i in range(4):
        answers.append(texts(await core.handle_update(message(f"a{i}@example.com", user=STRANGER))))
    assert answers == [[TEXT_NEUTRAL]] * 3 + [[TEXT_TOO_MANY]]


async def test_without_smtp_no_mail_is_queued_but_the_answer_is_the_same(
    sessionmaker: SM, clock: FakeClock
) -> None:
    await seed_user(sessionmaker, tg_id=None)
    core = make_core(sessionmaker, clock, smtp_configured=False)
    assert texts(await core.handle_update(message(USER_EMAIL, user=STRANGER))) == [TEXT_NEUTRAL]
    assert await mails(sessionmaker) == []


async def test_long_text_is_cut_and_harmless(sessionmaker: SM, clock: FakeClock) -> None:
    core = make_core(sessionmaker, clock)
    (reply,) = await core.handle_update(message("я" * 100_000, user=STRANGER))
    assert reply.text == TEXT_HINT_UNKNOWN


# --- the per-sender limit ----------------------------------------------------------------------


async def test_twenty_updates_a_minute_then_silence(sessionmaker: SM, clock: FakeClock) -> None:
    core = make_core(sessionmaker, clock)
    answered = 0
    for _ in range(25):
        answered += bool(await core.handle_update(message("привет", user=STRANGER)))
    assert answered == 20
    assert core.counters["handled"] == 0  # these are user updates, not admin ones
    other = await core.handle_update(message("привет", user=STRANGER + 1))
    assert other  # another sender is not affected
    clock.advance(59)
    assert await core.handle_update(message("привет", user=STRANGER)) == []
    clock.advance(1)  # exactly one minute after the first update of the window
    assert await core.handle_update(message("привет", user=STRANGER)) != []


async def test_the_admin_limit_is_not_the_user_limit(sessionmaker: SM, clock: FakeClock) -> None:
    core = make_core(sessionmaker, clock)
    answered = 0
    for i in range(25):
        answered += bool(await core.handle_update(message("/help", user=ADMIN, update_id=i)))
    assert answered == 25  # 30 a minute for admins


# --- failures and hygiene ----------------------------------------------------------------------


async def test_a_failing_handler_answers_with_a_fixed_line_and_logs_the_class_only(
    sessionmaker: SM, clock: FakeClock, caplog: pytest.LogCaptureFixture, monkeypatch: Any
) -> None:
    async def boom(*args: Any, **kwargs: Any) -> None:
        raise RuntimeError(f"the secret {SECRET} and {USER_EMAIL}")

    monkeypatch.setattr(tg, "user_for_telegram", boom)
    caplog.set_level(logging.DEBUG, logger="mtpanel")
    caplog.set_level(logging.INFO)
    core = make_core(sessionmaker, clock)
    (reply,) = await core.handle_update(message(USER_EMAIL, user=STRANGER))
    assert reply.text == TEXT_ERROR
    assert "RuntimeError" in caplog.text
    assert SECRET not in caplog.text and USER_EMAIL not in caplog.text
    assert core._user_side is not None and core._user_side.counters["user_errors"] == 1


async def test_nothing_secret_is_logged(
    sessionmaker: SM, clock: FakeClock, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG, logger="mtpanel")
    caplog.set_level(logging.INFO)
    await seed_user(sessionmaker, tg_id=None)
    core = make_core(sessionmaker, clock, trial_url=TRIAL)
    await core.handle_update(message(USER_EMAIL, user=STRANGER))
    code = code_from_mail(await mails(sessionmaker))
    await core.handle_update(message("000000", user=STRANGER))
    await core.handle_update(message(code, user=STRANGER))
    await core.handle_update(message(BUTTON_LINKS, user=STRANGER))
    await core.handle_update(message(BUTTON_TERM, user=STRANGER))
    await core.handle_update(message("nobody@example.com", user=STRANGER + 1))
    text = caplog.text
    for secret in (SECRET, code, "000000", USER_EMAIL, "nobody@example.com", "tg://proxy", EMAIL):
        assert secret not in text


# --- through the poller and a fake transport ---------------------------------------------------


async def test_the_poller_sends_the_reply_keyboard(sessionmaker: SM, clock: FakeClock) -> None:
    await seed_user(sessionmaker)
    core = make_core(sessionmaker, clock)
    api = FakeApi([[], [message("/start", user=STRANGER, update_id=2)]])
    poller = BotPoller(api, core, clock)
    await poller.poll_once()  # priming
    result = await poller.poll_once()
    assert result.updates == 1
    assert api.sent == [(STRANGER, TEXT_HINT_KNOWN, ())]
    assert api.keyboards == [KEYBOARD]


async def test_a_plain_reply_goes_without_a_keyboard(sessionmaker: SM, clock: FakeClock) -> None:
    core = make_core(sessionmaker, clock)
    api = FakeApi([[], [message("/start", user=STRANGER, update_id=2)]])
    poller = BotPoller(api, core, clock)
    await poller.poll_once()
    await poller.poll_once()
    assert api.sent == [(STRANGER, f"{TEXT_GREETING}\n\n{TEXT_ASK_EMAIL}", ())]
    assert api.keyboards == [None]


# --- T14: renamed buttons, plain status, greeting ----------------------------------------------


def test_the_buttons_are_renamed_and_the_old_texts_are_kept_as_input() -> None:
    assert KEYBOARD == (("Адреса прокси", "Статус"),)
    assert (OLD_BUTTON_LINKS, OLD_BUTTON_TERM) == ("Мои ссылки", "Мой срок")


async def test_the_old_button_texts_still_work(sessionmaker: SM, clock: FakeClock) -> None:
    await seed_user(sessionmaker)
    core = make_core(sessionmaker, clock)
    (new_links,) = await core.handle_update(message(BUTTON_LINKS, user=STRANGER))
    (old_links,) = await core.handle_update(message(OLD_BUTTON_LINKS, user=STRANGER))
    assert old_links.text == new_links.text and "tg://proxy" in old_links.text
    (new_term,) = await core.handle_update(message(BUTTON_TERM, user=STRANGER))
    (old_term,) = await core.handle_update(message(OLD_BUTTON_TERM, user=STRANGER))
    assert old_term.text == new_term.text and old_term.text.startswith("Статус: ")


async def test_an_unknown_start_greets_first_then_asks_for_the_email(
    sessionmaker: SM, clock: FakeClock
) -> None:
    core = make_core(sessionmaker, clock, trial_url=TRIAL)
    (reply,) = await core.handle_update(message("/start", user=STRANGER))
    assert reply.text == (
        "Здравствуйте! Это бот сервиса прокси для Telegram. "
        "Здесь можно посмотреть адреса прокси и срок оплаты.\n\n"
        "Для авторизации в сервисе необходимо указать эл. почту и подтвердить её.\n"
        "Отправьте адрес следующим сообщением."
    )
    (other,) = await core.handle_update(message("что это?", user=STRANGER))
    assert (
        "Для авторизации в сервисе необходимо указать эл. почту и подтвердить её.\n"
        "Отправьте адрес следующим сообщением."
    ) in other.text


_NOW = 1_800_000_000
_FUTURE = int(datetime(2027, 3, 1, 20, 59, tzinfo=UTC).timestamp())  # 23:59 MSK
_PAST = _NOW - 86400


@pytest.mark.parametrize(
    ("kwargs", "expected_tail"),
    [
        # paid plan with a price, no device limit: plan shown, no device line
        (
            {
                "plan_name": "Платный",
                "plan_is_system": False,
                "plan_price_minor": 30000,
                "devices": None,
            },
            ["Тариф: Платный"],
        ),
        # paid plan with a device limit
        (
            {
                "plan_name": "Платный",
                "plan_is_system": False,
                "plan_price_minor": 30000,
                "devices": 3,
            },
            ["Тариф: Платный", "Лимит устройств: 3"],
        ),
        # the system/import plan is never shown
        (
            {
                "plan_name": "Импорт (не назначен)",
                "plan_is_system": True,
                "plan_price_minor": 0,
                "devices": None,
            },
            [],
        ),
        # a plan without a price is not shown either
        (
            {
                "plan_name": "Бесплатный",
                "plan_is_system": False,
                "plan_price_minor": 0,
                "devices": None,
            },
            [],
        ),
        (
            {
                "plan_name": "Бесплатный",
                "plan_is_system": False,
                "plan_price_minor": None,
                "devices": None,
            },
            [],
        ),
        # a user-level device limit without a shown plan
        (
            {
                "plan_name": "Импорт (не назначен)",
                "plan_is_system": True,
                "plan_price_minor": 0,
                "devices": 2,
            },
            ["Лимит устройств: 2"],
        ),
        # no plan at all
        (
            {"plan_name": None, "plan_is_system": False, "plan_price_minor": None, "devices": None},
            [],
        ),
    ],
)
def test_status_lines_plan_and_devices(kwargs: dict[str, Any], expected_tail: list[str]) -> None:
    lines = status_lines(status="active", expires_at=_FUTURE, now=_NOW, **kwargs)
    assert lines[0] == "Статус: активна"
    assert lines[1].startswith("Оплачено до ") and lines[1].endswith("(23:59 МСК)")
    assert lines[2:] == expected_tail
    assert not any("без ограничений" in line for line in lines)


@pytest.mark.parametrize(
    ("status", "expires_at", "first", "second"),
    [
        ("active", None, "Статус: активна", "Без срока"),
        ("active", _PAST, "Статус: истекла", None),
        ("disabled", _FUTURE, "Статус: отключена", None),
        ("disabled", None, "Статус: отключена", "Без срока"),
        ("deleted", None, "Статус: удалена", "Без срока"),
    ],
)
def test_status_lines_status_and_expiry(
    status: str, expires_at: int | None, first: str, second: str | None
) -> None:
    lines = status_lines(
        status=status,
        expires_at=expires_at,
        now=_NOW,
        plan_name=None,
        plan_is_system=False,
        plan_price_minor=None,
        devices=None,
    )
    assert lines[0] == first
    assert len(lines) == 2
    assert lines[1] == second if second is not None else lines[1].startswith("Оплачено до ")
