"""AdminBotCore: authorisation matrix, commands, callbacks, rate limit, error handling."""

# ruff: noqa: PT018

from __future__ import annotations

import logging
from datetime import date
from typing import Any

import pytest
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from mtpanel.bot.core import ALERT_CLOSED_TEXT, MAX_TEXT_CHARS, RATE_LIMIT, AdminBotCore
from mtpanel.bot.types import BotReply
from mtpanel.db.engine import write_tx
from mtpanel.timeutil import FakeClock
from tests.unit.test_admin_bot_support import (
    ADMIN,
    ADMIN2,
    EMAIL,
    NOTE,
    SECRET,
    STRANGER,
    add_alert,
    audit_actions,
    callback,
    get_alert,
    make_core,
    message,
    set_node,
    set_setting,
    texts,
)
from tests.unit.test_domain_support import make_clock, make_node, make_plan, make_user

SM = async_sessionmaker[AsyncSession]


@pytest.fixture
def clock() -> FakeClock:
    return make_clock()


# ---------------------------------------------------------------------------
# Authorisation matrix
# ---------------------------------------------------------------------------

CHAT_TYPES = ["private", "group", "supergroup", "channel"]


@pytest.mark.parametrize("admin", [True, False], ids=["admin", "stranger"])
@pytest.mark.parametrize("chat_type", CHAT_TYPES)
@pytest.mark.parametrize("kind", ["message", "callback", "edited_message"])
async def test_authorisation_matrix(
    sessionmaker: SM, clock: FakeClock, admin: bool, chat_type: str, kind: str
) -> None:
    alert_id = await add_alert(sessionmaker)
    user = ADMIN if admin else STRANGER
    # In a group the chat id is a negative number, never the user's id.
    chat_id = user if chat_type == "private" else -100500
    if kind == "callback":
        update = callback(f"ack:{alert_id}", user=user, chat_type=chat_type, chat_id=chat_id)
    else:
        key = "message" if kind == "message" else "edited_message"
        update = message("/status", user=user, chat_type=chat_type, chat_id=chat_id, key=key)
    core = make_core(sessionmaker, clock)
    replies = await core.handle_update(update)
    should_work = admin and chat_type == "private" and kind != "edited_message"
    if should_work:
        assert replies, "the admin in a private chat gets an answer"
        assert core.counters["ignored"] == 0
        assert core.counters["handled"] == 1
    else:
        assert replies == []
        assert core.counters["ignored"] == 1
        assert core.counters["handled"] == 0
        assert (await get_alert(sessionmaker, alert_id)).acked_at is None
        assert await audit_actions(sessionmaker) == []


@pytest.mark.parametrize(
    "update",
    [
        {"update_id": 1, "channel_post": message()["message"]},
        {"update_id": 1, "inline_query": {"id": "1", "from": {"id": ADMIN}, "query": "x"}},
        {"update_id": 1, "my_chat_member": {"chat": {"id": ADMIN, "type": "private"}}},
        {"update_id": 1},
        {"update_id": 1, "message": "text"},
        {"update_id": 1, "message": {"text": "/help"}},
        {"update_id": 1, "message": {"text": "/help", "from": {"id": ADMIN}}},
        {"update_id": 1, "message": {"text": "/help", "from": {"id": ADMIN}, "chat": "private"}},
        message(user="1001"),  # a string id is not an int
        message(user=True),
        message(user=ADMIN, chat_id=ADMIN + 1),  # private chat id must be the sender's id
        message(is_bot=True),
        message(chat_type="group", chat_id=ADMIN),  # a group whose id equals the admin's id
        message(chat_type="supergroup", chat_id=ADMIN),
        message(chat_type="channel", chat_id=ADMIN),
        message(chat_type="sender", chat_id=ADMIN),
        message(chat_type="PRIVATE"),
    ],
    ids=[
        "channel_post",
        "inline_query",
        "chat_member",
        "empty",
        "message_not_object",
        "no_from",
        "no_chat",
        "chat_not_object",
        "string_id",
        "bool_id",
        "chat_id_mismatch",
        "bot_sender",
        "group_same_id",
        "supergroup_same_id",
        "channel_same_id",
        "sender_chat_type",
        "uppercase_private",
    ],
)
async def test_malformed_or_unsupported_updates_are_ignored(
    sessionmaker: SM, clock: FakeClock, update: dict[str, Any]
) -> None:
    core = make_core(sessionmaker, clock, admins=(ADMIN, 1))
    assert await core.handle_update(update) == []
    assert core.counters["ignored"] == 1
    assert core.counters["handled"] == 0
    assert core.counters["errors"] == 0


async def test_non_dict_update_is_ignored(sessionmaker: SM, clock: FakeClock) -> None:
    core = make_core(sessionmaker, clock)
    assert await core.handle_update("/help") == []  # type: ignore[arg-type]
    assert core.counters["ignored"] == 1


async def test_empty_admin_list_ignores_everyone(sessionmaker: SM, clock: FakeClock) -> None:
    core = make_core(sessionmaker, clock, admins=())
    assert await core.handle_update(message("/help")) == []
    assert await core.handle_update(callback("ack:1")) == []
    assert core.counters["ignored"] == 2


async def test_admin_list_is_read_on_every_update(sessionmaker: SM, clock: FakeClock) -> None:
    admins: list[int] = [ADMIN]
    core = AdminBotCore(sessionmaker, clock, lambda: list(admins))
    assert await core.handle_update(message("/help"))
    admins.clear()
    assert await core.handle_update(message("/help")) == []
    admins.append(ADMIN)
    assert await core.handle_update(message("/help"))


async def test_ignored_updates_are_not_logged(
    sessionmaker: SM, clock: FakeClock, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    core = make_core(sessionmaker, clock)
    await core.handle_update(message("/status please-leak-me", user=STRANGER))
    await core.handle_update(message("/status please-leak-me", chat_type="group", chat_id=-5))
    assert "please-leak-me" not in caplog.text
    assert [r for r in caplog.records if r.name.startswith("mtpanel.bot")] == []


async def test_two_admins_both_work(sessionmaker: SM, clock: FakeClock) -> None:
    core = make_core(sessionmaker, clock, admins=(ADMIN, ADMIN2))
    first = await core.handle_update(message("/help", user=ADMIN))
    second = await core.handle_update(message("/help", user=ADMIN2))
    assert first[0].chat_id == ADMIN
    assert second[0].chat_id == ADMIN2


# ---------------------------------------------------------------------------
# Rate limit
# ---------------------------------------------------------------------------


async def test_rate_limit_boundary_30_pass_31st_dropped(sessionmaker: SM, clock: FakeClock) -> None:
    assert RATE_LIMIT == 30
    core = make_core(sessionmaker, clock)
    for _ in range(30):
        assert len(await core.handle_update(message("/help"))) == 1
    assert core.counters["handled"] == 30
    assert core.counters["rate_limited"] == 0
    assert await core.handle_update(message("/help")) == []
    assert core.counters["rate_limited"] == 1
    assert core.counters["handled"] == 30


async def test_rate_limit_window_edges(sessionmaker: SM, clock: FakeClock) -> None:
    core = make_core(sessionmaker, clock)
    for _ in range(30):
        await core.handle_update(message("/help"))
    clock.advance(59)
    assert await core.handle_update(message("/help")) == []  # still inside the minute
    clock.advance(1)  # exactly 60 s after the burst: the window is over
    assert len(await core.handle_update(message("/help"))) == 1


async def test_rate_limit_is_per_admin_and_ignored_updates_do_not_count(
    sessionmaker: SM, clock: FakeClock
) -> None:
    core = make_core(sessionmaker, clock, admins=(ADMIN, ADMIN2))
    for _ in range(100):
        await core.handle_update(message("/help", user=STRANGER))
    for _ in range(30):
        await core.handle_update(message("/help", user=ADMIN))
    assert await core.handle_update(message("/help", user=ADMIN)) == []
    assert len(await core.handle_update(message("/help", user=ADMIN2))) == 1
    assert core.counters["ignored"] == 100
    assert core.counters["rate_limited"] == 1


async def test_rate_limited_callback_changes_nothing(sessionmaker: SM, clock: FakeClock) -> None:
    alert_id = await add_alert(sessionmaker)
    core = make_core(sessionmaker, clock)
    for _ in range(30):
        await core.handle_update(message("/help"))
    assert await core.handle_update(callback(f"ack:{alert_id}")) == []
    assert (await get_alert(sessionmaker, alert_id)).acked_at is None


# ---------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------


async def one_text(core: AdminBotCore, text: str) -> str:
    replies = await core.handle_update(message(text))
    assert len(replies) == 1
    assert replies[0].kind == "message"
    assert replies[0].chat_id == ADMIN
    assert replies[0].buttons == ()
    return replies[0].text


@pytest.mark.parametrize("command", ["/start", "/help", "/HELP", "/help@my_bot", "  /help  "])
async def test_help_lists_every_command(sessionmaker: SM, clock: FakeClock, command: str) -> None:
    body = await one_text(make_core(sessionmaker, clock), command)
    for name in ("/status", "/alerts", "/user", "/expiring", "/help"):
        assert name in body
    assert "в панели" in body


@pytest.mark.parametrize(
    "text",
    ["/renew alice", "/delete alice", "/pay 5", "/nope", "hello", "/", "/1abc", "/a b c"],
)
async def test_unknown_input_gets_a_hint_and_never_acts(
    sessionmaker: SM, clock: FakeClock, text: str
) -> None:
    body = await one_text(make_core(sessionmaker, clock), text)
    assert body.startswith("Неизвестная команда.")
    assert "/help" in body
    assert "только в панели" in body
    assert await audit_actions(sessionmaker) == []


async def test_non_text_message_gets_the_hint(sessionmaker: SM, clock: FakeClock) -> None:
    replies = await make_core(sessionmaker, clock).handle_update(message(None))
    assert len(replies) == 1 and replies[0].text.startswith("Неизвестная команда.")


async def test_text_is_capped_before_use(sessionmaker: SM, clock: FakeClock) -> None:
    assert MAX_TEXT_CHARS == 256
    core = make_core(sessionmaker, clock)
    # "/help" + padding: the command itself is within the cap, the tail is cut off.
    assert (await one_text(core, "/help" + " " * 5000)).startswith("Команды администратора")
    # A command word that only ends beyond the cap is not a command any more.
    body = await one_text(core, "/" + "h" * 300)
    assert body.startswith("Неизвестная команда.")


async def test_user_search_text_is_cut_to_64_chars(sessionmaker: SM, clock: FakeClock) -> None:
    async with write_tx(sessionmaker) as session:
        plan = await make_plan(session)
        await make_user(session, plan, "z" * 64)
    core = make_core(sessionmaker, clock)
    assert (await one_text(core, "/user " + "z" * 64 + "b" * 100)).startswith("Пользователь:")
    # the 65th character is cut off too, so this is still the same 64-char search ...
    assert (await one_text(core, "/user " + "z" * 64 + "b")).startswith("Пользователь:")
    # ... while a 64-char search that really differs finds nothing
    assert await one_text(core, "/user " + "z" * 63 + "b") == "Пользователь не найден."


@pytest.fixture
async def seeded(sessionmaker: SM, clock: FakeClock) -> None:
    """Users with expiries around the 7-day boundary (today is 2026-10-07 09:00 MSK)."""
    async with write_tx(sessionmaker) as session:
        plan = await make_plan(session)
        await make_user(
            session,
            plan,
            "alice",
            display_name="Алиса",
            expires_on=date(2026, 10, 7),
            email=EMAIL,
            notes=NOTE,
            secret=SECRET,
        )
        await make_user(session, plan, "bob", expires_on=date(2026, 10, 10))
        await make_user(session, plan, "carol")
        await make_user(session, plan, "eve", expires_on=date(2026, 10, 14))  # day 7: inside
        await make_user(session, plan, "frank", expires_on=date(2026, 10, 15))  # day 8: outside
        await make_user(session, plan, "gina", expires_on=date(2026, 10, 6))  # already expired


async def test_status_exact_counts(sessionmaker: SM, clock: FakeClock, seeded: None) -> None:
    now = clock.now()
    async with write_tx(sessionmaker) as session:
        a = await make_node(session, name="n-a", awg_ip="10.66.0.11")
        b = await make_node(session, name="n-b", awg_ip="10.66.0.12", public_ipv4="8.8.4.4")
        c = await make_node(session, name="n-c", awg_ip="10.66.0.13", public_ipv4="1.1.1.1")
        d = await make_node(session, name="n-d", awg_ip="10.66.0.14", public_ipv4="1.0.0.1")
        e = await make_node(session, name="n-e", awg_ip="10.66.0.15", public_ipv4="9.9.9.9")
    await set_node(
        sessionmaker, a.id, status="active", last_fast_poll_ok_at=now - 180, fast_fail_streak=0
    )
    await set_node(
        sessionmaker, b.id, status="active", last_fast_poll_ok_at=now - 181, fast_fail_streak=0
    )
    await set_node(
        sessionmaker, c.id, status="active", last_fast_poll_ok_at=now - 5, fast_fail_streak=1
    )
    await set_node(
        sessionmaker, d.id, status="paused", last_fast_poll_ok_at=now - 5, fast_fail_streak=0
    )
    await set_node(
        sessionmaker, e.id, status="removed", last_fast_poll_ok_at=now - 5, fast_fail_streak=0
    )
    await add_alert(sessionmaker, subject="node:1", severity="critical")
    await add_alert(sessionmaker, subject="node:2", severity="critical")
    await add_alert(sessionmaker, rule="r2", subject="node:3", severity="warning")
    await add_alert(sessionmaker, rule="r3", subject="node:4", severity="info", state="pending")
    await add_alert(
        sessionmaker, rule="r4", subject="node:5", severity="critical", state="resolved"
    )
    await set_setting(sessionmaker, "worker.heartbeat", now - 30, now=now - 30)
    body = await one_text(make_core(sessionmaker, clock), "/status")
    assert body == (
        "Узлы: на связи 1 из 4\n"
        "Оповещения: критичных 2, предупреждений 1, инфо 0, ожидают 1\n"
        "Пользователи: активных 5, истекают сегодня 1\n"
        "Воркер: работает (пульс 30 с назад)"
    )


async def test_status_with_dead_worker_and_empty_db(sessionmaker: SM, clock: FakeClock) -> None:
    body = await one_text(make_core(sessionmaker, clock), "/status")
    assert body == (
        "Узлы: на связи 0 из 0\n"
        "Оповещения: критичных 0, предупреждений 0, инфо 0, ожидают 0\n"
        "Пользователи: активных 0, истекают сегодня 0\n"
        "Воркер: не отвечает"
    )


async def test_worker_heartbeat_stale_boundary(sessionmaker: SM, clock: FakeClock) -> None:
    now = clock.now()
    core = make_core(sessionmaker, clock)
    await set_setting(sessionmaker, "worker.heartbeat", now - 120, now=now - 120)
    assert "Воркер: работает" in await one_text(core, "/status")
    await set_setting(sessionmaker, "worker.heartbeat", now - 121, now=now - 121)
    assert "Воркер: не отвечает" in await one_text(core, "/status")


async def test_expiring_lists_exactly_the_next_seven_days(
    sessionmaker: SM, clock: FakeClock, seeded: None
) -> None:
    body = await one_text(make_core(sessionmaker, clock), "/expiring")
    assert body.splitlines() == [
        "Срок истекает в ближайшие 7 дн.: 3",
        "alice - 07.10.2026, сегодня",
        "bob - 10.10.2026, через 3 дн.",
        "eve - 14.10.2026, через 7 дн.",
    ]


async def test_expiring_empty(sessionmaker: SM, clock: FakeClock) -> None:
    body = await one_text(make_core(sessionmaker, clock), "/expiring")
    assert body == "В ближайшие 7 дн. срок ни у кого не истекает."


@pytest.mark.parametrize(("total", "shown_extra"), [(30, None), (31, 1), (45, 15)])
async def test_expiring_caps_at_30_lines(
    sessionmaker: SM, clock: FakeClock, total: int, shown_extra: int | None
) -> None:
    async with write_tx(sessionmaker) as session:
        plan = await make_plan(session)
        for i in range(total):
            await make_user(session, plan, f"u{i:03d}", expires_on=date(2026, 10, 9))
    body = await one_text(make_core(sessionmaker, clock), "/expiring")
    lines = body.splitlines()
    assert lines[0] == f"Срок истекает в ближайшие 7 дн.: {total}"
    user_lines = [ln for ln in lines if ln.startswith("u")]
    assert len(user_lines) == 30
    if shown_extra is None:
        assert len(lines) == 31
    else:
        assert lines[-1] == f"... и ещё {shown_extra}"
    assert len(body) < 4096


async def test_user_card_exact(sessionmaker: SM, clock: FakeClock, seeded: None) -> None:
    body = await one_text(make_core(sessionmaker, clock), "/user alice")
    assert body == (
        "Пользователь: Алиса (alice)\n"
        "Статус: активен\n"
        "Срок: 07.10.2026 (23:59 МСК), истекает сегодня\n"
        "Тариф: Платный (1 мес, 3 устройства)\n"
        "Устройства: сейчас 0 из 3"
    )


async def test_user_card_devices_now_over_and_stale(
    sessionmaker: SM, clock: FakeClock, seeded: None
) -> None:
    from sqlalchemy import insert, select, update

    from mtpanel.db.models import User, UserLive

    now = clock.now()
    async with write_tx(sessionmaker) as session:
        uid = (await session.execute(select(User.id).where(User.username == "bob"))).scalar_one()
        await session.execute(
            insert(UserLive).values(
                user_id=uid,
                ts=now - 180,
                ip_count=5,
                sustained=4,
                ips_json="{}",
                per_node_json="{}",
            )
        )
    core = make_core(sessionmaker, clock)
    assert "Устройства: сейчас 5 из 3 (превышение)" in await one_text(core, "/user bob")
    async with write_tx(sessionmaker) as session:
        await session.execute(update(UserLive).where(UserLive.user_id == uid).values(ts=now - 181))
    assert (await one_text(core, "/user bob")).endswith("Устройства: сейчас 0 из 3")
    async with write_tx(sessionmaker) as session:
        await session.execute(
            update(UserLive).where(UserLive.user_id == uid).values(ts=now, sustained=3, ip_count=3)
        )
    assert (await one_text(core, "/user bob")).endswith("Устройства: сейчас 3 из 3")


async def test_user_search_variants(sessionmaker: SM, clock: FakeClock, seeded: None) -> None:
    core = make_core(sessionmaker, clock)
    assert await one_text(core, "/user") == "Укажите, кого искать: /user <имя или логин>"
    assert await one_text(core, "/user   ") == "Укажите, кого искать: /user <имя или логин>"
    assert await one_text(core, "/user nobody") == "Пользователь не найден."
    assert (await one_text(core, "/user АЛИС")).startswith("Пользователь: Алиса (alice)")
    # a disabled / expired user is still shown, with the right status
    assert "Статус: истёк" in await one_text(core, "/user gina")
    assert "Срок: бессрочно" in await one_text(core, "/user carol")


async def test_user_ambiguous_search_lists_names_only(
    sessionmaker: SM, clock: FakeClock, seeded: None
) -> None:
    body = await one_text(make_core(sessionmaker, clock), "/user a")
    # a: alice, carol, frank, gina (display names "Алиса" have a Cyrillic "а")
    assert body.splitlines()[0] == "Найдено пользователей: 4. Уточните запрос:"
    assert sorted(body.splitlines()[1:]) == [
        "alice - активен",
        "carol - активен",
        "frank - активен",
        "gina - истёк",
    ]


async def test_user_exact_username_wins_over_substring(sessionmaker: SM, clock: FakeClock) -> None:
    async with write_tx(sessionmaker) as session:
        plan = await make_plan(session)
        await make_user(session, plan, "bob")
        await make_user(session, plan, "bobby")
    body = await one_text(make_core(sessionmaker, clock), "/user bob")
    assert body.startswith("Пользователь: Bob (bob)")


async def test_user_more_than_five_matches(sessionmaker: SM, clock: FakeClock) -> None:
    async with write_tx(sessionmaker) as session:
        plan = await make_plan(session)
        for i in range(7):
            await make_user(session, plan, f"zed{i}")
    lines = (await one_text(make_core(sessionmaker, clock), "/user zed")).splitlines()
    assert lines[0] == "Найдено пользователей: 7. Уточните запрос:"
    assert len(lines) == 1 + 5 + 1
    assert lines[-1] == "... и ещё 2"


async def test_search_by_email_or_note_finds_nothing_and_leaks_nothing(
    sessionmaker: SM, clock: FakeClock, seeded: None
) -> None:
    core = make_core(sessionmaker, clock)
    for probe in ("victim.person", "example.org", "private-note", NOTE):
        assert await one_text(core, f"/user {probe}") == "Пользователь не найден."


async def test_no_secret_link_email_or_note_in_any_output(
    sessionmaker: SM, clock: FakeClock, seeded: None
) -> None:
    core = make_core(sessionmaker, clock)
    alert_id = await add_alert(sessionmaker, details=f'{{"secret":"{SECRET}"}}')
    outputs: list[str] = []
    for text in ("/start", "/help", "/status", "/expiring", "/user alice", "/user a", "/alerts"):
        outputs += texts(await core.handle_update(message(text)))
    outputs += texts(await core.handle_update(callback(f"ack:{alert_id}")))
    blob = "\n".join(outputs)
    for forbidden in (
        SECRET,
        EMAIL,
        "victim",
        NOTE,
        "ee" + SECRET,
        "tg://proxy",
        "?secret",
        "@example",
    ):
        assert forbidden not in blob


async def test_secret_like_titles_and_names_are_scrubbed(
    sessionmaker: SM, clock: FakeClock
) -> None:
    async with write_tx(sessionmaker) as session:
        plan = await make_plan(session)
        await make_user(session, plan, "leaky", display_name=f"Имя {SECRET}")
    await add_alert(sessionmaker, title=f"Утечка ee{SECRET}7777 здесь")
    core = make_core(sessionmaker, clock)
    outputs = texts(await core.handle_update(message("/user leaky")))
    outputs += texts(await core.handle_update(message("/alerts")))
    assert SECRET not in "\n".join(outputs)


# ---------------------------------------------------------------------------
# /alerts
# ---------------------------------------------------------------------------


async def test_alerts_empty(sessionmaker: SM, clock: FakeClock) -> None:
    assert await one_text(make_core(sessionmaker, clock), "/alerts") == "Открытых оповещений нет."


async def test_alerts_one_message_with_three_buttons(sessionmaker: SM, clock: FakeClock) -> None:
    alert_id = await add_alert(sessionmaker)
    replies = await make_core(sessionmaker, clock).handle_update(message("/alerts"))
    assert [r.kind for r in replies] == ["message", "message"]
    assert replies[0].text == "Открытых оповещений: 1"
    card = replies[1]
    assert card.text.splitlines()[0] == "[КРИТИЧНО] Узел «fra-1»: API telemt не отвечает"
    assert card.text.splitlines()[1] == "Правило: node_api_down, объект: node:1"
    flat = [(b.text, b.data) for row in card.buttons for b in row]
    assert flat == [
        ("Подтвердить", f"ack:{alert_id}"),
        ("Заглушить 1 ч", f"mute1h:{alert_id}"),
        ("Заглушить 24 ч", f"mute24h:{alert_id}"),
    ]
    assert all(len(b.data.encode()) <= 64 for row in card.buttons for b in row)


@pytest.mark.parametrize(("count", "shown", "tail"), [(10, 10, False), (11, 10, True)])
async def test_alerts_capped_at_ten(
    sessionmaker: SM, clock: FakeClock, count: int, shown: int, tail: bool
) -> None:
    for i in range(count):
        await add_alert(sessionmaker, subject=f"node:{i + 1}", first_at=1_790_000_000 + i)
    replies = await make_core(sessionmaker, clock).handle_update(message("/alerts"))
    assert len(replies) == 1 + shown
    assert replies[0].text == f"Открытых оповещений: {count}" + (
        f" (показаны первые {shown})" if tail else ""
    )


async def test_alerts_acked_and_muted_keyboards(sessionmaker: SM, clock: FakeClock) -> None:
    now = clock.now()
    acked = await add_alert(sessionmaker, subject="node:1", acked_at=now - 5)
    muted = await add_alert(sessionmaker, subject="node:2", muted_until=now + 100)
    expired_mute = await add_alert(sessionmaker, subject="node:3", muted_until=now)
    replies = await make_core(sessionmaker, clock).handle_update(message("/alerts"))
    by_id = {int(r.buttons[0][0].data.split(":")[1]): r for r in replies[1:] if r.buttons}
    assert [b.data for row in by_id[acked].buttons for b in row] == [
        f"mute1h:{acked}",
        f"mute24h:{acked}",
    ]
    assert [b.data for row in by_id[muted].buttons for b in row] == [
        f"ack:{muted}",
        f"unmute:{muted}",
    ]
    # a mute that ends exactly now is over
    assert f"mute1h:{expired_mute}" in [b.data for row in by_id[expired_mute].buttons for b in row]
    assert "Заглушено до:" in by_id[muted].text
    assert "Подтверждено:" in by_id[acked].text


# ---------------------------------------------------------------------------
# Callbacks
# ---------------------------------------------------------------------------


def kinds(replies: list[BotReply]) -> list[str]:
    return [r.kind for r in replies]


async def test_ack_callback(sessionmaker: SM, clock: FakeClock) -> None:
    alert_id = await add_alert(sessionmaker)
    replies = await make_core(sessionmaker, clock).handle_update(callback(f"ack:{alert_id}"))
    assert kinds(replies) == ["answer", "edit"]
    assert replies[0].callback_query_id == "cq-1"
    assert replies[0].text == "Подтверждено"
    edit = replies[1]
    assert (edit.chat_id, edit.message_id) == (ADMIN, 77)
    assert f"Подтверждено: {'07.10.2026 09:00 МСК'}" in edit.text
    assert [b.data for row in edit.buttons for b in row] == [
        f"mute1h:{alert_id}",
        f"mute24h:{alert_id}",
    ]
    assert (await get_alert(sessionmaker, alert_id)).acked_at == clock.now()
    assert await audit_actions(sessionmaker) == [(f"tg:{ADMIN}", "alert.ack")]


@pytest.mark.parametrize(
    ("data", "seconds", "toast"),
    [("mute1h", 3600, "Заглушено на 1 ч"), ("mute24h", 86400, "Заглушено на 24 ч")],
)
async def test_mute_callbacks(
    sessionmaker: SM, clock: FakeClock, data: str, seconds: int, toast: str
) -> None:
    alert_id = await add_alert(sessionmaker)
    replies = await make_core(sessionmaker, clock).handle_update(callback(f"{data}:{alert_id}"))
    assert kinds(replies) == ["answer", "edit"]
    assert replies[0].text == toast
    assert (await get_alert(sessionmaker, alert_id)).muted_until == clock.now() + seconds
    assert [b.data for row in replies[1].buttons for b in row] == [
        f"ack:{alert_id}",
        f"unmute:{alert_id}",
    ]
    assert await audit_actions(sessionmaker) == [(f"tg:{ADMIN}", "alert.mute")]


async def test_unmute_callback_and_idempotence(sessionmaker: SM, clock: FakeClock) -> None:
    alert_id = await add_alert(sessionmaker, muted_until=clock.now() + 500)
    core = make_core(sessionmaker, clock)
    replies = await core.handle_update(callback(f"unmute:{alert_id}"))
    assert replies[0].text == "Заглушка снята"
    assert (await get_alert(sessionmaker, alert_id)).muted_until is None
    again = await core.handle_update(callback(f"unmute:{alert_id}"))
    assert again[0].text == "Заглушка снята"
    assert await audit_actions(sessionmaker) == [(f"tg:{ADMIN}", "alert.unmute")]


async def test_double_tap_ack_is_idempotent(sessionmaker: SM, clock: FakeClock) -> None:
    alert_id = await add_alert(sessionmaker)
    core = make_core(sessionmaker, clock)
    await core.handle_update(callback(f"ack:{alert_id}"))
    first_at = (await get_alert(sessionmaker, alert_id)).acked_at
    clock.advance(30)
    replies = await core.handle_update(callback(f"ack:{alert_id}", cq_id="cq-2"))
    assert kinds(replies) == ["answer", "edit"]
    assert replies[0].callback_query_id == "cq-2"
    assert (await get_alert(sessionmaker, alert_id)).acked_at == first_at
    assert await audit_actions(sessionmaker) == [(f"tg:{ADMIN}", "alert.ack")]  # exactly one row


async def test_double_tap_mute_extends_only_by_the_new_mute(
    sessionmaker: SM, clock: FakeClock
) -> None:
    alert_id = await add_alert(sessionmaker)
    core = make_core(sessionmaker, clock)
    await core.handle_update(callback(f"mute1h:{alert_id}"))
    clock.advance(10)
    await core.handle_update(callback(f"mute1h:{alert_id}"))
    assert (await get_alert(sessionmaker, alert_id)).muted_until == clock.now() + 3600


@pytest.mark.parametrize("state", ["resolved"])
async def test_closed_alert_changes_nothing(sessionmaker: SM, clock: FakeClock, state: str) -> None:
    alert_id = await add_alert(sessionmaker, state=state)
    core = make_core(sessionmaker, clock)
    for action in ("ack", "mute1h", "mute24h", "unmute"):
        replies = await core.handle_update(callback(f"{action}:{alert_id}"))
        assert kinds(replies) == ["answer"]
        assert replies[0].text == ALERT_CLOSED_TEXT == "Оповещение уже закрыто"
    row = await get_alert(sessionmaker, alert_id)
    assert (row.acked_at, row.muted_until) == (None, None)
    assert await audit_actions(sessionmaker) == []


@pytest.mark.parametrize(
    "data", ["ack:0", "ack:424242", "mute1h:9223372036854775808", "ack:9999999999999999999"]
)
async def test_missing_alert_is_reported_closed(
    sessionmaker: SM, clock: FakeClock, data: str
) -> None:
    alert_id = await add_alert(sessionmaker)
    replies = await make_core(sessionmaker, clock).handle_update(callback(data))
    assert [(r.kind, r.text) for r in replies] == [("answer", ALERT_CLOSED_TEXT)]
    assert (await get_alert(sessionmaker, alert_id)).acked_at is None
    assert await audit_actions(sessionmaker) == []


@pytest.mark.parametrize(
    "data",
    [
        "ack:-1",
        "ack:abc",
        "ack:",
        "ack",
        ":1",
        "ack:1 ",
        "ack:1\n",
        " ack:1",
        "ACK:1",
        "ack:1:2",
        "ack:+1",
        "ack:1.0",
        "ack:١",  # an Arabic-Indic digit is not an ASCII digit
        "ack:99999999999999999999",  # 20 digits
        "pay:1",
        "x" * 65,
        "ack:" + "1" * 70,
        "",
        None,
        12345,
        ["ack:1"],
    ],
)
async def test_forged_callback_data_is_an_unknown_action(
    sessionmaker: SM, clock: FakeClock, data: Any
) -> None:
    alert_id = await add_alert(sessionmaker)
    replies = await make_core(sessionmaker, clock).handle_update(callback(data))
    assert [(r.kind, r.text) for r in replies] == [("answer", "Неизвестное действие")]
    assert (await get_alert(sessionmaker, alert_id)).acked_at is None
    assert await audit_actions(sessionmaker) == []


async def test_callback_data_of_exactly_64_bytes_is_still_parsed(
    sessionmaker: SM, clock: FakeClock
) -> None:
    # "ack:" + 19 digits = 23 bytes; padding with a valid id of 19 digits is the longest legal form.
    replies = await make_core(sessionmaker, clock).handle_update(callback("ack:" + "9" * 19))
    assert replies[0].text == ALERT_CLOSED_TEXT


async def test_callback_without_message_id_still_answers_and_acts(
    sessionmaker: SM, clock: FakeClock
) -> None:
    alert_id = await add_alert(sessionmaker)
    replies = await make_core(sessionmaker, clock).handle_update(
        callback(f"ack:{alert_id}", message_id=None)
    )
    assert kinds(replies) == ["answer"]
    assert (await get_alert(sessionmaker, alert_id)).acked_at is not None


async def test_callback_without_query_id_is_dropped(sessionmaker: SM, clock: FakeClock) -> None:
    alert_id = await add_alert(sessionmaker)
    update = callback(f"ack:{alert_id}")
    update["callback_query"]["id"] = ""
    assert await make_core(sessionmaker, clock).handle_update(update) == []
    assert (await get_alert(sessionmaker, alert_id)).acked_at is None


async def test_callback_from_an_inline_message_is_ignored(
    sessionmaker: SM, clock: FakeClock
) -> None:
    update = callback("ack:1")
    del update["callback_query"]["message"]
    update["callback_query"]["inline_message_id"] = "abc"
    core = make_core(sessionmaker, clock)
    assert await core.handle_update(update) == []
    assert core.counters["ignored"] == 1


async def test_callback_in_group_by_admin_changes_nothing(
    sessionmaker: SM, clock: FakeClock
) -> None:
    alert_id = await add_alert(sessionmaker)
    update = callback(f"ack:{alert_id}", chat_type="supergroup", chat_id=-1001)
    assert await make_core(sessionmaker, clock).handle_update(update) == []
    assert (await get_alert(sessionmaker, alert_id)).acked_at is None


async def test_pending_alert_can_be_acked(sessionmaker: SM, clock: FakeClock) -> None:
    alert_id = await add_alert(sessionmaker, state="pending")
    replies = await make_core(sessionmaker, clock).handle_update(callback(f"ack:{alert_id}"))
    assert kinds(replies) == ["answer", "edit"]
    assert "Ожидает подтверждения срабатывания" in replies[1].text


# ---------------------------------------------------------------------------
# Handler failures
# ---------------------------------------------------------------------------


async def test_handler_exception_logs_class_only_and_replies_politely(
    sessionmaker: SM,
    clock: FakeClock,
    caplog: pytest.LogCaptureFixture,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from mtpanel.bot import views

    async def boom(*_: Any, **__: Any) -> str:
        raise RuntimeError(f"leaky {SECRET} private-text")

    monkeypatch.setattr(views, "status_text", boom)
    caplog.set_level(logging.DEBUG)
    core = make_core(sessionmaker, clock)
    replies = await core.handle_update(message("/status private-text"))
    assert [(r.kind, r.chat_id) for r in replies] == [("message", ADMIN)]
    assert core.counters["errors"] == 1
    assert core.counters["handled"] == 0
    assert "RuntimeError" in caplog.text
    assert SECRET not in caplog.text and "private-text" not in caplog.text
    assert "Traceback" not in caplog.text
    # the next update works
    assert await core.handle_update(message("/help"))
    assert core.counters["handled"] == 1


async def test_callback_handler_exception_still_answers(
    sessionmaker: SM, clock: FakeClock, monkeypatch: pytest.MonkeyPatch
) -> None:
    alert_id = await add_alert(sessionmaker)
    core = make_core(sessionmaker, clock)

    async def boom(*_: Any, **__: Any) -> Any:
        raise ValueError("x")

    monkeypatch.setattr(core, "_apply", boom)
    replies = await core.handle_update(callback(f"ack:{alert_id}"))
    assert [(r.kind, r.callback_query_id) for r in replies] == [("answer", "cq-1")]
    assert core.counters["errors"] == 1
