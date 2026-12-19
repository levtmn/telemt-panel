# ruff: noqa: PT018
"""The Telegram ID of a user: the field on the card, conflicts, unlinking, the list mark."""

from __future__ import annotations

import pytest
from sqlalchemy import update

from mtpanel.db.engine import write_tx
from mtpanel.db.models import User
from tests.integration.ui_users.conftest import (
    ALL_SECRETS,
    Ui,
    World,
    db_user,
    flash_texts,
    text_of,
)

TG = 424242


def card(world: World, name: str) -> str:
    return f"/users/{world.user_ids[name]}"


def target(world: World, name: str) -> str:
    return f"{card(world, name)}/telegram"


async def link_in_db(ui: Ui, name: str, tg_id: int, state: str = "linked", **extra: int) -> None:
    async with write_tx(ui.env.sm) as session:
        await session.execute(
            update(User)
            .where(User.username == name)
            .values(telegram_user_id=tg_id, telegram_state=state, telegram_linked_at=1, **extra)
        )


async def test_the_card_has_the_field_and_says_not_linked(ui: Ui, world: World) -> None:
    page = (await ui.get(card(world, "alice"))).text
    assert 'name="telegram_user_id"' in page
    assert f'action="{card(world, "alice")}/telegram"' in page
    assert "не привязан" in text_of(page)
    # the old "not available yet" caption is gone and the new one says what happens
    assert "Пока недоступно" not in page and "бот для пользователей ещё не подключён" not in page
    assert "Сообщения о сроке идут в Telegram" in text_of(page)


async def test_pasting_an_id_links_the_account(ui: Ui, world: World) -> None:
    response = await ui.post(target(world, "alice"), {"telegram_user_id": f" {TG} "})
    assert response.status_code == 303
    user = await db_user(ui.env, "alice")
    assert (user.telegram_user_id, user.telegram_state, user.telegram_seen_at) == (
        TG,
        "linked",
        None,
    )
    page = (await ui.follow(response)).text
    assert "Telegram ID привязан." in flash_texts(page)
    summary = text_of(page[page.index('id="telegram-summary"') :][:600])
    assert str(TG) in summary and "привязан" in summary and "ещё не писал боту" in summary
    assert "последнее сообщение" not in summary
    audits = [r.action for r in await ui.env.audit() if r.entity_id == user.id]
    assert "user.telegram_link" in audits
    assert 'value="424242"' in page  # the form shows the current id


@pytest.mark.parametrize(
    ("state", "seen", "words"),
    [
        ("started", 1_700_000_000, ("пишет боту", "последнее сообщение боту")),
        ("blocked", None, ("бот заблокирован",)),
        ("linked", None, ("ещё не писал боту",)),
    ],
)
async def test_the_card_shows_the_state_and_the_last_message(
    ui: Ui, world: World, state: str, seen: int | None, words: tuple[str, ...]
) -> None:
    extra = {} if seen is None else {"telegram_seen_at": seen}
    await link_in_db(ui, "alice", TG, state, **extra)
    page = (await ui.get(card(world, "alice"))).text
    summary = text_of(page[page.index('id="telegram-summary"') :][:600])
    for word in words:
        assert word in summary


async def test_an_id_that_belongs_to_another_user_is_refused_with_a_link(
    ui: Ui, world: World
) -> None:
    await link_in_db(ui, "bob", TG)
    response = await ui.post(target(world, "alice"), {"telegram_user_id": str(TG)})
    assert response.status_code == 422
    text = text_of(response.text)
    assert "уже привязан к пользователю bob" in text
    assert f'href="/users/{world.user_ids["bob"]}"' in response.text
    assert (await db_user(ui.env, "alice")).telegram_user_id is None
    assert (await db_user(ui.env, "bob")).telegram_user_id == TG
    assert str(TG) in response.text  # what was typed is shown back


async def test_the_id_of_a_deleted_user_does_not_count(ui: Ui, world: World) -> None:
    await link_in_db(ui, "grace", TG)  # grace is deleted
    response = await ui.post(target(world, "alice"), {"telegram_user_id": str(TG)})
    assert response.status_code == 303
    assert (await db_user(ui.env, "alice")).telegram_user_id == TG


@pytest.mark.parametrize(
    "value", ["abc", "0", "-5", "12.5", "@name", "1 2", "٤٢", "9" * 20, str(2**63), "1e3"]
)
async def test_bad_values_are_refused(ui: Ui, world: World, value: str) -> None:
    response = await ui.post(target(world, "alice"), {"telegram_user_id": value})
    assert response.status_code == 422
    assert "Telegram ID — положительное целое число" in text_of(response.text)
    assert "Действие «Telegram ID» не выполнено" in text_of(response.text)
    assert (await db_user(ui.env, "alice")).telegram_user_id is None


async def test_clearing_the_field_unlinks(ui: Ui, world: World) -> None:
    await link_in_db(ui, "alice", TG, "started", telegram_seen_at=5)
    response = await ui.post(target(world, "alice"), {"telegram_user_id": ""})
    assert response.status_code == 303
    user = await db_user(ui.env, "alice")
    assert (
        user.telegram_user_id,
        user.telegram_state,
        user.telegram_linked_at,
        user.telegram_seen_at,
    ) == (None, None, None, None)
    assert "Telegram отвязан." in flash_texts((await ui.follow(response)).text)
    assert "user.telegram_unlink" in [r.action for r in await ui.env.audit()]


async def test_the_audit_block_of_the_card_names_the_action_in_russian(
    ui: Ui, world: World
) -> None:
    await ui.post(target(world, "alice"), {"telegram_user_id": str(TG)})
    page = (await ui.get(card(world, "alice"))).text
    assert "Привязка Telegram" in text_of(page)


@pytest.mark.parametrize("name", ["grace", "frank"])
async def test_deleted_users_have_no_such_page_and_disabled_ones_can_be_linked(
    ui: Ui, world: World, name: str
) -> None:
    response = await ui.post(target(world, name), {"telegram_user_id": str(TG)})
    if name == "grace":  # deleted
        assert response.status_code == 404
        assert (await db_user(ui.env, name)).telegram_user_id is None
    else:  # disabled
        assert response.status_code == 303
        assert (await db_user(ui.env, name)).telegram_user_id == TG


async def test_an_unknown_user_is_404(ui: Ui) -> None:
    assert (await ui.post("/users/99999/telegram", {"telegram_user_id": "5"})).status_code == 404
    assert (await ui.post("/users/abc/telegram", {"telegram_user_id": "5"})).status_code == 404


async def test_no_secret_in_the_redirect_the_flash_or_the_list(ui: Ui, world: World) -> None:
    response = await ui.post(target(world, "alice"), {"telegram_user_id": str(TG)})
    assert response.status_code == 303
    assert not any(secret in response.headers["location"] for secret in ALL_SECRETS)
    flashes = " ".join(flash_texts((await ui.follow(response)).text))
    assert not any(secret in flashes for secret in ALL_SECRETS)
    listing = (await ui.get("/users")).text
    assert not any(secret in listing for secret in ALL_SECRETS)
    audit_text = " ".join(f"{r.summary}|{r.diff_json}" for r in await ui.env.audit())
    assert not any(secret in audit_text for secret in ALL_SECRETS)


async def test_the_list_marks_linked_users_with_a_text_alternative(ui: Ui, world: World) -> None:
    await link_in_db(ui, "alice", TG, "started")
    await link_in_db(ui, "carol", TG + 1, "blocked")
    page = (await ui.get("/users")).text
    assert page.count('class="users-tg"') == 2
    assert 'title="Telegram привязан: пишет боту"' in page
    assert 'aria-label="Telegram привязан: бот заблокирован"' in page
    # a user without an id has no mark
    bob_row = page[page.index(">bob<") - 400 : page.index(">bob<") + 200]
    assert "users-tg" not in bob_row
