# ruff: noqa: PT018
"""T13: the welcome message on create, the «Отправить ссылки» button, observe mode."""

from __future__ import annotations

from collections.abc import Sequence

import pytest
from sqlalchemy import select, update

from mtpanel.db.engine import read_session, write_tx
from mtpanel.db.models import AuditLog, Node, Notification, Setting, User
from mtpanel.domain import bot_identity
from tests.integration.ui_users.conftest import ALL_SECRETS, Ui, World, db_user, flash_texts
from tests.integration.ui_users.test_create import valid_form

SECRET = "00112233445566778899aabbccddeeff"  # alice's secret in the fixtures


async def notes(ui: Ui) -> list[Notification]:
    async with read_session(ui.env.sm) as s:
        return list((await s.scalars(select(Notification).order_by(Notification.id))).all())


async def audits(ui: Ui, action: str) -> Sequence[AuditLog]:
    async with read_session(ui.env.sm) as s:
        return (await s.scalars(select(AuditLog).where(AuditLog.action == action))).all()


async def go_managed(ui: Ui, bot: bool = True) -> None:
    """Leave observe mode (the fixtures' node only observes) and learn the bot's username."""
    async with write_tx(ui.env.sm) as s:
        await s.execute(update(Node).values(mode="managed"))
        if bot:
            await bot_identity.store_bot_username(s, "panel_bot", now=1)


def send_url(world: World, name: str) -> str:
    return f"/users/{world.user_ids[name]}/send-links"


def create_form(world: World, **overrides: str) -> dict[str, str]:
    return valid_form(world, expires_on="2099-01-01", **overrides)


# --- no welcome without the owner's action ------------------------------------------------------


async def test_users_made_by_the_fixtures_and_imports_get_no_welcome(ui: Ui, world: World) -> None:
    # the domain function (used by the importer path and the CLI) queues nothing by itself
    await go_managed(ui)
    assert await notes(ui) == []


# --- create ---------------------------------------------------------------------------------------


async def test_creating_a_user_queues_one_welcome(ui: Ui, world: World) -> None:
    await go_managed(ui)
    response = await ui.post("/users", create_form(world))
    assert response.status_code == 303
    user = await db_user(ui.env, "newbie")
    (row,) = await notes(ui)
    assert row.dedup_key == f"welcome:{user.id}"
    assert (row.template_key, row.channel, row.recipient) == (
        "user.welcome",
        "email_user",
        "newbie@example.com",
    )
    assert row.include_links is True and row.status == "pending"
    assert user.secret not in row.body and user.secret not in row.context_json
    assert "Основной" not in row.body and "Резервный" not in row.body
    assert "1. " in row.body and "2. " in row.body and "https://t.me/panel_bot" in row.body
    # the creation flash is unchanged, and the page does not announce the message
    card = await ui.follow(response)
    assert flash_texts(card.text) == ["Пользователь newbie создан."]


async def test_a_second_created_user_queues_their_own_and_a_resave_nothing(
    ui: Ui, world: World
) -> None:
    await go_managed(ui)
    await ui.post("/users", create_form(world))
    await ui.post("/users", create_form(world, username="second", email="second@example.com"))
    first = await db_user(ui.env, "newbie")
    second = await db_user(ui.env, "second")
    assert [r.dedup_key for r in await notes(ui)] == [
        f"welcome:{first.id}",
        f"welcome:{second.id}",
    ]
    edit = {"display_name": "Новое имя", "email": "newbie@example.com", "notify_email": "1"}
    assert (await ui.post(f"/users/{first.id}/edit", edit)).status_code == 303
    assert len(await notes(ui)) == 2


async def test_creating_in_observe_mode_works_but_sends_no_welcome(ui: Ui, world: World) -> None:
    response = await ui.post("/users", create_form(world))
    assert response.status_code == 303
    assert (await db_user(ui.env, "newbie")).username == "newbie"
    assert await notes(ui) == []


async def test_a_user_without_an_address_gets_a_suppressed_row(ui: Ui, world: World) -> None:
    await go_managed(ui)
    await ui.post("/users", create_form(world, email=""))
    (row,) = await notes(ui)
    assert row.status == "suppressed" and row.last_error == "у пользователя не указана почта"


async def test_a_failing_welcome_never_undoes_the_creation(
    ui: Ui, world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    await go_managed(ui)

    async def broken(*args: object, **kwargs: object) -> None:
        raise RuntimeError("boom " + SECRET)

    monkeypatch.setattr("mtpanel.domain.user_notices.queue_welcome", broken)
    response = await ui.post("/users", create_form(world))
    assert response.status_code == 303
    assert (await db_user(ui.env, "newbie")).username == "newbie"
    assert await notes(ui) == []


# --- the button -----------------------------------------------------------------------------------


async def test_the_card_has_the_button_form(ui: Ui, world: World) -> None:
    page = (await ui.get(f"/users/{world.user_ids['alice']}")).text
    assert f'action="{send_url(world, "alice")}"' in page
    assert 'name="confirm_send_links"' in page
    assert "Отправить ссылки" in page


async def test_the_button_queues_the_message_audits_and_flashes(ui: Ui, world: World) -> None:
    await go_managed(ui)
    response = await ui.post(send_url(world, "alice"), {"confirm_send_links": "1"})
    assert response.status_code == 303
    assert response.headers["location"] == f"/users/{world.user_ids['alice']}"
    (row,) = await notes(ui)
    minute = row.created_at // 60
    assert row.dedup_key == f"welcome:{world.user_ids['alice']}:{minute}"
    assert (row.template_key, row.recipient, row.include_links) == (
        "user.welcome",
        "alice@example.com",
        True,
    )
    assert SECRET not in row.body and SECRET not in row.context_json
    (entry,) = await audits(ui, "user.send_links")
    assert entry.entity_id == world.user_ids["alice"]
    assert entry.actor.startswith("admin:")
    assert SECRET not in (entry.diff_json or "") and SECRET not in (entry.summary or "")
    page = await ui.follow(response)
    assert flash_texts(page.text) == ["Ссылки отправлены"]


async def test_the_button_can_be_used_again_later(ui: Ui, world: World) -> None:
    await go_managed(ui)
    form = {"confirm_send_links": "1"}
    await ui.post(send_url(world, "alice"), form)
    ui.env.clock.advance(300)
    await ui.post(send_url(world, "alice"), form)
    keys = [r.dedup_key for r in await notes(ui)]
    assert len(keys) == len(set(keys)) == 2


async def test_a_double_click_in_one_minute_queues_one_and_says_so(ui: Ui, world: World) -> None:
    await go_managed(ui)
    form = {"confirm_send_links": "1"}
    await ui.post(send_url(world, "alice"), form)
    again = await ui.follow(await ui.post(send_url(world, "alice"), form))
    assert len(await notes(ui)) == 1
    flashes = flash_texts(again.text)
    assert flashes[0] == "Ссылки отправлены"  # the first click, shown on this page
    text = flashes[-1]
    assert text.startswith("Ссылки не отправлены.") and "только что" in text


async def test_the_button_needs_the_confirmation(ui: Ui, world: World) -> None:
    await go_managed(ui)
    response = await ui.post(send_url(world, "alice"), {})
    assert response.status_code == 422
    assert "Подтвердите отправку" in response.text
    assert await notes(ui) == []
    assert await audits(ui, "user.send_links") == []


async def test_the_button_needs_a_csrf_token(ui: Ui, world: World) -> None:
    await go_managed(ui)
    response = await ui.post(send_url(world, "alice"), {"confirm_send_links": "1"}, csrf=False)
    assert response.status_code in (400, 403)
    assert await notes(ui) == []
    assert await audits(ui, "user.send_links") == []


async def test_observe_mode_answers_with_an_explanation_instead_of_sending(
    ui: Ui, world: World
) -> None:
    response = await ui.post(send_url(world, "alice"), {"confirm_send_links": "1"})
    assert response.status_code == 303
    (text,) = flash_texts((await ui.follow(response)).text)
    assert text.startswith("Ссылки не отправлены.")
    assert "наблюдает" in text and "ссылки не работают" in text
    assert await notes(ui) == []
    assert await audits(ui, "user.send_links") == []


async def test_a_disabled_user_gets_the_reason_not_the_links(ui: Ui, world: World) -> None:
    await go_managed(ui)
    response = await ui.post(send_url(world, "frank"), {"confirm_send_links": "1"})
    (text,) = flash_texts((await ui.follow(response)).text)
    assert "Пользователь отключён" in text
    assert await notes(ui) == []


@pytest.mark.parametrize("name", ["grace", "nobody"])
async def test_deleted_and_unknown_users_are_404(ui: Ui, world: World, name: str) -> None:
    await go_managed(ui)
    uid = world.user_ids.get(name, 99999)
    response = await ui.post(f"/users/{uid}/send-links", {"confirm_send_links": "1"})
    assert response.status_code == 404
    assert await notes(ui) == []


async def test_a_system_user_is_404(ui: Ui, world: World) -> None:
    await go_managed(ui)
    async with write_tx(ui.env.sm) as s:
        await s.execute(update(User).where(User.username == "erin").values(is_system=True))
    response = await ui.post(send_url(world, "erin"), {"confirm_send_links": "1"})
    assert response.status_code == 404
    assert await notes(ui) == []


async def test_the_user_without_an_address_gets_the_reason(ui: Ui, world: World) -> None:
    await go_managed(ui)
    response = await ui.post(send_url(world, "bob"), {"confirm_send_links": "1"})  # bob: no e-mail
    (text,) = flash_texts((await ui.follow(response)).text)
    assert text == "Ссылки не отправлены. у пользователя не указана почта"
    (row,) = await notes(ui)
    assert row.status == "suppressed"
    assert await audits(ui, "user.send_links") == []


async def test_nothing_secret_is_flashed_or_audited(ui: Ui, world: World) -> None:
    await go_managed(ui)
    response = await ui.post(send_url(world, "alice"), {"confirm_send_links": "1"})
    flashes = flash_texts((await ui.follow(response)).text)
    async with read_session(ui.env.sm) as s:
        trail = " ".join(
            f"{a.summary} {a.diff_json}" for a in (await s.scalars(select(AuditLog))).all()
        )
        settings = " ".join(str(r.value_json) for r in (await s.scalars(select(Setting))).all())
    for secret in ALL_SECRETS:
        assert all(secret not in text for text in flashes)
        assert secret not in trail and secret not in settings
