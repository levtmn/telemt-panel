"""The single-user actions: edit, plan, expiry, status, rotate secret, delete."""

from __future__ import annotations

import re
from datetime import date
from typing import Any

import pytest
from sqlalchemy import select, update

from mtpanel.db.engine import read_session, write_tx
from mtpanel.db.models import AuditLog, SubscriptionPeriod, User
from mtpanel.timeutil import expiry_ts
from tests.integration.ui_users.conftest import (
    ALL_SECRETS,
    SECRETS,
    Ui,
    World,
    db_user,
    flash_texts,
    text_of,
)

SECRET_RE = re.compile(r"[0-9a-f]{32}")
ACTIONS = ("edit", "telegram", "plan", "expiry", "status", "rotate-secret", "delete")

COLUMNS = (
    "display_name",
    "email",
    "category",
    "notes",
    "devices_override",
    "notify_email",
    "notify_telegram",
    "plan_id",
    "expires_at",
    "expiry_nonstandard",
    "status",
    "disabled_reason",
    "secret",
    "secret_rotated_at",
    "rev",
    "updated_at",
    "deleted_at",
    "telegram_user_id",
    "telegram_state",
)


async def snapshot(ui: Ui, username: str) -> tuple[Any, ...]:
    user = await db_user(ui.env, username)
    return tuple(getattr(user, column) for column in COLUMNS)


async def audit_actions(ui: Ui, user_id: int) -> list[str]:
    return [
        r.action for r in await ui.env.audit() if r.entity_id == user_id and r.entity_type == "user"
    ]


async def periods(ui: Ui, user_id: int) -> list[SubscriptionPeriod]:
    async with read_session(ui.env.sm) as s:
        return list(
            (
                await s.scalars(
                    select(SubscriptionPeriod)
                    .where(SubscriptionPeriod.user_id == user_id)
                    .order_by(SubscriptionPeriod.id)
                )
            ).all()
        )


def url(world: World, username: str, action: str) -> str:
    return f"/users/{world.user_ids[username]}/{action}"


def open_sections(page: str) -> list[str]:
    """Titles of the ``<details>`` blocks that are open (a failed form opens its own)."""
    return re.findall(
        r'<details class="users-action" id="form-\w+" open data-failed>'
        r"\s*<summary>([^<]*)</summary>",
        page,
    )


# --- edit ---------------------------------------------------------------------------------------


EDIT_ALICE = {
    "display_name": "Алиса Новая",
    "email": "new@example.com",
    "category": "семья",
    "notes": "новая заметка",
    "devices_override": "4",
    "notify_telegram": "1",  # notify_email unchecked: absent from the form
}


async def test_edit_saves_every_field_and_redirects_to_the_card(ui: Ui, world: World) -> None:
    response = await ui.post(url(world, "alice", "edit"), EDIT_ALICE)
    assert response.status_code == 303
    assert response.headers["location"] == f"/users/{world.user_ids['alice']}"
    user = await db_user(ui.env, "alice")
    assert user.display_name == "Алиса Новая"
    assert user.email == "new@example.com"
    assert user.category == "семья"
    assert user.notes == "новая заметка"
    assert user.devices_override == 4
    assert user.notify_email is False
    assert user.notify_telegram is True
    card = await ui.follow(response)
    assert flash_texts(card.text) == ["Данные пользователя сохранены."]
    assert "Алиса Новая" in card.text


async def test_edit_does_not_touch_the_node_relevant_state(ui: Ui, world: World) -> None:
    before = await db_user(ui.env, "alice")
    await ui.post(url(world, "alice", "edit"), EDIT_ALICE)
    after = await db_user(ui.env, "alice")
    assert (after.rev, after.secret, after.expires_at, after.status, after.plan_id) == (
        before.rev,
        before.secret,
        before.expires_at,
        before.status,
        before.plan_id,
    )


async def test_edit_clears_the_optional_fields(ui: Ui, world: World) -> None:
    await ui.post(
        url(world, "alice", "edit"),
        {
            "display_name": "Алиса",
            "email": "",
            "category": "",
            "notes": "",
            "devices_override": "",
            "notify_email": "1",
            "notify_telegram": "1",
        },
    )
    user = await db_user(ui.env, "alice")
    assert (user.email, user.category, user.notes, user.devices_override) == (
        None,
        None,
        None,
        None,
    )
    assert user.notify_email
    assert user.notify_telegram


async def test_edit_writes_one_audit_row_and_none_without_a_change(ui: Ui, world: World) -> None:
    alice = world.user_ids["alice"]
    await ui.post(url(world, "alice", "edit"), EDIT_ALICE)
    rows = [r for r in await ui.env.audit("user.update") if r.entity_id == alice]
    assert len(rows) == 1
    assert re.fullmatch(r"admin:\d+", rows[0].actor)
    assert "alice" in (rows[0].summary or "")
    same = {
        **EDIT_ALICE,
        "notify_email": "1",
    }
    await ui.post(url(world, "alice", "edit"), same)
    assert len([r for r in await ui.env.audit("user.update") if r.entity_id == alice]) == 2
    await ui.post(url(world, "alice", "edit"), same)  # identical again: nothing to record
    assert len([r for r in await ui.env.audit("user.update") if r.entity_id == alice]) == 2


async def test_edit_cannot_change_the_login_or_other_protected_fields(ui: Ui, world: World) -> None:
    before = await snapshot(ui, "alice")
    await ui.post(
        url(world, "alice", "edit"),
        {
            "display_name": "Алиса Иванова",
            "email": "alice@example.com",
            "category": "друзья",
            "notes": "Первая запись",
            "devices_override": "",
            "notify_email": "1",
            "notify_telegram": "1",
            "username": "hacker",
            "secret": "f" * 32,
            "status": "deleted",
            "plan_id": str(world.plan_ids["free"]),
            "expires_at": "0",
            "rev": "99",
            "is_system": "1",
        },
    )
    user = await db_user(ui.env, "alice")
    assert user.username == "alice"
    assert await snapshot(ui, "alice") == before


EDIT_ERRORS = [
    ({"display_name": ""}, "Поле «Имя» обязательно"),
    ({"display_name": "я" * 201}, "слишком длинное"),
    ({"email": "not-an-email"}, "нужен адрес вида name@example.com"),
    ({"devices_override": "0"}, "не меньше 1"),
    ({"devices_override": "abc"}, "введите целое число"),
    ({"devices_override": "1001"}, "не больше 1000"),
    ({"notes": "я" * 4001}, "слишком длинное"),
    ({"category": "я" * 65}, "слишком длинное"),
]


@pytest.mark.parametrize(("override", "message"), EDIT_ERRORS)
async def test_edit_errors_rerender_the_card_with_the_entered_values(
    ui: Ui, world: World, override: dict[str, str], message: str
) -> None:
    before = await snapshot(ui, "alice")
    data = {**EDIT_ALICE, **override}
    response = await ui.post(url(world, "alice", "edit"), data)
    assert response.status_code == 422
    page = response.text
    assert message in page
    assert open_sections(page) == ["Редактировать данные"]
    assert "<title>Алиса Иванова · Панель MTProto</title>" in page  # still the card
    assert "is-invalid" in page
    assert await snapshot(ui, "alice") == before
    if "display_name" not in override:
        assert 'name="display_name" type="text" value="Алиса Новая"' in page
    # the other forms keep the stored values
    assert 'name="expires_on" type="date" value="2026-01-31"' in page


async def test_edit_error_page_keeps_the_notify_checkboxes_as_sent(ui: Ui, world: World) -> None:
    data = {**EDIT_ALICE, "display_name": "", "notify_email": "1"}
    del data["notify_telegram"]
    page = (await ui.post(url(world, "alice", "edit"), data)).text
    assert re.search(r'id="f-notify_email" name="notify_email" value="1" checked', page)
    assert not re.search(r'id="f-notify_telegram" name="notify_telegram" value="1" checked', page)


# --- plan ---------------------------------------------------------------------------------------


async def test_plan_change_updates_the_plan_history_and_audit(ui: Ui, world: World) -> None:
    alice = world.user_ids["alice"]
    response = await ui.post(
        url(world, "alice", "plan"),
        {"plan_id": str(world.plan_ids["m3d3"]), "plan_comment": "апгрейд"},
    )
    assert response.status_code == 303
    assert (await db_user(ui.env, "alice")).plan_id == world.plan_ids["m3d3"]
    assert "user.plan" in await audit_actions(ui, alice)
    rows = await periods(ui, alice)
    assert [r.source for r in rows] == ["admin", "admin_edit"]
    assert rows[-1].comment == "апгрейд"
    assert rows[-1].prev_expires_at == rows[-1].new_expires_at  # the term is not touched
    card = await ui.follow(response)
    assert flash_texts(card.text) == ["Тариф изменён."]
    text = text_of(card.text)
    assert "3 месяца, 3 устройства (платный)" in text
    assert "тариф: Месяц, 2 устройства → 3 месяца, 3 устройства" in text
    assert "апгрейд" in text


async def test_plan_change_to_the_same_plan_changes_nothing(ui: Ui, world: World) -> None:
    before = await snapshot(ui, "alice")
    response = await ui.post(url(world, "alice", "plan"), {"plan_id": str(world.plan_ids["m1d2"])})
    assert response.status_code == 303
    assert await snapshot(ui, "alice") == before
    assert "user.plan" not in await audit_actions(ui, world.user_ids["alice"])


PLAN_ERRORS = [
    ({"plan_id": ""}, "Поле «Тариф» обязательно."),
    ({"plan_id": "abc"}, "введите целое число"),
    ({"plan_id": "99999"}, "Тариф не найден"),
    ({"plan_id": "99999999999999999999"}, "слишком большое число"),
    ({"plan_id": "old"}, "введите целое число"),
]


@pytest.mark.parametrize(("data", "message"), PLAN_ERRORS)
async def test_plan_errors_rerender_the_card(
    ui: Ui, world: World, data: dict[str, str], message: str
) -> None:
    before = await snapshot(ui, "alice")
    response = await ui.post(url(world, "alice", "plan"), data)
    assert response.status_code == 422
    assert message in response.text
    assert open_sections(response.text) == ["Сменить тариф"]
    assert await snapshot(ui, "alice") == before


async def test_a_deactivated_plan_is_refused(ui: Ui, world: World) -> None:
    before = await snapshot(ui, "alice")
    response = await ui.post(url(world, "alice", "plan"), {"plan_id": str(world.plan_ids["old"])})
    assert response.status_code == 422
    assert "Тариф отключён" in response.text
    assert await snapshot(ui, "alice") == before


async def test_a_too_long_plan_comment_is_reported_under_its_field(ui: Ui, world: World) -> None:
    response = await ui.post(
        url(world, "alice", "plan"),
        {"plan_id": str(world.plan_ids["m3d3"]), "plan_comment": "я" * 501},
    )
    assert response.status_code == 422
    assert (
        re.search(
            r'name="plan_comment"[^>]*is-invalid|is-invalid[^>]*name="plan_comment"', response.text
        )
        or "слишком длинное" in response.text
    )
    assert (await db_user(ui.env, "alice")).plan_id == world.plan_ids["m1d2"]


# --- expiry -------------------------------------------------------------------------------------


async def test_expiry_is_set_to_23_59_msk_of_the_date(ui: Ui, world: World) -> None:
    alice = world.user_ids["alice"]
    rev = (await db_user(ui.env, "alice")).rev
    response = await ui.post(
        url(world, "alice", "expiry"),
        {"expires_on": "2026-05-05", "expiry_comment": "оплатил наличными"},
    )
    assert response.status_code == 303
    user = await db_user(ui.env, "alice")
    assert user.expires_at == expiry_ts(date(2026, 5, 5))
    assert user.rev == rev + 1  # the nodes will pick the change up
    assert "user.expiry" in await audit_actions(ui, alice)
    last = (await periods(ui, alice))[-1]
    assert (last.source, last.comment) == ("admin_edit", "оплатил наличными")
    assert last.new_expires_at == expiry_ts(date(2026, 5, 5))
    card = await ui.follow(response)
    assert flash_texts(card.text) == ["Срок обновлён."]
    assert "05.05.2026 (23:59 МСК)" in text_of(card.text)


async def test_an_empty_date_means_no_expiry(ui: Ui, world: World) -> None:
    await ui.post(url(world, "alice", "expiry"), {"expires_on": ""})
    assert (await db_user(ui.env, "alice")).expires_at is None
    assert "Срок бессрочно" in text_of((await ui.get(f"/users/{world.user_ids['alice']}")).text)


async def test_a_date_can_be_given_to_a_user_without_expiry(ui: Ui, world: World) -> None:
    await ui.post(url(world, "erin", "expiry"), {"expires_on": "2026-03-03"})
    assert (await db_user(ui.env, "erin")).expires_at == expiry_ts(date(2026, 3, 3))


async def test_today_needs_no_confirmation_but_a_past_date_does(ui: Ui, world: World) -> None:
    # 2026-01-01 23:59 MSK is still ahead of "now" (03:00 MSK)
    assert (
        await ui.post(url(world, "alice", "expiry"), {"expires_on": "2026-01-01"})
    ).status_code == 303
    before = await snapshot(ui, "dave")
    response = await ui.post(url(world, "dave", "expiry"), {"expires_on": "2025-12-31"})
    assert response.status_code == 422
    assert "Срок уже прошёл: доступ будет отключён сразу" in response.text
    assert open_sections(response.text) == ["Изменить срок"]
    assert await snapshot(ui, "dave") == before
    # the entered date survives the error
    assert 'name="expires_on" type="date" value="2025-12-31"' in response.text


async def test_a_past_date_with_the_confirmation_is_applied(ui: Ui, world: World) -> None:
    response = await ui.post(
        url(world, "dave", "expiry"), {"expires_on": "2025-12-31", "confirm_past": "1"}
    )
    assert response.status_code == 303
    assert (await db_user(ui.env, "dave")).expires_at == expiry_ts(date(2025, 12, 31))
    card = await ui.follow(response)
    assert "истёк" in text_of(card.text)
    assert '<span class="badge text-bg-danger">Истёк</span>' in card.text


EXPIRY_ERRORS = [
    ({"expires_on": "05.05.2026"}, "дата в формате ГГГГ-ММ-ДД"),
    ({"expires_on": "2026-02-30"}, "дата в формате ГГГГ-ММ-ДД"),
    ({"expires_on": "2026-W40-3"}, "дата в формате ГГГГ-ММ-ДД"),
    ({"expires_on": "x" * 40}, "дата в формате ГГГГ-ММ-ДД"),
    ({"expires_on": "1999-12-31", "confirm_past": "1"}, "год должен быть от 2000 до 2100"),
    ({"expires_on": "2101-01-01"}, "год должен быть от 2000 до 2100"),
    ({"expires_on": "2026-05-05", "expiry_comment": "я" * 501}, "слишком длинное"),
]


@pytest.mark.parametrize(("data", "message"), EXPIRY_ERRORS)
async def test_expiry_errors_rerender_the_card(
    ui: Ui, world: World, data: dict[str, str], message: str
) -> None:
    before = await snapshot(ui, "alice")
    response = await ui.post(url(world, "alice", "expiry"), data)
    assert response.status_code == 422
    assert message in response.text
    assert open_sections(response.text) == ["Изменить срок"]
    assert await snapshot(ui, "alice") == before
    assert "user.expiry" not in await audit_actions(ui, world.user_ids["alice"])


async def test_the_same_date_is_a_no_op(ui: Ui, world: World) -> None:
    alice = world.user_ids["alice"]
    before = await snapshot(ui, "alice")
    response = await ui.post(url(world, "alice", "expiry"), {"expires_on": "2026-01-31"})
    assert response.status_code == 303
    assert await snapshot(ui, "alice") == before
    assert len(await periods(ui, alice)) == 1


async def test_saving_the_date_of_a_nonstandard_expiry_normalises_it(ui: Ui, world: World) -> None:
    alice = world.user_ids["alice"]
    async with write_tx(ui.env.sm) as s:
        await s.execute(
            update(User)
            .where(User.id == alice)
            .values(expires_at=expiry_ts(date(2026, 1, 31)) - 5 * 3600, expiry_nonstandard=True)
        )
    await ui.post(url(world, "alice", "expiry"), {"expires_on": "2026-01-31"})
    user = await db_user(ui.env, "alice")
    assert user.expires_at == expiry_ts(date(2026, 1, 31))
    assert user.expiry_nonstandard is False
    assert (await periods(ui, alice))[-1].comment == "Нормализация срока до 23:59 МСК"


# --- status -------------------------------------------------------------------------------------


async def test_disable_with_a_reason_and_a_comment(ui: Ui, world: World) -> None:
    alice = world.user_ids["alice"]
    rev = (await db_user(ui.env, "alice")).rev
    response = await ui.post(
        url(world, "alice", "status"),
        {"action": "disable", "reason": "abuse", "status_comment": "спам"},
    )
    assert response.status_code == 303
    user = await db_user(ui.env, "alice")
    assert (user.status, user.disabled_reason, user.rev) == ("disabled", "abuse", rev + 1)
    rows = [r for r in await ui.env.audit("user.disable") if r.entity_id == alice]
    assert len(rows) == 1
    assert "спам" in (rows[0].summary or "")
    card = await ui.follow(response)
    assert flash_texts(card.text) == ["Пользователь отключён."]
    text = text_of(card.text)
    assert "Отключён" in text
    assert "Причина: нарушение правил" in text


async def test_disable_without_a_reason_means_admin(ui: Ui, world: World) -> None:
    await ui.post(url(world, "alice", "status"), {"action": "disable"})
    user = await db_user(ui.env, "alice")
    assert (user.status, user.disabled_reason) == ("disabled", "admin")


async def test_enable_clears_the_reason(ui: Ui, world: World) -> None:
    frank = world.user_ids["frank"]
    response = await ui.post(
        url(world, "frank", "status"), {"action": "enable", "status_comment": "извинился"}
    )
    assert response.status_code == 303
    user = await db_user(ui.env, "frank")
    assert (user.status, user.disabled_reason) == ("active", None)
    assert [r for r in await ui.env.audit("user.enable") if r.entity_id == frank]
    assert flash_texts((await ui.follow(response)).text) == ["Пользователь включён."]


async def test_enabling_an_expired_user_warns_that_access_stays_closed(
    ui: Ui, world: World
) -> None:
    await ui.post(url(world, "bob", "status"), {"action": "disable"})
    text = text_of((await ui.get(f"/users/{world.user_ids['bob']}")).text)
    assert "Срок пользователя истёк: после включения доступ останется закрытым" in text


async def test_disabling_a_disabled_user_keeps_the_recorded_reason(ui: Ui, world: World) -> None:
    await ui.post(url(world, "frank", "status"), {"action": "disable"})
    assert (await db_user(ui.env, "frank")).disabled_reason == "abuse"


@pytest.mark.parametrize(
    ("data", "message"),
    [
        ({"action": "explode"}, "Неизвестное действие."),
        ({}, "Неизвестное действие."),
        ({"action": "disable", "reason": "xyz"}, "Причина отключения"),
        ({"action": "disable", "status_comment": "я" * 501}, "слишком длинное"),
    ],
)
async def test_status_errors_rerender_the_card(
    ui: Ui, world: World, data: dict[str, str], message: str
) -> None:
    before = await snapshot(ui, "alice")
    response = await ui.post(url(world, "alice", "status"), data)
    assert response.status_code == 422
    assert message in response.text
    assert open_sections(response.text) == ["Отключить доступ"]
    assert await snapshot(ui, "alice") == before


# --- rotate secret ------------------------------------------------------------------------------


async def test_rotate_needs_the_confirmation_checkbox(ui: Ui, world: World) -> None:
    before = await snapshot(ui, "alice")
    for data in ({}, {"confirm_rotate": ""}, {"confirm_rotate": "0"}, {"confirm_rotate": "no"}):
        response = await ui.post(url(world, "alice", "rotate-secret"), data)
        assert response.status_code == 422
        assert "Подтвердите, что понимаете последствия смены секрета." in response.text
        assert open_sections(response.text) == ["Сменить секрет"]
        assert await snapshot(ui, "alice") == before
    assert "user.secret_rotate" not in await audit_actions(ui, world.user_ids["alice"])
    # the secret on the re-rendered card is still the old one
    assert SECRETS["alice"] in response.text


async def test_rotate_gives_new_links_and_never_shows_a_secret_in_the_flash(
    ui: Ui, world: World
) -> None:
    alice = world.user_ids["alice"]
    rev = (await db_user(ui.env, "alice")).rev
    response = await ui.post(url(world, "alice", "rotate-secret"), {"confirm_rotate": "1"})
    assert response.status_code == 303
    assert response.headers["location"] == f"/users/{alice}"
    assert not SECRET_RE.search(response.text)
    user = await db_user(ui.env, "alice")
    assert SECRET_RE.fullmatch(user.secret)
    assert user.secret != SECRETS["alice"]
    assert user.rev == rev + 1
    assert user.secret_rotated_at == ui.env.clock.now()

    card = await ui.follow(response)
    assert flash_texts(card.text) == [
        "Секрет сменён. Старые ссылки перестанут работать; новые показаны ниже."
    ]
    assert user.secret in card.text  # the card shows the new links
    assert SECRETS["alice"] not in card.text
    assert "Секрет сменён 01.01.2026 03:00 МСК" in text_of(card.text)
    assert len(re.findall(re.escape(f"secret=ee{user.secret}"), card.text)) >= 2


async def test_rotate_audit_holds_fingerprints_only(ui: Ui, world: World) -> None:
    await ui.post(url(world, "alice", "rotate-secret"), {"confirm_rotate": "1"})
    user = await db_user(ui.env, "alice")
    rows = [r for r in await ui.env.audit("user.secret_rotate") if r.entity_id == user.id]
    assert len(rows) == 1
    blob = f"{rows[0].summary}|{rows[0].diff_json}"
    assert "secret_fp" in blob
    assert user.secret not in blob
    assert SECRETS["alice"] not in blob


async def test_two_rotations_give_two_different_secrets(ui: Ui, world: World) -> None:
    seen = {SECRETS["alice"]}
    for _ in range(2):
        await ui.post(url(world, "alice", "rotate-secret"), {"confirm_rotate": "1"})
        seen.add((await db_user(ui.env, "alice")).secret)
    assert len(seen) == 3


# --- delete -------------------------------------------------------------------------------------


@pytest.mark.parametrize("typed", ["", "dav", "DAVE", "dave2", "alice", "d a v e"])
async def test_delete_needs_the_exact_user_name(ui: Ui, world: World, typed: str) -> None:
    before = await snapshot(ui, "dave")
    response = await ui.post(url(world, "dave", "delete"), {"confirm_username": typed})
    assert response.status_code == 422
    assert "Введите имя пользователя точно, как оно написано." in response.text
    assert open_sections(response.text) == ["Удалить пользователя"]
    assert await snapshot(ui, "dave") == before
    assert "user.delete" not in await audit_actions(ui, world.user_ids["dave"])


async def test_delete_without_the_field_is_refused(ui: Ui, world: World) -> None:
    assert (await ui.post(url(world, "dave", "delete"), {})).status_code == 422
    assert (await db_user(ui.env, "dave")).status == "active"


async def test_delete_soft_deletes_and_returns_to_the_list(ui: Ui, world: World) -> None:
    dave = world.user_ids["dave"]
    response = await ui.post(url(world, "dave", "delete"), {"confirm_username": " dave "})
    assert response.status_code == 303
    assert response.headers["location"] == "/users"
    user = await db_user(ui.env, "dave")
    assert user.status == "deleted"
    assert user.deleted_at == ui.env.clock.now()
    assert user.username == "dave"  # a tombstone: the name stays taken
    assert [r for r in await ui.env.audit("user.delete") if r.entity_id == dave]
    page = (await ui.follow(response)).text
    assert flash_texts(page) == ["Пользователь dave удалён."]
    assert "dave" not in re.findall(r'users-login mono">([^<]*)<', page)
    assert (await ui.get(f"/users/{dave}")).status_code == 404
    # the others are untouched
    assert (await db_user(ui.env, "alice")).status == "active"


async def test_a_deleted_name_cannot_be_created_again(ui: Ui, world: World) -> None:
    await ui.post(url(world, "dave", "delete"), {"confirm_username": "dave"})
    response = await ui.post(
        "/users",
        {"username": "dave", "display_name": "Снова", "plan_id": str(world.plan_ids["free"])},
    )
    assert response.status_code == 422
    assert "принадлежало удалённому пользователю" in response.text


async def test_actions_on_a_deleted_user_are_404_and_change_nothing(ui: Ui, world: World) -> None:
    before = await snapshot(ui, "grace")
    bodies = {
        "edit": {"display_name": "Хакер"},
        "plan": {"plan_id": str(world.plan_ids["free"])},
        "expiry": {"expires_on": "2026-09-09"},
        "status": {"action": "enable"},
        "rotate-secret": {"confirm_rotate": "1"},
        "delete": {"confirm_username": "grace"},
    }
    for action, data in bodies.items():
        response = await ui.post(url(world, "grace", action), data)
        assert response.status_code == 404, action
        assert SECRETS["grace"] not in response.text
    assert await snapshot(ui, "grace") == before


@pytest.mark.parametrize("action", ACTIONS)
@pytest.mark.parametrize("ident", ["99999", "0", "abc", "-1", "9" * 30])
async def test_actions_on_unknown_ids_are_404(
    ui: Ui, world: World, action: str, ident: str
) -> None:
    response = await ui.post(f"/users/{ident}/{action}", {"confirm_username": "x"})
    assert response.status_code == 404


# --- CSRF, login, methods ----------------------------------------------------------------------

VALID_BODIES = {
    "edit": {"display_name": "Взломано"},
    "telegram": {"telegram_user_id": "424242"},
    "plan": {"plan_id": "3"},
    "expiry": {"expires_on": "2027-07-07"},
    "status": {"action": "disable"},
    "rotate-secret": {"confirm_rotate": "1"},
    "delete": {"confirm_username": "alice"},
}


@pytest.mark.parametrize("action", ACTIONS)
async def test_every_action_refuses_a_missing_or_wrong_token(
    ui: Ui, world: World, action: str
) -> None:
    before = await snapshot(ui, "alice")
    audit_before = len(await ui.env.audit())
    target = url(world, "alice", action)
    missing = await ui.post(target, VALID_BODIES[action], csrf=False)
    assert missing.status_code == 403
    assert "Токен безопасности" in missing.text
    for token in ("", "wrong", "0" * 43):
        data = {**VALID_BODIES[action], "csrf_token": token}
        assert (await ui.post(target, data, csrf=False)).status_code == 403
        header_only = await ui.client.post(
            target, data=VALID_BODIES[action], headers={"X-CSRF-Token": token}
        )
        assert header_only.status_code == 403
    assert await snapshot(ui, "alice") == before
    assert len(await ui.env.audit()) == audit_before


@pytest.mark.parametrize("action", ACTIONS)
async def test_every_action_refuses_a_cross_site_origin_even_with_a_valid_token(
    ui: Ui, world: World, action: str
) -> None:
    before = await snapshot(ui, "alice")
    data = {**VALID_BODIES[action], "csrf_token": ui.csrf}
    response = await ui.client.post(
        url(world, "alice", action), data=data, headers={"Origin": "https://evil.example"}
    )
    assert response.status_code == 403
    assert await snapshot(ui, "alice") == before


@pytest.mark.parametrize("action", ACTIONS)
async def test_every_action_needs_a_login(web_env, world: World, action: str) -> None:  # type: ignore[no-untyped-def]
    async with web_env.client() as anonymous:
        response = await anonymous.post(url(world, "alice", action), data=VALID_BODIES[action])
    assert response.status_code == 303
    assert response.headers["location"].startswith("/login")
    assert (await db_user(web_env, "alice")).display_name == "Алиса Иванова"


# ``GET /users/{id}/expiry`` is the billing form "Изменить срок" (M3, web/routes/billing.py); the
# card's own inline form still POSTs to the same path, so that one action does answer GET.
@pytest.mark.parametrize("action", [name for name in ACTIONS if name != "expiry"])
async def test_the_actions_do_not_answer_get(ui: Ui, world: World, action: str) -> None:
    assert (await ui.get(url(world, "alice", action))).status_code == 405


async def test_the_action_forms_post_to_the_expected_urls_with_a_token(
    ui: Ui, world: World
) -> None:
    page = (await ui.get(f"/users/{world.user_ids['alice']}")).text
    actions = re.findall(
        r'<form method="post" action="([^"]+)">\s*'
        r'<input type="hidden" name="csrf_token" value="([^"]+)"',
        page,
    )
    actions = [(path, token) for path, token in actions if path.startswith("/users/")]
    paths = [path for path, _ in actions]
    base = f"/users/{world.user_ids['alice']}"
    assert paths == [
        f"{base}/{a}"
        for a in (
            "expiry",
            "plan",
            "edit",
            "telegram",
            "send-links",
            "status",
            "rotate-secret",
            "delete",
        )
    ]
    assert {token for _, token in actions} == {ui.csrf}


async def test_a_secret_never_appears_in_a_redirect_or_flash_of_any_action(
    ui: Ui, world: World
) -> None:
    for action in ACTIONS:
        response = await ui.post(
            url(world, "carol", action), VALID_BODIES[action] | {"confirm_username": "carol"}
        )
        assert not any(secret in response.text for secret in ALL_SECRETS)
        assert not SECRET_RE.search(response.headers.get("location", ""))
        if response.status_code == 303 and action != "delete":
            page = await ui.follow(response)
            assert not any(SECRET_RE.search(text) for text in flash_texts(page.text))
    async with read_session(ui.env.sm) as s:
        blob = "\n".join(
            f"{r.summary}|{r.diff_json}" for r in (await s.scalars(select(AuditLog))).all()
        )
    assert not any(secret in blob for secret in ALL_SECRETS)


async def test_a_failed_action_that_rerenders_the_card_audits_the_link_view(
    ui: Ui, world: World
) -> None:
    assert await ui.env.audit("user.links_viewed") == []
    response = await ui.post(url(world, "alice", "edit"), {"display_name": ""})
    assert response.status_code == 422
    assert SECRETS["alice"] in response.text  # the card (with its links) is on screen
    rows = await ui.env.audit("user.links_viewed")
    assert [r.entity_id for r in rows] == [world.user_ids["alice"]]
