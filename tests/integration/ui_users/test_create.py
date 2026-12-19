"""``GET /users/new`` and ``POST /users``: the create form."""

from __future__ import annotations

import re
from datetime import date

import pytest
from sqlalchemy import func, select

from mtpanel.db.engine import read_session
from mtpanel.db.models import AuditLog, SubscriptionPeriod, User
from mtpanel.timeutil import expiry_ts
from tests.integration.ui_users.conftest import (
    ALL_SECRETS,
    XSS,
    Ui,
    World,
    db_user,
    flash_texts,
    text_of,
)

SECRET_RE = re.compile(r"[0-9a-f]{32}")


async def count_users(ui: Ui) -> int:
    async with read_session(ui.env.sm) as s:
        return int((await s.execute(select(func.count()).select_from(User))).scalar_one())


def valid_form(world: World, **overrides: str) -> dict[str, str]:
    data = {
        "username": "newbie",
        "display_name": "Новичок Новиков",
        "plan_id": str(world.plan_ids["m1d2"]),
        "expires_on": "2026-02-01",
        "email": "newbie@example.com",
        "category": "друзья",
        "notes": "первая строка\nвторая строка",
        "devices_override": "3",
    }
    data.update(overrides)
    return data


# --- the form -----------------------------------------------------------------------------------


async def test_the_form_offers_the_active_plans_and_prefills_the_expiry(
    ui: Ui, world: World
) -> None:
    response = await ui.get("/users/new")
    assert response.status_code == 200
    page = response.text
    options = re.findall(
        r'<option value="(\d+)" data-period-end="([^"]*)"[^>]*>([^<]*)</option>', page
    )
    by_name = {name: (int(pid), end) for pid, end, name in options}
    # "today" is 2026-01-01 in Moscow (FakeClock starts at 2026-01-01T00:00Z = 03:00 MSK)
    assert by_name["Месяц, 2 устройства"] == (world.plan_ids["m1d2"], "2026-02-01")
    assert by_name["3 месяца, 3 устройства"] == (world.plan_ids["m3d3"], "2026-04-01")
    assert by_name["Бесплатный"] == (world.plan_ids["free"], "")  # no period: no default
    assert "Старый тариф" not in by_name  # deactivated
    assert not any("Импорт" in name for name in by_name)  # the system plan is not offered
    # the first plan is preselected and its date is the input's value
    assert re.search(r'<option value="\d+" data-period-end="2026-04-01" selected>', page)
    assert re.search(r'id="f-expires_on" name="expires_on" type="date" value="2026-04-01"', page)


async def test_the_form_documents_the_login_charset_and_the_observe_mode(
    ui: Ui, world: World
) -> None:
    page = (await ui.get("/users/new")).text
    text = text_of(page)
    assert "Латинские буквы, цифры, «_», «.» и «-», от 1 до 64 символов" in text
    assert (
        "Режим наблюдения: изменения сохраняются в панели и пока не отправляются на ноды." in text
    )
    assert 'action="/users"' in page
    assert re.search(r'name="csrf_token" value="[^"]+"', page)
    assert 'src="/static/users.js"' in page
    assert 'href="/static/users.css"' in page


async def test_the_form_suggests_existing_categories(ui: Ui, world: World) -> None:
    page = (await ui.get("/users/new")).text
    assert 'list="category-options"' in page
    suggestions = re.findall(r'<option value="([^"]*)"></option>', page)
    assert suggestions == ["друзья", "коллеги", "семья"]


async def test_without_plans_the_form_explains_and_cannot_be_submitted(ui: Ui) -> None:
    page = (await ui.get("/users/new")).text
    assert "Нет ни одного активного тарифа" in page
    assert re.search(r'<button class="btn btn-primary" type="submit" disabled>', page)
    response = await ui.post("/users", {"username": "x", "display_name": "X"})
    assert response.status_code == 422
    assert "Поле «Тариф» обязательно." in response.text


async def test_the_form_has_no_secret_field(ui: Ui, world: World) -> None:
    page = (await ui.get("/users/new")).text
    assert 'name="secret"' not in page


# --- success ------------------------------------------------------------------------------------


async def test_create_redirects_to_the_card_and_flashes_without_a_secret(
    ui: Ui, world: World
) -> None:
    before = await count_users(ui)
    response = await ui.post("/users", valid_form(world))
    assert response.status_code == 303
    user = await db_user(ui.env, "newbie")
    assert response.headers["location"] == f"/users/{user.id}"
    assert not SECRET_RE.search(response.text)
    assert await count_users(ui) == before + 1

    card = await ui.follow(response)
    assert card.status_code == 200
    assert flash_texts(card.text) == ["Пользователь newbie создан."]
    # the generated secret is only in the links of the card, never in the flash
    assert SECRET_RE.search(user.secret)
    assert user.secret in card.text
    assert all(user.secret not in text for text in flash_texts(card.text))
    # the flash is shown once
    assert flash_texts((await ui.get(f"/users/{user.id}")).text) == []


async def test_created_user_has_the_entered_data_and_a_23_59_msk_expiry(
    ui: Ui, world: World
) -> None:
    await ui.post("/users", valid_form(world))
    user = await db_user(ui.env, "newbie")
    assert user.display_name == "Новичок Новиков"
    assert user.plan_id == world.plan_ids["m1d2"]
    assert user.expires_at == expiry_ts(date(2026, 2, 1))
    assert user.email == "newbie@example.com"
    assert user.category == "друзья"
    assert user.notes == "первая строка\nвторая строка"
    assert user.devices_override == 3
    assert user.status == "active"
    assert user.notify_email
    assert user.notify_telegram
    assert user.secret not in ALL_SECRETS
    assert not user.is_system


async def test_create_with_only_the_required_fields(ui: Ui, world: World) -> None:
    response = await ui.post(
        "/users",
        {
            "username": "min",
            "display_name": "Минимум",
            "plan_id": str(world.plan_ids["free"]),
            "expires_on": "",
            "email": "",
            "category": "",
            "notes": "",
            "devices_override": "",
        },
    )
    assert response.status_code == 303
    user = await db_user(ui.env, "min")
    assert user.expires_at is None
    assert user.email is None
    assert user.category is None
    assert user.notes is None
    assert user.devices_override is None


async def test_create_without_the_optional_fields_at_all(ui: Ui, world: World) -> None:
    response = await ui.post(
        "/users",
        {
            "username": "bare",
            "display_name": "Голый",
            "plan_id": str(world.plan_ids["free"]),
        },
    )
    assert response.status_code == 303
    assert (await db_user(ui.env, "bare")).expires_at is None


async def test_create_writes_audit_history_and_node_state(ui: Ui, world: World) -> None:
    await ui.post("/users", valid_form(world))
    user = await db_user(ui.env, "newbie")
    rows = await ui.env.audit("user.create")
    mine = [r for r in rows if r.entity_id == user.id]
    assert len(mine) == 1
    assert mine[0].actor == f"admin:{(await ui.env.admin()).id}"
    assert "newbie" in (mine[0].summary or "")
    for secret in (user.secret, f"ee{user.secret}"):
        assert secret not in (mine[0].summary or "")
        assert secret not in (mine[0].diff_json or "")
    async with read_session(ui.env.sm) as s:
        periods = (
            await s.scalars(select(SubscriptionPeriod).where(SubscriptionPeriod.user_id == user.id))
        ).all()
    assert [p.source for p in periods] == ["admin"]
    assert periods[0].new_expires_at == expiry_ts(date(2026, 2, 1))


async def test_login_whitespace_is_trimmed_and_case_is_kept(ui: Ui, world: World) -> None:
    await ui.post("/users", valid_form(world, username="  MixedCase  "))
    assert (await db_user(ui.env, "MixedCase")).display_name == "Новичок Новиков"


async def test_a_user_name_with_dots_dashes_and_underscores_works(ui: Ui, world: World) -> None:
    response = await ui.post("/users", valid_form(world, username="a.b-c_d"))
    assert response.status_code == 303


# --- validation errors --------------------------------------------------------------------------

CASES = [
    ("username", {"username": "bad name!"}, "Имя пользователя: 1-64 символа"),
    ("username", {"username": ""}, "Имя пользователя: 1-64 символа"),
    ("username", {"username": "x" * 65}, "Имя пользователя: 1-64 символа"),
    ("username", {"username": "юзер"}, "Имя пользователя: 1-64 символа"),
    ("username", {"username": "_probe"}, "зарезервировано"),
    ("username", {"username": "_PROBE"}, "зарезервировано"),
    ("username", {"username": "alice"}, "Пользователь с таким именем уже есть"),
    ("username", {"username": "ALICE"}, "Пользователь с таким именем уже есть"),
    ("username", {"username": "grace"}, "принадлежало удалённому пользователю"),
    ("display_name", {"display_name": ""}, "Поле «Имя» обязательно"),
    ("display_name", {"display_name": "   "}, "Поле «Имя» обязательно"),
    ("display_name", {"display_name": "я" * 201}, "слишком длинное"),
    ("display_name", {"display_name": "bell\x07"}, "недопустимые символы"),
    ("plan_id", {"plan_id": ""}, "Поле «Тариф» обязательно."),
    ("plan_id", {"plan_id": "abc"}, "введите целое число"),
    ("plan_id", {"plan_id": "9999"}, "Тариф не найден"),
    ("plan_id", {"plan_id": "99999999999999999999"}, "слишком большое число"),
    ("plan_id", {"plan_id": "-3"}, "не меньше 1"),
    ("expires_on", {"expires_on": "01.02.2026"}, "дата в формате ГГГГ-ММ-ДД"),
    ("expires_on", {"expires_on": "2026-13-45"}, "дата в формате ГГГГ-ММ-ДД"),
    ("expires_on", {"expires_on": "1999-12-31"}, "год должен быть от 2000 до 2100"),
    ("expires_on", {"expires_on": "2101-01-01"}, "год должен быть от 2000 до 2100"),
    ("email", {"email": "not-an-email"}, "нужен адрес вида name@example.com"),
    ("email", {"email": "a,b@example.com"}, "нужен адрес вида name@example.com"),
    ("devices_override", {"devices_override": "0"}, "не меньше 1"),
    ("devices_override", {"devices_override": "abc"}, "введите целое число"),
    ("devices_override", {"devices_override": "1001"}, "не больше 1000"),
    ("devices_override", {"devices_override": "1.5"}, "введите целое число"),
    ("notes", {"notes": "я" * 4001}, "слишком длинное"),
    ("category", {"category": "я" * 65}, "слишком длинное"),
]


@pytest.mark.parametrize(("name", "override", "message"), CASES)
async def test_invalid_input_rerenders_the_form_with_the_values_and_creates_nothing(
    ui: Ui, world: World, name: str, override: dict[str, str], message: str
) -> None:
    before = await count_users(ui)
    audit_before = len(await ui.env.audit("user.create"))
    data = valid_form(world, **override)
    response = await ui.post("/users", data)
    assert response.status_code == 422
    page = response.text
    assert message in page
    # the message sits in the field's invalid-feedback block
    assert re.search(r'<div class="invalid-feedback"[^>]*>[^<]*' + re.escape(message), page)
    assert "is-invalid" in page
    assert await count_users(ui) == before
    assert len(await ui.env.audit("user.create")) == audit_before
    # the other entered values are still there
    for other, value in data.items():
        if other not in override and other in ("display_name", "email", "category") and value:
            assert f'value="{value}"' in page or other == "plan_id"
    assert not SECRET_RE.search(page)  # no card, no links


async def test_an_error_keeps_the_chosen_plan_and_date(ui: Ui, world: World) -> None:
    data = valid_form(world, username="bad name!", expires_on="2026-07-07")
    page = (await ui.post("/users", data)).text
    assert re.search(
        rf'<option value="{world.plan_ids["m1d2"]}" data-period-end="2026-02-01" selected>', page
    )
    assert 'name="expires_on" type="date" value="2026-07-07"' in page


async def test_an_error_keeps_multiline_notes(ui: Ui, world: World) -> None:
    page = (await ui.post("/users", valid_form(world, username="bad name!"))).text
    assert "первая строка\nвторая строка</textarea>" in page


async def test_a_deleted_name_is_not_reused_even_with_other_case(ui: Ui, world: World) -> None:
    response = await ui.post("/users", valid_form(world, username="GRACE"))
    assert response.status_code == 422
    assert "принадлежало удалённому пользователю" in response.text


async def test_duplicate_submission_creates_one_user(ui: Ui, world: World) -> None:
    first = await ui.post("/users", valid_form(world))
    second = await ui.post("/users", valid_form(world))
    assert first.status_code == 303
    assert second.status_code == 422
    assert "Пользователь с таким именем уже есть" in second.text


# --- XSS ----------------------------------------------------------------------------------------


@pytest.mark.parametrize("name", ["username", "display_name", "email", "category", "notes"])
async def test_xss_in_every_text_field_is_escaped_in_the_form(
    ui: Ui, world: World, name: str
) -> None:
    # a second invalid field forces the re-render, so the payload is echoed back
    response = await ui.post("/users", valid_form(world, **{name: XSS}, devices_override="0"))
    assert response.status_code == 422
    assert "<script>alert(1)" not in response.text
    assert "<img src=x" not in response.text
    assert "&lt;script&gt;alert(1)" in response.text


async def test_xss_that_is_valid_text_is_stored_and_escaped_on_the_card(
    ui: Ui, world: World
) -> None:
    response = await ui.post(
        "/users",
        valid_form(world, display_name=XSS, category=XSS[:60], notes=XSS, email="x@example.com"),
    )
    assert response.status_code == 303
    card = (await ui.follow(response)).text
    assert "<script>alert(1)" not in card
    assert "<img src=x onerror" not in card
    assert "&lt;script&gt;alert(1)" in card
    page = (await ui.get("/users")).text
    assert "<script>alert(1)" not in page


# --- CSRF and login -----------------------------------------------------------------------------


async def test_post_without_a_token_is_refused_and_creates_nothing(ui: Ui, world: World) -> None:
    before = await count_users(ui)
    response = await ui.post("/users", valid_form(world), csrf=False)
    assert response.status_code == 403
    assert "Токен безопасности" in response.text
    assert await count_users(ui) == before


@pytest.mark.parametrize("token", ["", "wrong", "0" * 43])
async def test_post_with_a_wrong_token_is_refused(ui: Ui, world: World, token: str) -> None:
    data = valid_form(world)
    data["csrf_token"] = token
    before = await count_users(ui)
    assert (await ui.post("/users", data, csrf=False)).status_code == 403
    assert await count_users(ui) == before


async def test_the_pages_need_a_login(web_env, world: World) -> None:  # type: ignore[no-untyped-def]
    async with web_env.client() as anonymous:
        for path in ("/users", "/users/new", f"/users/{world.user_ids['alice']}"):
            response = await anonymous.get(path)
            assert response.status_code == 303
            assert response.headers["location"].startswith("/login")
        response = await anonymous.post("/users", data={"username": "x"})
        assert response.status_code == 303
        assert response.headers["location"].startswith("/login")


async def test_create_audit_actor_is_the_logged_in_admin(ui: Ui, world: World) -> None:
    await ui.post("/users", valid_form(world))
    async with read_session(ui.env.sm) as s:
        row = (
            (
                await s.execute(
                    select(AuditLog)
                    .where(AuditLog.action == "user.create")
                    .order_by(AuditLog.id.desc())
                )
            )
            .scalars()
            .first()
        )
    assert row is not None
    assert re.fullmatch(r"admin:\d+", row.actor)
