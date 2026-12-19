"""The Plans screens: list, create, edit, deactivate, delete."""

from __future__ import annotations

import pytest
from sqlalchemy import select

from mtpanel.db.engine import read_session, write_tx
from mtpanel.db.models import Plan
from mtpanel.domain import plans as plans_domain
from mtpanel.domain import users
from mtpanel.web.routes import plans as plans_route
from tests.integration.ui_catalog.conftest import (
    ESCAPED_MARKERS,
    XSS,
    Ui,
    World,
    assert_field_error,
    assert_no_active_content,
    audit_rows,
    db_plan,
    flash_texts,
    form_actions,
    input_value,
    is_checked,
    selected_option,
    text_of,
)


def plan_form(**overrides: str) -> dict[str, str]:
    data = {
        "code": "p1",
        "name": "Новый тариф",
        "kind": "paid",
        "devices": "3",
        "period_count": "1",
        "period_unit": "month",
        "price": "350",
        "currency": "RUB",
        "sort_order": "",
        "is_active": "1",
        "bot_visible": "",
    }
    data.update(overrides)
    return {key: value for key, value in data.items() if value != "" or key in ("sort_order",)}


# --- list ---------------------------------------------------------------------------------------


async def test_list_shows_every_plan_with_its_facts(ui: Ui, world: World) -> None:
    response = await ui.get("/plans")
    assert response.status_code == 200
    page = response.text
    text = text_of(page)
    for name in (
        "Месяц, 2 устройства",
        "3 месяца, 3 устройства",
        "Бесплатный",
        "Пробный",
        "Годовой",
    ):
        assert name in text
    assert "Импорт (не назначен)" in text
    assert "2 устройства" in text
    assert "без лимита" in text
    assert "1 месяц" in text
    assert "3 месяца" in text
    assert "12 месяцев" in text
    assert "3 дня" in text
    assert "без срока" in text
    assert "300 ₽" in text
    assert "800 ₽" in text
    assert "бесплатно" in text
    assert "Платный" in text
    assert "Пробный" in text
    assert "Отключён" in text  # the deactivated plan
    assert "Системный, только чтение" in text
    assert "Лимит устройств никогда не блокирует подключения" in text
    # NAV: the sidebar entry is active
    assert 'class="nav-link active" href="/plans"' in page
    assert_no_active_content(page)


async def test_list_counts_users_and_links_to_the_filtered_user_list(ui: Ui, world: World) -> None:
    page = (await ui.get("/plans")).text
    assert f'href="/users?plan={world.plan_ids["m1d2"]}">2</a>' in page  # alice and bob
    assert f'href="/users?plan={world.plan_ids["free"]}">1</a>' in page
    assert f'href="/users?plan={world.plan_ids["unused"]}"' not in page  # nobody: no link


async def test_list_order_follows_sort_order_then_name(ui: Ui, world: World) -> None:
    async with write_tx(ui.env.sm) as s:
        await plans_domain.update_plan(
            s, world.plan_ids["unused"], actor="cli", sort_order=-5, clock=ui.env.clock
        )
    page = (await ui.get("/plans")).text
    assert page.index("Годовой") < page.index("Бесплатный") < page.index("Импорт (не назначен)")


async def test_list_flags_the_bot_visible_plan(ui: Ui, world: World) -> None:
    async with write_tx(ui.env.sm) as s:
        await plans_domain.update_plan(
            s, world.plan_ids["m3d3"], actor="cli", bot_visible=True, clock=ui.env.clock
        )
    assert "В боте" in (await ui.get("/plans")).text


async def test_list_of_a_fresh_database_only_has_the_system_plan(ui: Ui) -> None:
    async with write_tx(ui.env.sm) as s:
        from mtpanel.db.seed import ensure_system_plans

        await ensure_system_plans(s)
    text = text_of((await ui.get("/plans")).text)
    assert "Импорт (не назначен)" in text
    assert "Создайте первый тариф" in text


async def test_unauthenticated_requests_are_redirected_to_login(world: World, ui: Ui) -> None:
    async with ui.env.client() as anonymous:
        for path in (
            "/plans",
            "/plans/new",
            f"/plans/{world.plan_ids['m1d2']}/edit",
            "/plans/abc/edit",
        ):
            response = await anonymous.get(path)
            assert response.status_code == 303, path
            assert response.headers["location"].startswith("/login"), path


# --- create -------------------------------------------------------------------------------------


async def test_new_form_has_the_fields_the_csrf_token_and_the_devices_sentence(
    ui: Ui, world: World
) -> None:
    response = await ui.get("/plans/new")
    assert response.status_code == 200
    page = response.text
    assert form_actions(page).count("/plans") == 1
    assert input_value(page, "csrf_token") == ui.csrf
    for name in ("code", "name", "devices", "period_count", "price", "sort_order"):
        assert f'name="{name}"' in page
    for name in ("kind", "period_unit", "currency"):
        assert f'<select class="form-select" id="f-{name}" name="{name}"' in page
    assert is_checked(page, "is_active")
    assert not is_checked(page, "bot_visible")
    assert "никогда не блокирует подключения" in text_of(page)
    assert input_value(page, "sort_order") == "10"  # after the ordinary plans (all at 0)
    assert selected_option(page, "kind") == "paid"
    assert selected_option(page, "period_unit") == "month"
    assert selected_option(page, "currency") == "RUB"
    assert_no_active_content(page)


async def test_create_happy_path_is_post_redirect_get_with_flash_and_audit(
    ui: Ui, world: World
) -> None:
    response = await ui.post("/plans", plan_form(code="m6d4", name="Полгода", price="1 500"))
    assert response.status_code == 303
    assert response.headers["location"] == "/plans"
    page = (await ui.follow(response)).text
    assert "Тариф «Полгода» создан." in flash_texts(page)
    plan = await db_plan(ui.env, "m6d4")
    assert plan is not None
    assert (plan.name, plan.kind, plan.devices) == ("Полгода", "paid", 3)
    assert (plan.period_unit, plan.period_count) == ("month", 1)
    assert (plan.price_minor, plan.currency, plan.is_active, plan.bot_visible) == (
        150000,
        "RUB",
        True,
        False,
    )
    assert plan.sort_order == 10
    (row,) = await audit_rows(ui.env, "plan.create")
    assert row.actor == f"admin:{(await ui.env.admin()).id}"
    assert row.entity_type == "plan"
    assert row.entity_id == plan.id
    # the flash is one-shot
    assert "создан" not in " ".join(flash_texts((await ui.get("/plans")).text))


@pytest.mark.parametrize(
    ("raw", "minor"),
    [
        ("300", 30000),
        ("299,50", 29950),
        ("299.5", 29950),
        ("0", 0),
        ("1 500", 150000),
        ("1 500,05", 150005),
        ("0,01", 1),
        ("10000000", 1_000_000_000),
    ],
)
async def test_price_is_entered_in_whole_units(ui: Ui, world: World, raw: str, minor: int) -> None:
    response = await ui.post("/plans", plan_form(code="px", name="Цена", price=raw))
    assert response.status_code == 303
    plan = await db_plan(ui.env, "px")
    assert plan is not None
    assert plan.price_minor == minor


async def test_free_plan_without_price_devices_or_period(ui: Ui, world: World) -> None:
    response = await ui.post(
        "/plans",
        {
            "code": "fr",
            "name": "Друзья",
            "kind": "free",
            "devices": "",
            "period_count": "",
            "period_unit": "",
            "price": "",
            "currency": "RUB",
            "sort_order": "",
            "is_active": "1",
        },
    )
    assert response.status_code == 303
    plan = await db_plan(ui.env, "fr")
    assert plan is not None
    assert (plan.devices, plan.period_unit, plan.period_count, plan.price_minor) == (
        None,
        None,
        None,
        0,
    )


async def test_create_with_explicit_sort_order_and_flags(ui: Ui, world: World) -> None:
    response = await ui.post(
        "/plans", plan_form(code="vis", name="Видимый", sort_order="-3", bot_visible="1")
    )
    assert response.status_code == 303
    plan = await db_plan(ui.env, "vis")
    assert plan is not None
    assert plan.sort_order == -3
    assert plan.bot_visible is True


@pytest.mark.parametrize(
    ("overrides", "field"),
    [
        ({"code": "BAD CODE"}, "code"),
        ({"code": ""}, "code"),
        ({"code": "import"}, "code"),
        ({"code": "m1d2"}, "code"),  # taken
        ({"name": ""}, "name"),
        ({"name": "месяц, 2 УСТРОЙСТВА"}, "name"),  # taken, ignoring case
        ({"name": "x" * 101}, "name"),
        ({"kind": "vip"}, "kind"),
        ({"devices": "0"}, "devices"),
        ({"devices": "abc"}, "devices"),
        ({"devices": "1001"}, "devices"),
        ({"devices": "99999999999999999999999"}, "devices"),
        ({"period_unit": ""}, "period_unit"),  # a count without a unit
        ({"period_count": ""}, "period_count"),  # a unit without a count
        ({"period_count": "121"}, "period_count"),  # months are capped at 120
        ({"period_count": "0"}, "period_count"),
        ({"period_unit": "year"}, "period_unit"),
        ({"price": "abc"}, "price"),
        ({"price": "-5"}, "price"),
        ({"price": "1e3"}, "price"),
        ({"price": "12.345"}, "price"),
        ({"price": "NaN"}, "price"),
        ({"price": "10000001"}, "price"),
        ({"price": "99999999999"}, "price"),
        ({"price": ""}, "price"),  # paid needs a price
        ({"kind": "free", "price": "100"}, "price"),
        ({"currency": ""}, "currency"),
        ({"currency": "rub"}, "currency"),
        ({"sort_order": "x"}, "sort_order"),
        ({"sort_order": "1000001"}, "sort_order"),
        ({"is_active": "", "bot_visible": "1"}, "bot_visible"),
    ],
)
async def test_invalid_input_rerenders_the_form_with_values_and_a_field_error(
    ui: Ui, world: World, overrides: dict[str, str], field: str
) -> None:
    before = await _plan_codes(ui)
    response = await ui.post("/plans", plan_form(**overrides))
    assert response.status_code == 422, (overrides, response.text[:200])
    page = response.text
    assert_field_error(page, field)
    assert_no_active_content(page)
    # nothing was written, and the entered values come back
    assert await _plan_codes(ui) == before
    assert await audit_rows(ui.env, "plan.create") == []
    for name, value in overrides.items():
        if name in {"name", "code", "devices", "price", "period_count", "sort_order"} and value:
            assert input_value(page, name) == value
    if "name" not in overrides:
        assert input_value(page, "name") == "Новый тариф"


async def _plan_codes(ui: Ui) -> list[str]:
    async with read_session(ui.env.sm) as s:
        return [code for (code,) in (await s.execute(select(Plan.code))).all()]


async def test_the_error_message_is_in_russian_and_next_to_the_field(ui: Ui, world: World) -> None:
    response = await ui.post("/plans", plan_form(price="12.345"))
    assert response.status_code == 422
    text = text_of(response.text)
    assert "Цена: число в рублях" in text
    assert input_value(response.text, "price") == "12.345"
    response = await ui.post("/plans", plan_form(code="m1d2"))
    assert "Тариф с таким кодом уже есть" in text_of(response.text)
    assert input_value(response.text, "code") == "m1d2"
    response = await ui.post("/plans", plan_form(is_active="", bot_visible="1"))
    assert "Отключённый тариф нельзя показывать в боте" in text_of(response.text)
    assert is_checked(response.text, "bot_visible")
    assert not is_checked(response.text, "is_active")


async def test_a_failed_create_keeps_every_entered_value(ui: Ui, world: World) -> None:
    response = await ui.post(
        "/plans",
        plan_form(
            code="keep",
            name="Сохранить",
            kind="trial",
            devices="7",
            period_count="99999",
            period_unit="day",
            price="12",
            currency="USD",
            sort_order="42",
            bot_visible="1",
            is_active="1",
        ),
    )
    assert response.status_code == 422
    page = response.text
    assert input_value(page, "code") == "keep"
    assert input_value(page, "name") == "Сохранить"
    assert selected_option(page, "kind") == "trial"
    assert input_value(page, "devices") == "7"
    assert input_value(page, "period_count") == "99999"
    assert selected_option(page, "period_unit") == "day"
    assert input_value(page, "price") == "12"
    assert selected_option(page, "currency") == "USD"
    assert input_value(page, "sort_order") == "42"
    assert is_checked(page, "bot_visible")
    assert is_checked(page, "is_active")


async def test_xss_in_the_plan_name_is_escaped_everywhere(ui: Ui, world: World) -> None:
    created = await ui.post("/plans", plan_form(code="xss", name=XSS))
    assert created.status_code == 303
    after = (await ui.follow(created)).text  # flash + list
    plan = await db_plan(ui.env, "xss")
    assert plan is not None
    edit = (await ui.get(f"/plans/{plan.id}/edit")).text
    failed = (await ui.post(f"/plans/{plan.id}", plan_form(name=XSS, price="oops"))).text
    for page in (after, edit, failed):
        assert_no_active_content(page)
        for marker in ESCAPED_MARKERS:
            assert marker not in page
    assert "&lt;script&gt;alert(1)" in after
    assert flash_texts(after) == [f"Тариф «{XSS}» создан."]
    assert f"Тариф «{XSS}»" in text_of(edit)
    deleted_flash = await ui.follow(await ui.post(f"/plans/{plan.id}/delete", {"confirm": "1"}))
    assert flash_texts(deleted_flash.text) == [f"Тариф «{XSS}» удалён."]
    for marker in ESCAPED_MARKERS:
        assert marker not in deleted_flash.text


# --- edit ---------------------------------------------------------------------------------------


async def test_edit_form_is_prefilled_and_the_code_is_not_an_input(ui: Ui, world: World) -> None:
    plan_id = world.plan_ids["m3d3"]
    response = await ui.get(f"/plans/{plan_id}/edit")
    assert response.status_code == 200
    page = response.text
    assert 'name="code"' not in page
    assert "m3d3" in page
    assert input_value(page, "name") == "3 месяца, 3 устройства"
    assert input_value(page, "devices") == "3"
    assert input_value(page, "period_count") == "3"
    assert selected_option(page, "period_unit") == "month"
    assert input_value(page, "price") == "800"
    assert selected_option(page, "kind") == "paid"
    assert is_checked(page, "is_active")
    assert f'action="/plans/{plan_id}"' in page
    assert f'action="/plans/{plan_id}/deactivate"' in page
    assert f'action="/plans/{plan_id}/delete"' in page  # nobody is on this plan


async def test_edit_saves_changes_and_writes_an_audit_row(ui: Ui, world: World) -> None:
    plan_id = world.plan_ids["m3d3"]
    response = await ui.post(
        f"/plans/{plan_id}",
        plan_form(
            name="Квартал",
            devices="4",
            price="299,50",
            period_count="90",
            period_unit="day",
            sort_order="7",
            bot_visible="1",
            code="HACKED",  # a posted code is ignored
        ),
    )
    assert response.status_code == 303
    assert response.headers["location"] == "/plans"
    assert "Тариф «Квартал» сохранён." in flash_texts((await ui.follow(response)).text)
    plan = await db_plan(ui.env, "m3d3")
    assert plan is not None
    assert (plan.name, plan.devices, plan.price_minor) == ("Квартал", 4, 29950)
    assert (plan.period_unit, plan.period_count, plan.sort_order) == ("day", 90, 7)
    assert plan.bot_visible is True
    assert await db_plan(ui.env, "HACKED") is None
    (row,) = await audit_rows(ui.env, "plan.update")
    assert row.entity_id == plan_id
    assert row.actor.startswith("admin:")


async def test_edit_can_remove_the_device_limit_and_the_period(ui: Ui, world: World) -> None:
    plan_id = world.plan_ids["m3d3"]
    response = await ui.post(
        f"/plans/{plan_id}", plan_form(devices="", period_count="", period_unit="")
    )
    assert response.status_code == 303
    plan = await db_plan(ui.env, "m3d3")
    assert plan is not None
    assert (plan.devices, plan.period_unit, plan.period_count) == (None, None, None)


async def test_edit_with_a_blank_sort_order_keeps_the_current_one(ui: Ui, world: World) -> None:
    plan_id = world.plan_ids["m3d3"]
    async with write_tx(ui.env.sm) as s:
        await plans_domain.update_plan(s, plan_id, actor="cli", sort_order=55, clock=ui.env.clock)
    assert (await ui.post(f"/plans/{plan_id}", plan_form(sort_order=""))).status_code == 303
    plan = await db_plan(ui.env, "m3d3")
    assert plan is not None
    assert plan.sort_order == 55


async def test_edit_reactivates_a_deactivated_plan(ui: Ui, world: World) -> None:
    plan_id = world.plan_ids["old"]
    response = await ui.post(f"/plans/{plan_id}", plan_form(name="Старый тариф", price="100"))
    assert response.status_code == 303
    plan = await db_plan(ui.env, "old")
    assert plan is not None
    assert plan.is_active is True


async def test_failed_edit_keeps_entered_values_and_the_stored_code(ui: Ui, world: World) -> None:
    plan_id = world.plan_ids["m3d3"]
    response = await ui.post(
        f"/plans/{plan_id}", plan_form(name="Другое", price="abc", devices="9")
    )
    assert response.status_code == 422
    page = response.text
    assert input_value(page, "name") == "Другое"
    assert input_value(page, "devices") == "9"
    assert input_value(page, "price") == "abc"
    assert "m3d3" in page
    assert 'name="code"' not in page
    plan = await db_plan(ui.env, "m3d3")
    assert plan is not None
    assert plan.name == "3 месяца, 3 устройства"
    assert await audit_rows(ui.env, "plan.update") == []


async def test_edit_refuses_a_taken_name(ui: Ui, world: World) -> None:
    response = await ui.post(f"/plans/{world.plan_ids['m3d3']}", plan_form(name="Бесплатный"))
    assert response.status_code == 422
    assert "Тариф с таким названием уже есть" in text_of(response.text)


@pytest.mark.parametrize("bad_id", ["999999", "abc", "0", "-1", "99999999999999999999", "1.5"])
async def test_unknown_or_malformed_ids_are_a_404_everywhere(
    ui: Ui, world: World, bad_id: str
) -> None:
    for response in (
        await ui.get(f"/plans/{bad_id}/edit"),
        await ui.post(f"/plans/{bad_id}", plan_form()),
        await ui.post(f"/plans/{bad_id}/deactivate"),
        await ui.post(f"/plans/{bad_id}/delete", {"confirm": "1"}),
    ):
        assert response.status_code == 404, (bad_id, response.status_code)
        assert "Тариф не найден" in text_of(response.text)


# --- the system plan ----------------------------------------------------------------------------


async def _system_plan_id(ui: Ui) -> int:
    async with read_session(ui.env.sm) as s:
        return (await s.execute(select(Plan.id).where(Plan.code == "import"))).scalar_one()


async def test_system_plan_page_is_read_only(ui: Ui, world: World) -> None:
    plan_id = await _system_plan_id(ui)
    response = await ui.get(f"/plans/{plan_id}/edit")
    assert response.status_code == 200
    page = response.text
    assert "Системный, только чтение" in text_of(page)
    assert not [action for action in form_actions(page) if action.startswith("/plans")]


async def test_system_plan_cannot_be_changed_deactivated_or_deleted(ui: Ui, world: World) -> None:
    plan_id = await _system_plan_id(ui)
    for response in (
        await ui.post(f"/plans/{plan_id}", plan_form(name="Мой")),
        await ui.post(f"/plans/{plan_id}/deactivate"),
        await ui.post(f"/plans/{plan_id}/delete", {"confirm": "1"}),
    ):
        assert response.status_code == 403
        assert "Системный тариф" in text_of(response.text)
    plan = await db_plan(ui.env, "import")
    assert plan is not None
    assert (plan.name, plan.is_active) == ("Импорт (не назначен)", True)


# --- deactivate ---------------------------------------------------------------------------------


async def test_deactivate_keeps_the_users_and_is_audited(ui: Ui, world: World) -> None:
    plan_id = world.plan_ids["m1d2"]
    response = await ui.post(f"/plans/{plan_id}/deactivate")
    assert response.status_code == 303
    assert response.headers["location"] == "/plans"
    page = (await ui.follow(response)).text
    assert any("отключён" in text for text in flash_texts(page))
    plan = await db_plan(ui.env, "m1d2")
    assert plan is not None
    assert plan.is_active is False
    assert len(await audit_rows(ui.env, "plan.deactivate")) == 1
    # a second click is harmless and says so
    again = await ui.post(f"/plans/{plan_id}/deactivate")
    assert again.status_code == 303
    assert any("уже был отключён" in text for text in flash_texts((await ui.follow(again)).text))
    assert len(await audit_rows(ui.env, "plan.deactivate")) == 1


async def test_deactivate_clears_the_bot_flag(ui: Ui, world: World) -> None:
    plan_id = world.plan_ids["m3d3"]
    async with write_tx(ui.env.sm) as s:
        await plans_domain.update_plan(
            s, plan_id, actor="cli", bot_visible=True, clock=ui.env.clock
        )
    assert (await ui.post(f"/plans/{plan_id}/deactivate")).status_code == 303
    plan = await db_plan(ui.env, "m3d3")
    assert plan is not None
    assert (plan.is_active, plan.bot_visible) == (False, False)


async def test_deactivated_plan_has_no_deactivate_button(ui: Ui, world: World) -> None:
    page = (await ui.get(f"/plans/{world.plan_ids['old']}/edit")).text
    assert "/deactivate" not in page


# --- delete -------------------------------------------------------------------------------------


async def test_delete_unused_plan_needs_the_checkbox(ui: Ui, world: World) -> None:
    plan_id = world.plan_ids["unused"]
    refused = await ui.post(f"/plans/{plan_id}/delete")
    assert refused.status_code == 422
    assert "Отметьте подтверждение" in text_of(refused.text)
    assert await db_plan(ui.env, "unused") is not None
    assert await audit_rows(ui.env, "plan.delete") == []
    response = await ui.post(f"/plans/{plan_id}/delete", {"confirm": "1"})
    assert response.status_code == 303
    assert response.headers["location"] == "/plans"
    assert "Тариф «Годовой» удалён." in flash_texts((await ui.follow(response)).text)
    assert await db_plan(ui.env, "unused") is None
    (row,) = await audit_rows(ui.env, "plan.delete")
    assert row.entity_id == plan_id


async def test_delete_form_is_offered_only_for_a_plan_nobody_uses(ui: Ui, world: World) -> None:
    unused = (await ui.get(f"/plans/{world.plan_ids['unused']}/edit")).text
    assert f'action="/plans/{world.plan_ids["unused"]}/delete"' in unused
    used = (await ui.get(f"/plans/{world.plan_ids['m1d2']}/edit")).text
    assert f'action="/plans/{world.plan_ids["m1d2"]}/delete' not in used
    text = text_of(used)
    assert "Удалить тариф нельзя" in text
    assert "2 пользователям" in text
    assert "отключите тариф" in text


async def test_delete_of_a_used_plan_is_refused_with_the_reason(ui: Ui, world: World) -> None:
    plan_id = world.plan_ids["m1d2"]
    response = await ui.post(f"/plans/{plan_id}/delete", {"confirm": "1"})
    assert response.status_code == 409
    assert "Тариф используется" in text_of(response.text)
    assert await db_plan(ui.env, "m1d2") is not None
    assert await audit_rows(ui.env, "plan.delete") == []


async def test_delete_of_a_plan_that_deleted_users_still_refer_to_is_refused(
    ui: Ui, world: World
) -> None:
    plan_id = world.plan_ids["unused"]
    async with write_tx(ui.env.sm) as s:
        user = await users.create_user(
            s,
            actor="cli",
            username="ghost",
            display_name="Призрак",
            plan_id=plan_id,
            clock=ui.env.clock,
        )
        await users.soft_delete_user(s, user.id, actor="cli", clock=ui.env.clock)
    # the page offers the form (no live user), the domain refuses and the page says why
    page = (await ui.get(f"/plans/{plan_id}/edit")).text
    assert f'action="/plans/{plan_id}/delete"' in page
    response = await ui.post(f"/plans/{plan_id}/delete", {"confirm": "1"})
    assert response.status_code == 409
    assert "отключите его вместо удаления" in text_of(response.text)
    assert await db_plan(ui.env, "unused") is not None


# --- limits shared with the domain --------------------------------------------------------------


def test_route_limits_agree_with_the_domain() -> None:
    assert plans_route.PRICE_MAX_MINOR == plans_domain._PRICE_MAX
    assert plans_route.DEVICES_MAX == plans_domain._DEVICES_MAX
    assert plans_route.SORT_MIN == plans_domain._SORT_MIN
    assert plans_route.SORT_MAX == plans_domain._SORT_MAX
    assert plans_domain._PERIOD_MAX["day"] == plans_route.PERIOD_MAX
    assert plans_route.NAME_MAX == plans_domain._NAME_MAX


@pytest.mark.parametrize(
    "raw",
    ["", " ", "abc", "-1", "+1", "1e3", "1,2,3", "1.234", ".5", "5.", "10000001", "١٢٣", "1_000"],
)
def test_parse_price_rejects_everything_but_plain_money(raw: str) -> None:
    assert plans_route.parse_price(raw) is None


def test_price_text_round_trips_through_parse_price() -> None:
    for minor in (0, 1, 99, 100, 29950, 150005, 1_000_000_000):
        assert plans_route.parse_price(plans_route._price_text(minor)) == minor


async def test_a_refused_delete_shows_a_banner_at_the_top(ui: Ui, world: World) -> None:
    missing = (await ui.post(f"/plans/{world.plan_ids['unused']}/delete")).text
    assert "Тариф не удалён. Отметьте подтверждение" in text_of(missing)
    assert 'href="#delete"' in missing
    assert 'id="delete"' in missing
    async with write_tx(ui.env.sm) as s:
        user = await users.create_user(
            s,
            actor="cli",
            username="ghost",
            display_name="Призрак",
            plan_id=world.plan_ids["unused"],
            clock=ui.env.clock,
        )
        await users.soft_delete_user(s, user.id, actor="cli", clock=ui.env.clock)
    conflict = (await ui.post(f"/plans/{world.plan_ids['unused']}/delete", {"confirm": "1"})).text
    assert "Тариф не удалён. Тариф используется" in text_of(conflict)


async def test_a_currency_outside_the_usual_list_stays_selectable(ui: Ui, world: World) -> None:
    plan_id = world.plan_ids["m3d3"]
    async with write_tx(ui.env.sm) as s:
        await plans_domain.update_plan(s, plan_id, actor="cli", currency="CHF", clock=ui.env.clock)
    assert "800 CHF" in text_of((await ui.get("/plans")).text)
    page = (await ui.get(f"/plans/{plan_id}/edit")).text
    assert selected_option(page, "currency") == "CHF"
    assert (await ui.post(f"/plans/{plan_id}", plan_form(currency="CHF"))).status_code == 303
    plan = await db_plan(ui.env, "m3d3")
    assert plan is not None
    assert plan.currency == "CHF"
