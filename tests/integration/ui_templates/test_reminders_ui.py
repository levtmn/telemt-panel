"""The "Напоминания" screens: list, create, edit, state, delete, preview, security."""

from __future__ import annotations

import re

import pytest
from fastapi.routing import APIRoute
from sqlalchemy import select

from mtpanel.db.engine import write_tx
from mtpanel.db.models import Notification
from mtpanel.domain import user_notices as un
from tests.integration.ui_templates.conftest import (
    SECRETS,
    XSS,
    Ui,
    World,
    assert_no_active_content,
    audit_rows,
    db_notifications,
    db_rules,
    flash_texts,
    input_value,
    page_text,
    selected_option,
)
from tests.unit.test_web_harness import api_routes

GOOD = {
    "offset_days": "-3",
    "send_at_local": "10:30",
    "audience": "user",
    "template_key": "user.reminder",
    "kind_paid": "1",
    "kind_trial": "1",
    "enabled": "1",
}


def checked(page: str, name: str) -> bool:
    match = re.search(rf'<input[^>]*\bname="{name}"[^>]*>', page)
    assert match is not None, name
    return " checked" in match.group(0)


def edit_url(world: World) -> str:
    return f"/reminders/{world.rule_id}/edit"


# --- list -------------------------------------------------------------------------------------


async def test_the_list_shows_the_default_rule(ui: Ui, world: World) -> None:
    response = await ui.get("/reminders")
    assert response.status_code == 200
    page = response.text
    text = page_text(page)
    assert "за 1 день до окончания, 12:00 МСК" in text
    assert "Основное" in text
    assert "Включено" in text
    assert f'href="/reminders/{world.rule_id}/edit"' in page
    assert "Платные, Пробные, Бесплатные" in text
    assert "no-rules" not in page
    assert "all-off" not in page
    assert_no_active_content(page)


async def test_the_list_warns_when_there_are_no_rules(ui: Ui) -> None:
    page = (await ui.get("/reminders")).text
    assert 'id="no-rules"' in page


async def test_the_list_warns_when_every_rule_is_off(ui: Ui, world: World) -> None:
    await ui.post(f"/reminders/{world.rule_id}/disable", {"confirm": "1"})
    assert 'id="all-off"' in (await ui.get("/reminders")).text


# --- create -----------------------------------------------------------------------------------


async def test_the_new_form_is_prefilled_with_the_default_definition(ui: Ui) -> None:
    page = (await ui.get("/reminders/new")).text
    assert input_value(page, "offset_days") == "-1"
    assert input_value(page, "send_at_local") == "12:00"
    assert selected_option(page, "audience") == "user"
    assert selected_option(page, "template_key") == "user.reminder"
    assert all(checked(page, f"kind_{kind}") for kind in ("paid", "trial", "free"))
    assert checked(page, "enabled")
    assert 'name="csrf_token"' in page
    assert_no_active_content(page)


async def test_create_stores_audits_and_flashes(ui: Ui) -> None:
    response = await ui.post("/reminders", GOOD)
    assert response.status_code == 303
    assert response.headers["location"] == "/reminders"
    page = await ui.follow(response)
    assert any(
        "Правило создано" in t and "за 3 дня до окончания" in t for t in flash_texts(page.text)
    )
    rules = await db_rules(ui.env)
    (new,) = [r for r in rules if r.offset_days == -3]
    assert (new.send_at_local, new.audience, new.template_key, new.plan_kinds, new.enabled) == (
        "10:30",
        "user",
        "user.reminder",
        "paid,trial",
        True,
    )
    (entry,) = await audit_rows(ui.env, "reminder_rule.create")
    assert entry.actor.startswith("admin:")
    assert entry.entity_id == new.id


async def test_create_warns_about_the_quiet_hours(ui: Ui) -> None:
    response = await ui.post("/reminders", {**GOOD, "send_at_local": "08:30"})
    assert response.status_code == 303
    page = await ui.follow(response)
    assert any("тихие часы" in t for t in flash_texts(page.text))


@pytest.mark.parametrize(
    ("changes", "field"),
    [
        ({"offset_days": "-31"}, "offset_days"),
        ({"offset_days": "31"}, "offset_days"),
        ({"offset_days": "x"}, "offset_days"),
        ({"offset_days": ""}, "offset_days"),
        ({"send_at_local": "24:00"}, "send_at_local"),
        ({"send_at_local": "23:59"}, "send_at_local"),
        ({"send_at_local": "22:00"}, "send_at_local"),
        ({"send_at_local": "9:00"}, "send_at_local"),
        ({"send_at_local": "12:60"}, "send_at_local"),
        ({"audience": "all"}, "audience"),
        ({"template_key": "user.nothing"}, "template_key"),
        ({"template_key": "admin.digest"}, "template_key"),
        ({"kind_paid": "", "kind_trial": ""}, "plan_kinds"),
    ],
)
async def test_create_rejects_each_bad_field_and_keeps_the_input(
    ui: Ui, changes: dict[str, str], field: str
) -> None:
    data = {**GOOD, **changes}
    response = await ui.post("/reminders", data)
    assert response.status_code == 422
    page = response.text
    assert f'id="e-{field}"' in page or (
        field in ("audience", "template_key") and "is-invalid" in page
    )
    assert input_value(page, "offset_days") == data["offset_days"]
    assert input_value(page, "send_at_local") == data["send_at_local"]
    if field not in ("audience", "template_key"):
        assert selected_option(page, "audience") == "user"
    assert checked(page, "kind_paid") is bool(data.get("kind_paid"))
    assert len(await db_rules(ui.env)) == 0
    assert await audit_rows(ui.env, "reminder_rule") == []
    assert_no_active_content(page)


@pytest.mark.parametrize(
    ("offset", "ok"), [("-30", True), ("30", True), ("0", True), ("-31", False), ("31", False)]
)
async def test_offset_boundaries(ui: Ui, offset: str, ok: bool) -> None:
    response = await ui.post("/reminders", {**GOOD, "offset_days": offset})
    assert response.status_code == (303 if ok else 422)


@pytest.mark.parametrize(
    ("time_text", "ok"),
    [
        ("00:00", True),
        ("08:59", True),
        ("21:59", True),
        ("22:00", False),
        ("23:59", False),
        ("24:00", False),
    ],
)
async def test_send_time_boundaries(ui: Ui, time_text: str, ok: bool) -> None:
    response = await ui.post("/reminders", {**GOOD, "send_at_local": time_text})
    assert response.status_code == (303 if ok else 422)


async def test_a_rule_that_would_remind_twice_is_refused(ui: Ui, world: World) -> None:
    response = await ui.post(
        "/reminders", {**GOOD, "offset_days": "-1", "template_key": "user.reminder"}
    )
    assert response.status_code == 422
    assert "дважды" in page_text(response.text)
    assert len(await db_rules(ui.env)) == 1


async def test_form_values_are_escaped(ui: Ui) -> None:
    response = await ui.post("/reminders", {**GOOD, "offset_days": XSS, "send_at_local": XSS})
    assert response.status_code == 422
    assert "<script>alert(1)" not in response.text
    assert "<img src=x" not in response.text
    assert_no_active_content(response.text)


async def test_create_without_csrf_is_refused(ui: Ui) -> None:
    assert (await ui.post("/reminders", GOOD, csrf=False)).status_code == 403
    assert await db_rules(ui.env) == []


# --- edit -------------------------------------------------------------------------------------


async def test_the_edit_page_shows_the_rule_and_who_would_be_reminded(ui: Ui, world: World) -> None:
    response = await ui.get(edit_url(world))
    assert response.status_code == 200
    page = response.text
    text = page_text(page)
    assert input_value(page, "offset_days") == "-1"
    assert input_value(page, "send_at_local") == "12:00"
    assert "Кого напомнило бы сегодня" in text
    assert "Алиса Иванова" in text
    assert "Боб Петров" in text
    assert "Кэрол Смит" not in text
    assert re.search(r"заканчивается 2 января 2026\s*: 2\.", text)
    assert "Основное" in text
    assert "Только просмотр" in text
    assert_no_active_content(page)


async def test_the_edit_page_never_shows_user_secrets(ui: Ui, world: World) -> None:
    for url in ("/reminders", "/reminders/new", edit_url(world)):
        text = (await ui.get(url)).text
        for secret in SECRETS.values():
            assert secret not in text
        assert re.search(r"ee[0-9a-f]{32}", text) is None


async def test_edit_saves_and_audits_before_and_after(ui: Ui, world: World) -> None:
    data = {
        **GOOD,
        "offset_days": "-1",
        "template_key": "user.reminder",
        "send_at_local": "13:15",
        "kind_free": "1",
    }
    response = await ui.post(f"/reminders/{world.rule_id}", data)
    assert response.status_code == 303
    page = await ui.follow(response)
    assert any("Правило сохранено" in t and "не меняются" in t for t in flash_texts(page.text))
    (rule,) = await db_rules(ui.env)
    assert (rule.id, rule.send_at_local, rule.plan_kinds) == (
        world.rule_id,
        "13:15",
        "paid,trial,free",
    )
    (entry,) = await audit_rows(ui.env, "reminder_rule.update")
    assert entry.diff_json is not None
    assert '"before"' in entry.diff_json
    assert "13:15" in entry.diff_json


async def test_a_bad_edit_shows_the_form_again_with_the_input(ui: Ui, world: World) -> None:
    response = await ui.post(f"/reminders/{world.rule_id}", {**GOOD, "offset_days": "99"})
    assert response.status_code == 422
    page = response.text
    assert input_value(page, "offset_days") == "99"
    assert 'id="e-offset_days"' in page
    assert "Кого напомнило бы сегодня" in page  # the rest of the page still works
    (rule,) = await db_rules(ui.env)
    assert rule.offset_days == -1


async def test_unknown_or_malformed_rule_ids_are_a_404(ui: Ui) -> None:
    for rid in ("999", "0", "abc", "1.5", "-1", "99999999999999999999999"):
        assert (await ui.get(f"/reminders/{rid}/edit")).status_code == 404, rid
        assert (await ui.post(f"/reminders/{rid}", GOOD)).status_code == 404, rid
        assert (await ui.post(f"/reminders/{rid}/enable")).status_code == 404, rid
        assert (await ui.post(f"/reminders/{rid}/disable", {"confirm": "1"})).status_code == 404, (
            rid
        )
        assert (
            await ui.post(f"/reminders/{rid}/delete", {"confirm_delete": "1"})
        ).status_code == 404


# --- the default rule is protected ------------------------------------------------------------


async def test_the_edit_page_of_the_default_rule_warns_about_switching_it_off(
    ui: Ui, world: World
) -> None:
    text = page_text((await ui.get(edit_url(world))).text)
    assert "Если его выключить, пользователи перестанут получать напоминания" in text
    assert "Да, выключить основное правило" in text


async def test_disabling_the_default_rule_needs_the_checkbox(ui: Ui, world: World) -> None:
    response = await ui.post(f"/reminders/{world.rule_id}/disable")
    assert response.status_code == 422
    assert "Отметьте подтверждение" in page_text(response.text)
    assert (await db_rules(ui.env))[0].enabled
    assert await audit_rows(ui.env, "reminder_rule.disable") == []
    ok = await ui.post(f"/reminders/{world.rule_id}/disable", {"confirm": "1"})
    assert ok.status_code == 303
    assert not (await db_rules(ui.env))[0].enabled
    page = await ui.follow(ok)
    assert any("выключено" in t for t in flash_texts(page.text))
    assert len(await audit_rows(ui.env, "reminder_rule.disable")) == 1


async def test_the_edit_form_cannot_switch_the_default_rule_off_without_the_checkbox(
    ui: Ui, world: World
) -> None:
    data = {
        **GOOD,
        "offset_days": "-1",
        "send_at_local": "12:00",
        "template_key": "user.reminder",
        "kind_free": "1",
        "enabled": "",
    }
    response = await ui.post(f"/reminders/{world.rule_id}", data)
    assert response.status_code == 422
    assert "основное правило" in page_text(response.text)
    assert (await db_rules(ui.env))[0].enabled
    data["confirm"] = "1"
    assert (await ui.post(f"/reminders/{world.rule_id}", data)).status_code == 303
    assert not (await db_rules(ui.env))[0].enabled


async def test_enable_after_disable(ui: Ui, world: World) -> None:
    await ui.post(f"/reminders/{world.rule_id}/disable", {"confirm": "1"})
    page = (await ui.get(edit_url(world))).text
    assert "Выключено" in page
    assert f"/reminders/{world.rule_id}/enable" in page
    response = await ui.post(f"/reminders/{world.rule_id}/enable")
    assert response.status_code == 303
    assert (await db_rules(ui.env))[0].enabled
    again = await ui.post(f"/reminders/{world.rule_id}/enable")
    assert any("уже" in t for t in flash_texts((await ui.follow(again)).text))
    assert len(await audit_rows(ui.env, "reminder_rule.enable")) == 1


async def test_an_ordinary_rule_switches_off_without_the_checkbox(ui: Ui, world: World) -> None:
    await ui.post("/reminders", GOOD)
    (rule,) = [r for r in await db_rules(ui.env) if r.offset_days == -3]
    assert (await ui.post(f"/reminders/{rule.id}/disable")).status_code == 303
    (after,) = [r for r in await db_rules(ui.env) if r.id == rule.id]
    assert not after.enabled


# --- delete -----------------------------------------------------------------------------------


async def test_delete_needs_the_confirmation_box(ui: Ui, world: World) -> None:
    response = await ui.post(f"/reminders/{world.rule_id}/delete")
    assert response.status_code == 422
    assert 'id="e-confirm_delete"' in response.text
    assert len(await db_rules(ui.env)) == 1


async def test_delete_removes_the_rule_and_keeps_the_history(ui: Ui, world: World) -> None:
    async with write_tx(ui.env.sm) as session:
        report = await un.plan_reminders(session, ui.env.clock.now() + 9 * 3600)
    assert report.queued in (0, 2)
    async with write_tx(ui.env.sm) as session:
        await un.plan_reminders(session, _noon_today(ui))
    before = await db_notifications(ui.env)
    assert len(before) == 2
    response = await ui.post(f"/reminders/{world.rule_id}/delete", {"confirm_delete": "1"})
    assert response.status_code == 303
    page = await ui.follow(response)
    assert any("Правило удалено" in t and "остаются в журнале" in t for t in flash_texts(page.text))
    assert await db_rules(ui.env) == []
    after = await db_notifications(ui.env)
    assert [(n.id, n.status, n.body, n.dedup_key) for n in after] == [
        (n.id, n.status, n.body, n.dedup_key) for n in before
    ]
    (entry,) = await audit_rows(ui.env, "reminder_rule.delete")
    assert entry.entity_id == world.rule_id
    assert 'id="no-rules"' in page.text


def _noon_today(ui: Ui) -> int:
    from datetime import datetime

    from mtpanel.timeutil import MSK, today_msk

    day = today_msk(ui.env.clock)
    return int(datetime(day.year, day.month, day.day, 12, 0, tzinfo=MSK).timestamp())


async def test_the_delete_card_explains_what_stays(ui: Ui, world: World) -> None:
    text = page_text((await ui.get(edit_url(world))).text)
    assert "остаются в журнале уведомлений" in text
    assert "выключите правило" in text


# --- a rule edit through the UI never re-sends ------------------------------------------------


async def test_editing_a_rule_in_the_ui_does_not_resend(ui: Ui, world: World) -> None:
    noon = _noon_today(ui)
    async with write_tx(ui.env.sm) as session:
        assert (await un.plan_reminders(session, noon)).queued == 2
    queued = [(n.id, n.dedup_key, n.status, n.body) for n in await db_notifications(ui.env)]
    data = {
        **GOOD,
        "offset_days": "-1",
        "template_key": "user.reminder",
        "send_at_local": "12:30",
        "kind_free": "1",
    }
    assert (await ui.post(f"/reminders/{world.rule_id}", data)).status_code == 303
    async with write_tx(ui.env.sm) as session:
        report = await un.plan_reminders(session, noon + 3600)
    assert (report.queued, report.duplicates) == (0, 2)
    assert [(n.id, n.dedup_key, n.status, n.body) for n in await db_notifications(ui.env)] == queued
    async with write_tx(ui.env.sm) as session:
        assert len(list(await session.scalars(select(Notification)))) == 2


# --- cross-cutting ----------------------------------------------------------------------------


def own_routes(ui: Ui) -> list[APIRoute]:
    return [
        r
        for r in api_routes(ui.env.app)
        if r.path == "/reminders" or r.path.startswith("/reminders/")
    ]


async def test_routes_and_csrf(ui: Ui, world: World) -> None:
    routes = own_routes(ui)
    pairs = {(m, r.path) for r in routes for m in r.methods}
    assert pairs == {
        ("GET", "/reminders"),
        ("GET", "/reminders/new"),
        ("POST", "/reminders"),
        ("GET", "/reminders/{rule_id}/edit"),
        ("POST", "/reminders/{rule_id}"),
        ("POST", "/reminders/{rule_id}/enable"),
        ("POST", "/reminders/{rule_id}/disable"),
        ("POST", "/reminders/{rule_id}/delete"),
    }
    order = [r.path for r in routes]
    assert order.index("/reminders/new") < order.index("/reminders/{rule_id}/edit")
    for route in routes:
        if "POST" in route.methods:
            url = route.path.replace("{rule_id}", str(world.rule_id))
            assert (
                await ui.post(url, {**GOOD, "confirm": "1", "confirm_delete": "1"}, csrf=False)
            ).status_code == 403, route.path
    assert len(await db_rules(ui.env)) == 1
    assert (await db_rules(ui.env))[0].enabled


async def test_pages_need_a_login(ui: Ui, world: World) -> None:
    async with ui.env.client() as anonymous:
        for url in ("/reminders", "/reminders/new", edit_url(world)):
            response = await anonymous.get(url)
            assert response.status_code in (303, 401)
            assert "/login" in response.headers.get("location", "/login")
        assert (await anonymous.post("/reminders", data=GOOD)).status_code in (303, 401, 403)
    assert len(await db_rules(ui.env)) == 1


async def test_the_list_is_laid_out_for_a_phone(ui: Ui, world: World) -> None:
    page = (await ui.get("/reminders")).text
    assert 'name="viewport" content="width=device-width, initial-scale=1"' in page
    assert page.count("data-label=") >= 6
    form = (await ui.get("/reminders/new")).text
    assert 'class="mt-kinds"' in form
