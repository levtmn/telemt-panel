"""Review of the template editor and reminder rule screens: send safety and form behaviour."""

from __future__ import annotations

import html
import re

import pytest
from sqlalchemy import update

from mtpanel.db.engine import write_tx
from mtpanel.db.models import ReminderRule
from tests.integration.ui_templates.conftest import (
    Ui,
    World,
    audit_rows,
    db_notifications,
    db_rules,
    db_template,
    flash_texts,
    input_value,
    page_text,
    selected_option,
)

GOOD_RULE = {
    "offset_days": "-3",
    "send_at_local": "10:30",
    "audience": "user",
    "template_key": "user.reminder",
    "kind_paid": "1",
    "enabled": "1",
}


def options_of(page: str, name: str) -> list[str]:
    match = re.search(
        rf'<select[^>]*\bname="{re.escape(name)}"[^>]*>(.*?)</select>', page, flags=re.DOTALL
    )
    assert match is not None
    return re.findall(r'<option value="([^"]*)"', match.group(1))


# --- reminder rules --------------------------------------------------------------------------


@pytest.mark.parametrize("path", ["/reminders/new", "/reminders/{id}/edit"])
async def test_the_template_choice_offers_only_the_reminder_for_users(
    ui: Ui, world: World, path: str
) -> None:
    page = (await ui.get(path.format(id=world.rule_id))).text
    options = options_of(page, "template_key")
    assert "user.reminder" in options
    assert "user.expired" not in options
    assert "user.renewed" not in options
    assert "admin.digest" in options


@pytest.mark.parametrize("key", ["user.expired", "user.renewed"])
async def test_creating_a_user_rule_on_the_expired_or_renewed_message_is_refused(
    ui: Ui, world: World, key: str
) -> None:
    before = len(await db_rules(ui.env))
    response = await ui.post("/reminders", {**GOOD_RULE, "template_key": key})
    assert response.status_code == 422
    assert "user.reminder" in page_text(response.text)
    assert len(await db_rules(ui.env)) == before


async def test_a_stored_rule_with_a_wrong_template_warns_on_its_edit_page(
    ui: Ui, world: World
) -> None:
    async with write_tx(ui.env.sm) as session:
        await session.execute(
            update(ReminderRule)
            .where(ReminderRule.id == world.rule_id)
            .values(template_key="user.renewed")
        )
    page = (await ui.get(f"/reminders/{world.rule_id}/edit")).text
    assert "не предназначен для напоминаний" in page_text(page)
    assert selected_option(page, "template_key") == "user.renewed"


async def test_a_refused_disable_shows_the_stored_definition_not_an_empty_form(
    ui: Ui, world: World
) -> None:
    response = await ui.post(f"/reminders/{world.rule_id}/disable")
    assert response.status_code == 422
    page = response.text
    assert "основное правило" in page_text(page)
    assert input_value(page, "offset_days") == "-1"
    assert input_value(page, "send_at_local") == "12:00"
    assert selected_option(page, "audience") == "user"
    assert selected_option(page, "template_key") == "user.reminder"
    for kind in ("paid", "trial", "free"):
        match = re.search(rf'<input[^>]*\bname="kind_{kind}"[^>]*>', page)
        assert match is not None
        assert " checked" in match.group(0)
    assert (await db_rules(ui.env))[0].enabled
    assert await audit_rows(ui.env, "reminder_rule.disable") == []


async def test_a_time_next_to_the_quiet_hours_is_saved_with_a_warning(ui: Ui, world: World) -> None:
    response = await ui.post("/reminders", {**GOOD_RULE, "send_at_local": "21:55"})
    assert response.status_code == 303
    page = await ui.follow(response)
    assert any("упирается" in text for text in flash_texts(page.text))


async def test_a_rule_edit_and_a_switch_do_not_touch_the_queue(ui: Ui, world: World) -> None:
    before = [(n.id, n.dedup_key, n.status) for n in await db_notifications(ui.env)]
    form = {**GOOD_RULE, "offset_days": "-1", "send_at_local": "13:00", "kind_trial": "1"}
    assert (await ui.post(f"/reminders/{world.rule_id}", form)).status_code == 303
    assert (
        await ui.post(f"/reminders/{world.rule_id}/disable", {"confirm": "1"})
    ).status_code == 303
    assert (await ui.post(f"/reminders/{world.rule_id}/enable")).status_code == 303
    assert [(n.id, n.dedup_key, n.status) for n in await db_notifications(ui.env)] == before


# --- templates --------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "body",
    ["{{ name.upper }} привет", "{{ links }} привет", "{{ 10 // (days_left - 3) }} привет"],
)
async def test_save_and_preview_refuse_a_text_that_would_misprint_at_send_time(
    ui: Ui, body: str
) -> None:
    url = "/templates/user.reminder/email"
    data = {"subject": "Срок", "body": body}
    saved = await ui.post(url, data)
    assert saved.status_code == 422
    assert "Шаблон не сохранён" in page_text(saved.text)
    assert await db_template(ui.env, "user.reminder", "email") is None
    preview = await ui.post(f"{url}/preview", data, headers={"HX-Request": "true"})
    assert preview.status_code == 200
    assert "Шаблон не принят" in page_text(preview.text)
    assert "preview-result" not in preview.text


async def test_the_preview_of_a_working_text_shows_no_python_objects(ui: Ui) -> None:
    url = "/templates/user.reminder/email"
    body = "{% for l in links %}{{ l.label }} {{ loop.index }}{% endfor %} {{ name }}"
    response = await ui.post(
        f"{url}/preview", {"subject": "Срок", "body": body}, headers={"HX-Request": "true"}
    )
    assert response.status_code == 200
    shown = html.unescape(response.text)
    assert "preview-result" in shown
    assert " at 0x" not in shown
    assert "built-in" not in shown


async def test_a_bidi_override_in_the_subject_is_refused_by_the_form(ui: Ui) -> None:
    response = await ui.post(
        "/templates/user.reminder/email", {"subject": "Срок ‮", "body": "Здравствуйте"}
    )
    assert response.status_code == 422
    assert await db_template(ui.env, "user.reminder", "email") is None
