# ruff: noqa: F811, PT018  (imported fixtures are used as parameters)
"""The bot admins block of the channels screen: panel list over file list, refusals, audit."""

from __future__ import annotations

import json

import pytest

from mtpanel.db.engine import write_tx
from mtpanel.db.models import Setting
from mtpanel.domain import telegram_admins as ta
from tests.integration.ui_notifications.conftest import (
    CHAT_ID,
    Ui,
    audit_count,
    audit_rows,
    fast_argon2,  # noqa: F401  (autouse fixture)
    flash_texts,
    main_of,
    setting_row,
    text_of,
    ui,  # noqa: F401  (fixture)
    web_env,  # noqa: F401  (fixture)
)

SAVE = "/notifications/channels/admins"
RESET = "/notifications/channels/admins/reset"
PAGE = "/notifications/channels"


async def stored(ui: Ui) -> list[int] | None:
    row = await setting_row(ui.env, ta.ADMIN_IDS_KEY)
    return None if row is None else json.loads(row.value_json or "null")


async def admin_audits(ui: Ui) -> list[str]:
    return [r.action for r in await audit_rows(ui.env, ta.ADMIN_IDS_ACTION)]


async def test_the_page_shows_the_file_list_as_the_source_at_first(ui: Ui) -> None:
    page = (await ui.get(PAGE)).text
    text = text_of(main_of(page))
    assert "Администраторы бота" in text
    assert "Сейчас действует: список из файла настроек" in text
    assert str(CHAT_ID) in text
    assert 'name="admin_ids"' in page and f'value="{CHAT_ID}"' in page
    assert RESET not in page  # nothing to reset yet


async def test_saving_a_list_makes_it_the_effective_one(ui: Ui) -> None:
    response = await ui.post(SAVE, {"admin_ids": "111, 222\n333"})
    assert response.status_code == 303
    assert response.headers["location"] == "/notifications/channels#admins"
    assert await stored(ui) == [111, 222, 333]
    row = await setting_row(ui.env, ta.ADMIN_IDS_KEY)
    assert row is not None and (row.updated_by or "").startswith("admin:")
    page = (await ui.get(PAGE)).text
    assert any("сохранён (3)" in t for t in flash_texts(page))
    text = text_of(main_of(page))
    assert "Сейчас действует: список из панели" in text
    assert "111,222,333" in text.replace(" ", "")
    assert f"Вфайле:{CHAT_ID}" in text.replace(" ", "")
    assert RESET in page  # the reset action appears
    assert await admin_audits(ui) == ["telegram.admins_update"]
    (audit,) = await audit_rows(ui.env, ta.ADMIN_IDS_ACTION)
    assert audit.actor.startswith("admin:")
    assert json.loads(audit.diff_json or "{}") == {"from": None, "to": [111, 222, 333]}


async def test_the_worker_side_reads_what_the_screen_saved(ui: Ui) -> None:
    await ui.post(SAVE, {"admin_ids": "555"})
    ids = ta.DbAdminIds(ui.env.sm, ui.env.clock, [CHAT_ID])
    assert ids() == (CHAT_ID,)
    await ids.refresh()
    assert (ids(), ids.source) == ((555,), "db")


@pytest.mark.parametrize(
    "value",
    ["", "   ", ",", "0", "-3", "abc", "12.5", "1 2 3 4 5 6", "99999999999999999999", "١٢٣"],
)
async def test_bad_lists_are_refused_and_nothing_is_stored(ui: Ui, value: str) -> None:
    before = await audit_count(ui.env)
    response = await ui.post(SAVE, {"admin_ids": value})
    assert response.status_code == 422
    assert "is-invalid" in response.text and "invalid-feedback" in response.text
    assert f'value="{value}"' in response.text or not value.strip()
    assert await stored(ui) is None
    assert await audit_count(ui.env) == before


async def test_the_empty_list_message_points_to_the_reset(ui: Ui) -> None:
    response = await ui.post(SAVE, {"admin_ids": ""})
    assert response.status_code == 422
    assert "Сбросить к значению из файла" in text_of(response.text)


async def test_saving_the_same_list_twice_audits_once(ui: Ui) -> None:
    await ui.post(SAVE, {"admin_ids": "7 8"})
    await ui.post(SAVE, {"admin_ids": "7, 8"})
    assert await admin_audits(ui) == ["telegram.admins_update"]


async def test_reset_returns_to_the_file_value(ui: Ui) -> None:
    await ui.post(SAVE, {"admin_ids": "7"})
    response = await ui.post(RESET)
    assert response.status_code == 303
    assert await stored(ui) is None
    page = (await ui.get(PAGE)).text
    assert any("действует список из файла" in t for t in flash_texts(page))
    assert "Сейчас действует: список из файла настроек" in text_of(main_of(page))
    assert await admin_audits(ui) == ["telegram.admins_update", "telegram.admins_update"]
    last = (await audit_rows(ui.env, ta.ADMIN_IDS_ACTION))[-1]
    assert json.loads(last.diff_json or "{}") == {"from": [7], "reset": True, "to": None}
    # a second reset has nothing to remove and audits nothing
    await ui.post(RESET)
    assert len(await admin_audits(ui)) == 2


@pytest.mark.parametrize("target", [SAVE, RESET])
async def test_both_forms_need_csrf(ui: Ui, target: str) -> None:
    before = await audit_count(ui.env)
    assert (await ui.post(target, {"admin_ids": "5"}, csrf=False)).status_code == 403
    wrong = await ui.client.post(target, data={"admin_ids": "5", "csrf_token": "x"})
    assert wrong.status_code == 403
    assert await stored(ui) is None and await audit_count(ui.env) == before


async def test_both_forms_do_not_answer_get(ui: Ui) -> None:
    assert (await ui.get(SAVE)).status_code in (404, 405)
    assert (await ui.get(RESET)).status_code in (404, 405)


async def test_a_damaged_stored_value_is_reported_and_ignored(ui: Ui) -> None:
    async with write_tx(ui.env.sm) as session:
        await session.merge(
            Setting(key=ta.ADMIN_IDS_KEY, value_json="[]", value_enc=None, updated_at=1)
        )
    page = (await ui.get(PAGE)).text
    text = text_of(main_of(page))
    assert "повреждено" in text
    assert "Сейчас действует: список из файла настроек" in text
    assert RESET in page  # the broken value can be removed from the screen


async def test_the_form_escapes_what_was_typed(ui: Ui) -> None:
    response = await ui.post(SAVE, {"admin_ids": '"><script>alert(1)</script>'})
    assert response.status_code == 422
    assert "<script>alert(1)" not in response.text


async def test_the_bot_admin_ids_are_not_a_secret_and_are_not_masked(ui: Ui) -> None:
    await ui.post(SAVE, {"admin_ids": "123456789"})
    assert "123456789" in text_of(main_of((await ui.get(PAGE)).text))
