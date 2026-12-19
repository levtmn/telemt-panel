"""``GET /users/{id}/renew``: the prefilled form of design 7.3, rendered for every kind of user."""

from __future__ import annotations

from datetime import date, timedelta

import pytest

from mtpanel.timeutil import expiry_ts
from tests.integration.ui_billing.conftest import (
    ALL_SECRETS,
    Ui,
    World,
    assert_no_active_content,
    form_with_action,
    text_of,
)


def renew_url(world: World, name: str, query: str = "") -> str:
    return f"/users/{world.user_ids[name]}/renew{query}"


async def page_of(ui: Ui, world: World, name: str, query: str = "") -> str:
    response = await ui.get(renew_url(world, name, query))
    assert response.status_code == 200, response.text[:300]
    return response.text


async def test_alice_gets_the_design_prefill(ui: Ui, world: World) -> None:
    page = await page_of(ui, world, "alice")
    form = form_with_action(page, "/renew")
    today = world.today
    old = today + timedelta(days=30)  # 2026-01-31
    assert form.value("plan_id") == str(world.plan_ids["m1"])
    assert form.value("expires_on") == "2026-02-28"  # 31 Jan + 1 month, clamped
    assert form.value("amount") == "300"
    assert form.value("currency") == "RUB"
    assert form.value("method") == "cash"
    assert form.value("paid_on") == today.isoformat()
    assert form.value("prev_expires_at") == str(expiry_ts(old))
    assert form.value("base") == "old"
    assert form.value("payer_note") == ""
    assert form.value("comment") == ""
    assert not form.checked("no_payment")
    assert not form.has("enable_access")  # only for disabled users
    assert not form.has("confirm_past")  # the date is in the future
    assert form.has("csrf_token")
    assert form.action == f"/users/{world.user_ids['alice']}/renew"
    assert form.method == "post"


async def test_the_page_shows_what_will_happen_in_russian(ui: Ui, world: World) -> None:
    text = text_of(await page_of(ui, world, "alice"))
    assert "Продлить доступ" in text
    assert "Что произойдёт" in text
    assert "31.01.2026 (23:59 МСК) → действует до 28.02.2026 (23:59 МСК)" in text
    assert "300 ₽" in text
    assert "ожидающие сообщения о прежнем сроке будут отменены" in text


async def test_there_is_no_hint_while_the_term_is_valid(ui: Ui, world: World) -> None:
    text = text_of(await page_of(ui, world, "alice"))
    assert "Считать от сегодня" not in text


async def test_a_lapsed_term_gets_the_count_from_today_hint_as_a_plain_link(
    ui: Ui, world: World
) -> None:
    page = await page_of(ui, world, "bob")
    form = form_with_action(page, "/renew")
    # bob expired 12 days ago: counted from the old date by default
    assert (
        form.value("expires_on")
        == (world.today - timedelta(days=12) + timedelta(days=31)).isoformat()
    )
    assert form.value("base") == "old"
    assert "Считать от сегодня" in text_of(page)
    link = f'href="/users/{world.user_ids["bob"]}/renew?plan={world.plan_ids["m1"]}&amp;from=today"'
    assert link in page
    assert "<script" not in page.split("Считать от сегодня")[0][-400:]


async def test_the_from_today_link_counts_from_today(ui: Ui, world: World) -> None:
    page = await page_of(ui, world, "bob", f"?plan={world.plan_ids['m1']}&from=today")
    form = form_with_action(page, "/renew")
    assert form.value("expires_on") == "2026-02-01"  # 2026-01-01 + 1 month
    assert form.value("base") == "today"
    text = text_of(page)
    assert "Считать от старой даты" in text
    assert "Новая дата посчитана от сегодняшнего дня" in text


async def test_from_today_is_ignored_while_the_term_is_valid(ui: Ui, world: World) -> None:
    form = form_with_action(await page_of(ui, world, "alice", "?from=today"), "/renew")
    assert form.value("expires_on") == "2026-02-28"
    assert form.value("base") == "old"


async def test_the_plan_query_proposes_another_plan(ui: Ui, world: World) -> None:
    page = await page_of(ui, world, "alice", f"?plan={world.plan_ids['m3']}")
    form = form_with_action(page, "/renew")
    assert form.value("plan_id") == str(world.plan_ids["m3"])
    assert form.value("amount") == "800"
    assert form.value("expires_on") == "2026-04-30"  # 31 Jan + 3 months, clamped


@pytest.mark.parametrize("query", ["?plan=abc", "?plan=-1", "?plan=999999", "?plan=" + "9" * 40])
async def test_a_hostile_plan_query_falls_back_to_the_current_plan(
    ui: Ui, world: World, query: str
) -> None:
    form = form_with_action(await page_of(ui, world, "alice", query), "/renew")
    assert form.value("plan_id") in (str(world.plan_ids["m1"]), "")


async def test_the_plan_options_carry_the_period_end_for_the_plan_switch(
    ui: Ui, world: World
) -> None:
    page = await page_of(ui, world, "alice")
    assert "data-follows-expiry" in page
    assert f'<option value="{world.plan_ids["m1"]}" data-period-end="2026-02-28" selected>' in page
    assert f'<option value="{world.plan_ids["m3"]}" data-period-end="2026-04-30">' in page
    assert f'<option value="{world.plan_ids["d10"]}" data-period-end="2026-02-10">' in page
    # a plan without a period proposes no date; the import plan is never offered
    assert f'<option value="{world.plan_ids["free"]}" data-period-end="">' in page
    assert str(world.plan_ids["import"]) not in form_with_action(page, "/renew").option_values(
        "plan_id"
    )
    assert "Импорт" not in text_of(page).replace("импорта", "")


async def test_a_disabled_user_after_a_rejected_payment_gets_enable_access_checked(
    ui: Ui, world: World
) -> None:
    page = await page_of(ui, world, "carol")
    form = form_with_action(page, "/renew")
    assert form.has("enable_access")
    assert form.checked("enable_access")
    assert "платёж отклонён" in text_of(page)


async def test_a_user_disabled_by_the_admin_gets_it_unchecked(ui: Ui, world: World) -> None:
    form = form_with_action(await page_of(ui, world, "dave"), "/renew")
    assert form.has("enable_access")
    assert not form.checked("enable_access")


async def test_a_free_user_without_expiry_starts_as_a_gift(ui: Ui, world: World) -> None:
    form = form_with_action(await page_of(ui, world, "erin"), "/renew")
    assert form.value("plan_id") == str(world.plan_ids["free"])
    assert form.value("expires_on") == ""
    assert form.checked("no_payment")
    assert form.value("amount") == "0"
    assert form.value("prev_expires_at") == "none"


async def test_an_imported_nonstandard_expiry_is_counted_from_its_moscow_date(
    ui: Ui, world: World
) -> None:
    page = await page_of(ui, world, "grace")
    form = form_with_action(page, "/renew")
    assert form.value("expires_on") == "2026-02-10"
    assert "20:59 МСК" in text_of(page)  # the exact moment is shown, not 23:59


async def test_a_user_without_a_tariff_must_choose_one(ui: Ui, world: World) -> None:
    page = await page_of(ui, world, "hank")
    form = form_with_action(page, "/renew")
    assert form.value("plan_id") == ""
    assert form.value("expires_on") == ""
    assert "Выберите тариф" in text_of(page)
    assert form.option_values("plan_id")[0] == ""  # the empty "choose" option comes first


async def test_a_date_that_needs_confirmation_shows_the_checkbox(ui: Ui, world: World) -> None:
    # bob lapsed a long time ago and a short plan from the old date still ends in the past
    page = await page_of(ui, world, "bob", f"?plan={world.plan_ids['d10']}")
    form = form_with_action(page, "/renew")
    assert form.value("expires_on") == "2025-12-30"  # 2025-12-20 + 10 days: already past
    assert form.has("confirm_past")
    assert not form.checked("confirm_past")
    assert "Новая дата не позже сегодняшней" in text_of(page)


@pytest.mark.parametrize("name", ["frank", "nobody"])
async def test_deleted_and_unknown_users_are_404(ui: Ui, world: World, name: str) -> None:
    user_id = world.user_ids.get(name, 987654)
    assert (await ui.get(f"/users/{user_id}/renew")).status_code == 404


@pytest.mark.parametrize("bad", ["abc", "-1", "1.5", "0x1", "9" * 30, "%00", "1;2"])
async def test_a_malformed_id_is_404(ui: Ui, bad: str) -> None:
    assert (await ui.get(f"/users/{bad}/renew")).status_code == 404


async def test_the_page_is_clean_and_leaks_no_secret(ui: Ui, world: World) -> None:
    for name in ("alice", "bob", "carol", "erin", "grace", "hank"):
        page = await page_of(ui, world, name)
        assert_no_active_content(page)
        for secret in ALL_SECRETS:
            assert secret not in page
            assert f"ee{secret}" not in page


async def test_the_page_loads_the_billing_stylesheet_and_users_script(ui: Ui, world: World) -> None:
    page = await page_of(ui, world, "alice")
    assert '<link rel="stylesheet" href="/static/billing.css">' in page
    assert '<script src="/static/users.js" defer></script>' in page
    assert (await ui.get("/static/billing.css")).status_code == 200


async def test_the_amount_prefill_uses_the_input_format(ui: Ui, world: World) -> None:
    # 300 rubles is typed as "300", not "300,00" or "30000"
    form = form_with_action(await page_of(ui, world, "alice"), "/renew")
    assert form.value("amount") == "300"
    assert date.fromisoformat(form.value("paid_on")) == world.today
