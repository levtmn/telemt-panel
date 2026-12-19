"""The billing block of the user card: the buttons, the lazy fragment and the audit labels."""

from __future__ import annotations

import re
from datetime import timedelta

from mtpanel.db.engine import write_tx
from mtpanel.domain import billing
from tests.integration.ui_billing.conftest import (
    XSS,
    XSS_ESCAPED_MARKERS,
    Ui,
    World,
    assert_no_active_content,
    text_of,
)


async def test_the_card_has_the_three_billing_buttons(ui: Ui, world: World) -> None:
    alice = world.user_ids["alice"]
    page = (await ui.get(f"/users/{alice}")).text
    assert f'<a class="btn btn-primary" href="/users/{alice}/renew">Продлить</a>' in page
    assert f'href="/users/{alice}/expiry">Изменить срок</a>' in page
    assert f'href="/payments?user={alice}">Платежи</a>' in page
    # the buttons are links to GET pages, not forms
    assert page.count(f'action="/users/{alice}/renew"') == 0


async def test_the_old_placeholder_is_replaced_by_a_lazy_fragment(ui: Ui, world: World) -> None:
    alice = world.user_ids["alice"]
    page = (await ui.get(f"/users/{alice}")).text
    text = text_of(page)
    assert "Нет данных: учёт платежей включится на следующем этапе." not in text
    assert f'hx-get="/users/{alice}/billing"' in page
    assert 'hx-trigger="load"' in page
    assert "Платежи и сроки" in text
    assert "Загрузка платежей" in text
    assert_no_active_content(page)


async def test_the_card_stylesheet_is_loaded(ui: Ui, world: World) -> None:
    page = (await ui.get(f"/users/{world.user_ids['alice']}")).text
    assert '<link rel="stylesheet" href="/static/billing.css">' in page


async def test_the_fragment_lists_payments_and_the_history(ui: Ui, world: World) -> None:
    alice = world.user_ids["alice"]
    response = await ui.get(f"/users/{alice}/billing")
    assert response.status_code == 200
    page = response.text
    text = text_of(page)
    assert "<html" not in page  # a fragment, not a page
    assert "Срок: действует до 31.01.2026 (23:59 МСК)" in text
    assert "осталось 30 дней" in text
    assert "Проведено платежей: 2" in text
    assert "(последний 27.12.2025)" in text
    assert "800 ₽" in text
    assert "300 ₽" in text
    assert f'href="/payments/{world.payment_ids["alice_new"]}"' in page
    assert f'href="/payments?user={alice}"' in page
    assert f'href="/users/{alice}/payments/new"' in page
    assert "Создание пользователя" in text  # the history reaches back to the creation
    assert_no_active_content(page)


async def test_the_fragment_marks_voided_payments(ui: Ui, world: World) -> None:
    text = text_of((await ui.get(f"/users/{world.user_ids['erin']}/billing")).text)
    assert "Проведено платежей: 0" in text
    assert "Аннулирован" in text
    assert "Срок: без срока" in text


async def test_the_fragment_of_a_user_without_payments(ui: Ui, world: World) -> None:
    text = text_of((await ui.get(f"/users/{world.user_ids['grace']}/billing")).text)
    assert "Платежей пока нет." in text
    assert "20:59 МСК" in text  # the nonstandard moment is shown as it is


async def test_the_fragment_shows_renewals_with_links_to_their_payment(
    ui: Ui, world: World
) -> None:
    async with write_tx(ui.env.sm) as s:
        result = await billing.renew(
            s,
            world.user_ids["alice"],
            plan_id=world.plan_ids["m3"],
            new_date=world.today + timedelta(days=120),
            amount_minor=80000,
            method="card",
            paid_on=world.today,
            comment="Перешла на три месяца",
            actor="admin:1",
            clock=ui.env.clock,
        )
    page = (await ui.get(f"/users/{world.user_ids['alice']}/billing")).text
    text = text_of(page)
    assert "Продление" in text
    assert "тариф: Месяц → 3 месяца" in text
    assert "Перешла на три месяца" in text
    assert f'href="/payments/{result.payment_id}"' in page
    assert f"платёж №{result.payment_id}" in text


async def test_the_fragment_bounds_the_history(ui: Ui, world: World) -> None:
    async with write_tx(ui.env.sm) as s:
        for i in range(12):
            await billing.change_expiry(
                s,
                world.user_ids["alice"],
                new_date=world.today + timedelta(days=100 + i),
                actor="admin:1",
                clock=ui.env.clock,
            )
    page = (await ui.get(f"/users/{world.user_ids['alice']}/billing")).text
    assert len(re.findall(r"Правка администратора", page)) == 6
    assert len(re.findall(r'<a href="/payments/\d+">', page)) <= 5


async def test_the_fragment_is_404_for_deleted_system_and_unknown_users(
    ui: Ui, world: World
) -> None:
    assert (await ui.get(f"/users/{world.user_ids['frank']}/billing")).status_code == 404
    assert (await ui.get("/users/987654/billing")).status_code == 404
    assert (await ui.get("/users/abc/billing")).status_code == 404


async def test_the_fragment_does_not_pop_the_flash_messages(ui: Ui, world: World) -> None:
    alice = world.user_ids["alice"]
    response = await ui.client.post(
        f"/users/{alice}/payments/new",
        data={
            "csrf_token": ui.csrf,
            "amount": "100",
            "method": "cash",
            "currency": "RUB",
            "paid_on": world.today.isoformat(),
        },
    )
    assert response.status_code == 303
    await ui.get(f"/users/{alice}/billing")  # the card's lazy request must not eat the flash
    card = await ui.get(f"/users/{alice}")
    assert "Платёж записан" in text_of(card.text)


async def test_markup_in_payment_notes_never_becomes_active_content_in_the_fragment(
    ui: Ui, world: World
) -> None:
    async with write_tx(ui.env.sm) as s:
        await billing.renew(
            s,
            world.user_ids["alice"],
            plan_id=world.plan_ids["m1"],
            new_date=world.today + timedelta(days=60),
            amount_minor=30000,
            method="cash",
            paid_on=world.today,
            comment=XSS,
            payer_note=XSS[:150],
            actor="admin:1",
            clock=ui.env.clock,
        )
    page = (await ui.get(f"/users/{world.user_ids['alice']}/billing")).text
    assert_no_active_content(page)
    for marker in XSS_ESCAPED_MARKERS:
        assert marker not in page


async def test_the_card_audit_names_the_billing_actions_in_russian(ui: Ui, world: World) -> None:
    alice = world.user_ids["alice"]
    async with write_tx(ui.env.sm) as s:
        await billing.renew(
            s,
            alice,
            plan_id=world.plan_ids["m1"],
            new_date=world.today + timedelta(days=60),
            amount_minor=30000,
            method="cash",
            paid_on=world.today,
            actor="admin:1",
            clock=ui.env.clock,
        )
    text = text_of((await ui.get(f"/users/{alice}")).text)
    assert "Продление" in text
    assert "Платёж без продления" in text  # the fixture recorded two prepayments on alice
    assert "user.renew" not in text
    assert "payment.record" not in text
