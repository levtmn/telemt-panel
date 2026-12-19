"""``GET /payments/{id}`` and ``POST /payments/{id}/void``; the payment-without-renewal form."""

from __future__ import annotations

from datetime import timedelta

import pytest
from sqlalchemy import select

from mtpanel.db.engine import read_session, write_tx
from mtpanel.db.models import AuditLog, Payment, SubscriptionPeriod
from mtpanel.domain import billing
from tests.integration.ui_billing.conftest import (
    XSS,
    XSS_ESCAPED_MARKERS,
    Ui,
    World,
    assert_no_active_content,
    counts,
    db_user,
    flash_texts,
    form_with_action,
    text_of,
)


async def renew_alice(ui: Ui, world: World) -> int:
    """Renew alice through the domain and return the new payment's id."""
    async with write_tx(ui.env.sm) as s:
        result = await billing.renew(
            s,
            world.user_ids["alice"],
            plan_id=world.plan_ids["m1"],
            new_date=world.today + timedelta(days=90),
            amount_minor=30000,
            method="cash",
            paid_on=world.today,
            actor="admin:1",
            clock=ui.env.clock,
        )
    assert result.payment_id is not None
    return result.payment_id


async def test_the_card_of_a_prepayment(ui: Ui, world: World) -> None:
    payment_id = world.payment_ids["alice_new"]
    page = (await ui.get(f"/payments/{payment_id}")).text
    text = text_of(page)
    assert f"Платёж №{payment_id}" in text
    for expected in (
        "Алиса Иванова",
        "alice",
        "800 ₽",
        "Перевод",
        "27.12.2025",
        "Администратор",
        "3 месяца",
        "За три месяца",
        "Проведён",
        "К платежу не привязан срок",
    ):
        assert expected in text, expected
    assert f'href="/users/{world.user_ids["alice"]}"' in page
    assert f'href="/payments?user={world.user_ids["alice"]}"' in page
    assert_no_active_content(page)


async def test_the_card_of_a_renewal_shows_the_linked_term(ui: Ui, world: World) -> None:
    payment_id = await renew_alice(ui, world)
    text = text_of((await ui.get(f"/payments/{payment_id}")).text)
    assert "Срок, который дал платёж" in text
    assert "31.01.2026 (23:59 МСК)" in text  # было
    assert "01.04.2026 (23:59 МСК)" in text  # стало
    assert "Этот срок сейчас действует у пользователя." in text


async def test_the_card_says_when_the_term_has_since_been_replaced(ui: Ui, world: World) -> None:
    payment_id = await renew_alice(ui, world)
    async with write_tx(ui.env.sm) as s:
        await billing.change_expiry(
            s,
            world.user_ids["alice"],
            new_date=world.today + timedelta(days=200),
            actor="admin:1",
            clock=ui.env.clock,
        )
    text = text_of((await ui.get(f"/payments/{payment_id}")).text)
    assert "Позднее срок пользователя менялся" in text


async def test_a_verified_payment_has_the_void_form(ui: Ui, world: World) -> None:
    payment_id = world.payment_ids["alice_new"]
    page = (await ui.get(f"/payments/{payment_id}")).text
    form = form_with_action(page, f"/payments/{payment_id}/void")
    assert form.has("comment")
    assert form.has("csrf_token")
    assert "Срок пользователя при этом не изменится" in text_of(page)


async def test_a_voided_payment_shows_who_and_why_and_has_no_form(ui: Ui, world: World) -> None:
    payment_id = world.payment_ids["voided"]
    page = (await ui.get(f"/payments/{payment_id}")).text
    text = text_of(page)
    assert "Аннулирован" in text
    assert "Деньги вернули" in text
    assert "/void" not in page


async def test_void_flow_with_prg_and_the_term_notice(ui: Ui, world: World) -> None:
    payment_id = await renew_alice(ui, world)
    page = (await ui.get(f"/payments/{payment_id}")).text
    form = form_with_action(page, f"/payments/{payment_id}/void")
    before = await db_user(ui.env, "alice")
    response = await ui.client.post(
        f"/payments/{payment_id}/void", data=form.payload(comment="Ошибочный платёж")
    )
    assert response.status_code == 303
    assert response.headers["location"] == f"/payments/{payment_id}"
    card = await ui.follow(response)
    messages = flash_texts(card.text)
    assert len(messages) == 1
    assert "остаётся в силе" in messages[0]
    assert "01.04.2026" in messages[0]
    assert "alert alert-warning" in card.text
    text = text_of(card.text)
    assert "Аннулирован" in text
    assert "Ошибочный платёж" in text
    assert "Платёж аннулирован, но срок не сокращён" in text
    # the term was NOT touched, and no history row was added or rolled back
    after = await db_user(ui.env, "alice")
    assert (after.expires_at, after.rev) == (before.expires_at, before.rev)
    async with read_session(ui.env.sm) as s:
        payment = (await s.scalars(select(Payment).where(Payment.id == payment_id))).one()
        audit = (await s.scalars(select(AuditLog).where(AuditLog.action == "payment.void"))).all()
        periods = (
            await s.scalars(
                select(SubscriptionPeriod).where(SubscriptionPeriod.payment_id == payment_id)
            )
        ).all()
    assert payment.status == "void"
    assert len(audit) == 2  # the fixture voided one as well
    assert all(p.rolled_back_at is None for p in periods)


async def test_void_of_a_prepayment_uses_a_success_flash(ui: Ui, world: World) -> None:
    payment_id = world.payment_ids["bob"]
    page = (await ui.get(f"/payments/{payment_id}")).text
    form = form_with_action(page, f"/payments/{payment_id}/void")
    response = await ui.client.post(
        f"/payments/{payment_id}/void", data=form.payload(comment="Дубль")
    )
    card = await ui.follow(response)
    assert "alert alert-success" in card.text
    assert "не привязан" in flash_texts(card.text)[0]


@pytest.mark.parametrize("comment", ["", "   ", "x" * 501, "a\x00b"])
async def test_void_needs_a_reasonable_comment(ui: Ui, world: World, comment: str) -> None:
    payment_id = world.payment_ids["alice_new"]
    form = form_with_action(
        (await ui.get(f"/payments/{payment_id}")).text, f"/payments/{payment_id}/void"
    )
    before = await counts(ui.env)
    response = await ui.client.post(
        f"/payments/{payment_id}/void", data=form.payload(comment=comment)
    )
    assert response.status_code == 422
    assert 'is-invalid" id="f-comment"' in response.text
    assert "invalid-feedback" in response.text
    assert await counts(ui.env) == before
    assert (await ui.get(f"/payments/{payment_id}")).status_code == 200


async def test_void_twice_is_a_409(ui: Ui, world: World) -> None:
    payment_id = world.payment_ids["alice_new"]
    form = form_with_action(
        (await ui.get(f"/payments/{payment_id}")).text, f"/payments/{payment_id}/void"
    )
    assert (
        await ui.client.post(f"/payments/{payment_id}/void", data=form.payload(comment="раз"))
    ).status_code == 303
    before = await counts(ui.env)
    second = await ui.client.post(f"/payments/{payment_id}/void", data=form.payload(comment="два"))
    assert second.status_code == 409
    assert "уже аннулирован" in text_of(second.text)
    assert await counts(ui.env) == before


async def test_voiding_the_payment_of_a_deleted_user_works_and_shows_no_link(
    ui: Ui, world: World
) -> None:
    payment_id = world.payment_ids["frank"]
    page = (await ui.get(f"/payments/{payment_id}")).text
    assert f'href="/users/{world.user_ids["frank"]}"' not in page
    assert "удалён" in text_of(page)
    form = form_with_action(page, f"/payments/{payment_id}/void")
    response = await ui.client.post(f"/payments/{payment_id}/void", data=form.payload(comment="ок"))
    assert response.status_code == 303


@pytest.mark.parametrize("bad", ["987654", "abc", "-1", "9" * 30, "1.5", "0"])
async def test_unknown_payments_are_404(ui: Ui, world: World, bad: str) -> None:
    assert (await ui.get(f"/payments/{bad}")).status_code == 404
    assert (await ui.post(f"/payments/{bad}/void", {"comment": "x"})).status_code == 404


async def test_markup_in_the_void_comment_is_escaped(ui: Ui, world: World) -> None:
    payment_id = world.payment_ids["alice_new"]
    form = form_with_action(
        (await ui.get(f"/payments/{payment_id}")).text, f"/payments/{payment_id}/void"
    )
    await ui.client.post(f"/payments/{payment_id}/void", data=form.payload(comment=XSS))
    page = (await ui.get(f"/payments/{payment_id}")).text
    assert_no_active_content(page)
    for marker in XSS_ESCAPED_MARKERS:
        assert marker not in page


# --- a payment without a renewal ------------------------------------------------------------


async def test_the_prepayment_form_and_submit(ui: Ui, world: World) -> None:
    path = f"/users/{world.user_ids['erin']}/payments/new"
    page = (await ui.get(path)).text
    assert "срок пользователя не изменится" in text_of(page)
    form = form_with_action(page, "/payments/new")
    assert form.value("method") == "cash"
    assert form.value("paid_on") == world.today.isoformat()
    before = await db_user(ui.env, "erin")
    response = await ui.client.post(
        path,
        data=form.payload(amount="1 250,50", method="sbp", payer_note="Эрин", comment="Предоплата"),
    )
    assert response.status_code == 303
    assert response.headers["location"] == f"/users/{world.user_ids['erin']}"
    after = await db_user(ui.env, "erin")
    assert (after.expires_at, after.rev) == (before.expires_at, before.rev)
    async with read_session(ui.env.sm) as s:
        newest = (await s.scalars(select(Payment).order_by(Payment.id.desc()).limit(1))).one()
    assert (newest.amount_minor, newest.method, newest.payer_note) == (125050, "sbp", "Эрин")
    card = await ui.follow(response)
    messages = [text.replace("\xa0", " ") for text in flash_texts(card.text)]
    assert "Платёж записан: 1 250,50 ₽. Срок пользователя не менялся." in messages


@pytest.mark.parametrize(
    "override",
    [
        {"amount": ""},
        {"amount": "0"},
        {"amount": "-5"},
        {"amount": "abc"},
        {"method": "gold"},
        {"currency": "EUR"},
        {"paid_on": "2999-01-01"},
        {"plan_id": "987654"},
        {"payer_note": "x" * 201},
    ],
)
async def test_the_prepayment_form_rejects_bad_input(
    ui: Ui, world: World, override: dict[str, str]
) -> None:
    path = f"/users/{world.user_ids['erin']}/payments/new"
    form = form_with_action((await ui.get(path)).text, "/payments/new")
    before = await counts(ui.env)
    response = await ui.client.post(path, data=form.payload(**{"amount": "100", **override}))
    assert response.status_code == 422
    assert "Платёж не записан" in text_of(response.text)
    assert await counts(ui.env) == before


@pytest.mark.parametrize("name", ["frank", "nobody"])
async def test_the_prepayment_form_for_deleted_or_unknown_users_is_404(
    ui: Ui, world: World, name: str
) -> None:
    user_id = world.user_ids.get(name, 987654)
    assert (await ui.get(f"/users/{user_id}/payments/new")).status_code == 404
    assert (
        await ui.post(f"/users/{user_id}/payments/new", {"amount": "100", "method": "cash"})
    ).status_code == 404
