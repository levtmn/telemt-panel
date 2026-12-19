"""``POST /users/{id}/renew``: the happy path, every refusal, the preview and double submits."""

from __future__ import annotations

import json
from datetime import timedelta

import pytest
from sqlalchemy import select

from mtpanel.db.engine import read_session
from mtpanel.db.models import AuditLog, Payment, SubscriptionPeriod
from mtpanel.timeutil import expiry_ts
from tests.integration.ui_billing.conftest import (
    XSS,
    XSS_ESCAPED_MARKERS,
    FormData,
    Ui,
    World,
    assert_no_active_content,
    counts,
    db_user,
    flash_texts,
    form_with_action,
    text_of,
)


async def open_form(ui: Ui, world: World, name: str, query: str = "") -> FormData:
    response = await ui.get(f"/users/{world.user_ids[name]}/renew{query}")
    assert response.status_code == 200
    return form_with_action(response.text, "/renew")


async def submit(ui: Ui, world: World, name: str, form: FormData, **overrides: str | None):  # type: ignore[no-untyped-def]
    data = form.payload(**overrides)
    data.setdefault("intent", "save")
    return await ui.client.post(f"/users/{world.user_ids[name]}/renew", data=data)


async def test_the_unchanged_prefill_renews_alice(ui: Ui, world: World) -> None:
    before = await db_user(ui.env, "alice")
    form = await open_form(ui, world, "alice")
    response = await submit(ui, world, "alice", form)
    assert response.status_code == 303
    assert response.headers["location"] == f"/users/{world.user_ids['alice']}"

    after = await db_user(ui.env, "alice")
    assert after.expires_at == expiry_ts(world.today + timedelta(days=58))  # 2026-02-28
    assert after.rev == before.rev + 1
    assert after.status == "active"
    async with read_session(ui.env.sm) as s:
        payments = (
            await s.scalars(
                select(Payment).where(Payment.user_id == after.id).order_by(Payment.id.desc())
            )
        ).all()
        newest = payments[0]
        assert (newest.amount_minor, newest.method, newest.status, newest.source) == (
            30000,
            "cash",
            "verified",
            "admin",
        )
        assert newest.paid_on == world.today.isoformat()
        period = (
            await s.scalars(
                select(SubscriptionPeriod).where(SubscriptionPeriod.payment_id == newest.id)
            )
        ).one()
        assert period.prev_expires_at == before.expires_at
        assert period.new_expires_at == after.expires_at
        assert period.base_date == "2026-01-31"
        audit = (await s.scalars(select(AuditLog).where(AuditLog.action == "user.renew"))).one()
        assert audit.actor.startswith("admin:")
        assert audit.entity_id == after.id
        assert audit.request_id  # the web layer's audit context travelled with the write


async def test_prg_shows_the_flash_on_the_card(ui: Ui, world: World) -> None:
    form = await open_form(ui, world, "alice")
    response = await submit(ui, world, "alice", form)
    card = await ui.follow(response)
    assert card.status_code == 200
    messages = flash_texts(card.text)
    assert messages == ["Продлено: alice, действует до 28.02.2026 (23:59 МСК)."]
    assert "28.02.2026" in text_of(card.text)
    # the flash is shown once
    assert flash_texts((await ui.get(f"/users/{world.user_ids['alice']}")).text) == []


@pytest.mark.parametrize(
    ("typed", "minor"), [("300", 30000), ("300,50", 30050), ("300.5", 30050), (" 1 500 ", 150000)]
)
async def test_amounts_are_parsed_strictly_but_generously(
    ui: Ui, world: World, typed: str, minor: int
) -> None:
    form = await open_form(ui, world, "alice")
    assert (await submit(ui, world, "alice", form, amount=typed)).status_code == 303
    async with read_session(ui.env.sm) as s:
        newest = (await s.scalars(select(Payment).order_by(Payment.id.desc()).limit(1))).one()
    assert newest.amount_minor == minor


@pytest.mark.parametrize(
    "typed", ["", "abc", "-5", "1e3", "300,555", "99999999999", "٣٠٠", "30 0", "NaN"]
)
async def test_a_bad_amount_is_reported_at_the_field_and_nothing_is_written(
    ui: Ui, world: World, typed: str
) -> None:
    form = await open_form(ui, world, "alice")
    before = await counts(ui.env)
    response = await submit(ui, world, "alice", form, amount=typed, comment="сохранить это")
    assert response.status_code == 422
    page = response.text
    assert 'id="e-amount"' in page
    assert "Продление не выполнено" in text_of(page)
    assert await counts(ui.env) == before
    redisplayed = form_with_action(page, "/renew")
    assert redisplayed.value("comment") == "сохранить это"  # the input survives
    assert redisplayed.value("amount") == typed


async def test_the_gift_variant_writes_no_payment_and_ignores_the_amount(
    ui: Ui, world: World
) -> None:
    form = await open_form(ui, world, "alice")
    before = await counts(ui.env)
    response = await submit(ui, world, "alice", form, no_payment="1", amount="not a number")
    assert response.status_code == 303
    after = await counts(ui.env)
    assert after["payments"] == before["payments"]
    assert after["periods"] == before["periods"] + 1
    async with read_session(ui.env.sm) as s:
        period = (
            await s.scalars(
                select(SubscriptionPeriod).order_by(SubscriptionPeriod.id.desc()).limit(1)
            )
        ).one()
    assert period.payment_id is None
    assert period.comment == "Без оплаты"


async def test_a_date_not_after_today_needs_the_confirmation(ui: Ui, world: World) -> None:
    form = await open_form(ui, world, "bob")
    before = await counts(ui.env)
    past = (world.today - timedelta(days=1)).isoformat()  # still after bob's expiry (12 days ago)
    refused = await submit(ui, world, "bob", form, expires_on=past)
    assert refused.status_code == 422
    redisplayed = form_with_action(refused.text, "/renew")
    assert redisplayed.has("confirm_past")  # the checkbox appears now
    assert 'id="e-confirm_past"' in refused.text
    assert await counts(ui.env) == before
    accepted = await submit(ui, world, "bob", redisplayed, expires_on=past, confirm_past="1")
    assert accepted.status_code == 303
    assert (await db_user(ui.env, "bob")).expires_at == expiry_ts(world.today - timedelta(days=1))


async def test_a_date_before_the_current_expiry_is_refused(ui: Ui, world: World) -> None:
    form = await open_form(ui, world, "alice")
    before = await counts(ui.env)
    early = (world.today + timedelta(days=10)).isoformat()
    response = await submit(ui, world, "alice", form, expires_on=early)
    assert response.status_code == 422
    assert "Изменить срок" in text_of(response.text)
    assert 'id="e-expires_on"' in response.text
    assert await counts(ui.env) == before


async def test_a_renewal_that_changes_nothing_is_a_409(ui: Ui, world: World) -> None:
    form = await open_form(ui, world, "alice")
    same_date = (world.today + timedelta(days=30)).isoformat()
    before = await counts(ui.env)
    response = await submit(ui, world, "alice", form, expires_on=same_date)
    assert response.status_code == 409
    assert "ничего не меняет" in text_of(response.text)
    assert await counts(ui.env) == before


async def test_a_double_submit_pays_once(ui: Ui, world: World) -> None:
    form = await open_form(ui, world, "alice")
    first = await submit(ui, world, "alice", form)
    assert first.status_code == 303
    second = await submit(ui, world, "alice", form)  # the same form again, as a double click would
    assert second.status_code == 409
    text = text_of(second.text)
    assert "уже изменился" in text
    assert "Открыть карточку пользователя" in text
    async with read_session(ui.env.sm) as s:
        mine = (
            await s.scalars(select(Payment).where(Payment.user_id == world.user_ids["alice"]))
        ).all()
    assert len(mine) == 3  # two ledger entries from the fixture + exactly one new


async def test_a_form_opened_before_another_change_is_refused(ui: Ui, world: World) -> None:
    form = await open_form(ui, world, "alice")
    other = await open_form(ui, world, "alice")
    assert (
        await submit(
            ui, world, "alice", other, expires_on=(world.today + timedelta(days=45)).isoformat()
        )
    ).status_code == 303
    before = await counts(ui.env)
    response = await submit(ui, world, "alice", form)
    assert response.status_code == 409
    assert await counts(ui.env) == before


async def test_a_missing_token_means_no_protection_and_a_broken_one_is_an_error(
    ui: Ui, world: World
) -> None:
    form = await open_form(ui, world, "alice")
    broken = await submit(ui, world, "alice", form, prev_expires_at="12;DROP")
    assert broken.status_code == 422
    assert "Форма повреждена" in text_of(broken.text)
    plain = await submit(ui, world, "alice", form, prev_expires_at=None)
    assert plain.status_code == 303


async def test_the_preview_changes_nothing_and_shows_the_result(ui: Ui, world: World) -> None:
    form = await open_form(ui, world, "alice")
    before = await counts(ui.env)
    response = await ui.client.post(
        f"/users/{world.user_ids['alice']}/renew",
        data=form.payload(intent="preview", expires_on="2026-06-15", amount="450"),
    )
    assert response.status_code == 200
    text = text_of(response.text)
    assert "действует до 15.06.2026 (23:59 МСК)" in text
    assert "450 ₽" in text
    assert await counts(ui.env) == before
    # what was typed stays in the form
    assert form_with_action(response.text, "/renew").value("expires_on") == "2026-06-15"


async def test_the_preview_reports_problems_without_failing(ui: Ui, world: World) -> None:
    form = await open_form(ui, world, "alice")
    response = await ui.client.post(
        f"/users/{world.user_ids['alice']}/renew",
        data=form.payload(intent="preview", expires_on="", amount="oops"),
    )
    assert response.status_code == 200
    text = text_of(response.text)
    assert "дата не указана или записана неверно" in text
    assert "Сумма" in text


async def test_enable_access_reopens_a_user_disabled_after_a_rejected_payment(
    ui: Ui, world: World
) -> None:
    form = await open_form(ui, world, "carol")
    before = await db_user(ui.env, "carol")
    assert before.status == "disabled"
    response = await submit(ui, world, "carol", form)
    assert response.status_code == 303
    after = await db_user(ui.env, "carol")
    assert (after.status, after.disabled_reason) == ("active", None)
    assert after.rev == before.rev + 1
    card = await ui.follow(response)
    assert "Доступ включён." in flash_texts(card.text)[0]


async def test_without_enable_access_the_user_stays_disabled(ui: Ui, world: World) -> None:
    form = await open_form(ui, world, "dave")
    response = await submit(ui, world, "dave", form)
    assert response.status_code == 303
    after = await db_user(ui.env, "dave")
    assert (after.status, after.disabled_reason) == ("disabled", "admin")


async def test_a_user_without_a_tariff_must_choose_and_then_gets_it(ui: Ui, world: World) -> None:
    form = await open_form(ui, world, "hank")
    before = await counts(ui.env)
    refused = await submit(ui, world, "hank", form, expires_on="2026-02-01")
    assert refused.status_code == 422
    assert 'id="e-plan_id"' in refused.text
    assert await counts(ui.env) == before
    accepted = await submit(
        ui,
        world,
        "hank",
        form,
        plan_id=str(world.plan_ids["m3"]),
        expires_on="2026-04-01",
        amount="800",
    )
    assert accepted.status_code == 303
    assert (await db_user(ui.env, "hank")).plan_id == world.plan_ids["m3"]


async def test_the_import_plan_cannot_be_posted_even_by_a_crafted_request(
    ui: Ui, world: World
) -> None:
    form = await open_form(ui, world, "alice")
    before = await counts(ui.env)
    response = await submit(ui, world, "alice", form, plan_id=str(world.plan_ids["import"]))
    assert response.status_code == 422
    assert "Импорт" in text_of(response.text)
    assert await counts(ui.env) == before


async def test_a_free_user_can_be_given_a_term_on_a_paid_plan(ui: Ui, world: World) -> None:
    form = await open_form(ui, world, "erin")
    response = await submit(
        ui,
        world,
        "erin",
        form,
        plan_id=str(world.plan_ids["m1"]),
        expires_on="2026-02-01",
        no_payment=None,
        amount="300",
    )
    assert response.status_code == 303
    erin = await db_user(ui.env, "erin")
    assert (erin.plan_id, erin.expires_at) == (
        world.plan_ids["m1"],
        expiry_ts(world.today + timedelta(days=31)),
    )


@pytest.mark.parametrize(
    ("override", "marker"),
    [
        ({"method": "bitcoin"}, 'id="e-method"'),
        ({"currency": "USD"}, 'id="e-currency"'),
        ({"paid_on": "2999-01-01"}, 'id="e-paid_on"'),
        ({"paid_on": "2026-13-45"}, 'id="e-paid_on"'),
        ({"paid_on": "01.01.2026"}, 'id="e-paid_on"'),
        ({"expires_on": "2026-13-45"}, 'id="e-expires_on"'),
        ({"expires_on": "2101-01-01"}, 'id="e-expires_on"'),
        ({"expires_on": ""}, 'id="e-expires_on"'),
        ({"plan_id": "abc"}, 'id="e-plan_id"'),
        ({"plan_id": "0"}, 'id="e-plan_id"'),
        ({"plan_id": "999999"}, 'id="e-plan_id"'),
        ({"payer_note": "x" * 201}, 'id="e-payer_note"'),
        ({"comment": "x" * 501}, 'is-invalid" id="f-comment"'),
    ],
)
async def test_field_errors_land_on_their_fields(
    ui: Ui, world: World, override: dict[str, str], marker: str
) -> None:
    form = await open_form(ui, world, "alice")
    before = await counts(ui.env)
    response = await submit(ui, world, "alice", form, **override)
    assert response.status_code == 422
    assert marker in response.text
    assert await counts(ui.env) == before
    assert_no_active_content(response.text)


async def test_markup_in_the_notes_is_escaped_everywhere(ui: Ui, world: World) -> None:
    form = await open_form(ui, world, "alice")
    response = await submit(ui, world, "alice", form, payer_note=XSS[:150], comment=XSS)
    assert response.status_code == 303
    async with read_session(ui.env.sm) as s:
        newest = (await s.scalars(select(Payment).order_by(Payment.id.desc()).limit(1))).one()
    assert newest.comment == XSS  # stored verbatim, escaped on output
    for url in (f"/payments/{newest.id}", "/payments", f"/users/{world.user_ids['alice']}/billing"):
        page = (await ui.get(url)).text
        assert_no_active_content(page)
        for marker in XSS_ESCAPED_MARKERS:
            assert marker not in page
    # the error page redisplays what was typed, escaped
    bad = await submit(ui, world, "alice", form, comment=XSS * 6, amount="x")
    assert bad.status_code == 422
    assert_no_active_content(bad.text)
    for marker in XSS_ESCAPED_MARKERS:
        assert marker not in bad.text


@pytest.mark.parametrize("name", ["frank", "nobody"])
async def test_posting_for_a_deleted_or_unknown_user_is_404(
    ui: Ui, world: World, name: str
) -> None:
    before = await counts(ui.env)
    user_id = world.user_ids.get(name, 987654)
    response = await ui.post(
        f"/users/{user_id}/renew",
        {
            "plan_id": str(world.plan_ids["m1"]),
            "expires_on": "2027-01-01",
            "amount": "300",
            "method": "cash",
            "currency": "RUB",
        },
    )
    assert response.status_code == 404
    assert await counts(ui.env) == before


async def test_the_audit_row_has_no_free_text_secret_and_no_session_token(
    ui: Ui, world: World
) -> None:
    form = await open_form(ui, world, "alice")
    await submit(ui, world, "alice", form, comment="00112233445566778899aabbccddeeff")
    async with read_session(ui.env.sm) as s:
        audit = (await s.scalars(select(AuditLog).where(AuditLog.action == "user.renew"))).one()
    blob = json.dumps([audit.summary, audit.diff_json])
    assert "00112233445566778899aabbccddeeff" not in blob
    assert ui.csrf not in blob
