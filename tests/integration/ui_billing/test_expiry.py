"""``GET /users/{id}/expiry`` and its POSTs: change the term by hand, normalise an import."""

from __future__ import annotations

from datetime import timedelta

import pytest
from sqlalchemy import select

from mtpanel.db.engine import read_session
from mtpanel.db.models import AuditLog, Payment, SubscriptionPeriod
from mtpanel.timeutil import expiry_ts
from tests.integration.ui_billing.conftest import (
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


def url(world: World, name: str, suffix: str = "") -> str:
    return f"/users/{world.user_ids[name]}/expiry{suffix}"


async def open_form(ui: Ui, world: World, name: str) -> FormData:
    response = await ui.get(url(world, name))
    assert response.status_code == 200, response.text[:300]
    return form_with_action(response.text, "/expiry/change")


async def change(ui: Ui, world: World, name: str, form: FormData, **overrides: str | None):  # type: ignore[no-untyped-def]
    return await ui.client.post(url(world, name, "/change"), data=form.payload(**overrides))


async def test_the_form_shows_the_current_term(ui: Ui, world: World) -> None:
    page = (await ui.get(url(world, "alice"))).text
    form = form_with_action(page, "/expiry/change")
    assert form.value("expires_on") == (world.today + timedelta(days=30)).isoformat()
    assert form.value("prev_expires_at") == str(expiry_ts(world.today + timedelta(days=30)))
    assert not form.has("confirm_past")
    text = text_of(page)
    assert "Изменить срок" in text
    assert "31.01.2026 (23:59 МСК)" in text
    assert "платёж не записывается" in text
    assert "Нормализовать до 23:59" not in text  # a standard expiry has nothing to normalise
    assert_no_active_content(page)


async def test_a_user_without_expiry_shows_an_empty_date(ui: Ui, world: World) -> None:
    form = await open_form(ui, world, "erin")
    assert form.value("expires_on") == ""
    assert form.value("prev_expires_at") == "none"


async def test_the_change_goes_through_with_history_and_audit(ui: Ui, world: World) -> None:
    form = await open_form(ui, world, "alice")
    before = await db_user(ui.env, "alice")
    counts_before = await counts(ui.env)
    response = await change(
        ui, world, "alice", form, expires_on="2026-06-30", comment="Договорились"
    )
    assert response.status_code == 303
    assert response.headers["location"] == f"/users/{world.user_ids['alice']}"
    after = await db_user(ui.env, "alice")
    assert after.expires_at == expiry_ts(world.today.replace(month=6, day=30))
    assert after.rev == before.rev + 1
    counts_after = await counts(ui.env)
    assert counts_after["payments"] == counts_before["payments"]  # an edit is not a payment
    assert counts_after["periods"] == counts_before["periods"] + 1
    assert counts_after["audit"] == counts_before["audit"] + 1
    async with read_session(ui.env.sm) as s:
        period = (
            await s.scalars(
                select(SubscriptionPeriod).order_by(SubscriptionPeriod.id.desc()).limit(1)
            )
        ).one()
    assert (period.source, period.comment, period.payment_id) == (
        "admin_edit",
        "Договорились",
        None,
    )
    card = await ui.follow(response)
    assert flash_texts(card.text) == ["Срок обновлён: alice, действует до 30.06.2026 (23:59 МСК)."]


async def test_a_term_can_be_moved_backwards(ui: Ui, world: World) -> None:
    form = await open_form(ui, world, "alice")
    soon = (world.today + timedelta(days=3)).isoformat()
    assert (await change(ui, world, "alice", form, expires_on=soon)).status_code == 303
    assert (await db_user(ui.env, "alice")).expires_at == expiry_ts(world.today + timedelta(days=3))


async def test_no_expiry_needs_the_explicit_checkbox(ui: Ui, world: World) -> None:
    form = await open_form(ui, world, "alice")
    before = await counts(ui.env)
    empty = await change(ui, world, "alice", form, expires_on="")
    assert empty.status_code == 422
    assert "Укажите дату или отметьте" in text_of(empty.text)
    both = await change(ui, world, "alice", form, no_expiry="1")
    assert both.status_code == 422
    assert "Выберите одно" in text_of(both.text)
    assert await counts(ui.env) == before
    done = await change(ui, world, "alice", form, expires_on="", no_expiry="1")
    assert done.status_code == 303
    assert (await db_user(ui.env, "alice")).expires_at is None
    card = await ui.follow(done)
    assert "бессрочно" in flash_texts(card.text)[0]


async def test_a_date_not_after_today_needs_the_confirmation(ui: Ui, world: World) -> None:
    form = await open_form(ui, world, "alice")
    before = await counts(ui.env)
    yesterday = (world.today - timedelta(days=1)).isoformat()
    refused = await change(ui, world, "alice", form, expires_on=yesterday)
    assert refused.status_code == 422
    redisplayed = form_with_action(refused.text, "/expiry/change")
    assert redisplayed.has("confirm_past")
    assert await counts(ui.env) == before
    accepted = await change(ui, world, "alice", redisplayed, expires_on=yesterday, confirm_past="1")
    assert accepted.status_code == 303
    assert (await db_user(ui.env, "alice")).expires_at == expiry_ts(world.today - timedelta(days=1))


async def test_the_same_date_is_reported_as_unchanged(ui: Ui, world: World) -> None:
    form = await open_form(ui, world, "alice")
    before = await counts(ui.env)
    response = await change(ui, world, "alice", form)
    assert response.status_code == 303
    assert await counts(ui.env) == before
    card = await ui.follow(response)
    assert flash_texts(card.text) == ["Срок не изменился: указана та же дата."]


async def test_a_stale_form_is_a_409(ui: Ui, world: World) -> None:
    form = await open_form(ui, world, "alice")
    other = await open_form(ui, world, "alice")
    assert (await change(ui, world, "alice", other, expires_on="2026-05-05")).status_code == 303
    before = await counts(ui.env)
    stale = await change(ui, world, "alice", form, expires_on="2026-07-07")
    assert stale.status_code == 409
    assert "уже изменился" in text_of(stale.text)
    assert await counts(ui.env) == before


@pytest.mark.parametrize(
    ("override", "marker"),
    [
        ({"expires_on": "2026-13-45"}, 'id="e-expires_on"'),
        ({"expires_on": "2101-01-01"}, 'id="e-expires_on"'),
        ({"expires_on": "1999-12-31"}, 'id="e-expires_on"'),
        ({"comment": "x" * 501}, 'is-invalid" id="f-comment"'),
        ({"prev_expires_at": "x"}, "Форма повреждена"),
    ],
)
async def test_bad_input_is_reported_and_nothing_is_written(
    ui: Ui, world: World, override: dict[str, str], marker: str
) -> None:
    form = await open_form(ui, world, "alice")
    before = await counts(ui.env)
    response = await change(ui, world, "alice", form, confirm_past="1", **override)
    assert response.status_code == 422
    assert marker in response.text
    assert await counts(ui.env) == before


async def test_a_nonstandard_import_can_be_normalised(ui: Ui, world: World) -> None:
    page = (await ui.get(url(world, "grace"))).text
    text = text_of(page)
    assert "Нормализовать до 23:59" in text
    assert "20:59 МСК" in text  # the exact moment is shown
    normalise = form_with_action(page, "/expiry/normalize")
    before = await db_user(ui.env, "grace")
    assert before.expiry_nonstandard is True
    response = await ui.client.post(
        url(world, "grace", "/normalize"), data=normalise.payload(normalize_comment="После импорта")
    )
    assert response.status_code == 303
    after = await db_user(ui.env, "grace")
    assert after.expiry_nonstandard is False
    assert after.expires_at == expiry_ts(world.today + timedelta(days=9))
    assert after.rev == before.rev + 1
    async with read_session(ui.env.sm) as s:
        period = (
            await s.scalars(
                select(SubscriptionPeriod).order_by(SubscriptionPeriod.id.desc()).limit(1)
            )
        ).one()
        audit = (await s.scalars(select(AuditLog).where(AuditLog.action == "user.expiry"))).all()
    assert (period.source, period.comment) == ("admin_edit", "После импорта")
    assert audit
    card = await ui.follow(response)
    assert flash_texts(card.text)[0].startswith("Срок приведён к 23:59 МСК: grace")
    # nothing left to normalise
    again = (await ui.get(url(world, "grace"))).text
    assert "Нормализовать до 23:59" not in text_of(again)


async def test_normalising_a_standard_expiry_is_refused(ui: Ui, world: World) -> None:
    page = (await ui.get(url(world, "grace"))).text
    normalise = form_with_action(page, "/expiry/normalize")
    before = await counts(ui.env)
    response = await ui.client.post(url(world, "alice", "/normalize"), data=normalise.payload())
    assert response.status_code == 409
    assert "стандартный" in text_of(response.text)
    assert await counts(ui.env) == before


@pytest.mark.parametrize("name", ["frank", "nobody"])
@pytest.mark.parametrize("suffix", ["", "/change", "/normalize"])
async def test_deleted_and_unknown_users_are_404(
    ui: Ui, world: World, name: str, suffix: str
) -> None:
    user_id = world.user_ids.get(name, 987654)
    path = f"/users/{user_id}/expiry{suffix}"
    before = await counts(ui.env)
    if suffix:
        response = await ui.post(path, {"expires_on": "2027-01-01"})
    else:
        response = await ui.get(path)
    assert response.status_code == 404
    assert await counts(ui.env) == before


async def test_the_old_inline_post_on_the_card_still_works(ui: Ui, world: World) -> None:
    """``POST /users/{id}/expiry`` belongs to the M1 card form; billing did not shadow it."""
    response = await ui.post(url(world, "alice"), {"expires_on": "2026-09-09"})
    assert response.status_code == 303
    assert (await db_user(ui.env, "alice")).expires_at == expiry_ts(
        world.today.replace(month=9, day=9)
    )


async def test_no_payment_is_created_by_any_expiry_action(ui: Ui, world: World) -> None:
    form = await open_form(ui, world, "alice")
    await change(ui, world, "alice", form, expires_on="2026-08-08")
    async with read_session(ui.env.sm) as s:
        assert len((await s.scalars(select(Payment))).all()) == len(world.payment_ids)
