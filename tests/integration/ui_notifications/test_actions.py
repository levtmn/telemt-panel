# ruff: noqa: F811  (imported fixtures are used as parameters)
"""Retry / cancel / mark-checked through the web: CSRF, rules, flashes, audit, stale pages."""

from __future__ import annotations

import json

import pytest

from tests.integration.ui_notifications.conftest import (
    EMAIL,
    EMAIL_USER,
    TG,
    TG_USER,
    Ui,
    add_notification,
    audit_count,
    audit_rows,
    fast_argon2,  # noqa: F401  (autouse fixture)
    flash_texts,
    forms_of,
    row_of,
    text_of,
    ui,  # noqa: F401  (fixture)
    web_env,  # noqa: F401  (fixture)
)

ACTIONS = ("retry", "cancel", "checked")


@pytest.mark.parametrize("action", ACTIONS)
async def test_a_post_without_a_csrf_token_is_403_and_changes_nothing(ui: Ui, action: str) -> None:
    n = await add_notification(ui.env, status="failed")
    before = await audit_count(ui.env)
    response = await ui.post(f"/notifications/{n}/{action}", {"seen": "failed"}, csrf=False)
    assert response.status_code == 403
    assert (await row_of(ui.env, n)).status == "failed"
    assert await audit_count(ui.env) == before


@pytest.mark.parametrize("action", ACTIONS)
async def test_a_wrong_csrf_token_is_403(ui: Ui, action: str) -> None:
    n = await add_notification(ui.env, status="failed")
    response = await ui.client.post(
        f"/notifications/{n}/{action}", data={"csrf_token": "not-the-token"}
    )
    assert response.status_code == 403
    assert (await row_of(ui.env, n)).status == "failed"


@pytest.mark.parametrize("action", ACTIONS)
async def test_anonymous_post_is_refused(web_env, action: str) -> None:  # type: ignore[no-untyped-def]
    async with web_env.client() as anonymous:
        response = await anonymous.post(f"/notifications/1/{action}", data={})
    assert response.status_code in (302, 303, 401, 403)


async def test_retry_a_failed_admin_row(ui: Ui) -> None:
    n = await add_notification(ui.env, status="failed", attempts=6, last_error="Telegram 502")
    response = await ui.post(
        f"/notifications/{n}/retry", {"seen": "failed", "next": "/notifications"}
    )
    assert response.status_code == 303
    assert response.headers["location"] == f"/notifications#n-{n}"
    row = await row_of(ui.env, n)
    assert (row.status, row.attempts) == ("pending", 0)
    assert row.not_before == ui.env.clock.now()
    (audit,) = await audit_rows(ui.env, "notification.retry")
    assert audit.actor.startswith("admin:")
    assert audit.entity_id == n
    page = await ui.get(response.headers["location"].split("#")[0])
    assert f"Уведомление №{n} поставлено в очередь на повторную отправку." in flash_texts(page.text)


@pytest.mark.parametrize("channel", [TG, EMAIL])
@pytest.mark.parametrize("status", ["failed", "unknown"])
async def test_retry_is_offered_and_works_for_failed_and_unknown_admin_rows(
    ui: Ui, channel: str, status: str
) -> None:
    n = await add_notification(ui.env, channel=channel, recipient="1", status=status)
    assert f"/notifications/{n}/retry" in forms_of((await ui.get("/notifications")).text)
    assert (await ui.post(f"/notifications/{n}/retry", {"seen": status})).status_code == 303
    assert (await row_of(ui.env, n)).status == "pending"


@pytest.mark.parametrize("channel", [EMAIL_USER, TG_USER])
@pytest.mark.parametrize("status", ["failed", "unknown"])
async def test_a_user_row_can_never_go_back_to_pending(ui: Ui, channel: str, status: str) -> None:
    n = await add_notification(ui.env, channel=channel, recipient="u@example.com", status=status)
    page = (await ui.get("/notifications")).text
    assert f"/notifications/{n}/retry" not in forms_of(page)  # no button
    response = await ui.post(f"/notifications/{n}/retry", {"seen": status})  # a forged POST
    assert response.status_code == 303
    assert (await row_of(ui.env, n)).status == status
    assert await audit_rows(ui.env, "notification.retry") == []
    follow = text_of((await ui.get("/notifications")).text)
    assert "дубль" in follow or "повторяет отправку" in follow


async def test_a_failed_user_row_shows_the_reason_and_no_button(ui: Ui) -> None:
    n = await add_notification(
        ui.env, channel=EMAIL_USER, recipient="u@example.com", status="failed"
    )
    page = (await ui.get(f"/notifications/{n}")).text
    assert forms_of(page) == []
    assert "не повторяет отправку пользователям сама" in text_of(page)


async def test_mark_an_unknown_user_row_as_checked(ui: Ui) -> None:
    n = await add_notification(
        ui.env,
        channel=EMAIL_USER,
        recipient="u@example.com",
        status="unknown",
        attempts=1,
        last_error="interrupted before the result was recorded; not resent",
    )
    page = (await ui.get(f"/notifications/{n}")).text
    assert forms_of(page) == [f"/notifications/{n}/checked"]
    response = await ui.post(
        f"/notifications/{n}/checked", {"seen": "unknown", "next": f"/notifications/{n}"}
    )
    assert response.status_code == 303
    assert response.headers["location"] == f"/notifications/{n}"
    row = await row_of(ui.env, n)
    assert row.status == "unknown"
    assert (row.last_error or "").startswith("Проверено вручную")
    after = (await ui.get(f"/notifications/{n}")).text
    assert forms_of(after) == []
    assert "проверено вручную" in after
    assert "Повторной отправки не будет" in text_of(after)
    (audit,) = await audit_rows(ui.env, "notification.mark_checked")
    assert audit.entity_id == n
    again = await ui.post(f"/notifications/{n}/checked", {"seen": "unknown"})
    assert again.status_code == 303
    assert len(await audit_rows(ui.env, "notification.mark_checked")) == 1


async def test_cancel_a_pending_row(ui: Ui) -> None:
    n = await add_notification(ui.env, status="pending")
    response = await ui.post(f"/notifications/{n}/cancel", {"seen": "pending"})
    assert response.status_code == 303
    assert (await row_of(ui.env, n)).status == "cancelled"
    assert len(await audit_rows(ui.env, "notification.cancel")) == 1
    assert f"/notifications/{n}/cancel" not in forms_of((await ui.get("/notifications")).text)


@pytest.mark.parametrize("status", ["sent", "cancelled", "suppressed", "sending"])
@pytest.mark.parametrize("action", ACTIONS)
async def test_closed_and_in_flight_rows_are_untouched(ui: Ui, status: str, action: str) -> None:
    n = await add_notification(ui.env, status=status, attempts=1, last_error="keep")
    before = await audit_count(ui.env)
    response = await ui.post(f"/notifications/{n}/{action}", {})
    assert response.status_code == 303
    row = await row_of(ui.env, n)
    assert (row.status, row.attempts, row.last_error) == (status, 1, "keep")
    assert await audit_count(ui.env) == before
    assert not forms_of((await ui.get(f"/notifications/{n}")).text)


async def test_double_submit_applies_once_and_the_second_click_is_a_warning(ui: Ui) -> None:
    n = await add_notification(ui.env, status="failed")
    await ui.post(f"/notifications/{n}/retry", {"seen": "failed"})
    second = await ui.post(f"/notifications/{n}/retry", {"seen": "failed"})
    assert second.status_code == 303
    assert len(await audit_rows(ui.env, "notification.retry")) == 1
    flashes = flash_texts((await ui.get("/notifications")).text)
    assert any("изменилось" in text for text in flashes)


async def test_a_stale_page_cannot_act_on_a_row_the_sender_has_claimed(ui: Ui) -> None:
    n = await add_notification(ui.env, status="failed")
    await ui.post(f"/notifications/{n}/retry", {"seen": "failed"})
    # the sender claims it
    from sqlalchemy import update

    from mtpanel.db.engine import write_tx
    from mtpanel.db.models import Notification

    async with write_tx(ui.env.sm) as s:
        await s.execute(update(Notification).where(Notification.id == n).values(status="sending"))
    response = await ui.post(f"/notifications/{n}/cancel", {"seen": "pending"})
    assert response.status_code == 303
    assert (await row_of(ui.env, n)).status == "sending"
    assert await audit_rows(ui.env, "notification.cancel") == []
    assert any("изменилось" in t for t in flash_texts((await ui.get("/notifications")).text))


async def test_a_forged_seen_value_is_422(ui: Ui) -> None:
    n = await add_notification(ui.env, status="failed")
    response = await ui.post(f"/notifications/{n}/retry", {"seen": "exploded"})
    assert response.status_code == 422
    assert (await row_of(ui.env, n)).status == "failed"


@pytest.mark.parametrize("action", ACTIONS)
async def test_unknown_and_malformed_ids_are_404(ui: Ui, action: str) -> None:
    for bad in ("99999", "0", "abc", "-1", "1.5", "9" * 30, "%20"):
        response = await ui.post(f"/notifications/{bad}/{action}", {})
        assert response.status_code == 404, bad
    for bad in ("99999", "abc", "-1", "9" * 30):
        assert (await ui.get(f"/notifications/{bad}")).status_code == 404, bad


@pytest.mark.parametrize(
    ("target", "expected"),
    [
        ("/notifications?status=failed", "/notifications?status=failed#n-{id}"),
        ("/notifications?page=2&kind=admin", "/notifications?page=2&kind=admin#n-{id}"),
        ("/notifications/{id}", "/notifications/{id}"),
        ("https://evil.example/", "/notifications#n-{id}"),
        ("//evil.example/x", "/notifications#n-{id}"),
        ("/users", "/notifications#n-{id}"),
        ("/notifications/../users", "/notifications#n-{id}"),
        ("/notifications/abc", "/notifications#n-{id}"),
        ("javascript:alert(1)", "/notifications#n-{id}"),
        ("/notifications\\evil", "/notifications#n-{id}"),
        ("", "/notifications#n-{id}"),
    ],
)
async def test_the_return_target_is_an_allowlisted_notifications_path(
    ui: Ui, target: str, expected: str
) -> None:
    n = await add_notification(ui.env, status="failed")
    response = await ui.post(
        f"/notifications/{n}/retry", {"seen": "failed", "next": target.format(id=n)}
    )
    location = response.headers["location"]
    assert location == expected.format(id=n)


async def test_the_audit_row_has_no_recipient_and_no_message_text(ui: Ui) -> None:
    n = await add_notification(
        ui.env,
        channel=EMAIL_USER,
        recipient="private.person@example.com",
        status="unknown",
        body="Ваш секрет 00112233445566778899aabbccddeeff",
        last_error="smtp 550 for private.person@example.com",
    )
    await ui.post(f"/notifications/{n}/checked", {"seen": "unknown"})
    rows = await audit_rows(ui.env)
    dump = json.dumps([(r.summary, r.diff_json) for r in rows], ensure_ascii=False)
    assert "private.person" not in dump
    assert "00112233445566778899aabbccddeeff" not in dump


async def test_the_detail_page_shows_the_message_as_stored(ui: Ui) -> None:
    n = await add_notification(
        ui.env,
        status="failed",
        attempts=6,
        subject="Тема письма",
        body="Первая строка\nВторая строка",
        ref_expires_at=ui.env.clock.now() + 86400,
        dedup_key="rem:1:2:3",
        last_error="boom",
        claimed_at=ui.env.clock.now() - 30,
    )
    response = await ui.get(f"/notifications/{n}")
    assert response.status_code == 200
    text = text_of(response.text)
    for expected in (
        f"Уведомление №{n}",
        "Тема письма",
        "Первая строка",
        "Вторая строка",
        "rem:1:2:3",
        "6 из 6",
        "boom",
        "Последняя попытка начата",
        "Привязка к сроку",
        "Не доставлено",
    ):
        assert expected in text
    assert "Привязка к сроку нет" not in text
    assert forms_of(response.text) == [f"/notifications/{n}/retry"]
