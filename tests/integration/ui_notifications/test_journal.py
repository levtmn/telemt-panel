# ruff: noqa: F811  (imported fixtures are used as parameters)
"""The journal page: filters (including bad values), pagination, masking, links, the summary."""

from __future__ import annotations

import re

import pytest

from tests.integration.ui_notifications.conftest import (
    ADMIN_EMAIL,
    CHAT_ID,
    EMAIL,
    EMAIL_USER,
    TG_USER,
    Ui,
    add_many,
    add_notification,
    add_user,
    bare_ui,  # noqa: F401  (fixture)
    fast_argon2,  # noqa: F401  (autouse fixture)
    forms_of,
    main_of,
    row_ids,
    text_of,
    ui,  # noqa: F401  (fixture)
    web_env,  # noqa: F401  (fixture)
)

XSS = '"><script>alert(1)</script>'


async def test_the_screen_is_in_the_menu_after_the_reconcile_screen(ui: Ui) -> None:
    page = (await ui.get("/notifications")).text
    nav = page[page.index('id="sidebar"') : page.index("app-sidebar-footer")]
    links = re.findall(r'<a class="nav-link( active)?" href="([^"]+)"[^>]*>(.*?)</a>', nav, re.S)
    labels = [(href, " ".join(label.split())) for _, href, label in links]
    hrefs = [href for href, _ in labels]
    assert ("/notifications", "Уведомления") in labels
    assert hrefs.index("/reconcile") < hrefs.index("/notifications") < hrefs.index("/plans")
    active = [href for flag, href, _ in links if flag]
    assert active == ["/notifications"]


async def test_an_empty_journal_says_so(ui: Ui) -> None:
    response = await ui.get("/notifications")
    assert response.status_code == 200
    assert "Журнал пока пуст" in text_of(response.text)
    assert row_ids(response.text) == []


async def test_rows_are_listed_newest_first_with_all_columns(ui: Ui) -> None:
    now = ui.env.clock.now()
    old = await add_notification(ui.env, created_at=now - 7200, status="sent", sent_at=now - 7200)
    new = await add_notification(
        ui.env,
        created_at=now - 60,
        status="failed",
        attempts=6,
        last_error="Telegram 502 Bad Gateway",
        template_key="admin.digest",
        dedup_key="digest:1",
    )
    page = (await ui.get("/notifications")).text
    assert row_ids(page) == [new, old]
    body = text_of(main_of(page))
    for expected in (
        "Ежедневная сводка",
        "Оповещение: сработало",
        "Telegram, администратору",
        str(CHAT_ID),
        "Не доставлено",
        "Telegram 502 Bad Gateway",
        "Отправлено",
        "2 часа назад",
        "1 минуту назад",
    ):
        assert expected in body


async def test_email_is_masked_and_chat_id_is_not(ui: Ui) -> None:
    await add_notification(
        ui.env, channel=EMAIL, recipient=ADMIN_EMAIL, status="sent", dedup_key="e1"
    )
    await add_notification(
        ui.env, channel=EMAIL_USER, recipient="alice.private@secret-corp.example", dedup_key="e2"
    )
    page = (await ui.get("/notifications")).text
    assert "b***@e***.com" in page
    assert "a***@s***.example" in page
    assert ADMIN_EMAIL not in page
    assert "alice.private" not in page
    assert "secret-corp" not in page
    await add_notification(ui.env, channel=TG_USER, recipient="55512345", dedup_key="t1")
    assert "55512345" in (await ui.get("/notifications")).text


async def test_a_user_with_an_account_gets_a_link(ui: Ui) -> None:
    user_id = await add_user(ui.env, "alice", "Алиса Иванова")
    await add_notification(
        ui.env, channel=EMAIL_USER, recipient="a@example.com", user_id=user_id, dedup_key="u1"
    )
    ghost = await add_notification(
        ui.env, channel=EMAIL_USER, recipient="g@example.com", user_id=424242, dedup_key="u2"
    )
    page = (await ui.get("/notifications")).text
    assert f'href="/users/{user_id}"' in page
    assert "Алиса Иванова" in page
    assert "/users/424242" not in page
    assert ghost in row_ids(page)


async def test_error_text_is_redacted_and_escaped(ui: Ui) -> None:
    leaked = "ee" + "0123456789abcdef" * 2
    await add_notification(
        ui.env,
        status="failed",
        last_error=f"{XSS} {leaked} 123456789:AAFakeFakeFakeFakeFakeFakeFakeFake_123",
    )
    page = (await ui.get("/notifications")).text
    assert "<script>alert(1)" not in page
    assert "&lt;script&gt;alert(1)" in page
    assert leaked not in page
    assert "AAFakeFakeFake" not in page


@pytest.mark.parametrize(
    ("query", "expected_count"),
    [
        ("status=failed", 2),
        ("status=sent", 1),
        ("status=pending", 1),
        ("kind=admin", 3),
        ("kind=user", 2),
        ("channel=email_user", 1),
        ("channel=tg_user", 1),
        ("template=user.reminder", 2),
        ("status=failed&kind=user", 1),
        ("status=failed&kind=admin&channel=tg_admin", 1),
        ("status=unknown", 1),
        ("", 5),
    ],
)
async def test_filters_select_the_right_rows(ui: Ui, query: str, expected_count: int) -> None:
    await add_notification(ui.env, status="failed", dedup_key="a")
    await add_notification(
        ui.env, status="sent", channel=EMAIL, recipient=ADMIN_EMAIL, dedup_key="b"
    )
    await add_notification(ui.env, status="pending", dedup_key="c")
    await add_notification(
        ui.env,
        status="failed",
        channel=EMAIL_USER,
        recipient="u@x.org",
        template_key="user.reminder",
        dedup_key="d",
    )
    await add_notification(
        ui.env,
        status="unknown",
        channel=TG_USER,
        recipient="42",
        template_key="user.reminder",
        dedup_key="e",
    )
    response = await ui.get(f"/notifications?{query}")
    assert response.status_code == 200
    assert len(row_ids(response.text)) == expected_count


@pytest.mark.parametrize(
    ("query", "field"),
    [
        ("status=bogus", "status"),
        ("status=PENDING", "status"),
        ("kind=robot", "kind"),
        ("channel=sms", "channel"),
        ("template=no.such_template", "template"),
        ("template=../../etc/passwd", "template"),
        (f"template={XSS}", "template"),
        ("status=sent%00", "status"),
    ],
)
async def test_a_bad_filter_is_422_and_shows_no_rows(ui: Ui, query: str, field: str) -> None:
    await add_notification(ui.env, status="sent", dedup_key="x")
    response = await ui.get(f"/notifications?{query}")
    assert response.status_code == 422
    assert row_ids(response.text) == []
    assert "Фильтры заданы неверно" in text_of(response.text)
    assert "is-invalid" in response.text
    assert "<script>alert(1)" not in response.text


async def test_a_filter_that_matches_nothing_says_so_and_offers_reset(ui: Ui) -> None:
    await add_notification(ui.env, status="sent")
    response = await ui.get("/notifications?status=failed")
    assert response.status_code == 200
    assert "По этим фильтрам уведомлений нет" in text_of(response.text)
    assert 'href="/notifications"' in response.text


async def test_every_known_template_is_accepted_even_without_rows(ui: Ui) -> None:
    for key in ("admin.test", "admin.digest", "user.reminder", "user.renewed", "admin.alert_fired"):
        assert (await ui.get(f"/notifications?template={key}")).status_code == 200


async def test_a_custom_template_key_in_the_journal_becomes_a_valid_filter(ui: Ui) -> None:
    await add_notification(ui.env, template_key="x.custom_kind", dedup_key="cx")
    response = await ui.get("/notifications?template=x.custom_kind")
    assert response.status_code == 200
    assert len(row_ids(response.text)) == 1


async def test_pagination_page_size_and_clamping(ui: Ui) -> None:
    ids = await add_many(ui.env, 51)
    first = await ui.get("/notifications")
    assert row_ids(first.text) == ids[:50]
    assert "Всего: 51" in text_of(first.text)
    assert 'aria-label="Страницы"' in first.text
    second = await ui.get("/notifications?page=2")
    assert row_ids(second.text) == ids[50:]
    for odd in (
        "page=3",
        "page=999999",
        "page=0",
        "page=-4",
        "page=abc",
        "page=1e3",
        "page=9" * 20,
    ):
        response = await ui.get(f"/notifications?{odd}")
        assert response.status_code == 200
        expected = ids[50:] if odd in ("page=3", "page=999999") else ids[:50]
        assert row_ids(response.text) == expected


async def test_exactly_fifty_rows_is_one_page(ui: Ui) -> None:
    await add_many(ui.env, 50)
    page = (await ui.get("/notifications")).text
    assert len(row_ids(page)) == 50
    assert 'aria-label="Страницы"' not in page


# --- the summary strip -------------------------------------------------------------------------


async def test_summary_counts_and_oldest_pending_and_last_sent(ui: Ui) -> None:
    now = ui.env.clock.now()
    await add_notification(ui.env, status="failed", dedup_key="s1")
    await add_notification(ui.env, status="failed", dedup_key="s2")
    await add_notification(ui.env, status="pending", not_before=now - 7200, dedup_key="s3")
    await add_notification(ui.env, status="sent", sent_at=now - 120, dedup_key="s4")
    await add_notification(ui.env, status="sent", created_at=now - 90_000, dedup_key="s5")
    fragment = await ui.get("/notifications/summary")
    assert fragment.status_code == 200
    text = text_of(fragment.text)
    assert "2 Не доставлено" in text
    assert "1 Ожидает" in text
    assert "1 Отправлено" in text  # the old one is outside the 24 hours
    assert "Самое старое ожидающее: 2 часа" in text
    assert "Telegram, администратору, последняя отправка:" in text
    assert "ещё не было" in text  # the other channels


async def test_the_fragment_is_a_bare_get_that_keeps_flashes(ui: Ui) -> None:
    n = await add_notification(ui.env, status="failed")
    await ui.post(f"/notifications/{n}/retry", {"seen": "failed"})
    fragment = await ui.get("/notifications/summary")
    assert "<html" not in fragment.text
    assert 'id="ntf-summary"' in fragment.text
    assert 'hx-get="/notifications/summary"' in fragment.text
    page = await ui.get("/notifications")  # the flash is still there for the next real page
    assert "поставлено в очередь" in text_of(page.text)


async def test_the_strip_warns_about_a_dead_worker_and_a_telegram_outage(ui: Ui) -> None:
    now = ui.env.clock.now()
    page = (await ui.get("/notifications")).text
    assert 'id="worker-banner"' in page  # no heartbeat in the test database
    assert 'id="telegram-outage"' not in page
    await add_notification(
        ui.env, status="pending", attempts=1, not_before=now - 601, dedup_key="o1"
    )
    page = (await ui.get("/notifications")).text
    assert 'id="telegram-outage"' in page


async def test_the_polled_fragment_requires_a_session(web_env) -> None:  # type: ignore[no-untyped-def]
    async with web_env.client() as anonymous:
        response = await anonymous.get("/notifications/summary", headers={"HX-Request": "true"})
    assert response.status_code in (302, 303, 401)
    assert "ntf-summary" not in response.text


async def test_the_row_forms_post_to_the_expected_urls(ui: Ui) -> None:
    failed = await add_notification(ui.env, status="failed", dedup_key="f1")
    pending = await add_notification(ui.env, status="pending", dedup_key="f2")
    page = (await ui.get("/notifications")).text
    assert f"/notifications/{failed}/retry" in forms_of(page)
    assert f"/notifications/{pending}/cancel" in forms_of(page)
    assert not [f for f in forms_of(page) if f.endswith("/checked")]


async def test_filter_options_are_exactly_the_documented_sets(ui: Ui) -> None:
    page = (await ui.get("/notifications")).text

    def options(name: str) -> list[str]:
        select = re.search(rf'<select[^>]*name="{name}".*?</select>', page, re.S)
        assert select is not None
        return re.findall(r'<option value="([^"]*)"', select.group(0))

    assert options("status") == [
        "",
        "pending",
        "sending",
        "sent",
        "failed",
        "cancelled",
        "suppressed",
        "unknown",
    ]
    assert options("kind") == ["", "admin", "user"]
    assert options("channel") == ["", "tg_admin", "email_admin", "email_user", "tg_user"]
    assert "admin.test" in options("template")
