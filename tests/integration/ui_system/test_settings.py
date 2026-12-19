# ruff: noqa: F811  (imported fixtures are used as parameters)
"""The Settings screen: read-only configuration and "log out everywhere"."""

from __future__ import annotations

import re
from collections.abc import Callable
from typing import Any

import pytest
from sqlalchemy import select

from mtpanel.db.engine import read_session, write_tx
from mtpanel.db.models import AdminSession, AuditLog, Setting
from mtpanel.domain import restore
from mtpanel.web.routes.settings import duration_ru
from tests.integration.ui_system.conftest import (
    XSS,
    Ui,
    assert_escaped,
    audit_count,
    fast_argon2,  # noqa: F401  (autouse fixture)
    form_action_paths,
    main_of,
    text_of,
    ui,  # noqa: F401  (fixture)
    web_env,  # noqa: F401  (fixture)
)
from tests.unit.test_web_harness import (
    ADMIN_PASSWORD,
    ALLOWED_IP,
    SESSION_COOKIE,
    login,
    make_dev_settings,
    make_settings,
    set_cookies,
)

AGE_KEYS = [
    "age1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq",
    "age1zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz",
]
SENTINELS = (
    "smtp.sentinel-host.example",
    "mailer-sentinel-user",
    "noreply@sentinel.example",
    "987654321",
    "555000111",
    "/var/lib/mtpanel-sentinel",
    *AGE_KEYS,
)


def sentinel_settings(**extra: Any) -> Any:
    return make_settings(
        smtp={
            "host": "smtp.sentinel-host.example",
            "user": "mailer-sentinel-user",
            "from_addr": "noreply@sentinel.example",
            "admin_to": ["admin@sentinel.example"],
        },
        telegram={"admin_user_ids": [987654321], "admin_chat_id": 555000111},
        paths={"state_dir": "/var/lib/mtpanel-sentinel"},
        backup={"age_recipients": AGE_KEYS, "gcs_bucket": "sentinel-bucket", **extra},
    )


def card(page: str, heading_id: str) -> str:
    match = re.search(
        rf'<section[^>]*aria-labelledby="{heading_id}".*?</section>', page, flags=re.DOTALL
    )
    assert match is not None, heading_id
    return match.group(0)


# --- the page --------------------------------------------------------------------------------


async def test_the_settings_page_has_every_section(ui: Ui) -> None:
    response = await ui.get("/settings")
    assert response.status_code == 200
    page = response.text
    assert "<title>Настройки · Панель MTProto</title>" in page
    for heading in (
        "Окружение",
        "Доступ",
        "Сессии и вход",
        "Резервные копии",
        "Безопасный режим",
        "Администратор",
        "Уведомления",
    ):
        assert f">{heading}</h2>" in page
    assert "/etc/mtpanel/mtpanel.toml" in text_of(main_of(page))


async def test_environment_and_address(ui: Ui) -> None:
    text = text_of(card((await ui.get("/settings")).text, "h-env"))
    assert "Боевая" in text
    assert "prod" in text
    assert "https://panel.example.com" in text
    assert "защищённые (только https)" in text


async def test_a_development_environment_is_labelled(ui_for: Callable[..., Any]) -> None:
    async with ui_for(make_dev_settings()) as dev:
        text = text_of(card((await dev.get("/settings")).text, "h-env"))
    assert "Разработка" in text
    assert "http://panel.test" in text
    assert "обычные (http, только для разработки)" in text


async def test_the_allowlist_is_shown_with_the_note_and_is_not_editable(ui: Ui) -> None:
    page = (await ui.get("/settings")).text
    body = card(page, "h-access")
    text = text_of(body)
    assert "203.0.113.0/24" in text
    assert f"Ваш адрес сейчас {ALLOWED_IP}" in text
    assert "/etc/mtpanel/mtpanel.toml" in text
    assert "mtpanel admin set-egress" in text
    assert "Из веб-интерфейса список изменить нельзя" in text
    assert "<form" not in body
    assert "<input" not in body
    assert "<textarea" not in body


async def test_several_networks_are_listed(ui_for: Callable[..., Any]) -> None:
    settings = make_settings(access={"allowed_admin_ips": ["203.0.113.0/24", "192.0.2.7"]})
    async with ui_for(settings) as ui:
        text = text_of(card((await ui.get("/settings")).text, "h-access"))
    assert "203.0.113.0/24" in text
    assert "192.0.2.7/32" in text


async def test_the_session_policy_numbers(ui: Ui) -> None:
    text = text_of(card((await ui.get("/settings")).text, "h-sessions"))
    assert "Автовыход при бездействии 8 часов" in text
    assert "Предельная длительность сессии 72 часа" in text
    assert "Минимальная длина пароля 12 символов" in text
    assert "5 неудачных входов за 15 минут, блокировка на 15 минут" in text
    assert "20 неудачных входов за 1 час, блокировка на 1 час" in text
    assert "30 в минуту с одного адреса" in text


async def test_custom_session_policy_numbers(ui_for: Callable[..., Any]) -> None:
    settings = make_settings(
        sessions={
            "idle_timeout_s": 2 * 3600,
            "absolute_timeout_s": 25 * 3600,
            "min_password_len": 21,
            "ip_fail_limit": 3,
            "ip_fail_window_s": 90,
            "ip_block_s": 45,
        }
    )
    async with ui_for(settings) as ui:
        text = text_of(card((await ui.get("/settings")).text, "h-sessions"))
    assert "Автовыход при бездействии 2 часа" in text
    assert "Предельная длительность сессии 25 часов" in text
    assert "Минимальная длина пароля 21 символов" in text
    assert "3 неудачных входов за 90 секунд, блокировка на 45 секунд" in text


@pytest.mark.parametrize(
    ("seconds", "expected"),
    [
        (1, "1 секунда"),
        (2, "2 секунды"),
        (5, "5 секунд"),
        (21, "21 секунда"),
        (60, "1 минута"),
        (120, "2 минуты"),
        (900, "15 минут"),
        (3600, "1 час"),
        (7200, "2 часа"),
        (5 * 3600, "5 часов"),
        (72 * 3600, "72 часа"),
        (90 * 60, "90 минут"),
        (3601, "3601 секунда"),
    ],
)
def test_duration_ru(seconds: int, expected: str) -> None:
    assert duration_ru(seconds) == expected


async def test_backup_settings_show_counts_and_the_bucket_name_only(
    ui_for: Callable[..., Any],
) -> None:
    async with ui_for(sentinel_settings()) as ui:
        page = (await ui.get("/settings")).text
    body = card(page, "h-backups")
    text = text_of(body)
    assert "Получателей шифрования (age) 2" in text
    assert "Ежедневные копии хранятся 14 дней" in text
    assert "Почасовые копии последние 48" in text
    assert "sentinel-bucket" in text
    for key in AGE_KEYS:
        assert key not in page
    assert 'href="/backups"' in body


async def test_backups_without_recipients_or_bucket_say_so(ui: Ui) -> None:
    text = text_of(card((await ui.get("/settings")).text, "h-backups"))
    assert "Получателей шифрования (age) 0 не задано" in text
    assert "Хранилище GCS (bucket) не задано" in text
    assert "незашифрованными они не пишутся" in text


async def test_custom_backup_numbers(ui_for: Callable[..., Any]) -> None:
    async with ui_for(make_settings(backup={"keep_local_days": 1, "hourly_keep": 5})) as ui:
        text = text_of(card((await ui.get("/settings")).text, "h-backups"))
    assert "Ежедневные копии хранятся 1 день" in text
    assert "Почасовые копии последние 5" in text


# --- no secrets --------------------------------------------------------------------------------


async def test_no_secret_or_notification_setting_is_shown(ui_for: Callable[..., Any]) -> None:
    async with ui_for(sentinel_settings()) as ui:
        page = (await ui.get("/settings")).text
    for sentinel in SENTINELS:
        assert sentinel not in page, sentinel
    assert "master.key" not in page
    assert "password_hash" not in page
    assert "argon2" not in page


async def test_the_notification_card_links_the_existing_notification_screens(ui: Ui) -> None:
    body = card((await ui.get("/settings")).text, "h-notify")
    assert "этапе центра уведомлений" not in text_of(body)
    assert 'href="/notifications/channels"' in body
    assert 'href="/notifications"' in body
    assert "<input" not in body


async def test_the_page_offers_nothing_to_edit(ui: Ui) -> None:
    page = (await ui.get("/settings")).text
    main = main_of(page)
    assert form_action_paths(main) == ["/settings/logout-all"]
    visible = [
        (tag, attrs)
        for tag, attrs in re.findall(r"<(input|select|textarea)\b([^>]*)>", main)
        if 'type="hidden"' not in attrs
    ]
    assert [attrs for _tag, attrs in visible if 'name="confirm"' not in attrs] == []


# --- safe mode ---------------------------------------------------------------------------------


async def test_safe_mode_off(ui: Ui) -> None:
    body = card((await ui.get("/settings")).text, "h-safe")
    text = text_of(body)
    assert "Выключен" in text
    assert "mtpanel backup safe-mode leave" in text
    assert "<form" not in body


async def test_safe_mode_on_is_read_only_and_names_the_command(
    ui: Ui,
    web_env,  # type: ignore[no-untyped-def]
) -> None:
    async with write_tx(web_env.sm) as s:
        await restore.enter_safe_mode(
            s,
            actor="cli",
            source="backup:daily-20251230T210000Z.sqlite.zst.age",
            backup_taken_at=web_env.clock.now() - 86400,
            now=web_env.clock.now() - 30,
        )
    page = (await ui.get("/settings")).text
    body = card(page, "h-safe")
    text = text_of(body)
    assert "Включён" in text
    assert "backup:daily-20251230T210000Z.sqlite.zst.age" in text
    assert "31.12.2025 03:00 МСК" in text  # the backup was taken a day before the fake "now"
    assert "mtpanel backup safe-mode leave" in text
    assert "Из веб-интерфейса режим не выключается" in text
    assert "<form" not in body
    assert "<button" not in body
    assert "Включён безопасный режим после восстановления" in text_of(main_of(page))
    # nothing on the page can clear the flag
    assert not [p for p in form_action_paths(page) if "safe" in p]


async def test_the_safe_mode_flag_survives_every_get_and_failed_post(
    ui: Ui,
    web_env,  # type: ignore[no-untyped-def]
) -> None:
    async with write_tx(web_env.sm) as s:
        await restore.enter_safe_mode(
            s, actor="cli", source="x", backup_taken_at=None, now=web_env.clock.now()
        )
    await ui.get("/settings")
    await ui.post("/settings/logout-all", {})  # refused: unchecked
    for path in ("/settings/safe-mode", "/settings/safe-mode/leave", "/safe-mode"):
        assert (await ui.post(path, {"confirm_phrase": restore.CONFIRM_PHRASE})).status_code == 404
    async with read_session(web_env.sm) as s:
        assert await restore.is_safe_mode(s)
        row = (await s.execute(select(Setting).where(Setting.key == restore.SAFE_MODE_KEY))).one()
        assert row is not None


async def test_the_safe_mode_source_is_escaped(
    ui: Ui,
    web_env,  # type: ignore[no-untyped-def]
) -> None:
    async with write_tx(web_env.sm) as s:
        await restore.enter_safe_mode(
            s, actor="cli", source=XSS, backup_taken_at=None, now=web_env.clock.now()
        )
    assert_escaped((await ui.get("/settings")).text)


async def test_the_bucket_name_is_escaped(ui_for: Callable[..., Any]) -> None:
    async with ui_for(make_settings(backup={"gcs_bucket": XSS})) as ui:
        assert_escaped((await ui.get("/settings")).text)


# --- the administrator account ---------------------------------------------------------------


async def test_the_account_card(ui: Ui) -> None:
    body = card((await ui.get("/settings")).text, "h-admin")
    text = text_of(body)
    assert "Имя alice" in text
    assert f"Последний вход 01.01.2026 03:00 МСК с адреса {ALLOWED_IP}" in text
    assert "Пароль изменён 01.01.2026 03:00 МСК" in text
    assert "Активные сессии 1" in text
    assert 'href="/account/password"' in body
    assert "Выйти на всех устройствах" in text


async def test_the_session_count_follows_the_logins(ui: Ui) -> None:
    async with ui.env.client() as second:
        assert (await login(second)).status_code == 303
        assert "Активные сессии 2" in text_of(card((await ui.get("/settings")).text, "h-admin"))


async def test_the_page_reads_the_changed_password_time(ui: Ui) -> None:
    ui.env.clock.advance(3600)
    response = await ui.post(
        "/account/password",
        {
            "current_password": ADMIN_PASSWORD,
            "new_password": "a brand new passphrase!",
            "new_password2": "a brand new passphrase!",
        },
    )
    assert response.status_code == 303
    text = text_of(card((await ui.get("/settings")).text, "h-admin"))
    assert "Пароль изменён 01.01.2026 04:00 МСК" in text


# --- log out everywhere ----------------------------------------------------------------------


async def live_sessions(ui: Ui) -> list[AdminSession]:
    return [s for s in await ui.env.sessions() if s.revoked_at is None]


async def test_the_form_is_a_post_with_the_token_and_a_checkbox(ui: Ui) -> None:
    form = re.search(
        r'<form method="post" action="/settings/logout-all".*?</form>',
        (await ui.get("/settings")).text,
        flags=re.DOTALL,
    )
    assert form is not None
    assert f'name="csrf_token" value="{ui.csrf}"' in form.group(0)
    assert 'type="checkbox"' in form.group(0)
    assert 'name="confirm"' in form.group(0)
    assert "checked" not in form.group(0)


async def test_logout_everywhere_without_a_token_is_refused(ui: Ui) -> None:
    response = await ui.post("/settings/logout-all", {"confirm": "1"}, csrf=False)
    assert response.status_code == 403
    assert len(await live_sessions(ui)) == 1
    assert (await ui.get("/settings")).status_code == 200
    assert await ui.env.audit("auth.logout_all") == []


@pytest.mark.parametrize("token", ["", "wrong", "A" * 43, "x" * 5000])
async def test_logout_everywhere_with_a_wrong_token_is_refused(ui: Ui, token: str) -> None:
    response = await ui.client.post(
        "/settings/logout-all", data={"confirm": "1", "csrf_token": token}
    )
    assert response.status_code == 403
    assert len(await live_sessions(ui)) == 1


async def test_a_cross_site_post_is_refused(ui: Ui) -> None:
    response = await ui.client.post(
        "/settings/logout-all",
        data={"confirm": "1", "csrf_token": ui.csrf},
        headers={"Origin": "https://evil.example", "Sec-Fetch-Site": "cross-site"},
    )
    assert response.status_code == 403
    assert len(await live_sessions(ui)) == 1


@pytest.mark.parametrize("value", [None, "", "0", "no", "false", "off", "2", " "])
async def test_an_unchecked_box_ends_nothing(ui: Ui, value: str | None) -> None:
    data = {} if value is None else {"confirm": value}
    before = await audit_count(ui.env)
    response = await ui.post("/settings/logout-all", data)
    assert response.status_code == 422
    text = text_of(main_of(response.text))
    assert "Отметьте, что хотите завершить все сессии, включая текущую" in text
    assert 'class="form-check-input is-invalid"' in response.text
    assert "Настройки" in text  # the whole page is re-rendered
    assert len(await live_sessions(ui)) == 1
    assert await audit_count(ui.env) == before
    assert (await ui.get("/overview")).status_code == 200  # still logged in


async def test_an_oversized_confirm_value_is_a_clean_422(ui: Ui) -> None:
    response = await ui.post("/settings/logout-all", {"confirm": "1" * 500})
    assert response.status_code == 422
    assert len(await live_sessions(ui)) == 1


@pytest.mark.parametrize("value", ["1", "on", "true", "yes", "ON", "True"])
async def test_confirmed_logout_everywhere_revokes_every_session(ui: Ui, value: str) -> None:
    async with ui.env.client() as other:
        assert (await login(other)).status_code == 303
        assert len(await live_sessions(ui)) == 2

        response = await ui.post("/settings/logout-all", {"confirm": value})

        assert response.status_code == 303
        assert response.headers["location"] == "/login?msg=logged_out_all"
        cleared = set_cookies(response, SESSION_COOKIE)
        assert cleared
        assert cleared[0].value in ("", '""')
        assert await live_sessions(ui) == []
        # both browsers are logged out now
        for client in (ui.client, other):
            gone = await client.get("/overview")
            assert gone.status_code == 303
            assert gone.headers["location"].startswith("/login")


async def test_logout_everywhere_is_audited_and_the_login_page_says_so(ui: Ui) -> None:
    admin = await ui.env.admin()
    async with ui.env.client() as other:
        await login(other)
        response = await ui.post("/settings/logout-all", {"confirm": "1"})
    rows = await ui.env.audit("auth.logout_all")
    assert len(rows) == 1
    row: AuditLog = rows[0]
    assert row.actor == f"admin:{admin.id}"
    assert (row.entity_type, row.entity_id) == ("admin", admin.id)
    assert row.diff_json == '{"revoked_sessions":2}'
    assert row.ip == ALLOWED_IP
    login_page = await ui.client.get(response.headers["location"])
    assert login_page.status_code == 200
    assert "Все сессии завершены." in text_of(login_page.text)


async def test_other_administrators_keep_their_sessions(ui: Ui) -> None:
    await ui.env.add_admin("bobby")
    async with ui.env.client() as bobby:
        assert (await login(bobby, "bobby", ADMIN_PASSWORD)).status_code == 303
        assert (await ui.post("/settings/logout-all", {"confirm": "1"})).status_code == 303
        assert (await bobby.get("/settings")).status_code == 200


async def test_logout_everywhere_needs_a_session(ui: Ui) -> None:
    async with ui.env.client() as anonymous:
        response = await anonymous.post("/settings/logout-all", data={"confirm": "1"})
    assert response.status_code == 303
    assert response.headers["location"].startswith("/login")
    assert len(await live_sessions(ui)) == 1


async def test_the_logout_route_has_no_get(ui: Ui) -> None:
    assert (await ui.get("/settings/logout-all")).status_code == 405


async def test_the_settings_page_never_writes(ui: Ui) -> None:
    before = await audit_count(ui.env)
    for _ in range(3):
        await ui.get("/settings")
    assert await audit_count(ui.env) == before
