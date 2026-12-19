# ruff: noqa: F811  (imported fixtures are used as parameters)
"""The channel settings block and the test buttons: secrets, rate limit, read-only config."""

from __future__ import annotations

import json
import logging
import re

import pytest

from mtpanel.crypto import SecretBox
from mtpanel.domain.notify_admin import stored_fingerprint
from mtpanel.worker.notify import BOT_TOKEN_KEY, SMTP_PASSWORD_KEY, secret_context
from tests.integration.ui_notifications.conftest import (
    ADMIN_EMAIL,
    CHAT_ID,
    FAKE_PASSWORD,
    FAKE_PASSWORD_2,
    FAKE_TOKEN,
    FAKE_TOKEN_2,
    MASTER_KEY,
    Ui,
    all_rows,
    audit_count,
    audit_rows,
    bare_ui,  # noqa: F401  (fixture)
    fast_argon2,  # noqa: F401  (autouse fixture)
    flash_texts,
    forms_of,
    main_of,
    setting_row,
    text_of,
    ui,  # noqa: F401  (fixture)
    web_env,  # noqa: F401  (fixture)
)

SECRETS = (
    FAKE_TOKEN,
    FAKE_TOKEN.split(":")[1],
    FAKE_TOKEN_2,
    FAKE_TOKEN_2.split(":")[1],
    FAKE_PASSWORD,
    FAKE_PASSWORD_2,
)


async def all_audit_text(ui: Ui) -> str:
    return json.dumps(
        [(r.summary, r.diff_json) for r in await audit_rows(ui.env)], ensure_ascii=False
    )


async def notify_audits(ui: Ui) -> list[str]:
    """Actions of the audit rows this screen writes (login rows are not its business)."""
    return [
        r.action
        for r in await audit_rows(ui.env)
        if r.action.startswith(("notify.", "notification."))
    ]


async def save(ui: Ui, **fields: str) -> object:
    data = {"bot_token": "", "smtp_password": "", "admin_contact": ""} | fields
    return await ui.post("/notifications/channels", data)


async def test_the_page_lists_config_values_read_only_and_where_to_edit(ui: Ui) -> None:
    page = (await ui.get("/notifications/channels")).text
    text = text_of(main_of(page))
    for expected in (
        str(CHAT_ID),
        "smtp.example.com:587",
        "STARTTLS",
        "mailer",
        "panel@example.com",
        "Панель",
        "support@example.com",
        ADMIN_EMAIL,
        "/etc/mtpanel/mtpanel.toml",
        "перезапускают воркер",
    ):
        assert expected in text
    assert 'name="chat_id"' not in page
    assert 'name="smtp_host"' not in page
    assert forms_of(page) == [
        "/notifications/channels",
        "/notifications/channels/admins",
        "/notifications/channels/test/telegram",
        "/notifications/channels/test/email",
    ]


async def test_unset_secrets_say_so(ui: Ui) -> None:
    text = text_of(main_of((await ui.get("/notifications/channels")).text))
    assert text.count("не задан") >= 2
    assert "отпечаток" not in text


async def test_setting_the_token_and_password_seals_them_like_the_cli(ui: Ui) -> None:
    response = await save(ui, bot_token=FAKE_TOKEN, smtp_password=FAKE_PASSWORD)
    assert response.status_code == 303  # type: ignore[attr-defined]
    box = SecretBox(MASTER_KEY)
    token_row = await setting_row(ui.env, BOT_TOKEN_KEY)
    password_row = await setting_row(ui.env, SMTP_PASSWORD_KEY)
    assert token_row is not None
    assert password_row is not None
    assert token_row.value_enc is not None
    assert password_row.value_enc is not None
    assert box.open_str(token_row.value_enc, secret_context(BOT_TOKEN_KEY)) == FAKE_TOKEN
    assert box.open_str(password_row.value_enc, secret_context(SMTP_PASSWORD_KEY)) == FAKE_PASSWORD
    assert token_row.value_json is None
    assert password_row.value_json is None
    flashes = flash_texts((await ui.get("/notifications/channels")).text)
    assert any("токен Telegram-бота" in t and "пароль SMTP" in t for t in flashes)


async def test_the_page_shows_set_and_a_fingerprint_never_the_value(ui: Ui) -> None:
    await save(ui, bot_token=FAKE_TOKEN, smtp_password=FAKE_PASSWORD)
    page = (await ui.get("/notifications/channels")).text
    token_row = await setting_row(ui.env, BOT_TOKEN_KEY)
    assert token_row is not None
    fp = stored_fingerprint(token_row.value_enc)
    assert fp is not None
    text = text_of(main_of(page))
    assert "задан" in text
    assert fp in text
    assert "не задан" not in text
    for secret in SECRETS:
        assert secret not in page


async def test_secret_inputs_are_password_fields_without_a_value(ui: Ui) -> None:
    await save(ui, bot_token=FAKE_TOKEN, smtp_password=FAKE_PASSWORD)
    for page in (
        (await ui.get("/notifications/channels")).text,
        (await save(ui, bot_token="bad")).text,  # type: ignore[attr-defined]
    ):
        for name in ("bot_token", "smtp_password"):
            (tag,) = re.findall(rf'<input[^>]*name="{name}"[^>]*>', page)
            assert 'type="password"' in tag
            assert "value=" not in tag
            assert 'autocomplete="new-password"' in tag


async def test_empty_submit_keeps_the_stored_secrets_byte_for_byte(ui: Ui) -> None:
    await save(ui, bot_token=FAKE_TOKEN, smtp_password=FAKE_PASSWORD)
    before = (
        await setting_row(ui.env, BOT_TOKEN_KEY),
        await setting_row(ui.env, SMTP_PASSWORD_KEY),
    )
    count = await audit_count(ui.env)
    response = await save(ui, admin_contact="")
    assert response.status_code == 303  # type: ignore[attr-defined]
    after = (await setting_row(ui.env, BOT_TOKEN_KEY), await setting_row(ui.env, SMTP_PASSWORD_KEY))
    assert [r.value_enc for r in before if r] == [r.value_enc for r in after if r]
    assert await audit_count(ui.env) == count
    assert any(
        "Ничего не изменилось" in t
        for t in flash_texts((await ui.get("/notifications/channels")).text)
    )


async def test_replacing_a_secret_changes_the_blob_and_the_fingerprint(ui: Ui) -> None:
    await save(ui, bot_token=FAKE_TOKEN)
    first = await setting_row(ui.env, BOT_TOKEN_KEY)
    await save(ui, bot_token=FAKE_TOKEN_2)
    second = await setting_row(ui.env, BOT_TOKEN_KEY)
    assert first is not None
    assert second is not None
    box = SecretBox(MASTER_KEY)
    assert second.value_enc is not None
    assert box.open_str(second.value_enc, secret_context(BOT_TOKEN_KEY)) == FAKE_TOKEN_2
    assert stored_fingerprint(first.value_enc) != stored_fingerprint(second.value_enc)


async def test_a_pasted_token_with_a_trailing_newline_is_accepted(ui: Ui) -> None:
    response = await save(ui, bot_token=f"  {FAKE_TOKEN}\n")
    assert response.status_code == 303  # type: ignore[attr-defined]
    row = await setting_row(ui.env, BOT_TOKEN_KEY)
    assert row is not None
    assert row.value_enc is not None
    assert (
        SecretBox(MASTER_KEY).open_str(row.value_enc, secret_context(BOT_TOKEN_KEY)) == FAKE_TOKEN
    )


@pytest.mark.parametrize(
    ("fields", "field"),
    [
        ({"bot_token": "123:short"}, "bot_token"),
        ({"bot_token": "no-colon-here-" + "x" * 30}, "bot_token"),
        ({"smtp_password": " leading-space-pw"}, "smtp_password"),
        ({"smtp_password": "x" * 257}, "smtp_password"),
        ({"admin_contact": "c" * 201}, "admin_contact"),
    ],
)
async def test_invalid_input_is_422_and_nothing_is_stored_or_echoed(
    ui: Ui, fields: dict[str, str], field: str
) -> None:
    response = await save(ui, **fields)
    assert response.status_code == 422  # type: ignore[attr-defined]
    page = response.text  # type: ignore[attr-defined]
    assert "is-invalid" in page
    assert f'id="f-{field}"' in page
    assert "Настройки не сохранены" in text_of(page)
    for value in fields.values():
        if field != "admin_contact":  # the contact is not a secret and is shown back
            assert value not in page
    assert await setting_row(ui.env, BOT_TOKEN_KEY) is None
    assert await setting_row(ui.env, SMTP_PASSWORD_KEY) is None
    assert await notify_audits(ui) == []


async def test_a_bad_token_next_to_a_good_password_stores_neither(ui: Ui) -> None:
    response = await save(ui, bot_token="nonsense", smtp_password=FAKE_PASSWORD)
    assert response.status_code == 422  # type: ignore[attr-defined]
    assert FAKE_PASSWORD not in response.text  # type: ignore[attr-defined]
    assert await setting_row(ui.env, SMTP_PASSWORD_KEY) is None


async def test_secrets_never_reach_the_html_the_log_or_the_audit(
    ui: Ui, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    pages = []
    for fields in (
        {"bot_token": FAKE_TOKEN, "smtp_password": FAKE_PASSWORD},
        {"bot_token": FAKE_TOKEN_2},
        {"smtp_password": FAKE_PASSWORD_2, "bot_token": "bad-" + FAKE_TOKEN},
        {"smtp_password": FAKE_PASSWORD_2 + " "},
    ):
        response = await save(ui, **fields)
        pages.append(response.text)  # type: ignore[attr-defined]
    pages.append((await ui.get("/notifications/channels")).text)
    pages.append((await ui.get("/notifications")).text)
    pages.append((await ui.get("/audit")).text)
    haystack = "\n".join(pages) + caplog.text + await all_audit_text(ui)
    for secret in SECRETS:
        assert secret not in haystack
    assert "bad-" + FAKE_TOKEN not in haystack


async def test_without_a_master_key_a_secret_cannot_be_saved(ui: Ui, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    from mtpanel.crypto import CryptoError
    from mtpanel.web.routes import notifications as route

    ui.env.app.state.secret_box = None

    def broken() -> bytes:
        raise CryptoError("master key file is missing")

    monkeypatch.setattr(route, "load_master_key", broken)
    response = await save(ui, bot_token=FAKE_TOKEN)
    assert response.status_code == 422  # type: ignore[attr-defined]
    assert "Мастер-ключ" in text_of(response.text)  # type: ignore[attr-defined]
    assert FAKE_TOKEN not in response.text  # type: ignore[attr-defined]
    assert await setting_row(ui.env, BOT_TOKEN_KEY) is None
    ok = await save(ui, admin_contact="@admin")  # a contact needs no key
    assert ok.status_code == 303  # type: ignore[attr-defined]


async def test_the_admin_contact_is_stored_through_the_settings_key(ui: Ui) -> None:
    response = await save(ui, admin_contact="  @boss   по будням ")
    assert response.status_code == 303  # type: ignore[attr-defined]
    row = await setting_row(ui.env, "notify.admin_contact")
    assert row is not None
    assert json.loads(row.value_json or "null") == "@boss по будням"
    page = (await ui.get("/notifications/channels")).text
    assert 'value="@boss по будням"' in page
    (audit,) = await audit_rows(ui.env, "notify.admin_contact_set")
    assert audit.actor.startswith("admin:")


async def test_the_contact_is_shown_back_after_a_validation_error(ui: Ui) -> None:
    response = await save(ui, admin_contact="@keepme", bot_token="bad")
    assert response.status_code == 422  # type: ignore[attr-defined]
    assert 'value="@keepme"' in response.text  # type: ignore[attr-defined]


async def test_the_contact_is_escaped(ui: Ui) -> None:
    await save(ui, admin_contact='"><script>alert(1)</script>')
    page = (await ui.get("/notifications/channels")).text
    assert "<script>alert(1)" not in page
    assert "&lt;script&gt;alert(1)" in page


async def test_saving_without_csrf_is_403(ui: Ui) -> None:
    response = await ui.post(
        "/notifications/channels",
        {"bot_token": FAKE_TOKEN, "smtp_password": "", "admin_contact": ""},
        csrf=False,
    )
    assert response.status_code == 403
    assert await setting_row(ui.env, BOT_TOKEN_KEY) is None


# --- the test buttons --------------------------------------------------------------------------


async def test_test_buttons_need_csrf(ui: Ui) -> None:
    await save(ui, bot_token=FAKE_TOKEN)
    for kind in ("telegram", "email"):
        response = await ui.post(f"/notifications/channels/test/{kind}", csrf=False)
        assert response.status_code == 403
    assert [r for r in await all_rows(ui.env) if r.template_key == "admin.test"] == []


async def test_an_unknown_test_kind_is_404(ui: Ui) -> None:
    for kind in ("sms", "TELEGRAM", "tg_admin", ""):
        response = await ui.post(f"/notifications/channels/test/{kind}")
        assert response.status_code in (404, 405)


async def test_the_telegram_test_is_queued_and_the_result_shows_on_the_next_load(ui: Ui) -> None:
    await save(ui, bot_token=FAKE_TOKEN)
    response = await ui.post("/notifications/channels/test/telegram")
    assert response.status_code == 303
    assert response.headers["location"] == "/notifications/channels#tests"
    (row,) = [r for r in await all_rows(ui.env) if r.template_key == "admin.test"]
    assert (row.channel, row.recipient, row.status) == ("tg_admin", str(CHAT_ID), "pending")
    page = (await ui.get("/notifications/channels")).text
    assert any("поставлено в очередь" in t for t in flash_texts(page))
    assert f'href="/notifications/{row.id}"' in page
    assert "Ожидает" in text_of(main_of(page))
    # the worker reports a failure: the next load shows it
    from sqlalchemy import update

    from mtpanel.db.engine import write_tx
    from mtpanel.db.models import Notification

    async with write_tx(ui.env.sm) as s:
        await s.execute(
            update(Notification)
            .where(Notification.id == row.id)
            .values(status="failed", attempts=1, last_error=f"Telegram: 401 {FAKE_TOKEN}")
        )
    page = (await ui.get("/notifications/channels")).text
    assert "Не доставлено" in text_of(main_of(page))
    assert FAKE_TOKEN not in page
    assert len(await audit_rows(ui.env, "notification.test_send")) == 1


async def test_the_email_test_is_queued_for_the_admin_address(ui: Ui) -> None:
    response = await ui.post("/notifications/channels/test/email")
    assert response.status_code == 303
    (row,) = [r for r in await all_rows(ui.env) if r.template_key == "admin.test"]
    assert (row.channel, row.recipient) == ("email_admin", ADMIN_EMAIL)


async def test_test_without_a_token_is_a_red_flash(ui: Ui) -> None:
    await ui.post("/notifications/channels/test/telegram")  # chat set, token not
    flashes = flash_texts((await ui.get("/notifications/channels")).text)
    assert any("Токен Telegram-бота не задан" in t for t in flashes)
    assert [r for r in await all_rows(ui.env) if r.template_key == "admin.test"] == []
    assert await notify_audits(ui) == []


async def test_test_without_configuration_is_a_red_flash(bare_ui: Ui) -> None:
    await bare_ui.post("/notifications/channels/test/telegram")
    await bare_ui.post("/notifications/channels/test/email")
    texts = flash_texts((await bare_ui.get("/notifications/channels")).text)
    assert any("admin_chat_id" in t for t in texts)
    assert any("[smtp]" in t for t in texts)
    assert [r for r in await all_rows(bare_ui.env) if r.template_key == "admin.test"] == []


async def test_rate_limit_one_per_thirty_seconds_per_channel(ui: Ui) -> None:
    await save(ui, bot_token=FAKE_TOKEN)
    ui.env.clock.advance(45)  # 45 s into a minute: +15 s crosses into the next one
    await ui.post("/notifications/channels/test/telegram")

    async def tests() -> int:
        return len([r for r in await all_rows(ui.env) if r.template_key == "admin.test"])

    assert await tests() == 1
    ui.env.clock.advance(29)
    await ui.post("/notifications/channels/test/telegram")
    assert await tests() == 1  # 29 s: refused
    flashes = flash_texts((await ui.get("/notifications/channels")).text)
    assert any("раз в 30 секунд" in t and "ещё 1 с" in t for t in flashes)
    ui.env.clock.advance(1)
    await ui.post("/notifications/channels/test/telegram")
    assert await tests() == 2  # exactly 30 s: allowed
    ui.env.clock.advance(5)
    await ui.post("/notifications/channels/test/telegram")
    assert await tests() == 2
    # the other channel was never limited by the first
    await ui.post("/notifications/channels/test/email")
    assert await tests() == 3


async def test_a_double_click_queues_one_message(ui: Ui) -> None:
    await save(ui, bot_token=FAKE_TOKEN)
    await ui.post("/notifications/channels/test/telegram")
    await ui.post("/notifications/channels/test/telegram")
    assert len([r for r in await all_rows(ui.env) if r.template_key == "admin.test"]) == 1


async def test_the_test_message_is_visible_in_the_journal_with_its_label(ui: Ui) -> None:
    await ui.post("/notifications/channels/test/email")
    page = (await ui.get("/notifications?template=admin.test")).text
    assert "Проверка связи" in text_of(main_of(page))
    assert ADMIN_EMAIL not in page  # masked there too


# --- the bot link (T13) --------------------------------------------------------------------------


async def test_the_bot_link_is_shown_read_only(ui: Ui) -> None:
    from mtpanel.db.engine import write_tx
    from mtpanel.domain import bot_identity

    page = (await ui.get("/notifications/channels")).text
    assert "пока не известна" in text_of(main_of(page))
    assert "https://t.me/" not in main_of(page)
    async with write_tx(ui.env.sm) as session:
        await bot_identity.store_bot_username(session, "panel_bot", now=1)
    page = (await ui.get("/notifications/channels")).text
    text = text_of(main_of(page))
    assert "https://t.me/panel_bot" in text
    assert "пока не известна" not in text
    # read-only: no field can change it, and saving the form leaves it alone
    assert 'name="bot_link"' not in page
    assert 'name="bot_username"' not in page
    row = await setting_row(ui.env, bot_identity.BOT_USERNAME_KEY)
    assert row is not None
    assert json.loads(row.value_json or "null") == "panel_bot"
