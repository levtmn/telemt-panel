"""The "Шаблоны" screens: list, editor, save, preview, reset, security."""

from __future__ import annotations

import html
import re

import pytest
from fastapi.routing import APIRoute
from sqlalchemy import select

from mtpanel.channels.render import load_default
from mtpanel.db.engine import write_tx
from mtpanel.domain import notify_config as nc
from mtpanel.domain import outbox
from mtpanel.domain.user_notices import user_context
from tests.integration.ui_templates.conftest import (
    SECRETS,
    XSS,
    Ui,
    World,
    assert_no_active_content,
    audit_rows,
    db_template,
    flash_texts,
    input_value,
    page_text,
)
from tests.unit.test_web_harness import api_routes

EDITOR = "/templates/user.reminder/email"
GOOD = {"subject": "Срок до {{ expires_date }}", "body": "Здравствуйте, {{ name }}!"}


def textarea(page: str) -> str:
    match = re.search(r'<textarea[^>]*name="body"[^>]*>(.*?)</textarea>', page, flags=re.DOTALL)
    assert match is not None
    return html.unescape(match.group(1))


# --- list and editor --------------------------------------------------------------------------


async def test_the_list_shows_every_template_and_channel(ui: Ui) -> None:
    response = await ui.get("/templates")
    assert response.status_code == 200
    page = response.text
    hrefs = re.findall(r'href="(/templates/[^"]+)"', page)
    assert len(hrefs) == 18
    assert len(set(hrefs)) == 18
    for key, channels in nc.TEMPLATE_CHANNELS.items():
        for channel in channels:
            assert f"/templates/{key}/{channel}" in hrefs
    assert page.count("По умолчанию") == 18
    assert "Изменён</span>" not in page
    assert_no_active_content(page)


async def test_the_list_marks_an_edited_template_with_its_time(ui: Ui) -> None:
    saved = await ui.post(EDITOR, GOOD)
    assert saved.status_code == 303
    page = (await ui.get("/templates")).text
    assert page.count("Изменён</span>") == 1
    assert page.count("По умолчанию") == 17
    assert "01.01.2026" in page_text(page)


async def test_the_editor_shows_the_current_text_variables_and_default(ui: Ui) -> None:
    page = (await ui.get(EDITOR)).text
    default = load_default("user.reminder")
    assert textarea(page).rstrip() == default.body.rstrip()
    assert input_value(page, "subject") == (default.subject or "").strip()
    for name in ("expires_date", "days_left", "admin_contact"):
        assert f"<code>{name}</code>" in page
    assert 'id="default-text"' in page
    assert "Текст по умолчанию" in page
    assert "Вернуть по умолчанию" not in page  # nothing to reset yet
    assert "/templates/user.reminder/email/preview" in page
    assert_no_active_content(page)


async def test_a_telegram_editor_has_no_subject_field(ui: Ui) -> None:
    page = (await ui.get("/templates/admin.digest/telegram")).text
    assert 'name="subject"' not in page
    assert 'name="body"' in page
    mail = (await ui.get("/templates/admin.digest/email")).text
    assert 'name="subject"' in mail


@pytest.mark.parametrize(
    "url",
    [
        "/templates/nope.key/email",
        "/templates/user.reminder/telegram",
        "/templates/user.reminder/sms",
        "/templates/..%2F..%2Fetc/email",
        "/templates/user.reminder%0A/email",
        "/templates/USER.REMINDER/email",
        "/templates/user/email",
    ],
)
async def test_unknown_templates_are_a_plain_404(ui: Ui, url: str) -> None:
    assert (await ui.get(url)).status_code == 404
    assert (await ui.post(url, GOOD)).status_code == 404
    assert (await ui.post(url + "/preview", GOOD)).status_code == 404
    assert (await ui.post(url + "/reset")).status_code == 404


# --- save -------------------------------------------------------------------------------------


async def test_save_stores_audits_and_flashes(ui: Ui) -> None:
    response = await ui.post(EDITOR, {**GOOD, "body": "Строка 1\r\nСтрока {{ name }}"})
    assert response.status_code == 303
    assert response.headers["location"] == EDITOR
    page = await ui.follow(response)
    assert any("сохранён" in text for text in flash_texts(page.text))
    row = await db_template(ui.env, "user.reminder", "email")
    assert row is not None
    assert not row.is_default
    assert (row.subject, row.body) == (GOOD["subject"], "Строка 1\nСтрока {{ name }}")
    assert 'id="template-form"' in page.text
    assert "Изменён</span>" in page.text
    assert "Вернуть по умолчанию" in page.text
    (entry,) = await audit_rows(ui.env, "template.update")
    assert entry.actor.startswith("admin:")
    assert entry.diff_json is not None
    assert "Строка" not in entry.diff_json
    assert f'"body_len":{len("Строка 1" + chr(10) + "Строка {{ name }}")}' in entry.diff_json


async def test_save_redirect_target_is_an_allowlisted_path(ui: Ui) -> None:
    ok = await ui.post(EDITOR, {**GOOD, "next": "/templates"})
    assert ok.headers["location"] == "/templates"
    for evil in ("https://evil.example/x", "//evil.example", "/\\evil.example", "javascript:1"):
        bad = await ui.post(EDITOR, {**GOOD, "next": evil})
        assert bad.status_code == 303
        assert bad.headers["location"] == EDITOR


async def test_save_without_csrf_is_refused_and_changes_nothing(ui: Ui) -> None:
    response = await ui.post(EDITOR, GOOD, csrf=False)
    assert response.status_code == 403
    assert await db_template(ui.env, "user.reminder", "email") is None
    assert await audit_rows(ui.env, "template.update") == []


@pytest.mark.parametrize(
    ("data", "message"),
    [
        ({"subject": "S", "body": "{{ nickname }}"}, "Неизвестная переменная «nickname»"),
        ({"subject": "S", "body": "a\nb\n{% if name %}"}, "Синтаксическая ошибка в строке 3"),
        ({"subject": "S", "body": ""}, "не может быть пустым"),
        ({"subject": "", "body": "x"}, "Тема письма не может быть пустой"),
        ({"subject": "S" * 201, "body": "x"}, "Тема письма слишком длинная"),
        ({"subject": "S", "body": "я" * 8001}, "слишком длинный"),
        ({"subject": "S", "body": "{{ ''.__class__ }}"}, "запрещённая операция"),
        ({"subject": "S", "body": "{% import 'os' as os %}"}, "не поддерживается"),
        ({"subject": "S {{ config }}", "body": "x"}, "Тема: Неизвестная переменная «config»"),
    ],
)
async def test_a_rejected_save_returns_422_with_the_message_and_the_input(
    ui: Ui, data: dict[str, str], message: str
) -> None:
    response = await ui.post(EDITOR, data)
    assert response.status_code == 422
    page = response.text
    assert message in page_text(page)
    assert 'id="save-problems"' in page
    assert textarea(page) == data["body"]
    assert input_value(page, "subject") == data["subject"]
    assert await db_template(ui.env, "user.reminder", "email") is None
    assert await audit_rows(ui.env, "template.update") == []
    assert_no_active_content(page)


async def test_a_rejected_save_with_a_subject_line_break(ui: Ui) -> None:
    response = await ui.post(EDITOR, {"subject": "a\r\nb", "body": "x"})
    assert response.status_code == 422
    assert "в одну строку" in page_text(response.text)


async def test_a_rejected_form_escapes_markup_and_never_runs_it(ui: Ui) -> None:
    response = await ui.post(EDITOR, {"subject": XSS, "body": XSS + "{{ nope }}"})
    assert response.status_code == 422
    assert "<script>alert(1)" not in response.text
    assert "<img src=x" not in response.text
    assert "&lt;script&gt;alert(1)" in response.text
    assert_no_active_content(response.text)


async def test_a_secret_pasted_into_a_template_is_rejected_and_not_echoed(ui: Ui) -> None:
    secret = SECRETS["alice"]
    response = await ui.post(EDITOR, {"subject": "S", "body": f"Ваш ключ {secret}"})
    assert response.status_code == 422
    assert "похоже на секрет" in page_text(response.text)
    assert secret not in response.text
    assert await db_template(ui.env, "user.reminder", "email") is None
    for row in await audit_rows(ui.env, "template"):
        assert secret not in (row.diff_json or "") + (row.summary or "")


async def test_a_telegram_save_drops_the_subject(ui: Ui) -> None:
    response = await ui.post(
        "/templates/admin.digest/telegram", {"subject": "ignored", "body": "Сводка {{ day_text }}"}
    )
    assert response.status_code == 303
    row = await db_template(ui.env, "admin.digest", "telegram")
    assert row is not None
    assert row.subject is None


# --- preview ----------------------------------------------------------------------------------


async def test_preview_fragment_for_htmx(ui: Ui) -> None:
    response = await ui.post(EDITOR + "/preview", GOOD, headers={"HX-Request": "true"})
    assert response.status_code == 200
    text = page_text(response.text)
    assert "<html" not in response.text
    assert 'id="preview-result"' in response.text
    assert "Срок до 6 октября 2026" in text
    assert "Здравствуйте, Иван Петров!" in text
    assert await db_template(ui.env, "user.reminder", "email") is None  # a preview saves nothing


async def test_preview_without_htmx_is_the_whole_page_with_the_input(ui: Ui) -> None:
    response = await ui.post(EDITOR + "/preview", GOOD)
    assert response.status_code == 200
    assert "<html" in response.text
    assert 'id="preview-result"' in response.text
    assert textarea(response.text) == GOOD["body"]
    assert input_value(response.text, "subject") == GOOD["subject"]


async def test_preview_escapes_html_in_the_output(ui: Ui) -> None:
    response = await ui.post(
        EDITOR + "/preview",
        {"subject": "S", "body": "<script>alert(1)</script> {{ name }}"},
        headers={"HX-Request": "true"},
    )
    assert response.status_code == 200
    assert "<script>" not in response.text
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in response.text


async def test_preview_links_are_masked(ui: Ui) -> None:
    response = await ui.post(
        EDITOR + "/preview",
        {"subject": "S", "body": "Ссылки: {% for l in links %}{{ l.url }}{% endfor %}"},
        headers={"HX-Request": "true"},
    )
    assert response.status_code == 200
    assert "secret=***" in response.text
    for secret in SECRETS.values():
        assert secret not in response.text


@pytest.mark.parametrize(
    "body",
    [
        "{{ ''.__class__.__mro__ }}",
        "{{ 'a' * 10**9 }}",
        "{% for i in range(10**9) %}x{% endfor %}",
        "{{ cycler }}",
        "{{ " + "(" * 9000 + "1" + ")" * 9000 + " }}",
        "{% if name %}" * 2000,
        "{{ name|attr('__class__') }}",
        "\x00\x01",
        "",
        "{{",
    ],
)
async def test_preview_never_answers_with_a_server_error(ui: Ui, body: str) -> None:
    for headers in ({"HX-Request": "true"}, None):
        response = await ui.post(
            EDITOR + "/preview", {"subject": "S", "body": body}, headers=headers
        )
        assert response.status_code == 200, body[:40]
        assert "Шаблон не принят" in response.text or 'id="preview-problems"' in response.text


async def test_preview_without_csrf_is_refused(ui: Ui) -> None:
    assert (await ui.post(EDITOR + "/preview", GOOD, csrf=False)).status_code == 403


# --- reset ------------------------------------------------------------------------------------


async def test_reset_restores_the_default_and_audits(ui: Ui) -> None:
    await ui.post(EDITOR, GOOD)
    response = await ui.post(EDITOR + "/reset")
    assert response.status_code == 303
    page = await ui.follow(response)
    assert any("по умолчанию" in text for text in flash_texts(page.text))
    assert await db_template(ui.env, "user.reminder", "email") is None
    assert textarea(page.text).rstrip() == load_default("user.reminder").body.rstrip()
    assert "Вернуть по умолчанию" not in page.text  # the button is gone with the override
    (entry,) = await audit_rows(ui.env, "template.reset")
    assert entry.diff_json is not None
    assert "Здравствуйте" not in entry.diff_json


async def test_reset_of_an_untouched_template_is_an_info_not_an_audit_row(ui: Ui) -> None:
    response = await ui.post(EDITOR + "/reset")
    assert response.status_code == 303
    page = await ui.follow(response)
    assert any("и так" in text for text in flash_texts(page.text))
    assert await audit_rows(ui.env, "template.reset") == []


async def test_reset_without_csrf_is_refused(ui: Ui) -> None:
    await ui.post(EDITOR, GOOD)
    assert (await ui.post(EDITOR + "/reset", csrf=False)).status_code == 403
    assert await db_template(ui.env, "user.reminder", "email") is not None


# --- the effect -------------------------------------------------------------------------------


async def test_a_template_saved_in_the_ui_reaches_enqueue(ui: Ui) -> None:
    await ui.post(EDITOR, {"subject": "Тема из панели", "body": "Текст из панели для {{ name }}"})
    async with write_tx(ui.env.sm) as session:
        row = await outbox.enqueue(
            session,
            channel="email_user",
            template_key="user.reminder",
            context=user_context(username="ivan", display_name="Иван", expires_at=None, now=0),
            dedup_key="ui:1",
            recipient="ivan@example.com",
            now=ui.env.clock.now(),
        )
        assert row is not None
        assert (row.subject, row.body) == ("Тема из панели", "Текст из панели для Иван")
    await ui.post(EDITOR + "/reset")
    async with write_tx(ui.env.sm) as session:
        row = await outbox.enqueue(
            session,
            channel="email_user",
            template_key="user.reminder",
            context=user_context(username="ivan", display_name="Иван", expires_at=None, now=0),
            dedup_key="ui:2",
            recipient="ivan@example.com",
            now=ui.env.clock.now(),
        )
        assert row is not None
        assert "из панели" not in row.body


# --- navigation and cross-cutting -------------------------------------------------------------


async def test_the_sidebar_has_both_new_items(ui: Ui, world: World) -> None:
    items = {item.href: item.label_ru for item in ui.env.app.state.nav}
    assert items["/templates"] == "Шаблоны"
    assert items["/reminders"] == "Напоминания"
    page = (await ui.get("/templates")).text
    assert 'href="/templates"' in page
    assert 'href="/reminders"' in page
    active = re.search(r'<a class="nav-link active" href="([^"]+)"', page)
    assert active is not None
    assert active.group(1) == "/templates"


def own_routes(ui: Ui) -> list[APIRoute]:
    return [
        r
        for r in api_routes(ui.env.app)
        if r.path == "/templates" or r.path.startswith("/templates/")
    ]


async def test_routes_are_get_and_post_only_and_every_mutation_needs_csrf(ui: Ui) -> None:
    routes = own_routes(ui)
    pairs = {(m, r.path) for r in routes for m in r.methods}
    assert pairs == {
        ("GET", "/templates"),
        ("GET", "/templates/{key}/{channel}"),
        ("POST", "/templates/{key}/{channel}"),
        ("POST", "/templates/{key}/{channel}/preview"),
        ("POST", "/templates/{key}/{channel}/reset"),
    }
    for route in routes:
        if "POST" in route.methods:
            url = route.path.replace("{key}", "user.reminder").replace("{channel}", "email")
            assert (await ui.post(url, GOOD, csrf=False)).status_code == 403, route.path


async def test_pages_need_a_login(ui: Ui) -> None:
    async with ui.env.client() as anonymous:
        for url in ("/templates", EDITOR):
            response = await anonymous.get(url)
            assert response.status_code in (303, 401)
            assert "/login" in response.headers.get("location", "/login")


async def test_pages_do_not_contain_user_secrets(ui: Ui, world: World) -> None:
    for url in ("/templates", EDITOR, "/templates/admin.digest/telegram"):
        text = (await ui.get(url)).text
        for secret in SECRETS.values():
            assert secret not in text
        assert re.search(r"ee[0-9a-f]{32}", text) is None


async def test_the_editor_stays_within_a_phone_width_layout_contract(ui: Ui) -> None:
    page = (await ui.get(EDITOR)).text
    assert 'name="viewport" content="width=device-width, initial-scale=1"' in page
    css = (await ui.get("/static/message_templates.css")).text
    assert "overflow-wrap" in css
    assert "white-space: pre-wrap" in css
    assert (await ui.get("/templates")).text.count("data-label=") >= 15 * 5


async def test_the_database_holds_no_template_row_after_the_failed_attempts(ui: Ui) -> None:
    for data in ({"subject": "S", "body": "{{ x }}"}, {"subject": "", "body": "x"}):
        assert (await ui.post(EDITOR, data)).status_code == 422
    from mtpanel.db.engine import read_session
    from mtpanel.db.models import NotificationTemplate

    async with read_session(ui.env.sm) as session:
        assert list(await session.scalars(select(NotificationTemplate))) == []


# --- links in broadcast templates (T13) ----------------------------------------------------------

LINKS_BODY = "Здравствуйте, {{ name }}!\n{% for link in links %}{{ link.label }}\n{% endfor %}"


@pytest.mark.parametrize("key", ["user.reminder", "user.expired", "user.renewed"])
async def test_saving_links_into_a_broadcast_template_flashes_a_warning(ui: Ui, key: str) -> None:
    response = await ui.post(f"/templates/{key}/email", {**GOOD, "body": LINKS_BODY})
    assert response.status_code == 303
    flashes = flash_texts((await ui.follow(response)).text)
    assert any("сохранён" in text for text in flashes)
    assert nc.LINKS_WARNING in flashes
    row = await db_template(ui.env, key, "email")
    assert row is not None
    assert row.body == LINKS_BODY  # the text is accepted as written


async def test_saving_without_links_has_no_warning(ui: Ui) -> None:
    response = await ui.post(EDITOR, GOOD)
    flashes = flash_texts((await ui.follow(response)).text)
    assert nc.LINKS_WARNING not in flashes


async def test_the_welcome_template_may_use_links_without_a_warning(ui: Ui) -> None:
    response = await ui.post("/templates/user.welcome/email", {**GOOD, "body": LINKS_BODY})
    assert response.status_code == 303
    flashes = flash_texts((await ui.follow(response)).text)
    assert nc.LINKS_WARNING not in flashes
    assert any("сохранён" in text for text in flashes)
