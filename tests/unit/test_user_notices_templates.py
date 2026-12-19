"""The packaged user templates: validation, snapshots, plurals, sandbox, overrides."""

from __future__ import annotations

from datetime import datetime
from typing import Any

import pytest

from mtpanel.channels.render import (
    TemplateRenderError,
    TemplateSource,
    load_default,
    render,
    render_source,
    sample_context,
    validate_template,
)
from mtpanel.domain import user_notices as un
from mtpanel.timeutil import MSK

KEYS = ("user.reminder", "user.expired", "user.renewed")


def at(y: int, mo: int, d: int, h: int = 0, mi: int = 0) -> int:
    return int(datetime(y, mo, d, h, mi, tzinfo=MSK).timestamp())


def context(**kw: Any) -> dict[str, Any]:
    fields: dict[str, Any] = {
        "username": "ivan",
        "display_name": "Иван Петров",
        "expires_at": at(2026, 10, 5, 23, 59),
        "now": at(2026, 10, 4, 12),
        "plan_name": "Платный (1 мес)",
        "plan_price_minor": 30000,
        "admin_contact": "@admin",
        "amount_minor": 30000,
    }
    fields.update(kw)
    return un.user_context(**fields)


@pytest.mark.parametrize("key", KEYS)
def test_packaged_templates_validate(key: str) -> None:
    source = load_default(key)
    assert source.subject is not None
    assert validate_template(source.body, template_key=key) == []
    assert validate_template(source.subject, template_key=key) == []


@pytest.mark.parametrize("key", KEYS)
def test_templates_render_with_the_sample_context(key: str) -> None:
    subject, body = render(key, "email", sample_context(key))
    assert subject
    assert body


@pytest.mark.parametrize("key", KEYS)
def test_templates_render_for_both_channels_with_an_empty_optional_context(key: str) -> None:
    ctx = context(plan_name=None, plan_price_minor=None, admin_contact="", amount_minor=None)
    subject, body = render(key, "email", ctx)
    assert subject
    tg_subject, tg_body = render(key, "telegram", ctx)
    assert tg_subject is None
    assert tg_body == body


# --- snapshots (exact Russian text) ----------------------------------------------------------


def test_reminder_snapshot() -> None:
    subject, body = render("user.reminder", "email", context())
    assert subject == "Доступ к прокси действует до 05.10.2026"
    assert body == (
        "Здравствуйте, Иван Петров!\n\n"
        "Ваш доступ к прокси действует до 05.10.2026 (23:59 МСК).\n"
        "До окончания срока: 1 день.\n"
        "Чтобы продлить доступ, свяжитесь с администратором: @admin."
    )


def test_reminder_on_the_expiry_day_says_today() -> None:
    _, body = render("user.reminder", "telegram", context(now=at(2026, 10, 5, 12)))
    assert "Срок заканчивается сегодня." in body
    assert "До окончания срока" not in body


def test_reminder_without_a_contact() -> None:
    _, body = render("user.reminder", "telegram", context(admin_contact=""))
    assert body.endswith("свяжитесь с администратором.")


def test_expired_snapshot() -> None:
    subject, body = render("user.expired", "email", context(now=at(2026, 10, 6, 10)))
    assert subject == "Доступ к прокси закончился 05.10.2026"
    assert body == (
        "Здравствуйте, Иван Петров!\n\n"
        "Срок вашего доступа к прокси истёк 05.10.2026 (23:59 МСК), соединение закрыто.\n\n"
        "Чтобы продолжить пользоваться прокси, свяжитесь с администратором: @admin."
    )


def test_renewed_snapshot() -> None:
    subject, body = render("user.renewed", "email", context(expires_at=at(2026, 11, 10, 23, 59)))
    assert subject == "Доступ к прокси продлён до 10.11.2026"
    assert body == (
        "Здравствуйте, Иван Петров!\n\n"
        "Ваш доступ к прокси продлён: он действует до 10.11.2026 (23:59 МСК).\n"
        "Тариф: Платный (1 мес).\n"
        "Принятый платёж: 300 ₽.\n"
        "Спасибо, что пользуетесь! Вопросы: @admin."
    )


def test_renewed_without_plan_amount_and_contact() -> None:
    ctx = context(plan_name=None, amount_minor=None, admin_contact="")
    _, body = render("user.renewed", "telegram", ctx)
    assert "Тариф" not in body
    assert "Принятый платёж" not in body
    assert body.endswith("Спасибо, что пользуетесь!")


def test_renewed_unlimited_term() -> None:
    subject, body = render("user.renewed", "email", context(expires_at=None))
    assert subject == "Доступ к прокси продлён до бессрочно"
    assert "он действует до бессрочно" in body


@pytest.mark.parametrize(
    ("days", "word"),
    [(1, "день"), (2, "дня"), (4, "дня"), (5, "дней"), (11, "дней"), (21, "день"), (22, "дня")],
)
def test_reminder_plural_forms_in_the_text(days: int, word: str) -> None:
    now = at(2026, 10, 5, 23, 59) - days * 86400
    _, body = render("user.reminder", "telegram", context(now=now))
    assert f"До окончания срока: {days} {word}." in body


# --- names are plain text --------------------------------------------------------------------


def test_a_template_expression_in_a_name_is_not_evaluated() -> None:
    _, body = render("user.reminder", "telegram", context(display_name="{{ 7*7 }} {% if 1 %}x"))
    assert "{{ 7*7 }}" in body
    assert "49" not in body


def test_a_newline_in_a_name_cannot_break_the_email_subject() -> None:
    subject, _ = render("user.reminder", "email", context(display_name="a\r\nBcc: x@y.z"))
    assert subject is not None
    assert "\n" not in subject
    assert "\r" not in subject


# --- sandbox ---------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "source",
    [
        "{{ ''.__class__.__mro__ }}",
        "{{ username.__class__ }}",
        "{{ lipsum() }}",
        "{% for i in range(10) %}{{ i }}{% endfor %}",
        "{{ config }}",
    ],
)
def test_the_sandbox_refuses_dangerous_templates(source: str) -> None:
    with pytest.raises(TemplateRenderError):
        render_source(TemplateSource(body=source, subject="s"), "email", context())
    assert validate_template(source, template_key="user.reminder")


def test_an_unknown_variable_is_a_validation_error() -> None:
    problems = validate_template("Hi {{ nope }}", template_key="user.reminder")
    assert any("nope" in p for p in problems)


def test_every_documented_user_variable_is_usable() -> None:
    from mtpanel.channels.render import USER_VARIABLES

    for name in USER_VARIABLES:
        assert validate_template("{{ " + name + " }}", template_key="user.reminder") == []


def test_a_missing_default_template_is_a_render_error() -> None:
    with pytest.raises(TemplateRenderError):
        render("user.no_such_template", "email", context())
