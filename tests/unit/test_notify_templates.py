"""Notification templates: Russian snapshots, sandbox safety, validation, variable contract."""

from __future__ import annotations

import re
from importlib import resources
from typing import Any

import pytest
from jinja2 import meta
from jinja2.exceptions import SecurityError
from jinja2.sandbox import ImmutableSandboxedEnvironment, SandboxedEnvironment

from mtpanel.channels import render as render_module
from mtpanel.channels.render import (
    ADMIN_TEMPLATE_KEYS,
    MAX_BODY_CHARS,
    MAX_SUBJECT_CHARS,
    MAX_TEMPLATE_CHARS,
    SEVERITY_MARKS,
    SEVERITY_WORDS,
    TEMPLATE_VARIABLES,
    USER_VARIABLES,
    TemplateRenderError,
    TemplateSource,
    format_duration_ru,
    load_default,
    render,
    render_source,
    sample_context,
    validate_template,
)
from tests.unit.test_outbox_support import FAKE_SECRET

# --- snapshots of the six default templates (Russian) -----------------------------------------

ALERT_CTX = sample_context("admin.alert_fired")


def body_of(key: str, context: dict[str, Any], channel: str = "telegram") -> str:
    return render(key, channel, context)[1]  # type: ignore[arg-type]


def test_snapshot_alert_fired() -> None:
    subject, body = render("admin.alert_fired", "email", ALERT_CTX)
    assert subject == "[!!] Узел de-1: API не отвечает"
    assert body == (
        "[!!] КРИТИЧНО: Узел de-1: API не отвечает\n"
        "Нет ответа 3 опроса подряд\n"
        "Последний успешный опрос: 14:02 МСК\n"
        "Сработало: 05.10.2026 14:05 МСК\n"
        "node_api_down · node:3 · №12"
    )
    assert render("admin.alert_fired", "telegram", ALERT_CTX) == (None, body)


def test_snapshot_alert_fired_without_details() -> None:
    body = body_of("admin.alert_fired", {**ALERT_CTX, "details_lines": []})
    assert body == (
        "[!!] КРИТИЧНО: Узел de-1: API не отвечает\n"
        "Сработало: 05.10.2026 14:05 МСК\n"
        "node_api_down · node:3 · №12"
    )


def test_snapshot_alert_resolved() -> None:
    subject, body = render("admin.alert_resolved", "email", ALERT_CTX)
    assert subject == "[OK] Восстановлено: Узел de-1: API не отвечает"
    assert body == (
        "[OK] Восстановлено: Узел de-1: API не отвечает\n"
        "Длилось: 12 мин\n"
        "Устранено: 05.10.2026 14:17 МСК\n"
        "node_api_down · node:3 · №12"
    )


def test_snapshot_alert_repeat() -> None:
    ctx = sample_context("admin.alert_repeat")
    subject, body = render("admin.alert_repeat", "email", ctx)
    assert subject == "[!!] Не устранено (напоминание №2): Узел de-1: API не отвечает"
    assert body == (
        "[!!] Не устранено до сих пор (напоминание №2): Узел de-1: API не отвечает\n"
        "Длится: 2 ч 5 мин\n"
        "Нет ответа 3 опроса подряд\n"
        "Последний успешный опрос: 14:02 МСК\n"
        "Подтвердите тревогу в панели или в боте, чтобы остановить напоминания.\n"
        "node_api_down · node:3 · №12"
    )


def test_snapshot_device_over_first_notice_and_escalation() -> None:
    ctx = sample_context("admin.device_over")
    subject, body = render("admin.device_over", "email", ctx)
    assert subject == "[!] Устройств: 4 при лимите 3, Иван Петров"
    assert body == (
        "[!] Превышен лимит устройств: Иван Петров (ivan)\n"
        "Одновременно: 4 устройства, по тарифу допустимо 3\n"
        "С 05.10.2026 14:05 МСК\n"
        "Подключения не ограничиваются: это только отметка для вас."
    )
    subject2, body2 = render("admin.device_over", "email", {**ctx, "escalated": True, "devices": 7})
    assert subject2 == "[!!] Устройств: 7 при лимите 3, Иван Петров"
    assert body2.splitlines()[0] == "[!!] Устройств стало больше: Иван Петров (ivan)"
    assert body2.splitlines()[1] == "Одновременно: 7 устройств, по тарифу допустимо 3"


@pytest.mark.parametrize(
    ("devices", "word"),
    [
        (1, "устройство"),
        (2, "устройства"),
        (4, "устройства"),
        (5, "устройств"),
        (11, "устройств"),
        (21, "устройство"),
        (22, "устройства"),
    ],
)
def test_device_word_agrees_with_the_number(devices: int, word: str) -> None:
    ctx = {**sample_context("admin.device_over"), "devices": devices}
    assert f"Одновременно: {devices} {word}," in body_of("admin.device_over", ctx)


def test_snapshot_digest_with_everything() -> None:
    subject, body = render("admin.digest", "email", sample_context("admin.digest"))
    assert subject == "Сводка на 6 октября 2026: истекают сегодня: 2, завтра: 1; открытых тревог: 1"
    assert body == (
        "Сводка на 6 октября 2026\n"
        "\n"
        "Истекают сегодня (2):\n"
        "• Иван Петров (ivan): 23:59 МСК, тариф «Платный»\n"
        "• Анна (anna): 23:59 МСК\n"
        "\n"
        "Истекают завтра (1):\n"
        "• Пётр (petr): 23:59 МСК\n"
        "\n"
        "Превышение числа устройств (1):\n"
        "• Иван Петров (ivan): 4 устройства при лимите 3, с 05.10.2026 14:05 МСК\n"
        "\n"
        "Открытые тревоги (1):\n"
        "• [!!] Узел de-1: API не отвечает (с 05.10.2026 14:05 МСК)"
    )


def quiet_digest() -> dict[str, Any]:
    ctx: dict[str, Any] = {"day_text": "7 октября 2026", "headline": "", "quiet": True}
    for name in ("expiring_today", "expiring_tomorrow", "expired_yesterday", "overages", "alerts"):
        ctx[name] = []
        ctx[f"{name}_total"] = 0
        ctx[f"{name}_more"] = 0
    return ctx


def test_snapshot_digest_when_nothing_is_to_report() -> None:
    subject, body = render("admin.digest", "email", quiet_digest())
    assert subject == "Сводка на 7 октября 2026"
    assert body == (
        "Сводка на 7 октября 2026\n\nНичего срочного: сроков, превышений и открытых тревог нет."
    )


def test_snapshot_digest_shows_the_overflow_line() -> None:
    ctx = quiet_digest() | {
        "quiet": False,
        "expired_yesterday": ["a (a): 23:59 МСК", "b (b): 23:59 МСК"],
        "expired_yesterday_total": 5,
        "expired_yesterday_more": 3,
    }
    body = body_of("admin.digest", ctx)
    assert body == (
        "Сводка на 7 октября 2026\n"
        "\n"
        "Истекли вчера (5):\n"
        "• a (a): 23:59 МСК\n"
        "• b (b): 23:59 МСК\n"
        "… и ещё 3"
    )


def test_snapshot_notify_failed_with_and_without_a_user() -> None:
    ctx = sample_context("admin.notify_failed")
    subject, body = render("admin.notify_failed", "email", ctx)
    assert subject == "[!] Не доставлено уведомление №41"
    assert body == (
        "[!] Не доставлено уведомление №41\n"
        "Канал: e-mail пользователю\n"
        "Получатель: user@example.com\n"
        "Пользователь: Иван Петров\n"
        "Шаблон: user.reminder\n"
        "Попыток: 6\n"
        "Ошибка: SMTP error 550: mailbox unavailable"
    )
    assert "Пользователь:" not in body_of("admin.notify_failed", {**ctx, "user_name": ""})


# --- the contract between templates, variables and samples -----------------------------------


def test_the_six_admin_templates_exist_as_package_files() -> None:
    assert set(ADMIN_TEMPLATE_KEYS) == {
        "admin.alert_fired",
        "admin.alert_resolved",
        "admin.alert_repeat",
        "admin.device_over",
        "admin.digest",
        "admin.notify_failed",
    }
    folder = resources.files("mtpanel").joinpath("notify_templates")
    names = {
        entry.name
        for entry in folder.iterdir()
        if entry.name.endswith(".j2") and entry.name.startswith("admin.")
    }
    expected = {f"{key}.{part}.j2" for key in ADMIN_TEMPLATE_KEYS for part in ("body", "subject")}
    assert names == expected  # the user.* templates have their own tests (test_user_notices_*)


@pytest.mark.parametrize("key", ADMIN_TEMPLATE_KEYS)
def test_every_default_validates_against_its_own_variables(key: str) -> None:
    default = load_default(key)
    assert default.subject is not None
    assert validate_template(default.body, template_key=key) == []
    assert validate_template(default.subject, template_key=key) == []


@pytest.mark.parametrize("key", ADMIN_TEMPLATE_KEYS)
def test_defaults_only_use_variables_of_their_contract(key: str) -> None:
    env = render_module._environment()
    default = load_default(key)
    used: set[str] = set()
    for source in (default.body, default.subject or ""):
        used |= meta.find_undeclared_variables(env.parse(source))
    assert used <= TEMPLATE_VARIABLES[key] | {"channel"}


@pytest.mark.parametrize("key", ADMIN_TEMPLATE_KEYS)
def test_the_sample_context_covers_exactly_the_contract(key: str) -> None:
    assert set(sample_context(key)) == set(TEMPLATE_VARIABLES[key])


@pytest.mark.parametrize("key", ADMIN_TEMPLATE_KEYS)
@pytest.mark.parametrize("channel", ["telegram", "email"])
def test_every_default_renders_with_its_sample_for_both_channels(key: str, channel: str) -> None:
    subject, body = render(key, channel, sample_context(key))  # type: ignore[arg-type]
    assert body.strip() == body
    assert "{{" not in body
    assert "{%" not in body
    if channel == "telegram":
        assert subject is None
    else:
        assert subject
        assert "\n" not in subject


#: Variables whose absence breaks the rendering of the sample context (StrictUndefined): the ones
#: the default template really reads on the path the sample takes.
REQUIRED_ON_SAMPLE_PATH = {
    "admin.alert_fired": {
        "alert_id", "details_lines", "fired_at_text", "rule", "severity_mark", "severity_word",
        "subject_key", "title",
    },
    "admin.alert_resolved": {
        "alert_id", "duration_text", "resolved_at_text", "rule", "subject_key", "title",
    },
    "admin.alert_repeat": {
        "alert_id", "details_lines", "duration_text", "repeat_no", "rule", "severity_mark",
        "subject_key", "title",
    },
    "admin.device_over": {"allowed", "devices", "escalated", "name", "since_text", "username"},
    "admin.digest": {
        "alerts", "alerts_more", "alerts_total", "day_text", "expired_yesterday_total",
        "expiring_today", "expiring_today_more", "expiring_today_total", "expiring_tomorrow",
        "expiring_tomorrow_more", "expiring_tomorrow_total", "headline", "overages",
        "overages_more", "overages_total", "quiet",
    },
    "admin.notify_failed": {
        "attempts", "channel_name", "error", "notification_id", "recipient", "template_key",
        "user_name",
    },
}  # fmt: skip


@pytest.mark.parametrize("key", ADMIN_TEMPLATE_KEYS)
def test_a_missing_variable_is_an_error_not_an_empty_string(key: str) -> None:
    ctx = sample_context(key)
    failing: set[str] = set()
    messages: list[str] = []
    for name in TEMPLATE_VARIABLES[key]:
        partial = {k: v for k, v in ctx.items() if k != name}
        try:
            render(key, "email", partial)
        except TemplateRenderError as exc:
            failing.add(name)
            messages.append(str(exc))
    assert failing == REQUIRED_ON_SAMPLE_PATH[key]
    assert all("undefined" in m for m in messages)


def test_user_variables_are_the_design_list() -> None:
    assert USER_VARIABLES == (
        "name",
        "username",
        "expires_date",
        "expires_human",
        "days_left",
        "days_word",
        "plan_name",
        "plan_price",
        "links",
        "admin_contact",
        "bot_link",
        "amount",
        "reason",
    )
    assert set(sample_context(None)) >= set(USER_VARIABLES)


def test_severity_marks_are_plain_characters() -> None:
    assert dict(SEVERITY_MARKS) == {"critical": "[!!]", "warning": "[!]", "info": "[i]"}
    assert dict(SEVERITY_WORDS) == {
        "critical": "КРИТИЧНО",
        "warning": "ВНИМАНИЕ",
        "info": "ИНФО",
    }
    for mark in SEVERITY_MARKS.values():
        assert mark.isascii()


# --- load_default -----------------------------------------------------------------------------


@pytest.mark.parametrize(
    "key",
    [
        "",
        "nodots",
        "../etc/passwd",
        "admin.alert_fired/../x",
        "Admin.alert",
        "admin..x",
        "admin.x y",
    ],
)
def test_load_default_rejects_malformed_keys(key: str) -> None:
    with pytest.raises(TemplateRenderError, match="unknown template key"):
        load_default(key)


def test_load_default_reports_a_missing_default() -> None:
    with pytest.raises(TemplateRenderError, match="no default template"):
        load_default("user.no_such_template")


def test_load_default_returns_body_and_subject() -> None:
    default = load_default("admin.alert_resolved")
    assert default.subject == "[OK] Восстановлено: {{ title }}\n"
    assert default.body.startswith("[OK] Восстановлено: {{ title }}")


# --- sandbox safety --------------------------------------------------------------------------

SSTI_PAYLOADS = [
    "{{ ''.__class__.__mro__[1].__subclasses__() }}",
    "{{ ().__class__.__bases__[0].__subclasses__() }}",
    "{{ title.__class__ }}",
    "{{ title.__class__.__init__.__globals__ }}",
    "{{ title.__init__.__globals__['__builtins__'] }}",
    "{{ details_lines.__class__.__base__.__subclasses__() }}",
    "{{ cycler.__init__.__globals__.os.popen('id').read() }}",
    "{{ joiner.__init__.__globals__ }}",
    "{{ lipsum.__globals__['os'].popen('id').read() }}",
    "{{ namespace.__init__.__globals__ }}",
    "{{ config }}",
    "{{ self.__dict__ }}",
    "{{ self.__class__ }}",
    "{{ request.application.__globals__ }}",
    "{{ get_flashed_messages.__globals__ }}",
    "{{ [].__class__.__mro__ }}",
    "{{ title|attr('__class__') }}",
    "{{ title|attr('_' ~ '_class_' ~ '_') }}",
    "{{ (title|attr('__class__')).__mro__ }}",
    "{{ '{0.__class__}'.format(title) }}",
    "{{ '{0.__class__.__mro__}'.format(details_lines) }}",
    "{{ '%s' | format(title.__class__) }}",
    "{% for c in ().__class__.__base__.__subclasses__() %}{{ c }}{% endfor %}",
    "{{ details_lines.append('x') }}",
    "{% set _ = details_lines.append('x') %}",
    "{{ details_lines.pop() }}",
    "{{ details_lines.clear() }}",
    "{{ range(10) }}",
    "{{ range(10**9)|list }}",
    "{{ lipsum(5) }}",
    "{{ dict(a=1) }}",
    "{{ open('/etc/passwd').read() }}",
    "{{ __import__('os').popen('id').read() }}",
    "{{ exec('1') }}",
    "{{ eval('1') }}",
    "{{ getattr(title, '__class__') }}",
]


@pytest.mark.parametrize("payload", SSTI_PAYLOADS)
def test_ssti_payloads_do_not_execute(payload: str) -> None:
    source = TemplateSource(body=payload, subject="s")
    with pytest.raises(TemplateRenderError) as info:
        render_source(source, "telegram", ALERT_CTX)
    text = str(info.value)
    # The error names the problem but reveals nothing about the process.
    for leak in ("uid=", "root:", "<class", "subclasses", "builtins", "/etc"):
        assert leak not in text


@pytest.mark.parametrize("payload", SSTI_PAYLOADS)
def test_ssti_payloads_are_rejected_by_the_validator(payload: str) -> None:
    problems = validate_template(payload, template_key="admin.alert_fired")
    assert problems
    assert all(isinstance(p, str) and p for p in problems)


@pytest.mark.parametrize(
    "value",
    [
        "{{ 7*7 }}",
        "{% for i in range(3) %}x{% endfor %}",
        "{{ ''.__class__.__mro__ }}",
        "{# comment #}",
        "{% raw %}x{% endraw %}",
        "}} {{",
    ],
)
def test_template_syntax_inside_a_context_value_stays_literal_text(value: str) -> None:
    ctx = {**ALERT_CTX, "title": value, "details_lines": [value]}
    body = body_of("admin.alert_fired", ctx)
    assert body.splitlines()[0] == f"[!!] КРИТИЧНО: {value}"
    assert body.splitlines()[1] == value


def test_the_environment_is_the_immutable_sandbox_without_globals() -> None:
    env = render_module._environment()
    assert isinstance(env, SandboxedEnvironment)
    assert isinstance(env, ImmutableSandboxedEnvironment)
    assert env.globals == {}
    assert env.autoescape is False
    assert env.loader is None
    assert env.undefined.__name__ == "StrictUndefined"


@pytest.mark.parametrize(
    "source",
    [
        "{% include 'admin.digest.body.j2' %}",
        "{% extends 'x' %}",
        "{% import 'x' as y %}",
        "{% from 'x' import y %}",
    ],
)
def test_other_templates_cannot_be_loaded(source: str) -> None:
    with pytest.raises(TemplateRenderError):
        render_source(TemplateSource(body=source, subject="s"), "telegram", ALERT_CTX)
    problems = validate_template(source)
    assert any("не поддерживается" in p for p in problems)


def test_html_is_not_escaped_because_the_output_is_plain_text() -> None:
    body = body_of("admin.alert_fired", {**ALERT_CTX, "title": "<b>&amp;</b> \"q\" 'a'"})
    assert "<b>&amp;</b> \"q\" 'a'" in body


def test_render_errors_never_contain_context_values() -> None:
    secret = f"ee{FAKE_SECRET}"
    source = TemplateSource(body="{{ title + 1 }}", subject="s")
    with pytest.raises(TemplateRenderError) as info:
        render_source(source, "telegram", {**ALERT_CTX, "title": secret})
    assert secret not in str(info.value)
    assert FAKE_SECRET not in str(info.value)
    assert "TypeError" in str(info.value)  # only the class name is reported


def test_a_division_error_in_a_template_is_a_render_error() -> None:
    with pytest.raises(TemplateRenderError, match="ZeroDivisionError"):
        render_source(TemplateSource(body="{{ 1 / 0 }}"), "telegram", {})


def test_a_syntax_error_reports_the_line() -> None:
    with pytest.raises(TemplateRenderError, match=r"syntax error at line 2"):
        render_source(TemplateSource(body="ok\n{% if %}"), "telegram", {})


def test_an_unknown_filter_is_a_render_error() -> None:
    with pytest.raises(TemplateRenderError):
        render_source(TemplateSource(body="{{ title|nonexistent }}"), "telegram", ALERT_CTX)


# --- rendering rules ---------------------------------------------------------------------------


def test_subject_is_one_line_even_when_a_value_contains_line_breaks() -> None:
    ctx = {**ALERT_CTX, "title": "first\r\nBcc: evil@example.org\n\nsecond\t third"}
    subject, _ = render("admin.alert_fired", "email", ctx)
    assert subject == "[!!] first Bcc: evil@example.org second third"
    assert "\n" not in subject
    assert "\r" not in subject


def test_subject_is_cut_at_the_limit() -> None:
    subject, _ = render("admin.alert_fired", "email", {**ALERT_CTX, "title": "я" * 500})
    assert subject is not None
    assert len(subject) == MAX_SUBJECT_CHARS == 200
    assert subject.endswith("…")
    exact = "я" * (MAX_SUBJECT_CHARS - len("[!!] "))
    subject2, _ = render("admin.alert_fired", "email", {**ALERT_CTX, "title": exact})
    assert subject2 == f"[!!] {exact}"


def test_body_is_tidied() -> None:
    source = TemplateSource(body="\n\n  first  \r\n\r\n\r\n\r\nsecond   \n\n\n")
    _, body = render_source(source, "telegram", {})
    assert body == "  first\n\nsecond"


def test_body_is_cut_at_the_limit() -> None:
    _, body = render_source(TemplateSource(body="{{ x }}"), "telegram", {"x": "a" * 30000})
    assert len(body) == MAX_BODY_CHARS == 20000
    assert body.endswith("…")
    _, exact = render_source(
        TemplateSource(body="{{ x }}"), "telegram", {"x": "a" * MAX_BODY_CHARS}
    )
    assert exact == "a" * MAX_BODY_CHARS


def test_none_prints_as_nothing() -> None:
    _, body = render_source(TemplateSource(body="[{{ x }}]"), "telegram", {"x": None})
    assert body == "[]"


def test_the_channel_variable_is_provided_and_cannot_be_shadowed() -> None:
    source = TemplateSource(body="{{ channel }}", subject="{{ channel }}")
    assert render_source(source, "telegram", {}) == (None, "telegram")
    assert render_source(source, "email", {"channel": "evil"}) == ("email", "email")


def test_an_email_template_needs_a_subject_and_telegram_does_not() -> None:
    source = TemplateSource(body="x")
    assert render_source(source, "telegram", {}) == (None, "x")
    with pytest.raises(TemplateRenderError, match="needs a subject"):
        render_source(source, "email", {})


def test_unknown_channel_is_a_value_error() -> None:
    with pytest.raises(ValueError, match="unknown template channel"):
        render_source(TemplateSource(body="x"), "sms", {})  # type: ignore[arg-type]


def test_an_override_replaces_the_default() -> None:
    override = TemplateSource(body="ПЕРЕОПРЕДЕЛЕНО {{ title }}", subject="Тема {{ rule }}")
    subject, body = render("admin.alert_fired", "email", ALERT_CTX, source=override)
    assert (subject, body) == ("Тема node_api_down", "ПЕРЕОПРЕДЕЛЕНО Узел de-1: API не отвечает")


def test_the_template_length_limit_applies_to_rendering_too() -> None:
    with pytest.raises(TemplateRenderError, match="too long"):
        render_source(TemplateSource(body="x" * (MAX_TEMPLATE_CHARS + 1)), "telegram", {})
    render_source(TemplateSource(body="x" * MAX_TEMPLATE_CHARS), "telegram", {})


def test_filters_are_available() -> None:
    source = TemplateSource(
        body="{{ n|plural('день', 'дня', 'дней') }} {{ 1790000000|dt_msk }} {{ 3900|duration }}"
    )
    _, body = render_source(source, "telegram", {"n": 3})
    assert body == "дня 21.09.2026 17:13:20 МСК 1 ч 5 мин"


# --- format_duration_ru ------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("seconds", "text"),
    [
        (-100, "меньше минуты"),
        (0, "меньше минуты"),
        (59, "меньше минуты"),
        (60, "1 мин"),
        (119, "1 мин"),
        (120, "2 мин"),
        (3599, "59 мин"),
        (3600, "1 ч"),
        (3660, "1 ч 1 мин"),
        (7500, "2 ч 5 мин"),
        (86399, "23 ч 59 мин"),
        (86400, "1 дн"),
        (86400 + 60, "1 дн"),
        (86400 + 3600, "1 дн 1 ч"),
        (3 * 86400 + 5 * 3600 + 59 * 60, "3 дн 5 ч"),
        (10 * 86400, "10 дн"),
    ],
)
def test_format_duration_ru(seconds: int, text: str) -> None:
    assert format_duration_ru(seconds) == text


# --- validate_template -------------------------------------------------------------------------


def test_a_valid_template_has_no_problems() -> None:
    assert validate_template("Привет, {{ name }}! {{ days_left }} {{ days_word }}") == []
    assert validate_template("{% for l in links %}{{ l.label }}{% endfor %}") == []
    assert validate_template("") == []
    assert validate_template("только текст") == []


def test_syntax_errors_are_reported_in_russian_with_the_line() -> None:
    problems = validate_template("строка 1\n{% if %}")
    assert len(problems) == 1
    assert problems[0].startswith("Синтаксическая ошибка в строке 2")


@pytest.mark.parametrize("source", ["{{ name", "{% for %}", "{{ 1 +* 2 }}", "{% endif %}"])
def test_various_syntax_errors(source: str) -> None:
    problems = validate_template(source)
    assert problems
    assert problems[0].startswith("Синтаксическая ошибка")


def test_unknown_variables_are_listed_sorted() -> None:
    assert validate_template("{{ zzz }} {{ aaa }} {{ name }}") == [
        "Неизвестная переменная «aaa».",
        "Неизвестная переменная «zzz».",
    ]


def test_the_key_narrows_the_known_variables() -> None:
    assert validate_template("{{ rule }}", template_key="admin.alert_fired") == []
    assert validate_template("{{ rule }}", template_key="admin.device_over") == [
        "Неизвестная переменная «rule».",
    ]
    assert validate_template("{{ name }}", template_key="admin.alert_fired") == [
        "Неизвестная переменная «name».",
    ]
    # A key that is not a default template accepts every known variable.
    assert validate_template("{{ rule }} {{ name }}", template_key="user.reminder") == []


def test_loop_variables_are_not_unknown() -> None:
    source = (
        "{% for i in links %}{% for j in links %}{{ i }}{{ j }}{{ loop.index }}"
        "{% endfor %}{% endfor %}"
    )
    assert validate_template(source) == []


def test_the_length_limit() -> None:
    assert validate_template("x" * MAX_TEMPLATE_CHARS) == []
    assert validate_template("x" * (MAX_TEMPLATE_CHARS + 1)) == [
        "Шаблон слишком длинный: максимум 8000 символов."
    ]


def test_a_non_string_source() -> None:
    assert validate_template(None) == ["Шаблон должен быть текстом."]  # type: ignore[arg-type]


def test_runtime_problems_in_the_trial_render_are_reported() -> None:
    assert validate_template("{{ name + 1 }}") == ["Шаблон не удалось выполнить (TypeError)."]
    assert validate_template("{{ 1 / 0 }}") == ["Шаблон не удалось выполнить (ZeroDivisionError)."]
    forbidden = validate_template("{{ name.__class__ }}")
    assert len(forbidden) == 1
    assert "Ошибка" in forbidden[0] or "запрещённая" in forbidden[0]


def test_an_unknown_filter_is_reported() -> None:
    problems = validate_template("{{ name|nonexistent }}")
    assert len(problems) == 1
    assert problems[0].startswith("Ошибка в шаблоне, строка 1")
    assert "nonexistent" in problems[0]


def test_validation_messages_never_contain_sample_values() -> None:
    for problem in validate_template("{{ name + 1 }}"):
        assert "Иван" not in problem


def test_include_is_flagged_even_with_a_dynamic_name() -> None:
    assert validate_template("{% include name %}")


def test_the_regex_for_default_keys_matches_the_shipped_keys() -> None:
    for key in ADMIN_TEMPLATE_KEYS:
        assert re.fullmatch(r"[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+", key)


# --- the restricted template language (resource limits) ---------------------------------------

UNSUPPORTED = [
    # (source, English fragment of the render error, Russian fragment of the validator problem)
    ("{{ title.upper() }}", "function and method calls", "Вызовы функций и методов"),
    ("{{ rule.split('_') }}", "function and method calls", "Вызовы функций и методов"),
    (
        "{% for a in details_lines %}{{ loop(a) }}{% endfor %}",
        "function and method calls",
        "Вызовы",
    ),
    ("{% set x = 1 %}{{ x }}", "assignments", "Присваивание переменных"),
    ("{% set x %}text{% endset %}{{ x }}", "assignments", "Присваивание переменных"),
    ("{% with x = 1 %}{{ x }}{% endwith %}", "assignments", "Присваивание переменных"),
    ("{% macro m() %}x{% endmacro %}", "macros", "Макросы"),
    ("{% filter upper %}x{% endfilter %}", "macros", "Макросы"),
    ("{% include 'x' %}", "including other templates", "Подключение других шаблонов"),
    ("{% extends 'x' %}", "including other templates", "Подключение других шаблонов"),
    ("{% import 'x' as y %}", "including other templates", "Подключение других шаблонов"),
    (
        "{% for a in links %}{% for b in links %}{% for c in links %}x{% endfor %}"
        "{% endfor %}{% endfor %}",
        "loops nested deeper than 2",
        "Циклы вложены глубже 2",
    ),
]


@pytest.mark.parametrize(("source", "english", "russian"), UNSUPPORTED)
def test_unsupported_constructs_are_refused_when_rendering(
    source: str, english: str, russian: str
) -> None:
    with pytest.raises(TemplateRenderError, match=english):
        render_source(TemplateSource(body=source, subject="s"), "telegram", ALERT_CTX)
    # The subject goes through the same checks.
    with pytest.raises(TemplateRenderError, match=english):
        render_source(TemplateSource(body="x", subject=source), "email", ALERT_CTX)


@pytest.mark.parametrize(("source", "english", "russian"), UNSUPPORTED)
def test_unsupported_constructs_are_reported_by_the_validator(
    source: str, english: str, russian: str
) -> None:
    problems = validate_template(source, template_key="admin.alert_fired")
    assert any(russian in problem for problem in problems), problems
    assert all("не поддерживается" in p or "не поддерживаются" in p for p in problems[:1])


def test_two_levels_of_loops_are_still_allowed() -> None:
    source = TemplateSource(
        body="{% for a in details_lines %}{% for b in details_lines %}{{ loop.index }}{% endfor %}"
        "{% endfor %}"
    )
    _, body = render_source(source, "telegram", ALERT_CTX)
    assert body == "1212"
    assert validate_template(source.body, template_key="admin.alert_fired") == []


def test_every_unsupported_construct_is_reported_once_each() -> None:
    problems = validate_template("{{ title.upper() }}{{ rule.lower() }}{% set a = 1 %}")
    assert problems == [
        "Вызовы функций и методов не поддерживаются.",
        "Присваивание переменных ({% set %}, {% with %}) не поддерживается.",
    ]


@pytest.mark.parametrize(
    "source",
    [
        "{{ 'a' * 1001 }}",
        "{{ 1001 * 'a' }}",
        "{{ 'abc' * 334 }}",
        "{{ details_lines * 1000 }}",
        "{{ 'a' * 1000000000 }}",
        "{{ ('a' * 100) * 11 }}",
        "{{ 2 ** 65 }}",
        "{{ 10 ** 100 }}",
        "{{ 9 ** 9 ** 9 ** 9 }}",
        "{{ 100000000000000000000 ** 64 }}",
        "{{ (2 ** 64) * (2 ** 64) * (2 ** 64) * (2 ** 64) * (2 ** 64) * (2 ** 64) * (2 ** 64)"
        " * (2 ** 64) * (2 ** 64) * (2 ** 64) * (2 ** 64) * (2 ** 64) * (2 ** 64) * (2 ** 64)"
        " * (2 ** 64) * (2 ** 64) * (2 ** 64) * (2 ** 64) * (2 ** 64) * (2 ** 64) * (2 ** 64)"
        " * (2 ** 64) * (2 ** 64) * (2 ** 64) * (2 ** 64) * (2 ** 64) * (2 ** 64) * (2 ** 64)"
        " * (2 ** 64) * (2 ** 64) * (2 ** 64) * (2 ** 64) * (2 ** 64) }}",
        "{{ '%1000000000d' % 1 }}",
        "{{ '%s' % title }}",
    ],
)
def test_unbounded_arithmetic_is_refused(source: str) -> None:
    with pytest.raises(TemplateRenderError, match="forbidden operation"):
        render_source(TemplateSource(body=source), "telegram", ALERT_CTX)
    problems = validate_template(source, template_key="admin.alert_fired")
    assert problems == ["В шаблоне есть запрещённая операция."]


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        ("{{ 'a' * 1000 }}", "a" * 1000),
        ("{{ 1000 * 'a' }}", "a" * 1000),
        ("{{ 'ab' * 500 }}", "ab" * 500),
        ("{{ 'a' * 0 }}", ""),
        ("{{ 'a' * -5 }}", ""),
        ("{{ 2 ** 64 }}", str(2**64)),
        ("{{ 3 ** 64 }}", str(3**64)),
        ("{{ 2 ** -2 }}", "0.25"),
        ("{{ 0 ** 0 }}", "1"),
        ("{{ 7 * 6 }}", "42"),
        ("{{ 1000000 * 1000000 }}", str(10**12)),
        ("{{ 2.5 * 2 }}", "5.0"),
        ("{{ 10 % 3 }}", "1"),
        ("{{ 7.5 % 2 }}", "1.5"),
        ("{{ repeat_no * 2 }}", "4"),
    ],
)
def test_ordinary_arithmetic_and_repetition_still_work(source: str, expected: str) -> None:
    ctx = {**ALERT_CTX, "repeat_no": 2}
    _, body = render_source(TemplateSource(body=source), "telegram", ctx)
    assert body == expected[:MAX_BODY_CHARS]


def test_the_integer_size_limit_is_in_bits() -> None:
    # 2**1023 has 1024 bits; two of them make 2048 bits (allowed), a third factor makes 3072.
    fits = TemplateSource(body="{{ (2 ** 63) * (2 ** 63) }}")
    assert render_source(fits, "telegram", ALERT_CTX)[1] == str(2**126)
    ctx = {"a": 2**1023, "b": 2**1023, "c": 2**1025}
    ok = TemplateSource(body="{{ (a * b)|string|length }}")
    assert render_source(ok, "telegram", ctx)[1] == str(len(str(2**2046)))
    too_big = TemplateSource(body="{{ a * c }}")
    with pytest.raises(TemplateRenderError, match="forbidden operation"):
        render_source(too_big, "telegram", ctx)


REMOVED_FILTERS = [
    "center(1000000000)",
    "indent(1000000000)",
    "format(1)",
    "attr('x')",
    "map(attribute='x')",
    "list",
    "tojson",
    "safe",
    "e",
    "escape",
    "wordwrap",
    "urlize",
    "random",
    "sum",
    "sort",
    "batch(2)",
    "replace('a', 'b')",
    "xmlattr",
    "filesizeformat",
]


@pytest.mark.parametrize("flt", REMOVED_FILTERS)
def test_filters_that_allocate_or_reach_for_callables_are_gone(flt: str) -> None:
    source = f"{{{{ title|{flt} }}}}"
    with pytest.raises(TemplateRenderError, match="No filter named"):
        render_source(TemplateSource(body=source), "telegram", ALERT_CTX)
    assert validate_template(source, template_key="admin.alert_fired")[0].startswith(
        "Ошибка в шаблоне, строка 1"
    )


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        ("{{ title|upper }}", "УЗЕЛ DE-1: API НЕ ОТВЕЧАЕТ"),
        ("{{ rule|title }}", "Node_api_down"),
        ("{{ rule|capitalize }}", "Node_api_down"),
        ("{{ title|lower }}", "узел de-1: api не отвечает"),
        ("{{ details_lines|length }}", "2"),
        ("{{ details_lines|count }}", "2"),
        (
            "{{ details_lines|join(' / ') }}",
            "Нет ответа 3 опроса подряд / Последний успешный опрос: 14:02 МСК",
        ),
        ("{{ details_lines|first }}", "Нет ответа 3 опроса подряд"),
        ("{{ details_lines|last }}", "Последний успешный опрос: 14:02 МСК"),
        ("{{ missing|d('нет') }}", "нет"),
        ("{{ rule|truncate(5, True, '…', 0) }}", "node…"),
        ("{{ '  x '|trim }}", "x"),
        ("{{ repeat_no|string }}", "2"),
        ("{{ '5'|int + 1 }}", "6"),
        ("{{ '2.5'|float }}", "2.5"),
        ("{{ -3|abs }}", "3"),
        ("{{ 2.567|round(1) }}", "2.6"),
    ],
)
def test_the_whitelisted_filters_work(source: str, expected: str) -> None:
    ctx = {**ALERT_CTX, "repeat_no": 2}
    _, body = render_source(TemplateSource(body=source), "telegram", ctx)
    assert body == expected


def test_the_filter_whitelist_is_exactly_this() -> None:
    env = render_module._environment()
    assert set(env.filters) == render_module.ALLOWED_FILTERS | {"plural", "dt_msk", "duration"}


def test_a_pathologically_nested_template_is_rejected_not_a_crash() -> None:
    deep = "{{ " + "(" * 3000 + "1" + ")" * 3000 + " }}"
    assert len(deep) < MAX_TEMPLATE_CHARS
    with pytest.raises(TemplateRenderError):
        render_source(TemplateSource(body=deep), "telegram", ALERT_CTX)
    problems = validate_template(deep)
    assert problems
    assert all(isinstance(p, str) and p for p in problems)


def test_a_deeply_nested_loop_chain_does_not_exhaust_the_stack() -> None:
    source = "{% for a in links %}" * 200 + "x" + "{% endfor %}" * 200
    # Either the parser gives up (recursion limit) or the checker names the nesting: no crash.
    assert validate_template(source) in (
        ["Циклы вложены глубже 2 уровней: это не поддерживается."],
        ["Шаблон слишком сложный: слишком много вложенных скобок."],
    )
    with pytest.raises(TemplateRenderError):
        render_source(TemplateSource(body=source), "telegram", ALERT_CTX)


# --- bounds of the sandbox arithmetic (mutation checks) ----------------------------------------


def _check(operator: str, left: Any, right: Any) -> None:
    render_module._check_binop(operator, left, right)


def test_the_integer_product_bound_is_2048_bits() -> None:
    _check("*", 2**1023, 2**1023)  # 1024 + 1024 bits: allowed
    with pytest.raises(SecurityError):
        _check("*", 2**1023, 2**1024)  # 1024 + 1025 bits


def test_the_power_bound_is_2048_bits_and_an_exponent_of_64() -> None:
    _check("**", 2**63, 32)  # 64 bits * 32 = 2048: allowed
    with pytest.raises(SecurityError):
        _check("**", 2**63, 33)
    _check("**", 2, 64)
    with pytest.raises(SecurityError):
        _check("**", 2, 65)


def test_negative_factors_and_exponents_never_trip_the_bounds() -> None:
    # A negative repeat count gives an empty sequence, a negative power a tiny float.
    _check("*", "x" * 2000, -1)
    _check("*", -1, "x" * 2000)
    _check("*", [1] * 2000, -5)
    _check("**", 2**2100, -1)


def test_the_sequence_repeat_bound_is_a_thousand_items() -> None:
    _check("*", "x" * 10, 100)
    with pytest.raises(SecurityError):
        _check("*", "x" * 10, 101)
    _check("*", 100, "x" * 10)
    with pytest.raises(SecurityError):
        _check("*", 101, "x" * 10)


def test_string_formatting_with_percent_is_refused_but_integer_modulo_is_not() -> None:
    _check("%", 7, 3)
    with pytest.raises(SecurityError):
        _check("%", "%s", 3)


def test_error_messages_are_cut_at_exactly_200_characters() -> None:
    assert len(render_module.redact_message("x" * 200)) == 200
    assert len(render_module.redact_message("x " * 400)) == 200
    assert render_module.redact_message("a\n b\t c") == "a b c"


def test_indented_block_tags_leave_no_indentation_in_the_output() -> None:
    source = TemplateSource(body="  {% if x %}\nvalue\n  {% endif %}\n")
    assert render_source(source, "telegram", {"x": True}) == (None, "value")


def test_one_trailing_newline_of_the_source_is_not_kept() -> None:
    assert render_source(TemplateSource(body="value\n"), "telegram", {}) == (None, "value")
    subject, _ = render_source(TemplateSource(body="b", subject="тема\n"), "email", {})
    assert subject == "тема"


# --- the editor's sample values ---------------------------------------------------------------


def test_the_digest_sample_counts_are_consistent() -> None:
    sample = sample_context("admin.digest")
    for name in ("expiring_today", "expiring_tomorrow", "expired_yesterday", "overages", "alerts"):
        assert sample[f"{name}_total"] == len(sample[name]) + sample[f"{name}_more"]
        assert sample[f"{name}_more"] == 0


def test_the_sample_values_shown_in_the_editor_preview() -> None:
    fired = sample_context("admin.alert_fired")
    assert (fired["repeat_no"], fired["transitions"]) == (1, 1)
    assert sample_context("admin.alert_repeat")["repeat_no"] == 2
    assert sample_context("admin.device_over")["episode_id"] == 7
    assert sample_context(None)["days_left"] == 1
