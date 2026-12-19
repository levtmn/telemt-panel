"""Template validation, preview and storage of ``domain.notify_config`` (design 8.5)."""

from __future__ import annotations

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from mtpanel.channels.render import (
    MAX_SUBJECT_CHARS,
    MAX_TEMPLATE_CHARS,
    USER_VARIABLES,
    load_default,
)
from mtpanel.db.models import AuditLog, NotificationTemplate
from mtpanel.domain import notify_config as nc
from mtpanel.domain import outbox
from mtpanel.domain.errors import NotFound
from mtpanel.domain.user_notices import user_context

ACTOR = "admin:1"
NOW = 1_800_000_000
ALL_PAIRS = [(key, ch) for key, channels in nc.TEMPLATE_CHANNELS.items() for ch in channels]


def problems(key: str, channel: str, subject: str | None, body: str) -> list[str]:
    return nc.validate_template_text(key, channel, subject, body)


# --- the catalog ------------------------------------------------------------------------------


def test_the_catalog_has_every_key_with_its_channels() -> None:
    assert len(ALL_PAIRS) == 18
    assert nc.TEMPLATE_CHANNELS["user.reminder"] == ("email",)
    assert nc.TEMPLATE_CHANNELS["admin.alert_fired"] == ("telegram", "email")
    assert set(nc.TEMPLATE_TITLES) == set(nc.TEMPLATE_CHANNELS)


@pytest.mark.parametrize(
    ("key", "channel", "known"),
    [
        ("user.reminder", "email", True),
        ("user.reminder", "telegram", False),
        ("admin.digest", "telegram", True),
        ("admin.digest", "sms", False),
        ("nope.key", "email", False),
        ("../../etc/passwd", "email", False),
        ("", "email", False),
        ("user.reminder\n", "email", False),
    ],
)
def test_known_template(key: str, channel: str, known: bool) -> None:
    assert nc.known_template(key, channel) is known


def test_variables_of_a_user_template_are_the_design_list_plus_channel() -> None:
    names = [v.name for v in nc.template_variables("user.reminder")]
    assert set(names) == set(USER_VARIABLES) | {"channel"}
    assert names[:-1] == sorted(names[:-1])
    assert all(v.help for v in nc.template_variables("user.reminder"))


def test_variables_of_an_admin_template_are_its_own() -> None:
    names = {v.name for v in nc.template_variables("admin.notify_failed")}
    assert {"notification_id", "error", "channel"} <= names
    assert "days_left" not in names


# --- validation: accepted ---------------------------------------------------------------------


@pytest.mark.parametrize(("key", "channel"), ALL_PAIRS)
def test_every_packaged_default_is_acceptable(key: str, channel: str) -> None:
    default = load_default(key)
    subject = default.subject.strip() if channel == "email" and default.subject else None
    assert problems(key, channel, subject, default.body) == []


def test_a_simple_user_template_is_accepted() -> None:
    assert (
        problems("user.reminder", "email", "Срок: {{ expires_date }}", "Привет, {{ name }}!") == []
    )


def test_a_conditional_on_an_optional_field_is_accepted() -> None:
    body = (
        "{% if admin_contact %}Контакт: {{ admin_contact }}"
        "{% else %}Спросите у администратора{% endif %}"
    )
    assert problems("user.expired", "email", "Срок истёк", body) == []


def test_a_telegram_template_ignores_the_subject() -> None:
    assert (
        problems("admin.digest", "telegram", "bad\nsubject {{ nope", "Сводка {{ day_text }}") == []
    )


# --- validation: each reject class ------------------------------------------------------------


@pytest.mark.parametrize("body", ["", "   ", "\n\n", "\t"])
def test_an_empty_body_is_rejected(body: str) -> None:
    assert problems("user.reminder", "email", "S", body) == [
        "Текст сообщения не может быть пустым."
    ]


def test_body_length_boundary() -> None:
    at_limit = "я" * MAX_TEMPLATE_CHARS
    assert problems("user.reminder", "email", "S", at_limit) == []
    over = problems("user.reminder", "email", "S", at_limit + "я")
    assert len(over) == 1
    assert "слишком длинный" in over[0]


def test_subject_length_boundary() -> None:
    assert problems("user.reminder", "email", "s" * MAX_SUBJECT_CHARS, "x") == []
    over = problems("user.reminder", "email", "s" * (MAX_SUBJECT_CHARS + 1), "x")
    assert len(over) == 1
    assert "слишком длинная" in over[0]


@pytest.mark.parametrize(
    "subject",
    ["a\nb", "a\rb", "a\r\nb", "a\n", "\nb", "a b", "a b", "a\x85b", "a\x0bb", "a\x0cb"],
)
def test_line_breaks_in_an_email_subject_are_rejected(subject: str) -> None:
    result = problems("user.reminder", "email", subject, "x")
    assert result == ["Тема письма должна быть в одну строку: уберите переводы строк."]


@pytest.mark.parametrize("subject", ["a\x00b", "a\x07b", "a\x7fb", "a\x9fb"])
def test_other_control_characters_in_a_subject_are_rejected(subject: str) -> None:
    assert problems("user.reminder", "email", subject, "x") == [
        "В теме письма есть недопустимые управляющие символы."
    ]


@pytest.mark.parametrize("subject", [None, "", "   "])
def test_an_email_template_needs_a_subject(subject: str | None) -> None:
    assert problems("user.reminder", "email", subject, "x") == ["Тема письма не может быть пустой."]


@pytest.mark.parametrize("body", ["a\x00b", "a\x07b", "a\x1bb", "a\x7fb"])
def test_control_characters_in_a_body_are_rejected(body: str) -> None:
    assert problems("user.reminder", "email", "S", body) == [
        "В тексте сообщения есть недопустимые управляющие символы."
    ]


def test_tabs_and_line_breaks_in_a_body_are_fine() -> None:
    assert problems("user.reminder", "email", "S", "a\tb\r\nc\nd") == []


@pytest.mark.parametrize(
    ("key", "channel"),
    [("nope.key", "email"), ("user.reminder", "telegram"), ("user.reminder", "sms"), ("", "")],
)
def test_an_unknown_template_or_channel_is_rejected(key: str, channel: str) -> None:
    assert problems(key, channel, "S", "x") == ["Неизвестный шаблон или канал."]


def test_an_unknown_variable_is_rejected_with_its_name() -> None:
    result = problems("user.reminder", "email", "S", "Привет, {{ nickname }}")
    assert result == ["Текст: Неизвестная переменная «nickname»."]


def test_an_unknown_variable_in_the_subject_is_rejected() -> None:
    result = problems("user.reminder", "email", "Привет {{ nickname }}", "x")
    assert result == ["Тема: Неизвестная переменная «nickname»."]


def test_a_user_template_cannot_use_an_admin_variable() -> None:
    result = problems("user.reminder", "email", "S", "{{ alert_id }}")
    assert result == ["Текст: переменная «alert_id» недоступна в этом шаблоне."]


def test_an_admin_template_cannot_use_a_user_variable() -> None:
    result = problems("admin.digest", "telegram", None, "{{ days_left }}")
    assert result == ["Текст: Неизвестная переменная «days_left»."]


def test_the_channel_variable_is_available() -> None:
    assert problems("user.reminder", "email", "S", "{{ channel }}") == []


def test_a_syntax_error_names_the_line() -> None:
    result = problems("user.reminder", "email", "S", "one\ntwo\n{% if name %}\nfour")
    assert len(result) == 1
    assert result[0].startswith("Текст: Синтаксическая ошибка в строке 4")


def test_an_unclosed_variable_is_a_syntax_error() -> None:
    result = problems("user.reminder", "email", "S", "{{ name")
    assert result
    assert "Синтаксическая ошибка в строке 1" in result[0]


def test_an_unknown_filter_is_rejected() -> None:
    assert problems("user.reminder", "email", "S", "{{ name|nosuchfilter }}")


@pytest.mark.parametrize(
    "body",
    [
        "{{ 'x'.upper() }}",
        "{% set x = 1 %}{{ x }}",
        "{% macro m() %}x{% endmacro %}",
        "{% include 'user.reminder.body.j2' %}",
        "{% extends 'base.html' %}",
        "{% import 'x' as y %}",
        "{% from 'x' import y %}",
        "{% for a in links %}{% for b in links %}{% for c in links %}x{% endfor %}"
        "{% endfor %}{% endfor %}",
    ],
)
def test_forbidden_constructs_are_rejected(body: str) -> None:
    assert problems("user.reminder", "email", "S", body)


@pytest.mark.parametrize(
    "body",
    [
        "{{ links[0].url }}",  # links is empty in production
        "{{ plan_name|first }}",
        "{{ 1/0 }}",
    ],
)
def test_a_template_that_fails_on_the_production_shape_is_rejected(body: str) -> None:
    result = problems("user.reminder", "email", "S", body)
    assert result
    assert not any("Traceback" in line for line in result)


@pytest.mark.parametrize(
    "body",
    [
        "{% if name %}   {% endif %}",
        "{% if days_left > 99999 %}x{% endif %}",
    ],
)
def test_a_message_that_renders_empty_is_rejected(body: str) -> None:
    assert problems("user.reminder", "email", "S", body) == [
        "Сообщение получилось пустым: проверьте условия в шаблоне."
    ]


def test_a_subject_that_renders_empty_is_rejected() -> None:
    result = problems("user.reminder", "email", "{% if days_left > 99999 %}x{% endif %}", "x")
    assert result == ["Тема письма получилась пустой: проверьте условия в теме."]


@pytest.mark.parametrize(
    "text",
    [
        "00112233445566778899aabbccddeeff",
        "ee00112233445566778899aabbccddeeff7777",
        "token: abcdef",
        "Authorization: Bearer abc123",
        "password=hunter2",
    ],
)
def test_text_that_looks_like_a_secret_is_rejected(text: str) -> None:
    for subject, body in ((None, text), (text, "x")):
        result = problems("user.reminder", "email", subject or "S", body)
        assert len(result) == 1
        assert "похоже на секрет" in result[0]


# --- sandbox escapes --------------------------------------------------------------------------

ESCAPES = [
    "{{ ''.__class__ }}",
    "{{ ''.__class__.__mro__ }}",
    "{{ ().__class__.__bases__[0].__subclasses__() }}",
    "{{ name.__class__ }}",
    "{{ name.__class__.__init__.__globals__ }}",
    "{{ links.__class__ }}",
    "{{ name['__class__'] }}",
    "{{ name|attr('__class__') }}",
    "{{ self }}",
    "{{ self._TemplateReference__context }}",
    "{{ config }}",
    "{{ cycler }}",
    "{{ joiner }}",
    "{{ namespace }}",
    "{{ lipsum }}",
    "{{ dict }}",
    "{{ range }}",
    "{{ request }}",
    "{{ loop }}",
    "{{ __builtins__ }}",
    "{{ __import__ }}",
    "{{ get_flashed_messages }}",
    "{{ url_for }}",
    "{% import 'os' as os %}",
    "{% from 'os' import system %}",
    "{% include '/etc/passwd' %}",
    "{% extends '/etc/passwd' %}",
    "{{ lipsum.__globals__ }}",
    "{{ cycler.__init__.__globals__ }}",
    "{{ ''.join.__self__ }}",
    "{% for i in range(10**9) %}x{% endfor %}",
    "{% for i in range(10**9)|list %}x{% endfor %}",
    "{{ 'a' * 10**9 }}",
    "{{ 10**1000 }}",
    "{{ 9**999 }}",
    "{{ '%s' % name }}",
    "{{ '%999999999d' % 1 }}",
    "{{ name * 1000000 }}",
    "{{ '{0.__class__}'.format(name) }}",
    "{{ name|format('x') }}",
    "{{ name|center(99999999) }}",
    "{{ name|indent(99999999) }}",
    "{{ name|map('upper') }}",
    "{{ name|tojson }}",
    "{{ name|safe }}",
    "{{ name|urlize }}",
    "{{ name|xmlattr }}",
    "{{ name|dictsort }}",
    "{{ name|sum }}",
    "{{ links|map(attribute='url')|list }}",
    "{{ links|selectattr('url') }}",
    "{{ links|sort(attribute='__class__') }}",
]


@pytest.mark.parametrize("body", ESCAPES)
@pytest.mark.parametrize("key", ["user.reminder", "admin.alert_fired"])
def test_sandbox_escape_payloads_are_rejected(key: str, body: str) -> None:
    channel = "telegram" if key.startswith("admin") else "email"
    result = problems(key, channel, "S", body)
    assert result, body
    assert all(isinstance(line, str) and line for line in result)


@pytest.mark.parametrize("subject", ["{{ ''.__class__ }}", "{{ config }}", "{{ 'a' * 10**9 }}"])
def test_escape_payloads_in_the_subject_are_rejected(subject: str) -> None:
    assert problems("user.reminder", "email", subject, "x")


def test_deeply_nested_input_gives_a_message_not_an_exception() -> None:
    deep = "{{ " + "(" * 20000 + "1" + ")" * 20000 + " }}"
    assert problems("user.reminder", "email", "S", deep[:MAX_TEMPLATE_CHARS]) != []
    nested = "{% if name %}" * 3000
    assert problems("user.reminder", "email", "S", nested[:MAX_TEMPLATE_CHARS])


def test_a_loop_over_a_bounded_list_is_fine() -> None:
    body = "{% for link in links %}{{ link.label }}\n{% endfor %}Конец"
    assert problems("user.reminder", "email", "S", body) == []


# --- preview ----------------------------------------------------------------------------------


def test_preview_renders_the_sample() -> None:
    preview = nc.build_preview(
        "user.reminder", "email", "Срок до {{ expires_date }}", "Привет, {{ name }}"
    )
    assert preview.ok
    assert preview.subject == "Срок до 6 октября 2026"
    assert preview.body == "Привет, Иван Петров"
    assert preview.problems == ()


def test_preview_of_telegram_has_no_subject() -> None:
    preview = nc.build_preview("admin.digest", "telegram", "ignored", "Сводка {{ day_text }}")
    assert preview.ok
    assert preview.subject is None
    assert preview.body == "Сводка 6 октября 2026"


def test_preview_links_are_masked() -> None:
    preview = nc.build_preview(
        "user.reminder",
        "email",
        "S",
        "Ссылки: {% for l in links %}{{ l.url }} {{ l.https_url }}{% endfor %}",
    )
    assert preview.ok
    assert preview.body is not None
    assert (
        preview.body.count("secret=***") == 4
    )  # two sample links, masked once more by the preview
    assert "ee3f" not in preview.body


def test_preview_reports_problems_instead_of_raising() -> None:
    preview = nc.build_preview("user.reminder", "email", "S", "{{ nope }}")
    assert not preview.ok
    assert preview.body is None
    assert preview.subject is None
    assert preview.problems == ("Текст: Неизвестная переменная «nope».",)


def test_preview_does_not_echo_html() -> None:
    preview = nc.build_preview("user.reminder", "email", "S", "<script>alert(1)</script>{{ name }}")
    assert preview.body == "<script>alert(1)</script>Иван Петров"  # escaping is the page's job


@pytest.mark.parametrize("body", ESCAPES)
def test_preview_of_an_escape_payload_is_a_problem_not_an_error(body: str) -> None:
    preview = nc.build_preview("user.reminder", "email", "S", body)
    assert not preview.ok
    assert preview.problems


@settings(
    derandomize=True, max_examples=120, deadline=None, suppress_health_check=list(HealthCheck)
)
@given(
    body=st.text(alphabet=st.sampled_from(list("{}%# ()[]'\".|_ab\nx1*+-/")), max_size=300),
    subject=st.one_of(st.none(), st.text(max_size=60)),
)
def test_property_preview_and_validation_never_raise(body: str, subject: str | None) -> None:
    preview = nc.build_preview("user.reminder", "email", subject, body)
    assert preview.ok == (not preview.problems)
    if preview.ok:
        assert isinstance(preview.body, str)
        assert isinstance(preview.subject, str)
        assert "\n" not in preview.subject
        assert "\r" not in preview.subject
    assert (nc.validate_template_text("user.reminder", "email", subject, body) == []) == preview.ok


# --- storage ----------------------------------------------------------------------------------


async def audit_rows(session: AsyncSession, action: str) -> list[AuditLog]:
    rows = await session.scalars(select(AuditLog).where(AuditLog.action == action))
    return list(rows)


async def test_listing_marks_only_edited_pairs(session: AsyncSession) -> None:
    rows = await nc.list_templates(session)
    assert [(r.key, r.channel) for r in rows] == ALL_PAIRS
    assert not any(r.overridden or r.updated_at for r in rows)
    await nc.save_template(
        session,
        actor=ACTOR,
        key="user.expired",
        channel="email",
        subject="Срок",
        body="Текст",
        now=NOW,
    )
    rows = await nc.list_templates(session)
    edited = [r for r in rows if r.overridden]
    assert [(r.key, r.channel, r.updated_at) for r in edited] == [("user.expired", "email", NOW)]


async def test_a_mirror_row_with_is_default_does_not_count_as_an_edit(
    session: AsyncSession,
) -> None:
    session.add(
        NotificationTemplate(
            key="user.expired",
            channel="email",
            subject="s",
            body="b",
            is_default=True,
            updated_at=5,
        )
    )
    await session.flush()
    view = await nc.get_template(session, "user.expired", "email")
    assert view.overridden is False
    assert view.body == load_default("user.expired").body
    assert not any(r.overridden for r in await nc.list_templates(session))


async def test_get_template_shows_default_and_current(session: AsyncSession) -> None:
    default = load_default("user.reminder")
    view = await nc.get_template(session, "user.reminder", "email")
    assert (view.overridden, view.updated_at) == (False, None)
    assert view.body == default.body
    assert view.default_body == default.body
    assert default.subject is not None
    assert view.subject == default.subject.strip() == view.default_subject
    assert "\n" not in (view.subject or "")
    telegram = await nc.get_template(session, "admin.digest", "telegram")
    assert telegram.subject is None
    assert telegram.default_subject is None


async def test_save_stores_audits_lengths_and_changes_the_view(session: AsyncSession) -> None:
    await nc.save_template(
        session,
        actor=ACTOR,
        key="user.reminder",
        channel="email",
        subject="  Тема {{ name }}  ",
        body="Привет\r\n{{ name }}\r\n\r\n",
        now=NOW,
    )
    row = await session.get(NotificationTemplate, ("user.reminder", "email"))
    assert row is not None
    assert (row.subject, row.body, row.is_default, row.updated_at) == (
        "Тема {{ name }}",
        "Привет\n{{ name }}",
        False,
        NOW,
    )
    view = await nc.get_template(session, "user.reminder", "email")
    assert view.overridden
    assert view.updated_at == NOW
    assert view.body == "Привет\n{{ name }}"
    (entry,) = await audit_rows(session, "template.update")
    assert entry.actor == ACTOR
    assert entry.entity_type == "notification_template"
    assert entry.diff_json is not None
    assert '"body_len":' + str(len("Привет\n{{ name }}")) in entry.diff_json
    assert '"subject_len":' + str(len("Тема {{ name }}")) in entry.diff_json
    assert "Привет" not in entry.diff_json
    assert "Тема" not in entry.diff_json
    assert "Привет" not in (entry.summary or "")


async def test_a_second_save_updates_the_same_row(session: AsyncSession) -> None:
    for text, stamp in (("первый", NOW), ("второй", NOW + 60)):
        await nc.save_template(
            session,
            actor=ACTOR,
            key="admin.digest",
            channel="telegram",
            subject=None,
            body=text,
            now=stamp,
        )
    rows = list(await session.scalars(select(NotificationTemplate)))
    assert [(r.body, r.updated_at, r.subject) for r in rows] == [("второй", NOW + 60, None)]
    assert len(await audit_rows(session, "template.update")) == 2


async def test_an_invalid_save_writes_nothing(session: AsyncSession) -> None:
    with pytest.raises(nc.TemplateInvalid) as caught:
        await nc.save_template(
            session,
            actor=ACTOR,
            key="user.reminder",
            channel="email",
            subject="S",
            body="{{ nope }}",
            now=NOW,
        )
    assert caught.value.problems == ["Текст: Неизвестная переменная «nope»."]
    assert str(caught.value) == caught.value.problems[0]
    assert list(await session.scalars(select(NotificationTemplate))) == []
    assert await audit_rows(session, "template.update") == []


async def test_save_to_an_unknown_pair_is_not_found(session: AsyncSession) -> None:
    with pytest.raises(NotFound):
        await nc.save_template(
            session,
            actor=ACTOR,
            key="user.reminder",
            channel="telegram",
            subject=None,
            body="x",
            now=NOW,
        )
    with pytest.raises(NotFound):
        await nc.get_template(session, "no.such", "email")
    with pytest.raises(NotFound):
        await nc.reset_template(session, actor=ACTOR, key="no.such", channel="email", now=NOW)


async def test_reset_restores_the_default(session: AsyncSession) -> None:
    await nc.save_template(
        session,
        actor=ACTOR,
        key="user.expired",
        channel="email",
        subject="Срок",
        body="Мой текст",
        now=NOW,
    )
    assert await outbox._template_override(session, "user.expired", "email") is not None
    assert await nc.reset_template(
        session, actor=ACTOR, key="user.expired", channel="email", now=NOW + 1
    )
    view = await nc.get_template(session, "user.expired", "email")
    assert view.overridden is False
    assert view.body == load_default("user.expired").body
    assert await outbox._template_override(session, "user.expired", "email") is None
    (entry,) = await audit_rows(session, "template.reset")
    assert entry.diff_json is not None
    assert "Мой текст" not in entry.diff_json
    assert '"body_len":' + str(len("Мой текст")) in entry.diff_json


async def test_reset_without_an_override_does_nothing(session: AsyncSession) -> None:
    assert not await nc.reset_template(
        session, actor=ACTOR, key="user.expired", channel="email", now=NOW
    )
    assert await audit_rows(session, "template.reset") == []


async def test_reset_leaves_the_other_channel_alone(session: AsyncSession) -> None:
    for channel, subject in (("telegram", None), ("email", "Тема")):
        await nc.save_template(
            session,
            actor=ACTOR,
            key="admin.digest",
            channel=channel,
            subject=subject,
            body="x",
            now=NOW,
        )
    await nc.reset_template(session, actor=ACTOR, key="admin.digest", channel="telegram", now=NOW)
    assert (await nc.get_template(session, "admin.digest", "email")).overridden
    assert not (await nc.get_template(session, "admin.digest", "telegram")).overridden


# --- the effect: an edited template reaches the outbox ----------------------------------------


def user_ctx() -> dict[str, object]:
    return user_context(username="ivan", display_name="Иван", expires_at=None, now=NOW)


async def enqueue_user(session: AsyncSession, dedup: str) -> tuple[str | None, str]:
    row = await outbox.enqueue(
        session,
        channel="email_user",
        template_key="user.reminder",
        context=user_ctx(),
        dedup_key=dedup,
        recipient="ivan@example.com",
        now=NOW,
    )
    assert row is not None
    return row.subject, row.body


async def test_an_edited_template_is_used_by_enqueue_and_a_reset_undoes_it(
    session: AsyncSession,
) -> None:
    default_subject, default_body = await enqueue_user(session, "t:before")
    await nc.save_template(
        session,
        actor=ACTOR,
        key="user.reminder",
        channel="email",
        subject="НОВАЯ тема для {{ name }}",
        body="НОВЫЙ текст, {{ name }}!",
        now=NOW,
    )
    subject, body = await enqueue_user(session, "t:edited")
    assert subject == "НОВАЯ тема для Иван"
    assert body == "НОВЫЙ текст, Иван!"
    assert (subject, body) != (default_subject, default_body)
    await nc.reset_template(session, actor=ACTOR, key="user.reminder", channel="email", now=NOW)
    assert await enqueue_user(session, "t:after") == (default_subject, default_body)


async def test_an_edit_does_not_change_messages_already_queued(session: AsyncSession) -> None:
    before = await enqueue_user(session, "t:queued")
    await nc.save_template(
        session,
        actor=ACTOR,
        key="user.reminder",
        channel="email",
        subject="Другая",
        body="Другой",
        now=NOW,
    )
    from mtpanel.db.models import Notification

    stored = await session.scalar(select(Notification).where(Notification.dedup_key == "t:queued"))
    assert stored is not None
    assert (stored.subject, stored.body) == before


async def test_an_edited_admin_template_reaches_the_telegram_message(session: AsyncSession) -> None:
    await nc.save_template(
        session,
        actor=ACTOR,
        key="admin.notify_failed",
        channel="telegram",
        subject=None,
        body="СБОЙ {{ notification_id }}: {{ error }}",
        now=NOW,
    )
    row = await outbox.enqueue(
        session,
        channel="tg_admin",
        template_key="admin.notify_failed",
        context=sample_failed(),
        dedup_key="t:admin",
        recipient="123",
        now=NOW,
    )
    assert row is not None
    assert row.body == "СБОЙ 41: SMTP error 550: mailbox unavailable"


def sample_failed() -> dict[str, object]:
    from mtpanel.channels.render import sample_context

    return sample_context("admin.notify_failed")


async def test_saving_over_a_mirror_row_turns_it_into_an_override(session: AsyncSession) -> None:
    session.add(
        NotificationTemplate(
            key="user.expired",
            channel="email",
            subject="s",
            body="b",
            is_default=True,
            updated_at=5,
        )
    )
    await session.flush()
    await nc.save_template(
        session,
        actor=ACTOR,
        key="user.expired",
        channel="email",
        subject="Тема",
        body="Текст",
        now=NOW,
    )
    assert (await nc.get_template(session, "user.expired", "email")).overridden is True
    assert await outbox._template_override(session, "user.expired", "email") is not None


async def test_resetting_a_mirror_row_reports_nothing_removed_and_audits_nothing(
    session: AsyncSession,
) -> None:
    session.add(
        NotificationTemplate(
            key="user.expired",
            channel="email",
            subject="s",
            body="b",
            is_default=True,
            updated_at=5,
        )
    )
    await session.flush()
    removed = await nc.reset_template(
        session, actor=ACTOR, key="user.expired", channel="email", now=NOW
    )
    assert removed is False
    assert await audit_rows(session, "template.reset") == []
