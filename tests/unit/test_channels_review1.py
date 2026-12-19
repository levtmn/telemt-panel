"""Independent review 1 of the channels and the template sandbox (SSTI, headers, tokens)."""

from __future__ import annotations

import logging
import tracemalloc
from types import SimpleNamespace
from typing import Any

import aiosmtplib
import pytest
from jinja2.exceptions import TemplateRuntimeError

from mtpanel.channels import ChannelError, build_channels, render
from mtpanel.channels import email as mail
from mtpanel.channels.render import (
    MAX_BODY_CHARS,
    MAX_RENDER_CHARS,
    TemplateRenderError,
    TemplateSource,
    render_source,
    sample_context,
    validate_template,
)
from tests.unit.test_outbox_support import FAKE_SECRET, FAKE_TOKEN

ALERT = sample_context("admin.alert_fired")


def body_of(source: str, **context: Any) -> str:
    return render_source(TemplateSource(body=source, subject="s"), "email", {**ALERT, **context})[1]


# --- the validator must never raise --------------------------------------------------------------


@pytest.mark.parametrize(
    "source",
    [
        "{{ title" + ".x" * 3000 + " }}",
        "{{ title" + "[0]" * 2500 + " }}",
        "{{ title" + "|d" * 2500 + " }}",
        "{{ " + "1 if 1 else " * 600 + "2 }}",
        "{{ " + "1 and " * 1300 + "2 }}",
        "{{ " + "(" * 3000 + "1" + ")" * 3000 + " }}",
        "{% if 1 %}" * 700 + "x" + "{% endif %}",
    ],
    ids=["attrs", "indexes", "filters", "ternaries", "ands", "parens", "ifs"],
)
def test_validate_template_reports_a_pathologically_deep_template_instead_of_crashing(
    source: str,
) -> None:
    problems = validate_template(source)
    assert problems  # rejected, in Russian, without a RecursionError reaching the editor
    assert all(isinstance(p, str) and p for p in problems)


def test_a_deep_template_is_a_render_error_not_a_crash() -> None:
    with pytest.raises(TemplateRenderError):
        body_of("{{ title" + ".x" * 3000 + " }}")


# --- template injection: payloads must be inert --------------------------------------------------

PAYLOADS = [
    "{{ ''.__class__.__mro__[1].__subclasses__() }}",
    "{{ title.__class__ }}",
    "{{ title['__class__'] }}",
    "{{ title|attr('__class__') }}",
    "{{ self.__dict__ }}",
    "{{ self._TemplateReference__context }}",
    "{{ config }}",
    "{{ request.application.__globals__ }}",
    "{{ lipsum.__globals__ }}",
    "{{ cycler.__init__.__globals__ }}",
    "{{ namespace }}",
    "{{ range(10) }}",
    "{{ dict(a=1) }}",
    "{{ '{0.__class__}'.format(title) }}",
    "{{ '%s' % title }}",
    "{{ '%(a)s' % {'a': 1} }}",
    "{{ title|format(1) }}",
    "{{ title.__init__ }}",
    "{{ details_lines.__class__ }}",
    "{{ details_lines.append }}",
    "{{ loop.__class__.__init__.__globals__ }}",
    "{{ (10**60)**60 }}",
    "{{ 'a' * 10**9 }}",
    "{{ [1] * 10**9 }}",
    "{{ title * 100000 }}",
    "{% set x = 1 %}{{ x }}",
    "{% include '/etc/passwd' %}",
    "{% extends 'x' %}",
    "{% import 'os' as os %}",
    "{% for i in range(10**9) %}x{% endfor %}",
    "{% macro m() %}{{ m() }}{% endmacro %}{{ m() }}",
    "{% for a in details_lines %}{% for b in details_lines %}{% for c in details_lines %}x"
    "{% endfor %}{% endfor %}{% endfor %}",
    "{{ title|map('upper') }}",
    "{{ details_lines|map('attr', '__class__') }}",
    "{{ details_lines|join(attribute='__class__') }}",
    "{{ details_lines|join('', '__class__') }}",
    "{{ title|tojson }}",
    "{{ title|safe }}",
    "{{ 1/0 }}",
]
LEAK_MARKERS = ("<class", "subclasses", "__globals__", "<module", "builtins", "/etc/passwd")


@pytest.mark.parametrize("payload", PAYLOADS)
def test_template_injection_payloads_are_rejected_or_inert(payload: str) -> None:
    with pytest.raises(TemplateRenderError) as caught:
        body_of(payload)
    assert not any(marker in str(caught.value) for marker in LEAK_MARKERS)
    assert validate_template(payload)  # the editor refuses it as well


@pytest.mark.parametrize(
    "value",
    [
        "{{ 7*7 }}",
        "{% if 1 %}X{% endif %}",
        "${7*7}",
        "#{7*7}",
        "{{ config }}",
        "{{ ''.__class__ }}",
        "{{ self }}",
        "%s %(a)s {0.__class__} {title}",
    ],
)
def test_context_values_are_never_evaluated(value: str) -> None:
    assert body_of("{{ title }}", title=value) == value
    assert render_source(
        TemplateSource(body="x", subject="{{ title }}"), "email", {"title": value}
    )[0] == " ".join(value.split())


def test_the_channel_variable_cannot_be_shadowed_by_the_context() -> None:
    assert body_of("{{ channel }}", channel="evil") == "email"


# --- bounded cost --------------------------------------------------------------------------------


def test_a_loop_over_a_long_value_does_not_build_a_huge_string() -> None:
    title = "x" * 5000
    tracemalloc.start()
    try:
        out = body_of("{% for a in title %}{{ title }}{% endfor %}", title=title)
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert len(out) == MAX_BODY_CHARS  # cut, not complete (the full text is 25 million characters)
    assert peak < 8 * 1024 * 1024  # the full text would take 25 MB
    assert MAX_RENDER_CHARS == 4 * MAX_BODY_CHARS


def test_the_validator_survives_the_same_loop() -> None:
    assert validate_template("{% for a in alerts %}{{ alerts }}{% endfor %}") == []


# --- control characters --------------------------------------------------------------------------


@pytest.mark.parametrize(
    "junk", ["\x00", "\x07", "\x1b", "\x7f", "\x85", "\u2028", "\u2029", "\r", "\n"]
)
def test_a_control_character_in_a_context_value_never_reaches_the_subject(junk: str) -> None:
    subject, _ = render_source(
        TemplateSource(body="b", subject="а{{ title }}б"), "email", {"title": f"x{junk}y"}
    )
    assert subject is not None
    assert not any(
        ord(ch) < 32 or 0x7F <= ord(ch) <= 0x9F or ch in "\u2028\u2029" for ch in subject
    )
    assert subject.startswith("аx")
    assert subject.endswith("yб")


async def test_such_a_subject_is_deliverable_by_the_e_mail_channel() -> None:
    subject, body = render_source(
        TemplateSource(body="b", subject="{{ title }}"), "email", {"title": "уз\x07ел\x00 1"}
    )
    sent: list[Any] = []

    async def spy(message: Any, /, **kwargs: Any) -> None:
        sent.append(message)

    smtp = SimpleNamespace(
        host="smtp.example.com", port=587, starttls=True, user=None, from_addr="p@example.com"
    )
    assert subject is not None
    await mail.send(smtp, None, "a@example.com", subject, body, smtp_send=spy)
    assert len(sent) == 1
    assert sent[0]["Subject"]


def test_junk_control_characters_are_dropped_from_the_body_but_not_line_breaks_or_tabs() -> None:
    assert body_of("{{ title }}", title="a\x00b\x07c\x1bd\x7fe\tf\ng") == "abcde\tf\ng"


# --- e-mail errors -------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("code", "kind"),
    [(535, "permanent"), (530, "permanent"), (454, "transient"), (421, "transient")],
)
def test_an_authentication_reply_is_transient_only_for_4xx(code: int, kind: str) -> None:
    error = mail._map_error(aiosmtplib.SMTPAuthenticationError(code, "auth said no"))
    assert (error.kind, f"({code})" in error.message) == (kind, True)


# --- build_channels ------------------------------------------------------------------------------


def smtp_settings() -> SimpleNamespace:
    return SimpleNamespace(
        host="smtp.example.com", port=587, starttls=True, user=None, from_addr="p@example.com"
    )


@pytest.mark.parametrize("token", ["garbage", "123:short", "12345678:AAAA BBBB", "x" * 50])
def test_a_malformed_bot_token_disables_telegram_instead_of_crashing_the_worker(
    token: str, caplog: pytest.LogCaptureFixture
) -> None:
    with caplog.at_level(logging.ERROR, logger="mtpanel.channels"):
        channels = build_channels(bot_token=token, smtp=smtp_settings(), smtp_password=None)
    assert set(channels) == {"email_admin", "email_user"}
    assert "malformed" in caplog.text
    assert token not in caplog.text


def test_a_well_formed_token_still_builds_the_telegram_channels() -> None:
    channels = build_channels(bot_token=FAKE_TOKEN, smtp=None, smtp_password=None)
    assert set(channels) == {"tg_admin", "tg_user"}
    assert FAKE_TOKEN not in repr(channels["tg_admin"])


# --- scrubbing -----------------------------------------------------------------------------------


def test_a_channel_error_built_from_hostile_text_is_clean() -> None:
    error = ChannelError(
        "transient",
        f"fail ee{FAKE_SECRET} bot{FAKE_TOKEN} secret=abc Authorization: Bearer t0k3n\r\nnext",
    )
    text = f"{error} {error!r}"
    for needle in (FAKE_SECRET, FAKE_TOKEN.split(":")[1], "t0k3n", "secret=abc"):
        assert needle not in text
    assert "\n" not in str(error)
    assert "\r" not in str(error)


def test_carriage_returns_in_a_context_value_become_plain_line_breaks() -> None:
    assert body_of("{{ title }}", title="a\r\nb\rc\nd") == "a\nb\nc\nd"


def test_a_runtime_undefined_attribute_is_reported_by_the_validator() -> None:
    problems = validate_template("{{ title.no_such_attribute }}", template_key="admin.alert_fired")
    assert len(problems) == 1
    assert problems[0].startswith("Ошибка при подстановке данных:")


def test_the_validator_trial_renders_with_the_telegram_channel() -> None:
    # Only the Telegram branch fails: the trial render must take it.
    assert validate_template("{% if channel == 'telegram' %}{{ 1 / 0 }}{% endif %}")
    assert validate_template("{% if channel == 'email' %}{{ 1 / 0 }}{% endif %}") == []


def test_a_generic_template_error_is_reported_without_context_values(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def broken(template: Any, values: Any) -> str:
        raise TemplateRuntimeError(f"cannot do ee{FAKE_SECRET}")

    monkeypatch.setattr(render, "_run", broken)
    with pytest.raises(TemplateRenderError, match=r"^template error: ") as caught:
        body_of("{{ title }}")
    assert FAKE_SECRET not in str(caught.value)
    problems = validate_template("{{ title }}")
    assert len(problems) == 1
    assert problems[0].startswith("Ошибка в шаблоне:")
    assert FAKE_SECRET not in problems[0]


# --- gaps found by mutation checks of the e-mail channel --------------------------------


class Spy:
    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []

    async def __call__(self, message: Any, /, **kwargs: Any) -> None:
        self.calls.append({"message": message, **kwargs})


def smtp_with(**overrides: Any) -> SimpleNamespace:
    values: dict[str, Any] = {
        "host": "smtp.example.com",
        "port": 587,
        "starttls": True,
        "user": None,
        "from_addr": "panel@example.com",
    }
    values.update(overrides)
    return SimpleNamespace(**values)


async def test_the_smtp_host_is_stripped_before_it_is_used() -> None:
    spy = Spy()
    await mail.send(
        smtp_with(host="  smtp.example.com \n"), None, "a@example.com", "s", "b", smtp_send=spy
    )
    assert spy.calls[0]["hostname"] == "smtp.example.com"


@pytest.mark.parametrize("from_addr", [None, ""])
async def test_a_missing_sender_address_is_a_clear_permanent_error(from_addr: str | None) -> None:
    with pytest.raises(ChannelError, match="from_addr is not configured") as caught:
        await mail.send(
            smtp_with(from_addr=from_addr), None, "a@example.com", "s", "b", smtp_send=Spy()
        )
    assert caught.value.kind == "permanent"


async def test_a_line_break_beyond_the_subject_length_limit_is_still_refused() -> None:
    spy = Spy()
    with pytest.raises(mail.UnsafeHeaderError):
        await mail.send(
            smtp_with(),
            None,
            "a@example.com",
            "а" * 1500 + "\r\nBcc: evil@example.com",
            "b",
            smtp_send=spy,
        )
    assert spy.calls == []


async def test_a_lone_surrogate_in_the_subject_is_refused_as_an_unsafe_header() -> None:
    with pytest.raises(mail.UnsafeHeaderError):
        await mail.send(smtp_with(), None, "a@example.com", "a\ud800b", "b", smtp_send=Spy())


async def test_recipient_problems_are_permanent() -> None:
    too_many = ",".join(f"u{i}@example.com" for i in range(21))
    for bad in (too_many, [5], "", " , ", "not-an-address"):
        with pytest.raises(ChannelError) as caught:
            await mail.send(smtp_with(), None, bad, "s", "b", smtp_send=Spy())  # type: ignore[arg-type]
        assert caught.value.kind == "permanent", bad
    with pytest.raises(ChannelError) as caught:
        mail._clean_address(5, what="recipient")  # type: ignore[arg-type]
    assert caught.value.kind == "permanent"


def test_error_texts_have_no_dangling_separator_without_a_server_message() -> None:
    assert mail._map_error(aiosmtplib.SMTPAuthenticationError(535, "")).message == (
        "SMTP authentication failed (535)"
    )
    assert mail._map_error(aiosmtplib.SMTPResponseException(550, "")).message == "SMTP error 550"
    assert mail._map_error(aiosmtplib.SMTPResponseException(550, "no such user")).message == (
        "SMTP error 550: no such user"
    )


def test_a_tls_failure_that_is_not_a_certificate_problem_is_transient() -> None:
    import ssl

    error = mail._map_error(ssl.SSLError("handshake failure"))
    assert (error.kind, error.message) == ("transient", "SMTP TLS error")
    error = mail._map_error(ssl.SSLCertVerificationError("bad certificate"))
    assert (error.kind, error.message) == ("permanent", "SMTP TLS certificate verification failed")


@pytest.mark.parametrize("token", [None, ""])
def test_no_token_is_not_reported_as_a_malformed_one(
    token: str | None, caplog: pytest.LogCaptureFixture
) -> None:
    with caplog.at_level(logging.DEBUG, logger="mtpanel.channels"):
        assert build_channels(bot_token=token, smtp=None, smtp_password=None) == {}
    assert caplog.text == ""


def test_a_channel_error_keeps_its_clean_text_in_args() -> None:
    error = ChannelError("transient", f"x ee{FAKE_SECRET}")
    assert error.args == (error.message,)
    assert FAKE_SECRET not in repr(error.args)
