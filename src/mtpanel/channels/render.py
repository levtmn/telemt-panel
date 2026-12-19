"""Notification templates: sandboxed Jinja2 rendering and validation (design 8.5).

* One :class:`jinja2.sandbox.ImmutableSandboxedEnvironment` per call, ``StrictUndefined`` (a typo in
  a variable name is an error, not an empty string), ``autoescape`` off (the output is plain
  text for Telegram and e-mail), no loader (``include``/``extends``/``import`` cannot load
  anything) and an *empty* set of globals: ``range``, ``lipsum``, ``cycler``, ``joiner``,
  ``namespace`` and ``dict`` are gone, which removes the cheap ways to burn CPU or memory from a
  template. The sandbox blocks every attribute starting with an underscore, ``str.format``
  tricks and mutation of lists and dicts, so a template (an admin-edited string in the database)
  cannot reach Python internals: ``{{ ''.__class__.__mro__ }}`` raises instead of executing.
  Context *values* are never evaluated as templates, so ``{{ 7*7 }}`` inside a user name stays
  literal text.
* The template language is deliberately small, because an edited template runs synchronously in
  the worker: no calls (``x.upper()``, ``loop(...)``), no ``set``/``with``/macros/``call``/
  filter blocks and no includes, loops at most two levels deep, a short whitelist of filters
  (``center``, ``indent``, ``format``, ``attr``, ``map``... are gone), repetition and powers
  bounded (``'a' * 10**9`` and ``'%999999999d' % 1`` raise instead of allocating gigabytes).
  Together this leaves substitution, ``if``, ``for`` over the supplied lists and a few text
  filters, with no way to make the cost grow exponentially.
* Defaults live in ``notify_templates/<key>.body.j2`` (and ``<key>.subject.j2`` for e-mail) as
  package data; the database may override a ``(key, channel)`` pair (``notification_templates``),
  which the caller passes in as a :class:`TemplateSource`. This module does no I/O besides
  reading those package files.
* ``render`` returns ``(subject, body)``: ``subject`` is a single line (whitespace runs, including
  line breaks that came from context values, are collapsed, so a rendered subject can never carry
  a header injection) and is ``None`` for Telegram.
* Errors raise :class:`TemplateRenderError` whose message names the problem but never contains a
  context value: Jinja's own messages (undefined name, forbidden attribute, syntax) are kept,
  arbitrary exceptions are reduced to their class name.
* :func:`validate_template` is what the future editor calls on save: syntax, unknown variables,
  forbidden constructs and a trial render against a sample context; messages are Russian.

The variables of the user templates are the design's (8.5); the admin templates' variables are
listed in :data:`TEMPLATE_VARIABLES` and built by ``mtpanel.domain.outbox``.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from importlib import resources
from typing import Any, Final, Literal

from jinja2 import (
    StrictUndefined,
    TemplateError,
    TemplateSyntaxError,
    UndefinedError,
    meta,
    nodes,
)
from jinja2.exceptions import SecurityError
from jinja2.sandbox import ImmutableSandboxedEnvironment

from mtpanel.i18n.ru import format_dt_msk, plural_ru
from mtpanel.redact import redact_text

__all__ = [
    "ADMIN_TEMPLATE_KEYS",
    "MAX_BODY_CHARS",
    "MAX_RENDER_CHARS",
    "MAX_SUBJECT_CHARS",
    "MAX_TEMPLATE_CHARS",
    "SEVERITY_MARKS",
    "SEVERITY_WORDS",
    "TEMPLATE_VARIABLES",
    "USER_VARIABLES",
    "TemplateChannelName",
    "TemplateRenderError",
    "TemplateSource",
    "format_duration_ru",
    "load_default",
    "render",
    "render_source",
    "sample_context",
    "validate_template",
]

TemplateChannelName = Literal["telegram", "email"]

#: Longest template source the editor accepts.
MAX_TEMPLATE_CHARS: Final = 8000
#: Rendered body is cut here (a runaway loop over a big context must not fill the database).
MAX_BODY_CHARS: Final = 20000
MAX_SUBJECT_CHARS: Final = 200

#: Severity marks are plain characters, so they survive every Telegram client and mail reader.
SEVERITY_MARKS: Final[Mapping[str, str]] = {"critical": "[!!]", "warning": "[!]", "info": "[i]"}
SEVERITY_WORDS: Final[Mapping[str, str]] = {
    "critical": "КРИТИЧНО",
    "warning": "ВНИМАНИЕ",
    "info": "ИНФО",
}

ADMIN_TEMPLATE_KEYS: Final = (
    "admin.alert_fired",
    "admin.alert_resolved",
    "admin.alert_repeat",
    "admin.device_over",
    "admin.digest",
    "admin.notify_failed",
)

#: Variables of the user-facing templates (design 8.5), for the future editor.
USER_VARIABLES: Final = (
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

_ALERT_VARIABLES: Final = (
    "alert_id",
    "rule",
    "subject_key",
    "severity",
    "severity_mark",
    "severity_word",
    "title",
    "details_lines",
    "fired_at_text",
    "resolved_at_text",
    "duration_text",
    "repeat_no",
    "transitions",
)
_DIGEST_LISTS: Final = (
    "expiring_today",
    "expiring_tomorrow",
    "expired_yesterday",
    "overages",
    "alerts",
)
_DIGEST_VARIABLES: Final = (
    "day_text",
    "headline",
    "quiet",
    *_DIGEST_LISTS,
    *(f"{name}_total" for name in _DIGEST_LISTS),
    *(f"{name}_more" for name in _DIGEST_LISTS),
)

#: Variables each default template may use (the ``channel`` variable is always available).
TEMPLATE_VARIABLES: Final[Mapping[str, frozenset[str]]] = {
    "admin.alert_fired": frozenset(_ALERT_VARIABLES),
    "admin.alert_resolved": frozenset(_ALERT_VARIABLES),
    "admin.alert_repeat": frozenset(_ALERT_VARIABLES),
    "admin.device_over": frozenset(
        {"name", "username", "devices", "allowed", "since_text", "escalated", "episode_id"}
    ),
    "admin.digest": frozenset(_DIGEST_VARIABLES),
    "admin.notify_failed": frozenset(
        {
            "notification_id",
            "channel_name",
            "recipient",
            "template_key",
            "attempts",
            "error",
            "user_name",
        }
    ),
}

_ALWAYS_AVAILABLE: Final = frozenset({"channel"})


class TemplateRenderError(Exception):
    """A template could not be rendered. The message never contains a context value."""


@dataclass(frozen=True, slots=True)
class TemplateSource:
    """The Jinja sources of one ``(key, channel)`` template: body, and the subject for e-mail."""

    body: str
    subject: str | None = None


# ---------------------------------------------------------------------------------------------
# Small helpers shared with the outbox (pure)
# ---------------------------------------------------------------------------------------------


def format_duration_ru(seconds: int) -> str:
    """``'меньше минуты'``, ``'12 мин'``, ``'1 ч 5 мин'``, ``'2 ч'``, ``'3 дн 4 ч'``, ``'2 дн'``.

    Negative values count as zero (a clock step must not print ``-5 мин``). Seconds are dropped.
    """
    minutes = int(seconds) // 60
    if minutes < 1:  # also every negative value
        return "меньше минуты"
    days, rest = divmod(minutes, 24 * 60)
    hours, mins = divmod(rest, 60)
    if days:
        return f"{days} дн {hours} ч" if hours else f"{days} дн"
    if hours:
        return f"{hours} ч {mins} мин" if mins else f"{hours} ч"
    return f"{mins} мин"


def redact_message(text: object) -> str:
    """A single-line, bounded, redacted version of a Jinja error message."""
    return redact_text(" ".join(str(text).split()))[:200]


def _finalize(value: object) -> object:
    return "" if value is None else value


#: Every control character (C0, DEL, C1) and the Unicode line/paragraph separators. A subject must
#: not contain any of them: the e-mail channel refuses such a header value outright, so one stray
#: byte in a context value (a name, a node's answer) would make the message undeliverable.
_CONTROL_RE: Final = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")
#: C0 controls that are neither a line break nor a tab; they carry no meaning in a plain text body.
_BODY_JUNK_RE: Final = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def _single_line(text: str) -> str:
    line = " ".join(_CONTROL_RE.sub(" ", text).split())
    if len(line) > MAX_SUBJECT_CHARS:
        line = line[: MAX_SUBJECT_CHARS - 1] + "…"
    return line


def _tidy_body(text: str) -> str:
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    text = _BODY_JUNK_RE.sub("", text)
    text = "\n".join(line.rstrip() for line in text.split("\n"))
    text = re.sub(r"\n{3,}", "\n\n", text).strip("\n")
    if len(text) > MAX_BODY_CHARS:
        text = text[: MAX_BODY_CHARS - 1] + "…"
    return text


#: Jinja filters a template may use (the project's own ``plural``, ``dt_msk`` and ``duration`` are
#: added on top). Everything else is removed: ``center``/``indent``/``format`` allocate as much as
#: they are told to, ``attr``/``map``/``list``/``tojson`` and friends reach for attributes and
#: callables, and nothing in a notification needs them.
ALLOWED_FILTERS: Final = frozenset(
    {
        "abs",
        "capitalize",
        "count",
        "d",
        "default",
        "first",
        "float",
        "int",
        "join",
        "last",
        "length",
        "lower",
        "round",
        "string",
        "title",
        "trim",
        "truncate",
        "upper",
    }
)

#: Longest sequence (characters or items) that ``*`` may produce.
MAX_REPEAT_LEN: Final = 1000
#: Largest integer (in bits) that ``*`` and ``**`` may produce, and the largest exponent.
MAX_INT_BITS: Final = 2048
MAX_EXPONENT: Final = 64
#: Deepest nesting of ``{% for %}``.
MAX_LOOP_DEPTH: Final = 2

_SEQUENCES: Final = (str, bytes, list, tuple)


def _check_binop(operator: str, left: object, right: object) -> None:
    """Refuse operations whose result size is not bounded by the template text."""
    if operator == "%":
        if isinstance(left, str | bytes):
            raise SecurityError("string formatting with % is not supported")
    elif operator == "*":
        if isinstance(left, _SEQUENCES) and isinstance(right, int):
            if len(left) * max(right, 0) > MAX_REPEAT_LEN:
                raise SecurityError("repeating a sequence that many times is not supported")
        elif isinstance(right, _SEQUENCES) and isinstance(left, int):
            if len(right) * max(left, 0) > MAX_REPEAT_LEN:
                raise SecurityError("repeating a sequence that many times is not supported")
        elif (
            isinstance(left, int)
            and isinstance(right, int)
            and left.bit_length() + right.bit_length() > MAX_INT_BITS
        ):
            raise SecurityError("that product is too large")
    elif (
        operator == "**"
        and isinstance(left, int)
        and isinstance(right, int)
        and (right > MAX_EXPONENT or left.bit_length() * max(right, 0) > MAX_INT_BITS)
    ):
        raise SecurityError("that power is too large")


class _LimitedSandbox(ImmutableSandboxedEnvironment):
    """The immutable sandbox with bounded ``*``, ``**`` and ``%`` (see :func:`_check_binop`)."""

    intercepted_binops = frozenset({"*", "**", "%"})

    def call_binop(self, context: Any, operator: str, left: Any, right: Any) -> Any:
        _check_binop(operator, left, right)
        return super().call_binop(context, operator, left, right)


def _environment() -> ImmutableSandboxedEnvironment:
    env = _LimitedSandbox(
        autoescape=False,
        undefined=StrictUndefined,
        trim_blocks=True,
        lstrip_blocks=True,
        finalize=_finalize,
    )
    env.globals.clear()  # no range/lipsum/cycler/joiner/namespace/dict: nothing to burn CPU with
    env.filters = {name: fn for name, fn in env.filters.items() if name in ALLOWED_FILTERS}
    env.filters["dt_msk"] = format_dt_msk
    env.filters["plural"] = plural_ru
    env.filters["duration"] = format_duration_ru
    return env


#: ``(node classes, English text for render errors, Russian text for the editor)``.
_FORBIDDEN: Final[tuple[tuple[tuple[type[nodes.Node], ...], str, str], ...]] = (
    (
        (nodes.Call,),
        "function and method calls are not supported",
        "Вызовы функций и методов не поддерживаются.",
    ),
    (
        (nodes.Assign, nodes.AssignBlock, nodes.NSRef, nodes.With, nodes.Scope),
        "assignments are not supported",
        "Присваивание переменных ({% set %}, {% with %}) не поддерживается.",
    ),
    (
        (nodes.Macro, nodes.CallBlock, nodes.FilterBlock),
        "macros and call or filter blocks are not supported",
        "Макросы и блоки {% call %} / {% filter %} не поддерживаются.",
    ),
    (
        (nodes.Include, nodes.Extends, nodes.Import, nodes.FromImport),
        "including other templates is not supported",
        "Подключение других шаблонов ({% include %}, {% extends %}, {% import %}) "
        "не поддерживается.",
    ),
)
_DEEP_LOOPS: Final = (
    f"loops nested deeper than {MAX_LOOP_DEPTH} levels are not supported",
    f"Циклы вложены глубже {MAX_LOOP_DEPTH} уровней: это не поддерживается.",
)


def _unsupported(tree: nodes.Template) -> list[tuple[str, str]]:
    """``(English, Russian)`` descriptions of the constructs in ``tree`` the language lacks.

    In a fixed order (the order of :data:`_FORBIDDEN`, deep loops last), each reported once.
    Iterative on purpose: a pathologically nested template must not hit the recursion limit here.
    """
    hits: set[int] = set()
    deep_loops = False
    stack: list[tuple[nodes.Node, int]] = [(tree, 0)]
    while stack:
        node, depth = stack.pop()
        hits.update(i for i, (classes, _, _) in enumerate(_FORBIDDEN) if isinstance(node, classes))
        if isinstance(node, nodes.For):
            depth += 1
            deep_loops = deep_loops or depth > MAX_LOOP_DEPTH
        stack.extend((child, depth) for child in node.iter_child_nodes())
    found = [(_FORBIDDEN[i][1], _FORBIDDEN[i][2]) for i in sorted(hits)]
    if deep_loops:
        found.append(_DEEP_LOOPS)
    return found


# ---------------------------------------------------------------------------------------------
# Defaults
# ---------------------------------------------------------------------------------------------


def _read_package_file(name: str) -> str | None:
    resource = resources.files("mtpanel").joinpath("notify_templates", name)
    try:
        return resource.read_text(encoding="utf-8")
    except FileNotFoundError:
        return None


def load_default(template_key: str) -> TemplateSource:
    """The packaged default of ``template_key`` (the same text for Telegram and e-mail)."""
    if not re.fullmatch(r"[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+", template_key):
        raise TemplateRenderError("unknown template key")
    body = _read_package_file(f"{template_key}.body.j2")
    if body is None:
        raise TemplateRenderError(f"no default template for {template_key}")
    return TemplateSource(body=body, subject=_read_package_file(f"{template_key}.subject.j2"))


# ---------------------------------------------------------------------------------------------
# Rendering
# ---------------------------------------------------------------------------------------------


#: Rendering stops producing text after this many characters (the body is cut at
#: ``MAX_BODY_CHARS`` afterwards): a template that loops over a long context value must not build a
#: string of hundreds of megabytes in the worker before the cut.
MAX_RENDER_CHARS: Final = 4 * MAX_BODY_CHARS


def _run(template: Any, values: Mapping[str, Any]) -> str:
    """Render ``template`` into text, giving up on output past :data:`MAX_RENDER_CHARS`."""
    parts: list[str] = []
    size = 0
    for chunk in template.generate(dict(values)):
        parts.append(chunk)
        size += len(chunk)
        if size > MAX_RENDER_CHARS:
            break
    return "".join(parts)


def _render_one(env: ImmutableSandboxedEnvironment, source: str, context: Mapping[str, Any]) -> str:
    if len(source) > MAX_TEMPLATE_CHARS:
        raise TemplateRenderError("template is too long")
    try:
        tree = env.parse(source)
        unsupported = _unsupported(tree)
        if unsupported:
            raise TemplateRenderError(unsupported[0][0])
        return _run(env.from_string(tree), context)
    except TemplateRenderError:
        raise
    except TemplateSyntaxError as exc:
        raise TemplateRenderError(
            f"template syntax error at line {exc.lineno}: {redact_message(exc.message)}"
        ) from None
    except UndefinedError as exc:
        raise TemplateRenderError(f"undefined variable: {redact_message(exc.message)}") from None
    except SecurityError as exc:
        raise TemplateRenderError(f"forbidden operation: {redact_message(exc.message)}") from None
    except TemplateError as exc:
        raise TemplateRenderError(f"template error: {redact_message(exc.message)}") from None
    except Exception as exc:
        # Arbitrary errors from template code (a failed arithmetic expression, ...): the text may
        # embed a context value, so only the class name is reported.
        raise TemplateRenderError(f"template failed ({type(exc).__name__})") from None


def render_source(
    source: TemplateSource, channel: TemplateChannelName, context: Mapping[str, Any]
) -> tuple[str | None, str]:
    """Render ``source`` for ``channel``: ``(subject, body)``, ``subject`` is None for Telegram.

    The ``channel`` variable (``'telegram'`` or ``'email'``) is added to the context and cannot be
    shadowed by it.
    """
    if channel not in ("telegram", "email"):
        raise ValueError(f"unknown template channel: {channel!r}")
    env = _environment()
    values: dict[str, Any] = dict(context)
    values["channel"] = channel
    body = _tidy_body(_render_one(env, source.body, values))
    subject: str | None = None
    if channel == "email":
        if source.subject is None:
            raise TemplateRenderError("an e-mail template needs a subject")
        subject = _single_line(_render_one(env, source.subject, values))
    return subject, body


def render(
    template_key: str,
    channel: TemplateChannelName,
    context: Mapping[str, Any],
    *,
    source: TemplateSource | None = None,
) -> tuple[str | None, str]:
    """Render ``template_key`` for ``channel``: ``(subject, body)``.

    ``source`` is an override (a database row edited by the admin); without it the packaged default
    is used. Raises :class:`TemplateRenderError`.
    """
    return render_source(
        source if source is not None else load_default(template_key), channel, context
    )


# ---------------------------------------------------------------------------------------------
# Validation and samples (editor)
# ---------------------------------------------------------------------------------------------

_SAMPLE_ALERT: Final[Mapping[str, Any]] = {
    "alert_id": 12,
    "rule": "node_api_down",
    "subject_key": "node:3",
    "severity": "critical",
    "severity_mark": SEVERITY_MARKS["critical"],
    "severity_word": SEVERITY_WORDS["critical"],
    "title": "Узел de-1: API не отвечает",
    "details_lines": ["Нет ответа 3 опроса подряд", "Последний успешный опрос: 14:02 МСК"],
    "fired_at_text": "05.10.2026 14:05 МСК",
    "resolved_at_text": "05.10.2026 14:17 МСК",
    "duration_text": "12 мин",
    "repeat_no": 1,
    "transitions": 1,
}

_SAMPLE_DIGEST: Final[Mapping[str, Any]] = {
    "day_text": "6 октября 2026",
    "headline": "истекают сегодня: 2, завтра: 1; открытых тревог: 1",
    "quiet": False,
    "expiring_today": ["Иван Петров (ivan): 23:59 МСК, тариф «Платный»", "Анна (anna): 23:59 МСК"],
    "expiring_today_total": 2,
    "expiring_today_more": 0,
    "expiring_tomorrow": ["Пётр (petr): 23:59 МСК"],
    "expiring_tomorrow_total": 1,
    "expiring_tomorrow_more": 0,
    "expired_yesterday": [],
    "expired_yesterday_total": 0,
    "expired_yesterday_more": 0,
    "overages": ["Иван Петров (ivan): 4 устройства при лимите 3, с 05.10.2026 14:05 МСК"],
    "overages_total": 1,
    "overages_more": 0,
    "alerts": ["[!!] Узел de-1: API не отвечает (с 05.10.2026 14:05 МСК)"],
    "alerts_total": 1,
    "alerts_more": 0,
}

_SAMPLES: Final[Mapping[str, Mapping[str, Any]]] = {
    "admin.alert_fired": _SAMPLE_ALERT,
    "admin.alert_resolved": _SAMPLE_ALERT,
    "admin.alert_repeat": {**_SAMPLE_ALERT, "repeat_no": 2, "duration_text": "2 ч 5 мин"},
    "admin.device_over": {
        "name": "Иван Петров",
        "username": "ivan",
        "devices": 4,
        "allowed": 3,
        "since_text": "05.10.2026 14:05 МСК",
        "escalated": False,
        "episode_id": 7,
    },
    "admin.digest": _SAMPLE_DIGEST,
    "admin.notify_failed": {
        "notification_id": 41,
        "channel_name": "e-mail пользователю",
        "recipient": "user@example.com",
        "template_key": "user.reminder",
        "attempts": 6,
        "error": "SMTP error 550: mailbox unavailable",
        "user_name": "Иван Петров",
    },
}

_USER_SAMPLE: Final[Mapping[str, Any]] = {
    "name": "Иван Петров",
    "username": "ivan",
    "expires_date": "6 октября 2026",
    "expires_human": "завтра, 6 октября 2026",
    "days_left": 1,
    "days_word": "день",
    "plan_name": "Платный (1 мес)",
    "plan_price": "300 ₽",
    "links": [
        {
            "label": "Основной",
            "url": "tg://proxy?server=proxy.example.com&port=443&secret=ee3f…***",
            "https_url": "https://t.me/proxy?server=proxy.example.com&port=443&secret=ee3f…***",
            "ru_blocked": False,
        },
        {
            "label": "Прямая",
            "url": "tg://proxy?server=203.0.113.7&port=443&secret=ee3f…***",
            "https_url": "https://t.me/proxy?server=203.0.113.7&port=443&secret=ee3f…***",
            "ru_blocked": True,
        },
    ],
    "admin_contact": "@admin",
    "bot_link": "https://t.me/example_bot",
    "amount": "300 ₽",
    "reason": "оплата не подтверждена",
}


def sample_context(template_key: str | None = None) -> dict[str, Any]:
    """A secret-free example context for previews and validation.

    For an unknown or ``None`` key, the union of every sample (so any known variable is defined).
    """
    if template_key is not None and template_key in _SAMPLES:
        return dict(_SAMPLES[template_key])
    merged: dict[str, Any] = dict(_USER_SAMPLE)
    for sample in _SAMPLES.values():
        merged.update(sample)
    return merged


def _known_variables(template_key: str | None) -> frozenset[str]:
    if template_key is not None and template_key in TEMPLATE_VARIABLES:
        return TEMPLATE_VARIABLES[template_key] | _ALWAYS_AVAILABLE
    names: set[str] = set(USER_VARIABLES) | set(_ALWAYS_AVAILABLE)
    for variables in TEMPLATE_VARIABLES.values():
        names |= variables
    return frozenset(names)


def validate_template(source: str, *, template_key: str | None = None) -> list[str]:
    """Problems with a template source, in Russian; an empty list means it is acceptable.

    Checks, in order: length; syntax; constructs the template language does not have (calls,
    assignments, macros, includes, loops nested too deeply; unknown filters are a syntax error);
    variables that are not part of the template's contract (``template_key`` narrows it to that
    template's variables, otherwise any known variable is accepted); and finally a trial render
    against :func:`sample_context` in the sandbox, which catches forbidden operations and runtime
    errors on the path the sample takes.
    """
    if not isinstance(source, str):
        return ["Шаблон должен быть текстом."]
    if len(source) > MAX_TEMPLATE_CHARS:
        return [f"Шаблон слишком длинный: максимум {MAX_TEMPLATE_CHARS} символов."]
    env = _environment()
    try:
        tree = env.parse(source)
    except TemplateSyntaxError as exc:
        return [f"Синтаксическая ошибка в строке {exc.lineno}: {redact_message(exc.message)}"]
    except RecursionError:
        return ["Шаблон слишком сложный: слишком много вложенных скобок."]
    problems = [russian for _, russian in _unsupported(tree)]
    try:
        undeclared = meta.find_undeclared_variables(tree)
    except TemplateSyntaxError as exc:  # compile-time errors such as an unknown filter
        return [f"Ошибка в шаблоне, строка {exc.lineno}: {redact_message(exc.message)}"]
    except RecursionError:  # a very long chain of attributes, filters or conditions
        return ["Шаблон слишком сложный: слишком длинные цепочки выражений."]
    for name in sorted(undeclared - _known_variables(template_key)):
        problems.append(f"Неизвестная переменная «{name}».")
    if problems:
        return problems
    try:
        _run(env.from_string(tree), sample_context(template_key) | {"channel": "telegram"})
    except UndefinedError as exc:
        problems.append(f"Ошибка при подстановке данных: {redact_message(exc.message)}")
    except SecurityError:
        problems.append("В шаблоне есть запрещённая операция.")
    except TemplateError as exc:
        problems.append(f"Ошибка в шаблоне: {redact_message(exc.message)}")
    except Exception as exc:
        problems.append(f"Шаблон не удалось выполнить ({type(exc).__name__}).")
    return problems
