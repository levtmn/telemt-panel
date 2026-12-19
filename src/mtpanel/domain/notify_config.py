"""Admin configuration of notifications: message templates and reminder rules (design 8.3, 8.5).

Two independent parts live here, both behind the "Шаблоны" and "Напоминания" screens.

Templates
---------
* The *catalog* is fixed: every template key that has a packaged default (``admin.*`` and
  ``user.*``) with the channel kinds it is sent through. The admin edits the text of a
  ``(key, channel)`` pair; the override is a ``notification_templates`` row with
  ``is_default = 0``. ``outbox`` reads it at enqueue time (``_template_override``) and falls back to
  the packaged default if it cannot be rendered; nothing here changes how it is consumed.
* :func:`validate_template_text` is the single gate for every save and every preview. It is pure.
  It runs the renderer's own checks (:func:`mtpanel.channels.render.validate_template`: length,
  syntax with the line number, calls/assignments/macros/includes, deeply nested loops, unknown
  filters, a trial render in the sandbox against *all* documented variables) and adds the rules the
  editor owns: the variable contract of ``user.*`` templates, no CR/LF (or any control character) in
  an e-mail subject, a bounded subject, no control characters in a body, nothing that looks like a
  secret, and a trial render in the *real* send path (``render_source``) both with the rich sample
  and with the shape the producers really use (empty ``links``, empty optional strings), so that
  ``{{ links[0].url }}`` is refused here instead of silently falling back to the default at send
  time.
* A saved template stores line breaks as ``\\n`` (browsers post ``\\r\\n``).
* :func:`build_preview` never raises: every failure is reported as a problem. The preview uses the
  secret-free sample of the renderer (links are the mask ``ee3f…***``) and the output is masked
  once more with :func:`mtpanel.domain.audit.mask_secrets`.
* Audit rows (``template.update``, ``template.reset``) carry the key, the channel and the *lengths*
  of the texts, never the texts.

Reminder rules
--------------
A rule is ``offset_days`` (``-30..30``; negative = before the expiry date), ``send_at_local``
(``HH:MM`` Moscow time), ``audience`` (``user`` or ``admin``), ``template_key``, ``plan_kinds`` (a
non-empty subset of ``paid``, ``trial``, ``free``) and ``enabled``.

Decisions where the design is silent (the safer option was taken):

* **No name.** The table has no ``name`` column. A rule is shown by a label derived from its fields
  (:func:`rule_label`). "Unique name" is replaced by the thing it protects: two rules with the same
  audience, template and offset whose plan kinds overlap would send the same user the same message
  twice (their dedup keys differ by rule id), so such a pair is refused.
* **Audience.** The scheduler (``user_notices.plan_reminders``) only acts on ``user`` rules. An
  ``admin`` rule can be stored (the model allows it) but sends nothing yet; the UI says so. A user
  rule needs a ``user.*`` template and an admin rule an ``admin.*`` one.
* **Quiet hours.** User messages are never sent from 22:00 to 09:00 MSK. A rule at 22:00-23:59 could
  never fire (the window opens at ``send_at`` and must be outside the quiet hours on the same
  day), so it is refused. 00:00-08:59 is accepted with a warning: it fires at 09:00.
* **Changes never re-send.** A reminder's dedup key is ``rem:{rule_id}:{user_id}:{expires_at}``. An
  edit keeps the rule id, so changing the time, the offset, the kinds or the template re-uses the
  same keys: nothing already queued or sent can be produced again, and nothing queued is touched.
  Deleting a rule removes only the rule: its notifications stay as history. A rule created later
  gets an id above every id ever seen in a ``rem:`` key (SQLite would reuse the freed id of the
  newest rule, and the new rule would silently inherit the old rule's dedup keys). A *new* rule is a
  new rule, though: deleting a rule and creating an equal one lets users who were reminded by the
  deleted rule be reminded once more. To pause a rule, disable it.
* **The default rule** (``-1``, ``12:00``, ``user``, ``user.reminder``) is recognised by its
  fields (:func:`is_default_rule`); disabling or deleting it needs an explicit confirmation from the
  caller (``confirm``).
* **Preview** (:func:`preview_targets`) lists whom the rule would remind *today*: active,
  non-system users whose expiry falls on ``today - offset`` and whose plan kind the rule covers.
  The worker's candidate query is inline in ``plan_reminders`` and not importable, so the same
  conditions are repeated here on top of the public pure helpers (``reminder_target_date`` ...).

DB functions take the caller's ``AsyncSession`` first, never commit and write the audit row inside
the caller's transaction.
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import date, datetime, time, timedelta
from typing import Any, Final, cast

from jinja2 import meta, nodes
from jinja2.sandbox import SandboxedEnvironment
from sqlalchemy import Integer, func, select
from sqlalchemy import cast as sa_cast
from sqlalchemy.ext.asyncio import AsyncSession

from mtpanel.channels.render import (
    ADMIN_TEMPLATE_KEYS,
    MAX_SUBJECT_CHARS,
    MAX_TEMPLATE_CHARS,
    TEMPLATE_VARIABLES,
    USER_VARIABLES,
    TemplateChannelName,
    TemplateRenderError,
    TemplateSource,
    load_default,
    render_source,
    sample_context,
    validate_template,
)
from mtpanel.db.enums import ReminderAudience, UserStatus
from mtpanel.db.models import (
    Notification,
    NotificationTemplate,
    Plan,
    ReminderRule,
    User,
)
from mtpanel.domain import audit
from mtpanel.domain.errors import DomainError, NotFound
from mtpanel.domain.user_notices import (
    DEFAULT_REMINDER_OFFSET_DAYS,
    DEFAULT_REMINDER_SEND_AT,
    QUIET_END_HOUR,
    QUIET_START_HOUR,
    TPL_USER_ANNOUNCEMENT,
    TPL_USER_EXPIRED,
    TPL_USER_REMINDER,
    TPL_USER_RENEWED,
    TPL_USER_WELCOME,
    USER_TEMPLATE_KEYS,
    delivery_for_user,
    parse_send_at,
    reminder_dedup_key,
    user_context,
)
from mtpanel.i18n.ru import plural_ru
from mtpanel.timeutil import MSK, expiry_date

__all__ = [
    "CHANNEL_LABELS",
    "LINKLESS_USER_TEMPLATES",
    "LINKS_WARNING",
    "MAX_OFFSET_DAYS",
    "PLAN_KIND_LABELS",
    "PLAN_KIND_ORDER",
    "PREVIEW_NAMES",
    "REMINDER_USER_TEMPLATES",
    "RULE_FORM_FIELDS",
    "TEMPLATE_CHANNELS",
    "TEMPLATE_TITLES",
    "Preview",
    "RuleFields",
    "RuleInvalid",
    "RuleRow",
    "RuleTargets",
    "TemplateInvalid",
    "TemplateRow",
    "TemplateView",
    "VariableInfo",
    "build_preview",
    "check_rule_fields",
    "create_rule",
    "delete_rule",
    "get_rule",
    "get_template",
    "is_default_rule",
    "known_template",
    "list_rules",
    "list_templates",
    "normalize_text",
    "preview_targets",
    "reset_template",
    "rule_label",
    "rule_warnings",
    "save_template",
    "set_rule_enabled",
    "template_channels",
    "template_variables",
    "template_warnings",
    "update_rule",
    "validate_template_text",
]

# ---------------------------------------------------------------------------------------------
# Template catalog (pure)
# ---------------------------------------------------------------------------------------------

#: Channel kinds each template key is sent through. Admin messages go to Telegram and e-mail; user
#: messages are e-mail only in phase 1 (``tg_user`` arrives with the public bot).
TEMPLATE_CHANNELS: Final[Mapping[str, tuple[TemplateChannelName, ...]]] = {
    **dict.fromkeys(ADMIN_TEMPLATE_KEYS, ("telegram", "email")),
    **dict.fromkeys(USER_TEMPLATE_KEYS, ("email",)),
    TPL_USER_ANNOUNCEMENT: ("email", "telegram"),
}

TEMPLATE_TITLES: Final[Mapping[str, str]] = {
    "admin.alert_fired": "Тревога: сработала",
    "admin.alert_resolved": "Тревога: устранена",
    "admin.alert_repeat": "Тревога: повторное напоминание",
    "admin.device_over": "Превышение числа устройств",
    "admin.digest": "Утренняя сводка",
    "admin.notify_failed": "Сбой доставки уведомления",
    "user.reminder": "Пользователю: скоро окончание срока",
    "user.expired": "Пользователю: срок истёк",
    "user.renewed": "Пользователю: доступ продлён",
    "user.welcome": "Пользователю: первое подключение (со ссылками)",
    "user.announcement": "Пользователю: рассылка (со ссылками)",
}

#: User templates that must not carry the user's links (T13: links go out once, in the welcome).
LINKLESS_USER_TEMPLATES: Final = (TPL_USER_REMINDER, TPL_USER_EXPIRED, TPL_USER_RENEWED)
LINKS_WARNING: Final = (
    "Шаблон выводит ссылки пользователя ({{ links }}). По решению владельца ссылки отправляются "
    "только при подключении (шаблон «Пользователю: первое подключение»): в этом сообщении их "
    "не будет, а если и появятся, пользователю они уже отправлены."
)

CHANNEL_LABELS: Final[Mapping[str, str]] = {"telegram": "Telegram", "email": "E-mail"}

_KEY_RE: Final = re.compile(r"[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+")

_USER_VARIABLE_HELP: Final[Mapping[str, str]] = {
    "name": "Имя пользователя (если не задано, логин)",
    "username": "Логин",
    "expires_date": "Дата окончания, например 06.10.2026",
    "expires_human": "Срок окончания, например 06.10.2026 (23:59 МСК)",
    "days_left": "Сколько дней осталось (число; 0 в день окончания, меньше нуля после)",
    "days_word": "Слово «день» в нужной форме для days_left",
    "plan_name": "Название тарифа (может быть пустым)",
    "plan_price": "Цена тарифа с валютой (может быть пустой)",
    "links": (
        "Список ссылок в порядке для пользователя (поля label, url, https_url и ru_blocked: "
        "истина у ссылок, отмеченных «не для РФ»; они идут последними). label это внутренняя "
        "подпись точки входа: пользователю её не показывают, а нумеруют ссылки (loop.index). "
        "Настоящие ссылки подставляются при отправке"
    ),
    "admin_contact": "Контакт администратора из настроек (может быть пустым)",
    "bot_link": (
        "Ссылка на Telegram-бота вида https://t.me/имя_бота (пустая, пока имя бота не известно)"
    ),
    "amount": "Сумма принятого платежа (может быть пустой)",
    "reason": "Причина (может быть пустой)",
}
_ADMIN_VARIABLE_HELP: Final[Mapping[str, str]] = {
    "alert_id": "Номер тревоги",
    "rule": "Код правила тревоги",
    "subject_key": "Объект тревоги, например node:3",
    "severity": "Важность: info, warning, critical",
    "severity_mark": "Значок важности: [i], [!], [!!]",
    "severity_word": "Важность словом: ИНФО, ВНИМАНИЕ, КРИТИЧНО",
    "title": "Заголовок тревоги",
    "details_lines": "Список строк с подробностями",
    "fired_at_text": "Когда сработала (МСК)",
    "resolved_at_text": "Когда устранена (МСК)",
    "duration_text": "Сколько длилась",
    "repeat_no": "Номер повторного напоминания",
    "transitions": "Число переключений состояния",
    "name": "Имя пользователя",
    "username": "Логин",
    "devices": "Сколько устройств сейчас",
    "allowed": "Сколько устройств разрешено тарифом",
    "since_text": "С какого времени превышение (МСК)",
    "escalated": "Превышение выросло с прошлого сообщения (да/нет)",
    "episode_id": "Номер эпизода превышения",
    "notification_id": "Номер уведомления",
    "channel_name": "Канал доставки словами",
    "recipient": "Получатель",
    "template_key": "Ключ шаблона",
    "attempts": "Число попыток",
    "error": "Текст последней ошибки",
    "user_name": "Имя пользователя, которому не дошло сообщение",
    "day_text": "Дата сводки",
    "headline": "Заголовок сводки одной строкой",
    "quiet": "Нет ничего срочного (да/нет)",
    "expiring_today": "Список строк: истекают сегодня",
    "expiring_tomorrow": "Список строк: истекают завтра",
    "expired_yesterday": "Список строк: истекли вчера",
    "overages": "Список строк: превышения устройств",
    "alerts": "Список строк: открытые тревоги",
}
_CHANNEL_HELP: Final = "Канал: telegram или email"


@dataclass(frozen=True, slots=True)
class VariableInfo:
    """One variable for the reference panel."""

    name: str
    help: str


def known_template(key: str, channel: str | None = None) -> bool:
    """Is ``key`` in the catalog (and, if given, sent through ``channel``)?"""
    channels = TEMPLATE_CHANNELS.get(key) if _KEY_RE.fullmatch(key or "") else None
    if channels is None:
        return False
    return channel is None or channel in channels


def template_channels(key: str) -> tuple[TemplateChannelName, ...]:
    """The channel kinds of ``key`` (empty for an unknown key)."""
    return TEMPLATE_CHANNELS.get(key, ())


def template_variables(key: str) -> list[VariableInfo]:
    """The variables a template of ``key`` may use, with a Russian explanation, sorted by name."""
    if key in USER_TEMPLATE_KEYS:
        names = set(USER_VARIABLES)
        helps: Mapping[str, str] = _USER_VARIABLE_HELP
    else:
        names = set(TEMPLATE_VARIABLES.get(key, frozenset()))
        helps = _ADMIN_VARIABLE_HELP
    infos = [VariableInfo(name, helps.get(name, "")) for name in sorted(names)]
    infos.append(VariableInfo("channel", _CHANNEL_HELP))
    return infos


# ---------------------------------------------------------------------------------------------
# Template validation and preview (pure)
# ---------------------------------------------------------------------------------------------

#: Control characters a body may not contain (tab and line breaks are fine).
_BODY_CONTROL_RE: Final = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
#: Every control character and Unicode line separator: none may stand in an e-mail subject.
_SUBJECT_CONTROL_RE: Final = re.compile(r"[\x00-\x1f\x7f-\x9f  ]")
_SUBJECT_BREAK_RE: Final = re.compile(r"[\r\n\x0b\x0c\x85  ]")
#: Bidirectional overrides and isolates: they reorder the characters around them on screen (a
#: "Trojan source" in a subject or a body) and have no place in a notification.
_BIDI_RE: Final = re.compile(r"[‪-‮⁦-⁩]")
_MAX_PREVIEW_PROBLEMS: Final = 8

#: Fields a template may read with ``.`` or ``['...']``: the link fields and Jinja's ``loop``
#: members. Anything else on a context value is a Python attribute (``name.upper``,
#: ``links[0].items``): it prints ``<built-in method ... at 0x7f...>`` into the message.
_READABLE_FIELDS: Final = frozenset(
    {
        "label",
        "url",
        "https_url",
        "ru_blocked",
        "index",
        "index0",
        "revindex",
        "revindex0",
        "first",
        "last",
        "length",
        "depth",
        "depth0",
        "previtem",
        "nextitem",
    }
)
#: What a rendering that printed a Python object (a method, a list, a dict) looks like.
_PYTHON_REPR_RE: Final = re.compile(
    r"<[^<>\n]{0,120} at 0x[0-9a-fA-F]+>|<LoopContext|built-in method|bound method|<function "
    r"|\[\{|\['|\{'"
)
#: ``days_left`` values the sweep renders a user template with (reminders reach -30..30 days).
_SWEEP_DAYS: Final = range(-31, 32)
_SWEEP_NOW: Final = 1_800_000_000

_ENV: Final = SandboxedEnvironment()


class TemplateInvalid(DomainError):
    """A template text was refused; ``problems`` are Russian sentences, the first is the message."""

    def __init__(self, problems: Sequence[str]) -> None:
        listed = list(problems) or ["Шаблон не принят."]
        super().__init__(listed[0], "body")
        self.problems: list[str] = listed


def normalize_text(text: str) -> str:
    """Line breaks as ``\\n`` and no trailing whitespace (browsers post ``\\r\\n``)."""
    return text.replace("\r\n", "\n").replace("\r", "\n").rstrip()


def _find_variables(source: str) -> set[str]:
    try:
        return set(meta.find_undeclared_variables(_ENV.parse(source)))
    except Exception:  # the renderer's own checks report syntax problems
        return set()


def _uses_self(source: str) -> bool:
    """Does the template mention Jinja's built-in ``self``? It prints an object, never data."""
    try:
        tree = _ENV.parse(source)
        return any(node.name == "self" for node in tree.find_all(nodes.Name))
    except Exception:  # the renderer's own checks report syntax problems
        return False


def _explain_render_error(exc: TemplateRenderError) -> str:
    text = str(exc)
    if text.startswith("undefined variable"):
        return (
            "При подстановке реальных данных шаблон ломается: "
            f"{text.split(':', 1)[-1].strip()}. Проверьте, что каждое поле существует и "
            "не пустой список."
        )
    if text.startswith("forbidden operation"):
        return "В шаблоне есть запрещённая операция."
    if text.startswith("template syntax error"):
        return "Синтаксическая ошибка: " + text.split(":", 1)[-1].strip()
    if "ZeroDivisionError" in text:
        return (
            "Шаблон делит на ноль при некоторых значениях данных "
            "(например, на разность с days_left). Уберите такое деление."
        )
    return "Шаблон не удалось выполнить на примере данных."


def _production_context(key: str) -> dict[str, Any]:
    """The shape the producers really use: empty links and optional strings, a past-due count."""
    if key in USER_TEMPLATE_KEYS:
        return user_context(
            username="ivan",
            display_name=None,
            expires_at=None,
            now=0,
            links=_welcome_links(key),
        )
    return {}


def _welcome_links(key: str) -> list[dict[str, Any]] | None:
    """The links a producer passes for ``key``: sample entries for the welcome, none otherwise."""
    if key not in (TPL_USER_WELCOME, TPL_USER_ANNOUNCEMENT):
        return None
    return [dict(entry) for entry in sample_context(key)["links"]]


def _degraded(sample: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Variations of ``sample`` a producer can really send: nothing, one short item, flags flipped.

    ``{{ details_lines[1] }}`` renders on the rich sample and breaks on an alert with one line;
    ``{{ name[3] }}`` renders for "Иван Петров" and breaks for "Ян". Only render errors count
    against these (an empty result is fine here: the message may legitimately depend on a list).
    """
    empty: dict[str, Any] = {}
    short: dict[str, Any] = {}
    flipped: dict[str, Any] = {}
    for name, value in sample.items():
        if isinstance(value, list):
            first = value[0] if value else None
            one = dict.fromkeys(first, "я") if isinstance(first, dict) else "я"
            empty[name], short[name], flipped[name] = [], [one], value
        elif isinstance(value, bool):
            empty[name], short[name], flipped[name] = False, value, not value
        elif isinstance(value, str):
            empty[name], short[name], flipped[name] = "", "я", value
        elif isinstance(value, int):
            empty[name], short[name], flipped[name] = 0, value, value
        else:
            empty[name] = short[name] = flipped[name] = value
    return [empty, short, flipped]


def _sweep_contexts(key: str) -> list[dict[str, Any]]:
    """Contexts a producer can really send for ``key``, besides the rich sample.

    For a user template: ``days_left`` from -31 to 31 (the real :func:`user_context`, with and
    without the optional fields and with a one-letter name), so ``{{ 10 // (days_left - 3) }}``
    or ``{% if days_left > 1 %}{{ links[0].url }}{% endif %}`` fail here and not for the one user
    whose term ends in three days. For an admin template: :func:`_degraded` variations.
    """
    if key not in USER_TEMPLATE_KEYS:
        return _degraded(sample_context(key))
    links = _welcome_links(key)
    contexts = [
        user_context(
            username="ivan", display_name=None, expires_at=None, now=_SWEEP_NOW, links=links
        ),
        *_degraded(sample_context(key)),
    ]
    for days in _SWEEP_DAYS:
        expires_at = _SWEEP_NOW + days * 86400
        contexts.append(
            user_context(
                username="ivan",
                display_name="Иван Петров",
                expires_at=expires_at,
                now=_SWEEP_NOW,
                plan_name="Платный (1 мес)",
                plan_price_minor=30000,
                admin_contact="@admin",
                amount_minor=30000,
                reason="оплата не подтверждена",
                bot_link="https://t.me/example_bot" if days % 2 else "",
                links=links,
            )
        )
        contexts.append(
            user_context(
                username="я",
                display_name=None,
                expires_at=expires_at,
                now=_SWEEP_NOW,
                links=links,
            )
        )
    return contexts


def _node_problems(text: str, key: str) -> list[str]:
    """Constructs that parse and render but print a Python object instead of data (Russian)."""
    try:
        tree = _ENV.parse(text)
    except Exception:  # the renderer's own checks report syntax problems
        return []
    problems: list[str] = []
    seen: set[str] = set()
    for node in tree.find_all((nodes.Getattr, nodes.Getitem)):
        field: object = None
        if isinstance(node, nodes.Getattr):
            field = node.attr
        elif isinstance(node, nodes.Getitem) and isinstance(node.arg, nodes.Const):
            field = node.arg.value
        if isinstance(field, str) and field not in _READABLE_FIELDS and field not in seen:
            seen.add(field)
            problems.append(
                f"поле «{field}» недоступно: у ссылки есть только label, url, https_url и "
                "ru_blocked, у цикла loop только index, first, last и им подобные."
            )
    lists = {name for name, value in sample_context(key).items() if isinstance(value, list)}
    for output in tree.find_all(nodes.Output):
        for child in output.nodes:
            if isinstance(child, nodes.Name) and child.name == "loop" and "loop" not in seen:
                seen.add("loop")
                problems.append(
                    "«loop» нельзя вывести целиком: берите loop.index, loop.first и т.д."
                )
            elif isinstance(child, nodes.Name) and child.name in lists and child.name not in seen:
                seen.add(child.name)
                problems.append(
                    f"список «{child.name}» нельзя вывести целиком: переберите его в цикле "
                    f"{{% for x in {child.name} %}}…{{% endfor %}}."
                )
    return problems


def validate_template_text(key: str, channel: str, subject: str | None, body: str) -> list[str]:
    """Problems with an edited template, in Russian; an empty list means it may be saved.

    See the module docstring for the checks. ``subject`` is used for ``email`` only (for Telegram
    it is ignored). The function does no I/O and never raises.
    """
    try:
        return _validate(key, channel, subject, body)
    except Exception as exc:  # defensive: the editor must always get an answer
        return [f"Шаблон не удалось проверить ({type(exc).__name__})."]


def _validate(key: str, channel: str, subject: str | None, body: str) -> list[str]:
    if not known_template(key, channel):
        return ["Неизвестный шаблон или канал."]
    if not isinstance(body, str) or (subject is not None and not isinstance(subject, str)):
        return ["Шаблон должен быть текстом."]
    kind = cast(TemplateChannelName, channel)
    if len(body) > 2 * MAX_TEMPLATE_CHARS or len(subject or "") > 2 * MAX_TEMPLATE_CHARS:
        # far past the limits: do not scan megabytes with the secret and control character checks
        return [f"Текст слишком длинный: не более {MAX_TEMPLATE_CHARS} символов."]
    body = normalize_text(body)
    problems: list[str] = []

    if not body.strip():
        return ["Текст сообщения не может быть пустым."]
    if len(body) > MAX_TEMPLATE_CHARS:
        return [f"Текст сообщения слишком длинный: не более {MAX_TEMPLATE_CHARS} символов."]
    if _BODY_CONTROL_RE.search(body):
        problems.append("В тексте сообщения есть недопустимые управляющие символы.")
    if _BIDI_RE.search(body):
        problems.append("В тексте сообщения есть символы смены направления письма (U+202A…U+2069).")

    clean_subject: str | None = None
    if kind == "email":
        raw = subject if subject is not None else ""
        if _SUBJECT_BREAK_RE.search(raw):
            problems.append("Тема письма должна быть в одну строку: уберите переводы строк.")
        elif _SUBJECT_CONTROL_RE.search(raw):
            problems.append("В теме письма есть недопустимые управляющие символы.")
        elif _BIDI_RE.search(raw):
            problems.append("В теме письма есть символы смены направления письма (U+202A…U+2069).")
        clean_subject = raw.strip()
        if not clean_subject:
            problems.append("Тема письма не может быть пустой.")
        elif len(clean_subject) > MAX_SUBJECT_CHARS:
            problems.append(f"Тема письма слишком длинная: не более {MAX_SUBJECT_CHARS} символов.")

    for text in (body, clean_subject or ""):
        if text and audit.mask_secrets(text) != text:
            problems.append(
                "В шаблоне похоже на секрет (ключ, токен, длинная hex-строка): "
                "уберите его, секреты в шаблонах хранить нельзя."
            )
            break

    if problems:
        return problems

    parts: list[tuple[str, str]] = [("Текст", body)]
    if clean_subject:
        parts.append(("Тема", clean_subject))
    allowed = {v.name for v in template_variables(key)}
    for label, text in parts:
        found = validate_template(text, template_key=key)
        problems.extend(f"{label}: {problem}" for problem in found)
        if not found and _uses_self(text):
            problems.append(f"{label}: переменная «self» недоступна в этом шаблоне.")
        if not found and key in USER_TEMPLATE_KEYS:
            # the renderer accepts any known variable for a user key; the contract is narrower
            for name in sorted(_find_variables(text) - allowed):
                problems.append(f"{label}: переменная «{name}» недоступна в этом шаблоне.")
        if not found:
            problems.extend(f"{label}: {problem}" for problem in _node_problems(text, key))
    if problems:
        return problems[:_MAX_PREVIEW_PROBLEMS]

    source = TemplateSource(body=body, subject=clean_subject if kind == "email" else None)
    for context in (sample_context(key), _production_context(key) or sample_context(key)):
        try:
            shown_subject, shown_body = render_source(source, kind, context)
        except TemplateRenderError as exc:
            return [_explain_render_error(exc)]
        if not shown_body.strip():
            return ["Сообщение получилось пустым: проверьте условия в шаблоне."]
        if kind == "email" and not (shown_subject or "").strip():
            return ["Тема письма получилась пустой: проверьте условия в теме."]
    # every other shape of data a producer can really send: render errors and printed Python
    # objects fail the save here, otherwise they would fall back to the default text at send time
    for context in [sample_context(key), *_sweep_contexts(key)]:
        try:
            shown_subject, shown_body = render_source(source, kind, context)
        except TemplateRenderError as exc:
            return [_explain_render_error(exc)]
        if _PYTHON_REPR_RE.search(shown_body) or _PYTHON_REPR_RE.search(shown_subject or ""):
            return [
                "В сообщение попадает служебное представление данных Python, а не текст: "
                "проверьте, что выводятся только переменные и их поля."
            ]
    return []


@dataclass(frozen=True, slots=True)
class Preview:
    """The result of :func:`build_preview`: either rendered text or the problems found."""

    subject: str | None
    body: str | None
    problems: tuple[str, ...]

    @property
    def ok(self) -> bool:
        return not self.problems and self.body is not None


def template_warnings(key: str, subject: str | None, body: str) -> list[str]:
    """Non-blocking Russian warnings for a template that passed validation.

    Today: a reminder, "expired" or "renewed" text that prints ``links`` (T13: the user's links
    are sent once, in the welcome message; custom templates may still use the variable).
    """
    if key not in LINKLESS_USER_TEMPLATES:
        return []
    if any("links" in _find_variables(text) for text in (body, subject or "") if text):
        return [LINKS_WARNING]
    return []


def build_preview(key: str, channel: str, subject: str | None, body: str) -> Preview:
    """Render the edited text against the sample context. Never raises; output is masked."""
    try:
        problems = validate_template_text(key, channel, subject, body)
        if problems:
            return Preview(None, None, tuple(problems))
        kind = cast(TemplateChannelName, channel)
        source = TemplateSource(
            body=normalize_text(body),
            subject=(subject or "").strip() if kind == "email" else None,
        )
        shown_subject, shown_body = render_source(source, kind, sample_context(key))
        masked_body = audit.mask_secrets(shown_body)
        masked_subject = None if shown_subject is None else audit.mask_secrets(shown_subject)
        return Preview(
            masked_subject if isinstance(masked_subject, str) else None,
            masked_body if isinstance(masked_body, str) else str(masked_body),
            (),
        )
    except Exception as exc:
        return Preview(None, None, (f"Превью не удалось построить ({type(exc).__name__}).",))


# ---------------------------------------------------------------------------------------------
# Template storage
# ---------------------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class TemplateRow:
    """One line of the template list."""

    key: str
    channel: str
    title: str
    overridden: bool
    updated_at: int | None


@dataclass(frozen=True, slots=True)
class TemplateView:
    """Everything the editor shows for one ``(key, channel)``."""

    key: str
    channel: str
    title: str
    default_subject: str | None
    default_body: str
    subject: str | None
    body: str
    overridden: bool
    updated_at: int | None


def _check_known(key: str, channel: str) -> None:
    if not known_template(key, channel):
        raise NotFound("Шаблон не найден.")


async def list_templates(session: AsyncSession) -> list[TemplateRow]:
    """Every ``(key, channel)`` of the catalog with its override state."""
    rows = (await session.scalars(select(NotificationTemplate))).all()
    stored = {(row.key, row.channel): row for row in rows}
    result: list[TemplateRow] = []
    for key, channels in TEMPLATE_CHANNELS.items():
        for channel in channels:
            row = stored.get((key, channel))
            overridden = row is not None and not row.is_default
            result.append(
                TemplateRow(
                    key=key,
                    channel=channel,
                    title=TEMPLATE_TITLES.get(key, key),
                    overridden=overridden,
                    updated_at=int(row.updated_at) if overridden and row is not None else None,
                )
            )
    return result


def _one_line(text: str | None) -> str | None:
    """A packaged subject file ends with a newline; the editor shows (and checks) one line."""
    return None if text is None else text.strip()


async def get_template(session: AsyncSession, key: str, channel: str) -> TemplateView:
    """The default and the current text of ``(key, channel)``. ``NotFound`` for an unknown pair."""
    _check_known(key, channel)
    default = load_default(key)
    row = await session.get(NotificationTemplate, (key, channel))
    overridden = row is not None and not row.is_default
    is_mail = channel == "email"
    if overridden and row is not None:
        subject, body, stamp = row.subject, row.body, int(row.updated_at)
    else:
        subject, body, stamp = default.subject, default.body, None
    return TemplateView(
        key=key,
        channel=channel,
        title=TEMPLATE_TITLES.get(key, key),
        default_subject=_one_line(default.subject) if is_mail else None,
        default_body=default.body,
        subject=_one_line(subject) if is_mail else None,
        body=body,
        overridden=overridden,
        updated_at=stamp,
    )


async def save_template(
    session: AsyncSession,
    *,
    actor: str,
    key: str,
    channel: str,
    subject: str | None,
    body: str,
    now: int,
) -> list[str]:
    """Validate and store an override of ``(key, channel)``; audit ``template.update``.

    Raises :class:`TemplateInvalid` (nothing is written) or ``NotFound``. The caller commits.
    Returns the Russian warnings of :func:`template_warnings` (the text was saved anyway).
    """
    _check_known(key, channel)
    problems = validate_template_text(key, channel, subject, body)
    if problems:
        raise TemplateInvalid(problems)
    new_body = normalize_text(body)
    new_subject = (subject or "").strip() if channel == "email" else None
    row = await session.get(NotificationTemplate, (key, channel))
    if row is None:
        session.add(
            NotificationTemplate(
                key=key,
                channel=channel,
                subject=new_subject,
                body=new_body,
                is_default=False,
                updated_at=now,
            )
        )
    else:
        row.subject = new_subject
        row.body = new_body
        row.is_default = False
        row.updated_at = now
    await session.flush()
    await audit.record(
        session,
        actor=actor,
        action="template.update",
        entity_type="notification_template",
        summary=f"Изменён шаблон {key} ({CHANNEL_LABELS.get(channel, channel)})",
        diff={
            "template_key": key,
            "channel": channel,
            "subject_len": None if new_subject is None else len(new_subject),
            "body_len": len(new_body),
        },
        now=now,
    )
    return template_warnings(key, new_subject, new_body)


async def reset_template(
    session: AsyncSession, *, actor: str, key: str, channel: str, now: int
) -> bool:
    """Delete the override (back to the packaged default); ``False`` if there was none.

    Audits ``template.reset`` only when something was removed. The caller commits.
    """
    _check_known(key, channel)
    row = await session.get(NotificationTemplate, (key, channel))
    if row is None:
        return False
    body_len = len(row.body)
    subject_len = None if row.subject is None else len(row.subject)
    was_override = not row.is_default
    await session.delete(row)
    await session.flush()
    if not was_override:
        return False
    await audit.record(
        session,
        actor=actor,
        action="template.reset",
        entity_type="notification_template",
        summary=f"Шаблон {key} ({CHANNEL_LABELS.get(channel, channel)}) возвращён по умолчанию",
        diff={
            "template_key": key,
            "channel": channel,
            "subject_len": subject_len,
            "body_len": body_len,
        },
        now=now,
    )
    return True


# ---------------------------------------------------------------------------------------------
# Reminder rules: validation (pure)
# ---------------------------------------------------------------------------------------------

MAX_OFFSET_DAYS: Final = 30
PLAN_KIND_ORDER: Final = ("paid", "trial", "free")
PLAN_KIND_LABELS: Final[Mapping[str, str]] = {
    "paid": "Платные",
    "trial": "Пробные",
    "free": "Бесплатные",
}
#: Names of the form fields of a rule.
RULE_FORM_FIELDS: Final = (
    "offset_days",
    "send_at_local",
    "audience",
    "template_key",
    "plan_kinds",
    "enabled",
)
PREVIEW_NAMES: Final = 20
#: User templates a *reminder* rule may send. ``user.expired`` and ``user.renewed`` have their own
#: producers (the expiry cut, the renewal) and dedup keys: a rule on them would tell a user whose
#: term is running that it is over, or that a payment was accepted, or say it twice.
REMINDER_USER_TEMPLATES: Final = (TPL_USER_REMINDER,)
#: Window length (seconds) below which the 5-minute reminder pass may miss a rule's time.
_SHORT_WINDOW_S: Final = 600

_AUDIENCES: Final = (ReminderAudience.USER.value, ReminderAudience.ADMIN.value)
_HHMM_RE: Final = re.compile(r"([01][0-9]|2[0-3]):([0-5][0-9])")


@dataclass(frozen=True, slots=True)
class RuleFields:
    """A validated rule definition."""

    offset_days: int
    send_at_local: str
    audience: str
    template_key: str
    plan_kinds: tuple[str, ...]
    enabled: bool = True

    @property
    def plan_kinds_text(self) -> str:
        return ",".join(self.plan_kinds)


class RuleInvalid(DomainError):
    """A rule was refused; ``errors`` maps a form field to its Russian message."""

    def __init__(self, errors: Mapping[str, str]) -> None:
        self.errors: dict[str, str] = dict(errors)
        first_field = next(iter(self.errors), None)
        message = self.errors[first_field] if first_field else "Правило не принято."
        super().__init__(message, first_field)


def _offset_phrase(offset_days: int) -> str:
    if offset_days < 0:
        count = -offset_days
        return f"за {count} {plural_ru(count, 'день', 'дня', 'дней')} до окончания"
    if offset_days == 0:
        return "в день окончания"
    return f"через {offset_days} {plural_ru(offset_days, 'день', 'дня', 'дней')} после окончания"


def rule_label(offset_days: int, send_at_local: str) -> str:
    """``'за 1 день до окончания, 12:00 МСК'`` (a rule has no name of its own)."""
    return f"{_offset_phrase(offset_days)}, {send_at_local} МСК"


def is_default_rule(offset_days: int, send_at_local: str, audience: str, template_key: str) -> bool:
    """Is this the default rule of design 8.3 (one day before, 12:00, the user reminder)?"""
    return (
        offset_days == DEFAULT_REMINDER_OFFSET_DAYS
        and send_at_local == DEFAULT_REMINDER_SEND_AT
        and audience == ReminderAudience.USER.value
        and template_key == TPL_USER_REMINDER
    )


def _as_int(value: object) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        text = value.strip()
        if re.fullmatch(r"[+-]?[0-9]{1,6}", text):
            return int(text)
    return None


def _split_kinds(value: object) -> list[str] | None:
    if isinstance(value, str):
        return [part.strip() for part in value.split(",") if part.strip()]
    if isinstance(value, list | tuple | set | frozenset):
        if not all(isinstance(item, str) for item in value):
            return None
        return [item.strip() for item in value]
    return None


def check_rule_fields(
    *,
    offset_days: object,
    send_at_local: object,
    audience: object,
    template_key: object,
    plan_kinds: object,
    enabled: object = True,
) -> RuleFields:
    """Validate a rule definition; ``RuleInvalid`` carries one message per bad field.

    ``offset_days``: an integer from -30 to 30. ``send_at_local``: exactly ``HH:MM`` 00:00-23:59,
    not in the 22:00-23:59 part of the quiet hours. ``audience``: ``user`` or ``admin``.
    ``template_key``: a catalog key whose namespace matches the audience (for users only the
    reminder, :data:`REMINDER_USER_TEMPLATES`). ``plan_kinds``: a
    non-empty subset of ``paid``, ``trial``, ``free`` (a comma-separated string or a collection),
    stored in canonical order.
    """
    errors: dict[str, str] = {}

    offset = _as_int(offset_days)
    if offset is None:
        errors["offset_days"] = "Смещение: целое число дней, например -1."
    elif not -MAX_OFFSET_DAYS <= offset <= MAX_OFFSET_DAYS:
        errors["offset_days"] = (
            f"Смещение должно быть от -{MAX_OFFSET_DAYS} до {MAX_OFFSET_DAYS} дней."
        )

    send_at = ""
    if not isinstance(send_at_local, str) or _HHMM_RE.fullmatch(send_at_local) is None:
        errors["send_at_local"] = "Время отправки: ЧЧ:ММ по Москве, от 00:00 до 23:59."
    else:
        send_at = send_at_local
        hour, _ = parse_send_at(send_at)
        if hour >= QUIET_START_HOUR:
            errors["send_at_local"] = (
                f"Время {send_at} попадает в тихие часы ({QUIET_START_HOUR:02d}:00-"
                f"{QUIET_END_HOUR:02d}:00 МСК): сообщения тогда не отправляются, "
                "и правило не сработало бы никогда."
            )

    if audience not in _AUDIENCES:
        errors["audience"] = "Выберите, кому отправлять: пользователю или администратору."

    key = template_key if isinstance(template_key, str) else ""
    if not known_template(key):
        errors["template_key"] = "Такого шаблона нет. Выберите шаблон из списка."
    elif audience in _AUDIENCES and not key.startswith(f"{audience}."):
        errors["template_key"] = (
            "Для пользователя нужен шаблон «user.*», для администратора «admin.*»."
        )
    elif audience == ReminderAudience.USER.value and key not in REMINDER_USER_TEMPLATES:
        errors["template_key"] = (
            "Пользователю можно отправлять по правилу только напоминание «user.reminder»: "
            "сообщения «срок истёк» и «доступ продлён» уходят сами, в своё время."
        )

    kinds_raw = _split_kinds(plan_kinds)
    kinds: tuple[str, ...] = ()
    if kinds_raw is None or not kinds_raw:
        errors["plan_kinds"] = "Отметьте хотя бы один тип пользователей."
    elif any(kind not in PLAN_KIND_ORDER for kind in kinds_raw):
        errors["plan_kinds"] = "Типы пользователей: платные, пробные, бесплатные."
    else:
        kinds = tuple(kind for kind in PLAN_KIND_ORDER if kind in kinds_raw)

    if errors:
        raise RuleInvalid(errors)
    assert offset is not None  # noqa: S101  (narrowed: no error was recorded)
    return RuleFields(
        offset_days=offset,
        send_at_local=send_at,
        audience=str(audience),
        template_key=key,
        plan_kinds=kinds,
        enabled=bool(enabled),
    )


def rule_warnings(fields: RuleFields) -> list[str]:
    """Non-blocking remarks about a valid (or an old, stored) rule, in Russian."""
    notes: list[str] = []
    hour, minute = parse_send_at(fields.send_at_local)
    if hour < QUIET_END_HOUR:
        notes.append(
            f"Время {fields.send_at_local} попадает в тихие часы: сообщение уйдёт в "
            f"{QUIET_END_HOUR:02d}:00 МСК."
        )
    elif QUIET_START_HOUR * 60 - (hour * 60 + minute) < _SHORT_WINDOW_S // 60:
        notes.append(
            f"Время {fields.send_at_local} почти упирается в тихие часы: если воркер в это "
            "короткое окно не проверит правила, напоминание в этот день не уйдёт. "
            "Лучше выбрать время пораньше."
        )
    if fields.audience == ReminderAudience.ADMIN.value:
        notes.append(
            "Правила для администратора пока ничего не отправляют: рассылку по ним "
            "выполняет только пользовательский планировщик."
        )
    elif fields.template_key not in REMINDER_USER_TEMPLATES:
        notes.append(
            f"Шаблон «{fields.template_key}» не предназначен для напоминаний: пользователь "
            "получит сообщение с неверным смыслом или второй раз. Выберите «user.reminder»."
        )
    return notes


# ---------------------------------------------------------------------------------------------
# Reminder rules: storage
# ---------------------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class RuleRow:
    """A rule as the screens show it."""

    id: int
    offset_days: int
    send_at_local: str
    audience: str
    template_key: str
    plan_kinds: tuple[str, ...]
    enabled: bool
    label: str
    is_default: bool
    queued_total: int

    def fields(self) -> RuleFields:
        return RuleFields(
            self.offset_days,
            self.send_at_local,
            self.audience,
            self.template_key,
            self.plan_kinds,
            self.enabled,
        )


def _kinds_of(text: str) -> tuple[str, ...]:
    parts = {part.strip() for part in str(text).split(",")}
    return tuple(kind for kind in PLAN_KIND_ORDER if kind in parts)


def _key_range(rule_id: int) -> tuple[str, str]:
    """Bounds of the dedup keys ``rem:{rule_id}:...`` (``;`` is the character after ``:``)."""
    return f"rem:{rule_id}:", f"rem:{rule_id};"


async def _history_counts(session: AsyncSession) -> dict[int, int]:
    """``{rule id: number of reminder notifications ever created}`` from the dedup keys."""
    keys = (
        await session.scalars(
            select(Notification.dedup_key).where(
                Notification.dedup_key >= "rem:", Notification.dedup_key < "rem;"
            )
        )
    ).all()
    counts: dict[int, int] = {}
    for dedup_key in keys:
        parts = dedup_key.split(":")
        if len(parts) >= 2 and parts[1].isdigit():
            counts[int(parts[1])] = counts.get(int(parts[1]), 0) + 1
    return counts


def _row(rule: ReminderRule, history: Mapping[int, int]) -> RuleRow:
    return RuleRow(
        id=int(rule.id),
        offset_days=int(rule.offset_days),
        send_at_local=str(rule.send_at_local),
        audience=str(rule.audience),
        template_key=str(rule.template_key),
        plan_kinds=_kinds_of(rule.plan_kinds),
        enabled=bool(rule.enabled),
        label=rule_label(int(rule.offset_days), str(rule.send_at_local)),
        is_default=is_default_rule(
            int(rule.offset_days),
            str(rule.send_at_local),
            str(rule.audience),
            str(rule.template_key),
        ),
        queued_total=history.get(int(rule.id), 0),
    )


async def list_rules(session: AsyncSession) -> list[RuleRow]:
    """All rules, oldest first, with the number of reminders each has produced so far."""
    history = await _history_counts(session)
    rules = (await session.scalars(select(ReminderRule).order_by(ReminderRule.id))).all()
    return [_row(rule, history) for rule in rules]


async def get_rule(session: AsyncSession, rule_id: int) -> RuleRow:
    """One rule; ``NotFound`` if it does not exist."""
    rule = await session.get(ReminderRule, rule_id) if _is_id(rule_id) else None
    if rule is None:
        raise NotFound("Правило не найдено.")
    return _row(rule, await _history_counts(session))


def _is_id(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and 0 < value < 2**62


async def _next_rule_id(session: AsyncSession) -> int:
    """An id above every rule id in the table and in every ``rem:`` dedup key ever written.

    SQLite reuses the id of the newest deleted row; a new rule on that id would inherit the dedup
    keys of the deleted one and its reminders would be skipped silently.
    """
    in_table = await session.scalar(select(func.max(ReminderRule.id))) or 0
    tail = func.substr(Notification.dedup_key, 5)
    in_history = (
        await session.scalar(
            select(
                func.max(sa_cast(func.substr(tail, 1, func.instr(tail, ":") - 1), Integer))
            ).where(Notification.dedup_key >= "rem:", Notification.dedup_key < "rem;")
        )
        or 0
    )
    return int(max(in_table, in_history)) + 1


async def _check_no_overlap(
    session: AsyncSession, fields: RuleFields, *, exclude_id: int | None
) -> None:
    """Refuse a rule that would send the same message to the same users as another rule."""
    others = (await session.scalars(select(ReminderRule))).all()
    for other in others:
        if exclude_id is not None and other.id == exclude_id:
            continue
        if (
            other.offset_days == fields.offset_days
            and other.audience == fields.audience
            and other.template_key == fields.template_key
            and set(_kinds_of(other.plan_kinds)) & set(fields.plan_kinds)
        ):
            raise RuleInvalid(
                {
                    "offset_days": (
                        "Такое правило уже есть "
                        f"({rule_label(int(other.offset_days), str(other.send_at_local))}): "
                        "пользователи получили бы одно и то же сообщение дважды. "
                        "Измените существующее правило."
                    )
                }
            )


def _diff_of(fields: RuleFields) -> dict[str, Any]:
    return {
        "offset_days": fields.offset_days,
        "send_at_local": fields.send_at_local,
        "audience": fields.audience,
        "template_key": fields.template_key,
        "plan_kinds": fields.plan_kinds_text,
        "enabled": fields.enabled,
    }


async def create_rule(
    session: AsyncSession, *, actor: str, fields: RuleFields, now: int
) -> RuleRow:
    """Create a rule; audit ``reminder_rule.create``. ``RuleInvalid`` on an overlap."""
    await _check_no_overlap(session, fields, exclude_id=None)
    rule = ReminderRule(
        id=await _next_rule_id(session),
        offset_days=fields.offset_days,
        send_at_local=fields.send_at_local,
        audience=fields.audience,
        template_key=fields.template_key,
        plan_kinds=fields.plan_kinds_text,
        enabled=fields.enabled,
    )
    session.add(rule)
    await session.flush()
    await audit.record(
        session,
        actor=actor,
        action="reminder_rule.create",
        entity_type="reminder_rule",
        entity_id=int(rule.id),
        summary="Создано правило напоминаний: "
        + rule_label(fields.offset_days, fields.send_at_local),
        diff=_diff_of(fields),
        now=now,
    )
    return _row(rule, {})


async def update_rule(
    session: AsyncSession,
    rule_id: int,
    *,
    actor: str,
    fields: RuleFields,
    now: int,
    confirm_disable_default: bool = False,
) -> RuleRow:
    """Replace the definition of a rule; audit ``reminder_rule.update``.

    The rule keeps its id, so nothing already queued or sent can be produced again and no queued
    row is touched. Switching the default rule off needs ``confirm_disable_default``; otherwise
    ``RuleInvalid`` (field ``enabled``).
    """
    rule = await session.get(ReminderRule, rule_id) if _is_id(rule_id) else None
    if rule is None:
        raise NotFound("Правило не найдено.")
    before = _row(rule, {})
    if before.is_default and before.enabled and not fields.enabled and not confirm_disable_default:
        raise RuleInvalid({"enabled": _DISABLE_DEFAULT_WARNING})
    await _check_no_overlap(session, fields, exclude_id=rule_id)
    rule.offset_days = fields.offset_days
    rule.send_at_local = fields.send_at_local
    rule.audience = fields.audience
    rule.template_key = fields.template_key
    rule.plan_kinds = fields.plan_kinds_text
    rule.enabled = fields.enabled
    await session.flush()
    await audit.record(
        session,
        actor=actor,
        action="reminder_rule.update",
        entity_type="reminder_rule",
        entity_id=rule_id,
        summary="Изменено правило напоминаний: "
        + rule_label(fields.offset_days, fields.send_at_local),
        diff={"before": _diff_of(before.fields()), "after": _diff_of(fields)},
        now=now,
    )
    return _row(rule, {})


_DISABLE_DEFAULT_WARNING: Final = (
    "Это основное правило «за 1 день до окончания, 12:00»: без него пользователи перестанут "
    "получать напоминания об окончании срока. Отметьте подтверждение, чтобы выключить его."
)


async def set_rule_enabled(
    session: AsyncSession,
    rule_id: int,
    *,
    actor: str,
    enabled: bool,
    now: int,
    confirm: bool = False,
) -> bool:
    """Switch a rule on or off; ``False`` when it was already in that state (nothing audited).

    Switching the default rule off needs ``confirm``, otherwise ``RuleInvalid`` (``enabled``).
    """
    rule = await session.get(ReminderRule, rule_id) if _is_id(rule_id) else None
    if rule is None:
        raise NotFound("Правило не найдено.")
    row = _row(rule, {})
    if row.enabled == enabled:
        return False
    if row.is_default and not enabled and not confirm:
        raise RuleInvalid({"enabled": _DISABLE_DEFAULT_WARNING})
    rule.enabled = enabled
    await session.flush()
    await audit.record(
        session,
        actor=actor,
        action="reminder_rule.enable" if enabled else "reminder_rule.disable",
        entity_type="reminder_rule",
        entity_id=rule_id,
        summary=(f"Правило напоминаний {'включено' if enabled else 'выключено'}: {row.label}"),
        diff={"enabled": enabled},
        now=now,
    )
    return True


async def delete_rule(
    session: AsyncSession, rule_id: int, *, actor: str, now: int, confirm: bool = False
) -> RuleRow:
    """Delete a rule (its notifications stay as history); audit ``reminder_rule.delete``.

    Deleting the default rule needs ``confirm`` (``RuleInvalid``, field ``enabled``).
    """
    rule = await session.get(ReminderRule, rule_id) if _is_id(rule_id) else None
    if rule is None:
        raise NotFound("Правило не найдено.")
    row = _row(rule, {})
    if row.is_default and not confirm:
        raise RuleInvalid({"enabled": _DELETE_DEFAULT_WARNING})
    await session.delete(rule)
    await session.flush()
    await audit.record(
        session,
        actor=actor,
        action="reminder_rule.delete",
        entity_type="reminder_rule",
        entity_id=rule_id,
        summary=f"Удалено правило напоминаний: {row.label}",
        diff=_diff_of(row.fields()),
        now=now,
    )
    return row


_DELETE_DEFAULT_WARNING: Final = (
    "Это основное правило «за 1 день до окончания, 12:00»: после удаления напоминания об "
    "окончании срока перестанут приходить. Отметьте подтверждение, чтобы удалить его."
)


# ---------------------------------------------------------------------------------------------
# Reminder rules: who would be reminded today
# ---------------------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class RuleTargets:
    """Who a rule would remind today (read-only)."""

    target_date: date | None
    total: int
    names: tuple[str, ...]
    more: int
    without_mailbox: int
    already_queued: int


def _msk_midnight(day: date) -> int:
    return int(datetime.combine(day, time(0, 0), tzinfo=MSK).timestamp())


async def preview_targets(session: AsyncSession, rule_id: int, now: int) -> RuleTargets:
    """The users ``rule_id`` would remind today, by the conditions of ``plan_reminders``.

    Active, non-system users with an expiry on the Moscow date ``today - offset_days`` whose plan
    kind the rule covers (a rule at or before the expiry also needs the expiry to be still ahead).
    Ignores whether the rule is enabled and whether its send time has come: it answers "who would
    it be today". ``total`` counts all of them, ``names`` are the first 20 by id.
    """
    rule = await get_rule(session, rule_id)
    target = _target_date(rule.offset_days, now)
    if target is None or not rule.plan_kinds:
        return RuleTargets(target, 0, (), 0, 0, 0)
    start = _msk_midnight(target)
    end = _msk_midnight(target + timedelta(days=1))
    floor = max(start, now + 1) if rule.offset_days <= 0 else start
    found = (
        await session.execute(
            select(User, Plan.kind)
            .join(Plan, Plan.id == User.plan_id)
            .where(
                User.status == UserStatus.ACTIVE.value,
                User.is_system.is_(False),
                User.expires_at.is_not(None),
                User.expires_at >= floor,
                User.expires_at < end,
                Plan.kind.in_(list(rule.plan_kinds)),
            )
            .order_by(User.id)
        )
    ).all()
    names: list[str] = []
    without_mailbox = 0
    keys: list[str] = []
    for user, _plan_kind in found:
        if len(names) < PREVIEW_NAMES:
            names.append((user.display_name or "").strip() or user.username)
        if delivery_for_user(user).suppressed:
            without_mailbox += 1
        if user.expires_at is not None:
            keys.append(reminder_dedup_key(rule.id, user.id, user.expires_at))
    already = 0
    if keys:
        for chunk_start in range(0, len(keys), 500):
            chunk = keys[chunk_start : chunk_start + 500]
            already += int(
                await session.scalar(
                    select(func.count())
                    .select_from(Notification)
                    .where(Notification.dedup_key.in_(chunk))
                )
                or 0
            )
    total = len(found)
    return RuleTargets(
        target_date=target,
        total=total,
        names=tuple(names),
        more=max(total - len(names), 0),
        without_mailbox=without_mailbox,
        already_queued=already,
    )


def _target_date(offset_days: int, now: int) -> date | None:
    try:
        return expiry_date(now) - timedelta(days=offset_days)
    except OverflowError:
        return None
