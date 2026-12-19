"""The Notifications screen ("Уведомления", design 3, 8.1-8.4, 9.4, 11.5): the outbox journal.

==========================================  ===================================================
``GET  /notifications``                     summary strip + filtered journal, newest first
``GET  /notifications/summary``             the strip only (polled by htmx every 30 s)
``GET  /notifications/channels``            channel settings, test buttons, last test results
``POST /notifications/channels``            save the bot token / SMTP password / admin contact
``POST /notifications/channels/admins``     save the Telegram ids of the bot admins (T10)
``POST /notifications/channels/admins/reset``  delete the panel list: the file value applies again
``POST /notifications/channels/test/{k}``   queue an admin test message (``telegram``/``email``)
``GET  /notifications/{id}``                one notification: text as stored, timeline
``POST /notifications/{id}/retry``          failed|unknown ADMIN row -> pending
``POST /notifications/{id}/cancel``         pending row -> cancelled
``POST /notifications/{id}/checked``        unknown USER row -> annotated «проверено вручную»
==========================================  ===================================================

Query parameters of the journal (all optional, validated against allowlists): ``status`` (the
seven statuses), ``kind`` (``admin|user``), ``channel`` (the four channels), ``template`` (a key the
panel knows or one that occurs in the journal) and ``page`` (clamped).

Decisions where the design is silent (the safer option was taken):

* **A bad filter is an error, not "show everything"** (as on the alerts screen): an unknown
  status, kind, channel or template answers ``422`` with the form re-rendered and no list. A
  page number that is not a plausible number is the first page; one beyond the end is the last.
* **The rules live in the domain** (:mod:`mtpanel.domain.notify_admin`): which button a row has,
  the retry policy, the user-channel rule, the audit rows. This module only parses, calls and
  renders. A row whose state changed since the admin looked (the form carries the status that was
  shown) is refused with a flash, never applied to the new state.
* **Secrets never reach a template.** The settings page gets "set / not set" and a fingerprint of
  the stored ciphertext; the token and password inputs are never given a value, not even after a
  validation error. The master key (``app.state.secret_box`` or ``load_master_key``) is needed
  only when a secret is submitted.
* **Everything shown is redacted again** (errors, recipients masked, stored bodies); a chat id is
  shown as it is, an e-mail address partially masked.
* **After an action** the browser returns to the page it came from (``next`` is accepted only
  when it is a same-site path under ``/notifications``).
* **The polled fragment is a plain GET without the base context**, so a poll neither pops flash
  messages nor extends the session.
"""

from __future__ import annotations

import logging
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Annotated, Any, Final, Literal
from urllib.parse import urlsplit

from fastapi import APIRouter, Depends, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response

from mtpanel.config import Settings
from mtpanel.crypto import CryptoError, SecretBox, load_master_key
from mtpanel.db.engine import read_session, write_tx
from mtpanel.db.enums import NotificationChannel, NotificationStatus
from mtpanel.domain import notify_admin as admin_domain
from mtpanel.domain import ops_query
from mtpanel.domain import telegram_admins as admins_domain
from mtpanel.domain.errors import Conflict, DomainError, NotFound, ValidationError
from mtpanel.domain.notify_admin import Action, NotificationRow
from mtpanel.domain.outbox import MAX_ATTEMPTS
from mtpanel.web.deps import CurrentAdmin, DbSession, Sessionmaker, flash, render
from mtpanel.web.errors import WebError
from mtpanel.web.forms import read_form, safe_next
from mtpanel.web.nav import NavItem
from mtpanel.web.routes.backups import age_ru, number_ru
from mtpanel.web.routes.settings import CONFIG_FILE
from mtpanel.web.templating import get_env

__all__ = [
    "CHANNEL_LABELS",
    "NAV",
    "STATUS_BADGES",
    "TEMPLATE_LABELS",
    "RowView",
    "build_row_views",
    "router",
]

logger = logging.getLogger("mtpanel.web.notifications")

router = APIRouter()
NAV = [NavItem("Уведомления", "/notifications", order=28)]

Level = Literal["success", "info", "warning", "danger"]

_ID_RE: Final = re.compile(r"[0-9]{1,18}")
_PAGE_RE: Final = re.compile(r"[0-9]{1,6}")
_TEMPLATE_RE: Final = re.compile(r"[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+")

#: status -> (badge tone, Russian label)
STATUS_BADGES: Final[Mapping[str, tuple[str, str]]] = {
    NotificationStatus.PENDING.value: ("secondary", "Ожидает"),
    NotificationStatus.SENDING.value: ("info", "Отправляется"),
    NotificationStatus.SENT.value: ("success", "Отправлено"),
    NotificationStatus.FAILED.value: ("danger", "Не доставлено"),
    NotificationStatus.CANCELLED.value: ("secondary", "Отменено"),
    NotificationStatus.SUPPRESSED.value: ("secondary", "Не отправлялось"),
    NotificationStatus.UNKNOWN.value: ("warning", "Результат неизвестен"),
}
STATUS_OPTIONS: Final = (("", "Любой"), *((k, v[1]) for k, v in STATUS_BADGES.items()))

CHANNEL_LABELS: Final[Mapping[str, str]] = {
    NotificationChannel.TG_ADMIN.value: "Telegram, администратору",
    NotificationChannel.EMAIL_ADMIN.value: "E-mail, администратору",
    NotificationChannel.EMAIL_USER.value: "E-mail, пользователю",
    NotificationChannel.TG_USER.value: "Telegram, пользователю",
}
CHANNEL_OPTIONS: Final = (("", "Любой"), *CHANNEL_LABELS.items())
KIND_OPTIONS: Final = (("", "Любой"), ("admin", "Администратор"), ("user", "Пользователь"))

TEMPLATE_LABELS: Final[Mapping[str, str]] = {
    "admin.alert_fired": "Оповещение: сработало",
    "admin.alert_resolved": "Оповещение: восстановлено",
    "admin.alert_repeat": "Оповещение: напоминание",
    "admin.device_over": "Превышение устройств",
    "admin.digest": "Ежедневная сводка",
    "admin.notify_failed": "Сообщение не доставлено",
    "admin.test": "Проверка связи",
    "user.reminder": "Напоминание о сроке",
    "user.expired": "Срок истёк",
    "user.renewed": "Продление",
    "user.announcement": "Рассылка",
    "user.links": "Ссылки для подключения",
    "user.link_code": "Код привязки Telegram",
    "user.trial_code": "Код пробного доступа",
    "user.trial_ended": "Пробный доступ закончился",
}

ACTION_LABELS: Final[Mapping[Action, str]] = {
    Action.RETRY: "Повторить отправку",
    Action.CANCEL: "Отменить",
    Action.CHECKED: "Проверено вручную",
}
ACTION_CONFIRM: Final[Mapping[Action, str]] = {
    Action.RETRY: "Поставить сообщение в очередь на повторную отправку?",
    Action.CANCEL: "Отменить это уведомление? Оно не будет отправлено.",
    Action.CHECKED: (
        "Отметить, что вы проверили доставку вручную? "
        "Сообщение всё равно не будет отправлено заново."
    ),
}
ACTION_ORDER: Final = (Action.RETRY, Action.CANCEL, Action.CHECKED)

#: What the test buttons say.
TEST_LABELS: Final = {"telegram": "Отправить тест в Telegram", "email": "Отправить тест на e-mail"}

MAX_ERROR_SHOWN: Final = 300


# --- view models --------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class RowView:
    """A journal row with its labels ready for the template."""

    row: NotificationRow
    status_tone: str
    status_label: str
    channel_label: str
    template_label: str
    template_known: bool
    actions: tuple[Action, ...]
    age: str
    error_short: str | None


def build_row_views(
    rows: tuple[NotificationRow, ...] | list[NotificationRow], now: int
) -> list[RowView]:
    """The display models of ``rows`` (``now`` only for the relative age)."""
    views: list[RowView] = []
    for row in rows:
        tone, label = STATUS_BADGES.get(row.status, ("secondary", row.status))
        template = TEMPLATE_LABELS.get(row.template_key)
        error = row.last_error
        views.append(
            RowView(
                row=row,
                status_tone=tone,
                status_label=label,
                channel_label=CHANNEL_LABELS.get(row.channel, row.channel),
                template_label=template or row.template_key,
                template_known=template is not None,
                actions=tuple(a for a in ACTION_ORDER if a in row.actions),
                age=age_ru(max(0, now - row.created_at)),
                error_short=None
                if error is None
                else (
                    error if len(error) <= MAX_ERROR_SHOWN else error[: MAX_ERROR_SHOWN - 1] + "…"
                ),
            )
        )
    return views


@dataclass(frozen=True, slots=True)
class Filters:
    """The validated query string; ``errors`` maps a field to its message (Russian)."""

    status: str = ""
    kind: str = ""
    channel: str = ""
    template: str = ""
    page: int = 1
    errors: dict[str, str] = field(default_factory=dict)

    @property
    def filtered(self) -> bool:
        return bool(self.status or self.kind or self.channel or self.template)

    def domain(self) -> admin_domain.NotificationFilters:
        return admin_domain.NotificationFilters(
            status=self.status or None,
            kind=self.kind or None,
            channel=self.channel or None,
            template=self.template or None,
        )


def parse_filters(request: Request, known_templates: set[str]) -> Filters:
    """Validate the query string against the allowlists (see the module docstring)."""
    params = request.query_params
    errors: dict[str, str] = {}

    def choice(name: str, options: tuple[tuple[str, str], ...], message: str) -> str:
        value = params.get(name, "").strip()
        if value not in {key for key, _ in options}:
            errors[name] = message
            return ""
        return value

    status = choice("status", STATUS_OPTIONS, "Выберите статус из списка.")
    kind = choice("kind", KIND_OPTIONS, "Выберите получателя из списка.")
    channel = choice("channel", CHANNEL_OPTIONS, "Выберите канал из списка.")
    template = params.get("template", "").strip()
    if template and (not _TEMPLATE_RE.fullmatch(template) or template not in known_templates):
        errors["template"] = "Такого шаблона нет в списке."
        template = ""
    raw_page = params.get("page", "")
    page = min(max(int(raw_page), 1), admin_domain.MAX_PAGE) if _PAGE_RE.fullmatch(raw_page) else 1
    return Filters(status, kind, channel, template, page, errors)


def _own_target(request: Request) -> str:
    query = request.scope.get("query_string", b"").decode("latin-1")
    return "/notifications" + (f"?{query}" if query else "")


def _summary_context(data: admin_domain.Summary, now: int, worker_alive: bool) -> dict[str, Any]:
    counts = data.counts
    return {
        "counts": [
            (status, STATUS_BADGES[status][1], STATUS_BADGES[status][0], counts[status])
            for status in STATUS_BADGES
        ],
        "oldest_pending": None
        if data.oldest_pending_age is None
        else age_ru(data.oldest_pending_age).replace(" назад", ""),
        "oldest_pending_seconds": data.oldest_pending_age,
        "last_sent": [
            (
                CHANNEL_LABELS[channel],
                at,
                None if at is None else age_ru(max(0, now - at)),
            )
            for channel, at in data.last_sent.items()
        ],
        "telegram_outage": data.telegram_outage,
        "worker_alive": worker_alive,
    }


async def _summary(db: Any, now: int) -> dict[str, Any]:
    data = await admin_domain.summary(db, now)
    worker = await ops_query.worker_status(db, now)
    return _summary_context(data, now, worker.alive)


# --- the journal --------------------------------------------------------------------------------


@router.get("/notifications")
async def notifications_list(request: Request, admin: CurrentAdmin, db: DbSession) -> Response:
    now: int = request.app.state.clock.now()
    present = await admin_domain.template_keys(db)
    template_options = [
        ("", "Любой"),
        *(
            (key, TEMPLATE_LABELS.get(key, key))
            for key in admin_domain.known_template_keys(present)
        ),
    ]
    filters = parse_filters(request, {key for key, _ in template_options if key})
    context: dict[str, Any] = {
        "filters": filters,
        "status_options": STATUS_OPTIONS,
        "kind_options": KIND_OPTIONS,
        "channel_options": CHANNEL_OPTIONS,
        "template_options": template_options,
        "views": [],
        "total_text": "0",
        "page": 1,
        "pages": 1,
        "next_target": "/notifications",
        "summary": await _summary(db, now),
        "max_attempts": MAX_ATTEMPTS,
        "action_labels": ACTION_LABELS,
        "action_confirm": ACTION_CONFIRM,
    }
    if filters.errors:
        return render(request, "notifications/list.html", context, status_code=422)
    page = await admin_domain.list_notifications(db, filters.domain(), filters.page)
    context.update(
        {
            "views": build_row_views(page.rows, now),
            "total_text": number_ru(page.total),
            "page": page.page,
            "pages": page.pages,
            "next_target": _own_target(request),
        }
    )
    return render(request, "notifications/list.html", context)


@router.get("/notifications/summary")
async def notifications_summary(request: Request, admin: CurrentAdmin, db: DbSession) -> Response:
    """The strip only (no base context: nothing is popped, nothing is written)."""
    now: int = request.app.state.clock.now()
    body = (
        get_env()
        .get_template("notifications/_summary.html")
        .render(summary=await _summary(db, now))
    )
    return HTMLResponse(body)


# --- channel settings ---------------------------------------------------------------------------


def _secret_box(request: Request) -> SecretBox | None:
    """The box that seals the secrets, or ``None`` when the master key cannot be loaded."""
    box = getattr(request.app.state, "secret_box", None)
    if isinstance(box, SecretBox):
        return box
    try:
        box = SecretBox(load_master_key())
    except CryptoError as exc:  # the text names a file, never key material
        logger.error("master key unavailable: %s", exc)
        return None
    request.app.state.secret_box = box
    return box


def _config_rows(settings: Settings) -> list[tuple[str, str]]:
    """The read-only values of the configuration file (no secret among them)."""
    smtp = settings.smtp
    chat = settings.telegram.admin_chat_id
    dash = "не задано"
    return [
        ("Чат администратора в Telegram", str(chat) if chat is not None else dash),
        ("SMTP: сервер", f"{smtp.host}:{smtp.port}" if smtp.host else dash),
        ("SMTP: шифрование", "STARTTLS" if smtp.starttls else "без STARTTLS"),
        ("SMTP: пользователь", smtp.user or dash),
        ("SMTP: адрес отправителя", smtp.from_addr or dash),
        ("SMTP: имя отправителя", smtp.from_name or "нет"),
        ("SMTP: адрес для ответа (Reply-To)", smtp.reply_to or "нет"),
        ("Адреса администратора", ", ".join(smtp.admin_to) if smtp.admin_to else dash),
    ]


async def _channels_context(
    request: Request,
    db: Any,
    *,
    errors: Mapping[str, str] | None = None,
    contact: str | None = None,
    admin_ids_text: str | None = None,
) -> dict[str, Any]:
    now: int = request.app.state.clock.now()
    settings: Settings = request.app.state.settings
    state = await admin_domain.channels_state(db)
    tests = await admin_domain.last_tests(db)
    admins = await admins_domain.load_admin_ids_state(db, settings.telegram.admin_user_ids)
    return {
        "state": state,
        "admins": admins,
        "admin_ids_text": (
            " ".join(str(i) for i in admins.effective) if admin_ids_text is None else admin_ids_text
        ),
        "admins_max": admins_domain.MAX_ADMINS,
        "errors": dict(errors or {}),
        "contact_value": state.admin_contact if contact is None else contact,
        "config_rows": _config_rows(settings),
        "config_file": CONFIG_FILE,
        "contact_max": admin_domain.ADMIN_CONTACT_MAX_CHARS,
        "test_labels": TEST_LABELS,
        "tests": {
            kind: None if row is None else build_row_views([row], now)[0]
            for kind, row in tests.items()
        },
        "rate_limit_s": admin_domain.TEST_RATE_LIMIT_S,
        "worker_alive": (await ops_query.worker_status(db, now)).alive,
    }


@router.get("/notifications/channels")
async def channels_page(request: Request, admin: CurrentAdmin, db: DbSession) -> Response:
    return render(request, "notifications/channels.html", await _channels_context(request, db))


@router.post("/notifications/channels")
async def channels_save(request: Request, admin: CurrentAdmin, sm: Sessionmaker) -> Response:
    form = await read_form(request)
    bot_token = form.get("bot_token", "").strip()  # a pasted token often has a stray newline
    smtp_password = form.get("smtp_password", "")
    contact = form.get("admin_contact", "")
    errors = admin_domain.validate_channels_input(
        bot_token=bot_token, smtp_password=smtp_password, admin_contact=contact
    )
    now: int = request.app.state.clock.now()
    if not errors:
        box = _secret_box(request) if (bot_token or smtp_password) else None
        try:
            async with write_tx(sm) as session:
                result = await admin_domain.save_channels(
                    session,
                    box=box,
                    actor=admin.actor,
                    bot_token=bot_token,
                    smtp_password=smtp_password,
                    admin_contact=contact,
                    now=now,
                )
        except ValidationError as exc:
            errors = {exc.field or "form": exc.message}
        else:
            flash(request, *_saved_message(result))
            return RedirectResponse("/notifications/channels", status_code=303)
    async with read_session(sm) as db:
        context = await _channels_context(request, db, errors=errors, contact=contact)
    return render(request, "notifications/channels.html", context, status_code=422)


@router.post("/notifications/channels/admins")
async def admins_save(request: Request, admin: CurrentAdmin, sm: Sessionmaker) -> Response:
    """Store the bot admins' Telegram ids (an empty list is refused: nobody could use the bot)."""
    form = await read_form(request)
    text = form.get("admin_ids", "")
    now: int = request.app.state.clock.now()
    try:
        ids = admins_domain.parse_admin_ids_text(text)
        async with write_tx(sm) as session:
            await admins_domain.set_admin_ids(session, ids, actor=admin.actor, now=now)
    except ValidationError as exc:
        async with read_session(sm) as db:
            context = await _channels_context(
                request, db, errors={"admin_ids": exc.message}, admin_ids_text=text
            )
        return render(request, "notifications/channels.html", context, status_code=422)
    flash(
        request,
        f"Список администраторов бота сохранён ({len(ids)}). Бот подхватит его за минуту.",
        "success",
    )
    return RedirectResponse("/notifications/channels#admins", status_code=303)


@router.post("/notifications/channels/admins/reset")
async def admins_reset(request: Request, admin: CurrentAdmin, sm: Sessionmaker) -> Response:
    """Delete the panel's list so the ``[telegram] admin_user_ids`` of the file applies again."""
    await read_form(request)
    now: int = request.app.state.clock.now()
    async with write_tx(sm) as session:
        removed = await admins_domain.reset_admin_ids(session, actor=admin.actor, now=now)
    flash(
        request,
        "Список из панели удалён: действует список из файла настроек."
        if removed
        else "В панели не было своего списка: действует список из файла настроек.",
        "success" if removed else "info",
    )
    return RedirectResponse("/notifications/channels#admins", status_code=303)


def _saved_message(result: admin_domain.SaveResult) -> tuple[str, Level]:
    if not result.any:
        return "Ничего не изменилось: поля секретов были пустыми, контакт тот же.", "info"
    parts: list[str] = []
    if result.bot_token:
        parts.append("токен Telegram-бота")
    if result.smtp_password:
        parts.append("пароль SMTP")
    if result.admin_contact:
        parts.append("контакт администратора")
    text = "Сохранено: " + ", ".join(parts) + "."
    if result.bot_token or result.smtp_password:
        text += " Воркер подхватит новые секреты сам, перезапуск не нужен."
    return text, "success"


def _test_kind(kind: str) -> str:
    if kind not in admin_domain.TEST_KINDS:
        raise WebError(404, "Такого канала нет.")
    return kind


TestKind = Annotated[str, Depends(_test_kind)]


@router.post("/notifications/channels/test/{kind}")
async def channels_test(
    request: Request, kind: TestKind, admin: CurrentAdmin, sm: Sessionmaker
) -> Response:
    settings: Settings = request.app.state.settings
    now: int = request.app.state.clock.now()
    message: str
    level: Level = "success"
    try:
        async with write_tx(sm) as session:
            await admin_domain.enqueue_test(
                session, kind=kind, settings=settings, actor=admin.actor, now=now
            )
        message = (
            "Тестовое сообщение поставлено в очередь. Результат появится ниже, в блоке "
            "«Результат последней проверки», когда воркер его отправит."
        )
    except admin_domain.RateLimited as exc:
        message, level = exc.message, "warning"
    except admin_domain.AlreadyQueued as exc:
        message, level = exc.message, "info"
    except DomainError as exc:
        message, level = exc.message, "danger"
    flash(request, message, level)
    return RedirectResponse("/notifications/channels#tests", status_code=303)


# --- detail and actions -------------------------------------------------------------------------


def _notification_id(notification_id: str) -> int:
    """The ``{notification_id}`` path segment; anything that is not a plausible id is a 404."""
    if not _ID_RE.fullmatch(notification_id):
        raise WebError(404, "Уведомление не найдено.")
    return int(notification_id)


NotificationId = Annotated[int, Depends(_notification_id)]


@router.get("/notifications/{notification_id}")
async def notification_detail(
    request: Request, notification_id: NotificationId, admin: CurrentAdmin, db: DbSession
) -> Response:
    now: int = request.app.state.clock.now()
    try:
        detail = await admin_domain.get_detail(db, notification_id)
    except NotFound as exc:
        raise WebError(404, exc.message) from exc
    view = build_row_views([detail.row], now)[0]
    return render(
        request,
        "notifications/detail.html",
        {
            "detail": detail,
            "view": view,
            "max_attempts": MAX_ATTEMPTS,
            "action_labels": ACTION_LABELS,
            "action_confirm": ACTION_CONFIRM,
            "next_target": f"/notifications/{notification_id}",
            "channel_labels": CHANNEL_LABELS,
        },
    )


_RETURN_PATH_RE: Final = re.compile(r"/notifications(/[0-9]{1,18}|/channels)?")


def _return_to(form: Mapping[str, str], notification_id: int) -> RedirectResponse:
    """Back to the page the admin came from: ``/notifications`` or one notification's page."""
    target = safe_next(form.get("next"), "/notifications")
    path = urlsplit(target).path
    if _RETURN_PATH_RE.fullmatch(path) is None:
        target, path = "/notifications", "/notifications"
    if path == "/notifications" and "#" not in target:
        target = f"{target}#n-{notification_id}"
    return RedirectResponse(target, status_code=303)


_DONE: Final[Mapping[Action, str]] = {
    Action.RETRY: "Уведомление №{id} поставлено в очередь на повторную отправку.",
    Action.CANCEL: "Уведомление №{id} отменено: оно не будет отправлено.",
    Action.CHECKED: "Уведомление №{id} отмечено как проверенное вручную. Повторно оно не уйдёт.",
}


async def _act(
    request: Request,
    admin: CurrentAdmin,
    sm: Sessionmaker,
    notification_id: int,
    action: Action,
) -> Response:
    form = await read_form(request)
    seen = form.get("seen", "").strip() or None
    if seen is not None and seen not in STATUS_BADGES:
        raise WebError(422, "Неверный статус в форме. Обновите страницу.")
    now: int = request.app.state.clock.now()
    operations = {
        Action.RETRY: admin_domain.retry,
        Action.CANCEL: admin_domain.cancel,
        Action.CHECKED: admin_domain.mark_checked,
    }
    message: str
    level: Level = "success"
    try:
        async with write_tx(sm) as session:
            await operations[action](
                session, notification_id, actor=admin.actor, now=now, expected_status=seen
            )
        message = _DONE[action].format(id=notification_id)
    except NotFound as exc:
        raise WebError(404, exc.message) from exc
    except Conflict as exc:
        message, level = exc.message, "warning"
    flash(request, message, level)
    return _return_to(form, notification_id)


@router.post("/notifications/{notification_id}/retry")
async def notification_retry(
    request: Request, notification_id: NotificationId, admin: CurrentAdmin, sm: Sessionmaker
) -> Response:
    return await _act(request, admin, sm, notification_id, Action.RETRY)


@router.post("/notifications/{notification_id}/cancel")
async def notification_cancel(
    request: Request, notification_id: NotificationId, admin: CurrentAdmin, sm: Sessionmaker
) -> Response:
    return await _act(request, admin, sm, notification_id, Action.CANCEL)


@router.post("/notifications/{notification_id}/checked")
async def notification_checked(
    request: Request, notification_id: NotificationId, admin: CurrentAdmin, sm: Sessionmaker
) -> Response:
    return await _act(request, admin, sm, notification_id, Action.CHECKED)
