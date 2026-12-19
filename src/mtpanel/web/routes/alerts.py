"""The Alerts screen ("Оповещения", design 3, 9.4): open alerts, history and the admin actions.

========================================  ======================================================
``GET  /alerts``                          open alerts first, then the resolved history
``POST /alerts/{id}/ack``                 acknowledge (stops the repeats of a critical alert)
``POST /alerts/{id}/mute``                silence for 1 hour or 24 hours (``duration=1h|24h``)
``POST /alerts/{id}/unmute``              lift a mute early
========================================  ======================================================

Query parameters of the list (all optional, validated against allowlists): ``severity``
(``critical|warning|info``), ``state`` (``open|pending|firing|resolved``), ``rule`` (a rule the
panel knows or one that occurs in the table) and ``page`` (history page, clamped).

Decisions where the design is silent (the safer option was taken):

* **A bad filter is an error, not "show everything".** As on the audit log, an unknown severity,
  state or rule answers ``422`` with the form re-rendered and no list: a list that silently
  ignored a filter would be read as "no alerts". The page number is only clamped (anything that
  is not a plausible number is the first page).
* **The domain writes the audit rows.** :func:`mtpanel.domain.alerts.ack` / ``mute`` /
  ``unmute`` record ``alert.ack`` / ``alert.mute`` / ``alert.unmute`` (entity ``alert``, the alert
  id, rule and subject; no secret) in the same transaction. An action that changes nothing (a
  second acknowledge, lifting a mute that is not there) writes no row, and the flash says so.
* **Unknown id: 404 page. Closed alert: a flash and the list.** An alert that resolved while the
  page was open is normal, so it is a warning and a redirect rather than an error page.
* **Mute durations are an allowlist** (``1h``, ``24h``): the domain accepts up to 30 days, the
  buttons offer the two presets of the design.
* **Everything shown is redacted again** (title, details): the rules write no secrets, but a row
  that arrives by another path must not become a leak. ``details_json`` is parsed, redacted,
  pretty-printed and cut; it is rendered escaped inside a ``<details>``.
* **After an action** the browser returns to the same filtered list (the ``next`` field is
  accepted only when it is a same-site path under ``/alerts``).
* Subjects link only to objects that have a screen (see
  :func:`mtpanel.domain.ops_query.resolve_subjects`).
* Alerts are created and closed by the worker: while its heartbeat is stale the page says the
  list may be incomplete.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Annotated, Final, Literal
from urllib.parse import urlsplit

from fastapi import APIRouter, Depends, Request
from fastapi.responses import RedirectResponse, Response

from mtpanel.db.engine import write_tx
from mtpanel.db.enums import AlertSeverity, AlertState
from mtpanel.domain import alerts as alerts_domain
from mtpanel.domain import ops_query
from mtpanel.domain.errors import Conflict, NotFound, ValidationError
from mtpanel.domain.ops_query import AlertRow, Subject
from mtpanel.redact import redact_obj, redact_text
from mtpanel.web.deps import CurrentAdmin, DbSession, Sessionmaker, flash, render
from mtpanel.web.errors import WebError
from mtpanel.web.forms import read_form, safe_next
from mtpanel.web.nav import NavItem
from mtpanel.web.routes.backups import age_ru, number_ru

__all__ = [
    "NAV",
    "RULE_LABELS",
    "SEVERITY_BADGES",
    "AlertView",
    "build_alert_views",
    "router",
]

router = APIRouter()
NAV = [NavItem("Оповещения", "/alerts", order=20)]

Level = Literal["success", "info", "warning", "danger"]

HISTORY_PAGE_SIZE: Final = 100
MAX_PAGE: Final = 100_000
MAX_DETAILS_CHARS: Final = 4000
MAX_TITLE_CHARS: Final = 300

#: Mute presets of the UI (design 9.4): form value -> seconds.
MUTE_CHOICES: Final = {
    "1h": alerts_domain.MUTE_1H,
    "24h": alerts_domain.MUTE_24H,
}
MUTE_LABELS: Final = {"1h": "1 час", "24h": "24 часа"}

#: severity -> (badge tone, Russian label)
SEVERITY_BADGES: Final = {
    AlertSeverity.CRITICAL.value: ("danger", "Критичное"),
    AlertSeverity.WARNING.value: ("warning", "Предупреждение"),
    AlertSeverity.INFO.value: ("info", "Информация"),
}
SEVERITY_OPTIONS: Final = (
    ("", "Любая"),
    (AlertSeverity.CRITICAL.value, "Критичные"),
    (AlertSeverity.WARNING.value, "Предупреждения"),
    (AlertSeverity.INFO.value, "Информационные"),
)
#: state filter value -> label ("" shows the open alerts and then the history)
STATE_OPTIONS: Final = (
    ("", "Все"),
    ("open", "Открытые"),
    (AlertState.FIRING.value, "Активные"),
    (AlertState.PENDING.value, "Ожидают"),
    (AlertState.RESOLVED.value, "Закрытые"),
)
STATE_LABELS: Final = {
    AlertState.PENDING.value: ("secondary", "Ожидает"),
    AlertState.FIRING.value: ("danger", "Активно"),
    AlertState.RESOLVED.value: ("success", "Закрыто"),
}

#: rule -> Russian words (the rules of design 9.4; an unknown rule is shown as its code).
RULE_LABELS: Final = {
    "node_api_down": "API сервера не отвечает",
    "node_unreachable": "Сервер недоступен",
    "node_not_ready": "Сервер не готов",
    "node_full_poll_failing": "Полный опрос не проходит",
    "node_restarted": "Сервер перезапущен",
    "node_clock_skew": "Расхождение часов сервера",
    "node_api_auth": "Ключ API отклонён",
    "posture": "Небезопасные настройки сервера",
    "version_drift": "Версия telemt не совпадает с целевой",
    "node_conn_capacity": "Соединения почти исчерпаны",
    "node_runtime_lag": "Пользователи не попали в работу",
    "node_drift": "Правки на сервере мимо панели",
    "node_not_writable": "Узел не принимает изменения",
    "node_unknown_users": "На сервере чужие пользователи",
    "secret_unobservable": "Секрет пользователя не виден",
    "sync_stuck": "Синхронизация застряла",
    "sync_error": "Ошибка синхронизации",
    "sync_paused_mass_change": "Синхронизация остановлена: массовое изменение",
    "expiry_not_enforced": "Срок не применён на сервере",
    "entry_sni_missing": "SNI точки входа не настроен на сервере",
    "proxy_protocol_misconfig": "PROXY protocol настроен неверно",
    "device_over": "Превышено число устройств",
    "probe_fail": "Проверка точки входа не прошла",
    "probe_blocked_suspect": "Подозрение на блокировку",
    "probe_stale": "Проверки доступности не приходят",
    "probe_misrouted": "Проверка идёт не тем путём",
    "awg_misconfig": "Туннель AmneziaWG настроен неверно",
    "panel_clock_skew": "Расхождение часов панели",
    "backup_failed": "Резервная копия не удалась",
    "backup_stale": "Резервной копии давно нет",
    "notify_failed": "Уведомления не доставляются",
    "disk_low": "Мало места на диске",
    "db_wal_large": "Журнал базы разросся",
    "tls_cert_expiry": "Сертификат скоро истекает",
    "release_available": "Вышла новая версия telemt",
}

_ID_RE: Final = re.compile(r"[0-9]{1,18}")
_PAGE_RE: Final = re.compile(r"[0-9]{1,6}")
_RULE_RE: Final = re.compile(r"[a-z][a-z0-9_]{0,63}")


# --- view models --------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class AlertView:
    """An alert as the templates see it: every text is ready, nothing is a model object."""

    id: int
    rule: str
    rule_label: str
    rule_known: bool
    severity: str
    severity_tone: str
    severity_label: str
    state: str
    state_tone: str
    state_label: str
    title: str
    subject: Subject
    first_at: int
    last_at: int
    fired_at: int | None
    resolved_at: int | None
    since_age: str
    last_seen_age: str
    is_open: bool
    acknowledged: bool
    acked_at: int | None
    muted: bool
    muted_until: int | None
    transitions: int
    duration: str | None
    details_text: str | None
    details_cut: bool


def _details_text(raw: str | None) -> tuple[str | None, bool]:
    """Pretty, redacted, bounded text of ``details_json``; ``(None, False)`` without details."""
    if raw is None or not raw.strip():
        return None, False
    try:
        text = json.dumps(redact_obj(json.loads(raw)), ensure_ascii=False, indent=2, default=str)
    except (ValueError, RecursionError):
        text = redact_text(raw)
    if text.strip() in {"{}", "[]", "null"}:
        return None, False
    cut = len(text) > MAX_DETAILS_CHARS
    return (text[:MAX_DETAILS_CHARS] if cut else text), cut


def build_alert_views(
    rows: Iterable[AlertRow], subjects: Mapping[str, Subject], now: int
) -> list[AlertView]:
    """The display models of ``rows`` (``subjects`` from :func:`ops_query.resolve_subjects`)."""
    views: list[AlertView] = []
    for row in rows:
        tone, severity_label = SEVERITY_BADGES.get(row.severity, ("secondary", row.severity))
        state_tone, state_label = STATE_LABELS.get(row.state, ("secondary", row.state))
        label = RULE_LABELS.get(row.rule)
        since = row.fired_at if row.fired_at is not None else row.first_at
        end = row.resolved_at
        details, cut = _details_text(row.details_json)
        fallback = Subject("other", redact_text(row.subject_key)[:64], None, None)
        muted = row.is_muted(now)
        views.append(
            AlertView(
                id=row.id,
                rule=row.rule,
                rule_label=label or row.rule,
                rule_known=label is not None,
                severity=row.severity,
                severity_tone=tone,
                severity_label=severity_label,
                state=row.state,
                state_tone=state_tone,
                state_label=state_label,
                title=redact_text(row.title)[:MAX_TITLE_CHARS],
                subject=subjects.get(row.subject_key, fallback),
                first_at=row.first_at,
                last_at=row.last_at,
                fired_at=row.fired_at,
                resolved_at=row.resolved_at,
                since_age=age_ru(max(0, now - since)),
                last_seen_age=age_ru(max(0, now - row.last_at)),
                is_open=row.is_open,
                acknowledged=row.acked_at is not None,
                acked_at=row.acked_at,
                muted=muted,
                muted_until=row.muted_until if muted else None,
                transitions=row.transitions,
                duration=(
                    ops_query.format_duration_ru(max(0, end - since)) if end is not None else None
                ),
                details_text=details,
                details_cut=cut,
            )
        )
    return views


# --- the list -----------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class AlertFilters:
    """The validated query string; ``errors`` maps a field to its message (Russian)."""

    severity: str = ""
    state: str = ""
    rule: str = ""
    page: int = 1
    errors: dict[str, str] = field(default_factory=dict)

    @property
    def filtered(self) -> bool:
        return bool(self.severity or self.state or self.rule)

    @property
    def show_open(self) -> bool:
        return self.state != AlertState.RESOLVED.value

    @property
    def show_history(self) -> bool:
        return self.state in ("", AlertState.RESOLVED.value)


def parse_filters(request: Request, known_rules: Iterable[str]) -> AlertFilters:
    """Validate the query string against the allowlists (see the module docstring)."""
    params = request.query_params
    errors: dict[str, str] = {}
    severity = params.get("severity", "").strip()
    if severity not in {value for value, _ in SEVERITY_OPTIONS}:
        errors["severity"] = "Выберите серьёзность из списка."
        severity = ""
    state = params.get("state", "").strip()
    if state not in {value for value, _ in STATE_OPTIONS}:
        errors["state"] = "Выберите состояние из списка."
        state = ""
    rule = params.get("rule", "").strip()
    if rule and (not _RULE_RE.fullmatch(rule) or rule not in set(known_rules)):
        errors["rule"] = "Такого правила нет в списке."
        rule = ""
    raw_page = params.get("page", "")
    page = min(max(int(raw_page), 1), MAX_PAGE) if _PAGE_RE.fullmatch(raw_page) else 1
    return AlertFilters(severity=severity, state=state, rule=rule, page=page, errors=errors)


def _rule_options(present: Iterable[str]) -> list[tuple[str, str]]:
    """``(code, label)`` of every rule the filter accepts: the known ones and those in the table."""
    codes = sorted(set(RULE_LABELS) | set(present))
    return [("", "Любое")] + [(code, RULE_LABELS.get(code, code)) for code in codes]


def _own_target(request: Request) -> str:
    """The current ``/alerts`` URL (path and query) for the ``next`` field of the action forms."""
    query = request.scope.get("query_string", b"").decode("latin-1")
    return "/alerts" + (f"?{query}" if query else "")


@router.get("/alerts")
async def alerts_list(request: Request, admin: CurrentAdmin, db: DbSession) -> Response:
    now: int = request.app.state.clock.now()
    present = await ops_query.distinct_alert_rules(db)
    options = _rule_options(present)
    filters = parse_filters(request, [code for code, _ in options if code])
    context: dict[str, object] = {
        "filters": filters,
        "severity_options": SEVERITY_OPTIONS,
        "state_options": STATE_OPTIONS,
        "rule_options": options,
        "open_alerts": [],
        "history": [],
        "truncated": False,
        "open_limit": ops_query.MAX_OPEN_ALERT_ROWS,
        "total_text": "0",
        "page": 1,
        "pages": 1,
        "counts": None,
        "next_target": "/alerts",
        "worker_alive": (await ops_query.worker_status(db, now)).alive,
    }
    if filters.errors:
        return render(request, "alerts/list.html", context, status_code=422)

    open_rows: list[AlertRow] = []
    truncated = False
    if filters.show_open:
        state = filters.state if filters.state in ("pending", "firing") else None
        open_rows, truncated = await ops_query.list_open_alerts(
            db, severity=filters.severity or None, state=state, rule=filters.rule or None
        )
    history_rows: list[AlertRow] = []
    total_resolved = 0
    page = filters.page
    if filters.show_history:
        for attempt in range(2):
            history_rows, total_resolved = await ops_query.list_resolved_alerts(
                db,
                severity=filters.severity or None,
                rule=filters.rule or None,
                page=page,
                page_size=HISTORY_PAGE_SIZE,
            )
            if attempt == 0 and page > 1 and not history_rows and total_resolved > 0:
                page = -(-total_resolved // HISTORY_PAGE_SIZE)  # beyond the end: the last page
                continue
            break
    subjects = await ops_query.resolve_subjects(
        db, [row.subject_key for row in (*open_rows, *history_rows)]
    )
    context.update(
        {
            "counts": await ops_query.alert_counts(db),
            "open_alerts": build_alert_views(open_rows, subjects, now),
            "history": build_alert_views(history_rows, subjects, now),
            "truncated": truncated,
            "total_text": number_ru(total_resolved),
            "page": page,
            "pages": max(1, -(-total_resolved // HISTORY_PAGE_SIZE)),
            "next_target": _own_target(request),
        }
    )
    return render(request, "alerts/list.html", context)


# --- actions ------------------------------------------------------------------------------------


def _alert_id(alert_id: str) -> int:
    """The ``{alert_id}`` path segment; anything that is not a plausible id is a plain 404."""
    if not _ID_RE.fullmatch(alert_id):
        raise WebError(404, "Оповещение не найдено.")
    return int(alert_id)


AlertId = Annotated[int, Depends(_alert_id)]


def _return_to(form: Mapping[str, str], alert_id: int) -> RedirectResponse:
    """Back to the list the admin came from (same-site ``/alerts`` paths only)."""
    target = safe_next(form.get("next"), "/alerts")
    if urlsplit(target).path != "/alerts":
        target = "/alerts"
    return RedirectResponse(f"{target}#alert-{alert_id}", status_code=303)


def _quote(title: str) -> str:
    return f"«{redact_text(title)[:120]}»"


async def _act(
    request: Request,
    admin: CurrentAdmin,
    sm: Sessionmaker,
    alert_id: int,
    action: str,
) -> Response:
    form = await read_form(request)
    seconds = 0
    if action == "mute":
        seconds = MUTE_CHOICES.get(form.get("duration", ""), 0)
        if not seconds:
            raise WebError(422, "Выберите срок заглушки: 1 час или 24 часа.")
    now: int = request.app.state.clock.now()
    message = "Готово."
    level: Level = "success"
    try:
        async with write_tx(sm) as session:
            before = await ops_query.get_alert(session, alert_id)
            if before is None:
                raise WebError(404, "Оповещение не найдено: возможно, его уже убрали.")
            title = _quote(before.title)
            if action == "ack":
                await alerts_domain.ack(session, alert_id, actor=admin.actor, now=now)
                if before.acked_at is None:
                    message = f"Оповещение {title} подтверждено: повторы остановлены."
                else:
                    message, level = f"Оповещение {title} уже было подтверждено.", "info"
            elif action == "mute":
                await alerts_domain.mute(session, alert_id, seconds, actor=admin.actor, now=now)
                label = MUTE_LABELS[next(k for k, v in MUTE_CHOICES.items() if v == seconds)]
                message = f"Оповещение {title} заглушено на {label}."
            else:
                await alerts_domain.unmute(session, alert_id, actor=admin.actor, now=now)
                if before.muted_until is not None:
                    message = f"Заглушка оповещения {title} снята."
                else:
                    message, level = f"Оповещение {title} не было заглушено.", "info"
    except NotFound as exc:
        raise WebError(404, "Оповещение не найдено: возможно, его уже убрали.") from exc
    except Conflict:
        message = "Оповещение уже закрыто: подтверждать и заглушать нечего. Список обновлён."
        level = "warning"
    except ValidationError as exc:
        message, level = exc.message, "danger"
    flash(request, message, level)
    return _return_to(form, alert_id)


@router.post("/alerts/{alert_id}/ack")
async def alert_ack(
    request: Request, alert_id: AlertId, admin: CurrentAdmin, sm: Sessionmaker
) -> Response:
    return await _act(request, admin, sm, alert_id, "ack")


@router.post("/alerts/{alert_id}/mute")
async def alert_mute(
    request: Request, alert_id: AlertId, admin: CurrentAdmin, sm: Sessionmaker
) -> Response:
    return await _act(request, admin, sm, alert_id, "mute")


@router.post("/alerts/{alert_id}/unmute")
async def alert_unmute(
    request: Request, alert_id: AlertId, admin: CurrentAdmin, sm: Sessionmaker
) -> Response:
    return await _act(request, admin, sm, alert_id, "unmute")
