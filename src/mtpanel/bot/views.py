"""Read-only views for the admin bot: DB reads and Russian plain-text rendering (design 11.6).

Privacy rules, enforced here and nowhere else:

* a user is shown by name, status, expiry, plan and device counts only. The secret, links, e-mail
  address and notes are never selected into anything this module renders;
* every piece of stored free text (titles, names, rules) goes through
  :func:`mtpanel.channels.scrub_text`, which collapses whitespace, bounds the length and redacts
  anything that looks like a secret (32+ hex runs, ``ee`` links, bot tokens);
* no function here writes to the database.
"""

from __future__ import annotations

import unicodedata
from typing import Final

from sqlalchemy.ext.asyncio import AsyncSession

from mtpanel.bot.types import BotReply, Button
from mtpanel.channels import scrub_text
from mtpanel.db.enums import AlertSeverity, AlertState, UserStatus
from mtpanel.domain import ops_query, stats_query, users
from mtpanel.i18n.ru import format_dt_msk, format_expiry_ru
from mtpanel.timeutil import expiry_date

__all__ = [
    "ALERTS_SHOWN",
    "EXPIRING_DAYS",
    "EXPIRING_LINES",
    "MAX_USER_MATCHES",
    "NODE_FRESH_S",
    "alert_buttons",
    "alert_text",
    "alerts_replies",
    "expiring_text",
    "help_text",
    "status_text",
    "user_text",
]

#: ``/alerts`` shows at most this many alerts (one message with buttons each).
ALERTS_SHOWN: Final = 10

#: ``/expiring``: window in days and the most lines listed.
EXPIRING_DAYS: Final = 7
EXPIRING_LINES: Final = 30

#: ``/user`` lists at most this many candidates when the search is ambiguous.
MAX_USER_MATCHES: Final = 5

#: A node counts as "up" when its fast poll succeeded within this many seconds.
NODE_FRESH_S: Final = 180

#: A live-device row older than this describes nobody online now.
_LIVE_FRESH_S: Final = stats_query.DATA_STALE_S

_SEVERITY_RU: Final = {
    AlertSeverity.CRITICAL.value: "КРИТИЧНО",
    AlertSeverity.WARNING.value: "Предупреждение",
    AlertSeverity.INFO.value: "Инфо",
}

_PANEL_HINT: Final = (
    "Продление, оплаты, удаление и любые правки пользователей и узлов - только в панели."
)

_NO_ALERTS: Final = "Открытых оповещений нет."


#: Bidirectional controls (they can reorder the rest of a line, so a stored name could make
#: «Статус: активен» read differently); Cc controls (NUL, BEL, ESC ...) are removed as well.
_BIDI: Final = frozenset("\u061c\u200e\u200f\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069")


def _printable(value: str) -> str:
    return "".join(
        " " if ch.isspace() else ch
        for ch in value
        if ch.isspace() or (ch not in _BIDI and unicodedata.category(ch) != "Cc")
    )


def _clean(value: object, limit: int = 120) -> str:
    """Stored free text made safe for a Telegram line: no secrets, controls or bidi marks."""
    return scrub_text(_printable(str(value)), limit=limit)


def help_text() -> str:
    return (
        "Команды администратора:\n"
        "/status - узлы, оповещения, пользователи, воркер\n"
        "/alerts - открытые оповещения (подтвердить, заглушить)\n"
        "/user <поиск> - статус, срок, тариф и устройства пользователя\n"
        "/expiring - у кого срок истекает в ближайшие 7 дней\n"
        "/help - этот список\n"
        f"{_PANEL_HINT}"
    )


def unknown_text() -> str:
    return f"Неизвестная команда. Список команд: /help. {_PANEL_HINT}"


# -- /status ----------------------------------------------------------------------------------


async def status_text(session: AsyncSession, now: int) -> str:
    nodes = await ops_query.list_node_health(session)
    up = sum(
        1
        for node in nodes
        if node.status == "active"
        and node.fast_fail_streak == 0
        and node.last_fast_poll_ok_at is not None
        and now - node.last_fast_poll_ok_at <= NODE_FRESH_S
    )
    counts = await ops_query.alert_counts(session)
    summary = await users.counts_summary(session, now)
    today = await users.list_users(
        session, status=UserStatus.ACTIVE.value, expiring_within_days=0, limit=1, now=now
    )
    worker = await ops_query.worker_status(session, now)
    if worker.alive and worker.age_s is not None:
        worker_line = f"работает (пульс {ops_query.format_duration_ru(worker.age_s)} назад)"
    else:
        worker_line = "не отвечает"
    return (
        f"Узлы: на связи {up} из {len(nodes)}\n"
        f"Оповещения: критичных {counts.critical}, предупреждений {counts.warning}, "
        f"инфо {counts.info}, ожидают {counts.pending}\n"
        f"Пользователи: активных {summary['active']}, истекают сегодня {today.total}\n"
        f"Воркер: {worker_line}"
    )


# -- /alerts ----------------------------------------------------------------------------------


def alert_buttons(row: ops_query.AlertRow, now: int) -> tuple[tuple[Button, ...], ...]:
    """The keyboard of an open alert: acknowledge until acknowledged, mute / unmute."""
    lines: list[tuple[Button, ...]] = []
    if row.acked_at is None:
        lines.append((Button("Подтвердить", f"ack:{row.id}"),))
    if row.is_muted(now):
        lines.append((Button("Снять заглушку", f"unmute:{row.id}"),))
    else:
        lines.append(
            (
                Button("Заглушить 1 ч", f"mute1h:{row.id}"),
                Button("Заглушить 24 ч", f"mute24h:{row.id}"),
            )
        )
    return tuple(lines)


def alert_text(row: ops_query.AlertRow, now: int) -> str:
    severity = _SEVERITY_RU.get(row.severity, "Оповещение")
    lines = [f"[{severity}] {_clean(row.title, 200)}"]
    lines.append(f"Правило: {_clean(row.rule, 60)}, объект: {_clean(row.subject_key, 60)}")
    if row.state == AlertState.FIRING.value:
        lines.append(f"Сработало: {format_dt_msk(row.fired_at or row.first_at)}")
    elif row.state == AlertState.PENDING.value:
        lines.append(f"Ожидает подтверждения срабатывания с {format_dt_msk(row.first_at)}")
    else:
        lines.append("Закрыто")
    if row.acked_at is not None:
        lines.append(f"Подтверждено: {format_dt_msk(row.acked_at)}")
    if row.is_muted(now) and row.muted_until is not None:
        lines.append(f"Заглушено до: {format_dt_msk(row.muted_until)}")
    return "\n".join(lines)


async def alerts_replies(session: AsyncSession, chat_id: int, now: int) -> list[BotReply]:
    rows, truncated = await ops_query.list_open_alerts(session, limit=ALERTS_SHOWN)
    if not rows:
        return [BotReply("message", _NO_ALERTS, chat_id=chat_id)]
    total = await ops_query.alert_counts(session)
    open_total = total.firing + total.pending
    header = f"Открытых оповещений: {open_total}"
    if truncated or open_total > len(rows):
        header += f" (показаны первые {len(rows)})"
    replies = [BotReply("message", header, chat_id=chat_id)]
    for row in rows:
        replies.append(
            BotReply(
                "message", alert_text(row, now), chat_id=chat_id, buttons=alert_buttons(row, now)
            )
        )
    return replies


# -- /user ------------------------------------------------------------------------------------


def _fold(value: str) -> str:
    return unicodedata.normalize("NFC", value).casefold()


def _devices_line(row: users.UserRow, live: stats_query.UserLiveRow | None, now: int) -> str:
    limit = "без ограничения" if row.allowed_devices is None else str(row.allowed_devices)
    fresh = live is not None and now - live.ts <= _LIVE_FRESH_S
    current = live.ip_count if live is not None and fresh else 0
    line = f"Устройства: сейчас {current} из {limit}"
    if live is not None and fresh:
        state = stats_query.device_state(row.allowed_devices, live.sustained)
        if state == "over":
            line += " (превышение)"
    return line


def _status_ru(row: users.UserRow) -> str:
    if row.status == UserStatus.DELETED.value:
        return "удалён"
    if row.status == UserStatus.DISABLED.value:
        return "отключён"
    return "истёк" if row.expired else "активен"


def _expiry_line(row: users.UserRow) -> str:
    text = format_expiry_ru(row.expires_at)
    if row.expires_at is not None and row.days_left is not None:
        if row.days_left > 0:
            text += f", осталось дн.: {row.days_left}"
        elif row.days_left == 0 and not row.expired:
            text += ", истекает сегодня"
    return f"Срок: {text}"


def _user_card(row: users.UserRow, live: stats_query.UserLiveRow | None, now: int) -> str:
    plan = _clean(row.plan_name, 60) if row.plan_name else "-"
    return (
        f"Пользователь: {_clean(row.display_name, 80)} ({_clean(row.username, 60)})\n"
        f"Статус: {_status_ru(row)}\n"
        f"{_expiry_line(row)}\n"
        f"Тариф: {plan}\n"
        f"{_devices_line(row, live, now)}"
    )


async def user_text(session: AsyncSession, needle: str, now: int) -> str:
    """The card of the user that matches ``needle`` (user name or display name only)."""
    needle = needle.strip()
    if not needle:
        return "Укажите, кого искать: /user <имя или логин>"
    folded = _fold(needle)
    page = await users.list_users(session, q=needle, limit=users.MAX_PAGE_LIMIT, now=now)
    # list_users also matches e-mail and notes; the bot answers by name only, so a hit that exists
    # only in those fields is dropped (it would reveal their content to a probing query).
    hits = [r for r in page.items if folded in _fold(r.username) or folded in _fold(r.display_name)]
    exact = [r for r in hits if _fold(r.username) == folded]
    if len(exact) == 1:
        hits = exact
    if not hits:
        return "Пользователь не найден."
    if len(hits) == 1:
        live = await stats_query.user_live_row(session, hits[0].id)
        return _user_card(hits[0], live, now)
    lines = [f"Найдено пользователей: {len(hits)}. Уточните запрос:"]
    for r in hits[:MAX_USER_MATCHES]:
        lines.append(f"{_clean(r.username, 60)} - {_status_ru(r)}")
    if len(hits) > MAX_USER_MATCHES:
        lines.append(f"... и ещё {len(hits) - MAX_USER_MATCHES}")
    return "\n".join(lines)


# -- /expiring --------------------------------------------------------------------------------


async def expiring_text(session: AsyncSession, now: int) -> str:
    page = await users.list_users(
        session,
        status=UserStatus.ACTIVE.value,
        expiring_within_days=EXPIRING_DAYS,
        sort="expires_at",
        limit=EXPIRING_LINES,
        now=now,
    )
    if page.total == 0:
        return f"В ближайшие {EXPIRING_DAYS} дн. срок ни у кого не истекает."
    lines = [f"Срок истекает в ближайшие {EXPIRING_DAYS} дн.: {page.total}"]
    for r in page.items:
        when = "" if r.expires_at is None else f"{expiry_date(r.expires_at):%d.%m.%Y}"
        left = (
            ""
            if r.days_left is None
            else (", сегодня" if r.days_left == 0 else f", через {r.days_left} дн.")
        )
        lines.append(f"{_clean(r.username, 60)} - {when}{left}")
    if page.total > len(page.items):
        lines.append(f"... и ещё {page.total - len(page.items)}")
    return "\n".join(lines)
