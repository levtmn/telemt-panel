"""The observe-mode report ("Наблюдение", design 5.5, 12.2): is each node ready to be managed?

==========================  ==============================================================
``GET  /observe``           per node: mode, layout, last full poll, the classification of the
                            differences between the panel and the node, a verdict; an overall
                            verdict; what each class means and what to do about it
==========================  ==============================================================

Read-only. The classification comes from ``settings['observe.node.<id>']``, written by the worker
after each full poll (counts per class, up to 20 user names per class, no secret). Changing a
node's mode is milestone M3: this page only says whether the data allows it.

Decisions where the design is silent (the safer option was taken):

* **A node is ready only on fresh evidence.** "Готов к управлению" needs a summary that is not
  older than :data:`~mtpanel.domain.ops_query.OBSERVE_STALE_S` (30 minutes: the full poll runs every
  5) and no unexpected difference. No summary, a damaged one or a stale one is "not ready", with the
  reason. Expected differences (``expire_disable``, ``probe_create``, ``limits_clear``) do not
  block, but the verdict says they exist: the admin confirms them one by one at the switch.
* **A class the panel does not know counts as unexpected** (a newer worker, a hand-edited row).
* **User names only.** The names are shown escaped and run through the log redactor once more; the
  summary has no secret, fingerprint or link, and none is looked up here.
* The overall verdict counts every node that is not removed.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Final

from fastapi import APIRouter, Request
from fastapi.responses import Response

from mtpanel.db.enums import NodeLayout, NodeMode
from mtpanel.domain import ops_query
from mtpanel.domain.classify import DiscrepancyClass
from mtpanel.domain.ops_query import (
    EXPECTED_CLASS_NAMES,
    NodeHealth,
    ObserveEntry,
    ObserveSummary,
)
from mtpanel.i18n.ru import plural_ru
from mtpanel.redact import redact_text
from mtpanel.web.deps import CurrentAdmin, DbSession, render
from mtpanel.web.nav import NavItem
from mtpanel.web.routes.backups import age_ru

__all__ = [
    "CLASS_INFO",
    "NAV",
    "ClassInfo",
    "ClassRow",
    "NodeReport",
    "OverallVerdict",
    "build_node_report",
    "build_reports",
    "overall_verdict",
    "router",
]

router = APIRouter()
NAV = [NavItem("Наблюдение", "/observe", order=25)]

NODE_STATUS_TEXT: Final = {
    "new": "Новый",
    "provisioning": "Установка",
    "active": "Работает",
    "paused": "На паузе",
    "error": "Ошибка",
    "removed": "Удалён",
}
MODE_LABELS: Final = {NodeMode.OBSERVE.value: "Наблюдение", NodeMode.MANAGED.value: "Управление"}
LAYOUT_LABELS: Final = {
    NodeLayout.MANAGED.value: "панель ставит telemt",
    NodeLayout.LEGACY.value: "telemt установлен не панелью",
}


@dataclass(frozen=True, slots=True)
class ClassInfo:
    """What one class of difference is, in plain Russian, and what to do about it."""

    key: str
    label: str
    meaning: str
    action: str

    @property
    def expected(self) -> bool:
        return self.key in EXPECTED_CLASS_NAMES


#: The eight classes of design 5.5, expected ones first. The text is the admin's guide.
CLASS_INFO: Final = (
    ClassInfo(
        DiscrepancyClass.EXPIRE_DISABLE.value,
        "Срок истёк, а на сервере доступ открыт",
        "По панели срок пользователя закончился, но на сервере он всё ещё включён. "
        "Так бывает, пока сервер только наблюдается и панель ничего на него не отправляет.",
        "Ничего делать не нужно. После перехода в режим управления панель отключит такого "
        "пользователя сама (в 23:59 МСК даты окончания). Подтвердите это при переходе.",
    ),
    ClassInfo(
        DiscrepancyClass.PROBE_CREATE.value,
        "На сервере нет служебного пользователя проверок",
        "Служебный пользователь «_probe» нужен для проверок доступности точек входа. "
        "На сервере его ещё нет.",
        "Ничего делать не нужно: панель создаст его сама после перехода в режим управления. "
        "Подтвердите это при переходе.",
    ),
    ClassInfo(
        DiscrepancyClass.LIMITS_CLEAR.value,
        "На сервере заданы лимиты, которых нет в панели",
        "У пользователя на сервере стоят ограничения (число соединений, IP, трафик и т. п.). "
        "Панель никогда не ограничивает подключения: число устройств только отмечается.",
        "Если лимит поставлен случайно, ничего не делайте: панель уберёт его при переходе в режим "
        "управления. Если он нужен, сначала решите, как с ним быть: после перехода его не будет.",
    ),
    ClassInfo(
        DiscrepancyClass.MISSING_USER.value,
        "Пользователя панели нет на сервере",
        "Пользователь есть в панели, а на сервере его нет: через этот сервер он не подключится.",
        "Выясните, почему его там нет (удалён вручную, неполный импорт, сервер собран заново). "
        "Переходить в режим управления нельзя, пока причина не понятна.",
    ),
    ClassInfo(
        DiscrepancyClass.UNKNOWN_USER.value,
        "На сервере есть пользователь, которого нет в панели",
        "Панель не знает этого имени (или пользователь удалён в панели, но остался на сервере). "
        "Панель никогда не удаляет таких пользователей сама.",
        "Решите, чей это пользователь: добавьте его в панель или удалите на сервере вручную. "
        "Пока такие есть, переходить в режим управления нельзя.",
    ),
    ClassInfo(
        DiscrepancyClass.SECRET_MISMATCH.value,
        "Секрет на сервере отличается от панели",
        "Ссылка, которую получил пользователь, и ключ на сервере не совпадают: подключение может "
        "не работать. Сами секреты в этом отчёте не показываются.",
        "Определите, какой секрет настоящий (карточка пользователя в панели и сервер), и "
        "приведите их к одному. Пока различие есть, переходить в режим управления нельзя.",
    ),
    ClassInfo(
        DiscrepancyClass.EXPIRY_MISMATCH.value,
        "Срок на сервере отличается от панели",
        "Дата окончания у пользователя на сервере и в панели разная.",
        "Выберите верную дату и исправьте её там, где она неверна (срок пользователя "
        "в панели). Пока различие есть, переходить в режим управления нельзя.",
    ),
    ClassInfo(
        DiscrepancyClass.ENABLED_MISMATCH.value,
        "Включён или отключён иначе, чем в панели",
        "Пользователь включён на сервере, но отключён в панели, или наоборот "
        "(и это не просто истёкший срок).",
        "Решите, какое состояние верное, и поправьте статус пользователя в панели. "
        "Пока различие есть, переходить в режим управления нельзя.",
    ),
)
_INFO_BY_KEY: Final = {info.key: info for info in CLASS_INFO}


@dataclass(frozen=True, slots=True)
class ClassRow:
    """One line of a node's classification table."""

    key: str
    label: str
    expected: bool
    count: int
    samples: tuple[str, ...]
    more: int


@dataclass(frozen=True, slots=True)
class NodeReport:
    """Everything the page (and the server card) shows about one node's observation."""

    node_id: int
    name: str
    status_label: str
    mode: str
    mode_label: str
    layout_label: str
    pollable: bool
    last_full_poll_at: int | None
    last_full_poll_age: str | None
    summary_at: int | None
    summary_age: str | None
    has_summary: bool
    damaged: bool
    stale: bool
    rows: tuple[ClassRow, ...]
    expected_total: int
    unexpected_total: int
    ready: bool
    verdict: str
    verdict_tone: str


@dataclass(frozen=True, slots=True)
class OverallVerdict:
    ready: bool
    tone: str
    text: str


def _unexpected_text(n: int) -> str:
    adjective = plural_ru(n, "неожиданное", "неожиданных", "неожиданных")
    noun = plural_ru(n, "расхождение", "расхождения", "расхождений")
    return f"{n} {adjective} {noun}"


def _rows(summary: ObserveSummary) -> tuple[ClassRow, ...]:
    """The eight known classes in a fixed order, then any class this panel does not know."""
    counts = dict(summary.counts)
    unknown_key = DiscrepancyClass.UNKNOWN_USER.value
    counts[unknown_key] = max(counts.get(unknown_key, 0), summary.unknown_users)
    keys = [info.key for info in CLASS_INFO] + sorted(set(counts) - set(_INFO_BY_KEY))
    rows: list[ClassRow] = []
    for key in keys:
        info = _INFO_BY_KEY.get(key)
        count = counts.get(key, 0)
        names = tuple(redact_text(name) for name in summary.samples.get(key, ()))
        rows.append(
            ClassRow(
                key=key,
                label=info.label if info else f"Неизвестный класс «{key}»",
                expected=key in EXPECTED_CLASS_NAMES,
                count=count,
                samples=names,
                more=max(0, count - len(names)),
            )
        )
    return tuple(rows)


def _verdict(
    entry: ObserveEntry | None,
    *,
    stale: bool,
    at: int | None,
    expected: int,
    unexpected: int,
    now: int,
) -> tuple[str, str, bool]:
    """``(text, tone, ready)`` for one node."""
    if entry is not None and entry.damaged:
        return "Не готов: сводка повреждена, дождитесь нового опроса сервера", "danger", False
    if entry is None or entry.summary is None:
        return "Нет данных: воркер ещё не прислал сводку по этому серверу", "secondary", False
    if stale:
        when = ops_query.format_clock_msk(at, now) if at is not None else "—"
        return f"Не готов: сводка устарела (от {when}), дождитесь нового опроса", "warning", False
    if unexpected:
        return f"Не готов: {_unexpected_text(unexpected)}", "danger", False
    if expected:
        return (
            "Готов к управлению: неожиданных расхождений нет, ожидаемых изменений: "
            f"{expected} (их нужно будет подтвердить при переходе)",
            "success",
            True,
        )
    return "Готов к управлению: расхождений нет", "success", True


def build_node_report(node: NodeHealth, entry: ObserveEntry | None, now: int) -> NodeReport:
    """The report of one node from its health columns and its stored summary."""
    summary = entry.summary if entry is not None else None
    damaged = entry is not None and entry.damaged
    at = summary.at if summary is not None else None
    stale = summary is not None and (at is None or now - at > ops_query.OBSERVE_STALE_S)
    rows = _rows(summary) if summary is not None else ()
    expected_total = sum(row.count for row in rows if row.expected)
    unexpected_total = sum(row.count for row in rows if not row.expected)
    text, tone, ready = _verdict(
        entry, stale=stale, at=at, expected=expected_total, unexpected=unexpected_total, now=now
    )
    full = node.last_full_poll_ok_at
    return NodeReport(
        node_id=node.id,
        name=node.name,
        status_label=NODE_STATUS_TEXT.get(node.status, node.status),
        mode=node.mode,
        mode_label=MODE_LABELS.get(node.mode, node.mode),
        layout_label=LAYOUT_LABELS.get(node.layout, node.layout),
        pollable=node.pollable,
        last_full_poll_at=full,
        last_full_poll_age=age_ru(max(0, now - full)) if full is not None else None,
        summary_at=at,
        summary_age=age_ru(max(0, now - at)) if at is not None else None,
        has_summary=summary is not None,
        damaged=damaged,
        stale=stale,
        rows=rows,
        expected_total=expected_total,
        unexpected_total=unexpected_total,
        ready=ready,
        verdict=text,
        verdict_tone=tone,
    )


def build_reports(
    nodes: Iterable[NodeHealth], entries: Mapping[int, ObserveEntry], now: int
) -> list[NodeReport]:
    return [build_node_report(node, entries.get(node.id), now) for node in nodes]


def overall_verdict(reports: list[NodeReport]) -> OverallVerdict:
    """One line for the whole fleet."""
    if not reports:
        return OverallVerdict(False, "secondary", "Серверов нет: проверять нечего")
    ready = sum(1 for report in reports if report.ready)
    if ready == len(reports):
        noun = plural_ru(ready, "сервер", "сервера", "серверов")
        return OverallVerdict(True, "success", f"Все серверы готовы к управлению ({ready} {noun})")
    return OverallVerdict(
        False, "danger", f"Не готовы к управлению: {len(reports) - ready} из {len(reports)}"
    )


@router.get("/observe")
async def observe_report(request: Request, admin: CurrentAdmin, db: DbSession) -> Response:
    now: int = request.app.state.clock.now()
    nodes = await ops_query.list_node_health(db)
    entries = await ops_query.load_observe_entries(db, [node.id for node in nodes])
    worker = await ops_query.worker_status(db, now)
    reports = build_reports(nodes, entries, now)
    return render(
        request,
        "observe/index.html",
        {
            "reports": reports,
            "overall": overall_verdict(reports),
            "classes": CLASS_INFO,
            "worker_alive": worker.alive,
            "stale_after": ops_query.format_duration_ru(ops_query.OBSERVE_STALE_S),
        },
    )
