"""Node reconciliation ("Сверка", design 5.5, 5.6, 12.3): sync state, unknown users, the switch.

=============================================  =====================================================
``GET  /reconcile``                            per node: mode, sync state (pause and its reason),
                                               drift summary, unknown users, pending changes, last
                                               error classes, the observe gate and its confirm form
``POST /reconcile/nodes/{id}/allow``           "Разрешить": lift a mass-change pause for 30 minutes
``POST /reconcile/nodes/{id}/managed``         "Перевести в управление" (needs the confirmed list)
``POST /reconcile/nodes/{id}/observe``         "Вернуть в наблюдение"
``POST /reconcile/nodes/{id}/accept``          accept unknown users into the panel (one or several)
``POST /reconcile/nodes/{id}/delete``          delete one unknown user from the node (typed name)
``POST /reconcile/global-pause``               switch the global sync pause on or off (confirmed)
=============================================  =====================================================

Every POST is behind the global login and CSRF guard, redirects (Post/Redirect/Get) and leaves an
audit row through the domain functions. Nothing here talks to a node: accept and delete are queued
for the worker (``domain.reconcile_ops``) and their outcome shows on this page.

Decisions where the design is silent (safe side):

* The switch form posts the digest of the list it displayed. A list that changed meanwhile is
  refused with "обновите страницу"; the domain checks the confirmed ids against the live gate again.
* Two ways to confirm: tick every expected item, or tick the single "подтверждаю список" box
  *below* the shown list. Neither ticked is a refusal.
* User names come from nodes and are hostile input: they are only ever rendered escaped, and a name
  the panel cannot hold gets no accept button.
* The global pause is a switch with its own confirmation box in both directions.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from typing import Annotated, Final

from fastapi import APIRouter, Depends, Request
from fastapi.responses import RedirectResponse, Response
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from mtpanel.db.engine import read_session, write_tx
from mtpanel.db.enums import NodeStatus
from mtpanel.db.models import Node, NodeUserState, User
from mtpanel.domain import node_mode, reconcile_ops
from mtpanel.domain.errors import Conflict, DomainError
from mtpanel.domain.ops_query import load_observe_entries
from mtpanel.domain.sync_queue import load_gate
from mtpanel.domain.sync_runtime import MASS_REASON_PREFIX, request_allow, set_global_pause
from mtpanel.timeutil import Clock
from mtpanel.web.deps import CurrentAdmin, DbSession, Sessionmaker, flash, render
from mtpanel.web.errors import WebError
from mtpanel.web.nav import NavItem
from mtpanel.web.routes.observe import CLASS_INFO, MODE_LABELS, NODE_STATUS_TEXT

__all__ = ["NAV", "NodeView", "build_node_views", "router"]

router = APIRouter()
NAV = [NavItem("Сверка", "/reconcile", order=26)]

MAX_FORM_IDS: Final = 5000
_PAUSE_TEXT: Final = {
    "mass_delete": "массовое удаление пользователей",
    "mass_disable": "массовое отключение пользователей",
    "switch_mismatch": "число изменений при переходе в управление не совпало с подтверждённым",
    "switch_failed": "не прошла проверка записи при переходе в управление",
}
_BLOCKER_TEXT: Final = {
    "not_active": "Сервер сейчас не опрашивается (нужен статус «Работает»).",
    "already_managed": "Сервер уже в режиме управления.",
    "safe_mode": "Включён безопасный режим после восстановления из копии.",
    "global_pause": "Включена общая пауза синхронизации.",
    "node_paused": "Синхронизация этого сервера на паузе.",
    "clock_guard": "Часы панели опережают часы серверов: сроки считаются неверно.",
    "no_observation": "Сравнения с сервером ещё не было: дождитесь полного опроса.",
    "stale_observation": "Сравнение устарело (старше 15 минут): дождитесь свежего.",
    "incomplete_observation": "Сравнение неполное: у части пользователей нет данных с сервера.",
    "unexpected": "Есть неожиданные расхождения: их надо разобрать до перехода.",
}
_ERROR_TEXT: Final = {
    "transport": "сеть",
    "server": "ошибка сервера (5xx)",
    "auth": "ключ API отклонён",
    "read_only": "узел только для чтения",
    "bad_request": "узел отклонил запрос",
    "conflict": "конфликт версий",
    "not_found": "не найдено",
    "credential": "ключ API не читается",
    "not_converged": "узел не принял изменение",
    "invalid": "неверные данные пользователя",
    "internal": "внутренняя ошибка",
}
_CLASS_LABELS: Final = {info.key: info.label for info in CLASS_INFO}


# --- view models ----------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class NodeView:
    """Everything the page shows about one node (plain data; names are escaped by the template)."""

    node_id: int
    name: str
    status: str
    status_label: str
    mode: str
    mode_label: str
    paused: bool
    pause_reason: str
    can_allow: bool
    pending: int
    error_classes: tuple[tuple[str, int], ...]
    drift: tuple[tuple[str, int], ...]
    gate: node_mode.GateReport
    class_labels: dict[str, str]
    blockers: tuple[str, ...]
    unknown: reconcile_ops.UnknownList
    switch: node_mode.SwitchRecord | None
    can_delete: bool


def _blockers(report: node_mode.GateReport) -> tuple[str, ...]:
    return tuple(
        _BLOCKER_TEXT.get(code, "Переход сейчас невозможен.")
        for code in report.blockers
        if code != "already_managed"
    )


async def build_node_views(session: AsyncSession, now: int) -> list[NodeView]:
    """One :class:`NodeView` per node that is not removed, in id order."""
    nodes = (
        (
            await session.execute(
                select(Node)
                .where(Node.status != NodeStatus.REMOVED.value)
                .order_by(Node.id)
                .execution_options(populate_existing=True)
            )
        )
        .scalars()
        .all()
    )
    ids = [n.id for n in nodes]
    summaries = await load_observe_entries(session, ids)
    pending_rows = (
        await session.execute(
            select(NodeUserState.node_id, func.count())
            .join(User, User.id == NodeUserState.user_id)
            .where(NodeUserState.applied_rev < User.rev, User.status != "deleted")
            .group_by(NodeUserState.node_id)
        )
    ).all()
    pending = {int(r[0]): int(r[1]) for r in pending_rows}
    error_rows = (
        await session.execute(
            select(NodeUserState.node_id, NodeUserState.last_error_class, func.count())
            .where(NodeUserState.last_error_class.is_not(None))
            .group_by(NodeUserState.node_id, NodeUserState.last_error_class)
        )
    ).all()
    errors: dict[int, Counter[str]] = {}
    for node_id, klass, count in error_rows:
        errors.setdefault(int(node_id), Counter())[str(klass)] += int(count)
    gate = await load_gate(session)
    views: list[NodeView] = []
    for node in nodes:
        report = await node_mode.gate_for_node(session, node.id, now)
        entry = summaries.get(node.id)
        summary = None if entry is None else entry.summary
        drift = (
            ()
            if summary is None
            else tuple(
                (_CLASS_LABELS.get(key, key), n)
                for key, n in sorted(summary.counts.items())
                if n > 0
            )
        )
        reason = node.sync_paused_reason or ""
        views.append(
            NodeView(
                node_id=node.id,
                name=node.name,
                status=node.status,
                status_label=NODE_STATUS_TEXT.get(node.status, node.status),
                mode=node.mode,
                mode_label=MODE_LABELS.get(node.mode, node.mode),
                paused=bool(node.sync_paused),
                pause_reason=_PAUSE_TEXT.get(reason, "причина не записана" if reason else ""),
                can_allow=bool(node.sync_paused) and reason.startswith(MASS_REASON_PREFIX),
                pending=pending.get(node.id, 0) if node.mode == "managed" else 0,
                error_classes=tuple(
                    (_ERROR_TEXT.get(k, "прочее"), n)
                    for k, n in sorted(errors.get(node.id, Counter()).items())
                ),
                drift=drift,
                gate=report,
                class_labels=_CLASS_LABELS,
                blockers=_blockers(report),
                unknown=await reconcile_ops.list_unknown(session, node.id),
                switch=await node_mode.load_switch_record(session, node.id),
                can_delete=(
                    node.mode == "managed"
                    and node.status == NodeStatus.ACTIVE.value
                    and not node.sync_paused
                    and not gate.blocked
                ),
            )
        )
    return views


# --- helpers -----------------------------------------------------------------------------------


def _clock(request: Request) -> Clock:
    clock: Clock = request.app.state.clock
    return clock


def _node_id(node_id: str) -> int:
    if not node_id.isascii() or not node_id.isdigit() or len(node_id) > 18:
        raise WebError(404, "Сервер не найден.")
    return int(node_id)


NodeId = Annotated[int, Depends(_node_id)]


def _back(node_id: int | None = None) -> RedirectResponse:
    anchor = "" if node_id is None else f"#node-{node_id}"
    return RedirectResponse(f"/reconcile{anchor}", status_code=303)


async def _form(request: Request) -> tuple[dict[str, str], dict[str, list[str]]]:
    form = await request.form()
    single: dict[str, str] = {}
    multi: dict[str, list[str]] = {}
    for key, value in form.multi_items():
        if isinstance(value, str) and key != "csrf_token":
            single.setdefault(key, value)
            bucket = multi.setdefault(key, [])
            if len(bucket) < MAX_FORM_IDS:
                bucket.append(value)
    return single, multi


async def _exists(sm: Sessionmaker, node_id: int) -> str:
    async with read_session(sm) as session:
        name = await session.scalar(select(Node.name).where(Node.id == node_id))
    if name is None:
        raise WebError(404, "Сервер не найден.")
    return str(name)


# --- pages -------------------------------------------------------------------------------------


@router.get("/reconcile")
async def reconcile_page(request: Request, admin: CurrentAdmin, db: DbSession) -> Response:
    now = _clock(request).now()
    views = await build_node_views(db, now)
    gate = await load_gate(db)
    return render(
        request,
        "reconcile/index.html",
        {
            "views": views,
            "global_paused": gate.global_paused,
            "safe_mode": gate.safe_mode,
            "command_state": {
                "pending": "ждёт воркера",
                "done": "выполнено",
                "failed": "не удалось",
            },
        },
    )


# --- actions -----------------------------------------------------------------------------------


@router.post("/reconcile/nodes/{node_id}/allow")
async def allow(
    request: Request, node_id: NodeId, admin: CurrentAdmin, sm: Sessionmaker
) -> Response:
    await _exists(sm, node_id)
    try:
        async with write_tx(sm) as session:
            # The button only exists for a mass-change pause; a forged POST for a healthy node
            # would otherwise open a 30-minute window without the mass-change guard.
            row = (
                await session.execute(
                    select(Node.sync_paused, Node.sync_paused_reason).where(Node.id == node_id)
                )
            ).first()
            reason = "" if row is None else (row.sync_paused_reason or "")
            if row is None or not row.sync_paused or not reason.startswith(MASS_REASON_PREFIX):
                raise Conflict("Разрешать нечего: у сервера нет паузы из-за массового изменения.")
            await request_allow(session, node_id, actor=admin.actor, now=_clock(request).now())
    except DomainError as exc:
        flash(request, exc.message, "danger")
    else:
        flash(request, "Разрешено на 30 минут: воркер продолжит синхронизацию.")
    return _back(node_id)


@router.post("/reconcile/nodes/{node_id}/managed")
async def to_managed(
    request: Request, node_id: NodeId, admin: CurrentAdmin, sm: Sessionmaker
) -> Response:
    name = await _exists(sm, node_id)
    single, multi = await _form(request)
    clock = _clock(request)
    try:
        async with write_tx(sm) as session:
            report = await node_mode.gate_for_node(session, node_id, clock.now())
            if single.get("confirm_all") == "1":
                if single.get("digest") != report.digest:
                    raise node_mode.SwitchRefused(
                        "Список изменился, пока вы его читали. Обновите страницу.",
                        "digest_mismatch",
                    )
                confirmed = node_mode.ConfirmedSet(report.expected_ids)
            else:
                confirmed = node_mode.ConfirmedSet.of(multi.get("confirm", []))
                if not confirmed.ids and report.expected_ids:
                    raise node_mode.SwitchRefused(
                        "Отметьте каждый пункт списка или одну отметку «Подтверждаю список».",
                        "not_confirmed",
                    )
            result = await node_mode.switch_to_managed(
                session, node_id, confirmed=confirmed, actor=admin.actor, clock=clock
            )
    except DomainError as exc:
        flash(request, f"Сервер {name} не переведён в управление: {exc.message}", "danger")
        return _back(node_id)
    if result.changed:
        flash(
            request,
            f"Сервер {name} переведён в режим управления. Панель выполнит "
            f"подтверждённых изменений: {result.expected_count}.",
        )
    else:
        flash(request, f"Сервер {name} уже в режиме управления.", "info")
    return _back(node_id)


@router.post("/reconcile/nodes/{node_id}/observe")
async def to_observe(
    request: Request, node_id: NodeId, admin: CurrentAdmin, sm: Sessionmaker
) -> Response:
    name = await _exists(sm, node_id)
    try:
        async with write_tx(sm) as session:
            result = await node_mode.switch_to_observe(
                session, node_id, actor=admin.actor, clock=_clock(request)
            )
    except DomainError as exc:
        flash(request, exc.message, "danger")
    else:
        if result.changed:
            flash(request, f"Сервер {name} возвращён в режим наблюдения.")
        else:
            flash(request, f"Сервер {name} уже в режиме наблюдения.", "info")
    return _back(node_id)


@router.post("/reconcile/nodes/{node_id}/accept")
async def accept(
    request: Request, node_id: NodeId, admin: CurrentAdmin, sm: Sessionmaker
) -> Response:
    await _exists(sm, node_id)
    _single, multi = await _form(request)
    names = multi.get("username", [])
    if not names:
        flash(request, "Не выбрано ни одного пользователя.", "danger")
        return _back(node_id)
    try:
        async with write_tx(sm) as session:
            queued, refused = await reconcile_ops.request_accept_many(
                session, node_id, names, actor=admin.actor, clock=_clock(request)
            )
    except DomainError as exc:
        flash(request, exc.message, "danger")
        return _back(node_id)
    if queued:
        flash(
            request, f"Принятие в панель поставлено в очередь: {len(queued)}. Воркер выполнит его."
        )
    for name, why in refused[:5]:
        flash(request, f"{name}: {why}", "danger")
    return _back(node_id)


@router.post("/reconcile/nodes/{node_id}/delete")
async def delete(
    request: Request, node_id: NodeId, admin: CurrentAdmin, sm: Sessionmaker
) -> Response:
    await _exists(sm, node_id)
    single, _multi = await _form(request)
    username = single.get("username", "")
    try:
        async with write_tx(sm) as session:
            await reconcile_ops.request_delete(
                session,
                node_id,
                username,
                confirm=single.get("confirm", ""),
                actor=admin.actor,
                clock=_clock(request),
            )
    except DomainError as exc:
        flash(request, exc.message, "danger")
    else:
        flash(request, "Удаление с сервера поставлено в очередь. Воркер выполнит его.")
    return _back(node_id)


@router.post("/reconcile/global-pause")
async def global_pause(request: Request, admin: CurrentAdmin, sm: Sessionmaker) -> Response:
    single, _multi = await _form(request)
    if single.get("confirm") != "1":
        flash(request, "Поставьте отметку подтверждения.", "danger")
        return _back()
    paused = single.get("paused") == "1"
    async with write_tx(sm) as session:
        changed = await set_global_pause(
            session, paused, actor=admin.actor, now=_clock(request).now(), reason="admin"
        )
    if not changed:
        flash(request, "Общая пауза уже в таком состоянии.", "info")
    elif paused:
        flash(request, "Общая пауза включена: панель ничего не отправляет на серверы.")
    else:
        flash(request, "Общая пауза снята.")
    return _back()
