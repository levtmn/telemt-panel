# DRAFT (M6-D, frozen 2026-11-13): unreviewed, parked out of auto-discovery. Do not ship.
# ruff: noqa
"""The «Обновления» screen: the pinned telemt version, releases and rollouts (design 3, 10.4).

Routes (behind the global login/CSRF guard; every mutation is POST + Post/Redirect/Get + audit):

=============================================  ===================================================
``GET  /updates``                              pinned version, downloaded releases, release jobs,
                                               the active rollout, the form that starts one
``POST /updates/pin``                          pin the first version (only while no server runs
                                               an older one: later changes are rollouts)
``POST /updates/releases/fetch``               download and verify a release (a job)
``POST /updates/releases/confirm``             confirm the hash of a release that is not in the
                                               lock file (the sha shown to the admin travels along)
``POST /updates/rollouts``                     start a rollout to a downloaded version
``GET  /updates/rollouts/{id}``                one rollout: nodes, jobs, the halt reason, buttons
``GET  /updates/rollouts/{id}/progress``       its progress as an htmx fragment (polled)
``POST /updates/rollouts/{id}/retry``          «Повторить»
``POST /updates/rollouts/{id}/rollback``       «Откатить всё»
``POST /updates/rollouts/{id}/cancel``         «Отменить»
=============================================  ===================================================

Decisions where the design is silent:

* **Pinning the first version is the admin's confirmation** (design 10.4): a plain form, audited.
  Once servers are installed it is refused; a new version reaches them only through a rollout.
* **An unlisted release needs the hash on screen.** The fetch job fails with
  ``release_unlisted: <arch>:<sha>``; the page shows that hash and the confirmation form carries
  it; the fetch is queued again and accepts exactly that hash.
* **The polled fragment** is a plain GET without the base context (no flash, no session extension).
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass
from typing import Annotated, Any, Final

from fastapi import APIRouter, Depends, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from mtpanel.db.engine import read_session, write_tx
from mtpanel.db.enums import NodeLayout, NodeStatus
from mtpanel.db.models import Node, TelemtRelease
from mtpanel.domain import node_ops, rollouts
from mtpanel.domain.errors import Conflict, DomainError, NotFound, ValidationError
from mtpanel.timeutil import Clock
from mtpanel.web.deps import CurrentAdmin, DbSession, Sessionmaker, flash, render
from mtpanel.web.errors import WebError
from mtpanel.web.nav import NavItem
from mtpanel.web.routes.node_actions import JobRow, job_rows, translate_reason
from mtpanel.web.templating import get_env

__all__ = ["NAV", "router"]

logger = logging.getLogger("mtpanel.web.rollouts")

router = APIRouter()
NAV = [NavItem("Обновления", "/updates", order=65)]

_ID_RE: Final = re.compile(r"[0-9]{1,18}")
_STATE_RU: Final = {
    "running": ("идёт", "primary"),
    "halted": ("остановлено", "warning"),
    "succeeded": ("завершено", "success"),
    "cancelled": ("отменено", "secondary"),
    "rolled_back": ("откатено", "dark"),
}
_NODE_STATE_RU: Final = {
    "done": ("обновлён", "success"),
    "current": ("сейчас", "primary"),
    "pending": ("ждёт", "secondary"),
}
ACTION_RU: Final = {
    rollouts.RolloutAction.RETRY: ("retry", "Повторить", "btn-primary", None),
    rollouts.RolloutAction.ROLLBACK: (
        "rollback",
        "Откатить всё",
        "btn-outline-danger",
        "Откатить уже обновлённые серверы на прежнюю версию?",
    ),
    rollouts.RolloutAction.CANCEL: (
        "cancel",
        "Отменить",
        "cat-btn-quiet",
        "Отменить обновление? Уже обновлённые серверы останутся на новой версии.",
    ),
}


def _clock(request: Request) -> Clock:
    clock: Clock = request.app.state.clock
    return clock


def _rollout_id(rollout_id: str) -> int:
    if not _ID_RE.fullmatch(rollout_id):
        raise WebError(404, "Обновление не найдено.")
    return int(rollout_id)


RolloutId = Annotated[int, Depends(_rollout_id)]


# --- view models ----------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class ReleaseView:
    version: str
    asset: str
    tar_sha256: str
    in_lock: bool
    size_bytes: int
    downloaded_at: int


@dataclass(frozen=True, slots=True)
class NodeChoice:
    id: int
    name: str
    version: str | None


@dataclass(frozen=True, slots=True)
class RolloutRow:
    view: rollouts.RolloutView
    state_label: str
    tone: str
    reason_text: str


def _row(view: rollouts.RolloutView) -> RolloutRow:
    label, tone = _STATE_RU.get(view.state, (view.state, "secondary"))
    return RolloutRow(view, label, tone, translate_reason(view.halted_reason))


@dataclass(frozen=True, slots=True)
class UpdatesView:
    pinned: str | None
    can_pin: bool
    releases: tuple[ReleaseView, ...]
    versions: tuple[str, ...]
    fetch_jobs: tuple[JobRow, ...]
    active: RolloutRow | None
    history: tuple[RolloutRow, ...]
    choices: tuple[NodeChoice, ...]
    now: int


async def build_updates(session: AsyncSession, now: int) -> UpdatesView:
    pinned = await node_ops.pinned_version(session)
    releases = tuple(
        ReleaseView(
            r.version,
            r.asset,
            r.tar_sha256,
            bool(r.in_repo_lock),
            r.size_bytes,
            r.downloaded_at,
        )
        for r in (
            await session.execute(
                select(TelemtRelease).order_by(
                    TelemtRelease.downloaded_at.desc(), TelemtRelease.version.desc()
                )
            )
        ).scalars()
    )
    nodes = list(
        (
            await session.execute(
                select(Node)
                .where(
                    Node.status == NodeStatus.ACTIVE.value, Node.layout == NodeLayout.MANAGED.value
                )
                .order_by(Node.id)
            )
        ).scalars()
    )
    live_managed = (
        await session.scalar(
            select(Node.id)
            .where(
                Node.layout == NodeLayout.MANAGED.value,
                Node.status.in_(("active", "paused", "error", "provisioning")),
            )
            .limit(1)
        )
        is not None
    )
    active = await rollouts.active_rollout(session)
    history = await rollouts.list_rollouts(session, limit=10)
    return UpdatesView(
        pinned=pinned,
        can_pin=pinned is None or not live_managed,
        releases=releases,
        versions=tuple(sorted({r.version for r in releases if r.version != pinned}, reverse=True)),
        fetch_jobs=tuple(await job_rows(session, kind="release.fetch", limit=5, with_logs=0)),
        active=None if active is None else _row(active),
        history=tuple(_row(v) for v in history),
        choices=tuple(NodeChoice(n.id, n.name, n.telemt_version) for n in nodes),
        now=now,
    )


# --- pages ----------------------------------------------------------------------------------------


@router.get("/updates")
async def updates_page(request: Request, admin: CurrentAdmin, db: DbSession) -> Response:
    view = await build_updates(db, _clock(request).now())
    return render(request, "rollouts/index.html", {"v": view})


async def _refused(request: Request, sm: Any, message: str, status: int) -> Response:
    flash(request, message, "danger")
    async with read_session(sm) as session:
        view = await build_updates(session, _clock(request).now())
    return render(request, "rollouts/index.html", {"v": view}, status_code=status)


async def _form_multi(request: Request, name: str) -> list[str]:
    form = await request.form()
    return [v for v in form.getlist(name) if isinstance(v, str)]


async def _form_value(request: Request, name: str) -> str:
    form = await request.form()
    value = form.get(name, "")
    return value.strip() if isinstance(value, str) else ""


async def _run(
    request: Request,
    sm: Any,
    run: Any,
    done: str,
    *,
    redirect: str = "/updates",
) -> Response:
    now = _clock(request).now()
    try:
        async with write_tx(sm) as session:
            result = await run(session, now)
    except NotFound as exc:
        raise WebError(404, exc.message) from exc
    except ValidationError as exc:
        return await _refused(request, sm, exc.message, 422)
    except Conflict as exc:
        return await _refused(request, sm, exc.message, 409)
    except DomainError as exc:
        return await _refused(request, sm, exc.message, 409)
    flash(request, done)
    target = redirect.format(id=getattr(result, "id", ""))
    return RedirectResponse(target, status_code=303)


@router.post("/updates/pin")
async def updates_pin(request: Request, admin: CurrentAdmin, sm: Sessionmaker) -> Response:
    version = await _form_value(request, "version")

    async def run(session: AsyncSession, now: int) -> None:
        view = await build_updates(session, now)
        if not view.can_pin:
            raise Conflict(
                "Версию уже нельзя закрепить напрямую: на серверах установлен telemt, "
                "новая версия приходит обновлением."
            )
        await node_ops.set_pinned_version(
            session, version, actor=admin.actor, now=now, reason="admin"
        )

    return await _run(request, sm, run, f"Закреплена версия telemt {version}.")


@router.post("/updates/releases/fetch")
async def updates_fetch(request: Request, admin: CurrentAdmin, sm: Sessionmaker) -> Response:
    version = await _form_value(request, "version")

    async def run(session: AsyncSession, now: int) -> None:
        await node_ops.enqueue_release_fetch(session, version, actor=admin.actor, now=now)

    return await _run(request, sm, run, f"Загрузка telemt {version} запущена.")


@router.post("/updates/releases/confirm")
async def updates_confirm(request: Request, admin: CurrentAdmin, sm: Sessionmaker) -> Response:
    version = await _form_value(request, "version")
    arch = await _form_value(request, "arch")
    sha = await _form_value(request, "sha")

    async def run(session: AsyncSession, now: int) -> None:
        await node_ops.confirm_unlisted_release(
            session, version, arch, sha, actor=admin.actor, now=now
        )

    return await _run(
        request, sm, run, f"Хеш telemt {version} подтверждён: загрузка запущена повторно."
    )


@router.post("/updates/rollouts")
async def updates_start(request: Request, admin: CurrentAdmin, sm: Sessionmaker) -> Response:
    version = await _form_value(request, "to_version")
    raw_ids = await _form_multi(request, "node_id")
    if any(not _ID_RE.fullmatch(i) for i in raw_ids):
        return await _refused(request, sm, "Некорректный список серверов.", 422)
    ids = [int(i) for i in raw_ids] or None

    async def run(session: AsyncSession, now: int) -> rollouts.RolloutView:
        return await rollouts.create_rollout(
            session, to_version=version, node_ids=ids, actor=admin.actor, now=now
        )

    return await _run(
        request,
        sm,
        run,
        f"Обновление до {version} начато.",
        redirect="/updates/rollouts/{id}",
    )


@dataclass(frozen=True, slots=True)
class DetailView:
    row: RolloutRow
    nodes: tuple[rollouts.NodeProgress, ...]
    node_labels: dict[str, tuple[str, str]]
    actions: tuple[tuple[str, str, str, str | None], ...]
    now: int


async def _detail(session: AsyncSession, rollout_id: int, now: int) -> DetailView:
    try:
        view = await rollouts.get_rollout(session, rollout_id)
    except NotFound as exc:
        raise WebError(404, "Обновление не найдено.") from exc
    return DetailView(
        row=_row(view),
        nodes=tuple(await rollouts.node_progress(session, view)),
        node_labels=dict(_NODE_STATE_RU),
        actions=tuple(ACTION_RU[a] for a in rollouts.admin_actions(view.state)),
        now=now,
    )


@router.get("/updates/rollouts/{rollout_id}")
async def rollout_detail(
    request: Request, rollout_id: RolloutId, admin: CurrentAdmin, db: DbSession
) -> Response:
    view = await _detail(db, rollout_id, _clock(request).now())
    return render(request, "rollouts/detail.html", {"d": view})


@router.get("/updates/rollouts/{rollout_id}/progress")
async def rollout_progress(
    request: Request, rollout_id: RolloutId, admin: CurrentAdmin, db: DbSession
) -> Response:
    view = await _detail(db, rollout_id, _clock(request).now())
    body = (
        get_env()
        .get_template("rollouts/_progress.html")
        .render({"d": view, "csrf_token": admin.csrf_token, "now": view.now})
    )
    return HTMLResponse(body)


async def _admin_action(
    request: Request, rollout_id: int, admin: CurrentAdmin, sm: Sessionmaker, name: str
) -> Response:
    async def run(session: AsyncSession, now: int) -> rollouts.RolloutView:
        if name == "retry":
            return await rollouts.retry(
                session, rollout_id, actor=admin.actor, now=now, recipients=None
            )
        if name == "rollback":
            return await rollouts.rollback_all(session, rollout_id, actor=admin.actor, now=now)
        return await rollouts.cancel(session, rollout_id, actor=admin.actor, now=now)

    done = {
        "retry": "Обновление запущено повторно.",
        "rollback": "Откат обновления запущен.",
        "cancel": "Обновление отменено.",
    }[name]
    return await _run(request, sm, run, done, redirect="/updates/rollouts/{id}")


@router.post("/updates/rollouts/{rollout_id}/retry")
async def rollout_retry(
    request: Request, rollout_id: RolloutId, admin: CurrentAdmin, sm: Sessionmaker
) -> Response:
    return await _admin_action(request, rollout_id, admin, sm, "retry")


@router.post("/updates/rollouts/{rollout_id}/rollback")
async def rollout_rollback(
    request: Request, rollout_id: RolloutId, admin: CurrentAdmin, sm: Sessionmaker
) -> Response:
    return await _admin_action(request, rollout_id, admin, sm, "rollback")


@router.post("/updates/rollouts/{rollout_id}/cancel")
async def rollout_cancel(
    request: Request, rollout_id: RolloutId, admin: CurrentAdmin, sm: Sessionmaker
) -> Response:
    return await _admin_action(request, rollout_id, admin, sm, "cancel")
