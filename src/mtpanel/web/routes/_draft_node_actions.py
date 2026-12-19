# DRAFT (M6-D, frozen 2026-11-13): unreviewed, parked out of auto-discovery. Do not ship.
# ruff: noqa
"""Provisioning actions of a server (design 10.4, 12.2, screen «Серверы»).

Routes (behind the global login/CSRF guard; every mutation is POST + Post/Redirect/Get + audit):

==========================================  ======================================================
``GET  /servers/{id}/provision``            the page: actions, host key, jobs (no JavaScript needed)
``GET  /servers/{id}/provision/panel``      the same forms as an htmx fragment (loaded once on the
                                            server card)
``GET  /servers/{id}/provision/jobs``       the latest jobs as an htmx fragment (polled every 3 s;
                                            plain GET, no flash, no session extension)
``GET  /servers/{id}/provision/jobs/{job}`` one job with the redacted tail of its log
``POST /servers/{id}/provision/check``      «Проверить»: facts through the helper
``POST /servers/{id}/provision/install``    «Установить» (and the adoption of a legacy node)
``GET  /servers/{id}/provision/config``     the masked diff of the new ``telemt.toml``
``POST /servers/{id}/provision/config``     confirm that diff (carries the diff token)
``POST /servers/{id}/provision/firewall``   re-apply the firewall rules
``POST /servers/{id}/provision/pause``      «Пауза»: stop and disable telemt
``POST /servers/{id}/provision/resume``     «Возобновить»: fresh snapshot, then start
``POST /servers/{id}/provision/rotate-auth`` «Ротация ключа API»
``POST /servers/{id}/provision/remove``     «Удалить» with the node name typed
``POST /servers/{id}/provision/ssh-key``    create the panel's SSH key and give it to the node
``POST /servers/{id}/provision/host-key``   pin the host key; «Перепривязать ключ» replaces a pin
``GET  /servers/{id}/provision/adoption``   hint of the adoption values read from the legacy node
``POST /servers/{id}/provision/adoption``   copy them into the node (legacy nodes only)
``GET  /servers/{id}/provision/bootstrap.sh`` the root bootstrap script (public data only)
==========================================  ======================================================

Decisions where the design is silent:

* **The status gate is server side.** Every POST goes through the enqueue wrappers of
  :mod:`mtpanel.domain.node_ops`, which apply the table :data:`node_ops.ACTION_RULES`; a button that
  is not offered is refused with ``409`` all the same.
* **The web process never touches a node.** Everything shown about the node comes from the database
  (facts stored by ``node.check``, the masked config the last flow applied). Jobs do the work.
* **Reasons are codes.** A job fails with a short English code; this module translates it
  (:data:`REASON_RU`); an unknown code is shown as it is (it never holds a secret).
* **The polled fragments** are plain GETs without the base context, so a poll neither pops flash
  messages nor extends the session.
"""

from __future__ import annotations

import json
import logging
import re
from dataclasses import dataclass
from functools import lru_cache
from typing import Annotated, Any, Final

from fastapi import APIRouter, Depends, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from sqlalchemy.ext.asyncio import AsyncSession

from mtpanel.config import Settings
from mtpanel.crypto import CryptoError, SecretBox, load_master_key
from mtpanel.db.engine import read_session, write_tx
from mtpanel.db.models import Node, SshKey
from mtpanel.domain import audit, node_ops
from mtpanel.domain import jobs as jobs_domain
from mtpanel.domain import nodes as nodes_domain
from mtpanel.domain.errors import Conflict, DomainError, NotFound, ValidationError
from mtpanel.domain.node_ops import ActionRefused, NodeAction
from mtpanel.domain.nodes import NodeRow
from mtpanel.provision.bootstrap import render_bootstrap
from mtpanel.provision.common import ProvisionError, load_node_assets
from mtpanel.ssh.errors import HostKeyNotPinned
from mtpanel.ssh.hostkey import parse_pinned_host_keys
from mtpanel.timeutil import Clock
from mtpanel.web.deps import CurrentAdmin, DbSession, Sessionmaker, flash, render
from mtpanel.web.errors import WebError
from mtpanel.web.forms import read_form
from mtpanel.web.templating import get_env

__all__ = ["REASON_RU", "router", "translate_reason"]

logger = logging.getLogger("mtpanel.web.node_actions")

router = APIRouter()

_ID_RE: Final = re.compile(r"[0-9]{1,18}")
JOBS_SHOWN: Final = 8
LOG_LINES_SHOWN: Final = 6
LOG_TAIL_BYTES: Final = 32 * 1024
KIND_RU: Final = {
    "node.check": "Проверка",
    "node.install": "Установка",
    "node.upgrade": "Обновление telemt",
    "node.config": "Конфигурация",
    "node.firewall": "Файрвол",
    "node.pause": "Пауза",
    "node.resume": "Возобновление",
    "node.remove": "Удаление",
    "node.rotate_auth": "Ротация ключа API",
    "release.fetch": "Загрузка релиза",
}
STATUS_RU: Final = {
    "queued": ("в очереди", "secondary"),
    "running": ("выполняется", "primary"),
    "succeeded": ("готово", "success"),
    "failed": ("ошибка", "danger"),
    "cancelled": ("отменено", "dark"),
}
#: Failure codes of the flows (``provision_flows``) -> a Russian sentence; ``{d}`` is the detail.
REASON_RU: Final = {
    "node_not_found": "Нода не найдена.",
    "node_removed": "Нода удалена из реестра.",
    "status_not_allowed": "Действие недоступно в текущем состоянии ноды ({d}).",
    "layout_not_allowed": "Действие недоступно для ноды с таким типом установки ({d}).",
    "ssh_key_missing": "Ноде не назначен ключ SSH панели.",
    "host_key_not_pinned": "Ключ хоста ноды не закреплён.",
    "host_key_mismatch": (
        "Ключ хоста ноды не совпадает с закреплённым. Если систему переустанавливали, "
        "перепривяжите ключ; если нет, это повод разобраться."
    ),
    "ssh_auth_failed": "Нода не принимает SSH-ключ панели: выполните bootstrap заново.",
    "ssh_unreachable": "Нода недоступна по SSH.",
    "ssh_timeout": "Нода не ответила по SSH вовремя.",
    "ssh_error": "Ошибка SSH-соединения с нодой.",
    "invalid_argument": "Недопустимое значение в данных ноды: проверьте её поля.",
    "helper_protocol_error": "Помощник на ноде ответил неожиданно: обновите bootstrap.",
    "api_auth_rejected": "Нода отклонила ключ API.",
    "api_credential_unusable": "Сохранённый ключ API ноды нельзя использовать.",
    "api_error": "API ноды не ответило ({d}).",
    "api_auth_missing": "У ноды не задан ключ API.",
    "secret_unreadable": "Сохранённый секрет не удалось расшифровать (мастер-ключ).",
    "render_failed": "Конфигурацию нельзя собрать: {d}.",
    "bootstrap_outdated": (
        "Помощник на ноде устарел ({d}): запустите bootstrap-скрипт заново от root."
    ),
    "firewall_blocks_ports": (
        "Файрвол (ufw/firewalld) на ноде блокирует порты {d}: откройте их и повторите проверку."
    ),
    "unsupported_arch": "Архитектура ноды ({d}) не поддерживается.",
    "unknown_users_present": (
        "На ноде есть пользователи, которых нет в панели ({d}): примите или удалите их на "
        "экране сверки и повторите."
    ),
    "adoption_needs_api": "Для приёма ноды нужен работающий API с верным ключом ({d}).",
    "adoption_requires_users": "Приём ноды требует переноса всех пользователей.",
    "no_pinned_version": "Версия telemt не закреплена.",
    "release_unlisted": "Версии нет в lock-файле: нужно подтвердить хеш на экране «Обновления».",
    "release_hash_changed": (
        "Хеш релиза {d} изменился по сравнению с записанным: загрузка отклонена (оповещение)."
    ),
    "release_verify_failed": "Контрольная сумма релиза не сошлась.",
    "release_archive_invalid": "Архив релиза имеет неожиданный состав.",
    "release_download_failed": "Не удалось скачать релиз.",
    "release_fetcher_missing": "Загрузка релизов не настроена.",
    "health_timeout": "Нода не ответила на проверку здоровья вовремя ({d}).",
    "ready_timeout": "Нода не стала готовой вовремя.",
    "version_mismatch": "Нода работает на другой версии ({d}).",
    "drift_after_upgrade": "После обновления у пользователей на ноде есть расхождения ({d}).",
    "old_version_missing": "Прежняя версия {d} не найдена на ноде: откатываться некуда.",
    "rollback_failed": "Не удалось вернуть прежнюю версию ({d}): нода требует внимания.",
    "config_stale": "Конфигурация изменилась после подтверждения: откройте различия заново.",
    "config_failed_rolled_back": (
        "Нода не поднялась с новой конфигурацией, прежняя возвращена ({d})."
    ),
    "rotation_failed_rolled_back": "Нода не поднялась с новым ключом API, прежний возвращён ({d}).",
    "helper_assets_unavailable": "Не найдены файлы помощника ноды в каталоге панели.",
    "unexpected_error": "Непредвиденная ошибка ({d}); подробности в журнале воркера.",
}
_HELPER_RE: Final = re.compile(r"helper_refused_(\d+)")


def translate_reason(text: str | None) -> str:
    """The Russian sentence for a job error ``code`` / ``code: detail`` (unknown: as it is)."""
    if not text:
        return ""
    code, _, detail = text.partition(":")
    code, detail = code.strip(), detail.strip()
    template = REASON_RU.get(code)
    if template is not None:
        return template.format(d=detail or "—")
    match = _HELPER_RE.fullmatch(code)
    if match:
        return f"Помощник на ноде отказал (код {match.group(1)}): {detail or '—'}"
    return text[:300]


# --- small helpers --------------------------------------------------------------------------------


def _clock(request: Request) -> Clock:
    clock: Clock = request.app.state.clock
    return clock


def _settings(request: Request) -> Settings:
    settings: Settings = request.app.state.settings
    return settings


def _secret_box(request: Request) -> SecretBox:
    box = getattr(request.app.state, "secret_box", None)
    if isinstance(box, SecretBox):
        return box
    box = SecretBox(load_master_key())
    request.app.state.secret_box = box
    return box


def _not_found() -> WebError:
    return WebError(404, "Сервер не найден.")


def _node_id(node_id: str) -> int:
    if not _ID_RE.fullmatch(node_id):
        raise _not_found()
    return int(node_id)


NodeId = Annotated[int, Depends(_node_id)]


@lru_cache(maxsize=1)
def _required_helper() -> str | None:
    try:
        return load_node_assets().helper_version
    except ProvisionError:
        return None


# --- view models ----------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class JobRow:
    """A job for the panel: labels ready for the template."""

    id: int
    kind: str
    kind_label: str
    status: str
    status_label: str
    tone: str
    step: str | None
    created_at: int
    finished_at: int | None
    error_text: str
    log_lines: tuple[str, ...]
    unlisted: tuple[str, str] | None  # (arch, sha) of a release waiting for the admin


def _unlisted(error: str | None) -> tuple[str, str] | None:
    if not error or not error.startswith("release_unlisted"):
        return None
    match = re.search(r"(x86_64|aarch64):([0-9a-f]{64})", error)
    return (match.group(1), match.group(2)) if match else None


async def job_rows(
    session: AsyncSession,
    *,
    node_id: int | None = None,
    kind: str | None = None,
    limit: int = JOBS_SHOWN,
    with_logs: int = 3,
) -> list[JobRow]:
    """The newest jobs (of a node, or of one kind) with the tail of the log of the first few."""
    page = await jobs_domain.list_jobs(session, node_id=node_id, kind=kind, limit=limit)
    rows: list[JobRow] = []
    for index, view in enumerate(page.items):
        lines: tuple[str, ...] = ()
        if index < with_logs:
            detail = await jobs_domain.get_job(session, view.id, log_tail_bytes=LOG_TAIL_BYTES)
            lines = tuple(detail.log_tail.splitlines()[-LOG_LINES_SHOWN:])
        label, tone = STATUS_RU.get(view.status, (view.status, "secondary"))
        rows.append(
            JobRow(
                id=view.id,
                kind=view.kind,
                kind_label=KIND_RU.get(view.kind, view.kind),
                status=view.status,
                status_label=label,
                tone=tone,
                step=view.step,
                created_at=view.created_at,
                finished_at=view.finished_at,
                error_text=translate_reason(view.last_error) if view.status != "succeeded" else "",
                log_lines=lines,
                unlisted=_unlisted(view.last_error),
            )
        )
    return rows


@dataclass(frozen=True, slots=True)
class ActionView:
    """A button the card may show."""

    action: str
    label: str


@dataclass(frozen=True, slots=True)
class CheckView:
    """What the last ``node.check`` stored."""

    at: int | None
    arch: str | None
    helper_version: str | None
    current_version: str | None
    installed_versions: tuple[str, ...]
    firewall_blocked: tuple[int, ...]
    bootstrap_outdated: bool


def _check_view(facts_json: str | None) -> CheckView | None:
    if not facts_json:
        return None
    try:
        data = json.loads(facts_json)
    except (ValueError, RecursionError):
        return None
    check = data.get("check") if isinstance(data, dict) else None
    if not isinstance(check, dict):
        return None
    blocked = check.get("firewall_blocked_ports")
    versions = check.get("installed_versions")
    return CheckView(
        at=data.get("at") if isinstance(data.get("at"), int) else None,
        arch=check.get("arch") if isinstance(check.get("arch"), str) else None,
        helper_version=check.get("helper_version")
        if isinstance(check.get("helper_version"), str)
        else None,
        current_version=check.get("current_version")
        if isinstance(check.get("current_version"), str)
        else None,
        installed_versions=tuple(str(v) for v in versions) if isinstance(versions, list) else (),
        firewall_blocked=tuple(int(p) for p in blocked if isinstance(p, int))
        if isinstance(blocked, list)
        else (),
        bootstrap_outdated=bool(check.get("bootstrap_outdated")),
    )


@dataclass(frozen=True, slots=True)
class ProvisionView:
    """Everything the provisioning page and its fragments show."""

    node: NodeRow
    actions: tuple[ActionView, ...]
    action_codes: frozenset[str]
    ssh_public_key: str | None
    fingerprints: tuple[str, ...]
    required_helper: str | None
    helper_outdated: bool
    check: CheckView | None
    jobs: tuple[JobRow, ...]
    busy: bool
    pinned_version: str | None
    adoption: node_ops.AdoptionPrefill | None
    bootstrap_command: str
    now: int


def _fingerprints(node: NodeRow) -> tuple[str, ...]:
    if not node.ssh_host_key:
        return ()
    try:
        keys = parse_pinned_host_keys(node.ssh_host_key, host=node.awg_ip, port=node.ssh_port)
    except HostKeyNotPinned:
        return ()
    return keys.fingerprints


async def build_view(session: AsyncSession, node_id: int, now: int) -> ProvisionView:
    try:
        node = await nodes_domain.get_node(session, node_id)
    except NotFound as exc:
        raise _not_found() from exc
    row = await session.get(Node, node_id)
    facts_json = row.facts_json if row is not None else None
    key_text: str | None = None
    if node.ssh_key_id is not None:
        key = await session.get(SshKey, node.ssh_key_id)
        key_text = None if key is None or key.retired_at is not None else key.public_key
    jobs = await job_rows(session, node_id=node_id)
    required = _required_helper()
    actions = tuple(
        ActionView(a.value, node_ops.ACTION_RULES[a].label_ru)
        for a in node_ops.allowed_actions(node.status, node.layout)
    )
    adoption = await node_ops.load_adoption(session, node_id) if node.layout == "legacy" else None
    return ProvisionView(
        node=node,
        actions=actions,
        action_codes=frozenset(a.action for a in actions),
        ssh_public_key=key_text,
        fingerprints=_fingerprints(node),
        required_helper=required,
        helper_outdated=node_ops.version_lt(node.helper_version, required),
        check=_check_view(facts_json),
        jobs=tuple(jobs),
        busy=any(j.status in ("queued", "running") for j in jobs),
        pinned_version=await node_ops.pinned_version(session),
        adoption=adoption,
        bootstrap_command=f"mtpanel provision bootstrap-script {node.name} --out bootstrap.sh",
        now=now,
    )


def _fragment(
    template: str, request: Request, admin: CurrentAdmin, context: dict[str, Any]
) -> Response:
    """A fragment without the base context: nothing is popped, no session is extended."""
    body = (
        get_env()
        .get_template(template)
        .render({"csrf_token": admin.csrf_token, "now": _clock(request).now(), **context})
    )
    return HTMLResponse(body)


# --- pages ----------------------------------------------------------------------------------------


@router.get("/servers/{node_id}/provision")
async def provision_page(
    request: Request, node_id: NodeId, admin: CurrentAdmin, db: DbSession
) -> Response:
    view = await build_view(db, node_id, _clock(request).now())
    return render(request, "node_actions/page.html", {"v": view})


@router.get("/servers/{node_id}/provision/panel")
async def provision_panel(
    request: Request, node_id: NodeId, admin: CurrentAdmin, db: DbSession
) -> Response:
    view = await build_view(db, node_id, _clock(request).now())
    return _fragment("node_actions/_panel.html", request, admin, {"v": view})


@router.get("/servers/{node_id}/provision/jobs")
async def provision_jobs(
    request: Request, node_id: NodeId, admin: CurrentAdmin, db: DbSession
) -> Response:
    view = await build_view(db, node_id, _clock(request).now())
    return _fragment("node_actions/_jobs.html", request, admin, {"v": view})


@router.get("/servers/{node_id}/provision/jobs/{job_id}")
async def provision_job(
    request: Request, node_id: NodeId, job_id: str, admin: CurrentAdmin, db: DbSession
) -> Response:
    if not _ID_RE.fullmatch(job_id):
        raise WebError(404, "Задача не найдена.")
    node = await _node_or_404(db, node_id)
    try:
        detail = await jobs_domain.get_job(db, int(job_id), log_tail_bytes=LOG_TAIL_BYTES)
    except NotFound:
        raise WebError(404, "Задача не найдена.") from None
    if detail.job.node_id != node_id:
        raise WebError(404, "Задача не найдена.")
    label, tone = STATUS_RU.get(detail.job.status, (detail.job.status, "secondary"))
    return render(
        request,
        "node_actions/job.html",
        {
            "node": node,
            "job": detail.job,
            "kind_label": KIND_RU.get(detail.job.kind, detail.job.kind),
            "status_label": label,
            "tone": tone,
            "error_text": translate_reason(detail.job.last_error)
            if detail.job.status != "succeeded"
            else "",
            "log": detail.log_tail,
            "log_truncated": detail.log_truncated,
        },
    )


async def _node_or_404(session: AsyncSession, node_id: int) -> NodeRow:
    try:
        return await nodes_domain.get_node(session, node_id)
    except NotFound as exc:
        raise _not_found() from exc


# --- the POST machinery ---------------------------------------------------------------------------


async def _refused(request: Request, sm: Any, node_id: int, message: str, status: int) -> Response:
    flash(request, message, "danger")
    async with read_session(sm) as session:
        view = await build_view(session, node_id, _clock(request).now())
    return render(request, "node_actions/page.html", {"v": view}, status_code=status)


def _to_card(node_id: int) -> RedirectResponse:
    return RedirectResponse(f"/servers/{node_id}", status_code=303)


async def _act(
    request: Request,
    node_id: int,
    admin: CurrentAdmin,
    sm: Any,
    run: Any,
    done: str,
) -> Response:
    """Run ``run(session, node, now)`` in one write transaction; flash ``done`` on success.

    ``ActionRefused`` / ``Conflict`` -> 409, ``ValidationError`` -> 422 (the page with the Russian
    message), an unknown node -> 404. Nothing a domain error says holds a secret.
    """
    now = _clock(request).now()
    try:
        async with write_tx(sm) as session:
            node = await nodes_domain.get_node(session, node_id)
            if node.status == "removed":
                raise Conflict("Сервер удалён из реестра и больше не меняется.")
            await run(session, node, now)
    except NotFound as exc:
        raise _not_found() from exc
    except ValidationError as exc:
        return await _refused(request, sm, node_id, exc.message, 422)
    except (ActionRefused, Conflict) as exc:
        return await _refused(request, sm, node_id, exc.message, 409)
    except CryptoError:
        return await _refused(
            request, sm, node_id, "Мастер-ключ панели недоступен: действие выполнить нельзя.", 503
        )
    except DomainError as exc:
        return await _refused(request, sm, node_id, exc.message, 409)
    flash(request, done.format(name=node.name))
    return _to_card(node_id)


@router.post("/servers/{node_id}/provision/check")
async def provision_check(
    request: Request, node_id: NodeId, admin: CurrentAdmin, sm: Sessionmaker
) -> Response:
    async def run(session: AsyncSession, node: NodeRow, now: int) -> None:
        await node_ops.enqueue_check(session, node.id, actor=admin.actor, now=now)

    return await _act(request, node_id, admin, sm, run, "Проверка сервера «{name}» запущена.")


@router.post("/servers/{node_id}/provision/install")
async def provision_install(
    request: Request, node_id: NodeId, admin: CurrentAdmin, sm: Sessionmaker
) -> Response:
    form = await read_form(request)
    enable_users = form.get("enable_users") == "1"

    async def run(session: AsyncSession, node: NodeRow, now: int) -> None:
        await node_ops.enqueue_install(
            session,
            node.id,
            box=_secret_box(request),
            actor=admin.actor,
            now=now,
            enable_users=enable_users,
        )

    return await _act(request, node_id, admin, sm, run, "Установка на сервер «{name}» запущена.")


@router.get("/servers/{node_id}/provision/config")
async def provision_config_preview(
    request: Request, node_id: NodeId, admin: CurrentAdmin, db: DbSession
) -> Response:
    node = await _node_or_404(db, node_id)
    error: str | None = None
    preview: node_ops.ConfigPreview | None = None
    try:
        preview = await node_ops.preview_config(
            db, node_id, box=_secret_box(request), settings=_settings(request)
        )
    except DomainError as exc:
        error = exc.message
    except CryptoError:
        error = "Мастер-ключ панели недоступен: конфигурацию собрать нельзя."
    rule = node_ops.ACTION_RULES[NodeAction.CONFIG]
    can_apply = node.status in rule.statuses and node.layout in rule.layouts
    return render(
        request,
        "node_actions/config.html",
        {"node": node, "preview": preview, "error": error, "can_apply": can_apply},
    )


@router.post("/servers/{node_id}/provision/config")
async def provision_config_confirm(
    request: Request, node_id: NodeId, admin: CurrentAdmin, sm: Sessionmaker
) -> Response:
    form = await read_form(request)
    diff_sha = form.get("diff_sha", "")

    async def run(session: AsyncSession, node: NodeRow, now: int) -> None:
        await node_ops.enqueue_config(
            session,
            node.id,
            diff_sha=diff_sha,
            box=_secret_box(request),
            settings=_settings(request),
            actor=admin.actor,
            now=now,
        )

    return await _act(
        request,
        node_id,
        admin,
        sm,
        run,
        "Обновление конфигурации сервера «{name}» запущено: нода перезапустится.",
    )


@router.post("/servers/{node_id}/provision/firewall")
async def provision_firewall(
    request: Request, node_id: NodeId, admin: CurrentAdmin, sm: Sessionmaker
) -> Response:
    async def run(session: AsyncSession, node: NodeRow, now: int) -> None:
        await node_ops.enqueue_firewall(session, node.id, actor=admin.actor, now=now)

    return await _act(request, node_id, admin, sm, run, "Применение файрвола на «{name}» запущено.")


@router.post("/servers/{node_id}/provision/pause")
async def provision_pause(
    request: Request, node_id: NodeId, admin: CurrentAdmin, sm: Sessionmaker
) -> Response:
    async def run(session: AsyncSession, node: NodeRow, now: int) -> None:
        await node_ops.enqueue_pause(session, node.id, actor=admin.actor, now=now)

    return await _act(request, node_id, admin, sm, run, "Пауза сервера «{name}» запущена.")


@router.post("/servers/{node_id}/provision/resume")
async def provision_resume(
    request: Request, node_id: NodeId, admin: CurrentAdmin, sm: Sessionmaker
) -> Response:
    async def run(session: AsyncSession, node: NodeRow, now: int) -> None:
        await node_ops.enqueue_resume(session, node.id, actor=admin.actor, now=now)

    return await _act(request, node_id, admin, sm, run, "Возобновление сервера «{name}» запущено.")


@router.post("/servers/{node_id}/provision/rotate-auth")
async def provision_rotate_auth(
    request: Request, node_id: NodeId, admin: CurrentAdmin, sm: Sessionmaker
) -> Response:
    async def run(session: AsyncSession, node: NodeRow, now: int) -> None:
        await node_ops.begin_rotation(
            session, node.id, box=_secret_box(request), actor=admin.actor, now=now
        )

    return await _act(
        request,
        node_id,
        admin,
        sm,
        run,
        "Ротация ключа API сервера «{name}» запущена: нода перезапустится.",
    )


@router.post("/servers/{node_id}/provision/remove")
async def provision_remove(
    request: Request, node_id: NodeId, admin: CurrentAdmin, sm: Sessionmaker
) -> Response:
    form = await read_form(request)
    typed = form.get("confirm_name", "").strip()

    async def run(session: AsyncSession, node: NodeRow, now: int) -> None:
        await node_ops.enqueue_remove(
            session, node.id, typed_name=typed, actor=admin.actor, now=now
        )

    return await _act(request, node_id, admin, sm, run, "Удаление сервера «{name}» запущено.")


@router.post("/servers/{node_id}/provision/ssh-key")
async def provision_ssh_key(
    request: Request, node_id: NodeId, admin: CurrentAdmin, sm: Sessionmaker
) -> Response:
    async def run(session: AsyncSession, node: NodeRow, now: int) -> None:
        key = await node_ops.ensure_ssh_key(
            session, box=_secret_box(request), actor=admin.actor, now=now
        )
        await node_ops.assign_ssh_key(session, node.id, key.id, actor=admin.actor, now=now)

    return await _act(
        request, node_id, admin, sm, run, "Ключ SSH панели назначен серверу «{name}»."
    )


@router.post("/servers/{node_id}/provision/host-key")
async def provision_host_key(
    request: Request, node_id: NodeId, admin: CurrentAdmin, sm: Sessionmaker
) -> Response:
    form = await read_form(request)
    text = form.get("host_key", "")
    repin = form.get("repin") == "1"

    async def run(session: AsyncSession, node: NodeRow, now: int) -> None:
        await node_ops.pin_host_key(session, node.id, text, repin=repin, actor=admin.actor, now=now)

    return await _act(
        request,
        node_id,
        admin,
        sm,
        run,
        "Ключ хоста сервера «{name}» перепривязан."
        if repin
        else "Ключ хоста сервера «{name}» закреплён.",
    )


@router.get("/servers/{node_id}/provision/adoption")
async def provision_adoption_page(
    request: Request, node_id: NodeId, admin: CurrentAdmin, db: DbSession
) -> Response:
    node = await _node_or_404(db, node_id)
    prefill = await node_ops.load_adoption(db, node_id)
    return render(
        request,
        "node_actions/adoption.html",
        {"node": node, "prefill": prefill, "legacy": node.layout == "legacy"},
    )


_ADOPTION_INTS: Final = ("listen_port", "mirror_listen_port", "api_port", "max_connections")


@router.post("/servers/{node_id}/provision/adoption")
async def provision_adoption_apply(
    request: Request, node_id: NodeId, admin: CurrentAdmin, sm: Sessionmaker
) -> Response:
    form = await read_form(request)
    values: dict[str, object] = {}
    for key in ("public_ipv4", "tls_domain", "client_mss"):
        if key in form:
            values[key] = form[key].strip()
    for key in _ADOPTION_INTS:
        raw = form.get(key, "").strip()
        if raw:
            if not (raw.isascii() and raw.isdigit() and len(raw) <= 10):
                return await _refused(request, sm, node_id, "Порты и лимиты — целые числа.", 422)
            values[key] = int(raw)
    if "use_middle_proxy" in form:
        values["use_middle_proxy"] = form["use_middle_proxy"] == "1"

    async def run(session: AsyncSession, node: NodeRow, now: int) -> None:
        await node_ops.apply_adoption(session, node.id, values, actor=admin.actor, now=now)

    return await _act(
        request, node_id, admin, sm, run, "Данные сервера «{name}» подставлены из его конфигурации."
    )


@router.get("/servers/{node_id}/provision/bootstrap.sh")
async def provision_bootstrap(
    request: Request, node_id: NodeId, admin: CurrentAdmin, sm: Sessionmaker
) -> Response:
    """The root bootstrap script of the node: public data only (the PUBLIC key, the helper)."""
    now = _clock(request).now()
    async with read_session(sm) as session:
        node = await _node_or_404(session, node_id)
        key = await session.get(SshKey, node.ssh_key_id) if node.ssh_key_id else None
    if key is None or key.retired_at is not None:
        return await _refused(
            request, sm, node_id, "Ноде не назначен ключ SSH панели: создайте его.", 409
        )
    ports = sorted({node.listen_port, node.mirror_listen_port})
    try:
        rendered = render_bootstrap(
            node_name=node.name,
            hub_awg_ip=nodes_domain.panel_ip_for(node, _settings(request)),
            ssh_public_key=key.public_key,
            firewall_ports=ports,
            generated_at=now,
        )
    except (ProvisionError, ValueError):
        return await _refused(request, sm, node_id, "Скрипт подготовки собрать не удалось.", 409)
    async with write_tx(sm) as session:
        await audit.record(
            session,
            actor=admin.actor,
            action="node.bootstrap_download",
            entity_type="node",
            entity_id=node.id,
            summary=f"Скачан скрипт подготовки ноды {node.name}",
            diff={
                "script_sha256": rendered.script_sha256,
                "helper_version": rendered.helper_version,
            },
            now=now,
        )
    return Response(
        rendered.text,
        media_type="text/x-shellscript; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="bootstrap-{node.name}.sh"'},
    )
