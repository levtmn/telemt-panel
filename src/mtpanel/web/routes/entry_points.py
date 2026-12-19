"""The Entry points and mirrors screens ("Точки входа и зеркала", design 3, 4.3, 10.4).

Routes (behind the global login/CSRF guard; every mutation is POST + Post/Redirect/Get):

===================================  =========================================================
``GET  /entry-points``               entry points grouped by server, the link preview;
                                     ``?retired=1`` also lists the retired ones
``GET  /entry-points/new``           create form (``?node=<id>`` pre-selects the server)
``POST /entry-points``               create (redirects to the list)
``GET  /entry-points/{id}/edit``     edit form and the retire block
``POST /entry-points/{id}``          save the edit form
``POST /entry-points/{id}/retire``   retire; needs the confirmation checkbox
``POST /entry-points/reorder``       move one entry up/down: inside its server group, or
                                     (``scope=global``) in the list users see
===================================  =========================================================

Decisions where the design is silent (the safer option was taken):

* **Nothing here reaches a node.** Milestone M1 has no node synchronisation, so every page says
  that changes stay in the panel (the "observe mode" banner).
* **Reordering is a swap inside the server group.** ``sort_order`` is global (it orders the links
  users receive), the page is grouped by server. The up/down buttons exchange the *positions* of
  an entry and its neighbour of the same server in the global order, so a click always changes
  what the group shows, and entries of other servers keep their places. The browser sends only
  ``id`` and ``direction``; the new order is computed on the server from the live (non-retired)
  set inside the transaction, so a stale page cannot write a stale order. Any other order, such as
  interleaving entries of two servers, is set with the "Порядок" number of the edit form.
* **The order users see has its own block** («Порядок ссылок у пользователей»): all live entries
  that are in links, in the order of ``domain.entry_points.user_facing_order`` (links not marked
  «не для РФ» first, then the marked ones, each by ``sort_order``). Its arrows swap an entry with
  its neighbour *across servers* (``scope=global``); a marked and an unmarked link never swap
  (the marked ones are always shown last, so it would change nothing), the arrow is disabled.
* **Retired entries are not editable.** They stay visible behind ``?retired=1`` (history of the
  probes refers to them) but have no edit link; a crafted GET/POST on one is a ``409``.
* **The TLS domain defaults to the server's.** An empty "TLS-домен" takes the SNI domain of the
  chosen server (what a mirror normally forwards); a different value is accepted and stored.
* **The mirror IP field is hidden for direct entries by CSS only** (no script): a leftover value
  is still posted and the domain refuses it, which makes the field visible again with the error.
* **The link preview uses the documented sample secret** and says so. A real secret is never read
  or shown here: only ``domain.entry_points.preview_links`` with ``SAMPLE_SECRET``.
* **Retiring needs a checkbox**; the form warns when it removes the last entry that is in links.
* **Query parameters are clamped:** ``retired`` is true only for ``1``; ``node`` only for a
  plausible id of an existing server; everything else is ignored.
"""

from __future__ import annotations

import logging
import re
from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Annotated, Any, Final

from fastapi import APIRouter, Depends, Request
from fastapi.responses import RedirectResponse, Response
from sqlalchemy.ext.asyncio import AsyncSession

from mtpanel.config import Settings
from mtpanel.db.engine import read_session, write_tx
from mtpanel.db.enums import EntryKind, NodeStatus
from mtpanel.db.models import EntryPoint
from mtpanel.domain import entry_points as ep_domain
from mtpanel.domain import nodes as nodes_domain
from mtpanel.domain.entry_points import SAMPLE_SECRET, EntryPointRow
from mtpanel.domain.errors import Conflict, DomainError, NotFound
from mtpanel.domain.nodes import NodeRow
from mtpanel.i18n import ru
from mtpanel.links import Link
from mtpanel.timeutil import Clock
from mtpanel.web.deps import CurrentAdmin, DbSession, Sessionmaker, flash, get_settings, render
from mtpanel.web.errors import WebError
from mtpanel.web.forms import FormErrors, field_bool, field_int, field_str, read_form
from mtpanel.web.nav import NavItem
from mtpanel.web.observe_banner import load_observe_banner

__all__ = ["NAV", "router"]

logger = logging.getLogger("mtpanel.web.entry_points")

router = APIRouter(dependencies=[Depends(load_observe_banner)])
NAV = [NavItem("Точки входа", "/entry-points", order=50)]

_ID_RE: Final = re.compile(r"[0-9]{1,18}")

LABEL_MAX: Final = 64
HOST_MAX: Final = 253
SORT_MIN: Final = -1_000_000
SORT_MAX: Final = 1_000_000

KIND_OPTIONS: Final = (
    (EntryKind.DIRECT.value, "Прямой адрес сервера"),
    (EntryKind.MIRROR.value, "Зеркало"),
)
KIND_LABELS: Final = {EntryKind.DIRECT.value: "прямая", EntryKind.MIRROR.value: "зеркало"}
DIRECTIONS: Final = ("up", "down")
SCOPES: Final = ("server", "global")

#: The HTML ``name`` of every form field of the create/edit form.
FORM_FIELDS: Final = (
    "node_id",
    "kind",
    "label",
    "host",
    "port",
    "tls_domain",
    "mirror_source_ip",
    "backend_host",
    "backend_port",
    "sort_order",
    "in_links",
    "probe_enabled",
    "ru_blocked",
)


# --- view models ----------------------------------------------------------------------------------


@dataclass(slots=True)
class FormView:
    """What the form needs to render: field values, per-field errors, form-level errors."""

    values: dict[str, str] = field(default_factory=dict)
    errors: dict[str, str] = field(default_factory=dict)
    general: list[str] = field(default_factory=list)


@dataclass(frozen=True, slots=True)
class EntryInput:
    """A validated form: what ``create_entry_point`` / ``update_entry_point`` receive."""

    node_id: int
    kind: str
    label: str
    host: str
    port: int
    tls_domain: str
    mirror_source_ip: str | None
    backend_host: str | None
    backend_port: int | None
    sort_order: int | None  # None: append (create) / keep (edit)
    in_links: bool
    probe_enabled: bool
    ru_blocked: bool


@dataclass(frozen=True, slots=True)
class EntryView:
    """One table row; no field a template could misuse."""

    id: int
    label: str
    kind: str
    kind_text: str
    host: str
    port: int
    tls_domain: str
    mirror_source_ip: str | None
    backend_host: str | None
    backend_port: int | None
    effective_backend: tuple[str, int] | None
    in_links: bool
    probe_enabled: bool
    ru_blocked: bool
    retired_text: str | None
    can_up: bool
    can_down: bool


@dataclass(frozen=True, slots=True)
class UserOrderItem:
    """One line of the «Порядок ссылок у пользователей» block."""

    id: int
    position: int
    label: str
    node_name: str
    host: str
    port: int
    ru_blocked: bool
    can_up: bool
    can_down: bool


@dataclass(frozen=True, slots=True)
class NodeGroup:
    """The entry points of one server."""

    node_id: int
    node_name: str
    node_status: str
    entries: list[EntryView]
    live_count: int


@dataclass(frozen=True, slots=True)
class LinkSample:
    position: int
    label: str
    host: str
    port: int
    url: str
    ru_blocked: bool = False


# --- small helpers --------------------------------------------------------------------------------


def _clock(request: Request) -> Clock:
    clock: Clock = request.app.state.clock
    return clock


def _not_found() -> WebError:
    return WebError(404, "Точка входа не найдена.")


def _retired_error() -> WebError:
    return WebError(409, "Точка входа выведена из работы и больше не редактируется.")


def _entry_id(entry_id: str) -> int:
    """The ``{entry_id}`` path segment; anything that is not a plausible id is a plain 404."""
    if not _ID_RE.fullmatch(entry_id):
        raise _not_found()
    return int(entry_id)


EntryId = Annotated[int, Depends(_entry_id)]


def _record(errors: FormErrors, exc: DomainError, known: Collection[str]) -> None:
    """File a domain error under its form field (or the general list)."""
    if exc.field is not None and exc.field in known:
        errors.add(exc.field, exc.message)
    else:
        errors.general.append(exc.message)


def _node_options(nodes: Sequence[NodeRow], selected: str) -> list[tuple[int | str, str]]:
    """The server select; without a choice yet a placeholder keeps the browser from picking one."""
    options: list[tuple[int | str, str]] = [
        (
            node.id,
            f"{node.name} · {node.public_ipv4}"
            + (" (удалён)" if node.status == NodeStatus.REMOVED else ""),
        )
        for node in nodes
    ]
    if not selected:
        options.insert(0, ("", "— выберите сервер —"))
    return options


async def _selectable_nodes(session: AsyncSession, current_node_id: int | None) -> list[NodeRow]:
    """The servers an entry point may be put on: the live ones, plus the one it is on already
    (it may have been removed meanwhile; without it the select would silently pick another)."""
    return [
        node
        for node in await nodes_domain.list_nodes(session, include_removed=True)
        if node.status != NodeStatus.REMOVED or node.id == current_node_id
    ]


def _values_from_entry(entry: EntryPoint) -> dict[str, str]:
    return {
        "node_id": str(entry.node_id),
        "kind": entry.kind,
        "label": entry.label,
        "host": entry.host,
        "port": str(entry.port),
        "tls_domain": entry.tls_domain,
        "mirror_source_ip": entry.mirror_source_ip or "",
        "backend_host": entry.backend_host or "",
        "backend_port": "" if entry.backend_port is None else str(entry.backend_port),
        "sort_order": str(entry.sort_order),
        "in_links": "1" if entry.in_links else "",
        "probe_enabled": "1" if entry.probe_enabled else "",
        "ru_blocked": "1" if entry.ru_blocked else "",
    }


def _values_from_form(form: Mapping[str, str]) -> dict[str, str]:
    values = {name: form.get(name, "") for name in FORM_FIELDS}
    for flag in ("in_links", "probe_enabled", "ru_blocked"):
        values[flag] = "1" if field_bool(form, flag) else ""
    return values


def _parse_form(
    form: Mapping[str, str],
    errors: FormErrors,
    nodes: Mapping[int, NodeRow],
) -> EntryInput | None:
    """Turn the posted strings into typed values; messages go to ``errors`` (Russian)."""
    node_id = field_int(form, "node_id", errors, label="Сервер", minimum=1)
    if node_id is not None and node_id not in nodes and "node_id" not in errors.fields:
        errors.add("node_id", "Выберите сервер из списка.")
    kind = form.get("kind", "").strip()
    if kind not in {value for value, _ in KIND_OPTIONS}:
        errors.add("kind", "Выберите тип точки входа.")
    label = field_str(form, "label", errors, label="Название", max_len=LABEL_MAX)
    host = field_str(form, "host", errors, label="Адрес", max_len=HOST_MAX)
    port = field_int(form, "port", errors, label="Порт", minimum=1, maximum=65535)
    tls_domain = field_str(
        form, "tls_domain", errors, label="TLS-домен", required=False, max_len=HOST_MAX
    )
    if not tls_domain and node_id is not None and node_id in nodes:
        tls_domain = nodes[node_id].tls_domain
    elif not tls_domain and "tls_domain" not in errors.fields:
        errors.add("tls_domain", "Укажите TLS-домен или выберите сервер: возьмётся его домен.")
    mirror_ip = field_str(
        form, "mirror_source_ip", errors, label="IP зеркала", required=False, max_len=64
    )
    backend_host = field_str(
        form, "backend_host", errors, label="Адрес узла для зеркала", required=False, max_len=64
    )
    backend_port = field_int(
        form,
        "backend_port",
        errors,
        label="Порт узла для зеркала",
        required=False,
        minimum=1,
        maximum=65535,
    )
    sort_order = field_int(
        form,
        "sort_order",
        errors,
        label="Порядок",
        required=False,
        minimum=SORT_MIN,
        maximum=SORT_MAX,
    )
    if errors or node_id is None or port is None:
        return None
    return EntryInput(
        node_id=node_id,
        kind=kind,
        label=label,
        host=host,
        port=port,
        tls_domain=tls_domain,
        mirror_source_ip=mirror_ip or None,
        backend_host=backend_host or None,
        backend_port=backend_port,
        sort_order=sort_order,
        in_links=field_bool(form, "in_links"),
        probe_enabled=field_bool(form, "probe_enabled"),
        ru_blocked=field_bool(form, "ru_blocked"),
    )


def _entry_view(row: EntryPointRow, *, can_up: bool, can_down: bool) -> EntryView:
    return EntryView(
        id=row.id,
        label=row.label,
        kind=row.kind,
        kind_text=KIND_LABELS.get(row.kind, row.kind),
        host=row.host,
        port=row.port,
        tls_domain=row.tls_domain,
        mirror_source_ip=row.mirror_source_ip,
        backend_host=row.backend_host,
        backend_port=row.backend_port,
        effective_backend=row.effective_backend,
        in_links=row.in_links,
        probe_enabled=row.probe_enabled,
        ru_blocked=row.ru_blocked,
        retired_text=None if row.retired_at is None else ru.format_dt_msk(row.retired_at),
        can_up=can_up,
        can_down=can_down,
    )


def build_groups(
    nodes: Sequence[NodeRow], entries: Sequence[EntryPointRow], *, show_retired: bool
) -> list[NodeGroup]:
    """Group ``entries`` (global order) by server; the live ones first, then the retired ones.

    Servers without entries are listed (so the admin can add one), except removed servers that
    have nothing to show.
    """
    by_node: dict[int, list[EntryPointRow]] = {}
    for row in entries:
        by_node.setdefault(row.node_id, []).append(row)
    groups: list[NodeGroup] = []
    for node in sorted(nodes, key=lambda n: (n.name.casefold(), n.id)):
        rows = by_node.get(node.id, [])
        live = [r for r in rows if r.retired_at is None]
        retired = (
            sorted(
                (r for r in rows if r.retired_at is not None),
                key=lambda r: (-(r.retired_at or 0), r.id),
            )
            if show_retired
            else []
        )
        if node.status == NodeStatus.REMOVED and not live and not retired:
            continue
        views = [
            _entry_view(r, can_up=index > 0, can_down=index < len(live) - 1)
            for index, r in enumerate(live)
        ]
        views += [_entry_view(r, can_up=False, can_down=False) for r in retired]
        groups.append(
            NodeGroup(
                node_id=node.id,
                node_name=node.name,
                node_status=node.status,
                entries=views,
                live_count=len(live),
            )
        )
    return groups


def build_user_order(
    entries: Sequence[EntryPointRow], shown_ids: Sequence[int]
) -> list[UserOrderItem]:
    """The entries of ``shown_ids`` (already in the user-facing order) as the order block's lines.

    An arrow is enabled only towards a neighbour with the same mark (see the module docstring).
    """
    by_id = {row.id: row for row in entries}
    rows = [by_id[i] for i in shown_ids if i in by_id]
    items: list[UserOrderItem] = []
    for index, row in enumerate(rows):
        before = rows[index - 1] if index > 0 else None
        after = rows[index + 1] if index + 1 < len(rows) else None
        items.append(
            UserOrderItem(
                id=row.id,
                position=index + 1,
                label=row.label,
                node_name=row.node_name,
                host=row.host,
                port=row.port,
                ru_blocked=row.ru_blocked,
                can_up=before is not None and before.ru_blocked == row.ru_blocked,
                can_down=after is not None and after.ru_blocked == row.ru_blocked,
            )
        )
    return items


def _link_samples(links: Sequence[Link]) -> list[LinkSample]:
    return [
        LinkSample(
            position=i,
            label=link.label,
            host=link.host,
            port=link.port,
            url=link.url,
            ru_blocked=link.ru_blocked,
        )
        for i, link in enumerate(links, start=1)
    ]


def _parse_node_param(raw: str, nodes: Mapping[int, NodeRow]) -> int | None:
    """``?node=`` of the create form: a plausible id of a listed server, else ``None``."""
    if not _ID_RE.fullmatch(raw):
        return None
    value = int(raw)
    return value if value in nodes else None


def _to_list(anchor: int | None = None, *, retired: bool = False) -> RedirectResponse:
    target = "/entry-points" + ("?retired=1" if retired else "")
    if anchor is not None:
        target += f"#ep-{anchor}"
    return RedirectResponse(target, status_code=303)


# --- pages ----------------------------------------------------------------------------------------


async def _list_page(request: Request, session: AsyncSession) -> Response:
    show_retired = request.query_params.get("retired") == "1"
    nodes = await nodes_domain.list_nodes(session, include_removed=True)
    entries = await ep_domain.list_entry_points(session, include_retired=True)
    retired_count = sum(1 for row in entries if row.retired_at is not None)
    shown_ids = [e.id for e in await ep_domain.list_link_entry_points(session)]
    samples: list[LinkSample] = []
    preview_error = False
    try:
        samples = _link_samples(await ep_domain.preview_links(session))
    except ValueError:  # a structurally broken row; the message could name a host, never a secret
        logger.exception("cannot build the link preview")
        preview_error = True
    return render(
        request,
        "entry_points/list.html",
        {
            "groups": build_groups(nodes, entries, show_retired=show_retired),
            "user_order": build_user_order(entries, shown_ids),
            "show_retired": show_retired,
            "retired_count": retired_count,
            "no_nodes": not any(n.status != NodeStatus.REMOVED for n in nodes),
            "samples": samples,
            "preview_error": preview_error,
            "sample_secret": SAMPLE_SECRET,
        },
    )


def _form_page(
    request: Request,
    *,
    mode: str,
    form: FormView,
    nodes: Sequence[NodeRow],
    entry: EntryPoint | None = None,
    retire_error: str | None = None,
    last_in_links: bool = False,
    status_code: int = 200,
) -> Response:
    return render(
        request,
        "entry_points/form.html",
        {
            "mode": mode,
            "form": form,
            "entry": entry,
            "node_options": _node_options(nodes, form.values.get("node_id", "")),
            "no_nodes": not nodes,
            "kind_options": KIND_OPTIONS,
            "retire_error": retire_error,
            "last_in_links": last_in_links,
        },
        status_code=status_code,
    )


async def _live_entry(session: AsyncSession, entry_id: int) -> EntryPoint:
    """The entry point; 404 when unknown, 409 when retired."""
    try:
        entry = await ep_domain.get_entry_point(session, entry_id)
    except NotFound as exc:
        raise _not_found() from exc
    if entry.retired_at is not None:
        raise _retired_error()
    return entry


async def _edit_page(
    request: Request,
    session: AsyncSession,
    entry_id: int,
    form: FormView | None = None,
    *,
    retire_error: str | None = None,
    status_code: int = 200,
) -> Response:
    entry = await _live_entry(session, entry_id)
    nodes = await _selectable_nodes(session, entry.node_id)
    in_links_count = sum(1 for r in await ep_domain.list_link_entry_points(session))
    return _form_page(
        request,
        mode="edit",
        form=form or FormView(values=_values_from_entry(entry)),
        nodes=nodes,
        entry=entry,
        retire_error=retire_error,
        last_in_links=bool(entry.in_links) and in_links_count <= 1,
        status_code=status_code,
    )


@router.get("/entry-points")
async def entry_points_list(request: Request, admin: CurrentAdmin, db: DbSession) -> Response:
    return await _list_page(request, db)


@router.get("/entry-points/new")
async def entry_new(request: Request, admin: CurrentAdmin, db: DbSession) -> Response:
    nodes = await nodes_domain.list_nodes(db)
    by_id = {node.id: node for node in nodes}
    preselected = _parse_node_param(request.query_params.get("node", ""), by_id)
    if preselected is None and len(nodes) == 1:
        preselected = nodes[0].id
    values = {
        "node_id": "" if preselected is None else str(preselected),
        "kind": EntryKind.DIRECT.value,
        "label": "",
        "host": "",
        "port": "443",
        "tls_domain": "",
        "mirror_source_ip": "",
        "backend_host": "",
        "backend_port": "",
        "sort_order": "",
        "in_links": "1",
        "probe_enabled": "1",
        "ru_blocked": "",
    }
    return _form_page(request, mode="new", form=FormView(values=values), nodes=nodes)


@router.post("/entry-points")
async def entry_create(
    request: Request,
    admin: CurrentAdmin,
    sm: Sessionmaker,
    settings: Annotated[Settings, Depends(get_settings)],
) -> Response:
    form = await read_form(request)
    errors = FormErrors()
    async with read_session(sm) as session:
        nodes = await nodes_domain.list_nodes(session)
    data = _parse_form(form, errors, {node.id: node for node in nodes})
    created: tuple[int, str] | None = None
    if data is not None and not errors:
        try:
            async with write_tx(sm) as session:
                entry = await ep_domain.create_entry_point(
                    session,
                    actor=admin.actor,
                    node_id=data.node_id,
                    kind=data.kind,
                    label=data.label,
                    host=data.host,
                    tls_domain=data.tls_domain,
                    port=data.port,
                    mirror_source_ip=data.mirror_source_ip,
                    backend_host=data.backend_host,
                    backend_port=data.backend_port,
                    sort_order=data.sort_order,
                    in_links=data.in_links,
                    probe_enabled=data.probe_enabled,
                    ru_blocked=data.ru_blocked,
                    settings=settings,
                    clock=_clock(request),
                )
                created = (entry.id, entry.label)
        except DomainError as exc:
            _record(errors, exc, FORM_FIELDS)
    if created is None:
        view = FormView(
            values=_values_from_form(form),
            errors=dict(errors.fields),
            general=list(errors.general),
        )
        return _form_page(request, mode="new", form=view, nodes=nodes, status_code=422)
    flash(request, f"Точка входа «{created[1]}» добавлена.")
    return _to_list(created[0])


# ``/entry-points/reorder`` is registered *before* ``/entry-points/{entry_id}``: both are POST and
# the parameterised path would otherwise swallow "reorder" (and answer 404).
@router.post("/entry-points/reorder")
async def entry_reorder(request: Request, admin: CurrentAdmin, sm: Sessionmaker) -> Response:
    form = await read_form(request)
    direction = form.get("direction", "")
    if direction not in DIRECTIONS:
        raise WebError(400, "Неизвестное направление перемещения.")
    scope = form.get("scope", "server")
    if scope not in SCOPES:
        raise WebError(400, "Неизвестная область перемещения.")
    raw_id = form.get("id", "")
    if not _ID_RE.fullmatch(raw_id):
        raise _not_found()
    entry_id = int(raw_id)
    keep_retired = form.get("retired", "") == "1"
    moved = False
    try:
        async with write_tx(sm) as session:
            moved = await ep_domain.move_entry_point(
                session,
                entry_id,
                direction="up" if direction == "up" else "down",
                actor=admin.actor,
                scope="global" if scope == "global" else "server",
                clock=_clock(request),
            )
    except NotFound as exc:
        raise _not_found() from exc
    except Conflict as exc:  # retired in another tab a moment ago
        raise _retired_error() from exc
    except DomainError as exc:  # the live set changed under us; nothing was written
        flash(request, exc.message, "danger")
        return _to_list(entry_id, retired=keep_retired)
    if not moved:
        edge = "первая" if direction == "up" else "последняя"
        where = "в списке пользователей" if scope == "global" else "на своём сервере"
        flash(request, f"Эта точка входа уже {edge} {where}.", "info")
    return _to_list(entry_id, retired=keep_retired)


@router.get("/entry-points/{entry_id}/edit")
async def entry_edit(
    request: Request, entry_id: EntryId, admin: CurrentAdmin, db: DbSession
) -> Response:
    return await _edit_page(request, db, entry_id)


@router.post("/entry-points/{entry_id}")
async def entry_update(
    request: Request,
    entry_id: EntryId,
    admin: CurrentAdmin,
    sm: Sessionmaker,
    settings: Annotated[Settings, Depends(get_settings)],
) -> Response:
    async with read_session(sm) as session:
        current = await _live_entry(session, entry_id)
        current_node_id = current.node_id
        nodes = await _selectable_nodes(session, current_node_id)
    form = await read_form(request)
    errors = FormErrors()
    data = _parse_form(form, errors, {node.id: node for node in nodes})
    saved: str | None = None
    if data is not None and not errors:
        fields: dict[str, Any] = {
            "kind": data.kind,
            "label": data.label,
            "host": data.host,
            "port": data.port,
            "tls_domain": data.tls_domain,
            "mirror_source_ip": data.mirror_source_ip,
            "backend_host": data.backend_host,
            "backend_port": data.backend_port,
            "in_links": data.in_links,
            "probe_enabled": data.probe_enabled,
            "ru_blocked": data.ru_blocked,
        }
        if data.node_id != current_node_id:  # an unchanged server may be one that was removed
            fields["node_id"] = data.node_id
        if data.sort_order is not None:
            fields["sort_order"] = data.sort_order
        try:
            async with write_tx(sm) as session:
                entry = await ep_domain.update_entry_point(
                    session,
                    entry_id,
                    actor=admin.actor,
                    settings=settings,
                    clock=_clock(request),
                    **fields,
                )
                saved = entry.label
        except NotFound as exc:
            raise _not_found() from exc
        except Conflict as exc:
            if exc.field is None:  # retired meanwhile
                raise _retired_error() from exc
            _record(errors, exc, FORM_FIELDS)
        except DomainError as exc:
            _record(errors, exc, FORM_FIELDS)
    if saved is None:
        view = FormView(
            values=_values_from_form(form),
            errors=dict(errors.fields),
            general=list(errors.general),
        )
        async with read_session(sm) as session:
            return await _edit_page(request, session, entry_id, view, status_code=422)
    flash(request, f"Точка входа «{saved}» сохранена.")
    return _to_list(entry_id)


@router.post("/entry-points/{entry_id}/retire")
async def entry_retire(
    request: Request, entry_id: EntryId, admin: CurrentAdmin, sm: Sessionmaker
) -> Response:
    form = await read_form(request)
    async with read_session(sm) as session:
        await _live_entry(session, entry_id)
    if not field_bool(form, "confirm"):
        async with read_session(sm) as session:
            return await _edit_page(
                request,
                session,
                entry_id,
                retire_error="Отметьте подтверждение, чтобы вывести точку входа из работы.",
                status_code=422,
            )
    try:
        async with write_tx(sm) as session:
            entry = await ep_domain.retire_entry_point(
                session, entry_id, actor=admin.actor, clock=_clock(request)
            )
            label = entry.label
    except NotFound as exc:
        raise _not_found() from exc
    except Conflict as exc:  # retired in another tab a moment ago
        flash(request, exc.message, "warning")
        return _to_list()
    flash(request, f"Точка входа «{label}» выведена из работы.")
    return _to_list()
