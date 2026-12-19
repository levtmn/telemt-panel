"""The Servers screens ("Серверы", the node registry; design 3, 4.3, 10.4, 11.7).

Routes (behind the global login/CSRF guard; every mutation is POST + Post/Redirect/Get):

=====================================  =========================================================
``GET  /servers``                      the table: status, mode, addresses, ports, entry points
``GET  /servers/new``                  registration form
``POST /servers``                      register a server (redirects to its card)
``GET  /servers/{id}``                 the card: facts, observation, health, 14-day availability,
                                       observe summary, API key state, entry points
``GET  /servers/{id}/edit``            edit form (registry fields, never the API key)
``POST /servers/{id}``                 save the edit form
``POST /servers/{id}/api-auth``        set or replace the node's API credential (write-only)
``POST /servers/{id}/observe/start``   start observing a node (``new`` -> ``active``)
``POST /servers/{id}/observe/pause``   stop polling and alerting (``active``/``error`` ->
                                       ``paused``)
``POST /servers/{id}/observe/resume``  resume polling (``paused`` -> ``active``)
=====================================  =========================================================

There is no SSH and no synchronisation here, so there are deliberately **no** delete, install or
"check" buttons (milestone M6 adds them); nothing here renders a dead control. The "Наблюдение"
section of the card has the three observation buttons (start, pause, resume polling); they only move
the node in and out of the worker's polling (``domain.node_lifecycle``) and never touch the node.

Decisions where the design is silent (the safer option was taken):

* **The API credential is write-only.** The create form takes it as ``type=password`` with
  ``autocomplete=off``; the card shows only "задан" / "не задан"; no page, flash, error, audit row
  or log line ever contains the value, and a failed save never echoes it back (the field is not
  part of the values handed to the form). It is stripped of surrounding whitespace first (a pasted
  newline is not part of a header), then validated by the domain (printable ASCII, 8..512
  characters, no quotes or backslashes). Replacing a credential keeps the previous one for the
  worker (domain rule); the page says so in one line.
* **The master key.** Sealing the credential needs it. ``servers.py`` takes a ``SecretBox`` from
  ``app.state.secret_box`` when one is set (tests, a future web-core hook) and otherwise loads the
  key once with ``mtpanel.crypto.load_master_key``. If that fails, only the credential cannot be
  saved: the field shows a message and the rest of the form still works.
* **Removed servers are read-only.** Their card opens (history) but offers no edit or credential
  form, and a crafted GET/POST on one is a ``409``.
* **Everything but the credential is shown.** The health section (milestone M2) comes from the
  database only: the poller's columns of ``nodes``, the last 14 days of ``node_daily`` and the
  worker's observe summary. Data that does not exist yet is an honest dash or an explicit "нет
  данных" block, never a number, and every number carries its age. The availability of a day is
  rounded *down*, so a day with a failed poll never reads 100 %; a day without a row is shown as
  such (a gap), days before the first row are not listed.
* **Observe mode** is explained in one line on the list and the card; every page carries the
  banner that edits stay in the panel.
* **Unknown or malformed ids are a plain 404.**
"""

from __future__ import annotations

import logging
import re
from collections import Counter
from collections.abc import Callable, Collection, Mapping
from dataclasses import dataclass, field
from datetime import date
from typing import Annotated, Final

from fastapi import APIRouter, Depends, Request
from fastapi.responses import RedirectResponse, Response
from sqlalchemy.ext.asyncio import AsyncSession

from mtpanel.config import Settings
from mtpanel.crypto import CryptoError, SecretBox, load_master_key
from mtpanel.db.engine import read_session, write_tx
from mtpanel.db.enums import NodeLayout, NodeStatus
from mtpanel.domain import entry_points as ep_domain
from mtpanel.domain import node_lifecycle, ops_query
from mtpanel.domain import nodes as nodes_domain
from mtpanel.domain.errors import DomainError, NotFound
from mtpanel.domain.nodes import NodeRow
from mtpanel.i18n import ru
from mtpanel.timeutil import Clock
from mtpanel.web.deps import CurrentAdmin, DbSession, Sessionmaker, flash, get_settings, render
from mtpanel.web.errors import WebError
from mtpanel.web.forms import FormErrors, field_int, field_str, read_form
from mtpanel.web.nav import NavItem
from mtpanel.web.observe_banner import load_observe_banner
from mtpanel.web.routes.backups import number_ru
from mtpanel.web.routes.observe import build_node_report
from mtpanel.web.routes.overview import build_node_health

__all__ = ["NAV", "router"]

logger = logging.getLogger("mtpanel.web.servers")

router = APIRouter(dependencies=[Depends(load_observe_banner)])
NAV = [NavItem("Серверы", "/servers", order=60)]

_ID_RE: Final = re.compile(r"[0-9]{1,18}")

NAME_MAX: Final = 32
ADDRESS_MAX: Final = 45
HOST_MAX: Final = 253
NOTES_MAX: Final = 2000

LAYOUT_OPTIONS: Final = (
    (NodeLayout.MANAGED.value, "Новая установка: telemt поставит панель"),
    (NodeLayout.LEGACY.value, "Уже работает: telemt установлен не панелью"),
)

#: Registry fields of the create/edit form (the HTML ``name`` attributes). ``api_auth`` is
#: deliberately absent: it is never part of what a page renders back.
EDIT_FIELDS: Final = (
    "name",
    "public_ipv4",
    "public_ipv6",
    "awg_ip",
    "panel_ip",
    "tls_domain",
    "listen_port",
    "mirror_listen_port",
    "api_port",
    "ssh_port",
    "ssh_user",
    "notes",
)
CREATE_FIELDS: Final = (*EDIT_FIELDS, "layout")
#: Every field name a domain error may be filed under (``api_auth`` shows its own message).
KNOWN_FIELDS: Final = (*CREATE_FIELDS, "api_auth")

_PORT_FIELDS: Final = (
    ("listen_port", "Порт прокси"),
    ("mirror_listen_port", "Порт зеркала"),
    ("api_port", "Порт API"),
    ("ssh_port", "Порт SSH"),
)


# --- view models ----------------------------------------------------------------------------------


@dataclass(slots=True)
class FormView:
    """What the form needs to render: field values, per-field errors, form-level errors."""

    values: dict[str, str] = field(default_factory=dict)
    errors: dict[str, str] = field(default_factory=dict)
    general: list[str] = field(default_factory=list)


@dataclass(frozen=True, slots=True)
class NodeInput:
    """A validated form: the strings the domain validates itself, ports already typed."""

    name: str
    public_ipv4: str
    public_ipv6: str | None
    awg_ip: str
    panel_ip: str | None
    tls_domain: str
    listen_port: int
    mirror_listen_port: int
    api_port: int
    ssh_port: int
    ssh_user: str
    notes: str | None
    layout: str


@dataclass(frozen=True, slots=True)
class ServerItem:
    """One row of the list."""

    node: NodeRow
    entry_count: int
    last_poll_at: int | None


@dataclass(frozen=True, slots=True)
class DayRow:
    """One day of the availability table."""

    label: str
    today: bool
    has_data: bool
    availability: str
    avail_width: float
    avail_tone: str
    polls: str
    restarts: int
    max_users: str
    max_ips: str
    max_connections: str
    traffic: str
    traffic_width: float


@dataclass(frozen=True, slots=True)
class Availability:
    """The 14-day table and its totals (``rows`` is empty when no day has data)."""

    days: int
    rows: tuple[DayRow, ...]
    total: str
    total_tone: str
    polls_ok: str
    polls_failed: str
    restarts: int
    traffic: str


WEEKDAYS: Final = ("пн", "вт", "ср", "чт", "пт", "сб", "вс")
#: Availability tone thresholds in tenths of a percent (99,5 % is about 7 minutes down a day).
AVAIL_OK_TENTHS: Final = 995
AVAIL_WARN_TENTHS: Final = 950


def _avail_tone(tenths: int | None) -> str:
    if tenths is None:
        return "neutral"
    if tenths >= AVAIL_OK_TENTHS:
        return "ok"
    return "warning" if tenths >= AVAIL_WARN_TENTHS else "danger"


def _count_or_dash(value: int | None) -> str:
    return "—" if value is None else number_ru(value)


def build_availability(
    days: list[str], rows: Mapping[str, ops_query.NodeDayRow], bytes_fmt: Callable[[int], str]
) -> Availability:
    """The table rows for ``days`` (newest first) from the ``node_daily`` rows found."""
    present = [day for day in days if day in rows]
    if not present:
        return Availability(len(days), (), "—", "neutral", "0", "0", 0, "—")
    oldest = min(present)  # days before the first row are not part of this node's history
    shown = [day for day in days if day >= oldest]
    peak = max(rows[day].bytes for day in present)
    out: list[DayRow] = []
    ok_sum = failed_sum = restarts = traffic = 0
    for day in shown:
        stamp = date.fromisoformat(day)
        label = f"{stamp:%d.%m} {WEEKDAYS[stamp.weekday()]}"
        row = rows.get(day)
        if row is None:
            gap = DayRow(
                label=label,
                today=day == days[0],
                has_data=False,
                availability="нет данных",
                avail_width=0.0,
                avail_tone="neutral",
                polls="—",
                restarts=0,
                max_users="—",
                max_ips="—",
                max_connections="—",
                traffic="—",
                traffic_width=0.0,
            )
            out.append(gap)
            continue
        tenths = ops_query.availability_tenths(row.polls_ok, row.polls_failed)
        ok_sum += row.polls_ok
        failed_sum += row.polls_failed
        restarts += row.restarts
        traffic += row.bytes
        out.append(
            DayRow(
                label=label,
                today=day == days[0],
                has_data=True,
                availability=ops_query.format_percent_tenths(tenths),
                avail_width=0.0 if tenths is None else tenths / 10,
                avail_tone=_avail_tone(tenths),
                polls=f"{number_ru(row.polls_ok)} / {number_ru(row.polls_failed)}",
                restarts=row.restarts,
                max_users=_count_or_dash(row.max_users_online),
                max_ips=_count_or_dash(row.max_ips_online),
                max_connections=_count_or_dash(row.max_connections),
                traffic=bytes_fmt(row.bytes),
                traffic_width=round(row.bytes * 100 / peak, 1) if peak else 0.0,
            )
        )
    total = ops_query.availability_tenths(ok_sum, failed_sum)
    return Availability(
        days=len(days),
        rows=tuple(out),
        total=ops_query.format_percent_tenths(total),
        total_tone=_avail_tone(total),
        polls_ok=number_ru(ok_sum),
        polls_failed=number_ru(failed_sum),
        restarts=restarts,
        traffic=bytes_fmt(traffic),
    )


# --- small helpers --------------------------------------------------------------------------------


def _clock(request: Request) -> Clock:
    clock: Clock = request.app.state.clock
    return clock


def _not_found() -> WebError:
    return WebError(404, "Сервер не найден.")


def _removed_error() -> WebError:
    return WebError(409, "Сервер удалён из реестра и больше не редактируется.")


def _node_id(node_id: str) -> int:
    """The ``{node_id}`` path segment; anything that is not a plausible id is a plain 404."""
    if not _ID_RE.fullmatch(node_id):
        raise _not_found()
    return int(node_id)


NodeId = Annotated[int, Depends(_node_id)]


def _record(errors: FormErrors, exc: DomainError, known: Collection[str]) -> None:
    """File a domain error under its form field (or the general list)."""
    if exc.field is not None and exc.field in known:
        errors.add(exc.field, exc.message)
    else:
        errors.general.append(exc.message)


def _secret_box(request: Request) -> SecretBox:
    """The box that seals node credentials (see the module docstring); may raise CryptoError."""
    box = getattr(request.app.state, "secret_box", None)
    if isinstance(box, SecretBox):
        return box
    box = SecretBox(load_master_key())
    request.app.state.secret_box = box
    return box


def _key_unavailable(exc: CryptoError) -> str:
    logger.error("master key unavailable: %s", exc)  # CryptoError text never holds key material
    return "Мастер-ключ панели недоступен: ключ API сейчас сохранить нельзя. Проверьте установку."


def _last_poll(node: NodeRow) -> int | None:
    """The later of the two last successful polls; ``None`` when the node was never polled."""
    return max(
        (t for t in (node.last_fast_poll_ok_at, node.last_full_poll_ok_at) if t), default=None
    )


def _allowed_subnets_text(settings: Settings) -> str:
    return ", ".join(str(net) for net in settings.net.allowed_subnets)


def _values_from_node(node: NodeRow) -> dict[str, str]:
    return {
        "name": node.name,
        "public_ipv4": node.public_ipv4,
        "public_ipv6": node.public_ipv6 or "",
        "awg_ip": node.awg_ip,
        "panel_ip": node.panel_ip or "",
        "tls_domain": node.tls_domain,
        "listen_port": str(node.listen_port),
        "mirror_listen_port": str(node.mirror_listen_port),
        "api_port": str(node.api_port),
        "ssh_port": str(node.ssh_port),
        "ssh_user": node.ssh_user,
        "notes": node.notes or "",
        "layout": node.layout,
    }


def _values_from_form(form: Mapping[str, str], *, creating: bool) -> dict[str, str]:
    names = CREATE_FIELDS if creating else EDIT_FIELDS
    return {name: form.get(name, "") for name in names}


def _unix_newlines(text: str) -> str:
    """CRLF and CR line breaks become LF (a browser submits a textarea with CRLF breaks)."""
    return text.replace("\r\n", "\n").replace("\r", "\n")


def _parse_form(form: Mapping[str, str], errors: FormErrors, *, creating: bool) -> NodeInput | None:
    """Turn the posted strings into typed values; messages go to ``errors`` (Russian)."""
    # Stored with ``\n``, so that saving an unedited form does not "change" the notes (and write
    # an audit row) just because the browser turned every line break into CRLF.
    form = {**form, "notes": _unix_newlines(form.get("notes", ""))}
    name = field_str(form, "name", errors, label="Имя", max_len=NAME_MAX)
    ipv4 = field_str(form, "public_ipv4", errors, label="Публичный IPv4", max_len=ADDRESS_MAX)
    ipv6 = field_str(
        form, "public_ipv6", errors, label="Публичный IPv6", required=False, max_len=ADDRESS_MAX
    )
    awg_ip = field_str(form, "awg_ip", errors, label="Адрес AWG", max_len=ADDRESS_MAX)
    panel_ip = field_str(
        form,
        "panel_ip",
        errors,
        label="Адрес панели в туннеле узла",
        required=False,
        max_len=ADDRESS_MAX,
    )
    tls_domain = field_str(form, "tls_domain", errors, label="TLS-домен", max_len=HOST_MAX)
    ports: dict[str, int] = {}
    for port_field, label in _PORT_FIELDS:
        value = field_int(form, port_field, errors, label=label, minimum=1, maximum=65535)
        if value is not None:
            ports[port_field] = value
    ssh_user = field_str(form, "ssh_user", errors, label="Пользователь SSH", max_len=32)
    notes = field_str(form, "notes", errors, label="Заметки", required=False, max_len=NOTES_MAX)
    layout = form.get("layout", NodeLayout.MANAGED.value).strip() if creating else ""
    if creating and layout not in {value for value, _ in LAYOUT_OPTIONS}:
        errors.add("layout", "Выберите вариант установки.")
    if errors:
        return None
    return NodeInput(
        name=name,
        public_ipv4=ipv4,
        public_ipv6=ipv6 or None,
        awg_ip=awg_ip,
        panel_ip=panel_ip or None,
        tls_domain=tls_domain,
        listen_port=ports["listen_port"],
        mirror_listen_port=ports["mirror_listen_port"],
        api_port=ports["api_port"],
        ssh_port=ports["ssh_port"],
        ssh_user=ssh_user,
        notes=notes or None,
        layout=layout or NodeLayout.MANAGED.value,
    )


async def _get_node(session: AsyncSession, node_id: int) -> NodeRow:
    try:
        return await nodes_domain.get_node(session, node_id)
    except NotFound as exc:
        raise _not_found() from exc


async def _live_node(session: AsyncSession, node_id: int) -> NodeRow:
    """The node; 404 when unknown, 409 when removed from the registry."""
    node = await _get_node(session, node_id)
    if node.status == NodeStatus.REMOVED:
        raise _removed_error()
    return node


def _to_card(node_id: int) -> RedirectResponse:
    return RedirectResponse(f"/servers/{node_id}", status_code=303)


# --- pages ----------------------------------------------------------------------------------------


def _form_page(
    request: Request,
    *,
    mode: str,
    form: FormView,
    node: NodeRow | None = None,
    awg_subnet: str = "",
    status_code: int = 200,
) -> Response:
    return render(
        request,
        "servers/form.html",
        {
            "mode": mode,
            "form": form,
            "node": node,
            "layout_options": LAYOUT_OPTIONS,
            "awg_subnet": awg_subnet,
        },
        status_code=status_code,
    )


async def _card_page(
    request: Request,
    session: AsyncSession,
    node_id: int,
    *,
    auth_error: str | None = None,
    status_code: int = 200,
) -> Response:
    node = await _get_node(session, node_id)
    entries = await ep_domain.list_entry_points(session, node_id=node_id)
    now = _clock(request).now()
    health_row = await ops_query.get_node_health(session, node_id)
    snapshot = await ops_query.online_snapshot(session, now)
    worker = await ops_query.worker_status(session, now)
    days = ops_query.recent_msk_days(now, ops_query.AVAILABILITY_DAYS)
    daily = await ops_query.node_daily_rows(session, node_id, days)
    observe_entries = await ops_query.load_observe_entries(session, [node_id])
    health = build_node_health(health_row, snapshot, now) if health_row is not None else None
    report = (
        build_node_report(health_row, observe_entries.get(node_id), now)
        if health_row is not None
        else None
    )
    return render(
        request,
        "servers/detail.html",
        {
            "node": node,
            "entries": entries,
            "removed": node.status == NodeStatus.REMOVED,
            "last_poll_at": _last_poll(node),
            "auth_error": auth_error,
            "health": health,
            "worker_alive": worker.alive,
            "availability": build_availability(days, daily, ru.format_bytes_ru),
            "report": report,
            "lifecycle": node_lifecycle.describe_transitions(node.status),
        },
        status_code=status_code,
    )


@router.get("/servers")
async def servers_list(
    request: Request,
    admin: CurrentAdmin,
    db: DbSession,
    all: bool = False,
) -> Response:
    nodes = await nodes_domain.list_nodes(db, include_removed=all)
    counts = Counter(row.node_id for row in await ep_domain.list_entry_points(db))
    items = [
        ServerItem(
            node=node,
            entry_count=counts.get(node.id, 0),
            last_poll_at=_last_poll(node),
        )
        for node in nodes
    ]
    return render(request, "servers/list.html", {"items": items, "show_all": all})


# ``/servers/new`` is registered before ``/servers/{node_id}``: the parameterised path would
# otherwise take "new" for an id (and answer 404).
@router.get("/servers/new")
async def server_new(
    request: Request,
    admin: CurrentAdmin,
    settings: Annotated[Settings, Depends(get_settings)],
) -> Response:
    values = {
        "name": "",
        "public_ipv4": "",
        "public_ipv6": "",
        "awg_ip": "",
        "panel_ip": "",
        "tls_domain": "",
        "listen_port": "443",
        "mirror_listen_port": "8443",
        "api_port": "9091",
        "ssh_port": "22",
        "ssh_user": "mtpanel",
        "notes": "",
        "layout": NodeLayout.MANAGED.value,
    }
    return _form_page(
        request,
        mode="new",
        form=FormView(values=values),
        awg_subnet=_allowed_subnets_text(settings),
    )


@router.post("/servers")
async def server_create(
    request: Request,
    admin: CurrentAdmin,
    sm: Sessionmaker,
    settings: Annotated[Settings, Depends(get_settings)],
) -> Response:
    form = await read_form(request)
    errors = FormErrors()
    data = _parse_form(form, errors, creating=True)
    api_auth = form.get("api_auth", "").strip()
    box: SecretBox | None = None
    if api_auth:
        try:
            box = _secret_box(request)
        except CryptoError as exc:
            errors.add("api_auth", _key_unavailable(exc))
    created: NodeRow | None = None
    if data is not None and not errors:
        try:
            async with write_tx(sm) as session:
                created = await nodes_domain.create_node(
                    session,
                    actor=admin.actor,
                    name=data.name,
                    public_ipv4=data.public_ipv4,
                    awg_ip=data.awg_ip,
                    panel_ip=data.panel_ip,
                    tls_domain=data.tls_domain,
                    listen_port=data.listen_port,
                    mirror_listen_port=data.mirror_listen_port,
                    api_port=data.api_port,
                    ssh_port=data.ssh_port,
                    ssh_user=data.ssh_user,
                    public_ipv6=data.public_ipv6,
                    api_auth=api_auth or None,
                    settings=settings,
                    notes=data.notes,
                    layout=data.layout,
                    box=box,
                    clock=_clock(request),
                )
        except DomainError as exc:
            _record(errors, exc, KNOWN_FIELDS)
    if created is None:
        view = FormView(
            values=_values_from_form(form, creating=True),
            errors=dict(errors.fields),
            general=list(errors.general),
        )
        return _form_page(
            request,
            mode="new",
            form=view,
            awg_subnet=_allowed_subnets_text(settings),
            status_code=422,
        )
    flash(
        request,
        f"Сервер «{created.name}» добавлен. Он работает в режиме наблюдения: "
        "панель ничего не отправляет на ноду.",
    )
    return _to_card(created.id)


@router.get("/servers/{node_id}")
async def server_card(
    request: Request, node_id: NodeId, admin: CurrentAdmin, db: DbSession
) -> Response:
    return await _card_page(request, db, node_id)


@router.get("/servers/{node_id}/edit")
async def server_edit(
    request: Request,
    node_id: NodeId,
    admin: CurrentAdmin,
    db: DbSession,
    settings: Annotated[Settings, Depends(get_settings)],
) -> Response:
    node = await _live_node(db, node_id)
    return _form_page(
        request,
        mode="edit",
        form=FormView(values=_values_from_node(node)),
        node=node,
        awg_subnet=_allowed_subnets_text(settings),
    )


@router.post("/servers/{node_id}")
async def server_update(
    request: Request,
    node_id: NodeId,
    admin: CurrentAdmin,
    sm: Sessionmaker,
    settings: Annotated[Settings, Depends(get_settings)],
) -> Response:
    async with read_session(sm) as session:
        node = await _live_node(session, node_id)
    form = await read_form(request)
    errors = FormErrors()
    data = _parse_form(form, errors, creating=False)
    saved: NodeRow | None = None
    if data is not None and not errors:
        try:
            async with write_tx(sm) as session:
                saved = await nodes_domain.update_node(
                    session,
                    node_id,
                    actor=admin.actor,
                    settings=settings,
                    clock=_clock(request),
                    name=data.name,
                    public_ipv4=data.public_ipv4,
                    public_ipv6=data.public_ipv6,
                    awg_ip=data.awg_ip,
                    panel_ip=data.panel_ip,
                    tls_domain=data.tls_domain,
                    listen_port=data.listen_port,
                    mirror_listen_port=data.mirror_listen_port,
                    api_port=data.api_port,
                    ssh_port=data.ssh_port,
                    ssh_user=data.ssh_user,
                    notes=data.notes,
                )
        except NotFound as exc:
            raise _not_found() from exc
        except DomainError as exc:
            _record(errors, exc, KNOWN_FIELDS)
    if saved is None:
        view = FormView(
            values=_values_from_form(form, creating=False),
            errors=dict(errors.fields),
            general=list(errors.general),
        )
        return _form_page(
            request,
            mode="edit",
            form=view,
            node=node,
            awg_subnet=_allowed_subnets_text(settings),
            status_code=422,
        )
    flash(request, f"Сервер «{saved.name}» сохранён.")
    return _to_card(node_id)


@router.post("/servers/{node_id}/api-auth")
async def server_api_auth(
    request: Request, node_id: NodeId, admin: CurrentAdmin, sm: Sessionmaker
) -> Response:
    async with read_session(sm) as session:
        node = await _live_node(session, node_id)
    form = await read_form(request)
    value = form.get("api_auth", "").strip()
    errors = FormErrors()
    box: SecretBox | None = None
    if not value:
        errors.add("api_auth", "Введите ключ API.")
    else:
        try:
            box = _secret_box(request)
        except CryptoError as exc:
            errors.add("api_auth", _key_unavailable(exc))
    saved = False
    if box is not None and not errors:
        try:
            async with write_tx(sm) as session:
                await nodes_domain.set_api_auth(
                    session,
                    node_id,
                    value,
                    box=box,
                    actor=admin.actor,
                    clock=_clock(request),
                )
                saved = True
        except NotFound as exc:
            raise _not_found() from exc
        except DomainError as exc:
            errors.add("api_auth", exc.message)
    if not saved:
        async with read_session(sm) as session:
            return await _card_page(
                request,
                session,
                node_id,
                auth_error=errors.get("api_auth") or "Не удалось сохранить ключ API.",
                status_code=422,
            )
    flash(
        request,
        "Ключ API сервера «{}» {}.".format(node.name, "заменён" if node.has_api_auth else "задан"),
    )
    return _to_card(node_id)


# --- observation: start / pause / resume polling --------------------------------------------------

#: action -> (domain function, "done" flash, "already" flash, refusal prefix); ``{}`` is the name.
_OBSERVE_ACTIONS: Final = {
    node_lifecycle.LifecycleAction.START: (
        node_lifecycle.start_observing,
        "Наблюдение за сервером «{}» начато. Панель только читает данные с ноды "
        "и ничего на ней не меняет.",
        "Сервер «{}» уже наблюдается: ничего не изменилось.",
        "Не удалось начать наблюдение за сервером «{}»",
    ),
    node_lifecycle.LifecycleAction.PAUSE: (
        node_lifecycle.pause_observing,
        "Опрос сервера «{}» приостановлен: панель его не опрашивает и не шлёт по нему "
        "оповещений. Сам сервер продолжает работать.",
        "Опрос сервера «{}» уже приостановлен: ничего не изменилось.",
        "Не удалось приостановить опрос сервера «{}»",
    ),
    node_lifecycle.LifecycleAction.RESUME: (
        node_lifecycle.resume_observing,
        "Опрос сервера «{}» возобновлён.",
        "Опрос сервера «{}» не был приостановлен: ничего не изменилось.",
        "Не удалось возобновить опрос сервера «{}»",
    ),
}


def _lower_first(text: str) -> str:
    return text[:1].lower() + text[1:]


async def _observe(
    request: Request,
    node_id: int,
    admin: CurrentAdmin,
    sm: Sessionmaker,
    action: node_lifecycle.LifecycleAction,
) -> Response:
    """Run one lifecycle action; Post/Redirect/Get, a friendly 409 card for a refusal."""
    run, done, already, failed = _OBSERVE_ACTIONS[action]
    async with read_session(sm) as session:
        node = await _get_node(session, node_id)  # 404 for an unknown id
    refusal: str | None = None
    result: node_lifecycle.LifecycleResult | None = None
    try:
        async with write_tx(sm) as session:
            result = await run(session, node_id, actor=admin.actor, clock=_clock(request))
    except NotFound as exc:
        raise _not_found() from exc
    except DomainError as exc:
        refusal = exc.message
    if result is None:
        flash(request, f"{failed.format(node.name)}: {_lower_first(refusal or '')}.", "danger")
        async with read_session(sm) as session:
            return await _card_page(request, session, node_id, status_code=409)
    if result.changed:
        flash(request, done.format(result.node.name))
    else:
        flash(request, already.format(result.node.name), "info")
    return _to_card(node_id)


@router.post("/servers/{node_id}/observe/start")
async def server_observe_start(
    request: Request, node_id: NodeId, admin: CurrentAdmin, sm: Sessionmaker
) -> Response:
    return await _observe(request, node_id, admin, sm, node_lifecycle.LifecycleAction.START)


@router.post("/servers/{node_id}/observe/pause")
async def server_observe_pause(
    request: Request, node_id: NodeId, admin: CurrentAdmin, sm: Sessionmaker
) -> Response:
    return await _observe(request, node_id, admin, sm, node_lifecycle.LifecycleAction.PAUSE)


@router.post("/servers/{node_id}/observe/resume")
async def server_observe_resume(
    request: Request, node_id: NodeId, admin: CurrentAdmin, sm: Sessionmaker
) -> Response:
    return await _observe(request, node_id, admin, sm, node_lifecycle.LifecycleAction.RESUME)


# --- retire / restore (panel only) ----------------------------------------------------------------


@router.post("/servers/{node_id}/retire")
async def server_retire(
    request: Request, node_id: NodeId, admin: CurrentAdmin, sm: Sessionmaker
) -> Response:
    """«Вывести из эксплуатации»: the server name typed in; panel only, the host is not touched."""
    async with read_session(sm) as session:
        node = await _get_node(session, node_id)  # 404 for an unknown id
    form = await read_form(request)
    refusal: str | None = None
    result: node_lifecycle.LifecycleResult | None = None
    if form.get("confirm_name", "").strip() != node.name:
        refusal = "введите имя сервера точно, как оно написано"
    else:
        try:
            async with write_tx(sm) as session:
                result = await node_lifecycle.retire_node(
                    session, node_id, actor=admin.actor, clock=_clock(request)
                )
        except NotFound as exc:
            raise _not_found() from exc
        except DomainError as exc:
            refusal = _lower_first(exc.message)
    if result is None:
        flash(
            request,
            f"Не удалось вывести сервер «{node.name}» из эксплуатации: {refusal}.",
            "danger",
        )
        async with read_session(sm) as session:
            return await _card_page(request, session, node_id, status_code=409)
    if result.changed:
        flash(
            request,
            f"Сервер «{result.node.name}» выведен из эксплуатации. Изменилась только панель: "
            "на самом сервере ничего не менялось. Имя и адрес AWG теперь свободны.",
        )
    else:
        flash(request, f"Сервер «{result.node.name}» уже выведен из эксплуатации.", "info")
    return _to_card(node_id)


@router.post("/servers/{node_id}/restore")
async def server_restore(
    request: Request, node_id: NodeId, admin: CurrentAdmin, sm: Sessionmaker
) -> Response:
    """«Вернуть в панель»: a retired server comes back paused; resume polling is a separate step."""
    async with read_session(sm) as session:
        node = await _get_node(session, node_id)
    refusal: str | None = None
    result: node_lifecycle.LifecycleResult | None = None
    try:
        async with write_tx(sm) as session:
            result = await node_lifecycle.restore_node(
                session, node_id, actor=admin.actor, clock=_clock(request)
            )
    except NotFound as exc:
        raise _not_found() from exc
    except DomainError as exc:
        refusal = _lower_first(exc.message)
    if result is None:
        flash(request, f"Не удалось вернуть сервер «{node.name}» в панель: {refusal}.", "danger")
        async with read_session(sm) as session:
            return await _card_page(request, session, node_id, status_code=409)
    flash(
        request,
        f"Сервер «{result.node.name}» возвращён в панель на паузе: чтобы снова наблюдать "
        "за ним, возобновите опрос.",
    )
    return _to_card(node_id)
