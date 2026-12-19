"""Node registry: the ``nodes`` table without any SSH or API traffic (design 4.3, 11.7).

Everything here is panel-DB only. Provisioning, polling and the observe/managed switch belong to
later milestones (``set_mode`` is deliberately absent: M3).

Rules (design 11.7)
-------------------
* ``public_ipv4`` must be a *global* IPv4 address (no private, loopback, link-local, CGNAT or
  reserved ranges); ``public_ipv6``, when given, a global IPv6 address.
* ``awg_ip`` must lie inside one of ``settings.net.allowed_subnets`` (it is the only address the
  worker will ever connect to), must not be the network/broadcast address or one of the
  reserved hub/probe addresses, and is unique (also among nodes that are ``removed``: the column
  is UNIQUE). The one exception is the loopback node: ``127.0.0.1`` (the control host's own
  telemt) is accepted for at most one live node; no other loopback address is.
* ``panel_ip`` (optional) is the panel-side address on this node's own tunnel: a private unicast
  IPv4 inside an allowed subnet, different from ``awg_ip``; ``None`` means "the hub address".
  Use :func:`panel_ip_for` to get the effective value.
* Ports are integers in 1..65535; the listen, mirror-listen, API and SSH ports of one node must
  differ (they are bound on the same host).
* ``tls_domain`` is a hostname (ASCII; use punycode for IDN), ``name`` a slug.

A new node starts as ``status='new'``, ``mode='observe'`` and (unless told otherwise)
``layout='managed'``.

The API credential
------------------
``api_auth`` (the telemt ``auth_header``) is sealed with :class:`~mtpanel.crypto.SecretBox` under
the context ``nodes.api_auth:<node id>`` (:func:`api_auth_context`). Rotation moves the previous
ciphertext, unchanged, into ``api_auth_prev_enc`` (it opens with the same context), so the worker
can retry a 401 with the previous value (design 5.3, 13). **No function of this module returns the
plaintext or the ciphertext except** :func:`get_api_auth` / :func:`get_api_auth_prev`, which exist
for the worker; every view (:class:`NodeRow`) only says whether a credential is set. Audit rows
record that the credential changed, never what it is; nothing here logs.

Sync rows
---------
Design 5.1: a ``node_user_state`` row (``applied_rev = 0``) exists for every (live node, live
user) pair. :func:`ensure_node_user_states` creates the missing ones (idempotent); creating a node
calls it for the new node, and :func:`mtpanel.domain.users.create_user` for the new user. A row
makes the pair *dirty*; it does not make the reconciler write anything while the node is in
``observe`` mode.
"""

from __future__ import annotations

import hmac
import ipaddress
import re
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any, Final, Protocol, cast

from sqlalchemy import ColumnElement, CursorResult, literal, select, true
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import defer

from mtpanel.config import Settings
from mtpanel.crypto import CryptoError, SecretBox
from mtpanel.db.enums import NodeLayout, NodeMode, NodeStatus, UserStatus
from mtpanel.db.models import Node, NodeUserState, User
from mtpanel.domain import audit
from mtpanel.domain.errors import (
    Conflict,
    NotFound,
    ValidationError,
    add_or_conflict,
    check_int,
    clean_text,
    is_row_id,
    now_ts,
    unique_guard,
)
from mtpanel.timeutil import Clock

__all__ = [
    "API_AUTH_MAX_LEN",
    "API_AUTH_MIN_LEN",
    "NODE_NAME_RE",
    "NodeRow",
    "api_auth_context",
    "clear_api_auth_prev",
    "create_node",
    "ensure_node_user_states",
    "get_api_auth",
    "get_api_auth_prev",
    "get_node",
    "get_node_by_name",
    "is_local_node",
    "list_nodes",
    "panel_ip_for",
    "set_api_auth",
    "update_node",
    "validate_hostname",
    "validate_port",
]

#: The address of the loopback node: the control host's own telemt.
LOOPBACK_AWG_IP: Final = "127.0.0.1"

#: Node names: a lowercase slug, 1-32 characters.
NODE_NAME_RE: Final = re.compile(r"[a-z0-9][a-z0-9_-]{0,31}")
_SSH_USER_RE: Final = re.compile(r"[a-z_][a-z0-9_-]{0,31}")
_HOST_LABEL_RE: Final = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")

API_AUTH_MIN_LEN: Final = 8
API_AUTH_MAX_LEN: Final = 512

_NOTES_MAX: Final = 2000

#: Fields :func:`update_node` accepts.
_UPDATABLE: Final = frozenset(
    {
        "name",
        "public_ipv4",
        "public_ipv6",
        "awg_ip",
        "panel_ip",
        "api_port",
        "ssh_port",
        "ssh_user",
        "listen_port",
        "mirror_listen_port",
        "tls_domain",
        "notes",
    }
)

_PORT_FIELDS: Final = (
    ("listen_port", "Порт прокси"),
    ("mirror_listen_port", "Порт зеркала"),
    ("api_port", "Порт API"),
    ("ssh_port", "Порт SSH"),
)


@dataclass(frozen=True, slots=True)
class NodeRow:
    """A node as the UI sees it: no credential, no ciphertext, no raw ``facts_json``."""

    id: int
    name: str
    status: str
    mode: str
    layout: str
    public_ipv4: str
    public_ipv6: str | None
    awg_ip: str
    api_port: int
    ssh_port: int
    ssh_user: str
    ssh_key_id: int | None
    ssh_host_key: str | None
    listen_port: int
    mirror_listen_port: int
    tls_domain: str
    client_mss: str | None
    use_middle_proxy: bool
    max_connections: int
    helper_version: str | None
    telemt_version: str | None
    last_fast_poll_ok_at: int | None
    last_full_poll_ok_at: int | None
    fast_fail_streak: int
    last_poll_error: str | None
    maintenance_until: int | None
    sync_paused: bool
    sync_paused_reason: str | None
    paused_at: int | None
    created_at: int
    updated_at: int
    notes: str | None
    has_api_auth: bool
    has_api_auth_prev: bool
    panel_ip: str | None = None


def api_auth_context(node_id: int) -> str:
    """The :class:`SecretBox` context of a node's API credential (current and previous)."""
    return f"nodes.api_auth:{node_id}"


# ---------------------------------------------------------------------------
# Validators (shared with entry_points)
# ---------------------------------------------------------------------------


def validate_port(value: object, *, field: str, label: str) -> int:
    """A TCP port: an ``int`` in 1..65535."""
    return check_int(value, field=field, label=label, min_value=1, max_value=65535)


def validate_hostname(value: object, *, field: str, label: str) -> str:
    """A lowercase ASCII hostname with at least two labels (``www.example.com``).

    Underscores, a trailing dot, IDN (give the ``xn--`` form) and names whose last label is
    numeric (which would be read as an IP address) are refused.
    """
    bad = ValidationError(
        f"Поле «{label}»: нужно доменное имя (латиница, цифры и «-», минимум две части, "
        "например www.example.com)",
        field,
    )
    if not isinstance(value, str):
        raise bad
    text = value.strip().lower()
    if not text or len(text) > 253 or not text.isascii():
        raise bad
    labels = text.split(".")
    if len(labels) < 2 or labels[-1].isdigit():
        raise bad
    if not all(_HOST_LABEL_RE.fullmatch(label_) for label_ in labels):
        raise bad
    return text


def _parse_ip(
    value: object, *, field: str, label: str, version: int
) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    shape = "x.x.x.x" if version == 4 else "IPv6"
    bad = ValidationError(f"Поле «{label}»: нужен корректный адрес {shape}", field)
    if not isinstance(value, str):
        raise bad
    text = value.strip()
    if not text or "%" in text:
        raise bad
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        raise bad from None
    if ip.version != version:
        raise bad
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        raise bad
    return ip


def _validate_public_ip(value: object, *, field: str, label: str, version: int) -> str:
    ip = _parse_ip(value, field=field, label=label, version=version)
    # ``is_global`` alone lets multicast through (224.0.0.0/4 is in no "private" table)
    if not ip.is_global or ip.is_multicast or ip.is_unspecified or ip.is_loopback or ip.is_reserved:
        raise ValidationError(
            f"Поле «{label}»: нужен публичный (глобальный) адрес; частные, служебные и "
            "зарезервированные адреса не подходят",
            field,
        )
    return str(ip)


def _validate_optional_ipv6(value: object) -> str | None:
    if value is None or (isinstance(value, str) and not value.strip()):
        return None
    return _validate_public_ip(value, field="public_ipv6", label="Публичный IPv6", version=6)


def _subnets_text(settings: Settings) -> str:
    return ", ".join(str(net) for net in settings.net.allowed_subnets)


def _validate_awg_ip(value: object, settings: Settings) -> str:
    ip = _parse_ip(value, field="awg_ip", label="Адрес AWG", version=4)
    if not isinstance(ip, ipaddress.IPv4Address):  # unreachable: version=4 was checked
        raise ValidationError("Адрес AWG должен быть IPv4", "awg_ip")
    if ip == ipaddress.IPv4Address(LOOPBACK_AWG_IP):
        return LOOPBACK_AWG_IP  # the panel's own host; only one live node (checked on write)
    if ip.is_loopback:
        raise ValidationError(
            f"Из loopback-адресов принимается только {LOOPBACK_AWG_IP} (сама хост-панель)",
            "awg_ip",
        )
    containing = [net for net in settings.net.allowed_subnets if ip in net]
    if not containing:
        raise ValidationError(
            "Адрес AWG должен быть внутри одной из разрешённых подсетей: "
            f"{_subnets_text(settings)}",
            "awg_ip",
        )
    if any(
        net.prefixlen <= 30 and ip in (net.network_address, net.broadcast_address)
        for net in containing
    ):
        raise ValidationError(
            "Адрес AWG не может быть адресом сети или широковещательным", "awg_ip"
        )
    if ip in (settings.net.hub_awg_ip, settings.net.probe_awg_ip):
        raise ValidationError("Этот адрес AWG зарезервирован за хабом или probe", "awg_ip")
    return str(ip)


def _validate_panel_ip(value: object, *, awg_ip: str, settings: Settings) -> str | None:
    """The panel-side tunnel address of a node, or ``None`` (use the hub address)."""
    if value is None or (isinstance(value, str) and not value.strip()):
        return None
    label = "Адрес панели в туннеле узла"
    ip = _parse_ip(value, field="panel_ip", label=label, version=4)
    if awg_ip == LOOPBACK_AWG_IP:
        if str(ip) != LOOPBACK_AWG_IP:
            raise ValidationError(
                f"Для локальной ноды ({LOOPBACK_AWG_IP}) адрес панели должен быть пустым "
                f"или {LOOPBACK_AWG_IP}",
                "panel_ip",
            )
        return LOOPBACK_AWG_IP
    if (
        ip.is_loopback
        or ip.is_multicast
        or ip.is_unspecified
        or ip.is_link_local
        or ip.is_reserved
        or not ip.is_private
    ):
        raise ValidationError(
            f"Поле «{label}»: нужен частный одноадресный адрес (10/8, 172.16/12, 192.168/16)",
            "panel_ip",
        )
    if not any(ip in net for net in settings.net.allowed_subnets):
        raise ValidationError(
            f"Адрес панели должен быть внутри одной из разрешённых подсетей: "
            f"{_subnets_text(settings)}",
            "panel_ip",
        )
    if str(ip) == awg_ip:
        raise ValidationError("Адрес панели не может совпадать с адресом ноды", "panel_ip")
    return str(ip)


class _HasPanelAddress(Protocol):
    @property
    def awg_ip(self) -> str: ...
    @property
    def panel_ip(self) -> str | None: ...


def is_local_node(node: _HasPanelAddress) -> bool:
    """True for the loopback node (``awg_ip`` 127.0.0.1): the control host's own telemt."""
    try:
        return ipaddress.ip_address(node.awg_ip.strip()) == ipaddress.IPv4Address(LOOPBACK_AWG_IP)
    except ValueError:
        return False


def panel_ip_for(node: _HasPanelAddress, settings: Settings) -> str:
    """The address the node sees the panel from: its ``panel_ip``, else 127.0.0.1 for the
    loopback node, else the hub address ``net.hub_awg_ip``."""
    if node.panel_ip:
        return node.panel_ip
    if is_local_node(node):
        return LOOPBACK_AWG_IP
    return str(settings.net.hub_awg_ip)


def _validate_name(value: object) -> str:
    text = value.strip() if isinstance(value, str) else ""
    if not NODE_NAME_RE.fullmatch(text):
        raise ValidationError(
            "Имя ноды: 1-32 символа, строчные латинские буквы, цифры, «-» и «_», "
            "первый символ — буква или цифра",
            "name",
        )
    return text


def _validate_ssh_user(value: object) -> str:
    text = value.strip() if isinstance(value, str) else ""
    if not _SSH_USER_RE.fullmatch(text):
        raise ValidationError(
            "Пользователь SSH: строчные латинские буквы, цифры, «-» и «_», до 32 символов",
            "ssh_user",
        )
    return text


def _validate_layout(value: object) -> str:
    if value not in tuple(member.value for member in NodeLayout):
        raise ValidationError("Неизвестная раскладка ноды", "layout")
    return str(value)


def _check_ports_distinct(values: dict[str, int]) -> None:
    seen: dict[int, str] = {}
    for field, label in _PORT_FIELDS:
        port = values[field]
        if port in seen:
            raise ValidationError(
                f"Порты «{seen[port]}» и «{label}» не могут совпадать ({port})", field
            )
        seen[port] = label


def _validate_api_auth(value: object) -> str:
    """A usable ``Authorization`` header value: printable ASCII, no edge whitespace.

    ``"`` and ``\\`` are refused as well: the value is later written into the node's
    ``telemt.toml`` as a TOML string (``auth_header = "..."``), where either one would break the
    file (the node would not start) or let a pasted value add keys of its own (design 11.7).
    """
    bad = ValidationError(
        f"Ключ API: от {API_AUTH_MIN_LEN} до {API_AUTH_MAX_LEN} печатных ASCII-символов, "
        "без пробелов по краям, без кавычек и обратной косой черты",
        "api_auth",
    )
    if not isinstance(value, str):
        raise bad
    if not API_AUTH_MIN_LEN <= len(value) <= API_AUTH_MAX_LEN:
        raise bad
    if value != value.strip() or not all(0x20 <= ord(char) <= 0x7E for char in value):
        raise bad
    if '"' in value or "\\" in value:
        raise bad
    return value


# ---------------------------------------------------------------------------
# Views and loading
# ---------------------------------------------------------------------------


def _to_row(node: Node, *, has_auth: bool, has_prev: bool) -> NodeRow:
    return NodeRow(
        id=node.id,
        name=node.name,
        status=node.status,
        mode=node.mode,
        layout=node.layout,
        public_ipv4=node.public_ipv4,
        public_ipv6=node.public_ipv6,
        awg_ip=node.awg_ip,
        api_port=node.api_port,
        ssh_port=node.ssh_port,
        ssh_user=node.ssh_user,
        ssh_key_id=node.ssh_key_id,
        ssh_host_key=node.ssh_host_key,
        listen_port=node.listen_port,
        mirror_listen_port=node.mirror_listen_port,
        tls_domain=node.tls_domain,
        client_mss=node.client_mss,
        use_middle_proxy=bool(node.use_middle_proxy),
        max_connections=node.max_connections,
        helper_version=node.helper_version,
        telemt_version=node.telemt_version,
        last_fast_poll_ok_at=node.last_fast_poll_ok_at,
        last_full_poll_ok_at=node.last_full_poll_ok_at,
        fast_fail_streak=node.fast_fail_streak,
        last_poll_error=node.last_poll_error,
        maintenance_until=node.maintenance_until,
        sync_paused=bool(node.sync_paused),
        sync_paused_reason=node.sync_paused_reason,
        paused_at=node.paused_at,
        created_at=node.created_at,
        updated_at=node.updated_at,
        notes=node.notes,
        has_api_auth=has_auth,
        has_api_auth_prev=has_prev,
        panel_ip=node.panel_ip,
    )


def _row_of_loaded(node: Node) -> NodeRow:
    """Row of a fully loaded node (blob columns present)."""
    return _to_row(
        node,
        has_auth=node.api_auth_enc is not None,
        has_prev=node.api_auth_prev_enc is not None,
    )


async def _fetch_views(
    session: AsyncSession, *conditions: ColumnElement[bool], include_removed: bool = True
) -> list[NodeRow]:
    """Node views ordered by name; blobs and ``facts_json`` are not loaded (``defer``)."""
    stmt = (
        select(
            Node,
            Node.api_auth_enc.is_not(None).label("has_auth"),
            Node.api_auth_prev_enc.is_not(None).label("has_prev"),
        )
        .options(defer(Node.api_auth_enc), defer(Node.api_auth_prev_enc), defer(Node.facts_json))
        .where(*conditions)
        .order_by(Node.name, Node.id)
    )
    if not include_removed:
        stmt = stmt.where(Node.status != NodeStatus.REMOVED.value)
    return [
        _to_row(node, has_auth=bool(has_auth), has_prev=bool(has_prev))
        for node, has_auth, has_prev in (await session.execute(stmt)).all()
    ]


async def _ensure_unique(
    session: AsyncSession,
    *,
    name: str | None = None,
    awg_ip: str | None = None,
    exclude_id: int | None = None,
) -> None:
    """:class:`Conflict` when another **live** node has this name / AWG address.

    ``removed`` (retired) nodes do not count: they free both (migration 0009, partial unique
    indexes ``WHERE status != 'removed'``).
    """
    for column, value, message, field in (
        (Node.name, name, "Нода с таким именем уже есть", "name"),
        (Node.awg_ip, awg_ip, "Этот адрес AWG уже занят другой нодой", "awg_ip"),
    ):
        if value is None:
            continue
        stmt = select(Node.id).where(column == value, Node.status != NodeStatus.REMOVED.value)
        if exclude_id is not None:
            stmt = stmt.where(Node.id != exclude_id)
        if (await session.execute(stmt)).first() is not None:
            raise Conflict(message, field)


async def _ensure_single_loopback(
    session: AsyncSession, awg_ip: str | None, *, exclude_id: int | None = None
) -> None:
    """:class:`Conflict` when another live node is already the loopback node."""
    if awg_ip != LOOPBACK_AWG_IP:
        return
    stmt = select(Node.id).where(
        Node.awg_ip == LOOPBACK_AWG_IP, Node.status != NodeStatus.REMOVED.value
    )
    if exclude_id is not None:
        stmt = stmt.where(Node.id != exclude_id)
    if (await session.execute(stmt)).first() is not None:
        raise Conflict(
            f"Локальная нода ({LOOPBACK_AWG_IP}) уже есть: допускается только одна", "awg_ip"
        )


async def _load_node(session: AsyncSession, node_id: int) -> Node:
    """The node for a mutation: always re-read, never the stale identity-map copy."""
    node = (
        (
            await session.execute(
                select(Node).where(Node.id == node_id).execution_options(populate_existing=True)
            )
        ).scalar_one_or_none()
        if is_row_id(node_id)
        else None
    )
    if node is None:
        raise NotFound("Нода не найдена")
    return node


async def _load_live_node(session: AsyncSession, node_id: int) -> Node:
    node = await _load_node(session, node_id)
    if node.status == NodeStatus.REMOVED:
        raise Conflict("Нода удалена из реестра")
    return node


async def get_node(session: AsyncSession, node_id: int) -> NodeRow:
    """The node's view; :class:`NotFound` when it does not exist."""
    rows = await _fetch_views(session, Node.id == node_id) if is_row_id(node_id) else []
    if not rows:
        raise NotFound("Нода не найдена")
    return rows[0]


async def get_node_by_name(session: AsyncSession, name: str) -> NodeRow | None:
    """The node called ``name`` (exact match), or ``None``.

    Names are unique among live nodes only, so a retired node may share its name with a live one;
    the live node wins, and a ``removed`` node is returned only when it is the only row of that
    name (otherwise it is reachable by its numeric id).
    """
    if not isinstance(name, str):
        return None
    rows = await _fetch_views(session, Node.name == name)
    if not rows:
        return None
    live = [row for row in rows if row.status != NodeStatus.REMOVED.value]
    return live[0] if live else rows[0]


async def list_nodes(session: AsyncSession, *, include_removed: bool = False) -> list[NodeRow]:
    """All nodes ordered by name (one query); ``removed`` ones only with ``include_removed``."""
    return await _fetch_views(session, include_removed=include_removed)


# ---------------------------------------------------------------------------
# Sync rows (design 5.1)
# ---------------------------------------------------------------------------


async def ensure_node_user_states(
    session: AsyncSession,
    *,
    user_ids: Sequence[int] | None = None,
    node_ids: Sequence[int] | None = None,
) -> int:
    """Create the missing ``node_user_state`` rows (``applied_rev = 0``); returns how many.

    Covers every pair of a node that is not ``removed`` and a user that is not ``deleted``,
    restricted to ``user_ids`` / ``node_ids`` when given (``None`` means all, an empty list means
    none). Existing rows are left untouched (``ON CONFLICT DO NOTHING``), so the call is
    idempotent and safe next to the importer or a repair run. It writes no audit row (it is
    bookkeeping, not an admin action).
    """
    conditions: list[ColumnElement[bool]] = [
        Node.status != NodeStatus.REMOVED.value,
        User.status != UserStatus.DELETED.value,
    ]
    # an id SQLite cannot store names no row: it is dropped instead of crashing the driver
    if user_ids is not None:
        wanted_users = [user_id for user_id in user_ids if is_row_id(user_id)]
        if not wanted_users:
            return 0
        conditions.append(User.id.in_(wanted_users))
    if node_ids is not None:
        wanted_nodes = [node_id for node_id in node_ids if is_row_id(node_id)]
        if not wanted_nodes:
            return 0
        conditions.append(Node.id.in_(wanted_nodes))
    pairs = (
        select(Node.id, User.id, literal(0), literal(0))
        .select_from(Node)
        .join(User, true())
        .where(*conditions)
    )
    stmt = (
        sqlite_insert(NodeUserState)
        .from_select(["node_id", "user_id", "applied_rev", "attempts"], pairs)
        .on_conflict_do_nothing()
    )
    result = cast("CursorResult[Any]", await session.execute(stmt))
    return max(result.rowcount, 0)


# ---------------------------------------------------------------------------
# Create / update
# ---------------------------------------------------------------------------


async def create_node(
    session: AsyncSession,
    *,
    actor: str,
    name: str,
    public_ipv4: str,
    awg_ip: str,
    tls_domain: str,
    panel_ip: str | None = None,
    listen_port: int = 443,
    mirror_listen_port: int = 8443,
    api_port: int = 9091,
    ssh_port: int = 22,
    ssh_user: str = "mtpanel",
    public_ipv6: str | None = None,
    api_auth: str | None = None,
    settings: Settings,
    notes: str | None = None,
    layout: str = "managed",
    box: SecretBox | None = None,
    clock: Clock | None = None,
) -> NodeRow:
    """Register a node (``status='new'``, ``mode='observe'``); the caller commits.

    Validation is described in the module docstring. ``api_auth`` needs ``box`` (a missing box is
    a programming error: ``ValueError``); the credential is sealed with the context of the new
    node id, so the node is flushed first. ``layout='legacy'`` marks an adopted host whose binary
    and unit are not ours (design 4.3). Writes ``node.create`` and the sync rows for every live
    user. Raises :class:`ValidationError` for a bad value and :class:`Conflict` when the name or
    the AWG address is taken.
    """
    now = now_ts(clock)
    node_name = _validate_name(name)
    ipv4 = _validate_public_ip(public_ipv4, field="public_ipv4", label="Публичный IPv4", version=4)
    ipv6 = _validate_optional_ipv6(public_ipv6)
    awg = _validate_awg_ip(awg_ip, settings)
    panel = _validate_panel_ip(panel_ip, awg_ip=awg, settings=settings)
    domain = validate_hostname(tls_domain, field="tls_domain", label="TLS-домен")
    ports = {
        "listen_port": validate_port(listen_port, field="listen_port", label="Порт прокси"),
        "mirror_listen_port": validate_port(
            mirror_listen_port, field="mirror_listen_port", label="Порт зеркала"
        ),
        "api_port": validate_port(api_port, field="api_port", label="Порт API"),
        "ssh_port": validate_port(ssh_port, field="ssh_port", label="Порт SSH"),
    }
    _check_ports_distinct(ports)
    user = _validate_ssh_user(ssh_user)
    node_layout = _validate_layout(layout)
    note = clean_text(notes, field="notes", label="Заметки", max_len=_NOTES_MAX, multiline=True)
    secret = None if api_auth is None else _validate_api_auth(api_auth)
    if secret is not None and box is None:
        raise ValueError("box is required to store api_auth")

    await _ensure_single_loopback(session, awg)
    await _ensure_unique(session, name=node_name, awg_ip=awg)

    node = Node(
        name=node_name,
        status=NodeStatus.NEW.value,
        mode=NodeMode.OBSERVE.value,
        layout=node_layout,
        public_ipv4=ipv4,
        public_ipv6=ipv6,
        awg_ip=awg,
        panel_ip=panel,
        api_port=ports["api_port"],
        ssh_port=ports["ssh_port"],
        ssh_user=user,
        listen_port=ports["listen_port"],
        mirror_listen_port=ports["mirror_listen_port"],
        tls_domain=domain,
        use_middle_proxy=True,
        max_connections=50000,
        fast_fail_streak=0,
        sync_paused=False,
        created_at=now,
        updated_at=now,
        notes=note,
    )
    await add_or_conflict(
        session, node, message="Нода с таким именем или адресом AWG уже есть", field="name"
    )
    if secret is not None and box is not None:
        node.api_auth_enc = box.seal(secret, api_auth_context(node.id))
        await session.flush()
    await ensure_node_user_states(session, node_ids=[node.id])
    await audit.record(
        session,
        actor=actor,
        action="node.create",
        entity_type="node",
        entity_id=node.id,
        summary=f"Добавлена нода {node.name}",
        diff={
            "name": node.name,
            "public_ipv4": node.public_ipv4,
            "public_ipv6": node.public_ipv6,
            "awg_ip": node.awg_ip,
            "panel_ip": node.panel_ip,
            "tls_domain": node.tls_domain,
            "listen_port": node.listen_port,
            "mirror_listen_port": node.mirror_listen_port,
            "api_port": node.api_port,
            "ssh_port": node.ssh_port,
            "ssh_user": node.ssh_user,
            "layout": node.layout,
            "status": node.status,
            "mode": node.mode,
            "credential": "set" if secret is not None else "unset",
        },
        now=now,
    )
    return _row_of_loaded(node)


async def update_node(
    session: AsyncSession,
    node_id: int,
    *,
    actor: str,
    settings: Settings | None = None,
    clock: Clock | None = None,
    **fields: Any,
) -> NodeRow:
    """Change registry fields of a node that is not ``removed``; the caller commits.

    Accepted: ``name``, ``public_ipv4``, ``public_ipv6`` (``None`` clears it), ``awg_ip``,
    ``panel_ip`` (``None`` clears it), ``api_port``, ``ssh_port``, ``ssh_user``, ``listen_port``,
    ``mirror_listen_port``,
    ``tls_domain``, ``notes``. Anything else (status, mode, credentials, ``facts_json``...) is
    refused: those have their own flows. The merged result is validated as a whole, so changing
    one port into a clash with another is caught. Changing ``awg_ip`` needs ``settings`` (the
    subnet) or raises ``ValueError``. A call that changes nothing writes no audit row and leaves
    ``updated_at`` alone. Node fields are not part of any user's desired state: no ``rev`` moves.
    """
    node = await _load_live_node(session, node_id)
    unknown = sorted(set(fields) - _UPDATABLE)
    if unknown:
        raise ValidationError(f"Поле «{unknown[0]}» нельзя изменить", unknown[0])

    new: dict[str, Any] = {}
    if "name" in fields:
        new["name"] = _validate_name(fields["name"])
    if "public_ipv4" in fields:
        new["public_ipv4"] = _validate_public_ip(
            fields["public_ipv4"], field="public_ipv4", label="Публичный IPv4", version=4
        )
    if "public_ipv6" in fields:
        new["public_ipv6"] = _validate_optional_ipv6(fields["public_ipv6"])
    if "awg_ip" in fields:
        if settings is None:
            raise ValueError("settings is required to change awg_ip")
        new["awg_ip"] = _validate_awg_ip(fields["awg_ip"], settings)
    if "panel_ip" in fields or "awg_ip" in fields:
        if settings is None:
            raise ValueError("settings is required to change awg_ip or panel_ip")
        new["panel_ip"] = _validate_panel_ip(
            fields.get("panel_ip", node.panel_ip),
            awg_ip=new.get("awg_ip", node.awg_ip),
            settings=settings,
        )
    if "tls_domain" in fields:
        new["tls_domain"] = validate_hostname(
            fields["tls_domain"], field="tls_domain", label="TLS-домен"
        )
    for field, label in _PORT_FIELDS:
        if field in fields:
            new[field] = validate_port(fields[field], field=field, label=label)
    if "ssh_user" in fields:
        new["ssh_user"] = _validate_ssh_user(fields["ssh_user"])
    if "notes" in fields:
        new["notes"] = clean_text(
            fields["notes"], field="notes", label="Заметки", max_len=_NOTES_MAX, multiline=True
        )

    changes = {key: value for key, value in new.items() if getattr(node, key) != value}
    if not changes:
        return _row_of_loaded(node)

    merged_ports = {field: changes.get(field, getattr(node, field)) for field, _ in _PORT_FIELDS}
    _check_ports_distinct(merged_ports)
    await _ensure_single_loopback(session, changes.get("awg_ip"), exclude_id=node.id)
    await _ensure_unique(
        session, name=changes.get("name"), awg_ip=changes.get("awg_ip"), exclude_id=node.id
    )

    now = now_ts(clock)
    diff = {key: {"from": getattr(node, key), "to": value} for key, value in changes.items()}
    async with unique_guard(session, message="Нода с таким именем или адресом AWG уже есть"):
        for key, value in changes.items():
            setattr(node, key, value)
        node.updated_at = now
    await audit.record(
        session,
        actor=actor,
        action="node.update",
        entity_type="node",
        entity_id=node.id,
        summary=f"Изменена нода {node.name}: {', '.join(sorted(changes))}",
        diff=diff,
        now=now,
    )
    return _row_of_loaded(node)


# ---------------------------------------------------------------------------
# The API credential
# ---------------------------------------------------------------------------


async def set_api_auth(
    session: AsyncSession,
    node_id: int,
    secret: str,
    *,
    box: SecretBox,
    actor: str,
    clock: Clock | None = None,
) -> NodeRow:
    """Store (or rotate) the node's API credential; the caller commits.

    The value is validated (:data:`API_AUTH_MIN_LEN`..:data:`API_AUTH_MAX_LEN` printable ASCII
    characters, no edge whitespace), sealed under :func:`api_auth_context`, and the credential it
    replaces moves to ``api_auth_prev_enc`` as is. Setting the value that is already current is a
    no-op (no audit row, no change to ``prev``). If the current ciphertext cannot be opened (a
    different master key, corruption) it is dropped instead of being kept as a useless previous
    value. The audit row says that the credential changed and whether it was a first set or a
    rotation; it never contains the value.
    """
    value = _validate_api_auth(secret)
    node = await _load_live_node(session, node_id)
    context = api_auth_context(node.id)
    rotated = False
    if node.api_auth_enc is not None:
        try:
            current: str | None = box.open_str(node.api_auth_enc, context)
        except CryptoError:
            current = None
        if current is not None and hmac.compare_digest(current.encode(), value.encode()):
            return _row_of_loaded(node)
        node.api_auth_prev_enc = node.api_auth_enc if current is not None else None
        rotated = current is not None
    node.api_auth_enc = box.seal(value, context)
    now = now_ts(clock)
    node.updated_at = now
    await session.flush()
    await audit.record(
        session,
        actor=actor,
        action="node.api_auth",
        entity_type="node",
        entity_id=node.id,
        summary=f"Обновлён ключ API ноды {node.name}",
        diff={"credential": "rotated" if rotated else "set"},
        now=now,
    )
    return _row_of_loaded(node)


async def clear_api_auth_prev(
    session: AsyncSession,
    node_id: int,
    *,
    actor: str,
    clock: Clock | None = None,
) -> NodeRow:
    """Forget the previous credential (after a successful poll with the new one).

    A no-op (no audit row) when there is no previous credential.
    """
    node = await _load_node(session, node_id)
    if node.api_auth_prev_enc is None:
        return _row_of_loaded(node)
    now = now_ts(clock)
    node.api_auth_prev_enc = None
    node.updated_at = now
    await session.flush()
    await audit.record(
        session,
        actor=actor,
        action="node.api_auth_prev_clear",
        entity_type="node",
        entity_id=node.id,
        summary=f"Очищен предыдущий ключ API ноды {node.name}",
        diff={"credential": "previous_cleared"},
        now=now,
    )
    return _row_of_loaded(node)


async def _read_credential(
    session: AsyncSession, node_id: int, *, box: SecretBox, previous: bool
) -> str | None:
    column = Node.api_auth_prev_enc if previous else Node.api_auth_enc
    row = (
        (await session.execute(select(Node.id, column).where(Node.id == node_id))).one_or_none()
        if is_row_id(node_id)
        else None
    )
    if row is None:
        raise NotFound("Нода не найдена")
    blob = row[1]
    if blob is None:
        return None
    return box.open_str(blob, api_auth_context(node_id))


async def get_api_auth(session: AsyncSession, node_id: int, *, box: SecretBox) -> str | None:
    """The plaintext API credential, or ``None`` when none is set. For the worker only.

    :class:`NotFound` for an unknown node; :class:`~mtpanel.crypto.CryptoError` when the stored
    value cannot be opened (never swallowed: a node must not silently run without credentials).
    The result must not be logged, shown or stored.
    """
    return await _read_credential(session, node_id, box=box, previous=False)


async def get_api_auth_prev(session: AsyncSession, node_id: int, *, box: SecretBox) -> str | None:
    """The previous credential (for the 401 retry during rotation), or ``None``."""
    return await _read_credential(session, node_id, box=box, previous=True)
