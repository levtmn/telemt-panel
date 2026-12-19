"""Entry points: the client-facing addresses of the nodes (design 4.3, 12.1).

An entry point is either ``direct`` (the node's own address) or a ``mirror`` (a registered
pass-through host that forwards to the node with PROXY protocol; the panel does not deploy
mirrors). Entry points drive two things: the links handed to users (``in_links``, ordered by
``sort_order``) and the probe targets (``probe_enabled``).

Rules
-----
* ``host``: an IP address or a hostname, lowercased. IPv6 and IPv4-mapped IPv6 are normalised
  (``::ffff:1.2.3.4`` becomes ``1.2.3.4``); unspecified, loopback, multicast, link-local and
  reserved addresses are refused. Hostnames follow :func:`mtpanel.domain.nodes.validate_hostname`.
* ``port`` 1..65535; ``tls_domain`` a hostname (the fake-TLS SNI of the link).
* ``mirror_source_ip`` is required for ``kind='mirror'`` and forbidden for ``direct``; it must be
  an IP address and is normalised like ``host`` (design 4.3: IPv4-mapped IPv6 becomes IPv4). It
  feeds the node firewall allowlist and the device counting exclusions, so a wrong value is
  worse than none.
* ``backend_host`` / ``backend_port`` (mirrors only, both optional) say where the mirror forwards
  to; ``NULL`` is the old default, ``node.public_ipv4`` and ``node.mirror_listen_port`` (see
  :func:`mirror_backend`). ``backend_host`` is an IP address (never a hostname) that is either the
  node's own ``public_ipv4`` / ``public_ipv6`` or a private unicast address (RFC 1918, ULA) inside
  ``settings.net.allowed_subnets``, i.e. the node's tunnel address; loopback, link-local,
  multicast and unspecified addresses are refused. ``backend_port`` is 1..65535. A ``direct``
  entry point with either set is refused.
* ``(host, port, tls_domain)`` is unique among entry points that are not retired (``tls_domain``
  compared case-insensitively). One front address serves several FakeTLS names (SNI routing), so
  two live entry points may share ``host:port`` when their ``tls_domain`` differs; a direct entry
  point and a mirror may do so too. A retired entry point keeps its row (probe history references
  it) and frees the triple.
* The node must exist and not be ``removed``.

Editing an entry point changes no user's desired node state: no ``users.rev`` moves.
Nothing here writes to a node; ``update_entry_point`` validates only the fields it is given (plus
the kind / ``mirror_source_ip`` pairing of the merged result), so a legacy row with an unusual
value can still be edited in other fields.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from typing import Any, Final, Literal, Protocol

from sqlalchemy import false, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from mtpanel.config import Settings
from mtpanel.db.enums import EntryKind, NodeStatus
from mtpanel.db.models import EntryPoint, Node
from mtpanel.domain import audit
from mtpanel.domain.errors import (
    Conflict,
    NotFound,
    ValidationError,
    add_or_conflict,
    check_bool,
    check_int,
    clean_text,
    is_row_id,
    now_ts,
    unique_guard,
)
from mtpanel.domain.nodes import validate_hostname, validate_port
from mtpanel.links import Link, build_links
from mtpanel.timeutil import Clock

__all__ = [
    "RU_BLOCKED_HEADING",
    "SAMPLE_SECRET",
    "SORT_STEP",
    "EntryPointRow",
    "check_entry_point_pairing",
    "create_entry_point",
    "get_entry_point",
    "is_private_backend_ip",
    "list_entry_points",
    "list_link_entry_points",
    "mirror_backend",
    "move_entry_point",
    "normalize_backend_host",
    "normalize_backend_port",
    "normalize_entry_point_field",
    "normalize_host",
    "normalize_mirror_source_ip",
    "ordered_user_links",
    "preview_links",
    "reorder_entry_points",
    "retire_entry_point",
    "set_entry_order",
    "template_links",
    "update_entry_point",
    "user_facing_order",
]

#: A visibly fake secret for link previews (never a real user's).
SAMPLE_SECRET: Final = "00112233445566778899aabbccddeeff"  # noqa: S105 - a placeholder

#: The line that precedes the links marked "not for Russia" in the bot and in e-mails.
RU_BLOCKED_HEADING: Final = "Могут не работать из России:"

#: Distance between ``sort_order`` values assigned by append and by reordering.
SORT_STEP: Final = 10

_SORT_MIN: Final = -1_000_000
_SORT_MAX: Final = 1_000_000
_LABEL_MAX: Final = 64

_UPDATABLE: Final = frozenset(
    {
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
    }
)

#: The private unicast ranges a mirror backend (a node's tunnel address) may come from.
_PRIVATE_NETS: Final = tuple(
    ipaddress.ip_network(net)
    for net in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")
)


@dataclass(frozen=True, slots=True)
class EntryPointRow:
    """An entry point with its node's name (one query for a whole list)."""

    id: int
    node_id: int
    node_name: str
    kind: str
    label: str
    host: str
    port: int
    tls_domain: str
    mirror_source_ip: str | None
    sort_order: int
    in_links: bool
    probe_enabled: bool
    created_at: int
    updated_at: int
    retired_at: int | None
    ru_blocked: bool = False
    backend_host: str | None = None
    backend_port: int | None = None
    #: The effective backend of a mirror (defaults applied), ``None`` for a direct entry point.
    effective_backend: tuple[str, int] | None = None


# ---------------------------------------------------------------------------
# Normalisers
# ---------------------------------------------------------------------------


def _parse_usable_ip(
    text: str, *, field: str, label: str
) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """The address of ``text`` (IPv4-mapped IPv6 unwrapped), ``None`` if it is not an IP.

    Raises :class:`ValidationError` for an IP that can never be a client-facing or source
    address (unspecified, loopback, multicast, link-local, reserved).
    """
    if "%" in text:
        return None
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        return None
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if ip.is_unspecified or ip.is_loopback or ip.is_multicast or ip.is_link_local or ip.is_reserved:
        raise ValidationError(
            f"Поле «{label}»: служебный адрес (нулевой, loopback, multicast, link-local, "
            "зарезервированный) не подходит",
            field,
        )
    return ip


def normalize_host(value: object, *, field: str = "host", label: str = "Адрес") -> str:
    """A lowercase hostname or a normalised IP address (see the module docstring)."""
    if not isinstance(value, str) or not value.strip():
        raise ValidationError(f"Поле «{label}» обязательно", field)
    text = value.strip()
    if text.startswith("[") and text.endswith("]"):  # URL-style IPv6 literal
        text = text[1:-1]
    ip = _parse_usable_ip(text, field=field, label=label)
    if ip is not None:
        return str(ip)
    try:
        return validate_hostname(text, field=field, label=label)
    except ValidationError:
        raise ValidationError(
            f"Поле «{label}»: нужен IP-адрес или доменное имя (латиница, цифры и «-», "
            "например proxy.example.com)",
            field,
        ) from None


def normalize_mirror_source_ip(value: object) -> str:
    """The mirror's source IP as stored: stripped, IPv4-mapped IPv6 unwrapped, canonical text."""
    label = "IP зеркала"
    if not isinstance(value, str) or not value.strip():
        raise ValidationError(f"Поле «{label}» обязательно для зеркала", "mirror_source_ip")
    ip = _parse_usable_ip(value.strip(), field="mirror_source_ip", label=label)
    if ip is None:
        raise ValidationError(f"Поле «{label}»: нужен корректный IP-адрес", "mirror_source_ip")
    return str(ip)


def is_private_backend_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """RFC 1918 or unique-local (fc00::/7); documentation and CGNAT ranges are not private here."""
    return any(ip.version == net.version and ip in net for net in _PRIVATE_NETS)


class _Ordered(Protocol):
    @property
    def id(self) -> int: ...
    @property
    def sort_order(self) -> int: ...
    @property
    def ru_blocked(self) -> bool: ...


class _BackendNode(Protocol):
    @property
    def public_ipv4(self) -> str: ...
    @property
    def mirror_listen_port(self) -> int: ...


class _BackendEntry(Protocol):
    @property
    def backend_host(self) -> str | None: ...
    @property
    def backend_port(self) -> int | None: ...


def mirror_backend(entry_point: _BackendEntry, node: _BackendNode) -> tuple[str, int]:
    """The ``(host, port)`` a mirror forwards to, the defaults applied (pure).

    An empty ``backend_host`` means ``node.public_ipv4``, an empty ``backend_port`` means
    ``node.mirror_listen_port``; each falls back on its own.
    """
    host = entry_point.backend_host or node.public_ipv4
    port = entry_point.backend_port or node.mirror_listen_port
    return host, port


def _normalize_backend_host(value: object, node: Node, settings: Settings | None) -> str | None:
    """The validated ``backend_host`` (see the module docstring); blank/``None`` is ``None``."""
    field, label = "backend_host", "Адрес узла для зеркала"
    if value is None or (isinstance(value, str) and not value.strip()):
        return None
    if not isinstance(value, str):
        raise ValidationError(f"Поле «{label}»: нужен IP-адрес", field)
    ip = _parse_usable_ip(value.strip(), field=field, label=label)
    if ip is None:
        raise ValidationError(f"Поле «{label}»: нужен IP-адрес, имя хоста не подходит", field)
    own = [node.public_ipv4]
    if node.public_ipv6:
        own.append(node.public_ipv6)
    if any(_same_ip(ip, candidate) for candidate in own):
        return str(ip)
    if is_private_backend_ip(ip):
        if settings is None:
            raise ValueError("settings is required to validate a private backend_host")
        if any(ip.version == net.version and ip in net for net in settings.net.allowed_subnets):
            return str(ip)
        subnets = ", ".join(str(net) for net in settings.net.allowed_subnets)
        raise ValidationError(
            f"Поле «{label}»: частный адрес должен быть внутри разрешённых подсетей: {subnets}",
            field,
        )
    raise ValidationError(
        f"Поле «{label}»: нужен публичный адрес этого сервера или его адрес в туннеле "
        "(частный, из разрешённых подсетей)",
        field,
    )


def _same_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address, text: str) -> bool:
    try:
        other = ipaddress.ip_address(text)
    except ValueError:
        return False
    if isinstance(other, ipaddress.IPv6Address) and other.ipv4_mapped is not None:
        other = other.ipv4_mapped
    return ip == other


def _normalize_backend_port(value: object) -> int | None:
    if value is None or (isinstance(value, str) and not value.strip()):
        return None
    return validate_port(value, field="backend_port", label="Порт узла для зеркала")


def _check_backend_pairing(kind: str, host: str | None, port: int | None) -> None:
    if kind == EntryKind.DIRECT and host is not None:
        raise ValidationError(
            "Адрес узла для зеркала указывается только для точки входа типа mirror",
            "backend_host",
        )
    if kind == EntryKind.DIRECT and port is not None:
        raise ValidationError(
            "Порт узла для зеркала указывается только для точки входа типа mirror",
            "backend_port",
        )


def _check_kind(value: object) -> str:
    if value not in tuple(member.value for member in EntryKind):
        raise ValidationError("Тип точки входа: direct или mirror", "kind")
    return str(value)


def _check_mirror_pairing(kind: str, mirror_source_ip: str | None) -> None:
    if kind == EntryKind.MIRROR and mirror_source_ip is None:
        raise ValidationError(
            "Для зеркала нужен IP, с которого оно подключается", "mirror_source_ip"
        )
    if kind == EntryKind.DIRECT and mirror_source_ip is not None:
        raise ValidationError(
            "IP зеркала указывается только для точки входа типа mirror", "mirror_source_ip"
        )


def _normalize_fields(fields: dict[str, Any]) -> dict[str, Any]:
    """Validate and normalise the given fields (only those present)."""
    out: dict[str, Any] = {}
    if "kind" in fields:
        out["kind"] = _check_kind(fields["kind"])
    if "label" in fields:
        out["label"] = clean_text(
            fields["label"], field="label", label="Название", max_len=_LABEL_MAX, required=True
        )
    if "host" in fields:
        out["host"] = normalize_host(fields["host"])
    if "port" in fields:
        out["port"] = validate_port(fields["port"], field="port", label="Порт")
    if "tls_domain" in fields:
        out["tls_domain"] = validate_hostname(
            fields["tls_domain"], field="tls_domain", label="TLS-домен"
        )
    if "mirror_source_ip" in fields:
        raw = fields["mirror_source_ip"]
        out["mirror_source_ip"] = (
            None
            if raw is None or (isinstance(raw, str) and not raw.strip())
            else normalize_mirror_source_ip(raw)
        )
    if "sort_order" in fields:
        out["sort_order"] = check_int(
            fields["sort_order"],
            field="sort_order",
            label="Порядок",
            min_value=_SORT_MIN,
            max_value=_SORT_MAX,
        )
    if "in_links" in fields:
        out["in_links"] = check_bool(fields["in_links"], field="in_links", label="В ссылках")
    if "probe_enabled" in fields:
        out["probe_enabled"] = check_bool(
            fields["probe_enabled"], field="probe_enabled", label="Проверка probe"
        )
    if "ru_blocked" in fields:
        out["ru_blocked"] = check_bool(
            fields["ru_blocked"], field="ru_blocked", label="Не работает из России"
        )
    return out


def normalize_entry_point_field(name: str, value: object) -> Any:
    """One field (``kind``, ``label``, ``host``, ``port``, ``tls_domain``, ``mirror_source_ip``,
    ``sort_order``, ``in_links``, ``probe_enabled``, ``ru_blocked``) through the validator the UI
    and the CLI use.

    Raises :class:`ValidationError`; the importer's links file uses it so that a file cannot
    carry a value the panel itself would refuse.
    """
    return _normalize_fields({name: value})[name]


def normalize_backend_host(value: object, node: Node, settings: Settings | None) -> str | None:
    """:func:`_normalize_backend_host` for callers outside this module (see the docstring there)."""
    return _normalize_backend_host(value, node, settings)


def normalize_backend_port(value: object) -> int | None:
    """``backend_port`` as stored (``None`` for blank), 1..65535 otherwise."""
    return _normalize_backend_port(value)


def check_entry_point_pairing(
    kind: str,
    mirror_source_ip: str | None,
    backend_host: str | None,
    backend_port: int | None,
) -> None:
    """The kind pairing rules: a mirror needs ``mirror_source_ip``; a direct entry point may have
    neither it nor a backend. Raises :class:`ValidationError`."""
    _check_mirror_pairing(kind, mirror_source_ip)
    _check_backend_pairing(kind, backend_host, backend_port)


async def _require_live_node(session: AsyncSession, node_id: object) -> int:
    if isinstance(node_id, bool) or not isinstance(node_id, int):
        raise ValidationError("Нода не выбрана", "node_id")
    status = (
        (await session.execute(select(Node.status).where(Node.id == node_id))).scalar_one_or_none()
        if is_row_id(node_id)
        else None
    )
    if status is None or status == NodeStatus.REMOVED:
        raise ValidationError("Нода не найдена", "node_id")
    return node_id


async def _node_row(session: AsyncSession, node_id: int) -> Node:
    node = await session.get(Node, node_id)
    if node is None:  # unreachable: the caller checked the node exists
        raise ValidationError("Нода не найдена", "node_id")
    return node


async def _ensure_address_free(
    session: AsyncSession,
    host: str,
    port: int,
    tls_domain: str,
    *,
    exclude_id: int | None = None,
) -> None:
    """:class:`Conflict` when a live entry point already has ``(host, port, tls_domain)``."""
    stmt = select(EntryPoint.id).where(
        func.lower(EntryPoint.host) == host.lower(),
        EntryPoint.port == port,
        func.lower(EntryPoint.tls_domain) == tls_domain.lower(),
        EntryPoint.retired_at.is_(None),
    )
    if exclude_id is not None:
        stmt = stmt.where(EntryPoint.id != exclude_id)
    if (await session.execute(stmt)).first() is not None:
        raise Conflict(
            f"Точка входа {host}:{port} с TLS-доменом {tls_domain} уже есть "
            "(на одном адресе можно держать несколько TLS-доменов)",
            "host",
        )


_DUPLICATE_MESSAGE: Final = "Точка входа с таким адресом, портом и TLS-доменом уже есть"


# ---------------------------------------------------------------------------
# Reads
# ---------------------------------------------------------------------------


async def get_entry_point(session: AsyncSession, entry_point_id: int) -> EntryPoint:
    """The entry point (retired ones included); :class:`NotFound` when it does not exist."""
    entry = await session.get(EntryPoint, entry_point_id) if is_row_id(entry_point_id) else None
    if entry is None:
        raise NotFound("Точка входа не найдена")
    return entry


async def list_entry_points(
    session: AsyncSession,
    *,
    node_id: int | None = None,
    include_retired: bool = False,
) -> list[EntryPointRow]:
    """Entry points ordered by ``sort_order`` then id, with node names (one query)."""
    stmt = (
        select(EntryPoint, Node)
        .join(Node, Node.id == EntryPoint.node_id)
        .order_by(EntryPoint.sort_order, EntryPoint.id)
    )
    if node_id is not None:
        stmt = stmt.where(EntryPoint.node_id == node_id if is_row_id(node_id) else false())
    if not include_retired:
        stmt = stmt.where(EntryPoint.retired_at.is_(None))
    return [
        EntryPointRow(
            id=ep.id,
            node_id=ep.node_id,
            node_name=node.name,
            kind=ep.kind,
            label=ep.label,
            host=ep.host,
            port=ep.port,
            tls_domain=ep.tls_domain,
            mirror_source_ip=ep.mirror_source_ip,
            sort_order=ep.sort_order,
            in_links=bool(ep.in_links),
            probe_enabled=bool(ep.probe_enabled),
            created_at=ep.created_at,
            updated_at=ep.updated_at,
            retired_at=ep.retired_at,
            ru_blocked=bool(ep.ru_blocked),
            backend_host=ep.backend_host,
            backend_port=ep.backend_port,
            effective_backend=(
                mirror_backend(ep, node) if ep.kind == EntryKind.MIRROR.value else None
            ),
        )
        for ep, node in (await session.execute(stmt)).all()
    ]


def user_facing_order[T: _Ordered](entries: Iterable[T]) -> list[T]:
    """``entries`` in the order users see their links: the ones not marked ``ru_blocked`` first,
    then the marked ones, each group by ``sort_order`` then id (pure; the single definition)."""
    return sorted(entries, key=lambda e: (bool(e.ru_blocked), e.sort_order, e.id))


async def list_link_entry_points(session: AsyncSession) -> list[EntryPoint]:
    """The entry points users get links for: not retired, ``in_links``, in the user-facing order.

    The order is :func:`user_facing_order`: the ones not marked "not for Russia" in ``sort_order``,
    then the marked ones in ``sort_order``. An entry point of a node that has been ``removed`` is
    left out even if nobody retired it yet (design 10.4: removing a node takes its entry points out
    of the links): a link to a host that no longer serves is worse than a missing one. Paused nodes
    keep their links (the data plane still runs).
    """
    stmt = (
        select(EntryPoint)
        .join(Node, Node.id == EntryPoint.node_id)
        .where(
            EntryPoint.retired_at.is_(None),
            EntryPoint.in_links.is_(True),
            Node.status != NodeStatus.REMOVED.value,
        )
    )
    return user_facing_order((await session.scalars(stmt)).all())


async def ordered_user_links(session: AsyncSession, secret: str) -> list[Link]:
    """The links of a user with ``secret``, in the user-facing order (:func:`user_facing_order`).

    The one function every place that shows a user his links goes through (the user page, the
    bot's "Адреса прокси", the links of e-mails, the preview): they cannot disagree on the order.
    Each :class:`~mtpanel.links.Link` carries ``ru_blocked``. An invalid secret yields ``[]``.
    """
    return build_links(secret, await list_link_entry_points(session))


def template_links(links: Iterable[Link]) -> list[dict[str, Any]]:
    """The ``links`` variable of message templates (``label``, ``url``, ``https_url``,
    ``ru_blocked``).

    Order is kept (feed it :func:`ordered_user_links`), so a template can print
    :data:`RU_BLOCKED_HEADING` before the first link with ``ru_blocked``.
    """
    return [
        {
            "label": link.label,
            "url": link.url,
            "https_url": link.web_url,
            "ru_blocked": link.ru_blocked,
        }
        for link in links
    ]


async def preview_links(session: AsyncSession, *, secret: str = SAMPLE_SECRET) -> list[Link]:
    """The links a user would get right now, built with a fake ``secret``.

    For the entry-point screen ("what will the users see"): it is :func:`ordered_user_links`
    with a sample secret, so the preview cannot drift from the real links. Pass a real secret
    only if you mean to show it.
    """
    return await ordered_user_links(session, secret)


# ---------------------------------------------------------------------------
# Writes
# ---------------------------------------------------------------------------


async def create_entry_point(
    session: AsyncSession,
    *,
    actor: str,
    node_id: int,
    kind: str,
    label: str,
    host: str,
    tls_domain: str,
    port: int = 443,
    mirror_source_ip: str | None = None,
    backend_host: str | None = None,
    backend_port: int | None = None,
    sort_order: int | None = None,
    in_links: bool = True,
    probe_enabled: bool = True,
    ru_blocked: bool = False,
    settings: Settings | None = None,
    clock: Clock | None = None,
) -> EntryPoint:
    """Add an entry point; the caller commits.

    ``backend_host`` / ``backend_port`` (mirrors only, see the module docstring) need
    ``settings`` when ``backend_host`` is a private (tunnel) address.

    ``sort_order=None`` appends after the current last non-retired entry point
    (:data:`SORT_STEP` apart). Raises :class:`ValidationError` (a field is malformed, the node
    is missing or removed, the mirror/direct pairing is violated) or :class:`Conflict` (the
    ``(host, port, tls_domain)`` triple is used by a non-retired entry point).
    """
    now = now_ts(clock)
    values = _normalize_fields(
        {
            "kind": kind,
            "label": label,
            "host": host,
            "port": port,
            "tls_domain": tls_domain,
            "mirror_source_ip": mirror_source_ip,
            "in_links": in_links,
            "probe_enabled": probe_enabled,
            "ru_blocked": ru_blocked,
            **({} if sort_order is None else {"sort_order": sort_order}),
        }
    )
    _check_mirror_pairing(values["kind"], values["mirror_source_ip"])
    node = await _require_live_node(session, node_id)
    host_value = _normalize_backend_host(backend_host, await _node_row(session, node), settings)
    port_value = _normalize_backend_port(backend_port)
    _check_backend_pairing(values["kind"], host_value, port_value)
    if host_value is not None:
        values["backend_host"] = host_value
    if port_value is not None:
        values["backend_port"] = port_value
    await _ensure_address_free(session, values["host"], values["port"], values["tls_domain"])
    if sort_order is None:
        last = (
            await session.execute(
                select(func.max(EntryPoint.sort_order)).where(EntryPoint.retired_at.is_(None))
            )
        ).scalar_one()
        values["sort_order"] = SORT_STEP if last is None else last + SORT_STEP
    entry = EntryPoint(node_id=node, created_at=now, updated_at=now, **values)
    await add_or_conflict(session, entry, message=_DUPLICATE_MESSAGE, field="host")
    await audit.record(
        session,
        actor=actor,
        action="entry_point.create",
        entity_type="entry_point",
        entity_id=entry.id,
        summary=f"Добавлена точка входа «{entry.label}» ({entry.host}:{entry.port})",
        diff={"node_id": node, **values},
        now=now,
    )
    return entry


async def update_entry_point(
    session: AsyncSession,
    entry_point_id: int,
    *,
    actor: str,
    settings: Settings | None = None,
    clock: Clock | None = None,
    **fields: Any,
) -> EntryPoint:
    """Change fields of a non-retired entry point; the caller commits.

    Accepted: ``node_id``, ``kind``, ``label``, ``host``, ``port``, ``tls_domain``,
    ``mirror_source_ip``, ``backend_host``, ``backend_port`` (``None`` or blank clears them;
    ``settings`` is needed to set a private ``backend_host``), ``sort_order``, ``in_links``,
    ``probe_enabled``, ``ru_blocked``. Only the given fields
    are validated; the kind / ``mirror_source_ip`` pairing is checked on the merged result, so
    switching ``kind`` needs the matching ``mirror_source_ip`` in the same call. No-op calls
    write nothing. A retired entry point cannot be edited (:class:`Conflict`).
    """
    entry = await _load_for_write(session, entry_point_id)
    unknown = sorted(set(fields) - _UPDATABLE)
    if unknown:
        raise ValidationError(f"Поле «{unknown[0]}» нельзя изменить", unknown[0])
    new = _normalize_fields(fields)
    if "node_id" in fields:
        new["node_id"] = await _require_live_node(session, fields["node_id"])
    node_row = await _node_row(session, new.get("node_id", entry.node_id))
    if "backend_host" in fields:
        new["backend_host"] = _normalize_backend_host(fields["backend_host"], node_row, settings)
    elif "node_id" in new and new["node_id"] != entry.node_id and entry.backend_host:
        # the server changed: the stored backend must be valid for the new one
        _normalize_backend_host(entry.backend_host, node_row, settings)
    if "backend_port" in fields:
        new["backend_port"] = _normalize_backend_port(fields["backend_port"])
    changes = {key: value for key, value in new.items() if getattr(entry, key) != value}
    if not changes:
        return entry
    _check_mirror_pairing(
        changes.get("kind", entry.kind),
        changes.get("mirror_source_ip", entry.mirror_source_ip),
    )
    _check_backend_pairing(
        changes.get("kind", entry.kind),
        changes.get("backend_host", entry.backend_host),
        changes.get("backend_port", entry.backend_port),
    )
    if "host" in changes or "port" in changes or "tls_domain" in changes:
        await _ensure_address_free(
            session,
            changes.get("host", entry.host.lower()),
            changes.get("port", entry.port),
            changes.get("tls_domain", entry.tls_domain),
            exclude_id=entry.id,
        )
    now = now_ts(clock)
    diff = {key: {"from": getattr(entry, key), "to": value} for key, value in changes.items()}
    async with unique_guard(session, message=_DUPLICATE_MESSAGE, field="host"):
        for key, value in changes.items():
            setattr(entry, key, value)
        entry.updated_at = now
    await audit.record(
        session,
        actor=actor,
        action="entry_point.update",
        entity_type="entry_point",
        entity_id=entry.id,
        summary=f"Изменена точка входа «{entry.label}»: {', '.join(sorted(changes))}",
        diff=diff,
        now=now,
    )
    return entry


async def retire_entry_point(
    session: AsyncSession,
    entry_point_id: int,
    *,
    actor: str,
    clock: Clock | None = None,
) -> EntryPoint:
    """Retire an entry point: it leaves links and probe targets and frees its address.

    The address is the ``(host, port, tls_domain)`` triple.

    The row is kept (probe history refers to it). Retiring twice is a :class:`Conflict`.
    """
    entry = await _load_for_write(session, entry_point_id)
    now = now_ts(clock)
    entry.retired_at = now
    entry.updated_at = now
    await session.flush()
    await audit.record(
        session,
        actor=actor,
        action="entry_point.retire",
        entity_type="entry_point",
        entity_id=entry.id,
        summary=f"Выведена из работы точка входа «{entry.label}» ({entry.host}:{entry.port})",
        diff={"retired_at": now, "host": entry.host, "port": entry.port},
        now=now,
    )
    return entry


async def reorder_entry_points(
    session: AsyncSession,
    *,
    actor: str,
    ordered_ids: Sequence[int],
    clock: Clock | None = None,
) -> list[EntryPointRow]:
    """Set the display order of the non-retired entry points; returns the new listing.

    ``ordered_ids`` must be *exactly* the ids of the non-retired entry points (each once): a
    stale screen (an entry point was added or retired meanwhile) is a :class:`ValidationError`
    rather than a silently half-applied order. ``sort_order`` becomes :data:`SORT_STEP`,
    ``2 * SORT_STEP``... in the given order; rows whose value does not change are not touched,
    and an unchanged order writes no audit row.
    """
    if isinstance(ordered_ids, str | bytes) or not isinstance(ordered_ids, Sequence):
        raise ValidationError("Нужен список идентификаторов точек входа", "ordered_ids")
    ids = list(ordered_ids)
    if not all(is_row_id(entry_id) for entry_id in ids):
        raise ValidationError("Список точек входа изменился: обновите страницу", "ordered_ids")
    live = list(
        (
            await session.execute(
                select(EntryPoint)
                .where(EntryPoint.retired_at.is_(None))
                .execution_options(populate_existing=True)
            )
        ).scalars()
    )
    by_id = {entry.id: entry for entry in live}
    if len(set(ids)) != len(ids) or set(ids) != set(by_id):
        raise ValidationError("Список точек входа изменился: обновите страницу", "ordered_ids")
    now = now_ts(clock)
    moved: dict[int, dict[str, int]] = {}
    for position, entry_id in enumerate(ids, start=1):
        entry = by_id[entry_id]
        target = position * SORT_STEP
        if entry.sort_order != target:
            moved[entry_id] = {"from": entry.sort_order, "to": target}
            entry.sort_order = target
            entry.updated_at = now
    if moved:
        await session.flush()
        await audit.record(
            session,
            actor=actor,
            action="entry_point.reorder",
            entity_type="entry_point",
            summary="Изменён порядок точек входа",
            diff={"order": ids, "moved": {str(key): value for key, value in moved.items()}},
            now=now,
        )
    return await list_entry_points(session)


async def set_entry_order(
    session: AsyncSession,
    *,
    ids: Sequence[int],
    actor: str,
    clock: Clock | None = None,
) -> list[EntryPointRow]:
    """Put the listed entry points first, in the given order; the others follow in their old order.

    Unlike :func:`reorder_entry_points` the list need not be complete: the non-retired entry
    points that are not listed keep their relative order (``sort_order`` then id) after the listed
    ones. Every id must be a non-retired entry point and appear once, otherwise
    :class:`ValidationError` (naming the id) and nothing is written. Returns the new listing.
    """
    listed = list(ids)
    if not listed:
        raise ValidationError("Укажите хотя бы одну точку входа", "ids")
    if len(set(listed)) != len(listed):
        dup = next(i for i in listed if listed.count(i) > 1)
        raise ValidationError(f"Точка входа {dup} указана дважды", "ids")
    live = [row.id for row in await list_entry_points(session)]
    for entry_id in listed:
        if not is_row_id(entry_id) or entry_id not in live:
            raise ValidationError(
                f"Точка входа {entry_id} не найдена или выведена из работы", "ids"
            )
    rest = [entry_id for entry_id in live if entry_id not in set(listed)]
    return await reorder_entry_points(
        session, actor=actor, ordered_ids=[*listed, *rest], clock=clock
    )


async def move_entry_point(
    session: AsyncSession,
    entry_point_id: int,
    *,
    direction: Literal["up", "down"],
    actor: str,
    scope: Literal["server", "global"] = "server",
    clock: Clock | None = None,
) -> bool:
    """Swap an entry point with its neighbour one step ``up`` or ``down``; ``False`` at the edge.

    The neighbour is computed here from the live set inside the caller's transaction, so a stale
    page cannot write a stale order. The two entries exchange their positions in the global
    ``sort_order``; every other entry keeps its place (the whole order is rewritten through
    :func:`reorder_entry_points`, so the audit row is ``entry_point.reorder``).

    * ``scope="server"``: the neighbour is the adjacent non-retired entry point *of the same
      server* (the per-server screen groups by server).
    * ``scope="global"``: the neighbour is the adjacent entry in the list users see
      (:func:`list_link_entry_points`, i.e. :func:`user_facing_order`) *with the same
      ``ru_blocked`` mark*: a marked link is always shown after the unmarked ones, so a swap across
      that border would change nothing visible, and it is an edge instead. The entry point must be
      in that list (``in_links``, not on a removed server), otherwise :class:`ValidationError`.

    Raises :class:`NotFound` / :class:`Conflict` for an unknown / retired entry point.
    """
    if direction not in ("up", "down"):
        raise ValidationError("Неизвестное направление перемещения", "direction")
    target = await _load_for_write(session, entry_point_id)
    live = [row for row in await list_entry_points(session) if row.retired_at is None]
    order = [row.id for row in live]
    if scope == "global":
        shown = await list_link_entry_points(session)
        ids = [entry.id for entry in shown]
        if entry_point_id not in ids:
            raise ValidationError("Точка входа не показывается пользователям", "id")
        marked = {entry.id: bool(entry.ru_blocked) for entry in shown}
        group = [i for i in ids if marked[i] == marked[entry_point_id]]
    else:
        group = [row.id for row in live if row.node_id == target.node_id]
    neighbour = group.index(entry_point_id) + (-1 if direction == "up" else 1)
    if not 0 <= neighbour < len(group):
        return False
    i, j = order.index(entry_point_id), order.index(group[neighbour])
    order[i], order[j] = order[j], order[i]
    await reorder_entry_points(session, actor=actor, ordered_ids=order, clock=clock)
    return True


async def _load_for_write(session: AsyncSession, entry_point_id: int) -> EntryPoint:
    entry = (
        (
            await session.execute(
                select(EntryPoint)
                .where(EntryPoint.id == entry_point_id)
                .execution_options(populate_existing=True)
            )
        ).scalar_one_or_none()
        if is_row_id(entry_point_id)
        else None
    )
    if entry is None:
        raise NotFound("Точка входа не найдена")
    if entry.retired_at is not None:
        raise Conflict("Точка входа уже выведена из работы")
    return entry
