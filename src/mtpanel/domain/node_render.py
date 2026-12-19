"""Rendering of a node's two telemt config files (design 10.3).

``render_node_config``
    The root-owned ``/etc/telemt/telemt.toml`` from ``deploy/node/telemt.toml.j2``: its first line
    is exactly ``include = "access/access.toml"`` (no comment: telemt expands ``include`` textually,
    line by line, and a comment would become part of the path), it has no comments, no
    ``metrics_listen`` and no ``extra_toml``, ``proxy_protocol_trusted_cidrs`` is always an
    explicit list (``/32`` for IPv4, ``/128`` for IPv6; an empty list rejects every PROXY header,
    a missing key would trust ``0.0.0.0/0``), the PROXY-protocol listeners exist only when a
    mirror does (one per distinct effective ``(bind address, port)`` of the live mirrors: the
    mirror's ``backend_host`` when it is a private tunnel address, else every address, and its
    effective backend port; see :func:`mtpanel.domain.entry_points.mirror_backend`), and
    ``client_mss`` only when it is set. The direct listener is written explicitly: telemt creates
    its implicit listeners only while no ``[[server.listeners]]`` exists.
``render_access_toml``
    The telemt-owned ``access/access.toml``: all eight ``[access.*]`` tables, even empty ones
    (a mutation of an undeclared table fails on the node with ``config_patch_not_atomic``/EACCES).
    Its only sensitive content is the user secrets and ad tags; neither is logged nor shown by
    ``repr``. Keys are always written quoted (``"include" = ...`` could never be mistaken for
    the include directive), and the user name ``include`` is refused anyway because telemt itself
    rewrites the tables with bare keys.
``diff_config``
    A unified diff of two config texts with ``auth_header`` and all secrets masked, for the UI
    confirmation.

Safety
------
Every value that comes from the database is validated (addresses through ``ipaddress``, ports,
host names, the ``api_auth`` charset) and written through an explicit TOML string escaper, so a
hostile value cannot add keys, tables or lines. The template runs in a Jinja sandbox with
``StrictUndefined`` and autoescape off. After rendering, the result is checked again: the include
rule, a parse with tomlkit, the presence of all eight tables, no ``access*`` in the root file,
explicit trusted CIDRs, and a comparison of the parsed documents with the intended values. Any
failure raises :class:`RenderError`; the error text never contains a secret, an ``api_auth`` or a
config line.
"""

from __future__ import annotations

import difflib
import hashlib
import ipaddress
import os
import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from functools import cache
from pathlib import Path
from typing import Any, Final, Protocol

import tomlkit
from jinja2 import StrictUndefined
from jinja2.exceptions import TemplateError
from jinja2.sandbox import SandboxedEnvironment
from tomlkit.exceptions import TOMLKitError

from mtpanel.crypto import secret_fingerprint
from mtpanel.domain.desired import Absent, Desired
from mtpanel.domain.entry_points import is_private_backend_ip, mirror_backend
from mtpanel.domain.errors import ValidationError
from mtpanel.domain.ipnorm import normalize_ip
from mtpanel.domain.nodes import validate_hostname
from mtpanel.timeutil import to_telemt_rfc3339

__all__ = [
    "ACCESS_TABLES",
    "INCLUDE_LINE",
    "AccessUser",
    "MirrorLike",
    "NodeLike",
    "RenderError",
    "RenderedAccess",
    "RenderedConfig",
    "diff_config",
    "load_template",
    "mask_config",
    "render_access_toml",
    "render_node_config",
    "toml_string",
    "verify_pair",
]

#: The eight tables the telemt API writes, in file order.
ACCESS_TABLES: Final = (
    "users",
    "user_enabled",
    "user_expirations",
    "user_ad_tags",
    "user_max_tcp_conns",
    "user_data_quota",
    "user_rate_limits",
    "user_max_unique_ips",
)
INCLUDE_LINE: Final = 'include = "access/access.toml"'

_INCLUDE_FIRST_RE: Final = re.compile(r'\Ainclude = "access/access\.toml"\n')
_INCLUDE_ANY_RE: Final = re.compile(r"^\s*include\b", re.MULTILINE)
_USERNAME_RE: Final = re.compile(r"[A-Za-z0-9_.-]{1,64}")
_MSS_RE: Final = re.compile(r"[A-Za-z0-9._-]{1,32}")
_I64_MAX: Final = 2**63 - 1  # TOML integers are signed 64-bit
_MAX_CONNECTIONS: Final = 2**31 - 1
_API_AUTH_MIN: Final = 8
_API_AUTH_MAX: Final = 512


class RenderError(Exception):
    """A config could not be rendered safely (the text never holds a secret or a config line)."""


class NodeLike(Protocol):
    """The columns of ``nodes`` the template needs (a ``Node`` row satisfies it)."""

    @property
    def listen_port(self) -> int: ...
    @property
    def mirror_listen_port(self) -> int: ...
    @property
    def api_port(self) -> int: ...
    @property
    def public_ipv4(self) -> str: ...
    @property
    def tls_domain(self) -> str: ...
    @property
    def client_mss(self) -> str | None: ...
    @property
    def use_middle_proxy(self) -> bool: ...
    @property
    def max_connections(self) -> int: ...


class MirrorLike(Protocol):
    """The columns of ``entry_points`` of a mirror (an ``EntryPoint`` row satisfies it)."""

    @property
    def kind(self) -> str: ...
    @property
    def mirror_source_ip(self) -> str | None: ...
    @property
    def backend_host(self) -> str | None: ...
    @property
    def backend_port(self) -> int | None: ...
    @property
    def tls_domain(self) -> str: ...
    @property
    def retired_at(self) -> int | None: ...


@dataclass(frozen=True, slots=True)
class RenderedConfig:
    """The root file; ``root_toml`` holds the node's ``auth_header`` and is hidden from ``repr``."""

    root_toml: str = field(repr=False)
    root_sha: str


@dataclass(frozen=True, slots=True)
class RenderedAccess:
    """``access.toml`` (secrets inside, hidden from ``repr``) and ``user_id -> users.rev``."""

    text: str = field(repr=False)
    sha: str
    rev_map: Mapping[int, int]


@dataclass(frozen=True, slots=True)
class AccessUser:
    """One user of the snapshot: its id, ``users.rev`` at snapshot time and desired state.

    ``Absent`` users are not written but stay in ``rev_map``, so the caller can mark them applied
    (the node correctly has no such user).
    """

    user_id: int
    username: str
    rev: int
    state: Desired


# ---------------------------------------------------------------------------
# TOML value writers (the only way a value reaches the output)
# ---------------------------------------------------------------------------

_ESCAPES: Final = {
    '"': '\\"',
    "\\": "\\\\",
    "\b": "\\b",
    "\t": "\\t",
    "\n": "\\n",
    "\f": "\\f",
    "\r": "\\r",
}


def toml_string(value: str) -> str:
    """A TOML basic string (with quotes) that parses back to exactly ``value``.

    Quotes, backslashes and control characters are escaped; lone surrogates (not encodable) are
    refused.
    """
    if not isinstance(value, str):
        raise RenderError("a template value is not a string")
    out = ['"']
    for ch in value:
        code = ord(ch)
        if ch in _ESCAPES:
            out.append(_ESCAPES[ch])
        elif code < 0x20 or code == 0x7F:
            out.append(f"\\u{code:04X}")
        elif 0xD800 <= code <= 0xDFFF:
            raise RenderError("a template value is not valid Unicode")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def _toml_list(values: Iterable[str]) -> str:
    return "[" + ", ".join(toml_string(v) for v in values) + "]"


def _toml_bool(value: object) -> str:
    if not isinstance(value, bool):
        raise RenderError("a template value is not a boolean")
    return "true" if value else "false"


# ---------------------------------------------------------------------------
# Validation of the database values
# ---------------------------------------------------------------------------


def _port(value: object, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 65535:
        raise RenderError(f"{name} must be a TCP port (1..65535)")
    return value


def _hostname(value: object, name: str) -> str:
    try:
        text = validate_hostname(value, field=name, label=name)
    except ValidationError:
        raise RenderError(f"{name} is not a valid host name") from None
    if text != value:
        raise RenderError(f"{name} is not a normalised (lowercase) host name")
    return text


def _public_ipv4(value: object) -> str:
    try:
        ip = ipaddress.IPv4Address(value) if isinstance(value, str) else None
    except ValueError:
        ip = None
    if ip is None or str(ip) != value or ip.is_unspecified or ip.is_loopback or ip.is_multicast:
        raise RenderError("public_ipv4 must be a routable IPv4 address")
    return str(ip)


def _cidr(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> str:
    return f"{ip}/{ip.max_prefixlen}"


def _hub_ip(value: object) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    try:
        ip = ipaddress.ip_address(value) if isinstance(value, str) else None
    except ValueError:
        ip = None
    if ip is None or "%" in str(value) or ip.is_unspecified or ip.is_multicast:
        raise RenderError("hub_awg_ip must be a unicast IP address")
    return ip


def _api_auth(value: object) -> str:
    # The message never contains the value.
    if not (
        isinstance(value, str)
        and _API_AUTH_MIN <= len(value) <= _API_AUTH_MAX
        and all(0x20 <= ord(c) <= 0x7E for c in value)
        and '"' not in value
        and "\\" not in value
        and value == value.strip()
    ):
        raise RenderError(
            f"api_auth must be {_API_AUTH_MIN}..{_API_AUTH_MAX} printable ASCII characters "
            "without quotes, backslashes or edge whitespace"
        )
    return value


def _mirror_inputs(
    mirrors: Sequence[MirrorLike],
) -> tuple[list[str], list[str]]:
    """``(sorted unique source CIDRs, sorted unique tls domains)`` of the active mirrors."""
    cidrs: set[str] = set()
    domains: set[str] = set()
    for mirror in mirrors:
        if mirror.kind != "mirror":
            raise RenderError("an entry point that is not a mirror was passed as a mirror")
        if mirror.retired_at is not None:
            continue
        source = normalize_ip(mirror.mirror_source_ip) if mirror.mirror_source_ip else None
        if source is None:
            raise RenderError("a mirror has no valid source IP (it could not be trusted)")
        ip = ipaddress.ip_address(source)
        if ip.is_unspecified or ip.is_multicast or ip.is_loopback:
            raise RenderError("a mirror source IP must be a unicast address")
        cidrs.add(_cidr(ip))
        domains.add(_hostname(mirror.tls_domain, "mirror tls_domain"))
    return sorted(cidrs, key=_cidr_key), sorted(domains)


_WILDCARDS: Final = ("0.0.0.0", "::")  # noqa: S104 - "every address"


def _mirror_listeners(node: NodeLike, mirrors: Sequence[MirrorLike]) -> list[dict[str, Any]]:
    """The distinct ``{ip, port}`` PROXY-protocol listeners of the live mirrors, stable order.

    The bind address is the effective backend host when it is a private (tunnel) address that is
    not the node's own public address, otherwise "every address" (``0.0.0.0``, or ``::`` for an
    IPv6 backend address).
    """
    pairs: set[tuple[str, int]] = set()
    for mirror in mirrors:
        if mirror.retired_at is not None:
            continue
        host, port = mirror_backend(mirror, node)
        _port(port, "mirror backend port")
        try:
            ip = ipaddress.ip_address(host) if isinstance(host, str) else None
        except ValueError:
            ip = None
        if (
            ip is None
            or str(ip) != host
            or ip.is_unspecified
            or ip.is_loopback
            or ip.is_multicast
            or ip.is_link_local
        ):
            raise RenderError("a mirror backend address must be a normalised unicast IP address")
        private = is_private_backend_ip(ip) and host != node.public_ipv4
        bind = host if private else _WILDCARDS[ip.version == 6]
        pairs.add((bind, port))

    def order(pair: tuple[str, int]) -> tuple[int, int, int]:
        ip = ipaddress.ip_address(pair[0])
        return (ip.version, int(ip), pair[1])

    return [{"ip": ip, "port": port} for ip, port in sorted(pairs, key=order)]


def _check_ports(listen_port: int, api_port: int, listeners: Sequence[Mapping[str, Any]]) -> None:
    """The direct listener, the API and the mirror listeners must not collide on a socket.

    The direct listener and the API bind every address, so no mirror listener may use their
    numbers; one mirror port is never bound on "every address" and on a specific one at once
    (``EADDRINUSE``).
    """
    if listen_port == api_port or any(
        item["port"] in (listen_port, api_port) for item in listeners
    ):
        raise RenderError("listen_port, api_port and mirror_listen_port must differ")
    wildcard_ports = {item["port"] for item in listeners if item["ip"] in _WILDCARDS}
    if any(item["ip"] not in _WILDCARDS and item["port"] in wildcard_ports for item in listeners):
        raise RenderError("a mirror port is bound on every address and on a tunnel address at once")


def _cidr_key(cidr: str) -> tuple[int, int]:
    ip = ipaddress.ip_address(cidr.split("/", 1)[0])
    return (ip.version, int(ip))


# ---------------------------------------------------------------------------
# Template
# ---------------------------------------------------------------------------


def _default_template_path() -> Path:
    override = os.environ.get("MTPANEL_NODE_ASSETS_DIR")
    base = Path(override) if override else Path(__file__).resolve().parents[3] / "deploy" / "node"
    return base / "telemt.toml.j2"


@cache
def _read_template(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise RenderError(
            f"cannot read the config template ({type(exc).__name__}); run from a repository "
            "checkout or set MTPANEL_NODE_ASSETS_DIR to deploy/node"
        ) from None


def load_template(path: Path | None = None) -> str:
    """The text of ``deploy/node/telemt.toml.j2`` (cached per path)."""
    return _read_template(path if path is not None else _default_template_path())


def _environment() -> SandboxedEnvironment:
    env = SandboxedEnvironment(
        autoescape=False,
        undefined=StrictUndefined,
        trim_blocks=True,
        lstrip_blocks=True,
        keep_trailing_newline=True,
    )
    env.filters.clear()
    env.filters.update({"tstr": toml_string, "tlist": _toml_list, "tbool": _toml_bool})
    return env


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


# ---------------------------------------------------------------------------
# Root file
# ---------------------------------------------------------------------------


def render_node_config(
    node: NodeLike,
    mirrors: Sequence[MirrorLike],
    hub_awg_ip: str,
    api_auth: str,
    *,
    template: str | None = None,
) -> RenderedConfig:
    """Render the root ``telemt.toml`` of ``node`` (see the module docstring).

    ``mirrors`` are the node's mirror entry points (retired ones are ignored); ``hub_awg_ip`` is
    the control VM's AWG address that may call the telemt API; ``api_auth`` is the plaintext
    ``auth_header``. ``template`` overrides the template text (tests). Raises
    :class:`RenderError`.
    """
    listen_port = _port(node.listen_port, "listen_port")
    api_port = _port(node.api_port, "api_port")
    _port(node.mirror_listen_port, "mirror_listen_port")
    cidrs, mirror_domains = _mirror_inputs(mirrors)
    has_mirrors = bool(cidrs)
    listeners = _mirror_listeners(node, mirrors)
    _check_ports(listen_port, api_port, listeners)
    max_connections = node.max_connections
    if (
        isinstance(max_connections, bool)
        or not isinstance(max_connections, int)
        or not 1 <= max_connections <= _MAX_CONNECTIONS
    ):
        raise RenderError("max_connections must be an integer in 1..2147483647")
    if not isinstance(node.use_middle_proxy, bool):
        raise RenderError("use_middle_proxy must be a boolean")
    mss = node.client_mss
    if mss is not None and (not isinstance(mss, str) or (mss and not _MSS_RE.fullmatch(mss))):
        raise RenderError("client_mss must be a short token of letters, digits, '.', '_' or '-'")
    hub = _hub_ip(hub_awg_ip)
    ctx: dict[str, Any] = {
        "use_middle_proxy": node.use_middle_proxy,
        "listen_port": listen_port,
        "max_connections": max_connections,
        "mirror_cidrs": cidrs,
        "client_mss": mss or None,
        "api_listen": f"0.0.0.0:{api_port}",
        "api_whitelist": [_cidr(hub), "127.0.0.1/32"],
        "api_auth": _api_auth(api_auth),
        "public_ipv4": _public_ipv4(node.public_ipv4),
        "has_mirrors": has_mirrors,
        "mirror_listeners": listeners,
        "tls_domain": _hostname(node.tls_domain, "tls_domain"),
        "mirror_domains": mirror_domains,
    }
    source = template if template is not None else load_template()
    try:
        text = _environment().from_string(source).render(**ctx)
    except TemplateError as exc:
        raise RenderError(f"the config template failed ({type(exc).__name__})") from None
    _check_root(text, ctx)
    return RenderedConfig(root_toml=text, root_sha=_sha(text))


def _expected_root(ctx: Mapping[str, Any]) -> dict[str, Any]:
    listeners: list[dict[str, Any]] = [
        {
            "ip": "0.0.0.0",  # noqa: S104 - what the template renders
            "port": ctx["listen_port"],
            "proxy_protocol": False,
            "announce": ctx["public_ipv4"],
        }
    ]
    if ctx["has_mirrors"]:
        listeners.extend(
            {"ip": listener["ip"], "port": listener["port"], "proxy_protocol": True}
            for listener in ctx["mirror_listeners"]
        )
    server: dict[str, Any] = {
        "port": ctx["listen_port"],
        "max_connections": ctx["max_connections"],
        "proxy_protocol": False,
        "proxy_protocol_header_timeout_ms": 500,
        "proxy_protocol_trusted_cidrs": list(ctx["mirror_cidrs"]),
    }
    if ctx["client_mss"]:
        server["client_mss"] = ctx["client_mss"]
    server["api"] = {
        "enabled": True,
        "listen": ctx["api_listen"],
        "whitelist": list(ctx["api_whitelist"]),
        "auth_header": ctx["api_auth"],
        "read_only": False,
    }
    server["listeners"] = listeners
    return {
        "include": "access/access.toml",
        "general": {
            "use_middle_proxy": ctx["use_middle_proxy"],
            "modes": {"classic": False, "secure": False, "tls": True},
            "links": {"show": []},
        },
        "server": server,
        "censorship": {
            "tls_domain": ctx["tls_domain"],
            "tls_domains": list(ctx["mirror_domains"]),
            "mask": True,
            "tls_emulation": True,
            "tls_front_dir": "/var/lib/telemt/tlsfront",
        },
    }


def _check_include(text: str) -> None:
    if _INCLUDE_FIRST_RE.match(text) is None:
        raise RenderError('the first line must be exactly: include = "access/access.toml"')
    if _INCLUDE_ANY_RE.search(text, text.index("\n") + 1) is not None:
        raise RenderError("a line other than the first starts with 'include'")


def _check_root(text: str, ctx: Mapping[str, Any]) -> None:
    _check_include(text)
    try:
        doc = tomlkit.parse(text).unwrap()
    except TOMLKitError:
        raise RenderError("the rendered root config is not valid TOML") from None
    if any(key.startswith("access") for key in doc):
        raise RenderError("the root config must not hold access tables")
    cidrs = doc.get("server", {}).get("proxy_protocol_trusted_cidrs")
    if not isinstance(cidrs, list):
        raise RenderError("proxy_protocol_trusted_cidrs must be set explicitly")
    for cidr in cidrs:
        if not isinstance(cidr, str) or not re.fullmatch(r".+/(32|128)", cidr):
            raise RenderError("proxy_protocol_trusted_cidrs must hold /32 and /128 entries only")
    if doc != _expected_root(ctx):
        raise RenderError("the rendered root config differs from the intended values")


# ---------------------------------------------------------------------------
# Access file
# ---------------------------------------------------------------------------


def _check_user(user: AccessUser) -> None:
    if isinstance(user.user_id, bool) or not isinstance(user.user_id, int):
        raise RenderError("user_id must be an integer")
    if isinstance(user.rev, bool) or not isinstance(user.rev, int) or user.rev < 0:
        raise RenderError(f"user {user.user_id}: rev must be a non-negative integer")
    name = user.username
    if not isinstance(name, str) or not _USERNAME_RE.fullmatch(name):
        raise RenderError(f"user {user.user_id}: the user name is not valid")
    if name == "include":
        raise RenderError(f"user {user.user_id}: the user name 'include' is not allowed")


def _int_value(user: AccessUser, field_name: str, value: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= _I64_MAX:
        raise RenderError(f"user {user.user_id}: {field_name} does not fit a TOML integer")
    return value


def render_access_toml(users: Sequence[AccessUser]) -> RenderedAccess:
    """Render ``access/access.toml`` for a snapshot of ``users`` (see the module docstring).

    Users are written sorted by name; ``rev_map`` maps every given ``user_id`` (``Absent`` ones
    included) to its ``rev``. Duplicate ids or names raise :class:`RenderError`.
    """
    seen_ids: set[int] = set()
    seen_names: set[str] = set()
    rev_map: dict[int, int] = {}
    for user in users:
        _check_user(user)
        if user.user_id in seen_ids or user.username in seen_names:
            raise RenderError(f"user {user.user_id}: duplicate user id or name")
        seen_ids.add(user.user_id)
        seen_names.add(user.username)
        rev_map[user.user_id] = user.rev
    tables: dict[str, list[tuple[str, str, Any]]] = {name: [] for name in ACCESS_TABLES}
    for user in sorted(users, key=lambda u: u.username):
        state = user.state
        if isinstance(state, Absent):
            continue
        key = user.username
        tables["users"].append((key, toml_string(state.secret), state.secret))
        if not state.enabled:
            tables["user_enabled"].append((key, "false", False))
        if state.expiration is not None:
            stamp = to_telemt_rfc3339(state.expiration)
            tables["user_expirations"].append((key, toml_string(stamp), stamp))
        lim = state.limits
        if lim.user_ad_tag is not None:
            tables["user_ad_tags"].append((key, toml_string(lim.user_ad_tag), lim.user_ad_tag))
        for table, value, name in (
            ("user_max_tcp_conns", lim.max_tcp_conns, "max_tcp_conns"),
            ("user_data_quota", lim.data_quota_bytes, "data_quota_bytes"),
            ("user_max_unique_ips", lim.max_unique_ips, "max_unique_ips"),
        ):
            if value is not None:
                num = _int_value(user, name, value)
                tables[table].append((key, str(num), num))
        if lim.rate_limit_up_bps is not None or lim.rate_limit_down_bps is not None:
            up = _int_value(user, "rate_limit_up_bps", lim.rate_limit_up_bps or 0)
            down = _int_value(user, "rate_limit_down_bps", lim.rate_limit_down_bps or 0)
            tables["user_rate_limits"].append(
                (key, f"{{ up_bps = {up}, down_bps = {down} }}", {"up_bps": up, "down_bps": down})
            )
    chunks: list[str] = []
    expected: dict[str, dict[str, Any]] = {}
    for name in ACCESS_TABLES:
        lines = [f"[access.{name}]"]
        expected[name] = {}
        for key, literal, py in tables[name]:
            lines.append(f"{toml_string(key)} = {literal}")
            expected[name][key] = py
        chunks.append("\n".join(lines) + "\n")
    text = "\n".join(chunks)
    _check_access(text, expected)
    return RenderedAccess(text=text, sha=_sha(text), rev_map=rev_map)


def _check_access(text: str, expected: Mapping[str, Mapping[str, Any]]) -> None:
    if _INCLUDE_ANY_RE.search(text) is not None:
        raise RenderError("a line of the access file starts with 'include'")
    try:
        doc = tomlkit.parse(text).unwrap()
    except TOMLKitError:
        raise RenderError("the rendered access file is not valid TOML") from None
    access = doc.get("access")
    if not isinstance(access, dict) or set(doc) != {"access"}:
        raise RenderError("the access file must hold the access tables only")
    if set(access) != set(ACCESS_TABLES):
        raise RenderError("the access file must declare all eight access tables")
    if access != {name: dict(table) for name, table in expected.items()}:
        raise RenderError("the rendered access file differs from the intended values")
    if not text.endswith("\n"):
        raise RenderError("the access file must end with a newline")


def verify_pair(root_toml: str, access_text: str) -> None:
    """Check that telemt's textual ``include`` expansion of the two files is one sane document.

    The access text replaces the first line of the root file. The result must parse, hold the
    eight access tables, and keep ``[general]``, ``[server]`` and ``[censorship]`` at the top
    level (no root key may fall into the last access table).
    """
    _check_include(root_toml)
    rest = root_toml.split("\n", 1)[1]
    try:
        doc = tomlkit.parse(access_text + rest).unwrap()
    except TOMLKitError:
        raise RenderError("the included result is not valid TOML") from None
    access = doc.get("access")
    if not isinstance(access, dict) or set(access) != set(ACCESS_TABLES):
        raise RenderError("the included result lacks the eight access tables")
    for section in ("general", "server", "censorship"):
        if section not in doc:
            raise RenderError(f"the included result lacks [{section}] at the top level")


# ---------------------------------------------------------------------------
# Diff for the UI
# ---------------------------------------------------------------------------

_HEADER_RE: Final = re.compile(r"^\s*\[+([^\]]+)\]+\s*(?:#.*)?$")
_KV_RE: Final = re.compile(r'^(\s*"?[^"=\s]+"?\s*=\s*)"(?:[^"\\]|\\.)*"(\s*)$')
_HEX32_RE: Final = re.compile(r"[0-9a-fA-F]{32}")
_SECRET_TABLES: Final = frozenset({"access.users", "access.user_ad_tags"})
_MASK: Final = "***"


def mask_config(text: str, extra_secrets: Iterable[str] = ()) -> str:
    """``text`` with ``auth_header``, user secrets and ad tags replaced by markers.

    A user secret or tag becomes ``<fp:XXXXXXXXXXXXXXXX>`` (its non-reversible fingerprint, so a
    rotation still shows in a diff), the ``auth_header`` becomes ``***``. Any 32-hex run left in
    any other line and every string of ``extra_secrets`` are replaced by ``***`` too.
    """
    extras = sorted({s for s in extra_secrets if s}, key=len, reverse=True)
    table = ""
    out: list[str] = []
    for line in text.split("\n"):
        header = _HEADER_RE.match(line)
        if header is not None:
            table = header.group(1).strip()
        elif _is_secret_line(line, table):
            line = _mask_value(line, table)
        out.append(_mask_loose(line, extras))
    return "\n".join(out)


def _is_secret_line(line: str, table: str) -> bool:
    if "=" not in line:
        return False
    return table in _SECRET_TABLES or line.lstrip().startswith("auth_header")


def _mask_value(line: str, table: str) -> str:
    match = _KV_RE.match(line)
    if match is None:
        return _MASK if "=" not in line else line.split("=", 1)[0] + f"= {_MASK}"
    prefix, suffix = match.groups()
    if table in _SECRET_TABLES:
        value = line[line.index("=") + 1 :].strip().strip('"')
        try:
            marker = f"<fp:{secret_fingerprint(value)}>"
        except ValueError:
            marker = _MASK
        return f'{prefix}"{marker}"{suffix}'
    return f'{prefix}"{_MASK}"{suffix}'


def _mask_loose(line: str, extras: Sequence[str]) -> str:
    for secret in extras:
        line = line.replace(secret, _MASK)
    return _HEX32_RE.sub(_MASK, line)


def diff_config(
    old_text: str,
    new_text: str,
    *,
    extra_secrets: Iterable[str] = (),
    context: int = 3,
) -> str:
    """A unified diff of two config texts with ``auth_header`` and all secrets masked.

    Both sides are masked before diffing, so no secret is ever compared into the output. An empty
    string means "no difference". ``extra_secrets`` are additional literals to hide.
    """
    extras = tuple(extra_secrets)
    old = mask_config(old_text, extras).splitlines(keepends=True)
    new = mask_config(new_text, extras).splitlines(keepends=True)
    return "".join(difflib.unified_diff(old, new, "telemt.toml", "telemt.toml (new)", n=context))
