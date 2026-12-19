"""The links file of ``mtpanel import legacy --links-file FILE``: the old panel's link list.

The production legacy config has no ``[[links]]``: the old panel builds its links from a list in
its code (direct links of nodes and *fronts*, haproxy hosts that forward to a node over a tunnel
with PROXY protocol). The links file is that list written down, one ``[[links]]`` table each::

    [[links]]
    label = "Node A"            # text, shown in the panel
    host = "192.0.2.10"         # address clients connect to (IP or hostname)
    port = 443                  # default 443
    tls_domain = "www.example.com"
    node = "node-a"             # name of an existing panel node
    kind = "direct"             # or "mirror"
    # mirrors only: mirror_source_ip (required), backend_host, backend_port (optional)
    # sort_order = 10           # optional; default is the position in the file times 10
    # in_links = true           # optional; false registers the entry point but hides it
    # ru_blocked = false        # optional; true marks the link "not for Russia": users see it
    #                           # after the others, with a note (nothing probes from Russia yet)

The file holds no secrets. Parsing is strict (unknown keys, wrong types, a duplicate
``host:port``) and *collects every problem* instead of stopping at the first one; each field goes
through the validator the panel's own forms use
(:func:`mtpanel.domain.entry_points.normalize_entry_point_field`). Checks that need the database
(the node exists, the backend address fits the node) are made by :mod:`mtpanel.importer.linksync`.
This module is pure and imports neither the planner nor the database.
"""

from __future__ import annotations

import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

from mtpanel.domain.entry_points import (
    SORT_STEP,
    check_entry_point_pairing,
    normalize_backend_port,
    normalize_entry_point_field,
)
from mtpanel.domain.errors import DomainError
from mtpanel.domain.nodes import NODE_NAME_RE
from mtpanel.importer.legacy import MAX_FILE_BYTES, LegacyParseError, safe_name

__all__ = [
    "LINK_KEYS",
    "LinkSpec",
    "LinksFile",
    "load_links_file",
    "parse_links_text",
]

#: Keys of one ``[[links]]`` table.
LINK_KEYS: Final = frozenset(
    {
        "label",
        "host",
        "port",
        "tls_domain",
        "node",
        "kind",
        "mirror_source_ip",
        "backend_host",
        "backend_port",
        "sort_order",
        "in_links",
        "ru_blocked",
    }
)
_REQUIRED: Final = ("label", "host", "tls_domain", "node", "kind")

#: What a field must look like, for the problem text (the domain's own messages are Russian).
_HINTS: Final = {
    "label": "a non-empty text of at most 64 characters",
    "host": "an IP address or a host name",
    "port": "an integer 1..65535",
    "tls_domain": "a host name such as www.example.com",
    "node": "the name of a panel node",
    "kind": '"direct" or "mirror"',
    "mirror_source_ip": "an IP address",
    "backend_host": "an IP address",
    "backend_port": "an integer 1..65535",
    "sort_order": "an integer",
    "in_links": "true or false",
    "ru_blocked": "true or false",
}


@dataclass(frozen=True, slots=True)
class LinkSpec:
    """One validated ``[[links]]`` table (``backend_host`` still needs its node to be checked)."""

    index: int
    label: str
    host: str
    port: int
    tls_domain: str
    node: str
    kind: str
    mirror_source_ip: str | None
    backend_host: str | None
    backend_port: int | None
    sort_order: int
    in_links: bool
    ru_blocked: bool = False

    @property
    def address(self) -> tuple[str, int, str]:
        """The identity of the entry point: ``(host, port, lower(tls_domain))``."""
        return self.host, self.port, self.tls_domain.lower()

    @property
    def where(self) -> str:
        """``link #N (label)``, safe to print."""
        return f"link #{self.index + 1} ({safe_name(self.label)})"


@dataclass(frozen=True, slots=True)
class LinksFile:
    """The parsed file: the valid specs (in file order) and every problem found."""

    specs: tuple[LinkSpec, ...]
    problems: tuple[str, ...]

    @property
    def ok(self) -> bool:
        return not self.problems


def _field(raw: dict[str, Any], key: str, where: str, problems: list[str]) -> Any:
    """``raw[key]`` through the panel's validator, or ``None`` after recording a problem."""
    try:
        return normalize_entry_point_field(key, raw[key])
    except DomainError:
        problems.append(f"{where}: '{key}' must be {_HINTS[key]}")
        return None


def _parse_link(index: int, raw: object, problems: list[str]) -> LinkSpec | None:
    where = f"link #{index + 1}"
    if not isinstance(raw, dict):
        problems.append(f"{where}: is not a table")
        return None
    label = raw.get("label")
    if isinstance(label, str) and label.strip():
        where = f"link #{index + 1} ({safe_name(label.strip())})"
    before = len(problems)
    for key in sorted(str(k) for k in raw if k not in LINK_KEYS):
        problems.append(f"{where}: unknown key '{safe_name(key)}'")
    for key in _REQUIRED:
        if key not in raw:
            problems.append(f"{where}: '{key}' is required")

    values: dict[str, Any] = {}
    for key in (
        "label",
        "host",
        "port",
        "tls_domain",
        "kind",
        "sort_order",
        "in_links",
        "ru_blocked",
    ):
        if key in raw:
            values[key] = _field(raw, key, where, problems)
    node = raw.get("node")
    if "node" in raw and not (isinstance(node, str) and NODE_NAME_RE.fullmatch(node) is not None):
        problems.append(f"{where}: 'node' must be {_HINTS['node']}")
        node = None
    mirror_source_ip = None
    if "mirror_source_ip" in raw:
        given = raw["mirror_source_ip"]
        if isinstance(given, str) and given.strip():
            mirror_source_ip = _field(raw, "mirror_source_ip", where, problems)
        else:
            problems.append(f"{where}: 'mirror_source_ip' must be {_HINTS['mirror_source_ip']}")
    backend_host = raw.get("backend_host")
    if "backend_host" in raw and (not isinstance(backend_host, str) or not backend_host.strip()):
        problems.append(f"{where}: 'backend_host' must be {_HINTS['backend_host']}")
        backend_host = None
    backend_port = None
    if "backend_port" in raw:
        try:
            if isinstance(raw["backend_port"], str):  # a blank string would mean "no value"
                raise DomainError("not an integer")
            backend_port = normalize_backend_port(raw["backend_port"])
        except DomainError:
            problems.append(f"{where}: 'backend_port' must be {_HINTS['backend_port']}")

    kind = values.get("kind")
    if kind is not None and len(problems) == before:
        try:
            check_entry_point_pairing(kind, mirror_source_ip, backend_host, backend_port)
        except DomainError:
            if kind == "mirror":
                problems.append(f"{where}: a mirror needs 'mirror_source_ip'")
            else:
                problems.append(
                    f"{where}: 'mirror_source_ip', 'backend_host' and 'backend_port' are only "
                    'for kind = "mirror"'
                )
    if len(problems) != before:
        return None
    return LinkSpec(
        index=index,
        label=values["label"],
        host=values["host"],
        port=values.get("port", 443),
        tls_domain=values["tls_domain"],
        node=str(node),
        kind=str(kind),
        mirror_source_ip=mirror_source_ip,
        backend_host=backend_host.strip() if isinstance(backend_host, str) else None,
        backend_port=backend_port,
        sort_order=values.get("sort_order", (index + 1) * SORT_STEP),
        in_links=values.get("in_links", True),
        ru_blocked=values.get("ru_blocked", False),
    )


def parse_links_text(text: str) -> LinksFile:
    """Parse and validate the content of a links file; never raises for a bad *content*.

    Invalid TOML is reported as a single problem (there is nothing more to check then).
    """
    try:
        doc = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        return LinksFile((), ("the links file is not valid TOML",))
    except (RecursionError, ValueError):
        return LinksFile((), ("the links file cannot be parsed",))
    problems: list[str] = []
    for key in sorted(str(k) for k in doc if k != "links"):
        problems.append(f"unknown top-level key '{safe_name(key)}' (only [[links]] is allowed)")
    raw_links = doc.get("links")
    if raw_links is None:
        problems.append("the links file has no [[links]] table")
        return LinksFile((), tuple(problems))
    if not isinstance(raw_links, list):
        problems.append("'links' must be an array of tables ([[links]])")
        return LinksFile((), tuple(problems))
    if not raw_links:
        problems.append("the links file has no [[links]] table")
    specs: list[LinkSpec] = []
    for index, raw in enumerate(raw_links):
        spec = _parse_link(index, raw, problems)
        if spec is not None:
            specs.append(spec)
    seen: dict[tuple[str, int, str], LinkSpec] = {}
    for spec in specs:
        first = seen.setdefault(spec.address, spec)
        if first is not spec:
            problems.append(
                f"{spec.where}: {spec.host}:{spec.port} with TLS domain {spec.tls_domain} "
                f"is already used by link #{first.index + 1}"
            )
    return LinksFile(tuple(specs), tuple(problems))


def load_links_file(path: Path) -> LinksFile:
    """Read and parse ``path``. Raises :class:`LegacyParseError` if it cannot be read at all."""
    try:
        info = path.stat()
    except OSError as exc:
        raise LegacyParseError(path, f"cannot read: {exc.strerror or type(exc).__name__}") from exc
    if not path.is_file():
        raise LegacyParseError(path, "not a regular file")
    if info.st_size > MAX_FILE_BYTES:
        raise LegacyParseError(path, f"file is too large ({info.st_size} bytes)")
    try:
        text = path.read_bytes().decode("utf-8")
    except OSError as exc:
        raise LegacyParseError(path, f"cannot read: {exc.strerror or type(exc).__name__}") from exc
    except UnicodeDecodeError as exc:
        raise LegacyParseError(path, f"not valid UTF-8 (byte offset {exc.start})") from None
    return parse_links_text(text)
